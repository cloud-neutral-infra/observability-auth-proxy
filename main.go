package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// CachedUser stores the authenticated user's session cache.
type CachedUser struct {
	Email       string
	Name        string
	Role        string
	Valid       bool
	CachedUntil time.Time
}

// SignedSessionPayload is encoded into the stateless HMAC-signed obs_session cookie.
type SignedSessionPayload struct {
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	Exp   int64  `json:"exp"`
}

// AuthProxy handles Traefik ForwardAuth requests, direct /login authentication, and session management.
type AuthProxy struct {
	accountsURL        string
	grafanaURL         string
	loginURL           string
	cacheTTL           time.Duration
	negCacheTTL        time.Duration
	cacheMu            sync.RWMutex
	cache              map[string]CachedUser
	grafanaSessMu      sync.RWMutex
	grafanaSess        map[string]CachedUser
	httpClient         *http.Client
	defaultRole        string
	sessionSecret      []byte
	enableXCSessionSSO bool
}

// AccountsUser represents the user object returned by accounts.svc.plus.
type AccountsUser struct {
	ID       string   `json:"id"`
	Email    string   `json:"email"`
	Username string   `json:"username"`
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	Groups   []string `json:"groups"`
	Active   bool     `json:"active"`
}

// AccountsSessionResponse represents the response from accounts.svc.plus /api/auth/session or /api/auth/mfa/status.
type AccountsSessionResponse struct {
	User   AccountsUser `json:"user"`
	Error  string       `json:"error,omitempty"`
	Detail string       `json:"detail,omitempty"`
}

// AccountsLoginResponse represents the response from POST accounts.svc.plus/api/auth/login.
type AccountsLoginResponse struct {
	Message     string       `json:"message"`
	Token       string       `json:"token"`
	AccessToken string       `json:"access_token"`
	MFARequired bool         `json:"mfaRequired"`
	MFATicket   string       `json:"mfaTicket"`
	MFATicket2  string       `json:"mfa_ticket"`
	MFAToken    string       `json:"mfaToken"`
	User        AccountsUser `json:"user"`
	Error       string       `json:"error,omitempty"`
}

// GrafanaLoginRequest represents the payload submitted by Grafana's /login form.
type GrafanaLoginRequest struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func deriveSessionSecret() []byte {
	if s := os.Getenv("SESSION_SECRET"); s != "" {
		h := sha256.Sum256([]byte(s))
		return h[:]
	}
	machineID, _ := os.ReadFile("/etc/machine-id")
	h := sha256.Sum256([]byte("observability-auth-proxy-v1:" + strings.TrimSpace(string(machineID))))
	return h[:]
}

func main() {
	port := getEnv("PORT", "8088")
	accountsURL := strings.TrimRight(getEnv("ACCOUNTS_URL", "https://accounts.svc.plus"), "/")
	grafanaURL := strings.TrimRight(getEnv("GRAFANA_URL", "http://10.43.35.27:3000"), "/")
	loginURL := getEnv("LOGIN_URL", "/login")
	defaultRole := getEnv("DEFAULT_ROLE", "Viewer") // Viewer, Editor, Admin
	enableXCSessionSSO := strings.EqualFold(getEnv("ENABLE_XC_SESSION_SSO", "false"), "true")

	proxy := NewAuthProxy(accountsURL, grafanaURL, loginURL, defaultRole, 30*time.Second, 10*time.Second)
	proxy.enableXCSessionSSO = enableXCSessionSSO

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", proxy.handleHealthz)
	mux.HandleFunc("/verify", proxy.handleVerify)
	mux.HandleFunc("/login", proxy.handleLogin)
	mux.HandleFunc("/logout", proxy.handleLogout)

	addr := fmt.Sprintf("0.0.0.0:%s", port)
	slog.Info("Starting observability-auth-proxy",
		"addr", addr,
		"accountsURL", accountsURL,
		"grafanaURL", grafanaURL,
		"loginURL", loginURL,
		"defaultRole", defaultRole,
		"enableXCSessionSSO", enableXCSessionSSO,
	)

	if err := http.ListenAndServe(addr, mux); err != nil {
		slog.Error("Server terminated", "err", err)
		os.Exit(1)
	}
}

// NewAuthProxy initializes a new AuthProxy instance.
func NewAuthProxy(accountsURL, grafanaURL, loginURL, defaultRole string, cacheTTL, negCacheTTL time.Duration) *AuthProxy {
	return &AuthProxy{
		accountsURL:   strings.TrimRight(accountsURL, "/"),
		grafanaURL:    strings.TrimRight(grafanaURL, "/"),
		loginURL:      loginURL,
		defaultRole:   defaultRole,
		cacheTTL:      cacheTTL,
		negCacheTTL:   negCacheTTL,
		cache:         make(map[string]CachedUser),
		grafanaSess:   make(map[string]CachedUser),
		sessionSecret: deriveSessionSecret(),
		httpClient: &http.Client{
			Timeout: 8 * time.Second,
		},
	}
}

func (p *AuthProxy) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok","service":"observability-auth-proxy"}`))
}

// handleLogin processes POST /login from Grafana's native login form.
// Step A: Authenticates against PROD accounts.svc.plus (/api/auth/login + /api/auth/mfa/status).
// Step B: Falls back to local Grafana (/login) for break-glass Vault password logins.
func (p *AuthProxy) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusFound)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 65536))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"Invalid request body"}`))
		return
	}

	var loginReq GrafanaLoginRequest
	if err := json.Unmarshal(rawBody, &loginReq); err != nil || strings.TrimSpace(loginReq.User) == "" || loginReq.Password == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"Username and password required"}`))
		return
	}

	// Step A: Try authenticating against PROD accounts.svc.plus
	accUser, err := p.authenticateWithAccounts(strings.TrimSpace(loginReq.User), loginReq.Password)
	if err == nil && accUser != nil && accUser.Email != "" {
		grafanaRole := p.mapGrafanaRoleWithGroups(accUser.Role, accUser.Groups)
		displayName := accUser.Name
		if displayName == "" {
			displayName = accUser.Username
		}
		if displayName == "" {
			displayName = strings.Split(accUser.Email, "@")[0]
		}

		signedToken, err := p.signSession(SignedSessionPayload{
			Email: accUser.Email,
			Name:  displayName,
			Role:  grafanaRole,
			Exp:   time.Now().Add(24 * time.Hour).Unix(),
		})
		if err == nil {
			tokenHash := p.hashToken(signedToken)
			p.cacheMu.Lock()
			p.cache[tokenHash] = CachedUser{
				Email:       accUser.Email,
				Name:        displayName,
				Role:        grafanaRole,
				Valid:       true,
				CachedUntil: time.Now().Add(24 * time.Hour),
			}
			p.cacheMu.Unlock()

			// Set obs_session cookie and clear any stale grafana_session / logged-out markers
			http.SetCookie(w, &http.Cookie{
				Name:     "obs_session",
				Value:    signedToken,
				Path:     "/",
				MaxAge:   86400,
				HttpOnly: true,
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			})
			clearCookie(w, "grafana_session")
			clearCookie(w, "obs_logged_out")

			slog.Info("PROD accounts login succeeded via /login", "email", accUser.Email, "role", grafanaRole)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"message":"Logged in","redirectUrl":"/"}`))
			return
		}
	} else {
		slog.Warn("PROD accounts login did not match, trying local Grafana break-glass fallback", "user", loginReq.User, "err", err)
	}

	// Step B: Break-glass fallback to local Grafana native authentication
	if p.grafanaURL != "" {
		p.forwardLoginToGrafana(w, rawBody)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"message":"Invalid username or password"}`))
}

func (p *AuthProxy) authenticateWithAccounts(identifier, password string) (*AccountsUser, error) {
	payload, _ := json.Marshal(map[string]string{
		"identifier": identifier,
		"password":   password,
	})

	reqURL := fmt.Sprintf("%s/api/auth/login", p.accountsURL)
	req, err := http.NewRequest(http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("accounts login returned HTTP %d", resp.StatusCode)
	}

	var loginResp AccountsLoginResponse
	if err := json.NewDecoder(resp.Body).Decode(&loginResp); err != nil {
		return nil, fmt.Errorf("failed to decode login response: %w", err)
	}

	// Case 1: User object returned directly in login response
	if loginResp.User.Email != "" {
		return &loginResp.User, nil
	}

	// Case 2: MFA challenge ticket returned (password hash, active status, and email verification already verified by accounts.svc.plus)
	mfaTicket := strings.TrimSpace(loginResp.MFATicket)
	if mfaTicket == "" {
		mfaTicket = strings.TrimSpace(loginResp.MFATicket2)
	}
	if mfaTicket == "" {
		mfaTicket = strings.TrimSpace(loginResp.MFAToken)
	}
	if mfaTicket != "" {
		return p.fetchUserFromMFATicket(mfaTicket)
	}

	// Case 3: Session token returned without embedded user
	tok := strings.TrimSpace(loginResp.Token)
	if tok == "" {
		tok = strings.TrimSpace(loginResp.AccessToken)
	}
	if tok != "" {
		sessResp, err := p.introspectSession(tok)
		if err != nil {
			return nil, err
		}
		return &sessResp.User, nil
	}

	return nil, fmt.Errorf("accounts login response contained neither user nor ticket")
}

func (p *AuthProxy) fetchUserFromMFATicket(mfaTicket string) (*AccountsUser, error) {
	reqURL := fmt.Sprintf("%s/api/auth/mfa/status", p.accountsURL)
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", mfaTicket))
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mfa/status returned HTTP %d", resp.StatusCode)
	}

	var statusResp AccountsSessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&statusResp); err != nil {
		return nil, fmt.Errorf("failed to decode mfa/status response: %w", err)
	}
	if statusResp.User.Email == "" {
		return nil, fmt.Errorf("mfa/status returned empty user email")
	}
	return &statusResp.User, nil
}

func (p *AuthProxy) forwardLoginToGrafana(w http.ResponseWriter, rawBody []byte) {
	reqURL := fmt.Sprintf("%s/login", p.grafanaURL)
	req, err := http.NewRequest(http.MethodPost, reqURL, bytes.NewReader(rawBody))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"message":"Failed to reach local Grafana"}`))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"message":"Failed to reach local Grafana"}`))
		return
	}
	defer resp.Body.Close()

	for _, cookie := range resp.Cookies() {
		if cookie.Name == "grafana_session" && cookie.Value != "" && resp.StatusCode == http.StatusOK {
			p.grafanaSessMu.Lock()
			p.grafanaSess[p.hashToken(cookie.Value)] = CachedUser{
				Valid:       true,
				CachedUntil: time.Now().Add(p.cacheTTL),
			}
			p.grafanaSessMu.Unlock()
		}
		http.SetCookie(w, cookie)
	}
	if resp.StatusCode == http.StatusOK {
		// Clear obs_session and logged-out marker when logging in via break-glass native session
		clearCookie(w, "obs_session")
		clearCookie(w, "obs_logged_out")
		slog.Info("Break-glass local Grafana login succeeded")
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (p *AuthProxy) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("obs_session"); err == nil && cookie.Value != "" {
		p.cacheMu.Lock()
		delete(p.cache, p.hashToken(cookie.Value))
		p.cacheMu.Unlock()
	}
	if cookie, err := r.Cookie("grafana_session"); err == nil && cookie.Value != "" {
		sessVal := strings.TrimSpace(cookie.Value)
		p.grafanaSessMu.Lock()
		delete(p.grafanaSess, p.hashToken(sessVal))
		p.grafanaSessMu.Unlock()
		if p.grafanaURL != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.grafanaURL+"/logout", nil); err == nil {
				req.Header.Set("Cookie", fmt.Sprintf("grafana_session=%s", sessVal))
				if resp, err := p.httpClient.Do(req); err == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}
	for _, name := range []string{"obs_session", "grafana_session", "grafana_session_expiry"} {
		clearCookie(w, name)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "obs_logged_out",
		Value:    "1",
		Path:     "/",
		MaxAge:   86400 * 30,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Location", "/login")
	w.WriteHeader(http.StatusFound)
}

func (p *AuthProxy) handleVerify(w http.ResponseWriter, r *http.Request) {
	forwardedURI := r.Header.Get("X-Forwarded-Uri")
	if forwardedURI == "" {
		forwardedURI = r.URL.Query().Get("uri")
	}

	// Priority 1: Login/logout pages, static/public assets, and health endpoints always pass through without auth headers.
	// Keeping /login and /logout ahead of session checks ensures Grafana renders the login form instead of redirecting /login -> /.
	if strings.HasPrefix(forwardedURI, "/static/") ||
		strings.HasPrefix(forwardedURI, "/public/") ||
		strings.HasPrefix(forwardedURI, "/avatar/") ||
		strings.HasPrefix(forwardedURI, "/favicons/") ||
		strings.HasPrefix(forwardedURI, "/api/health") ||
		strings.HasPrefix(forwardedURI, "/healthz") ||
		strings.HasPrefix(forwardedURI, "/login") ||
		strings.HasPrefix(forwardedURI, "/logout") {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Priority 2: Valid HMAC-signed obs_session cookie (issued by POST /login against PROD accounts.svc.plus)
	if cookie, err := r.Cookie("obs_session"); err == nil && cookie.Value != "" {
		if payload, err := p.verifySignedSession(strings.TrimSpace(cookie.Value)); err == nil && payload != nil {
			p.injectAuthHeadersAndAllow(w, CachedUser{
				Email: payload.Email,
				Name:  payload.Name,
				Role:  payload.Role,
				Valid: true,
			})
			return
		}
	}

	// Priority 3: Opt-in xc_session SSO cookie (when ENABLE_XC_SESSION_SSO=true and not logged out) or explicit Bearer token
	loggedOut := false
	if cookie, err := r.Cookie("obs_logged_out"); err == nil && cookie.Value == "1" {
		loggedOut = true
	}
	token := ""
	if p.enableXCSessionSSO && !loggedOut {
		if cookie, err := r.Cookie("xc_session"); err == nil && cookie.Value != "" {
			token = strings.TrimSpace(cookie.Value)
		}
	}
	if token == "" {
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		}
	}

	if token != "" {
		if user, ok := p.resolveXCSession(token); ok {
			p.injectAuthHeadersAndAllow(w, user)
			return
		}
	}

	// Priority 4: Validated break-glass grafana_session cookie (verified against local Grafana /api/user)
	if cookie, err := r.Cookie("grafana_session"); err == nil && cookie.Value != "" {
		if p.isValidGrafanaSession(strings.TrimSpace(cookie.Value)) {
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	// Priority 5: Unauthenticated request -> Redirect browser to /login or return 401 for API
	p.redirectOrUnauthorized(w, r)
}

func (p *AuthProxy) resolveXCSession(token string) (CachedUser, bool) {
	tokenHash := p.hashToken(token)

	p.cacheMu.RLock()
	cached, found := p.cache[tokenHash]
	p.cacheMu.RUnlock()

	if found && time.Now().Before(cached.CachedUntil) {
		if !cached.Valid {
			return CachedUser{}, false
		}
		return cached, true
	}

	userResp, err := p.introspectSession(token)
	if err != nil || userResp == nil {
		slog.Warn("Session introspection failed or invalid", "err", err)
		p.cacheMu.Lock()
		p.cache[tokenHash] = CachedUser{
			Valid:       false,
			CachedUntil: time.Now().Add(p.negCacheTTL),
		}
		p.cacheMu.Unlock()
		return CachedUser{}, false
	}

	grafanaRole := p.mapGrafanaRoleWithGroups(userResp.User.Role, userResp.User.Groups)
	displayName := userResp.User.Name
	if displayName == "" {
		displayName = userResp.User.Username
	}
	if displayName == "" {
		displayName = strings.Split(userResp.User.Email, "@")[0]
	}

	cachedSuccess := CachedUser{
		Email:       userResp.User.Email,
		Name:        displayName,
		Role:        grafanaRole,
		Valid:       true,
		CachedUntil: time.Now().Add(p.cacheTTL),
	}

	p.cacheMu.Lock()
	p.cache[tokenHash] = cachedSuccess
	p.cacheMu.Unlock()

	slog.Info("Session authenticated successfully", "email", userResp.User.Email, "role", grafanaRole)
	return cachedSuccess, true
}

func (p *AuthProxy) isValidGrafanaSession(sessVal string) bool {
	if p.grafanaURL == "" || sessVal == "" {
		return false
	}
	sessHash := p.hashToken(sessVal)

	p.grafanaSessMu.RLock()
	cached, found := p.grafanaSess[sessHash]
	p.grafanaSessMu.RUnlock()

	if found && time.Now().Before(cached.CachedUntil) {
		return cached.Valid
	}

	reqURL := fmt.Sprintf("%s/api/user", p.grafanaURL)
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Cookie", fmt.Sprintf("grafana_session=%s", sessVal))
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	valid := resp.StatusCode == http.StatusOK
	ttl := p.negCacheTTL
	if valid {
		ttl = p.cacheTTL
	}

	p.grafanaSessMu.Lock()
	p.grafanaSess[sessHash] = CachedUser{
		Valid:       valid,
		CachedUntil: time.Now().Add(ttl),
	}
	p.grafanaSessMu.Unlock()

	return valid
}

func (p *AuthProxy) signSession(payload SignedSessionPayload) (string, error) {
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(rawJSON)
	mac := hmac.New(sha256.New, p.sessionSecret)
	mac.Write([]byte(encodedPayload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encodedPayload + "." + sig, nil
}

func (p *AuthProxy) verifySignedSession(token string) (*SignedSessionPayload, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid token format")
	}
	mac := hmac.New(sha256.New, p.sessionSecret)
	mac.Write([]byte(parts[0]))
	expectedSig := mac.Sum(nil)

	actualSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(actualSig, expectedSig) {
		return nil, fmt.Errorf("invalid token signature")
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}

	var payload SignedSessionPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return nil, err
	}
	if time.Now().Unix() > payload.Exp || payload.Email == "" {
		return nil, fmt.Errorf("token expired")
	}
	return &payload, nil
}

func (p *AuthProxy) injectAuthHeadersAndAllow(w http.ResponseWriter, user CachedUser) {
	w.Header().Set("X-WEBAUTH-USER", user.Email)
	w.Header().Set("X-WEBAUTH-EMAIL", user.Email)
	w.Header().Set("X-WEBAUTH-ROLE", user.Role)
	w.Header().Set("X-WEBAUTH-NAME", user.Name)
	w.WriteHeader(http.StatusOK)
}

func (p *AuthProxy) redirectOrUnauthorized(w http.ResponseWriter, r *http.Request) {
	targetURL := p.loginURL
	if targetURL == "" {
		targetURL = "/login"
	}

	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/html") || accept == "*/*" || accept == "" {
		w.Header().Set("Location", targetURL)
		w.WriteHeader(http.StatusFound) // HTTP 302
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(fmt.Sprintf(`{"error":"unauthorized","login_url":%q}`, targetURL)))
}

func (p *AuthProxy) introspectSession(token string) (*AccountsSessionResponse, error) {
	reqURL := fmt.Sprintf("%s/api/auth/session", p.accountsURL)
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Cookie", fmt.Sprintf("xc_session=%s", token))
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream accounts returned HTTP %d", resp.StatusCode)
	}

	var sessionResp AccountsSessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&sessionResp); err != nil {
		return nil, fmt.Errorf("failed to decode json response: %w", err)
	}

	if sessionResp.User.Email == "" {
		return nil, fmt.Errorf("empty user email in accounts response")
	}

	return &sessionResp, nil
}

func (p *AuthProxy) mapGrafanaRole(role string) string {
	return p.mapGrafanaRoleWithGroups(role, nil)
}

func (p *AuthProxy) mapGrafanaRoleWithGroups(role string, groups []string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "root", "admin", "superadmin", "owner":
		return "Admin"
	case "editor", "operator", "developer":
		return "Editor"
	}
	for _, g := range groups {
		switch strings.ToLower(strings.TrimSpace(g)) {
		case "admin", "root", "superadmin", "owner":
			return "Admin"
		case "editor", "operator":
			return "Editor"
		}
	}
	return p.defaultRole
}

func (p *AuthProxy) hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}
