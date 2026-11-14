package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// CachedUser stores the authenticated user's session cache
type CachedUser struct {
	Email       string
	Name        string
	Role        string
	Valid       bool
	CachedUntil time.Time
}

// AuthProxy handles Traefik ForwardAuth requests and proxies auth to accounts.svc.plus
type AuthProxy struct {
	accountsURL string
	loginURL    string
	cacheTTL    time.Duration
	negCacheTTL time.Duration
	cacheMu     sync.RWMutex
	cache       map[string]CachedUser
	httpClient  *http.Client
	defaultRole string
}

// AccountsSessionResponse represents the response from accounts.svc.plus /api/auth/session
type AccountsSessionResponse struct {
	User struct {
		ID       string `json:"id"`
		Email    string `json:"email"`
		Username string `json:"username"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		Active   bool   `json:"active"`
	} `json:"user"`
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func main() {
	port := getEnv("PORT", "8088")
	accountsURL := strings.TrimRight(getEnv("ACCOUNTS_URL", "https://accounts.svc.plus"), "/")
	loginURL := getEnv("LOGIN_URL", "https://console.svc.plus/login?redirect=https://observability.svc.plus/")
	defaultRole := getEnv("DEFAULT_ROLE", "Viewer") // Viewer, Editor, Admin

	proxy := NewAuthProxy(accountsURL, loginURL, defaultRole, 30*time.Second, 10*time.Second)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", proxy.handleHealthz)
	mux.HandleFunc("/verify", proxy.handleVerify)

	addr := fmt.Sprintf("0.0.0.0:%s", port)
	slog.Info("Starting observability-auth-proxy",
		"addr", addr,
		"accountsURL", accountsURL,
		"loginURL", loginURL,
		"defaultRole", defaultRole,
	)

	if err := http.ListenAndServe(addr, mux); err != nil {
		slog.Error("Server terminated", "err", err)
		os.Exit(1)
	}
}

// NewAuthProxy initializes a new AuthProxy instance
func NewAuthProxy(accountsURL, loginURL, defaultRole string, cacheTTL, negCacheTTL time.Duration) *AuthProxy {
	return &AuthProxy{
		accountsURL: accountsURL,
		loginURL:    loginURL,
		defaultRole: defaultRole,
		cacheTTL:    cacheTTL,
		negCacheTTL: negCacheTTL,
		cache:       make(map[string]CachedUser),
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

func (p *AuthProxy) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok","service":"observability-auth-proxy"}`))
}

func (p *AuthProxy) handleVerify(w http.ResponseWriter, r *http.Request) {
	forwardedURI := r.Header.Get("X-Forwarded-Uri")
	if forwardedURI == "" {
		forwardedURI = r.URL.Query().Get("uri")
	}

	// 1. Break-glass & static assets passthrough:
	// Allow /login, /static/, /public/, /avatar/, /favicons/, /api/health to pass through without ForwardAuth injection.
	// This ensures the native Grafana login form and its assets are directly accessible for break-glass emergency response!
	if strings.HasPrefix(forwardedURI, "/login") ||
		strings.HasPrefix(forwardedURI, "/static/") ||
		strings.HasPrefix(forwardedURI, "/public/") ||
		strings.HasPrefix(forwardedURI, "/avatar/") ||
		strings.HasPrefix(forwardedURI, "/favicons/") ||
		strings.HasPrefix(forwardedURI, "/api/health") ||
		strings.HasPrefix(forwardedURI, "/healthz") {
		slog.Debug("Break-glass or public URI passthrough", "uri", forwardedURI)
		w.WriteHeader(http.StatusOK)
		return
	}

	// 2. Native Grafana session passthrough:
	// If the user logged in directly via native Grafana login form (/login with Vault admin credentials),
	// grafana_session cookie is present. Pass through without injecting ForwardAuth headers to let Grafana manage session.
	if cookie, err := r.Cookie("grafana_session"); err == nil && cookie.Value != "" {
		slog.Debug("Native Grafana session cookie detected, passing through", "uri", forwardedURI)
		w.WriteHeader(http.StatusOK)
		return
	}

	// 3. Extract session token from Cookie or Bearer header
	token := ""
	if cookie, err := r.Cookie("xc_session"); err == nil && cookie.Value != "" {
		token = strings.TrimSpace(cookie.Value)
	}
	if token == "" {
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		}
	}

	// 4. No token present -> Redirect to Console Login
	if token == "" {
		slog.Debug("No session token found, redirecting to login", "uri", forwardedURI)
		p.redirectOrUnauthorized(w, r)
		return
	}

	// 5. Token hash for in-memory cache lookup
	tokenHash := p.hashToken(token)

	p.cacheMu.RLock()
	cached, found := p.cache[tokenHash]
	p.cacheMu.RUnlock()

	if found && time.Now().Before(cached.CachedUntil) {
		if !cached.Valid {
			slog.Debug("Cached invalid session", "hash", tokenHash[:8])
			p.redirectOrUnauthorized(w, r)
			return
		}
		p.injectAuthHeadersAndAllow(w, cached)
		return
	}

	// 6. Query PROD accounts.svc.plus for session introspection
	user, err := p.introspectSession(token)
	if err != nil || user == nil {
		slog.Warn("Session introspection failed or invalid", "err", err)
		// Cache failure briefly to mitigate repeated spamming
		p.cacheMu.Lock()
		p.cache[tokenHash] = CachedUser{
			Valid:       false,
			CachedUntil: time.Now().Add(p.negCacheTTL),
		}
		p.cacheMu.Unlock()

		p.redirectOrUnauthorized(w, r)
		return
	}

	// 7. Map role & resolve display name
	grafanaRole := p.mapGrafanaRole(user.User.Role)
	displayName := user.User.Name
	if displayName == "" {
		displayName = user.User.Username
	}
	if displayName == "" {
		displayName = strings.Split(user.User.Email, "@")[0]
	}

	cachedSuccess := CachedUser{
		Email:       user.User.Email,
		Name:        displayName,
		Role:        grafanaRole,
		Valid:       true,
		CachedUntil: time.Now().Add(p.cacheTTL),
	}

	p.cacheMu.Lock()
	p.cache[tokenHash] = cachedSuccess
	p.cacheMu.Unlock()

	slog.Info("Session authenticated successfully", "email", user.User.Email, "role", grafanaRole)
	p.injectAuthHeadersAndAllow(w, cachedSuccess)
}

func (p *AuthProxy) injectAuthHeadersAndAllow(w http.ResponseWriter, user CachedUser) {
	w.Header().Set("X-WEBAUTH-USER", user.Email)
	w.Header().Set("X-WEBAUTH-EMAIL", user.Email)
	w.Header().Set("X-WEBAUTH-ROLE", user.Role)
	w.Header().Set("X-WEBAUTH-NAME", user.Name)
	w.WriteHeader(http.StatusOK)
}

func (p *AuthProxy) redirectOrUnauthorized(w http.ResponseWriter, r *http.Request) {
	forwardedURI := r.Header.Get("X-Forwarded-Uri")
	if forwardedURI == "" {
		forwardedURI = r.URL.Query().Get("uri")
	}
	forwardedHost := r.Header.Get("X-Forwarded-Host")
	if forwardedHost == "" {
		forwardedHost = "observability.svc.plus"
	}
	forwardedProto := r.Header.Get("X-Forwarded-Proto")
	if forwardedProto == "" {
		forwardedProto = "https"
	}

	targetURL := p.loginURL
	if forwardedURI != "" && forwardedURI != "/" {
		targetURL = fmt.Sprintf("https://console.svc.plus/login?redirect=%s://%s%s", forwardedProto, forwardedHost, forwardedURI)
	}

	// If the request accepts HTML or is a browser navigation, redirect to Console Login (HTTP 302)
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/html") || accept == "*/*" || accept == "" {
		w.Header().Set("Location", targetURL)
		w.WriteHeader(http.StatusFound) // HTTP 302
		return
	}

	// For programmatic API requests, return 401 Unauthorized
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
	switch strings.ToLower(role) {
	case "admin", "superadmin", "owner":
		return "Admin"
	case "editor", "operator", "developer":
		return "Editor"
	default:
		return p.defaultRole
	}
}

func (p *AuthProxy) hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}
