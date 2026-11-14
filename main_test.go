package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandleHealthz(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()

	proxy.handleHealthz(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if body["status"] != "ok" || body["service"] != "observability-auth-proxy" {
		t.Fatalf("unexpected healthz body: %v", body)
	}
}

func TestHandleVerify_BreakGlassPassthrough(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)

	endpoints := []string{
		"/login",
		"/login?redirect=true",
		"/static/js/app.js",
		"/public/build/index.js",
		"/avatar/test.png",
		"/favicons/favicon.ico",
		"/api/health",
		"/healthz",
	}

	for _, uri := range endpoints {
		req := httptest.NewRequest(http.MethodGet, "/verify", nil)
		req.Header.Set("X-Forwarded-Uri", uri)
		w := httptest.NewRecorder()

		proxy.handleVerify(w, req)

		if w.Result().StatusCode != http.StatusOK {
			t.Errorf("uri %q: expected 200, got %d", uri, w.Result().StatusCode)
		}
		if val := w.Header().Get("X-WEBAUTH-USER"); val != "" {
			t.Errorf("uri %q: expected empty X-WEBAUTH-USER, got %q", uri, val)
		}
	}
}

func TestHandleVerify_ValidatedGrafanaSessionPassthrough(t *testing.T) {
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/user" {
			http.NotFound(w, r)
			return
		}
		cookie, err := r.Cookie("grafana_session")
		if err == nil && cookie.Value == "existing-valid-grafana-session" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":1,"login":"admin"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer mockGrafana.Close()

	proxy := NewAuthProxy("http://mock-accounts", mockGrafana.URL, "/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/d/system-metrics/overview")
	req.AddCookie(&http.Cookie{Name: "grafana_session", Value: "existing-valid-grafana-session"})
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for valid grafana_session cookie, got %d", w.Result().StatusCode)
	}
	if val := w.Header().Get("X-WEBAUTH-USER"); val != "" {
		t.Fatalf("expected empty X-WEBAUTH-USER for native session passthrough, got %q", val)
	}
}

func TestHandleVerify_StaleGrafanaSessionRejected(t *testing.T) {
	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer mockGrafana.Close()

	proxy := NewAuthProxy("http://mock-accounts", mockGrafana.URL, "/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/")
	req.Header.Set("Accept", "text/html")
	req.AddCookie(&http.Cookie{Name: "grafana_session", Value: "stale-invalid-token"})
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found for stale grafana_session, got %d", w.Result().StatusCode)
	}
	if loc := w.Header().Get("Location"); loc != "/login" {
		t.Fatalf("expected Location '/login', got %q", loc)
	}
}

func TestHandleVerify_UnauthenticatedBrowserRedirect(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/d/production-overview")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", w.Result().StatusCode)
	}
	if loc := w.Header().Get("Location"); loc != "/login" {
		t.Fatalf("expected Location '/login', got %q", loc)
	}
}

func TestHandleVerify_UnauthenticatedAPIUnauthorized(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/api/v1/dashboards")
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", w.Result().StatusCode)
	}
}

func TestHandleVerify_AuthenticatedXCSession(t *testing.T) {
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/session" {
			http.NotFound(w, r)
			return
		}
		cookie, err := r.Cookie("xc_session")
		if err != nil || cookie.Value != "valid-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"user": {
				"id": "usr-123456",
				"email": "lead-engineer@svc.plus",
				"username": "lead-engineer",
				"name": "Lead Engineer",
				"role": "root",
				"groups": ["Admin"],
				"active": true
			}
		}`))
	}))
	defer mockAccounts.Close()

	proxy := NewAuthProxy(mockAccounts.URL, "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)
	proxy.enableXCSessionSSO = true

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/d/overview")
	req.AddCookie(&http.Cookie{Name: "xc_session", Value: "valid-test-token"})
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}
	if user := w.Header().Get("X-WEBAUTH-USER"); user != "lead-engineer@svc.plus" {
		t.Errorf("expected X-WEBAUTH-USER 'lead-engineer@svc.plus', got %q", user)
	}
	if role := w.Header().Get("X-WEBAUTH-ROLE"); role != "Admin" {
		t.Errorf("expected X-WEBAUTH-ROLE 'Admin', got %q", role)
	}

	// Second call hits in-memory cache
	w2 := httptest.NewRecorder()
	proxy.handleVerify(w2, req)
	if w2.Result().StatusCode != http.StatusOK {
		t.Fatalf("cache call: expected 200 OK, got %d", w2.Result().StatusCode)
	}
	if user := w2.Header().Get("X-WEBAUTH-USER"); user != "lead-engineer@svc.plus" {
		t.Errorf("cache call: expected X-WEBAUTH-USER 'lead-engineer@svc.plus', got %q", user)
	}
}

func TestHandleLogin_AccountsDirectUser(t *testing.T) {
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/login" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"message": "login successful",
			"token": "tok-direct",
			"user": {
				"id": "u1",
				"email": "operator@svc.plus",
				"username": "operator",
				"name": "Ops User",
				"role": "editor",
				"active": true
			}
		}`))
	}))
	defer mockAccounts.Close()

	proxy := NewAuthProxy(mockAccounts.URL, "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)

	body := bytes.NewBufferString(`{"user":"operator@svc.plus","password":"secret"}`)
	req := httptest.NewRequest(http.MethodPost, "/login", body)
	w := httptest.NewRecorder()

	proxy.handleLogin(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	var obsCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "obs_session" && c.Value != "" {
			obsCookie = c
		}
	}
	if obsCookie == nil {
		t.Fatalf("expected obs_session cookie to be set")
	}

	// Verify obs_session works in handleVerify
	vReq := httptest.NewRequest(http.MethodGet, "/verify", nil)
	vReq.Header.Set("X-Forwarded-Uri", "/")
	vReq.AddCookie(obsCookie)
	vw := httptest.NewRecorder()

	proxy.handleVerify(vw, vReq)
	if vw.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from verify, got %d", vw.Result().StatusCode)
	}
	if role := vw.Header().Get("X-WEBAUTH-ROLE"); role != "Editor" {
		t.Errorf("expected Editor role, got %q", role)
	}
}

func TestHandleLogin_AccountsMFATicketAndVerify(t *testing.T) {
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			var reqBody map[string]string
			if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if reqBody["identifier"] == "admin" && reqBody["password"] == "prod-pass" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"message":"mfa required","mfaRequired":true,"mfaTicket":"ticket-xyz"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/auth/mfa/status":
			if r.Header.Get("Authorization") != "Bearer ticket-xyz" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"enabled": true,
				"user": {
					"id": "42e46aee",
					"email": "admin@svc.plus",
					"username": "admin",
					"name": "admin",
					"role": "root",
					"groups": ["Admin"],
					"active": true
				}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockAccounts.Close()

	proxy := NewAuthProxy(mockAccounts.URL, "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"user":"admin","password":"prod-pass"}`))
	w := httptest.NewRecorder()

	proxy.handleLogin(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	var obsCookie, clearedGrafana *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "obs_session" {
			obsCookie = c
		}
		if c.Name == "grafana_session" {
			clearedGrafana = c
		}
	}
	if obsCookie == nil || obsCookie.Value == "" {
		t.Fatalf("expected obs_session cookie to be set")
	}
	if clearedGrafana == nil || clearedGrafana.MaxAge != -1 {
		t.Fatalf("expected stale grafana_session cookie to be cleared (MaxAge=-1)")
	}

	// Also verify obs_session injects headers on dashboard routes
	vReq := httptest.NewRequest(http.MethodGet, "/verify", nil)
	vReq.Header.Set("X-Forwarded-Uri", "/")
	vReq.AddCookie(obsCookie)
	vw := httptest.NewRecorder()
	proxy.handleVerify(vw, vReq)

	if vw.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", vw.Result().StatusCode)
	}
	if u := vw.Header().Get("X-WEBAUTH-USER"); u != "admin@svc.plus" {
		t.Errorf("expected X-WEBAUTH-USER 'admin@svc.plus', got %q", u)
	}
	if r := vw.Header().Get("X-WEBAUTH-ROLE"); r != "Admin" {
		t.Errorf("expected X-WEBAUTH-ROLE 'Admin' for root user, got %q", r)
	}
}

func TestHandleLogin_GrafanaBreakGlassFallback(t *testing.T) {
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_credentials"}`))
	}))
	defer mockAccounts.Close()

	mockGrafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			var body GrafanaLoginRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.User == "admin" && body.Password == "vault-secret" {
				http.SetCookie(w, &http.Cookie{Name: "grafana_session", Value: "native-admin-sess", Path: "/"})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"message":"Logged in","redirectUrl":"/"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Invalid username or password"}`))
		case "/api/user":
			c, err := r.Cookie("grafana_session")
			if err == nil && c.Value == "native-admin-sess" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":1,"login":"admin"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGrafana.Close()

	proxy := NewAuthProxy(mockAccounts.URL, mockGrafana.URL, "/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"user":"admin","password":"vault-secret"}`))
	w := httptest.NewRecorder()
	proxy.handleLogin(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from break-glass fallback, got %d", resp.StatusCode)
	}

	var gCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "grafana_session" && c.Value == "native-admin-sess" {
			gCookie = c
		}
	}
	if gCookie == nil {
		t.Fatalf("expected grafana_session cookie relayed from Grafana")
	}

	// Verify handleVerify passes through native session without X-WEBAUTH-* headers
	vReq := httptest.NewRequest(http.MethodGet, "/verify", nil)
	vReq.Header.Set("X-Forwarded-Uri", "/")
	vReq.AddCookie(gCookie)
	vw := httptest.NewRecorder()
	proxy.handleVerify(vw, vReq)
	if vw.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", vw.Result().StatusCode)
	}
	if u := vw.Header().Get("X-WEBAUTH-USER"); u != "" {
		t.Errorf("expected empty X-WEBAUTH-USER on native break-glass session, got %q", u)
	}
}

func TestHandleLogout(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: "obs_session", Value: "some-token"})
	w := httptest.NewRecorder()

	proxy.handleLogout(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", resp.StatusCode)
	}
	if loc := w.Header().Get("Location"); loc != "/login" {
		t.Fatalf("expected Location '/login', got %q", loc)
	}

	cleared := map[string]bool{}
	for _, c := range resp.Cookies() {
		if c.MaxAge == -1 {
			cleared[c.Name] = true
		}
	}
	for _, expected := range []string{"obs_session", "grafana_session", "grafana_session_expiry"} {
		if !cleared[expected] {
			t.Errorf("expected cookie %q to be cleared (MaxAge=-1)", expected)
		}
	}
	var loggedOutSet bool
	for _, c := range resp.Cookies() {
		if c.Name == "obs_logged_out" && c.Value == "1" {
			loggedOutSet = true
		}
	}
	if !loggedOutSet {
		t.Errorf("expected obs_logged_out=1 cookie to be set")
	}
}

func TestHandleVerify_XCSessionDisabledByDefaultAndLoginNeverInjectsHeaders(t *testing.T) {
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected call to upstream accounts service %s when ENABLE_XC_SESSION_SSO is disabled", r.URL.Path)
	}))
	defer mockAccounts.Close()

	proxy := NewAuthProxy(mockAccounts.URL, "http://mock-grafana", "/login", "Viewer", 30*time.Second, 10*time.Second)

	// 1. Default enableXCSessionSSO == false must NOT auto-login via xc_session cookie
	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/")
	req.Header.Set("Accept", "text/html")
	req.AddCookie(&http.Cookie{Name: "xc_session", Value: "parent-domain-token"})
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found when ENABLE_XC_SESSION_SSO=false, got %d", w.Result().StatusCode)
	}
	if loc := w.Header().Get("Location"); loc != "/login" {
		t.Fatalf("expected Location '/login', got %q", loc)
	}

	// 2. /login must NEVER inject X-WEBAUTH-USER even when a valid obs_session cookie is present
	signedToken, err := proxy.signSession(SignedSessionPayload{
		Email: "admin@svc.plus",
		Name:  "admin",
		Role:  "Admin",
		Exp:   time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("failed to sign session: %v", err)
	}

	loginReq := httptest.NewRequest(http.MethodGet, "/verify", nil)
	loginReq.Header.Set("X-Forwarded-Uri", "/login")
	loginReq.AddCookie(&http.Cookie{Name: "obs_session", Value: signedToken})
	lw := httptest.NewRecorder()

	proxy.handleVerify(lw, loginReq)

	if lw.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for /login, got %d", lw.Result().StatusCode)
	}
	if u := lw.Header().Get("X-WEBAUTH-USER"); u != "" {
		t.Fatalf("expected empty X-WEBAUTH-USER on /login, got %q", u)
	}
}
