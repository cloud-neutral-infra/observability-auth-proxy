package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandleHealthz(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-login", "Viewer", 30*time.Second, 10*time.Second)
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
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-login", "Viewer", 30*time.Second, 10*time.Second)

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

func TestHandleVerify_NativeGrafanaSessionPassthrough(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "http://mock-login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/d/system-metrics/overview")
	req.AddCookie(&http.Cookie{Name: "grafana_session", Value: "existing-valid-grafana-session"})
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for native grafana_session cookie, got %d", w.Result().StatusCode)
	}
	if val := w.Header().Get("X-WEBAUTH-USER"); val != "" {
		t.Fatalf("expected empty X-WEBAUTH-USER for native session passthrough, got %q", val)
	}
}

func TestHandleVerify_UnauthenticatedBrowserRedirect(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "https://console.svc.plus/login?redirect=https://observability.svc.plus/", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/d/production-overview")
	req.Header.Set("X-Forwarded-Host", "observability.svc.plus")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", w.Result().StatusCode)
	}
	expectedLocation := "https://console.svc.plus/login?redirect=https://observability.svc.plus/d/production-overview"
	if loc := w.Header().Get("Location"); loc != expectedLocation {
		t.Fatalf("expected Location %q, got %q", expectedLocation, loc)
	}
}

func TestHandleVerify_UnauthenticatedAPIUnauthorized(t *testing.T) {
	proxy := NewAuthProxy("http://mock-accounts", "https://console.svc.plus/login", "Viewer", 30*time.Second, 10*time.Second)

	req := httptest.NewRequest(http.MethodGet, "/verify", nil)
	req.Header.Set("X-Forwarded-Uri", "/api/v1/dashboards")
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()

	proxy.handleVerify(w, req)

	if w.Result().StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", w.Result().StatusCode)
	}
}

func TestHandleVerify_AuthenticatedSession(t *testing.T) {
	// Mock accounts service
	mockAccounts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/session" {
			http.NotFound(w, r)
			return
		}
		cookie, err := r.Cookie("xc_session")
		if err != nil || cookie.Value != "valid-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{
			"user": {
				"id": "usr-123456",
				"email": "lead-engineer@svc.plus",
				"username": "lead-engineer",
				"name": "Lead Engineer",
				"role": "admin",
				"active": true
			}
		}`))
	}))
	defer mockAccounts.Close()

	proxy := NewAuthProxy(mockAccounts.URL, "https://console.svc.plus/login", "Viewer", 30*time.Second, 10*time.Second)

	// First call: Should query upstream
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
	if email := w.Header().Get("X-WEBAUTH-EMAIL"); email != "lead-engineer@svc.plus" {
		t.Errorf("expected X-WEBAUTH-EMAIL 'lead-engineer@svc.plus', got %q", email)
	}
	if role := w.Header().Get("X-WEBAUTH-ROLE"); role != "Admin" {
		t.Errorf("expected X-WEBAUTH-ROLE 'Admin', got %q", role)
	}
	if name := w.Header().Get("X-WEBAUTH-NAME"); name != "Lead Engineer" {
		t.Errorf("expected X-WEBAUTH-NAME 'Lead Engineer', got %q", name)
	}

	// Second call: Should hit in-memory cache directly
	w2 := httptest.NewRecorder()
	proxy.handleVerify(w2, req)
	if w2.Result().StatusCode != http.StatusOK {
		t.Fatalf("cache call: expected 200 OK, got %d", w2.Result().StatusCode)
	}
	if user := w2.Header().Get("X-WEBAUTH-USER"); user != "lead-engineer@svc.plus" {
		t.Errorf("cache call: expected X-WEBAUTH-USER 'lead-engineer@svc.plus', got %q", user)
	}
}
