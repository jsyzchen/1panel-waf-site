package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"1panel-waf-site/internal/store"
)

func TestSanitizeCSVCell(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"},
		{"+1+1", "'+1+1"},
		{"@SUM(1+1)", "'@SUM(1+1)"},
		{"-2+3", "'-2+3"},
		{"-42", "-42"},
		{"/index.php", "/index.php"},
		{"192.0.2.1", "192.0.2.1"},
	}
	for _, tc := range cases {
		if got := sanitizeCSVCell(tc.in); got != tc.want {
			t.Errorf("sanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBasicAuthAndReadOnly(t *testing.T) {
	st := store.Open("")
	st.ReadOnly = true
	h := New(st, Options{AuthUser: "admin", AuthPass: "secret"})

	// /healthz bypasses auth for Docker healthcheck
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz expected 200, got %d", rec.Code)
	}

	// /api/status requires auth
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("/api/status without auth expected 401, got %d", rec.Code)
	}

	// /api/status succeeds with valid basic auth
	req := httptest.NewRequest("GET", "/api/status", nil)
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"read_only":true`) || !strings.Contains(rec.Body.String(), `"tz":`) || !strings.Contains(rec.Body.String(), `"tz_offset":`) {
		t.Fatalf("/api/status with auth unexpected: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Write endpoint returns 403 in read-only mode
	req = httptest.NewRequest("POST", "/api/logs/clear", nil)
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/logs/clear in read-only expected 403, got %d", rec.Code)
	}
}

func TestWebLoginFlow(t *testing.T) {
	st := store.Open("")
	h := New(st, Options{AuthUser: "admin", AuthPass: "secret123", SessionSecret: "fixed-secret"})

	// Unauthenticated browser navigation redirects to /login (no Basic Auth popup)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("GET / without auth expected 302 -> /login, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("expected no WWW-Authenticate header, got %q", rec.Header().Get("WWW-Authenticate"))
	}

	// /login and its static assets are publicly accessible
	for _, p := range []string{"/login", "/login.css", "/login.js"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
	}

	// Wrong password returns 401 without WWW-Authenticate
	rec = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("invalid login expected 401 without WWW-Authenticate, got %d", rec.Code)
	}

	// Valid login issues HttpOnly session cookie
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"secret123","remember":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid login expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	var sess *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			sess = c
			break
		}
	}
	if sess == nil || !sess.HttpOnly || sess.MaxAge != int(sessionTTLRemember.Seconds()) {
		t.Fatalf("expected HttpOnly remember session cookie, got %+v", sess)
	}

	// Authenticated /api/status succeeds with session cookie and returns auth metadata
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/status", nil)
	req.AddCookie(sess)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auth_enabled":true`) || !strings.Contains(rec.Body.String(), `"username":"admin"`) {
		t.Fatalf("GET /api/status with cookie unexpected: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Authenticated GET /login redirects back to /
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/login", nil)
	req.AddCookie(sess)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("authenticated GET /login expected 302 -> /, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Tampered cookie is rejected
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/status", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sess.Value + "x"})
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered cookie expected 401, got %d", rec.Code)
	}

	// Logout clears cookie with MaxAge=-1 and Cache-Control: no-store
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/auth/logout", nil)
	req.AddCookie(sess)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST /api/auth/logout expected 200 with no-store, got %d cache=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	var cleared *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			cleared = c
			break
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("expected cleared session cookie, got %+v", cleared)
	}

	// Browser with cached Basic Auth header (no session cookie) still sees /login and redirects from /
	// so clicking logout cannot get bounced back into the dashboard.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/login", nil)
	req.SetBasicAuth("admin", "secret123")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login with cached Basic Auth only expected 200, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/", nil)
	req.SetBasicAuth("admin", "secret123")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("GET / with Basic Auth only expected 302 -> /login, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Open redirect prevention
	for _, bad := range []string{"//evil.com", "https://evil.com", "/login", "/login?x=1", `\/evil.com`} {
		if got := safeNextURL(bad); got != "/" {
			t.Fatalf("safeNextURL(%q) = %q, want /", bad, got)
		}
	}

	// Rate limit kicks in after repeated failures
	for i := 0; i < loginMaxFailures; i++ {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"bad"}`))
		req.RemoteAddr = "10.0.0.9:5555"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"secret123"}`))
	req.RemoteAddr = "10.0.0.9:5555"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after max failures, got %d", rec.Code)
	}

	// When auth is disabled, /login redirects straight to /
	hNoAuth := New(st)
	rec = httptest.NewRecorder()
	hNoAuth.ServeHTTP(rec, httptest.NewRequest("GET", "/login", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("GET /login without auth enabled expected 302 -> /, got %d", rec.Code)
	}
}

func TestStaticAndDemoEndpoints(t *testing.T) {
	st := store.Open("../../demo/data/db")
	h := New(st)

	// Root serves embedded index.html with updated title
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "1Panel WAF Site") {
		t.Fatalf("GET / unexpected: code=%d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("expected no-cache on /, got %q", rec.Header().Get("Cache-Control"))
	}

	// Assets get public cache header
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/assets/world.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Cache-Control"), "max-age=") {
		t.Fatalf("GET /assets/world.json unexpected: code=%d cache=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	if !st.Ready() {
		t.Skip("demo/data/db not present")
	}

	endpoints := []string{
		"/api/status",
		"/api/overview?days=7&map_days=30",
		"/api/attack-report?start=2026-12-10&end=2026-12-16",
		"/api/filters",
		"/api/logs?page=1&size=20&start=2026-12-10&end=2026-12-16",
		"/api/logs/export",
		"/api/blocks?page=1&size=20&status=blocking",
		"/api/blocks/export",
		"/api/site-logs/sites",
		"/api/site-logs?site=example.com&type=access&lines=50",
		"/api/site-logs?site=example.com&type=error&lines=50",
		"/api/site-logs/download?site=example.com&type=access",
	}
	for _, ep := range endpoints {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", ep, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d: %s", ep, rec.Code, rec.Body.String())
		}
	}

	// Invalid date range returns 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/attack-report?start=2026-12-16&end=2026-12-10", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid date range expected 400, got %d", rec.Code)
	}
}
