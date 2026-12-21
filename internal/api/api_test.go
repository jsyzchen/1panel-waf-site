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
