package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"1panel-waf-site/internal/web"
)

const (
	sessionCookieName  = "waf_session"
	sessionTTLDefault  = 24 * time.Hour
	sessionTTLRemember = 7 * 24 * time.Hour
	loginMaxFailures   = 10
	loginFailWindow    = 5 * time.Minute
)

type sessionPayload struct {
	User string `json:"u"`
	Exp  int64  `json:"exp"`
}

type failEntry struct {
	count   int
	resetAt time.Time
}

type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]failEntry
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{entries: make(map[string]failEntry)}
}

func (l *loginLimiter) check(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e, ok := l.entries[ip]
	if !ok || now.After(e.resetAt) {
		return true, 0
	}
	if e.count >= loginMaxFailures {
		return false, time.Until(e.resetAt)
	}
	return true, 0
}

func (l *loginLimiter) recordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.entries) > 1024 {
		for k, v := range l.entries {
			if now.After(v.resetAt) {
				delete(l.entries, k)
			}
		}
	}
	e, ok := l.entries[ip]
	if !ok || now.After(e.resetAt) {
		l.entries[ip] = failEntry{count: 1, resetAt: now.Add(loginFailWindow)}
		return
	}
	e.count++
	l.entries[ip] = e
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

func deriveSessionKey(secret, user, pass string) []byte {
	h := sha256.New()
	if secret != "" {
		h.Write([]byte(secret))
	} else {
		var rnd [32]byte
		_, _ = rand.Read(rnd[:])
		h.Write(rnd[:])
	}
	h.Write([]byte{0})
	h.Write([]byte(user))
	h.Write([]byte{0})
	h.Write([]byte(pass))
	return h.Sum(nil)
}

func (s *Server) authEnabled() bool {
	return s.opts.AuthUser != "" && s.opts.AuthPass != ""
}

func (s *Server) verifyCredentials(user, pass string) bool {
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.opts.AuthUser)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.opts.AuthPass)) == 1
	return uOK && pOK
}

func (s *Server) checkBasicAuth(r *http.Request) bool {
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return s.verifyCredentials(u, p)
}

func (s *Server) signSession(user string, ttl time.Duration) (string, error) {
	payload, err := json.Marshal(sessionPayload{
		User: user,
		Exp:  time.Now().Add(ttl).Unix(),
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.sessionKey)
	mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, nil
}

func (s *Server) checkSessionCookie(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	enc, sigStr, ok := strings.Cut(c.Value, ".")
	if !ok || enc == "" || sigStr == "" {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.sessionKey)
	mac.Write([]byte(enc))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return false
	}
	var p sessionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return false
	}
	if time.Now().Unix() >= p.Exp {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(p.User), []byte(s.opts.AuthUser)) == 1
}

// isWebAuthenticated checks browser page authentication (session cookie only).
// Keeping browser pages on session cookies ensures that browsers with cached
// HTTP Basic Auth credentials from earlier versions can still log out cleanly.
func (s *Server) isWebAuthenticated(r *http.Request) bool {
	if !s.authEnabled() {
		return true
	}
	return s.checkSessionCookie(r)
}

// isAPIAuthenticated checks API authentication (session cookie or HTTP Basic Auth).
func (s *Server) isAPIAuthenticated(r *http.Request) bool {
	if !s.authEnabled() {
		return true
	}
	return s.checkSessionCookie(r) || s.checkBasicAuth(r)
}

func isPublicPath(path string) bool {
	switch path {
	case "/healthz", "/login", "/login.css", "/login.js",
		"/api/auth/login", "/api/auth/logout", "/api/auth/me":
		return true
	default:
		return false
	}
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func safeNextURL(next string) string {
	next = strings.TrimSpace(next)
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\r\n\\") {
		return "/"
	}
	if strings.HasPrefix(next, "/login") {
		return "/"
	}
	return next
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	if !s.authEnabled() || s.isWebAuthenticated(r) {
		http.Redirect(w, r, safeNextURL(r.URL.Query().Get("next")), http.StatusFound)
		return
	}
	data, err := web.ReadFile("login.html")
	if err != nil {
		http.Error(w, "login page not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authEnabled() {
		writeJSON(w, http.StatusOK, map[string]any{
			"auth_enabled":  false,
			"authenticated": true,
			"username":      "",
		})
		return
	}
	authed := s.isAPIAuthenticated(r)
	user := ""
	if authed {
		user = s.opts.AuthUser
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_enabled":  true,
		"authenticated": authed,
		"username":      user,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authEnabled() {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"auth_enabled": false,
		})
		return
	}
	ip := clientIP(r)
	if ok, wait := s.limiter.check(ip); !ok {
		secs := int(wait.Seconds())
		if secs < 1 {
			secs = 1
		}
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("登录失败次数过多，请 %d 秒后再试", secs))
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<14)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数格式错误")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "请输入用户名和密码")
		return
	}
	if !s.verifyCredentials(req.Username, req.Password) {
		s.limiter.recordFailure(ip)
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	s.limiter.reset(ip)
	ttl := sessionTTLDefault
	if req.Remember {
		ttl = sessionTTLRemember
	}
	token, err := s.signSession(s.opts.AuthUser, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建登录会话失败")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"username": s.opts.AuthUser,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
