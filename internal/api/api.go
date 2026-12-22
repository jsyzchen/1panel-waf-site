package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"1panel-waf-site/internal/store"
	"1panel-waf-site/internal/web"
)

// Options configures optional server middleware such as login / HTTP Basic authentication.
type Options struct {
	AuthUser      string
	AuthPass      string
	SessionSecret string
}

type Server struct {
	st         *store.Store
	mux        *http.ServeMux
	opts       Options
	sessionKey []byte
	limiter    *loginLimiter
}

func New(st *store.Store, opts ...Options) http.Handler {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	s := &Server{
		st:         st,
		mux:        http.NewServeMux(),
		opts:       o,
		sessionKey: deriveSessionKey(o.SessionSecret, o.AuthUser, o.AuthPass),
		limiter:    newLoginLimiter(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "same-origin")

	if s.authEnabled() && !isPublicPath(r.URL.Path) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if !s.isAPIAuthenticated(r) {
				w.Header().Set("Cache-Control", "no-store")
				writeError(w, http.StatusUnauthorized, "需要登录认证")
				return
			}
		} else if !s.isWebAuthenticated(r) {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				target := "/login"
				if r.URL.Path != "/" && r.URL.Path != "/index.html" && !strings.HasPrefix(r.URL.Path, "/assets/") {
					target = "/login?next=" + url.QueryEscape(r.URL.RequestURI())
				}
				http.Redirect(w, r, target, http.StatusFound)
			} else {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
			}
			return
		}
	}

	start := time.Now()
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	s.mux.ServeHTTP(sw, r)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		log.Printf("%s %s -> %d (%s)", r.Method, r.URL.RequestURI(), sw.status, time.Since(start).Round(time.Millisecond))
	}
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /login", s.handleLoginPage)
	s.mux.HandleFunc("GET /api/auth/me", s.handleAuthMe)
	s.mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	s.mux.HandleFunc("GET /api/overview", s.handleOverview)
	s.mux.HandleFunc("GET /api/attack-report", s.handleAttackReport)
	s.mux.HandleFunc("GET /api/filters", s.handleFilters)
	s.mux.HandleFunc("GET /api/logs", s.handleLogs)
	s.mux.HandleFunc("GET /api/logs/export", s.handleLogsExport)
	s.mux.HandleFunc("POST /api/logs/clear", s.handleLogsClear)
	s.mux.HandleFunc("POST /api/logs/blacklist", s.handleBlacklist)
	s.mux.HandleFunc("GET /api/blocks", s.handleBlocks)
	s.mux.HandleFunc("GET /api/blocks/export", s.handleBlocksExport)
	s.mux.HandleFunc("POST /api/blocks/unblock", s.handleBlocksUnblock)
	s.mux.HandleFunc("POST /api/blocks/clear", s.handleBlocksClear)
	s.mux.HandleFunc("GET /api/site-logs/sites", s.handleSiteLogSites)
	s.mux.HandleFunc("GET /api/site-logs", s.handleSiteLogs)
	s.mux.HandleFunc("GET /api/site-logs/download", s.handleSiteLogsDownload)
	s.mux.HandleFunc("POST /api/site-logs/clear", s.handleSiteLogsClear)

	fileServer := http.FileServer(http.FS(web.Static))
	s.mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		switch r.URL.Path {
		case "/", "/index.html", "/login.html", "/app.js", "/app.css", "/login.js", "/login.css":
			w.Header().Set("Cache-Control", "no-cache")
		default:
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=86400")
			}
		}
		fileServer.ServeHTTP(w, r)
	}))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrReadOnly) {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeError(w, http.StatusInternalServerError, err.Error())
}

func queryInt(r *http.Request, name string, def int) int {
	if v := r.URL.Query().Get(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	now := store.Now()
	_, offset := now.Zone()
	user := ""
	if s.authEnabled() && s.isAPIAuthenticated(r) {
		user = s.opts.AuthUser
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ready":           s.st.Ready(),
		"locations_ready": s.st.HasLocations(),
		"read_only":       s.st.ReadOnly,
		"db_root":         s.st.Root,
		"sites_ready":     s.st.SitesReady(),
		"sites_dir":       s.st.SitesDir,
		"now":             now.Format("2006-01-02 15:04:05"),
		"tz":              store.Timezone(),
		"tz_offset":       offset,
		"auth_enabled":    s.authEnabled(),
		"username":        user,
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	days := queryInt(r, "days", 7)
	mapDays := queryInt(r, "map_days", 30)
	if days < 1 || days > 90 {
		days = 7
	}
	if mapDays < 1 || mapDays > 365 {
		mapDays = 30
	}
	ov := s.st.Overview(days, mapDays)
	resp := map[string]any{
		"today":      ov.Today,
		"trend":      ov.Trend,
		"map":        ov.Map,
		"total_logs": ov.TotalLogs,
		"ready":      s.st.Ready(),
		"read_only":  s.st.ReadOnly,
		"db_root":    s.st.Root,
	}
	if !s.st.Ready() {
		resp["warning"] = "未找到 1Panel WAF 数据库（1pwaf/data/db），请设置环境变量 WAF_DB_DIR"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAttackReport(w http.ResponseWriter, r *http.Request) {
	today := store.Now().Format("2006-01-02")
	start := r.URL.Query().Get("start")
	end := r.URL.Query().Get("end")
	if start == "" {
		start = today
	}
	if end == "" {
		end = today
	}
	rep, err := s.st.AttackReport(start, end)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleFilters(w http.ResponseWriter, r *http.Request) {
	fo := s.st.FilterOptions()
	writeJSON(w, http.StatusOK, fo)
}

func queryBool(r *http.Request, name string) bool {
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get(name))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func (s *Server) parseLogQuery(r *http.Request) store.LogQuery {
	q := r.URL.Query()
	return store.LogQuery{
		Page:     queryInt(r, "page", 1),
		Size:     queryInt(r, "size", 20),
		Website:  q.Get("website"),
		Rule:     q.Get("rule"),
		RuleType: q.Get("rule_type"),
		Action:   q.Get("action"),
		Host:     q.Get("host"),
		URL:      q.Get("url"),
		ExactURL: queryBool(r, "exact_url"),
		IP:       q.Get("ip"),
		ExactIP:  queryBool(r, "exact_ip"),
		Location: q.Get("location"),
		Start:    q.Get("start"),
		End:      q.Get("end"),
	}
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	res, err := s.st.LogList(s.parseLogQuery(r))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// sanitizeCSVCell guards against spreadsheet formula injection when CSV exports
// are opened in Excel / WPS / Numbers.
func sanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '@', '\t', '\r':
		return "'" + s
	case '-':
		if _, err := strconv.ParseFloat(s, 64); err != nil {
			return "'" + s
		}
	}
	return s
}

func writeCSV(w http.ResponseWriter, filename string, rows [][]string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	_, _ = w.Write([]byte("\xEF\xBB\xBF"))
	cw := csv.NewWriter(w)
	for i, row := range rows {
		if i == 0 {
			_ = cw.Write(row)
			continue
		}
		safe := make([]string, len(row))
		for j, cell := range row {
			safe[j] = sanitizeCSVCell(cell)
		}
		_ = cw.Write(safe)
	}
	cw.Flush()
}

func (s *Server) handleLogsExport(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.LogsExport(s.parseLogQuery(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeCSV(w, "waf-logs-"+store.Now().Format("20060102")+".csv", rows)
}

func (s *Server) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	attack, nginx, err := s.st.ClearLogs()
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": attack, "deleted_nginx": nginx})
}

type blacklistReq struct {
	Kind   string   `json:"kind"`
	Values []string `json:"values"`
}

func (s *Server) handleBlacklist(w http.ResponseWriter, r *http.Request) {
	var req blacklistReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if len(req.Values) == 0 {
		writeError(w, http.StatusBadRequest, "请先选择记录")
		return
	}
	res, err := s.st.AddBlacklist(req.Kind, req.Values)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) parseBlockQuery(r *http.Request) store.BlockQuery {
	return store.BlockQuery{
		Page:   queryInt(r, "page", 1),
		Size:   queryInt(r, "size", 20),
		KW:     r.URL.Query().Get("kw"),
		Status: r.URL.Query().Get("status"),
	}
}

func (s *Server) handleBlocks(w http.ResponseWriter, r *http.Request) {
	res, err := s.st.BlockList(s.parseBlockQuery(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBlocksExport(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.BlockExport(s.parseBlockQuery(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeCSV(w, "waf-blocks-"+store.Now().Format("20060102")+".csv", rows)
}

func (s *Server) handleBlocksUnblock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "请选择要解封的记录")
		return
	}
	n, err := s.st.BlockRemove(req.IDs)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "removed": n,
		"hint": "已从封锁记录中移除。1pwaf 的临时封禁状态缓存在 OpenResty 共享内存里，重启 OpenResty 后才会彻底解除。",
	})
}

func (s *Server) handleBlocksClear(w http.ResponseWriter, r *http.Request) {
	n, err := s.st.BlockClear()
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n})
}

func (s *Server) handleSiteLogSites(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.st.SiteLogSites())
}

func (s *Server) handleSiteLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := s.st.ReadSiteLog(store.SiteLogQuery{
		Site:    q.Get("site"),
		Type:    q.Get("type"),
		Lines:   queryInt(r, "lines", 200),
		Keyword: q.Get("kw"),
		Order:   q.Get("order"),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSiteLogsDownload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	site := strings.TrimSpace(q.Get("site"))
	logType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if logType == "" {
		logType = "access"
	}
	p, err := s.st.SiteLogFilePath(site, logType)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := os.Open(p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filename := site + "-" + logType + ".log"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	http.ServeContent(w, r, filename, st.ModTime(), f)
}

func (s *Server) handleSiteLogsClear(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Site string `json:"site"`
		Type string `json:"type"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if err := s.st.ClearSiteLog(req.Site, req.Type); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
