package store

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxTailLines      = 5000
	defaultTailLines  = 200
	tailChunkBytes    = 64 * 1024
	maxTailScanBytes  = 16 * 1024 * 1024 // scan at most 16MB from EOF for keyword filtering
	maxDirectScanByte = 8 * 1024 * 1024  // scan at most 8MB from EOF without keyword
)

// SiteLogInfo summarizes one website's available log files.
type SiteLogInfo struct {
	Name          string `json:"name"`
	HasAccess     bool   `json:"has_access"`
	HasError      bool   `json:"has_error"`
	AccessSize    int64  `json:"access_size"`
	ErrorSize     int64  `json:"error_size"`
	AccessModTime string `json:"access_mod_time,omitempty"`
	ErrorModTime  string `json:"error_mod_time,omitempty"`
}

// SiteListResult is returned by SiteLogSites.
type SiteListResult struct {
	Ready    bool          `json:"ready"`
	SitesDir string        `json:"sites_dir"`
	Sites    []SiteLogInfo `json:"sites"`
}

// SiteLogQuery controls reading a site's access.log or error.log.
type SiteLogQuery struct {
	Site    string
	Type    string // "access" or "error"
	Lines   int
	Keyword string
	Order   string // "desc" (newest first, default) or "asc" (oldest first)
}

// SiteLogResult is returned by ReadSiteLog.
type SiteLogResult struct {
	Site       string   `json:"site"`
	Type       string   `json:"type"`
	Path       string   `json:"path"`
	Exists     bool     `json:"exists"`
	Size       int64    `json:"size"`
	ModTime    string   `json:"mod_time,omitempty"`
	TotalLines int      `json:"total_lines"`
	Truncated  bool     `json:"truncated"`
	Lines      []string `json:"lines"`
}

// DetectSitesDir locates the 1Panel OpenResty sites directory containing
// `<site>/log/access.log` and `<site>/log/error.log`.
func DetectSitesDir(dbRoot string) string {
	if v := strings.TrimSpace(os.Getenv("WAF_SITES_DIR")); v != "" {
		return v
	}
	cands := make([]string, 0, 10)
	if dbRoot != "" {
		base := dbRoot
		if abs, err := filepath.Abs(dbRoot); err == nil {
			base = abs
		}
		// Standard 1Panel layout: <openresty>/1pwaf/data/db -> <openresty>/www/sites
		openrestyRoot := filepath.Dir(filepath.Dir(filepath.Dir(base)))
		cands = append(cands,
			filepath.Join(openrestyRoot, "www", "sites"),
			filepath.Join(filepath.Dir(base), "sites"),
			filepath.Join(base, "sites"),
		)
	}
	cands = append(cands, "/sites", "/opt/1panel/www/sites")
	if m, _ := filepath.Glob("/opt/1panel/apps/openresty/*/www/sites"); len(m) > 0 {
		cands = append(cands, m...)
	}
	cands = append(cands,
		"/opt/1panel/apps/openresty/openresty/www/sites",
		"/usr/local/openresty/www/sites",
		"./demo/data/sites",
	)
	for _, c := range cands {
		if isDir(c) {
			return c
		}
	}
	return ""
}

func isDir(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// SitesReady reports whether the configured sites directory exists.
func (s *Store) SitesReady() bool {
	return s != nil && isDir(s.SitesDir)
}

func isValidSiteName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\:`+"\x00") {
		return false
	}
	return filepath.Base(name) == name
}

// resolveSiteLogPath validates site and logType against s.SitesDir and returns
// the resolved log file path.
func (s *Store) resolveSiteLogPath(site, logType string) (string, error) {
	if !s.SitesReady() {
		return "", fmt.Errorf("未配置或未找到网站日志目录（请设置环境变量 WAF_SITES_DIR 或挂载 OpenResty www/sites 目录）")
	}
	site = strings.TrimSpace(site)
	if !isValidSiteName(site) {
		return "", fmt.Errorf("非法的网站名称")
	}
	var fileName string
	switch strings.ToLower(strings.TrimSpace(logType)) {
	case "", "access":
		fileName = "access.log"
	case "error":
		fileName = "error.log"
	default:
		return "", fmt.Errorf("不支持的日志类型: %s（仅支持 access / error）", logType)
	}

	siteDir := filepath.Join(s.SitesDir, site)
	if !isDir(siteDir) {
		return "", fmt.Errorf("未找到网站目录: %s", site)
	}
	// Verify siteDir stays strictly inside s.SitesDir
	absRoot, err1 := filepath.Abs(s.SitesDir)
	absSite, err2 := filepath.Abs(siteDir)
	if err1 != nil || err2 != nil || !strings.HasPrefix(absSite, absRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("非法的网站路径")
	}

	// Prefer 1Panel's standard <site>/log/<fileName>; fall back to <site>/<fileName>.
	stdPath := filepath.Join(siteDir, "log", fileName)
	if _, err := os.Stat(stdPath); err == nil {
		return stdPath, nil
	}
	flatPath := filepath.Join(siteDir, fileName)
	if _, err := os.Stat(flatPath); err == nil {
		return flatPath, nil
	}
	// If neither exists yet, return the standard path so caller can report exists=false cleanly.
	if isDir(filepath.Join(siteDir, "log")) {
		return stdPath, nil
	}
	return flatPath, nil
}

// SiteLogFilePath returns the validated file path for downloading a site log.
func (s *Store) SiteLogFilePath(site, logType string) (string, error) {
	p, err := s.resolveSiteLogPath(site, logType)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return "", fmt.Errorf("日志文件不存在")
	}
	return p, nil
}

// SiteLogSites lists all websites under s.SitesDir along with access/error log metadata.
func (s *Store) SiteLogSites() SiteListResult {
	res := SiteListResult{
		Ready:    s.SitesReady(),
		SitesDir: s.SitesDir,
		Sites:    []SiteLogInfo{},
	}
	if !res.Ready {
		return res
	}
	entries, err := os.ReadDir(s.SitesDir)
	if err != nil {
		return res
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !isValidSiteName(name) || !isDir(filepath.Join(s.SitesDir, name)) {
			continue
		}
		info := SiteLogInfo{Name: name}
		if p, err := s.resolveSiteLogPath(name, "access"); err == nil {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				info.HasAccess = true
				info.AccessSize = st.Size()
				info.AccessModTime = FormatTime(st.ModTime())
			}
		}
		if p, err := s.resolveSiteLogPath(name, "error"); err == nil {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				info.HasError = true
				info.ErrorSize = st.Size()
				info.ErrorModTime = FormatTime(st.ModTime())
			}
		}
		res.Sites = append(res.Sites, info)
	}
	sort.Slice(res.Sites, func(i, j int) bool {
		return res.Sites[i].Name < res.Sites[j].Name
	})
	return res
}

// ReadSiteLog tails up to q.Lines matching lines from a site's access.log or error.log.
func (s *Store) ReadSiteLog(q SiteLogQuery) (*SiteLogResult, error) {
	logType := strings.ToLower(strings.TrimSpace(q.Type))
	if logType == "" {
		logType = "access"
	}
	lines := q.Lines
	if lines <= 0 {
		lines = defaultTailLines
	}
	if lines > maxTailLines {
		lines = maxTailLines
	}
	order := strings.ToLower(strings.TrimSpace(q.Order))
	if order != "asc" {
		order = "desc"
	}

	p, err := s.resolveSiteLogPath(q.Site, logType)
	if err != nil {
		return nil, err
	}

	res := &SiteLogResult{
		Site:  strings.TrimSpace(q.Site),
		Type:  logType,
		Path:  p,
		Lines: []string{},
	}

	st, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil
		}
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("日志路径是目录而非文件")
	}
	res.Exists = true
	res.Size = st.Size()
	res.ModTime = FormatTime(st.ModTime())
	if st.Size() == 0 {
		return res, nil
	}

	maxScan := int64(maxDirectScanByte)
	kw := strings.ToLower(strings.TrimSpace(q.Keyword))
	if kw != "" {
		maxScan = int64(maxTailScanBytes)
	}

	matched, truncated, err := tailLinesReverse(p, st.Size(), lines, kw, maxScan)
	if err != nil {
		return nil, err
	}
	// matched is currently newest-first ("desc"); reverse for "asc" (classic tail order).
	if order == "asc" {
		for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
			matched[i], matched[j] = matched[j], matched[i]
		}
	}
	res.Lines = matched
	res.TotalLines = len(matched)
	res.Truncated = truncated
	return res, nil
}

// tailLinesReverse reads from the end of path in 64KB chunks, returning up to
// maxLines lines (newest first) that contain kw (case-insensitive, empty matches all).
func tailLinesReverse(path string, fileSize int64, maxLines int, kw string, maxScan int64) ([]string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	pos := fileSize
	var scanned int64
	var carry []byte
	out := make([]string, 0, min(maxLines, 256))
	truncated := false

	processLine := func(raw []byte) bool {
		// Trim trailing \r for CRLF logs
		raw = bytes.TrimSuffix(raw, []byte{'\r'})
		if len(raw) == 0 {
			return false
		}
		line := string(raw)
		if kw != "" && !strings.Contains(strings.ToLower(line), kw) {
			return false
		}
		out = append(out, line)
		return len(out) >= maxLines
	}

	buf := make([]byte, tailChunkBytes)
	for pos > 0 && len(out) < maxLines {
		if scanned >= maxScan {
			truncated = true
			break
		}
		toRead := int64(len(buf))
		if toRead > pos {
			toRead = pos
		}
		if scanned+toRead > maxScan {
			toRead = maxScan - scanned
		}
		pos -= toRead
		n, err := f.ReadAt(buf[:toRead], pos)
		if err != nil && err != io.EOF {
			return nil, false, err
		}
		scanned += int64(n)

		chunk := buf[:n]
		if len(carry) > 0 {
			combined := make([]byte, len(chunk)+len(carry))
			copy(combined, chunk)
			copy(combined[len(chunk):], carry)
			chunk = combined
			carry = nil
		}

		end := len(chunk)
		for {
			idx := bytes.LastIndexByte(chunk[:end], '\n')
			if idx < 0 {
				carry = append([]byte(nil), chunk[:end]...)
				break
			}
			if processLine(chunk[idx+1 : end]) {
				if idx > 0 || pos > 0 {
					truncated = true
				}
				return out, truncated, nil
			}
			end = idx
		}
	}

	if pos == 0 && len(carry) > 0 && len(out) < maxLines {
		processLine(carry)
	} else if pos > 0 {
		truncated = true
	}
	return out, truncated, nil
}

// ClearSiteLog truncates a site's access.log or error.log in place so OpenResty
// keeps writing to the same file descriptor without requiring a reload.
func (s *Store) ClearSiteLog(site, logType string) error {
	if s.ReadOnly {
		return ErrReadOnly
	}
	p, err := s.resolveSiteLogPath(site, logType)
	if err != nil {
		return err
	}
	st, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("日志路径是目录而非文件")
	}
	return os.Truncate(p, 0)
}
