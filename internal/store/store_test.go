package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestIPRange(t *testing.T) {
	start, end, err := ipRange("192.168.1.0/24")
	if err != nil || start != "192.168.1.0" || end != "192.168.1.255" {
		t.Fatalf("cidr: %q %q %v", start, end, err)
	}
	start, end, err = ipRange("10.0.0.9")
	if err != nil || start != "10.0.0.9" || end != "10.0.0.9" {
		t.Fatalf("single: %q %q %v", start, end, err)
	}
	start, end, err = ipRange("10.0.0.20-10.0.0.10")
	if err != nil || start != "10.0.0.10" || end != "10.0.0.20" {
		t.Fatalf("range: %q %q %v", start, end, err)
	}
	if _, _, err := ipRange("2001:db8::1"); err == nil {
		t.Fatal("expected error for ipv6")
	}
	if _, _, err := ipRange("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid ip")
	}
}

func TestActionLabel(t *testing.T) {
	cases := map[string]string{
		"deny": "拦截", "block": "拦截", "allow": "允许",
		"observe": "观察", "log": "观察",
		"captcha": "人机验证", "five_seconds": "5秒盾", "": "",
	}
	for in, want := range cases {
		if got := actionLabel(in); got != want {
			t.Errorf("actionLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBlockExpire(t *testing.T) {
	prevTZ := Timezone()
	t.Cleanup(func() { _, _ = SetTimezone(prevTZ) })
	if _, err := SetTimezone(""); err != nil {
		t.Fatalf("SetTimezone default failed: %v", err)
	}
	if Timezone() != DefaultTimezone {
		t.Fatalf("expected default timezone %q, got %q", DefaultTimezone, Timezone())
	}

	future := Now().Add(time.Hour)
	if _, remain, _, _ := blockExpire(future.UnixMilli(), ""); remain <= 0 {
		t.Fatalf("ms timestamp should have positive remain, got %d", remain)
	}
	if _, remain, _, _ := blockExpire(future.Unix(), ""); remain <= 0 {
		t.Fatalf("second timestamp should have positive remain, got %d", remain)
	}
	if _, _, _, display := blockExpire(0, ""); display != "永久" {
		t.Fatalf("zero blocking_time should be permanent, got %q", display)
	}
	if _, remain, _, _ := blockExpire(60, Now().Add(-time.Hour).Format("2006-01-02 15:04:05")); remain >= 0 {
		t.Fatalf("expired duration should have negative remain, got %d", remain)
	}
	// Go time.Time.String() UTC format (previously produced by toString on DATETIME columns)
	// must parse cleanly and convert to default Beijing time (+08:00).
	exp, _, created, display := blockExpire(1800, "2026-12-21 01:56:51 +0000 UTC")
	if created != "2026-12-21 09:56:51" || exp != "2026-12-21 10:26:51" || display != "30 分钟" {
		t.Fatalf("utc string parse mismatch: created=%q exp=%q display=%q", created, exp, display)
	}
	// RFC3339 UTC string converts to configured timezone.
	exp, _, created, display = blockExpire(600, "2026-12-21T01:56:51Z")
	if created != "2026-12-21 09:56:51" || exp != "2026-12-21 10:06:51" || display != "10 分钟" {
		t.Fatalf("rfc3339 utc parse mismatch: created=%q exp=%q display=%q", created, exp, display)
	}
	// Positive blocking_time with unparseable/empty create_date must NEVER display "永久".
	if exp, _, _, display := blockExpire(600, ""); exp != "" || display != "10 分钟" {
		t.Fatalf("positive blocking_time without create_date got exp=%q display=%q, want 10 分钟", exp, display)
	}

	// Custom timezone via SetTimezone (e.g. TZ=Asia/Tokyo -> UTC+9) must take effect.
	if _, err := SetTimezone("Asia/Tokyo"); err != nil {
		t.Fatalf("SetTimezone Asia/Tokyo failed: %v", err)
	}
	exp, _, created, display = blockExpire(1800, "2026-12-21 01:56:51 +0000 UTC")
	if created != "2026-12-21 10:56:51" || exp != "2026-12-21 11:26:51" || display != "30 分钟" {
		t.Fatalf("Asia/Tokyo conversion mismatch: created=%q exp=%q display=%q", created, exp, display)
	}
	// Invalid timezone returns an error and leaves the current timezone unchanged.
	if _, err := SetTimezone("Invalid/Timezone_XYZ"); err == nil {
		t.Fatal("expected error for invalid timezone")
	}
	if Timezone() != "Asia/Tokyo" {
		t.Fatalf("invalid timezone should not overwrite current tz, got %q", Timezone())
	}
}

func TestBlockListDateTimeColumnConfiguredTimezone(t *testing.T) {
	prevTZ := Timezone()
	t.Cleanup(func() { _, _ = SetTimezone(prevTZ) })
	if _, err := SetTimezone(""); err != nil {
		t.Fatalf("SetTimezone default failed: %v", err)
	}

	base := t.TempDir()
	dbRoot := filepath.Join(base, "db")
	execSQL(t, filepath.Join(dbRoot, "waf", "attack_logs.db"),
		`CREATE TABLE attack_logs (id INTEGER PRIMARY KEY, rule_id INTEGER, ip_location_id INTEGER)`,
		`INSERT INTO attack_logs VALUES (1, 1, 1)`)
	execSQL(t, filepath.Join(dbRoot, "waf", "ips.db"),
		`CREATE TABLE ips (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO ips VALUES (1, '180.175.164.207')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "rules.db"),
		`CREATE TABLE rules (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO rules VALUES (1, 'notFoundCount')`)
	execSQL(t, filepath.Join(dbRoot, "global", "location.db"),
		`CREATE TABLE locations (id INTEGER PRIMARY KEY, iso TEXT, country_zh TEXT, country_en TEXT, province_zh TEXT, province_en TEXT, city_zh TEXT, city_en TEXT, longitude REAL, latitude REAL)`,
		`INSERT INTO locations VALUES (1, 'CN', '中国', 'China', '上海', 'Shanghai', '上海', 'Shanghai', 121.47, 31.23)`)

	// Simulate real 1pwaf schema where create_date is DATETIME (UTC, like SQLite CURRENT_TIMESTAMP).
	nowUTC := time.Now().UTC().Truncate(time.Second)
	activeUTC := nowUTC.Add(-5 * time.Minute)
	expiredUTC := nowUTC.Add(-2 * time.Hour)
	execSQL(t, filepath.Join(dbRoot, "waf", "block_ips.db"),
		`CREATE TABLE block_ips (id INTEGER PRIMARY KEY, event_id TEXT, ip_id INTEGER, is_block INTEGER, blocking_time INTEGER, attack_log_id INTEGER, create_date DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO block_ips VALUES (1, 'blk-1', 1, 1, 1800, 1, '`+activeUTC.Format("2006-01-02 15:04:05")+`')`,
		`INSERT INTO block_ips VALUES (2, 'blk-2', 1, 1, 600, 1, '`+expiredUTC.Format("2006-01-02 15:04:05")+`')`)

	st := Open(dbRoot)
	res, err := st.BlockList(BlockQuery{Page: 1, Size: 20})
	if err != nil {
		t.Fatalf("BlockList error: %v", err)
	}
	if len(res.Items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(res.Items))
	}

	// Items are sorted by ID DESC: index 0 is id=2 (expired), index 1 is id=1 (active).
	expired := res.Items[0]
	active := res.Items[1]

	wantActiveTime := activeUTC.In(TimeLocation()).Format("2006-01-02 15:04:05")
	wantActiveExp := activeUTC.Add(30 * time.Minute).In(TimeLocation()).Format("2006-01-02 15:04:05")
	if active.Time != wantActiveTime || active.ExpireAt != wantActiveExp {
		t.Fatalf("active time mismatch: got time=%q exp=%q, want time=%q exp=%q",
			active.Time, active.ExpireAt, wantActiveTime, wantActiveExp)
	}
	if active.Status != "blocking" || active.StatusLabel != "封禁中" || active.BlockingDisplay != "30 分钟" {
		t.Fatalf("active block unexpected: %+v", active)
	}

	wantExpiredTime := expiredUTC.In(TimeLocation()).Format("2006-01-02 15:04:05")
	if expired.Time != wantExpiredTime || expired.Status != "free" || expired.StatusLabel != "已解封" || expired.BlockingDisplay != "10 分钟" {
		t.Fatalf("expired block unexpected: %+v (want time=%q)", expired, wantExpiredTime)
	}

	// Switching TZ to UTC changes display time without changing blocking status.
	if _, err := SetTimezone("UTC"); err != nil {
		t.Fatalf("SetTimezone UTC failed: %v", err)
	}
	resUTC, err := st.BlockList(BlockQuery{Page: 1, Size: 20})
	if err != nil {
		t.Fatalf("BlockList UTC error: %v", err)
	}
	if resUTC.Items[1].Time != activeUTC.Format("2006-01-02 15:04:05") || resUTC.Items[1].Status != "blocking" {
		t.Fatalf("UTC mode unexpected: %+v", resUTC.Items[1])
	}
}

func TestPercent(t *testing.T) {
	if got := percent(1, 3); got != 33.3 {
		t.Fatalf("percent(1,3) = %v", got)
	}
	if got := percent(1, 0); got != 0 {
		t.Fatalf("percent(1,0) = %v", got)
	}
}

func TestDateRangeUnixValidation(t *testing.T) {
	from, to, err := dateRangeUnix("2026-12-10", "2026-12-16")
	if err != nil || to <= from {
		t.Fatalf("valid range failed: %d %d %v", from, to, err)
	}
	if _, _, err := dateRangeUnix("2026-12-16", "2026-12-10"); err == nil {
		t.Fatal("expected error when start > end")
	}
}

func TestInClauseLargeUsesJsonEach(t *testing.T) {
	ids := make([]int64, 600)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	clause, args := inClause("ip_id", ids)
	if len(args) != 1 {
		t.Fatalf("expected 1 arg for json_each, got %d (%s)", len(args), clause)
	}
	// Verify SQLite json_each actually executes properly in modernc.org/sqlite.
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE t (ip_id INTEGER); INSERT INTO t VALUES (1), (599), (999);`); err != nil {
		t.Fatal(err)
	}
	var cnt int
	if err := db.QueryRow("SELECT COUNT(*) FROM t WHERE "+clause, args...).Scan(&cnt); err != nil {
		t.Fatalf("json_each query failed: %v", err)
	}
	if cnt != 2 {
		t.Fatalf("expected 2 matched rows, got %d", cnt)
	}
}

func execSQL(t *testing.T, path string, stmts ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
}

func createTestTree(t *testing.T) *Store {
	t.Helper()
	base := t.TempDir()
	dbRoot := filepath.Join(base, "db")
	rulesDir := filepath.Join(base, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "ipBlack.json"), []byte(`{"rules":[]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "urlWhite.json"), []byte(`{"rules":[]}`), 0644); err != nil {
		t.Fatal(err)
	}

	execSQL(t, filepath.Join(dbRoot, "waf", "websites.db"),
		`CREATE TABLE websites (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO websites VALUES (1, 'example.com')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "hosts.db"),
		`CREATE TABLE hosts (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO hosts VALUES (1, 'example.com')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "ips.db"),
		`CREATE TABLE ips (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO ips VALUES (1, '192.0.2.10'), (2, '198.51.100.20')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "rules.db"),
		`CREATE TABLE rules (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO rules VALUES (1, 'SQL 注入防护')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "rule_types.db"),
		`CREATE TABLE rule_types (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO rule_types VALUES (1, 'SQL 注入')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "match_values.db"),
		`CREATE TABLE match_values (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO match_values VALUES (1, 'union select')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "uris.db"),
		`CREATE TABLE uris (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO uris VALUES (1, '/index.php')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "req_uris.db"),
		`CREATE TABLE req_uris (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO req_uris VALUES (1, '/index.php?id=1+union+select')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "user_agents.db"),
		`CREATE TABLE user_agents (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO user_agents VALUES (1, 'sqlmap/1.7')`)
	execSQL(t, filepath.Join(dbRoot, "global", "default.db"),
		`CREATE TABLE actions (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO actions VALUES (1, 'deny')`,
		`CREATE TABLE methods (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO methods VALUES (1, 'GET')`)
	execSQL(t, filepath.Join(dbRoot, "global", "location.db"),
		`CREATE TABLE locations (id INTEGER PRIMARY KEY, iso TEXT, country_zh TEXT, country_en TEXT, province_zh TEXT, province_en TEXT, city_zh TEXT, city_en TEXT, longitude REAL, latitude REAL)`,
		`INSERT INTO locations VALUES (1, 'CN', '中国', 'China', '广东省', 'Guangdong', '广州市', 'Guangzhou', 113.27, 23.13)`)

	now := Now()
	today := now.Format("2006-01-02")
	execSQL(t, filepath.Join(dbRoot, "waf", "waf_stat.db"),
		`CREATE TABLE waf_stat (id INTEGER PRIMARY KEY, day TEXT, req_count INTEGER, attack_count INTEGER, count4xx INTEGER, count5xx INTEGER)`,
		`INSERT INTO waf_stat VALUES (1, '`+today+`', 1000, 2, 15, 1)`)

	ts := strconv.FormatInt(now.Unix(), 10)
	execSQL(t, filepath.Join(dbRoot, "waf", "attack_logs.db"),
		`CREATE TABLE attack_logs (id INTEGER PRIMARY KEY, event_id TEXT, website_id INTEGER, ip_id INTEGER, host_id INTEGER, rule_id INTEGER, rule_type_id INTEGER, match_value_id INTEGER, nginx_log_id INTEGER, action_id INTEGER, uri_id INTEGER, req_uri_id INTEGER, ip_location_id INTEGER, is_block INTEGER, is_attack INTEGER, iso_id INTEGER, localtime TEXT, time INTEGER)`,
		`INSERT INTO attack_logs VALUES (1, 'ev-1', 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, '`+now.Format("2006-01-02 15:04:05")+`', `+ts+`)`)
	execSQL(t, filepath.Join(dbRoot, "waf", "nginx_logs.db"),
		`CREATE TABLE nginx_logs (id INTEGER PRIMARY KEY, event_id TEXT, method_id INTEGER, ua_id INTEGER, remote_port INTEGER, status_code INTEGER, nginx_log TEXT)`,
		`INSERT INTO nginx_logs VALUES (1, 'ev-1', 1, 1, 54321, 403, 'raw nginx line')`)

	// Insert 250 block rows to verify BlockExport does NOT truncate at 200.
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dbRoot, "waf", "block_ips.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE block_ips (id INTEGER PRIMARY KEY, event_id TEXT, ip_id INTEGER, is_block INTEGER, blocking_time INTEGER, attack_log_id INTEGER, create_date TEXT)`); err != nil {
		t.Fatal(err)
	}
	cd := now.Format("2006-01-02 15:04:05")
	for i := 1; i <= 250; i++ {
		if _, err := db.Exec(`INSERT INTO block_ips VALUES (?, ?, 1, 1, 3600, 1, ?)`, i, "blk-"+strconv.Itoa(i), cd); err != nil {
			t.Fatal(err)
		}
	}

	return Open(dbRoot)
}

func TestStoreEndToEndAndExports(t *testing.T) {
	st := createTestTree(t)
	if !st.Ready() {
		t.Fatal("expected store to be ready")
	}

	ov := st.Overview(7, 30)
	if ov.Today.ReqCount != 1000 || ov.TotalLogs != 1 || len(ov.Map.World) != 1 || len(ov.Map.China) != 1 {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	today := Now().Format("2006-01-02")
	rep, err := st.AttackReport(today, today)
	if err != nil || rep.Total != 1 || len(rep.IP) != 1 || rep.IP[0].Name != "192.0.2.10" {
		t.Fatalf("unexpected attack report: %+v err=%v", rep, err)
	}

	logs, err := st.LogList(LogQuery{Page: 1, Size: 20, Start: today, End: today})
	if err != nil || logs.Total != 1 || len(logs.Items) != 1 || logs.Items[0].Method != "GET" {
		t.Fatalf("unexpected logs: %+v err=%v", logs, err)
	}

	// Verify BlockExport exports all 250 rows (+1 header = 251), not clamped to 200.
	rows, err := st.BlockExport(BlockQuery{})
	if err != nil {
		t.Fatalf("BlockExport error: %v", err)
	}
	if len(rows) != 251 {
		t.Fatalf("expected 251 CSV rows (1 header + 250 data), got %d", len(rows))
	}

	// Verify AddBlacklist distinguishes single IP vs /24 range with same start IP.
	r1, err := st.AddBlacklist("ip", []string{"192.0.2.0"})
	if err != nil || r1.Added != 1 {
		t.Fatalf("add single ip failed: %+v err=%v", r1, err)
	}
	r2, err := st.AddBlacklist("ip_range", []string{"192.0.2.0/24"})
	if err != nil || r2.Added != 1 {
		t.Fatalf("add /24 range with same start should NOT be skipped: %+v err=%v", r2, err)
	}
	raw, err := os.ReadFile(r2.File)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Rules) != 2 {
		t.Fatalf("expected 2 rules in ipBlack.json, got %d err=%v", len(doc.Rules), err)
	}

	// Verify ReadOnly blocks mutations.
	st.ReadOnly = true
	if _, err := st.AddBlacklist("ip", []string{"1.1.1.1"}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly for AddBlacklist, got %v", err)
	}
	if _, _, err := st.ClearLogs(); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly for ClearLogs, got %v", err)
	}
	if _, err := st.BlockRemove([]int64{1}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly for BlockRemove, got %v", err)
	}
	if _, err := st.BlockClear(); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly for BlockClear, got %v", err)
	}
}

func TestSiteLogs(t *testing.T) {
	sitesDir := t.TempDir()
	logDir := filepath.Join(sitesDir, "example.com", "log")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		t.Fatal(err)
	}
	accContent := "line1 GET /a 200\nline2 POST /login 403\nline3 GET /b 200\nline4 GET /login 500\n"
	errContent := "2026/12/16 15:00:00 [error] 1#0: failed upstream\n2026/12/16 15:05:00 [warn] 1#0: slow response\n"
	if err := os.WriteFile(filepath.Join(logDir, "access.log"), []byte(accContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "error.log"), []byte(errContent), 0644); err != nil {
		t.Fatal(err)
	}

	st := Open("")
	st.SitesDir = sitesDir

	list := st.SiteLogSites()
	if !list.Ready || len(list.Sites) != 1 || !list.Sites[0].HasAccess || !list.Sites[0].HasError {
		t.Fatalf("unexpected site list: %+v", list)
	}

	// Default desc order (newest first) + limit
	res, err := st.ReadSiteLog(SiteLogQuery{Site: "example.com", Type: "access", Lines: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 2 || res.Lines[0] != "line4 GET /login 500" || res.Lines[1] != "line3 GET /b 200" || !res.Truncated {
		t.Fatalf("unexpected desc tail: %+v", res)
	}

	// Keyword filter + asc order
	res, err = st.ReadSiteLog(SiteLogQuery{Site: "example.com", Type: "access", Lines: 10, Keyword: "LOGIN", Order: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 2 || res.Lines[0] != "line2 POST /login 403" || res.Lines[1] != "line4 GET /login 500" {
		t.Fatalf("unexpected filtered asc tail: %+v", res)
	}

	// Error log
	res, err = st.ReadSiteLog(SiteLogQuery{Site: "example.com", Type: "error", Lines: 10})
	if err != nil || len(res.Lines) != 2 {
		t.Fatalf("unexpected error log: %+v err=%v", res, err)
	}

	// Path traversal & invalid type rejection
	if _, err := st.ReadSiteLog(SiteLogQuery{Site: "../etc", Type: "access"}); err == nil {
		t.Fatal("expected error for path traversal")
	}
	if _, err := st.ReadSiteLog(SiteLogQuery{Site: "example.com", Type: "other"}); err == nil {
		t.Fatal("expected error for unsupported log type")
	}

	// ReadOnly blocks ClearSiteLog
	st.ReadOnly = true
	if err := st.ClearSiteLog("example.com", "access"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly, got %v", err)
	}

	// Truncate works when writable
	st.ReadOnly = false
	if err := st.ClearSiteLog("example.com", "access"); err != nil {
		t.Fatalf("ClearSiteLog failed: %v", err)
	}
	res, err = st.ReadSiteLog(SiteLogQuery{Site: "example.com", Type: "access"})
	if err != nil || !res.Exists || res.Size != 0 || len(res.Lines) != 0 {
		t.Fatalf("expected empty existing file after truncate, got %+v err=%v", res, err)
	}
}

func TestFlatLayoutFallbackAndExactFilters(t *testing.T) {
	base := t.TempDir()
	rulesDir := filepath.Join(base, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Pre-populate with a real 1pwaf 2.x ipBlack entry to verify deduplication.
	existing := `{"rules":[{"name":"existing-uuid","state":"on","type":"ipv4","ipv4":"10.0.0.1","ipv6":"","ipStart":"","ipEnd":"","ipGroup":"","description":"manual"}]}`
	if err := os.WriteFile(filepath.Join(rulesDir, "ipBlack.json"), []byte(existing), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "urlWhite.json"), []byte(`{"rules":[]}`), 0644); err != nil {
		t.Fatal(err)
	}

	// Flat layout: <base>/waf/*.db directly, NO db/ subdir and NO global/ dir.
	execSQL(t, filepath.Join(base, "waf", "websites.db"),
		`CREATE TABLE websites (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO websites VALUES (1, 'www.example.com')`)
	execSQL(t, filepath.Join(base, "waf", "hosts.db"),
		`CREATE TABLE hosts (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO hosts VALUES (1, 'www.example.com')`)
	execSQL(t, filepath.Join(base, "waf", "ips.db"),
		`CREATE TABLE ips (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO ips VALUES (1, '10.0.0.1'), (2, '10.0.0.10')`)
	execSQL(t, filepath.Join(base, "waf", "rules.db"),
		`CREATE TABLE rules (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO rules VALUES (1, 'defaultUrlBlack')`)
	execSQL(t, filepath.Join(base, "waf", "rule_types.db"),
		`CREATE TABLE rule_types (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO rule_types VALUES (1, 'dirFilter')`)
	execSQL(t, filepath.Join(base, "waf", "match_values.db"),
		`CREATE TABLE match_values (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO match_values VALUES (1, '/.env')`)
	execSQL(t, filepath.Join(base, "waf", "uris.db"),
		`CREATE TABLE uris (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO uris VALUES (1, '/'), (2, '/.env')`)
	execSQL(t, filepath.Join(base, "waf", "req_uris.db"),
		`CREATE TABLE req_uris (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO req_uris VALUES (1, '/'), (2, '/.env')`)
	execSQL(t, filepath.Join(base, "waf", "user_agents.db"),
		`CREATE TABLE user_agents (id INTEGER PRIMARY KEY, value TEXT)`,
		`INSERT INTO user_agents VALUES (1, 'curl/8.0')`)

	now := Now()
	ts := strconv.FormatInt(now.Unix(), 10)
	// Real 1pwaf 2.x uses action_id=2 for deny and method_id=1/2/5 for GET/POST/HEAD.
	execSQL(t, filepath.Join(base, "waf", "attack_logs.db"),
		`CREATE TABLE attack_logs (id INTEGER PRIMARY KEY, event_id TEXT, website_id INTEGER, ip_id INTEGER, host_id INTEGER, rule_id INTEGER, rule_type_id INTEGER, match_value_id INTEGER, nginx_log_id INTEGER, action_id INTEGER, uri_id INTEGER, req_uri_id INTEGER, ip_location_id INTEGER, is_block INTEGER, is_attack INTEGER, iso_id INTEGER, localtime DATETIME, time REAL)`,
		`INSERT INTO attack_logs VALUES (1, 'e1', 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 0, 0, 1, 0, '2026-12-21 06:00:00', `+ts+`)`,
		`INSERT INTO attack_logs VALUES (2, 'e2', 1, 2, 1, 1, 1, 1, 2, 2, 2, 2, 0, 0, 1, 0, '2026-12-21 06:01:00', `+ts+`)`)
	execSQL(t, filepath.Join(base, "waf", "nginx_logs.db"),
		`CREATE TABLE nginx_logs (id INTEGER PRIMARY KEY, event_id TEXT, method_id INTEGER, ua_id INTEGER, remote_port INTEGER, status_code INTEGER, nginx_log TEXT)`,
		`INSERT INTO nginx_logs VALUES (1, 'e1', 5, 1, 12345, 403, 'HEAD  / HTTP/1.1\nHOST: www.example.com\n')`,
		`INSERT INTO nginx_logs VALUES (2, 'e2', 99, 1, 12346, 403, 'POST  /.env HTTP/1.1\nHOST: www.example.com\n')`)

	// Opening either <base> or <base>/db must resolve to <base>.
	st := Open(filepath.Join(base, "db"))
	if !st.Ready() || st.Root != base {
		t.Fatalf("expected Open(%s/db) to resolve to %s, got root=%q ready=%v", base, base, st.Root, st.Ready())
	}
	if st.HasLocations() {
		t.Fatal("expected HasLocations=false when global/location.db is absent")
	}

	// Overview map reports has_locations=false cleanly.
	ov := st.Overview(7, 30)
	if ov.Map.HasLocations {
		t.Fatalf("expected overview map has_locations=false")
	}

	// Fallback actions & methods work without global/default.db.
	fo := st.FilterOptions()
	if len(fo.Actions) == 0 || fo.ActionLabels["deny"] != "拦截" {
		t.Fatalf("expected fallback actions, got %+v", fo)
	}
	allLogs, err := st.LogList(LogQuery{Page: 1, Size: 20})
	if err != nil || allLogs.Total != 2 {
		t.Fatalf("LogList failed: total=%d err=%v", allLogs.Total, err)
	}
	// id=2 has unknown method_id=99 -> extracted from nginx_log ("POST"); id=1 has method_id=5 -> "HEAD".
	if allLogs.Items[0].Action != "deny" || allLogs.Items[0].ActionLabel != "拦截" || allLogs.Items[0].Method != "POST" {
		t.Fatalf("item[0] fallback mismatch: %+v", allLogs.Items[0])
	}
	if allLogs.Items[1].Method != "HEAD" {
		t.Fatalf("item[1] method fallback mismatch: %+v", allLogs.Items[1])
	}

	// Exact URL "/" matches only 1 row, whereas fuzzy URL "/" matches both.
	exactURL, err := st.LogList(LogQuery{URL: "/", ExactURL: true})
	if err != nil || exactURL.Total != 1 || exactURL.Items[0].URI != "/" {
		t.Fatalf("ExactURL='/' expected 1 row, got total=%d err=%v", exactURL.Total, err)
	}
	fuzzyURL, err := st.LogList(LogQuery{URL: "/", ExactURL: false})
	if err != nil || fuzzyURL.Total != 2 {
		t.Fatalf("fuzzy URL='/' expected 2 rows, got total=%d err=%v", fuzzyURL.Total, err)
	}

	// Exact IP "10.0.0.1" matches only 1 row, whereas fuzzy IP "10.0.0.1" matches both "10.0.0.1" and "10.0.0.10".
	exactIP, err := st.LogList(LogQuery{IP: "10.0.0.1", ExactIP: true})
	if err != nil || exactIP.Total != 1 || exactIP.Items[0].IP != "10.0.0.1" {
		t.Fatalf("ExactIP='10.0.0.1' expected 1 row, got total=%d err=%v", exactIP.Total, err)
	}
	fuzzyIP, err := st.LogList(LogQuery{IP: "10.0.0.1", ExactIP: false})
	if err != nil || fuzzyIP.Total != 2 {
		t.Fatalf("fuzzy IP='10.0.0.1' expected 2 rows, got total=%d err=%v", fuzzyIP.Total, err)
	}

	// AddBlacklist works with flat <base>/rules, deduplicates 1pwaf 2.x ipv4, writes 2.x schema & supports IPv6.
	blRes, err := st.AddBlacklist("ip", []string{"10.0.0.1", "10.0.0.2", "2001:db8::1"})
	if err != nil {
		t.Fatalf("AddBlacklist failed: %v", err)
	}
	if blRes.Skipped != 1 || blRes.Added != 2 || len(blRes.Invalid) != 0 {
		t.Fatalf("unexpected blacklist result: %+v", blRes)
	}
	rngRes, err := st.AddBlacklist("ip_range", []string{"192.0.2.0/24"})
	if err != nil || rngRes.Added != 1 {
		t.Fatalf("AddBlacklist ip_range failed: %+v err=%v", rngRes, err)
	}
	raw, err := os.ReadFile(filepath.Join(rulesDir, "ipBlack.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Rules) != 4 {
		t.Fatalf("expected 4 rules in ipBlack.json, got %d err=%v", len(doc.Rules), err)
	}
	if doc.Rules[1]["type"] != "ipv4" || doc.Rules[1]["ipv4"] != "10.0.0.2" {
		t.Fatalf("unexpected ipv4 rule schema: %+v", doc.Rules[1])
	}
	if doc.Rules[2]["type"] != "ipv6" || doc.Rules[2]["ipv6"] != "2001:db8::1" {
		t.Fatalf("unexpected ipv6 rule schema: %+v", doc.Rules[2])
	}
	if doc.Rules[3]["type"] != "ipArr" || doc.Rules[3]["ipStart"] != "192.0.2.0" || doc.Rules[3]["ipEnd"] != "192.0.2.255" {
		t.Fatalf("unexpected ipArr rule schema: %+v", doc.Rules[3])
	}
}

func TestHumanDuration(t *testing.T) {
	cases := map[int64]string{
		0:    "0 秒",
		45:   "45 秒",
		90:   "1 分 30 秒",
		600:  "10 分钟",
		3600: "1 小时",
		5400: "1 小时 30 分钟",
	}
	for in, want := range cases {
		if got := humanDuration(in); got != want {
			t.Errorf("humanDuration(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestReal8ColLocationSchemaAndSuffixSearch(t *testing.T) {
	base := t.TempDir()
	dbRoot := filepath.Join(base, "db")
	// Real 1pwaf 2.x 8-column location.db schema (no city_zh/city_en, TEXT lon/lat, short province_zh).
	execSQL(t, filepath.Join(dbRoot, "global", "location.db"),
		`CREATE TABLE locations (id INTEGER PRIMARY KEY AUTOINCREMENT, iso TEXT, country_zh TEXT, country_en TEXT, province_zh TEXT, province_en TEXT, longitude TEXT, latitude TEXT)`,
		`INSERT INTO locations VALUES (1, 'CN', '中国', 'China', '上海', 'Shanghai', '121.4737', '31.2304')`,
		`INSERT INTO locations VALUES (2, 'HK', '中国', 'China', '香港', 'Hong Kong', '114.1759', '22.2842')`)
	execSQL(t, filepath.Join(dbRoot, "waf", "attack_logs.db"),
		`CREATE TABLE attack_logs (id INTEGER PRIMARY KEY, event_id TEXT, website_id INTEGER, ip_id INTEGER, host_id INTEGER, rule_id INTEGER, rule_type_id INTEGER, match_value_id INTEGER, nginx_log_id INTEGER, action_id INTEGER, uri_id INTEGER, req_uri_id INTEGER, ip_location_id INTEGER, is_block INTEGER, is_attack INTEGER, iso_id INTEGER, localtime DATETIME, time REAL)`,
		`INSERT INTO attack_logs VALUES (1, 'e1', 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 1, 0, 1, 9, '2026-12-21 06:00:00', `+strconv.FormatInt(Now().Unix(), 10)+`)`)

	st := Open(dbRoot)
	d := st.loadDims("locations")
	if len(d.locs) != 2 || d.locs[1].Longitude != 121.4737 || d.locs[2].ProvinceZH != "香港" {
		t.Fatalf("unexpected 8-col location load: %+v", d.locs)
	}
	// Searching "上海市" matches "上海" stored without suffix.
	res, err := st.LogList(LogQuery{Location: "上海市"})
	if err != nil || res.Total != 1 {
		t.Fatalf("expected Location='上海市' to match '上海', got total=%d err=%v", res.Total, err)
	}
}
