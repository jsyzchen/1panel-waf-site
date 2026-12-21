// Package store reads the SQLite databases written by 1Panel's bundled
// OpenResty WAF (1pwaf 2.x).
//
// Reference layout (relative to the 1pwaf data db directory, e.g.
// /opt/1panel/apps/openresty/openresty/1pwaf/data/db):
//
//	global/default.db     actions, methods, os, browsers, spiders, iso ...
//	global/location.db    locations
//	global/status_codes.db
//	waf/attack_logs.db    attack_logs (all foreign-key ids, no strings)
//	waf/nginx_logs.db     nginx_logs
//	waf/ips.db            ips(id, value)
//	waf/uris.db           uris(id, value)
//	waf/req_uris.db       req_uris(id, value)
//	waf/hosts.db          hosts(id, value)
//	waf/user_agents.db    user_agents(id, value)
//	waf/rules.db          rules(id, value)
//	waf/rule_types.db     rule_types(id, value)
//	waf/match_values.db   match_values(id, value)
//	waf/websites.db       websites(id, value)
//	waf/waf_stat.db       waf_stat(day, req_count, attack_count, count4xx, count5xx)
//	waf/block_ips.db      block_ips(id, event_id, ip_id, is_block, blocking_time, attack_log_id, create_date)
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	_ "modernc.org/sqlite"
)

// DefaultTimezone is used when TZ is not configured.
const DefaultTimezone = "Asia/Shanghai"

var (
	locMu      sync.RWMutex
	displayLoc = initialLocation()
)

func fallbackDefaultLocation() *time.Location {
	if loc, err := time.LoadLocation(DefaultTimezone); err == nil {
		return loc
	}
	return time.FixedZone(DefaultTimezone, 8*3600)
}

func initialLocation() *time.Location {
	if tz := strings.TrimSpace(os.Getenv("TZ")); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			return loc
		}
	}
	return fallbackDefaultLocation()
}

// SetTimezone configures the timezone used for all web display times and date ranges.
// An empty name selects DefaultTimezone (Asia/Shanghai).
func SetTimezone(name string) (*time.Location, error) {
	tz := strings.TrimSpace(name)
	if tz == "" {
		tz = DefaultTimezone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		if tz == DefaultTimezone {
			loc = time.FixedZone(DefaultTimezone, 8*3600)
		} else {
			return nil, err
		}
	}
	locMu.Lock()
	displayLoc = loc
	locMu.Unlock()
	time.Local = loc
	return loc, nil
}

// TimeLocation returns the currently configured display timezone.
func TimeLocation() *time.Location {
	locMu.RLock()
	loc := displayLoc
	locMu.RUnlock()
	if loc == nil {
		return fallbackDefaultLocation()
	}
	return loc
}

// Timezone returns the name of the currently configured display timezone.
func Timezone() string {
	return TimeLocation().String()
}

// Now returns the current time in the configured display timezone.
func Now() time.Time {
	return time.Now().In(TimeLocation())
}

// FormatTime formats t in the configured display timezone as "2006-01-02 15:04:05".
func FormatTime(t time.Time) string {
	return t.In(TimeLocation()).Format("2006-01-02 15:04:05")
}

// ErrReadOnly is returned when a write operation is attempted in read-only mode.
var ErrReadOnly = errors.New("当前为只读模式，禁止写操作")

const sqlBatchSize = 500

type fileSig struct {
	modUnix int64
	size    int64
	walMod  int64
	walSize int64
}

func statSig(path string) (fileSig, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return fileSig{}, false
	}
	sig := fileSig{
		modUnix: st.ModTime().UnixNano(),
		size:    st.Size(),
	}
	if wst, err := os.Stat(path + "-wal"); err == nil {
		sig.walMod = wst.ModTime().UnixNano()
		sig.walSize = wst.Size()
	}
	return sig, true
}

type kvCacheEntry struct {
	sig  fileSig
	data map[int64]string
}

type locCacheEntry struct {
	path string
	sig  fileSig
	byID map[int64]Location
	all  []Location
}

// Store is a handle to one 1pwaf data/db directory with mtime-validated
// dimension caches, plus an optional OpenResty sites log directory.
type Store struct {
	Root     string
	SitesDir string
	ReadOnly bool

	cacheMu  sync.RWMutex
	kvCache  map[string]kvCacheEntry
	locCache locCacheEntry

	rulesMu sync.Mutex
}

// DetectRoot returns the first WAF db directory it can find. WAF_DB_DIR
// (or the -db flag) always wins.
func DetectRoot() string {
	if v := strings.TrimSpace(os.Getenv("WAF_DB_DIR")); v != "" {
		return resolveWAFDir(v)
	}
	cands := make([]string, 0, 10)
	if m, _ := filepath.Glob("/opt/1panel/apps/openresty/*/1pwaf/data/db"); len(m) > 0 {
		cands = append(cands, m...)
	}
	cands = append(cands,
		"/opt/1panel/apps/openresty/openresty/1pwaf/data/db",
		"/usr/local/openresty/1pwaf/data/db",
		"./data/db",
		"./data",
	)
	for _, c := range cands {
		if IsWAFDir(c) {
			return c
		}
	}
	return ""
}

// resolveWAFDir normalizes a user-supplied WAF directory so both the standard
// `<data>/db` (containing `waf/` and `global/`) and flat `<data>` (containing
// `waf/` directly alongside `rules/`) work seamlessly.
func resolveWAFDir(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	if IsWAFDir(dir) {
		return dir
	}
	if sub := filepath.Join(dir, "db"); IsWAFDir(sub) {
		return sub
	}
	if strings.EqualFold(filepath.Base(filepath.Clean(dir)), "db") {
		if parent := filepath.Dir(filepath.Clean(dir)); parent != dir && IsWAFDir(parent) {
			return parent
		}
	}
	return dir
}

func IsWAFDir(dir string) bool {
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "waf", "attack_logs.db"))
	return err == nil
}

// Open returns a Store for root (auto-detected when empty).
func Open(root string) *Store {
	if strings.TrimSpace(root) == "" {
		root = DetectRoot()
	} else {
		root = resolveWAFDir(root)
	}
	return &Store{
		Root:     root,
		SitesDir: DetectSitesDir(root),
		kvCache:  make(map[string]kvCacheEntry),
	}
}

// Ready reports whether a v2 (1pwaf 2.x) database tree is present.
func (s *Store) Ready() bool { return s != nil && IsWAFDir(s.Root) }

// DataDir returns the 1pwaf data directory (either s.Root itself when waf/ sits
// directly inside data/, or the parent of db/ in the standard layout).
func (s *Store) DataDir() string {
	if s == nil || s.Root == "" {
		return ""
	}
	clean := filepath.Clean(s.Root)
	if strings.EqualFold(filepath.Base(clean), "db") {
		return filepath.Dir(clean)
	}
	if isDir(filepath.Join(clean, "rules")) {
		return clean
	}
	return filepath.Dir(clean)
}

// HasLocations reports whether global/location.db is available for IP geo lookups.
func (s *Store) HasLocations() bool {
	if s == nil || s.Root == "" {
		return false
	}
	return s.locationDBPath() != ""
}

func (s *Store) sqlDB(rel string, write bool) (*sql.DB, error) {
	if s.Root == "" {
		return nil, fmt.Errorf("没找到 1Panel WAF 数据库目录，请用 WAF_DB_DIR 指定 1pwaf/data/db")
	}
	p := filepath.Join(s.Root, filepath.FromSlash(rel))
	if _, err := os.Stat(p); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(p) + "?_pragma=busy_timeout(5000)"
	if !write {
		dsn += "&mode=ro"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// queryRows runs a query and returns rows as case-insensitive column maps.
func queryRows(db *sql.DB, q string, args ...any) ([]map[string]any, error) {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, 16)
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			m[strings.ToLower(c)] = normalizeValue(vals[i])
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func normalizeValue(v any) any {
	switch t := v.(type) {
	case []byte:
		return string(t)
	case nil:
		return nil
	default:
		return v
	}
}

func toString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case []byte:
		return string(t)
	case time.Time:
		return FormatTime(t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

func toInt64(v any) int64 {
	switch t := v.(type) {
	case nil:
		return 0
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n
	case []byte:
		n, _ := strconv.ParseInt(strings.TrimSpace(string(t)), 10, 64)
		return n
	}
	return 0
}

func toFloat64(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int64:
		return float64(t)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f
	}
	return 0
}

// tableExists reports whether name exists in sqlite_master.
func tableExists(db *sql.DB, name string) bool {
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type IN ('table','view')")
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil && strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// readKV loads id -> value from a dimension database. The table is usually
// named after the db file (websites.db -> websites) with standard (id, value)
// columns; if the schema differs we fall back to a generic column scan.
func readKV(path, table string) map[int64]string {
	out := map[int64]string{}
	if _, err := os.Stat(path); err != nil {
		return out
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(5000)&mode=ro")
	if err != nil {
		return out
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	t := table
	if !tableExists(db, t) {
		if rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"); err == nil {
			for rows.Next() {
				var n string
				if rows.Scan(&n) == nil {
					t = n
					break
				}
			}
			rows.Close()
		}
	}
	quoted := `"` + strings.ReplaceAll(t, `"`, `""`) + `"`
	// Fast path: standard 1pwaf dimension table (id, value) without per-row map allocations.
	if rows, err := db.Query("SELECT id, value FROM " + quoted); err == nil {
		defer rows.Close()
		var id sql.NullInt64
		var val sql.NullString
		for rows.Next() {
			if err := rows.Scan(&id, &val); err != nil {
				continue
			}
			if id.Valid && (id.Int64 != 0 || val.String != "") {
				out[id.Int64] = val.String
			}
		}
		return out
	}

	// Fallback path for non-standard column names.
	rows, err := queryRows(db, "SELECT * FROM "+quoted)
	if err != nil {
		return out
	}
	for _, r := range rows {
		var id int64
		if v, ok := r["id"]; ok {
			id = toInt64(v)
		} else if v, ok := r["key"]; ok {
			id = toInt64(v)
		}
		val := ""
		for _, k := range []string{"value", "name", "val", "text"} {
			if v, ok := r[k]; ok && v != nil {
				val = toString(v)
				break
			}
		}
		if id != 0 || val != "" {
			out[id] = val
		}
	}
	return out
}

// Built-in 1pwaf 2.x default dictionaries used ONLY when global/default.db is absent.
// Matches real 1pwaf 2.x global/default.db:
//   - actions: 1=allow, 2=deny, 3=captcha, 4=five_seconds, 5=observe
//   - methods: 1=GET, 2=POST, 3=PUT, 4=DELETE, 5=HEAD, 6=OPTIONS, 7=CONNECT, 8=TRACE, 9=PATCH
var (
	defaultActionsKV = map[int64]string{
		1: "allow",
		2: "deny",
		3: "captcha",
		4: "five_seconds",
		5: "observe",
	}
	defaultMethodsKV = map[int64]string{
		1: "GET",
		2: "POST",
		3: "PUT",
		4: "DELETE",
		5: "HEAD",
		6: "OPTIONS",
		7: "CONNECT",
		8: "TRACE",
		9: "PATCH",
	}
)

func cloneKV(src map[int64]string) map[int64]string {
	dst := make(map[int64]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (s *Store) globalDBPath(file string) string {
	if s == nil || s.Root == "" {
		return ""
	}
	cands := []string{
		filepath.Join(s.Root, "global", file),
		filepath.Join(filepath.Dir(filepath.Clean(s.Root)), "global", file),
		filepath.Join(s.Root, "db", "global", file),
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (s *Store) locationDBPath() string {
	return s.globalDBPath("location.db")
}

// ---- dimension snapshot with mtime cache ----

type Location struct {
	ID         int64
	ISO        string
	CountryZH  string
	CountryEN  string
	ProvinceZH string
	ProvinceEN string
	CityZH     string
	CityEN     string
	Longitude  float64
	Latitude   float64
}

type dims struct {
	values map[string]map[int64]string
	locs   map[int64]Location
	locAll []Location
}

var allDimNames = []string{
	"websites", "hosts", "ips", "rules", "rule_types",
	"match_values", "uris", "req_uris", "user_agents",
	"actions", "methods", "locations",
}

func (s *Store) dimFilePath(name string) (path string, table string) {
	switch name {
	case "actions", "methods":
		if p := s.globalDBPath("default.db"); p != "" {
			return p, name
		}
		return filepath.Join(s.Root, "global", "default.db"), name
	default:
		return filepath.Join(s.Root, "waf", name+".db"), name
	}
}

func (s *Store) loadKVCached(name string) map[int64]string {
	path, table := s.dimFilePath(name)
	sig, ok := statSig(path)
	if !ok {
		switch name {
		case "actions":
			return cloneKV(defaultActionsKV)
		case "methods":
			return cloneKV(defaultMethodsKV)
		default:
			return map[int64]string{}
		}
	}
	cacheKey := path + "#" + table

	s.cacheMu.RLock()
	if s.kvCache != nil {
		if e, hit := s.kvCache[cacheKey]; hit && e.sig == sig {
			s.cacheMu.RUnlock()
			return e.data
		}
	}
	s.cacheMu.RUnlock()

	data := readKV(path, table)
	if len(data) == 0 {
		switch name {
		case "actions":
			data = cloneKV(defaultActionsKV)
		case "methods":
			data = cloneKV(defaultMethodsKV)
		}
	}

	s.cacheMu.Lock()
	if s.kvCache == nil {
		s.kvCache = make(map[string]kvCacheEntry)
	}
	s.kvCache[cacheKey] = kvCacheEntry{sig: sig, data: data}
	s.cacheMu.Unlock()
	return data
}

func (s *Store) loadLocationsCached() (map[int64]Location, []Location) {
	path := s.locationDBPath()
	if path == "" {
		return map[int64]Location{}, []Location{}
	}
	sig, ok := statSig(path)
	if !ok {
		return map[int64]Location{}, []Location{}
	}

	s.cacheMu.RLock()
	if s.locCache.path == path && s.locCache.sig == sig && s.locCache.byID != nil {
		byID, all := s.locCache.byID, s.locCache.all
		s.cacheMu.RUnlock()
		return byID, all
	}
	s.cacheMu.RUnlock()

	byID, all := loadLocations(path)

	s.cacheMu.Lock()
	s.locCache = locCacheEntry{path: path, sig: sig, byID: byID, all: all}
	s.cacheMu.Unlock()
	return byID, all
}

// loadDims loads only the requested dimension tables (or all when names is empty),
// reusing cached maps whenever the underlying SQLite file and WAL haven't changed.
func (s *Store) loadDims(names ...string) *dims {
	if len(names) == 0 {
		names = allDimNames
	}
	d := &dims{
		values: make(map[string]map[int64]string, len(names)),
	}
	for _, n := range names {
		if n == "locations" {
			d.locs, d.locAll = s.loadLocationsCached()
			continue
		}
		d.values[n] = s.loadKVCached(n)
	}
	return d
}

func loadLocations(path string) (map[int64]Location, []Location) {
	byID := map[int64]Location{}
	list := []Location{}
	if _, err := os.Stat(path); err != nil {
		return byID, list
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(5000)&mode=ro")
	if err != nil {
		return byID, list
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if !tableExists(db, "locations") {
		return byID, list
	}
	parseCoord := func(ns sql.NullString) float64 {
		if !ns.Valid || strings.TrimSpace(ns.String) == "" {
			return 0
		}
		f, _ := strconv.ParseFloat(strings.TrimSpace(ns.String), 64)
		return f
	}
	// Fast path 1: 10-column schema (with city_zh/city_en, e.g. demo or extended geo DB).
	if rows, err := db.Query("SELECT id, iso, country_zh, country_en, province_zh, province_en, city_zh, city_en, longitude, latitude FROM locations"); err == nil {
		defer rows.Close()
		var (
			id         sql.NullInt64
			iso        sql.NullString
			countryZH  sql.NullString
			countryEN  sql.NullString
			provinceZH sql.NullString
			provinceEN sql.NullString
			cityZH     sql.NullString
			cityEN     sql.NullString
			lon, lat   sql.NullString
		)
		for rows.Next() {
			if err := rows.Scan(&id, &iso, &countryZH, &countryEN, &provinceZH, &provinceEN, &cityZH, &cityEN, &lon, &lat); err != nil {
				continue
			}
			if !id.Valid || id.Int64 == 0 {
				continue
			}
			l := Location{
				ID:         id.Int64,
				ISO:        iso.String,
				CountryZH:  countryZH.String,
				CountryEN:  countryEN.String,
				ProvinceZH: provinceZH.String,
				ProvinceEN: provinceEN.String,
				CityZH:     cityZH.String,
				CityEN:     cityEN.String,
				Longitude:  parseCoord(lon),
				Latitude:   parseCoord(lat),
			}
			byID[l.ID] = l
			list = append(list, l)
		}
		return byID, list
	}
	// Fast path 2: real 1pwaf 2.x 8-column schema (no city_zh/city_en, TEXT longitude/latitude).
	if rows, err := db.Query("SELECT id, iso, country_zh, country_en, province_zh, province_en, longitude, latitude FROM locations"); err == nil {
		defer rows.Close()
		var (
			id         sql.NullInt64
			iso        sql.NullString
			countryZH  sql.NullString
			countryEN  sql.NullString
			provinceZH sql.NullString
			provinceEN sql.NullString
			lon, lat   sql.NullString
		)
		for rows.Next() {
			if err := rows.Scan(&id, &iso, &countryZH, &countryEN, &provinceZH, &provinceEN, &lon, &lat); err != nil {
				continue
			}
			if !id.Valid || id.Int64 == 0 {
				continue
			}
			l := Location{
				ID:         id.Int64,
				ISO:        iso.String,
				CountryZH:  countryZH.String,
				CountryEN:  countryEN.String,
				ProvinceZH: provinceZH.String,
				ProvinceEN: provinceEN.String,
				Longitude:  parseCoord(lon),
				Latitude:   parseCoord(lat),
			}
			byID[l.ID] = l
			list = append(list, l)
		}
		return byID, list
	}

	rows, err := queryRows(db, "SELECT * FROM locations")
	if err != nil {
		return byID, list
	}
	for _, r := range rows {
		l := Location{
			ID:         toInt64(r["id"]),
			ISO:        toString(r["iso"]),
			CountryZH:  toString(r["country_zh"]),
			CountryEN:  toString(r["country_en"]),
			ProvinceZH: toString(r["province_zh"]),
			ProvinceEN: toString(r["province_en"]),
			CityZH:     toString(r["city_zh"]),
			CityEN:     toString(r["city_en"]),
			Longitude:  toFloat64(r["longitude"]),
			Latitude:   toFloat64(r["latitude"]),
		}
		if l.ID == 0 {
			continue
		}
		byID[l.ID] = l
		list = append(list, l)
	}
	return byID, list
}

func (d *dims) val(name string, id int64) string {
	if m := d.values[name]; m != nil {
		return m[id]
	}
	return ""
}

// valuesSorted returns the distinct dimension values sorted for a <select>.
func (d *dims) valuesSorted(name string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range d.values[name] {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func idsByValue(m map[int64]string, v string) []int64 {
	out := []int64{}
	for id, val := range m {
		if val == v {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func idsByLike(m map[int64]string, sub string) []int64 {
	low := strings.ToLower(strings.TrimSpace(sub))
	out := []int64{}
	if low == "" {
		return out
	}
	for id, val := range m {
		if strings.Contains(strings.ToLower(val), low) {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func dedupeInt64(ids []int64) []int64 {
	if len(ids) <= 1 {
		return ids
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// inClause builds a safe SQL IN predicate. When ids exceeds sqlBatchSize, it uses
// SQLite's built-in json_each(?) so a single bind parameter handles any number of IDs
// without hitting SQLITE_MAX_VARIABLE_NUMBER.
func inClause(col string, ids []int64) (string, []any) {
	if len(ids) == 0 {
		return "1 = 0", nil
	}
	if len(ids) > sqlBatchSize {
		raw, _ := json.Marshal(ids)
		return col + " IN (SELECT value FROM json_each(?))", []any{string(raw)}
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		ph[i] = "?"
		args[i] = id
	}
	return col + " IN (" + strings.Join(ph, ",") + ")", args
}

// queryRowsByIDBatched fetches rows from table matching ids in safe chunks of sqlBatchSize.
func queryRowsByIDBatched(db *sql.DB, table, cols string, ids []int64) map[int64]map[string]any {
	out := map[int64]map[string]any{}
	unique := dedupeInt64(ids)
	if len(unique) == 0 {
		return out
	}
	for start := 0; start < len(unique); start += sqlBatchSize {
		end := start + sqlBatchSize
		if end > len(unique) {
			end = len(unique)
		}
		chunk := unique[start:end]
		ph := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			ph[i] = "?"
			args[i] = id
		}
		rows, err := queryRows(db, "SELECT "+cols+" FROM "+table+" WHERE id IN ("+strings.Join(ph, ",")+")", args...)
		if err != nil {
			continue
		}
		for _, r := range rows {
			out[toInt64(r["id"])] = r
		}
	}
	return out
}

func locLabel(l Location) string {
	parts := []string{}
	if l.CountryZH != "" {
		parts = append(parts, l.CountryZH)
	}
	if l.ProvinceZH != "" && l.ProvinceZH != l.CountryZH {
		parts = append(parts, l.ProvinceZH)
	}
	if len(parts) == 0 {
		return strings.TrimSpace(l.CountryEN + " " + l.ProvinceEN)
	}
	return strings.Join(parts, " ")
}

func (d *dims) locLabelByID(id int64) string {
	if l, ok := d.locs[id]; ok {
		return locLabel(l)
	}
	return ""
}

// actionLabel turns the raw action dimension value into the wording used by
// the 1Panel WAF UI.
func actionLabel(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "deny", "block", "drop", "reject":
		return "拦截"
	case "allow", "pass", "accept":
		return "允许"
	case "observe", "log", "alert", "notice":
		return "观察"
	case "captcha", "challenge", "verify":
		return "人机验证"
	case "five_seconds", "5s", "js_challenge":
		return "5秒盾"
	case "redirect":
		return "跳转"
	}
	if v == "" {
		return ""
	}
	return v
}

func startOfDay(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

func unixTime(ts int64) time.Time {
	loc := TimeLocation()
	if ts > 1_000_000_000_000 {
		return time.UnixMilli(ts).In(loc)
	}
	return time.Unix(ts, 0).In(loc)
}

func dateRangeUnix(start, end string) (int64, int64, error) {
	loc := TimeLocation()
	st, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(start), loc)
	if err != nil {
		return 0, 0, fmt.Errorf("开始日期格式不对: %s", start)
	}
	en, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(end), loc)
	if err != nil {
		return 0, 0, fmt.Errorf("结束日期格式不对: %s", end)
	}
	if en.Before(st) {
		return 0, 0, fmt.Errorf("开始日期不能晚于结束日期")
	}
	return st.Unix(), en.AddDate(0, 0, 1).Unix(), nil
}

func percent(part, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return float64(int64(float64(part)*1000/float64(total)+0.5)) / 10
}
