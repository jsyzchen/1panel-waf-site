package store

import (
	"strconv"
	"strings"
)

type LogQuery struct {
	Page     int
	Size     int
	Website  string
	Rule     string
	RuleType string
	Action   string
	Host     string
	URL      string
	ExactURL bool
	IP       string
	ExactIP  bool
	Location string
	Start    string
	End      string
}

type FilterOptions struct {
	Websites     []string          `json:"websites"`
	Rules        []string          `json:"rules"`
	RuleTypes    []string          `json:"rule_types"`
	Actions      []string          `json:"actions"`
	ActionLabels map[string]string `json:"action_labels"`
}

type LogItem struct {
	ID          int64  `json:"id"`
	EventID     string `json:"event_id"`
	Time        int64  `json:"time"`
	Localtime   string `json:"localtime"`
	IP          string `json:"ip"`
	Website     string `json:"website"`
	Host        string `json:"host"`
	URI         string `json:"uri"`
	ReqURI      string `json:"req_uri"`
	Method      string `json:"method"`
	StatusCode  int64  `json:"status_code"`
	Action      string `json:"action"`
	ActionLabel string `json:"action_label"`
	ExecRule    string `json:"exec_rule"`
	RuleType    string `json:"rule_type"`
	MatchValue  string `json:"match_value"`
	Location    string `json:"location"`
	IsBlock     int64  `json:"is_block"`
	IsAttack    int64  `json:"is_attack"`
	UserAgent   string `json:"user_agent"`
	NginxLog    string `json:"nginx_log"`
	RemotePort  int64  `json:"remote_port"`
}

type LogListResult struct {
	Total int64     `json:"total"`
	Page  int       `json:"page"`
	Size  int       `json:"size"`
	Items []LogItem `json:"items"`
}

func (s *Store) FilterOptions() FilterOptions {
	fo := FilterOptions{
		Websites: []string{}, Rules: []string{}, RuleTypes: []string{},
		Actions: []string{}, ActionLabels: map[string]string{},
	}
	if !s.Ready() {
		return fo
	}
	d := s.loadDims("websites", "rules", "rule_types", "actions")
	fo.Websites = d.valuesSorted("websites")
	fo.Rules = d.valuesSorted("rules")
	fo.RuleTypes = d.valuesSorted("rule_types")
	fo.Actions = d.valuesSorted("actions")
	for _, a := range fo.Actions {
		fo.ActionLabels[a] = actionLabel(a)
	}
	return fo
}

func logWhere(d *dims, q LogQuery) (string, []any, error) {
	conds := []string{"1 = 1"}
	args := []any{}
	add := func(cond string, a ...any) {
		conds = append(conds, cond)
		args = append(args, a...)
	}

	if q.Start != "" || q.End != "" {
		st, en := q.Start, q.End
		if st == "" {
			st = en
		}
		if en == "" {
			en = st
		}
		from, to, err := dateRangeUnix(st, en)
		if err != nil {
			return "", nil, err
		}
		add("time >= ? AND time < ?", from, to)
	}
	if q.Website != "" {
		c, a := inClause("website_id", idsByValue(d.values["websites"], q.Website))
		add(c, a...)
	}
	if q.Rule != "" {
		c, a := inClause("rule_id", idsByValue(d.values["rules"], q.Rule))
		add(c, a...)
	}
	if q.RuleType != "" {
		c, a := inClause("rule_type_id", idsByValue(d.values["rule_types"], q.RuleType))
		add(c, a...)
	}
	if q.Action != "" {
		ids := []int64{}
		for id, v := range d.values["actions"] {
			if strings.EqualFold(v, q.Action) {
				ids = append(ids, id)
			}
		}
		c, a := inClause("action_id", ids)
		add(c, a...)
	}
	if q.Host != "" {
		c, a := inClause("host_id", idsByLike(d.values["hosts"], q.Host))
		add(c, a...)
	}
	if q.URL != "" {
		var uids, ruids []int64
		if q.ExactURL {
			uids = idsByValue(d.values["uris"], q.URL)
			ruids = idsByValue(d.values["req_uris"], q.URL)
		} else {
			uids = idsByLike(d.values["uris"], q.URL)
			ruids = idsByLike(d.values["req_uris"], q.URL)
		}
		parts := []string{}
		a := []any{}
		if len(uids) > 0 {
			c, aa := inClause("uri_id", uids)
			parts = append(parts, c)
			a = append(a, aa...)
		}
		if len(ruids) > 0 {
			c, aa := inClause("req_uri_id", ruids)
			parts = append(parts, c)
			a = append(a, aa...)
		}
		if len(parts) == 0 {
			add("1 = 0")
		} else {
			add("("+strings.Join(parts, " OR ")+")", a...)
		}
	}
	if q.IP != "" {
		var ids []int64
		if q.ExactIP {
			ids = idsByValue(d.values["ips"], strings.TrimSpace(q.IP))
		} else {
			ids = idsByLike(d.values["ips"], q.IP)
		}
		c, a := inClause("ip_id", ids)
		add(c, a...)
	}
	if q.Location != "" {
		low := strings.ToLower(strings.TrimSpace(q.Location))
		alt := trimChinaAdminSuffix(low)
		ids := []int64{}
		for _, l := range d.locAll {
			hay := strings.ToLower(strings.Join([]string{
				l.CountryZH, l.CountryEN, l.ProvinceZH, l.ProvinceEN, l.CityZH, l.CityEN,
			}, " "))
			if strings.Contains(hay, low) || (alt != "" && alt != low && strings.Contains(hay, alt)) {
				ids = append(ids, l.ID)
			}
		}
		c, a := inClause("ip_location_id", ids)
		add(c, a...)
	}
	return strings.Join(conds, " AND "), args, nil
}

func trimChinaAdminSuffix(s string) string {
	for _, suf := range []string{"壮族自治区", "回族自治区", "维吾尔自治区", "特别行政区", "自治区", "省", "市"} {
		if strings.HasSuffix(s, suf) && len(s) > len(suf) {
			return strings.TrimSuffix(s, suf)
		}
	}
	return s
}

func (s *Store) LogList(q LogQuery) (*LogListResult, error) {
	page := q.Page
	if page < 1 {
		page = 1
	}
	size := q.Size
	if size <= 0 {
		size = 20
	}
	if size > 200 {
		size = 200
	}
	res := &LogListResult{Page: page, Size: size, Items: []LogItem{}}
	if !s.Ready() {
		return res, nil
	}
	db, err := s.sqlDB("waf/attack_logs.db", false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	d := s.loadDims()
	where, args, err := logWhere(d, q)
	if err != nil {
		return nil, err
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM attack_logs WHERE "+where, args...).Scan(&res.Total); err != nil {
		return nil, err
	}
	allArgs := append(append([]any{}, args...), size, (page-1)*size)
	rows, err := queryRows(db, "SELECT * FROM attack_logs WHERE "+where+" ORDER BY time DESC, id DESC LIMIT ? OFFSET ?", allArgs...)
	if err != nil {
		return nil, err
	}
	res.Items = s.buildLogItems(d, rows, true)
	return res, nil
}

func extractMethodFromNginxLog(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	line := raw
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = line[:idx]
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	m := strings.ToUpper(fields[0])
	switch m {
	case "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE":
		return m
	default:
		return ""
	}
}

func (s *Store) buildLogItems(d *dims, rows []map[string]any, includeRawLog bool) []LogItem {
	nginxIDs := make([]int64, 0, len(rows))
	for _, r := range rows {
		if id := toInt64(r["nginx_log_id"]); id > 0 {
			nginxIDs = append(nginxIDs, id)
		}
	}
	ngMap := map[int64]map[string]any{}
	if len(nginxIDs) > 0 {
		if ndb, err := s.sqlDB("waf/nginx_logs.db", false); err == nil {
			cols := "id, method_id, ua_id, remote_port, status_code"
			if includeRawLog || len(d.values["methods"]) == 0 {
				cols = "*"
			}
			ngMap = queryRowsByIDBatched(ndb, "nginx_logs", cols, nginxIDs)
			ndb.Close()
		}
	}

	out := make([]LogItem, 0, len(rows))
	for _, r := range rows {
		it := LogItem{
			ID:         toInt64(r["id"]),
			EventID:    toString(r["event_id"]),
			Time:       toInt64(r["time"]),
			Localtime:  toString(r["localtime"]),
			IP:         d.val("ips", toInt64(r["ip_id"])),
			Website:    d.val("websites", toInt64(r["website_id"])),
			Host:       d.val("hosts", toInt64(r["host_id"])),
			URI:        d.val("uris", toInt64(r["uri_id"])),
			ReqURI:     d.val("req_uris", toInt64(r["req_uri_id"])),
			ExecRule:   d.val("rules", toInt64(r["rule_id"])),
			RuleType:   d.val("rule_types", toInt64(r["rule_type_id"])),
			MatchValue: d.val("match_values", toInt64(r["match_value_id"])),
			Location:   d.locLabelByID(toInt64(r["ip_location_id"])),
			IsBlock:    toInt64(r["is_block"]),
			IsAttack:   toInt64(r["is_attack"]),
			UserAgent:  d.val("user_agents", toInt64(r["ua_id"])),
		}
		it.Action = d.val("actions", toInt64(r["action_id"]))
		it.ActionLabel = actionLabel(it.Action)
		if it.Time > 0 {
			it.Localtime = FormatTime(unixTime(it.Time))
		} else if t, ok := parseWafTime(it.Localtime); ok {
			it.Localtime = FormatTime(t)
		}
		if nl := ngMap[toInt64(r["nginx_log_id"])]; nl != nil {
			it.Method = d.val("methods", toInt64(nl["method_id"]))
			it.StatusCode = toInt64(nl["status_code"])
			it.RemotePort = toInt64(nl["remote_port"])
			if includeRawLog {
				it.NginxLog = toString(nl["nginx_log"])
			}
			if it.Method == "" {
				it.Method = extractMethodFromNginxLog(toString(nl["nginx_log"]))
			}
			if it.UserAgent == "" {
				it.UserAgent = d.val("user_agents", toInt64(nl["ua_id"]))
			}
		}
		out = append(out, it)
	}
	return out
}

// LogsExport returns the CSV rows (without BOM) for the current log filter.
func (s *Store) LogsExport(q LogQuery) ([][]string, error) {
	head := []string{"ID", "IP", "域名", "URL", "IP 归属地", "动作", "命中规则", "类型", "匹配值", "状态码", "方法", "时间", "User-Agent"}
	if !s.Ready() {
		return [][]string{head}, nil
	}
	db, err := s.sqlDB("waf/attack_logs.db", false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	d := s.loadDims()
	where, args, err := logWhere(d, q)
	if err != nil {
		return nil, err
	}
	rows, err := queryRows(db, "SELECT * FROM attack_logs WHERE "+where+" ORDER BY time DESC, id DESC LIMIT 50000", args...)
	if err != nil {
		return nil, err
	}
	items := s.buildLogItems(d, rows, false)
	out := make([][]string, 0, len(items)+1)
	out = append(out, head)
	for _, it := range items {
		url := it.ReqURI
		if url == "" {
			url = it.URI
		}
		out = append(out, []string{
			strconv.FormatInt(it.ID, 10), it.IP, it.Host, url, it.Location, it.ActionLabel, it.ExecRule,
			it.RuleType, it.MatchValue, strconv.FormatInt(it.StatusCode, 10), it.Method, it.Localtime, it.UserAgent,
		})
	}
	return out, nil
}

func (s *Store) ClearLogs() (int64, int64, error) {
	if s.ReadOnly {
		return 0, 0, ErrReadOnly
	}
	if !s.Ready() {
		return 0, 0, nil
	}
	var attack, nginx int64
	db, err := s.sqlDB("waf/attack_logs.db", true)
	if err != nil {
		return 0, 0, err
	}
	res, err := db.Exec("DELETE FROM attack_logs")
	db.Close()
	if err != nil {
		return 0, 0, err
	}
	attack, _ = res.RowsAffected()

	if ndb, err := s.sqlDB("waf/nginx_logs.db", true); err == nil {
		if res, err := ndb.Exec("DELETE FROM nginx_logs"); err == nil {
			nginx, _ = res.RowsAffected()
		}
		ndb.Close()
	}
	return attack, nginx, nil
}
