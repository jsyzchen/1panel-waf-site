package store

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

type BlockQuery struct {
	Page   int
	Size   int
	KW     string
	Status string
}

type BlockItem struct {
	ID              int64  `json:"id"`
	EventID         string `json:"event_id"`
	IP              string `json:"ip"`
	Time            string `json:"time"`
	Status          string `json:"status"`
	StatusLabel     string `json:"status_label"`
	BlockingTime    int64  `json:"blocking_time"`
	BlockingDisplay string `json:"blocking_display"`
	ExpireAt        string `json:"expire_at"`
	Remain          int64  `json:"remain"`
	Location        string `json:"location"`
	Rule            string `json:"rule"`
	AttackLogID     int64  `json:"attack_log_id"`
}

type BlockListResult struct {
	Total    int         `json:"total"`
	Page     int         `json:"page"`
	Size     int         `json:"size"`
	Blocking int         `json:"blocking"`
	All      int         `json:"all"`
	Items    []BlockItem `json:"items"`
}

var (
	wafTimeWithZoneLayouts = []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05 -0700 MST",
		"2006-01-02 15:04:05.999999999 -0700",
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05Z07:00",
	}
	wafTimeLocalLayouts = []string{
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
	}
)

// parseWafTime accepts the formats sqlite drivers produce for create_date and
// converts timezone-aware timestamps to the configured display timezone.
func parseWafTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	loc := TimeLocation()
	for _, layout := range wafTimeWithZoneLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.In(loc), true
		}
	}
	for _, layout := range wafTimeLocalLayouts {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// blockExpire normalises the various blocking_time meanings seen in the wild:
// ms timestamp, second timestamp, or a duration (seconds) based on create_date.
func blockExpire(v int64, createDate string) (expireAt string, remain int64, created string, display string) {
	loc := TimeLocation()
	now := Now()
	createdAt, ok := parseWafTime(createDate)
	created = createDate
	if ok {
		created = FormatTime(createdAt)
	}
	switch {
	case v > 1_000_000_000_000:
		t := time.UnixMilli(v).In(loc)
		ts := FormatTime(t)
		return ts, int64(t.Sub(now).Seconds()), created, ts
	case v > 1_000_000_000:
		t := time.Unix(v, 0).In(loc)
		ts := FormatTime(t)
		return ts, int64(t.Sub(now).Seconds()), created, ts
	case v > 0 && ok:
		end := createdAt.Add(time.Duration(v) * time.Second).In(loc)
		return FormatTime(end), int64(end.Sub(now).Seconds()), created, humanDuration(v)
	case v > 0:
		return "", 0, created, humanDuration(v)
	}
	return "", 0, created, "永久"
}

func humanDuration(sec int64) string {
	if sec <= 0 {
		return "0 秒"
	}
	if sec%3600 == 0 {
		return strconv.FormatInt(sec/3600, 10) + " 小时"
	}
	if sec > 3600 {
		h := sec / 3600
		m := (sec % 3600) / 60
		if m > 0 {
			return strconv.FormatInt(h, 10) + " 小时 " + strconv.FormatInt(m, 10) + " 分钟"
		}
		return strconv.FormatInt(h, 10) + " 小时"
	}
	if sec%60 == 0 {
		return strconv.FormatInt(sec/60, 10) + " 分钟"
	}
	if sec > 60 {
		m := sec / 60
		s := sec % 60
		return strconv.FormatInt(m, 10) + " 分 " + strconv.FormatInt(s, 10) + " 秒"
	}
	return strconv.FormatInt(sec, 10) + " 秒"
}

func (s *Store) blockRows() ([]map[string]any, *dims, error) {
	db, err := s.sqlDB("waf/block_ips.db", false)
	if err != nil {
		return nil, nil, err
	}
	defer db.Close()
	rows, err := queryRows(db, "SELECT * FROM block_ips ORDER BY id DESC LIMIT 5000")
	if err != nil {
		return nil, nil, err
	}
	return rows, s.loadDims("ips", "rules", "locations"), nil
}

func (s *Store) BlockList(q BlockQuery) (*BlockListResult, error) {
	return s.blockList(q, 200)
}

func (s *Store) blockList(q BlockQuery, maxSize int) (*BlockListResult, error) {
	page := q.Page
	if page < 1 {
		page = 1
	}
	size := q.Size
	if size <= 0 {
		size = 20
	}
	if maxSize > 0 && size > maxSize {
		size = maxSize
	}
	res := &BlockListResult{Page: page, Size: size, Items: []BlockItem{}}
	if !s.Ready() {
		return res, nil
	}
	rows, d, err := s.blockRows()
	if err != nil {
		// block_ips.db may be missing on older installs: return empty rather than fail
		return res, nil
	}

	all := make([]BlockItem, 0, len(rows))
	blocking := 0
	for _, r := range rows {
		isBlock := toInt64(r["is_block"])
		bt := toInt64(r["blocking_time"])
		cd := toString(r["create_date"])
		expireAt, remain, created, display := blockExpire(bt, cd)
		status := "free"
		if isBlock == 1 {
			if bt <= 0 || remain > 0 {
				status = "blocking"
			}
		}
		statusLabel := "已解封"
		if status == "blocking" {
			statusLabel = "封禁中"
			blocking++
		}
		alID := toInt64(r["attack_log_id"])
		it := BlockItem{
			ID:              toInt64(r["id"]),
			EventID:         toString(r["event_id"]),
			IP:              d.val("ips", toInt64(r["ip_id"])),
			Time:            created,
			Status:          status,
			StatusLabel:     statusLabel,
			BlockingTime:    bt,
			BlockingDisplay: display,
			ExpireAt:        expireAt,
			Remain:          remain,
			AttackLogID:     alID,
		}
		all = append(all, it)
	}

	kw := strings.ToLower(strings.TrimSpace(q.KW))
	filtered := make([]BlockItem, 0, len(all))
	for _, it := range all {
		if kw != "" && !strings.Contains(strings.ToLower(it.IP), kw) {
			continue
		}
		if q.Status != "" && it.Status != q.Status {
			continue
		}
		filtered = append(filtered, it)
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].ID > filtered[j].ID })
	res.Total = len(filtered)
	res.All = len(all)
	res.Blocking = blocking
	off := (page - 1) * size
	if off > len(filtered) {
		off = len(filtered)
	}
	end := off + size
	if end > len(filtered) {
		end = len(filtered)
	}
	pageItems := make([]BlockItem, end-off)
	copy(pageItems, filtered[off:end])

	// Hydrate rule + location from attack_logs ONLY for the items on this page.
	logIDs := make([]int64, 0, len(pageItems))
	for _, it := range pageItems {
		if it.AttackLogID > 0 {
			logIDs = append(logIDs, it.AttackLogID)
		}
	}
	if len(logIDs) > 0 {
		if db, err := s.sqlDB("waf/attack_logs.db", false); err == nil {
			logMap := queryRowsByIDBatched(db, "attack_logs", "id, rule_id, ip_location_id", logIDs)
			db.Close()
			for i := range pageItems {
				if x := logMap[pageItems[i].AttackLogID]; x != nil {
					pageItems[i].Rule = d.val("rules", toInt64(x["rule_id"]))
					pageItems[i].Location = d.locLabelByID(toInt64(x["ip_location_id"]))
				}
			}
		}
	}
	res.Items = pageItems
	return res, nil
}

func (s *Store) BlockRemove(ids []int64) (int64, error) {
	if s.ReadOnly {
		return 0, ErrReadOnly
	}
	if !s.Ready() || len(ids) == 0 {
		return 0, nil
	}
	db, err := s.sqlDB("waf/block_ips.db", true)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	unique := dedupeInt64(ids)
	var removed int64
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
		res, err := tx.Exec("DELETE FROM block_ips WHERE id IN ("+strings.Join(ph, ",")+")", args...)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		removed += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return removed, nil
}

func (s *Store) BlockClear() (int64, error) {
	if s.ReadOnly {
		return 0, ErrReadOnly
	}
	if !s.Ready() {
		return 0, nil
	}
	db, err := s.sqlDB("waf/block_ips.db", true)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	res, err := db.Exec("DELETE FROM block_ips")
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) BlockExport(q BlockQuery) ([][]string, error) {
	head := []string{"ID", "IP", "时间", "状态", "封锁时间", "到期时间", "IP 归属地", "命中规则"}
	q.Page, q.Size = 1, 5000
	res, err := s.blockList(q, 5000)
	if err != nil {
		return nil, err
	}
	out := make([][]string, 0, len(res.Items)+1)
	out = append(out, head)
	for _, it := range res.Items {
		out = append(out, []string{
			strconv.FormatInt(it.ID, 10), it.IP, it.Time, it.StatusLabel,
			it.BlockingDisplay, it.ExpireAt, it.Location, it.Rule,
		})
	}
	return out, nil
}
