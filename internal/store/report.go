package store

// RankItem is one row of the attack report top lists.
type RankItem struct {
	Name     string  `json:"name"`
	Location string  `json:"location,omitempty"`
	Count    int64   `json:"count"`
	Percent  float64 `json:"percent"`
}

type AttackReport struct {
	Start string     `json:"start"`
	End   string     `json:"end"`
	Total int64      `json:"total"`
	IP    []RankItem `json:"ip"`
	URL   []RankItem `json:"url"`
	Site  []RankItem `json:"site"`
}

// AttackReport implements 「WAF 攻击报表」: top 100 attacking IPs, URLs and
// websites for a date range (both dates inclusive, local time).
func (s *Store) AttackReport(start, end string) (*AttackReport, error) {
	rep := &AttackReport{Start: start, End: end, IP: []RankItem{}, URL: []RankItem{}, Site: []RankItem{}}
	from, to, err := dateRangeUnix(start, end)
	if err != nil {
		return nil, err
	}
	if !s.Ready() {
		return rep, nil
	}
	db, err := s.sqlDB("waf/attack_logs.db", false)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	if err := db.QueryRow("SELECT COUNT(*) FROM attack_logs WHERE time >= ? AND time < ?", from, to).Scan(&rep.Total); err != nil {
		return nil, err
	}
	d := s.loadDims("ips", "uris", "websites", "locations")

	if rows, err := queryRows(db,
		`SELECT ip_id, COUNT(*) AS c, MAX(ip_location_id) AS lid FROM attack_logs
		 WHERE time >= ? AND time < ? AND ip_id IS NOT NULL
		 GROUP BY ip_id ORDER BY c DESC LIMIT 100`, from, to); err == nil {
		for _, r := range rows {
			c := toInt64(r["c"])
			name := d.val("ips", toInt64(r["ip_id"]))
			if name == "" {
				name = "-"
			}
			rep.IP = append(rep.IP, RankItem{
				Name:     name,
				Location: d.locLabelByID(toInt64(r["lid"])),
				Count:    c,
				Percent:  percent(c, rep.Total),
			})
		}
	}

	if rows, err := queryRows(db,
		`SELECT uri_id, COUNT(*) AS c FROM attack_logs
		 WHERE time >= ? AND time < ? AND uri_id IS NOT NULL
		 GROUP BY uri_id ORDER BY c DESC LIMIT 100`, from, to); err == nil {
		for _, r := range rows {
			c := toInt64(r["c"])
			name := d.val("uris", toInt64(r["uri_id"]))
			if name == "" {
				name = "-"
			}
			rep.URL = append(rep.URL, RankItem{
				Name:    name,
				Count:   c,
				Percent: percent(c, rep.Total),
			})
		}
	}

	if rows, err := queryRows(db,
		`SELECT website_id, COUNT(*) AS c FROM attack_logs
		 WHERE time >= ? AND time < ? AND website_id IS NOT NULL
		 GROUP BY website_id ORDER BY c DESC LIMIT 100`, from, to); err == nil {
		for _, r := range rows {
			c := toInt64(r["c"])
			name := d.val("websites", toInt64(r["website_id"]))
			if name == "" {
				name = "-"
			}
			rep.Site = append(rep.Site, RankItem{
				Name:    name,
				Count:   c,
				Percent: percent(c, rep.Total),
			})
		}
	}
	return rep, nil
}
