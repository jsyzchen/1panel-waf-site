package store

import (
	"sort"
	"strings"
)

// DayStat mirrors one waf_stat row (one per day).
type DayStat struct {
	Day         string `json:"day"`
	ReqCount    int64  `json:"req_count"`
	AttackCount int64  `json:"attack_count"`
	Count4xx    int64  `json:"count4xx"`
	Count5xx    int64  `json:"count5xx"`
}

// MapItem is one bucket of the attack map / top-location list.
type MapItem struct {
	Name    string  `json:"name"`
	Label   string  `json:"label"`
	Value   int64   `json:"value"`
	Percent float64 `json:"percent"`
}

type MapData struct {
	HasLocations bool      `json:"has_locations"`
	Total        int64     `json:"total"`
	ChinaTotal   int64     `json:"china_total"`
	World        []MapItem `json:"world"`
	China        []MapItem `json:"china"`
}

type Overview struct {
	Today     DayStat   `json:"today"`
	Trend     []DayStat `json:"trend"`
	Map       MapData   `json:"map"`
	TotalLogs int64     `json:"total_logs"`
}

// loadWafStat reads the whole waf_stat table keyed by YYYY-MM-DD.
func (s *Store) loadWafStat() map[string]DayStat {
	out := map[string]DayStat{}
	if !s.Ready() {
		return out
	}
	db, err := s.sqlDB("waf/waf_stat.db", false)
	if err != nil {
		return out
	}
	defer db.Close()
	rows, err := queryRows(db, "SELECT * FROM waf_stat ORDER BY day")
	if err != nil {
		return out
	}
	for _, r := range rows {
		day := toString(r["day"])
		if len(day) > 10 {
			day = day[:10]
		}
		if day == "" {
			continue
		}
		out[day] = DayStat{
			Day:         day,
			ReqCount:    toInt64(r["req_count"]),
			AttackCount: toInt64(r["attack_count"]),
			Count4xx:    toInt64(r["count4xx"]),
			Count5xx:    toInt64(r["count5xx"]),
		}
	}
	return out
}

// Overview builds the data for the 概览 page: today's KPI, the last `days`
// day trend (filled for missing days) and the attack map for `mapDays` days.
func (s *Store) Overview(days, mapDays int) *Overview {
	if days <= 0 {
		days = 7
	}
	if mapDays <= 0 {
		mapDays = 30
	}
	o := &Overview{Trend: make([]DayStat, 0, days), Map: MapData{World: []MapItem{}, China: []MapItem{}}}
	stats := s.loadWafStat()
	now := Now()
	for i := days - 1; i >= 0; i-- {
		day := now.AddDate(0, 0, -i).Format("2006-01-02")
		ds := stats[day]
		ds.Day = day
		o.Trend = append(o.Trend, ds)
	}
	todayKey := now.Format("2006-01-02")
	if v, ok := stats[todayKey]; ok {
		o.Today = v
	} else {
		o.Today = DayStat{Day: todayKey}
	}
	o.Map = s.OverviewMap(mapDays)
	if s.Ready() {
		if db, err := s.sqlDB("waf/attack_logs.db", false); err == nil {
			if rows, err := queryRows(db, "SELECT COUNT(*) AS c FROM attack_logs"); err == nil && len(rows) > 0 {
				o.TotalLogs = toInt64(rows[0]["c"])
			}
			db.Close()
		}
	}
	return o
}

// OverviewMap aggregates attack_logs by ip_location_id for the last mapDays.
func (s *Store) OverviewMap(mapDays int) MapData {
	md := MapData{World: []MapItem{}, China: []MapItem{}}
	if !s.Ready() {
		return md
	}
	d := s.loadDims("locations")
	md.HasLocations = len(d.locs) > 0
	if !md.HasLocations {
		return md
	}
	db, err := s.sqlDB("waf/attack_logs.db", false)
	if err != nil {
		return md
	}
	defer db.Close()
	since := startOfDay(Now()).AddDate(0, 0, -(mapDays - 1)).Unix()
	rows, err := queryRows(db,
		"SELECT ip_location_id, COUNT(*) AS c FROM attack_logs WHERE time >= ? AND ip_location_id > 0 GROUP BY ip_location_id", since)
	if err != nil {
		return md
	}
	world := map[string]*mapBucket{}
	china := map[string]*mapBucket{}
	var total, chinaTotal int64
	for _, r := range rows {
		c := toInt64(r["c"])
		loc, ok := d.locs[toInt64(r["ip_location_id"])]
		if !ok {
			continue
		}
		wn := strings.TrimSpace(loc.CountryEN)
		if wn == "" {
			wn = strings.TrimSpace(loc.CountryZH)
		}
		wl := strings.TrimSpace(loc.CountryZH)
		if wl == "" {
			wl = wn
		}
		if wn == "" {
			continue
		}
		total += c
		b := world[wn]
		if b == nil {
			b = &mapBucket{name: wn, label: wl}
			world[wn] = b
		}
		b.value += c

		if pn := chinaProvinceName(loc); pn != "" {
			chinaTotal += c
			cb := china[pn]
			if cb == nil {
				cb = &mapBucket{name: pn, label: pn}
				china[pn] = cb
			}
			cb.value += c
		}
	}
	md.Total = total
	md.ChinaTotal = chinaTotal
	md.World = mapBuckets(world, total)
	md.China = mapBuckets(china, chinaTotal)
	return md
}

func chinaProvinceName(loc Location) string {
	iso := strings.ToUpper(strings.TrimSpace(loc.ISO))
	switch iso {
	case "HK":
		return "香港"
	case "MO":
		return "澳门"
	case "TW":
		return "台湾"
	}
	if iso == "CN" || loc.CountryZH == "中国" {
		if pn := strings.TrimSpace(loc.ProvinceZH); pn != "" {
			return pn
		}
		return strings.TrimSpace(loc.ProvinceEN)
	}
	return ""
}

type mapBucket struct {
	name  string
	label string
	value int64
}

func mapBuckets(m map[string]*mapBucket, total int64) []MapItem {
	out := make([]MapItem, 0, len(m))
	for _, b := range m {
		out = append(out, MapItem{Name: b.name, Label: b.label, Value: b.value, Percent: percent(b.value, total)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Value == out[j].Value {
			return out[i].Name < out[j].Name
		}
		return out[i].Value > out[j].Value
	})
	return out
}
