package store

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// BlacklistResult is returned by AddBlacklist.
type BlacklistResult struct {
	Added   int      `json:"added"`
	Skipped int      `json:"skipped"`
	Invalid []string `json:"invalid"`
	File    string   `json:"file"`
}

// rulesDir is <1pwaf/data>/rules — the same directory 1pwaf reads its
// black/white list json from (data/db is the DB root, its parent is data).
func (s *Store) rulesDir() string {
	if s.Root == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.Root), "rules")
}

func ipv4ToInt(s string) (uint32, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return 0, false
	}
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3]), true
}

func intToIPv4(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// ipRange parses "1.2.3.4", "1.2.3.0/24" and "1.2.3.4-1.2.3.20" to [start,end].
func ipRange(val string) (string, string, error) {
	v := strings.TrimSpace(val)
	if v == "" {
		return "", "", fmt.Errorf("IP 不能为空")
	}
	if strings.Contains(v, "/") {
		_, ipnet, err := net.ParseCIDR(v)
		if err != nil {
			return "", "", fmt.Errorf("CIDR 格式不对: %s", v)
		}
		if ipnet.IP.To4() == nil {
			return "", "", fmt.Errorf("暂仅支持 IPv4 CIDR: %s", v)
		}
		start, ok := ipv4ToInt(ipnet.IP.String())
		ones, bits := ipnet.Mask.Size()
		if !ok || bits != 32 {
			return "", "", fmt.Errorf("CIDR 格式不对: %s", v)
		}
		size := uint32(1) << uint(bits-ones)
		return intToIPv4(start), intToIPv4(start + size - 1), nil
	}
	if i := strings.Index(v, "-"); i > 0 {
		s1, e1 := strings.TrimSpace(v[:i]), strings.TrimSpace(v[i+1:])
		a, ok1 := ipv4ToInt(s1)
		b, ok2 := ipv4ToInt(e1)
		if !ok1 || !ok2 {
			return "", "", fmt.Errorf("IP 区间格式不对: %s", v)
		}
		if a > b {
			a, b = b, a
		}
		return intToIPv4(a), intToIPv4(b), nil
	}
	if ip := net.ParseIP(v); ip != nil && ip.To4() == nil {
		return "", "", fmt.Errorf("暂仅支持 IPv4 地址: %s", v)
	}
	n, ok := ipv4ToInt(v)
	if !ok {
		return "", "", fmt.Errorf("IP 格式不对: %s", v)
	}
	return intToIPv4(n), intToIPv4(n), nil
}

func readBWFile(path string) (map[string]any, []any) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return map[string]any{}, []any{}
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return map[string]any{}, []any{}
	}
	rules, _ := doc["rules"].([]any)
	if rules == nil {
		rules = []any{}
	}
	return doc, rules
}

// AddBlacklist appends entries to 1pwaf's rules/*.json black/white list file.
// kind is "ip" (ipBlack.json), "ip_range" (ipBlack.json) or "url" (urlWhite.json).
func (s *Store) AddBlacklist(kind string, values []string) (*BlacklistResult, error) {
	if s.ReadOnly {
		return nil, ErrReadOnly
	}
	res := &BlacklistResult{Invalid: []string{}}
	if !s.Ready() {
		return nil, fmt.Errorf("没找到 1Panel WAF 数据库目录")
	}
	dir := s.rulesDir()
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("没找到 1pwaf rules 目录: %s", dir)
	}

	var fileName string
	switch kind {
	case "ip", "ip_range":
		fileName = "ipBlack.json"
	case "url":
		fileName = "urlWhite.json"
	default:
		return nil, fmt.Errorf("不支持的类型: %s", kind)
	}

	s.rulesMu.Lock()
	defer s.rulesMu.Unlock()

	path := filepath.Join(dir, fileName)
	doc, rules := readBWFile(path)
	seenIP := map[string]bool{}
	seenURL := map[string]bool{}
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok {
			s1, _ := m["start"].(string)
			e1, _ := m["end"].(string)
			if s1 != "" {
				if e1 == "" {
					e1 = s1
				}
				seenIP[s1+"-"+e1] = true
			}
			if rl, _ := m["rule"].(string); rl != "" {
				seenURL[rl] = true
			}
		}
	}

	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		var entry map[string]any
		if kind == "url" {
			if seenURL[v] {
				res.Skipped++
				continue
			}
			entry = map[string]any{"state": "on", "name": "来自 WAF 拦截记录", "type": "dirFilter", "rule": v}
			seenURL[v] = true
		} else {
			start, end, err := ipRange(v)
			if err != nil {
				res.Invalid = append(res.Invalid, v+": "+err.Error())
				continue
			}
			key := start + "-" + end
			if seenIP[key] {
				res.Skipped++
				continue
			}
			entry = map[string]any{"state": "on", "name": "来自 WAF 拦截记录", "type": "ipArr", "start": start, "end": end}
			seenIP[key] = true
		}
		rules = append(rules, entry)
		res.Added++
	}
	if res.Added > 0 {
		doc["rules"] = rules
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		raw = append(raw, '\n')
		// Note: never leave non-.json temp files inside 1pwaf's rules/ directory,
		// because 1pwaf's config.lua parses every file in rules/.
		if err := os.WriteFile(path, raw, 0644); err != nil {
			return nil, err
		}
	}
	res.File = path
	return res, nil
}
