package store

import (
	"crypto/rand"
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

// rulesDir locates 1pwaf's rules/ directory for both standard `<data>/db`
// (sibling `<data>/rules`) and flat `<data>` (child `<data>/rules`) layouts.
func (s *Store) rulesDir() string {
	if s.Root == "" {
		return ""
	}
	clean := filepath.Clean(s.Root)
	cands := []string{
		filepath.Join(filepath.Dir(clean), "rules"),
		filepath.Join(clean, "rules"),
	}
	if !strings.EqualFold(filepath.Base(clean), "db") {
		cands[0], cands[1] = cands[1], cands[0]
	}
	for _, c := range cands {
		if isDir(c) {
			return c
		}
	}
	return cands[0]
}

func newRuleUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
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
			// 1pwaf 2.x single IPv4
			if v4, _ := m["ipv4"].(string); strings.TrimSpace(v4) != "" {
				v4 = strings.TrimSpace(v4)
				seenIP[v4+"-"+v4] = true
			}
			// 1pwaf 2.x single IPv6
			if v6, _ := m["ipv6"].(string); strings.TrimSpace(v6) != "" {
				if ip := net.ParseIP(strings.TrimSpace(v6)); ip != nil {
					seenIP["v6:"+ip.String()] = true
				}
			}
			// 1pwaf 2.x IP range (ipStart / ipEnd)
			if s1, _ := m["ipStart"].(string); strings.TrimSpace(s1) != "" {
				s1 = strings.TrimSpace(s1)
				e1, _ := m["ipEnd"].(string)
				e1 = strings.TrimSpace(e1)
				if e1 == "" {
					e1 = s1
				}
				seenIP[s1+"-"+e1] = true
			}
			// Legacy format (start / end)
			if s1, _ := m["start"].(string); strings.TrimSpace(s1) != "" {
				s1 = strings.TrimSpace(s1)
				e1, _ := m["end"].(string)
				e1 = strings.TrimSpace(e1)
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
			entry = map[string]any{
				"name":        newRuleUUID(),
				"state":       "on",
				"type":        "dirFilter",
				"rule":        v,
				"description": "来自 WAF 拦截记录",
			}
			seenURL[v] = true
		} else if kind == "ip" && !strings.ContainsAny(v, "/-") {
			ip := net.ParseIP(v)
			if ip == nil {
				res.Invalid = append(res.Invalid, v+": IP 格式不对: "+v)
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				addr := v4.String()
				key := addr + "-" + addr
				if seenIP[key] {
					res.Skipped++
					continue
				}
				entry = map[string]any{
					"name":        newRuleUUID(),
					"state":       "on",
					"type":        "ipv4",
					"ipv4":        addr,
					"ipv6":        "",
					"ipStart":     "",
					"ipEnd":       "",
					"ipGroup":     "",
					"description": "来自 WAF 拦截记录",
				}
				seenIP[key] = true
			} else {
				addr := ip.String()
				key := "v6:" + addr
				if seenIP[key] {
					res.Skipped++
					continue
				}
				entry = map[string]any{
					"name":        newRuleUUID(),
					"state":       "on",
					"type":        "ipv6",
					"ipv4":        "",
					"ipv6":        addr,
					"ipStart":     "",
					"ipEnd":       "",
					"ipGroup":     "",
					"description": "来自 WAF 拦截记录",
				}
				seenIP[key] = true
			}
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
			if start == end {
				entry = map[string]any{
					"name":        newRuleUUID(),
					"state":       "on",
					"type":        "ipv4",
					"ipv4":        start,
					"ipv6":        "",
					"ipStart":     "",
					"ipEnd":       "",
					"ipGroup":     "",
					"description": "来自 WAF 拦截记录",
				}
			} else {
				entry = map[string]any{
					"name":        newRuleUUID(),
					"state":       "on",
					"type":        "ipArr",
					"ipv4":        "",
					"ipv6":        "",
					"ipStart":     start,
					"ipEnd":       end,
					"ipGroup":     "",
					"description": "来自 WAF 拦截记录",
				}
			}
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
