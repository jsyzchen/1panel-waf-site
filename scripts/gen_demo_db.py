#!/usr/bin/env python3
"""Generate a small, realistic 1Panel 1pwaf v2 SQLite database tree for demos.

The layout matches the files read by the 1panel-waf-site backend:

    <out>/db/waf/attack_logs.db   <out>/db/waf/nginx_logs.db
    <out>/db/waf/waf_stat.db      <out>/db/waf/block_ips.db
    <out>/db/waf/<dimension>.db   (websites, hosts, ips, rules, ...)
    <out>/db/global/default.db    (actions, methods)
    <out>/db/global/location.db   (locations)
    <out>/rules/*.json            (1pwaf blacklist/whitelist rule files)
    <out>/sites/<site>/log/       (demo OpenResty access.log & error.log)

Usage: python3 scripts/gen_demo_db.py [--out demo/data] [--date 2026-12-16]
"""

import argparse
import json
import os
import random
import shutil
import sqlite3
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None


# ---- dimensions ------------------------------------------------------------

WEBSITES = [
    "example.com", "www.example.com", "api.example.com",
    "shop.example.com", "admin.example.com",
]

HOSTS = [
    "example.com", "www.example.com", "api.example.com",
    "shop.example.com", "admin.example.com", "cdn.example.com",
]

IPS = [
    "203.0.113.45", "198.51.100.23", "45.83.64.12", "192.0.2.77",
    "203.0.113.90", "198.51.100.7", "45.83.64.200", "203.0.113.150",
    "192.0.2.119", "198.51.100.199", "45.83.64.31", "203.0.113.18",
    "198.51.100.66", "192.0.2.200", "45.83.64.77", "203.0.113.201",
    "198.51.100.44", "192.0.2.5",
]

URIS = [
    "/index.php", "/wp-login.php", "/api/login", "/admin/login",
    "/search", "/api/v1/user", "/upload.php", "/product/detail",
    "/xmlrpc.php", "/api/upload", "/../../etc/passwd", "/login",
    "/admin", "/api/order", "/", "/api/v1/order",
]

REQ_URIS = [
    "/index.php?id=1%20union%20select%201,2,3",
    "/wp-login.php",
    "/api/login?username=admin'--",
    "/admin/login",
    "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "/api/v1/user?id=1%20or%201=1",
    "/upload.php",
    "/product/detail?id=1%20and%20sleep(5)",
    "/xmlrpc.php",
    "/api/upload?file=..%2F..%2Fetc%2Fpasswd",
    "/../../etc/passwd",
    "/login?redirect=javascript:alert(1)",
    "/admin/../../../etc/passwd",
    "/api/order?cmd=cat%20/etc/passwd",
    "/",
    "/api/v1/order?next=http://evil.com",
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
    "sqlmap/1.7.12#stable (https://sqlmap.org)",
    "Mozilla/5.0 (X11; Linux x86_64) curl/8.4.0",
    "python-requests/2.31.0",
    "Nmap Scripting Engine",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
    "Wget/1.21.4",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
]

RULES = [
    "SQL 注入防护", "XSS 攻击防护", "命令注入防护", "扫描器拦截",
    "目录遍历防护", "CC 攻击防护", "文件上传拦截", "暴力破解防护",
]

RULE_TYPES = [
    "SQL 注入", "XSS", "命令注入", "扫描器",
    "目录遍历", "CC 攻击", "文件上传", "暴力破解",
]

MATCH_VALUES = [
    "union select", "<script>alert(1)</script>", "sleep(5)", "sqlmap",
    "../etc/passwd", "cat /etc/passwd", ".php", "admin",
    "or 1=1", "Nmap",
]

ACTIONS = ["deny", "observe", "allow"]
METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]

# id, iso, country_zh, country_en, province_zh, province_en, city_zh, city_en, lon, lat
LOCATIONS = [
    (1, "CN", "中国", "China", "广东省", "Guangdong", "广州市", "Guangzhou", 113.27, 23.13),
    (2, "CN", "中国", "China", "北京市", "Beijing", "北京市", "Beijing", 116.41, 39.90),
    (3, "CN", "中国", "China", "浙江省", "Zhejiang", "杭州市", "Hangzhou", 120.16, 30.29),
    (4, "CN", "中国", "China", "江苏省", "Jiangsu", "南京市", "Nanjing", 118.79, 32.06),
    (5, "CN", "中国", "China", "上海市", "Shanghai", "上海市", "Shanghai", 121.47, 31.23),
    (6, "CN", "中国", "China", "四川省", "Sichuan", "成都市", "Chengdu", 104.06, 30.67),
    (7, "CN", "中国", "China", "山东省", "Shandong", "济南市", "Jinan", 117.00, 36.65),
    (8, "CN", "中国", "China", "福建省", "Fujian", "厦门市", "Xiamen", 118.09, 24.48),
    (9, "US", "美国", "United States", "加利福尼亚州", "California", "洛杉矶", "Los Angeles", -118.24, 34.05),
    (10, "JP", "日本", "Japan", "东京都", "Tokyo", "东京", "Tokyo", 139.69, 35.69),
    (11, "SG", "新加坡", "Singapore", "", "", "新加坡", "Singapore", 103.82, 1.35),
    (12, "RU", "俄罗斯", "Russia", "莫斯科州", "Moscow", "莫斯科", "Moscow", 37.62, 55.75),
    (13, "DE", "德国", "Germany", "柏林州", "Berlin", "柏林", "Berlin", 13.40, 52.52),
    (14, "GB", "英国", "United Kingdom", "英格兰", "England", "伦敦", "London", -0.13, 51.51),
    (15, "FR", "法国", "France", "法兰西岛", "Ile-de-France", "巴黎", "Paris", 2.35, 48.85),
    (16, "NL", "荷兰", "Netherlands", "北荷兰省", "North Holland", "阿姆斯特丹", "Amsterdam", 4.90, 52.37),
    (17, "BR", "巴西", "Brazil", "圣保罗州", "Sao Paulo", "圣保罗", "Sao Paulo", -46.63, -23.55),
    (18, "IN", "印度", "India", "马哈拉施特拉邦", "Maharashtra", "孟买", "Mumbai", 72.88, 19.08),
    (19, "AU", "澳大利亚", "Australia", "新南威尔士州", "New South Wales", "悉尼", "Sydney", 151.21, -33.87),
    (20, "KR", "韩国", "Korea", "首尔特别市", "Seoul", "首尔", "Seoul", 126.98, 37.57),
]

# one scenario = (uri, req_uri, rule, rule_type, match_value)
SCENARIOS = [
    ("/index.php", "/index.php?id=1%20union%20select%201,2,3", "SQL 注入防护", "SQL 注入", "union select"),
    ("/search", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "XSS 攻击防护", "XSS", "<script>alert(1)</script>"),
    ("/api/order", "/api/order?cmd=cat%20/etc/passwd", "命令注入防护", "命令注入", "cat /etc/passwd"),
    ("/xmlrpc.php", "/xmlrpc.php", "扫描器拦截", "扫描器", "sqlmap"),
    ("/../../etc/passwd", "/../../etc/passwd", "目录遍历防护", "目录遍历", "../etc/passwd"),
    ("/api/login", "/api/login?username=admin'--", "暴力破解防护", "暴力破解", "admin"),
    ("/api/upload", "/api/upload?file=..%2F..%2Fetc%2Fpasswd", "文件上传拦截", "文件上传", ".php"),
    ("/", "/", "CC 攻击防护", "CC 攻击", "or 1=1"),
    ("/wp-login.php", "/wp-login.php", "暴力破解防护", "暴力破解", "admin"),
    ("/product/detail", "/product/detail?id=1%20and%20sleep(5)", "命令注入防护", "命令注入", "sleep(5)"),
    ("/admin/login", "/admin/login", "暴力破解防护", "暴力破解", "admin"),
    ("/api/v1/user", "/api/v1/user?id=1%20or%201=1", "SQL 注入防护", "SQL 注入", "or 1=1"),
    ("/login", "/login?redirect=javascript:alert(1)", "XSS 攻击防护", "XSS", "<script>alert(1)</script>"),
    ("/api/v1/order", "/api/v1/order?next=http://evil.com", "XSS 攻击防护", "XSS", "<script>alert(1)</script>"),
    ("/admin", "/admin/../../../etc/passwd", "目录遍历防护", "目录遍历", "../etc/passwd"),
]


def create_kv(path, table, values):
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE IF EXISTS %s" % table)
    conn.execute("CREATE TABLE %s (id INTEGER PRIMARY KEY, value TEXT)" % table)
    conn.executemany("INSERT INTO %s (id, value) VALUES (?, ?)" % table,
                     [(i + 1, v) for i, v in enumerate(values)])
    conn.commit()
    conn.close()
    return {v: i + 1 for i, v in enumerate(values)}


def build_dims(dbdir):
    os.makedirs(os.path.join(dbdir, "waf"), exist_ok=True)
    os.makedirs(os.path.join(dbdir, "global"), exist_ok=True)
    os.makedirs(os.path.join(dbdir, "waf"), exist_ok=True)

    maps = {}
    for name, vals in [
        ("websites", WEBSITES), ("hosts", HOSTS), ("ips", IPS),
        ("rules", RULES), ("rule_types", RULE_TYPES), ("match_values", MATCH_VALUES),
        ("uris", URIS), ("req_uris", REQ_URIS), ("user_agents", USER_AGENTS),
    ]:
        maps[name] = create_kv(os.path.join(dbdir, "waf", name + ".db"), name, vals)

    # global/default.db has actions + methods
    conn = sqlite3.connect(os.path.join(dbdir, "global", "default.db"))
    conn.executescript("""
        DROP TABLE IF EXISTS actions;
        CREATE TABLE actions (id INTEGER PRIMARY KEY, value TEXT);
        DROP TABLE IF EXISTS methods;
        CREATE TABLE methods (id INTEGER PRIMARY KEY, value TEXT);
    """)
    conn.executemany("INSERT INTO actions (id, value) VALUES (?, ?)",
                     [(i + 1, a) for i, a in enumerate(ACTIONS)])
    conn.executemany("INSERT INTO methods (id, value) VALUES (?, ?)",
                     [(i + 1, m) for i, m in enumerate(METHODS)])
    conn.commit()
    conn.close()

    # global/location.db
    conn = sqlite3.connect(os.path.join(dbdir, "global", "location.db"))
    conn.execute("DROP TABLE IF EXISTS locations")
    conn.execute("""CREATE TABLE locations (
        id INTEGER PRIMARY KEY, iso TEXT, country_zh TEXT, country_en TEXT,
        province_zh TEXT, province_en TEXT, city_zh TEXT, city_en TEXT,
        longitude REAL, latitude REAL)""")
    conn.executemany("INSERT INTO locations VALUES (?,?,?,?,?,?,?,?,?,?)", LOCATIONS)
    conn.commit()
    conn.close()

    # global/status_codes.db
    conn = sqlite3.connect(os.path.join(dbdir, "global", "status_codes.db"))
    conn.execute("DROP TABLE IF EXISTS status_codes")
    conn.execute("CREATE TABLE status_codes (id INTEGER PRIMARY KEY, value TEXT)")
    conn.executemany("INSERT INTO status_codes (id, value) VALUES (?, ?)",
                     [(i + 1, s) for i, s in enumerate(["200", "301", "403", "404", "500"])])
    conn.commit()
    conn.close()

    return maps


def write_waf_dbs(dbdir, maps, now):
    """Create attack_logs, nginx_logs, waf_stat and block_ips for the last 7 days."""
    rnd = random.Random(20261216)

    # IP -> location mapping: the six most frequent attackers come from China.
    loc_by_ip = [1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]
    # weights: descending for ip index
    ip_weights = [28, 24, 20, 18, 16, 14, 11, 10, 8, 8, 6, 5, 5, 4, 4, 3, 2, 2]

    days = [now.date() - timedelta(days=i) for i in range(6, -1, -1)]
    day_counts = [18, 26, 31, 24, 42, 55, 38]

    logs = []  # dict rows
    lid = 0

    for di, day in enumerate(days):
        n = day_counts[di]
        for _ in range(n):
            sc = rnd.choice(SCENARIOS)
            ip = rnd.choices(range(len(IPS)), weights=ip_weights, k=1)[0]
            website_i = rnd.randrange(len(WEBSITES))
            host_i = website_i if website_i < len(HOSTS) else 0
            lid += 1
            # last day: use times up to 15:00, previous days full day
            if day == now.date():
                secs = rnd.randrange(0, max(1, now.hour * 3600 + now.minute * 60))
            else:
                secs = rnd.randrange(0, 24 * 3600)
            dt = datetime(day.year, day.month, day.day, tzinfo=now.tzinfo) + timedelta(seconds=secs)
            deny = rnd.random() < 0.88
            action = "deny" if deny else "observe"
            status_code = 403 if deny else 200
            method_i = rnd.choices([0, 1, 2, 3, 4], weights=[55, 38, 3, 2, 2], k=1)[0]
            ua_i = rnd.choice([0, 1, 2, 3, 4, 5, 6, 7])
            logs.append({
                "id": lid,
                "event_id": "waf-%s-%05d" % (dt.strftime("%Y%m%d"), lid),
                "website_id": website_i + 1,
                "ip_id": ip + 1,
                "host_id": host_i + 1,
                "rule_id": maps["rules"][sc[2]],
                "rule_type_id": maps["rule_types"][sc[3]],
                "match_value_id": maps["match_values"][sc[4]],
                "nginx_log_id": lid,
                "action_id": 1 if deny else 2,
                "uri_id": maps["uris"][sc[0]],
                "req_uri_id": maps["req_uris"][sc[1]],
                "ip_location_id": loc_by_ip[ip],
                "is_block": 1 if deny else 0,
                "is_attack": 1,
                "iso_id": 0,
                "localtime": dt.strftime("%Y-%m-%d %H:%M:%S"),
                "time": int(dt.timestamp()),
                "method": METHODS[method_i],
                "status_code": status_code,
                "remote_port": 40000 + rnd.randrange(20000),
                "ua": USER_AGENTS[ua_i],
                "uri": sc[0],
                "req_uri": sc[1],
                "ip": IPS[ip],
                "host": HOSTS[min(host_i, len(HOSTS) - 1)],
            })

    # ---- attack_logs.db ----
    p = os.path.join(dbdir, "waf", "attack_logs.db")
    conn = sqlite3.connect(p)
    conn.executescript("""
        DROP TABLE IF EXISTS attack_logs;
        CREATE TABLE attack_logs (
            id INTEGER PRIMARY KEY,
            event_id TEXT, website_id INTEGER, ip_id INTEGER, host_id INTEGER,
            rule_id INTEGER, rule_type_id INTEGER, match_value_id INTEGER,
            nginx_log_id INTEGER, action_id INTEGER, uri_id INTEGER,
            req_uri_id INTEGER, ip_location_id INTEGER, is_block INTEGER,
            is_attack INTEGER, iso_id INTEGER, localtime TEXT, time INTEGER
        );
    """)
    conn.executemany("""INSERT INTO attack_logs VALUES
        (:id,:event_id,:website_id,:ip_id,:host_id,:rule_id,:rule_type_id,
         :match_value_id,:nginx_log_id,:action_id,:uri_id,:req_uri_id,
         :ip_location_id,:is_block,:is_attack,:iso_id,:localtime,:time)""", logs)
    conn.commit()
    conn.close()

    # ---- nginx_logs.db ----
    p = os.path.join(dbdir, "waf", "nginx_logs.db")
    conn = sqlite3.connect(p)
    conn.executescript("""
        DROP TABLE IF EXISTS nginx_logs;
        CREATE TABLE nginx_logs (
            id INTEGER PRIMARY KEY, event_id TEXT, method_id INTEGER,
            ua_id INTEGER, remote_port INTEGER, status_code INTEGER,
            nginx_log TEXT
        );
    """)
    rows = []
    for lg in logs:
        rows.append((lg["id"], lg["event_id"], METHODS.index(lg["method"]) + 1,
                     USER_AGENTS.index(lg["ua"]) + 1, lg["remote_port"], lg["status_code"],
                     '%s - - "%s %s HTTP/1.1" %d %d "-" "%s"' % (
                         lg["ip"], lg["method"], lg["req_uri"], lg["status_code"],
                         rnd.randrange(150, 3000), lg["ua"])))
    conn.executemany("INSERT INTO nginx_logs VALUES (?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()

    # ---- waf_stat.db ----
    # one row per day; request count >> attack count. Some 4xx/5xx noise.
    p = os.path.join(dbdir, "waf", "waf_stat.db")
    conn = sqlite3.connect(p)
    conn.executescript("""
        DROP TABLE IF EXISTS waf_stat;
        CREATE TABLE waf_stat (
            id INTEGER PRIMARY KEY, day TEXT, year INTEGER,
            req_count INTEGER, attack_count INTEGER,
            count4xx INTEGER, count5xx INTEGER, create_date TEXT
        );
    """)
    for i, day in enumerate(days):
        n = day_counts[i]
        req = 1600 + i * 260 + rnd.randrange(200)
        conn.execute("INSERT INTO waf_stat (day, year, req_count, attack_count, count4xx, count5xx, create_date) VALUES (?,?,?,?,?,?,?)",
                     (day.isoformat(), day.year, req, n, int(req * 0.06), rnd.randrange(0, 4),
                      day.isoformat() + " 23:59:59"))
    conn.commit()
    conn.close()

    # ---- block_ips.db ----
    # Pick a few attack logs (blocked ones) to link to for rule/location.
    blocked = [l for l in logs if l["is_block"] == 1]
    picks = blocked[-12:][::-1] if len(blocked) >= 12 else blocked
    p = os.path.join(dbdir, "waf", "block_ips.db")
    conn = sqlite3.connect(p)
    conn.executescript("""
        DROP TABLE IF EXISTS block_ips;
        CREATE TABLE block_ips (
            id INTEGER PRIMARY KEY, event_id TEXT, ip_id INTEGER,
            is_block INTEGER, blocking_time INTEGER, attack_log_id INTEGER,
            create_date TEXT
        );
    """)
    now_epoch = int(now.timestamp())
    rows = []
    for i, lg in enumerate(picks[:10]):
        # mix of duration-based, ms timestamp, second timestamp, permanent, expired
        if i == 0:
            bt = 7200  # duration seconds since create_date (20 min ago) -> blocking
            cd = (now - timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        elif i == 1:
            bt = (now_epoch + 86400) * 1000  # ms timestamp next day
            cd = now.strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        elif i == 2:
            bt = now_epoch + 3600  # seconds timestamp
            cd = now.strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        elif i == 3:
            bt = 0  # permanent blocking
            cd = (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        elif i == 4:
            bt = 3600  # expired duration
            cd = (now - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        elif i == 5:
            bt = 1800
            cd = (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")
            is_block = 0
        elif i == 6:
            bt = (now_epoch + 7200) * 1000
            cd = now.strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        elif i == 7:
            bt = 86400
            cd = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        elif i == 8:
            bt = 1800  # expired
            cd = (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        else:
            bt = now_epoch + 43200
            cd = (now - timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")
            is_block = 1
        rows.append((i + 1, "block-%s-%05d" % (now.strftime("%Y%m%d"), i + 1),
                     lg["ip_id"], is_block, bt, lg["id"], cd))
    conn.executemany("INSERT INTO block_ips VALUES (?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()

    return len(logs)


def write_rules(data_dir):
    rules = os.path.join(data_dir, "rules")
    os.makedirs(rules, exist_ok=True)
    for name in ("ipBlack.json", "ipWhite.json", "urlBlack.json", "urlWhite.json"):
        with open(os.path.join(rules, name), "w", encoding="utf-8") as f:
            json.dump({"rules": []}, f, ensure_ascii=False, indent=2)
            f.write("\n")


def write_site_logs(data_dir, now):
    """Generate realistic OpenResty access.log and error.log files per website."""
    rnd = random.Random(20261216 + 7)
    sites_root = os.path.join(data_dir, "sites")
    normal_paths = [
        "/", "/index.html", "/assets/app.js", "/assets/style.css",
        "/api/v1/health", "/api/v1/products", "/api/v1/user/profile",
        "/login", "/static/logo.png", "/favicon.ico",
    ]
    attack_paths = [
        "/wp-login.php", "/index.php?id=1%20union%20select%201,2,3",
        "/../../etc/passwd", "/api/upload?file=shell.php", "/xmlrpc.php",
    ]
    error_templates = [
        ("[error]", 'open() "/www/sites/{site}/index{path}" failed (2: No such file or directory), client: {ip}, server: {site}, request: "GET {path} HTTP/1.1", host: "{site}"'),
        ("[warn]", 'upstream server temporarily disabled while connecting to upstream, client: {ip}, server: {site}, request: "POST /api/v1/order HTTP/1.1", upstream: "http://127.0.0.1:8081/api/v1/order", host: "{site}"'),
        ("[error]", 'connect() failed (111: Connection refused) while connecting to upstream, client: {ip}, server: {site}, request: "GET /api/v1/user HTTP/1.1", upstream: "http://127.0.0.1:9000/api/v1/user", host: "{site}"'),
        ("[crit]", 'SSL_do_handshake() failed (SSL: error:0A000102:SSL routines::unsupported protocol) while SSL handshaking, client: {ip}, server: 0.0.0.0:443'),
        ("[notice]", '1pwaf blocked request from {ip} on {site}: rule matched SQL injection'),
    ]

    for site in WEBSITES:
        log_dir = os.path.join(sites_root, site, "log")
        os.makedirs(log_dir, exist_ok=True)

        # access.log (80 lines over the last 6 hours)
        acc_lines = []
        for i in range(80):
            ts = now - timedelta(seconds=(80 - i) * rnd.randint(90, 260))
            ip = rnd.choice(IPS)
            is_attack = rnd.random() < 0.18
            if is_attack:
                path = rnd.choice(attack_paths)
                method = rnd.choice(["GET", "POST"])
                status = rnd.choice([403, 403, 403, 404])
                ua = rnd.choice(USER_AGENTS[1:5])
            else:
                path = rnd.choice(normal_paths)
                method = rnd.choices(["GET", "POST", "HEAD"], weights=[78, 18, 4], k=1)[0]
                status = rnd.choices([200, 204, 301, 304, 404, 500, 502], weights=[68, 4, 6, 10, 7, 3, 2], k=1)[0]
                ua = rnd.choice([USER_AGENTS[0], USER_AGENTS[5], USER_AGENTS[7]])
            size = rnd.randint(120, 48000)
            tstr = ts.strftime("%d/%b/%Y:%H:%M:%S +0800")
            acc_lines.append(
                '%s - - [%s] "%s %s HTTP/1.1" %d %d "-" "%s"'
                % (ip, tstr, method, path, status, size, ua)
            )
        with open(os.path.join(log_dir, "access.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(acc_lines) + "\n")

        # error.log (16 lines over the last 12 hours)
        err_lines = []
        for i in range(16):
            ts = now - timedelta(minutes=(16 - i) * rnd.randint(18, 45))
            level, tpl = rnd.choice(error_templates)
            ip = rnd.choice(IPS)
            path = rnd.choice(attack_paths + ["/missing.js", "/robots.txt"])
            pid = rnd.randint(100, 999)
            cid = rnd.randint(1000, 99999)
            tstr = ts.strftime("%Y/%m/%d %H:%M:%S")
            msg = tpl.format(site=site, ip=ip, path=path)
            err_lines.append("%s %s %d#0: *%d %s" % (tstr, level, pid, cid, msg))
        with open(os.path.join(log_dir, "error.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(err_lines) + "\n")


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(root, "demo", "data"),
                    help="output data dir (contains db/ and rules/)")
    ap.add_argument("--date", default="", help="freeze 'today' as YYYY-MM-DD")
    args = ap.parse_args()

    out = os.path.abspath(args.out)
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)

    if ZoneInfo is not None:
        tz = ZoneInfo("Asia/Shanghai")
    else:  # pragma: no cover
        tz = timezone(timedelta(hours=8))
    if args.date:
        d = datetime.strptime(args.date, "%Y-%m-%d").replace(tzinfo=tz)
        now = d.replace(hour=15, minute=0, second=0)
    else:
        now = datetime.now(tz)

    dbdir = os.path.join(out, "db")
    maps = build_dims(dbdir)
    n = write_waf_dbs(dbdir, maps, now)
    write_rules(out)
    write_site_logs(out, now)
    print("generated demo data at %s: %d attack logs across 7 days + %d site logs" % (out, n, len(WEBSITES)))
    print("run: WAF_DB_DIR=%s go run ./cmd/1panel-waf-site -listen :8080" % os.path.join(dbdir))


if __name__ == "__main__":
    main()
