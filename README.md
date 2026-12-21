# 1panel-waf-site

1Panel 社区版 WAF 数据展示站点（仅提供展示与查询界面，不包含 WAF 拦截引擎本身）。

1Panel 的 WAF 管理页面只在专业版中提供，但社区版 1Panel 内置的 OpenResty（`1pwaf 2.x`）同样会把 WAF 统计、攻击日志和封锁记录写入 SQLite。本项目直接读取这些 SQLite 文件，补齐社区版缺失的四个 WAF 展示页面：

- **概览**：今日状态（请求 / 拦截 / 4xx / 5xx）、7 日请求趋势、7 日拦截趋势、30 日拦截地图（世界 / 中国，点击区域可下钻查看明细）
- **攻击报表**：支持今日 / 昨日 / 近 7 日 / 近 30 日与自定义日期范围的 IP / URL / 网站 TOP 100 报表，点击可按日期范围联动跳转拦截记录
- **拦截记录**：网站、命中规则、动作、Host、URL、IP、IP 归属地、日期范围筛选，日志详情弹窗（含完整请求与原始 Nginx 日志），自动刷新，分页，CSV 导出，可选清空与批量拉黑 / 加白
- **封锁记录**：封锁 IP 列表、封禁状态筛选（封禁中 / 已解封）与统计、到期时间提示、自动刷新、CSV 导出，可选解封与批量拉黑
- **网站日志**：按网站切换查看 OpenResty `access.log` / `error.log`，支持尾部行数选择、关键字高亮过滤、正序/倒序、自动刷新、下载与清空

后端使用 Go（单二进制，纯 Go SQLite 驱动，无 CGO，带维度表文件变更缓存），前端为内嵌静态页面（原生 JS + 本地 ECharts，无外网 CDN 依赖），支持 Docker 一键部署、只读模式与可选登录认证（独立登录页 + 兼容 HTTP Basic）。

## 界面截图

### 概览

![概览](docs/screenshots/overview.png)

### 攻击报表

![攻击报表](docs/screenshots/attack-report.png)

### 拦截记录

![拦截记录](docs/screenshots/logs.png)

### 封锁记录

![封锁记录](docs/screenshots/blocks.png)

### 网站日志（Access Log / Error Log）

![网站日志](docs/screenshots/site-logs.png)

## 快速开始

### 使用 Docker Compose（推荐）

1Panel 的 `1pwaf` 数据目录通常在 `/opt/1panel/apps/openresty/openresty/1pwaf/data`（内含 `db/`、`conf/`、`rules/`），网站日志目录在 `/opt/1panel/www/sites`（1Panel v2；v1 为 `/opt/1panel/apps/openresty/openresty/www/sites`，内含 `<站点>/log/access.log` 与 `error.log`）。

直接编辑项目根目录的 `.env`（可参考 `.env.example`）：

```env
WAF_DATA_DIR=/opt/1panel/apps/openresty/openresty/1pwaf/data
WAF_SITES_DIR=/opt/1panel/www/sites
WAF_PORT=8080
WAF_READ_ONLY=false
```

然后启动即可：

```bash
cd 1panel-waf-site
docker compose up -d --build
# 访问 http://<服务器IP>:8080/
```

仅作只读展示时，在 `.env` 中设置 `WAF_READ_ONLY=true`（禁用清空、解封、拉黑等写接口并隐藏页面写按钮）。

> 如果安装过多个 OpenResty 实例，先用 `ls -d /opt/1panel/apps/openresty/*/1pwaf/data` 找到存在 `db/waf/attack_logs.db` 的目录，再填入 `.env` 中的 `WAF_DATA_DIR`。
> `.env` 默认指向仓库自带的演示数据（`./demo/data` 与 `./demo/data/sites`），可直接 `docker compose up -d --build` 预览效果。
> 说明：由于 SQLite WAL 模式可能需要访问同目录 `-shm`/`-wal` 文件，推荐目录正常挂载后通过 `WAF_READ_ONLY=true` 在应用层开启只读保护。

### 直接使用 Docker

```bash
docker build -t 1panel-waf-site:latest .
docker run -d --name 1panel-waf-site --restart unless-stopped \
  -p 8080:8080 \
  -e TZ=Asia/Shanghai \
  -e WAF_DB_DIR=/data/db \
  -e WAF_SITES_DIR=/sites \
  -e WAF_READ_ONLY=true \
  -v /opt/1panel/apps/openresty/openresty/1pwaf/data:/data \
  -v /opt/1panel/www/sites:/sites \
  1panel-waf-site:latest
```

### 演示模式（无 1Panel 环境）

仓库自带与真实 `1pwaf 2.x` 结构一致的演示数据库（`demo/data/db`，可用 `scripts/gen_demo_db.py` 重新生成）：

```bash
python3 scripts/gen_demo_db.py --date 2026-12-16
WAF_DB_DIR=$PWD/demo/data/db go run ./cmd/1panel-waf-site -listen :8080
# 或 Docker:
docker compose -f docker-compose.demo.yml up -d --build
```

浏览器打开 <http://127.0.0.1:8080/>。

### 本地编译与测试

需要 Go 1.23+（无 CGO）：

```bash
go test -v ./...
go build -o bin/1panel-waf-site ./cmd/1panel-waf-site
WAF_DB_DIR=/path/to/1pwaf/data/db ./bin/1panel-waf-site -listen :8080
```

未设置 `WAF_DB_DIR` / `-db` 时，程序会自动按顺序探测 `/opt/1panel/apps/openresty/*/1pwaf/data/db`、`/usr/local/openresty/1pwaf/data/db`、`./data/db`。

## 部署参数

| 参数 / 环境变量 | 说明 | 默认 |
| --- | --- | --- |
| `-listen` | HTTP 监听地址 | `:8080` |
| `-db` / `WAF_DB_DIR` | 1pwaf 的 `data/db` 目录（包含 `waf/`、`global/`）；未设时也会自动推导 `$WAF_DATA_DIR/db` | 自动探测 |
| `WAF_DATA_DIR` | 1pwaf 的 `data` 目录（在 `.env` 中配置，供 Docker 挂载与本地运行推导 `db/`） | `./demo/data` |
| `-sites` / `WAF_SITES_DIR` | 1Panel 站点日志目录（v2 默认 `/opt/1panel/www/sites`，包含 `<网站>/log/{access,error}.log`） | 自动探测 |
| `-readonly` / `WAF_READ_ONLY` | 只读模式（`true`/`1` 禁用全部写接口并隐藏页面写按钮） | `false` |
| `WAF_AUTH_USER` / `WAF_AUTH_PASS` | 可选登录认证（同时设置时启用独立登录页与 HttpOnly 会话 Cookie，兼容 HTTP Basic；`/healthz` 免认证） | 不启用 |
| `WAF_SESSION_SECRET` | 可选会话签名密钥（填写后服务重启仍保持登录状态；留空则每次启动随机生成） | 随机生成 |
| `WAF_PORT` | `docker-compose.yml` 宿主机映射端口 | `8080` |
| `TZ` | 时区（日期/趋势/时间展示） | `Asia/Shanghai` |

Docker 镜像内置 `HEALTHCHECK`，定期请求 `/healthz`。`Dockerfile` 默认设置 `GOPROXY=https://goproxy.cn,https://proxy.golang.org,direct`，构建时可用 `--build-arg GOPROXY=...` 覆盖。

## 数据来源（1pwaf 2.x SQLite 目录）

```text
<1pwaf>/data/db/
├── global/
│   ├── default.db        actions、methods 等字典
│   ├── location.db       locations（国家/省份/城市中英文及经纬度）
│   └── status_codes.db
└── waf/
    ├── attack_logs.db    攻击记录（外键 id 指向各字典表）
    ├── nginx_logs.db     请求日志（状态码、方法、UA、remote_port、原始 nginx_log）
    ├── waf_stat.db       每日统计：req_count / attack_count / count4xx / count5xx
    ├── block_ips.db      临时封锁 IP（blocking_time / is_block / attack_log_id）
    └── ips.db、uris.db、req_uris.db、hosts.db、user_agents.db、
        rules.db、rule_types.db、match_values.db、websites.db   字典表 (id, value)
```

实现要点：

- 维度字典按需加载，并基于 `.db` 与 `.db-wal` 的修改时间与大小做内存缓存，文件未变更时不重复扫描 SQLite。
- `attack_logs` 均为数字外键，在内存中映射为文本，避免跨库 `ATTACH` 锁表；大批量 ID 查询采用分批（500 条/批）与 SQLite `json_each` 避免 `SQLITE_MAX_VARIABLE_NUMBER` 限制。
- `block_ips.blocking_time` 兼容毫秒时间戳、秒时间戳与相对 `create_date` 的秒数三种格式；`<= 0` 视为永久封禁。
- CSV 导出附带 UTF-8 BOM 并对公式前缀做防注入转义。

### 写操作说明（非只读模式）

| 操作 | 行为 |
| --- | --- |
| 清空拦截记录 | 删除 `waf/attack_logs.db` 的 `attack_logs` 与 `waf/nginx_logs.db` 的 `nginx_logs` |
| 清空封锁记录 | 删除 `waf/block_ips.db` 的全部行 |
| 解封 | 删除 `waf/block_ips.db` 对应的行 |
| 批量拉黑 IP / IP 段 | 追加到 `<1pwaf>/data/rules/ipBlack.json`（`ipArr` 类型） |
| 批量加白 URL | 追加到 `<1pwaf>/data/rules/urlWhite.json`（`dirFilter` 类型） |

- `1pwaf` 的临时封禁状态同时缓存在 OpenResty 共享内存中，**重启 / reload OpenResty 后才会彻底解除**。
- 黑白名单规则文件写入后，需按 1Panel / OpenResty 的方式 reload 生效（本项目本身不操作 OpenResty 进程）。
- 不要在 `data/rules/` 下放置非 `.json` 文件，否则 `1pwaf` 的 `config.lua` 解析会出错。

## HTTP API

| Method | Path | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 存活检查，返回 `ok` |
| GET | `/api/status` | `{ready, read_only, db_root, now}` |
| GET | `/api/overview?days=7&map_days=30` | 今日状态、趋势、拦截地图 |
| GET | `/api/attack-report?start=YYYY-MM-DD&end=YYYY-MM-DD` | IP / URL / 网站 TOP 100 |
| GET | `/api/filters` | 拦截记录的筛选项（网站、规则、类型、动作及中文标签） |
| GET | `/api/logs?page=&size=&website=&rule=&rule_type=&action=&host=&url=&ip=&location=&start=&end=` | 拦截记录分页 |
| GET | `/api/logs/export?...` | 拦截记录 CSV 导出（UTF-8 BOM） |
| POST | `/api/logs/clear` | 清空拦截记录（只读模式返回 403） |
| POST | `/api/logs/blacklist` | body `{kind:"ip"\|"ip_range"\|"url", values:[...]}`（只读模式返回 403） |
| GET | `/api/blocks?page=&size=&kw=&status=` | 封锁记录（`status=blocking\|free`） |
| GET | `/api/blocks/export?...` | 封锁记录 CSV 导出（最多 5000 条） |
| POST | `/api/blocks/unblock` | body `{ids:[1,2]}`，删除封锁记录（只读模式返回 403） |
| POST | `/api/blocks/clear` | 清空封锁记录（只读模式返回 403） |
| GET | `/api/site-logs/sites` | 获取站点列表及各站点 `access.log` / `error.log` 大小与更新时间 |
| GET | `/api/site-logs?site=&type=access\|error&lines=200&kw=&order=desc\|asc` | 按尾部倒读方式查询网站日志 |
| GET | `/api/site-logs/download?site=&type=access\|error` | 流式下载原始网站日志文件 |
| POST | `/api/site-logs/clear` | body `{site, type}`，原地截断清空日志文件（只读模式返回 403） |

## 目录结构

```text
cmd/1panel-waf-site/main.go  入口：参数、时区、认证、优雅停机
internal/store/              SQLite 读取、缓存与业务查询
  store.go                   目录探测、mtime 维度缓存、分批/json_each 查询工具
  overview.go                今日状态 + 趋势 + 地图
  report.go                  攻击报表 TOP 100
  logs.go                    拦截记录筛选/分页/导出/清空
  blocks.go                  封锁记录（多种 blocking_time 归一化与批量解封）
  actions.go                 批量拉黑/加白 → 1pwaf rules/*.json
  sitelogs.go                网站日志探测、尾部倒读、下载与安全截断
internal/api/                HTTP JSON API、Basic Auth、CSV 导出与静态文件路由
internal/web/                内嵌前端（go:embed）
  static/index.html
  static/app.css
  static/app.js
  static/assets/             echarts.min.js、world.json、china.json
scripts/gen_demo_db.py       生成演示用 1pwaf 结构 SQLite 数据
demo/data/                   演示数据（db/ 与 rules/）
Dockerfile / docker-compose.yml / docker-compose.demo.yml
```
