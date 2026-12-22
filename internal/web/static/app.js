'use strict';

const NAV = [
  ['/overview', '概览'],
  ['/attack-report', '攻击报表'],
  ['/logs', '拦截记录'],
  ['/blocks', '封锁记录'],
  ['/site-logs', '网站日志'],
];

const WORLD_ALIASES = {
  'United States of America': 'United States',
  'USA': 'United States',
  'US': 'United States',
  'The Netherlands': 'Netherlands',
  'The Bahamas': 'Bahamas',
  'The Gambia': 'Gambia',
  'South Korea': 'Korea',
  'Republic of Korea': 'Korea',
  'North Korea': 'Dem. Rep. Korea',
  'Russian Federation': 'Russia',
  'Czech Republic': 'Czech Rep.',
  'Czechia': 'Czech Rep.',
  'Viet Nam': 'Vietnam',
  'UK': 'United Kingdom',
  'Great Britain': 'United Kingdom',
  'Republic of Moldova': 'Moldova',
  'North Macedonia': 'Macedonia',
  'Türkiye': 'Turkey',
  'Turkiye': 'Turkey',
  'Ivory Coast': "Côte d'Ivoire",
  'Bosnia and Herzegovina': 'Bosnia and Herz.',
  'Dominican Republic': 'Dominican Rep.',
  'Central African Republic': 'Central African Rep.',
  'Democratic Republic of the Congo': 'Dem. Rep. Congo',
  'Republic of the Congo': 'Congo',
  'South Sudan': 'S. Sudan',
  'Equatorial Guinea': 'Eq. Guinea',
  'Falkland Islands': 'Falkland Is.',
  'Solomon Islands': 'Solomon Is.',
  'Laos': 'Lao PDR',
};

const CHINA_ALIASES = {
  '广西': '广西壮族自治区',
  '新疆': '新疆维吾尔自治区',
  '宁夏': '宁夏回族自治区',
  '内蒙古': '内蒙古自治区',
  '西藏': '西藏自治区',
  '香港': '香港特别行政区',
  '澳门': '澳门特别行政区',
  '台湾': '台湾省',
};

let charts = [];
let geoPromises = {};
let geoNameSets = {};
let refreshTimer = null;
let appStatus = {
  ready: true, read_only: false, db_root: '', tz: 'Asia/Shanghai', tz_offset: 8 * 3600,
  auth_enabled: false, username: '', loaded: false
};

function esc(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function num(v) {
  const n = Number(v || 0);
  return isNaN(n) ? '0' : n.toLocaleString('en-US');
}
function pct(v) {
  const n = Number(v || 0);
  return (Math.round(n * 10) / 10) + '%';
}
function formatDateInTZ(offsetDays) {
  const target = new Date(Date.now() - (offsetDays || 0) * 86400 * 1000);
  const tz = appStatus.tz || 'Asia/Shanghai';
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit'
    }).formatToParts(target);
    const get = function (type) {
      const it = parts.find(function (p) { return p.type === type; });
      return it ? it.value : '';
    };
    const y = get('year'), m = get('month'), d = get('day');
    if (y && m && d) return y + '-' + m + '-' + d;
  } catch (e) { /* fall back to numeric offset */ }
  const offSec = typeof appStatus.tz_offset === 'number' ? appStatus.tz_offset : 8 * 3600;
  const d = new Date(target.getTime() + offSec * 1000);
  const p = function (n) { return String(n).padStart(2, '0'); };
  return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate());
}
function todayStr() { return formatDateInTZ(0); }
function daysAgoStr(n) { return formatDateInTZ(n); }

async function api(url, opts) {
  const res = await fetch(url, opts || {});
  if (res.status === 401) {
    window.location.href = '/login';
    throw new Error('会话已失效，请重新登录');
  }
  let data = null;
  try { data = await res.json(); } catch (e) { /* ignore */ }
  if (!res.ok) throw new Error((data && data.error) || ('请求失败 ' + res.status));
  return data;
}
function postJSON(url, body) {
  return api(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
}

let toastTimer = null;
function toast(msg) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { el.style.display = 'none'; }, 3000);
}

function disposeCharts() {
  charts.forEach(function (c) { try { c.dispose(); } catch (e) { /* ignore */ } });
  charts = [];
}

function clearAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}

function setAutoRefresh(sec, fn) {
  clearAutoRefresh();
  if (sec > 0) {
    refreshTimer = setInterval(function () {
      if (!document.hidden && !document.querySelector('.modal-mask')) fn();
    }, sec * 1000);
  }
}

function closeModal() {
  const root = document.getElementById('modal-root');
  if (root) root.innerHTML = '';
}

async function doLogout(btn) {
  if (btn) {
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = '退出中...';
  }
  clearAutoRefresh();
  try {
    await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch (e) { /* ignore */ }
  window.location.replace('/login');
}

function renderStatusMeta() {
  const topMeta = document.getElementById('topbar-meta');
  const footMeta = document.getElementById('foot-meta');
  if (!appStatus.loaded) return;
  const pills = [];
  if (appStatus.ready) {
    pills.push('<span class="pill pill-ok pill-status"><span class="dot"></span>数据源已连接</span>');
  } else {
    pills.push('<span class="pill pill-warn pill-status"><span class="dot"></span>未检测到数据库</span>');
  }
  if (appStatus.read_only) {
    pills.push('<span class="pill pill-ro pill-status">只读模式</span>');
  }
  if (appStatus.auth_enabled) {
    if (appStatus.username) {
      pills.push('<span class="pill pill-user pill-status">' + esc(appStatus.username) + '</span>');
    }
    pills.push('<button type="button" id="btn-logout" class="btn-logout" title="退出登录">退出</button>');
  }
  if (topMeta) {
    topMeta.innerHTML = pills.join('');
  }
  if (footMeta) {
    footMeta.textContent = appStatus.db_root ? ('DB: ' + appStatus.db_root) : '未配置 WAF_DB_DIR';
  }
}

async function ensureStatus() {
  if (appStatus.loaded) return;
  try {
    const s = await api('/api/status');
    appStatus = {
      ready: !!s.ready,
      read_only: !!s.read_only,
      db_root: s.db_root || '',
      tz: s.tz || 'Asia/Shanghai',
      tz_offset: typeof s.tz_offset === 'number' ? s.tz_offset : 8 * 3600,
      auth_enabled: !!s.auth_enabled,
      username: s.username || '',
      loaded: true,
    };
    renderStatusMeta();
  } catch (e) { /* ignore */ }
}

function parseHash() {
  const raw = (location.hash || '').replace(/^#/, '') || '/overview';
  const i = raw.indexOf('?');
  const path = i >= 0 ? raw.slice(0, i) : raw;
  const params = new URLSearchParams(i >= 0 ? raw.slice(i + 1) : '');
  return { path: path || '/overview', params: params };
}

function buildNav(active) {
  const el = document.getElementById('nav');
  el.innerHTML = NAV.map(function (it) {
    return '<a href="#' + it[0] + '" class="' + (it[0] === active ? 'active' : '') + '">' + it[1] + '</a>';
  }).join('');
}

async function route() {
  const parsed = parseHash();
  if (parsed.path === '/' || parsed.path === '') { location.hash = '#/overview'; return; }
  clearAutoRefresh();
  closeModal();
  disposeCharts();
  await ensureStatus();
  const known = NAV.some(function (it) { return it[0] === parsed.path; });
  if (!known) { location.hash = '#/overview'; return; }
  buildNav(parsed.path);
  window.scrollTo(0, 0);
  switch (parsed.path) {
    case '/overview': renderOverview(); break;
    case '/attack-report': renderReport(parsed.params); break;
    case '/logs': renderLogs(parsed.params, true); break;
    case '/blocks': renderBlocks(parsed.params, true); break;
    case '/site-logs': renderSiteLogs(parsed.params, true); break;
  }
}

/* ---------------- overview ---------------- */

function kpi(label, v, cls) {
  return '<div class="kpi"><div class="kpi-label">' + esc(label) + '</div><div class="kpi-value ' + (cls || '') + '">' + num(v) + '</div></div>';
}

function ensureMap(kind) {
  if (geoPromises[kind]) return geoPromises[kind];
  const url = kind === 'world' ? '/assets/world.json' : '/assets/china.json';
  geoPromises[kind] = fetch(url).then(function (r) { return r.json(); }).then(function (j) {
    echarts.registerMap(kind, j);
    const s = new Set();
    (j.features || []).forEach(function (f) { if (f.properties && f.properties.name) s.add(f.properties.name); });
    geoNameSets[kind] = s;
  }).catch(function (e) { geoPromises[kind] = null; throw e; });
  return geoPromises[kind];
}

function resolveGeoName(kind, name) {
  const s = geoNameSets[kind];
  if (!s) return name;
  if (s.has(name)) return name;
  if (kind === 'world') {
    if (WORLD_ALIASES[name] && s.has(WORLD_ALIASES[name])) return WORLD_ALIASES[name];
    return name;
  }
  if (CHINA_ALIASES[name] && s.has(CHINA_ALIASES[name])) return CHINA_ALIASES[name];
  const sufs = ['省', '市', '自治区', '特别行政区', '壮族自治区', '回族自治区', '维吾尔自治区'];
  for (let i = 0; i < sufs.length; i++) if (s.has(name + sufs[i])) return name + sufs[i];
  return name;
}

function drawLine(id, labels, data, seriesName) {
  const el = document.getElementById(id);
  if (!el) return;
  const c = echarts.init(el);
  charts.push(c);
  const nums = (data || []).map(Number);
  const maxVal = Math.max.apply(null, nums.concat([0]));
  c.setOption({
    grid: { left: 48, right: 28, top: 20, bottom: 28 },
    tooltip: {
      trigger: 'axis',
      formatter: function (ps) {
        const p = ps && ps[0];
        if (!p) return '';
        return esc(p.axisValue) + '<br/>' + esc(seriesName) + '：<b>' + num(p.value) + '</b>';
      }
    },
    xAxis: {
      type: 'category', boundaryGap: false, data: labels,
      axisTick: { show: false }, axisLine: { lineStyle: { color: '#dcdfe6' } },
      axisLabel: { color: '#606266', fontSize: 10, interval: 0 }
    },
    yAxis: {
      type: 'value', min: 0, minInterval: 1, max: maxVal <= 0 ? 1 : null,
      splitLine: { lineStyle: { color: '#ebeef5' } },
      axisLabel: { color: '#606266', fontSize: 10 }
    },
    series: [{
      name: seriesName,
      type: 'line', data: data, symbol: 'circle', symbolSize: 5, smooth: 0.15,
      lineStyle: { width: 2, color: '#2a6de1' },
      itemStyle: { color: '#2a6de1' },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(42, 109, 225, 0.18)' },
          { offset: 1, color: 'rgba(42, 109, 225, 0.01)' }
        ])
      }
    }]
  });
}

async function renderOverview() {
  const app = document.getElementById('app');
  app.innerHTML = '<div class="loading">加载中…</div>';
  let d;
  try { d = await api('/api/overview?days=7&map_days=30'); }
  catch (e) { app.innerHTML = '<div class="error-box">加载失败：' + esc(e.message) + '</div>'; return; }

  Object.assign(appStatus, {
    ready: !!d.ready,
    read_only: !!d.read_only,
    db_root: d.db_root || '',
    loaded: true,
  });
  renderStatusMeta();

  const today = d.today || {};
  const trend = d.trend || [];
  const map = d.map || { world: [], china: [], total: 0, china_total: 0 };

  app.innerHTML = (d.warning ? '<div class="warn">' + esc(d.warning) + '</div>' : '') +
    '<div class="overview-grid">' +
      '<div class="overview-left">' +
        '<div class="card">' +
          '<div class="section-title"><span>今日状态</span><span class="section-sub">' + esc(today.day || todayStr()) + ' · 累计日志 ' + num(d.total_logs) + ' 条</span></div>' +
          '<div class="kpi-row">' +
            kpi('请求', today.req_count) +
            kpi('拦截', today.attack_count, today.attack_count > 0 ? 'kpi-danger' : '') +
            kpi('4xx 数量', today.count4xx) +
            kpi('5xx 数量', today.count5xx) +
          '</div>' +
        '</div>' +
        '<div class="card">' +
          '<div class="section-title"><span>拦截地图（30日）</span><span class="section-sub" id="map-total-sub"></span></div>' +
          '<div class="map-box">' +
            '<div class="map-tools">' +
              '<div class="seg" id="map-seg"><button data-mode="world" class="active">世界</button><button data-mode="china">中国</button></div>' +
              '<table class="map-table"><thead><tr><th>来源</th><th>数量</th></tr></thead><tbody id="map-tbody"></tbody></table>' +
            '</div>' +
            '<div id="map-chart" class="map-chart"></div>' +
            '<div class="map-legend"><span>低</span><span class="legend-bar"></span><span>高</span><span class="legend-pill"></span><span>拦截数</span></div>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div class="overview-right">' +
        '<div class="card"><div class="section-title">请求趋势（7日）</div><div class="chart" id="chart-req"></div></div>' +
        '<div class="card"><div class="section-title">拦截趋势（7日）</div><div class="chart" id="chart-attack"></div></div>' +
      '</div>' +
    '</div>';

  drawLine('chart-req', trend.map(function (x) { return x.day; }), trend.map(function (x) { return x.req_count; }), '请求数');
  drawLine('chart-attack', trend.map(function (x) { return x.day; }), trend.map(function (x) { return x.attack_count; }), '拦截数');

  let mode = 'world';
  const mapEl = document.getElementById('map-chart');
  const mapChart = echarts.init(mapEl);
  charts.push(mapChart);

  let labelByGeo = {};

  function paint() {
    const list = (mode === 'world' ? (map.world || []) : (map.china || []));
    const hasLoc = map.has_locations !== false;
    const totalSub = document.getElementById('map-total-sub');
    if (totalSub) {
      if (!hasLoc) {
        totalSub.textContent = '未检测到 global/location.db，暂无法解析 IP 归属地与地图分布';
      } else {
        const tot = mode === 'world' ? (map.total || 0) : (map.china_total || 0);
        totalSub.textContent = '共 ' + num(tot) + ' 次（点击区域查看明细）';
      }
    }
    const tbody = document.getElementById('map-tbody');
    if (!hasLoc) tbody.innerHTML = '<tr><td colspan="2" class="empty">缺失 location.db</td></tr>';
    else if (!list.length) tbody.innerHTML = '<tr><td colspan="2" class="empty">暂无数据</td></tr>';
    else tbody.innerHTML = list.slice(0, 12).map(function (x) {
      const label = x.label || x.name;
      return '<tr class="clickable" data-loc="' + esc(label) + '" title="查看 ' + esc(label) + ' 的拦截记录"><td>' + esc(label) + '</td><td>' + num(x.value) + '</td></tr>';
    }).join('');

    ensureMap(mode).then(function () {
      labelByGeo = {};
      const items = list.map(function (x) {
        const gName = resolveGeoName(mode, x.name);
        const label = x.label || x.name;
        labelByGeo[gName] = { label: label, percent: x.percent || 0 };
        return { name: gName, value: x.value, label: label, percent: x.percent || 0 };
      });
      const max = Math.max.apply(null, list.map(function (x) { return x.value; }).concat([1]));
      mapChart.setOption({
        tooltip: {
          trigger: 'item',
          formatter: function (p) {
            const info = labelByGeo[p.name];
            const title = (info && info.label) || p.name;
            const val = p.value || 0;
            const extra = info && val > 0 ? ('（' + pct(info.percent) + '）') : '';
            return esc(title) + '：<b>' + num(val) + '</b>' + extra;
          }
        },
        visualMap: { show: false, min: 0, max: max, inRange: { color: ['#eaf0f8', '#1f5eff'] } },
        series: [{
          type: 'map', map: mode, roam: false, zoom: mode === 'china' ? 1.15 : 1.1,
          layoutCenter: ['44%', '52%'], layoutSize: '98%',
          data: items,
          itemStyle: { areaColor: '#eef1f6', borderColor: '#d8dbe0' },
          emphasis: { itemStyle: { areaColor: '#a8c4f7' } },
          label: { show: false }
        }]
      }, true);
    }).catch(function (e) { console.warn(e); });
  }

  const mapDateQs = '&start=' + encodeURIComponent(daysAgoStr(29)) + '&end=' + encodeURIComponent(todayStr());

  mapChart.on('click', function (p) {
    if (!p || !p.value) return;
    const info = labelByGeo[p.name];
    const loc = (info && info.label) || p.name;
    if (loc) location.hash = '#/logs?location=' + encodeURIComponent(loc) + mapDateQs;
  });

  document.getElementById('map-tbody').addEventListener('click', function (e) {
    const tr = e.target.closest ? e.target.closest('tr[data-loc]') : null;
    if (!tr) return;
    location.hash = '#/logs?location=' + encodeURIComponent(tr.dataset.loc) + mapDateQs;
  });

  document.querySelectorAll('#map-seg button').forEach(function (b) {
    b.onclick = function () {
      mode = b.getAttribute('data-mode');
      document.querySelectorAll('#map-seg button').forEach(function (x) { x.classList.toggle('active', x === b); });
      paint();
    };
  });
  paint();
}

/* ---------------- attack report ---------------- */

const reportState = { start: '', end: '' };

function reportCol(title, headers, rows, colWidths) {
  const cg = colWidths ? '<colgroup>' + colWidths.map(function (w) { return '<col style="width:' + w + '">'; }).join('') + '</colgroup>' : '';
  return '<div class="card report-col"><div class="section-title">' + esc(title) + '</div>' +
    '<div class="report-table-wrap"><table class="data-table">' + cg + '<thead><tr>' +
    headers.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('') +
    '</tr></thead><tbody>' + rows + '</tbody></table></div></div>';
}

function reportPresetMatch(start, end) {
  const t = todayStr();
  if (start === t && end === t) return 'today';
  const y = daysAgoStr(1);
  if (start === y && end === y) return 'yesterday';
  if (start === daysAgoStr(6) && end === t) return '7d';
  if (start === daysAgoStr(29) && end === t) return '30d';
  return '';
}

async function renderReport(params) {
  params = params || new URLSearchParams();
  if (!reportState.start) { reportState.start = todayStr(); reportState.end = todayStr(); }
  if (params.get('start')) reportState.start = params.get('start');
  if (params.get('end')) reportState.end = params.get('end');

  const app = document.getElementById('app');
  app.innerHTML = '<div class="loading">加载中…</div>';
  let rep;
  try {
    rep = await api('/api/attack-report?start=' + encodeURIComponent(reportState.start) + '&end=' + encodeURIComponent(reportState.end));
  } catch (e) {
    app.innerHTML = '<div class="error-box">加载失败：' + esc(e.message) + '</div>';
    return;
  }

  const dateQs = '&start=' + encodeURIComponent(reportState.start) + '&end=' + encodeURIComponent(reportState.end);
  const ipRows = (rep.ip || []).length ? rep.ip.map(function (r) {
    return '<tr><td class="num nowrap">' + esc(r.name) + '</td><td>' + esc(r.location || '-') + '</td><td class="num nowrap">' + num(r.count) + '</td><td class="num nowrap">' + pct(r.percent) + '</td>' +
      '<td class="nowrap"><a href="#/logs?ip=' + encodeURIComponent(r.name) + '&exact_ip=1' + dateQs + '">查看</a></td></tr>';
  }).join('') : '<tr><td colspan="5" class="empty-cell">暂无数据</td></tr>';

  const urlRows = (rep.url || []).length ? rep.url.map(function (r) {
    return '<tr><td class="url-cell" title="' + esc(r.name) + '">' + esc(r.name) + '</td><td class="num">' + num(r.count) + '</td><td class="num">' + pct(r.percent) + '</td>' +
      '<td class="nowrap"><a href="#/logs?url=' + encodeURIComponent(r.name) + '&exact_url=1' + dateQs + '">查看</a></td></tr>';
  }).join('') : '<tr><td colspan="4" class="empty-cell">暂无数据</td></tr>';

  const siteRows = (rep.site || []).length ? rep.site.map(function (r) {
    return '<tr><td><a href="#/logs?website=' + encodeURIComponent(r.name) + dateQs + '">' + esc(r.name) + '</a></td><td class="num">' + num(r.count) + '</td><td class="num">' + pct(r.percent) + '</td></tr>';
  }).join('') : '<tr><td colspan="3" class="empty-cell">暂无数据</td></tr>';

  const activePreset = reportPresetMatch(reportState.start, reportState.end);
  const presets = [
    ['today', '今日'], ['yesterday', '昨日'], ['7d', '近7日'], ['30d', '近30日']
  ].map(function (p) {
    return '<button class="preset-btn ' + (activePreset === p[0] ? 'active' : '') + '" data-preset="' + p[0] + '">' + p[1] + '</button>';
  }).join('');

  app.innerHTML =
    '<div class="card report-filter">' +
      '<input type="date" id="report-start" value="' + esc(reportState.start) + '">' +
      '<span style="color:#909399">-</span>' +
      '<input type="date" id="report-end" value="' + esc(reportState.end) + '">' +
      '<div class="preset-group" id="report-presets">' + presets + '</div>' +
      '<span class="report-summary num">共 ' + num(rep.total) + ' 条攻击日志</span>' +
    '</div>' +
    '<div class="report-grid">' +
      reportCol('IP 报表（TOP 100）', ['攻击 IP', 'IP 归属地', '攻击次数', '占比', '操作'], ipRows, ['31%', '29%', '15%', '14%', '11%']) +
      reportCol('URL 报表（TOP 100）', ['URL', '攻击次数', '占比', '操作'], urlRows, ['54%', '17%', '16%', '13%']) +
      reportCol('网站报表（TOP 100）', ['网站', '攻击次数', '占比'], siteRows, ['56%', '22%', '22%']) +
    '</div>';

  function applyDates(st, en) {
    if (st && en && st > en) { toast('开始日期不能晚于结束日期'); return; }
    reportState.start = st;
    reportState.end = en;
    renderReport();
  }
  document.getElementById('report-start').onchange = function () { applyDates(this.value, reportState.end); };
  document.getElementById('report-end').onchange = function () { applyDates(reportState.start, this.value); };
  document.querySelectorAll('#report-presets button').forEach(function (b) {
    b.onclick = function () {
      const k = b.dataset.preset;
      const t = todayStr();
      if (k === 'today') applyDates(t, t);
      else if (k === 'yesterday') { const y = daysAgoStr(1); applyDates(y, y); }
      else if (k === '7d') applyDates(daysAgoStr(6), t);
      else if (k === '30d') applyDates(daysAgoStr(29), t);
    };
  });
}

/* ---------------- shared helpers ---------------- */

function pagerHtml(total, page, size) {
  const pages = Math.max(1, Math.ceil(total / size));
  const opts = [20, 50, 100].map(function (s) {
    return '<option value="' + s + '"' + (s === size ? ' selected' : '') + '>' + s + '条/页</option>';
  }).join('');
  return '<div class="pager">' +
    '<span class="num">共 ' + num(total) + ' 条</span>' +
    '<select id="pg-size">' + opts + '</select>' +
    '<button class="pg-btn" id="pg-prev"' + (page <= 1 ? ' disabled' : '') + '>‹</button>' +
    '<span class="pg-num num">' + page + ' / ' + pages + '</span>' +
    '<button class="pg-btn" id="pg-next"' + (page >= pages ? ' disabled' : '') + '>›</button>' +
    '<span>前往</span><input id="pg-jump" type="number" min="1" max="' + pages + '" value="' + page + '"><span>页</span>' +
    '</div>';
}

function bindPager(st, total, rerender) {
  const ps = document.getElementById('pg-size');
  if (ps) ps.onchange = function () { st.size = Number(this.value); st.page = 1; rerender(); };
  const prev = document.getElementById('pg-prev');
  if (prev) prev.onclick = function () { if (st.page > 1) { st.page--; rerender(); } };
  const next = document.getElementById('pg-next');
  if (next) next.onclick = function () { const pages = Math.max(1, Math.ceil(total / st.size)); if (st.page < pages) { st.page++; rerender(); } };
  const jump = document.getElementById('pg-jump');
  if (jump) jump.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') {
      let v = Number(this.value) || 1;
      const pages = Math.max(1, Math.ceil(total / st.size));
      if (v < 1) v = 1; if (v > pages) v = pages;
      st.page = v; rerender();
    }
  });
}

function refreshSelectHtml(id, currentSec) {
  const opts = [[0, '不刷新'], [5, '5秒刷新'], [10, '10秒刷新'], [30, '30秒刷新'], [60, '60秒刷新']];
  return '<select class="sel-refresh" id="' + id + '" title="自动刷新频率">' + opts.map(function (o) {
    return '<option value="' + o[0] + '"' + (o[0] === currentSec ? ' selected' : '') + '>' + o[1] + '</option>';
  }).join('') + '</select>';
}

function cidr24(ip) {
  const p = String(ip || '').split('.');
  if (p.length !== 4) return null;
  for (let i = 0; i < 4; i++) {
    const n = Number(p[i]);
    if (p[i] === '' || isNaN(n) || n < 0 || n > 255) return null;
  }
  return Number(p[0]) + '.' + Number(p[1]) + '.' + Number(p[2]) + '.0/24';
}

function optionList(list, cur, placeholder) {
  return '<option value="">' + esc(placeholder) + '</option>' + (list || []).map(function (v) {
    return '<option value="' + esc(v) + '"' + (v === cur ? ' selected' : '') + '>' + esc(v) + '</option>';
  }).join('');
}

function actionTagHtml(action, label) {
  const a = String(action || '').toLowerCase();
  let cls = 'tag-free';
  if (a === 'deny' || a === 'block' || a === 'drop' || a === 'reject') cls = 'tag-deny';
  else if (a === 'observe' || a === 'log' || a === 'alert' || a === 'notice' || a === 'captcha' || a === 'challenge' || a === 'verify' || a === 'five_seconds' || a === '5s') cls = 'tag-observe';
  else if (a === 'allow' || a === 'pass' || a === 'accept') cls = 'tag-allow';
  return '<span class="tag ' + cls + '">' + esc(label || action || '-') + '</span>';
}

function openLogDetail(it) {
  const root = document.getElementById('modal-root');
  if (!root || !it) return;
  const fullUrl = it.req_uri || it.uri || '-';
  const field = function (label, val, full) {
    return '<div class="detail-item' + (full ? ' full' : '') + '"><div class="detail-label">' + esc(label) + '</div><div class="detail-val">' + val + '</div></div>';
  };
  root.innerHTML =
    '<div class="modal-mask" id="detail-mask">' +
      '<div class="modal-panel" role="dialog" aria-modal="true" aria-label="拦截记录详情">' +
        '<div class="modal-head"><div class="modal-title">拦截记录详情 #' + esc(it.id) + '</div><button class="modal-close" id="detail-close" title="关闭">×</button></div>' +
        '<div class="modal-body">' +
          '<div class="detail-grid">' +
            field('事件 ID', esc(it.event_id || '-')) +
            field('发生时间', '<span class="num">' + esc(it.localtime || '-') + '</span>') +
            field('来源 IP', '<span class="num">' + esc(it.ip || '-') + (it.remote_port ? ':' + esc(it.remote_port) : '') + '</span>') +
            field('IP 归属地', esc(it.location || '-')) +
            field('所属网站', esc(it.website || '-')) +
            field('请求 Host', esc(it.host || '-')) +
            field('执行动作', actionTagHtml(it.action, it.action_label)) +
            field('请求方法 / 状态码', '<span class="num">' + esc(it.method || '-') + ' / ' + esc(it.status_code || '-') + '</span>') +
            field('命中规则', esc(it.exec_rule || '-')) +
            field('规则类型', esc(it.rule_type || '-')) +
            field('匹配内容', esc(it.match_value || '-'), true) +
            field('完整请求 URL', esc(fullUrl), true) +
            field('User-Agent', esc(it.user_agent || '-'), true) +
          '</div>' +
          (it.nginx_log ? (
            '<div class="code-head"><span class="detail-label">原始 Nginx 日志</span><button class="btn" id="btn-copy-nginx" style="height:24px;padding:0 8px">复制</button></div>' +
            '<pre class="code-block" id="nginx-log-text">' + esc(it.nginx_log) + '</pre>'
          ) : '') +
        '</div>' +
      '</div>' +
    '</div>';

  document.getElementById('detail-close').onclick = closeModal;
  document.getElementById('detail-mask').onclick = function (e) { if (e.target === this) closeModal(); };
  const copyBtn = document.getElementById('btn-copy-nginx');
  if (copyBtn) {
    copyBtn.onclick = function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(it.nginx_log).then(function () { toast('已复制原始日志'); }).catch(function () { toast('复制失败'); });
      } else {
        toast('当前浏览器不支持剪贴板 API');
      }
    };
  }
}

/* ---------------- WAF 拦截记录 ---------------- */

const logsState = { page: 1, size: 20, website: '', rule: '', rule_type: '', action: '', host: '', url: '', exact_url: '', ip: '', exact_ip: '', location: '', start: '', end: '', refresh: 0 };
const LOG_FILTER_KEYS = ['website', 'rule', 'rule_type', 'action', 'host', 'url', 'exact_url', 'ip', 'exact_ip', 'location', 'start', 'end'];

function logsQueryString() {
  const q = new URLSearchParams();
  LOG_FILTER_KEYS.forEach(function (k) { if (logsState[k]) q.set(k, logsState[k]); });
  q.set('page', logsState.page);
  q.set('size', logsState.size);
  return q.toString();
}

function resetLogsFilters() {
  LOG_FILTER_KEYS.forEach(function (k) { logsState[k] = ''; });
  logsState.page = 1;
}

async function renderLogs(params, fromRoute) {
  params = params || new URLSearchParams();
  if (fromRoute) {
    if (LOG_FILTER_KEYS.some(function (k) { return params.has(k); })) {
      LOG_FILTER_KEYS.forEach(function (k) { logsState[k] = params.get(k) || ''; });
      logsState.page = Number(params.get('page') || 1) || 1;
    } else {
      resetLogsFilters();
    }
  }

  const app = document.getElementById('app');
  if (!app.querySelector('.logs-table')) {
    app.innerHTML = '<div class="loading">加载中…</div>';
  }

  let filters, data;
  try {
    const r = await Promise.all([api('/api/filters'), api('/api/logs?' + logsQueryString())]);
    filters = r[0]; data = r[1];
  } catch (e) { app.innerHTML = '<div class="error-box">加载失败：' + esc(e.message) + '</div>'; return; }

  const ro = !!appStatus.read_only;
  const items = data.items || [];
  const actionOpts = '<option value="">动作 所有</option>' + (filters.actions || []).map(function (a) {
    return '<option value="' + esc(a) + '"' + (a === logsState.action ? ' selected' : '') + '>' + esc((filters.action_labels || {})[a] || a) + '</option>';
  }).join('');

  const rows = items.length ? items.map(function (it) {
    const url = it.req_uri || it.uri || '';
    const opLinks = '<a href="#" data-act="detail" data-id="' + it.id + '">详情</a>' +
      (ro ? '' : '<a href="#" data-act="block-ip" data-id="' + it.id + '">拉黑</a>');
    return '<tr>' +
      (ro ? '' : '<td class="col-check"><input type="checkbox" class="row-check" data-id="' + it.id + '"></td>') +
      '<td class="num nowrap">' + esc(it.ip) + '</td>' +
      '<td class="nowrap">' + esc(it.host) + '</td>' +
      '<td class="url-cell" title="' + esc(url) + '"><span class="url-link" data-act="detail" data-id="' + it.id + '">' + esc(url) + '</span></td>' +
      '<td class="nowrap">' + esc(it.location || '-') + '</td>' +
      '<td class="nowrap">' + actionTagHtml(it.action, it.action_label) + '</td>' +
      '<td>' + esc(it.exec_rule || it.match_value || '-') + '</td>' +
      '<td class="nowrap">' + esc(it.rule_type || '-') + '</td>' +
      '<td class="num nowrap">' + esc(it.localtime) + '</td>' +
      '<td class="ops">' + opLinks + '</td>' +
      '</tr>';
  }).join('') : '<tr><td colspan="' + (ro ? 9 : 10) + '" class="empty-cell">暂无数据</td></tr>';

  const dateChip = (logsState.start || logsState.end)
    ? '<span class="date-chip">日期：' + esc(logsState.start || logsState.end) + ' ~ ' + esc(logsState.end || logsState.start) + '<button id="btn-clear-date" title="清除日期范围">×</button></span>'
    : '';
  const exactLabels = [];
  if (logsState.exact_url && logsState.url) exactLabels.push('URL');
  if (logsState.exact_ip && logsState.ip) exactLabels.push('IP');
  const exactChip = exactLabels.length
    ? '<span class="date-chip">精确匹配：' + esc(exactLabels.join(' / ')) + '<button id="btn-clear-exact" title="切换为模糊匹配">×</button></span>'
    : '';

  const leftBtns = ro
    ? '<button class="btn btn-plain" id="btn-export">导出日志</button>'
    : '<button class="btn btn-primary" id="btn-clear">清空所有日志</button>' +
      '<button class="btn btn-plain" id="btn-black-ip">批量拉黑 IP</button>' +
      '<button class="btn btn-plain" id="btn-black-range">批量拉黑 IP 段</button>' +
      '<button class="btn btn-plain" id="btn-white-url">批量加白 URL</button>' +
      '<button class="btn btn-plain" id="btn-export">导出日志</button>';

  app.innerHTML =
    '<div class="card">' +
      '<div class="filter-row">' +
        '<select class="sel w150" id="f-website">' + optionList(filters.websites, logsState.website, '网站 请选择') + '</select>' +
        '<select class="sel w190" id="f-rule">' + optionList(filters.rules, logsState.rule, '命中规则 请选择') + '</select>' +
        '<select class="sel w150" id="f-rule-type">' + optionList(filters.rule_types, logsState.rule_type, '规则类型 请选择') + '</select>' +
        '<select class="sel w115" id="f-action">' + actionOpts + '</select>' +
        '<input class="inp w190" id="f-host" placeholder="请输入 Host，支持模糊" value="' + esc(logsState.host) + '">' +
        '<input class="inp w190" id="f-url" placeholder="请输入 URL，支持模糊" value="' + esc(logsState.url) + '">' +
        '<input class="inp w140" id="f-ip" placeholder="请输入 IP" value="' + esc(logsState.ip) + '">' +
        '<input class="inp w150" id="f-location" placeholder="请输入 IP 归属地" value="' + esc(logsState.location) + '">' +
        dateChip + exactChip +
        '<button class="btn btn-primary" id="btn-log-search">查询</button>' +
        '<button class="btn" id="btn-log-reset">重置</button>' +
      '</div>' +
      '<div class="toolbar">' +
        '<div class="left">' + leftBtns + '</div>' +
        '<div class="right">' +
          '<button class="btn btn-icon" id="btn-refresh" title="立即刷新">⟳</button>' +
          refreshSelectHtml('sel-log-refresh', logsState.refresh) +
        '</div>' +
      '</div>' +
      '<div class="table-wrap"><table class="data-table logs-table">' +
        '<thead><tr>' +
          (ro ? '' : '<th class="col-check"><input type="checkbox" id="chk-all"></th>') +
          '<th>IP</th><th>域名</th><th>URL</th><th>IP 归属地</th><th>动作</th>' +
          '<th>命中规则</th><th>类型</th><th>时间</th><th>操作</th>' +
        '</tr></thead>' +
        '<tbody>' + rows + '</tbody>' +
      '</table></div>' +
      pagerHtml(data.total || 0, logsState.page, logsState.size) +
    '</div>';

  function syncInputs() {
    const nextUrl = document.getElementById('f-url').value.trim();
    const nextIp = document.getElementById('f-ip').value.trim();
    if (nextUrl !== logsState.url) logsState.exact_url = '';
    if (nextIp !== logsState.ip) logsState.exact_ip = '';
    logsState.website = document.getElementById('f-website').value;
    logsState.rule = document.getElementById('f-rule').value;
    logsState.rule_type = document.getElementById('f-rule-type').value;
    logsState.action = document.getElementById('f-action').value;
    logsState.host = document.getElementById('f-host').value.trim();
    logsState.url = nextUrl;
    logsState.ip = nextIp;
    logsState.location = document.getElementById('f-location').value.trim();
  }
  function reload() { renderLogs(null, false); }
  function searchNow() { syncInputs(); logsState.page = 1; reload(); }
  function selected() {
    const ids = Array.prototype.slice.call(document.querySelectorAll('.logs-table .row-check:checked')).map(function (c) { return Number(c.dataset.id); });
    return items.filter(function (it) { return ids.indexOf(it.id) >= 0; });
  }

  ['f-website', 'f-rule', 'f-rule-type', 'f-action'].forEach(function (id) {
    document.getElementById(id).onchange = searchNow;
  });
  ['f-host', 'f-url', 'f-ip', 'f-location'].forEach(function (id) {
    document.getElementById(id).addEventListener('keydown', function (e) {
      if (e.key === 'Enter') searchNow();
    });
  });
  document.getElementById('btn-log-search').onclick = searchNow;
  document.getElementById('btn-log-reset').onclick = function () { resetLogsFilters(); reload(); };
  const clearDateBtn = document.getElementById('btn-clear-date');
  if (clearDateBtn) clearDateBtn.onclick = function () { logsState.start = ''; logsState.end = ''; logsState.page = 1; reload(); };
  const clearExactBtn = document.getElementById('btn-clear-exact');
  if (clearExactBtn) clearExactBtn.onclick = function () { logsState.exact_url = ''; logsState.exact_ip = ''; logsState.page = 1; reload(); };

  const chkAll = document.getElementById('chk-all');
  if (chkAll) chkAll.onchange = function () {
    document.querySelectorAll('.logs-table .row-check').forEach(function (c) { c.checked = chkAll.checked; });
  };

  if (!ro) {
    document.getElementById('btn-clear').onclick = async function () {
      if (!confirm('确定清空所有 WAF 日志吗？此操作不可恢复。')) return;
      try { const r = await postJSON('/api/logs/clear', {}); toast('已清空 ' + num(r.deleted || 0) + ' 条日志'); logsState.page = 1; reload(); }
      catch (e) { toast(e.message); }
    };
    document.getElementById('btn-black-ip').onclick = async function () {
      const sel = selected();
      if (!sel.length) { toast('请先勾选记录'); return; }
      const vals = Array.from(new Set(sel.map(function (x) { return x.ip; }).filter(Boolean)));
      try { const r = await postJSON('/api/logs/blacklist', { kind: 'ip', values: vals });
        toast('已加入黑名单 ' + (r.result.added || 0) + ' 条，跳过 ' + (r.result.skipped || 0) + ' 条'); }
      catch (e) { toast(e.message); }
    };
    document.getElementById('btn-black-range').onclick = async function () {
      const sel = selected();
      if (!sel.length) { toast('请先勾选记录'); return; }
      const vals = Array.from(new Set(sel.map(function (x) { return cidr24(x.ip); }).filter(Boolean)));
      if (!vals.length) { toast('所选记录没有可用 IPv4 地址'); return; }
      if (!confirm('将以下 /24 网段加入黑名单：\n' + vals.join('\n'))) return;
      try { const r = await postJSON('/api/logs/blacklist', { kind: 'ip_range', values: vals });
        toast('已加入黑名单 ' + (r.result.added || 0) + ' 条，跳过 ' + (r.result.skipped || 0) + ' 条'); }
      catch (e) { toast(e.message); }
    };
    document.getElementById('btn-white-url').onclick = async function () {
      const sel = selected();
      if (!sel.length) { toast('请先勾选记录'); return; }
      const vals = Array.from(new Set(sel.map(function (x) { return x.req_uri || x.uri; }).filter(Boolean)));
      try { const r = await postJSON('/api/logs/blacklist', { kind: 'url', values: vals });
        toast('已加入白名单 ' + (r.result.added || 0) + ' 条，跳过 ' + (r.result.skipped || 0) + ' 条'); }
      catch (e) { toast(e.message); }
    };
  }
  document.getElementById('btn-export').onclick = function () { window.location.href = '/api/logs/export?' + logsQueryString(); };
  document.getElementById('btn-refresh').onclick = reload;

  const refSel = document.getElementById('sel-log-refresh');
  refSel.onchange = function () {
    logsState.refresh = Number(this.value) || 0;
    setAutoRefresh(logsState.refresh, reload);
  };
  setAutoRefresh(logsState.refresh, reload);

  document.querySelector('.logs-table').addEventListener('click', async function (e) {
    const actEl = e.target.closest ? e.target.closest('[data-act]') : null;
    if (!actEl) return;
    e.preventDefault();
    const it = items.find(function (x) { return x.id === Number(actEl.dataset.id); });
    if (!it) return;
    if (actEl.dataset.act === 'detail') {
      openLogDetail(it);
    } else if (actEl.dataset.act === 'block-ip') {
      try { const r = await postJSON('/api/logs/blacklist', { kind: 'ip', values: [it.ip] });
        toast('已加入黑名单 ' + (r.result.added || 0) + ' 条，跳过 ' + (r.result.skipped || 0) + ' 条'); }
      catch (err) { toast(err.message); }
    }
  });

  bindPager(logsState, data.total || 0, reload);
}

/* ---------------- WAF 封锁记录 ---------------- */

const blocksState = { page: 1, size: 20, kw: '', status: '', refresh: 0 };

function blocksQueryString() {
  const q = new URLSearchParams();
  q.set('page', blocksState.page); q.set('size', blocksState.size);
  if (blocksState.kw) q.set('kw', blocksState.kw);
  if (blocksState.status) q.set('status', blocksState.status);
  return q.toString();
}

async function renderBlocks(params, fromRoute) {
  params = params || new URLSearchParams();
  if (fromRoute) {
    blocksState.kw = params.get('kw') || '';
    blocksState.status = params.get('status') || '';
    blocksState.page = Number(params.get('page') || 1) || 1;
  }

  const app = document.getElementById('app');
  if (!app.querySelector('.blocks-table')) {
    app.innerHTML = '<div class="loading">加载中…</div>';
  }
  let data;
  try { data = await api('/api/blocks?' + blocksQueryString()); }
  catch (e) { app.innerHTML = '<div class="error-box">加载失败：' + esc(e.message) + '</div>'; return; }

  const ro = !!appStatus.read_only;
  const items = data.items || [];
  const rows = items.length ? items.map(function (it) {
    const tag = it.status === 'blocking'
      ? '<span class="tag tag-block">' + esc(it.status_label || '封禁中') + '</span>'
      : '<span class="tag tag-free">' + esc(it.status_label || '已解封') + '</span>';
    const opLinks = '<a href="#/logs?ip=' + encodeURIComponent(it.ip) + '&exact_ip=1">日志</a>' +
      (ro ? '' : '<a href="#" data-act="unblock" data-id="' + it.id + '">解封</a><a href="#" data-act="block-ip" data-id="' + it.id + '">拉黑</a>');
    return '<tr>' +
      (ro ? '' : '<td class="col-check"><input type="checkbox" class="brow-check" data-id="' + it.id + '"></td>') +
      '<td class="num nowrap">' + esc(it.ip) + '</td>' +
      '<td class="num nowrap">' + esc(it.time) + '</td>' +
      '<td class="nowrap">' + tag + '</td>' +
      '<td class="num nowrap" title="' + esc(it.expire_at ? ('到期：' + it.expire_at) : (it.blocking_display === '永久' ? '永久' : (it.blocking_display || '-'))) + '">' + esc(it.blocking_display || '-') + '</td>' +
      '<td class="nowrap">' + esc(it.location || '-') + '</td>' +
      '<td>' + esc(it.rule || '-') + '</td>' +
      '<td class="ops">' + opLinks + '</td>' +
      '</tr>';
  }).join('') : '<tr><td colspan="' + (ro ? 7 : 8) + '" class="empty-cell">暂无数据</td></tr>';

  const statusOpts = [
    ['', '状态 全部'],
    ['blocking', '封禁中'],
    ['free', '已解封'],
  ].map(function (o) {
    return '<option value="' + o[0] + '"' + (blocksState.status === o[0] ? ' selected' : '') + '>' + o[1] + '</option>';
  }).join('');

  const leftBtns = ro
    ? '<button class="btn btn-plain" id="blk-export">导出日志</button>'
    : '<button class="btn btn-primary" id="blk-clear">清空所有日志</button>' +
      '<button class="btn btn-plain" id="blk-black-ip">批量拉黑 IP</button>' +
      '<button class="btn btn-plain" id="blk-black-range">批量拉黑 IP 段</button>' +
      '<button class="btn btn-plain" id="blk-export">导出日志</button>';

  app.innerHTML =
    '<div class="card">' +
      '<div class="toolbar" style="padding:10px 12px 6px">' +
        '<div class="left">' +
          leftBtns +
          '<span class="stat-summary num">封禁中 ' + num(data.blocking || 0) + ' / 共 ' + num(data.all || 0) + ' 条</span>' +
        '</div>' +
        '<div class="right">' +
          '<select class="sel w115" id="blk-status">' + statusOpts + '</select>' +
          '<input class="inp w150" id="blk-kw" placeholder="请输入 IP" value="' + esc(blocksState.kw) + '">' +
          '<button class="btn btn-primary" id="blk-search">查询</button>' +
          '<button class="btn" id="blk-reset">重置</button>' +
          '<button class="btn btn-icon" id="blk-refresh" title="立即刷新">⟳</button>' +
          refreshSelectHtml('sel-blk-refresh', blocksState.refresh) +
        '</div>' +
      '</div>' +
      '<div class="notice">封锁 IP 临时存储在 OpenResty 中，重启 OpenResty 会解封，可以通过拉黑功能永久拉黑</div>' +
      '<div class="table-wrap"><table class="data-table blocks-table">' +
        '<thead><tr>' +
          (ro ? '' : '<th class="col-check"><input type="checkbox" id="blk-chk-all"></th>') +
          '<th>IP</th><th>时间</th><th>状态</th><th>封锁时间</th><th>IP 归属地</th><th>命中规则</th><th>操作</th>' +
        '</tr></thead>' +
        '<tbody>' + rows + '</tbody>' +
      '</table></div>' +
      pagerHtml(data.total || 0, blocksState.page, blocksState.size) +
    '</div>';

  function reload() { renderBlocks(null, false); }
  function searchNow() {
    blocksState.kw = document.getElementById('blk-kw').value.trim();
    blocksState.status = document.getElementById('blk-status').value;
    blocksState.page = 1;
    reload();
  }
  function selected() {
    const ids = Array.prototype.slice.call(document.querySelectorAll('.blocks-table .brow-check:checked')).map(function (c) { return Number(c.dataset.id); });
    return items.filter(function (it) { return ids.indexOf(it.id) >= 0; });
  }

  document.getElementById('blk-status').onchange = searchNow;
  document.getElementById('blk-kw').addEventListener('keydown', function (e) { if (e.key === 'Enter') searchNow(); });
  document.getElementById('blk-search').onclick = searchNow;
  document.getElementById('blk-reset').onclick = function () { blocksState.kw = ''; blocksState.status = ''; blocksState.page = 1; reload(); };

  const all = document.getElementById('blk-chk-all');
  if (all) all.onchange = function () { document.querySelectorAll('.blocks-table .brow-check').forEach(function (c) { c.checked = all.checked; }); };

  if (!ro) {
    document.getElementById('blk-clear').onclick = async function () {
      if (!confirm('确定清空所有封锁记录吗？此操作不可恢复。')) return;
      try { const r = await postJSON('/api/blocks/clear', {}); toast('已清空 ' + num(r.deleted || 0) + ' 条封锁记录'); blocksState.page = 1; reload(); }
      catch (e) { toast(e.message); }
    };
    document.getElementById('blk-black-ip').onclick = async function () {
      const sel = selected();
      if (!sel.length) { toast('请先勾选记录'); return; }
      const vals = Array.from(new Set(sel.map(function (x) { return x.ip; }).filter(Boolean)));
      try { const r = await postJSON('/api/logs/blacklist', { kind: 'ip', values: vals });
        toast('已加入黑名单 ' + (r.result.added || 0) + ' 条，跳过 ' + (r.result.skipped || 0) + ' 条'); }
      catch (e) { toast(e.message); }
    };
    document.getElementById('blk-black-range').onclick = async function () {
      const sel = selected();
      if (!sel.length) { toast('请先勾选记录'); return; }
      const vals = Array.from(new Set(sel.map(function (x) { return cidr24(x.ip); }).filter(Boolean)));
      if (!vals.length) { toast('所选记录没有可用 IPv4 地址'); return; }
      if (!confirm('将以下 /24 网段加入黑名单：\n' + vals.join('\n'))) return;
      try { const r = await postJSON('/api/logs/blacklist', { kind: 'ip_range', values: vals });
        toast('已加入黑名单 ' + (r.result.added || 0) + ' 条，跳过 ' + (r.result.skipped || 0) + ' 条'); }
      catch (e) { toast(e.message); }
    };
  }
  document.getElementById('blk-export').onclick = function () { window.location.href = '/api/blocks/export?' + blocksQueryString(); };
  document.getElementById('blk-refresh').onclick = reload;

  const refSel = document.getElementById('sel-blk-refresh');
  refSel.onchange = function () {
    blocksState.refresh = Number(this.value) || 0;
    setAutoRefresh(blocksState.refresh, reload);
  };
  setAutoRefresh(blocksState.refresh, reload);

  document.querySelector('.blocks-table').addEventListener('click', async function (e) {
    const a = e.target.closest ? e.target.closest('a[data-act]') : null;
    if (!a) return;
    e.preventDefault();
    const it = items.find(function (x) { return x.id === Number(a.dataset.id); });
    if (!it) return;
    if (a.dataset.act === 'unblock') {
      try { const r = await postJSON('/api/blocks/unblock', { ids: [it.id] });
        toast(r.hint || '已解封'); reload(); }
      catch (err) { toast(err.message); }
    } else if (a.dataset.act === 'block-ip') {
      try { const r = await postJSON('/api/logs/blacklist', { kind: 'ip', values: [it.ip] });
        toast('已加入黑名单 ' + (r.result.added || 0) + ' 条，跳过 ' + (r.result.skipped || 0) + ' 条'); }
      catch (err) { toast(err.message); }
    }
  });

  bindPager(blocksState, data.total || 0, reload);
}

/* ---------------- 网站日志 (Access / Error Log) ---------------- */

const siteLogsState = { site: '', type: 'access', lines: 200, kw: '', order: 'desc', wrap: true, refresh: 0 };

function fmtBytes(n) {
  const b = Number(n || 0);
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(2) + ' MB';
  return (b / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function highlightLogLine(line, logType, kw) {
  let html = esc(line);
  if (logType === 'error') {
    html = html.replace(/\[(emerg|alert|crit|error)\]/gi, '<span class="log-lv-err">[$1]</span>');
    html = html.replace(/\[(warn)\]/gi, '<span class="log-lv-warn">[$1]</span>');
    html = html.replace(/\[(notice|info|debug)\]/gi, '<span class="log-lv-info">[$1]</span>');
  } else {
    html = html.replace(/&quot;(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s/g, '&quot;<span class="log-method">$1</span> ');
    html = html.replace(/(HTTP\/[0-9.]+&quot;\s+)([2-5]\d{2})(\s)/g, function (_, p1, code, p3) {
      const cls = 'log-st-' + code.charAt(0);
      return p1 + '<span class="' + cls + '">' + code + '</span>' + p3;
    });
  }
  if (kw) {
    try {
      const re = new RegExp('(' + escapeRegExp(esc(kw)) + ')', 'gi');
      // Avoid matching inside HTML tags we just inserted
      html = html.replace(/(<[^>]+>)|([^<]+)/g, function (m, tag, text) {
        if (tag) return tag;
        return text.replace(re, '<mark class="log-mark">$1</mark>');
      });
    } catch (e) { /* ignore */ }
  }
  return html;
}

function siteLogRefreshSelectHtml(id, currentSec) {
  const opts = [[0, '不刷新'], [3, '3秒刷新'], [5, '5秒刷新'], [10, '10秒刷新'], [30, '30秒刷新']];
  return '<select class="sel-refresh" id="' + id + '" title="自动刷新频率">' + opts.map(function (o) {
    return '<option value="' + o[0] + '"' + (o[0] === currentSec ? ' selected' : '') + '>' + o[1] + '</option>';
  }).join('') + '</select>';
}

async function renderSiteLogs(params, fromRoute) {
  params = params || new URLSearchParams();
  if (fromRoute) {
    if (params.get('site')) siteLogsState.site = params.get('site');
    if (params.get('type') === 'access' || params.get('type') === 'error') siteLogsState.type = params.get('type');
    if (params.get('kw') != null && params.has('kw')) siteLogsState.kw = params.get('kw');
  }

  const app = document.getElementById('app');
  if (!app.querySelector('#sitelog-console')) {
    app.innerHTML = '<div class="loading">加载中…</div>';
  }

  let siteList;
  try { siteList = await api('/api/site-logs/sites'); }
  catch (e) { app.innerHTML = '<div class="error-box">加载网站列表失败：' + esc(e.message) + '</div>'; return; }

  const sites = siteList.sites || [];
  if (!siteList.ready || !sites.length) {
    clearAutoRefresh();
    app.innerHTML =
      '<div class="card sitelog-empty-card">' +
        '<h3>未检测到网站日志目录</h3>' +
        '<p>请在 <code>.env</code> 中配置 <code>WAF_SITES_DIR</code>（或挂载 1Panel 站点目录）：</p>' +
        '<p><code>-v /opt/1panel/www/sites:/sites -e WAF_SITES_DIR=/sites</code></p>' +
        (siteList.sites_dir ? '<p style="color:#909399">当前探测路径：<code>' + esc(siteList.sites_dir) + '</code></p>' : '') +
      '</div>';
    return;
  }

  const validSite = sites.some(function (s) { return s.name === siteLogsState.site; });
  if (!validSite) siteLogsState.site = sites[0].name;
  const curSiteInfo = sites.find(function (s) { return s.name === siteLogsState.site; }) || sites[0];

  const q = new URLSearchParams();
  q.set('site', siteLogsState.site);
  q.set('type', siteLogsState.type);
  q.set('lines', siteLogsState.lines);
  q.set('order', siteLogsState.order);
  if (siteLogsState.kw) q.set('kw', siteLogsState.kw);

  let data;
  try { data = await api('/api/site-logs?' + q.toString()); }
  catch (e) { app.innerHTML = '<div class="error-box">读取日志失败：' + esc(e.message) + '</div>'; return; }

  const ro = !!appStatus.read_only;
  const siteOpts = sites.map(function (s) {
    return '<option value="' + esc(s.name) + '"' + (s.name === siteLogsState.site ? ' selected' : '') + '>' + esc(s.name) + '</option>';
  }).join('');
  const lineOpts = [100, 200, 500, 1000, 2000].map(function (n) {
    return '<option value="' + n + '"' + (n === siteLogsState.lines ? ' selected' : '') + '>最近 ' + n + ' 行</option>';
  }).join('');
  const orderOpts = [
    ['desc', '最新在前'],
    ['asc', '正序（最新在底）'],
  ].map(function (o) {
    return '<option value="' + o[0] + '"' + (o[0] === siteLogsState.order ? ' selected' : '') + '>' + o[1] + '</option>';
  }).join('');

  const lines = data.lines || [];
  let consoleHtml;
  if (!data.exists) {
    consoleHtml = '<div class="log-empty">该网站暂无 ' + esc(siteLogsState.type === 'error' ? 'error.log' : 'access.log') + ' 文件</div>';
  } else if (!lines.length) {
    consoleHtml = '<div class="log-empty">' + (siteLogsState.kw ? '未匹配到包含「' + esc(siteLogsState.kw) + '」的日志行' : '日志文件为空') + '</div>';
  } else {
    consoleHtml = lines.map(function (ln, idx) {
      return '<div class="log-line"><span class="log-ln">' + (idx + 1) + '</span><span class="log-text">' + highlightLogLine(ln, siteLogsState.type, siteLogsState.kw) + '</span></div>';
    }).join('');
  }

  const accSizeTag = curSiteInfo.has_access ? '<span class="seg-size">' + fmtBytes(curSiteInfo.access_size) + '</span>' : '<span class="seg-size">无</span>';
  const errSizeTag = curSiteInfo.has_error ? '<span class="seg-size">' + fmtBytes(curSiteInfo.error_size) + '</span>' : '<span class="seg-size">无</span>';

  app.innerHTML =
    '<div class="card">' +
      '<div class="sitelog-bar">' +
        '<div class="left">' +
          '<select class="sel w220" id="sl-site" title="选择网站">' + siteOpts + '</select>' +
          '<div class="seg sitelog-seg" id="sl-type">' +
            '<button data-type="access" class="' + (siteLogsState.type === 'access' ? 'active' : '') + '">Access Log ' + accSizeTag + '</button>' +
            '<button data-type="error" class="' + (siteLogsState.type === 'error' ? 'active' : '') + '">Error Log ' + errSizeTag + '</button>' +
          '</div>' +
          '<select class="sel w115" id="sl-lines" title="展示行数">' + lineOpts + '</select>' +
          '<select class="sel w140" id="sl-order" title="排列顺序">' + orderOpts + '</select>' +
          '<input class="inp w220" id="sl-kw" placeholder="关键字过滤（IP / URL / 状态码）" value="' + esc(siteLogsState.kw) + '">' +
          '<button class="btn btn-primary" id="sl-search">查询</button>' +
          '<button class="btn" id="sl-reset">重置</button>' +
        '</div>' +
        '<div class="right">' +
          '<button class="btn btn-plain" id="sl-download"' + (data.exists ? '' : ' disabled') + '>下载日志</button>' +
          '<button class="btn" id="sl-copy"' + (lines.length ? '' : ' disabled') + '>复制</button>' +
          (ro ? '' : '<button class="btn" id="sl-clear"' + (data.exists ? '' : ' disabled') + '>清空日志</button>') +
          '<button class="btn btn-icon" id="sl-refresh" title="立即刷新">⟳</button>' +
          siteLogRefreshSelectHtml('sl-auto-refresh', siteLogsState.refresh) +
        '</div>' +
      '</div>' +
      '<div class="sitelog-meta">' +
        '<div class="sitelog-meta-left">' +
          '<span>文件：<strong style="font-weight:500;color:#303133">' + esc(data.path || '-') + '</strong></span>' +
          '<span class="num">大小：' + fmtBytes(data.size) + '</span>' +
          '<span class="num">更新时间：' + esc(data.mod_time || '-') + '</span>' +
          '<span class="num">当前显示 ' + num(data.total_lines || 0) + ' 行' + (data.truncated ? '（仅展示末尾部分）' : '') + '</span>' +
        '</div>' +
        '<div class="sitelog-meta-right">' +
          '<label class="chk-inline"><input type="checkbox" id="sl-wrap"' + (siteLogsState.wrap ? ' checked' : '') + '> 自动换行</label>' +
        '</div>' +
      '</div>' +
      '<div id="sitelog-console" class="log-console' + (siteLogsState.wrap ? '' : ' nowrap-lines') + '">' + consoleHtml + '</div>' +
    '</div>';

  const consoleEl = document.getElementById('sitelog-console');
  if (siteLogsState.order === 'asc' && consoleEl) {
    consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function reload() { renderSiteLogs(null, false); }
  function searchNow() {
    siteLogsState.kw = document.getElementById('sl-kw').value.trim();
    reload();
  }

  document.getElementById('sl-site').onchange = function () { siteLogsState.site = this.value; reload(); };
  document.querySelectorAll('#sl-type button').forEach(function (b) {
    b.onclick = function () {
      siteLogsState.type = b.getAttribute('data-type');
      reload();
    };
  });
  document.getElementById('sl-lines').onchange = function () { siteLogsState.lines = Number(this.value) || 200; reload(); };
  document.getElementById('sl-order').onchange = function () { siteLogsState.order = this.value; reload(); };
  document.getElementById('sl-kw').addEventListener('keydown', function (e) { if (e.key === 'Enter') searchNow(); });
  document.getElementById('sl-search').onclick = searchNow;
  document.getElementById('sl-reset').onclick = function () { siteLogsState.kw = ''; reload(); };

  document.getElementById('sl-wrap').onchange = function () {
    siteLogsState.wrap = this.checked;
    if (consoleEl) consoleEl.classList.toggle('nowrap-lines', !this.checked);
  };

  document.getElementById('sl-download').onclick = function () {
    if (!data.exists) return;
    window.location.href = '/api/site-logs/download?site=' + encodeURIComponent(siteLogsState.site) + '&type=' + encodeURIComponent(siteLogsState.type);
  };
  document.getElementById('sl-copy').onclick = function () {
    if (!lines.length) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(lines.join('\n')).then(function () { toast('已复制 ' + lines.length + ' 行日志'); }).catch(function () { toast('复制失败'); });
    } else {
      toast('当前浏览器不支持剪贴板 API');
    }
  };
  if (!ro) {
    document.getElementById('sl-clear').onclick = async function () {
      if (!data.exists) return;
      if (!confirm('确定清空 ' + siteLogsState.site + ' 的 ' + siteLogsState.type + '.log 吗？此操作不可恢复。')) return;
      try {
        await postJSON('/api/site-logs/clear', { site: siteLogsState.site, type: siteLogsState.type });
        toast('已清空日志文件');
        reload();
      } catch (e) { toast(e.message); }
    };
  }
  document.getElementById('sl-refresh').onclick = reload;

  const autoSel = document.getElementById('sl-auto-refresh');
  autoSel.onchange = function () {
    siteLogsState.refresh = Number(this.value) || 0;
    setAutoRefresh(siteLogsState.refresh, reload);
  };
  setAutoRefresh(siteLogsState.refresh, reload);
}

/* ---------------- boot ---------------- */

function init() {
  if (!location.hash) location.hash = '#/overview';
  const topMeta = document.getElementById('topbar-meta');
  if (topMeta) {
    topMeta.addEventListener('click', function (e) {
      const btn = e.target && e.target.closest ? e.target.closest('#btn-logout') : null;
      if (btn) {
        e.preventDefault();
        doLogout(btn);
      }
    });
  }
  window.addEventListener('hashchange', route);
  window.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeModal(); });
  window.addEventListener('resize', function () { charts.forEach(function (c) { try { c.resize(); } catch (e) { /* ignore */ } }); });
  route();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
