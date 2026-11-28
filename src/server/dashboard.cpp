#include "dashboard.h"

namespace cpp_tunnel {
namespace server {

namespace {

const char kDashboardHtml[] = R"HTML(<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>cpp-tunnel monitor</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f5f7fb;color:#1f2937}
header{background:#111827;color:#fff;padding:16px 24px;display:flex;flex-wrap:wrap;gap:12px 24px;align-items:center;justify-content:space-between}
header h1{margin:0;font-size:20px}
.powered{font-size:13px;color:#9ca3af}
.powered a{color:#93c5fd;text-decoration:none}
.powered a:hover{text-decoration:underline}
main{padding:20px 24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
.card{background:#fff;border-radius:10px;padding:14px 16px;box-shadow:0 1px 3px #0001}
.card .label{color:#6b7280;font-size:13px}
.card .value{font-size:24px;font-weight:650;margin-top:4px}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:14px;color:#4b5563;font-size:14px}
.toolbar select,.toolbar button{border:1px solid #d1d5db;background:#fff;border-radius:7px;padding:6px 10px;font:inherit;color:#374151;cursor:pointer}
details.client{background:#fff;border-radius:10px;box-shadow:0 1px 3px #0001;margin-bottom:12px;overflow:hidden}
details.client>summary{cursor:pointer;padding:12px 16px;display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center;list-style:none;user-select:none}
details.client>summary::-webkit-details-marker{display:none}
details.client>summary::before{content:'▸';color:#6b7280;transition:transform .15s}
details.client[open]>summary::before{transform:rotate(90deg)}
details.channel{margin:0 0 10px;border:1px solid #eef1f5;border-radius:9px;overflow:hidden}
details.channel>summary{cursor:pointer;padding:9px 12px;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;list-style:none;background:#f9fafb;user-select:none}
details.channel>summary::-webkit-details-marker{display:none}
details.channel>summary::before{content:'▸';color:#6b7280;transition:transform .15s}
details.channel[open]>summary::before{transform:rotate(90deg)}
.client-name{font-size:16px;font-weight:650}
.channel-name{font-weight:600}
.client-id{color:#6b7280;font-size:13px}
.badge{font-size:12px;padding:2px 8px;border-radius:999px;background:#e5e7eb;color:#4b5563}
.badge.online{background:#d1fae5;color:#047857}
.badge.offline{background:#fee2e2;color:#b91c1c}
.badge.type{background:#e0e7ff;color:#3730a3}
.meta{color:#6b7280;font-size:13px}
table{width:100%;border-collapse:collapse}
th,td{padding:9px 12px;border-top:1px solid #eef1f5;text-align:left;font-size:14px;white-space:nowrap}
th{background:#f9fafb;color:#4b5563;font-weight:600;border-top:0}
.muted{color:#9ca3af}
.num{text-align:right;font-variant-numeric:tabular-nums}
.est{color:#047857;font-weight:600}
.direction-group{margin:0 16px 14px}
.direction-group>h3{font-size:14px;margin:0 0 9px;color:#374151;font-weight:600}
.direction-group>h3 .meta{font-weight:400;font-size:12px;margin-left:8px}
</style>
</head>
<body>
<header><h1>cpp-tunnel monitor</h1><div class="powered">powered by <a href="https://github.com/cpp-main/cpp-tbox" target="_blank" rel="noopener noreferrer">cpp-tbox</a></div></header>
<main>
<div class="cards">
<div class="card"><div class="label">在线客户端</div><div class="value" id="online">-</div></div>
<div class="card"><div class="label">活动连接</div><div class="value" id="channels">-</div></div>
<div class="card"><div class="label">总上行速度</div><div class="value" id="upspeed">-</div></div>
<div class="card"><div class="label">总下行速度</div><div class="value" id="downspeed">-</div></div>
<div class="card"><div class="label">累计上行</div><div class="value" id="uptotal">-</div></div>
<div class="card"><div class="label">累计下行</div><div class="value" id="downtotal">-</div></div>
</div>
<div class="toolbar">
  <label>排序：
    <select id="sortField">
      <option value="duration_seconds">时长</option>
      <option value="up_kb_s">上行速率</option>
      <option value="down_kb_s">下行速率</option>
      <option value="total_kb_s">总速率</option>
      <option value="up_bytes">上行总量</option>
      <option value="down_bytes">下行总量</option>
      <option value="total_bytes">总流量</option>
    </select>
  </label>
  <button id="sortDir">降序</button>
</div>
<div id="groups"><div class="muted">loading...</div></div>
</main>
<script>
const expanded = {};
const groupsEl = document.getElementById('groups');
const sortFieldEl = document.getElementById('sortField');
const sortDirEl = document.getElementById('sortDir');
let sortField = 'duration_seconds';
let sortDesc = true;
let lastRows = [];

function fmtBytes(n){
  if(n < 1024) return n + ' B';
  const u=['KB','MB','GB','TB']; let v=n/1024, i=0;
  while(v>=1024 && i<u.length-1){v/=1024;i++;}
  return v.toFixed(v>=100?0:1)+' '+u[i];
}
function fmtDuration(s){
  s=Math.floor(s); const h=Math.floor(s/3600), m=Math.floor((s%3600)/60), r=s%60;
  if(h) return h+'h '+m+'m'; if(m) return m+'m '+r+'s'; return r+'s';
}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

groupsEl.addEventListener('toggle', e => {
  const details = e.target;
  if (details && details.tagName === 'DETAILS' && details.dataset.key)
    expanded[details.dataset.key] = details.open;
}, true);

function sortValue(row, field){
  if (field === 'total_kb_s')
    return (row.up_kb_s || 0) + (row.down_kb_s || 0);
  if (field === 'total_bytes')
    return (row.up_bytes || 0) + (row.down_bytes || 0);
  return row[field] || 0;
}
function sortSessions(rows){
  return rows.slice().sort((a, b) => {
    const diff = sortValue(a, sortField) - sortValue(b, sortField);
    if (diff !== 0)
      return sortDesc ? -diff : diff;
    return String(a.peer || '').localeCompare(String(b.peer || ''));
  });
}

sortFieldEl.addEventListener('change', () => {
  sortField = sortFieldEl.value;
  renderGroups(lastRows);
});
sortDirEl.addEventListener('click', () => {
  sortDesc = !sortDesc;
  sortDirEl.textContent = sortDesc ? '降序' : '升序';
  renderGroups(lastRows);
});

function ensureClient(clients, row){
  const key = row.client_id || row.peer || 'unknown';
  let g = clients.get(key);
  if (!g) {
    g = {
      id: key,
      name: row.client_name || row.client_id || key,
      client_ips: new Set(),
      online: false,
      sessions: [],
      up_kb_s: 0, down_kb_s: 0, up_bytes: 0, down_bytes: 0
    };
    clients.set(key, g);
  }
  if (row.client_name)
    g.name = row.client_name;
  if (row.client_ip && row.client_ip.length)
    g.client_ips.add(row.client_ip);
  if (row.presence || row.state !== 'closed')
    g.online = true;
  return g;
}

function renderClients(rows){
  const clients = new Map();

  // 先用 presence 行建立在线 client，保证没有业务连接时也能展示
  for (const row of rows) {
    if (row.presence)
      ensureClient(clients, row);
  }

  // 再把业务连接挂到对应 client 上
  for (const row of rows) {
    if (row.presence)
      continue;
    const g = ensureClient(clients, row);
    g.up_kb_s += row.up_kb_s || 0;
    g.down_kb_s += row.down_kb_s || 0;
    g.up_bytes += row.up_bytes || 0;
    g.down_bytes += row.down_bytes || 0;
    g.sessions.push(row);
  }

  const html = [];
  for (const g of Array.from(clients.values()).sort((a,b)=>a.name.localeCompare(b.name))) {
    const clientKey = 'C:' + g.id;
    const clientOpen = expanded[clientKey] !== false;
    const clientIps = Array.from(g.client_ips).map(esc).join(', ');
    const idPart = g.name !== g.id
        ? `<span class="client-id">${esc(g.id)}</span>` : '';

    const dirHtml = [];
    for (const dir of ['forward', 'reverse']) {
      const dirSessions = g.sessions.filter(x => (x.direction === 'reverse' ? 'reverse' : 'forward') === dir);
      if (!dirSessions.length)
        continue;

      const channelMap = new Map();
      for (const row of dirSessions) {
        const channelName = row.channel || '-';
        const channelKey = channelName + '|' + (row.remote || '-') + '|' + (row.proto || '-');
        let ch = channelMap.get(channelKey);
        if (!ch) {
          ch = {
            key: channelKey,
            name: channelName,
            remote: row.remote || '-',
            proto: row.proto || '-',
            sessions: []
          };
          channelMap.set(channelKey, ch);
        }
        ch.sessions.push(row);
      }

      const channelHtml = [];
      for (const ch of Array.from(channelMap.values()).sort((a,b)=>a.name.localeCompare(b.name))) {
        const chKey = 'H:' + dir + ':' + g.id + ':' + ch.key;
        const chOpen = expanded[chKey] !== false;
        const sessionRows = sortSessions(ch.sessions).map(x => `<tr>
          <td>${esc(x.source||'-')}</td>
          <td class="${x.state==='established'?'est':''}">${esc(x.state||'-')}</td>
          <td class="num">${(x.up_kb_s||0).toFixed(1)}</td>
          <td class="num">${(x.down_kb_s||0).toFixed(1)}</td>
          <td class="num">${fmtBytes(x.up_bytes||0)}</td>
          <td class="num">${fmtBytes(x.down_bytes||0)}</td>
          <td class="num">${fmtDuration(x.duration_seconds||0)}</td>
        </tr>`).join('');

        channelHtml.push(`<details class="channel" data-key="${esc(chKey)}" ${chOpen ? 'open' : ''}>
          <summary>
            <span class="channel-name">${esc(ch.name)}</span>
            <span class="badge type">${esc(ch.proto)}</span>
            <span class="meta">${esc(ch.remote)}</span>
            <span class="meta">${ch.sessions.length} 个连接</span>
          </summary>
          <table>
            <thead><tr>
              <th>客户端地址</th><th>状态</th>
              <th class="num">上行 KB/s</th><th class="num">下行 KB/s</th>
              <th class="num">上行总量</th><th class="num">下行总量</th><th class="num">时长</th>
            </tr></thead>
            <tbody>${sessionRows || '<tr><td colspan="7" class="muted">暂无连接</td></tr>'}</tbody>
          </table>
        </details>`);
      }

      dirHtml.push(`<div class="direction-group">
        <h3>${dir === 'reverse' ? '反向代理' : '正向代理'} <span class="meta">${channelMap.size} 个通道 / ${dirSessions.length} 个连接</span></h3>
        ${channelHtml.join('')}
      </div>`);
    }

    html.push(`<details class="client" data-key="${esc(clientKey)}" ${clientOpen ? 'open' : ''}>
      <summary>
        <span class="client-name">${esc(g.name)}</span>
        ${idPart}
        <span class="badge ${g.online?'online':'offline'}">${g.online?'online':'offline'}</span>
        <span class="meta">client IP: ${clientIps || '-'}</span>
        <span class="meta">↑ ${g.up_kb_s.toFixed(1)} KB/s · ↓ ${g.down_kb_s.toFixed(1)} KB/s · 累计 ↑ ${fmtBytes(g.up_bytes)} / ↓ ${fmtBytes(g.down_bytes)}</span>
      </summary>
      ${dirHtml.length ? dirHtml.join('') : '<div class="muted" style="padding:0 16px 14px">暂无连接</div>'}
    </details>`);
  }

  return html.length ? html.join('') : '<div class="muted">暂无在线客户端</div>';
}

function renderGroups(rows){
  lastRows = rows;
  const onlineIds = new Set();
  let channelCount = 0;

  for (const row of rows) {
    if (row.client_id && (row.presence || row.state !== 'closed'))
      onlineIds.add(row.client_id);
    if (!row.presence)
      ++channelCount;
  }

  groupsEl.innerHTML = renderClients(rows);
  document.getElementById('online').textContent = onlineIds.size;
  document.getElementById('channels').textContent = channelCount;
}

async function refresh(){
  try{
    const r = await fetch('/api/stats', {cache:'no-store'});
    const d = await r.json();
    const s = d.summary || {}, rows = d.sessions || [];
    document.getElementById('upspeed').textContent = (s.up_kb_s||0).toFixed(1)+' KB/s';
    document.getElementById('downspeed').textContent = (s.down_kb_s||0).toFixed(1)+' KB/s';
    document.getElementById('uptotal').textContent = fmtBytes(s.up_bytes||0);
    document.getElementById('downtotal').textContent = fmtBytes(s.down_bytes||0);
    renderGroups(rows);
  }catch(e){
    groupsEl.innerHTML = '<div class="muted">获取状态失败: ' + esc(e) + '</div>';
  }
}
refresh(); setInterval(refresh, 1000);
</script>
</body>
</html>)HTML";

}

const char* GetDashboardHtml()
{
    return kDashboardHtml;
}

}
}