// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Persistent Traffic Analytics & Client Leaderboard

import {
  h, clearEl, createAutoRefresh, preserveUiState, fmtBytes, fmtBitRate, fmtTimestamp,
  renderAlert, renderBadge, renderButton, renderCard, renderDataTable,
  renderField, renderModalActions, renderSelect, renderStatTile, renderTabs,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';

const RANGES = [{ id: '24h', label: '24 小时' }, { id: '7d', label: '7 天' }, { id: '30d', label: '30 天' }, { id: 'all', label: '全部' }];
const FLUSH_OPTS = [['300', '5 分钟'], ['900', '15 分钟'], ['1800', '30 分钟'], ['3600', '1 小时'], ['21600', '6 小时'], ['86400', '24 小时']];
let chartUid = 0;

const monoR = (txt, bold) => h(bold ? 'strong' : 'span', { class: 'mono', style: { display: 'block', textAlign: 'right' } }, txt);
const headRow = (title, badge, right) => h('div', { class: 'spread' }, h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, title), badge), right);

function exportFile(fmt) {
  const a = h('a', { href: `/api/traffic/history/export?format=${encodeURIComponent(fmt)}`, download: `ferro-traffic-stats.${fmt}`, hidden: true });
  document.body.appendChild(a);
  a.click();
  setTimeout(() => a.remove(), 500);
}

function renderChart(series) {
  if (!Array.isArray(series) || !series.some((s) => Number(s?.rx_bytes || 0) > 0 || Number(s?.tx_bytes || 0) > 0)) {
    return h('div', { class: 'empty-box' }, '当前所选周期暂无流量记录，后台每 10 秒自动采样');
  }
  const W = 760, H = 212, pL = 72, pR = 16, pT = 16, pB = 28, pW = W - pL - pR, pH = H - pT - pB, bY = pT + pH;
  const maxB = Math.max(1024, ...series.map((s) => Math.max(Number(s.rx_bytes || 0), Number(s.tx_bytes || 0)) * 1.15));
  const n = series.length, slotW = pW / n, bW = Math.max(3, Math.min(18, slotW * 0.34)), gap = Math.max(1.5, Math.min(3.5, slotW * 0.08)), step = Math.max(1, Math.ceil(n / 7));
  const gradId = `fhGrad${++chartUid}`;
  const nodes = [
    svgEl('defs', {}, svgEl('linearGradient', { id: gradId, x1: 0, y1: 0, x2: 0, y2: 1 },
      svgEl('stop', { offset: '0%', 'stop-color': 'var(--chart-down)', 'stop-opacity': '0.16' }),
      svgEl('stop', { offset: '100%', 'stop-color': 'var(--chart-down)', 'stop-opacity': '0.01' }))),
  ];

  for (const r of [1, 0.5, 0]) {
    const y = (pT + (1 - r) * pH).toFixed(1);
    nodes.push(
      svgEl('line', { x1: pL, y1: y, x2: W - pR, y2: y, stroke: 'var(--line)', 'stroke-width': 1, 'stroke-dasharray': r ? '4,4' : null }),
      svgEl('text', { x: pL - 8, y: (+y + 3.5).toFixed(1), 'text-anchor': 'end', fill: 'var(--muted)', 'font-size': 10.5, 'font-family': 'var(--mono)' }, r ? fmtBytes(maxB * r) : '0')
    );
  }
  if (n >= 2) {
    const pts = series.map((it, i) => [pL + (i + 0.5) * slotW, bY - Math.min(1, Math.max(0, Number(it?.rx_bytes || 0)) / maxB) * pH]);
    const lineD = pts.map(([x, y], i) => `${i ? 'L' : 'M'} ${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    nodes.push(
      svgEl('path', { d: `${lineD} L ${pts[n - 1][0].toFixed(1)},${bY} L ${pts[0][0].toFixed(1)},${bY} Z`, fill: `url(#${gradId})` }),
      svgEl('path', { d: lineD, fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 1.4, opacity: '0.45' })
    );
  }

  const band = svgEl('rect', { x: pL, y: pT, width: slotW.toFixed(1), height: pH, rx: 4, fill: 'var(--hl)', opacity: '0.7', style: 'display:none' });
  nodes.push(band);

  for (let i = 0; i < n; i++) {
    const it = series[i] || {}, rx = Math.max(0, Number(it.rx_bytes || 0)), tx = Math.max(0, Number(it.tx_bytes || 0));
    const sX = pL + i * slotW, x0 = sX + (slotW - bW * 2 - gap) / 2;
    const rxH = rx ? Math.max(2, Math.min(1, rx / maxB) * pH) : 0;
    const txH = tx ? Math.max(2, Math.min(1, tx / maxB) * pH) : 0;
    nodes.push(svgEl('g', {},
      rxH ? svgEl('rect', { x: x0.toFixed(1), y: (bY - rxH).toFixed(1), width: bW.toFixed(1), height: rxH.toFixed(1), rx: 2.5, fill: 'var(--chart-down)' }) : null,
      txH ? svgEl('rect', { x: (x0 + bW + gap).toFixed(1), y: (bY - txH).toFixed(1), width: bW.toFixed(1), height: txH.toFixed(1), rx: 2.5, fill: 'var(--chart-up)' }) : null));
    const isLast = i === n - 1, nearLast = isLast && n > 1 && (n - 1) % step !== 0 && ((n - 1) % step) < step * 0.45;
    if ((i % step === 0 && !nearLast) || isLast) {
      nodes.push(svgEl('text', { x: Math.min(W - pR - 14, Math.max(pL + 14, sX + slotW / 2)).toFixed(1), y: H - 8, 'text-anchor': 'middle', fill: 'var(--muted)', 'font-size': 10.5, 'font-family': 'var(--mono)' }, String(it.label || `#${i + 1}`)));
    }
  }

  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, style: 'width:100%;height:auto;max-height:240px;display:block', role: 'img', 'aria-label': '流量趋势图' }, ...nodes);
  const tip = h('div', { class: 'chart-tip mono', style: { display: 'none' } });
  const wrap = h('div', { style: { position: 'relative', width: '100%', cursor: 'crosshair' } }, svg, tip);
  const showAt = (cx) => {
    const rect = svg.getBoundingClientRect ? svg.getBoundingClientRect() : null;
    if (!rect || !rect.width) return;
    const sx = ((cx - rect.left) / rect.width) * W;
    if (sx < pL || sx > W - pR) { band.style.display = tip.style.display = 'none'; return; }
    const idx = Math.max(0, Math.min(n - 1, Math.floor((sx - pL) / slotW)));
    const it = series[idx] || {}, rx = Math.max(0, Number(it.rx_bytes || 0)), tx = Math.max(0, Number(it.tx_bytes || 0));
    band.setAttribute('x', (pL + idx * slotW).toFixed(1));
    band.style.display = tip.style.display = '';
    tip.textContent = `${it.label || `#${idx + 1}`} · ↓ ${fmtBytes(rx)} · ↑ ${fmtBytes(tx)} · 合计 ${fmtBytes(rx + tx)}`;
  };
  wrap.addEventListener('mousemove', (e) => showAt(e.clientX));
  wrap.addEventListener('touchstart', (e) => { if (e.touches?.[0]) showAt(e.touches[0].clientX); }, { passive: true });
  wrap.addEventListener('touchmove', (e) => { if (e.touches?.[0]) showAt(e.touches[0].clientX); }, { passive: true });
  wrap.addEventListener('mouseleave', () => { band.style.display = tip.style.display = 'none'; });
  return wrap;
}

export async function renderHistoryTab(ctx, _reload, readOnly = false) {
  const host = h('div', { class: 'stack' });
  let range = '24h', reqSeq = 0;
  createAutoRefresh({
    root: host,
    ctx,
    event: 'history.delta',
    onData: (payload) => {
      if (payload && typeof payload === 'object' && range === '24h') {
        ctx.api?.primeCache?.('/api/traffic/history?range=24h', payload, 5000);
        preserveUiState(host, load);
      }
    },
    intervalMs: 10000,
    onTick: () => load(),
  });

  async function postHistory(body, okMsg, btn) {
    if (btn) btn.disabled = true;
    try {
      const res = await ctx.api.post('/api/traffic/history', body, { timeoutMs: 20000 });
      ctx.store.toast(okMsg, 'ok');
      await load();
      return res || true;
    } catch (err) {
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
      return null;
    } finally {
      if (btn) btn.disabled = readOnly;
    }
  }

  function openClear() {
    const go = renderButton('确认清空', 'btn-danger', async () => {
      if (await postHistory({ action: 'clear' }, '已清空历史统计', go)) { ctx.store.closeModal(); ctx.store.closeDrawer(); }
    }, { disabled: readOnly });
    ctx.store.openModal('清空流量统计', renderAlert('warn', '操作不可恢复', '确定清空全部小时 / 天 / 月接口与终端流量记录及本地文件吗？'), renderModalActions(ctx, go));
  }

  function openSettings(data, flushSec) {
    const intSel = renderSelect(FLUSH_OPTS, String(flushSec), { disabled: readOnly }, (v) => `${v} 秒`);
    const lastFlushDd = h('dd', { class: 'mono' }, fmtTimestamp(data?.last_flush_ts));
    const refreshFlushTs = (res) => { if (res && typeof res === 'object' && res.last_flush_ts != null) lastFlushDd.textContent = fmtTimestamp(res.last_flush_ts); };
    const saveInt = renderButton('保存', 'btn-sm btn-primary', async () => refreshFlushTs(await postHistory({ action: 'set_config', flush_interval_sec: Number(intSel.value) }, '自动保存周期已更新', saveInt)), { disabled: readOnly });
    const flushBtn = renderButton('立即保存至闪存', 'btn-sm', async () => refreshFlushTs(await postHistory({ action: 'flush' }, '统计已落盘保存', flushBtn)), { disabled: readOnly });

    ctx.store.openDrawer('统计设置与导出', h('div', { class: 'stack', style: { gap: '14px' } },
      h('div', { class: 'soft-panel', style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
        h('strong', { style: { fontSize: '13.5px' } }, '数据导出'),
        h('div', { class: 'row', style: { gap: '8px' } }, renderButton('导出 CSV', 'btn-sm btn-primary', () => exportFile('csv')), renderButton('导出 JSON', 'btn-sm', () => exportFile('json')))
      ),
      h('div', { class: 'soft-panel', style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
        h('strong', { style: { fontSize: '13.5px' } }, '持久化配置'),
        renderField('自动落盘间隔', h('div', { class: 'row', style: { gap: '8px' } }, intSel, saveInt)),
        h('dl', { class: 'kv-list' }, h('dt', null, '路径'), h('dd', { class: 'mono' }, data?.persist_path || '/etc/ferro/traffic-stats.json'), h('dt', null, '上次保存'), lastFlushDd),
        h('div', { class: 'row' }, flushBtn)
      ),
      h('div', { class: 'soft-panel', style: { display: 'flex', flexDirection: 'column', gap: '8px', borderColor: 'var(--rose-border)' } },
        h('strong', { style: { fontSize: '13.5px', color: 'var(--red)' } }, '维护操作'),
        h('div', { class: 'row' }, renderButton('清空全部历史统计', 'btn-sm btn-danger', openClear, { disabled: readOnly }))
      )
    ), { subtitle: '导出备份与持久化管理' });
  }

  async function load() {
    const seq = ++reqSeq, reqRange = range;
    let data;
    try { data = await ctx.api.get(`/api/traffic/history?range=${encodeURIComponent(reqRange)}`); }
    catch (err) {
      if (seq !== reqSeq) return;
      clearEl(host);
      host.appendChild(renderAlert('danger', '加载流量统计失败', String(err?.message || err)));
      host.appendChild(h('div', { class: 'row' }, renderButton('重试', 'btn-sm btn-primary', load)));
      return;
    }
    if (seq !== reqSeq || (data?.range && data.range !== reqRange)) return;
    clearEl(host);

    const sum = data?.summary || {};
    const series = Array.isArray(data?.series) ? data.series : [];
    const ifaces = Array.isArray(data?.interfaces) ? data.interfaces : [];
    const clients = [...(Array.isArray(data?.clients) ? data.clients : [])].sort((a, b) => (Number(b.rx_bytes || 0) + Number(b.tx_bytes || 0)) - (Number(a.rx_bytes || 0) + Number(a.tx_bytes || 0)));
    const totCli = clients.reduce((s, c) => s + Number(c.rx_bytes || 0) + Number(c.tx_bytes || 0), 0);
    const flushSec = Number(data?.flush_interval_sec || 900);
    const rObj = RANGES.find((r) => r.id === reqRange) || RANGES[0];
    const rxTot = Number(sum.total_rx_bytes ?? series.reduce((s, b) => s + Number(b?.rx_bytes || 0), 0));
    const txTot = Number(sum.total_tx_bytes ?? series.reduce((s, b) => s + Number(b?.tx_bytes || 0), 0));

    const nodes = [
      h('div', { class: 'spread', style: { gap: '12px' } },
        renderTabs(RANGES, reqRange, (id) => { if (id !== range) { range = id; load(); } }),
        h('div', { class: 'row', style: { gap: '8px' } },
          renderButton('导出 CSV', 'btn-sm btn-primary', () => exportFile('csv')),
          renderButton('统计设置', 'btn-sm', () => openSettings(data, flushSec))
        )
      ),
      h('div', { class: 'stat-grid' },
        renderStatTile('周期总下载 (RX)', fmtBytes(rxTot), `${rObj.label} 累计下行`, 'info'),
        renderStatTile('周期总上传 (TX)', fmtBytes(txTot), `${rObj.label} 累计上行`, 'ok'),
        renderStatTile('峰值瞬时速率', `↓${fmtBitRate(sum.peak_rx_bps ?? 0)} / ↑${fmtBitRate(sum.peak_tx_bps ?? 0)}`, `活跃终端 ${sum.client_count ?? clients.length} 台 · ${Math.max(1, Math.round(flushSec / 60))} 分钟落盘`, 'neutral')
      ),
      renderCard(
        headRow('流量趋势', renderBadge('muted', rObj.label), renderButton('刷新', 'btn-sm', load)),
        h('div', { class: 'stack', style: { gap: '10px' } },
          h('div', { class: 'spread', style: { fontSize: '12.5px', color: 'var(--ink-2)' } },
            h('div', { class: 'res-legend' },
              h('span', null, h('i', { class: 'res-dot', style: { background: 'var(--chart-down)' } }), '下载 RX'),
              h('span', null, h('i', { class: 'res-dot', style: { background: 'var(--chart-up)' } }), '上传 TX')),
            h('span', { class: 'mono hint' }, `合计 ${fmtBytes(rxTot + txTot)}`)
          ),
          renderChart(series)
        )
      ),
      renderCard(
        headRow(`终端流量排行 (${clients.length})`, renderBadge('muted', '累计统计'), renderButton('管理终端 →', 'btn-sm btn-ghost', () => ctx.store.navigate('clients/list'))),
        renderDataTable([
          { key: 'rank', label: '排名', render: (r) => { const k = clients.indexOf(r) + 1; return renderBadge(k <= 3 ? 'info' : 'muted', `#${k}`); } },
          {
            key: 'hostname', label: '终端设备',
            render: (r) => h('div', null,
              h('button', { type: 'button', class: 'res-link', style: { fontSize: '13.5px', fontWeight: 620, textAlign: 'left' }, onClick: () => ctx.store.navigate('clients/list') }, r.hostname || '未命名终端'),
              h('div', { class: 'mono hint' }, [r.ip, r.mac].filter(Boolean).join(' · ') || '--')),
          },
          {
            key: 'share', label: '占比',
            render: (r) => {
              const pct = totCli > 0 ? Math.min(100, ((Number(r.rx_bytes || 0) + Number(r.tx_bytes || 0)) / totCli) * 100) : 0;
              return h('div', { class: 'row', style: { gap: '8px', minWidth: '120px', flexWrap: 'nowrap' } },
                h('div', { class: 'pbar', style: { flex: 1 } }, h('i', { style: { width: `${pct.toFixed(1)}%`, background: 'var(--chart-down)' } })),
                h('span', { class: 'mono', style: { fontSize: '12px', minWidth: '42px', textAlign: 'right' } }, `${pct.toFixed(1)}%`));
            },
          },
          { key: 'rx_bytes', label: '下载', align: 'right', render: (r) => monoR(fmtBytes(r.rx_bytes)) },
          { key: 'tx_bytes', label: '上传', align: 'right', render: (r) => monoR(fmtBytes(r.tx_bytes)) },
          { key: 'tot', label: '合计', align: 'right', render: (r) => monoR(fmtBytes(Number(r.rx_bytes || 0) + Number(r.tx_bytes || 0)), true) },
        ], clients, '暂无终端流量排行数据')
      ),
      h('details', { class: 'details-card' },
        h('summary', null, h('span', null, `接口流量明细 (${ifaces.length})`), h('span', { class: 'hint' }, '开机累计收发与实时速率')),
        h('div', { class: 'details-body', style: { padding: '0' } }, renderDataTable([
          { key: 'iface', label: '接口', render: (r) => h('div', null, h('strong', null, r.label || r.iface || '--'), r.label && r.iface && r.label !== r.iface ? h('div', { class: 'mono hint' }, r.iface) : null) },
          { key: 'rx_bytes', label: '下载', align: 'right', render: (r) => monoR(fmtBytes(r.rx_bytes)) },
          { key: 'tx_bytes', label: '上传', align: 'right', render: (r) => monoR(fmtBytes(r.tx_bytes)) },
          { key: 'tot', label: '合计', align: 'right', render: (r) => monoR(fmtBytes(Number(r.rx_bytes || 0) + Number(r.tx_bytes || 0)), true) },
          { key: 'bps', label: '实时速率', align: 'right', render: (r) => monoR(`↓${fmtBitRate(r.rx_bps ?? 0)} / ↑${fmtBitRate(r.tx_bps ?? 0)}`) },
        ], ifaces, '暂无接口流量记录'))
      ),
    ];
    for (const el of nodes) host.appendChild(el);
  }

  await load();
  return host;
}
