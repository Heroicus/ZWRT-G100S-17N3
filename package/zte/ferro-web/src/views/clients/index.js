// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.2 Client Manager — Compact Finder/UniFi Table, Explicit Band/MLO Pills, 540px Inspector & Policies

import {
  h,
  clearEl,
  copyText,
  createAutoRefresh,
  preserveUiState,
  fmtBitRate,
  fmtBytes,
  fmtDuration,
  renderAlert as alrt,
  renderBadge as bdg,
  renderButton as btn,
  renderCard as crd,
  renderDataTable as tbl,
  renderField as fld,
  renderModalActions as mActs,
  renderSelect as selEl,
  renderSignalBars,
  renderStatTile as tile,
  renderSwitchRow as swRow,
  renderTabs as tabs,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';
import {
  accessLabel, clientAccess, hasSignal, isBand2g, isBand5g, isMlo, isWifi, isWired, offlineHint, resolveBandMeta,
} from '../../lib/client-access.js';
import { renderAppIconSvg, renderDeviceIconSvg as devIcon, renderTopoNodeSvg } from '../../lib/icons.js';
import { createAppMultiPicker } from '../../lib/app-picker.js';

const RATE_PRESETS = [2, 5, 10, 20, 50, 100];
const CONN_PRESETS = [100, 200, 500, 1000];
const DAYS = '一二三四五六日';
const MAC_RE = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;

const arr = (x) => (Array.isArray(x) ? x : []);
const rnd = (x) => Math.max(0, Math.round(+x || 0));
const nMac = (m) => String(m || '').trim().replace(/-/g, ':').toUpperCase();
const lMac = (m) => nMac(m).toLowerCase();
const okMac = (m) => { const u = nMac(m); return MAC_RE.test(u) && u !== '00:00:00:00:00:00' && u !== 'FF:FF:FF:FF:FF:FF'; };
const okIp4 = (ip) => { const p = String(ip || '').trim().split('.'); return p.length === 4 && p.every((x) => /^\d+$/.test(x) && +x <= 255); };
const safeHost = (s) => String(s || '').trim().replace(/[^A-Za-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'host';
const errTxt = (e) => (!e ? '未知错误' : `${e.message || e.code || String(e)}${e.request_id ? ` [${e.request_id}]` : ''}`);
const slotFull = (e) => Boolean(e && (e.isSlotExhausted?.() || (e.status === 409 && e.code === 'HARDWARE_SLOTS_EXHAUSTED')));
const isRep = (ctx) => Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');

const el = (t, c, ...ch) => h(t, c ? { class: c } : null, ...ch);
const B = (t, c, fn, d) => btn(t, c, fn, d ? { disabled: true } : undefined);
const mkIn = (v, d, ph = '', o) => { const e = h('input', { class: 'input mono', placeholder: ph, disabled: d, ...o, value: String(v ?? '') }); e.value = String(v ?? ''); return e; };
const mkChk = (c, d, fn) => h('input', { type: 'checkbox', checked: c, disabled: d, ...(fn ? { onChange: fn } : {}) });
const rOps = (...ch) => h('div', { class: 'row cli-ops-row' }, ...ch);
const head = (t, b, c) => el('div', 'spread', el('div', 'row', el('h3', 0, t), b), c || null);
const dot = (t) => el('span', `status-dot${t ? ` is-${t}` : ''}`);
const two = (a, b) => el('div', 0, el('div', 'switch-title', a), b ? el('div', 'mono hint', b) : null);
const col = (key, label, render, o) => ({ key, label, render, ...o });
const setAlrt = (box, tone, t, m) => { clearEl(box); if (t || m) box.appendChild(alrt(tone, t, m)); };

const isMeshNode = (c) => Boolean(c?.is_mesh_node);
const isFttrNode = (c) => isMeshNode(c) && (
  String(c?.interface || '').toLowerCase() === 'fttr0'
  || /fttr/i.test(String(c?.port_label || ''))
  || /fttr/i.test(String(c?.connection || ''))
);
const isLim = (c) => (+c?.upload_bit_s || +c?.up_kbps || 0) > 0 || (+c?.download_bit_s || +c?.down_kbps || 0) > 0;
const accLbl = (c) => {
  if (c.online === false) return '已离线';
  if (isMeshNode(c)) return isFttrNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点';
  return accessLabel(c);
};
const nodeMeta = (c) => {
  if (!isMeshNode(c)) return '';
  const rawHost = String(c.raw_hostname || c.hostname || '').trim();
  const inferredModel = rawHost.match(/^FTTR(?:Sub)?[_-]([A-Za-z0-9-]+)$/i)?.[1] || '';
  const model = String(c.model || c.device_model || c.mesh_node || inferredModel || '').trim();
  const port = String(c.port_label || c.interface || '').trim();
  const parts = [];
  if (model && model !== c.display_name) parts.push(model);
  if (port && !parts.includes(port)) parts.push(port);
  if (!parts.length && rawHost && rawHost !== c.display_name) parts.push(rawHost);
  return parts.join(' · ');
};
const findGrp = (gs, id, nm) => arr(gs).find((g) => (id && g.id === id) || (nm && (g.name === nm || g.id === nm)));
const isBlkPol = (p) => p?.action_kind === 'block' || p?.mode === 'block' || /^ferro_blk_/i.test(String(p?.name || ''));
const cliAct = (ctx, mac, body) => ctx.api.post(`/api/clients/${encodeURIComponent(lMac(mac))}/action`, body);
const postGrp = (ctx, body) => ctx.api.post('/api/clients/groups', body);
const cliIco = (c) => isMeshNode(c)
  ? h('span', { class: `cli-node-ic${isFttrNode(c) ? ' is-fttr' : ''}`, title: accLbl(c) }, renderTopoNodeSvg('router'))
  : devIcon(c.display_name || c.hostname || c.vendor, clientAccess(c), isMlo(c), c.device_category || '');
const idMeta = (c) => {
  if (!c || isMeshNode(c)) return '';
  const dn = String(c.display_name || '').toLowerCase();
  const parts = [];
  const mdl = String(c.device_model || '').trim();
  const vnd = String(c.vendor || '').trim();
  const os = String(c.os_hint || '').trim();
  if (mdl && !dn.includes(mdl.toLowerCase())) parts.push(mdl);
  else if (vnd && !dn.includes(vnd.toLowerCase())) parts.push(vnd);
  if (os && !dn.includes(os.toLowerCase()) && !parts.some((p) => p.toLowerCase().includes(os.toLowerCase()))) parts.push(os);
  if (c.randomized_mac) parts.push('随机 MAC');
  return parts.join(' · ');
};
const cliDot = (c) => dot(c.blocked ? 'danger' : c.online === false ? '' : 'ok');
const isMg = (c) => Boolean(c.blocked || isLim(c) || c.conn_limit_rule || c.schedule_count > 0 || c.app_policy_count > 0);
const isVipGrp = (g) => Boolean(g && (g.id === 'ferro_vip' || String(g.name || '').trim().toUpperCase() === 'VIP'));
const isVip = (c) => arr(c?.member_groups).some(isVipGrp);
const sigQual = (dbm) => { const n = Number(dbm); return n >= -55 ? ['ok', '极佳'] : n >= -66 ? ['ok', '良好'] : n >= -76 ? ['warn', '一般'] : ['danger', '偏弱']; };

const renderLiveRate = (c) => {
  const rx = +c.rx_bit_s || 0, tx = +c.tx_bit_s || 0;
  if (c.online !== false && (rx > 0 || tx > 0)) {
    return h('div', { class: 'mono cli-live-rate' },
      h('span', { class: 'cli-rate-dn' }, '↓'), fmtBitRate(rx),
      ' / ',
      h('span', { class: 'cli-rate-up' }, '↑'), fmtBitRate(tx));
  }
  return h('div', { class: 'mono t-muted' }, fmtLive(c));
};

// Explicit wireless real-time band / MLO / wired port pill (#8) while keeping offline badge contract
function renderBandPill(c, ov) {
  if (c.online === false) return bdg('muted', '已离线');
  const bm = resolveBandMeta(c, ov);
  if (bm.variant === 'unknown') return bdg('muted', bm.pillText);
  if (bm.variant === 'mlo') {
    return h('span', { class: `${bm.pillClass} cli-mlo-chip mono` },
      h('span', { class: 'cli-mlo-dots', 'aria-hidden': 'true' }, h('i', { class: 'is-2g' }), h('i', { class: 'is-5g' })),
      bm.pillText);
  }
  return h('span', { class: `${bm.pillClass} mono` }, bm.pillText);
}

function resolveClientLiveAppsMap(ov) {
  const raw = Array.isArray(ov?.live_apps) ? ov.live_apps : (Array.isArray(ov?.sqm_live?.active_apps) ? ov.sqm_live.active_apps : []);
  const byMac = new Map(), byIp = new Map(), byName = new Map();
  for (const it of raw) {
    const full = String(it?.name || '').trim(), sep = full.indexOf(' · ');
    const name = (String(it?.app_name || '').trim() || (sep > 0 ? full.slice(sep + 3) : full)).trim();
    if (!name) continue;
    const entry = { name, catId: +(it.cat_id || 0), liveBps: Math.max(0, +(it.live_bps || 0)) };
    for (const d of arr(it.devices)) {
      if (d?.mac) { const m = nMac(d.mac); if (m && !byMac.has(m)) byMac.set(m, entry); }
      if (d?.ip) { const ip = String(d.ip).trim(); if (ip && !byIp.has(ip)) byIp.set(ip, entry); }
      if (d?.name) { const dn = String(d.name).trim(); if (dn && !byName.has(dn)) byName.set(dn, entry); }
    }
    const pd = String(it.primary_device || '').trim();
    if (pd && !byName.has(pd)) byName.set(pd, entry);
  }
  return {
    find(c) {
      return byMac.get(c.mac) || (c.ip ? byIp.get(String(c.ip).trim()) : null) || byName.get(c.display_name) || byName.get(c.raw_hostname) || null;
    },
  };
}

function readClientQuery(ctx, subRoute) {
  const fromQs = (raw) => {
    const s = String(raw || '');
    const i = s.indexOf('?');
    if (i < 0) return '';
    try { return String(new URLSearchParams(s.slice(i + 1)).get('q') || '').trim(); } catch (_) { return ''; }
  };
  const direct = fromQs(subRoute) || fromQs(ctx?.store?.getState?.()?.route?.hash) || fromQs(globalThis.location?.hash) || fromQs(globalThis.location?.search);
  if (direct) {
    try { if (typeof sessionStorage !== 'undefined') sessionStorage.removeItem('ferro_client_search'); } catch (_) {}
    return direct;
  }
  if (ctx?.viewState?.clientQuery) {
    const q = String(ctx.viewState.clientQuery).trim();
    delete ctx.viewState.clientQuery;
    if (q) return q;
  }
  const stQ = String(ctx?.store?.getState?.()?.clientSearch || '').trim();
  if (stQ) return stQ;
  try {
    if (typeof sessionStorage !== 'undefined') {
      for (const k of ['ferro_client_search', 'ferro_client_q', 'ferro_cmdk_client']) {
        const v = String(sessionStorage.getItem(k) || '').trim();
        if (v) { sessionStorage.removeItem(k); return v; }
      }
    }
  } catch (_) {}
  return '';
}

function renderClientSparkline(hist, c) {
  const rxArr = arr(hist?.rx).length ? hist.rx : [c.online === false ? 0 : Math.max(0, +c.rx_bit_s || 0)];
  const txArr = arr(hist?.tx).length ? hist.tx : [c.online === false ? 0 : Math.max(0, +c.tx_bit_s || 0)];
  const n = Math.max(rxArr.length, txArr.length);
  const W = 280, H = 64, P = 6;
  const peak = Math.max(1000, ...rxArr, ...txArr);
  const ptStr = (vals) => {
    const m = vals.length;
    if (m <= 1) {
      const y = +(H - P - (Math.max(0, vals[0] || 0) / peak) * (H - P * 2)).toFixed(1);
      return `0,${y} ${W},${y}`;
    }
    return vals.map((v, i) => `${+((i / (m - 1)) * W).toFixed(1)},${+(H - P - (Math.max(0, v || 0) / peak) * (H - P * 2)).toFixed(1)}`).join(' ');
  };
  const rxPts = ptStr(rxArr), txPts = ptStr(txArr);
  const lastRx = rxArr[rxArr.length - 1] || 0, lastTx = txArr[txArr.length - 1] || 0;
  const lastRxY = +(H - P - (lastRx / peak) * (H - P * 2)).toFixed(1);
  const lastTxY = +(H - P - (lastTx / peak) * (H - P * 2)).toFixed(1);
  const svg = svgEl('svg', {
    viewBox: `0 0 ${W} ${H}`,
    preserveAspectRatio: 'none',
    class: 'cli-scope-svg',
    'aria-hidden': 'true',
  },
    svgEl('line', { x1: 0, y1: P, x2: W, y2: P, stroke: 'var(--border-hairline)', 'stroke-width': 1, 'stroke-dasharray': '2 3' }),
    svgEl('line', { x1: 0, y1: +(H / 2).toFixed(1), x2: W, y2: +(H / 2).toFixed(1), stroke: 'var(--border-hairline)', 'stroke-width': 1, 'stroke-dasharray': '3 3' }),
    svgEl('line', { x1: 0, y1: H - P, x2: W, y2: H - P, stroke: 'var(--border)', 'stroke-width': 1 }),
    svgEl('polygon', { points: `0,${H - P} ${rxPts} ${W},${H - P}`, fill: 'var(--chart-down)', 'fill-opacity': '0.14' }),
    svgEl('polyline', { points: txPts, fill: 'none', stroke: 'var(--chart-up)', 'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }),
    svgEl('polyline', { points: rxPts, fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }),
    lastTx > 0 ? svgEl('circle', { cx: W - 2, cy: lastTxY, r: 2.5, fill: 'var(--chart-up)' }) : null,
    lastRx > 0 ? svgEl('circle', { cx: W - 2, cy: lastRxY, r: 3, fill: 'var(--chart-down)' }) : null
  );
  return h('div', { class: 'cli-scope-card' },
    el('div', 'spread',
      h('span', { class: 't-micro t-muted' }, `实时吞吐波形 (${n}/24)`),
      h('div', { class: 'row mono t-micro cli-scope-legend' },
        h('span', { class: 'cli-rate-dn' }, `↓ ${fmtBitRate(lastRx)}`),
        h('span', { class: 'cli-rate-up' }, `↑ ${fmtBitRate(lastTx)}`),
        peak > 1000 ? h('span', { class: 't-muted' }, `峰值 ${fmtBitRate(peak)}`) : null
      )
    ),
    svg
  );
}

function renderMloLinkCard(ctx, c) {
  if (c.online === false || !isWifi(c)) return null;
  const ov = ctx.store?.getState?.()?.overview || {};
  const mlo = ov?.wifi7_live?.mlo || {};
  const mloClient = isMlo(c);
  const bm = resolveBandMeta(c, ov);
  const rv = c.rx_rate_mbps != null && c.rx_rate_mbps !== '' ? +c.rx_rate_mbps : NaN;
  const tv = c.tx_rate_mbps != null && c.tx_rate_mbps !== '' ? +c.tx_rate_mbps : NaN;
  const phyTxt = Number.isFinite(rv) && rv > 0 && Number.isFinite(tv) && tv > 0
    ? `↓${Math.round(rv)}M / ↑${Math.round(tv)}M`
    : Number.isFinite(rv) && rv > 0 ? `↓${Math.round(rv)}M`
    : Number.isFinite(tv) && tv > 0 ? `↑${Math.round(tv)}M` : '--';
  const rfParts = [
    hasSignal(c) ? `RSSI ${c.signal_dbm} dBm` : '',
    c.noise_dbm != null && Number.isFinite(+c.noise_dbm) ? `底噪 ${c.noise_dbm} dBm` : '',
    c.snr != null && Number.isFinite(+c.snr) ? `SNR ${c.snr} dB` : '',
  ].filter(Boolean);
  const linksUp = mlo.links != null ? +mlo.links : (mlo.active ? 2 : 2);
  return h('div', { class: 'cli-mlo-card' },
    el('div', 'spread',
      h('span', { class: 't-micro t-muted' }, mloClient ? 'Wi-Fi 7 MLO 双频链路状态' : '无线射频链路状态'),
      el('div', 'row',
        h('span', { class: `${bm.pillClass} mono` }, bm.pillText),
        hasSignal(c) ? bdg(...sigQual(c.signal_dbm)) : null
      )
    ),
    mloClient ? h('div', { class: 'cli-mlo-links' },
      h('div', { class: 'cli-link-pill is-5g' },
        dot(linksUp >= 1 ? 'info' : 'warn'),
        h('span', { class: 'mono t-caption' }, '5 GHz'),
        h('span', { class: 't-micro t-muted' }, linksUp >= 1 ? '高速主链' : '待同步')
      ),
      h('div', { class: 'cli-link-pill is-2g' },
        dot(linksUp >= 2 ? 'ok' : 'warn'),
        h('span', { class: 'mono t-caption' }, '2.4 GHz'),
        h('span', { class: 't-micro t-muted' }, linksUp >= 2 ? '覆盖协同副链' : '待同步')
      )
    ) : null,
    el('div', 'spread',
      h('span', { class: 'mono t-caption t-muted' }, rfParts.join(' · ') || '已关联无线链路'),
      h('span', { class: 'mono t-caption' }, `PHY ${phyTxt}`)
    )
  );
}

function renderOffloadBar(c) {
  const tot = Math.max(0, +c.active_conns || 0);
  const hw = Math.min(tot, Math.max(0, +c.hw_offload_conns || 0));
  const norm = Math.max(0, tot - hw);
  const hwPct = tot > 0 ? Math.round((hw / tot) * 100) : 0;
  const normPct = tot > 0 ? 100 - hwPct : 0;
  return h('div', { class: 'cli-scope-card' },
    el('div', 'spread',
      h('span', { class: 't-micro t-muted' }, '连接卸载分布'),
      h('span', { class: `mono t-micro ${tot > 0 ? '' : 't-muted'}`.trim() },
        tot > 0 ? `硬件卸载 ${hw} (${hwPct}%) · 普通 ${norm}` : '暂无活跃连接')
    ),
    h('div', { class: 'res-segbar cli-offload-bar' },
      hwPct > 0 ? h('i', { class: 'is-hw', style: { width: `${hwPct}%` }, title: `硬件卸载 ${hw}` }) : null,
      normPct > 0 ? h('i', { class: 'is-sw', style: { width: `${normPct}%` }, title: `普通连接 ${norm}` }) : null
    )
  );
}

const badGrpSc = (x) => Boolean((x.group_id || x.group_name) && x.target_mac === 'all' && !arr(x.target_macs).length);
const cliOpts = (cs, ph, pfx = '', off = false) => [
  ...(ph ? [['', ph]] : []),
  ...arr(cs).filter((c) => c.mac).map((c) => [`${pfx}${nMac(c.mac)}`, `${pfx ? '设备 · ' : ''}${c.display_name || '未命名'} (${c.ip || '--'})${off && c.online === false ? ' [离线]' : ''}`]),
];
const ipNum = (ip) => { const p = String(ip || '').split('.').map(Number); return p.length === 4 && !p.some(Number.isNaN) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : 0xffffffff; };
const ratePair = (o) => {
  const up = o?.up_kbps != null ? rnd(o.up_kbps) : rnd((+o?.upload_bit_s || 0) / 1000);
  const dn = o?.down_kbps != null ? rnd(o.down_kbps) : rnd((+o?.download_bit_s || 0) / 1000);
  return { up_kbps: up, down_kbps: dn, upload_bit_s: +o?.upload_bit_s || up * 1000, download_bit_s: +o?.download_bit_s || dn * 1000 };
};

const fmtRate = (bps) => { const n = +bps || 0; if (!(n > 0)) return '不限'; if (n < 1e6) return `${Math.max(1, Math.round(n / 1000))} Kbps`; const m = n / 1e6; return `${Math.abs(m - Math.round(m)) < 0.05 ? Math.round(m) : m.toFixed(1).replace(/\.0$/, '')} Mbps`; };
const fmtPair = (u, d) => { const uu = +u || 0, dd = +d || 0; return uu <= 0 && dd <= 0 ? '不限速' : dd > 0 && uu <= 0 ? `↓${fmtRate(dd)}` : uu > 0 && dd <= 0 ? `↑${fmtRate(uu)}` : `↓${fmtRate(dd)} / ↑${fmtRate(uu)}`; };
const fmtLive = (c) => {
  const rx = +c.rx_bit_s || 0, tx = +c.tx_bit_s || 0;
  if (c.online !== false && (rx > 0 || tx > 0)) return `↓${fmtBitRate(rx)} / ↑${fmtBitRate(tx)}`;
  const tot = (+c.rx_bytes || 0) + (+c.tx_bytes || 0);
  return tot > 0 ? `累计 ${fmtBytes(tot)}` : c.online === false ? '--' : '空闲';
};
const accessHint = (c, ov = null) => {
  if (c.online === false) return offlineHint(c);
  if (isMeshNode(c)) return nodeMeta(c);
  return resolveBandMeta(c, ov).detailText;
};
const fmtDays = (ds) => { const a = [...new Set(arr(ds).map(Number).filter((d) => d >= 1 && d <= 7))].sort((x, y) => x - y); return a.length === 7 ? '每天' : a.length === 5 && a[0] === 1 && a[4] === 5 ? '工作日' : a.length === 2 && a[0] === 6 && a[1] === 7 ? '周末' : a.map((d) => `周${DAYS[d - 1]}`).join('、') || '--'; };
const limBdg = (c) => (+c?.limit_error ? bdg('danger', '限速异常') : isLim(c) ? bdg(c.limit_programmed === false ? 'info' : 'warn', `限速 ${fmtPair(c.upload_bit_s || (+c.up_kbps || 0) * 1000, c.download_bit_s || (+c.down_kbps || 0) * 1000)}`) : null);
const schedWin = (r) => two(fmtDays(r.days), r.start && r.start === r.end ? '全天' : `${r.start || '00:00'}–${r.end || '23:59'}`);
const schedAct = (r) => (r.action === 'limit' ? bdg('warn', `↓${r.down_mbps || 0}M/↑${r.up_mbps || 0}M`) : bdg('danger', '断网'));

function extractLimits(r) {
  return arr(r?.slots || r?.entries).map((e) => {
    const mac = nMac(e?.mac);
    return mac ? {
      mac, slot: e.slot ?? e.slot_index ?? null, ...ratePair(e), online: e.online !== false,
      programmed: e.programmed === true || e.state === 'hw_programmed' || e.state === 'hw_enforced_observed',
      error: +e.error || 0,
    } : null;
  }).filter(Boolean);
}

function normGroups(r) {
  const groups = arr(r?.groups).map((g, i) => ({
    id: String(g.id || g.name || `grp_${i}`),
    name: String(g.label || g.name || `分组 ${i + 1}`).trim(),
    members: [...new Set(arr(g.members).map(nMac).filter(okMac))],
    note: String(g.note || '').trim(),
  }));
  const notes = new Map();
  if (r?.notes && typeof r.notes === 'object') {
    for (const [k, v] of Object.entries(r.notes)) { const m = nMac(k), s = String(v || '').trim(); if (m && s) notes.set(m, s); }
  }
  return { groups, notes };
}

function mergeClients(raws, lims, notes, groups, conns, scheds, appPolicies = []) {
  const lMap = new Map(lims.map((e) => [e.mac, e]));
  const cMac = new Map(), cIp = new Map(), gMac = new Map(), sMac = new Map(), allSc = [];
  const aMac = new Map(), allAp = [];
  for (const cl of arr(conns)) {
    if (cl.enabled === false) continue;
    if (cl.mac) cMac.set(nMac(cl.mac), cl);
    if (cl.ip) cIp.set(String(cl.ip).trim(), cl);
  }
  for (const g of arr(groups)) for (const m of g.members) (gMac.get(m) || gMac.set(m, []).get(m)).push(g);
  for (const sc of arr(scheds)) {
    if (sc.target_mac === 'all') { allSc.push(sc); continue; }
    const hit = new Set();
    for (const m of arr(sc.target_macs)) if (okMac(m)) hit.add(nMac(m));
    if (sc.group_id || sc.group_name) for (const m of findGrp(groups, sc.group_id, sc.group_name)?.members || []) hit.add(nMac(m));
    if (okMac(sc.target_mac)) hit.add(nMac(sc.target_mac));
    for (const m of hit) (sMac.get(m) || sMac.set(m, []).get(m)).push(sc);
  }
  for (const ap of arr(appPolicies)) {
    if (!ap?.target_mac || ap.target_mac === 'all') { allAp.push(ap); continue; }
    if (okMac(ap.target_mac)) {
      const m = nMac(ap.target_mac);
      (aMac.get(m) || aMac.set(m, []).get(m)).push(ap);
    }
  }

  return arr(raws).map((raw) => {
    const mac = nMac(raw?.mac), lim = lMap.get(mac);
    const nick = String(raw?.nickname || raw?.note || notes.get(mac) || '').trim();
    const dhcpHost = raw?.dhcp_hostname && raw.dhcp_hostname !== '*' ? String(raw.dhcp_hostname).trim() : '';
    const host = raw?.hostname && raw.hostname !== '*' ? String(raw.hostname).trim() : '';
    const cleanHost = dhcpHost || (nick && host === nick ? '' : host);
    const mine = sMac.get(mac) || [];
    const mineAp = aMac.get(mac) || [];
    return {
      ...raw, mac, display_name: nick || host || '未命名设备', nickname: nick, dhcp_hostname: dhcpHost, raw_hostname: cleanHost,
      ...ratePair(lim || raw),
      hw_slot_index: lim ? lim.slot : (raw.hw_slot_index ?? null),
      limit_programmed: lim ? lim.programmed : null,
      limit_error: lim ? lim.error : 0,
      conn_limit_rule: cMac.get(mac) || (raw.ip ? cIp.get(String(raw.ip).trim()) : null) || null,
      member_groups: gMac.get(mac) || [],
      schedules: [...mine, ...allSc],
      schedule_count: mine.filter((x) => x.enabled !== false).length,
      app_policies: mineAp,
      global_app_policies: allAp,
      app_policy_count: mineAp.filter((x) => x.enabled !== false).length,
    };
  });
}

const hasArmedConfirm = (root) => {
  if (!root) return false;
  if (typeof root.querySelector === 'function') return Boolean(root.querySelector('button[data-armed="1"]'));
  const st = [root];
  while (st.length) {
    const n = st.pop();
    if (n?.dataset?.armed === '1') return true;
    if (Array.isArray(n?.children)) st.push(...n.children);
  }
  return false;
};

function confirmBtn(idle, conf, fn, isDis, cls = 'btn btn-sm btn-danger', onDisarm = null) {
  const b = h('button', { type: 'button', class: cls, disabled: Boolean(isDis()) }, idle);
  let arm = false, t = null;
  const disarm = () => {
    arm = false;
    delete b.dataset.armed;
    b.removeAttribute?.('data-armed');
    b.textContent = idle;
  };
  b.addEventListener('click', async (ev) => {
    ev?.stopPropagation?.();
    if (b.disabled) return;
    if (!arm) {
      arm = true;
      b.dataset.armed = '1';
      b.setAttribute?.('data-armed', '1');
      b.textContent = conf;
      t = setTimeout(() => {
        const connected = !('isConnected' in b) || b.isConnected !== false;
        disarm();
        if (connected) onDisarm?.();
      }, 3500);
      return;
    }
    clearTimeout(t); disarm(); b.disabled = true; b.textContent = '执行中…';
    try { await fn(); } finally { b.textContent = idle; b.disabled = Boolean(isDis()); }
  });
  return b;
}

async function submitLimit(ctx, mac, uk, dk, online) {
  const u = rnd(uk), d = rnd(dk);
  if (u <= 0 && d <= 0) throw new Error('速率须大于 0');
  const r = await ctx.api.post('/api/traffic/limits', {
    mac: lMac(mac), up_kbps: u, down_kbps: d, upload_bit_s: u * 1000, download_bit_s: d * 1000, online: Boolean(online),
  });
  return r?.hw_applied !== false && r?.receipt?.hw_programmed !== false && r?.receipt?.hw_programmed !== 'false';
}

const isHwCleared = (r) => r?.hw_cleared !== false && r?.receipt?.hw_programmed !== false && r?.receipt?.hw_programmed !== 'false';

async function applyLimit(ctx, mac, ed, online, elBtn, onOk, onErr) {
  const p = ed.val();
  if (p.error || (p.upKbps <= 0 && p.downKbps <= 0)) return onErr('warn', '速率无效', p.error || '请设置大于 0 的限速');
  elBtn.disabled = true;
  try {
    const hw = await submitLimit(ctx, mac, p.upKbps, p.downKbps, online);
    const msg = hw ? '硬件限速已生效' : '限速已保存（待同步）';
    ctx.store.toast(msg, hw ? 'ok' : 'warn');
    await onOk(hw, msg, p);
  } catch (err) {
    elBtn.disabled = isRep(ctx);
    onErr('danger', slotFull(err) ? '硬件槽位已满（32/32）' : '保存失败', slotFull(err) ? '请先释放闲置槽位' : errTxt(err));
  }
}

const clearLimit = (ctx, mac) => { const m = lMac(mac); return ctx.api.del(`/api/traffic/limits?mac=${encodeURIComponent(m)}`, { mac: m }); };

async function runAct(ctx, fn, okMsg, onDone, elBtn, onErr) {
  if (elBtn) elBtn.disabled = true;
  try {
    const r = await fn();
    if (okMsg) ctx.store.toast(okMsg, 'ok');
    if (onDone) await onDone(r);
    return true;
  } catch (err) {
    if (onErr) onErr(err); else ctx.store.toast(`操作失败：${errTxt(err)}`, 'danger');
    if (elBtn) elBtn.disabled = isRep(ctx);
    return false;
  }
}

const postIkuai = (ctx, body, okMsg, onDone, elBtn) => runAct(ctx, async () => {
  const r = await ctx.api.post('/api/traffic/ikuai', body);
  ctx.store.toast(r?.applied === false ? `${okMsg}（待同步）` : okMsg, r?.applied === false ? 'warn' : 'ok');
}, null, onDone, elBtn);

const swCol = (en, rep, fn, badge) => el('div', 'row', h('input', { type: 'checkbox', class: 'apple-switch', checked: en, disabled: rep, onChange: async (ev) => { if (!(await fn(ev.target.checked))) ev.target.checked = !ev.target.checked; } }), badge);
const editDel = (onEd, onDel, rep, isRepFn, delLbl = '删除', onDisarm = null) => rOps(B('编辑', 'btn-sm', onEd, rep), confirmBtn(delLbl, '确认?', onDel, isRepFn, 'btn btn-sm btn-danger', onDisarm));

function rateEditor(u0, d0, rep) {
  const mx = Math.max(+u0 || 0, +d0 || 0);
  let u = mx > 0 && mx < 1000 ? 'kbps' : 'mbps';
  const fV = (k, x) => { const v = +k || 0; if (v <= 0) return ''; if (x === 'kbps') return String(Math.round(v)); const m = v / 1000; return Math.abs(m - Math.round(m)) < 0.001 ? String(Math.round(m)) : String(+m.toFixed(2)); };
  const rK = (raw, x = u) => { const s = String(raw ?? '').trim(); if (!s) return 0; const n = Number(s); return !Number.isFinite(n) || n < 0 ? NaN : Math.round(n * (x === 'kbps' ? 1 : 1000)); };

  const dIn = mkIn(fV(d0, u), rep, '0 不限', { type: 'number', min: 0, step: 'any' });
  const uIn = mkIn(fV(u0, u), rep, '0 不限', { type: 'number', min: 0, step: 'any' });
  const dL = el('label'), uL = el('label'), uBox = el('div', 'row');
  const setL = () => { const s = u === 'kbps' ? 'Kbps' : 'Mbps'; dL.textContent = `下行 (${s})`; uL.textContent = `上行 (${s})`; };
  let act = null;
  const pBtns = RATE_PRESETS.map((m) => ({
    m, el: h('button', { type: 'button', class: 'scenario-pill', disabled: rep, onClick: () => { if (u !== 'mbps') { u = 'mbps'; setL(); paintU(); } dIn.value = uIn.value = String(m); act = m; syncP(); } }, `${m}M`),
  }));
  const syncP = () => pBtns.forEach((x) => { x.el.className = `scenario-pill${act === x.m ? ' active' : ''}`; });
  const paintU = () => {
    clearEl(uBox);
    for (const [id, lb] of [['mbps', 'Mbps'], ['kbps', 'Kbps']]) {
      uBox.appendChild(B(lb, `btn-sm${u === id ? ' btn-primary' : ''}`, () => {
        if (u === id) return;
        const d = rK(dIn.value, u), up = rK(uIn.value, u);
        u = id; setL(); dIn.value = fV(d, u); uIn.value = fV(up, u); paintU();
      }, rep));
    }
  };
  setL(); paintU();
  [dIn, uIn].forEach((e) => e.addEventListener('input', () => { act = null; syncP(); }));

  return {
    ui: el('div', 'stack', el('div', 'spread', el('span', 'hint', '快捷限速预设（支持 Kbps）'), uBox), el('div', 'row', ...pBtns.map((p) => p.el)), el('div', 'form-grid', el('div', 'field', dL, dIn), el('div', 'field', uL, uIn))),
    val() {
      const dk = rK(dIn.value, u), uk = rK(uIn.value, u);
      return Number.isNaN(dk) || Number.isNaN(uk) ? { error: '请输入非负速率' } : dk > 1e7 || uk > 1e7 ? { error: '上限 10000 Mbps' } : { upKbps: uk, downKbps: dk };
    },
  };
}

function openGroupModal(ctx, clients, g0, onDone) {
  const rep = isRep(ctx), sel = new Set(arr(g0?.members).map(nMac).filter(okMac)), errH = el('div');
  const nmIn = mkIn(g0?.name || '', rep, '如：儿童设备', { class: 'input' }), ntIn = mkIn(g0?.note || '', rep, '可选', { class: 'input' }), mnIn = mkIn('', rep, '手动 MAC（逗号分隔）');
  const list = [...arr(clients)].sort((a, b) => (b.online !== false) - (a.online !== false));
  const listEl = list.length
    ? h('div', { class: 'stack soft-panel', style: { maxHeight: '220px', overflowY: 'auto' } }, ...list.map((c) => {
        const m = nMac(c.mac), ck = mkChk(sel.has(m), rep, () => (ck.checked ? sel.add(m) : sel.delete(m)));
        return el('label', 'switch-row', el('div', 'row', cliIco(c), two(el('div', 'row', cliDot(c), el('span', 0, c.display_name || '未命名设备')), `${c.ip || '--'} · ${m}`)), ck);
      }))
    : el('div', 'empty-box', '暂无设备，可手动填写 MAC');

  const go = B(g0 ? '保存分组' : '创建分组', 'btn-primary', async () => {
    clearEl(errH);
    const name = nmIn.value.trim();
    if (!name) return setAlrt(errH, 'warn', '请填写分组名称');
    const toks = mnIn.value.split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean), bad = toks.filter((t) => !okMac(t));
    if (bad.length) return setAlrt(errH, 'warn', 'MAC 无效', bad.join('、'));
    const members = [...new Set([...sel, ...toks.map(nMac)])];
    if (await runAct(ctx, () => postGrp(ctx, { action: 'save', ...(g0?.id ? { id: g0.id } : {}), name, note: ntIn.value.trim(), members }), `分组「${name}」已保存（${members.length} 台）`, onDone, go, (e) => setAlrt(errH, 'danger', '保存失败', errTxt(e)))) {
      ctx.store.closeModal();
    }
  }, rep);

  ctx.store.openModal(g0 ? '编辑终端分组' : '新建终端分组', el('div', 'stack', errH, el('div', 'form-grid', fld('分组名称', nmIn), fld('说明', ntIn)), fld('成员设备', listEl), fld('手动补充 MAC', mnIn)), mActs(ctx, go));
}

function openLimitModal(ctx, clients, ex, onDone, grp, cliMap) {
  const rep = isRep(ctx), isBatch = Boolean(grp), isEd = Boolean(ex), errH = el('div');
  const sorted = [...arr(clients)].sort((a, b) => (b.online !== false) - (a.online !== false)), mIn = !isBatch ? mkIn(ex?.mac || '', rep || isEd, 'AA:BB:CC:DD:EE:FF') : null;
  let selOn = ex ? ex.online !== false : false;
  const pick = !isBatch && !isEd ? selEl(cliOpts(sorted, '从终端列表选择…', '', true), '', {
    disabled: rep,
    onChange: () => { const c = sorted.find((x) => nMac(x.mac) === pick.value); if (c) { mIn.value = nMac(c.mac); selOn = c.online !== false; } },
  }) : null;
  const ed = rateEditor(ex ? ex.up_kbps : 20000, ex ? ex.down_kbps : 50000, rep);

  const go = B(isBatch ? '批量应用限速' : isEd ? '保存限速' : '确认添加', 'btn-primary', async () => {
    clearEl(errH);
    if (isBatch) {
      const p = ed.val();
      if (p.error || (p.upKbps <= 0 && p.downKbps <= 0)) return setAlrt(errH, 'warn', '速率无效', p.error || '请设置大于 0 的限速');
      go.disabled = true;
      let ok = 0, pend = 0, fail = '';
      for (const m of arr(grp.members)) {
        const c = cliMap.get(nMac(m));
        try { const hw = await submitLimit(ctx, m, p.upKbps, p.downKbps, c ? c.online !== false : false); ok += 1; if (!hw) pend += 1; }
        catch (err) { fail = slotFull(err) ? '32 槽已满，其余未变更' : errTxt(err); if (slotFull(err)) break; }
      }
      ctx.store.closeModal();
      ctx.store.toast(fail ? `已完成 ${ok}/${grp.members.length} 台；${fail}` : pend ? `已保存 ${ok} 台（${pend} 台待同步硬件）` : `已限速 ${ok} 台`, fail || pend ? 'warn' : 'ok');
      if (onDone) await onDone();
      return;
    }
    const mac = nMac(isEd ? ex.mac : mIn.value);
    if (!okMac(mac)) return setAlrt(errH, 'warn', 'MAC 无效');
    const hit = sorted.find((c) => nMac(c.mac) === mac);
    await applyLimit(ctx, mac, ed, hit ? hit.online !== false : selOn, go, async () => { ctx.store.closeModal(); if (onDone) await onDone(); }, (t, a, b) => setAlrt(errH, t, a, b));
  }, rep || (isBatch && !arr(grp.members).length));

  ctx.store.openModal(
    isBatch ? `批量限速 · ${grp.name}` : isEd ? `编辑限速 · ${ex.mac}` : '添加单机硬件限速',
    el('div', 'stack', errH, isBatch ? alrt('info', `作用于 ${grp.members.length} 台终端`, '每台占 1 槽位（上限 32）') : null, pick ? fld('选择终端', pick) : null, mIn ? fld('终端 MAC', mIn) : null, ed.ui),
    mActs(ctx, go)
  );
}

function openConnLimitModal(ctx, clients, ex, onDone) {
  const rep = isRep(ctx), errH = el('div');
  const mIn = mkIn(ex?.mac ? nMac(ex.mac) : '', rep, 'AA:BB:CC:DD:EE:FF'), ipIn = mkIn(ex?.ip || '', rep, '可选 IPv4');
  const hIn = mkIn(ex?.hostname || '', rep, '可选', { class: 'input' }), maxIn = mkIn(ex?.max_conns || 200, rep, '', { type: 'number', min: 10, max: 65535 });
  const enC = mkChk(ex ? ex.enabled !== false : true, rep);
  const pick = selEl(cliOpts(clients, '从终端列表选择…'), ex?.mac ? nMac(ex.mac) : '', {
    disabled: rep,
    onChange: () => { const c = arr(clients).find((x) => nMac(x.mac) === pick.value); if (c) { mIn.value = nMac(c.mac); if (c.ip) ipIn.value = c.ip; if (c.display_name) hIn.value = c.display_name; } },
  });

  const go = B(ex ? '保存' : '添加', 'btn-primary', async () => {
    clearEl(errH);
    const rm = mIn.value.trim(), ip = ipIn.value.trim(), max = Math.round(+maxIn.value || 0);
    if (rm && !okMac(rm)) return setAlrt(errH, 'warn', 'MAC 无效');
    if (ip && !okIp4(ip)) return setAlrt(errH, 'warn', 'IPv4 无效');
    if (!rm && !ip) return setAlrt(errH, 'warn', '请填写 MAC 或 IP');
    if (!(max >= 10 && max <= 65535)) return setAlrt(errH, 'warn', '范围 10–65535');
    if (await postIkuai(ctx, { action: 'save_conn_limit', ...(ex?.id ? { id: ex.id } : {}), mac: rm ? lMac(rm) : '', ip, hostname: hIn.value.trim(), max_conns: max, enabled: enC.checked }, '连接数限制已保存', onDone, go)) {
      ctx.store.closeModal();
    }
  }, rep);

  ctx.store.openModal(ex ? '编辑连接数限制' : '添加连接数限制',
    el('div', 'stack', errH, fld('选择终端', pick), el('div', 'form-grid', fld('MAC', mIn), fld('IP', ipIn)), el('div', 'form-grid', fld('备注', hIn), fld('最大连接数', maxIn)), el('div', 'row', ...CONN_PRESETS.map((n) => B(String(n), 'btn-sm', () => { maxIn.value = String(n); }, rep))), swRow('启用', '防止单机突发连接占满转发流表', enC)),
    mActs(ctx, go)
  );
}

function openScheduleModal(ctx, clients, groups, ex, onDone, preset) {
  const rep = isRep(ctx), errH = el('div'), warnH = el('div');
  const nmIn = mkIn(ex?.name || '', rep, '如：儿童平板夜间断网', { class: 'input' });
  const opts = [...cliOpts(clients, '', 'mac:'), ...arr(groups).map((g) => [`group:${g.id}`, `分组 · ${g.name} (${g.members.length} 台)`]), ['manual', '手动输入 MAC…'], ['all', '全部终端 (谨慎)']];
  const pickK = (v) => (opts.some(([x]) => x === v) ? v : 'manual');
  const fg = arr(groups).find((g) => g.members.length), ex1 = !ex?.group_id && !ex?.group_name && arr(ex?.target_macs).length === 1 ? nMac(ex.target_macs[0]) : '';
  let k0 = opts[0]?.[0]?.startsWith('mac:') ? opts[0][0] : fg ? `group:${fg.id}` : 'manual';
  if (preset?.mac) k0 = pickK(`mac:${nMac(preset.mac)}`);
  else if (ex?.group_id || ex?.group_name) {
    const mg = findGrp(groups, ex.group_id, ex.group_name), gk = `group:${mg ? mg.id : (ex.group_id || ex.group_name)}`;
    if (!opts.some(([v]) => v === gk)) opts.unshift([gk, `分组 · ${ex.group_name || ex.group_id}（无成员）`]);
    k0 = gk;
  } else if (ex?.target_mac === 'all') k0 = 'all';
  else if (ex?.target_mac || ex1) k0 = pickK(`mac:${nMac(ex?.target_mac || ex1)}`);

  const tSel = selEl(opts, k0, { disabled: rep }), mIn = mkIn(preset?.mac ? nMac(preset.mac) : ex?.target_mac && ex.target_mac !== 'all' ? nMac(ex.target_mac) : ex1, rep, 'AA:BB:CC:DD:EE:FF');
  const mFld = fld('手动 MAC', mIn), days = new Set(arr(ex?.days).length ? ex.days.map(Number) : [1, 2, 3, 4, 5]);
  const chks = [...DAYS].map((ch, i) => {
    const n = i + 1, c = mkChk(days.has(n), rep, () => (c.checked ? days.add(n) : days.delete(n)));
    return { n, c, el: el('label', 'scenario-pill', c, `周${ch}`) };
  });
  const setD = (a) => { days.clear(); a.forEach((d) => days.add(d)); chks.forEach((x) => { x.c.checked = days.has(x.n); }); };

  const sIn = mkIn(ex?.start || '22:00', rep, '', { type: 'time' }), eIn = mkIn(ex?.end || '07:00', rep, '', { type: 'time' });
  const aSel = selEl([['block', '阻断上网'], ['limit', '定时限速']], ex?.action || 'block', { disabled: rep });
  const dIn = mkIn(ex ? (ex.down_mbps ?? 0) : 20, rep, '0 不限', { type: 'number', min: 0, max: 10000 }), uIn = mkIn(ex ? (ex.up_mbps ?? 0) : 10, rep, '0 不限', { type: 'number', min: 0, max: 10000 });
  const rBox = el('div', 'form-grid', fld('下行 (Mbps)', dIn), fld('上行 (Mbps)', uIn));
  const enC = mkChk(ex ? ex.enabled !== false : true, rep), allAck = mkChk(false, rep);
  const allRow = swRow('确认全网断网', '生效期全屋设备（含本机）断网', allAck);

  const resTgt = () => {
    const sv = tSel.value, ra = aSel.value, base = { target_mac: '', group_id: '', group_name: '', target_macs: [] };
    if (sv === 'all') return { sv, allBlk: ra === 'block', patch: { ...base, target_mac: 'all' }, warn: [ra === 'block' ? 'danger' : 'warn', ra === 'block' ? '高危：全网断网规则' : '作用于全部终端'] };
    if (sv === 'manual') return { sv, patch: { ...base, target_mac: lMac(mIn.value) }, invalidMac: !okMac(mIn.value) };
    if (sv.startsWith('mac:')) return { sv, patch: { ...base, target_mac: sv.slice(4).toLowerCase() } };
    const k = sv.slice(6), grp = findGrp(groups, k, k), macs = arr(grp?.members).map(lMac).filter(okMac);
    return macs.length
      ? { sv, patch: { ...base, group_id: grp.id, group_name: grp.name, target_macs: macs }, warn: ['info', `作用于「${grp.name}」${macs.length} 台终端`] }
      : { sv, empty: true, warn: ['warn', '该分组暂无终端，请先添加成员'] };
  };

  const go = B(ex ? '保存规则' : '新增时段规则', 'btn-primary', async () => {
    clearEl(errH);
    const name = nmIn.value.trim(), da = [...days].sort((a, b) => a - b), ra = aSel.value, t = resTgt();
    if (!name || !da.length) return setAlrt(errH, 'warn', !name ? '请填写规则名称' : '至少选一天');
    const up = ra === 'limit' ? rnd(uIn.value) : 0, dn = ra === 'limit' ? rnd(dIn.value) : 0;
    if (ra === 'limit' && up <= 0 && dn <= 0) return setAlrt(errH, 'warn', '速率须大于 0');
    if (t.empty) return setAlrt(errH, 'warn', '该分组暂无终端，请先添加成员');
    if (t.invalidMac) return setAlrt(errH, 'warn', 'MAC 无效');
    if (t.allBlk && !allAck.checked) return setAlrt(errH, 'danger', '请确认全网断网风险');
    if (await postIkuai(ctx, { action: 'save_schedule', ...(ex?.id ? { id: ex.id } : {}), name, days: da, start: sIn.value || '22:00', end: eIn.value || '07:00', rule_action: ra, up_mbps: up, down_mbps: dn, enabled: enC.checked, ...t.patch }, `规则「${name}」已保存`, onDone, go)) {
      ctx.store.closeModal();
    }
  }, rep);

  const sync = () => {
    clearEl(warnH);
    const t = resTgt();
    mFld.style.display = t.sv === 'manual' ? 'flex' : 'none';
    rBox.style.display = aSel.value === 'limit' ? 'grid' : 'none';
    allRow.style.display = t.allBlk ? 'flex' : 'none';
    if (t.warn) warnH.appendChild(alrt(...t.warn));
    if (sIn.value && sIn.value === eIn.value) warnH.appendChild(alrt('info', '起止相同即全天生效'));
    go.disabled = rep || Boolean(t.empty) || Boolean(t.allBlk && !allAck.checked);
  };
  [tSel, aSel, sIn, eIn, allAck].forEach((e) => e.addEventListener('change', sync));
  sync();

  ctx.store.openModal(ex ? '编辑时段规则' : '新增时段规则',
    el('div', 'stack',
      errH, fld('规则名称', nmIn), fld('管控目标', tSel), mFld, warnH,
      fld('生效星期（支持跨午夜）', el('div', 'stack', el('div', 'row', ...chks.map((x) => x.el)), el('div', 'row', ...[['工作日', [1, 2, 3, 4, 5]], ['周末', [6, 7]], ['每天', [1, 2, 3, 4, 5, 6, 7]]].map(([l, a]) => B(l, 'btn-sm', () => setD(a), rep))))),
      el('div', 'form-grid', fld('开始', sIn), fld('结束', eIn), fld('动作', aSel)), rBox, allRow, swRow('启用规则', '每分钟自动评估', enC)
    ),
    mActs(ctx, go)
  );
}

const appPolAct = (p) => (p.action === 'block' ? bdg('danger', '阻断') : p.action === 'limit' ? bdg('warn', `限速 ${p.rate_mbps || 0} Mbps`) : bdg('info', `指定 ${String(p.wan_iface || 'WAN').toUpperCase()}`));

function extractWans(mw) {
  const seen = new Set(), out = [];
  for (const l of arr(mw?.lines)) {
    const id = String(l.logical_wan_id || l.name || '').trim(), low = id.toLowerCase();
    if (!id || seen.has(low) || low === 'wan6' || low === 'wan_bridge' || low.endsWith('_6')) continue;
    seen.add(low);
    out.push({ id, label: `${id.toUpperCase()}${l.proto ? ` · ${String(l.proto).toUpperCase()}` : ''}${l.link_up ? '（在线）' : '（未连）'}` });
  }
  return out;
}

function buildPickerApps(builtinApps, customApps) {
  return [
    ...arr(builtinApps).map((a) => ({ id: String(a.id), name: String(a.name || a.id), category: String(a.category || '内置应用') })),
    ...arr(customApps).filter((a) => a.enabled !== false).map((a) => ({ id: String(a.id), name: String(a.name || a.id), category: String(a.category || '自定义'), isCustom: true })),
  ];
}

function openClientAppsModal(ctx, s, c, onDone) {
  const rep = isRep(ctx), errH = el('div');
  const apps = buildPickerApps(s.builtinApps, s.customApps);
  if (!apps.length) {
    ctx.store.openModal('暂无可用应用特征',
      alrt('warn', '未载入内置或已启用的自定义应用特征', '请先前往「应用管控」确认内置特征库或新增自定义协议。'),
      mActs(ctx, B('前往应用管控 →', 'btn-primary', () => { ctx.store.closeModal(); ctx.store.closeDrawer(); ctx.store.navigate('traffic/apps'); })));
    return;
  }
  const existingMap = new Map(arr(c.app_policies).map((p) => [String(p.app_id), p]));
  const actSel = selEl([['block', '阻断'], ['limit', '限速'], ['route_wan', '指定 WAN 出口']], 'block', { disabled: rep });
  const rateIn = mkIn(10, rep, '1 ~ 10000', { type: 'number', min: 1, max: 10000 });
  const rateFld = fld('限速上限 (Mbps)', rateIn, '范围 1 ~ 10000 Mbps');
  const wanSel = selEl([['', '加载可用 WAN 出口…']], '', { disabled: true });
  const wanHint = el('div');
  const wanFld = el('div', 'stack', fld('指定 WAN 出口', wanSel), wanHint);
  const enChk = mkChk(true, rep);
  let go = null;

  const syncGo = (ids) => {
    if (!go) return;
    const n = Array.isArray(ids) ? ids.length : 0;
    go.textContent = `批量生效 (${n} 个应用)`;
    go.disabled = rep || n === 0;
  };
  const picker = createAppMultiPicker({ apps, existingMap, disabled: rep, onChange: syncGo });

  const syncVis = () => {
    rateFld.style.display = actSel.value === 'limit' ? 'flex' : 'none';
    wanFld.style.display = actSel.value === 'route_wan' ? 'flex' : 'none';
  };
  actSel.addEventListener('change', syncVis);
  syncVis();

  ctx.api.get('/api/wan/multiwan').then((mw) => {
    const lines = extractWans(mw);
    clearEl(wanSel);
    clearEl(wanHint);
    if (lines.length) {
      for (const w of lines) wanSel.appendChild(h('option', { value: w.id }, w.label));
      wanSel.value = lines[0].id;
      wanSel.disabled = rep;
    } else {
      wanSel.appendChild(h('option', { value: '' }, '暂无可用 WAN 出口'));
      wanSel.value = '';
      wanSel.disabled = true;
      wanHint.appendChild(alrt('warn', '暂无可用 WAN 出口', '请先在「多线与分流」配置可用线路'));
    }
  }).catch(() => {
    clearEl(wanSel);
    wanSel.appendChild(h('option', { value: '' }, '暂无可用 WAN 出口'));
    wanSel.value = '';
    wanSel.disabled = true;
  });

  go = B('批量生效 (0 个应用)', 'btn-primary', async () => {
    clearEl(errH);
    const appIds = picker.getSelected();
    if (!appIds.length) return setAlrt(errH, 'warn', '请至少选择一个应用');
    const pa = actSel.value;
    let rate = 0;
    if (pa === 'limit') {
      rate = Math.round(+rateIn.value || 0);
      if (!(rate >= 1 && rate <= 10000)) return setAlrt(errH, 'warn', '限速需在 1 ~ 10000 Mbps');
    }
    if (pa === 'route_wan' && !wanSel.value) return setAlrt(errH, 'warn', '请选择有效 WAN 出口');
    go.disabled = true;
    try {
      const r = await ctx.api.post('/api/traffic/ikuai', {
        action: 'save_app_policies',
        target_mac: lMac(c.mac),
        app_ids: appIds,
        policy_action: pa,
        rate_mbps: rate,
        wan_iface: pa === 'route_wan' ? wanSel.value : '',
        enabled: enChk.checked,
      });
      const n = r?.saved_count || appIds.length;
      const warn = r?.applied === false || r?.kernel_dpi_synced === false;
      ctx.store.toast(warn ? `已保存 ${n} 个应用策略（内核同步待确认）` : `已对「${c.display_name}」生效 ${n} 个应用策略`, warn ? 'warn' : 'ok');
      ctx.store.closeModal();
      if (onDone) await onDone();
    } catch (err) {
      setAlrt(errH, 'danger', '下发失败', errTxt(err));
      syncGo(picker.getSelected());
    }
  }, true);

  ctx.store.openModal(
    `${c.display_name} · 多选添加应用管控`,
    el('div', 'stack',
      errH,
      picker.el,
      fld('管控动作', actSel),
      rateFld,
      wanFld,
      swRow('立即生效', '应用特征识别与分流限速同步下发', enChk)
    ),
    mActs(ctx, go)
  );
}

function openClientDrawer(ctx, s, mac, initTab, onRef, onClose) {
  const tMac = nMac(mac);
  let tab = initTab || 'info', closed = false, cf = 'all';
  let conns = { loading: false, loaded: false, error: null, complete: true, rows: [] };
  const getC = () => s.clients.find((c) => c.mac === tMac) || s.lastByMac.get(tMac) || null;
  const repFn = () => isRep(ctx);
  const hHost = el('div'), tHost = el('div'), mHost = el('div'), bHost = el('div', 'stack');
  const note = (tone, t, m) => setAlrt(mHost, tone, t, m);
  const refAll = async () => { await onRef(); if (!closed) { paintH(); paintP(); } };
  const dAct = (fn, okT, errT, elBtn, tone = 'ok', subT = '') => runAct(ctx, fn, okT, async () => { note(tone, okT, subT); await refAll(); }, elBtn, (e) => note('danger', errT, errTxt(e)));
  const cp = (v) => btn(v, 'btn-ghost btn-sm mono', () => copyText(ctx, v, `已复制 ${v}`));

  function paintH() {
    clearEl(hHost);
    const c = getC();
    if (!c) return;
    const ov = ctx.store?.getState?.()?.overview || {};
    const hint = accessHint(c, ov);
    const bm = resolveBandMeta(c, ov);
    hHost.appendChild(el('div', 'stack soft-panel',
      el('div', 'spread',
        el('div', 'row',
          cliIco(c),
          el('div', 0, el('div', 'row', cliDot(c), el('strong', 0, c.display_name), isVip(c) ? bdg('warn', 'VIP') : null, c.static_bound ? bdg('info', '静态') : null), el('div', 'row', c.ip ? cp(c.ip) : el('span', 'mono hint', '--'), cp(c.mac)))
        ),
        el('div', 'row', c.blocked ? bdg('danger', '已拉黑') : bdg(c.online === false ? 'muted' : 'ok', c.online === false ? '离线' : '在线'), limBdg(c))
      ),
      el('div', 'cli-drw-kpis',
        el('div', 'metric-cell', el('span', 't-micro t-muted', '接入频段'), el('strong', 't-sub', c.online === false ? accLbl(c) : bm.pillText), hint ? el('div', 'mono t-micro t-muted', hint) : null),
        el('div', 'metric-cell', el('span', 't-micro t-muted', '实时流量'), el('strong', 'mono t-sub', fmtLive(c)), hasSignal(c) ? el('div', 'row', renderSignalBars(c.signal_dbm)) : null),
        el('div', 'metric-cell', el('span', 't-micro t-muted', '连接 / 加速'), el('strong', 'mono t-sub', `${c.active_conns || 0} / ${c.hw_offload_conns || 0}`), c.conn_limit_rule ? el('div', 'mono t-micro t-muted', `上限 ${c.conn_limit_rule.max_conns}`) : null)
      ),
      renderMloLinkCard(ctx, c),
      renderClientSparkline(s.rateHist?.get(c.mac), c),
      renderOffloadBar(c)
    ));
  }

  const paintT = () => {
    clearEl(tHost);
    tHost.appendChild(tabs([['info', '概览与备注'], ['limit', '限速与连接'], ['conns', '活跃连接'], ['control', '应用与时段管控']].map(([id, label]) => ({ id, label })), tab, (id) => { tab = id; note(); paintT(); paintP(); }));
  };

  const setConns = (p) => { conns = { ...conns, ...p }; if (!closed && tab === 'conns') paintP(); };
  async function loadConns() {
    const ip = String(getC()?.ip || '').trim();
    setConns({ loading: true, error: null });
    if (!ip) return setConns({ loading: false, loaded: true, complete: true, rows: [] });
    try {
      const r = await ctx.api.get(`/api/overview/connections?limit=512&ip=${encodeURIComponent(ip)}`);
      setConns({ loading: false, loaded: true, complete: r?.complete !== false, rows: arr(r?.connections).filter((x) => x.src === ip || x.dst === ip || x.reply_src === ip || x.reply_dst === ip) });
    } catch (err) { setConns({ loading: false, loaded: true, error: errTxt(err), rows: [] }); }
  }

  function paintP() {
    clearEl(bHost);
    const c = getC(), rep = repFn();
    if (!c) return bHost.appendChild(alrt('warn', '未找到终端记录'));
    if (rep) bHost.appendChild(alrt('warn', '只读回放模式', '修改已锁定'));

    if (tab === 'info') {
      const nIn = mkIn(c.nickname || '', rep, '支持中文，留空恢复主机名', { class: 'input' });
      const sNick = B('保存昵称', 'btn-primary', () => { const v = nIn.value.trim(); dAct(() => postGrp(ctx, { action: 'set_note', mac: lMac(c.mac), name: v, note: v }), v ? '备注已保存' : '已恢复主机名', '保存失败', sNick, 'ok', '不影响 DHCP/DNS'); }, rep);
      const ipIn = mkIn(c.static_ip || c.ip || '', rep, '192.168.10.20');
      const bBtn = B(c.static_bound ? '更新静态 IP' : '绑定静态 IP', '', () => { const ip = ipIn.value.trim(); if (!okIp4(ip)) return note('warn', 'IPv4 无效'); dAct(() => cliAct(ctx, c.mac, { action: 'static_bind', ip, hostname: safeHost(c.dhcp_hostname || c.raw_hostname) }), `已绑定 ${ip}`, '绑定失败', bBtn); }, rep);
      const uBtn = c.static_bound ? B('解绑', 'btn-ghost', () => dAct(() => cliAct(ctx, c.mac, { action: 'unbind_static' }), '已解除静态绑定', '解绑失败', uBtn), rep) : null;

      const grpEl = s.groups.length
        ? el('div', 'row', ...s.groups.map((g) => {
            const has = g.members.includes(c.mac);
            const p = h('button', { type: 'button', class: `scenario-pill${has ? ' active' : ''}`, disabled: rep, onClick: () => dAct(() => postGrp(ctx, { action: 'save', id: g.id, name: g.name, note: g.note || '', members: has ? g.members.filter((m) => m !== c.mac) : [...new Set([...g.members, c.mac])] }), `${has ? '已移出' : '已加入'}「${g.name}」`, '更新失败', p) }, has ? `${g.name} (已加入)` : `+ ${g.name}`);
            return p;
          }))
        : el('div', 'spread', el('span', 'hint', '暂无分组'), B('创建分组 →', 'btn-sm btn-ghost', () => { ctx.store.closeDrawer(); ctx.store.navigate('clients/policy'); }));

      const srcLbl = { custom: '自定义备注', mdns: 'mDNS / Bonjour', ssdp: 'UPnP / SSDP', dhcp: 'DHCP 主机名', netbios: 'NetBIOS', dhcp_fp: 'DHCP 指纹', oui: '厂商识别' }[c.name_source] || c.name_source || '';
      const cleanPort = c.online !== false && c.port_label && String(c.port_label).toLowerCase() !== 'br-lan' ? c.port_label : '';
      const cleanIface = c.online === false ? '暂无连接' : (c.interface && String(c.interface).toLowerCase() !== 'br-lan' ? c.interface : '--');
      const kvs = [
        ['DHCP 主机名', c.dhcp_hostname || c.raw_hostname || '--', 1],
        ['接入接口', cleanIface, 1],
        ...(c.vendor || c.device_model ? [['厂商 / 型号', [c.vendor, c.device_model].filter(Boolean).join(' · '), 0]] : []),
        ...(c.os_hint ? [['系统类型', c.os_hint, 0]] : []),
        ...(srcLbl ? [['识别来源', `${srcLbl}${c.randomized_mac ? ' · 随机 MAC' : ''}`, 0]] : (c.randomized_mac ? [['MAC 类型', '随机隐私 MAC', 0]] : [])),
        ...(isMeshNode(c) ? [['节点类型', isFttrNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点', 0]] : []),
        ...(cleanPort ? [['端口 / 链路', cleanPort, 1]] : []),
        ...(c.band ? [[c.online === false ? '上次频段' : '频段', c.band, 1]] : []),
        ...(c.via_mesh && c.mesh_node ? [['所属 Mesh 节点', c.mesh_node, 1]] : []),
        ['无线信号', c.online === false ? '已离线' : hasSignal(c) ? `${c.signal_dbm} dBm${c.noise_dbm != null ? ` · 底噪 ${c.noise_dbm} dBm` : ''}${c.snr != null ? ` · SNR ${c.snr} dB` : ''}` : isWifi(c) ? '已关联' : isWired(c) ? '有线直连' : '--', 0],
        ['限速槽位', c.hw_slot_index != null ? `#${c.hw_slot_index}` : isLim(c) ? '待同步' : '未占用', 1],
        ['租约剩余', c.lease_expiry > 0 ? fmtDuration(Math.max(0, c.lease_expiry - Math.floor(Date.now() / 1000))) : '--', 1],
      ];
      // Flat panel instead of <details> folding box (#2)
      bHost.appendChild(el('div', 'stack',
        fld('设备备注昵称', el('div', 'row', nIn, sNick)),
        fld('DHCP 静态 IP 绑定', el('div', 'row', ipIn, bBtn, uBtn), c.static_bound ? `已固定：${c.static_ip || c.ip}` : ''),
        fld('所属终端分组（点击切换）', grpEl),
        el('div', 'stack soft-panel',
          el('strong', 't-sub', '链路与网络信息'),
          el('dl', 'kv-list', ...kvs.flatMap(([k, v, m]) => [el('dt', 0, k), el('dd', m ? 'mono' : 0, v)])))
      ));
      return;
    }

    if (tab === 'limit') {
      const lim = isLim(c), ed = rateEditor(c.up_kbps, c.down_kbps, rep);
      const apBtn = B('应用硬件限速', 'btn-primary', () => {
        note();
        applyLimit(ctx, c.mac, ed, c.online !== false, apBtn, async (hw, msg, p) => { note(hw ? 'ok' : 'warn', msg, fmtPair(p.upKbps * 1000, p.downKbps * 1000)); await refAll(); }, note);
      }, rep);
      const clrBtn = lim ? B('解除限速', 'btn-danger', () => runAct(ctx, () => clearLimit(ctx, c.mac), null, async (r) => {
        const hw = isHwCleared(r), msg = hw ? '已解除限速' : '限速已移除（硬件待同步）';
        ctx.store.toast(msg, hw ? 'ok' : 'warn');
        note(hw ? 'ok' : 'warn', msg);
        await refAll();
      }, clrBtn, (e) => note('danger', '解除失败', errTxt(e))), rep) : null;
      const cl = c.conn_limit_rule, maxIn = mkIn(cl ? cl.max_conns : '', rep, '如 200', { type: 'number', min: 10, max: 65535 });
      const sCl = B(cl ? '更新上限' : '保存上限', '', () => {
        const v = Math.round(+maxIn.value || 0);
        if (!(v >= 10 && v <= 65535)) return note('warn', '范围 10–65535');
        postIkuai(ctx, { action: 'save_conn_limit', ...(cl?.id ? { id: cl.id } : {}), mac: lMac(c.mac), ...(c.ip && !String(c.ip).includes(':') ? { ip: c.ip } : {}), hostname: c.display_name, max_conns: v, enabled: true }, `上限设为 ${v}`, refAll, sCl);
      }, rep);
      const dCl = cl ? B('取消限制', 'btn-danger btn-sm', () => postIkuai(ctx, { action: 'delete_conn_limit', id: cl.id }, '已取消限制', refAll, dCl), rep) : null;

      bHost.appendChild(el('div', 'stack',
        alrt(c.limit_error ? 'danger' : lim && c.limit_programmed === false ? 'warn' : 'info',
          c.limit_error ? `限速异常 (${c.limit_error})` : lim ? `${c.hw_slot_index != null ? `槽位 #${c.hw_slot_index}` : '已限速'} · ${fmtPair(c.upload_bit_s, c.download_bit_s)}` : `未限速（已用 ${s.limitsUsed}/${s.limitsMax} 槽位）`, '32 路硬件精准限速'),
        ed.ui, rOps(clrBtn, apBtn),
        el('div', 'stack soft-panel', el('div', 'spread', el('strong', 0, '单机最大连接数限制'), cl ? bdg(s.kmodReady ? 'ok' : 'warn', `上限 ${cl.max_conns}`) : bdg('muted', '未限制')), el('div', 'row', maxIn, sCl), el('div', 'spread', el('div', 'row', ...CONN_PRESETS.map((n) => B(String(n), 'btn-sm', () => { maxIn.value = String(n); }, rep))), dCl))
      ));
      return;
    }

    if (tab === 'conns') {
      if (!conns.loaded && !conns.loading) loadConns();
      if (conns.loading) return bHost.appendChild(el('div', 'empty-box', '加载中…'));
      if (conns.error) return bHost.appendChild(el('div', 'stack', alrt('danger', '加载失败', conns.error), rOps(B('重试', 'btn-sm', loadConns))));
      const hw = conns.rows.filter((r) => r.hw_offload).length;
      const list = conns.rows.filter((r) => (cf === 'hw' ? r.hw_offload : cf === 'sw' ? !r.hw_offload : true)), shown = list.slice(0, 80);
      bHost.appendChild(el('div', 'stack',
        el('div', 'spread', tabs([{ id: 'all', label: `全部 (${conns.rows.length})` }, { id: 'hw', label: `硬件加速 (${hw})` }, { id: 'sw', label: `常规 (${conns.rows.length - hw})` }], cf, (id) => { cf = id; paintP(); }), null),
        !conns.complete || list.length > 80 ? alrt('info', `展示前 ${shown.length} 条${list.length > 80 ? ` / ${list.length}` : ''}`) : null,
        tbl([
          col('proto', '协议', (r) => el('div', 'row', dot(r.hw_offload ? 'ok' : r.sw_offload ? 'info' : ''), el('span', 'mono', String(r.proto || '--').toUpperCase()))),
          col('dst', '对端服务', (r) => { const out = r.src === c.ip, ip = out ? r.dst : r.src, rp = out ? r.dport : r.sport, lp = out ? r.sport : r.dport; return two(`${ip || '--'}${rp ? `:${rp}` : ''}`, lp ? `本地端口 :${lp}` : ''); }),
          col('bytes', '流量', (r) => fmtBytes(r.bytes), { mono: true, align: 'right' }),
        ], shown, c.ip ? `暂无 ${c.ip} 活跃连接` : '暂无 IP')
      ));
      return;
    }

    const blk = Boolean(c.blocked);
    const appNameMap = new Map(buildPickerApps(s.builtinApps, s.customApps).map((a) => [a.id, a.name]));
    const devApps = arr(c.app_policies);
    const globApps = arr(c.global_app_policies);
    const blkBtn = confirmBtn(blk ? '解除拉黑' : '拉黑该设备', blk ? '确认恢复?' : '确认断网?', () => dAct(() => cliAct(ctx, c.mac, { action: blk ? 'unblock' : 'block' }), blk ? '已解除拉黑' : '已加入黑名单', '操作失败', null, blk ? 'ok' : 'warn'), repFn, `btn ${blk ? 'btn-primary' : 'btn-danger'}`);
    bHost.appendChild(el('div', 'stack',
      el('div', 'stack',
        el('div', 'spread', el('strong', 0, `应用管控 (${devApps.length})`), B('+ 多选添加应用', 'btn-sm btn-primary', () => openClientAppsModal(ctx, s, c, refAll), rep)),
        tbl([
          col('app', '应用', (r) => {
            const nm = r.app_name || appNameMap.get(String(r.app_id)) || String(r.app_id || '--');
            return el('div', 'row app-tbl-cell', renderAppIconSvg(nm, 0, 22), two(nm, String(r.app_id || '')));
          }),
          col('act', '动作', appPolAct),
          col('en', '启用', (r) => {
            const nm = r.app_name || appNameMap.get(String(r.app_id)) || String(r.app_id || '');
            return swCol(r.enabled !== false, rep, (chk) => postIkuai(ctx, {
              action: 'save_app_policy', id: r.id, app_id: r.app_id, app_name: nm,
              target_mac: lMac(c.mac), policy_action: r.action || 'block',
              rate_mbps: +r.rate_mbps || 0, wan_iface: r.wan_iface || '', enabled: chk,
            }, chk ? '应用策略已启用' : '应用策略已暂停', refAll), null);
          }),
          col('ops', '操作', (r) => B('删除', 'btn-sm btn-danger', () => postIkuai(ctx, { action: 'delete_app_policy', id: r.id }, '已删除应用策略', refAll), rep), { align: 'right' }),
        ], devApps, '暂无专属应用规则，点击「+ 多选添加应用」批量管控'),
        globApps.length
          ? el('div', 'spread soft-panel',
            el('span', 't-caption t-muted', `另有 ${globApps.length} 条全网应用策略同时作用于本终端`),
            B('应用策略 →', 'btn-sm btn-ghost', () => { ctx.store.closeDrawer(); ctx.store.navigate('traffic/apps'); }))
          : null
      ),
      alrt(blk ? 'danger' : 'ok', blk ? '当前已拉黑（禁止上网）' : '当前正常上网', blk ? '点击解除拉黑恢复上网' : '二次确认，勿拉黑本机'),
      rOps(blkBtn),
      el('div', 'stack',
        el('div', 'spread', el('strong', 0, `关联时段规则 (${c.schedules.length})`), B('+ 定时管控', 'btn-sm', () => openScheduleModal(ctx, s.clients, s.groups, null, refAll, c), rep)),
        tbl([col('name', '规则', (r) => el('strong', 0, r.name || '--')), col('win', '时段', schedWin), col('act', '动作', schedAct)], c.schedules, '暂无时段规则')
      )
    ));
  }

  paintH(); paintT(); paintP();
  const c0 = getC();
  ctx.store.openDrawer(c0?.display_name || tMac, el('div', 'stack', hHost, tHost, mHost, bHost), { subtitle: `${c0?.ip || '--'} · ${tMac}`, wide: true, onClose: () => { closed = true; onClose?.(); } });
  return { refreshH: () => { if (!closed) paintH(); }, refreshMode: () => { if (!closed) { paintH(); paintP(); } } };
}

export async function renderView(ctx, subRoute) {
  const cleanSub = String(subRoute || '').split('?')[0];
  const isPol = cleanSub === 'policy', wrap = el('div', 'stack'), repFn = () => isRep(ctx);
  wrap._handlesSse = true;
  const s = {
    raw: [], counts: {}, clients: [], lastByMac: new Map(), rateHist: new Map(),
    limits: [], limitsUsed: 0, limitsMax: 32, limitsOff: 0, limitsProg: 0,
    groups: [], notes: new Map(), connLimits: [], schedules: [], policies: [],
    appPolicies: [], builtinApps: [], customApps: [],
    kmodReady: false, nftActive: false, ikuaiReady: false, loadErr: '', seq: 0,
  };
  let drawer = null, paint, applySearch = null, pendingPaint = false;
  const eHost = el('div'), stHost = el('div', 'stat-grid');
  const isArmed = () => hasArmedConfirm(wrap);
  const flushPendingPaint = () => {
    if (!pendingPaint || isArmed()) return;
    if (typeof window !== 'undefined' && 'isConnected' in wrap && wrap.isConnected === false) return;
    pendingPaint = false;
    preserveUiState(wrap, paint);
  };

  const recordRates = (list) => {
    for (const c of list) {
      if (!c.mac) continue;
      let h0 = s.rateHist.get(c.mac);
      if (!h0) { h0 = { rx: [], tx: [] }; s.rateHist.set(c.mac, h0); }
      h0.rx.push(c.online === false ? 0 : Math.max(0, +c.rx_bit_s || 0));
      h0.tx.push(c.online === false ? 0 : Math.max(0, +c.tx_bit_s || 0));
      if (h0.rx.length > 24) h0.rx.shift();
      if (h0.tx.length > 24) h0.tx.shift();
    }
    if (s.rateHist.size > 256) {
      const live = new Set(list.map((c) => c.mac));
      for (const k of s.rateHist.keys()) {
        if (!live.has(k)) { s.rateHist.delete(k); if (s.rateHist.size <= 200) break; }
      }
    }
  };

  const rebuild = (sample = false) => {
    s.clients = mergeClients(s.raw, s.limits, s.notes, s.groups, s.connLimits, s.schedules, s.appPolicies);
    for (const c of s.clients) s.lastByMac.set(c.mac, c);
    if (sample) recordRates(s.clients);
  };

  async function fetchAll() {
    const seq = ++s.seq;
    let err = '';
    const g = (u) => ctx.api.get(u).catch(() => null);
    const [cli, lim, grp, ik, pol] = await Promise.all([
      ctx.api.get('/api/clients/list').catch((e) => { err = errTxt(e); return null; }),
      g('/api/traffic/limits'), g('/api/clients/groups'), g('/api/traffic/ikuai'),
      isPol ? g('/api/clients/policy') : null,
    ]);
    if (seq !== s.seq) return false;
    s.loadErr = err;
    if (cli) { s.raw = arr(cli.clients); s.counts = cli.counts || {}; }
    if (lim) {
      s.limits = extractLimits(lim);
      s.limitsUsed = lim.used != null ? +lim.used : s.limits.length;
      s.limitsMax = lim.max != null ? +lim.max : 32;
      s.limitsOff = lim.offline != null ? +lim.offline : s.limits.filter((e) => !e.online).length;
      s.limitsProg = lim.programmed != null ? +lim.programmed : s.limits.filter((e) => e.programmed).length;
    }
    if (grp) { const x = normGroups(grp); s.groups = x.groups; s.notes = x.notes; }
    s.ikuaiReady = Boolean(ik);
    if (ik) {
      s.connLimits = arr(ik.conn_limits); s.schedules = arr(ik.schedules);
      s.appPolicies = arr(ik.app_policies); s.builtinApps = arr(ik.builtin_apps); s.customApps = arr(ik.custom_apps);
      s.kmodReady = Boolean(ik.connlimit_kmod_ready); s.nftActive = Boolean(ik.nft_active);
    }
    if (pol) s.policies = arr(pol.policies);
    rebuild(Boolean(cli));
    drawer?.refreshH();
    return true;
  }

  const reload = async () => { if (await fetchAll()) { pendingPaint = false; paint(); } };
  const putTiles = (a) => { clearEl(stHost); a.forEach((x) => stHost.appendChild(tile(...x))); };

  if (isPol) {
    let tab = 'schedules';
    const nHost = el('div'), pHost = el('div', 'stack');
    [eHost, stHost, nHost, pHost].forEach((x) => wrap.appendChild(x));

    const getBl = () => {
      const m = new Map();
      for (const c of s.clients) if (c.blocked) m.set(c.mac, { mac: c.mac, name: c.display_name, ip: c.ip || '--' });
      for (const p of s.policies) {
        if (!isBlkPol(p) || p.enabled === false) continue;
        const mac = nMac(p.mac), c = s.lastByMac.get(mac);
        if (mac && !m.has(mac)) m.set(mac, { mac, name: c?.display_name || p.name || '已拉黑设备', ip: c?.ip || '--' });
      }
      return [...m.values()];
    };

    paint = () => {
      const rep = repFn(), cMap = new Map(s.clients.map((c) => [c.mac, c])), bl = getBl();
      const act = s.schedules.filter((x) => x.enabled !== false && x.active_now).length;

      setAlrt(eHost, 'warn', s.loadErr ? '加载失败' : '', s.loadErr);
      putTiles([
        ['分时段规则', String(s.schedules.length), `生效 ${act} 条`, act ? 'ok' : 'neutral'],
        ['终端分组', String(s.groups.length), '跨重启自动保存', 'info'],
        ['连接数限制', String(s.connLimits.length), s.ikuaiReady ? (s.kmodReady ? '运行正常' : '组件待装') : '待机', s.kmodReady ? 'ok' : 'warn'],
        ['硬件限速 / 拉黑', `${s.limitsUsed}/${s.limitsMax}`, `拉黑 ${bl.length} · 硬件生效 ${s.limitsProg}`, s.limitsUsed >= 28 ? 'warn' : 'neutral'],
      ]);

      clearEl(nHost);
      nHost.appendChild(tabs([
        { id: 'schedules', label: `分时段管控 (${s.schedules.length})` },
        { id: 'groups', label: `终端分组 (${s.groups.length})` },
        { id: 'connlimit', label: `连接数限制 (${s.connLimits.length})` },
        { id: 'overview', label: `黑名单与限速 (${bl.length + s.limits.length})` },
      ], tab, (id) => { tab = id; paint(); }));

      clearEl(pHost);
      if (tab === 'schedules') {
        if (s.schedules.some(badGrpSc)) pHost.appendChild(alrt('danger', '旧版空分组全网规则', '请编辑或删除异常规则'));
        pHost.appendChild(crd(
          head('分时段管控计划表', bdg(s.nftActive ? 'ok' : 'muted', s.nftActive ? '已激活' : '待机'), B('+ 新增时段规则', 'btn-sm btn-primary', () => openScheduleModal(ctx, s.clients, s.groups, null, reload), rep)),
          tbl([
            col('name', '规则', (r) => el('strong', 0, r.name || '--')),
            col('target', '目标', (r) => {
              if (r.group_id || r.group_name) {
                const grp = findGrp(s.groups, r.group_id, r.group_name), lbl = grp?.name || r.group_name || r.group_id;
                return badGrpSc(r) ? bdg('danger', `分组异常：${lbl}`) : bdg('info', `分组：${lbl} (${arr(grp?.members).length || arr(r.target_macs).length} 台)`);
              }
              const ml = arr(r.target_macs).filter(okMac);
              if (ml.length > 1) return bdg('info', `${ml.length} 台终端`);
              if (r.target_mac === 'all') return bdg('warn', '全部终端');
              const m = ml.length === 1 ? nMac(ml[0]) : okMac(r.target_mac) ? nMac(r.target_mac) : '';
              return m ? two(cMap.get(m)?.display_name || '指定设备', m) : bdg('danger', '目标为空');
            }),
            col('win', '时段', schedWin),
            col('act', '动作', schedAct),
            col('en', '状态', (r) => {
              const en = r.enabled !== false;
              return swCol(en, rep, (chk) => {
                const grp = (r.group_id || r.group_name) ? findGrp(s.groups, r.group_id, r.group_name) : null;
                return postIkuai(ctx, {
                  action: 'save_schedule', id: r.id, name: r.name,
                  target_mac: (r.group_id || r.group_name) ? '' : (r.target_mac || ''),
                  target_macs: grp ? grp.members.map(lMac) : arr(r.target_macs),
                  group_id: grp?.id || r.group_id || '', group_name: grp?.name || r.group_name || '',
                  days: r.days || [1, 2, 3, 4, 5], start: r.start || '22:00', end: r.end || '07:00',
                  rule_action: r.action || 'block', up_mbps: +r.up_mbps || 0, down_mbps: +r.down_mbps || 0, enabled: chk,
                }, chk ? '已启用' : '已停用', reload);
              }, !en ? bdg('muted', '停用') : r.active_now ? bdg(s.nftActive ? 'ok' : 'warn', s.nftActive ? '生效中' : '待同步') : bdg('muted', '等待'));
            }),
            col('ops', '操作', (r) => editDel(() => openScheduleModal(ctx, s.clients, s.groups, r, reload), () => postIkuai(ctx, { action: 'delete_schedule', id: r.id }, '已删除', reload), rep, repFn, '删除', flushPendingPaint), { align: 'right' }),
          ], s.schedules, '暂无时段规则')
        ));
      } else if (tab === 'groups') {
        pHost.appendChild(crd(
          head('终端分组管理', bdg('info', '自动保存'), B('+ 新建分组', 'btn-sm btn-primary', () => openGroupModal(ctx, s.clients, null, reload), rep)),
          tbl([
            col('name', '分组', (g) => two(g.name, g.note)),
            col('members', '成员', (g) => !g.members.length ? bdg('muted', '暂无成员') : el('span', 'hint', `${g.members.slice(0, 3).map((m) => cMap.get(m)?.display_name || m).join('、')}${g.members.length > 3 ? ` 等 ${g.members.length} 台` : ` (${g.members.length} 台)`}`)),
            col('ops', '操作', (g) => rOps(
              B('批量限速', 'btn-sm', () => openLimitModal(ctx, s.clients, null, reload, g, cMap), rep || !g.members.length),
              B('编辑', 'btn-sm', () => openGroupModal(ctx, s.clients, g, reload), rep),
              confirmBtn('删除', '确认?', () => runAct(ctx, () => postGrp(ctx, { action: 'delete', id: g.id, name: g.name }), `已删除「${g.name}」`, reload), repFn, 'btn btn-sm btn-danger', flushPendingPaint)
            ), { align: 'right' }),
          ], s.groups, '暂无分组')
        ));
      } else if (tab === 'connlimit') {
        if (s.ikuaiReady && !s.kmodReady) {
          const ins = B('一键安装', 'btn-sm btn-primary', async () => {
            const pkg = 'kmod-nft-connlimit';
            ins.textContent = '安装中…';
            if (!(await runAct(ctx, async () => {
              const r = await ctx.api.post('/api/system/packages', { action: 'install', package: pkg, name: pkg }, { timeoutMs: 60000 });
              if (r?.ok === false || (r?.exit_code != null && +r.exit_code !== 0)) throw new Error(r?.message || r?.error || `退出码 ${r.exit_code}`);
              await ctx.api.post('/api/traffic/ikuai', { action: 'apply' }).catch(() => {});
            }, '组件已启用', reload, ins))) ins.textContent = '一键安装';
          }, rep);
          pHost.appendChild(el('div', 'alert alert-warn spread', el('div', 0, el('strong', 'alert-title', '连接数控制模块未安装'), el('div', 'alert-body', '安装后连接上限规则自动生效')), ins));
        }
        pHost.appendChild(crd(
          head('单机最大连接数限制', bdg(s.ikuaiReady ? (s.kmodReady ? 'ok' : 'warn') : 'muted', s.ikuaiReady ? (s.kmodReady ? '就绪' : '待安装') : '待机'), B('+ 添加限制', 'btn-sm btn-primary', () => openConnLimitModal(ctx, s.clients, null, reload), rep)),
          tbl([
            col('host', '终端', (r) => { const m = nMac(r.mac); return two(cMap.get(m)?.display_name || r.hostname || '未命名', [r.ip, m].filter(Boolean).join(' · ') || '--'); }),
            col('max', '上限', (r) => `${r.max_conns || 0} 条`, { mono: true }),
            col('en', '状态', (r) => {
              const en = r.enabled !== false;
              return swCol(en, rep, (chk) => postIkuai(ctx, { action: 'save_conn_limit', id: r.id, mac: r.mac || '', ip: r.ip || '', hostname: r.hostname || '', max_conns: +r.max_conns || 200, enabled: chk }, chk ? '已启用' : '已停用', reload), !en ? bdg('muted', '停用') : !s.kmodReady ? bdg('warn', '待安装') : s.nftActive ? bdg('ok', '生效') : bdg('info', '待同步'));
            }),
            col('ops', '操作', (r) => editDel(() => openConnLimitModal(ctx, s.clients, r, reload), () => postIkuai(ctx, { action: 'delete_conn_limit', id: r.id }, '已删除', reload), rep, repFn, '删除', flushPendingPaint), { align: 'right' }),
          ], s.connLimits, '暂无连接数限制')
        ));
      } else {
        pHost.appendChild(crd(
          head('单机应用管控总览', bdg(s.appPolicies.length ? 'info' : 'muted', `${s.appPolicies.filter((x) => x.enabled !== false).length}/${s.appPolicies.length} 条启用`),
            B('前往应用管控 →', 'btn-sm btn-ghost', () => ctx.store.navigate('traffic/apps'))),
          el('div', 't-caption t-muted', s.appPolicies.length
            ? `已配置 ${s.appPolicies.length} 条应用策略（可在终端列表点「应用管控」按设备多选添加，或在「应用管控」统一编辑）。`
            : '暂无应用管控策略，可在终端详情「应用与时段管控」多选添加。')
        ));
        pHost.appendChild(crd(
          head('已拉黑终端', bdg(bl.length ? 'danger' : 'muted', `${bl.length} 台`), null),
          tbl([
            col('name', '终端', (r) => two(r.name, `${r.ip} · ${r.mac}`)),
            col('st', '状态', () => bdg('danger', '已拉黑')),
            col('ops', '操作', (r) => { const b = B('解除拉黑', 'btn-sm', () => runAct(ctx, () => cliAct(ctx, r.mac, { action: 'unblock' }), '已解除拉黑', reload, b), rep); return b; }, { align: 'right' }),
          ], bl, '暂无拉黑终端')
        ));
        pHost.appendChild(crd(
          head('单机硬件限速总览', bdg(s.limitsUsed >= s.limitsMax ? 'danger' : 'info', `${s.limitsUsed}/${s.limitsMax} 槽位`), B('+ 添加限速', 'btn-sm btn-primary', () => openLimitModal(ctx, s.clients, null, reload), rep || s.limitsUsed >= s.limitsMax)),
          tbl([
            col('slot', '槽位', (r) => (r.slot != null ? `#${r.slot}` : '待分配'), { mono: true }),
            col('mac', '终端', (r) => { const c = cMap.get(r.mac); return two(c?.display_name || '未命名', [c?.ip, r.mac].filter(Boolean).join(' · ')); }),
            col('rate', '限速', (r) => fmtPair(r.upload_bit_s, r.download_bit_s), { mono: true }),
            col('st', '状态', (r) => r.error ? bdg('danger', `异常 (${r.error})`) : r.programmed ? bdg('ok', '硬件生效') : r.online === false ? bdg('muted', '离线占槽') : bdg('info', '待同步')),
            col('ops', '操作', (r) => editDel(() => openLimitModal(ctx, s.clients, r, reload), () => runAct(ctx, () => clearLimit(ctx, r.mac), null, async (res) => {
              const hw = isHwCleared(res);
              ctx.store.toast(hw ? '已释放槽位' : '记录已移除（硬件槽位待同步）', hw ? 'ok' : 'warn');
              await reload();
            }), rep, repFn, '释放', flushPendingPaint), { align: 'right' }),
          ], s.limits, '暂无硬件限速')
        ));
      }
    };
  } else {
    let flt = 'all', sort = 'smart', kw = readClientQuery(ctx, subRoute);
    const fHost = el('div', 'cli-filter-strip'), tHost = el('div');
    const sIn = h('input', { class: 'input filter-input cli-search', type: 'search', placeholder: '搜索设备名称、IP、MAC…', value: kw, onInput: (ev) => { kw = ev.target.value; paintTbl(); } });
    sIn.value = kw;
    const sortSel = selEl([['smart', '在线与速率'], ['conns', '连接数'], ['name', '名称'], ['ip', 'IP'], ['signal', '信号']], sort, { class: 'select cli-sort-sel', onChange: (ev) => { sort = ev.target.value; paintTbl(); } });
    createAutoRefresh({ root: wrap, ctx, event: 'clients.delta', onData: () => {}, intervalMs: 5000, onTick: reload, shouldPause: isArmed });

    // Zero manual refresh buttons (#1)
    [eHost, stHost, crd(el('div', 'cli-toolbar', fHost, el('div', 'cli-toolbar-tools', sIn, sortSel)), tHost)].forEach((x) => wrap.appendChild(x));
    const openIns = (c, tab = 'info') => { drawer = openClientDrawer(ctx, s, c.mac, tab, reload, () => { drawer = null; }); };
    const toggleVip = (r, vipBtn) => {
      const vg = s.groups.find(isVipGrp);
      const has = Boolean(vg && vg.members.includes(r.mac));
      const members = has ? vg.members.filter((m) => m !== r.mac) : [...new Set([...(vg?.members || []), r.mac])];
      return runAct(ctx, () => postGrp(ctx, {
        action: 'save',
        id: vg?.id || 'ferro_vip',
        name: vg?.name || 'VIP',
        note: vg?.note || 'VIP 优先设备分组',
        members,
      }), has ? `已取消「${r.display_name}」VIP` : `已将「${r.display_name}」设为 VIP`, reload, vipBtn);
    };
    applySearch = (nextQ) => {
      const q = String(nextQ || '').trim();
      if (!q) return;
      if (flt !== 'all') { flt = 'all'; kw = q; sIn.value = kw; paint(); return; }
      if (q === kw) return;
      kw = q;
      sIn.value = kw;
      paintTbl();
    };
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      const onCmdkClient = (ev) => {
        const q = String(ev?.detail?.q || '').trim();
        if (!q) return;
        try { if (typeof sessionStorage !== 'undefined') sessionStorage.removeItem('ferro_client_search'); } catch (_) {}
        applySearch(q);
      };
      window.addEventListener('ferro:client-search', onCmdkClient);
      const prevClean = wrap._cleanup;
      wrap._cleanup = () => {
        try { window.removeEventListener('ferro:client-search', onCmdkClient); } catch (_) {}
        prevClean?.();
      };
    }

    const paintTbl = () => {
      const rep = repFn();
      const ov = ctx.store?.getState?.()?.overview || {};
      const liveAppLookup = resolveClientLiveAppsMap(ov);
      const q = kw.trim().toLowerCase();
      const cmp = {
        name: (a, b) => String(a.display_name || 'zzz').localeCompare(String(b.display_name || 'zzz'), 'zh-CN'),
        ip: (a, b) => ipNum(a.ip) - ipNum(b.ip),
        signal: (a, b) => (Number(b.signal_dbm) < 0 ? +b.signal_dbm : -999) - (Number(a.signal_dbm) < 0 ? +a.signal_dbm : -999),
        conns: (a, b) => (+b.active_conns || 0) - (+a.active_conns || 0),
      }[sort] || ((a, b) => (b.online !== false) - (a.online !== false) || ((+b.rx_bit_s || 0) + (+b.tx_bit_s || 0)) - ((+a.rx_bit_s || 0) + (+a.tx_bit_s || 0)) || (+b.active_conns || 0) - (+a.active_conns || 0));

      const list = s.clients.filter((c) => {
        if (flt === 'wifi' && !isWifi(c)) return false;
        if (flt === 'mlo' && !isMlo(c)) return false;
        if (flt === '5g' && !isBand5g(c)) return false;
        if (flt === '2g' && !isBand2g(c)) return false;
        if (flt === 'wired' && !isWired(c)) return false;
        if (flt === 'vip' && !isVip(c)) return false;
        if (flt === 'managed' && !isMg(c)) return false;
        const bm = resolveBandMeta(c, ov);
        return !q || `${c.display_name} ${c.raw_hostname} ${c.vendor || ''} ${c.device_model || ''} ${c.os_hint || ''} ${c.ip || ''} ${c.mac} ${c.wifi_standard || ''} ${c.access || ''} ${bm.pillText} ${accLbl(c)} ${c.port_label || ''} ${c.interface || ''} ${c.model || ''} ${c.member_groups.map((g) => g.name).join(' ')}`.toLowerCase().includes(q);
      }).sort(cmp);

      clearEl(tHost);
      // Compact aligned 6-col table (#4, #8, #15): 终端设备 | IP / MAC | 实时频段与信号 | 当前应用 | 实时速率 | 操作
      tHost.appendChild(tbl([
        col('name', '终端设备', (r) => {
          const im = isMeshNode(r) ? nodeMeta(r) : idMeta(r);
          const vip = isVip(r);
          const otherGrp = r.member_groups.find((g) => !isVipGrp(g));
          return h('div', { class: 'row cli-host-cell', onClick: () => openIns(r, 'info') },
            cliIco(r),
            two(
              el('div', 'row',
                cliDot(r),
                el('span', 0, r.display_name),
                vip ? bdg('warn', 'VIP') : null,
                r.static_bound ? bdg('info', '静态') : null,
                otherGrp ? bdg('muted', otherGrp.name) : null),
              im || (r.raw_hostname && r.raw_hostname !== r.display_name ? r.raw_hostname : '')
            )
          );
        }),
        col('ip', 'IP / MAC', (r) => h('div', { class: 'cli-click-cell mono', onClick: () => openIns(r, 'info') },
          el('div', 't-body', r.ip || '--'),
          el('div', 't-micro t-muted', r.mac || '--')
        )),
        col('access', '实时频段与信号', (r) => {
          const sub = accessHint(r, ov);
          return el('div', 'cli-cell-stack',
            el('div', 'row', renderBandPill(r, ov), hasSignal(r) ? renderSignalBars(r.signal_dbm) : null),
            sub ? el('div', 'mono hint', sub) : null);
        }),
        col('app', '当前应用', (r) => {
          const liveApp = r.online !== false ? liveAppLookup.find(r) : null;
          const ps = [];
          if (r.blocked) ps.push(bdg('danger', '已拉黑'));
          else { const lb = limBdg(r); if (lb) ps.push(lb); }
          if (r.conn_limit_rule) ps.push(bdg('info', `连接 ≤${r.conn_limit_rule.max_conns}`));
          if (r.app_policy_count > 0) ps.push(bdg('info', `应用 ${r.app_policy_count}`));
          if (r.schedule_count > 0) ps.push(bdg('muted', `定时 ${r.schedule_count}`));

          const nextTab = r.blocked || r.schedule_count > 0 || r.app_policy_count > 0
            ? 'control'
            : isLim(r) || r.conn_limit_rule
              ? 'limit'
              : 'control';
          return h('div', { class: 'cli-click-cell cli-cell-stack', onClick: () => openIns(r, nextTab) },
            liveApp
              ? el('div', 'row', renderAppIconSvg(liveApp.name, liveApp.catId, 20), el('span', 't-caption', liveApp.name))
              : (!ps.length ? el('span', 'hint', r.online === false ? '--' : (+r.active_conns > 0 ? '常规数据' : '空闲')) : null),
            ps.length ? el('div', 'row', ...ps) : null);
        }),
        col('rate', '实时速率', (r) => h('div', { class: 'cli-click-cell', onClick: () => openIns(r, 'conns') },
          renderLiveRate(r),
          el('div', 'mono hint', `${r.active_conns || 0} 连接 · ${r.hw_offload_conns || 0} 加速`)
        ), { align: 'right' }),
        col('ops', '操作', (r) => {
          const vip = isVip(r), lim = isLim(r), blk = Boolean(r.blocked);
          const vipBtn = h('button', {
            type: 'button',
            class: `btn btn-sm cli-op-btn${vip ? ' is-vip' : ''}`,
            disabled: rep,
            title: vip ? '取消 VIP 优先队列' : '设为 VIP 优先队列',
            onClick: (ev) => { ev.stopPropagation(); toggleVip(r, vipBtn); },
          }, 'VIP');
          const limBtn = h('button', {
            type: 'button',
            class: `btn btn-sm cli-op-btn${lim ? ' is-lim' : ''}`,
            title: lim ? '调整或解除硬件限速' : '设置单机硬件限速',
            onClick: (ev) => { ev.stopPropagation(); openIns(r, 'limit'); },
          }, '限速');
          const appBtn = h('button', {
            type: 'button',
            class: 'btn btn-sm cli-op-btn',
            title: '按应用批量阻断、限速或指定出口',
            onClick: (ev) => { ev.stopPropagation(); openIns(r, 'control'); },
          }, '应用管控');
          const blkBtn = confirmBtn(
            blk ? '解封' : '拉黑',
            blk ? '确认解封?' : '确认拉黑?',
            () => runAct(ctx, () => cliAct(ctx, r.mac, { action: blk ? 'unblock' : 'block' }), blk ? '已解除拉黑' : '已加入黑名单', reload),
            repFn,
            `btn btn-sm cli-op-btn ${blk ? 'btn-primary' : 'is-blk'}`,
            flushPendingPaint
          );
          return rOps(vipBtn, limBtn, appBtn, blkBtn, B('管理', 'btn-sm cli-op-btn', () => openIns(r, 'info')));
        }, { align: 'right' }),
      ], list, q ? '未找到匹配终端' : '暂无终端'));
    };

    paint = () => {
      const all = s.clients;
      const onlineList = all.filter((c) => c.online !== false);
      const wfAll = all.filter(isWifi).length, wdAll = all.filter(isWired).length;
      const on = s.counts?.online != null ? +s.counts.online : onlineList.length;
      const wfOn = onlineList.filter(isWifi).length;
      const wdOn = onlineList.filter(isWired).length;
      const off = s.counts?.offline != null ? +s.counts.offline : Math.max(0, all.length - on);
      const mlo = onlineList.filter(isMlo).length;
      const blk = all.filter((c) => c.blocked).length, mg = all.filter(isMg).length;

      clearEl(eHost);
      if (s.loadErr) eHost.appendChild(el('div', 'alert alert-warn spread', el('div', 0, el('strong', 'alert-title', '加载失败'), el('div', 'alert-body', s.loadErr)), B('重试', 'btn-sm', reload)));
      const onSub = [off ? `总记录 ${all.length}（离线 ${off}）` : `共 ${all.length} 台`, blk ? `拉黑 ${blk}` : ''].filter(Boolean).join(' · ');
      putTiles([
        ['在线终端', String(on), onSub, 'ok'],
        ['无线接入', String(wfOn), mlo ? `MLO ${mlo} 台` : wfAll > wfOn ? `含离线共 ${wfAll} 台` : 'Wi-Fi 7 / 6', 'info'],
        ['有线接入', String(wdOn), wdAll > wdOn ? `含离线共 ${wdAll} 台` : '2.5G / 千兆', 'neutral'],
        ['硬件限速槽位', `${s.limitsUsed}/${s.limitsMax}`, s.limitsUsed ? `硬件生效 ${s.limitsProg} · 离线 ${s.limitsOff}` : '32 路硬件限速', s.limitsUsed >= 28 ? 'warn' : 'neutral'],
      ]);
      const mloAll = all.filter(isMlo).length;
      const b5All = all.filter(isBand5g).length;
      const b2All = all.filter(isBand2g).length;
      const vipAll = all.filter(isVip).length;
      clearEl(fHost);
      const tabItems = [
        { id: 'all', label: `全部 (${all.length})` },
        { id: 'wifi', label: `Wi-Fi (${wfAll})` },
        ...(mloAll > 0 || flt === 'mlo' ? [{ id: 'mlo', label: `MLO (${mloAll})` }] : []),
        ...(b5All > 0 || flt === '5g' ? [{ id: '5g', label: `5G (${b5All})` }] : []),
        ...(b2All > 0 || flt === '2g' ? [{ id: '2g', label: `2.4G (${b2All})` }] : []),
        { id: 'wired', label: `有线 (${wdAll})` },
        ...(vipAll > 0 || flt === 'vip' ? [{ id: 'vip', label: `VIP (${vipAll})` }] : []),
        { id: 'managed', label: `限速/管控 (${mg})` },
      ];
      fHost.appendChild(tabs(tabItems, flt, (id) => { flt = id; paint(); }));
      paintTbl();
    };
  }

  if (isPol) {
    createAutoRefresh({
      root: wrap,
      ctx,
      event: 'clients_policy.delta',
      onData: (ik) => {
        if (!ik || typeof ik !== 'object') return;
        s.ikuaiReady = true;
        s.connLimits = arr(ik.conn_limits);
        s.schedules = arr(ik.schedules);
        s.appPolicies = arr(ik.app_policies);
        if (Array.isArray(ik.builtin_apps)) s.builtinApps = ik.builtin_apps;
        if (Array.isArray(ik.custom_apps)) s.customApps = ik.custom_apps;
        s.kmodReady = Boolean(ik.connlimit_kmod_ready);
        s.nftActive = Boolean(ik.nft_active);
        rebuild();
        preserveUiState(wrap, paint);
      },
      intervalMs: 8000,
      onTick: reload,
      shouldPause: isArmed,
    });
  }
  await reload();
  if (typeof window !== 'undefined' && ctx.store?.subscribe) {
    let conn = Boolean(wrap.isConnected);
    const targetSub = isPol ? 'policy' : 'list';
    const unsub = ctx.store.subscribe((st, ch) => {
      const subClean = String(st.route?.subRoute || '').split('?')[0];
      const left = st.route && (st.route.domain !== 'clients' || (subClean && subClean !== targetSub));
      const out = Boolean(st.auth?.checked && st.auth?.authenticated === false);
      if (wrap.isConnected) conn = true;
      else if (conn || left || out) return unsub();
      else return;
      if (out || (Array.isArray(ch) && ch.includes('route') && left)) return unsub();
      if (!Array.isArray(ch)) return;
      if (ch.includes('route') || ch.includes('clientSearch')) {
        const nextQ = readClientQuery(ctx, st.route?.subRoute);
        if (nextQ) applySearch?.(nextQ);
      }
      if (ch.includes('clients') && Array.isArray(st.clients)) {
        s.raw = st.clients;
        s.counts = {};
        rebuild(true);
        if (isArmed()) pendingPaint = true;
        else { pendingPaint = false; preserveUiState(wrap, paint); }
        drawer?.refreshH();
      } else if (ch.includes('overview') && !isPol) {
        if (isArmed()) pendingPaint = true;
        else { pendingPaint = false; preserveUiState(wrap, paint); }
        drawer?.refreshH();
      } else if (ch.includes('viewMode')) { pendingPaint = false; paint(); drawer?.refreshMode(); }
    });
  }
  return wrap;
}
