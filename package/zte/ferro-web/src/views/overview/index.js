// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.2 Overview — Integrated Network Hero, High-Density Silicon Telemetry, 1x8 Backplane & Semantic Connections

import {
  h, clearEl, createAutoRefresh, preserveUiState, ponInfo, fmtBytes, fmtBitRate, fmtSpeedPair, fmtDuration,
  fmtHwOffloadRatio, renderAlert, renderBadge, renderCard, renderDataTable,
  renderSignalBars, renderStatTile, renderTabs,
} from '../../lib/ui-kit.js';
import {
  accessLabel, clientAccess, hasSignal, isMlo, isWifi, isWired, resolveBandMeta,
} from '../../lib/client-access.js';
import { svgEl as sEl } from '../../lib/dom.js';
import {
  renderBrandLogoSvg, renderTopoNodeSvg, renderUiIconSvg,
  renderDeviceIconSvg, renderAppIconSvg, renderPortVisualSvg,
} from '../../lib/icons.js';

let svgUid = 0;
let trafficSamples = [];
let cachedRadar = null;
let cachedRadarAt = 0;
let cachedFttr = null;

const SFP_MODES = [
  ['eth', 'RJ45 2.5G'], ['auto', '自动 SFP'], ['sfp', 'SFP 2.5G'], ['hsgmii', 'HSGMII'],
  ['hsgmii_an', 'HSGMII AN'], ['2500x_an', '2500X AN'], ['sfp1g', 'SFP 1G'], ['1000x_an', '1000X AN'],
  ['sgmii1g', 'SGMII 1G'], ['sgmii1g_an', 'SGMII 1G AN'], ['usxgmii', 'USXGMII AN'], ['usxgmii_noan', 'USXGMII'],
];
const SFP_MAP = Object.fromEntries(SFP_MODES);
const GOV_MAP = { performance: ['满速', 'info'], schedutil: ['自动', 'ok'], powersave: ['节能', 'ok'], ondemand: ['动态', 'info'], conservative: ['保守', 'muted'] };
const THERM_SPEC = [['处理器', 1], ['5G', 0], ['2.4G', 0], ['光模块', 1]];

const el = (t, c, ...ch) => h(t, c ? { class: c } : null, ...ch);
const btn = (c, l, onClick, ex) => h('button', { type: 'button', class: c, onClick, ...ex }, l);
const mb = (kb) => Math.round(+(kb || 0) / 1024);
const pos = (v) => Math.max(0, +(v || 0));
const clamp = (n) => Math.max(0, Math.min(100, Math.round(+(n || 0))));
const tonePct = (p) => (p >= 85 ? 'danger' : p >= 70 ? 'warn' : 'ok');
const fmtDbm = (v, fb = '--') => (v != null && !Number.isNaN(+v) ? `${(+v).toFixed(2)} dBm` : fb);
const fmtCount = (n) => {
  const v = pos(n);
  return v >= 1e9 ? `${(v / 1e9).toFixed(2)}B` : v >= 1e6 ? `${(v / 1e6).toFixed(2)}M` : v >= 1e3 ? `${(v / 1e3).toFixed(1)}K` : String(Math.round(v));
};
const txt = (n, v) => {
  if (!n) return;
  while (n.firstChild) n.removeChild(n.firstChild);
  n.textContent = v;
};
const cls = (n, v) => { if (n && n.className !== v) n.className = v; };
const vis = (n, on) => { if (n) n.style.display = on ? '' : 'none'; };
const setBadge = (n, t, l) => { cls(n, `badge badge-${t || 'muted'}`); txt(n, l); };
const fmtClock = (ts) => { if (!ts) return ''; const d = new Date(+ts * 1000); return Number.isNaN(d.getTime()) ? '' : d.toTimeString().slice(0, 8); };
const kvDl = (rows) => el('dl', 'kv-list', ...rows.flatMap(([k, v, mo]) => [el('dt', null, k), el('dd', mo ? 'mono' : null, v == null || v === '' ? '--' : v)]));
const ghostNav = (ctx, r, l) => btn('btn btn-sm btn-ghost', l, () => ctx.store.navigate(r));
const cardHead = (title, bdg, right) => el('div', 'spread', el('div', 'row ov-hd-left', el('h3', null, title), bdg || null), right || null);
const modalFooter = (ctx, ...links) => el('div', 'row', ...links.map(([r, l, p]) => btn(p ? 'btn btn-primary' : 'btn', l, () => { ctx.store.closeModal(); ctx.store.navigate(r); })));
const modalHero = (ic, title, sub, bdg) => el('div', 'row ov-modal-hero', ic, el('div', 'ov-modal-hero-txt', el('div', 't-sub', title), el('div', 'mono hint', sub)), bdg || null);

function makeBar(p = 0, t = 'blue') {
  const fill = el('i'), root = el('div', 'pbar', fill);
  const update = (v, nt = t) => {
    const c = Math.max(0, Math.min(100, +(v || 0)));
    fill.style.width = `${c}%`;
    fill.style.background = nt === 'ok' || nt === 'green' ? 'var(--green-dot)'
      : nt === 'warn' || nt === 'amber' ? 'var(--amber-dot)'
      : nt === 'danger' || nt === 'red' ? 'var(--red-dot)'
      : nt === 'auto' ? (c >= 85 ? 'var(--red-dot)' : c >= 65 ? 'var(--amber-dot)' : 'var(--chart-down)')
      : 'var(--chart-down)';
  };
  update(p, t);
  return { el: root, update };
}

function makeCorePill(i) {
  const l = el('span', 'mono', `CPU ${i}`), p = el('strong', 'mono', '--'), bar = makeBar(0, 'auto');
  return {
    el: el('div', 'core-pill', el('div', 'core-pill-top', l, p), bar.el),
    update(mhz, pct) {
      txt(l, mhz ? `CPU ${i} · ${mhz}M` : `CPU ${i}`);
      txt(p, pct != null ? `${pct}%` : '--');
      bar.update(pct ?? 0, 'auto');
    },
  };
}

function thermalMeta(v) {
  if (v == null || Number.isNaN(+v)) return { n: null, tone: 'muted', label: '未采集', color: 'var(--muted)', bar: 'blue' };
  const n = +v;
  return n > 75 ? { n, tone: 'danger', label: '偏高', color: 'var(--red)', bar: 'danger' }
    : n >= 60 ? { n, tone: 'warn', label: '温升', color: 'var(--amber)', bar: 'warn' }
    : { n, tone: 'ok', label: '正常', color: 'var(--green)', bar: 'ok' };
}

const isFttrSubNode = (c) => Boolean(c?.is_mesh_node) && (String(c?.interface || '').toLowerCase() === 'fttr0' || /fttr/i.test(String(c?.port_label || '')));
const fmtMbpsVal = (n) => (n > 0 && n < 1 ? '<1' : String(Math.round(n)));
const parsePosMbps = (v) => {
  if (v === null || v === undefined || v === '') return NaN;
  const n = +v;
  return Number.isFinite(n) && n > 0 ? n : NaN;
};
const fmtEndpoint = (ip, port) => { const a = String(ip || '').trim(), p = String(port ?? '').trim(); return !a ? '--' : !p ? a : a.includes(':') ? `[${a}]:${p}` : `${a}:${p}`; };
const bandLabel = (b, i) => { const s = String(b?.band ?? '').toLowerCase(), ch = +(b?.channel || 0); return s === '0' || s.includes('2') ? '2.4G' : s === '1' || s.includes('5') ? '5G' : ch > 0 && ch <= 14 ? '2.4G' : ch >= 36 ? '5G' : i === 0 ? '2.4G' : '5G'; };

function deriveWifiStatus(ov) {
  const w = ov?.wifi7_live?.mlo || {}, hw = ov?.home?.wifi || {};
  const list = Array.isArray(ov?.npu_live?.wifi?.bands) ? ov.npu_live.wifi.bands : [];
  let b24 = null, b5 = null;
  list.forEach((b, i) => { if (bandLabel(b, i) === '2.4G') b24 = b; else b5 = b; });
  const up = (b, fb) => (b?.ap_state != null ? String(b.ap_state).toUpperCase() === 'ENABLED' : typeof b?.en === 'boolean' ? b.en : typeof fb === 'boolean' ? fb : null);
  const up24 = up(b24, hw.ap24_up), up5 = up(b5, hw.ap5_up);
  const info = [b24 && `2.4G CH${b24.channel || '--'}${b24.width_mhz ? `·${b24.width_mhz}M` : ''}`, b5 && `5G CH${b5.channel || '--'}${b5.width_mhz ? `·${b5.width_mhz}M` : ''}`].filter(Boolean);
  const mk = (tone, badge, detail, degraded = false, reason = '') => ({ tone, badge, detail, degraded, reason, up24, up5, info, wifi7: w });

  if (w.configured) {
    if (w.pending) return mk('info', 'MLO 应用中', '双频生效中…');
    if (w.active && (w.links == null || +w.links >= 2) && up5 !== false && up24 !== false) return mk('ok', 'Wi-Fi 7 MLO', `Wi-Fi 7 MLO${w.ssid ? ` · ${w.ssid}` : ''}`);
    return mk('warn', 'MLO 异常', up5 === false ? '5G 未就绪 · MLO 降级' : `MLO 异常 (${w.links ?? 0}/2)`, true, w.reason || w.last_error || (up5 === false ? '5G 射频未就绪，MLO 已降级' : `MLO 仅 ${w.links ?? 0}/2 链路在线`));
  }
  if (up24 === true && up5 === true) return mk('ok', '双频在线', info.join(' / ') || '2.4G + 5G 在线');
  if (up24 === true && up5 === false) return mk('warn', '5G 未就绪', '仅 2.4G 在线 · 5G 未就绪', true, '5G 射频未运行，请检查无线设置');
  if (up5 === true && up24 === false) return mk('info', '仅 5G 在线', '5G 运行中');
  return mk('muted', up24 === false && up5 === false ? '无线关闭' : '无线待检', up24 === false && up5 === false ? '双频未开启' : '无线终端接入');
}

function extractSys(ov) {
  const home = ov?.home || {}, npu = ov?.npu_live || {}, cpu = home.cpu || {}, mem = home.memory || {}, th = home.thermal || {}, off = npu.offload || {};
  const homeNpu = home.npu || {};
  const eng = home.engines || ov?.engines || {};
  const engNpu = eng.npu || {}, engWoe = eng.woe || null, engSec = eng.sec || null;
  const ferro6 = home.ferro6 || ov?.ferro6 || {};

  const c0 = cpu.cpu0_pct != null ? clamp(cpu.cpu0_pct) : cpu.total_pct != null ? clamp(cpu.total_pct) : null;
  const c1 = cpu.cpu1_pct != null ? clamp(cpu.cpu1_pct) : cpu.total_pct != null ? clamp(cpu.total_pct) : null;
  const cTot = cpu.total_pct != null ? clamp(cpu.total_pct) : c0 != null && c1 != null ? clamp((c0 + c1) / 2) : null;
  const k0 = +(cpu.cpu0_khz || npu.system?.cpu_cur_khz || 0), k1 = +(cpu.cpu1_khz || k0 || 0);
  const mTot = +(mem.total_kb || ov?.memory?.total_kb || 0), mAv = +(mem.avail_kb || ov?.memory?.available_kb || 0);
  const mUsed = +(mem.used_kb || (mTot > 0 ? Math.max(0, mTot - mAv) : 0));
  const mBuf = pos(mem.cached_kb ?? ov?.memory?.cached_kb) + pos(mem.buffers_kb ?? ov?.memory?.buffers_kb);
  const mSlab = pos(mem.slab_kb ?? ov?.memory?.slab_kb);
  const mFree = mem.free_kb != null ? pos(mem.free_kb) : Math.max(0, mAv - mBuf);
  const mAct = mTot > 0 ? Math.max(0, mBuf > 0 || mSlab > 0 ? (mTot - mFree - mBuf - mSlab) : mUsed) : 0;

  const npuTop = ov?.npu || {};
  const ctTot = +(homeNpu.conntrack_total ?? engNpu.conntrack_total ?? off.conntrack_total ?? npuTop.ct_total ?? 0);
  const hwF = +(off.conntrack_hw ?? homeNpu.conntrack_hw ?? npuTop.ct_hw_offload ?? 0);
  const ftTot = +(engNpu.flowtable_total ?? homeNpu.flowtable_total ?? off.flowtable_total ?? npuTop.flowtable_total ?? 0);
  const ftHw = +(engNpu.flowtable_hw ?? homeNpu.flowtable_hw ?? off.flowtable_hw ?? npuTop.flowtable_hw ?? 0);
  const ftPctRaw = engNpu.flowtable_hw_pct ?? homeNpu.flowtable_hw_pct ?? off.flowtable_hw_pct ?? npuTop.flowtable_hw_pct;
  const hasFt = ftTot > 0 && ftHw > 0;
  const ftPct = hasFt ? clamp(ftPctRaw != null ? ftPctRaw : Math.round((ftHw * 100) / ftTot)) : 0;
  const ddrF = +(engNpu.hw_flows ?? homeNpu.hw_flows ?? homeNpu.ddr_flows ?? off.hw_flows ?? (ftHw > 0 ? ftHw : hwF));

  const l2brPonBridges = +(npuTop.l2br_pon_bridges ?? off.l2br_pon_bridges ?? 0);
  const l2brD13uArmed = Boolean(npuTop.l2br_d13u_armed ?? off.l2br_d13u_armed ?? false);
  const l2brUnmappedRejects = +(npuTop.l2br_unmapped_rejects ?? off.l2br_unmapped_rejects ?? 0);
  const offloadReceipt = ov?.offload_receipt || ov?.receipt || null;
  const l2Rejected = l2brUnmappedRejects > 0
    || (offloadReceipt?.health === 'Degraded' && /pon_omci_unmapped/i.test(String(offloadReceipt?.summary || '')));
  const l2Active = !l2Rejected && l2brPonBridges > 0 && npuTop.l2br_ppu_armed !== false
    && (l2brD13uArmed || offloadReceipt?.hw_programmed === 'true');

  const fullconeOn = Boolean(off.fullcone_active === true || homeNpu.fullcone === true || +(engNpu.fullcone || 0) > 0);
  const fullconeState = fullconeOn ? true : (off.fullcone_active === false || homeNpu.fullcone === false || engNpu.fullcone === 0) ? false : null;
  const woe = engWoe
    ? { active: Boolean(engWoe.active), stas: pos(engWoe.stas), errors: pos(engWoe.errors) }
    : { active: Boolean(home.wifi?.woe_enabled), stas: pos(home.wifi?.stas ?? npu.wifi?.stas), errors: 0 };
  const sec = engSec
    ? { present: Boolean(engSec.present), active: Boolean(engSec.active), hwPackets: pos(engSec.hw_packets), hwErrors: pos(engSec.hw_errors) }
    : { present: false, active: false, hwPackets: 0, hwErrors: 0 };

  return {
    home, npu, npuTop, homeNpu, cpu, mem, off, ferro6, woe, sec, fullconeOn, fullconeState,
    c0, c1, cTot,
    mhz0: k0 > 0 ? Math.round(k0 / 1000) : null, mhz1: k1 > 0 ? Math.round(k1 / 1000) : null,
    sirq: cpu.sirq_pct != null ? Math.round(+cpu.sirq_pct) : null, irq: cpu.irq_pct != null ? Math.round(+cpu.irq_pct) : null,
    gov: String(cpu.governor || npu.system?.cpu_gov || '').toLowerCase(),
    mTot, mAv, mUsed, mAct, mBuf, mSlab,
    mPct: mem.used_pct != null ? clamp(mem.used_pct) : mTot > 0 ? clamp((mUsed / mTot) * 100) : 0,
    hwTot: ctTot, ctTot, hwF, ftTot, ftHw, ftPct, hasFt, ddrF, hwR: fmtHwOffloadRatio(hwF, ctTot),
    l2brPonBridges, l2brD13uArmed, l2brUnmappedRejects, offloadReceipt, l2Rejected, l2Active,
    zcU: +(engNpu.zcam_used ?? homeNpu.zcam_used ?? off.zcam_used ?? npuTop.zcam_used ?? 0),
    zcC: +(engNpu.zcam_max ?? homeNpu.zcam_capacity ?? off.zcam_capacity ?? npuTop.zcam_capacity ?? 5120) || 5120,
    therms: [th.soc_c ?? npu.system?.temp_cpu_c, th.wifi5_c ?? npu.system?.temp_wifi5_c, th.wifi24_c ?? npu.system?.temp_wifi24_c, th.optical_c],
  };
}

function bezierPath(pts, lo, hi) {
  if (!pts.length) return '';
  const f = (n) => n.toFixed(1), cl = (v) => f(Math.max(lo, Math.min(hi, v)));
  let d = `M ${f(pts[0][0])},${f(pts[0][1])}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const a = pts[Math.max(0, i - 1)], b = pts[i], c = pts[i + 1], e = pts[Math.min(pts.length - 1, i + 2)];
    d += ` C ${f(b[0] + (c[0] - a[0]) / 6)},${cl(b[1] + (c[1] - a[1]) / 6)} ${f(c[0] - (e[0] - b[0]) / 6)},${cl(c[1] - (e[1] - b[1]) / 6)} ${f(c[0])},${f(c[1])}`;
  }
  return d;
}

function syncTraffic(ov) {
  const hist = ov?.traffic_history;
  if (Array.isArray(hist) && hist.length >= 2) {
    return (trafficSamples = hist.slice(-90).map((p) => ({ rx: pos(p.rx_bps), tx: pos(p.tx_bps), ts: fmtClock(p.ts) })));
  }
  const w = ov?.home?.wan || {};
  trafficSamples.push({ rx: pos(w.rx_bps), tx: pos(w.tx_bps), ts: new Date().toTimeString().slice(0, 8) });
  if (trafficSamples.length > 90) trafficSamples.shift();
  return trafficSamples;
}

function getLiveApps(ov) {
  const raw = Array.isArray(ov?.live_apps) ? ov.live_apps : (Array.isArray(ov?.sqm_live?.active_apps) ? ov.sqm_live.active_apps : []);
  const out = [];
  for (const it of raw) {
    const full = String(it?.name || '').trim(), sep = full.indexOf(' · ');
    const name = (String(it?.app_name || '').trim() || (sep > 0 ? full.slice(sep + 3) : full)).trim();
    if (!name) continue;
    const devices = (Array.isArray(it.devices) ? it.devices : []).filter((d) => d && typeof d === 'object').map((d) => ({
      name: String(d.name || d.hostname || d.ip || d.mac || '').trim(),
      ip: String(d.ip || '').trim(), mac: String(d.mac || '').trim(),
      liveBps: pos(d.live_bps), deltaBytes: pos(d.delta_bytes),
    })).filter((d) => d.name);
    out.push({
      name, catName: sep > 0 ? full.slice(0, sep).trim() : '应用', catId: +(it.cat_id || 0), appId: +(it.app_id || 0),
      liveBps: pos(it.live_bps), deltaBytes: pos(it.delta_bytes),
      devices, primaryDevice: String(it.primary_device || devices[0]?.name || '').trim(),
      deviceCount: it.device_count != null ? pos(it.device_count) : devices.length,
    });
    if (out.length === 6) break;
  }
  return out;
}

const appDevLabel = (a) => (!a || a.deviceCount <= 0 || !a.primaryDevice ? '本机网关' : a.deviceCount === 1 ? a.primaryDevice : `${a.primaryDevice} 等 ${a.deviceCount} 台`);
const portTitle = (n, pon) => (n === 'pon' ? `上联 ${ponInfo(pon).label}` : n === 'fttr' || n === 'fttr0' ? 'FTTR 下联光口' : n === 'sfp' ? 'SFP 2.5G 光电复用口' : n === 'lan1' ? 'LAN1 (2.5G 网口)' : `${String(n || '').toUpperCase()} (千兆网口)`);

function portSpeed(p) {
  if (p?.sub) return p.sub;
  if (!p?.up) return '空闲';
  const s = +(p.speed || 0);
  return s >= 10000 ? '10 Gbps' : s >= 2500 ? '2.5 Gbps' : s >= 1000 ? '1 Gbps' : s > 0 ? `${s} Mbps` : p.name === 'pon' ? '10G/2.5G' : '已连接';
}

function buildPorts(ctx, ov, fttr) {
  const home = ov?.home || {}, npu = home.npu || {}, pon = home.pon || {};
  const raw = Array.isArray(home.ports) && home.ports.length ? home.ports : Array.isArray(ov?.npu_live?.ports) && ov.npu_live.ports.length ? ov.npu_live.ports : [];
  const by = Object.create(null);
  for (const p of raw) if (p?.name) by[String(p.name).toLowerCase()] = p;

  const hasSfp = npu.sfp_combo !== false;
  const sfpComboReady = npu.sfp_combo === true;
  const sfpOn = hasSfp && Boolean(npu.sfp_active);
  const sfpIn = hasSfp && Boolean(npu.sfp_present);
  const sfpMode = String(npu.sfp_mode || 'eth');
  const hasFttr = fttr?.capabilities?.supported !== false && ctx?.board?.capabilities?.fttr !== false;
  const io = (r, on) => (on ? { rx_bps: r.rx_bps, tx_bps: r.tx_bps, rx_bytes: r.rx_bytes, tx_bytes: r.tx_bytes } : { rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 });
  const out = [];

  const ponR = by.pon || { name: 'pon', cap: '10G/2.5G' }, pi = ponInfo(pon), ponUp = Boolean(ponR.up || pi.online), ponCap = pi.hasMode ? pi.cap : ponR.cap || pi.cap;
  out.push({
    ...ponR, name: 'pon', label: pi.short === 'PON' ? 'XG-PON' : pi.short, up: ponUp, cap: ponCap,
    sub: ponUp ? (pi.online ? `${ponCap.split('/')[0]} · ${pi.stateTag}` : portSpeed({ ...ponR, up: true })) : '未接入',
  });

  if (hasFttr) {
    const olt = fttr?.olt_live || null, mod = olt?.['光模块'] || {}, run = String(olt?.['运行状态'] || '').toLowerCase() === 'running';
    const on = +(olt?.['在线从光猫数'] ?? 0), tot = +(olt?.['已登记从光猫总数'] ?? 0), up = run && on > 0;
    out.push({
      name: 'fttr0', label: 'FTTR', up, running: run, speed: up ? 2500 : 0,
      fttrOlt: olt, fttrMod: mod, onlineOnus: on, totalOnus: tot,
      cap: mod['光模块型号'] ? `2.5G 下联 · ${mod['光模块型号']}` : '2.5G 下联光口',
      sub: up ? `在线 ${on} 台` : run ? '下联待机' : olt ? '已停用' : '下联待机',
    });
  }

  const l1 = by.lan1 || { name: 'lan1', cap: '2.5G' }, l1Up = Boolean(l1.up), l1Spd = +(l1.speed || 0);
  if (hasSfp) {
    const up = sfpOn && (typeof npu.sfp_link === 'boolean' ? npu.sfp_link : l1Up), spd = up ? +(npu.sfp_speed || l1Spd || 0) : 0;
    out.push({
      name: 'sfp', label: 'SFP', up, present: sfpIn, sfpActive: sfpOn, sfpComboReady, sfpMode, lan1Occupied: !sfpOn && l1Up,
      cap: '2.5G 光电复用', speed: spd, duplex: up ? l1.duplex || 'full' : '',
      sub: sfpOn ? portSpeed({ up, speed: spd }) : l1Up ? '2.5G 复用' : sfpIn ? '已插模块' : '2.5G 复用', ...io(l1, up),
    });
  }

  for (let n = 1; n <= 5; n++) {
    const nm = `lan${n}`, r = by[nm] || { name: nm }, muted = n === 1 && sfpOn, up = !muted && Boolean(r.up);
    out.push({
      ...r, name: nm, label: `LAN${n}`, up, sfpOccupied: muted, sfpComboReady: n === 1 && sfpComboReady, sfpMode: n === 1 ? sfpMode : '',
      cap: n === 1 && hasSfp ? '2.5G 光电复用' : r.cap || (n === 1 ? '2.5G' : '1G'),
      sub: muted ? 'SFP 占用' : up ? portSpeed({ ...r, up }) : (n === 1 ? '2.5G 空闲' : '1G 空闲'),
      speed: up ? +(r.speed || 0) : 0, ...io(r, up),
    });
  }
  return out;
}

/* ── Modals ── */

function openHealthAuditModal(ctx, ov, clients) {
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  const pi = ponInfo(pon), netUp = Boolean(home.internet?.up ?? wan.up), wIf = String(wan.ifname || '').trim();
  const isPhys = Boolean(!pi.online && (wan.up || netUp) && wIf && !/^pon/i.test(wIf) && wIf !== 'eth0');
  const rx = pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? +pon.rx_dbm : null;
  const rtt = wan.rtt_ms != null && !Number.isNaN(+wan.rtt_ms) ? +wan.rtt_ms : null;
  const on = Array.isArray(clients) ? clients.filter((c) => c && c.online !== false) : [];
  const wc = on.length ? on.filter(isWifi).length : +(home.clients?.wireless ?? m.npu.wifi?.stas ?? 0);

  const items = [];
  const push = (title, score, max, tone, status, detail, route) => items.push({ title, score, max, tone, status, detail, route });

  if (pi.online) {
    if (rx != null && rx >= -24 && rx <= -8) push('光路光衰余量', 15, 15, 'ok', '充沛', `${pi.short} ${pi.stateTag} · RX ${fmtDbm(rx)}`, 'wan/pon');
    else if (rx != null && rx >= -27 && rx <= -6) push('光路光衰余量', 9, 15, 'warn', '临界', `${pi.short} ${pi.stateTag} · RX ${fmtDbm(rx)}`, 'wan/pon');
    else if (rx == null) push('光路光衰余量', 12, 15, 'info', '在线', `${pi.short} ${pi.stateTag} · 光功率未采集`, 'wan/pon');
    else push('光路光衰余量', 4, 15, 'danger', '告警', `RX ${fmtDbm(rx)} 超出建议区间 (-24 ~ -8 dBm)`, 'wan/pon');
  } else if (isPhys) {
    push('上联物理链路', 15, 15, 'ok', '在线', `以太网 WAN (${wIf.toUpperCase()}) 正常上联`, 'wan/interfaces');
  } else {
    push('光路光衰余量', 0, 15, 'danger', '未注册', `${pi.short} ${pon.state || '等待注册'}`, 'wan/pon');
  }

  if (m.hasFt) {
    const sc = Math.round((m.ftPct / 100) * 20);
    push('NPU 转发硬解率', sc, 20, m.ftPct >= 80 ? 'ok' : m.ftPct >= 40 ? 'warn' : 'danger', `${m.ftPct}%`, `转发硬解 ${m.ftHw}/${m.ftTot} · 硬件流 ${m.ddrF} · ZCAM ${m.zcU}/${m.zcC}`, 'lab/hwdiag');
  } else if (m.l2Active) {
    push('NPU 转发硬解率', 20, 20, 'ok', 'L2 直通', `L2 硬件桥已激活 (${m.l2brPonBridges})`, 'lab/hwdiag');
  } else if (m.hwF > 0) {
    const pct = m.hwR.pct ?? 0;
    push('NPU 转发硬解率', Math.round((pct / 100) * 20), 20, pct >= 70 ? 'ok' : 'warn', `${pct}%`, `硬解 ${m.hwR.text} · 硬件流 ${m.ddrF}`, 'lab/hwdiag');
  } else if (m.ctTot === 0) {
    push('NPU 转发硬解率', 16, 20, 'info', '空闲', '当前无活跃转发连接，NPU 待命', 'lab/hwdiag');
  } else {
    push('NPU 转发硬解率', 0, 20, 'danger', '未命中', `${m.hwR.text} · 活跃连接 ${m.ctTot} 条`, 'lab/hwdiag');
  }

  if (m.woe.active) {
    push('WOE Wi-Fi 7 引擎', m.woe.errors === 0 ? 15 : 7, 15, m.woe.errors === 0 ? 'ok' : 'warn', m.woe.errors === 0 ? '零错误' : `${m.woe.errors} 错`, `${m.woe.stas} STA 硬件无线加速`, 'lab/hwdiag');
  } else {
    push('WOE Wi-Fi 7 引擎', 11, 15, 'muted', '待激活', '当前无线经 CPU 或无无线流量', 'lab/hwdiag');
  }

  if (m.sec.present && m.sec.hwErrors > 0) {
    push('BTTL SEC 硬解加密', 3, 10, 'danger', `${m.sec.hwErrors} 错`, `硬件加解密累计错误 ${m.sec.hwErrors}`, 'security/vpn');
  } else if (m.sec.present && m.sec.active) {
    push('BTTL SEC 硬解加密', 10, 10, 'ok', '加速中', `已硬解 ${fmtCount(m.sec.hwPackets)} 包 · 0 错`, 'security/vpn');
  } else if (m.sec.present) {
    push('BTTL SEC 硬解加密', 10, 10, 'info', '待命', 'BTTL SEC 密码引擎就绪待命', 'security/vpn');
  } else {
    push('BTTL SEC 硬解加密', 8, 10, 'muted', '未启用', '未检测到 SEC 隧道负载', 'security/proxy');
  }

  if (wf.degraded) {
    push('Wi-Fi 7 MLO 与无线', 5, 15, 'warn', wf.badge, wf.reason || wf.detail, 'wireless/radios');
  } else if (wf.wifi7.active) {
    push('Wi-Fi 7 MLO 与无线', 15, 15, 'ok', 'MLO 在线', `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
  } else if (wf.tone === 'ok') {
    push('Wi-Fi 7 MLO 与无线', 13, 15, 'ok', wf.badge, `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
  } else {
    push('Wi-Fi 7 MLO 与无线', 10, 15, 'muted', wf.badge, wf.detail, 'wireless/radios');
  }

  if (!netUp) {
    push('外网连通与延迟', 0, 15, 'danger', '离线', '外网未连接，请检查拨号或上联接口', 'wan/multiwan');
  } else if (rtt != null && rtt < 30) {
    push('外网连通与延迟', 15, 15, 'ok', `${rtt.toFixed(1)} ms`, `已联网 · ${wIf || 'WAN'} 延迟极佳`, 'wan/multiwan');
  } else if (rtt != null && rtt < 80) {
    push('外网连通与延迟', 12, 15, 'ok', `${rtt.toFixed(1)} ms`, `已联网 · ${wIf || 'WAN'} 延迟良好`, 'wan/multiwan');
  } else if (rtt != null) {
    push('外网连通与延迟', 8, 15, 'warn', `${rtt.toFixed(1)} ms`, '已联网 · 延迟偏高', 'wan/multiwan');
  } else {
    push('外网连通与延迟', 13, 15, 'ok', '已联网', `${wIf || 'WAN'} 连通正常`, 'wan/multiwan');
  }

  const f6 = m.ferro6 || {}, fVer = f6.version || '6.0.2';
  const fPure = f6.pure_rust_tx !== false;
  push('配置安全回滚保护', fPure ? 10 : 8, 10, 'ok', '已开启', `FerroOS ${fVer} · 网络变更 90 秒失联自动恢复`, 'system/ledger');

  const total = items.reduce((acc, it) => acc + it.score, 0);
  const [grade, gTone, ringCol] = total >= 90 ? ['全链路极佳', 'ok', 'var(--green-dot)']
    : total >= 75 ? ['运行良好', 'info', 'var(--blue)']
    : total >= 55 ? ['建议关注', 'warn', 'var(--amber-dot)']
    : ['存在异常', 'danger', 'var(--red-dot)'];

  const ring = sEl('svg', { class: 'score-ring', viewBox: '0 0 100 100', 'aria-hidden': 'true' },
    sEl('circle', { cx: 50, cy: 50, r: 42, fill: 'none', stroke: 'var(--line)', 'stroke-width': 7 }),
    sEl('circle', {
      cx: 50, cy: 50, r: 42, fill: 'none', stroke: ringCol, 'stroke-width': 7, 'stroke-linecap': 'round',
      pathLength: 100, 'stroke-dasharray': `${total} 100`, transform: 'rotate(-90 50 50)', class: 'score-arc',
    }),
    (() => { const t = sEl('text', { x: 50, y: 54, fill: 'var(--ink)' }); t.textContent = String(total); return t; })(),
    (() => { const t = sEl('text', { x: 50, y: 70, fill: 'var(--muted)' }); t.textContent = '/ 100'; return t; })()
  );

  const body = el('div', 'stack',
    el('div', 'health-audit-hero',
      ring,
      el('div', 'stack',
        el('div', 'row', el('strong', 't-title', grade), renderBadge(gTone, `${total} 分`)),
        el('div', 'hint', '综合当前光路收光、硬件转发引擎、无线加速、硬件加密、Wi-Fi 7 MLO 与外网延迟实时评估。')
      )
    ),
    el('div', 'health-audit-list', ...items.map((it) => el('div', 'health-audit-row',
      el('div', 'ha-main',
        el('div', 'row', el('span', `status-dot is-${it.tone}`), el('b', null, it.title), renderBadge(it.tone, it.status)),
        el('div', 'hint mono', it.detail)
      ),
      el('div', 'ha-right',
        el('span', 'mono ha-pts', `${it.score}/${it.max}`),
        btn('btn btn-sm btn-ghost', '前往 →', () => { ctx.store.closeModal(); ctx.store.navigate(it.route); })
      )
    )))
  );

  ctx.store.openModal('FerroOS 6.0 全链路健康体检', body, modalFooter(ctx, ['lab/hwdiag', '硬件引擎诊断 →', false], ['system/ledger', '配置记录 →', true]));
}

function openSfpSwitchConfirm(ctx, mode) {
  const noB = btn('btn', '取消', () => ctx.store.closeModal());
  const okB = btn('btn btn-primary', '确认切换', async () => {
    okB.disabled = noB.disabled = true; txt(okB, '切换中…');
    try {
      const r = await ctx.api.post('/api/wan/interfaces', { action: 'set_sfp_combo', mode }, { timeoutMs: 30000 });
      if (r?.ok === false || r?.error) throw new Error(r?.message || r?.error || '切换失败');
      ctx.store.toast(r?.applied_live === false ? `模式 (${mode}) 已保存` : `已切换为 ${mode}`, r?.applied_live === false ? 'warn' : 'ok');
      ctx.store.closeModal(); await ctx.store.refreshOverview?.();
    } catch (e) { ctx.store.toast(`切换失败：${e?.message || e}`, 'danger'); okB.disabled = noB.disabled = false; txt(okB, '确认切换'); }
  });
  ctx.store.openModal('确认切换 SFP / LAN1', el('div', 'stack',
    renderAlert('warn', '端口将中断重协商 3–8 秒', '若经 LAN1 访问控制台，切换 SFP 将断开连接，请确认可经无线或其他网口连回。'),
    kvDl([['目标模式', SFP_MAP[mode] || mode, 1]])
  ), el('div', 'row', noB, okB));
}

function openPortModal(ctx, p, ov) {
  const pon = ov?.home?.pon || {}, npu = ov?.home?.npu || {}, isPon = p.name === 'pon', isFttr = p.name === 'fttr' || p.name === 'fttr0', isSfp = p.name === 'sfp';
  const d = fmtSpeedPair(p.rx_bps || 0), u = fmtSpeedPair(p.tx_bps || 0);
  const bw = `${p.up ? `↓${d.val}${d.unit} ↑${u.val}${u.unit} · ` : ''}${fmtBytes(p.rx_bytes)}/${fmtBytes(p.tx_bytes)}`;
  let rows, route = 'wan/interfaces', cta = '管理接口 →';

  if (isFttr) {
    const olt = p.fttrOlt, mod = p.fttrMod || {}, ls = olt ? olt['下行激光已开启'] : null;
    rows = [
      ['状态', `${olt ? (p.running ? '运行中' : '已停用') : '下联待机'} · 激光${ls === true ? '开启' : ls === false ? '待机' : '自动'}`],
      ['从光猫', olt ? `在线 ${p.onlineOnus ?? 0}/${p.totalOnus ?? 0}` : '0 台接入', 1],
      ['光模块', `${mod['光模块型号'] || 'UX3326S'} · TX ${fmtDbm(mod['发射光功率dBm'])} / RX ${fmtDbm(mod['接收光功率dBm'])}`, 1],
      ['温压', mod['模块温度C'] != null ? `${(+mod['模块温度C']).toFixed(1)}°C · ${mod['供电电压V'] ?? '--'}V · ${mod['偏置电流mA'] ?? '--'}mA` : '--', 1],
    ];
    route = 'wireless/fttr'; cta = 'FTTR 管理 →';
  } else if (isSfp) {
    const cur = String(p.sfpMode || npu.sfp_mode || 'eth');
    rows = [
      ['当前模式', SFP_MAP[cur] || cur, 1],
      ['物理介质', `${p.present ? '已插入模块' : '未插入模块'} · ${p.sfpActive ? 'SFP 激活' : p.lan1Occupied ? '复用至 LAN1 电口' : 'LAN1 电口优先'}`],
      ['链路速率', `${p.up ? '已连接' : p.sub || '未接入'} · ${p.up ? portSpeed(p) : '--'}`, 1],
      ['累计流量', p.up ? bw : '--', 1],
    ];
  } else {
    const pi = ponInfo(pon);
    rows = [
      ['端口规格', `${p.cap || (isPon ? pi.cap : '1G')} · ${p.duplex === 'full' ? '全双工' : p.duplex === 'half' ? '半双工' : p.up ? '自动协商' : '--'}`, 1],
      ['链路状态', `${p.up ? '已连接' : p.sfpOccupied ? 'SFP 占用' : '未接入'} · ${portSpeed(p)}`, 1],
      ['累计流量', bw, 1],
    ];
    if (isPon) { rows.push(['光路参数', `${pi.label} (${pi.stateText}) · RX ${fmtDbm(pon.rx_dbm)} / TX ${fmtDbm(pon.tx_dbm)}`, 1]); route = 'wan/pon'; cta = '光模块设置 →'; }
  }

  const ro = ctx.api?.isReplayMode?.() === true;
  let sfpBox = null;
  if (npu.sfp_combo === true && (isSfp || p.name === 'lan1')) {
    const cur = String(p.sfpMode || npu.sfp_mode || 'eth');
    const sel = h('select', { class: 'select ov-sfp-sel', disabled: ro }, ...SFP_MODES.map(([v, l]) => h('option', { value: v, selected: v === cur }, l)));
    sel.value = SFP_MAP[cur] ? cur : 'eth';
    sfpBox = el('div', 'ota-box', el('div', 't-sub ov-sfp-title', 'SFP / LAN1 复用模式切换'),
      el('div', 'row ov-sfp-row', sel, btn('btn btn-sm btn-primary', '切换模式…', () => openSfpSwitchConfirm(ctx, sel.value), { disabled: ro })));
  }

  ctx.store.openModal(`端口 · ${portTitle(p.name, pon)}`, el('div', 'stack',
    el('div', 'row ov-port-modal-head',
      renderPortVisualSvg(p.name, Boolean(p.up), p.speed, { running: p.running, present: p.present }),
      renderBadge(p.up ? (isPon ? 'info' : 'ok') : p.running ? 'info' : 'muted', portSpeed(p))),
    kvDl(rows), sfpBox
  ), modalFooter(ctx, [route, cta, true]));
}

function openAppModal(ctx, a) {
  const list = a.devices || [], rate = a.liveBps > 0 ? fmtBitRate(a.liveBps) : a.deltaBytes > 0 ? fmtBytes(a.deltaBytes) : '';
  ctx.store.openModal(`活跃应用 · ${a.name}`, el('div', 'stack',
    modalHero(renderAppIconSvg(a.name, a.catId, 36), a.name, `${a.catName} · ${a.deviceCount > 0 ? `${a.deviceCount} 台终端` : '本机网关'}${rate ? ` · ${rate}` : ''}`),
    list.length
      ? el('div', 'app-dev-list', ...list.map((d) => el('div', 'app-dev-row',
          el('div', 'adr-main', renderDeviceIconSvg(d.name, 'wifi', false, '', 32), el('div', 'ov-min0', el('div', 'adr-name', d.name), d.ip || d.mac ? el('div', 'adr-sub mono', [d.ip, d.mac].filter(Boolean).join(' · ')) : null)),
          el('span', 'adr-stat mono', d.liveBps > 0 ? fmtBitRate(d.liveBps) : d.deltaBytes > 0 ? fmtBytes(d.deltaBytes) : '活跃'))))
      : el('div', 'empty-box', '由本机网关发起或暂未归属具体终端')
  ), modalFooter(ctx, ['traffic/apps', '应用管控 →', true]));
}

function openClientModal(ctx, c, ov) {
  const n = c.hostname && c.hostname !== '*' ? c.hostname : c.mac || '在线终端';
  const lim = +(c.download_bit_s || 0) > 0 || +(c.upload_bit_s || 0) > 0;
  const rx = parsePosMbps(c.rx_rate_mbps), tx = parsePosMbps(c.tx_rate_mbps);
  const link = !Number.isNaN(rx) && !Number.isNaN(tx)
    ? `↓${fmtMbpsVal(rx)} / ↑${fmtMbpsVal(tx)} Mbps`
    : !Number.isNaN(tx) ? `↑${fmtMbpsVal(tx)} Mbps`
    : !Number.isNaN(rx) ? `↓${fmtMbpsVal(rx)} Mbps`
    : (c.rx_bit_s || c.tx_bit_s ? `${fmtBitRate(c.rx_bit_s)} / ${fmtBitRate(c.tx_bit_s)}` : '--');
  const bm = resolveBandMeta(c, ov);
  const accessText = c.is_mesh_node
    ? (isFttrSubNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点')
    : bm.pillText || accessLabel(c);
  ctx.store.openModal(`设备 · ${n}`, el('div', 'stack',
    modalHero(renderDeviceIconSvg(n || c.vendor, clientAccess(c), isMlo(c), c.device_category || '', 36), n, `${c.ip || '--'} · ${c.mac || '--'}`, renderBadge(c.blocked ? 'danger' : 'ok', c.blocked ? '已断网' : '在线')),
    kvDl([
      ['接入频段 / 端口', [accessText, bm.detailText].filter(Boolean).join(' · ')],
      ...(c.vendor || c.device_model ? [['厂商 / 型号', [c.vendor, c.device_model].filter(Boolean).join(' · ')]] : []),
      ...(c.os_hint ? [['系统类型', c.os_hint]] : []),
      ['信号强度', hasSignal(c) ? `${c.signal_dbm} dBm${c.snr != null ? ` (SNR ${c.snr} dB)` : ''}` : isWifi(c) ? '已关联' : isWired(c) ? '有线直连' : '--', 1],
      ['协商 / 实时速率', link, 1],
      ['并发连接 / 硬解', `${c.active_conns ?? 0} 条 · 硬解 ${c.hw_offload_conns ?? 0} 条`, 1],
      ['硬件限速', lim ? `↓${fmtBitRate(c.download_bit_s)} / ↑${fmtBitRate(c.upload_bit_s)}` : '未限速', 1],
    ])
  ), modalFooter(ctx, ['clients/list', '终端管理 →', true]));
}

function openNodeModal(ctx, kind, ov) {
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  let title, body, links;
  if (kind === 'internet') {
    const d = fmtSpeedPair(wan.rx_bps || 0), u = fmtSpeedPair(wan.tx_bps || 0);
    const wanIp = wan.ipv4 || wan.ip || home.internet?.ip || '';
    title = '宽带链路'; links = [['wan/interfaces', '管理接口 →', true], ['traffic/history', '流量统计 →', false]];
    body = kvDl([
      ['状态', `${(home.internet?.up ?? wan.up) ? '在线' : '未连接'} · ${wan.ifname || 'PPPoE'}`, 1],
      ...(wanIp ? [['出口地址', wanIp, 1]] : []),
      ['实时速率', `↓ ${d.val} ${d.unit} / ↑ ${u.val} ${u.unit}`, 1],
      ['累计流量', `${fmtBytes(wan.rx_bytes)} / ${fmtBytes(wan.tx_bytes)}`, 1],
      ['链路延迟', wan.rtt_ms != null ? `${(+wan.rtt_ms).toFixed(1)} ms` : '--', 1],
    ]);
  } else if (kind === 'pon') {
    const pi = ponInfo(pon);
    title = `${pi.label} 光路`; links = [['wan/pon', '光模块设置 →', true]];
    body = kvDl([
      ['注册状态', `${pi.stateText} · ${pi.label}`, 1],
      ['收发光功率', `RX ${fmtDbm(pon.rx_dbm)} / TX ${fmtDbm(pon.tx_dbm)}`, 1],
      ['偏流 / 温度', `${pon.bias_ma != null ? `${(+pon.bias_ma).toFixed(2)} mA` : '--'} · ${pon.temp_c != null ? `${(+pon.temp_c).toFixed(1)} °C` : '--'}`, 1],
      ['局端 / 认证', `${pon.olt_vendor || '--'} / ${pon.onu_id || '--'}`, 1],
    ]);
  } else if (kind === 'wifi') {
    const rf = (v) => (v === true ? '运行中' : v === false ? '未开启' : '未采集');
    title = '无线与 Wi-Fi 7 MLO'; links = [['wireless/radios', '无线设置 →', true], ['clients/list', '在线终端 →', false]];
    body = el('div', 'stack', wf.degraded ? renderAlert('warn', wf.badge, wf.reason) : null, kvDl([
      ['运行状态', `${wf.badge} · ${wf.detail}`],
      ['Wi-Fi 7 MLO', wf.wifi7.configured ? (wf.wifi7.active ? `在线 (${wf.wifi7.ssid || '已开启'})` : `异常 (${wf.wifi7.links ?? 0}/2)`) : '双频独立模式'],
      ['2.4G / 5G 射频', `${rf(wf.up24)} / ${rf(wf.up5)}`],
      ['信道与频宽', wf.info.join(' · ') || '未采集', 1],
    ]));
  } else {
    const model = home.device?.model || ctx.board?.model || 'FerroOS';
    const fVer = String(m.ferro6?.version || '6.0.2');
    title = `${model} 硬件加速概览`; links = [['lab/hwdiag', '硬件诊断 →', true], ['traffic/qos', '流控加速 →', false]];
    body = el('div', 'stack',
      modalHero(renderBrandLogoSvg({ size: 42, variant: 'core', state: 'ok' }), `FerroOS ${fVer} · ${model}`, `${home.device?.kernel || 'Linux 7.3'} · 已运行 ${home.device?.uptime_sec != null ? fmtDuration(home.device.uptime_sec) : '--'}`),
      kvDl([
        ['双核处理器', `CPU0 ${m.c0 ?? '--'}% · CPU1 ${m.c1 ?? '--'}%${m.mhz0 ? ` (${m.mhz0} MHz)` : ''}`, 1],
        ['物理内存', m.mTot > 0 ? `可用 ${mb(m.mAv)} / ${mb(m.mTot)} MB` : '--', 1],
        ['NPU 硬件转发', m.l2Rejected ? 'L2 桥降级' : m.hasFt ? `转发硬解 ${m.ftPct}% (${m.ftHw}/${m.ftTot}) · ZCAM ${m.zcU}/${m.zcC}` : m.hwF > 0 ? `硬解 ${m.hwR.text} · ZCAM ${m.zcU}/${m.zcC}` : m.l2Active ? `L2 硬件桥 (${m.l2brPonBridges})` : m.hwR.text, 1],
        ['无线 / 加密引擎', `${m.woe.active ? `WOE ${m.woe.stas} STA` : 'WOE 待命'} · ${m.sec.active ? `SEC ${fmtCount(m.sec.hwPackets)} 包` : m.sec.present ? 'SEC 待命' : 'SEC 未启用'}`, 1],
        ['NAT 模式', m.fullconeOn ? 'FullCone 硬件加速' : m.fullconeState === false ? '标准对称 NAT' : '未采集'],
      ]));
  }
  ctx.store.openModal(title, body, modalFooter(ctx, ...links));
}

/* ── Row 1 Left [6 cols]: Integrated Network Hero (Throughput + .health-inline-strip + Clear Wave + 3-Stage Link Strip) ── */

function createNetworkHeroCtrl(ctx, getOv, getClients, getRadar) {
  const dot = el('i', 'status-dot is-ok'), lbl = el('span', null, '网络正常'), bdg = el('span', 'badge badge-ok', dot, lbl);
  let route = 'clients/list', alertKey = '', upPhys = false, lastCoreState = 'ok';
  const auditB = btn('btn btn-sm', '全链路体检', () => openHealthAuditModal(ctx, getOv(), getClients()));
  const cta = btn('btn btn-sm btn-ghost', '终端管理 →', () => ctx.store.navigate(route));
  const alertH = el('div', 'ov-hero-alert');
  vis(alertH, false);

  const mkKpi = (c, ic, l) => {
    const v = el('span', 'mono', '0'), ue = el('span', 'sk-unit', 'bps'), t = el('span', 'sk-total mono', '累计 --');
    return { v, u: ue, t, el: el('div', `speed-kpi${c ? ` ${c}` : ''}`, el('div', 'sk-head', el('span', 'sk-arrow', renderUiIconSvg(ic, 13)), l, t), el('div', 'sk-num', v, ue)) };
  };
  const kDl = mkKpi('', 'down', '实时下行'), kUl = mkKpi('is-up', 'up', '实时上行');

  // Compact inline multi-path health strip (.health-inline-strip) — click opens full Health Audit modal (#3)
  const mkHealthPill = (titleText) => {
    const d = el('i', 'status-dot is-muted');
    const v = el('strong', 'hp-val mono', '--');
    const node = btn('health-pill', [
      el('span', 'hp-top', el('span', null, titleText), d),
      v,
    ], () => openHealthAuditModal(ctx, getOv(), getClients()), {
      title: '点击查看全链路健康体检详情',
    });
    return { dot: d, val: v, el: node };
  };
  const hpCn = mkHealthPill('国内直连');
  const hpTun = mkHealthPill('IPsec 隧道');
  const hpOpt = mkHealthPill('光路收光');
  const hpDns = mkHealthPill('DNS 解析');
  const healthStrip = el('div', 'health-inline-strip', hpCn.el, hpTun.el, hpOpt.el, hpDns.el);

  // Clear Optical Dual-Wave Oscilloscope (NEVER a black box!)
  const W = 600, H = 122, pT = 14, baseY = H - 8, midY = (pT + baseY) / 2, id = ++svgUid;
  const gD = `fDl${id}`, gU = `fUl${id}`;
  const grad = (gid, c, op) => sEl('linearGradient', { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 }, sEl('stop', { offset: '0%', 'stop-color': c, 'stop-opacity': op }), sEl('stop', { offset: '100%', 'stop-color': c, 'stop-opacity': '0.01' }));
  const mkP = (a) => sEl('path', { d: '', ...a });
  const dlA = mkP({ fill: `url(#${gD})` }), ulA = mkP({ fill: `url(#${gU})` });
  const dlL = mkP({ fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 2.1, 'vector-effect': 'non-scaling-stroke' });
  const ulL = mkP({ fill: 'none', stroke: 'var(--chart-up)', 'stroke-width': 1.8, 'vector-effect': 'non-scaling-stroke' });
  const gl = (y, st, da) => sEl('line', { x1: 0, y1: y, x2: W, y2: y, stroke: st, ...(da ? { 'stroke-dasharray': da } : {}) });
  const svg = sEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none' },
    sEl('defs', {}, grad(gD, 'var(--chart-down)', '0.22'), grad(gU, 'var(--chart-up)', '0.16')),
    gl(pT, 'var(--line)', '4,4'), gl(midY, 'var(--line)', '4,4'), gl(baseY, 'var(--border)'), dlA, ulA, dlL, ulL);

  const sTop = el('span', 'ov-scale-top', '250 Kbps');
  const sMid = el('span', 'ov-scale-mid', '125 Kbps');
  const scale = el('div', 'ov-chart-scale mono t-micro', sTop, sMid, el('span', 'ov-scale-zero', '0'));
  const gV = el('span', 'ov-chart-guide');
  const dDl = el('span', 'ov-chart-dot is-dl');
  const dUl = el('span', 'ov-chart-dot is-ul');
  const tipDn = el('span', 'mono ov-tip-dn', '');
  const tipUl = el('span', 'mono ov-tip-ul', '');
  const tipTs = el('span', 'mono ov-tip-ts', '');
  const tip = el('div', 'chart-tip', tipDn, tipUl, tipTs);
  [gV, dDl, dUl, tip].forEach((n) => vis(n, false));
  const waveBox = h('div', {
    class: 'chart-box optical-well',
    tabindex: '0',
    'aria-label': '实时吞吐波形',
    style: { minHeight: '116px', height: '122px', borderRadius: '10px', padding: '2px 4px' },
  }, svg, scale, gV, dDl, dUl, tip);

  let pts = [], cDl = [], cUl = [], idx = -1;
  const hide = () => { idx = -1; [gV, dDl, dUl, tip].forEach((e) => vis(e, false)); };
  const show = (i) => {
    if (!pts.length) return;
    idx = Math.max(0, Math.min(pts.length - 1, i));
    const p = pts[idx], [cx, yd] = cDl[idx], yu = cUl[idx][1], xp = (cx / W) * 100;
    const d = fmtSpeedPair(p.rx), u = fmtSpeedPair(p.tx);
    gV.style.left = dDl.style.left = dUl.style.left = `${xp}%`;
    dDl.style.top = `${(yd / H) * 100}%`; dUl.style.top = `${(yu / H) * 100}%`;
    txt(tipDn, `↓ ${d.val} ${d.unit}`);
    txt(tipUl, `↑ ${u.val} ${u.unit}`);
    txt(tipTs, p.ts || '');
    vis(tipTs, Boolean(p.ts));
    tip.style.left = xp > 56 ? '8px' : 'auto'; tip.style.right = xp > 56 ? 'auto' : '8px';
    [gV, dDl, dUl, tip].forEach((e) => vis(e, true));
  };
  const pick = (e) => { const r = waveBox.getBoundingClientRect?.(); if (r?.width && pts.length >= 2) show(Math.round(Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * (pts.length - 1))); };
  waveBox.addEventListener('pointermove', pick); waveBox.addEventListener('pointerdown', pick);
  waveBox.addEventListener('pointerleave', hide); waveBox.addEventListener('blur', hide);
  waveBox.addEventListener('keydown', (e) => {
    if (!pts.length) return;
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); show(idx < 0 ? pts.length - 1 : idx + (e.key === 'ArrowRight' ? 1 : -1)); }
    else if (e.key === 'Escape') hide();
  });

  // Compact 3-stage link strip: 光路 → 硬件转发 → Wi-Fi 7
  const mkLinkStage = (iconSlot, titleText, onClick) => {
    const d = el('i', 'status-dot is-ok');
    const k = el('b', 't-caption', titleText);
    const v = el('span', 'mono t-micro t-muted', '--');
    const node = btn('metric-cell ov-link-stage', [
      el('div', 'row', iconSlot, el('div', 'ov-min0', el('div', 'row', d, k), v)),
    ], onClick, { style: { padding: '7px 9px', textAlign: 'left' } });
    return { dot: d, k, v, el: node };
  };
  const upIconSlot = el('span', 'topo-orb-slot', renderTopoNodeSvg('fiber', 18));
  const coreIconSlot = el('span', 'topo-core-slot', renderBrandLogoSvg({ size: 22, variant: 'core', state: 'ok' }));
  const wifiIconSlot = el('span', 'topo-orb-slot', renderTopoNodeSvg('wifi', 18));

  const stOpt = mkLinkStage(upIconSlot, '10G 光路', () => openNodeModal(ctx, upPhys ? 'internet' : 'pon', getOv()));
  const stCore = mkLinkStage(coreIconSlot, '硬件转发引擎', () => openNodeModal(ctx, 'gateway', getOv()));
  const stWifi = mkLinkStage(wifiIconSlot, 'Wi-Fi 7 与内网', () => openNodeModal(ctx, 'wifi', getOv()));
  const linkStrip = el('div', 'flat-metrics-3 ov-link-strip', stOpt.el, stCore.el, stWifi.el);

  const speedPairRow = el('div', 'flat-metrics-2 ov-speed-pair', kDl.el, kUl.el);

  const body = el('div', 'traffic-body', alertH, speedPairRow, healthStrip, waveBox, linkStrip);
  const card = renderCard(
    cardHead('网络总览', bdg, el('div', 'row ov-hero-ops', auditB, cta)),
    body,
    null,
    'ov-span-6'
  );
  const setP = (l, a, c) => { const d = bezierPath(c, pT, baseY); l.setAttribute('d', d); a.setAttribute('d', `${d} L ${W},${baseY} L 0,${baseY} Z`); };

  function update(ov, clients, radarSt = getRadar?.()) {
    const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
    const netUp = Boolean(home.internet?.up ?? wan.up), pi = ponInfo(pon), wIf = String(wan.ifname || '').trim();
    const isPhys = Boolean(!pi.online && (wan.up || netUp) && wIf && !/^pon/i.test(wIf) && wIf !== 'eth0');
    const wp = isPhys && Array.isArray(home.ports) ? home.ports.find((p) => String(p?.name || '').toLowerCase() === wIf.split('.')[0].toLowerCase()) : null;
    const wSpd = wp?.up ? portSpeed(wp) : '';
    const rttVal = wan.rtt_ms != null && !Number.isNaN(+wan.rtt_ms) ? +wan.rtt_ms : null;

    const [tone, ht, nextR, ctaT, ctaC] = !netUp
      ? ['danger', '外网未连接', 'wan/multiwan', '宽带设置 →', 'btn btn-sm btn-primary']
      : wf.degraded ? ['warn', wf.badge, 'wireless/radios', '检查无线 →', 'btn btn-sm btn-primary']
      : ['ok', wf.wifi7.active ? '网络正常 · Wi-Fi 7 MLO' : home.internet?.bridge_mode ? '网络正常 · 桥接模式' : pi.online ? `网络正常 · ${pi.short} ${pi.stateTag}` : '网络正常', 'clients/list', '终端管理 →', 'btn btn-sm btn-ghost'];
    route = nextR; txt(cta, ctaT); cls(cta, ctaC);
    cls(bdg, `badge badge-${tone}`); cls(dot, `status-dot is-${tone}`); txt(lbl, ht);

    const nk = wf.degraded ? `${wf.badge}:${wf.reason}` : '';
    if (nk !== alertKey) { alertKey = nk; clearEl(alertH); if (nk) alertH.appendChild(renderAlert('warn', wf.badge, wf.reason)); vis(alertH, Boolean(nk)); }

    // Throughput KPIs & Waveform
    const s = syncTraffic(ov), last = s[s.length - 1] || { rx: 0, tx: 0 };
    const dn = fmtSpeedPair(wan.rx_bps != null ? +wan.rx_bps : last.rx), up = fmtSpeedPair(wan.tx_bps != null ? +wan.tx_bps : last.tx);
    txt(kDl.v, dn.val); txt(kDl.u, dn.unit); txt(kDl.t, `累计 ${fmtBytes(wan.rx_bytes)}`);
    txt(kUl.v, up.val); txt(kUl.u, up.unit); txt(kUl.t, `累计 ${fmtBytes(wan.tx_bytes)}`);

    pts = s.length >= 2 ? s : [{ rx: last.rx, tx: last.tx, ts: '' }, { rx: last.rx, tx: last.tx, ts: '' }];
    let pRx = 0, pTx = 0;
    pts.forEach((p) => { if (p.rx > pRx) pRx = p.rx; if (p.tx > pTx) pTx = p.tx; });
    const t = Math.max(250_000, Math.max(pRx, pTx) * 1.15), pw = 10 ** Math.floor(Math.log10(t)), f = t / pw;
    const maxV = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * pw;
    const xAt = (i) => (pts.length <= 1 ? 0 : (i / (pts.length - 1)) * W), yAt = (v) => pT + (1 - Math.min(1, v / maxV)) * (baseY - pT);
    cDl = pts.map((p, i) => [xAt(i), yAt(p.rx)]); cUl = pts.map((p, i) => [xAt(i), yAt(p.tx)]);
    setP(dlL, dlA, cDl); setP(ulL, ulA, cUl);
    const t1 = fmtSpeedPair(maxV), t2 = fmtSpeedPair(maxV / 2);
    txt(sTop, `${t1.val} ${t1.unit}`); txt(sMid, `${t2.val} ${t2.unit}`);
    if (idx >= 0) show(Math.min(idx, pts.length - 1));

    // Inline 4-Path Health Strip (国内直连 / IPsec 隧道 / 光路收光 / DNS 解析)
    const targets = Array.isArray(radarSt?.targets) ? radarSt.targets : [];
    const findMs = (re) => {
      const hit = targets.find((x) => re.test(String(x?.label || '')) && x?.ok && x.rtt_ms != null && Number.isFinite(+x.rtt_ms));
      return hit ? +hit.rtt_ms : null;
    };
    const gwMs = rttVal ?? findMs(/网关/);
    const dnsMs = findMs(/阿里|腾讯|DNS/i);
    const tunTarget = targets.find((x) => /隧道|IPsec/i.test(String(x?.label || '')));
    const tunMs = tunTarget?.ok && tunTarget.rtt_ms != null && Number.isFinite(+tunTarget.rtt_ms) ? +tunTarget.rtt_ms : null;

    const msTone = (ms) => (ms == null ? 'muted' : ms < 35 ? 'ok' : ms < 90 ? 'info' : 'warn');
    cls(hpCn.dot, `status-dot is-${!netUp ? 'danger' : gwMs != null ? msTone(gwMs) : 'ok'}`);
    txt(hpCn.val, !netUp ? '未连接' : gwMs != null ? `${gwMs.toFixed(1)} ms` : home.internet?.bridge_mode ? '桥接直通' : '正常');

    const tunActive = Boolean(m.sec.active || tunMs != null);
    const tunTone = m.sec.hwErrors > 0 ? 'danger' : tunActive ? 'info' : m.sec.present ? 'ok' : 'muted';
    cls(hpTun.dot, `status-dot is-${tunTone}`);
    txt(hpTun.val, tunMs != null ? `${tunMs.toFixed(0)} ms` : m.sec.active ? `${fmtCount(m.sec.hwPackets)} 包` : m.sec.present ? '就绪待命' : '未启用');

    const rxVal = pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? +pon.rx_dbm : null;
    const ponBad = pi.online && rxVal != null && (rxVal < -27 || rxVal > -6);
    const ponWarn = pi.online && rxVal != null && !ponBad && (rxVal < -24 || rxVal > -8);
    const optTone = pi.online ? (ponBad ? 'danger' : ponWarn ? 'warn' : 'ok') : isPhys ? 'ok' : 'danger';
    cls(hpOpt.dot, `status-dot is-${optTone}`);
    txt(hpOpt.val, pi.online ? fmtDbm(rxVal, `${pi.stateTag} 在线`) : isPhys ? (wSpd || '以太在线') : (pon.state || '等待注册'));

    const dnsFail = targets.length > 0 && targets.filter((x) => /DNS/i.test(String(x?.label || ''))).every((x) => !x?.ok);
    cls(hpDns.dot, `status-dot is-${dnsFail ? 'warn' : dnsMs != null ? msTone(dnsMs) : netUp ? 'ok' : 'muted'}`);
    txt(hpDns.val, dnsMs != null ? `${dnsMs.toFixed(1)} ms` : dnsFail ? '探测超时' : netUp ? (rttVal != null ? `${rttVal.toFixed(1)} ms` : '解析正常') : '--');

    // Compact 3-Stage Link Strip: 光路 → 硬件转发 → Wi-Fi 7
    if (isPhys !== upPhys) { upPhys = isPhys; clearEl(upIconSlot); upIconSlot.appendChild(renderTopoNodeSvg(isPhys ? 'wired' : 'fiber', 18)); }
    cls(stOpt.dot, `status-dot is-${optTone}`);
    txt(stOpt.k, isPhys ? `WAN ${wIf.toUpperCase()}` : `${pi.short === 'PON' ? '10G XG-PON' : pi.short} 光路`);
    const wIp = String(wan.ip || wan.ipv4 || '').trim();
    txt(stOpt.v, pi.online
      ? `${pi.stateTag} 已注册${pon.tx_dbm != null && !Number.isNaN(+pon.tx_dbm) ? ` · TX ${fmtDbm(pon.tx_dbm)}` : ''}`
      : isPhys ? [wSpd || '已连接', wIp].filter(Boolean).join(' · ')
      : (pon.state || '未接入'));

    const coreErr = !netUp || m.sec.hwErrors > 0;
    const coreWarn = !coreErr && (m.l2Rejected || m.woe.errors > 0 || (m.cTot != null && m.cTot >= 85));
    const coreState = coreErr ? 'danger' : coreWarn ? 'warn' : 'ok';
    if (coreState !== lastCoreState) {
      lastCoreState = coreState;
      clearEl(coreIconSlot);
      coreIconSlot.appendChild(renderBrandLogoSvg({ size: 22, variant: 'core', state: coreState }));
    }
    cls(stCore.dot, `status-dot is-${coreState}`);
    txt(stCore.k, '硬件转发引擎');
    txt(stCore.v, m.l2Rejected ? 'L2 桥降级'
      : m.hasFt ? `硬解 ${m.ftPct}% · ${m.ctTot} 连接`
      : m.hwF > 0 ? `硬解 ${m.hwR.text}`
      : m.l2Active ? `L2 直通 (${m.l2brPonBridges})`
      : m.hwR.text);

    let wc = +(home.clients?.wireless ?? m.npu.wifi?.stas ?? 0), lc = +(home.clients?.wired ?? 0);
    if (Array.isArray(clients)) {
      const on = clients.filter((c) => c && c.online !== false);
      wc = on.filter(isWifi).length;
      lc = on.filter(isWired).length;
    }
    cls(stWifi.dot, `status-dot is-${wf.degraded ? 'warn' : wf.tone === 'ok' ? 'ok' : 'muted'}`);
    txt(stWifi.k, wf.wifi7.active ? 'Wi-Fi 7 MLO' : wf.badge);
    txt(stWifi.v, `${wf.info[1] || wf.detail} · ${wc + lc} 台在线`);
  }

  return { el: card, update };
}

/* ── Row 1 Right [6 cols]: Compact High-Density Hardware Telemetry Card (#1, #27) ── */

function createSiliconCtrl(ctx, getOv, getClients) {
  const bdg = renderBadge('muted', '负载 --');
  const cpuFreq = el('span', 'mono t-micro t-muted', '--');
  const cpuVal = el('strong', 'mono t-sub', '--');
  const cpuBar0 = makeBar(0, 'auto'), cpuBar1 = makeBar(0, 'auto');
  const cpuSub = el('div', 'mem-seg-legend mono', 'CPU0 -- · CPU1 --');
  const cpuBlock = el('div', 'sys-mem-block ov-mem-card',
    el('div', 'spread ov-mem-head', el('div', 'row ov-mem-title', el('b', 't-body', '双核处理器'), cpuFreq), cpuVal),
    el('div', 'flat-metrics-2', cpuBar0.el, cpuBar1.el),
    cpuSub);

  const mSub = el('span', 'mono t-micro t-muted', '未采集'), mPct = el('strong', 'mono t-sub', '--');
  const mSegAct = el('i', 'ov-seg-act');
  const mSegBuf = el('i', 'ov-seg-buf');
  const mSegSlab = el('i', 'ov-seg-slab');
  const mBarWrap = el('div', 'mem-seg-bar', mSegAct, mSegBuf, mSegSlab);
  const mLeg = el('div', 'mem-seg-legend mono', '');
  const mRow = el('div', 'sys-mem-block ov-mem-card',
    el('div', 'spread ov-mem-head', el('div', 'row ov-mem-title', el('b', 't-body', '物理内存'), mSub), mPct),
    mBarWrap,
    mLeg);

  const zTxt = el('strong', 'mono t-caption', '--'), bar = makeBar(0, 'green');
  const npuPrimary = el('span', 'mono npu-primary', '--');
  const sub = el('span', 'mono t-micro t-muted ov-wrap', '--');
  const fc = renderBadge('ok', 'FullCone'); vis(fc, false);

  const mkEng = (title) => {
    const d = el('i', 'status-dot is-muted'), v = el('strong', 'mono', '--'), s = el('span', 'mono', '--');
    return {
      dot: d, val: v, sub: s,
      el: btn('hw-engine-card', [el('div', 'hw-eng-top', d, el('span', null, title)), v, s], () => ctx.store.navigate('lab/hwdiag')),
    };
  };
  const eNpu = mkEng('NPU 转发'), eWoe = mkEng('WOE Wi-Fi 7'), eSec = mkEng('BTTL SEC');
  const engStrip = el('div', 'hw-engine-strip', eNpu.el, eWoe.el, eSec.el);

  const therms = THERM_SPEC.map(([l, dec]) => {
    const v = el('span', null, '--'), st = el('strong', 'mono', v, el('small', null, '°C'));
    const fill = el('i', 'thermal-fill');
    const track = el('div', 'thermal-track', fill);
    return {
      el: el('div', 'thermal-cell', st, el('span', null, l), track),
      update(n) {
        const tm = thermalMeta(n);
        st.style.color = tm.color;
        txt(v, tm.n != null ? tm.n.toFixed(dec) : '--');
        const pct = tm.n != null ? Math.max(10, Math.min(100, Math.round(((tm.n - 20) / 70) * 100))) : 0;
        fill.style.width = `${pct}%`;
        fill.style.background = tm.n != null ? tm.color : 'var(--border)';
      },
    };
  });

  // Clean human-language footer shortcut bar (#27)
  const shieldTxt = el('span', 'mono');
  const shieldFoot = el('div', 'ferro6-shield',
    el('div', 'ferro6-shield-id', renderUiIconSvg('shield', 13), shieldTxt),
    el('div', 'ferro6-shield-ops',
      btn('ferro6-link', '全链路体检', () => openHealthAuditModal(ctx, getOv(), getClients())),
      btn('ferro6-link', '配置记录 →', () => ctx.store.navigate('system/ledger'))));

  const npuBlock = el('div', 'ov-mem-card',
    el('div', 'spread', el('b', 't-body', '硬件转发流表'), zTxt),
    bar.el,
    el('div', 'spread', el('div', 'npu-sub-col', npuPrimary, sub), fc));

  const card = renderCard(
    cardHead('系统与硬件加速', bdg, ghostNav(ctx, 'overview/resources', '系统资源 →')),
    el('div', 'sys-body',
      el('div', 'telemetry-compact-grid', cpuBlock, mRow, npuBlock),
      engStrip,
      el('div', 'thermal-strip', ...therms.map((t) => t.el)),
      shieldFoot),
    null,
    'ov-span-6'
  );

  function update(ov) {
    const m = extractSys(ov);
    setBadge(bdg, m.sirq != null && m.sirq >= 30 ? 'warn' : 'muted', `负载 ${m.cpu.load1 ?? m.npu.system?.load1 ?? '--'}${m.sirq != null ? ` · 软中断 ${m.sirq}%` : ''}`);
    txt(cpuFreq, m.mhz0 ? `${m.mhz0} MHz` : '双核');
    txt(cpuVal, m.cTot != null ? `${m.cTot}%` : '--');
    cpuBar0.update(m.c0 ?? 0, 'auto');
    cpuBar1.update(m.c1 ?? 0, 'auto');
    txt(cpuSub, `CPU0 ${m.c0 != null ? `${m.c0}%` : '--'} · CPU1 ${m.c1 != null ? `${m.c1}%` : '--'}`);

    txt(mSub, m.mTot > 0 ? `可用 ${mb(m.mAv)}/${mb(m.mTot)} MB` : '未采集');
    txt(mPct, m.mTot > 0 ? `${m.mPct}%` : '--');
    const pctOf = (kb) => (m.mTot > 0 ? Math.max(0, Math.min(100, (kb / m.mTot) * 100)).toFixed(1) : '0');
    mSegAct.style.width = `${pctOf(m.mAct)}%`;
    mSegBuf.style.width = `${pctOf(m.mBuf)}%`;
    mSegSlab.style.width = `${pctOf(m.mSlab)}%`;
    const memParts = m.mTot > 0
      ? [`活跃 ${mb(m.mAct)}M`, m.mBuf > 0 ? `缓存 ${mb(m.mBuf)}M` : '', m.mSlab > 0 ? `Slab ${mb(m.mSlab)}M` : '', `可用 ${mb(m.mAv)}M`].filter(Boolean).join(' · ')
      : '';
    txt(mLeg, memParts);
    vis(mLeg, Boolean(memParts));
    if (memParts) mBarWrap.setAttribute('title', memParts);

    // Honest forward-flow offload ratio (preserves 0 (未命中硬解) when ftHw===0 && hwF===0)
    const zcW = m.zcU > 0 ? Math.max(1.5, Math.min(100, (m.zcU / m.zcC) * 100)) : 0;
    if (m.l2Rejected) {
      txt(zTxt, 'L2 桥降级'); zTxt.style.color = 'var(--amber)'; bar.update(zcW, 'amber');
      txt(npuPrimary, `光口桥接回退 (${m.l2brUnmappedRejects || 1})`);
      txt(sub, `CPU 软桥接${m.hwF > 0 ? ` · 硬解 ${m.hwR.text}` : ''}`);
    } else if (m.hasFt) {
      txt(zTxt, `ZCAM ${m.zcU}/${m.zcC}`); zTxt.style.color = 'var(--green)'; bar.update(m.ftPct, 'green');
      txt(npuPrimary, `转发硬解 ${m.ftPct}% (${m.ftHw}/${m.ftTot})`);
      txt(sub, `硬件流 ${m.ddrF} · 活跃连接 ${m.ctTot}`);
    } else if (m.hwF > 0) {
      txt(zTxt, `ZCAM ${m.zcU}/${m.zcC}`); zTxt.style.color = 'var(--green)'; bar.update(m.hwR.pct ?? zcW, 'green');
      txt(npuPrimary, `硬解 ${m.hwR.text}`);
      txt(sub, `硬件流 ${m.ddrF} · 活跃连接 ${m.ctTot}`);
    } else if (m.l2Active) {
      txt(zTxt, `L2 硬件桥 · ${m.l2brPonBridges}`); zTxt.style.color = 'var(--green)'; bar.update(100, 'green');
      txt(npuPrimary, 'L2 硬件直通');
      txt(sub, `ZCAM ${m.zcU}/${m.zcC}`);
    } else {
      txt(zTxt, m.hwR.text); zTxt.style.color = m.ctTot > 0 ? 'var(--amber)' : 'var(--muted)'; bar.update(zcW, m.ctTot > 0 ? 'amber' : 'blue');
      txt(npuPrimary, `ZCAM ${m.zcU}/${m.zcC}`);
      txt(sub, `活跃连接 ${m.ctTot} 条`);
    }
    vis(fc, m.fullconeOn);

    const npuTone = m.l2Rejected ? 'warn' : (m.hasFt || m.hwF > 0 || m.l2Active) ? 'ok' : 'muted';
    cls(eNpu.dot, `status-dot is-${npuTone}`);
    txt(eNpu.val, m.hasFt ? `硬解 ${m.ftPct}%` : m.hwF > 0 ? `硬解 ${m.hwR.pct ?? 0}%` : m.l2Active ? 'L2 硬件桥' : '未命中');
    txt(eNpu.sub, `硬件流 ${m.ddrF}${m.fullconeOn ? ' · FullCone' : ''}`);

    const woeTone = m.woe.errors > 0 ? 'warn' : m.woe.active ? 'ok' : 'muted';
    cls(eWoe.dot, `status-dot is-${woeTone}`);
    txt(eWoe.val, m.woe.active ? `${m.woe.stas} STA · ${m.woe.errors} 错` : '未激活');
    txt(eWoe.sub, m.woe.active ? '无线硬转发' : 'CPU 路径');
    eWoe.val.style.color = m.woe.errors > 0 ? 'var(--amber)' : '';

    const secTone = m.sec.hwErrors > 0 ? 'danger' : m.sec.active ? 'ok' : m.sec.present ? 'info' : 'muted';
    cls(eSec.dot, `status-dot is-${secTone}`);
    txt(eSec.val, m.sec.active ? `${fmtCount(m.sec.hwPackets)} 包 · ${m.sec.hwErrors} 错` : m.sec.present ? '待命' : '未启用');
    txt(eSec.sub, m.sec.active ? '硬件加密加速' : m.sec.present ? 'BTTL SEC 就绪' : '加密隧道待机');
    eSec.val.style.color = m.sec.hwErrors > 0 ? 'var(--red)' : '';

    m.therms.forEach((v, i) => therms[i].update(v));

    const f6 = m.ferro6 || {};
    txt(shieldTxt, `FerroOS ${f6.version || '6.0.2'} · 配置变更自动回滚保护`);
  }
  return { el: card, update };
}

/* ── Row 2 [12 cols]: 1x8 Single-Row Anodized Hardware Backplane (#2) ── */

function createPortsCtrl(ctx, getOv) {
  const bdg = renderBadge('muted', '0/8 已连接');
  const strip = el('div', 'ports-strip-1x8');
  const diagDot = el('i', 'status-dot is-muted');
  const diagSpec = el('strong', 't-caption', 'XG-PON');
  const diagDetail = el('span', 'mono t-caption t-muted', '点击任意端口查看光衰与链路速率');
  const diagOps = el('div', 'row');
  const diagBar = el('div', 'port-diag-strip',
    el('div', 'port-diag-left', diagDot, diagSpec, diagDetail),
    diagOps);

  const panel = el('div', 'anodized-panel stack', strip, diagBar);
  const card = renderCard(cardHead('物理端口', bdg, ghostNav(ctx, 'wan/interfaces', '接口与端口 →')), panel, null, 'ov-span-12');
  let key = '', selectedPort = 'pon', map = new Map(), latestPorts = [];

  function formatPortDiag(p, ov) {
    const pon = ov?.home?.pon || {}, pi = ponInfo(pon);
    if (p.name === 'pon') {
      const parts = [
        pi.online ? `${pi.stateText} (${pi.cap})` : (pon.state || '未注册'),
        pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? `收光 ${fmtDbm(pon.rx_dbm)}` : '',
        pon.tx_dbm != null && !Number.isNaN(+pon.tx_dbm) ? `发光 ${fmtDbm(pon.tx_dbm)}` : '',
        pon.temp_c != null && !Number.isNaN(+pon.temp_c) ? `${(+pon.temp_c).toFixed(1)}°C` : '',
      ].filter(Boolean);
      return { title: `上联 ${pi.label}`, detail: parts.join(' · ') || '等待光路信号', tone: p.up ? 'info' : 'muted', route: 'wan/pon', routeLbl: '光模块设置 →' };
    }
    if (p.name === 'fttr0' || p.name === 'fttr') {
      const mod = p.fttrMod || {};
      const parts = [
        p.up ? `在线从光猫 ${p.onlineOnus}/${p.totalOnus}` : p.running ? '激光器待机 · 未检测到从光猫' : '未启用从光猫链路',
        mod['发射光功率dBm'] != null ? `TX ${fmtDbm(mod['发射光功率dBm'])}` : '',
        mod['接收光功率dBm'] != null ? `RX ${fmtDbm(mod['接收光功率dBm'])}` : '',
      ].filter(Boolean);
      return { title: 'FTTR 下联光口', detail: parts.join(' · '), tone: p.up ? 'ok' : p.running ? 'info' : 'muted', route: 'wireless/fttr', routeLbl: 'FTTR 管理 →' };
    }
    if (p.name === 'sfp') {
      const cur = SFP_MAP[p.sfpMode] || p.sfpMode || 'RJ45 2.5G';
      const parts = [
        `模式 ${cur}`,
        p.present ? '已插入光/电模块' : '未插入模块',
        p.sfpActive ? (p.up ? portSpeed(p) : '等待链路') : '当前复用至 LAN1 电口',
      ];
      return { title: 'SFP 2.5G 光电复用口', detail: parts.join(' · '), tone: p.up ? 'ok' : 'muted', route: 'wan/interfaces', routeLbl: '' };
    }
    const d = fmtSpeedPair(p.rx_bps || 0), u = fmtSpeedPair(p.tx_bps || 0);
    const parts = [
      p.sfpOccupied ? '当前已切换至 SFP 光口模式' : p.up ? `${portSpeed(p)} · ${p.duplex === 'half' ? '半双工' : '全双工'}` : '未接入网线 · 节能待机',
      p.up && ((p.rx_bps || 0) > 0 || (p.tx_bps || 0) > 0) ? `↓${d.val}${d.unit} / ↑${u.val}${u.unit}` : '',
      (p.rx_bytes || p.tx_bytes) ? `累计 ${fmtBytes(p.rx_bytes)} / ${fmtBytes(p.tx_bytes)}` : '',
    ].filter(Boolean);
    return { title: p.name === 'lan1' ? 'LAN1 (2.5G 光电复用网口)' : `${p.label} (千兆网口)`, detail: parts.join(' · '), tone: p.up ? 'ok' : 'muted', route: 'wan/interfaces', routeLbl: '' };
  }

  function paintDiag() {
    const ov = getOv();
    const p = latestPorts.find((x) => x.name === selectedPort) || latestPorts[0];
    if (!p) return;
    for (const [nm, ref] of map.entries()) {
      const activeCls = nm === p.name ? ' is-selected' : '';
      ref.b.className = `${ref.baseCls}${activeCls}`;
    }
    const info = formatPortDiag(p, ov);
    cls(diagDot, `status-dot is-${info.tone}`);
    txt(diagSpec, info.title);
    txt(diagDetail, `· ${info.detail}`);
    clearEl(diagOps);

    const ro = ctx.api?.isReplayMode?.() === true;
    if (p.sfpComboReady && (p.name === 'sfp' || p.name === 'lan1')) {
      const cur = SFP_MAP[p.sfpMode] ? p.sfpMode : 'eth';
      const sel = h('select', { class: 'select', disabled: ro, style: { width: 'auto', height: '26px', fontSize: '12px', padding: '0 8px' } },
        ...SFP_MODES.map(([v, l]) => h('option', { value: v, selected: v === cur }, l)));
      sel.value = cur;
      diagOps.appendChild(sel);
      diagOps.appendChild(btn('btn btn-sm btn-primary', '切换模式…', () => openSfpSwitchConfirm(ctx, sel.value), { disabled: ro }));
    } else if (info.routeLbl) {
      diagOps.appendChild(btn('btn btn-sm btn-ghost', info.routeLbl, () => ctx.store.navigate(info.route)));
    }
    diagOps.appendChild(btn('btn btn-sm', '详情', () => openPortModal(ctx, p, ov)));
  }

  function update(ov, fttr) {
    const list = buildPorts(ctx, ov, fttr);
    latestPorts = list;
    const n = list.filter((p) => p.up).length;
    setBadge(bdg, n > 0 ? 'info' : 'muted', `${n}/${list.length} 已连接`);
    if (!list.some((p) => p.name === selectedPort) && list[0]) selectedPort = list[0].name;

    const nk = list.map((p) => p.name).join('|');
    if (nk !== key) {
      key = nk; map = new Map(); clearEl(strip);
      for (const p of list) {
        const led = el('i', 'status-dot');
        const ic = el('span', 'ov-port-ic'), nm = el('b', 'mono'), sp = el('small', 'mono');
        const b = btn('port-tile', [el('div', 'ov-port-top', nm, led), ic, sp], () => {
          selectedPort = p.name;
          paintDiag();
        });
        map.set(p.name, { b, led, ic, nm, sp, sig: '', baseCls: 'port-tile' });
        strip.appendChild(b);
      }
    }
    for (const p of list) {
      const r = map.get(p.name);
      if (!r) continue;
      const isOpt = p.name === 'pon' || p.name === 'fttr0' || p.name === 'fttr' || p.name === 'sfp';
      const k = p.name === 'pon' ? ' is-pon' : p.name === 'fttr0' || p.name === 'fttr' ? ' is-fttr' : p.name === 'sfp' ? ' is-sfp' : '';
      r.baseCls = `port-tile${p.up ? ' is-up' : ''}${p.running ? ' is-running' : ''}${k}`;
      cls(r.b, `${r.baseCls}${p.name === selectedPort ? ' is-selected' : ''}`);
      cls(r.led, `status-dot${p.up ? (isOpt ? ' is-info' : ' is-ok') : p.running ? ' is-info' : ''}`);
      txt(r.nm, p.label || String(p.name).toUpperCase());
      txt(r.sp, portSpeed(p));
      const sg = `${Boolean(p.up)}:${p.speed || 0}:${Boolean(p.running)}:${Boolean(p.present)}`;
      if (sg !== r.sig) { r.sig = sg; clearEl(r.ic); r.ic.appendChild(renderPortVisualSvg(p.name, Boolean(p.up), p.speed, { running: p.running, present: p.present })); }
    }
    paintDiag();
  }
  return { el: card, update };
}

/* ── Row 3 Left [6 cols]: Compact Online Clients Summary (#2, #8, #15) ── */

function createClientsCtrl(ctx, getOv) {
  const bdg = renderBadge('info', '0 台 · 无线 0 / 有线 0'), host = el('div');
  const card = renderCard(cardHead('在线终端', bdg, ghostNav(ctx, 'clients/list', '全部终端 →')), host, null, 'ov-span-6');
  let key = '';

  function update(clients, err = '') {
    const ov = getOv?.() || {};
    const on = (Array.isArray(clients) ? clients : []).filter((c) => c && c.online !== false);
    const wc = on.filter(isWifi).length;
    const lc = on.filter(isWired).length;
    txt(bdg, `${on.length} 台 · 无线 ${wc} / 有线 ${lc}`);
    if (err && !on.length) {
      if (key !== `e:${err}`) { key = `e:${err}`; clearEl(host); host.appendChild(renderAlert('warn', '无法加载在线终端', err)); }
      return;
    }
    const list = [...on].sort((a, b) => ((+(b.rx_bit_s || 0) + +(b.tx_bit_s || 0)) - (+(a.rx_bit_s || 0) + +(a.tx_bit_s || 0))) || (+(b.active_conns || 0) - +(a.active_conns || 0))).slice(0, 6);
    const nk = `${on.length}|` + list.map((c) => [c.mac, c.ip, c.hostname, c.vendor, c.device_model, c.device_category, clientAccess(c), c.connection, c.wifi_standard, c.band, c.mld_sta, c.via_mesh, c.is_mesh_node, c.interface, c.port_label, c.signal_dbm, c.rx_bit_s, c.tx_bit_s, c.active_conns, c.hw_offload_conns, c.download_bit_s, c.blocked].join()).join(';');
    if (nk === key) return;
    key = nk; clearEl(host);
    if (!list.length) { host.appendChild(el('div', 'empty-box', '当前暂无在线终端接入')); return; }

    host.appendChild(renderDataTable([
      {
        key: 'hostname', label: '终端设备',
        render: (c) => {
          const n = c.hostname && c.hostname !== '*' ? c.hostname : c.mac || '终端';
          return el('div', 'ov-cli-cell',
            renderDeviceIconSvg(n || c.vendor, clientAccess(c), isMlo(c), c.device_category || '', 30),
            el('div', 'ov-min0',
              el('div', 'row ov-cli-name', el('span', 't-body', n), +(c.download_bit_s || 0) > 0 || +(c.upload_bit_s || 0) > 0 ? renderBadge('warn', '限速') : null, c.blocked ? renderBadge('danger', '断网') : null),
              el('div', 'mono t-micro t-muted ov-cli-sub', c.ip || c.mac || '--')));
        },
      },
      {
        key: 'access_type', label: '实时频段',
        render: (c) => {
          const bm = resolveBandMeta(c, ov);
          return el('div', 'row',
            el('span', `${bm.pillClass} mono`, bm.pillText),
            hasSignal(c) ? renderSignalBars(c.signal_dbm) : null);
        },
      },
      {
        key: 'rate', label: '速率 / 连接', align: 'right', mono: true,
        render: (c) => {
          const rx = +(c.rx_bit_s || 0), tx = +(c.tx_bit_s || 0);
          if (rx > 0 || tx > 0) {
            return el('span', 'mono t-caption', `↓${fmtBitRate(rx)} / ↑${fmtBitRate(tx)}`);
          }
          return el('span', 'mono t-caption t-muted', `${c.active_conns ?? 0} 连接${+(c.hw_offload_conns || 0) > 0 ? ` · 硬解 ${c.hw_offload_conns}` : ''}`);
        },
      },
      { key: 'actions', label: '操作', align: 'right', render: (c) => btn('btn btn-sm', '详情', () => openClientModal(ctx, c, ov)) },
    ], list, '暂无在线设备'));
  }
  return { el: card, update };
}

/* ── Row 3 Right [6 cols]: Ranked Live Brand Apps Telemetry (Compact Idle Showcase) ── */

function createAppsCtrl(ctx) {
  const bdg = renderBadge('muted', '待命');
  const host = el('div', 'ov-apps-host');
  const card = renderCard(cardHead('活跃应用', bdg, ghostNav(ctx, 'traffic/apps', '应用管控 →')), host, null, 'ov-span-6');
  let key = '', refs = [];

  const IDLE_SHOWCASE = [
    ['微信', 5, '语音与即时通讯优先队列'],
    ['抖音', 4, '短视频与超清流媒识别'],
    ['Apple TV+', 4, '4K 杜比视界流媒体加速'],
    ['Steam', 1, '联机游戏小包低延迟保护'],
  ];

  function renderCompactIdle(warm) {
    return el('div', 'stack',
      el('div', 'soft-panel spread',
        el('div', 'row',
          el('i', `status-dot is-${warm ? 'info' : 'ok'}`),
          el('span', 't-caption', warm ? '正在采样应用层实时特征（约 5 秒）…' : '当前无大流量应用突发，内置特征识别引擎实时待命')),
        renderBadge('muted', '0 误判')),
      el('div', 'flat-metrics-2',
        ...IDLE_SHOWCASE.map(([nm, cat, desc]) => el('div', 'app-row',
          renderAppIconSvg(nm, cat, 26),
          el('div', 'ov-min0',
            el('div', 't-caption', el('strong', null, nm)),
            el('div', 't-micro t-muted', desc))))));
  }

  function update(ov) {
    const list = getLiveApps(ov), warm = Boolean(ov?.live_apps_warming);
    setBadge(bdg, list.length ? 'ok' : warm ? 'info' : 'muted', list.length ? `实时 ${list.length}` : warm ? '采集中' : '待命');
    if (!list.length) {
      const nk = warm ? 'w' : 'i';
      if (key !== nk) { key = nk; refs = []; clearEl(host); host.appendChild(renderCompactIdle(warm)); }
      return;
    }
    const nk = `a:${list.map((a) => `${a.appId}:${a.name}`).join('|')}`;
    if (nk !== key) {
      key = nk; refs = []; clearEl(host);
      const stack = el('div', 'ov-apps-list');
      for (const a of list) {
        let cur = a;
        const dev = el('span', 'ov-app-dev t-caption');
        const rate = el('span', 'ov-app-rate mono t-body');
        const fill = el('i');
        const meter = el('div', 'meter-track ov-app-meter', fill);
        const main = el('div', 'ov-app-main',
          el('div', 'ov-app-line', el('b', 'ov-app-name t-body', a.name), dev),
          meter);
        const b = btn('app-row ov-app-row', [renderAppIconSvg(a.name, a.catId, 28), main, rate], () => openAppModal(ctx, cur));
        refs.push({ b, dev, rate, fill, set: (x) => { cur = x; } });
        stack.appendChild(b);
      }
      host.appendChild(stack);
    }
    const maxMetric = Math.max(1, ...list.map((a) => (a.liveBps > 0 ? a.liveBps : a.deltaBytes * 8)));
    list.forEach((a, i) => {
      const r = refs[i];
      if (!r) return;
      r.set(a);
      const val = a.liveBps > 0 ? a.liveBps : a.deltaBytes * 8;
      const pct = val > 0 ? Math.max(6, Math.min(100, Math.round((val / maxMetric) * 100))) : 6;
      r.b.setAttribute('title', `${a.name} · ${appDevLabel(a)}${a.liveBps > 0 ? ` · ${fmtBitRate(a.liveBps)}` : ''}`);
      cls(r.dev, `ov-app-dev t-caption${a.deviceCount <= 0 ? ' is-gw' : ''}`);
      txt(r.dev, appDevLabel(a));
      txt(r.rate, a.liveBps > 0 ? fmtBitRate(a.liveBps) : a.deltaBytes > 0 ? fmtBytes(a.deltaBytes) : '活跃');
      r.fill.style.width = `${pct}%`;
    });
  }
  return { el: card, update };
}

/* ── Sub-View: Semantic Aggregated Active Connections (#6, #1, #15) ── */

function isPrivateOrLanIp(ip) {
  const s = String(ip || '').trim().toLowerCase();
  if (!s) return false;
  if (s.startsWith('192.168.') || s.startsWith('10.') || s.startsWith('127.') || s.startsWith('169.254.')) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(s)) return true;
  if (s === '::1' || s.startsWith('fe80:') || s.startsWith('fc') || s.startsWith('fd')) return true;
  return false;
}

const KNOWN_DNS_HOSTS = {
  '223.5.5.5': '阿里公共 DNS',
  '223.6.6.6': '阿里公共 DNS',
  '119.29.29.29': '腾讯 DNSPod',
  '119.28.28.28': '腾讯 DNSPod',
  '114.114.114.114': '114 公共 DNS',
  '1.1.1.1': 'Cloudflare DNS',
  '1.0.0.1': 'Cloudflare DNS',
  '8.8.8.8': 'Google DNS',
  '8.8.4.4': 'Google DNS',
};

function classifySemanticService(remoteIp, proto, dport, clientApp) {
  const p = String(proto || '').toLowerCase();
  const port = +(dport || 0);
  const ip = String(remoteIp || '').trim();

  if (KNOWN_DNS_HOSTS[ip] && (port === 53 || port === 853 || port === 443)) {
    return { key: `dns:${KNOWN_DNS_HOSTS[ip]}`, title: KNOWN_DNS_HOSTS[ip], icon: 'DNS', catId: 12 };
  }
  if (p === 'esp' || port === 500 || port === 4500) {
    return { key: 'ipsec', title: 'IPsec 加密隧道承载', icon: 'VPN', catId: 10, isTunnel: true };
  }
  if (port === 51820) return { key: 'wg', title: 'WireGuard 异地组网', icon: 'WireGuard', catId: 10, isTunnel: true };
  if (port === 41641) return { key: 'ts', title: 'Tailscale 异地组网', icon: 'Tailscale', catId: 10, isTunnel: true };
  if (port === 53) return { key: 'dns', title: 'DNS 域名解析', icon: 'DNS', catId: 12 };
  if (port === 853) return { key: 'dot', title: 'DoT 加密域名解析', icon: 'DNS', catId: 12 };
  if (port === 123) return { key: 'ntp', title: 'NTP 时间同步', icon: 'NTP', catId: 12 };
  if (port === 22) return { key: `ssh:${ip}`, title: 'SSH 远程终端', icon: 'SSH', catId: 7 };
  if (port === 3389) return { key: `rdp:${ip}`, title: '远程桌面 RDP', icon: '远程桌面', catId: 7 };
  if (port === 445 || port === 139) return { key: 'smb', title: 'SMB 局域网共享', icon: 'Samba', catId: 8 };
  if (port === 554 || port === 8554) return { key: 'rtsp', title: 'RTSP 实时监控流', icon: '视频', catId: 4 };
  if (port === 1935) return { key: 'rtmp', title: 'RTMP 直播流', icon: '直播', catId: 3 };
  if (port === 3478 || port === 19302) return { key: 'rtc', title: '实时音视频通话 (STUN)', icon: '微信', catId: 2 };
  if (port === 5222 || port === 5223 || port === 5228) return { key: 'push', title: '移动长连接推送通道', icon: 'Apple', catId: 5 };
  if (port >= 27015 && port <= 27050) return { key: 'steam', title: 'Steam 游戏联机与下载', icon: 'Steam', catId: 1 };
  if (port === 3074 || port === 3659) return { key: 'console-game', title: '主机游戏联机通道', icon: '游戏', catId: 1 };
  if (p === 'icmp' || p === 'icmpv6') return { key: 'icmp', title: 'ICMP 连通性探测', icon: 'DNS', catId: 12 };

  if (p === 'udp' && port === 443) {
    if (clientApp) return { key: `app-quic:${clientApp.name}`, title: `${clientApp.name} · QUIC 高速流`, icon: clientApp.name, catId: clientApp.catId || 4 };
    return { key: 'quic-443', title: 'QUIC / HTTP3 超清媒体流', icon: 'QUIC', catId: 4 };
  }
  if (p === 'tcp' && port === 443) {
    if (clientApp) return { key: `app-tls:${clientApp.name}`, title: `${clientApp.name} · HTTPS 服务`, icon: clientApp.name, catId: clientApp.catId || 6 };
    return { key: 'https-443', title: 'HTTPS 加密服务', icon: 'HTTPS', catId: 6 };
  }
  if (port === 80 || port === 8080) {
    return { key: 'http', title: 'HTTP 网页与 CDN 下载', icon: 'HTTP', catId: 9 };
  }
  if (port > 0 && port < 10000) {
    return { key: `${p}:${port}`, title: `${p.toUpperCase()} 服务 (:${port})`, icon: p.toUpperCase(), catId: 6 };
  }
  return p === 'udp'
    ? { key: 'udp-high', title: 'UDP 实时传输 / 多路流', icon: 'UDP', catId: 2 }
    : { key: 'tcp-high', title: 'TCP 高位并发数据流', icon: 'TCP', catId: 9 };
}

function classifyForwardingPath(r, remoteIp, svc, secActive, wanIp) {
  const s = `${r.src || ''} ${r.dst || ''} ${r.reply_src || ''} ${r.reply_dst || ''}`;
  const isTunnelIp = s.includes('10.250.') || svc?.isTunnel
    || (secActive && wanIp && r.reply_dst && r.reply_dst !== wanIp && !isPrivateOrLanIp(r.reply_dst));
  if (isTunnelIp) {
    return { kind: 'ipsec', label: r.hw_offload ? 'IPsec 硬件加密隧道' : 'IPsec 加密隧道', tone: 'info', pillCls: 'band-pill is-mlo' };
  }
  if (r.hw_offload) {
    return { kind: 'hw', label: '硬件加速卸载 · 国内直连', tone: 'ok', pillCls: 'band-pill is-5g' };
  }
  if (isPrivateOrLanIp(remoteIp)) {
    return { kind: 'direct', label: '内网直连', tone: 'muted', pillCls: 'band-pill is-wired' };
  }
  return { kind: 'direct', label: r.sw_offload ? '国内直连 · 软件快转' : '国内直连', tone: r.sw_offload ? 'info' : 'muted', pillCls: 'band-pill' };
}

function openTupleDrawer(ctx, group) {
  let kw = '';
  const listHost = el('div');
  const qIn = h('input', {
    class: 'input',
    type: 'search',
    placeholder: '在当前会话内筛选 IP、端口或状态…',
    onInput: () => { kw = String(qIn.value || '').trim().toLowerCase(); paint(); },
  });

  function paint() {
    clearEl(listHost);
    const filtered = group.flows.filter((r) => !kw || `${r.proto} ${r.src} ${r.sport} ${r.dst} ${r.dport} ${r.state}`.toLowerCase().includes(kw));
    listHost.appendChild(renderDataTable([
      { key: 'proto', label: '协议', mono: true, render: (r) => String(r.proto || '--').toUpperCase() },
      { key: 'src', label: '源地址', mono: true, render: (r) => fmtEndpoint(r.src, r.sport) },
      { key: 'dst', label: '目标地址', mono: true, render: (r) => fmtEndpoint(r.dst, r.dport) },
      { key: 'state', label: '状态', render: (r) => r.state || '--' },
      { key: 'path', label: '底层加速', render: (r) => renderBadge(r.hw_offload ? 'ok' : r.sw_offload ? 'info' : 'muted', r.hw_offload ? '硬件卸载' : r.sw_offload ? '软件快转' : '处理器') },
      { key: 'bytes', label: '累计流量 / 包', align: 'right', mono: true, render: (r) => (r.bytes > 0 || r.packets > 0 ? `${fmtBytes(r.bytes)} · ${r.packets} 包` : '--') },
    ], filtered, '无匹配五元组明细'));
  }

  paint();
  ctx.store.openDrawer(
    `${group.clientName} · ${group.serviceTitle}`,
    el('div', 'stack',
      el('div', 'soft-panel spread',
        el('div', 'row',
          renderAppIconSvg(group.appIcon, group.catId, 26),
          el('div', null,
            el('div', 't-sub', `${group.flows.length} 条底层并发五元组`),
            el('div', 'mono hint', `${group.clientIp || '本机'} · ${group.pathLabel}`))),
        el('strong', 'mono t-sub', group.liveBps > 0 ? fmtBitRate(group.liveBps) : fmtBytes(group.totalBytes))),
      qIn,
      listHost),
    { subtitle: `累计流量 ${fmtBytes(group.totalBytes)} · 硬件卸载 ${group.hwCount}/${group.flows.length} 条`, wide: true }
  );
}

async function renderConnectionsSub(ctx, root) {
  let rows = [], summary = {}, ok = true, err = '', pathMode = 'all', clientFilter = 'all';
  let prevByteMap = new Map(), prevAtMs = 0;
  const bdg = renderBadge('info', '加载中…');
  const kpiHost = el('div', 'grid-4');
  const errH = el('div'), host = el('div'), tabsH = el('div');
  const clientSel = h('select', {
    class: 'select',
    style: { width: 'auto', minWidth: '150px' },
    onChange: () => { clientFilter = clientSel.value || 'all'; paint(); },
  }, h('option', { value: 'all' }, '全部发起终端'));
  const qIn = h('input', { class: 'input filter-input', type: 'search', placeholder: '搜索终端、应用服务或目标 IP…', onInput: () => paint() });

  const pathTabs = [
    { id: 'all', label: '全部路径' },
    { id: 'hw', label: '硬件加速卸载' },
    { id: 'direct', label: '国内直连' },
    { id: 'ipsec', label: 'IPsec 加密隧道' },
  ];
  const paintTabs = () => {
    clearEl(tabsH);
    tabsH.appendChild(renderTabs(pathTabs, pathMode, (m) => { pathMode = m; paintTabs(); paint(); }));
  };

  function buildAggregatedGroups() {
    const ov = ctx.store.getState().overview || {};
    const clients = Array.isArray(ctx.store.getState().clients) ? ctx.store.getState().clients : [];
    const clientByIp = new Map();
    for (const c of clients) {
      const ip = String(c?.ip || '').trim();
      if (ip) clientByIp.set(ip, c);
    }
    const liveApps = getLiveApps(ov);
    const appByClientIp = new Map();
    const appByClientName = new Map();
    for (const a of liveApps) {
      for (const d of a.devices) {
        if (d.ip && !appByClientIp.has(d.ip)) appByClientIp.set(d.ip, a);
        if (d.name && !appByClientName.has(d.name)) appByClientName.set(d.name, a);
      }
      if (a.primaryDevice && !appByClientName.has(a.primaryDevice)) appByClientName.set(a.primaryDevice, a);
    }

    const wanIp = String(ov?.home?.wan?.ip || ov?.home?.wan?.ipv4 || '').trim();
    const lanGwIp = String(ov?.home?.lan?.ip || '192.168.10.1').trim();
    const secActive = Boolean(ov?.home?.engines?.sec?.active || ov?.engines?.sec?.active);

    const groupsMap = new Map();
    for (const r of rows) {
      const src = String(r.src || '').trim(), dst = String(r.dst || '').trim();
      let clientIp = src, remoteIp = dst, remotePort = r.dport;
      if (!clientByIp.has(src) && !isPrivateOrLanIp(src) && (clientByIp.has(dst) || isPrivateOrLanIp(dst))) {
        clientIp = dst; remoteIp = src; remotePort = r.sport;
      } else if (!clientByIp.has(src) && r.reply_dst && clientByIp.has(r.reply_dst)) {
        clientIp = r.reply_dst;
      }
      const cli = clientByIp.get(clientIp) || null;
      const isGw = !cli && (clientIp === wanIp || clientIp === lanGwIp || clientIp === '127.0.0.1');
      const clientName = cli
        ? (cli.nickname || (cli.hostname && cli.hostname !== '*' ? cli.hostname : '') || cli.device_model || cli.vendor || clientIp)
        : isGw ? '本机网关' : (clientIp || '未知终端');
      const clientKey = cli ? (cli.mac || clientIp) : (isGw ? '_gw_' : clientIp);
      const clientApp = appByClientIp.get(clientIp) || appByClientName.get(clientName) || null;

      const svc = classifySemanticService(remoteIp, r.proto, remotePort, clientApp);
      const path = classifyForwardingPath(r, remoteIp, svc, secActive, wanIp);
      const gKey = `${clientKey}|${svc.key}|${path.kind}`;

      let g = groupsMap.get(gKey);
      if (!g) {
        g = {
          key: gKey,
          clientKey,
          clientName,
          clientIp: isGw ? (wanIp || lanGwIp) : clientIp,
          clientObj: cli,
          serviceTitle: svc.title,
          appIcon: svc.icon,
          catId: svc.catId,
          pathKind: path.kind,
          pathLabel: path.label,
          pathTone: path.tone,
          pathPillCls: path.pillCls,
          flows: [],
          targets: new Set(),
          totalBytes: 0,
          totalPackets: 0,
          liveBps: 0,
          hwCount: 0,
        };
        groupsMap.set(gKey, g);
      }
      g.flows.push(r);
      if (remoteIp) g.targets.add(remotePort ? fmtEndpoint(remoteIp, remotePort) : remoteIp);
      g.totalBytes += pos(r.bytes);
      g.totalPackets += pos(r.packets);
      g.liveBps += pos(r._bps);
      if (r.hw_offload) g.hwCount += 1;
    }

    return [...groupsMap.values()].sort((a, b) => (b.liveBps - a.liveBps) || (b.totalBytes - a.totalBytes) || (b.flows.length - a.flows.length));
  }

  function syncClientOptions(allGroups) {
    const counts = new Map();
    const names = new Map();
    for (const g of allGroups) {
      counts.set(g.clientKey, (counts.get(g.clientKey) || 0) + g.flows.length);
      names.set(g.clientKey, g.clientName);
    }
    const entries = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    if (clientFilter !== 'all' && !counts.has(clientFilter)) clientFilter = 'all';
    clearEl(clientSel);
    clientSel.appendChild(h('option', { value: 'all', selected: clientFilter === 'all' }, `全部发起终端 (${entries.length})`));
    for (const [ck, cnt] of entries) {
      clientSel.appendChild(h('option', { value: ck, selected: clientFilter === ck }, `${names.get(ck)} (${cnt} 流)`));
    }
    clientSel.value = clientFilter;
  }

  function paint() {
    clearEl(errH); clearEl(host); clearEl(kpiHost);
    if (err) {
      setBadge(bdg, 'danger', '读取异常');
      return errH.appendChild(el('div', 'stack', renderAlert('danger', '无法读取活跃连接', err), el('div', 'row', btn('btn btn-sm btn-primary', '重试', () => load(false)))));
    }
    const allGroups = buildAggregatedGroups();
    syncClientOptions(allGroups);

    const hwRows = rows.filter((r) => r.hw_offload).length;
    const tunFlows = allGroups.filter((g) => g.pathKind === 'ipsec').reduce((acc, g) => acc + g.flows.length, 0);
    const activeClients = new Set(allGroups.map((g) => g.clientKey)).size;
    const ctTotal = +(summary.conntrack_total || rows.length);
    const ftTot = +(summary.flowtable_total || 0), ftHw = +(summary.flowtable_hw || 0);
    const hwRatio = ftTot > 0 && ftHw > 0
      ? `${clamp(summary.flowtable_hw_pct ?? Math.round((ftHw * 100) / ftTot))}% (${ftHw}/${ftTot})`
      : fmtHwOffloadRatio(hwRows, rows.length).text;

    setBadge(bdg, ok ? 'info' : 'warn', ok ? `${allGroups.length} 组聚合 · ${rows.length} 条流` : `前 ${rows.length} 条流（已截断）`);

    kpiHost.appendChild(renderStatTile('聚合活跃会话', `${allGroups.length} 组`, `底层共 ${ctTotal} 条并发连接`, 'info'));
    kpiHost.appendChild(renderStatTile('硬件加速卸载', hwRatio, `当前列表硬解 ${hwRows} 条`, (ftHw > 0 || hwRows > 0) ? 'ok' : 'neutral'));
    kpiHost.appendChild(renderStatTile('IPsec / 隧道流', `${tunFlows} 条`, tunFlows > 0 ? '经加密隧道分流转发' : '当前全走直连路径', tunFlows > 0 ? 'info' : 'neutral'));
    kpiHost.appendChild(renderStatTile('活跃发起终端', `${activeClients} 台`, '点击任意聚合行查看五元组明细', 'ok'));

    const kw = String(qIn.value || '').trim().toLowerCase();
    const filtered = allGroups.filter((g) => {
      if (pathMode !== 'all' && g.pathKind !== pathMode) return false;
      if (clientFilter !== 'all' && g.clientKey !== clientFilter) return false;
      if (!kw) return true;
      const sampleTargets = [...g.targets].slice(0, 8).join(' ');
      return `${g.clientName} ${g.clientIp} ${g.serviceTitle} ${g.pathLabel} ${sampleTargets}`.toLowerCase().includes(kw);
    });

    host.appendChild(renderDataTable([
      {
        key: 'client', label: '发起终端',
        render: (g) => el('div', 'ov-cli-cell',
          renderDeviceIconSvg(g.clientName, g.clientObj ? clientAccess(g.clientObj) : 'wired', g.clientObj ? isMlo(g.clientObj) : false, g.clientObj?.device_category || '', 30),
          el('div', 'ov-min0',
            el('div', 't-body', el('strong', null, g.clientName)),
            el('div', 'mono t-micro t-muted', g.clientIp || '--'))),
      },
      {
        key: 'service', label: '识别应用 / 目标服务',
        render: (g) => {
          const tArr = [...g.targets];
          const tHint = tArr.length <= 1 ? (tArr[0] || '--') : `${tArr[0]} 等 ${tArr.length} 个节点`;
          return el('div', 'row',
            renderAppIconSvg(g.appIcon, g.catId, 24),
            el('div', 'ov-min0',
              el('div', 't-body', el('strong', null, g.serviceTitle)),
              el('div', 'mono t-micro t-muted ov-cli-sub', tHint)));
        },
      },
      {
        key: 'path', label: '转发路径',
        render: (g) => el('span', `${g.pathPillCls} mono`, g.pathLabel),
      },
      {
        key: 'flows', label: '并发流数', mono: true,
        render: (g) => el('div', 'row',
          el('strong', 'mono', `${g.flows.length} 条`),
          g.hwCount > 0 ? renderBadge('ok', g.hwCount === g.flows.length ? '全硬解' : `硬解 ${g.hwCount}`) : null),
      },
      {
        key: 'traffic', label: '实时吞吐 / 流量', align: 'right', mono: true,
        render: (g) => el('div', null,
          el('div', 'mono', el('strong', null, g.liveBps > 0 ? fmtBitRate(g.liveBps) : fmtBytes(g.totalBytes))),
          el('div', 'mono t-micro t-muted', g.liveBps > 0 ? `累计 ${fmtBytes(g.totalBytes)}` : `${fmtCount(g.totalPackets)} 包`)),
      },
      {
        key: 'ops', label: '操作', align: 'right',
        render: (g) => btn('btn btn-sm', '五元组明细', () => openTupleDrawer(ctx, g)),
      },
    ], filtered, rows.length ? '无匹配聚合连接' : '当前暂无活跃连接'));
  }

  function ingestPayload(d) {
    const nowMs = Date.now();
    const dtSec = prevAtMs > 0 ? Math.max(0.5, (nowMs - prevAtMs) / 1000) : 0;
    const nextMap = new Map();
    const rawList = Array.isArray(d?.connections) ? d.connections : [];
    rows = rawList.map((r) => {
      const k = `${r.proto}:${r.src}:${r.sport}:${r.dst}:${r.dport}`;
      const curB = pos(r.bytes);
      nextMap.set(k, curB);
      const prevB = prevByteMap.get(k);
      const bps = dtSec > 0 && prevB != null && curB >= prevB ? ((curB - prevB) * 8) / dtSec : 0;
      return { ...r, _bps: bps };
    }).sort((a, b) => (b._bps - a._bps) || (pos(b.bytes) - pos(a.bytes)));
    prevByteMap = nextMap;
    prevAtMs = nowMs;
    summary = d || {};
    ok = d?.complete !== false;
    err = '';
    preserveUiState(host, paint);
  }

  async function load(silent = false) {
    err = '';
    try {
      const d = await ctx.api.get('/api/overview/connections?limit=300');
      ingestPayload(d);
    } catch (e) {
      if (!silent) { err = String(e?.message || e || '请求失败'); rows = []; preserveUiState(host, paint); }
    }
  }

  if (!Array.isArray(ctx.store.getState().clients)) {
    ctx.api.get('/api/clients/list').then((r) => {
      if (Array.isArray(r?.clients)) {
        ctx.store.setState({ clients: r.clients });
        preserveUiState(host, paint);
      }
    }).catch(() => {});
  }

  createAutoRefresh({ root, ctx, event: 'connections.delta', onData: ingestPayload, intervalMs: 5000, onTick: () => load(true) });
  paintTabs();
  await load(false);
  return el('div', 'stack',
    kpiHost,
    renderCard(
      cardHead('活跃连接（按终端与服务语义聚合）', bdg, null),
      el('div', 'stack',
        el('div', 'spread', tabsH, el('div', 'row', clientSel, qIn)),
        errH,
        host)
    ));
}

/* ── Sub-View: Compact High-Density System Resources (Zero Void, Zero Refresh, Zero Folding #7, #1, #2) ── */

function renderResourcesBody(ctx, ov) {
  const m = extractSys(ov), dev = m.home.device || {}, wf = deriveWifiStatus(ov);
  const [gL, gT] = GOV_MAP[m.gov] || [m.gov || '自动', 'muted'], gF = m.gov ? `${gL} (${m.gov})` : '未采集';
  const fT = +(dev.overlay_total_kb || 0), fF = +(dev.overlay_free_kb || 0), fU = Math.max(0, fT - fF);
  const fPct = fT > 0 ? clamp((fU / fT) * 100) : 0;

  let pV = null, pL = '';
  m.therms.forEach((v, i) => { if (v != null && !Number.isNaN(+v) && (pV == null || +v > pV)) { pV = +v; pL = THERM_SPEC[i][0]; } });
  const pm = thermalMeta(pV);
  const kpi = (l, bt, bl, v, u, p, barT, fl, fr, col) => el('div', 'stat-tile',
    el('div', 'spread', el('span', 'stat-label', l), renderBadge(bt, bl)),
    h('div', { class: 'res-kpi-val mono', style: col ? { color: col } : null }, v, el('small', null, u)),
    makeBar(p, barT).el, el('div', 'spread res-kpi-foot', el('span', 'mono', fl), el('span', 'mono', fr)));
  const cap = (l, u, t, f) => {
    const p = t > 0 ? clamp((u / t) * 100) : 0;
    return kpi(l, t > 0 ? tonePct(p) : 'muted', t > 0 ? `可用 ${mb(f)}M` : '未采集', t > 0 ? String(p) : '--', '%', p, 'auto', t > 0 ? `已用 ${mb(u)}M` : '--', t > 0 ? `总计 ${mb(t)}M` : '--');
  };

  const c0 = makeCorePill(0), c1 = makeCorePill(1); c0.update(m.mhz0, m.c0); c1.update(m.mhz1, m.c1);
  const cpuCard = renderCard(cardHead('处理器、中断与系统运行', renderBadge(gT, gF), ghostNav(ctx, 'system/general', '系统设置 →')), el('div', 'res-col',
    el('div', 'dual-core-grid ov-mb0', c0.el, c1.el),
    el('div', 'res-load-grid', ...[['1 分钟', m.cpu.load1 ?? m.npu.system?.load1], ['5 分钟', m.cpu.load5], ['15 分钟', m.cpu.load15]].map(([l, v]) => el('div', 'res-pill', el('span', null, `${l}负载`), el('strong', 'mono', String(v ?? '--'))))),
    el('div', 'row',
      renderBadge(m.sirq != null && m.sirq >= 30 ? 'warn' : 'info', `软中断 ${m.sirq != null ? `${m.sirq}%` : '--'}`),
      renderBadge('muted', `硬中断 ${m.irq != null ? `${m.irq}%` : '--'}`),
      renderBadge('ok', `活跃连接 ${m.ctTot}`)),
    el('div', 'res-meta', ...[
      ['设备型号', dev.model || ctx.board?.model || 'FerroOS', 1],
      ['固件版本', m.ferro6?.version ? `FerroOS ${m.ferro6.version}` : (dev.fw_version || 'FerroOS 6.0.2'), 1],
      ['内核版本', dev.kernel || '--', 1],
      ['连续运行', dev.uptime_sec != null ? fmtDuration(dev.uptime_sec) : '--', 0],
    ].map(([k, v, mo]) => el('div', null, el('span', null, k), el('b', mo ? 'mono' : null, v))))));

  const { cached_kb, buffers_kb, slab_kb, free_kb, zram_total_kb, zram_used_kb } = m.mem;
  const cBuf = pos(cached_kb) + pos(buffers_kb), slab = pos(slab_kb);
  const act = Math.max(0, m.mTot - (free_kb ?? Math.max(0, m.mAv - cBuf)) - cBuf - slab);
  const zT = pos(zram_total_kb), zU = pos(zram_used_kb || ov?.memory?.zram_used_kb);
  const cols = [['var(--chart-down)', `活跃 ${mb(act)}M`, act], ['var(--cyan)', `缓存 ${mb(cBuf)}M`, cBuf], ['var(--violet)', `Slab ${mb(slab)}M`, slab], ['var(--border-strong)', `可用 ${mb(m.mAv)}M`, 0]];
  const memCard = renderCard(cardHead('内存分布、闪存分区与 4 路温控', renderBadge('info', m.mTot > 0 ? `${mb(m.mTot)} MB` : '未采集')), el('div', 'res-col',
    el('div', 'res-segbar', ...cols.slice(0, 3).map(([bg, , kb]) => h('i', { style: { background: bg, width: `${m.mTot > 0 ? Math.min(100, (kb / m.mTot) * 100).toFixed(1) : 0}%` } }))),
    el('div', 'res-legend mono', ...cols.map(([bg, l]) => el('span', null, h('i', { class: 'res-dot', style: { background: bg } }), l))),
    el('div', 'dual-core-grid ov-mb0',
      el('div', 'res-pill', el('div', 'spread ov-zram-head', el('span', null, 'Overlay 读写分区'), el('b', 'mono t-caption', fT > 0 ? `${mb(fU)}/${mb(fT)} MB` : '未采集')), makeBar(fPct, 'auto').el),
      el('div', 'res-pill', el('div', 'spread ov-zram-head', el('span', null, 'zRAM 压缩内存'), el('b', 'mono t-caption', `${mb(zU)}/${mb(zT)} MB`)), makeBar(zT > 0 ? clamp((zU / zT) * 100) : 0, 'blue').el)),
    el('div', 'res-tgrid', ...m.therms.map((v, i) => {
      const tm = thermalMeta(v), [l, dec] = THERM_SPEC[i];
      return el('div', 'res-tcell', el('span', null, l), h('strong', { class: 'mono', style: { color: tm.color } }, tm.n != null ? tm.n.toFixed(dec) : '--', el('small', null, '°C')),
        el('div', 'res-tbar', h('i', { style: { width: `${tm.n != null ? Math.min(100, Math.max(8, (tm.n / 95) * 100)) : 0}%`, background: tm.n != null ? tm.color : 'var(--border)' } })));
    }))));

  const zcP = m.zcC > 0 ? clamp((m.zcU / m.zcC) * 100) : 0;
  const hwActive = m.hasFt || m.hwF > 0;
  const hwPct = m.hasFt ? m.ftPct : (m.hwR.pct ?? 0);
  const hwT = hwActive ? 'ok' : m.ctTot > 0 ? 'warn' : 'muted';
  const hwBdgTxt = m.hasFt ? `转发硬解 ${m.ftPct}% (${m.ftHw}/${m.ftTot})` : m.hwF > 0 ? `NPU 硬解 ${hwPct}%` : m.hwR.text;
  const list = Array.isArray((m.npu.wifi || m.home.wifi)?.bands) ? (m.npu.wifi || m.home.wifi).bands : [];
  const cc = String(m.off.tcp_cc || ''), fc = m.fullconeState;
  const bento = (t, r, ...ch) => el('div', 'res-bento', r ? el('div', 'spread', el('span', 'stat-label', t), r) : el('span', 'stat-label', t), ...ch);

  const engCard = renderCard(cardHead('硬件加速引擎、流表队列与无线射频', renderBadge(hwT, hwBdgTxt), ghostNav(ctx, 'lab/hwdiag', '硬件诊断 →')), el('div', 'grid-3',
    bento('NPU 硬件转发流表', renderBadge(hwT, hwActive ? `${hwPct}%` : '未命中'),
      el('div', `res-bento-val mono${hwActive ? '' : ' is-warn'}`, hwActive ? `${m.ddrF} 流` : m.hwR.text),
      makeBar(hwActive ? hwPct : 0, hwActive ? 'green' : 'amber').el,
      el('div', 'stat-sub mono', m.hasFt ? `转发 ${m.ftHw}/${m.ftTot} · 活跃连接 ${m.ctTot}` : `活跃连接 ${m.ctTot} 条`)),
    bento('片上 ZCAM 硬件表项', renderBadge('info', `${zcP}%`),
      el('div', 'res-bento-val mono', String(m.zcU), el('small', null, `/ ${m.zcC}`)),
      makeBar(zcP, 'blue').el,
      el('div', 'stat-sub', '高速硬件流表槽位占用')),
    bento('WOE Wi-Fi 7 无线硬加速', renderBadge(m.woe.errors > 0 ? 'warn' : m.woe.active ? 'ok' : 'muted', m.woe.active ? '加速中' : '待命'),
      el('div', 'res-bento-val mono', m.woe.active ? `${m.woe.stas} 台` : '待激活'),
      el('div', 'stat-sub mono', m.woe.active ? `无线直通转发 · ${m.woe.errors} 错误` : '当前无线流量经处理器转发')),
    bento('BTTL SEC 硬件加解密', renderBadge(m.sec.hwErrors > 0 ? 'danger' : m.sec.active ? 'ok' : m.sec.present ? 'info' : 'muted', m.sec.active ? '运行中' : m.sec.present ? '就绪' : '未启用'),
      el('div', 'res-bento-val mono', m.sec.active ? `${fmtCount(m.sec.hwPackets)}` : m.sec.present ? '0 包' : '待机'),
      el('div', 'stat-sub mono', m.sec.active ? `硬件加密包数 · ${m.sec.hwErrors} 错误` : '开启 IPsec 隧道后自动调用硬件引擎')),
    bento('NAT 类型与拥塞控制', btn('res-link', '流控 →', () => ctx.store.navigate('traffic/qos')),
      el('div', 'row',
        renderBadge(fc === true ? 'ok' : 'muted', fc === true ? 'FullCone 全锥形' : fc === false ? '标准 NAT' : '自动 NAT'),
        renderBadge(cc ? 'info' : 'muted', cc ? cc.toUpperCase() : '默认拥塞算法')),
      el('div', 'stat-sub', '游戏联机开放性与低延迟队列协同')),
    bento('双频无线射频与 MLO', btn('res-link', '无线设置 →', () => ctx.store.navigate('wireless/radios')),
      el('div', 'row', ...(list.length ? list.map((b, i) => renderBadge(b.ap_state && String(b.ap_state).toUpperCase() !== 'ENABLED' ? 'warn' : 'info', `${bandLabel(b, i)} CH${b.channel || '--'}·${b.width_mhz || '--'}M`)) : [renderBadge('muted', wf.badge)])),
      el('div', 'stat-sub', `${wf.badge} · ${wf.detail}`))));

  return el('div', 'stack',
    el('div', 'grid-4 res-kpis',
      kpi('处理器占用', gT, gL, m.cTot != null ? String(m.cTot) : '--', '%', m.cTot ?? 0, 'auto', m.mhz0 ? `${m.mhz0} MHz` : '未采集', m.sirq != null ? `软中断 ${m.sirq}%` : '--'),
      cap('物理内存', m.mUsed, m.mTot, m.mAv),
      cap('闪存空间 (Overlay)', fU, fT, fF),
      kpi('峰值温控', pm.tone, pm.label, pm.n != null ? pm.n.toFixed(1) : '--', '°C', pm.n != null ? Math.min(100, (pm.n / 95) * 100) : 0, pm.bar, pL || '待采集', '4 路传感器', pm.color)),
    el('div', 'grid-2 dual-panel-grid res-mid', cpuCard, memCard),
    engCard);
}

/* ── Route Subscription & Entrypoint ── */

function isLeft(st, sub) {
  return Boolean((st?.auth?.checked && st.auth.authenticated === false) || (st?.route && (st.route.domain !== 'overview' || (st.route.subRoute && st.route.subRoute !== sub))));
}

function subscribeLive(ctx, wrap, sub, onChange) {
  if (typeof window === 'undefined' || typeof ctx.store?.subscribe !== 'function') return () => {};
  let seen = Boolean(wrap.isConnected), unsub = null;
  const off = () => { if (unsub) { unsub(); unsub = null; } };
  unsub = ctx.store.subscribe((st, ch) => {
    const dead = isLeft(st, sub);
    if (wrap.isConnected) seen = true;
    else if (seen || dead) { off(); return; }
    else return;
    if (!Array.isArray(ch)) return;
    if (dead) { off(); return; }
    onChange(st, ch);
  });
  return off;
}

export async function renderView(ctx, subRoute) {
  if (subRoute === 'timemachine') {
    ctx.store.navigate('lab/blackbox');
    return el('div', 'empty-box', '正在前往 17 分钟黑盒子…');
  }

  const tab = subRoute === 'connections' ? 'connections' : subRoute === 'resources' ? 'resources' : 'overview';
  const wrap = el('div', 'stack');
  wrap._handlesSse = true;
  if (tab === 'connections') { wrap.appendChild(await renderConnectionsSub(ctx, wrap)); return wrap; }

  let ov = ctx.store.getState().overview || null, err = '';
  if (!(ov && (ov.home || ov.npu)) || typeof window === 'undefined') {
    try {
      const d = (typeof window !== 'undefined' && typeof ctx.store.refreshOverview === 'function')
        ? await ctx.store.refreshOverview()
        : await ctx.api.get('/api/overview');
      if (d && typeof d === 'object') {
        const cur = +(ctx.store.getState().overview?.sample_seq || 0), nxt = +(d.sample_seq || 0);
        if (!cur || !nxt || nxt >= cur) { ov = d; ctx.store.setState({ overview: d }); }
        else ov = ctx.store.getState().overview;
      }
    } catch (e) { err = String(e?.message || e || '接口不可达'); }
  }
  ov = ov || {};
  const errH = el('div');
  if (err && !ov.home && !ov.npu) errH.appendChild(renderAlert('warn', tab === 'resources' ? '资源采集异常' : '总览采集异常', err));
  wrap.appendChild(errH);

  let curOv = ov;
  if (tab === 'resources') {
    const host = el('div');
    const paint = (s) => { clearEl(host); host.appendChild(renderResourcesBody(ctx, s)); };
    paint(ov); wrap.appendChild(host);
    subscribeLive(ctx, wrap, 'resources', (st, ch) => {
      if (ch.includes('overview') && st.overview && st.overview !== curOv) { curOv = st.overview; clearEl(errH); paint(curOv); }
    });
    return wrap;
  }

  let fttr = cachedFttr, lastCl = null;
  const initCl = ctx.store.getState().clients;
  let cl = Array.isArray(initCl) ? initCl : Array.isArray(ov?.home?.clients?.list) ? ov.home.clients.list : null;
  const rSt = { loading: !cachedRadar, targets: cachedRadar || [], error: '', updatedAt: cachedRadarAt };

  const hero = createNetworkHeroCtrl(ctx, () => curOv, () => cl, () => rSt);
  const silicon = createSiliconCtrl(ctx, () => curOv, () => cl);
  const ports = createPortsCtrl(ctx, () => curOv);
  const clients = createClientsCtrl(ctx, () => curOv);
  const apps = createAppsCtrl(ctx);

  const patch = (s) => {
    curOv = s;
    hero.update(s, cl, rSt);
    silicon.update(s);
    ports.update(s, fttr);
    clients.update(cl);
    apps.update(s);
  };
  const alive = () => !isLeft(ctx.store?.getState?.(), 'overview') && !(typeof window !== 'undefined' && wrap && 'isConnected' in wrap && wrap.isConnected === false);

  async function fetchRadar() {
    rSt.loading = true; rSt.error = '';
    try {
      const r = await ctx.api.get('/api/overview/radar');
      if (!alive()) return;
      if (Array.isArray(r?.targets)) {
        rSt.targets = cachedRadar = r.targets;
        rSt.updatedAt = cachedRadarAt = Math.floor(Date.now() / 1000);
      }
    } catch (e) {
      if (!alive()) return;
      rSt.error = String(e?.message || e || '探测失败');
    } finally {
      rSt.loading = false;
      if (alive()) hero.update(curOv, cl, rSt);
    }
  }

  lastCl = cl;
  patch(ov);
  wrap.appendChild(el('div', 'home-grid ov-bento', hero.el, silicon.el, ports.el, clients.el, apps.el));

  if (typeof window !== 'undefined' && typeof document !== 'undefined') {
    const onOpenAudit = () => { if (alive()) openHealthAuditModal(ctx, curOv, cl); };
    window.addEventListener?.('ferro:open-health-audit', onOpenAudit);
    // Stagger secondary non-blocking probes (3 timers + optional 40ms health-audit timer)
    const staggerTimers = [
      setTimeout(() => {
        if (!alive()) return;
        ctx.api.get('/api/wireless/fttr').then((r) => {
          if (alive() && r && typeof r === 'object') { fttr = cachedFttr = r; ports.update(curOv, fttr); }
        }).catch(() => {});
      }, 350),
      setTimeout(() => {
        if (!alive() || Array.isArray(ctx.store.getState().clients)) return;
        ctx.api.get('/api/clients/list').then((r) => {
          if (!alive() || !Array.isArray(r?.clients)) return;
          cl = r.clients; ctx.store.setState({ clients: r.clients });
          if (lastCl !== cl) { lastCl = cl; clients.update(cl); hero.update(curOv, cl, rSt); }
        }).catch((e) => { if (alive()) clients.update(cl, String(e?.message || e || '加载失败')); });
      }, 700),
      setTimeout(() => {
        if (alive()) fetchRadar();
      }, 1200),
    ];
    if (window.__ferroPendingHealthAudit) {
      window.__ferroPendingHealthAudit = false;
      staggerTimers.push(setTimeout(onOpenAudit, 40));
    }
    const unsubLive = subscribeLive(ctx, wrap, 'overview', (st, ch) => {
      if (ch.includes('overview') && st.overview && st.overview !== curOv) { clearEl(errH); patch(st.overview); }
      if (ch.includes('clients') && Array.isArray(st.clients) && st.clients !== lastCl) { cl = lastCl = st.clients; clients.update(cl); hero.update(curOv, cl, rSt); }
    });
    const prevCleanup = wrap._cleanup;
    wrap._cleanup = () => {
      window.removeEventListener?.('ferro:open-health-audit', onOpenAudit);
      for (const tid of staggerTimers) clearTimeout(tid);
      unsubLive?.();
      prevCleanup?.();
    };
  }
  return wrap;
}
