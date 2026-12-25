// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0 Overview — Flagship 12-Col Geek Workbench, Packet-Pipeline Hero & Honest Telemetry

import {
  h, clearEl, createAutoRefresh, preserveUiState, ponInfo, fmtBytes, fmtBitRate, fmtSpeedPair, fmtDuration,
  fmtHwOffloadRatio, renderAlert, renderBadge, renderCard, renderDataTable,
  renderSignalBars, renderTabs,
} from '../../lib/ui-kit.js';
import { accessLabel, clientAccess, hasSignal, isMlo, isWifi, isWired } from '../../lib/client-access.js';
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
const THERM_SPEC = [['处理器', 1], ['5G Wi-Fi', 0], ['2.4G Wi-Fi', 0], ['光模块', 1]];
const FORK_TOP = 'M 0 60 C 22 60, 24 18, 52 18';
const FORK_MID = 'M 0 60 L 52 60';
const FORK_BOT = 'M 0 60 C 22 60, 24 102, 52 102';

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
const fmtShortSpeed = (bps) => {
  const p = fmtSpeedPair(bps || 0);
  const n = Number(p.val);
  const v = Number.isFinite(n) && n >= 100 ? String(Math.round(n)) : Number.isFinite(n) && n >= 10 ? n.toFixed(1) : p.val;
  const u = p.unit === 'Gbps' ? 'G' : p.unit === 'Mbps' ? 'M' : p.unit === 'Kbps' ? 'K' : 'b';
  return `${v}${u}`;
};
const flowDurForBps = (bps) => {
  const mbps = pos(bps) / 1e6;
  return Math.max(0.48, Math.min(2.8, 2.65 - Math.log10(1 + mbps) * 0.72));
};
const txt = (n, v) => { if (n && n.textContent !== v) n.textContent = v; };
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

function makeCorePill(i, withSpark = false) {
  const l = el('span', 'mono', `CPU ${i}`), p = el('strong', 'mono', '--'), bar = makeBar(0, 'auto');
  let spark = null, sLine = null, sArea = null, sDot = null;
  const buf = [];
  if (withSpark) {
    const gid = `fCpu${++svgUid}`;
    const g = sEl('linearGradient', { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 },
      sEl('stop', { offset: '0%', 'stop-color': 'var(--chart-down)', 'stop-opacity': '0.24' }),
      sEl('stop', { offset: '100%', 'stop-color': 'var(--chart-down)', 'stop-opacity': '0.02' }));
    sArea = sEl('path', { d: '', fill: `url(#${gid})` });
    sLine = sEl('path', { d: '', fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke' });
    sDot = sEl('circle', { cx: 88, cy: 20, r: 2.1, fill: 'var(--chart-down)', style: 'display:none' });
    spark = sEl('svg', { class: 'cpu-spark', viewBox: '0 0 90 22', preserveAspectRatio: 'none', 'aria-hidden': 'true' },
      sEl('defs', {}, g),
      sEl('line', { x1: 0, y1: 20.5, x2: 90, y2: 20.5, stroke: 'var(--line)', 'stroke-width': 0.8 }),
      sArea, sLine, sDot);
  }
  return {
    el: el('div', 'core-pill', el('div', 'core-pill-top', l, p), spark, bar.el),
    update(mhz, pct) {
      txt(l, mhz ? `CPU ${i} · ${mhz} MHz` : `CPU ${i}`);
      txt(p, pct != null ? `${pct}%` : '--');
      bar.update(pct ?? 0, 'auto');
      if (!withSpark || pct == null) return;
      const v = clamp(pct);
      buf.push(v);
      if (buf.length > 30) buf.shift();
      const series = buf.length === 1 ? [v, v] : buf;
      const maxS = Math.max(25, ...series);
      const pts = series.map((val, idx) => {
        const x = (idx / (series.length - 1)) * 88 + 1;
        const y = 20 - (Math.min(maxS, val) / maxS) * 17.5;
        return [x, y];
      });
      const d = pts.map(([x, y], idx) => `${idx ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
      const last = pts[pts.length - 1];
      const col = v >= 85 ? 'var(--red-dot)' : v >= 65 ? 'var(--amber-dot)' : 'var(--chart-down)';
      sLine.setAttribute('d', d);
      sLine.setAttribute('stroke', col);
      sArea.setAttribute('d', `${d} L${last[0].toFixed(1)},21 L${pts[0][0].toFixed(1)},21 Z`);
      sDot.setAttribute('cx', last[0].toFixed(1));
      sDot.setAttribute('cy', last[1].toFixed(1));
      sDot.setAttribute('fill', col);
      vis(sDot, true);
    },
  };
}

// Unified thermal thresholds (<60 ok green, 60-75 warn amber, >75 danger red)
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
  const mBuf = pos(mem.cached_kb) + pos(mem.buffers_kb);
  const mSlab = pos(mem.slab_kb);
  const mFree = mem.free_kb != null ? pos(mem.free_kb) : Math.max(0, mAv - mBuf);
  const mAct = mTot > 0 ? Math.max(0, mBuf > 0 || mSlab > 0 ? (mTot - mFree - mBuf - mSlab) : mUsed) : 0;

  const npuTop = ov?.npu || {};
  const ctTot = +(homeNpu.conntrack_total ?? off.conntrack_total ?? npuTop.ct_total ?? 0);
  const hwF = +(off.conntrack_hw ?? homeNpu.conntrack_hw ?? npuTop.ct_hw_offload ?? 0);
  const ftTot = +(engNpu.flowtable_total ?? homeNpu.flowtable_total ?? off.flowtable_total ?? npuTop.flowtable_total ?? 0);
  const ftHw = +(engNpu.flowtable_hw ?? homeNpu.flowtable_hw ?? off.flowtable_hw ?? npuTop.flowtable_hw ?? 0);
  const ftPctRaw = engNpu.flowtable_hw_pct ?? homeNpu.flowtable_hw_pct ?? off.flowtable_hw_pct ?? npuTop.flowtable_hw_pct;
  const hasFt = ftTot > 0 && ftHw > 0;
  const ftPct = hasFt ? clamp(ftPctRaw != null ? ftPctRaw : Math.round((ftHw * 100) / ftTot)) : 0;
  const ddrF = +(engNpu.hw_flows ?? homeNpu.hw_flows ?? off.hw_flows ?? (ftHw > 0 ? ftHw : hwF));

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

// Strict live-only active apps (never mixes historical app_hits when live_apps array is present)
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
const portTitle = (n, pon) => (n === 'pon' ? `上联 ${ponInfo(pon).label}` : n === 'fttr' || n === 'fttr0' ? 'FTTR PON' : n === 'sfp' ? 'SFP 2.5G' : n === 'lan1' ? 'LAN1 (2.5G)' : String(n || '').toUpperCase());

function portSpeed(p) {
  if (p?.sub) return p.sub;
  if (!p?.up) return '未接入';
  const s = +(p.speed || 0);
  return s >= 10000 ? '10 Gbps' : s >= 2500 ? '2.5 Gbps' : s >= 1000 ? '1 Gbps' : s > 0 ? `${s} Mbps` : p.name === 'pon' ? '10G/2.5G' : '已连接';
}

function buildPorts(ctx, ov, fttr) {
  const home = ov?.home || {}, npu = home.npu || {}, pon = home.pon || {};
  const raw = Array.isArray(home.ports) && home.ports.length ? home.ports : Array.isArray(ov?.npu_live?.ports) && ov.npu_live.ports.length ? ov.npu_live.ports : [];
  const by = Object.create(null);
  for (const p of raw) if (p?.name) by[String(p.name).toLowerCase()] = p;

  const hasSfp = npu.sfp_combo === true, sfpOn = hasSfp && Boolean(npu.sfp_active), sfpIn = hasSfp && Boolean(npu.sfp_present);
  const sfpMode = String(npu.sfp_mode || 'eth');
  const hasFttr = fttr?.capabilities?.supported === true
    || (fttr?.capabilities?.supported !== false && Boolean(fttr?.olt_live));
  const io = (r, on) => (on ? { rx_bps: r.rx_bps, tx_bps: r.tx_bps, rx_bytes: r.rx_bytes, tx_bytes: r.tx_bytes } : { rx_bps: 0, tx_bps: 0, rx_bytes: 0, tx_bytes: 0 });
  const out = [];

  const ponR = by.pon || { name: 'pon', cap: '10G/2.5G' }, pi = ponInfo(pon), ponUp = Boolean(ponR.up || pi.online), ponCap = pi.hasMode ? pi.cap : ponR.cap || pi.cap;
  out.push({ ...ponR, name: 'pon', label: pi.short, up: ponUp, cap: ponCap, sub: ponUp ? (pi.online ? `${ponCap.split('/')[0]} · ${pi.stateTag}` : portSpeed({ ...ponR, up: true })) : '未接入' });

  if (hasFttr) {
    const olt = fttr?.olt_live || null, mod = olt?.['光模块'] || {}, run = String(olt?.['运行状态'] || '').toLowerCase() === 'running';
    const on = +(olt?.['在线从光猫数'] ?? 0), tot = +(olt?.['已登记从光猫总数'] ?? 0), up = run && on > 0;
    out.push({ name: 'fttr0', label: 'FTTR PON', up, running: run, speed: up ? 2500 : 0, fttrOlt: olt, fttrMod: mod, onlineOnus: on, totalOnus: tot, cap: mod['光模块型号'] ? `下联 · ${mod['光模块型号']}` : '2.5G 下联', sub: olt ? (up ? `在线 ${on} 台` : run ? '待机' : '已停用') : '未采集' });
  }

  const l1 = by.lan1 || { name: 'lan1', cap: '2.5G' }, l1Up = Boolean(l1.up), l1Spd = +(l1.speed || 0);
  if (hasSfp) {
    const up = sfpOn && (typeof npu.sfp_link === 'boolean' ? npu.sfp_link : l1Up), spd = up ? +(npu.sfp_speed || l1Spd || 0) : 0;
    out.push({
      name: 'sfp', label: 'SFP', up, present: sfpIn, sfpActive: sfpOn, sfpMode, lan1Occupied: !sfpOn && l1Up,
      cap: '2.5G 光电复用', speed: spd, duplex: up ? l1.duplex || 'full' : '',
      sub: sfpOn ? portSpeed({ up, speed: spd }) : l1Up ? 'LAN1 占用' : sfpIn ? '已插模块' : '未接入', ...io(l1, up),
    });
  }

  for (let n = 1; n <= 5; n++) {
    const nm = `lan${n}`, r = by[nm] || { name: nm }, muted = n === 1 && sfpOn, up = !muted && Boolean(r.up);
    out.push({
      ...r, name: nm, label: `LAN${n}`, up, sfpOccupied: muted,
      cap: n === 1 && hasSfp ? '2.5G 光电复用' : r.cap || (n === 1 ? '2.5G' : '1G'),
      sub: muted ? 'SFP 占用' : portSpeed({ ...r, up }), speed: up ? +(r.speed || 0) : 0, ...io(r, up),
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

  // 1. Optical margin (15)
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

  // 2. NPU Flowtable Offload % (20)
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

  // 3. WOE Wi-Fi 7 Zero-Error (15)
  if (m.woe.active) {
    push('WOE Wi-Fi 7 引擎', m.woe.errors === 0 ? 15 : 7, 15, m.woe.errors === 0 ? 'ok' : 'warn', m.woe.errors === 0 ? '零错误' : `${m.woe.errors} 错`, `${m.woe.stas} STA 硬件无线加速`, 'lab/hwdiag');
  } else {
    push('WOE Wi-Fi 7 引擎', 11, 15, 'muted', '待激活', '当前无线经 CPU 或无无线流量', 'lab/hwdiag');
  }

  // 4. BTTL SEC Hardware Crypto (10)
  if (m.sec.present && m.sec.hwErrors > 0) {
    push('BTTL SEC 硬解加密', 3, 10, 'danger', `${m.sec.hwErrors} 错`, `硬件加解密累计错误 ${m.sec.hwErrors}`, 'security/vpn');
  } else if (m.sec.present && m.sec.active) {
    push('BTTL SEC 硬解加密', 10, 10, 'ok', '加速中', `已硬解 ${fmtCount(m.sec.hwPackets)} 包 · 0 错`, 'security/vpn');
  } else if (m.sec.present) {
    push('BTTL SEC 硬解加密', 10, 10, 'info', '待命', 'BTTL SEC 密码引擎就绪待命', 'security/vpn');
  } else {
    push('BTTL SEC 硬解加密', 8, 10, 'muted', '未启用', '未检测到 SEC 隧道负载', 'security/proxy');
  }

  // 5. Wi-Fi 7 MLO / Clients (15)
  if (wf.degraded) {
    push('Wi-Fi 7 MLO 与无线', 5, 15, 'warn', wf.badge, wf.reason || wf.detail, 'wireless/radios');
  } else if (wf.wifi7.active) {
    push('Wi-Fi 7 MLO 与无线', 15, 15, 'ok', 'MLO 在线', `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
  } else if (wf.tone === 'ok') {
    push('Wi-Fi 7 MLO 与无线', 13, 15, 'ok', wf.badge, `${wf.detail} · 无线终端 ${wc} 台`, 'wireless/radios');
  } else {
    push('Wi-Fi 7 MLO 与无线', 10, 15, 'muted', wf.badge, wf.detail, 'wireless/radios');
  }

  // 6. WAN / Latency (15)
  if (!netUp) {
    push('外网连通与延迟', 0, 15, 'danger', '离线', '外网未连接，请检查拨号或上联接口', 'wan/multiwan');
  } else if (rtt != null && rtt < 30) {
    push('外网连通与延迟', 15, 15, 'ok', `${rtt.toFixed(1)} ms`, `已联网 · ${wIf || 'WAN'} 延迟极佳`, 'wan/multiwan');
  } else if (rtt != null && rtt < 80) {
    push('外网连通与延迟', 12, 15, 'ok', `${rtt.toFixed(1)} ms`, `已联网 · ${wIf || 'WAN'} 延迟良好`, 'wan/multiwan');
  } else if (rtt != null) {
    push('外网连通与延迟', 8, 15, 'warn', `${rtt.toFixed(1)} ms`, `已联网 · 延迟偏高`, 'wan/multiwan');
  } else {
    push('外网连通与延迟', 13, 15, 'ok', '已联网', `${wIf || 'WAN'} 连通正常`, 'wan/multiwan');
  }

  // 7. 8-Domain Tx Guard (10)
  const f6 = m.ferro6 || {}, fVer = f6.version || '6.0.1', fSchema = f6.schema_version || 14, fDom = +(f6.tx_domains || 8);
  const fPure = f6.pure_rust_tx !== false;
  push('FerroOS 6.0 事务护盾', fDom >= 8 && fPure ? 10 : 8, 10, 'ok', `${fDom} 域护盾`, `FerroOS ${fVer} · Schema v${fSchema}${fPure ? ' · 纯 Rust 90s 自动回滚' : ''}`, 'system/ledger');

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
        el('div', 'hint', '基于当前光路、NPU、WOE、BTTL SEC、Wi-Fi 7 MLO、外网延迟与 8 域事务护盾 7 项实时指标计算。')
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

  ctx.store.openModal('FerroOS 6.0 全链路健康体检', body, modalFooter(ctx, ['lab/hwdiag', '硬件引擎诊断 →', false], ['system/ledger', '事务账本 →', true]));
}

function openPortModal(ctx, p, ov) {
  const pon = ov?.home?.pon || {}, npu = ov?.home?.npu || {}, isPon = p.name === 'pon', isFttr = p.name === 'fttr' || p.name === 'fttr0', isSfp = p.name === 'sfp';
  const d = fmtSpeedPair(p.rx_bps || 0), u = fmtSpeedPair(p.tx_bps || 0);
  const bw = `${p.up ? `↓${d.val}${d.unit} ↑${u.val}${u.unit} · ` : ''}${fmtBytes(p.rx_bytes)}/${fmtBytes(p.tx_bytes)}`;
  let rows, route = 'wan/interfaces', cta = '管理接口 →';

  if (isFttr) {
    const olt = p.fttrOlt, mod = p.fttrMod || {}, ls = olt ? olt['下行激光已开启'] : null;
    rows = [
      ['状态', `${olt ? (p.running ? '运行' : '停用') : '未采集'} · 激光${ls === true ? '开' : ls === false ? '关' : '未知'}`],
      ['从猫', olt ? `在线 ${p.onlineOnus ?? 0}/${p.totalOnus ?? 0}` : '未采集', 1],
      ['光模块', `${mod['光模块型号'] || 'UX3326S'} · TX ${fmtDbm(mod['发射光功率dBm'])} / RX ${fmtDbm(mod['接收光功率dBm'])}`, 1],
      ['温压', mod['模块温度C'] != null ? `${(+mod['模块温度C']).toFixed(1)}°C · ${mod['供电电压V'] ?? '--'}V · ${mod['偏置电流mA'] ?? '--'}mA` : '--', 1],
    ];
    route = 'wireless/fttr'; cta = 'FTTR 管理 →';
  } else if (isSfp) {
    const cur = String(p.sfpMode || npu.sfp_mode || 'eth');
    rows = [
      ['模式', SFP_MAP[cur] || cur, 1],
      ['介质', `${p.present ? '已插模块' : '未插模块'} · ${p.sfpActive ? 'SFP' : p.lan1Occupied ? 'LAN1 占用' : 'LAN1'}`],
      ['链路', `${p.up ? '已连接' : p.sub || '未接入'} · ${p.up ? portSpeed(p) : '--'}`, 1],
      ['流量', p.up ? bw : '--', 1],
    ];
  } else {
    const pi = ponInfo(pon);
    rows = [
      ['规格', `${p.cap || (isPon ? pi.cap : '1G')} · ${p.duplex === 'full' ? '全双工' : p.duplex === 'half' ? '半双工' : p.up ? '自协商' : '--'}`, 1],
      ['链路', `${p.up ? '已连接' : p.sfpOccupied ? 'SFP 占用' : '未接入'} · ${portSpeed(p)}`, 1],
      ['流量', bw, 1],
    ];
    if (isPon) { rows.push(['PON', `${pi.label} (${pi.stateText}) · RX ${fmtDbm(pon.rx_dbm)} / TX ${fmtDbm(pon.tx_dbm)}`, 1]); route = 'wan/pon'; cta = 'PON 设置 →'; }
  }

  const ro = ctx.api?.isReplayMode?.() === true;
  let sfpBox = null;
  if (npu.sfp_combo === true && (isSfp || p.name === 'lan1')) {
    const cur = String(p.sfpMode || npu.sfp_mode || 'eth');
    const sel = h('select', { class: 'select ov-sfp-sel', disabled: ro }, ...SFP_MODES.map(([v, l]) => h('option', { value: v, selected: v === cur }, l)));
    sel.value = SFP_MAP[cur] ? cur : 'eth';
    const confirmSfp = (mode) => {
      const noB = btn('btn', '取消', () => ctx.store.closeModal());
      const okB = btn('btn btn-primary', '确认切换', async () => {
        okB.disabled = noB.disabled = true; txt(okB, '切换中…');
        try {
          const r = await ctx.api.post('/api/wan/interfaces', { action: 'set_sfp_combo', mode }, { timeoutMs: 30000 });
          if (r?.ok === false || r?.error) throw new Error(r?.message || r?.error || '切换失败');
          ctx.store.toast(r?.applied_live === false ? `模式 (${mode}) 已保存` : `已切换为 ${mode}`, r?.applied_live === false ? 'warn' : 'ok');
          ctx.store.closeModal(); await ctx.store.refreshOverview();
        } catch (e) { ctx.store.toast(`切换失败：${e?.message || e}`, 'danger'); okB.disabled = noB.disabled = false; txt(okB, '确认切换'); }
      });
      ctx.store.openModal('确认切换 SFP / LAN1', el('div', 'stack',
        renderAlert('warn', '端口将中断重协商 3–8 秒', '若经 LAN1 访问控制台，切换 SFP 将断开连接，请确认可经无线或其他网口连回。'),
        kvDl([['目标模式', SFP_MAP[mode] || mode, 1]])
      ), el('div', 'row', noB, okB));
    };
    sfpBox = el('div', 'ota-box', el('div', 't-sub ov-sfp-title', 'SFP / LAN1 切换'),
      el('div', 'row ov-sfp-row', sel, btn('btn btn-sm btn-primary', '切换模式…', () => confirmSfp(sel.value), { disabled: ro })));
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
    modalHero(renderAppIconSvg(a.name, a.catId, 36), a.name, `${a.catName} · ${a.deviceCount > 0 ? `${a.deviceCount} 台` : '本机网关'}${rate ? ` · ${rate}` : ''}`),
    list.length
      ? el('div', 'app-dev-list', ...list.map((d) => el('div', 'app-dev-row',
          el('div', 'adr-main', renderDeviceIconSvg(d.name, 'wifi', false, '', 32), el('div', 'ov-min0', el('div', 'adr-name', d.name), d.ip || d.mac ? el('div', 'adr-sub mono', [d.ip, d.mac].filter(Boolean).join(' · ')) : null)),
          el('span', 'adr-stat mono', d.liveBps > 0 ? fmtBitRate(d.liveBps) : d.deltaBytes > 0 ? fmtBytes(d.deltaBytes) : '活跃'))))
      : el('div', 'empty-box', '由本机网关发起或暂未归属终端')
  ), modalFooter(ctx, ['traffic/apps', '应用管控 →', true]));
}

function openClientModal(ctx, c) {
  const n = c.hostname && c.hostname !== '*' ? c.hostname : c.mac || '在线终端';
  const lim = +(c.download_bit_s || 0) > 0 || +(c.upload_bit_s || 0) > 0;
  const rx = parsePosMbps(c.rx_rate_mbps), tx = parsePosMbps(c.tx_rate_mbps);
  const link = !Number.isNaN(rx) && !Number.isNaN(tx)
    ? `↓${fmtMbpsVal(rx)} / ↑${fmtMbpsVal(tx)} Mbps`
    : !Number.isNaN(tx) ? `↑${fmtMbpsVal(tx)} Mbps`
    : !Number.isNaN(rx) ? `↓${fmtMbpsVal(rx)} Mbps`
    : (c.rx_bit_s || c.tx_bit_s ? `${fmtBitRate(c.rx_bit_s)} / ${fmtBitRate(c.tx_bit_s)}` : '--');
  const accessText = c.is_mesh_node
    ? (isFttrSubNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点')
    : accessLabel(c);
  ctx.store.openModal(`设备 · ${n}`, el('div', 'stack',
    modalHero(renderDeviceIconSvg(n || c.vendor, clientAccess(c), isMlo(c), c.device_category || '', 36), n, `${c.ip || '--'} · ${c.mac || '--'}`, renderBadge(c.blocked ? 'danger' : 'ok', c.blocked ? '已断网' : '在线')),
    kvDl([
      ['接入', accessText],
      ...(c.vendor || c.device_model ? [['厂商 / 型号', [c.vendor, c.device_model].filter(Boolean).join(' · ')]] : []),
      ...(c.os_hint ? [['系统指纹', c.os_hint]] : []),
      ['信号', hasSignal(c) ? `${c.signal_dbm} dBm${c.snr != null ? ` (SNR ${c.snr})` : ''}` : isWifi(c) ? '已关联' : isWired(c) ? '有线直连' : '--', 1],
      ['速率', link, 1], ['连接 / 硬解', `${c.active_conns ?? 0} · 硬解 ${c.hw_offload_conns ?? 0}`, 1],
      ['限速', lim ? `↓${fmtBitRate(c.download_bit_s)} / ↑${fmtBitRate(c.upload_bit_s)}` : '未限速', 1],
    ])
  ), modalFooter(ctx, ['clients/list', '终端管理 →', true]));
}

/* ── Row 1 [12 cols]: Flagship Flat Architectural Packet-Pipeline Hero Strip ── */

function createHeroCtrl(ctx, getOv, getClients) {
  const dot = el('i', 'status-dot is-ok'), lbl = el('span', null, '网络正常'), bdg = el('span', 'badge badge-ok', dot, lbl);
  const rttPill = el('span', 'badge badge-muted mono ov-rtt-pill', 'RTT --');
  let route = 'clients/list', key = '', upPhys = false, upRoute = 'wan/pon', secRoute = 'security/proxy', lastDur = 0, lastCoreState = 'ok';
  const auditB = btn('btn btn-sm', '全链路体检', () => openHealthAuditModal(ctx, getOv(), getClients()));
  const cta = btn('btn btn-sm btn-ghost', '终端管理 →', () => ctx.store.navigate(route));
  const alertH = el('div', 'ov-hero-alert');
  vis(alertH, false);

  // Stage 1: Optical / WAN Ingress
  const upTile = el('span', 'topo-stage-ic', renderTopoNodeSvg('fiber', 20));
  const upDot = el('i', 'status-dot is-muted');
  const upK = el('b', 'topo-stage-title', 'OLT 光路');
  const upPill = renderBadge('muted', '--');
  const upMain = el('div', 'topo-stage-kpi mono', '--');
  const upMarginFill = el('i');
  const upMarginBar = el('div', 'meter-track ov-opt-track', upMarginFill);
  vis(upMarginBar, false);
  const upSub = el('div', 'topo-stage-sub mono', '--');
  const upCard = btn('topo-stage', [
    el('div', 'topo-stage-head', upTile, el('div', 'topo-stage-hd-txt', el('div', 'row', upDot, upK), upPill)),
    upMain, upMarginBar, upSub,
  ], () => ctx.store.navigate(upRoute));

  // Connector 1 -> 2: Compact Live Pulse Bridge
  const flRail = sEl('line', { x1: 2, y1: 14, x2: 58, y2: 14, stroke: 'var(--trace)', 'stroke-width': 1.8, 'stroke-linecap': 'round' });
  const flDn = sEl('line', { x1: 2, y1: 14, x2: 58, y2: 14, stroke: 'var(--chart-down)', 'stroke-width': 2.2, 'stroke-linecap': 'round', class: 'topo-flow-pulse' });
  const flUl = sEl('line', { x1: 2, y1: 19, x2: 58, y2: 19, stroke: 'var(--chart-up)', 'stroke-width': 1.5, 'stroke-linecap': 'round', opacity: '0.78', class: 'topo-flow-pulse is-rev' });
  const flHead = sEl('path', { d: 'M 54 10 L 60 14 L 54 18', fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
  const flSvg = sEl('svg', { class: 'topo-flow-svg', viewBox: '0 0 64 26', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, flRail, flDn, flUl, flHead);
  const flLabel = el('span', 'topo-flow-pill mono', '--');
  const flWrap = el('div', 'topo-flow-link', flLabel, flSvg);

  // Stage 2: FerroOS 6.0 Iron Core (NPU · WOE · SEC) with Iconic Brand Mark
  const coreIc = el('span', 'topo-stage-ic is-core', renderBrandLogoSvg({ size: 44, variant: 'core', state: 'ok' }));
  const coreDot = el('i', 'status-dot is-ok');
  const coreK = el('b', 'topo-stage-title', 'FerroOS 6.0 铁核');
  const coreModel = renderBadge('info', 'FerroOS');
  const coreMain = el('div', 'topo-stage-main mono', '--');
  const mkChip = (label) => { const d = el('i', 'status-dot is-muted'), t = el('span', null, label); return { d, t, el: el('span', 'topo-eng-chip mono', d, t) }; };
  const chNpu = mkChip('NPU'), chWoe = mkChip('WOE'), chSec = mkChip('SEC');
  const coreCard = btn('topo-stage is-core', [
    el('div', 'topo-stage-head', coreIc, el('div', 'topo-stage-hd-txt', el('div', 'row', coreDot, coreK), coreModel)),
    coreMain,
    el('div', 'topo-eng-row', chNpu.el, chWoe.el, chSec.el),
  ], () => ctx.store.navigate('lab/hwdiag'));

  // Connector 2 -> 3: Compact 3-Way Branch Fork SVG
  const fkTopP = sEl('path', { d: FORK_TOP, class: 'topo-flow-pulse', stroke: 'var(--chart-down)', 'stroke-width': 2, fill: 'none', 'stroke-linecap': 'round' });
  const fkMidP = sEl('path', { d: FORK_MID, class: 'topo-flow-pulse', stroke: 'var(--ok)', 'stroke-width': 2, fill: 'none', 'stroke-linecap': 'round' });
  const fkBotP = sEl('path', { d: FORK_BOT, class: 'topo-flow-pulse', stroke: 'var(--violet)', 'stroke-width': 1.8, fill: 'none', 'stroke-linecap': 'round' });
  const fkWrap = el('div', 'topo-fork-wrap', sEl('svg', { class: 'topo-fork-svg', viewBox: '0 0 52 120', preserveAspectRatio: 'none', 'aria-hidden': 'true' },
    sEl('path', { d: FORK_TOP, stroke: 'var(--trace)', 'stroke-width': 1.5, fill: 'none' }),
    sEl('path', { d: FORK_MID, stroke: 'var(--trace)', 'stroke-width': 1.5, fill: 'none' }),
    sEl('path', { d: FORK_BOT, stroke: 'var(--border)', 'stroke-width': 1.4, fill: 'none', 'stroke-dasharray': '4 4' }),
    fkTopP, fkMidP, fkBotP));

  // Stage 3: Downstream Egress Fabric (Wi-Fi 7 MLO / Wired LAN / IPsec Tunnel)
  const mkBranch = (icNode, titleText, onClick) => {
    const bd = el('i', 'status-dot is-muted'), tt = el('b', null, titleText), sub = el('span', 'topo-br-sub mono', '--'), right = el('span', 'topo-br-val mono');
    return {
      dot: bd, title: tt, sub, right,
      el: btn('topo-branch', [
        el('span', 'topo-br-ic', icNode),
        el('div', 'topo-br-mid', el('div', 'topo-br-top', bd, tt), sub),
        right,
      ], onClick),
    };
  };
  const brWifi = mkBranch(renderTopoNodeSvg('wifi', 18), 'Wi-Fi 7 MLO', () => ctx.store.navigate('wireless/radios'));
  const brWired = mkBranch(renderTopoNodeSvg('wired', 18), '有线 LAN', () => ctx.store.navigate('clients/list'));
  const brSec = mkBranch(renderUiIconSvg('shield', 18), 'IPsec 硬件隧道', () => ctx.store.navigate(secRoute));
  const wfN = el('b', null, '0'), wdN = el('b', null, '0'), secBadge = renderBadge('muted', '待命');
  brWifi.right.appendChild(wfN); brWifi.right.appendChild(document.createTextNode(' 台'));
  brWired.right.appendChild(wdN); brWired.right.appendChild(document.createTextNode(' 台'));
  brSec.right.appendChild(secBadge);

  const card = renderCard(
    cardHead('网络总览', bdg, el('div', 'row ov-hero-ops', rttPill, auditB, cta)),
    el('div', null, alertH, el('div', 'topo-hero', upCard, flWrap, coreCard, fkWrap, el('div', 'topo-branches', brWifi.el, brWired.el, brSec.el))),
    null,
    'topo-card ov-span-12'
  );

  function update(ov, clients) {
    const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
    const netUp = Boolean(home.internet?.up ?? wan.up), pi = ponInfo(pon), wIf = String(wan.ifname || '').trim();
    const isPhys = Boolean(!pi.online && (wan.up || netUp) && wIf && !/^pon/i.test(wIf) && wIf !== 'eth0');
    const wp = isPhys && Array.isArray(home.ports) ? home.ports.find((p) => String(p?.name || '').toLowerCase() === wIf.split('.')[0].toLowerCase()) : null;
    const wSpd = wp?.up ? portSpeed(wp) : '';
    const rxBps = pos(wan.rx_bps), txBps = pos(wan.tx_bps), totBps = rxBps + txBps;
    const rttVal = wan.rtt_ms != null && !Number.isNaN(+wan.rtt_ms) ? +wan.rtt_ms : null;

    const [tone, ht, nextR, ctaT, ctaC] = !netUp
      ? ['danger', '外网未连接', 'wan/multiwan', '宽带设置 →', 'btn btn-sm btn-primary']
      : wf.degraded ? ['warn', wf.badge, 'wireless/radios', '检查无线设置 →', 'btn btn-sm btn-primary']
      : ['ok', wf.wifi7.active ? '网络正常 · Wi-Fi 7 MLO' : home.internet?.bridge_mode ? '网络正常 · 光猫桥接' : pi.online ? `网络正常 · ${pi.short} ${pi.stateTag}` : '网络正常', 'clients/list', '终端管理 →', 'btn btn-sm btn-ghost'];
    route = nextR; txt(cta, ctaT); cls(cta, ctaC);
    cls(bdg, `badge badge-${tone}`); cls(dot, `status-dot is-${tone}`); txt(lbl, ht);

    if (rttVal != null) {
      const rTone = rttVal < 30 ? 'ok' : rttVal < 80 ? 'info' : 'warn';
      cls(rttPill, `badge badge-${rTone} mono ov-rtt-pill`);
      txt(rttPill, `RTT ${rttVal.toFixed(1)} ms`);
      vis(rttPill, true);
    } else {
      vis(rttPill, false);
    }

    const nk = wf.degraded ? `${wf.badge}:${wf.reason}` : '';
    if (nk !== key) { key = nk; clearEl(alertH); if (nk) alertH.appendChild(renderAlert('warn', wf.badge, wf.reason)); vis(alertH, Boolean(nk)); }

    // Stage 1: Optical / WAN Ingress
    upRoute = isPhys ? 'wan/interfaces' : 'wan/pon';
    if (isPhys !== upPhys) { upPhys = isPhys; clearEl(upTile); upTile.appendChild(renderTopoNodeSvg(isPhys ? 'wired' : 'fiber', 20)); }
    const rxVal = pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? +pon.rx_dbm : null;
    const ponRxBad = pi.online && rxVal != null && (rxVal < -27 || rxVal > -6);
    const ponRxWarn = pi.online && rxVal != null && !ponRxBad && (rxVal < -24 || rxVal > -8);
    const upTone = (!netUp && !pi.online) ? 'danger' : ponRxBad ? 'danger' : (!netUp || ponRxWarn) ? 'warn' : 'ok';
    cls(upDot, `status-dot is-${upTone}`);
    txt(upK, isPhys ? `WAN ${wIf.toUpperCase()}` : 'OLT 光路');
    setBadge(upPill, upTone === 'danger' ? 'danger' : upTone === 'warn' ? 'warn' : 'ok',
      isPhys ? (wSpd || '已连接') : pi.online ? `${pi.short} ${pi.stateTag}` : (pon.state || 'O1 离线'));
    txt(upMain, pi.online
      ? fmtDbm(pon.rx_dbm, '光功率未采集')
      : isPhys ? (wSpd || '已联网')
      : (pon.state || '等待注册'));
    if (pi.online && rxVal != null) {
      const pct = Math.max(6, Math.min(100, Math.round(((rxVal + 32) / 27) * 100)));
      upMarginFill.style.width = `${pct}%`;
      upMarginFill.style.background = ponRxBad ? 'var(--danger)' : ponRxWarn ? 'var(--warn)' : 'var(--ok)';
      vis(upMarginBar, true);
    } else {
      vis(upMarginBar, false);
    }
    txt(upSub, pi.online
      ? `${pon.olt_vendor ? `OLT ${pon.olt_vendor} · ` : ''}${home.internet?.bridge_mode ? 'L2 桥接' : (wIf || pi.cap)}`
      : isPhys ? `${wIf} · ${netUp ? '宽带在线' : '未拨号'}` : '请检查光纤与光猫注册状态');

    // Adaptive flow speed
    const linkAlive = netUp || pi.online || isPhys;
    const dur = flowDurForBps(totBps);
    const durStr = `${dur.toFixed(2)}s`;
    if (Math.abs(dur - lastDur) >= 0.08) {
      lastDur = dur;
      flDn.style.animationDuration = durStr;
      flUl.style.animationDuration = `${(dur * 1.15).toFixed(2)}s`;
      fkTopP.style.animationDuration = durStr;
      fkMidP.style.animationDuration = `${(dur * 1.05).toFixed(2)}s`;
      fkBotP.style.animationDuration = `${(dur * 1.1).toFixed(2)}s`;
    }
    vis(flDn, linkAlive);
    vis(flUl, linkAlive && txBps >= 8000);
    flRail.setAttribute('stroke', linkAlive ? 'var(--trace)' : 'var(--border)');
    flHead.setAttribute('stroke', linkAlive ? 'var(--chart-down)' : 'var(--muted)');
    txt(flLabel, totBps >= 1000 ? `↓${fmtShortSpeed(rxBps)} ↑${fmtShortSpeed(txBps)}` : (pi.online ? pi.cap : isPhys ? (wSpd || 'WAN') : '光路'));

    // Stage 2: FerroOS 6.0 Iron Core
    const fVer = String(m.ferro6?.version || '6.0').replace(/^(\d+\.\d+)\.0$/, '$1');
    const coreErr = !netUp || m.sec.hwErrors > 0;
    const coreWarn = !coreErr && (m.l2Rejected || m.woe.errors > 0 || (m.cTot != null && m.cTot >= 85));
    const coreState = coreErr ? 'danger' : coreWarn ? 'warn' : 'ok';
    if (coreState !== lastCoreState) {
      lastCoreState = coreState;
      clearEl(coreIc);
      coreIc.appendChild(renderBrandLogoSvg({ size: 44, variant: 'core', state: coreState }));
    }
    cls(coreDot, `status-dot is-${coreState}`);
    txt(coreK, `FerroOS ${fVer} 铁核`);
    const modName = (home.device?.model || ctx.board?.model || 'FerroOS').replace(/^ZTE\s+ZXEN\s+/i, '').trim() || 'FerroOS';
    setBadge(coreModel, 'info', modName);
    txt(coreMain, m.l2Rejected
      ? 'L2 桥降级 · 回退 CPU'
      : m.hasFt ? `转发硬解 ${m.ftPct}% (${m.ftHw}/${m.ftTot})`
      : m.hwF > 0 ? `硬解 ${m.hwR.text}`
      : m.l2Active ? `L2 硬件桥 (${m.l2brPonBridges})`
      : m.hwR.text);

    cls(chNpu.d, `status-dot is-${m.l2Rejected ? 'warn' : (m.hasFt || m.hwF > 0 || m.l2Active) ? 'ok' : 'muted'}`);
    txt(chNpu.t, m.hasFt ? `NPU ${m.ftPct}%` : 'NPU');
    cls(chWoe.d, `status-dot is-${m.woe.errors > 0 ? 'danger' : m.woe.active ? 'ok' : 'muted'}`);
    txt(chWoe.t, m.woe.active ? `WOE ${m.woe.stas}` : 'WOE');
    vis(chSec.el, m.sec.present);
    cls(chSec.d, `status-dot is-${m.sec.hwErrors > 0 ? 'danger' : m.sec.active ? 'ok' : 'muted'}`);
    txt(chSec.t, m.sec.active ? 'SEC 硬解' : 'SEC 待命');

    // Stage 3: Egress Branches
    let wc = +(home.clients?.wireless ?? m.npu.wifi?.stas ?? 0), lc = +(home.clients?.wired ?? 0);
    if (Array.isArray(clients)) {
      const on = clients.filter((c) => c && c.online !== false);
      wc = on.filter(isWifi).length;
      lc = on.filter(isWired).length;
    }
    cls(brWifi.dot, `status-dot is-${wf.degraded ? 'warn' : wf.tone === 'ok' ? 'ok' : 'muted'}`);
    txt(brWifi.title, wf.wifi7.active ? 'Wi-Fi 7 MLO' : '无线终端');
    txt(brWifi.sub, wf.detail);
    txt(wfN, String(wc));

    cls(brWired.dot, `status-dot is-${lc > 0 ? 'ok' : 'muted'}`);
    txt(brWired.sub, '2.5G + 千兆 LAN');
    txt(wdN, String(lc));

    secRoute = m.sec.present ? 'security/vpn' : 'security/proxy';
    const secTone = m.sec.hwErrors > 0 ? 'danger' : m.sec.active ? 'ok' : m.sec.present ? 'info' : 'muted';
    cls(brSec.dot, `status-dot is-${secTone}`);
    txt(brSec.title, m.sec.present ? 'IPsec 硬件隧道' : '加密与代理隧道');
    txt(brSec.sub, m.sec.active
      ? `BTTL SEC · ${fmtCount(m.sec.hwPackets)} 包`
      : m.sec.present ? 'BTTL SEC 硬件加密待命' : 'IPsec / WireGuard / 代理');
    setBadge(secBadge, secTone, m.sec.hwErrors > 0 ? `${m.sec.hwErrors} 错` : m.sec.active ? '硬解' : m.sec.present ? '待命' : '未启用');

    vis(fkTopP, linkAlive && wc > 0);
    vis(fkMidP, linkAlive && lc > 0);
    vis(fkBotP, linkAlive && m.sec.active);
  }
  return { el: card, update };
}

/* ── Row 2 Left [6 cols]: Real-Time Throughput Oscilloscope + 1-Line WAN Meta ── */

function createTrafficCtrl(ctx) {
  const W = 600, H = 148, pT = 16, baseY = H - 10, midY = (pT + baseY) / 2, id = ++svgUid;
  const gD = `fDl${id}`, gU = `fUl${id}`, bdg = renderBadge('info', '峰值 ↓ 0 bps · ↑ 0 bps');
  const mkKpi = (c, ic, l, u, hasT) => {
    const v = el('span', 'mono', hasT ? '0' : '--'), ue = el('span', 'sk-unit', u), t = hasT ? el('span', 'sk-total mono', '累计 --') : null;
    return { v, u: ue, t, el: el('div', `speed-kpi${c ? ` ${c}` : ''}`, el('div', 'sk-head', el('span', 'sk-arrow', renderUiIconSvg(ic, 13)), l, t), el('div', 'sk-num', v, ue)) };
  };
  const kDl = mkKpi('', 'down', '下行速率', 'bps', 1), kUl = mkKpi('is-up', 'up', '上行速率', 'bps', 1), kRt = mkKpi('is-ping', 'latency', '延迟', 'ms', 0);

  const grad = (gid, c, op) => sEl('linearGradient', { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 }, sEl('stop', { offset: '0%', 'stop-color': c, 'stop-opacity': op }), sEl('stop', { offset: '100%', 'stop-color': c, 'stop-opacity': '0.01' }));
  const mkP = (a) => sEl('path', { d: '', ...a });
  const dlA = mkP({ fill: `url(#${gD})` }), ulA = mkP({ fill: `url(#${gU})` });
  const dlL = mkP({ fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke' });
  const ulL = mkP({ fill: 'none', stroke: 'var(--chart-up)', 'stroke-width': 1.8, 'vector-effect': 'non-scaling-stroke' });
  const gl = (y, st, da) => sEl('line', { x1: 0, y1: y, x2: W, y2: y, stroke: st, ...(da ? { 'stroke-dasharray': da } : {}) });
  const svg = sEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none' },
    sEl('defs', {}, grad(gD, 'var(--chart-down)', '0.20'), grad(gU, 'var(--chart-up)', '0.16')),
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
  const box = h('div', { class: 'chart-box', tabindex: '0', 'aria-label': '实时流量' }, svg, scale, gV, dDl, dUl, tip);

  // Carbon M7: 1-line compact WAN telemetry footer (no redundant 4-cell Optical DDM grid)
  const wanMetaL = el('span', 'mono t-micro t-muted ov-wan-meta-l', 'WAN 待采集');
  const wanMetaR = el('span', 'mono t-micro t-muted ov-wan-meta-r', '');
  const wanStrip = el('div', 'ov-wan-meta', wanMetaL, wanMetaR);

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
  const pick = (e) => { const r = box.getBoundingClientRect?.(); if (r?.width && pts.length >= 2) show(Math.round(Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * (pts.length - 1))); };
  box.addEventListener('pointermove', pick); box.addEventListener('pointerdown', pick);
  box.addEventListener('pointerleave', hide); box.addEventListener('blur', hide);
  box.addEventListener('keydown', (e) => {
    if (!pts.length) return;
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); show(idx < 0 ? pts.length - 1 : idx + (e.key === 'ArrowRight' ? 1 : -1)); }
    else if (e.key === 'Escape') hide();
  });

  const card = renderCard(cardHead('实时流量', bdg, ghostNav(ctx, 'traffic/history', '流量统计 →')),
    el('div', 'traffic-body', el('div', 'speed-row', kDl.el, kUl.el, kRt.el), box, wanStrip), null, 'ov-span-6');
  const setP = (l, a, c) => { const d = bezierPath(c, pT, baseY); l.setAttribute('d', d); a.setAttribute('d', `${d} L ${W},${baseY} L 0,${baseY} Z`); };

  function update(ov) {
    const home = ov?.home || {}, wan = home.wan || {}, pon = home.pon || {}, pi = ponInfo(pon);
    const s = syncTraffic(ov), last = s[s.length - 1] || { rx: 0, tx: 0 };
    const dn = fmtSpeedPair(wan.rx_bps != null ? +wan.rx_bps : last.rx), up = fmtSpeedPair(wan.tx_bps != null ? +wan.tx_bps : last.tx);
    txt(kDl.v, dn.val); txt(kDl.u, dn.unit); txt(kDl.t, `累计 ${fmtBytes(wan.rx_bytes)}`);
    txt(kUl.v, up.val); txt(kUl.u, up.unit); txt(kUl.t, `累计 ${fmtBytes(wan.tx_bytes)}`);
    txt(kRt.v, wan.rtt_ms != null ? (+wan.rtt_ms).toFixed(1) : '--');

    pts = s.length >= 2 ? s : [{ rx: last.rx, tx: last.tx, ts: '' }, { rx: last.rx, tx: last.tx, ts: '' }];
    let pRx = 0, pTx = 0;
    pts.forEach((p) => { if (p.rx > pRx) pRx = p.rx; if (p.tx > pTx) pTx = p.tx; });
    const pd = fmtSpeedPair(pRx), pu = fmtSpeedPair(pTx);
    txt(bdg, `峰值 ↓ ${pd.val} ${pd.unit} · ↑ ${pu.val} ${pu.unit}`);

    const t = Math.max(250_000, Math.max(pRx, pTx) * 1.15), pw = 10 ** Math.floor(Math.log10(t)), f = t / pw;
    const maxV = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * pw;
    const xAt = (i) => (pts.length <= 1 ? 0 : (i / (pts.length - 1)) * W), yAt = (v) => pT + (1 - Math.min(1, v / maxV)) * (baseY - pT);
    cDl = pts.map((p, i) => [xAt(i), yAt(p.rx)]); cUl = pts.map((p, i) => [xAt(i), yAt(p.tx)]);
    setP(dlL, dlA, cDl); setP(ulL, ulA, cUl);
    const t1 = fmtSpeedPair(maxV), t2 = fmtSpeedPair(maxV / 2);
    txt(sTop, `${t1.val} ${t1.unit}`); txt(sMid, `${t2.val} ${t2.unit}`);

    const wIf = String(wan.ifname || '').trim();
    const wIp = String(wan.ip || wan.ipv4 || '').trim();
    const leftParts = [
      wIf ? `WAN ${wIf}` : (pi.online ? `${pi.short} ${pi.stateTag}` : 'WAN'),
      home.internet?.bridge_mode ? 'L2 桥接' : (wan.proto ? String(wan.proto).toUpperCase() : ''),
      wIp,
    ].filter(Boolean);
    const rightParts = [
      pon.tx_dbm != null && !Number.isNaN(+pon.tx_dbm) ? `TX ${fmtDbm(pon.tx_dbm)}` : '',
      pon.rx_dbm != null && !Number.isNaN(+pon.rx_dbm) ? `RX ${fmtDbm(pon.rx_dbm)}` : '',
    ].filter(Boolean);
    txt(wanMetaL, leftParts.join(' · ') || 'WAN 实时采样');
    txt(wanMetaR, rightParts.join(' / '));
    vis(wanMetaR, Boolean(rightParts.length));
    if (idx >= 0) show(Math.min(idx, pts.length - 1));
  }
  return { el: card, update };
}

/* ── Row 2 Right [6 cols]: Silicon Core, 4-Segment RAM, Triple Engines & Thermal ── */

function createSiliconCtrl(ctx, getOv, getClients) {
  const bdg = renderBadge('muted', '负载 --'), c0 = makeCorePill(0, true), c1 = makeCorePill(1, true);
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

  const shieldTxt = el('span', 'mono', 'FerroOS 6.0.1 · Schema v14 · 8 域事务护盾');
  const shieldFoot = el('div', 'ferro6-shield',
    el('div', 'ferro6-shield-id', renderUiIconSvg('shield', 13), shieldTxt),
    el('div', 'ferro6-shield-ops',
      btn('ferro6-link', '全链路体检', () => openHealthAuditModal(ctx, getOv(), getClients())),
      btn('ferro6-link', '事务账本 →', () => ctx.store.navigate('system/ledger'))));

  const card = renderCard(cardHead('系统与硬件加速', bdg, ghostNav(ctx, 'overview/resources', '系统资源 →')), el('div', 'sys-body',
    el('div', 'dual-core-grid', c0.el, c1.el),
    mRow,
    el('div', 'core-pill ov-npu-card',
      el('div', 'spread ov-npu-head', el('b', 't-body', 'NPU 硬件加速'), zTxt),
      bar.el,
      el('div', 'spread ov-npu-meta', el('div', 'npu-sub-col', npuPrimary, sub), fc),
      engStrip),
    el('div', 'thermal-strip', ...therms.map((t) => t.el)),
    shieldFoot), null, 'ov-span-6');

  function update(ov) {
    const m = extractSys(ov);
    setBadge(bdg, m.sirq != null && m.sirq >= 30 ? 'warn' : 'muted', `负载 ${m.cpu.load1 ?? m.npu.system?.load1 ?? '--'}${m.sirq != null ? ` · 软中断 ${m.sirq}%` : ''}`);
    c0.update(m.mhz0, m.c0); c1.update(m.mhz1, m.c1);

    // 4-color precision memory bar + inline breakdown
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
      txt(zTxt, 'L2 桥被拒'); zTxt.style.color = 'var(--amber)'; bar.update(zcW, 'amber');
      txt(npuPrimary, `pon_omci_unmapped (${m.l2brUnmappedRejects || 1})`);
      txt(sub, `回退 CPU 软桥接${m.hwF > 0 ? ` · L3 硬解 ${m.hwR.text}` : ''}`);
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
      txt(npuPrimary, `L2 硬件直通${m.l2brD13uArmed ? ' · D13U' : ''}`);
      txt(sub, `ZCAM ${m.zcU}/${m.zcC}`);
    } else {
      txt(zTxt, m.hwR.text); zTxt.style.color = m.ctTot > 0 ? 'var(--amber)' : 'var(--muted)'; bar.update(zcW, m.ctTot > 0 ? 'amber' : 'blue');
      txt(npuPrimary, `ZCAM ${m.zcU}/${m.zcC}`);
      txt(sub, `活跃连接 ${m.ctTot} 条`);
    }
    vis(fc, m.fullconeOn);

    // Triple Hardware Engine Live Grid
    const npuTone = m.l2Rejected ? 'warn' : (m.hasFt || m.hwF > 0 || m.l2Active) ? 'ok' : 'muted';
    cls(eNpu.dot, `status-dot is-${npuTone}`);
    txt(eNpu.val, m.hasFt ? `硬解 ${m.ftPct}%` : m.hwF > 0 ? `硬解 ${m.hwR.pct ?? 0}%` : m.l2Active ? 'L2 硬件桥' : '未命中');
    txt(eNpu.sub, `硬件流 ${m.ddrF}${m.fullconeOn ? ' · FullCone' : ''}`);

    const woeTone = m.woe.errors > 0 ? 'warn' : m.woe.active ? 'ok' : 'muted';
    cls(eWoe.dot, `status-dot is-${woeTone}`);
    txt(eWoe.val, m.woe.active ? `${m.woe.stas} STA · ${m.woe.errors} 错` : '未激活');
    txt(eWoe.sub, m.woe.active ? '无线硬转发' : 'CPU 路径');
    eWoe.val.style.color = m.woe.errors > 0 ? 'var(--amber)' : '';

    vis(eSec.el, m.sec.present);
    const secTone = m.sec.hwErrors > 0 ? 'danger' : m.sec.active ? 'ok' : 'muted';
    cls(eSec.dot, `status-dot is-${secTone}`);
    txt(eSec.val, m.sec.active ? `${fmtCount(m.sec.hwPackets)} 包 · ${m.sec.hwErrors} 错` : '待命');
    txt(eSec.sub, m.sec.active ? '硬件加密加速' : 'BTTL SEC 就绪');
    eSec.val.style.color = m.sec.hwErrors > 0 ? 'var(--red)' : '';

    m.therms.forEach((v, i) => therms[i].update(v));

    const f6 = m.ferro6 || {};
    txt(shieldTxt, `FerroOS ${f6.version || '6.0.1'} · Schema v${f6.schema_version || 14} · ${f6.tx_domains || 8} 域事务护盾`);
  }
  return { el: card, update };
}

/* ── Row 3 Left [6 cols]: UniFi Flat CAD Physical Port Rack ── */

function createPortsCtrl(ctx, getOv) {
  const bdg = renderBadge('muted', '0/6 已连接'), grid = el('div', 'ports-grid cols-3');
  const legend = el('div', 'ov-rack-legend t-micro mono',
    el('span', 'ov-leg-item', el('i', 'status-dot is-info'), '光路 / SFP'),
    el('span', 'ov-leg-item', el('i', 'status-dot is-ok'), '已协商连接'),
    el('span', 'ov-leg-tip', '点击端口查看 DDM 与模式'));
  const body = el('div', 'ov-rack-body', el('div', 'ov-rack-bezel', grid), legend);
  const card = renderCard(cardHead('物理端口', bdg, ghostNav(ctx, 'wan/interfaces', '管理接口 →')), body, null, 'ov-span-6');
  let key = '', map = new Map();

  function update(ov, fttr) {
    const list = buildPorts(ctx, ov, fttr), n = list.filter((p) => p.up).length;
    setBadge(bdg, n > 0 ? 'info' : 'muted', `${n}/${list.length} 已连接`);
    cls(grid, list.length <= 6 ? 'ports-grid cols-3' : 'ports-grid');
    const nk = list.map((p) => p.name).join('|');
    if (nk !== key) {
      key = nk; map = new Map(); clearEl(grid);
      for (const p of list) {
        const led = el('i', 'status-dot');
        const ic = el('span', 'ov-port-ic'), nm = el('b'), sp = el('small', 'mono'), cp = el('small', 'ov-port-cap');
        let cur = p;
        const b = btn('port-tile', [el('div', 'ov-port-top', led, nm), ic, sp, cp], () => openPortModal(ctx, cur, getOv()));
        map.set(p.name, { b, led, ic, nm, sp, cp, sig: '', set: (x) => { cur = x; } });
        grid.appendChild(b);
      }
    }
    for (const p of list) {
      const r = map.get(p.name);
      if (!r) continue;
      r.set(p);
      const isOpt = p.name === 'pon' || p.name === 'fttr0' || p.name === 'fttr' || p.name === 'sfp';
      const k = p.name === 'pon' ? ' is-pon' : p.name === 'fttr0' || p.name === 'fttr' ? ' is-fttr' : p.name === 'sfp' ? ' is-sfp' : '';
      cls(r.b, `port-tile${p.up ? ' is-up' : ''}${p.running ? ' is-running' : ''}${k}`);
      cls(r.led, `status-dot${p.up ? (isOpt ? ' is-info' : ' is-ok') : p.running ? ' is-info' : ''}`);
      txt(r.nm, p.label || String(p.name).toUpperCase()); txt(r.sp, portSpeed(p)); txt(r.cp, p.cap || '');
      const sg = `${Boolean(p.up)}:${p.speed || 0}:${Boolean(p.running)}:${Boolean(p.present)}`;
      if (sg !== r.sig) { r.sig = sg; clearEl(r.ic); r.ic.appendChild(renderPortVisualSvg(p.name, Boolean(p.up), p.speed, { running: p.running, present: p.present })); }
    }
  }
  return { el: card, update };
}

/* ── Row 3 Right [6 cols]: Ranked Horizontal Live Apps Telemetry (Zero Orphan Tiles) ── */

function createAppsCtrl(ctx) {
  const bdg = renderBadge('muted', '空闲');
  const host = el('div', 'ov-apps-host');
  const card = renderCard(cardHead('活跃应用', bdg, ghostNav(ctx, 'traffic/apps', '应用管控 →')), host, null, 'ov-span-6');
  let key = '', refs = [];

  function update(ov) {
    const list = getLiveApps(ov), warm = Boolean(ov?.live_apps_warming);
    setBadge(bdg, list.length ? 'ok' : warm ? 'info' : 'muted', list.length ? `实时 ${list.length}` : warm ? '采集中' : '空闲');
    if (!list.length) {
      const nk = warm ? 'w' : 'i';
      if (key !== nk) { key = nk; refs = []; clearEl(host); host.appendChild(el('div', 'empty-box', warm ? '正在采集实时活跃流量（约 5 秒）…' : '暂无活跃应用流量')); }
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

/* ── Row 4 [12 cols]: Latency Health Radar ── */

function createRadarCtrl(onRefresh) {
  const bdg = renderBadge('muted', '待探测'), refB = btn('btn btn-sm', '刷新探测', () => onRefresh(true)), host = el('div');
  const card = renderCard(cardHead('延迟健康雷达', bdg, refB), host, null, 'topo-card ov-span-12');
  let key = '', refs = [];

  function update({ loading, targets, error, updatedAt }) {
    refB.disabled = Boolean(loading); txt(refB, loading ? '探测中…' : '刷新探测');
    const list = Array.isArray(targets) ? targets : [];
    const swap = (k, node) => { if (key !== k) { key = k; refs = []; clearEl(host); host.appendChild(node); } };
    if (error && !list.length) { setBadge(bdg, 'danger', '异常'); return swap(`e:${error}`, renderAlert('warn', '延迟探测失败', error)); }
    if (loading && !list.length) { setBadge(bdg, 'info', '探测中'); return swap('l', el('div', 'empty-box', '正在探测多节点延迟…')); }
    if (!list.length) { setBadge(bdg, 'muted', '未采集'); return swap('0', el('div', 'empty-box', '暂无探测数据')); }

    setBadge(bdg, error ? 'warn' : 'ok', updatedAt ? `更新 ${fmtClock(updatedAt)}` : `${list.length} 节点`);
    const nk = list.map((t) => `${t?.label || ''}:${t?.host || ''}`).join('|');
    if (nk !== key) {
      key = nk; refs = []; clearEl(host);
      const grid = el('div', list.length >= 4 ? 'ov-radar-strip cols-4' : 'ov-radar-strip cols-3');
      for (const t of list) {
        const l = el('span'), b = renderBadge('muted', '--'), v = el('div', 'rn-ms mono', '--'), s = el('div', 'rn-host mono', t?.host || '--');
        const fill = el('i');
        refs.push({ l, b, v, s, fill });
        grid.appendChild(el('div', 'radar-node', el('div', 'rn-top', l, b), v, el('div', 'meter-track ov-radar-meter', fill), s));
      }
      host.appendChild(grid);
    }
    list.forEach((t, i) => {
      const r = refs[i];
      if (!r) return;
      const ms = t?.ok && t.rtt_ms != null && Number.isFinite(+t.rtt_ms) ? +t.rtt_ms : null;
      const [tone, label, barCol] = ms == null ? ['danger', '超时', 'var(--danger)']
        : ms < 25 ? ['ok', '极佳', 'var(--ok)']
        : ms < 60 ? ['ok', '良好', 'var(--ok)']
        : ms < 120 ? ['warn', '偏高', 'var(--warn)']
        : ['danger', '拥堵', 'var(--danger)'];
      const pct = ms == null ? 100 : Math.max(8, Math.min(100, Math.round((ms / 150) * 100)));
      txt(r.l, t?.label || '节点'); setBadge(r.b, tone, label);
      cls(r.v, `rn-ms mono text-${tone}`); txt(r.v, ms == null ? '无响应' : `${ms.toFixed(1)} ms`); txt(r.s, t?.host || '--');
      r.fill.style.width = `${pct}%`;
      r.fill.style.background = barCol;
    });
  }
  return { el: card, update };
}

/* ── Row 5 [12 cols]: Online Clients (Desktop Table -> Automatic Mobile Stacked Cards) ── */

function createClientsCtrl(ctx) {
  const bdg = renderBadge('info', '0 台在线'), host = el('div');
  const card = renderCard(cardHead('在线终端', bdg, ghostNav(ctx, 'clients/list', '全部终端 →')), host, null, 'topo-card ov-span-12');
  let key = '';

  function update(clients, err = '') {
    const on = (Array.isArray(clients) ? clients : []).filter((c) => c && c.online !== false);
    const wc = on.filter(isWifi).length;
    txt(bdg, `${on.length} 台 · 无线 ${wc} / 有线 ${on.filter(isWired).length}`);
    if (err && !on.length) {
      if (key !== `e:${err}`) { key = `e:${err}`; clearEl(host); host.appendChild(renderAlert('warn', '无法加载在线终端', err)); }
      return;
    }
    const list = [...on].sort((a, b) => (+(b.active_conns || 0) - +(a.active_conns || 0)) || (+(b.rx_bit_s || 0) - +(a.rx_bit_s || 0))).slice(0, 8);
    const nk = `${on.length}|` + list.map((c) => [c.mac, c.ip, c.hostname, c.vendor, c.device_model, c.device_category, clientAccess(c), c.connection, c.wifi_standard, c.band, c.mld_sta, c.via_mesh, c.is_mesh_node, c.interface, c.port_label, c.signal_dbm, c.rx_rate_mbps, c.tx_rate_mbps, c.active_conns, c.hw_offload_conns, c.download_bit_s, c.blocked].join()).join(';');
    if (nk === key) return;
    key = nk; clearEl(host);
    if (!list.length) { host.appendChild(el('div', 'empty-box', '暂无在线终端')); return; }

    host.appendChild(renderDataTable([
      {
        key: 'hostname', label: '设备',
        render: (c) => {
          const n = c.hostname && c.hostname !== '*' ? c.hostname : c.mac || '终端';
          const tag = c.device_model || c.vendor || c.os_hint || '';
          const subTag = tag && !n.toLowerCase().includes(tag.toLowerCase()) ? tag : '';
          return el('div', 'ov-cli-cell',
            renderDeviceIconSvg(n || c.vendor, clientAccess(c), isMlo(c), c.device_category || '', 32),
            el('div', 'ov-min0',
              el('div', 'row ov-cli-name', el('span', 't-body', n), c.download_bit_s > 0 || c.upload_bit_s > 0 ? renderBadge('warn', '限速') : null, c.blocked ? renderBadge('danger', '断网') : null),
              el('div', 'mono t-micro t-muted ov-cli-sub', [c.mac || '--', subTag].filter(Boolean).join(' · '))));
        },
      },
      { key: 'ip', label: 'IP', mono: true },
      {
        key: 'access_type', label: '接入',
        render: (c) => {
          if (c.is_mesh_node) {
            return renderBadge(isFttrSubNode(c) ? 'info' : 'ok', isFttrSubNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点');
          }
          const label = accessLabel(c);
          const tone = isMlo(c) || label.includes('Wi-Fi 7') ? 'info' : isWifi(c) ? 'ok' : 'muted';
          return renderBadge(tone, label);
        },
      },
      {
        key: 'signal_dbm', label: '信号 / 速率',
        render: (c) => {
          if (hasSignal(c)) return renderSignalBars(c.signal_dbm);
          const rx = parsePosMbps(c.rx_rate_mbps);
          const tx = parsePosMbps(c.tx_rate_mbps);
          if (!Number.isNaN(rx) && !Number.isNaN(tx)) return el('span', 'mono hint', `${fmtMbpsVal(rx)}/${fmtMbpsVal(tx)}M`);
          if (!Number.isNaN(tx)) return el('span', 'mono hint', `↑${fmtMbpsVal(tx)}M`);
          if (!Number.isNaN(rx)) return el('span', 'mono hint', `↓${fmtMbpsVal(rx)}M`);
          return el('span', 'hint', isWifi(c) ? '已关联' : isWired(c) ? '有线直连' : '--');
        },
      },
      { key: 'conns', label: '连接', render: (c) => el('div', 'row ov-cli-conns', el('span', 'mono', `${c.active_conns ?? 0}`), +(c.hw_offload_conns || 0) > 0 ? renderBadge('ok', `硬解 ${c.hw_offload_conns}`) : null) },
      { key: 'actions', label: '操作', align: 'right', render: (c) => btn('btn btn-sm btn-ghost', '详情', () => openClientModal(ctx, c)) },
    ], list, '暂无在线设备'));
  }
  return { el: card, update };
}

/* ── Sub-View: Active Connections ── */

async function renderConnectionsSub(ctx, root) {
  let rows = [], ok = true, err = '', mode = 'all';
  const bdg = renderBadge('info', '加载中…'), refB = btn('btn btn-sm', '刷新', () => load(false));
  const errH = el('div'), host = el('div'), sub = el('span', 'hint mono'), tabsH = el('div');
  const qIn = h('input', { class: 'input filter-input', type: 'search', placeholder: '筛选 IP、端口或协议…', onInput: () => paint() });
  const tabs = [{ id: 'all', label: '全部' }, { id: 'hw', label: 'NPU 硬解' }, { id: 'sw', label: '软件快转' }, { id: 'cpu', label: 'CPU' }];

  const paintTabs = () => { clearEl(tabsH); tabsH.appendChild(renderTabs(tabs, mode, (m) => { mode = m; paintTabs(); paint(); })); };
  function paint() {
    clearEl(errH); clearEl(host);
    if (err) {
      setBadge(bdg, 'danger', '失败');
      return errH.appendChild(el('div', 'stack', renderAlert('danger', '无法读取活跃连接', err), el('div', 'row', btn('btn btn-sm btn-primary', '重试', () => load(false)))));
    }
    const hw = rows.filter((r) => r.hw_offload).length, sw = rows.filter((r) => !r.hw_offload && r.sw_offload).length;
    setBadge(bdg, ok ? 'info' : 'warn', ok ? `共 ${rows.length} 条` : `前 ${rows.length} 条（截断）`);
    txt(sub, `硬解 ${hw} · 快转 ${sw} · CPU ${rows.length - hw - sw}`);
    const kw = String(qIn.value || '').trim().toLowerCase();
    const list = rows.filter((r) => (mode === 'all' || (mode === 'hw' ? r.hw_offload : mode === 'sw' ? (!r.hw_offload && r.sw_offload) : (!r.hw_offload && !r.sw_offload)))
      && (!kw || `${r.proto} ${r.src} ${r.sport} ${fmtEndpoint(r.src, r.sport)} ${r.dst} ${r.dport} ${fmtEndpoint(r.dst, r.dport)} ${r.reply_src || ''} ${r.reply_dst || ''} ${r.state}`.toLowerCase().includes(kw)));
    host.appendChild(renderDataTable([
      { key: 'proto', label: '协议', mono: true },
      { key: 'src', label: '源地址', mono: true, render: (r) => fmtEndpoint(r.src, r.sport) },
      { key: 'dst', label: '目标地址', mono: true, render: (r) => fmtEndpoint(r.dst, r.dport) },
      { key: 'state', label: '状态' },
      { key: 'bytes', label: '流量 / 包', mono: true, render: (r) => (r.bytes > 0 || r.packets > 0 ? `${fmtBytes(r.bytes)} · ${r.packets}` : '--') },
      { key: 'hw_offload', label: '路径', render: (r) => renderBadge(r.hw_offload ? 'ok' : r.sw_offload ? 'info' : 'muted', r.hw_offload ? 'NPU 硬解' : r.sw_offload ? '软件快转' : 'CPU') },
    ], list, rows.length ? '无匹配连接' : '暂无活跃连接'));
  }

  function applyData(d) {
    rows = (Array.isArray(d?.connections) ? d.connections : []).sort((a, b) => +(b.bytes || 0) - +(a.bytes || 0));
    ok = d?.complete !== false;
    err = '';
    preserveUiState(host, paint);
  }
  async function load(silent = false) {
    if (!silent) { refB.disabled = true; txt(refB, '刷新中…'); }
    err = '';
    try {
      const d = await ctx.api.get('/api/overview/connections?limit=200');
      rows = (Array.isArray(d?.connections) ? d.connections : []).sort((a, b) => +(b.bytes || 0) - +(a.bytes || 0));
      ok = d?.complete !== false;
    } catch (e) { if (!silent) { err = String(e?.message || e || '请求失败'); rows = []; } }
    finally { if (!silent) { refB.disabled = false; txt(refB, '刷新'); } preserveUiState(host, paint); }
  }
  createAutoRefresh({ root, ctx, event: 'connections.delta', onData: applyData, intervalMs: 5000, onTick: () => load(true) });
  paintTabs(); await load(false);
  return renderCard(cardHead('活跃连接', bdg, refB), el('div', 'stack', el('div', 'spread', el('div', 'row', tabsH, sub), qIn), errH, host));
}

/* ── Sub-View: System Resources (Lean Declarative + Honest Telemetry) ── */

function renderResourcesBody(ctx, ov) {
  const m = extractSys(ov), dev = m.home.device || {}, wf = deriveWifiStatus(ov);
  const [gL, gT] = GOV_MAP[m.gov] || [m.gov || '未采集', 'muted'], gF = m.gov ? `${gL} (${m.gov})` : '未采集';
  const fT = +(dev.overlay_total_kb || 0), fF = +(dev.overlay_free_kb || 0), fU = Math.max(0, fT - fF);

  let pV = null, pL = '';
  m.therms.forEach((v, i) => { if (v != null && !Number.isNaN(+v) && (pV == null || +v > pV)) { pV = +v; pL = THERM_SPEC[i][0]; } });
  const pm = thermalMeta(pV);
  const kpi = (l, bt, bl, v, u, p, barT, fl, fr, col) => el('div', 'stat-tile',
    el('div', 'spread', el('span', 'stat-label', l), renderBadge(bt, bl)),
    h('div', { class: 'res-kpi-val mono', style: col ? { color: col } : null }, v, el('small', null, u)),
    makeBar(p, barT).el, el('div', 'spread res-kpi-foot', el('span', 'mono', fl), el('span', 'mono', fr)));
  const cap = (l, u, t, f) => {
    const p = t > 0 ? clamp((u / t) * 100) : 0;
    return kpi(l, t > 0 ? tonePct(p) : 'muted', t > 0 ? `可用 ${mb(f)}M` : '未采集', t > 0 ? String(p) : '--', '%', p, 'auto', t > 0 ? `用 ${mb(u)}M` : '--', t > 0 ? `总 ${mb(t)}M` : '--');
  };

  const c0 = makeCorePill(0), c1 = makeCorePill(1); c0.update(m.mhz0, m.c0); c1.update(m.mhz1, m.c1);
  const cpuCard = renderCard(cardHead('处理器与负载', null, ghostNav(ctx, 'system/ota', '调频 →')), el('div', 'res-col',
    el('div', 'dual-core-grid ov-mb0', c0.el, c1.el),
    el('div', 'res-load-grid', ...[['1m', m.cpu.load1 ?? m.npu.system?.load1], ['5m', m.cpu.load5], ['15m', m.cpu.load15]].map(([l, v]) => el('div', 'res-pill', el('span', null, `${l} 负载`), el('strong', 'mono', String(v ?? '--'))))),
    el('div', 'row', renderBadge(m.sirq != null && m.sirq >= 30 ? 'warn' : 'info', `软中断 ${m.sirq != null ? `${m.sirq}%` : '--'}`), renderBadge('muted', `硬中断 ${m.irq != null ? `${m.irq}%` : '--'}`), renderBadge(gT, gF)),
    el('div', 'res-meta', ...[['型号', dev.model || ctx.board?.model || 'FerroOS', 1], ['内核', dev.kernel || '--', 1], ['运行', dev.uptime_sec != null ? fmtDuration(dev.uptime_sec) : '--']].map(([k, v, mo]) => el('div', null, el('span', null, k), el('b', mo ? 'mono' : null, v))))));

  const { cached_kb, buffers_kb, slab_kb, free_kb, zram_total_kb, zram_used_kb } = m.mem;
  const cBuf = pos(cached_kb) + pos(buffers_kb), slab = pos(slab_kb);
  const act = Math.max(0, m.mTot - (free_kb ?? Math.max(0, m.mAv - cBuf)) - cBuf - slab);
  const zT = pos(zram_total_kb), zU = pos(zram_used_kb || ov?.memory?.zram_used_kb);
  const cols = [['var(--chart-down)', `活跃 ${mb(act)}M`, act], ['var(--cyan)', `缓存 ${mb(cBuf)}M`, cBuf], ['var(--violet)', `Slab ${mb(slab)}M`, slab], ['var(--border-strong)', `可用 ${mb(m.mAv)}M`, 0]];
  const memCard = renderCard(cardHead('内存与 4 路温控', renderBadge('info', m.mTot > 0 ? `${mb(m.mTot)} MB` : '未采集')), el('div', 'res-col',
    el('div', 'res-segbar', ...cols.slice(0, 3).map(([bg, , kb]) => h('i', { style: { background: bg, width: `${m.mTot > 0 ? Math.min(100, (kb / m.mTot) * 100).toFixed(1) : 0}%` } }))),
    el('div', 'res-legend mono', ...cols.map(([bg, l]) => el('span', null, h('i', { class: 'res-dot', style: { background: bg } }), l))),
    el('div', 'res-pill', el('div', 'spread ov-zram-head', el('span', null, 'zRAM'), el('b', 'mono t-caption', `${mb(zU)}/${mb(zT)} MB`)), makeBar(zT > 0 ? clamp((zU / zT) * 100) : 0, 'blue').el),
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
  const engCard = renderCard(cardHead('硬件转发与射频', renderBadge(hwT, hwBdgTxt), ghostNav(ctx, 'lab/hwdiag', '硬件诊断 →')), el('div', 'grid-4 res-bgrid',
    bento('DDR 硬件流', renderBadge(hwT, hwActive ? `${hwPct}%` : '未命中'), el('div', `res-bento-val mono${hwActive ? '' : ' is-warn'}`, hwActive ? `${m.ddrF} 流` : m.hwR.text), makeBar(hwActive ? hwPct : 0, hwActive ? 'green' : 'amber').el, el('div', 'stat-sub mono', m.hasFt ? `转发 ${m.ftHw}/${m.ftTot} · 活跃连接 ${m.ctTot}` : `连接 ${m.ctTot} 条`)),
    bento('片上 ZCAM', renderBadge('info', `${zcP}%`), el('div', 'res-bento-val mono', String(m.zcU), el('small', null, `/ ${m.zcC}`)), makeBar(zcP, 'blue').el, el('div', 'stat-sub', '流表槽位')),
    bento('NAT / 拥塞', null, el('div', 'row', renderBadge(fc === true ? 'ok' : 'muted', fc === true ? 'FullCone' : fc === false ? '标准 NAT' : '未采集'), renderBadge(cc ? 'info' : 'muted', cc ? cc.toUpperCase() : '未采集')), el('div', 'stat-sub', '转发与拥塞')),
    bento('无线射频', btn('res-link', '设置 →', () => ctx.store.navigate('wireless/radios')), el('div', 'row', ...(list.length ? list.map((b, i) => renderBadge(b.ap_state && String(b.ap_state).toUpperCase() !== 'ENABLED' ? 'warn' : 'info', `${bandLabel(b, i)} CH${b.channel || '--'}·${b.width_mhz || '--'}M`)) : [renderBadge('muted', '未采集')])), el('div', 'stat-sub', `${wf.badge} · ${wf.detail}`))));

  return el('div', 'stack',
    el('div', 'grid-4 res-kpis',
      kpi('CPU 负载', gT, gL, m.cTot != null ? String(m.cTot) : '--', '%', m.cTot ?? 0, 'auto', m.mhz0 ? `${m.mhz0} MHz` : '未采集', m.sirq != null ? `软中断 ${m.sirq}%` : '--'),
      cap('物理内存', m.mUsed, m.mTot, m.mAv), cap('闪存空间', fU, fT, fF),
      kpi('芯片温控', pm.tone, pm.label, pm.n != null ? pm.n.toFixed(1) : '--', '°C', pm.n != null ? Math.min(100, (pm.n / 95) * 100) : 0, pm.bar, pL || '待采集', '4 路', pm.color)),
    el('div', 'grid-2 res-mid', cpuCard, memCard), engCard);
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
    return el('div', 'empty-box', '正在前往 17 分钟运行黑匣子…');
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

  const hero = createHeroCtrl(ctx, () => curOv, () => cl), traffic = createTrafficCtrl(ctx), silicon = createSiliconCtrl(ctx, () => curOv, () => cl);
  const ports = createPortsCtrl(ctx, () => curOv), apps = createAppsCtrl(ctx);
  const radar = createRadarCtrl((n) => fetchRadar(n)), clients = createClientsCtrl(ctx);
  const patch = (s) => { curOv = s; hero.update(s, cl); traffic.update(s); silicon.update(s); ports.update(s, fttr); apps.update(s); };
  const alive = () => !isLeft(ctx.store?.getState?.(), 'overview') && !(typeof window !== 'undefined' && wrap && 'isConnected' in wrap && wrap.isConnected === false);

  async function fetchRadar(notify = false) {
    rSt.loading = true; rSt.error = ''; radar.update(rSt);
    try {
      const r = await ctx.api.get('/api/overview/radar');
      if (!alive()) return;
      if (Array.isArray(r?.targets)) { rSt.targets = cachedRadar = r.targets; rSt.updatedAt = cachedRadarAt = Math.floor(Date.now() / 1000); }
      if (notify) ctx.store.toast('延迟雷达已更新', 'ok');
    } catch (e) {
      if (!alive()) return;
      rSt.error = String(e?.message || e || '探测失败');
      if (notify) ctx.store.toast(`探测失败：${rSt.error}`, 'warn');
    } finally { rSt.loading = false; if (alive()) radar.update(rSt); }
  }

  patch(ov); radar.update(rSt); lastCl = cl; clients.update(cl);
  wrap.appendChild(el('div', 'home-grid ov-bento', hero.el, traffic.el, silicon.el, ports.el, apps.el, radar.el, clients.el));

  if (typeof window !== 'undefined' && typeof document !== 'undefined') {
    const onOpenAudit = () => { if (alive()) openHealthAuditModal(ctx, curOv, cl); };
    window.addEventListener?.('ferro:open-health-audit', onOpenAudit);
    // Stagger secondary non-blocking probes so initial dashboard load never stacks
    // radar pings + FTTR ubus + duplicate clients fetches on dual-core A53 routers.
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
          if (lastCl !== cl) { lastCl = cl; clients.update(cl); hero.update(curOv, cl); }
        }).catch((e) => { if (alive()) clients.update(cl, String(e?.message || e || '加载失败')); });
      }, 700),
      setTimeout(() => {
        if (alive()) fetchRadar(false);
      }, 1200),
    ];
    if (window.__ferroPendingHealthAudit) {
      window.__ferroPendingHealthAudit = false;
      staggerTimers.push(setTimeout(onOpenAudit, 40));
    }
    const unsubLive = subscribeLive(ctx, wrap, 'overview', (st, ch) => {
      if (ch.includes('overview') && st.overview && st.overview !== curOv) { clearEl(errH); patch(st.overview); }
      if (ch.includes('clients') && Array.isArray(st.clients) && st.clients !== lastCl) { cl = lastCl = st.clients; clients.update(cl); hero.update(curOv, cl); }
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
