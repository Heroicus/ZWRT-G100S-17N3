// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Overview — Zero-Rebuild In-Place Patching & Honest Telemetry

import {
  h, clearEl, createAutoRefresh, preserveUiState, ponInfo, fmtBytes, fmtBitRate, fmtSpeedPair, fmtDuration,
  fmtHwOffloadRatio, renderAlert, renderBadge, renderCard, renderDataTable,
  renderSignalBars, renderTabs,
} from '../../lib/ui-kit.js';
import { svgEl as sEl } from '../../lib/dom.js';
import {
  renderTopoNodeSvg, renderUiIconSvg, renderGatewayHeroSvg,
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
const FORK_W = 'M 0 50 C 42 50, 42 24, 96 24';
const FORK_L = 'M 0 50 C 42 50, 42 76, 96 76';

const el = (t, c, ...ch) => h(t, c ? { class: c } : null, ...ch);
const btn = (c, l, onClick, ex) => h('button', { type: 'button', class: c, onClick, ...ex }, l);
const mb = (kb) => Math.round(+(kb || 0) / 1024);
const pos = (v) => Math.max(0, +(v || 0));
const clamp = (n) => Math.max(0, Math.min(100, Math.round(+(n || 0))));
const tonePct = (p) => (p >= 85 ? 'danger' : p >= 70 ? 'warn' : 'ok');
const fmtDbm = (v, fb = '--') => (v != null && !Number.isNaN(+v) ? `${(+v).toFixed(2)} dBm` : fb);
const txt = (n, v) => { if (n && n.textContent !== v) n.textContent = v; };
const cls = (n, v) => { if (n && n.className !== v) n.className = v; };
const vis = (n, on) => { if (n) n.style.display = on ? '' : 'none'; };
const setBadge = (n, t, l) => { cls(n, `badge badge-${t || 'muted'}`); txt(n, l); };
const fmtClock = (ts) => { if (!ts) return ''; const d = new Date(+ts * 1000); return Number.isNaN(d.getTime()) ? '' : d.toTimeString().slice(0, 8); };
const kvDl = (rows) => el('dl', 'kv-list', ...rows.flatMap(([k, v, mo]) => [el('dt', null, k), el('dd', mo ? 'mono' : null, v == null || v === '' ? '--' : v)]));
const ghostNav = (ctx, r, l) => btn('btn btn-sm btn-ghost', l, () => ctx.store.navigate(r));
const cardHead = (title, bdg, right) => el('div', 'spread', h('div', { class: 'row', style: { gap: '8px' } }, el('h3', null, title), bdg || null), right || null);
const modalFooter = (ctx, ...links) => el('div', 'row', ...links.map(([r, l, p]) => btn(p ? 'btn btn-primary' : 'btn', l, () => { ctx.store.closeModal(); ctx.store.navigate(r); })));
const modalHero = (ic, title, sub, bdg) => h('div', { class: 'row', style: { gap: '12px' } }, ic, el('div', null, h('div', { style: { fontSize: '15px', fontWeight: 700 } }, title), el('div', 'mono hint', sub)), bdg || null);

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
  const l = el('span', null, `CPU ${i}`), p = el('strong', 'mono', '--'), bar = makeBar(0, 'auto');
  return {
    el: el('div', 'core-pill', el('div', 'core-pill-top', l, p), bar.el),
    update(mhz, pct) { txt(l, mhz ? `CPU ${i} · ${mhz} MHz` : `CPU ${i}`); txt(p, pct != null ? `${pct}%` : '--'); bar.update(pct ?? 0, 'auto'); },
  };
}

// Unified thermal thresholds (<65 ok, 65-79.9 warn, >=80 danger)
function thermalMeta(v) {
  if (v == null || Number.isNaN(+v)) return { n: null, tone: 'muted', label: '未采集', color: 'var(--muted)', bar: 'blue' };
  const n = +v;
  return n >= 80 ? { n, tone: 'danger', label: '偏高', color: 'var(--red)', bar: 'danger' }
    : n >= 65 ? { n, tone: 'warn', label: '温升', color: 'var(--amber)', bar: 'warn' }
    : { n, tone: 'ok', label: '正常', color: 'var(--green)', bar: 'ok' };
}

function isWifiClient(c) {
  if (!c) return false;
  const s = String(c.access_type || c.kind || '').toLowerCase();
  const conn = String(c.connection || '').toLowerCase();
  const iface = String(c.interface || c.iface || '').toLowerCase();
  if (s === 'wired' || conn === 'wired' || conn === 'mesh_eth' || iface === 'mesh-eth') return false;
  return s === 'wifi' || s === 'wireless' || conn.startsWith('wifi') || /^mesh_(?:2g|5g|6g|wifi)$/.test(conn)
    || /^mesh-(?:2(?:\.?4)?g?|5g|6g|wifi)$/.test(iface) || /^(?:phy|wl|ra|wlan|ap|zte-mld)/i.test(iface)
    || c.access === 'MLO' || Boolean(c.mld_sta || c.wifi_standard || c.band) || c.signal_dbm != null;
}
const isMloClient = (c) => Boolean(c?.mld_sta || c?.access === 'MLO' || /mlo/i.test(String(c?.wifi_standard || '')));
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
  const c0 = cpu.cpu0_pct != null ? clamp(cpu.cpu0_pct) : cpu.total_pct != null ? clamp(cpu.total_pct) : null;
  const c1 = cpu.cpu1_pct != null ? clamp(cpu.cpu1_pct) : cpu.total_pct != null ? clamp(cpu.total_pct) : null;
  const cTot = cpu.total_pct != null ? clamp(cpu.total_pct) : c0 != null && c1 != null ? clamp((c0 + c1) / 2) : null;
  const k0 = +(cpu.cpu0_khz || npu.system?.cpu_cur_khz || 0), k1 = +(cpu.cpu1_khz || k0 || 0);
  const mTot = +(mem.total_kb || ov?.memory?.total_kb || 0), mAv = +(mem.avail_kb || ov?.memory?.available_kb || 0);
  const mUsed = +(mem.used_kb || (mTot > 0 ? Math.max(0, mTot - mAv) : 0));
  const npuTop = ov?.npu || {};
  const hwTot = +(off.conntrack_total ?? npuTop.ct_total ?? 0), hwF = +(off.conntrack_hw ?? npuTop.ct_hw_offload ?? 0);
  const l2brPonBridges = +(npuTop.l2br_pon_bridges ?? off.l2br_pon_bridges ?? 0);
  const l2brD13uArmed = Boolean(npuTop.l2br_d13u_armed ?? off.l2br_d13u_armed ?? false);
  const l2brUnmappedRejects = +(npuTop.l2br_unmapped_rejects ?? off.l2br_unmapped_rejects ?? 0);
  const offloadReceipt = ov?.offload_receipt || ov?.receipt || null;
  const l2Rejected = l2brUnmappedRejects > 0
    || (offloadReceipt?.health === 'Degraded' && /pon_omci_unmapped/i.test(String(offloadReceipt?.summary || '')));
  const l2Active = !l2Rejected && l2brPonBridges > 0 && npuTop.l2br_ppu_armed !== false
    && (l2brD13uArmed || offloadReceipt?.hw_programmed === 'true');
  return {
    home, npu, npuTop, cpu, mem, off, c0, c1, cTot,
    mhz0: k0 > 0 ? Math.round(k0 / 1000) : null, mhz1: k1 > 0 ? Math.round(k1 / 1000) : null,
    sirq: cpu.sirq_pct != null ? Math.round(+cpu.sirq_pct) : null, irq: cpu.irq_pct != null ? Math.round(+cpu.irq_pct) : null,
    gov: String(cpu.governor || npu.system?.cpu_gov || '').toLowerCase(),
    mTot, mAv, mUsed, mPct: mem.used_pct != null ? clamp(mem.used_pct) : mTot > 0 ? clamp((mUsed / mTot) * 100) : 0,
    hwTot, hwF, ddrF: +(off.hw_flows ?? hwF), hwR: fmtHwOffloadRatio(hwF, hwTot),
    l2brPonBridges, l2brD13uArmed, l2brUnmappedRejects, offloadReceipt, l2Rejected, l2Active,
    zcU: +(off.zcam_used ?? npuTop.zcam_used ?? 0), zcC: +(off.zcam_capacity ?? npuTop.zcam_capacity ?? 5120) || 5120,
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

function openNodeModal(ctx, kind, ov) {
  const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
  let title, body, links;
  if (kind === 'internet') {
    const d = fmtSpeedPair(wan.rx_bps || 0), u = fmtSpeedPair(wan.tx_bps || 0);
    title = '宽带链路'; links = [['wan/interfaces', '管理接口 →', true]];
    body = kvDl([
      ['状态', `${(home.internet?.up ?? wan.up) ? '在线' : '未连接'} · ${wan.ifname || 'PPPoE'}`, 1],
      ['速率', `↓ ${d.val} ${d.unit} / ↑ ${u.val} ${u.unit}`, 1],
      ['累计', `${fmtBytes(wan.rx_bytes)} / ${fmtBytes(wan.tx_bytes)}`, 1],
      ['延迟', wan.rtt_ms != null ? `${(+wan.rtt_ms).toFixed(1)} ms` : '--', 1],
    ]);
  } else if (kind === 'pon') {
    const pi = ponInfo(pon);
    title = `${pi.label} 光路`; links = [['wan/pon', 'PON 设置 →', true]];
    body = kvDl([
      ['状态', `${pi.stateText} · ${pi.label}`, 1],
      ['光功率', `RX ${fmtDbm(pon.rx_dbm)} / TX ${fmtDbm(pon.tx_dbm)}`, 1],
      ['偏流', pon.bias_ma != null ? `${(+pon.bias_ma).toFixed(2)} mA` : '--', 1],
      ['OLT / ONU', `${pon.olt_vendor || '--'} / ${pon.onu_id || '--'} (EqD ${pon.eqd ?? '--'})`, 1],
    ]);
  } else if (kind === 'wifi') {
    const rf = (v) => (v === true ? '运行' : v === false ? '未运行' : '未采集');
    title = '无线与 MLO'; links = [['wireless/radios', '无线设置 →', true], ['clients/list', '在线终端 →', false]];
    body = el('div', 'stack', wf.degraded ? renderAlert('warn', wf.badge, wf.reason) : null, kvDl([
      ['状态', `${wf.badge} · ${wf.detail}`],
      ['MLO', wf.wifi7.configured ? (wf.wifi7.active ? `在线 (${wf.wifi7.ssid || '已开'})` : `异常 (${wf.wifi7.links ?? 0}/2)`) : '未启用'],
      ['2.4G / 5G', `${rf(wf.up24)} / ${rf(wf.up5)}`],
      ['参数', wf.info.join(' · ') || '未采集', 1],
    ]));
  } else {
    const model = home.device?.model || ctx.board?.model || 'FerroOS';
    title = `${model} 概览`; links = [['lab/hwdiag', '硬件诊断 →', true], ['traffic/qos', '智能流控 →', false]];
    body = el('div', 'stack',
      renderGatewayHeroSvg({ model, ports: home.ports, ponUp: ponInfo(pon).online, wifi7Active: wf.wifi7.active }),
      kvDl([
        ['型号 / 内核', `${model} · ${home.device?.kernel || '--'}`, 1],
        ['运行', home.device?.uptime_sec != null ? fmtDuration(home.device.uptime_sec) : '--', 1],
        ['双核', `CPU0 ${m.c0 ?? '--'}% · CPU1 ${m.c1 ?? '--'}%${m.mhz0 ? ` (${m.mhz0}M)` : ''}`, 1],
        ['内存', m.mTot > 0 ? `可用 ${mb(m.mAv)}/${mb(m.mTot)} MB` : '--', 1],
        ['NPU', m.l2Rejected ? `L2 桥被拒 (pon_omci_unmapped)${m.hwF > 0 ? ` · 硬解 ${m.hwR.text}` : ''}` : m.hwF > 0 ? `硬解 ${m.hwR.text} · ZCAM ${m.zcU}/${m.zcC}` : m.l2Active ? `L2 硬件桥 (${m.l2brPonBridges})` : m.hwR.text, 1],
        ['无线 / NAT', `${wf.badge} · ${m.off.fullcone_active === true ? 'FullCone' : m.off.fullcone_active === false ? '标准 NAT' : '未采集'}`],
      ]));
  }
  ctx.store.openModal(title, body, modalFooter(ctx, ...links));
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
    const sel = h('select', { class: 'select', disabled: ro, style: 'flex:1;min-width:160px' }, ...SFP_MODES.map(([v, l]) => h('option', { value: v, selected: v === cur }, l)));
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
    sfpBox = el('div', 'ota-box', h('div', { style: 'font-size:12.5px;font-weight:600;margin-bottom:8px' }, 'SFP / LAN1 切换'),
      h('div', { class: 'row', style: 'gap:8px' }, sel, btn('btn btn-sm btn-primary', '切换模式…', () => confirmSfp(sel.value), { disabled: ro })));
  }

  ctx.store.openModal(`端口 · ${portTitle(p.name, pon)}`, el('div', 'stack',
    h('div', { class: 'row', style: 'justify-content:center;padding:4px 0' },
      renderPortVisualSvg(p.name, Boolean(p.up), p.speed, { running: p.running, present: p.present }),
      renderBadge(p.up ? (isPon ? 'info' : 'ok') : p.running ? 'info' : 'muted', portSpeed(p))),
    kvDl(rows), sfpBox
  ), modalFooter(ctx, [route, cta, true]));
}

function openAppModal(ctx, a) {
  const list = a.devices || [], rate = a.liveBps > 0 ? fmtBitRate(a.liveBps) : a.deltaBytes > 0 ? fmtBytes(a.deltaBytes) : '';
  ctx.store.openModal(`活跃应用 · ${a.name}`, el('div', 'stack',
    modalHero(renderAppIconSvg(a.name, a.catId), a.name, `${a.catName} · ${a.deviceCount > 0 ? `${a.deviceCount} 台` : '本机网关'}${rate ? ` · ${rate}` : ''}`),
    list.length
      ? el('div', 'app-dev-list', ...list.map((d) => el('div', 'app-dev-row',
          el('div', 'adr-main', renderDeviceIconSvg(d.name, 'wifi', false), h('div', { style: { minWidth: 0 } }, el('div', 'adr-name', d.name), d.ip || d.mac ? el('div', 'adr-sub mono', [d.ip, d.mac].filter(Boolean).join(' · ')) : null)),
          el('span', 'adr-stat mono', d.liveBps > 0 ? fmtBitRate(d.liveBps) : d.deltaBytes > 0 ? fmtBytes(d.deltaBytes) : '活跃'))))
      : el('div', 'empty-box', '由本机网关发起或暂未归属终端')
  ), modalFooter(ctx, ['traffic/apps', '应用管控 →', true]));
}

function openClientModal(ctx, c) {
  const n = c.hostname && c.hostname !== '*' ? c.hostname : c.mac || '在线终端';
  const w = isWifiClient(c), m = isMloClient(c), lim = +(c.download_bit_s || 0) > 0 || +(c.upload_bit_s || 0) > 0;
  const rx = parsePosMbps(c.rx_rate_mbps), tx = parsePosMbps(c.tx_rate_mbps);
  const link = !Number.isNaN(rx) && !Number.isNaN(tx)
    ? `↓${fmtMbpsVal(rx)} / ↑${fmtMbpsVal(tx)} Mbps`
    : !Number.isNaN(tx) ? `↑${fmtMbpsVal(tx)} Mbps`
    : !Number.isNaN(rx) ? `↓${fmtMbpsVal(rx)} Mbps`
    : (c.rx_bit_s || c.tx_bit_s ? `${fmtBitRate(c.rx_bit_s)} / ${fmtBitRate(c.tx_bit_s)}` : '--');
  const accessText = c.is_mesh_node
    ? (isFttrSubNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点')
    : c.wifi_standard || (m ? 'Wi-Fi 7 MLO' : w ? (c.band ? `${c.via_mesh ? 'Mesh' : 'Wi-Fi'} ${c.band}` : c.via_mesh ? 'Mesh Wi-Fi' : '无线 Wi-Fi') : (c.via_mesh || String(c.connection || '').toLowerCase() === 'mesh_eth' ? 'Mesh 有线' : '有线网口'));
  ctx.store.openModal(`设备 · ${n}`, el('div', 'stack',
    modalHero(renderDeviceIconSvg(n || c.vendor, w ? 'wifi' : 'wired', m, c.device_category || ''), n, `${c.ip || '--'} · ${c.mac || '--'}`, renderBadge(c.blocked ? 'danger' : 'ok', c.blocked ? '已断网' : '在线')),
    kvDl([
      ['接入', accessText],
      ...(c.vendor || c.device_model ? [['厂商 / 型号', [c.vendor, c.device_model].filter(Boolean).join(' · ')]] : []),
      ...(c.os_hint ? [['系统指纹', c.os_hint]] : []),
      ['信号', c.signal_dbm != null ? `${c.signal_dbm} dBm${c.snr != null ? ` (SNR ${c.snr})` : ''}` : w ? '已关联' : '有线直连', 1],
      ['速率', link, 1], ['连接 / 硬解', `${c.active_conns ?? 0} · 硬解 ${c.hw_offload_conns ?? 0}`, 1],
      ['限速', lim ? `↓${fmtBitRate(c.download_bit_s)} / ↑${fmtBitRate(c.upload_bit_s)}` : '未限速', 1],
    ])
  ), modalFooter(ctx, ['clients/list', '终端管理 →', true]));
}

/* ── Tier 1: Live Optical-to-Client Topology Hero ── */

function makePulse(color) {
  const svg = sEl('svg', { viewBox: '0 0 120 8', preserveAspectRatio: 'none', style: 'position:absolute;inset:-3px 0 0 0;width:100%;height:8px;overflow:visible' },
    sEl('line', { x1: 0, y1: 4, x2: 120, y2: 4, stroke: color, 'stroke-width': 2.2, class: 'pulse-line', 'vector-effect': 'non-scaling-stroke' }));
  const em = el('em'), root = el('span', 'topo-way', svg, em);
  return { el: root, update(l, on) { root.style.background = on ? 'var(--trace)' : 'var(--border)'; vis(svg, on); txt(em, l); } };
}

function createHeroCtrl(ctx, getOv) {
  const dot = el('i', 'status-dot is-ok'), lbl = el('span', null, '网络正常'), bdg = el('span', 'badge badge-ok', dot, lbl);
  let route = 'clients/list', key = '', upPhys = false;
  const cta = btn('btn btn-sm btn-ghost', '终端管理 →', () => ctx.store.navigate(route));
  const alertH = h('div', { style: { display: 'none', marginBottom: '10px' } });

  const netV = el('span', 'topo-v'), netP = makePulse('var(--blue)');
  const upTile = el('div', 'topo-tile', renderTopoNodeSvg('fiber')), upK = el('span', 'topo-k'), upV = el('span', 'topo-v'), upP = makePulse('var(--green-dot)');
  const gwK = el('span', 'topo-k'), gwV = el('span', 'topo-v');
  const fkW = sEl('path', { d: FORK_W, class: 'pulse-line', style: 'stroke:var(--blue);stroke-width:2.2' });
  const fkL = sEl('path', { d: FORK_L, class: 'pulse-line', style: 'stroke:var(--green-dot);stroke-width:2.2' });
  const wfV = h('span', { class: 'topo-v', style: { display: 'block' } }), wfN = el('b', null, '0'), wdN = el('b', null, '0');
  const ep = (ic, t, sub, n, fn) => btn('topo-endpoint', [el('span', 'ep-tile', renderTopoNodeSvg(ic)), el('div', null, h('span', { class: 'topo-k', style: { marginTop: 0, display: 'block' } }, t), sub), el('span', 'ep-amount', n, '台')], fn);
  const tNode = (c, tile, k, v, p, fn) => btn(c, [tile, k, v, p], fn);

  const card = renderCard(cardHead('网络状态', bdg, cta), el('div', null, alertH, el('div', 'topo-network',
    tNode('topo-node', el('div', 'topo-tile', renderTopoNodeSvg('globe')), el('span', 'topo-k', '互联网'), netV, netP.el, () => openNodeModal(ctx, 'internet', getOv())),
    tNode('topo-node', upTile, upK, upV, upP.el, () => openNodeModal(ctx, upPhys ? 'internet' : 'pon', getOv())),
    tNode('topo-node is-gateway', el('div', 'topo-tile', renderTopoNodeSvg('router')), gwK, gwV, null, () => openNodeModal(ctx, 'gateway', getOv())),
    el('div', 'topo-exits',
      sEl('svg', { class: 'topo-fork', viewBox: '0 0 100 100', preserveAspectRatio: 'none' }, sEl('path', { d: FORK_W }), sEl('path', { d: FORK_L }), fkW, fkL),
      ep('wifi', '无线终端', wfV, wfN, () => openNodeModal(ctx, 'wifi', getOv())),
      ep('wired', '有线终端', h('span', { class: 'topo-v', style: { display: 'block' } }, '2.5G + 千兆 LAN'), wdN, () => ctx.store.navigate('clients/list'))
    )
  )), null, 'topo-card');

  function update(ov, clients) {
    const m = extractSys(ov), home = m.home, pon = home.pon || {}, wan = home.wan || {}, wf = deriveWifiStatus(ov);
    const netUp = Boolean(home.internet?.up ?? wan.up), pi = ponInfo(pon), wIf = String(wan.ifname || '').trim();
    const isPhys = Boolean(!pi.online && (wan.up || netUp) && wIf && !/^pon/i.test(wIf) && wIf !== 'eth0');
    const wp = isPhys && Array.isArray(home.ports) ? home.ports.find((p) => String(p?.name || '').toLowerCase() === wIf.split('.')[0].toLowerCase()) : null;
    const wSpd = wp?.up ? portSpeed(wp) : '';

    const [tone, ht, nextR, ctaT, ctaC] = !netUp
      ? ['danger', '外网未连接', 'wan/multiwan', '宽带设置 →', 'btn btn-sm btn-primary']
      : wf.degraded ? ['warn', wf.badge, 'wireless/radios', '检查无线设置 →', 'btn btn-sm btn-primary']
      : ['ok', wf.wifi7.active ? '网络正常 · Wi-Fi 7 MLO' : home.internet?.bridge_mode ? '网络正常 · 光猫桥接' : pi.online ? `网络正常 · ${pi.short} ${pi.stateTag}` : '网络正常', 'clients/list', '终端管理 →', 'btn btn-sm btn-ghost'];
    route = nextR; txt(cta, ctaT); cls(cta, ctaC);
    cls(bdg, `badge badge-${tone}`); cls(dot, `status-dot is-${tone}`); txt(lbl, ht);

    const nk = wf.degraded ? `${wf.badge}:${wf.reason}` : '';
    if (nk !== key) { key = nk; clearEl(alertH); if (nk) alertH.appendChild(renderAlert('warn', wf.badge, wf.reason)); vis(alertH, Boolean(nk)); }

    txt(netV, wan.rtt_ms != null ? `延迟 ${(+wan.rtt_ms).toFixed(1)} ms` : home.internet?.bridge_mode && netUp ? '桥接直通' : netUp ? '已联网' : '未联网');
    netP.update(home.internet?.bridge_mode && home.internet?.reason === 'bridge' ? 'L2 桥接' : (wIf || 'PPPoE'), netUp);
    if (isPhys !== upPhys) { upPhys = isPhys; clearEl(upTile); upTile.appendChild(renderTopoNodeSvg(isPhys ? 'wired' : 'fiber')); }
    txt(upK, isPhys ? `WAN ${wIf.toUpperCase()}` : `${pi.short} ${pi.online ? pi.stateTag : '光路'}`);
    txt(upV, pi.online ? `${fmtDbm(pon.rx_dbm, '未采集')}${pon.olt_vendor ? ` · ${pon.olt_vendor}` : ''}` : isPhys ? (wSpd || '已连接') : pon.state || '等待注册');
    upP.update(pi.online ? pi.cap : isPhys ? (wSpd || wIf.toUpperCase()) : '光路', pi.online || isPhys);

    txt(gwK, (home.device?.model || ctx.board?.model || 'FerroOS').replace(/^ZTE\s+ZXEN\s+/i, '').trim() || 'FerroOS');
    txt(gwV, m.l2Rejected ? 'L2 桥降级' : m.hwF > 0 ? `硬解 ${m.hwR.text}` : m.l2Active ? 'L2 硬件桥' : m.hwR.text);

    let wc = +(home.clients?.wireless ?? m.npu.wifi?.stas ?? 0), lc = +(home.clients?.wired ?? 0);
    if (Array.isArray(clients) && clients.length) { const on = clients.filter((c) => c && c.online !== false); wc = on.filter(isWifiClient).length; lc = on.length - wc; }
    txt(wfV, wf.detail); txt(wfN, String(wc)); txt(wdN, String(lc));
    vis(fkW, wc > 0); vis(fkL, lc > 0);
  }
  return { el: card, update };
}

/* ── Tier 2 Left: Real-Time Speed + Smooth SVG Oscilloscope ── */

function createTrafficCtrl(ctx) {
  const W = 600, H = 148, pT = 16, baseY = H - 10, midY = (pT + baseY) / 2, id = ++svgUid;
  const gD = `fDl${id}`, gU = `fUl${id}`, bdg = renderBadge('info', '峰值 ↓ 0 bps · ↑ 0 bps');
  const mkKpi = (c, ic, l, u, hasT) => {
    const v = el('span', null, hasT ? '0' : '--'), ue = el('span', 'sk-unit', u), t = hasT ? el('span', 'sk-total', '累计 --') : null;
    return { v, u: ue, t, el: el('div', `speed-kpi${c ? ` ${c}` : ''}`, el('div', 'sk-head', el('span', 'sk-arrow', renderUiIconSvg(ic, 15)), l, t), el('div', 'sk-num', v, ue)) };
  };
  const kDl = mkKpi('', 'down', '下行速率', 'bps', 1), kUl = mkKpi('is-up', 'up', '上行速率', 'bps', 1), kRt = mkKpi('is-ping', 'latency', '延迟', 'ms', 0);

  const grad = (gid, c, op) => sEl('linearGradient', { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 }, sEl('stop', { offset: '0%', 'stop-color': c, 'stop-opacity': op }), sEl('stop', { offset: '100%', 'stop-color': c, 'stop-opacity': '0.01' }));
  const mkP = (a) => sEl('path', { d: '', ...a });
  const dlA = mkP({ fill: `url(#${gD})` }), ulA = mkP({ fill: `url(#${gU})` });
  const dlL = mkP({ fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 2.2, 'vector-effect': 'non-scaling-stroke' });
  const ulL = mkP({ fill: 'none', stroke: 'var(--chart-up)', 'stroke-width': 1.9, 'vector-effect': 'non-scaling-stroke' });
  const gl = (y, st, da) => sEl('line', { x1: 0, y1: y, x2: W, y2: y, stroke: st, ...(da ? { 'stroke-dasharray': da } : {}) });
  const svg = sEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none' },
    sEl('defs', {}, grad(gD, 'var(--chart-down)', '0.22'), grad(gU, 'var(--chart-up)', '0.18')),
    gl(pT, 'var(--line)', '4,4'), gl(midY, 'var(--line)', '4,4'), gl(baseY, 'var(--border)'), dlA, ulA, dlL, ulL);

  const sTop = h('span', { style: 'position:absolute;left:6px;top:7%' }, '250 Kbps');
  const sMid = h('span', { style: 'position:absolute;left:6px;top:48%' }, '125 Kbps');
  const scale = h('div', { class: 'mono', style: 'position:absolute;inset:0;pointer-events:none;font-size:10.5px;color:var(--sub)' }, sTop, sMid, h('span', { style: 'position:absolute;left:6px;bottom:4%' }, '0'));
  const mkDot = (bg) => h('span', { style: { display: 'none', position: 'absolute', pointerEvents: 'none', width: '8px', height: '8px', borderRadius: '50%', background: bg, border: '2px solid var(--paper)', transform: 'translate(-50%,-50%)' } });
  const gV = h('span', { style: { display: 'none', position: 'absolute', pointerEvents: 'none', top: '11%', bottom: '7%', borderLeft: '1px dashed var(--muted)', opacity: '0.65' } });
  const dDl = mkDot('var(--chart-down)'), dUl = mkDot('var(--chart-up)');
  const tip = h('div', { class: 'chart-tip', style: { display: 'none', top: '6px' } });
  const box = h('div', { class: 'chart-box', tabindex: '0', 'aria-label': '实时流量' }, svg, scale, gV, dDl, dUl, tip);

  let pts = [], cDl = [], cUl = [], idx = -1;
  const hide = () => { idx = -1; [gV, dDl, dUl, tip].forEach((e) => vis(e, false)); };
  const show = (i) => {
    if (!pts.length) return;
    idx = Math.max(0, Math.min(pts.length - 1, i));
    const p = pts[idx], [cx, yd] = cDl[idx], yu = cUl[idx][1], xp = (cx / W) * 100;
    const d = fmtSpeedPair(p.rx), u = fmtSpeedPair(p.tx);
    gV.style.left = dDl.style.left = dUl.style.left = `${xp}%`;
    dDl.style.top = `${(yd / H) * 100}%`; dUl.style.top = `${(yu / H) * 100}%`;
    txt(tip, `↓ ${d.val} ${d.unit} · ↑ ${u.val} ${u.unit}${p.ts ? ` · ${p.ts}` : ''}`);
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
    el('div', 'traffic-body', el('div', 'speed-row', kDl.el, kUl.el, kRt.el), box));
  const setP = (l, a, c) => { const d = bezierPath(c, pT, baseY); l.setAttribute('d', d); a.setAttribute('d', `${d} L ${W},${baseY} L 0,${baseY} Z`); };

  function update(ov) {
    const wan = ov?.home?.wan || {}, s = syncTraffic(ov), last = s[s.length - 1] || { rx: 0, tx: 0 };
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
    if (idx >= 0) show(Math.min(idx, pts.length - 1));
  }
  return { el: card, update };
}

/* ── Tier 2 Right: Silicon, Memory, NPU/ZCAM & 4-Ch Thermal ── */

function createSiliconCtrl(ctx) {
  const bdg = renderBadge('muted', '负载 --'), c0 = makeCorePill(0), c1 = makeCorePill(1);
  const mSub = el('span', 'sr-sub mono', '未采集'), mBar = el('span', 'mem-ticks'), mPct = el('strong', 'mono', '--');
  const zTxt = h('strong', { class: 'mono', style: { fontSize: '12.5px' } }, '--'), bar = makeBar(0, 'green');
  const sub = h('span', { class: 'mono', style: { minWidth: 0, wordBreak: 'break-word' } }, '--');
  const fc = renderBadge('ok', 'FullCone'); vis(fc, false);
  const therms = THERM_SPEC.map(([l, dec]) => {
    const v = el('span', null, '--'), st = el('strong', null, v, el('small', null, '°C'));
    const b = h('div', { style: { width: '28px', height: '3px', borderRadius: '999px', margin: '6px auto 0' } });
    return {
      el: el('div', 'thermal-cell', st, el('span', null, l), b),
      update(n) { const tm = thermalMeta(n); st.style.color = tm.color; txt(v, tm.n != null ? tm.n.toFixed(dec) : '--'); b.style.background = tm.n != null ? tm.color : 'var(--border)'; b.style.opacity = tm.n != null ? '0.85' : '0.45'; },
    };
  });

  const card = renderCard(cardHead('系统与硬件加速', bdg, ghostNav(ctx, 'overview/resources', '系统资源 →')), el('div', 'sys-body',
    el('div', 'dual-core-grid', c0.el, c1.el),
    el('div', 'sys-row', el('div', null, el('b', null, '物理内存'), mSub), mBar, mPct),
    h('div', { class: 'core-pill', style: { marginTop: '6px' } },
      h('div', { class: 'spread', style: { marginBottom: '6px' } }, h('b', { style: { fontSize: '13.5px' } }, 'NPU 硬件加速'), zTxt),
      bar.el,
      h('div', { class: 'spread', style: { marginTop: '6px', fontSize: '12px', color: 'var(--muted)', gap: '6px' } }, sub, fc)),
    el('div', 'thermal-strip', ...therms.map((t) => t.el))));

  function update(ov) {
    const m = extractSys(ov);
    setBadge(bdg, m.sirq != null && m.sirq >= 30 ? 'warn' : 'muted', `负载 ${m.cpu.load1 ?? m.npu.system?.load1 ?? '--'}${m.sirq != null ? ` · 软中断 ${m.sirq}%` : ''}`);
    c0.update(m.mhz0, m.c0); c1.update(m.mhz1, m.c1);
    txt(mSub, m.mTot > 0 ? `可用 ${mb(m.mAv)}/${mb(m.mTot)} MB` : '未采集');
    mBar.style.background = `linear-gradient(to right, var(--chart-down) ${m.mPct}%, var(--border) ${m.mPct}%)`;
    txt(mPct, m.mTot > 0 ? `${m.mPct}%` : '--');

    const w = m.zcU > 0 ? Math.max(1.5, Math.min(100, (m.zcU / m.zcC) * 100)) : 0;
    if (m.l2Rejected) {
      txt(zTxt, 'L2 桥被拒'); zTxt.style.color = 'var(--amber)'; bar.update(w, 'amber');
      txt(sub, `pon_omci_unmapped (${m.l2brUnmappedRejects || 1}) · 回退 CPU 软桥接${m.hwF > 0 ? ` · L3 硬解 ${m.hwR.text}` : ''}`);
    } else if (m.hwF > 0) {
      txt(zTxt, `ZCAM ${m.zcU}/${m.zcC}`); zTxt.style.color = 'var(--green)'; bar.update(w, 'green');
      txt(sub, `硬解 ${m.hwR.text} · 硬件流 ${m.ddrF}`);
    } else if (m.l2Active) {
      txt(zTxt, `L2 硬件桥 · ${m.l2brPonBridges}`); zTxt.style.color = 'var(--green)'; bar.update(100, 'green');
      txt(sub, `L2 硬件直通${m.l2brD13uArmed ? ' · D13U' : ''} · ZCAM ${m.zcU}/${m.zcC}`);
    } else {
      txt(zTxt, m.hwR.text); zTxt.style.color = m.hwTot > 0 ? 'var(--amber)' : 'var(--muted)'; bar.update(w, m.hwTot > 0 ? 'amber' : 'blue');
      txt(sub, `ZCAM ${m.zcU}/${m.zcC} · 连接 ${m.hwTot} 条`);
    }
    vis(fc, m.off.fullcone_active === true);
    m.therms.forEach((v, i) => therms[i].update(v));
  }
  return { el: card, update };
}

/* ── Tier 3: Physical Ports + Active Live Apps Wall ── */

function createPortsCtrl(ctx, getOv) {
  const bdg = renderBadge('muted', '0/6 已连接'), grid = el('div', 'ports-grid cols-3');
  const card = renderCard(cardHead('物理端口', bdg, ghostNav(ctx, 'wan/interfaces', '管理接口 →')), grid);
  let key = '', map = new Map();

  function update(ov, fttr) {
    const list = buildPorts(ctx, ov, fttr), n = list.filter((p) => p.up).length;
    setBadge(bdg, n > 0 ? 'info' : 'muted', `${n}/${list.length} 已连接`);
    cls(grid, list.length <= 6 ? 'ports-grid cols-3' : 'ports-grid');
    const nk = list.map((p) => p.name).join('|');
    if (nk !== key) {
      key = nk; map = new Map(); clearEl(grid);
      for (const p of list) {
        const ic = el('span'), nm = el('b'), sp = el('small'), cp = h('small', { style: 'color:var(--sub);font-weight:400' });
        let cur = p;
        const b = btn('port-tile', [ic, nm, sp, cp], () => openPortModal(ctx, cur, getOv()));
        map.set(p.name, { b, ic, nm, sp, cp, sig: '', set: (x) => { cur = x; } });
        grid.appendChild(b);
      }
    }
    for (const p of list) {
      const r = map.get(p.name);
      if (!r) continue;
      r.set(p);
      const k = p.name === 'pon' ? ' is-pon' : p.name === 'fttr0' || p.name === 'fttr' ? ' is-fttr' : p.name === 'sfp' ? ' is-sfp' : '';
      cls(r.b, `port-tile${p.up ? ' is-up' : ''}${p.running ? ' is-running' : ''}${k}`);
      txt(r.nm, p.label || String(p.name).toUpperCase()); txt(r.sp, portSpeed(p)); txt(r.cp, p.cap || '');
      const sg = `${Boolean(p.up)}:${p.speed || 0}:${Boolean(p.running)}:${Boolean(p.present)}`;
      if (sg !== r.sig) { r.sig = sg; clearEl(r.ic); r.ic.appendChild(renderPortVisualSvg(p.name, Boolean(p.up), p.speed, { running: p.running, present: p.present })); }
    }
  }
  return { el: card, update };
}

function createAppsCtrl(ctx) {
  const bdg = renderBadge('muted', '空闲');
  const host = el('div');
  const card = renderCard(cardHead('活跃应用', bdg, ghostNav(ctx, 'traffic/apps', '应用管控 →')), host);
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
      const grid = el('div', 'apps-wall apps-wall-live');
      for (const a of list) {
        let cur = a;
        const dev = el('span', 'app-dev'), rate = h('span', { class: 'mono', style: 'font-size:11px;color:var(--sub)' });
        const b = btn('app-tile', [renderAppIconSvg(a.name, a.catId), el('b', null, a.name), dev, rate], () => openAppModal(ctx, cur));
        refs.push({ b, dev, rate, set: (x) => { cur = x; } });
        grid.appendChild(b);
      }
      host.appendChild(grid);
    }
    list.forEach((a, i) => {
      const r = refs[i];
      if (!r) return;
      r.set(a);
      r.b.setAttribute('title', `${a.name} · ${appDevLabel(a)}${a.liveBps > 0 ? ` · ${fmtBitRate(a.liveBps)}` : ''}`);
      cls(r.dev, `app-dev${a.deviceCount <= 0 ? ' is-gw' : ''}`);
      txt(r.dev, appDevLabel(a));
      txt(r.rate, a.liveBps > 0 ? fmtBitRate(a.liveBps) : a.deltaBytes > 0 ? fmtBytes(a.deltaBytes) : '活跃');
    });
  }
  return { el: card, update };
}

/* ── Tier 4: Latency Health Radar + Compact Online Clients ── */

function createRadarCtrl(onRefresh) {
  const bdg = renderBadge('muted', '待探测'), refB = btn('btn btn-sm', '刷新探测', () => onRefresh(true)), host = el('div');
  const card = renderCard(cardHead('延迟健康雷达', bdg, refB), host, null, 'topo-card');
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
      const grid = el('div', list.length >= 4 ? 'grid-4' : 'grid-3');
      for (const t of list) {
        const l = el('span'), b = renderBadge('muted', '--'), v = el('div', 'rn-ms mono', '--'), s = el('div', 'rn-host mono', t?.host || '--');
        refs.push({ l, b, v, s });
        grid.appendChild(el('div', 'radar-node', el('div', 'rn-top', l, b), v, s));
      }
      host.appendChild(grid);
    }
    list.forEach((t, i) => {
      const r = refs[i];
      if (!r) return;
      const ms = t?.ok && t.rtt_ms != null && Number.isFinite(+t.rtt_ms) ? +t.rtt_ms : null;
      const [tone, label] = ms == null ? ['danger', '超时'] : ms < 25 ? ['ok', '极佳'] : ms < 60 ? ['ok', '良好'] : ms < 120 ? ['warn', '偏高'] : ['danger', '拥堵'];
      txt(r.l, t?.label || '节点'); setBadge(r.b, tone, label);
      cls(r.v, `rn-ms mono text-${tone}`); txt(r.v, ms == null ? '无响应' : `${ms.toFixed(1)} ms`); txt(r.s, t?.host || '--');
    });
  }
  return { el: card, update };
}

function createClientsCtrl(ctx) {
  const bdg = renderBadge('info', '0 台在线'), host = el('div');
  const card = renderCard(cardHead('在线终端', bdg, ghostNav(ctx, 'clients/list', '全部终端 →')), host, null, 'topo-card');
  let key = '';

  function update(clients, err = '') {
    const on = (Array.isArray(clients) ? clients : []).filter((c) => c && c.online !== false);
    const wc = on.filter(isWifiClient).length;
    txt(bdg, `${on.length} 台 · 无线 ${wc} / 有线 ${on.length - wc}`);
    if (err && !on.length) {
      if (key !== `e:${err}`) { key = `e:${err}`; clearEl(host); host.appendChild(renderAlert('warn', '无法加载在线终端', err)); }
      return;
    }
    const list = [...on].sort((a, b) => (+(b.active_conns || 0) - +(a.active_conns || 0)) || (+(b.rx_bit_s || 0) - +(a.rx_bit_s || 0))).slice(0, 8);
    const nk = `${on.length}|` + list.map((c) => [c.mac, c.ip, c.hostname, c.vendor, c.device_model, c.device_category, c.access_type || c.kind, c.is_mesh_node, c.interface, c.port_label, c.signal_dbm, c.rx_rate_mbps, c.tx_rate_mbps, c.active_conns, c.hw_offload_conns, c.download_bit_s, c.blocked].join()).join(';');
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
          return h('div', { class: 'row', style: 'flex-wrap:nowrap;gap:10px' }, renderDeviceIconSvg(n || c.vendor, isWifiClient(c) ? 'wifi' : 'wired', isMloClient(c), c.device_category || ''),
            h('div', { style: 'min-width:0' },
              h('div', { class: 'row', style: 'gap:6px;font-weight:620' }, el('span', null, n), c.download_bit_s > 0 || c.upload_bit_s > 0 ? renderBadge('warn', '限速') : null, c.blocked ? renderBadge('danger', '断网') : null),
              h('div', { class: 'mono', style: 'font-size:11.5px;color:var(--muted)' }, [c.mac || '--', subTag].filter(Boolean).join(' · '))));
        },
      },
      { key: 'ip', label: 'IP', mono: true },
      {
        key: 'access_type', label: '接入',
        render: (c) => {
          if (c.is_mesh_node) {
            return renderBadge(isFttrSubNode(c) ? 'info' : 'ok', isFttrSubNode(c) ? 'FTTR 从光猫' : 'Mesh 子节点');
          }
          const s = String(c.wifi_standard || '');
          const w = isWifiClient(c);
          return isMloClient(c) || s.includes('Wi-Fi 7') ? renderBadge('info', s || 'Wi-Fi 7 MLO')
            : s ? renderBadge('ok', s)
            : w ? renderBadge('ok', c.band ? `${c.via_mesh ? 'Mesh' : 'Wi-Fi'} ${c.band}` : c.via_mesh ? 'Mesh Wi-Fi' : '无线 Wi-Fi')
            : renderBadge('muted', c.via_mesh || String(c.connection || '').toLowerCase() === 'mesh_eth' ? 'Mesh 有线' : '有线网口');
        },
      },
      {
        key: 'signal_dbm', label: '信号 / 速率',
        render: (c) => {
          if (c.signal_dbm != null) return renderSignalBars(c.signal_dbm);
          const rx = parsePosMbps(c.rx_rate_mbps);
          const tx = parsePosMbps(c.tx_rate_mbps);
          if (!Number.isNaN(rx) && !Number.isNaN(tx)) return el('span', 'mono hint', `${fmtMbpsVal(rx)}/${fmtMbpsVal(tx)}M`);
          if (!Number.isNaN(tx)) return el('span', 'mono hint', `↑${fmtMbpsVal(tx)}M`);
          if (!Number.isNaN(rx)) return el('span', 'mono hint', `↓${fmtMbpsVal(rx)}M`);
          return el('span', 'hint', isWifiClient(c) ? '已关联' : '有线直连');
        },
      },
      { key: 'conns', label: '连接', render: (c) => h('div', { class: 'row', style: 'gap:6px' }, el('span', 'mono', `${c.active_conns ?? 0}`), +(c.hw_offload_conns || 0) > 0 ? renderBadge('ok', `硬解 ${c.hw_offload_conns}`) : null) },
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
    h('div', { class: 'dual-core-grid', style: 'margin-bottom:0' }, c0.el, c1.el),
    el('div', 'res-load-grid', ...[['1m', m.cpu.load1 ?? m.npu.system?.load1], ['5m', m.cpu.load5], ['15m', m.cpu.load15]].map(([l, v]) => el('div', 'res-pill', el('span', null, `${l} 负载`), el('strong', 'mono', String(v ?? '--'))))),
    el('div', 'row', renderBadge(m.sirq != null && m.sirq >= 30 ? 'warn' : 'info', `软中断 ${m.sirq != null ? `${m.sirq}%` : '--'}`), renderBadge('muted', `硬中断 ${m.irq != null ? `${m.irq}%` : '--'}`), renderBadge(gT, gF)),
    el('div', 'res-meta', ...[['型号', dev.model || ctx.board?.model || 'FerroOS', 1], ['内核', dev.kernel || '--', 1], ['运行', dev.uptime_sec != null ? fmtDuration(dev.uptime_sec) : '--']].map(([k, v, mo]) => el('div', null, el('span', null, k), el('b', mo ? 'mono' : null, v))))));

  const { cached_kb, buffers_kb, slab_kb, free_kb, zram_total_kb, zram_used_kb } = m.mem;
  const cBuf = pos(cached_kb) + pos(buffers_kb), slab = pos(slab_kb);
  const act = Math.max(0, m.mTot - (free_kb ?? Math.max(0, m.mAv - cBuf)) - cBuf - slab);
  const zT = pos(zram_total_kb), zU = pos(zram_used_kb || ov?.memory?.zram_used_kb);
  const cols = [['var(--blue)', `活跃 ${mb(act)}M`, act], ['#06b6d4', `缓存 ${mb(cBuf)}M`, cBuf], ['#8b5cf6', `Slab ${mb(slab)}M`, slab], ['var(--border-strong)', `可用 ${mb(m.mAv)}M`, 0]];
  const memCard = renderCard(cardHead('内存与 4 路温控', renderBadge('info', m.mTot > 0 ? `${mb(m.mTot)} MB` : '未采集')), el('div', 'res-col',
    el('div', 'res-segbar', ...cols.slice(0, 3).map(([bg, , kb]) => h('i', { style: `background:${bg};width:${m.mTot > 0 ? Math.min(100, (kb / m.mTot) * 100).toFixed(1) : 0}%` }))),
    el('div', 'res-legend mono', ...cols.map(([bg, l]) => el('span', null, h('i', { class: 'res-dot', style: `background:${bg}` }), l))),
    el('div', 'res-pill', h('div', { class: 'spread', style: 'margin-bottom:6px' }, el('span', null, 'zRAM'), h('b', { class: 'mono', style: 'font-size:12.5px' }, `${mb(zU)}/${mb(zT)} MB`)), makeBar(zT > 0 ? clamp((zU / zT) * 100) : 0, 'blue').el),
    el('div', 'res-tgrid', ...m.therms.map((v, i) => {
      const tm = thermalMeta(v), [l, dec] = THERM_SPEC[i];
      return el('div', 'res-tcell', el('span', null, l), h('strong', { class: 'mono', style: `color:${tm.color}` }, tm.n != null ? tm.n.toFixed(dec) : '--', el('small', null, '°C')),
        el('div', 'res-tbar', h('i', { style: `width:${tm.n != null ? Math.min(100, Math.max(8, (tm.n / 95) * 100)) : 0}%;background:${tm.n != null ? tm.color : 'var(--border)'}` })));
    }))));

  const zcP = m.zcC > 0 ? clamp((m.zcU / m.zcC) * 100) : 0, hwT = m.hwF > 0 ? 'ok' : m.hwTot > 0 ? 'warn' : 'muted';
  const list = Array.isArray((m.npu.wifi || m.home.wifi)?.bands) ? (m.npu.wifi || m.home.wifi).bands : [];
  const cc = String(m.off.tcp_cc || ''), fc = m.off.fullcone_active;
  const bento = (t, r, ...ch) => el('div', 'res-bento', r ? el('div', 'spread', el('span', 'stat-label', t), r) : el('span', 'stat-label', t), ...ch);
  const engCard = renderCard(cardHead('硬件转发与射频', renderBadge(hwT, m.hwF > 0 ? `NPU 硬解 ${m.hwR.pct ?? 0}%` : m.hwR.text), ghostNav(ctx, 'lab/hwdiag', '硬件诊断 →')), el('div', 'grid-4 res-bgrid',
    bento('DDR 硬件流', renderBadge(hwT, m.hwF > 0 ? `${m.hwR.pct ?? 0}%` : '未命中'), el('div', `res-bento-val mono${m.hwF > 0 ? '' : ' is-warn'}`, m.hwF > 0 ? `${m.ddrF} 流` : m.hwR.text), makeBar(m.hwF > 0 ? (m.hwR.pct ?? 0) : 0, m.hwF > 0 ? 'green' : 'amber').el, el('div', 'stat-sub mono', `连接 ${m.hwTot} 条`)),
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
  if (typeof window === 'undefined' || typeof ctx.store?.subscribe !== 'function') return;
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
  let cl = Array.isArray(initCl) ? initCl : Array.isArray(ov?.home?.clients?.list) ? ov.home.clients.list : [];
  const rSt = { loading: !cachedRadar, targets: cachedRadar || [], error: '', updatedAt: cachedRadarAt };

  const hero = createHeroCtrl(ctx, () => curOv), traffic = createTrafficCtrl(ctx), silicon = createSiliconCtrl(ctx);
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
  wrap.appendChild(el('div', 'home-grid', hero.el, traffic.el, silicon.el, ports.el, apps.el, radar.el, clients.el));

  if (typeof window !== 'undefined' && typeof document !== 'undefined') {
    // Stagger secondary non-blocking probes so initial dashboard load never stacks
    // radar pings + FTTR ubus + duplicate clients fetches on dual-core A53 routers.
    setTimeout(() => {
      if (!alive()) return;
      ctx.api.get('/api/wireless/fttr').then((r) => {
        if (alive() && r && typeof r === 'object') { fttr = cachedFttr = r; ports.update(curOv, fttr); }
      }).catch(() => {});
    }, 350);
    setTimeout(() => {
      if (!alive() || Array.isArray(ctx.store.getState().clients)) return;
      ctx.api.get('/api/clients/list').then((r) => {
        if (!alive() || !Array.isArray(r?.clients)) return;
        cl = r.clients; ctx.store.setState({ clients: r.clients });
        if (lastCl !== cl) { lastCl = cl; clients.update(cl); hero.update(curOv, cl); }
      }).catch((e) => { if (alive()) clients.update(cl, String(e?.message || e || '加载失败')); });
    }, 700);
    setTimeout(() => {
      if (alive()) fetchRadar(false);
    }, 1200);
    subscribeLive(ctx, wrap, 'overview', (st, ch) => {
      if (ch.includes('overview') && st.overview && st.overview !== curOv) { clearEl(errH); patch(st.overview); }
      if (ch.includes('clients') && Array.isArray(st.clients) && st.clients !== lastCl) { cl = lastCl = st.clients; clients.update(cl); hero.update(curOv, cl); }
    });
  }
  return wrap;
}
