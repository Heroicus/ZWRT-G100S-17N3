// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Hardware Engine Diagnostics, Migrated SEC Telemetry & 17-Minute RAM Blackbox

import {
  h,
  clearEl,
  copyText,
  exportStamp,
  downloadBlob,
  fmtBitRate,
  fmtBytes,
  fmtHwOffloadRatio,
  ponInfo,
  preserveUiState,
  renderAlert,
  renderBadge as rb,
  renderCard,
  renderDataTable,
  renderRadarGrid,
  renderSectionHeader,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';

const ANOM = 'PPU丢包,ZCAM错,WOE回退,TCP乱序,光功率漂移,WAN丢包,MLD异常,内存紧张,加密回退,计数重置'.split(',');
const ATONE = 'ddwwddwdwi';
const TMAP = { d: 'danger', w: 'warn', i: 'info' };
const NO_ZX = new Set(['f7715tv3', 'g7615v2']);
const ABS = 'position:absolute;pointer-events:none;';
const BAR = 'position:absolute;top:0;bottom:0;transform:translateX(-50%);';

const arr = (x) => (Array.isArray(x) ? x : []);
const cat = (...a) => a.filter(Boolean).join('·') || '--';
const chipOf = (id) =>
  id === 'g7615v2' ? 'MT7916 (Wi-Fi 6)' : id === 'g7715v5' ? 'QCN9224 (Wi-Fi 7)' : /^(g100|f7715tv3)/.test(id) ? 'MT7993 (Wi-Fi 7)' : 'Wi-Fi 射频';

const num = (...vs) => { for (const v of vs) if (v != null && v !== '' && typeof v !== 'boolean') { const n = +v; if (Number.isFinite(n)) return n; } return null; };
const pos = (...vs) => { for (const v of vs) { const n = num(v); if (n > 0) return n; } return null; };
const nowS = () => (Date.now() / 1000) | 0;
const fi = (v) => { const n = num(v); return n === null ? '--' : Math.round(n).toLocaleString('en-US'); };
const fp = (v) => { const n = num(v); return n === null ? '--' : n >= 1e9 ? `${(n / 1e9).toFixed(2)}G包` : n >= 1e6 ? `${(n / 1e6).toFixed(2)}M包` : n >= 1e4 ? `${(n / 1e3).toFixed(1)}K包` : `${fi(n)}包`; };
const fPct = (v, d = 1) => (v != null ? `${(+v).toFixed(d)}%` : '--');
const fTmp = (v) => (v !== null ? `${v.toFixed(1)}°C` : '--');
const fclk = (t) => { const n = pos(t); if (!n) return '--:--:--'; const d = new Date(n * 1000); return Number.isNaN(d.getTime()) ? '--:--:--' : d.toTimeString().slice(0, 8); };
const fspan = (sec) => { const n = num(sec); if (n === null) return '--'; const s = Math.max(0, Math.round(n)), m = (s / 60) | 0, r = s % 60; return m ? (r ? `${m}分${r}秒` : `${m}分`) : `${r}秒`; };
const errMsg = (e) => (!e ? '未知错误' : String(e.message || e.code || e));
const tTone = (v) => { const t = num(v); return t === null ? 'muted' : t >= 80 ? 'danger' : t >= 65 ? 'warn' : 'ok'; };
const toast = (ctx, m, t = 'info', ttl) => ctx.store?.toast?.(m, t, ttl);
const go = (ctx, r) => () => ctx.store?.navigate?.(r);

const optMeta = (rx) => {
  const v = num(rx);
  if (v === null) return { tone: 'muted', label: '--', text: '--' };
  const [tone, label] = v < -27 ? ['danger', '光衰过大'] : v < -24 ? ['warn', '光衰偏大'] : v <= -8 ? ['ok', '正常'] : v <= -5 ? ['warn', '偏强'] : ['danger', '过载'];
  return { tone, label, text: `${v.toFixed(2)} dBm` };
};

const tierB = (t) => rb(t === 'viewer_active' ? 'info' : t === 'post_freeze_elevated' ? 'warn' : 'muted', t === 'viewer_active' ? '实时' : t === 'post_freeze_elevated' ? '冻结' : t === 'unattended_1hz' ? '1Hz' : '常规');

const decAnom = (mask) => {
  const m = +mask || 0, out = [];
  if (m) for (let i = 0; i < ANOM.length; i++) if (m & (1 << i)) out.push({ label: ANOM[i], tone: TMAP[ATONE[i]] });
  return out;
};
const anomTone = (m) => { const a = decAnom(m); return !a.length ? 'ok' : a.some((x) => x.tone === 'danger') ? 'danger' : a.some((x) => x.tone === 'warn') ? 'warn' : 'info'; };

const D = (c, ...k) => h('div', c ? { class: c } : null, ...k);
const DS = (c, style, ...k) => h('div', { ...(c ? { class: c } : {}), style }, ...k);
const S = (c, ...k) => h('span', c ? { class: c } : null, ...k);
const dot = (t = 'muted') => h('span', { class: `status-dot${/^(ok|warn|danger|info)$/.test(t) ? ` is-${t}` : ''}`, 'aria-hidden': 'true' });
const B = (l, fn, c = '', ex = null) => h('button', { type: 'button', class: `btn btn-sm${c ? ` ${c}` : ''}`, onClick: fn, ...ex }, l);
const navB = (ctx, r, l) => B(l, go(ctx, r), 'btn-ghost');
const cHead = (t, b, r = null) => DS('spread', 'width:100%', D('row', h('h3', null, t), b), r);
const fold = (t, open, ...body) => h('details', { class: 'details-card', ...(open ? { open: true } : {}) }, h('summary', null, S(null, t)), D('details-body', ...body));
const subtabs = (items, act, onPick) =>
  h('div', { class: 'subtabs', role: 'tablist' }, ...items.map(([id, l]) => h('button', { type: 'button', role: 'tab', class: `subtab ${act === id ? 'active' : ''}`, onClick: () => onPick(id) }, l)));
const actAlert = (tone, t, body, cta, fn) =>
  D(`alert alert-${tone}`, D('spread', h('strong', { class: 'alert-title', style: 'margin-bottom:0' }, t), cta ? B(cta, fn) : null), body ? DS('alert-body', 'margin-top:4px', body) : null);
const pbar = (pct, col = 'var(--blue)') => { const w = Math.max(0, Math.min(100, num(pct) ?? 0)); return DS('pbar', 'height:7px', h('i', { style: `width:${w ? Math.max(2, w) : 0}%;background:${col}` })); };
const pill = (l, v, t = null) => D('res-pill', t ? D('row', dot(t), S(null, l)) : S(null, l), h('strong', { class: 'mono' }, v));
const kv = (ps) => h('dl', { class: 'kv-list' }, ...ps.flatMap(([k, v]) => [h('dt', null, k), h('dd', { class: 'mono' }, v)]));
const frameCpu = (f) => num(f?.cpu_total_pct, f?.cpu_pct, f?.cpu_util_pct);
const fMemMb = (f) => (f?.mem_avail_kb != null ? Math.round(+f.mem_avail_kb / 1024) : null);
const fMbps = (k) => (k != null ? (+k / 1000).toFixed(1) : '--');
const isWifiCli = (c) => Boolean(c && c.online !== false && (/^(wifi|wireless)$/.test(c.access_type || '') || c.kind === 'wireless' || c.mld_sta === true || c.access === 'MLO' || c.wifi_standard || c.signal_dbm != null));

function parseSec(raw) {
  const s = String(raw || '').trim();
  const o = { has: Boolean(s), kat: null, gcm: false, sha: false, sm4: false, pd0: '', bp: '', irqs: 0, pkts: 0, bytes: 0, err: 0, trng: 0, algs: [], fbk: 0 };
  if (!s) return o;
  const rx = (k) => new RegExp(`(?:^|\\n)\\s*${k}\\s*:\\s*([^\\n]+)`).exec(s)?.[1] || '';
  const kN = (line, k) => +(new RegExp(`(?:^|\\s)${k}=(\\d+)`).exec(line)?.[1] || 0);
  o.kat = (rx('kat_selftest').split(/\s+/)[0] || '').toUpperCase() || null;
  o.gcm = /^ENABLED/i.test(rx('aes_gcm_hw'));
  o.sm4 = rx('sm4_hw_opcodes').includes('cbc=0x');
  const pm = /(\d+)\s*\/\s*(\d+)/.exec(rx('pd0_slots_free')); if (pm) o.pd0 = `${pm[1]}/${pm[2]}`;
  o.bp = /state=([\w-]+)/.exec(rx('pd0_bpool'))?.[1] || '';
  const l1 = rx('pd1_hw_fifo'), lcd = rx('cdev_crypto');
  o.irqs = kN(rx('pd0_hw_fifo'), 'irqs') + kN(rx('pd1_completion'), 'sec_irqs');
  o.trng = +rx('trng_bytes_out').split(/\s+/)[0] || 0;
  let aE = 0, aC = 0, aB = 0, aEr = 0;
  const ai = s.search(/Algorithm\s+Enqueued/i);
  if (ai >= 0) {
    for (const m of s.slice(ai).matchAll(/(?:^|\n)\s*(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/g)) {
      o.algs.push({ name: m[1], completed: +m[3], bytes: +m[4], errors: +m[5], fallbacks: +m[6] });
      aE += +m[2]; aC += +m[3]; aB += +m[4]; aEr += +m[5]; o.fbk += +m[6];
      if (/sha256/i.test(m[1])) o.sha = true;
    }
  }
  o.pkts = (aC || kN(l1, 'cmp') || aE || kN(l1, 'enq')) + kN(lcd, 'ops');
  o.bytes = (aB || kN(l1, 'bytes')) + kN(lcd, 'bytes');
  o.err = (+rx('err_irqs').split(/\s+/)[0] || 0) + aEr + kN(lcd, 'err');
  return o;
}

function bandInfo(b, r, mlo, mloOn) {
  const dis = r?.disabled === true, ap = String(b?.ap_state || '').toUpperCase(), rs = String(r?.ready_state || '').toUpperCase();
  const st = dis ? 'disabled' : (r?.ap_enabled === false || rs === 'DEGRADED_NOT_ENABLED' || ap === 'DISABLED') ? 'degraded' : (r?.ap_enabled === true || ap === 'ENABLED') ? 'healthy' : 'unknown';
  const ch = pos(b?.channel, /^\d+$/.test(String(r?.active_channel ?? '')) ? r.active_channel : null), cCh = String(r?.channel ?? '').trim();
  const chT = ch ? `信道${ch}` : st === 'degraded' ? (/^auto$/i.test(cCh) ? '自动未就绪' : '未广播') : cCh ? (/^auto$/i.test(cCh) ? '自动' : `配${cCh}`) : '--';
  const bw = pos(b?.width_mhz, r?.active_width_mhz), mBw = /(\d{2,3})$/.exec(String(r?.htmode || '').trim());
  const mld = dis ? '停用' : (b?.mld || mlo?.active) && st === 'healthy' ? 'MLD' : (mloOn || mlo?.configured) && st === 'degraded' ? 'MLD中断' : (mloOn || mlo?.configured) && mlo?.active === false ? 'MLD待就绪' : '';
  return { st, woe: b?.en === true ? true : b?.en === false ? false : dis ? false : null, pkts: num(b?.hw_free, r?.woe_hw_free), batches: num(b?.batches, r?.woe_batches), summary: cat(chT, bw ? `${bw}M` : mBw ? `配${mBw[1]}M` : r?.htmode, mld) };
}

function subRoute(ctx, host, sub, onCh, onLeave) {
  if (typeof ctx?.store?.subscribe !== 'function') return () => {};
  let seen = host?.isConnected === true, unsub = null;
  const off = () => { if (!unsub) return; const f = unsub; unsub = null; f(); onLeave?.(); };
  unsub = ctx.store.subscribe((st, ch) => {
    const r = st?.route, left = Boolean(r && (r.domain !== 'lab' || (r.subRoute === 'blackbox') !== (sub === 'blackbox')));
    const out = Boolean(st?.auth?.checked && st?.auth?.authenticated === false);
    if (host?.isConnected === true) seen = true;
    if ((seen && host?.isConnected === false) || out || (Array.isArray(ch) && ch.includes('route') && left)) { off(); return; }
    if (Array.isArray(ch)) onCh(st, ch);
  });
  return off;
}

/* ============================================================================
 * Tab 1: 硬件引擎诊断
 * ============================================================================ */

function buildProbeCard(ctx, pr, onRun) {
  const ls = arr(pr.targets), ok = ls.filter((t) => t?.ok && t.rtt_ms != null && Number.isFinite(+t.rtt_ms)).length;
  const bd = pr.loading ? rb('info', '探测中…') : pr.error ? rb('danger', '失败') : ls.length ? rb(ok === ls.length ? 'ok' : ok ? 'warn' : 'danger', `${ok}/${ls.length} 可达`) : rb('muted', '待探测');
  const body = pr.error ? D('stack', renderAlert('danger', '探针失败', pr.error), ls.length ? renderRadarGrid(ls) : null)
    : pr.loading && !ls.length ? D('empty-box', '探测中…')
    : !ls.length ? D('empty-box', '点击「执行链路探针」发起延迟测试')
    : D('stack', renderRadarGrid(ls), D('spread', S('hint mono', pr.upd ? fclk(pr.upd) : ''), navB(ctx, 'services/tools', '工具 →')));
  return renderCard(cHead('链路探针', bd, B(pr.loading ? '探测中…' : '执行链路探针', onRun, 'btn-primary', { disabled: pr.loading })), body);
}

function buildSecCard(ctx, sec, err, diagPre) {
  const raw = typeof sec?.sec_stats_raw === 'string' ? sec.sec_stats_raw : '', p = parseSec(raw), pre = sec?.sec_debugfs_present ?? diagPre ?? null;
  const tuns = arr(sec?.tunnels), sa = tuns.filter((t) => t && t.enabled !== false).length;
  const [bt, bl] = err && !sec ? ['danger', '采集失败'] : p.kat === 'FAILED' ? ['danger', 'KAT 异常'] : p.kat === 'PASSED' ? ['ok', 'KAT 通过'] : pre ? ['info', '已加载'] : pre === false ? ['muted', '未加载'] : ['muted', '--'];
  const nodes = [];
  if (err && !sec) {
    nodes.push(renderAlert('warn', 'SEC 接口不可用', err));
  } else {
    const caps = [p.gcm && 'AES-GCM', p.sha && 'SHA256', p.sm4 && 'SM4', sec?.sec_crypto_offload === 'Supported' && 'ESP 硬解'].filter(Boolean);
    const drv = p.kat === 'PASSED' ? '在线·KAT通过' : p.kat === 'FAILED' ? '自检失败' : pre ? '已挂载' : pre === false ? '未加载' : '--';
    nodes.push(
      D('grid-2', pill('引擎/驱动', drv), pill('隧道/SA', sec ? `${sa} / ${tuns.length}` : '--'), pill('硬加吞吐', p.has ? `${fi(p.pkts)} 包 · ${fmtBytes(p.bytes)}` : '--'), pill('错/回退', p.has ? `${fi(p.err)} / ${fi(p.fbk)}` : '--')),
      D('spread hint', S(null, caps.length ? caps.join(' · ') : pre ? 'ZX279133 SEC' : '--'), S('mono', p.has ? `中断${fi(p.irqs)} · TRNG ${fmtBytes(p.trng)}` : sec?.forwarding_path === 'cpu_kernel_xfrm' ? 'SEC+XFRM' : ''))
    );
    const det = [];
    if (p.algs.length) det.push(renderDataTable([['name', '算法'], ['completed', '完成', (r) => fi(r.completed)], ['bytes', '流量', (r) => fmtBytes(r.bytes)], ['errors', '错/回退', (r) => `${fi(r.errors)}/${fi(r.fallbacks)}`]].map(([key, label, render]) => ({ key, label, mono: true, ...(render ? { render } : {}) })), p.algs));
    if (raw) det.push(D('stack', D('spread', S('hint mono', p.pd0 ? `PD0 ${p.pd0}${p.bp ? `·${p.bp}` : ''}` : 'debugfs'), B('复制', () => copyText(ctx, raw, '已复制'))), h('pre', { class: 'code-block' }, raw)));
    if (det.length) nodes.push(fold(`算法与统计${p.algs.length ? ` (${p.algs.length})` : ''}`, false, ...det));
  }
  return renderCard(cHead('ZX279133 SEC 硬件加解密引擎', rb(bt, bl), navB(ctx, 'security/vpn', 'VPN →')), D('stack', ...nodes));
}

function buildHwDiag(ctx, st, act) {
  const { diag, ov, rad, cli, sec, errs, upd, ref, prb } = st;
  const hasCore = Boolean(diag || ov), root = D('stack');
  const hm = ov?.home || {}, nl = ov?.npu_live || {}, ofl = nl.offload || {}, sl = nl.system || {}, wl = nl.wifi || {};
  const hc = hm.cpu || {}, hMem = hm.memory || {}, ht = hm.thermal || {}, hn = hm.npu || {}, hw = hm.wifi || {}, hp = hm.pon || {};
  const bid = String(diag?.board_id || ov?.board_id || ctx.board?.board_id || '').toLowerCase();
  const model = hm.device?.model || ctx.board?.model || (bid ? bid.toUpperCase() : 'ZX279133');
  const wChip = diag?.wifi_chipset || chipOf(bid), hasZx = !NO_ZX.has(bid), pi = ponInfo(hp);

  const ddrMb = pos(ofl.ddr_mb), ageD = pos(ofl.age_depth), np = ov?.npu || {}, ovC = np.conntrack_complete, dgC = diag?.conntrack_complete;
  const [ctOk, ctTot, ctHw, ctSw] =
    ovC === true && num(np.ct_total) !== null ? [true, num(np.ct_total), num(np.ct_hw_offload), num(np.ct_sw_offload)] :
    num(ofl.conntrack_total) !== null ? [ovC !== false, num(ofl.conntrack_total), num(ofl.conntrack_hw), ofl.conntrack_offload != null && num(ofl.conntrack_hw) != null ? Math.max(0, +ofl.conntrack_offload - num(ofl.conntrack_hw)) : num(diag?.conntrack_sw_offload)] :
    diag && dgC !== false && num(diag.conntrack_total) !== null ? [dgC ?? true, num(diag.conntrack_total), num(diag.conntrack_hw_offload), num(diag.conntrack_sw_offload)] :
    [ovC === false || dgC === false ? false : null, null, null, null];

  const hwFlows = num(ofl.hw_flows, ctHw), ddrPct = hwFlows !== null && ageD ? Math.min(100, (hwFlows / ageD) * 100) : null;
  const hwR = ctOk === false ? { text: '统计不完整', tone: 'warn' } : ctTot === null || ctHw === null ? { text: '--', tone: 'muted' } : fmtHwOffloadRatio(ctHw, ctTot);
  const zUsed = num(ofl.zcam_used, diag?.zcam_used, np.zcam_used, hn.zcam_used), zCap = pos(ofl.zcam_capacity, diag?.zcam_capacity, np.zcam_capacity, hn.zcam_capacity);
  const zPct = zUsed !== null && zCap ? Math.min(100, (zUsed / zCap) * 100) : null, zRdy = diag?.zcam_ready ?? np.zcam_ready ?? ofl.ready ?? null;
  const npuErr = num(ofl.error), npuPend = num(ofl.pending);
  const { esp_rss: er, esp_ipv6: e6, qos_enabled: qe, l2br_armed: l2, fullcone_active: fca, fullcone: fc0, tcp_cc: tcc } = ofl;
  const l2Obj = diag?.l2br || null;
  const l2Armed = np.l2br_ppu_armed ?? (l2Obj?.present ? l2Obj.ppu_armed : l2);
  const l2Unmapped = +(np.l2br_unmapped_rejects ?? l2Obj?.unmapped_rejects ?? 0);
  const l2RejReason = l2Unmapped > 0 ? (l2Obj?.reject_reason || 'pon_omci_unmapped') : '';
  const l2RejDev = l2Unmapped > 0 ? (l2Obj?.reject_dev || '') : '';
  const l2PonBr = +(np.l2br_pon_bridges ?? l2Obj?.pon_bridges ?? 0);
  const l2FdbHw = +(np.l2br_fdb_hw ?? l2Obj?.fdb_hw ?? 0);
  const l2D13u = Boolean(np.l2br_d13u_armed ?? l2Obj?.d13u_armed);
  const l2Healthy = l2Unmapped === 0 && l2PonBr > 0 && l2Armed === true;
  const hwZero = !l2Healthy && ((ctOk === true && ctTot > 0 && ctHw === 0) || (diag?.hw_offload_zero_warning === true && (ctHw === null || ctHw === 0)));
  const fHw = ofl.flow_offloading_hw ?? hn.hw_offload_enabled ?? null, fSw = ofl.flow_offloading ?? hn.offload_enabled ?? null;

  const khzM = (...vs) => { const k = pos(...vs); return k ? Math.round(k / 1000) : null; };
  const c0M = khzM(hc.cpu0_khz, sl.cpu_cur_khz), c1M = khzM(hc.cpu1_khz, hc.cpu0_khz, sl.cpu_cur_khz);
  const cMin = khzM(hc.min_khz, sl.cpu_min_khz), cMax = khzM(hc.max_khz, sl.cpu_max_khz), oppM = pos(diag?.cpu_opp_max_mhz);
  const cTot = num(hc.total_pct), c0P = num(hc.cpu0_pct, hc.total_pct), c1P = num(hc.cpu1_pct, hc.total_pct);
  const memT = pos(hMem.total_kb, sl.mem_total_kb, ov?.memory?.total_kb), memA = num(hMem.avail_kb, sl.mem_avail_kb, diag?.mem_available_kib, ov?.memory?.available_kb);
  const tSoc = num(ht.soc_c, sl.temp_cpu_c, diag?.soc_temp_millic != null ? +diag.soc_temp_millic / 1000 : null);
  const ponOpt = optMeta(hp.rx_dbm);

  const bands = arr(wl.bands), radios = arr(rad?.radios);
  const mlo = ov?.wifi7_live?.mlo || rad?.wifi7_live?.mlo || {}, mloOn = Boolean(rad?.mlo_enabled || mlo?.configured);
  const b24 = bandInfo(bands[0] || {}, radios.find((r) => /2/.test(r?.band || '') || r?.name === 'radio0'), mlo, mloOn);
  const b5 = bandInfo(bands[1] || {}, radios.find((r) => /5/.test(r?.band || '') || r?.name === 'radio1'), mlo, mloOn);
  const woeOn = wl.woe_enabled ?? hw.woe_enabled ?? null, woeTot = b24.pkts !== null || b5.pkts !== null ? (b24.pkts || 0) + (b5.pkts || 0) : null;
  const woeSta = num(wl.stas, hw.stas), wifiCnt = Array.isArray(cli?.clients) ? cli.clients.filter(isWifiCli).length : num(hm.clients?.wireless, woeSta);
  const deg = [b24.st === 'degraded' && '2.4 GHz', b5.st === 'degraded' && '5 GHz'].filter(Boolean);
  const mloWarn = (mloOn || mlo?.configured) && (deg.length > 0 || (mlo?.active === false && Boolean(mlo?.reason || mlo?.last_error)));

  const hasEv = ofl.ready != null || zRdy != null || ctTot != null || hwFlows != null || zUsed != null;
  const [tt, tl] = !hasCore ? ['danger', '采集失败'] : npuErr > 0 ? ['danger', `NPU错 ${fi(npuErr)}`] : deg.length ? ['warn', `${deg.join('/')} 未广播`] : l2Unmapped > 0 ? ['warn', 'L2 桥被拒'] : ofl.ready === false || zRdy === false ? ['warn', '未就绪'] : hwZero ? ['warn', '硬解未命中'] : fHw === false ? ['warn', '硬解关闭'] : errs.length ? ['warn', '部分暂缺'] : hasEv ? ['ok', '硬件引擎正常'] : ['muted', '待采集'];

  root.appendChild(renderSectionHeader('硬件引擎诊断', `${model} · ${wChip}${upd ? ` · ${fclk(upd)}` : ''}`, D('row', rb(tt, tl), B(ref ? '刷新中…' : '刷新', act.onRefresh, '', { disabled: ref }))));

  if (!hasCore) {
    root.appendChild(D('stack', renderAlert('danger', '无法获取设备硬件引擎遥测（已禁止展示虚假正常态）', errs.map((e) => `${e.label}:${e.message}`).join('；') || '接口无响应'), D('row', B('重新采集', act.onRefresh, 'btn-primary'))));
    return root;
  }
  if (errs.length) root.appendChild(actAlert('warn', `部分遥测接口采集失败（${errs.length} 项）`, errs.map((e) => `${e.label}(${e.message})`).join(' · '), '重试', act.onRefresh));
  if (l2Unmapped > 0) root.appendChild(actAlert('warn', `光猫 L2 硬件桥被拒 (${l2RejReason || 'pon_omci_unmapped'})`, `${l2RejDev || 'br-wan-bridge'} 当前走 CPU 软桥接；开启 l2br_epon_untagged / l2br_gpon_untagged 可启用硬件直通。`, '流控 →', go(ctx, 'traffic/qos')));
  if (hwZero) root.appendChild(actAlert('warn', '活跃连接尚未命中 NPU 硬件流表', `活跃 ${fi(ctTot)} 条，硬件流 0（软快转 ${fi(ctSw)}）。`, '流控 →', go(ctx, 'traffic/qos')));
  if (mloWarn || deg.length) root.appendChild(actAlert('danger', deg.length ? `${deg.join(' / ')} 射频未广播` : 'MLO 未就绪', cat(num(mlo?.links) !== null && `MLO ${mlo.links}/2`, mlo?.reason || mlo?.last_error || '核查信道频宽'), 'Wi-Fi →', go(ctx, 'wireless/radios')));

  const sTone = tTone(tSoc);
  root.appendChild(
    renderCard(
      cHead('硅片摘要', rb(sTone, tSoc !== null ? `SoC ${fTmp(tSoc)}` : '--'), navB(ctx, 'overview/resources', '资源 →')),
      D('stack',
        D('grid-4',
          pill('SoC 温度', fTmp(tSoc), sTone),
          pill('双核 CPU', cTot !== null ? `${Math.round(cTot)}%${c0M ? `·${c0M}M` : ''}` : c0M ? `${c0M}M` : '--', cTot >= 85 ? 'danger' : cTot !== null ? 'info' : 'muted'),
          pill('可用内存', memA !== null ? `${Math.round(memA / 1024)}M${memT ? `/${Math.round(memT / 1024)}M` : ''}` : '--', memA !== null && memA < 98304 ? 'warn' : memA !== null ? 'ok' : 'muted'),
          pill(`${pi.short} 光功率`, ponOpt.text, ponOpt.tone)),
        fold('4 路温度与频点', false,
          D('grid-4', ...[['SoC', tSoc], ['5G Wi-Fi', num(ht.wifi5_c, sl.temp_wifi5_c)], ['2.4G Wi-Fi', num(ht.wifi24_c, sl.temp_wifi24_c)], ['光模块', num(ht.optical_c)]].map(([n, v]) => pill(n, fTmp(v), tTone(v)))),
          kv([
            ['频率/占用', `C0 ${c0M ? `${c0M}M` : '--'}(${fPct(c0P, 0)}) · C1 ${c1M ? `${c1M}M` : '--'}(${fPct(c1P, 0)})`],
            ['中断/调频', `软${fPct(hc.sirq_pct, 0)} 硬${fPct(hc.irq_pct, 0)} · ${hc.governor || sl.cpu_gov || '--'}${cMin && cMax ? `(${cMin}-${cMax}M)` : oppM ? `(≤${oppM}M)` : ''}`],
            ['负载', `${hc.load1 || sl.load1 || '--'} / ${hc.load5 || '--'} / ${hc.load15 || '--'}`],
            ['光功率', `RX ${ponOpt.text}${hp.tx_dbm != null ? ` · TX ${(+hp.tx_dbm).toFixed(2)}` : ''}`],
          ])
        )
      )
    )
  );

  const tCol = (t, title, tag, val, cap, pct, pTxt, col, cells) =>
    D('rf-band-col',
      D('rf-band-head', D('row', dot(t), h('strong', null, title)), S('hint mono', tag)),
      D('spread', DS('mono stat-value', 'margin-top:0', val, cap ? S('hint', ` ${cap}`) : null), h('strong', { class: 'mono', style: `color:${col}` }, pTxt)),
      pbar(pct ?? 0, col),
      D('grid-3', ...cells.map(([l, v]) => pill(l, v)))
    );

  const npuT = npuErr > 0 ? 'danger' : hwZero || ofl.ready === false || zRdy === false ? 'warn' : hwR.tone;
  const npuL = npuErr > 0 ? `错 ${fi(npuErr)}` : hwR.text !== '--' ? `硬解 ${hwR.text}` : ofl.ready ? '就绪' : '--';
  root.appendChild(
    renderCard(
      cHead('NPU 转发与流表', rb(npuT, npuL), navB(ctx, 'overview/connections', '连接 →')),
      D('stack',
        D('rf-dual-grid',
          tCol(hwZero ? 'warn' : hwFlows > 0 ? 'ok' : 'muted', 'NPU DDR 硬件流表', ddrMb ? `${ddrMb}MiB DDR` : '主表', fi(hwFlows), ageD ? `/ ${fi(ageD)}` : '', ddrPct, ddrPct !== null ? `${ddrPct > 0 && ddrPct < 0.01 ? '<0.01' : ddrPct.toFixed(2)}%` : '--', hwZero ? 'var(--amber-dot)' : 'var(--blue)', [['硬解占比', hwR.text], ['软快转', fi(ctSw)], ['错/同步', npuErr !== null || npuPend !== null ? `${fi(npuErr)}/${fi(npuPend)}` : '--']]),
          tCol(zRdy === false ? 'warn' : zUsed !== null ? 'ok' : 'muted', '片上 ZCAM 查找表', zCap ? `${fi(zCap)}槽` : 'CAM', fi(zUsed), zCap ? `/ ${fi(zCap)}` : '', zPct, fPct(zPct), zPct >= 85 ? 'var(--amber-dot)' : 'var(--green-dot)', [['WOE槽', wl.zcam != null ? fi(wl.zcam) : '--'], ['限速槽', num(diag?.hw_rate_slots_used) !== null ? `${fi(diag.hw_rate_slots_used)}/${fi(pos(diag?.hw_rate_slots_max) ?? 32)}` : '--'], ['TCF池', num(diag?.tcf_pool_mib) !== null ? `${fi(diag.tcf_pool_mib)}MiB` : '--']])
        ),
        fold('表项深度', false, kv([
          ['DDR 老化', ageD ? `${fi(ageD)}${ddrMb ? ` (${ddrMb}MiB)` : ''}` : '--'],
          ['索引/统计', `${fi(pos(ofl.ikey_depth))} / ${fi(pos(ofl.stat_depth))}`],
          ['SE-DDR/PLCR', `${pos(ofl.seddr_mb) ? `${pos(ofl.seddr_mb)}MiB` : '--'} / ${fi(pos(ofl.plcr_buckets))}`],
          ['总/硬/软', ctOk === false ? '未完成' : `${fi(ctTot)} / ${fi(ctHw)} / ${fi(ctSw)}`],
        ]))
      )
    )
  );

  const bRow = (l, b, col) =>
    D('rf-band-col',
      D('spread', D('row', dot(b.st === 'degraded' ? 'danger' : b.st === 'healthy' ? 'ok' : 'muted'), h('strong', null, l)), h('span', { class: 'hint', style: `color:${b.st === 'degraded' ? 'var(--red)' : 'var(--muted)'}` }, b.st === 'degraded' ? '未广播' : b.st === 'disabled' ? '停用' : b.woe === true ? 'WOE开' : b.woe === false ? 'WOE关' : b.st === 'healthy' ? '在线' : '--')),
      D('spread', S('mono hint', b.summary), DS(null, 'text-align:right', h('strong', { class: 'mono', style: `font-size:16px;color:${col}` }, fp(b.pkts)), D('hint mono', b.batches !== null ? `${fi(b.batches)}批` : '--')))
    );
  const woeCard = renderCard(
    cHead('无线与 WOE', rb(deg.length ? 'danger' : woeOn ? 'ok' : 'muted', deg.length ? '异常' : woeOn ? 'WOE激活' : woeOn === false ? '关闭' : '--'), navB(ctx, 'wireless/radios', 'Wi-Fi →')),
    D('stack',
      bRow('2.4 GHz', b24, 'var(--blue)'),
      bRow('5 GHz', b5, 'var(--green)'),
      D('spread soft-panel', S('hint', `在线无线终端 ${fi(wifiCnt)} 台${woeSta !== null && woeSta !== wifiCnt ? `·WOE ${fi(woeSta)}` : ''}`), h('strong', { class: 'mono' }, `总 ${woeTot >= 1e4 ? `${fi(woeTot)}(${fp(woeTot)})` : fp(woeTot)}`)),
      wl.peers ? D('hint mono', `MLO ${fi(wl.peers.mlo?.hw_free ?? 0)}·MLD单 ${fi(wl.peers.mld_single?.hw_free ?? 0)}·常规 ${fi(wl.peers.ordinary?.hw_free ?? 0)}`) : null
    )
  );
  root.appendChild(D('grid-2', woeCard, buildSecCard(ctx, sec, errs.find((e) => e.key === 'sec')?.message || '', diag?.sec_debugfs_present)));

  const zxR = ofl.zx279201_ready ?? hn.zx279201_ready ?? null, zx10 = ofl.zx279201_10g_link ?? null, zxP = ofl.zx279201_phy_link ?? null;
  const zxSp = pos(ofl.zx279201_speed_mbps, hn.zx279201_speed_mbps), sfp = Boolean(hn.sfp_combo && hn.sfp_active), sfpSp = pos(hn.sfp_speed, zxSp);
  const phyT = sfp ? `SFP 光口激活${sfpSp ? ` · ${sfpSp} Mbps` : ''}` : zxP === true ? `RJ45${zxSp ? `·${zxSp}M` : ''}${ofl.zx279201_duplex ? ` ${ofl.zx279201_duplex}` : ''}` : zxP === false ? '未接' : '--';
  const fcK = fca != null || fc0 != null || hn.fullcone != null, fc = fca === true || +fc0 > 0 || +hn.fullcone > 0;
  const cc = tcc ? String(tcc) : '', mc = ofl.mcast_offload ?? hn.mcast_offload ?? null;
  const sw = (v, a, b) => (v === true ? a : v === false ? b : '--');
  const l2Val = l2Unmapped > 0
    ? `${l2RejReason || 'pon_omci_unmapped'}${l2RejDev ? `(${l2RejDev})` : ''}`
    : l2Healthy
      ? `桥${l2PonBr}${l2D13u ? '·D13U' : ''}·FDB${l2FdbHw}`
      : l2Armed ? '就绪' : l2Armed === false ? '常规' : '--';

  const matrix = [
    ...(hasZx ? [
      [zx10 ? 'ok' : zxR ? 'info' : 'muted', 'ZX279201 10G', zx10 ? `锁定${ofl.zx279201_chip_id ? `(${ofl.zx279201_chip_id})` : ''}` : zx10 === false ? '未锁' : zxR ? '在线' : '--'],
      [sfp || zxP ? 'ok' : 'muted', 'ZX279201 2.5G/SFP', `${phyT}${ofl.zx279201_2500basex_link ? '·2500X' : ''}`],
    ] : []),
    [fHw ? 'ok' : fHw === false ? 'warn' : 'muted', '硬解/软快', fHw === null && fSw === null ? '--' : `${sw(fHw, '硬开', '硬关')}/${sw(fSw, '软开', '软关')}`],
    [fcK && fc ? 'ok' : 'muted', 'FullCone', !fcK ? '--' : fc ? 'NAT1' : '标准'],
    [/^bbr$/i.test(cc) ? 'ok' : cc ? 'info' : 'muted', 'TCP 拥塞', cc ? cc.toUpperCase() : '--'],
    [er ? 'ok' : 'muted', 'ESP RSS/v6', er == null && e6 == null ? '--' : `${sw(er, 'RSS开', 'RSS关')}·${sw(e6, 'v6开', 'v6关')}`],
    [l2Unmapped > 0 ? 'warn' : qe || l2Healthy ? 'ok' : 'muted', 'QoS / L2', qe != null || l2Armed != null || l2Unmapped > 0 ? `QoS${qe ? '开' : '关'}·L2${l2Val}` : '--'],
    [mc ? 'ok' : 'muted', '组播硬解', mc === true ? `开(${fi(num(ofl.mcast_active_groups, hn.mcast_active_groups) ?? 0)})` : mc === false ? '关' : '--'],
  ];

  root.appendChild(D('grid-2',
    renderCard(cHead(hasZx ? 'ZX279201 与特性' : '数据面引擎特性', hasZx ? rb(zx10 ? 'ok' : zxR ? 'info' : 'muted', zx10 ? '10G锁' : zxR ? '在线' : '待机') : null), D('grid-2', ...matrix.map(([t, l, v]) => pill(l, v, t)))),
    buildProbeCard(ctx, prb, act.onRunProbe)
  ));
  return root;
}

async function renderHwDiagTab(ctx) {
  const box = D('stack');
  let lSeq = 0, pSeq = 0;
  const st = { diag: null, ov: null, rad: null, cli: null, sec: null, errs: [], upd: 0, ref: false, prb: { loading: false, targets: [], error: '', upd: 0 } };
  const paint = () => { clearEl(box); box.appendChild(buildHwDiag(ctx, st, { onRefresh: () => load(true), onRunProbe: runProbe })); };

  async function runProbe() {
    const seq = ++pSeq;
    st.prb = { ...st.prb, loading: true, error: '' }; paint();
    try {
      const res = await ctx.api.get('/api/overview/radar', { timeoutMs: 60000 });
      if (seq !== pSeq) return;
      const targets = arr(res?.targets);
      st.prb = { loading: false, targets, error: targets.length ? '' : '无目标', upd: nowS() };
      toast(ctx, targets.length ? '探针完成' : '无结果', targets.length ? 'ok' : 'warn', 2400);
    } catch (e) {
      if (seq !== pSeq) return;
      st.prb = { ...st.prb, loading: false, error: errMsg(e) };
      toast(ctx, `探针失败：${errMsg(e)}`, 'danger');
    }
    paint();
  }

  async function load(notify = false) {
    const seq = ++lSeq;
    st.ref = true;
    if (st.diag || st.ov) paint();
    const specs = [['diag', '诊断', '/api/lab/hwdiag'], ['ov', '概览', '/api/overview'], ['rad', '射频', '/api/wireless/radios'], ['cli', '终端', '/api/clients/list'], ['sec', 'SEC', '/api/security/ipsec']];
    const res = await Promise.allSettled(specs.map(([, , u]) => ctx.api.get(u)));
    if (seq !== lSeq) return;
    const errs = []; let coreOk = 0;
    res.forEach((r, i) => {
      const [f, lbl] = specs[i];
      if (r.status === 'fulfilled' && r.value && typeof r.value === 'object') { st[f] = r.value; if (f === 'diag' || f === 'ov') coreOk++; }
      else errs.push({ key: f, label: lbl, message: r.status === 'rejected' ? errMsg(r.reason) : '空响应' });
    });
    if (st.ov && ctx.store?.setState) {
      const pS = num(ctx.store.getState?.()?.overview?.sample_seq), nS = num(st.ov?.sample_seq);
      if (pS === null || nS === null || nS >= pS) ctx.store.setState({ overview: st.ov });
    }
    st.errs = errs; if (coreOk) st.upd = nowS(); st.ref = false; paint();
    if (notify) toast(ctx, !coreOk ? `刷新失败：${errs[0]?.message || '无响应'}` : errs.length ? `部分已更新(${errs.length}失败)` : '已更新', !coreOk ? 'danger' : errs.length ? 'warn' : 'ok', 2200);
  }

  await load(false);
  let left = false;
  let seen = box.isConnected === true;
  let unsubDiag = null;
  const stopSse = () => {
    left = true;
    if (unsubDiag) {
      const f = unsubDiag;
      unsubDiag = null;
      f();
    }
  };
  const unsubRoute = subRoute(ctx, box, 'hwdiag', (s, ch) => {
    if (ch.includes('overview') && s.overview && s.overview !== st.ov) {
      st.ov = s.overview;
      if (st.errs.length) st.errs = st.errs.filter((e) => e.key !== 'ov');
      st.upd = nowS();
      preserveUiState(box, paint);
    }
  }, stopSse);
  unsubDiag = ctx.sse?.onTopic?.('hwdiag.delta', (payload) => {
    if (left) return;
    if (box.isConnected === true) seen = true;
    const cur = ctx.store?.getState?.();
    const loggedOut = Boolean(cur?.auth?.checked && cur?.auth?.authenticated === false);
    if ((seen && box.isConnected === false) || loggedOut) {
      unsubRoute();
      stopSse();
      return;
    }
    if (cur?.viewMode === 'replay' || ctx.api?.isReplayMode?.() || cur?.livePaused) return;
    if (payload && typeof payload === 'object') {
      st.diag = payload;
      if (st.errs.length) st.errs = st.errs.filter((e) => e.key !== 'diag');
      st.upd = nowS();
      preserveUiState(box, paint);
    }
  }) || null;
  box._cleanup = () => {
    unsubRoute();
    stopSse();
  };
  return box;
}

/* ============================================================================
 * Tab 2: 17 分钟运行黑匣子（唯一回放中心）
 * ============================================================================ */

function timeAxis(frames) {
  const n = frames.length;
  const up = frames.map((f) => num(f?.uptime_ms));
  const hasMono = up.filter((t) => t !== null && t >= 0).length >= 2;
  const ts = hasMono ? up : frames.map((f) => pos(f?.ts_sec));
  const v = ts.filter((t) => t !== null);
  const minT = v.length >= 2 ? Math.min(...v) : null, maxT = v.length >= 2 ? Math.max(...v) : null, useT = minT !== null && maxT > minT;
  const ratio = (i) => (n <= 1 ? 0.5 : useT && ts[i] !== null ? Math.max(0, Math.min(1, (ts[i] - minT) / (maxT - minT))) : Math.max(0, Math.min(1, i / (n - 1))));
  const near = (r) => {
    const c = Math.max(0, Math.min(1, r));
    if (n <= 1) return 0;
    if (!useT) return Math.round(c * (n - 1));
    const tgt = minT + c * (maxT - minT);
    let bi = 0, bd = Infinity;
    for (let i = 0; i < n; i++) if (ts[i] !== null) { const d = Math.abs(ts[i] - tgt); if (d < bd) { bd = d; bi = i; } }
    return bi;
  };
  const span = useT ? (hasMono ? (maxT - minT) / 1000 : maxT - minT) : n - 1;
  return { span: Math.max(0, span), ratio, near };
}

function buildChart({ title, unit, frames, axis, series, minB = null, maxB = null, fIdx = -1, onPick }) {
  const W = 420, n = frames.length, all = [];
  const ex = series.map((s) => ({ ...s, vals: frames.map((f) => { const v = num(s.get(f)); if (v !== null) all.push(v); return v; }) }));
  const has = all.length > 0;
  let yMin = minB ?? (has ? Math.min(...all) : 0), yMax = maxB ?? (has ? Math.max(...all) : 100);
  if (has && yMax <= yMin) { const d = Math.max(1, Math.abs(yMax) * 0.15); yMin = minB != null ? Math.min(minB, yMin - d) : yMin - d; yMax += d; }
  else if (has && maxB === null) { const sp = yMax - yMin; yMax += sp * 0.12; if (minB === null) yMin = Math.max(0, yMin - sp * 0.08); }

  const xp = (i) => axis.ratio(i) * 100, ys = (v) => 8 + (1 - Math.max(0, Math.min(1, (v - yMin) / (yMax - yMin || 1)))) * 84;
  const kids = [36, 64].map((y) => svgEl('line', { x1: 0, y1: y, x2: W, y2: y, stroke: 'var(--line)', 'stroke-width': 1, 'vector-effect': 'non-scaling-stroke' }));

  for (const s of ex) {
    const segs = []; let cur = [];
    for (let i = 0; i < n; i++) { if (s.vals[i] === null) { if (cur.length) segs.push(cur); cur = []; } else cur.push(`${(axis.ratio(i) * W).toFixed(1)},${ys(s.vals[i]).toFixed(1)}`); }
    if (cur.length) segs.push(cur);
    for (const sg of segs) {
      if (sg.length < 2) continue;
      const d = `M ${sg.join(' L ')}`;
      if (s.fill) kids.push(svgEl('path', { d: `${d} L ${sg[sg.length - 1].split(',')[0]},92 L ${sg[0].split(',')[0]},92 Z`, fill: s.color, 'fill-opacity': '0.13' }));
      kids.push(svgEl('path', { d, fill: 'none', stroke: s.color, 'stroke-width': s.dash ? 1.6 : 2, 'stroke-dasharray': s.dash ? '4,3' : null, 'vector-effect': 'non-scaling-stroke' }));
    }
  }

  const svg = svgEl('svg', { viewBox: `0 0 ${W} 100`, preserveAspectRatio: 'none', style: 'width:100%;height:100px;display:block' }, ...kids);
  const guide = DS(null, `${ABS}${BAR}width:1.5px;background:var(--blue);opacity:.75;display:${n ? 'block' : 'none'}`);
  const fLine = fIdx >= 0 && fIdx < n ? DS(null, `${ABS}top:0;bottom:0;border-left:1.5px dashed var(--amber-dot);left:${xp(fIdx).toFixed(3)}%`) : null;
  const dots = ex.map((s) => ({ el: h('span', { style: `${ABS}width:8px;height:8px;border-radius:50%;background:${s.color};border:1.5px solid var(--paper);transform:translate(-50%,-50%);display:none` }), vals: s.vals, fmt: s.fmt }));
  const empty = !has ? DS('hint', `${ABS}inset:0;display:flex;align-items:center;justify-content:center`, '无样本') : null;
  const inner = DS(null, 'position:relative;height:100px;touch-action:none', svg, fLine, guide, ...dots.map((d) => d.el), empty);

  if (n > 1 && onPick) {
    let dn = false;
    const pk = (ev) => { const r = inner.getBoundingClientRect?.(); if (r?.width) onPick(axis.near((ev.clientX - r.left) / r.width), true); };
    inner.addEventListener('pointerdown', (ev) => { dn = true; try { inner.setPointerCapture?.(ev.pointerId); } catch (_) {} pk(ev); });
    inner.addEventListener('pointermove', (ev) => { if (dn) pk(ev); });
    const end = (ev) => { if (!dn) return; dn = false; try { inner.releasePointerCapture?.(ev.pointerId); } catch (_) {} onPick(null, false); };
    inner.addEventListener('pointerup', end);
    inner.addEventListener('pointercancel', end);
  }

  const readEl = h('strong', { class: 'mono' }, '--');
  const rng = has ? `${yMin.toFixed(unit === 'dBm' ? 1 : 0)}~${yMax.toFixed(unit === 'dBm' ? 1 : 0)}${unit}` : '无样本';
  const el = D('stack soft-panel',
    D('spread', h('strong', null, title), readEl),
    DS('soft-panel', `cursor:${n > 1 ? 'crosshair' : 'default'};padding:4px 8px;background:var(--paper)`, inner),
    D('spread', D('row', ...ex.map((s) => h('span', { class: 'hint row', style: 'gap:4px' }, h('i', { style: `width:9px;height:3px;background:${s.color}` }), s.label))), S('mono hint', rng))
  );

  return {
    el,
    setCursor(i) {
      if (!n) return;
      const c = Math.max(0, Math.min(n - 1, i)), x = `${xp(c).toFixed(3)}%`, out = [];
      guide.style.left = x; guide.style.display = 'block';
      for (const d of dots) {
        const v = d.vals[c];
        if (v != null) { d.el.style.left = x; d.el.style.top = `${ys(v).toFixed(2)}%`; d.el.style.display = 'block'; out.push(d.fmt ? d.fmt(v) : `${v}${unit}`); }
        else d.el.style.display = 'none';
      }
      readEl.textContent = out.length ? out.join(' / ') : '--';
    },
  };
}

function buildBlackbox(ctx, bb, act) {
  const { data, src: bbSrc, fol, selSeq, tMode, tOpen, m4: bbM4, play, err, loading } = bb;
  const frames = arr(data?.frames), n = frames.length, frz = data?.freeze || {};
  const fid = frz.freeze_id || 1, preC = +(frz.pre_trigger_count || 0), postC = +(frz.post_trigger_count || 0);
  const hasFrz = Boolean(frz.freeze_id > 0 || preC + postC > 0);
  const src = data?.source === 'freeze' || bbSrc === 'freeze' ? 'freeze' : 'ring';
  const replay = ctx.api?.isReplayMode?.() === true || ctx.store?.getState?.()?.viewMode === 'replay';
  const axis = timeAxis(frames), fIdx = frz.trigger_seq > 0 ? frames.findIndex((f) => +f.seq === +frz.trigger_seq) : -1;
  const aIdx = []; for (let i = 0; i < n; i++) if (+(frames[i]?.anomaly_flags || 0)) aIdx.push(i);
  let sIdx = n ? n - 1 : 0;
  if (n && selSeq != null) { const k = frames.findIndex((x) => +x.seq === +selSeq); if (k >= 0) sIdx = k; }

  const root = D('stack');
  const frzBtn = B('捕获现场', () => act.onFreeze(hasFrz), 'btn-primary', { disabled: replay || loading });
  root.appendChild(renderSectionHeader('17 分钟运行黑匣子', `${pos(data?.frame_bytes) ?? 128}B/帧·CRC32·${n ? fspan(axis.span) : '零闪存'}`, D('row', hasFrz ? subtabs([['ring', '实时环形 (17m)'], ['freeze', `冻结快照 #${fid}`]], src, act.onSrc) : null, frzBtn)));
  if (err) root.appendChild(actAlert('danger', '采集异常', err, '重试', () => act.onReload(true)));

  const rKb = Math.round((pos(data?.ring_ram_bytes) ?? 131072) / 1024), fKb = Math.round((pos(data?.freeze_ram_bytes) ?? 65536) / 1024), nand = num(data?.nand_writes);
  root.appendChild(
    DS('card spread hint', 'padding:10px 14px;flex-wrap:wrap',
      D('row',
        h('span', { class: 'row', style: 'gap:6px' }, dot(src === 'freeze' ? 'warn' : fol && !replay ? 'ok' : 'info'), h('strong', { style: 'color:var(--ink)' }, src === 'freeze' ? `冻结#${fid}` : fol && !replay ? '实时跟随' : '回放')),
        S('mono', `${fi(n)}/${fi(src === 'freeze' ? 512 : pos(data?.ring_capacity) ?? 1024)}帧`),
        S('mono', `缓存${fi(num(data?.buffered_frames) ?? n)}`),
        S('mono', `${rKb}+${fKb}KB`),
        S('mono', `闪存写${nand !== null ? fi(nand) : '--'}`),
        h('span', { class: 'mono', style: `color:${aIdx.length ? 'var(--amber)' : 'var(--muted)'}` }, `异常${aIdx.length}`)
      ),
      S('mono', hasFrz ? (frz.sealed ? `封存(${preC + postC}帧)` : `录制(${preC}/${postC})`) : '实时')
    )
  );

  if (hasFrz && src === 'ring') {
    root.appendChild(actAlert(frz.active ? 'warn' : 'info', `已保留冻结快照 #${fid}（#${frz.trigger_seq}·${fclk(frz.trigger_ts_sec)}）`, `前${preC}/后${postC}帧独立驻留内存。`, '查看快照 →', () => act.onSrc('freeze')));
  }

  if (!n) {
    root.appendChild(renderCard(cHead('时间轴回放', null, replay ? B('恢复实时', act.onLive, 'btn-primary') : B('刷新', () => act.onReload(true))), D('empty-box', src === 'freeze' ? '冻结窗口暂无帧。' : '正在采集首批 1Hz 帧。')));
    return root;
  }

  const curB = S('badge badge-info mono'), offB = S('badge badge-muted mono'), tSlot = S(), aSlot = S();
  let paused = !fol || replay;
  const headCta = B(paused ? '恢复实时' : loading ? '同步中…' : '同步', () => (paused ? act.onLive() : act.onReload(true)), paused ? 'btn-primary' : 'btn-ghost', { disabled: !paused && loading });
  const tlBadge = S(null, rb(paused ? 'warn' : src === 'freeze' ? 'info' : 'ok', paused ? '只读回放' : src === 'freeze' ? '冻结' : '实时'));

  const ms = [['CPU 占用', 'info'], ['可用内存', 'ok'], ['WAN 吞吐', 'info'], ['硬件加速流', 'ok'], ['光功率 RX', 'neutral']].map(([l, t]) => {
    const val = D('stat-value mono', '--'), sub = D('stat-sub', '--');
    return { el: D(`stat-tile stat-${t}`, D('stat-label', l), val, sub), val, sub };
  });
  const exMeta = D('row soft-panel hint');

  const slider = h('input', { type: 'range', 'aria-label': '时间轴', style: 'width:100%;height:24px;accent-color:var(--blue);cursor:pointer' });
  slider.min = '0'; slider.max = String(Math.max(0, n - 1)); slider.step = '1'; slider.value = String(sIdx);

  const marks = aIdx.map((i) => {
    const f = frames[i], t = anomTone(f.anomaly_flags), col = t === 'danger' ? 'var(--red-dot)' : t === 'warn' ? 'var(--amber-dot)' : 'var(--blue)';
    return h('button', { type: 'button', title: `#${f.seq}(${fclk(f.ts_sec)})`, 'aria-label': `跳转至异常帧 #${f.seq}`, onClick: () => pickIdx(i, true, true, true), style: `${BAR}left:${(axis.ratio(i) * 100).toFixed(3)}%;width:3px;padding:0;border:0;background:${col};cursor:pointer` });
  });
  if (fIdx >= 0 && fIdx < n) marks.push(h('span', { title: `冻结#${frz.trigger_seq}`, style: `${BAR}pointer-events:none;left:${(axis.ratio(fIdx) * 100).toFixed(3)}%;width:2px;background:var(--amber)` }));
  const tCur = h('span', { style: `${ABS}${BAR}left:${(axis.ratio(sIdx) * 100).toFixed(3)}%;width:2px;background:var(--blue)` });
  const track = DS(null, 'position:relative;height:12px;border-radius:6px;background:var(--paper);border:1px solid var(--line);margin-bottom:4px', ...marks, tCur);

  const mkS = (label, color, get, fmt, dash = false) => ({ label, color, get, fmt, dash, fill: !dash });
  const m4 = ['wan', 'optical', 'zcam'].includes(bbM4) ? bbM4 : frames.some((f) => num(f.wan_rx_kbps, f.wan_tx_kbps) !== null) ? 'wan' : frames.some((f) => num(f.optical_rx_dbm) !== null) ? 'optical' : frames.some((f) => num(f.zcam_used) !== null) ? 'zcam' : 'optical';
  const s4 = m4 === 'wan'
    ? { title: 'WAN (Mbps)', unit: 'Mbps', minB: 0, series: [mkS('下行', 'var(--chart-down)', (f) => (f.wan_rx_kbps != null ? +f.wan_rx_kbps / 1000 : null), (v) => `↓${v.toFixed(1)}M`), mkS('上行', 'var(--chart-up)', (f) => (f.wan_tx_kbps != null ? +f.wan_tx_kbps / 1000 : null), (v) => `↑${v.toFixed(1)}M`, true)] }
    : m4 === 'zcam'
      ? { title: 'ZCAM', unit: '槽', minB: 0, series: [mkS('ZCAM', 'var(--blue)', (f) => f.zcam_used, (v) => `${fi(v)}槽`)] }
      : { title: '光功率 (dBm)', unit: 'dBm', minB: -32, maxB: -5, series: [mkS('RX', 'var(--blue)', (f) => f.optical_rx_dbm, (v) => `${v.toFixed(2)}dBm`)] };

  const onCh = (i, drag) => (i === null ? (bb.tOpen && drawTbl()) : pickIdx(i, !drag, true, true));
  const charts = [
    { title: 'CPU/软中断 (%)', unit: '%', minB: 0, maxB: 100, series: [mkS('CPU', 'var(--chart-down)', frameCpu, (v) => `${v.toFixed(1)}%`), mkS('SIRQ', 'var(--amber-dot)', (f) => f.cpu_softirq_pct, (v) => `S${v.toFixed(1)}%`, true)] },
    { title: '可用内存 (MB)', unit: 'MB', minB: 0, series: [mkS('内存', 'var(--chart-up)', fMemMb, (v) => `${v}MB`)] },
    { title: '连接与硬解', unit: '条', minB: 0, series: [mkS('总', 'var(--amber-dot)', (f) => f.ct_total, (v) => `总${fi(v)}`, true), mkS('硬解', 'var(--chart-down)', (f) => f.ct_hw_offload, (v) => `硬${fi(v)}`)] },
    s4,
  ].map((c) => buildChart({ ...c, frames, axis, fIdx, onPick: onCh }));

  const tbody = h('tbody'), tCnt = S('hint');
  let curMode = tMode || 'cursor';
  const td = (v, m = 1) => h('td', m ? { class: 'mono' } : null, v);
  function drawTbl() {
    clearEl(tbody);
    const list = [];
    if (curMode === 'anomaly') { for (let i = aIdx.length - 1; i >= 0 && list.length < 60; i--) list.push(aIdx[i]); tCnt.textContent = list.length ? `${aIdx.length}异常` : '无异常'; }
    else if (curMode === 'latest') { for (let i = n - 1; i >= Math.max(0, n - 30); i--) list.push(i); tCnt.textContent = `最新${list.length}帧`; }
    else { const e = Math.min(n - 1, Math.max(0, sIdx - 12) + 24), s = Math.max(0, e - 24); for (let i = e; i >= s; i--) list.push(i); tCnt.textContent = `#${frames[sIdx]?.seq ?? '--'}附近${list.length}`; }
    if (!list.length) { tbody.appendChild(h('tr', null, h('td', { colspan: '10', class: 'ta-center hint' }, '无匹配帧'))); return; }
    for (const i of list) {
      const f = frames[i], sel = i === sIdx, c = frameCpu(f), an = decAnom(f.anomaly_flags), mm = fMemMb(f);
      tbody.appendChild(h('tr', { style: `cursor:pointer${sel ? ';background:var(--hl);font-weight:600' : ''}`, onClick: () => pickIdx(i, true, true, true) },
        h('td', { class: 'mono' }, `#${f.seq ?? i}`, sel ? S('badge badge-info', '当前') : null),
        td(fclk(f.ts_sec)), td(tierB(f.sampling_tier), 0), td(fPct(c)), td(mm !== null ? `${mm}M` : '--'),
        td(f.wan_rx_kbps != null || f.wan_tx_kbps != null ? `↓${fMbps(f.wan_rx_kbps)}/↑${fMbps(f.wan_tx_kbps)}M` : '--'),
        td(f.conntrack_complete === true && f.ct_total != null ? `${fi(f.ct_hw_offload)}/${fi(f.ct_total)}` : '--'),
        td(f.zcam_used != null ? fi(f.zcam_used) : '--'), td(f.optical_rx_dbm != null ? optMeta(f.optical_rx_dbm).text : '--'),
        td(an.length ? rb(anomTone(f.anomaly_flags), an.slice(0, 2).map((a) => a.label).join('/')) : rb('muted', '正常'), 0)
      ));
    }
  }

  const f0 = frames[0], fM = frames[(n - 1) >> 1], fL = frames[n - 1];
  function syncView(i) {
    const f = frames[i]; if (!f) return;
    const lu = num(fL?.uptime_ms), cu = num(f.uptime_ms);
    const lt = pos(fL?.ts_sec), ct = pos(f.ts_sec);
    const diff = lu !== null && cu !== null && lu >= cu ? (lu - cu) / 1000 : lt && ct && lt >= ct ? lt - ct : Math.max(0, n - 1 - i);
    curB.textContent = `#${f.seq ?? i}·${fclk(f.ts_sec)}`;
    offB.textContent = i === n - 1 ? '最新' : `-${fspan(diff)}`;
    clearEl(tSlot); tSlot.appendChild(tierB(f.sampling_tier));
    const an = decAnom(f.anomaly_flags);
    clearEl(aSlot); aSlot.appendChild(an.length ? rb(anomTone(f.anomaly_flags), an.map((a) => a.label).join('·')) : rb('ok', '正常'));

    const c = frameCpu(f), mm = fMemMb(f), rxK = num(f.wan_rx_kbps), txK = num(f.wan_tx_kbps), ctOk = f.conntrack_complete === true && f.ct_hw_offload != null, op = optMeta(f.optical_rx_dbm);
    [
      [fPct(c), c !== null ? cat(`S${fPct(f.cpu_softirq_pct)}`, f.soc_temp_c != null && `${(+f.soc_temp_c).toFixed(1)}°C`) : '--'],
      [mm !== null ? `${mm} MB` : '--', mm !== null ? cat(`${fi(f.mem_avail_kb)}KB`, f.zram_used_kb != null && `zRAM${Math.round(+f.zram_used_kb / 1024)}M`) : '--'],
      [rxK !== null ? fmtBitRate(rxK * 1000) : '--', txK !== null ? `↑${fmtBitRate(txK * 1000)}` : '--'],
      [ctOk ? fi(f.ct_hw_offload) : '--', ctOk ? cat(`总${fi(f.ct_total)}`, f.hw_offload_pct != null && fPct(f.hw_offload_pct)) : f.zcam_used != null ? `ZCAM ${fi(f.zcam_used)}` : '--'],
      [op.text, f.optical_rx_dbm != null ? cat(op.label, f.optical_tx_dbm != null && `TX${(+f.optical_tx_dbm).toFixed(2)}`) : '--'],
    ].forEach(([v, s], k) => { ms[k].val.textContent = v; ms[k].sub.textContent = s; });

    clearEl(exMeta);
    const crc = f.crc32 != null ? `0x${(Number(f.crc32) >>> 0).toString(16).padStart(8, '0')}` : '--';
    for (const [k, v] of [['ZCAM', f.zcam_used != null ? fi(f.zcam_used) : '--'], ['同步错', f.zcam_sync_err_delta ?? '--'], ['乱序', f.tcp_ofo_delta != null ? fi(f.tcp_ofo_delta) : '--'], ['丢包', f.ppu_red_drop_delta != null ? fi(f.ppu_red_drop_delta) : '--'], ['CRC', crc]]) {
      exMeta.appendChild(S(null, `${k} `, h('strong', { class: 'mono' }, String(v))));
    }
    tCur.style.left = `${(axis.ratio(i) * 100).toFixed(3)}%`;
    for (const ch of charts) ch.setCursor(i);
  }

  const playBtn = B(play ? '⏸ 暂停' : '▶ 回放', () => act.onPlay(sIdx, n));
  function pickIdx(ni, rebuild = true, enterRep = false, fromUser = false) {
    if (fromUser && bb.play) { act.onStop?.(); playBtn.textContent = '▶ 回放'; }
    sIdx = Math.max(0, Math.min(n - 1, Math.round(ni)));
    slider.value = String(sIdx);
    act.onPick(frames[sIdx], enterRep);
    if (enterRep && !paused) {
      paused = true; headCta.className = 'btn btn-sm btn-primary'; headCta.textContent = '恢复实时'; headCta.disabled = false;
      clearEl(tlBadge); tlBadge.appendChild(rb('warn', '只读回放'));
      frzBtn.disabled = true;
    }
    syncView(sIdx);
    if (rebuild && bb.tOpen) drawTbl();
  }

  slider.addEventListener('input', () => pickIdx(+slider.value, false, true, true));
  slider.addEventListener('change', () => pickIdx(+slider.value, true, true, true));
  const jumpA = (d) => { if (aIdx.length) pickIdx(d < 0 ? [...aIdx].reverse().find((i) => i < sIdx) ?? aIdx[aIdx.length - 1] : aIdx.find((i) => i > sIdx) ?? aIdx[0], true, true, true); };

  root.appendChild(renderCard(cHead('时间轴回放', tlBadge, headCta), D('stack',
    DS('spread', 'flex-wrap:wrap;gap:8px', D('row', curB, offB, tSlot, aSlot), D('row', playBtn, ...(aIdx.length ? [B('◀异常', () => jumpA(-1)), B('异常▶', () => jumpA(1))] : []), ...[-10, -1, 1, 10].map((d) => B(`${d > 0 ? '+' : ''}${d}s`, () => pickIdx(sIdx + d, true, true, true))))),
    D('soft-panel', track, slider, D('spread hint mono', S(null, `#${f0.seq}·${fclk(f0.ts_sec)}`), S(null, `#${fM.seq}·${fclk(fM.ts_sec)}`), S(null, `#${fL.seq}·${fclk(fL.ts_sec)}`))),
    D('stat-grid-5', ...ms.map((m) => m.el)),
    exMeta
  )));

  root.appendChild(renderCard(cHead('指标趋势', rb('muted', '点击/拖动定位'), subtabs([['wan', 'WAN'], ['optical', '光功率'], ['zcam', 'ZCAM']], m4, act.onM4)), D('grid-2', ...charts.map((c) => c.el))));

  const expSrc = src === 'freeze' || hasFrz ? 'freeze' : 'ring', expTag = expSrc === 'freeze' ? `冻结快照 #${fid}` : '环形缓冲';
  const expB = (fmt, s, l, c = '') => { const b = B(l, async () => { b.disabled = true; try { await act.onExp(fmt, s, fid); } finally { b.disabled = false; } }, c); return b; };
  const modeSlot = S();
  const drawModes = () => { clearEl(modeSlot); modeSlot.appendChild(subtabs([['cursor', '附近'], ['anomaly', `异常(${aIdx.length})`], ['latest', '最新30']], curMode, (m) => { curMode = m; act.onMode(m); drawModes(); drawTbl(); })); };
  drawModes();

  const rawDet = fold(`帧明细与导出（${fi(n)} 帧）`, tOpen,
    DS('spread', 'flex-wrap:wrap;gap:8px', D('row', modeSlot, tCnt), D('row', expB('json', expSrc, `导出 JSON（${expTag}）`), expB('bin', expSrc, `导出 .f4bb（${expTag}）`), hasFrz && src === 'ring' ? expB('json', 'ring', '导出 17m 环形', 'btn-ghost') : null)),
    D('table-wrap', h('table', { class: 'data-table' }, h('thead', null, h('tr', null, ...'序号,时间,模式,CPU,内存,WAN,硬/总,ZCAM,光功率,状态'.split(',').map((l) => h('th', null, l)))), tbody))
  );
  rawDet.addEventListener('toggle', () => { bb.tOpen = Boolean(rawDet.open); if (bb.tOpen) drawTbl(); });
  root.appendChild(rawDet);

  syncView(sIdx);
  if (tOpen) drawTbl();
  return { root, pickIdx, getIdx: () => sIdx, count: n };
}

async function renderBlackboxTab(ctx) {
  const box = D('stack');
  let lSeq = 0, timer = null, view = null, lastEv = 0;
  const initRep = ctx.store?.getState?.()?.viewMode === 'replay';
  const bb = { data: null, src: 'ring', fol: !initRep, selSeq: ctx.store?.getState?.()?.replayFrame?.seq ?? null, tMode: 'cursor', tOpen: false, m4: null, play: false, err: '', loading: false };
  const stop = () => { if (timer) { clearInterval(timer); timer = null; } bb.play = false; };
  const cleanup = () => { stop(); if (typeof window !== 'undefined') window.removeEventListener('keydown', onKey); };

  function onKey(ev) {
    if (box.isConnected === false) { cleanup(); return; }
    if (/^(input|textarea|select)$/i.test(String(ev.target?.tagName || '')) || !view || view.count <= 1) return;
    if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') { ev.preventDefault(); stop(); view.pickIdx(view.getIdx() + (ev.key === 'ArrowLeft' ? -1 : 1) * (ev.shiftKey ? 10 : 1), true, true); }
    else if (ev.key === ' ') { ev.preventDefault(); togglePlay(view.getIdx(), view.count); }
  }
  if (typeof window !== 'undefined') window.addEventListener('keydown', onKey);

  function togglePlay(ci, total) {
    if (bb.play) { stop(); paint(); return; }
    if (total <= 1) return;
    bb.play = true; bb.fol = false;
    let i = ci >= total - 1 ? 0 : ci;
    paint();
    timer = setInterval(() => {
      if (box.isConnected === false || !view) { cleanup(); return; }
      if (++i >= view.count) { stop(); paint(); return; }
      view.pickIdx(i, false, true);
    }, 350);
  }

  async function doFreeze() {
    let res = null;
    try {
      res = await ctx.api.post('/api/blackbox/freeze', { reason: 'manual_freeze' }, { timeoutMs: 30000 });
      toast(ctx, `已捕获冻结快照 #${res?.freeze_id ?? 1}（#${res?.trigger_seq ?? '--'}，前${res?.pre_trigger_count ?? 0}帧）`, 'ok');
    } catch (e) { toast(ctx, `捕获冻结快照失败：${errMsg(e)}`, 'danger'); return; }
    await load(false, 'freeze');
    if (bb.err) toast(ctx, `已捕获快照 #${res?.freeze_id ?? 1}，但刷新冻结窗口失败：${bb.err}`, 'warn', 4500);
  }

  function onFreeze(hasEx) {
    if (ctx.api?.isReplayMode?.()) { toast(ctx, '回放模式请先恢复实时', 'warn'); return; }
    if (!hasEx || typeof ctx.store?.openModal !== 'function') { doFreeze(); return; }
    ctx.store.openModal('替换现有冻结快照', h('p', null, '继续捕获将覆盖已有冻结快照，是否确认？'), D('row', B('取消', () => ctx.store.closeModal()), B('确认捕获新现场', () => { ctx.store.closeModal(); doFreeze(); }, 'btn-primary')));
  }

  async function onExp(fmt, src, fid) {
    const frz = src === 'freeze', isJ = fmt === 'json', url = `/api/blackbox/export?source=${frz ? 'freeze' : 'ring'}${isJ ? '&format=json' : ''}`;
    try {
      const res = await ctx.api.get(url, isJ ? { timeoutMs: 30000 } : { raw: true, timeoutMs: 30000 });
      const blob = new Blob([isJ ? (typeof res === 'string' ? res : JSON.stringify(res, null, 2)) : res], { type: isJ ? 'application/json;charset=utf-8' : 'application/octet-stream' });
      downloadBlob(blob, `ferroos-blackbox-${frz ? `freeze-${fid || 1}-` : ''}${exportStamp()}.${isJ ? 'json' : 'f4bb'}`);
      toast(ctx, `已导出${frz ? '冻结快照' : '黑匣子'} (${fmtBytes(blob.size)})`, 'ok');
    } catch (e) { toast(ctx, `导出失败：${errMsg(e)}`, 'danger'); }
  }

  function paint() {
    clearEl(box);
    const built = buildBlackbox(ctx, bb, {
      onReload: (n) => load(n, bb.src),
      onSrc: (ns) => { if (ns === bb.src) return; stop(); bb.src = ns; bb.fol = ns === 'ring' && !ctx.api?.isReplayMode?.(); bb.selSeq = null; load(false, ns); },
      onFreeze,
      onExp,
      onPick: (f, rep) => { if (!f) return; bb.selSeq = f.seq; if (rep) { bb.fol = false; ctx.store?.enterReplay?.(f); } },
      onLive: () => { stop(); bb.fol = true; bb.src = 'ring'; bb.selSeq = null; ctx.store?.exitReplay?.(); toast(ctx, '已恢复实时', 'ok', 2000); load(false, 'ring'); },
      onPlay: togglePlay,
      onStop: stop,
      onM4: (m) => { bb.m4 = m; paint(); },
      onMode: (m) => { bb.tMode = m; },
    });
    view = built?.root ? built : null;
    box.appendChild(built?.root ? built.root : built);
  }

  async function load(notify = false, tgt = bb.src) {
    const seq = ++lSeq;
    bb.loading = true;
    if (bb.data) paint();
    const url = tgt === 'freeze' ? '/api/blackbox/frames?source=freeze&limit=512' : tgt === 'ring' ? '/api/blackbox/frames?source=ring&limit=1024' : '/api/blackbox/frames?limit=1024';
    try {
      const data = await ctx.api.get(url);
      if (seq !== lSeq) return;
      bb.src = data?.source === 'freeze' ? 'freeze' : data?.source === 'ring' ? 'ring' : tgt === 'freeze' ? 'freeze' : 'ring';
      if (tgt === 'auto' && bb.src === 'freeze') bb.fol = false;
      bb.data = data || {}; bb.err = '';
      const fs = arr(data?.frames);
      if (bb.src === 'ring' && fs.length && ctx.store?.setState) ctx.store.setState({ blackboxFrames: fs });
      if (bb.fol && fs.length) bb.selSeq = fs[fs.length - 1].seq;
      if (notify) toast(ctx, '已同步', 'info', 1800);
    } catch (e) {
      if (seq !== lSeq) return;
      bb.err = errMsg(e);
      if (notify) toast(ctx, `同步失败：${bb.err}`, 'danger');
    } finally { if (seq === lSeq) { bb.loading = false; paint(); } }
  }

  await load(false, 'auto');
  const unsubRoute = subRoute(ctx, box, 'blackbox', (st, ch) => {
    if (ch.includes('viewMode') && st.viewMode === 'live' && (!bb.fol || bb.src === 'freeze')) {
      stop(); bb.fol = true;
      if (bb.src === 'freeze') { bb.src = 'ring'; bb.selSeq = null; load(false, 'ring'); return; }
      const f = arr(bb.data?.frames); if (f.length) bb.selSeq = f[f.length - 1].seq;
      paint(); return;
    }
    if (ch.includes('recentEvents') && bb.src === 'ring' && bb.data && !bb.play) {
      const nf = arr(st.recentEvents)[0]?.frame;
      if (!nf || nf.seq == null || +nf.seq === lastEv) return;
      lastEv = +nf.seq;
      const cur = arr(bb.data.frames), last = cur.length ? +(cur[cur.length - 1].seq || 0) : 0;
      const next = +nf.seq < last ? [nf] : +nf.seq > last ? (cur.length >= 1024 ? [...cur.slice(cur.length - 1023), nf] : [...cur, nf]) : null;
      if (!next) return;
      bb.data = { ...bb.data, buffered_frames: Math.min(1024, Math.max(next.length, +(bb.data.buffered_frames || 0) + 1)), frames: next };
      if (bb.fol) { bb.selSeq = nf.seq; paint(); }
    }
  }, cleanup);
  box._cleanup = () => {
    unsubRoute();
    cleanup();
  };

  return box;
}

export async function renderView(ctx, sub) {
  const host = D('stack');
  host._handlesSse = true;
  host._cleanup = () => { for (const ch of host.children || []) ch?._cleanup?.(); };
  try { host.appendChild(sub === 'blackbox' ? await renderBlackboxTab(ctx) : await renderHwDiagTab(ctx)); }
  catch (e) { host.appendChild(renderAlert('danger', '硬件诊断加载失败', errMsg(e))); }
  return host;
}
