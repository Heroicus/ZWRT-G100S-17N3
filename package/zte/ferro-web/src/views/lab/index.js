// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Precision Hardware Engine Instrument & 17-Minute RAM Blackbox Console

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
import { renderUiIconSvg } from '../../lib/icons.js';

const SENTINELS = [
  ['转发引擎零丢包', '转发丢包', 'danger'],
  ['硬件流表零冲突', '流表冲突', 'danger'],
  ['无线加速零回退', '无线回退', 'warn'],
  ['TCP 序列零乱序', 'TCP乱序', 'warn'],
  ['光路功率零突变', '光衰突变', 'danger'],
  ['WAN 链路零闪断', 'WAN丢包', 'danger'],
  ['MLO 双链零失步', 'MLO异常', 'warn'],
  ['物理内存充裕', '内存紧张', 'danger'],
  ['硬件加密零回退', '加密回退', 'warn'],
  ['计数器连续无重置', '计数重置', 'info'],
];
const NO_ZX = new Set(['f7715tv3', 'g7615v2']);
const GOV_LABEL = {
  performance: '满速性能',
  schedutil: '智能调频',
  ondemand: '按需调频',
  powersave: '节能模式',
  conservative: '平稳调频',
  userspace: '手动定频',
};

const arr = (x) => (Array.isArray(x) ? x : []);
const cat = (...a) => a.filter(Boolean).join(' · ') || '--';
const chipOf = (id) =>
  id === 'g7615v2' ? 'MT7916 (Wi-Fi 6)' : id === 'g7715v5' ? 'QCN9224 (Wi-Fi 7)' : /^(g100|f7715tv3)/.test(id) ? 'MT7993 (Wi-Fi 7)' : 'Wi-Fi 无线射频';

const num = (...vs) => {
  for (const v of vs) {
    if (v != null && v !== '' && typeof v !== 'boolean') {
      const n = +v;
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
};
const pos = (...vs) => {
  for (const v of vs) {
    const n = num(v);
    if (n > 0) return n;
  }
  return null;
};
const nowS = () => (Date.now() / 1000) | 0;
const fi = (v) => {
  const n = num(v);
  return n === null ? '--' : Math.round(n).toLocaleString('en-US');
};
const fp = (v) => {
  const n = num(v);
  return n === null
    ? '--'
    : n >= 1e9
      ? `${(n / 1e9).toFixed(2)}G 包`
      : n >= 1e6
        ? `${(n / 1e6).toFixed(2)}M 包`
        : n >= 1e4
          ? `${(n / 1e3).toFixed(1)}K 包`
          : `${fi(n)} 包`;
};
const fPct = (v, d = 1) => (v != null && Number.isFinite(+v) ? `${(+v).toFixed(d)}%` : '--');
const fTmp = (v) => (v !== null && Number.isFinite(+v) ? `${(+v).toFixed(1)}°C` : '--');
const fclk = (t) => {
  const n = pos(t);
  if (!n) return '--:--:--';
  const d = new Date(n * 1000);
  return Number.isNaN(d.getTime()) ? '--:--:--' : d.toTimeString().slice(0, 8);
};
const fspan = (sec) => {
  const n = num(sec);
  if (n === null) return '--';
  const s = Math.max(0, Math.round(n));
  const m = (s / 60) | 0;
  const r = s % 60;
  return m ? (r ? `${m}分${r}秒` : `${m}分`) : `${r}秒`;
};
const errMsg = (e) => (!e ? '未知错误' : String(e.message || e.code || e));
const tTone = (v) => {
  const t = num(v);
  return t === null ? 'muted' : t >= 80 ? 'danger' : t >= 65 ? 'warn' : 'ok';
};
const tStatus = (v) => {
  const t = num(v);
  return t === null ? '待采集' : t >= 80 ? '偏高告警' : t >= 65 ? '温升关注' : '散热优良';
};
const toast = (ctx, m, t = 'info', ttl) => ctx.store?.toast?.(m, t, ttl);
const go = (ctx, r) => () => ctx.store?.navigate?.(r);

const optMeta = (rx) => {
  const v = num(rx);
  if (v === null) return { tone: 'muted', label: '未接入', text: '--' };
  const [tone, label] =
    v < -27 ? ['danger', '光衰过大'] : v < -24 ? ['warn', '光衰偏大'] : v <= -8 ? ['ok', '收光正常'] : v <= -5 ? ['warn', '光强偏高'] : ['danger', '光强过载'];
  return { tone, label, text: `${v.toFixed(2)} dBm` };
};

const tierB = (t) =>
  rb(
    t === 'viewer_active' ? 'info' : t === 'post_freeze_elevated' ? 'warn' : 'muted',
    t === 'viewer_active' ? '高频采样' : t === 'post_freeze_elevated' ? '定格采样' : '每秒采样'
  );

const decAnom = (mask) => {
  const m = +mask || 0;
  const out = [];
  if (m) {
    for (let i = 0; i < SENTINELS.length; i += 1) {
      if (m & (1 << i)) out.push({ idx: i, full: SENTINELS[i][0], label: SENTINELS[i][1], tone: SENTINELS[i][2] });
    }
  }
  return out;
};
const anomTone = (m) => {
  const a = decAnom(m);
  return !a.length ? 'ok' : a.some((x) => x.tone === 'danger') ? 'danger' : a.some((x) => x.tone === 'warn') ? 'warn' : 'info';
};

const D = (c, ...k) => h('div', c ? { class: c } : null, ...k);
const S = (c, ...k) => h('span', c ? { class: c } : null, ...k);
const dot = (t = 'muted') => h('span', { class: `status-dot${/^(ok|warn|danger|info)$/.test(t) ? ` is-${t}` : ''}`, 'aria-hidden': 'true' });
const B = (l, fn, c = '', ex = null) => h('button', { type: 'button', class: `btn btn-sm${c ? ` ${c}` : ''}`, onClick: fn, ...ex }, l);
const navB = (ctx, r, l) => B(l, go(ctx, r), 'btn-ghost');
const cHead = (t, b, r = null) => D('spread', D('row', h('h3', null, t), b), r);
const subtabs = (items, act, onPick) =>
  h(
    'div',
    { class: 'subtabs sym-subtabs', role: 'tablist' },
    ...items.map(([id, l]) =>
      h('button', { type: 'button', role: 'tab', class: `subtab ${act === id ? 'active' : ''}`, 'aria-selected': String(act === id), onClick: () => onPick(id) }, l)
    )
  );
const actAlert = (tone, t, body, cta, fn) =>
  D(`alert alert-${tone}`, D('spread', h('strong', { class: 'alert-title lab-alert-ttl' }, t), cta ? B(cta, fn) : null), body ? D('alert-body lab-alert-body', body) : null);
const pbar = (pct, col = 'var(--blue)') => {
  const w = Math.max(0, Math.min(100, num(pct) ?? 0));
  return D('pbar lab-pbar-lg', h('i', { style: { width: `${w ? Math.max(2, w) : 0}%`, background: col } }));
};
const metricTile = (label, value, sub, tone = null) =>
  D(
    'metric-cell',
    D('spread', S('t-caption t-muted', label), tone ? dot(tone) : null),
    h('strong', { class: 'mono t-title' }, value ?? '--'),
    sub ? S('t-micro t-muted', sub) : null
  );
const pill = (l, v, t = null) => D('res-pill', t ? D('row', dot(t), S(null, l)) : S(null, l), h('strong', { class: 'mono' }, v));

const frameCpu = (f) => num(f?.cpu_total_pct, f?.cpu_pct, f?.cpu_util_pct);
const fMemMb = (f) => (f?.mem_avail_kb != null ? Math.round(+f.mem_avail_kb / 1024) : null);
const fMbps = (k) => (k != null ? (+k / 1000).toFixed(1) : '--');
const isWifiCli = (c) =>
  Boolean(
    c &&
      c.online !== false &&
      (/^(wifi|wireless)$/.test(c.access_type || '') || c.kind === 'wireless' || c.mld_sta === true || c.access === 'MLO' || c.wifi_standard || c.signal_dbm != null)
  );

function parseSec(raw) {
  const s = String(raw || '').trim();
  const o = { has: Boolean(s), kat: null, gcm: false, sha: false, sm4: false, irqs: 0, pkts: 0, bytes: 0, err: 0, trng: 0, algs: [], fbk: 0 };
  if (!s) return o;
  const rx = (k) => new RegExp(`(?:^|\\n)\\s*${k}\\s*:\\s*([^\\n]+)`).exec(s)?.[1] || '';
  const kN = (line, k) => +(new RegExp(`(?:^|\\s)${k}=(\\d+)`).exec(line)?.[1] || 0);
  o.kat = (rx('kat_selftest').split(/\s+/)[0] || '').toUpperCase() || null;
  o.gcm = /^ENABLED/i.test(rx('aes_gcm_hw'));
  o.sm4 = rx('sm4_hw_opcodes').includes('cbc=0x');
  const l1 = rx('pd1_hw_fifo');
  const lcd = rx('cdev_crypto');
  o.irqs = kN(rx('pd0_hw_fifo'), 'irqs') + kN(rx('pd1_completion'), 'sec_irqs');
  o.trng = +rx('trng_bytes_out').split(/\s+/)[0] || 0;
  let aE = 0;
  let aC = 0;
  let aB = 0;
  let aEr = 0;
  const algIdx = s.search(/Algorithm\s+Enqueued/i);
  if (algIdx >= 0) {
    for (const m of s.slice(algIdx).matchAll(/(?:^|\n)\s*(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/g)) {
      o.algs.push({ name: m[1], completed: +m[3], bytes: +m[4], errors: +m[5], fallbacks: +m[6] });
      aE += +m[2];
      aC += +m[3];
      aB += +m[4];
      aEr += +m[5];
      o.fbk += +m[6];
      if (/sha256/i.test(m[1])) o.sha = true;
    }
  }
  o.pkts = (aC || kN(l1, 'cmp') || aE || kN(l1, 'enq')) + kN(lcd, 'ops');
  o.bytes = (aB || kN(l1, 'bytes')) + kN(lcd, 'bytes');
  o.err = (+rx('err_irqs').split(/\s+/)[0] || 0) + aEr + kN(lcd, 'err');
  return o;
}

function bandInfo(b, r, mlo, mloOn) {
  const dis = r?.disabled === true;
  const ap = String(b?.ap_state || '').toUpperCase();
  const rs = String(r?.ready_state || '').toUpperCase();
  const st = dis ? 'disabled' : r?.ap_enabled === false || rs === 'DEGRADED_NOT_ENABLED' || ap === 'DISABLED' ? 'degraded' : r?.ap_enabled === true || ap === 'ENABLED' ? 'healthy' : 'unknown';
  const ch = pos(b?.channel, /^\d+$/.test(String(r?.active_channel ?? '')) ? r.active_channel : null);
  const cCh = String(r?.channel ?? '').trim();
  const chT = ch ? `信道 ${ch}` : st === 'degraded' ? (/^auto$/i.test(cCh) ? '自动信道待就绪' : '暂未广播') : cCh ? (/^auto$/i.test(cCh) ? '自动信道' : `信道 ${cCh}`) : '--';
  const bw = pos(b?.width_mhz, r?.active_width_mhz);
  const mBw = /(\d{2,3})$/.exec(String(r?.htmode || '').trim());
  const mld = dis
    ? '已停用'
    : (b?.mld || mlo?.active) && st === 'healthy'
      ? 'MLO 聚合生效'
      : (mloOn || mlo?.configured) && st === 'degraded'
        ? 'MLO 链路中断'
        : (mloOn || mlo?.configured) && mlo?.active === false
          ? 'MLO 待就绪'
          : '';
  return {
    st,
    accel: b?.en === true ? true : b?.en === false ? false : dis ? false : null,
    pkts: num(b?.hw_free, r?.woe_hw_free),
    batches: num(b?.batches, r?.woe_batches),
    summary: cat(chT, bw ? `${bw} MHz` : mBw ? `${mBw[1]} MHz` : r?.htmode, mld),
  };
}

function subRoute(ctx, host, sub, onCh, onLeave) {
  if (typeof ctx?.store?.subscribe !== 'function') return () => {};
  let seen = host?.isConnected === true;
  let unsub = null;
  const off = () => {
    if (!unsub) return;
    const f = unsub;
    unsub = null;
    f();
    onLeave?.();
  };
  unsub = ctx.store.subscribe((st, ch) => {
    const r = st?.route;
    const left = Boolean(r && (r.domain !== 'lab' || (r.subRoute === 'blackbox') !== (sub === 'blackbox')));
    const out = Boolean(st?.auth?.checked && st?.auth?.authenticated === false);
    if (host?.isConnected === true) seen = true;
    if ((seen && host?.isConnected === false) || out || (Array.isArray(ch) && ch.includes('route') && left)) {
      off();
      return;
    }
    if (Array.isArray(ch)) onCh(st, ch);
  });
  return off;
}

/* ============================================================================
 * Tab 1: 硬件引擎（苹果精密硬件仪表双列布局 · 0 折叠框 · 0 手动刷新按钮）
 * ============================================================================ */

function buildProbeCard(ctx, pr, onRun) {
  const ls = arr(pr.targets);
  const ok = ls.filter((t) => t?.ok && t.rtt_ms != null && Number.isFinite(+t.rtt_ms)).length;
  const bd = pr.loading ? rb('info', '探测中…') : pr.error ? rb('danger', '探测失败') : ls.length ? rb(ok === ls.length ? 'ok' : ok ? 'warn' : 'danger', `${ok}/${ls.length} 节点可达`) : rb('muted', '按需探测');
  const body = pr.error
    ? D('stack', renderAlert('danger', '链路探测失败', pr.error), ls.length ? renderRadarGrid(ls) : null)
    : pr.loading && !ls.length
      ? D('empty-box', '正在向公网基准节点发起延迟探测…')
      : !ls.length
        ? D('soft-panel spread', S('hint', '并发测试多路国内门户、公共 DNS 与国际节点往返延迟，评估当前出口网络质量。'), navB(ctx, 'services/tools', '网络工具箱'))
        : D('stack', renderRadarGrid(ls), D('spread', S('hint mono', pr.upd ? `最近探测 ${fclk(pr.upd)}` : ''), navB(ctx, 'services/tools', '网络工具箱')));
  return renderCard(cHead('多目标链路延迟探针', bd, B(pr.loading ? '探测中…' : '执行链路探针', onRun, 'btn-primary', { disabled: pr.loading })), body);
}

function buildSecCard(ctx, sec, err, diagPre) {
  const raw = typeof sec?.sec_stats_raw === 'string' ? sec.sec_stats_raw : '';
  const p = parseSec(raw);
  const pre = sec?.sec_debugfs_present ?? diagPre ?? null;
  const tuns = arr(sec?.tunnels);
  const sa = tuns.filter((t) => t && t.enabled !== false).length;
  const [bt, bl] =
    err && !sec ? ['danger', '暂不可用'] : p.kat === 'FAILED' ? ['danger', '自检异常'] : p.kat === 'PASSED' ? ['ok', '硬件自检通过'] : pre ? ['info', '引擎已就绪'] : pre === false ? ['muted', '按需待机'] : ['muted', '待采集'];

  const nodes = [];
  if (err && !sec) {
    nodes.push(renderAlert('warn', '硬件加密状态暂不可用', err));
  } else {
    const caps = [p.gcm && 'AES-GCM', p.sha && 'SHA-256', p.sm4 && 'SM4 国密', sec?.sec_crypto_offload === 'Supported' && 'IPsec 隧道硬解'].filter(Boolean);
    const drv = p.kat === 'PASSED' ? '在线 · 自检通过' : p.kat === 'FAILED' ? '自检异常' : pre ? '引擎在线' : pre === false ? '待机中' : '--';
    nodes.push(
      D(
        'grid-2',
        metricTile('加密引擎状态', drv, caps.length ? caps.join(' · ') : '芯片级加解密协处理器', p.kat === 'FAILED' ? 'danger' : p.kat === 'PASSED' || pre ? 'ok' : 'muted'),
        metricTile('活跃加密隧道', sec ? `${sa} / ${tuns.length} 条` : '--', sec?.forwarding_path === 'cpu_kernel_xfrm' ? '硬件协处理与内核协同' : '支持点对点加密组网', sa > 0 ? 'ok' : 'muted'),
        metricTile('硬件加解密吞吐', p.has ? fp(p.pkts) : '--', p.has ? `累计流量 ${fmtBytes(p.bytes)}` : '隧道连接后自动统计', p.pkts > 0 ? 'info' : 'muted'),
        metricTile('校验错误与回退', p.has ? `${fi(p.err)} / ${fi(p.fbk)}` : '— / —', p.has ? `硬件真随机熵 ${fmtBytes(p.trng)}` : '零校验错误', p.err > 0 ? 'danger' : 'ok')
      )
    );
    if (p.algs.length) {
      nodes.push(
        renderDataTable(
          [
            { key: 'name', label: '硬件算法', mono: true },
            { key: 'completed', label: '完成帧数', mono: true, render: (r) => fi(r.completed) },
            { key: 'bytes', label: '处理流量', mono: true, render: (r) => fmtBytes(r.bytes) },
            { key: 'errors', label: '错误 / 回退', mono: true, align: 'right', render: (r) => `${fi(r.errors)} / ${fi(r.fallbacks)}` },
          ],
          p.algs
        )
      );
    }
  }
  return renderCard(cHead('硬件加密协处理引擎', rb(bt, bl), navB(ctx, 'security/vpn', 'VPN 设置')), D('stack', ...nodes));
}

function buildThermalCell(name, val) {
  const tone = tTone(val);
  const t = num(val);
  const pct = t === null ? 0 : Math.max(8, Math.min(100, Math.round(((t - 20) / 75) * 100)));
  const barCol = tone === 'danger' ? 'var(--danger)' : tone === 'warn' ? 'var(--warn)' : 'var(--ok)';
  return D(
    'metric-cell',
    D('spread', D('row', dot(tone), S('t-caption t-muted', name)), S('t-micro t-muted', tStatus(t))),
    D('spread', h('strong', { class: 'mono t-title' }, fTmp(t)), S('t-micro mono t-muted', t !== null ? '阈值 85°C' : '--')),
    D('meter-track', h('i', { style: { width: `${pct}%`, background: barCol } }))
  );
}

function buildHwDiag(ctx, st, act) {
  const { diag, ov, rad, cli, sec, errs, upd, prb } = st;
  const hasCore = Boolean(diag || ov);
  const root = D('stack');
  const hm = ov?.home || {};
  const nl = ov?.npu_live || {};
  const ofl = nl.offload || {};
  const sl = nl.system || {};
  const wl = nl.wifi || {};
  const hc = hm.cpu || {};
  const hMem = hm.memory || {};
  const ht = hm.thermal || {};
  const hn = hm.npu || {};
  const hw = hm.wifi || {};
  const hp = hm.pon || {};
  const bid = String(diag?.board_id || ov?.board_id || ctx.board?.board_id || '').toLowerCase();
  const model = hm.device?.model || ctx.board?.model || (bid ? bid.toUpperCase() : 'FerroOS');
  const wChip = diag?.wifi_chipset || chipOf(bid);
  const hasZx = !NO_ZX.has(bid);
  const pi = ponInfo(hp);

  const ageD = pos(ofl.age_depth);
  const np = ov?.npu || {};
  const ovC = np.conntrack_complete;
  const dgC = diag?.conntrack_complete;
  const [ctOk, ctTot, ctHw, ctSw] =
    ovC === true && num(np.ct_total) !== null
      ? [true, num(np.ct_total), num(np.ct_hw_offload), num(np.ct_sw_offload)]
      : num(ofl.conntrack_total) !== null
        ? [ovC !== false, num(ofl.conntrack_total), num(ofl.conntrack_hw), ofl.conntrack_offload != null && num(ofl.conntrack_hw) != null ? Math.max(0, +ofl.conntrack_offload - num(ofl.conntrack_hw)) : num(diag?.conntrack_sw_offload)]
        : diag && dgC !== false && num(diag.conntrack_total) !== null
          ? [dgC ?? true, num(diag.conntrack_total), num(diag.conntrack_hw_offload), num(diag.conntrack_sw_offload)]
          : [ovC === false || dgC === false ? false : null, null, null, null];

  const hwFlows = num(ofl.hw_flows, ctHw);
  const ddrPct = hwFlows !== null && ageD ? Math.min(100, (hwFlows / ageD) * 100) : null;
  const hwR = ctOk === false ? { text: '统计同步中', tone: 'warn' } : ctTot === null || ctHw === null ? { text: '--', tone: 'muted' } : fmtHwOffloadRatio(ctHw, ctTot);
  const zUsed = num(ofl.zcam_used, diag?.zcam_used, np.zcam_used, hn.zcam_used);
  const zCap = pos(ofl.zcam_capacity, diag?.zcam_capacity, np.zcam_capacity, hn.zcam_capacity);
  const zPct = zUsed !== null && zCap ? Math.min(100, (zUsed / zCap) * 100) : null;
  const zRdy = diag?.zcam_ready ?? np.zcam_ready ?? ofl.ready ?? null;
  const npuErr = num(ofl.error);
  const npuPend = num(ofl.pending);
  const { esp_rss: er, esp_ipv6: e6, qos_enabled: qe, l2br_armed: l2, fullcone_active: fca, fullcone: fc0, tcp_cc: tcc } = ofl;
  const l2Obj = diag?.l2br || null;
  const l2Armed = np.l2br_ppu_armed ?? (l2Obj?.present ? l2Obj.ppu_armed : l2);
  const l2Unmapped = +(np.l2br_unmapped_rejects ?? l2Obj?.unmapped_rejects ?? 0);
  const l2RejDev = l2Unmapped > 0 ? l2Obj?.reject_dev || '' : '';
  const l2PonBr = +(np.l2br_pon_bridges ?? l2Obj?.pon_bridges ?? 0);
  const l2FdbHw = +(np.l2br_fdb_hw ?? l2Obj?.fdb_hw ?? 0);
  const l2Healthy = l2Unmapped === 0 && l2PonBr > 0 && l2Armed === true;
  const hwZero = !l2Healthy && ((ctOk === true && ctTot > 0 && ctHw === 0) || (diag?.hw_offload_zero_warning === true && (ctHw === null || ctHw === 0)));
  const fHw = ofl.flow_offloading_hw ?? hn.hw_offload_enabled ?? null;
  const fSw = ofl.flow_offloading ?? hn.offload_enabled ?? null;

  const khzM = (...vs) => {
    const k = pos(...vs);
    return k ? Math.round(k / 1000) : null;
  };
  const c0M = khzM(hc.cpu0_khz, sl.cpu_cur_khz);
  const c1M = khzM(hc.cpu1_khz, hc.cpu0_khz, sl.cpu_cur_khz);
  const cMax = khzM(hc.max_khz, sl.cpu_max_khz) || pos(diag?.cpu_opp_max_mhz);
  const cTot = num(hc.total_pct);
  const c0P = num(hc.cpu0_pct, hc.total_pct);
  const c1P = num(hc.cpu1_pct, hc.total_pct);
  const rawGov = String(hc.governor || sl.cpu_gov || '').trim().toLowerCase();
  const govText = GOV_LABEL[rawGov] || rawGov || '自动调频';
  const memT = pos(hMem.total_kb, sl.mem_total_kb, ov?.memory?.total_kb);
  const memA = num(hMem.avail_kb, sl.mem_avail_kb, diag?.mem_available_kib, ov?.memory?.available_kb);
  const tSoc = num(ht.soc_c, sl.temp_cpu_c, diag?.soc_temp_millic != null ? +diag.soc_temp_millic / 1000 : null);
  const tW5 = num(ht.wifi5_c, sl.temp_wifi5_c);
  const tW24 = num(ht.wifi24_c, sl.temp_wifi24_c);
  const tOpt = num(ht.optical_c, hp.temp_c);
  const ponOpt = optMeta(hp.rx_dbm);

  const bands = arr(wl.bands);
  const radios = arr(rad?.radios);
  const mlo = ov?.wifi7_live?.mlo || rad?.wifi7_live?.mlo || {};
  const mloOn = Boolean(rad?.mlo_enabled || mlo?.configured);
  const b24 = bandInfo(bands[0] || {}, radios.find((r) => /2/.test(r?.band || '') || r?.name === 'radio0'), mlo, mloOn);
  const b5 = bandInfo(bands[1] || {}, radios.find((r) => /5/.test(r?.band || '') || r?.name === 'radio1'), mlo, mloOn);
  const woeOn = wl.woe_enabled ?? hw.woe_enabled ?? null;
  const woeTot = b24.pkts !== null || b5.pkts !== null ? (b24.pkts || 0) + (b5.pkts || 0) : null;
  const woeSta = num(wl.stas, hw.stas);
  const wifiCnt = Array.isArray(cli?.clients) ? cli.clients.filter(isWifiCli).length : num(hm.clients?.wireless, woeSta);
  const deg = [b24.st === 'degraded' && '2.4 GHz', b5.st === 'degraded' && '5 GHz'].filter(Boolean);
  const mloWarn = (mloOn || mlo?.configured) && (deg.length > 0 || (mlo?.active === false && Boolean(mlo?.reason || mlo?.last_error)));

  const hasEv = ofl.ready != null || zRdy != null || ctTot != null || hwFlows != null || zUsed != null;
  const [tt, tl] = !hasCore
    ? ['danger', '遥测暂不可用']
    : npuErr > 0
      ? ['danger', `转发错误 ${fi(npuErr)}`]
      : deg.length
        ? ['warn', `${deg.join(' / ')} 未广播`]
        : l2Unmapped > 0
          ? ['warn', '二层桥走软转发']
          : ofl.ready === false || zRdy === false
            ? ['warn', '加速引擎待就绪']
            : hwZero
              ? ['warn', '硬件流表待命中']
              : fHw === false
                ? ['warn', '硬件加速已关闭']
                : errs.length
                  ? ['warn', '部分数据同步中']
                  : hasEv
                    ? ['ok', '已检测到硬件加速活动']
                    : ['muted', '实时采集中'];

  root.appendChild(renderSectionHeader('硬件引擎', `${model} · ${wChip}${upd ? ` · 实时更新 ${fclk(upd)}` : ''}`, rb(tt, tl)));

  if (!hasCore) {
    root.appendChild(
      D(
        'stack',
        renderAlert('danger', '暂未获取到硬件引擎遥测数据', errs.map((e) => `${e.label}：${e.message}`).join('；') || '设备诊断服务无响应'),
        D('row', B('重新检测', act.onRetry, 'btn-primary'))
      )
    );
    return root;
  }
  if (errs.length) root.appendChild(actAlert('warn', `部分状态接口暂未响应（${errs.length} 项）`, errs.map((e) => `${e.label} (${e.message})`).join(' · '), '重试连接', act.onRetry));
  if (l2Unmapped > 0) root.appendChild(actAlert('warn', '光口桥接当前使用软件转发', `${l2RejDev || '桥接接口'} 尚未启用硬件直通映射，可在流控与桥接设置中核查。`, '前往流控', go(ctx, 'traffic/qos')));
  if (hwZero) root.appendChild(actAlert('warn', '当前活跃连接尚未命中硬件转发流表', `活跃连接 ${fi(ctTot)} 条，硬件流表 0 条（软件快转 ${fi(ctSw)} 条）。`, '流控设置', go(ctx, 'traffic/qos')));
  if (mloWarn || deg.length) root.appendChild(actAlert('danger', deg.length ? `${deg.join(' / ')} 无线射频未广播` : 'Wi-Fi 7 MLO 双频聚合待就绪', cat(num(mlo?.links) !== null && `活跃链路 ${mlo.links}/2`, mlo?.reason || mlo?.last_error || '请检查无线信道与频宽配置'), '无线设置', go(ctx, 'wireless/radios')));

  // Row 1: Compact Dual-Panel — Core Compute/Memory/Optical + 4-Way Precision Thermal
  const maxTemp = [tSoc, tW5, tW24, tOpt].filter((x) => x !== null).reduce((m, x) => Math.max(m, x), -Infinity);
  const thermTone = Number.isFinite(maxTemp) ? tTone(maxTemp) : 'muted';
  const coreCard = renderCard(
    cHead('核心算力、内存与光路', rb(cTot >= 85 ? 'danger' : 'ok', c0M ? `${c0M} MHz · ${govText}` : govText), navB(ctx, 'overview/resources', '系统资源')),
    D(
      'grid-2',
      metricTile(
        '双核处理器占用',
        cTot !== null ? `${Math.round(cTot)}%` : c0M ? `${c0M} MHz` : '--',
        `核心0 ${fPct(c0P, 0)}${c0M ? ` (${c0M}M)` : ''} · 核心1 ${fPct(c1P, 0)}${c1M ? ` (${c1M}M)` : ''}`,
        cTot >= 85 ? 'danger' : cTot !== null ? 'info' : 'muted'
      ),
      metricTile(
        '可用物理内存',
        memA !== null ? `${Math.round(memA / 1024)} MB` : '--',
        `${memT ? `总量 ${Math.round(memT / 1024)} MB` : '系统可用内存'} · 软中断 ${fPct(hc.sirq_pct, 0)}`,
        memA !== null && memA < 98304 ? 'warn' : memA !== null ? 'ok' : 'muted'
      ),
      metricTile(
        `${pi.short} 主光口收光`,
        ponOpt.text,
        `${ponOpt.label}${hp.tx_dbm != null ? ` · 发光 ${(+hp.tx_dbm).toFixed(2)} dBm` : ''}`,
        ponOpt.tone
      ),
      metricTile(
        '系统平均负载',
        hc.load1 || sl.load1 || '--',
        `5分钟 ${hc.load5 || '--'} · 15分钟 ${hc.load15 || '--'}${cMax ? ` · 上限 ${cMax}M` : ''}`,
        'ok'
      )
    )
  );

  const thermalCard = renderCard(
    cHead('四路精密温控监测', rb(thermTone, Number.isFinite(maxTemp) ? `峰值 ${fTmp(maxTemp)}` : '待采集')),
    D(
      'grid-2',
      buildThermalCell('处理器核心', tSoc),
      buildThermalCell('5G 无线射频', tW5),
      buildThermalCell('2.4G 无线射频', tW24),
      buildThermalCell('光收发模块', tOpt)
    )
  );
  const compute = D('dual-panel-grid grid-2', coreCard, thermalCard);

  // Row 2: Hardware Forwarding Engine & Flow Tables (100% flat, zero <details>)
  const tCol = (t, title, tag, val, cap, pct, pTxt, col, cells) =>
    D(
      'rf-band-col soft-panel stack',
      D('spread', D('row', dot(t), h('strong', null, title)), S('hint mono', tag)),
      D('spread', D('mono stat-value lab-stat-zero', val, cap ? S('hint', ` ${cap}`) : null), h('strong', { class: 'mono', style: { color: col } }, pTxt)),
      pbar(pct ?? 0, col),
      D('lab-sub-metrics', ...cells.map(([l, v]) => pill(l, v)))
    );

  const npuT = npuErr > 0 ? 'danger' : hwZero || ofl.ready === false || zRdy === false ? 'warn' : hwR.tone;
  const npuL = npuErr > 0 ? `错误 ${fi(npuErr)}` : hwR.text !== '--' ? `硬件加速 ${hwR.text}` : ofl.ready ? '硬件转发就绪' : '--';
  const ddrMb = pos(ofl.ddr_mb);
  const zxR = ofl.zx279201_ready ?? hn.zx279201_ready ?? null;
  const zx10 = ofl.zx279201_10g_link ?? null;
  const zxP = ofl.zx279201_phy_link ?? null;
  const zxSp = pos(ofl.zx279201_speed_mbps, hn.zx279201_speed_mbps);
  const sfp = Boolean(hn.sfp_combo && hn.sfp_active);
  const sfpSp = pos(hn.sfp_speed, zxSp);
  const phyT = sfp
    ? `SFP 光口激活${sfpSp ? ` · ${sfpSp}M` : ''}`
    : zxP === true
      ? `2.5G 电口在用${zxSp ? ` · ${zxSp}M` : ''}`
      : zx10
        ? '10G 内部总线已锁定'
        : zxR
          ? '高速交换芯片在线'
          : '交换链路待确认';
  const fcK = fca != null || fc0 != null || hn.fullcone != null;
  const fc = fca === true || +fc0 > 0 || +hn.fullcone > 0;
  const cc = tcc ? String(tcc).toUpperCase() : '--';
  const mc = ofl.mcast_offload ?? hn.mcast_offload ?? null;
  const sw = (v, a, b) => (v === true ? a : v === false ? b : '--');
  const l2Val = l2Unmapped > 0 ? '软件桥接回退' : l2Healthy ? `硬件桥接 (${l2PonBr} 路 · ${l2FdbHw} 表项)` : l2Armed ? '硬件桥就绪' : '路由转发模式';

  const forwarding = renderCard(
      cHead('硬件转发引擎与流表容量', rb(npuT, npuL), navB(ctx, 'overview/connections', '活跃连接')),
      D(
        'stack',
        D(
          'dual-panel-grid grid-2',
          tCol(
            hwZero ? 'warn' : hwFlows > 0 ? 'ok' : 'muted',
            '主硬件转发流表',
            ddrMb ? `${ddrMb} MiB 专用表区` : '主转发流表',
            fi(hwFlows),
            ageD ? `/ ${fi(ageD)}` : '',
            ddrPct,
            ddrPct !== null ? `${ddrPct > 0 && ddrPct < 0.01 ? '<0.01' : ddrPct.toFixed(2)}%` : '--',
            hwZero ? 'var(--amber-dot)' : 'var(--blue)',
            [
              ['硬转发比例', hwR.text],
              ['软件快转流', fi(ctSw)],
              ['活跃总连接', ctOk === false ? '同步中' : fi(ctTot)],
            ]
          ),
          tCol(
            zRdy === false ? 'warn' : zUsed !== null ? 'ok' : 'muted',
            '片上高速流分类表',
            zCap ? `${fi(zCap)} 硬件槽` : '高速匹配表',
            fi(zUsed),
            zCap ? `/ ${fi(zCap)}` : '',
            zPct,
            fPct(zPct),
            zPct >= 85 ? 'var(--amber-dot)' : 'var(--green-dot)',
            [
              ['无线直通槽', wl.zcam != null ? fi(wl.zcam) : '--'],
              ['硬件限速槽', num(diag?.hw_rate_slots_used) !== null ? `${fi(diag.hw_rate_slots_used)} / ${fi(pos(diag?.hw_rate_slots_max) ?? 32)}` : '--'],
              ['异常 / 待同步', npuErr !== null || npuPend !== null ? `${fi(npuErr)} / ${fi(npuPend)}` : '— / —'],
            ]
          )
        ),
        D(
          'flat-metrics-4 grid-4',
          metricTile(hasZx ? '高速交换与 2.5G 链路' : '物理交换通道', phyT, hasZx && zx10 ? '10G 背板通道正常' : '物理端口状态', sfp || zxP || zx10 ? 'ok' : 'info'),
          metricTile(
            '加速开关与 NAT 类型',
            fHw === null && fSw === null ? '--' : `${sw(fHw, '硬件开', '硬件关')} / ${sw(fSw, '快转开', '快转关')}`,
            !fcK ? 'NAT 类型未上报' : fc ? 'FullCone 全锥形' : 'FullCone 未开启',
            fHw ? 'ok' : 'muted'
          ),
          metricTile(
            'TCP 拥塞与加密分流',
            cc,
            er == null && e6 == null ? '分流状态未上报' : `多核队列 ${sw(er, '已启用', '关闭')} · IPv6 隧道 ${sw(e6, '已启用', '关闭')}`,
            /^BBR$/i.test(cc) ? 'ok' : 'info'
          ),
          metricTile(
            '流控队列与二层桥接',
            qe != null ? `硬件队列 ${qe ? '已开启' : '未开启'}` : l2Val,
            `${l2Val}${mc === true ? ` · 组播硬转发 (${fi(num(ofl.mcast_active_groups, hn.mcast_active_groups) ?? 0)} 组)` : ''}`,
            l2Unmapped > 0 ? 'warn' : qe || l2Healthy ? 'ok' : 'muted'
          )
        )
      )
    );

  // Row 3: Wireless Hardware Direct Acceleration + Hardware Crypto Engine
  const bRow = (l, b, col) =>
    D(
      'soft-panel stack',
      D(
        'spread',
        D('row', dot(b.st === 'degraded' ? 'danger' : b.st === 'healthy' ? 'ok' : 'muted'), h('strong', null, l)),
        rb(
          b.st === 'degraded' ? 'danger' : b.accel === true || b.st === 'healthy' ? 'ok' : 'muted',
          b.st === 'degraded' ? '未广播' : b.st === 'disabled' ? '已停用' : b.accel === true ? '无线硬加速已启用' : b.st === 'healthy' ? '正常运行' : '待机'
        )
      ),
      D(
        'spread',
        S('mono hint', b.summary),
        D('lab-band-right', h('strong', { class: 'mono lab-band-val', style: { color: col } }, fp(b.pkts)), D('hint mono', b.batches !== null ? `批处理 ${fi(b.batches)} 次` : '零丢包直通'))
      )
    );

  const woeCard = renderCard(
    cHead('无线硬件直通加速', rb(deg.length ? 'danger' : woeOn ? 'ok' : 'muted', deg.length ? '射频待检查' : woeOn ? '硬件直通已激活' : woeOn === false ? '已关闭' : '--'), navB(ctx, 'wireless/radios', '无线设置')),
    D(
      'stack',
      bRow('5 GHz 高速频段', b5, 'var(--green)'),
      bRow('2.4 GHz 广覆盖频段', b24, 'var(--blue)'),
      D(
        'spread soft-panel',
        S('hint', `当前在线无线终端 ${fi(wifiCnt)} 台${woeSta !== null && woeSta !== wifiCnt ? ` · 硬件直通关联 ${fi(woeSta)} 台` : ''}`),
        h('strong', { class: 'mono' }, `累计直通 ${fp(woeTot)}`)
      ),
      wl.peers
        ? D('hint mono', `MLO 双频终端 ${fp(wl.peers.mlo?.hw_free ?? 0)} · 单链终端 ${fp(wl.peers.mld_single?.hw_free ?? 0)} · 传统终端 ${fp(wl.peers.ordinary?.hw_free ?? 0)}`)
        : null
    )
  );
  const wireless = D('dual-panel-grid grid-2', woeCard, buildSecCard(ctx, sec, errs.find((e) => e.key === 'sec')?.message || '', diag?.sec_debugfs_present));

  // Row 4: Multi-Target Latency Probe
  const probes = buildProbeCard(ctx, prb, act.onRunProbe);
  for (const panel of [forwarding, wireless, compute, probes]) root.appendChild(panel);
  return root;
}

async function renderHwDiagTab(ctx) {
  const box = D('stack');
  let lSeq = 0;
  let pSeq = 0;
  const st = { diag: null, ov: null, rad: null, cli: null, sec: null, errs: [], upd: 0, prb: { loading: false, targets: [], error: '', upd: 0 } };
  const paint = () => {
    clearEl(box);
    box.appendChild(buildHwDiag(ctx, st, { onRetry: () => load(true), onRunProbe: runProbe }));
  };

  async function runProbe() {
    const seq = ++pSeq;
    st.prb = { ...st.prb, loading: true, error: '' };
    paint();
    try {
      const res = await ctx.api.get('/api/overview/radar', { timeoutMs: 60000 });
      if (seq !== pSeq) return;
      const targets = arr(res?.targets);
      st.prb = { loading: false, targets, error: targets.length ? '' : '未返回探测目标', upd: nowS() };
      toast(ctx, targets.length ? '链路延迟探测完成' : '未获取到探测结果', targets.length ? 'ok' : 'warn', 2400);
    } catch (e) {
      if (seq !== pSeq) return;
      st.prb = { ...st.prb, loading: false, error: errMsg(e) };
      toast(ctx, `探测失败：${errMsg(e)}`, 'danger');
    }
    paint();
  }

  async function load(notify = false) {
    const seq = ++lSeq;
    const specs = [
      ['diag', '硬件诊断', '/api/lab/hwdiag'],
      ['ov', '运行总览', '/api/overview'],
      ['rad', '无线射频', '/api/wireless/radios'],
      ['cli', '终端列表', '/api/clients/list'],
      ['sec', '加密引擎', '/api/security/ipsec'],
    ];
    const res = await Promise.allSettled(specs.map(([, , u]) => ctx.api.get(u)));
    if (seq !== lSeq) return;
    const errs = [];
    let coreOk = 0;
    res.forEach((r, i) => {
      const [f, lbl] = specs[i];
      if (r.status === 'fulfilled' && r.value && typeof r.value === 'object') {
        st[f] = r.value;
        if (f === 'diag' || f === 'ov') coreOk += 1;
      } else {
        errs.push({ key: f, label: lbl, message: r.status === 'rejected' ? errMsg(r.reason) : '空响应' });
      }
    });
    if (st.ov && ctx.store?.setState) {
      const pS = num(ctx.store.getState?.()?.overview?.sample_seq);
      const nS = num(st.ov?.sample_seq);
      if (pS === null || nS === null || nS >= pS) ctx.store.setState({ overview: st.ov });
    }
    st.errs = errs;
    if (coreOk) st.upd = nowS();
    paint();
    if (notify) toast(ctx, !coreOk ? `连接失败：${errs[0]?.message || '无响应'}` : errs.length ? `已重连（${errs.length} 项暂缺）` : '硬件遥测已同步', !coreOk ? 'danger' : errs.length ? 'warn' : 'ok', 2200);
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
  const unsubRoute = subRoute(
    ctx,
    box,
    'hwdiag',
    (s, ch) => {
      if (ch.includes('overview') && s.overview && s.overview !== st.ov) {
        st.ov = s.overview;
        if (st.errs.length) st.errs = st.errs.filter((e) => e.key !== 'ov');
        st.upd = nowS();
        preserveUiState(box, paint);
      }
    },
    stopSse
  );
  unsubDiag =
    ctx.sse?.onTopic?.('hwdiag.delta', (payload) => {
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
 * Tab 2: 17 分钟内存环形黑盒子（王牌亮点主视觉 + 全一级平铺 · 0 折叠框 · 0 Emoji）
 * ============================================================================ */

function timeAxis(frames) {
  const n = frames.length;
  const up = frames.map((f) => num(f?.uptime_ms));
  const hasMono = up.filter((t) => t !== null && t >= 0).length >= 2;
  const ts = hasMono ? up : frames.map((f) => pos(f?.ts_sec));
  const v = ts.filter((t) => t !== null);
  const minT = v.length >= 2 ? Math.min(...v) : null;
  const maxT = v.length >= 2 ? Math.max(...v) : null;
  const useT = minT !== null && maxT > minT;
  const ratio = (i) => (n <= 1 ? 0.5 : useT && ts[i] !== null ? Math.max(0, Math.min(1, (ts[i] - minT) / (maxT - minT))) : Math.max(0, Math.min(1, i / (n - 1))));
  const near = (r) => {
    const c = Math.max(0, Math.min(1, r));
    if (n <= 1) return 0;
    if (!useT) return Math.round(c * (n - 1));
    const tgt = minT + c * (maxT - minT);
    let bi = 0;
    let bd = Infinity;
    for (let i = 0; i < n; i += 1) {
      if (ts[i] !== null) {
        const d = Math.abs(ts[i] - tgt);
        if (d < bd) {
          bd = d;
          bi = i;
        }
      }
    }
    return bi;
  };
  const span = useT ? (hasMono ? (maxT - minT) / 1000 : maxT - minT) : Math.max(0, n - 1);
  return { span: Math.max(0, span), ratio, near };
}

function buildChart({ title, unit, frames, axis, series, minB = null, maxB = null, fIdx = -1, onPick }) {
  const W = 420;
  const n = frames.length;
  const all = [];
  const ex = series.map((s) => ({
    ...s,
    vals: frames.map((f) => {
      const v = num(s.get(f));
      if (v !== null) all.push(v);
      return v;
    }),
  }));
  const has = all.length > 0;
  let yMin = minB ?? (has ? Math.min(...all) : 0);
  let yMax = maxB ?? (has ? Math.max(...all) : 100);
  if (has && yMax <= yMin) {
    const d = Math.max(1, Math.abs(yMax) * 0.15);
    yMin = minB != null ? Math.min(minB, yMin - d) : yMin - d;
    yMax += d;
  } else if (has && maxB === null) {
    const sp = yMax - yMin;
    yMax += sp * 0.12;
    if (minB === null) yMin = Math.max(0, yMin - sp * 0.08);
  }

  const xp = (i) => axis.ratio(i) * 100;
  const ys = (v) => 8 + (1 - Math.max(0, Math.min(1, (v - yMin) / (yMax - yMin || 1)))) * 84;
  const kids = [36, 64].map((y) => svgEl('line', { x1: 0, y1: y, x2: W, y2: y, stroke: 'var(--line)', 'stroke-width': 1, 'vector-effect': 'non-scaling-stroke' }));

  for (const s of ex) {
    const segs = [];
    let cur = [];
    for (let i = 0; i < n; i += 1) {
      if (s.vals[i] === null) {
        if (cur.length) segs.push(cur);
        cur = [];
      } else {
        cur.push(`${(axis.ratio(i) * W).toFixed(1)},${ys(s.vals[i]).toFixed(1)}`);
      }
    }
    if (cur.length) segs.push(cur);
    for (const sg of segs) {
      if (sg.length < 2) continue;
      const d = `M ${sg.join(' L ')}`;
      if (s.fill) kids.push(svgEl('path', { d: `${d} L ${sg[sg.length - 1].split(',')[0]},92 L ${sg[0].split(',')[0]},92 Z`, fill: s.color, 'fill-opacity': '0.13' }));
      kids.push(svgEl('path', { d, fill: 'none', stroke: s.color, 'stroke-width': s.dash ? 1.6 : 2, 'stroke-dasharray': s.dash ? '4,3' : null, 'vector-effect': 'non-scaling-stroke' }));
    }
  }

  const svg = svgEl('svg', { viewBox: `0 0 ${W} 100`, preserveAspectRatio: 'none', class: 'bb-chart-svg' }, ...kids);
  const guide = h('div', { class: 'bb-guide', style: { display: n ? 'block' : 'none' } });
  const fLine = fIdx >= 0 && fIdx < n ? h('div', { class: 'bb-freeze-line', style: { left: `${xp(fIdx).toFixed(3)}%` } }) : null;
  const dots = ex.map((s) => ({ el: h('span', { class: 'bb-dot', style: { background: s.color, display: 'none' } }), vals: s.vals, fmt: s.fmt }));
  const empty = !has ? D('hint bb-empty-overlay', '暂无采样数据') : null;
  const inner = D('bb-chart-stage', svg, fLine, guide, ...dots.map((d) => d.el), empty);

  if (n > 1 && onPick) {
    let dn = false;
    const pk = (ev) => {
      const r = inner.getBoundingClientRect?.();
      if (r?.width) onPick(axis.near((ev.clientX - r.left) / r.width), true);
    };
    inner.addEventListener('pointerdown', (ev) => {
      dn = true;
      try {
        inner.setPointerCapture?.(ev.pointerId);
      } catch (_) {}
      pk(ev);
    });
    inner.addEventListener('pointermove', (ev) => {
      if (dn) pk(ev);
    });
    const end = (ev) => {
      if (!dn) return;
      dn = false;
      try {
        inner.releasePointerCapture?.(ev.pointerId);
      } catch (_) {}
      onPick(null, false);
    };
    inner.addEventListener('pointerup', end);
    inner.addEventListener('pointercancel', end);
  }

  const readEl = h('strong', { class: 'mono' }, '--');
  const rng = has ? `${yMin.toFixed(unit === 'dBm' ? 1 : 0)} ~ ${yMax.toFixed(unit === 'dBm' ? 1 : 0)} ${unit}` : '无样本';
  const el = D(
    'stack soft-panel',
    D('spread', h('strong', null, title), readEl),
    D(`optical-well bb-chart-well${n > 1 ? ' is-scrub' : ''}`, inner),
    D(
      'spread',
      D(
        'row',
        ...ex.map((s) => h('span', { class: 'hint bb-legend-item' }, h('i', { class: 'bb-legend-swatch', style: { background: s.color } }), s.label))
      ),
      S('mono hint', rng)
    )
  );

  return {
    el,
    setCursor(i) {
      if (!n) return;
      const c = Math.max(0, Math.min(n - 1, i));
      const x = `${xp(c).toFixed(3)}%`;
      const out = [];
      guide.style.left = x;
      guide.style.display = 'block';
      for (const d of dots) {
        const v = d.vals[c];
        if (v != null) {
          d.el.style.left = x;
          d.el.style.top = `${ys(v).toFixed(2)}%`;
          d.el.style.display = 'block';
          out.push(d.fmt ? d.fmt(v) : `${v}${unit}`);
        } else {
          d.el.style.display = 'none';
        }
      }
      readEl.textContent = out.length ? out.join(' / ') : '--';
    },
  };
}

function summarizeWindowHealth(frames) {
  let hwSum = 0;
  let totSum = 0;
  let maxRxK = 0;
  let maxTxK = 0;
  let minOpt = Infinity;
  let maxOpt = -Infinity;
  let optN = 0;
  let drops = 0;
  let ofo = 0;
  let syncErr = 0;

  for (const f of frames) {
    if (f?.conntrack_complete === true && num(f.ct_total) > 0 && num(f.ct_hw_offload) !== null) {
      hwSum += Math.max(0, +f.ct_hw_offload);
      totSum += Math.max(0, +f.ct_total);
    }
    if (num(f?.wan_rx_kbps) !== null) maxRxK = Math.max(maxRxK, +f.wan_rx_kbps);
    if (num(f?.wan_tx_kbps) !== null) maxTxK = Math.max(maxTxK, +f.wan_tx_kbps);
    const rxOpt = num(f?.optical_rx_dbm);
    if (rxOpt !== null) {
      minOpt = Math.min(minOpt, rxOpt);
      maxOpt = Math.max(maxOpt, rxOpt);
      optN += 1;
    }
    drops += Math.max(0, num(f?.ppu_red_drop_delta) ?? 0);
    ofo += Math.max(0, num(f?.tcp_ofo_delta) ?? 0);
    syncErr += Math.max(0, num(f?.zcam_sync_err_delta) ?? 0);
  }

  const hwRatio = totSum > 0 ? fmtHwOffloadRatio(Math.round(hwSum / frames.length), Math.round(totSum / frames.length)) : null;
  const optDelta = optN >= 2 ? (maxOpt - minOpt) / 2 : optN === 1 ? 0 : null;
  return {
    hwText: hwRatio ? hwRatio.text : '--',
    hwTone: hwRatio ? hwRatio.tone : 'muted',
    hwSub: totSum > 0 ? '窗口期平均硬件流命中比例' : '暂无活跃连接样本',
    peakText: frames.length ? `↓ ${fmtBitRate(maxRxK * 1000)}` : '--',
    peakSub: frames.length ? `窗口峰值上行 ↑ ${fmtBitRate(maxTxK * 1000)}` : '--',
    optText: optDelta !== null ? `±${optDelta.toFixed(2)} dBm` : '未接入光口',
    optTone: optDelta === null ? 'muted' : optDelta > 1.2 ? 'warn' : 'ok',
    optSub: optN > 0 ? `极值区间 ${minOpt.toFixed(2)} ~ ${maxOpt.toFixed(2)} dBm` : '纯以太网或无光功率样本',
    errText: `${fi(drops)} 丢包 · ${fi(ofo)} 乱序`,
    errTone: drops > 0 || syncErr > 0 ? 'warn' : 'ok',
    errSub: `流表同步误差 ${fi(syncErr)} · 帧校验完整`,
  };
}

function buildBlackbox(ctx, bb, act) {
  const { data, src: bbSrc, fol, selSeq, tMode, m4: bbM4, play, err, loading } = bb;
  const frames = arr(data?.frames);
  const n = frames.length;
  const frz = data?.freeze || {};
  const fid = frz.freeze_id || 1;
  const preC = +(frz.pre_trigger_count || 0);
  const postC = +(frz.post_trigger_count || 0);
  const hasFrz = Boolean(frz.freeze_id > 0 || preC + postC > 0);
  const src = data?.source === 'freeze' || bbSrc === 'freeze' ? 'freeze' : 'ring';
  const replay = ctx.api?.isReplayMode?.() === true || ctx.store?.getState?.()?.viewMode === 'replay';
  const axis = timeAxis(frames);
  const fIdx = frz.trigger_seq > 0 ? frames.findIndex((f) => +f.seq === +frz.trigger_seq) : -1;
  const aIdx = [];
  const sentinelHits = Array.from({ length: SENTINELS.length }, () => ({ count: 0, lastIdx: -1 }));
  for (let i = 0; i < n; i += 1) {
    const mask = +(frames[i]?.anomaly_flags || 0);
    if (mask) {
      aIdx.push(i);
      for (let b = 0; b < SENTINELS.length; b += 1) {
        if (mask & (1 << b)) {
          sentinelHits[b].count += 1;
          sentinelHits[b].lastIdx = i;
        }
      }
    }
  }

  let sIdx = n ? n - 1 : 0;
  if (n && selSeq != null) {
    const k = frames.findIndex((x) => +x.seq === +selSeq);
    if (k >= 0) sIdx = k;
  }

  const root = D('stack');
  const expSrc = src === 'freeze' || hasFrz ? 'freeze' : 'ring';
  const expBtn = (fmt, s, label, cls = '') => {
    const b = h(
      'button',
      {
        type: 'button',
        class: `btn${cls ? ` ${cls}` : ''}`,
        onClick: async () => {
          b.disabled = true;
          try {
            await act.onExp(fmt, s, fid);
          } finally {
            b.disabled = false;
          }
        },
      },
      label
    );
    return b;
  };

  // Crown-Jewel Hero Action Buttons (#23: Large Primary "捕获当前现场" + Prominent Level-1 "导出诊断包")
  const exportHeroBtn = expBtn('json', expSrc, [renderUiIconSvg('down', 15), '导出诊断包'], '');
  const captureHeroBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary blackbox-capture-cta',
      style: { height: '40px', padding: '0 22px', fontSize: '14px', fontWeight: '600' },
      disabled: replay || loading,
      onClick: () => act.onFreeze(hasFrz),
    },
    renderUiIconSvg('stopwatch', 16),
    '捕获当前现场'
  );

  const ramKb = (v) => num(v) == null ? '—' : Math.round(Number(v) / 1024);
  const rKb = ramKb(data?.ring_ram_bytes);
  const fKb = ramKb(data?.freeze_ram_bytes);
  const nand = num(data?.nand_writes);

  // Hero Header Card
  const heroTop = D(
    'spread blackbox-hero-bar',
    D(
      'stack',
      D(
        'row',
        h('h2', { class: 'section-title' }, '17 分钟内存环形黑盒子'),
        rb(n ? 'info' : 'muted', n ? `${fi(n)} 帧 · ${fspan(axis.span)}` : '暂无采样帧'),
        rb('muted', `环形缓冲 ${rKb} KB · 闪存写入 ${nand == null ? '—' : fi(nand)} 次`)
      ),
      h('p', { class: 'section-sub' }, '记录窗口内的全链路吞吐、光路功率、无线状态与硬件转发指标，网络波动瞬间一键定格现场。')
    ),
    D(
      'row',
      hasFrz ? subtabs([['ring', '实时环形窗口 (17m)'], ['freeze', `已定格快照 #${fid}`]], src, act.onSrc) : null,
      exportHeroBtn,
      captureHeroBtn
    )
  );

  if (err) root.appendChild(actAlert('danger', '黑盒子帧读取异常', err, '重试读取', () => act.onReload(true)));

  if (!n) {
    root.appendChild(
      renderCard(
        null,
        D(
          'stack',
          heroTop,
          D('empty-box', src === 'freeze' ? '当前定格快照窗口暂无采样帧。' : '正在初始化每秒无损内存环形采样…'),
          replay ? D('row', B('恢复实时跟随', act.onLive, 'btn-primary')) : null
        )
      )
    );
    return root;
  }

  let paused = !fol || replay;
  const curB = S('badge badge-info mono');
  const offB = S('badge badge-muted mono');
  const tSlot = S();
  const aSlot = S();
  const liveResumeBtn = B('恢复实时跟随', act.onLive, 'btn-primary', { style: { display: paused ? 'inline-flex' : 'none' } });

  const ms = [
    ['处理器占用', 'info'],
    ['可用物理内存', 'ok'],
    ['WAN 实时吞吐', 'info'],
    ['硬件加速连接', 'ok'],
    ['光路收光功率', 'neutral'],
  ].map(([l, t]) => {
    const val = D('stat-value mono', '--');
    const sub = D('stat-sub', '--');
    return { el: D(`stat-tile stat-${t}`, D('stat-label', l), val, sub), val, sub };
  });

  const slider = h('input', { type: 'range', class: 'bb-slider', 'aria-label': '回放时间轴定位' });
  slider.min = '0';
  slider.max = String(Math.max(0, n - 1));
  slider.step = '1';
  slider.value = String(sIdx);

  const marks = aIdx.map((i) => {
    const f = frames[i];
    const t = anomTone(f.anomaly_flags);
    const col = t === 'danger' ? 'var(--red-dot)' : t === 'warn' ? 'var(--amber-dot)' : 'var(--blue)';
    return h('button', {
      type: 'button',
      class: 'bb-mark',
      title: `帧 #${f.seq} (${fclk(f.ts_sec)})`,
      'aria-label': `跳转至异常帧 #${f.seq}`,
      onClick: () => pickIdx(i, true, true, true),
      style: { left: `${(axis.ratio(i) * 100).toFixed(3)}%`, background: col },
    });
  });
  if (fIdx >= 0 && fIdx < n) marks.push(h('span', { class: 'bb-mark-frz', title: `快照定格点 #${frz.trigger_seq}`, style: { left: `${(axis.ratio(fIdx) * 100).toFixed(3)}%` } }));
  const tCur = h('span', { class: 'bb-cursor', style: { left: `${(axis.ratio(sIdx) * 100).toFixed(3)}%` } });
  const track = D('bb-track', ...marks, tCur);

  const mkS = (label, color, get, fmt, dash = false) => ({ label, color, get, fmt, dash, fill: !dash });
  const m4 = ['wan', 'optical', 'flow'].includes(bbM4)
    ? bbM4
    : frames.some((f) => num(f.wan_rx_kbps, f.wan_tx_kbps) !== null)
      ? 'wan'
      : frames.some((f) => num(f.optical_rx_dbm) !== null)
        ? 'optical'
        : 'flow';
  const s4 =
    m4 === 'wan'
      ? {
          title: 'WAN 吞吐趋势 (Mbps)',
          unit: 'Mbps',
          minB: 0,
          series: [
            mkS('下行', 'var(--chart-down)', (f) => (f.wan_rx_kbps != null ? +f.wan_rx_kbps / 1000 : null), (v) => `下行 ${v.toFixed(1)}M`),
            mkS('上行', 'var(--chart-up)', (f) => (f.wan_tx_kbps != null ? +f.wan_tx_kbps / 1000 : null), (v) => `上行 ${v.toFixed(1)}M`, true),
          ],
        }
      : m4 === 'flow'
        ? { title: '高速流分类槽占用', unit: '槽', minB: 0, series: [mkS('已用槽位', 'var(--blue)', (f) => f.zcam_used, (v) => `${fi(v)} 槽`)] }
        : { title: '光路收光功率 (dBm)', unit: 'dBm', minB: -32, maxB: -5, series: [mkS('收光功率', 'var(--blue)', (f) => f.optical_rx_dbm, (v) => `${v.toFixed(2)} dBm`)] };

  const onCh = (i, drag) => (i === null ? drawTbl() : pickIdx(i, !drag, true, true));
  const charts = [
    {
      title: '处理器与软中断 (%)',
      unit: '%',
      minB: 0,
      maxB: 100,
      series: [
        mkS('总占用', 'var(--chart-down)', frameCpu, (v) => `${v.toFixed(1)}%`),
        mkS('软中断', 'var(--amber-dot)', (f) => f.cpu_softirq_pct, (v) => `软中断 ${v.toFixed(1)}%`, true),
      ],
    },
    { title: '可用物理内存 (MB)', unit: 'MB', minB: 0, series: [mkS('可用内存', 'var(--chart-up)', fMemMb, (v) => `${v} MB`)] },
    {
      title: '活跃连接与硬件转发 (条)',
      unit: '条',
      minB: 0,
      series: [
        mkS('总连接', 'var(--amber-dot)', (f) => f.ct_total, (v) => `总计 ${fi(v)}`, true),
        mkS('硬件转发', 'var(--chart-down)', (f) => f.ct_hw_offload, (v) => `硬解 ${fi(v)}`),
      ],
    },
    s4,
  ].map((c) => buildChart({ ...c, frames, axis, fIdx, onPick: onCh }));

  const tbody = h('tbody');
  const tCnt = S('hint mono');
  let curMode = tMode || (aIdx.length ? 'anomaly' : 'cursor');
  const td = (v, m = 1, cls = '') => h('td', m || cls ? { class: `${m ? 'mono' : ''}${m && cls ? ' ' : ''}${cls}` } : null, v);

  function drawTbl() {
    clearEl(tbody);
    const list = [];
    if (curMode === 'anomaly') {
      for (let i = aIdx.length - 1; i >= 0 && list.length < 60; i -= 1) list.push(aIdx[i]);
      tCnt.textContent = list.length ? `共 ${aIdx.length} 帧异常记录` : '窗口内零异常帧';
    } else if (curMode === 'latest') {
      for (let i = n - 1; i >= Math.max(0, n - 30); i -= 1) list.push(i);
      tCnt.textContent = `最新 ${list.length} 帧`;
    } else {
      const e = Math.min(n - 1, Math.max(0, sIdx - 12) + 24);
      const s = Math.max(0, e - 24);
      for (let i = e; i >= s; i -= 1) list.push(i);
      tCnt.textContent = `帧 #${frames[sIdx]?.seq ?? '--'} 前后 ${list.length} 帧`;
    }
    if (!list.length) {
      tbody.appendChild(h('tr', null, h('td', { colspan: '10', class: 'ta-center hint' }, '当前筛选条件下无异常或匹配采样帧')));
      return;
    }
    for (const i of list) {
      const f = frames[i];
      const sel = i === sIdx;
      const c = frameCpu(f);
      const an = decAnom(f.anomaly_flags);
      const mm = fMemMb(f);
      tbody.appendChild(
        h(
          'tr',
          { class: `bb-row-hit${sel ? ' bb-row-sel' : ''}`, onClick: () => pickIdx(i, true, true, true) },
          h('td', { class: 'mono' }, `#${f.seq ?? i} `, sel ? S('badge badge-info', '当前帧') : null),
          td(fclk(f.ts_sec)),
          td(tierB(f.sampling_tier), 0, 'bb-col-opt'),
          td(fPct(c)),
          td(mm !== null ? `${mm} MB` : '--'),
          td(f.wan_rx_kbps != null || f.wan_tx_kbps != null ? `↓${fMbps(f.wan_rx_kbps)} / ↑${fMbps(f.wan_tx_kbps)}M` : '--'),
          td(f.conntrack_complete === true && f.ct_total != null ? `${fi(f.ct_hw_offload)} / ${fi(f.ct_total)}` : '--'),
          td(f.zcam_used != null ? fi(f.zcam_used) : '--', 1, 'bb-col-opt'),
          td(f.optical_rx_dbm != null ? optMeta(f.optical_rx_dbm).text : '--'),
          td(an.length ? rb(anomTone(f.anomaly_flags), an.slice(0, 2).map((a) => a.label).join(' · ')) : rb('ok', '正常'), 0, 'ta-right')
        )
      );
    }
  }

  const f0 = frames[0];
  const fM = frames[(n - 1) >> 1];
  const fL = frames[n - 1];
  function syncView(i) {
    const f = frames[i];
    if (!f) return;
    const lu = num(fL?.uptime_ms);
    const cu = num(f.uptime_ms);
    const lt = pos(fL?.ts_sec);
    const ct = pos(f.ts_sec);
    const diff = lu !== null && cu !== null && lu >= cu ? (lu - cu) / 1000 : lt && ct && lt >= ct ? lt - ct : Math.max(0, n - 1 - i);
    curB.textContent = `帧 #${f.seq ?? i} · ${fclk(f.ts_sec)}`;
    offB.textContent = i === n - 1 ? '当前最新' : `回溯 -${fspan(diff)}`;
    clearEl(tSlot);
    tSlot.appendChild(tierB(f.sampling_tier));
    const an = decAnom(f.anomaly_flags);
    clearEl(aSlot);
    aSlot.appendChild(an.length ? rb(anomTone(f.anomaly_flags), an.map((a) => a.label).join(' · ')) : rb('ok', '该帧无异常'));

    const c = frameCpu(f);
    const mm = fMemMb(f);
    const rxK = num(f.wan_rx_kbps);
    const txK = num(f.wan_tx_kbps);
    const ctOk = f.conntrack_complete === true && f.ct_hw_offload != null;
    const op = optMeta(f.optical_rx_dbm);
    [
      [fPct(c), c !== null ? cat(`软中断 ${fPct(f.cpu_softirq_pct)}`, f.soc_temp_c != null && `温度 ${(+f.soc_temp_c).toFixed(1)}°C`) : '--'],
      [mm !== null ? `${mm} MB` : '--', mm !== null ? cat(`${fi(f.mem_avail_kb)} KB`, f.zram_used_kb != null && `压缩内存 ${Math.round(+f.zram_used_kb / 1024)}M`) : '--'],
      [rxK !== null ? fmtBitRate(rxK * 1000) : '--', txK !== null ? `上行 ${fmtBitRate(txK * 1000)}` : '--'],
      [ctOk ? fi(f.ct_hw_offload) : '--', ctOk ? cat(`总连接 ${fi(f.ct_total)}`, f.hw_offload_pct != null && `占比 ${fPct(f.hw_offload_pct)}`) : f.zcam_used != null ? `流表槽 ${fi(f.zcam_used)}` : '--'],
      [op.text, f.optical_rx_dbm != null ? cat(op.label, f.optical_tx_dbm != null && `发光 ${(+f.optical_tx_dbm).toFixed(2)} dBm`) : '未接入光模块'],
    ].forEach(([v, s], k) => {
      ms[k].val.textContent = v;
      ms[k].sub.textContent = s;
    });

    tCur.style.left = `${(axis.ratio(i) * 100).toFixed(3)}%`;
    for (const ch of charts) ch.setCursor(i);
  }

  const playBtn = B(play ? '暂停回放' : '自动回放', () => act.onPlay(sIdx, n));
  function pickIdx(ni, rebuild = true, enterRep = false, fromUser = false) {
    if (fromUser && bb.play) {
      act.onStop?.();
      playBtn.textContent = '自动回放';
    }
    sIdx = Math.max(0, Math.min(n - 1, Math.round(ni)));
    slider.value = String(sIdx);
    act.onPick(frames[sIdx], enterRep);
    if (enterRep && !paused) {
      paused = true;
      liveResumeBtn.style.display = 'inline-flex';
      captureHeroBtn.disabled = true;
    }
    syncView(sIdx);
    if (rebuild) drawTbl();
  }

  slider.addEventListener('input', () => pickIdx(+slider.value, false, true, true));
  slider.addEventListener('change', () => pickIdx(+slider.value, true, true, true));
  const jumpA = (d) => {
    if (aIdx.length) {
      pickIdx(d < 0 ? [...aIdx].reverse().find((i) => i < sIdx) ?? aIdx[aIdx.length - 1] : aIdx.find((i) => i > sIdx) ?? aIdx[0], true, true, true);
    }
  };

  // Section 1: Flagship Hero + Interactive Timeline Scrubber + Current Frame Readout
  root.appendChild(
    renderCard(
      null,
      D(
        'stack',
        heroTop,
        D(
          'spread',
          D('row', curB, offB, tSlot, aSlot),
          D(
            'row',
            D(
              'bb-transport',
              playBtn,
              ...(aIdx.length ? [B('上一异常', () => jumpA(-1)), B('下一异常', () => jumpA(1))] : []),
              ...[-10, -1, 1, 10].map((d) => B(`${d > 0 ? '+' : ''}${d}帧`, () => pickIdx(sIdx + d, true, true, true)))
            ),
            liveResumeBtn
          )
        ),
        D(
          'optical-well soft-panel stack',
          D(
            'spread t-caption mono',
            S(
              't-muted',
              `回放时间窗：-${fspan(axis.span)} 至 现在（已缓存 ${fi(num(data?.buffered_frames) ?? n)} / ${fi(src === 'freeze' ? 512 : pos(data?.ring_capacity) ?? 1024)} 帧）${
                hasFrz ? ` · 最近定格 #${fid} (${fclk(frz.trigger_ts_sec)})` : ''
              }`
            ),
            S(aIdx.length ? 't-warn' : 't-ok', aIdx.length ? `窗口内捕获 ${aIdx.length} 帧异常标记` : '全程 0 异常事件')
          ),
          track,
          slider,
          D('spread hint mono', S(null, `起点 #${f0.seq} · ${fclk(f0.ts_sec)}`), S(null, `中点 #${fM.seq} · ${fclk(fM.ts_sec)}`), S(null, `最新 #${fL.seq} · ${fclk(fL.ts_sec)}`))
        ),
        D('stat-grid-5 bb-stat-grid', ...ms.map((m) => m.el))
      )
    )
  );

  // Section 2: Level-1 Flat Bento Row — Window Health Summary + Saved Snapshots & Diagnostic Exports (0 <details>)
  const wh = summarizeWindowHealth(frames);
  // Section 4: 4-Channel Interactive Trend Waveforms
  root.appendChild(
    renderCard(
      cHead('全链路多维趋势回放', rb('muted', '在波形上点击或拖动即可逐秒回溯'), subtabs([['wan', 'WAN 吞吐'], ['optical', '收光功率'], ['flow', '流表槽位']], m4, act.onM4)),
      D('grid-2', ...charts.map((c) => c.el))
    )
  );

  const healthSummaryCard = renderCard(
    cHead('硬件引擎实时健康摘要', rb(wh.errTone === 'ok' && !aIdx.length ? 'ok' : 'warn', !aIdx.length ? '未见异常标记' : '存在波动记录')),
    D(
      'grid-2',
      metricTile('硬件流表命中率', wh.hwText, wh.hwSub, wh.hwTone),
      metricTile('窗口峰值吞吐', wh.peakText, wh.peakSub, 'info'),
      metricTile('光路收光功率波动', wh.optText, wh.optSub, wh.optTone),
      metricTile('底层转发丢包与乱序', wh.errText, wh.errSub, wh.errTone)
    )
  );

  const snapshotRows = [];
  if (hasFrz) {
    snapshotRows.push(
      D(
        'soft-panel spread',
        D(
          'stack',
          { style: { gap: '2px' } },
          D('row', dot(frz.active ? 'warn' : 'ok'), h('strong', null, `已定格现场快照 #${fid} · ${fclk(frz.trigger_ts_sec)}`)),
          S('hint mono', `触发帧 #${frz.trigger_seq || '--'} · 保留前 ${preC} 帧 + 后 ${postC} 帧独立内存数据 (${fKb} KB)`)
        ),
        D(
          'row',
          src !== 'freeze' ? B('切换查看', () => act.onSrc('freeze')) : rb('info', '当前查看中'),
          B('下载 JSON', () => act.onExp('json', 'freeze', fid), 'btn-primary'),
          B('原始包 (.f4bb)', () => act.onExp('bin', 'freeze', fid))
        )
      )
    );
  } else {
    snapshotRows.push(
      D(
        'soft-panel spread',
        D(
          'stack',
          { style: { gap: '2px' } },
          D('row', dot('info'), h('strong', null, '现场定格独立快照槽位（空闲待命）')),
          S('hint', '遇到断流、延迟跳变或掉线时点击「捕获当前现场」，即可将故障前后 512 帧锁定至独立内存区防覆盖。')
        ),
        B('立即定格现场', () => act.onFreeze(false), 'btn-primary', { disabled: replay || loading })
      )
    );
  }
  snapshotRows.push(
    D(
      'soft-panel spread',
      D(
        'stack',
        { style: { gap: '2px' } },
        D('row', dot('ok'), h('strong', null, '17 分钟连续环形遥测缓冲包')),
        S('hint mono', `当前连续记录 ${fi(num(data?.buffered_frames) ?? n)} 帧 · 时间跨度 ${fspan(axis.span)} (${rKb} KB 环形内存)`)
      ),
      D('row', B('导出环形 JSON', () => act.onExp('json', 'ring', fid)), B('导出二进制 (.f4bb)', () => act.onExp('bin', 'ring', fid)))
    )
  );

  const snapshotsCard = renderCard(cHead('已保存快照与诊断包导出', rb(hasFrz ? 'ok' : 'muted', hasFrz ? `已存快照 #${fid}` : '直出诊断归档')), D('stack', ...snapshotRows));
  root.appendChild(D('dual-panel-grid grid-2', healthSummaryCard, snapshotsCard));

  // Section 3: Level-1 Flat 10-Item Real-Time Anomaly Sentinels (#23 — mobile 2-col via .sentinel-grid-10)
  root.appendChild(
    renderCard(
      cHead(
        '10 项底层异常实时监测哨兵',
        rb(aIdx.length === 0 ? 'ok' : 'warn', aIdx.length === 0 ? '当前窗口未见异常标记' : `累计触发 ${aIdx.length} 帧`),
        S('hint', '一旦发生底层异常将在时间轴高亮标记并支持一键跳转定位')
      ),
      D(
        'sentinel-grid-10 grid-4',
        ...SENTINELS.map((item, idx) => ({ item, idx }))
          .sort((a, b) => sentinelHits[b.idx].count - sentinelHits[a.idx].count)
          .map(({ item: [fullLbl, , sevTone], idx }) => {
          const hit = sentinelHits[idx];
          const triggered = hit.count > 0;
          const cellTone = triggered ? sevTone : 'ok';
          const content = [
            D('row', { style: { gap: '6px', minWidth: '0', flex: '1' } }, dot(cellTone), S('t-caption', fullLbl)),
            S(`t-micro mono ${triggered ? (sevTone === 'danger' ? 't-danger' : 't-warn') : 't-muted'}`, triggered ? `${hit.count}帧` : '正常'),
          ];
          return triggered
            ? h(
                'button',
                {
                  type: 'button',
                  class: 'soft-panel spread',
                  style: { textAlign: 'left', padding: '8px 10px' },
                  title: `点击定位至最近触发「${fullLbl}」的采样帧`,
                  onClick: () => pickIdx(hit.lastIdx, true, true, true),
                },
                ...content
              )
            : D('soft-panel spread', ...content);
        })
      )
    )
  );

  // Section 5: Level-1 Flat Key Frame Inspection Table (0 <details>!)
  const modeSlot = S();
  const drawModes = () => {
    clearEl(modeSlot);
    modeSlot.appendChild(
      subtabs(
        [
          ['cursor', '游标附近帧'],
          ['anomaly', `异常事件帧 (${aIdx.length})`],
          ['latest', '最新 30 帧'],
        ],
        curMode,
        (m) => {
          curMode = m;
          act.onMode(m);
          drawModes();
          drawTbl();
        }
      )
    );
  };
  drawModes();

  root.appendChild(
    renderCard(
      cHead(`关键帧采样明细（共 ${fi(n)} 帧）`, tCnt, modeSlot),
      D(
        'table-wrap',
        h(
          'table',
          { class: 'data-table is-scroll-table' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              ...['采样序号', '采样时间', '精度', '处理器', '可用内存', 'WAN 吞吐', '硬解 / 总连接', '流表槽', '收光功率', '诊断状态'].map((l, idx) =>
                h('th', idx === 2 || idx === 7 ? { class: 'bb-col-opt' } : idx === 9 ? { class: 'ta-right' } : null, l)
              )
            )
          ),
          tbody
        )
      )
    )
  );

  syncView(sIdx);
  drawTbl();
  return { root, pickIdx, getIdx: () => sIdx, count: n };
}

async function renderBlackboxTab(ctx) {
  const box = D('stack');
  let lSeq = 0;
  let timer = null;
  let view = null;
  let lastEv = 0;
  const initRep = ctx.store?.getState?.()?.viewMode === 'replay';
  const bb = {
    data: null,
    src: 'ring',
    fol: !initRep,
    selSeq: ctx.store?.getState?.()?.replayFrame?.seq ?? null,
    tMode: 'cursor',
    m4: null,
    play: false,
    err: '',
    loading: false,
  };
  const stop = () => {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    bb.play = false;
  };
  const cleanup = () => {
    stop();
    if (typeof window !== 'undefined') window.removeEventListener('keydown', onKey);
  };

  function onKey(ev) {
    if (box.isConnected === false) {
      cleanup();
      return;
    }
    if (/^(input|textarea|select)$/i.test(String(ev.target?.tagName || '')) || !view || view.count <= 1) return;
    if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
      ev.preventDefault();
      stop();
      view.pickIdx(view.getIdx() + (ev.key === 'ArrowLeft' ? -1 : 1) * (ev.shiftKey ? 10 : 1), true, true);
    } else if (ev.key === ' ') {
      ev.preventDefault();
      togglePlay(view.getIdx(), view.count);
    }
  }
  if (typeof window !== 'undefined') window.addEventListener('keydown', onKey);

  function togglePlay(ci, total) {
    if (bb.play) {
      stop();
      paint();
      return;
    }
    if (total <= 1) return;
    bb.play = true;
    bb.fol = false;
    let i = ci >= total - 1 ? 0 : ci;
    paint();
    timer = setInterval(() => {
      if (box.isConnected === false || !view) {
        cleanup();
        return;
      }
      i += 1;
      if (i >= view.count) {
        stop();
        paint();
        return;
      }
      view.pickIdx(i, false, true);
    }, 350);
  }

  async function doFreeze() {
    let res = null;
    try {
      res = await ctx.api.post('/api/blackbox/freeze', { reason: 'manual_freeze' }, { timeoutMs: 30000 });
      toast(ctx, `已定格当前现场快照 #${res?.freeze_id ?? 1}（触发帧 #${res?.trigger_seq ?? '--'}，含前 ${res?.pre_trigger_count ?? 0} 帧）`, 'ok');
    } catch (e) {
      toast(ctx, `捕获现场失败：${errMsg(e)}`, 'danger');
      return;
    }
    await load(false, 'freeze');
    if (bb.err) toast(ctx, `已捕获快照 #${res?.freeze_id ?? 1}，但加载快照窗口异常：${bb.err}`, 'warn', 4500);
  }

  function onFreeze(hasEx) {
    if (ctx.api?.isReplayMode?.()) {
      toast(ctx, '当前处于历史回放只读模式，请先恢复实时跟随', 'warn');
      return;
    }
    if (!hasEx || typeof ctx.store?.openModal !== 'function') {
      doFreeze();
      return;
    }
    ctx.store.openModal(
      '覆盖现有现场快照',
      h('p', null, '继续捕获将使用当前最新现场替换内存中已保存的定格快照，确认继续吗？'),
      D('row', B('取消', () => ctx.store.closeModal()), B('确认捕获新现场', () => { ctx.store.closeModal(); doFreeze(); }, 'btn-primary'))
    );
  }

  async function onExp(fmt, src, fid) {
    const frz = src === 'freeze';
    const isJ = fmt === 'json';
    const url = `/api/blackbox/export?source=${frz ? 'freeze' : 'ring'}${isJ ? '&format=json' : ''}`;
    try {
      const res = await ctx.api.get(url, isJ ? { timeoutMs: 30000 } : { raw: true, timeoutMs: 30000 });
      const blob = new Blob([isJ ? (typeof res === 'string' ? res : JSON.stringify(res, null, 2)) : res], {
        type: isJ ? 'application/json;charset=utf-8' : 'application/octet-stream',
      });
      downloadBlob(blob, `ferroos-blackbox-${frz ? `snapshot-${fid || 1}-` : ''}${exportStamp()}.${isJ ? 'json' : 'f4bb'}`);
      toast(ctx, `已导出${frz ? '现场定格快照' : '17分钟诊断包'} (${fmtBytes(blob.size)})`, 'ok');
    } catch (e) {
      toast(ctx, `导出诊断包失败：${errMsg(e)}`, 'danger');
    }
  }

  function paint() {
    clearEl(box);
    const built = buildBlackbox(ctx, bb, {
      onReload: (n) => load(n, bb.src),
      onSrc: (ns) => {
        if (ns === bb.src) return;
        stop();
        bb.src = ns;
        bb.fol = ns === 'ring' && !ctx.api?.isReplayMode?.();
        bb.selSeq = null;
        load(false, ns);
      },
      onFreeze,
      onExp,
      onPick: (f, rep) => {
        if (!f) return;
        bb.selSeq = f.seq;
        if (rep) {
          bb.fol = false;
          ctx.store?.enterReplay?.(f);
        }
      },
      onLive: () => {
        stop();
        bb.fol = true;
        bb.src = 'ring';
        bb.selSeq = null;
        ctx.store?.exitReplay?.();
        toast(ctx, '已恢复实时跟随', 'ok', 2000);
        load(false, 'ring');
      },
      onPlay: togglePlay,
      onStop: stop,
      onM4: (m) => {
        bb.m4 = m;
        paint();
      },
      onMode: (m) => {
        bb.tMode = m;
      },
    });
    view = built?.root ? built : null;
    box.appendChild(built?.root ? built.root : built);
  }

  async function load(notify = false, tgt = bb.src) {
    const seq = ++lSeq;
    bb.loading = true;
    if (bb.data) paint();
    const url =
      tgt === 'freeze'
        ? '/api/blackbox/frames?source=freeze&limit=512'
        : tgt === 'ring'
          ? '/api/blackbox/frames?source=ring&limit=1024'
          : '/api/blackbox/frames?limit=1024';
    try {
      const data = await ctx.api.get(url);
      if (seq !== lSeq) return;
      bb.src = data?.source === 'freeze' ? 'freeze' : data?.source === 'ring' ? 'ring' : tgt === 'freeze' ? 'freeze' : 'ring';
      if (tgt === 'auto' && bb.src === 'freeze') bb.fol = false;
      bb.data = data || {};
      bb.err = '';
      const fs = arr(data?.frames);
      if (bb.src === 'ring' && fs.length && ctx.store?.setState) ctx.store.setState({ blackboxFrames: fs });
      if (bb.fol && fs.length) bb.selSeq = fs[fs.length - 1].seq;
      if (notify) toast(ctx, '黑盒子帧数据已同步', 'info', 1800);
    } catch (e) {
      if (seq !== lSeq) return;
      bb.err = errMsg(e);
      if (notify) toast(ctx, `读取失败：${bb.err}`, 'danger');
    } finally {
      if (seq === lSeq) {
        bb.loading = false;
        paint();
      }
    }
  }

  await load(false, 'auto');
  const unsubRoute = subRoute(
    ctx,
    box,
    'blackbox',
    (st, ch) => {
      if (ch.includes('viewMode') && st.viewMode === 'live' && (!bb.fol || bb.src === 'freeze')) {
        stop();
        bb.fol = true;
        if (bb.src === 'freeze') {
          bb.src = 'ring';
          bb.selSeq = null;
          load(false, 'ring');
          return;
        }
        const f = arr(bb.data?.frames);
        if (f.length) bb.selSeq = f[f.length - 1].seq;
        paint();
        return;
      }
      if (ch.includes('recentEvents') && bb.src === 'ring' && bb.data && !bb.play) {
        const nf = arr(st.recentEvents)[0]?.frame;
        if (!nf || nf.seq == null || +nf.seq === lastEv) return;
        lastEv = +nf.seq;
        const cur = arr(bb.data.frames);
        const last = cur.length ? +(cur[cur.length - 1].seq || 0) : 0;
        const next = +nf.seq < last ? [nf] : +nf.seq > last ? (cur.length >= 1024 ? [...cur.slice(cur.length - 1023), nf] : [...cur, nf]) : null;
        if (!next) return;
        bb.data = { ...bb.data, buffered_frames: Math.min(1024, Math.max(next.length, +(bb.data.buffered_frames || 0) + 1)), frames: next };
        if (bb.fol) {
          bb.selSeq = nf.seq;
          paint();
        }
      }
    },
    cleanup
  );
  box._cleanup = () => {
    unsubRoute();
    cleanup();
  };

  return box;
}

export async function renderView(ctx, sub) {
  const host = D('stack lab-bench');
  host._handlesSse = true;
  host._cleanup = () => {
    for (const ch of host.children || []) ch?._cleanup?.();
  };
  try {
    host.appendChild(sub === 'blackbox' ? await renderBlackboxTab(ctx) : await renderHwDiagTab(ctx));
  } catch (e) {
    host.appendChild(renderAlert('danger', '硬件诊断视图加载失败', errMsg(e)));
  }
  return host;
}
