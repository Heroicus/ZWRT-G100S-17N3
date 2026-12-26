// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Smart QoS Dual-Panel Workbench & Brand App Control

import { readout } from '../../lib/readout.js';
import {
  h, clearEl, createAutoRefresh, preserveUiState, fmtBytes, fmtBitRate, fmtTimestamp,
  renderAlert, renderBadge, renderButton, renderCard, renderDataTable,
  renderField, renderSelect, renderStatTile, renderSwitchRow, renderTabs,
} from '../../lib/ui-kit.js';
import { renderOverviewAppIcon } from '../overview/brands.js';

const QUEUE_META = [
  ['Q0', '控制与语音', '控制/语音', 'DNS / 语音通话 / 握手信令', 0, 'var(--accent)'],
  ['Q1', '实时对战与游戏', '竞技游戏', '联机对战 / 实时交互', 64, 'var(--accent-hi)'],
  ['Q2', '社交与交互', '社交交互', '即时通讯 / 网页浏览', 48, 'var(--cyan)'],
  ['Q3', '视频会议与直播', '视频会议', '实时音视频 / 互动直播', 32, 'var(--chart-down)'],
  ['Q4', '默认均衡流量', '默认均衡', '综合网页与常规业务', 24, 'var(--chart-down)'],
  ['Q5', '影音流媒体', '影音流媒', '超清长视频 / 短视频', 16, 'var(--chart-up)'],
  ['Q6', '高速下载', '高速下载', '云盘同步 / 大文件传输', 8, 'var(--warn)'],
  ['Q7', '后台与 P2P', '后台传输', 'P2P 传输 / 后台更新', 4, 'var(--muted)'],
].map(([code, label, shortLabel, desc, defaultWeight, bar], id) => ({ id, code, label, shortLabel, desc, defaultWeight, bar }));

const CAT_NAMES = [
  '其他流量', '游戏对战', '实时通话', '直播互动', '影音流媒', '社交通讯',
  '网页资讯', '办公协作', '云盘同步', '高速下载', '加密隧道', 'P2P 传输', '系统控制',
];

const FEATURED_BRAND_APPS = [
  { shortName: '微信', category: '社交通讯', catId: 5, queue: 2, appId: 0, hint: '语音通话与消息优先' },
  { shortName: '抖音', category: '影音流媒', catId: 4, queue: 5, appId: 0, hint: '短视频突发带宽整形' },
  { shortName: '小红书', category: '社交通讯', catId: 5, queue: 2, appId: 0, hint: '图文与高清视频流' },
  { shortName: '哔哩哔哩', category: '影音流媒', catId: 4, queue: 5, appId: 0, hint: '4K 弹幕视频平滑缓冲' },
  { shortName: '拼多多', category: '网页资讯', catId: 6, queue: 4, appId: 0, hint: '电商浏览与后台限制' },
  { shortName: '淘宝', category: '网页资讯', catId: 6, queue: 4, appId: 0, hint: '商品图片与直播流' },
  { shortName: 'Apple TV+', category: '影音流媒', catId: 4, queue: 3, appId: 0, hint: '高码率杜比视界媒体流' },
  { shortName: 'Steam', category: '游戏对战', catId: 1, queue: 1, appId: 0, hint: '联机对战与下载分级' },
];

const QOS_SCENARIOS = [
  ['smart', '均衡日常', '应用自动识别与 8 队列均衡调度，兼顾交互响应与满速吞吐', 1, 0, 'bbr', 'auto', 1, 'auto'],
  ['gaming', '竞技游戏', '延迟自适应调速与低延迟无线空口队列，优先转发联机对战包', 1, 1, 'bbr', 'gaming', 1, 'on'],
  ['streaming', '观影直播', '平稳保障 4K 影音与互动直播带宽，降低卡顿与缓冲抖动', 1, 0, 'bbr', 'auto', 1, 'auto'],
  ['download', '满速下载', '吞吐优先无线调度，充分释放大文件与云盘高速下载带宽', 1, 0, 'bbr', 'throughput', 0, 'auto'],
  ['off', '关闭流控', '停用智能队列整形与主动限速，不执行 SQM 队列整形', 0, 0, 'bbr', 'auto', 0, 'off'],
].map(([id, label, desc, en, ar, tcp_cc, aql_mode, sq0, ecn]) => ({
  id, label, desc, enabled: Boolean(en), autorate: Boolean(ar), tcp_cc, aql_mode, strict_q0: Boolean(sq0), ecn,
}));

const AQL_OPTS = [['gaming', '电竞低延迟'], ['auto', '均衡自适应'], ['throughput', '极限吞吐']];
const ECN_OPTS = [['auto', '自动协商'], ['on', '始终开启'], ['off', '关闭']];
const LIMIT_PRESETS = [0, 10, 50, 100, 200];
const SEG_COLORS = ['var(--blue)', 'var(--chart-up)', '#0284c7', '#f59e0b', '#64748b'];
const ACT_BTN_STYLE = { minHeight: '30px', padding: '0 12px' };

const clean = (v) => String(v ?? '').replace(/[\t\r\n]+/g, ' ').trim();
const cardHead = (title, badge, right) => h('div', { class: 'spread' },
  h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, title), badge),
  right
);
const symTabs = (items, activeId, onChange) => {
  const bar = renderTabs(items, activeId, onChange);
  bar.className = 'subtabs sym-subtabs';
  return bar;
};
const showErr = (el, title, err, retry) => {
  clearEl(el);
  el.appendChild(renderAlert('danger', title, String(err?.message || err)));
  el.appendChild(h('div', { class: 'row' }, renderButton('重试', 'btn-sm btn-primary', retry)));
};

function fmtCount(val) {
  const n = Math.max(0, Math.round(Number(val || 0)));
  if (n >= 1e8) return `${(n / 1e8).toFixed(2)} 亿`;
  if (n >= 1e4) return `${(n / 1e4).toFixed(1)} 万`;
  return n.toLocaleString('en-US');
}

function normAql(raw) {
  const v = String(raw || '').trim().toLowerCase();
  return (v === 'gaming' || v === 'lowlat') ? 'gaming' : v === 'throughput' ? 'throughput' : 'auto';
}
const aqlText = (m) => (AQL_OPTS.find(([k]) => k === normAql(m))?.[1] || '均衡自适应').replace(/\s*\([^)]+\)/, '');
const normEcn = (v) => (v === true || v === 1 || v === '1' || v === 'on') ? 'on' : (v === false || v === 0 || v === '0' || v === 'off') ? 'off' : 'auto';

function detectScenario(d) {
  const p = String(d?.profile || '').trim().toLowerCase();
  if (d?.enabled === false || p === 'off' || p === 'disabled') return 'off';
  if (p === 'gaming' || p === 'lowlat') return 'gaming';
  if (p === 'streaming') return 'streaming';
  if (p === 'download' || p === 'throughput') return 'download';
  return 'smart';
}

function readBwMbps(d) {
  const toM = (v) => (v != null && Number(v) > 0 && Number.isFinite(Number(v))) ? Math.round((Number(v) / 1e6) * 10) / 10 : 0;
  return { upMbps: toM(d?.upload_bit_s), downMbps: toM(d?.download_bit_s) };
}

function parseAppLabel(rawName, catId, explicitName) {
  const txt = clean(rawName), exp = clean(explicitName);
  const fb = CAT_NAMES[Number(catId || 0)] || '其他流量';
  if (!txt) return { category: fb, shortName: exp || fb };
  const sep = txt.includes(' · ') ? ' · ' : (txt.includes('·') ? '·' : '');
  if (sep) {
    const i = txt.indexOf(sep);
    return { category: txt.slice(0, i).trim() || fb, shortName: exp || txt.slice(i + sep.length).trim() || txt };
  }
  return { category: fb, shortName: exp || txt };
}

function aggregateLiveApps(sqmLive, fallbackApps = []) {
  const active = Array.isArray(sqmLive?.active_apps) ? sqmLive.active_apps : [];
  const hitsArr = Array.isArray(sqmLive?.app_hits) ? sqmLive.app_hits : [];
  const map = new Map();

  const ingest = (it, rich) => {
    const cid = Number(it?.cat_id || 0);
    const { category, shortName } = parseAppLabel(it?.name, cid, it?.app_name);
    if (!shortName) return;
    const appId = Number(it?.app_id || 0) || 0;
    const key = appId > 0 ? `id:${appId}` : `n:${shortName.toLowerCase()}`;
    const q = Math.max(0, Math.min(7, Number(it?.queue ?? 4)));
    const hits = Math.max(0, Number(it?.hits || 0));
    const bytes = Math.max(0, Number(it?.bytes || 0));
    const liveBps = Math.max(0, Number(it?.live_bps || 0));
    const devs = Array.isArray(it?.devices)
      ? it.devices.filter((d) => d && clean(d.name || d.hostname || d.ip || d.mac)).map((d) => ({
        name: clean(d.name || d.hostname || d.ip || d.mac),
        ip: clean(d.ip),
        mac: clean(d.mac).toUpperCase(),
        bytes: Math.max(0, Number(d.bytes || 0)),
        hits: Math.max(0, Number(d.hits || 0)),
        liveBps: Math.max(0, Number(d.live_bps || 0)),
      }))
      : [];

    if (!map.has(key)) {
      map.set(key, {
        key, shortName, fullName: clean(it?.name) || shortName, category, catId: cid, appId,
        hits: 0, bytes: 0, liveBps: 0, queue: q, qScore: new Array(8).fill(0),
        devices: [], deviceCount: 0, primaryDevice: '',
      });
    }
    const e = map.get(key);
    e.hits += hits;
    e.bytes += bytes;
    e.liveBps += liveBps;
    e.qScore[q] += Math.max(1, bytes || hits);
    if (!e.catId && cid) e.catId = cid;
    if (!e.appId && appId) e.appId = appId;
    if (rich && devs.length > e.devices.length) {
      e.devices = devs;
      e.deviceCount = it?.device_count != null ? Math.max(0, Number(it.device_count)) : devs.length;
      e.primaryDevice = clean(it?.primary_device || devs[0]?.name);
    }
  };

  for (const it of active) ingest(it, true);
  if (!map.size) for (const it of hitsArr) ingest(it, false);
  if (!map.size && Array.isArray(fallbackApps)) {
    for (const a of fallbackApps) {
      const m = String(a?.queue || 'Q4').match(/[0-7]/);
      ingest({ app_id: Number(a?.app_id || 0) || 0, name: a?.name || a?.app_id, category: a?.category, queue: m ? Number(m[0]) : 4, hits: a?.flows || a?.hits, bytes: a?.bytes }, false);
    }
  }
  for (const e of map.values()) {
    let bestQ = e.queue, best = -1;
    for (let i = 0; i < 8; i++) if (e.qScore[i] > best) { best = e.qScore[i]; bestQ = i; }
    e.queue = bestQ;
  }
  return Array.from(map.values()).sort((a, b) => (b.bytes - a.bytes) || (b.liveBps - a.liveBps) || (b.hits - a.hits) || a.shortName.localeCompare(b.shortName, 'zh-CN'));
}

function parseReason(reason) {
  const t = clean(reason);
  const m = t.match(/queue:(Q[0-7])(?:\s*\|\s*(.*))?$/i) || t.match(/队列:(Q[0-7])(?:\s*·\s*(.*))?$/);
  if (m) return { queue: m[1].toUpperCase(), note: (m[2] || '').trim() };
  return { queue: '', note: (t === 'operator_false_positive_override' || t === 'uci_app_limit') ? '' : t };
}
function resolveOvQueue(ov) {
  const q = clean(ov?.queue).toUpperCase();
  return /^Q[0-7]$/.test(q) ? q : parseReason(ov?.reason).queue;
}
function fmtReason(action, q, note) {
  const n = clean(note);
  if (action === 'rate_limit' && q) return n ? `队列:${q} · ${n}` : `队列:${q}`;
  return n || (action === 'block' ? '手动阻断应用流量' : '手动纠偏放行');
}

function resolveStrictInfo(data) {
  const live = data?.sqm_live || {};
  const liveCfg = live.config || {};
  const profile = String(data?.profile || liveCfg.profile || '').trim().toLowerCase();
  if (profile === 'balanced') {
    return { hasMask: true, effectiveMask: 0 };
  }
  const hasLiveCfgMask = liveCfg.strict_mask != null && liveCfg.strict_mask !== '';
  const hasLiveMask = live.strict_mask != null && live.strict_mask !== '';
  const hasDataMask = data?.strict_mask != null && data?.strict_mask !== '';
  const raw = hasLiveCfgMask
    ? liveCfg.strict_mask
    : (hasLiveMask ? live.strict_mask : (hasDataMask ? data.strict_mask : null));
  const parsed = raw !== null ? Number(raw) : NaN;
  const hasMask = raw !== null && Number.isFinite(parsed);
  const rawMask = hasMask ? (Math.trunc(parsed) & 0xff) : 0;
  const strictQ0 = liveCfg.strict_q0 != null
    ? Boolean(liveCfg.strict_q0)
    : (live.strict_q0 != null
      ? Boolean(live.strict_q0)
      : (data?.strict_q0 === true || data?.strict_q0 === 1 || data?.strict_q0 === '1'));
  const effectiveMask = rawMask !== 0 ? rawMask : (strictQ0 ? 1 : 0);
  return { hasMask, effectiveMask };
}

function buildQueues(data) {
  const live = data?.sqm_live || {};
  const lqArr = Array.isArray(live.queues) ? live.queues : [];
  const cqArr = Array.isArray(data?.queues) ? data.queues : [];
  const ww = Array.isArray(data?.wan_weights) ? data.wan_weights : [];
  const { hasMask, effectiveMask } = resolveStrictInfo(data);
  const qosAvail = live.qos_available !== false && live.available !== false && lqArr.length > 0;
  const queues = QUEUE_META.map((m) => {
    const cq = cqArr.find((q) => Number(q.id) === m.id) || {};
    const lq = lqArr.find((q) => Number(q.id) === m.id) || {};
    const cfgWeight = ww[m.id] != null ? Number(ww[m.id]) : (cq.weight != null ? Number(cq.weight) : m.defaultWeight);
    const isSp = ((effectiveMask & (1 << m.id)) !== 0) || (!hasMask && cq.mode === 'strict_priority');
    return {
      ...m, isSp, cfgWeight,
      weight: lq.weight != null ? Number(lq.weight) : cfgWeight,
      flows: Math.max(0, Number(lq.flows || 0)),
      pkts: Math.max(0, Number(lq.pkts || 0)),
      bytes: Math.max(0, Number(lq.bytes || 0)),
    };
  });
  return {
    queues, qosAvail,
    totalFlows: queues.reduce((s, q) => s + q.flows, 0),
    totalPkts: queues.reduce((s, q) => s + q.pkts, 0),
    totalBytes: queues.reduce((s, q) => s + q.bytes, 0),
  };
}

function renderQueueSpectrum(queues, totalFlows, totalBytes, selection) {
  const detail = h('div', { class: 'npu-spec-detail spread t-caption t-muted' });
  let activeIdx = queues.findIndex((q) => q.bytes > 0 || q.flows > 0);
  if (selection.idx != null) activeIdx = selection.idx;
  if (activeIdx < 0) activeIdx = 0;
  const cols = [];

  const paintDetail = (idx) => {
    const q = queues[idx] || queues[0];
    if (!q) return;
    cols.forEach((c, i) => { c.setAttribute('aria-pressed', String(i === idx)); c.className = i === idx ? 'npu-ch is-active' : 'npu-ch'; });
    clearEl(detail);
    detail.appendChild(h('div', { class: 'row' },
      renderBadge(q.isSp ? 'info' : 'muted', `${q.code} · ${q.label}`),
      h('span', { class: 'hint' }, q.desc)));
    detail.appendChild(h('div', { class: 'row mono t-micro' },
      h('span', null, `流 ${fmtCount(q.flows)}`),
      h('span', null, `流量 ${fmtBytes(q.bytes)}`),
      h('span', null, `包 ${fmtCount(q.pkts)}`),
      h('span', null, q.isSp ? '优先级：最高' : `权重：${q.cfgWeight}`)));
  };

  const pcts = queues.map((q) => (totalBytes > 0 ? (q.bytes / totalBytes) * 100 : (totalFlows > 0 ? (q.flows / totalFlows) * 100 : 0)));
  const maxPct = Math.max(25, ...pcts);
  const grid = h('div', { class: 'npu-spec-grid' }, ...queues.map((q, idx) => {
    const pct = pcts[idx];
    const fill = pct > 0 ? Math.max(8, Math.min(100, Math.round((pct / maxPct) * 100))) : 0;
    const col = h('button', {
      type: 'button',
      class: 'npu-ch',
      title: `${q.code} ${q.label} · ${q.desc}`,
      onClick: () => { selection.idx = idx; paintDetail(idx); },
    },
    h('div', { class: 'npu-ch-top' },
      h('span', { class: 'npu-ch-code mono t-micro' }, q.code),
      renderBadge(q.isSp ? 'info' : 'muted', q.isSp ? 'SP 优先' : `W${q.weight}`)),
    h('div', { class: 'npu-ch-meter', style: { '--fill': `${fill.toFixed(1)}%`, '--bar': q.bar } },
      h('i', { class: 'npu-ch-fill' })),
    h('div', { class: 'npu-ch-meta' },
      h('span', { class: 'mono t-caption npu-ch-pct' }, `${pct.toFixed(1)}%`),
      h('span', { class: 't-micro t-muted npu-ch-lbl' }, q.shortLabel),
      h('span', { class: 'mono t-micro t-muted npu-ch-stat' }, q.bytes > 0 ? fmtBytes(q.bytes) : `${fmtCount(q.flows)}流`)));
    cols.push(col);
    return col;
  }));

  paintDetail(activeIdx);
  return h('div', { class: 'npu-spec stack' }, grid, detail);
}

// ── View 1: 智能流控与低延迟 (双面板左右紧凑并行 + 8 队列实时频谱) ─────────

function lowlatDetails(ctx, readOnly) {
  const uint = (n, unit = '') => Number.isSafeInteger(n) && n >= 0 ? `${n}${unit}` : '未采集';
  const isolated = value => value === true ? '已隔离' : value === false ? '未隔离' : '未采集';
  const mode = key => AQL_OPTS.find(([id]) => id === key)?.[1] || '未采集';
  return readout(ctx, '低延迟运行快照', async () => {
    if (readOnly) return h('p', { class: 'hint' }, '回放中不读取当前设备配置');
    const data = await ctx.api.get('/api/traffic/lowlat', { timeoutMs: 15000 });
    const live = data?.lowlat_live;
    if (data?.ok === false || live?.ok === false) throw new Error();
    if (!live || typeof live.running !== 'boolean') return h('p', { class: 'hint' }, '未采集低延迟运行数据');
    // The supervisor reports fallback values when stopped; fixed AQL modes do not track game flows.
    if (!live.running) return h('p', { class: 'hint' }, '低延迟服务未运行，未采集运行读数');
    const fields = [
      ['低延迟服务', '运行中'],
      ['AQL 策略', mode(live.aql_mode)],
      ['当前空口档位', mode(live.aql_effective)],
    ];
    if (live.aql_mode === 'auto') fields.push(
      ['活跃游戏流', uint(live.active_game_flows)],
      ['进入 / 退出低延迟', `${uint(live.hysteresis_enter_sec, ' s')} / ${uint(live.hysteresis_exit_sec, ' s')}`],
    );
    fields.push(
      ['CPU / IRQ 隔离', `${isolated(live.cpu_isolated)} / ${isolated(live.irq_isolated)}`],
      ['MLO 自愈计数', uint(live.mlo_heals)],
      ['状态更新时间', Number.isSafeInteger(live.updated_at) && live.updated_at > 0 ? fmtTimestamp(live.updated_at) : '未采集'],
    );
    return h('dl', { class: 'kv-list' }, ...fields.flatMap(([key, value]) =>
      [h('dt', null, key), h('dd', { class: 'mono' }, value)]));
  });
}

async function renderQosView(ctx, reload, readOnly = false) {
  const data = await ctx.api.get('/api/traffic/qos');
  const sqmLive = data?.sqm_live || {};
  const ar = sqmLive.autorate || {};
  const liveCfg = sqmLive.config || {};
  const { upMbps, downMbps } = readBwMbps(data);
  const qStats = buildQueues(data);
  const legacyBalanced = String(data?.profile || '').trim().toLowerCase() === 'balanced' && data?.enabled !== false;

  const init = {
    scenario: detectScenario(data),
    enabled: Boolean(data?.enabled),
    autorate: Boolean(data?.autorate),
    upMbps, downMbps,
    tcp_cc: clean(data?.tcp_cc) || 'bbr',
    aql_mode: normAql(data?.aql_mode),
    strict_q0: (resolveStrictInfo(data).effectiveMask & 1) !== 0,
    ecn: normEcn(data?.ecn ?? liveCfg.ecn),
  };
  let scId = init.scenario;
  let busy = false;

  const availCc = Array.isArray(data?.available_tcp_cc) && data.available_tcp_cc.length ? [...data.available_tcp_cc] : ['bbr', 'cubic', 'reno'];
  if (!availCc.includes(init.tcp_cc)) availCc.unshift(init.tcp_cc);

  const enChk = h('input', { type: 'checkbox', checked: init.enabled, disabled: readOnly });
  const arChk = h('input', { type: 'checkbox', checked: init.autorate, disabled: readOnly });
  const sq0Chk = h('input', { type: 'checkbox', checked: init.strict_q0, disabled: readOnly });
  const dnIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 10000, step: 'any', placeholder: '0 不限速', value: String(init.downMbps), disabled: readOnly });
  const upIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 10000, step: 'any', placeholder: '0 不限速', value: String(init.upMbps), disabled: readOnly });
  const ccSel = renderSelect(availCc.map((c) => [c, c.toUpperCase()]), init.tcp_cc, { disabled: readOnly });
  let curAql = init.aql_mode;
  const aqlBtns = new Map();
  const aqlSeg = h('div', { class: 'subtabs sym-subtabs aql-seg', role: 'group', 'aria-label': '无线空口队列模式' }, ...AQL_OPTS.map(([k, lbl]) => {
    const b = h('button', {
      type: 'button', class: `subtab${k === curAql ? ' active' : ''}`, disabled: readOnly,
      onClick: () => { curAql = k; sync(); },
    }, lbl);
    aqlBtns.set(k, b);
    return b;
  }));
  const ecnSel = renderSelect(ECN_OPTS, init.ecn, { disabled: readOnly });

  const dirtyBadge = renderBadge('info', '有未保存的更改');
  const advMeta = h('span', { class: 'hint mono' });
  const scDesc = h('div', { class: 'hint' });
  const scBtns = new Map();
  const saveBtn = renderButton('保存并应用', 'btn-sm btn-primary', () => submit(), { disabled: readOnly });
  const resetBtn = renderButton('放弃修改', 'btn-sm btn-ghost', () => reset(), { disabled: readOnly });

  const isDirty = () => (
    scId !== init.scenario || enChk.checked !== init.enabled || arChk.checked !== init.autorate
    || Number(upIn.value || 0) !== init.upMbps || Number(dnIn.value || 0) !== init.downMbps
    || ccSel.value !== init.tcp_cc || curAql !== init.aql_mode
    || sq0Chk.checked !== init.strict_q0 || ecnSel.value !== init.ecn
  );

  function sync() {
    const sc = QOS_SCENARIOS.find((s) => s.id === scId) || QOS_SCENARIOS[0];
    scDesc.textContent = sc.desc;
    for (const [id, b] of scBtns) {
      b.className = `scenario-pill ${id === scId ? 'active' : ''}`.trim();
      b.setAttribute('aria-pressed', id === scId ? 'true' : 'false');
    }
    for (const [k, b] of aqlBtns) {
      b.className = `subtab${k === curAql ? ' active' : ''}`;
      b.setAttribute('aria-pressed', k === curAql ? 'true' : 'false');
    }
    advMeta.textContent = `${ccSel.value.toUpperCase()} · 空口 ${aqlText(curAql)} · ${sq0Chk.checked ? 'Q0 优先' : 'Q0 均衡'}`;
    const d = isDirty();
    dirtyBadge.style.display = d ? 'inline-flex' : 'none';
    resetBtn.style.display = d && !readOnly ? 'inline-flex' : 'none';
  }

  function reset() {
    scId = init.scenario; enChk.checked = init.enabled; arChk.checked = init.autorate;
    upIn.value = String(init.upMbps); dnIn.value = String(init.downMbps);
    ccSel.value = init.tcp_cc; curAql = init.aql_mode; sq0Chk.checked = init.strict_q0; ecnSel.value = init.ecn;
    sync();
  }

  async function submit() {
    if (busy || readOnly) return;
    const up = Number(upIn.value === '' ? 0 : upIn.value);
    const dn = Number(dnIn.value === '' ? 0 : dnIn.value);
    if (!Number.isFinite(up) || up < 0 || up > 10000 || !Number.isFinite(dn) || dn < 0 || dn > 10000) {
      return ctx.store.toast('带宽请填写 0 ~ 10000 之间的数值（0 表示不限速）', 'warn');
    }
    const profile = enChk.checked ? (scId === 'off' ? 'smart' : scId) : 'off';
    busy = true;
    saveBtn.disabled = true;
    for (const b of scBtns.values()) b.disabled = true;
    for (const b of aqlBtns.values()) b.disabled = true;
    try {
      const res = await ctx.api.post('/api/traffic/qos', {
        enabled: enChk.checked, profile,
        upload_bit_s: Math.round(up * 1e6), download_bit_s: Math.round(dn * 1e6),
        autorate: enChk.checked ? arChk.checked : false,
        tcp_cc: ccSel.value, aql_mode: normAql(curAql),
        strict_q0: sq0Chk.checked, ecn: ecnSel.value,
      }, { timeoutMs: 25000 });
      const ok = res?.applied_live !== false && res?.receipt?.top_status !== 'Degraded';
      ctx.store.toast(ok ? '流控与低延迟参数已保存并生效' : '配置已保存，硬件队列同步进行中', ok ? 'ok' : 'warn');
      await reload();
    } catch (err) {
      ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
      busy = false;
      saveBtn.disabled = readOnly;
      for (const b of scBtns.values()) b.disabled = readOnly;
      for (const b of aqlBtns.values()) b.disabled = readOnly;
    }
  }

  for (const el of [enChk, arChk, sq0Chk, upIn, dnIn, ccSel, ecnSel]) {
    el.addEventListener('change', () => {
      if (el === enChk) scId = enChk.checked ? (scId === 'off' ? 'smart' : scId) : 'off';
      sync();
    });
    if (el === upIn || el === dnIn) el.addEventListener('input', sync);
  }
  for (const sc of QOS_SCENARIOS) {
    scBtns.set(sc.id, h('button', {
      type: 'button', class: 'scenario-pill', disabled: readOnly,
      onClick: () => {
        scId = sc.id; enChk.checked = sc.enabled; arChk.checked = sc.autorate;
        if (availCc.includes(sc.tcp_cc)) ccSel.value = sc.tcp_cc;
        curAql = sc.aql_mode; sq0Chk.checked = sc.strict_q0; ecnSel.value = sc.ecn;
        sync();
      },
    }, sc.label));
  }
  sync();

  const curSc = QOS_SCENARIOS.find((s) => s.id === init.scenario) || QOS_SCENARIOS[0];
  const effU = Number(liveCfg.effective_upload || 0) > 0 ? Math.round(Number(liveCfg.effective_upload) / 100) / 10 : 0;
  const effD = Number(liveCfg.effective_download || 0) > 0 ? Math.round(Number(liveCfg.effective_download) / 100) / 10 : 0;
  const bwVal = !init.enabled ? '已关闭' : (init.upMbps || init.downMbps) ? `↓${init.downMbps || '不限'}M / ↑${init.upMbps || '不限'}M` : '智能分级 · 不限速';
  const bwSub = !init.enabled ? '不执行 SQM 队列整形' : (effU || effD) ? `${curSc.label} · 实效 ↓${effD || '不限'}M / ↑${effU || '不限'}M` : `${curSc.label} · ${qStats.qosAvail ? '已收到队列统计' : '等待队列统计'}`;

  const standby = !init.enabled ? '流控未开启' : (!init.upMbps && !init.downMbps) ? '填写上下行带宽基线后生效' : Array.isArray(data?.autorate_reflectors) && data.autorate_reflectors.length ? `探测节点 ${data.autorate_reflectors.join(' / ')}` : '等待探测数据';
  const statusPill = h('span', { class: `badge badge-${init.enabled ? (qStats.qosAvail ? 'ok' : 'info') : 'muted'}` },
    h('span', { class: `status-dot ${init.enabled ? (qStats.qosAvail ? 'is-ok' : 'is-info') : ''}`.trim() }),
    init.enabled ? (qStats.qosAvail ? '硬件协同生效' : '已启用') : '已关闭'
  );
  const arHint = '实时跟踪链路延迟，拥塞时自动微调带宽上限';

  let qSeq = 0;
  const selection = { idx: null };
  const rttTile = h('div', { class: 'traffic-reading' });
  const queueTile = h('div', { class: 'traffic-reading' });
  const paintReadings = (stats, live) => {
    const measured = Number(live?.rtt_ms) > 0;
    const delta = live?.delta_ms;
    const base = live?.base_ms;
    clearEl(rttTile);
    clearEl(queueTile);
    rttTile.appendChild(renderStatTile('实时链路延迟', measured ? Number(live.rtt_ms).toFixed(1) + ' ms' : live?.running ? '探测中' : init.autorate ? '待机中' : '未开启',
      measured ? `基准 ${base ?? '—'} ms · 偏差 ${delta ?? '—'} ms` : init.autorate ? standby : '开启后自动抑制满载缓冲膨胀',
      measured && delta != null ? (Number(delta) > 25 ? 'warn' : 'ok') : 'neutral'));
    queueTile.appendChild(renderStatTile('拥塞与空口调度', `${init.tcp_cc.toUpperCase()} · ${aqlText(init.aql_mode)}`,
      stats.qosAvail ? `8 队列 ${fmtCount(stats.totalFlows)} 活跃流 · ${fmtBytes(stats.totalBytes)}` : '等待活跃流量进入队列',
      stats.qosAvail ? 'info' : 'neutral'));
  };
  paintReadings(qStats, ar);
  const qBody = h('div', { class: 'stack' }, renderQueueSpectrum(qStats.queues, qStats.totalFlows, qStats.totalBytes, selection));
  const qBadge = renderBadge(qStats.qosAvail ? 'ok' : 'muted', qStats.qosAvail ? '实时硬件计数' : '等待流量采样', qStats.qosAvail);
  const qMetaRight = h('span', { class: 'mono t-caption t-muted' }, `活跃流 ${fmtCount(qStats.totalFlows)} · 累计 ${fmtBytes(qStats.totalBytes)}`);
  const qFoot = h('div', null);
  const rttMeterHost = h('div', null);
  const weightSummaryHost = h('div', { class: 'flat-metrics-4' });

  const paintWeightSummary = (queues) => {
    clearEl(weightSummaryHost);
    for (const q of queues) {
      weightSummaryHost.appendChild(h('div', { class: 'metric-cell', style: { padding: '7px 9px' } },
        h('div', { class: 'spread' },
          h('span', { class: 'mono t-micro t-muted' }, `${q.code} ${q.shortLabel}`),
          h('b', { class: 'mono t-caption' }, q.isSp ? 'SP 优先' : `权重 ${q.cfgWeight}`))
      ));
    }
  };
  paintWeightSummary(qStats.queues);

  const paintRttMeter = (curAr) => {
    clearEl(rttMeterHost);
    const liveRtt = curAr?.rtt_ms != null && Number(curAr.rtt_ms) > 0 ? Number(curAr.rtt_ms) : null;
    const baseMs = curAr?.base_ms;
    const deltaMs = curAr?.delta_ms;
    const jitterPct = liveRtt != null && deltaMs != null ? Math.min(100, Math.max(0, (deltaMs / 40) * 100)) : 0;
    const jTone = liveRtt == null || deltaMs == null ? 'muted' : deltaMs > 25 ? 'danger' : deltaMs > 10 ? 'warn' : 'ok';
    rttMeterHost.appendChild(h('div', { class: 'metric-cell rtt-meter-strip' },
      h('div', { class: 'spread' },
        h('div', { class: 'row' },
          h('span', { class: 't-caption t-muted' }, '满载延迟与抖动监测'),
          renderBadge(jTone, liveRtt != null ? `${liveRtt.toFixed(1)} ms · 偏差 ${deltaMs ?? '—'} ms` : (curAr?.running ? '探测中' : init.autorate ? '待机中' : '未开启'), Boolean(curAr?.running || liveRtt != null))),
        h('span', { class: 'mono t-micro t-muted' }, liveRtt != null
          ? `基准 ${baseMs ?? '—'} ms · 负载 ↓${curAr.dl_load_pct ?? '—'}% / ↑${curAr.ul_load_pct ?? '—'}%`
          : standby)),
      h('div', { class: 'meter-track' }, h('i', { class: `is-${jTone}`, style: { width: `${jitterPct.toFixed(1)}%` } }))));
  };

  const paintQFoot = (curAr) => {
    clearEl(qFoot);
    paintRttMeter(curAr);
    qFoot.appendChild(curAr?.running
      ? h('div', { class: 'spread t-caption' },
        h('span', null, `自适应调速：${curAr.state || '运行中'} · ↓${Math.round(Number(curAr.dl_kbps || 0) / 1000)}M / ↑${Math.round(Number(curAr.ul_kbps || 0) / 1000)}M`),
        h('span', { class: 'mono' }, `队列深度 ↑${curAr.ul_qlen ?? 0} / ↓${curAr.dl_qlen ?? 0}`))
      : h('span', null, '实时采自硬件 8 队列调度引擎；点击任一队列柱可查看流计数与字节明细。'));
  };
  paintQFoot(ar);

  function applyQueues(fresh) {
    const st = buildQueues(fresh);
    clearEl(qBody);
    qBody.appendChild(renderQueueSpectrum(st.queues, st.totalFlows, st.totalBytes, selection));
    qBadge.className = `badge badge-${st.qosAvail ? 'ok' : 'muted'}`;
    qBadge.textContent = st.qosAvail ? '实时硬件计数' : '等待流量采样';
    qMetaRight.textContent = `活跃流 ${fmtCount(st.totalFlows)} · 累计 ${fmtBytes(st.totalBytes)}`;
    paintWeightSummary(st.queues);
    paintReadings(st, fresh?.sqm_live?.autorate);
    paintQFoot(fresh?.sqm_live?.autorate || {});
  }

  async function refreshQueues() {
    const seq = ++qSeq;
    try {
      const fresh = await ctx.api.get('/api/traffic/qos');
      if (seq !== qSeq) return;
      applyQueues(fresh);
    } catch (_) {}
  }

  const qosWrap = h('div', { class: 'stack' });
  qosWrap._sseBusy = () => busy || isDirty();
  createAutoRefresh({
    root: qosWrap,
    ctx,
    event: 'qos.delta',
    onData: (fresh) => { if (fresh && typeof fresh === 'object') applyQueues(fresh); },
    intervalMs: 6000,
    onTick: () => refreshQueues(),
  });

  const leftBwCard = renderCard(
    cardHead('带宽与 SQM 引擎', statusPill, h('div', { class: 'row', style: { gap: '6px' } }, resetBtn, saveBtn)),
    h('div', { class: 'stack' },
      legacyBalanced ? renderAlert('warn', '检测到旧版均衡配置', '旧版模式不启用应用分级；点击「保存并应用」将升级为智能均衡调度。') : null,
      h('div', { class: 'grid-2' },
        renderField('宽带下行带宽 (Mbps)', dnIn, '0 表示不限速（仅启用队列优先级）'),
        renderField('宽带上行带宽 (Mbps)', upIn, '0 表示不限速；建议填实测带宽 90%~95%')
      ),
      renderSwitchRow('启用硬件智能流控 (SQM)', '自动识别应用并按 8 级硬件队列分流整形，抑制排队抖动', enChk),
      renderSwitchRow('动态延迟调速 (Autorate)', arHint, arChk),
      rttMeterHost
    )
  );

  const rightTuneCard = renderCard(
    cardHead('高级调优与低延迟', renderBadge('muted', '对称低抖动'), advMeta),
    h('div', { class: 'stack' },
      h('div', { class: 'field' }, h('label', null, '无线空口低延迟档位 (Adaptive AQL)'), aqlSeg),
      h('div', { class: 'grid-2' },
        renderField('TCP 拥塞控制算法', ccSel),
        renderField('ECN 显式拥塞通知', ecnSel)
      ),
      renderSwitchRow('Q0 严格优先调度', '始终优先转发 DNS 解析、语音通话与实时握手小包', sq0Chk),
      weightSummaryHost,
      lowlatDetails(ctx, readOnly)
    )
  );

  const dualForm = h('form', {
    class: 'dual-panel-grid',
    onSubmit: (e) => { e.preventDefault(); submit(); },
  }, leftBwCard, rightTuneCard);

  for (const child of [
    h('div', { class: 'stat-grid traffic-strip' },
      renderStatTile('智能流控与带宽', bwVal, bwSub, init.enabled ? 'ok' : 'neutral'),
      rttTile, queueTile),
    renderCard(cardHead('硬件 8 队列实时频谱', qBadge, qMetaRight), qBody, qFoot),
    h('div', { class: 'scenario-bar' },
      h('div', null, h('div', { class: 'row' }, h('strong', { class: 't-sub' }, '流控运行场景'), dirtyBadge), scDesc),
      h('div', { class: 'scenario-pills' }, ...scBtns.values())
    ),
    dualForm,
  ]) qosWrap.appendChild(child);

  return qosWrap;
}

// ── View 2: 应用管控 (traffic/apps — 本地品牌图标 + 紧凑卡片与严格右对齐) ──

function openOverrideModal(ctx, { app, existing, apps, onDone, readOnly }) {
  const act0 = existing?.action && ['rate_limit', 'block', 'ignore'].includes(existing.action) ? existing.action : 'rate_limit';
  const q0 = resolveOvQueue(existing) || (app ? `Q${app.queue}` : 'Q2');
  let numId = app?.appId > 0 ? String(app.appId) : (/^\d+$/.test(String(existing?.app_id || '').trim()) ? String(existing.app_id).trim() : '');
  let dispName = app?.shortName || clean(existing?.app_name || existing?.app_id);

  const nameIn = h('input', {
    class: 'input', placeholder: '输入应用名称或特征 ID', value: numId || dispName,
    disabled: readOnly || Boolean(app) || Boolean(existing),
    onInput: () => { const r = clean(nameIn.value); numId = /^\d+$/.test(r) ? r : ''; if (!numId) dispName = r; },
  });
  const pickSel = (!app && !existing && apps.length)
    ? h('select', {
      class: 'select', disabled: readOnly,
      onChange: () => {
        const p = apps.find((x) => x.key === pickSel.value);
        if (!p) return;
        numId = p.appId > 0 ? String(p.appId) : '';
        dispName = p.shortName;
        nameIn.value = numId ? `${p.shortName} (#${numId})` : p.shortName;
        qSel.value = `Q${p.queue}`;
      },
    }, h('option', { value: '' }, '从已识别应用中选择…'), ...apps.map((a) => h('option', { value: a.key }, `${a.shortName}${a.appId > 0 ? ` (#${a.appId})` : ''} · Q${a.queue}`)))
    : null;

  const actSel = renderSelect([['rate_limit', '队列优先级 / 限速'], ['block', '阻断流量'], ['ignore', '放行纠偏']], act0, { disabled: readOnly });
  const qSel = renderSelect(QUEUE_META.map((q) => [q.code, `${q.code} · ${q.label}`]), q0, { disabled: readOnly });
  const upIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 2500, step: 'any', value: existing?.upload_bit_s ? String(Math.round((Number(existing.upload_bit_s) / 1e6) * 10) / 10) : '0', disabled: readOnly });
  const dnIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 2500, step: 'any', value: existing?.download_bit_s ? String(Math.round((Number(existing.download_bit_s) / 1e6) * 10) / 10) : '0', disabled: readOnly });
  const noteIn = h('input', { class: 'input', placeholder: '可选备注', value: existing ? parseReason(existing.reason).note : '', disabled: readOnly });

  const rateBox = h('div', { class: 'stack', style: { gap: '12px' } },
    renderField('目标队列 (Q0~Q7)', qSel),
    renderField('快捷限速预设', h('div', { class: 'row', style: { gap: '6px' } }, ...LIMIT_PRESETS.map((m) =>
      renderButton(m ? `${m}M` : '不限速', 'btn-sm', () => { upIn.value = dnIn.value = String(m); }, { disabled: readOnly })
    ))),
    h('div', { class: 'grid-2' }, renderField('下行限速 (Mbps，0 不限)', dnIn), renderField('上行限速 (Mbps，0 不限)', upIn))
  );
  const syncVis = () => { rateBox.style.display = actSel.value === 'rate_limit' ? 'flex' : 'none'; };
  actSel.addEventListener('change', syncVis);
  syncVis();

  const submitBtn = renderButton('保存规则', 'btn-primary', async () => {
    const rawName = clean(nameIn.value).replace(/\s*\(#\d+\)$/, '');
    const targetId = numId || (app?.appId > 0 ? String(app.appId) : (existing?.app_id ? clean(existing.app_id) : rawName));
    const targetName = dispName || app?.shortName || rawName || targetId;
    if (!targetId) return ctx.store.toast('请选择或输入目标应用', 'warn');
    const act = actSel.value, up = Math.max(0, Number(upIn.value || 0)), dn = Math.max(0, Number(dnIn.value || 0));
    if (!Number.isFinite(up) || !Number.isFinite(dn) || up > 2500 || dn > 2500) return ctx.store.toast('应用限速请填写 0 ~ 2500 Mbps', 'warn');
    submitBtn.disabled = true;
    try {
      const res = await ctx.api.post('/api/traffic/apps/override', {
        app_id: targetId, app_name: targetName, action: act, queue: qSel.value,
        upload_bit_s: act === 'rate_limit' ? Math.round(up * 1e6) : 0,
        download_bit_s: act === 'rate_limit' ? Math.round(dn * 1e6) : 0,
        reason: fmtReason(act, qSel.value, noteIn.value),
      }, { timeoutMs: 20000 });
      const warn = res?.hw_applied === false || res?.receipt?.top_status === 'Degraded';
      ctx.store.closeModal();
      ctx.store.toast(warn ? `已保存「${targetName}」，硬件流表同步待确认` : `已保存「${targetName}」应用规则`, warn ? 'warn' : 'ok');
      if (onDone) await onDone();
    } catch (err) {
      ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
      submitBtn.disabled = readOnly;
    }
  }, { disabled: readOnly });

  ctx.store.openModal(
    '应用队列与限速规则',
    h('div', { class: 'stack', style: { gap: '12px' } },
      app
        ? h('div', { class: 'switch-row' },
          h('div', { class: 'row' }, renderOverviewAppIcon(app.shortName, app.catId, 32),
            h('div', null, h('strong', { class: 't-sub' }, app.shortName), h('div', { class: 'hint' }, `${app.category}${app.appId > 0 ? ` · #${app.appId}` : ''}`))),
          renderBadge('info', `Q${app.queue}`))
        : h('div', { class: 'stack', style: { gap: '10px' } }, pickSel ? renderField('已识别应用', pickSel) : null, renderField('应用名称或数字标识', nameIn)),
      renderField('管控动作', actSel),
      rateBox,
      renderField('备注（可选）', noteIn)
    ),
    h('div', { class: 'row' },
      existing ? renderButton('移除', 'btn-danger', async () => {
        try {
          await ctx.api.post('/api/traffic/apps/override', { app_id: existing.app_id, action: 'clear' }, { timeoutMs: 20000 });
          ctx.store.closeModal();
          ctx.store.toast('已移除应用规则', 'ok');
          if (onDone) await onDone();
        } catch (err) { ctx.store.toast(`移除失败：${err?.message || err}`, 'danger'); }
      }, { disabled: readOnly }) : null,
      renderButton('取消', '', () => ctx.store.closeModal()),
      submitBtn
    )
  );
}

function openAppDrawer(ctx, { app, existing, apps, onDone, onJumpL7, readOnly }) {
  const effQ = (existing && resolveOvQueue(existing)) || `Q${app.queue}`;
  const devs = app.devices.length
    ? h('div', { class: 'app-dev-list' }, ...app.devices.map((d) =>
      h('div', { class: 'app-dev-row' },
        h('div', null, h('div', { class: 'adr-name' }, d.name), h('div', { class: 'adr-sub mono' }, [d.ip, d.mac].filter(Boolean).join(' · ') || '--')),
        h('div', { class: 'adr-stat mono' }, d.liveBps > 0 ? fmtBitRate(d.liveBps) : (d.bytes > 0 ? fmtBytes(d.bytes) : `${fmtCount(d.hits)} 次`))
      )
    ))
    : h('div', { class: 'empty-box' }, '当前仅统计网关聚合命中，暂无分终端明细');

  ctx.store.openDrawer(app.shortName, h('div', { class: 'stack' },
    h('div', { class: 'switch-row' },
      h('div', { class: 'row' }, renderOverviewAppIcon(app.shortName, app.catId, 34),
        h('div', null, h('strong', { class: 't-sub' }, app.shortName), h('div', { class: 'hint' }, `${app.category}${app.appId > 0 ? ` · #${app.appId}` : ''}`))),
      renderBadge('info', effQ)
    ),
    h('div', { class: 'grid-2' },
      renderStatTile('识别流量', app.bytes > 0 ? fmtBytes(app.bytes) : `${fmtCount(app.hits)} 次`, app.liveBps > 0 ? `实时 ${fmtBitRate(app.liveBps)}` : `调度队列 ${effQ}`, 'info'),
      renderStatTile('活跃终端', String(app.deviceCount || app.devices.length), app.primaryDevice || '网关全局统计', 'neutral')
    ),
    h('div', { class: 'stack wan-tight-stack' },
      h('div', { class: 'spread' }, h('strong', { class: 'sub-head' }, `关联终端 (${app.devices.length})`),
        renderButton('终端管理 →', 'btn-sm btn-ghost', () => { ctx.store.closeDrawer(); ctx.store.navigate('clients/list'); })),
      devs
    ),
    h('div', { class: 'row wan-drawer-foot' },
      renderButton('配置终端分流 / 阻断', 'btn-sm', () => { ctx.store.closeDrawer(); onJumpL7(app); }, { disabled: readOnly }),
      renderButton(existing ? '编辑队列 / 限速' : '设置队列 / 限速', 'btn-sm btn-primary', () => {
        ctx.store.closeDrawer();
        openOverrideModal(ctx, { app, existing, apps, onDone, readOnly });
      }, { disabled: readOnly })
    )
  ), { subtitle: `${app.category} · 应用流控详情`, wide: true });
}

async function renderLiveAppsPane(ctx, readOnly, onJumpL7) {
  const pane = h('div', { class: 'stack' });
  let selCat = '全部', kw = '', order = 'auto', reqSeq = 0;
  createAutoRefresh({
    root: pane,
    ctx,
    event: 'apps.delta',
    onData: (payload) => {
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/traffic/apps', payload, 5000);
        preserveUiState(pane, load);
      }
    },
    intervalMs: 6000,
    onTick: () => load(),
  });

  async function load() {
    const seq = ++reqSeq;
    let data;
    try { data = await ctx.api.get('/api/traffic/apps'); } catch (err) { if (seq === reqSeq) showErr(pane, '加载应用识别失败', err, load); return; }
    if (seq !== reqSeq) return;
    clearEl(pane);

    const apps = aggregateLiveApps(data?.sqm_live, data?.apps);
    const overrides = Array.isArray(data?.overrides) ? data.overrides : [];
    const ovMap = new Map(), nameById = new Map();
    for (const a of apps) { if (a.appId > 0) nameById.set(String(a.appId), a.shortName); nameById.set(a.shortName.toLowerCase(), a.shortName); }
    for (const ov of overrides) { const k = clean(ov.app_id).toLowerCase(); if (k) ovMap.set(k, ov); }
    const findOv = (a) => (a.appId > 0 ? ovMap.get(String(a.appId)) : null) || ovMap.get(a.shortName.toLowerCase()) || ovMap.get(a.fullName?.toLowerCase?.() || '') || null;

    const totBytes = apps.reduce((s, a) => s + a.bytes, 0);
    const totHits = apps.reduce((s, a) => s + a.hits, 0);
    const cats = new Map();
    for (const a of apps) cats.set(a.category, (cats.get(a.category) || 0) + 1);
    const catOpts = [['全部', `全部分类 (${apps.length})`], ...Array.from(cats.entries()).sort((a, b) => b[1] - a[1]).map(([c, n]) => [c, `${c} (${n})`])];
    if (!catOpts.some(([k]) => k === selCat)) selCat = '全部';

    const wall = h('div', null);
    const count = h('span', { class: 'mono hint', 'aria-live': 'polite' });
    const sort = renderSelect([['auto', '综合排序'], ['liveBps', '实时速率'], ['bytes', '累计流量'], ['hits', '命中次数'], ['deviceCount', '终端数量']], order, {
      'aria-label': '应用排行指标', onChange: () => { order = sort.value; paintWall(); },
    });
    const paintWall = () => {
      clearEl(wall);
      const q = kw.trim().toLowerCase();
      const list = apps.filter((a) => (selCat === '全部' || a.category === selCat) && (!q || `${a.shortName} ${a.category} q${a.queue} ${a.appId || ''} ${a.primaryDevice}`.toLowerCase().includes(q)));
      count.textContent = `${list.length} / ${apps.length} 项`;
      const key = order === 'auto' ? (totBytes > 0 ? 'bytes' : apps.some((a) => a.liveBps > 0) ? 'liveBps' : 'hits') : order;
      const metricOf = (app) => Number(app[key]) || 0;
      if (order !== 'auto') list.sort((a, b) => metricOf(b) - metricOf(a));
      if (!list.length) {
        wall.appendChild(h('div', { class: 'empty-box' }, apps.length ? '没有符合筛选条件的活跃应用' : '当前暂无活跃应用流量，可直接点选下方主流应用配置优先级与限速'));
        return;
      }
      const peakVal = Math.max(1, ...list.map(metricOf));
      wall.appendChild(h('div', { class: 'app-rank-grid' }, ...list.map((a) => {
        const ov = findOv(a), effQ = (ov && resolveOvQueue(ov)) || `Q${a.queue}`;
        const devLabel = a.primaryDevice ? (a.deviceCount > 1 ? `${a.primaryDevice} 等${a.deviceCount}台` : a.primaryDevice) : a.category;
        const curMetric = metricOf(a);
        const rateTxt = key === 'bytes' ? fmtBytes(curMetric) : key === 'liveBps' ? fmtBitRate(curMetric)
          : `${fmtCount(curMetric)} ${key === 'hits' ? '次' : '台'}`;
        const pct = (curMetric / peakVal) * 100;
        return h('button', {
          type: 'button', class: `app-row app-rank-btn${ov ? ' is-overridden' : ''}`,
          onClick: () => openAppDrawer(ctx, { app: a, existing: ov, apps, onDone: load, onJumpL7, readOnly }),
        },
        renderOverviewAppIcon(a.shortName, a.catId, 32),
        h('div', { class: 'app-rank-main' },
          h('div', { class: 'app-rank-head' },
            h('strong', { class: 't-body app-rank-name' }, a.shortName),
            h('span', { class: 't-micro t-muted app-rank-dev' }, devLabel)),
          h('div', { class: 'meter-track' }, h('i', { class: ov ? 'is-info' : '', style: { width: `${pct.toFixed(1)}%` } }))),
        h('div', { class: 'app-rank-right' },
          h('span', { class: 'mono t-caption app-rank-rate' }, rateTxt),
          key !== 'liveBps' && a.liveBps > 0 ? h('span', { class: 'mono t-micro t-muted' }, fmtBitRate(a.liveBps)) : null,
          h('div', { class: 'row app-rank-badges' },
            renderBadge(ov ? 'info' : 'muted', effQ),
            ov ? h('span', { class: `status-dot ${ov.action === 'block' ? 'is-danger' : 'is-info'}` }) : null)));
      })));
    };
    const catSel = renderSelect(catOpts, selCat, { class: 'select filter-cat-select', onChange: () => { selCat = catSel.value; paintWall(); } });
    const searchIn = h('input', { class: 'input filter-input', placeholder: '搜索应用、终端或队列…', value: kw, onInput: (e) => { kw = e.target.value; paintWall(); } });
    paintWall();

    const metric = totBytes > 0 ? totBytes : totHits;
    let shareBar = null;
    if (apps.length && metric > 0) {
      const top = apps.slice(0, 5), topSum = top.reduce((s, a) => s + (totBytes > 0 ? a.bytes : a.hits), 0);
      const segs = top.map((a, i) => ({ label: a.shortName, val: totBytes > 0 ? a.bytes : a.hits, color: SEG_COLORS[i % SEG_COLORS.length] }));
      if (metric > topSum) segs.push({ label: '其他', val: metric - topSum, color: 'var(--border-strong)' });
      shareBar = h('div', { class: 'stack', style: { gap: '6px' } },
        h('div', { class: 'res-segbar' }, ...segs.map((s) => h('i', { style: { width: `${Math.max(1, (s.val / metric) * 100).toFixed(1)}%`, background: s.color } }))),
        h('div', { class: 'res-legend' }, ...segs.map((s) => h('span', null, h('i', { class: 'res-dot', style: { background: s.color } }), `${s.label} ${((s.val / metric) * 100).toFixed(1)}%`)))
      );
    }

    const featuredGrid = h('div', { class: 'flat-metrics-4' }, ...FEATURED_BRAND_APPS.map((preset) => {
      const liveHit = apps.find((a) => a.shortName.toLowerCase() === preset.shortName.toLowerCase());
      const targetApp = liveHit || { ...preset, fullName: preset.shortName, devices: [], deviceCount: 0, primaryDevice: '' };
      const ov = findOv(targetApp);
      const actText = ov ? (ov.action === 'block' ? '已阻断' : ov.action === 'ignore' ? '已放行' : (resolveOvQueue(ov) || '已限速')) : `默认 Q${targetApp.queue}`;
      return h('button', {
        type: 'button',
        class: `app-row app-rank-btn${ov ? ' is-overridden' : ''}`,
        disabled: readOnly,
        onClick: () => openOverrideModal(ctx, { app: targetApp, existing: ov, apps, onDone: load, readOnly }),
      },
      renderOverviewAppIcon(preset.shortName, preset.catId, 30),
      h('div', { class: 'app-rank-main' },
        h('strong', { class: 't-body app-rank-name' }, preset.shortName),
        h('span', { class: 't-micro t-muted app-rank-dev' }, liveHit ? (liveHit.liveBps > 0 ? fmtBitRate(liveHit.liveBps) : fmtBytes(liveHit.bytes)) : preset.hint)),
      renderBadge(ov ? (ov.action === 'block' ? 'danger' : 'info') : 'muted', actText));
    }));

    const runtimeOn = Boolean(data?.oaf_runtime_stats_present || apps.length);
    pane.appendChild(h('div', { class: 'stat-grid traffic-strip' },
      renderStatTile('活跃应用', String(apps.length), totBytes > 0 ? `累计 ${fmtBytes(totBytes)}` : `命中 ${fmtCount(totHits)} 次`, apps.length ? 'info' : 'neutral'),
      renderStatTile('识别模式', data?.heavy_software_dpi_enabled == null ? '未上报' : data.heavy_software_dpi_enabled ? '深度应用识别' : '轻量特征识别', runtimeOn ? '已收到识别数据' : '等待活跃流量', runtimeOn ? 'ok' : 'neutral'),
      renderStatTile('自定义优先级规则', String(overrides.length), cats.size ? `识别出 ${cats.size} 个应用分类` : '策略变更即时同步流表', overrides.length ? 'warn' : 'neutral')
    ));
    pane.appendChild(renderCard(
      cardHead('实时活跃应用分布', renderBadge(runtimeOn ? 'ok' : 'muted', `${apps.length} 项活跃`, runtimeOn),
        h('span', { class: 'mono t-caption t-muted' }, '实时自动同步')),
      h('div', { class: 'stack' }, shareBar, h('div', { class: 'traffic-filters' }, searchIn, catSel, sort, count), wall)
    ));
    pane.appendChild(renderCard(
      cardHead('主流应用快捷流控', renderBadge('muted', '点击即可调优优先级或限速'),
        renderButton('多选终端应用策略 →', 'btn-sm btn-ghost', () => onJumpL7(null))),
      featuredGrid
    ));
    pane.appendChild(renderCard(
      cardHead('应用队列优先级与限速规则', renderBadge('muted', `${overrides.length} 条`),
        renderButton('+ 添加规则', 'btn-sm btn-primary', () => openOverrideModal(ctx, { app: null, existing: null, apps, onDone: load, readOnly }), { disabled: readOnly })),
      renderDataTable([
        {
          key: 'app_id', label: '目标应用',
          render: (r) => {
            const id = clean(r.app_id), disp = clean(r.app_name) || nameById.get(id) || nameById.get(id.toLowerCase()) || id;
            return h('div', { class: 'row app-tbl-cell' },
              renderOverviewAppIcon(disp, 0, 28),
              h('div', null, h('strong', null, disp), /^\d+$/.test(id) ? h('div', { class: 'mono hint' }, `#${id}`) : null));
          },
        },
        { key: 'action', label: '管控动作', render: (r) => renderBadge(r.action === 'block' ? 'danger' : r.action === 'ignore' ? 'muted' : 'info', r.action === 'block' ? '阻断' : r.action === 'ignore' ? '放行纠偏' : '队列 / 限速') },
        { key: 'queue', label: '目标队列', render: (r) => { const q = resolveOvQueue(r); return q ? renderBadge('muted', q) : h('span', { class: 'hint' }, '默认'); } },
        {
          key: 'limits', label: '带宽上限',
          render: (r) => r.action !== 'rate_limit' ? h('span', { class: 'hint' }, '--')
            : h('span', { class: 'mono' }, (!r.upload_bit_s && !r.download_bit_s) ? '仅调整队列优先级' : `↓${r.download_bit_s ? fmtBitRate(r.download_bit_s) : '不限'} / ↑${r.upload_bit_s ? fmtBitRate(r.upload_bit_s) : '不限'}`),
        },
        {
          key: 'ops', label: '操作', align: 'right',
          render: (r) => h('div', { class: 'row sec-row-end' },
            renderButton('编辑', 'btn-sm', () => openOverrideModal(ctx, { app: apps.find((a) => String(a.appId) === clean(r.app_id) || a.shortName.toLowerCase() === clean(r.app_id).toLowerCase()) || null, existing: r, apps, onDone: load, readOnly }), { disabled: readOnly, style: ACT_BTN_STYLE }),
            renderButton('移除', 'btn-sm btn-danger', async () => {
              try { await ctx.api.post('/api/traffic/apps/override', { app_id: r.app_id, action: 'clear' }, { timeoutMs: 20000 }); ctx.store.toast('已移除规则', 'ok'); await load(); }
              catch (err) { ctx.store.toast(`移除失败：${err?.message || err}`, 'danger'); }
            }, { disabled: readOnly, style: ACT_BTN_STYLE })
          ),
        },
      ], overrides, '暂无自定义应用优先级或限速规则，点击上方应用卡片即可一键配置')
    ));
  }

  await load();
  return pane;
}

async function renderAppsView(ctx, readOnly = false) {
  const wrap = h('div', { class: 'stack' }), bar = h('div', null), body = h('div', { class: 'stack' });
  wrap._handlesSse = true;
  const tabItems = [{ id: 'live', label: '实时应用分布' }, { id: 'policies', label: '多选应用策略' }, { id: 'custom', label: '协议与特征库' }];
  let cur = 'live', seq = 0, prefill = null;

  async function paintTab() {
    const my = ++seq;
    ctx.sse?.setTopics?.(cur === 'live' ? ['apps'] : cur === 'policies' ? ['clients_policy'] : []);
    for (const ch of body.children || []) ch?._cleanup?.();
    clearEl(bar);
    bar.appendChild(symTabs(tabItems, cur, (id) => { if (id !== cur) { cur = id; prefill = null; paintTab(); } }));
    clearEl(body);
    try {
      let el;
      if (cur === 'live') {
        el = await renderLiveAppsPane(ctx, readOnly, (app) => { prefill = app; cur = 'policies'; paintTab(); });
      } else if (cur === 'policies') {
        const { renderIkuaiPoliciesTab } = await import('./ikuai.js');
        el = await renderIkuaiPoliciesTab(ctx, readOnly, { prefillApp: prefill, onGoCustom: () => { cur = 'custom'; prefill = null; paintTab(); } });
        prefill = null;
      } else {
        const { renderIkuaiCustomTab } = await import('./ikuai.js');
        el = await renderIkuaiCustomTab(ctx, readOnly, { onCreatePolicyFor: (app) => { prefill = app; cur = 'policies'; paintTab(); } });
      }
      if (my === seq) body.appendChild(el);
      else el?._cleanup?.();
    } catch (err) { if (my === seq) showErr(body, '加载应用管控失败', err, paintTab); }
  }
  wrap._cleanup = () => { ++seq; for (const ch of body.children || []) ch?._cleanup?.(); };
  wrap.appendChild(bar);
  wrap.appendChild(body);
  await paintTab();
  return wrap;
}

// ── View Entry ────────────────────────────────────────────────────────────

export async function renderView(ctx, subRoute) {
  if (subRoute === 'limits') {
    ctx.store.navigate('clients/list');
    return h('div', { class: 'stack' }, renderAlert('info', '单机硬件限速已合并至「终端管理」', '正在跳转至在线终端列表…'));
  }
  if (subRoute === 'routing') {
    ctx.store.navigate('wan/multiwan');
    return h('div', { class: 'stack' }, renderAlert('info', '策略分流已合并至「多线与分流」', '正在跳转至多线与分流页面…'));
  }
  const active = subRoute === 'apps' ? 'apps' : subRoute === 'history' ? 'history' : 'qos';
  const host = h('div', { class: 'stack traffic-bench' });
  host._handlesSse = true;
  let paintSeq = 0;

  async function paint() {
    const seq = ++paintSeq;
    const readOnly = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    try {
      const node = active === 'apps'
        ? await renderAppsView(ctx, readOnly)
        : active === 'history'
          ? await (await import('./history.js')).renderHistoryTab(ctx, paint, readOnly)
          : await renderQosView(ctx, paint, readOnly);
      if (seq !== paintSeq) { node?._cleanup?.(); return; }
      for (const ch of host.children || []) ch?._cleanup?.();
      clearEl(host);
      host.appendChild(node);
    } catch (err) { if (seq === paintSeq) showErr(host, '加载流控页面失败', err, paint); }
  }
  host._cleanup = () => { ++paintSeq; for (const ch of host.children || []) ch?._cleanup?.(); };
  await paint();
  return host;
}
