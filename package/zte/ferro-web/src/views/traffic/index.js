// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Traffic Control, Smart QoS, App Recognition, Hardware Limits & Policy Routing

import {
  h,
  fmtBytes,
  fmtBitRate,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';
import { renderAppIconSvg } from '../../lib/icons.js';

const TABS = [
  { id: 'qos', label: '智能 QoS' },
  { id: 'apps', label: '应用识别' },
  { id: 'limits', label: '单机硬件限速' },
  { id: 'routing', label: '策略分流' },
];

const QUEUE_META = [
  { id: 0, code: 'Q0', label: '控制与语音', desc: 'DNS / VoIP / 控制信令', mode: 'strict_priority', defaultWeight: 0, color: '#1464f7', tone: 'info' },
  { id: 1, code: 'Q1', label: '实时对战与游戏', desc: '竞技对战 / 实时交互', mode: 'wrr', defaultWeight: 64, color: '#8b5cf6', tone: 'info' },
  { id: 2, code: 'Q2', label: '社交与交互', desc: '即时通讯 / 网页交互', mode: 'wrr', defaultWeight: 48, color: '#06b6d4', tone: 'ok' },
  { id: 3, code: 'Q3', label: '视频会议与直播', desc: '实时音视频 / 互动直播', mode: 'wrr', defaultWeight: 32, color: '#10b981', tone: 'ok' },
  { id: 4, code: 'Q4', label: '默认均衡流量', desc: '综合网页与常规业务', mode: 'wrr', defaultWeight: 24, color: '#3b82f6', tone: 'muted' },
  { id: 5, code: 'Q5', label: '影音流媒体', desc: '在线视频 / 短视频播放', mode: 'wrr', defaultWeight: 16, color: '#f59e0b', tone: 'warn' },
  { id: 6, code: 'Q6', label: '大文件高速下载', desc: '网盘同步 / 镜像下载', mode: 'wrr', defaultWeight: 8, color: '#f97316', tone: 'warn' },
  { id: 7, code: 'Q7', label: '后台与 P2P 限流', desc: 'BT 下载 / 后台传输', mode: 'wrr', defaultWeight: 4, color: '#64748b', tone: 'muted' },
];

const CAT_NAMES = [
  '其他流量',
  '游戏对战',
  '实时通话',
  '直播互动',
  '影音流媒',
  '社交通讯',
  '网页资讯',
  '办公协作',
  '云盘同步',
  '高速下载',
  '代理隧道',
  'P2P 传输',
  '系统控制',
];

const QOS_SCENARIOS = [
  {
    id: 'balanced',
    label: '均衡日常',
    desc: '游戏、语音与网页浏览均衡调度，兼顾响应速度与带宽利用率',
    enabled: true,
    autorate: false,
    tcp_cc: 'bbr',
    aql_mode: 'balanced',
  },
  {
    id: 'gaming',
    label: '电竞低延迟',
    desc: '开启延迟自适应与极速无线队列，严控缓冲膨胀，优先转发对战包',
    enabled: true,
    autorate: true,
    tcp_cc: 'bbr',
    aql_mode: 'lowlat',
  },
  {
    id: 'streaming',
    label: '影音满速',
    desc: '高吞吐调度优先，释放 4K 影音串流与大文件高速下载满速带宽',
    enabled: true,
    autorate: false,
    tcp_cc: 'bbr',
    aql_mode: 'throughput',
  },
];

const AQL_OPTIONS = [
  ['auto', '智能自适应'],
  ['balanced', '均衡模式'],
  ['lowlat', '极速低延迟'],
  ['throughput', '吞吐优先'],
];

const LIMIT_PRESETS = [10, 50, 100, 200];
const PBR_STORAGE_KEY = 'ferro_traffic_pbr_rules_v1';

function cleanField(val) {
  return String(val ?? '').replace(/[\t\r\n]+/g, ' ').trim();
}

function fmtCount(val) {
  const n = Math.max(0, Math.round(Number(val || 0)));
  if (n >= 100_000_000) return `${(n / 100_000_000).toFixed(2)} 亿`;
  if (n >= 10_000) return `${(n / 10_000).toFixed(1)} 万`;
  return n.toLocaleString('en-US');
}

function fmtMb(bytes) {
  const n = Math.max(0, Number(bytes || 0));
  const mb = n / (1024 * 1024);
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB (${mb.toFixed(0)} MB)`;
  if (mb >= 100) return `${mb.toFixed(1)} MB`;
  return `${mb.toFixed(2)} MB`;
}

function normalizeMac(raw) {
  const clean = String(raw || '').trim().replace(/-/g, ':').toLowerCase();
  return /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(clean) ? clean : '';
}

function aqlLabel(mode) {
  const found = AQL_OPTIONS.find(([k]) => k === mode);
  return found ? found[1] : (mode || '均衡模式');
}

function detectActiveScenario(data) {
  const p = String(data?.profile || '').toLowerCase();
  if (p === 'gaming' || p === 'lowlat' || data?.aql_mode === 'lowlat') return 'gaming';
  if (p === 'streaming' || p === 'throughput' || data?.aql_mode === 'throughput') return 'streaming';
  return 'balanced';
}

function resolveBandwidthMbps(data) {
  const cfg = data?.sqm_live?.config || {};
  const upBits = data?.upload_bit_s != null && Number(data.upload_bit_s) > 0
    ? Number(data.upload_bit_s)
    : (Number(cfg.effective_upload || 0) > 0 ? Number(cfg.effective_upload) * 1000 : 50_000_000);
  const downBits = data?.download_bit_s != null && Number(data.download_bit_s) > 0
    ? Number(data.download_bit_s)
    : (Number(cfg.effective_download || 0) > 0 ? Number(cfg.effective_download) * 1000 : 500_000_000);
  return {
    upMbps: Math.round((upBits / 1e6) * 10) / 10,
    downMbps: Math.round((downBits / 1e6) * 10) / 10,
  };
}

function parseAppHitLabel(rawName, catId) {
  const text = cleanField(rawName);
  const cid = Number(catId || 0);
  const fallbackCat = CAT_NAMES[cid] || '其他流量';
  if (!text) return { category: fallbackCat, shortName: fallbackCat };
  const sep = text.includes(' · ') ? ' · ' : (text.includes('·') ? '·' : '');
  if (sep) {
    const idx = text.indexOf(sep);
    const left = text.slice(0, idx).trim();
    const right = text.slice(idx + sep.length).trim();
    if (right) return { category: left || fallbackCat, shortName: right };
  }
  return { category: fallbackCat, shortName: text };
}

function aggregateAppHits(sqmLive, fallbackApps = []) {
  const rawHits = Array.isArray(sqmLive?.app_hits) ? sqmLive.app_hits : [];
  const merged = new Map();

  for (const item of rawHits) {
    const catId = Number(item?.cat_id || 0);
    const { category, shortName } = parseAppHitLabel(item?.name, catId);
    const key = shortName.toLowerCase();
    const q = Math.max(0, Math.min(7, Number(item?.queue ?? 4)));
    const hits = Math.max(0, Number(item?.hits || 0));
    const kind = String(item?.kind || 'sni');

    if (!merged.has(key)) {
      merged.set(key, {
        key,
        shortName,
        fullName: cleanField(item?.name) || shortName,
        category,
        catId,
        appId: Number(item?.app_id || 0),
        hits: 0,
        queue: q,
        queueHits: new Array(8).fill(0),
        kinds: new Set(),
      });
    }
    const entry = merged.get(key);
    entry.hits += hits;
    entry.queueHits[q] += Math.max(1, hits);
    if (!entry.catId && catId) entry.catId = catId;
    if (!entry.appId && item?.app_id) entry.appId = Number(item.app_id);
    entry.kinds.add(kind);
  }

  for (const entry of merged.values()) {
    let bestQ = entry.queue;
    let bestScore = -1;
    for (let i = 0; i < 8; i++) {
      if (entry.queueHits[i] > bestScore) {
        bestScore = entry.queueHits[i];
        bestQ = i;
      }
    }
    entry.queue = bestQ;
  }

  if (merged.size === 0 && Array.isArray(fallbackApps)) {
    for (const a of fallbackApps) {
      const { category, shortName } = parseAppHitLabel(a?.name || a?.app_id, 0);
      const key = shortName.toLowerCase();
      if (merged.has(key)) continue;
      const qMatch = String(a?.queue || 'Q4').match(/[0-7]/);
      merged.set(key, {
        key,
        shortName,
        fullName: cleanField(a?.name || a?.app_id) || shortName,
        category: cleanField(a?.category) || category,
        catId: 0,
        appId: Number(a?.app_id || 0) || 0,
        hits: Number(a?.flows || a?.hits || 0),
        queue: qMatch ? Number(qMatch[0]) : 4,
        queueHits: new Array(8).fill(0),
        kinds: new Set([String(a?.match_source || 'sni')]),
      });
    }
  }

  return Array.from(merged.values()).sort((a, b) => (b.hits - a.hits) || a.shortName.localeCompare(b.shortName, 'zh-CN'));
}

function parseOverrideReason(reason) {
  const txt = cleanField(reason);
  const m = txt.match(/queue:(Q[0-7])(?:\s*\|\s*(.*))?$/i) || txt.match(/队列:(Q[0-7])(?:\s*·\s*(.*))?$/);
  if (m) {
    return { queue: m[1].toUpperCase(), note: (m[2] || '').trim() };
  }
  const cleanNote = txt === 'operator_false_positive_override' ? '' : txt;
  return { queue: '', note: cleanNote };
}

function formatOverrideReason(action, queueCode, note) {
  const cleanNote = cleanField(note);
  if (action === 'rate_limit' && queueCode) {
    return cleanNote ? `队列:${queueCode} · ${cleanNote}` : `队列:${queueCode}`;
  }
  return cleanNote || (action === 'block' ? '手动阻断应用流量' : '手动纠偏放行');
}

function loadLocalPbrRules() {
  try {
    if (typeof localStorage === 'undefined') return [];
    const raw = localStorage.getItem(PBR_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function saveLocalPbrRules(rules) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(PBR_STORAGE_KEY, JSON.stringify(rules));
    }
  } catch (_) {}
}

function parsePbrRule(raw) {
  const name = cleanField(raw?.name || '分流规则');
  const targetWan = cleanField(raw?.target_wan || raw?.target || raw?.wan || 'wan');
  const match = cleanField(raw?.match || '');
  let src = cleanField(raw?.src || '');
  let dst = cleanField(raw?.dst || '');
  if (!src && !dst && match) {
    if (match.includes('->')) {
      const [s, d] = match.split('->').map((x) => x.trim());
      src = s === '全部内网' || s === 'any' ? '' : s;
      dst = d || '';
    } else if (match.startsWith('src:')) {
      src = match.slice(4).trim();
    } else {
      dst = match;
    }
  }
  return { name, src, dst, match: match || `${src || 'any'} -> ${dst || 'any'}`, target_wan: targetWan };
}

// ── Tab 1: 智能 QoS ───────────────────────────────────────────────────────

async function renderQosTab(ctx, reload, readOnly = false) {
  const data = await ctx.api.get('/api/v2/traffic/qos');
  const { upMbps, downMbps } = resolveBandwidthMbps(data);
  const sqmLive = data.sqm_live || {};
  const ar = sqmLive.autorate || {};
  const liveQueues = Array.isArray(sqmLive.queues) ? sqmLive.queues : [];
  const cfgQueues = Array.isArray(data.queues) ? data.queues : [];

  const mergedQueues = QUEUE_META.map((meta) => {
    const cq = cfgQueues.find((q) => Number(q.id) === meta.id) || {};
    const lq = liveQueues.find((q) => Number(q.id) === meta.id) || {};
    const weight = lq.weight != null ? Number(lq.weight) : (cq.weight != null ? Number(cq.weight) : meta.defaultWeight);
    return {
      ...meta,
      mode: cq.mode || meta.mode,
      weight,
      flows: Math.max(0, Number(lq.flows || 0)),
      pkts: Math.max(0, Number(lq.pkts || 0)),
      bytes: Math.max(0, Number(lq.bytes || 0)),
    };
  });

  const totalFlows = mergedQueues.reduce((s, q) => s + q.flows, 0);
  const totalPkts = mergedQueues.reduce((s, q) => s + q.pkts, 0);
  const totalBytes = mergedQueues.reduce((s, q) => s + q.bytes, 0);

  let activeScenarioId = detectActiveScenario(data);
  const availCc = Array.isArray(data.available_tcp_cc) && data.available_tcp_cc.length > 0
    ? [...data.available_tcp_cc]
    : ['bbr', 'cubic', 'reno'];
  if (data.tcp_cc && !availCc.includes(data.tcp_cc)) availCc.unshift(data.tcp_cc);

  const enChk = h('input', { type: 'checkbox', checked: Boolean(data.enabled), disabled: readOnly });
  const arChk = h('input', { type: 'checkbox', checked: Boolean(data.autorate), disabled: readOnly });
  const upIn = h('input', { class: 'input mono', type: 'number', min: 1, max: 10000, step: 'any', value: String(upMbps), disabled: readOnly });
  const downIn = h('input', { class: 'input mono', type: 'number', min: 1, max: 10000, step: 'any', value: String(downMbps), disabled: readOnly });
  const ccSel = h('select', { class: 'select', disabled: readOnly },
    ...availCc.map((cc) => h('option', { value: cc, selected: data.tcp_cc === cc }, cc.toUpperCase()))
  );
  const aqlSel = h('select', { class: 'select', disabled: readOnly },
    ...AQL_OPTIONS.map(([v, l]) => h('option', { value: v, selected: (data.aql_mode || 'balanced') === v }, l))
  );
  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: readOnly }, '保存流控配置');

  // Top Scenario Preset Bar
  const activeScenario = QOS_SCENARIOS.find((s) => s.id === activeScenarioId) || QOS_SCENARIOS[0];
  const scenarioDesc = h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, activeScenario.desc);
  const scenarioBtns = [];

  async function applyScenarioPreset(sc) {
    for (const b of scenarioBtns) b.disabled = true;
    try {
      const nextCc = availCc.includes(sc.tcp_cc) ? sc.tcp_cc : ccSel.value;
      const curUp = Math.max(1, Number(upIn.value || upMbps || 50));
      const curDown = Math.max(1, Number(downIn.value || downMbps || 500));
      enChk.checked = sc.enabled;
      arChk.checked = sc.autorate;
      ccSel.value = nextCc;
      aqlSel.value = sc.aql_mode;
      activeScenarioId = sc.id;
      scenarioDesc.textContent = sc.desc;

      await ctx.api.post('/api/v2/traffic/qos', {
        enabled: sc.enabled,
        profile: sc.id,
        upload_bit_s: Math.round(curUp * 1_000_000),
        download_bit_s: Math.round(curDown * 1_000_000),
        autorate: sc.autorate,
        tcp_cc: nextCc,
        aql_mode: sc.aql_mode,
      });
      ctx.store.toast(`已切换至「${sc.label}」场景并生效`, 'ok');
      await reload();
    } catch (err) {
      ctx.store.toast(`切换场景失败：${err?.message || err}`, 'danger');
      for (const b of scenarioBtns) b.disabled = false;
    }
  }

  for (const sc of QOS_SCENARIOS) {
    const btn = h(
      'button',
      {
        type: 'button',
        class: `scenario-pill ${sc.id === activeScenarioId ? 'active' : ''}`.trim(),
        disabled: readOnly,
        onClick: () => applyScenarioPreset(sc),
      },
      sc.label
    );
    scenarioBtns.push(btn);
  }

  const scenarioBar = h(
    'div',
    { class: 'scenario-bar' },
    h(
      'div',
      null,
      h('div', { style: { fontWeight: 660, fontSize: '14px', color: 'var(--ink)' } }, '一键场景预设'),
      scenarioDesc
    ),
    h('div', { class: 'scenario-pills' }, ...scenarioBtns)
  );

  // Live latency & autorate KPIs
  const hasLiveRtt = ar.rtt_ms != null && Number(ar.rtt_ms) > 0;
  const rttVal = hasLiveRtt
    ? `${Number(ar.rtt_ms).toFixed(1)} ms`
    : (data.autorate || ar.running ? '探测中' : '未开启');
  const rttSub = hasLiveRtt
    ? `基准 ${Number(ar.base_ms || 0).toFixed(1)} ms · 抖动 +${Number(ar.delta_ms || 0).toFixed(1)} ms`
    : `探测节点 ${(data.autorate_reflectors || ['223.5.5.5', '119.29.29.29']).join(' / ')}`;
  const rttTone = hasLiveRtt
    ? (Number(ar.delta_ms || 0) > 25 ? 'warn' : 'ok')
    : (data.autorate || ar.running ? 'info' : 'neutral');

  const kpis = h(
    'div',
    { class: 'stat-grid' },
    renderStatTile('硬件 QoS 带宽', `↑${upMbps}M / ↓${downMbps}M`, data.enabled ? `已启用 · ${activeScenario.label}` : '当前已关闭', data.enabled ? 'ok' : 'warn'),
    renderStatTile('实时链路延迟', rttVal, rttSub, rttTone),
    renderStatTile('拥塞与无线策略', `${String(data.tcp_cc || 'bbr').toUpperCase()} · ${aqlLabel(data.aql_mode)}`, 'TCP 拥塞算法与 Wi-Fi AQL 调度', 'info'),
    renderStatTile('8 队列活跃流量', `${fmtCount(totalFlows)} 条活跃流`, `累计 ${fmtBytes(totalBytes)} · ${fmtCount(totalPkts)} 包`, totalFlows > 0 ? 'info' : 'neutral')
  );

  // QoS Config Form
  const arLiveHint = ar.running
    ? `运行中 · 实时延迟 ${Number(ar.rtt_ms || 0).toFixed(1)} ms · 负载 ↑${ar.ul_load_pct ?? 0}% / ↓${ar.dl_load_pct ?? 0}%`
    : '实时监测链路延迟变化，拥塞时自动调节整形速率防止缓冲膨胀';

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        const upVal = Number(upIn.value);
        const downVal = Number(downIn.value);
        if (!Number.isFinite(upVal) || upVal <= 0 || !Number.isFinite(downVal) || downVal <= 0) {
          ctx.store.toast('请填写大于 0 的上下行宽带带宽 (Mbps)', 'warn');
          return;
        }
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/traffic/qos', {
            enabled: enChk.checked,
            profile: activeScenarioId,
            upload_bit_s: Math.round(upVal * 1_000_000),
            download_bit_s: Math.round(downVal * 1_000_000),
            autorate: arChk.checked,
            tcp_cc: ccSel.value,
            aql_mode: aqlSel.value,
          });
          ctx.store.toast('QoS 与队列参数已保存并生效', 'ok');
          await reload();
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'grid-2', style: { gap: '12px' } },
      h('div', { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 600 } }, '启用 NPU 8 队列硬件 QoS'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '保障游戏、语音、网页优先转发，满载不卡顿')
        ),
        enChk
      ),
      h('div', { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 600 } }, '动态带宽调速 (Autorate)'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, arLiveHint)
        ),
        arChk
      )
    ),
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '宽带上行带宽 (Mbps)'), upIn),
      h('div', { class: 'field' }, h('label', null, '宽带下行带宽 (Mbps)'), downIn),
      h('div', { class: 'field' }, h('label', null, 'TCP 拥塞控制'), ccSel),
      h('div', { class: 'field' }, h('label', null, '无线 AQL 队列策略'), aqlSel)
    ),
    h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, saveBtn)
  );

  // Live NPU 8-Queue Traffic Progress Bar Visualization
  const queueRows = mergedQueues.map((q) => {
    const sharePct = totalBytes > 0
      ? (q.bytes / totalBytes) * 100
      : (totalFlows > 0 ? (q.flows / totalFlows) * 100 : 0);
    const barPct = sharePct > 0 ? Math.max(2, Math.min(100, sharePct)) : 0;
    const isSp = q.mode === 'strict_priority';

    return h(
      'div',
      {
        style: {
          padding: '12px 14px',
          borderRadius: '13px',
          background: 'var(--soft)',
          border: '1px solid var(--line)',
          display: 'flex',
          flexDirection: 'column',
          gap: '8px',
        },
      },
      h(
        'div',
        { class: 'spread', style: { gap: '8px' } },
        h(
          'div',
          { class: 'row', style: { gap: '8px' } },
          h('span', {
            class: 'mono',
            style: {
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              minWidth: '34px',
              height: '24px',
              padding: '0 8px',
              borderRadius: '8px',
              background: q.color,
              color: '#ffffff',
              fontWeight: 700,
              fontSize: '12px',
            },
          }, q.code),
          h('strong', { style: { fontSize: '13.5px', color: 'var(--ink)' } }, q.label),
          h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, q.desc)
        ),
        h(
          'div',
          { class: 'row', style: { gap: '8px' } },
          renderBadge(isSp ? 'info' : 'muted', isSp ? '严格优先 (SP)' : `加权轮询 · 权重 ${q.weight}`),
          h('span', { class: 'mono', style: { fontSize: '12.5px', fontWeight: 650, color: 'var(--ink)', minWidth: '48px', textAlign: 'right' } }, `${sharePct.toFixed(1)}%`)
        )
      ),
      h(
        'div',
        {
          style: {
            width: '100%',
            height: '9px',
            borderRadius: '999px',
            background: 'var(--border)',
            overflow: 'hidden',
          },
        },
        h('div', {
          style: {
            width: `${barPct.toFixed(1)}%`,
            height: '100%',
            borderRadius: '999px',
            background: q.color,
            transition: 'width 0.35s ease',
          },
        })
      ),
      h(
        'div',
        { class: 'spread', style: { fontSize: '12px', color: 'var(--muted)', gap: '10px' } },
        h('div', { class: 'row', style: { gap: '14px' } },
          h('span', null, '活跃流：', h('b', { class: 'mono', style: { color: 'var(--ink)' } }, `${fmtCount(q.flows)} 条`)),
          h('span', null, '累计流量：', h('b', { class: 'mono', style: { color: 'var(--ink)' } }, fmtMb(q.bytes))),
          h('span', null, '数据包：', h('b', { class: 'mono', style: { color: 'var(--ink)' } }, `${fmtCount(q.pkts)} 包`))
        ),
        h('span', { class: 'mono' }, isSp ? '调度权重：最高优先' : `调度权重：${q.weight}`)
      )
    );
  });

  const queueFooter = ar.running
    ? h(
      'div',
      { class: 'spread', style: { fontSize: '12.5px' } },
      h('span', null, `动态调速状态：${ar.state || '运行中'} · 实测有效速率 ↑${Math.round(Number(ar.ul_kbps || 0) / 1000)} Mbps / ↓${Math.round(Number(ar.dl_kbps || 0) / 1000)} Mbps`),
      h('span', { class: 'mono' }, `队列深度 ↑${ar.ul_qlen ?? 0} / ↓${ar.dl_qlen ?? 0}`)
    )
    : h('span', null, '数据实时采自 ZX279133 硬件调度队列计数器；Q0 始终享有严格优先转发权。');

  return h(
    'div',
    { class: 'stack' },
    scenarioBar,
    kpis,
    renderCard('智能流控与拥塞控制', form),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, 'NPU 8 队列实时流量可视化'),
        h('div', { class: 'row' },
          renderBadge(liveQueues.length > 0 ? 'ok' : 'muted', liveQueues.length > 0 ? '实时硬件计数' : '等待流量采样'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新队列')
        )
      ),
      h('div', { class: 'stack', style: { gap: '10px' } }, ...queueRows),
      queueFooter
    )
  );
}

// ── Tab 2: 应用识别 ───────────────────────────────────────────────────────

function openAppOverrideModal(ctx, { app, existing, detectedApps, onDone }) {
  const parsedExisting = existing ? parseOverrideReason(existing.reason) : { queue: '', note: '' };
  const initialAction = existing?.action && ['rate_limit', 'block', 'ignore'].includes(existing.action)
    ? existing.action
    : 'rate_limit';
  const defaultQueue = parsedExisting.queue || (app ? `Q${app.queue}` : 'Q2');

  const appNameIn = h('input', {
    class: 'input',
    placeholder: '输入应用名称或 ID，如 抖音、微信、Steam',
    value: app ? app.shortName : (existing?.app_id || ''),
  });

  const quickAppSel = (!app && detectedApps.length > 0)
    ? h(
      'select',
      {
        class: 'select',
        onChange: () => {
          if (quickAppSel.value) {
            appNameIn.value = quickAppSel.value;
            const picked = detectedApps.find((x) => x.shortName === quickAppSel.value);
            if (picked) queueSel.value = `Q${picked.queue}`;
          }
        },
      },
      h('option', { value: '' }, '从当前已识别应用中快速选择…'),
      ...detectedApps.map((a) => h('option', { value: a.shortName }, `${a.shortName} (${a.category} · Q${a.queue})`))
    )
    : null;

  const actionSel = h(
    'select',
    { class: 'select' },
    h('option', { value: 'rate_limit', selected: initialAction === 'rate_limit' }, '调整队列优先级 / 上下行限速'),
    h('option', { value: 'block', selected: initialAction === 'block' }, '阻断该应用流量'),
    h('option', { value: 'ignore', selected: initialAction === 'ignore' }, '忽略识别（放行纠偏）')
  );

  const queueSel = h(
    'select',
    { class: 'select' },
    ...QUEUE_META.map((q) =>
      h('option', { value: q.code, selected: defaultQueue === q.code }, `${q.code} · ${q.label} (${q.mode === 'strict_priority' ? '最高优先' : `权重 ${q.defaultWeight}`})`)
    )
  );

  const upIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 0,
    step: 'any',
    placeholder: '0 表示不限速',
    value: existing?.upload_bit_s ? String(Math.round((Number(existing.upload_bit_s) / 1e6) * 10) / 10) : '0',
  });
  const downIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 0,
    step: 'any',
    placeholder: '0 表示不限速',
    value: existing?.download_bit_s ? String(Math.round((Number(existing.download_bit_s) / 1e6) * 10) / 10) : '0',
  });
  const noteIn = h('input', {
    class: 'input',
    placeholder: '可选备注，如：优先保障会议语音 / 限制后台下载',
    value: parsedExisting.note,
  });

  const ratePresetBtns = [0, ...LIMIT_PRESETS].map((mbps) =>
    h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => {
          upIn.value = String(mbps);
          downIn.value = String(mbps);
        },
      },
      mbps === 0 ? '不限速' : `${mbps}M`
    )
  );

  const ratePanel = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    h('div', { class: 'field' }, h('label', null, '目标硬件调度队列 (Q0~Q7)'), queueSel),
    h(
      'div',
      { class: 'field' },
      h('label', null, '快捷限速预设'),
      h('div', { class: 'row', style: { gap: '6px' } }, ...ratePresetBtns)
    ),
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps，0 为不限)'), upIn),
      h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps，0 为不限)'), downIn)
    )
  );

  const syncPanelVis = () => {
    ratePanel.style.display = actionSel.value === 'rate_limit' ? 'flex' : 'none';
  };
  actionSel.addEventListener('change', syncPanelVis);
  syncPanelVis();

  const headerInfo = app
    ? h(
      'div',
      { class: 'switch-row' },
      h(
        'div',
        { class: 'row', style: { gap: '12px' } },
        renderAppIconSvg(app.shortName, app.catId),
        h('div', null,
          h('div', { style: { fontWeight: 660, fontSize: '15px' } }, app.shortName),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, `${app.category} · 当前队列 Q${app.queue} · 命中 ${fmtCount(app.hits)} 次`)
        )
      ),
      renderBadge(QUEUE_META[app.queue]?.tone || 'info', `Q${app.queue}`)
    )
    : h(
      'div',
      { class: 'stack', style: { gap: '10px' } },
      quickAppSel ? h('div', { class: 'field' }, h('label', null, '快速选择已识别应用'), quickAppSel) : null,
      h('div', { class: 'field' }, h('label', null, '应用名称 / 标识'), appNameIn)
    );

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    headerInfo,
    h('div', { class: 'field' }, h('label', null, '管控策略'), actionSel),
    ratePanel,
    h('div', { class: 'field' }, h('label', null, '规则备注（可选）'), noteIn)
  );

  const submitBtn = h('button', {
    type: 'button',
    class: 'btn btn-primary',
    onClick: async () => {
      const targetId = cleanField(app ? app.shortName : appNameIn.value);
      if (!targetId) {
        ctx.store.toast('请选择或输入应用名称', 'warn');
        return;
      }
      const action = actionSel.value;
      const upMbps = Math.max(0, Number(upIn.value || 0));
      const downMbps = Math.max(0, Number(downIn.value || 0));
      submitBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/traffic/apps/override', {
          app_id: targetId,
          action,
          queue: queueSel.value,
          upload_bit_s: action === 'rate_limit' ? Math.round(upMbps * 1_000_000) : 0,
          download_bit_s: action === 'rate_limit' ? Math.round(downMbps * 1_000_000) : 0,
          reason: formatOverrideReason(action, queueSel.value, noteIn.value),
        });
        ctx.store.closeModal();
        ctx.store.toast(`已保存「${targetId}」应用策略`, 'ok');
        if (onDone) await onDone();
      } catch (err) {
        ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        submitBtn.disabled = false;
      }
    },
  }, '保存规则');

  const footer = h(
    'div',
    { class: 'row' },
    existing ? h('button', {
      type: 'button',
      class: 'btn btn-danger',
      onClick: async () => {
        try {
          await ctx.api.post('/api/v2/traffic/apps/override', { app_id: existing.app_id, action: 'clear' });
          ctx.store.closeModal();
          ctx.store.toast(`已恢复「${existing.app_id}」默认策略`, 'ok');
          if (onDone) await onDone();
        } catch (err) {
          ctx.store.toast(`删除失败：${err?.message || err}`, 'danger');
        }
      },
    }, '移除规则') : null,
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    submitBtn
  );

  ctx.store.openModal('应用优先级与限速设置', body, footer);
}

async function renderAppsTab(ctx, reload, readOnly = false) {
  const data = await ctx.api.get('/api/v2/traffic/apps');
  const apps = aggregateAppHits(data.sqm_live, data.apps);
  const overrides = Array.isArray(data.overrides) ? data.overrides : [];

  const overrideMap = new Map();
  for (const ov of overrides) {
    const k = cleanField(ov.app_id).toLowerCase();
    if (k) overrideMap.set(k, ov);
  }

  const totalHits = apps.reduce((sum, a) => sum + a.hits, 0);
  const catCounts = new Map();
  for (const a of apps) {
    catCounts.set(a.category, (catCounts.get(a.category) || 0) + 1);
  }
  const categories = ['全部', ...Array.from(catCounts.entries()).sort((a, b) => b[1] - a[1]).map(([c]) => c)];

  let selectedCat = '全部';
  let keyword = '';
  const wallHost = h('div', null);
  const filterHost = h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } });

  function findOverrideForApp(app) {
    return overrideMap.get(app.shortName.toLowerCase())
      || overrideMap.get(app.fullName.toLowerCase())
      || (app.appId ? overrideMap.get(String(app.appId)) : null)
      || null;
  }

  function repaintWall() {
    while (wallHost.firstChild) wallHost.removeChild(wallHost.firstChild);
    const kw = keyword.trim().toLowerCase();
    const list = apps.filter((a) => {
      if (selectedCat !== '全部' && a.category !== selectedCat) return false;
      if (kw && !`${a.shortName} ${a.category} q${a.queue}`.toLowerCase().includes(kw)) return false;
      return true;
    });

    if (list.length === 0) {
      wallHost.appendChild(
        h('div', { class: 'empty-box' }, apps.length === 0
          ? '当前暂无已匹配的应用流量记录（空闲或均走常规硬件转发）'
          : '没有符合筛选条件的识别应用')
      );
      return;
    }

    const tiles = list.map((app) => {
      const ov = findOverrideForApp(app);
      const ovParsed = ov ? parseOverrideReason(ov.reason) : null;
      const effectiveQ = ovParsed?.queue || `Q${app.queue}`;
      const qIdx = Number(effectiveQ.slice(1)) || 0;
      const ovTag = ov
        ? (ov.action === 'block'
          ? renderBadge('danger', '已阻断')
          : ov.action === 'ignore'
            ? renderBadge('muted', '已放行')
            : renderBadge('warn', (ov.upload_bit_s || ov.download_bit_s) ? '已限速' : '已调优'))
        : null;

      return h(
        'button',
        {
          type: 'button',
          class: 'app-tile',
          style: {
            width: '100%',
            position: 'relative',
            borderColor: ov ? 'var(--hl-border)' : 'transparent',
          },
          onClick: () => {
            if (readOnly) {
              ctx.store.toast('只读回放态不支持修改应用策略', 'warn');
              return;
            }
            openAppOverrideModal(ctx, { app, existing: ov, detectedApps: apps, onDone: reload });
          },
        },
        renderAppIconSvg(app.shortName, app.catId),
        h('b', { style: { wordBreak: 'break-word' } }, app.shortName),
        h('div', { class: 'row', style: { gap: '4px', justifyContent: 'center' } },
          renderBadge(QUEUE_META[qIdx]?.tone || 'info', effectiveQ),
          h('small', { class: 'mono' }, `${fmtCount(app.hits)} 次`)
        ),
        ovTag || h('small', null, app.category)
      );
    });

    wallHost.appendChild(h('div', { class: 'apps-wall' }, ...tiles));
  }

  function repaintFilters() {
    while (filterHost.firstChild) filterHost.removeChild(filterHost.firstChild);
    for (const cat of categories) {
      const count = cat === '全部' ? apps.length : (catCounts.get(cat) || 0);
      filterHost.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `btn btn-sm ${selectedCat === cat ? 'btn-primary' : ''}`.trim(),
            onClick: () => {
              selectedCat = cat;
              repaintFilters();
              repaintWall();
            },
          },
          `${cat} (${count})`
        )
      );
    }
  }

  const searchIn = h('input', {
    class: 'input',
    style: { width: '210px', height: '32px' },
    placeholder: '搜索应用名称或队列…',
    onInput: (ev) => {
      keyword = ev.target.value;
      repaintWall();
    },
  });

  repaintFilters();
  repaintWall();

  const actionMeta = (act) => {
    if (act === 'block') return renderBadge('danger', '阻断流量');
    if (act === 'ignore') return renderBadge('muted', '忽略识别');
    return renderBadge('info', '优先级 / 限速');
  };

  const overrideTable = renderDataTable(
    [
      {
        key: 'app_id',
        label: '应用名称',
        render: (r) => h('div', { class: 'row', style: { gap: '10px' } },
          h('div', { style: { transform: 'scale(0.74)', transformOrigin: 'left center', width: '28px', height: '28px', display: 'flex', alignItems: 'center' } },
            renderAppIconSvg(r.app_id, 0)
          ),
          h('strong', null, r.app_id)
        ),
      },
      { key: 'action', label: '管控策略', render: (r) => actionMeta(r.action) },
      {
        key: 'queue',
        label: '指定队列',
        render: (r) => {
          const { queue } = parseOverrideReason(r.reason);
          if (!queue) return h('span', { style: { color: 'var(--muted)' } }, '跟随默认');
          const idx = Number(queue.slice(1)) || 0;
          return renderBadge(QUEUE_META[idx]?.tone || 'info', `${queue} ${QUEUE_META[idx]?.label || ''}`.trim());
        },
      },
      {
        key: 'limits',
        label: '上下行限速',
        mono: true,
        render: (r) => {
          if (r.action !== 'rate_limit') return '--';
          const up = Number(r.upload_bit_s || 0);
          const dn = Number(r.download_bit_s || 0);
          if (!up && !dn) return '不限速（仅调队列）';
          return `↑${up ? fmtBitRate(up) : '不限'} / ↓${dn ? fmtBitRate(dn) : '不限'}`;
        },
      },
      {
        key: 'note',
        label: '备注',
        render: (r) => parseOverrideReason(r.reason).note || '--',
      },
      {
        key: 'ops',
        label: '操作',
        align: 'right',
        render: (r) => h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
          h('button', {
            type: 'button',
            class: 'btn btn-sm',
            disabled: readOnly,
            onClick: () => {
              const matched = apps.find((a) => a.shortName.toLowerCase() === cleanField(r.app_id).toLowerCase()) || null;
              openAppOverrideModal(ctx, { app: matched, existing: r, detectedApps: apps, onDone: reload });
            },
          }, '编辑'),
          h('button', {
            type: 'button',
            class: 'btn btn-sm btn-danger',
            disabled: readOnly,
            onClick: async () => {
              try {
                await ctx.api.post('/api/v2/traffic/apps/override', { app_id: r.app_id, action: 'clear' });
                ctx.store.toast(`已删除「${r.app_id}」自定义规则`, 'ok');
                await reload();
              } catch (err) {
                ctx.store.toast(`删除失败：${err?.message || err}`, 'danger');
              }
            },
          }, '删除')
        ),
      },
    ],
    overrides,
    '暂无自定义应用纠偏或限速规则，点击上方任意应用卡片即可快速配置'
  );

  const lightMode = !data.heavy_software_dpi_enabled;
  const runtimeActive = Boolean(data.oaf_runtime_stats_present || apps.length > 0);

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('已识别活跃应用', String(apps.length), `累计识别命中 ${fmtCount(totalHits)} 次`, apps.length > 0 ? 'info' : 'neutral'),
      renderStatTile('识别模式', lightMode ? '精准 DNS / SNI' : '深度特征分析', runtimeActive ? '实时硬件流分类运行中' : '等待应用流量命中采样', lightMode && runtimeActive ? 'ok' : 'neutral'),
      renderStatTile('覆盖业务分类', String(catCounts.size), '自动匹配 Q0~Q7 调度队列', 'neutral'),
      renderStatTile('自定义纠偏规则', String(overrides.length), '手动优先级、限速与阻断策略', overrides.length > 0 ? 'warn' : 'neutral')
    ),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('div', null,
          h('h3', null, `实时应用识别墙 (${apps.length})`),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)', marginTop: '2px' } }, '点击任意应用卡片可调整硬件队列优先级或设置限速')
        ),
        h('div', { class: 'row' },
          h('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: readOnly,
            onClick: () => openAppOverrideModal(ctx, { app: null, existing: null, detectedApps: apps, onDone: reload }),
          }, '+ 添加规则'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新')
        )
      ),
      h(
        'div',
        { class: 'stack', style: { gap: '14px' } },
        h('div', { class: 'spread', style: { gap: '10px' } }, filterHost, searchIn),
        wallHost
      )
    ),
    renderCard(`自定义应用纠偏与限速规则 (${overrides.length})`, overrideTable)
  );
}

// ── Tab 3: 单机硬件限速 ───────────────────────────────────────────────────

function openLimitRuleModal(ctx, { mode, entry, clients, limitedMacs, onDone }) {
  const isEdit = mode === 'edit' && Boolean(entry);
  const initUp = isEdit
    ? Math.round(((entry.upload_bit_s ?? (entry.up_kbps || 0) * 1000) / 1e6) * 10) / 10
    : 50;
  const initDown = isEdit
    ? Math.round(((entry.download_bit_s ?? (entry.down_kbps || 0) * 1000) / 1e6) * 10) / 10
    : 50;

  const sortedClients = [...(clients || [])].sort((a, b) => {
    const ao = a.online ? 0 : 1;
    const bo = b.online ? 0 : 1;
    if (ao !== bo) return ao - bo;
    return String(a.hostname || a.ip || a.mac).localeCompare(String(b.hostname || b.ip || b.mac), 'zh-CN');
  });

  const macIn = h('input', {
    class: 'input mono',
    placeholder: 'AA:BB:CC:DD:EE:FF',
    value: isEdit ? String(entry.mac || '').toUpperCase() : '',
    disabled: isEdit,
  });

  const upIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 0,
    step: 'any',
    placeholder: '0 表示不限速',
    value: String(initUp),
  });
  const downIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 0,
    step: 'any',
    placeholder: '0 表示不限速',
    value: String(initDown),
  });

  let selectedOnline = isEdit ? (entry.online !== false) : true;
  let deviceSel = null;

  if (!isEdit) {
    const firstAvail = sortedClients.find((c) => c.mac && !limitedMacs.has(normalizeMac(c.mac))) || sortedClients[0] || null;
    if (firstAvail && firstAvail.mac) {
      macIn.value = String(firstAvail.mac).toUpperCase();
      selectedOnline = firstAvail.online !== false;
    }

    deviceSel = h(
      'select',
      {
        class: 'select',
        onChange: () => {
          const val = deviceSel.value;
          if (!val) {
            macIn.value = '';
            selectedOnline = true;
            macIn.focus();
            return;
          }
          macIn.value = val.toUpperCase();
          const picked = sortedClients.find((c) => normalizeMac(c.mac) === normalizeMac(val));
          selectedOnline = picked ? picked.online !== false : true;
          if (picked && (picked.upload_bit_s || picked.download_bit_s)) {
            upIn.value = String(Math.round((Number(picked.upload_bit_s || 0) / 1e6) * 10) / 10);
            downIn.value = String(Math.round((Number(picked.download_bit_s || 0) / 1e6) * 10) / 10);
          }
        },
      },
      ...sortedClients.map((c) => {
        const norm = normalizeMac(c.mac);
        const tag = limitedMacs.has(norm) ? ' [已限速]' : (c.online ? '' : ' [离线]');
        const label = `${c.hostname || '未命名设备'} (${c.ip || '无 IP'}) · ${String(c.mac || '').toUpperCase()}${tag}`;
        return h('option', { value: c.mac, selected: firstAvail && firstAvail.mac === c.mac }, label);
      }),
      h('option', { value: '', selected: !firstAvail }, '手动输入 MAC 地址…')
    );
  }

  const presetBtns = [];
  function highlightPreset(mbps) {
    for (const item of presetBtns) {
      item.el.className = `btn btn-sm ${item.val === mbps ? 'btn-primary' : ''}`.trim();
    }
  }
  for (const mbps of LIMIT_PRESETS) {
    const btn = h(
      'button',
      {
        type: 'button',
        class: `btn btn-sm ${initUp === mbps && initDown === mbps ? 'btn-primary' : ''}`.trim(),
        onClick: () => {
          upIn.value = String(mbps);
          downIn.value = String(mbps);
          highlightPreset(mbps);
        },
      },
      `${mbps}M`
    );
    presetBtns.push({ val: mbps, el: btn });
  }

  const matchedClient = isEdit
    ? (clients || []).find((c) => normalizeMac(c.mac) === normalizeMac(entry.mac))
    : null;

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    isEdit
      ? h('div', { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 640 } }, matchedClient?.hostname || '终端设备'),
          h('div', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--muted)' } }, `${matchedClient?.ip ? `${matchedClient.ip} · ` : ''}${String(entry.mac || '').toUpperCase()}`)
        ),
        entry.slot != null ? renderBadge('info', `硬件槽位 #${entry.slot}`) : renderBadge('muted', '待分配')
      )
      : h('div', { class: 'stack', style: { gap: '12px' } },
        h('div', { class: 'field' }, h('label', null, '选择在线设备（无需手打 MAC）'), deviceSel),
        h('div', { class: 'field' }, h('label', null, '终端 MAC 地址'), macIn)
      ),
    h(
      'div',
      { class: 'field' },
      h('label', null, '快捷限速预设（上下行一键填入）'),
      h('div', { class: 'row', style: { gap: '8px' } }, ...presetBtns.map((p) => p.el))
    ),
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps)'), upIn),
      h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps)'), downIn)
    )
  );

  const submitBtn = h('button', {
    type: 'button',
    class: 'btn btn-primary',
    onClick: async () => {
      const mac = normalizeMac(isEdit ? entry.mac : macIn.value);
      if (!mac) {
        ctx.store.toast('请输入合法的单播 MAC 地址，例如 AA:BB:CC:DD:EE:FF', 'warn');
        return;
      }
      const upMbps = Math.max(0, Number(upIn.value || 0));
      const downMbps = Math.max(0, Number(downIn.value || 0));
      if (upMbps <= 0 && downMbps <= 0) {
        ctx.store.toast('请至少设置上行或下行限速值（大于 0 Mbps）', 'warn');
        return;
      }
      submitBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/traffic/limits', {
          mac,
          upload_bit_s: Math.round(upMbps * 1_000_000),
          download_bit_s: Math.round(downMbps * 1_000_000),
          online: selectedOnline,
        });
        ctx.store.closeModal();
        ctx.store.toast(isEdit ? '终端硬件限速已更新' : '终端硬件限速已添加', 'ok');
        if (onDone) await onDone();
      } catch (err) {
        const msg = err?.isSlotExhausted?.()
          ? '32 个硬件限速槽位已满，请先移除空闲规则后再添加'
          : `保存失败：${err?.message || err}`;
        ctx.store.toast(msg, 'danger');
        submitBtn.disabled = false;
      }
    },
  }, isEdit ? '保存修改' : '确认添加');

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    submitBtn
  );

  ctx.store.openModal(isEdit ? '编辑终端硬件限速' : '添加终端限速', body, footer);
}

async function renderLimitsTab(ctx, reload, readOnly = false) {
  const [data, cliRes] = await Promise.all([
    ctx.api.get('/api/v2/traffic/limits'),
    ctx.api.get('/api/v2/clients/list').catch(() => ({ clients: [] })),
  ]);

  const entries = data.entries || data.slots || [];
  const clients = Array.isArray(cliRes?.clients) ? cliRes.clients : [];
  const clientByMac = new Map();
  for (const c of clients) {
    const norm = normalizeMac(c.mac);
    if (norm) clientByMac.set(norm, c);
  }
  const limitedMacs = new Set(entries.map((e) => normalizeMac(e.mac)).filter(Boolean));

  const used = data.used ?? entries.length;
  const max = data.max ?? 32;
  const remaining = data.remaining ?? Math.max(0, max - used);

  const renderSlotState = (r) => {
    if (r.error) return renderBadge('danger', '下发异常');
    if (r.programmed) return renderBadge('ok', '硬件生效');
    if (r.online === false) return renderBadge('muted', '设备离线');
    return renderBadge('info', '等待同步');
  };

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('已用硬件槽位', `${used} / ${max}`, 'ZX279133 线速硬件令牌桶', used >= max ? 'warn' : 'info'),
      renderStatTile('剩余可用槽位', String(remaining), `在线终端 ${clients.filter((c) => c.online).length} 台可选`, remaining === 0 ? 'danger' : 'ok'),
      renderStatTile('超额保护策略', '严格上限', '满 32 台上限时拒绝降级软件限速', 'neutral')
    ),
    used >= max
      ? renderAlert('warn', '硬件限速槽位已满 (32 / 32)', '为保障线速转发性能，系统不会静默降级为软件限速；请先移除不再需要的终端限速规则。')
      : null,
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, `单机硬件限速列表 (${entries.length})`),
        h('div', { class: 'row' },
          h('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: readOnly || used >= max,
            onClick: () => openLimitRuleModal(ctx, { mode: 'add', entry: null, clients, limitedMacs, onDone: reload }),
          }, '+ 添加终端限速'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新')
        )
      ),
      renderDataTable(
        [
          { key: 'slot', label: '槽位', mono: true, render: (r) => (r.slot != null ? `#${r.slot}` : '待分配') },
          {
            key: 'mac',
            label: '终端设备 / MAC',
            render: (r) => {
              const cli = clientByMac.get(normalizeMac(r.mac));
              return h('div', null,
                h('div', { style: { fontWeight: 620 } }, cli?.hostname || '未命名终端',
                  cli?.ip ? h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)', marginLeft: '8px', fontWeight: 400 } }, cli.ip) : null
                ),
                h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, String(r.mac || '').toUpperCase())
              );
            },
          },
          {
            key: 'upload_bit_s',
            label: '上行上限',
            mono: true,
            render: (r) => {
              const bps = r.upload_bit_s ?? (r.up_kbps || 0) * 1000;
              return bps > 0 ? fmtBitRate(bps) : '不限速';
            },
          },
          {
            key: 'download_bit_s',
            label: '下行上限',
            mono: true,
            render: (r) => {
              const bps = r.download_bit_s ?? (r.down_kbps || 0) * 1000;
              return bps > 0 ? fmtBitRate(bps) : '不限速';
            },
          },
          { key: 'state', label: '状态', render: renderSlotState },
          {
            key: 'ops',
            label: '操作',
            align: 'right',
            render: (r) => h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
              h('button', {
                type: 'button',
                class: 'btn btn-sm',
                disabled: readOnly,
                onClick: () => openLimitRuleModal(ctx, { mode: 'edit', entry: r, clients, limitedMacs, onDone: reload }),
              }, '编辑'),
              h('button', {
                type: 'button',
                class: 'btn btn-sm btn-danger',
                disabled: readOnly,
                onClick: async () => {
                  const cleanMac = normalizeMac(r.mac) || cleanField(r.mac);
                  try {
                    await ctx.api.del(`/api/v2/traffic/limits?mac=${cleanMac}`, { mac: cleanMac });
                    ctx.store.toast('已移除终端硬件限速', 'ok');
                    await reload();
                  } catch (err) {
                    ctx.store.toast(`移除失败：${err?.message || err}`, 'danger');
                  }
                },
              }, '移除')
            ),
          },
        ],
        entries,
        '当前暂无单机硬件限速规则，点击右上角「+ 添加终端限速」可从在线设备直接选择'
      )
    )
  );
}

// ── Tab 4: 策略分流 ───────────────────────────────────────────────────────

function openRoutingRuleModal(ctx, wanOptions, existingRules, onDone) {
  const nameIn = h('input', { class: 'input', placeholder: '例如：办公网段走主线、游戏服务器分流' });
  const srcIn = h('input', { class: 'input mono', placeholder: '留空表示全部终端，如 192.168.1.100 或 192.168.1.0/24' });
  const dstIn = h('input', { class: 'input mono', placeholder: '如 10.0.0.0/8、1.1.1.1 或 example.com' });
  const wanSel = h(
    'select',
    { class: 'select' },
    ...wanOptions.map((w) => h('option', { value: w.id }, w.label))
  );

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h('div', { class: 'field' }, h('label', null, '规则名称'), nameIn),
    h('div', { class: 'field' }, h('label', null, '源 IP / 网段（可选）'), srcIn),
    h('div', { class: 'field' }, h('label', null, '目标网段 / 域名'), dstIn),
    h('div', { class: 'field' }, h('label', null, '指定出口线路'), wanSel)
  );

  const submitBtn = h('button', {
    type: 'button',
    class: 'btn btn-primary',
    onClick: async () => {
      const name = cleanField(nameIn.value);
      const src = cleanField(srcIn.value);
      const dst = cleanField(dstIn.value);
      const targetWan = cleanField(wanSel.value || 'wan');
      if (!name) {
        ctx.store.toast('请输入分流规则名称', 'warn');
        return;
      }
      if (!src && !dst) {
        ctx.store.toast('请至少填写源 IP/网段或目标网段/域名', 'warn');
        return;
      }
      const matchExpr = src && dst ? `${src} -> ${dst}` : (src ? `src:${src}` : dst);
      submitBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/traffic/routing', {
          name,
          src,
          dst,
          match: matchExpr,
          target_wan: targetWan,
        });
        const nextLocal = [
          ...existingRules.filter((r) => r.name !== name),
          { name, src, dst, match: matchExpr, target_wan: targetWan },
        ];
        saveLocalPbrRules(nextLocal);
        ctx.store.closeModal();
        ctx.store.toast(`分流规则「${name}」已添加`, 'ok');
        if (onDone) await onDone();
      } catch (err) {
        ctx.store.toast(`添加失败：${err?.message || err}`, 'danger');
        submitBtn.disabled = false;
      }
    },
  }, '保存分流规则');

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    submitBtn
  );

  ctx.store.openModal('新增策略分流规则', body, footer);
}

async function renderRoutingTab(ctx, reload, readOnly = false) {
  const [data, mwRes, ifRes] = await Promise.all([
    ctx.api.get('/api/v2/traffic/routing'),
    ctx.api.get('/api/v2/wan/multiwan').catch(() => ({ lines: [] })),
    ctx.api.get('/api/v2/wan/interfaces').catch(() => ({ interfaces: [] })),
  ]);

  const wanMap = new Map();
  for (const l of (mwRes?.lines || [])) {
    const id = cleanField(l.logical_wan_id || l.name);
    if (!id) continue;
    wanMap.set(id, {
      id,
      up: Boolean(l.link_up),
      label: `${id.toUpperCase()} · ${(l.proto || 'WAN').toUpperCase()}${l.link_up ? '（在线）' : '（未连接）'}`,
    });
  }
  for (const inf of (ifRes?.interfaces || [])) {
    const id = cleanField(inf.name);
    if (!id || id === 'loopback' || id === 'lan' || wanMap.has(id)) continue;
    if (/^(wan|wwan|wg|vpn|pppoe|usb)/i.test(id)) {
      const up = inf.operstate === 'up';
      wanMap.set(id, {
        id,
        up,
        label: `${id.toUpperCase()} · ${(inf.proto || '接口').toUpperCase()}${up ? '（在线）' : ''}`,
      });
    }
  }
  if (wanMap.size === 0) {
    wanMap.set('wan', { id: 'wan', up: true, label: 'WAN · 主宽带出口' });
    wanMap.set('wan2', { id: 'wan2', up: false, label: 'WAN2 · 备用宽带出口' });
  }
  const wanOptions = Array.from(wanMap.values());
  const onlineWans = wanOptions.filter((w) => w.up).length;

  const hasServerRuleField = Array.isArray(data.rules) || Array.isArray(data.policies);
  const rules = hasServerRuleField
    ? (data.rules || data.policies || []).map(parsePbrRule)
    : loadLocalPbrRules().map(parsePbrRule);
  const isolatedPlane = data.ct_mark_exclusive_sqm !== false;

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('策略分流规则', `${rules.length} 条`, '按源网段、目标网段或域名引导出口', rules.length > 0 ? 'info' : 'neutral'),
      renderStatTile('可用出口线路', `${wanOptions.length} 条`, `${onlineWans} 条在线 · ${wanOptions.map((w) => w.id.toUpperCase()).join(' / ')}`, onlineWans > 0 ? 'ok' : 'neutral'),
      renderStatTile('流控协同隔离', isolatedPlane ? '独立标记平面' : '待检测', isolatedPlane ? '策略分流与 QoS 硬件队列互不冲突' : '等待策略通道状态同步', isolatedPlane ? 'ok' : 'neutral')
    ),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, `策略分流规则 (${rules.length})`),
        h('div', { class: 'row' },
          h('button', {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: readOnly,
            onClick: () => openRoutingRuleModal(ctx, wanOptions, rules, reload),
          }, '+ 新增分流规则'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新')
        )
      ),
      renderDataTable(
        [
          { key: 'name', label: '规则名称', render: (r) => h('strong', null, r.name) },
          { key: 'src', label: '源 IP / 网段', mono: true, render: (r) => r.src || '全部内网' },
          { key: 'dst', label: '目标网段 / 域名', mono: true, render: (r) => r.dst || r.match || '--' },
          {
            key: 'target_wan',
            label: '指定出口线路',
            render: (r) => {
              const found = wanMap.get(r.target_wan);
              return renderBadge(found?.up ? 'ok' : 'info', String(r.target_wan || 'wan').toUpperCase());
            },
          },
          {
            key: 'del',
            label: '操作',
            align: 'right',
            render: (r) => h('button', {
              type: 'button',
              class: 'btn btn-sm btn-danger',
              disabled: readOnly,
              onClick: async () => {
                try {
                  await ctx.api.del(`/api/v2/traffic/routing?name=${encodeURIComponent(r.name)}`, { name: r.name });
                } catch (err) {
                  if (err?.status !== 404 && err?.status !== 405) {
                    ctx.store.toast(`删除失败：${err?.message || err}`, 'danger');
                    return;
                  }
                }
                const remaining = rules.filter((item) => item.name !== r.name);
                saveLocalPbrRules(remaining);
                ctx.store.toast(`已删除分流规则「${r.name}」`, 'ok');
                await reload();
              },
            }, '删除'),
          },
        ],
        rules,
        '当前使用默认主路由表，点击右上角「+ 新增分流规则」可按源 IP、目标网段或域名指定出口线路'
      )
    )
  );
}

// ── View Entry ────────────────────────────────────────────────────────────

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'lowlat' ? 'qos' : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'qos';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`traffic/${id}`)));
  wrap.appendChild(host);

  async function paint() {
    while (host.firstChild) host.removeChild(host.firstChild);
    const readOnly = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    if (readOnly) {
      host.appendChild(renderAlert('info', '只读回放态', '当前处于运行回放模式，流控参数与规则编辑操作已自动锁定。'));
    }
    try {
      if (active === 'qos') host.appendChild(await renderQosTab(ctx, paint, readOnly));
      else if (active === 'apps') host.appendChild(await renderAppsTab(ctx, paint, readOnly));
      else if (active === 'limits') host.appendChild(await renderLimitsTab(ctx, paint, readOnly));
      else host.appendChild(await renderRoutingTab(ctx, paint, readOnly));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return wrap;
}
