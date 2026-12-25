// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 5.0 Unified Sub-ONT Full Control Console (FTTR OMCI + EasyMesh 1905.1 + ZTE OEM 0x0B)

import {
  h,
  clearEl,
  copyText,
  fmtBytes,
  fmtDuration,
  renderAlert as alrt,
  renderBadge as bdg,
  renderSignalBars,
  renderTabs,
} from '../../lib/ui-kit.js';

const MESH_API = '/api/wireless/mesh';
const FTTR_API = '/api/wireless/fttr';
const FTTR_ONU_API = '/api/wireless/fttr/onu';
const FTTR_MIB_API = '/api/wireless/fttr/mib';

const ROOMS = ['客厅', '主卧', '次卧', '书房', '餐厅', '阳台', '走廊'];
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

const CH_2G = [
  ['auto', '自动 (Auto)'],
  ...Array.from({ length: 13 }, (_, i) => [String(i + 1), `CH ${i + 1}`]),
];
const CH_5G = [
  ['auto', '自动 (Auto)'],
  ...[36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165].map((c) => [String(c), `CH ${c}`]),
];
const CH_6G = [
  ['auto', '自动 (Auto)'],
  ...[1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61].map((c) => [String(c), `CH ${c}`]),
];
const HT_2G = [
  ['auto', '自动 (Auto)'],
  ['HT20', 'HT20 (20 MHz)'],
  ['HT40', 'HT40 (40 MHz)'],
  ['HE20', 'HE20 (20 MHz)'],
  ['HE40', 'HE40 (40 MHz)'],
];
const HT_5G = [
  ['auto', '自动 (Auto)'],
  ['HE20', 'HE20 (20 MHz)'],
  ['HE40', 'HE40 (40 MHz)'],
  ['HE80', 'HE80 (80 MHz)'],
  ['HE160', 'HE160 (160 MHz)'],
  ['VHT80', 'VHT80 (80 MHz)'],
  ['EHT80', 'EHT80 (80 MHz)'],
  ['EHT160', 'EHT160 (160 MHz)'],
];
const POWER_LEVEL_OPTS = [
  ['', '按 dBm / 自动'],
  ['high', '高功率 (high)'],
  ['middle', '中功率 (middle)'],
  ['low', '低功率 (low)'],
];
const POWER_LEVEL_LABELS = { high: '高功率', middle: '中功率', low: '低功率' };
const CFG_ERR_LABELS = {
  channel: '信道不支持',
  mode: '频宽模式不支持',
  backhaul: '回程保护',
  write: '写入失败',
  noradio: '无对应射频',
  caps: '能力不支持',
};
const TXP_OPTS = [
  ['auto', '自动 (跟随节点默认)'],
  ['23', '23 dBm (高功率)'],
  ['20', '20 dBm (标准满功)'],
  ['17', '17 dBm (均衡)'],
  ['14', '14 dBm (节能)'],
  ['10', '10 dBm (低干扰)'],
  ['6', '6 dBm (近距)'],
];
const UNI_SPD_OPTS = [
  ['auto', '自动协商 (Auto)'],
  ['1000f', '1000M 全双工'],
  ['100f', '100M 全双工'],
  ['100h', '100M 半双工'],
  ['10f', '10M 全双工'],
  ['10h', '10M 半双工'],
];
const RATE_PRESETS = [
  [0, '不限'],
  [100, '100M'],
  [300, '300M'],
  [500, '500M'],
  [1000, '1000M'],
];
const ASSOC_DUR_OPTS = [
  ['60', '60 秒'],
  ['180', '180 秒 (3分)'],
  ['300', '300 秒 (5分)'],
];
const PROTO_LABELS = {
  zte_oem: 'ZTE FTTR',
  easymesh: 'EasyMesh',
  owrt_ubus: 'QWRT / OpenWrt',
  aimesh: 'ASUS AiMesh',
  tplink_tpds: 'TP-Link TPDS',
  zml2: 'ZMesh L2',
  zmesh_ext: 'ZMesh 扩展',
};
const OMCI_ME_NAMES = {
  2: 'ONU Data',
  5: 'Cardholder',
  6: 'Circuit Pack',
  7: 'Software Image',
  11: 'PPTP Ethernet UNI',
  24: 'Ethernet PMHD',
  45: 'MAC Bridge Service Profile',
  47: 'MAC Bridge Port Config',
  48: 'MAC Bridge Port Designation',
  78: 'VLAN Tagging Operation',
  79: 'MAC Bridge Port Filter Table',
  84: 'VLAN Tagging Filter',
  89: 'Ethernet PMHD 2',
  91: 'PPTP 802.11 UNI',
  92: '802.11 站点管理 1',
  93: '802.11 站点管理 2',
  94: '802.11 通用配置',
  95: '802.11 MAC/PHY 运维',
  131: 'OLT-G',
  134: 'IPv4 主机配置',
  171: 'Extended VLAN Tagging',
  247: 'ZTE 设备能力',
  253: 'UNI 扩展 / 环路检测',
  256: 'ONU-G',
  257: 'ONU2-G',
  262: 'T-CONT',
  263: 'ANI-G (光功率/测距)',
  264: 'UNI-G',
  266: 'GEM Interworking TP',
  268: 'GEM Port Network CTP',
  272: 'GAL Ethernet Profile',
  277: 'Priority Queue',
  278: '流量调度器 (Traffic Scheduler)',
  280: 'Traffic Descriptor (限速)',
  281: 'Multicast GEM Interworking TP',
  296: 'Ethernet Frame Extended PM',
  309: 'Multicast Ops Profile',
  310: 'Multicast Subscriber Config',
  312: 'FEC PMHD',
  329: 'VEIP (虚拟以太网接口)',
  332: '增强安全控制 (OMCI Sec)',
  334: 'Ethernet Frame Extended PM',
  340: 'BBF TR-069 管理服务器',
  341: 'GEM Port Network CTP PM',
  347: 'IPv6 主机配置',
  65307: 'ZTE 射频私有 ME',
  65314: 'ZTE Wi-Fi VAP 私有配置',
  65315: 'ZTE Wi-Fi VAP 私有策略',
  65320: 'ZTE PON/ANI 扩展 ME',
  65529: 'CTC 扩展能力 ME',
  65530: 'CTC LOID 认证 ME',
};
const FRAME_TYPE_NAMES = {
  '0x000B': 'ZTE OEM 0x0B',
  '0x0B': 'ZTE OEM 0x0B',
  '0x0000': 'Topology Discovery',
  '0x0002': 'Topology Query',
  '0x0003': 'Topology Response',
  '0x8002': 'AP Capability Report',
  '0x8003': 'MAP Policy Config',
  '0x8004': 'Channel Pref Query',
  '0x8005': 'Channel Pref Report',
  '0x8006': 'Channel Selection Req',
  '0x8007': 'Channel Selection Resp',
  '0x8008': 'Operating Channel Report',
  '0x800B': 'AP Metrics Query',
  '0x800C': 'AP Metrics Response',
  '0x800D': 'Associated STA Link Query',
  '0x800E': 'Associated STA Link Resp',
  '0x8014': 'Client Steering Request',
  '0x8015': 'Client Steering BTM Report',
  '0x8016': 'Client Assoc Control',
};

const cls = (c, ...ch) => h('div', { class: c }, ...ch);
const row = (g, ...ch) => h('div', { class: 'row', style: { gap: `${g}px`, flexWrap: 'wrap' } }, ...ch);
const spr = (g, ...ch) => h('div', { class: 'spread', style: { gap: `${g}px`, flexWrap: 'wrap' } }, ...ch);
const fld = (l, el, hint) => h('div', { class: 'field' }, h('label', null, l), el, hint ? h('small', { class: 'hint' }, hint) : null);
const btn = (t, c, dis, onClick) => h('button', { type: 'button', class: c ? `btn ${c}` : 'btn', disabled: !!dis, onClick }, t);
const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}` });
const inp = (o) => h('input', { class: 'input', ...o });
const sel = (opts, val, dis) => {
  const s = h('select', { class: 'select', disabled: !!dis });
  const cur = String(val ?? '');
  for (const [v, l, d] of opts) {
    s.appendChild(h('option', { value: String(v), selected: String(v) === cur, disabled: !!d }, l));
  }
  if (cur && !opts.some(([v]) => String(v) === cur)) {
    s.appendChild(h('option', { value: cur, selected: true }, cur));
  }
  const optsList = Array.from(s.options || s.children || []);
  s.value = cur && optsList.some((o) => o.value === cur) ? cur : String(opts[0]?.[0] ?? '');
  return s;
};
const kvList = (rows, cols = 'minmax(108px, 140px) minmax(0, 1fr)') =>
  h('dl', { class: 'kv-list', style: { gridTemplateColumns: cols } },
    ...rows.filter(Boolean).flatMap(([k, v, m]) => [h('dt', null, k), h('dd', m ? { class: 'mono' } : null, v)]));

const metricTile = (label, value, sub, tone = '') =>
  h('div', { class: `subont-metric${tone ? ` is-${tone}` : ''}` },
    h('div', { class: 'subont-metric-label' }, label),
    h('div', { class: 'subont-metric-value' }, value),
    sub ? h('div', { class: 'subont-metric-sub' }, sub) : null
  );

const nMac = (m) => String(m || '').trim().replace(/-/g, ':').toLowerCase();
const nSn = (s) => String(s || '').trim().toUpperCase();
const macOf = (n) => String(n?.al_mac || n?.mac || n?.br_mac || '').trim();
const onuIdOf = (o, n) => {
  const raw = o?.onu_id ?? o?.['编号'] ?? n?.onu_id;
  if (raw === null || raw === undefined || raw === '') return null;
  const num = Number(raw);
  return Number.isFinite(num) && num >= 0 ? num : null;
};

export function isOltRxUnsupported(obj) {
  if (!obj || typeof obj !== 'object') return true;
  if (obj.olt_rx_supported === false) return true;
  const raw = obj.olt_rx_dbm ?? obj['主光口回光dBm'];
  if (raw === null || raw === undefined || raw === '') return true;
  const n = Number(raw);
  return !Number.isFinite(n) || n <= -39.9;
}

export function fmtOltRxText(obj, fallback = '未采样') {
  if (isOltRxUnsupported(obj)) return fallback;
  const raw = obj.olt_rx_dbm ?? obj['主光口回光dBm'];
  return `${Number(raw).toFixed(2)} dBm`;
}

function fmtRateMbps(v) {
  const n = Number(v || 0);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n >= 9500) return '10G';
  if (n >= 4500) return '5G';
  if (n >= 2300) return '2.5G';
  if (n >= 950 && n <= 1050) return '1G';
  return `${Math.round(n)}M`;
}

const finNum = (v) => (v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null);

function normBandKey(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === '5gh') return '5gh';
  if (/6g|6\s*ghz|radio2|phy2/.test(s)) return '6g';
  if (/5g|5\s*ghz|radio1|phy1/.test(s)) return '5g';
  return '2g';
}

function bandLabel(raw) {
  const k = normBandKey(raw);
  if (k === '5gh') return '5 GHz (高频)';
  return k === '6g' ? '6 GHz' : k === '5g' ? '5 GHz' : '2.4 GHz';
}

function buildSupportedChannelOpts(r, bKey) {
  if (Array.isArray(r?.supported_channels) && r.supported_channels.length > 0) {
    const seen = new Set();
    const out = [];
    for (const raw of r.supported_channels) {
      const s = String(raw ?? '').trim().toLowerCase();
      if (!s) continue;
      const val = s === '0' || s === 'auto' ? 'auto' : s;
      if (seen.has(val)) continue;
      seen.add(val);
      out.push([val, val === 'auto' ? '自动 (Auto)' : `CH ${val}`]);
    }
    if (out.length) return out;
  }
  return bKey === '6g' ? CH_6G : (bKey === '5g' || bKey === '5gh') ? CH_5G : CH_2G;
}

function buildSupportedHtmodeOpts(r, bKey) {
  if (Array.isArray(r?.supported_htmodes) && r.supported_htmodes.length > 0) {
    const seen = new Set(['auto']);
    const out = [['auto', '自动 (Auto)']];
    for (const raw of r.supported_htmodes) {
      const s = String(raw ?? '').trim();
      if (!s || seen.has(s.toLowerCase())) continue;
      seen.add(s.toLowerCase());
      out.push([s, s]);
    }
    if (out.length > 1) return out;
  }
  return bKey === '2g' ? HT_2G : HT_5G;
}

function backhaulBadge(node, onu) {
  const raw = String(node?.backhaul_type || node?.backhaul || '').toLowerCase();
  const spd = fmtRateMbps(node?.link_tx_mbps || node?.tx_mbps || node?.link_rx_mbps || node?.rx_mbps);
  if (raw === 'fttr' || raw.includes('光') || (!raw && onu)) {
    return { tone: 'ok', label: `FTTR 光纤${spd ? ` · ${spd}` : ''}` };
  }
  if (/wireless|wifi|wlan|4addr|wds|11s|无线/.test(raw)) {
    const r = node?.link_rssi_dbm ?? node?.rssi;
    const okR = r != null && Number.isFinite(+r) && +r !== 0;
    return { tone: okR && +r < -75 ? 'warn' : 'info', label: `无线回程${okR ? ` · ${Math.round(+r)} dBm` : ''}` };
  }
  if (/eth|wired|ethernet|lan|有线/.test(raw)) {
    const bp = node?.backhaul_port ? `${String(node.backhaul_port).toUpperCase()} ` : '';
    return { tone: 'ok', label: `${bp}有线回程${spd ? ` · ${spd}` : ''}` };
  }
  return { tone: 'muted', label: raw && raw !== 'unknown' ? raw : '回程未知' };
}

function protoBadge(node, onu) {
  const id = String(node?.proto_id || node?.protocol || '').trim();
  if (node?.protocol_label) return node.protocol_label;
  if (id && PROTO_LABELS[id]) return PROTO_LABELS[id];
  if (id) return id;
  if (onu) return 'ZTE FTTR';
  return 'EasyMesh';
}

function omciStateMeta(onu, node) {
  const blocked = Boolean(onu?.blocked ?? node?.fttr_blocked);
  if (blocked) return { tone: 'danger', label: '已隔离' };
  const raw = String(onu?.omci_state || onu?.state || onu?.['状态'] || node?.fttr_state || '').trim();
  if (!raw) return null;
  if (/omci_synced|omci|已桥接/i.test(raw)) return { tone: 'ok', label: 'OMCI_SYNCED' };
  if (/o5|online|active|在线/i.test(raw)) return { tone: 'ok', label: raw || 'O5_ONLINE' };
  if (/o4|o3|o2|rang|discov|测距|认证/i.test(raw)) return { tone: 'info', label: raw };
  if (/rogue|isolat|block|阻断|隔离/i.test(raw)) return { tone: 'danger', label: '已隔离' };
  if (onu?.online === false || /offline|离线/i.test(raw)) return { tone: 'muted', label: '离线' };
  return { tone: 'info', label: raw };
}

function extractFttrOnus(data) {
  const olt = data?.olt_live || null;
  for (const c of [olt?.['从光猫列表'], olt?.onus?.['从光猫列表'], data?.onus_live?.['从光猫列表'], data?.onus?.['从光猫列表'], olt?.onus, data?.onus]) {
    if (Array.isArray(c)) return c;
  }
  return [];
}

function normModelKey(s) {
  return String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

export function matchOnuForNode(node, onus) {
  if (!node || !Array.isArray(onus) || !onus.length) return null;
  const nOnuId = onuIdOf(null, node);
  if (nOnuId != null) {
    const byId = onus.find((o) => onuIdOf(o, null) === nOnuId);
    if (byId) return byId;
  }
  const nodeSns = [nSn(node.gpon_sn), nSn(node.serial_number), nSn(node.sn)].filter(Boolean);
  if (nodeSns.length) {
    const bySn = onus.find((o) => {
      const osn = nSn(o.sn || o['序列号'] || o.serial);
      return osn && nodeSns.some((s) => s === osn || s.endsWith(osn) || osn.endsWith(s));
    });
    if (bySn) return bySn;
  }
  const al = nMac(macOf(node));
  if (al) {
    const byMac = onus.find((o) => nMac(o.al_mac || o.mac) === al);
    if (byMac) return byMac;
  }
  const isFttr = String(node.backhaul_type || node.backhaul || '').toLowerCase() === 'fttr'
    || String(node.proto_id || node.protocol || '').toLowerCase() === 'zte_oem'
    || String(node.backhaul_port || '').toLowerCase().startsWith('fttr');
  if (!isFttr) return null;
  const mk = normModelKey(node.model);
  if (mk) {
    const sameMdl = onus.filter((o) => normModelKey(o.model) === mk);
    if (sameMdl.length === 1) return sameMdl[0];
  }
  const onlineOnus = onus.filter((o) => o.online && !o.blocked);
  if (onlineOnus.length === 1 && node.online !== false) return onlineOnus[0];
  if (onus.length === 1) return onus[0];
  return null;
}

export function matchNodeForOnu(onu, nodes) {
  if (!onu || !Array.isArray(nodes) || !nodes.length) return null;
  const oid = onuIdOf(onu, null);
  const osn = nSn(onu.sn || onu['序列号'] || onu.serial);
  const omac = nMac(onu.al_mac || onu.mac);
  const subs = nodes.filter((n) => !/^(controller|master)$/i.test(String(n?.role || '')) && String(n?.backhaul_type || n?.backhaul || '').toLowerCase() !== 'root');
  if (oid != null) {
    const byId = subs.find((n) => onuIdOf(null, n) === oid);
    if (byId) return byId;
  }
  if (osn) {
    const bySn = subs.find((n) => {
      const sns = [nSn(n.gpon_sn), nSn(n.serial_number), nSn(n.sn)].filter(Boolean);
      return sns.some((s) => s === osn || s.endsWith(osn) || osn.endsWith(s));
    });
    if (bySn) return bySn;
  }
  if (omac) {
    const byMac = subs.find((n) => nMac(macOf(n)) === omac);
    if (byMac) return byMac;
  }
  const fttrSubs = subs.filter((n) =>
    String(n.backhaul_type || n.backhaul || '').toLowerCase() === 'fttr'
    || String(n.proto_id || n.protocol || '').toLowerCase() === 'zte_oem'
    || String(n.backhaul_port || '').toLowerCase().startsWith('fttr')
  );
  const mk = normModelKey(onu.model);
  if (mk) {
    const byMdl = fttrSubs.filter((n) => normModelKey(n.model) === mk);
    if (byMdl.length === 1) return byMdl[0];
  }
  if (fttrSubs.length === 1) return fttrSubs[0];
  return null;
}

function assertApiOk(res, fallback) {
  if (!res || typeof res !== 'object') return res;
  if (res.ok === false) throw new Error(res.message || res.error || fallback);
  if (res.rpc_result?.ok === false) throw new Error(res.rpc_result.error || res.rpc_result.message || fallback);
  if (res.exit_code != null && Number(res.exit_code) !== 0) {
    throw new Error(res.message || res.error || `${fallback}（退出码 ${res.exit_code}）`);
  }
  return res;
}

async function confirmAction(ctx, { title, warnTitle, message, confirmLabel = '确认执行', tone = 'warn', danger = true }) {
  if (typeof ctx.store?.confirm === 'function') {
    const ok = await ctx.store.confirm({ title, message: `${warnTitle ? `${warnTitle}：` : ''}${message}`, confirmLabel, danger });
    return Boolean(ok);
  }
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (settled) return;
      settled = true;
      ctx.store.closeModal();
      resolve(v);
    };
    const cancelB = btn('取消', '', false, () => done(false));
    const okB = btn(confirmLabel, danger ? 'btn-danger' : 'btn-primary', false, () => done(true));
    ctx.store.openModal(
      title,
      cls('stack', alrt(tone, warnTitle || title, message)),
      row(8, cancelB, okB)
    );
  });
}

async function runBusy(b, busyText, ro, fn) {
  const idle = b ? b.textContent : '';
  if (b) {
    b.disabled = true;
    b.textContent = busyText;
  }
  try {
    return await fn();
  } finally {
    if (b) {
      b.disabled = Boolean(ro);
      b.textContent = idle;
    }
  }
}

function buildMiniOpticalGauge(rxDbm) {
  const num = rxDbm !== null && rxDbm !== undefined && rxDbm !== '' && Number.isFinite(Number(rxDbm)) ? Number(rxDbm) : null;
  if (num == null || num <= -39.9) return null;
  const pct = Math.max(0, Math.min(100, ((num - -32) / (-5 - -32)) * 100));
  return h('div', { class: 'pon-meter-wrap', style: { padding: '8px 0 2px' } },
    h('div', { class: 'pon-meter-bar' },
      h('div', { class: 'pon-meter-pin', style: { left: `${pct.toFixed(1)}%` } })
    ),
    h('div', { class: 'pon-meter-scale' },
      h('span', null, '-32 dBm'),
      h('span', null, '-27 下限'),
      h('span', null, '-18 理想'),
      h('span', null, '-8 上限'),
      h('span', null, '-5 过载')
    )
  );
}

function fmtOmccVer(v) {
  if (v === null || v === undefined || v === '') return '--';
  if (typeof v === 'string' && v.trim()) return v.trim();
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return '--';
  return `0x${n.toString(16).toUpperCase().padStart(2, '0')}`;
}

function inferHtmode(bandKey, bwMhz, existingHt) {
  const bw = Number(bwMhz) || (bandKey === '2g' ? 20 : 80);
  const prev = String(existingHt || '').toUpperCase();
  const prefix = prev.startsWith('EHT') ? 'EHT'
    : prev.startsWith('HE') ? 'HE'
    : prev.startsWith('VHT') ? 'VHT'
    : prev.startsWith('HT') ? 'HT'
    : 'HE';
  return `${prefix}${bw}`;
}

function fmtSpeedDuplex(u) {
  const up = Boolean(u?.link ?? u?.up);
  if (!up) return '未连接';
  const spd = Number(u?.speed_mbps ?? u?.speed ?? 0);
  const dup = String(u?.duplex || '').toLowerCase();
  const dupLbl = dup.startsWith('half') || dup === 'h' ? '半双工' : spd > 0 ? '全双工' : '';
  const spdLbl = spd >= 2500 ? `${+(spd / 1000).toFixed(1)}G` : spd > 0 ? `${Math.round(spd)}M` : '已连接';
  return [spdLbl, dupLbl].filter(Boolean).join(' ');
}

function inferUniModeValue(u) {
  const raw = String(u?.speed_mode || u?.speed_duplex || u?.config_mode || '').toLowerCase();
  if (['auto', '1000f', '100f', '100h', '10f', '10h'].includes(raw)) return raw;
  return 'auto';
}

function fmtHexId(v, width = 4) {
  if (v === null || v === undefined || v === '') return '--';
  if (typeof v === 'string' && /^0x/i.test(v.trim())) return `0x${v.trim().slice(2).toUpperCase()}`;
  const n = Number(v);
  if (!Number.isFinite(n)) return String(v);
  return `0x${n.toString(16).toUpperCase().padStart(width, '0')}`;
}

function normalizeMibEntries(res) {
  const list = Array.isArray(res) ? res
    : Array.isArray(res?.entries) ? res.entries
    : Array.isArray(res?.mib) ? res.mib
    : Array.isArray(res?.mibs) ? res.mibs
    : Array.isArray(res?.items) ? res.items
    : Array.isArray(res?.me_list) ? res.me_list
    : [];
  return list.map((it) => {
    const meClass = Number(it.me_class ?? it.class_id ?? it.class ?? 0);
    const inst = it.me_inst ?? it.instance ?? it.entity_id ?? it.inst ?? 0;
    const mask = it.attr_mask ?? it.mask ?? null;
    const hex = String(it.payload_hex ?? it.data_hex ?? it.attrs_hex ?? it.hex ?? it.payload ?? '').trim();
    const name = String(it.me_name || it.name || OMCI_ME_NAMES[meClass] || (meClass >= 65280 ? 'ZTE 私有 ME' : `ME ${meClass}`));
    const vendor = Boolean(it.vendor ?? (meClass >= 65280));
    return { me_class: meClass, name, instance: inst, attr_mask: mask, payload_hex: hex, vendor, raw: it };
  });
}

function normalizeFrames(res) {
  const rawList = Array.isArray(res?.frames) ? res.frames
    : Array.isArray(res?.rpc_result?.frames) ? res.rpc_result.frames
    : Array.isArray(res?.items) ? res.items
    : Array.isArray(res) ? res
    : [];
  return rawList.map((f, idx) => {
    const rawType = f.msg_type ?? f.type ?? f.opcode ?? '';
    let typeHex = '';
    if (typeof rawType === 'number') {
      typeHex = `0x${rawType.toString(16).toUpperCase().padStart(rawType > 0xff ? 4 : 2, '0')}`;
    } else if (typeof rawType === 'string' && rawType.trim()) {
      const t = rawType.trim();
      typeHex = /^0x/i.test(t) ? `0x${t.slice(2).toUpperCase()}` : t;
    } else {
      typeHex = '--';
    }
    const shortType = typeHex === '0x000B' ? '0x0B' : typeHex;
    const dir = String(f.dir || f.direction || 'RX').toUpperCase();
    const peer = f.peer_mac || f.src_mac || f.dst_mac || f.al_mac || '';
    const mid = f.mid ?? f.message_id ?? null;
    const len = f.len ?? f.length ?? (f.hex ? Math.floor(String(f.hex).replace(/\s+/g, '').length / 2) : null);
    const hex = String(f.hex || f.payload_hex || f.raw_hex || '').trim();
    const summary = String(f.summary || f.desc || f.detail || FRAME_TYPE_NAMES[shortType] || FRAME_TYPE_NAMES[typeHex] || '');
    const ts = f.ts || f.timestamp || (f.age_ms != null ? `${Math.round(Number(f.age_ms) / 1000)}s 前` : f.time || '');
    return { idx, dir, typeHex: shortType, fullType: typeHex, peer, mid, len, hex, summary, ts, raw: f };
  });
}

function buildSteerTargets(allNodes, curNode, curBssid) {
  const out = [];
  const seen = new Set();
  const curMac = nMac(macOf(curNode));
  const curB = nMac(curBssid);
  for (const n of Array.isArray(allNodes) ? allNodes : []) {
    if (!n) continue;
    const nm = n.room ? `[${n.room}] ${n.name || n.model || ''}`.trim()
      : /^(controller|master)$/i.test(String(n.role || '')) ? `[主路由] ${n.name || n.model || ''}`.trim()
      : (n.name || n.model || n.ip || macOf(n) || '节点');
    const isSameNode = curMac && nMac(macOf(n)) === curMac;
    const radios = Array.isArray(n.radios) ? n.radios : [];
    for (const r of radios) {
      const bssid = String(r?.bssid || '').trim();
      const bNorm = nMac(bssid);
      if (!MAC_RE.test(bssid) || bNorm === curB || seen.has(bNorm)) continue;
      seen.add(bNorm);
      const bLbl = bandLabel(r.band);
      const ch = r.channel > 0 ? ` CH${r.channel}` : '';
      out.push({
        bssid,
        label: `${isSameNode ? '[本节点切频] ' : ''}${nm} · ${bLbl}${ch} (${bssid})`,
      });
    }
  }
  return out;
}

export function openSubOntConsole(ctx, opts = {}) {
  const ro = Boolean(
    opts.isReplay ?? (ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay')
  );
  const reloadParent = typeof opts.reload === 'function' ? opts.reload : null;
  const fromSource = opts.from || (opts.node ? 'mesh' : 'fttr');

  const state = {
    tab: opts.initialTab || 'overview',
    node: opts.node || null,
    onu: opts.onu || null,
    allNodes: Array.isArray(opts.allNodes) ? opts.allNodes : (Array.isArray(opts.meshData?.nodes) ? opts.meshData.nodes : []),
    meshData: opts.meshData || null,
    fttrData: opts.fttrData || null,
    clients: Array.isArray(opts.clients) ? opts.clients : null,
    globalClients: null,
    hydrating: false,
    disposed: false,
    chanPrefResults: {},
    clientSearch: '',
    mibRaw: null,
    mibEntries: null,
    mibLoading: false,
    mibFilter: 'all', // 'all' | 'zte'
    mibSearch: '',
    mibShowAll: false,
    frames: null,
    framesLoading: false,
    frameFilter: 'all',
  };

  const root = cls('stack subont-console');
  root.style.gap = '14px';
  const heroSlot = cls('stack');
  heroSlot.style.gap = '10px';
  const tabsSlot = cls('subont-tabs-slot');
  const paneSlot = cls('stack');
  paneSlot.style.gap = '14px';
  root.appendChild(heroSlot);
  root.appendChild(tabsSlot);
  root.appendChild(paneSlot);

  const curAlMac = () => {
    const m = macOf(state.node) || macOf(state.onu);
    return MAC_RE.test(m) ? m : '';
  };
  const curOnuId = () => onuIdOf(state.onu, state.node);
  const curTitle = () => {
    const n = state.node, o = state.onu;
    const room = String(n?.room || o?.room || '').trim();
    const base = n?.name || o?.alias || n?.fttr_alias || n?.model || o?.model || (curOnuId() != null ? `从光猫 #${curOnuId()}` : curAlMac() || '从光猫全控台');
    return room && !base.includes(room) ? `${room} · ${base}` : base;
  };

  async function postMesh(body, okMsg, { refresh = true, closeOnDone = false } = {}) {
    const res = assertApiOk(await ctx.api.post(MESH_API, body, { timeoutMs: 60000 }), 'Mesh 控制指令执行失败');
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (Array.isArray(res?.warnings) && res.warnings.length) {
      ctx.store.toast(res.warnings.join('；'), 'warn', 6000);
    }
    if (closeOnDone) {
      ctx.store.closeDrawer();
      if (reloadParent) await reloadParent();
      return res;
    }
    if (refresh) {
      await refreshLiveData();
      if (reloadParent) reloadParent().catch(() => {});
    }
    return res;
  }

  async function postFttrOnu(body, okMsg, { refresh = true } = {}) {
    const res = assertApiOk(await ctx.api.post(FTTR_ONU_API, { confirm: true, ...body }, { timeoutMs: 60000 }), 'FTTR 从猫控制指令执行失败');
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (refresh) {
      await refreshLiveData();
      if (reloadParent) reloadParent().catch(() => {});
    }
    return res;
  }

  async function saveRoomLabel(alMac, room) {
    return postMesh(
      { action: 'set_node_room', al_mac: alMac, mac: alMac, room },
      room ? `房间标签已设为「${room}」` : '已清除房间标签'
    );
  }

  function resolveEffectiveClients() {
    const rawList = Array.isArray(state.clients) && state.clients.length
      ? state.clients
      : Array.isArray(state.node?.clients)
        ? state.node.clients
        : [];
    const gMap = new Map((state.globalClients || []).map((c) => [nMac(c?.mac), c]).filter(([m]) => m));
    const seen = new Set();
    const out = [];
    for (const rc of rawList) {
      const m = nMac(rc?.mac);
      if (m && seen.has(m)) continue;
      if (m) seen.add(m);
      const g = m ? gMap.get(m) : null;
      const merged = g ? { ...g, ...rc } : { ...rc };
      if (g) {
        if (!merged.hostname || merged.hostname === '*') merged.hostname = g.hostname || '';
        if (!merged.nickname) merged.nickname = g.nickname || g.note || g.alias || '';
        if (!merged.ip) merged.ip = g.ip || '';
      }
      out.push(merged);
    }
    return out;
  }

  async function refreshLiveData({ silent = false } = {}) {
    if (state.disposed) return;
    state.hydrating = true;
    const needFttr = Boolean(
      state.onu
      || state.node?.fttr_matched
      || curOnuId() != null
      || String(state.node?.backhaul_type || state.node?.backhaul || '').toLowerCase() === 'fttr'
      || String(state.node?.proto_id || state.node?.protocol || '').toLowerCase() === 'zte_oem'
      || String(state.node?.backhaul_port || '').toLowerCase().startsWith('fttr')
      || fromSource === 'fttr'
    );
    const needClients = !state.clients || state.clients.length === 0;

    const [mRes, fRes, cRes] = await Promise.allSettled([
      ctx.api.get(MESH_API),
      needFttr ? ctx.api.get(FTTR_API) : Promise.resolve(null),
      needClients ? ctx.api.get('/api/clients/list') : Promise.resolve(null),
    ]);
    state.hydrating = false;
    if (state.disposed) return;

    if (cRes.status === 'fulfilled' && Array.isArray(cRes.value?.clients)) {
      state.globalClients = cRes.value.clients;
    }

    if (mRes.status === 'fulfilled' && mRes.value && typeof mRes.value === 'object') {
      state.meshData = mRes.value;
      const allNodes = [
        ...(Array.isArray(mRes.value.nodes) ? mRes.value.nodes : []),
        ...(Array.isArray(mRes.value.discovered) ? mRes.value.discovered : []),
      ];
      if (allNodes.length) state.allNodes = allNodes;
      const prevMac = nMac(macOf(state.node));
      if (prevMac) {
        const updated = allNodes.find((n) => nMac(macOf(n)) === prevMac);
        if (updated) {
          state.node = updated;
          if (Array.isArray(updated.clients)) state.clients = updated.clients;
        }
      } else if (state.onu) {
        const matched = matchNodeForOnu(state.onu, allNodes);
        if (matched) {
          state.node = matched;
          if (Array.isArray(matched.clients)) state.clients = matched.clients;
        }
      }
    }

    if (fRes.status === 'fulfilled' && fRes.value && typeof fRes.value === 'object') {
      state.fttrData = fRes.value;
      const onus = extractFttrOnus(fRes.value);
      const prevOid = curOnuId();
      const prevSn = nSn(state.onu?.sn || state.onu?.['序列号']);
      let matchedOnu = null;
      if (prevOid != null) matchedOnu = onus.find((o) => onuIdOf(o, null) === prevOid) || null;
      if (!matchedOnu && prevSn) matchedOnu = onus.find((o) => nSn(o.sn || o['序列号']) === prevSn) || null;
      if (!matchedOnu && state.node) matchedOnu = matchOnuForNode(state.node, onus);
      if (matchedOnu) state.onu = matchedOnu;
      if (!state.node && state.onu && state.allNodes.length) {
        const matched = matchNodeForOnu(state.onu, state.allNodes);
        if (matched) {
          state.node = matched;
          if (Array.isArray(matched.clients)) state.clients = matched.clients;
        }
      }
    }

    if (!silent) renderAll();
  }

  function renderHero() {
    clearEl(heroSlot);
    const n = state.node, o = state.onu;
    const alMac = curAlMac(), onuId = curOnuId();
    const blocked = Boolean(o?.blocked ?? n?.fttr_blocked);
    const online = !blocked && (n ? n.online !== false : Boolean(o?.online));
    const room = String(n?.room || o?.room || '').trim();
    const model = n?.model || o?.model || '';
    const bh = backhaulBadge(n, o);
    const proto = protoBadge(n, o);
    const omci = omciStateMeta(o, n);
    const sn = o?.sn || o?.['序列号'] || n?.gpon_sn || n?.serial_number || '';
    const ip = n?.ip || o?.ip || '';

    const badges = row(6,
      bdg(blocked ? 'danger' : online ? 'ok' : 'muted', h('span', { class: 'row', style: { gap: '5px' } }, dot(blocked ? 'danger' : online ? 'ok' : ''), blocked ? '已隔离' : online ? '在线' : '离线')),
      model ? bdg('info', model) : null,
      room ? bdg('ok', room) : null,
      bdg(bh.tone, bh.label),
      bdg('muted', proto),
      omci ? bdg(omci.tone, omci.label) : null
    );

    const metaItems = [
      onuId != null ? h('span', { class: 'mono' }, `ONU #${onuId}`) : null,
      sn ? h('span', { class: 'mono' }, `SN ${sn}`) : null,
      alMac ? h('span', { class: 'mono' }, `AL ${alMac}`) : null,
      ip ? h('span', { class: 'mono' }, `IP ${ip}`) : null,
    ].filter(Boolean);

    const refreshB = btn('刷新', 'btn-sm btn-ghost', false, async () => {
      await runBusy(refreshB, '刷新中…', false, async () => {
        await refreshLiveData();
        ctx.store.toast('已同步最新子节点状态', 'info', 2000);
      });
    });

    const normalBtns = [];
    const dangerBtns = [];

    if (alMac) {
      const syncB = btn('立即同步 Wi-Fi', 'btn-sm btn-primary', ro, async () => {
        await runBusy(syncB, '同步中…', ro, async () => {
          try {
            await postMesh({ action: 'node_action', al_mac: alMac, node_action: 'wireless_sync' }, '已下发 Wi-Fi 配置同步');
          } catch (e) {
            ctx.store.toast(`同步失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(syncB);
    }

    if (onuId != null || alMac) {
      const rebootB = btn(onuId != null ? 'OMCI 软重启' : '重启节点', 'btn-sm', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: onuId != null ? 'OMCI 软重启从猫' : '重启子节点',
          warnTitle: `确认重启「${curTitle()}」？`,
          message: onuId != null
            ? '将通过 OMCI ME 256 下发软重启指令，从光猫将在 20–60 秒内重启并自动重连，期间下挂终端会短暂漫游。'
            : '重启期间连接到该节点的终端将短暂漫游至主路由或其他子节点。',
          confirmLabel: '确认重启',
          danger: true,
        });
        if (!ok) return;
        await runBusy(rebootB, '重启中…', ro, async () => {
          try {
            if (onuId != null) {
              await postFttrOnu({ onu_id: onuId, action: 'omci_reboot' }, '已发送 OMCI 软重启指令');
            } else {
              await postMesh({ action: 'node_action', al_mac: alMac, node_action: 'reboot' }, '已发送子节点重启指令');
            }
          } catch (e) {
            ctx.store.toast(`重启失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(rebootB);
    }

    if (onuId != null) {
      const reregB = btn('重注册测距', 'btn-sm', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: '重新注册与光纤测距',
          warnTitle: `确认对 ONU #${onuId} 执行重注册测距？`,
          message: '将通过 PLOAM 强制从光猫退回 O2/O3 状态重新发现、测距并下发 OMCI 业务通道，业务将中断约 10–30 秒。',
          confirmLabel: '确认重注册',
          danger: true,
        });
        if (!ok) return;
        await runBusy(reregB, '重注册中…', ro, async () => {
          try {
            await postFttrOnu({ onu_id: onuId, action: 'reboot_onu' }, `已触发 ONU #${onuId} 重新测距注册`);
          } catch (e) {
            ctx.store.toast(`重注册失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(reregB);
    }

    if (onuId != null) {
      const mibResetB = btn('MIB 复位重下发', 'btn-sm', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: 'OMCI MIB 复位并重新下发业务',
          warnTitle: `确认对 ONU #${onuId} 执行 MIB Reset？`,
          message: '将清空从光猫内存中的 OMCI 桥接/VLAN/限速配置，并由主光猫重新下发完整业务模板，业务将短暂闪断约 5–15 秒。',
          confirmLabel: '确认复位重下发',
          danger: true,
        });
        if (!ok) return;
        await runBusy(mibResetB, '复位中…', ro, async () => {
          try {
            await postFttrOnu({ onu_id: onuId, action: 'mib_reset' }, `已发送 MIB Reset 并触发重下发 (ONU #${onuId})`);
          } catch (e) {
            ctx.store.toast(`MIB 复位失败：${e?.message || e}`, 'danger');
          }
        });
      });
      normalBtns.push(mibResetB);
    }

    if (onuId != null) {
      if (blocked) {
        const unisoB = btn('恢复从猫', 'btn-sm btn-primary', ro, async () => {
          await runBusy(unisoB, '恢复中…', ro, async () => {
            try {
              await postFttrOnu({ onu_id: onuId, action: 'unisolate_onu' }, `已解除 ONU #${onuId} 隔离并允许重新注册`);
            } catch (e) {
              ctx.store.toast(`恢复失败：${e?.message || e}`, 'danger');
            }
          });
        });
        normalBtns.push(unisoB);
      } else {
        const isoB = btn('禁用从猫', 'btn-sm btn-danger', ro, async () => {
          const ok = await confirmAction(ctx, {
            title: '禁用并隔离从光猫',
            warnTitle: `确定禁用「${curTitle()}」(ONU #${onuId})？`,
            message: '将立即通过 PLOAM 静默该从光猫上行激光并阻断入网，下挂所有有线及无线终端将断网，直到手动点击「恢复从猫」。',
            confirmLabel: '确认禁用',
            tone: 'danger',
            danger: true,
          });
          if (!ok) return;
          await runBusy(isoB, '禁用中…', ro, async () => {
            try {
              await postFttrOnu({ onu_id: onuId, action: 'isolate_onu' }, `已禁用并隔离 ONU #${onuId}`);
            } catch (e) {
              ctx.store.toast(`禁用失败：${e?.message || e}`, 'danger');
            }
          });
        });
        dangerBtns.push(isoB);
      }
    }

    if (alMac && (fromSource === 'mesh' || state.node?.managed !== false)) {
      const unpairB = btn('解绑移除', 'btn-sm btn-danger', ro, async () => {
        const ok = await confirmAction(ctx, {
          title: '解绑 Mesh 子节点',
          warnTitle: `确定解绑移除「${curTitle()}」？`,
          message: `将移除 ${alMac} 并停止向该节点同步主路由 Wi-Fi 凭据。`,
          confirmLabel: '确认解绑',
          tone: 'danger',
          danger: true,
        });
        if (!ok) return;
        await runBusy(unpairB, '解绑中…', ro, async () => {
          try {
            await postMesh({ action: 'unpair', al_mac: alMac }, `已解绑子节点「${curTitle()}」`, { closeOnDone: true });
          } catch (e) {
            ctx.store.toast(`解绑失败：${e?.message || e}`, 'danger');
          }
        });
      });
      dangerBtns.push(unpairB);
    }

    const hasActs = normalBtns.length > 0 || dangerBtns.length > 0;
    heroSlot.appendChild(
      h('div', { class: 'subont-hero' },
        h('div', { class: 'subont-hero-head' }, badges, refreshB),
        metaItems.length ? h('div', { class: 'subont-hero-meta' }, ...metaItems) : null,
        hasActs
          ? h('div', { class: 'subont-actions-bar' },
              h('div', { class: 'subont-quick-actions' }, ...normalBtns),
              dangerBtns.length ? h('div', { class: 'subont-quick-actions' }, ...dangerBtns) : null
            )
          : null
      )
    );
  }

  function renderTabBar() {
    clearEl(tabsSlot);
    const cliCnt = resolveEffectiveClients().length;
    const portCnt = (Array.isArray(state.onu?.unis) && state.onu.unis.length)
      || (Array.isArray(state.node?.ports) && state.node.ports.length) || 0;
    const items = [
      { id: 'overview', label: '概览与光路' },
      { id: 'rf', label: '射频与无线' },
      { id: 'lan', label: portCnt ? `LAN 网口 (${portCnt})` : 'LAN 网口' },
      { id: 'clients', label: cliCnt ? `终端与漫游 (${cliCnt})` : '终端与漫游' },
      { id: 'diag', label: '协议与 MIB' },
    ];
    tabsSlot.appendChild(renderTabs(items, state.tab, (next) => {
      if (state.tab !== next) {
        state.tab = next;
        renderTabBar();
        renderPane();
      }
    }));
  }

  // ── Tab 1: 概览与光路 ───────────────────────────────────────────────
  function renderOverviewTab() {
    const n = state.node, o = state.onu;
    const alMac = curAlMac(), onuId = curOnuId();
    const curRoom = String(n?.room || o?.room || '').trim();
    const out = cls('stack');
    out.style.gap = '14px';

    const onuRxRaw = o?.onu_rx_dbm ?? o?.['接收光功率dBm'] ?? n?.onu_rx_dbm ?? null;
    const onuRxNum = onuRxRaw != null && onuRxRaw !== '' && Number.isFinite(Number(onuRxRaw)) && Number(onuRxRaw) > -39.9 ? Number(onuRxRaw) : null;
    const onuRxTone = onuRxNum == null ? '' : (onuRxNum >= -27 && onuRxNum <= -8 ? 'ok' : onuRxNum < -30 ? 'danger' : 'warn');
    const onuRxSub = onuRxNum == null ? '等待 OMCI 光功率采样'
      : onuRxNum < -27 ? '收光偏低（检查尾纤弯折）'
      : onuRxNum > -8 ? '收光偏高（接近过载门限）'
      : '健康区间 (-27 ~ -8 dBm)';

    const onuTxRaw = o?.onu_tx_dbm ?? o?.['发射光功率dBm'] ?? n?.onu_tx_dbm ?? null;
    const onuTxNum = onuTxRaw != null && onuTxRaw !== '' && Number.isFinite(Number(onuTxRaw)) && Number(onuTxRaw) > -39.9 ? Number(onuTxRaw) : null;
    const onuTxTone = onuTxNum == null ? '' : (onuTxNum >= 0 && onuTxNum <= 5.5 ? 'info' : 'warn');

    const srcForOltRx = o || n;
    const oltRxUnsup = isOltRxUnsupported(srcForOltRx);
    const oltRxVal = oltRxUnsup
      ? bdg('muted', '硬件未采样')
      : `${Number(srcForOltRx.olt_rx_dbm ?? srcForOltRx['主光口回光dBm']).toFixed(2)} dBm`;
    const oltRxNum = oltRxUnsup ? null : Number(srcForOltRx.olt_rx_dbm ?? srcForOltRx['主光口回光dBm']);
    const oltRxTone = oltRxNum == null ? '' : (oltRxNum >= -28 && oltRxNum <= -8 ? 'ok' : 'warn');
    const oltRxSub = oltRxUnsup ? '主光口未提供单台突发回光采样' : '主光口实测突发回光';

    const distRaw = o?.distance_m ?? n?.distance_m;
    const distTxt = distRaw != null && Number.isFinite(Number(distRaw)) ? `${Number(distRaw).toFixed(0)} m` : '--';
    const upRaw = o?.uptime_s ?? n?.uptime_s;
    const upTxt = upRaw != null && Number(upRaw) > 0 ? fmtDuration(upRaw) : '--';
    const bipRaw = o?.bip_errors ?? n?.bip_errors;
    const bipNum = bipRaw != null && Number.isFinite(Number(bipRaw)) ? Number(bipRaw) : null;
    const healthTone = bipNum != null && bipNum > 0 ? (bipNum > 100 ? 'danger' : 'warn') : (onuRxNum != null ? 'ok' : '');

    out.appendChild(h('div', { class: 'stack', style: { gap: '10px' } },
      h('div', { class: 'subont-metrics-grid' },
        metricTile('从猫收光 (ONU RX)', onuRxNum != null ? `${onuRxNum.toFixed(2)} dBm` : '--', onuRxSub, onuRxTone),
        metricTile('从猫发光 (ONU TX)', onuTxNum != null ? `${onuTxNum.toFixed(2)} dBm` : '--', 'OMCI ME 263 发射功率', onuTxTone),
        metricTile('主光口回光 (OLT RX)', oltRxVal, oltRxSub, oltRxTone),
        metricTile('测距 · 在线 · 误码', distTxt, `在线 ${upTxt} · BIP 误码 ${bipNum != null ? bipNum.toLocaleString() : '--'}`, healthTone)
      ),
      buildMiniOpticalGauge(onuRxNum)
    ));

    const dataGem = o?.data_gem ?? o?.['业务GEM通道'];
    const allocId = o?.alloc_id ?? o?.['分配通道ID'];
    const gemParts = [
      dataGem != null && Number(dataGem) > 0 ? `GEM ${dataGem}` : '',
      allocId != null && Number(allocId) > 0 ? `Alloc ${allocId}` : '',
      o?.omci_gem != null && Number(o.omci_gem) > 0 ? `OMCI ${o.omci_gem}` : '',
    ].filter(Boolean);
    const fwActive = o?.fw_ver_active || n?.fw_ver_active || o?.fw_ver || n?.fw_ver || '--';
    const fwStandby = o?.fw_ver_standby || n?.fw_ver_standby || '--';
    const hwVer = o?.hw_ver || n?.hw_ver || '--';
    const vendorModel = [n?.vendor || o?.vendor_id || o?.['厂商识别码'] || o?.vendor_oui, n?.model || o?.model].filter(Boolean).join(' · ') || '--';
    const roleLbl = n ? '已纳管子节点 (Agent)' : 'FTTR 从光猫 (Sub-ONT)';

    const assetCard = h('div', { class: 'rf-band-col' },
      h('div', { class: 'rf-band-head' },
        h('strong', { style: { fontSize: '13.5px' } }, '设备资产与固件信息'),
        o?.sn || o?.['序列号'] ? bdg('muted', `SN ${o.sn || o['序列号']}`) : null
      ),
      kvList([
        ['设备角色', roleLbl],
        ['厂商 / 型号', vendorModel],
        ['管理 IP', n?.ip || o?.ip || '--', 1],
        ['AL MAC', alMac || '--', 1],
        ['上级父节点', n?.parent_mac || '--', 1],
        ['硬件版本', hwVer, 1],
        ['当前固件 (Active)', fwActive, 1],
        ['备用固件 (Standby)', fwStandby, 1],
        ['OMCC 版本', fmtOmccVer(o?.omcc_ver ?? n?.omcc_ver ?? o?.omcc_version), 1],
        ['业务 GEM 通道', gemParts.join(' · ') || '--', 1],
      ])
    );

    const rightCol = cls('stack');
    rightCol.style.gap = '14px';

    if (alMac) {
      const roomIn = inp({ placeholder: '如 客厅 / 主卧（留空清除）', maxlength: 64, disabled: ro, value: curRoom });
      roomIn.style.flex = '1 1 140px';
      const saveRmB = btn('保存房间', 'btn-sm btn-primary', ro, async () => {
        const rm = roomIn.value.trim();
        await runBusy(saveRmB, '保存中…', ro, async () => {
          try {
            await saveRoomLabel(alMac, rm);
          } catch (e) {
            ctx.store.toast(`保存房间标签失败：${e?.message || e}`, 'danger');
          }
        });
      });
      const chips = ROOMS.map((rm) => {
        const b = h('button', {
          type: 'button',
          class: `scenario-pill${curRoom === rm ? ' active' : ''}`,
          disabled: ro,
          onClick: () => {
            roomIn.value = rm;
            chips.forEach((c) => { c.className = `scenario-pill${c.textContent === rm ? ' active' : ''}`; });
          },
        }, rm);
        return b;
      });
      rightCol.appendChild(h('div', { class: 'rf-band-col' },
        spr(8, h('strong', { style: { fontSize: '13.5px' } }, '房间分组标签'), h('span', { class: 'hint' }, '拓扑图与终端归属展示')),
        row(6, ...chips),
        row(8, roomIn, saveRmB)
      ));
    }

    if (onuId != null) {
      const curUsMbps = Math.round(Number(o?.rate_limit_us_kbps ?? n?.rate_limit_us_kbps ?? o?.rate_us_kbps ?? 0) / 1000);
      const curDsMbps = Math.round(Number(o?.rate_limit_ds_kbps ?? n?.rate_limit_ds_kbps ?? o?.rate_ds_kbps ?? 0) / 1000);
      const usIn = inp({ type: 'number', min: 0, max: 2500, step: 10, disabled: ro, value: String(curUsMbps) });
      const dsIn = inp({ type: 'number', min: 0, max: 2500, step: 10, disabled: ro, value: String(curDsMbps) });
      const presetBtns = RATE_PRESETS.map(([mbps, label]) => {
        const active = curUsMbps === mbps && curDsMbps === mbps;
        return h('button', {
          type: 'button',
          class: `scenario-pill${active ? ' active' : ''}`,
          disabled: ro,
          onClick: () => {
            usIn.value = String(mbps);
            dsIn.value = String(mbps);
            presetBtns.forEach((p, idx) => { p.className = `scenario-pill${RATE_PRESETS[idx][0] === mbps ? ' active' : ''}`; });
          },
        }, label);
      });
      const applyRateB = btn('应用限速', 'btn-sm btn-primary', ro, async () => {
        const us = Math.max(0, Math.min(2500, Math.round(Number(usIn.value) || 0)));
        const ds = Math.max(0, Math.min(2500, Math.round(Number(dsIn.value) || 0)));
        await runBusy(applyRateB, '下发中…', ro, async () => {
          try {
            await postFttrOnu(
              { onu_id: onuId, action: 'onu_rate_limit', rate_us_kbps: us * 1000, rate_ds_kbps: ds * 1000 },
              us === 0 && ds === 0 ? '已取消该从猫上下行速率限制' : `已下发限速：上行 ${us || '不限'} Mbps / 下行 ${ds || '不限'} Mbps`
            );
          } catch (e) {
            ctx.store.toast(`限速下发失败：${e?.message || e}`, 'danger');
          }
        });
      });

      rightCol.appendChild(h('div', { class: 'rf-band-col' },
        h('div', { class: 'rf-band-head' },
          h('strong', { style: { fontSize: '13.5px' } }, '单从猫上下行速率限制'),
          bdg(curUsMbps > 0 || curDsMbps > 0 ? 'info' : 'muted', curUsMbps > 0 || curDsMbps > 0 ? `↑${curUsMbps || '∞'}M / ↓${curDsMbps || '∞'}M` : '不限速')
        ),
        row(6, ...presetBtns),
        cls('grid-2',
          fld('上行限速 (Mbps，0=不限)', usIn),
          fld('下行限速 (Mbps，0=不限)', dsIn)
        ),
        spr(8, h('span', { class: 'hint' }, 'OMCI Traffic Descriptor (ME 280) 实时生效'), applyRateB)
      ));
    }

    if (rightCol.childElementCount > 0) {
      out.appendChild(h('div', { class: 'subont-two-col' }, assetCard, rightCol));
    } else {
      out.appendChild(assetCard);
    }

    const alarms = Array.isArray(o?.alarms) ? o.alarms : (Array.isArray(n?.alarms) ? n.alarms : []);
    const refreshAlarmB = onuId != null ? btn('刷新告警', 'btn-sm', ro, async () => {
      await runBusy(refreshAlarmB, '刷新中…', ro, async () => {
        try {
          await postFttrOnu({ onu_id: onuId, action: 'refresh_alarms' }, '已从从光猫重新拉取 OMCI 硬件告警');
        } catch (e) {
          ctx.store.toast(`刷新告警失败：${e?.message || e}`, 'danger');
        }
      });
    }) : null;

    const alarmBody = alarms.length === 0
      ? alrt('ok', '无活跃告警', '从光猫光路、电源及以太网硬件运行正常，当前无活跃 OMCI 告警。')
      : h('div', { class: 'stack', style: { gap: '8px' } }, ...alarms.map((a) => {
          if (typeof a === 'string') return alrt('warn', a);
          const sev = String(a.severity || a.level || 'warn').toLowerCase();
          const tone = /crit|err|danger|high|major/.test(sev) ? 'danger' : 'warn';
          const meName = OMCI_ME_NAMES[Number(a.me_class)] || (Number(a.me_class) >= 65280 ? 'ZTE 私有 ME' : `ME ${a.me_class ?? '--'}`);
          const title = a.name || a.title || a.code || `${meName} 活跃告警`;
          const inst = a.me_inst ?? a.instance;
          const meta = [
            a.me_class != null ? `ME ${a.me_class}` : '',
            inst != null ? `Inst ${fmtHexId(inst)}` : '',
            a.bitmap_hex ? `Bitmap ${a.bitmap_hex}` : '',
            a.alarm_no != null ? `Bit ${a.alarm_no}` : '',
            a.message || a.desc || a.text || '',
          ].filter(Boolean).join(' · ');
          return alrt(tone, title, meta || null);
        }));

    out.appendChild(h('div', { class: 'rf-band-col' },
      h('div', { class: 'rf-band-head' },
        row(8, h('strong', { style: { fontSize: '13.5px' } }, '硬件与光路告警'), bdg(alarms.length ? 'danger' : 'ok', alarms.length ? `${alarms.length} 条活跃` : '无告警')),
        refreshAlarmB
      ),
      alarmBody
    ));

    return out;
  }

  // ── Tab 2: 射频与无线硬控 ───────────────────────────────────────────
  function renderRfTab() {
    const n = state.node, alMac = curAlMac();
    const out = cls('stack');
    out.style.gap = '14px';

    if (!alMac) {
      out.appendChild(alrt('info', '暂未匹配到 Mesh 1905.1 节点', '从光猫上线并加入 ZMesh 后即可在此查看各频段射频状态并远程下发 0x8006 / 0x8003 控制指令。'));
      return out;
    }

    const rawRadios = Array.isArray(n?.radios) && n.radios.length > 0
      ? n.radios
      : [
          { band: '2.4g', subband: '2g', live: false, channel: null, bw_mhz: null, htmode: null, txpower: null, chan_util_pct: null, sta_count: null, ssid: state.meshData?.ssid || '', _placeholder: true },
          { band: '5g', subband: '5g', live: false, channel: null, bw_mhz: null, htmode: null, txpower: null, chan_util_pct: null, sta_count: null, ssid: state.meshData?.ssid_5g || state.meshData?.ssid || '', _placeholder: true },
        ];

    if (rawRadios[0]?._placeholder) {
      out.appendChild(alrt('info', '尚未收到子节点 AP Capability 上报', '当前显示默认 2.4G / 5G 频段控台，您仍可直接查询信道偏好 (0x8004) 或下发射频参数。'));
    }

    const isLocalNode = Boolean(opts.isLocal)
      || Boolean(state.meshData?.al_mac && nMac(state.meshData.al_mac) === nMac(alMac))
      || Boolean(n && /^(controller|master)$/i.test(String(n.role || '')) && String(state.meshData?.role || '').toLowerCase() !== 'agent');
    const nodeBhRaw = String(n?.backhaul_type || n?.backhaul || '').toLowerCase();
    const isWirelessBh = !isLocalNode && /wireless|wifi|wlan|4addr|wds|11s|无线/.test(nodeBhRaw);
    const nodeOverrides = state.meshData?.node_radio_overrides?.[nMac(alMac)] || {};

    const rfCards = [];
    for (let idx = 0; idx < rawRadios.length; idx++) {
      const r = rawRadios[idx];
      const bKey = normBandKey(r.subband || r.band);
      const bLbl = bandLabel(bKey);
      const rKey = `${bKey}_${r.ruid || idx}`;
      const reqOv = r.requested || nodeOverrides[bKey] || null;
      const chOpts = buildSupportedChannelOpts(r, bKey);
      const htOpts = buildSupportedHtmodeOpts(r, bKey);

      const liveCh = finNum(r.channel);
      const liveBw = finNum(r.bw_mhz);
      const liveHt = typeof r.htmode === 'string' && r.htmode.trim() ? r.htmode.trim() : '';
      const liveTxp = finNum(r.txpower);
      const liveUtil = finNum(r.chan_util_pct);
      const liveSta = finNum(r.sta_count);
      const isMeshOff = Boolean(r.mesh_off);
      const isDisabled = Boolean(r.disabled || isMeshOff);
      const cfgState = String(r.cfg_state || '').trim().toLowerCase();
      const cfgErr = String(r.cfg_error || '').trim();
      const cfgErrTxt = cfgErr ? (CFG_ERR_LABELS[cfgErr] || cfgErr) : '';

      const utilPct = liveUtil != null ? Math.max(0, Math.min(100, Math.round(liveUtil))) : null;
      const utilCls = utilPct == null ? '' : utilPct >= 75 ? 'is-danger' : utilPct >= 50 ? 'is-warn' : 'is-ok';

      const chDisp = liveCh != null && liveCh > 0 ? `CH ${Math.round(liveCh)}` : liveCh === 0 ? '自动' : '--';
      const chSub = finNum(r.cfg_channel) != null && finNum(r.cfg_channel) !== liveCh
        ? `目标 ${Number(r.cfg_channel) === 0 ? '自动' : `CH ${Math.round(Number(r.cfg_channel))}`}`
        : '';
      const bwDisp = liveHt || (liveBw != null && liveBw > 0 ? `${Math.round(liveBw)} MHz` : '--');
      const bwSub = liveHt && liveBw != null && liveBw > 0
        ? `${Math.round(liveBw)} MHz`
        : (typeof r.cfg_htmode === 'string' && r.cfg_htmode && r.cfg_htmode !== liveHt ? `目标 ${r.cfg_htmode}` : '');
      const plKey = String(r.power_level || '').trim().toLowerCase();
      const txpDisp = (typeof r.txpower_label === 'string' && r.txpower_label.trim())
        || (plKey && POWER_LEVEL_LABELS[plKey] ? POWER_LEVEL_LABELS[plKey] : '')
        || (liveTxp != null && liveTxp > 0 ? `${Math.round(liveTxp)} dBm` : '--');
      const staDisp = liveSta != null ? `${Math.round(liveSta)} 台` : '--';

      const initChRaw = reqOv?.channel != null && String(reqOv.channel).trim() !== ''
        ? String(reqOv.channel).trim().toLowerCase()
        : (finNum(r.cfg_channel) != null ? (Number(r.cfg_channel) === 0 ? 'auto' : String(Math.round(Number(r.cfg_channel))))
          : (liveCh != null && liveCh > 0 ? String(Math.round(liveCh)) : 'auto'));
      const initCh = initChRaw === '0' ? 'auto' : initChRaw;
      const initHt = String(reqOv?.htmode || r.cfg_htmode || liveHt || 'auto').trim() || 'auto';
      const initPl = String(reqOv?.power_level || plKey || '').trim().toLowerCase();
      const initTxpNum = finNum(reqOv?.txpower) ?? finNum(r.cfg_txpower) ?? liveTxp;
      const initTxp = initTxpNum != null && initTxpNum > 0 ? String(Math.round(initTxpNum)) : 'auto';
      const initDisabled = reqOv?.disabled != null ? Boolean(reqOv.disabled) : Boolean(r.disabled);

      const enChk = h('input', {
        type: 'checkbox',
        class: 'apple-switch',
        checked: !initDisabled && !isMeshOff,
        disabled: ro || isMeshOff,
      });
      enChk.dataset.radioEnable = bKey;
      enChk.setAttribute('aria-label', `${bLbl} 启用射频`);
      enChk.addEventListener('change', () => {
        if (isWirelessBh && !enChk.checked) {
          enChk.checked = true;
          ctx.store.toast('无线回程子节点禁止关闭射频，否则将导致子节点永久失联', 'warn');
        }
      });

      const chSel = sel(chOpts, initCh, ro);
      chSel.dataset.radioField = 'channel';
      const htSel = sel(htOpts, initHt, ro);
      htSel.dataset.radioField = 'htmode';
      const plSel = sel(POWER_LEVEL_OPTS, POWER_LEVEL_LABELS[initPl] ? initPl : '', ro);
      plSel.dataset.radioField = 'power_level';
      const txpSel = sel(TXP_OPTS, initTxp, ro || Boolean(plSel.value));
      txpSel.dataset.radioField = 'txpower';
      plSel.addEventListener('change', () => {
        txpSel.disabled = ro || Boolean(plSel.value);
      });

      const prefBox = cls('stack');
      prefBox.style.gap = '6px';
      const paintPref = () => {
        clearEl(prefBox);
        if (r.chan_pref_summary) {
          prefBox.appendChild(h('div', { class: 'hint mono', style: { fontSize: '12px' } }, `信道偏好上报 (0x8005)：${r.chan_pref_summary}`));
        }
        const res = state.chanPrefResults[rKey];
        if (!res) return;
        const txt = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
        prefBox.appendChild(h('div', { class: 'code-block', style: { maxHeight: '140px', fontSize: '11.5px', padding: '10px 12px' } }, txt));
      };
      paintPref();

      const prefB = btn('查信道偏好 (0x8004)', 'btn-sm', ro, async () => {
        await runBusy(prefB, '查询中…', ro, async () => {
          try {
            const payload = { action: 'node_action', al_mac: alMac, node_action: 'channel_pref_query', band: bKey === '5gh' ? '5g' : bKey };
            if (r.ruid) payload.ruid = r.ruid;
            const res = await postMesh(payload, `已向 ${bLbl} 发送信道偏好查询 (0x8004)`, { refresh: false });
            state.chanPrefResults[rKey] = res?.rpc_result || res;
            paintPref();
          } catch (e) {
            ctx.store.toast(`信道偏好查询失败：${e?.message || e}`, 'danger');
          }
        });
      });

      const applyRfB = btn('应用射频设置', 'btn-sm btn-primary', ro, async () => {
        const nextDisabled = isMeshOff ? (reqOv?.disabled != null ? Boolean(reqOv.disabled) : null) : !enChk.checked;
        if (!isMeshOff && isWirelessBh && nextDisabled) {
          enChk.checked = true;
          ctx.store.toast('无线回程子节点禁止关闭射频，否则将导致子节点永久失联', 'warn');
          return;
        }
        const chRaw = String(chSel.value || 'auto').trim().toLowerCase();
        const nextCh = chRaw === 'auto' || chRaw === '0' ? 'auto' : Number(chRaw);
        const nextHt = String(htSel.value || 'auto').trim() || 'auto';
        if (bKey === '2g' && nextCh === 14 && /40/.test(nextHt)) {
          ctx.store.toast('2.4G CH 14 仅支持 20 MHz 频宽', 'warn');
          return;
        }
        const payload = {
          action: 'set_node_radio',
          al_mac: alMac,
          band: bKey,
          channel: nextCh,
          htmode: nextHt,
          is_local: isLocalNode,
        };
        if (nextDisabled !== null) {
          payload.disabled = nextDisabled;
        }
        if (plSel.value) {
          payload.power_level = plSel.value;
        } else if (txpSel.value !== 'auto') {
          payload.txpower = Number(txpSel.value);
        } else if (reqOv?.txpower != null || reqOv?.power_level) {
          payload.txpower = 0;
        }
        await runBusy(applyRfB, '下发中…', ro, async () => {
          try {
            await postMesh(
              payload,
              (res) => res?.queued
                ? `${bLbl} 射频设置已排队（节点离线，上线后自动生效）`
                : `已向 ${bLbl} 下发射频设置（${nextDisabled ? '已关闭' : `${nextCh === 'auto' ? '自动信道' : `CH ${nextCh}`} · ${nextHt}`}）`
            );
          } catch (e) {
            ctx.store.toast(`射频设置下发失败：${e?.message || e}`, 'danger');
          }
        });
      });

      const statusBdg = isMeshOff
        ? bdg('muted', '全网已关')
        : r.disabled
          ? bdg('muted', '已关闭')
          : r.live === false
            ? bdg('muted', '离线')
            : r.up === false
              ? bdg('warn', '未就绪')
              : bdg('ok', '运行中');
      const cfgBdg = cfgState === 'applied'
        ? bdg('ok', '已生效')
        : cfgState === 'pending'
          ? bdg('warn', cfgErrTxt ? `待生效 · ${cfgErrTxt}` : '待生效')
          : cfgState === 'rejected'
            ? bdg('danger', cfgErrTxt ? `被拒绝 · ${cfgErrTxt}` : '被拒绝')
            : null;

      rfCards.push(h('div', { class: 'subont-radio-card', 'data-band': bKey },
        h('div', { class: 'subont-radio-head' },
          row(8,
            bdg(bKey === '2g' ? 'ok' : 'info', bLbl),
            h('strong', { style: { fontSize: '13.5px' } }, r.ssid || `${bLbl} 射频`),
            statusBdg,
            cfgBdg
          ),
          h('span', { class: 'hint mono', style: { fontSize: '11.5px' } }, r.bssid || r.ruid || '')
        ),
        isMeshOff ? alrt('info', '受全网频段开关控制', `当前全网 ${bKey === '2g' ? '2.4G' : '5G'} 已被关闭，如需恢复请在 Mesh 拓扑页开启全网频段开关。`) : null,
        cfgState === 'rejected' && cfgErr ? alrt('danger', `射频配置被拒绝 (${cfgErr})`, `节点返回错误原因：${cfgErrTxt}，请调整参数后重新下发。`) : null,
        h('div', { class: 'subont-radio-metrics' },
          metricTile('当前信道', chDisp, chSub, ''),
          metricTile('频宽 / 模式', bwDisp, bwSub, ''),
          metricTile('发射功率', txpDisp, '', ''),
          metricTile('关联终端', staDisp, '', '')
        ),
        h('div', { class: 'subont-util-wrap' },
          spr(8, h('span', { class: 'hint' }, '信道利用率'), h('span', { class: 'mono', style: { fontSize: '12px', fontWeight: 600 } }, utilPct != null ? `${utilPct}%` : '--')),
          h('div', { class: 'subont-util-bar' }, h('i', { class: `subont-util-fill${utilCls ? ` ${utilCls}` : ''}`, style: { width: `${utilPct ?? 0}%` } }))
        ),
        spr(8,
          h('label', { class: 'row', style: { gap: '8px', cursor: ro || isMeshOff ? 'not-allowed' : 'pointer' } },
            enChk,
            h('strong', { style: { fontSize: '13px' } }, '启用射频')
          ),
          h('span', { class: 'hint' }, isMeshOff ? '全网已关' : isWirelessBh ? '无线回程保护：禁止关闭射频' : isDisabled ? '当前已关闭' : '射频开启')
        ),
        h('div', { class: 'subont-radio-grid' },
          fld('目标信道', chSel),
          fld('频宽模式 (htmode)', htSel),
          fld('功率档位', plSel),
          fld('发射功率 (dBm)', txpSel)
        ),
        spr(8, prefB, applyRfB),
        prefBox
      ));
    }
    out.appendChild(h('div', { class: rfCards.length >= 2 ? 'subont-rf-grid' : 'stack' }, ...rfCards));

    // EasyMesh Roaming & Reporting Policy Card (0x8003)
    const r2In = inp({ type: 'number', min: -95, max: -40, disabled: ro, value: String(state.meshData?.roam_rssi_2g ?? -78) });
    const r5In = inp({ type: 'number', min: -95, max: -40, disabled: ro, value: String(state.meshData?.roam_rssi_5g ?? -72) });
    const intIn = inp({ type: 'number', min: 5, max: 255, disabled: ro, value: '30' });
    const utilIn = inp({ type: 'number', min: 10, max: 95, disabled: ro, value: '75' });

    const policyB = btn('下发策略 (0x8003)', 'btn-sm btn-primary', ro, async () => {
      const r2 = Math.max(-95, Math.min(-40, Math.round(Number(r2In.value) || -78)));
      const r5 = Math.max(-95, Math.min(-40, Math.round(Number(r5In.value) || -72)));
      const rpt = Math.max(5, Math.min(255, Math.round(Number(intIn.value) || 30)));
      const uth = Math.max(10, Math.min(95, Math.round(Number(utilIn.value) || 75)));
      await runBusy(policyB, '下发中…', ro, async () => {
        try {
          await postMesh({
            action: 'node_action',
            al_mac: alMac,
            node_action: 'map_policy',
            rssi_2g: r2,
            rssi_5g: r5,
            report_interval_s: rpt,
            chan_util_thresh: uth,
          }, '已向节点下发 EasyMesh 漫游与上报策略 (0x8003)');
        } catch (e) {
          ctx.store.toast(`下发策略失败：${e?.message || e}`, 'danger');
        }
      });
    });

    out.appendChild(h('div', { class: 'subont-radio-card' },
      h('div', { class: 'subont-radio-head' },
        h('strong', { style: { fontSize: '13.5px' } }, 'EasyMesh 漫游与上报策略 (0x8003)'),
        bdg('info', 'Multi-AP Policy')
      ),
      h('div', { class: 'subont-policy-grid' },
        fld('2.4G RSSI 漫游门限 (dBm)', r2In, '范围 -95 至 -40'),
        fld('5G RSSI 漫游门限 (dBm)', r5In, '范围 -95 至 -40'),
        fld('周期度量上报间隔 (秒)', intIn, '范围 5 至 255 秒'),
        fld('信道利用率告警阈值 (%)', utilIn, '范围 10% 至 95%')
      ),
      spr(8, h('span', { class: 'hint' }, '向子节点实时推送 Steering 与 Metrics Reporting 门限'), policyB)
    ));

    return out;
  }

  // ── Tab 3: LAN 网口逐口管理 ─────────────────────────────────────────
  function renderLanTab() {
    const o = state.onu, n = state.node;
    const onuId = curOnuId();
    const hasOmciUnis = onuId != null && Array.isArray(o?.unis) && o.unis.length > 0;
    const ports = hasOmciUnis
      ? o.unis
      : Array.isArray(n?.ports) && n.ports.length > 0
        ? n.ports
        : [];
    const out = cls('stack');
    out.style.gap = '12px';

    if (!ports.length) {
      out.appendChild(h('div', { class: 'empty-box' }, '暂未采集到该节点的物理以太网口信息，请确认从光猫已进入 OMCI_SYNCED 状态后刷新重试。'));
      return out;
    }

    const upCnt = ports.filter((u) => Boolean(u.link ?? u.up)).length;
    const lockedCnt = ports.filter((u) => Boolean(u.admin_locked)).length;
    out.appendChild(spr(8,
      row(6,
        bdg('info', `共 ${ports.length} 口`),
        bdg(upCnt > 0 ? 'ok' : 'muted', `${upCnt} 口已连接`),
        lockedCnt > 0 ? bdg('danger', `${lockedCnt} 口已锁定`) : null
      ),
      !hasOmciUnis ? bdg('muted', '只读视图（需 FTTR OMCI 在线）') : null
    ));

    const grid = cls('subont-port-grid');
    ports.forEach((u, idx) => {
      const portNum = Number(u.port ?? u.slot ?? (idx + 1));
      const portName = u.name ? String(u.name).toUpperCase() : `LAN${portNum}`;
      const up = Boolean(u.link ?? u.up);
      const locked = Boolean(u.admin_locked);
      const linkText = fmtSpeedDuplex(u);

      const adminChk = h('input', {
        type: 'checkbox',
        class: 'apple-switch',
        checked: !locked,
        disabled: ro || !hasOmciUnis,
      });
      adminChk.addEventListener('change', async () => {
        const enable = adminChk.checked;
        adminChk.disabled = true;
        try {
          await postFttrOnu(
            { onu_id: onuId, action: 'uni_admin', port: portNum, enable },
            enable ? `已启用 ${portName} 网口` : `已锁定关闭 ${portName} 网口`
          );
        } catch (e) {
          adminChk.checked = !enable;
          adminChk.disabled = ro || !hasOmciUnis;
          ctx.store.toast(`${portName} 状态切换失败：${e?.message || e}`, 'danger');
        }
      });

      const rxB = u.rx_bytes ?? u.rx_octets;
      const txB = u.tx_bytes ?? u.tx_octets;
      const rxP = u.rx_packets ?? u.rx_pkts;
      const txP = u.tx_packets ?? u.tx_pkts;
      const rxTxTxt = (rxB != null || txB != null)
        ? `${fmtBytes(rxB ?? 0)} / ${fmtBytes(txB ?? 0)}`
        : (rxP != null || txP != null)
          ? `${Number(rxP || 0).toLocaleString()} / ${Number(txP || 0).toLocaleString()} 包`
          : '--';
      const crcErr = Number(u.crc_errors ?? u.fcs_errors ?? 0);
      const dropCnt = Number(u.drop_events ?? u.drop_pkts ?? ((Number(u.rx_drops || 0)) + (Number(u.tx_drops || 0))));

      const spdSel = sel(UNI_SPD_OPTS, inferUniModeValue(u), ro || !hasOmciUnis);
      const vlanIn = inp({
        type: 'number',
        min: 0,
        max: 4094,
        disabled: ro || !hasOmciUnis,
        placeholder: 'VLAN (0=桥接)',
        value: String(u.vlan_id ?? 0),
      });

      const applyPortB = btn('应用网口配置', 'btn-sm btn-primary', ro || !hasOmciUnis, async () => {
        const vlan = Math.max(0, Math.min(4094, Math.round(Number(vlanIn.value) || 0)));
        await runBusy(applyPortB, '应用中…', ro || !hasOmciUnis, async () => {
          try {
            await postFttrOnu(
              { onu_id: onuId, action: 'uni_config', port: portNum, speed_mode: spdSel.value, vlan_id: vlan },
              `${portName} 配置已下发（${spdSel.value}${vlan > 0 ? ` · VLAN ${vlan}` : ' · 默认桥接'}）`
            );
          } catch (e) {
            ctx.store.toast(`${portName} 配置下发失败：${e?.message || e}`, 'danger');
          }
        });
      });

      const cardCls = `subont-port-card${locked ? ' is-disabled' : up ? ' is-up' : ''}`;
      const ledCls = `subont-port-led${locked ? ' is-danger' : up ? ' is-up' : ''}`;

      grid.appendChild(h('div', { class: cardCls },
        h('div', { class: 'subont-port-head' },
          h('div', { class: 'subont-port-title' },
            h('i', { class: ledCls }),
            h('span', null, portName),
            bdg(up && !locked ? 'ok' : 'muted', linkText),
            locked ? bdg('danger', '已锁定') : null,
            u.vlan_id > 0 ? bdg('info', `VLAN ${u.vlan_id}`) : null
          ),
          h('label', { class: 'row', style: { gap: '6px', cursor: ro || !hasOmciUnis ? 'not-allowed' : 'pointer' } },
            h('span', { class: 'hint', style: { fontSize: '12px' } }, locked ? '已锁定' : '启用'),
            adminChk
          )
        ),
        h('div', { class: 'subont-port-counters' },
          h('span', null, `RX/TX: ${rxTxTxt}`),
          h('span', { style: { color: crcErr > 0 || dropCnt > 0 ? 'var(--amber)' : '' } }, `CRC ${crcErr} · 丢包 ${dropCnt}`)
        ),
        hasOmciUnis ? h('div', { class: 'subont-port-controls' },
          spdSel,
          vlanIn,
          applyPortB
        ) : null
      ));
    });
    out.appendChild(grid);

    return out;
  }

  // ── Tab 4: 关联终端与漫游控制 ───────────────────────────────────────
  function renderClientsTab() {
    const alMac = curAlMac();
    const list = resolveEffectiveClients();
    const out = cls('stack');
    out.style.gap = '12px';

    const searchIn = inp({
      class: 'input filter-input',
      placeholder: '搜索终端名 / IP / MAC…',
      value: state.clientSearch,
      onInput: () => {
        state.clientSearch = searchIn.value;
        paintList();
      },
    });

    out.appendChild(spr(8,
      row(6,
        bdg('info', `共 ${list.length} 台关联终端`),
        alMac ? bdg('muted', '1905.1 漫游 / 拒连可用') : bdg('muted', '未关联 Mesh 节点')
      ),
      list.length > 2 ? searchIn : null
    ));

    const listHost = cls('stack');
    listHost.style.gap = '10px';
    out.appendChild(listHost);

    function paintList() {
      clearEl(listHost);
      const qCur = state.clientSearch.trim().toLowerCase();
      const rows = qCur
        ? list.filter((c) => [c.nickname, c.hostname, c.vendor, c.device_model, c.os_hint, c.ip, c.mac, c.band].some((v) => String(v || '').toLowerCase().includes(qCur)))
        : list;

      if (!rows.length) {
        listHost.appendChild(h('div', { class: 'empty-box' }, list.length ? '没有匹配筛选条件的终端。' : '当前从光猫暂无在线关联终端。'));
        return;
      }

      for (const c of rows) {
        const name = c.nickname || c.alias || (c.hostname && c.hostname !== '*' ? c.hostname : '') || c.ip || c.mac || '在线终端';
        const staMac = String(c.mac || '').trim();
        const isWired = /^(wired|lan|eth)/i.test(String(c.conn_type || c.access_type || '')) || String(c.connection || '').toLowerCase() === 'mesh_eth';
        const rssi = c.signal_dbm ?? c.rssi ?? c.signal;
        const okRssi = !isWired && rssi != null && Number.isFinite(Number(rssi)) && Number(rssi) < 0;
        const bText = isWired ? (c.port_label || 'LAN') : (c.band ? String(c.band).toUpperCase() : 'Wi-Fi');
        const rateTxt = [c.tx_mbps > 0 ? `TX ${Math.round(c.tx_mbps)}M` : '', c.rx_mbps > 0 ? `RX ${Math.round(c.rx_mbps)}M` : ''].filter(Boolean).join(' / ');
        const durTxt = c.online_sec > 0 ? fmtDuration(c.online_sec) : '';
        const srcBssid = String(c.bssid || '').trim();

        const targets = buildSteerTargets(state.allNodes, state.node, srcBssid);
        const tgtOpts = [
          ...targets.map((t) => [t.bssid, t.label]),
          ['__custom__', '手动输入目标 BSSID…'],
        ];
        const tgtSel = sel(tgtOpts, tgtOpts[0]?.[0] || '__custom__', ro || !alMac);
        tgtSel.style.flex = '1 1 200px';
        const customBssidIn = inp({ class: 'input mono', placeholder: '目标 BSSID (xx:xx:xx:xx:xx:xx)', disabled: ro || !alMac });
        customBssidIn.style.display = tgtSel.value === '__custom__' ? '' : 'none';
        tgtSel.addEventListener('change', () => {
          customBssidIn.style.display = tgtSel.value === '__custom__' ? '' : 'none';
        });

        const hardChk = h('input', { type: 'checkbox', disabled: ro || !alMac });
        const steerB = btn('引导漫游 (0x8014)', 'btn-sm btn-primary', ro || !alMac || !MAC_RE.test(staMac), async () => {
          const dstBssid = (tgtSel.value === '__custom__' ? customBssidIn.value : tgtSel.value).trim();
          if (!MAC_RE.test(dstBssid)) {
            return ctx.store.toast('请选择或输入有效的目标 BSSID', 'warn');
          }
          await runBusy(steerB, '引导中…', ro || !alMac, async () => {
            try {
              const payload = {
                action: 'node_action',
                al_mac: alMac,
                node_action: 'steer',
                sta_mac: staMac,
                dst_bssid: dstBssid,
                target_bssid: dstBssid,
                disassoc_imminent: hardChk.checked,
                disassoc_timer: hardChk.checked ? 100 : 0,
              };
              if (MAC_RE.test(srcBssid)) payload.src_bssid = srcBssid;
              await postMesh(payload, `已向「${name}」发送漫游引导 (${hardChk.checked ? '强切' : '软引导'})`);
            } catch (e) {
              ctx.store.toast(`漫游引导失败：${e?.message || e}`, 'danger');
            }
          });
        });

        const durSel = sel(ASSOC_DUR_OPTS, '180', ro || !alMac);
        durSel.style.width = '126px';
        durSel.style.flex = 'none';

        const blockB = btn('临时拒连 (0x8016)', 'btn-sm btn-danger', ro || !alMac || !MAC_RE.test(staMac), async () => {
          const sec = Number(durSel.value || 180);
          await runBusy(blockB, '拒连中…', ro || !alMac, async () => {
            try {
              const payload = {
                action: 'node_action',
                al_mac: alMac,
                node_action: 'assoc_ctrl',
                sta_mac: staMac,
                block: true,
                validity_sec: sec,
              };
              if (MAC_RE.test(srcBssid)) payload.bssid = srcBssid;
              await postMesh(payload, `已对「${name}」下发 ${sec}s 临时拒连，促使终端切换至更优节点`);
            } catch (e) {
              ctx.store.toast(`临时拒连失败：${e?.message || e}`, 'danger');
            }
          });
        });

        const unblockB = btn('解除拒连', 'btn-sm', ro || !alMac || !MAC_RE.test(staMac), async () => {
          await runBusy(unblockB, '解除中…', ro || !alMac, async () => {
            try {
              const payload = {
                action: 'node_action',
                al_mac: alMac,
                node_action: 'assoc_ctrl',
                sta_mac: staMac,
                block: false,
                validity_sec: 0,
              };
              if (MAC_RE.test(srcBssid)) payload.bssid = srcBssid;
              await postMesh(payload, `已解除「${name}」的关联拒连限制`);
            } catch (e) {
              ctx.store.toast(`解除拒连失败：${e?.message || e}`, 'danger');
            }
          });
        });

        const ctrlPanel = alMac && !isWired && MAC_RE.test(staMac)
          ? h('div', { class: 'stack', style: { gap: '8px', paddingTop: '8px', borderTop: '1px solid var(--line)' } },
              row(8, tgtSel, customBssidIn),
              spr(8,
                h('label', { class: 'row hint', style: { gap: '6px', cursor: ro ? 'not-allowed' : 'pointer' } }, hardChk, '强切 (Disassoc Imminent)'),
                steerB
              ),
              spr(8,
                row(8, h('span', { class: 'hint' }, '粘滞终端临时拒连：'), durSel),
                row(6, unblockB, blockB)
              )
            )
          : null;

        const idBadgeText = [c.device_model || c.vendor || '', c.os_hint || ''].find((v) => v && !name.toLowerCase().includes(String(v).toLowerCase())) || '';
        listHost.appendChild(h('div', { class: 'subont-radio-card', style: { gap: '8px' } },
          spr(8,
            row(8,
              h('strong', { style: { fontSize: '13.5px' } }, name),
              bdg(isWired ? 'ok' : 'info', bText),
              idBadgeText ? bdg('muted', idBadgeText) : null,
              c.blocked ? bdg('danger', '已禁网') : null
            ),
            okRssi ? renderSignalBars(Math.round(Number(rssi))) : bdg('muted', isWired ? '有线接入' : '信号未知')
          ),
          h('div', { class: 'hint mono', style: { fontSize: '12px' } },
            [c.ip || '--', staMac || '--', rateTxt, durTxt ? `在线 ${durTxt}` : ''].filter(Boolean).join(' · ')
          ),
          ctrlPanel
        ));
      }
    }

    paintList();
    return out;
  }

  // ── Tab 5: 协议诊断与 OMCI MIB 浏览器 ───────────────────────────────
  function renderDiagTab() {
    const onuId = curOnuId(), alMac = curAlMac();
    const o = state.onu, n = state.node;
    const out = cls('stack');
    out.style.gap = '14px';

    const mibHost = cls('stack');
    mibHost.style.gap = '10px';
    const knownMeCnt = Number(o?.mib_me_count ?? n?.mib_me_count ?? 0);
    const knownVendorCnt = Number(o?.mib_vendor_me_count ?? n?.mib_vendor_me_count ?? 0);
    const mibCountBdg = bdg(
      state.mibEntries ? 'info' : 'muted',
      state.mibEntries
        ? `${state.mibEntries.length} 条 ME`
        : knownMeCnt > 0
          ? `缓存 ${knownMeCnt} 条${knownVendorCnt > 0 ? ` (私有 ${knownVendorCnt})` : ''}`
          : '未加载'
    );

    const loadMib = async () => {
      if (onuId == null) return;
      state.mibLoading = true;
      paintMib();
      try {
        const res = await ctx.api.get(`${FTTR_MIB_API}?onu_id=${encodeURIComponent(onuId)}`, { timeoutMs: 30000 });
        assertApiOk(res, '加载 OMCI MIB 失败');
        state.mibRaw = res;
        state.mibEntries = normalizeMibEntries(res);
        ctx.store.toast(`已加载 ${state.mibEntries.length} 条 OMCI MIB 记录`, 'ok', 2200);
      } catch (e) {
        ctx.store.toast(`加载 MIB 失败：${e?.message || e}`, 'danger');
      } finally {
        state.mibLoading = false;
        if (!state.disposed) paintMib();
      }
    };

    const loadMibB = btn('加载全量 MIB', 'btn-sm btn-primary', onuId == null, () => runBusy(loadMibB, '加载中…', onuId == null, loadMib));
    const reuploadB = btn('只读重新拉取 MIB', 'btn-sm', ro || onuId == null, async () => {
      await runBusy(reuploadB, '触发拉取中…', ro || onuId == null, async () => {
        try {
          await postFttrOnu({ onu_id: onuId, action: 'mib_upload_ro' }, '已触发只读 MIB Upload，正在刷新表项…', { refresh: false });
          await new Promise((r) => setTimeout(r, 1800));
          if (!state.disposed) await loadMib();
        } catch (e) {
          ctx.store.toast(`重新拉取 MIB 失败：${e?.message || e}`, 'danger');
        }
      });
    });
    const copyMibB = btn('复制 JSON', 'btn-sm', !state.mibRaw, () => {
      copyText(ctx, JSON.stringify(state.mibRaw || state.mibEntries || [], null, 2), '已复制 OMCI MIB JSON');
    });

    const mibSearchIn = inp({
      class: 'input filter-input',
      placeholder: '搜索 ME Class / 名称 / Instance / Hex…',
      value: state.mibSearch,
      onInput: () => {
        state.mibSearch = mibSearchIn.value;
        paintMib();
      },
    });
    const fAllB = h('button', { type: 'button', class: `scenario-chip${state.mibFilter === 'all' ? ' active' : ''}`, onClick: () => { state.mibFilter = 'all'; paintMib(); } }, '全部');
    const fZteB = h('button', { type: 'button', class: `scenario-chip${state.mibFilter === 'zte' ? ' active' : ''}`, onClick: () => { state.mibFilter = 'zte'; paintMib(); } }, '仅中兴私有 ME (65280+)');

    function paintMib() {
      fAllB.className = `scenario-chip${state.mibFilter === 'all' ? ' active' : ''}`;
      fZteB.className = `scenario-chip${state.mibFilter === 'zte' ? ' active' : ''}`;
      copyMibB.disabled = !state.mibRaw && !state.mibEntries;
      clearEl(mibHost);

      if (onuId == null) {
        mibHost.appendChild(h('div', { class: 'empty-box' }, '当前子节点未关联 FTTR ONU，OMCI MIB 浏览器仅适用于光纤从光猫。'));
        return;
      }
      if (state.mibLoading) {
        mibHost.appendChild(h('div', { class: 'empty-box' }, '正在读取 OMCI MIB 全量快照…'));
        return;
      }
      if (!state.mibEntries) {
        mibHost.appendChild(h('div', { class: 'empty-box' }, '点击上方「加载全量 MIB」即可检视 ONU 全量 ITU-T G.988 与中兴私有扩展 ME 实体。'));
        return;
      }

      const q = state.mibSearch.trim().toLowerCase();
      const matched = state.mibEntries.filter((it) => {
        if (state.mibFilter === 'zte' && !(it.vendor || it.me_class >= 65280)) return false;
        if (!q) return true;
        return String(it.me_class).includes(q)
          || fmtHexId(it.me_class).toLowerCase().includes(q)
          || it.name.toLowerCase().includes(q)
          || fmtHexId(it.instance).toLowerCase().includes(q)
          || it.payload_hex.toLowerCase().includes(q);
      });
      mibCountBdg.className = 'badge badge-info';
      mibCountBdg.textContent = `${matched.length} / ${state.mibEntries.length} 条 ME`;

      if (!matched.length) {
        mibHost.appendChild(h('div', { class: 'empty-box' }, '当前筛选条件下无匹配 ME 实体。'));
        return;
      }

      const limit = state.mibShowAll ? matched.length : 120;
      const visible = matched.slice(0, limit);
      const table = h('div', { class: 'subont-mib-table' },
        h('table', null,
          h('thead', null, h('tr', null,
            h('th', null, 'ME Class'),
            h('th', null, '名称'),
            h('th', null, 'Instance'),
            h('th', null, 'Attr Mask'),
            h('th', null, 'Payload Hex')
          )),
          h('tbody', null, ...visible.map((it) => {
            const hexShort = it.payload_hex.length > 44 ? `${it.payload_hex.slice(0, 44)}…` : (it.payload_hex || '--');
            const hexEl = it.payload_hex
              ? h('span', {
                  class: 'subont-hex',
                  title: `${it.payload_hex}（点击复制）`,
                  style: { cursor: 'pointer' },
                  onClick: () => copyText(ctx, it.payload_hex, `已复制 ME ${it.me_class} Payload Hex`),
                }, hexShort)
              : '--';
            return h('tr', null,
              h('td', { style: { whiteSpace: 'nowrap' } },
                it.vendor || it.me_class >= 65280
                  ? bdg('info', `${it.me_class}`)
                  : `${it.me_class}`
              ),
              h('td', { style: { fontFamily: 'var(--font)' } }, it.name),
              h('td', null, fmtHexId(it.instance)),
              h('td', null, it.attr_mask != null ? fmtHexId(it.attr_mask) : '--'),
              h('td', null, hexEl)
            );
          }))
        )
      );
      mibHost.appendChild(table);
      if (matched.length > limit) {
        mibHost.appendChild(btn(`展开剩余 ${matched.length - limit} 条 ME`, 'btn-sm', false, () => {
          state.mibShowAll = true;
          paintMib();
        }));
      }
    }
    paintMib();

    out.appendChild(h('div', { class: 'subont-radio-card' },
      h('div', { class: 'subont-radio-head' },
        row(8, h('strong', { style: { fontSize: '13.5px' } }, 'OMCI MIB 浏览器'), mibCountBdg),
        row(6, loadMibB, reuploadB, copyMibB)
      ),
      spr(8, h('div', { class: 'scenario-inline' }, fAllB, fZteB), mibSearchIn),
      mibHost
    ));

    // Section B: 1905.1 / ZTE 0x0B Live Frames Dump
    const framesHost = cls('stack');
    framesHost.style.gap = '8px';
    const frameCntBdg = bdg('muted', state.frames ? `${state.frames.length} 帧` : '未拉取');

    const dumpB = btn('拉取最近 1905.1 帧', 'btn-sm btn-primary', !alMac, async () => {
      await runBusy(dumpB, '拉取中…', !alMac, async () => {
        state.framesLoading = true;
        paintFrames();
        try {
          const res = await postMesh({ action: 'frames_dump', al_mac: alMac }, null, { refresh: false });
          state.frames = normalizeFrames(res);
          ctx.store.toast(`已拉取最近 ${state.frames.length} 条 1905.1 报文`, 'ok', 2200);
        } catch (e) {
          ctx.store.toast(`拉取报文失败：${e?.message || e}`, 'danger');
        } finally {
          state.framesLoading = false;
          if (!state.disposed) paintFrames();
        }
      });
    });

    const copyFramesB = btn('复制 JSON', 'btn-sm', !state.frames?.length, () => {
      copyText(ctx, JSON.stringify((state.frames || []).map((f) => f.raw), null, 2), '已复制 1905.1 报文 JSON');
    });

    const frameFilters = [
      ['all', '全部'],
      ['0x0B', '0x0B ZTE'],
      ['0x8002', '0x8002'],
      ['0x800E', '0x800E'],
      ['0x8005', '0x8005'],
    ];
    const frameFilterBtns = frameFilters.map(([id, lbl]) =>
      h('button', {
        type: 'button',
        class: `scenario-chip${state.frameFilter === id ? ' active' : ''}`,
        onClick: () => { state.frameFilter = id; paintFrames(); },
      }, lbl)
    );

    function paintFrames() {
      frameFilterBtns.forEach((b, idx) => {
        b.className = `scenario-chip${state.frameFilter === frameFilters[idx][0] ? ' active' : ''}`;
      });
      copyFramesB.disabled = !state.frames?.length;
      clearEl(framesHost);

      if (!alMac) {
        framesHost.appendChild(h('div', { class: 'empty-box' }, '需关联 Mesh 1905.1 节点后方可抓取二层帧记录。'));
        return;
      }
      if (state.framesLoading) {
        framesHost.appendChild(h('div', { class: 'empty-box' }, '正在从 zmeshd 环形缓冲区读取最近 1905.1 帧…'));
        return;
      }
      if (!state.frames) {
        frameCntBdg.textContent = '未拉取';
        framesHost.appendChild(h('div', { class: 'empty-box' }, '点击「拉取最近 1905.1 帧」查看与该节点交互的 ZTE 0x0B、0x8002、0x800E、0x8005 报文及原始 Hex。'));
        return;
      }

      const list = state.frameFilter === 'all'
        ? state.frames
        : state.frames.filter((f) => f.typeHex.toUpperCase() === state.frameFilter.toUpperCase() || f.fullType.toUpperCase() === state.frameFilter.toUpperCase());
      frameCntBdg.className = 'badge badge-info';
      frameCntBdg.textContent = `${list.length} / ${state.frames.length} 帧`;

      if (!list.length) {
        framesHost.appendChild(h('div', { class: 'empty-box' }, '缓冲区中暂无符合当前过滤条件的 1905.1 报文。'));
        return;
      }

      for (const f of list.slice(0, 60)) {
        const meta = [
          f.mid != null ? `MID ${f.mid}` : '',
          f.len != null ? `${f.len} B` : '',
          f.peer || '',
          f.ts ? String(f.ts) : '',
        ].filter(Boolean).join(' · ');
        const formattedHex = f.hex
          ? f.hex.replace(/\s+/g, '').replace(/(.{2})/g, '$1 ').trim().replace(/((?:[0-9a-fA-F]{2} ){16})/g, '$1\n')
          : '';
        framesHost.appendChild(
          h('details', { class: 'details-card' },
            h('summary', { style: { padding: '9px 12px', fontSize: '12.5px' } },
              row(6,
                bdg(f.dir === 'TX' ? 'info' : 'ok', f.dir),
                bdg(f.typeHex === '0x0B' ? 'warn' : 'muted', f.typeHex),
                h('span', { style: { fontWeight: 600 } }, f.summary || f.typeHex),
                meta ? h('span', { class: 'hint mono', style: { fontSize: '11.5px' } }, meta) : null
              )
            ),
            h('div', { class: 'details-body', style: { padding: '10px 12px', gap: '8px' } },
              formattedHex
                ? h('div', { class: 'subont-mib-table' }, h('pre', { class: 'subont-hex' }, formattedHex))
                : h('span', { class: 'hint' }, '无原始 Hex 载荷'),
              f.hex ? row(6, btn('复制报文 Hex', 'btn-sm', false, () => copyText(ctx, f.hex, '已复制帧 Hex'))) : null
            )
          )
        );
      }
    }
    paintFrames();

    out.appendChild(h('div', { class: 'subont-radio-card' },
      h('div', { class: 'subont-radio-head' },
        row(8, h('strong', { style: { fontSize: '13.5px' } }, '1905.1 / ZTE 0x0B 实时报文诊断'), frameCntBdg),
        row(6, dumpB, copyFramesB)
      ),
      h('div', { class: 'scenario-inline' }, ...frameFilterBtns),
      framesHost
    ));

    return out;
  }

  function renderPane() {
    clearEl(paneSlot);
    if (state.tab === 'rf') paneSlot.appendChild(renderRfTab());
    else if (state.tab === 'lan') paneSlot.appendChild(renderLanTab());
    else if (state.tab === 'clients') paneSlot.appendChild(renderClientsTab());
    else if (state.tab === 'diag') paneSlot.appendChild(renderDiagTab());
    else paneSlot.appendChild(renderOverviewTab());
  }

  function renderAll() {
    renderHero();
    renderTabBar();
    renderPane();
  }

  renderAll();

  const subtitleParts = [
    state.node?.room || state.onu?.room || '从光猫统一控制中心',
    state.node?.ip || state.onu?.sn || state.onu?.['序列号'] || curAlMac(),
  ].filter(Boolean);

  ctx.store.openDrawer(curTitle(), root, {
    subtitle: subtitleParts.join(' · '),
    variant: 'modal',
    wide: true,
    onClose: () => { state.disposed = true; },
  });

  const shouldHydrate = (!state.onu && (
    Boolean(state.node?.fttr_matched)
    || curOnuId() != null
    || String(state.node?.backhaul_type || state.node?.backhaul || '').toLowerCase() === 'fttr'
    || String(state.node?.proto_id || state.node?.protocol || '').toLowerCase() === 'zte_oem'
    || String(state.node?.backhaul_port || '').toLowerCase().startsWith('fttr')
  )) || (!state.node && Boolean(state.onu)) || !state.allNodes.length;

  if (shouldHydrate) {
    refreshLiveData().catch(() => {});
  }
}
