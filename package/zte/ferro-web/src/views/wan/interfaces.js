// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Network Interfaces, SFP/Devices & IPv6/Globals Console

import {
  h, createAutoRefresh, isUserBusyIn, preserveUiState, fmtBytes, fmtDuration, renderAlert, renderBadge, renderButton, renderCard,
  renderDataTable, renderField, renderPasswordToggle, renderSelect, renderStatTile, renderSwitchRow,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending } from '../../lib/api.js';
import {
  ALL_SFP_MODES, IPV4_RE, SFP_CORE_MODES, SFP_EXPERT_MODES, WAN_WRITE_TIMEOUT_MS,
  clearEl, fmtIpv4, fmtList, inRange, mkActionFoot, mkChoice, mkHead, mkIn,
  normMac, openConfirmModal, openDialLogModal, parseErrors, parseList,
  renderErrorBox, validUnicastMac,
} from './common.js';

const SUB_TABS = [['interfaces', '逻辑接口'], ['devices', '设备与端口'], ['ipv6', 'IPv6 与全局']];
const PROTOS = [['static', '静态地址'], ['dhcp', 'DHCP 客户端'], ['pppoe', 'PPPoE 拨号'], ['dhcpv6', 'DHCPv6 客户端'], ['none', '不配置协议']];
const PROTO_LBL = { static: '静态地址', dhcp: 'DHCP', pppoe: 'PPPoE 拨号', dhcpv6: 'DHCPv6', none: '无协议', wireguard: 'WireGuard', gre: 'GRE', vxlan: 'VXLAN' };
const KNOWN_ZONES = [
  { id: 'lan', title: 'LAN 局域网区域', tone: 'ok', border: 'var(--green)', desc: '允许内网互访与向外转发。' },
  { id: 'wan', title: 'WAN 广域网区域', tone: 'info', border: 'var(--blue)', desc: '入站默认拒绝并启用 NAT 伪装。' },
  { id: 'vpn', title: 'VPN / 专网区域', tone: 'warn', border: 'var(--amber)', desc: '隧道与专网互联区域。' },
  { id: '', title: '未指定区域', tone: 'muted', border: 'var(--line)', desc: '不加入防火墙区域，用于桥接/隔离。' },
];
const DEV_TYPES = [['bridge', '网桥 (bridge)'], ['8021q', '802.1Q VLAN (8021q)'], ['8021ad', '802.1ad QinQ (8021ad)'], ['macvlan', 'MAC VLAN (macvlan)']];
const DEV_TYPE_SET = new Set(['bridge', '8021q', '8021ad', 'macvlan']);
const MACVLAN_MODES = [['private', 'private（私有隔离）'], ['vepa', 'vepa（经交换机转发）'], ['bridge', 'bridge（同父口桥接）'], ['passthru', 'passthru（独占透传）']];
const PPPOE_V6 = [['1', '自动开启（推荐）'], ['auto', '自动 (wan6)'], ['0', '关闭']];
const V6_LBL = { server: '服务端', relay: '中继', hybrid: '混合', disabled: '已禁用' };
const NAME_RE = /^[a-zA-Z][a-zA-Z0-9_]{0,14}$/;
const KA_RE = /^\d+(\s+\d+)?$/;
const DYNAMIC_WIFI_RE = /^(phy\d+-ap\d+|wlan\d+)/i;
const EXCLUDED_PORT_RE = /^(lo|pppoe-|phy\d+-ap|wlan\d+|zte_pon_|zte_iptv_|br-pon-|br-wan-bridge|br-iptv|pon(?:$|\.)|fttr|zx201_conduit)/i;
const MANAGED_IFACE_RE = /^zte_pon_|^zx201_conduit$|^wan_bridge$/i;
const isManagedIface = (iface) => Boolean(iface && (iface.managed === true || MANAGED_IFACE_RE.test(String(iface.name || ''))));
const isProtectedIface = (iface) => Boolean(iface && (iface.protected === true || iface.name === 'lan' || iface.name === 'loopback'));
const utf8Len = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(String(s)).length : String(s).length);
const asBool = (v) => v === true || v === '1' || v === 1;
const asStrArr = (v) => (Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean) : []);

const fmtPort = (p) => (/^(phy\d+-ap\d+|wlan\d+)/i.test(String(p || '')) ? 'Wi-Fi' : String(p || ''));
const fmtPkts = (n) => (n == null || Number.isNaN(Number(n)) || Number(n) < 0 ? '无包计数' : `${Number(n).toLocaleString('en-US')} 包`);
const mkSel = (o, v, d, fn) => renderSelect(o, v, { disabled: d, onChange: (e) => fn(e.target.value) });
const mkSw = (t, s, c, fn, d = false) => { const cb = h('input', { type: 'checkbox', checked: Boolean(c), disabled: d, onChange: () => fn(Boolean(cb.checked)) }); return renderSwitchRow(t, s, cb); };
const mkBindIn = (v, ph, d, fn, ex = {}) => { const el = mkIn(v, ph, d, { onInput: () => fn(el.value), ...ex }); return el; };

function zoneMeta(z) {
  const c = String(z || '').trim();
  return KNOWN_ZONES.find((x) => x.id === c.toLowerCase()) || { id: c, title: `${c.toUpperCase()} 自定义区域`, tone: 'muted', border: 'var(--muted)', desc: '已有自定义防火墙区域（保持原归属）。' };
}

function buildZones(dataZones, cur) {
  const out = [...KNOWN_ZONES], seen = new Set(out.map((z) => z.id));
  for (const n of [...(Array.isArray(dataZones) ? dataZones : []), cur].map((x) => String(x || '').trim()).filter(Boolean)) {
    if (!seen.has(n) && !seen.has(n.toLowerCase())) { seen.add(n); out.splice(out.length - 1, 0, zoneMeta(n)); }
  }
  return out;
}

const isUp = (i) => (!i || i.disabled === true || i.disabled === '1' ? false : typeof i.up === 'boolean' ? i.up : String(i.operstate || '').toLowerCase() === 'up');

export function devNorm(t, n, br = false) {
  const s = String(t || '').trim().toLowerCase();
  const name = String(n || '').trim();
  if (s === 'bridge') return 'bridge';
  if (s === '8021ad') return '8021ad';
  if (s === '8021q' || s === 'vlan') return '8021q';
  if (s === 'macvlan') return 'macvlan';
  if (s === 'wireguard' || s === 'tunnel') return s;
  if ((!s || s === 'network') && name.includes('.')) return '8021q';
  if (br || name.startsWith('br-')) return 'bridge';
  if (s === 'device') return 'device';
  return 'netdev';
}

export function devMeta(t, n) {
  const norm = devNorm(t, n);
  const m = String(n || '').trim().toLowerCase();
  if (norm === 'bridge') return ['info', '网桥'];
  if (norm === '8021ad') return ['warn', '802.1ad QinQ'];
  if (norm === '8021q') return ['warn', '802.1Q VLAN'];
  if (norm === 'macvlan') return ['info', 'MAC VLAN'];
  if (norm === 'wireguard' || norm === 'tunnel' || m.startsWith('pppoe-')) return ['muted', '通道'];
  return ['ok', '物理网卡'];
}

export function validateDeviceName(raw, existingNames = []) {
  const name = String(raw || '').trim();
  if (!name) return '请填写设备名称';
  if (utf8Len(name) > 15) return '设备名称不能超过 15 字节';
  if (name === '.' || name === '..' || name.startsWith('.') || name.endsWith('.') || /[\s@/\\:\x00-\x1f\x7f]/.test(name)) {
    return '设备名不能含空白、@、/、\\、: 或非法点号';
  }
  if (existingNames.some((x) => String(x || '').toLowerCase() === name.toLowerCase())) {
    return `设备「${name}」已存在`;
  }
  return null;
}

export function candidatePhysicalPorts(allDevs, extraSelected = []) {
  const out = new Set();
  for (const x of allDevs || []) {
    if (!x?.name || x.can_be_bridge_port === false || x.can_be_parent === false || x.managed === true) continue;
    if (x.type !== 'netdev' && x.type !== 'device') continue;
    if (EXCLUDED_PORT_RE.test(x.name)) continue;
    out.add(x.name);
  }
  for (const p of extraSelected || []) if (p && !DYNAMIC_WIFI_RE.test(p)) out.add(p);
  return [...out].sort((a, b) => a.localeCompare(b));
}

const PON_PARENT_RE = /^pon(?:\.([1-9]\d{0,3}))?$/;
const isPonMacvlanParent = (name) => {
  const m = PON_PARENT_RE.exec(String(name || ''));
  return Boolean(m && (m[1] == null || Number(m[1]) <= 4094));
};

function parentDeviceCandidates(allDevs, selfName = '', devType = '') {
  return (allDevs || [])
    .filter((x) => {
      if (!x?.name || x.name === selfName) return false;
      if (devType === 'macvlan') {
        if (x.can_be_macvlan_parent === false) return false;
        if (x.can_be_macvlan_parent === true || isPonMacvlanParent(x.name)) return true;
      }
      if (x.can_be_parent === false) return false;
      if (x.can_be_parent !== true && (x.managed === true || EXCLUDED_PORT_RE.test(x.name))) return false;
      return x.type !== 'wireguard' && x.type !== 'tunnel';
    })
    .sort((a, b) => ((a.type === 'netdev' || a.type === 'device') ? 0 : 1) - ((b.type === 'netdev' || b.type === 'device') ? 0 : 1) || a.name.localeCompare(b.name))
    .map((x) => x.name);
}

const fmtSpd = (sp, mbps) => { if (sp) return String(sp); const n = Number(mbps); return !mbps || Number.isNaN(n) || n <= 0 ? '' : n >= 1000 ? `${Number.isInteger(n / 1000) ? n / 1000 : (n / 1000).toFixed(1)} Gbps` : `${Math.round(n)} Mbps`; };

export function normalizeDevices(data) {
  const map = new Map();
  const base = (name, ex = {}) => {
    const dtype = ex.type || 'netdev';
    const managed = Boolean(ex.managed);
    return {
      section: '', name, type: 'netdev', ports: [], configured_ports: [], runtime_ports: [],
      ifname: '', vid: null, mode: '', stp: false, multicast_querier: false,
      mtu: null, mtu6: null, txqueuelen: null, mac: '', macaddr: '',
      operstate: '', carrier: null, speed: '', rx_bytes: null, tx_bytes: null,
      igmp_snooping: false, bridge_empty: false, vlan_filtering: false, ipv6: true,
      configured: false, managed: false, protected: false, references: [],
      can_edit: !managed, can_delete: false,
      can_be_parent: !managed && !EXCLUDED_PORT_RE.test(name) && dtype !== 'wireguard' && dtype !== 'tunnel',
      can_be_macvlan_parent: isPonMacvlanParent(name) || (!managed && !EXCLUDED_PORT_RE.test(name) && dtype !== 'wireguard' && dtype !== 'tunnel'),
      can_be_bridge_port: !managed && !EXCLUDED_PORT_RE.test(name) && (dtype === 'netdev' || dtype === 'device'),
      blocked_reason: '',
      ...ex,
    };
  };
  for (const d of data?.devices || []) {
    if (!d?.name || d.name === 'lo') continue;
    const rawCfg = d.configured_ports !== undefined ? parseList(d.configured_ports) : parseList(d.ports);
    const cfgPorts = rawCfg.filter((p) => !DYNAMIC_WIFI_RE.test(p));
    const runPorts = d.runtime_ports !== undefined ? parseList(d.runtime_ports) : parseList(d.ports);
    const st = String(d.operstate || '').toLowerCase();
    const hasDot = d.name.includes('.');
    const rawType = String(d.type || '').trim().toLowerCase();
    const br = rawType === 'bridge' || (!hasDot && (d.name.startsWith('br-') || cfgPorts.length > 0 || runPorts.length > 0));
    const dtype = devNorm(d.type, d.name, br);
    const configured = d.configured !== undefined ? asBool(d.configured) : Boolean(d.section);
    const managed = asBool(d.managed);
    const isProtected = asBool(d.protected);
    const canEdit = typeof d.can_edit === 'boolean' ? d.can_edit : !managed;
    const canBeParent = typeof d.can_be_parent === 'boolean'
      ? d.can_be_parent
      : (!managed && !EXCLUDED_PORT_RE.test(d.name) && dtype !== 'wireguard' && dtype !== 'tunnel');
    const canBeMacvlanParent = typeof d.can_be_macvlan_parent === 'boolean'
      ? d.can_be_macvlan_parent
      : (isPonMacvlanParent(d.name) || canBeParent);
    const canBeBridgePort = typeof d.can_be_bridge_port === 'boolean'
      ? d.can_be_bridge_port
      : (canBeParent && (dtype === 'netdev' || dtype === 'device'));
    map.set(d.name, base(d.name, {
      section: d.section || '', type: dtype,
      ports: runPorts.length ? runPorts : cfgPorts,
      configured_ports: cfgPorts,
      runtime_ports: runPorts,
      ifname: String(d.ifname || '').trim(),
      vid: d.vid != null && d.vid !== '' ? Number(d.vid) : null,
      mode: String(d.mode || '').trim().toLowerCase(),
      stp: asBool(d.stp),
      multicast_querier: asBool(d.multicast_querier),
      mtu: d.mtu ?? null,
      mtu6: d.mtu6 ?? null,
      txqueuelen: d.txqueuelen ?? null,
      mac: d.mac || d.macaddr || '', macaddr: d.macaddr || '',
      operstate: d.operstate || (d.carrier || d.up ? 'up' : d.carrier === false || d.up === false ? 'down' : ''),
      carrier: d.carrier ?? (d.up || st === 'up' ? true : d.up === false || st === 'down' ? false : null),
      speed: fmtSpd(d.speed, d.speed_mbps), rx_bytes: d.rx_bytes ?? null, tx_bytes: d.tx_bytes ?? null,
      igmp_snooping: asBool(d.igmp_snooping),
      bridge_empty: asBool(d.bridge_empty),
      vlan_filtering: asBool(d.vlan_filtering),
      ipv6: d.ipv6 !== false && d.ipv6 !== '0' && d.ipv6 !== 0,
      configured,
      managed,
      protected: isProtected,
      references: asStrArr(d.references),
      can_edit: canEdit,
      can_delete: d.can_delete === true,
      can_be_parent: canBeParent,
      can_be_macvlan_parent: canBeMacvlanParent,
      can_be_bridge_port: canBeBridgePort,
      blocked_reason: String(d.blocked_reason || '').trim(),
    }));
  }
  for (const i of data?.interfaces || []) {
    if (!i || i.name === 'loopback') continue;
    const bp = parseList(i.bridge_ports), dn = i.config_device || i.device;
    if (dn && !dn.startsWith('@') && !map.has(dn)) {
      const u = isUp(i);
      const cfgBp = bp.filter((p) => !DYNAMIC_WIFI_RE.test(p));
      map.set(dn, base(dn, {
        type: devNorm('', dn, !dn.includes('.') && (dn.startsWith('br-') || bp.length > 0)),
        ports: bp, configured_ports: cfgBp, runtime_ports: bp,
        mtu: i.mtu ?? null, mac: i.mac || '', macaddr: i.macaddr || '',
        operstate: u ? 'up' : 'down', carrier: u, rx_bytes: i.rx_bytes ?? null, tx_bytes: i.tx_bytes ?? null,
      }));
    } else if (dn && map.has(dn) && bp.length && !map.get(dn).ports.length) {
      const cur = map.get(dn);
      cur.ports = bp;
      if (!cur.runtime_ports.length) cur.runtime_ports = bp;
    }
    for (const p of bp) if (!map.has(p)) map.set(p, base(p));
  }
  return [...map.values()].sort((a, b) => (a.type === 'bridge' ? 0 : 1) - (b.type === 'bridge' ? 0 : 1) || a.name.localeCompare(b.name));
}

function genUla() {
  const r = () => { const b = new Uint16Array(1); if (globalThis.crypto?.getRandomValues) { globalThis.crypto.getRandomValues(b); return b[0]; } return Math.floor(Math.random() * 65536); };
  return `fd${(r() & 0xff).toString(16).padStart(2, '0')}:${r().toString(16).padStart(4, '0')}:${r().toString(16).padStart(4, '0')}::/48`;
}

function mkDevPicker(opts, val, onChg, dis) {
  let custom = Boolean(val) && !opts.includes(val);
  const cIn = mkBindIn(val, 'br-lan / pon.41 / @wan', dis, (v) => onChg(v.trim()));
  cIn.hidden = !custom;
  const sel = h('select', {
    class: 'select mono', disabled: dis,
    onChange: () => { custom = sel.value === '__c__'; cIn.hidden = !custom; if (!custom) { cIn.value = sel.value; onChg(sel.value); } else onChg(cIn.value.trim()); },
  }, h('option', { value: '', selected: !custom && !val }, '未指定设备'), ...opts.map((o) => h('option', { value: o, selected: !custom && val === o }, o)), h('option', { value: '__c__', selected: custom }, '自定义设备…'));
  return h('div', { class: 'stack', style: { gap: '8px' } }, sel, cIn);
}

function mkDraft(i, isCreate) {
  if (isCreate) {
    return { isCreate: true, name: '', proto: 'dhcp', device: '', ipaddr: '', netmask: '255.255.255.0', gateway: '', ip6assign: '', username: '', password: '', service: '', ac: '', ipv6: '1', keepalive: '', pppd_options: '', hostname: '', defaultroute: true, reqaddress: 'try', reqprefix: 'auto', auto: true, disabled: false, mtu: '', initialMtu: '', metric: '', initialMetric: '', macaddr: '', useCustomDns: false, hadCustomDns: false, runtimeDns: '', dns: '', peerdns: true, zone: 'wan', initialZone: 'wan' };
  }
  const peerdns = i.peerdns !== false && i.peerdns !== '0';
  const cfgDns = i.config_dns !== undefined ? parseList(i.config_dns) : (!peerdns ? parseList(i.dns) : []);
  const z = String(i.zone || '').trim(), m = i.mtu != null ? String(i.mtu) : '', mt = i.metric != null ? String(i.metric) : '';
  return {
    isCreate: false, name: i.name, proto: i.proto || 'none', device: i.config_device || i.device || '',
    ipaddr: i.ipaddr || '', netmask: i.netmask || (i.proto === 'static' ? '255.255.255.0' : ''), gateway: i.gateway || '',
    ip6assign: i.ip6assign != null ? String(i.ip6assign) : (i.name === 'lan' ? '60' : ''),
    username: i.username || '', password: '', service: i.service || '', ac: i.ac || '',
    ipv6: i.ipv6 === false || i.ipv6 === '0' || i.ipv6 === 0 ? '0' : i.ipv6 === true || i.ipv6 === '1' || i.ipv6 === 1 ? '1' : 'auto',
    keepalive: i.keepalive || '', pppd_options: i.pppd_options || '', hostname: i.hostname || '',
    defaultroute: i.defaultroute !== false && i.defaultroute !== '0', reqaddress: i.reqaddress || 'try', reqprefix: i.reqprefix || 'auto',
    auto: i.auto !== false && i.auto !== '0', disabled: i.disabled === true || i.disabled === '1',
    mtu: m, initialMtu: m, metric: mt, initialMetric: mt, macaddr: i.macaddr || '',
    useCustomDns: cfgDns.length > 0 || !peerdns, hadCustomDns: cfgDns.length > 0, runtimeDns: parseList(i.dns).join(', '),
    dns: cfgDns.join(' '), peerdns, zone: z, initialZone: z,
  };
}

function renderProtoFields(d, dis) {
  const box = h('div', { class: 'stack', style: { gap: '12px' } });
  if (d.proto === 'static') {
    box.appendChild(h('div', { class: 'form-grid' },
      renderField('IPv4 地址', mkBindIn(d.ipaddr, '192.168.100.1', dis, (v) => { d.ipaddr = v.trim(); })),
      renderField('子网掩码', mkBindIn(d.netmask, '255.255.255.0', dis, (v) => { d.netmask = v.trim(); })),
      renderField('IPv4 网关', mkBindIn(d.gateway, '可选', dis, (v) => { d.gateway = v.trim(); })),
      renderField('IPv6 分配长度', mkBindIn(d.ip6assign, '60', dis, (v) => { d.ip6assign = v.trim(); }))));
  } else if (d.proto === 'pppoe') {
    const pw = h('input', { type: 'password', class: 'input mono', style: { flex: '1', minWidth: '0' }, value: d.password, placeholder: d.isCreate ? '宽带密码' : '留空不变', disabled: dis, onInput: () => { d.password = pw.value; } });
    box.appendChild(h('div', { class: 'form-grid' },
      renderField('宽带账号', mkBindIn(d.username, '宽带账号', dis, (v) => { d.username = v.trim(); })),
      renderField('宽带密码', h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, pw, renderPasswordToggle(pw, 'btn btn-sm'))),
      renderField('Service Name', mkBindIn(d.service, '可选', dis, (v) => { d.service = v.trim(); })),
      renderField('AC Name', mkBindIn(d.ac, '可选', dis, (v) => { d.ac = v.trim(); })),
      renderField('IPv6 获取', mkSel(PPPOE_V6, d.ipv6 || 'auto', dis, (v) => { d.ipv6 = v; })),
      renderField('LCP 保活', mkBindIn(d.keepalive, '6 30', dis, (v) => { d.keepalive = v.trim(); })),
      renderField('扩展选项', mkBindIn(d.pppd_options, '如 mru 1492', dis, (v) => { d.pppd_options = v.trim(); }))));
    box.appendChild(mkSw('使用默认网关', '自动加入默认路由表', d.defaultroute, (v) => { d.defaultroute = v; }, dis));
  } else if (d.proto === 'dhcp') {
    box.appendChild(renderField('请求主机名', mkBindIn(d.hostname, '留空默认', dis, (v) => { d.hostname = v.trim(); })));
    box.appendChild(mkSw('使用默认网关', '自动加入默认路由表', d.defaultroute, (v) => { d.defaultroute = v; }, dis));
  } else if (d.proto === 'dhcpv6') {
    box.appendChild(h('div', { class: 'form-grid' },
      renderField('地址请求方式', mkSel([['try', '尝试 (try)'], ['force', '强制 (force)'], ['none', '仅前缀 (none)']], d.reqaddress, dis, (v) => { d.reqaddress = v; })),
      renderField('IPv6-PD 前缀', mkSel([['auto', '自动 (auto)'], ['56', '/56'], ['60', '/60'], ['64', '/64'], ['no', '不请求 (no)']], d.reqprefix, dis, (v) => { d.reqprefix = v; }))));
  } else {
    box.appendChild(renderAlert('info', '未配置三层协议', '仅绑定底层设备，用于二层桥接或镜像。'));
  }
  return box;
}

function validateDraft(d, existing) {
  if (d.isCreate) {
    if (!d.name || !NAME_RE.test(d.name)) return '接口名须以字母开头，仅含字母/数字/下划线（≤15 字符）';
    if (existing.includes(d.name.toLowerCase())) return `接口「${d.name}」已存在`;
  }
  if (d.proto === 'static') {
    if (!IPV4_RE.test(d.ipaddr)) return '静态模式须填写有效 IPv4 地址';
    if (d.netmask && !IPV4_RE.test(d.netmask)) return '子网掩码无效';
    if (d.gateway && !IPV4_RE.test(d.gateway)) return '网关无效';
  }
  if (d.proto === 'pppoe' && !d.username) return 'PPPoE 拨号须填写宽带账号';
  if (d.proto === 'pppoe' && d.keepalive && !KA_RE.test(d.keepalive)) return 'LCP 保活格式无效（如 "6 30"）';
  if (d.mtu !== '' && !inRange(d.mtu, 576, 9000)) return 'MTU 须为 576–9000';
  if (d.metric !== '' && !inRange(d.metric, 0, 65535)) return '跃点数须为 0–65535';
  if (d.macaddr && !validUnicastMac(normMac(d.macaddr))) return 'MAC 须为非零单播地址';
  if (d.useCustomDns) for (const t of parseList(d.dns)) if (!IPV4_RE.test(t) && !t.includes(':')) return `DNS 无效：${t}`;
  return null;
}

function buildPayload(action, d) {
  const p = { action, name: d.name, proto: d.proto, device: d.device, auto: Boolean(d.auto), disabled: Boolean(d.disabled), peerdns: d.useCustomDns ? Boolean(d.peerdns) : true, macaddr: normMac(d.macaddr) };
  if (d.isCreate || d.zone !== d.initialZone) p.zone = d.zone;
  if (d.useCustomDns) p.dns = parseList(d.dns); else if (d.hadCustomDns) p.dns = [];
  if (d.isCreate ? d.mtu !== '' : d.mtu !== d.initialMtu) p.mtu = d.mtu !== '' ? Number(d.mtu) : '';
  if (d.isCreate ? d.metric !== '' : d.metric !== d.initialMetric) p.metric = d.metric !== '' ? Number(d.metric) : '';
  if (d.proto === 'static') Object.assign(p, { ipaddr: d.ipaddr, netmask: d.netmask || '255.255.255.0', gateway: d.gateway || '', ip6assign: d.ip6assign || '' });
  else if (d.proto === 'pppoe') { Object.assign(p, { username: d.username, service: d.service || '', ac: d.ac || '', ipv6: d.ipv6 || 'auto', keepalive: d.keepalive || '', pppd_options: d.pppd_options || '', defaultroute: Boolean(d.defaultroute) }); if (d.password) p.password = d.password; }
  else if (d.proto === 'dhcp') Object.assign(p, { hostname: d.hostname || '', defaultroute: Boolean(d.defaultroute) });
  else if (d.proto === 'dhcpv6') Object.assign(p, { reqaddress: d.reqaddress || 'try', reqprefix: d.reqprefix || 'auto' });
  return p;
}

const devOptsOf = (devs, ifaces, cur) => [...new Set([...devs.map((d) => d.name), ...candidatePhysicalPorts(devs), '@wan', ...(ifaces || []).flatMap((i) => [i.config_device, i.device]), cur])].filter((x) => x && x !== 'lo');

function confirmLanZoneEscalation(d) {
  if (d.name === 'lan' || d.zone !== 'lan' || (!d.isCreate && d.initialZone === 'lan')) return null;
  if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
    if (!window.confirm(`确认将接口「${d.name.toUpperCase()}」划入受信任的 LAN 防火墙区域？这可能放开内网访问权限。`)) return false;
  }
  return true;
}

const P_HTTP = ['http', '://'].join('');
const P_HTTPS = ['https', '://'].join('');

function openEditModal(ctx, iface, data, devices, onReload) {
  const dis = ctx.api.isReplayMode(), d = mkDraft(iface, false), zones = buildZones(data.zones, d.zone);
  const oldIp = String(iface.ipaddr || '').trim();
  let tab = 'general';
  const tabBar = h('div', { class: 'subtabs' }), errHost = h('div', null), bodyHost = h('div', { class: 'stack', style: { gap: '14px' } });
  const tabs = [['general', '常规'], ['advanced', '高级与 DNS'], ['firewall', '防火墙区域']];

  const drawTabs = () => { clearEl(tabBar); for (const [id, l] of tabs) tabBar.appendChild(h('button', { type: 'button', class: `subtab${tab === id ? ' active' : ''}`, onClick: () => { tab = id; drawTabs(); drawBody(); } }, l)); };
  const drawBody = () => {
    clearEl(bodyHost);
    if (tab === 'general') {
      const pb = h('div', null), drawP = () => { clearEl(pb); pb.appendChild(renderProtoFields(d, dis)); };
      bodyHost.appendChild(h('div', { class: 'form-grid' },
        renderField('协议', mkSel(PROTOS, d.proto, dis, (v) => { d.proto = v; if (v === 'static' && !d.netmask) d.netmask = '255.255.255.0'; drawP(); })),
        renderField('绑定设备', mkDevPicker(devOptsOf(devices, data.interfaces, d.device), d.device, (v) => { d.device = v; }, dis))));
      drawP();
      bodyHost.appendChild(pb);
      bodyHost.appendChild(mkSw('开机自动运行', '启动后自动拉起接口', d.auto, (v) => { d.auto = v; }, dis));
    } else if (tab === 'advanced') {
      const dnsBox = h('div', { class: 'stack', style: { gap: '10px' } });
      const drawDns = () => {
        clearEl(dnsBox);
        if (d.useCustomDns) {
          dnsBox.appendChild(renderField('自定义 DNS', mkBindIn(d.dns, '223.5.5.5 119.29.29.29', dis, (v) => { d.dns = v; }), '空格分隔'));
          dnsBox.appendChild(mkSw('保留对端通告 DNS', '关闭后仅使用上方自定义 DNS', d.peerdns, (v) => { d.peerdns = v; }, dis));
        } else if (d.runtimeDns) {
          dnsBox.appendChild(h('div', { class: 'soft-panel spread', style: { padding: '10px 12px' } }, h('span', { class: 'hint' }, '当前对端通告 DNS'), h('span', { class: 'mono', style: { fontSize: '12.5px' } }, d.runtimeDns)));
        }
      };
      bodyHost.appendChild(h('div', { class: 'form-grid' },
        renderField('MTU', mkBindIn(d.mtu, d.proto === 'pppoe' ? '1492' : '1500', dis, (v) => { d.mtu = v.trim(); }, { type: 'number', min: 576, max: 9000 }), '576–9000，留空恢复默认'),
        renderField('跃点 (Metric)', mkBindIn(d.metric, '默认 0', dis, (v) => { d.metric = v.trim(); }, { type: 'number', min: 0, max: 65535 })),
        renderField('自定义 MAC', mkBindIn(d.macaddr, '留空用出厂 MAC', dis, (v) => { d.macaddr = v.trim().toUpperCase(); }))));
      bodyHost.appendChild(mkSw('使用自定义静态 DNS', '默认跟随对端通告', d.useCustomDns, (v) => { d.useCustomDns = v; if (!v) d.peerdns = true; else if (!d.hadCustomDns) d.peerdns = false; drawDns(); }, dis));
      drawDns();
      bodyHost.appendChild(dnsBox);
      bodyHost.appendChild(mkSw('停用此接口', '保存后保持关闭', d.disabled, (v) => { d.disabled = v; }, dis));
    } else {
      bodyHost.appendChild(renderAlert('info', '防火墙安全区域', '未修改时自动保留原有区域归属。'));
      const zb = h('div', { class: 'stack', style: { gap: '8px' } });
      const drawZ = () => { clearEl(zb); for (const z of zones) zb.appendChild(mkChoice(d.zone === z.id, dis, () => { d.zone = z.id; drawZ(); }, z.title, z.desc, '已选', renderBadge(z.tone, z.id ? z.id.toUpperCase() : '未指定'))); };
      drawZ();
      bodyHost.appendChild(zb);
    }
  };
  drawTabs(); drawBody();

  ctx.store.openModal(`编辑接口 · ${iface.name.toUpperCase()}`, h('div', { class: 'stack', style: { gap: '14px' } }, tabBar, errHost, bodyHost),
    mkActionFoot(ctx, {
      label: '保存并应用', dis, errHost, errTitle: '保存接口失败',
      run: async () => {
        const ve = validateDraft(d, []);
        if (ve) { errHost.appendChild(renderAlert('warn', '校验未通过', ve)); return false; }
        const zoneConfirm = confirmLanZoneEscalation(d);
        if (zoneConfirm === false) return false;
        const payload = buildPayload('save', d);
        if (zoneConfirm === true) payload.confirm_zone_change = true;
        const res = await ctx.api.post('/api/wan/interfaces', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '保存接口失败');
        ctx.store.closeModal();
        const tx = notifyDeviceTxResult(ctx, res, `接口 ${d.name.toUpperCase()} 已应用`);
        const lanIpChanged = d.name === 'lan' && d.proto === 'static' && d.ipaddr && d.ipaddr !== oldIp;
        if (lanIpChanged && res?.applied_live !== false) {
          const loc = globalThis.location;
          const proto = loc?.protocol === 'https:' ? P_HTTPS : P_HTTP;
          const port = loc?.port ? `:${loc.port}` : '';
          const nextUrl = tx?.redirect_url || `${proto}${d.ipaddr}${port}/#wan/interfaces`;
          const rem = isTxPending(tx) ? (tx.deadline_remaining_s || 90) : 90;
          ctx.store.openModal(
            '管理地址已变更',
            h(
              'div',
              { class: 'stack', style: { gap: '12px' } },
              renderAlert('info', `管理地址已变更为 ${d.ipaddr}`, `网络重载后请访问新地址，并在顶部横幅确认保留（${rem} 秒超时自动回滚）。`),
              h('div', { class: 'mono', style: { fontWeight: '600', wordBreak: 'break-all' } }, nextUrl)
            ),
            h(
              'div',
              { class: 'row' },
              renderButton('关闭', '', () => ctx.store.closeModal()),
              h('a', { class: 'btn btn-primary', href: nextUrl }, '前往新管理地址 ↗')
            )
          );
          if (lanIpChanged) return;
        }
        await onReload();
      },
    }));
}

function openCreateModal(ctx, data, devices, onReload) {
  const dis = ctx.api.isReplayMode(), d = mkDraft(null, true), zones = buildZones(data.zones, d.zone);
  const existing = (data.interfaces || []).map((i) => String(i.name || '').toLowerCase());
  const errHost = h('div', null), pb = h('div', null);
  const drawP = () => { clearEl(pb); pb.appendChild(renderProtoFields(d, dis)); };
  drawP();

  ctx.store.openModal('添加新接口', h('div', { class: 'stack', style: { gap: '14px' } }, errHost,
    h('div', { class: 'form-grid' },
      renderField('接口名称', mkBindIn('', 'wan2 / iptv / guest', dis, (v) => { d.name = v.trim(); })),
      renderField('协议', mkSel(PROTOS, d.proto, dis, (v) => { d.proto = v; drawP(); })),
      renderField('绑定设备', mkDevPicker(devOptsOf(devices, data.interfaces, ''), d.device, (v) => { d.device = v; }, dis)),
      renderField('防火墙区域', mkSel(zones.map((z) => [z.id, z.title]), d.zone, dis, (v) => { d.zone = v; }))),
    pb, mkSw('开机自动运行', '创建后自动拉起', d.auto, (v) => { d.auto = v; }, dis)),
    mkActionFoot(ctx, {
      label: '创建接口', busyLabel: '创建中…', dis, errHost, errTitle: '创建失败',
      run: async () => {
        const ve = validateDraft(d, existing);
        if (ve) { errHost.appendChild(renderAlert('warn', '无法创建', ve)); return false; }
        const zoneConfirm = confirmLanZoneEscalation(d);
        if (zoneConfirm === false) return false;
        const payload = buildPayload('create', d);
        if (zoneConfirm === true) payload.confirm_zone_change = true;
        const res = await ctx.api.post('/api/wan/interfaces', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '创建接口失败');
        ctx.store.closeModal();
        notifyDeviceTxResult(ctx, res, `已创建接口 ${d.name.toUpperCase()}`);
        await onReload();
      },
    }));
}

function notifyDeviceTxResult(ctx, res, okMsg) {
  const tx = normalizeTxPayload(res);
  if (!isTxPending(tx)) {
    ctx.store.toast(okMsg, 'ok');
    return tx;
  }
  const rem = tx.deadline_remaining_s || 90;
  const txId = tx.tx_id;
  ctx.store.toast(`${okMsg}${txId ? `（事务 ${txId}）` : ''}，安全变更已生效，请在 ${rem} 秒内确认保留，超时将自动回退`, 'warn', 8000);
  return tx;
}

function openDeviceModal(ctx, { mode = 'edit', dev = null, allDevs = [], onReload }) {
  const isCreate = mode === 'create';
  const dis = ctx.api.isReplayMode();
  const baseType = isCreate ? 'bridge' : dev.type;
  const isMgmtBridge = !isCreate && (dev.name === 'br-lan' || (dev.protected && dev.type === 'bridge'));
  const lockVlanFilter = isMgmtBridge && !dev.vlan_filtering;
  const initCfgPorts = isCreate ? [] : (Array.isArray(dev.configured_ports) ? dev.configured_ports : []).filter((p) => !DYNAMIC_WIFI_RE.test(p));
  const selP = new Set(initCfgPorts);
  const getParentCands = (t = d.type) => parentDeviceCandidates(allDevs, isCreate ? '' : dev.name, t);
  const initParent = isCreate ? (getParentCands(baseType)[0] || '') : (dev.ifname || '');
  const initMtu = !isCreate && dev.mtu != null ? String(dev.mtu) : '';
  const initMtu6 = !isCreate && dev.mtu6 != null ? String(dev.mtu6) : '';
  const initTxq = !isCreate && dev.txqueuelen != null ? String(dev.txqueuelen) : '';
  const initMac = isCreate ? '' : normMac(dev.macaddr || '');
  const initVid = !isCreate && dev.vid != null ? String(dev.vid) : '';
  const initMode = isCreate ? 'vepa' : (dev.mode || 'vepa');
  const d = {
    name: isCreate ? '' : dev.name,
    type: baseType,
    ifname: initParent,
    vid: initVid,
    mode: initMode,
    stp: !isCreate && Boolean(dev.stp),
    igmp_snooping: !isCreate && Boolean(dev.igmp_snooping),
    multicast_querier: !isCreate && Boolean(dev.multicast_querier),
    bridge_empty: !isCreate && Boolean(dev.bridge_empty),
    vlan_filtering: !isCreate && Boolean(dev.vlan_filtering),
    mtu: initMtu,
    mtu6: initMtu6,
    txqueuelen: initTxq,
    macaddr: initMac,
    ipv6: isCreate ? true : dev.ipv6 !== false,
    extra: '',
  };
  let nameTouched = !isCreate;
  let lastAutoName = '';

  const errHost = h('div', null);
  const warnHost = h('div', null);
  const dynHost = h('div', { class: 'stack', style: { gap: '12px' } });
  const root = h('div', { class: 'stack', style: { gap: '14px' } }, errHost, warnHost);
  const nameIn = mkBindIn(d.name, 'br-iot / lan4.100 / mv0', dis || !isCreate, (v) => {
    d.name = v.trim();
    nameTouched = true;
  }, { maxlength: 15 });

  const maybeSuggestVlanName = () => {
    if (!isCreate || nameTouched || (d.type !== '8021q' && d.type !== '8021ad')) return;
    const cand = d.ifname && inRange(d.vid, 1, 4094) ? `${d.ifname}.${Number(d.vid)}` : '';
    if (cand && utf8Len(cand) <= 15 && (!d.name || d.name === lastAutoName)) {
      d.name = cand;
      lastAutoName = cand;
      nameIn.value = cand;
    }
  };

  const checkSafe = () => {
    clearEl(warnHost);
    if (isMgmtBridge) {
      const m = [...new Set([...selP, ...parseList(d.extra)])];
      if (!m.length) warnHost.appendChild(renderAlert('danger', `禁止清空 ${dev.name}`, '至少须保留 1 个有效端口以防管理后台失联。'));
      else if (!m.some((p) => /^lan[1-5]$/i.test(p))) warnHost.appendChild(renderAlert('warn', '未保留有线 LAN 口', '保存后仅能通过 Wi-Fi 访问后台。'));
      if (lockVlanFilter) {
        warnHost.appendChild(renderAlert('info', '管理桥 VLAN 过滤保持关闭', '在完成 bridge-vlan 表与管理 VLAN 校验前，已禁止直接开启以避免管理口失联。'));
      }
    }
  };

  const drawTypeFields = () => {
    clearEl(dynHost);
    const t = d.type;
    if (t === 'bridge') {
      const cands = candidatePhysicalPorts(allDevs, selP);
      dynHost.appendChild(renderField(
        isCreate ? '网桥成员端口' : '网桥成员端口（仅编辑静态有线配置，不含动态 Wi-Fi）',
        cands.length
          ? h('div', { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(104px, 1fr))', gap: '8px' } },
            ...cands.map((p) => {
              const cb = h('input', { type: 'checkbox', checked: selP.has(p), disabled: dis, onChange: () => { if (cb.checked) selP.add(p); else selP.delete(p); checkSafe(); } });
              return h('label', { class: 'soft-panel row', style: { gap: '8px', padding: '8px 10px', fontSize: '13px', fontWeight: '600' } }, cb, h('span', { class: 'mono' }, p));
            }))
          : h('div', { class: 'empty-box' }, '未检测到可用非受管物理网卡，可在下方手动补充或启用空网桥。')
      ));
      dynHost.appendChild(renderField('附加成员端口', mkBindIn(d.extra, '可选，空格分隔如 eth1.10', dis, (v) => { d.extra = v; checkSafe(); })));
      dynHost.appendChild(mkSw('启用生成树协议 (STP)', '避免二层环路广播风暴', d.stp, (v) => { d.stp = v; }, dis));
      dynHost.appendChild(mkSw('IGMP 组播监听', '优化组播转发', d.igmp_snooping, (v) => { d.igmp_snooping = v; }, dis));
      dynHost.appendChild(mkSw('组播查询器', '在当前网桥发送 IGMP 查询', d.multicast_querier, (v) => { d.multicast_querier = v; }, dis));
      dynHost.appendChild(mkSw('网桥 VLAN 过滤', lockVlanFilter ? '管理桥当前为关闭状态，已锁定防失联' : '802.1Q VLAN 过滤', d.vlan_filtering, (v) => { d.vlan_filtering = v; }, dis || lockVlanFilter));
      dynHost.appendChild(mkSw('允许空网桥启动', '无成员口保持在线', d.bridge_empty, (v) => { d.bridge_empty = v; }, dis));
    } else if (t === '8021q' || t === '8021ad') {
      const pOpts = getParentCands(t).map((n) => [n, n]);
      if (d.ifname && !pOpts.some(([v]) => v === d.ifname)) pOpts.unshift([d.ifname, `${d.ifname}（当前）`]);
      dynHost.appendChild(h('div', { class: 'form-grid' },
        renderField('父设备 (ifname)', mkSel(pOpts.length ? pOpts : [['', '无可用父设备']], d.ifname, dis || !pOpts.length, (v) => { d.ifname = v; maybeSuggestVlanName(); })),
        renderField('VLAN ID (1–4094)', mkBindIn(d.vid, '如 100', dis, (v) => { d.vid = v.trim(); maybeSuggestVlanName(); }, { type: 'number', min: 1, max: 4094 }))));
    } else if (t === 'macvlan') {
      const pOpts = getParentCands(t).map((n) => [n, n]);
      if (d.ifname && !pOpts.some(([v]) => v === d.ifname)) pOpts.unshift([d.ifname, `${d.ifname}（当前）`]);
      dynHost.appendChild(h('div', { class: 'form-grid' },
        renderField('父设备 (ifname)', mkSel(pOpts.length ? pOpts : [['', '无可用父设备']], d.ifname, dis || !pOpts.length, (v) => { d.ifname = v; })),
        renderField('MAC VLAN 模式', mkSel(MACVLAN_MODES, d.mode, dis, (v) => { d.mode = v; }))));
    }
    checkSafe();
  };

  if (isCreate) {
    root.appendChild(h('div', { class: 'form-grid' },
      renderField('设备类型', mkSel(DEV_TYPES, d.type, dis, (v) => {
        d.type = v;
        if (v === 'macvlan') d.mode = 'vepa';
        const nextCands = getParentCands(v);
        if (!d.ifname || !nextCands.includes(d.ifname)) d.ifname = nextCands[0] || '';
        maybeSuggestVlanName();
        drawTypeFields();
      })),
      renderField('设备名称', nameIn, '最长 15 字节；VLAN 可自动建议 父设备.VID')));
  } else {
    const [, typeLbl] = devMeta(dev.type, dev.name);
    root.appendChild(h('div', { class: 'soft-panel spread', style: { padding: '10px 12px', gap: '10px', flexWrap: 'wrap' } },
      h('span', { class: 'hint' }, '名称与类型已锁定，编辑仅更新改动字段'),
      h('div', { class: 'row', style: { gap: '6px' } }, h('strong', { class: 'mono' }, dev.name), renderBadge('info', typeLbl))));
  }

  root.appendChild(dynHost);
  root.appendChild(h('div', { class: 'form-grid' },
    renderField('MTU', mkBindIn(d.mtu, '默认 1500', dis, (v) => { d.mtu = v.trim(); }, { type: 'number', min: 576, max: 9000 })),
    renderField('IPv6 MTU (mtu6)', mkBindIn(d.mtu6, '留空默认', dis, (v) => { d.mtu6 = v.trim(); }, { type: 'number', min: 1280, max: 9000 })),
    renderField('发送队列长度 (txqueuelen)', mkBindIn(d.txqueuelen, '留空默认', dis, (v) => { d.txqueuelen = v.trim(); }, { type: 'number', min: 0, max: 65536 })),
    renderField('自定义 MAC', mkBindIn(d.macaddr, isCreate ? '留空自动分配' : (dev.mac || '出厂 MAC'), dis, (v) => { d.macaddr = v.trim().toUpperCase(); }))));
  root.appendChild(mkSw('启用 IPv6', '', d.ipv6, (v) => { d.ipv6 = v; }, dis));
  drawTypeFields();

  const sameList = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  ctx.store.openModal(isCreate ? '添加设备配置' : `配置设备 · ${dev.name}`, root, mkActionFoot(ctx, {
    label: isCreate ? '创建设备' : '保存配置',
    busyLabel: isCreate ? '创建中…' : '保存中…',
    dis,
    errHost,
    errTitle: isCreate ? '创建设备失败' : '保存设备失败',
    run: async () => {
      if (isCreate) {
        const ne = validateDeviceName(d.name, allDevs.map((x) => x.name));
        if (ne) { errHost.appendChild(renderAlert('warn', '设备名无效', ne)); return false; }
      }
      const mac = normMac(d.macaddr);
      const mtuChanged = isCreate || d.mtu !== initMtu;
      const mtu6Changed = isCreate || d.mtu6 !== initMtu6;
      const txqChanged = isCreate || d.txqueuelen !== initTxq;
      const macChanged = isCreate || mac !== initMac;
      if (mtuChanged && d.mtu !== '' && !inRange(d.mtu, 576, 9000)) { errHost.appendChild(renderAlert('warn', 'MTU 无效', '须为 576–9000 整数')); return false; }
      if (mtu6Changed && d.mtu6 !== '' && !inRange(d.mtu6, 1280, 9000)) { errHost.appendChild(renderAlert('warn', 'MTU6 无效', '须为 1280–9000 整数')); return false; }
      if (txqChanged && d.txqueuelen !== '' && !inRange(d.txqueuelen, 0, 65536)) { errHost.appendChild(renderAlert('warn', '队列长度无效', 'txqueuelen 须为 0–65536 整数')); return false; }
      if (macChanged && mac && !validUnicastMac(mac)) { errHost.appendChild(renderAlert('warn', 'MAC 无效', '须为非零单播 MAC')); return false; }

      const ports = d.type === 'bridge' ? [...new Set([...selP, ...parseList(d.extra)])].filter((p) => !DYNAMIC_WIFI_RE.test(p)) : null;
      const sortedNewPorts = ports ? [...ports].sort() : [];
      const sortedOldPorts = [...initCfgPorts].sort();
      const portsChanged = isCreate || (d.type === 'bridge' && (!sameList(sortedNewPorts, sortedOldPorts) || Boolean(d.bridge_empty) !== Boolean(dev.bridge_empty)));
      const ifnameChanged = isCreate || d.ifname !== initParent;
      const vidChanged = isCreate || d.vid !== initVid;
      const modeChanged = isCreate || d.mode !== initMode;
      if (d.type === 'bridge' && portsChanged) {
        if (isMgmtBridge && (!ports || !ports.length)) { errHost.appendChild(renderAlert('danger', '防失联拦截', `${dev.name} 至少须保留 1 个端口。`)); return false; }
        if (!d.bridge_empty && (!ports || !ports.length)) { errHost.appendChild(renderAlert('warn', '网桥成员为空', '请选择至少 1 个成员端口，或开启「允许空网桥启动」。')); return false; }
      } else if (d.type === '8021q' || d.type === '8021ad') {
        if (ifnameChanged && !d.ifname) { errHost.appendChild(renderAlert('warn', '缺少父设备', '请选择 VLAN 父设备 (ifname)。')); return false; }
        if (vidChanged && !inRange(d.vid, 1, 4094)) { errHost.appendChild(renderAlert('warn', 'VLAN ID 无效', 'VID 须为 1–4094 整数。')); return false; }
      } else if (d.type === 'macvlan') {
        if (ifnameChanged && !d.ifname) { errHost.appendChild(renderAlert('warn', '缺少父设备', '请选择 MAC VLAN 父设备 (ifname)。')); return false; }
        if (modeChanged && !MACVLAN_MODES.some(([v]) => v === d.mode)) { errHost.appendChild(renderAlert('warn', '模式无效', '请选择合法的 MAC VLAN 模式。')); return false; }
      }

      let payload;
      if (isCreate) {
        payload = { action: 'create_device', name: d.name, type: d.type, ipv6: Boolean(d.ipv6) };
        if (d.type === 'bridge') Object.assign(payload, { ports, stp: Boolean(d.stp), igmp_snooping: Boolean(d.igmp_snooping), multicast_querier: Boolean(d.multicast_querier), bridge_empty: Boolean(d.bridge_empty), vlan_filtering: Boolean(d.vlan_filtering) });
        else if (d.type === '8021q' || d.type === '8021ad') Object.assign(payload, { ifname: d.ifname, vid: Number(d.vid) });
        else if (d.type === 'macvlan') Object.assign(payload, { ifname: d.ifname, mode: d.mode });
        if (d.mtu !== '') payload.mtu = Number(d.mtu);
        if (d.mtu6 !== '') payload.mtu6 = Number(d.mtu6);
        if (d.txqueuelen !== '') payload.txqueuelen = Number(d.txqueuelen);
        if (mac) payload.macaddr = mac;
      } else {
        payload = { action: 'save_device', name: dev.name };
        if (dev.section) payload.section = dev.section;
        if (DEV_TYPE_SET.has(dev.type)) payload.type = dev.type;
        let changed = 0;
        const setCh = (cond, k, v) => { if (cond) { payload[k] = v; changed += 1; } };
        setCh(mtuChanged, 'mtu', d.mtu === '' ? '' : Number(d.mtu));
        setCh(mtu6Changed, 'mtu6', d.mtu6 === '' ? '' : Number(d.mtu6));
        setCh(txqChanged, 'txqueuelen', d.txqueuelen === '' ? '' : Number(d.txqueuelen));
        setCh(macChanged, 'macaddr', mac);
        setCh(Boolean(d.ipv6) !== (dev.ipv6 !== false), 'ipv6', Boolean(d.ipv6));
        if (d.type === 'bridge') {
          setCh(!sameList(sortedNewPorts, sortedOldPorts), 'ports', ports);
          setCh(Boolean(d.stp) !== Boolean(dev.stp), 'stp', Boolean(d.stp));
          setCh(Boolean(d.igmp_snooping) !== Boolean(dev.igmp_snooping), 'igmp_snooping', Boolean(d.igmp_snooping));
          setCh(Boolean(d.multicast_querier) !== Boolean(dev.multicast_querier), 'multicast_querier', Boolean(d.multicast_querier));
          setCh(Boolean(d.bridge_empty) !== Boolean(dev.bridge_empty), 'bridge_empty', Boolean(d.bridge_empty));
          if (!lockVlanFilter) setCh(Boolean(d.vlan_filtering) !== Boolean(dev.vlan_filtering), 'vlan_filtering', Boolean(d.vlan_filtering));
        } else if (d.type === '8021q' || d.type === '8021ad') {
          setCh(ifnameChanged, 'ifname', d.ifname);
          setCh(vidChanged, 'vid', Number(d.vid));
        } else if (d.type === 'macvlan') {
          setCh(ifnameChanged, 'ifname', d.ifname);
          setCh(modeChanged, 'mode', d.mode);
        }
        if (!changed) {
          ctx.store.closeModal();
          ctx.store.toast('设备配置未变更', 'info');
          return true;
        }
      }

      const res = await ctx.api.post('/api/wan/interfaces', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '操作失败');
      ctx.store.closeModal();
      notifyDeviceTxResult(ctx, res, isCreate ? `已创建设备 ${d.name}` : `设备 ${dev.name} 已保存`);
      await onReload();
    },
  }));
}

function openDeleteDeviceModal(ctx, dev, onReload) {
  const errHost = h('div', null);
  const refsBox = h('div', null);
  const body = h('div', { class: 'stack', style: { gap: '12px' } },
    renderAlert('danger', `确认删除设备配置「${dev.name}」？`, '仅删除自定义 UCI 设备配置并重载网络；如仍被引用将安全拒绝。'),
    errHost,
    refsBox);
  ctx.store.openModal(`删除设备 · ${dev.name}`, body, mkActionFoot(ctx, {
    label: '确认删除',
    busyLabel: '删除中…',
    cls: 'btn btn-danger',
    dis: ctx.api.isReplayMode(),
    errHost,
    errTitle: '删除设备失败',
    run: async () => {
      clearEl(refsBox);
      try {
        const p = { action: 'delete_device', name: dev.name };
        if (dev.section) p.section = dev.section;
        const res = await ctx.api.post('/api/wan/interfaces', p, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '删除失败');
        ctx.store.closeModal();
        notifyDeviceTxResult(ctx, res, `已删除设备 ${dev.name}`);
        await onReload();
      } catch (err) {
        const refs = asStrArr(err?.details?.references);
        if (err?.code === 'DEVICE_IN_USE' || refs.length) {
          refsBox.appendChild(renderAlert('warn', '以下对象仍在使用该设备，请先解除绑定后再删除：', refs.length ? h('div', { class: 'stack', style: { gap: '4px', marginTop: '6px' } }, ...refs.map((r) => h('code', { class: 'mono', style: { fontSize: '12px' } }, r))) : (err?.message || '请检查引用关系。')));
        }
        throw err;
      }
    },
  }));
}

const portStrip = (ports, devMap) => h('div', { class: 'iface-port-strip', style: { justifyContent: 'flex-start', gap: '6px', marginBottom: '0' } },
  ...ports.map((p) => { const d = devMap.get(p), u = d && (d.carrier === true || String(d.operstate || '').toLowerCase() === 'up'); return h('span', { class: `iface-mini-port${u ? ' up' : ''}`, style: { fontSize: '12px', padding: '3px 8px', borderRadius: '7px' }, title: p }, fmtPort(p)); }));

function renderIfaceCard(ctx, iface, data, devs, devMap, onReload) {
  const dis = ctx.api.isReplayMode(), up = isUp(iface), off = iface.disabled === true || iface.disabled === '1';
  const pend = iface.pending === true || iface.pending === '1', errs = parseErrors(iface.errors), zm = zoneMeta(iface.zone);
  const protoLow = String(iface.proto || '').toLowerCase(), isPpp = protoLow === 'pppoe', core = iface.name === 'lan' || iface.name === 'wan';
  const managedIface = isManagedIface(iface);
  const protectedIface = isProtectedIface(iface);
  const isCritical = managedIface || protectedIface || ['lan', 'loopback', 'wan_bridge', 'zx201_conduit'].includes(iface.name) || /^zte_pon_/i.test(String(iface.name || ''));
  const bp = parseList(iface.bridge_ports).length ? parseList(iface.bridge_ports) : (devMap.get(iface.config_device || iface.device)?.ports || []);
  const devLbl = iface.device || iface.config_device || iface.name, cfgLbl = iface.config_device && iface.config_device !== devLbl ? iface.config_device : '';
  const [stTone, stTxt] = off ? ['warn', '已停用'] : up ? ['ok', '已连接'] : errs.length ? ['danger', isPpp ? '拨号异常' : '异常'] : pend ? ['info', isPpp ? '拨号中…' : '连接中…'] : iface.carrier === true ? ['warn', '物理在线 · 未拨通'] : ['muted', '未连接'];

  let busy = false, el = null;
  const pAct = isPpp ? 'redial' : 'restart', tAct = up && !off ? 'stop' : 'start';
  const pBtn = renderButton(isPpp ? '重拨' : '重启', 'btn-sm', () => run(pAct), { disabled: dis });
  const tBtn = renderButton(tAct === 'stop' ? '停止' : '启动', 'btn-sm', () => {
    if (tAct === 'stop' && core) {
      openConfirmModal(ctx, { title: `停止核心接口 · ${iface.name.toUpperCase()}`, summary: iface.name === 'lan' ? '停止 LAN 将导致管理连接立即中断' : '停止主 WAN 将中断外网', confirmLabel: '确认停止', danger: true, onConfirm: () => run('stop') });
    } else run(tAct);
  }, { disabled: dis });

  async function run(act) {
    if (busy || dis) return;
    busy = true;
    const isPri = act === 'redial' || act === 'restart', b = isPri ? pBtn : tBtn, old = b.textContent;
    pBtn.disabled = tBtn.disabled = true; b.textContent = act === 'redial' ? '重拨中…' : act === 'restart' ? '重启中…' : act === 'stop' ? '停止中…' : '启动中…';
    try {
      const r = await ctx.api.post('/api/wan/interfaces', { action: act, name: iface.name }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (r?.ok === false || r?.error) throw new Error(r.message || r.error || '失败');
      if (isPri && r?.applied_live !== false && el?.isConnected) {
        ctx.store.toast(`${iface.name.toUpperCase()} 已发起${act === 'redial' ? '重拨' : '重启'}…`, 'info');
        let last = null;
        for (const ms of [1200, 2000, 2400]) {
          await new Promise((res) => setTimeout(res, ms));
          if (!el?.isConnected) return;
          try { last = await ctx.api.get('/api/wan/interfaces'); } catch { continue; }
          const cur = (last?.interfaces || []).find((x) => x?.name === iface.name);
          if (!cur) continue;
          const ce = parseErrors(cur.errors), cu = isUp(cur);
          if (ce.length && !cu) { ctx.store.toast(`${iface.name.toUpperCase()} 异常：${ce[0].label}`, 'danger'); await onReload(last); return; }
          if (cu && ((cur.ipaddr && cur.ipaddr !== (iface.ipaddr || '')) || (!up && cu))) { ctx.store.toast(`${iface.name.toUpperCase()} 已恢复${cur.ipaddr ? ` · ${cur.ipaddr}` : ''}`, 'ok'); await onReload(last); return; }
        }
        await onReload(last); return;
      }
      ctx.store.toast(r?.message || `${iface.name.toUpperCase()} 操作完成`, 'ok');
      await onReload();
    } catch (e) { ctx.store.toast(`失败：${e?.message || e}`, 'danger'); b.textContent = old; pBtn.disabled = tBtn.disabled = dis; busy = false; }
  }

  const kv = (l, v) => h('div', { class: 'stack', style: { gap: '2px' } }, h('span', { class: 'hint' }, l), v);
  const sub = (t, tag, ...ch) => h('div', { class: 'stack soft-panel' }, h('div', { class: 'spread' }, h('span', { class: 'hint', style: { fontWeight: '650' } }, t), tag || null), ...ch);
  const isV6 = protoLow === 'dhcpv6' || (iface.name.toLowerCase().includes('6') && !['static', 'dhcp', 'pppoe'].includes(protoLow));
  const v4 = fmtIpv4(iface.ipaddr, iface.netmask), v6 = fmtList(iface.ipv6addr), pd = fmtList(iface.ipv6_pd);
  const addr = isV6
    ? [kv('IPv6 地址', h('div', { class: 'mono', style: { fontWeight: '650', overflowWrap: 'anywhere' } }, v6 || '尚未获取')), kv('IPv6-PD 前缀', pd ? renderBadge('info', pd) : h('span', { class: 'hint' }, '等待分配'))]
    : [kv('IPv4 地址', h('div', { class: 'row', style: { gap: '8px', alignItems: 'baseline' } }, h('strong', { class: 'mono', style: { fontSize: '15px' } }, v4 || '--'), iface.gateway ? h('span', { class: 'mono hint' }, `网关 ${iface.gateway}`) : null)),
       v6 ? kv('IPv6 地址', h('div', { class: 'mono', style: { fontSize: '12.5px', overflowWrap: 'anywhere' } }, v6)) : null,
       pd ? kv('IPv6-PD 前缀', renderBadge('info', pd)) : null].filter(Boolean);

  const tile = (d, col, b, p) => h('div', { style: { background: 'var(--paper)', border: '1px solid var(--line)', borderRadius: '10px', padding: '10px 12px' } },
    h('div', { style: { fontSize: '12px', fontWeight: '620', color: col } }, d),
    h('div', { class: 'mono', style: { fontSize: '16px', fontWeight: '700' } }, fmtBytes(b)),
    h('div', { class: 'mono hint' }, fmtPkts(p)));

  el = h('section', { class: 'iface-card card stack', style: { borderLeftColor: zm.border } },
    h('div', { class: 'spread card-head' },
      h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
        renderBadge(zm.tone, zm.id ? zm.id.toUpperCase() : '未指定'),
        h('strong', { style: { fontSize: '16px' } }, iface.name.toUpperCase()),
        h('span', { class: 'hint' }, PROTO_LBL[iface.proto] || iface.proto || '无协议'),
        renderBadge(stTone, stTxt),
        Number(iface.uptime || 0) > 0 ? h('span', { class: 'mono hint' }, `运行 ${fmtDuration(iface.uptime)}`) : null),
      h('div', { class: 'iface-actions', style: { flexWrap: 'wrap' } },
        iface.name === 'lan' ? renderButton('局域网设置 →', 'btn-sm', () => ctx.store.navigate('services/lan')) : null,
        !isCritical ? pBtn : null,
        managedIface ? renderBadge('muted', '受托管') : !(protectedIface && tAct === 'stop') ? tBtn : null,
        isPpp ? renderButton('拨号日志', 'btn-sm', () => openDialLogModal(ctx, iface.name)) : null,
        !managedIface ? renderButton('编辑', 'btn-sm btn-primary', () => openEditModal(ctx, iface, data, devs, onReload), { disabled: dis }) : null,
        !managedIface && !core && !protectedIface ? renderButton('删除', 'btn-sm btn-danger', () => openConfirmModal(ctx, {
          title: `删除接口 · ${iface.name.toUpperCase()}`, summary: `确认删除「${iface.name.toUpperCase()}」？`, detail: '删除后将重载网络服务。', confirmLabel: '确认删除', danger: true,
          onConfirm: async () => { try { await ctx.api.post('/api/wan/interfaces', { action: 'delete', name: iface.name }, { timeoutMs: WAN_WRITE_TIMEOUT_MS }); ctx.store.toast(`已删除 ${iface.name.toUpperCase()}`, 'ok'); await onReload(); } catch (e) { ctx.store.toast(`删除失败：${e?.message || e}`, 'danger'); } },
        }), { disabled: dis }) : null)),
    errs.length ? renderAlert('danger', isPpp ? 'PPPoE 拨号异常' : '接口异常', errs.map((e) => e.text).join(' · ')) : pend && !up ? renderAlert('info', isPpp ? 'PPPoE 协商中…' : '接口启动中…', isPpp ? '可点击「拨号日志」跟踪。' : '请稍候刷新。') : null,
    h('div', { class: 'iface-card-grid iface-grid-3', style: { alignItems: 'stretch' } },
      sub('地址与路由', renderBadge(zm.tone, zm.id ? `${zm.id.toUpperCase()} 区域` : '未指定'), ...addr),
      sub('链路与硬件', bp.length ? renderBadge('info', '网桥') : null,
        kv('设备', h('div', { class: 'mono', style: { fontWeight: '620' } }, cfgLbl ? `${devLbl} (${cfgLbl})` : devLbl)),
        h('div', { class: 'grid-2', style: { gap: '8px' } }, kv('MAC', h('div', { class: 'mono', style: { fontSize: '12.5px' } }, iface.mac ? iface.mac.toUpperCase() : '--')), kv('MTU / 跃点', h('div', { class: 'mono', style: { fontSize: '12.5px' } }, `${iface.mtu || '--'}${iface.metric != null ? ` · ${iface.metric}` : ''}`))),
        bp.length ? kv(`成员口 (${bp.length})`, portStrip(bp, devMap)) : null),
      sub('流量统计', null, h('div', { class: 'grid-2', style: { gap: '8px' } }, tile('↓ 接收', 'var(--blue)', iface.rx_bytes, iface.rx_packets), tile('↑ 发送', 'var(--green)', iface.tx_bytes, iface.tx_packets)))));
  return el;
}

function renderSfpCard(ctx, sfp, wm, onReload) {
  if (!sfp?.supported) return null;
  const dis = ctx.api.isReplayMode(), cur = String(sfp.mode || sfp.saved_mode || 'eth'), on = Boolean(sfp.sfp_active), spd = Number(sfp.speed_mbps || 0);
  const sel = h('select', { class: 'select', disabled: dis, style: { minWidth: '220px' } },
    h('optgroup', { label: '常用模式' }, ...SFP_CORE_MODES.map(([v, l]) => h('option', { value: v, selected: cur === v }, l))),
    h('optgroup', { label: '高级协商与强制速率' }, ...SFP_EXPERT_MODES.map(([v, l]) => h('option', { value: v, selected: cur === v }, l))),
    !ALL_SFP_MODES.some(([v]) => v === cur) ? h('option', { value: cur, selected: true }, `${cur}（当前）`) : null);
  sel.value = cur;
  const isBrLan1 = wm?.mode === 'bridge' && wm?.bridge_port === 'lan1';
  const go = renderButton('切换并保存', 'btn-sm btn-primary', () => {
    const next = sel.value;
    if (next === cur) { ctx.store.toast('模式未变更', 'info'); return; }
    openConfirmModal(ctx, {
      title: '切换 2.5G SFP / LAN1 物理介质',
      summary: `即将切换为「${ALL_SFP_MODES.find(([v]) => v === next)?.[1] || next}」`,
      detail: `LAN1 电口与 SFP 光口共享同一通道，切换将立即断开原介质链路。${isBrLan1 ? ' 注意：当前桥接出口正绑定在 LAN1！' : ''}`,
      confirmLabel: '确认立即切换', danger: true,
      onConfirm: async () => {
        go.disabled = true; go.textContent = '切换中…';
        try {
          const r = await ctx.api.post('/api/wan/interfaces', { action: 'set_sfp_combo', mode: next }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
          if (r?.ok === false || r?.error) throw new Error(r.message || r.error || '失败');
          ctx.store.toast(`SFP / LAN1 已切换为 ${next}（已即时生效并持久化）`, 'ok'); await onReload();
        } catch (e) { ctx.store.toast(`切换失败：${e?.message || e}`, 'danger'); go.disabled = dis; go.textContent = '切换并保存'; }
      },
    });
  }, { disabled: dis });

  return renderCard(
    mkHead('2.5G SFP / LAN1 光电复用口', renderBadge(on ? (sfp.link ? 'ok' : 'info') : 'muted', on ? (sfp.link && spd > 0 ? `SFP · ${spd}M` : 'SFP 光口') : 'RJ45 电口'), go),
    h('div', { class: 'spread', style: { gap: '12px', flexWrap: 'wrap' } },
      h('div', { class: 'stack', style: { gap: '4px' } },
        h('span', { class: 'mono', style: { fontSize: '12.5px' } }, `介质：${on ? 'SFP 光口' : 'LAN1 电口'} · 模块：${sfp.present ? '已插' : '未插'}${on ? ` · 链路：${sfp.link ? (spd > 0 ? `${spd} Mbps` : '已连') : '待协商'}` : ''} · mode=${cur}`),
        isBrLan1 ? renderBadge('warn', '当前为光猫桥接出口') : null),
      sel));
}

function renderDevicesTab(ctx, data, devs, wm, onReload) {
  const dis = ctx.api.isReplayMode(), devMap = new Map(devs.map((d) => [d.name, d]));
  const ifaceBound = new Set((data?.interfaces || []).flatMap((i) => [i?.config_device, i?.device]).filter(Boolean));
  const box = h('div', { class: 'stack' }), sfp = renderSfpCard(ctx, data?.sfp_combo, wm, onReload);
  if (sfp) box.appendChild(sfp);
  box.appendChild(renderCard(
    mkHead('网络设备与网桥', renderBadge('info', `${devs.length} 台`), renderButton('+ 添加设备配置', 'btn-sm btn-primary', () => openDeviceModal(ctx, { mode: 'create', allDevs: devs, onReload }), { disabled: dis })),
    renderDataTable([
      {
        key: 'name',
        label: '设备名称',
        render: (d) => {
          const br = d.type === 'bridge';
          const dispPorts = d.runtime_ports?.length ? d.runtime_ports : d.ports;
          const subTxt = (d.type === '8021q' || d.type === '8021ad') && (d.ifname || d.vid != null)
            ? `${d.ifname || '--'} · VID ${d.vid ?? '--'}`
            : d.type === 'macvlan' && (d.ifname || d.mode)
              ? `${d.ifname || '--'} · ${d.mode || 'bridge'}`
              : '';
          return h('div', { class: 'stack', style: { gap: '4px' } },
            h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
              h('strong', { class: 'mono' }, d.name),
              br && d.stp ? renderBadge('info', 'STP') : null,
              br && d.igmp_snooping ? renderBadge('info', 'IGMP') : null,
              br && d.vlan_filtering ? renderBadge('warn', 'VLAN 过滤') : null,
              d.can_edit === false || (d.can_edit == null && d.managed) ? renderBadge('muted', '受托管') : d.protected ? renderBadge('muted', '受保护') : null),
            subTxt ? h('span', { class: 'mono hint' }, subTxt) : null,
            br && dispPorts.length ? portStrip(dispPorts, devMap) : null);
        },
      },
      { key: 'type', label: '类型', render: (d) => { const [t, l] = devMeta(d.type, d.name); return renderBadge(t, l); } },
      { key: 'mac', label: 'MAC', mono: true, render: (d) => (d.mac ? d.mac.toUpperCase() : '--') },
      { key: 'mtu', label: 'MTU', mono: true, render: (d) => (d.mtu != null ? String(d.mtu) : '--') },
      {
        key: 'st',
        label: '链路',
        render: (d) => {
          const u = d.carrier === true || String(d.operstate || '').toLowerCase() === 'up';
          const isVirtual = DEV_TYPE_SET.has(d.type);
          const isBound = ifaceBound.has(d.name) || d.references.some((r) => String(r).startsWith('network.'));
          if (!u && isVirtual && !isBound) return renderBadge('info', '已配置，待绑定');
          return h('div', { class: 'row', style: { gap: '6px' } }, renderBadge(u ? 'ok' : 'muted', u ? '已连' : '未连'), d.speed ? h('span', { class: 'mono hint' }, d.speed) : null);
        },
      },
      { key: 'rx', label: '流量', mono: true, render: (d) => (d.rx_bytes == null && d.tx_bytes == null ? '--' : `↓${fmtBytes(d.rx_bytes)} / ↑${fmtBytes(d.tx_bytes)}`) },
      {
        key: 'ops',
        label: '操作',
        align: 'right',
        render: (d) => {
          const reason = d.blocked_reason || (d.references.length ? `引用：${d.references.join(', ')}` : '');
          const readOnly = d.can_edit === false || (d.can_edit == null && d.managed === true);
          if (readOnly) {
            return h('span', { class: 'badge badge-muted', title: reason || '受系统业务托管，禁止通用修改或删除' }, '受托管');
          }
          return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px', flexWrap: 'wrap' } },
            renderButton('配置', 'btn-sm btn-primary', () => openDeviceModal(ctx, { mode: 'edit', dev: d, allDevs: devs, onReload }), { disabled: dis }),
            d.can_delete
              ? renderButton('删除', 'btn-sm btn-danger', () => openDeleteDeviceModal(ctx, d, onReload), { disabled: dis })
              : (d.protected || reason ? h('span', { class: 'badge badge-muted', title: reason || '系统保护设备，不可删除' }, d.protected ? '保护' : '禁删') : null));
        },
      },
    ], devs, '未检测到网络设备')));
  return box;
}

function renderIpv6Tab(ctx, data, devs, v6, v6Err, onReload) {
  const dis = ctx.api.isReplayMode(), box = h('div', { class: 'stack' });
  const ifaces = (data.interfaces || []).filter((i) => i && i.name !== 'loopback'), byName = new Map(ifaces.map((i) => [i.name, i]));

  if (v6Err) box.appendChild(renderErrorBox('无法读取 IPv6 状态', v6Err, onReload));
  else {
    const rows = (v6?.interfaces || []).map((r) => { const l = byName.get(r.name); return { ...r, live: l, ipv6addr: fmtList(l?.ipv6addr), ipv6_pd: fmtList(l?.ipv6_pd) }; });
    const hasV6 = rows.some((r) => r.ipv6addr || r.ipv6_pd) || ifaces.some((i) => fmtList(i.ipv6_pd));
    box.appendChild(renderCard(
      mkHead('IPv6 接入与前缀委派', renderBadge(hasV6 ? 'ok' : 'muted', hasV6 ? '已获取前缀' : '待分配'), renderButton('DHCPv6 设置 →', 'btn-sm', () => ctx.store.navigate('services/dhcp'))),
      h('div', { class: 'stack', style: { gap: '14px' } },
        h('div', { class: 'grid-3', style: { gap: '10px' } },
          renderStatTile('RA 路由通告', V6_LBL[v6?.ra_mode] || v6?.ra_mode || '--', '无状态地址配置', v6?.ra_mode && v6.ra_mode !== 'disabled' ? 'ok' : 'neutral'),
          renderStatTile('DHCPv6 服务', V6_LBL[v6?.dhcpv6_mode] || v6?.dhcpv6_mode || '--', '有状态地址与 DNS', v6?.dhcpv6_mode && v6.dhcpv6_mode !== 'disabled' ? 'info' : 'neutral'),
          renderStatTile('NDP 代理', V6_LBL[v6?.ndp_mode] || v6?.ndp_mode || '--', '邻居发现代理', 'neutral')),
        renderDataTable([
          { key: 'name', label: '接口', mono: true, render: (r) => h('strong', null, r.name.toUpperCase()) },
          { key: 'proto', label: '协议', render: (r) => renderBadge('info', PROTO_LBL[r.proto] || r.proto || '--') },
          { key: 'ipv6addr', label: 'IPv6 地址', mono: true, render: (r) => r.ipv6addr || '--' },
          { key: 'ipv6_pd', label: '前缀委派 (PD)', mono: true, render: (r) => (r.ipv6_pd ? renderBadge('ok', r.ipv6_pd) : `请求 /${r.reqprefix || 'auto'} · 分配 /${r.ip6assign || '60'}`) },
          { key: 'ops', label: '操作', align: 'right', render: (r) => (isManagedIface(r) || isManagedIface(r.live) ? renderBadge('muted', '受托管') : r.live ? renderButton('编辑', 'btn-sm', () => openEditModal(ctx, r.live, data, devs, onReload), { disabled: dis }) : '--') },
        ], rows, '暂无独立 IPv6 接口'))));
  }

  const g = data.globals || {};
  const d = { ula_prefix: g.ula_prefix || '', packet_steering: String(g.packet_steering === true ? '1' : g.packet_steering === false ? '0' : (g.packet_steering ?? '0')), steering_flows: g.steering_flows != null ? String(g.steering_flows) : '', dhcp_default_duid: g.dhcp_default_duid || '' };
  const errHost = h('div', null), ulaIn = mkBindIn(d.ula_prefix, 'fd00:1234:5678::/48', dis, (v) => { d.ula_prefix = v.trim(); }, { style: { flex: '1', minWidth: '0' } });
  const saveB = renderButton('保存并应用', 'btn-sm btn-primary', async () => {
    clearEl(errHost);
    if (d.ula_prefix && !d.ula_prefix.includes(':')) { errHost.appendChild(renderAlert('warn', 'ULA 无效', '请输入合法 IPv6 前缀')); return; }
    if (d.steering_flows !== '' && !inRange(d.steering_flows, 0, 65536)) { errHost.appendChild(renderAlert('warn', '流表无效', '须为 0–65536 整数')); return; }
    saveB.disabled = true; saveB.textContent = '保存中…';
    try {
      await ctx.api.post('/api/wan/interfaces', { action: 'save_globals', ula_prefix: d.ula_prefix, packet_steering: d.packet_steering, steering_flows: d.steering_flows === '' ? '' : Number(d.steering_flows), dhcp_default_duid: d.dhcp_default_duid }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      ctx.store.toast('全局网络选项已应用', 'ok'); await onReload();
    } catch (e) { errHost.appendChild(renderErrorBox('保存失败', e)); saveB.disabled = dis; saveB.textContent = '保存并应用'; }
  }, { disabled: dis });

  box.appendChild(renderCard(
    mkHead('全局网络选项', null, saveB),
    h('div', { class: 'stack', style: { gap: '14px' } }, errHost,
      h('div', { class: 'form-grid' },
        renderField('IPv6 ULA 内网前缀', h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '8px' } }, ulaIn, renderButton('随机', 'btn-sm', () => { d.ula_prefix = genUla(); ulaIn.value = d.ula_prefix; }, { disabled: dis }))),
        renderField('多核数据包引导', mkSel([['0', '禁用（推荐）'], ['1', '软件多核均衡'], ['2', '全核心引导']], d.packet_steering, dis, (v) => { d.packet_steering = v; })),
        renderField('引导流表条目数', mkBindIn(d.steering_flows, '留空恢复默认', dis, (v) => { d.steering_flows = v.trim(); }, { type: 'number', min: 0, max: 65536 })),
        renderField('DHCPv6 默认 DUID', mkBindIn(d.dhcp_default_duid, '留空自动生成', dis, (v) => { d.dhcp_default_duid = v.trim(); }))))));
  return box;
}

export async function renderInterfacesTab(ctx, subRoute = '') {
  const wrap = h('div', { class: 'stack' }), dis = ctx.api.isReplayMode();
  let tab = subRoute === 'ipv6' ? 'ipv6' : subRoute === 'devices' ? 'devices' : 'interfaces';
  let data = null, wm = null, v6 = null, v6Err = null;

  async function load(prefetched = null) {
    clearEl(wrap);
    if (prefetched) data = prefetched;
    else {
      const [iR, mR, vR] = await Promise.allSettled([ctx.api.get('/api/wan/interfaces'), ctx.api.get('/api/wan/mode'), ctx.api.get('/api/wan/ipv6')]);
      if (iR.status === 'rejected') { wrap.appendChild(renderErrorBox('无法获取网络接口', iR.reason, () => load())); return; }
      data = iR.value;
      wm = mR.status === 'fulfilled' && mR.value?.mode ? mR.value : null;
      v6 = vR.status === 'fulfilled' ? vR.value : null; v6Err = vR.status === 'rejected' ? vR.reason : null;
    }

    const devs = normalizeDevices(data), devMap = new Map(devs.map((d) => [d.name, d]));
    const ifaces = (data.interfaces || []).filter((i) => i && i.name !== 'loopback'), upCnt = ifaces.filter(isUp).length;
    const slot = h('div', { class: 'stack' });
    const btns = SUB_TABS.map(([id, l]) => h('button', { type: 'button', role: 'tab', class: `subtab${tab === id ? ' active' : ''}`, onClick: () => { if (tab !== id) { tab = id; draw(); } } }, l));

    const draw = () => {
      SUB_TABS.forEach(([id], idx) => { btns[idx].className = `subtab${tab === id ? ' active' : ''}`; btns[idx].setAttribute('aria-selected', String(tab === id)); });
      clearEl(slot);
      if (tab === 'interfaces') {
        slot.appendChild(h('div', { class: 'stack', style: { gap: '12px' } },
          h('div', { class: 'spread', style: { padding: '2px 2px 0', gap: '10px', flexWrap: 'wrap' } },
            h('div', { class: 'row', style: { gap: '8px' } }, h('h3', { style: { fontSize: '16px' } }, `逻辑接口 (${ifaces.length})`), renderBadge(upCnt ? 'ok' : 'muted', `${upCnt} 在线`)),
            renderButton('+ 添加新接口', 'btn-sm btn-primary', () => openCreateModal(ctx, data, devs, load), { disabled: dis })),
          ...(ifaces.length ? ifaces.map((i) => renderIfaceCard(ctx, i, data, devs, devMap, load)) : [renderCard(null, h('div', { class: 'empty-box' }, '暂无网络接口'))])));
      } else if (tab === 'devices') slot.appendChild(renderDevicesTab(ctx, data, devs, wm, () => load()));
      else slot.appendChild(renderIpv6Tab(ctx, data, devs, v6, v6Err, () => load()));
    };

    wrap.appendChild(h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      h('div', { class: 'subtabs', role: 'tablist' }, ...btns),
      h('div', { class: 'row', style: { gap: '8px' } }, dis ? renderBadge('info', '只读回放') : null, renderBadge('muted', `接口 ${ifaces.length} · 设备 ${devs.length}`), renderButton('刷新', 'btn-sm', () => load()))));
    wrap.appendChild(slot);
    draw();
  }

  const onTxReverted = () => {
    if (wrap.isConnected === false) { wrap._cleanup?.(); return; }
    if (isUserBusyIn(wrap, ctx)) return;
    load();
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('ferro:tx-reverted', onTxReverted);
  }
  wrap._cleanup = () => {
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('ferro:tx-reverted', onTxReverted);
    }
  };
  createAutoRefresh({
    root: wrap,
    ctx,
    event: 'interfaces.delta',
    onData: (d) => { if (d && typeof d === 'object') preserveUiState(wrap, () => load(d)); },
    intervalMs: 8000,
    shouldPause: () => tab === 'ipv6',
    onTick: () => load(),
  });

  await load();
  return wrap;
}
