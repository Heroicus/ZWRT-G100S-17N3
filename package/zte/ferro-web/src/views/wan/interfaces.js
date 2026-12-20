// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Network Interfaces, WAN Mode, Devices & Global Options Console

import { h, fmtBytes, fmtDuration, renderAlert, renderBadge, renderCard, renderDataTable } from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const SUB_TABS = [['interfaces', '接口'], ['devices', '设备'], ['globals', '全局网络选项']];
const PROTOS = [['static', '静态地址 (Static)'], ['dhcp', 'DHCP 客户端 (DHCP)'], ['pppoe', 'PPPoE 拨号 (PPPoE)'], ['dhcpv6', 'DHCPv6 客户端 (DHCPv6)'], ['none', '不配置协议']];
const PROTO_LBL = { static: '静态地址', dhcp: 'DHCP 客户端', pppoe: 'PPPoE 拨号', dhcpv6: 'DHCPv6 客户端', none: '不配置协议', wireguard: 'WireGuard 隧道', gre: 'GRE 隧道', vxlan: 'VXLAN 隧道' };
const ZONES = [
  { id: 'lan', title: 'LAN 局域网区域', cls: 'zone-lan', tone: 'ok', color: '#10b981', desc: '允许内网互访与转发上网。' },
  { id: 'wan', title: 'WAN 广域网区域', cls: 'zone-wan', tone: 'danger', color: '#f43f5e', desc: '入站默认拒绝并启用 NAT 伪装。' },
  { id: 'vpn', title: 'VPN / 专网区域', cls: 'zone-vpn', tone: 'warn', color: '#f59e0b', desc: '隧道与专网互联策略区域。' },
  { id: '', title: '未指定防火墙区域', cls: '', tone: 'muted', color: '#64748b', desc: '不加入防火墙区域，用于二层桥接/隔离。' },
];
const FALLBACK_PORTS = ['lan1', 'lan2', 'lan3', 'lan4', 'lan5', 'fttr0', 'pon'];
const BRIDGE_PORTS = ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'];
const BRIDGE_VLANS = [
  ['untag', '光猫解 VLAN，下级主路由直接拨号（推荐）', '下级主路由直接填宽带账号密码拨号，无需再设 VLAN。'],
  ['passthrough', '全 VLAN 透传', '裸光口直通所有 VLAN 标签，由下级主路由自行拆分。'],
];
const DIAL_ERR = {
  AUTH_FAILED: '宽带账号或密码认证失败',
  USER_REQUEST: '链路已断开或手动下线',
  NO_DEVICE: '底层物理设备未就绪',
  CONNECT_FAILED: '拨号连接超时无响应',
  PEER_DEAD: '对端无响应（LCP 保活超时）',
  TIMEOUT: '拨号协商超时',
  PROTOCOL_NOT_SUPPORTED: '协议模块不支持',
};
const PPPOE_V6 = [['1', '自动开启（推荐）'], ['auto', '自动 (wan6)'], ['0', '关闭']];
const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const NAME_RE = /^[a-zA-Z][a-zA-Z0-9_]{0,14}$/;
const KA_RE = /^\d+(\s+\d+)?$/;

const S_MUTED12 = { fontSize: '12px', color: 'var(--muted)' };
const S_MONO13 = { fontSize: '13px', fontWeight: '600', color: 'var(--ink-2)', overflowWrap: 'anywhere' };
const S_COL = (gap = '10px') => ({ display: 'flex', flexDirection: 'column', gap, minWidth: '0' });
const S_GRID = (minPx, gap = '10px') => ({ display: 'grid', gridTemplateColumns: `repeat(auto-fit, minmax(min(100%, ${minPx}px), 1fr))`, gap });

let activeSubTab = 'interfaces';

const parseList = (v) => (Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean) : typeof v === 'string' ? v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) : []);
const fmtList = (v) => (Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean).join(', ') : String(v || '').trim());
const fmtPort = (p) => (/^(phy\d+-ap\d+|wlan\d+)/i.test(String(p || '')) ? 'Wi-Fi' : String(p || ''));
const fmtPkts = (n) => (n == null || Number.isNaN(Number(n)) || Number(n) < 0 ? '暂无包计数' : `${Number(n).toLocaleString('en-US')} 包`);
const portLabel = (p) => (p === 'lan1' ? 'LAN1 (2.5G 电口/SFP复用)' : String(p || 'lan1').toUpperCase());
const portShort = (p) => (p === 'lan1' ? 'LAN1 2.5G' : String(p || 'lan1').toUpperCase());
const zoneMeta = (z) => ZONES.find((x) => x.id === z) || ZONES[3];
const inRange = (v, lo, hi) => Number.isInteger(Number(v)) && Number(v) >= lo && Number(v) <= hi;

function parseErrors(raw) {
  if (!raw) return [];
  return (Array.isArray(raw) ? raw : [raw]).map((it) => {
    if (!it) return null;
    const code = typeof it === 'string' ? it.trim() : String(it.code || it.error || it.message || '').trim();
    if (!code) return null;
    const sub = typeof it === 'object' && it.subsystem ? ` [${it.subsystem}]` : '';
    return { code, text: DIAL_ERR[code] ? `${DIAL_ERR[code]} (${code}${sub})` : `${code}${sub}` };
  }).filter(Boolean);
}

function fmtIpv4(ip, mask) {
  if (!ip) return '';
  if (String(ip).includes('/')) return String(ip);
  if (mask && IPV4_RE.test(mask)) {
    let bits = 0, zero = false, ok = true;
    for (const o of mask.split('.').map(Number)) {
      for (let i = 7; i >= 0; i -= 1) {
        if ((o >> i) & 1) { if (zero) ok = false; bits += 1; } else zero = true;
      }
    }
    if (ok) return `${ip}/${bits}`;
  }
  return mask ? `${ip} (${mask})` : String(ip);
}

function inferZone(iface) {
  const z = String(iface.zone || '').trim().toLowerCase();
  if (z === 'lan' || z === 'wan' || z === 'vpn') return z;
  const n = String(iface.name || '').toLowerCase(), p = String(iface.proto || '').toLowerCase();
  if (n === 'lan' || n.startsWith('lan')) return 'lan';
  if (n === 'wan' || n.startsWith('wan') || p === 'pppoe' || p === 'dhcpv6') return 'wan';
  return n.includes('vpn') || n.startsWith('wg') || p === 'wireguard' ? 'vpn' : '';
}

function isUp(iface) {
  if (iface.disabled === true || iface.disabled === '1') return false;
  return iface.up === true || String(iface.operstate || '').toLowerCase() === 'up' || (iface.carrier === true && Boolean(iface.ipaddr || iface.ipv6addr));
}

function devTypeNorm(t, n, isBr) {
  const s = String(t || '').toLowerCase();
  if (s === 'bridge' || isBr) return 'bridge';
  if (s === '8021q' || s === 'vlan' || String(n || '').includes('.')) return '8021q';
  return s === 'macvlan' || s === 'device' ? s : 'netdev';
}

function devTypeMeta(t, n) {
  const s = String(t || '').toLowerCase(), nm = String(n || '').toLowerCase();
  if (s === 'bridge' || nm.startsWith('br-')) return { label: '网桥设备', tone: 'info' };
  if (s === '8021q' || s === 'vlan' || nm.includes('.')) return { label: 'VLAN (802.1Q)', tone: 'warn' };
  if (s === 'wireguard' || s === 'tunnel' || nm.startsWith('pppoe-')) return { label: '逻辑通道', tone: 'muted' };
  return { label: '物理网卡', tone: 'ok' };
}

function fmtSpeed(sp, mbps) {
  if (sp) return String(sp);
  const n = Number(mbps);
  if (!mbps || Number.isNaN(n) || n <= 0) return '';
  return n >= 1000 ? `${Number.isInteger(n / 1000) ? n / 1000 : (n / 1000).toFixed(1)} Gbps` : `${Math.round(n)} Mbps`;
}

function normalizeDevices(data) {
  const map = new Map();
  const baseDev = (name, extra = {}) => ({
    section: '', name, type: 'netdev', ports: [], mtu: null, mac: '', macaddr: '',
    operstate: '', carrier: null, speed: '', rx_bytes: null, tx_bytes: null,
    igmp_snooping: false, bridge_empty: false, vlan_filtering: false, ipv6: true, ...extra,
  });
  for (const d of Array.isArray(data?.devices) ? data.devices : []) {
    if (!d?.name || d.name === 'lo') continue;
    const ports = parseList(d.ports), st = String(d.operstate || '').toLowerCase();
    const isBr = String(d.type || '').toLowerCase() === 'bridge' || d.name.startsWith('br-') || ports.length > 0;
    map.set(d.name, baseDev(d.name, {
      section: d.section || '', type: devTypeNorm(d.type, d.name, isBr), ports,
      mtu: d.mtu ?? null, mac: d.mac || d.macaddr || '', macaddr: d.macaddr || '',
      operstate: d.operstate || (d.carrier === true || d.up === true ? 'up' : d.carrier === false || d.up === false ? 'down' : ''),
      carrier: d.carrier ?? (d.up === true || st === 'up' ? true : d.up === false || st === 'down' ? false : null),
      speed: fmtSpeed(d.speed, d.speed_mbps), rx_bytes: d.rx_bytes ?? null, tx_bytes: d.tx_bytes ?? null,
      igmp_snooping: d.igmp_snooping === true || d.igmp_snooping === '1',
      bridge_empty: d.bridge_empty === true || d.bridge_empty === '1',
      vlan_filtering: d.vlan_filtering === true || d.vlan_filtering === '1',
      ipv6: d.ipv6 !== false && d.ipv6 !== '0',
    }));
  }
  for (const i of data?.interfaces || []) {
    if (!i || i.name === 'loopback') continue;
    const bp = parseList(i.bridge_ports), dn = i.config_device || i.device;
    if (dn && !dn.startsWith('@') && !map.has(dn)) {
      const up = isUp(i);
      map.set(dn, baseDev(dn, {
        type: devTypeNorm('', dn, dn.startsWith('br-') || bp.length > 0), ports: bp, mtu: i.mtu ?? null,
        mac: i.mac || '', macaddr: i.macaddr || '', operstate: up ? 'up' : 'down', carrier: up,
        rx_bytes: i.rx_bytes ?? null, tx_bytes: i.tx_bytes ?? null,
      }));
    } else if (dn && map.has(dn) && bp.length && !map.get(dn).ports.length) map.get(dn).ports = bp;
    for (const p of bp) if (!map.has(p)) map.set(p, baseDev(p));
  }
  return [...map.values()].sort((a, b) => (a.type === 'bridge' ? 0 : 1) - (b.type === 'bridge' ? 0 : 1) || a.name.localeCompare(b.name));
}

function genUla() {
  const r = () => { const b = new Uint16Array(1); if (globalThis.crypto?.getRandomValues) { globalThis.crypto.getRandomValues(b); return b[0]; } return Math.floor(Math.random() * 65536); };
  return `fd${(r() & 0xff).toString(16).padStart(2, '0')}:${r().toString(16).padStart(4, '0')}:${r().toString(16).padStart(4, '0')}::/48`;
}

const mkField = (lbl, ctl, hint = '') => h('div', { class: 'field' }, h('label', { style: { fontSize: '13px' } }, lbl), ctl, hint ? h('small', { style: S_MUTED12 }, hint) : null);
const mkIn = (val, ph, dis, onChg, extra = {}) => {
  const el = h('input', { type: 'text', class: 'input mono', value: val ?? '', placeholder: ph, disabled: dis, onInput: () => onChg(el.value), ...extra });
  el.value = String(val ?? '');
  return el;
};
const mkSel = (opts, val, dis, onChg) => {
  const sel = h('select', { class: 'select', disabled: dis, onChange: () => onChg(sel.value) }, ...opts.map(([v, l]) => h('option', { value: v, selected: v === val }, l)));
  sel.value = String(val ?? '');
  return sel;
};
const mkSw = (title, sub, checked, onChg, dis = false) => {
  const cb = h('input', { type: 'checkbox', checked: Boolean(checked), disabled: dis, onChange: () => onChg(Boolean(cb.checked)) });
  return h('label', { class: 'switch-row', style: { cursor: dis ? 'not-allowed' : 'pointer' } },
    h('div', null, h('div', { style: { fontSize: '13.5px', fontWeight: '600' } }, title), sub ? h('div', { style: { ...S_MUTED12, marginTop: '2px' } }, sub) : null), cb);
};

function mkActionFoot(ctx, { label, busyLabel = '处理中…', cls = 'btn btn-primary', style = null, dis = false, errHost, errTitle = '操作失败', run }) {
  const btn = h('button', {
    type: 'button', class: cls, style, disabled: dis,
    onClick: async () => {
      if (errHost) clearEl(errHost);
      btn.disabled = true; btn.textContent = busyLabel;
      try {
        const done = await run();
        if (done === false) { btn.disabled = dis; btn.textContent = label; }
      } catch (err) {
        if (errHost) errHost.appendChild(renderErrorBox(errTitle, err));
        else ctx.store.toast(`${errTitle}：${err?.message || err}`, 'danger');
        btn.disabled = dis; btn.textContent = label;
      }
    },
  }, label);
  return h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), btn);
}

function mkChoiceCard(selected, dis, onClick, leftSlot, title, desc, rightBadge) {
  return h('button', {
    type: 'button', disabled: dis, onClick,
    style: { width: '100%', textAlign: 'left', padding: '10px 13px', borderRadius: '12px', border: selected ? '2px solid var(--blue)' : '1px solid var(--border)', background: selected ? 'var(--hl)' : 'var(--paper)', display: 'flex', alignItems: 'center', gap: '11px' },
  }, leftSlot, h('div', { style: { flex: '1', minWidth: '0' } }, h('div', { style: { fontSize: '13.5px', fontWeight: '620' } }, title), h('div', { style: { ...S_MUTED12, marginTop: '2px' } }, desc)), selected ? renderBadge('info', rightBadge) : null);
}

function openDialLogModal(ctx, ifaceName = '') {
  const url = ifaceName ? `/api/v2/wan/dial-log?name=${encodeURIComponent(ifaceName)}` : '/api/v2/wan/dial-log';
  const host = h('div', { class: 'stack', style: { gap: '10px' } });
  async function loadLog() {
    clearEl(host);
    host.appendChild(h('div', { class: 'empty-box' }, '正在读取拨号日志…'));
    try {
      const res = await ctx.api.get(url);
      clearEl(host);
      const lines = Array.isArray(res?.lines) ? res.lines : typeof res?.log === 'string' ? res.log.split(/\r?\n/).filter(Boolean) : typeof res?.output === 'string' ? res.output.split(/\r?\n/).filter(Boolean) : [];
      host.appendChild(h('div', { class: 'spread' }, renderBadge(lines.length ? 'info' : 'muted', lines.length ? `最近 ${lines.length} 条记录` : '暂无拨号记录'), h('span', { style: S_MUTED12 }, '仅提取 pppd / netifd 拨号事件（已脱敏）')));
      host.appendChild(lines.length ? h('pre', { class: 'code-block' }, lines.join('\n')) : h('div', { class: 'empty-box' }, '暂无 pppd / netifd 拨号日志'));
    } catch (err) { clearEl(host); host.appendChild(renderErrorBox('无法读取拨号日志', err)); }
  }
  ctx.store.openModal(ifaceName ? `拨号日志 · ${ifaceName.toUpperCase()}` : '拨号日志 (pppd / netifd)', host,
    h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: loadLog }, '刷新日志'), h('button', { type: 'button', class: 'btn btn-primary', onClick: () => ctx.store.closeModal() }, '关闭')));
  loadLog();
}

function mkDevicePicker(opts, val, onChg, dis) {
  let custom = Boolean(val) && !opts.includes(val);
  const customIn = mkIn(val, '例如 br-lan、pon.41、lan4、@wan', dis, (v) => onChg(v.trim()));
  customIn.hidden = !custom;
  const sel = h('select', {
    class: 'select mono', disabled: dis,
    onChange: () => {
      custom = sel.value === '__custom__';
      customIn.hidden = !custom;
      if (!custom) { customIn.value = sel.value; onChg(sel.value); } else onChg(customIn.value.trim());
    },
  }, h('option', { value: '', selected: !custom && !val }, '未指定设备'), ...opts.map((o) => h('option', { value: o, selected: !custom && val === o }, o)), h('option', { value: '__custom__', selected: custom }, '自定义设备名称…'));
  return h('div', { class: 'stack', style: { gap: '8px' } }, sel, customIn);
}

function mkZonePicker(cur, onSel, dis) {
  const box = h('div', { class: 'stack', style: { gap: '10px' } });
  const draw = () => {
    clearEl(box);
    for (const z of ZONES) {
      box.appendChild(mkChoiceCard(cur === z.id, dis, () => { cur = z.id; onSel(z.id); draw(); },
        h('span', { class: `iface-badge-head ${z.cls}`.trim(), style: { minWidth: '64px', textAlign: 'center', borderRadius: '8px', padding: '4px 8px', fontSize: '12px' } }, z.id ? z.id.toUpperCase() : '未指定'),
        z.title, z.desc, '当前选择'));
    }
  };
  draw();
  return box;
}

function mkDraft(iface, isCreate) {
  if (isCreate) {
    return { isCreate: true, name: '', proto: 'dhcp', device: '', ipaddr: '', netmask: '255.255.255.0', gateway: '', ip6assign: '', username: '', password: '', service: '', ac: '', ipv6: '1', keepalive: '', pppd_options: '', hostname: '', defaultroute: true, reqaddress: 'try', reqprefix: 'auto', auto: true, disabled: false, mtu: '', metric: '', macaddr: '', dns: '', peerdns: true, zone: 'wan' };
  }
  return {
    isCreate: false, name: iface.name, proto: iface.proto || 'none', device: iface.config_device || iface.device || '',
    ipaddr: iface.ipaddr || '', netmask: iface.netmask || (iface.proto === 'static' ? '255.255.255.0' : ''), gateway: iface.gateway || '',
    ip6assign: iface.ip6assign != null ? String(iface.ip6assign) : (iface.name === 'lan' ? '60' : ''),
    username: iface.username || '', password: '', service: iface.service || '', ac: iface.ac || '',
    ipv6: iface.ipv6 === false || iface.ipv6 === '0' || iface.ipv6 === 0 ? '0' : iface.ipv6 === true || iface.ipv6 === '1' || iface.ipv6 === 1 ? '1' : 'auto',
    keepalive: iface.keepalive || '', pppd_options: iface.pppd_options || '', hostname: iface.hostname || '',
    defaultroute: iface.defaultroute !== false && iface.defaultroute !== '0',
    reqaddress: iface.reqaddress || 'try', reqprefix: iface.reqprefix || 'auto',
    auto: iface.auto !== false && iface.auto !== '0', disabled: iface.disabled === true || iface.disabled === '1',
    mtu: iface.mtu != null ? String(iface.mtu) : '', metric: iface.metric != null ? String(iface.metric) : '',
    macaddr: iface.macaddr || '', dns: parseList(iface.dns).join(' '), peerdns: iface.peerdns !== false && iface.peerdns !== '0', zone: inferZone(iface),
  };
}

function renderProtoFields(d, dis) {
  const box = h('div', { class: 'stack', style: { gap: '12px' } });
  if (d.proto === 'static') {
    box.appendChild(h('div', { class: 'form-grid' },
      mkField('IPv4 地址', mkIn(d.ipaddr, '如 192.168.100.1', dis, (v) => { d.ipaddr = v.trim(); })),
      mkField('IPv4 子网掩码', mkIn(d.netmask, '255.255.255.0', dis, (v) => { d.netmask = v.trim(); })),
      mkField('IPv4 网关', mkIn(d.gateway, '可选，LAN 口通常留空', dis, (v) => { d.gateway = v.trim(); })),
      mkField('IPv6 分配长度', mkIn(d.ip6assign, '如 60', dis, (v) => { d.ip6assign = v.trim(); }))));
  } else if (d.proto === 'pppoe') {
    let show = false;
    const passIn = h('input', { type: 'password', class: 'input mono', style: { flex: '1', minWidth: '0' }, value: d.password, placeholder: d.isCreate ? '请输入宽带密码' : '留空保持原密码不变', disabled: dis, onInput: () => { d.password = passIn.value; } });
    const tog = h('button', { type: 'button', class: 'btn btn-sm', style: { flex: 'none' }, disabled: dis, onClick: () => { show = !show; passIn.setAttribute('type', show ? 'text' : 'password'); tog.textContent = show ? '隐藏' : '显示'; } }, '显示');
    box.appendChild(h('div', { class: 'form-grid' },
      mkField('宽带账号 (PAP/CHAP)', mkIn(d.username, '请输入宽带拨号账号', dis, (v) => { d.username = v.trim(); })),
      mkField('宽带密码', h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, passIn, tog), d.isCreate ? '' : '仅需修改密码时填写'),
      mkField('服务名 (Service Name)', mkIn(d.service, '可选，通常留空', dis, (v) => { d.service = v.trim(); })),
      mkField('接入集中器 (AC Name)', mkIn(d.ac, '可选，指定 BRAS 名称', dis, (v) => { d.ac = v.trim(); })),
      mkField('IPv6 前缀获取', mkSel(PPPOE_V6, d.ipv6 || 'auto', dis, (v) => { d.ipv6 = v; })),
      mkField('LCP 保活 (keepalive)', mkIn(d.keepalive, '如 6 30', dis, (v) => { d.keepalive = v.trim(); }), '格式「次数 间隔秒」'),
      mkField('PPPoE 扩展选项 (pppd_options)', mkIn(d.pppd_options, '可选，如 mru 1492', dis, (v) => { d.pppd_options = v.trim(); }))));
    box.appendChild(mkSw('使用默认网关', '拨号成功后自动加入默认路由表', d.defaultroute, (v) => { d.defaultroute = v; }, dis));
  } else if (d.proto === 'dhcp') {
    box.appendChild(mkField('请求主机名', mkIn(d.hostname, '留空使用路由器主机名', dis, (v) => { d.hostname = v.trim(); })));
    box.appendChild(mkSw('使用默认网关', '自动将上级分配的网关加入默认路由表', d.defaultroute, (v) => { d.defaultroute = v; }, dis));
  } else if (d.proto === 'dhcpv6') {
    box.appendChild(h('div', { class: 'form-grid' },
      mkField('请求 IPv6 地址方式', mkSel([['try', '尝试获取 (try)'], ['force', '强制获取 (force)'], ['none', '仅请求前缀 (none)']], d.reqaddress, dis, (v) => { d.reqaddress = v; })),
      mkField('请求 IPv6-PD 前缀长度', mkSel([['auto', '自动协商 (auto)'], ['56', '/56 前缀'], ['60', '/60 前缀'], ['64', '/64 前缀'], ['no', '不请求前缀 (no)']], d.reqprefix, dis, (v) => { d.reqprefix = v; }))));
  } else {
    box.appendChild(renderAlert('info', '未配置三层协议', '仅绑定底层网络设备，常用于纯桥接或抓包通道。'));
  }
  return box;
}

function validateDraft(d, existing) {
  if (d.isCreate) {
    if (!d.name) return '请输入接口名称';
    if (!NAME_RE.test(d.name)) return '接口名仅支持字母开头，包含字母/数字/下划线（≤15 字符）';
    if (existing.includes(d.name.toLowerCase())) return `接口 “${d.name}” 已存在`;
  }
  if (d.proto === 'static') {
    if (!d.ipaddr || !IPV4_RE.test(d.ipaddr)) return '静态模式必须填写有效的 IPv4 地址';
    if (d.netmask && !IPV4_RE.test(d.netmask)) return '子网掩码格式无效';
    if (d.gateway && !IPV4_RE.test(d.gateway)) return '网关 IPv4 地址无效';
  }
  if (d.proto === 'pppoe' && !d.username) return 'PPPoE 拨号必须填写宽带账号';
  if (d.proto === 'pppoe' && d.keepalive && !KA_RE.test(d.keepalive)) return 'LCP 保活格式无效（如 "6 30"）';
  if (d.mtu !== '' && !inRange(d.mtu, 576, 9000)) return 'MTU 须为 576–9000 整数';
  if (d.metric !== '' && !inRange(d.metric, 0, 65535)) return '跃点数须为 0–65535 整数';
  if (d.macaddr && !MAC_RE.test(d.macaddr)) return '自定义 MAC 格式应为 AA:BB:CC:11:22:33';
  return null;
}

function buildPayload(action, d) {
  const p = {
    action, name: d.name, proto: d.proto, device: d.device,
    auto: Boolean(d.auto), disabled: Boolean(d.disabled), zone: d.zone, peerdns: Boolean(d.peerdns),
    macaddr: d.macaddr || '', dns: parseList(d.dns),
    mtu: d.mtu !== '' && d.mtu != null ? Number(d.mtu) : '',
    metric: d.metric !== '' && d.metric != null ? Number(d.metric) : '',
  };
  if (d.proto === 'static') Object.assign(p, { ipaddr: d.ipaddr, netmask: d.netmask || '255.255.255.0', gateway: d.gateway || '', ip6assign: d.ip6assign || '' });
  else if (d.proto === 'pppoe') {
    Object.assign(p, { username: d.username, service: d.service || '', ac: d.ac || '', ipv6: d.ipv6 || 'auto', keepalive: d.keepalive || '', pppd_options: d.pppd_options || '', defaultroute: Boolean(d.defaultroute) });
    if (d.password) p.password = d.password;
  } else if (d.proto === 'dhcp') Object.assign(p, { hostname: d.hostname || '', defaultroute: Boolean(d.defaultroute) });
  else if (d.proto === 'dhcpv6') Object.assign(p, { reqaddress: d.reqaddress || 'try', reqprefix: d.reqprefix || 'auto' });
  return p;
}

function devOptionsOf(devices, ifaces, cur) {
  const s = new Set([...devices.map((d) => d.name), ...FALLBACK_PORTS, '@wan']);
  for (const i of ifaces || []) { if (i.config_device) s.add(i.config_device); if (i.device) s.add(i.device); }
  if (cur) s.add(cur);
  return [...s].filter((x) => x && x !== 'lo');
}

function openEditModal(ctx, iface, data, devices, onReload) {
  const dis = ctx.api.isReplayMode(), d = mkDraft(iface, false);
  const devOpts = devOptionsOf(devices, data.interfaces, d.device);
  let tab = 'general';
  const tabBar = h('div', { class: 'modal-tabs' }), errHost = h('div', null), bodyHost = h('div', { class: 'stack', style: { gap: '14px' } });
  const tabs = [['general', '常规设置'], ['advanced', '高级设置'], ['firewall', '防火墙设置']];

  const drawTabs = () => {
    clearEl(tabBar);
    for (const [id, lbl] of tabs) tabBar.appendChild(h('button', { type: 'button', class: `scenario-pill ${tab === id ? 'active' : ''}`.trim(), onClick: () => { tab = id; drawTabs(); drawBody(); } }, lbl));
  };
  const drawBody = () => {
    clearEl(bodyHost);
    if (tab === 'general') {
      const pBox = h('div', null);
      const drawP = () => { clearEl(pBox); pBox.appendChild(renderProtoFields(d, dis)); };
      bodyHost.appendChild(h('div', { class: 'form-grid' },
        mkField('协议', mkSel(PROTOS, d.proto, dis, (v) => { d.proto = v; if (v === 'static' && !d.netmask) d.netmask = '255.255.255.0'; drawP(); })),
        mkField('绑定设备', mkDevicePicker(devOpts, d.device, (v) => { d.device = v; }, dis))));
      drawP();
      bodyHost.appendChild(pBox);
      bodyHost.appendChild(mkSw('开机自动运行', '路由器启动后自动拉起此接口', d.auto, (v) => { d.auto = v; }, dis));
    } else if (tab === 'advanced') {
      bodyHost.appendChild(h('div', { class: 'form-grid' },
        mkField('覆盖 MTU', mkIn(d.mtu, d.proto === 'pppoe' ? '默认 1492' : '默认 1500', dis, (v) => { d.mtu = v.trim(); }, { type: 'number', min: '576', max: '9000' }), '576–9000，留空删除'),
        mkField('使用网关跃点 (Metric)', mkIn(d.metric, '默认 0', dis, (v) => { d.metric = v.trim(); }, { type: 'number', min: '0', max: '65535' }), '留空删除自定义跃点'),
        mkField('自定义 MAC 地址', mkIn(d.macaddr, '留空用出厂 MAC', dis, (v) => { d.macaddr = v.trim().toUpperCase(); }), 'AA:BB:CC:11:22:33'),
        mkField('自定义 DNS 服务器', mkIn(d.dns, '空格分隔，如 223.5.5.5 119.29.29.29', dis, (v) => { d.dns = v; }), '留空清除自定义 DNS')));
      bodyHost.appendChild(mkSw('使用对端通告的 DNS', '关闭后仅使用上方自定义 DNS', d.peerdns, (v) => { d.peerdns = v; }, dis));
      bodyHost.appendChild(mkSw('停用此接口', '勾选后接口保持关闭状态', d.disabled, (v) => { d.disabled = v; }, dis));
    } else {
      bodyHost.appendChild(renderAlert('info', '防火墙区域归属', '加入防火墙区域后自动继承对应入站/出站/转发策略。'));
      bodyHost.appendChild(mkZonePicker(d.zone, (z) => { d.zone = z; }, dis));
    }
  };
  drawTabs(); drawBody();

  ctx.store.openModal(`编辑接口 · ${iface.name.toUpperCase()}`, h('div', { class: 'stack', style: { gap: '14px' } }, tabBar, errHost, bodyHost),
    mkActionFoot(ctx, {
      label: '保存并应用', busyLabel: '保存中…', dis, errHost, errTitle: '保存接口失败',
      run: async () => {
        const ve = validateDraft(d, []);
        if (ve) { errHost.appendChild(renderAlert('warn', '参数校验未通过', ve)); return false; }
        await ctx.api.post('/api/v2/wan/interfaces', buildPayload('save', d));
        ctx.store.closeModal(); ctx.store.toast(`接口 ${d.name.toUpperCase()} 配置已保存并应用`, 'ok'); await onReload();
      },
    }));
}

function openCreateModal(ctx, data, devices, onReload) {
  const dis = ctx.api.isReplayMode(), d = mkDraft(null, true);
  const existing = (data.interfaces || []).map((i) => String(i.name || '').toLowerCase());
  const errHost = h('div', null), pBox = h('div', null);
  const drawP = () => { clearEl(pBox); pBox.appendChild(renderProtoFields(d, dis)); };
  drawP();
  const root = h('div', { class: 'stack', style: { gap: '14px' } }, errHost,
    h('div', { class: 'form-grid' },
      mkField('新接口名称', mkIn('', '如 wan2、iptv、guest', dis, (v) => { d.name = v.trim(); }), '英文/数字/下划线'),
      mkField('接口协议', mkSel(PROTOS, d.proto, dis, (v) => { d.proto = v; drawP(); })),
      mkField('绑定设备', mkDevicePicker(devOptionsOf(devices, data.interfaces, ''), d.device, (v) => { d.device = v; }, dis)),
      mkField('分配防火墙区域', mkSel(ZONES.map((z) => [z.id, z.title]), d.zone, dis, (v) => { d.zone = v; }))),
    pBox, mkSw('开机自动运行', '创建后自动拉起并随系统启动', d.auto, (v) => { d.auto = v; }, dis));
  ctx.store.openModal('添加新接口', root, mkActionFoot(ctx, {
    label: '创建接口', busyLabel: '创建中…', cls: 'btn', style: { background: 'var(--green)', borderColor: 'var(--green)', color: '#fff', fontWeight: '600' },
    dis, errHost, errTitle: '创建接口失败',
    run: async () => {
      const ve = validateDraft(d, existing);
      if (ve) { errHost.appendChild(renderAlert('warn', '无法创建接口', ve)); return false; }
      await ctx.api.post('/api/v2/wan/interfaces', buildPayload('create', d));
      ctx.store.closeModal(); ctx.store.toast(`新接口 ${d.name.toUpperCase()} 已创建`, 'ok'); await onReload();
    },
  }));
}

function openDeleteModal(ctx, iface, onReload) {
  const dis = ctx.api.isReplayMode(), crit = iface.name === 'lan' || iface.name === 'wan', errHost = h('div', null);
  ctx.store.openModal(`删除接口 · ${iface.name.toUpperCase()}`, h('div', { class: 'stack', style: { gap: '12px' } }, errHost,
    renderAlert('danger', `确认删除接口 “${iface.name.toUpperCase()}”？`, crit ? '该接口为核心接口，删除可能导致断网或失联。' : '删除后将移除配置并重载网络服务。'),
    h('dl', { class: 'kv-list' }, h('dt', null, '接口名'), h('dd', { class: 'mono' }, iface.name), h('dt', null, '协议'), h('dd', null, PROTO_LBL[iface.proto] || iface.proto || '无'), h('dt', null, '设备'), h('dd', { class: 'mono' }, iface.config_device || iface.device || '--'))),
    mkActionFoot(ctx, {
      label: '确认删除', busyLabel: '删除中…', cls: 'btn btn-danger', dis, errHost, errTitle: '删除接口失败',
      run: async () => {
        await ctx.api.post('/api/v2/wan/interfaces', { action: 'delete', name: iface.name });
        ctx.store.closeModal(); ctx.store.toast(`接口 ${iface.name.toUpperCase()} 已删除`, 'ok'); await onReload();
      },
    }));
}

function openConfigDeviceModal(ctx, dev, allDevices, onReload) {
  const dis = ctx.api.isReplayMode(), isBr = dev.type === 'bridge' || dev.name.startsWith('br-');
  const selPorts = new Set(dev.ports || []);
  const cands = [...new Set([...allDevices.filter((x) => x.type !== 'bridge' && !x.name.startsWith('br-') && !x.name.startsWith('pppoe-')).map((x) => x.name), ...allDevices.flatMap((x) => x.ports || []), ...FALLBACK_PORTS, ...selPorts])];
  const d = { mtu: dev.mtu != null ? String(dev.mtu) : '', macaddr: dev.macaddr || '', igmp_snooping: Boolean(dev.igmp_snooping), bridge_empty: Boolean(dev.bridge_empty), vlan_filtering: Boolean(dev.vlan_filtering), ipv6: dev.ipv6 !== false, extra: '' };
  const errHost = h('div', null), root = h('div', { class: 'stack', style: { gap: '14px' } }, errHost);
  if (isBr) {
    root.appendChild(mkField('网桥成员端口', h('div', { style: S_GRID(108, '8px') }, ...cands.map((p) => {
      const cb = h('input', { type: 'checkbox', checked: selPorts.has(p), disabled: dis, onChange: () => (cb.checked ? selPorts.add(p) : selPorts.delete(p)) });
      return h('label', { style: { display: 'flex', alignItems: 'center', gap: '8px', padding: '8px 10px', borderRadius: '10px', border: '1px solid var(--border)', background: 'var(--soft)', fontSize: '13px', fontWeight: '600' } }, cb, h('span', { class: 'mono' }, p));
    })), '勾选加入此网桥的端口'));
    root.appendChild(mkField('附加成员端口', mkIn('', '可选，空格分隔如 eth1.10', dis, (v) => { d.extra = v; })));
  }
  root.appendChild(h('div', { class: 'form-grid' },
    mkField('MTU', mkIn(d.mtu, '默认 1500', dis, (v) => { d.mtu = v.trim(); }, { type: 'number', min: '576', max: '9000' }), '576–9000'),
    mkField('自定义 MAC', mkIn(d.macaddr, dev.mac ? `当前 ${dev.mac}` : '留空用出厂 MAC', dis, (v) => { d.macaddr = v.trim().toUpperCase(); }))));
  if (isBr) {
    root.appendChild(mkSw('启用 IGMP 组播监听', '优化 IPTV 与组播流转发', d.igmp_snooping, (v) => { d.igmp_snooping = v; }, dis));
    root.appendChild(mkSw('启用网桥 VLAN 过滤', '开启 802.1Q VLAN 过滤', d.vlan_filtering, (v) => { d.vlan_filtering = v; }, dis));
    root.appendChild(mkSw('允许空网桥启动', '无成员口时仍保持在线', d.bridge_empty, (v) => { d.bridge_empty = v; }, dis));
  }
  root.appendChild(mkSw('启用 IPv6', '在此设备上启用 IPv6', d.ipv6, (v) => { d.ipv6 = v; }, dis));
  ctx.store.openModal(`配置设备 · ${dev.name}`, root, mkActionFoot(ctx, {
    label: '保存设备配置', busyLabel: '保存中…', dis, errHost, errTitle: '保存设备失败',
    run: async () => {
      if (d.mtu !== '' && !inRange(d.mtu, 576, 9000)) { errHost.appendChild(renderAlert('warn', '参数无效', 'MTU 须为 576–9000 整数')); return false; }
      if (d.macaddr && !MAC_RE.test(d.macaddr)) { errHost.appendChild(renderAlert('warn', '参数无效', 'MAC 格式应为 AA:BB:CC:11:22:33')); return false; }
      const payload = { action: 'save_device', name: dev.name, type: devTypeNorm(dev.type, dev.name, isBr), macaddr: d.macaddr, ipv6: Boolean(d.ipv6) };
      if (dev.section) payload.section = dev.section;
      if (d.mtu !== '') payload.mtu = Number(d.mtu);
      if (isBr) Object.assign(payload, { ports: [...new Set([...selPorts, ...parseList(d.extra)])], igmp_snooping: Boolean(d.igmp_snooping), bridge_empty: Boolean(d.bridge_empty), vlan_filtering: Boolean(d.vlan_filtering) });
      await ctx.api.post('/api/v2/wan/interfaces', payload);
      ctx.store.closeModal(); ctx.store.toast(`设备 ${dev.name} 配置已保存`, 'ok'); await onReload();
    },
  }));
}

function renderPortStrip(ports, devMap) {
  return h('div', { class: 'iface-port-strip', style: { justifyContent: 'flex-start', gap: '6px', marginBottom: '0' } }, ...ports.map((p) => {
    const pd = devMap.get(p), up = pd ? (pd.carrier === true || String(pd.operstate || '').toLowerCase() === 'up') : false;
    return h('span', { class: `iface-mini-port ${up ? 'up' : ''}`.trim(), style: { fontSize: '12px', padding: '3px 8px', borderRadius: '7px' }, title: p }, fmtPort(p));
  }));
}

function renderInterfaceCard(ctx, iface, data, devices, devMap, onReload) {
  const dis = ctx.api.isReplayMode(), up = isUp(iface);
  const disabledFlag = iface.disabled === true || iface.disabled === '1', pendingFlag = iface.pending === true || iface.pending === '1';
  const errs = parseErrors(iface.errors), z = inferZone(iface), zm = zoneMeta(z);
  const protoLow = String(iface.proto || '').toLowerCase(), isPppoe = protoLow === 'pppoe';
  const bp = parseList(iface.bridge_ports).length ? parseList(iface.bridge_ports) : (devMap.get(iface.config_device || iface.device)?.ports || []);
  const devLbl = iface.device || iface.config_device || iface.name;
  const cfgLbl = iface.config_device && iface.config_device !== devLbl ? iface.config_device : '';

  const stText = disabledFlag ? '已停用' : up ? '已连接' : errs.length ? (isPppoe ? '拨号异常' : '连接异常') : pendingFlag ? (isPppoe ? '拨号中…' : '连接中…') : '未连接';
  const stTone = disabledFlag ? 'warn' : up ? 'ok' : errs.length ? 'danger' : pendingFlag ? 'info' : 'muted';
  const upPill = iface.uptime != null && Number(iface.uptime) > 0 ? `运行 ${fmtDuration(iface.uptime)}` : up ? '运行中' : pendingFlag ? (isPppoe ? '正在拨号' : '启动中') : '未启动';

  let busy = false, cardEl = null;
  const priAct = isPppoe ? 'redial' : 'restart';
  const restartBtn = h('button', { type: 'button', class: 'btn btn-sm', disabled: dis }, isPppoe ? '重拨' : '重启');
  const togAct = up && !disabledFlag ? 'stop' : 'start';
  const toggleBtn = h('button', { type: 'button', class: 'btn btn-sm', disabled: dis }, togAct === 'stop' ? '停止' : '启动');

  async function pollAfter(act, prevIp, prevUp) {
    let last = null;
    for (const ms of [1200, 2000, 2400, 3000]) {
      await new Promise((r) => setTimeout(r, ms));
      if (cardEl && cardEl.isConnected === false) return;
      try { last = await ctx.api.get('/api/v2/wan/interfaces'); } catch { continue; }
      const cur = (last?.interfaces || []).find((x) => x?.name === iface.name);
      if (!cur) continue;
      const cUp = isUp(cur), cErr = parseErrors(cur.errors);
      if (cErr.length && !cUp) { ctx.store.toast(`接口 ${iface.name.toUpperCase()} ${act === 'redial' ? '拨号' : '连接'}异常：${cErr[0].text}`, 'danger'); await onReload(last); return; }
      if (cUp && ((cur.ipaddr && cur.ipaddr !== prevIp) || (cur.uptime != null && prevUp > 0 && Number(cur.uptime) < prevUp) || (!up && cUp))) {
        ctx.store.toast(`接口 ${iface.name.toUpperCase()} ${act === 'redial' ? '重拨成功' : '重启成功'}${cur.ipaddr ? ` · IP ${cur.ipaddr}` : ''}`, 'ok');
        await onReload(last); return;
      }
    }
    const cur = (last?.interfaces || []).find((x) => x?.name === iface.name);
    ctx.store.toast(cur?.pending && !isUp(cur) ? `接口 ${iface.name.toUpperCase()} 仍在拨号协商中，可查看「拨号日志」` : `接口 ${iface.name.toUpperCase()} 状态已刷新`, 'info');
    await onReload(last);
  }

  async function runAct(act) {
    if (busy || dis) return;
    busy = true;
    const isPri = act === 'redial' || act === 'restart', btn = isPri ? restartBtn : toggleBtn, old = btn.textContent;
    restartBtn.disabled = toggleBtn.disabled = true;
    btn.textContent = act === 'redial' ? '重拨中…' : act === 'restart' ? '重启中…' : act === 'stop' ? '停止中…' : '启动中…';
    try {
      const res = await ctx.api.post('/api/v2/wan/interfaces', { action: act, name: iface.name });
      if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '控制面返回失败');
      if (isPri && res?.applied_live !== false && cardEl?.isConnected === true) {
        ctx.store.toast(res?.message || `接口 ${iface.name.toUpperCase()} 已发起${act === 'redial' ? '重拨' : '重启'}，正在等待恢复…`, 'info');
        await pollAfter(act, iface.ipaddr || '', Number(iface.uptime || 0));
        return;
      }
      ctx.store.toast(res?.message || `接口 ${iface.name.toUpperCase()} ${act === 'redial' ? '已发起重拨' : act === 'restart' ? '已重启' : act === 'stop' ? '已停止' : '已启动'}`, 'ok');
      await onReload();
    } catch (err) {
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
      btn.textContent = old; restartBtn.disabled = toggleBtn.disabled = dis; busy = false;
    }
  }

  restartBtn.addEventListener('click', () => runAct(priAct));
  toggleBtn.addEventListener('click', () => {
    if (togAct === 'stop' && iface.name === 'lan') {
      ctx.store.openModal('高风险操作确认', renderAlert('warn', `确认停止核心接口 “${iface.name.toUpperCase()}”？`, '停止局域网主接口可能导致管理连接立即中断。'),
        h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
          h('button', { type: 'button', class: 'btn btn-danger', onClick: async () => { ctx.store.closeModal(); await runAct('stop'); } }, '确认停止')));
      return;
    }
    runAct(togAct);
  });

  const subPanel = (t, tag, ...ch) => h('div', { style: { background: 'var(--soft)', border: '1px solid var(--line)', borderRadius: '12px', padding: '13px 15px', ...S_COL('10px') } },
    h('div', { class: 'spread', style: { gap: '8px' } }, h('span', { style: { ...S_MUTED12, fontWeight: '650' } }, t), tag || null), ...ch);
  const kv = (l, v) => h('div', { style: S_COL('3px') }, h('span', { style: S_MUTED12 }, l), v);
  const pdBadge = (txt) => h('span', { class: 'mono', style: { display: 'inline-block', alignSelf: 'flex-start', padding: '4px 10px', borderRadius: '8px', background: 'var(--hl)', border: '1px solid var(--hl-border)', color: 'var(--blue)', fontSize: '13px', fontWeight: '650', overflowWrap: 'anywhere' } }, txt);

  const isV6 = protoLow === 'dhcpv6' || (String(iface.name || '').toLowerCase().includes('6') && !['static', 'dhcp', 'pppoe'].includes(protoLow));
  const v4 = fmtIpv4(iface.ipaddr, iface.netmask), v6 = fmtList(iface.ipv6addr), pd = fmtList(iface.ipv6_pd), addrItems = [];
  if (isV6) {
    addrItems.push(kv('IPv6 地址', h('div', { class: 'mono', style: { fontSize: '14px', fontWeight: '700', color: v6 ? 'var(--ink)' : 'var(--muted)', overflowWrap: 'anywhere' } }, v6 || '尚未获取 IPv6 地址')));
    addrItems.push(kv('IPv6-PD 前缀委派', pd ? pdBadge(pd) : h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, '等待上游分配')));
    if (iface.gateway && String(iface.gateway).includes(':')) addrItems.push(kv('IPv6 网关', h('div', { class: 'mono', style: S_MONO13 }, iface.gateway)));
  } else {
    addrItems.push(kv('IPv4 地址', h('div', { class: 'row', style: { gap: '10px', alignItems: 'baseline' } },
      h('strong', { class: 'mono', style: { fontSize: '15px', fontWeight: '700', color: v4 ? 'var(--ink)' : 'var(--muted)' } }, v4 || '--'),
      iface.gateway ? h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '网关 ', h('span', { class: 'mono', style: { color: 'var(--ink-2)', fontWeight: '600' } }, iface.gateway)) : null)));
    if (v6) addrItems.push(kv('IPv6 地址', h('div', { class: 'mono', style: S_MONO13 }, v6)));
    if (pd) addrItems.push(kv('IPv6-PD 前缀委派', pdBadge(pd)));
  }

  const linkItems = [
    kv('物理 / 逻辑设备', h('div', { class: 'row', style: { gap: '8px', alignItems: 'baseline' } }, h('strong', { class: 'mono', style: { fontSize: '14px' } }, devLbl), cfgLbl ? h('span', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--muted)' } }, `· 底层 ${cfgLbl}`) : null)),
    h('div', { style: S_GRID(145, '10px') },
      kv('MAC 地址', h('div', { class: 'mono', style: S_MONO13 }, iface.mac ? String(iface.mac).toUpperCase() : '--')),
      kv('MTU / 跃点', h('div', { class: 'mono', style: S_MONO13 }, iface.mtu ? String(iface.mtu) : '--', iface.metric != null ? h('span', { style: { color: 'var(--muted)', fontWeight: '500', marginLeft: '6px' } }, `· 跃点 ${iface.metric}`) : null))),
  ];
  if (bp.length) linkItems.push(kv(`网桥成员端口 (${bp.length})`, renderPortStrip(bp, devMap)));

  const trafficTile = (dir, arrow, col, bytes, pkts) => h('div', { style: { background: 'var(--paper)', border: '1px solid var(--line)', borderRadius: '10px', padding: '11px 13px', ...S_COL('4px') } },
    h('div', { style: { fontSize: '12.5px', fontWeight: '620', color: col } }, `${arrow} ${dir}`),
    h('div', { class: 'mono', style: { fontSize: '18px', fontWeight: '700', lineHeight: '1.25' } }, fmtBytes(bytes)),
    h('div', { class: 'mono', style: S_MUTED12 }, fmtPkts(pkts)));

  const errBanner = errs.length
    ? renderAlert('danger', isPppoe ? 'PPPoE 拨号报告异常' : '接口状态异常', errs.map((e) => e.text).join(' · '))
    : pendingFlag && !up ? renderAlert('info', isPppoe ? '正在进行 PPPoE 拨号协商…' : '接口正在启动连接…', '可点击「拨号日志」查看最新协商过程。') : null;

  cardEl = h('section', {
    class: 'iface-card',
    style: { borderRadius: '16px', border: '1px solid var(--border)', borderLeft: `4px solid ${zm.color}`, background: 'var(--paper)', boxShadow: 'var(--shadow)', padding: '16px 18px', ...S_COL('14px'), maxWidth: '100%', overflow: 'hidden' },
  },
  h('div', { class: 'spread', style: { paddingBottom: '12px', borderBottom: '1px solid var(--line)', gap: '12px' } },
    h('div', { class: 'row', style: { gap: '10px', minWidth: '0' } },
      h('span', { class: `iface-badge-head ${zm.cls}`.trim(), style: { borderRadius: '8px', padding: '4px 10px', fontSize: '12px' } }, z ? z.toUpperCase() : '未指定'),
      h('strong', { style: { fontSize: '17px', fontWeight: '700' } }, iface.name.toUpperCase()),
      h('span', { style: { fontSize: '14px', color: 'var(--ink-2)' } }, `· ${PROTO_LBL[iface.proto] || iface.proto || '不配置协议'}`),
      iface.proto ? h('span', { class: 'mono', style: S_MUTED12 }, `(${iface.proto})`) : null,
      renderBadge(stTone, `● ${stText}`),
      h('span', { class: 'mono', style: { padding: '3px 10px', borderRadius: '999px', background: 'var(--soft)', border: '1px solid var(--line)', fontSize: '12.5px', color: 'var(--ink-2)' } }, upPill)),
    h('div', { class: 'iface-actions', style: { flexWrap: 'wrap', maxWidth: '100%' } },
      restartBtn, toggleBtn,
      isPppoe ? h('button', { type: 'button', class: 'btn btn-sm', onClick: () => openDialLogModal(ctx, iface.name) }, '拨号日志') : null,
      h('button', { type: 'button', class: 'btn btn-sm btn-primary', disabled: dis, onClick: () => openEditModal(ctx, iface, data, devices, onReload) }, '编辑'),
      h('button', { type: 'button', class: 'btn btn-sm btn-danger', disabled: dis, onClick: () => openDeleteModal(ctx, iface, onReload) }, '删除'))),
  errBanner,
  h('div', { class: 'iface-card-grid iface-grid-3', style: { ...S_GRID(240, '16px'), alignItems: 'stretch' } },
    subPanel('地址与路由', renderBadge(zm.tone, z ? `${z.toUpperCase()} 区域` : '未指定区域'), ...addrItems),
    subPanel('链路与硬件', bp.length ? renderBadge('info', '网桥模式') : null, ...linkItems),
    subPanel('收发流量统计', null, h('div', { style: { ...S_GRID(124, '10px'), flex: '1' } },
      trafficTile('接收', '↓', 'var(--blue)', iface.rx_bytes, iface.rx_packets),
      trafficTile('发送', '↑', 'var(--green)', iface.tx_bytes, iface.tx_packets)))));
  return cardEl;
}

function renderDevicesPanel(ctx, devices, onReload) {
  const dis = ctx.api.isReplayMode(), devMap = new Map(devices.map((d) => [d.name, d]));
  return renderCard(
    h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, '网络设备与网桥', renderBadge('info', `共 ${devices.length} 台设备`)), h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, '管理网桥成员端口、VLAN 过滤、IGMP 监听与底层 MTU / MAC')),
    renderDataTable([
      {
        key: 'name', label: '设备名称',
        render: (d) => {
          const br = d.type === 'bridge' || d.name.startsWith('br-');
          return h('div', { class: 'stack', style: { gap: '4px' } },
            h('div', { class: 'row', style: { gap: '8px' } }, h('strong', { class: 'mono', style: { fontSize: '14px' } }, d.name), br && d.igmp_snooping ? renderBadge('info', 'IGMP 监听') : null, br && d.vlan_filtering ? renderBadge('warn', 'VLAN 过滤') : null),
            br && d.ports.length ? renderPortStrip(d.ports, devMap) : null);
        },
      },
      { key: 'type', label: '设备类型', render: (d) => { const m = devTypeMeta(d.type, d.name); return renderBadge(m.tone, m.label); } },
      { key: 'mac', label: 'MAC 地址', mono: true, render: (d) => (d.mac ? String(d.mac).toUpperCase() : '--') },
      { key: 'mtu', label: 'MTU', mono: true, render: (d) => (d.mtu != null ? String(d.mtu) : '--') },
      {
        key: 'operstate', label: '链路与速率',
        render: (d) => {
          const st = String(d.operstate || '').toLowerCase(), u = d.carrier === true || st === 'up', dn = d.carrier === false || st === 'down';
          return h('div', { class: 'row', style: { gap: '8px' } }, renderBadge(u ? 'ok' : 'muted', u ? '已连接' : dn ? '未连接' : '未采集'), d.speed ? h('span', { class: 'mono', style: { fontSize: '12.5px', fontWeight: '600' } }, String(d.speed)) : null);
        },
      },
      {
        key: 'rx_bytes', label: '收发流量', mono: true,
        render: (d) => (d.rx_bytes == null && d.tx_bytes == null ? '--' : h('span', { style: { fontSize: '13px' } }, h('span', { style: { color: 'var(--blue)', fontWeight: '600' } }, `↓ ${fmtBytes(d.rx_bytes)}`), ' / ', h('span', { style: { color: 'var(--green)', fontWeight: '600' } }, `↑ ${fmtBytes(d.tx_bytes)}`))),
      },
      { key: 'actions', label: '操作', align: 'right', render: (d) => h('button', { type: 'button', class: 'btn btn-sm btn-primary', disabled: dis, onClick: () => openConfigDeviceModal(ctx, d, devices, onReload) }, '配置…') },
    ], devices, '未检测到可配置的网络设备'));
}

function renderGlobalsPanel(ctx, data, onReload) {
  const dis = ctx.api.isReplayMode(), g = data.globals || {};
  const d = {
    ula_prefix: g.ula_prefix || '',
    packet_steering: String(g.packet_steering === true ? '1' : g.packet_steering === false ? '0' : (g.packet_steering ?? '0')),
    steering_flows: g.steering_flows != null ? String(g.steering_flows) : '',
    dhcp_default_duid: g.dhcp_default_duid || '',
  };
  const errHost = h('div', null);
  const ulaIn = mkIn(d.ula_prefix, '如 fd00:1234:5678::/48（留空禁用）', dis, (v) => { d.ula_prefix = v.trim(); }, { style: { flex: '1', minWidth: '0' } });
  const saveBtn = h('button', {
    type: 'button', class: 'btn btn-primary', disabled: dis,
    onClick: async () => {
      clearEl(errHost);
      if (d.ula_prefix && !d.ula_prefix.includes(':')) { errHost.appendChild(renderAlert('warn', 'ULA 前缀无效', '请输入合法 IPv6 前缀')); return; }
      if (d.steering_flows !== '' && !inRange(d.steering_flows, 0, 65536)) { errHost.appendChild(renderAlert('warn', '参数无效', '引导流表容量须为 0–65536 整数')); return; }
      const p = { action: 'save_globals', ula_prefix: d.ula_prefix, packet_steering: d.packet_steering, dhcp_default_duid: d.dhcp_default_duid };
      if (d.steering_flows !== '') p.steering_flows = Number(d.steering_flows);
      saveBtn.disabled = true; saveBtn.textContent = '保存中…';
      try { await ctx.api.post('/api/v2/wan/interfaces', p); ctx.store.toast('全局网络选项已保存并应用', 'ok'); await onReload(); }
      catch (err) { errHost.appendChild(renderErrorBox('保存全局网络选项失败', err)); saveBtn.disabled = dis; saveBtn.textContent = '保存全局网络选项'; }
    },
  }, '保存全局网络选项');

  return renderCard(
    h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, '全局网络选项'), renderBadge('info', 'network.globals')),
    h('div', { class: 'stack', style: { gap: '16px' } }, errHost,
      h('div', { class: 'grid-2', style: { gap: '18px 24px', alignItems: 'start' } },
        mkField('IPv6 ULA 前缀', h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '8px' } }, ulaIn, h('button', { type: 'button', class: 'btn btn-sm', style: { flex: 'none' }, disabled: dis, onClick: () => { d.ula_prefix = genUla(); ulaIn.value = d.ula_prefix; } }, '随机生成')), '局域网固定内网 IPv6 前缀'),
        mkField('数据包引导 (Packet Steering)', mkSel([['0', '禁用 (0)'], ['1', '启用 - 默认多核均衡 (1)'], ['2', '启用 - 全核心引导 (2)']], d.packet_steering, dis, (v) => { d.packet_steering = v; }), '将软件转发分发至多核 CPU'),
        mkField('引导流表条目数', mkIn(d.steering_flows, '留空或 0 表示自动（推荐 128）', dis, (v) => { d.steering_flows = v.trim(); }, { type: 'number', min: '0', max: '65536' })),
        mkField('DHCPv6 默认 DUID', mkIn(d.dhcp_default_duid, '可选，留空由系统生成', dis, (v) => { d.dhcp_default_duid = v.trim(); }))),
      renderAlert('info', '生效说明', '保存后自动写入网络配置并重载网络服务。')),
    h('div', { class: 'spread' }, h('span', null, dis ? '只读回放不可保存' : '更改将同步生效于内核网络栈'), saveBtn));
}

function inferWanModeFallback(data) {
  const list = data?.interfaces || [];
  const wb = list.find((i) => i?.name === 'wan_bridge' && i.disabled !== true && i.disabled !== '1');
  const wan = list.find((i) => i?.name === 'wan'), lan = list.find((i) => i?.name === 'lan');
  const dev = wan?.config_device || wan?.device || 'pon', dot = dev.lastIndexOf('.');
  const vid = dot > 0 && /^\d+$/.test(dev.slice(dot + 1)) ? Number(dev.slice(dot + 1)) : 0;
  return {
    mode: wb ? 'bridge' : 'router', wan_proto: wan?.proto || 'pppoe', wan_device: dev,
    wan_base_device: vid > 0 ? dev.slice(0, dot) : dev, wan_vlan: vid,
    wan_username: wan?.username || '', has_wan_password: Boolean(wan?.has_password),
    bridge_port: wb?.ferro_bridge_port || 'lan1', bridge_vlan_mode: wb?.ferro_bridge_vlan_mode || 'untag',
    available_ports: BRIDGE_PORTS, lan_ip: lan?.ipaddr || '192.168.10.1',
  };
}

function openWanModeModal(ctx, targetMode, wm, onReload) {
  const dis = ctx.api.isReplayMode(), toBr = targetMode === 'bridge';
  const ports = Array.isArray(wm.available_ports) && wm.available_ports.length ? wm.available_ports : BRIDGE_PORTS;
  let bPort = ports.includes(wm.bridge_port) ? wm.bridge_port : ports[0];
  let bVlan = wm.bridge_vlan_mode === 'passthrough' ? 'passthrough' : 'untag';
  const lanIp = wm.lan_ip || '192.168.10.1', errHost = h('div', null);
  const body = h('div', { class: 'stack', style: { gap: '12px' } }, errHost);

  if (toBr) {
    body.appendChild(renderAlert('info', '安全桥接说明（保留原账号与后台管理）',
      `原宽带账号、密码与 VLAN 完整保留（仅暂停拨号，随时可一键切回）；其余网口与 Wi-Fi 仍保留 ${lanIp} 管理后台，绝不失联。`));
    body.appendChild(mkField('桥接出口（接下级主路由 WAN 口）', mkSel(ports.map((p) => [p, portLabel(p)]), bPort, dis, (v) => { bPort = v; })));
    const vWrap = h('div', { class: 'stack', style: { gap: '8px' } });
    const drawV = () => {
      clearEl(vWrap);
      for (const [id, title, desc] of BRIDGE_VLANS) vWrap.appendChild(mkChoiceCard(bVlan === id, dis, () => { bVlan = id; drawV(); }, null, title, desc, '已选'));
    };
    drawV();
    body.appendChild(mkField('VLAN 处理方式', vWrap));
  } else {
    body.appendChild(renderAlert('info', '一键恢复路由拨号模式', `将关闭桥接、把 ${portShort(wm.bridge_port || 'lan1')} 归还内网网桥 (br-lan) 并恢复光猫拨号。`));
    body.appendChild(h('dl', { class: 'kv-list' },
      h('dt', null, '保留拨号协议'), h('dd', null, PROTO_LBL[wm.wan_proto] || wm.wan_proto || 'PPPoE 拨号'),
      h('dt', null, '保留宽带账号'), h('dd', { class: 'mono' }, wm.wan_username || '未填写'),
      h('dt', null, '宽带密码状态'), h('dd', null, wm.has_wan_password ? '已安全保留原密码' : '未设置'),
      h('dt', null, '上联设备与 VLAN'), h('dd', { class: 'mono' }, `${wm.wan_device || 'pon'}${Number(wm.wan_vlan) > 0 ? ` (VLAN ${wm.wan_vlan})` : ''}`),
      h('dt', null, '归还桥接网口'), h('dd', { class: 'mono' }, `${portShort(wm.bridge_port || 'lan1')} → br-lan`)));
  }

  ctx.store.openModal(toBr ? '切换为光猫桥接模式' : '切回路由拨号模式', body, mkActionFoot(ctx, {
    label: toBr ? '确认切换为桥接模式' : '确认切回路由拨号', busyLabel: '切换中…', dis, errHost, errTitle: '切换工作模式失败',
    run: async () => {
      const res = await ctx.api.post('/api/v2/wan/mode', toBr ? { mode: 'bridge', bridge_port: bPort, bridge_vlan_mode: bVlan } : { mode: 'router' });
      if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '模式切换失败');
      ctx.store.closeModal();
      ctx.store.toast(toBr ? `已切换为光猫桥接模式（${portShort(bPort)}）` : '已切回路由拨号模式并恢复宽带拨号', 'ok');
      await onReload();
    },
  }));
}

function renderWanModeCard(ctx, wm, onReload) {
  const dis = ctx.api.isReplayMode(), isBr = wm.mode === 'bridge', lanIp = wm.lan_ip || '192.168.10.1';
  const upDev = isBr ? (wm.bridge_upstream || (wm.bridge_vlan_mode === 'passthrough' ? (wm.wan_base_device || 'pon') : (wm.wan_device || 'pon'))) : (wm.wan_device || 'pon');
  const summary = isBr
    ? `当前：光猫桥接模式 (${upDev} ↔ ${portShort(wm.bridge_port || 'lan1')}) · 其余网口与 Wi-Fi 保留 ${lanIp} 管理后台`
    : `当前：路由拨号模式 (${wm.wan_device || 'pon'}${wm.wan_username ? ` · 账号 ${wm.wan_username}` : ''})`;
  const seg = (act) => ({ padding: '7px 14px', borderRadius: '9px', border: '0', fontSize: '13px', fontWeight: act ? '650' : '540', background: act ? 'var(--paper)' : 'transparent', color: act ? 'var(--blue)' : 'var(--ink-2)', boxShadow: act ? 'var(--shadow)' : 'none' });

  return h('section', { class: 'card wan-mode-card', style: { padding: '16px 20px', ...S_COL('10px'), maxWidth: '100%', overflow: 'hidden' } },
    h('div', { class: 'spread', style: { gap: '12px' } },
      h('div', { style: S_COL('5px') },
        h('div', { class: 'row', style: { gap: '8px' } },
          h('strong', { style: { fontSize: '15.5px', fontWeight: '680' } }, '上网工作模式'),
          renderBadge(isBr ? 'info' : 'ok', isBr ? '光猫桥接' : '路由拨号'),
          isBr ? renderBadge('muted', wm.bridge_vlan_mode === 'passthrough' ? '全 VLAN 透传' : '光猫解 VLAN') : null),
        h('div', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--ink-2)', lineHeight: '1.5', overflowWrap: 'anywhere' } }, summary)),
      h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap', maxWidth: '100%' } },
        h('div', { role: 'group', 'aria-label': '上网工作模式切换', style: { display: 'inline-flex', flexWrap: 'wrap', gap: '4px', padding: '4px', borderRadius: '12px', background: 'var(--soft)', border: '1px solid var(--border)', maxWidth: '100%' } },
          h('button', { type: 'button', style: seg(!isBr), disabled: dis && isBr, onClick: () => { if (isBr && !dis) openWanModeModal(ctx, 'router', wm, onReload); } }, '路由拨号模式 (PPPoE)'),
          h('button', { type: 'button', style: seg(isBr), disabled: dis && !isBr, onClick: () => { if (!isBr && !dis) openWanModeModal(ctx, 'bridge', wm, onReload); } }, '光猫桥接模式 (Bridge)')),
        isBr ? h('button', { type: 'button', class: 'btn btn-sm', disabled: dis, onClick: () => openWanModeModal(ctx, 'bridge', wm, onReload) }, '调整桥接口') : null)));
}

export async function renderInterfacesTab(ctx) {
  const wrap = h('div', { class: 'stack' }), dis = ctx.api.isReplayMode();
  let data = null, wanMode = null;

  async function loadAndRender(prefetched = null) {
    clearEl(wrap);
    if (prefetched) {
      data = prefetched;
      if (!wanMode) wanMode = inferWanModeFallback(data);
    } else {
      const [ifRes, modeRes] = await Promise.allSettled([ctx.api.get('/api/v2/wan/interfaces'), ctx.api.get('/api/v2/wan/mode')]);
      if (ifRes.status === 'rejected') { wrap.appendChild(renderErrorBox('无法获取网络接口信息', ifRes.reason)); return; }
      data = ifRes.value;
      wanMode = modeRes.status === 'fulfilled' && modeRes.value?.mode ? modeRes.value : inferWanModeFallback(data);
    }
    const devices = normalizeDevices(data), devMap = new Map(devices.map((d) => [d.name, d]));
    const ifaces = (data.interfaces || []).filter((i) => i && i.name !== 'loopback');
    const upCnt = ifaces.filter(isUp).length;

    const tabBtns = SUB_TABS.map(([id, label]) => h('button', {
      type: 'button', role: 'tab', class: `scenario-pill ${activeSubTab === id ? 'active' : ''}`.trim(), 'aria-selected': activeSubTab === id ? 'true' : 'false',
      onClick: () => { if (activeSubTab !== id) { activeSubTab = id; drawBody(); } },
    }, label));

    const topBar = h('div', { class: 'spread' },
      h('div', { class: 'scenario-pills', role: 'tablist', 'aria-label': '网络接口视图切换' }, ...tabBtns),
      h('div', { class: 'row' },
        dis ? renderBadge('info', '只读回放') : null,
        renderBadge('muted', `接口 ${ifaces.length} · 设备 ${devices.length}`),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => openDialLogModal(ctx) }, '拨号日志'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadAndRender() }, '刷新')));

    const slot = h('div', { class: 'stack' });
    const drawBody = () => {
      SUB_TABS.forEach(([id], idx) => {
        const act = id === activeSubTab;
        tabBtns[idx].className = `scenario-pill ${act ? 'active' : ''}`.trim();
        tabBtns[idx].setAttribute('aria-selected', act ? 'true' : 'false');
      });
      clearEl(slot);
      if (activeSubTab === 'interfaces') {
        const listWrap = h('div', { class: 'stack', style: { gap: '14px' } },
          h('div', { class: 'spread', style: { padding: '2px 2px 0' } },
            h('div', { class: 'row', style: { gap: '10px' } },
              h('h3', { style: { fontSize: '16px', fontWeight: '680' } }, '逻辑接口总览'),
              renderBadge(upCnt > 0 ? 'ok' : 'muted', `${upCnt} / ${ifaces.length} 已连接`),
              h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, dis ? '只读回放已锁定写操作' : '修改将自动持久化并重载网络服务')),
            h('button', { type: 'button', class: 'btn', style: { background: 'var(--green)', borderColor: 'var(--green)', color: '#fff', fontWeight: '600' }, disabled: dis, onClick: () => openCreateModal(ctx, data, devices, loadAndRender) }, '+ 添加新接口…')));
        if (!ifaces.length) listWrap.appendChild(renderCard(null, h('div', { class: 'empty-box' }, '暂无网络接口，可点击右上角「+ 添加新接口…」创建。')));
        else for (const i of ifaces) listWrap.appendChild(renderInterfaceCard(ctx, i, data, devices, devMap, loadAndRender));
        slot.appendChild(listWrap);
      } else if (activeSubTab === 'devices') slot.appendChild(renderDevicesPanel(ctx, devices, loadAndRender));
      else slot.appendChild(renderGlobalsPanel(ctx, data, loadAndRender));
    };

    wrap.appendChild(renderWanModeCard(ctx, wanMode, () => loadAndRender()));
    wrap.appendChild(topBar);
    wrap.appendChild(slot);
    drawBody();
  }

  await loadAndRender();
  return wrap;
}
