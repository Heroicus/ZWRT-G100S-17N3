// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Network Interfaces, Devices & Global Options Console

import {
  h,
  fmtBytes,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
} from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const SUB_TABS = [
  { id: 'interfaces', label: '接口' },
  { id: 'devices', label: '设备' },
  { id: 'globals', label: '全局网络选项' },
];

const PROTO_OPTIONS = [
  { value: 'static', label: '静态地址 (Static)' },
  { value: 'dhcp', label: 'DHCP 客户端 (DHCP)' },
  { value: 'pppoe', label: 'PPPoE 拨号 (PPPoE)' },
  { value: 'dhcpv6', label: 'DHCPv6 客户端 (DHCPv6)' },
  { value: 'none', label: '不配置协议' },
];

const PROTO_LABELS = {
  static: '静态地址',
  dhcp: 'DHCP 客户端',
  pppoe: 'PPPoE 拨号',
  dhcpv6: 'DHCPv6 客户端',
  none: '不配置协议',
  wireguard: 'WireGuard 隧道',
  gre: 'GRE 隧道',
  vxlan: 'VXLAN 隧道',
};

const FIREWALL_ZONES = [
  {
    id: 'lan',
    title: 'LAN 局域网区域',
    badgeClass: 'zone-lan',
    desc: '允许局域网设备互访与访问路由器服务，并可经由 WAN 转发上网。',
  },
  {
    id: 'wan',
    title: 'WAN 广域网区域',
    badgeClass: 'zone-wan',
    desc: '启用入站默认拒绝与 NAT 地址伪装，适用于宽带拨号或上级光猫接口。',
  },
  {
    id: 'vpn',
    title: 'VPN / 专网区域',
    badgeClass: 'zone-vpn',
    desc: '适用于隧道或专用互联链路，按独立策略控制转发权限。',
  },
  {
    id: '',
    title: '未指定防火墙区域',
    badgeClass: '',
    desc: '不加入任何防火墙区域，适用于纯二层桥接或隔离通道。',
  },
];

const FALLBACK_PHYSICAL_PORTS = ['lan1', 'lan2', 'lan3', 'lan4', 'lan5', 'fttr0', 'pon'];

const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IFACE_NAME_RE = /^[a-zA-Z][a-zA-Z0-9_]{0,14}$/;

let activeSubTab = 'interfaces';

function parseListField(val) {
  if (Array.isArray(val)) {
    return val.map((item) => String(item || '').trim()).filter(Boolean);
  }
  if (typeof val === 'string') {
    return val
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

function netmaskToCidr(mask) {
  if (!mask || !IPV4_RE.test(mask)) return null;
  const parts = mask.split('.').map(Number);
  let bits = 0;
  let seenZero = false;
  for (const octet of parts) {
    for (let i = 7; i >= 0; i -= 1) {
      const bit = (octet >> i) & 1;
      if (bit === 1) {
        if (seenZero) return null;
        bits += 1;
      } else {
        seenZero = true;
      }
    }
  }
  return bits;
}

function formatIpv4(ip, netmask) {
  if (!ip) return '';
  if (String(ip).includes('/')) return String(ip);
  const cidr = netmaskToCidr(netmask);
  if (cidr !== null) return `${ip}/${cidr}`;
  return netmask ? `${ip} (${netmask})` : String(ip);
}

function formatAddrList(val) {
  if (!val) return '';
  if (Array.isArray(val)) return val.map((v) => String(v || '').trim()).filter(Boolean).join(', ');
  return String(val).trim();
}

function inferZone(iface) {
  const z = String(iface.zone || '').trim().toLowerCase();
  if (z === 'lan' || z === 'wan' || z === 'vpn') return z;
  const name = String(iface.name || '').toLowerCase();
  const proto = String(iface.proto || '').toLowerCase();
  if (name === 'lan' || name.startsWith('lan')) return 'lan';
  if (name === 'wan' || name.startsWith('wan') || proto === 'pppoe' || proto === 'dhcpv6') return 'wan';
  if (name.includes('vpn') || name.startsWith('wg') || proto === 'wireguard') return 'vpn';
  return '';
}

function zoneAccentColor(zone) {
  if (zone === 'lan') return '#10b981';
  if (zone === 'wan') return '#f43f5e';
  if (zone === 'vpn') return '#f59e0b';
  return '#64748b';
}

function fmtPacketBadge(n) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '暂无包计数';
  const num = Number(n);
  if (num < 0) return '暂无包计数';
  return `${num.toLocaleString('en-US')} 包`;
}

function zoneHeadClass(zone) {
  if (zone === 'lan') return 'zone-lan';
  if (zone === 'wan') return 'zone-wan';
  if (zone === 'vpn') return 'zone-vpn';
  return '';
}

function zoneLabel(zone) {
  if (zone === 'lan') return 'LAN 区域';
  if (zone === 'wan') return 'WAN 区域';
  if (zone === 'vpn') return 'VPN 区域';
  return '未指定区域';
}

function zoneBadgeTone(zone) {
  if (zone === 'lan') return 'ok';
  if (zone === 'wan') return 'danger';
  if (zone === 'vpn') return 'warn';
  return 'muted';
}

function isInterfaceUp(iface) {
  if (iface.disabled === true || iface.disabled === '1') return false;
  if (iface.up === true) return true;
  if (String(iface.operstate || '').toLowerCase() === 'up') return true;
  if (iface.carrier === true && (iface.ipaddr || iface.ipv6addr)) return true;
  return false;
}

function deviceTypeLabel(type, name) {
  const t = String(type || '').toLowerCase();
  const n = String(name || '').toLowerCase();
  if (t === 'bridge' || n.startsWith('br-')) return { label: '网桥设备', tone: 'info' };
  if (t === '8021q' || t === 'vlan' || n.includes('.')) return { label: 'VLAN (802.1Q)', tone: 'warn' };
  if (t === 'wireguard' || t === 'tunnel' || n.startsWith('pppoe-')) return { label: '逻辑通道', tone: 'muted' };
  return { label: '物理网卡', tone: 'ok' };
}

function formatLinkSpeed(speed, speedMbps) {
  if (speed) return String(speed);
  if (speedMbps === null || speedMbps === undefined || Number.isNaN(Number(speedMbps))) return '';
  const n = Number(speedMbps);
  if (n <= 0) return '';
  if (n >= 1000) {
    const g = n / 1000;
    return `${Number.isInteger(g) ? g : g.toFixed(1)} Gbps`;
  }
  return `${Math.round(n)} Mbps`;
}

function normalizeDeviceType(type, name, isBridge) {
  const t = String(type || '').toLowerCase();
  if (t === 'bridge' || isBridge) return 'bridge';
  if (t === '8021q' || t === 'vlan' || String(name || '').includes('.')) return '8021q';
  if (t === 'macvlan') return 'macvlan';
  if (t === 'device') return 'device';
  return 'netdev';
}

function normalizeDevices(data) {
  const raw = Array.isArray(data?.devices) ? data.devices : [];
  const map = new Map();

  for (const d of raw) {
    if (!d || !d.name || d.name === 'lo') continue;
    const ports = parseListField(d.ports);
    const isBridge = String(d.type || '').toLowerCase() === 'bridge' || d.name.startsWith('br-') || ports.length > 0;
    map.set(d.name, {
      section: d.section || '',
      name: d.name,
      type: normalizeDeviceType(d.type, d.name, isBridge),
      ports,
      mtu: d.mtu ?? null,
      mac: d.mac || d.macaddr || '',
      macaddr: d.macaddr || '',
      operstate: d.operstate || (d.carrier === true || d.up === true ? 'up' : d.carrier === false || d.up === false ? 'down' : ''),
      carrier: d.carrier ?? (d.up === true || String(d.operstate || '').toLowerCase() === 'up' ? true : d.up === false || String(d.operstate || '').toLowerCase() === 'down' ? false : null),
      speed: formatLinkSpeed(d.speed, d.speed_mbps),
      rx_bytes: d.rx_bytes ?? null,
      tx_bytes: d.tx_bytes ?? null,
      igmp_snooping: d.igmp_snooping === true || d.igmp_snooping === '1',
      bridge_empty: d.bridge_empty === true || d.bridge_empty === '1',
      vlan_filtering: d.vlan_filtering === true || d.vlan_filtering === '1',
      ipv6: d.ipv6 !== false && d.ipv6 !== '0',
    });
  }

  for (const iface of data?.interfaces || []) {
    if (!iface || iface.name === 'loopback') continue;
    const bridgePorts = parseListField(iface.bridge_ports);
    const devName = iface.config_device || iface.device;
    if (devName && !devName.startsWith('@') && !map.has(devName)) {
      const isBridge = devName.startsWith('br-') || bridgePorts.length > 0;
      map.set(devName, {
        section: '',
        name: devName,
        type: normalizeDeviceType('', devName, isBridge),
        ports: bridgePorts,
        mtu: iface.mtu ?? null,
        mac: iface.mac || '',
        macaddr: iface.macaddr || '',
        operstate: isInterfaceUp(iface) ? 'up' : 'down',
        carrier: isInterfaceUp(iface),
        speed: '',
        rx_bytes: iface.rx_bytes ?? null,
        tx_bytes: iface.tx_bytes ?? null,
        igmp_snooping: false,
        bridge_empty: false,
        vlan_filtering: false,
        ipv6: true,
      });
    } else if (devName && map.has(devName) && bridgePorts.length > 0 && map.get(devName).ports.length === 0) {
      map.get(devName).ports = bridgePorts;
    }
    for (const p of bridgePorts) {
      if (!map.has(p)) {
        map.set(p, {
          section: '',
          name: p,
          type: 'netdev',
          ports: [],
          mtu: null,
          mac: '',
          macaddr: '',
          operstate: '',
          carrier: null,
          speed: '',
          rx_bytes: null,
          tx_bytes: null,
          igmp_snooping: false,
          bridge_empty: false,
          vlan_filtering: false,
          ipv6: true,
        });
      }
    }
  }

  const list = [...map.values()];
  list.sort((a, b) => {
    const ab = a.type === 'bridge' ? 0 : 1;
    const bb = b.type === 'bridge' ? 0 : 1;
    if (ab !== bb) return ab - bb;
    return a.name.localeCompare(b.name);
  });
  return list;
}

function collectPortCandidates(devices, extraPorts = []) {
  const set = new Set();
  for (const d of devices) {
    if (d.type !== 'bridge' && !d.name.startsWith('br-') && !d.name.startsWith('pppoe-')) {
      set.add(d.name);
    }
    for (const p of d.ports || []) set.add(p);
  }
  for (const p of FALLBACK_PHYSICAL_PORTS) set.add(p);
  for (const p of extraPorts) if (p) set.add(p);
  return [...set];
}

function collectDeviceOptions(devices, interfaces, currentVal) {
  const set = new Set();
  for (const d of devices) set.add(d.name);
  for (const i of interfaces || []) {
    if (i.config_device) set.add(i.config_device);
    if (i.device) set.add(i.device);
  }
  for (const p of FALLBACK_PHYSICAL_PORTS) set.add(p);
  set.add('@wan');
  if (currentVal) set.add(currentVal);
  return [...set].filter((x) => x && x !== 'lo');
}

function resolveBridgePortsForIface(iface, deviceMap) {
  const explicit = parseListField(iface.bridge_ports);
  if (explicit.length > 0) return explicit;
  const cfg = iface.config_device || iface.device;
  const dev = cfg ? deviceMap.get(cfg) : null;
  if (dev && Array.isArray(dev.ports) && dev.ports.length > 0) {
    return dev.ports;
  }
  return [];
}

function formatPortLabel(portName) {
  const p = String(portName || '');
  if (/^phy\d+-ap\d+$/i.test(p) || /^wlan\d+/i.test(p)) return 'Wi-Fi';
  return p;
}

function generateRandomUla() {
  const hex = () => {
    const buf = new Uint16Array(1);
    if (typeof globalThis.crypto?.getRandomValues === 'function') {
      globalThis.crypto.getRandomValues(buf);
      return buf[0];
    }
    return Math.floor(Math.random() * 65536);
  };
  const a = (hex() & 0xff).toString(16).padStart(2, '0');
  const b = hex().toString(16).padStart(4, '0');
  const c = hex().toString(16).padStart(4, '0');
  return `fd${a}:${b}:${c}::/48`;
}

function renderField(label, control, hint = '') {
  return h(
    'div',
    { class: 'field' },
    h('label', { style: { fontSize: '13px' } }, label),
    control,
    hint ? h('small', { style: { fontSize: '12.5px', color: 'var(--muted)', lineHeight: '1.45' } }, hint) : null
  );
}

function renderSwitchRow(title, subtitle, checked, onChange, disabled = false) {
  const input = h('input', {
    type: 'checkbox',
    checked: Boolean(checked),
    disabled,
    onChange: () => onChange(Boolean(input.checked)),
  });
  return h(
    'label',
    { class: 'switch-row', style: { cursor: disabled ? 'not-allowed' : 'pointer' } },
    h(
      'div',
      null,
      h('div', { style: { fontSize: '13.5px', fontWeight: '600', color: 'var(--ink)' } }, title),
      subtitle ? h('div', { style: { fontSize: '12px', color: 'var(--muted)', marginTop: '2px' } }, subtitle) : null
    ),
    input
  );
}

function renderDevicePicker(options, value, onChange, disabled = false) {
  const isKnown = !value || options.includes(value);
  let customMode = !isKnown;
  const wrap = h('div', { class: 'stack', style: { gap: '8px' } });

  const customInput = h('input', {
    type: 'text',
    class: 'input mono',
    value: value || '',
    placeholder: '例如 br-lan、pon.41、lan4、@wan',
    disabled,
    onInput: () => onChange(customInput.value.trim()),
  });

  const sel = h(
    'select',
    {
      class: 'select mono',
      disabled,
      onChange: () => {
        if (sel.value === '__custom__') {
          customMode = true;
          customInput.hidden = false;
          onChange(customInput.value.trim());
        } else {
          customMode = false;
          customInput.hidden = true;
          customInput.value = sel.value;
          onChange(sel.value);
        }
      },
    },
    h('option', { value: '', selected: !customMode && !value }, '未指定设备'),
    ...options.map((opt) => h('option', { value: opt, selected: !customMode && value === opt }, opt)),
    h('option', { value: '__custom__', selected: customMode }, '自定义设备名称…')
  );

  customInput.hidden = !customMode;
  wrap.appendChild(sel);
  wrap.appendChild(customInput);
  return wrap;
}

function renderZoneSelector(currentZone, onSelect, disabled = false) {
  const container = h('div', { class: 'stack', style: { gap: '10px' } });

  function draw() {
    clearEl(container);
    for (const z of FIREWALL_ZONES) {
      const selected = currentZone === z.id;
      const card = h(
        'button',
        {
          type: 'button',
          disabled,
          style: {
            width: '100%',
            textAlign: 'left',
            padding: '12px 14px',
            borderRadius: '12px',
            border: selected ? '2px solid var(--blue)' : '1px solid var(--border)',
            background: selected ? 'var(--hl)' : 'var(--paper)',
            display: 'flex',
            alignItems: 'center',
            gap: '12px',
            transition: 'border-color 0.15s, background-color 0.15s',
          },
          onClick: () => {
            currentZone = z.id;
            onSelect(z.id);
            draw();
          },
        },
        h(
          'span',
          {
            class: `iface-badge-head ${z.badgeClass}`.trim(),
            style: {
              minWidth: '64px',
              textAlign: 'center',
              borderRadius: '8px',
              padding: '4px 8px',
              fontSize: '12px',
            },
          },
          z.id ? z.id.toUpperCase() : '未指定'
        ),
        h(
          'div',
          { style: { flex: '1', minWidth: 0 } },
          h('div', { style: { fontSize: '13.5px', fontWeight: '620', color: 'var(--ink)' } }, z.title),
          h('div', { style: { fontSize: '12px', color: 'var(--muted)', marginTop: '2px' } }, z.desc)
        ),
        selected ? renderBadge('info', '当前选择') : null
      );
      container.appendChild(card);
    }
  }

  draw();
  return container;
}

function renderProtoFields(draft, disabled) {
  const box = h('div', { class: 'stack', style: { gap: '12px' } });

  if (draft.proto === 'static') {
    const ipIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: draft.ipaddr,
      placeholder: '例如 192.168.100.1',
      disabled,
      onInput: () => { draft.ipaddr = ipIn.value.trim(); },
    });
    const maskIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: draft.netmask,
      placeholder: '例如 255.255.255.0',
      disabled,
      onInput: () => { draft.netmask = maskIn.value.trim(); },
    });
    const gwIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: draft.gateway,
      placeholder: '可选，局域网接口一般留空',
      disabled,
      onInput: () => { draft.gateway = gwIn.value.trim(); },
    });
    const ip6In = h('input', {
      type: 'text',
      class: 'input mono',
      value: draft.ip6assign,
      placeholder: '例如 60（留空则不分配）',
      disabled,
      onInput: () => { draft.ip6assign = ip6In.value.trim(); },
    });
    box.appendChild(
      h(
        'div',
        { class: 'form-grid' },
        renderField('IPv4 地址', ipIn),
        renderField('IPv4 子网掩码', maskIn),
        renderField('IPv4 网关', gwIn),
        renderField('IPv6 分配长度', ip6In)
      )
    );
  } else if (draft.proto === 'pppoe') {
    let showPass = false;
    const userIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: draft.username,
      placeholder: '请输入宽带拨号账号',
      disabled,
      onInput: () => { draft.username = userIn.value.trim(); },
    });
    const passIn = h('input', {
      type: 'password',
      class: 'input mono',
      style: { flex: '1', minWidth: '0' },
      value: draft.password,
      placeholder: draft.isCreate ? '请输入宽带拨号密码' : '留空保持原有密码不变',
      disabled,
      onInput: () => { draft.password = passIn.value; },
    });
    const toggleBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        style: { flex: 'none' },
        disabled,
        onClick: () => {
          showPass = !showPass;
          passIn.setAttribute('type', showPass ? 'text' : 'password');
          toggleBtn.textContent = showPass ? '隐藏' : '显示';
        },
      },
      '显示'
    );
    const svcIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: draft.service,
      placeholder: '可选，通常留空',
      disabled,
      onInput: () => { draft.service = svcIn.value.trim(); },
    });
    box.appendChild(
      h(
        'div',
        { class: 'form-grid' },
        renderField('宽带账号 (PAP/CHAP)', userIn),
        renderField(
          '宽带密码',
          h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, passIn, toggleBtn),
          draft.isCreate ? '' : '为保护凭据安全，仅在需要修改时填写'
        ),
        renderField('服务名 / AC 名称', svcIn)
      )
    );
  } else if (draft.proto === 'dhcp') {
    const hostIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: draft.hostname,
      placeholder: '留空使用路由器主机名',
      disabled,
      onInput: () => { draft.hostname = hostIn.value.trim(); },
    });
    box.appendChild(renderField('向 DHCP 服务器发送的主机名', hostIn));
    box.appendChild(
      renderSwitchRow(
        '使用默认网关',
        '自动将上级分配的网关加入默认路由表',
        draft.defaultroute,
        (v) => { draft.defaultroute = v; },
        disabled
      )
    );
  } else if (draft.proto === 'dhcpv6') {
    const reqAddrSel = h(
      'select',
      {
        class: 'select',
        disabled,
        onChange: () => { draft.reqaddress = reqAddrSel.value; },
      },
      ...[
        ['try', '尝试获取 (try)'],
        ['force', '强制获取 (force)'],
        ['none', '仅请求前缀 (none)'],
      ].map(([val, lbl]) => h('option', { value: val, selected: draft.reqaddress === val }, lbl))
    );
    const reqPrefSel = h(
      'select',
      {
        class: 'select',
        disabled,
        onChange: () => { draft.reqprefix = reqPrefSel.value; },
      },
      ...[
        ['auto', '自动协商 (auto)'],
        ['56', '/56 前缀'],
        ['60', '/60 前缀'],
        ['64', '/64 前缀'],
        ['no', '不请求前缀 (no)'],
      ].map(([val, lbl]) => h('option', { value: val, selected: draft.reqprefix === val }, lbl))
    );
    box.appendChild(
      h(
        'div',
        { class: 'form-grid' },
        renderField('请求 IPv6 地址方式', reqAddrSel),
        renderField('请求 IPv6-PD 前缀长度', reqPrefSel)
      )
    );
  } else {
    box.appendChild(
      renderAlert('info', '未配置三层协议', '该接口仅绑定底层网络设备，不分配 IPv4/IPv6 地址，常用于纯桥接或抓包通道。')
    );
  }

  return box;
}

function validateInterfaceDraft(draft, existingNames) {
  if (draft.isCreate) {
    if (!draft.name) return '请输入接口名称';
    if (!IFACE_NAME_RE.test(draft.name)) return '接口名称仅支持字母开头，包含字母、数字或下划线（最长 15 字符）';
    if (existingNames.includes(draft.name.toLowerCase())) return `接口 “${draft.name}” 已存在，请更换名称`;
  }
  if (draft.proto === 'static') {
    if (!draft.ipaddr || !IPV4_RE.test(draft.ipaddr)) return '静态地址模式必须填写有效的 IPv4 地址';
    if (draft.netmask && !IPV4_RE.test(draft.netmask)) return '子网掩码格式无效，例如 255.255.255.0';
    if (draft.gateway && !IPV4_RE.test(draft.gateway)) return '网关 IPv4 地址格式无效';
  }
  if (draft.proto === 'pppoe' && !draft.username) {
    return 'PPPoE 拨号必须填写宽带账号';
  }
  if (draft.mtu !== '' && draft.mtu !== null && draft.mtu !== undefined) {
    const mtuNum = Number(draft.mtu);
    if (!Number.isInteger(mtuNum) || mtuNum < 576 || mtuNum > 9000) {
      return 'MTU 必须为 576 到 9000 之间的整数';
    }
  }
  if (draft.metric !== '' && draft.metric !== null && draft.metric !== undefined) {
    const mNum = Number(draft.metric);
    if (!Number.isInteger(mNum) || mNum < 0 || mNum > 65535) {
      return '路由跃点数必须为 0 到 65535 之间的整数';
    }
  }
  if (draft.macaddr && !MAC_RE.test(draft.macaddr)) {
    return '自定义 MAC 地址格式无效，请使用 AA:BB:CC:11:22:33 格式';
  }
  return null;
}

function buildInterfacePayload(action, draft) {
  const payload = {
    action,
    name: draft.name,
    proto: draft.proto,
    device: draft.device,
    auto: Boolean(draft.auto),
    disabled: Boolean(draft.disabled),
    zone: draft.zone,
    peerdns: Boolean(draft.peerdns),
    macaddr: draft.macaddr || '',
    dns: parseListField(draft.dns).join(' '),
  };
  if (draft.mtu !== '' && draft.mtu !== null && draft.mtu !== undefined) {
    payload.mtu = Number(draft.mtu);
  }
  if (draft.metric !== '' && draft.metric !== null && draft.metric !== undefined) {
    payload.metric = Number(draft.metric);
  }
  if (draft.proto === 'static') {
    payload.ipaddr = draft.ipaddr;
    payload.netmask = draft.netmask || '255.255.255.0';
    payload.gateway = draft.gateway || '';
    if (draft.ip6assign) payload.ip6assign = draft.ip6assign;
  } else if (draft.proto === 'pppoe') {
    payload.username = draft.username;
    if (draft.password) payload.password = draft.password;
    if (draft.service) payload.service = draft.service;
  } else if (draft.proto === 'dhcp') {
    if (draft.hostname) payload.hostname = draft.hostname;
    payload.defaultroute = Boolean(draft.defaultroute);
  } else if (draft.proto === 'dhcpv6') {
    payload.reqaddress = draft.reqaddress || 'try';
    payload.reqprefix = draft.reqprefix || 'auto';
  }
  return payload;
}

function openEditInterfaceModal(ctx, iface, data, devices, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const draft = {
    isCreate: false,
    name: iface.name,
    proto: iface.proto || 'none',
    device: iface.config_device || iface.device || '',
    ipaddr: iface.ipaddr || '',
    netmask: iface.netmask || (iface.proto === 'static' ? '255.255.255.0' : ''),
    gateway: iface.gateway || '',
    ip6assign: iface.ip6assign != null ? String(iface.ip6assign) : (iface.name === 'lan' ? '60' : ''),
    username: iface.username || '',
    password: '',
    service: iface.service || '',
    hostname: iface.hostname || '',
    defaultroute: iface.defaultroute !== false && iface.defaultroute !== '0',
    reqaddress: iface.reqaddress || 'try',
    reqprefix: iface.reqprefix || 'auto',
    auto: iface.auto !== false && iface.auto !== '0',
    disabled: iface.disabled === true || iface.disabled === '1',
    mtu: iface.mtu != null ? String(iface.mtu) : '',
    metric: iface.metric != null ? String(iface.metric) : '',
    macaddr: iface.macaddr || '',
    dns: parseListField(iface.dns).join(' '),
    peerdns: iface.peerdns !== false && iface.peerdns !== '0',
    zone: inferZone(iface),
  };

  let modalTab = 'general';
  const deviceOptions = collectDeviceOptions(devices, data.interfaces, draft.device);

  const root = h('div', { class: 'stack', style: { gap: '14px' } });
  const tabBar = h('div', { class: 'modal-tabs' });
  const bodyHost = h('div', { class: 'stack', style: { gap: '14px' } });
  const errHost = h('div', null);
  root.appendChild(tabBar);
  root.appendChild(errHost);
  root.appendChild(bodyHost);

  const tabs = [
    { id: 'general', label: '常规设置' },
    { id: 'advanced', label: '高级设置' },
    { id: 'firewall', label: '防火墙设置' },
  ];

  function drawModalTabs() {
    clearEl(tabBar);
    for (const t of tabs) {
      tabBar.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `scenario-pill ${modalTab === t.id ? 'active' : ''}`.trim(),
            onClick: () => {
              modalTab = t.id;
              drawModalTabs();
              drawModalBody();
            },
          },
          t.label
        )
      );
    }
  }

  function drawModalBody() {
    clearEl(bodyHost);
    if (modalTab === 'general') {
      const protoBox = h('div', null);
      const redrawProto = () => {
        clearEl(protoBox);
        protoBox.appendChild(renderProtoFields(draft, isReplay));
      };
      const protoSel = h(
        'select',
        {
          class: 'select',
          disabled: isReplay,
          onChange: () => {
            draft.proto = protoSel.value;
            if (draft.proto === 'static' && !draft.netmask) draft.netmask = '255.255.255.0';
            redrawProto();
          },
        },
        ...PROTO_OPTIONS.map((opt) => h('option', { value: opt.value, selected: draft.proto === opt.value }, opt.label))
      );

      bodyHost.appendChild(
        h(
          'div',
          { class: 'form-grid' },
          renderField('协议', protoSel),
          renderField('绑定设备', renderDevicePicker(deviceOptions, draft.device, (v) => { draft.device = v; }, isReplay))
        )
      );
      redrawProto();
      bodyHost.appendChild(protoBox);
      bodyHost.appendChild(
        renderSwitchRow(
          '开机自动运行',
          '路由器启动后自动拉起此网络接口',
          draft.auto,
          (v) => { draft.auto = v; },
          isReplay
        )
      );
    } else if (modalTab === 'advanced') {
      const mtuIn = h('input', {
        type: 'number',
        class: 'input mono',
        min: '576',
        max: '9000',
        value: draft.mtu,
        placeholder: draft.proto === 'pppoe' ? '默认 1492' : '默认 1500',
        disabled: isReplay,
        onInput: () => { draft.mtu = mtuIn.value.trim(); },
      });
      const metricIn = h('input', {
        type: 'number',
        class: 'input mono',
        min: '0',
        max: '65535',
        value: draft.metric,
        placeholder: '默认 0（数值越小优先级越高）',
        disabled: isReplay,
        onInput: () => { draft.metric = metricIn.value.trim(); },
      });
      const macIn = h('input', {
        type: 'text',
        class: 'input mono',
        value: draft.macaddr,
        placeholder: '留空使用设备出厂 MAC',
        disabled: isReplay,
        onInput: () => { draft.macaddr = macIn.value.trim().toUpperCase(); },
      });
      const dnsIn = h('input', {
        type: 'text',
        class: 'input mono',
        value: draft.dns,
        placeholder: '多个 DNS 以空格分隔，例如 223.5.5.5 119.29.29.29',
        disabled: isReplay,
        onInput: () => { draft.dns = dnsIn.value; },
      });

      bodyHost.appendChild(
        h(
          'div',
          { class: 'form-grid' },
          renderField('覆盖 MTU', mtuIn, '建议 576 ~ 9000 字节'),
          renderField('使用网关跃点 (Metric)', metricIn, '用于多线路由优先级排序'),
          renderField('自定义 MAC 地址', macIn, '格式 AA:BB:CC:11:22:33'),
          renderField('自定义 DNS 服务器', dnsIn, '留空则沿用系统或上级分配')
        )
      );
      bodyHost.appendChild(
        renderSwitchRow(
          '使用对端通告的 DNS',
          '关闭后仅使用上方自定义的 DNS 服务器',
          draft.peerdns,
          (v) => { draft.peerdns = v; },
          isReplay
        )
      );
      bodyHost.appendChild(
        renderSwitchRow(
          '停用此接口',
          '勾选后接口将保持关闭状态，直到重新启用',
          draft.disabled,
          (v) => { draft.disabled = v; },
          isReplay
        )
      );
    } else {
      bodyHost.appendChild(
        renderAlert('info', '防火墙区域归属', '接口加入防火墙区域后，将自动继承对应区域的入站、出站及转发安全策略。')
      );
      bodyHost.appendChild(renderZoneSelector(draft.zone, (z) => { draft.zone = z; }, isReplay));
    }
  }

  drawModalTabs();
  drawModalBody();

  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      disabled: isReplay,
      onClick: async () => {
        clearEl(errHost);
        const errMsg = validateInterfaceDraft(draft, []);
        if (errMsg) {
          errHost.appendChild(renderAlert('warn', '参数校验未通过', errMsg));
          return;
        }
        saveBtn.disabled = true;
        saveBtn.textContent = '保存中…';
        try {
          await ctx.api.post('/api/v2/wan/interfaces', buildInterfacePayload('save', draft));
          ctx.store.closeModal();
          ctx.store.toast(`接口 ${draft.name.toUpperCase()} 配置已保存并应用`, 'ok');
          await onReload();
        } catch (err) {
          errHost.appendChild(renderErrorBox('保存接口失败', err));
          saveBtn.disabled = isReplay;
          saveBtn.textContent = '保存并应用';
        }
      },
    },
    '保存并应用'
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );

  ctx.store.openModal(`编辑接口 · ${iface.name.toUpperCase()}`, root, footer);
}

function openCreateInterfaceModal(ctx, data, devices, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const existingNames = (data.interfaces || []).map((i) => String(i.name || '').toLowerCase());
  const draft = {
    isCreate: true,
    name: '',
    proto: 'dhcp',
    device: '',
    ipaddr: '',
    netmask: '255.255.255.0',
    gateway: '',
    ip6assign: '',
    username: '',
    password: '',
    service: '',
    hostname: '',
    defaultroute: true,
    reqaddress: 'try',
    reqprefix: 'auto',
    auto: true,
    disabled: false,
    mtu: '',
    metric: '',
    macaddr: '',
    dns: '',
    peerdns: true,
    zone: 'wan',
  };

  const deviceOptions = collectDeviceOptions(devices, data.interfaces, '');
  const root = h('div', { class: 'stack', style: { gap: '14px' } });
  const errHost = h('div', null);
  const protoBox = h('div', null);

  const redrawProto = () => {
    clearEl(protoBox);
    protoBox.appendChild(renderProtoFields(draft, isReplay));
  };

  const nameIn = h('input', {
    type: 'text',
    class: 'input mono',
    placeholder: '例如 wan2、iptv、guest',
    disabled: isReplay,
    onInput: () => { draft.name = nameIn.value.trim(); },
  });

  const protoSel = h(
    'select',
    {
      class: 'select',
      disabled: isReplay,
      onChange: () => {
        draft.proto = protoSel.value;
        redrawProto();
      },
    },
    ...PROTO_OPTIONS.map((opt) => h('option', { value: opt.value, selected: draft.proto === opt.value }, opt.label))
  );

  const zoneSel = h(
    'select',
    {
      class: 'select',
      disabled: isReplay,
      onChange: () => { draft.zone = zoneSel.value; },
    },
    ...FIREWALL_ZONES.map((z) => h('option', { value: z.id, selected: draft.zone === z.id }, z.title))
  );

  root.appendChild(errHost);
  root.appendChild(
    h(
      'div',
      { class: 'form-grid' },
      renderField('新接口名称', nameIn, '仅支持英文、数字和下划线'),
      renderField('接口协议', protoSel),
      renderField('绑定设备', renderDevicePicker(deviceOptions, draft.device, (v) => { draft.device = v; }, isReplay)),
      renderField('分配防火墙区域', zoneSel)
    )
  );
  redrawProto();
  root.appendChild(protoBox);
  root.appendChild(
    renderSwitchRow(
      '开机自动运行',
      '创建完成后自动拉起并随系统启动',
      draft.auto,
      (v) => { draft.auto = v; },
      isReplay
    )
  );

  const createBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn',
      style: { background: 'var(--green)', borderColor: 'var(--green)', color: '#fff', fontWeight: '600' },
      disabled: isReplay,
      onClick: async () => {
        clearEl(errHost);
        const errMsg = validateInterfaceDraft(draft, existingNames);
        if (errMsg) {
          errHost.appendChild(renderAlert('warn', '无法创建接口', errMsg));
          return;
        }
        createBtn.disabled = true;
        createBtn.textContent = '创建中…';
        try {
          await ctx.api.post('/api/v2/wan/interfaces', buildInterfacePayload('create', draft));
          ctx.store.closeModal();
          ctx.store.toast(`新接口 ${draft.name.toUpperCase()} 已创建并生效`, 'ok');
          await onReload();
        } catch (err) {
          errHost.appendChild(renderErrorBox('创建接口失败', err));
          createBtn.disabled = isReplay;
          createBtn.textContent = '创建接口';
        }
      },
    },
    '创建接口'
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    createBtn
  );

  ctx.store.openModal('添加新接口', root, footer);
}

function openDeleteInterfaceModal(ctx, iface, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const isCritical = iface.name === 'lan' || iface.name === 'wan';
  const errHost = h('div', null);

  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    errHost,
    renderAlert(
      'danger',
      `确认删除接口 “${iface.name.toUpperCase()}”？`,
      isCritical
        ? '该接口属于核心网络接口，删除后可能导致管理后台断开或宽带外网中断，请务必确认后再操作。'
        : '删除后将从网络配置中移除此接口并立即重载网络服务，操作不可撤销。'
    ),
    h(
      'dl',
      { class: 'kv-list' },
      h('dt', null, '接口名称'),
      h('dd', { class: 'mono' }, iface.name),
      h('dt', null, '当前协议'),
      h('dd', null, PROTO_LABELS[iface.proto] || iface.proto || '不配置协议'),
      h('dt', null, '绑定设备'),
      h('dd', { class: 'mono' }, iface.config_device || iface.device || '--')
    )
  );

  const delBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-danger',
      disabled: isReplay,
      onClick: async () => {
        clearEl(errHost);
        delBtn.disabled = true;
        delBtn.textContent = '删除中…';
        try {
          await ctx.api.post('/api/v2/wan/interfaces', { action: 'delete', name: iface.name });
          ctx.store.closeModal();
          ctx.store.toast(`接口 ${iface.name.toUpperCase()} 已删除`, 'ok');
          await onReload();
        } catch (err) {
          errHost.appendChild(renderErrorBox('删除接口失败', err));
          delBtn.disabled = isReplay;
          delBtn.textContent = '确认删除';
        }
      },
    },
    '确认删除'
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    delBtn
  );

  ctx.store.openModal(`删除接口 · ${iface.name.toUpperCase()}`, body, footer);
}

function openStopLanConfirmModal(ctx, iface, runAction) {
  const body = renderAlert(
    'warn',
    `确认停止核心接口 “${iface.name.toUpperCase()}”？`,
    '停止局域网主接口可能导致当前浏览器与路由器的管理连接立即中断。'
  );
  const confirmBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-danger',
      onClick: async () => {
        ctx.store.closeModal();
        await runAction('stop');
      },
    },
    '确认停止'
  );
  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    confirmBtn
  );
  ctx.store.openModal('高风险操作确认', body, footer);
}

function openConfigureDeviceModal(ctx, dev, allDevices, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const isBridge = dev.type === 'bridge' || dev.name.startsWith('br-');
  const selectedPorts = new Set(dev.ports || []);
  const portCandidates = collectPortCandidates(allDevices, [...selectedPorts]);

  const draft = {
    mtu: dev.mtu != null ? String(dev.mtu) : '',
    macaddr: dev.macaddr || '',
    igmp_snooping: Boolean(dev.igmp_snooping),
    bridge_empty: Boolean(dev.bridge_empty),
    vlan_filtering: Boolean(dev.vlan_filtering),
    ipv6: dev.ipv6 !== false,
    extraPorts: '',
  };

  const root = h('div', { class: 'stack', style: { gap: '14px' } });
  const errHost = h('div', null);
  root.appendChild(errHost);

  if (isBridge) {
    const portGrid = h('div', {
      style: {
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fill, minmax(min(100%, 108px), 1fr))',
        gap: '8px',
      },
    });
    for (const port of portCandidates) {
      const cb = h('input', {
        type: 'checkbox',
        checked: selectedPorts.has(port),
        disabled: isReplay,
        onChange: () => {
          if (cb.checked) selectedPorts.add(port);
          else selectedPorts.delete(port);
        },
      });
      portGrid.appendChild(
        h(
          'label',
          {
            style: {
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
              padding: '8px 10px',
              borderRadius: '10px',
              border: '1px solid var(--border)',
              background: 'var(--soft)',
              cursor: isReplay ? 'not-allowed' : 'pointer',
              fontSize: '13px',
              fontWeight: '600',
            },
          },
          cb,
          h('span', { class: 'mono' }, port)
        )
      );
    }
    const extraIn = h('input', {
      type: 'text',
      class: 'input mono',
      value: '',
      placeholder: '可选：补充其他接口名（以空格分隔，例如 eth1.10）',
      disabled: isReplay,
      onInput: () => { draft.extraPorts = extraIn.value; },
    });
    root.appendChild(renderField('网桥成员端口', portGrid, '勾选加入此网桥的物理或逻辑端口'));
    root.appendChild(renderField('附加成员端口', extraIn));
  }

  const mtuIn = h('input', {
    type: 'number',
    class: 'input mono',
    min: '576',
    max: '9000',
    value: draft.mtu,
    placeholder: '默认 1500',
    disabled: isReplay,
    onInput: () => { draft.mtu = mtuIn.value.trim(); },
  });
  const macIn = h('input', {
    type: 'text',
    class: 'input mono',
    value: draft.macaddr,
    placeholder: dev.mac ? `当前 ${dev.mac}（留空保持不变）` : '留空使用出厂 MAC',
    disabled: isReplay,
    onInput: () => { draft.macaddr = macIn.value.trim().toUpperCase(); },
  });

  root.appendChild(
    h(
      'div',
      { class: 'form-grid' },
      renderField('MTU（最大传输单元）', mtuIn, '范围 576 ~ 9000'),
      renderField('自定义 MAC 地址', macIn, '格式 AA:BB:CC:11:22:33')
    )
  );

  if (isBridge) {
    root.appendChild(
      renderSwitchRow(
        '启用 IGMP 组播监听',
        '优化 IPTV 与局域网组播流转发，减少无线广播风暴',
        draft.igmp_snooping,
        (v) => { draft.igmp_snooping = v; },
        isReplay
      )
    );
    root.appendChild(
      renderSwitchRow(
        '启用网桥 VLAN 过滤',
        '开启 802.1Q 硬件/网桥 VLAN 隔离过滤能力',
        draft.vlan_filtering,
        (v) => { draft.vlan_filtering = v; },
        isReplay
      )
    );
    root.appendChild(
      renderSwitchRow(
        '允许空网桥启动',
        '当网桥下暂无活跃成员端口时仍保持网桥在线',
        draft.bridge_empty,
        (v) => { draft.bridge_empty = v; },
        isReplay
      )
    );
  }

  root.appendChild(
    renderSwitchRow(
      '启用 IPv6',
      '在此网络设备上启用 IPv6 协议栈支持',
      draft.ipv6,
      (v) => { draft.ipv6 = v; },
      isReplay
    )
  );

  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      disabled: isReplay,
      onClick: async () => {
        clearEl(errHost);
        if (draft.mtu !== '') {
          const mtuNum = Number(draft.mtu);
          if (!Number.isInteger(mtuNum) || mtuNum < 576 || mtuNum > 9000) {
            errHost.appendChild(renderAlert('warn', '参数无效', 'MTU 必须为 576 到 9000 之间的整数'));
            return;
          }
        }
        if (draft.macaddr && !MAC_RE.test(draft.macaddr)) {
          errHost.appendChild(renderAlert('warn', '参数无效', 'MAC 地址格式应为 AA:BB:CC:11:22:33'));
          return;
        }
        const finalPorts = [...selectedPorts];
        for (const p of parseListField(draft.extraPorts)) {
          if (!finalPorts.includes(p)) finalPorts.push(p);
        }
        const payload = {
          action: 'save_device',
          name: dev.name,
          type: normalizeDeviceType(dev.type, dev.name, isBridge),
          macaddr: draft.macaddr,
          ipv6: Boolean(draft.ipv6),
        };
        if (dev.section) payload.section = dev.section;
        if (draft.mtu !== '') payload.mtu = Number(draft.mtu);
        if (isBridge) {
          payload.ports = finalPorts;
          payload.igmp_snooping = Boolean(draft.igmp_snooping);
          payload.bridge_empty = Boolean(draft.bridge_empty);
          payload.vlan_filtering = Boolean(draft.vlan_filtering);
        }

        saveBtn.disabled = true;
        saveBtn.textContent = '保存中…';
        try {
          await ctx.api.post('/api/v2/wan/interfaces', payload);
          ctx.store.closeModal();
          ctx.store.toast(`设备 ${dev.name} 配置已保存并应用`, 'ok');
          await onReload();
        } catch (err) {
          errHost.appendChild(renderErrorBox('保存设备配置失败', err));
          saveBtn.disabled = isReplay;
          saveBtn.textContent = '保存设备配置';
        }
      },
    },
    '保存设备配置'
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );

  ctx.store.openModal(`配置设备 · ${dev.name}`, root, footer);
}

function renderInfoSubPanel(title, rightTag, ...children) {
  return h(
    'div',
    {
      style: {
        background: 'var(--soft)',
        border: '1px solid var(--line)',
        borderRadius: '12px',
        padding: '13px 15px',
        display: 'flex',
        flexDirection: 'column',
        gap: '10px',
        minWidth: '0',
      },
    },
    h(
      'div',
      {
        style: {
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '8px',
        },
      },
      h('span', { style: { fontSize: '12px', fontWeight: '650', color: 'var(--muted)', letterSpacing: '0.02em' } }, title),
      rightTag || null
    ),
    ...children
  );
}

function renderKvItem(label, valueNode) {
  return h(
    'div',
    { style: { display: 'flex', flexDirection: 'column', gap: '3px', minWidth: '0' } },
    h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, label),
    valueNode
  );
}

function renderTrafficMiniTile(direction, arrow, colorVar, bytesVal, packetsVal) {
  return h(
    'div',
    {
      style: {
        background: 'var(--paper)',
        border: '1px solid var(--line)',
        borderRadius: '10px',
        padding: '11px 13px',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        gap: '4px',
        minWidth: '0',
      },
    },
    h(
      'div',
      { style: { display: 'flex', alignItems: 'center', gap: '5px', fontSize: '12.5px', fontWeight: '620', color: colorVar } },
      h('span', null, arrow),
      h('span', null, direction)
    ),
    h(
      'div',
      {
        class: 'mono',
        style: {
          fontSize: '18px',
          fontWeight: '700',
          color: 'var(--ink)',
          letterSpacing: '-0.02em',
          lineHeight: '1.25',
          fontVariantNumeric: 'tabular-nums',
        },
      },
      fmtBytes(bytesVal)
    ),
    h(
      'div',
      {
        class: 'mono',
        style: {
          fontSize: '12px',
          color: 'var(--muted)',
          fontVariantNumeric: 'tabular-nums',
        },
      },
      fmtPacketBadge(packetsVal)
    )
  );
}

function renderInterfaceCard(ctx, iface, data, devices, deviceMap, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const up = isInterfaceUp(iface);
  const disabledFlag = iface.disabled === true || iface.disabled === '1';
  const zone = inferZone(iface);
  const accent = zoneAccentColor(zone);
  const bridgePorts = resolveBridgePortsForIface(iface, deviceMap);
  const devLabel = iface.device || iface.config_device || iface.name;
  const cfgLabel = iface.config_device && iface.config_device !== devLabel ? iface.config_device : '';

  const protoName = PROTO_LABELS[iface.proto] || iface.proto || '不配置协议';
  const statusText = disabledFlag ? '已停用' : up ? '已连接' : '未连接';
  const statusTone = disabledFlag ? 'warn' : up ? 'ok' : 'muted';
  const hasUptime = iface.uptime != null && Number(iface.uptime) > 0;
  const uptimePillText = hasUptime ? `运行 ${fmtDuration(iface.uptime)}` : (up ? '运行中' : '未启动');

  // Action buttons (top right of card header)
  let busy = false;
  const restartBtn = h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay }, '重启');
  const toggleAction = up && !disabledFlag ? 'stop' : 'start';
  const toggleLabel = toggleAction === 'stop' ? '停止' : '启动';
  const toggleBtn = h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay }, toggleLabel);
  const editBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm btn-primary',
      disabled: isReplay,
      onClick: () => openEditInterfaceModal(ctx, iface, data, devices, onReload),
    },
    '编辑'
  );
  const delBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm btn-danger',
      disabled: isReplay,
      onClick: () => openDeleteInterfaceModal(ctx, iface, onReload),
    },
    '删除'
  );

  async function runStateAction(action) {
    if (busy || isReplay) return;
    busy = true;
    const btn = action === 'restart' ? restartBtn : toggleBtn;
    const oldText = btn.textContent;
    restartBtn.disabled = true;
    toggleBtn.disabled = true;
    btn.textContent = action === 'restart' ? '重启中…' : action === 'stop' ? '停止中…' : '启动中…';
    try {
      await ctx.api.post('/api/v2/wan/interfaces', { action, name: iface.name });
      const verb = action === 'restart' ? '已重启' : action === 'stop' ? '已停止' : '已启动';
      ctx.store.toast(`接口 ${iface.name.toUpperCase()} ${verb}`, 'ok');
      await onReload();
    } catch (err) {
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
      btn.textContent = oldText;
      restartBtn.disabled = isReplay;
      toggleBtn.disabled = isReplay;
      busy = false;
    }
  }

  restartBtn.addEventListener('click', () => runStateAction('restart'));
  toggleBtn.addEventListener('click', () => {
    if (toggleAction === 'stop' && iface.name === 'lan') {
      openStopLanConfirmModal(ctx, iface, runStateAction);
      return null;
    }
    return runStateAction(toggleAction);
  });

  // Top Header Row: Zone badge + Interface name · Protocol + Status + Uptime | Actions
  const headerBar = h(
    'div',
    {
      style: {
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '14px',
        flexWrap: 'wrap',
        paddingBottom: '12px',
        borderBottom: '1px solid var(--line)',
      },
    },
    h(
      'div',
      { style: { display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap', minWidth: '0' } },
      h(
        'span',
        {
          class: `iface-badge-head ${zoneHeadClass(zone)}`.trim(),
          style: {
            borderRadius: '8px',
            padding: '4px 10px',
            fontSize: '12px',
            letterSpacing: '0.02em',
            lineHeight: '1.3',
          },
        },
        zone ? zone.toUpperCase() : '未指定'
      ),
      h(
        'div',
        { style: { display: 'flex', alignItems: 'baseline', gap: '7px', flexWrap: 'wrap' } },
        h('strong', { style: { fontSize: '17px', fontWeight: '700', color: 'var(--ink)', letterSpacing: '-0.02em' } }, iface.name.toUpperCase()),
        h('span', { style: { fontSize: '14px', fontWeight: '560', color: 'var(--ink-2)' } }, `· ${protoName}`),
        iface.proto ? h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `(${iface.proto})`) : null
      ),
      renderBadge(statusTone, `● ${statusText}`),
      h(
        'span',
        {
          class: 'mono',
          style: {
            padding: '3px 10px',
            borderRadius: '999px',
            background: 'var(--soft)',
            border: '1px solid var(--line)',
            fontSize: '12.5px',
            color: 'var(--ink-2)',
            fontVariantNumeric: 'tabular-nums',
          },
        },
        uptimePillText
      )
    ),
    h('div', { class: 'iface-actions', style: { flexWrap: 'wrap', maxWidth: '100%' } }, restartBtn, toggleBtn, editBtn, delBtn)
  );

  // Column 1: Address & Routing
  const protoLower = String(iface.proto || '').toLowerCase();
  const isV6Primary = protoLower === 'dhcpv6'
    || (String(iface.name || '').toLowerCase().includes('6') && !['static', 'dhcp', 'pppoe'].includes(protoLower));
  const ipv4Text = formatIpv4(iface.ipaddr, iface.netmask);
  const ipv6Text = formatAddrList(iface.ipv6addr);
  const pdText = formatAddrList(iface.ipv6_pd);
  const addrItems = [];

  if (isV6Primary) {
    addrItems.push(
      renderKvItem(
        'IPv6 地址',
        h(
          'div',
          {
            class: 'mono',
            style: {
              fontSize: '14.5px',
              fontWeight: '700',
              color: ipv6Text ? 'var(--ink)' : 'var(--muted)',
              overflowWrap: 'anywhere',
              lineHeight: '1.4',
            },
          },
          ipv6Text || '尚未获取 IPv6 地址'
        )
      )
    );
    addrItems.push(
      renderKvItem(
        'IPv6-PD 前缀委派',
        pdText
          ? h(
              'span',
              {
                class: 'mono',
                style: {
                  display: 'inline-block',
                  alignSelf: 'flex-start',
                  padding: '4px 10px',
                  borderRadius: '8px',
                  background: 'var(--hl)',
                  border: '1px solid var(--hl-border)',
                  color: 'var(--blue)',
                  fontSize: '13.5px',
                  fontWeight: '680',
                  overflowWrap: 'anywhere',
                },
              },
              pdText
            )
          : h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, '等待上游分配')
      )
    );
    if (iface.gateway && String(iface.gateway).includes(':')) {
      addrItems.push(
        renderKvItem(
          'IPv6 网关',
          h('div', { class: 'mono', style: { fontSize: '13px', color: 'var(--ink-2)', overflowWrap: 'anywhere' } }, iface.gateway)
        )
      );
    }
  } else {
    addrItems.push(
      renderKvItem(
        'IPv4 地址',
        h(
          'div',
          { style: { display: 'flex', alignItems: 'baseline', gap: '10px', flexWrap: 'wrap' } },
          h(
            'strong',
            {
              class: 'mono',
              style: {
                fontSize: '15.5px',
                fontWeight: '700',
                color: ipv4Text ? 'var(--ink)' : 'var(--muted)',
                fontVariantNumeric: 'tabular-nums',
              },
            },
            ipv4Text || '--'
          ),
          iface.gateway
            ? h(
                'span',
                { style: { fontSize: '12.5px', color: 'var(--muted)' } },
                '网关 ',
                h('span', { class: 'mono', style: { color: 'var(--ink-2)', fontWeight: '600' } }, iface.gateway)
              )
            : null
        )
      )
    );
    if (ipv6Text) {
      addrItems.push(
        renderKvItem(
          'IPv6 地址',
          h('div', { class: 'mono', style: { fontSize: '13.5px', fontWeight: '600', color: 'var(--ink-2)', overflowWrap: 'anywhere', lineHeight: '1.4' } }, ipv6Text)
        )
      );
    }
    if (pdText) {
      addrItems.push(
        renderKvItem(
          'IPv6-PD 前缀委派',
          h(
            'span',
            {
              class: 'mono',
              style: {
                display: 'inline-block',
                alignSelf: 'flex-start',
                padding: '4px 10px',
                borderRadius: '8px',
                background: 'var(--hl)',
                border: '1px solid var(--hl-border)',
                color: 'var(--blue)',
                fontSize: '13px',
                fontWeight: '650',
              },
            },
            pdText
          )
        )
      );
    }
  }

  const addrPanel = renderInfoSubPanel(
    '地址与路由',
    renderBadge(zoneBadgeTone(zone), zoneLabel(zone)),
    ...addrItems
  );

  // Column 2: Link & Hardware
  const linkItems = [
    renderKvItem(
      '物理 / 逻辑设备',
      h(
        'div',
        { style: { display: 'flex', alignItems: 'baseline', gap: '8px', flexWrap: 'wrap' } },
        h('strong', { class: 'mono', style: { fontSize: '14px', fontWeight: '700', color: 'var(--ink)' } }, devLabel),
        cfgLabel ? h('span', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--muted)' } }, `· 底层 ${cfgLabel}`) : null
      )
    ),
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 145px), 1fr))', gap: '10px' } },
      renderKvItem(
        'MAC 地址',
        h('div', { class: 'mono', style: { fontSize: '13.5px', fontWeight: '600', color: 'var(--ink-2)', overflowWrap: 'anywhere' } }, iface.mac ? String(iface.mac).toUpperCase() : '--')
      ),
      renderKvItem(
        'MTU / 跃点',
        h(
          'div',
          { class: 'mono', style: { fontSize: '13.5px', fontWeight: '600', color: 'var(--ink-2)' } },
          iface.mtu ? String(iface.mtu) : '--',
          iface.metric != null ? h('span', { style: { color: 'var(--muted)', fontWeight: '500', marginLeft: '6px' } }, `· 跃点 ${iface.metric}`) : null
        )
      )
    ),
  ];

  if (bridgePorts.length > 0) {
    const portStrip = h(
      'div',
      { class: 'iface-port-strip', style: { justifyContent: 'flex-start', gap: '6px', marginBottom: '0' } },
      ...bridgePorts.map((p) => {
        const pDev = deviceMap.get(p);
        const pUp = pDev ? (pDev.carrier === true || String(pDev.operstate || '').toLowerCase() === 'up') : false;
        return h(
          'span',
          {
            class: `iface-mini-port ${pUp ? 'up' : ''}`.trim(),
            style: { fontSize: '12px', padding: '3px 8px', borderRadius: '7px' },
            title: p,
          },
          formatPortLabel(p)
        );
      })
    );
    linkItems.push(renderKvItem(`网桥成员端口 (${bridgePorts.length})`, portStrip));
  }

  const linkPanel = renderInfoSubPanel(
    '链路与硬件',
    bridgePorts.length > 0 ? renderBadge('info', '网桥模式') : null,
    ...linkItems
  );

  // Column 3: RX / TX Traffic Stats
  const trafficPanel = renderInfoSubPanel(
    '收发流量统计',
    null,
    h(
      'div',
      {
        style: {
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 124px), 1fr))',
          gap: '10px',
          flex: '1',
          alignItems: 'stretch',
        },
      },
      renderTrafficMiniTile('接收', '↓', 'var(--blue)', iface.rx_bytes, iface.rx_packets),
      renderTrafficMiniTile('发送', '↑', 'var(--green)', iface.tx_bytes, iface.tx_packets)
    )
  );

  const bodyGrid = h(
    'div',
    {
      class: 'iface-card-grid iface-grid-3',
      style: {
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 240px), 1fr))',
        gap: '16px',
        alignItems: 'stretch',
      },
    },
    addrPanel,
    linkPanel,
    trafficPanel
  );

  return h(
    'section',
    {
      class: 'iface-card',
      style: {
        borderRadius: '16px',
        border: '1px solid var(--border)',
        borderLeft: `4px solid ${accent}`,
        background: 'var(--paper)',
        boxShadow: 'var(--shadow)',
        padding: '16px 18px',
        display: 'flex',
        flexDirection: 'column',
        gap: '16px',
        minWidth: '0',
        maxWidth: '100%',
        overflow: 'hidden',
      },
    },
    headerBar,
    bodyGrid
  );
}

function renderInterfacesPanel(ctx, data, devices, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const list = (data.interfaces || []).filter((i) => i && i.name !== 'loopback');
  const deviceMap = new Map(devices.map((d) => [d.name, d]));
  const upCount = list.filter((i) => isInterfaceUp(i)).length;

  const addBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn',
      style: { background: 'var(--green)', borderColor: 'var(--green)', color: '#fff', fontWeight: '600' },
      disabled: isReplay,
      onClick: () => openCreateInterfaceModal(ctx, data, devices, onReload),
    },
    '+ 添加新接口…'
  );

  const wrap = h('div', { class: 'stack', style: { gap: '14px' } });

  wrap.appendChild(
    h(
      'div',
      { class: 'spread', style: { padding: '2px 2px 0' } },
      h(
        'div',
        { class: 'row', style: { gap: '10px' } },
        h('h3', { style: { fontSize: '16px', fontWeight: '680', color: 'var(--ink)', letterSpacing: '-0.02em' } }, '逻辑接口总览'),
        renderBadge(upCount > 0 ? 'ok' : 'muted', `${upCount} / ${list.length} 已连接`),
        h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, isReplay ? '只读回放模式已锁定写操作' : '修改将自动持久化并重载网络服务')
      ),
      addBtn
    )
  );

  if (list.length === 0) {
    wrap.appendChild(
      renderCard(null, h('div', { class: 'empty-box' }, '暂无网络接口，可点击右上角「+ 添加新接口…」创建。'))
    );
  } else {
    for (const iface of list) {
      wrap.appendChild(renderInterfaceCard(ctx, iface, data, devices, deviceMap, onReload));
    }
  }

  return wrap;
}

function renderDevicesPanel(ctx, devices, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const deviceMap = new Map(devices.map((d) => [d.name, d]));

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '网络设备与网桥', renderBadge('info', `共 ${devices.length} 台设备`)),
      h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, '管理网桥成员端口、VLAN 过滤、IGMP 监听与底层 MTU / MAC')
    ),
    renderDataTable(
      [
        {
          key: 'name',
          label: '设备名称',
          render: (d) => {
            const isBridge = d.type === 'bridge' || d.name.startsWith('br-');
            const strip = isBridge && d.ports.length > 0
              ? h(
                  'div',
                  { class: 'iface-port-strip', style: { justifyContent: 'flex-start', gap: '6px', marginTop: '6px', marginBottom: '0' } },
                  ...d.ports.map((p) => {
                    const pDev = deviceMap.get(p);
                    const pUp = pDev ? (pDev.carrier === true || String(pDev.operstate || '').toLowerCase() === 'up') : false;
                    return h(
                      'span',
                      {
                        class: `iface-mini-port ${pUp ? 'up' : ''}`.trim(),
                        style: { fontSize: '12px', padding: '3px 8px', borderRadius: '7px' },
                      },
                      formatPortLabel(p)
                    );
                  })
                )
              : null;
            const tags = [];
            if (isBridge && d.igmp_snooping) tags.push(renderBadge('info', 'IGMP 监听'));
            if (isBridge && d.vlan_filtering) tags.push(renderBadge('warn', 'VLAN 过滤'));
            return h(
              'div',
              { style: { display: 'flex', flexDirection: 'column', gap: '4px' } },
              h('div', { class: 'row', style: { gap: '8px' } }, h('strong', { class: 'mono', style: { fontSize: '14px' } }, d.name), ...tags),
              strip
            );
          },
        },
        {
          key: 'type',
          label: '设备类型',
          render: (d) => {
            const meta = deviceTypeLabel(d.type, d.name);
            return renderBadge(meta.tone, meta.label);
          },
        },
        {
          key: 'mac',
          label: 'MAC 地址',
          mono: true,
          render: (d) => (d.mac ? String(d.mac).toUpperCase() : '--'),
        },
        {
          key: 'mtu',
          label: 'MTU',
          mono: true,
          render: (d) => (d.mtu != null ? String(d.mtu) : '--'),
        },
        {
          key: 'operstate',
          label: '链路与速率',
          render: (d) => {
            const st = String(d.operstate || '').toLowerCase();
            const isUp = d.carrier === true || st === 'up';
            const isDown = d.carrier === false || st === 'down';
            const label = isUp ? '已连接' : isDown ? '未连接' : '未采集';
            return h(
              'div',
              { class: 'row', style: { gap: '8px' } },
              renderBadge(isUp ? 'ok' : 'muted', label),
              d.speed ? h('span', { class: 'mono', style: { fontSize: '12.5px', fontWeight: '600', color: 'var(--ink-2)' } }, String(d.speed)) : null
            );
          },
        },
        {
          key: 'rx_bytes',
          label: '收发流量',
          mono: true,
          render: (d) => {
            if (d.rx_bytes == null && d.tx_bytes == null) return h('span', { style: { color: 'var(--muted)' } }, '--');
            return h(
              'span',
              { style: { fontSize: '13px', fontVariantNumeric: 'tabular-nums' } },
              h('span', { style: { color: 'var(--blue)', fontWeight: '600' } }, `↓ ${fmtBytes(d.rx_bytes)}`),
              h('span', { style: { color: 'var(--muted)', margin: '0 6px' } }, '/'),
              h('span', { style: { color: 'var(--green)', fontWeight: '600' } }, `↑ ${fmtBytes(d.tx_bytes)}`)
            );
          },
        },
        {
          key: 'actions',
          label: '操作',
          align: 'right',
          render: (d) =>
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm btn-primary',
                disabled: isReplay,
                onClick: () => openConfigureDeviceModal(ctx, d, devices, onReload),
              },
              '配置…'
            ),
        },
      ],
      devices,
      '未检测到可配置的网络设备'
    )
  );
}

function renderGlobalsPanel(ctx, data, onReload) {
  const isReplay = ctx.api.isReplayMode();
  const globals = data.globals || {};
  const draft = {
    ula_prefix: globals.ula_prefix || '',
    packet_steering: String(
      globals.packet_steering === true
        ? '1'
        : globals.packet_steering === false
          ? '0'
          : (globals.packet_steering ?? '0')
    ),
    steering_flows: globals.steering_flows != null ? String(globals.steering_flows) : '',
    dhcp_default_duid: globals.dhcp_default_duid || '',
  };

  const errHost = h('div', null);
  const ulaIn = h('input', {
    type: 'text',
    class: 'input mono',
    style: { flex: '1', minWidth: '0' },
    value: draft.ula_prefix,
    placeholder: '例如 fd00:1234:5678::/48（留空禁用 ULA）',
    disabled: isReplay,
    onInput: () => { draft.ula_prefix = ulaIn.value.trim(); },
  });

  const genBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm',
      style: { flex: 'none' },
      disabled: isReplay,
      onClick: () => {
        draft.ula_prefix = generateRandomUla();
        ulaIn.value = draft.ula_prefix;
      },
    },
    '随机生成'
  );

  const steerSel = h(
    'select',
    {
      class: 'select',
      disabled: isReplay,
      onChange: () => { draft.packet_steering = steerSel.value; },
    },
    ...[
      ['0', '禁用 (0)'],
      ['1', '启用 - 默认多核均衡 (1)'],
      ['2', '启用 - 全核心数据包引导 (2)'],
    ].map(([val, lbl]) => h('option', { value: val, selected: draft.packet_steering === val }, lbl))
  );

  const flowsIn = h('input', {
    type: 'number',
    class: 'input mono',
    min: '0',
    max: '65536',
    value: draft.steering_flows,
    placeholder: '留空或 0 表示自动（推荐 128）',
    disabled: isReplay,
    onInput: () => { draft.steering_flows = flowsIn.value.trim(); },
  });

  const duidIn = h('input', {
    type: 'text',
    class: 'input mono',
    value: draft.dhcp_default_duid,
    placeholder: '可选，留空由系统自动生成',
    disabled: isReplay,
    onInput: () => { draft.dhcp_default_duid = duidIn.value.trim(); },
  });

  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      disabled: isReplay,
      onClick: async () => {
        clearEl(errHost);
        if (draft.ula_prefix && !draft.ula_prefix.includes(':')) {
          errHost.appendChild(renderAlert('warn', 'ULA 前缀格式无效', '请输入合法的 IPv6 前缀，例如 fd00:1234:5678::/48'));
          return;
        }
        if (draft.steering_flows !== '') {
          const n = Number(draft.steering_flows);
          if (!Number.isInteger(n) || n < 0 || n > 65536) {
            errHost.appendChild(renderAlert('warn', '参数无效', '引导流表容量必须为 0 ~ 65536 之间的整数'));
            return;
          }
        }
        const payload = {
          action: 'save_globals',
          ula_prefix: draft.ula_prefix,
          packet_steering: draft.packet_steering,
          dhcp_default_duid: draft.dhcp_default_duid,
        };
        if (draft.steering_flows !== '') {
          payload.steering_flows = Number(draft.steering_flows);
        }

        saveBtn.disabled = true;
        saveBtn.textContent = '保存中…';
        try {
          await ctx.api.post('/api/v2/wan/interfaces', payload);
          ctx.store.toast('全局网络选项已保存并应用', 'ok');
          await onReload();
        } catch (err) {
          errHost.appendChild(renderErrorBox('保存全局网络选项失败', err));
          saveBtn.disabled = isReplay;
          saveBtn.textContent = '保存全局网络选项';
        }
      },
    },
    '保存全局网络选项'
  );

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '全局网络选项'),
      renderBadge('info', 'network.globals')
    ),
    h(
      'div',
      { class: 'stack', style: { gap: '16px' } },
      errHost,
      h(
        'div',
        { class: 'grid-2', style: { gap: '18px 24px', alignItems: 'start' } },
        renderField(
          'IPv6 ULA 前缀',
          h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '8px' } }, ulaIn, genBtn),
          '用于局域网设备间的固定内网 IPv6 通信，不依赖运营商公网前缀'
        ),
        renderField(
          '数据包引导 (Packet Steering)',
          steerSel,
          '将软件转发数据包分发到多颗 CPU 核心以提升吞吐与降低抖动'
        ),
        renderField(
          '引导流表条目数',
          flowsIn,
          '每队列 RPS 流表容量，留空或填 0 使用系统默认值'
        ),
        renderField(
          'DHCPv6 默认 DUID',
          duidIn,
          '自定义 DHCPv6 客户端唯一标识符，通常留空即可'
        )
      ),
      renderAlert(
        'info',
        '生效说明',
        '修改全局网络选项后将自动写入网络配置并重载网络服务，通常仅需 1~2 秒即可平滑生效。'
      )
    ),
    h(
      'div',
      { class: 'spread' },
      h('span', null, isReplay ? '只读回放模式下不可保存修改' : '更改将同步生效于内核网络栈'),
      saveBtn
    )
  );
}

export async function renderInterfacesTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const isReplay = ctx.api.isReplayMode();

  let data = null;

  async function loadAndRender() {
    clearEl(wrap);
    try {
      data = await ctx.api.get('/api/v2/wan/interfaces');
    } catch (err) {
      wrap.appendChild(renderErrorBox('无法获取网络接口信息', err));
      return;
    }

    const devices = normalizeDevices(data);
    const ifaces = (data.interfaces || []).filter((i) => i && i.name !== 'loopback');

    const topBar = h(
      'div',
      { class: 'spread' },
      h(
        'div',
        { class: 'scenario-pills', role: 'tablist', 'aria-label': '网络接口视图切换' },
        ...SUB_TABS.map((tab) =>
          h(
            'button',
            {
              type: 'button',
              role: 'tab',
              class: `scenario-pill ${activeSubTab === tab.id ? 'active' : ''}`.trim(),
              'aria-selected': activeSubTab === tab.id ? 'true' : 'false',
              onClick: () => {
                if (activeSubTab === tab.id) return;
                activeSubTab = tab.id;
                renderActiveBody();
              },
            },
            tab.label
          )
        )
      ),
      h(
        'div',
        { class: 'row' },
        isReplay ? renderBadge('info', '只读回放') : null,
        renderBadge('muted', `接口 ${ifaces.length} · 设备 ${devices.length}`),
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm',
            onClick: () => loadAndRender(),
          },
          '刷新'
        )
      )
    );

    const bodySlot = h('div', { class: 'stack' });

    function renderActiveBody() {
      const tabButtons = topBar.firstChild?.children || [];
      for (let i = 0; i < SUB_TABS.length; i += 1) {
        const btn = tabButtons[i];
        if (!btn) continue;
        const isAct = SUB_TABS[i].id === activeSubTab;
        btn.className = `scenario-pill ${isAct ? 'active' : ''}`.trim();
        btn.setAttribute('aria-selected', isAct ? 'true' : 'false');
      }
      clearEl(bodySlot);
      if (activeSubTab === 'interfaces') {
        bodySlot.appendChild(renderInterfacesPanel(ctx, data, devices, loadAndRender));
      } else if (activeSubTab === 'devices') {
        bodySlot.appendChild(renderDevicesPanel(ctx, devices, loadAndRender));
      } else {
        bodySlot.appendChild(renderGlobalsPanel(ctx, data, loadAndRender));
      }
    }

    wrap.appendChild(topBar);
    wrap.appendChild(bodySlot);
    renderActiveBody();
  }

  await loadAndRender();
  return wrap;
}
