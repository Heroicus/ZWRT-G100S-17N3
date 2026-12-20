// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Clean Navigation Registry (Single-Level Sidebar, All 45 Canonical Deep-Links Preserved)

import { h, renderAlert, renderCard, renderSectionHeader } from './ui-kit.js';

export const NAV_DOMAINS = [
  {
    id: 'F1',
    menuId: 'M1',
    key: 'overview',
    title: '网络总览',
    icon: 'grid',
    group: 'main',
    defaultSub: 'overview',
    routes: [
      { id: 'overview', route: 'overview', title: '网络总览' },
      { id: 'timemachine', route: 'overview/timemachine', title: '运行回放' },
      { id: 'resources', route: 'overview/resources', title: '系统资源' },
      { id: 'connections', route: 'overview/connections', title: '连接列表' },
    ],
  },
  {
    id: 'F3',
    menuId: 'M3',
    key: 'clients',
    title: '终端管理',
    icon: 'clients',
    group: 'main',
    defaultSub: 'list',
    routes: [
      { id: 'list', route: 'clients/list', title: '在线终端' },
      { id: 'policy', route: 'clients/policy', title: '终端管控' },
    ],
  },
  {
    id: 'F4',
    menuId: 'M4',
    key: 'traffic',
    title: '流控与加速',
    icon: 'sliders',
    group: 'main',
    defaultSub: 'qos',
    routes: [
      { id: 'routing', route: 'traffic/routing', title: '策略分流' },
      { id: 'qos', route: 'traffic/qos', title: '智能 QoS' },
      { id: 'lowlat', route: 'traffic/lowlat', title: '低延迟加速' },
      { id: 'apps', route: 'traffic/apps', title: '应用识别' },
    ],
    subAliases: { limits: 'limits' },
  },
  {
    id: 'F2',
    menuId: 'M2',
    key: 'wan',
    title: '宽带与光口',
    icon: 'globe',
    group: 'net',
    defaultSub: 'pon',
    routes: [
      { id: 'pon', route: 'wan/pon', title: '光模块与 PON' },
      { id: 'multiwan', route: 'wan/multiwan', title: '多线与拨号' },
      { id: 'ipv6', route: 'wan/ipv6', title: 'IPv6 设置' },
      { id: 'iptv', route: 'wan/iptv', title: 'IPTV 专网' },
      { id: 'interfaces', route: 'wan/interfaces', title: '网络接口' },
    ],
    subAliases: { usb: 'usb' },
  },
  {
    id: 'F5',
    menuId: 'M5',
    key: 'wireless',
    title: '无线与组网',
    icon: 'wifi',
    group: 'net',
    defaultSub: 'radios',
    routes: [
      { id: 'wifi7', route: 'wireless/wifi7', title: 'Wi-Fi 7 与射频' },
      { id: 'fttr', route: 'wireless/fttr', title: 'FTTR 从光猫' },
      { id: 'roam', route: 'wireless/roam', title: 'Mesh 与漫游' },
      { id: 'spectrum', route: 'wireless/spectrum', title: '信道分析' },
    ],
    subAliases: { radios: 'radios', ssids: 'ssids', mesh: 'mesh', roaming: 'roaming' },
  },
  {
    id: 'F6',
    menuId: 'M6',
    key: 'security',
    title: '安全与 VPN',
    icon: 'shield',
    group: 'net',
    defaultSub: 'firewall',
    routes: [
      { id: 'firewall', route: 'security/firewall', title: '防火墙' },
      { id: 'nat', route: 'security/nat', title: '端口转发' },
      { id: 'vpn', route: 'security/vpn', title: 'IPsec 与 VPN' },
      { id: 'access', route: 'security/access', title: '访问安全' },
    ],
    subAliases: { rules: 'rules', ipsec: 'ipsec', wireguard: 'wireguard' },
  },
  {
    id: 'F7',
    menuId: 'M7',
    key: 'services',
    title: '内网服务',
    icon: 'layers',
    group: 'net',
    defaultSub: 'dhcp',
    routes: [
      { id: 'lan', route: 'services/lan', title: '局域网设置' },
      { id: 'devices', route: 'services/devices', title: '网口与设备' },
      { id: 'dhcp', route: 'services/dhcp', title: 'DHCP 与绑定' },
      { id: 'dns', route: 'services/dns', title: 'DNS 设置' },
      { id: 'apps', route: 'services/apps', title: 'DDNS 与共享' },
      { id: 'storage', route: 'services/storage', title: 'USB 存储' },
      { id: 'tools', route: 'services/tools', title: '网络工具箱' },
      { id: 'terminal', route: 'services/terminal', title: '终端与文件' },
    ],
    subAliases: { routes: 'routes', ddns: 'ddns', upnp: 'upnp' },
  },
  {
    id: 'F9',
    menuId: 'M9',
    key: 'system',
    title: '系统设置',
    icon: 'settings',
    group: 'sys',
    defaultSub: 'ota',
    routes: [
      { id: 'setup', route: 'system/setup', title: '初始化向导' },
      { id: 'general', route: 'system/general', title: '常规设置' },
      { id: 'ledger', route: 'system/ledger', title: '配置记录' },
      { id: 'artifacts', route: 'system/artifacts', title: '备份恢复' },
      { id: 'ota', route: 'system/ota', title: '固件升级' },
      { id: 'extensions', route: 'system/extensions', title: '软件包' },
      { id: 'services', route: 'system/services', title: '系统服务' },
      { id: 'cron', route: 'system/cron', title: '计划任务' },
      { id: 'processes', route: 'system/processes', title: '系统进程' },
      { id: 'logs', route: 'system/logs', title: '系统日志' },
      { id: 'maintenance', route: 'system/maintenance', title: '重启与维护' },
    ],
    subAliases: { packages: 'packages', transactions: 'transactions' },
  },
  {
    id: 'F8',
    menuId: 'M8',
    key: 'lab',
    title: '硬件诊断',
    icon: 'flask',
    group: 'sys',
    defaultSub: 'blackbox',
    routes: [
      { id: 'experiments', route: 'lab/experiments', title: '性能对比' },
      { id: 'probe', route: 'lab/probe', title: '链路探针' },
      { id: 'verdicts', route: 'lab/verdicts', title: '测试记录' },
    ],
    subAliases: { blackbox: 'blackbox', ab: 'ab', hwdiag: 'hwdiag' },
  },
];

export const SIDEBAR_SUBMENUS = {
  overview: [
    { route: 'overview', title: '运行总览' },
    { route: 'overview/connections', title: '活跃连接' },
    { route: 'overview/resources', title: '系统资源' },
    { route: 'overview/timemachine', title: '运行回放' },
  ],
  clients: [
    { route: 'clients/list', title: '在线终端' },
    { route: 'clients/policy', title: '分组与管控' },
  ],
  traffic: [
    { route: 'traffic/qos', title: '智能 QoS' },
    { route: 'traffic/apps', title: '应用识别' },
    { route: 'traffic/limits', title: '单机硬件限速' },
    { route: 'traffic/routing', title: '策略分流' },
  ],
  wan: [
    { route: 'wan/pon', title: '光模块与 PON' },
    { route: 'wan/multiwan', title: '多线与拨号' },
    { route: 'wan/interfaces', title: '网络接口' },
    { route: 'wan/iptv', title: 'IPTV 专网' },
  ],
  wireless: [
    { route: 'wireless/radios', title: 'Wi-Fi 设置' },
    { route: 'wireless/roaming', title: '无缝漫游' },
    { route: 'wireless/mesh', title: 'Mesh 组网' },
    { route: 'wireless/fttr', title: 'FTTR 从光猫' },
  ],
  security: [
    { route: 'security/firewall', title: '防火墙' },
    { route: 'security/nat', title: '端口转发' },
    { route: 'security/vpn', title: 'IPsec / VPN' },
    { route: 'security/ddnsto', title: 'DDNSTO 远程控制' },
    { route: 'security/access', title: '访问安全' },
  ],
  services: [
    { route: 'services/dhcp', title: 'DHCP 与邻居' },
    { route: 'services/dns', title: 'DNS 设置' },
    { route: 'services/lan', title: '局域网与路由' },
    { route: 'services/ddns', title: 'DDNS / UPnP' },
    { route: 'services/storage', title: '存储与共享' },
    { route: 'services/tools', title: '网络工具箱' },
  ],
  system: [
    { route: 'system/setup', title: '初始化向导（光猫/路由）' },
    { route: 'system/ota', title: '常规与固件' },
    { route: 'system/extensions', title: '软件包管理' },
    { route: 'system/services', title: '系统服务' },
    { route: 'system/logs', title: '系统日志' },
    { route: 'system/backup', title: '备份恢复' },
    { route: 'system/maintenance', title: '重启维护' },
  ],
  lab: [
    { route: 'lab/hwdiag', title: '硬件引擎诊断' },
    { route: 'lab/blackbox', title: '17 分钟运行黑匣子' },
  ],
};

const SIDEBAR_SUB_ALIASES = {
  'overview/overview': 'overview',
  'traffic/lowlat': 'traffic/qos',
  'wan/ipv6': 'wan/interfaces',
  'wan/usb': 'wan/multiwan',
  'wireless/ssids': 'wireless/radios',
  'wireless/wifi7': 'wireless/radios',
  'wireless/spectrum': 'wireless/radios',
  'wireless/roam': 'wireless/roaming',
  'security/rules': 'security/firewall',
  'security/ipsec': 'security/vpn',
  'security/wireguard': 'security/vpn',
  'services/routes': 'services/lan',
  'services/apps': 'services/ddns',
  'services/upnp': 'services/ddns',
  'services/devices': 'services/dhcp',
  'services/terminal': 'services/tools',
  'system/artifacts': 'system/backup',
  'system/processes': 'system/logs',
  'system/cron': 'system/maintenance',
  'system/general': 'system/ota',
  'system/ledger': 'system/ota',
  'system/packages': 'system/extensions',
  'system/transactions': 'system/backup',
  'lab/experiments': 'lab/hwdiag',
  'lab/probe': 'lab/hwdiag',
  'lab/verdicts': 'lab/hwdiag',
  'lab/ab': 'lab/hwdiag',
};

export function resolveSidebarSubItem(domainKey, subRoute) {
  const list = SIDEBAR_SUBMENUS[domainKey] || [];
  if (!list.length) return null;
  const raw = subRoute && subRoute !== domainKey ? `${domainKey}/${subRoute}` : domainKey;
  const target = SIDEBAR_SUB_ALIASES[raw] || raw;
  return list.find((it) => it.route === target) || list[0];
}

const VIEW_LOADERS = {
  overview: () => import('../views/overview/index.js'),
  clients: () => import('../views/clients/index.js'),
  traffic: () => import('../views/traffic/index.js'),
  wan: () => import('../views/wan/index.js'),
  wireless: () => import('../views/wireless/index.js'),
  security: () => import('../views/security/index.js'),
  services: () => import('../views/services/index.js'),
  system: () => import('../views/system/index.js'),
  lab: () => import('../views/lab/index.js'),
};

export function findDomain(key) {
  return NAV_DOMAINS.find((d) => d.key === key) || NAV_DOMAINS[0];
}

export function getAllCanonicalRoutes() {
  const out = [];
  for (const d of NAV_DOMAINS) {
    for (const r of d.routes) {
      out.push({ domain: d.key, menuId: d.menuId, domainTitle: d.title, ...r });
    }
  }
  return out;
}

const EXTRA_SEARCH_ENTRIES = [
  { domain: 'system', domainTitle: '系统设置', route: 'system/setup', title: '初始化设置向导（光猫模式 / 路由模式）', keywords: '初始化 设置 向导 光猫 路由 pon loid sn 注册 wan 2.5g pppoe dhcp 宽带 设置' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'traffic/limits', title: '单机硬件限速', keywords: '限速 速率 上行 下行 配额' },
  { domain: 'wan', domainTitle: '宽带与光口', route: 'wan/interfaces', title: '网络接口 / 设备 / 全局网络选项', keywords: '接口 设备 网桥 lan wan wan6 pppoe ipv6 pd' },
  { domain: 'wan', domainTitle: '宽带与光口', route: 'wan/multiwan', title: 'PPPoE 拨号与多线负载', keywords: '宽带 拨号 pppoe 多拨 重拨 账号 密码' },
  { domain: 'wireless', domainTitle: '无线与组网', route: 'wireless/radios', title: 'Wi-Fi 设置 (SSID / MLO / 射频)', keywords: 'wifi ssid 密码 名称 信道 频宽 功率 mlo mru 射频 2.4g 5g 访客' },
  { domain: 'security', domainTitle: '安全与 VPN', route: 'security/ddnsto', title: 'DDNSTO 远程控制', keywords: 'ddnsto 远程控制 内网穿透 webdav' },
  { domain: 'security', domainTitle: '安全与 VPN', route: 'security/rules', title: '防火墙自定义规则', keywords: '防火墙 规则 端口 放行 拦截' },
  { domain: 'security', domainTitle: '安全与 VPN', route: 'security/nat', title: 'NAT 端口转发与映射', keywords: '端口转发 端口映射 nat dmz' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/routes', title: '静态路由与策略路由', keywords: '路由 静态路由 网关 路由表' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/ddns', title: 'DDNS 动态域名', keywords: 'ddns 动态域名 域名' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/upnp', title: 'UPnP / NAT-PMP 映射', keywords: 'upnp natpmp 自动映射' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/storage', title: '存储与共享 (USB / SMB)', keywords: '存储 共享 usb 磁盘 挂载 smb ksmbd samba' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/extensions', title: '软件包管理 (APK)', keywords: '软件包 插件 apk 安装 卸载 升级 源' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/maintenance', title: '重启路由器与系统维护', keywords: '重启 恢复出厂 关机 维护' },
];

export function getSearchableRoutes() {
  const seen = new Set();
  const out = [];
  for (const item of EXTRA_SEARCH_ENTRIES) {
    seen.add(item.route);
    out.push(item);
  }
  for (const r of getAllCanonicalRoutes()) {
    if (!seen.has(r.route)) out.push({ ...r, keywords: '' });
  }
  return out;
}

export function parseHash(rawHash) {
  const clean = String(rawHash || '').replace(/^#?\/?/, '').trim();
  if (!clean) {
    return { domain: 'overview', subRoute: 'overview', hash: '#overview' };
  }
  const [seg0, ...rest] = clean.split('/').filter(Boolean);
  const dom = NAV_DOMAINS.find((d) => d.key === seg0);
  if (!dom) {
    return { domain: 'overview', subRoute: 'overview', hash: '#overview' };
  }
  const sub = rest.join('/') || dom.defaultSub;
  const canonicalHash = sub && sub !== dom.key ? `#${dom.key}/${sub}` : `#${dom.key}`;
  return { domain: dom.key, subRoute: sub, hash: canonicalHash };
}

function renderFallbackView(domainMeta, subRoute, err) {
  return h(
    'div',
    { class: 'stack' },
    renderSectionHeader(domainMeta.title, '页面加载失败'),
    renderCard(
      '加载异常',
      h(
        'div',
        { class: 'stack' },
        renderAlert('warn', '当前模块未能加载，请刷新页面重试。', err ? String(err?.message || err) : '')
      )
    )
  );
}

export async function renderDomainRoute(ctx, domainKey, subRoute) {
  const meta = findDomain(domainKey);
  const loader = VIEW_LOADERS[meta.key];
  if (!loader) {
    return renderFallbackView(meta, subRoute, new Error(`Unknown domain: ${domainKey}`));
  }
  try {
    const mod = await loader();
    if (!mod || typeof mod.renderView !== 'function') {
      return renderFallbackView(meta, subRoute, new Error('Missing export renderView'));
    }
    return await mod.renderView(ctx, subRoute || meta.defaultSub);
  } catch (err) {
    return renderFallbackView(meta, subRoute, err);
  }
}
