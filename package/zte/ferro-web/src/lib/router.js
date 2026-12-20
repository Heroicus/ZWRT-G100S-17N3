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
      { id: 'setup', route: 'system/setup', title: '初始化设置' },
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
