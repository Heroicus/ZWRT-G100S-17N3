// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Canonical 9-Domain x 45-Route Registry & Safe Dynamic View Loader
// Frequency-prioritized display order: [M1, M3, M4, M2, M5, M6, M7, M9, M8].

import { h, renderAlert, renderCard, renderSectionHeader } from './ui-kit.js';

export const NAV_DOMAINS = [
  {
    id: 'F1',
    menuId: 'M1',
    key: 'overview',
    title: '工作台总览',
    icon: 'grid',
    defaultSub: 'overview',
    routes: [
      { id: 'overview', route: 'overview', title: '全景工作台' },
      { id: 'timemachine', route: 'overview/timemachine', title: '黑匣子时光机' },
      { id: 'resources', route: 'overview/resources', title: '实时系统资源与内核状态' },
      { id: 'connections', route: 'overview/connections', title: '活跃连接明细' },
    ],
  },
  {
    id: 'F3',
    menuId: 'M3',
    key: 'clients',
    title: '终端全景',
    icon: 'clients',
    defaultSub: 'list',
    routes: [
      { id: 'list', route: 'clients/list', title: '终端全景监控' },
      { id: 'policy', route: 'clients/policy', title: '分组、时段与行为管控' },
    ],
  },
  {
    id: 'F4',
    menuId: 'M4',
    key: 'traffic',
    title: '智能分流与流控',
    icon: 'sliders',
    defaultSub: 'limits',
    routes: [
      { id: 'routing', route: 'traffic/routing', title: '多线负载均衡与策略分流' },
      { id: 'qos', route: 'traffic/qos', title: '智能流控、NPU 8 队列与精准限速' },
      { id: 'lowlat', route: 'traffic/lowlat', title: '游戏低延迟、AQL 与拥塞控制' },
      { id: 'apps', route: 'traffic/apps', title: '应用流量与 24h 统计历史' },
    ],
    subAliases: { limits: 'limits' },
  },
  {
    id: 'F2',
    menuId: 'M2',
    key: 'wan',
    title: '光接入与多线 WAN',
    icon: 'globe',
    defaultSub: 'pon',
    routes: [
      { id: 'pon', route: 'wan/pon', title: '光接入与光模块' },
      { id: 'multiwan', route: 'wan/multiwan', title: '多线 WAN 与 PPPoE 多拨' },
      { id: 'ipv6', route: 'wan/ipv6', title: 'IPv6 多前缀与策略' },
      { id: 'iptv', route: 'wan/iptv', title: 'IPTV 专网' },
      { id: 'interfaces', route: 'wan/interfaces', title: '通用网络接口与隧道协议' },
    ],
    subAliases: { usb: 'usb' },
  },
  {
    id: 'F5',
    menuId: 'M5',
    key: 'wireless',
    title: 'Wi-Fi 7 与全光组网',
    icon: 'wifi',
    defaultSub: 'radios',
    routes: [
      { id: 'wifi7', route: 'wireless/wifi7', title: '主路由无线、Wi-Fi 7 与多角色射频' },
      { id: 'fttr', route: 'wireless/fttr', title: 'FTTR 全光从猫（Mini-OLT）' },
      { id: 'roam', route: 'wireless/roam', title: 'Mesh 组网与无缝漫游' },
      { id: 'spectrum', route: 'wireless/spectrum', title: '无线信道分析与邻近 AP 扫描' },
    ],
    subAliases: { radios: 'radios', ssids: 'ssids', mesh: 'mesh', roaming: 'roaming' },
  },
  {
    id: 'F6',
    menuId: 'M6',
    key: 'security',
    title: '安全与 VPN',
    icon: 'shield',
    defaultSub: 'firewall',
    routes: [
      { id: 'firewall', route: 'security/firewall', title: '防火墙区域、规则、SNAT 与 IPSet' },
      { id: 'nat', route: 'security/nat', title: '端口映射、UPnP 与 DMZ' },
      { id: 'vpn', route: 'security/vpn', title: 'VPN 互联（IPsec SEC / WireGuard / XFRM）' },
      { id: 'access', route: 'security/access', title: 'ACL、管理会话、SSH 密钥与 HTTPS 访问' },
    ],
    subAliases: { rules: 'rules', ipsec: 'ipsec', wireguard: 'wireguard' },
  },
  {
    id: 'F7',
    menuId: 'M7',
    key: 'services',
    title: '内网服务与工具',
    icon: 'layers',
    defaultSub: 'dhcp',
    routes: [
      { id: 'lan', route: 'services/lan', title: 'LAN、VLAN 与静态/策略路由' },
      { id: 'devices', route: 'services/devices', title: '网桥、物理设备与网络全局参数' },
      { id: 'dhcp', route: 'services/dhcp', title: 'DHCPv4/v6 地址池、静态租约与高级选项' },
      { id: 'dns', route: 'services/dns', title: 'DNS 策略中心、记录与安全过滤' },
      { id: 'apps', route: 'services/apps', title: 'DDNS、SMB 共享、发现服务与 WOL' },
      { id: 'storage', route: 'services/storage', title: 'USB 存储、分区、挂载、CIFS、SMART 与 RAID' },
      { id: 'tools', route: 'services/tools', title: '网络排障工具箱（含 Nslookup 与轻量抓包）' },
      { id: 'terminal', route: 'services/terminal', title: '按需 Web 终端（ttyd）与文件交换' },
    ],
    subAliases: { routes: 'routes', ddns: 'ddns', upnp: 'upnp' },
  },
  {
    id: 'F9',
    menuId: 'M9',
    key: 'system',
    title: '系统维护与升级',
    icon: 'settings',
    defaultSub: 'ledger',
    routes: [
      { id: 'setup', route: 'system/setup', title: '首次初始化向导' },
      { id: 'general', route: 'system/general', title: '系统常规属性（主机名、时区、NTP、ZRAM、LED、CPUFreq）' },
      { id: 'ledger', route: 'system/ledger', title: '事务账本与配置漂移' },
      { id: 'artifacts', route: 'system/artifacts', title: '三制品、旧配置导入报告与跨板型迁移' },
      { id: 'ota', route: 'system/ota', title: '签名 OTA、本地固件升级与防砖恢复' },
      { id: 'extensions', route: 'system/extensions', title: 'APK 软件包、软件源密钥、D3 配额与兼容逃生舱' },
      { id: 'services', route: 'system/services', title: '启动项管理与 init.d 服务控制' },
      { id: 'cron', route: 'system/cron', title: '计划任务（crontab）' },
      { id: 'processes', route: 'system/processes', title: '系统进程监控' },
      { id: 'logs', route: 'system/logs', title: '系统日志、内核 dmesg 与日志转发配置' },
      { id: 'maintenance', route: 'system/maintenance', title: '诊断导出、重启与恢复出厂' },
    ],
    subAliases: { packages: 'packages', transactions: 'transactions' },
  },
  {
    id: 'F8',
    menuId: 'M8',
    key: 'lab',
    title: 'Ferro Lab',
    icon: 'flask',
    defaultSub: 'blackbox',
    routes: [
      { id: 'experiments', route: 'lab/experiments', title: '统计学实证实验台' },
      { id: 'probe', route: 'lab/probe', title: 'Ferro Probe 零安装终端协同' },
      { id: 'verdicts', route: 'lab/verdicts', title: '实证裁决账本' },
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
    renderSectionHeader(
      `${domainMeta.menuId} · ${domainMeta.title}`,
      `子路由: ${domainMeta.key}/${subRoute || domainMeta.defaultSub}`
    ),
    renderCard(
      '视图模块降级提示',
      h(
        'div',
        { class: 'stack' },
        renderAlert(
          'warn',
          `模块 src/views/${domainMeta.key}/index.js 暂不可用或加载失败`,
          '该提示确保工作台核心壳层可独立运行与构建；待对应业务视图模块落盘后刷新即可启用。'
        ),
        err ? h('pre', { class: 'code-block' }, String(err?.message || err)) : null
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
      return renderFallbackView(meta, subRoute, new Error('Missing export renderView(ctx, subRoute)'));
    }
    return await mod.renderView(ctx, subRoute || meta.defaultSub);
  } catch (err) {
    return renderFallbackView(meta, subRoute, err);
  }
}
