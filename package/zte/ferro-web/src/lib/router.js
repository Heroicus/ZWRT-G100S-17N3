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
    subAliases: { limits: 'limits', history: 'history' },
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
    title: '安全与代理',
    icon: 'shield',
    group: 'net',
    defaultSub: 'proxy',
    routes: [
      { id: 'firewall', route: 'security/firewall', title: '防火墙' },
      { id: 'nat', route: 'security/nat', title: '端口转发' },
      { id: 'vpn', route: 'security/vpn', title: 'IPsec 与 VPN' },
      { id: 'access', route: 'security/access', title: '访问安全' },
    ],
    subAliases: { rules: 'rules', ipsec: 'ipsec', wireguard: 'wireguard', proxy: 'proxy', portal: 'portal', pppoe: 'pppoe' },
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
    subAliases: { routes: 'routes', ddns: 'ddns', upnp: 'upnp', socat: 'socat', access: 'access', 'access-pppoe': 'access-pppoe' },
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
    defaultSub: 'hwdiag',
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
  ],
  clients: [
    { route: 'clients/list', title: '在线终端' },
    { route: 'clients/policy', title: '分组与管控' },
  ],
  traffic: [
    { route: 'traffic/qos', title: '智能流控' },
    { route: 'traffic/apps', title: '应用管控' },
    { route: 'traffic/history', title: '流量统计' },
  ],
  wan: [
    { route: 'wan/pon', title: '光模块与 PON' },
    { route: 'wan/multiwan', title: '多线与分流' },
    { route: 'wan/interfaces', title: '接口与端口' },
    { route: 'wan/iptv', title: 'IPTV 专网' },
  ],
  wireless: [
    { route: 'wireless/radios', title: 'Wi-Fi 设置' },
    { route: 'wireless/mesh', title: 'Mesh 组网' },
    { route: 'wireless/roaming', title: '无缝漫游' },
    { route: 'wireless/fttr', title: 'FTTR 从光猫' },
  ],
  security: [
    { route: 'security/proxy', title: '全局代理' },
    { route: 'security/vpn', title: 'VPN 组网' },
    { route: 'security/firewall', title: '防火墙' },
    { route: 'security/nat', title: '端口转发' },
    { route: 'security/access', title: '访问与远程' },
  ],
  services: [
    { route: 'services/dhcp', title: 'DHCP 与绑定' },
    { route: 'services/dns', title: 'DNS 策略' },
    { route: 'services/lan', title: '局域网与路由' },
    { route: 'services/access', title: '接入认证' },
    { route: 'services/ddns', title: 'DDNS 与转发' },
    { route: 'services/storage', title: '存储与共享' },
    { route: 'services/tools', title: '网络工具箱' },
  ],
  system: [
    { route: 'system/ota', title: '常规与更新' },
    { route: 'system/extensions', title: '软件商店' },
    { route: 'system/services', title: '服务与计划' },
    { route: 'system/logs', title: '日志与进程' },
    { route: 'system/backup', title: '备份与账本' },
  ],
  lab: [
    { route: 'lab/hwdiag', title: '硬件引擎' },
    { route: 'lab/blackbox', title: '17 分钟黑匣子' },
  ],
};

const CROSS_DOMAIN_REDIRECTS = {
  'overview/timemachine': { domain: 'lab', subRoute: 'blackbox', hash: '#lab/blackbox' },
  'traffic/limits': { domain: 'clients', subRoute: 'list', hash: '#clients/list' },
  'traffic/routing': { domain: 'wan', subRoute: 'multiwan', hash: '#wan/multiwan', initialTab: 'routes' },
  'security/portal': { domain: 'services', subRoute: 'access', hash: '#services/access' },
  'security/pppoe': { domain: 'services', subRoute: 'access-pppoe', hash: '#services/access-pppoe' },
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
  'security/ddnsto': 'security/access',
  'services/routes': 'services/lan',
  'services/devices': 'services/lan',
  'services/access-pppoe': 'services/access',
  'services/apps': 'services/ddns',
  'services/upnp': 'services/ddns',
  'services/socat': 'services/ddns',
  'services/terminal': 'services/tools',
  'system/setup': 'system/ota',
  'system/artifacts': 'system/backup',
  'system/maintenance': 'system/backup',
  'system/transactions': 'system/backup',
  'system/processes': 'system/logs',
  'system/cron': 'system/services',
  'system/general': 'system/ota',
  'system/ledger': 'system/backup',
  'system/packages': 'system/extensions',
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
  { domain: 'system', domainTitle: '系统设置', route: 'system/setup', title: '一键满速配置向导', keywords: '新手 向导 一键 优化 满速 提速 跑不满 千兆 2.5g 初始化' },
  { domain: 'clients', domainTitle: '终端管理', route: 'clients/list', title: '在线终端与硬件限速', keywords: '设备 终端 限速 速率 上行 下行 配额 黑名单 mac' },
  { domain: 'clients', domainTitle: '终端管理', route: 'clients/policy', title: '终端分组、连接数与分时段管控', keywords: '分组 管控 策略 连接数 connlimit 分时段 定时 断网' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'traffic/qos', title: '智能流控与低延迟加速', keywords: 'qos sqm 延迟 游戏 满速 流控 队列' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'traffic/apps', title: '应用识别与 L7 管控', keywords: '应用 识别 拦截 限速 自定义 协议 微信 抖音 游戏' },
  { domain: 'traffic', domainTitle: '流控与加速', route: 'traffic/history', title: '流量统计与排行榜 (24h/7d/30d)', keywords: '流量 报表 统计 排行 导出 csv 历史' },
  { domain: 'wan', domainTitle: '宽带与光口', route: 'wan/pon', title: '光模块、PON 注册与光衰', keywords: '光猫 pon gpon xgpon epon loid sn 光功率 光衰' },
  { domain: 'wan', domainTitle: '宽带与光口', route: 'wan/multiwan', title: '多线拨号、负载均衡与运营商分流', keywords: '宽带 拨号 pppoe 多拨 重拨 电信 联通 移动 教育网 权重 均衡 分流' },
  { domain: 'wan', domainTitle: '宽带与光口', route: 'wan/interfaces', title: '接口与端口 (IPv6 / SFP / LAN)', keywords: '接口 设备 网桥 lan wan wan6 ipv6 pd sfp 2.5g' },
  { domain: 'wireless', domainTitle: '无线与组网', route: 'wireless/radios', title: 'Wi-Fi 7 MLO 与射频信道设置', keywords: 'wifi ssid 密码 名称 信道 频宽 功率 mlo mru 射频 2.4g 5g 访客 频谱' },
  { domain: 'wireless', domainTitle: '无线与组网', route: 'wireless/mesh', title: 'Mesh 组网与拓扑管理', keywords: 'mesh 组网 子路由 回程 配对 纳管 prplmesh' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/proxy', title: '全局代理 (IPsec 硬件加速 / Sing-box / Xray / Mihomo)', keywords: '全局 代理 梯子 ipsec 分流 sing-box xray mihomo tproxy' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/vpn', title: 'VPN 组网 (WireGuard / IPsec)', keywords: 'vpn wireguard ipsec 隧道 异地组网' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/firewall', title: '防火墙与自定义规则', keywords: '防火墙 规则 端口 放行 拦截' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/nat', title: '端口转发与 DMZ', keywords: '端口转发 端口映射 nat dmz' },
  { domain: 'security', domainTitle: '安全与代理', route: 'security/access', title: '访问安全、SSH 与 DDNSTO 远程控制', keywords: '访问 密码 会话 ssh ddnsto 远程控制 内网穿透' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/dhcp', title: 'DHCP 与静态 IP 绑定', keywords: 'dhcp 静态绑定 租约 arp 邻居' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/dns', title: 'DNS 策略与上游解析', keywords: 'dns 解析 缓存 上游 doh' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/lan', title: '局域网网段与静态路由', keywords: 'lan 局域网 静态路由 网关 路由表' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/access', title: '接入认证 (访客 Portal / PPPoE 服务器)', keywords: 'portal 访客 认证 门户 授权码 pppoe 拨号 服务器 账号' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/ddns', title: 'DDNS 动态域名与 UPnP 映射', keywords: 'ddns 动态域名 upnp natpmp 自动映射' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/socat', title: 'IPv4/IPv6 端口转发 (socat)', keywords: 'socat ipv6 ipv4 端口转发 转发 映射 穿透' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/storage', title: '存储与共享 (USB / SMB / 远程 CIFS)', keywords: '存储 共享 usb 磁盘 挂载 smb ksmbd samba cifs 文件' },
  { domain: 'services', domainTitle: '内网服务', route: 'services/tools', title: '网络工具箱 (Ping / 路由追踪 / 终端)', keywords: 'ping traceroute nslookup 诊断 终端 ttyd' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/ota', title: '常规设置与固件在线升级 (OTA)', keywords: '常规 主机名 时区 固件 升级 ota 刷机' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/extensions', title: '软件商店与中文插件管理', keywords: '软件商店 软件包 插件 apk 安装 卸载 升级 tailscale zerotier frpc aria2' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/services', title: '系统服务与计划任务 (Cron)', keywords: '服务 启动项 计划任务 cron 定时重启' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/logs', title: '系统日志与运行进程', keywords: '日志 内核 进程 内存 排查' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/backup', title: '配置备份、恢复与重启维护', keywords: '备份 恢复 重启 恢复出厂 维护' },
  { domain: 'system', domainTitle: '系统设置', route: 'system/ledger', title: '事务账本与配置回滚', keywords: '事务 账本 回滚 保护 8域 tx ledger rollback' },
  { domain: 'lab', domainTitle: '硬件诊断', route: 'lab/hwdiag', title: '硬件引擎与 SEC 硬解诊断', keywords: 'npu 硬件加速 zcam sec 加密 引擎 诊断 链路' },
  { domain: 'lab', domainTitle: '硬件诊断', route: 'lab/blackbox', title: '17 分钟运行黑匣子与回放', keywords: '黑匣子 回放 时间轴 冻结 故障 导出' },
];

export function getSearchableRoutes() {
  const seen = new Set();
  const out = [];
  for (const item of EXTRA_SEARCH_ENTRIES) {
    seen.add(item.route);
    out.push(item);
  }
  for (const d of NAV_DOMAINS) {
    for (const sub of SIDEBAR_SUBMENUS[d.key] || []) {
      if (!seen.has(sub.route)) {
        seen.add(sub.route);
        out.push({ domain: d.key, domainTitle: d.title, route: sub.route, title: sub.title, keywords: '' });
      }
    }
  }
  return out;
}

export function parseHash(rawHash) {
  const clean = String(rawHash || '').replace(/^#?\/?/, '').trim();
  if (!clean) {
    return { domain: 'overview', subRoute: 'overview', hash: '#overview' };
  }
  const qIdx = clean.indexOf('?');
  const pathPart = qIdx >= 0 ? clean.slice(0, qIdx) : clean;
  const query = qIdx >= 0 ? clean.slice(qIdx) : '';
  const [seg0, ...rest] = pathPart.split('/').filter(Boolean);
  const dom = NAV_DOMAINS.find((d) => d.key === seg0);
  if (!dom) {
    return { domain: 'overview', subRoute: 'overview', hash: '#overview' };
  }
  const sub = rest.join('/') || dom.defaultSub;
  const rawKey = sub && sub !== dom.key ? `${dom.key}/${sub}` : dom.key;
  if (CROSS_DOMAIN_REDIRECTS[rawKey]) {
    const redir = CROSS_DOMAIN_REDIRECTS[rawKey];
    return query ? { ...redir, hash: `${redir.hash}${query}` } : { ...redir };
  }
  const canonicalHash = sub && sub !== dom.key ? `#${dom.key}/${sub}` : `#${dom.key}`;
  return { domain: dom.key, subRoute: sub, hash: query ? `${canonicalHash}${query}` : canonicalHash };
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
