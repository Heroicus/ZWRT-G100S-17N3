// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M7 Intranet Services & Tools View Entry
// Sub-routes: dhcp, dns, routes, ddns, upnp, storage, tools (aliases: lan, devices, apps, terminal)

import {
  h,
  fmtDuration,
  renderAlert,
  renderCard,
  renderDataTable,
  renderSectionHeader,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';
import {
  appendChildren,
  boolBadge,
  fallbackReceipt,
  fetchFirst,
  fetchOptional,
  fieldBox,
  isReplay,
  mutBtn,
  pickList,
  renderApiErrorBox,
  renderKvGrid,
  renderReceiptStrip,
  renderReplayBanner,
  setChildren,
  toast,
} from './shared.js';
import { renderStoragePanel, renderToolsPanel } from './storage_tools.js';

const TABS = [
  { id: 'dhcp', label: 'DHCP 与邻居表' },
  { id: 'dns', label: 'DNS 策略' },
  { id: 'routes', label: '静态与策略路由' },
  { id: 'ddns', label: 'DDNS 动态域名' },
  { id: 'upnp', label: 'UPnP / NAT-PMP' },
  { id: 'storage', label: 'USB 存储与共享' },
  { id: 'tools', label: '工具箱与终端' },
];

function normalizeTab(subRoute) {
  const raw = String(subRoute || '').replace(/^#?\/?services\/?/, '').replace(/^\/+/, '').split('/')[0].toLowerCase();
  if (raw === 'lan' || raw === 'devices') return 'routes';
  if (raw === 'apps') return 'ddns';
  if (raw === 'terminal') return 'tools';
  return TABS.some((t) => t.id === raw) ? raw : 'dhcp';
}

async function renderDhcpPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 DHCPv4/v6 池、租约与 ARP/邻居表...'));
  let data;
  let lanData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/services/dhcp']);
    data = res.data || {};
    lanData = await fetchOptional(ctx, '/api/v2/services/lan');
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const pools = pickList(data, ['pools', 'dhcp_pools']);
  const staticLeases = pickList(data, ['static_leases', 'hosts']);
  const activeLeases = pickList(data, ['active_leases', 'leases']);
  const neighbors = pickList(data.neighbors || data.arp ? data : lanData || {}, ['neighbors', 'arp', 'ndp']);
  const rc = fallbackReceipt(data, 'DHCPv4/v6 与邻居表状态');
  const feedbackSlot = h('div');

  const hostIn = h('input', { class: 'input', placeholder: '主机名，如 nas-box', required: true });
  const macIn = h('input', { class: 'input mono', placeholder: 'AA:BB:CC:DD:EE:FF', required: true });
  const ipIn = h('input', { class: 'input mono', placeholder: '192.168.100.50', required: true });

  const bindStatic = async (name, mac, ip) => {
    try {
      await ctx.api.post('/api/v2/services/dhcp', { action: 'add_static_lease', name, mac, ip });
      toast(ctx, `静态租约 ${ip} (${mac}) 已提交`, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const poolCols = [
    { label: '接口', render: (r) => h('span', { class: 'mono' }, r.interface || r.name || 'lan') },
    { label: '起始 / 数量', mono: true, render: (r) => `${r.start ?? 100} / ${r.limit ?? 150}` },
    { label: '租期', mono: true, render: (r) => r.leasetime || '12h' },
    { label: 'DHCPv6 / RA', mono: true, render: (r) => `${r.dhcpv6 || 'server'} / ${r.ra || 'server'}` },
    { label: '状态', render: (r) => boolBadge(!r.ignore, '启用', '忽略') },
  ];

  const staticCols = [
    { label: '主机名', key: 'name' },
    { label: 'MAC 地址', key: 'mac', mono: true },
    { label: '固定 IPv4', key: 'ip', mono: true },
    { label: 'IPv6 后缀 / 标签', mono: true, render: (r) => r.hostid || r.tag || '--' },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          async () => {
            try {
              await ctx.api.post('/api/v2/services/dhcp', { action: 'delete_static_lease', mac: r.mac, ip: r.ip });
              toast(ctx, `已删除静态租约 ${r.ip}`, 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  const leaseCols = [
    { label: '主机名', render: (r) => r.hostname || r.name || '*' },
    { label: 'IP 地址', key: 'ip', mono: true },
    { label: 'MAC 地址', key: 'mac', mono: true },
    { label: '剩余租期', mono: true, render: (r) => (r.expires_in_s !== undefined ? fmtDuration(r.expires_in_s) : r.expires || '--') },
    { label: '快捷操作', render: (r) => mutBtn(ctx, '转为静态', () => bindStatic(r.hostname || r.ip, r.mac, r.ip)) },
  ];

  const neighCols = [
    { label: 'IP 地址', key: 'ip', mono: true },
    { label: 'MAC 地址', render: (r) => h('span', { class: 'mono' }, r.mac || '--') },
    { label: '接口', render: (r) => h('span', { class: 'mono' }, r.device || r.dev || '--') },
    { label: '邻居状态', render: (r) => h('span', { class: 'badge badge-muted mono' }, r.state || r.flags || '--') },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, 'DHCP 收据'),
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(165px, 1fr))', gap: '10px' } },
      renderStatTile('DHCP 地址池', String(pools.length), 'DHCPv4 + DHCPv6/RA', 'info'),
      renderStatTile('静态租约', String(staticLeases.length), '固定 IP 绑定', 'ok'),
      renderStatTile('活跃租约', String(activeLeases.length), '/tmp/dhcp.leases', 'info'),
      renderStatTile('ARP / NDP 邻居', String(neighbors.length), '实时内核邻居表', 'neutral')
    ),
    renderCard(`DHCPv4 / DHCPv6 地址池 (${pools.length})`, renderDataTable(poolCols, pools, '未读取到 DHCP 地址池配置')),
    renderCard(
      `静态租约绑定 (${staticLeases.length})`,
      h(
        'div',
        { class: 'stack' },
        h(
          'form',
          {
            class: 'row',
            style: { alignItems: 'flex-end' },
            onSubmit: (ev) => {
              ev.preventDefault();
              if (isReplay(ctx)) return;
              bindStatic(hostIn.value.trim(), macIn.value.trim(), ipIn.value.trim());
            },
          },
          fieldBox('主机名', hostIn),
          fieldBox('MAC', macIn),
          fieldBox('固定 IP', ipIn),
          mutBtn(ctx, '+ 绑定静态租约', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
        ),
        renderDataTable(staticCols, staticLeases, '暂无静态租约')
      )
    ),
    renderCard(`活跃 DHCP 租约 (${activeLeases.length})`, renderDataTable(leaseCols, activeLeases, '当前无活跃 DHCP 租约')),
    renderCard(`ARP / NDP 邻居表 (${neighbors.length})`, renderDataTable(neighCols, neighbors, '当前邻居表为空'))
  );
}

async function renderDnsPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 Dnsmasq 上游、Hosts 与缓存状态...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/services/dns']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const upstreams = pickList(data, ['upstreams', 'servers', 'forwarders']);
  const hosts = pickList(data, ['hosts', 'custom_hosts', 'records']);
  const cache = data.cache || {};
  const doh = data.doh || data.dot || {};
  const rc = fallbackReceipt(data, 'Dnsmasq 上游转发与自定义 Hosts 状态');
  const feedbackSlot = h('div');

  const upIn = h('input', {
    class: 'input mono',
    value: upstreams.map((u) => (typeof u === 'string' ? u : u.address || u.server)).join(', '),
    placeholder: '223.5.5.5, 119.29.29.29',
  });
  const cacheSizeIn = h('input', { class: 'input mono', type: 'number', value: String(cache.size ?? data.cachesize ?? 1500), min: '0', max: '10000' });
  const domIn = h('input', { class: 'input mono', placeholder: 'nas.lan', required: true });
  const domIpIn = h('input', { class: 'input mono', placeholder: '192.168.100.10', required: true });

  const saveUpstream = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    const servers = upIn.value.split(',').map((s) => s.trim()).filter(Boolean);
    try {
      await ctx.api.post('/api/v2/services/dns', { action: 'update_dns', servers, cachesize: Number(cacheSizeIn.value || 1500) });
      toast(ctx, 'Dnsmasq 上游与缓存配置已提交', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const addHost = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    try {
      await ctx.api.post('/api/v2/services/dns', { action: 'add_host', domain: domIn.value.trim(), ip: domIpIn.value.trim() });
      toast(ctx, `自定义 Hosts ${domIn.value.trim()} 已添加`, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const hostCols = [
    { label: '域名', render: (r) => h('span', { class: 'mono' }, r.domain || r.name || '--') },
    { label: '解析 IP', render: (r) => h('span', { class: 'mono' }, r.ip || r.address || '--') },
    { label: '类型', render: (r) => h('span', { class: 'mono' }, r.type || (String(r.ip || '').includes(':') ? 'AAAA' : 'A')) },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          async () => {
            try {
              await ctx.api.post('/api/v2/services/dns', { action: 'delete_host', domain: r.domain || r.name, ip: r.ip });
              toast(ctx, '已删除 Hosts 记录', 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, 'DNS 收据'),
    renderAlert(
      'info',
      '域名分流与 DoH/DoT 853 诚实边界',
      'dnsmasq-full 仅对经过路由器解析的域名写入 nftset；若局域网终端开启内置 DoH/DoT 绕过本地 DNS，策略将无法命中。大型广告/域名列表内存计入系统物理内存预算。'
    ),
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '10px' } },
      renderStatTile('上游解析器', String(upstreams.length), `端口 ${data.port ?? 53}`, 'info'),
      renderStatTile('DNS 缓存容量', String(cache.size ?? data.cachesize ?? 1500), `命中 ${cache.hits ?? '--'} / 穿透 ${cache.misses ?? '--'}`, 'ok'),
      renderStatTile('重绑定保护', data.rebind_protection !== false ? '开启' : '关闭', `DNSSEC: ${data.dnssec ? '开启' : '未启用'}`, 'info'),
      renderStatTile('DoH / DoT 状态', doh.enabled ? doh.mode || '已配置' : '本地直解', `853 管控: ${doh.block_853 ? '拦截' : '放行'}`, doh.enabled ? 'ok' : 'muted')
    ),
    renderCard(
      'Dnsmasq 上游转发与缓存配置',
      h(
        'form',
        { onSubmit: saveUpstream, style: { display: 'grid', gridTemplateColumns: '2fr 1fr auto', gap: '10px', alignItems: 'flex-end' } },
        fieldBox('上游 DNS 服务器（逗号分隔）', upIn),
        fieldBox('缓存条数 (cachesize)', cacheSizeIn),
        mutBtn(ctx, '保存配置', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
      )
    ),
    renderCard(
      `自定义 Hosts 域名记录 (${hosts.length})`,
      h(
        'div',
        { class: 'stack' },
        h(
          'form',
          { onSubmit: addHost, class: 'row', style: { alignItems: 'flex-end' } },
          fieldBox('域名', domIn),
          fieldBox('目标 IP', domIpIn),
          mutBtn(ctx, '+ 添加 Hosts', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
        ),
        renderDataTable(hostCols, hosts, '暂无自定义 Hosts 记录')
      )
    )
  );
}

async function renderRoutesPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 IPv4/IPv6 静态路由与策略路由表...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/services/routes', '/api/v2/services/lan']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const staticRoutes = pickList(data, ['static_routes', 'routes', 'configured']);
  const policyRules = pickList(data, ['policy_rules', 'ip_rules', 'rules']);
  const kernelRoutes = pickList(data, ['kernel_routes', 'live_routes', 'ipv4_routes']);
  const rc = fallbackReceipt(data, 'IPv4/IPv6 静态路由与策略路由状态');
  const feedbackSlot = h('div');

  const familyIn = h('select', { class: 'select' }, h('option', { value: 'ipv4' }, 'IPv4'), h('option', { value: 'ipv6' }, 'IPv6'));
  const targetIn = h('input', { class: 'input mono', placeholder: '10.10.0.0/16', required: true });
  const gwIn = h('input', { class: 'input mono', placeholder: '192.168.100.254', required: true });
  const ifaceIn = h('input', { class: 'input mono', value: 'lan', placeholder: '接口名' });
  const metricIn = h('input', { class: 'input mono', type: 'number', value: '10', min: '0', max: '9999' });

  const addRoute = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    try {
      await ctx.api.post('/api/v2/services/routes', {
        action: 'add_route',
        family: familyIn.value,
        target: targetIn.value.trim(),
        gateway: gwIn.value.trim(),
        interface: ifaceIn.value.trim(),
        metric: Number(metricIn.value || 10),
      });
      toast(ctx, '静态路由已添加', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const staticCols = [
    { label: '协议族', render: (r) => h('span', { class: 'badge badge-muted mono' }, r.family || (String(r.target || '').includes(':') ? 'ipv6' : 'ipv4')) },
    { label: '目标网段', render: (r) => h('span', { class: 'mono' }, r.target || r.dst || '--') },
    { label: '下一跳网关', render: (r) => h('span', { class: 'mono' }, r.gateway || r.via || '--') },
    { label: '接口', render: (r) => h('span', { class: 'mono' }, r.interface || r.dev || '--') },
    { label: 'Metric / Table', mono: true, render: (r) => `${r.metric ?? 0} / ${r.table || 'main'}` },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          async () => {
            try {
              await ctx.api.post('/api/v2/services/routes', { action: 'delete_route', id: r.id || r.target });
              toast(ctx, '已删除静态路由', 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  const policyCols = [
    { label: '优先级', mono: true, render: (r) => String(r.priority ?? r.pref ?? '--') },
    { label: '协议族', render: (r) => h('span', { class: 'mono' }, r.family || 'ipv4') },
    { label: '匹配条件 (src / fwmark)', render: (r) => h('span', { class: 'mono' }, r.match || r.fwmark || r.from || 'all') },
    { label: '查询路由表', render: (r) => h('span', { class: 'mono' }, String(r.table || r.lookup || 'main')) },
  ];

  const liveCols = [
    { label: '目的前缀', render: (r) => h('span', { class: 'mono' }, r.dst || r.target || 'default') },
    { label: '网关', render: (r) => h('span', { class: 'mono' }, r.gateway || r.via || 'direct') },
    { label: '出接口', render: (r) => h('span', { class: 'mono' }, r.dev || r.interface || '--') },
    { label: 'Metric', align: 'right', mono: true, render: (r) => String(r.metric ?? 0) },
    { label: '表', render: (r) => h('span', { class: 'mono' }, r.table || 'main') },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '路由表收据'),
    renderCard(
      '新增 IPv4 / IPv6 静态路由',
      h(
        'form',
        { onSubmit: addRoute, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))', gap: '8px' } },
        fieldBox('协议族', familyIn),
        fieldBox('目标 CIDR', targetIn),
        fieldBox('下一跳网关', gwIn),
        fieldBox('接口', ifaceIn),
        fieldBox('Metric', metricIn),
        h('div', { style: { display: 'flex', alignItems: 'flex-end' } }, mutBtn(ctx, '+ 添加路由', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
      )
    ),
    renderCard(`静态路由配置 (${staticRoutes.length})`, renderDataTable(staticCols, staticRoutes, '暂无自定义静态路由')),
    renderCard(`策略路由规则 ip rule (${policyRules.length})`, renderDataTable(policyCols, policyRules, '暂无自定义策略路由规则')),
    renderCard(`内核实时路由表 (${kernelRoutes.length})`, renderDataTable(liveCols, kernelRoutes, '未采集到内核路由条目'))
  );
}

async function renderDdnsPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 DDNS 实例与最近日志...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/services/ddns', '/api/v2/services/apps']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const instances = pickList(data.ddns && !Array.isArray(data.ddns) ? data.ddns : data, ['instances', 'ddns', 'items']);
  const logs = pickList(data, ['logs', 'recent_logs']);
  const rc = fallbackReceipt(data, '多线 DDNS 实例与更新状态');
  const feedbackSlot = h('div');

  const cols = [
    { label: '实例名', key: 'name', mono: true },
    { label: '服务商', render: (r) => h('span', { class: 'mono' }, r.service || r.provider || '--') },
    { label: '域名', render: (r) => h('span', { class: 'mono' }, r.domain || r.lookup_host || '--') },
    { label: '出口 WAN / 协议', render: (r) => h('span', { class: 'mono' }, `${r.interface || 'wan'} (${r.use_ipv6 ? 'IPv6' : 'IPv4'})`) },
    { label: '已注册 IP', render: (r) => h('span', { class: 'mono' }, r.registered_ip || r.ip || '--') },
    { label: '状态', render: (r) => boolBadge(r.running ?? r.enabled, '运行中', '已停用') },
    {
      label: '操作',
      render: (r) =>
        h(
          'div',
          { class: 'row' },
          mutBtn(ctx, '立即更新', async () => {
            try {
              await ctx.api.post('/api/v2/services/ddns', { action: 'force_update', name: r.name });
              toast(ctx, `已触发 DDNS ${r.name} 立即刷新`, 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          }),
          mutBtn(ctx, r.enabled !== false ? '停用' : '启用', async () => {
            try {
              await ctx.api.post('/api/v2/services/ddns', { action: 'toggle', name: r.name, enabled: r.enabled === false });
              toast(ctx, `DDNS ${r.name} 启停状态已更新`, 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          })
        ),
    },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, 'DDNS 收据'),
    renderCard(`DDNS 实例列表 (${instances.length})`, renderDataTable(cols, instances, '暂无配置的 DDNS 动态域名实例')),
    renderCard(
      '最近 DDNS 运行日志（凭据已脱敏）',
      logs.length
        ? h('pre', { class: 'code-block' }, logs.map((l) => (typeof l === 'string' ? l : `${l.time || ''} [${l.instance || 'ddns'}] ${l.message || ''}`)).join('\n'))
        : h('div', { class: 'empty-box' }, '暂无近期 DDNS 日志输出')
    )
  );
}

async function renderUpnpPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 UPnP / NAT-PMP 映射与 ACL 权限...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/services/upnp', '/api/v2/security/upnp']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const enabled = Boolean(data.enabled ?? data.running);
  const leases = pickList(data, ['leases', 'mappings', 'active_leases']);
  const acls = pickList(data, ['acls', 'permissions', 'rules']);
  const rc = fallbackReceipt(data, 'miniupnpd-nftables 映射与 ACL 状态');
  const feedbackSlot = h('div');

  const toggleUpnp = async () => {
    try {
      await ctx.api.post('/api/v2/services/upnp', { action: 'toggle', enabled: !enabled });
      toast(ctx, !enabled ? '已启用 UPnP/NAT-PMP' : '已停用 UPnP/NAT-PMP', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const leaseCols = [
    { label: '协议', render: (r) => h('span', { class: 'mono' }, r.proto || 'UDP') },
    { label: '外部端口', mono: true, render: (r) => String(r.ext_port ?? '--') },
    { label: '内网目标', render: (r) => h('span', { class: 'mono' }, `${r.int_addr || r.ip || '--'}:${r.int_port ?? '--'}`) },
    { label: '描述', render: (r) => r.description || r.desc || '--' },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '撤销',
          async () => {
            try {
              await ctx.api.post('/api/v2/services/upnp', { action: 'delete_lease', proto: r.proto, ext_port: r.ext_port });
              toast(ctx, `已撤销外部端口 ${r.ext_port} 映射`, 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  const aclCols = [
    { label: '动作', render: (r) => h('span', { class: `badge ${r.action === 'allow' ? 'badge-ok' : 'badge-danger'} mono` }, r.action || 'deny') },
    { label: '允许外口范围', render: (r) => h('span', { class: 'mono' }, r.ext_ports || '1024-65535') },
    { label: '内网地址段', render: (r) => h('span', { class: 'mono' }, r.int_addr || '0.0.0.0/0') },
    { label: '允许内口范围', render: (r) => h('span', { class: 'mono' }, r.int_ports || '1024-65535') },
    { label: '备注', render: (r) => r.comment || '--' },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, 'UPnP 收据'),
    renderCard(
      h(
        'div',
        { class: 'row-between', style: { width: '100%' } },
        h('span', null, 'UPnP / NAT-PMP 服务控制 (miniupnpd-nftables)'),
        mutBtn(ctx, enabled ? '停用服务' : '启用服务', toggleUpnp, { className: enabled ? 'btn btn-sm' : 'btn btn-primary btn-sm' })
      ),
      renderKvGrid([
        ['服务状态', enabled ? '已启用' : '已停用', false],
        ['安全模式 (Secure Mode)', data.secure_mode !== false ? '开启（仅允许客户端映射自身 IP）' : '关闭', false],
        ['NAT-PMP / PCP', data.enable_natpmp !== false ? '开启' : '关闭', false],
        ['当前活跃映射数', String(leases.length), true],
      ])
    ),
    renderCard(`活跃端口映射 (${leases.length})`, renderDataTable(leaseCols, leases, '当前无活跃 UPnP/NAT-PMP 映射租约')),
    renderCard(`UPnP ACL 权限表 (${acls.length})`, renderDataTable(aclCols, acls, '当前使用默认 ACL（允许 1024-65535，拒绝特权端口）'))
  );
}

export async function renderView(ctx, subRoute) {
  let active = normalizeTab(subRoute);
  const root = h('div', { class: 'stack' });
  const tabsHost = h('div');
  const bodyHost = h('div', { class: 'stack' });

  const renderTabContent = async () => {
    setChildren(
      tabsHost,
      renderTabs(TABS, active, (nextId) => {
        if (nextId === active) return;
        active = nextId;
        if (typeof ctx?.store?.navigate === 'function') {
          ctx.store.navigate(`services/${nextId}`);
        } else {
          renderTabContent();
        }
      })
    );
    const reload = () => renderTabContent();
    if (active === 'dhcp') await renderDhcpPanel(ctx, bodyHost, reload);
    else if (active === 'dns') await renderDnsPanel(ctx, bodyHost, reload);
    else if (active === 'routes') await renderRoutesPanel(ctx, bodyHost, reload);
    else if (active === 'ddns') await renderDdnsPanel(ctx, bodyHost, reload);
    else if (active === 'upnp') await renderUpnpPanel(ctx, bodyHost, reload);
    else if (active === 'storage') await renderStoragePanel(ctx, bodyHost, reload);
    else if (active === 'tools') await renderToolsPanel(ctx, bodyHost, reload);
  };

  appendChildren(
    root,
    renderSectionHeader(
      'M7 内网服务与工具',
      'DHCPv4/v6 与邻居表、Dnsmasq 策略中心、静态/策略路由、DDNS、UPnP、USB 存储/ksmbd/CIFS 与排障工具箱',
      h('button', { type: 'button', class: 'btn btn-sm', onClick: () => renderTabContent() }, '刷新')
    ),
    renderReplayBanner(ctx),
    tabsHost,
    bodyHost
  );

  await renderTabContent();
  return root;
}
