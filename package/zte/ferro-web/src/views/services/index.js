// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 LAN Services & Tools View — Real DHCP Static MACs, Real ARP/NDP Neighbors, Real LAN Subnet

import { h, renderAlert, renderBadge, renderCard, renderDataTable, renderStatTile, renderTabs } from '../../lib/ui-kit.js';

const TABS = [
  { id: 'dhcp', label: 'DHCP 与邻居' },
  { id: 'dns', label: 'DNS 设置' },
  { id: 'lan', label: '局域网与路由' },
  { id: 'ddns', label: 'DDNS / UPnP' },
  { id: 'tools', label: '网络工具箱' },
];

function fmtLeaseRemain(expiry) {
  const now = Math.floor(Date.now() / 1000);
  const diff = Number(expiry || 0) - now;
  if (!expiry || diff <= 0) return '--';
  const h1 = Math.floor(diff / 3600);
  const m1 = Math.floor((diff % 3600) / 60);
  return h1 > 0 ? `${h1}h ${m1}m` : `${m1}m`;
}

function subnetPrefix(ip) {
  const parts = String(ip || '192.168.10.1').split('.');
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}` : '192.168.10';
}

async function renderDhcpTab(ctx, reload) {
  const data = await ctx.api.get('/api/v2/services/dhcp');
  const pools = data.pools || [];
  const leases = data.leases || [];
  const statics = data.static_leases || [];
  const neighbors = data.neighbors || [];
  const prefix = subnetPrefix(data.lan_ip);

  const nameIn = h('input', { class: 'input', placeholder: '例如 LivingRoom-TV' });
  const macIn = h('input', { class: 'input mono', placeholder: 'AA:BB:CC:DD:EE:FF' });
  const ipIn = h('input', { class: 'input mono', placeholder: `${prefix}.50` });
  const addBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '+ 绑定静态 IP');

  const addForm = h(
    'form',
    {
      class: 'form-grid',
      style: { marginBottom: '16px', gridTemplateColumns: '1fr 1fr 1fr auto' },
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!macIn.value.trim() || !ipIn.value.trim()) {
          ctx.store.toast('请填写 MAC 地址和固定 IP', 'warn');
          return;
        }
        addBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/services/dhcp', {
            action: 'add_static',
            name: nameIn.value.trim() || 'host',
            mac: macIn.value.trim(),
            ip: ipIn.value.trim(),
          });
          ctx.store.toast('静态租约已添加', 'ok');
          await reload();
        } catch (err) {
          ctx.store.toast(`添加失败：${err?.message || err}`, 'danger');
        } finally {
          addBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'field' }, h('label', null, '主机名'), nameIn),
    h('div', { class: 'field' }, h('label', null, 'MAC 地址'), macIn),
    h('div', { class: 'field' }, h('label', null, '固定 IPv4'), ipIn),
    h('div', { class: 'field' }, addBtn)
  );

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('DHCP 地址池', String(pools.length), 'IPv4 + IPv6 / RA', 'info'),
      renderStatTile('静态绑定', String(statics.length), '固定 IP 分配', 'neutral'),
      renderStatTile('活跃租约', String(leases.length), '当前已分配地址', 'ok'),
      renderStatTile('ARP / NDP 邻居', String(neighbors.length), '实时内核邻居表', neighbors.length > 0 ? 'ok' : 'neutral')
    ),
    renderCard(
      `DHCP 地址池 (${pools.length})`,
      renderDataTable([
        { key: 'interface', label: '接口', render: (r) => h('strong', null, r.interface || r.name) },
        { key: 'start', label: '起始 / 数量', mono: true, render: (r) => `${r.start} / ${r.limit}` },
        { key: 'leasetime', label: '租期', mono: true },
        { key: 'dhcpv6', label: 'DHCPv6 / RA', mono: true, render: (r) => `${r.dhcpv6 || 'server'} / ${r.ra || 'server'}` },
        { key: 'ignore', label: '状态', align: 'right', render: (r) => renderBadge(r.ignore ? 'muted' : 'ok', r.ignore ? '忽略' : '启用') },
      ], pools)
    ),
    renderCard(
      `静态 IP 绑定 (${statics.length})`,
      h('div', null,
        addForm,
        renderDataTable([
          { key: 'name', label: '设备名称', render: (r) => h('strong', null, r.name || '--') },
          { key: 'mac', label: 'MAC 地址', mono: true, render: (r) => r.mac || '--' },
          { key: 'ip', label: '固定 IPv4', mono: true },
          { key: 'hostid', label: 'IPv6 后缀', mono: true, render: (r) => r.hostid || '--' },
        ], statics, '暂无静态绑定记录')
      )
    ),
    renderCard(
      `活跃 DHCP 租约 (${leases.length})`,
      renderDataTable([
        { key: 'hostname', label: '设备名称', render: (r) => r.hostname || '未命名设备' },
        { key: 'ip', label: 'IP 地址', mono: true },
        { key: 'mac', label: 'MAC 地址', mono: true },
        { key: 'expiry', label: '剩余租期', mono: true, render: (r) => fmtLeaseRemain(r.expiry) },
      ], leases, '暂无活跃租约')
    ),
    renderCard(
      `ARP / NDP 邻居表 (${neighbors.length})`,
      renderDataTable([
        { key: 'ip', label: 'IP 地址', mono: true },
        { key: 'mac', label: 'MAC 地址', mono: true },
        { key: 'device', label: '接口', mono: true },
        { key: 'family', label: '协议', render: (r) => renderBadge(r.family === 'ipv6' ? 'info' : 'muted', (r.family || 'ipv4').toUpperCase()) },
        { key: 'state', label: '状态', render: (r) => renderBadge(r.state === 'REACHABLE' ? 'ok' : 'muted', r.state) },
      ], neighbors.slice(0, 40), '暂无邻居表记录')
    )
  );
}

async function renderDnsTab(ctx) {
  const data = await ctx.api.get('/api/v2/services/dns');
  const cacheIn = h('input', { class: 'input mono', type: 'number', value: data.cachesize || '8000' });
  const rebindChk = h('input', { type: 'checkbox', checked: Boolean(data.rebind_protection) });
  const srvIn = h('input', { class: 'input mono', value: (data.servers || []).join(', '), placeholder: '例如 223.5.5.5, 119.29.29.29' });
  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存 DNS 设置');

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/services/dns', {
            cachesize: String(cacheIn.value || '8000'),
            rebind_protection: rebindChk.checked,
            servers: srvIn.value.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean),
          });
          ctx.store.toast('DNS 设置已保存', 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '上游 DNS 服务器（逗号分隔）'), srvIn),
      h('div', { class: 'field' }, h('label', null, 'DNS 缓存条目数'), cacheIn)
    ),
    h('div', { class: 'switch-row' },
      h('div', null, h('div', { style: { fontWeight: 600 } }, '防 DNS 重绑定保护'), h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '丢弃指向内网私有地址的异常上游解析')),
      rebindChk
    ),
    h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, saveBtn)
  );
  return renderCard('DNS 转发与缓存设置', form);
}

async function renderLanTab(ctx) {
  const [lan, routes] = await Promise.all([
    ctx.api.get('/api/v2/services/lan').catch(() => ({})),
    ctx.api.get('/api/v2/services/routes').catch(() => ({ routes: [] })),
  ]);
  return h(
    'div',
    { class: 'stack' },
    renderCard(
      '局域网 (LAN) 参数',
      h('dl', { class: 'kv-list' },
        h('dt', null, '桥接设备'), h('dd', { class: 'mono' }, lan.device || 'br-lan'),
        h('dt', null, '管理 IPv4'), h('dd', { class: 'mono' }, lan.ipaddr || '--'),
        h('dt', null, '子网掩码'), h('dd', { class: 'mono' }, lan.netmask || '255.255.255.0'),
        h('dt', null, 'IPv6 分配长度'), h('dd', { class: 'mono' }, lan.ip6assign ? `/${lan.ip6assign}` : '--')
      )
    ),
    renderCard(
      `内核路由表 (${(routes.routes || []).length})`,
      renderDataTable([
        { key: 'destination', label: '目标网段', mono: true },
        { key: 'gateway', label: '下一跳网关', mono: true },
        { key: 'mask', label: '掩码', mono: true },
        { key: 'interface', label: '出口接口', mono: true },
        { key: 'metric', label: '跃点', mono: true },
      ], routes.routes || [], '暂无路由条目')
    )
  );
}

async function renderDdnsTab(ctx) {
  const [ddns, upnp] = await Promise.all([
    ctx.api.get('/api/v2/services/ddns').catch(() => ({ entries: [] })),
    ctx.api.get('/api/v2/services/upnp').catch(() => ({ leases: [] })),
  ]);
  return h(
    'div',
    { class: 'stack' },
    renderCard(
      `DDNS 动态域名 (${(ddns.entries || []).length})`,
      renderDataTable([
        { key: 'name', label: '配置名' },
        { key: 'service_name', label: '服务商' },
        { key: 'domain', label: '域名', mono: true },
        { key: 'enabled', label: '状态', render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '启用' : '停用') },
      ], ddns.entries || [], '暂未配置 DDNS 动态域名')
    ),
    renderCard(
      `UPnP 端口映射 (${(upnp.leases || []).length})`,
      renderDataTable([
        { key: 'proto', label: '协议', mono: true },
        { key: 'ext_port', label: '外网端口', mono: true },
        { key: 'int_ip', label: '内网 IP', mono: true },
        { key: 'int_port', label: '内网端口', mono: true },
        { key: 'description', label: '描述' },
      ], upnp.leases || [], '当前暂无活跃 UPnP 映射')
    )
  );
}

async function renderToolsTab(ctx) {
  const toolSel = h('select', { class: 'select' },
    h('option', { value: 'ping' }, 'Ping 连通性测试'),
    h('option', { value: 'nslookup' }, 'DNS 域名解析 (nslookup)'),
    h('option', { value: 'traceroute' }, '路由追踪 (traceroute)')
  );
  const targetIn = h('input', { class: 'input mono', value: '223.5.5.5', placeholder: '输入 IP 或域名' });
  const outPre = h('pre', { class: 'code-block', style: { display: 'none' } });
  const runBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '开始测试');

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        runBtn.disabled = true;
        outPre.style.display = 'block';
        outPre.textContent = '正在执行诊断，请稍候…';
        try {
          const res = await ctx.api.post('/api/v2/services/tools/run', {
            tool: toolSel.value,
            target: targetIn.value.trim(),
          });
          outPre.textContent = res.output || res.stdout || JSON.stringify(res, null, 2);
        } catch (err) {
          outPre.textContent = `执行失败：${err?.message || err}`;
        } finally {
          runBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '诊断工具'), toolSel),
      h('div', { class: 'field' }, h('label', null, '目标地址'), targetIn),
      h('div', { class: 'field' }, runBtn)
    ),
    outPre
  );
  return renderCard('网络排障工具箱', form);
}

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'routes' || subRoute === 'devices' ? 'lan'
    : subRoute === 'upnp' || subRoute === 'apps' ? 'ddns'
    : subRoute === 'storage' || subRoute === 'terminal' ? 'tools'
    : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'dhcp';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`services/${id}`)));
  wrap.appendChild(host);

  async function paint() {
    while (host.firstChild) host.removeChild(host.firstChild);
    try {
      if (active === 'dhcp') host.appendChild(await renderDhcpTab(ctx, paint));
      else if (active === 'dns') host.appendChild(await renderDnsTab(ctx));
      else if (active === 'lan') host.appendChild(await renderLanTab(ctx));
      else if (active === 'ddns') host.appendChild(await renderDdnsTab(ctx));
      else host.appendChild(await renderToolsTab(ctx));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return wrap;
}
