// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Security, Firewall, Port Forward & Hardware IPsec VPN — Clean & Real Data

import { h, renderAlert, renderBadge, renderCard, renderDataTable, renderStatTile, renderTabs } from '../../lib/ui-kit.js';

const TABS = [
  { id: 'firewall', label: '防火墙' },
  { id: 'nat', label: '端口转发' },
  { id: 'vpn', label: 'IPsec / VPN' },
  { id: 'access', label: '访问安全' },
];

async function renderFirewallTab(ctx) {
  const data = await ctx.api.get('/api/v2/security/firewall');
  const def = data.defaults || {};
  const zones = data.zones || [];
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('硬件加速卸载', def.flow_offloading_hw ? '已开启' : '未开启', def.flow_offloading ? 'Flow Offloading 生效中' : '软件转发', def.flow_offloading_hw ? 'ok' : 'warn'),
      renderStatTile('SYN Flood 防护', def.synflood_protect ? '已开启' : '关闭', '抵御半连接泛洪', def.synflood_protect ? 'ok' : 'neutral'),
      renderStatTile('默认转发策略', def.forward || 'REJECT', `入站 ${def.input || 'REJECT'} · 出站 ${def.output || 'ACCEPT'}`, 'info')
    ),
    renderCard(
      `防火墙区域 (${zones.length})`,
      renderDataTable([
        { key: 'name', label: '区域', render: (r) => h('strong', null, String(r.name || '').toUpperCase()) },
        { key: 'input', label: '入站' },
        { key: 'output', label: '出站' },
        { key: 'forward', label: '转发' },
        { key: 'masq', label: 'NAT 伪装', render: (r) => renderBadge(r.masq ? 'ok' : 'muted', r.masq ? '开启' : '关闭') },
      ], zones, '暂无防火墙区域数据')
    )
  );
}

async function renderNatTab(ctx) {
  const data = await ctx.api.get('/api/v2/security/nat');
  const rows = data.redirects || [];
  return renderCard(
    `端口转发规则 (${rows.length})`,
    renderDataTable([
      { key: 'name', label: '规则名称', render: (r) => h('strong', null, r.name || r.id) },
      { key: 'proto', label: '协议', mono: true },
      { key: 'src_dport', label: '外网端口', mono: true, render: (r) => r.src_dport || '全部' },
      { key: 'dest_ip', label: '目标内网 IP', mono: true, render: (r) => r.dest_ip || '--' },
      { key: 'dest_port', label: '目标端口', mono: true, render: (r) => r.dest_port || '--' },
      { key: 'enabled', label: '状态', render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '启用' : '停用') },
    ], rows, '暂无端口转发规则')
  );
}

async function renderVpnTab(ctx) {
  const data = await ctx.api.get('/api/v2/security/vpn');
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('IPsec SEC 硬件引擎', data.sec_debugfs_present ? '在线运行' : '未加载', 'ZX279133 AES-GCM 硬解', data.sec_debugfs_present ? 'ok' : 'neutral'),
      renderStatTile('内核转发模式', 'XFRM 隧道', '加密硬件卸载 · 转发由内核处理', 'info')
    ),
    data.sec_stats_raw
      ? renderCard('SEC 硬件加密引擎实时统计', h('pre', { class: 'code-block' }, data.sec_stats_raw))
      : renderCard('VPN 状态', h('div', { class: 'empty-box' }, '暂未检测到 SEC 硬件加密统计输出'))
  );
}

async function renderAccessTab(ctx) {
  const [acc, sess] = await Promise.all([
    ctx.api.get('/api/v2/security/access'),
    ctx.api.get('/api/v2/security/sessions').catch(() => ({ sessions: [] })),
  ]);
  const db = acc.dropbear || {};
  const uh = acc.uhttpd || {};
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('活跃管理会话', String(acc.active_sessions ?? (sess.sessions || []).length), '当前已登录客户端', 'info'),
      renderStatTile('SSH 服务端口', String(db.port || '22'), `监听接口 ${db.interface || 'lan'}`, 'ok'),
      renderStatTile('Web 访问模式', uh.redirect_https ? '强制 HTTPS' : 'HTTP + HTTPS', '支持局域网直接访问', 'neutral')
    ),
    renderCard(
      `已配置 SSH 公钥 (${(acc.ssh_keys || []).length})`,
      renderDataTable([
        { key: 'type', label: '算法', mono: true, render: (r) => (typeof r === 'string' ? r.split(' ')[0] : r.type || 'ssh') },
        { key: 'comment', label: '标识', render: (r) => (typeof r === 'string' ? (r.split(' ')[2] || r.slice(0, 40)) : r.comment || '--') },
      ], acc.ssh_keys || [], '未配置 SSH 公钥')
    )
  );
}

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'ipsec' || subRoute === 'wireguard' ? 'vpn'
    : subRoute === 'rules' ? 'firewall'
    : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'firewall';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`security/${id}`)));
  wrap.appendChild(host);

  try {
    if (active === 'firewall') host.appendChild(await renderFirewallTab(ctx));
    else if (active === 'nat') host.appendChild(await renderNatTab(ctx));
    else if (active === 'vpn') host.appendChild(await renderVpnTab(ctx));
    else host.appendChild(await renderAccessTab(ctx));
  } catch (err) {
    host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
  }
  return wrap;
}
