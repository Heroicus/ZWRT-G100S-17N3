// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Intranet Services & Tools — Full CRUD Modals Across All 5 Tabs

import {
  h,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';

const TABS = [
  { id: 'dhcp', label: 'DHCP 与邻居' },
  { id: 'dns', label: 'DNS 设置' },
  { id: 'lan', label: '局域网与路由' },
  { id: 'ddns', label: 'DDNS / UPnP' },
  { id: 'tools', label: '网络工具箱' },
];

const DNS_PRESETS = [
  { label: '阿里 223.5.5.5', ip: '223.5.5.5' },
  { label: '腾讯 119.29.29.29', ip: '119.29.29.29' },
  { label: '114DNS 114.114.114.114', ip: '114.114.114.114' },
  { label: 'Cloudflare 1.1.1.1', ip: '1.1.1.1' },
];

const DDNS_PROVIDERS = [
  'cloudflare.com-v4',
  'alidns.com',
  'dnspod.cn',
  'duckdns.org',
  'no-ip.com',
  'dynv6.com',
];

function clearEl(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

function isReplay(ctx) {
  return Boolean(ctx?.api?.isReplayMode?.());
}

function notify(ctx, msg, tone = 'info') {
  if (typeof ctx?.store?.toast === 'function') ctx.store.toast(msg, tone);
}

function guardWrite(ctx) {
  if (isReplay(ctx)) {
    notify(ctx, '当前处于只读回放状态，切回实时态后可修改配置', 'warn');
    return false;
  }
  return true;
}

function actionBtn(ctx, label, onClick, opts = {}) {
  const locked = isReplay(ctx) || Boolean(opts.disabled);
  return h(
    'button',
    {
      type: opts.type || 'button',
      class: opts.className || 'btn btn-sm',
      disabled: locked,
      'data-mutates-hw': 'true',
      onClick: (ev) => {
        if (!guardWrite(ctx)) {
          ev.preventDefault();
          return undefined;
        }
        if (typeof onClick === 'function') return onClick(ev);
        return undefined;
      },
    },
    label
  );
}

function field(label, control, hint) {
  return h(
    'div',
    { class: 'field' },
    h('label', null, label),
    control,
    hint ? h('small', { style: { fontSize: '12px', color: 'var(--muted)' } }, hint) : null
  );
}

function openConfirmModal(ctx, title, message, confirmLabel, onConfirm) {
  if (!guardWrite(ctx)) return;
  const confirmBtn = h('button', { type: 'button', class: 'btn btn-danger' }, confirmLabel || '确认删除');
  const cancelBtn = h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消');
  confirmBtn.addEventListener('click', async () => {
    confirmBtn.disabled = true;
    try {
      await onConfirm();
      ctx.store.closeModal();
    } catch (err) {
      notify(ctx, `操作失败：${err?.message || err}`, 'danger');
      confirmBtn.disabled = false;
    }
  });
  ctx.store.openModal(
    title,
    renderAlert('warn', '请确认操作', message),
    h('div', { class: 'row' }, cancelBtn, confirmBtn)
  );
}

function fmtLeaseRemain(expiry) {
  const now = Math.floor(Date.now() / 1000);
  const diff = Number(expiry || 0) - now;
  if (!expiry || diff <= 0) return '--';
  const h1 = Math.floor(diff / 3600);
  const m1 = Math.floor((diff % 3600) / 60);
  return h1 > 0 ? `${h1} 小时 ${m1} 分` : `${m1} 分`;
}

function subnetPrefix(ip) {
  const parts = String(ip || '192.168.10.1').split('.');
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}` : '192.168.10';
}

function selectWithOptions(options, current) {
  return h(
    'select',
    { class: 'select' },
    ...options.map(([val, label]) => h('option', { value: val, selected: String(current) === String(val) }, label))
  );
}

function cardHeadRow(titleText, rightNode) {
  return h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, titleText), rightNode);
}

// ============================================================================
// Tab 1: DHCP & Neighbors
// ============================================================================
async function renderDhcpTab(ctx, reload) {
  const data = await ctx.api.get('/api/v2/services/dhcp');
  const pools = data.pools || [];
  const leases = data.leases || [];
  const statics = data.static_leases || [];
  const neighbors = data.neighbors || [];
  const prefix = subnetPrefix(data.lan_ip);
  const boundMacs = new Set(statics.map((s) => String(s.mac || '').toLowerCase()).filter(Boolean));

  function openPoolModal(pool) {
    if (!guardWrite(ctx)) return;
    const startIn = h('input', { class: 'input mono', type: 'number', min: '1', max: '254', value: String(pool.start ?? '100') });
    const limitIn = h('input', { class: 'input mono', type: 'number', min: '1', max: '250', value: String(pool.limit ?? '150') });
    const leaseIn = h('input', { class: 'input mono', value: String(pool.leasetime || '12h'), placeholder: '例如 12h、24h' });
    const v6Sel = selectWithOptions(
      [['server', '服务器模式 (server)'], ['relay', '中继模式 (relay)'], ['disabled', '关闭 (disabled)']],
      pool.dhcpv6 || 'server'
    );
    const raSel = selectWithOptions(
      [['server', '服务器模式 (server)'], ['relay', '中继模式 (relay)'], ['disabled', '关闭 (disabled)']],
      pool.ra || 'server'
    );
    const enabledChk = h('input', { type: 'checkbox', checked: !pool.ignore });

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '保存并生效');
    saveBtn.addEventListener('click', async () => {
      saveBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/services/dhcp', {
          action: 'edit_pool',
          name: pool.name || pool.interface,
          interface: pool.interface || pool.name,
          start: String(startIn.value.trim() || '100'),
          limit: String(limitIn.value.trim() || '150'),
          leasetime: leaseIn.value.trim() || '12h',
          dhcpv6: v6Sel.value,
          ra: raSel.value,
          ignore: !enabledChk.checked,
        });
        ctx.store.closeModal();
        notify(ctx, `接口 ${pool.interface || pool.name} 的 DHCP 地址池已更新`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `保存失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    const body = h(
      'div',
      { class: 'stack' },
      h(
        'div',
        { class: 'form-grid' },
        field('起始地址偏移', startIn, `当前网段 ${prefix}.x`),
        field('最大分配数量', limitIn, '最多可分配的客户端 IP 数量'),
        field('默认租约时长', leaseIn, '支持 h / m，如 12h'),
        field('DHCPv6 服务', v6Sel),
        field('IPv6 路由通告 (RA)', raSel)
      ),
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 600 } }, '启用此接口 DHCP 服务'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '关闭后路由器不再向该接口分配 IP 地址')
        ),
        enabledChk
      )
    );

    ctx.store.openModal(
      `编辑 DHCP 地址池 — ${pool.interface || pool.name}`,
      body,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  function openStaticModal(existing = null) {
    if (!guardWrite(ctx)) return;
    const isEdit = Boolean(existing);
    const nameIn = h('input', { class: 'input', value: existing?.name || '', placeholder: '例如 客厅电视 / 书房 NAS' });
    const macIn = h('input', { class: 'input mono', value: existing?.mac || '', placeholder: 'AA:BB:CC:DD:EE:FF' });
    const ipIn = h('input', { class: 'input mono', value: existing?.ip || '', placeholder: `${prefix}.50` });
    const hostidIn = h('input', { class: 'input mono', value: existing?.hostid || '', placeholder: '可选，如 100' });

    const quickSelect = !isEdit && leases.length > 0
      ? h(
          'div',
          { class: 'stack', style: { gap: '6px' } },
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '从当前活跃租约快捷填入：'),
          h(
            'div',
            { class: 'scenario-pills' },
            ...leases.slice(0, 8).map((l) =>
              h(
                'button',
                {
                  type: 'button',
                  class: 'scenario-pill',
                  onClick: () => {
                    nameIn.value = l.hostname || nameIn.value || `host-${(l.ip || '').split('.').pop()}`;
                    macIn.value = l.mac || '';
                    ipIn.value = l.ip || '';
                  },
                },
                `${l.hostname || l.ip} (${l.ip})`
              )
            )
          )
        )
      : null;

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, isEdit ? '保存修改' : '添加静态绑定');
    saveBtn.addEventListener('click', async () => {
      const mac = macIn.value.trim().toUpperCase();
      const ip = ipIn.value.trim();
      const name = nameIn.value.trim() || `host-${ip.split('.').pop() || '1'}`;
      if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac)) {
        notify(ctx, '请输入合法的 MAC 地址（如 AA:BB:CC:DD:EE:FF）', 'warn');
        return;
      }
      if (!ip) {
        notify(ctx, '请填写要绑定的固定 IPv4 地址', 'warn');
        return;
      }
      saveBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/services/dhcp', {
          action: isEdit ? 'edit_static' : 'add_static',
          name,
          mac,
          old_mac: existing?.mac || mac,
          ip,
          hostid: hostidIn.value.trim(),
        });
        ctx.store.closeModal();
        notify(ctx, isEdit ? `静态绑定 ${ip} 已更新` : `静态绑定 ${ip} 已添加`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `保存失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    const body = h(
      'div',
      { class: 'stack' },
      quickSelect,
      h(
        'div',
        { class: 'form-grid' },
        field('设备名称', nameIn),
        field('MAC 地址', macIn),
        field('固定 IPv4 地址', ipIn, `建议位于 ${prefix}.2 ~ ${prefix}.254`),
        field('IPv6 后缀（可选）', hostidIn)
      )
    );

    ctx.store.openModal(
      isEdit ? `编辑静态 IP 绑定 — ${existing.name || existing.ip}` : '新增静态 IP 绑定',
      body,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  async function quickPinLease(lease, ev) {
    if (!guardWrite(ctx)) return;
    const btn = ev?.currentTarget;
    if (btn) btn.disabled = true;
    try {
      await ctx.api.post('/api/v2/services/dhcp', {
        action: 'add_static',
        name: lease.hostname || `host-${String(lease.ip || '').split('.').pop() || 'dev'}`,
        mac: String(lease.mac || '').toUpperCase(),
        ip: lease.ip,
      });
      notify(ctx, `已固定 ${lease.hostname || lease.mac} → ${lease.ip}`, 'ok');
      await reload();
    } catch (err) {
      notify(ctx, `固定 IP 失败：${err?.message || err}`, 'danger');
      if (btn) btn.disabled = isReplay(ctx);
    }
  }

  // Filterable ARP / NDP Neighbor Table
  let familyFilter = 'all';
  const neighSearchIn = h('input', {
    class: 'input',
    placeholder: '搜索 IP、MAC、接口或状态…',
    style: { maxWidth: '280px' },
  });
  const neighCountEl = h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } });
  const neighTableHost = h('div');
  const pillButtons = new Map();

  function renderNeighborsTable() {
    const q = neighSearchIn.value.trim().toLowerCase();
    const filtered = neighbors.filter((n) => {
      const fam = String(n.family || (String(n.ip || '').includes(':') ? 'ipv6' : 'ipv4')).toLowerCase();
      if (familyFilter !== 'all' && fam !== familyFilter) return false;
      if (!q) return true;
      return `${n.ip || ''} ${n.mac || ''} ${n.device || ''} ${n.state || ''} ${fam}`.toLowerCase().includes(q);
    });
    for (const [key, btn] of pillButtons.entries()) {
      btn.className = `scenario-pill ${key === familyFilter ? 'active' : ''}`.trim();
    }
    neighCountEl.textContent = `显示 ${filtered.length} / 共 ${neighbors.length} 条`;
    clearEl(neighTableHost);
    neighTableHost.appendChild(
      renderDataTable(
        [
          { key: 'ip', label: 'IP 地址', mono: true },
          { key: 'mac', label: 'MAC 地址', mono: true, render: (r) => r.mac || '--' },
          { key: 'device', label: '接口', mono: true },
          {
            key: 'family',
            label: '协议',
            render: (r) => {
              const fam = String(r.family || (String(r.ip || '').includes(':') ? 'ipv6' : 'ipv4')).toLowerCase();
              return renderBadge(fam === 'ipv6' ? 'info' : 'muted', fam.toUpperCase());
            },
          },
          {
            key: 'state',
            label: '邻居状态',
            render: (r) => renderBadge(r.state === 'REACHABLE' ? 'ok' : r.state === 'STALE' ? 'warn' : 'muted', r.state || '--'),
          },
        ],
        filtered,
        neighbors.length === 0 ? '暂无邻居表记录' : '没有匹配的邻居记录'
      )
    );
  }

  for (const [key, label] of [['all', '全部'], ['ipv4', 'IPv4 (ARP)'], ['ipv6', 'IPv6 (NDP)']]) {
    const b = h(
      'button',
      {
        type: 'button',
        class: `scenario-pill ${key === familyFilter ? 'active' : ''}`.trim(),
        onClick: () => {
          familyFilter = key;
          renderNeighborsTable();
        },
      },
      label
    );
    pillButtons.set(key, b);
  }
  neighSearchIn.addEventListener('input', renderNeighborsTable);
  renderNeighborsTable();

  return h(
    'div',
    { class: 'stack' },
    h(
      'div',
      { class: 'stat-grid' },
      renderStatTile('DHCP 地址池', String(pools.length), 'IPv4 + IPv6 / RA', 'info'),
      renderStatTile('静态绑定', String(statics.length), '固定 IP 分配', 'neutral'),
      renderStatTile('活跃租约', String(leases.length), '当前已分配地址', 'ok'),
      renderStatTile('ARP / NDP 邻居', String(neighbors.length), '实时内核邻居表', neighbors.length > 0 ? 'ok' : 'neutral')
    ),
    renderCard(
      `DHCP 地址池 (${pools.length})`,
      renderDataTable(
        [
          { key: 'interface', label: '接口', render: (r) => h('strong', null, r.interface || r.name) },
          { key: 'start', label: '起始 / 数量', mono: true, render: (r) => `${r.start ?? 100} / ${r.limit ?? 150}` },
          { key: 'leasetime', label: '租期', mono: true },
          { key: 'dhcpv6', label: 'DHCPv6 / RA', mono: true, render: (r) => `${r.dhcpv6 || 'server'} / ${r.ra || 'server'}` },
          { key: 'ignore', label: '状态', render: (r) => renderBadge(r.ignore ? 'muted' : 'ok', r.ignore ? '已停用' : '启用') },
          {
            key: '_ops',
            label: '操作',
            align: 'right',
            render: (r) => actionBtn(ctx, '编辑', () => openPoolModal(r)),
          },
        ],
        pools,
        '暂无 DHCP 地址池'
      )
    ),
    renderCard(
      cardHeadRow(
        `静态 IP 绑定 (${statics.length})`,
        actionBtn(ctx, '+ 新增静态绑定', () => openStaticModal(null), { className: 'btn btn-primary btn-sm' })
      ),
      renderDataTable(
        [
          { key: 'name', label: '设备名称', render: (r) => h('strong', null, r.name || '--') },
          { key: 'mac', label: 'MAC 地址', mono: true, render: (r) => r.mac || '--' },
          { key: 'ip', label: '固定 IPv4', mono: true },
          { key: 'hostid', label: 'IPv6 后缀', mono: true, render: (r) => r.hostid || '--' },
          {
            key: '_ops',
            label: '操作',
            align: 'right',
            render: (r) =>
              h(
                'div',
                { class: 'row', style: { justifyContent: 'flex-end' } },
                actionBtn(ctx, '编辑', () => openStaticModal(r)),
                actionBtn(
                  ctx,
                  '删除',
                  () =>
                    openConfirmModal(
                      ctx,
                      '删除静态 IP 绑定',
                      `确定删除设备「${r.name || r.mac}」(${r.ip}) 的静态 IP 绑定吗？`,
                      '确认删除',
                      async () => {
                        await ctx.api.post('/api/v2/services/dhcp', {
                          action: 'delete_static',
                          mac: r.mac,
                          ip: r.ip,
                          name: r.name,
                        });
                        notify(ctx, `已删除静态绑定 ${r.ip}`, 'ok');
                        await reload();
                      }
                    ),
                  { className: 'btn btn-danger btn-sm' }
                )
              ),
          },
        ],
        statics,
        '暂无静态绑定记录，点击右上角「+ 新增静态绑定」或从下方活跃租约一键固定'
      )
    ),
    renderCard(
      `活跃 DHCP 租约 (${leases.length})`,
      renderDataTable(
        [
          { key: 'hostname', label: '设备名称', render: (r) => r.hostname || '未命名设备' },
          { key: 'ip', label: 'IP 地址', mono: true },
          { key: 'mac', label: 'MAC 地址', mono: true },
          { key: 'expiry', label: '剩余租期', mono: true, render: (r) => fmtLeaseRemain(r.expiry) },
          {
            key: '_ops',
            label: '操作',
            align: 'right',
            render: (r) =>
              boundMacs.has(String(r.mac || '').toLowerCase())
                ? renderBadge('ok', '已固定')
                : actionBtn(ctx, '一键固定 IP', (ev) => quickPinLease(r, ev), { className: 'btn btn-sm' }),
          },
        ],
        leases,
        '暂无活跃租约'
      )
    ),
    renderCard(
      cardHeadRow(`ARP / NDP 邻居表 (${neighbors.length})`, neighCountEl),
      h(
        'div',
        { class: 'stack' },
        h(
          'div',
          { class: 'spread' },
          h('div', { class: 'scenario-pills' }, ...pillButtons.values()),
          neighSearchIn
        ),
        neighTableHost
      )
    )
  );
}

// ============================================================================
// Tab 2: DNS Settings & Custom Hosts
// ============================================================================
async function renderDnsTab(ctx, reload) {
  const data = await ctx.api.get('/api/v2/services/dns');
  const hosts = data.hosts || data.custom_hosts || data.domains || [];
  let servers = Array.isArray(data.servers) ? [...data.servers] : [];

  const cacheIn = h('input', { class: 'input mono', type: 'number', min: '0', max: '50000', value: String(data.cachesize || '8000') });
  const rebindChk = h('input', { type: 'checkbox', checked: data.rebind_protection !== false });
  const newSrvIn = h('input', { class: 'input mono', placeholder: '输入上游 DNS IP，如 223.5.5.5', style: { maxWidth: '280px' } });
  const srvListHost = h('div', { class: 'row' });

  function renderServerChips() {
    clearEl(srvListHost);
    if (servers.length === 0) {
      srvListHost.appendChild(
        h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '当前未指定自定义上游，自动沿用宽带运营商下发的 DNS')
      );
      return;
    }
    for (const s of servers) {
      srvListHost.appendChild(
        h(
          'span',
          { class: 'badge badge-info mono', style: { gap: '8px', padding: '5px 10px' } },
          s,
          h(
            'button',
            {
              type: 'button',
              style: { border: 0, background: 'transparent', color: 'inherit', cursor: 'pointer', fontWeight: 700, padding: '0 2px' },
              title: `移除 ${s}`,
              disabled: isReplay(ctx),
              'data-mutates-hw': 'true',
              onClick: () => {
                if (!guardWrite(ctx)) return;
                servers = servers.filter((item) => item !== s);
                renderServerChips();
              },
            },
            '×'
          )
        )
      );
    }
  }
  renderServerChips();

  function addServerValue(ip) {
    if (!guardWrite(ctx)) return;
    const clean = String(ip || '').trim();
    if (!clean) return;
    if (servers.includes(clean)) {
      notify(ctx, `${clean} 已在列表中`, 'info');
      return;
    }
    servers = [...servers, clean];
    newSrvIn.value = '';
    renderServerChips();
  }

  const saveBtn = actionBtn(ctx, '保存 DNS 设置', null, { type: 'submit', className: 'btn btn-primary' });

  const dnsForm = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!guardWrite(ctx)) return;
        const pending = newSrvIn.value.trim();
        if (pending && !servers.includes(pending)) {
          servers = [...servers, pending];
          newSrvIn.value = '';
          renderServerChips();
        }
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/services/dns', {
            action: 'update_dns',
            cachesize: String(cacheIn.value || '8000'),
            rebind_protection: rebindChk.checked,
            servers,
          });
          notify(ctx, 'DNS 设置已保存并生效', 'ok');
          await reload();
        } catch (err) {
          notify(ctx, `保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = isReplay(ctx);
        }
      },
    },
    h(
      'div',
      { class: 'stack', style: { gap: '10px' } },
      h('label', { style: { fontSize: '12.5px', fontWeight: 560, color: 'var(--ink-2)' } }, '上游 DNS 服务器列表'),
      srvListHost,
      h(
        'div',
        { class: 'row' },
        newSrvIn,
        actionBtn(ctx, '+ 添加上游', () => addServerValue(newSrvIn.value), { className: 'btn btn-sm' })
      ),
      h(
        'div',
        { class: 'scenario-pills' },
        ...DNS_PRESETS.map((p) =>
          h(
            'button',
            {
              type: 'button',
              class: 'scenario-pill',
              disabled: isReplay(ctx),
              'data-mutates-hw': 'true',
              onClick: () => addServerValue(p.ip),
            },
            `+ ${p.label}`
          )
        )
      )
    ),
    h('div', { class: 'form-grid' }, field('DNS 缓存条目数', cacheIn, '建议 1500 ~ 10000')),
    h(
      'div',
      { class: 'switch-row' },
      h(
        'div',
        null,
        h('div', { style: { fontWeight: 600 } }, '防 DNS 重绑定保护'),
        h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '丢弃指向内网私有地址的异常上游解析，防止内网重绑定攻击')
      ),
      rebindChk
    ),
    h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, saveBtn)
  );

  function openHostModal(existing = null) {
    if (!guardWrite(ctx)) return;
    const isEdit = Boolean(existing);
    const domainIn = h('input', { class: 'input mono', value: existing?.domain || '', placeholder: '例如 nas.lan 或 home.local' });
    const ipIn = h('input', { class: 'input mono', value: existing?.ip || '', placeholder: '例如 192.168.10.10 或 fd00::10' });

    const submitBtn = h('button', { type: 'button', class: 'btn btn-primary' }, isEdit ? '保存解析' : '添加解析');
    submitBtn.addEventListener('click', async () => {
      const domain = domainIn.value.trim();
      const ip = ipIn.value.trim();
      if (!domain || !ip) {
        notify(ctx, '请完整填写域名和目标 IP 地址', 'warn');
        return;
      }
      submitBtn.disabled = true;
      try {
        if (isEdit && existing.domain && existing.domain !== domain) {
          await ctx.api.post('/api/v2/services/dns', { action: 'delete_host', domain: existing.domain, ip: existing.ip });
        }
        await ctx.api.post('/api/v2/services/dns', { action: 'add_host', domain, ip });
        ctx.store.closeModal();
        notify(ctx, `域名解析 ${domain} → ${ip} 已生效`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `保存失败：${err?.message || err}`, 'danger');
        submitBtn.disabled = false;
      }
    });

    ctx.store.openModal(
      isEdit ? `编辑自定义域名解析 — ${existing.domain}` : '添加自定义域名 / Hosts 解析',
      h(
        'div',
        { class: 'form-grid' },
        field('域名', domainIn, '局域网客户端解析此域名时直接返回下方 IP'),
        field('目标 IP 地址', ipIn, '支持 IPv4 (A) 或 IPv6 (AAAA)')
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), submitBtn)
    );
  }

  return h(
    'div',
    { class: 'stack' },
    renderCard('上游 DNS 与缓存设置', dnsForm),
    renderCard(
      cardHeadRow(
        `自定义域名 / Hosts 解析 (${hosts.length})`,
        actionBtn(ctx, '+ 添加解析', () => openHostModal(null), { className: 'btn btn-primary btn-sm' })
      ),
      renderDataTable(
        [
          { key: 'domain', label: '域名', mono: true, render: (r) => h('strong', { class: 'mono' }, r.domain || r.name || '--') },
          { key: 'ip', label: '解析目标 IP', mono: true },
          {
            key: '_type',
            label: '记录类型',
            render: (r) => {
              const isV6 = String(r.ip || '').includes(':');
              return renderBadge(isV6 ? 'info' : 'muted', isV6 ? 'AAAA' : 'A');
            },
          },
          {
            key: '_ops',
            label: '操作',
            align: 'right',
            render: (r) =>
              h(
                'div',
                { class: 'row', style: { justifyContent: 'flex-end' } },
                actionBtn(ctx, '编辑', () => openHostModal(r)),
                actionBtn(
                  ctx,
                  '删除',
                  () =>
                    openConfirmModal(
                      ctx,
                      '删除自定义域名解析',
                      `确定删除域名「${r.domain || r.name}」(${r.ip}) 的解析记录吗？`,
                      '确认删除',
                      async () => {
                        await ctx.api.post('/api/v2/services/dns', {
                          action: 'delete_host',
                          domain: r.domain || r.name,
                          ip: r.ip,
                        });
                        notify(ctx, `已删除解析 ${r.domain || r.name}`, 'ok');
                        await reload();
                      }
                    ),
                  { className: 'btn btn-danger btn-sm' }
                )
              ),
          },
        ],
        hosts,
        '暂无自定义域名解析记录，点击右上角「+ 添加解析」为 NAS 或内网主机配置本地域名'
      )
    )
  );
}

// ============================================================================
// Tab 3: LAN & Static Routes
// ============================================================================
async function renderLanTab(ctx, reload) {
  const [lan, routesData] = await Promise.all([
    ctx.api.get('/api/v2/services/lan').catch(() => ({})),
    ctx.api.get('/api/v2/services/routes').catch(() => ({ routes: [], static_routes: [] })),
  ]);
  const kernelRoutes = routesData.routes || [];
  const staticRoutes = routesData.static_routes || [];

  function openLanEditModal() {
    if (!guardWrite(ctx)) return;
    const ipIn = h('input', { class: 'input mono', value: lan.ipaddr || '192.168.10.1', placeholder: '192.168.10.1' });
    const maskIn = h('input', { class: 'input mono', value: lan.netmask || '255.255.255.0', placeholder: '255.255.255.0' });
    const v6Sel = selectWithOptions(
      [['60', '/60（推荐，支持下级委派）'], ['64', '/64（单子网）'], ['disabled', '关闭 IPv6 前缀分配']],
      lan.ip6assign || '60'
    );

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '保存并应用');
    saveBtn.addEventListener('click', async () => {
      const ipaddr = ipIn.value.trim();
      const netmask = maskIn.value.trim() || '255.255.255.0';
      const octets = ipaddr.split('.').map(Number);
      if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
        notify(ctx, '请输入有效的 IPv4 管理地址', 'warn');
        return;
      }
      saveBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/wan/interfaces', {
          action: 'save',
          name: 'lan',
          proto: 'static',
          device: lan.device || 'br-lan',
          ipaddr,
          netmask,
          ip6assign: v6Sel.value === 'disabled' ? '' : v6Sel.value,
        });
        ctx.store.closeModal();
        notify(ctx, `局域网 IP 已保存为 ${ipaddr}，若 IP 变更请使用新地址重新连接`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `保存失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    ctx.store.openModal(
      '编辑局域网 (LAN) 管理 IP',
      h(
        'div',
        { class: 'stack' },
        renderAlert(
          'warn',
          '修改局域网 IP 后需重新连接',
          '变更管理 IPv4 地址将触发网络重载；如果新 IP 与当前地址不同，请待约 5 秒后在浏览器地址栏访问新 IP 重新登录管理页面。'
        ),
        h(
          'div',
          { class: 'form-grid' },
          field('管理 IPv4 地址', ipIn),
          field('子网掩码', maskIn),
          field('IPv6 分配前缀长度', v6Sel)
        )
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  function openAddRouteModal() {
    if (!guardWrite(ctx)) return;
    const ifaceIn = selectWithOptions(
      [['lan', 'lan（局域网）'], ['wan', 'wan（宽带主线）'], ['wan6', 'wan6（IPv6 出口）']],
      'lan'
    );
    const targetIn = h('input', { class: 'input mono', placeholder: '例如 10.10.0.0/16 或 10.10.0.0' });
    const maskIn = h('input', { class: 'input mono', value: '255.255.255.0', placeholder: '255.255.255.0' });
    const gwIn = h('input', { class: 'input mono', placeholder: `例如 ${subnetPrefix(lan.ipaddr)}.254` });
    const metricIn = h('input', { class: 'input mono', type: 'number', min: '0', max: '9999', value: '10' });

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '添加静态路由');
    saveBtn.addEventListener('click', async () => {
      const target = targetIn.value.trim();
      const gateway = gwIn.value.trim();
      if (!target) {
        notify(ctx, '请填写目标网段（如 10.10.0.0/16）', 'warn');
        return;
      }
      saveBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/services/routes', {
          action: 'add_route',
          interface: ifaceIn.value,
          target,
          netmask: target.includes('/') ? '' : maskIn.value.trim(),
          gateway,
          metric: Number(metricIn.value || 10),
        });
        ctx.store.closeModal();
        notify(ctx, `静态路由 ${target} 已添加`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `添加路由失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    ctx.store.openModal(
      '添加静态路由',
      h(
        'div',
        { class: 'form-grid' },
        field('出口接口', ifaceIn),
        field('目标网段 (CIDR 或网络地址)', targetIn),
        field('子网掩码（目标无 / 掩码时生效）', maskIn),
        field('下一跳网关', gwIn),
        field('跃点 (Metric)', metricIn)
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  return h(
    'div',
    { class: 'stack' },
    renderCard(
      cardHeadRow(
        '局域网 (LAN) 参数',
        actionBtn(ctx, '编辑局域网 IP', openLanEditModal, { className: 'btn btn-primary btn-sm' })
      ),
      h(
        'dl',
        { class: 'kv-list' },
        h('dt', null, '桥接设备'), h('dd', { class: 'mono' }, lan.device || 'br-lan'),
        h('dt', null, '管理 IPv4'), h('dd', { class: 'mono' }, lan.ipaddr || '--'),
        h('dt', null, '子网掩码'), h('dd', { class: 'mono' }, lan.netmask || '255.255.255.0'),
        h('dt', null, 'IPv6 分配长度'), h('dd', { class: 'mono' }, lan.ip6assign ? `/${lan.ip6assign}` : '未启用')
      )
    ),
    renderCard(
      cardHeadRow(
        `静态路由配置 (${staticRoutes.length})`,
        actionBtn(ctx, '+ 添加静态路由', openAddRouteModal, { className: 'btn btn-primary btn-sm' })
      ),
      renderDataTable(
        [
          { key: 'target', label: '目标网段', mono: true, render: (r) => r.target || r.destination || '--' },
          { key: 'netmask', label: '掩码', mono: true, render: (r) => r.netmask || r.mask || '--' },
          { key: 'gateway', label: '下一跳网关', mono: true, render: (r) => r.gateway || '--' },
          { key: 'interface', label: '出口接口', mono: true },
          { key: 'metric', label: '跃点', mono: true, render: (r) => String(r.metric ?? 0) },
          {
            key: '_ops',
            label: '操作',
            align: 'right',
            render: (r) =>
              actionBtn(
                ctx,
                '删除',
                () =>
                  openConfirmModal(
                    ctx,
                    '删除静态路由',
                    `确定删除前往「${r.target || r.destination}」的静态路由吗？`,
                    '确认删除',
                    async () => {
                      await ctx.api.post('/api/v2/services/routes', {
                        action: 'delete_route',
                        id: r.id || r.target,
                        target: r.target || r.destination,
                      });
                      notify(ctx, '静态路由已删除', 'ok');
                      await reload();
                    }
                  ),
                { className: 'btn btn-danger btn-sm' }
              ),
          },
        ],
        staticRoutes,
        '暂无自定义静态路由，点击右上角「+ 添加静态路由」新增旁路由或子网路由'
      )
    ),
    renderCard(
      `内核实时路由表 (${kernelRoutes.length})`,
      renderDataTable(
        [
          { key: 'target', label: '目标网段', mono: true, render: (r) => r.target || r.destination || '0.0.0.0' },
          { key: 'gateway', label: '下一跳网关', mono: true, render: (r) => r.gateway || '0.0.0.0' },
          { key: 'netmask', label: '掩码', mono: true, render: (r) => r.netmask || r.mask || '--' },
          { key: 'interface', label: '出口接口', mono: true },
          { key: 'metric', label: '跃点', mono: true, render: (r) => String(r.metric ?? 0) },
        ],
        kernelRoutes,
        '暂无内核路由条目'
      )
    )
  );
}

// ============================================================================
// Tab 4: DDNS & UPnP
// ============================================================================
async function renderDdnsTab(ctx, reload) {
  const [ddns, upnp] = await Promise.all([
    ctx.api.get('/api/v2/services/ddns').catch(() => ({ services: [] })),
    ctx.api.get('/api/v2/services/upnp').catch(() => ({ enabled: false, leases: [] })),
  ]);
  const ddnsList = ddns.services || ddns.entries || [];
  const leases = upnp.leases || [];
  const upnpEnabled = Boolean(upnp.enabled);

  function openDdnsModal(existing = null) {
    if (!guardWrite(ctx)) return;
    const isEdit = Boolean(existing);
    const nameIn = h('input', {
      class: 'input mono',
      value: existing?.name || '',
      placeholder: '例如 myddns_v4',
      disabled: isEdit,
    });
    const curSvc = existing?.service_name || DDNS_PROVIDERS[0];
    const providerChoices = DDNS_PROVIDERS.includes(curSvc) ? DDNS_PROVIDERS : [curSvc, ...DDNS_PROVIDERS];
    const svcSel = selectWithOptions(providerChoices.map((p) => [p, p]), curSvc);
    const domainIn = h('input', { class: 'input mono', value: existing?.domain || '', placeholder: '例如 home.example.org' });
    const ifaceSel = selectWithOptions([['wan', 'wan（IPv4 宽带）'], ['wan6', 'wan6（IPv6 宽带）']], existing?.interface || 'wan');
    const userIn = h('input', { class: 'input', value: existing?.username || '', placeholder: '账号 / AccessKey ID（可选）' });
    const passIn = h('input', {
      class: 'input',
      type: 'password',
      placeholder: isEdit ? '留空表示保持原有密钥不变' : 'Token / API 密钥',
    });
    const showPassBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => {
          const showing = passIn.type === 'text';
          passIn.type = showing ? 'password' : 'text';
          showPassBtn.textContent = showing ? '显示' : '隐藏';
        },
      },
      '显示'
    );
    const enabledChk = h('input', { type: 'checkbox', checked: existing ? Boolean(existing.enabled) : true });

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, isEdit ? '保存修改' : '添加 DDNS');
    saveBtn.addEventListener('click', async () => {
      const name = nameIn.value.trim();
      const domain = domainIn.value.trim();
      if (!name || !/^[a-zA-Z0-9_-]+$/.test(name)) {
        notify(ctx, '配置名称仅允许字母、数字、下划线或短横线', 'warn');
        return;
      }
      if (!domain) {
        notify(ctx, '请填写要绑定的动态域名', 'warn');
        return;
      }
      saveBtn.disabled = true;
      try {
        const payload = {
          action: isEdit ? 'edit' : 'add',
          name,
          service_name: svcSel.value,
          domain,
          interface: ifaceSel.value,
          username: userIn.value.trim(),
          enabled: enabledChk.checked,
        };
        if (passIn.value) payload.password = passIn.value;
        await ctx.api.post('/api/v2/services/ddns', payload);
        ctx.store.closeModal();
        notify(ctx, isEdit ? `DDNS 配置 ${name} 已更新` : `DDNS 配置 ${name} 已创建`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `保存失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    ctx.store.openModal(
      isEdit ? `编辑 DDNS — ${existing.name}` : '新增 DDNS 动态域名',
      h(
        'div',
        { class: 'stack' },
        h(
          'div',
          { class: 'form-grid' },
          field('配置名称', nameIn, isEdit ? '已有配置名不可修改' : '唯一英文标识'),
          field('DDNS 服务商', svcSel),
          field('动态域名', domainIn),
          field('绑定出口接口', ifaceSel),
          field('账号 / AccessKey ID', userIn),
          field('密钥 / Token', h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, passIn, showPassBtn))
        ),
        h(
          'div',
          { class: 'switch-row' },
          h('div', null, h('div', { style: { fontWeight: 600 } }, '启用此 DDNS 自动更新')),
          enabledChk
        )
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  async function toggleUpnp() {
    if (!guardWrite(ctx)) return;
    try {
      await ctx.api.post('/api/v2/services/upnp', { enabled: !upnpEnabled });
      notify(ctx, !upnpEnabled ? 'UPnP 端口自动映射已启用' : 'UPnP 端口自动映射已停用', 'ok');
      await reload();
    } catch (err) {
      notify(ctx, `切换 UPnP 失败：${err?.message || err}`, 'danger');
    }
  }

  return h(
    'div',
    { class: 'stack' },
    renderCard(
      cardHeadRow(
        `DDNS 动态域名 (${ddnsList.length})`,
        actionBtn(ctx, '+ 新增 DDNS', () => openDdnsModal(null), { className: 'btn btn-primary btn-sm' })
      ),
      renderDataTable(
        [
          { key: 'name', label: '配置名', render: (r) => h('strong', { class: 'mono' }, r.name || '--') },
          { key: 'service_name', label: '服务商', mono: true },
          { key: 'domain', label: '域名', mono: true },
          {
            key: 'has_password',
            label: '密钥',
            render: (r) => renderBadge(r.has_password ? 'info' : 'muted', r.has_password ? '已配置' : '未配置'),
          },
          { key: 'enabled', label: '状态', render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '启用' : '停用') },
          {
            key: '_ops',
            label: '操作',
            align: 'right',
            render: (r) =>
              h(
                'div',
                { class: 'row', style: { justifyContent: 'flex-end' } },
                actionBtn(ctx, '立即更新', async () => {
                  try {
                    await ctx.api.post('/api/v2/services/ddns', { action: 'force_update', name: r.name });
                    notify(ctx, `已触发 ${r.name} 立即刷新解析`, 'ok');
                  } catch (err) {
                    notify(ctx, `刷新失败：${err?.message || err}`, 'danger');
                  }
                }),
                actionBtn(ctx, '编辑', () => openDdnsModal(r)),
                actionBtn(
                  ctx,
                  '删除',
                  () =>
                    openConfirmModal(
                      ctx,
                      '删除 DDNS 配置',
                      `确定删除 DDNS 配置「${r.name}」(${r.domain || '--'}) 吗？`,
                      '确认删除',
                      async () => {
                        await ctx.api.post('/api/v2/services/ddns', { action: 'delete', name: r.name });
                        notify(ctx, `已删除 DDNS 配置 ${r.name}`, 'ok');
                        await reload();
                      }
                    ),
                  { className: 'btn btn-danger btn-sm' }
                )
              ),
          },
        ],
        ddnsList,
        '暂未配置 DDNS 动态域名，点击右上角「+ 新增 DDNS」快速添加'
      )
    ),
    renderCard(
      cardHeadRow(
        `UPnP 实时端口映射 (${leases.length})`,
        h(
          'div',
          { class: 'row' },
          renderBadge(upnpEnabled ? 'ok' : 'muted', upnpEnabled ? '服务已开启' : '服务已停用'),
          actionBtn(ctx, upnpEnabled ? '停用 UPnP' : '启用 UPnP', toggleUpnp, {
            className: upnpEnabled ? 'btn btn-sm' : 'btn btn-primary btn-sm',
          }),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => reload() }, '刷新映射')
        )
      ),
      renderDataTable(
        [
          { key: 'proto', label: '协议', mono: true },
          { key: 'ext_port', label: '外网端口', mono: true },
          { key: 'int_ip', label: '内网 IP', mono: true },
          { key: 'int_port', label: '内网端口', mono: true },
          { key: 'description', label: '描述', render: (r) => r.description || '--' },
        ],
        leases,
        upnpEnabled ? '当前暂无活跃 UPnP 映射记录' : 'UPnP 服务未开启，开启后局域网应用可按需自动申请端口映射'
      )
    )
  );
}

// ============================================================================
// Tab 5: Network Tools with 1-Click Quick Target Pills
// ============================================================================
async function renderToolsTab(ctx) {
  const [lan, toolsInfo] = await Promise.all([
    ctx.api.get('/api/v2/services/lan').catch(() => ({})),
    ctx.api.get('/api/v2/services/tools').catch(() => ({ recent_tasks: [] })),
  ]);

  const gatewayIp = lan.ipaddr || '192.168.10.1';
  const quickTargets = [
    { label: `宽带网关 (${gatewayIp})`, target: gatewayIp, tool: 'ping' },
    { label: '阿里 DNS (223.5.5.5)', target: '223.5.5.5', tool: 'ping' },
    { label: '腾讯 DNS (119.29.29.29)', target: '119.29.29.29', tool: 'ping' },
    { label: '百度 (www.baidu.com)', target: 'www.baidu.com', tool: 'ping' },
    { label: 'GitHub (github.com)', target: 'github.com', tool: 'ping' },
  ];

  const toolSel = h(
    'select',
    { class: 'select' },
    h('option', { value: 'ping' }, 'Ping 连通性测试'),
    h('option', { value: 'nslookup' }, 'DNS 域名解析 (nslookup)'),
    h('option', { value: 'traceroute' }, '路由追踪 (traceroute)')
  );
  const targetIn = h('input', { class: 'input mono', value: '223.5.5.5', placeholder: '输入 IP 地址或域名' });
  const outPre = h('pre', { class: 'code-block', style: { display: 'none' } });
  const runBtn = actionBtn(ctx, '开始测试', null, { type: 'submit', className: 'btn btn-primary' });
  const copyBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm',
      style: { display: 'none' },
      onClick: async () => {
        try {
          if (navigator?.clipboard?.writeText) {
            await navigator.clipboard.writeText(outPre.textContent || '');
            notify(ctx, '诊断结果已复制到剪贴板', 'ok');
          }
        } catch {
          notify(ctx, '当前浏览器不支持一键复制', 'warn');
        }
      },
    },
    '复制结果'
  );
  const clearBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm',
      style: { display: 'none' },
      onClick: () => {
        outPre.textContent = '';
        outPre.style.display = 'none';
        copyBtn.style.display = 'none';
        clearBtn.style.display = 'none';
      },
    },
    '清空'
  );

  let activeTargetKey = '';
  const pillMap = new Map();

  async function executeTool(tool, target) {
    if (!guardWrite(ctx)) return;
    const cleanTarget = String(target || '').trim();
    if (!cleanTarget) {
      notify(ctx, '请输入待测试的目标 IP 或域名', 'warn');
      return;
    }
    runBtn.disabled = true;
    outPre.style.display = 'block';
    copyBtn.style.display = 'inline-flex';
    clearBtn.style.display = 'inline-flex';
    outPre.textContent = `正在执行 ${tool} ${cleanTarget}，请稍候…`;
    try {
      const res = await ctx.api.post('/api/v2/services/tools/run', { tool, target: cleanTarget });
      outPre.textContent =
        res.output ||
        res.stdout ||
        (res.task_id
          ? `诊断任务已提交：${res.tool || tool} → ${res.target || cleanTarget}（状态：${res.status || '排队中'}）`
          : '诊断执行完成');
    } catch (err) {
      outPre.textContent = `执行失败：${err?.message || err}`;
    } finally {
      runBtn.disabled = isReplay(ctx);
    }
  }

  const quickBar = h(
    'div',
    { class: 'stack', style: { gap: '8px' } },
    h('div', { style: { fontSize: '12.5px', fontWeight: 560, color: 'var(--ink-2)' } }, '常用目标快捷点测（点击即测）'),
    h(
      'div',
      { class: 'scenario-pills' },
      ...quickTargets.map((item) => {
        const pill = h(
          'button',
          {
            type: 'button',
            class: 'scenario-pill',
            disabled: isReplay(ctx),
            'data-mutates-hw': 'true',
            onClick: () => {
              activeTargetKey = item.target;
              for (const [k, btn] of pillMap.entries()) {
                btn.className = `scenario-pill ${k === activeTargetKey ? 'active' : ''}`.trim();
              }
              targetIn.value = item.target;
              executeTool(toolSel.value || item.tool, item.target);
            },
          },
          item.label
        );
        pillMap.set(item.target, pill);
        return pill;
      })
    )
  );

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: (ev) => {
        ev.preventDefault();
        executeTool(toolSel.value, targetIn.value);
      },
    },
    quickBar,
    h(
      'div',
      { class: 'form-grid', style: { gridTemplateColumns: '1fr 1.4fr auto' } },
      field('诊断工具', toolSel),
      field('目标地址', targetIn),
      h('div', { class: 'row' }, runBtn, copyBtn, clearBtn)
    ),
    outPre
  );

  const recentTasks = toolsInfo.recent_tasks || [];
  return h(
    'div',
    { class: 'stack' },
    renderCard('网络排障工具箱', form),
    recentTasks.length > 0
      ? renderCard(
          `最近诊断记录 (${recentTasks.length})`,
          renderDataTable(
            [
              { key: 'tool', label: '工具', mono: true },
              { key: 'target', label: '目标地址', mono: true },
              { key: 'status', label: '状态', render: (r) => renderBadge(r.status === 'done' ? 'ok' : 'info', r.status || '已完成') },
              {
                key: '_ops',
                label: '快捷操作',
                align: 'right',
                render: (r) =>
                  actionBtn(ctx, '再测一次', () => {
                    toolSel.value = ['ping', 'nslookup', 'traceroute'].includes(r.tool) ? r.tool : 'ping';
                    targetIn.value = r.target || '';
                    executeTool(toolSel.value, targetIn.value);
                  }),
              },
            ],
            recentTasks.slice(0, 10)
          )
        )
      : null
  );
}

// ============================================================================
// Main View Export
// ============================================================================
export async function renderView(ctx, subRoute) {
  const norm =
    subRoute === 'routes' || subRoute === 'devices'
      ? 'lan'
      : subRoute === 'upnp' || subRoute === 'apps'
        ? 'ddns'
        : subRoute === 'storage' || subRoute === 'terminal'
          ? 'tools'
          : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'dhcp';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

  wrap.appendChild(
    renderTabs(TABS, active, (id) => {
      if (typeof ctx?.store?.navigate === 'function') ctx.store.navigate(`services/${id}`);
    })
  );
  if (isReplay(ctx)) {
    wrap.appendChild(renderAlert('warn', '只读回放状态', '当前为历史回放视角，所有配置修改与诊断执行按钮已暂停，切回实时态后可操作。'));
  }
  wrap.appendChild(host);

  async function paint() {
    clearEl(host);
    try {
      if (active === 'dhcp') host.appendChild(await renderDhcpTab(ctx, paint));
      else if (active === 'dns') host.appendChild(await renderDnsTab(ctx, paint));
      else if (active === 'lan') host.appendChild(await renderLanTab(ctx, paint));
      else if (active === 'ddns') host.appendChild(await renderDdnsTab(ctx, paint));
      else host.appendChild(await renderToolsTab(ctx));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return wrap;
}
