// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Intranet Services & Tools — Full CRUD Modals Across All 6 Subviews

import {
  fmtBytes,
  h,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';

const VALID_SUBS = new Set(['dhcp', 'dns', 'lan', 'ddns', 'storage', 'tools']);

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

function asBool(val, fallback = false) {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val !== 0;
  if (typeof val === 'string') {
    const s = val.trim().toLowerCase();
    if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
    if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  }
  return fallback;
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
  const sel = h(
    'select',
    { class: 'select' },
    ...options.map(([val, label]) => h('option', { value: val, selected: String(current) === String(val) }, label))
  );
  if (current !== undefined && current !== null) sel.value = String(current);
  return sel;
}

function fmtUnixTime(sec) {
  const n = Number(sec || 0);
  if (!n) return '--';
  const d = new Date(n * 1000);
  if (Number.isNaN(d.getTime())) return '--';
  const p = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

async function uploadBinary(ctx, url, file) {
  if (isReplay(ctx)) throw new Error('当前处于只读回放状态，切回实时态后可上传文件');
  if (typeof fetch !== 'function') throw new Error('当前环境不支持二进制上传');
  const csrf = ctx.api?.getCsrf?.() || ctx.store?.getState?.()?.auth?.csrfToken || '';
  const headers = {
    Accept: 'application/json',
    'Content-Type': 'application/octet-stream',
    'X-Ferro-View-Mode': 'live',
  };
  if (csrf) headers['X-Ferro-CSRF'] = csrf;
  const res = await fetch(url, { method: 'POST', credentials: 'same-origin', headers, body: file });
  const txt = await res.text();
  let data = null;
  if (txt) {
    try { data = JSON.parse(txt); } catch (_) { data = { raw: txt }; }
  }
  if (!res.ok) throw new Error(data?.message || data?.error || `上传失败 (HTTP ${res.status})`);
  return data || { ok: true };
}

function smartBaseDevice(dev) {
  const s = String(dev || '').trim();
  const sd = s.match(/^(\/dev\/sd[a-z])\d*$/);
  if (sd) return sd[1];
  const nv = s.match(/^(\/dev\/nvme\d+n\d+)(?:p\d+)?$/);
  if (nv) return nv[1];
  return '';
}

function isFormattablePartition(disk) {
  if (!disk || disk.mounted) return false;
  return /^\/dev\/(sd[a-z][0-9]+|nvme[0-9]+n[0-9]+p[0-9]+)$/.test(String(disk.device || '').trim());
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

  function parseRaFlags(raw) {
    if (Array.isArray(raw)) return raw.map((x) => String(x).trim()).filter(Boolean);
    return String(raw || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  }

  function openPoolModal(pool) {
    if (!guardWrite(ctx)) return;
    const startIn = h('input', { class: 'input mono', type: 'number', min: '1', max: '254', value: String(pool.start ?? '100') });
    const limitIn = h('input', { class: 'input mono', type: 'number', min: '1', max: '250', value: String(pool.limit ?? '150') });
    const leaseIn = h('input', { class: 'input mono', value: String(pool.leasetime || '12h'), placeholder: '例如 12h、24h' });
    const v6Sel = selectWithOptions(
      [['server', '服务器模式 (server)'], ['relay', '中继模式 (relay)'], ['hybrid', '混合模式 (hybrid)'], ['disabled', '关闭 (disabled)']],
      pool.dhcpv6 || 'server'
    );
    const raSel = selectWithOptions(
      [['server', '服务器模式 (server)'], ['relay', '中继模式 (relay)'], ['hybrid', '混合模式 (hybrid)'], ['disabled', '关闭 (disabled)']],
      pool.ra || 'server'
    );
    const ndpSel = selectWithOptions(
      [['disabled', '关闭 (disabled)'], ['relay', '中继模式 (relay)'], ['hybrid', '混合模式 (hybrid)']],
      pool.ndp || 'disabled'
    );
    const raDefSel = selectWithOptions(
      [['0', '仅存在上游前缀时通告 (0)'], ['1', '无上游前缀时也通告 (1)'], ['2', '始终强制通告默认路由 (2)']],
      String(pool.ra_default ?? '0')
    );
    const flagsList = parseRaFlags(pool.ra_flags);
    const slaacChk = h('input', { type: 'checkbox', checked: asBool(pool.ra_slaac, true) });
    const flagMChk = h('input', { type: 'checkbox', checked: flagsList.includes('managed-config') });
    const flagOChk = h('input', { type: 'checkbox', checked: flagsList.includes('other-config') });
    const enabledChk = h('input', { type: 'checkbox', checked: !pool.ignore });

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '保存并生效');
    saveBtn.addEventListener('click', async () => {
      saveBtn.disabled = true;
      const ra_flags = [];
      if (flagMChk.checked) ra_flags.push('managed-config');
      if (flagOChk.checked) ra_flags.push('other-config');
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
          ndp: ndpSel.value,
          ra_slaac: slaacChk.checked,
          ra_default: raDefSel.value,
          ra_flags,
          ignore: !enabledChk.checked,
        });
        ctx.store.closeModal();
        notify(ctx, `接口 ${pool.interface || pool.name} 的 DHCP / IPv6 地址池已更新`, 'ok');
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
        field('IPv6 路由通告 (RA)', raSel),
        field('NDP 代理 (ndp)', ndpSel),
        field('RA 默认路由策略 (ra_default)', raDefSel)
      ),
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 600 } }, '启用 SLAAC 无状态地址分配 (ra_slaac)'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '允许 Android / iOS 等终端通过 RA 前缀自动生成 IPv6 地址')
        ),
        slaacChk
      ),
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 600 } }, 'RA 标志：有状态地址分配 (managed-config)'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '设置 M 标志，指示终端向 DHCPv6 服务器请求地址')
        ),
        flagMChk
      ),
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 600 } }, 'RA 标志：下发 DNS 等配置 (other-config)'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '设置 O 标志，指示终端向 DHCPv6 获取 DNS 等辅助配置')
        ),
        flagOChk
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
      `编辑 DHCP / IPv6 地址池 — ${pool.interface || pool.name}`,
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
          {
            key: 'dhcpv6',
            label: 'DHCPv6 / RA / NDP',
            mono: true,
            render: (r) => {
              const flags = parseRaFlags(r.ra_flags);
              const extras = [asBool(r.ra_slaac, true) ? 'SLAAC' : '关SLAAC'];
              if (flags.length) {
                extras.push(flags.map((f) => (f === 'managed-config' ? 'M' : f === 'other-config' ? 'O' : f)).join('+'));
              }
              const defStr = String(r.ra_default ?? '0');
              if (defStr && defStr !== '0') extras.push(`默认路由=${defStr}`);
              return `${r.dhcpv6 || 'server'} / ${r.ra || 'server'} / ${r.ndp || 'disabled'} (${extras.join(', ')})`;
            },
          },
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
  const allStatic = Array.isArray(routesData.static_routes) ? routesData.static_routes : [];
  const explicitStatic6 = routesData.static_routes6 || routesData.routes6 || lan.routes6;
  const staticRoutes4 = allStatic.filter(
    (r) => String(r.family || '').toLowerCase() !== 'ipv6' && !String(r.target || r.destination || '').includes(':')
  );
  const staticRoutes6 = Array.isArray(explicitStatic6)
    ? explicitStatic6
    : allStatic.filter(
        (r) => String(r.family || '').toLowerCase() === 'ipv6' || String(r.target || r.destination || '').includes(':')
      );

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

  let routeFamily = 'ipv4';
  const staticTableHost = h('div');
  const famPills = new Map();

  function openAddRouteModal(initialFamily = routeFamily) {
    if (!guardWrite(ctx)) return;
    const famSel = selectWithOptions(
      [['ipv4', 'IPv4 静态路由 (route)'], ['ipv6', 'IPv6 静态路由 (route6)']],
      initialFamily
    );
    const ifaceIn = selectWithOptions(
      [['lan', 'lan（局域网）'], ['wan', 'wan（宽带主线）'], ['wan6', 'wan6（IPv6 出口）']],
      initialFamily === 'ipv6' ? 'wan6' : 'lan'
    );
    const targetIn = h('input', {
      class: 'input mono',
      placeholder: initialFamily === 'ipv6' ? '例如 fd00:10::/48 或 2001:db8::/32' : '例如 10.10.0.0/16 或 10.10.0.0',
    });
    const maskIn = h('input', { class: 'input mono', value: '255.255.255.0', placeholder: '255.255.255.0' });
    const maskField = field('子网掩码（目标无 / 掩码时生效）', maskIn);
    if (initialFamily === 'ipv6') maskField.style.display = 'none';
    const gwIn = h('input', {
      class: 'input mono',
      placeholder: initialFamily === 'ipv6' ? '例如 fe80::1 或 fd00::1（可选）' : `例如 ${subnetPrefix(lan.ipaddr)}.254`,
    });
    const metricIn = h('input', { class: 'input mono', type: 'number', min: '0', max: '9999', value: '10' });

    famSel.addEventListener('change', () => {
      const isV6 = famSel.value === 'ipv6';
      maskField.style.display = isV6 ? 'none' : '';
      targetIn.setAttribute('placeholder', isV6 ? '例如 fd00:10::/48 或 2001:db8::/32' : '例如 10.10.0.0/16 或 10.10.0.0');
      gwIn.setAttribute('placeholder', isV6 ? '例如 fe80::1 或 fd00::1（可选）' : `例如 ${subnetPrefix(lan.ipaddr)}.254`);
      ifaceIn.value = isV6 ? 'wan6' : 'lan';
    });

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '添加静态路由');
    saveBtn.addEventListener('click', async () => {
      const isV6 = famSel.value === 'ipv6';
      const target = targetIn.value.trim();
      const gateway = gwIn.value.trim();
      if (!target) {
        notify(ctx, isV6 ? '请填写 IPv6 目标前缀（如 fd00:10::/48）' : '请填写目标网段（如 10.10.0.0/16）', 'warn');
        return;
      }
      if (isV6 && !target.includes(':')) {
        notify(ctx, 'IPv6 路由目标必须为合法的 IPv6 前缀（含冒号）', 'warn');
        return;
      }
      saveBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/services/routes', {
          action: isV6 ? 'add_route6' : 'add_route',
          family: isV6 ? 'ipv6' : 'ipv4',
          interface: ifaceIn.value,
          target,
          netmask: isV6 || target.includes('/') ? '' : maskIn.value.trim(),
          gateway,
          metric: Number(metricIn.value || 10),
        });
        ctx.store.closeModal();
        notify(ctx, `${isV6 ? 'IPv6' : 'IPv4'} 静态路由 ${target} 已添加`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `添加路由失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    ctx.store.openModal(
      '添加静态路由 (IPv4 / IPv6)',
      h(
        'div',
        { class: 'form-grid' },
        field('协议族', famSel),
        field('出口接口', ifaceIn),
        field('目标网段 / 前缀', targetIn),
        maskField,
        field('下一跳网关', gwIn),
        field('跃点 (Metric)', metricIn)
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  function renderStaticRoutesTable() {
    const isV6 = routeFamily === 'ipv6';
    const rows = isV6 ? staticRoutes6 : staticRoutes4;
    for (const [k, btn] of famPills.entries()) {
      btn.className = `scenario-pill ${k === routeFamily ? 'active' : ''}`.trim();
    }
    const cols = [
      { key: 'target', label: isV6 ? '目标 IPv6 前缀' : '目标网段', mono: true, render: (r) => r.target || r.destination || '--' },
      ...(isV6 ? [] : [{ key: 'netmask', label: '掩码', mono: true, render: (r) => r.netmask || r.mask || '--' }]),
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
                `删除 ${isV6 ? 'IPv6' : 'IPv4'} 静态路由`,
                `确定删除前往「${r.target || r.destination}」的${isV6 ? ' IPv6 ' : ' '}静态路由吗？`,
                '确认删除',
                async () => {
                  await ctx.api.post('/api/v2/services/routes', {
                    action: isV6 ? 'delete_route6' : 'delete_route',
                    family: isV6 ? 'ipv6' : 'ipv4',
                    id: r.id || r.target,
                    target: r.target || r.destination,
                  });
                  notify(ctx, `${isV6 ? 'IPv6' : 'IPv4'} 静态路由已删除`, 'ok');
                  await reload();
                }
              ),
            { className: 'btn btn-danger btn-sm' }
          ),
      },
    ];
    clearEl(staticTableHost);
    staticTableHost.appendChild(
      renderDataTable(
        cols,
        rows,
        isV6
          ? '暂无自定义 IPv6 静态路由 (route6)，点击右上角「+ 添加静态路由」新增'
          : '暂无自定义 IPv4 静态路由，点击右上角「+ 添加静态路由」新增旁路由或子网路由'
      )
    );
  }

  for (const [k, label] of [
    ['ipv4', `IPv4 路由 (${staticRoutes4.length})`],
    ['ipv6', `IPv6 路由 (${staticRoutes6.length})`],
  ]) {
    const b = h(
      'button',
      {
        type: 'button',
        class: `scenario-pill ${k === routeFamily ? 'active' : ''}`.trim(),
        onClick: () => {
          routeFamily = k;
          renderStaticRoutesTable();
        },
      },
      label
    );
    famPills.set(k, b);
  }
  renderStaticRoutesTable();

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
        `静态路由配置 (${staticRoutes4.length + staticRoutes6.length})`,
        h(
          'div',
          { class: 'row' },
          h('div', { class: 'scenario-pills' }, ...famPills.values()),
          actionBtn(ctx, '+ 添加静态路由', () => openAddRouteModal(routeFamily), { className: 'btn btn-primary btn-sm' })
        )
      ),
      staticTableHost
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
async function renderToolsTab(ctx, reload) {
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
    h('option', { value: 'traceroute' }, '路由追踪 (traceroute)'),
    h('option', { value: 'wol' }, '局域网唤醒 (WOL)')
  );
  const targetIn = h('input', { class: 'input mono', value: '223.5.5.5', placeholder: '输入 IP 地址或域名' });
  const targetLabel = h('label', null, '目标地址');
  toolSel.addEventListener('change', () => {
    const isWol = toolSel.value === 'wol';
    targetLabel.textContent = isWol ? '目标 MAC 地址' : '目标地址';
    targetIn.setAttribute('placeholder', isWol ? '输入目标 MAC，如 AA:BB:CC:DD:EE:FF' : '输入 IP 地址或域名');
    if (isWol && !/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(targetIn.value.trim())) {
      targetIn.value = '';
    } else if (!isWol && !targetIn.value.trim()) {
      targetIn.value = '223.5.5.5';
    }
  });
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
    let cleanTarget = String(target || '').trim();
    if (!cleanTarget) {
      notify(ctx, tool === 'wol' ? '请输入目标设备的 MAC 地址' : '请输入待测试的目标 IP 或域名', 'warn');
      return;
    }
    if (tool === 'wol') {
      cleanTarget = cleanTarget.toUpperCase();
      if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(cleanTarget)) {
        notify(ctx, '请输入合法的 MAC 地址（如 AA:BB:CC:DD:EE:FF）', 'warn');
        return;
      }
      targetIn.value = cleanTarget;
    }
    runBtn.disabled = true;
    outPre.style.display = 'block';
    copyBtn.style.display = 'inline-flex';
    clearBtn.style.display = 'inline-flex';
    outPre.textContent = tool === 'wol' ? `正在向 ${cleanTarget} 发送唤醒魔术包…` : `正在执行 ${tool} ${cleanTarget}，请稍候…`;
    try {
      const res = await ctx.api.post('/api/v2/services/tools/run', { tool, target: cleanTarget });
      outPre.textContent =
        res.output ||
        res.stdout ||
        (res.task_id
          ? `任务已提交：${res.tool || tool} → ${res.target || cleanTarget}（状态：${res.status || '已完成'}）`
          : tool === 'wol'
            ? `已向 ${cleanTarget} 发送 WOL 唤醒包`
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
              if (toolSel.value === 'wol') {
                toolSel.value = item.tool;
                targetLabel.textContent = '目标地址';
                targetIn.setAttribute('placeholder', '输入 IP 地址或域名');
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
      h('div', { class: 'field' }, targetLabel, targetIn),
      h('div', { class: 'row' }, runBtn, copyBtn, clearBtn)
    ),
    outPre
  );

  const ttyd = toolsInfo.ttyd || {};
  const ttydPort = String(ttyd.port || '7681');
  const ttydIface = ttyd.interface || '@lan';
  const ttydRunning = typeof ttyd.running === 'boolean' ? ttyd.running : null;
  const ttydEnabled = typeof ttyd.enabled === 'boolean' ? ttyd.enabled : null;
  const ttydBadge =
    ttydRunning === true
      ? renderBadge('ok', '运行中')
      : ttydRunning === false
        ? renderBadge('muted', ttydEnabled === false ? '已停用' : '未运行')
        : renderBadge(ttyd.configured ? 'ok' : 'muted', ttyd.configured ? '已配置' : '未配置');
  const proto = typeof location !== 'undefined' && location.protocol === 'https:' ? 'https:' : 'http:';
  const host = (typeof location !== 'undefined' && location.hostname) || gatewayIp;
  const ttydUrl = `${proto}//${host}:${ttydPort}/`;

  async function controlTtyd(action, label, ev) {
    if (!guardWrite(ctx)) return;
    const btn = ev?.currentTarget;
    if (btn) btn.disabled = true;
    try {
      await ctx.api.post(`/api/v2/system/services/ttyd/${action}`, {});
      notify(ctx, `Web 终端服务（ttyd）已${label}`, 'ok');
      if (typeof reload === 'function') await reload();
    } catch (err) {
      notify(ctx, `Web 终端${label}失败：${err?.message || err}`, 'danger');
    } finally {
      if (btn) btn.disabled = isReplay(ctx);
    }
  }

  const ttydKvItems = [
    h('dt', null, '监听端口'), h('dd', { class: 'mono' }, ttydPort),
    h('dt', null, '绑定接口'), h('dd', { class: 'mono' }, ttydIface),
    h('dt', null, '终端地址'), h('dd', { class: 'mono' }, ttydUrl),
  ];
  if (ttydEnabled !== null) {
    ttydKvItems.push(h('dt', null, '配置开关'), h('dd', null, ttydEnabled ? '已启用' : '已停用'));
  }

  const ttydCard = renderCard(
    cardHeadRow('Web 终端 (ttyd)', ttydBadge),
    h(
      'div',
      { class: 'stack' },
      h('dl', { class: 'kv-list' }, ...ttydKvItems),
      h(
        'div',
        { class: 'row' },
        h('a', { class: 'btn btn-primary btn-sm', href: ttydUrl, target: '_blank', rel: 'noopener noreferrer' }, '打开 Web 终端 ↗'),
        actionBtn(ctx, '启动', (ev) => controlTtyd('start', '启动', ev)),
        actionBtn(ctx, '重启', (ev) => controlTtyd('restart', '重启', ev)),
        actionBtn(ctx, '停止', (ev) => controlTtyd('stop', '停止', ev), { className: 'btn btn-danger btn-sm' })
      )
    )
  );

  const recentTasks = toolsInfo.recent_tasks || [];
  return h(
    'div',
    { class: 'stack' },
    renderCard('网络排障与唤醒工具箱', form),
    ttydCard,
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
                    toolSel.value = ['ping', 'nslookup', 'traceroute', 'wol'].includes(r.tool) ? r.tool : 'ping';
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
// Tab 6: USB Storage, SMART/Format, ksmbd, Remote CIFS & File Transfer
// ============================================================================
async function renderStorageTab(ctx, reload) {
  const [data, ftData] = await Promise.all([
    ctx.api.get('/api/v2/services/storage'),
    ctx.api.get('/api/v2/services/filetransfer').catch(() => ({ files: [] })),
  ]);
  const rawDisks = data.disks || data.partitions || [];
  const mounts = data.mounts || [];
  const ksmbd = data.ksmbd || {};
  const shares = data.shares || ksmbd.shares || [];
  const cifsSupported = data.cifs_supported !== false;
  const cifsMounts = data.cifs_mounts || [];
  const ftFiles = ftData.files || [];

  const mountByDev = new Map();
  for (const m of mounts) {
    if (m.device) {
      mountByDev.set(m.device, m);
      mountByDev.set(String(m.device).replace(/^\/dev\//, ''), m);
    }
  }
  const disks = rawDisks.map((d) => {
    const rawDev = String(d.device || d.name || '');
    const devPath = rawDev && !rawDev.startsWith('/') ? `/dev/${rawDev}` : rawDev;
    const m = mountByDev.get(devPath) || mountByDev.get(rawDev.replace(/^\/dev\//, '')) || null;
    const mp = d.mountpoint || d.mount_point || m?.mountpoint || '';
    return {
      ...d,
      device: devPath,
      fstype: d.fstype || m?.fstype || '--',
      mountpoint: mp,
      mounted: asBool(d.mounted, Boolean(mp)),
      size_bytes: d.size_bytes ?? (d.blocks_kib !== undefined ? Number(d.blocks_kib) * 1024 : undefined),
    };
  });
  const mntMountMap = new Map();
  for (const m of mounts) {
    if (String(m.mountpoint || '').startsWith('/mnt/')) {
      mntMountMap.set(m.mountpoint, { mountpoint: m.mountpoint, fstype: m.fstype || 'fs' });
    }
  }
  for (const d of disks) {
    if (d.mounted && String(d.mountpoint || '').startsWith('/mnt/') && !mntMountMap.has(d.mountpoint)) {
      mntMountMap.set(d.mountpoint, { mountpoint: d.mountpoint, fstype: d.fstype || 'fs' });
    }
  }
  const mntMounts = Array.from(mntMountMap.values());
  const ksmbdInstalled = ksmbd.installed !== false;
  const ksmbdRunning = asBool(ksmbd.running, false);
  const ksmbdEnabled = asBool(ksmbd.enabled, false);

  function openMountModal(disk) {
    if (!guardWrite(ctx)) return;
    const base = String(disk.device || 'sda1').replace(/^\/dev\//, '');
    const mpIn = h('input', { class: 'input mono', value: `/mnt/${base}`, placeholder: `/mnt/${base}` });
    const okBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '确认挂载');
    okBtn.addEventListener('click', async () => {
      const mountpoint = mpIn.value.trim();
      if (!mountpoint.startsWith('/mnt/') || mountpoint.includes('..')) {
        notify(ctx, '挂载点必须位于 /mnt/ 目录下且禁止包含 ..', 'warn');
        return;
      }
      okBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/services/storage', {
          action: 'mount',
          device: disk.device,
          mountpoint,
        });
        ctx.store.closeModal();
        notify(ctx, `已挂载 ${disk.device} → ${mountpoint}`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `挂载失败：${err?.message || err}`, 'danger');
        okBtn.disabled = false;
      }
    });
    ctx.store.openModal(
      `挂载存储分区 — ${disk.device}`,
      field('挂载目录路径', mpIn, '挂载至 /mnt/ 下子目录，可供下方 SMB 共享选择'),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), okBtn)
    );
  }

  function openSmartModal(disk) {
    if (!guardWrite(ctx)) return;
    const baseDev = smartBaseDevice(disk.device);
    if (!baseDev) return;
    const bodyHost = h('div', { class: 'stack' }, h('div', { style: { fontSize: '13px', color: 'var(--muted)' } }, `正在检测 ${baseDev} 的 SMART 健康状态…`));
    ctx.store.openModal(
      `磁盘 SMART 健康诊断 — ${baseDev}`,
      bodyHost,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭'))
    );
    ctx.api
      .post('/api/v2/services/storage', { action: 'smart_info', device: baseDev })
      .then((res) => {
        const info = res?.smart && typeof res.smart === 'object' ? { ...res, ...res.smart } : res || {};
        const health = info.health || info.health_status || (info.passed === true ? 'PASSED（健康）' : info.passed === false ? 'FAILED（异常）' : info.status || '--');
        const temp = info.temperature_c ?? info.temp_c ?? info.temperature;
        const hours = info.power_on_hours ?? info.power_on_hrs;
        const summary = info.summary || info.raw_summary || info.output || info.raw || info.message || '';
        const okHealth = /pass|ok|healthy|正常|健康/i.test(String(health)) || info.passed === true;
        clearEl(bodyHost);
        bodyHost.appendChild(
          h(
            'dl',
            { class: 'kv-list' },
            h('dt', null, '目标磁盘'), h('dd', { class: 'mono' }, info.device || baseDev),
            h('dt', null, '健康状态'), h('dd', null, renderBadge(okHealth ? 'ok' : info.passed === false ? 'danger' : 'info', String(health))),
            h('dt', null, '磁盘温度'), h('dd', { class: 'mono' }, temp !== null && temp !== undefined && temp !== '' ? `${temp} °C` : '--'),
            h('dt', null, '通电时长'), h('dd', { class: 'mono' }, hours !== null && hours !== undefined && hours !== '' ? `${hours} 小时` : '--')
          )
        );
        if (summary) bodyHost.appendChild(h('pre', { class: 'code-block' }, String(summary)));
      })
      .catch((err) => {
        clearEl(bodyHost);
        bodyHost.appendChild(renderAlert('danger', 'SMART 检测失败', String(err?.message || err)));
      });
  }

  function openFormatModal(disk) {
    if (!guardWrite(ctx)) return;
    const fsSel = selectWithOptions(
      [['ext4', 'ext4（Linux 推荐，性能稳定）'], ['exfat', 'exFAT（兼容 Windows / macOS）'], ['btrfs', 'Btrfs（支持校验与快照）']],
      'ext4'
    );
    const confirmIn = h('input', { class: 'input mono', placeholder: '请输入 FORMAT 确认格式化' });
    const goBtn = h('button', { type: 'button', class: 'btn btn-danger', disabled: true }, '确认格式化');
    confirmIn.addEventListener('input', () => {
      goBtn.disabled = confirmIn.value.trim() !== 'FORMAT';
    });
    goBtn.addEventListener('click', async () => {
      if (confirmIn.value.trim() !== 'FORMAT') return;
      goBtn.disabled = true;
      goBtn.textContent = '正在格式化…';
      try {
        await ctx.api.post('/api/v2/services/storage', {
          action: 'format_part',
          device: disk.device,
          fstype: fsSel.value,
          confirm: 'FORMAT',
        });
        ctx.store.closeModal();
        notify(ctx, `分区 ${disk.device} 已格式化为 ${fsSel.value}`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `格式化失败：${err?.message || err}`, 'danger');
        goBtn.disabled = confirmIn.value.trim() !== 'FORMAT';
        goBtn.textContent = '确认格式化';
      }
    });
    ctx.store.openModal(
      `安全格式化外接分区 — ${disk.device}`,
      h(
        'div',
        { class: 'stack' },
        renderAlert('danger', '高危操作：分区数据将永久清空', `即将对未挂载的外接分区 ${disk.device} 执行 mkfs，原有全部文件无法恢复。`),
        h('div', { class: 'form-grid' }, field('目标文件系统', fsSel), field('二次确认（输入 FORMAT）', confirmIn))
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), goBtn)
    );
  }

  function openCifsModal(existing = null) {
    if (!guardWrite(ctx)) return;
    const isEdit = Boolean(existing);
    const srvIn = h('input', { class: 'input mono', value: existing?.server || '', placeholder: '例如 192.168.10.50' });
    const shareIn = h('input', { class: 'input mono', value: existing?.share || '', placeholder: '例如 Media' });
    const mpIn = h('input', { class: 'input mono', value: existing?.mountpoint || '/mnt/cifs', placeholder: '/mnt/nas' });
    const userIn = h('input', { class: 'input', value: existing?.username || '', placeholder: '留空为匿名访客' });
    const passIn = h('input', {
      class: 'input',
      type: 'password',
      placeholder: isEdit && existing?.has_password ? '留空保持原有密码不变' : '共享访问密码（可选）',
    });
    const eyeBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => {
          const showing = passIn.type === 'text';
          passIn.type = showing ? 'password' : 'text';
          eyeBtn.textContent = showing ? '显示' : '隐藏';
        },
      },
      '显示'
    );
    const clearPwdChk = isEdit && existing?.has_password ? h('input', { type: 'checkbox', checked: false }) : null;
    const verSel = selectWithOptions(
      [['3.0', 'SMB 3.0（推荐）'], ['2.1', 'SMB 2.1'], ['2.0', 'SMB 2.0'], ['1.0', 'SMB 1.0（旧设备）']],
      existing?.smbver || '3.0'
    );
    const modeSel = selectWithOptions([['rw', '读写 (rw)'], ['ro', '只读 (ro)']], existing?.mode || 'rw');

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, isEdit ? '保存修改' : '添加远程共享');
    saveBtn.addEventListener('click', async () => {
      const server = srvIn.value.trim();
      const share = shareIn.value.trim().replace(/^\/+/, '');
      const mountpoint = mpIn.value.trim();
      if (!server || !share) {
        notify(ctx, '请填写远程服务器地址与共享名称', 'warn');
        return;
      }
      if (!mountpoint.startsWith('/mnt/') || mountpoint.includes('..')) {
        notify(ctx, '本地挂载点必须位于 /mnt/ 目录下且禁止包含 ..', 'warn');
        return;
      }
      saveBtn.disabled = true;
      try {
        const payload = {
          action: 'cifs_save',
          server,
          share,
          mountpoint,
          username: userIn.value.trim(),
          smbver: verSel.value,
          iocharset: existing?.iocharset || 'utf8',
          mode: modeSel.value,
        };
        if (existing?.id) payload.id = existing.id;
        if (passIn.value) payload.password = passIn.value;
        else if (clearPwdChk?.checked) payload.clear_password = true;
        await ctx.api.post('/api/v2/services/storage', payload);
        ctx.store.closeModal();
        notify(ctx, `远程共享 //${server}/${share} 已保存`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `保存远程共享失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    ctx.store.openModal(
      isEdit ? `编辑远程共享 — //${existing.server}/${existing.share}` : '添加远程网络共享 (CIFS / SMB)',
      h(
        'div',
        { class: 'stack' },
        h(
          'div',
          { class: 'form-grid' },
          field('服务器 IP / 主机', srvIn),
          field('远端共享名', shareIn),
          field('本地挂载点', mpIn, '必须位于 /mnt/ 下'),
          field('SMB 协议版本', verSel),
          field('访问权限', modeSel),
          field('用户名（可选）', userIn),
          field('访问密码', h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, passIn, eyeBtn))
        ),
        clearPwdChk
          ? h('div', { class: 'switch-row' }, h('div', null, h('div', { style: { fontWeight: 600 } }, '清空已保存密码')), clearPwdChk)
          : null
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  function openAddShareModal() {
    if (!guardWrite(ctx)) return;
    const nameIn = h('input', { class: 'input', placeholder: '例如 USB-Disk 或 Media' });
    const pathIn = h('input', { class: 'input mono', value: mntMounts[0]?.mountpoint || '/mnt/sda1', placeholder: '/mnt/sda1' });
    const usersIn = h('input', { class: 'input mono', placeholder: '可选，如 root（留空表示不限用户）' });
    const roChk = h('input', { type: 'checkbox', checked: false });
    const guestChk = h('input', { type: 'checkbox', checked: true });
    const browseChk = h('input', { type: 'checkbox', checked: true });

    const mountPills = mntMounts.length > 0
      ? h(
          'div',
          { class: 'stack', style: { gap: '6px' } },
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '快捷选择已挂载目录：'),
          h(
            'div',
            { class: 'scenario-pills' },
            ...mntMounts.map((m) =>
              h(
                'button',
                {
                  type: 'button',
                  class: 'scenario-pill',
                  onClick: () => {
                    pathIn.value = m.mountpoint;
                    if (!nameIn.value.trim()) nameIn.value = String(m.mountpoint).split('/').filter(Boolean).pop() || 'share';
                  },
                },
                `${m.mountpoint} (${m.fstype || 'fs'})`
              )
            )
          )
        )
      : null;

    const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '添加共享目录');
    saveBtn.addEventListener('click', async () => {
      const name = nameIn.value.trim();
      const sharePath = pathIn.value.trim();
      const users = usersIn.value.trim();
      if (!name || /[\/\\\s]/.test(name)) {
        notify(ctx, '请输入合法的共享名称（不含空格或斜杠）', 'warn');
        return;
      }
      if (!sharePath.startsWith('/') || sharePath.includes('..')) {
        notify(ctx, '共享路径必须为绝对路径且禁止包含 ..', 'warn');
        return;
      }
      saveBtn.disabled = true;
      try {
        const payload = {
          action: 'add_share',
          name,
          path: sharePath,
          read_only: roChk.checked,
          guest_ok: guestChk.checked,
          browseable: browseChk.checked,
        };
        if (users) payload.users = users;
        await ctx.api.post('/api/v2/services/storage', payload);
        ctx.store.closeModal();
        notify(ctx, `共享目录「${name}」已添加`, 'ok');
        await reload();
      } catch (err) {
        notify(ctx, `添加共享失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = false;
      }
    });

    ctx.store.openModal(
      '添加 ksmbd 共享目录',
      h(
        'div',
        { class: 'stack' },
        mountPills,
        h(
          'div',
          { class: 'form-grid' },
          field('共享名称', nameIn),
          field('本地目录路径', pathIn),
          field('允许用户（可选）', usersIn)
        ),
        h('div', { class: 'switch-row' }, h('div', null, h('div', { style: { fontWeight: 600 } }, '只读访问')), roChk),
        h('div', { class: 'switch-row' }, h('div', null, h('div', { style: { fontWeight: 600 } }, '允许访客免密访问')), guestChk),
        h('div', { class: 'switch-row' }, h('div', null, h('div', { style: { fontWeight: 600 } }, '在网络邻居中可见')), browseChk)
      ),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), saveBtn)
    );
  }

  // ksmbd global config form
  const replayLocked = isReplay(ctx);
  const enabledChk = h('input', { type: 'checkbox', checked: ksmbdEnabled, disabled: replayLocked, 'data-mutates-hw': 'true' });
  const wgIn = h('input', { class: 'input mono', value: ksmbd.workgroup || 'WORKGROUP', placeholder: 'WORKGROUP', disabled: replayLocked });
  const srvNameIn = h('input', { class: 'input mono', value: ksmbd.name || 'FerroOS', placeholder: 'FerroOS', disabled: replayLocked });
  const descIn = h('input', { class: 'input', value: ksmbd.description || 'FerroOS SMB Share', placeholder: '共享服务描述', disabled: replayLocked });
  const ifaceIn = h('input', { class: 'input mono', value: ksmbd.interface || 'lan', placeholder: 'lan', disabled: replayLocked });
  const saveGlobalBtn = actionBtn(ctx, '保存全局设置', null, { type: 'submit', className: 'btn btn-primary' });

  const globalForm = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!guardWrite(ctx)) return;
        saveGlobalBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/services/storage', {
            action: 'set_global',
            enabled: enabledChk.checked,
            workgroup: wgIn.value.trim() || 'WORKGROUP',
            name: srvNameIn.value.trim() || 'FerroOS',
            description: descIn.value.trim(),
            interface: ifaceIn.value.trim() || 'lan',
          });
          notify(ctx, 'ksmbd 全局共享设置已保存并重启生效', 'ok');
          await reload();
        } catch (err) {
          notify(ctx, `保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveGlobalBtn.disabled = isReplay(ctx);
        }
      },
    },
    h(
      'div',
      { class: 'switch-row' },
      h(
        'div',
        null,
        h('div', { style: { fontWeight: 600 } }, '启用 ksmbd 内核级 SMB 文件共享'),
        h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '无 USB 磁盘挂载时建议停用，节省常驻内存')
      ),
      enabledChk
    ),
    h(
      'div',
      { class: 'form-grid' },
      field('工作组 (Workgroup)', wgIn),
      field('服务器名称', srvNameIn),
      field('描述信息', descIn),
      field('监听接口', ifaceIn)
    ),
    h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, saveGlobalBtn)
  );

  return h(
    'div',
    { class: 'stack' },
    !ksmbdInstalled
      ? renderAlert('info', '未检测到 ksmbd 软件包', '当前固件未安装 ksmbd.mountd，可前往「系统维护 → 软件包管理」安装 ksmbd-server 后启用局域网 SMB 共享。')
      : null,
    h(
      'div',
      { class: 'stat-grid' },
      renderStatTile('USB 磁盘 / 分区', String(disks.length), '已识别块设备', disks.length > 0 ? 'ok' : 'neutral'),
      renderStatTile('已挂载目录', String(mntMounts.length), '/mnt 挂载点', mntMounts.length > 0 ? 'info' : 'neutral'),
      renderStatTile('ksmbd 服务', ksmbdRunning ? '运行中' : '已停用', `工作组 ${ksmbd.workgroup || 'WORKGROUP'}`, ksmbdRunning ? 'ok' : 'neutral'),
      renderStatTile('SMB 共享目录', String(shares.length), '局域网文件共享', 'info')
    ),
    renderCard(
      cardHeadRow(
        `USB 磁盘与分区 (${disks.length})`,
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => reload() }, '刷新磁盘')
      ),
      renderDataTable(
        [
          { key: 'device', label: '设备节点', mono: true, render: (r) => h('strong', { class: 'mono' }, r.device || '--') },
          { key: 'model', label: '型号 / 卷标', render: (r) => r.label || r.model || '--' },
          { key: 'size_bytes', label: '容量', mono: true, render: (r) => fmtBytes(r.size_bytes) },
          { key: 'fstype', label: '文件系统', mono: true },
          { key: 'mountpoint', label: '挂载点', mono: true, render: (r) => r.mountpoint || '未挂载' },
          { key: 'mounted', label: '状态', render: (r) => renderBadge(r.mounted ? 'ok' : 'muted', r.mounted ? '已挂载' : '未挂载') },
          {
            key: '_ops',
            label: '操作',
            align: 'right',
            render: (r) => {
              const btns = [];
              if (r.mounted) {
                btns.push(
                  actionBtn(
                    ctx,
                    '卸载',
                    () =>
                      openConfirmModal(
                        ctx,
                        '安全卸载分区',
                        `确定卸载「${r.device}」(${r.mountpoint}) 吗？请确保局域网无设备正在读写文件。`,
                        '确认卸载',
                        async () => {
                          await ctx.api.post('/api/v2/services/storage', {
                            action: 'umount',
                            device: r.device,
                            mountpoint: r.mountpoint,
                          });
                          notify(ctx, `已安全卸载 ${r.device}`, 'ok');
                          await reload();
                        }
                      ),
                    { className: 'btn btn-danger btn-sm' }
                  )
                );
              } else {
                btns.push(actionBtn(ctx, '挂载', () => openMountModal(r), { className: 'btn btn-primary btn-sm' }));
              }
              if (smartBaseDevice(r.device)) {
                btns.push(actionBtn(ctx, 'SMART 健康', () => openSmartModal(r)));
              }
              if (isFormattablePartition(r)) {
                btns.push(actionBtn(ctx, '格式化', () => openFormatModal(r), { className: 'btn btn-danger btn-sm' }));
              }
              return h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, ...btns);
            },
          },
        ],
        disks,
        '当前未检测到 USB 磁盘或分区（插入 U 盘或移动硬盘后点击「刷新磁盘」）'
      )
    ),
    renderCard(
      cardHeadRow(
        'ksmbd 文件共享全局设置',
        h(
          'div',
          { class: 'row' },
          renderBadge(ksmbdRunning ? 'ok' : 'muted', ksmbdRunning ? '运行中' : '未运行'),
          actionBtn(ctx, '重启 ksmbd', async (ev) => {
            const btn = ev?.currentTarget;
            if (btn) btn.disabled = true;
            try {
              await ctx.api.post('/api/v2/services/storage', { action: 'restart' });
              notify(ctx, 'ksmbd 服务已重启', 'ok');
              await reload();
            } catch (err) {
              notify(ctx, `重启失败：${err?.message || err}`, 'danger');
              if (btn) btn.disabled = isReplay(ctx);
            }
          })
        )
      ),
      globalForm
    ),
    renderCard(
      cardHeadRow(
        `SMB 共享目录 (${shares.length})`,
        actionBtn(ctx, '+ 添加共享目录', openAddShareModal, { className: 'btn btn-primary btn-sm' })
      ),
      renderDataTable(
        [
          { key: 'name', label: '共享名称', render: (r) => h('strong', { class: 'mono' }, r.name || '--') },
          { key: 'path', label: '本地路径', mono: true },
          {
            key: '_perm',
            label: '权限策略',
            render: (r) => `${asBool(r.read_only, false) ? '只读' : '读写'} · ${asBool(r.guest_ok, true) ? '访客免密' : '需认证'}`,
          },
          {
            key: 'browseable',
            label: '可见性',
            render: (r) => {
              const vis = asBool(r.browseable, true);
              return renderBadge(vis ? 'ok' : 'muted', vis ? '可见' : '隐藏');
            },
          },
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
                    '删除 SMB 共享目录',
                    `确定移除共享目录「${r.name}」(${r.path}) 吗？（不会删除磁盘上的原始文件）`,
                    '确认删除',
                    async () => {
                      await ctx.api.post('/api/v2/services/storage', {
                        action: 'del_share',
                        name: r.name,
                        path: r.path,
                      });
                      notify(ctx, `已移除共享目录 ${r.name}`, 'ok');
                      await reload();
                    }
                  ),
                { className: 'btn btn-danger btn-sm' }
              ),
          },
        ],
        shares,
        '暂无 SMB 共享目录，挂载 USB 分区后点击右上角「+ 添加共享目录」'
      )
    ),
    renderCard(
      cardHeadRow(
        `远程网络共享挂载 (CIFS / SMB) (${cifsMounts.length})`,
        actionBtn(ctx, '+ 添加远程共享', () => openCifsModal(null), { className: 'btn btn-primary btn-sm' })
      ),
      h(
        'div',
        { class: 'stack' },
        !cifsSupported
          ? renderAlert('info', '未检测到 CIFS 内核支持', '当前固件未加载 kmod-fs-cifs，如需挂载局域网 NAS / SMB 共享请先安装对应模块。')
          : null,
        renderDataTable(
          [
            {
              key: 'server',
              label: '远端共享路径',
              mono: true,
              render: (r) => h('strong', { class: 'mono' }, `//${r.server || '--'}/${r.share || ''}`),
            },
            { key: 'mountpoint', label: '本地挂载点', mono: true },
            {
              key: '_meta',
              label: '账号 / 协议',
              render: (r) =>
                `${r.username || '访客'}${r.has_password ? ' (已设密码)' : ''} · SMB ${r.smbver || '3.0'} · ${r.mode === 'ro' ? '只读' : '读写'}`,
            },
            {
              key: 'mounted',
              label: '状态',
              render: (r) => renderBadge(asBool(r.mounted, false) ? 'ok' : 'muted', asBool(r.mounted, false) ? '已挂载' : '未挂载'),
            },
            {
              key: '_ops',
              label: '操作',
              align: 'right',
              render: (r) => {
                const isMnt = asBool(r.mounted, false);
                return h(
                  'div',
                  { class: 'row', style: { justifyContent: 'flex-end' } },
                  actionBtn(
                    ctx,
                    isMnt ? '卸载' : '挂载',
                    async (ev) => {
                      const btn = ev?.currentTarget;
                      if (btn) btn.disabled = true;
                      try {
                        await ctx.api.post('/api/v2/services/storage', {
                          action: isMnt ? 'cifs_umount' : 'cifs_mount',
                          id: r.id,
                          mountpoint: r.mountpoint,
                        });
                        notify(ctx, isMnt ? `已卸载远程共享 ${r.mountpoint}` : `已挂载至 ${r.mountpoint}`, 'ok');
                        await reload();
                      } catch (err) {
                        notify(ctx, `${isMnt ? '卸载' : '挂载'}失败：${err?.message || err}`, 'danger');
                        if (btn) btn.disabled = isReplay(ctx);
                      }
                    },
                    { className: isMnt ? 'btn btn-sm' : 'btn btn-primary btn-sm' }
                  ),
                  actionBtn(ctx, '编辑', () => openCifsModal(r)),
                  actionBtn(
                    ctx,
                    '删除',
                    () =>
                      openConfirmModal(
                        ctx,
                        '删除远程共享配置',
                        `确定删除远程共享「//${r.server}/${r.share}」(${r.mountpoint}) 吗？`,
                        '确认删除',
                        async () => {
                          await ctx.api.post('/api/v2/services/storage', {
                            action: 'cifs_del',
                            id: r.id,
                            mountpoint: r.mountpoint,
                          });
                          notify(ctx, `已删除远程共享 //${r.server}/${r.share}`, 'ok');
                          await reload();
                        }
                      ),
                    { className: 'btn btn-danger btn-sm' }
                  )
                );
              },
            },
          ],
          cifsMounts,
          '暂无远程网络共享配置，点击右上角「+ 添加远程共享」将 NAS / Windows 共享目录挂载到路由器 /mnt/'
        )
      )
    ),
    (() => {
      const ftOutPre = h('pre', { class: 'code-block', style: { display: 'none' } });
      const fileIn = h('input', { type: 'file', style: { display: 'none' }, disabled: replayLocked });
      const uploadBtn = actionBtn(ctx, '上传文件', () => fileIn.click(), { className: 'btn btn-primary btn-sm' });

      fileIn.addEventListener('change', async () => {
        const file = fileIn.files?.[0];
        fileIn.value = '';
        if (!file) return;
        const name = String(file.name || '').trim();
        if (!name || name.includes('/') || name.includes('\\') || name.includes('..')) {
          notify(ctx, '文件名包含非法字符', 'warn');
          return;
        }
        const sz = Number(file.size || 0);
        if (sz <= 0 || sz > 16 * 1024 * 1024) {
          notify(ctx, sz <= 0 ? '不能上传空文件' : `文件大小 ${fmtBytes(sz)} 超过 16 MiB 上限`, 'warn');
          return;
        }
        uploadBtn.disabled = true;
        uploadBtn.textContent = '上传中…';
        try {
          await uploadBinary(ctx, `/api/v2/services/filetransfer?filename=${encodeURIComponent(name)}`, file);
          notify(ctx, `已上传 ${name} 至 /tmp/upload`, 'ok');
          await reload();
        } catch (err) {
          notify(ctx, `上传失败：${err?.message || err}`, 'danger');
          uploadBtn.disabled = isReplay(ctx);
          uploadBtn.textContent = '上传文件';
        }
      });

      return renderCard(
        cardHeadRow(
          `通用文件传输 (/tmp/upload) (${ftFiles.length})`,
          h(
            'div',
            { class: 'row' },
            fileIn,
            uploadBtn,
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => reload() }, '刷新')
          )
        ),
        h(
          'div',
          { class: 'stack' },
          h(
            'div',
            { style: { fontSize: '12.5px', color: 'var(--muted)' } },
            '支持上传任意文件（单文件 ≤ 16 MiB）至路由器 /tmp/upload，可直接下载或对 .apk 软件包执行本地安装。'
          ),
          ftOutPre,
          renderDataTable(
            [
              {
                key: 'name',
                label: '文件名',
                mono: true,
                render: (r) => {
                  const isApk = Boolean(r.is_apk) || /\.apk$/i.test(String(r.name || ''));
                  return h(
                    'div',
                    { class: 'row', style: { gap: '6px' } },
                    h('strong', { class: 'mono' }, r.name || '--'),
                    isApk ? renderBadge('info', 'APK') : null
                  );
                },
              },
              { key: 'size_bytes', label: '大小', mono: true, render: (r) => fmtBytes(r.size_bytes) },
              { key: 'mtime_sec', label: '修改时间', mono: true, render: (r) => fmtUnixTime(r.mtime_sec) },
              {
                key: '_ops',
                label: '操作',
                align: 'right',
                render: (r) => {
                  const isApk = Boolean(r.is_apk) || /\.apk$/i.test(String(r.name || ''));
                  const dlHref = `/api/v2/services/filetransfer?download=${encodeURIComponent(r.name || '')}`;
                  return h(
                    'div',
                    { class: 'row', style: { justifyContent: 'flex-end' } },
                    h('a', { class: 'btn btn-sm', href: dlHref, download: r.name || '' }, '下载'),
                    isApk
                      ? actionBtn(
                          ctx,
                          '安装 APK',
                          () =>
                            openConfirmModal(
                              ctx,
                              '本地安装 APK 软件包',
                              `确定通过 apk add --allow-untrusted 安装「${r.name}」吗？请确保软件包来源可信。`,
                              '确认安装',
                              async () => {
                                const res = await ctx.api.post('/api/v2/services/filetransfer', {
                                  action: 'install_apk',
                                  name: r.name,
                                });
                                const out = res?.output || res?.stdout || res?.message || `已完成安装 ${r.name}`;
                                ftOutPre.textContent = String(out);
                                ftOutPre.style.display = 'block';
                                notify(ctx, `软件包 ${r.name} 安装完成`, 'ok');
                              }
                            ),
                          { className: 'btn btn-primary btn-sm' }
                        )
                      : null,
                    actionBtn(
                      ctx,
                      '删除',
                      () =>
                        openConfirmModal(
                          ctx,
                          '删除上传文件',
                          `确定从 /tmp/upload 删除「${r.name}」吗？`,
                          '确认删除',
                          async () => {
                            await ctx.api.post('/api/v2/services/filetransfer', { action: 'delete', name: r.name });
                            notify(ctx, `已删除文件 ${r.name}`, 'ok');
                            await reload();
                          }
                        ),
                      { className: 'btn btn-danger btn-sm' }
                    )
                  );
                },
              },
            ],
            ftFiles,
            '当前 /tmp/upload 目录暂无文件，点击右上角「上传文件」传输文件或本地 .apk 安装包'
          )
        )
      );
    })()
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
        : subRoute === 'terminal'
          ? 'tools'
          : subRoute;
  const active = VALID_SUBS.has(norm) ? norm : 'dhcp';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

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
      else if (active === 'storage') host.appendChild(await renderStorageTab(ctx, paint));
      else host.appendChild(await renderToolsTab(ctx, paint));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return wrap;
}
