// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M3 爱快式终端全景与行为管控 (clients/list & clients/policy)
// High-density client table, access-mode filtering, 32-slot HW rate-limit awareness,
// 1-click rate-limit/block with 409 HARDWARE_SLOTS_EXHAUSTED guard, and on-demand 2s WOE drawer.

import {
  h,
  fmtBytes,
  fmtBitRate,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';

const ACCESS_FILTERS = [
  { id: 'all', label: '全部' },
  { id: 'online', label: '在线' },
  { id: 'offline', label: '离线' },
  { id: '2.4G', label: '2.4G' },
  { id: '5G', label: '5G' },
  { id: 'MLO', label: 'MLO' },
  { id: 'LAN', label: 'LAN 有线' },
  { id: 'FTTR', label: 'FTTR' },
  { id: 'limited', label: '已限速' },
  { id: 'blocked', label: '已拉黑' },
];

function normalizeAccess(client) {
  const raw = String(client.access_mode || client.access || client.band || client.iface || '').toUpperCase();
  if (raw.includes('MLO')) return 'MLO';
  if (raw.includes('FTTR') || raw.includes('ONU')) return 'FTTR';
  if (raw.includes('5G')) return '5G';
  if (raw.includes('2.4') || raw.includes('2G')) return '2.4G';
  if (raw.includes('LAN') || raw.includes('ETH') || raw.includes('WIRED')) return 'LAN';
  return raw || 'LAN';
}

function normalizeClient(raw, limitByMac) {
  const mac = String(raw.mac || raw.macaddr || '').toUpperCase();
  const slot = limitByMac.get(mac) || raw.rate_limit || null;
  const rxBitS = Number(raw.rx_bit_s ?? raw.down_bit_s ?? (raw.rx_kbps != null ? raw.rx_kbps * 1000 : 0));
  const txBitS = Number(raw.tx_bit_s ?? raw.up_bit_s ?? (raw.tx_kbps != null ? raw.tx_kbps * 1000 : 0));
  const totalBytes = Number(raw.total_bytes ?? ((Number(raw.rx_bytes || 0) + Number(raw.tx_bytes || 0)) || 0));
  const downCapBitS = Number(slot?.download_bit_s ?? (slot?.down_kbps != null ? slot.down_kbps * 1000 : 0));
  const upCapBitS = Number(slot?.upload_bit_s ?? (slot?.up_kbps != null ? slot.up_kbps * 1000 : 0));
  return {
    mac,
    hostname: raw.alias || raw.hostname || raw.name || mac || '未命名终端',
    ip: raw.ip || raw.ipv4 || raw.ipaddr || '--',
    online: raw.online !== false && String(raw.state || '').toLowerCase() !== 'offline',
    blocked: Boolean(raw.blocked),
    access: normalizeAccess(raw),
    node: raw.node || raw.ap_name || (normalizeAccess(raw) === 'FTTR' ? 'FTTR 从光猫' : '主路由'),
    rssi: raw.rssi ?? null,
    rxBitS,
    txBitS,
    totalBytes,
    conns: raw.connections ?? raw.conns ?? null,
    path: raw.exec_path || raw.offload_path || (raw.woe_offloaded ? 'NPU+WOE' : 'NPU/内核'),
    slot,
    downCapBitS,
    upCapBitS,
    hasLimit: Boolean(slot && (downCapBitS > 0 || upCapBitS > 0)),
    raw,
  };
}

function slotBadge(client) {
  if (client.blocked) return h('span', { class: 'badge badge-danger' }, '已拉黑 (unlearn)');
  if (!client.hasLimit) return h('span', { class: 'badge badge-muted' }, '未限速');
  const st = String(client.slot?.state || (client.slot?.programmed ? 'hw_programmed' : 'slot_allocated_waiting_hw_bind'));
  const tone = st === 'hw_programmed' || st === 'rate_limit_observed' ? 'ok' : st === 'failed_or_exhausted' ? 'danger' : 'info';
  const cap = `↓${client.downCapBitS > 0 ? fmtBitRate(client.downCapBitS) : '不限'} ↑${client.upCapBitS > 0 ? fmtBitRate(client.upCapBitS) : '不限'}`;
  return h('span', { class: `badge badge-${tone}`, title: `硬件槽状态: ${st}` }, cap);
}

function showSlotsExhaustedModal(ctx, err) {
  const d = err.details || {};
  ctx.store.openModal(
    '硬件限速槽已满 (32 / 32)',
    h(
      'div',
      { class: 'stack' },
      renderAlert(
        'danger',
        '硬件限速槽已满 32/32，原有策略保持不变',
        'FerroOS 4.0 严格禁止自动淘汰离线终端或静默降级至软件限速（以免拖垮双核 A53 千兆转发）。请先释放不需要的已有规则后再新增。'
      ),
      h(
        'dl',
        { class: 'kv-list' },
        h('dt', null, '已占用 / 上限'), h('dd', { class: 'mono' }, `${d.used ?? 32} / ${d.max ?? 32}`),
        h('dt', null, '在线终端槽位 (online)'), h('dd', { class: 'mono' }, String(d.online ?? '--')),
        h('dt', null, '离线保留槽位 (offline)'), h('dd', { class: 'mono' }, String(d.offline ?? '--')),
        h('dt', null, '硬件已编程 (programmed)'), h('dd', { class: 'mono' }, String(d.programmed ?? '--')),
        h('dt', null, '错误码 / request_id'), h('dd', { class: 'mono' }, `${err.code} · ${err.request_id || '--'}`)
      )
    ),
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消新增'),
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-primary',
          onClick: () => {
            ctx.store.closeModal();
            ctx.store.navigate('traffic/limits');
          },
        },
        '管理已有规则 (32 槽)'
      )
    )
  );
}

export async function renderView(ctx, subRoute = 'list') {
  const activeTab = subRoute === 'policy' ? 'policy' : 'list';
  const isReplay = ctx.api.isReplayMode();
  const root = h('div', { class: 'stack' });

  let clientsResp = null;
  let limitsResp = null;
  let policyResp = null;
  let groupsResp = null;
  let loadErr = null;

  if (activeTab === 'list') {
    const [c1, lim] = await Promise.allSettled([
      ctx.api.get('/api/v2/clients/list').catch(() => ctx.api.get('/api/v2/clients')),
      ctx.api.get('/api/v2/traffic/limits'),
    ]);
    if (c1.status === 'fulfilled') clientsResp = c1.value;
    else loadErr = c1.reason;
    if (lim.status === 'fulfilled') limitsResp = lim.value;
  } else {
    const [pol, grp] = await Promise.allSettled([
      ctx.api.get('/api/v2/clients/policy'),
      ctx.api.get('/api/v2/clients/groups'),
    ]);
    if (pol.status === 'fulfilled') policyResp = pol.value;
    else loadErr = pol.reason;
    if (grp.status === 'fulfilled') groupsResp = grp.value;
  }

  const slotEntries = Array.isArray(limitsResp?.entries)
    ? limitsResp.entries
    : Array.isArray(limitsResp?.slots)
      ? limitsResp.slots
      : Array.isArray(limitsResp?.limits)
        ? limitsResp.limits
        : [];
  const limitByMac = new Map();
  for (const s of slotEntries) {
    if (s && s.mac) limitByMac.set(String(s.mac).toUpperCase(), s);
  }

  const slotCounts = limitsResp?.counts || limitsResp || {};
  const slotsUsed = Number(slotCounts.used ?? limitByMac.size);
  const slotsMax = Number(slotCounts.max ?? 32);
  const slotsOnline = slotCounts.online ?? '--';
  const slotsOffline = slotCounts.offline ?? '--';
  const slotsProgrammed = slotCounts.programmed ?? '--';

  const rawClients = Array.isArray(clientsResp?.clients)
    ? clientsResp.clients
    : Array.isArray(clientsResp?.items)
      ? clientsResp.items
      : Array.isArray(clientsResp)
        ? clientsResp
        : [];
  const allClients = rawClients.map((c) => normalizeClient(c, limitByMac));

  root.appendChild(
    renderSectionHeader(
      'M3 · 终端全景与行为管控',
      '爱快式高密度终端监控 · 一键精准限速/拉黑 · 硬件 32 槽硬上限诚实管理',
      h(
        'div',
        { class: 'row' },
        h('span', { class: `badge ${slotsUsed >= slotsMax ? 'badge-danger' : slotsUsed >= 26 ? 'badge-warn' : 'badge-ok'}` }, `NPU 限速槽: ${slotsUsed}/${slotsMax}`),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate(`clients/${activeTab}`) }, '刷新列表')
      )
    )
  );

  root.appendChild(
    renderTabs(
      [
        { id: 'list', label: `终端全景监控 (${allClients.length})` },
        { id: 'policy', label: '分组、时段与行为管控' },
      ],
      activeTab,
      (id) => ctx.store.navigate(`clients/${id}`)
    )
  );

  if (loadErr) {
    root.appendChild(
      renderAlert(
        'danger',
        `数据加载失败 [${loadErr.code || 'ERR'}]`,
        `${loadErr.message || String(loadErr)}${loadErr.request_id ? ` · request_id: ${loadErr.request_id}` : ''}`
      )
    );
  }

  if (activeTab === 'policy') {
    const groups = Array.isArray(groupsResp?.groups) ? groupsResp.groups : [];
    const rules = Array.isArray(policyResp?.rules) ? policyResp.rules : Array.isArray(policyResp?.schedules) ? policyResp.schedules : [];
    root.appendChild(
      h(
        'div',
        { class: 'grid-2' },
        renderCard(
          `IP / MAC 终端分组 (${groups.length})`,
          renderDataTable(
            [
              { key: 'name', label: '分组名称' },
              { label: '成员数', mono: true, render: (g) => String(g.members?.length ?? g.count ?? 0) },
              { key: 'note', label: '备注' },
            ],
            groups,
            '尚未配置终端分组'
          )
        ),
        renderCard(
          '7×24 分时段策略与协议护栏',
          h(
            'div',
            { class: 'stack' },
            h(
              'div',
              { class: 'row' },
              h('span', { class: `badge ${policyResp?.quic_drop ? 'badge-warn' : 'badge-muted'}` }, `QUIC_DROP: ${policyResp?.quic_drop ? '已启' : '关闭'}`),
              h('span', { class: `badge ${policyResp?.guard_doh ? 'badge-ok' : 'badge-muted'}` }, `GUARD_DOH: ${policyResp?.guard_doh ? '已启' : '关闭'}`)
            ),
            renderDataTable(
              [
                { key: 'name', label: '策略名称' },
                { key: 'target', label: '目标分组/MAC', mono: true },
                { key: 'window', label: '生效时段', mono: true },
                { key: 'action', label: '动作' },
              ],
              rules,
              '暂无分时段上网管控策略'
            )
          )
        )
      )
    );
    return root;
  }

  // Summary KPI row
  const onlineCount = allClients.filter((c) => c.online).length;
  const totalDownBitS = allClients.reduce((acc, c) => acc + c.rxBitS, 0);
  const totalUpBitS = allClients.reduce((acc, c) => acc + c.txBitS, 0);
  root.appendChild(
    h(
      'div',
      { class: 'grid-4' },
      renderStatTile('在线 / 总终端', `${onlineCount} / ${allClients.length}`, `离线 ${allClients.length - onlineCount} 台`, 'info'),
      renderStatTile('实时汇总速率', `↓ ${fmtBitRate(totalDownBitS)}`, `↑ ${fmtBitRate(totalUpBitS)}`, 'ok'),
      renderStatTile(
        '32 槽硬件 MAC 限速',
        `${slotsUsed} / ${slotsMax}`,
        `在线 ${slotsOnline} · 离线 ${slotsOffline} · 硬件已编程 ${slotsProgrammed}`,
        slotsUsed >= slotsMax ? 'danger' : 'neutral'
      ),
      renderStatTile(
        '连接表完整性',
        clientsResp?.conntrack_complete === false ? '已截断 (Unknown)' : '有界扫描正常',
        '≥6s 慢档扫描，绝不 10Hz 反噬数据面',
        clientsResp?.conntrack_complete === false ? 'warn' : 'ok'
      )
    )
  );

  function openRateLimitModal(client) {
    const downIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: '0',
      step: '1',
      value: client.downCapBitS > 0 ? String(Math.round(client.downCapBitS / 1_000_000)) : '',
      placeholder: '0 或留空表示不限速',
    });
    const upIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: '0',
      step: '1',
      value: client.upCapBitS > 0 ? String(Math.round(client.upCapBitS / 1_000_000)) : '',
      placeholder: '0 或留空表示不限速',
    });
    const statusBox = h('div', null);

    async function applyLimit(clearLimit = false) {
      const dlMbps = clearLimit ? 0 : Math.max(0, Number(downIn.value || 0));
      const ulMbps = clearLimit ? 0 : Math.max(0, Number(upIn.value || 0));
      try {
        if (clearLimit || (dlMbps === 0 && ulMbps === 0)) {
          await ctx.api.del(`/api/v2/traffic/limits?mac=${encodeURIComponent(client.mac)}`);
          ctx.store.toast(`已解除 ${client.hostname} 的硬件限速槽`, 'ok');
        } else {
          const res = await ctx.api.post('/api/v2/traffic/limits', {
            mac: client.mac,
            download_bit_s: Math.round(dlMbps * 1_000_000),
            upload_bit_s: Math.round(ulMbps * 1_000_000),
            online: client.online,
          });
          ctx.store.toast(`已提交 ${client.hostname} 限速 (${res?.action || 'ok'})`, 'ok');
        }
        ctx.store.closeModal();
        ctx.store.navigate('clients/list');
      } catch (err) {
        if (err && err.isSlotExhausted && err.isSlotExhausted()) {
          ctx.store.closeModal();
          showSlotsExhaustedModal(ctx, err);
          return;
        }
        while (statusBox.firstChild) statusBox.removeChild(statusBox.firstChild);
        statusBox.appendChild(renderAlert('danger', `提交失败 [${err.code || 'ERR'}]`, `${err.message}${err.request_id ? ` (req: ${err.request_id})` : ''}`));
      }
    }

    ctx.store.openModal(
      `一键硬件精准限速 · ${client.hostname}`,
      h(
        'div',
        { class: 'stack' },
        h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--ink-2)' } }, `MAC: ${client.mac} · IP: ${client.ip} · 当前硬件槽: ${slotsUsed}/${slotsMax}`),
        statusBox,
        h(
          'div',
          { class: 'form-grid' },
          h('div', { class: 'field' }, h('label', null, '下行上限 (Mbit/s，提交换算为 bit/s)'), downIn),
          h('div', { class: 'field' }, h('label', null, '上行上限 (Mbit/s，提交换算为 bit/s)'), upIn)
        ),
        renderAlert('info', '硬槽位守则', '≤32 槽走 ZX279133 NPU MAC 硬件限速；第 33 槽默认返回 409 拒绝，绝不自动淘汰或静默软降级。')
      ),
      h(
        'div',
        { class: 'row' },
        client.hasLimit ? h('button', { type: 'button', class: 'btn btn-warn', 'data-mutates-hw': 'true', disabled: isReplay, onClick: () => applyLimit(true) }, '解除限速') : null,
        h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
        h('button', { type: 'button', class: 'btn btn-primary', 'data-mutates-hw': 'true', disabled: isReplay, onClick: () => applyLimit(false) }, '应用限速')
      )
    );
  }

  async function toggleBlock(client) {
    const act = client.blocked ? 'unblock' : 'block';
    try {
      await ctx.api.post(`/api/v2/clients/${encodeURIComponent(client.mac)}/action`, { action: act, mac: client.mac });
      ctx.store.toast(`${client.hostname} 已${client.blocked ? '恢复联网' : '拉黑并触发 NPU unlearn'}`, client.blocked ? 'ok' : 'warn');
      ctx.store.navigate('clients/list');
    } catch (err) {
      ctx.store.toast(`[${err.code || 'ERR'}] ${err.message}${err.request_id ? ` (${err.request_id})` : ''}`, 'danger', 5000);
    }
  }

  function openClientDrawer(client) {
    const woeBox = h('div', { class: 'empty-box' }, client.access === 'LAN' ? '有线终端无无线 WOE 计数' : isReplay ? '回放只读态下停用 2s 实时 WOE 采样' : '正在按需拉取 2s WOE / MLO 收据…');
    let woeTimer = null;

    async function pollWoe() {
      if (isReplay || client.access === 'LAN') return;
      try {
        const res = await ctx.api.get(`/api/v2/clients/${encodeURIComponent(client.mac)}/woe`);
        while (woeBox.firstChild) woeBox.removeChild(woeBox.firstChild);
        woeBox.className = 'stack';
        woeBox.appendChild(
          h(
            'dl',
            { class: 'kv-list' },
            h('dt', null, '收据状态'), h('dd', null, renderReceiptBadge(res?.receipt)),
            h('dt', null, 'WOE 省电 / 丢包'), h('dd', { class: 'mono' }, `ps=${res?.woe_ps ?? '--'} · drop=${res?.woe_drop ?? '--'}`),
            h('dt', null, 'TCF 状态'), h('dd', { class: 'mono' }, String(res?.tcf_status ?? '--')),
            h('dt', null, 'MLO 链路'), h('dd', { class: 'mono' }, Array.isArray(res?.mlo_links) ? `${res.mlo_links.length} 条链路` : '--')
          )
        );
      } catch (err) {
        while (woeBox.firstChild) woeBox.removeChild(woeBox.firstChild);
        woeBox.className = 'alert alert-info';
        woeBox.textContent = `WOE 按需采样不可用 (${err.code || 'N/A'}): ${err.message}`;
      }
    }

    if (!isReplay && client.access !== 'LAN') {
      pollWoe();
      woeTimer = setInterval(pollWoe, 2000);
    }

    ctx.store.openDrawer(
      `${client.hostname}`,
      h(
        'div',
        { class: 'stack' },
        h(
          'div',
          { class: 'row' },
          h('span', { class: `badge ${client.online ? 'badge-ok' : 'badge-muted'}` }, client.online ? '在线' : '离线'),
          h('span', { class: 'badge badge-info' }, `${client.access} · ${client.node}`),
          slotBadge(client)
        ),
        h(
          'dl',
          { class: 'kv-list' },
          h('dt', null, 'MAC 地址'), h('dd', { class: 'mono' }, client.mac),
          h('dt', null, 'IP 地址'), h('dd', { class: 'mono' }, client.ip),
          h('dt', null, '实时 ↓ / ↑'), h('dd', { class: 'mono' }, `${fmtBitRate(client.rxBitS)} / ${fmtBitRate(client.txBitS)}`),
          h('dt', null, '累计流量'), h('dd', { class: 'mono' }, fmtBytes(client.totalBytes)),
          h('dt', null, '活跃连接数'), h('dd', { class: 'mono' }, client.conns != null ? String(client.conns) : '--'),
          h('dt', null, '执行路径'), h('dd', { class: 'mono' }, client.path),
          client.rssi != null ? h('dt', null, '无线信号 RSSI') : null,
          client.rssi != null ? h('dd', { class: 'mono' }, `${client.rssi} dBm`) : null
        ),
        renderCard('按需 2s WOE / MLO 透视（关闭抽屉即停采）', woeBox),
        h(
          'div',
          { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-primary', 'data-mutates-hw': 'true', disabled: isReplay, onClick: () => openRateLimitModal(client) }, '一键限速'),
          h(
            'button',
            {
              type: 'button',
              class: 'btn',
              'data-mutates-hw': 'true',
              disabled: isReplay,
              onClick: async () => {
                try {
                  await ctx.api.post(`/api/v2/clients/${encodeURIComponent(client.mac)}/action`, { action: 'static_bind', mac: client.mac, ip: client.ip });
                  ctx.store.toast(`已请求静态绑定 ${client.ip} ↔ ${client.mac}`, 'ok');
                } catch (err) {
                  ctx.store.toast(`[${err.code || 'ERR'}] ${err.message}`, 'danger', 4500);
                }
              },
            },
            '绑定静态 IP'
          ),
          h('button', { type: 'button', class: `btn ${client.blocked ? 'btn-ok' : 'btn-danger'}`, 'data-mutates-hw': 'true', disabled: isReplay, onClick: () => toggleBlock(client) }, client.blocked ? '解除拉黑' : '一键拉黑')
        )
      ),
      {
        subtitle: `${client.mac} · ${client.ip}`,
        onClose: () => {
          if (woeTimer) {
            clearInterval(woeTimer);
            woeTimer = null;
          }
        },
      }
    );
  }

  // Interactive filter + sort + table area
  let activeFilter = 'all';
  let searchQuery = '';
  let sortBy = 'rx';

  const filterBar = h('div', { class: 'filter-bar' });
  const searchInput = h('input', {
    class: 'input',
    type: 'search',
    placeholder: '搜索终端名 / 别名 / IP / MAC…',
    style: { minWidth: '220px', flex: '1' },
  });
  const sortSelect = h(
    'select',
    { class: 'select' },
    h('option', { value: 'rx' }, '排序：实时下行 ↓'),
    h('option', { value: 'tx' }, '排序：实时上行 ↑'),
    h('option', { value: 'total' }, '排序：累计流量'),
    h('option', { value: 'conns' }, '排序：活跃连接'),
    h('option', { value: 'ip' }, '排序：IP 地址')
  );
  const tableHost = h('div', null);

  function paintTable() {
    while (filterBar.firstChild) filterBar.removeChild(filterBar.firstChild);
    for (const f of ACCESS_FILTERS) {
      filterBar.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `filter-pill ${activeFilter === f.id ? 'active' : ''}`,
            onClick: () => {
              activeFilter = f.id;
              paintTable();
            },
          },
          f.label
        )
      );
    }

    const kw = searchQuery.trim().toLowerCase();
    const filtered = allClients
      .filter((c) => {
        if (activeFilter === 'online' && !c.online) return false;
        if (activeFilter === 'offline' && c.online) return false;
        if (activeFilter === 'limited' && !c.hasLimit) return false;
        if (activeFilter === 'blocked' && !c.blocked) return false;
        if (['2.4G', '5G', 'MLO', 'LAN', 'FTTR'].includes(activeFilter) && c.access !== activeFilter) return false;
        if (kw) {
          const hay = `${c.hostname} ${c.ip} ${c.mac} ${c.node} ${c.access}`.toLowerCase();
          if (!hay.includes(kw)) return false;
        }
        return true;
      })
      .sort((a, b) => {
        if (sortBy === 'tx') return b.txBitS - a.txBitS;
        if (sortBy === 'total') return b.totalBytes - a.totalBytes;
        if (sortBy === 'conns') return Number(b.conns || 0) - Number(a.conns || 0);
        if (sortBy === 'ip') return a.ip.localeCompare(b.ip, undefined, { numeric: true });
        return b.rxBitS - a.rxBitS;
      });

    while (tableHost.firstChild) tableHost.removeChild(tableHost.firstChild);
    tableHost.appendChild(
      renderDataTable(
        [
          {
            label: '终端 / IP / MAC',
            render: (c) =>
              h(
                'div',
                { style: { cursor: 'pointer' }, onClick: () => openClientDrawer(c) },
                h('div', { style: { fontWeight: '650' } }, h('span', { class: `dot ${c.blocked ? 'dot-danger' : c.online ? 'dot-ok' : ''}`, style: { marginRight: '6px' } }), c.hostname),
                h('div', { class: 'mono', style: { fontSize: '11px', color: 'var(--ink-2)' } }, `${c.ip} · ${c.mac}`)
              ),
          },
          {
            label: '接入方式',
            render: (c) => h('span', { class: `badge ${c.access === 'MLO' ? 'badge-ok' : c.access === 'FTTR' ? 'badge-warn' : 'badge-info'}` }, `${c.access} · ${c.node}`),
          },
          { label: '实时下行', mono: true, align: 'right', render: (c) => fmtBitRate(c.rxBitS) },
          { label: '实时上行', mono: true, align: 'right', render: (c) => fmtBitRate(c.txBitS) },
          { label: '累计流量', mono: true, align: 'right', render: (c) => fmtBytes(c.totalBytes) },
          { label: '连接', mono: true, align: 'right', render: (c) => (c.conns != null ? String(c.conns) : '--') },
          { label: '硬件限速槽状态', render: (c) => slotBadge(c) },
          {
            label: '快捷操作',
            align: 'right',
            render: (c) =>
              h(
                'div',
                { class: 'row', style: { justifyContent: 'flex-end', gap: '4px' } },
                h('button', { type: 'button', class: 'btn btn-sm', 'data-mutates-hw': 'true', disabled: isReplay, onClick: () => openRateLimitModal(c) }, '限速'),
                h('button', { type: 'button', class: `btn btn-sm ${c.blocked ? 'btn-ok' : 'btn-danger'}`, 'data-mutates-hw': 'true', disabled: isReplay, onClick: () => toggleBlock(c) }, c.blocked ? '解封' : '拉黑'),
                h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => openClientDrawer(c) }, '详情')
              ),
          },
        ],
        filtered,
        allClients.length === 0 ? '暂无终端接入或控制面暂未上报客户端列表' : '当前筛选条件下无匹配终端'
      )
    );
  }

  searchInput.addEventListener('input', () => {
    searchQuery = searchInput.value;
    paintTable();
  });
  sortSelect.addEventListener('change', () => {
    sortBy = sortSelect.value;
    paintTable();
  });
  paintTable();

  root.appendChild(
    renderCard(
      h('div', { class: 'stack', style: { width: '100%', gap: '8px' } }, filterBar, h('div', { class: 'row' }, searchInput, sortSelect)),
      tableHost
    )
  );

  return root;
}
