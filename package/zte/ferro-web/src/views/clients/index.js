// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Client Manager — Clean iKuai-Style Panorama with Real Wi-Fi RSSI, PHY Rate, MLO & One-Click Control

import {
  h,
  fmtBitRate,
  renderBadge,
  renderCard,
  renderDataTable,
  renderSignalBars,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';

function openLimitModal(ctx, client, onDone) {
  const upInput = h('input', {
    class: 'input',
    type: 'number',
    min: 0,
    placeholder: '0 表示不限速',
    value: client.upload_bit_s ? Math.round(client.upload_bit_s / 1_000_000) : '',
  });
  const downInput = h('input', {
    class: 'input',
    type: 'number',
    min: 0,
    placeholder: '0 表示不限速',
    value: client.download_bit_s ? Math.round(client.download_bit_s / 1_000_000) : '',
  });
  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h('div', { style: { fontSize: '13px', color: 'var(--muted)' } }, `设备：${client.hostname || '未命名设备'} (${client.ip || '--'} / ${client.mac})`),
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps)'), upInput),
      h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps)'), downInput)
    )
  );
  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    h('button', {
      type: 'button',
      class: 'btn btn-primary',
      onClick: async () => {
        try {
          const upMbps = Math.max(0, Number(upInput.value || 0));
          const downMbps = Math.max(0, Number(downInput.value || 0));
          await ctx.api.post('/api/v2/traffic/limits', {
            mac: client.mac,
            upload_bit_s: Math.round(upMbps * 1_000_000),
            download_bit_s: Math.round(downMbps * 1_000_000),
          });
          ctx.store.closeModal();
          ctx.store.toast('终端限速已下发', 'ok');
          if (onDone) await onDone();
        } catch (err) {
          ctx.store.toast(`限速失败：${err?.message || err}`, 'danger');
        }
      },
    }, '应用限速')
  );
  ctx.store.openModal('终端硬件限速', body, footer);
}

export async function renderView(ctx, subRoute) {
  const activeTab = subRoute === 'policy' ? 'policy' : 'list';
  let filter = 'all';
  let keyword = '';
  let clientsData = { counts: {}, clients: [] };

  const wrap = h('div', { class: 'stack' });
  const bodyHost = h('div', { class: 'stack' });

  wrap.appendChild(
    renderTabs(
      [
        { id: 'list', label: '在线终端' },
        { id: 'policy', label: '分组与管控' },
      ],
      activeTab,
      (id) => ctx.store.navigate(`clients/${id}`)
    )
  );
  wrap.appendChild(bodyHost);

  async function loadAndRender() {
    while (bodyHost.firstChild) bodyHost.removeChild(bodyHost.firstChild);

    if (activeTab === 'policy') {
      const [polRes, grpRes] = await Promise.all([
        ctx.api.get('/api/v2/clients/policy').catch(() => ({ policies: [] })),
        ctx.api.get('/api/v2/clients/groups').catch(() => ({ groups: [] })),
      ]);
      const policies = polRes?.policies || [];
      const groups = grpRes?.groups || [];
      bodyHost.appendChild(
        h(
          'div',
          { class: 'grid-2' },
          renderCard('终端分组', renderDataTable([
            { key: 'name', label: '分组名称' },
            { key: 'member_count', label: '设备数', mono: true },
          ], groups, '暂未创建终端分组')),
          renderCard('管控策略', renderDataTable([
            { key: 'name', label: '策略名称' },
            { key: 'action', label: '动作' },
            { key: 'schedule', label: '生效时段' },
          ], policies, '暂未配置行为管控策略'))
        )
      );
      return;
    }

    const [cliRes, limRes] = await Promise.all([
      ctx.api.get('/api/v2/clients/list').catch(() => ({ counts: {}, clients: [] })),
      ctx.api.get('/api/v2/traffic/limits').catch(() => ({ used: 0, max: 32, entries: [] })),
    ]);
    clientsData = cliRes || { counts: {}, clients: [] };
    const all = clientsData.clients || [];
    const wifiCnt = all.filter((c) => c.access_type === 'wifi' || c.access === 'MLO').length;
    const wiredCnt = all.length - wifiCnt;
    const limitedCnt = limRes?.used ?? all.filter((c) => c.hw_slot_index != null).length;
    const maxSlots = limRes?.max ?? 32;

    const stats = h(
      'div',
      { class: 'stat-grid' },
      renderStatTile('在线终端', String(clientsData.counts?.online ?? all.length), `共发现 ${all.length} 台设备`, 'ok'),
      renderStatTile('无线接入', String(wifiCnt), 'Wi-Fi 7 MLO / Wi-Fi 6', 'info'),
      renderStatTile('有线接入', String(wiredCnt), '2.5G / 千兆网口', 'neutral'),
      renderStatTile('硬件限速槽位', `${limitedCnt}/${maxSlots}`, 'ZX279133 硬件令牌桶', limitedCnt > 28 ? 'warn' : 'neutral')
    );

    const searchInput = h('input', {
      class: 'input',
      style: { width: '240px', height: '34px' },
      placeholder: '搜索设备名、IP 或 MAC…',
      value: keyword,
      onInput: (ev) => {
        keyword = ev.target.value;
        repaintTable();
      },
    });

    const tableHost = h('div', null);

    function repaintTable() {
      const list = all.filter((c) => {
        if (filter === 'wifi' && c.access_type !== 'wifi') return false;
        if (filter === 'wired' && c.access_type === 'wifi') return false;
        if (filter === 'limited' && c.hw_slot_index == null) return false;
        if (keyword) {
          const hay = `${c.hostname || ''} ${c.ip || ''} ${c.mac || ''} ${c.wifi_standard || ''}`.toLowerCase();
          if (!hay.includes(keyword.toLowerCase())) return false;
        }
        return true;
      });
      while (tableHost.firstChild) tableHost.removeChild(tableHost.firstChild);
      tableHost.appendChild(
        renderDataTable(
          [
            {
              key: 'hostname',
              label: '设备名称',
              render: (r) =>
                h('div', null,
                  h('div', { style: { fontWeight: 620 } }, r.hostname || '未命名设备'),
                  h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, r.mac)
                ),
            },
            { key: 'ip', label: 'IP 地址', mono: true },
            {
              key: 'access_type',
              label: '接入方式',
              render: (r) => {
                if (r.access_type === 'wifi') {
                  const std = r.wifi_standard || (r.mld_sta ? 'Wi-Fi 7 MLO' : 'Wi-Fi');
                  return renderBadge(r.mld_sta ? 'info' : 'ok', std);
                }
                return renderBadge('muted', '有线网口');
              },
            },
            {
              key: 'signal_dbm',
              label: '信号强度',
              render: (r) => (r.access_type === 'wifi' && r.signal_dbm != null && Number(r.signal_dbm) < 0 ? renderSignalBars(r.signal_dbm) : '--'),
            },
            {
              key: 'rx_rate_mbps',
              label: '协商速率',
              mono: true,
              render: (r) => {
                if (r.access_type !== 'wifi') return '--';
                const rx = r.rx_rate_mbps != null ? `${r.rx_rate_mbps}M` : '--';
                const tx = r.tx_rate_mbps != null ? `${r.tx_rate_mbps}M` : '--';
                return rx === '--' && tx === '--' ? '--' : `↓${rx} / ↑${tx}`;
              },
            },
            {
              key: 'active_conns',
              label: '连接 / 硬解',
              mono: true,
              render: (r) => `${r.active_conns || 0} / ${r.hw_offload_conns || 0}`,
            },
            {
              key: 'hw_slot_index',
              label: '限速状态',
              render: (r) => {
                if (r.blocked) return renderBadge('danger', '已拉黑');
                if (r.hw_slot_index != null) {
                  return renderBadge('warn', `↑${fmtBitRate(r.upload_bit_s)} ↓${fmtBitRate(r.download_bit_s)}`);
                }
                return h('span', { style: { color: 'var(--muted)', fontSize: '12.5px' } }, '不限速');
              },
            },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (r) =>
                h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
                  h('button', { type: 'button', class: 'btn btn-sm', onClick: () => openLimitModal(ctx, r, loadAndRender) }, '限速'),
                  h('button', {
                    type: 'button',
                    class: `btn btn-sm ${r.blocked ? 'btn-primary' : 'btn-danger'}`,
                    onClick: async () => {
                      try {
                        await ctx.api.post(`/api/v2/clients/${encodeURIComponent(r.mac)}/action`, {
                          action: r.blocked ? 'unblock' : 'block',
                        });
                        ctx.store.toast(r.blocked ? '已解除拉黑' : '已禁止该设备联网', 'ok');
                        await loadAndRender();
                      } catch (err) {
                        ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
                      }
                    },
                  }, r.blocked ? '解封' : '断网')
                ),
            },
          ],
          list,
          '暂无匹配的终端设备'
        )
      );
    }

    const filterBtns = [
      { id: 'all', label: `全部 (${all.length})` },
      { id: 'wifi', label: `无线 (${wifiCnt})` },
      { id: 'wired', label: `有线 (${wiredCnt})` },
      { id: 'limited', label: `已限速 (${limitedCnt})` },
    ].map((f) =>
      h('button', {
        type: 'button',
        class: `btn btn-sm ${filter === f.id ? 'btn-primary' : ''}`.trim(),
        onClick: () => {
          filter = f.id;
          loadAndRender();
        },
      }, f.label)
    );

    repaintTable();

    bodyHost.appendChild(stats);
    bodyHost.appendChild(
      renderCard(
        h('div', { class: 'spread', style: { width: '100%' } },
          h('div', { class: 'row' }, ...filterBtns),
          h('div', { class: 'row' }, searchInput, h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新'))
        ),
        tableHost
      )
    );
  }

  await loadAndRender();
  return wrap;
}
