// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Multi-WAN & PPPoE View — Clean & Real Data

import { h, renderBadge, renderCard, renderDataTable, renderStatTile } from '../../lib/ui-kit.js';
import { renderErrorBox } from './common.js';

export async function renderMultiwanTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let data;
  try {
    data = await ctx.api.get('/api/v2/wan/multiwan');
  } catch (err) {
    wrap.appendChild(renderErrorBox('无法读取多线状态', err));
    return wrap;
  }

  const lines = data.lines || [];
  const upCnt = lines.filter((l) => l.link_up).length;

  wrap.appendChild(
    h('div', { class: 'stat-grid' },
      renderStatTile('已配置线路', String(lines.length), `${upCnt} 条在线`, upCnt > 0 ? 'ok' : 'warn'),
      renderStatTile('物理上联口', (data.physical_wan_ports || ['pon']).join(', ').toUpperCase(), 'XG-PON 硬件直连', 'info'),
      renderStatTile('USB 应急宽带', data.usb_wan_d22?.usb_wan_d22_supported ? '支持硬件加速' : '软件转发可用', '本机 LAN5 占用 SMAC0 通道', 'neutral')
    )
  );

  wrap.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, '拨号与多线列表'),
        h('button', {
          type: 'button',
          class: 'btn btn-sm',
          onClick: async () => {
            try {
              await ctx.api.post('/api/v2/wan/multiwan/redial', { logical_wan_id: lines[0]?.logical_wan_id || 'wan' });
              ctx.store.toast('已触发重拨请求', 'ok');
            } catch (err) {
              ctx.store.toast(`重拨失败：${err?.message || err}`, 'danger');
            }
          },
        }, '主线重拨')
      ),
      renderDataTable(
        [
          { key: 'logical_wan_id', label: '线路名称', render: (r) => h('strong', null, r.logical_wan_id) },
          { key: 'proto', label: '拨号方式', render: (r) => renderBadge('info', (r.proto || '').toUpperCase()) },
          { key: 'device', label: '绑定接口', mono: true },
          { key: 'vlan_id', label: 'VLAN', mono: true, render: (r) => (r.vlan_id ? String(r.vlan_id) : '--') },
          { key: 'metric', label: '跃点数', mono: true },
          { key: 'weight', label: '负载权重', mono: true },
          { key: 'link_up', label: '状态', render: (r) => renderBadge(r.link_up ? 'ok' : 'muted', r.link_up ? '在线' : '未连接') },
        ],
        lines,
        '暂无多线配置'
      )
    )
  );

  return wrap;
}
