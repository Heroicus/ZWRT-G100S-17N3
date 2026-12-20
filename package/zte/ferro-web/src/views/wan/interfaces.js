// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Network Interfaces View — Clean Real IPv4/IPv6/Gateway/Traffic Table

import { h, fmtBytes, renderBadge, renderCard, renderDataTable } from '../../lib/ui-kit.js';
import { renderErrorBox } from './common.js';

export async function renderInterfacesTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let data;
  try {
    data = await ctx.api.get('/api/v2/wan/interfaces');
  } catch (err) {
    wrap.appendChild(renderErrorBox('无法获取接口列表', err));
    return wrap;
  }

  const list = (data.interfaces || []).filter((i) => i.name !== 'loopback');
  wrap.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, `网络接口 (${list.length})`),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wan/interfaces') }, '刷新')
      ),
      renderDataTable(
        [
          { key: 'name', label: '接口名', render: (r) => h('strong', null, r.name.toUpperCase()) },
          { key: 'proto', label: '协议', render: (r) => renderBadge('info', (r.proto || 'none').toUpperCase()) },
          { key: 'device', label: '物理/逻辑设备', mono: true },
          {
            key: 'ipaddr',
            label: 'IP 地址',
            mono: true,
            render: (r) => h('div', null,
              h('div', null, r.ipaddr || '--'),
              r.ipv6addr ? h('div', { style: { fontSize: '11.5px', color: 'var(--muted)' } }, r.ipv6addr) : null
            ),
          },
          { key: 'gateway', label: '网关', mono: true, render: (r) => r.gateway || '--' },
          { key: 'mac', label: 'MAC 地址', mono: true, render: (r) => r.mac || '--' },
          {
            key: 'rx_bytes',
            label: '收发流量',
            mono: true,
            render: (r) => (r.rx_bytes != null ? `↓${fmtBytes(r.rx_bytes)} / ↑${fmtBytes(r.tx_bytes)}` : '--'),
          },
          {
            key: 'operstate',
            label: '状态',
            render: (r) => renderBadge(r.operstate === 'up' ? 'ok' : 'muted', r.operstate === 'up' ? '已连接' : '未连接'),
          },
        ],
        list,
        '暂无网络接口'
      )
    )
  );
  return wrap;
}
