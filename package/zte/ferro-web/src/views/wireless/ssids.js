// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Wireless SSIDs View — Clean & Accurate

import { h, renderAlert, renderBadge, renderCard, renderDataTable } from '../../lib/ui-kit.js';

const ENC_LABEL = {
  sae: 'WPA3-SAE',
  'sae-mixed': 'WPA2/WPA3 混合',
  psk2: 'WPA2-PSK',
  none: '开放无密码',
};

export async function renderSsidsTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let data;
  try {
    data = await ctx.api.get('/api/v2/wireless/ssids');
  } catch (err) {
    wrap.appendChild(renderAlert('danger', '无法读取无线网络列表', String(err?.message || err)));
    return wrap;
  }

  const ssids = data.ssids || [];
  wrap.appendChild(
    renderCard(
      `已配置无线网络 (${ssids.length})`,
      renderDataTable(
        [
          { key: 'ssid', label: 'Wi-Fi 名称 (SSID)', render: (r) => h('strong', null, r.ssid || '(隐藏)') },
          {
            key: 'device',
            label: '工作频段',
            render: (r) => (r.mlo || (r.device || '').includes(',') ? renderBadge('info', '2.4G + 5G MLO') : renderBadge('muted', r.device || '--')),
          },
          { key: 'encryption', label: '加密方式', render: (r) => ENC_LABEL[r.encryption] || r.encryption || '--' },
          { key: 'ifname', label: '无线接口', mono: true },
          { key: 'ap_enabled', label: '状态', render: (r) => renderBadge(r.ap_enabled ? 'ok' : 'muted', r.ap_enabled ? '广播中' : '已停用') },
        ],
        ssids,
        '暂未配置无线网络'
      )
    )
  );
  return wrap;
}
