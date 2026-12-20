// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 IPTV Dedicated Network View — Clean & Real Data

import { h, renderBadge, renderCard } from '../../lib/ui-kit.js';
import { renderErrorBox } from './common.js';

export async function renderIptvTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let iptv;
  try {
    iptv = await ctx.api.get('/api/v2/wan/iptv');
  } catch (err) {
    wrap.appendChild(renderErrorBox('无法读取 IPTV 配置', err));
    return wrap;
  }

  const enChk = h('input', { type: 'checkbox', checked: Boolean(iptv.enabled) });
  const presetSel = h('select', { class: 'select' },
    ...[
      ['ipoe_bridge', 'IPoE 桥接模式 (接机顶盒)'],
      ['ipoe_route', 'IPoE 路由模式 (单线复用)'],
      ['ipoe_wan_only', '仅 WAN 侧组播转发'],
    ].map(([v, l]) => h('option', { value: v, selected: (iptv.preset || 'ipoe_bridge') === v }, l))
  );
  const vidIn = h('input', { class: 'input mono', type: 'number', value: iptv.vlan_id ?? 45 });
  const mvidIn = h('input', { class: 'input mono', type: 'number', value: iptv.mcast_vlan ?? 51 });
  const igmpChk = h('input', { type: 'checkbox', checked: Boolean(iptv.igmp_snooping) });
  const msdChk = h('input', { type: 'checkbox', checked: Boolean(iptv.msd_enabled) });

  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存 IPTV 设置');
  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/wan/iptv', {
            enabled: enChk.checked,
            preset: presetSel.value,
            vlan_id: Number(vidIn.value || 45),
            mcast_vlan: Number(mvidIn.value || 51),
            igmp_snooping: igmpChk.checked,
            msd_enabled: msdChk.checked,
          });
          ctx.store.toast('IPTV 设置已保存', 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'switch-row' },
      h('div', null, h('div', { style: { fontWeight: 600 } }, '启用 IPTV 专网'), h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '支持组播硬件转发与单线复用')),
      enChk
    ),
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '接入模式'), presetSel),
      h('div', { class: 'field' }, h('label', null, 'IPTV 业务 VLAN'), vidIn),
      h('div', { class: 'field' }, h('label', null, '组播 VLAN'), mvidIn)
    ),
    h('div', { class: 'grid-2' },
      h('div', { class: 'switch-row' }, h('span', null, 'IGMP 组播侦听与硬件加速'), igmpChk),
      h('div', { class: 'switch-row' }, h('span', null, '组播转单播 (udpxy / msd)'), msdChk)
    ),
    h('div', { class: 'spread' },
      renderBadge(iptv.l2_mcast_offload ? 'ok' : 'muted', iptv.l2_mcast_offload ? 'L2 组播硬解已就绪' : '软件组播'),
      saveBtn
    )
  );

  wrap.appendChild(renderCard('IPTV 专网配置', form));
  return wrap;
}
