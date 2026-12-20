// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Roaming View (802.11k/v/r) — Clean & Real Data

import { h, renderAlert, renderCard } from '../../lib/ui-kit.js';

export async function renderRoamingTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let data;
  try {
    data = await ctx.api.get('/api/v2/wireless/roaming');
  } catch (err) {
    wrap.appendChild(renderAlert('danger', '无法读取无线漫游设置', String(err?.message || err)));
    return wrap;
  }

  const enChk = h('input', { type: 'checkbox', checked: Boolean(data.enabled) });
  const kChk = h('input', { type: 'checkbox', checked: Boolean(data.ieee80211k) });
  const vChk = h('input', { type: 'checkbox', checked: Boolean(data.ieee80211v) });
  const rChk = h('input', { type: 'checkbox', checked: Boolean(data.ieee80211r) });
  const rssiIn = h('input', { class: 'input mono', type: 'number', value: data.roam_rssi_threshold || '-72' });

  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存漫游设置');
  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/wireless/roaming', {
            enabled: enChk.checked,
            ieee80211k: kChk.checked,
            ieee80211v: vChk.checked,
            ieee80211r: rChk.checked,
            roam_rssi_threshold: String(rssiIn.value || '-72'),
          });
          ctx.store.toast('漫游参数已保存', 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'switch-row' },
      h('div', null, h('div', { style: { fontWeight: 600 } }, '启用弱信号自动漫游引导'), h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '配合多节点实现无感切换')),
      enChk
    ),
    h('div', { class: 'grid-3' },
      h('div', { class: 'switch-row' }, h('span', null, '802.11k 邻居报告'), kChk),
      h('div', { class: 'switch-row' }, h('span', null, '802.11v 漫游引导'), vChk),
      h('div', { class: 'switch-row' }, h('span', null, '802.11r 快速切换'), rChk)
    ),
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '弱信号触发阈值 (dBm)'), rssiIn)
    ),
    h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, saveBtn)
  );

  wrap.appendChild(renderCard('无缝漫游参数', form));
  return wrap;
}
