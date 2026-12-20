// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Mesh View — Clean & Real Data

import { h, renderAlert, renderBadge, renderCard, renderDataTable } from '../../lib/ui-kit.js';

export async function renderMeshTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let data;
  try {
    data = await ctx.api.get('/api/v2/wireless/mesh');
  } catch (err) {
    wrap.appendChild(renderAlert('danger', '无法读取 Mesh 状态', String(err?.message || err)));
    return wrap;
  }

  const enChk = h('input', { type: 'checkbox', checked: Boolean(data.enabled) });
  const roleSel = h('select', { class: 'select' },
    ...[['auto', '自动协商'], ['controller', '主路由 (Controller)'], ['agent', '子节点 (Agent)']].map(([v, l]) =>
      h('option', { value: v, selected: (data.role || 'auto') === v }, l)
    )
  );
  const bhSel = h('select', { class: 'select' },
    ...[['auto', '有线优先 / 无线回程'], ['ethernet', '仅限有线回程'], ['wireless', '无线回程']].map(([v, l]) =>
      h('option', { value: v, selected: (data.backhaul || 'auto') === v }, l)
    )
  );

  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存 Mesh 设置');
  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/wireless/mesh', { enabled: enChk.checked, role: roleSel.value, backhaul: bhSel.value });
          ctx.store.toast('Mesh 组网设置已保存', 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'switch-row' },
      h('div', null, h('div', { style: { fontWeight: 600 } }, '启用多节点 Mesh 组网'), h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '支持有线与无线混合回程，自动防环路')),
      enChk
    ),
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '节点角色'), roleSel),
      h('div', { class: 'field' }, h('label', null, '回程方式'), bhSel)
    ),
    h('div', { class: 'spread' }, renderBadge(data.enabled ? 'ok' : 'muted', data.enabled ? '已启用' : '未启用'), saveBtn)
  );

  wrap.appendChild(renderCard('Mesh 组网配置', form));
  wrap.appendChild(
    renderCard(
      `已接入子节点 (${(data.nodes || []).length})`,
      renderDataTable([
        { key: 'name', label: '节点名称' },
        { key: 'mac', label: 'MAC 地址', mono: true },
        { key: 'backhaul', label: '回程链路' },
        { key: 'status', label: '状态' },
      ], data.nodes || [], '当前暂无 Mesh 子节点接入')
    )
  );
  return wrap;
}
