// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Mesh View — Editable Topology Config & One-Click Scan/Add Child Node Wizard

import {
  h,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';

const ROLE_LABEL = {
  auto: '自动协商',
  controller: '主路由 (Controller)',
  agent: '子节点 (Agent)',
};

const BACKHAUL_LABEL = {
  auto: '有线优先 / 无线回程',
  ethernet: '仅限有线回程',
  wireless: '无线回程',
};

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function openScanNodeModal(ctx, cfg, onUpdated) {
  let mode = 'wired'; // 'wired' | 'wireless'
  const statusBox = h('div', { class: 'stack' });
  const stepsHost = h('div', { class: 'stack', style: { gap: '10px' } });

  function renderGuideSteps() {
    clearEl(stepsHost);
    const steps =
      mode === 'wired'
        ? [
            ['1', '网线直连子节点', '用网线将待添加的 Mesh 子节点 WAN 口或任意 LAN 口连接到主路由的 LAN 口，等待指示灯常亮或慢闪。'],
            ['2', '点击下方「开始扫描并组网」', '主路由将通过 IEEE 1905 / LLDP 发现直连子节点，并自动启用有线优先回程与防环路保护。'],
            ['3', '自动同步 Wi-Fi 参数', '接入成功后约 20–40 秒，子节点将自动同步主路由的 SSID、密码与无缝漫游参数，随后可拔线移至目标房间或保持有线回程。'],
          ]
        : [
            ['1', '近距离通电准备', '将待添加的 Mesh 子节点放置在主路由 2 米范围内并接通电源，确认子节点处于出厂待配网状态。'],
            ['2', '点击下方「开始扫描并组网」', '主路由开启配网发现窗口并广播配网引导，请勿中途关闭主路由 5 GHz 射频。'],
            ['3', '完成配对并摆放位置', '扫描到新节点并完成配置同步后，再将子节点移动至信号覆盖薄弱区域的中间位置通电即可自动回连。'],
          ];

    for (const [num, title, desc] of steps) {
      stepsHost.appendChild(
        h(
          'div',
          { class: 'switch-row', style: { alignItems: 'flex-start', justifyContent: 'flex-start' } },
          renderBadge('info', `步骤 ${num}`),
          h(
            'div',
            null,
            h('div', { style: { fontWeight: 620, color: 'var(--ink)' } }, title),
            h('div', { style: { fontSize: '12.5px', color: 'var(--muted)', marginTop: '2px' } }, desc)
          )
        )
      );
    }
  }

  const wiredBtn = h('button', {
    type: 'button',
    class: 'scenario-pill active',
    onClick: () => {
      mode = 'wired';
      wiredBtn.className = 'scenario-pill active';
      wirelessBtn.className = 'scenario-pill';
      renderGuideSteps();
    },
  }, '有线一键组网（推荐）');

  const wirelessBtn = h('button', {
    type: 'button',
    class: 'scenario-pill',
    onClick: () => {
      mode = 'wireless';
      wirelessBtn.className = 'scenario-pill active';
      wiredBtn.className = 'scenario-pill';
      renderGuideSteps();
    },
  }, '无线快速配网');

  renderGuideSteps();

  if (!cfg.enabled) {
    statusBox.appendChild(
      renderAlert('info', '当前 Mesh 组网尚未开启', '点击「开始扫描并组网」时将自动为您启用 Mesh 组网并开始发现周边子节点。')
    );
  }

  const scanBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '开始扫描并组网');
  const syncBtn = h('button', { type: 'button', class: 'btn' }, '下发配置同步');

  async function runAction(actionName, btn, idleText, busyText) {
    btn.disabled = true;
    btn.textContent = busyText;
    clearEl(statusBox);
    statusBox.appendChild(
      renderAlert('info', actionName === 'scan' ? '正在扫描待接入子节点…' : '正在向子节点下发最新无线配置…', '请保持子节点通电并等待数秒。')
    );
    try {
      await ctx.api.post('/api/v2/wireless/mesh', {
        action: actionName,
        enabled: true,
        role: cfg.role === 'agent' ? 'controller' : cfg.role || 'controller',
        backhaul: mode === 'wired' ? cfg.backhaul || 'auto' : 'auto',
      });
      const latest = await ctx.api.get('/api/v2/wireless/mesh').catch(() => null);
      const count = (latest?.nodes || []).length;
      clearEl(statusBox);
      if (actionName === 'scan') {
        statusBox.appendChild(
          renderAlert(
            count > 0 ? 'ok' : 'info',
            count > 0 ? `扫描指令已下发，当前拓扑已发现 ${count} 台子节点` : '扫描窗口已开启，暂未发现新接入子节点',
            count > 0
              ? '可在下方节点列表中查看最新回程链路与在线状态。'
              : '请确认子节点已通电且网线已插紧（或距离主路由 2 米内），等待 15–30 秒后点击「刷新拓扑」再次查看。'
          )
        );
        ctx.store.toast('已触发 Mesh 子节点扫描', 'ok');
      } else {
        statusBox.appendChild(renderAlert('ok', '配置同步指令已下发', '已接入的 Mesh 子节点将自动同步主路由最新 SSID 与加密参数。'));
        ctx.store.toast('Mesh 配置同步已下发', 'ok');
      }
      if (onUpdated) await onUpdated();
    } catch (err) {
      clearEl(statusBox);
      statusBox.appendChild(renderAlert('danger', '操作执行失败', String(err?.message || err)));
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
    } finally {
      btn.disabled = false;
      btn.textContent = idleText;
    }
  }

  scanBtn.addEventListener('click', () => runAction('scan', scanBtn, '开始扫描并组网', '扫描中…'));
  syncBtn.addEventListener('click', () => runAction('sync', syncBtn, '下发配置同步', '同步中…'));

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h(
      'div',
      { class: 'spread' },
      h('span', { style: { fontSize: '13px', fontWeight: 600, color: 'var(--ink-2)' } }, '选择配网方式'),
      h('div', { class: 'scenario-pills' }, wiredBtn, wirelessBtn)
    ),
    stepsHost,
    statusBox
  );

  ctx.store.openModal(
    '一键扫描 / 添加 Mesh 子节点',
    body,
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭'),
      syncBtn,
      scanBtn
    )
  );
}

export async function renderMeshTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);

  async function loadAndRender() {
    clearEl(host);
    let data;
    try {
      data = await ctx.api.get('/api/v2/wireless/mesh');
    } catch (err) {
      host.appendChild(renderAlert('danger', '无法读取 Mesh 状态', String(err?.message || err)));
      return;
    }

    const nodes = data.nodes || [];
    const roleVal = data.role || 'auto';
    const bhVal = data.backhaul || 'auto';

    host.appendChild(
      h(
        'div',
        { class: 'stat-grid' },
        renderStatTile('Mesh 组网', data.enabled ? '已启用' : '未启用', 'IEEE 1905 / 自动拓扑维护', data.enabled ? 'ok' : 'neutral'),
        renderStatTile('本机角色', ROLE_LABEL[roleVal] || roleVal, BACKHAUL_LABEL[bhVal] || bhVal, 'info'),
        renderStatTile('已接入子节点', `${nodes.length} 台`, nodes.length > 0 ? '全屋协同覆盖运行中' : '支持有线与无线一键组网', nodes.length > 0 ? 'ok' : 'neutral')
      )
    );

    const enChk = h('input', { type: 'checkbox', checked: Boolean(data.enabled) });
    const roleSel = h(
      'select',
      { class: 'select' },
      ...Object.entries(ROLE_LABEL).map(([v, l]) => h('option', { value: v, selected: roleVal === v }, l))
    );
    roleSel.value = roleVal;

    const bhSel = h(
      'select',
      { class: 'select' },
      ...Object.entries(BACKHAUL_LABEL).map(([v, l]) => h('option', { value: v, selected: bhVal === v }, l))
    );
    bhSel.value = bhVal;

    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存 Mesh 设置');
    const form = h(
      'form',
      {
        class: 'stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          saveBtn.disabled = true;
          saveBtn.textContent = '保存中…';
          try {
            await ctx.api.post('/api/v2/wireless/mesh', {
              action: 'save',
              enabled: enChk.checked,
              role: roleSel.value,
              backhaul: bhSel.value,
            });
            ctx.store.toast('Mesh 组网设置已保存生效', 'ok');
            await loadAndRender();
          } catch (err) {
            ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
            saveBtn.disabled = false;
            saveBtn.textContent = '保存 Mesh 设置';
          }
        },
      },
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 600 } }, '启用多节点 Mesh 组网'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '支持有线与无线混合回程，自动防环路并统一同步无线参数')
        ),
        enChk
      ),
      h(
        'div',
        { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', null, '节点角色'), roleSel),
        h('div', { class: 'field' }, h('label', null, '回程方式'), bhSel)
      ),
      h(
        'div',
        { class: 'spread' },
        renderBadge(data.enabled ? 'ok' : 'muted', data.enabled ? '已启用' : '未启用'),
        saveBtn
      )
    );

    host.appendChild(renderCard('Mesh 组网配置', form));

    const nodesHeader = h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, `已接入子节点 (${nodes.length})`),
      h(
        'div',
        { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新拓扑'),
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            onClick: () =>
              openScanNodeModal(
                ctx,
                { enabled: enChk.checked, role: roleSel.value, backhaul: bhSel.value },
                loadAndRender
              ),
          },
          '+ 一键扫描 / 添加子节点'
        )
      )
    );

    host.appendChild(
      renderCard(
        nodesHeader,
        renderDataTable(
          [
            { key: 'name', label: '节点名称', render: (r) => h('strong', null, r.name || 'Mesh 子节点') },
            { key: 'mac', label: 'MAC 地址', mono: true },
            {
              key: 'backhaul',
              label: '回程链路',
              render: (r) => {
                const bh = String(r.backhaul || '');
                const isWired = /eth|wire|有线/i.test(bh);
                return renderBadge(isWired ? 'ok' : 'info', bh || '--');
              },
            },
            {
              key: 'status',
              label: '状态',
              render: (r) => {
                const online = /online|up|在线|正常/i.test(String(r.status || ''));
                return renderBadge(online ? 'ok' : 'muted', r.status || '--');
              },
            },
          ],
          nodes,
          '当前暂无 Mesh 子节点接入，点击右上角「+ 一键扫描 / 添加子节点」按向导快速配网。'
        )
      )
    );
  }

  await loadAndRender();
  return wrap;
}
