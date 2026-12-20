// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Mesh View — Real Topology Nodes, open_pair_window & sync_all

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

function isControllerNode(n) {
  const role = String(n?.role || '').toLowerCase();
  return role === 'controller' || role === 'master' || String(n?.backhaul_type || '').toLowerCase() === 'root';
}

function isNodeOnline(n) {
  if (typeof n?.online === 'boolean') return n.online;
  if (n?.status != null) return /online|up|在线|正常/i.test(String(n.status));
  return isControllerNode(n);
}

function getNodeClientCount(n) {
  if (n?.client_count != null && !Number.isNaN(Number(n.client_count))) return Number(n.client_count);
  if (n?.clients_count != null && !Number.isNaN(Number(n.clients_count))) return Number(n.clients_count);
  if (Array.isArray(n?.clients)) return n.clients.length;
  return null;
}

function formatBackhaulBadge(r) {
  const raw = String(r?.backhaul_type || r?.backhaul || '').trim();
  const lc = raw.toLowerCase();
  if (lc === 'root' || isControllerNode(r)) return renderBadge('info', '主路由 (本机)');
  if (lc === 'fttr' || lc.includes('光')) return renderBadge('ok', 'FTTR 光纤回程');
  if (lc === 'wired' || lc === 'ethernet' || lc.includes('eth') || lc.includes('wire') || lc.includes('有线')) {
    const port = r?.backhaul_port ? ` · ${r.backhaul_port}` : '';
    const spd = r?.link_tx_mbps >= 2500 ? ' 2.5G' : r?.link_tx_mbps >= 1000 ? ' 1G' : '';
    return renderBadge('ok', `有线回程${spd}${port}`);
  }
  if (raw) {
    const rssi = r?.link_rssi_dbm != null ? ` (${r.link_rssi_dbm} dBm)` : '';
    return renderBadge('info', `无线回程${rssi}`);
  }
  return renderBadge('muted', '--');
}

function openPairWindowModal(ctx, cfg, isReplay, onUpdated) {
  let mode = 'wired';
  const statusBox = h('div', { class: 'stack' });
  const stepsHost = h('div', { class: 'stack', style: { gap: '10px' } });

  function renderGuideSteps() {
    clearEl(stepsHost);
    const steps =
      mode === 'wired'
        ? [
            ['1', '网线直连子节点', '用网线将待添加的 Mesh 子节点 WAN 口或任意 LAN 口接入主路由 LAN 口，等待指示灯常亮或慢闪。'],
            ['2', '点击下方「开启配对窗口」', '主路由将打开配对窗口并通过 IEEE 1905 / LLDP 发现直连子节点，自动启用有线优先回程与防环路保护。'],
            ['3', '自动同步 Wi-Fi 参数', '接入成功后约 20–40 秒，子节点会自动同步主路由 SSID、密码与漫游参数，随后可移至目标房间或保持有线回程。'],
          ]
        : [
            ['1', '近距离通电准备', '将待添加的 Mesh 子节点放置在主路由 2 米内通电，确认处于出厂待配网状态。'],
            ['2', '点击下方「开启配对窗口」', '主路由开启配网发现窗口并广播配网引导，请勿中途关闭主路由 5 GHz 射频。'],
            ['3', '完成配对并摆放位置', '配对并完成配置同步后，再将子节点移动至目标区域通电即可自动回连。'],
          ];

    for (const [num, title, desc] of steps) {
      stepsHost.appendChild(
        h(
          'div',
          { class: 'switch-row', style: { alignItems: 'flex-start', justifyContent: 'flex-start' } },
          renderBadge('info', `步骤 ${num}`),
          h(
            'div',
            { style: { minWidth: 0, flex: '1' } },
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
      renderAlert('info', '当前 Mesh 组网尚未开启', '点击「开启配对窗口」时将自动启用 Mesh 组网并开始发现周边子节点。')
    );
  }

  const pairBtn = h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay }, '开启配对窗口');
  const syncBtn = h('button', { type: 'button', class: 'btn', disabled: isReplay }, '下发配置同步');

  async function runAction(actionName, btn, idleText, busyText) {
    btn.disabled = true;
    btn.textContent = busyText;
    clearEl(statusBox);
    const isPair = actionName === 'open_pair_window';
    statusBox.appendChild(
      renderAlert('info', isPair ? '正在开启 Mesh 配对窗口…' : '正在向全部子节点下发最新无线配置…', '请保持子节点通电并等待数秒。')
    );
    try {
      await ctx.api.post('/api/v2/wireless/mesh', {
        action: actionName,
        enabled: true,
        role: cfg.role === 'agent' ? 'controller' : cfg.role || 'controller',
        backhaul: mode === 'wired' ? cfg.backhaul || 'auto' : 'auto',
      });
      const latest = await ctx.api.get('/api/v2/wireless/mesh').catch(() => null);
      const nodes = latest?.nodes || [];
      const childCnt = nodes.filter((n) => !isControllerNode(n)).length;
      clearEl(statusBox);
      if (isPair) {
        statusBox.appendChild(
          renderAlert(
            childCnt > 0 ? 'ok' : 'info',
            childCnt > 0 ? `配对窗口已开启，当前拓扑已有 ${childCnt} 台子节点` : '配对窗口已开启，正在等待子节点接入',
            childCnt > 0
              ? '新节点完成配对后将在拓扑节点表中自动显示回程链路与终端数。'
              : '请确认子节点已通电且网线已插紧（或距离主路由 2 米内），等待 15–30 秒后点击「刷新拓扑」查看。'
          )
        );
        ctx.store.toast('Mesh 配对窗口已开启', 'ok');
      } else {
        statusBox.appendChild(renderAlert('ok', '配置同步指令已下发', '已接入的 Mesh 子节点将自动同步主路由最新 SSID 与加密参数。'));
        ctx.store.toast('已向 Mesh 子节点下发配置同步', 'ok');
      }
      if (onUpdated) await onUpdated();
    } catch (err) {
      clearEl(statusBox);
      statusBox.appendChild(renderAlert('danger', '操作执行失败', String(err?.message || err)));
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
    } finally {
      btn.disabled = isReplay;
      btn.textContent = idleText;
    }
  }

  pairBtn.addEventListener('click', () => runAction('open_pair_window', pairBtn, '开启配对窗口', '开启中…'));
  syncBtn.addEventListener('click', () => runAction('sync_all', syncBtn, '下发配置同步', '同步中…'));

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h(
      'div',
      { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } },
      h('span', { style: { fontSize: '13px', fontWeight: 600, color: 'var(--ink-2)' } }, '选择配网方式'),
      h('div', { class: 'scenario-pills' }, wiredBtn, wirelessBtn)
    ),
    stepsHost,
    statusBox
  );

  ctx.store.openModal(
    '开启配对窗口 / 添加 Mesh 子节点',
    body,
    h(
      'div',
      { class: 'row', style: { flexWrap: 'wrap' } },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭'),
      syncBtn,
      pairBtn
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

    const isReplay = Boolean(
      ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
    );
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    const roleVal = data.role || 'auto';
    const bhVal = data.backhaul || 'auto';
    const ctrlCnt = nodes.filter(isControllerNode).length;
    const childCnt = nodes.length - ctrlCnt;
    const onlineCnt = nodes.filter(isNodeOnline).length;
    const totalClients = nodes.reduce((acc, n) => acc + (getNodeClientCount(n) ?? 0), 0);
    const hasClientTelemetry = nodes.some((n) => getNodeClientCount(n) !== null);
    const pairRem = Number(data.pair_remaining || 0);

    host.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 155px), 1fr))' } },
        renderStatTile('Mesh 组网', data.enabled ? '已启用' : '未启用', pairRem > 0 ? `配对窗口剩余 ${pairRem} 秒` : 'IEEE 1905 / 自动拓扑维护', data.enabled ? 'ok' : 'neutral'),
        renderStatTile('本机角色', ROLE_LABEL[roleVal] || roleVal, BACKHAUL_LABEL[bhVal] || bhVal, 'info'),
        renderStatTile(
          'Mesh 拓扑节点',
          `${nodes.length} 台`,
          nodes.length > 0 ? `${ctrlCnt} 主 + ${childCnt} 子 · ${onlineCnt} 在线` : '暂未发现接入节点',
          onlineCnt > 0 ? 'ok' : 'neutral'
        ),
        renderStatTile(
          '拓扑在线终端',
          hasClientTelemetry ? `${totalClients} 台` : '--',
          hasClientTelemetry ? '主节点与子节点合计终端数' : '待节点上报终端统计',
          hasClientTelemetry && totalClients > 0 ? 'info' : 'neutral'
        )
      )
    );

    const enChk = h('input', { type: 'checkbox', checked: Boolean(data.enabled), disabled: isReplay });
    const roleSel = h(
      'select',
      { class: 'select', disabled: isReplay },
      ...Object.entries(ROLE_LABEL).map(([v, l]) => h('option', { value: v, selected: roleVal === v }, l))
    );
    roleSel.value = roleVal;

    const bhSel = h(
      'select',
      { class: 'select', disabled: isReplay },
      ...Object.entries(BACKHAUL_LABEL).map(([v, l]) => h('option', { value: v, selected: bhVal === v }, l))
    );
    bhSel.value = bhVal;

    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: isReplay }, '保存 Mesh 设置');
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
            saveBtn.disabled = isReplay;
            saveBtn.textContent = '保存 Mesh 设置';
          }
        },
      },
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          { style: { minWidth: 0, flex: '1' } },
          h('div', { style: { fontWeight: 600 } }, '启用多节点 Mesh 组网'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '支持有线与无线混合回程，自动防环路并统一同步无线参数')
        ),
        enChk
      ),
      h(
        'div',
        { class: 'grid-2', style: { gap: '14px 16px' } },
        h('div', { class: 'field' }, h('label', null, '节点角色'), roleSel),
        h('div', { class: 'field' }, h('label', null, '回程方式'), bhSel)
      ),
      h(
        'div',
        { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } },
        renderBadge(data.enabled ? 'ok' : 'muted', data.enabled ? '已启用' : '未启用'),
        saveBtn
      )
    );

    host.appendChild(renderCard('Mesh 组网配置', form));

    const quickSyncBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        disabled: isReplay,
        onClick: async () => {
          quickSyncBtn.disabled = true;
          quickSyncBtn.textContent = '同步中…';
          try {
            await ctx.api.post('/api/v2/wireless/mesh', {
              action: 'sync_all',
              enabled: true,
              role: roleSel.value,
              backhaul: bhSel.value,
            });
            ctx.store.toast('已向全部 Mesh 节点下发配置同步', 'ok');
            await loadAndRender();
          } catch (err) {
            ctx.store.toast(`下发同步失败：${err?.message || err}`, 'danger');
            quickSyncBtn.disabled = isReplay;
            quickSyncBtn.textContent = '下发配置同步';
          }
        },
      },
      '下发配置同步'
    );

    const nodesHeader = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h(
        'div',
        { class: 'row', style: { gap: '8px', flex: '1 1 200px', minWidth: 0 } },
        h('h3', null, `Mesh 拓扑节点 (${nodes.length})`),
        pairRem > 0 ? renderBadge('info', `配对窗口 ${pairRem}s`) : null
      ),
      h(
        'div',
        { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新拓扑'),
        quickSyncBtn,
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: isReplay,
            onClick: () =>
              openPairWindowModal(
                ctx,
                { enabled: enChk.checked, role: roleSel.value, backhaul: bhSel.value },
                isReplay,
                loadAndRender
              ),
          },
          '+ 开启配对窗口'
        )
      )
    );

    host.appendChild(
      renderCard(
        nodesHeader,
        renderDataTable(
          [
            {
              key: 'name',
              label: '节点 / 型号',
              render: (r) => {
                const title = r.alias || r.name || r.hostname || r.node_id || 'Mesh 节点';
                const model = r.model || r.oem_name || '';
                const isCtrl = isControllerNode(r);
                return h(
                  'div',
                  null,
                  h(
                    'div',
                    { class: 'row', style: { gap: '6px' } },
                    h('strong', null, title),
                    renderBadge(isCtrl ? 'info' : 'muted', isCtrl ? '主节点' : '子节点')
                  ),
                  model
                    ? h('div', { style: { fontSize: '12px', color: 'var(--muted)', marginTop: '2px' } }, model)
                    : null
                );
              },
            },
            {
              key: 'mac',
              label: 'IP / MAC 地址',
              mono: true,
              render: (r) => {
                const mac = r.mac || r.br_mac || r.al_mac || r.node_id || '--';
                return h(
                  'div',
                  null,
                  r.ip ? h('div', null, r.ip) : null,
                  h('div', { style: { fontSize: '12px', color: r.ip ? 'var(--muted)' : 'var(--ink)' } }, mac)
                );
              },
            },
            {
              key: 'backhaul',
              label: '回程类型',
              render: (r) => formatBackhaulBadge(r),
            },
            {
              key: 'clients',
              label: '在线终端',
              mono: true,
              render: (r) => {
                const c = getNodeClientCount(r);
                return c !== null ? `${c} 台` : '--';
              },
            },
            {
              key: 'status',
              label: '状态',
              render: (r) => {
                const online = isNodeOnline(r);
                const label = typeof r.online === 'boolean' ? (online ? '在线' : '离线') : r.status || (online ? '在线' : '离线');
                return renderBadge(online ? 'ok' : 'muted', label);
              },
            },
          ],
          nodes,
          '当前暂无 Mesh 节点接入，点击右上角「+ 开启配对窗口」按向导快速配网。'
        )
      )
    );
  }

  await loadAndRender();
  return wrap;
}
