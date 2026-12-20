// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Traffic Control, QoS, App Recognition & Hardware Limits — Clean & Real Data

import { h, fmtBitRate, renderAlert, renderBadge, renderCard, renderDataTable, renderStatTile, renderTabs } from '../../lib/ui-kit.js';

const TABS = [
  { id: 'qos', label: '智能 QoS' },
  { id: 'limits', label: '单机硬件限速' },
  { id: 'apps', label: '应用识别' },
  { id: 'routing', label: '策略分流' },
];

async function renderQosTab(ctx) {
  const data = await ctx.api.get('/api/v2/traffic/qos');
  const enChk = h('input', { type: 'checkbox', checked: Boolean(data.enabled) });
  const upIn = h('input', { class: 'input mono', type: 'number', value: Math.round(Number(data.upload_bit_s || 100_000_000) / 1_000_000) });
  const downIn = h('input', { class: 'input mono', type: 'number', value: Math.round(Number(data.download_bit_s || 1_000_000_000) / 1_000_000) });
  const ccSel = h('select', { class: 'select' },
    ...(data.available_tcp_cc || ['bbr', 'cubic', 'reno']).map((cc) =>
      h('option', { value: cc, selected: data.tcp_cc === cc }, cc.toUpperCase())
    )
  );
  const aqlSel = h('select', { class: 'select' },
    ...[['auto', '智能自适应'], ['balanced', '均衡模式'], ['lowlat', '极速低延迟'], ['throughput', '吞吐优先']].map(([v, l]) =>
      h('option', { value: v, selected: (data.aql_mode || 'balanced') === v }, l)
    )
  );
  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存流控配置');

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/traffic/qos', {
            enabled: enChk.checked,
            upload_bit_s: Math.round(Number(upIn.value || 100) * 1_000_000),
            download_bit_s: Math.round(Number(downIn.value || 1000) * 1_000_000),
            tcp_cc: ccSel.value,
            aql_mode: aqlSel.value,
          });
          ctx.store.toast('QoS 与队列参数已保存', 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'switch-row' },
      h('div', null, h('div', { style: { fontWeight: 600 } }, '启用 NPU 8 队列硬件 QoS'), h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '保障游戏、语音、网页优先转发，满载不卡顿')),
      enChk
    ),
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '宽带上行带宽 (Mbps)'), upIn),
      h('div', { class: 'field' }, h('label', null, '宽带下行带宽 (Mbps)'), downIn),
      h('div', { class: 'field' }, h('label', null, 'TCP 拥塞控制'), ccSel),
      h('div', { class: 'field' }, h('label', null, '无线 AQL 队列策略'), aqlSel)
    ),
    h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, saveBtn)
  );

  return h(
    'div',
    { class: 'stack' },
    renderCard('智能流控与拥塞控制', form),
    renderCard(
      'NPU 8 级硬件调度队列',
      renderDataTable([
        { key: 'id', label: '队列', mono: true, render: (r) => `Q${r.id}` },
        { key: 'name', label: '业务分级' },
        { key: 'mode', label: '调度模式', render: (r) => renderBadge(r.mode === 'strict_priority' ? 'info' : 'muted', r.mode === 'strict_priority' ? '严格优先 (SP)' : '加权轮询 (WRR)') },
        { key: 'weight', label: '权重', mono: true, render: (r) => (r.mode === 'strict_priority' ? '最高' : String(r.weight)) },
      ], data.queues || [])
    )
  );
}

async function renderLimitsTab(ctx, reload) {
  const data = await ctx.api.get('/api/v2/traffic/limits');
  const entries = data.entries || data.slots || [];
  const used = data.used ?? entries.length;
  const max = data.max ?? 32;

  const macIn = h('input', { class: 'input mono', placeholder: 'AA:BB:CC:DD:EE:FF' });
  const upIn = h('input', { class: 'input mono', type: 'number', placeholder: 'Mbps' });
  const downIn = h('input', { class: 'input mono', type: 'number', placeholder: 'Mbps' });
  const addBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '添加限速');

  const form = h(
    'form',
    {
      class: 'form-grid',
      style: { marginBottom: '16px' },
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!macIn.value.trim()) return;
        addBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/traffic/limits', {
            mac: macIn.value.trim(),
            upload_bit_s: Math.round(Number(upIn.value || 0) * 1_000_000),
            download_bit_s: Math.round(Number(downIn.value || 0) * 1_000_000),
          });
          ctx.store.toast('硬件限速规则已添加', 'ok');
          await reload();
        } catch (err) {
          ctx.store.toast(`添加失败：${err?.message || err}`, 'danger');
        } finally {
          addBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'field' }, h('label', null, '终端 MAC 地址'), macIn),
    h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps)'), upIn),
    h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps)'), downIn),
    h('div', { class: 'field' }, addBtn)
  );

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('已用硬件槽位', `${used} / ${max}`, 'ZX279133 线速硬限速', used >= max ? 'warn' : 'info'),
      renderStatTile('超额保护策略', '严格上限', '达到 32 台上限时拒绝降级软件限速', 'neutral')
    ),
    renderCard(
      '单机硬件限速列表',
      h('div', null,
        form,
        renderDataTable([
          { key: 'slot', label: '槽位', mono: true, render: (r) => (r.slot != null ? `#${r.slot}` : '--') },
          { key: 'mac', label: 'MAC 地址', mono: true },
          { key: 'upload_bit_s', label: '上行上限', mono: true, render: (r) => fmtBitRate(r.upload_bit_s ?? (r.up_kbps || 0) * 1000) },
          { key: 'download_bit_s', label: '下行上限', mono: true, render: (r) => fmtBitRate(r.download_bit_s ?? (r.down_kbps || 0) * 1000) },
          {
            key: 'del',
            label: '操作',
            align: 'right',
            render: (r) => h('button', {
              type: 'button',
              class: 'btn btn-sm btn-danger',
              onClick: async () => {
                try {
                  await ctx.api.del(`/api/v2/traffic/limits?mac=${encodeURIComponent(r.mac)}`);
                  ctx.store.toast('已移除限速', 'ok');
                  await reload();
                } catch (err) {
                  ctx.store.toast(`移除失败：${err?.message || err}`, 'danger');
                }
              },
            }, '移除'),
          },
        ], entries, '当前暂无单机限速规则')
      )
    )
  );
}

async function renderAppsTab(ctx) {
  const data = await ctx.api.get('/api/v2/traffic/apps');
  const apps = data.apps || [];
  const overrides = data.overrides || [];
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('识别模式', '精准 DNS / SNI', '已移除宽泛 UDP 端口误判规则', 'ok'),
      renderStatTile('活跃应用分类', String(apps.length), '无后台重型 CPU 扫描', 'info'),
      renderStatTile('自定义规则', String(overrides.length), '手动纠偏与优先级', 'neutral')
    ),
    renderCard(
      '应用流量统计',
      renderDataTable([
        { key: 'name', label: '应用名称' },
        { key: 'category', label: '分类' },
        { key: 'flows', label: '连接数', mono: true },
      ], apps, '当前暂无已匹配的应用流量记录（空闲或均走常规加速流量）')
    )
  );
}

async function renderRoutingTab(ctx) {
  const data = await ctx.api.get('/api/v2/traffic/routing');
  const rules = data.rules || data.policies || [];
  return renderCard(
    `策略分流规则 (${rules.length})`,
    renderDataTable([
      { key: 'name', label: '规则名' },
      { key: 'match', label: '匹配条件', mono: true },
      { key: 'target', label: '指定出口' },
    ], rules, '当前使用默认主路由表，未添加自定义策略分流规则')
  );
}

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'lowlat' ? 'qos' : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'qos';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`traffic/${id}`)));
  wrap.appendChild(host);

  async function paint() {
    while (host.firstChild) host.removeChild(host.firstChild);
    try {
      if (active === 'qos') host.appendChild(await renderQosTab(ctx));
      else if (active === 'limits') host.appendChild(await renderLimitsTab(ctx, paint));
      else if (active === 'apps') host.appendChild(await renderAppsTab(ctx));
      else host.appendChild(await renderRoutingTab(ctx));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return wrap;
}
