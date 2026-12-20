// FerroOS 4.0 M2.2 — Multi-WAN Load Balancing, Multi-Dial Lines & Patch 749 Precision Flush
import {
  h,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  apiGetFirst,
  clearNode,
  isReplay,
  notify,
  openSideDrawer,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

function fmtMaskHex(v) {
  if (typeof v === 'string' && v.startsWith('0x')) return v;
  const n = Number(v ?? 0) >>> 0;
  return `0x${n.toString(16).padStart(8, '0')}`;
}

function normalizeMultiWan(raw, linesRaw) {
  const lines = Array.isArray(raw?.lines)
    ? raw.lines
    : Array.isArray(linesRaw?.lines)
    ? linesRaw.lines
    : [];
  const physPorts = Array.isArray(raw?.physical_wan_ports)
    ? raw.physical_wan_ports
    : Array.isArray(linesRaw?.physical_wan_ports)
    ? linesRaw.physical_wan_ports
    : [];

  return {
    fwmarkMask: raw?.multiwan_fwmark_mask || '0x000000ff',
    mode: raw?.mode || raw?.balance_mode || 'failover',
    stickyMode: raw?.sticky_mode || 'src_ip',
    failbackPreempt: Boolean(raw?.failback_preempt ?? false),
    physicalWanPorts: physPorts,
    lines: lines.map((l, idx) => ({
      logical_wan_id: l.logical_wan_id || l.name || l.interface || `wan${idx === 0 ? '' : idx}`,
      lower_device: l.lower_device || l.device || physPorts[idx] || '--',
      ifindex: Number(l.lower_ifindex ?? l.ifindex ?? 0),
      vlan_id: Number(l.vlan_id ?? 0),
      pppoe_sid: Number(l.pppoe_session_id ?? l.pppoe_sid ?? 0),
      connection_generation: Number(l.connection_generation ?? 0),
      wanid_mask: l.observed_wanid_mask_hex || fmtMaskHex(l.observed_wanid_mask ?? l.wanid_mask ?? 0),
      routing_table: Number(l.routing_table ?? 100 + idx),
      policy_generation: Number(l.policy_generation ?? 1),
      weight: Number(l.weight ?? 1),
      priority: Number(l.priority ?? l.metric ?? idx + 1),
      failover_role: l.failover_role || (idx === 0 ? 'primary' : 'backup'),
      up: Boolean(l.up ?? l.status === 'up' ?? false),
      ipv4: l.ipv4 || l.ipaddr || '--',
      probe_rtt_ms: l.probe_rtt_ms ?? l.rtt_ms ?? null,
      probe_loss_pct: l.probe_loss_pct ?? l.loss_pct ?? null,
      probe_target: l.probe_target || '223.5.5.5',
      proto: l.proto || 'pppoe',
    })),
    receipt: raw?.receipt || linesRaw?.receipt || null,
  };
}

export async function renderMultiWanSubView(ctx) {
  const root = h('div', { class: 'stack wan-multiwan-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    data: null,
    flushResult: null,
    flushError: null,
    flushForm: {
      logical_wan: 'wan',
      ifindex: '2',
      vlan_id: '0',
      pppoe_sid: '0',
    },
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await apiGetFirst(ctx, ['/api/v2/wan/multiwan', '/api/v2/wan/lines']);
      let linesRaw = null;
      if (!Array.isArray(raw?.lines)) {
        try {
          linesRaw = await ctx.api.get('/api/v2/wan/lines');
        } catch (_) {
          linesRaw = null;
        }
      }
      state.data = normalizeMultiWan(raw, linesRaw);
      if (state.data.lines.length > 0) {
        const first = state.data.lines[0];
        state.flushForm.logical_wan = first.logical_wan_id;
        if (first.ifindex > 0) state.flushForm.ifindex = String(first.ifindex);
        state.flushForm.vlan_id = String(first.vlan_id);
        state.flushForm.pppoe_sid = String(first.pppoe_sid);
      }
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function triggerFlush(params) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止执行硬件 WAN 精细清理', 'warn');
      return;
    }
    const ifindex = Number(params.ifindex);
    const vlan_id = Number(params.vlan_id);
    const pppoe_sid = Number(params.pppoe_sid);
    if (!Number.isInteger(ifindex) || ifindex < 1) {
      notify(ctx, 'ifindex 必须为正整数（>= 1）', 'warn');
      return;
    }
    if (!Number.isInteger(vlan_id) || vlan_id < 0 || vlan_id > 4094) {
      notify(ctx, 'vlan_id 必须位于 0..=4094（0 表示 untagged）', 'warn');
      return;
    }
    if (!Number.isInteger(pppoe_sid) || pppoe_sid < 0 || pppoe_sid >= 0xffff) {
      notify(ctx, 'pppoe_sid 必须位于 0..=65534（Patch 749 严禁传入 0xffff / 65535）', 'warn');
      return;
    }
    state.flushError = null;
    try {
      const res = await ctx.api.post('/api/v2/wan/flush', {
        logical_wan: params.logical_wan || 'wan',
        ifindex,
        vlan_id,
        pppoe_sid,
      });
      state.flushResult = res;
      notify(ctx, `Patch 749 精细清理已受理：matched=${res?.matched ?? '--'} flushed=${res?.flushed ?? '--'}`, 'ok');
      render();
    } catch (err) {
      state.flushError = err;
      const e = parseApiError(err);
      notify(ctx, `清理失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  async function triggerRedial(line) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止触发线路重拨', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/wan/multiwan/redial', {
        logical_wan: line.logical_wan_id,
        ifindex: line.ifindex,
        vlan_id: line.vlan_id,
        pppoe_sid: line.pppoe_sid,
      });
      state.flushResult = res;
      notify(ctx, `已触发 ${line.logical_wan_id} 定向重拨与绑定清理`, 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.flushError = err;
      notify(ctx, `重拨失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function openEditLineDrawer(line) {
    const draft = {
      weight: String(line.weight),
      priority: String(line.priority),
      failover_role: line.failover_role,
      probe_target: line.probe_target,
    };
    let closeDrawer = () => {};
    const form = h(
      'form',
      {
        style: { display: 'grid', gap: '10px' },
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (isReplay(ctx)) return;
          try {
            const res = await ctx.api.post('/api/v2/wan/multiwan', {
              logical_wan_id: line.logical_wan_id,
              weight: Math.max(1, Math.min(100, Number(draft.weight) || 1)),
              priority: Math.max(1, Number(draft.priority) || 1),
              failover_role: draft.failover_role,
              probe_target: draft.probe_target.trim(),
            });
            if (res?.receipt) state.flushResult = res;
            notify(ctx, `线路 ${line.logical_wan_id} 调度权重与故障切换策略已更新`, 'ok');
            closeDrawer();
            await load();
          } catch (err) {
            const e = parseApiError(err);
            notify(ctx, `更新失败 [${e.code}]: ${e.message}`, 'danger');
          }
        },
      },
      h('div', { class: 'mono', style: { fontSize: '12px', opacity: '0.85' } }, `ifindex=${line.ifindex} · vlan_id=${line.vlan_id} · pppoe_sid=${line.pppoe_sid} · gen=${line.connection_generation} · mask=${line.wanid_mask}`),
      h(
        'label',
        { class: 'field' },
        h('span', null, '调度权重（Scheduling Weight，非精确带宽占比）'),
        h('input', {
          class: 'input mono',
          type: 'number',
          min: '1',
          max: '100',
          value: draft.weight,
          disabled: isReplay(ctx),
          onInput: (e) => {
            draft.weight = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '故障切换角色'),
        h(
          'select',
          {
            class: 'select',
            disabled: isReplay(ctx),
            onChange: (e) => {
              draft.failover_role = e.target.value;
            },
          },
          h('option', { value: 'primary', selected: draft.failover_role === 'primary' }, '主线 (Primary)'),
          h('option', { value: 'balanced', selected: draft.failover_role === 'balanced' }, '均衡参与 (Balanced)'),
          h('option', { value: 'backup', selected: draft.failover_role === 'backup' }, '容灾备线 (Backup)')
        )
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '优先级 Metric（数值越小越优先）'),
        h('input', {
          class: 'input mono',
          type: 'number',
          min: '1',
          value: draft.priority,
          disabled: isReplay(ctx),
          onInput: (e) => {
            draft.priority = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '健康探测目标 IP'),
        h('input', {
          class: 'input mono',
          value: draft.probe_target,
          disabled: isReplay(ctx),
          onInput: (e) => {
            draft.probe_target = e.target.value;
          },
        })
      ),
      h('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '6px' } }, writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, '保存线路策略'))
    );
    closeDrawer = openSideDrawer(ctx, { title: `编辑多线策略 · ${line.logical_wan_id}`, body: form }) || (() => {});
  }

  function renderFlushReceiptCard(res) {
    if (!res) return null;
    const maskStr = res.wanid_mask !== undefined ? `${fmtMaskHex(res.wanid_mask)} (${res.wanid_mask})` : '--';
    return renderCard(
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%', gap: '8px' } },
        h('h3', { style: { margin: '0' } }, 'Patch 749 精细清理回执（Receipt5D）'),
        res.receipt ? renderReceiptBadge(res.receipt) : null
      ),
      h(
        'div',
        { style: { display: 'grid', gap: '10px' } },
        h(
          'div',
          { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '8px' } },
          renderStatTile('wanid_mask', maskStr, '内核匹配硬件 WAN 掩码', 'info'),
          renderStatTile('matched / flushed', `${res.matched ?? '--'} / ${res.flushed ?? '--'}`, '匹配流表项 / 已清理项', res.matched !== undefined && res.flushed !== undefined && Number(res.flushed) < Number(res.matched) ? 'warn' : 'ok'),
          renderStatTile('清理三元组', `if=${res.ifindex ?? '--'} · vid=${res.vlan_id ?? '--'}`, `pppoe_sid=${res.pppoe_sid ?? '--'}`, 'neutral')
        ),
        res.receipt ? renderReceiptBar(res.receipt, '五维执行收据') : null,
        h(
          'div',
          { style: { fontSize: '12px', opacity: '0.84' } },
          '异步收敛说明：ioctl 成功仅代表硬件表项清理已受理并调度 ft_resync_work，不承诺既有连接瞬时零抖动收敛；权重调整默认仅作用于新建连接。'
        )
      )
    );
  }

  function render() {
    clearNode(root);
    const d = state.data;
    const replay = isReplay(ctx);

    root.appendChild(
      renderSectionHeader(
        '多线负载均衡、多拨线路与 Patch 749 精细清理',
        '基于确定性 (ifindex, vlan_id, pppoe_sid) 硬件绑定与 connection_generation 代际管理，支持按线路精细清理与故障切换。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新拓扑')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.flushError) root.appendChild(renderApiError(state.flushError));
    if (state.flushResult) root.appendChild(renderFlushReceiptCard(state.flushResult));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载多线 WAN 物理拓扑与 Patch 749 绑定状态...'));
      return;
    }
    if (!d) return;

    const upCount = d.lines.filter((l) => l.up).length;
    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(155px, 1fr))', gap: '10px' } },
        renderStatTile('物理 WAN 端口', d.physicalWanPorts.length > 0 ? d.physicalWanPorts.join(', ') : '未检测到', '经由 zte-npu-ctl 物理发现', d.physicalWanPorts.length > 0 ? 'ok' : 'muted'),
        renderStatTile('逻辑多线 / 在线', `${d.lines.length} 路 (${upCount} UP)`, `模式: ${d.mode} · 粘滞: ${d.stickyMode}`, upCount > 0 ? 'ok' : 'neutral'),
        renderStatTile('多线 fwmark 掩码', d.fwmarkMask, 'meta mark [7:0]，零侵入 ct mark', 'info'),
        renderStatTile('回切抢占策略', d.failbackPreempt ? '自动回切' : '默认不抢占', '保护既有长连接不中断', 'neutral')
      )
    );

    root.appendChild(
      renderAlert(
        'info',
        '诚实权重与多拨隔离说明',
        '各线路权重（如 70/30）为调度权重（Scheduling Weight），并非保证的精确带宽占比；Patch 749 仅证明硬件 WAN 绑定。同物理口同 VLAN 多拨线路执行清理时必须指定精确 pppoe_sid（1..65534），防止误清兄弟拨号会话。'
      )
    );

    const lineCols = [
      {
        label: '逻辑 WAN / 协议',
        render: (r) =>
          h(
            'div',
            null,
            h('strong', { class: 'mono' }, r.logical_wan_id),
            ' ',
            h('span', { class: `badge ${r.up ? 'badge-ok' : 'badge-muted'}` }, r.up ? 'UP' : 'DOWN'),
            h('div', { class: 'mono', style: { fontSize: '11px', opacity: '0.8' } }, `${r.proto} · ${r.lower_device} · ${r.ipv4}`)
          ),
      },
      {
        label: 'ifindex / vlan_id / pppoe_sid',
        mono: true,
        render: (r) => `if=${r.ifindex} · vid=${r.vlan_id} · sid=${r.pppoe_sid}`,
      },
      {
        label: 'connection_generation',
        mono: true,
        render: (r) => `connGen #${r.connection_generation} · polGen #${r.policy_generation}`,
      },
      {
        label: 'wanid_mask / table',
        mono: true,
        render: (r) => `${r.wanid_mask} (tbl ${r.routing_table})`,
      },
      {
        label: '调度权重 / 故障切换',
        render: (r) =>
          h(
            'div',
            { class: 'mono', style: { fontSize: '12px' } },
            h('div', null, `权重 ${r.weight} · 角色 ${r.failover_role} (P${r.priority})`),
            h('div', { style: { fontSize: '11px', opacity: '0.78' } }, `探测 ${r.probe_target}: ${r.probe_rtt_ms ?? '--'} ms · 丢包 ${r.probe_loss_pct ?? '--'}%`)
          ),
      },
      {
        label: '操作',
        render: (r) =>
          h(
            'div',
            { style: { display: 'flex', flexWrap: 'wrap', gap: '5px' } },
            writeButton(
              ctx,
              {
                class: 'btn btn-sm btn-primary',
                onClick: () =>
                  triggerFlush({
                    logical_wan: r.logical_wan_id,
                    ifindex: r.ifindex,
                    vlan_id: r.vlan_id,
                    pppoe_sid: r.pppoe_sid,
                  }),
              },
              '精细 Flush'
            ),
            writeButton(ctx, { class: 'btn btn-sm', onClick: () => triggerRedial(r) }, '重拨'),
            writeButton(ctx, { class: 'btn btn-sm', onClick: () => openEditLineDrawer(r) }, '权重/切换')
          ),
      },
    ];

    root.appendChild(
      renderCard(
        '多线与多拨线路状态表（Patch 749 完整标识）',
        renderDataTable(
          lineCols,
          d.lines,
          '当前后端未上报独立逻辑多线列表（已发现物理 WAN 口: ' + (d.physicalWanPorts.join(', ') || '无') + '）；可直接使用下方三元组工具触发精细清理。'
        )
      )
    );

    // Precision Patch 749 Flush Tool
    const ff = state.flushForm;
    const flushFormEl = h(
      'form',
      {
        style: { display: 'grid', gap: '10px' },
        onSubmit: (ev) => {
          ev.preventDefault();
          return triggerFlush(ff);
        },
      },
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '8px' } },
        h(
          'label',
          { class: 'field' },
          h('span', null, '逻辑 WAN 名称'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: ff.logical_wan,
            onInput: (e) => {
              ff.logical_wan = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '物理接口 ifindex (≥1)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '1',
            disabled: replay,
            value: ff.ifindex,
            onInput: (e) => {
              ff.ifindex = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, 'VLAN ID (0=无标签, 1..4094)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '0',
            max: '4094',
            disabled: replay,
            value: ff.vlan_id,
            onInput: (e) => {
              ff.vlan_id = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, 'PPPoE SID (0=整L2, 1..65534)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '0',
            max: '65534',
            disabled: replay,
            value: ff.pppoe_sid,
            onInput: (e) => {
              ff.pppoe_sid = e.target.value;
            },
          })
        )
      ),
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' } },
        h('span', { style: { fontSize: '12px', opacity: '0.82' } }, '调用 POST /api/v2/wan/flush：仅接受确定性 (ifindex, vlan_id, pppoe_sid) 三元组，严禁传入原始硬件槽位掩码。'),
        writeButton(ctx, { type: 'submit', class: 'btn btn-primary btn-sm' }, '执行 Patch 749 精细清理')
      )
    );

    root.appendChild(renderCard('Patch 749 硬件 WAN 流表精细清理入口', flushFormEl));
  }

  await load();
  return root;
}
