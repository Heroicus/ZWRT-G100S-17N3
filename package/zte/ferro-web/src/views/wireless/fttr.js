// FerroOS 4.0 M5.5 — FTTR Mini-OLT Downstream Optical Port, Single OLT Owner & 3-Board Hardware Truth
// Strictly differentiates boards:
//   - g100p-17n6: Read-only "硬件不支持 FTTR" state + laser-on button physically disabled
//   - g100s-17n3 & g100p-17n3-256m: Honestly labels PC 11316 VID 0 TX microcode boundary & Experimental tier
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
  clearNode,
  getBoardContext,
  isReplay,
  notify,
  openConfirmModal,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const NINE_STAGES = [
  '1:Disabled',
  '2:Standby',
  '3:OpticalReady',
  '4:LaserArmed',
  '5:Ranging',
  '6:OmciSync',
  '7:GemProgrammed',
  '8:DataPathActive',
  '9:VerifiedOnline',
];

const SCENARIO_LABELS = {
  untagged_unicast_uni56: '无标签单播 UNI56 双向数据面',
  vlan_transparent_passthrough: 'VLAN 透明透传',
  single_vlan_service: '单 VLAN 业务',
  multi_vlan_service: '多 VLAN 业务',
  same_mac_multi_vlan_gem_isolation: '同 MAC 跨多 VLAN/GEM 硬件隔离',
  multi_onu_concurrent: '多从猫并发带载吞吐',
  downstream_client_isolation: '下联客户端二层隔离',
  broadcast_multicast_unknown_unicast: '广播 / 组播 / 未知单播',
  fiber_flap_gem_recovery: '断纤重连 GEM 重绑与 FDB 失效',
};

const SCENARIO_STATUS_BADGE = {
  experimental: { label: 'Experimental (离线/基础验证)', tone: 'warn' },
  config_only_hw_unverified: { label: '仅配置态，硬件未核验', tone: 'warn' },
  pending_hardware_validation: { label: '待实机硬件验收', tone: 'muted' },
  unsupported_vid0_limitation: { label: '不支持（VID 0 微码硬限制）', tone: 'danger' },
  software_and_hw_split_verification: { label: '软硬件分项核验', tone: 'info' },
  unsupported: { label: '硬件不支持', tone: 'muted' },
};

function normalizeFttr(raw, boardCtx) {
  const caps = raw?.capabilities || boardCtx.capabilities?.fttr_uni56?.matrix || {};
  const ownership = raw?.ownership || boardCtx.capabilities?.fttr_uni56?.olt_ownership || {};
  const boardId = caps.board_id || boardCtx.board_id || 'unknown';
  const compatible = boardCtx.compatible || 'unknown';

  const is17n6 =
    boardId === 'g100p-17n6' ||
    compatible.includes('g100p-17n6') ||
    caps.support_tier === 'unsupported' ||
    caps.supported === false ||
    boardCtx.capabilities?.fttr_uni56 === 'Unsupported' ||
    boardCtx.capabilities?.fttr_uni56?.support === 'Unsupported';

  const is17n3 = !is17n6 && (boardId.includes('17n3') || caps.support_tier === 'experimental_uni56' || caps.uni56_datapath_supported === true);

  const receipt = raw?.receipt || {
    config_saved: true,
    runtime_applied: !is17n6,
    hw_programmed: is17n6 ? 'not_applicable' : 'unknown',
    evidence_verified: 'direct',
    rollback_ready: true,
    top_status: is17n6 ? 'Unsupported' : ownership.has_conflict ? 'Failed' : 'Experimental',
    stage: is17n6 ? 'Requested' : 'Observed',
    health: is17n6 ? 'Disabled' : ownership.has_conflict ? 'Failed' : 'Healthy',
    evidence: 'Direct',
    freshness: 'Fresh',
    support: is17n6 ? 'Unsupported' : 'Experimental',
    summary: is17n6
      ? 'g100p-17n6 硬件不支持 FTTR（DTS 已定义 G100_NO_FTTR）'
      : '17N3 UNI56 实验性数据面（PC 11316 固定 VID 0 查表，vlan_aware_tx=false）',
  };

  return {
    boardId,
    compatible,
    is17n6,
    is17n3,
    supported: !is17n6 && Boolean(caps.supported ?? is17n3),
    support_tier: is17n6 ? 'unsupported' : caps.support_tier || 'experimental_uni56',
    vlan_aware_tx: Boolean(caps.vlan_aware_tx ?? false),
    tx_microcode_vid_fixed_zero: Boolean(caps.tx_microcode_vid_fixed_zero ?? is17n3),
    tx_microcode_pc: caps.tx_microcode_pc ?? (is17n3 ? 11316 : null),
    fdb_capacity: caps.fdb_capacity ?? (is17n3 ? 512 : 0),
    fdb_aging_secs: caps.fdb_aging_secs ?? (is17n3 ? 300 : 0),
    optical_i2c_bus: caps.optical_i2c_bus ?? (is17n3 ? 1 : null),
    companion_chip: caps.companion_chip || (is17n3 ? 'ZX279201' : '--'),
    user_facing_note:
      caps.user_facing_note ||
      (is17n6
        ? '当前板型的下行 FTTR 与相关控制路径尚未启用，当前固件不支持该能力。'
        : '支持 UNI56 双向数据面（实验性，Patch 739/757）；底层 TX 微码 PC 11316 固定使用 VID 0 查表（vlan_aware_tx=false），多 VLAN/同 MAC 跨 GEM 硬件隔离不作承诺。'),
    scenarios: caps.scenarios || {},
    ownership: {
      active_owner: ownership.active_owner || null,
      holder_pid: ownership.holder_pid ?? null,
      holder_alive: Boolean(ownership.holder_alive ?? false),
      peripheral_device: ownership.peripheral_device || '/dev/peripheral',
      enabled_in_uci: Array.isArray(ownership.enabled_in_uci) ? ownership.enabled_in_uci : [],
      legacy_locks_present: Array.isArray(ownership.legacy_locks_present) ? ownership.legacy_locks_present : [],
      has_conflict: Boolean(ownership.has_conflict ?? false),
      optical_safety_decoupled_from_web: Boolean(ownership.optical_safety_decoupled_from_web ?? true),
    },
    laser_armed: Boolean(raw?.laser_armed ?? raw?.laser_enabled ?? false),
    optical_ddm: raw?.ddm || raw?.optical || null,
    onus: Array.isArray(raw?.onus) ? raw.onus : [],
    receipt,
  };
}

export async function renderFttrSubView(ctx) {
  const root = h('div', { class: 'stack wireless-fttr-view', style: { display: 'grid', gap: '12px' } });
  const boardCtx = getBoardContext(ctx);
  const state = {
    loading: true,
    error: null,
    data: null,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/wireless/fttr');
      state.data = normalizeFttr(raw, boardCtx);
    } catch (err) {
      state.error = err;
      // Still construct honest board-level truth if boardCtx already identifies 17N6
      if (boardCtx.board_id === 'g100p-17n6' || boardCtx.compatible.includes('g100p-17n6')) {
        state.data = normalizeFttr({}, boardCtx);
      }
    } finally {
      state.loading = false;
      render();
    }
  }

  async function callLaserApi(action, emergency = false) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止控制下行光口激光器', 'warn');
      return;
    }
    if (state.data?.is17n6 || !state.data?.supported) {
      notify(ctx, '当前板型硬件不支持 FTTR，严禁执行开光操作', 'danger');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/wireless/fttr/laser', { action, emergency });
      state.lastReceipt = res?.receipt || null;
      notify(ctx, action === 'enable' ? '下行 1490nm 激光开启指令已受理' : '已下发紧急关光指令', action === 'enable' ? 'ok' : 'warn');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `光口操作失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function openLaserEnableConfirm(d) {
    if (isReplay(ctx) || d.is17n6 || !d.supported || d.ownership.has_conflict) return;
    let checked = false;
    const body = h(
      'div',
      { style: { display: 'grid', gap: '10px' } },
      h(
        'p',
        { style: { margin: '0', fontWeight: '600', color: 'var(--rc-deg-ink, #9a4e08)' } },
        '激光安全双步确认（UX3326S 下行 1490nm 激光发射器 · I2C-1 0x60）'
      ),
      h(
        'div',
        { class: 'mono', style: { fontSize: '12px', padding: '8px', borderRadius: '6px', background: 'var(--bg-surface-alt, #f8fafc)' } },
        `板型: ${d.boardId} · 伴生芯片: ${d.companion_chip} · 独占控制栈: ${d.ownership.active_owner || 'zwrt-olt (待按需拉起)'}`
      ),
      h(
        'div',
        { style: { fontSize: '12.5px' } },
        '警告：1490nm 下行激光对人眼视网膜存在不可逆伤害风险；同时 ZX279201 伴生芯片与 2.5G LAN1 (UNI57) 共享故障域。'
      ),
      h(
        'label',
        { style: { display: 'inline-flex', alignItems: 'center', gap: '8px', fontSize: '13px', fontWeight: '600' } },
        h('input', {
          type: 'checkbox',
          onChange: (e) => {
            checked = e.target.checked;
          },
        }),
        '我已确认光纤尾纤插接完毕，且切勿直视下行光口'
      )
    );
    openConfirmModal(ctx, {
      title: '确认开启 FTTR 下行激光发射器',
      body,
      actions: [
        { label: '取消' },
        {
          label: '安全校验并开启激光',
          danger: true,
          onClick: () => {
            if (!checked) {
              notify(ctx, '请先勾选激光安全确认项', 'warn');
              return false;
            }
            callLaserApi('enable', false);
          },
        },
      ],
    });
  }

  function render() {
    clearNode(root);
    const d = state.data;

    root.appendChild(
      renderSectionHeader(
        'FTTR Mini-OLT 下联光口与单一 OLT 控制栈',
        '严格按三板硬件实证渲染能力边界：17N6 呈现只读“硬件不支持 FTTR”态并禁用开光；17N3 诚实标注 PC 11316 VID 0 底层边界与单 OLT 互斥栈。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新实态')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, 'FTTR 光口操作 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在探测主板 FTTR DTB 能力矩阵与单一 OLT 控制器锁状态...'));
      return;
    }
    if (!d) return;

    // Board-Specific Truth Branch 1: g100p-17n6 (READ-ONLY UNSUPPORTED)
    if (d.is17n6 || !d.supported) {
      root.appendChild(
        renderAlert(
          'muted',
          `硬件不支持 FTTR（只读态 · ${d.boardId}）`,
          h(
            'div',
            { style: { display: 'grid', gap: '6px' } },
            h('div', null, d.user_facing_note),
            h(
              'div',
              { class: 'mono', style: { fontSize: '12px', opacity: '0.88' } },
              `board_id=${d.boardId} · compatible=${d.compatible} · support_tier=unsupported · G100_NO_FTTR · 所有开光与下联 OLT 写操作已物理禁用。`
            )
          )
        )
      );
      root.appendChild(renderReceiptBar(d.receipt, 'FTTR 板型硬件支持收据'));
      root.appendChild(
        renderCard(
          '下行光口控制（当前板型硬件不支持，只读锁定）',
          h(
            'div',
            { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' } },
            h('span', { class: 'badge badge-muted' }, '硬件不支持 FTTR · 开光按钮已禁用'),
            h(
              'div',
              { style: { display: 'flex', gap: '8px' } },
              writeButton(ctx, { class: 'btn btn-sm', disabled: true, title: '当前板型硬件不支持 FTTR' }, '开启下行激光（硬件不支持）'),
              writeButton(ctx, { class: 'btn btn-sm', disabled: true, title: '当前板型硬件不支持 FTTR' }, '紧急关光（不可用）')
            )
          )
        )
      );
      return;
    }

    // Board-Specific Truth Branch 2: g100s-17n3 & g100p-17n3-256m (EXPERIMENTAL + HONEST VID 0 BOUNDARY)
    root.appendChild(
      renderAlert(
        'warn',
        `17N3 底层硬件边界：TX 微码固定 VID 0 查表（实验性 Experimental · ${d.boardId}）`,
        h(
          'div',
          { style: { display: 'grid', gap: '4px' } },
          h('div', null, d.user_facing_note),
          h(
            'div',
            { class: 'mono', style: { fontSize: '12px' } },
            `TX 微码 PC ${d.tx_microcode_pc ?? 11316} 固定使用 VID 0 (SDT 0x0c) · vlan_aware_tx=${String(d.vlan_aware_tx)} · FDB=${d.fdb_capacity} 表项 / ${d.fdb_aging_secs}s 老化 · 伴生共故障域: ${d.companion_chip} (2.5G LAN1 UNI57 + FTTR UNI56)`
          )
        )
      )
    );

    if (d.ownership.has_conflict) {
      root.appendChild(
        renderAlert(
          'danger',
          '检测到 OLT 控制栈并发冲突（OLT_OWNER_CONFLICT）',
          `互斥栈 [zwrt-olt / zte-fttrd / zte-miniolt] 禁止同时持有 ${d.ownership.peripheral_device}。当前 UCI 已启用: ${d.ownership.enabled_in_uci.join(', ') || '无'} · 遗留锁: ${d.ownership.legacy_locks_present.join(', ') || '无'}。解决冲突前已物理锁定开光按钮。`
        )
      );
    }

    root.appendChild(renderReceiptBar(d.receipt, 'FTTR 能力与光安全收据'));

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '10px' } },
        renderStatTile('UNI56 支持级别', 'Experimental', `PC ${d.tx_microcode_pc ?? 11316} · VID 0 查表`, 'warn'),
        renderStatTile('单一 OLT 控制栈', d.ownership.active_owner || '空闲 (未持锁)', `推荐 4.0 栈: zwrt-olt · PID ${d.ownership.holder_pid ?? '--'}`, d.ownership.has_conflict ? 'danger' : 'info'),
        renderStatTile('下行激光器 (UX3326S)', d.laser_armed ? '已武装 / 开光' : '待机安全锁定', `I2C-${d.optical_i2c_bus ?? 1} · 物理安全独立于 Web`, d.laser_armed ? 'warn' : 'muted'),
        renderStatTile('下联从光猫 (ONU)', String(d.onus.length), '严格走 9 级生命周期（禁把 fttr0 UP 报在线）', 'neutral')
      )
    );

    // Downstream Optical Port + Single OLT Stack Control Card
    const laserDisableReason = d.ownership.has_conflict ? '存在 OLT 控制栈冲突，禁止开光' : undefined;
    root.appendChild(
      renderCard(
        '下联光口控制与单一 OLT 控制栈审计',
        h(
          'div',
          { style: { display: 'grid', gap: '10px' } },
          h(
            'div',
            { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' } },
            h(
              'div',
              { class: 'mono', style: { fontSize: '12px' } },
              `互斥设备: ${d.ownership.peripheral_device} · UCI 启用栈: ${d.ownership.enabled_in_uci.join(', ') || '无'} · 遗留锁: ${d.ownership.legacy_locks_present.join(', ') || '无'} · 激光安全解耦 Web: ${String(d.ownership.optical_safety_decoupled_from_web)}`
            ),
            h(
              'div',
              { style: { display: 'flex', gap: '8px', flexWrap: 'wrap' } },
              writeButton(
                ctx,
                {
                  class: 'btn btn-sm btn-primary',
                  disabled: d.ownership.has_conflict,
                  title: laserDisableReason,
                  onClick: () => openLaserEnableConfirm(d),
                },
                '安全校验并开启激光（双步确认）'
              ),
              writeButton(
                ctx,
                {
                  class: 'btn btn-sm btn-danger',
                  onClick: () => callLaserApi('disable', true),
                },
                '一键紧急关光'
              )
            )
          ),
          h(
            'div',
            { style: { fontSize: '12px', opacity: '0.84' } },
            '⚠ 共故障域说明：ZX279201 同时承载 2.5G LAN1 (UNI57) 与 FTTR Mini-OLT (UNI56)，重置或重载伴生芯片将短时影响 LAN1 有线连接。'
          )
        )
      )
    );

    // 9-Stage ONU Lifecycle & Sub-ONU List
    const onuCols = [
      { label: 'ONU ID / 别名', render: (o) => `${o.onu_id ?? '--'} · ${o.alias || o.sn || '--'}` },
      { label: '9 级生命周期阶段', mono: true, render: (o) => h('span', { class: `badge ${String(o.stage || '').startsWith('9:') ? 'badge-warn' : 'badge-info'}` }, o.stage || '1:Disabled') },
      { label: '从猫 Rx / OLT 突发 Rx', mono: true, render: (o) => `${o.onu_rx_dbm ?? '--'} / ${o.olt_rx_dbm ?? '--'} dBm` },
      { label: 'GEM Port', key: 'gemport', mono: true },
      { label: 'UNI56 硬解状态', render: () => h('span', { class: 'badge badge-warn' }, '▲ Experimental (VID 0)') },
    ];

    root.appendChild(
      renderCard(
        '下联从光猫 9 级生命周期表（严禁把 fttr0 UP 冒充从猫在线）',
        h(
          'div',
          { style: { display: 'grid', gap: '8px' } },
          h(
            'div',
            { style: { display: 'flex', flexWrap: 'wrap', gap: '5px', fontSize: '11px' } },
            ...NINE_STAGES.map((st) => h('span', { class: 'badge badge-muted mono' }, st))
          ),
          renderDataTable(onuCols, d.onus, '当前无已注册下联 FTTR 从光猫（待开启激光并完成测距 / OMCI / GEM 绑定后逐级推进）')
        )
      )
    );

    // 9-Scenario Hardware Verification Matrix
    const scenarioRows = Object.entries(SCENARIO_LABELS).map(([k, label]) => ({
      key: k,
      label,
      status: d.scenarios[k] || 'pending_hardware_validation',
    }));

    root.appendChild(
      renderCard(
        '17N3 FTTR 9 项场景验证矩阵（诚实标注 VID 0 硬件边界）',
        renderDataTable(
          [
            { label: '数据面场景', key: 'label' },
            { label: '场景代码', key: 'key', mono: true },
            {
              label: '实证成熟度',
              render: (r) => {
                const m = SCENARIO_STATUS_BADGE[r.status] || { label: r.status, tone: 'muted' };
                return h('span', { class: `badge badge-${m.tone}` }, m.label);
              },
            },
          ],
          scenarioRows
        )
      )
    );
  }

  await load();
  return root;
}
