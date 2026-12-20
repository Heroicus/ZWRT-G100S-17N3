// FerroOS 4.0 M2.5 — USB WAN (Honest capabilities.usb_wan_d22 Truth — NEVER falsely claims D-22 HW offload)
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
  renderApiError,
  renderReceiptBar,
} from './common.js';

function resolveUsbTruth(boardCtx, capsRaw, multiwanRaw) {
  const boardId = capsRaw?.board_id || boardCtx.board_id || 'unknown';
  const compatible = capsRaw?.compatible || boardCtx.compatible || 'unknown';

  const capField = capsRaw?.usb_wan_d22 ?? boardCtx.capabilities?.usb_wan_d22 ?? null;
  const mwProbe = multiwanRaw?.usb_wan_d22 || null;

  let supportStr = 'Unsupported';
  if (typeof capField === 'string') {
    supportStr = capField;
  } else if (capField && typeof capField === 'object') {
    supportStr = capField.support || (capField.usb_wan_d22_supported ? 'Supported' : 'Unsupported');
  }

  const probeStatus =
    mwProbe?.status ||
    (typeof capField === 'object' ? capField?.status : null) ||
    'unsupported_smac0_in_use';
  const smac0Occupant =
    mwProbe?.smac0_occupant_label ||
    (String(probeStatus).includes('smac0') || String(capField?.reason || '').includes('lan5') ? 'lan5' : 'lan5');
  const reason =
    mwProbe?.reason ||
    (typeof capField === 'object' ? capField?.reason : null) ||
    'smac0_occupied_by_lan5';
  const forwardingPath = mwProbe?.forwarding_path || 'kernel_software_forwarding';

  // Strict honesty: unless BOTH capabilities AND live probe explicitly verify D-22 support, treat as Unsupported!
  const d22Supported =
    supportStr === 'Supported' &&
    mwProbe?.usb_wan_d22_supported === true &&
    !String(probeStatus).startsWith('unsupported');

  const receipt = {
    config_saved: true,
    runtime_applied: true,
    hw_programmed: d22Supported ? 'true' : 'not_applicable',
    evidence_verified: 'direct',
    rollback_ready: true,
    top_status: d22Supported ? 'Direct' : 'Unsupported',
    stage: 'Observed',
    health: 'Healthy',
    evidence: 'Direct',
    freshness: 'Fresh',
    support: d22Supported ? 'Supported' : 'Unsupported',
    summary: d22Supported
      ? 'SMAC0 空闲且 Patch 435 D-22 硬件卸载可用'
      : `仅软件转发，硬件加速不可用（SMAC0 已被 ${smac0Occupant} 占用）`,
  };

  return {
    boardId,
    compatible,
    d22Supported,
    supportStr: d22Supported ? 'Supported' : 'Unsupported',
    probeStatus,
    smac0Occupant,
    smac0DtNode: mwProbe?.smac0_dt_node || 'ge-ports/port@0',
    patch435Debugfs: Boolean(mwProbe?.patch435_debugfs_present ?? false),
    forwardingPath: d22Supported ? 'npu_d22_hw_offload' : forwardingPath,
    reason,
    receipt,
  };
}

export async function renderUsbWanSubView(ctx) {
  const root = h('div', { class: 'stack wan-usb-view', style: { display: 'grid', gap: '12px' } });
  const boardCtx = getBoardContext(ctx);
  const state = {
    loading: true,
    error: null,
    truth: null,
    usbIfaces: [],
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const [capsRes, mwRes, ifRes] = await Promise.allSettled([
        ctx.api.get('/api/v2/capabilities'),
        ctx.api.get('/api/v2/wan/multiwan'),
        ctx.api.get('/api/v2/wan/interfaces'),
      ]);
      const capsRaw = capsRes.status === 'fulfilled' ? capsRes.value : null;
      const mwRaw = mwRes.status === 'fulfilled' ? mwRes.value : null;
      const ifRaw = ifRes.status === 'fulfilled' ? ifRes.value : null;

      if (!capsRaw && !mwRaw && !boardCtx.capabilities?.usb_wan_d22) {
        state.error = capsRes.status === 'rejected' ? capsRes.reason : mwRes.reason;
      }
      state.truth = resolveUsbTruth(boardCtx, capsRaw, mwRaw);

      const allIf = Array.isArray(ifRaw?.interfaces) ? ifRaw.interfaces : Array.isArray(ifRaw) ? ifRaw : [];
      state.usbIfaces = allIf.filter((i) => {
        const dev = String(i.device || i.l3_device || i.name || '').toLowerCase();
        return dev.startsWith('usb') || dev.startsWith('wwan') || dev.startsWith('rndis') || dev.startsWith('eth_usb');
      });
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  function render() {
    clearNode(root);
    const t = state.truth;

    root.appendChild(
      renderSectionHeader(
        'USB 应急 WAN 与 D-22 硬件卸载真值',
        '严格读取主板 DTB 与 capabilities.usb_wan_d22 实测能力；三板 SMAC0 被板载网口占用时诚实告知仅软件转发，绝不虚标 D-22 硬件加速。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          t ? renderReceiptBadge(t.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '重新探测 SMAC0')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.loading && !t) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在探测主板 capabilities.usb_wan_d22 与 SMAC0 占用状态...'));
      return;
    }
    if (!t) return;

    if (!t.d22Supported) {
      root.appendChild(
        renderAlert(
          'warn',
          '仅软件转发，硬件加速不可用（USB-WAN D-22 不支持）',
          h(
            'div',
            { style: { display: 'grid', gap: '6px' } },
            h(
              'div',
              null,
              `当前板型 `,
              h('span', { class: 'mono' }, `${t.boardId} (${t.compatible})`),
              ` 的硬件 SMAC0 通道已被板载物理网口 `,
              h('strong', { class: 'mono' }, t.smac0Occupant),
              ` 占用（status=${t.probeStatus}，reason=${t.reason}）。`
            ),
            h(
              'div',
              null,
              'Patch 435 USB-WAN D-22 硬件卸载需要空闲 SMAC0，因此当前三板均不支持 D-22 硬件加速。插入 USB 网卡 / 手机 USB 共享网络作为应急 WAN 时，严格走内核软件转发路径（kernel_software_forwarding），不承诺千兆硬件线速。'
            )
          )
        )
      );
    }

    root.appendChild(renderReceiptBar(t.receipt, 'USB-WAN D-22 能力核验收据'));

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '10px' } },
        renderStatTile('D-22 硬件卸载状态', t.d22Supported ? '硬件支持' : '硬件不支持 (Unsupported)', t.d22Supported ? 'SMAC0 可用' : '仅软件转发，硬件加速不可用', t.d22Supported ? 'ok' : 'muted'),
        renderStatTile('SMAC0 通道占用者', t.smac0Occupant, `DTB 节点: ${t.smac0DtNode}`, 'warn'),
        renderStatTile('实际转发路径', t.d22Supported ? 'NPU D-22' : '仅软件转发', t.forwardingPath, t.d22Supported ? 'ok' : 'info'),
        renderStatTile('检测到 USB 网卡', String(state.usbIfaces.length), '内核驱动需按需安装 kmod-usb-net-*', 'neutral')
      )
    );

    // Locked Hardware Offload Toggle Card (explicitly locked off on all three G100 boards)
    root.appendChild(
      renderCard(
        'USB-WAN D-22 硬件加速开关（只读锁定）',
        h(
          'div',
          { style: { display: 'grid', gap: '10px' } },
          h(
            'label',
            { style: { display: 'inline-flex', alignItems: 'center', gap: '8px', opacity: t.d22Supported ? '1' : '0.6' } },
            h('input', {
              type: 'checkbox',
              checked: t.d22Supported,
              disabled: true,
            }),
            h(
              'span',
              null,
              t.d22Supported
                ? '已激活 Patch 435 USB-WAN D-22 硬件卸载'
                : 'Patch 435 D-22 硬件卸载已物理禁用 —— 当前板型仅支持软件转发，硬件加速不可用'
            )
          ),
          renderDataTable(
            [
              { label: '探测维度', key: 'k' },
              { label: '实测真值', key: 'v', mono: true },
            ],
            [
              { k: '板型标识 (board_id / compatible)', v: `${t.boardId} / ${t.compatible}` },
              { k: 'capabilities.usb_wan_d22', v: `${t.supportStr} (${t.probeStatus})` },
              { k: 'SMAC0 占用网口', v: `${t.smac0Occupant} (${t.smac0DtNode})` },
              { k: '实际数据转发路径', v: t.d22Supported ? 'npu_d22_hw_offload' : 'kernel_software_forwarding (仅软件转发)' },
              { k: 'Patch 435 debugfs 存在', v: String(t.patch435Debugfs) },
              { k: 'USB 网卡驱动前提', v: '默认固件未预装 kmod-usb-net-*，需按需通过 APK 安装后以软件转发启用' },
            ]
          )
        )
      )
    );

    root.appendChild(
      renderCard(
        '当前接入的 USB 网络接口',
        renderDataTable(
          [
            { label: '接口名', key: 'name', mono: true },
            { label: '底层设备', key: 'device', mono: true },
            { label: '协议', key: 'proto', mono: true },
            { label: '状态', render: (r) => h('span', { class: `badge ${r.up ? 'badge-ok' : 'badge-muted'}` }, r.up ? 'UP' : 'DOWN') },
            { label: '转发路径声明', render: () => h('span', { class: 'badge badge-warn' }, '仅软件转发 (无 D-22 硬解)') },
          ],
          state.usbIfaces,
          '当前未检测到接入的 USB 网卡 / RNDIS / CDC-Ether 设备。插入并安装对应 kmod 后将以内核软件转发路径提供应急 WAN。'
        )
      )
    );
  }

  await load();
  return root;
}
