// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M9 Signed OTA & Single-UBI Anti-Brick Upgrade Panel
// Strictly surfaces FlashTopology single-UBI boundary, compat_version, Heyang 256M guard,
// and rejects *-transit.itb images on both frontend precheck and backend authority endpoint.

import {
  h,
  fmtBytes,
  renderAlert,
  renderCard,
  renderReceiptBadge,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  fallbackReceipt,
  fetchFirst,
  fieldBox,
  isReplay,
  mutBtn,
  renderApiErrorBox,
  renderKvGrid,
  renderReceiptStrip,
  setChildren,
  toast,
} from './shared.js';

function isForbiddenTransitName(name) {
  const lower = String(name || '').trim().toLowerCase();
  return lower.endsWith('-transit.itb') || lower.endsWith('.itb') || lower.includes('transit.itb');
}

export async function renderOtaPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载签名 OTA 与闪存拓扑边界状态...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/system/ota', '/api/v2/ota/status']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const boardId = data.board_id || ctx?.board?.board_id || 'unknown';
  const compatible = data.compatible || ctx?.board?.compatible || 'unknown';
  const compatVer = data.compat_version ?? 'unknown';
  const flashTopo = data.flash_topology || 'single_ubi_no_rescue';
  const autoSlotRollback = Boolean(data.supports_automatic_slot_rollback);
  const heyangGuard = Boolean(data.heyang_read_only_guard);
  const bootConfirmed = Boolean(data.boot_confirmed);
  const fitLimit = Number(data.fit_hard_limit_bytes ?? 15 * 1024 * 1024);
  const kernelPart = Number(data.kernel_partition_bytes ?? 16 * 1024 * 1024);
  const memAvail = Number(data.mem_available_bytes ?? 0);
  const rc = fallbackReceipt(data, `FlashTopology=${flashTopo}, compat_version=${compatVer}`);
  const feedbackSlot = h('div');

  const filenameIn = h('input', {
    class: 'input mono',
    placeholder: `ferroos-4.0-${boardId}-squashfs-sysupgrade.bin`,
    style: { width: '100%' },
  });
  const filePicker = h('input', { type: 'file', class: 'input', accept: '.bin,.itb' });
  const targetBoardIn = h('input', { class: 'input mono', value: compatible });
  const targetCompatIn = h('input', { class: 'input mono', value: String(compatVer) });
  const checkSlot = h('div');
  let selectedSizeBytes = 0;

  const evaluateLocalGuards = () => {
    const fname = filenameIn.value.trim();
    if (!fname) {
      setChildren(checkSlot);
      return { blocked: false };
    }
    if (isForbiddenTransitName(fname)) {
      setChildren(
        checkSlot,
        renderAlert(
          'danger',
          '已拦截非法镜像类型 [INVALID_ARTIFACT_TYPE]：严禁刷入 -transit.itb',
          'RAM 中转镜像 (*-transit.itb) 仅用于独立内存救援通道，严禁进入常规 sysupgrade OTA 升级流水线！常规升级仅允许签名 *-sysupgrade.bin。'
        )
      );
      return { blocked: true, reason: 'transit_itb' };
    }
    if (!fname.toLowerCase().endsWith('-sysupgrade.bin') && !fname.toLowerCase().endsWith('.bin')) {
      setChildren(
        checkSlot,
        renderAlert('warn', '固件命名提示', '常规签名升级包建议使用标准 *-sysupgrade.bin 命名，后端将执行完整板型与 compat_version 核验。')
      );
    } else if (selectedSizeBytes > 0 && memAvail > 0) {
      const requiredRam = selectedSizeBytes * 2 + 48 * 1024 * 1024;
      if (memAvail < requiredRam) {
        setChildren(
          checkSlot,
          renderAlert(
            'danger',
            '可用物理内存不足，已阻断升级',
            `所需安全内存 2×包体积+48 MiB = ${fmtBytes(requiredRam)}，当前 MemAvailable = ${fmtBytes(memAvail)}。请先释放 D3 扩展或空闲 PD0 5 MiB 懒池。`
          )
        );
        return { blocked: true, reason: 'ram_guard' };
      }
      setChildren(
        checkSlot,
        renderAlert('ok', '本地前置核验通过', `固件 ${fname} (${fmtBytes(selectedSizeBytes)}) 满足命名规范与内存预算（需 ${fmtBytes(requiredRam)}，当前可用 ${fmtBytes(memAvail)}）。`)
      );
    } else {
      setChildren(checkSlot);
    }
    return { blocked: false };
  };

  filePicker.addEventListener('change', () => {
    const f = filePicker.files?.[0];
    if (f) {
      filenameIn.value = f.name;
      selectedSizeBytes = f.size;
      evaluateLocalGuards();
    }
  });
  filenameIn.addEventListener('input', () => {
    selectedSizeBytes = 0;
    evaluateLocalGuards();
  });

  const submitOta = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) {
      toast(ctx, '回放模式禁止执行 OTA 升级', 'warn');
      return;
    }
    const fname = filenameIn.value.trim();
    if (!fname) {
      setChildren(feedbackSlot, renderAlert('warn', '缺少固件文件名', '请输入或选择签名 *-sysupgrade.bin 固件包。'));
      return;
    }
    const guard = evaluateLocalGuards();
    if (guard.blocked && guard.reason === 'ram_guard') return;

    if (isForbiddenTransitName(fname)) {
      toast(ctx, '已拒绝 *-transit.itb 进入常规 OTA 流水线 (INVALID_ARTIFACT_TYPE)', 'danger');
      return;
    }

    try {
      const res = await ctx.api.post('/api/v2/system/ota/apply', {
        filename: fname,
        board: targetBoardIn.value.trim() || compatible,
        compat_version: targetCompatIn.value.trim() || String(compatVer),
        size_bytes: selectedSizeBytes || undefined,
      });
      toast(ctx, '签名 OTA 预检/升级任务已受理', 'ok');
      setChildren(
        feedbackSlot,
        renderAlert(
          'ok',
          'OTA 校验通过并已受理',
          h(
            'div',
            { class: 'stack' },
            h('div', { class: 'mono' }, `board=${res.board || compatible} | compat_version=${res.compat_version || compatVer} | flash_topology=${res.flash_topology || flashTopo}`),
            res.receipt ? renderReceiptBadge(res.receipt) : null
          )
        )
      );
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, 'OTA 边界收据'),
    renderAlert(
      'info',
      `单 UBI 闪存物理边界 (${flashTopo}) · 自动双槽回滚: ${autoSlotRollback ? '支持' : '不支持 (false)'}`,
      '当前三板硬件均为单 16 MiB 内核分区 + 单 UBI 布局且无永久双槽救援分区。常规 sysupgrade 会重建 rootfs_data，FerroOS 4.0 诚实交付 L1 断电安全配置回滚 + L2 用户态自愈（不虚标硬件双槽 A/B 回滚），升级前强制绑定受保护状态迁移包。'
    ),
    heyangGuard
      ? renderAlert(
          'warn',
          '256M 禾扬闪存只读防护已激活 (Patch 191 · HYF2GQ4UTACAE)',
          '当前板型启用了禾扬 NAND 只读防误擦护栏；检测到 JEDEC 01,25 禾扬闪存时，后端将以 409 HEYANG_FLASH_READ_ONLY 拒绝刷写操作。'
        )
      : null,
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
      renderStatTile('目标板型 / compat', `${boardId}`, `compat_version: ${compatVer}`, 'info'),
      renderStatTile('闪存拓扑', flashTopo, data.layout_description || '单 UBI 无永久救援分区', 'warn'),
      renderStatTile('启动健康确认', bootConfirmed ? '已确认 (Boot Confirmed)' : '待确认 / 检查中', `阶段: ${data.phase || 'idle'}`, bootConfirmed ? 'ok' : 'warn'),
      renderStatTile('FIT 上限 / 可用内存', fmtBytes(fitLimit), `内核分区 ${fmtBytes(kernelPart)} · 可用 RAM ${fmtBytes(memAvail)}`, 'info')
    ),
    renderCard(
      '设备闪存与升级契约明细',
      renderKvGrid([
        ['Board ID', boardId, true],
        ['DTS Compatible', compatible, true],
        ['当前固件版本', data.current_version || '--', true],
        ['compat_version', String(compatVer), true],
        ['FlashTopology', flashTopo, true],
        ['硬件双槽自动回滚', autoSlotRollback ? 'true' : 'false (单 UBI 物理边界)', true],
        ['RAM 安全预算公式', 'MemAvailable ≥ 2 × image_size + 48 MiB', true],
        ['常规通道准入制品', '仅接受签名 *-sysupgrade.bin（严禁 *-transit.itb）', true],
      ])
    ),
    renderCard(
      '签名 OTA 检查与一键升级（严格拒收 -transit.itb）',
      h(
        'form',
        { onSubmit: submitOta, class: 'stack' },
        h(
          'div',
          { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: '10px' } },
          fieldBox('选择本地固件 (.bin)', filePicker),
          fieldBox('固件文件名 (*-sysupgrade.bin)', filenameIn),
          fieldBox('目标板型 compatible', targetBoardIn),
          fieldBox('目标 compat_version', targetCompatIn)
        ),
        checkSlot,
        h(
          'div',
          { class: 'row' },
          mutBtn(ctx, '执行签名 OTA 预检并升级', null, { type: 'submit', className: 'btn btn-primary btn-sm' }),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '重新检查 OTA 状态')
        )
      )
    )
  );
}
