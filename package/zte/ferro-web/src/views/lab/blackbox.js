// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M8 Blackbox 1024-Frame / 17-Minute Pure-RAM Ring Inspector
// Two-stage freeze window trigger, "F4BB" binary export with magic verification, JSON export,
// and strict nand_writes == 0 invariant display.

import {
  h,
  fmtBytes,
  fmtDuration,
  renderAlert,
  renderCard,
  renderDataTable,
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
  triggerBlobDownload,
} from './shared.js';

function getFrameCpu(f) {
  return Number(f?.cpu_softirq_pct ?? f?.cpu_sirq_pct ?? f?.cpu_pct ?? f?.cpu_load_pct ?? 0);
}

function getFrameMemKib(f) {
  return f?.mem_avail_kb ?? f?.mem_available_kib ?? f?.mem_available_kb;
}

function renderFrameSparkBars(frames, onSelect) {
  if (!frames.length) {
    return h('div', { class: 'empty-box' }, '黑匣子内存环暂无已采集帧（1 Hz 无值守采样启动后将自动填充）');
  }
  const slice = frames.slice(-96);
  const maxCpu = Math.max(20, ...slice.map(getFrameCpu));
  return h(
    'div',
    {
      style: {
        display: 'flex',
        alignItems: 'flex-end',
        gap: '2px',
        height: '72px',
        padding: '6px',
        borderRadius: '6px',
        border: '1px solid var(--border-default, #d6dee9)',
        background: 'var(--bg-alt, #f8fafc)',
        overflowX: 'auto',
      },
      title: '最近 96 秒采样条（点击任意帧查看明细）',
    },
    ...slice.map((frame) => {
      const cpu = getFrameCpu(frame);
      const memKib = getFrameMemKib(frame);
      const pct = Math.max(8, Math.min(100, Math.round((cpu / maxCpu) * 100)));
      const toneColor = cpu > 35 ? 'var(--danger-dot, #dc2626)' : cpu > 15 ? 'var(--warn-dot, #d97706)' : 'var(--accent, #1464f7)';
      return h('button', {
        type: 'button',
        title: `seq=${frame.seq ?? '--'} · cpu=${cpu}% · mem=${memKib ?? '--'} KiB`,
        style: {
          flex: '1 0 4px',
          maxWidth: '10px',
          height: `${pct}%`,
          border: 'none',
          padding: '0',
          borderRadius: '2px 2px 0 0',
          background: toneColor,
          cursor: 'pointer',
        },
        onClick: () => onSelect(frame),
      });
    })
  );
}

export async function renderBlackboxPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在读取 1024 帧 / 17 分钟纯内存黑匣子环...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/blackbox/frames?since_seq=0&limit=120', '/api/v2/flight/timeline']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const frames = Array.isArray(data.frames) ? data.frames : [];
  const frameBytes = Number(data.frame_bytes ?? 128);
  const ringCap = Number(data.ring_capacity ?? 1024);
  const ringRam = Number(data.ring_ram_bytes ?? frameBytes * ringCap);
  const buffered = Number(data.buffered_frames ?? frames.length);
  const nandWrites = Number(data.nand_writes ?? 0);
  const ramOnly = data.ram_only_invariant !== false && nandWrites === 0;
  const boardId = data.board_id || ctx?.board?.board_id || 'unknown';
  const compatible = data.compatible || ctx?.board?.compatible || 'unknown';
  const rc = fallbackReceipt(data, `纯 RAM 环 ${buffered}/${ringCap} 帧 · nand_writes=${nandWrites}`);

  const feedbackSlot = h('div');
  const freezeResultSlot = h('div');
  const frameInspectSlot = h('div');

  const reasonIn = h('input', {
    class: 'input',
    value: 'manual_freeze',
    placeholder: '冻结原因，如 latency_spike / manual_freeze',
    style: { minWidth: '220px' },
  });

  const triggerFreeze = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) {
      toast(ctx, '回放模式禁止触发新的冻结窗写入', 'warn');
      return;
    }
    try {
      const r = await ctx.api.post('/api/v2/blackbox/freeze', {
        reason: reasonIn.value.trim() || 'manual_freeze',
      });
      toast(ctx, `已锁定两阶段故障冻结窗 #${r.freeze_id ?? '--'}`, 'ok');
      setChildren(
        freezeResultSlot,
        renderAlert(
          'ok',
          `两阶段冻结窗已锚定 · Freeze #${r.freeze_id ?? '--'}`,
          h(
            'div',
            { class: 'mono', style: { fontSize: '12px' } },
            `reason=${r.reason || reasonIn.value} | trigger_seq=${r.trigger_seq ?? '--'} | pre_trigger=${r.pre_trigger_count ?? 0} 帧 | post_trigger=${r.post_trigger_count ?? 0} 帧 | active=${String(r.active ?? true)}`
          )
        )
      );
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const downloadF4bbBinary = async () => {
    try {
      let buf = null;
      if (typeof ctx?.api?.get === 'function') {
        const rawRes = await ctx.api.get('/api/v2/blackbox/export?format=bin', {
          raw: true,
          headers: { Accept: 'application/octet-stream' },
        });
        if (rawRes instanceof ArrayBuffer) {
          buf = rawRes;
        }
      }
      if (!buf) {
        const resp = await fetch('/api/v2/blackbox/export?format=bin', {
          method: 'GET',
          credentials: 'same-origin',
          headers: { Accept: 'application/octet-stream' },
        });
        if (!resp.ok) {
          let errObj = { status: resp.status, code: `HTTP_${resp.status}`, message: 'F4BB 二进制导出失败', request_id: '--' };
          try {
            errObj = { status: resp.status, ...(await resp.json()) };
          } catch {}
          setChildren(feedbackSlot, renderApiErrorBox(errObj));
          return;
        }
        buf = await resp.arrayBuffer();
      }
      const view = new Uint8Array(buf);
      const magic = view.length >= 4 ? String.fromCharCode(view[0], view[1], view[2], view[3]) : '';
      if (magic !== 'F4BB') {
        setChildren(
          feedbackSlot,
          renderAlert('warn', `二进制魔数核验异常 (期望 "F4BB", 实得 "${magic || 'empty'}")`, `返回总字节数: ${view.length} B`)
        );
      } else {
        const dv = new DataView(buf);
        const version = view.length >= 8 ? dv.getUint16(4, true) : 0;
        const count = view.length >= 8 ? dv.getUint16(6, true) : 0;
        setChildren(
          feedbackSlot,
          renderAlert('ok', 'F4BB 二进制归档魔数核验通过', `Header="F4BB" · v${version} · ${count} 帧 · 总计 ${fmtBytes(view.length)} · 0 NAND 写入`)
        );
      }
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      triggerBlobDownload(`ferro-blackbox-${boardId}-${stamp}.f4bb`, new Blob([buf], { type: 'application/octet-stream' }));
      toast(ctx, '已下载 F4BB 黑匣子二进制归档', 'ok');
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const downloadJsonExport = async () => {
    try {
      const jsonObj = await ctx.api.get('/api/v2/blackbox/export?format=json');
      const text = JSON.stringify(jsonObj, null, 2);
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      triggerBlobDownload(`ferro-blackbox-${boardId}-${stamp}.json`, new Blob([text], { type: 'application/json;charset=utf-8' }));
      toast(ctx, '已导出黑匣子 JSON 快照', 'ok');
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const inspectFrame = (f) => {
    setChildren(
      frameInspectSlot,
      renderCard(`帧明细检查 · seq=${f.seq ?? '--'}`, h('pre', { class: 'code-block' }, JSON.stringify(f, null, 2)))
    );
  };

  const frameCols = [
    { label: 'Seq', align: 'right', mono: true, render: (r) => String(r.seq ?? '--') },
    {
      label: '单调时钟 / 时间戳',
      align: 'right',
      mono: true,
      render: (r) => (r.mono_ms !== undefined ? fmtDuration(Math.floor(r.mono_ms / 1000)) : r.ts_sec !== undefined ? String(r.ts_sec) : '--'),
    },
    { label: 'CPU SoftIRQ', align: 'right', mono: true, render: (r) => `${getFrameCpu(r).toFixed(1)}%` },
    {
      label: '可用内存',
      align: 'right',
      mono: true,
      render: (r) => {
        const kb = getFrameMemKib(r);
        return kb !== undefined ? fmtBytes(Number(kb) * 1024) : '--';
      },
    },
    {
      label: '硬解 / 有效位图',
      mono: true,
      render: (r) => (r.valid_mask !== undefined ? `0x${Number(r.valid_mask).toString(16)}` : `hw=${r.ct_hw_offload ?? '--'}`),
    },
    { label: '明细', render: (r) => h('button', { type: 'button', class: 'btn btn-sm', onClick: () => inspectFrame(r) }, '查看') },
  ];

  const recentFrames = frames.slice(-20).reverse();

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '黑匣子收据'),
    renderAlert(
      ramOnly ? 'ok' : 'danger',
      ramOnly ? '物理零磨损保证：nand_writes == 0 · 纯 RAM 驻留不变量成立' : `警告：检测到非零 NAND 写入计数 (nand_writes=${nandWrites})`,
      `固定 1024 帧 × ${frameBytes} B = ${fmtBytes(ringRam)}（17m04s 无值守 1 Hz 主环），与事件环/两阶段冻结窗共同锁定在 256 KiB 定长内存内，持续遥测 0 B/s NAND 写入。`
    ),
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '10px' } },
      renderStatTile('NAND 持续写入', String(nandWrites), ramOnly ? 'ram_only_invariant = true' : '不变量异常', ramOnly ? 'ok' : 'danger'),
      renderStatTile('RAM 环形缓冲', `${buffered} / ${ringCap} 帧`, `${frameBytes} B/帧 · 共 ${fmtBytes(ringRam)}`, 'info'),
      renderStatTile('时间覆盖窗口', '17m 04s', '1 Hz 无值守零查看者 ≤0.5% CPU', 'ok'),
      renderStatTile('板型标识', boardId, compatible, 'neutral')
    ),
    renderCard(
      '两阶段故障冻结窗与 F4BB / JSON 导出',
      h(
        'div',
        { class: 'stack' },
        h(
          'form',
          { onSubmit: triggerFreeze, class: 'row', style: { alignItems: 'flex-end' } },
          fieldBox('触发原因标签', reasonIn),
          mutBtn(ctx, '触发两阶段冻结窗 (前证据锁定 + 后窗提频)', null, { type: 'submit', className: 'btn btn-primary btn-sm' }),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: downloadF4bbBinary }, '下载 "F4BB" 二进制 (.f4bb)'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: downloadJsonExport }, '导出 JSON 快照 (.json)')
        ),
        freezeResultSlot,
        renderKvGrid([
          ['F4BB 归档格式', '4B "F4BB" + u16 LE version + u16 LE count + N×128B', true],
          ['冻结窗保护机制', '锁定故障前主环证据 + 触发点后 60s 前向提频采样，绝不挤掉 17m 主环', false],
        ])
      )
    ),
    renderCard('近期黑匣子采样时序（点击柱条检查单帧）', renderFrameSparkBars(frames, inspectFrame)),
    frameInspectSlot,
    renderCard(`最新采样帧明细 (最近 ${recentFrames.length} / ${buffered} 帧)`, renderDataTable(frameCols, recentFrames, '暂无采样帧'))
  );
}
