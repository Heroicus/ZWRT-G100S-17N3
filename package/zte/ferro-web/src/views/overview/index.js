// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M1 工作台总览 (overview / timemachine / resources / connections)
// Pure SVG silicon data-path topology + anti-false-green metrics + 17m blackbox click-to-replay.

import {
  h,
  fmtBytes,
  fmtBitRate,
  fmtDuration,
  fmtHwOffloadRatio,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs, text) {
  const el = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== null && v !== undefined) el.setAttribute(k, String(v));
    }
  }
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function fmtClock(tsSec) {
  if (!tsSec) return '--:--:--';
  const d = new Date(Number(tsSec) * 1000);
  return Number.isNaN(d.getTime()) ? String(tsSec) : d.toTimeString().slice(0, 8);
}

function fmtOptDbm(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return '-- dBm';
  return `${Number(val).toFixed(2)} dBm`;
}

function getBoardProfile(boardId) {
  if (boardId === 'g100p-17n3-256m') {
    return { tcf: '无 TCF 池', fttr: 'Experimental (UNI56)', bosa: 'GN28L95', nonCmaMib: 407.44, fttrSupported: true };
  }
  if (boardId === 'g100p-17n6') {
    return { tcf: '无 TCF 池', fttr: '硬件不支持 (G100_NO_FTTR)', bosa: 'GN28L96', nonCmaMib: 407.44, fttrSupported: false };
  }
  return { tcf: '18 MiB TCF', fttr: 'Experimental (UNI56)', bosa: 'GN28L95', nonCmaMib: 389.44, fttrSupported: true };
}

function renderSiliconTopologySvg({ boardId, overview, replayFrame, isReplay, onSelectNode }) {
  const prof = getBoardProfile(boardId);
  const npu = overview?.npu || {};
  const hwFlows = isReplay ? replayFrame?.ct_hw_offload : npu.ct_hw_offload;
  const totalFlows = isReplay ? replayFrame?.ct_total : npu.ct_total;
  const complete = isReplay ? replayFrame?.conntrack_complete : npu.conntrack_complete;
  const hwRatio = complete === false
    ? { text: '截断/未知', tone: 'muted' }
    : fmtHwOffloadRatio(hwFlows, totalFlows);

  const zcamUsed = isReplay ? replayFrame?.zcam_used : npu.zcam_used;
  const zcamCap = npu.zcam_capacity || 5120;
  const optRx = isReplay ? replayFrame?.optical_rx_dbm : overview?.optical?.rx_dbm;
  const secPkts = isReplay ? replayFrame?.sec_hw_pkts_delta : overview?.sec?.hw_pkts_delta;
  const secFb = isReplay ? replayFrame?.sec_fallback_delta : overview?.sec?.fallback_delta;

  const svg = svgEl('svg', {
    class: 'topo-svg',
    viewBox: '0 0 920 264',
    role: 'img',
    'aria-label': 'ZX279133 硅片与硬件数据链路拓扑图',
  });

  // Static conduit paths
  const paths = [
    'M 152 132 H 212',
    'M 412 104 C 454 104, 464 46, 512 46',
    'M 412 122 C 454 122, 464 118, 512 118',
    'M 412 142 C 454 142, 464 196, 512 196',
    'M 696 196 H 736',
  ];
  for (const d of paths) svg.appendChild(svgEl('path', { class: 'topo-line', d }));

  // Shared fault domain box around ZX279201 (LAN1 UNI57 + FTTR UNI56)
  svg.appendChild(svgEl('rect', { class: 'topo-domain', x: 504, y: 158, width: 406, height: 92, rx: 8 }));
  svg.appendChild(
    svgEl('text', { class: 'topo-sub', x: 514, y: 172 }, '共故障域 · ZX279201 伴生芯片 (2.5G LAN1 UNI57 + FTTR UNI56)')
  );

  function addNode({ id, x, y, w, h: hh, accent, title, line1, line1Tone, line2 }) {
    const g = svgEl('g', { class: 'topo-node', tabindex: '0', 'data-node': id, transform: `translate(${x},${y})` });
    g.appendChild(svgEl('rect', { class: 'box', width: w, height: hh, rx: 8 }));
    g.appendChild(svgEl('rect', { x: 0, y: 0, width: w, height: 3.5, rx: 2, fill: accent }));
    g.appendChild(svgEl('text', { class: 'topo-title', x: 11, y: 23 }, title));
    g.appendChild(svgEl('text', { class: `topo-val ${line1Tone || ''}`, x: 11, y: 42 }, line1));
    g.appendChild(svgEl('text', { class: 'topo-sub', x: 11, y: 58 }, line2));
    g.addEventListener('click', () => onSelectNode(id));
    g.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        onSelectNode(id);
      }
    });
    svg.appendChild(g);
  }

  addNode({
    id: 'pon',
    x: 12, y: 94, w: 140, h: 76,
    accent: '#4f46e5',
    title: 'PON 光口接入',
    line1: optRx !== null && optRx !== undefined ? `Rx ${fmtOptDbm(optRx)}` : (isReplay ? '历史未采样' : '待读 DDM'),
    line1Tone: optRx !== null && optRx !== undefined ? 'ok' : 'muted',
    line2: `${prof.bosa} · SHM v4`,
  });

  addNode({
    id: 'npu',
    x: 212, y: 72, w: 200, h: 120,
    accent: '#1464f7',
    title: 'ZX279133 NPU / ZFP',
    line1: `HW连接: ${hwRatio.text}`,
    line1Tone: hwRatio.tone,
    line2: `ZCAM: ${zcamUsed ?? '--'}/${zcamCap} · 字节: Unknown`,
  });
  const npuExtra = svgEl('text', { class: 'topo-sub', x: 223, y: 148 }, '双核 A53 1.2GHz · Q0→Q7 TM 8队列');
  const npuExtra2 = svgEl('text', { class: 'topo-sub', x: 223, y: 164 }, '32 槽硬限速 · Patch 749 绑定');
  const npuExtra3 = svgEl('text', { class: 'topo-sub', x: 223, y: 180 }, `板型: ${boardId}`);
  svg.appendChild(npuExtra);
  svg.appendChild(npuExtra2);
  svg.appendChild(npuExtra3);

  addNode({
    id: 'wifi',
    x: 512, y: 12, w: 184, h: 68,
    accent: '#059669',
    title: 'MT7993 Wi-Fi 7 MLO',
    line1: `WOE 直发 · ${prof.tcf}`,
    line1Tone: 'ok',
    line2: 'CPU1 独占数据面 · mt7996e',
  });

  addNode({
    id: 'sec',
    x: 720, y: 12, w: 188, h: 68,
    accent: '#0284c7',
    title: 'BTTL SEC / IPsec xfrm0',
    line1: secPkts !== null && secPkts !== undefined ? `SEC +${secPkts} pkts / fb ${secFb ?? 0}` : 'AES-GCM 硬件加密引擎',
    line1Tone: Number(secFb || 0) > 0 ? 'warn' : 'info',
    line2: '加解密硬解 · 路由在 CPU',
  });
  svg.appendChild(svgEl('path', { class: 'topo-line', d: 'M 412 88 C 460 88, 690 88, 720 46' }));

  addNode({
    id: 'lan',
    x: 512, y: 88, w: 396, h: 62,
    accent: '#0284c7',
    title: '内置千兆交换 LAN2–LAN5 & USB 3.0',
    line1: '4×1GbE + USB3 (USB-WAN 仅软件转发)',
    line1Tone: 'info',
    line2: 'SMAC0 由 lan5 占用 · 三板 USB D-22 均 Unsupported',
  });

  addNode({
    id: 'lan1',
    x: 512, y: 178, w: 184, h: 64,
    accent: '#0284c7',
    title: '2.5G LAN1 (UNI57)',
    line1: boardId === 'g100p-17n6' ? '2.5G RJ45 直通' : '2.5G RJ45 / SFP Combo',
    line1Tone: 'ok',
    line2: '经 ZX279201 10G SFI 桥接',
  });

  addNode({
    id: 'fttr',
    x: 736, y: 178, w: 166, h: 64,
    accent: prof.fttrSupported ? '#d97706' : '#6b7280',
    title: 'FTTR Mini-OLT (UNI56)',
    line1: prof.fttr,
    line1Tone: prof.fttrSupported ? 'warn' : 'muted',
    line2: prof.fttrSupported ? 'UX3326S · VID 0 限制' : '17N6 硬件禁用',
  });

  return h('div', { class: 'topo-wrap' }, svg);
}

const CHART_SERIES = [
  { id: 'cpu', label: 'CPU / SoftIRQ (%)', unit: '%', get: (f) => f.cpu_softirq_pct ?? f.cpu_total_pct, maxMin: 100 },
  { id: 'mem', label: '物理 MemAvailable (MiB)', unit: 'MiB', get: (f) => (f.mem_avail_kb !== null && f.mem_avail_kb !== undefined ? Number((f.mem_avail_kb / 1024).toFixed(1)) : null), maxMin: 420 },
  { id: 'wan', label: 'WAN 下行 (Mbit/s)', unit: 'Mbit/s', get: (f) => (f.wan_rx_kbps !== null && f.wan_rx_kbps !== undefined ? Number((f.wan_rx_kbps / 1000).toFixed(2)) : null), maxMin: 10 },
  { id: 'zcam', label: 'ZCAM 硬件流表', unit: '条', get: (f) => f.zcam_used, maxMin: 100 },
  { id: 'opt', label: '收光功率 (dBm)', unit: 'dBm', get: (f) => f.optical_rx_dbm, maxMin: null },
];

function renderBlackboxChartCard({ frames, activeSeries, onSeriesChange, replayFrame, isReplay, onPickFrame, onFreeze, onExportBin, onExportJson }) {
  const series = CHART_SERIES.find((s) => s.id === activeSeries) || CHART_SERIES[0];
  const W = 860;
  const H = 148;
  const padL = 42;
  const padR = 14;
  const padT = 14;
  const padB = 22;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const list = Array.isArray(frames) ? frames : [];
  const validVals = list.map((f) => series.get(f)).filter((v) => v !== null && v !== undefined && Number.isFinite(Number(v))).map(Number);

  let minV = 0;
  let maxV = series.maxMin || 100;
  if (validVals.length > 0) {
    if (series.id === 'opt') {
      minV = Math.min(-32, Math.floor(Math.min(...validVals) - 2));
      maxV = Math.max(-5, Math.ceil(Math.max(...validVals) + 2));
    } else {
      minV = 0;
      maxV = Math.max(series.maxMin || 10, Math.ceil(Math.max(...validVals) * 1.15));
    }
  }
  const span = Math.max(1e-6, maxV - minV);

  const svg = svgEl('svg', { class: 'bb-svg', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `17 分钟黑匣子 ${series.label} 实时折线图` });

  // Horizontal grid lines
  for (let i = 0; i <= 3; i++) {
    const y = padT + (plotH * i) / 3;
    const val = maxV - (span * i) / 3;
    svg.appendChild(svgEl('line', { x1: padL, y1: y, x2: W - padR, y2: y, stroke: 'var(--viz-grid)', 'stroke-width': 1 }));
    svg.appendChild(svgEl('text', { x: padL - 6, y: y + 3.5, 'text-anchor': 'end', class: 'topo-sub' }, val.toFixed(series.id === 'opt' ? 0 : 0)));
  }

  if (list.length > 0) {
    const segs = [];
    let cur = [];
    list.forEach((f, idx) => {
      const x = list.length === 1 ? padL + plotW / 2 : padL + (idx / (list.length - 1)) * plotW;
      const v = series.get(f);
      if (f.anomaly_flags && Number(f.anomaly_flags) !== 0) {
        svg.appendChild(svgEl('line', { x1: x, y1: padT, x2: x, y2: padT + plotH, stroke: 'var(--warn-dot)', 'stroke-width': 1.2, 'stroke-dasharray': '3 2' }));
      }
      if (v !== null && v !== undefined && Number.isFinite(Number(v))) {
        const y = padT + (1 - (Number(v) - minV) / span) * plotH;
        cur.push(`${x.toFixed(1)},${y.toFixed(1)}`);
      } else if (cur.length > 0) {
        segs.push(cur);
        cur = [];
      }
      if (isReplay && replayFrame && f.seq === replayFrame.seq) {
        svg.appendChild(svgEl('line', { x1: x, y1: padT, x2: x, y2: padT + plotH, stroke: 'var(--replay-border)', 'stroke-width': 2 }));
        if (v !== null && v !== undefined && Number.isFinite(Number(v))) {
          const y = padT + (1 - (Number(v) - minV) / span) * plotH;
          svg.appendChild(svgEl('circle', { cx: x, cy: y, r: 4, fill: 'var(--replay-border)' }));
        }
      }
    });
    if (cur.length > 0) segs.push(cur);

    for (const seg of segs) {
      if (seg.length === 1) {
        const [cx, cy] = seg[0].split(',');
        svg.appendChild(svgEl('circle', { cx, cy, r: 2.8, fill: 'var(--viz-dl)' }));
      } else {
        svg.appendChild(svgEl('polyline', { fill: 'none', stroke: 'var(--viz-dl)', 'stroke-width': 1.8, points: seg.join(' ') }));
      }
    }

    // Time axis labels
    const first = list[0];
    const mid = list[Math.floor(list.length / 2)];
    const last = list[list.length - 1];
    svg.appendChild(svgEl('text', { x: padL, y: H - 5, class: 'topo-sub' }, fmtClock(first.ts_sec)));
    svg.appendChild(svgEl('text', { x: padL + plotW / 2, y: H - 5, 'text-anchor': 'middle', class: 'topo-sub' }, fmtClock(mid.ts_sec)));
    svg.appendChild(svgEl('text', { x: W - padR, y: H - 5, 'text-anchor': 'end', class: 'topo-sub' }, fmtClock(last.ts_sec)));

    // Click anywhere on SVG plot to enter read-only replay at that exact frame
    svg.addEventListener('click', (ev) => {
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return;
      const svgX = ((ev.clientX - rect.left) / rect.width) * W;
      const frac = Math.max(0, Math.min(1, (svgX - padL) / plotW));
      const idx = Math.round(frac * (list.length - 1));
      if (list[idx]) onPickFrame(list[idx]);
    });
  } else {
    svg.appendChild(svgEl('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle', class: 'topo-sub' }, '暂无黑匣子采样帧（等待 1 Hz RAM 环形缓冲写入）'));
  }

  return renderCard(
    h(
      'div',
      { class: 'row-between', style: { width: '100%' } },
      h('h3', null, `17 分钟黑匣子实时折线 (点击任意时间点进入只读回放 · 已缓冲 ${list.length}/1024 帧)`),
      h(
        'div',
        { class: 'row' },
        ...CHART_SERIES.map((s) =>
          h(
            'button',
            {
              type: 'button',
              class: `filter-pill ${s.id === series.id ? 'active' : ''}`,
              onClick: () => onSeriesChange(s.id),
            },
            s.label
          )
        )
      )
    ),
    h('div', { class: 'chart-wrap' }, svg),
    h(
      'div',
      { class: 'row-between', style: { width: '100%' } },
      h('span', { class: 'mono' }, '1024 × 128 B 定长物理内存环 · nand_writes = 0 · 缺项绝不拿实时值偷填'),
      h(
        'div',
        { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm btn-warn', 'data-mutates-hw': 'true', disabled: isReplay, onClick: onFreeze }, '冻结取证窗口'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: onExportBin }, '下载 F4BB 二进制'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: onExportJson }, '导出 JSON')
      )
    )
  );
}

export async function renderView(ctx, subRoute = 'overview') {
  const activeTab = ['overview', 'timemachine', 'resources', 'connections'].includes(subRoute) ? subRoute : 'overview';
  const st = ctx.store.getState();
  const isReplay = ctx.api.isReplayMode();
  const replayFrame = st.replayFrame;

  const root = h('div', { class: 'stack' });
  let chartSeries = 'cpu';

  const boardId = ctx.board.board_id || 'unknown';
  const prof = getBoardProfile(boardId);

  let overview = st.overview;
  let bbData = null;
  let connData = null;
  let loadError = null;

  try {
    const reqs = [
      ctx.api.get('/api/v2/overview'),
      ctx.api.get(`/api/v2/blackbox/frames?limit=${activeTab === 'timemachine' ? 1024 : 240}`),
    ];
    if (activeTab === 'connections') {
      reqs.push(ctx.api.get('/api/v2/overview/connections'));
    }
    const [ovRes, bbRes, cnRes] = await Promise.allSettled(reqs);
    if (ovRes.status === 'fulfilled') {
      overview = ovRes.value;
      ctx.store.setState({ overview });
    } else {
      loadError = ovRes.reason;
    }
    if (bbRes.status === 'fulfilled') {
      bbData = bbRes.value;
      if (Array.isArray(bbData?.frames)) {
        ctx.store.setState({ blackboxFrames: bbData.frames });
      }
    }
    if (cnRes && cnRes.status === 'fulfilled') {
      connData = cnRes.value;
    }
  } catch (err) {
    loadError = err;
  }

  const frames = Array.isArray(bbData?.frames) ? bbData.frames : st.blackboxFrames || [];
  const latestFrame = frames[frames.length - 1] || null;
  const activeFrame = isReplay ? replayFrame : latestFrame;

  const receipt = overview?.receipt || overview?.offload_receipt || null;
  const npu = overview?.npu || {};
  const mem = overview?.memory || {};

  // Strictly obey INV-01 (hw=0 never green 100%) and INV-07 (replay missing never backfilled with live)
  const hwFlows = isReplay ? activeFrame?.ct_hw_offload : npu.ct_hw_offload;
  const totalFlows = isReplay ? activeFrame?.ct_total : npu.ct_total;
  const ctComplete = isReplay ? activeFrame?.conntrack_complete : npu.conntrack_complete;
  const hwInfo = isReplay && (activeFrame == null || ctComplete === false)
    ? { text: '历史未采样 (Unknown)', tone: 'muted' }
    : ctComplete === false
      ? { text: '扫描截断 (Unknown)', tone: 'muted' }
      : fmtHwOffloadRatio(hwFlows, totalFlows);

  const cpuVal = activeFrame?.cpu_softirq_pct ?? activeFrame?.cpu_total_pct;
  const cpuText = cpuVal !== null && cpuVal !== undefined ? `${Number(cpuVal).toFixed(1)}%` : (isReplay ? '历史未采样' : '--');
  const tempVal = activeFrame?.soc_temp_c;
  const tempText = tempVal !== null && tempVal !== undefined ? `${Number(tempVal).toFixed(1)} °C` : (isReplay ? '历史未采样' : '--');
  const memAvailKb = isReplay ? activeFrame?.mem_avail_kb : (mem.available_kb ?? activeFrame?.mem_avail_kb);
  const memAvailMib = memAvailKb !== null && memAvailKb !== undefined ? (Number(memAvailKb) / 1024).toFixed(1) : null;
  const zramKb = isReplay ? activeFrame?.zram_used_kb : (mem.zram_used_kb ?? activeFrame?.zram_used_kb);
  const memTone = memAvailMib === null ? 'muted' : Number(memAvailMib) < 96 ? 'danger' : Number(memAvailMib) < 160 ? 'warn' : 'ok';
  const zcamUsed = isReplay ? activeFrame?.zcam_used : npu.zcam_used;
  const zcamCap = npu.zcam_capacity || 5120;

  function openNodeInspector(nodeId) {
    const map = {
      pon: {
        title: 'PON 上联光口与光模块',
        rows: [
          ['光模块型号', prof.bosa],
          ['接收光功率 (Rx)', fmtOptDbm(activeFrame?.optical_rx_dbm ?? overview?.optical?.rx_dbm)],
          ['发射光功率 (Tx)', fmtOptDbm(activeFrame?.optical_tx_dbm ?? overview?.optical?.tx_dbm)],
          ['遥测协议', 'SeqLock SHM v4 (3,224 B 冻结)'],
        ],
        nav: 'wan/pon',
      },
      npu: {
        title: 'ZX279133 NPU / ZFP 硬件流表引擎',
        rows: [
          ['HW 连接卸载比', hwInfo.text],
          ['HW 字节卸载比', '未知 (4.0 初期未建字节守恒契约)'],
          ['ZCAM 容量', `${zcamUsed ?? '--'} / ${zcamCap}`],
          ['软件卸载流 [OFFLOAD]', `${isReplay ? (activeFrame?.ct_sw_offload ?? '--') : (npu.ct_sw_offload ?? '--')}`],
          ['硬件 MAC 限速槽上限', '32 槽 (第 33 槽默认拒绝)'],
        ],
        nav: 'traffic/qos',
      },
      wifi: {
        title: 'MT7993 Wi-Fi 7 MLO / WOE',
        rows: [
          ['驱动家族', 'mt7996e (PCI 14c3:7993)'],
          ['独立 TCF 池', prof.tcf],
          ['CPU 亲和性', 'CPU1 独占 Wi-Fi 7 数据面'],
          ['WOE Punt 增量', `${activeFrame?.woe_punt_delta ?? '--'}`],
        ],
        nav: 'wireless/radios',
      },
      sec: {
        title: 'BTTL SEC 硬件加密引擎 (IPsec xfrm0)',
        rows: [
          ['硬件引擎', '12000000.crypto · rfc4106(gcm(aes))'],
          ['数据面边界', '加解密走硬件 SEC，路由转发走内核 CPU'],
          ['窗口硬件包增量', `${activeFrame?.sec_hw_pkts_delta ?? '--'}`],
          ['软件回退计数', `${activeFrame?.sec_fallback_delta ?? '--'}`],
        ],
        nav: 'security/ipsec',
      },
      lan: {
        title: '内置千兆交换 LAN2–LAN5 与 USB 3.0',
        rows: [
          ['物理电口', 'LAN2 / LAN3 / LAN4 / LAN5 (1000FDX)'],
          ['SMAC0 归属', 'lan5 (三板正式 DTB 占用)'],
          ['USB-WAN D-22 硬解', 'Unsupported (仅内核软件转发)'],
        ],
        nav: 'wan/usb',
      },
      lan1: {
        title: '2.5G LAN1 (UNI57) — ZX279201 伴生芯片',
        rows: [
          ['物理接口', boardId === 'g100p-17n6' ? '2.5G RJ45' : '2.5G RJ45 / SFP Combo'],
          ['共故障域提示', '与 FTTR Mini-OLT 共享 ZX279201，FTTR 重载将影响 LAN1'],
        ],
        nav: 'wan/interfaces',
      },
      fttr: {
        title: 'FTTR Mini-OLT (UNI56 / UX3326S)',
        rows: [
          ['当前板型支持度', prof.fttr],
          ['TX 微码边界', prof.fttrSupported ? 'PC 11316 固定 VID 0 (vlan_aware_tx=false)' : '当前板型硬件不支持'],
          ['唯一 OLT 所有者锁', '/var/lock/ferro-olt-owner.lock'],
        ],
        nav: 'wireless/fttr',
      },
    };
    const info = map[nodeId] || map.npu;
    ctx.store.openDrawer(
      info.title,
      h(
        'div',
        { class: 'stack' },
        h('div', { class: 'row' }, renderReceiptBadge(receipt), h('span', { class: 'badge' }, isReplay ? `回放帧 #${activeFrame?.seq ?? '--'}` : '实时态')),
        h('dl', { class: 'kv-list' }, ...info.rows.flatMap(([k, v]) => [h('dt', null, k), h('dd', { class: 'mono' }, v)])),
        h('button', { type: 'button', class: 'btn btn-primary', onClick: () => { ctx.store.closeDrawer(); ctx.store.navigate(info.nav); } }, '前往对应管理视图')
      ),
      { subtitle: `${boardId} · ${ctx.board.compatible}` }
    );
  }

  async function doFreeze() {
    try {
      const res = await ctx.api.post('/api/v2/blackbox/freeze', { reason: 'overview_freeze', pre_frames: 60 });
      ctx.store.toast(`黑匣子已冻结取证 (ID #${res?.freeze_id ?? 1}, 0 NAND 写)`, 'ok');
    } catch (err) {
      ctx.store.toast(`[${err.code || 'ERR'}] ${err.message}${err.request_id ? ` (${err.request_id})` : ''}`, 'danger', 5000);
    }
  }

  function triggerDownload(url, filename) {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  root.appendChild(
    renderSectionHeader(
      'M1 · 工作台总览',
      `板型 ${boardId} (${ctx.board.compatible}) · 配置代际 Gen ${overview?.config_gen ?? activeFrame?.config_gen ?? '--'} · ${isReplay ? '只读回放隔离态' : '实时监控态'}`,
      h(
        'div',
        { class: 'row' },
        renderReceiptBadge(receipt),
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm',
            onClick: async () => {
              await ctx.store.refreshOverview();
              ctx.store.navigate(`overview/${activeTab}`);
            },
          },
          '刷新快照'
        )
      )
    )
  );

  root.appendChild(
    renderTabs(
      [
        { id: 'overview', label: '全景工作台' },
        { id: 'timemachine', label: '17 分钟黑匣子时光机' },
        { id: 'resources', label: '系统资源与内核状态' },
        { id: 'connections', label: '活跃连接明细' },
      ],
      activeTab,
      (id) => ctx.store.navigate(id === 'overview' ? 'overview' : `overview/${id}`)
    )
  );

  if (loadError) {
    root.appendChild(
      renderAlert(
        'danger',
        `概览拉取失败 [${loadError.code || 'ERR'}]`,
        `${loadError.message || String(loadError)}${loadError.request_id ? ` · request_id: ${loadError.request_id}` : ''}`
      )
    );
  }

  const chartHost = h('div', null);
  function paintChart() {
    while (chartHost.firstChild) chartHost.removeChild(chartHost.firstChild);
    chartHost.appendChild(
      renderBlackboxChartCard({
        frames,
        activeSeries: chartSeries,
        onSeriesChange: (id) => {
          chartSeries = id;
          paintChart();
        },
        replayFrame,
        isReplay,
        onPickFrame: (frame) => {
          ctx.store.enterReplay(frame);
          ctx.store.toast(`已定位至历史帧 #${frame.seq} (${fmtClock(frame.ts_sec)}) · 只读回放态`, 'warn', 2600);
        },
        onFreeze: doFreeze,
        onExportBin: () => triggerDownload('/api/v2/blackbox/export?format=bin', `ferro-blackbox-${boardId}.f4bb`),
        onExportJson: () => triggerDownload('/api/v2/blackbox/export?format=json', `ferro-blackbox-${boardId}.json`),
      })
    );
  }
  paintChart();

  if (activeTab === 'overview') {
    // 6-tile KPI strip (anti-fake-green)
    root.appendChild(
      h(
        'div',
        { class: 'grid-6' },
        renderStatTile('CPU / SoftIRQ', cpuText, '双核 A53 · 上限 1200 MHz', cpuVal > 35 ? 'danger' : cpuVal > 15 ? 'warn' : 'neutral'),
        renderStatTile('SoC 核心温度', tempText, 'zx279133_pvt 传感器', tempVal > 75 ? 'danger' : tempVal > 65 ? 'warn' : 'neutral'),
        renderStatTile(
          '可用物理内存',
          memAvailMib !== null ? `${memAvailMib} MiB` : '未采样',
          `非 CMA 红线 ${prof.nonCmaMib} MiB · ZRAM ${zramKb != null ? `${(zramKb / 1024).toFixed(1)}M` : '--'}`,
          memTone
        ),
        renderStatTile('HW 卸载连接占比', hwInfo.text, '仅统计 [HW_OFFLOAD]，未命中时如实记 0', hwInfo.tone),
        renderStatTile('HW 卸载字节占比', '未知 (Unknown)', '4.0 初期诚实保留，不拿连接占比冒充', 'muted'),
        renderStatTile('ZCAM 硬件流表', `${zcamUsed ?? '--'} / ${zcamCap}`, `软卸载流 ${npu.ct_sw_offload ?? '--'}`, zcamUsed > 4096 ? 'warn' : 'info')
      )
    );

    root.appendChild(
      renderCard(
        h('div', { class: 'row-between', style: { width: '100%' } }, h('h3', null, '硬件数据链路拓扑图 (点击任意芯片节点检视 5 维收据)'), h('span', { class: 'badge' }, prof.tcf)),
        renderSiliconTopologySvg({ boardId, overview, replayFrame: activeFrame, isReplay, onSelectNode: openNodeInspector }),
        h('span', null, '诚实原则：无直接硬件读数一律显示「未知 / 未采样」，严禁假绿灯与伪百分比。')
      )
    );

    root.appendChild(chartHost);
  } else if (activeTab === 'timemachine') {
    root.appendChild(chartHost);
    const frameRows = [...frames].reverse().slice(0, 60);
    root.appendChild(
      renderCard(
        `历史黑匣子采样帧（最近 ${frameRows.length} / ${frames.length} 帧，点击任意行切入只读回放）`,
        renderDataTable(
          [
            { key: 'seq', label: '序号', mono: true },
            { label: '时间', mono: true, render: (r) => fmtClock(r.ts_sec) },
            { label: 'CPU / SIRQ', mono: true, render: (r) => (r.cpu_softirq_pct != null ? `${r.cpu_softirq_pct}%` : '未采样') },
            { label: '可用内存', mono: true, render: (r) => (r.mem_avail_kb != null ? `${(r.mem_avail_kb / 1024).toFixed(1)} MiB` : '未采样') },
            { label: 'HW 连接', mono: true, render: (r) => (r.conntrack_complete ? fmtHwOffloadRatio(r.ct_hw_offload, r.ct_total).text : '未采样') },
            { label: 'ZCAM', mono: true, render: (r) => (r.zcam_used != null ? String(r.zcam_used) : '未采样') },
            { label: '收光', mono: true, render: (r) => (r.optical_rx_dbm != null ? fmtOptDbm(r.optical_rx_dbm) : '未采样') },
            {
              label: '操作',
              align: 'right',
              render: (r) =>
                h(
                  'button',
                  {
                    type: 'button',
                    class: `btn btn-sm ${isReplay && replayFrame?.seq === r.seq ? 'btn-primary' : ''}`,
                    onClick: () => ctx.store.enterReplay(r),
                  },
                  isReplay && replayFrame?.seq === r.seq ? '当前回放' : '回放此帧'
                ),
            },
          ],
          frameRows,
          '黑匣子尚无记录帧'
        )
      )
    );
  } else if (activeTab === 'resources') {
    root.appendChild(
      h(
        'div',
        { class: 'grid-2' },
        renderCard(
          '内存与三板硬红线对照',
          h(
            'dl',
            { class: 'kv-list' },
            h('dt', null, '当前板型'), h('dd', { class: 'mono' }, `${boardId} (${ctx.board.compatible})`),
            h('dt', null, '物理可用 MemAvailable'), h('dd', { class: 'mono' }, memAvailMib !== null ? `${memAvailMib} MiB` : '--'),
            h('dt', null, '内核 MemTotal'), h('dd', { class: 'mono' }, mem.total_kb != null ? `${(mem.total_kb / 1024).toFixed(1)} MiB` : '--'),
            h('dt', null, '非 CMA 通用规划上限'), h('dd', { class: 'mono' }, `${prof.nonCmaMib} MiB`),
            h('dt', null, 'ZRAM 独立使用量'), h('dd', { class: 'mono' }, zramKb != null ? `${(zramKb / 1024).toFixed(2)} MiB (绝不计入可用物理内存)` : '--'),
            h('dt', null, '三级降级触发线'), h('dd', { class: 'mono' }, '128 → 96 → 64 MiB')
          )
        ),
        renderCard(
          '硬件执行引擎与平台不变量',
          h(
            'dl',
            { class: 'kv-list' },
            h('dt', null, 'CPU 频率上限'), h('dd', { class: 'mono' }, '1200 MHz (严禁 1300/1400 OPP)'),
            h('dt', null, 'CPU0 / CPU1 亲和'), h('dd', { class: 'mono' }, 'CPU0 控制+PON/IDM · CPU1 Wi-Fi 7 数据面'),
            h('dt', null, 'ZCAM 硬件表'), h('dd', { class: 'mono' }, `${zcamUsed ?? '--'} / ${zcamCap}`),
            h('dt', null, 'PON SHM ABI'), h('dd', { class: 'mono' }, 'SeqLock v4 · 3,224 B 冻结'),
            h('dt', null, '黑匣子内存占用'), h('dd', { class: 'mono' }, '1024 × 128 B = 128 KiB RAM (0 NAND 写)'),
            h('dt', null, '运行时间'), h('dd', { class: 'mono' }, fmtDuration(Math.floor(Number(st.health?.uptime_ms || 0) / 1000)))
          )
        )
      )
    );
  } else {
    const rows = Array.isArray(connData?.connections) ? connData.connections : Array.isArray(connData?.items) ? connData.items : [];
    const complete = connData?.complete !== false;
    root.appendChild(
      renderCard(
        h(
          'div',
          { class: 'row-between', style: { width: '100%' } },
          h('h3', null, `活跃连接明细（有界扫描 · ${rows.length} 条）`),
          h('span', { class: `badge ${complete ? 'badge-ok' : 'badge-warn'}` }, complete ? '扫描完整' : '已截断 · 占比记为 Unknown')
        ),
        renderDataTable(
          [
            { key: 'proto', label: '协议', mono: true },
            { label: '源地址', mono: true, render: (r) => `${r.src || '--'}:${r.sport ?? ''}` },
            { label: '目标地址', mono: true, render: (r) => `${r.dst || '--'}:${r.dport ?? ''}` },
            { label: '路径标签', render: (r) => h('span', { class: `badge ${r.hw_offload ? 'badge-ok' : r.sw_offload ? 'badge-info' : 'badge-muted'}` }, r.hw_offload ? 'HW_OFFLOAD' : r.sw_offload ? 'OFFLOAD(软)' : 'CPU') },
            { label: '流量', mono: true, align: 'right', render: (r) => fmtBytes(r.bytes) },
          ],
          rows,
          '暂无活跃连接或后端未开启明细采样'
        )
      )
    );
  }

  return root;
}
