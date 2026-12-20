// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Overview — Inspired by ZWRT 3.3.1 Clean White-Blue Dashboard with Live Real Hardware Data

import {
  h,
  fmtBytes,
  fmtSpeedPair,
  fmtDuration,
  fmtHwOffloadRatio,
  renderBadge,
  renderCard,
  renderDataTable,
  renderTabs,
} from '../../lib/ui-kit.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

// Rolling 45-point in-memory live traffic buffer (bps)
const trafficHistory = [];

function sEl(tag, attrs = {}, ...children) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v != null && v !== false) n.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c && c.nodeType) n.appendChild(c);
  }
  return n;
}

function topoSvg(kind) {
  if (kind === 'globe') {
    return sEl('svg', { viewBox: '0 0 24 24' },
      sEl('circle', { cx: 12, cy: 12, r: 9 }),
      sEl('ellipse', { cx: 12, cy: 12, rx: 4, ry: 9 }),
      sEl('path', { d: 'M3 12h18' })
    );
  }
  if (kind === 'fiber') {
    return sEl('svg', { viewBox: '0 0 24 24' },
      sEl('path', { d: 'M4 12h4l2-5 4 10 2-5h4' }),
      sEl('circle', { cx: 4, cy: 12, r: 1.5 }),
      sEl('circle', { cx: 20, cy: 12, r: 1.5 })
    );
  }
  if (kind === 'router') {
    return sEl('svg', { viewBox: '0 0 24 24' },
      sEl('rect', { x: 2.5, y: 12.5, width: 19, height: 7.5, rx: 2 }),
      sEl('path', { d: 'M6 16.2h.01M10 16.2h.01M14 16.2h4M7.5 12.5V6.5M16.5 12.5V6.5' })
    );
  }
  if (kind === 'wifi') {
    return sEl('svg', { viewBox: '0 0 24 24' },
      sEl('path', { d: 'M2.5 8.5a15 15 0 0 1 19 0M5.8 12.2a10 10 0 0 1 12.4 0M9.2 15.8a4.8 4.8 0 0 1 5.6 0' }),
      sEl('circle', { cx: 12, cy: 19.2, r: 1 })
    );
  }
  return sEl('svg', { viewBox: '0 0 24 24' },
    sEl('rect', { x: 3, y: 4, width: 18, height: 12, rx: 2 }),
    sEl('path', { d: 'M8 20h8M12 16v4' })
  );
}

function portSvg(isPon, isUp) {
  const stroke = isUp ? (isPon ? '#1464f7' : '#007a5a') : '#94a3b8';
  const fill = isUp ? (isPon ? '#dceaff' : '#d1fae5') : '#e2e8f0';
  if (isPon) {
    return sEl('svg', { viewBox: '0 0 48 38' },
      sEl('rect', { x: 4, y: 5, width: 40, height: 28, rx: 6, fill, stroke, 'stroke-width': 2 }),
      sEl('rect', { x: 13, y: 12, width: 22, height: 14, rx: 3, fill: '#fff', stroke, 'stroke-width': 1.6 }),
      sEl('circle', { cx: 24, cy: 19, r: 3.2, fill: stroke })
    );
  }
  return sEl('svg', { viewBox: '0 0 48 38' },
    sEl('rect', { x: 5, y: 5, width: 38, height: 28, rx: 6, fill, stroke, 'stroke-width': 2 }),
    sEl('path', { d: 'M14 13h20v10h-4v4h-12v-4h-4z', fill: '#fff', stroke, 'stroke-width': 1.5 }),
    sEl('path', { d: 'M18 13v4M22 13v4M26 13v4M30 13v4', stroke, 'stroke-width': 1.4 })
  );
}

function renderTrafficChart(samples) {
  const pts = samples.length >= 2 ? samples : [
    { rx: 0, tx: 0, ts: '' },
    { rx: 0, tx: 0, ts: '' },
  ];
  const W = 560;
  const H = 136;
  const padT = 10;
  const padB = 10;
  const maxVal = Math.max(1024 * 128, ...pts.map((p) => Math.max(p.rx, p.tx) * 1.15));

  const xAt = (i) => (pts.length <= 1 ? 0 : (i / (pts.length - 1)) * W);
  const yAt = (v) => padT + (1 - Math.min(1, v / maxVal)) * (H - padT - padB);

  const downCoords = pts.map((p, i) => `${xAt(i).toFixed(1)},${yAt(p.rx).toFixed(1)}`);
  const upCoords = pts.map((p, i) => `${xAt(i).toFixed(1)},${yAt(p.tx).toFixed(1)}`);

  const downLine = `M ${downCoords.join(' L ')}`;
  const downArea = `${downLine} L ${W},${H} L 0,${H} Z`;
  const upLine = `M ${upCoords.join(' L ')}`;
  const upArea = `${upLine} L ${W},${H} L 0,${H} Z`;

  const tip = h('div', { class: 'chart-tip', style: { display: 'none' } });
  const guide = sEl('line', { x1: 0, y1: 0, x2: 0, y2: H, stroke: '#94a3b8', 'stroke-width': 1, 'stroke-dasharray': '3,3', style: 'display:none' });

  const svg = sEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none' },
    sEl('defs', {},
      sEl('linearGradient', { id: 'ferroDownGrad', x1: '0', y1: '0', x2: '0', y2: '1' },
        sEl('stop', { offset: '0%', 'stop-color': '#2474ff', 'stop-opacity': '0.24' }),
        sEl('stop', { offset: '100%', 'stop-color': '#2474ff', 'stop-opacity': '0.01' })
      ),
      sEl('linearGradient', { id: 'ferroUpGrad', x1: '0', y1: '0', x2: '0', y2: '1' },
        sEl('stop', { offset: '0%', 'stop-color': '#0db597', 'stop-opacity': '0.20' }),
        sEl('stop', { offset: '100%', 'stop-color': '#0db597', 'stop-opacity': '0.01' })
      )
    ),
    sEl('line', { x1: 0, y1: H * 0.33, x2: W, y2: H * 0.33, stroke: 'var(--line)', 'stroke-width': 1 }),
    sEl('line', { x1: 0, y1: H * 0.66, x2: W, y2: H * 0.66, stroke: 'var(--line)', 'stroke-width': 1 }),
    sEl('path', { d: downArea, fill: 'url(#ferroDownGrad)' }),
    sEl('path', { d: upArea, fill: 'url(#ferroUpGrad)' }),
    sEl('path', { d: downLine, fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 2.2, 'vector-effect': 'non-scaling-stroke' }),
    sEl('path', { d: upLine, fill: 'none', stroke: 'var(--chart-up)', 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke' }),
    guide
  );

  const box = h('div', { class: 'chart-box' }, svg, tip);
  box.addEventListener('mousemove', (ev) => {
    const rect = box.getBoundingClientRect();
    if (!rect.width) return;
    const ratio = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
    const idx = Math.min(pts.length - 1, Math.round(ratio * (pts.length - 1)));
    const p = pts[idx];
    const d = fmtSpeedPair(p.rx);
    const u = fmtSpeedPair(p.tx);
    guide.setAttribute('x1', String(xAt(idx)));
    guide.setAttribute('x2', String(xAt(idx)));
    guide.style.display = '';
    tip.textContent = `下行 ${d.val} ${d.unit} · 上行 ${u.val} ${u.unit}${p.ts ? ` (${p.ts})` : ''}`;
    tip.style.display = '';
  });
  box.addEventListener('mouseleave', () => {
    guide.style.display = 'none';
    tip.style.display = 'none';
  });
  return box;
}

function renderMiniSpark(valPct) {
  const pct = Math.max(4, Math.min(100, Number(valPct || 0)));
  return h(
    'div',
    { style: { width: '100%', height: '8px', borderRadius: '999px', background: 'var(--line)', overflow: 'hidden' } },
    h('div', {
      style: {
        width: `${pct}%`,
        height: '100%',
        borderRadius: '999px',
        background: pct >= 85 ? 'var(--red-dot)' : pct >= 65 ? 'var(--amber-dot)' : 'var(--chart-down)',
      },
    })
  );
}

function renderOverviewMain(ov, navigate) {
  const home = ov?.home || {};
  const npuLive = ov?.npu_live || {};
  const wifi7 = ov?.wifi7_live?.mlo || {};
  const lowlat = ov?.lowlat_live || {};

  const pon = home.pon || {};
  const wan = home.wan || {};
  const cpu = home.cpu || {};
  const mem = home.memory || {};
  const thermal = home.thermal || {};
  const clients = home.clients || {};
  const ports = Array.isArray(home.ports) ? home.ports : [];
  const offload = npuLive.offload || {};
  const wifi = npuLive.wifi || home.wifi || {};

  // Push live sample into rolling traffic history
  const nowStr = new Date().toTimeString().slice(0, 8);
  const rxBytesSec = Number(wan.rx_bps || 0);
  const txBytesSec = Number(wan.tx_bps || 0);
  trafficHistory.push({ rx: rxBytesSec, tx: txBytesSec, ts: nowStr });
  if (trafficHistory.length > 45) trafficHistory.shift();

  const down = fmtSpeedPair(rxBytesSec);
  const up = fmtSpeedPair(txBytesSec);

  // Card 1: 4-Node Optical Network Topology (3.3.1 Heritage)
  const netUp = home.internet?.up ?? Boolean(wan.up);
  const ponO5 = pon.state_num === 5;
  const ponRxTxt = pon.rx_dbm != null ? `${Number(pon.rx_dbm).toFixed(2)} dBm` : '未采集';
  const hwTotal = offload.conntrack_total ?? ov?.npu?.ct_total ?? 0;
  const hwFlows = offload.conntrack_hw ?? ov?.npu?.ct_hw_offload ?? 0;
  const hwRatio = fmtHwOffloadRatio(hwFlows, hwTotal);

  const topoCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '网络拓扑'),
      h(
        'div',
        { class: 'row' },
        renderBadge(netUp ? 'ok' : 'danger', netUp ? '宽带在线' : '宽带断开'),
        ponO5 ? renderBadge('info', `XG-PON O5 · ${ponRxTxt}`) : null
      )
    ),
    h(
      'div',
      { class: 'topo-network' },
      // Node 1: Internet
      h(
        'button',
        { type: 'button', class: 'topo-node', onClick: () => navigate('wan/interfaces') },
        h('div', { class: 'topo-tile' }, topoSvg('globe')),
        h('span', { class: 'topo-k' }, '互联网'),
        h('span', { class: 'topo-v' }, wan.rtt_ms != null ? h('span', null, '延迟 ', h('b', null, `${Number(wan.rtt_ms).toFixed(1)} ms`)) : (netUp ? '已连接' : '未联网')),
        h('span', { class: 'topo-way' }, h('em', null, wan.ifname || 'PPPoE'))
      ),
      // Node 2: Optical PON
      h(
        'button',
        { type: 'button', class: 'topo-node', onClick: () => navigate('wan/pon') },
        h('div', { class: 'topo-tile' }, topoSvg('fiber')),
        h('span', { class: 'topo-k' }, 'XG-PON 光口'),
        h('span', { class: 'topo-v' }, ponO5 ? `${ponRxTxt} · ${pon.olt_vendor || 'OLT'}` : (pon.state || '等待注册')),
        h('span', { class: 'topo-way' }, h('em', null, ponO5 ? '10G/2.5G' : '光路'))
      ),
      // Node 3: FerroOS Gateway
      h(
        'button',
        { type: 'button', class: 'topo-node is-gateway', onClick: () => navigate('traffic/qos') },
        h('div', { class: 'topo-tile' }, topoSvg('router')),
        h('span', { class: 'topo-k' }, home.device?.model || 'G100S 光网关'),
        h('span', { class: 'topo-v' }, offload.flow_offloading_hw ? `NPU 硬件加速 · ${offload.hw_flows ?? hwFlows} 流` : '软件转发')
      ),
      // Node 4: Wireless + Wired Endpoints
      h(
        'div',
        { class: 'topo-exits' },
        sEl('svg', { class: 'topo-fork', viewBox: '0 0 100 100', preserveAspectRatio: 'none' },
          sEl('path', { d: 'M 0 50 C 42 50, 42 24, 96 24' }),
          sEl('path', { d: 'M 0 50 C 42 50, 42 76, 96 76' })
        ),
        h(
          'button',
          { type: 'button', class: 'topo-endpoint', onClick: () => navigate('clients/list') },
          h('span', { class: 'ep-tile' }, topoSvg('wifi')),
          h('div', null,
            h('span', { class: 'topo-k', style: { marginTop: 0, display: 'block' } }, '无线终端'),
            h('span', { class: 'topo-v', style: { display: 'block' } }, wifi7.active ? `Wi-Fi 7 MLO · ${wifi7.ssid || ''}` : 'Wi-Fi 在线')
          ),
          h('span', { class: 'ep-amount' }, h('b', null, String(clients.wireless ?? wifi.stas ?? 0)), '台')
        ),
        h(
          'button',
          { type: 'button', class: 'topo-endpoint', onClick: () => navigate('clients/list') },
          h('span', { class: 'ep-tile' }, topoSvg('wired')),
          h('div', null,
            h('span', { class: 'topo-k', style: { marginTop: 0, display: 'block' } }, '有线终端'),
            h('span', { class: 'topo-v', style: { display: 'block' } }, '2.5G + 千兆 LAN')
          ),
          h('span', { class: 'ep-amount' }, h('b', null, String(clients.wired ?? 0)), '台')
        )
      )
    ),
    null,
    'topo-card'
  );

  // Card 2: Live Traffic Card
  const trafficCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '实时流量'),
      h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '悬停曲线查看实时速率')
    ),
    h(
      'div',
      null,
      h(
        'div',
        { class: 'speed-row' },
        h(
          'div',
          { class: 'speed-kpi' },
          h('div', { class: 'sk-head' }, h('span', { class: 'sk-arrow' }, '↓'), '下行速率', h('span', { class: 'sk-total' }, `累计 ${fmtBytes(wan.rx_bytes)}`)),
          h('div', { class: 'sk-num' }, down.val, h('span', { class: 'sk-unit' }, down.unit))
        ),
        h(
          'div',
          { class: 'speed-kpi is-up' },
          h('div', { class: 'sk-head' }, h('span', { class: 'sk-arrow' }, '↑'), '上行速率', h('span', { class: 'sk-total' }, `累计 ${fmtBytes(wan.tx_bytes)}`)),
          h('div', { class: 'sk-num' }, up.val, h('span', { class: 'sk-unit' }, up.unit))
        ),
        h(
          'div',
          { class: 'speed-kpi is-ping' },
          h('div', { class: 'sk-head' }, h('span', { class: 'sk-arrow' }, '•'), '延迟'),
          h('div', { class: 'sk-num' }, wan.rtt_ms != null ? Number(wan.rtt_ms).toFixed(1) : '--', h('span', { class: 'sk-unit' }, 'ms'))
        )
      ),
      renderTrafficChart(trafficHistory)
    )
  );

  // Card 3: System Resources & 4-Channel Thermal Strip
  const memTotalKb = mem.total_kb || ov?.memory?.total_kb || 0;
  const memAvailKb = mem.avail_kb || ov?.memory?.available_kb || 0;
  const memUsedKb = mem.used_kb || Math.max(0, memTotalKb - memAvailKb);
  const memPct = mem.used_pct != null ? mem.used_pct : (memTotalKb > 0 ? Math.round((memUsedKb / memTotalKb) * 100) : 0);
  const cpuPct = cpu.total_pct ?? 0;
  const cpuMhz = cpu.cpu0_khz ? Math.round(cpu.cpu0_khz / 1000) : (npuLive.system?.cpu_cur_khz ? Math.round(npuLive.system.cpu_cur_khz / 1000) : 1200);

  const sysCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '系统状态'),
      h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, `负载 ${cpu.load1 ?? npuLive.system?.load1 ?? '--'}`)
    ),
    h(
      'div',
      null,
      h(
        'div',
        { class: 'sys-row' },
        h('div', null, h('b', null, '处理器'), h('span', { class: 'sr-sub' }, `${cpuMhz} MHz`)),
        renderMiniSpark(cpuPct),
        h('strong', null, `${cpuPct}%`)
      ),
      h(
        'div',
        { class: 'sys-row' },
        h('div', null, h('b', null, '内存'), h('span', { class: 'sr-sub' }, `${Math.round(memUsedKb / 1024)}/${Math.round(memTotalKb / 1024)} MB`)),
        h('span', {
          class: 'mem-ticks',
          style: { background: `linear-gradient(to right, var(--chart-down) ${memPct}%, var(--border) ${memPct}%)` },
        }),
        h('strong', null, `${memPct}%`)
      ),
      h(
        'div',
        { class: 'sys-row' },
        h('div', null, h('b', null, '硬件加速'), h('span', { class: 'sr-sub' }, `ZCAM ${offload.zcam_used ?? ov?.npu?.zcam_used ?? 0}/${offload.zcam_capacity ?? 5120}`)),
        renderMiniSpark(hwRatio.pct ?? 0),
        h('strong', { style: hwFlows > 0 ? null : { fontSize: '12.5px', color: 'var(--amber)' } }, hwFlows > 0 ? `${offload.hw_flows ?? hwFlows} 流` : hwRatio.text)
      ),
      h(
        'div',
        { class: 'thermal-strip' },
        h('div', { class: 'thermal-cell' },
          h('strong', null, thermal.soc_c != null ? Number(thermal.soc_c).toFixed(1) : '--', h('small', null, '°C')),
          h('span', null, '处理器')
        ),
        h('div', { class: 'thermal-cell' },
          h('strong', null, thermal.wifi5_c != null ? Number(thermal.wifi5_c).toFixed(0) : '--', h('small', null, '°C')),
          h('span', null, '5G Wi-Fi')
        ),
        h('div', { class: 'thermal-cell' },
          h('strong', null, thermal.wifi24_c != null ? Number(thermal.wifi24_c).toFixed(0) : '--', h('small', null, '°C')),
          h('span', null, '2.4G Wi-Fi')
        ),
        h('div', { class: 'thermal-cell' },
          h('strong', null, thermal.optical_c != null ? Number(thermal.optical_c).toFixed(1) : '--', h('small', null, '°C')),
          h('span', null, '光模块')
        )
      )
    )
  );

  // Card 4: Physical Ports Panel
  const displayPorts = ports.length ? ports : (npuLive.ports || []);
  const portLabel = (name) => (name === 'pon' ? 'XG-PON' : name.toUpperCase());
  const portSpeedTxt = (p) => {
    if (!p.up) return '未接入';
    const spd = Number(p.speed || 0);
    if (spd >= 10000) return '10 Gbps';
    if (spd >= 2500) return '2.5 Gbps';
    if (spd > 0) return `${spd} Mbps`;
    return p.name === 'pon' ? '10G/2.5G' : '已连接';
  };

  const portsCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '物理网口与光口'),
      h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => navigate('wan/interfaces') }, '查看接口 →')
    ),
    h(
      'div',
      { class: 'ports-grid' },
      ...displayPorts.map((p) =>
        h(
          'div',
          { class: `port-tile ${p.up ? 'is-up' : ''} ${p.name === 'pon' ? 'is-pon' : ''}`.trim() },
          portSvg(p.name === 'pon', Boolean(p.up)),
          h('b', null, portLabel(p.name)),
          h('small', null, portSpeedTxt(p)),
          h('small', { style: { color: 'var(--sub)', fontWeight: 400 } }, p.cap || '')
        )
      )
    )
  );

  // Card 5: Wi-Fi 7 & Hardware Acceleration Summary
  const bands = Array.isArray(wifi.bands) ? wifi.bands : [];
  const b24 = bands[0] || {};
  const b5 = bands[1] || {};
  const accelCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '无线与引擎状态'),
      renderBadge('ok', '全硬件加速')
    ),
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      h(
        'div',
        { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 620 } }, `Wi-Fi 7 MLO · ${wifi7.ssid || '已启用'}`),
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } },
            `2.4G 信道 ${b24.channel || '--'} (${b24.width_mhz || '--'}MHz) · 5G 信道 ${b5.channel || '--'} (${b5.width_mhz || '--'}MHz) · WOE 硬解 ${wifi.stas ?? 0} 台`)
        ),
        renderBadge(wifi7.active ? 'ok' : 'muted', wifi7.active ? '双频并发' : '单频')
      ),
      h(
        'div',
        { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 620 } }, 'NPU 转发与 FullCone NAT'),
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } },
            `硬件流 ${offload.hw_flows ?? hwFlows} · 连接数 ${hwTotal} · 拥塞控制 ${(offload.tcp_cc || 'bbr').toUpperCase()}`)
        ),
        renderBadge(offload.fullcone_active ? 'ok' : 'info', offload.fullcone_active ? 'FullCone' : '标准 NAT')
      ),
      h(
        'div',
        { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 620 } }, '智能低延迟与 IPsec 硬解'),
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } },
            `游戏活跃流 ${lowlat.active_game_flows ?? 0} · AQL ${lowlat.aql_effective || '自动'} · SEC 硬件加密在线`)
        ),
        renderBadge('info', '运行中')
      )
    )
  );

  return h('div', { class: 'home-grid' }, topoCard, trafficCard, sysCard, portsCard, accelCard);
}

async function renderConnectionsSub(ctx) {
  const data = await ctx.api.get('/api/v2/overview/connections?limit=80');
  const rows = data?.connections || [];
  return renderCard(
    `当前活跃连接 (${rows.length} 条)`,
    renderDataTable(
      [
        { key: 'proto', label: '协议', mono: true },
        { key: 'src', label: '源地址', mono: true, render: (r) => `${r.src}:${r.sport}` },
        { key: 'dst', label: '目标地址', mono: true, render: (r) => `${r.dst}:${r.dport}` },
        { key: 'state', label: '状态' },
        {
          key: 'hw_offload',
          label: '转发路径',
          render: (r) => renderBadge(r.hw_offload ? 'ok' : r.sw_offload ? 'info' : 'muted', r.hw_offload ? 'NPU 硬解' : r.sw_offload ? '软件快转' : 'CPU 转发'),
        },
      ],
      rows,
      '当前暂无活跃连接'
    )
  );
}

export async function renderView(ctx, subRoute) {
  const activeTab = subRoute === 'connections' ? 'connections' : 'overview';
  const wrap = h('div', { class: 'stack' });
  const content = h('div', { class: 'stack' });

  const tabs = renderTabs(
    [
      { id: 'overview', label: '运行总览' },
      { id: 'connections', label: '活跃连接' },
    ],
    activeTab,
    (id) => ctx.store.navigate(id === 'overview' ? 'overview' : `overview/${id}`)
  );

  async function paint() {
    while (content.firstChild) content.removeChild(content.firstChild);
    if (activeTab === 'connections') {
      content.appendChild(await renderConnectionsSub(ctx));
    } else {
      let ov = ctx.store.getState().overview;
      try {
        ov = await ctx.api.get('/api/v2/overview');
        ctx.store.setState({ overview: ov });
      } catch (_) {}
      content.appendChild(renderOverviewMain(ov || {}, (r) => ctx.store.navigate(r)));
    }
  }

  wrap.appendChild(tabs);
  wrap.appendChild(content);
  await paint();

  // Gentle 2.5s auto-refresh while Overview tab is open
  if (activeTab === 'overview' && typeof setInterval !== 'undefined') {
    const timer = setInterval(async () => {
      if (!wrap.isConnected) {
        clearInterval(timer);
        return;
      }
      try {
        const fresh = await ctx.api.get('/api/v2/overview');
        ctx.store.setState({ overview: fresh });
        if (wrap.isConnected) {
          while (content.firstChild) content.removeChild(content.firstChild);
          content.appendChild(renderOverviewMain(fresh, (r) => ctx.store.navigate(r)));
        }
      } catch (_) {}
    }, 2500);
  }

  return wrap;
}
