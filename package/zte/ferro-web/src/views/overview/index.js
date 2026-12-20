// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Flagship Overview Dashboard — Live Optical Topology, Bezier Oscilloscope,
// Dual-Core Silicon Telemetry, Latency Health Radar, Active Apps Wall, Inline Clients & Ports.

import {
  h,
  fmtBytes,
  fmtBitRate,
  fmtSpeedPair,
  fmtDuration,
  fmtHwOffloadRatio,
  renderBadge,
  renderCard,
  renderDataTable,
  renderSignalBars,
} from '../../lib/ui-kit.js';
import {
  renderDeviceIconSvg,
  renderAppIconSvg,
  renderPortVisualSvg,
} from '../../lib/icons.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
let svgUid = 0;

// Rolling 90-point live traffic buffer (bps), synced from backend 1 Hz history when present.
let trafficSamples = [];
let cachedRadar = null;
let cachedFttr = null;
let cachedScenario = 'smart';

const SCENARIOS = [
  {
    id: 'smart',
    short: '均衡',
    label: '均衡日常',
    desc: '智能识别业务流量并兼顾吞吐与低延迟',
    payload: { enabled: true, profile: 'smart', aql_mode: 'balanced', tcp_cc: 'bbr' },
  },
  {
    id: 'gaming',
    short: '电竞',
    label: '电竞低延迟',
    desc: '游戏与语音严格高优排队，压低无线空口抖动',
    payload: { enabled: true, profile: 'gaming', aql_mode: 'lowlat', tcp_cc: 'bbr' },
  },
  {
    id: 'throughput',
    short: '影音',
    label: '影音满速',
    desc: '优先保障高码率影音与大文件满带宽转发',
    payload: { enabled: true, profile: 'throughput', aql_mode: 'throughput', tcp_cc: 'bbr' },
  },
  {
    id: 'eco',
    short: '节能',
    label: '节能省电',
    desc: '降低轻载突发整形开销，保持平稳温和运行',
    payload: { enabled: true, profile: 'eco', aql_mode: 'balanced', tcp_cc: 'bbr' },
  },
];

const DEFAULT_PORTS = [
  { name: 'pon', cap: '10G/2.5G', up: false, speed: 0 },
  { name: 'lan1', cap: '2.5G', up: false, speed: 0 },
  { name: 'lan2', cap: '1G', up: false, speed: 0 },
  { name: 'lan3', cap: '1G', up: false, speed: 0 },
  { name: 'lan4', cap: '1G', up: false, speed: 0 },
  { name: 'lan5', cap: '1G', up: false, speed: 0 },
];

function sEl(tag, attrs = {}, ...children) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v != null && v !== false) n.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c == null || c === false) continue;
    if (typeof c === 'object' && c.nodeType) n.appendChild(c);
    else n.appendChild(document.createTextNode(String(c)));
  }
  return n;
}

function clearEl(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

function fmtClock(tsSec) {
  if (!tsSec) return '';
  const d = new Date(Number(tsSec) * 1000);
  if (Number.isNaN(d.getTime())) return '';
  return d.toTimeString().slice(0, 8);
}

function kvRow(label, value, mono = false) {
  return [
    h('dt', null, label),
    h('dd', { class: mono ? 'mono' : null }, value == null || value === '' ? '--' : value),
  ];
}

function renderProgressBar(pct, tone = 'blue') {
  const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
  const bg =
    tone === 'auto'
      ? clamped >= 85
        ? 'var(--red-dot)'
        : clamped >= 65
          ? 'var(--amber-dot)'
          : 'var(--chart-down)'
      : tone === 'green'
        ? 'var(--green-dot)'
        : tone === 'amber'
          ? 'var(--amber-dot)'
          : 'var(--chart-down)';
  return h(
    'div',
    {
      style: {
        width: '100%',
        height: '7px',
        borderRadius: '999px',
        background: 'var(--line)',
        overflow: 'hidden',
      },
    },
    h('div', {
      style: {
        width: `${clamped}%`,
        height: '100%',
        borderRadius: '999px',
        background: bg,
        transition: 'width 0.25s ease',
      },
    })
  );
}

function topoSvg(kind) {
  if (kind === 'globe') {
    return sEl(
      'svg',
      { viewBox: '0 0 24 24' },
      sEl('circle', { cx: 12, cy: 12, r: 9 }),
      sEl('ellipse', { cx: 12, cy: 12, rx: 4, ry: 9 }),
      sEl('path', { d: 'M3 12h18' })
    );
  }
  if (kind === 'fiber') {
    return sEl(
      'svg',
      { viewBox: '0 0 24 24' },
      sEl('path', { d: 'M4 12h4l2-5 4 10 2-5h4' }),
      sEl('circle', { cx: 4, cy: 12, r: 1.5 }),
      sEl('circle', { cx: 20, cy: 12, r: 1.5 })
    );
  }
  if (kind === 'router') {
    return sEl(
      'svg',
      { viewBox: '0 0 24 24' },
      sEl('rect', { x: 2.5, y: 12.5, width: 19, height: 7.5, rx: 2 }),
      sEl('path', { d: 'M6 16.2h.01M10 16.2h.01M14 16.2h4M7.5 12.5V6.5M16.5 12.5V6.5' })
    );
  }
  if (kind === 'wifi') {
    return sEl(
      'svg',
      { viewBox: '0 0 24 24' },
      sEl('path', { d: 'M2.5 8.5a15 15 0 0 1 19 0M5.8 12.2a10 10 0 0 1 12.4 0M9.2 15.8a4.8 4.8 0 0 1 5.6 0' }),
      sEl('circle', { cx: 12, cy: 19.2, r: 1 })
    );
  }
  return sEl(
    'svg',
    { viewBox: '0 0 24 24' },
    sEl('rect', { x: 3, y: 4, width: 18, height: 12, rx: 2 }),
    sEl('path', { d: 'M8 20h8M12 16v4' })
  );
}

function pulseConnector(label, active, color = 'var(--blue)') {
  return h(
    'span',
    { class: 'topo-way', style: { background: active ? 'var(--trace)' : 'var(--border)' } },
    active
      ? sEl(
          'svg',
          {
            viewBox: '0 0 120 8',
            preserveAspectRatio: 'none',
            style: 'position:absolute;inset:-3px 0 0 0;width:100%;height:8px;overflow:visible',
          },
          sEl('line', {
            x1: 0,
            y1: 4,
            x2: 120,
            y2: 4,
            stroke: color,
            'stroke-width': 2.2,
            class: 'pulse-line',
            'vector-effect': 'non-scaling-stroke',
          })
        )
      : null,
    h('em', null, label)
  );
}

// Clamped Catmull-Rom -> Cubic Bezier path (smooth, zero ringing/undershoot)
function buildBezierPath(coords, minY, maxY) {
  if (!coords.length) return '';
  if (coords.length === 1) return `M ${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
  const clamp = (v) => Math.max(minY, Math.min(maxY, v));
  let d = `M ${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
  for (let i = 0; i < coords.length - 1; i++) {
    const p0 = coords[Math.max(0, i - 1)];
    const p1 = coords[i];
    const p2 = coords[i + 1];
    const p3 = coords[Math.min(coords.length - 1, i + 2)];
    const cp1x = p1[0] + (p2[0] - p0[0]) / 6;
    const cp1y = clamp(p1[1] + (p2[1] - p0[1]) / 6);
    const cp2x = p2[0] - (p3[0] - p1[0]) / 6;
    const cp2y = clamp(p2[1] - (p3[1] - p1[1]) / 6);
    d += ` C ${cp1x.toFixed(1)},${cp1y.toFixed(1)} ${cp2x.toFixed(1)},${cp2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
  }
  return d;
}

function syncTrafficSamples(ov) {
  const hist = ov?.traffic_history;
  if (Array.isArray(hist) && hist.length >= 2) {
    trafficSamples = hist.slice(-90).map((p) => ({
      rx: Math.max(0, Number(p.rx_bps || 0)),
      tx: Math.max(0, Number(p.tx_bps || 0)),
      ts: fmtClock(p.ts),
    }));
    return trafficSamples;
  }
  const wan = ov?.home?.wan || {};
  const rx = Math.max(0, Number(wan.rx_bps || 0));
  const tx = Math.max(0, Number(wan.tx_bps || 0));
  const nowStr = new Date().toTimeString().slice(0, 8);
  trafficSamples.push({ rx, tx, ts: nowStr });
  if (trafficSamples.length > 90) trafficSamples.shift();
  return trafficSamples;
}

function renderTrafficOscilloscope(samples, hoverState) {
  const pts =
    samples.length >= 2
      ? samples
      : [
          { rx: samples[0]?.rx || 0, tx: samples[0]?.tx || 0, ts: '' },
          { rx: samples[0]?.rx || 0, tx: samples[0]?.tx || 0, ts: '' },
        ];

  const W = 600;
  const H = 148;
  const padT = 16;
  const padB = 10;
  const uid = ++svgUid;
  const gDown = `ferroDlGrad${uid}`;
  const gUp = `ferroUlGrad${uid}`;

  let peakRx = 0;
  let peakRxIdx = 0;
  let peakTx = 0;
  let peakTxIdx = 0;
  for (let i = 0; i < pts.length; i++) {
    if (pts[i].rx >= peakRx) {
      peakRx = pts[i].rx;
      peakRxIdx = i;
    }
    if (pts[i].tx >= peakTx) {
      peakTx = pts[i].tx;
      peakTxIdx = i;
    }
  }
  const maxVal = Math.max(256_000, peakRx * 1.18, peakTx * 1.18);
  const xAt = (i) => (pts.length <= 1 ? 0 : (i / (pts.length - 1)) * W);
  const yAt = (v) => padT + (1 - Math.min(1, v / maxVal)) * (H - padT - padB);

  const dlCoords = pts.map((p, i) => [xAt(i), yAt(p.rx)]);
  const ulCoords = pts.map((p, i) => [xAt(i), yAt(p.tx)]);

  const dlLine = buildBezierPath(dlCoords, padT, H - padB);
  const dlArea = `${dlLine} L ${W},${H} L 0,${H} Z`;
  const ulLine = buildBezierPath(ulCoords, padT, H - padB);
  const ulArea = `${ulLine} L ${W},${H} L 0,${H} Z`;

  const scaleTop = fmtSpeedPair(maxVal);
  const scaleMid = fmtSpeedPair(maxVal / 2);

  const tip = h('div', { class: 'chart-tip', style: { display: 'none' } });
  const guideV = sEl('line', {
    x1: 0,
    y1: padT,
    x2: 0,
    y2: H - padB,
    stroke: '#64748b',
    'stroke-width': 1,
    'stroke-dasharray': '3,3',
    style: 'display:none',
  });
  const guideH = sEl('line', {
    x1: 0,
    y1: 0,
    x2: W,
    y2: 0,
    stroke: '#94a3b8',
    'stroke-width': 0.8,
    'stroke-dasharray': '2,4',
    opacity: '0.6',
    style: 'display:none',
  });
  const dotDl = sEl('circle', {
    cx: 0,
    cy: 0,
    r: 4.2,
    fill: '#2474ff',
    stroke: '#ffffff',
    'stroke-width': 2,
    style: 'display:none',
  });
  const dotUl = sEl('circle', {
    cx: 0,
    cy: 0,
    r: 3.6,
    fill: '#0db597',
    stroke: '#ffffff',
    'stroke-width': 1.8,
    style: 'display:none',
  });

  const peakNodes = [];
  if (peakRx > 0) {
    const px = dlCoords[peakRxIdx][0];
    const py = dlCoords[peakRxIdx][1];
    peakNodes.push(
      sEl('circle', { cx: px, cy: py, r: 5.5, fill: 'rgba(36,116,255,0.2)' }),
      sEl('circle', { cx: px, cy: py, r: 2.8, fill: '#2474ff' })
    );
  }
  if (peakTx > 0) {
    const px = ulCoords[peakTxIdx][0];
    const py = ulCoords[peakTxIdx][1];
    peakNodes.push(sEl('circle', { cx: px, cy: py, r: 2.5, fill: '#0db597' }));
  }

  const svg = sEl(
    'svg',
    { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none' },
    sEl(
      'defs',
      {},
      sEl(
        'linearGradient',
        { id: gDown, x1: '0', y1: '0', x2: '0', y2: '1' },
        sEl('stop', { offset: '0%', 'stop-color': '#2474ff', 'stop-opacity': '0.26' }),
        sEl('stop', { offset: '100%', 'stop-color': '#2474ff', 'stop-opacity': '0.01' })
      ),
      sEl(
        'linearGradient',
        { id: gUp, x1: '0', y1: '0', x2: '0', y2: '1' },
        sEl('stop', { offset: '0%', 'stop-color': '#0db597', 'stop-opacity': '0.22' }),
        sEl('stop', { offset: '100%', 'stop-color': '#0db597', 'stop-opacity': '0.01' })
      )
    ),
    sEl('line', { x1: 0, y1: padT, x2: W, y2: padT, stroke: 'var(--line)', 'stroke-width': 1, 'stroke-dasharray': '4,4' }),
    sEl('line', { x1: 0, y1: H * 0.5, x2: W, y2: H * 0.5, stroke: 'var(--line)', 'stroke-width': 1, 'stroke-dasharray': '4,4' }),
    sEl('line', { x1: 0, y1: H - padB, x2: W, y2: H - padB, stroke: 'var(--line)', 'stroke-width': 1 }),
    sEl('path', { d: dlArea, fill: `url(#${gDown})` }),
    sEl('path', { d: ulArea, fill: `url(#${gUp})` }),
    sEl('path', { d: dlLine, fill: 'none', stroke: 'var(--chart-down)', 'stroke-width': 2.4, 'vector-effect': 'non-scaling-stroke' }),
    sEl('path', { d: ulLine, fill: 'none', stroke: 'var(--chart-up)', 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke' }),
    ...peakNodes,
    guideV,
    guideH,
    dotDl,
    dotUl
  );

  const scaleOverlay = h(
    'div',
    {
      style: {
        position: 'absolute',
        left: '6px',
        top: '2px',
        bottom: '6px',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        pointerEvents: 'none',
        fontSize: '10.5px',
        color: 'var(--sub)',
      },
      class: 'mono',
    },
    h('span', null, `${scaleTop.val} ${scaleTop.unit}`),
    h('span', null, `${scaleMid.val} ${scaleMid.unit}`),
    h('span', null, '0')
  );

  const box = h('div', { class: 'chart-box' }, svg, scaleOverlay, tip);
  box.addEventListener('mousemove', (ev) => {
    if (hoverState) hoverState.active = true;
    const rect = box.getBoundingClientRect ? box.getBoundingClientRect() : null;
    if (!rect || !rect.width) return;
    const ratio = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
    const idx = Math.min(pts.length - 1, Math.round(ratio * (pts.length - 1)));
    const p = pts[idx];
    const d = fmtSpeedPair(p.rx);
    const u = fmtSpeedPair(p.tx);
    const cx = dlCoords[idx][0];
    const cyDl = dlCoords[idx][1];
    const cyUl = ulCoords[idx][1];

    guideV.setAttribute('x1', String(cx));
    guideV.setAttribute('x2', String(cx));
    guideV.style.display = '';
    guideH.setAttribute('y1', String(cyDl));
    guideH.setAttribute('y2', String(cyDl));
    guideH.style.display = '';
    dotDl.setAttribute('cx', String(cx));
    dotDl.setAttribute('cy', String(cyDl));
    dotDl.style.display = '';
    dotUl.setAttribute('cx', String(cx));
    dotUl.setAttribute('cy', String(cyUl));
    dotUl.style.display = '';

    tip.textContent = `↓ ${d.val} ${d.unit} · ↑ ${u.val} ${u.unit}${p.ts ? ` · ${p.ts}` : ''}`;
    tip.style.display = '';
  });
  box.addEventListener('mouseleave', () => {
    if (hoverState) hoverState.active = false;
    guideV.style.display = 'none';
    guideH.style.display = 'none';
    dotDl.style.display = 'none';
    dotUl.style.display = 'none';
    tip.style.display = 'none';
  });

  return { box, peakRx, peakTx };
}

function thermalToneColor(val) {
  if (val == null || Number.isNaN(Number(val))) return 'var(--muted)';
  const t = Number(val);
  if (t >= 82) return 'var(--red)';
  if (t >= 70) return 'var(--amber)';
  if (t >= 56) return 'var(--blue)';
  return 'var(--green)';
}

function renderThermalCell(label, val, decimals = 1) {
  const num = val != null && !Number.isNaN(Number(val)) ? Number(val) : null;
  const color = thermalToneColor(num);
  return h(
    'div',
    { class: 'thermal-cell' },
    h('strong', { style: { color } }, num != null ? num.toFixed(decimals) : '--', h('small', null, '°C')),
    h('span', null, label),
    h('div', {
      style: {
        width: '30px',
        height: '3px',
        borderRadius: '999px',
        margin: '6px auto 0',
        background: num != null ? color : 'var(--border)',
        opacity: num != null ? '0.85' : '0.45',
      },
    })
  );
}

// Parse active apps from kernel per-MAC snapshot (`sqm_live.active_apps`), falling back to `app_hits`.
function splitAppName(rawName, explicitAppName) {
  const full = String(rawName || '').trim();
  const explicit = String(explicitAppName || '').trim();
  let catName = '';
  let appName = explicit || full;
  const sepIdx = full.indexOf(' · ');
  if (sepIdx > 0) {
    catName = full.slice(0, sepIdx).trim();
    if (!explicit) appName = full.slice(sepIdx + 3).trim() || full;
  }
  return { appName: appName.trim(), catName: catName || '网络应用' };
}

function normalizeAppDevices(rawDevices) {
  if (!Array.isArray(rawDevices)) return [];
  const out = [];
  for (const d of rawDevices) {
    if (!d || typeof d !== 'object') continue;
    const name = String(d.name || d.hostname || d.ip || d.mac || '').trim();
    if (!name) continue;
    out.push({
      name,
      ip: String(d.ip || '').trim(),
      mac: String(d.mac || '').trim(),
      bytes: Math.max(0, Number(d.bytes || 0)),
      hits: Math.max(0, Number(d.hits || 0)),
      activeSec: Math.max(0, Number(d.active_sec || 0)),
    });
  }
  return out;
}

function aggregateActiveApps(ov) {
  const rich = Array.isArray(ov?.sqm_live?.active_apps) ? ov.sqm_live.active_apps : [];
  if (rich.length > 0) {
    const out = [];
    for (const item of rich) {
      const { appName, catName } = splitAppName(item?.name, item?.app_name);
      if (!appName) continue;
      const devices = normalizeAppDevices(item?.devices);
      const deviceCount = item?.device_count != null ? Math.max(0, Number(item.device_count)) : devices.length;
      const primaryDevice = String(item?.primary_device || devices[0]?.name || '').trim();
      out.push({
        name: appName,
        catName,
        catId: Number(item?.cat_id || 0),
        appId: Number(item?.app_id || 0),
        hits: Math.max(0, Number(item?.hits || 0)),
        bytes: Math.max(0, Number(item?.bytes || 0)),
        activeSec: Math.max(0, Number(item?.active_sec || 0)),
        primaryDevice,
        deviceCount,
        devices,
      });
    }
    return out.slice(0, 12);
  }

  const raw = Array.isArray(ov?.sqm_live?.app_hits) ? ov.sqm_live.app_hits : [];
  const byName = new Map();
  for (const item of raw) {
    const { appName, catName } = splitAppName(item?.name, item?.app_name);
    if (!appName) continue;
    const hits = Math.max(0, Number(item?.hits || 0));
    const bytes = Math.max(0, Number(item?.bytes || 0));
    const catId = Number(item?.cat_id || 0);
    const devices = normalizeAppDevices(item?.devices);
    const prev = byName.get(appName);
    if (prev) {
      prev.hits += hits;
      prev.bytes += bytes;
      if (!prev.catId && catId) prev.catId = catId;
      if (prev.catName === '网络应用' && catName !== '网络应用') prev.catName = catName;
    } else {
      const deviceCount = item?.device_count != null ? Math.max(0, Number(item.device_count)) : devices.length;
      const primaryDevice = String(item?.primary_device || devices[0]?.name || '').trim();
      byName.set(appName, {
        name: appName,
        catName,
        catId,
        appId: Number(item?.app_id || 0),
        hits,
        bytes,
        activeSec: Math.max(0, Number(item?.active_sec || 0)),
        primaryDevice,
        deviceCount,
        devices,
      });
    }
  }
  return [...byName.values()].sort((a, b) => (b.bytes - a.bytes) || (b.hits - a.hits)).slice(0, 12);
}

function formatAppDeviceLabel(app) {
  if (!app || app.deviceCount <= 0 || !app.primaryDevice) return '本机网关';
  if (app.deviceCount === 1) return app.primaryDevice;
  return `${app.primaryDevice} 等 ${app.deviceCount} 台`;
}

function formatAppTooltip(app) {
  if (!app || app.deviceCount <= 0) return `${app?.name || '应用'} · 本机网关`;
  const names = (app.devices || []).map((d) => d.name || d.ip).filter(Boolean);
  if (names.length > 1) return `${app.name} · 使用设备（${app.deviceCount} 台）：${names.join('、')}`;
  return `${app.name} · ${names[0] || app.primaryDevice}`;
}

function pingPulseSvg() {
  return sEl(
    'svg',
    {
      viewBox: '0 0 16 16',
      style:
        'width:11px;height:11px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;display:block',
    },
    sEl('path', { d: 'M1.5 8.5h2.7l1.7-4.5 2.4 8 1.9-3.5h4.3' })
  );
}

function portDisplayName(name) {
  if (name === 'pon') return '上联 XG-PON';
  if (name === 'fttr' || name === 'fttr0') return '下联 FTTR PON';
  if (name === 'sfp') return 'SFP 2.5G 光口';
  if (name === 'lan1') return 'LAN1 (2.5G)';
  return String(name || '').toUpperCase();
}

function portShortLabel(p) {
  if (p.label) return p.label;
  if (p.name === 'pon') return 'XG-PON';
  if (p.name === 'fttr' || p.name === 'fttr0') return 'FTTR PON';
  if (p.name === 'sfp') return 'SFP';
  return String(p.name || '').toUpperCase();
}

function portSpeedLabel(p) {
  if (p?.sub) return p.sub;
  if (!p?.up) return '未接入';
  const spd = Number(p.speed || 0);
  if (spd >= 10000) return '10 Gbps';
  if (spd >= 2500) return '2.5 Gbps';
  if (spd >= 1000) return '1 Gbps';
  if (spd > 0) return `${spd} Mbps`;
  return p.name === 'pon' ? '10G/2.5G' : '已连接';
}

// Build complete, hardware-accurate physical port list (XG-PON + FTTR OLT + SFP Combo + LAN1..5).
function buildPhysicalPorts(ctx, ov, fttrData) {
  const home = ov?.home || {};
  const npu = home.npu || {};
  const pon = home.pon || {};
  const rawPorts =
    Array.isArray(home.ports) && home.ports.length
      ? home.ports
      : Array.isArray(ov?.npu_live?.ports) && ov.npu_live.ports.length
        ? ov.npu_live.ports
        : DEFAULT_PORTS;

  const byName = Object.create(null);
  for (const p of rawPorts) {
    if (p && p.name) byName[String(p.name).toLowerCase()] = p;
  }

  const boardId = String(ov?.board_id || ctx?.board?.board_id || '').toLowerCase();
  const hasSfp = Boolean(npu.sfp_combo) || (boardId === 'g100s-17n3' && npu.sfp_combo !== false);
  const sfpActive = hasSfp && Boolean(npu.sfp_active);
  const sfpPresent = hasSfp && Boolean(npu.sfp_present);
  const supportsFttr =
    boardId !== 'g100p-17n6' &&
    (fttrData?.capabilities?.supported === true ||
      Boolean(fttrData?.olt_live) ||
      fttrData?.capabilities?.supported !== false);

  const out = [];

  // 1. Uplink XG-PON optical port
  const ponRec = byName.pon || DEFAULT_PORTS[0];
  const ponUp = Boolean(ponRec.up || pon.state_num === 5);
  out.push({
    ...ponRec,
    name: 'pon',
    label: 'XG-PON',
    up: ponUp,
    cap: ponRec.cap || '10G/2.5G',
    sub: ponUp ? (pon.state_num === 5 ? '10G · O5' : portSpeedLabel({ ...ponRec, up: true })) : '未接入',
  });

  // 2. Downlink FTTR PON (fttr0 / UX3326S OLT optical port)
  if (supportsFttr) {
    const olt = fttrData?.olt_live || null;
    const mod = olt?.['光模块'] || {};
    const runState = String(olt?.['运行状态'] || '').toLowerCase();
    const running = runState === 'running';
    const onlineOnus = Number(olt?.['在线从光猫数'] ?? 0);
    const totalOnus = Number(olt?.['已登记从光猫总数'] ?? 0);
    const fttrUp = running && onlineOnus > 0;
    const fttrSub = olt
      ? fttrUp
        ? `在线 ${onlineOnus} 台`
        : running
          ? '待机 · 无从猫'
          : '已停用'
      : '未采集';
    out.push({
      name: 'fttr0',
      label: 'FTTR PON',
      up: fttrUp,
      running,
      cap: mod['光模块型号'] ? `下联 · ${mod['光模块型号']}` : '2.5G 下联光口',
      sub: fttrSub,
      speed: fttrUp ? 2500 : 0,
      fttrOlt: olt,
      fttrMod: mod,
      onlineOnus,
      totalOnus,
    });
  }

  // 3. Dedicated SFP 2.5G Combo cage card (shared mux with LAN1 on G100S-17N3)
  const l1Rec = byName.lan1 || DEFAULT_PORTS[1];
  const l1Up = Boolean(l1Rec.up);
  const l1Spd = Number(l1Rec.speed || 0);
  if (hasSfp) {
    const sfpUp = sfpActive && l1Up;
    const sfpSub = sfpActive
      ? portSpeedLabel({ ...l1Rec, up: sfpUp, speed: l1Spd })
      : l1Up
        ? 'LAN1 占用'
        : sfpPresent
          ? '已插模块'
          : '未接入';
    out.push({
      name: 'sfp',
      label: 'SFP',
      up: sfpUp,
      present: sfpPresent,
      sfpActive,
      lan1Occupied: !sfpActive && l1Up,
      cap: '2.5G 光电复用',
      sub: sfpSub,
      speed: sfpUp ? l1Spd : 0,
      duplex: sfpUp ? l1Rec.duplex || 'full' : '',
      rx_bps: sfpUp ? l1Rec.rx_bps : 0,
      tx_bps: sfpUp ? l1Rec.tx_bps : 0,
      rx_bytes: sfpUp ? l1Rec.rx_bytes : 0,
      tx_bytes: sfpUp ? l1Rec.tx_bytes : 0,
    });
  }

  // 4. LAN1 (2.5G) .. LAN5 (1G)
  for (let n = 1; n <= 5; n++) {
    const nm = `lan${n}`;
    const rec = byName[nm] || DEFAULT_PORTS[n] || { name: nm, cap: n === 1 ? '2.5G' : '1G', up: false, speed: 0 };
    const isLan1SfpMuted = n === 1 && sfpActive;
    const up = isLan1SfpMuted ? false : Boolean(rec.up);
    out.push({
      ...rec,
      name: nm,
      label: `LAN${n}`,
      up,
      sfpOccupied: isLan1SfpMuted,
      cap: n === 1 && hasSfp ? '2.5G 光电复用' : rec.cap || (n === 1 ? '2.5G' : '1G'),
      sub: isLan1SfpMuted ? 'SFP 占用' : portSpeedLabel({ ...rec, up }),
      speed: up ? Number(rec.speed || 0) : 0,
      rx_bps: up ? rec.rx_bps : 0,
      tx_bps: up ? rec.tx_bps : 0,
    });
  }

  return out;
}

function openNodeModal(ctx, kind, ov) {
  const home = ov?.home || {};
  const pon = home.pon || {};
  const wan = home.wan || {};
  const cpu = home.cpu || {};
  const mem = home.memory || {};
  const offload = ov?.npu_live?.offload || {};
  const wifi7 = ov?.wifi7_live?.mlo || {};
  const hwTotal = offload.conntrack_total ?? ov?.npu?.ct_total ?? 0;
  const hwFlows = offload.conntrack_hw ?? ov?.npu?.ct_hw_offload ?? 0;
  const ddrFlows = offload.hw_flows ?? hwFlows;
  const hwRatio = fmtHwOffloadRatio(hwFlows, hwTotal);

  if (kind === 'internet') {
    const dl = fmtSpeedPair(wan.rx_bps || 0);
    const ul = fmtSpeedPair(wan.tx_bps || 0);
    ctx.store.openModal(
      '宽带与互联网链路',
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('连接状态', home.internet?.up ?? wan.up ? '宽带在线' : '未连接'),
        ...kvRow('出口接口', wan.ifname || 'PPPoE', true),
        ...kvRow('当前下行 / 上行', `${dl.val} ${dl.unit} / ${ul.val} ${ul.unit}`, true),
        ...kvRow('累计接收 / 发送', `${fmtBytes(wan.rx_bytes)} / ${fmtBytes(wan.tx_bytes)}`, true),
        ...kvRow('外网参考延迟', wan.rtt_ms != null ? `${Number(wan.rtt_ms).toFixed(1)} ms` : '--', true)
      ),
      h(
        'div',
        { class: 'row' },
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-primary',
            onClick: () => {
              ctx.store.closeModal();
              ctx.store.navigate('wan/interfaces');
            },
          },
          '前往网络接口 →'
        ),
        h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭')
      )
    );
    return;
  }

  if (kind === 'pon') {
    ctx.store.openModal(
      'XG-PON 光路实况',
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('光路状态', pon.state_num === 5 ? 'O5 正常上线' : pon.state || '等待注册'),
        ...kvRow('制式模式', (pon.mode || 'XG-PON').toUpperCase(), true),
        ...kvRow('接收光功率 (RX)', pon.rx_dbm != null ? `${Number(pon.rx_dbm).toFixed(2)} dBm` : '--', true),
        ...kvRow('发射光功率 (TX)', pon.tx_dbm != null ? `${Number(pon.tx_dbm).toFixed(2)} dBm` : '--', true),
        ...kvRow('激光偏置电流', pon.bias_ma != null ? `${Number(pon.bias_ma).toFixed(2)} mA` : '--', true),
        ...kvRow('局端 OLT 厂商', pon.olt_vendor || '--', true),
        ...kvRow('ONU-ID / EqD', `${pon.onu_id || '--'} / ${pon.eqd ?? '--'}`, true)
      ),
      h(
        'div',
        { class: 'row' },
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-primary',
            onClick: () => {
              ctx.store.closeModal();
              ctx.store.navigate('wan/pon');
            },
          },
          '查看光模块与 PON →'
        ),
        h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭')
      )
    );
    return;
  }

  ctx.store.openModal(
    `${home.device?.model || ctx.board?.model || '铁核光网关'} 硬件概览`,
    h(
      'div',
      { class: 'stack' },
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('设备型号', home.device?.model || ctx.board?.model || 'G100S-17N3', true),
        ...kvRow('系统内核', home.device?.kernel || '--', true),
        ...kvRow('连续运行', home.device?.uptime_sec != null ? fmtDuration(home.device.uptime_sec) : '--'),
        ...kvRow(
          '双核处理器',
          `CPU0 ${cpu.cpu0_pct ?? 0}% (${cpu.cpu0_khz ? Math.round(cpu.cpu0_khz / 1000) : 1200}MHz) · CPU1 ${cpu.cpu1_pct ?? 0}% (${cpu.cpu1_khz ? Math.round(cpu.cpu1_khz / 1000) : 1200}MHz)`,
          true
        ),
        ...kvRow('可用内存', mem.avail_kb ? `${Math.round(mem.avail_kb / 1024)} MB / ${Math.round((mem.total_kb || 0) / 1024)} MB` : '--', true),
        ...kvRow(
          '硬件加速状态',
          hwFlows > 0
            ? `DDR 硬件流 ${ddrFlows} 流 · 片上 ZCAM ${offload.zcam_used ?? ov?.npu?.zcam_used ?? 0}/${offload.zcam_capacity ?? 5120}`
            : hwRatio.text,
          true
        ),
        ...kvRow('Wi-Fi 7 MLO', wifi7.active ? `双频并发 (${wifi7.ssid || '已开启'})` : '单频 / 未启用'),
        ...kvRow('NAT 模式', offload.fullcone_active ? 'FullCone 硬件转发' : '标准 NAT')
      )
    ),
    h(
      'div',
      { class: 'row' },
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-primary',
          onClick: () => {
            ctx.store.closeModal();
            ctx.store.navigate('traffic/qos');
          },
        },
        '前往流控与加速 →'
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'btn',
          onClick: () => {
            ctx.store.closeModal();
            ctx.store.navigate('lab/blackbox');
          },
        },
        '硬件诊断 →'
      ),
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭')
    )
  );
}

function openPortModal(ctx, port, ov) {
  const pon = ov?.home?.pon || {};
  const npu = ov?.home?.npu || {};
  const isPon = port.name === 'pon';
  const isFttr = port.name === 'fttr' || port.name === 'fttr0';
  const isSfp = port.name === 'sfp';
  const rxP = fmtSpeedPair(port.rx_bps || 0);
  const txP = fmtSpeedPair(port.tx_bps || 0);

  let rows;
  let targetRoute = 'wan/interfaces';
  let targetLabel = '前往网络接口 →';

  if (isFttr) {
    const olt = port.fttrOlt || null;
    const mod = port.fttrMod || {};
    const laserRaw = olt ? olt['下行激光已开启'] : null;
    const laserTxt = laserRaw === true ? '已开启' : laserRaw === false ? '已关闭' : '未采集 / 停用';
    rows = [
      ...kvRow('端口名称', '下联 FTTR PON (fttr0)', true),
      ...kvRow('工作制式', olt?.['制式名称'] || 'GPON（2.5G 下行 / 1.25G 上行）'),
      ...kvRow('运行状态', olt ? (port.running ? '运行中' : '已停用') : '未采集'),
      ...kvRow('下行激光状态', laserTxt),
      ...kvRow('在线 / 登记从光猫', olt ? `${port.onlineOnus ?? 0} 台在线 / ${port.totalOnus ?? 0} 台登记` : '未采集', true),
      ...kvRow('光模块型号', mod['光模块型号'] || 'UX3326S', true),
      ...kvRow('发射 / 接收光功率', mod['发射光功率dBm'] != null ? `${Number(mod['发射光功率dBm']).toFixed(2)} dBm / ${mod['接收光功率dBm'] != null ? Number(mod['接收光功率dBm']).toFixed(2) : '--'} dBm` : '--', true),
      ...kvRow('温度 / 电压 / 偏流', mod['模块温度C'] != null ? `${Number(mod['模块温度C']).toFixed(1)} °C · ${mod['供电电压V'] ?? '--'} V · ${mod['偏置电流mA'] ?? '--'} mA` : '--', true),
    ];
    targetRoute = 'wireless/fttr';
    targetLabel = '前往 FTTR 从光猫 →';
  } else if (isSfp) {
    rows = [
      ...kvRow('端口名称', 'SFP 2.5G 光口（光电复用）', true),
      ...kvRow('复用架构', 'ZX279201 2.5G SFP / LAN1 光电复用通道'),
      ...kvRow('光模块在位', port.present ? '已检测到 SFP 模块' : '未插入模块'),
      ...kvRow('当前激活介质', port.sfpActive ? 'SFP 光口激活' : port.lan1Occupied ? 'LAN1 电口占用中' : 'LAN1 电口默认待机'),
      ...kvRow('链路状态', port.up ? '已连接' : port.sub || '未接入'),
      ...kvRow('协商速率', port.up ? portSpeedLabel(port) : '--', true),
      ...kvRow('实时收发速率', port.up ? `↓ ${rxP.val} ${rxP.unit} / ↑ ${txP.val} ${txP.unit}` : '--', true),
      ...kvRow('累计收发流量', port.up ? `${fmtBytes(port.rx_bytes)} / ${fmtBytes(port.tx_bytes)}` : '--', true),
    ];
  } else {
    rows = [
      ...kvRow('端口名称', portDisplayName(port.name), true),
      ...kvRow('硬件规格', port.cap || (isPon ? '10G/2.5G' : '千兆以太网'), true),
      ...kvRow('链路状态', port.up ? '已连接' : port.sfpOccupied ? 'SFP 光口占用中' : '未接入'),
      ...kvRow('协商速率', portSpeedLabel(port), true),
      ...kvRow('双工模式', port.duplex === 'full' ? '全双工' : port.duplex === 'half' ? '半双工' : port.up ? '自动协商' : '--'),
      ...kvRow('实时收发速率', port.up ? `↓ ${rxP.val} ${rxP.unit} / ↑ ${txP.val} ${txP.unit}` : '--', true),
      ...kvRow('累计收发流量', `${fmtBytes(port.rx_bytes)} / ${fmtBytes(port.tx_bytes)}`, true),
    ];
    if (isPon) {
      rows.push(
        ...kvRow('光路状态', pon.state_num === 5 ? 'O5 正常上线' : pon.state || '--'),
        ...kvRow('接收 / 发射光功率', pon.rx_dbm != null ? `${Number(pon.rx_dbm).toFixed(2)} dBm / ${pon.tx_dbm != null ? Number(pon.tx_dbm).toFixed(2) : '--'} dBm` : '--', true),
        ...kvRow('OLT 厂商', pon.olt_vendor || '--', true)
      );
      targetRoute = 'wan/pon';
      targetLabel = '前往光模块设置 →';
    } else if (port.name === 'lan1' && npu.sfp_combo) {
      rows.push(...kvRow('2.5G 光电复用口', npu.sfp_active ? '当前由 SFP 光口占用' : '当前使用 RJ45 电口'));
    }
  }

  ctx.store.openModal(
    `物理端口详情 · ${portDisplayName(port.name)}`,
    h(
      'div',
      { class: 'stack' },
      h(
        'div',
        { class: 'row', style: { justifyContent: 'center', padding: '6px 0' } },
        renderPortVisualSvg(port.name, Boolean(port.up), port.speed, {
          running: port.running,
          present: port.present,
        }),
        renderBadge(port.up ? (isPon ? 'info' : 'ok') : port.running ? 'info' : 'muted', portSpeedLabel(port))
      ),
      h('dl', { class: 'kv-list' }, ...rows)
    ),
    h(
      'div',
      { class: 'row' },
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-primary',
          onClick: () => {
            ctx.store.closeModal();
            ctx.store.navigate(targetRoute);
          },
        },
        targetLabel
      ),
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭')
    )
  );
}

function openAppModal(ctx, app) {
  const devs = Array.isArray(app.devices) ? app.devices : [];
  const devSummary = app.deviceCount > 0 ? `${app.deviceCount} 台活跃设备` : '本机网关';
  const subTxt = `${app.catName} · ${devSummary}${app.bytes > 0 ? ` · ${fmtBytes(app.bytes)}` : ''}`;

  const devSection = devs.length
    ? h(
        'div',
        { class: 'app-dev-list' },
        ...devs.map((d) =>
          h(
            'div',
            { class: 'app-dev-row' },
            h(
              'div',
              { class: 'adr-main' },
              renderDeviceIconSvg(d.name, 'wifi', false),
              h(
                'div',
                { style: { minWidth: 0 } },
                h('div', { class: 'adr-name' }, d.name),
                d.ip || d.mac
                  ? h('div', { class: 'adr-sub mono' }, [d.ip, d.mac].filter(Boolean).join(' · '))
                  : null
              )
            ),
            h('span', { class: 'adr-stat mono' }, d.bytes > 0 ? fmtBytes(d.bytes) : '活跃中')
          )
        )
      )
    : h(
        'div',
        { class: 'empty-box' },
        '当前由本机网关发起或暂未归属到具体局域网终端'
      );

  ctx.store.openModal(
    `活跃应用 · ${app.name}`,
    h(
      'div',
      { class: 'stack' },
      h(
        'div',
        { class: 'row', style: { alignItems: 'center', gap: '14px' } },
        renderAppIconSvg(app.name, app.catId),
        h(
          'div',
          null,
          h('div', { style: { fontSize: '16px', fontWeight: 700 } }, app.name),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)', marginTop: '2px' } }, subTxt)
        )
      ),
      devSection
    ),
    h(
      'div',
      { class: 'row' },
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-primary',
          onClick: () => {
            ctx.store.closeModal();
            ctx.store.navigate('traffic/apps');
          },
        },
        '应用流控管理 →'
      ),
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭')
    )
  );
}

function openClientQuickModal(ctx, client, onUpdated) {
  const isReplay = ctx.api.isReplayMode();
  const displayName = client.hostname && client.hostname !== '*' ? client.hostname : client.mac || '在线终端';
  const curDlMbps = client.download_bit_s > 0 ? Math.round(client.download_bit_s / 1_000_000) : 0;
  const curUlMbps = client.upload_bit_s > 0 ? Math.round(client.upload_bit_s / 1_000_000) : 0;

  const dlInput = h('input', {
    class: 'input mono',
    type: 'number',
    min: '0',
    max: '2500',
    step: '1',
    value: String(curDlMbps),
    placeholder: '0 表示不限速',
    disabled: isReplay,
  });
  const ulInput = h('input', {
    class: 'input mono',
    type: 'number',
    min: '0',
    max: '2500',
    step: '1',
    value: String(curUlMbps),
    placeholder: '0 表示不限速',
    disabled: isReplay,
  });

  const presets = [
    { label: '不限速', dl: 0, ul: 0 },
    { label: '10M', dl: 10, ul: 5 },
    { label: '50M', dl: 50, ul: 20 },
    { label: '100M', dl: 100, ul: 40 },
    { label: '200M', dl: 200, ul: 80 },
  ];

  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      disabled: isReplay || !client.mac,
      onClick: async () => {
        if (!client.mac) return;
        const dlMbps = Math.max(0, Number(dlInput.value || 0));
        const ulMbps = Math.max(0, Number(ulInput.value || 0));
        saveBtn.disabled = true;
        saveBtn.textContent = '正在下发…';
        try {
          if (dlMbps === 0 && ulMbps === 0) {
            await ctx.api.del(`/api/v2/traffic/limits?mac=${encodeURIComponent(client.mac)}`);
            ctx.store.toast(`已取消 ${displayName} 的硬件限速`, 'ok');
          } else {
            await ctx.api.post('/api/v2/traffic/limits', {
              mac: client.mac,
              download_bit_s: Math.round(dlMbps * 1_000_000),
              upload_bit_s: Math.round(ulMbps * 1_000_000),
              online: true,
            });
            ctx.store.toast(`已为 ${displayName} 应用硬件限速（↓${dlMbps}M / ↑${ulMbps}M）`, 'ok');
          }
          ctx.store.closeModal();
          if (typeof onUpdated === 'function') onUpdated();
        } catch (err) {
          if (err && typeof err.isSlotExhausted === 'function' && err.isSlotExhausted()) {
            ctx.store.toast('32 个硬件限速槽位已满，请先释放其他设备的限速规则', 'warn');
          } else {
            ctx.store.toast(`限速下发失败：${err?.message || err}`, 'danger');
          }
          saveBtn.disabled = false;
          saveBtn.textContent = '保存硬件限速';
        }
      },
    },
    '保存硬件限速'
  );

  const isWifi = client.access_type === 'wireless' || client.access === 'MLO' || Boolean(client.wifi_standard) || client.signal_dbm != null;
  const linkTxt =
    client.rx_rate_mbps != null || client.tx_rate_mbps != null
      ? `↓ ${client.rx_rate_mbps ?? '--'} / ↑ ${client.tx_rate_mbps ?? '--'} Mbps`
      : client.rx_bit_s || client.tx_bit_s
        ? `${fmtBitRate(client.rx_bit_s)} / ${fmtBitRate(client.tx_bit_s)}`
        : '--';

  ctx.store.openModal(
    `终端详情与快捷限速 · ${displayName}`,
    h(
      'div',
      { class: 'stack' },
      h(
        'div',
        { class: 'row', style: { alignItems: 'center', gap: '12px' } },
        renderDeviceIconSvg(displayName, isWifi ? 'wifi' : 'wired', Boolean(client.mld_sta || client.access === 'MLO')),
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 700, fontSize: '15.5px' } }, displayName),
          h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `${client.ip || '--'} · ${client.mac || '--'}`)
        ),
        client.blocked ? renderBadge('danger', '已断网') : renderBadge('ok', '在线')
      ),
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('接入方式', client.wifi_standard || (client.mld_sta || client.access === 'MLO' ? 'Wi-Fi 7 MLO' : isWifi ? '无线 Wi-Fi' : '有线网口')),
        ...kvRow('信号强度', client.signal_dbm != null ? `${client.signal_dbm} dBm${client.snr != null ? ` (信噪比 ${client.snr})` : ''}` : isWifi ? '已关联' : '有线直连', true),
        ...kvRow('协商速率', linkTxt, true),
        ...kvRow('活跃连接 / 硬件加速', `${client.active_conns ?? 0} 条 · 硬解 ${client.hw_offload_conns ?? 0} 条`, true),
        ...kvRow('当前限速', curDlMbps || curUlMbps ? `↓ ${curDlMbps} Mbps / ↑ ${curUlMbps} Mbps` : '未限速', true)
      ),
      h(
        'div',
        { style: { borderTop: '1px solid var(--line)', paddingTop: '14px' }, class: 'stack' },
        h('div', { style: { fontWeight: 620, fontSize: '13.5px' } }, '快捷硬件限速（NPU 32 槽位零 CPU 开销）'),
        h(
          'div',
          { class: 'row' },
          ...presets.map((pr) =>
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                disabled: isReplay,
                onClick: () => {
                  dlInput.value = String(pr.dl);
                  ulInput.value = String(pr.ul);
                },
              },
              pr.label
            )
          )
        ),
        h(
          'div',
          { class: 'form-grid' },
          h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps，0 为不限)'), dlInput),
          h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps，0 为不限)'), ulInput)
        )
      )
    ),
    h(
      'div',
      { class: 'row' },
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-ghost',
          onClick: () => {
            ctx.store.closeModal();
            ctx.store.navigate('clients/list');
          },
        },
        '前往终端全景页 →'
      ),
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      saveBtn
    )
  );
}

function renderCompactScenarioSwitcher(ctx, activeId, onChanged) {
  const isReplay = ctx.api.isReplayMode();
  return h(
    'div',
    { class: 'scenario-inline', role: 'group', 'aria-label': '加速场景切换' },
    ...SCENARIOS.map((sc) =>
      h(
        'button',
        {
          type: 'button',
          class: `scenario-chip ${sc.id === activeId ? 'active' : ''}`.trim(),
          title: `${sc.label}：${sc.desc}`,
          disabled: isReplay,
          onClick: async () => {
            if (isReplay) {
              ctx.store.toast('回放模式下不支持切换加速场景', 'warn');
              return;
            }
            try {
              await ctx.api.post('/api/v2/traffic/qos', sc.payload);
              cachedScenario = sc.id;
              ctx.store.toast(`已切换至「${sc.label}」并同步至硬件队列`, 'ok');
              if (typeof onChanged === 'function') onChanged(sc.id);
            } catch (err) {
              ctx.store.toast(`场景切换失败：${err?.message || err}`, 'danger');
            }
          },
        },
        sc.short
      )
    )
  );
}

function renderHeroTopologyCard(ctx, ov, scenarioSlotEl) {
  const home = ov?.home || {};
  const pon = home.pon || {};
  const wan = home.wan || {};
  const clients = home.clients || {};
  const offload = ov?.npu_live?.offload || {};
  const wifi = ov?.npu_live?.wifi || home.wifi || {};
  const wifi7 = ov?.wifi7_live?.mlo || {};

  const netUp = home.internet?.up ?? Boolean(wan.up);
  const ponO5 = pon.state_num === 5;
  const ponRxTxt = pon.rx_dbm != null ? `${Number(pon.rx_dbm).toFixed(2)} dBm` : '未采集';
  const hwTotal = offload.conntrack_total ?? ov?.npu?.ct_total ?? 0;
  const hwFlows = offload.conntrack_hw ?? ov?.npu?.ct_hw_offload ?? 0;
  const ddrFlows = offload.hw_flows ?? hwFlows;
  const hwRatio = fmtHwOffloadRatio(hwFlows, hwTotal);
  const modelName = home.device?.model || ctx.board?.model || 'G100S-17N3';
  const shortModel = modelName.replace(/^ZTE\s+ZXEN\s+/i, '').trim() || 'G100S-17N3';
  const wirelessCount = clients.wireless ?? wifi.stas ?? 0;
  const wiredCount = clients.wired ?? 0;
  const hasClients = Number(wirelessCount) + Number(wiredCount) > 0;

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '全光网络拓扑'),
      h(
        'div',
        { class: 'row' },
        renderBadge(netUp ? 'ok' : 'danger', netUp ? '宽带在线' : '宽带断开'),
        ponO5 ? renderBadge('info', `XG-PON O5 · ${ponRxTxt}`) : renderBadge('warn', pon.state || '等待光路注册'),
        wifi7.active ? renderBadge('ok', 'Wi-Fi 7 MLO') : null,
        scenarioSlotEl || null
      )
    ),
    // Full-width Dynamic Optical Pulse 4-Node Topology (clean minimal Apple / 3.3.1 style)
    h(
      'div',
      { class: 'topo-network' },
      // Node 1: Internet
        h(
          'button',
          { type: 'button', class: 'topo-node', onClick: () => openNodeModal(ctx, 'internet', ov) },
          h('div', { class: 'topo-tile' }, topoSvg('globe')),
          h('span', { class: 'topo-k' }, '互联网'),
          h(
            'span',
            { class: 'topo-v' },
            wan.rtt_ms != null
              ? h('span', null, '延迟 ', h('b', null, `${Number(wan.rtt_ms).toFixed(1)} ms`))
              : netUp
                ? '已联网'
                : '未联网'
          ),
          pulseConnector(wan.ifname || 'PPPoE', netUp, 'var(--blue)')
        ),
        // Node 2: XG-PON Optical
        h(
          'button',
          { type: 'button', class: 'topo-node', onClick: () => openNodeModal(ctx, 'pon', ov) },
          h('div', { class: 'topo-tile' }, topoSvg('fiber')),
          h('span', { class: 'topo-k' }, 'XG-PON O5'),
          h(
            'span',
            { class: 'topo-v' },
            ponO5 ? `${ponRxTxt}${pon.olt_vendor ? ` · ${pon.olt_vendor}` : ''}` : pon.state || '等待注册'
          ),
          pulseConnector(ponO5 ? '10G/2.5G' : '光路', ponO5, '#10b981')
        ),
        // Node 3: Gateway Core
        h(
          'button',
          { type: 'button', class: 'topo-node is-gateway', onClick: () => openNodeModal(ctx, 'gateway', ov) },
          h('div', { class: 'topo-tile' }, topoSvg('router')),
          h('span', { class: 'topo-k' }, shortModel),
          h('span', { class: 'topo-v' }, hwFlows > 0 ? `DDR 硬件流 ${ddrFlows} 流` : hwRatio.text)
        ),
        // Node 4: Wireless + Wired Branch with Animated Pulse Fork
        h(
          'div',
          { class: 'topo-exits' },
          sEl(
            'svg',
            { class: 'topo-fork', viewBox: '0 0 100 100', preserveAspectRatio: 'none' },
            sEl('path', { d: 'M 0 50 C 42 50, 42 24, 96 24' }),
            sEl('path', { d: 'M 0 50 C 42 50, 42 76, 96 76' }),
            hasClients
              ? sEl('path', {
                  d: 'M 0 50 C 42 50, 42 24, 96 24',
                  class: 'pulse-line',
                  style: 'stroke:var(--blue);stroke-width:2.2',
                })
              : null,
            wiredCount > 0
              ? sEl('path', {
                  d: 'M 0 50 C 42 50, 42 76, 96 76',
                  class: 'pulse-line',
                  style: 'stroke:var(--green-dot);stroke-width:2.2',
                })
              : null
          ),
          h(
            'button',
            { type: 'button', class: 'topo-endpoint', onClick: () => ctx.store.navigate('clients/list') },
            h('span', { class: 'ep-tile' }, topoSvg('wifi')),
            h(
              'div',
              null,
              h('span', { class: 'topo-k', style: { marginTop: 0, display: 'block' } }, '无线终端'),
              h(
                'span',
                { class: 'topo-v', style: { display: 'block' } },
                wifi7.active
                  ? `Wi-Fi 7 MLO${wifi7.ssid ? ` · ${wifi7.ssid}` : ''}`
                  : wifi.ap5_up || wifi.ap24_up
                    ? '无线双频就绪'
                    : '无线终端接入'
              )
            ),
            h('span', { class: 'ep-amount' }, h('b', null, String(wirelessCount)), '台')
          ),
          h(
            'button',
            { type: 'button', class: 'topo-endpoint', onClick: () => ctx.store.navigate('clients/list') },
            h('span', { class: 'ep-tile' }, topoSvg('wired')),
            h(
              'div',
              null,
              h('span', { class: 'topo-k', style: { marginTop: 0, display: 'block' } }, '有线终端'),
              h('span', { class: 'topo-v', style: { display: 'block' } }, '2.5G + 千兆 LAN')
            ),
            h('span', { class: 'ep-amount' }, h('b', null, String(wiredCount)), '台')
          )
        )
      ),
    null,
    'topo-card'
  );
}

function renderTrafficCard(ctx, ov, hoverState) {
  const wan = ov?.home?.wan || {};
  const samples = syncTrafficSamples(ov);
  const latest = samples[samples.length - 1] || { rx: 0, tx: 0 };
  const rxBps = wan.rx_bps != null ? Number(wan.rx_bps) : latest.rx;
  const txBps = wan.tx_bps != null ? Number(wan.tx_bps) : latest.tx;
  const down = fmtSpeedPair(rxBps);
  const up = fmtSpeedPair(txBps);

  const { box, peakRx, peakTx } = renderTrafficOscilloscope(samples, hoverState);
  const peakDl = fmtSpeedPair(peakRx);
  const peakUl = fmtSpeedPair(peakTx);

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '实时流量示波器'),
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        renderBadge('info', `峰值 ↓ ${peakDl.val} ${peakDl.unit} · ↑ ${peakUl.val} ${peakUl.unit}`),
        h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, `${samples.length}s 采样`),
        h(
          'button',
          { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => ctx.store.navigate('overview/timemachine') },
          '历史回放 →'
        )
      )
    ),
    h(
      'div',
      { class: 'traffic-body' },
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
          h('div', { class: 'sk-head' }, h('span', { class: 'sk-arrow' }, pingPulseSvg()), '延迟'),
          h('div', { class: 'sk-num' }, wan.rtt_ms != null ? Number(wan.rtt_ms).toFixed(1) : '--', h('span', { class: 'sk-unit' }, 'ms'))
        )
      ),
      box
    )
  );
}

function renderSiliconThermalCard(ctx, ov) {
  const home = ov?.home || {};
  const npuLive = ov?.npu_live || {};
  const cpu = home.cpu || {};
  const mem = home.memory || {};
  const thermal = home.thermal || {};
  const offload = npuLive.offload || {};

  const cpu0Pct = Math.max(0, Math.min(100, Math.round(Number(cpu.cpu0_pct ?? cpu.total_pct ?? 0))));
  const cpu1Pct = Math.max(0, Math.min(100, Math.round(Number(cpu.cpu1_pct ?? cpu.total_pct ?? 0))));
  const cpu0Mhz = cpu.cpu0_khz
    ? Math.round(cpu.cpu0_khz / 1000)
    : npuLive.system?.cpu_cur_khz
      ? Math.round(npuLive.system.cpu_cur_khz / 1000)
      : 1200;
  const cpu1Mhz = cpu.cpu1_khz ? Math.round(cpu.cpu1_khz / 1000) : cpu0Mhz;
  const sirqPct = cpu.sirq_pct != null ? Math.round(Number(cpu.sirq_pct)) : 0;

  const memTotalKb = mem.total_kb || ov?.memory?.total_kb || 0;
  const memAvailKb = mem.avail_kb || ov?.memory?.available_kb || 0;
  const memUsedKb = mem.used_kb || Math.max(0, memTotalKb - memAvailKb);
  const memPct = mem.used_pct != null ? Math.round(Number(mem.used_pct)) : memTotalKb > 0 ? Math.round((memUsedKb / memTotalKb) * 100) : 0;

  const hwTotal = offload.conntrack_total ?? ov?.npu?.ct_total ?? 0;
  const hwFlows = offload.conntrack_hw ?? ov?.npu?.ct_hw_offload ?? 0;
  const ddrFlows = offload.hw_flows ?? hwFlows;
  const zcamUsed = offload.zcam_used ?? ov?.npu?.zcam_used ?? 0;
  const zcamCap = offload.zcam_capacity ?? ov?.npu?.zcam_capacity ?? 5120;
  const hwRatio = fmtHwOffloadRatio(hwFlows, hwTotal);

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '双核硅片与温控'),
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `负载 ${cpu.load1 ?? npuLive.system?.load1 ?? '--'} · 软中断 ${sirqPct}%`),
        h(
          'button',
          { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => ctx.store.navigate('overview/resources') },
          '系统资源 →'
        )
      )
    ),
    h(
      'div',
      { class: 'sys-body' },
      // Independent CPU0 & CPU1 live load bars & frequencies
      h(
        'div',
        { class: 'dual-core-grid' },
        h(
          'div',
          { class: 'core-pill' },
          h(
            'div',
            { class: 'core-pill-top' },
            h('span', null, `CPU 0 · ${cpu0Mhz} MHz`),
            h('strong', { class: 'mono' }, `${cpu0Pct}%`)
          ),
          renderProgressBar(cpu0Pct, 'auto')
        ),
        h(
          'div',
          { class: 'core-pill' },
          h(
            'div',
            { class: 'core-pill-top' },
            h('span', null, `CPU 1 · ${cpu1Mhz} MHz`),
            h('strong', { class: 'mono' }, `${cpu1Pct}%`)
          ),
          renderProgressBar(cpu1Pct, 'auto')
        )
      ),
      // Memory 25-segment grid bar
      h(
        'div',
        { class: 'sys-row' },
        h(
          'div',
          null,
          h('b', null, '物理内存'),
          h('span', { class: 'sr-sub mono' }, `可用 ${Math.round(memAvailKb / 1024)}/${Math.round(memTotalKb / 1024)} MB`)
        ),
        h('span', {
          class: 'mem-ticks',
          style: { background: `linear-gradient(to right, var(--chart-down) ${memPct}%, var(--border) ${memPct}%)` },
        }),
        h('strong', { class: 'mono' }, `${memPct}%`)
      ),
      // Accurate DDR hardware flow table vs on-chip ZCAM readout (honest hw=0 guard)
      h(
        'div',
        { class: 'core-pill', style: { marginTop: '6px' } },
        h(
          'div',
          { class: 'spread', style: { marginBottom: '6px' } },
          h('b', { style: { fontSize: '13.5px' } }, 'NPU 硬件加速'),
          h(
            'strong',
            {
              class: 'mono',
              style:
                hwFlows > 0
                  ? { fontSize: '13.5px', color: 'var(--green)' }
                  : { fontSize: '12.5px', color: 'var(--amber)' },
            },
            hwFlows > 0 ? `DDR 硬件流 ${ddrFlows} 流` : hwRatio.text
          )
        ),
        renderProgressBar(hwFlows > 0 ? hwRatio.pct ?? 0 : 0, hwFlows > 0 ? 'green' : 'amber'),
        h(
          'div',
          { class: 'spread', style: { marginTop: '6px', fontSize: '12px', color: 'var(--muted)', gap: '6px' } },
          h('span', { class: 'mono', style: { minWidth: 0, wordBreak: 'break-word' } }, `DDR 硬件流 ${ddrFlows} 流 · 片上 ZCAM ${zcamUsed}/${zcamCap}`),
          offload.fullcone_active ? renderBadge('ok', 'FullCone') : null
        )
      ),
      // 4-Channel Colored Thermal Strip
      h(
        'div',
        { class: 'thermal-strip' },
        renderThermalCell('处理器', thermal.soc_c, 1),
        renderThermalCell('5G Wi-Fi', thermal.wifi5_c, 0),
        renderThermalCell('2.4G Wi-Fi', thermal.wifi24_c, 0),
        renderThermalCell('光模块', thermal.optical_c, 1)
      )
    )
  );
}

function renderPortsCard(ctx, ov, fttrData) {
  const ports = buildPhysicalPorts(ctx, ov, fttrData);
  const upCnt = ports.filter((p) => p.up).length;
  const gridCls = ports.length <= 6 ? 'ports-grid cols-3' : 'ports-grid';

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        h('h3', null, '交互式物理端口面板'),
        renderBadge(upCnt > 0 ? 'info' : 'muted', `${upCnt}/${ports.length} 已连接`)
      ),
      h(
        'div',
        { class: 'row' },
        h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '点击端口查看详情'),
        h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => ctx.store.navigate('wan/interfaces') }, '管理接口 →')
      )
    ),
    h(
      'div',
      { class: gridCls },
      ...ports.map((p) => {
        const kindCls =
          p.name === 'pon'
            ? 'is-pon'
            : p.name === 'fttr0' || p.name === 'fttr'
              ? 'is-fttr'
              : p.name === 'sfp'
                ? 'is-sfp'
                : '';
        return h(
          'button',
          {
            type: 'button',
            class: `port-tile ${p.up ? 'is-up' : ''} ${p.running ? 'is-running' : ''} ${kindCls}`.trim(),
            onClick: () => openPortModal(ctx, p, ov),
          },
          renderPortVisualSvg(p.name, Boolean(p.up), p.speed, {
            running: p.running,
            present: p.present,
          }),
          h('b', null, portShortLabel(p)),
          h('small', null, portSpeedLabel(p)),
          h('small', { style: { color: 'var(--sub)', fontWeight: 400 } }, p.cap || '')
        );
      })
    )
  );
}

function radarHealthMeta(t) {
  if (!t || !t.ok || t.rtt_ms == null) {
    return { label: '超时', tone: 'danger', color: 'var(--red)' };
  }
  const ms = Number(t.rtt_ms);
  if (ms < 25) return { label: '极佳', tone: 'ok', color: 'var(--green)' };
  if (ms < 60) return { label: '良好', tone: 'ok', color: 'var(--green)' };
  if (ms < 120) return { label: '偏高', tone: 'warn', color: 'var(--amber)' };
  return { label: '拥堵', tone: 'danger', color: 'var(--red)' };
}

function renderRadarCardBody(state) {
  if (state.loading && (!state.targets || !state.targets.length)) {
    return h('div', { class: 'empty-box' }, '正在并行探测多节点延迟…');
  }
  const targets = Array.isArray(state.targets) ? state.targets : [];
  if (!targets.length) {
    return h('div', { class: 'empty-box' }, '暂未采集到链路探测数据，点击右上角「立即刷新」启动探测');
  }
  return h(
    'div',
    { class: 'radar-grid' },
    ...targets.map((t) => {
      const hm = radarHealthMeta(t);
      return h(
        'div',
        { class: 'radar-node' },
        h(
          'div',
          { class: 'rn-top' },
          h('span', null, t.label || '目标节点'),
          renderBadge(hm.tone, hm.label)
        ),
        h(
          'div',
          { class: 'rn-ms mono', style: { color: hm.color } },
          t.ok && t.rtt_ms != null ? `${Number(t.rtt_ms).toFixed(1)} ms` : '无响应'
        ),
        h('div', { class: 'rn-host mono' }, t.host || '--')
      );
    })
  );
}

function renderAppsWallCard(ctx, ov) {
  const apps = aggregateActiveApps(ov);
  const body = apps.length
    ? h(
        'div',
        { class: 'apps-wall' },
        ...apps.map((app) =>
          h(
            'button',
            {
              type: 'button',
              class: 'app-tile',
              title: formatAppTooltip(app),
              onClick: () => openAppModal(ctx, app),
            },
            renderAppIconSvg(app.name, app.catId),
            h('b', null, app.name),
            h('span', { class: `app-dev${app.deviceCount <= 0 ? ' is-gw' : ''}` }, formatAppDeviceLabel(app))
          )
        )
      )
    : h('div', { class: 'empty-box' }, '当前暂无活跃应用记录，有业务流量经过路由器后将自动展示');

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h(
        'div',
        { class: 'row' },
        h('h3', null, '当前活跃应用墙'),
        apps.length ? renderBadge('info', `Top ${apps.length}`) : null
      ),
      h(
        'button',
        { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => ctx.store.navigate('traffic/apps') },
        '应用流控管理 →'
      )
    ),
    body,
    null,
    'topo-card'
  );
}

function renderClientsListBody(ctx, clients, onRefreshClients) {
  const onlineList = (Array.isArray(clients) ? clients : []).filter((c) => c && c.online !== false);
  if (!onlineList.length) {
    return h('div', { class: 'empty-box' }, '当前暂无在线终端设备');
  }

  return renderDataTable(
    [
      {
        key: 'hostname',
        label: '在线设备',
        render: (c) => {
          const name = c.hostname && c.hostname !== '*' ? c.hostname : c.mac || '终端设备';
          const isWifi =
            c.access_type === 'wireless' ||
            c.access === 'MLO' ||
            c.kind === 'wireless' ||
            Boolean(c.wifi_standard) ||
            c.signal_dbm != null;
          const isMlo = Boolean(c.mld_sta || c.access === 'MLO' || String(c.wifi_standard || '').includes('MLO'));
          return h(
            'div',
            { class: 'row', style: { flexWrap: 'nowrap', gap: '10px' } },
            renderDeviceIconSvg(name, isWifi ? 'wifi' : 'wired', isMlo),
            h(
              'div',
              { style: { minWidth: 0 } },
              h(
                'div',
                { style: { fontWeight: 620, display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' } },
                h('span', null, name),
                c.download_bit_s > 0 || c.upload_bit_s > 0 ? renderBadge('warn', '已限速') : null,
                c.blocked ? renderBadge('danger', '已断网') : null
              ),
              h('div', { class: 'mono', style: { fontSize: '11.5px', color: 'var(--muted)' } }, c.mac || '--')
            )
          );
        },
      },
      { key: 'ip', label: 'IP 地址', mono: true },
      {
        key: 'wifi_standard',
        label: '接入方式',
        render: (c) => {
          const std = String(c.wifi_standard || '');
          const isMlo = Boolean(c.mld_sta || c.access === 'MLO' || std.includes('MLO'));
          if (isMlo || std.includes('Wi-Fi 7')) {
            return renderBadge('info', std || 'Wi-Fi 7 MLO');
          }
          if (std) {
            return renderBadge('ok', std);
          }
          if (c.access_type === 'wireless' || c.kind === 'wireless' || c.signal_dbm != null) {
            return renderBadge('ok', '无线 Wi-Fi');
          }
          return renderBadge('muted', '有线网口');
        },
      },
      {
        key: 'signal_dbm',
        label: '信号强度',
        render: (c) => {
          if (c.signal_dbm != null) return renderSignalBars(c.signal_dbm);
          const isWifi = c.access_type === 'wireless' || c.kind === 'wireless' || Boolean(c.wifi_standard);
          return h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, isWifi ? '已关联' : '有线直连');
        },
      },
      {
        key: 'rate',
        label: '协商速率',
        mono: true,
        render: (c) => {
          if (c.rx_rate_mbps != null || c.tx_rate_mbps != null) {
            const rx = c.rx_rate_mbps != null ? Math.round(Number(c.rx_rate_mbps)) : '--';
            const tx = c.tx_rate_mbps != null ? Math.round(Number(c.tx_rate_mbps)) : '--';
            return `${rx} / ${tx} Mbps`;
          }
          if (c.rx_bit_s || c.tx_bit_s) {
            return `${fmtBitRate(c.rx_bit_s)} / ${fmtBitRate(c.tx_bit_s)}`;
          }
          return '--';
        },
      },
      {
        key: 'conns',
        label: '连接 / 硬解',
        render: (c) =>
          h(
            'div',
            { class: 'row', style: { gap: '6px' } },
            h('span', { class: 'mono' }, `${c.active_conns ?? 0} 条`),
            Number(c.hw_offload_conns || 0) > 0 ? renderBadge('ok', `硬解 ${c.hw_offload_conns}`) : null
          ),
      },
      {
        key: 'actions',
        label: '操作',
        align: 'right',
        render: (c) =>
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => openClientQuickModal(ctx, c, onRefreshClients),
            },
            '详情 / 限速'
          ),
      },
    ],
    onlineList,
    '当前暂无在线设备'
  );
}

// Sub-view: Active Connections
async function renderConnectionsSub(ctx) {
  let data = {};
  try {
    data = await ctx.api.get('/api/v2/overview/connections?limit=100');
  } catch (_) {}
  const rows = Array.isArray(data?.connections) ? data.connections : [];
  const hwCnt = rows.filter((r) => r.hw_offload).length;
  const swCnt = rows.filter((r) => !r.hw_offload && r.sw_offload).length;

  const tableHost = h('div');
  const searchInput = h('input', {
    class: 'input',
    type: 'search',
    placeholder: '筛选源 IP、目标 IP、端口或协议…',
    style: { width: '100%', maxWidth: '280px', height: '34px' },
    onInput: () => paintTable(),
  });

  function paintTable() {
    clearEl(tableHost);
    const kw = String(searchInput.value || '').trim().toLowerCase();
    const filtered = kw
      ? rows.filter((r) =>
          `${r.proto || ''} ${r.src || ''}:${r.sport || ''} ${r.dst || ''}:${r.dport || ''} ${r.state || ''}`
            .toLowerCase()
            .includes(kw)
        )
      : rows;
    tableHost.appendChild(
      renderDataTable(
        [
          { key: 'proto', label: '协议', mono: true },
          { key: 'src', label: '源地址', mono: true, render: (r) => `${r.src}:${r.sport}` },
          { key: 'dst', label: '目标地址', mono: true, render: (r) => `${r.dst}:${r.dport}` },
          { key: 'state', label: '状态' },
          {
            key: 'hw_offload',
            label: '转发路径',
            render: (r) =>
              renderBadge(
                r.hw_offload ? 'ok' : r.sw_offload ? 'info' : 'muted',
                r.hw_offload ? 'NPU 硬解' : r.sw_offload ? '软件快转' : 'CPU 转发'
              ),
          },
        ],
        filtered,
        '未匹配到活跃连接'
      )
    );
  }
  paintTable();

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h(
        'div',
        { class: 'row' },
        h('h3', null, `当前活跃连接 (${rows.length})`),
        renderBadge('ok', `硬解 ${hwCnt}`),
        swCnt > 0 ? renderBadge('info', `快转 ${swCnt}`) : null
      ),
      searchInput
    ),
    tableHost
  );
}

// Sub-view: System Resources
function renderResourcesSub(ctx, ov) {
  const home = ov?.home || {};
  const cpu = home.cpu || {};
  const mem = home.memory || {};
  const dev = home.device || {};
  const thermal = home.thermal || {};
  const offload = ov?.npu_live?.offload || {};
  const wifi = ov?.npu_live?.wifi || home.wifi || {};
  const bands = Array.isArray(wifi.bands) ? wifi.bands : [];
  const hwTotal = offload.conntrack_total ?? ov?.npu?.ct_total ?? 0;
  const hwFlows = offload.conntrack_hw ?? ov?.npu?.ct_hw_offload ?? 0;
  const hwRatio = fmtHwOffloadRatio(hwFlows, hwTotal);

  return h(
    'div',
    { class: 'grid-2' },
    renderCard(
      '处理器与系统负载',
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('设备型号', dev.model || ctx.board?.model || 'G100S-17N3', true),
        ...kvRow('内核版本', dev.kernel || '--', true),
        ...kvRow('运行时长', dev.uptime_sec != null ? fmtDuration(dev.uptime_sec) : '--'),
        ...kvRow('CPU 0 频率 / 负载', `${cpu.cpu0_khz ? Math.round(cpu.cpu0_khz / 1000) : 1200} MHz · ${cpu.cpu0_pct ?? 0}%`, true),
        ...kvRow('CPU 1 频率 / 负载', `${cpu.cpu1_khz ? Math.round(cpu.cpu1_khz / 1000) : 1200} MHz · ${cpu.cpu1_pct ?? 0}%`, true),
        ...kvRow('软中断 / 硬中断', `${cpu.sirq_pct ?? 0}% / ${cpu.irq_pct ?? 0}%`, true),
        ...kvRow('1/5/15 分钟负载', `${cpu.load1 ?? '--'} / ${cpu.load5 ?? '--'} / ${cpu.load15 ?? '--'}`, true),
        ...kvRow('调频策略', cpu.governor || 'schedutil', true)
      )
    ),
    renderCard(
      '内存、存储与温控',
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('物理内存总量', mem.total_kb ? `${Math.round(mem.total_kb / 1024)} MB` : '--', true),
        ...kvRow('可用内存', mem.avail_kb ? `${Math.round(mem.avail_kb / 1024)} MB` : '--', true),
        ...kvRow('缓存 / 缓冲 / Slab', `${Math.round((mem.cached_kb || 0) / 1024)} / ${Math.round((mem.buffers_kb || 0) / 1024)} / ${Math.round((mem.slab_kb || 0) / 1024)} MB`, true),
        ...kvRow('zRAM 压缩交换', `${Math.round((mem.zram_used_kb || 0) / 1024)} / ${Math.round((mem.zram_total_kb || 0) / 1024)} MB`, true),
        ...kvRow('闪存可用空间', dev.overlay_total_kb ? `${Math.round((dev.overlay_free_kb || 0) / 1024)} / ${Math.round(dev.overlay_total_kb / 1024)} MB` : '--', true),
        ...kvRow('4 路芯片温度', `处理器 ${thermal.soc_c ?? '--'}°C · 5G ${thermal.wifi5_c ?? '--'}°C · 2.4G ${thermal.wifi24_c ?? '--'}°C · 光模块 ${thermal.optical_c ?? '--'}°C`, true)
      )
    ),
    renderCard(
      '硬件转发与无线射频引擎',
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('DDR 硬件流 / 活跃连接', hwFlows > 0 ? `${offload.hw_flows ?? hwFlows} 流 / ${hwTotal} 条` : hwRatio.text, true),
        ...kvRow('片上 ZCAM 槽位', `${offload.zcam_used ?? ov?.npu?.zcam_used ?? 0} / ${offload.zcam_capacity ?? 5120}`, true),
        ...kvRow('FullCone NAT', offload.fullcone_active ? '已开启' : '未开启'),
        ...kvRow('拥塞控制算法', (offload.tcp_cc || 'bbr').toUpperCase(), true),
        ...kvRow(
          '无线射频状态',
          bands.length
            ? bands.map((b, idx) => `${idx === 0 ? '2.4G' : '5G'} 信道 ${b.channel || '--'} (${b.width_mhz || '--'}MHz)`).join(' · ')
            : '未采集',
          true
        )
      ),
      null,
      'topo-card'
    )
  );
}

// Sub-view: 17-minute Flight Replay
async function renderTimemachineSub(ctx) {
  let data = {};
  try {
    data = await ctx.api.get('/api/v2/blackbox/frames?limit=120');
  } catch (_) {}
  const frames = Array.isArray(data?.frames) ? data.frames : [];
  const isReplay = ctx.api.isReplayMode();

  if (!frames.length) {
    return renderCard('17 分钟运行回放', h('div', { class: 'empty-box' }, '暂未采集到历史运行帧，稍后将自动写入内存循环缓冲'));
  }

  let selectedIdx = frames.length - 1;
  const detailHost = h('div');

  function paintFrame() {
    clearEl(detailHost);
    const f = frames[selectedIdx] || frames[frames.length - 1];
    const ratio = fmtHwOffloadRatio(f.ct_hw_offload, f.ct_total);
    detailHost.appendChild(
      h(
        'dl',
        { class: 'kv-list' },
        ...kvRow('采样时间', fmtClock(f.ts_sec) || `#${f.seq}`, true),
        ...kvRow('软中断占比', `${Number(f.cpu_softirq_pct || 0).toFixed(1)}%`, true),
        ...kvRow('可用内存', f.mem_avail_kb != null ? `${Math.round(f.mem_avail_kb / 1024)} MB` : '--', true),
        ...kvRow('活跃连接 / 硬件加速', `${f.ct_total ?? 0} 条 · ${ratio.text}`, true),
        ...kvRow('片上 ZCAM 占用', `${f.zcam_used ?? 0} / 5120`, true),
        ...kvRow('接收光功率', f.optical_rx_dbm != null ? `${Number(f.optical_rx_dbm).toFixed(2)} dBm` : '--', true)
      )
    );
  }
  paintFrame();

  const slider = h('input', {
    type: 'range',
    min: '0',
    max: String(Math.max(0, frames.length - 1)),
    value: String(selectedIdx),
    style: { width: '100%' },
    onInput: () => {
      selectedIdx = Number(slider.value || 0);
      paintFrame();
    },
  });

  return renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, `17 分钟运行回放（已缓存 ${frames.length} 帧）`),
      h(
        'div',
        { class: 'row' },
        isReplay
          ? h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm btn-primary',
                onClick: () => {
                  ctx.store.exitReplay();
                  ctx.store.toast('已退出回放，恢复实时状态', 'ok');
                  ctx.store.navigate('overview');
                },
              },
              '退出只读回放'
            )
          : h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => {
                  ctx.store.enterReplay(frames[selectedIdx]);
                  ctx.store.toast('已进入只读回放模式（禁止修改设备配置）', 'info');
                },
              },
              '锁定此帧为回放态'
            )
      )
    ),
    h(
      'div',
      { class: 'stack' },
      h('div', null, h('div', { style: { fontSize: '12.5px', color: 'var(--muted)', marginBottom: '6px' } }, '拖动时间轴滑块查看过去任意时刻的系统快照'), slider),
      detailHost
    )
  );
}

export async function renderView(ctx, subRoute) {
  const validTabs = ['overview', 'connections', 'resources', 'timemachine'];
  const activeTab = validTabs.includes(subRoute) ? subRoute : 'overview';
  const wrap = h('div', { class: 'stack' });
  const content = h('div', { class: 'stack' });

  // Secondary navigation lives exclusively in the collapsible left sidebar (zero top tab bars).
  wrap.appendChild(content);

  if (activeTab === 'connections') {
    content.appendChild(await renderConnectionsSub(ctx));
    return wrap;
  }

  let ov = ctx.store.getState().overview || {};
  try {
    const fresh = await ctx.api.get('/api/v2/overview');
    if (fresh && typeof fresh === 'object') {
      ov = fresh;
      ctx.store.setState({ overview: fresh });
    }
  } catch (_) {}

  if (activeTab === 'resources') {
    content.appendChild(renderResourcesSub(ctx, ov));
    return wrap;
  }
  if (activeTab === 'timemachine') {
    content.appendChild(await renderTimemachineSub(ctx));
    return wrap;
  }

  // Flagship Overview Main Composition (zero redundant top bars; modular slots for flicker-free refresh)
  let currentScenario = cachedScenario;
  const hoverState = { active: false };
  const radarState = {
    loading: !cachedRadar,
    targets: cachedRadar || [],
  };

  // Seed online clients from SSE store or overview snapshot immediately, then upgrade once if needed
  const initStoreClients = ctx.store.getState().clients;
  let clientRows = Array.isArray(initStoreClients)
    ? initStoreClients
    : Array.isArray(ov?.home?.clients?.list)
      ? ov.home.clients.list
      : [];
  let lastPaintedClients = null;
  let fttrState = cachedFttr;
  let latestOverview = ov;

  const scenarioInlineSlot = h('div', { style: { display: 'inline-flex' } });
  const heroSlot = h('div', { class: 'topo-card' });
  const trafficSlot = h('div');
  const sysSlot = h('div');
  const portsSlot = h('div');
  const radarSlot = h('div');
  const appsSlot = h('div', { class: 'topo-card' });
  const clientsSlot = h('div', { class: 'topo-card' });

  function paintScenario() {
    clearEl(scenarioInlineSlot);
    scenarioInlineSlot.appendChild(
      renderCompactScenarioSwitcher(ctx, currentScenario, (nextId) => {
        currentScenario = nextId;
        paintScenario();
      })
    );
  }

  function paintTelemetry(snapshot) {
    latestOverview = snapshot;
    clearEl(heroSlot);
    heroSlot.appendChild(renderHeroTopologyCard(ctx, snapshot, scenarioInlineSlot));
    if (!hoverState.active) {
      clearEl(trafficSlot);
      trafficSlot.appendChild(renderTrafficCard(ctx, snapshot, hoverState));
    }
    clearEl(sysSlot);
    sysSlot.appendChild(renderSiliconThermalCard(ctx, snapshot));
    clearEl(portsSlot);
    portsSlot.appendChild(renderPortsCard(ctx, snapshot, fttrState));
    clearEl(appsSlot);
    appsSlot.appendChild(renderAppsWallCard(ctx, snapshot));
  }

  function paintRadar() {
    clearEl(radarSlot);
    const refreshBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        disabled: radarState.loading,
        onClick: () => fetchRadar(true),
      },
      radarState.loading ? '探测中…' : '刷新探测'
    );
    radarSlot.appendChild(
      renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          h('h3', null, '实时延迟健康雷达'),
          refreshBtn
        ),
        renderRadarCardBody(radarState)
      )
    );
  }

  function paintClients() {
    lastPaintedClients = clientRows;
    clearEl(clientsSlot);
    const onlineCnt = clientRows.filter((c) => c && c.online !== false).length;
    clientsSlot.appendChild(
      renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          h(
            'div',
            { class: 'row' },
            h('h3', null, '当前已连接设备'),
            renderBadge('info', `${onlineCnt} 台在线`)
          ),
          h(
            'div',
            { class: 'row', style: { gap: '4px' } },
            h(
              'button',
              { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => ctx.store.navigate('overview/connections') },
              '活跃连接 →'
            ),
            h(
              'button',
              { type: 'button', class: 'btn btn-sm btn-ghost', onClick: () => ctx.store.navigate('clients/list') },
              '终端全景 →'
            )
          )
        ),
        renderClientsListBody(ctx, clientRows, () => fetchClients()),
        null,
        'topo-card'
      )
    );
  }

  async function fetchRadar(notify = false) {
    if (typeof document === 'undefined') return;
    radarState.loading = true;
    paintRadar();
    try {
      const res = await ctx.api.get('/api/v2/overview/radar');
      if (typeof document === 'undefined') return;
      if (Array.isArray(res?.targets)) {
        radarState.targets = res.targets;
        cachedRadar = res.targets;
      }
      if (notify) ctx.store.toast('延迟健康雷达已更新', 'ok');
    } catch (_) {
      if (notify) ctx.store.toast('链路延迟探测失败，请稍后重试', 'warn');
    } finally {
      radarState.loading = false;
      if (typeof document !== 'undefined') paintRadar();
    }
  }

  async function fetchClients() {
    if (typeof document === 'undefined') return;
    try {
      const res = await ctx.api.get('/api/v2/clients/list');
      if (typeof document === 'undefined') return;
      if (Array.isArray(res?.clients)) {
        clientRows = res.clients;
        ctx.store.setState({ clients: res.clients });
        if (lastPaintedClients !== clientRows) paintClients();
      }
    } catch (_) {}
  }

  async function fetchActiveScenario() {
    if (typeof document === 'undefined') return;
    try {
      const qos = await ctx.api.get('/api/v2/traffic/qos');
      if (typeof document === 'undefined') return;
      if (qos?.profile && SCENARIOS.some((s) => s.id === qos.profile)) {
        currentScenario = qos.profile;
        cachedScenario = qos.profile;
        paintScenario();
      }
    } catch (_) {}
  }

  async function fetchFttr() {
    if (typeof document === 'undefined') return;
    try {
      const res = await ctx.api.get('/api/v2/wireless/fttr');
      if (typeof document === 'undefined') return;
      if (res && typeof res === 'object') {
        fttrState = res;
        cachedFttr = res;
        clearEl(portsSlot);
        portsSlot.appendChild(renderPortsCard(ctx, latestOverview, fttrState));
      }
    } catch (_) {}
  }

  // Initial synchronous render with overview snapshot
  paintScenario();
  paintTelemetry(ov);
  paintRadar();
  paintClients();

  const grid = h(
    'div',
    { class: 'home-grid' },
    appsSlot,
    heroSlot,
    trafficSlot,
    sysSlot,
    portsSlot,
    radarSlot,
    clientsSlot
  );

  content.appendChild(grid);

  // One-shot initial enrichments + pure SSE reactive store subscription (zero periodic polling)
  if (typeof window !== 'undefined') {
    fetchActiveScenario();
    fetchRadar(false);
    if (!Array.isArray(initStoreClients)) fetchClients();
    fetchFttr();

    if (typeof ctx.store?.subscribe === 'function') {
      let wasConnected = Boolean(wrap.isConnected);
      let unsubStore = null;
      const detach = () => {
        if (unsubStore) {
          unsubStore();
          unsubStore = null;
        }
      };

      unsubStore = ctx.store.subscribe((st, changed) => {
        const leftRoute =
          st.route && (st.route.domain !== 'overview' || (st.route.subRoute && st.route.subRoute !== 'overview'));
        const loggedOut = Boolean(st.auth?.checked && st.auth?.authenticated === false);

        if (wrap.isConnected) {
          wasConnected = true;
        } else if (wasConnected) {
          detach();
          return;
        } else if (leftRoute || loggedOut) {
          detach();
          return;
        } else {
          return;
        }

        if (!Array.isArray(changed)) return;
        if (loggedOut || (changed.includes('route') && leftRoute)) {
          detach();
          return;
        }
        if (changed.includes('overview') && st.overview && st.overview !== latestOverview) {
          paintTelemetry(st.overview);
        }
        if (changed.includes('clients') && Array.isArray(st.clients) && st.clients !== lastPaintedClients) {
          clientRows = st.clients;
          paintClients();
        }
      });
    }
  }

  return wrap;
}
