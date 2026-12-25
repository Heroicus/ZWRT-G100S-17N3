// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0 Flat Architectural Vector Icon System (Zero Gradients, Zero Raster Assets)
import { h, svgEl } from './dom.js';
import { APP_GLYPHS, matchAppIdentity } from './app-icons-map.js';

const on = (v) => /^(1|true|up|on)$/i.test(String(v ?? ''));
const fiberRe = /pon|fiber|光|sc\/apc/i;
const fttrRe = /fttr|olt/i;
const sfpRe = /sfp/i;

function lineSvg(d, size = 20, cls = '', strokeWidth = 1.65, fillOpacity = 0) {
  return svgEl('svg', {
    width: size, height: size, viewBox: '0 0 24 24', class: cls || null, 'aria-hidden': 'true',
    fill: 'none', stroke: 'currentColor', 'stroke-width': strokeWidth,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round',
  }, svgEl('path', {
    d,
    fill: fillOpacity ? 'currentColor' : 'none',
    'fill-opacity': fillOpacity || null,
    'fill-rule': fillOpacity ? 'evenodd' : null,
  }));
}

// 1. Flagship Brand Mark — "Iron-Core Silicon Die F" (exact even-integer 16px pixel grid)
export function renderBrandLogoSvg({ size = 28, variant = 'brand', state = 'ok' } = {}) {
  const cls = [
    'sb-logo', 'ferro-mark',
    variant && variant !== 'brand' ? `is-${variant}` : '',
    state && state !== 'ok' ? `is-${state}` : '',
  ].filter(Boolean).join(' ');
  return svgEl('svg', { width: size, height: size, viewBox: '0 0 32 32', class: cls, 'aria-hidden': 'true' },
    svgEl('path', {
      class: 'fm-plate',
      d: 'M6 1.5H26L30.5 6V26L26 30.5H6L1.5 26V6Z',
      fill: 'var(--brand-plate)', stroke: 'var(--brand-stroke)', 'stroke-width': 1.25,
    }),
    svgEl('path', { class: 'fm-glyph', d: 'M8 8H24L20 12H12V24H8Z', fill: 'var(--brand-ink)' }),
    svgEl('path', { class: 'fm-bar', d: 'M14 14H22L18 18H14Z', fill: 'var(--brand-ink)' }),
    svgEl('rect', { class: 'fm-node', x: 14, y: 20, width: 4, height: 4, rx: 1, fill: 'var(--brand-pulse)' }),
  );
}

export function renderForgeCheckSvg(valid = false) {
  const circle = { cx: 10, cy: 10, r: 7 };
  return svgEl('svg', { viewBox: '0 0 20 20', class: `forge-check${valid ? ' is-valid' : ''}`, 'aria-hidden': 'true' },
    svgEl('circle', { ...circle, fill: 'none', stroke: 'var(--border-strong)', 'stroke-width': 1.6 }),
    ...['fc-ring', 'fc-fill'].map((cls) => svgEl('circle', { ...circle, class: cls })),
    svgEl('path', { d: 'M7 10.2l2 2 4-4.2', class: 'fc-tick' }));
}

// 2. Flat Technical-Schematic Topology & Gateway Icons (Zero Antennas, Zero Clipart)
const TOPO_PATHS = {
  fiber: 'M4 8.5h9v7H4ZM13 10.5h3v3h-3ZM16 12h4.5M18 9l2.5-1.5M18 15l2.5 1.5M7 12h3',
  wifi: 'M3 9.5q9-7.5 18 0M6.5 13q5.5-4.5 11 0M10 16.5q2-1.8 4 0M12 18.5l1.5 1.5-1.5 1.5-1.5-1.5Z',
  wired: 'M4 6h16v10h-3v2h-2.5v1.5h-5V18H7v-2H4ZM8 6v4M10.7 6v4M13.3 6v4M16 6v4',
  router: 'M3 8.5q0-1.5 1.5-1.5h15q1.5 0 1.5 1.5v7q0 1.5-1.5 1.5h-15Q3 17 3 15.5ZM6.5 12h.01M9.5 12h.01M13 11h1.5v2H13ZM16.5 11h1.5v2h-1.5Z',
  globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c-4.5 4.8-4.5 13.2 0 18 4.5-4.8 4.5-13.2 0-18Z',
};

export function renderTopoNodeSvg(kind, size = 20) {
  const d = Object.hasOwn(TOPO_PATHS, kind) ? TOPO_PATHS[kind] : TOPO_PATHS.wired;
  return lineSvg(d, size, `topo-glyph is-${kind || 'wired'}`, 1.65, 0.12);
}

export const renderGatewayHeroSvg = () => renderTopoNodeSvg('router', 28);

// 3. Flat CAD Physical Port Faceplates (viewBox="0 0 44 32")
export function renderPortVisualSvg(rawName, up, speedMbps, extra = {}) {
  const name = String(rawName || ''), spd = Number(speedMbps || 0), live = on(up);
  const fast = spd >= 2500 || /lan\s*1\b|2[.p]5g|2500/i.test(name);
  const svg = svgEl('svg', {
    width: 44, height: 32, viewBox: '0 0 44 32', class: 'port-cad-svg', 'aria-hidden': 'true',
    fill: 'none', 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
  });
  const add = (tag, attrs) => svg.appendChild(svgEl(tag, attrs));
  const ledOff = 'var(--border-strong)';

  if (sfpRe.test(name)) {
    const active = on(extra.present) || live;
    add('rect', { x: 1.5, y: 2.5, width: 41, height: 27, rx: 3, fill: 'var(--bg-subtle)', stroke: 'var(--border-strong)', 'stroke-width': 1.25 });
    add('rect', { x: 5, y: 6.5, width: 34, height: 19, rx: 1.5, fill: 'var(--bg-canvas)', stroke: 'var(--border)', 'stroke-width': 1 });
    for (const [cx, tint] of [[14, 'var(--green-dot)'], [30, 'var(--cyan, #06B6D4)']]) {
      add('rect', { x: cx - 6.5, y: 9.5, width: 13, height: 13, rx: 1.5, fill: 'var(--bg-subtle)', stroke: 'var(--border-strong)', 'stroke-width': 1 });
      add('circle', { cx, cy: 16, r: 3.4, fill: 'var(--bg-canvas)', stroke: live ? tint : ledOff, 'stroke-width': 1.2 });
      add('circle', { cx, cy: 16, r: 1.2, fill: live ? tint : ledOff });
    }
    add('rect', { x: 17, y: 4, width: 10, height: 2, rx: 0.8, fill: active ? 'var(--cyan, #06B6D4)' : ledOff });
  } else if (fttrRe.test(name) || fiberRe.test(name)) {
    const fttr = fttrRe.test(name);
    const tint = fttr ? 'var(--cyan, #06B6D4)' : 'var(--green-dot)';
    const lit = live || on(extra.running);
    add('rect', { x: 1.5, y: 5.5, width: 41, height: 21, rx: 2.5, fill: 'var(--bg-subtle)', stroke: 'var(--border-strong)', 'stroke-width': 1.25 });
    add('circle', { cx: 5.5, cy: 16, r: 1.4, fill: ledOff });
    add('circle', { cx: 38.5, cy: 16, r: 1.4, fill: ledOff });
    add('rect', { x: 9.5, y: 2.5, width: 25, height: 27, rx: 3, fill: 'var(--bg-card)', stroke: tint, 'stroke-width': 1.4 });
    add('path', { d: 'M13.5 9.5H19V6.5H25V9.5H30.5V24.5H13.5Z', fill: 'var(--bg-canvas)', stroke: 'var(--border-strong)', 'stroke-width': 1 });
    add('circle', { cx: 22, cy: 17, r: 4.5, fill: 'var(--bg-subtle)', stroke: lit ? tint : ledOff, 'stroke-width': 1.3 });
    add('circle', { cx: 22, cy: 17, r: 1.6, fill: lit ? tint : ledOff });
  } else {
    add('rect', { x: 1.5, y: 2.5, width: 41, height: 27, rx: 3, fill: 'var(--bg-subtle)', stroke: fast ? 'var(--accent)' : 'var(--border-strong)', 'stroke-width': 1.25 });
    if (fast) add('path', { d: 'M12 2.5H32', stroke: 'var(--cyan, #06B6D4)', 'stroke-width': 2 });
    add('path', { d: 'M6.5 9.5H37.5V21.5H31V24.5H27V27H17V24.5H13V21.5H6.5Z', fill: 'var(--bg-canvas)', stroke: 'var(--border-strong)', 'stroke-width': 1.1 });
    let pins = '';
    for (let i = 0; i < 8; i++) pins += `M${12.5 + i * 2.7} 10v5`;
    add('path', { d: pins, stroke: fast ? 'var(--amber-dot)' : 'var(--muted)', 'stroke-width': 1.1 });
    add('rect', { x: 5.5, y: 4.5, width: 6.5, height: 2.6, rx: 0.8, fill: live ? 'var(--green-dot)' : ledOff });
    add('rect', { x: 32, y: 4.5, width: 6.5, height: 2.6, rx: 0.8, fill: live ? (spd >= 2500 ? 'var(--cyan, #06B6D4)' : spd >= 1000 ? 'var(--accent)' : 'var(--amber-dot)') : ledOff });
  }
  return svg;
}

// 4. Flat 1.5px-Stroke Architectural Device Line-Art Glyphs
const DEV_PATHS = {
  iot: 'M4 8.5q0-2 2-2h12q2 0 2 2v5q0 2-2 2H6q-2 0-2-2ZM7 12h10M16.5 9.5h.01M8 18v-1M12 18.5v-1.5M16 18v-1',
  tv: 'M3.5 6.5q0-1.5 1.5-1.5h14q1.5 0 1.5 1.5v9q0 1.5-1.5 1.5H5q-1.5 0-1.5-1.5ZM8.5 20h7M12 17v3',
  speaker: 'M7 4.5q0-1.5 1.5-1.5h7Q17 3 17 4.5v15q0 1.5-1.5 1.5h-7Q7 21 7 19.5ZM12 7.5h.01M12 12a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z',
  camera: 'M4 8.5q0-2 2-2h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2ZM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM16.8 9.5h.01',
  printer: 'M7 8V4.5h10V8M5 8h14q1.5 0 1.5 1.5v5Q20.5 16 19 16h-2v-3H7v3H5q-1.5 0-1.5-1.5v-5Q3.5 8 5 8ZM7 13h10v6.5H7ZM9.5 16h5',
  router: TOPO_PATHS.router,
  nas: 'M6 4.5q0-1.5 1.5-1.5h9Q18 3 18 4.5v15q0 1.5-1.5 1.5h-9Q6 21 6 19.5ZM6 9h12M6 15h12M9 6h3M9 12h3M9 18h3M15 6h.01M15 12h.01M15 18h.01',
  game: 'M7 8.5h10q2.5 0 3 2.5l1 5q.3 2.5-2 2.5-1.2 0-2.2-1.2L15 15.5H9l-1.8 1.8q-1 1.2-2.2 1.2-2.3 0-2-2.5l1-5Q4.5 8.5 7 8.5ZM7.5 12h3M9 10.5v3M15.5 11.5h.01M17.5 13h.01',
  laptop: 'M5 6q0-1.5 1.5-1.5h11Q19 4.5 19 6v9H5ZM3 17.5h18',
  tablet: 'M5.5 4.5q0-1.5 1.5-1.5h10q1.5 0 1.5 1.5v15q0 1.5-1.5 1.5H7q-1.5 0-1.5-1.5ZM10.5 18h3',
  phone: 'M7.5 4q0-1.5 1.5-1.5h6q1.5 0 1.5 1.5v16q0 1.5-1.5 1.5H9q-1.5 0-1.5-1.5ZM10.5 18.5h3',
  default: 'M12 3.5 19.5 7.8v8.4L12 20.5 4.5 16.2V7.8ZM12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5Z',
};

function resolveDeviceKey(hostname, category) {
  const host = String(hostname || '');
  const cat = String(category || '').trim().toLowerCase();
  const has = (re) => re.test(host);
  if (cat === 'iot' || has(/air.?condition|mibt|iot|空调|智能|插座|扫地|净化/i)) return 'iot';
  if (cat === 'tv' || has(/tv|电视|盒子|appletv|chromecast|firetv/i)) return 'tv';
  if (cat === 'speaker' || has(/homepod|sonos|音箱|echo|xiaoai|小爱/i)) return 'speaker';
  if (cat === 'camera' || has(/camera|ipc|hikvision|dahua|ezviz|摄像/i)) return 'camera';
  if (cat === 'printer' || has(/printer|epson|canon|brother|hp.*jet|打印/i)) return 'printer';
  if (cat === 'router' || has(/router|ap-|gateway|fttr|mesh|路由器/i)) return 'router';
  if (cat === 'nas' || has(/nas|server|linux|synology|qnap|ugreen|fnos|pve|esxi|服务器/i)) return 'nas';
  if (cat === 'game' || has(/game|ps5|ps4|xbox|switch|steam|游戏/i)) return 'game';
  if (cat === 'laptop' || cat === 'desktop' || has(/mac|laptop|book|desktop|windows|pc|imac|thinkpad|笔记本|电脑/i)) return 'laptop';
  if (cat === 'tablet' || has(/pad|tablet|平板/i)) return 'tablet';
  if (cat === 'phone' || has(/iphone|apple|苹果|手机|xiaomi|小米|android|安卓|redmi|poco|vivo|oppo|oneplus|realme|pixel|huawei|honor|samsung|galaxy/i)) return 'phone';
  return 'default';
}

export function renderDeviceIconSvg(hostname, accessType, mldSta, category = '', size = 32) {
  const key = resolveDeviceKey(hostname, category);
  const acc = String(accessType || '').trim();
  const glyphSize = Math.max(14, Math.round(size * 0.56));
  const attrs = { class: 'ic-tile ic-dev', 'aria-hidden': 'true' };
  if (size !== 32) attrs.style = { width: `${size}px`, height: `${size}px` };
  let pip = null;
  if (acc || on(mldSta)) {
    const pipCls = on(mldSta) || /mlo/i.test(acc)
      ? 'is-mlo'
      : /fi|wlan|wireless|无线/i.test(acc) ? 'is-wifi' : 'is-wired';
    pip = h('i', { class: `ic-pip ${pipCls}` });
  }
  return h('span', attrs, lineSvg(DEV_PATHS[key], glyphSize, '', 1.5), pip);
}

// 5. Shared UI / Navigation Glyphs (24x24)
const disc = 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z';
const dial = 'M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8Z';
export const UI_ICONS = {
  grid: 'M3 4q0-1 1-1h6v7H3ZM14 3h6q1 0 1 1v6h-7ZM3 14h7v7H4q-1 0-1-1ZM14 14h7v6q0 1-1 1h-6Z',
  devices: 'M12 15H4q-2 0-2-2V6q0-2 2-2h11q2 0 2 2v1M6 19h5m-3-4v4M15 11q0-1 1-1h5q1 0 1 1v8q0 1-1 1h-5q-1 0-1-1ZM18 17.5h1',
  sliders: 'M3 7h3m5 0h10M3 17h10m5 0h3M6 7a2.5 2.5 0 1 0 5 0 2.5 2.5 0 0 0-5 0Zm7 10a2.5 2.5 0 1 0 5 0 2.5 2.5 0 0 0-5 0Z',
  globe: disc + 'M3 12h18M12 3c-5 5-5 13 0 18 5-5 5-13 0-18Z',
  wifi: 'M2 8Q12 0 22 8M5 12q7-6 14 0M8.5 16q3.5-3 7 0M12 19.5h.01',
  shield: 'M12 2.5 20 6v5q0 7-8 10.5Q4 18 4 11V6ZM9 12l2 2 4-4',
  layers: 'M12 3l10 5-10 5L2 8ZM2 12l10 5 10-5M2 16l10 5 10-5',
  settings: dial + 'M10 2h4l1 3 3-1 3 4-2 2v4l2 2-3 4-3-1-1 3h-4l-1-3-3 1-3-4 2-2v-4L3 8l3-4 3 1Z',
  flask: 'M8 3h8M10 3v6L4 18q-1.5 3 2 3h12q3.5 0 2-3l-6-9V3M7 14h10',
  latency: 'M2 12h5l3-8 4 16 3-8h5',
  stopwatch: 'M10 2h4M12 14l3-3M12 6a7.5 7.5 0 1 0 0 15 7.5 7.5 0 0 0 0-15Z',
  down: 'M12 4v16m-6-6 6 6 6-6',
  up: 'M12 20V4m-6 6 6-6 6 6',
  clock: disc + 'M12 7v5l4 2',
  router: TOPO_PATHS.router,
  bolt: 'M13 2 4 14h7l-1 8 10-12h-8Z',
  cpu: 'M6 6h12v12H6ZM10 10h4v4h-4ZM9 3v3m6-3v3M9 18v3m6-3v3M3 9h3m-3 6h3M18 9h3m-3 6h3',
  thermometer: 'M15 14V6a3 3 0 0 0-6 0v8a4.5 4.5 0 1 0 6 0ZM12 10v7m6-9h2m-2 4h1',
  signal: 'M4 18v-2M9 18v-5M14 18v-8M19 18V7',
  refresh: 'M20 12a8 8 0 1 1-2-5l2 2m0-5v5h-5',
  check: 'M5 12l5 5L19 7',
  warn: 'M12 3 2 21h20ZM12 10v4m0 3h.01',
  info: disc + 'M12 11v5m0-9h.01',
  menu: 'M3 6h18M3 12h12M3 18h18',
  search: 'M4 11a7 7 0 1 0 14 0 7 7 0 0 0-14 0ZM16 16l5 5',
  sun: dial + 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
  moon: 'M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10Z',
  logout: 'M10 21H5q-2 0-2-2V5q0-2 2-2h5M16 7l5 5-5 5m5-5H9',
  chevron: 'M9 6l6 6-6 6',
  user: 'M8 8a4 4 0 1 0 8 0 4 4 0 0 0-8 0ZM4 21q1-6 8-6t8 6',
  lock: 'M6 11h12q2 0 2 2v6q0 2-2 2H6q-2 0-2-2v-6q0-2 2-2ZM8 11V7a4 4 0 1 1 8 0v4m-4 4v2',
  eye: dial + 'M2 12q10-14 20 0-10 14-20 0Z',
  eyeOff: 'M3 3l18 18M6 7q-2 1-4 5 6 9 14 6M10 5q7-1 12 7l-2 3M9 10q-1 5 5 5',
};
const aliases = { clients: 'devices', ping: 'latency', pulse: 'latency', rtt: 'latency', download: 'down', upload: 'up', timer: 'stopwatch' };

export function renderUiIconSvg(name, size = 14, cls = '') {
  const key = aliases[name] || name;
  const d = Object.hasOwn(UI_ICONS, key) ? UI_ICONS[key] : UI_ICONS.info;
  return lineSvg(d, size, cls, 1.75, 0.10);
}

export const renderNavIconSvg = (name, cls = 'nav-ic') => renderUiIconSvg(name, 18, cls);

// 6. Pure-Vector Semantic App & App-Store Badges (Infinite DPI, Zero Raster Bloat)
// Ordered by the one-based category ID returned by sqm-npu.
const CAT_GLYPHS = [
  [/加速|游戏|电竞|主机联机|game/i, '#8B5CF6', DEV_PATHS.game],
  [/通话|实时音视频|语音|rtc|voip/i, '#14B8A6', 'M5 10v4M8.5 7v10M12 5v14M15.5 8v8M19 10v4'],
  [/直播|推拉流|live|rtmp/i, '#F43F5E', 'M12 12a1.5 1.5 0 1 0 0 .01M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.5 5.5a9.2 9.2 0 0 0 0 13M18.5 5.5a9.2 9.2 0 0 1 0 13'],
  [/影音|视频|流媒|音乐|media/i, '#6366F1', 'M4 7.5q0-2 2-2h12q2 0 2 2v9q0 2-2 2H6q-2 0-2-2ZM10 9.5l5 2.5-5 2.5Z'],
  [/社交|通讯|chat|im/i, '#10B981', 'M6 17l-1.5 3 3.5-1A8 6.5 0 1 0 6 17Z'],
  [/网页|浏览|搜索|https|http|quic/i, '#0EA5E9', UI_ICONS.globe],
  [/文档|办公|协作|ssh|远程桌面/i, '#3B82F6', 'M6 4h8l4 4v12H6ZM14 4v4h4M9 12h6M9 16h4'],
  [/云盘|云同步|nas|同步|cloud/i, '#06B6D4', 'M7 18h10.5a3.5 3.5 0 0 0 .5-7A5.5 5.5 0 0 0 7.5 9.5 4 4 0 0 0 7 18Z'],
  [/高速下载|下载|更新|ftp|cdn|download/i, '#2563EB', 'M12 5v10m-4-4 4 4 4-4M6 19h12'],
  [/vpn|加密组网|异地组网|代理|隧道|tunnel/i, '#F59E0B', UI_ICONS.shield],
  [/bt|p2p|pcdn|电驴|种子|bittorrent|ed2k/i, '#EF4444', 'M7 7a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm10 0a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm-5 9a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM9 9h6M8 10.7l3 5.6M16 10.7l-3 5.6'],
  [/ntp|dns|tcp|dhcp|系统控制/i, '#64748B', UI_ICONS.clock],
];

function appBadge(accent, size, content) {
  const rx = size >= 38 ? 8 : 7;
  return svgEl('svg', {
    width: size, height: size, viewBox: '0 0 32 32', class: 'ferro-app-ic', 'aria-hidden': 'true',
  },
    svgEl('rect', {
      x: 1, y: 1, width: 30, height: 30, rx,
      fill: accent, 'fill-opacity': 0.14,
      stroke: accent, 'stroke-opacity': 0.34, 'stroke-width': 1,
      'vector-effect': 'non-scaling-stroke',
    }),
    content);
}

function glyphNode(d, accent) {
  return svgEl('g', {
    transform: 'translate(6.4 6.4) scale(0.8)',
    fill: 'none', stroke: accent, 'stroke-width': 2,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round',
  }, svgEl('path', { d }));
}

export function renderMonogramBadgeSvg(abbr, accent = '#3B82F6', size = 40) {
  const txt = String(abbr || '?').trim().slice(0, 3);
  const cjk = /[^\x00-\x7f]/.test(txt);
  const fs = cjk ? 15 : txt.length >= 3 ? 11 : txt.length === 2 ? 12.5 : 15;
  return appBadge(accent, size, svgEl('text', {
    x: 16, y: 16.5, fill: accent, 'text-anchor': 'middle', 'dominant-baseline': 'central',
    'font-family': 'var(--font-sans, system-ui, sans-serif)', 'font-weight': 700, 'font-size': fs,
  }, txt));
}

export function renderAppIconSvg(appName, catId, size = 28) {
  const id = matchAppIdentity(appName);
  if (id) {
    if (id.glyph && Object.hasOwn(APP_GLYPHS, id.glyph)) {
      return appBadge(id.accent, size, glyphNode(APP_GLYPHS[id.glyph], id.accent));
    }
    return renderMonogramBadgeSvg(id.code, id.accent, size);
  }
  const name = String(appName || '');
  const hit = CAT_GLYPHS.find(([re]) => re.test(name)) || CAT_GLYPHS[Number(catId) - 1] || CAT_GLYPHS[5];
  return appBadge(hit[1], size, glyphNode(hit[2], hit[1]));
}
