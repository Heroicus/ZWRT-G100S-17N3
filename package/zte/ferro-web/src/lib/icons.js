// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Bespoke Multi-Tone Hardware, Device, App & Port SVG Library (Zero Deps, Zero innerHTML)

import { cols, rows, spriteUrl, matchRealAppIcon } from './app-icons-map.js';

const W = '#fff', D = '#124', B = '#27e', A = '#6ef', G = '#4fa',
  steel = '#fff #def #9ac #eff', gold = '#ffb #eb4 #951 #fd8';
let serial = 0;

function node(tag, attrs, parent) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  if (parent) parent.appendChild(e);
  return e;
}

function art(width, height = width) {
  const svg = node('svg', {
    width,
    height,
    viewBox: `0 0 ${width} ${height}`,
    'aria-hidden': 'true',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
  });
  const defs = node('defs', {}, svg), cache = {};
  function paint(tone, radial = false) {
    if (!tone.includes(' ')) return tone;
    const key = radial + tone;
    if (!cache[key]) {
      const id = 'ferroInk' + (++serial);
      const g = radial
        ? node('radialGradient', { id }, defs)
        : node('linearGradient', { id, x2: 0.3, y2: 1 }, defs);
      const stops = tone.split(' ');
      stops.forEach((v, i) => node('stop', { offset: i / (stops.length - 1), 'stop-color': v }, g));
      cache[key] = `url(#${id})`;
    }
    return cache[key];
  }
  function pen(parent) {
    const add = (tag, a) => node(tag, a, parent);
    return {
      svg,
      add,
      paint,
      group: (transform) => pen(add('g', { transform })),
      r: (x, y, width, height, rx, f = W, opacity = 1) => add('rect', { x, y, width, height, rx, fill: paint(f), opacity }),
      c: (cx, cy, r, f = W, opacity = 1) => add('circle', { cx, cy, r, fill: paint(f), opacity }),
      p: (d, f = W, opacity = 1) => add('path', { d, fill: paint(f), opacity }),
      l: (d, stroke = W, w = 2) => add('path', { d, fill: 'none', stroke, 'stroke-width': w }),
    };
  }
  return pen(svg);
}

function tile(size, tone) {
  const a = art(size);
  a.r(0.5, 0.5, size - 1, size - 1, 9.5, tone).setAttribute('stroke', '#fff5');
  return a;
}

const fiber = /pon|fiber|光|sc\/apc/i;
const fttrRe = /fttr|olt/i;
const sfpRe = /sfp/i;
const on = (v) => /^(1|true|up|on)$/i.test(String(v ?? ''));

function jack({ r, c, p, paint }, rawName, up, speed, extra = {}) {
  const name = String(rawName || '');
  const spd = Number(speed || 0);
  const live = on(up);
  const fast = spd >= 2500 || /lan\s*1\b|2[.p]5g|2500/i.test(name);
  r(1, 2, 46, 33, 5, D);
  if (sfpRe.test(name)) {
    const present = on(extra.present);
    r(2, 3, 44, 30, 4, live ? '#7fe #0a7 #065' : present ? '#cde #69c #358' : steel);
    r(5, 6, 38, 24, 2.5, '#012 #234');
    r(18, 8, 12, 3.2, 1.2, live ? G : present ? A : '#567');
    for (const cx of [15.5, 32.5]) {
      c(cx, 20, 5.4, '#134 #357');
      c(cx, 20, 3.4, D);
      if (live) c(cx, 20, 6.2, paint('#fff #4fd #1ef0', true));
      c(cx, 20, 1.5, live ? W : present ? A : '#567');
    }
    r(20, 27, 8, 1.6, 0.8, live ? G : '#567');
  } else if (fttrRe.test(name) || fiber.test(name)) {
    const isFttr = fttrRe.test(name);
    const running = on(extra.running);
    r(2, 6, 44, 24, 3, steel);
    for (const x of [5, 43]) c(x, 18, 1.6, D);
    r(8, 1, 32, 33, 4, isFttr ? '#7fd #097 #044' : '#8fd #0a8 #065');
    r(11, 4, 26, 27, 2, isFttr ? '#044 #1c9' : '#054 #1da');
    p('M13 10H20V6H28V10H35V28H13Z', '#124 #179');
    c(24, 19, 8, isFttr ? '#0a7 #5fd' : '#28d #7ef');
    c(24, 19, 6, steel);
    c(24, 19, 4, D);
    if (live) c(24, 19, 9, paint('#fff #4fd #1ef0', true));
    else if (running) c(24, 19, 7, paint('#aff #3bf #1ef0', true));
    c(24, 19, 1.6, live ? W : running ? A : '#567');
  } else {
    r(2, 1, 44, 32, 4, fast ? gold : steel);
    p('M6 8H42V24H35V28H30V31H18V28H13V24H6Z', '#012 #346');
    p('M4 12L10 16V20L4 17M44 12L38 16V20L44 17', steel);
    for (let i = 0; i < 8; i++) r(12.5 + i * 3, 9, 2, 9, 0.6, gold);
    r(17, 26, 14, 1, 0.5, steel);
    for (const x of [5, 34]) {
      r(x, 3, 9, 4, 1, D);
      r(x + 1, 4, 7, 2, 1, live ? (x === 5 ? G : spd >= 1000 ? A : '#fb4') : '#456');
    }
  }
}

export function renderPortVisualSvg(name, up, speedMbps, extra) {
  const a = art(48, 36);
  jack(a, name, up, speedMbps, extra);
  return a.svg;
}

export function renderGatewayHeroSvg({ ponUp, wifi7Active, ports } = {}) {
  const { svg, add, group, r, c, p, l, paint } = art(240, 110);
  const label = (x, y, t, fill = D) => {
    const el = add('text', {
      x,
      y,
      fill,
      'font-family': 'sans-serif',
      'font-weight': 600,
      'font-size': 5.5,
      'text-anchor': 'middle',
    });
    el.textContent = t;
  };
  add('ellipse', { cx: 120, cy: 95, rx: 120, ry: 15, fill: paint('#1248 #1240', true) });
  r(22, 74, 196, 25, 9, D);
  r(10, 40, 220, 56, 15, '#abc #fff #edf5ff #abc');
  p('M11 48Q11 44 15 39L37 13Q43 6 54 6H186Q197 6 203 13L225 39Q229 44 229 48Q229 55 215 55H25Q11 55 11 48Z', '#e2efff #fff #c9dcf2');
  l('M15 52Q18 55 26 55H214Q222 55 225 52', W, 1.5);
  for (let i = 28; i < 68; i += 4) l(`M${i} 42l12-20M${240 - i} 42l-12-20`, '#abc', 1.6);
  l('M101 21h11l-11 10h11M116 21h10m-5 0v10M140 21h-10v10h10m-10-5h8', '#37b', 2.5);
  label(120, 41, 'G100S-17N3');
  r(20, 61, 43, 26, 7, '#346 #123');
  for (const [x, t, active, f] of [[31, 'PON', ponUp, G], [51, 'Wi-Fi 7', wifi7Active, A]]) {
    if (on(active)) c(x, 70, 9, paint(`${f} ${f}0`, true));
    c(x, 70, 2.6, on(active) ? f : '#456');
    c(x, 69.5, 1, W, on(active) ? 0.9 : 0.2);
    label(x, 82, t, W);
  }
  const links = [];
  let n = 0;
  for (const [key, v] of Object.entries(ports || {})) {
    const name = String(v?.name || v?.label || v?.key || key);
    if (fiber.test(name) || /usb|sfp/i.test(name)) continue;
    links[/lan\s*(\d)/i.exec(name)?.[1] || ++n] = v;
  }
  for (let i = 0; i < 6; i++) {
    const x = 69 + 25 * i;
    const v = links[i];
    const spd = v?.speed ?? v?.speedMbps ?? v?.speed_mbps;
    jack(group(`translate(${x} 61) scale(.5)`), i ? 'lan' + i : 'pon', i ? (v?.up ?? v?.carrier ?? v) : ponUp, spd);
    label(x + 12, 86, i ? (i === 1 ? '2.5G' : '1G') : 'XG-PON');
  }
  return svg;
}

function pad({ p, l, c }, body = W, key = '#63c') {
  p('M13 11Q8 11 7 16L5 24Q5 31 11 27L15 23H23L27 27Q33 31 33 24L31 16Q30 11 25 11Z', body);
  l('M10 17h6m-3-3v6', key);
  c(24, 18, 1.6, key);
  c(28, 15, 1.6, '#fb3');
}

export function renderDeviceIconSvg(hostname, accessType, mldSta) {
  const a = tile(36, '#f7fcff #d5e5fb'), { svg, r, p, c, l } = a;
  const host = String(hostname || '');
  const acc = String(accessType || '');
  const has = (re) => re.test(host);
  const screen = '#4ef #26e #42a';
  const tab = has(/pad|tablet|平板/i), mi = has(/xiaomi|小米|android|安卓|redmi/i);
  if (has(/air.?condition|mibt|iot|空调/i)) {
    r(5, 8, 26, 14, 4, steel);
    r(6, 9, 24, 9, 3, W);
    r(8, 18, 20, 2, 1, D);
    c(26, 14, 1, G);
    l('M11 23q0 3-2 4M17 23v5M23 23q0 3 2 4', B, 1.5);
  } else if (has(/tv|电视|盒子/i)) {
    l('M18 23v4m-6 0h12', D);
    r(4, 8, 28, 16, 3, D);
    r(6, 10, 24, 12, 2, screen);
    p('M16 12L22 16L16 20Z');
  } else if (has(/nas|server|linux|服务器/i)) {
    r(8, 6, 20, 24, 4, D);
    for (let y = 8; y < 28; y += 7) {
      r(10, y, 16, 6, 1.5, '#89b #457');
      r(12, y + 2, 7, 2, 1, D);
      c(23, y + 3, 1, G);
    }
  } else if (has(/game|ps5|switch|游戏/i)) {
    pad(a, screen, W);
  } else if (has(/mac|laptop|book|笔记本/i)) {
    r(6, 8, 24, 17, 3, D);
    r(8, 10, 20, 13, 1, screen);
    p('M3 25H33L30 28H6Z', steel);
    r(15, 25, 6, 1, 1, D);
  } else if (tab || mi || has(/iphone|apple|苹果|手机/i)) {
    const x = tab ? 8 : 10;
    r(x, 5, 36 - 2 * x, 26, 4, D);
    r(x + 1.5, 6.5, 33 - 2 * x, 23, 3, mi ? '#fc6 #f53 #b3a' : screen);
    p(`M${x + 2} 22Q17 13 ${34 - x} 15V21Q18 19 ${x + 2} 27Z`, W, 0.22);
    if (!tab) r(mi ? 17 : 15, 8, mi ? 2 : 6, 2, 1, D);
    r(15, 27, 6, 1, 1);
  } else {
    r(7, 7, 22, 22, 7, screen);
    c(18, 18, 7, W, 0.3);
    c(18, 18, 4);
    c(18, 18, 2, B);
  }
  if (acc || on(mldSta)) {
    const m = on(mldSta) || /mlo/i.test(acc);
    c(29, 29, 6);
    c(29, 29, 5, m ? '#84e' : B);
    l(
      m
        ? 'M26 30l3-3M29 31l3-3'
        : /fi|wlan|无线/i.test(acc)
          ? 'M26 28q3-3 6 0M28 30q1-1 2 0M29 32h0'
          : 'M26 28h6v2h-6zM29 30v2',
      W,
      1.4
    );
  }
  return svg;
}

const shield = 'M19 6L30 10V18Q30 27 19 32Q8 27 8 18V10Z';

// Apple SF Symbols-style crisp 24x24 line UI icon registry (zero external links)
export const UI_ICONS = {
  latency: 'M2.5 12h4l2.2-6 3.6 12 2.4-6h6.8',
  stopwatch: 'M10 2h4M12 14l3-3M12 6a7.5 7.5 0 1 0 0 15 7.5 7.5 0 0 0 0-15Z',
  down: 'M12 4v15m0 0-5.5-5.5M12 19l5.5-5.5',
  up: 'M12 20V5m0 0-5.5 5.5M12 5l5.5 5.5',
  clock: 'M12 7v5l3.5 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z',
  wifi: 'M2.5 8.5a15 15 0 0 1 19 0M5.8 12.2a10 10 0 0 1 12.4 0M9.2 15.8a4.8 4.8 0 0 1 5.6 0M12 19.2h.01',
  globe: 'M3 12h18M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm0 0c2.5 2.6 4 5.7 4 9s-1.5 6.4-4 9c-2.5-2.6-4-5.7-4-9s1.5-6.4 4-9Z',
  router: 'M4.5 13h15a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2h-15a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2ZM6.5 16.5h.01M10 16.5h.01M14 16.5h3.5M7 13V7M17 13V7',
  shield: 'M12 2.5 20 6v5.5c0 4.8-3.4 8.6-8 10-4.6-1.4-8-5.2-8-10V6l8-3.5Z',
  bolt: 'M13 2 4.5 13.5H12L11 22l8.5-11.5H12L13 2Z',
  cpu: 'M7 7h10v10H7ZM9 3v4M15 3v4M9 17v4M15 17v4M3 9h4M3 15h4M17 9h4M17 15h4',
  thermometer: 'M14 14.8V5a2 2 0 1 0-4 0v9.8a3.5 3.5 0 1 0 4 0Z',
  signal: 'M4 18v-2M9 18v-5M14 18v-8M19 18V7',
  refresh: 'M20 12a8 8 0 1 1-2.3-5.7L20 8.5M20 4v4.5h-4.5',
  check: 'M5 12.5 9.5 17 19 7.5',
  warn: 'M12 4 2.5 20h19L12 4Zm0 6v4.5M12 17.5h.01',
  info: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm0 8v5M12 8h.01',
  devices: 'M4 5h11a1.5 1.5 0 0 1 1.5 1.5v7A1.5 1.5 0 0 1 15 15H4a1.5 1.5 0 0 1-1.5-1.5v-7A1.5 1.5 0 0 1 4 5Zm4.5 10v3.5M6 18.5h5M17 9.5h3a1.5 1.5 0 0 1 1.5 1.5v7a1.5 1.5 0 0 1-1.5 1.5h-3a1.5 1.5 0 0 1-1.5-1.5v-7A1.5 1.5 0 0 1 17 9.5Z',
};
const UI_ICON_ALIASES = { ping: 'latency', pulse: 'latency', rtt: 'latency', download: 'down', upload: 'up', timer: 'stopwatch' };

export function renderUiIconSvg(name, size = 14, cls = '') {
  const key = UI_ICON_ALIASES[name] || name;
  const d = UI_ICONS[key] || UI_ICONS.info;
  const svg = node('svg', {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 2,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  });
  if (cls) svg.setAttribute('class', cls);
  node('path', { d }, svg);
  return svg;
}

// Category & system-protocol vector fallback tiles for non-consumer-app flows (all 12 sqm-npu categories covered)
const apps = [
  [/加速|游戏|电竞|主机联机|game/i, '#b7f #52c', pad, 1],
  [/通话|实时音视频|语音|rtc|voip/i, '#2dc #099', ({ r }) => [6, 14, 22, 12, 18, 8].forEach((ht, i) => r(7 + 4.3 * i, 19 - ht / 2, 2.6, ht, 2)), 2],
  [/直播|推拉流|live|rtmp/i, '#f68 #d25', ({ c, l }) => {
    c(19, 19, 3);
    l('M13.5 13.5a7.8 7.8 0 0 0 0 11M24.5 13.5a7.8 7.8 0 0 1 0 11M9.5 10a12.8 12.8 0 0 0 0 18M28.5 10a12.8 12.8 0 0 1 0 18', W, 2.1);
  }, 3],
  [/影音|视频|流媒|音乐|media/i, '#78f #43c', ({ r, p }) => {
    r(7, 9, 24, 20, 5, W, 0.22);
    p('M15 13L26 19L15 25Z');
  }, 4],
  [/社交|通讯|chat|im/i, '#4d8 #0a6', ({ p }) => {
    p('M11 22l-2 4 4.5-1.5A8.5 7 0 1 0 11 22');
    p('M27 25.5l1.5 3.5-4-1.2A7 5.8 0 1 1 27 25.5', '#dff');
  }, 5],
  [/网页|浏览|搜索|https|http|quic/i, '#4df #26e', ({ c, l }) => {
    c(19, 19, 11, W, 0.16);
    l('M8 19h22M19 8a11 11 0 1 0 0 22 11 11 0 0 0 0-22Zm0 0c3 3 4.6 6.8 4.6 11s-1.6 8-4.6 11c-3-3-4.6-6.8-4.6-11S16 11 19 8Z', W, 1.8);
  }, 6],
  [/文档|办公|协作|ssh|远程桌面/i, '#6cf #25e', ({ r, l, p }) => {
    r(8, 10, 18, 21, 3, A, 0.8);
    p('M12 7H23L30 14V28H12Z');
    p('M23 7V14H30Z', '#bef');
    l('M16 18h10M16 22h7', B);
  }, 7],
  [/云盘|云同步|nas|同步|cloud/i, '#eff #bde', ({ p }) => p('M12 28a6 6 0 0 1-1-12a9 9 0 0 1 17 1a5.6 5.6 0 0 1-1 11Z', '#5cf #16f'), 8],
  [/高速下载|下载|更新|ftp|cdn|download/i, '#3cf #07d', ({ l }) => {
    l('M19 9v14m0 0-5.5-5.5M19 23l5.5-5.5M9 27h20', W, 2.5);
  }, 9],
  [/vpn|加密组网|异地组网|代理|隧道|tunnel/i, '#fc5 #d80', ({ p, r, l, c }) => {
    p(shield);
    r(13, 17, 12, 9, 2, '#d81');
    l('M16 17v-2a3 3 0 0 1 6 0v2', '#d81');
    c(19, 21, 1.4);
  }, 10],
  [/bt|p2p|pcdn|电驴|种子|bittorrent|ed2k/i, '#f95 #d43', ({ c, l }) => {
    l('M13 13l12 0M13 13l6 12M25 13l-6 12', W, 2.2);
    c(13, 13, 3.2);
    c(25, 13, 3.2);
    c(19, 25, 3.6);
  }, 11],
  [/ntp|dns|tcp|dhcp|系统控制/i, '#9bc #346', ({ c, l }) => {
    c(19, 19, 12);
    c(19, 19, 10, '#468');
    l('M19 12v7l5 3');
    c(19, 19, 1.6, A);
  }, 12],
];

const APP_ICON_SIZE = 38;

export function renderAppIconSvg(appName, catId) {
  const real = matchRealAppIcon(appName);
  if (real) {
    const el = document.createElement('span');
    el.className = 'app-icon-real';
    el.setAttribute('aria-hidden', 'true');
    const s = el.style;
    s.width = `${APP_ICON_SIZE}px`;
    s.height = `${APP_ICON_SIZE}px`;
    s.borderRadius = '9.5px';
    s.display = 'inline-block';
    s.flexShrink = '0';
    s.backgroundImage = `url('${spriteUrl}')`;
    s.backgroundRepeat = 'no-repeat';
    s.backgroundSize = `${cols * APP_ICON_SIZE}px ${rows * APP_ICON_SIZE}px`;
    s.backgroundPosition = `${-real.col * APP_ICON_SIZE}px ${-real.row * APP_ICON_SIZE}px`;
    s.boxShadow = 'inset 0 0 0 0.5px rgba(0,0,0,0.08), 0 2px 6px rgba(15,23,42,0.08)';
    return el;
  }
  const name = String(appName || '');
  const hit = apps.find((x) => x[0].test(name)) || apps.find((x) => x[3] === Number(catId)) || apps[5];
  const a = tile(APP_ICON_SIZE, hit[1]);
  hit[2](a);
  return a.svg;
}
