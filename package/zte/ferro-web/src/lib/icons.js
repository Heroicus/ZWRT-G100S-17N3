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

function bag({ r, l }) {
  r(9, 14, 20, 16, 4);
  l('M14 15V13a5 5 0 0 1 10 0v2', W, 2.6);
}

const shield = 'M19 6L30 10V18Q30 27 19 32Q8 27 8 18V10Z';
const apps = [
  [/微信|wechat|weixin/i, '#4e8 #0b6', ({ p, c }) => {
    p('M9 20L8 24L13 22A10 8 0 1 0 9 20');
    for (const x of [12, 19]) c(x, 14, 1.3, '#0b6');
    const d = 'M29 26L30 30L25 28A8 7 0 1 1 29 26';
    p(d, '#0b6').setAttribute('transform', 'translate(-1 -1)');
    p(d, '#eff');
    for (const x of [21, 27]) c(x, 21, 1.2, '#0b6');
  }],
  [/抖音|douyin|tiktok/i, '#223 #001', ({ p }) => {
    const d = 'M19 7h4q0 6 6 6v4q-4 0-6-2v8a8 8 0 1 1-9-8v4a4 4 0 1 0 5 4Z';
    p(d, '#0ff').setAttribute('transform', 'translate(-1 -1)');
    p(d, '#f15').setAttribute('transform', 'translate(1 1)');
    p(d);
  }],
  [/deepseek/i, '#3bf #23d', ({ p, c, l }) => {
    p('M5 17Q13 7 21 17Q26 22 27 16Q23 15 24 10Q28 10 29 13Q31 10 34 11Q34 16 30 17C26 33 8 30 5 17');
    c(11, 18, 1.4, B);
    l('M14 16q5 8 10 6', B, 1.6);
  }],
  [/豆包|doubao/i, '#adf #75f', ({ p, c, paint }) => {
    c(19, 19, 13, paint('#fff #9ef #97f #fcf', true));
    p('M7 21Q18 19 25 8Q37 25 15 30Q24 22 7 21', W, 0.6);
    c(14, 12, 2);
  }],
  [/百度|baidu/i, '#58f #13d', ({ c, p }) => {
    for (const [x, y] of [[9, 17], [15, 11], [23, 11], [29, 17]]) c(x, y, 3);
    p('M19 16Q23 16 27 23Q30 31 19 28Q8 31 11 23Q15 16 19 16');
    p('M19 19l1 3 3 1-3 1-1 3-1-3-3-1 3-1Z', B);
  }],
  [/拼多多|pinduoduo|pdd/i, '#f76 #e24', (a) => {
    bag(a);
    a.r(7, 13, 24, 5, 2, '#fee');
    a.l('M19 13v17M9 19h20', '#f43', 2.5);
  }],
  [/淘宝|天猫|taobao|tmall/i, '#fa3 #f40', (a) => {
    bag(a);
    a.l('M13 21q6 9 12 0', '#f60', 2.5);
  }],
  [/支付宝|alipay/i, '#4cf #07e', ({ l, p }) => {
    p(shield, W, 0.18);
    l('M10 12H28M19 8V16M12 16H25C19 34 5 30 8 23S25 26 35 28', W, 2.6);
  }],
  [/小米|xiaomi|miui/i, '#f93 #f50', ({ p }) => p('M7 11h12q6 0 6 6v10h-4V17q0-2-2-2h-8v12H7ZM14 18h4v9h-4ZM28 11h4v16h-4Z')],
  [/钉钉|dingtalk/i, '#4df #16f', ({ p }) => p('M6 7L32 12L23 22H27L15 33L18 24Q12 24 11 20L19 19Q10 19 9 15L21 16Q7 13 6 7')],
  [/腾讯文档|tencent.?doc|docs\.qq/i, '#6cf #25e', ({ r, l, p }) => {
    r(8, 10, 18, 21, 3, A, 0.8);
    p('M12 7H23L30 14V28H12Z');
    p('M23 7V14H30Z', '#bef');
    l('M16 18h10M16 22h7', B);
  }, 7],
  [/哔哩|bili|B站/i, '#f9b #e58', ({ r, l }) => {
    r(6, 12, 26, 18, 5);
    r(9, 15, 20, 12, 3, '#f69');
    l('M13 7l5 5h2l5-5M13 21l2-2M23 19l2 2', W, 2.5);
  }],
  [/youtube/i, '#f54 #d02', ({ r, p }) => {
    r(5, 10, 28, 18, 5);
    p('M16 14L25 19L16 24Z', '#e12');
  }],
  [/apple|icloud|苹果/i, '#fff #bdf', ({ p }) => p('M12 28a6 6 0 0 1-1-12a9 9 0 0 1 17 1a5.6 5.6 0 0 1-1 11Z', '#6df #16f'), 8],
  [/github|开发/i, '#446 #112', ({ l }) => {
    l('M13 13l-6 6 6 6M25 13l6 6-6 6', W, 2.6);
    l('M22 9l-6 20', A, 2.6);
  }],
  [/通话|实时音视频|rtc|voip/i, '#2dc #099', ({ r }) => [6, 14, 22, 12, 18, 8].forEach((ht, i) => r(7 + 4.3 * i, 19 - ht / 2, 2.6, ht, 2)), 2],
  [/加速|游戏|电竞|game/i, '#b7f #52c', pad, 1],
  [/ntp|系统控制/i, '#9bc #346', ({ c, l }) => {
    c(19, 19, 12);
    c(19, 19, 10, '#468');
    l('M19 12v7l5 3');
    c(19, 19, 1.6, A);
  }, 12],
  [/vpn|加密|隧道|tunnel/i, '#fc5 #d80', ({ p, r, l, c }) => {
    p(shield);
    r(13, 17, 12, 9, 2, '#d81');
    l('M16 17v-2a3 3 0 0 1 6 0v2', '#d81');
    c(19, 21, 1.4);
  }, 10],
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
  const hit = apps.find((x) => x[0].test(name)) || apps.find((x) => x[3] === Number(catId));
  const a = tile(APP_ICON_SIZE, hit?.[1] || '#4df #35e');
  if (hit) hit[2](a);
  else {
    a.c(19, 19, 12, W);
    a.c(19, 19, 10, '#58f');
    a.l('M19 8Q7 19 19 30M8 19H13', W, 1.5);
    a.p('M17 12L28 19L17 26Z');
  }
  return a.svg;
}
