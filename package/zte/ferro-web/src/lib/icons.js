// SPDX-License-Identifier: GPL-2.0-only
// Local vector artwork. Paint servers are scoped to one drawing, including its inset ports.
import { h, svgEl } from './dom.js';
import { cols, rows, spriteUrl, matchRealAppIcon } from './app-icons-map.js';

const W = '#fff', D = '#10213b', B = '#1966ef', A = '#50eaff', G = '#50ffc7';
const steel = '#fff #c2cfde #879ab0 #e9f1fa', gold = '#fff1c7 #e4b769 #a57032 #ffe7a4';
const ice = '#cfffff #349aff #1543bb', glass = '#fff #ecf5ff #b2c5e0';
const graphite = '#41454a #24272b #101114', black = '#0a0b0e';
let serial = 0;

function art(width, height = width) {
  const defs = svgEl('defs');
  const svg = svgEl('svg', {
    width, height, viewBox: `0 0 ${width} ${height}`, 'aria-hidden': 'true',
    'stroke-linecap': 'round', 'stroke-linejoin': 'round',
  }, defs);
  const cache = new Map();
  function paint(tone, radial = false) {
    if (!tone.includes(' ')) return tone;
    const key = radial + tone;
    if (!cache.has(key)) {
      const id = 'ferroInk' + (++serial);
      const g = radial ? svgEl('radialGradient', { id }) : svgEl('linearGradient', { id, x2: 0.22, y2: 1 });
      const stops = tone.split(' ');
      stops.forEach((v, i) => g.appendChild(svgEl('stop', { offset: i / (stops.length - 1), 'stop-color': v })));
      defs.appendChild(g);
      cache.set(key, `url(#${id})`);
    }
    return cache.get(key);
  }
  function pen(parent) {
    const add = (tag, a) => parent.appendChild(svgEl(tag, a));
    return {
      svg, add, paint,
      group: (transform) => pen(add('g', { transform })),
      r: (x, y, width, height, rx, f = W, opacity = 1) => add('rect', { x, y, width, height, rx, fill: paint(f), opacity }),
      c: (cx, cy, r, f = W, opacity = 1) => add('circle', { cx, cy, r, fill: paint(f), opacity }),
      p: (d, f = W, opacity = 1) => add('path', { d, fill: paint(f), opacity }),
      l: (d, stroke = W, w = 2) => add('path', { d, fill: 'none', stroke: paint(stroke), 'stroke-width': w }),
    };
  }
  return pen(svg);
}

function tile(size, tone) {
  const a = art(size);
  a.r(.5, .5, size - 1, size - 1, 10, tone).setAttribute('stroke', '#10213b20');
  a.r(1.5, 1.5, size - 3, size - 3, 9, 'none').setAttribute('stroke', '#ffffff61');
  a.p(`M2 12Q2 2 12 2H${size - 12}Q${size - 2} 2 ${size - 2} 12L2 22Z`, W, .12);
  return a;
}

export function renderBrandLogoSvg() {
  const { svg, p, l } = tile(40, '#44d9ff #1464f7 #132cb5');
  svg.setAttribute('class', 'sb-logo');
  p('M10 10H32L27 16H16V29L10 33Z', glass);
  p('M10 10L16 16V29L10 33Z', '#b8fcff #3cb8ff');
  p('M16 19H28L23 25H16Z', '#fff #76f4ff');
  p('M10 10H32L16 16Z');
  l('M10 32V10H31M16 19H27', '#fff9', 1);
  return svg;
}

export function renderForgeCheckSvg(valid = false) {
  const circle = { cx: 10, cy: 10, r: 7 };
  return svgEl('svg', { viewBox: '0 0 20 20', class: `forge-check${valid ? ' is-valid' : ''}`, 'aria-hidden': 'true' },
    svgEl('circle', { ...circle, fill: 'none', stroke: 'var(--border-strong)', 'stroke-width': 1.6 }),
    ...['fc-ring', 'fc-fill'].map(cls => svgEl('circle', { ...circle, class: cls })),
    svgEl('path', { d: 'M7 10.2l2 2 4-4.2', class: 'fc-tick' }));
}

export function renderTopoNodeSvg(kind) {
  const { svg, p, c, r, l } = art(40);
  if (kind === 'globe') {
    c(20, 20, 17, ice);
    l('M4 20h32M20 4c-12 8-12 24 0 32 12-8 12-24 0-32ZM7 11q13 6 26 0M7 29q13-6 26 0', '#e8fcff', 1.5);
    c(31, 10, 3);
  } else if (kind === 'fiber') {
    p('M20 2 37 31 15 37 3 27Z', '#8dfff2 #009fab #143ab1');
    p('M20 2 15 37 3 27Z', '#e5ffff #4aeacb');
    p('M20 2 37 31 25 25Z', '#c2fffc');
    l('M2 23l16-5 18 6M18 18l20-2', W, 1.7);
    c(18, 18, 3);
  } else if (kind === 'wifi') {
    l('M3 13q17-16 34 0M9 20q11-10 22 0M15 27q5-5 10 0', '#38ccff #1854d8', 4.5);
    c(20, 33, 2.6, B);
  } else if (kind === 'router') {
    // Keep the five blades and the I/O colours distinct even at 31 px.
    for (const x of [3, 11, 20, 29, 37]) {
      const y = x === 3 || x === 37 ? 8 : 4;
      r(x - 1.7, y, 3.4, 28 - y, .8, graphite);
      l(`M${x - 1} ${y + 1}v14`, '#fff4', .7);
    }
    p('M3 26 8 20H32L37 26V35H3Z', black);
    p('M3 26 8 20H32L37 26Z', graphite);
    p('M18 21H24L23 22.5H19.5L19 23H22L21 24H18.5L18 25H16Z', glass);
    r(4.5, 27, 31, 6.5, 0, glass);
    r(5, 28, 8, 4.5, 0, black);
    c(7, 30, 1.2, G);
    c(11, 30, 1.2, A);
    for (let x = 14; x < 34; x += 4) {
      r(x, 28, 3.5, 4.5, 0, x === 14 ? B : '#ffc400');
      r(x + .6, 29.5, 2.3, 2, 0, black);
    }
  } else {
    r(2, 16, 36, 15, 5, '#5295ef #1c4184');
    p('M2 19Q2 17 8 10Q9 8 13 8H27Q31 8 32 10Q38 17 38 19Z', ice);
    l('M4 19H36', '#fff9', 1);
    for (let i = 6; i <= 27; i += 7) {
      r(i, 22, 5, 5, 1, D);
      r(i + 1, 23, 3, 1, .5, A);
    }
    l('M12 35h16m-8-4v4', B, 2);
  }
  return svg;
}

const fiber = /pon|fiber|光|sc\/apc/i;
const fttrRe = /fttr|olt/i;
const sfpRe = /sfp/i;
const on = (v) => /^(1|true|up|on)$/i.test(String(v ?? ''));

function jack({ r, c, p, l, paint }, rawName, up, speed, extra = {}) {
  const name = String(rawName || ''), spd = Number(speed || 0), live = on(up);
  const fast = spd >= 2500 || /lan\s*1\b|2[.p]5g|2500/i.test(name);
  const bore = (x, y, size, tint) => {
    c(x, y, size, steel);
    c(x, y, size * .77, tint);
    c(x, y, size * .54, D);
    if (live) c(x, y, size * 1.4, paint(`#fff ${tint} ${tint}00`, true));
    c(x, y, size * .23, live ? W : '#52637b');
  };
  r(1, 2, 46, 33, 5, D);
  if (sfpRe.test(name)) {
    r(2, 1, 44, 32, 4, steel);
    r(5, 5, 38, 25, 2, '#071429 #3c5271');
    for (const x of [7, 25]) {
      r(x, 8, 16, 19, 2, D);
      r(x + 4, 6, 8, 3, 1, on(extra.present) || live ? A : '#72849c');
      bore(x + 8, 18, 6, x === 7 ? G : A);
    }
    l('M12 31h24', '#fff9', 1);
  } else if (fttrRe.test(name) || fiber.test(name)) {
    const fttr = fttrRe.test(name);
    r(1, 5, 46, 26, 3, steel);
    for (const x of [5, 43]) {
      c(x, 18, 2, D);
      c(x, 18, 1.2, steel);
    }
    r(8, 1, 32, 33, 4, fttr ? '#89faff #018cbd #03546d' : '#70ffbe #02b477 #006049');
    r(11, 4, 26, 27, 2, '#06374b #7ccecc');
    p('M13 10H20V6H28V10H35V28H13Z', D);
    bore(24, 19, 8, fttr ? A : G);
    r(20, 2, 8, 1.5, .75, live || on(extra.running) ? W : '#fff6');
  } else {
    r(2, 1, 44, 32, 4, fast ? gold : steel);
    p('M6 8H42V24H35V28H30V31H18V28H13V24H6Z', '#071020 #344761');
    p('M4 12L10 16V20L4 17M44 12L38 16V20L44 17', steel);
    for (let i = 0; i < 8; i++) r(12.5 + i * 3, 9, 2, 10, .6, '#fa5 #fff5c7 #be8126');
    l('M16 25h16M19 29h10', '#94a7bf', 1);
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

export function renderGatewayHeroSvg({ ponUp, wifi7Active, ports, model } = {}) {
  const { svg, add, group, r, c, p, l, paint } = art(260, 154);
  svg.setAttribute('class', 'gateway-art');
  const label = (x, y, t, size = 4.5, fill = D, transform) => {
    add('text', {
      x, y, fill, transform, 'font-family': 'sans-serif', 'font-weight': 600,
      'font-size': size, 'text-anchor': 'middle',
    }).textContent = t;
  };

  // The hinge is the local origin; the two near paddles sit outside the chassis.
  const blade = (x, y, angle, scale = 1) => {
    const g = group(`translate(${x} ${y}) rotate(${angle}) scale(${scale})`);
    g.r(-4, -12, 8, 13, 2, black);
    g.r(-6, -76, 12, 67, 2, graphite);
    g.p('M3-76 6-74V-11L3-9Z', black, .6);
    g.l('M-5-12V-73Q-5-75-3-75H3', '#fff3', .7);
    g.r(-5, -7, 10, 3, 1, graphite);
    g.l('M-4-6H4', '#fff3', .6);
    g.c(0, -1, 4, graphite);
    g.c(0, -1, 2, black);
  };

  add('ellipse', { cx: 130, cy: 141, rx: 128, ry: 12, fill: paint('#10172288 #10172200', true) });
  for (const x of [30, 198]) r(x, 138, 18, 5, 1, black);
  r(20, 108, 206, 32, 0, black);
  const side = group('translate(226 108) skewY(-45)');
  side.r(0, 0, 27, 32, 0, '#393c41 #24262b');
  for (const x of [3, 15]) {
    for (let y = 6; y <= 26; y += 4) side.r(x, y, 9, 2.5, 0, black);
  }
  p('M20 108 47 81H253L226 108Z', graphite);
  p('M47 81H164L99 108H20Z', W, .035);
  l('M21 108H226L252 82', '#fff4', 1);
  for (const [x, y] of [[50, 85], [245, 85], [32, 104], [222, 104]]) {
    c(x, y, 1.4, '#616469');
    c(x, y, .8, black);
  }
  blade(60, 82, -2);
  blade(134, 82, 0);
  blade(208, 82, 2);
  r(16, 110, 6, 7, 1, graphite);
  r(226, 110, 8, 7, 1, graphite);
  blade(17, 114, -2.5, 1.25);
  blade(233, 114, 2.5, 1.25);

  // Board descriptions may also include the vendor and NAND capacity.
  const description = String(model || '');
  const badge = description.match(/G100[SP]-17N\d+/i)?.[0] || description;
  const lid = 'translate(31 0) skewX(-18)';
  p('M55 90H69L65 93H57L56 95H63L60 98H54L52 100H48Z', glass);
  label(90, 99, 'FerroOS', 10, W, lid);
  if (badge && badge !== 'FerroOS') label(185, 99, badge, Math.min(8, 90 / badge.length), '#cbd0d6', lid);

  // Silver fascia: indicators, stacked optical sockets, cage, copper and USB.
  r(23, 111, 200, 26, 0, '#fff #e6e7e9 #bbbfc3');
  for (const y of [118, 128]) {
    c(29, y, 3, black);
    c(29, y, 2.4, graphite);
  }
  l('M28 117a1.5 1.5 0 1 0 2 0M29 116v2M27.5 127q1.5-1.5 3 0M29 129h0', '#fff9', .6);
  for (const [x, y, t, active, f] of [
    [40, 116, 'PWR', true, G], [55, 116, 'SYS', true, G],
    [40, 128, 'PON', ponUp, G], [55, 128, 'Wi-Fi 7', wifi7Active, A],
  ]) {
    const lit = on(active);
    c(x, y, 2.5, black);
    if (lit) c(x, y, 5, paint(`${f} ${f}00`, true));
    c(x, y, 1.6, lit ? f : '#525961');
    label(x, y + 6.5, t, 3.8);
  }
  for (const y of [116, 124]) {
    r(67, y, 14, 7, .5, y === 116 ? '#009e68' : B);
    r(69, y + 1, 10, 5, 0, black);
    c(74, y + 3.5, 1.5, steel);
  }
  label(74, 115, 'XG-PON', 3.8);
  label(74, 135, 'FTTR');
  r(84, 116, 21, 14, 0, '#404950 #11151b #676d72');
  r(86, 118, 17, 9, 0, black);
  p('M86 118H103L101 120H88Z', '#525961');
  l('M89 125h11M85 129h19', '#9aa0a6', 1);
  r(91, 128, 7, 2, 0, black);
  label(94, 135, 'SFP+');
  r(131, 114, 8, 17, 0, black);
  r(132, 115, 4, 15, 0, '#20a4ff #0058ee');
  l('M135 118v2m0 5v2', '#fff9', .6);
  label(135, 135, 'USB 3.0', 3.7);

  // Match physical LAN numbers first; only unnumbered entries use input order.
  const links = [], ordered = [];
  for (const [key, v] of Object.entries(ports || {})) {
    const name = `${v?.name || v?.key || v?.label || ''}:${key}`;
    if (fiber.test(name) || /usb|sfp|fttr|olt|wlan|wan/i.test(name)) continue;
    const id = /lan\s*([1-5])\b/i.exec(name)?.[1];
    if (id) links[id] = v;
    else ordered.push(v);
  }
  for (let i = 1; i <= 5; i++) {
    const x = i === 1 ? 109 : 143 + 19 * (i - 2);
    const v = links[i] ?? ordered.shift();
    const up = on(v?.up ?? v?.carrier ?? v);
    const g = group(`translate(${x} 114)`);
    g.r(-.5, -.5, 19, 18, .5, '#676d72');
    g.r(0, 0, 18, 17, .5, i === 1 ? '#169fff #004acd' : '#ffe45a #efa900');
    g.p('M2 4H16V12H13V14H11V15H7V14H5V12H2Z', black);
    g.l('M4 5v3' + 'm1.5-3v3'.repeat(7), '#e8bb61', .7);
    g.r(1, .5, 4, 2.5, .4, up ? '#00de80' : '#464c50');
    g.r(13, .5, 4, 2.5, .4, up ? '#ff8c00' : '#464c50');
    label(x + 9, 135, i === 1 ? '2.5G' : '1G');
  }
  return svg;
}

function pad({ p, l, c }, body = W, key = '#63c') {
  p('M13 11Q8 11 7 16L5 24Q5 31 11 27L15 23H23L27 27Q33 31 33 24L31 16Q30 11 25 11Z', body);
  l('M10 17h6m-3-3v6', key);
  c(24, 18, 1.6, key);
  c(28, 15, 1.6, '#fb3');
}

export function renderDeviceIconSvg(hostname, accessType, mldSta, category = '') {
  const a = tile(36, 'var(--paper-elev) var(--hl) var(--border-strong)'), { svg, r, p, c, l } = a;
  const host = String(hostname || '');
  const acc = String(accessType || '');
  const cat = String(category || '').trim().toLowerCase();
  const has = (re) => re.test(host);
  const screen = '#95f9ff #268bff #4d39bd';
  const tab = cat === 'tablet' || has(/pad|tablet|平板/i);
  const mi = has(/xiaomi|小米|android|安卓|redmi|poco|vivo|oppo|oneplus|realme|pixel|huawei|honor|samsung|galaxy/i);
  if (cat === 'iot' || has(/air.?condition|mibt|iot|空调|智能|插座|扫地|净化/i)) {
    r(5, 8, 26, 14, 4, steel);
    r(6, 9, 24, 9, 3, glass);
    r(8, 18, 20, 2, 1, D);
    c(26, 14, 1, G);
    l('M11 23q0 3-2 4M17 23v5M23 23q0 3 2 4', B, 1.5);
  } else if (cat === 'tv' || has(/tv|电视|盒子|appletv|chromecast|firetv/i)) {
    l('M18 23v4m-6 0h12', D);
    r(4, 8, 28, 16, 3, D);
    r(6, 10, 24, 12, 2, screen);
    p('M6 10h20L6 19Z', W, .2);
    p('M16 12L22 16L16 20Z');
  } else if (cat === 'speaker' || has(/homepod|sonos|音箱|echo|xiaoai|小爱/i)) {
    r(9, 6, 18, 24, 7, D);
    r(11, 8, 14, 20, 5, '#41454a #1c2838');
    c(18, 13, 2.5, A);
    c(18, 22, 4.2, steel);
    c(18, 22, 2, D);
  } else if (cat === 'camera' || has(/camera|ipc|hikvision|dahua|ezviz|摄像/i)) {
    r(6, 10, 24, 16, 6, steel);
    c(18, 18, 6.2, D);
    c(18, 18, 4, screen);
    c(20, 16, 1.2, W);
    c(26, 13, 1.1, G);
  } else if (cat === 'printer' || has(/printer|epson|canon|brother|hp.*jet|打印/i)) {
    r(10, 6, 16, 7, 1.5, W);
    r(6, 12, 24, 11, 3, D);
    r(9, 20, 18, 9, 1.5, glass);
    l('M12 23h12M12 26h8', B, 1.3);
    c(26, 15, 1.1, G);
  } else if (cat === 'router' || has(/router|ap-|gateway|fttr|mesh|路由器/i)) {
    r(5, 18, 26, 10, 3, D);
    r(7, 20, 22, 6, 2, steel);
    l('M11 18V10M18 18V8M25 18V10', D, 1.8);
    c(10, 23, 1.2, G);
    c(14, 23, 1.2, A);
  } else if (cat === 'nas' || has(/nas|server|linux|synology|qnap|ugreen|fnos|pve|esxi|服务器/i)) {
    r(8, 6, 20, 24, 4, D);
    for (let y = 8; y < 28; y += 7) {
      r(10, y, 16, 6, 1.5, '#bccbe0 #7389a8 #536a8c');
      r(12, y + 2, 7, 2, 1, D);
      c(23, y + 3, 1, G);
    }
  } else if (cat === 'game' || has(/game|ps5|ps4|xbox|switch|steam|游戏/i)) {
    pad(a, has(/switch/i) ? '#ff715e #dc284a' : screen, W);
    r(16, 13, 6, 2, 1, W, .55);
  } else if (cat === 'laptop' || cat === 'desktop' || has(/mac|laptop|book|desktop|windows|pc|imac|thinkpad|笔记本|电脑/i)) {
    r(6, 8, 24, 17, 3, D);
    r(8, 10, 20, 13, 1, screen);
    p('M8 10h20L8 20Z', W, .2);
    p('M3 25H33L30 28H6Z', steel);
    r(15, 25, 6, 1, 1, D);
  } else if (cat === 'phone' || tab || mi || has(/iphone|apple|苹果|手机/i)) {
    const x = tab ? 8 : 10;
    r(x, 5, 36 - 2 * x, 26, 4, D);
    r(x + 1.5, 6.5, 33 - 2 * x, 23, 3, mi ? '#fc6 #f53 #b3a' : screen);
    p(`M${x + 2} 22Q17 13 ${34 - x} 15V21Q18 19 ${x + 2} 27Z`, W, 0.22);
    if (!tab) r(mi ? 17 : 15, 8, mi ? 2 : 6, 2, 1, D);
    r(15, 27, 6, 1, 1);
  } else {
    r(7, 7, 22, 22, 7, screen);
    c(18, 18, 8, D, .38);
    c(18, 18, 6, W, .64);
    c(18, 18, 4);
    c(18, 18, 2, B);
  }
  if (acc || on(mldSta)) {
    const m = on(mldSta) || /mlo/i.test(acc);
    c(29, 29, 6, 'var(--paper)');
    c(29, 29, 5, m ? '#ad73ff #5a31cf' : '#389ffd #1654cd');
    l(
      m
        ? 'M26 30l3-3M29 31l3-3'
        : /fi|wlan|wireless|无线/i.test(acc)
          ? 'M26 28q3-3 6 0M28 30q1-1 2 0M29 32h0'
          : 'M26 28h6v2h-6zM29 30v2',
      W,
      1.4
    );
  }
  return svg;
}

const shield = 'M19 6L30 10V18Q30 27 19 32Q8 27 8 18V10Z';

// Geometry is shared by navigation, field adornments and status glyphs.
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
  router: 'M5 13h14q2 0 2 2v3q0 2-2 2H5q-2 0-2-2v-3q0-2 2-2ZM7 16.5h.1m3 0h.1M14 16.5h3M6 13V6m12 7V6M9 8q3-3 6 0',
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
  return svgEl('svg', {
    width: size, height: size, viewBox: '0 0 24 24', class: cls || null, 'aria-hidden': 'true',
    stroke: 'currentColor', 'stroke-width': 1.75, 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
  }, svgEl('path', { d, fill: 'currentColor', 'fill-opacity': .15, 'fill-rule': 'evenodd' }));
}

export const renderNavIconSvg = (name, cls = 'nav-ic') => renderUiIconSvg(name, 18, cls);

// Ordered by the one-based category ID returned by sqm-npu.
const apps = [
  [/加速|游戏|电竞|主机联机|game/i, '#d6a4ff #9060f5 #5126c0', pad],
  [/通话|实时音视频|语音|rtc|voip/i, '#68ffdf #12bea8 #047d88', ({ r }) => [6, 14, 22, 12, 18, 8].forEach((ht, i) => r(7 + 4.3 * i, 19 - ht / 2, 2.6, ht, 2))],
  [/直播|推拉流|live|rtmp/i, '#ffaf9e #fc5279 #bc1546', ({ c, l }) => {
    c(19, 19, 3);
    l('M13.5 13.5a7.8 7.8 0 0 0 0 11M24.5 13.5a7.8 7.8 0 0 1 0 11M9.5 10a12.8 12.8 0 0 0 0 18M28.5 10a12.8 12.8 0 0 1 0 18', W, 2.1);
  }],
  [/影音|视频|流媒|音乐|media/i, '#a4c4ff #5974fb #4338ae', ({ r, p }) => {
    r(7, 9, 24, 20, 5, W, 0.22);
    p('M15 13L26 19L15 25Z');
  }],
  [/社交|通讯|chat|im/i, '#8aedac #29cf74 #018964', ({ p }) => {
    p('M11 22l-2 4 4.5-1.5A8.5 7 0 1 0 11 22');
    p('M27 25.5l1.5 3.5-4-1.2A7 5.8 0 1 1 27 25.5', '#dff');
  }],
  [/网页|浏览|搜索|https|http|quic/i, '#79efff #22acfa #1d56dd', ({ c, l }) => {
    c(19, 19, 11, W, 0.16);
    l('M8 19h22M19 8a11 11 0 1 0 0 22 11 11 0 0 0 0-22Zm0 0c3 3 4.6 6.8 4.6 11s-1.6 8-4.6 11c-3-3-4.6-6.8-4.6-11S16 11 19 8Z', W, 1.8);
  }],
  [/文档|办公|协作|ssh|远程桌面/i, '#82e4ff #3b92f9 #234cce', ({ r, l, p }) => {
    r(8, 10, 18, 21, 3, A, 0.8);
    p('M12 7H23L30 14V28H12Z');
    p('M23 7V14H30Z', '#bef');
    l('M16 18h10M16 22h7', B);
  }],
  [/云盘|云同步|nas|同步|cloud/i, '#fff #e0f6ff #abd8f5', ({ p }) => p('M12 28a6 6 0 0 1-1-12a9 9 0 0 1 17 1a5.6 5.6 0 0 1-1 11Z', '#5cf #16f')],
  [/高速下载|下载|更新|ftp|cdn|download/i, '#7eeaff #22aff7 #1263de', ({ l }) => {
    l('M19 9v14m0 0-5.5-5.5M19 23l5.5-5.5M9 27h20', W, 2.5);
  }],
  [/vpn|加密组网|异地组网|代理|隧道|tunnel/i, '#ffe4a1 #fab340 #cc6e09', ({ p, r, l, c }) => {
    p(shield);
    r(13, 17, 12, 9, 2, '#d81');
    l('M16 17v-2a3 3 0 0 1 6 0v2', '#d81');
    c(19, 21, 1.4);
  }],
  [/bt|p2p|pcdn|电驴|种子|bittorrent|ed2k/i, '#ffbf90 #fa7758 #c53632', ({ c, l }) => {
    l('M13 13l12 0M13 13l6 12M25 13l-6 12', W, 2.2);
    c(13, 13, 3.2);
    c(25, 13, 3.2);
    c(19, 25, 3.6);
  }],
  [/ntp|dns|tcp|dhcp|系统控制/i, '#adc3dc #6986ae #33466a', ({ c, l }) => {
    c(19, 19, 12);
    c(19, 19, 10, '#468');
    l('M19 12v7l5 3');
    c(19, 19, 1.6, A);
  }],
];

const APP_ICON_SIZE = 38;

export function renderAppIconSvg(appName, catId) {
  const real = matchRealAppIcon(appName);
  if (real) {
    const el = h('span', { class: 'app-icon-real', 'aria-hidden': 'true' });
    const s = el.style;
    s.width = `${APP_ICON_SIZE}px`;
    s.height = `${APP_ICON_SIZE}px`;
    s.backgroundImage = `url('${spriteUrl}')`;
    s.backgroundSize = `${cols * APP_ICON_SIZE}px ${rows * APP_ICON_SIZE}px`;
    s.backgroundPosition = `${-real.col * APP_ICON_SIZE}px ${-real.row * APP_ICON_SIZE}px`;
    return el;
  }
  const name = String(appName || '');
  const hit = apps.find(([pattern]) => pattern.test(name)) || apps[Number(catId) - 1] || apps[5];
  const a = tile(APP_ICON_SIZE, hit[1]);
  hit[2](a);
  return a.svg;
}
