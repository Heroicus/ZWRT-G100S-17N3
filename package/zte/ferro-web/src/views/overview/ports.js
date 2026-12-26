// SPDX-License-Identifier: GPL-2.0-only
import { svgEl } from '../../lib/dom.js';

let serial = 0;
const enabled = v => /^(1|true|up|on)$/i.test(String(v));

export function renderPortVisualSvg(rawName, up, speedMbps, extra = {}) {
  const name = String(rawName || '');
  const usb = /usb/i.test(name);
  const sfp = /sfp/i.test(name);
  const fttr = /fttr|olt/i.test(name);
  const fiber = fttr || /pon|fiber|光|sc\/apc/i.test(name);
  const live = enabled(up);
  const id = 'ov-jack-' + ++serial;
  const defs = svgEl('defs', {});
  const svg = svgEl('svg', {
    class: 'port-cad-svg port-svg', width: 104, height: 68,
    viewBox: '0 0 104 68', preserveAspectRatio: 'xMidYMid meet',
    'aria-hidden': 'true', fill: 'none', 'stroke-linejoin': 'round',
  }, defs);
  function ramp(key, colors, horizontal = false) {
    const axis = horizontal ? { x2: '100%', y2: '0%' } : { x2: '0%', y2: '100%' };
    defs.appendChild(svgEl('linearGradient', { id: id + key, ...axis },
      ...colors.map((color, i) => svgEl('stop', {
        offset: i / (colors.length - 1), 'stop-color': color,
      }))));
    return 'url(#' + id + key + ')';
  }
  const face = ramp('face', ['#fff', '#e6eef6', '#bbc9d8', '#edf4fa']);
  const edge = ramp('edge', ['#8192a7', '#edf4fc', '#98aabd', '#6a7d93', '#cfdae7'], true);
  const well = ramp('well', ['#0e1c2c', '#22354b', '#485e76']);
  const add = (tag, attrs) => svg.appendChild(svgEl(tag, attrs));
  const rect = (x, y, width, height, rx, fill, stroke = 'none') =>
    add('rect', { x, y, width, height, rx, fill, stroke });
  const path = (d, fill, stroke = 'none') => add('path', { d, fill, stroke });
  const disc = (cx, cy, r, fill, stroke = 'none') => add('circle', { cx, cy, r, fill, stroke });
  const gold = () => ramp('pin', ['#96652c', '#fff1af', '#dfa448', '#ffedaa']);
  const x = usb || sfp ? 4 : fiber ? 12 : 9;
  const y = usb || sfp ? 9 : 3;
  const w = 104 - x * 2;
  const h = 65 - y * 2;
  rect(x, y + 3, w, h, 7, '#18344c', 'none').setAttribute('opacity', '.14');
  rect(x, y + 2, w, h, 7, edge, '#8092a7');
  rect(x, y, w, h, 7, face, '#a4b4c6');
  rect(x + 1, y + 1, w - 2, h - 2, 6, 'none', '#ffffff');
  rect(x + 5, y + 5, w - 10, h - 10, 4, edge, '#8699ae');

  if (usb) {
    rect(12, 17, 80, 31, 2, well, '#eef6fd');
    path('M13 47l7-6h64l7 6Z', '#64798e');
    rect(19, 22, 66, 11, 1.5, '#101c2c');
    rect(19, 21, 66, 9, 1, ramp('tongue', ['#65c1ff', '#1271c0']), '#164574');
    for (let i = 0; i < 5; i++) rect(26 + i * 12, 22, 4, 1.5, .4, '#fff0b4');
    const pin = gold();
    for (let i = 0; i < 4; i++) {
      rect(28 + i * 14, 26, 6, 5, .6, pin, '#765729');
    }
    for (const a of [31, 61]) rect(a, 40, 12, 3, 1, edge);
  } else if (sfp) {
    rect(12, 17, 80, 31, 2, well, '#f5faff');
    if (enabled(extra.present) || live) {
      for (const a of [16, 53]) {
        rect(a, 19, 35, 27, 2, face, '#8298ae');
        rect(a + 3, 22, 29, 21, 1, well);
        disc(a + 17.5, 33, 8, edge, '#0f2236');
        disc(a + 17.5, 33, 5, '#1d3046', '#f6faff');
      }
    } else {
      rect(23, 26, 58, 12, 2, '#101c2c');
      const pin = gold();
      for (let i = 0; i < 10; i++) rect(28 + 5 * i, 32, 3, 5, .5, pin);
      path('M13 47l9-7h60l9 7Z', '#71879b');
    }
  } else if (fiber) {
    const collar = ramp('collar', fttr ? ['#86cfff', '#306cc3', '#174c91']
      : ['#8ce4c6', '#279f81', '#0e6d5b']);
    rect(18, 9, 68, 47, 3, collar);
    path('M25 16H44V13H60V16H79V49H25Z', well, '#143344');
    for (const a of [25, 73]) rect(a, 23, 6, 19, 1, collar);
    disc(52, 33, 15, edge, '#0f253a');
    disc(52, 33, 12, face, '#697f98');
    disc(52, 33, 8, well, '#fff');
    disc(52, 33, 4, '#0b1c2f', '#758ba0');
    path('M41 29Q45 18 57 22', 'none', '#fff');
  } else {
    rect(15, 9, 74, 47, 3, face);
    path('M20 13H84V43H73V48H64V54H40V48H31V43H20Z', well, '#657b92');
    path('M20 13L27 20V38L20 43ZM84 13L77 20V38L84 43Z', '#53667d');
    path('M20 13H84L77 20H27Z', '#0d1b2b');
    rect(33, 17, 38, 17, 1.5, '#152333');
    const pin = gold();
    for (let i = 0; i < 8; i++) {
      const a = 35 + i * 4.5;
      rect(a, 18, 2.5, 13, .7, pin);
      rect(a, 29, 2.5, 1, .3, '#fff6ca');
    }
    path('M32 47l5-6h30l5 6H63V53H41V47Z', '#1a2b40');
    rect(44, 45, 16, 3, 1, '#536780');
    rect(22, 46, 7, 4, 1, live && Number(speedMbps) >= 2500 ? '#ffba39' : '#77899c', '#52677f');
  }
  // Link indicator is independent of cage occupancy or controller presence.
  const lx = usb || sfp ? 82 : fiber ? 74 : 78;
  const ly = usb || sfp ? 52 : fiber ? 52 : 48;
  rect(lx - 6, ly - 3, 12, 6, 2, '#405268', '#f2f7fc');
  rect(lx - 5, ly - 2, 10, 4, 1.5, live ? '#25e79e' : '#8092a6');
  rect(lx - 4, ly - 1.5, 8, 1, .5, live ? '#c4ffeb' : '#b4c2ce');
  return svg;
}
