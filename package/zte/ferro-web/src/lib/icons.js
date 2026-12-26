// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.2 Apple Precision Hardware & Multi-Layer Vector Icon System (Pure DOM SVG, Zero Raster)

import { h, svgEl } from './dom.js';
import { APP_GLYPHS, BRAND_ICON_SPECS, MONOGRAM_SPEC_MAP, matchAppIdentity } from './app-icons-map.js';

const on = (v) => /^(1|true|up|on)$/i.test(String(v ?? ''));
const fiberRe = /pon|fiber|光|sc\/apc/i;
const fttrRe = /fttr|olt/i;
const sfpRe = /sfp/i;

function lineSvg(d, size = 20, cls = '', strokeWidth = 1.75, fillOpacity = 0) {
  return svgEl('svg', {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    class: cls || null,
    'aria-hidden': 'true',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': strokeWidth,
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
  }, svgEl('path', {
    d,
    fill: fillOpacity ? 'currentColor' : 'none',
    'fill-opacity': fillOpacity || null,
    'fill-rule': fillOpacity ? 'evenodd' : null,
  }));
}

let _uidSeq = 0;

// 1. Sculpted CNC Space-Titanium Rounded Emblem + Beveled Light-Guide F Prism + Emerald Optical Core
export function renderBrandLogoSvg({ size = 28, variant = 'brand', state = 'ok' } = {}) {
  const cls = [
    'sb-logo',
    'ferro-mark',
    variant === 'hero' ? 'login-emblem' : '',
    variant && variant !== 'brand' ? `is-${variant}` : '',
    state && state !== 'ok' ? `is-${state}` : '',
  ].filter(Boolean).join(' ');
  const id = `fp-${++_uidSeq}`;
  const isDanger = state === 'danger';
  const isWarn = state === 'warn';
  const core0 = isDanger ? '#FECACA' : isWarn ? '#FDE68A' : '#A7F3D0';
  const core1 = isDanger ? '#EF4444' : isWarn ? '#F59E0B' : '#10B981';
  const core2 = isDanger ? '#B91C1C' : isWarn ? '#B45309' : '#047857';

  return svgEl('svg', { width: size, height: size, viewBox: '0 0 40 40', class: cls, 'aria-hidden': 'true' },
    svgEl('defs', {},
      svgEl('linearGradient', { id: `${id}-sh`, x1: 0, y1: 0, x2: 0, y2: 1 },
        svgEl('stop', { offset: '0%', 'stop-color': '#334155' }),
        svgEl('stop', { offset: '48%', 'stop-color': '#1E293B' }),
        svgEl('stop', { offset: '100%', 'stop-color': '#0F172A' }),
      ),
      svgEl('linearGradient', { id: `${id}-rm`, x1: 0, y1: 0, x2: 1, y2: 1 },
        svgEl('stop', { offset: '0%', 'stop-color': '#FFFFFF', 'stop-opacity': 0.78 }),
        svgEl('stop', { offset: '50%', 'stop-color': '#94A3B8', 'stop-opacity': 0.28 }),
        svgEl('stop', { offset: '100%', 'stop-color': '#FFFFFF', 'stop-opacity': 0.22 }),
      ),
      svgEl('linearGradient', { id: `${id}-bt`, x1: 0, y1: 0, x2: 1, y2: 0.4 },
        svgEl('stop', { offset: '0%', 'stop-color': '#F8FAFC' }),
        svgEl('stop', { offset: '100%', 'stop-color': '#CBD5E1' }),
      ),
      svgEl('linearGradient', { id: `${id}-bm`, x1: 0, y1: 0, x2: 1, y2: 0.5 },
        svgEl('stop', { offset: '0%', 'stop-color': '#7DD3FC' }),
        svgEl('stop', { offset: '100%', 'stop-color': '#0284C7' }),
      ),
      svgEl('radialGradient', { id: `${id}-oc`, cx: '38%', cy: '35%', r: '65%' },
        svgEl('stop', { offset: '0%', 'stop-color': core0 }),
        svgEl('stop', { offset: '55%', 'stop-color': core1 }),
        svgEl('stop', { offset: '100%', 'stop-color': core2 }),
      ),
    ),
    svgEl('rect', { x: 1.5, y: 1.5, width: 37, height: 37, rx: 10.5, fill: `url(#${id}-sh)` }),
    svgEl('path', {
      d: 'M12 2h16c5.5 0 10 4.5 10 10v5.5C31 19.5 23 20.5 2 18v-6C2 6.5 6.5 2 12 2Z',
      fill: '#FFFFFF',
      'fill-opacity': 0.09,
    }),
    svgEl('rect', { x: 1.5, y: 1.5, width: 37, height: 37, rx: 10.5, fill: 'none', stroke: `url(#${id}-rm)`, 'stroke-width': 1.15 }),
    svgEl('path', {
      class: 'fm-top',
      d: 'M11.5 10.5C11.5 9.67 12.17 9 13 9h15.2c.66 0 1.1.68.82 1.28l-1.35 2.9a1.1 1.1 0 0 1-1 .62H16.2v16.1c0 .61-.49 1.1-1.1 1.1h-2.5c-.61 0-1.1-.49-1.1-1.1V10.5Z',
      fill: `url(#${id}-bt)`,
    }),
    svgEl('path', {
      class: 'fm-bar',
      d: 'M18.2 18.2h8.1c.64 0 1.08.65.83 1.24l-1.15 2.72a1.1 1.1 0 0 1-1.01.67h-6.77v-4.63Z',
      fill: `url(#${id}-bm)`,
    }),
    svgEl('circle', { cx: 27.2, cy: 27.4, r: 4.1, fill: '#0B1120', stroke: '#FFFFFF', 'stroke-opacity': 0.18, 'stroke-width': 0.8 }),
    svgEl('circle', { class: 'fm-core', cx: 27.2, cy: 27.4, r: 2.6, fill: `url(#${id}-oc)` }),
    svgEl('circle', { cx: 26.3, cy: 26.5, r: 0.8, fill: '#FFFFFF', 'fill-opacity': 0.88 }),
  );
}

export function renderForgeCheckSvg(valid = false) {
  const circle = { cx: 10, cy: 10, r: 7 };
  return svgEl('svg', { viewBox: '0 0 20 20', class: `forge-check${valid ? ' is-valid' : ''}`, 'aria-hidden': 'true' },
    svgEl('circle', { ...circle, fill: 'none', stroke: 'var(--border-strong)', 'stroke-width': 1.6 }),
    ...['fc-ring', 'fc-fill'].map((cls) => svgEl('circle', { ...circle, class: cls })),
    svgEl('path', { d: 'M7 10.2l2 2 4-4.2', class: 'fc-tick' }));
}

// 2. Topology & Gateway Line Icons
const TOPO_PATHS = {
  fiber: 'M4 8.5h9v7H4ZM13 10.5h3v3h-3ZM16 12h4.5M18 9l2.5-1.5M18 15l2.5 1.5M7 12h3',
  wifi: 'M3 9.5q9-7.5 18 0M6.5 13q5.5-4.5 11 0M10 16.5q2-1.8 4 0M12 18.5l1.5 1.5-1.5 1.5-1.5-1.5Z',
  wired: 'M4 6h16v10h-3v2h-2.5v1.5h-5V18H7v-2H4ZM8 6v4M10.7 6v4M13.3 6v4M16 6v4',
  router: 'M3 8.5q0-1.5 1.5-1.5h15q1.5 0 1.5 1.5v7q0 1.5-1.5 1.5h-15Q3 17 3 15.5ZM6.5 12h.01M9.5 12h.01M13 11h1.5v2H13ZM16.5 11h1.5v2h-1.5Z',
  globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c-4.5 4.8-4.5 13.2 0 18 4.5-4.8 4.5-13.2 0-18Z',
};

export function renderTopoNodeSvg(kind, size = 20) {
  const d = Object.hasOwn(TOPO_PATHS, kind) ? TOPO_PATHS[kind] : TOPO_PATHS.wired;
  return lineSvg(d, size, `topo-glyph is-${kind || 'wired'}`, 1.7, 0.12);
}

export const renderGatewayHeroSvg = () => renderTopoNodeSvg('router', 28);

// 3. Mac Studio Anodized Silver Aluminum / Space-Titanium Physical Port Sockets (viewBox="0 0 64 40")
// Never renders dead-black cavities in Light Mode: uses theme --sock-* anodized metal tokens.
export function renderPortVisualSvg(rawName, up, speedMbps, extra = {}) {
  const name = String(rawName || '');
  const spd = Number(speedMbps || 0);
  const live = on(up);
  const fast = spd >= 2500 || /lan\s*1\b|2[.p]5g|2500/i.test(name);
  const id = `ps-${++_uidSeq}`;
  const svg = svgEl('svg', {
    width: 52,
    height: 33,
    viewBox: '0 0 64 40',
    class: 'port-cad-svg port-svg',
    'aria-hidden': 'true',
    fill: 'none',
  });
  const add = (tag, attrs, ...ch) => svg.appendChild(svgEl(tag, attrs, ...ch));

  if (sfpRe.test(name)) {
    const active = on(extra.present) || live;
    if (active) {
      add('defs', {},
        svgEl('radialGradient', { id: `${id}-ls`, cx: '40%', cy: '38%', r: '62%' },
          svgEl('stop', { offset: '0%', 'stop-color': '#D1FAE5' }),
          svgEl('stop', { offset: '48%', 'stop-color': '#10B981' }),
          svgEl('stop', { offset: '100%', 'stop-color': '#065F46' }),
        ),
      );
    }
    add('rect', { x: 3, y: 3.5, width: 58, height: 33, rx: 6.5, fill: 'var(--sock-bezel-top)', stroke: 'var(--sock-stroke)', 'stroke-width': 1 });
    add('rect', { x: 6.5, y: 7, width: 51, height: 26, rx: 3.8, fill: 'var(--sock-shell-top)', stroke: '#FFFFFF', 'stroke-opacity': 0.24, 'stroke-width': 0.7 });
    add('rect', { x: 10, y: 10.5, width: 44, height: 19, rx: 2.4, fill: 'var(--sock-cavity-top)', stroke: '#FFFFFF', 'stroke-opacity': 0.12, 'stroke-width': 0.7 });
    add('rect', { x: 13.5, y: 13.5, width: 16, height: 13, rx: 2, fill: 'var(--sock-shell-bot)', opacity: 0.85 });
    add('rect', { x: 34.5, y: 13.5, width: 16, height: 13, rx: 2, fill: 'var(--sock-shell-bot)', opacity: 0.85 });
    for (const cx of [21.5, 42.5]) {
      add('circle', { cx, cy: 20, r: 3.6, fill: 'var(--ferrule-body)' });
      add('circle', { cx, cy: 20, r: 2, fill: active ? `url(#${id}-ls)` : 'var(--ferrule-core-idle)' });
    }
    add('rect', { x: 30.8, y: 11.5, width: 2.4, height: 17, rx: 1, fill: 'var(--sock-bezel-top)', opacity: 0.75 });
  } else if (fttrRe.test(name) || fiberRe.test(name)) {
    const fttr = fttrRe.test(name);
    const lit = live || on(extra.running);
    if (lit) {
      add('defs', {},
        svgEl('radialGradient', { id: `${id}-lo`, cx: '40%', cy: '38%', r: '62%' },
          svgEl('stop', { offset: '0%', 'stop-color': fttr ? '#E0F2FE' : '#D1FAE5' }),
          svgEl('stop', { offset: '48%', 'stop-color': fttr ? '#0EA5E9' : '#10B981' }),
          svgEl('stop', { offset: '100%', 'stop-color': fttr ? '#0369A1' : '#065F46' }),
        ),
      );
    }
    add('rect', { x: 3, y: 3.5, width: 58, height: 33, rx: 6.5, fill: 'var(--sock-bezel-top)', stroke: 'var(--sock-stroke)', 'stroke-width': 1 });
    add('rect', { x: 6.5, y: 7, width: 51, height: 26, rx: 4, fill: 'var(--sock-shell-bot)' });
    add('path', {
      d: 'M10.5 10.5h16.5v-1.8h10v1.8h16.5v19H10.5v-19Z',
      fill: 'var(--sock-cavity-top)',
      stroke: '#FFFFFF',
      'stroke-opacity': 0.14,
      'stroke-width': 0.75,
    });
    add('rect', { x: 12.5, y: 15, width: 4.5, height: 10, rx: 1.1, fill: 'var(--sock-shell-top)', opacity: 0.65 });
    add('rect', { x: 47, y: 15, width: 4.5, height: 10, rx: 1.1, fill: 'var(--sock-shell-top)', opacity: 0.65 });
    add('circle', { cx: 32, cy: 20, r: 7, fill: 'var(--ferrule-body)', stroke: '#0F172A', 'stroke-opacity': 0.22, 'stroke-width': 0.8 });
    add('circle', { cx: 32, cy: 20, r: 4.2, fill: lit ? `url(#${id}-lo)` : 'var(--ferrule-core-idle)' });
    if (lit) {
      add('circle', { cx: 32, cy: 20, r: 6.2, stroke: fttr ? '#0EA5E9' : '#10B981', 'stroke-opacity': 0.45, 'stroke-width': 1 });
      add('circle', { cx: 30.7, cy: 18.7, r: 1.15, fill: '#FFFFFF', 'fill-opacity': 0.9 });
    } else {
      add('circle', { cx: 30.8, cy: 18.8, r: 0.85, fill: '#FFFFFF', 'fill-opacity': 0.45 });
    }
  } else {
    add('defs', {},
      svgEl('linearGradient', { id: `${id}-gp`, x1: 0, y1: 0, x2: 0, y2: 1 },
        svgEl('stop', { offset: '0%', 'stop-color': '#FEF08A' }),
        svgEl('stop', { offset: '50%', 'stop-color': '#EAB308' }),
        svgEl('stop', { offset: '100%', 'stop-color': '#A16207' }),
      ),
    );
    add('rect', { x: 3, y: 3.5, width: 58, height: 33, rx: 6.5, fill: 'var(--sock-bezel-top)', stroke: 'var(--sock-stroke)', 'stroke-width': 1 });
    add('rect', { x: 6.5, y: 7, width: 51, height: 26, rx: 4, fill: 'var(--sock-shell-top)', stroke: '#FFFFFF', 'stroke-opacity': 0.22, 'stroke-width': 0.7 });
    add('path', {
      d: 'M12.5 10h39v15.5h-8.5v4h-5.5v1.8h-11v-1.8h-5.5v-4h-8.5V10Z',
      fill: 'var(--sock-cavity-top)',
      stroke: '#FFFFFF',
      'stroke-opacity': 0.12,
      'stroke-width': 0.7,
    });
    for (let i = 0; i < 8; i++) {
      add('rect', {
        x: (18.2 + i * 3.8).toFixed(2),
        y: 11,
        width: 1.95,
        height: 8.6,
        rx: 0.75,
        fill: `url(#${id}-gp)`,
        opacity: live ? 1 : 0.78,
      });
    }
    if (live) {
      add('rect', {
        x: 21,
        y: 27,
        width: 22,
        height: 2.2,
        rx: 1.1,
        fill: fast ? 'var(--accent-blue)' : 'var(--accent-emerald)',
        opacity: 0.92,
      });
    } else {
      add('rect', {
        x: 24,
        y: 27.2,
        width: 16,
        height: 1.7,
        rx: 0.85,
        fill: 'var(--sock-shell-top)',
        opacity: 0.45,
      });
    }
  }
  return svg;
}

// 4. Precision Hardware Device Glyphs inside Optical Platter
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
  default: 'M4.5 9q0-2 2-2h11q2 0 2 2v6q0 2-2 2h-11q-2 0-2-2ZM8 12.5h2M12 12.5h3M17 12.5h.01',
};

function resolveDeviceKey(hostname, category) {
  const host = String(hostname || '');
  const cat = String(category || '').trim().toLowerCase();
  const has = (re) => re.test(host);
  if (cat === 'iot' || has(/air.?condition|mibt|iot|空调|智能|插座|扫地|净化|中枢/i)) return 'iot';
  if (cat === 'tv' || has(/tv|电视|盒子|appletv|chromecast|firetv/i)) return 'tv';
  if (cat === 'speaker' || has(/homepod|sonos|音箱|echo|xiaoai|小爱/i)) return 'speaker';
  if (cat === 'camera' || has(/camera|ipc|hikvision|dahua|ezviz|摄像/i)) return 'camera';
  if (cat === 'printer' || has(/printer|epson|canon|brother|hp.*jet|打印/i)) return 'printer';
  if (cat === 'router' || has(/router|ap-|gateway|fttr|mesh|路由器/i)) return 'router';
  if (cat === 'nas' || has(/nas|server|linux|synology|qnap|ugreen|fnos|pve|esxi|服务器|mac\s*studio/i)) return 'nas';
  if (cat === 'game' || has(/game|ps5|ps4|xbox|switch|steam|游戏/i)) return 'game';
  if (cat === 'laptop' || cat === 'desktop' || has(/mac|laptop|book|desktop|windows|pc|imac|thinkpad|笔记本|电脑/i)) return 'laptop';
  if (cat === 'tablet' || has(/pad|tablet|平板/i)) return 'tablet';
  if (cat === 'phone' || has(/iphone|apple|苹果|手机|xiaomi|小米|android|安卓|redmi|poco|vivo|oppo|oneplus|realme|pixel|huawei|honor|samsung|galaxy/i)) return 'phone';
  return 'default';
}

export function renderDeviceIconSvg(hostname, accessType, mldSta, category = '', size = 32) {
  const key = resolveDeviceKey(hostname, category);
  const acc = String(accessType || '').trim();
  const glyphSize = Math.max(15, Math.round(size * 0.56));
  const attrs = { class: 'ic-tile ic-dev hw-icon-platter', 'aria-hidden': 'true' };
  if (size !== 32) attrs.style = { width: `${size}px`, height: `${size}px` };
  let pip = null;
  if (acc || on(mldSta)) {
    const pipCls = on(mldSta) || /mlo/i.test(acc)
      ? 'is-mlo'
      : /fi|wlan|wireless|无线/i.test(acc) ? 'is-wifi' : 'is-wired';
    pip = h('i', { class: `ic-pip ${pipCls}` });
  }
  return h('span', attrs, lineSvg(DEV_PATHS[key], glyphSize, '', 1.65, 0.10), pip);
}

// 5. Shared UI / Navigation Glyphs (24x24)
const disc = 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z';
const dial = 'M12 8a4 4 0 1 0 0 8 4 4 0 1 0 0-8Z';
export const UI_ICONS = {
  grid: 'M3.5 5.5q0-2 2-2h3.7q2 0 2 2v3.7q0 2-2 2H5.5q-2 0-2-2ZM12.8 5.5q0-2 2-2h3.7q2 0 2 2v3.7q0 2-2 2h-3.7q-2 0-2-2ZM3.5 14.8q0-2 2-2h3.7q2 0 2 2v3.7q0 2-2 2H5.5q-2 0-2-2ZM12.8 14.8q0-2 2-2h3.7q2 0 2 2v3.7q0 2-2 2h-3.7q-2 0-2-2Z',
  devices: 'M12 15H5q-2 0-2-2V6.5q0-2 2-2h10q2 0 2 2v1M7 18.5h5M15.5 10.5q0-1.5 1.5-1.5h3.5q1.5 0 1.5 1.5v7.5q0 1.5-1.5 1.5H17q-1.5 0-1.5-1.5ZM18 17h1',
  sliders: 'M4 17l5-5 4 3 7-8M15.5 7H20v4.5',
  globe: disc + 'M3 12h18M12 3c-5 5-5 13 0 18 5-5 5-13 0-18Z',
  wifi: 'M3.5 9.5a13.5 13.5 0 0 1 17 0M6.8 13.2a8.8 8.8 0 0 1 10.4 0M10.2 16.8a2.6 2.6 0 0 1 3.6 0M12 19.2h.01',
  shield: 'M12 2.8 19.5 6v5.2q0 6.8-7.5 10.2Q4.5 18 4.5 11.2V6ZM9 12l2 2 4-4',
  layers: 'M12 3.5l9.5 4.8-9.5 4.8L2.5 8.3ZM2.5 12.2l9.5 4.8 9.5-4.8M2.5 16l9.5 4.8 9.5-4.8',
  settings: 'M12 8.8a3.2 3.2 0 1 0 0 6.4 3.2 3.2 0 0 0 0-6.4ZM12 3.5v2.2M12 18.3v2.2M3.5 12h2.2M18.3 12h2.2M6 6l1.6 1.6M16.4 16.4 18 18M18 6l-1.6 1.6M7.6 16.4 6 18',
  flask: 'M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17ZM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM12 6.5v2M12 15.5v2M6.5 12h2M15.5 12h2',
  store: 'M6 7.5h12l1 12a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 19.5l1-12ZM9 7.5V6a3 3 0 0 1 6 0v1.5',
  blackbox: 'M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17ZM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM12 6.5v2M12 15.5v2M6.5 12h2M15.5 12h2',
  more: 'M6 12a1.5 1.5 0 1 0 0 .01M12 12a1.5 1.5 0 1 0 0 .01M18 12a1.5 1.5 0 1 0 0 .01',
  latency: 'M2 12h5l3-8 4 16 3-8h5',
  stopwatch: 'M10 2h4M12 14l3-3M12 6a7.5 7.5 0 1 0 0 15 7.5 7.5 0 0 0 0-15Z',
  down: 'M12 4v16m-6-6 6 6 6-6',
  up: 'M12 20V4m-6 6 6-6 6 6',
  upload: 'M12 16V5m-4.5 4.5L12 5l4.5 4.5M5 19h14',
  folder: 'M4 7.5A1.8 1.8 0 0 1 5.8 5.7h4l1.6 1.8h6.8A1.8 1.8 0 0 1 20 9.3v8.2a1.8 1.8 0 0 1-1.8 1.8H5.8A1.8 1.8 0 0 1 4 17.5V7.5Z',
  trash: 'M5 7h14M9 7V4.8h6V7m-7.5 0 .8 12.2h7.4L16.5 7',
  edit: 'M15.5 5.5l3 3L8 19H5v-3L15.5 5.5Z',
  plus: 'M12 5v14M5 12h14',
  copy: 'M9 9h10v11H9ZM5 15H4V4h11v1',
  key: 'M14.5 9.5a4 4 0 1 0-3.2 3.9L6 18.7V20h2.5v-2h2v-2l1.8-1.8',
  terminal: 'M5 8l4.5 4L5 16m6.5 0H19',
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
  menu: 'M4 7h16M4 12h16M4 17h16',
  search: 'M4.5 11a6.5 6.5 0 1 0 13 0 6.5 6.5 0 0 0-13 0ZM16 16l4.5 4.5',
  sun: dial + 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.2 1.2m11.6 11.6L19 19M5 19l1.2-1.2M17.8 6.2 19 5',
  moon: 'M20.5 13.2A8.5 8.5 0 1 1 10.8 3.5a6.8 6.8 0 0 0 9.7 9.7Z',
  logout: 'M10 20.5H5.5q-2 0-2-2v-13q0-2 2-2H10M15.5 7.5 20 12l-4.5 4.5M20 12H9',
  chevron: 'M9 6l6 6-6 6',
  user: 'M8 8a4 4 0 1 0 8 0 4 4 0 0 0-8 0ZM4 21q1-6 8-6t8 6',
  lock: 'M6 11h12q2 0 2 2v6q0 2-2 2H6q-2 0-2-2v-6q0-2 2-2ZM8 11V7a4 4 0 1 1 8 0v4m-4 4v2',
  eye: dial + 'M2 12q10-14 20 0-10 14-20 0Z',
  eyeOff: 'M3 3l18 18M6 7q-2 1-4 5 6 9 14 6M10 5q7-1 12 7l-2 3M9 10q-1 5 5 5',
};
const aliases = {
  clients: 'devices',
  ping: 'latency',
  pulse: 'latency',
  rtt: 'latency',
  download: 'down',
  timer: 'stopwatch',
  overview: 'grid',
};

export function renderUiIconSvg(name, size = 14, cls = '') {
  const key = aliases[name] || name;
  const d = Object.hasOwn(UI_ICONS, key) ? UI_ICONS[key] : UI_ICONS.info;
  return lineSvg(d, size, cls, 1.8, 0.08);
}

export const renderNavIconSvg = (name, cls = 'nav-ic') => renderUiIconSvg(name, 17, cls);

// 6. Apple iOS 27 Multi-Layer Vector Brand & App-Store Squircle Icons (Zero Text-Block Placeholders!)
const CAT_SPECS = [
  [/加速|游戏|电竞|主机联机|game/i, '#0284C7', DEV_PATHS.game],
  [/通话|实时音视频|语音|rtc|voip/i, '#14B8A6', 'M5 10v4M8.5 7v10M12 5v14M15.5 8v8M19 10v4'],
  [/直播|推拉流|live|rtmp/i, '#F43F5E', 'M12 12a1.5 1.5 0 1 0 0 .01M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.5 5.5a9.2 9.2 0 0 0 0 13M18.5 5.5a9.2 9.2 0 0 1 0 13'],
  [/影音|视频|流媒|音乐|media/i, '#0284C7', 'M4 7.5q0-2 2-2h12q2 0 2 2v9q0 2-2 2H6q-2 0-2-2ZM10 9.5l5 2.5-5 2.5Z'],
  [/社交|通讯|chat|im/i, '#10B981', 'M6 17l-1.5 3 3.5-1A8 6.5 0 1 0 6 17Z'],
  [/网页|浏览|搜索|https|http|quic/i, '#0071E3', UI_ICONS.globe],
  [/文档|办公|协作|ssh|远程桌面/i, '#2563EB', 'M6 4h8l4 4v12H6ZM14 4v4h4M9 12h6M9 16h4'],
  [/云盘|云同步|nas|同步|cloud|storage|存储/i, '#06B6D4', 'M7 18h10.5a3.5 3.5 0 0 0 .5-7A5.5 5.5 0 0 0 7.5 9.5 4 4 0 0 0 7 18Z'],
  [/高速下载|下载|更新|ftp|cdn|download/i, '#2563EB', 'M12 5v10m-4-4 4 4 4-4M6 19h12'],
  [/vpn|加密组网|异地组网|代理|隧道|tunnel|proxy|mesh/i, '#0F766E', UI_ICONS.shield],
  [/bt|p2p|pcdn|电驴|种子|bittorrent|ed2k/i, '#DC2626', 'M7 7a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm10 0a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm-5 9a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM9 9h6M8 10.7l3 5.6M16 10.7l-3 5.6'],
  [/ntp|dns|tcp|dhcp|系统控制|driver|kmod/i, '#475569', UI_ICONS.cpu],
];

const GLASS_SHEEN_D = 'M0 6C0 2.7 2.7 0 6 0h12c3.3 0 6 2.7 6 6v4.5C16 12.2 8 12.2 0 10.5V6Z';

function renderVectorSpecBadge(spec, size = 28) {
  const sheenOpacity = spec.sheen ?? 0.18;
  const children = [
    svgEl('rect', { width: 24, height: 24, rx: 6, fill: spec.bg }),
  ];
  if (sheenOpacity > 0) {
    children.push(svgEl('path', { d: GLASS_SHEEN_D, fill: '#FFFFFF', 'fill-opacity': sheenOpacity }));
  }
  for (const [tag, attrs] of spec.shapes) {
    children.push(svgEl(tag, attrs));
  }
  return svgEl('svg', {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    class: 'ferro-app-ic app-mini-svg',
    'aria-hidden': 'true',
  }, ...children);
}

function renderSolidCategoryBadge(accent, pathD, size = 28) {
  return svgEl('svg', {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    class: 'ferro-app-ic app-mini-svg',
    'aria-hidden': 'true',
  },
    svgEl('rect', { width: 24, height: 24, rx: 6, fill: accent }),
    svgEl('path', { d: GLASS_SHEEN_D, fill: '#FFFFFF', 'fill-opacity': 0.18 }),
    svgEl('g', {
      transform: 'translate(3.6 3.6) scale(0.7)',
      fill: 'none',
      stroke: '#FFFFFF',
      'stroke-width': 2.05,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
    }, svgEl('path', { d: pathD })),
  );
}

export function renderMonogramBadgeSvg(abbr, accent = '#0071E3', size = 40) {
  const raw = String(abbr || '').trim();
  const mappedKey = MONOGRAM_SPEC_MAP[raw] || MONOGRAM_SPEC_MAP[raw.toUpperCase()];
  if (mappedKey && Object.hasOwn(BRAND_ICON_SPECS, mappedKey)) {
    return renderVectorSpecBadge(BRAND_ICON_SPECS[mappedKey], size);
  }
  const byName = matchAppIdentity(raw);
  if (byName && byName.glyph && Object.hasOwn(BRAND_ICON_SPECS, byName.glyph)) {
    return renderVectorSpecBadge(BRAND_ICON_SPECS[byName.glyph], size);
  }
  // Clean vector module cube badge instead of ugly raw letter blocks
  return renderSolidCategoryBadge(accent || '#0071E3', UI_ICONS.layers, size);
}

export function renderAppIconSvg(appName, catId, size = 28) {
  const id = matchAppIdentity(appName);
  if (id) {
    if (id.glyph && Object.hasOwn(BRAND_ICON_SPECS, id.glyph)) {
      return renderVectorSpecBadge(BRAND_ICON_SPECS[id.glyph], size);
    }
    if (id.glyph && Object.hasOwn(APP_GLYPHS, id.glyph)) {
      return renderSolidCategoryBadge(id.accent, APP_GLYPHS[id.glyph], size);
    }
    return renderMonogramBadgeSvg(id.code, id.accent, size);
  }
  const name = String(appName || '');
  const hit = CAT_SPECS.find(([re]) => re.test(name)) || CAT_SPECS[Number(catId) - 1] || CAT_SPECS[5];
  return renderSolidCategoryBadge(hit[1], hit[2], size);
}
