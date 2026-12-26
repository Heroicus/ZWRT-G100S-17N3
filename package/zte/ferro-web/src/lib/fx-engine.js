// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Pure Lightweight Optical SVG Helper (Zero WebGL2, Zero Neon Glow Pollution)

const SVG_NS = 'http://www.w3.org/2000/svg';
let _beamSeq = 0;

function isBrowser() {
  return typeof window !== 'undefined' && typeof document !== 'undefined' && typeof requestAnimationFrame === 'function';
}

function mkSvg(tag, attrs = {}) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v != null) n.setAttribute(k, String(v));
  }
  return n;
}

// Restrained Apple Daylight Silver / Space-Titanium canvas uses pure CSS; no WebGL aurora backdrop.
export function mountWebGLBackdrop() {
  if (typeof document !== 'undefined') {
    document.querySelectorAll?.('.fx-backdrop').forEach((n) => n.remove?.());
  }
  return () => {};
}

// No rainbow/purple border glow pollution on Liquid Glass cards.
export function installBorderGlow() {
  return () => {};
}

export function attachBorderBeam(_el, _opts = {}) {
  return () => {};
}

// Lightweight DOM-to-DOM SVG optical trace helper for topology diagrams (pure neutral/blue/emerald strokes).
export function createAnimatedBeamLayer(containerEl, specs = []) {
  if (!isBrowser() || !containerEl || !Array.isArray(specs) || !specs.length) {
    return { refresh() {}, update() {}, destroy() {} };
  }

  const svg = mkSvg('svg', { class: 'magic-anim-beams', 'aria-hidden': 'true', fill: 'none' });
  const defs = mkSvg('defs');
  svg.appendChild(defs);
  containerEl.prepend(svg);

  const sanitizeBeamColor = (col, fallback) => {
    const c = String(col || '').trim();
    if (!c || /818cf8|8b5cf6|a78bfa|c084fc|7c3aed|6366f1/i.test(c)) return fallback;
    return c;
  };

  const items = specs.map((sp) => {
    const id = `mab-${++_beamSeq}`;
    const rev = Boolean(sp.reverse);
    const cStart = sanitizeBeamColor(sp.startColor, '#0071E3');
    const cStop = sanitizeBeamColor(sp.stopColor, '#10B981');
    const base = mkSvg('path', {
      stroke: sp.pathColor || 'var(--divider)',
      'stroke-width': sp.pathWidth || 1.5,
      'stroke-opacity': sp.pathOpacity ?? 0.65,
      'stroke-linecap': 'round',
    });
    const beam = mkSvg('path', {
      stroke: `url(#${id})`,
      'stroke-width': (sp.pathWidth || 1.5) + 0.5,
      'stroke-opacity': '0.9',
      'stroke-linecap': 'round',
      class: 'magic-beam-path',
    });
    const grad = mkSvg('linearGradient', { id, gradientUnits: 'userSpaceOnUse', y1: '0%', y2: '0%' });
    const a1 = mkSvg('animate', {
      attributeName: 'x1',
      values: rev ? '95%;-15%' : '-15%;115%',
      dur: `${sp.duration || 2.4}s`,
      begin: `${sp.delay || 0}s`,
      repeatCount: 'indefinite',
    });
    const a2 = mkSvg('animate', {
      attributeName: 'x2',
      values: rev ? '115%;5%' : '-35%;95%',
      dur: `${sp.duration || 2.4}s`,
      begin: `${sp.delay || 0}s`,
      repeatCount: 'indefinite',
    });
    grad.append(
      a1,
      a2,
      mkSvg('stop', { offset: '0%', 'stop-color': cStart, 'stop-opacity': '0' }),
      mkSvg('stop', { offset: '32%', 'stop-color': cStart, 'stop-opacity': '0.85' }),
      mkSvg('stop', { offset: '70%', 'stop-color': cStop, 'stop-opacity': '0.85' }),
      mkSvg('stop', { offset: '100%', 'stop-color': cStop, 'stop-opacity': '0' }),
    );
    defs.appendChild(grad);
    svg.append(base, beam);
    return { sp, base, beam, a1, a2, lastDur: sp.duration || 2.4 };
  });

  const refresh = () => {
    if (!containerEl.isConnected) return;
    const cRect = containerEl.getBoundingClientRect();
    if (cRect.width < 10 || cRect.height < 10) return;
    const zoom = parseFloat(getComputedStyle(document.documentElement).zoom) || 1;
    const w = cRect.width / zoom;
    const h = cRect.height / zoom;
    svg.setAttribute('width', String(w));
    svg.setAttribute('height', String(h));
    svg.setAttribute('viewBox', `0 0 ${w} ${h}`);

    for (const it of items) {
      const a = it.sp.fromEl;
      const b = it.sp.toEl;
      if (!a || !b || !a.isConnected || !b.isConnected || a.offsetParent === null || b.offsetParent === null) {
        it.base.style.display = 'none';
        it.beam.style.display = 'none';
        continue;
      }
      const ra = a.getBoundingClientRect();
      const rb = b.getBoundingClientRect();
      const sx = (ra.left - cRect.left + ra.width * (it.sp.fromAnchorX ?? 1)) / zoom + (it.sp.startXOffset || 0);
      const sy = (ra.top - cRect.top + ra.height * (it.sp.fromAnchorY ?? 0.5)) / zoom + (it.sp.startYOffset || 0);
      const ex = (rb.left - cRect.left + rb.width * (it.sp.toAnchorX ?? 0)) / zoom + (it.sp.endXOffset || 0);
      const ey = (rb.top - cRect.top + rb.height * (it.sp.toAnchorY ?? 0.5)) / zoom + (it.sp.endYOffset || 0);
      const mx = (sx + ex) / 2;
      const d = it.sp.cubic
        ? `M ${sx.toFixed(1)},${sy.toFixed(1)} C ${mx.toFixed(1)},${sy.toFixed(1)} ${mx.toFixed(1)},${ey.toFixed(1)} ${ex.toFixed(1)},${ey.toFixed(1)}`
        : `M ${sx.toFixed(1)},${sy.toFixed(1)} Q ${mx.toFixed(1)},${(sy - (it.sp.curvature || 0)).toFixed(1)} ${ex.toFixed(1)},${ey.toFixed(1)}`;
      it.base.setAttribute('d', d);
      it.beam.setAttribute('d', d);
      it.base.style.display = '';
      if (it.sp._active !== false) it.beam.style.display = '';
    }
  };

  const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(refresh) : null;
  ro?.observe(containerEl);
  requestAnimationFrame(refresh);

  return {
    refresh,
    update(states = []) {
      items.forEach((it, idx) => {
        const st = states[idx];
        if (!st) return;
        it.sp._active = st.active !== false;
        it.beam.style.display = it.sp._active ? '' : 'none';
        if (st.dur && Math.abs(st.dur - it.lastDur) >= 0.15) {
          it.lastDur = st.dur;
          const ds = `${st.dur.toFixed(2)}s`;
          it.a1.setAttribute('dur', ds);
          it.a2.setAttribute('dur', ds);
        }
      });
      refresh();
    },
    destroy() {
      ro?.disconnect();
      svg.remove();
    },
  };
}
