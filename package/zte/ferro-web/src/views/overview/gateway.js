// SPDX-License-Identifier: GPL-2.0-only
import { svgEl as s } from '../../lib/dom.js';

export function fanout() {
  const paths = [27, 89, 151].map(y => s('path', {
    d: 'M0 89 C52 89 42 ' + y + ' 100 ' + y, fill: 'none',
    stroke: 'currentColor', 'stroke-width': 1.8, 'vector-effect': 'non-scaling-stroke',
  }));
  const svg = s('svg', { viewBox: '0 0 100 178', preserveAspectRatio: 'none', class: 'ov-topo-fork', 'aria-hidden': 'true' }, ...paths);
  return { svg, paths };
}
