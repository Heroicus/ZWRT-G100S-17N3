// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Wireless & Optical Mesh Hub

import { renderRadiosTab } from './radios.js';
import { renderSsidsTab } from './ssids.js';
import { renderRoamingTab } from './roaming.js';
import { renderMeshTab } from './mesh.js';
import { renderFttrTab } from './fttr.js';

const VALID_SUBS = new Set(['radios', 'ssids', 'roaming', 'mesh', 'fttr']);

export async function renderView(ctx, subRoute) {
  const openSpectrum = subRoute === 'spectrum';
  const norm =
    subRoute === 'wifi7' || subRoute === 'spectrum'
      ? 'radios'
      : subRoute === 'roam'
        ? 'roaming'
        : subRoute;
  const active = VALID_SUBS.has(norm) ? norm : 'radios';

  if (active === 'radios') return renderRadiosTab(ctx, { openSpectrum });
  if (active === 'ssids') return renderSsidsTab(ctx);
  if (active === 'roaming') return renderRoamingTab(ctx);
  if (active === 'mesh') return renderMeshTab(ctx);
  return renderFttrTab(ctx);
}
