// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Wireless & Optical Mesh Hub

import { h, renderTabs } from '../../lib/ui-kit.js';
import { renderRadiosTab } from './radios.js';
import { renderSsidsTab } from './ssids.js';
import { renderRoamingTab } from './roaming.js';
import { renderMeshTab } from './mesh.js';
import { renderFttrTab } from './fttr.js';

const TABS = [
  { id: 'radios', label: 'Wi-Fi 7 与射频' },
  { id: 'ssids', label: '无线网络 (SSID)' },
  { id: 'roaming', label: '无缝漫游' },
  { id: 'mesh', label: 'Mesh 组网' },
  { id: 'fttr', label: 'FTTR 从光猫' },
];

export async function renderView(ctx, subRoute) {
  const openSpectrum = subRoute === 'spectrum';
  const norm =
    subRoute === 'wifi7' || subRoute === 'spectrum'
      ? 'radios'
      : subRoute === 'roam'
        ? 'roaming'
        : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'radios';
  const wrap = h('div', { class: 'stack' });
  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`wireless/${id}`)));

  let body;
  if (active === 'radios') body = await renderRadiosTab(ctx, { openSpectrum });
  else if (active === 'ssids') body = await renderSsidsTab(ctx);
  else if (active === 'roaming') body = await renderRoamingTab(ctx);
  else if (active === 'mesh') body = await renderMeshTab(ctx);
  else body = await renderFttrTab(ctx);

  wrap.appendChild(body);
  return wrap;
}
