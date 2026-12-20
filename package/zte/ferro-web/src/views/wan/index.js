// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 WAN & Optical Access Hub (Single Clean Tab Bar, Zero Jargon)

import { h, renderTabs } from '../../lib/ui-kit.js';
import { renderPonTab } from './pon.js';
import { renderMultiwanTab } from './multiwan.js';
import { renderInterfacesTab } from './interfaces.js';
import { renderIptvTab } from './iptv.js';

const TABS = [
  { id: 'pon', label: '光模块与 PON' },
  { id: 'multiwan', label: '多线与拨号' },
  { id: 'interfaces', label: '网络接口' },
  { id: 'iptv', label: 'IPTV 专网' },
];

export async function renderView(ctx, subRoute) {
  const active = TABS.some((t) => t.id === subRoute) ? subRoute : 'pon';
  const wrap = h('div', { class: 'stack' });
  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`wan/${id}`)));

  let body;
  if (active === 'pon') body = await renderPonTab(ctx);
  else if (active === 'multiwan') body = await renderMultiwanTab(ctx);
  else if (active === 'interfaces') body = await renderInterfacesTab(ctx);
  else body = await renderIptvTab(ctx);

  wrap.appendChild(body);
  return wrap;
}
