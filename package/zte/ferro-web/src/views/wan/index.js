// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 WAN & Optical Access Hub

import { renderPonTab } from './pon.js';
import { renderMultiwanTab } from './multiwan.js';
import { renderInterfacesTab } from './interfaces.js';
import { renderIptvTab } from './iptv.js';

const SUB_ALIAS = {
  ipv6: 'interfaces',
  usb: 'multiwan',
};

export async function renderView(ctx, subRoute) {
  const active = SUB_ALIAS[subRoute] || subRoute;
  if (active === 'multiwan') return renderMultiwanTab(ctx);
  if (active === 'interfaces') return renderInterfacesTab(ctx, subRoute);
  if (active === 'iptv') return renderIptvTab(ctx);
  return renderPonTab(ctx);
}
