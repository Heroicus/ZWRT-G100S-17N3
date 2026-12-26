// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.2 WAN & Optical Access Hub (Per-Subroute Lazy Imports)

const SUB_ALIAS = {
  ipv6: 'interfaces',
  usb: 'multiwan',
};

export async function renderView(ctx, subRoute) {
  const active = SUB_ALIAS[subRoute] || subRoute;
  if (active === 'multiwan') {
    const { renderMultiwanTab } = await import('./multiwan.js');
    return renderMultiwanTab(ctx, subRoute);
  }
  if (active === 'interfaces') {
    const { renderInterfacesTab } = await import('./interfaces.js');
    return renderInterfacesTab(ctx, subRoute);
  }
  if (active === 'iptv') {
    const { renderIptvTab } = await import('./iptv.js');
    return renderIptvTab(ctx);
  }
  const { renderPonTab } = await import('./pon.js');
  return renderPonTab(ctx);
}
