// FerroOS 4.0 M2 光接入与多线 WAN — Domain Entry View
// Standard contract: export async function renderView(ctx, subRoute) -> HTMLElement
import { h, renderTabs } from '../../lib/ui-kit.js';
import { clearNode, isReplay, renderReplayBanner } from './common.js';
import { renderPonSubView } from './pon.js';
import { renderMultiWanSubView } from './multiwan.js';
import { renderInterfacesSubView } from './interfaces.js';
import { renderIptvSubView } from './iptv.js';
import { renderUsbWanSubView } from './usb.js';

const TABS = [
  { id: 'pon', label: '上联光口 PON' },
  { id: 'multiwan', label: '多线与多拨' },
  { id: 'interfaces', label: '逻辑接口' },
  { id: 'iptv', label: 'IPTV 专网' },
  { id: 'usb', label: 'USB 应急 WAN' },
];

const ROUTE_ALIAS = {
  '': 'pon',
  pon: 'pon',
  multiwan: 'multiwan',
  lines: 'multiwan',
  interfaces: 'interfaces',
  ipv6: 'interfaces',
  tunnels: 'interfaces',
  iptv: 'iptv',
  usb: 'usb',
};

function resolveTab(subRoute) {
  const raw = String(subRoute || '')
    .replace(/^#?\/?/, '')
    .replace(/^wan\/?/, '')
    .split('/')[0]
    .toLowerCase();
  return ROUTE_ALIAS[raw] || 'pon';
}

export async function renderView(ctx, subRoute) {
  let active = resolveTab(subRoute);
  const container = h('div', { class: 'domain-view domain-wan', style: { display: 'grid', gap: '12px' } });
  const navHost = h('div');
  const bodyHost = h('div');

  async function mountSub(tabId) {
    active = tabId;
    clearNode(navHost);
    navHost.appendChild(
      renderTabs(TABS, active, (nextId) => {
        if (nextId === active) return;
        if (typeof ctx?.store?.navigate === 'function' && typeof location !== 'undefined') {
          ctx.store.navigate(`wan/${nextId}`);
        } else {
          mountSub(nextId);
          ctx?.store?.navigate?.(`wan/${nextId}`);
        }
      })
    );
    let viewEl;
    if (active === 'pon') viewEl = await renderPonSubView(ctx);
    else if (active === 'multiwan') viewEl = await renderMultiWanSubView(ctx);
    else if (active === 'interfaces') viewEl = await renderInterfacesSubView(ctx);
    else if (active === 'iptv') viewEl = await renderIptvSubView(ctx);
    else viewEl = await renderUsbWanSubView(ctx);
    clearNode(bodyHost);
    bodyHost.appendChild(viewEl);
  }

  if (isReplay(ctx)) {
    container.appendChild(renderReplayBanner());
  }
  container.appendChild(navHost);
  container.appendChild(bodyHost);
  await mountSub(active);
  return container;
}

export default renderView;
