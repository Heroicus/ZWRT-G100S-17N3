// FerroOS 4.0 M5 Wi-Fi 7 与全光组网 — Domain Entry View
// Standard contract: export async function renderView(ctx, subRoute) -> HTMLElement
import { h, renderTabs } from '../../lib/ui-kit.js';
import { clearNode, isReplay, renderReplayBanner } from './common.js';
import { renderRadiosSubView } from './radios.js';
import { renderSsidsSubView } from './ssids.js';
import { renderMeshSubView } from './mesh.js';
import { renderRoamingSubView } from './roaming.js';
import { renderFttrSubView } from './fttr.js';

const TABS = [
  { id: 'radios', label: '射频与 MLO' },
  { id: 'ssids', label: 'SSID 与访客' },
  { id: 'mesh', label: 'Mesh 5 节点' },
  { id: 'roaming', label: '802.11r/k/v 漫游' },
  { id: 'fttr', label: 'FTTR 全光从猫' },
];

const ROUTE_ALIAS = {
  '': 'radios',
  radios: 'radios',
  wifi7: 'radios',
  spectrum: 'radios',
  ssids: 'ssids',
  mesh: 'mesh',
  roaming: 'roaming',
  roam: 'roaming',
  fttr: 'fttr',
};

function resolveTab(subRoute) {
  const raw = String(subRoute || '')
    .replace(/^#?\/?/, '')
    .replace(/^wireless\/?/, '')
    .split('/')[0]
    .toLowerCase();
  return ROUTE_ALIAS[raw] || 'radios';
}

export async function renderView(ctx, subRoute) {
  let active = resolveTab(subRoute);
  const container = h('div', { class: 'domain-view domain-wireless', style: { display: 'grid', gap: '12px' } });
  const navHost = h('div');
  const bodyHost = h('div');

  async function mountSub(tabId) {
    active = tabId;
    clearNode(navHost);
    navHost.appendChild(
      renderTabs(TABS, active, (nextId) => {
        if (nextId === active) return;
        if (typeof ctx?.store?.navigate === 'function' && typeof location !== 'undefined') {
          ctx.store.navigate(`wireless/${nextId}`);
        } else {
          mountSub(nextId);
          ctx?.store?.navigate?.(`wireless/${nextId}`);
        }
      })
    );
    let viewEl;
    if (active === 'radios') viewEl = await renderRadiosSubView(ctx);
    else if (active === 'ssids') viewEl = await renderSsidsSubView(ctx);
    else if (active === 'mesh') viewEl = await renderMeshSubView(ctx);
    else if (active === 'roaming') viewEl = await renderRoamingSubView(ctx);
    else viewEl = await renderFttrSubView(ctx);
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
