// FerroOS 4.0 M4 智能分流与流控 — Domain Entry View
// Standard contract: export async function renderView(ctx, subRoute) -> HTMLElement
import { h, renderTabs } from '../../lib/ui-kit.js';
import { clearNode, isReplay, renderReplayBanner } from './common.js';
import { renderLimitsSubView } from './limits.js';
import { renderQosSubView } from './qos.js';
import { renderAppsSubView } from './apps.js';
import { renderRoutingSubView } from './routing.js';

const TABS = [
  { id: 'limits', label: '32 硬限速槽' },
  { id: 'qos', label: 'Q0–Q7 队列与流控' },
  { id: 'apps', label: '应用流量与纠偏' },
  { id: 'routing', label: '多线分流与掩码契约' },
];

const ROUTE_ALIAS = {
  '': 'limits',
  limits: 'limits',
  qos: 'qos',
  lowlat: 'qos',
  apps: 'apps',
  routing: 'routing',
};

function resolveTab(subRoute) {
  const raw = String(subRoute || '')
    .replace(/^#?\/?/, '')
    .replace(/^traffic\/?/, '')
    .split('/')[0]
    .toLowerCase();
  return ROUTE_ALIAS[raw] || 'limits';
}

export async function renderView(ctx, subRoute) {
  let active = resolveTab(subRoute);
  const container = h('div', { class: 'domain-view domain-traffic', style: { display: 'grid', gap: '12px' } });
  const navHost = h('div');
  const bodyHost = h('div');

  async function mountSub(tabId) {
    active = tabId;
    clearNode(navHost);
    navHost.appendChild(
      renderTabs(TABS, active, (nextId) => {
        if (nextId === active) return;
        if (typeof ctx?.store?.navigate === 'function' && typeof location !== 'undefined') {
          ctx.store.navigate(`traffic/${nextId}`);
        } else {
          mountSub(nextId);
          ctx?.store?.navigate?.(`traffic/${nextId}`);
        }
      })
    );
    let viewEl;
    if (active === 'limits') viewEl = await renderLimitsSubView(ctx);
    else if (active === 'qos') viewEl = await renderQosSubView(ctx);
    else if (active === 'apps') viewEl = await renderAppsSubView(ctx);
    else viewEl = await renderRoutingSubView(ctx);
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
