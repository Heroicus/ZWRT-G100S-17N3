// SPDX-License-Identifier: GPL-2.0-only
import { createRoot } from 'react-dom/client';
import { createHomeConnection, type HomeClock, type ReadXray } from './connection';
import { HOME_ACTIONS } from './model';
import { OverviewShell } from './OverviewShell';
import { atPageReady, registerShellWorker } from './browser';
import { readNative, XRAY_ROUTE } from './native-read';

type Destination = (typeof HOME_ACTIONS)[keyof typeof HOME_ACTIONS];
export interface CockpitHomeHost {
  readonly readAuthenticatedXray: ReadXray;
  readonly navigate: (tab: Destination['tab'], section: Destination['section']) => void;
}
export interface MountedCockpitHome {
  readonly setActive: (active: boolean) => void;
  readonly reconnect: () => void;
  readonly unmount: () => void;
}
const browserClock: HomeClock = {
  now: () => performance.now(),
  after(delayMs, fn) {
    const timer = window.setTimeout(fn, delayMs);
    return () => window.clearTimeout(timer);
  },
};

export function mountCockpitHome(element: HTMLElement, host: CockpitHomeHost): MountedCockpitHome {
  const store = createHomeConnection(host.readAuthenticatedXray, browserClock);
  const root = createRoot(element);
  let active = false;
  const syncVisibility = () => store.setActive(active && !document.hidden);
  const pause = () => store.setActive(false);
  root.render(<OverviewShell connection={store} navigate={(action) => {
    const { tab, section } = HOME_ACTIONS[action];
    host.navigate(tab, section);
  }} />);
  document.addEventListener('visibilitychange', syncVisibility);
  window.addEventListener('pagehide', pause);
  window.addEventListener('pageshow', syncVisibility);
  return {
    setActive(on) { active = on; syncVisibility(); },
    reconnect: store.reconnect,
    unmount() {
      document.removeEventListener('visibilitychange', syncVisibility);
      window.removeEventListener('pagehide', pause);
      window.removeEventListener('pageshow', syncVisibility);
      store.dispose();
      root.unmount();
    },
  };
}

function bootOverview(): void {
  const root = document.getElementById('react-home-root');
  if (!root) return;
  document.title = 'FerroOS · 网络总览';
  mountCockpitHome(root, {
    readAuthenticatedXray: (signal) => readNative(XRAY_ROUTE, signal),
    navigate: (tab, section) => window.location.assign('/' + tab + '#' + section),
  }).setActive(true);
  registerShellWorker();
}

if (typeof document !== 'undefined') atPageReady(bootOverview);
