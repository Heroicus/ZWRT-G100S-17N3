// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Iron-Core Workbench Bootstrap Entrypoint

import { createStore } from './lib/store.js';
import { createApiClient } from './lib/api.js';
import { createSseClient } from './lib/sse.js';
import { applyWanFallback } from './lib/net-fallback.js';
import { parseHash } from './lib/router.js';
import { mountAppShell } from './shell/app-shell.js';

async function bootstrap() {
  const rootEl = document.getElementById('app');
  if (!rootEl) return;

  const store = createStore({
    route: parseHash(location.hash),
  });

  let sse = null;

  const api = createApiClient({
    store,
    onUnauthorized: () => {
      sse?.disconnect();
      store.setState((cur) => ({
        auth: { ...cur.auth, checked: true, authenticated: false, username: '', csrfToken: '' },
      }));
    },
  });

  async function refreshOverview() {
    try {
      const [ov, lines] = await Promise.all([
        api.get('/api/v2/overview'),
        api.get('/api/v2/wan/lines').catch(() => store.getState().wanLines || null),
      ]);
      const wanLines = lines || store.getState().wanLines || null;
      const merged = applyWanFallback(ov, wanLines);
      store.setState({ overview: merged, wanLines });
      return merged;
    } catch (_) {
      return null;
    }
  }

  async function refreshTxStatus() {
    try {
      const tx = await api.get('/api/v2/tx/status');
      store.setState({ txStatus: tx });
      return tx;
    } catch (_) {
      return null;
    }
  }

  async function loadAuthenticatedBootstrap() {
    const [capRes, ovRes, txRes, bbRes, wlRes] = await Promise.allSettled([
      api.get('/api/v2/capabilities'),
      api.get('/api/v2/overview'),
      api.get('/api/v2/tx/status'),
      api.get('/api/v2/blackbox/frames?limit=180'),
      api.get('/api/v2/wan/lines'),
    ]);
    const wanLines = wlRes.status === 'fulfilled' ? wlRes.value : store.getState().wanLines || null;
    const ovRaw = ovRes.status === 'fulfilled' ? ovRes.value : store.getState().overview;
    store.setState({
      capabilities: capRes.status === 'fulfilled' ? capRes.value : store.getState().capabilities,
      overview: applyWanFallback(ovRaw, wanLines),
      wanLines,
      txStatus: txRes.status === 'fulfilled' ? txRes.value : store.getState().txStatus,
      blackboxFrames: bbRes.status === 'fulfilled' && Array.isArray(bbRes.value?.frames) ? bbRes.value.frames : store.getState().blackboxFrames,
    });
    sse.connect('snapshot,hud,overview,tx,blackbox');
  }

  sse = createSseClient({
    store,
    onResync: () => {
      refreshOverview();
      refreshTxStatus();
    },
    onAuthRevoked: () => {
      api.setCsrf('');
      store.setState((cur) => ({
        auth: { ...cur.auth, checked: true, authenticated: false, username: '', csrfToken: '' },
      }));
    },
  });

  store.bindHooks({
    navigate: (target) => {
      const clean = String(target || 'overview').replace(/^#?\/?/, '');
      const nextHash = `#${clean}`;
      if (location.hash === nextHash) {
        store.setState({ route: parseHash(nextHash) });
      } else {
        location.hash = nextHash;
      }
    },
    refreshOverview,
    refreshTxStatus,
  });

  window.addEventListener('hashchange', () => {
    store.setState({ route: parseHash(location.hash) });
  });

  mountAppShell({
    rootEl,
    store,
    api,
    sse,
    onLoginSuccess: async () => {
      await loadAuthenticatedBootstrap();
    },
    onLogout: async () => {
      sse.disconnect();
      try {
        await api.logout();
      } catch (_) {}
      store.setState({
        auth: { checked: true, authenticated: false, username: '', csrfToken: '', error: '' },
        viewMode: 'live',
        replayFrame: null,
      });
    },
  });

  // Probe unauthenticated /api/v2/healthz first for real board identity on login screen
  try {
    const health = await api.get('/api/v2/healthz', { skipAuthRedirect: true });
    store.setState({ health });
  } catch (_) {}

  // Check existing cookie session
  try {
    const st = await api.authStatus();
    if (st && st.authenticated) {
      store.setState({
        auth: {
          checked: true,
          authenticated: true,
          username: st.username || 'root',
          csrfToken: st.csrf_token || api.getCsrf(),
          error: '',
        },
      });
      await loadAuthenticatedBootstrap();
      return;
    }
  } catch (_) {}

  store.setState((cur) => ({
    auth: { ...cur.auth, checked: true, authenticated: false },
  }));
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap, { once: true });
  } else {
    bootstrap();
  }
}
