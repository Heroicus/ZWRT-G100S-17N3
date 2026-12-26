// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Iron-Core Workbench Bootstrap Entrypoint

import { createStore } from './lib/store.js';
import { createApiClient, normalizeTxPayload } from './lib/api.js';
import { createSseClient } from './lib/sse.js';
import { parseHash } from './lib/router.js';
import { mountAppShell, topicsForRoute } from './shell/app-shell.js';
import { mountWebGLBackdrop, installBorderGlow } from './lib/fx-engine.js';

function installMobilePinchLock() {
  if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') return;
  const blockPinch = (ev) => { ev.preventDefault(); };
  document.addEventListener('gesturestart', blockPinch, { passive: false });
  document.addEventListener('gesturechange', blockPinch, { passive: false });
  document.addEventListener('touchmove', (ev) => {
    if (ev.touches && ev.touches.length > 1) ev.preventDefault();
  }, { passive: false });
}

async function bootstrap() {
  installMobilePinchLock();
  mountWebGLBackdrop();
  installBorderGlow();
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
        txStatus: null,
      }));
    },
  });

  let inflightOverview = null;

  async function refreshOverview() {
    if (inflightOverview) return inflightOverview;
    inflightOverview = (async () => {
      try {
        const ov = await api.get('/api/overview');
        store.setState({ overview: ov });
        return ov;
      } catch (_) {
        return null;
      } finally {
        inflightOverview = null;
      }
    })();
    return inflightOverview;
  }

  async function refreshTxStatus() {
    try {
      const raw = await api.get('/api/tx/status');
      const tx = normalizeTxPayload(raw) ?? raw;
      store.setState({ txStatus: tx });
      return tx;
    } catch (_) {
      return null;
    }
  }

  async function loadAuthenticatedBootstrap() {
    const [capRes, ovVal, txRes, bbRes] = await Promise.allSettled([
      api.get('/api/capabilities'),
      refreshOverview(),
      api.get('/api/tx/status'),
      api.get('/api/blackbox/frames?limit=180'),
    ]);
    store.setState({
      capabilities: capRes.status === 'fulfilled' ? capRes.value : store.getState().capabilities,
      overview: ovVal.status === 'fulfilled' && ovVal.value ? ovVal.value : store.getState().overview,
      txStatus: txRes.status === 'fulfilled' ? (normalizeTxPayload(txRes.value) ?? txRes.value) : store.getState().txStatus,
      blackboxFrames: bbRes.status === 'fulfilled' && Array.isArray(bbRes.value?.frames) ? bbRes.value.frames : store.getState().blackboxFrames,
    });
    sse.connect(topicsForRoute(store.getState().route));
  }

  sse = createSseClient({
    store,
    api,
    onResync: () => {
      refreshOverview();
      refreshTxStatus();
    },
    onAuthRevoked: () => {
      api.setCsrf('');
      store.setState((cur) => ({
        auth: { ...cur.auth, checked: true, authenticated: false, username: '', csrfToken: '' },
        txStatus: null,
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
        txStatus: null,
        viewMode: 'live',
        replayFrame: null,
      });
    },
  });

  // Probe unauthenticated /api/healthz first for real board identity on login screen
  try {
    const health = await api.get('/api/healthz', { skipAuthRedirect: true });
    store.setState({ health });
  } catch (_) {}

  // Check existing cookie session
  try {
    const st = await api.authStatus();
    const hasEmptyFlag = typeof st?.password_empty === 'boolean';
    if (st && st.authenticated) {
      store.setState({
        auth: {
          checked: true,
          authenticated: true,
          username: st.username || 'root',
          csrfToken: st.csrf_token || api.getCsrf(),
          passwordEmpty: hasEmptyFlag ? st.password_empty : Boolean(store.getState().auth?.passwordEmpty),
          error: '',
        },
      });
      await loadAuthenticatedBootstrap();
      return;
    }
    if (hasEmptyFlag) {
      store.setState((cur) => ({
        auth: { ...cur.auth, checked: true, authenticated: false, passwordEmpty: st.password_empty },
      }));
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
