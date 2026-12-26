// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Core Reactive Store (zero external dependencies, SSR/Node-test safe).

function readPref(key, fallback) {
  try {
    if (typeof localStorage !== 'undefined') {
      const v = localStorage.getItem(key);
      if (v) return v;
    }
  } catch (_) {}
  return fallback;
}

function writePref(key, val) {
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(key, val);
  } catch (_) {}
}

const ROOT_ATTR_KEYS = ['theme', 'density', 'viewMode', 'modal', 'drawer', 'cmdkOpen', 'mobileNavOpen'];
const THEME_COLORS = { dark: '#05070E', light: '#EAF0FA' };

function isDesktopViewport() {
  return typeof window !== 'undefined' && typeof window.innerWidth === 'number' && window.innerWidth > 820;
}

function applyRootAttrs(state) {
  if (typeof document === 'undefined' || !document.documentElement) return;
  const root = document.documentElement;
  root.setAttribute('data-theme', state.theme);
  root.setAttribute('data-density', state.density);
  root.setAttribute('data-mode', state.viewMode);
  const themeMeta = document.querySelector?.('meta[name="theme-color"]');
  if (themeMeta) themeMeta.setAttribute('content', state.theme === 'dark' ? THEME_COLORS.dark : THEME_COLORS.light);
  const overlayOpen = Boolean(
    state.modal?.open || state.drawer?.open || state.cmdkOpen || (state.mobileNavOpen && !isDesktopViewport())
  );
  root.classList?.toggle?.('is-overlay-open', overlayOpen);
}

export function createStore(initial = {}) {
  let toastSeq = 0;
  let state = {
    auth: {
      checked: false,
      authenticated: false,
      username: '',
      csrfToken: '',
      error: '',
    },
    viewMode: 'live', // 'live' | 'replay'
    replayFrame: null,
    blackboxFrames: [],
    route: { domain: 'overview', subRoute: 'overview', hash: '#overview' },
    theme: readPref('ferro_theme', 'dark') === 'light' ? 'light' : 'dark',
    density: readPref('ferro_density', 'standard') === 'compact' ? 'compact' : 'standard',
    sidebarCollapsed: readPref('ferro_sidebar', '0') === '1',
    mobileNavOpen: false,
    sseStatus: 'closed', // 'closed' | 'connecting' | 'connected' | 'reconnecting'
    sseLastSeq: 0,
    livePaused: false,
    health: null,
    capabilities: null,
    overview: null,
    clients: null,
    txStatus: null,
    recentEvents: [],
    drawer: { open: false, title: '', subtitle: '', wide: false, variant: 'drawer', content: null, onClose: null },
    modal: { open: false, title: '', content: null, footer: null },
    cmdkOpen: false,
    toasts: [],
    ...initial,
  };

  const listeners = new Set();
  const hooks = {
    navigate: null,
    refreshOverview: null,
    refreshTxStatus: null,
  };

  applyRootAttrs(state);

  function emit(changedKeys) {
    for (const fn of listeners) {
      try {
        fn(state, changedKeys);
      } catch (err) {
        if (typeof console !== 'undefined' && console.error) {
          console.error('[ferro-store] subscriber error:', err);
        }
      }
    }
  }

  function setState(patch) {
    const next = typeof patch === 'function' ? patch(state) : patch;
    if (!next || typeof next !== 'object') return state;
    const keys = Object.keys(next);
    state = { ...state, ...next };
    if (keys.some((k) => ROOT_ATTR_KEYS.includes(k))) {
      applyRootAttrs(state);
    }
    emit(keys);
    return state;
  }

  function getState() {
    return state;
  }

  function subscribe(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  function toast(message, tone = 'info', ttlMs = 3600) {
    const id = ++toastSeq;
    const next = [...state.toasts.slice(-4), { id, tone, message: String(message || '') }];
    setState({ toasts: next });
    if (ttlMs > 0) {
      setTimeout(() => {
        setState((cur) => ({ toasts: cur.toasts.filter((t) => t.id !== id) }));
      }, ttlMs);
    }
    return id;
  }

  function openDrawer(title, content, opts = {}) {
    if (state.drawer.open && typeof state.drawer.onClose === 'function') {
      try { state.drawer.onClose(); } catch (_) {}
    }
    setState({
      drawer: {
        open: true,
        title: String(title || ''),
        subtitle: String(opts.subtitle || ''),
        wide: Boolean(opts.wide),
        variant: opts.variant === 'modal' ? 'modal' : 'drawer',
        content,
        onClose: typeof opts.onClose === 'function' ? opts.onClose : null,
      },
    });
  }

  function closeDrawer() {
    if (typeof state.drawer.onClose === 'function') {
      try { state.drawer.onClose(); } catch (_) {}
    }
    setState({
      drawer: { open: false, title: '', subtitle: '', wide: false, variant: 'drawer', content: null, onClose: null },
    });
  }

  function openModal(title, content, footer = null) {
    setState({
      modal: { open: true, title: String(title || ''), content, footer },
    });
  }

  function closeModal() {
    setState({
      modal: { open: false, title: '', content: null, footer: null },
    });
  }

  function enterReplay(frame) {
    const chosen = frame || state.blackboxFrames[state.blackboxFrames.length - 1] || null;
    setState({ viewMode: 'replay', replayFrame: chosen });
  }

  function exitReplay() {
    setState({ viewMode: 'live', replayFrame: null });
  }

  function setTheme(theme) {
    const t = theme === 'dark' ? 'dark' : 'light';
    writePref('ferro_theme', t);
    setState({ theme: t });
  }

  function setDensity(density) {
    const d = density === 'compact' ? 'compact' : 'standard';
    writePref('ferro_density', d);
    setState({ density: d });
  }

  function toggleSidebar() {
    const next = !state.sidebarCollapsed;
    writePref('ferro_sidebar', next ? '1' : '0');
    setState({ sidebarCollapsed: next });
  }

  function setMobileNav(open) {
    setState({ mobileNavOpen: isDesktopViewport() ? false : Boolean(open) });
  }

  function setCmdkOpen(open) {
    setState({ cmdkOpen: Boolean(open) });
  }

  function bindHooks(partial) {
    Object.assign(hooks, partial);
  }

  function navigate(target) {
    if (typeof hooks.navigate === 'function') {
      return hooks.navigate(target);
    }
    if (typeof location !== 'undefined') {
      const hash = String(target || 'overview').replace(/^#?\/?/, '');
      location.hash = `#${hash}`;
    }
    return undefined;
  }

  async function refreshOverview() {
    if (typeof hooks.refreshOverview === 'function') {
      return hooks.refreshOverview();
    }
    return null;
  }

  async function refreshTxStatus() {
    if (typeof hooks.refreshTxStatus === 'function') {
      return hooks.refreshTxStatus();
    }
    return null;
  }

  return {
    getState,
    setState,
    subscribe,
    toast,
    openDrawer,
    closeDrawer,
    openModal,
    closeModal,
    enterReplay,
    exitReplay,
    setTheme,
    setDensity,
    toggleSidebar,
    setMobileNav,
    setCmdkOpen,
    bindHooks,
    navigate,
    refreshOverview,
    refreshTxStatus,
  };
}
