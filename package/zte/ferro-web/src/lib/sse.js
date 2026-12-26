// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.0 Native WHATWG EventSource On-Demand SSE Client (/api/stream)
// Cookie-only auth (zero URL query tokens), dynamic per-route topic switching via
// POST /api/stream/topics so unopened pages consume strictly 0% router CPU,
// automatic visibility throttling, pause/resume sync, and immediate auth.revoked disconnect.

import { normalizeTxPayload, isTxPending } from './api.js';

const CANONICAL_EVENTS = [
  'snapshot.delta',
  'hud.delta',
  'overview.delta',
  'clients.delta',
  'connections.delta',
  'pon.delta',
  'interfaces.delta',
  'multiwan.delta',
  'iptv.delta',
  'radios.delta',
  'roaming.delta',
  'mesh.delta',
  'fttr.delta',
  'qos.delta',
  'apps.delta',
  'history.delta',
  'proxy.delta',
  'wireguard.delta',
  'vpn.delta',
  'firewall.delta',
  'nat.delta',
  'access.delta',
  'dhcp.delta',
  'dns.delta',
  'lan.delta',
  'portal.delta',
  'pppoe.delta',
  'ddns.delta',
  'upnp.delta',
  'storage.delta',
  'tools.delta',
  'sys_general.delta',
  'app_store.delta',
  'sys_services.delta',
  'logs.delta',
  'dmesg.delta',
  'processes.delta',
  'sys_backup.delta',
  'hwdiag.delta',
  'clients_policy.delta',
  'client.woe',
  'tx.state',
  'task.progress',
  'blackbox.event',
  'lab.progress',
  'auth.revoked',
  'stream.hello',
  'stream.resync',
  'stream.closed',
];

function parseJsonSafe(raw) {
  if (!raw || typeof raw !== 'string') return null;
  try {
    return JSON.parse(raw);
  } catch (_) {
    return null;
  }
}

function normalizeTopics(input) {
  const arr = Array.isArray(input)
    ? input
    : typeof input === 'string'
      ? input.split(',')
      : [];
  const out = [];
  const seen = new Set();
  for (const item of arr) {
    const t = String(item || '').trim().toLowerCase();
    if (!t || seen.has(t)) continue;
    seen.add(t);
    out.push(t);
  }
  return out;
}

function topicsKey(list) {
  return [...list].sort().join(',');
}

export function createSseClient({
  store,
  api = null,
  onResync = null,
  onAuthRevoked = null,
  onEvent = null,
  EventSourceImpl = null,
} = {}) {
  let es = null;
  let desiredTopics = ['overview', 'clients'];
  let streamId = 0;
  let paused = Boolean(store?.getState?.()?.livePaused);
  let lastSentKey = null;
  let topicUpdate = null;
  let waking = false;
  let manualClosed = true;
  let reconnectTimer = null;
  let reconnectDelayMs = 2000;
  let visBound = false;
  let storeUnsub = null;
  const topicListeners = new Map();

  function getES() {
    if (EventSourceImpl) return EventSourceImpl;
    if (typeof EventSource !== 'undefined') return EventSource;
    return null;
  }

  function hidden() {
    return typeof document !== 'undefined' && (document.hidden || document.visibilityState === 'hidden');
  }

  function idle() {
    return paused || hidden() || store?.getState?.()?.viewMode === 'replay';
  }

  function effectiveTopics() {
    return idle() ? [] : desiredTopics;
  }

  function clearReconnect() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function emitTopic(eventName, payload, seq) {
    const exact = topicListeners.get(eventName);
    if (exact) {
      for (const fn of [...exact]) {
        try { fn(payload, eventName, seq); } catch (_) {}
      }
    }
    const wild = topicListeners.get('*');
    if (wild) {
      for (const fn of [...wild]) {
        try { fn(eventName, payload, seq); } catch (_) {}
      }
    }
  }

  async function syncTopicsToServer({ force = false, refresh = false } = {}) {
    if (manualClosed || !streamId || !api || typeof api.post !== 'function') return false;
    const eff = effectiveTopics();
    const key = topicsKey(eff);
    if (!force && !refresh && key === lastSentKey) return true;
    lastSentKey = key;
    const id = streamId;
    const source = es;
    // Serialize per stream: a late route POST must not re-enable paused telemetry.
    async function send() {
      if (es !== source && id === streamId) return false;
      if (eff.length && (id !== streamId || key !== lastSentKey)) return false;
      try {
        const result = await api.post(
          '/api/stream/topics',
          { stream_id: id, topics: eff, refresh: Boolean(refresh && eff.length) },
          { allowInReplay: true, omitViewMode: true, skipAuthRedirect: true, keepCache: true, timeoutMs: 6000 }
        );
        if (result?.updated !== 0 && result?.ok !== false) return true;
      } catch (_) {}
      if (id === streamId && source === es) {
        closeRaw();
        scheduleReconnect();
      }
      return false;
    }
    const task = topicUpdate ? topicUpdate.then(send) : send();
    topicUpdate = task;
    const ok = await task;
    if (topicUpdate === task) topicUpdate = null;
    return ok;
  }

  function scheduleReconnect() {
    if (manualClosed || hidden()) return;
    clearReconnect();
    const delay = reconnectDelayMs;
    reconnectDelayMs = Math.min(15000, Math.round(reconnectDelayMs * 1.5));
    store?.setState({ sseStatus: 'reconnecting' });
    reconnectTimer = setTimeout(() => {
      if (!manualClosed) connect(desiredTopics);
    }, delay);
  }

  function dispatchNamedEvent(eventName, ev) {
    // Keep transaction/session events live, never apply buffered page data while idle.
    if (idle() && (eventName.endsWith('.delta') || eventName === 'client.woe')) return;
    const payload = parseJsonSafe(ev?.data);
    const seq = Number(ev?.lastEventId || payload?.seq || 0);
    if (seq > 0) {
      store?.setState({ sseLastSeq: seq });
    }

    if (eventName === 'stream.hello' && payload) {
      const id = Number(payload.stream_id || 0);
      if (id > 0) {
        streamId = id;
        const serverKey = topicsKey(normalizeTopics(payload.topics));
        lastSentKey = serverKey;
        const wanted = effectiveTopics();
        // Only overview and clients get a server bootstrap frame on a fresh stream.
        const refresh = waking && wanted.some((t) => t !== 'overview' && t !== 'clients');
        waking = false;
        if (refresh || topicsKey(wanted) !== serverKey) {
          syncTopicsToServer({ force: true, refresh });
        }
      }
      if (typeof onEvent === 'function') onEvent(eventName, payload, seq);
      return;
    }

    if (eventName === 'auth.revoked') {
      disconnect();
      store?.toast?.('管理会话已被撤销或已退出，请重新登录', 'warn', 5000);
      if (typeof onAuthRevoked === 'function') onAuthRevoked(payload);
      return;
    }

    if (eventName === 'stream.resync') {
      if (idle()) {
        Promise.resolve(store?.refreshTxStatus?.()).catch(() => {});
        return;
      }
      store?.toast?.('事件流队列重置，正在重新同步最新快照…', 'info', 2600);
      if (typeof onResync === 'function') onResync(payload);
      return;
    }

    if (eventName === 'stream.closed') {
      closeRaw();
      scheduleReconnect();
      return;
    }

    if (eventName === 'tx.state' && payload) {
      const normalized = normalizeTxPayload(payload);
      store?.setState({ txStatus: normalized ?? payload });
    } else if (eventName === 'blackbox.event' && payload) {
      store?.setState((cur) => ({
        recentEvents: [payload, ...cur.recentEvents].slice(0, 50),
      }));
      if (payload.severity === 'critical' || payload.severity === 'warn') {
        store?.toast?.(`黑匣子事件 [${payload.kind || 'event'}]: ${payload.summary || ''}`, payload.severity === 'critical' ? 'danger' : 'warn');
      }
    } else if ((eventName === 'snapshot.delta' || eventName === 'overview.delta' || eventName === 'hud.delta') && payload) {
      store?.setState((cur) => {
        const prevOv = cur.overview || {};
        const nextOv = { ...prevOv };
        const directKeys = [
          'board_id',
          'compatible',
          'config_gen',
          'sample_seq',
          'offload_receipt',
          'freshness',
          'evidence_state',
          'receipt',
          'home',
          'npu_live',
          'wifi7_live',
          'lowlat_live',
          'sqm_live',
          'traffic_history',
          'live_apps',
          'live_apps_warming',
          'memory',
          'npu',
          'wan',
        ];
        for (const k of directKeys) {
          if (payload[k] !== undefined) nextOv[k] = payload[k];
        }
        if (payload.mem_available_kib !== undefined) {
          nextOv.memory = { ...(nextOv.memory || prevOv.memory || {}), available_kb: payload.mem_available_kib };
        }
        if (payload.zcam_used !== undefined) {
          nextOv.npu = { ...(nextOv.npu || prevOv.npu || {}), zcam_used: payload.zcam_used };
        }
        if (payload.hw_offload_conn_pct_or_unknown !== undefined) {
          const val = payload.hw_offload_conn_pct_or_unknown;
          nextOv.npu = {
            ...(nextOv.npu || prevOv.npu || {}),
            hw_offload_pct: typeof val === 'number' ? val : null,
          };
        }
        return { overview: nextOv };
      });
    } else if (eventName === 'clients.delta' && payload) {
      const list = Array.isArray(payload)
        ? payload
        : Array.isArray(payload.clients)
          ? payload.clients
          : null;
      if (list) {
        store?.setState({ clients: list });
      }
    }

    emitTopic(eventName, payload, seq);

    if (typeof onEvent === 'function') {
      onEvent(eventName, payload, seq);
    }
  }

  function closeRaw() {
    streamId = 0;
    lastSentKey = null;
    topicUpdate = null;
    const source = es;
    es = null;
    try { source?.close(); } catch (_) {}
  }

  function onVisibilityChange() {
    if (typeof document === 'undefined' || manualClosed) return;
    if (hidden()) {
      waking = true;
      clearReconnect();
      // Drop the server mask now, without waiting for the next socket heartbeat.
      syncTopicsToServer();
      closeRaw();
      store?.setState({ sseStatus: 'closed' });
    } else {
      if (!es) connect(desiredTopics);
      if (isTxPending(store?.getState?.()?.txStatus)) {
        Promise.resolve(store?.refreshTxStatus?.()).catch(() => {});
      }
    }
  }

  function connect(nextTopics = undefined) {
    const ES = getES();
    if (!ES) return false;
    if (nextTopics !== undefined) {
      desiredTopics = normalizeTopics(nextTopics);
    }
    manualClosed = false;
    if (!visBound && typeof document !== 'undefined' && document.addEventListener) {
      visBound = true;
      document.addEventListener('visibilitychange', onVisibilityChange);
    }
    if (hidden()) {
      onVisibilityChange();
      return true;
    }
    clearReconnect();
    closeRaw();

    store?.setState({ sseStatus: 'connecting' });
    const eff = effectiveTopics();
    // The server parses raw CSV, without decoding %2C separators.
    const url = `/api/stream?topics=${eff.map(encodeURIComponent).join(',')}`;
    const source = new ES(url, { withCredentials: true });
    es = source;

    source.onopen = () => {
      if (es !== source) return;
      reconnectDelayMs = 2000;
      store?.setState({ sseStatus: 'connected' });
    };

    source.onerror = () => {
      if (es !== source) return;
      if (source.readyState === 2 || topicsKey(eff) !== topicsKey(effectiveTopics())) {
        closeRaw();
        scheduleReconnect();
      } else {
        store?.setState({ sseStatus: 'reconnecting' });
      }
    };

    for (const name of CANONICAL_EVENTS) {
      source.addEventListener(name, (ev) => {
        if (es === source) dispatchNamedEvent(name, ev);
      });
    }

    if (!storeUnsub && typeof store?.subscribe === 'function') {
      storeUnsub = store.subscribe((st, changed) => {
        if (Array.isArray(changed) && changed.includes('viewMode') && !manualClosed) {
          syncTopicsToServer({ force: true, refresh: st.viewMode === 'live' && !paused });
        }
      });
    }
    return true;
  }

  function setTopics(nextTopics, { refresh = false } = {}) {
    desiredTopics = normalizeTopics(nextTopics);
    return syncTopicsToServer({ refresh });
  }

  function setPaused(nextPaused) {
    const target = Boolean(nextPaused);
    if (paused === target && store?.getState?.()?.livePaused === target) return;
    paused = target;
    store?.setState({ livePaused: paused });
    syncTopicsToServer({ force: true, refresh: !paused });
  }

  function onTopic(eventName, fn) {
    const key = String(eventName || '').trim();
    if (!key || typeof fn !== 'function') return () => {};
    let set = topicListeners.get(key);
    if (!set) {
      set = new Set();
      topicListeners.set(key, set);
    }
    set.add(fn);
    return () => {
      const s = topicListeners.get(key);
      if (s) {
        s.delete(fn);
        if (!s.size) topicListeners.delete(key);
      }
    };
  }

  function disconnect() {
    manualClosed = true;
    waking = false;
    clearReconnect();
    closeRaw();
    if (visBound && typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
      document.removeEventListener('visibilitychange', onVisibilityChange);
      visBound = false;
    }
    store?.setState({ sseStatus: 'closed' });
  }

  return {
    connect,
    disconnect,
    setTopics,
    setPaused,
    onTopic,
    isPaused: () => paused,
    getTopics: () => [...desiredTopics],
    getStreamId: () => streamId,
    isConnected: () => Boolean(es && es.readyState === 1),
    canonicalEvents: CANONICAL_EVENTS,
  };
}
