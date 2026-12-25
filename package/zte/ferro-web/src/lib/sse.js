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

  function effectiveTopics() {
    if (paused) return [];
    if (store?.getState?.()?.viewMode === 'replay') return [];
    return desiredTopics;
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
    try {
      await api.post(
        '/api/stream/topics',
        { stream_id: streamId, topics: eff, refresh: Boolean(refresh) },
        { allowInReplay: true, omitViewMode: true, skipAuthRedirect: true, keepCache: true, timeoutMs: 6000 }
      );
      return true;
    } catch (_) {
      lastSentKey = null;
      return false;
    }
  }

  function scheduleReconnect() {
    if (manualClosed) return;
    clearReconnect();
    const delay = reconnectDelayMs;
    reconnectDelayMs = Math.min(15000, Math.round(reconnectDelayMs * 1.5));
    store?.setState({ sseStatus: 'reconnecting' });
    reconnectTimer = setTimeout(() => {
      if (!manualClosed) connect(desiredTopics);
    }, delay);
  }

  function dispatchNamedEvent(eventName, ev) {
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
        const wantedKey = topicsKey(effectiveTopics());
        if (wantedKey !== serverKey) {
          syncTopicsToServer({ force: true, refresh: false });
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
    if (es) {
      try { es.close(); } catch (_) {}
      es = null;
    }
  }

  function onVisibilityChange() {
    if (typeof document === 'undefined' || manualClosed) return;
    if (document.visibilityState === 'hidden') {
      clearReconnect();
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
    clearReconnect();
    closeRaw();

    store?.setState({ sseStatus: 'connecting' });
    const eff = effectiveTopics();
    const url = `/api/stream?topics=${encodeURIComponent(eff.join(','))}`;
    es = new ES(url, { withCredentials: true });

    es.onopen = () => {
      reconnectDelayMs = 2000;
      store?.setState({ sseStatus: 'connected' });
    };

    es.onerror = () => {
      if (manualClosed) return;
      if (es && es.readyState === 2) {
        closeRaw();
        scheduleReconnect();
      } else {
        store?.setState({ sseStatus: 'reconnecting' });
      }
    };

    for (const name of CANONICAL_EVENTS) {
      es.addEventListener(name, (ev) => dispatchNamedEvent(name, ev));
    }

    if (!visBound && typeof document !== 'undefined' && document.addEventListener) {
      visBound = true;
      document.addEventListener('visibilitychange', onVisibilityChange);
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
