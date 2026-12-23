// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Native WHATWG EventSource SSE Client (/api/stream)
// Cookie-only auth (zero URL query tokens), dot-separated event contract,
// automatic visibility throttling, and immediate auth.revoked disconnect.

const CANONICAL_EVENTS = [
  'snapshot.delta',
  'hud.delta',
  'overview.delta',
  'clients.delta',
  'client.woe',
  'tx.state',
  'task.progress',
  'blackbox.event',
  'lab.progress',
  'auth.revoked',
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

export function createSseClient({
  store,
  onResync = null,
  onAuthRevoked = null,
  onEvent = null,
  EventSourceImpl = null,
} = {}) {
  let es = null;
  let topics = 'snapshot,hud,overview,clients,tx,blackbox';
  let manualClosed = true;
  let reconnectTimer = null;
  let reconnectDelayMs = 2000;
  let visBound = false;

  function getES() {
    if (EventSourceImpl) return EventSourceImpl;
    if (typeof EventSource !== 'undefined') return EventSource;
    return null;
  }

  function clearReconnect() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function scheduleReconnect() {
    if (manualClosed) return;
    clearReconnect();
    const delay = reconnectDelayMs;
    reconnectDelayMs = Math.min(15000, Math.round(reconnectDelayMs * 1.5));
    store?.setState({ sseStatus: 'reconnecting' });
    reconnectTimer = setTimeout(() => {
      if (!manualClosed) connect(topics);
    }, delay);
  }

  function dispatchNamedEvent(eventName, ev) {
    const payload = parseJsonSafe(ev?.data);
    const seq = Number(ev?.lastEventId || payload?.seq || 0);
    if (seq > 0) {
      store?.setState({ sseLastSeq: seq });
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
      store?.setState({ txStatus: payload });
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

    if (typeof onEvent === 'function') {
      onEvent(eventName, payload, seq);
    }
  }

  function closeRaw() {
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
    } else if (!es) {
      connect(topics);
    }
  }

  function connect(nextTopics = topics) {
    const ES = getES();
    if (!ES) return false;
    topics = String(nextTopics || 'snapshot,hud,overview,clients,tx,blackbox');
    manualClosed = false;
    clearReconnect();
    closeRaw();

    store?.setState({ sseStatus: 'connecting' });
    const url = `/api/stream?topics=${encodeURIComponent(topics)}`;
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
    return true;
  }

  function disconnect() {
    manualClosed = true;
    clearReconnect();
    closeRaw();
    store?.setState({ sseStatus: 'closed' });
  }

  return {
    connect,
    disconnect,
    isConnected: () => Boolean(es && es.readyState === 1),
    canonicalEvents: CANONICAL_EVENTS,
  };
}
