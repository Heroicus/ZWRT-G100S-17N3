// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Deterministic Control-Plane API Client
// Enforces cookie-only auth (zero URL query tokens), X-Ferro-CSRF on mutating calls,
// per-view X-Ferro-View-Mode: replay write guard, and unified ApiError parsing.

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const DEFAULT_TX_TIMEOUT_S = 90;
const TX_PENDING_PHASES = new Set(['pending', 'pending_confirm', 'applied']);
const TX_FAILED_PHASES = new Set(['reload_failed', 'rollback_failed']);
const TX_EXPLICIT_TERMINAL_PHASES = new Set([
  'confirmed',
  'rolled_back',
  'reverted',
  'rollback_failed',
  'reload_failed',
]);
const TX_TERMINAL_PHASES = new Set([
  ...TX_EXPLICIT_TERMINAL_PHASES,
  'idle',
  'expired',
]);
const SAFE_HTTP_PREFIX = ['http', '://'].join('');
const SAFE_HTTPS_PREFIX = ['https', '://'].join('');

export const TX_DOMAIN_LABELS = Object.freeze({
  network_core: '网络配置',
  network: '网络配置',
  wireless_core: '无线配置',
  wireless: '无线配置',
  firewall_core: '防火墙配置',
  firewall: '防火墙配置',
  dhcp_dns_core: 'DHCP/DNS 配置',
  dhcp_dns: 'DHCP/DNS 配置',
  pon_uplink: '光口配置',
  pon: '光口配置',
  multiwan_routing: '多线路由配置',
  multiwan: '多线路由配置',
  proxy: '透明代理配置',
  ipsec_gw: 'IPsec 网关配置',
  system_access: '管理访问配置',
  vpn: 'VPN 配置',
  portal: '认证门户配置',
});

function parseFiniteSec(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? Math.max(0, Math.round(n)) : null;
}

function isValidIpv4Literal(host) {
  const parts = String(host || '').split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isAllowedRedirectHost(hostname) {
  const host = String(hostname || '').trim().toLowerCase();
  if (!host || host.startsWith('.')) return false;
  const curHost = String(globalThis.location?.hostname || '').trim().toLowerCase();
  if (curHost && host === curHost) return true;
  if (isValidIpv4Literal(host)) return true;
  if (host.startsWith('[') && host.endsWith(']') && host.length > 2) return true;
  if (
    host === 'localhost'
    || (host.endsWith('.lan') && host.length > 4)
    || (host.endsWith('.local') && host.length > 6)
  ) {
    return true;
  }
  return false;
}

function sanitizeRedirectUrl(raw) {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim();
  if (!s || /[\s\\\x00-\x1f\x7f]/.test(s)) return null;
  if (s.startsWith('#') || (s.startsWith('/') && !s.startsWith('//') && !s.startsWith('/\\'))) {
    return s;
  }
  const lo = s.toLowerCase();
  if (!lo.startsWith(SAFE_HTTP_PREFIX) && !lo.startsWith(SAFE_HTTPS_PREFIX)) {
    return null;
  }
  let u;
  try {
    u = new URL(s);
  } catch (_) {
    return null;
  }
  if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password) {
    return null;
  }
  if (!isAllowedRedirectHost(u.hostname)) {
    return null;
  }
  return u.href;
}

function collectTxDomains(nested, raw) {
  const out = [];
  const seen = new Set();
  const push = (val) => {
    if (Array.isArray(val)) {
      for (const item of val) push(item);
      return;
    }
    const s = String(val || '').trim().toLowerCase();
    if (!s || seen.has(s)) return;
    seen.add(s);
    out.push(s);
  };
  push(nested?.domains);
  push(nested?.domain);
  push(nested?.affected_domains);
  push(raw?.domains);
  push(raw?.domain);
  push(raw?.affected_domains);
  return out;
}

export function formatTxDomains(tx) {
  if (!tx || typeof tx !== 'object') return '';
  const domains = collectTxDomains(tx.tx && typeof tx.tx === 'object' ? tx.tx : null, tx);
  if (!domains.length) return '';
  const labels = [];
  const seen = new Set();
  for (const d of domains) {
    const lbl = Object.hasOwn(TX_DOMAIN_LABELS, d) ? TX_DOMAIN_LABELS[d] : d;
    if (lbl && !seen.has(lbl)) {
      seen.add(lbl);
      labels.push(lbl);
    }
  }
  return labels.join('、');
}

export function normalizeTxPayload(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const nested = raw.tx && typeof raw.tx === 'object' && !Array.isArray(raw.tx) ? raw.tx : null;

  const firstStr = (...vals) => {
    for (const v of vals) {
      const s = String(v ?? '').trim();
      if (s) return s;
    }
    return '';
  };

  const txId = firstStr(nested?.tx_id, nested?.id, nested?.net_tx_id, raw.tx_id, raw.net_tx_id);
  const txKind = firstStr(nested?.tx_kind, nested?.kind, raw.tx_kind);
  const rawPhase = firstStr(nested?.phase, raw.phase).toLowerCase();
  const rawState = firstStr(nested?.state, raw.state).toLowerCase();
  const rawStatus = firstStr(nested?.status, raw.status).toLowerCase();
  const confirmReq = Boolean(
    nested?.confirm_required === true
    || nested?.confirmation_required === true
    || raw.confirm_required === true
    || raw.confirmation_required === true
  );
  const confirmDisabled = nested?.confirm_required === false || raw.confirm_required === false;
  const confirmedFlag = nested?.confirmed === true || raw.confirmed === true;
  const rolledBackFlag = nested?.rolled_back === true || raw.rolled_back === true;
  const pendingFlag = nested ? nested.pending === true : raw.pending === true;

  // Exclude non-tx async operation replies (e.g. MLO / setup wizard { pending: true, operation_id / pending_count })
  const hasNonTxOpOnly = !nested && !txId && !txKind && !confirmReq
    && (Boolean(raw.operation_id) || Object.hasOwn(raw, 'pending_count'));

  const failedPhase = TX_FAILED_PHASES.has(rawPhase)
    ? rawPhase
    : TX_FAILED_PHASES.has(rawState)
      ? rawState
      : TX_FAILED_PHASES.has(rawStatus)
        ? rawStatus
        : '';

  const terminalPhase = !failedPhase
    ? (TX_TERMINAL_PHASES.has(rawPhase)
      ? rawPhase
      : TX_TERMINAL_PHASES.has(rawState)
        ? rawState
        : TX_TERMINAL_PHASES.has(rawStatus)
          ? rawStatus
          : rolledBackFlag
            ? 'rolled_back'
            : confirmedFlag
              ? 'confirmed'
              : '')
    : '';

  const pending = Boolean(
    !failedPhase
    && !terminalPhase
    && !hasNonTxOpOnly
    && (
      confirmReq
      || TX_PENDING_PHASES.has(rawPhase)
      || TX_PENDING_PHASES.has(rawState)
      || TX_PENDING_PHASES.has(rawStatus)
      || pendingFlag
      || (
        Boolean(txId)
        && !confirmDisabled
        && !confirmedFlag
        && !rolledBackFlag
        && !rawPhase
        && !rawState
        && !rawStatus
        && nested?.pending !== false
        && raw.pending !== false
      )
    )
  );

  if (!failedPhase && !terminalPhase && !pending) return null;

  const remCandidates = [
    nested?.deadline_remaining_s,
    nested?.remaining_secs,
    nested?.remaining_sec,
    nested?.confirm_timeout_s,
    nested?.rollback_timeout_s,
    nested?.timeout_s,
    raw.deadline_remaining_s,
    raw.remaining_secs,
    raw.remaining_sec,
    raw.confirm_timeout_s,
    raw.rollback_timeout_s,
    raw.timeout_s,
  ];
  let rem = null;
  for (const c of remCandidates) {
    const parsedSec = parseFiniteSec(c);
    if (parsedSec !== null) {
      rem = parsedSec;
      break;
    }
  }
  const deadlineSec = parseFiniteSec(nested?.deadline_sec ?? raw.deadline_sec) ?? 0;
  if (rem === null && pending && deadlineSec > 1_000_000_000) {
    rem = Math.max(0, Math.round(deadlineSec - Date.now() / 1000));
  }
  const finalRem = pending ? (rem !== null ? rem : DEFAULT_TX_TIMEOUT_S) : 0;

  const domains = collectTxDomains(nested, raw);
  const rawRedirect = nested && Object.hasOwn(nested, 'redirect_url')
    ? nested.redirect_url
    : raw.redirect_url;
  const redirectUrl = sanitizeRedirectUrl(rawRedirect);
  const detail = firstStr(
    nested?.detail,
    raw.detail,
    nested?.message,
    nested?.error,
    failedPhase ? raw.message : '',
    failedPhase ? raw.error : ''
  );

  const base = nested ? { ...nested } : { ...raw };
  if (nested) {
    for (const metaKey of ['head_gen', 'pending_gen', 'generation', 'head_generation', 'drift_detected', 'head_valid', 'txguard_state']) {
      if (base[metaKey] === undefined && raw[metaKey] !== undefined) base[metaKey] = raw[metaKey];
    }
  }

  const finalPhase = failedPhase
    || terminalPhase
    || (TX_PENDING_PHASES.has(rawPhase) ? rawPhase : 'pending_confirm');

  return {
    ...base,
    tx_id: txId,
    tx_kind: txKind,
    domains,
    domain: domains[0] || '',
    phase: finalPhase,
    state: failedPhase || terminalPhase || firstStr(nested?.state, raw.state) || 'applied',
    status: failedPhase || terminalPhase || 'pending',
    pending,
    confirm_required: pending,
    deadline_remaining_s: finalRem,
    remaining_secs: finalRem,
    deadline_sec: deadlineSec,
    redirect_url: redirectUrl,
    detail,
  };
}

export function isTxFailed(tx) {
  const n = normalizeTxPayload(tx);
  return Boolean(n && TX_FAILED_PHASES.has(n.phase));
}

export function isTxPending(tx) {
  const n = normalizeTxPayload(tx);
  return Boolean(n && n.pending === true);
}

export function isTxTerminal(tx) {
  const n = normalizeTxPayload(tx);
  return Boolean(n && !n.pending && TX_TERMINAL_PHASES.has(n.phase));
}

function isTxEndpointPath(url) {
  const pathOnly = String(url || '').split('?')[0];
  return /^\/api\/(?:v2\/|network\/)?tx(?:\/|$)/.test(pathOnly);
}

export class ApiError extends Error {
  constructor(status, code, message, requestId = '', details = null) {
    super(message || code || `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = Number(status || 0);
    this.code = String(code || 'INTERNAL_ERROR');
    this.message = String(message || code || `HTTP ${status}`);
    this.request_id = String(requestId || '');
    this.details = details && typeof details === 'object' ? details : null;
  }

  isSlotExhausted() {
    return this.status === 409 && this.code === 'HARDWARE_SLOTS_EXHAUSTED';
  }

  isReplayReadOnly() {
    return this.status === 409 && this.code === 'REPLAY_READ_ONLY';
  }

  isUnauthorized() {
    return this.status === 401 || this.code === 'UNAUTHORIZED';
  }
}

export function hasForbiddenQueryToken(url) {
  const idx = String(url || '').indexOf('?');
  if (idx < 0) return false;
  const query = url.slice(idx + 1);
  for (const pair of query.split('&')) {
    const key = pair.split('=')[0].toLowerCase();
    if (key === 'token' || key === 'access_token' || key === 'auth' || key === 'session') {
      return true;
    }
  }
  return false;
}

export function createApiClient({ store, fetchImpl = null, onUnauthorized = null } = {}) {
  let csrfToken = '';
  const primedCache = new Map();
  const recentGetCache = new Map();
  let silentReuseDepth = 0;

  function primeCache(url, data, ttlMs = 5000) {
    const key = String(url || '');
    if (!key) return;
    const now = Date.now();
    primedCache.set(key, { data, exp: now + Math.max(500, Number(ttlMs || 5000)) });
    recentGetCache.set(key, { data, ts: now });
  }

  function clearCache() {
    primedCache.clear();
    recentGetCache.clear();
  }

  async function withSilentReuse(fn) {
    silentReuseDepth += 1;
    try {
      return await fn();
    } finally {
      silentReuseDepth = Math.max(0, silentReuseDepth - 1);
    }
  }

  function getFetch() {
    if (fetchImpl) return fetchImpl;
    if (typeof fetch === 'function') return fetch.bind(globalThis);
    throw new ApiError(0, 'SERVICE_UNAVAILABLE', '当前运行环境不支持 fetch');
  }

  function getCsrf() {
    if (csrfToken) return csrfToken;
    const st = store?.getState?.();
    return st?.auth?.csrfToken || '';
  }

  function setCsrf(token) {
    csrfToken = String(token || '');
    if (store?.setState) {
      store.setState((cur) => ({
        auth: { ...cur.auth, csrfToken },
      }));
    }
  }

  function isReplayMode() {
    return store?.getState?.()?.viewMode === 'replay';
  }

  async function request(method, path, body = undefined, opts = {}) {
    const upper = String(method || 'GET').toUpperCase();
    const url = String(path || '');

    if (hasForbiddenQueryToken(url)) {
      throw new ApiError(
        401,
        'UNAUTHORIZED',
        '安全策略禁止在 URL 查询参数中传递凭据令牌',
        'client-query-token-guard'
      );
    }

    const mutating = MUTATING_METHODS.has(upper);
    if (mutating && !opts.keepCache) {
      clearCache();
    }
    if (upper === 'GET' && !opts.raw && !opts.noCache) {
      const now = Date.now();
      const hit = primedCache.get(url);
      if (hit) {
        primedCache.delete(url);
        if (hit.exp >= now) {
          recentGetCache.set(url, { data: hit.data, ts: now });
          return hit.data;
        }
      }
      if (silentReuseDepth > 0) {
        const recent = recentGetCache.get(url);
        if (recent && now - recent.ts <= 60000) {
          return recent.data;
        }
      }
    }
    const replay = isReplayMode();
    if (mutating && replay && !opts.allowInReplay) {
      throw new ApiError(
        409,
        'REPLAY_READ_ONLY',
        '当前处于黑匣子只读回放态，已拦截写入操作；请先切换回实时态。',
        'client-replay-guard',
        { view_mode: 'replay', method: upper, path: url }
      );
    }

    const headers = {
      Accept: 'application/json',
      ...(opts.omitViewMode ? {} : { 'X-Ferro-View-Mode': replay ? 'replay' : 'live' }),
      ...(opts.headers || {}),
    };

    if (mutating) {
      const csrf = getCsrf();
      if (csrf) headers['X-Ferro-CSRF'] = csrf;
    }

    let payload;
    if (body !== undefined && body !== null) {
      if (typeof FormData !== 'undefined' && body instanceof FormData) {
        payload = body;
      } else if (typeof Blob !== 'undefined' && body instanceof Blob) {
        headers['Content-Type'] = headers['Content-Type'] || 'application/octet-stream';
        payload = body;
      } else if (typeof body === 'string') {
        headers['Content-Type'] = headers['Content-Type'] || 'application/json';
        payload = body;
      } else {
        headers['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
      }
    }

    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timeoutMs = Number(opts.timeoutMs ?? (mutating ? 25000 : 12000));
    const timer = ctrl && timeoutMs > 0 ? setTimeout(() => ctrl.abort(), timeoutMs) : null;

    let res;
    let parsed = null;
    try {
      res = await getFetch()(url, {
        method: upper,
        credentials: 'same-origin',
        headers,
        body: payload,
        signal: ctrl ? ctrl.signal : undefined,
      });

      const ct = (res.headers && res.headers.get && res.headers.get('content-type')) || '';
      if (opts.raw) {
        parsed = await res.arrayBuffer();
      } else if (ct.includes('application/json')) {
        const txt = await res.text();
        if (txt) {
          try {
            parsed = JSON.parse(txt);
          } catch (_) {
            parsed = { raw: txt };
          }
        }
      } else {
        const txt = await res.text();
        try {
          parsed = txt ? JSON.parse(txt) : null;
        } catch (_) {
          parsed = txt;
        }
      }
    } catch (err) {
      const aborted = err && err.name === 'AbortError';
      throw new ApiError(
        0,
        'SERVICE_UNAVAILABLE',
        aborted ? `请求超时 (${timeoutMs}ms)` : `控制面连接失败：${err?.message || String(err)}`,
        'client-network-error'
      );
    } finally {
      if (timer) clearTimeout(timer);
    }

    if (!res.ok) {
      const errObj = parsed && typeof parsed === 'object' ? parsed : {};
      const apiErr = new ApiError(
        res.status,
        errObj.code || (res.status === 401 ? 'UNAUTHORIZED' : res.status === 409 ? 'TX_CONFLICT' : 'INTERNAL_ERROR'),
        errObj.message || errObj.error || `请求失败 (HTTP ${res.status})`,
        errObj.request_id || '',
        errObj.details || null
      );
      if (res.status === 401 && url !== '/api/auth/login' && !opts.skipAuthRedirect) {
        setCsrf('');
        if (typeof onUnauthorized === 'function') {
          onUnauthorized(apiErr);
        } else if (store?.setState) {
          store.setState((cur) => ({
            auth: { ...cur.auth, checked: true, authenticated: false, username: '', csrfToken: '' },
            txStatus: null,
          }));
        }
      }
      throw apiErr;
    }

    if (parsed && typeof parsed === 'object' && typeof parsed.csrf_token === 'string' && parsed.csrf_token) {
      setCsrf(parsed.csrf_token);
    }

    const pathOnly = url.split('?')[0];
    if (mutating && !opts.raw && pathOnly !== '/api/stream/topics' && store?.setState && parsed && typeof parsed === 'object') {
      const tx = normalizeTxPayload(parsed);
      const isTxPath = isTxEndpointPath(pathOnly);
      if (tx && tx.pending) {
        store.setState({ txStatus: tx });
      } else if (tx && TX_TERMINAL_PHASES.has(tx.phase)) {
        const isExplicitTerminal = isTxPath
          || Boolean(parsed.tx && typeof parsed.tx === 'object' && !Array.isArray(parsed.tx))
          || Boolean(tx.tx_id || tx.tx_kind)
          || parsed.confirmed === true
          || parsed.rolled_back === true
          || TX_EXPLICIT_TERMINAL_PHASES.has(tx.phase);
        if (isExplicitTerminal) {
          store.setState({ txStatus: tx });
        }
      } else if (!tx && isTxPath) {
        if (/\/tx\/confirm$/.test(pathOnly)) {
          store.setState({ txStatus: normalizeTxPayload({ phase: 'confirmed', confirmed: true }) });
        } else if (/\/tx\/rollback$/.test(pathOnly)) {
          store.setState({ txStatus: normalizeTxPayload({ phase: 'rolled_back', rolled_back: true }) });
        }
      }
    }

    if (upper === 'GET' && !opts.raw && !opts.noCache && parsed !== null) {
      recentGetCache.set(url, { data: parsed, ts: Date.now() });
      if (recentGetCache.size > 48) {
        const firstKey = recentGetCache.keys().next().value;
        if (firstKey !== undefined) recentGetCache.delete(firstKey);
      }
    }

    return parsed;
  }

  return {
    request,
    get: (path, opts) => request('GET', path, undefined, opts),
    post: (path, body, opts) => request('POST', path, body, opts),
    put: (path, body, opts) => request('PUT', path, body, opts),
    patch: (path, body, opts) => request('PATCH', path, body, opts),
    del: (path, body, opts) => request('DELETE', path, body, opts),
    getCsrf,
    setCsrf,
    isReplayMode,
    primeCache,
    clearCache,
    withSilentReuse,
    async authStatus() {
      return request('GET', '/api/auth/status', undefined, { skipAuthRedirect: true });
    },
    async setPassword(newPassword, currentPassword = '') {
      return request('POST', '/api/auth/password', {
        new_password: String(newPassword ?? ''),
        current_password: String(currentPassword ?? ''),
      });
    },
    async login(username, password) {
      const data = await request(
        'POST',
        '/api/auth/login',
        { username, password },
        { allowInReplay: true, skipAuthRedirect: true }
      );
      if (data && data.csrf_token) setCsrf(data.csrf_token);
      return data;
    },
    async logout() {
      try {
        await request('POST', '/api/auth/logout', {}, { allowInReplay: true, skipAuthRedirect: true, omitViewMode: true });
      } finally {
        setCsrf('');
      }
    },
  };
}
