// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Deterministic Control-Plane API Client
// Enforces cookie-only auth (zero URL query tokens), X-Ferro-CSRF on mutating calls,
// per-view X-Ferro-View-Mode: replay write guard, and unified ApiError parsing.

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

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
          }));
        }
      }
      throw apiErr;
    }

    if (parsed && typeof parsed === 'object' && typeof parsed.csrf_token === 'string' && parsed.csrf_token) {
      setCsrf(parsed.csrf_token);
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
