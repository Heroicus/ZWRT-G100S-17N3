/* SPDX-License-Identifier: GPL-2.0-only */
(() => {
  'use strict';
  const key = 'zwrt_token';

  function secureOrigin(url) {
    return url.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  }

  function getBearer() {
    try { return window.sessionStorage.getItem(key) || ''; }
    catch (_) { return ''; }
  }

  function setBearer(value) {
    try {
      if (value && !secureOrigin(new URL(window.location.origin))) return false;
      if (value) window.sessionStorage.setItem(key, value);
      else window.sessionStorage.removeItem(key);
      return true;
    } catch (_) { return false; }
  }

  async function fetchJson(path, options = {}, bearerToken = getBearer()) {
    const url = new URL(path, window.location.origin);
    if (typeof path !== 'string' || !path.startsWith('/') || url.origin !== window.location.origin || !secureOrigin(url)) {
      return { ok: false, status: 0, data: null };
    }
    const { json, timeoutMs, signal, ...request } = options;
    const headers = new Headers(request.headers);
    headers.set('Accept', 'application/json');
    if (bearerToken) headers.set('Authorization', `Bearer ${bearerToken}`);
    if (json !== undefined) {
      headers.set('Content-Type', 'application/json');
      request.body = JSON.stringify(json);
    }
    const ctrl = new AbortController();
    const abort = () => ctrl.abort();
    if (signal?.aborted) return { ok: false, status: 0, data: null };
    signal?.addEventListener('abort', abort, { once: true });
    const timer = setTimeout(abort, timeoutMs || 4500);
    try {
      const res = await fetch(url, {
        ...request, credentials: 'same-origin', redirect: 'error', headers, signal: ctrl.signal,
      });
      const text = await res.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
      return { ok: res.ok, status: res.status, data };
    } catch (err) {
      return { ok: false, status: 0, error: String(err) };
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
    }
  }

  async function downloadDiagnostics(bearer = getBearer()) {
    const res = await fetchJson('/api/v2/diag/export', { method: 'GET', cache: 'no-store' }, bearer);
    if (res.status === 401 || res.status === 403) return 'denied';
    const data = res.data;
    const isUint = (v) => Number.isSafeInteger(v) && v >= 0;
    if (res.status !== 200 || data?.schema !== 'ferro-diagnostics/v1' ||
        data.report_scope !== 'hardware_runtime' || data.redacted !== true || data.writes_allowed !== false ||
        !isUint(data.generated_epoch) || !isUint(data.xray_samples)) return 'unavailable';
    const board = data.board;
    const statuses = ['detected', 'outside_release', 'missing', 'unknown', 'malformed', 'conflicting'];
    const profiles = new Map([
      ['zte,g100s-17n3', 'reference_baseline'],
      ['zte,g100p-17n3-256m', 'ported'],
      ['zte,g100p-17n6', 'experimental'],
    ]);
    if (!statuses.includes(board?.status)) return 'unavailable';
    const match = board.status === 'detected' && profiles.has(board.compatible) &&
      profiles.get(board.compatible) === board.profile_evidence;
    if (board.status === 'detected' && !match) return 'unavailable';
    const source = data.hardware_connections;
    const direct = source?.evidence === 'direct' && isUint(source.hardware) && isUint(source.total) &&
      source.hardware <= source.total;
    if (!direct && (source?.evidence !== 'unknown' || source.hardware !== null || source.total !== null)) {
      return 'unavailable';
    }
    const report = {
      schema: 'ferro-diagnostics/v1', report_scope: 'hardware_runtime', redacted: true, writes_allowed: false,
      generated_epoch: data.generated_epoch, xray_samples: data.xray_samples,
      board: {
        status: board.status, compatible: match ? board.compatible : null,
        profile_evidence: match ? board.profile_evidence : null
      },
      hardware_connections: direct
        ? { hardware: source.hardware, total: source.total, evidence: 'direct' }
        : { hardware: null, total: null, evidence: 'unknown' },
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'ferro-diagnostics.json';
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return 'requested';
  }

  window.ZWRTCockpitTransport = Object.freeze({ fetchJson, getBearer, setBearer, downloadDiagnostics });
})();
