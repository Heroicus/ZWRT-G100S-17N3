// SPDX-License-Identifier: GPL-2.0-only
// The native uhttpd HTTPS routes are not the legacy AgentD login API.
const LOGIN = '/api/v2/ferro-auth/login';
const LOGOUT = '/api/v2/ferro-auth/logout';
const MIME = 'application/vnd.ferro.session-v1';
const PROTOCOL_HEADER = 'X-Ferro-Session';
const PROTOCOL = 'carrier-v1';
const LOGIN_REPLY = /^\{"authenticated":true,"csrf":"((?!0{64})[0-9a-f]{64})"\}$/;
const LOGIN_REPLY_BYTES = '{"authenticated":true,"csrf":""}'.length + 64;
const SECRET = /^(?!0{64})[0-9a-f]{64}$/;

export type SessionProblem = 'closed' | 'denied' | 'forbidden' | 'rate-limited' | 'invalid' | 'unknown';
type LoginResult = { kind: 'issued'; csrf: string } | { kind: SessionProblem };
type LogoutResult = 'revoked' | SessionProblem;

function loginBody(user: string, password: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(user) || !password.length || password.length > 1024 || password.includes('\0')) {
    return null;
  }
  const encoder = new TextEncoder();
  const secret = encoder.encode(password);
  // TextEncoder replaces lone surrogates; that would silently change the submitted credential.
  if (secret.length > 1024 || new TextDecoder('utf-8', { ignoreBOM: true }).decode(secret) !== password) {
    secret.fill(0);
    return null;
  }
  const body = new Uint8Array(user.length + 1 + secret.length);
  encoder.encodeInto(user, body);
  body[user.length] = 0x0a;
  body.set(secret, user.length + 1);
  secret.fill(0);
  return body;
}

// Real Chromium can expose a closed ReadableStream for HEAD/204 over HTTPS.
// Accept *only* EOF on the first read for such a response, never a chunk.
// Cancellation must also wake a read if the response headers arrived first.
async function receipt(reply: Response, expected: number, signal: AbortSignal): Promise<string | null> {
  const body = reply.body;
  const length = reply.headers.get('Content-Length');
  if (reply.headers.get(PROTOCOL_HEADER) !== PROTOCOL || reply.bodyUsed ||
      (expected ? length !== String(expected) || reply.headers.get('Content-Type') !== 'application/json'
        : length !== null && length !== '0')) return null;
  if (!body) return expected === 0 ? '' : null;
  const reader = body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  const bytes = new Uint8Array(expected);
  let seen = 0;
  try {
    while (!signal.aborted) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value.length || value.length > expected - seen) return null;
      bytes.set(value, seen);
      seen += value.length;
    }
    if (signal.aborted || seen !== expected || bytes.some((b) => b > 0x7f)) return null;
    return expected === 0 ? '' : LOGIN_REPLY.exec(new TextDecoder().decode(bytes))?.[1] ?? null;
  } finally {
    bytes.fill(0);
    signal.removeEventListener('abort', cancel);
    cancel();
    reader.releaseLock();
  }
}

function decline(status: number): SessionProblem {
  switch (status) {
    case 401: return 'denied';
    case 403: return 'forbidden';
    case 429: return 'rate-limited';
    case 400: case 413: case 415: return 'invalid';
    case 404: case 405: case 501: case 503: return 'closed';
    default: return 'unknown';
  }
}

export function managementSession(currentOrigin: () => string | null, fetcher: typeof fetch) {
  async function roundTrip<T>(origin: string | null, path: typeof LOGIN | typeof LOGOUT, parent: AbortSignal,
    body: Uint8Array<ArrayBuffer> | undefined, failed: T,
    consume: (res: Response, signal: AbortSignal) => Promise<T>): Promise<T> {
    if (!origin || parent.aborted || currentOrigin() !== origin) return failed;
    const request = new AbortController();
    const abort = () => request.abort();
    parent.addEventListener('abort', abort, { once: true });
    const budget = body ? 2500 : 1500;
    const started = performance.now();
    const current = () => !request.signal.aborted && currentOrigin() === origin && performance.now() - started < budget;
    const timer = setTimeout(abort, budget);
    let res: Response | undefined;
    try {
      const url = new URL(path, origin);
      if (url.protocol !== 'https:' || url.origin !== origin) return failed;
      res = await fetcher(path, {
        method: body ? 'POST' : 'HEAD',
        mode: 'same-origin', credentials: body ? 'same-origin' : 'omit',
        cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
        headers: body ? { 'Content-Type': MIME, Accept: 'application/json' } : undefined,
        signal: request.signal, body,
      });
      if (!current() || res.redirected || res.type !== 'basic' || res.url !== url.href ||
          res.headers.get('Cache-Control') !== 'no-store' || res.headers.has('Content-Encoding')) return failed;
      const result = await consume(res, request.signal);
      return current() ? result : failed;
    } catch {
      return failed;
    } finally {
      if (res?.body && !res.body.locked && !res.bodyUsed) void res.body.cancel().catch(() => {});
      clearTimeout(timer);
      parent.removeEventListener('abort', abort);
    }
  }

  function available(signal: AbortSignal, origin = currentOrigin()): Promise<boolean> {
    return roundTrip(origin, LOGIN, signal, undefined, false, async (res, active) =>
      res.status === 204 && await receipt(res, 0, active) === '');
  }

  async function login(user: string, password: string, signal: AbortSignal): Promise<LoginResult> {
    const body = loginBody(user, password);
    if (!body) return { kind: 'invalid' };
    try {
      const origin = currentOrigin();
      if (!await available(signal, origin)) return { kind: 'closed' };
      return await roundTrip<LoginResult>(origin, LOGIN, signal, body, { kind: 'unknown' }, async (res, active) => {
        if (res.status !== 200) return { kind: decline(res.status) };
        const csrf = await receipt(res, LOGIN_REPLY_BYTES, active);
        return csrf ? { kind: 'issued', csrf } : { kind: 'unknown' };
      });
    } finally {
      body.fill(0);
    }
  }

  async function logout(csrf: string, signal: AbortSignal): Promise<LogoutResult> {
    if (!SECRET.test(csrf)) return 'invalid';
    const origin = currentOrigin();
    if (!await available(signal, origin)) return 'closed';
    const body = new TextEncoder().encode(csrf);
    try {
      return await roundTrip<LogoutResult>(origin, LOGOUT, signal, body, 'unknown', async (res, active) =>
        res.status === 204 && await receipt(res, 0, active) === '' ? 'revoked' : decline(res.status));
    } finally {
      body.fill(0);
    }
  }

  return { available, login, logout };
}
