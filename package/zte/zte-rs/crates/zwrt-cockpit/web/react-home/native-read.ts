// SPDX-License-Identifier: GPL-2.0-only
import type { XrayResponse } from './connection';

export const XRAY_ROUTE = '/api/v2/xray';
export const FLIGHT_ROUTE = '/api/v2/flight/history';
const CURSOR = FLIGHT_ROUTE + '?before_bin=';
const DEADLINE_MS = 2500;
const UNAVAILABLE: XrayResponse = Object.freeze({ status: 503, data: null });
const CANCELED: XrayResponse = Object.freeze({ status: 0, data: null });

function maxBytes(path: string): number {
  if (path === XRAY_ROUTE) return 4096;
  if (path === FLIGHT_ROUTE) return 32768;
  if (!path.startsWith(CURSOR)) return 0;
  const decimal = path.slice(CURSOR.length);
  return /^(0|[1-9][0-9]{0,15})$/.test(decimal) &&
    Number.isSafeInteger(Number(decimal)) && decimal === String(Number(decimal)) ? 32768 : 0;
}

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

function uint(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function knownBoot(value: unknown): value is string {
  return typeof value === 'string' && value.length === 32 && /^[0-9a-f]{32}$/.test(value) && !/^0+$/.test(value);
}

function nativeEnvelope(path: string, value: unknown): boolean {
  const frame = object(value);
  if (frame?.schema !== 1 || frame.writes_allowed !== false) return false;
  if (path === XRAY_ROUTE) {
    // Native netifd observations have their own typed access field. The
    // managed reader never emits the experimental zwrt-netd probe as net.wans.
    const net = object(frame.net);
    return knownBoot(frame.boot_epoch) && uint(frame.timestamp_ms) && net !== null && Object.keys(net).length === 0;
  }
  if (frame.status === 'missing') {
    return frame.boot_epoch === null && frame.snapshot_boottime_ms === null &&
      frame.freshness === 'missing' && frame.next_before_bin === null &&
      Array.isArray(frame.rows) && frame.rows.length === 0 && Array.isArray(frame.events) && frame.events.length === 0;
  }
  // The native recorder may lack entropy, but still emits its actual start.
  // Epoch-less legacy adapters cannot provide authenticated native history.
  return frame.status === 'available' && frame.clock === 'boottime' &&
    knownBoot(frame.boot_epoch) && uint(frame.snapshot_boottime_ms) &&
    uint(frame.started_boottime_ms) && frame.started_boottime_ms <= frame.snapshot_boottime_ms &&
    (frame.recorder_epoch === null || knownBoot(frame.recorder_epoch));
}

function discard(body: ReadableStream<Uint8Array> | null): void {
  void body?.cancel().catch(() => {});
}

async function jsonBody(body: ReadableStream<Uint8Array>, expected: number, signal: AbortSignal): Promise<unknown> {
  const bytes = new Uint8Array(expected);
  const reader = body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  let received = 0;
  try {
    while (!signal.aborted) {
      const chunk = await reader.read();
      if (chunk.done) break;
      if (chunk.value.length > bytes.length - received) return null;
      bytes.set(chunk.value, received);
      received += chunk.value.length;
    }
    return !signal.aborted && received === expected
      ? JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)) : null;
  } finally {
    bytes.fill(0);
    signal.removeEventListener('abort', cancel);
    cancel();
    reader.releaseLock();
  }
}

export function activeNativeReadOrigin(): string | null {
  return window.isSecureContext && location.protocol === 'https:' && window.top === window && !document.hidden
    ? location.origin : null;
}

/** The sole browser read boundary for the packaged product, not for the old engineering APIs. */
export async function readFerroNative(path: string, currentOrigin: () => string | null,
  fetcher: typeof fetch, parent: AbortSignal): Promise<XrayResponse> {
  const maximum = maxBytes(path);
  if (!maximum || parent.aborted) return UNAVAILABLE;
  const origin = currentOrigin();
  if (!origin) return UNAVAILABLE;
  let href: string;
  try {
    const url = new URL(path, origin);
    if (url.protocol !== 'https:' || url.origin !== origin) return UNAVAILABLE;
    href = url.href;
  } catch { return UNAVAILABLE; }

  const request = new AbortController();
  const abort = () => request.abort();
  parent.addEventListener('abort', abort, { once: true });
  const started = performance.now();
  const timer = setTimeout(abort, DEADLINE_MS);
  const current = () => !request.signal.aborted && currentOrigin() === origin &&
    performance.now() - started < DEADLINE_MS;
  try {
    const res = await fetcher(path, {
      method: 'GET', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
      cache: 'no-store', referrerPolicy: 'no-referrer', headers: { Accept: 'application/json' }, signal: request.signal,
    });
    if (!current() || res.redirected || res.type !== 'basic' || res.url !== href) {
      discard(res.body);
      return UNAVAILABLE;
    }
    if (res.status !== 200) {
      discard(res.body);
      return [401, 403, 503, 504].includes(res.status) ? { status: res.status, data: null } : UNAVAILABLE;
    }
    // The native uhttpd writes the marker only after a correlated B-authorized
    // reply. It is not a standalone credential and never authorizes a write.
    const length = res.headers.get('Content-Length');
    if (res.headers.get('X-Ferro-Read') !== 'frread1' || res.headers.get('Cache-Control') !== 'no-store' ||
        res.headers.get('Content-Type') !== 'application/json' || res.headers.has('Content-Encoding') ||
        !res.body || length === null || !/^[1-9][0-9]{0,4}$/.test(length) || Number(length) > maximum) {
      discard(res.body);
      return UNAVAILABLE;
    }
    const value = await jsonBody(res.body, Number(length), request.signal).catch(() => null);
    return current() && nativeEnvelope(path, value) ? { status: 200, data: value } : UNAVAILABLE;
  } catch {
    return CANCELED;
  } finally {
    parent.removeEventListener('abort', abort);
    clearTimeout(timer);
  }
}

export function readNative(path: string, signal: AbortSignal): Promise<XrayResponse> {
  return readFerroNative(path, activeNativeReadOrigin, (input, init) => window.fetch(input, init), signal);
}
