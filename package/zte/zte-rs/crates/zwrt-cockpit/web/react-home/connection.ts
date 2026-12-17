// SPDX-License-Identifier: GPL-2.0-only
import {
  hasActiveAccessCadence, homeProofExpiry, homeView, newHomeSession, receiveHomeFrame, withTransport,
  type HomeState, type HomeView,
} from './model';

const READ_INTERVAL_MS = 4000;
const ACTIVE_ACCESS_READ_INTERVAL_MS = 1000;
const READ_TIMEOUT_MS = 2500;

export interface XrayResponse {
  readonly status: number;
  readonly data: unknown;
}

/** Call the Cockpit host's existing authorized, same-origin GET /api/v2/xray, never the demo/SSE path. */
export type ReadXray = (signal: AbortSignal) => Promise<XrayResponse>;
export interface HomeClock {
  readonly now: () => number;
  readonly after: (delayMs: number, fn: () => void) => () => void;
}

export interface HomeConnection {
  readonly getSnapshot: () => HomeView;
  readonly subscribe: (listener: () => void) => () => void;
  readonly setActive: (active: boolean) => void;
  readonly reconnect: () => void;
  readonly dispose: () => void;
}

export function createHomeConnection(readXray: ReadXray, clock: HomeClock): HomeConnection {
  let active = false;
  let disposed = false;
  let epoch = 0;
  let transient = 0;
  let state: HomeState = newHomeSession(epoch, 'connecting');
  let snapshot = homeView(state, clock.now());
  let request: AbortController | null = null;
  let stopRead: (() => void) | undefined;
  let stopExpiry: (() => void) | undefined;
  let stopTimeout: (() => void) | undefined;
  const listeners = new Set<() => void>();

  function emit(): void {
    snapshot = homeView(state, clock.now());
    listeners.forEach((listener) => listener());
  }

  function scheduleExpiry(): void {
    stopExpiry?.();
    stopExpiry = undefined;
    const now = clock.now();
    const expiry = homeProofExpiry(state, now);
    if (expiry !== null) {
      stopExpiry = clock.after(Math.max(1, Math.ceil(expiry - now)), () => {
        stopExpiry = undefined;
        scheduleExpiry();
        emit();
      });
    }
  }

  function poll(id: number): void {
    if (id !== epoch || !active) return;
    const ctrl = new AbortController();
    request = ctrl;
    const started = clock.now();
    function finish(res: XrayResponse): void {
      if (id !== epoch || !active || request !== ctrl) return;
      request = null;
      stopTimeout?.();
      stopTimeout = undefined;
      const denied = res.status === 401 || res.status === 403;
      const ready = res.status === 200;
      state = withTransport(state, id, res.status === 401 ? 'auth' : res.status === 403 ? 'forbidden' : ready ? 'ready'
        : res.status === 0 ? 'offline' : 'unavailable');
      if (ready) state = receiveHomeFrame(state, id, res.data, started, clock.now());
      scheduleExpiry();
      if (!denied) {
        // Do not keep a short-lived access publisher green by extending its
        // expiry. Read before expiry while visible; back off for idle/unknown.
        // A deferred local producer can reserve part of its sampling slot.
        // An unavailable result must not cause a permanently identical retry
        // phase on later slots; no retry at all on denied authorization.
        const busy = res.status === 503 || res.status === 504;
        transient = busy ? (transient + 1) % 3 : 0;
        const delay = busy ? READ_INTERVAL_MS + 137 * (transient + 1)
          : state.pendingBoot || hasActiveAccessCadence(state, clock.now())
          ? ACTIVE_ACCESS_READ_INTERVAL_MS : READ_INTERVAL_MS;
        stopRead = clock.after(delay, () => poll(id));
      }
      emit();
    }
    stopTimeout = clock.after(READ_TIMEOUT_MS, () => {
      finish({ status: 0, data: null });
      ctrl.abort();
    });
    Promise.resolve().then(() => {
      if (request !== ctrl) return { status: 0, data: null };
      return readXray(ctrl.signal);
    }).then(finish, () => finish({ status: 0, data: null }));
  }

  function reset(enable: boolean): void {
    active = enable;
    transient = 0;
    ++epoch;
    request?.abort();
    request = null;
    stopRead?.();
    stopRead = undefined;
    stopExpiry?.();
    stopExpiry = undefined;
    stopTimeout?.();
    stopTimeout = undefined;
    // A request epoch is disposable, not a new device: keep boot/publisher
    // high-water marks across visibility changes and explicit retries.
    state = withTransport({ ...state, session: epoch }, epoch, enable ? 'connecting' : 'offline');
    emit();
    if (enable) poll(epoch);
  }

  return {
    getSnapshot: () => snapshot,
    subscribe(listener) {
      if (disposed) return () => {};
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    setActive(enable) {
      if (!disposed && enable !== active) reset(enable);
    },
    reconnect() {
      if (!disposed && active) reset(true);
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      reset(false);
      listeners.clear();
    },
  };
}
