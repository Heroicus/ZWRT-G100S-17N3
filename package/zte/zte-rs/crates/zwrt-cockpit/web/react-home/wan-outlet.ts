// SPDX-License-Identifier: GPL-2.0-only
const MAX_AGE_MS = 4000;
const OUTLET_STATES = ['down', 'pending', 'up', 'teardown'] as const;

export interface WanOutlet {
  readonly name: string;
  readonly state: typeof OUTLET_STATES[number];
  readonly available: boolean;
}
interface Proof {
  readonly role: string;
  readonly sample: number;
  readonly snapshot: number;
  readonly outlet: WanOutlet;
  readonly expiresAt: number;
}
export interface WanReadState {
  readonly observed: Proof | null;
  readonly highWater: Proof | null;
  readonly roleChanged: boolean;
}

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

function uint(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function roleEpoch(value: unknown): value is string {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) &&
    (value.length < 20 || value <= '18446744073709551615');
}

function decode(raw: unknown, base: number): Proof | null {
  const envelope = object(raw);
  const access = object(envelope?.access);
  const receipt = object(access?.wan_interfaces);
  const compat = object(envelope?.net);
  if (envelope?.schema !== 1 || envelope.writes_allowed !== false ||
      !compat || Object.keys(compat).length !== 0 || access?.schema !== 1 ||
      receipt?.schema !== 1 || receipt.clock !== 'boottime' ||
      receipt.expires_after_ms !== MAX_AGE_MS || receipt.source !== 'netifd_interface_v1' ||
      receipt.freshness !== 'fresh' || receipt.internet_verified !== null ||
      receipt.boot_epoch !== envelope.boot_epoch || typeof receipt.boot_epoch !== 'string' ||
      !roleEpoch(receipt.role_epoch) || !uint(receipt.sample_boottime_ms) || receipt.sample_boottime_ms === 0 ||
      !uint(receipt.snapshot_boottime_ms) || receipt.snapshot_boottime_ms < receipt.sample_boottime_ms ||
      !Array.isArray(receipt.items) || receipt.items.length !== 1) return null;

  const age = receipt.snapshot_boottime_ms - receipt.sample_boottime_ms;
  const item = object(receipt.items[0]);
  const state = OUTLET_STATES.find((value) => value === item?.observed_state);
  if (age >= MAX_AGE_MS || !item || !state || typeof item.logical_interface !== 'string' ||
      !/^[A-Za-z0-9_-]{1,15}$/.test(item.logical_interface) || typeof item.availability !== 'boolean' ||
      item.internet_verified !== null || (item.l3_ifindex !== null && (
        state !== 'up' || !uint(item.l3_ifindex) || item.l3_ifindex === 0 || item.l3_ifindex > 2147483647
      ))) return null;

  return {
    role: receipt.role_epoch, sample: receipt.sample_boottime_ms,
    snapshot: receipt.snapshot_boottime_ms,
    outlet: { name: item.logical_interface, state, available: item.availability },
    // BOOTTIME is used only for the source age. Browser elapsed time is
    // measured from GET start; a discarded or repeated receipt never extends it.
    expiresAt: base + MAX_AGE_MS - age,
  };
}

export const EMPTY_WAN: WanReadState = Object.freeze({ observed: null, highWater: null, roleChanged: false });

export function clearWanDisplay(state: WanReadState): WanReadState {
  return state.observed ? { ...state, observed: null } : state;
}

// Outer HomeState owns board, boot, authorization and envelope time. Native
// outlet proofs use a separate BOOTTIME publisher; never compare its time to
// the envelope's MONOTONIC stamp or let the envelope renew the publisher.
export function receiveWanOutlet(prior: WanReadState, frame: unknown,
  base: number, received: number, envelopeAdvanced: boolean): WanReadState {
  const state = clearWanDisplay(prior);
  const proof = decode(frame, base);
  if (!proof || state.roleChanged || !Number.isFinite(proof.expiresAt)) return state;
  const old = state.highWater;
  if (old && (old.outlet.name !== proof.outlet.name || old.role !== proof.role)) {
    // A fixed enrolled role cannot be replaced inside this visible boot.
    return { ...state, roleChanged: true };
  }
  if (!envelopeAdvanced && proof.sample !== old?.sample) return state;
  if (old && (proof.sample < old.sample || proof.snapshot < old.snapshot)) return state;
  if (old && proof.sample === old.sample) {
    if (!prior.observed || old.outlet.state !== proof.outlet.state || old.outlet.available !== proof.outlet.available) {
      return { ...state, highWater: { ...old, snapshot: proof.snapshot } };
    }
    const same = { ...proof, expiresAt: Math.min(proof.expiresAt, old.expiresAt) };
    return { ...state, highWater: same, observed: received < same.expiresAt ? same : null };
  }
  return { ...state, highWater: proof, observed: received < proof.expiresAt ? proof : null };
}

export const WAN_PHASE: Record<WanOutlet['state'], string> = {
  down: '接口未建立', pending: '接口建立中', up: '接口已建立', teardown: '接口断开中',
};

export function interfaceAvailability(outlet: WanOutlet): string {
  return '接口可用标记：' + (outlet.available ? '可用' : '不可用');
}
