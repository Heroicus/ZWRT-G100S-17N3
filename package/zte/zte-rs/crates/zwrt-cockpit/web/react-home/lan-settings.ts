// SPDX-License-Identifier: GPL-2.0-only

export interface LanProjection {
  readonly head: string;
  readonly address: string;
  readonly prefix: number;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

function common(value: unknown): Record<string, unknown> | null {
  const proof = record(value);
  return proof?.schema === 'ferro-lan-settings/v1' && proof.writes_allowed === false &&
    proof.kernel_state_attested === false ? proof : null;
}

function generation(value: unknown): value is string {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) &&
    (value.length < 20 || value <= '18446744073709551615');
}

function ipv4(value: unknown): value is string {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(value) &&
    value.split('.').every((part) => Number(part) <= 255);
}

export function readLanHead(value: unknown): string | null {
  const proof = common(value);
  const head = proof?.head;
  return proof?.status === 'head' && generation(head) ? head : null;
}

export function readLanProjection(value: unknown, expected: string): LanProjection | null {
  const proof = common(value);
  if (proof?.status !== 'confirmed_projection' || !generation(expected) || proof.head !== expected ||
      !ipv4(proof.address) || typeof proof.prefix !== 'number' ||
      !Number.isInteger(proof.prefix) || proof.prefix < 0 || proof.prefix > 32) return null;
  return { head: expected, address: proof.address, prefix: proof.prefix };
}

// Trusted host integration: the carrier must authenticate each read, constrain
// it to the same device/authority, and return only the bounded native reply.
// No route or legacy bearer is selected by this module. A null head means
// request the current confirmed generation, not "read arbitrary config".
export type AuthorizedLanRead = (head: string | null, signal: AbortSignal) => Promise<{
  readonly status: number;
  readonly data: unknown;
}>;

export type ConfirmedLanRead =
  | { readonly kind: 'confirmed'; readonly value: LanProjection }
  | { readonly kind: 'denied' | 'unavailable' | 'changed' };

export async function loadConfirmedLan(read: AuthorizedLanRead, signal: AbortSignal,
  expected?: string): Promise<ConfirmedLanRead> {
  const unavailable = { kind: 'unavailable' } as const;
  if (signal.aborted || (expected !== undefined && !generation(expected))) return unavailable;
  try {
    const head = await read(null, signal);
    if (signal.aborted) return unavailable;
    if (head.status !== 200) return detailFailure(head.status);
    const pinned = readLanHead(head.data);
    if (pinned === null) return unavailable;
    if (expected !== undefined && pinned !== expected) return { kind: 'changed' };
    const res = await read(pinned, signal);
    if (signal.aborted) return unavailable;
    if (res.status !== 200) return detailFailure(res.status);
    const value = readLanProjection(res.data, pinned);
    return value ? { kind: 'confirmed', value } : unavailable;
  } catch {
    return unavailable;
  }
}

function detailFailure(status: number): ConfirmedLanRead {
  return { kind: status === 401 || status === 403 ? 'denied' : 'unavailable' };
}

// Local types for the Rust NativeLanCommit or VerifiedNativeTerminal results.
// The adapter, never a form or an HTTP body from an unrelated service, must
// supply a terminal bound to this exact transaction. Restored means Rust
// verified the terminal after clearing Pending; it does not mean timed out.
export type NativeLanCompletion =
  | { readonly kind: 'committed' | 'committed_cleanup_pending' | 'restored'; readonly head: string }
  | { readonly kind: 'head_write_uncertain' };

export type LanCompletion = 'committed' | 'restored' | 'denied' | 'unknown';

export async function verifyLanCompletion(read: AuthorizedLanRead, completion: NativeLanCompletion,
  original: LanProjection, requested: LanProjection, signal: AbortSignal): Promise<LanCompletion> {
  if (!generation(original.head) || !generation(requested.head) ||
      (requested.head.length === original.head.length ? requested.head <= original.head
        : requested.head.length < original.head.length)) return 'unknown';
  const target = completion.kind === 'restored' ? original : requested;
  if ((completion.kind !== 'committed' && completion.kind !== 'restored') || completion.head !== target.head) {
    return 'unknown';
  }
  const reply = await loadConfirmedLan(read, signal, target.head);
  return reply.kind === 'denied' ? 'denied'
    : reply.kind === 'confirmed' && reply.value.address === target.address && reply.value.prefix === target.prefix
      ? completion.kind : 'unknown';
}
