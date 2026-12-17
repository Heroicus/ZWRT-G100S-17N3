// SPDX-License-Identifier: GPL-2.0-only
// Adapter for the native stopped-owner activation API of ferro-mihomo-core.
// The adapter passes through the *correlated owner result*, never the plugin
// catalogue's inventory flag. Native apply/rollback read the durable active
// generation after promotion before returning CurrentGeneration.
const MAX_U64 = 18446744073709551615n;

function revision(value: unknown): bigint | null {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(value)) return null;
  const parsed = BigInt(value);
  return parsed <= MAX_U64 ? parsed : null;
}

type PluginOperation = 'install' | 'remove' | 'rollback';
type OwnerFailure = 'unavailable' | 'conflict' | 'verification_failed' | 'recovery_required';

export interface CurrentGeneration {
  readonly revision: string;
  readonly installed: boolean;
  readonly rollback_available: boolean;
}

type NativeOwnerResult = { readonly ok: true; readonly current: CurrentGeneration }
  | { readonly ok: false; readonly error: OwnerFailure };

export type PluginChange =
  | { readonly kind: 'confirmed'; readonly current: CurrentGeneration }
  | { readonly kind: OwnerFailure | 'unknown' };

export function verifyPluginChange(operation: PluginOperation, acknowledgedRevision: string,
  receipt: NativeOwnerResult): PluginChange {
  if (receipt?.ok === false) {
    const { error } = receipt;
    if (error === 'unavailable' || error === 'conflict' ||
        error === 'verification_failed' || error === 'recovery_required') return { kind: error };
  }
  if (receipt?.ok !== true) return { kind: 'unknown' };
  const previous = revision(acknowledgedRevision);
  const current = receipt.current;
  const next = revision(current?.revision);
  if (previous === null || next !== previous + 1n || current.rollback_available !== true ||
      typeof current.installed !== 'boolean' || (
        operation !== 'rollback' && (
          (operation !== 'install' && operation !== 'remove') || current.installed !== (operation === 'install')
        )
      )) return { kind: 'unknown' };

  return { kind: 'confirmed', current: {
    revision: current.revision, installed: current.installed, rollback_available: current.rollback_available,
  } };
}
