// SPDX-License-Identifier: GPL-2.0-only
// Projection only: the native package reader owns provenance and signature
// validation. This parser grants no rights and never combines separate pages.
const ABI = ['match', 'arch_mismatch', 'kernel_mismatch', 'unknown'] as const;
const KIND = ['kernel', 'module', 'app', 'package'] as const;
const VERSION = /^[0-9][a-zA-Z0-9_.+~-]{0,95}$/;

export interface CatalogItem {
  readonly name: string;
  readonly installed: string | null;
  readonly available: string | null;
  readonly arch: string;
  readonly abi: typeof ABI[number];
  readonly kind: typeof KIND[number];
}

export interface CatalogPage {
  readonly inventory: 'present' | 'unknown';
  readonly feed: 'verified' | 'unknown';
  readonly offset: number;
  readonly total: number;
  readonly items: readonly CatalogItem[];
}

function record(input: unknown): Record<string, unknown> | null {
  return input && typeof input === 'object' && !Array.isArray(input) ? input as Record<string, unknown> : null;
}

function version(value: unknown, known: boolean): value is string | null {
  return value === null || (known && typeof value === 'string' && VERSION.test(value));
}

export function readCatalog(input: unknown): CatalogPage | null {
  const page = record(input);
  if (page?.schema !== 1 || page.mode !== 'read_only') return null;
  const { inventory, feed, offset, total, items } = page;
  if ((inventory !== 'present' && inventory !== 'unknown') || (feed !== 'verified' && feed !== 'unknown') ||
      typeof total !== 'number' || !Number.isInteger(total) || total < 0 || total > 4096 ||
      typeof offset !== 'number' || !Number.isInteger(offset) || offset < 0 || offset % 32 ||
      (total ? offset >= total : offset !== 0) ||
      !Array.isArray(items) || items.length !== Math.min(32, total - offset)) return null;
  const rows: CatalogItem[] = [];
  let previous = '';
  for (const value of items) {
    const row = record(value);
    if (!row) return null;
    const { name, installed, available, arch } = row;
    const abi = ABI.find((item) => item === row.abi);
    const kind = KIND.find((item) => item === row.kind);
    if (!abi || !kind || typeof name !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,95}$/.test(name) ||
        name <= previous || typeof arch !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(arch) ||
        !version(installed, inventory === 'present') || !version(available, feed === 'verified') ||
        (installed === null && available === null) || (available === null && abi !== 'unknown')) return null;
    rows.push({ name, installed, available, arch, abi, kind });
    previous = name;
  }
  return { inventory, feed, offset, total, items: rows };
}
