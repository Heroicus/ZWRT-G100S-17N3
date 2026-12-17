// SPDX-License-Identifier: GPL-2.0-only
export const WAN_MODES = {
  pppoe: 'PPPoE 拨号',
  'dhcp-client': 'DHCP 自动获取',
  'bridge-to-port': '单业务桥接到 LAN 口',
} as const;
export type WanMode = keyof typeof WAN_MODES;

export interface WanDraftRow {
  readonly id: number;
  readonly mode: WanMode;
  readonly name: string;
  readonly vlan: string;
}

export interface WanDraft {
  readonly nextId: number;
  readonly rows: readonly WanDraftRow[];
}

export function emptyWanDraft(): WanDraft {
  return { nextId: 1, rows: [] };
}

export function addWanDraftRow(draft: WanDraft): WanDraft {
  return {
    nextId: draft.nextId + 1,
    rows: [...draft.rows, { id: draft.nextId, mode: 'pppoe', name: '', vlan: '' }],
  };
}

export function editWanDraftRow(draft: WanDraft, id: number, changes: Partial<Omit<WanDraftRow, 'id'>>): WanDraft {
  return { ...draft, rows: draft.rows.map((row) => row.id === id ? { ...row, ...changes, id } : row) };
}

export function removeWanDraftRow(draft: WanDraft, id: number): WanDraft {
  return { ...draft, rows: draft.rows.filter((row) => row.id !== id) };
}

export function validDraftName(name: string): boolean {
  return !/[^\p{L}\p{M}\p{N} _-]/u.test(name);
}

export function validDraftVlan(vlan: string): boolean {
  // A blank field deliberately makes no claim about tagging or upstream support.
  return vlan === '' || (!/[^0-9]/.test(vlan) && Number(vlan) >= 1 && Number(vlan) <= 4094);
}
