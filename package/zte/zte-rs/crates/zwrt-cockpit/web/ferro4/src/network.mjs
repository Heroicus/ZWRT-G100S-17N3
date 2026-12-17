// SPDX-License-Identifier: GPL-2.0-only
import { record, rev } from './device.mjs';
const ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const SERVICE = /^fw_[a-z0-9_]{1,24}$/;
const STATES = ['pending','applying','awaiting_confirmation','revoked','restored','committed','unknown'];
export const WAN = { pppoe:'PPPoE 拨号', dhcp:'DHCP 自动获取', bridge:'桥接到专用网口' };

export function servicePlan(rows) {
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > 8) return null;
  const result = [], names = new Set(), tables = new Set(), creds = new Set();
  for (const row of rows) {
    if (!row || !SERVICE.test(row.name) || !Object.hasOwn(WAN,row.mode) || !/^[0-9]{1,4}$/.test(row.vlan) ||
        +row.vlan < 1 || +row.vlan > 4094 || names.has(row.name)) return null;
    names.add(row.name);
    const service = { name:row.name, mode:row.mode, vlan:+row.vlan };
    if (row.mode === 'bridge') {
      if (!ID.test(row.port)) return null;
      service.port = row.port;
    } else {
      if (!/^[0-9]{1,10}$/.test(row.routeTable) || +row.routeTable <= 0 ||
          +row.routeTable > 4294967295 || tables.has(+row.routeTable)) return null;
      tables.add(+row.routeTable);
      service.route_table = +row.routeTable;
      if (row.mode === 'pppoe') {
        if (!ID.test(row.credential) || creds.has(row.credential)) return null;
        service.credential_id = row.credential;
        creds.add(row.credential);
        if (row.share) {
          if (!ID.test(row.share)) return null;
          service.share_group = row.share;
        }
      }
    }
    result.push(service);
  }
  return result;
}
export function preview(raw, revision) {
  const plan = record(raw);
  if (typeof plan?.plan_id !== 'string' || !ID.test(plan.plan_id) || plan.expected_revision !== revision ||
      !Array.isArray(plan.changes) || plan.changes.length === 0 || plan.changes.length > 16 ||
      !plan.changes.every((line) => typeof line === 'string' && line.length > 0 && line.length <= 140 &&
        !/[\u0000-\u001f\u007f]/.test(line))) return null;
  return { id:plan.plan_id, revision, changes:plan.changes };
}
export function transaction(raw, expectedId) {
  const t = record(raw);
  if (typeof t?.transaction_id !== 'string' || !ID.test(t.transaction_id) ||
      (expectedId !== undefined && t.transaction_id !== expectedId) || !STATES.includes(t.state)) return null;
  const revision = rev(t.revision);
  if ((t.state === 'committed' || t.state === 'restored') && revision === null) return null;
  return { id:t.transaction_id,state:t.state,revision };
}
export function terminal(ticket, expected, readback, requested) {
  if (!ticket || !readback || ticket.revision !== readback.revision || !rev(expected)) return null;
  if (ticket.state === 'restored') return readback.revision === expected ? 'restored' : null;
  if (ticket.state !== 'committed' || !rev(readback.revision) || BigInt(readback.revision) <= BigInt(expected)) return null;
  return requested.every((change) => readback.services.some((s) =>
    s.name === change.name && s.mode === change.mode && s.vlan === change.vlan)) ? 'committed' : null;
}
