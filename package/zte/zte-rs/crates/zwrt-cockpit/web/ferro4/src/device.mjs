// SPDX-License-Identifier: GPL-2.0-only
// UI-only model. Endpoint/auth policy belongs to the actual host adapter.
// No global RPC, speculative calls, fallback, credential store or fixture.
const readMethods = new Set(['dashboard_get','network_get','packages_get','maintenance_get']);
const ops = new Set(['network_preview','network_apply','network_status','network_revert','package_preview','package_apply','package_status']);
const text = (value, max = 80) => typeof value === 'string' && value.length > 0 && value.length <= max &&
  !/[\u0000-\u001f\u007f]/.test(value) ? value : null;
export function record(value) { return value && typeof value === 'object' && !Array.isArray(value) ? value : null; }
export function count(value) { return Number.isSafeInteger(value) && value >= 0 ? value : null; }
export function rev(value) {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) &&
    (value.length < 20 || value <= '18446744073709551615') ? value : null;
}
const unavailable = Object.freeze({ kind:'unavailable' });

// `transport` is an injected host-owned adapter, never taken from DOM,
// URL, storage or unauthenticated HTTP. It owns exact request path,
// provenance, timeout, session, CSRF and server grants. `authorize` gates
// even previews and is checked before and after dispatch.
export async function ask(transport, method, input, signal, parse) {
  const read = readMethods.has(method);
  if (!transport || transport.revoked?.aborted || signal.aborted || (!read && !ops.has(method)) || !transport.authorize(method)) return unavailable;
  try {
    const reply = await transport.invoke(method,input,signal);
    if (signal.aborted || transport.revoked?.aborted || !transport.authorize(method)) return unavailable;
    if (reply.status === 401) return { kind:'unauthenticated' };
    if (reply.status === 403) return { kind:'forbidden' };
    if (reply.status === 409) return { kind:'conflict' };
    if (reply.status !== 200) return unavailable;
    const value = parse(reply.data);
    return value === null ? unavailable : { kind:'ready',value };
  } catch {
    return unavailable;
  }
}

export function dashboard(input) {
  const frame = record(input);
  const data = record(frame?.data);
  if (frame?.schema !== 1 || frame.status !== 'ready' || frame.revision !== '0') return null;
  const uptime = count(data?.uptime_seconds);
  return uptime !== null && uptime <= 9999999999 ? { uptime } : null;
}

export function networkSnapshot(raw) {
  const page = record(raw);
  const revision = rev(page?.revision);
  const data = record(page?.data);
  if (page?.schema !== 1 || !revision) return null;
  if (revision === '0') {
    const wan = record(data?.wan);
    if (!wan || !['ready','unknown'].includes(page.status) ||
        (page.status === 'ready' ? typeof wan.up !== 'boolean' : wan.up !== null) ||
        (wan.protocol !== null && !['pppoe','dhcp','static','none'].includes(wan.protocol))) return null;
    return { revision:null, services:null, wan:{ up:wan.up,protocol:wan.protocol } };
  }
  // Confirmed writes are a separate host contract; the live read-only rpcd
  // method always emits revision 0 and cannot enter this projection.
  if (page.status !== 'ready' || !Array.isArray(data?.services) || data.services.length > 32) return null;
  const seen = new Set();
  const services = [];
  for (const item of data.services) {
    const s = record(item);
    const name = text(s?.name, 32);
    if (!name || seen.has(name) || !['pppoe','dhcp','bridge'].includes(s.mode) ||
        !Number.isInteger(s.vlan) || s.vlan < 1 || s.vlan > 4094) return null;
    seen.add(name);
    services.push({ name, mode:s.mode, vlan:s.vlan,
      stage:['up','down','pending','teardown'].includes(s.stage) ? s.stage : null });
  }
  return { revision, services, wan:null };
}

export function packageSnapshot(raw) {
  const frame = record(raw);
  const page = record(frame?.data);
  if (frame?.schema !== 1 || frame.status !== 'ready' || frame.revision !== '0' || page?.inventory !== 'present' ||
      page.feed !== 'unknown' || !Array.isArray(page.items) || page.items.length > 32 ||
      count(page.offset) === null || count(page.total) === null || !Number.isInteger(page.limit) ||
      page.limit < 1 || page.limit > 32 || page.offset > page.total ||
      page.items.length !== Math.min(page.limit,page.total-page.offset)) return null;
  const seen = new Set();
  const rows = [];
  for (const item of page.items) {
    const row = record(item);
    if (!row || typeof row.name !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,95}$/.test(row.name) ||
        seen.has(row.name) || !text(row.version,96) || !text(row.arch,48) ||
        !['app','package','module','kernel'].includes(row.kind)) return null;
    seen.add(row.name);
    rows.push({ name:row.name, installed:row.version, arch:row.arch, kind:row.kind });
  }
  return { inventory:page.inventory,feed:page.feed,offset:page.offset,limit:page.limit,total:page.total,items:rows };
}

export const METHODS = Object.freeze({
  dashboard:'dashboard_get', network:'network_get', packages:'packages_get', maintenance:'maintenance_get',
});
