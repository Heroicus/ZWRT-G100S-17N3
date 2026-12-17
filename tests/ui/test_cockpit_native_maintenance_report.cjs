// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist), 'strict TypeScript maintenance output required');
const { readMaintenanceReport, requestReportDownload } = require(path.join(dist, 'maintenance-report.js'));
const epoch = '12'.repeat(16);
const origin = 'https://management.example.invalid';
const xray = origin + '/api/v2/xray';
function asNative(res) {
  return Object.defineProperties(res, { url: { value: xray }, type: { value: 'basic' } });
}
const good = () => ({ schema: 1, writes_allowed: false, boot_epoch: epoch, timestamp_ms: 11000, net: {},
  board_identity: { status: 'detected', compatible: 'zte,g100s-17n3', profile_evidence: 'reference_baseline', serial: 'fixture-device' },
  npu: { hw_conntrack_receipt: [20, 0, 0], zcam_receipt: {
    schema: 1, source: 'npu_offload_summary', stage: 'npu_table', health: 'not_observed',
    support: 'reference_baseline', evidence: 'direct', freshness: 'fresh',
    boot_epoch: epoch, snapshot_boottime_ms: 11000, sample_boottime_ms: 10900, age_ms: 100,
    expires_after_ms: 2000, used: 0, capacity: 1024, hardware_generation: 41,
  } },
  ue: { address: '192.0.2.3', logs: ['private-fixture-log'], credential: 'private-fixture-credential' },
});
const MARKER = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Ferro-Read': 'frread1' };
const response = (value = good(), updates = {}, status = 200) => {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  return asNative(new Response(bytes, { status, headers: { ...MARKER, 'Content-Length': String(bytes.length), ...updates } }));
};
const signal = () => new AbortController().signal;
const check = (res, page = () => origin) => readMaintenanceReport(page, async () => res, signal(), () => 1500);

test('native maintenance reads once on the fixed authenticated path then projects only permitted fields', async () => {
  let requested = 0;
  const got = await readMaintenanceReport(() => origin, async (url, init) => {
    requested++;
    assert.equal(url, '/api/v2/xray');
    assert.equal(init.method, 'GET');
    assert.equal(init.mode, 'same-origin');
    assert.equal(init.credentials, 'same-origin');
    assert.equal(init.cache, 'no-store');
    assert.equal(init.redirect, 'error');
    assert.equal(init.referrerPolicy, 'no-referrer');
    assert.deepEqual(init.headers, { Accept: 'application/json' });
    assert.equal(init.body, undefined);
    return response();
  }, signal(), () => 1500);
  assert.equal(requested, 1);
  assert.deepEqual(got, { kind: 'report', report: {
    schema: 'ferro-diagnostics/v2', report_scope: 'hardware_runtime', redacted: true, writes_allowed: false,
    board_support: 'reference_baseline',
    hardware_connections: { evidence: 'direct', hardware: 0, total: 0, source_age_ms: 20 },
    zcam_table_slots: { evidence: 'direct', used: 0, capacity: 1024, source_age_ms: 100 },
  } });
  const serialized = JSON.stringify(got.report);
  assert.doesNotMatch(serialized, /192\.0\.2\.3|fixture-device|fixture-log|fixture-credential|g100s|boot_epoch|hardware_generation|timestamp_ms/);
});

test('plain or hidden page, denied access, missing provenance, legacy and malformed responses never produce a report', async () => {
  let requests = 0;
  assert.deepEqual(await readMaintenanceReport(() => null, async () => {
    requests++;
    return response();
  }, signal(), () => 1500), { kind: 'unavailable' });
  assert.equal(requests, 0);
  for (const status of [401, 403]) assert.deepEqual(await check(asNative(new Response(null, { status }))), { kind: 'denied' });
  const unmarked = asNative(new Response('{}', { headers: { ...MARKER, 'X-Ferro-Read': 'legacy' } }));
  const redirected = response(); Object.defineProperty(redirected, 'redirected', { value: true });
  for (const invalid of [ unmarked, redirected, new Response(null, { status: 503 }),
    response(undefined, { 'Cache-Control': 'max-age=300' }), response(undefined, { 'Content-Type': 'text/html' }),
    response(undefined, { 'Content-Length': '4097' }), response(undefined, { 'Content-Length': '0200' }),
    response(undefined, { 'Content-Length': '1' }), response(undefined, { 'Content-Length': '4096' }),
    response({ ...good(), writes_allowed: true }), response({ ...good(), schema: 2 }),
    response({ npu: good().npu }), response({ ...good(), boot_epoch: 'f'.repeat(32) }),
  ]) assert.deepEqual(await check(invalid), { kind: 'unavailable' });
});

test('an authenticated missing scanner remains unknown and an entirely unobserved body creates no file', async () => {
  const raw = good(); raw.npu.hw_conntrack_receipt = null;
  const preserved = await check(response(raw));
  assert.equal(preserved.kind, 'report');
  assert.equal(preserved.report.hardware_connections.evidence, 'unknown');
  assert.equal(preserved.report.hardware_connections.total, null);
  assert.equal(preserved.report.zcam_table_slots.used, 0);
  Object.assign(raw.npu.zcam_receipt, { evidence: 'unknown', freshness: 'missing', used: null, capacity: null, hardware_generation: null });
  assert.deepEqual(await check(response(raw)), { kind: 'no-evidence' });
});

test('requesting a browser download writes only the projected JSON and creates no application storage', async () => {
  let blob, clicked = false, removed = false, revoked = false;
  class FixtureURL extends URL {
    static createObjectURL(value) { blob = value; return 'blob:fixture'; }
    static revokeObjectURL(value) { assert.equal(value, 'blob:fixture'); revoked = true; }
  }
  const saved = [globalThis.URL, globalThis.window, globalThis.document];
  const anchor = { click() { clicked = true; }, remove() { removed = true; } };
  try {
    globalThis.URL = FixtureURL;
    globalThis.window = { setTimeout(fn) { fn(); } };
    globalThis.document = {
      body: { append(value) { assert.equal(value, anchor); } },
      createElement(name) { assert.equal(name, 'a'); return anchor; },
    };
    const outcome = await check(response());
    requestReportDownload(outcome.report);
    assert.ok(clicked && removed && revoked);
    assert.equal(anchor.download, 'ferro-diagnostics.json');
    assert.equal(anchor.href, 'blob:fixture');
    assert.deepEqual(JSON.parse(await blob.text()), outcome.report);
  } finally {
    [globalThis.URL, globalThis.window, globalThis.document] = saved;
  }
});

test('packaged production maintenance uses native read while separately owned legacy export remains', () => {
  const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
  const file = (name) => fs.readFileSync(path.join(web, name), 'utf8');
  assert.match(file('maintenance.html'), /src="\/react-operations\.js"/);
  assert.match(file('react-operations.js'), /X-Ferro-Read/);
  assert.doesNotMatch(file('react-operations.js'), /\/api\/v2\/diag\/export|sessionStorage|localStorage|document\.cookie/);
  assert.match(file('transport.js'), /\/api\/v2\/diag\/export/);
  assert.match(file('react-home/Operations.tsx'), /已请求浏览器下载/);
  assert.match(file('react-home/Operations.tsx'), /不能用作恢复备份/);
});
