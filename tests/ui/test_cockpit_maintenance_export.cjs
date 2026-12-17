// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { gunzipSync } = require('node:zlib');

const crate = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit');
const delivered = gunzipSync(fs.readFileSync(path.join(crate, 'assets', 'transport.js.gz')));
assert.deepEqual(delivered, fs.readFileSync(path.join(crate, 'web', 'transport.js')));

test('export requires an actual server summary, saves only whitelisted fields, and never fabricates a fallback', async () => {
  let reply;
  let blob;
  const requests = [];
  const fileRequests = [];
  const browser = {
    location: { origin: 'https://fixture.invalid' },
    sessionStorage: { getItem: () => null },
  };
  class TestURL extends URL {
    static createObjectURL(data) { blob = data; return 'blob:fixture'; }
    static revokeObjectURL() {}
  }
  vm.runInNewContext(delivered.toString('utf8'), {
    window: browser, Headers, AbortController, URL: TestURL, Blob, setTimeout: () => 1, clearTimeout() {},
    fetch: async (url, options) => {
      requests.push({ path: url.pathname, method: options.method, cache: options.cache });
      return { ok: reply.status === 200, status: reply.status, text: async () => JSON.stringify(reply.data) };
    },
    document: { createElement: () => ({ click() { fileRequests.push(this.download); } }) },
  });
  const route = browser.ZWRTCockpitTransport;
  reply = { status: 401, data: {} };
  assert.equal(await route.downloadDiagnostics(), 'denied');
  reply = { status: 200, data: { redacted: true, telemetry: {} } };
  assert.equal(await route.downloadDiagnostics(), 'unavailable');
  assert.deepEqual(fileRequests, []);
  reply = {
    status: 200,
    data: {
      schema: 'ferro-diagnostics/v1', report_scope: 'hardware_runtime', redacted: true, writes_allowed: false,
      generated_epoch: 1, xray_samples: 0,
      board: { status: 'missing', compatible: null, profile_evidence: null },
      hardware_connections: { hardware: 0, total: 0, evidence: 'direct' },
      raw_config: 'private-test-value',
      station_addresses: ['192.0.2.3'],
    },
  };
  assert.equal(await route.downloadDiagnostics(), 'requested');
  assert.deepEqual(fileRequests, ['ferro-diagnostics.json']);
  const artifact = JSON.parse(await blob.text());
  assert.equal(artifact.hardware_connections.hardware, 0);
  assert.equal(artifact.hardware_connections.total, 0);
  assert.equal(artifact.board.compatible, null);
  assert.equal(Object.hasOwn(artifact, 'raw_config'), false);
  assert.equal(Object.hasOwn(artifact, 'station_addresses'), false);
  assert.ok(requests.every(({ path, method, cache }) =>
    path === '/api/v2/diag/export' && method === 'GET' && cache === 'no-store'));
});
