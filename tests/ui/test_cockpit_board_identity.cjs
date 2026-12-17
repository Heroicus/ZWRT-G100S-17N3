// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { gunzipSync } = require('node:zlib');

const crate = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit');
const delivered = (file) => {
  const bytes = gunzipSync(fs.readFileSync(path.join(crate, 'assets', file + '.gz')));
  assert.deepEqual(bytes, fs.readFileSync(path.join(crate, 'web', file)), file + ' gzip drift');
  return bytes.toString('utf8');
};
const js = delivered('app.js');
const html = delivered('diagnostics.html');
const css = delivered('app.css');
delivered('sw.js');
assert.match(html, /<span id="hud-board"[^>]*>未知<\/span>/);
assert.doesNotMatch(html, /<select id="hud-board"\b/);
assert.match(html, /id="legacy-panels" hidden/);
assert.match(css, /#legacy-panels\[hidden\] *\{ *display: none/);
assert.match(js, /legacy-panels'\)\.hidden = !state\.live/);
assert.match(html, /href="\/upgrade#firmware"/);
assert.doesNotMatch(html, /id="btn-sysup-flash"/);
assert.doesNotMatch(js, /loadOfflineDemoData|Math\.random|token=\$\{|method: 'POST'|startTxBanner/);

const nodes = new Map();
const timers = new Map();
let now = 0, serial = 0;
const dom = (id) => {
  if (!nodes.has(id)) nodes.set(id, { dataset: {}, value: '', checked: false, disabled: true });
  return nodes.get(id);
};
const requests = [];
const eventSources = [];
let xray;
const sandbox = {
  location: { protocol:'https:', hostname:'gateway.test' },
  window: { ZWRTCockpitTransport: {
    getBearer: () => '',
    async fetchJson(path, opts, token) {
      requests.push({ path, method: opts?.method || 'GET', token });
      return path === '/api/v2/xray' ? xray : { ok:false, status:404, data:null };
    }
  } },
  document: { readyState:'loading', addEventListener(){}, getElementById:dom, querySelectorAll: () => [] },
  performance: { now: () => now },
  setTimeout(fn, delay) { const id = ++serial; timers.set(id, [now + delay, fn]); return id; },
  clearTimeout(id) { timers.delete(id); },
  EventSource: class {
    constructor(url) { this.url = url; this.handlers = {}; eventSources.push(this); }
    close() { this.closed = true; }
    addEventListener(type, handler) { this.handlers[type] = handler; }
    xray(frame) { this.handlers.xray({ type:'xray', data:JSON.stringify(frame) }); }
  },
};
const driver = [
  '  toast = () => {};',
  '  renderAllSubsystems = renderLiveTelemetry = renderBoardIdentity;',
  '  globalThis.test = { connectBackend, applyTelemetryPayload, apiFetch, state };',
  '})();',
].join('\n');
assert.match(js, /\n\}\)\(\);\s*$/);
vm.runInNewContext(js.replace(/\n\}\)\(\);\s*$/, '\n' + driver), sandbox);
const {connectBackend, applyTelemetryPayload, apiFetch, state} = sandbox.test;

const payload = (timestamp_ms, compatible, profile_evidence, status = 'detected') => ({
  timestamp_ms, board: 'legacy-wrong-name', board_identity: {compatible, profile_evidence, status}
});
function respond(frame) { xray = { ok: true, status:200, data:frame }; }
function advance(ms) {
  now = ms;
  for (const [id,[deadline,fn]] of [...timers]) if (now >= deadline) {timers.delete(id); fn();}
}

async function main() {
  respond(payload(1, 'zte,g100s-17n3', 'reference_baseline'));
  assert.equal(await connectBackend(), true);
  assert.equal(dom('hud-board').textContent, 'G100SP-17N3-512M');
  const stream = eventSources.at(-1);
  assert.equal(stream.url, '/api/v2/stream');

  applyTelemetryPayload({memory: {}}, false);
  assert.equal(dom('hud-board').textContent, 'G100SP-17N3-512M');
  stream.xray(payload(2, 'zte,g100p-17n3-256m', 'ported'));
  assert.match(dom('hud-board').textContent, /17N3-256M.*移植/);
  stream.xray(payload(3, 'zte,g100p-17n6', 'experimental'));
  assert.match(dom('hud-board').textContent, /17N6-512M.*未实机验收/);

  for (const invalid of [
    payload(4, 'zte,g100p-17n3-256m-near', 'ported'),
    payload(5, 'zte,g100p-17n6', 'reference_baseline'),
    payload(6, 'zte,g100s-17n3', 'reference_baseline', 'conflicting'),
    payload(7, 'zte,g100s-17n3', null),
    { ...payload(8, 'zte,f7715tv3', null, 'outside_release'), board: 'zte,f7715tv3' },
    { timestamp_ms:9, board: 'zte,g100s-17n3', system: {board:'zte,g100s-17n3'} },
  ]) {
    stream.xray(invalid);
    assert.equal(dom('hud-board').textContent, '未知');
    assert.equal(state.live, false);
  }

  stream.xray(payload(10, 'zte,g100s-17n3', 'reference_baseline'));
  assert.equal(state.live, true);
  advance(2999);
  stream.xray(payload(10, 'zte,g100s-17n3', 'reference_baseline'));
  advance(3000);
  assert.equal(state.live, false, 'same timestamp did not renew the snapshot');
  stream.xray(payload(10, 'zte,g100s-17n3', 'reference_baseline'));
  assert.equal(dom('hud-board').textContent, '未知');

  state.token = 'synthetic-read-fixture';
  respond(payload(11, 'zte,g100p-17n6', 'experimental'));
  assert.equal(await connectBackend(), true);
  assert.equal(stream.closed, true);
  assert.equal(eventSources.length, 1, 'Bearer must not become an SSE URL or start an unauthenticated stream');
  assert.equal(requests.filter(row => row.path === '/api/v2/xray').at(-1).token, 'synthetic-read-fixture');
  stream.xray(payload(12, 'zte,g100s-17n3', 'reference_baseline'));
  assert.match(dom('hud-board').textContent, /17N6-512M/);

  const before = requests.length;
  assert.equal((await apiFetch('/api/v2/config/commit', {method:'POST'})).status, 403);
  assert.equal((await apiFetch('/api/v2/config')).status, 403);
  assert.equal((await apiFetch('/api/v2/mcp', {method:'POST'})).status, 403);
  assert.equal(requests.length, before, 'the legacy routing layer must deny before issuing a request');
  assert.ok(requests.every(({method}) => method === 'GET'));

  for (const status of [401,403,0]) {
    xray = { ok:false, status, data:null };
    assert.equal(await connectBackend(), false);
    assert.equal(state.live, false);
    assert.equal(state.mode, status ? 'auth' : 'unavailable');
    assert.equal(dom('hud-board').textContent, '未知');
  }
  console.log('cockpit: packaged board identity, strict legacy read-only, disconnect and cookie-only SSE passed');
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
