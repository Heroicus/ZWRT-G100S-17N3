// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist), 'strict TypeScript native read output required');
const { XRAY_ROUTE, FLIGHT_ROUTE, readFerroNative } = require(path.join(dist, 'native-read.js'));
const { newHomeSession, withTransport, receiveHomeFrame, homeView } = require(path.join(dist, 'model.js'));
const { readDiagnostics, readHistory, nextHistoryCursor, flightTransition } = require(path.join(dist, 'diagnostics.js'));

const local = 'https://management.example.invalid';
const active = () => local;
const fixture = (name) => fs.readFileSync(path.join(__dirname, 'fixtures', 'ferro-native-read', 'native-' + name + '.json'));
const ready = fixture('status-ready');
const first = fixture('flight-ready');
const headers = { 'Cache-Control': 'no-store', 'Content-Type': 'application/json', 'X-Ferro-Read': 'frread1' };
const signal = () => new AbortController().signal;

function response(route, body, options = {}) {
  const length = options.length ?? body?.length;
  const header = { ...headers, ...(length === undefined ? {} : { 'Content-Length': String(length) }), ...options.headers };
  for (const key of options.remove ?? []) delete header[key];
  const result = new Response(body, { status: options.status ?? 200, headers: header });
  // Node Response is a constructed fixture. Browser network Response supplies
  // these properties after the same-origin/redirect rules have been applied.
  Object.defineProperties(result, {
    type: { value: options.type ?? 'basic' },
    url: { value: options.url ?? local + route },
    redirected: { value: options.redirected ?? false },
  });
  return result;
}
function check(route, res, origin = active, abort = signal()) {
  return readFerroNative(route, origin, async () => res, abort);
}
function objectBytes(value) { return Buffer.from(JSON.stringify(value)); }

test('real Rust status can render PON and true zero slots after the one trusted GET, but not a WAN probe', async () => {
  let requests = 0;
  const received = await readFerroNative(XRAY_ROUTE, active, async (url, init) => {
    requests++;
    assert.equal(url, XRAY_ROUTE);
    assert.deepEqual({ ...init, signal: undefined }, {
      method: 'GET', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
      cache: 'no-store', referrerPolicy: 'no-referrer', headers: { Accept: 'application/json' }, signal: undefined,
    });
    return response(url, ready);
  }, signal());
  assert.equal(requests, 1);
  assert.equal(received.status, 200);
  const state = receiveHomeFrame(newHomeSession(7, 'ready'), 7, received.data, 1500, 1501);
  const home = homeView(state, 1501);
  assert.equal(home.pon.code, 'ready');
  assert.equal(home.wanLabel, '未知');
  assert.equal(readDiagnostics(received.data, 1500, 1501).zcam.used, 0);
  const unknown = await check(XRAY_ROUTE, response(XRAY_ROUTE, fixture('status-unknown-pon')));
  assert.equal(unknown.status, 200);
  const stopped = receiveHomeFrame(state, 7, unknown.data, 3500, 3501);
  assert.equal(homeView(stopped, 3501).pon.code, 'unknown');
});

test('only exact X-Ray and Flight GET, with at most one canonical safe cursor, reach fetch', async () => {
  const routes = [XRAY_ROUTE, FLIGHT_ROUTE, FLIGHT_ROUTE + '?before_bin=0', FLIGHT_ROUTE + '?before_bin=505'];
  const sent = [];
  for (const route of routes) {
    await readFerroNative(route, active, async (url) => {
      sent.push(url);
      return response(route, null, { status: 401 });
    }, signal());
  }
  assert.deepEqual(sent, routes);
  const never = async () => assert.fail('non-native request attempted network access');
  for (const route of [XRAY_ROUTE + '?now=1', FLIGHT_ROUTE + '/', FLIGHT_ROUTE + '?before_bin=01',
    FLIGHT_ROUTE + '?before_bin=9007199254740992', FLIGHT_ROUTE + '?before_bin=2&other=1',
    FLIGHT_ROUTE + '?before_bin=2#x', FLIGHT_ROUTE + '?before_bin=2\n',
    'https://another.example.invalid' + XRAY_ROUTE, '/api/v2/settings/lan', '/api/v2/health']) {
    assert.notEqual((await readFerroNative(route, active, never, signal())).status, 200, route);
  }
  for (const origin of [() => null, () => 'http://127.0.0.1', () => 'http://management.example.invalid',
    () => 'https://management.example.invalid/path']) {
    assert.notEqual((await readFerroNative(XRAY_ROUTE, origin, never, signal())).status, 200);
  }
});

test('real Rust latest and recorder restart are never glued across incarnations', async () => {
  const latest = await check(FLIGHT_ROUTE, response(FLIGHT_ROUTE, first));
  const restarted = await check(FLIGHT_ROUTE, response(FLIGHT_ROUTE, fixture('flight-restarted')));
  assert.equal(latest.status, 200);
  assert.equal(restarted.status, 200);
  const previous = readHistory(latest.data);
  const current = readHistory(restarted.data);
  assert.equal(previous.startedMs, 5100);
  assert.equal(current.startedMs, 9800);
  assert.equal(flightTransition(previous, current, null), 'recorder-restarted');
  assert.equal(current.rows.find(({ bin }) => bin === 5).captured, false);
  const latestWithout = await check(FLIGHT_ROUTE, response(FLIGHT_ROUTE, fixture('flight-without-recorder')));
  assert.equal(latestWithout.status, 200);
  const unbound = readHistory(latestWithout.data);
  assert.equal(unbound.startedMs, 12000);
  assert.equal(nextHistoryCursor(unbound), null);
  const oldShape = JSON.parse(first);
  delete oldShape.recorder_epoch;
  delete oldShape.started_boottime_ms;
  assert.equal(readHistory(oldShape).startedMs, null, 'the independent legacy projection remains testable');
  assert.notEqual((await check(FLIGHT_ROUTE, response(FLIGHT_ROUTE, objectBytes(oldShape)))).status, 200);
});

test('auth or provenance failures discard even real positive source bytes without carrying old green', async () => {
  const verified = await check(XRAY_ROUTE, response(XRAY_ROUTE, ready));
  const current = receiveHomeFrame(newHomeSession(4, 'ready'), 4, verified.data, 700, 701);
  assert.equal(homeView(current, 701).pon.code, 'ready');
  for (const opts of [
    { remove: ['X-Ferro-Read'] }, { headers: { 'X-Ferro-Read': 'frread2' } },
    { headers: { 'X-Ferro-Read': 'frread1, frread1' } }, { remove: ['Cache-Control'] },
    { headers: { 'Cache-Control': 'public' } }, { headers: { 'Content-Type': 'text/html' } },
    { headers: { 'Content-Encoding': 'gzip' } }, { url: 'https://other.example.invalid' + XRAY_ROUTE },
    { url: local + FLIGHT_ROUTE }, { redirected: true }, { type: 'cors' }, { type: 'default' },
    { status: 401 }, { status: 403 }, { status: 504 },
  ]) {
    const failed = await check(XRAY_ROUTE, response(XRAY_ROUTE, ready, opts));
    assert.notEqual(failed.status, 200, JSON.stringify(opts));
    assert.equal(failed.data, null);
    const cleared = withTransport(current, 4, failed.status === 401 || failed.status === 403 ? 'auth' : 'unavailable');
    assert.equal(homeView(cleared, 702).pon.code, 'unknown');
  }
  for (const status of [401, 403, 503, 504]) {
    const reply = await check(XRAY_ROUTE, response(XRAY_ROUTE, null, { status, remove: ['X-Ferro-Read'] }));
    assert.deepEqual(reply, { status, data: null });
  }
  const legacy = JSON.parse(ready);
  legacy.net = { wans: [{ name: 'wan0', wan_id: 0, enabled: true, link_up: true, state: 'up' }] };
  assert.notEqual((await check(XRAY_ROUTE, response(XRAY_ROUTE, objectBytes(legacy)))).status, 200);
  for (const epoch of [null, '0'.repeat(32), 'a'.repeat(32) + '\n']) {
    legacy.net = {};
    legacy.boot_epoch = epoch;
    assert.notEqual((await check(XRAY_ROUTE, response(XRAY_ROUTE, objectBytes(legacy)))).status, 200);
  }
});

test('bytes are checked before allocating and the exact 4/32 KiB caps allow neither overflow nor truncation', async () => {
  for (const [route, body, maximum] of [[XRAY_ROUTE, ready, 4096], [FLIGHT_ROUTE, first, 32768]]) {
    const exact = Buffer.concat([body, Buffer.alloc(maximum - body.length, ' ')]);
    const large = Buffer.concat([exact, Buffer.from(' ')]);
    assert.equal((await check(route, response(route, exact))).status, 200);
    for (const bad of [
      response(route, large), response(route, large, { length: maximum }),
      response(route, body, { length: body.length + 1 }), response(route, body, { remove: ['Content-Length'] }),
      response(route, body, { length: '0' + String(body.length) }),
      response(route, Buffer.from([255, 254, 253])), response(route, Buffer.from('{broken')),
    ]) assert.notEqual((await check(route, bad)).status, 200);
  }
});

test('late responses after cancellation, pagehide, or address change cannot produce receipts', async () => {
  const old = new AbortController();
  let finish;
  const inFlight = readFerroNative(XRAY_ROUTE, active, () => new Promise((done) => { finish = done; }), old.signal);
  old.abort();
  finish(response(XRAY_ROUTE, ready));
  assert.notEqual((await inFlight).status, 200);

  for (const changed of [null, 'https://other.example.invalid']) {
    let origin = local;
    const pend = readFerroNative(XRAY_ROUTE, () => origin,
      () => new Promise((done) => { finish = done; }), signal());
    origin = changed;
    finish(response(XRAY_ROUTE, ready));
    assert.notEqual((await pend).status, 200);
  }

  const streaming = new AbortController();
  let pulled, consumed = false;
  const pull = new Promise((done) => { pulled = done; });
  const body = new ReadableStream({ pull() { pulled(); }, cancel() { consumed = true; } });
  const pend = check(XRAY_ROUTE, response(XRAY_ROUTE, body, { length: ready.length }), active, streaming.signal);
  await pull;
  streaming.abort();
  assert.notEqual((await pend).status, 200);
  assert.equal(consumed, true);
});

test('the installed modern assets do not load or contain the legacy transport, which remains separate', () => {
  const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
  const read = (file) => fs.readFileSync(path.join(web, file), 'utf8');
  for (const html of ['index.html','observations.html','product.html','settings.html','maintenance.html','upgrade.html']) {
    assert.doesNotMatch(read(html), /\/transport\.js|\/app\.js/);
  }
  for (const js of ['react-home.js','react-diagnostics.js','react-settings.js','react-operations.js']) {
    const module = read(js);
    assert.match(module, /X-Ferro-Read/);
    assert.doesNotMatch(module, /ZWRTCockpitTransport|\/api\/v2\/(?:settings\/lan|stream)|\/transport\.js/);
  }
  assert.match(read('diagnostics.html'), /src="\/transport\.js"/);
  assert.match(read('transport.js'), /ZWRTCockpitTransport/);
});
