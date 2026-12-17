// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
const read = (name) => fs.readFileSync(path.join(web, name), 'utf8');
const origin = 'https://management.example.invalid';
const freshPaths = [
  '/', '/index.html', '/react-home.js', '/react-runtime.js',
  '/react-home.css', '/manifest.json', '/icon.svg', '/sw.js',
];

function makeWorker(fetcher, keys = []) {
  const handlers = new Map();
  const trace = [];
  const old = new Response('stale bytes from a former site');
  vm.runInNewContext(read('sw.js'), {
    Response, URL,
    fetch(req, options) {
      trace.push(['network', req.url, options?.cache, options?.redirect]);
      return fetcher(req, options);
    },
    caches: {
      async keys() { trace.push(['keys']); return keys; },
      async delete(key) { trace.push(['delete', key]); return true; },
      async match(key) { trace.push(['match', key]); return old.clone(); },
      async open(name) {
        trace.push(['open', name]);
        return { async put(key, res) { trace.push(['put', key, res.status]); } };
      },
    },
    self: {
      location: { origin },
      addEventListener(name, cb) { assert.ok(!handlers.has(name)); handlers.set(name, cb); },
      async skipWaiting() { trace.push(['skip-waiting']); },
      clients: { async claim() { trace.push(['claim']); } },
    },
  });
  return {
    trace,
    fetch(target, mode = 'navigate', method = 'GET', requestOrigin = origin) {
      let sent;
      handlers.get('fetch')({
        request: { url: requestOrigin + target, mode, method },
        respondWith(promise) { assert.equal(sent, undefined); sent = promise; },
      });
      return sent;
    },
    lifecycle(name) {
      let done;
      handlers.get(name)({ waitUntil(promise) { assert.equal(done, undefined); done = promise; } });
      return done;
    },
    message(event) { handlers.get('message')(event); },
  };
}

test('the current worker never serves old Home or initial assets after losing the local link', async () => {
  const worker = makeWorker(async () => { throw new TypeError('local device unreachable'); });
  for (const item of freshPaths) {
    const nav = item === '/' || item === '/index.html';
    const res = await worker.fetch(item + '?ignored=1', nav ? 'navigate' : 'same-origin');
    assert.equal(res.type, 'error', item);
    assert.equal(res.status, 0, item);
    assert.deepEqual(worker.trace.at(-1), ['network', origin + item + '?ignored=1',
      'no-store', nav ? undefined : 'error']);
  }
  assert.equal(worker.trace.length, freshPaths.length, 'no CacheStorage read, write, or synthetic asset fetch');
});

test('unknown or unavailable from the installed local carrier is not replaced by a cached homepage', async () => {
  const live = new Response('current local Home', { status: 200 });
  const wrongSite = new Response(null, { status: 503, headers: { 'Cache-Control': 'no-store' } });
  const worker = makeWorker(async (req) => new URL(req.url).pathname === '/' ? live : wrongSite);
  assert.equal(await worker.fetch('/'), live);
  assert.equal(await worker.fetch('/index.html'), wrongSite);
  assert.equal(await worker.fetch('/react-home.js', 'same-origin'), wrongSite);
  assert.deepEqual(worker.trace.map(([call]) => call), ['network','network','network']);
});

test('the standalone login and its distinct executable are network-only', async () => {
  const worker = makeWorker(async () => { throw new TypeError('device unavailable'); });
  for (const path of ['/login', '/login/', '/login.html', '/react-login.js', '/login.css']) {
    const doc = !path.endsWith('.js') && !path.endsWith('.css');
    const res = await worker.fetch(path, doc ? 'navigate' : 'same-origin');
    assert.equal(res.type, 'error');
    assert.deepEqual(worker.trace.at(-1), ['network', origin + path, 'no-store', doc ? undefined : 'error']);
  }
  for (const path of ['/login/child', '/api/v2/ferro-auth/login', '/cgi-bin/luci/admin/store'])
    assert.equal(worker.fetch(path), undefined);
  assert.equal(worker.fetch('/login', 'navigate', 'POST'), undefined);
  assert.equal(worker.trace.length, 5, 'no fallback, storage access or eager request');
});

test('no install prefetch and activation removes only previous Cockpit versions', async () => {
  const keys = ['zwrt-cockpit-react-overview-raw-v9', 'zwrt-cockpit-local-network-v10', 'unrelated-page'];
  const worker = makeWorker(async () => assert.fail('lifecycle must not fetch assets'), keys);
  await worker.lifecycle('install');
  await worker.lifecycle('activate');
  assert.deepEqual(worker.trace, [
    ['skip-waiting'], ['keys'], ['delete','zwrt-cockpit-react-overview-raw-v9'], ['claim'],
  ]);
});

test('optional engineering shell remains on-demand; APIs, Probe, rescue and LuCI are not intercepted', async () => {
  const worker = makeWorker(async () => { throw new Error('fixture offline'); });
  for (const target of ['/probe', '/api/v2/health', '/api/v2/xray', '/api/v2/flight/history',
    '/rpc/snapshot', '/mcp', '/rescue', '/rescue/', '/rescue.html', '/cgi-bin/luci', '/custom']) {
    assert.equal(worker.fetch(target), undefined, target);
  }
  assert.equal(worker.fetch('/react-home.js', 'same-origin', 'POST'), undefined);
  assert.equal(worker.fetch('/react-home.js', 'same-origin', 'GET', 'https://other.example.invalid'), undefined);
  assert.deepEqual(worker.trace, []);
  assert.equal(await (await worker.fetch('/xray')).text(), 'stale bytes from a former site');
  assert.deepEqual(worker.trace, [['network', origin + '/xray', undefined, undefined], ['match', '/diagnostics.html']]);
  assert.equal(await (await worker.fetch('/app.js', 'same-origin')).text(), 'stale bytes from a former site');
  assert.deepEqual(worker.trace.at(-1), ['match', '/app.js']);
});

test('Probe handshake is unchanged and the shipped app requests a fresh worker script', () => {
  const worker = makeWorker(async () => assert.fail('Probe policy reply cannot issue a request'));
  const nonce = 'a'.repeat(32);
  const replies = [];
  const port = { postMessage(result) { replies.push(JSON.parse(JSON.stringify(result))); } };
  const data = { type: 'ferro-probe-policy-v1', endpoint: '/api/v2/health', nonce };
  worker.message({ data, source: { type: 'window', url: origin + '/probe' }, ports: [port] });
  worker.message({ data, source: { type: 'window', url: origin + '/xray' }, ports: [port] });
  assert.deepEqual(replies, [{ ...data, policy: 'same-origin-health-network-passthrough-v1' }]);
  assert.deepEqual(worker.trace, []);
  assert.match(read('react-home.js'), /\.register\(["']\/sw\.js["'],\{updateViaCache:["']none["']\}\)/);
});
