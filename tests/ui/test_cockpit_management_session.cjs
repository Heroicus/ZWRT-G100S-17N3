// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist), 'strict TypeScript model output required');
const { managementSession } = require(path.join(dist, 'management-session.js'));
const LOGIN = '/api/v2/ferro-auth/login';
const LOGOUT = '/api/v2/ferro-auth/logout';
const ORIGIN = 'https://device.test';
const trusted = () => ORIGIN;
const MARKER = { 'Cache-Control': 'no-store', 'X-Ferro-Session': 'carrier-v1' };
const FIXTURE_PROOF = '19'.repeat(32);
const open = () => new Response(null, { status: 204, headers: MARKER });
const denied = (status) => new Response(null, { status, headers: { 'Cache-Control': 'no-store' } });
const issue = (receipt = JSON.stringify({ authenticated: true, csrf: FIXTURE_PROOF }), headers = {}) =>
  new Response(receipt, { status: 200, headers: {
    ...MARKER, 'Content-Type': 'application/json', 'Content-Length': String(receipt.length), ...headers,
  } });
const signal = () => new AbortController().signal;

function requestFixture(...outcomes) {
  const observed = [];
  return {
    observed,
    fetch: async (url, init) => {
      observed.push({ url, ...init, body: init.body && Buffer.from(init.body) });
      assert.ok(outcomes.length, 'no fallback or speculative retry');
      const next = outcomes.shift();
      if (next instanceof Error) throw next;
      // Constructed Response fixtures have neither a URL nor a network type.
      if (!Object.hasOwn(next, 'url')) Object.defineProperty(next, 'url', { value: ORIGIN + url });
      if (!Object.hasOwn(next, 'type')) Object.defineProperty(next, 'type', { value: 'basic' });
      return next;
    },
  };
}

test('session posts only exact native bytes after fresh, credential-free carrier evidence', async () => {
  const fixture = requestFixture(open(), issue(), open(), open());
  const client = managementSession(trusted, fixture.fetch);
  const testPassword = '\ufeff中 a\nb ';
  assert.deepEqual(await client.login('root', testPassword, signal()), { kind: 'issued', csrf: FIXTURE_PROOF });
  assert.equal(await client.logout(FIXTURE_PROOF, signal()), 'revoked');
  assert.deepEqual(fixture.observed.map((r) => [r.method, r.url]), [
    ['HEAD', LOGIN], ['POST', LOGIN], ['HEAD', LOGIN], ['POST', LOGOUT],
  ]);
  for (const req of fixture.observed) {
    assert.equal(req.mode, 'same-origin');
    assert.equal(req.redirect, 'error');
    assert.equal(req.referrerPolicy, 'no-referrer');
    assert.equal(req.cache, 'no-store');
    if (req.method === 'HEAD') {
      assert.equal(req.credentials, 'omit');
      assert.equal(req.headers, undefined);
      assert.equal(req.body, undefined);
    } else {
      assert.equal(req.credentials, 'same-origin');
      assert.deepEqual(req.headers, { 'Content-Type': 'application/vnd.ferro.session-v1', Accept: 'application/json' });
    }
  }
  assert.deepEqual(fixture.observed[1].body, Buffer.from('root\n' + testPassword, 'utf8'));
  assert.deepEqual(fixture.observed[3].body, Buffer.from(FIXTURE_PROOF, 'ascii'));
});

test('plain, unmounted, generic or cached responses never receive credentials', async () => {
  const unsafe = requestFixture();
  const blocked = managementSession(() => null, unsafe.fetch);
  assert.equal(await blocked.available(signal()), false);
  assert.equal((await blocked.login('root', 'fixture', signal())).kind, 'closed');
  assert.deepEqual(unsafe.observed, []);
  for (const response of [denied(503), denied(404), denied(401), denied(204),
    new Response(null, { status: 204, headers: { 'X-Ferro-Session': 'carrier-v1' } }),
    new Response(null, { status: 204, headers: { ...MARKER, 'Cache-Control': 'public' } }),
  ]) {
    const fixture = requestFixture(response);
    const client = managementSession(trusted, fixture.fetch);
    assert.equal((await client.login('root', 'fixture', signal())).kind, 'closed');
    assert.deepEqual(fixture.observed.map((request) => request.method), ['HEAD']);
  }
});

test('invalid form values never start a native request', async () => {
  const fixture = requestFixture();
  const client = managementSession(trusted, fixture.fetch);
  for (const [user, password] of [['root\n','pw'], [' root','pw'], ['root','a\0b'], ['root','\ud800'],
    ['root','重'.repeat(342)], ['', 'pw'], ['root', '']]) {
    assert.deepEqual(await client.login(user, password, signal()), { kind: 'invalid' });
  }
  assert.equal(await client.logout(null, signal()), 'invalid');
  assert.equal(await client.logout('0'.repeat(64), signal()), 'invalid');
  assert.equal(await client.logout(FIXTURE_PROOF.toUpperCase().replace('9', 'A'), signal()), 'invalid');
  assert.deepEqual(fixture.observed, []);
});

test('rejects retained login claims and only treats a matched no-store response as success', async () => {
  for (const [reply, expected] of [[denied(401), 'denied'], [denied(403), 'forbidden'],
    [denied(429), 'rate-limited'], [denied(503), 'closed'], [denied(504), 'unknown'],
    [issue(undefined, { 'Cache-Control': 'max-age=600' }), 'unknown'],
    [issue(undefined, { 'X-Ferro-Session': 'legacy' }), 'unknown'],
    [issue(JSON.stringify({ authenticated: true, csrf: '\ufeff' + FIXTURE_PROOF })), 'unknown'],
    [issue(JSON.stringify({ authenticated: true, csrf: FIXTURE_PROOF, unexpected: true })), 'unknown'],
    [issue(undefined, { 'Content-Length': '8000' }), 'unknown'],
    [issue(JSON.stringify({ authenticated: true, csrf: '0'.repeat(64) })), 'unknown'],
    [issue(undefined, { 'Content-Encoding': 'identity' }), 'unknown'],
    [Object.defineProperty(issue(), 'url', {value: ORIGIN + LOGOUT}), 'unknown'],
    [Object.assign(new Error('fixture response lost')), 'unknown'],
  ]) {
    const fixture = requestFixture(open(), reply);
    const client = managementSession(trusted, fixture.fetch);
    assert.deepEqual(await client.login('root', 'fixture', signal()), { kind: expected });
    assert.equal(fixture.observed.length, 2);
  }
  const fixture = requestFixture(open(), denied(204), open(), denied(401));
  const client = managementSession(trusted, fixture.fetch);
  assert.equal(await client.logout(FIXTURE_PROOF, signal()), 'unknown');
  assert.equal(await client.logout(FIXTURE_PROOF, signal()), 'denied');
});

test('a page leaving during the credential-free check never continues to POST', async () => {
  const abort = new AbortController();
  let calls = 0;
  const client = managementSession(trusted, async () => {
    calls++;
    abort.abort();
    return open();
  });
  assert.deepEqual(await client.login('root', 'fixture', abort.signal), { kind: 'closed' });
  assert.equal(calls, 1);
});

test('served React bundle owns native login; legacy bearer compatibility stays elsewhere', () => {
  const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
  const read = (name) => fs.readFileSync(path.join(web, name), 'utf8');
  assert.match(read('product.html'), /src="\/react-settings\.js"/);
  const bundle = read('react-settings.js');
  assert.match(bundle, /\/api\/v2\/ferro-auth\/login/);
  assert.match(bundle, /\/api\/v2\/ferro-auth\/logout/);
  assert.doesNotMatch(bundle, /\/api\/v2\/auth\/login|sessionStorage|localStorage|setBearer|document\.cookie/);
  assert.match(read('react-home/Account.tsx'), /addEventListener\('pagehide', leave\)/);
  assert.match(read('react-home/Account.tsx'), /csrf\.current = null/);
  assert.match(read('app.js'), /getBearer\(\)/);
  assert.doesNotMatch(read('react-home.js'), /\/api\/v2\/ferro-auth/);
});

// Some browsers return a stream already at EOF on a genuine 204/HEAD.
// These unit fixtures also exercise rejected streams impossible to serve
// as legal 204 responses. The separate HTTPS test uses unmodified fetch.
function emptyReply(body) {
  return Object.defineProperty(open(), 'body', { value: body });
}
const eof = () => emptyReply(new ReadableStream({ start(c) { c.close(); } }));

test('accepts actual EOF; rejects unexpected bodies, failed streams and mismatched transport', async () => {
  const valid = requestFixture(eof(), issue(), eof(), eof());
  const good = managementSession(trusted, valid.fetch);
  assert.equal((await good.login('root', 'fixture', signal())).kind, 'issued');
  assert.equal(await good.logout(FIXTURE_PROOF, signal()), 'revoked');
  for (const bad of [
    () => emptyReply(new ReadableStream({ start(c) { c.enqueue(Uint8Array.of(1)); c.close(); } })),
    () => emptyReply(new ReadableStream({ start(c) { c.enqueue(new Uint8Array()); c.close(); } })),
    () => emptyReply(new ReadableStream({ start(c) { c.error(new Error('truncated')); } })),
    () => new Response(null, { status: 204, headers: { ...MARKER, 'Content-Length': '1' } }),
    () => Object.defineProperty(open(), 'type', { value: 'cors' }),
    () => Object.defineProperty(open(), 'redirected', { value: true }),
    () => Object.defineProperty(open(), 'url', { value: ORIGIN + LOGIN + '/' }),
    () => Object.defineProperty(open(), 'url', { value: 'https://other.test' + LOGIN }),
  ]) {
    const fixture = requestFixture(bad(), open(), bad());
    const client = managementSession(trusted, fixture.fetch);
    assert.equal((await client.login('root', 'fixture', signal())).kind, 'closed');
    assert.equal(fixture.observed.length, 1);
    assert.equal(await client.logout(FIXTURE_PROOF, signal()), 'unknown');
    assert.equal(fixture.observed.length, 3);
  }
  for (const origin of [null, 'http://device.test', ORIGIN + '/', 'invalid']) {
    const fixture = requestFixture();
    assert.equal(await managementSession(() => origin, fixture.fetch).available(signal()), false);
    assert.equal(fixture.observed.length, 0);
  }
});

test('stalled 204 is cancelled on deadline or parent abort, never continued or retried', { timeout: 5000 }, async () => {
  for (const expire of [false, true]) {
    let cancelled = false;
    const abort = new AbortController();
    const pending = new ReadableStream({ cancel() { cancelled = true; } });
    const fixture = requestFixture(emptyReply(pending), eof());
    const client = managementSession(trusted, fixture.fetch);
    const check = client.login('root', 'fixture', abort.signal);
    if (!expire) setImmediate(() => abort.abort());
    assert.equal((await check).kind, 'closed');
    assert.ok(cancelled);
    assert.equal(fixture.observed.length, 1);
    assert.equal(await client.available(signal()), true);
  }
});

test('pending POST body cannot report success after cancellation; credentials are cleared', async () => {
  const abort = new AbortController();
  let cancelled = false, submitted;
  const stream = new ReadableStream({ cancel() { cancelled = true; } });
  const fixture = requestFixture(eof(), Object.defineProperty(issue(), 'body', { value: stream }));
  const client = managementSession(trusted, (url, init) => {
    if (init.body) {
      submitted = init.body;
      setImmediate(() => abort.abort());
    }
    return fixture.fetch(url, init);
  });
  assert.equal((await client.login('root', 'fixture', abort.signal)).kind, 'unknown');
  assert.ok(cancelled);
  assert.ok(submitted.every((b) => b === 0));
  assert.equal(fixture.observed.length, 2);
});
