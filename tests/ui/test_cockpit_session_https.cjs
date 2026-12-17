// SPDX-License-Identifier: GPL-2.0-only
'use strict';
// Real local TLS/browser, synthetic protocol fixture. No device, real user,
// fetch interception, global certificate trust change, or provider activation.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash, randomBytes, X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const { readFile, mkdtemp, rm } = require('node:fs/promises');
const { createServer } = require('node:https');
const { tmpdir } = require('node:os');
const { isAbsolute, join } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { test } = require('node:test');
const { BrowserPipe } = require('./cockpit_browser_pipe.cjs');

const web = process.env.FERRO_DASHBOARD_WEB;
const chrome = process.env.FERRO_CHROME;
const login = '/api/v2/ferro-auth/login';
const logout = '/api/v2/ferro-auth/logout';
const status = '/api/v2/xray';
const mark = { 'X-Ferro-Session': 'carrier-v1' };
const secret = () => randomBytes(32).toString('hex');

test('packaged login over loopback HTTPS: unmodified Chrome HEAD, POST, read, revoke and expiration', {
  timeout: 30000, skip: !web && !chrome && 'requires a local asset build, Chrome and OpenSSL',
}, async (t) => {
  assert.ok(web && chrome && isAbsolute(web) && isAbsolute(chrome));
  const dir = await mkdtemp(join(tmpdir(), 'ferro-loopback-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const key = join(dir, 'local.key'), cert = join(dir, 'local.crt');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-nodes', '-keyout', key, '-out', cert, '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-days', '1'], { stdio: 'ignore' });
  const certificate = await readFile(cert);
  const pin = createHash('sha256').update(new X509Certificate(certificate).publicKey
    .export({ format: 'der', type: 'spki' })).digest('base64');
  const files = new Map();
  for (const [file, type] of [
    ['login.html', 'text/html'], ['react-login.js', 'text/javascript'], ['react-runtime.js', 'text/javascript'],
    ['react-home.css', 'text/css'], ['login.css', 'text/css'], ['icon.svg', 'image/svg+xml'],
  ]) files.set(file === 'login.html' ? '/login' : '/' + file, [type, await readFile(join(web, file))]);
  const xray = await readFile(join(__dirname, 'fixtures', 'ferro-native-read', 'native-status-ready.json'));
  const password = secret();
  const calls = [];
  let cookie, proof, origin;
  let mode = 'unmounted';
  let invalidRequest = false;
  const server = createServer({ key: await readFile(key), cert: certificate }, async (req, res) => {
    function finish(code, headers = {}, data) {
      const size = data ? { 'Content-Length': Buffer.byteLength(data) } : {};
      res.writeHead(code, { 'Cache-Control': 'no-store', Connection: 'close', ...headers, ...size });
      res.end(data);
    }
    const file = files.get(req.url);
    if (file && req.method === 'GET') return finish(200, { 'Content-Type': file[0] }, file[1]);
    // Do not print request headers, bodies, or URLs on any failure.
    function reject() { invalidRequest = true; finish(400); }
    if (!req.socket.encrypted || 'https://' + req.headers.host !== origin ||
        req.headers['sec-fetch-mode'] !== 'same-origin' || req.headers['sec-fetch-site'] !== 'same-origin' ||
        req.headers.authorization || req.headers.referer || ![login, logout, status].includes(req.url)) return reject();
    calls.push(req.method + ' ' + req.url);
    if (req.method === 'HEAD' && req.url === login) {
      if (req.headers.cookie || req.headers['content-length'] ||
          (req.headers.origin && req.headers.origin !== origin)) return reject();
      return mode === 'unmounted' ? finish(503) : finish(204, mark);
    }
    if (req.method === 'GET' && req.url === status) {
      if (!cookie || req.headers.cookie !== cookie) return reject();
      if (mode === 'expired') return finish(401);
      if (mode === 'forbidden') return finish(403);
      if (mode === 'unavailable') return finish(503);
      const marker = mode === 'unverified' ? {} : { 'X-Ferro-Read': 'frread1' };
      return finish(200, { 'Content-Type': 'application/json', ...marker }, xray);
    }
    if (req.method !== 'POST' || req.headers.origin !== origin || req.headers['transfer-encoding'] ||
        req.headers['content-type'] !== 'application/vnd.ferro.session-v1') return reject();
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    if (req.headers['content-length'] !== String(body.length)) return reject();
    if (req.url === login) {
      if (req.headers.cookie || !body.equals(Buffer.from('fixture\n' + password))) return reject();
      cookie = '__Host-ferro_admin=' + secret();
      proof = secret();
      return finish(200, { ...mark, 'Content-Type': 'application/json',
        'Set-Cookie': cookie + '; Secure; HttpOnly; SameSite=Strict; Path=/' },
      JSON.stringify({ authenticated: true, csrf: proof }));
    }
    if (req.url !== logout || !cookie || req.headers.cookie !== cookie || !body.equals(Buffer.from(proof))) return reject();
    cookie = proof = undefined;
    finish(204, { ...mark, 'Set-Cookie': '__Host-ferro_admin=; Max-Age=0; Secure; HttpOnly; SameSite=Strict; Path=/' });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  origin = 'https://127.0.0.1:' + server.address().port;
  const browser = new BrowserPipe(join(dir, 'profile'), pin);
  try {
    const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await browser.send('Target.attachToTarget', { targetId, flatten: true });
    const send = (method, params) => browser.send(method, params, sessionId);
    async function evaluate(fn, arg) {
      const result = await send('Runtime.evaluate', {
        expression: '(' + fn.toString() + ')(' + (JSON.stringify(arg) ?? '') + ')', returnByValue: true,
      });
      assert.ok(!result.exceptionDetails, 'browser evaluation failed');
      return result.result.value;
    }
    async function until(fn, arg) {
      for (let i = 0; i < 100; ++i) {
        assert.ok(!invalidRequest, 'HTTP contract mismatch');
        if (await evaluate(fn, arg)) return;
        await delay(35);
      }
      assert.fail('browser state missing: ' + (arg ?? 'login'));
    }
    const notice = (text) => document.querySelector('#account [role=status]')?.innerText.includes(text);
    const click = (label) => evaluate((text) => [...document.querySelectorAll('#account button')]
      .find((button) => button.innerText === text).click(), label);
    async function enter(button) {
      mode = 'mounted';
      await click(button);
      await until(() => !!document.querySelector('#account form input[type=password]'));
      await evaluate((value) => {
        const form = document.querySelector('#account form');
        form.querySelector('input').value = 'fixture';
        form.querySelector('input[type=password]').value = value;
        form.requestSubmit();
      }, password);
      await until(notice, '已接受本次登录');
      assert.ok(await evaluate(() => !document.cookie && !localStorage.length && !sessionStorage.length &&
        !document.querySelector('#account input')));
    }
    await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 800, deviceScaleFactor: 1, mobile: true });
    const page = await send('Page.navigate', { url: origin + '/login' });
    assert.equal(page.errorText, undefined);
    await until(() => window.isSecureContext && !!document.querySelector('#account button'));
    assert.deepEqual(calls, []);
    await click('检查登录入口');
    await until(notice, '不会提交口令');
    assert.ok(await evaluate(() => !document.querySelector('#account input')));
    await enter('重新检查登录入口');
    assert.deepEqual(calls, ['HEAD ' + login, 'HEAD ' + login, 'HEAD ' + login, 'POST ' + login]);
    const check = '检查设备状态读取权限';
    for (const [state, expected] of [['ready', '刚才成功读取'], ['unverified', '未能核实'],
      ['unavailable', '未能核实'], ['forbidden', '未授权读取']]) {
      mode = state;
      const before = calls.length;
      await click(check);
      await until(notice, expected);
      assert.deepEqual(calls.slice(before), ['GET ' + status]);
      assert.ok(await evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    await click('注销本次会话');
    await until(notice, '设备已注销');
    assert.deepEqual(calls.slice(-2), ['HEAD ' + login, 'POST ' + logout]);
    await evaluate(() => location.reload());
    await until(() => !!document.querySelector('#account button') && !document.querySelector('#account input'));
    await enter('检查登录入口');
    mode = 'expired';
    await click(check);
    await until(notice, '请重新登录');
    assert.ok(await evaluate(() => !document.querySelector('#account input') &&
      document.querySelector('#account button')?.innerText === '检查登录入口'));
    assert.deepEqual(calls.slice(10), ['HEAD ' + login, 'HEAD ' + login, 'POST ' + login, 'GET ' + status]);
    assert.ok(!invalidRequest);
  } finally {
    await browser.dispose();
    server.closeAllConnections();
    server.close();
  }
});
