// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
const read = (name) => fs.readFileSync(path.join(web, name), 'utf8');

test('packaged upgrade renders an information page and cannot touch transport or files', async () => {
  const upgrade = read('upgrade.html');
  assert.match(upgrade, /id="firmware"[\s\S]+不接收固件文件[\s\S]+href="\/rescue"/u);
  assert.doesNotMatch(upgrade, /<form|<input|\/transport\.js|\/api\//);
  const unneeded = () => assert.fail('upgrade accessed transport, browser storage, or a file');
  const root = {};
  const document = { readyState: 'complete', getElementById: name => name === 'react-upgrade-root' ? root : null };
  const window = { isSecureContext: true, top: null, fetch: unneeded };
  window.top = window;
  Object.defineProperty(window, 'ZWRTCockpitTransport', { get: unneeded });
  Object.defineProperty(document, 'cookie', { get: unneeded });
  const context = vm.createContext({
    window, document, location: { pathname: '/upgrade', protocol: 'https:', hash: '#firmware' },
    navigator: {}, console, fetch: unneeded, File: unneeded, FormData: unneeded,
  });
  const visited = [];
  const fragment = Symbol('fragment');
  const jsx = (type, props) => ({ type, props });
  const walk = (value) => {
    if (Array.isArray(value)) return value.forEach(walk);
    if (!value || typeof value !== 'object') return;
    if (value.type === fragment) return walk(value.props.children);
    if (typeof value.type === 'function') return walk(value.type(value.props || {}));
    visited.push(value);
    walk(value.props.children);
  };
  const exports = {
    jsx, jsxs: jsx, Fragment: fragment,
    createRoot: (mount) => {
      assert.equal(mount, root);
      return { render: walk };
    },
    useEffect: unneeded, useRef: unneeded,
    // ProductNavigation initializes its section expansion map even when
    // this read-only bookmark renders a flat menu without toggles.
    useState: (initial) => {
      assert.ok(initial && typeof initial === 'object' && !Array.isArray(initial));
      assert.deepEqual(Reflect.ownKeys(initial), []);
      return [Object.freeze(initial), unneeded];
    },
  };
  const runtime = new vm.SyntheticModule(Object.keys(exports), function () {
    for (const [key, value] of Object.entries(exports)) this.setExport(key, value);
  }, { context });
  const bundle = read('react-operations.js');
  assert.doesNotMatch(bundle, /\/api\/v2\/sysupgrade|application\/octet-stream|firmware-file|ZWRTCockpitTransport/);
  const entry = new vm.SourceTextModule(bundle, { context });
  await entry.link((specifier) => {
    assert.equal(specifier, '/react-runtime.js');
    return runtime;
  });
  await entry.evaluate();
  assert.ok(visited.some(({ type, props }) => type === 'h1' && props.children === '固件升级'));
  assert.ok(visited.some(({ type, props }) => type === 'p' && typeof props.children === 'string' &&
    props.children.includes('不接收固件文件')));
  assert.ok(visited.some(({ type, props }) => type === 'a' && props.href === '/rescue'));
  assert.ok(visited.some(({ type, props }) => type === 'a' && props.href === '/system#firmware'));
  assert.ok(visited.every(({ type }) => !['form', 'input', 'button'].includes(type)));
});

test('bookmarks move to standalone React entries; rescue needs no JS or API', () => {
  assert.match(read('index.html'), /src="\/react-home\.js"/);
  assert.match(read('settings.html'), /src="\/react-settings\.js"/);
  assert.match(read('observations.html'), /src="\/react-diagnostics\.js"/);
  for (const metadata of ['maintenance.html', 'upgrade.html']) {
    assert.match(read(metadata), /src="\/react-operations\.js"/);
    assert.doesNotMatch(read(metadata), /(?:src="\/app\.js"|<input)/);
  }
  assert.match(read('diagnostics.html'), /id="card-sysupgrade"[\s\S]+href="\/upgrade#firmware"/);
  assert.match(read('react-settings.js'), /\/upgrade#firmware/);
  assert.doesNotMatch(read('app.js'), /\/api\/v2\/sysupgrade\/inspect/);
  assert.doesNotMatch(read('rescue.html'), /<script|name="password"|\/api\/v2/);
  assert.match(read('rescue.html'), /href="\/cgi-bin\/luci"/);
  const worker = read('sw.js');
  assert.match(worker, /zwrt-cockpit-local-network-v10/); // retire former Home caches when this worker activates
  // The maintained static carrier is identity-only and has no install prefetch.
  assert.match(worker, /addEventListener\('install', \(event\) => \{\s*event\.waitUntil\(self\.skipWaiting\(\)\);\s*\}\);/);
  assert.doesNotMatch(worker, /\.addAll\(/);
});

test('compiled entry modules link their named imports to one actual production React runtime', async () => {
  assert.equal(typeof vm.SourceTextModule, 'function', 'run Node with --experimental-vm-modules');
  const context = vm.createContext({
    window: {}, location: { pathname:'/', hash:'' }, document: { readyState: 'complete', getElementById: () => null },
    console,
  });
  const runtimeBytes = read('react-runtime.js');
  assert.match(runtimeBytes, /Permission is hereby granted/i);
  assert.doesNotMatch(runtimeBytes, /react\/jsx-dev-runtime/);
  const runtime = new vm.SourceTextModule(runtimeBytes, { context, identifier: 'react-runtime.js' });
  await runtime.link(() => assert.fail('runtime must not load any external modules'));
  for (const file of ['react-home.js', 'react-settings.js', 'react-diagnostics.js', 'react-operations.js', 'react-login.js']) {
    const entry = new vm.SourceTextModule(read(file), { context, identifier: file });
    assert.notEqual(entry.dependencySpecifiers.length, 0);
    assert.ok(entry.dependencySpecifiers.every((specifier) => specifier === '/react-runtime.js'));
    await entry.link((name) => {
      assert.equal(name, '/react-runtime.js');
      return runtime;
    });
    await entry.evaluate();
  }
});
