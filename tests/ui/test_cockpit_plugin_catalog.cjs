// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist), 'strict TypeScript model output required');
const { readCatalog } = require(path.join(dist, 'plugin-catalog.js'));
// Synthetic pages emitted by the companion Rust plugin_catalog tests. These
// exercise the data contract; no user package inventory is embedded or read.
const pages = require('./fixtures/ferro-store/catalog.json');
const [both, device, feed, neither] = pages;

test('Rust catalogue pages keep missing sources distinct from missing packages', () => {
  for (const { schema, mode, ...page } of pages) {
    assert.deepEqual(readCatalog({ schema, mode, ...page }), page);
  }
  assert.deepEqual(readCatalog(both).items.map(({ abi }) => abi),
    ['match', 'unknown', 'kernel_mismatch', 'match', 'unknown', 'arch_mismatch']);
  assert.ok(readCatalog(device).items.every(({ available }) => available === null));
  assert.ok(readCatalog(feed).items.every(({ installed }) => installed === null));
  assert.equal(readCatalog(neither).inventory, 'unknown');
  assert.equal(readCatalog(neither).feed, 'unknown');
  for (const value of [null, undefined, false, 0, '', {}, [], { ...both, mode: 'write' },
    { ...both, schema: 2 }, { ...both, feed: 'unverified' }, { ...both, inventory: 'unconfirmed' },
    { ...both, feed: 'unknown' }, { ...both, inventory: 'unknown' }]) assert.equal(readCatalog(value), null);
});

test('invalid rows, duplicates and unstable pages do not produce a partial catalogue', () => {
  const item = both.items[0];
  const single = { ...both, total: 1, items: [item] };
  for (const patch of [{ name: 'bad/name' }, { name: 'a'.repeat(97) }, { arch: 'n o' }, { arch: 'a'.repeat(49) },
    { name: '' }, { name: 'x\n' }, { installed: -1 }, { installed: '0'.repeat(97) }, { installed: 'bad' },
    { installed: null, available: null, abi: 'unknown' }, { available: null }, { available: '1 test' },
    { abi: 'yes' }, { kind: 'binary' }]) {
    assert.equal(readCatalog({ ...single, items: [{ ...item, ...patch }] }), null);
  }
  for (const patch of [{ items: 'invalid' }, { items: [null] }, { items: [] }, { total: '1' }, { total: -1 },
    { total: 4097 }, { total: 1.5 }, { total: 33, offset: 1 }, { offset: 32 }, { offset: -32 },
    { total: 2, items: [item, item] }, { total: 2, items: [both.items[1], item] }]) {
    assert.equal(readCatalog({ ...single, ...patch }), null);
  }
  const page = Array.from({ length: 32 }, (_, i) => ({ ...item, name: 'app-' + (i + 100) }));
  assert.equal(readCatalog({ ...both, total: 33, items: page }).items.length, 32);
  assert.equal(readCatalog({ ...single, total: 33, offset: 32 }).items.length, 1);
  assert.deepEqual(readCatalog({ ...single, items: [{ ...item, description: 'not displayed' }] }).items, [item]);
});

test('no store transport, automatic fallback or install controls until the provider is mounted', () => {
  const web = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
  const read = name => fs.readFileSync(path.join(web, name), 'utf8');
  assert.match(read('react-home/ProductPages.tsx'), /section\?\.id === 'store'\) return <PluginMarket page=\{null\}/);
  assert.doesNotMatch(read('react-home/PluginMarket.tsx'), /fetch\(|<form|<input|<button|location\.|\/api\/|dangerouslySetInnerHTML/);
  for (const page of ['react-home.js', 'react-settings.js']) {
    assert.doesNotMatch(read(page), /cgi-bin\/luci\/admin\/store|\/api\/v2\/store|ferro-app-example/);
  }
  assert.doesNotMatch(read('react-home.js'), /未取得已验签目录/);
});

test('fixed mihomo owner result is independent of catalogue compatibility; revision and local presence must match', () => {
  const { verifyPluginChange: verify } = require(path.join(dist, 'plugin-change.js'));
  const ack = '18446744073709551614';
  const current = { revision: '18446744073709551615', installed: true, rollback_available: true };
  const installed = { ok: true, current };
  const removed = { ok: true, current: { ...current, installed: false } };
  assert.deepEqual(verify('install', ack, installed), { kind: 'confirmed', current });
  assert.equal(verify('remove', ack, removed).kind, 'confirmed');
  assert.equal(verify('rollback', ack, removed).kind, 'confirmed');
  for (const operation of ['remove', 'anything']) assert.equal(verify(operation, ack, installed).kind, 'unknown');
  for (const error of ['unavailable', 'conflict', 'verification_failed', 'recovery_required']) {
    assert.equal(verify('install', ack, { ok: false, error }).kind, error);
  }
  for (const revision of [ack, '18446744073709551616', 1, null, '1\n', '01']) {
    assert.equal(verify('install', ack, { ok: true, current: { ...current, revision } }).kind, 'unknown');
  }
  for (const receipt of [null, { ok: 1, current }, { ok: true }, { ok: false, error: 'retry' },
    { ok: true, current: { ...current, rollback_available: false } }, both, feed]) {
    assert.equal(verify('install', ack, receipt).kind, 'unknown');
  }
});
