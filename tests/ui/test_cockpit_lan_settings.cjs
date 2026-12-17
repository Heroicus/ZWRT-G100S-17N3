// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist));
const { readLanHead, readLanProjection, loadConfirmedLan, verifyLanCompletion } = require(path.join(dist, 'lan-settings.js'));

const generation = '18446744073709551615';
const contract = { schema: 'ferro-lan-settings/v1', writes_allowed: false, kernel_state_attested: false };
const head = { ...contract, status: 'head', head: generation };
const projection = {
  ...contract, status: 'confirmed_projection', head: generation, address: '192.0.2.1', prefix: 24,
};

test('exact u64 head remains an opaque string and controls the next receipt', () => {
  assert.equal(readLanHead(head), generation);
  assert.equal(readLanHead({ ...head, head: '18446744073709551616' }), null);
  assert.equal(readLanHead({ ...head, head: 49 }), null);
  assert.equal(readLanHead({ ...head, head: '0' }), null);
  assert.deepEqual(readLanProjection(projection, generation), {
    head: generation, address: '192.0.2.1', prefix: 24,
  });
  assert.equal(readLanProjection(projection, '5'), null);
});

test('typed LAN settings have no writable/kernel authority or mixed identity fallback', () => {
  for (const invalid of [
    { ...projection, kernel_state_attested: true },
    { ...projection, writes_allowed: true },
    { ...projection, prefix: '24' },
    { ...projection, prefix: 33 },
    { ...projection, address: '192.168.000.1' },
    { ...projection, address: '1.0.256.1' },
    { status: 'authority_unavailable', raw: { address: '192.0.2.1' } },
  ]) assert.equal(readLanProjection(invalid, generation), null);
});

test('packaged LAN bookmark stays Unknown without a native LAN route and cannot dispatch legacy configuration', () => {
  const root = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
  const body = fs.readFileSync(path.join(root, 'settings.html'), 'utf8');
  const component = fs.readFileSync(path.join(root, 'react-home/LocalNetworkSettings.tsx'), 'utf8');
  assert.match(body, /src="\/react-settings\.js"/);
  assert.doesNotMatch(body, /src="\/app\.js"/);
  assert.match(component, /尚未接通受信的 LAN 配置读取/);
  assert.equal([...component.matchAll(/<dd>\{value\?\.[a-z]+ \?\? '未知'\}<\/dd>/g)].length, 3);
  assert.match(fs.readFileSync(path.join(root, 'react-home/ProductPages.tsx'), 'utf8'), /<LocalNetworkSettings \/>/);
  assert.doesNotMatch(component, /\/api\/v2\/settings\/lan|fetch|<button|<form/);
  assert.doesNotMatch(fs.readFileSync(path.join(root, 'react-settings.js'), 'utf8'), /\/api\/v2\/settings\/lan/);
  assert.doesNotMatch(component, /\/api\/v2\/config|method: 'POST'|method: 'PUT'/);
});

test('confirmed LAN assembly calls only the injected owner with one exact generation, then stops', async () => {
  const readSignal = new AbortController().signal;
  const seen = [];
  const read = async (pinned, signal) => {
    assert.equal(signal, readSignal);
    seen.push(pinned);
    return { status: 200, data: pinned === null ? head : projection };
  };
  assert.deepEqual(await loadConfirmedLan(read, readSignal), {
    kind: 'confirmed', value: { head: generation, address: '192.0.2.1', prefix: 24 },
  });
  assert.deepEqual(seen, [null, generation]);
  assert.deepEqual(await loadConfirmedLan(read, readSignal, '100'), { kind: 'changed' });
  assert.deepEqual(seen, [null, generation, null], 'a different head does not trigger projection or retry');
  for (const status of [401, 403, 503]) {
    let count = 0;
    const answer = await loadConfirmedLan(async (pinned) => {
      count++;
      return pinned === null ? { status: 200, data: head } : { status, data: projection };
    }, readSignal);
    assert.equal(answer.kind, status === 503 ? 'unavailable' : 'denied');
    assert.equal(count, 2);
  }
  let attempts = 0;
  const abort = new AbortController();
  assert.deepEqual(await loadConfirmedLan(async () => {
    attempts++;
    abort.abort();
    return { status: 200, data: head };
  }, abort.signal), { kind: 'unavailable' });
  assert.equal(attempts, 1, 'old lease cannot trigger the second read');
});

test('terminal commit or rollback is reported only after matching fresh confirmed head and exact values', async () => {
  const original = { head: '17', address: '192.0.2.1', prefix: 24 };
  const requested = { head: generation, address: '198.51.100.1', prefix: 24 };
  const signal = new AbortController().signal;
  let reads = [];
  const at = (current, override = {}) => async (pinned) => {
    reads.push(pinned);
    const data = pinned === null ? { ...head, head: current.head } : { ...projection, ...current, ...override };
    return { status: 200, data };
  };
  assert.equal(await verifyLanCompletion(at(requested), { kind: 'committed', head: requested.head },
    original, requested, signal), 'committed');
  assert.deepEqual(reads, [null, requested.head]);
  reads = [];
  assert.equal(await verifyLanCompletion(at(original), { kind: 'restored', head: original.head },
    original, requested, signal), 'restored');
  assert.deepEqual(reads, [null, original.head]);
  reads = [];
  for (const completion of [{ kind: 'head_write_uncertain' }, { kind: 'committed_cleanup_pending', head: generation },
    { kind: 'restored', head: generation }, { kind: 'committed', head: original.head }]) {
    assert.equal(await verifyLanCompletion(at(requested), completion, original, requested, signal), 'unknown');
  }
  assert.deepEqual(reads, [], 'unknown outcomes never try another write or disambiguate by an unrelated read');
  assert.equal(await verifyLanCompletion(at(original), { kind: 'committed', head: generation },
    original, requested, signal), 'unknown');
  assert.equal(await verifyLanCompletion(at(requested, { address: original.address }),
    { kind: 'committed', head: generation }, original, requested, signal), 'unknown');
  assert.equal(await verifyLanCompletion(at(requested, { prefix: 30 }),
    { kind: 'committed', head: generation }, original, requested, signal), 'unknown');
});
