// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const { isAbsolute, join } = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_WAN_MODEL_DIST;
const board = { status: 'detected', compatible: 'zte,g100s-17n3', profile_evidence: 'reference_baseline' };
const boot = 'a'.repeat(32);
const model = dist ? require(join(dist, 'model.js')) : {};
const begin = () => model.newHomeSession(1, 'connecting');
const pause = (state) => model.withTransport(state, 1, 'offline');
const receive = (state, raw, started, received, status = 200) => {
  const armed = model.withTransport(state, 1, status === 200 ? 'ready'
    : status === 401 || status === 403 ? 'auth' : 'unavailable');
  return status === 200 ? model.receiveHomeFrame(armed, 1, raw, started, received) : armed;
};

function receipt(options = {}) {
  const {
    epoch = boot, role = '18446744073709551615', name = 'bound_wan', sample = 4000,
    snapshot = 4020, timestamp = 1000, phase = 'up', l3 = phase === 'up' ? 7 : null,
    availability = true,
  } = options;
  return { schema: 1, writes_allowed: false, boot_epoch: epoch, timestamp_ms: timestamp, board_identity: board, net: {},
    access: { schema: 1, wan_interfaces: {
      schema: 1, clock: 'boottime', expires_after_ms: 4000, internet_verified: null, freshness: 'fresh',
      source: 'netifd_interface_v1', sample_boottime_ms: sample, snapshot_boottime_ms: snapshot,
      role_epoch: role, boot_epoch: epoch, items: [{ logical_interface: name, observed_state: phase,
        availability, l3_ifindex: l3, internet_verified: null }],
    } },
  };
}

test('WAN projection accepts only the exact attested outlet, preserving BOOTTIME bound and not interpreting credentials', {
  skip: !dist && 'requires compiled WAN TypeScript model',
}, () => {
  assert.ok(isAbsolute(dist));
  const { WAN_MODES } = require(join(dist, 'wan-profiles.js'));
  const ingest = (raw) => receive(begin(), raw, 100, 110).nativeWan;
  const positive = receipt();
  const item = positive.access.wan_interfaces.items[0];
  Object.assign(item, { username: 'not-authority', password: 'not-authority', protocol: 'pppoe', account_id: 'not-authority' });
  assert.deepEqual(ingest(positive).observed.outlet, { name: 'bound_wan', state: 'up', available: true });
  assert.equal(ingest(positive).observed.expiresAt, 3830);
  assert.deepEqual(Object.keys(WAN_MODES), ['pppoe', 'dhcp-client', 'bridge-to-port']);
  for (const state of ['down', 'pending', 'up', 'teardown']) {
    assert.deepEqual(ingest(receipt({ phase: state, availability: false })).observed.outlet,
      { name: 'bound_wan', state, available: false });
  }
  for (const patch of [{ schema: 2 }, { freshness: 'missing' }, { freshness: 'stale' },
    { source: 'zwrt-netd' }, { clock: 'monotonic' }, { boot_epoch: 'b'.repeat(32) },
    { expires_after_ms: 4001 }, { internet_verified: true }, { role_epoch: '0' },
    { role_epoch: '01' }, { role_epoch: '18446744073709551616' }, { role_epoch: 12 },
    { sample_boottime_ms: 0 }, { sample_boottime_ms: 4021 }, { snapshot_boottime_ms: 8000 },
    { snapshot_boottime_ms: Number.MAX_SAFE_INTEGER + 1 }, { items: [] }, { items: [item, item] }]) {
    const rejected = receipt();
    Object.assign(rejected.access.wan_interfaces, patch);
    assert.equal(ingest(rejected).observed, null, JSON.stringify(patch));
  }
  for (const itemValue of [{ logical_interface: 'wan.12' }, { logical_interface: 'n'.repeat(16) },
    { internet_verified: false }, { l3_ifindex: 0 }, { observed_state: 'pending', l3_ifindex: 7 },
    { availability: 'true' }, { observed_state: 'connected' }]) {
    const rejected = receipt();
    Object.assign(rejected.access.wan_interfaces.items[0], itemValue);
    assert.equal(ingest(rejected).observed, null, JSON.stringify(itemValue));
  }
  for (const patch of [{ writes_allowed: true }, { schema: 2 }, { boot_epoch: '0'.repeat(32) },
    { board_identity: { status: 'unknown' } }, { net: { wans: [{ name: 'wan0', state: 'up' }] } }]) {
    assert.equal(ingest({ ...receipt(), ...patch }).observed, null, JSON.stringify(patch));
  }
});

test('WAN evidence expires without replay, and boot or bound-role changes do not claim a new service', {
  skip: !dist && 'requires compiled WAN TypeScript model',
}, () => {
  assert.ok(isAbsolute(dist));
  const step = (state, frame, t, status = 200) => receive(state, frame, t, t + 5, status);
  const a = step(begin(), receipt(), 100);
  const repeated = step(a, receipt({ timestamp: 2000, snapshot: 4030 }), 3000);
  assert.equal(repeated.nativeWan.observed.expiresAt, a.nativeWan.observed.expiresAt);
  assert.equal(step(repeated, receipt({ timestamp: 3000, snapshot: 4040 }), 3830).nativeWan.observed, null);
  const changedSamePublisher = step(repeated, receipt({ timestamp: 3000, snapshot: 4040, phase: 'down' }), 3100);
  assert.equal(changedSamePublisher.nativeWan.observed, null);
  assert.equal(step(changedSamePublisher, receipt({ timestamp: 4000, snapshot: 4050 }), 3150).nativeWan.observed, null);
  assert.equal(step(a, receipt({ timestamp: 1000, sample: 4005 }), 120).nativeWan.observed, null, 'same envelope cannot mint a new sample');
  assert.equal(step(a, receipt({ timestamp: 2000, snapshot: 4010, sample: 4001 }), 160).nativeWan.observed, null, 'source clock cannot regress');
  assert.equal(step(pause(a), receipt({ timestamp: 2000 }), 160).nativeWan.observed, null, 'hidden route cannot revive an old receipt');
  const denied = step(a, null, 2500, 401);
  assert.equal(denied.nativeWan.observed, null);
  assert.equal(step(denied, receipt({ timestamp: 2000, sample: 4010, snapshot: 4500 }), 2520).nativeWan.observed.outlet.name, 'bound_wan');
  const conflict = step(a, receipt({ timestamp: 2000, role: '23', sample: 4010 }), 2500);
  assert.ok(conflict.nativeWan.roleChanged);
  assert.equal(step(conflict, receipt({ timestamp: 3000, sample: 4015 }), 2510).nativeWan.observed, null);
  const epoch = 'b'.repeat(32);
  const changedBoot = step(a, receipt({ timestamp: 60, sample: 40, snapshot: 80, epoch, role: '2' }), 2700);
  assert.equal(changedBoot.nativeWan.observed, null);
  const confirmed = step(changedBoot, receipt({ timestamp: 90, sample: 80, snapshot: 110, epoch, role: '2' }), 2750);
  assert.equal(confirmed.nativeWan.observed.role, '2');
  assert.equal(step(confirmed, receipt({ timestamp: 4000, snapshot: 4500 }), 2800).nativeWan.observed, null);
});

test('local WAN draft identities are independent, equal VLANs are permitted and format checks grant no admission', {
  skip: !dist && 'requires compiled WAN TypeScript model',
}, () => {
  assert.ok(isAbsolute(dist));
  const { addWanDraftRow, editWanDraftRow, emptyWanDraft, removeWanDraftRow, validDraftName, validDraftVlan } =
    require(join(dist, 'wan-profiles.js'));
  const first = addWanDraftRow(addWanDraftRow(emptyWanDraft()));
  const named = editWanDraftRow(editWanDraftRow(first, 1, { name: '南侧 1', vlan: '35' }),
    2, { name: '北侧 2', vlan: '35' });
  assert.deepEqual(named.rows.map(({ id, mode, vlan }) => [id, mode, vlan]), [[1, 'pppoe', '35'], [2, 'pppoe', '35']]);
  const changed = editWanDraftRow(named, 1, { mode: 'bridge-to-port' });
  assert.equal(changed.rows[1], named.rows[1], 'changing one plan does not rewrite the other');
  const third = addWanDraftRow(removeWanDraftRow(changed, 1));
  assert.deepEqual(third.rows.map(({ id, mode }) => [id, mode]), [[2, 'pppoe'], [3, 'pppoe']]);
  assert.equal(Array.from({ length: 65 }).reduce((draft) => addWanDraftRow(draft), emptyWanDraft()).rows.length, 65);
  for (const vlan of ['', '1', '4094', '035']) assert.equal(validDraftVlan(vlan), true);
  for (const vlan of ['0', '4095', '12.5', '-1', '+20', ' 20', '1e2', '０１', '1\n', '2'.repeat(400)]) {
    assert.equal(validDraftVlan(vlan), false, JSON.stringify(vlan));
  }
  assert.equal(validDraftName('展示组-Étage_2'), true);
  assert.equal(validDraftName(''), true);
  assert.equal(validDraftName('foo@example.invalid'), false);
  assert.equal(validDraftName('two\nlines'), false);
});

test('Home, Network and Diagnosis share the real outlet only within its BOOTTIME expiry', {
  skip: !dist && 'requires compiled WAN TypeScript model',
}, () => {
  const view = (state, t) => model.homeView(state, t);
  const state = receive(begin(), receipt({ phase: 'up', availability: false }), 100, 110);
  assert.equal(view(state, 110).wanTone, 'neutral', 'an interface stage is not a reachability verdict');
  assert.equal(view(state, 110).wanLabel, '接口已建立');
  assert.deepEqual(view(state, 110).outlet, { name: 'bound_wan', state: 'up', available: false });
  assert.equal(model.homeProofExpiry(state, 110), 3830);
  assert.equal(model.hasActiveAccessCadence(state, 110), true);
  assert.equal(model.homeProofExpiry(state, 3830), null);
  assert.equal(model.hasActiveAccessCadence(state, 3830), false);
  assert.equal(view(state, 3830).wanLabel, '未知');
  assert.equal(view(state, 3830).outlet, null);
  for (const status of [401, 403, 503]) {
    const denied = receive(state, null, 150, 160, status);
    assert.equal(view(denied, 160).outlet, null);
    const replay = receive(denied, receipt(), 170, 180);
    assert.equal(view(replay, 180).outlet, null, 'rejected session cannot revive a cached outlet');
  }
  const bad = receive(state, { ...receipt(), access: null }, 150, 160);
  assert.equal(view(bad, 160).outlet, null, 'equal envelope time cannot preserve omitted outlet');
  assert.equal(view(receive(bad, receipt(), 170, 180), 180).outlet, null, 'equal stamp cannot undo revocation');
});

test('a visibility or request epoch change clears outlet without reviving the same publisher', {
  skip: !dist && 'requires compiled WAN TypeScript model',
}, async () => {
  const { createHomeConnection } = require(join(dist, 'connection.js'));
  let now = 1010;
  const frames = [
    receipt(),
    receipt({ timestamp: 2000, snapshot: 4030 }),
    receipt({ timestamp: 3000, snapshot: 4050, sample: 4020 }),
  ];
  const c = createHomeConnection(async () => ({ status: 200, data: frames.shift() }),
    { now: () => now, after: () => () => {} });
  const delivered = () => new Promise(setImmediate);
  try {
    c.setActive(true);
    await delivered();
    assert.equal(c.getSnapshot().outlet?.name, 'bound_wan');
    c.setActive(false);
    assert.equal(c.getSnapshot().outlet, null);
    now += 100;
    c.setActive(true);
    await delivered();
    assert.equal(c.getSnapshot().outlet, null);
    now += 100;
    c.reconnect();
    await delivered();
    assert.equal(c.getSnapshot().outlet?.name, 'bound_wan');
    assert.deepEqual(frames, []);
  } finally {
    c.dispose();
  }
});
