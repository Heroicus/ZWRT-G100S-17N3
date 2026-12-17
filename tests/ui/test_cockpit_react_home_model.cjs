// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist), 'set FERRO_HOME_MODEL_DIST to the strict TypeScript output');
const {
  FRAME_TTL_MS, HOME_ACTIONS, XRAY_SERVER_CACHE_MS, homeProofExpiry, homeView, newHomeSession,
  receiveHomeFrame, withTransport,
} = require(path.join(dist, 'model.js'));
const { createHomeConnection } = require(path.join(dist, 'connection.js'));
const { NAVIGATION, productScreen } = require(path.join(dist, 'navigation.js'));

const BOARD = { status: 'detected', compatible: 'zte,g100s-17n3', profile_evidence: 'reference_baseline' };
const HOST_TIME = 100_000;
const READY = { state: 'service_ready', rx_los: false, service_ready: true };
const LOSS = { state: 'no_signal', rx_los: true, service_ready: false };
const WAIT = { state: 'signal_no_service', rx_los: false, service_ready: false };

function wan(wan_id = 0, options = {}) {
  return { wan_id, name: 'wan' + wan_id, enabled: true, link_up: true, state: 'up', ...options };
}
function frame({ time = HOST_TIME, pon = READY, wans = [wan()], board = BOARD, netAge = 1200 } = {}) {
  return {
    timestamp_ms: time,
    board_identity: board,
    // 03e0 legacy projection must never supply the new Home evidence.
    pon: { shm_valid: true, drv_present: true, service_ready: true, rx_los: false,
      onu_state: 'offline', optical: { valid: true, rx_dbm: -18.7 } },
    access: { schema: 1, pon: pon && {
      source: 'pon_shm_v4', sample_mono_ms: time - 1000,
      observed_mono_ms: time + 50, max_age_ms: 4000, ...pon,
    } },
    npu: { wan_ports: 'eth1' },
    net: { monotonic_ms: time - netAge, probe_interval_ms: 2000, active_primary: 'wan0', wans },
  };
}
function capture(raw, started = 1000, returned = 1020) {
  return receiveHomeFrame(newHomeSession(1, 'ready'), 1, raw, started, returned);
}
function view(raw, now = 1050) {
  return homeView(capture(raw), now);
}
function noStatus(observed) {
  assert.equal(observed.pon.label, '未知');
  assert.equal(observed.wanLabel, '未知');
  assert.equal(observed.outlet, null);
}
function fakeClock() {
  let now = 1000;
  const jobs = new Map();
  return {
    now: () => now,
    after(delay, fn) {
      const handle = Symbol();
      jobs.set(handle, { when: now + delay, fn });
      return () => jobs.delete(handle);
    },
    advance(target) {
      assert.ok(now <= target);
      for (;;) {
        const next = [...jobs].filter(([, job]) => job.when <= target)
          .sort((a, b) => a[1].when - b[1].when)[0];
        if (!next) break;
        const [handle, job] = next;
        now = job.when;
        jobs.delete(handle);
        job.fn();
      }
      now = target;
    },
  };
}
async function flush() {
  for (let i = 0; i < 6; i++) await Promise.resolve();
}

test('typed PON data cannot make the old WAN probe, physical port or Internet status authoritative', () => {
  const v = view(frame());
  assert.equal(v.pon.label, '接入已就绪');
  assert.equal(v.headline, '光纤已就绪，WAN 状态未知');
  assert.equal(v.wanLabel, '未知');
  assert.equal(v.outlet, null);
  assert.doesNotMatch(JSON.stringify(v), /-18\.7|互联网|eth1/);
});

test('legacy/demo defaults, unknown boards, malformed auth payload and no WAN stay Unknown', () => {
  const legacy = frame();
  delete legacy.access;
  delete legacy.net;
  noStatus(view(legacy));
  for (const board of [
    null, { status: 'missing' }, { status: 'outside_release', compatible: 'zte,f7715tv3' },
    { ...BOARD, profile_evidence: 'experimental' },
    { status: 'detected', compatible: '__proto__', profile_evidence: {} },
  ]) noStatus(view(frame({ board })));
  noStatus(view('not JSON'));
  noStatus(view({ ...frame({ pon: null }), net: {} }));
  assert.equal(view(frame({ wans: [] })).wanLabel, '未知');
});

test('signal loss, waiting and contradictory/mismatched PON proofs', () => {
  assert.equal(view(frame({ pon: LOSS })).headline, '光路未收到信号');
  assert.equal(view(frame({ pon: WAIT })).headline, '光纤业务尚未就绪');
  for (const pon of [
    { ...LOSS, service_ready: true }, { ...READY, service_ready: 'true' },
    { ...READY, source: 'unknown' }, { ...READY, max_age_ms: 4001 },
    { ...READY, sample_mono_ms: HOST_TIME + 1000 },
    { ...READY, observed_mono_ms: HOST_TIME - 1 },
    { ...READY, observed_mono_ms: HOST_TIME + 5000 },
    { ...READY, sample_mono_ms: HOST_TIME - 3950 },
  ]) assert.equal(view(frame({ pon })).pon.label, '未知');
  const inSample = { ...READY, sample_mono_ms: HOST_TIME + 20 };
  assert.equal(view(frame({ pon: inSample })).pon.label, '接入已就绪');
});

test('expiry uses each publisher receipt and conservative GET age', () => {
  const initial = capture(frame({ pon: { ...READY, sample_mono_ms: HOST_TIME - 3500 } }));
  const first = 1000 - XRAY_SERVER_CACHE_MS + 450;
  assert.equal(homeProofExpiry(initial, 1020), first);
  assert.equal(homeView(initial, first - 1).pon.label, '接入已就绪');
  assert.equal(homeView(initial, first).pon.label, '未知');
  assert.equal(homeProofExpiry(initial, first), null);
  noStatus(homeView(initial, first));
  const delayed = capture(frame(), 1000, 1000 + FRAME_TTL_MS);
  noStatus(homeView(delayed, 1000 + FRAME_TTL_MS));
});

test('equal/reordered device stamps and obsolete sessions cannot renew or recreate evidence', () => {
  const init = capture(frame());
  const dup = receiveHomeFrame(init, 1, frame(), 3000, 3300);
  assert.equal(dup, init);
  noStatus(homeView(receiveHomeFrame(init, 1, frame({ time: HOST_TIME - 1 }), 3000, 3100), 3100));
  assert.equal(receiveHomeFrame(init, 0, frame({ time: HOST_TIME + 1 }), 3000, 3100), init);
  noStatus(homeView(dup, 8000));
  noStatus(homeView(withTransport(init, 1, 'auth'), 1030));
  noStatus(homeView(withTransport(init, 1, 'offline'), 1030));
});

const FIRST_BOOT = '1234567890abcdef1234567890abcdef';
const NEXT_BOOT = 'abcdef0123456789abcdef0123456789';
const OTHER_BOOT = '97d3ad26a9a8ae779af3156b2ecae623';
function stamped(boot, time, options = {}) {
  return { ...frame({ ...options, time }), boot_epoch: boot };
}

test('a reboot cannot reuse green; independently authorized advancing new boot starts a new clock', () => {
  const first = capture(stamped(FIRST_BOOT, HOST_TIME));
  assert.equal(homeView(first, 1050).pon.code, 'ready');
  const waiting = receiveHomeFrame(first, 1, stamped(NEXT_BOOT, 5000), 2000, 2020);
  noStatus(homeView(waiting, 2020));
  assert.equal(homeView(waiting, 2020).headline, '正在重新核对设备接入');
  for (const reply of [
    stamped(NEXT_BOOT, 5000), stamped(FIRST_BOOT, HOST_TIME + 1000), frame(),
    stamped(null, 7000), stamped('0'.repeat(32), 7000),
  ]) noStatus(homeView(receiveHomeFrame(waiting, 1, reply, 3000, 3020), 3020));
  const accepted = receiveHomeFrame(waiting, 1, stamped(NEXT_BOOT, 6000, { pon: LOSS }), 3100, 3120);
  assert.equal(homeView(accepted, 3120).pon.code, 'loss');
  assert.equal(accepted.bootEpoch, NEXT_BOOT);
  noStatus(homeView(receiveHomeFrame(accepted, 1, stamped(FIRST_BOOT, HOST_TIME + 2000), 3200, 3220), 3220));
  noStatus(homeView(receiveHomeFrame(accepted, 1, frame(), 3300, 3320), 3320));
  noStatus(homeView(receiveHomeFrame(accepted, 1, stamped(NEXT_BOOT, 5900), 3400, 3420), 3420));
});

test('second reboot supersedes an unconfirmed boot; earlier candidates may not regain status', () => {
  const a = capture(stamped(FIRST_BOOT, HOST_TIME));
  const b = receiveHomeFrame(a, 1, stamped(NEXT_BOOT, 6000), 2000, 2020);
  const c = receiveHomeFrame(b, 1, stamped(OTHER_BOOT, 5000), 3000, 3020);
  noStatus(homeView(c, 3020));
  const replay = receiveHomeFrame(c, 1, stamped(NEXT_BOOT, 8000), 3200, 3220);
  noStatus(homeView(replay, 3220));
  const live = receiveHomeFrame(replay, 1, stamped(OTHER_BOOT, 6000), 4000, 4020);
  assert.equal(live.bootEpoch, OTHER_BOOT);
  assert.equal(homeView(live, 4020).pon.code, 'ready');
});

test('transient unavailable does not renew the same frame or publisher stamp', () => {
  const a = capture(stamped(FIRST_BOOT, HOST_TIME));
  const cleared = withTransport(a, 1, 'unavailable');
  noStatus(homeView(cleared, 1200));
  const resumed = withTransport(cleared, 1, 'ready');
  const same = receiveHomeFrame(resumed, 1, stamped(FIRST_BOOT, HOST_TIME), 1300, 1320);
  noStatus(homeView(same, 1320));
  const samePublisher = receiveHomeFrame(same, 1, stamped(FIRST_BOOT, HOST_TIME + 1000, {
    pon: { ...READY, sample_mono_ms: HOST_TIME - 1000 }, netAge: 2200,
  }), 1400, 1420);
  noStatus(homeView(samePublisher, 1420));
  const genuinelyFresh = receiveHomeFrame(samePublisher, 1,
    stamped(FIRST_BOOT, HOST_TIME + 2000), 1500, 1520);
  assert.equal(homeView(genuinelyFresh, 1520).pon.code, 'ready');
});

test('legacy experimental WAN rows cannot become native outlet evidence in any order', () => {
  for (const wans of [[wan()], [wan(), wan(1, { state: 'degraded' })],
    [wan(0, { state: 'down', link_up: false })], [wan(0), wan(0)], [wan(2)], [wan(0, { enabled: false })]]) {
    const render = view(frame({ wans }));
    assert.equal(render.wanLabel, '未知');
    assert.equal(render.outlet, null);
  }
});

test('inactive tabs never make requests and returning excludes in-flight old-session results', async () => {
  const clock = fakeClock();
  const pending = [];
  const connection = createHomeConnection((signal) => new Promise((resolve) =>
    pending.push({ resolve, signal })), clock);
  clock.advance(1500);
  await flush();
  assert.equal(pending.length, 0);
  connection.setActive(true);
  await flush();
  assert.equal(pending.length, 1);
  connection.setActive(false);
  assert.equal(pending[0].signal.aborted, true);
  connection.setActive(true);
  await flush();
  pending[0].resolve({ status: 200, data: frame() });
  await flush();
  noStatus(connection.getSnapshot());
  pending[1].resolve({ status: 200, data: frame({ pon: WAIT }) });
  await flush();
  assert.equal(connection.getSnapshot().pon.code, 'waiting');
  connection.dispose();
  clock.advance(20000);
  await flush();
  assert.equal(pending.length, 2);
});

test('401/403 clear evidence and only explicit reconnect performs another read', async () => {
  const clock = fakeClock();
  let count = 0;
  let status = 401;
  const connection = createHomeConnection(async () => {
    count++;
    return { status, data: frame() };
  }, clock);
  connection.setActive(true);
  await flush();
  assert.equal(connection.getSnapshot().headline, '登录后查看接入状态');
  noStatus(connection.getSnapshot());
  clock.advance(20000);
  await flush();
  assert.equal(count, 1);
  status = 403;
  connection.reconnect();
  await flush();
  assert.equal(count, 2);
  assert.equal(connection.getSnapshot().headline, '无权查看接入状态');
  noStatus(connection.getSnapshot());
  clock.advance(39000);
  await flush();
  assert.equal(count, 2);
  status = 200;
  connection.reconnect();
  await flush();
  assert.equal(count, 3);
  assert.equal(connection.getSnapshot().pon.code, 'ready');
  connection.dispose();
});

test('a new boot requests reauthorization; denial stops reads until explicit reconnect', async () => {
  const clock = fakeClock();
  const reads = [
    { status: 200, data: stamped(FIRST_BOOT, HOST_TIME) },
    { status: 200, data: stamped(NEXT_BOOT, 5000) },
    { status: 401, data: null },
    { status: 200, data: stamped(NEXT_BOOT, 8000) },
  ];
  let count = 0;
  const c = createHomeConnection(async () => reads[count++], clock);
  c.setActive(true);
  await flush();
  assert.equal(c.getSnapshot().pon.code, 'ready');
  clock.advance(2000);
  await flush();
  noStatus(c.getSnapshot());
  assert.equal(c.getSnapshot().headline, '正在重新核对设备接入');
  clock.advance(3000);
  await flush();
  noStatus(c.getSnapshot());
  assert.equal(c.getSnapshot().headline, '登录后查看接入状态');
  clock.advance(19000);
  await flush();
  assert.equal(count, 3);
  c.reconnect();
  await flush();
  assert.equal(count, 4);
  assert.equal(c.getSnapshot().pon.code, 'ready');
  c.dispose();
});

test('deferred carrier unavailability varies bounded retry phases, then denied stops', async () => {
  const clock = fakeClock();
  const times = [];
  const c = createHomeConnection(async () => {
    times.push(clock.now());
    return { status: times.length === 3 ? 403 : times.length === 2 ? 504 : 503, data: null };
  }, clock);
  c.setActive(true);
  await flush();
  noStatus(c.getSnapshot());
  clock.advance(5274);
  await flush();
  clock.advance(9685);
  await flush();
  assert.deepEqual(times, [1000, 5274, 9685]);
  clock.advance(20000);
  await flush();
  assert.equal(times.length, 3);
  c.dispose();
});

test('live proof clears during next hung read, then deadline rejects a late successful reply', async () => {
  const clock = fakeClock();
  const pending = [];
  const c = createHomeConnection((signal) => new Promise((resolve) => pending.push({ resolve, signal })), clock);
  c.setActive(true);
  await flush();
  pending[0].resolve({ status: 200, data: frame({ pon: { ...READY, max_age_ms: 32000 } }) });
  await flush();
  assert.equal(c.getSnapshot().pon.code, 'ready');
  clock.advance(5100);
  await flush();
  assert.equal(pending.length, 2);
  clock.advance(6800);
  noStatus(c.getSnapshot());
  clock.advance(7600);
  assert.equal(pending[1].signal.aborted, true);
  pending[1].resolve({ status: 200, data: frame({ time: HOST_TIME + 10 }) });
  await flush();
  noStatus(c.getSnapshot());
  assert.equal(c.getSnapshot().headline, '未连接设备');
  c.dispose();
});

test('operation links target actual entries, not commands', () => {
  const html = fs.readFileSync(path.join(__dirname,
    '../../package/zte/zte-rs/crates/zwrt-cockpit/web/diagnostics.html'), 'utf8');
  const standalone = new Map([
    ['observations', 'react-diagnostics'], ['settings', 'react-settings'],
    ['maintenance', 'react-operations'], ['upgrade', 'react-operations'],
  ]);
  for (const [action, entry] of Object.entries(HOME_ACTIONS)) {
    const bundle = standalone.get(entry.tab);
    const product = productScreen('/' + entry.tab);
    if (product) {
      assert.ok(NAVIGATION[product].sections.some(({ id }) => id === entry.section), action);
    } else if (bundle) {
      const page = fs.readFileSync(path.join(__dirname,
        '../../package/zte/zte-rs/crates/zwrt-cockpit/web', entry.tab + '.html'), 'utf8');
      assert.ok(page.includes('id="' + entry.section + '"'), action);
      assert.ok(page.includes('src="/' + bundle + '.js"'), action);
      assert.doesNotMatch(page, /src="\/app\.js"/);
    } else {
      assert.ok(html.includes('id="tab-' + entry.tab + '"'), action);
      assert.ok(html.includes('id="' + entry.section + '"'), action);
    }
    assert.doesNotMatch(entry.section, /submit|delete|apply|flash/);
  }
});

test('visible Home samples active two-second publisher across several real receipt boundaries', async () => {
  const clock = fakeClock();
  let reads = 0;
  let lastSample = HOST_TIME;
  let producing = true;
  const c = createHomeConnection(async () => {
    reads++;
    const delta = clock.now() - 1000;
    if (producing) lastSample = HOST_TIME + 2000 * Math.floor(delta / 2000);
    return { status: 200, data: frame({
      time: HOST_TIME + delta, pon: { ...READY, sample_mono_ms: lastSample },
    }) };
  }, clock);
  c.setActive(true);
  await flush();
  assert.equal(c.getSnapshot().pon.code, 'ready');
  for (let time = 1500; time <= 8500; time += 500) {
    clock.advance(time);
    await flush();
    assert.equal(c.getSnapshot().pon.code, 'ready', 'visible active publisher at ' + time);
  }
  assert.equal(reads, 8);
  producing = false;
  for (let time = 9000; time <= 13500; time += 500) {
    clock.advance(time);
    await flush();
  }
  assert.equal(c.getSnapshot().pon.code, 'unknown');
  const stoppedReadCount = reads;
  clock.advance(15500);
  await flush();
  assert.equal(reads, stoppedReadCount + 1);
  c.setActive(false);
  clock.advance(22500);
  await flush();
  assert.equal(reads, stoppedReadCount + 1);
  c.dispose();
});

function optical(value, { observed = HOST_TIME + 50, sample = HOST_TIME - 1000, ...change } = {}) {
  return {
    value, unit:'dBm', source:'pon_bosa_ddm_raw_shm_v4',
    sampled_at:{ clock:'monotonic', sample_mono_ms:sample, observed_mono_ms:observed, max_age_ms:4000 },
    generation:null, phase:'observed', health:null, evidence:'direct',
    freshness:'fresh', support:'reference_baseline', reason:null, ...change,
  };
}

test('Home uses exact typed raw optical fields, keeps real zero and independent missing readings', () => {
  const raw = frame();
  raw.access.optical = { rx_dbm: optical(0), tx_dbm: optical(-40, {
    value:null, phase:'unavailable', evidence:'unknown', reason:'measurement_floor',
  }) };
  assert.equal(view(raw).optRx, 0);
  assert.equal(view(raw).optTx, null);
  for (const value of [
    optical(-40), optical(9), optical(Infinity), optical('0'), optical(0,{health:'healthy'}),
    optical(0,{reason:'loss_of_signal'}), optical(0,{support:'experimental'}),
    optical(0,{freshness:'stale'}), optical(0,{source:'legacy_optics'}),
    optical(0,{sample:HOST_TIME+100}), optical(0,{observed:HOST_TIME-1}),
  ]) {
    raw.access.optical.rx_dbm = value;
    assert.equal(view(raw).optRx, null);
  }
  const loss = frame({pon:LOSS});
  loss.access.optical = { rx_dbm:optical(0), tx_dbm:optical(8.16) };
  assert.equal(view(loss).optRx, null);
  assert.equal(view(loss).optTx, 8.16);
  assert.equal(view(frame()).optRx, null, 'legacy optics cannot become current dBm');
});

test('optical repeats cannot extend the first receipt or restore a value revoked by missing evidence', () => {
  const raw = frame();
  raw.access.optical = { rx_dbm:optical(-17.5), tx_dbm:optical(3.05) };
  let state = capture(raw,1000,1020);
  const firstExpiry = 1000 - XRAY_SERVER_CACHE_MS + 2950;
  const repeated = frame({time:HOST_TIME+400});
  repeated.access.optical = {
    rx_dbm:optical(-17.5,{observed:HOST_TIME+450}),
    tx_dbm:optical(3.05,{observed:HOST_TIME+450}),
  };
  state = receiveHomeFrame(state,1,repeated,1500,1520);
  assert.equal(homeView(state,firstExpiry-1).optRx,-17.5);
  assert.equal(homeView(state,firstExpiry).optRx,null);
  const missing = frame({time:HOST_TIME+500});
  state = receiveHomeFrame(state,1,missing,1600,1620);
  assert.equal(homeView(state,1630).optRx,null);
  const replay = frame({time:HOST_TIME+600});
  replay.access.optical = {rx_dbm:optical(-17.5,{observed:HOST_TIME+650})};
  state = receiveHomeFrame(state,1,replay,1700,1720);
  assert.equal(homeView(state,1730).optRx,null);
  const next = frame({time:HOST_TIME+700});
  next.access.optical = {rx_dbm:optical(-17.1,{sample:HOST_TIME+500, observed:HOST_TIME+750})};
  state = receiveHomeFrame(state,1,next,1800,1820);
  assert.equal(homeView(state,1830).optRx,-17.1);
});

test('even unconfirmed boot churn after an old epoch-less frame remains bounded', () => {
  let state = capture(frame());
  for (let i = 1; i <= 16; ++i) {
    state = receiveHomeFrame(state, 1, stamped(i.toString(16).padStart(32, '0'), HOST_TIME + i * 10), 1100, 1120);
  }
  assert.equal(state.bootEpoch, null);
  assert.equal(state.retiredBoots.length, 8);
  noStatus(homeView(state, 1130));
});
