// SPDX-License-Identifier: GPL-2.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const dist = process.env.FERRO_HOME_MODEL_DIST;
assert.ok(dist && path.isAbsolute(dist), 'strict TypeScript diagnostic output required');
const {
  applyDiagnostics, carryAppsCurrent, flightTransition, hardwareShare, historyRowState, liveDiagnostics,
  nextHistoryCursor, readDiagnostics, readHistory,
} = require(path.join(dist, 'diagnostics.js'));

const epoch = 'a'.repeat(32);
const board = { status: 'detected', compatible: 'zte,g100s-17n3', profile_evidence: 'reference_baseline' };
const receipt = {
  schema: 1, health: 'not_observed', evidence: 'direct', freshness: 'fresh',
  support: 'reference_baseline', boot_epoch: epoch,
  snapshot_boottime_ms: 11000, sample_boottime_ms: 10500, age_ms: 500,
};
function frame(counts = { hardware: 0, total: 0 }) {
  return { board_identity: board, npu: {
    hw_conntrack_receipt: { ...receipt, source: 'kernel_conntrack_hw_tag', stage: 'npu_flow',
      expires_after_ms: 8000, last_attempt: 'complete', counts },
    zcam_receipt: { ...receipt, source: 'npu_offload_summary', stage: 'npu_table',
      expires_after_ms: 2000, used: 0, capacity: 1024, hardware_generation: 5 },
  } };
}

test('zero hardware counts and zero table slots are observations, not the same metric', () => {
  const view = readDiagnostics(frame(), 1000, 1020);
  assert.equal(view.zcam.used, 0);
  assert.equal(view.conntrack.total, 0);
  assert.equal(hardwareShare(view.conntrack), '未知');
  assert.equal(hardwareShare(readDiagnostics(frame({ hardware: 0, total: 1 }), 1000, 1020).conntrack), '0%');
  assert.equal(hardwareShare(readDiagnostics(frame({ hardware: 1, total: 1 }), 1000, 1020).conntrack), '100%');
});

test('typed source requires known board, epoch and exact publisher age; flattened legacy does not qualify', () => {
  const raw = frame();
  assert.equal(readDiagnostics({ board_identity: board, npu: { zcam_used: 0, hw_flows: 10 } }, 1000, 1020).zcam, null);
  assert.equal(readDiagnostics({ ...raw, board_identity: { status: 'unknown' } }, 1000, 1020).conntrack, null);
  raw.npu.zcam_receipt.snapshot_boottime_ms = 11001;
  assert.equal(readDiagnostics(raw, 1000, 1020).boot, null);
  const unknown = frame();
  unknown.npu.zcam_receipt.age_ms = 499;
  assert.equal(readDiagnostics(unknown, 1000, 1020).zcam, null);
});

test('separate expiries and repeated source cannot prolong diagnostics', () => {
  const first = readDiagnostics(frame(), 1000, 1020);
  const repeated = readDiagnostics(frame(), 1300, 1320);
  const retained = applyDiagnostics(repeated, first);
  assert.equal(retained.zcam.expiresAt, first.zcam.expiresAt);
  assert.equal(liveDiagnostics(retained, 2250).zcam, null);
  assert.equal(liveDiagnostics(retained, 2250).conntrack.total, 0);
  assert.equal(liveDiagnostics(retained, 8250).conntrack, null);
});

function nativeFrame(tuple, snapshot = 11000) {
  return { schema: 1, writes_allowed: false, boot_epoch: epoch, timestamp_ms: 7,
    board_identity: board, npu: {
      hw_conntrack_receipt: tuple,
      zcam_receipt: { schema: 1, source: 'npu_offload_summary', stage: 'npu_table',
        health: 'not_observed', evidence: 'unknown', freshness: 'missing',
        support: 'reference_baseline', boot_epoch: epoch, snapshot_boottime_ms: snapshot,
        sample_boottime_ms: null, age_ms: null, expires_after_ms: 2000,
        used: null, capacity: null, hardware_generation: null },
    },
  };
}

test('native compact complete census is independent of ZCAM measurement and null stays unknown', () => {
  const current = readDiagnostics(nativeFrame([500, 0, 0]), 1000, 1020);
  assert.equal(current.boot, epoch);
  assert.equal(current.zcam, null);
  assert.deepEqual(current.conntrack, { boot: epoch, source: 10500, deviceTime: 11000, expiresAt: 8250, hardware: 0, total: 0 });
  assert.equal(hardwareShare(current.conntrack), '未知');
  assert.equal(hardwareShare(readDiagnostics(nativeFrame([5, 0, 8192]), 1000, 1020).conntrack), '0%');
  assert.equal(hardwareShare(readDiagnostics(nativeFrame([5, 8192, 8192]), 1000, 1020).conntrack), '100%');
  assert.equal(readDiagnostics(nativeFrame(null), 1000, 1020).conntrack, null);
  assert.equal(readDiagnostics(nativeFrame(frame().npu.hw_conntrack_receipt), 1000, 1020).conntrack, null);
});

test('native census only accepts complete, bounded counts and the exact live same-boot clock anchor', () => {
  for (const tuple of [[0, 2, 1], [0, 0, 8193], [8000, 0, 1], [-1, 0, 1], [0, 0, 1.5],
    ['0', 0, 0], [0, 0], [0, 0, 1, 0], [0, null, 1]]) {
    assert.equal(readDiagnostics(nativeFrame(tuple), 1000, 1020).conntrack, null);
  }
  assert.equal(readDiagnostics(nativeFrame([30, 0, 1], 29), 1000, 1020).conntrack, null);
  assert.equal(readDiagnostics(nativeFrame([7999, 1, 1]), 1000, 1000).conntrack, null, 'conservative browser expiry already elapsed');
  for (const patch of [{ boot_epoch: 'b'.repeat(32) }, { schema: 2 }, { writes_allowed: true }, { board_identity: { status: 'unknown' } }]) {
    assert.equal(readDiagnostics({ ...nativeFrame([1, 1, 1]), ...patch }, 1000, 1020).conntrack, null);
  }
  for (const patch of [{ boot_epoch: null }, { stage: 'npu_flow' }, { schema: 2 }, { source: 'inferred' },
    { snapshot_boottime_ms: Number.MAX_SAFE_INTEGER + 1 }, { snapshot_boottime_ms: null }, { support: 'ported' }]) {
    const raw = nativeFrame([0, 0, 1]);
    Object.assign(raw.npu.zcam_receipt, patch);
    assert.equal(readDiagnostics(raw, 1000, 1020).conntrack, null);
  }
});

test('missing, replayed and contradictory native observations cannot extend a display', () => {
  const first = readDiagnostics(nativeFrame([500, 0, 1]), 1000, 1020);
  const dropped = applyDiagnostics(readDiagnostics(nativeFrame(null), 5100, 5120), first);
  assert.equal(dropped.conntrack, null);
  const replayed = readDiagnostics(nativeFrame([500, 0, 1]), 8300, 8320);
  assert.equal(liveDiagnostics(applyDiagnostics(replayed, dropped), 8320).conntrack, null);
  const changed = readDiagnostics(nativeFrame([500, 1, 1]), 1200, 1220);
  assert.equal(applyDiagnostics(changed, dropped).conntrack, null);
  const genuinelyNew = readDiagnostics(nativeFrame([400, 1, 1]), 1400, 1420);
  assert.equal(applyDiagnostics(genuinelyNew, dropped).conntrack.hardware, 1);
});

function history() {
  return { schema: 1, status: 'available', clock: 'boottime', freshness: 'fresh', boot_epoch: epoch,
    snapshot_boottime_ms: 3100, metric_source: 'npu_offload_summary', interval_ms: 1000,
    window_bins: 1020, oldest_bin: 0, latest_bin: 3, writes_allowed: false, next_before_bin: 2,
    rows: [
      { bin: 2, status: 'missing' },
      { bin: 3, status: 'captured', observed_boottime_ms: 3040, zcam_used: 0, zcam_evidence: 'direct' },
    ],
    events: [{ sequence: 5, kind: 'hardware_generation_changed', observed_boottime_ms: 3050,
      from_generation: 4, to_generation: 5 }],
  };
}

test('read-only arena retains true zero, missing seconds and only actual generation events', () => {
  const parsed = readHistory(history());
  assert.equal(parsed.rows[0].captured, false);
  assert.equal(parsed.rows[0].used, null);
  assert.equal(parsed.rows[1].captured, true);
  assert.equal(parsed.rows[1].used, 0);
  assert.equal(parsed.next, 2);
  assert.deepEqual(parsed.events, [{ sequence: 5, observedMs: 3050, from: 4, to: 5 }]);
});

test('bad history cursor, future/false event, and writable shape fail closed', () => {
  const raw = history();
  assert.equal(readHistory({ ...raw, next_before_bin: 1 }), null);
  assert.equal(readHistory({ ...raw, writes_allowed: true }), null);
  const r2 = history();
  r2.events[0].to_generation = r2.events[0].from_generation;
  assert.equal(readHistory(r2), null);
  const r3 = history();
  r3.rows[1].observed_boottime_ms = 3200;
  assert.equal(readHistory(r3), null);
  assert.equal(readHistory({ schema: 1, status: 'missing', rows: [] }), null);
});

const firstRecorder = '1'.repeat(32);
const nextRecorder = '2'.repeat(32);
const nativeHistory = (page = history(), recorder = firstRecorder, start = 2900) => ({
  ...page, recorder_epoch: recorder, started_boottime_ms: start,
});

function olderHistory(changes = {}) {
  return { ...history(), snapshot_boottime_ms: 3300, oldest_bin: 0, latest_bin: 3,
    next_before_bin: null, rows: [{ bin: 0, status: 'missing' }, { bin: 1, status: 'missing' }],
    events: [], ...changes };
}

test('Flight validates recorder epoch and actual start without inventing earlier data', () => {
  const latest = readHistory(nativeHistory());
  assert.equal(latest.recorder, firstRecorder);
  assert.equal(latest.startedMs, 2900);
  assert.equal(latest.snapshotMs, 3100);
  assert.equal(nextHistoryCursor(latest), 2);
  assert.equal(historyRowState(latest.rows[0], latest.startedMs), 'missing', 'partially covered first bin cannot be called entirely before start');
  const prior = readHistory(nativeHistory(olderHistory()));
  assert.equal(historyRowState(prior.rows[1], prior.startedMs), 'before-recorder');
  assert.equal(prior.rows[1].used, null);
  assert.equal(flightTransition(latest, prior, 2), 'admit');

  for (const change of [{ recorder_epoch: '0'.repeat(32) }, { recorder_epoch: 'A'.repeat(32) },
    { started_boottime_ms: -1 }, { started_boottime_ms: 3101 }, { started_boottime_ms: 3041 }]) {
    assert.equal(readHistory({ ...nativeHistory(), ...change }), null);
  }
  const noStart = nativeHistory(); delete noStart.started_boottime_ms;
  const noEpoch = nativeHistory(); delete noEpoch.recorder_epoch;
  assert.equal(readHistory(noStart), null);
  assert.equal(readHistory(noEpoch), null);
  const preStartEvent = nativeHistory(history(), firstRecorder, 3000);
  preStartEvent.events[0].observed_boottime_ms = 2999;
  assert.equal(readHistory(preStartEvent), null);
});

test('same-boot recorder restart, boot change, and missing epochs cannot attach previous page', () => {
  const latest = readHistory(nativeHistory());
  const current = readHistory(nativeHistory(olderHistory(), nextRecorder, 3290));
  assert.equal(flightTransition(latest, current, 2), 'recorder-restarted');
  assert.equal(flightTransition(latest, current, null), 'recorder-restarted');
  const sameMs = readHistory(nativeHistory(olderHistory(), nextRecorder, 2900));
  assert.equal(flightTransition(latest, sameMs, 2), 'recorder-restarted');
  const reboot = readHistory(nativeHistory(olderHistory({ boot_epoch: 'b'.repeat(32) }), nextRecorder, 0));
  assert.equal(flightTransition(latest, reboot, 2), 'device-restarted');
  const noEntropy = readHistory(nativeHistory(olderHistory(), null, 3290));
  assert.equal(noEntropy.startedMs, 3290);
  assert.equal(nextHistoryCursor(readHistory(nativeHistory(history(), null, 2900))), null);
  assert.equal(flightTransition(latest, noEntropy, 2), 'unbound');
  assert.equal(nextHistoryCursor(readHistory(history())), null, 'legacy page is still readable without claiming continuity');
  assert.equal(flightTransition(latest, readHistory(olderHistory()), 2), 'unbound');
});

test('a regressed or unrelated cursor reply is not treated as a restart or usable page', () => {
  const latest = readHistory(nativeHistory());
  const regressed = readHistory(nativeHistory(olderHistory({ snapshot_boottime_ms: 3000 })));
  assert.equal(flightTransition(latest, regressed, 2), 'invalid');
  const modifiedStart = readHistory(nativeHistory(olderHistory(), firstRecorder, 2899));
  assert.equal(flightTransition(latest, modifiedStart, 2), 'invalid');
  const staleInstance = readHistory(nativeHistory(olderHistory(), nextRecorder, 2899));
  assert.equal(flightTransition(latest, staleInstance, 2), 'invalid');
  const includesCursor = readHistory(nativeHistory(olderHistory({ rows: [{ bin: 2, status: 'missing' }] })));
  assert.equal(flightTransition(latest, includesCursor, 2), 'invalid');
  assert.equal(flightTransition(latest, modifiedStart, 1), 'invalid');
});

function appendCurrent(page = history()) {
  return { ...page, apps_optional_current: {
    schema: 1, source: 'cgroup_v2_apps_optional', scope: 'current_not_timeline', clock: 'boottime',
    expires_after_ms: 16000, evidence: 'direct', freshness: 'fresh', sample_boottime_ms: 3000,
    capture_duration_ms: 25, cgroup_device: '0', cgroup_inode: '18446744073709551615',
    memory_current_bytes: '0', memory_oom_kill_count: '0', memory_high_bytes: '67108864',
    memory_high_unlimited: false, memory_max_bytes: null, memory_max_unlimited: true,
  } };
}
const browserTimes = { start: 1000, observed: 1020 };

test('cgroup receipt is admitted on an authenticated newest history response only and is not a history row', () => {
  const raw = appendCurrent({ ...history(), freshness: 'stale' });
  const latest = readHistory(raw, browserTimes);
  assert.equal(latest.freshness, 'stale', 'cgroup sample cannot refresh Flight history');
  assert.equal(latest.rows[0].used, null);
  assert.equal(latest.rows[1].used, 0);
  assert.deepEqual(latest.appsCurrent, { boot: epoch, source: 3000, deviceTime: 3100, expiresAt: 16650,
    issuer: '0:18446744073709551615', current: '0', high: '67108864', maximum: 'unlimited', oomKills: '0' });
  assert.equal(readHistory(raw).appsCurrent, null, 'older pages admit no cgroup current even if it appears in body');
});

test('invalid current cgroup identity, times, or integer strings stay unknown; timeline remains intact', () => {
  for (const changes of [{ source: 'proc_self_smaps_rollup' }, { scope: 'history' }, { evidence: 'unknown' },
    { freshness: 'stale' }, { cgroup_inode: '0' }, { cgroup_inode: '18446744073709551616' },
    { cgroup_device: '001' }, { memory_current_bytes: 0 }, { memory_current_bytes: ' 0' },
    { memory_max_bytes: '65535', memory_max_unlimited: true }, { memory_high_bytes: null, memory_high_unlimited: false },
    { sample_boottime_ms: 3101 }, { sample_boottime_ms: 3099, capture_duration_ms: 2 },
    { capture_duration_ms: 26 }, { expires_after_ms: 4000 }]) {
    const raw = appendCurrent();
    Object.assign(raw.apps_optional_current, changes);
    const result = readHistory(raw, browserTimes);
    assert.equal(result.appsCurrent, null);
    assert.equal(result.rows.length, 2);
  }
  assert.equal(readHistory(appendCurrent(), { start: 1000, observed: 16650 }).appsCurrent, null);
  const first = readHistory(appendCurrent(), browserTimes).appsCurrent;
  const repeated = readHistory(appendCurrent(), { start: 5000, observed: 5100 }).appsCurrent;
  assert.equal(carryAppsCurrent(repeated, first).expiresAt, first.expiresAt);
  const changed = appendCurrent(); changed.apps_optional_current.cgroup_inode = '7';
  assert.equal(carryAppsCurrent(readHistory(changed, browserTimes).appsCurrent, first), null);
});

test('real diagnostics assets are independent of the legacy editor or demo', () => {
  const root = path.resolve(__dirname, '../../package/zte/zte-rs/crates/zwrt-cockpit/web');
  const html = fs.readFileSync(path.join(root, 'observations.html'), 'utf8');
  const source = fs.readFileSync(path.join(root, 'react-home/HardwareDiagnostics.tsx'), 'utf8');
  const sw = fs.readFileSync(path.join(root, 'sw.js'), 'utf8');
  assert.match(html, /src="\/react-diagnostics\.js"/);
  assert.doesNotMatch(html, /src="\/app\.js"/);
  const historySource = fs.readFileSync(path.join(root, 'react-home/FlightHistory.tsx'), 'utf8');
  const native = fs.readFileSync(path.join(root, 'react-home/native-read.ts'), 'utf8');
  assert.match(native, /XRAY_ROUTE = '\/api\/v2\/xray'/);
  assert.match(native, /FLIGHT_ROUTE = '\/api\/v2\/flight\/history'/);
  assert.match(source, /await read\(XRAY_ROUTE, ctrl\.signal\)/);
  assert.doesNotMatch(source, /FLIGHT_ROUTE/);
  assert.match(historySource, /await read\(before === null \? FLIGHT_ROUTE : FLIGHT_ROUTE \+ '\?before_bin=' \+ before, ctrl\.signal\)/);
  assert.doesNotMatch(historySource, /XRAY_ROUTE/);
  assert.match(historySource, /64 MiB PSS/);
  assert.match(historySource, /nextHistoryCursor\(activePage\) !== before/);
  assert.match(historySource, /setHistory\(null\)/);
  assert.match(historySource, /记录进程已重新启动/);
  assert.match(historySource, /当前记录进程启动前（未知）/);
  assert.match(historySource, /不属于逐秒历史，也不是 PSS/);
  assert.doesNotMatch(historySource, /method: 'POST'|method: 'PUT'|type="checkbox"/);
  assert.doesNotMatch(source, /EventSource|Math\.random|method: 'POST'/);
  assert.match(sw, /HARDWARE_PATHS\.has\(url\.pathname\) \? '\/observations\.html'/);
});
