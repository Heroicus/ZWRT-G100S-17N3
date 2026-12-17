// SPDX-License-Identifier: GPL-2.0-only
import { XRAY_SERVER_CACHE_MS } from './model';

type Wire = Record<string, unknown>;
type PositiveSupport = 'reference_baseline' | 'ported' | 'experimental';
interface Clocked {
  readonly source: number;
  readonly boot: string;
  readonly deviceTime: number;
  readonly expiresAt: number;
}
export interface ConntrackReceipt extends Clocked {
  readonly hardware: number;
  readonly total: number;
}
export interface ZcamReceipt extends Clocked {
  readonly used: number;
  readonly capacity: number;
  readonly hardwareGeneration: number;
}
export interface DiagnosticsSnapshot {
  readonly conntrack: ConntrackReceipt | null;
  readonly zcam: ZcamReceipt | null;
  readonly boot: string | null;
  readonly lastConntrack?: ConntrackReceipt | null;
  readonly lastZcam?: ZcamReceipt | null;
}
export interface AppsCurrentReceipt extends Clocked {
  readonly issuer: string;
  readonly current: string | null;
  readonly high: string | 'unlimited' | null;
  readonly maximum: string | 'unlimited' | null;
  readonly oomKills: string | null;
}
export interface HistoryRow {
  readonly bin: number;
  readonly observedMs: number | null;
  readonly used: number | null;
  readonly captured: boolean;
}
export interface GenerationEvent {
  readonly sequence: number;
  readonly observedMs: number;
  readonly from: number;
  readonly to: number;
}
export interface DiagnosticHistory {
  readonly boot: string;
  readonly recorder: string | null;
  readonly startedMs: number | null;
  readonly snapshotMs: number;
  readonly freshness: 'fresh' | 'stale' | 'missing';
  readonly rows: readonly HistoryRow[];
  readonly events: readonly GenerationEvent[];
  readonly next: number | null;
  readonly appsCurrent: AppsCurrentReceipt | null;
}

const CONNTRACK_TTL_MS = 8000;
const CONNTRACK_MAX_ROWS = 8192;
const ZCAM_TTL_MS = 2000;
const APPS_TTL_MS = 16000;
const APPS_MAX_CAPTURE_MS = 25;
const supported = new Map<string, PositiveSupport>([
  ['zte,g100s-17n3','reference_baseline'],
  ['zte,g100p-17n3-256m','ported'],
  ['zte,g100p-17n6','experimental'],
]);

function object(value: unknown): Wire | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Wire : null;
}
function uint(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}
function boot(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value) && !/^0+$/.test(value);
}

function clocked(raw: Wire, source: string, stage: string, max: number, support: PositiveSupport,
  start: number, observed: number): Clocked | null {
  const snapshot = raw.snapshot_boottime_ms;
  const sample = raw.sample_boottime_ms;
  const age = raw.age_ms;
  const epoch = raw.boot_epoch;
  if (raw.schema !== 1 || raw.source !== source || raw.stage !== stage ||
      raw.health !== 'not_observed' || raw.evidence !== 'direct' || raw.freshness !== 'fresh' ||
      raw.expires_after_ms !== max || raw.support !== support ||
      !boot(epoch) || !uint(snapshot) || !uint(sample) || !uint(age) ||
      snapshot - sample !== age || age >= max) return null;
  return timed(epoch, snapshot, age, max, start, observed);
}

function timed(epoch: string, snapshot: number, age: number, ttl: number, start: number, observed: number): Clocked | null {
  if (age > snapshot || age >= ttl || !Number.isFinite(start) || !Number.isFinite(observed) || start < 0 || observed < start) return null;
  const expiresAt = start - XRAY_SERVER_CACHE_MS + ttl - age;
  return expiresAt > observed ? { boot: epoch, source: snapshot - age, deviceTime: snapshot, expiresAt } : null;
}

function counts(hwClock: Clocked | null, hardware: unknown, total: unknown): ConntrackReceipt | null {
  return hwClock && uint(hardware) && uint(total) && hardware <= total && total <= CONNTRACK_MAX_ROWS
    ? { ...hwClock, hardware, total } : null;
}

function nativeClock(frame: Wire, anchor: Wire | null, proof: PositiveSupport): { boot: string; stamp: number } | null {
  // The compact tuple shares this exact native frame's typed BOOTTIME anchor.
  // It remains an independent conntrack observation if ZCAM itself is missing.
  const epoch = frame.boot_epoch;
  const stamp = anchor?.snapshot_boottime_ms;
  if (frame.schema !== 1 || frame.writes_allowed !== false || !boot(epoch) || !uint(stamp) ||
      anchor?.boot_epoch !== epoch || anchor.schema !== 1 || anchor.source !== 'npu_offload_summary' ||
      anchor.stage !== 'npu_table' || anchor.health !== 'not_observed' || anchor.support !== proof ||
      anchor.expires_after_ms !== ZCAM_TTL_MS) return null;
  if (anchor.evidence === 'direct' ? anchor.freshness !== 'fresh'
    : anchor.evidence !== 'unknown' || (anchor.freshness !== 'missing' && anchor.freshness !== 'stale')) return null;
  return { boot: epoch, stamp };
}

export function readDiagnostics(raw: unknown, start: number, observed: number): DiagnosticsSnapshot {
  const empty = { conntrack: null, zcam: null, boot: null };
  if (!Number.isFinite(start) || !Number.isFinite(observed) || start < 0 || observed < start) return empty;
  const frame = object(raw);
  const board = object(frame?.board_identity);
  const npu = object(frame?.npu);
  const compatible = board?.compatible;
  const proof = typeof compatible === 'string' ? supported.get(compatible) : undefined;
  if (!proof || board?.status !== 'detected' || board.profile_evidence !== proof || !npu || !frame) return empty;
  const wire = npu.hw_conntrack_receipt;
  const ct = object(wire);
  const npuRaw = object(npu.zcam_receipt);
  const native = Object.hasOwn(frame, 'writes_allowed') || Array.isArray(wire);
  const anchored = native ? nativeClock(frame, npuRaw, proof) : null;
  if (native && !anchored) return empty;
  if (!native && boot(ct?.boot_epoch) && boot(npuRaw?.boot_epoch) &&
      (ct.boot_epoch !== npuRaw.boot_epoch || ct.snapshot_boottime_ms !== npuRaw.snapshot_boottime_ms)) return empty;

  let conntrack: ConntrackReceipt | null = null;
  if (anchored && Array.isArray(wire) && wire.length === 3 && uint(wire[0])) {
    conntrack = counts(timed(anchored.boot, anchored.stamp, wire[0], CONNTRACK_TTL_MS, start, observed), wire[1], wire[2]);
  } else if (!native && ct?.last_attempt === 'complete') {
    const sampleCounts = object(ct.counts);
    conntrack = counts(clocked(ct, 'kernel_conntrack_hw_tag', 'npu_flow', CONNTRACK_TTL_MS, proof, start, observed),
      sampleCounts?.hardware, sampleCounts?.total);
  }

  const zcamClock = npuRaw && clocked(npuRaw, 'npu_offload_summary', 'npu_table', ZCAM_TTL_MS, proof, start, observed);
  const used = npuRaw?.used;
  const capacity = npuRaw?.capacity;
  const hardwareGeneration = npuRaw?.hardware_generation;
  const zcam = zcamClock && uint(used) && uint(capacity) && capacity > 0 && used <= capacity &&
    uint(hardwareGeneration) ? { ...zcamClock, used, capacity, hardwareGeneration } : null;

  return { conntrack, zcam, boot: anchored?.boot ?? zcam?.boot ?? conntrack?.boot ?? null };
}

function carry<T extends Clocked>(current: T | null, prior: T | null, equal: (a: T, b: T) => boolean): T | null {
  if (!current || !prior || current.boot !== prior.boot) return current;
  if (current.source < prior.source || current.deviceTime < prior.deviceTime) return null;
  if (current.source !== prior.source) return current;
  return equal(current, prior) ? { ...current, expiresAt: Math.min(prior.expiresAt, current.expiresAt) } : null;
}

export function applyDiagnostics(next: DiagnosticsSnapshot, prior: DiagnosticsSnapshot): DiagnosticsSnapshot {
  const previousCt = prior.lastConntrack ?? prior.conntrack;
  const previousZcam = prior.lastZcam ?? prior.zcam;
  const conntrack = carry(next.conntrack, previousCt, (a, b) => a.hardware === b.hardware && a.total === b.total);
  const zcam = carry(next.zcam, previousZcam, (a, b) => a.used === b.used && a.capacity === b.capacity &&
    a.hardwareGeneration === b.hardwareGeneration);
  // A dropped/denied frame hides the value without letting a later replay reset its expiry.
  return { boot: next.boot, conntrack, zcam, lastConntrack: conntrack ?? previousCt, lastZcam: zcam ?? previousZcam };
}

export function liveDiagnostics(snapshot: DiagnosticsSnapshot, now: number): DiagnosticsSnapshot {
  return {
    boot: snapshot.boot,
    conntrack: snapshot.conntrack && now < snapshot.conntrack.expiresAt ? snapshot.conntrack : null,
    zcam: snapshot.zcam && now < snapshot.zcam.expiresAt ? snapshot.zcam : null,
  };
}

export function hardwareShare(value: ConntrackReceipt | null): string {
  if (!value || value.total === 0) return '未知';
  if (value.hardware === 0) return '0%';
  if (value.hardware === value.total) return '100%';
  const pct = (100 * value.hardware / value.total).toFixed(2);
  return pct === '100.00' ? '>99.99%' : pct === '0.00' ? '<0.01%' : pct + '%';
}

function decimal(value: unknown): value is string {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) &&
    (value.length < 20 || value <= '18446744073709551615');
}

// undefined means a malformed pair, null means unavailable, and "unlimited"
// comes only from the explicit cgroup flag, never from an absent byte value.
function limit(bytes: unknown, unlimited: unknown): string | null | undefined {
  if (bytes === null && unlimited === null) return null;
  if (bytes === null && unlimited === true) return 'unlimited';
  return unlimited === false && decimal(bytes) ? bytes : undefined;
}

interface PageReceiptTime { readonly start: number; readonly observed: number }
function readApps(value: unknown, epoch: string, now: number, time: PageReceiptTime): AppsCurrentReceipt | null {
  const app = object(value);
  const sampled = app?.sample_boottime_ms;
  const capture = app?.capture_duration_ms;
  const device = app?.cgroup_device;
  const inode = app?.cgroup_inode;
  const current = app?.memory_current_bytes;
  const oomKills = app?.memory_oom_kill_count;
  if (app?.schema !== 1 || app.source !== 'cgroup_v2_apps_optional' || app.scope !== 'current_not_timeline' ||
      app.clock !== 'boottime' || app.evidence !== 'direct' || app.freshness !== 'fresh' ||
      app.expires_after_ms !== APPS_TTL_MS || !uint(sampled) || !uint(capture) || capture > APPS_MAX_CAPTURE_MS ||
      now - sampled < capture || !decimal(device) || !decimal(inode) || inode === '0' ||
      (current !== null && !decimal(current)) || (oomKills !== null && !decimal(oomKills))) return null;
  const high = limit(app.memory_high_bytes, app.memory_high_unlimited);
  const maximum = limit(app.memory_max_bytes, app.memory_max_unlimited);
  if (high === undefined || maximum === undefined || [current, high, maximum, oomKills].every((v) => v === null)) return null;
  const clock = timed(epoch, now, now - sampled, APPS_TTL_MS, time.start, time.observed);
  return clock ? { ...clock, issuer: device + ':' + inode, current, high, maximum, oomKills } : null;
}

export function carryAppsCurrent(current: AppsCurrentReceipt | null, prior: AppsCurrentReceipt | null): AppsCurrentReceipt | null {
  return carry(current, prior, (a, b) => a.issuer === b.issuer && a.current === b.current && a.high === b.high &&
    a.maximum === b.maximum && a.oomKills === b.oomKills);
}

export function readHistory(value: unknown, latestReceipt?: PageReceiptTime): DiagnosticHistory | null {
  const raw = object(value);
  const epoch = raw?.boot_epoch;
  const now = raw?.snapshot_boottime_ms;
  const oldest = raw?.oldest_bin;
  const latest = raw?.latest_bin;
  const freshness = raw?.freshness;
  const next = raw?.next_before_bin;
  if (raw?.schema !== 1 || raw.status !== 'available' || raw.clock !== 'boottime' ||
      raw.writes_allowed !== false || raw.metric_source !== 'npu_offload_summary' ||
      raw.interval_ms !== 1000 || raw.window_bins !== 1020 ||
      !boot(epoch) || !uint(now) || !uint(oldest) || !uint(latest) ||
      latest < oldest || latest - oldest >= 1020 || latest > Math.floor(now / 1000) ||
      (freshness !== 'fresh' && freshness !== 'stale' && freshness !== 'missing') ||
      !Array.isArray(raw.rows) || raw.rows.length > 60 ||
      !Array.isArray(raw.events) || raw.events.length > 60 || (next !== null && !uint(next))) return null;
  // Both fields are omitted by the historical adapter; null epoch with an
  // actual start is valid native evidence, but cannot link independent pages.
  const hasRecorder = Object.hasOwn(raw, 'recorder_epoch');
  const hasStart = Object.hasOwn(raw, 'started_boottime_ms');
  const recorder = hasRecorder ? raw.recorder_epoch : null;
  const started = hasStart ? raw.started_boottime_ms : null;
  if (hasRecorder !== hasStart || (recorder !== null && !boot(recorder)) ||
      (hasStart && (!uint(started) || started > now))) return null;
  const startedMs = uint(started) ? started : null;
  const rows: HistoryRow[] = [];
  for (const event of raw.rows) {
    const row = object(event);
    const bin = row?.bin;
    const prev = rows.at(-1)?.bin;
    if (!row || !uint(bin) || bin < oldest || bin > latest || (prev !== undefined && bin !== prev + 1)) return null;
    if (row.status === 'missing') {
      rows.push({ bin, observedMs: null, used: null, captured: false });
      continue;
    }
    const ts = row.observed_boottime_ms;
    const used = row.zcam_used;
    if (row.status !== 'captured' || !uint(ts) || ts > now || (startedMs !== null && ts < startedMs) ||
        Math.floor(ts / 1000) !== bin) return null;
    if (row.zcam_evidence === 'direct' && uint(used)) {
      rows.push({ bin, observedMs: ts, used, captured: true });
    } else if (row.zcam_evidence === 'unknown' && used === null) {
      rows.push({ bin, observedMs: ts, used: null, captured: true });
    } else return null;
  }
  const first = rows[0]?.bin;
  const last = rows.at(-1)?.bin;
  if (next !== null && (next !== first || next <= oldest)) return null;
  const events: GenerationEvent[] = [];
  for (const item of raw.events) {
    const e = object(item);
    const seq = e?.sequence;
    const ts = e?.observed_boottime_ms;
    const from = e?.from_generation;
    const to = e?.to_generation;
    const prev = events.at(-1)?.sequence;
    if (e?.kind !== 'hardware_generation_changed' || !uint(ts) || !uint(seq) || !uint(from) || !uint(to) ||
        ts > now || (startedMs !== null && ts < startedMs) || from === to || first === undefined || last === undefined ||
        Math.floor(ts / 1000) < first || Math.floor(ts / 1000) > last ||
        (prev !== undefined && seq >= prev)) return null;
    events.push({ sequence: seq, observedMs: ts, from, to });
  }
  // No known current data is inferred from paginated historical rows.
  const appsCurrent = latestReceipt ? readApps(raw.apps_optional_current, epoch, now, latestReceipt) : null;
  return { boot: epoch, recorder, startedMs, snapshotMs: now, freshness, rows, events, next, appsCurrent };
}

export type FlightTransition = 'admit' | 'device-restarted' | 'recorder-restarted' | 'unbound' | 'invalid';

export function nextHistoryCursor(page: DiagnosticHistory | null): number | null {
  return page?.recorder ? page.next : null;
}

export function flightTransition(previous: DiagnosticHistory | null, current: DiagnosticHistory,
  before: number | null): FlightTransition {
  if (before !== null && (nextHistoryCursor(previous) !== before ||
      (current.rows.at(-1)?.bin ?? -1) >= before)) return 'invalid';
  if (!previous) return before === null ? 'admit' : 'unbound';
  if (previous.boot !== current.boot) return 'device-restarted';
  if (current.snapshotMs < previous.snapshotMs) return 'invalid';
  if (!previous.recorder || !current.recorder) return before === null ? 'admit' : 'unbound';
  if (previous.startedMs === null || current.startedMs === null) return 'invalid';
  if (previous.recorder === current.recorder) return previous.startedMs === current.startedMs ? 'admit' : 'invalid';
  // BOOTTIME has millisecond resolution; a new epoch may start in the same ms.
  return current.startedMs >= previous.startedMs ? 'recorder-restarted' : 'invalid';
}

export function historyRowState(row: HistoryRow, startedMs: number | null): 'captured' | 'missing' | 'before-recorder' {
  if (row.captured) return 'captured';
  return startedMs !== null && row.bin < Math.floor(startedMs / 1000) ? 'before-recorder' : 'missing';
}
