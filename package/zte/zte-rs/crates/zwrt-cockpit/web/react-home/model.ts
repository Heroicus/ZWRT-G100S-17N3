// SPDX-License-Identifier: GPL-2.0-only
// Pure, testable view model. Only explicit evidence from the existing X-Ray schema is read.

import { EMPTY_WAN, WAN_PHASE, clearWanDisplay, receiveWanOutlet, type WanOutlet, type WanReadState } from './wan-outlet';

export const FRAME_TTL_MS = 6000;
// Exact 03e0 AgentD GET /api/v2/xray reuses a sampler result for at most 250 ms.
export const XRAY_SERVER_CACHE_MS = 250;
export type Transport = 'connecting' | 'ready' | 'auth' | 'forbidden' | 'offline' | 'unavailable';
const MAX_VIEWER_BOOT_EPOCHS = 8;
export type Tone = 'neutral' | 'good' | 'warn' | 'bad';
type PonCode = 'unknown' | 'loss' | 'waiting' | 'ready';
const RELEASE_PROFILE_EVIDENCE: Readonly<Record<string, string>> = Object.freeze({
  'zte,g100s-17n3': 'reference_baseline',
  'zte,g100p-17n3-256m': 'ported',
  'zte,g100p-17n6': 'experimental',
});
type WireObject = Record<string, unknown>;

export const HOME_ACTIONS = {
  pon: { title: '光路', tab: 'fiber', section: 'optics' },
  wan: { title: '宽带上网', tab: 'network', section: 'wan' },
  settings: { title: '局域网与地址分配', tab: 'network', section: 'lan' },
  wifi: { title: '无线名称与密码', tab: 'wireless', section: 'wifi' },
  clients: { title: '无线设备', tab: 'wireless', section: 'clients' },
  hardware: { title: '硬件加速', tab: 'observations', section: 'react-diagnostics-root' },
  xray: { title: 'X-Ray 工程视图', tab: 'xray', section: 'card-xray-pipe' },
  maintenance: { title: '诊断维护', tab: 'maintenance', section: 'diagnostics' },
  upgrade: { title: '固件升级', tab: 'upgrade', section: 'firmware' },
} as const;
export type HomeAction = keyof typeof HOME_ACTIONS;

interface PonState {
  readonly code: PonCode;
  readonly label: string;
  readonly tone: Tone;
}
interface Evidence<T> {
  readonly value: T;
  readonly sampleMs: number;
  // Remaining lifetime at the local conservative frame baseline.
  readonly remainingMs: number;
  readonly activeCadence?: true;
}
interface Observation {
  readonly pon: Evidence<PonState> | null;
  readonly optRx: Evidence<number> | null;
  readonly optTx: Evidence<number> | null;
}
type HighWater = { readonly [K in keyof Observation]: number | null };
const EMPTY_HIGH_WATER: HighWater = { pon: null, optRx: null, optTx: null };
export interface HomeState {
  readonly session: number;
  readonly transport: Transport;
  readonly bootEpoch: string | null;
  readonly pendingBoot: { readonly epoch: string; readonly firstDeviceTime: number } | null;
  readonly retiredBoots: readonly string[];
  readonly lastDeviceTime: number | null;
  readonly receivedAt: number | null;
  readonly observation: Observation | null;
  readonly highWater: HighWater;
  readonly nativeWan: WanReadState;
}
export interface HomeView {
  readonly headline: string;
  readonly next: string;
  readonly tone: Tone;
  readonly pon: PonState;
  readonly optRx: number | null;
  readonly optTx: number | null;
  readonly wanLabel: string;
  readonly outlet: WanOutlet | null;
  readonly wanTone: Tone;
}

const UNKNOWN_PON: PonState = {
  code: 'unknown', label: '未知', tone: 'neutral',
};
function object(value: unknown): WireObject | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as WireObject : null;
}
function millis(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}
function releaseSupport(value: unknown): string | null {
  const identity = object(value);
  const key = identity?.compatible;
  if (identity?.status !== 'detected' || typeof key !== 'string' ||
      !Object.hasOwn(RELEASE_PROFILE_EVIDENCE, key)) return null;
  const evidence = RELEASE_PROFILE_EVIDENCE[key];
  return evidence && identity.profile_evidence === evidence ? evidence : null;
}

function publisherTime(stamp: WireObject, timestamp: number): {
  readonly sample: number; readonly remainingMs: number; readonly activeCadence?: true;
} | null {
  const sample = stamp.sample_mono_ms;
  const observed = stamp.observed_mono_ms;
  const maxAge = stamp.max_age_ms;
  if (!millis(sample) || sample === 0 || !millis(observed) || observed < timestamp ||
      observed - timestamp > 2500 || sample > observed || (maxAge !== 4000 && maxAge !== 32000)) return null;
  const life = maxAge - (observed - sample);
  if (life <= 0) return null;
  return { sample, remainingMs: life, ...(maxAge === 4000 ? { activeCadence: true } : {}) };
}

function ponFromWire(value: unknown, timestamp: number): Observation['pon'] {
  const access = object(value);
  const pon = object(access?.pon);
  if (access?.schema !== 1 || pon?.source !== 'pon_shm_v4') return null;
  const stamp = publisherTime(pon, timestamp);
  if (!stamp) return null;
  let valueOfPon: PonState | undefined;
  if (pon.state === 'no_signal' && pon.rx_los === true && pon.service_ready === false) {
    valueOfPon = { code: 'loss', label: '未收到光信号', tone: 'bad' };
  } else if (pon.state === 'service_ready' && pon.rx_los === false && pon.service_ready === true) {
    valueOfPon = { code: 'ready', label: '接入已就绪', tone: 'good' };
  } else if (pon.state === 'signal_no_service' && pon.rx_los === false && pon.service_ready === false) {
    valueOfPon = { code: 'waiting', label: '等待业务接入', tone: 'warn' };
  }
  if (!valueOfPon) return null;
  return { value: valueOfPon, sampleMs: stamp.sample, remainingMs: stamp.remainingMs, activeCadence: stamp.activeCadence };
}

function opticalFromWire(value: unknown, field: 'rx_dbm' | 'tx_dbm', support: string, timestamp: number): Evidence<number> | null {
  const access = object(value);
  const data = object(object(access?.optical)?.[field]);
  const sampled = object(data?.sampled_at);
  if (field === 'rx_dbm' && object(access?.pon)?.rx_los === true) return null;
  if (access?.schema !== 1 || data?.source !== 'pon_bosa_ddm_raw_shm_v4' || data.unit !== 'dBm' ||
      data.evidence !== 'direct' || data.freshness !== 'fresh' || data.phase !== 'observed' ||
      data.support !== support || data.generation !== null || data.health !== null || data.reason !== null ||
      sampled?.clock !== 'monotonic' || typeof data.value !== 'number' || !Number.isFinite(data.value) ||
      data.value < -36.99 || data.value > 8.16) return null;
  const stamp = publisherTime(sampled, timestamp);
  if (!stamp) return null;
  return { value: data.value, sampleMs: stamp.sample, remainingMs: stamp.remainingMs, activeCadence: stamp.activeCadence };
}

export function newHomeSession(session: number, transport: Transport): HomeState {
  return {
    session, transport, bootEpoch: null, pendingBoot: null, retiredBoots: [],
    lastDeviceTime: null, receivedAt: null, observation: null, highWater: EMPTY_HIGH_WATER, nativeWan: EMPTY_WAN,
  };
}

function withoutDisplay(state: HomeState): HomeState {
  return { ...state, receivedAt: null, observation: null, nativeWan: clearWanDisplay(state.nativeWan) };
}

export function withTransport(state: HomeState, session: number, transport: Transport): HomeState {
  if (session !== state.session) return state;
  const updated = { ...state, transport };
  // Keep replay floors for this viewer even if a read times out. A repeated
  // source stamp may not regain a full lifetime after a short disconnect.
  return transport === 'ready' ? updated : withoutDisplay(updated);
}

function validBoot(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value) && !/^0+$/.test(value);
}

function scopedFrame(state: HomeState, frame: WireObject, time: number): {
  readonly state: HomeState;
  readonly admit: boolean;
} {
  const incoming = frame.boot_epoch;
  if (!Object.hasOwn(frame, 'boot_epoch')) {
    // Old typed X-Ray remains usable until a boot-stamped source is known.
    return state.bootEpoch === null && state.pendingBoot === null
      ? { state, admit: true } : { state: withoutDisplay(state), admit: false };
  }
  if (!validBoot(incoming) || state.retiredBoots.includes(incoming)) {
    return { state: withoutDisplay(state), admit: false };
  }
  if (incoming === state.bootEpoch) {
    return state.pendingBoot === null
      ? { state, admit: true } : { state: withoutDisplay(state), admit: false };
  }
  if (state.retiredBoots.length >= MAX_VIEWER_BOOT_EPOCHS) {
    return { state: withoutDisplay(state), admit: false };
  }
  if (state.pendingBoot?.epoch === incoming) {
    if (time <= state.pendingBoot.firstDeviceTime) return { state: withoutDisplay(state), admit: false };
    return {
      state: {
        ...withoutDisplay(state), bootEpoch: incoming, pendingBoot: null, lastDeviceTime: null,
        retiredBoots: state.bootEpoch === null ? state.retiredBoots : [...state.retiredBoots, state.bootEpoch],
        highWater: EMPTY_HIGH_WATER, nativeWan: EMPTY_WAN,
      },
      admit: true,
    };
  }
  if (state.bootEpoch === null && state.lastDeviceTime === null) {
    return { state: { ...state, bootEpoch: incoming }, admit: true };
  }

  // A visible boot transition removes the old claims immediately. Require
  // a second advancing, newly authenticated GET before using the new epoch.
  // A former cookie denied by the new device never reaches this reducer.
  return {
    state: {
      ...withoutDisplay(state), pendingBoot: { epoch: incoming, firstDeviceTime: time },
      retiredBoots: state.pendingBoot === null ? state.retiredBoots : [...state.retiredBoots, state.pendingBoot.epoch],
    },
    admit: false,
  };
}

function boundedReceipt<T>(
  fresh: Evidence<T> | null, prior: Evidence<T> | null, high: number | null,
  base: number, previousBase: number | null, same: (a: T, b: T) => boolean,
): readonly [Evidence<T> | null, number | null] {
  if (!fresh || (high !== null && high > fresh.sampleMs)) return [null, high];
  if (high !== fresh.sampleMs) return [fresh, fresh.sampleMs];
  if (previousBase === null || !prior || !same(prior.value, fresh.value)) return [null, high];
  // A second envelope around the same publisher timestamp must not extend the
  // first expiry, even if that envelope was cached or reached the viewer later.
  const remainingMs = Math.min(fresh.remainingMs, previousBase + prior.remainingMs - base);
  return [remainingMs > 0 ? { ...fresh, remainingMs } : null, high];
}

export function receiveHomeFrame(
  state: HomeState, session: number, raw: unknown, requestStartedMs: number, receivedMs: number,
): HomeState {
  if (session !== state.session || state.transport !== 'ready') return state;
  const frame = object(raw);
  const time = frame?.timestamp_ms;
  if (!frame || !millis(time) || !Number.isFinite(requestStartedMs) ||
      !Number.isFinite(receivedMs) || requestStartedMs < 0 || receivedMs < requestStartedMs ||
      receivedMs - requestStartedMs + XRAY_SERVER_CACHE_MS >= FRAME_TTL_MS) {
    return withoutDisplay(state);
  }
  const scoped = scopedFrame(state, frame, time);
  state = scoped.state;
  if (!scoped.admit) return state;
  if (state.lastDeviceTime !== null && time < state.lastDeviceTime) {
    // No increasing timestamp within the same/legacy epoch: fail closed.
    return withoutDisplay(state);
  }
  const support = releaseSupport(frame.board_identity);
  const base = requestStartedMs - XRAY_SERVER_CACHE_MS;
  const advanced = time !== state.lastDeviceTime;
  const nativeWan = support && state.bootEpoch !== null
    ? receiveWanOutlet(state.nativeWan, frame, base, receivedMs, advanced) : clearWanDisplay(state.nativeWan);
  if (!advanced) return nativeWan === state.nativeWan ? state : { ...state, nativeWan };
  const prior = state.observation;
  const [pon, ponStamp] = boundedReceipt(
    support ? ponFromWire(frame.access, time) : null, prior?.pon ?? null, state.highWater.pon,
    base, state.receivedAt, (a, b) => a.code === b.code,
  );
  const [optRx, rxStamp] = boundedReceipt(
    support ? opticalFromWire(frame.access, 'rx_dbm', support, time) : null,
    prior?.optRx ?? null, state.highWater.optRx, base, state.receivedAt, Object.is,
  );
  const [optTx, txStamp] = boundedReceipt(
    support ? opticalFromWire(frame.access, 'tx_dbm', support, time) : null,
    prior?.optTx ?? null, state.highWater.optTx, base, state.receivedAt, Object.is,
  );
  return {
    ...state, lastDeviceTime: time, receivedAt: base, nativeWan,
    observation: support ? { pon, optRx, optTx } : null,
    highWater: { pon: ponStamp, optRx: rxStamp, optTx: txStamp },
  };
}

function notice(transport: Transport, pon: PonState, outlet: WanOutlet | null): Pick<HomeView, 'headline' | 'next' | 'tone'> {
  if (transport === 'auth') return { headline: '登录后查看接入状态', next: '在账号安全中核对当前设备的管理授权。', tone: 'neutral' };
  if (transport === 'forbidden') return { headline: '无权查看接入状态', next: '设备拒绝了这次读取。请向设备管理员确认查看权限。', tone: 'neutral' };
  if (transport === 'offline') return { headline: '未连接设备', next: '连接设备后再查看光纤与 WAN。', tone: 'neutral' };
  if (transport === 'unavailable') return { headline: '暂未取得设备上报', next: '稍后重试，暂不判断线路故障。', tone: 'neutral' };
  if (transport === 'connecting') return { headline: '正在读取接入状态', next: '等待读取光纤与 WAN。', tone: 'neutral' };
  if (pon.code === 'loss') return { headline: '光路未收到信号', next: '先确认光纤接头已插紧，再查看光纤详情。不要直视光口。', tone: 'bad' };
  if (pon.code === 'waiting') return { headline: '光纤业务尚未就绪', next: '先查看光纤接入状态，待就绪后再检查 WAN。', tone: 'warn' };
  if (outlet) return {
    headline: WAN_PHASE[outlet.state], next: '这里只核对出口接口，不能判断是否已连上互联网。', tone: 'neutral',
  };
  if (pon.code === 'ready') return { headline: '光纤已就绪，WAN 状态未知', next: '暂无可核实的 WAN 状态。', tone: 'neutral' };
  return { headline: '暂未取得完整接入状态', next: '收到真实上报后再判断；缺失数据不等于故障。', tone: 'neutral' };
}

type HomeProofField = keyof Observation;

function evidenceAt<K extends HomeProofField>(state: HomeState, name: K, age: number): Observation[K] | null {
  if (!Number.isFinite(age) || age < 0 || age >= FRAME_TTL_MS) return null;
  const source = state.observation?.[name];
  return source && age < source.remainingMs ? source : null;
}

export function hasActiveAccessCadence(state: HomeState, now: number): boolean {
  const age = state.receivedAt === null ? Infinity : now - state.receivedAt;
  return evidenceAt(state, 'pon', age)?.activeCadence === true ||
    evidenceAt(state, 'optRx', age)?.activeCadence === true || evidenceAt(state, 'optTx', age)?.activeCadence === true ||
    (state.nativeWan.observed?.expiresAt ?? 0) > now;
}

export function homeProofExpiry(state: HomeState, now: number): number | null {
  const receipts = state.observation;
  const time = state.receivedAt;
  if (!receipts || time === null) return null;
  const expiries = [receipts.pon, receipts.optRx, receipts.optTx].flatMap((receipt) =>
    receipt ? [time + Math.min(FRAME_TTL_MS, receipt.remainingMs)] : [],
  );
  if (state.nativeWan.observed) expiries.push(state.nativeWan.observed.expiresAt);
  const pending = expiries.filter((expiry) => expiry > now);
  return pending.length ? Math.min(...pending) : null;
}

export function homeView(state: HomeState, clientMonotonicMs: number): HomeView {
  const age = state.receivedAt === null ? Infinity : clientMonotonicMs - state.receivedAt;
  const pon = evidenceAt(state, 'pon', age)?.value ?? UNKNOWN_PON;
  const observed = state.nativeWan.observed;
  const outlet = observed && clientMonotonicMs < observed.expiresAt ? observed.outlet : null;
  return {
    ...(state.transport === 'ready' && state.pendingBoot !== null
      ? { headline: '正在重新核对设备接入', next: '设备启动记录已变化；等当前管理会话重新授权后再显示。', tone: 'neutral' as const }
      : notice(state.transport, pon, outlet)), pon, outlet,
    optRx: evidenceAt(state, 'optRx', age)?.value ?? null,
    optTx: evidenceAt(state, 'optTx', age)?.value ?? null,
    wanLabel: outlet ? WAN_PHASE[outlet.state] : '未知',
    wanTone: 'neutral',
  };
}
