// SPDX-License-Identifier: GPL-2.0-only
import { readDiagnostics } from './diagnostics';
import { readFerroNative, XRAY_ROUTE } from './native-read';

type Support = 'reference_baseline' | 'ported' | 'experimental';
type Counts = { evidence: 'direct'; hardware: number; total: number; source_age_ms: number } |
  { evidence: 'unknown'; hardware: null; total: null; source_age_ms: null };
type Table = { evidence: 'direct'; used: number; capacity: number; source_age_ms: number } |
  { evidence: 'unknown'; used: null; capacity: null; source_age_ms: null };

interface MaintenanceReport {
  schema: 'ferro-diagnostics/v2';
  report_scope: 'hardware_runtime';
  redacted: true;
  writes_allowed: false;
  board_support: Support;
  hardware_connections: Counts;
  zcam_table_slots: Table;
}

type Result = { kind: 'report'; report: MaintenanceReport } | { kind: 'denied' | 'unavailable' | 'no-evidence' };
const unavailable: Result = { kind: 'unavailable' };

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

function reportFrom(value: unknown, start: number, end: number): Result {
  const frame = object(value);
  const view = readDiagnostics(frame, start, end);
  const support = object(frame?.board_identity)?.profile_evidence;
  if (!view.boot || (support !== 'reference_baseline' && support !== 'ported' && support !== 'experimental')) return unavailable;
  if (!view.conntrack && !view.zcam) return { kind: 'no-evidence' };
  // Construct a new report from whitelisted scalars. No raw telemetry, boot or
  // hardware identifiers, board strings, addresses, credentials, or timestamps.
  return { kind: 'report', report: {
    schema: 'ferro-diagnostics/v2', report_scope: 'hardware_runtime', redacted: true, writes_allowed: false,
    board_support: support,
    hardware_connections: view.conntrack ? {
      evidence: 'direct', hardware: view.conntrack.hardware, total: view.conntrack.total,
      source_age_ms: view.conntrack.deviceTime - view.conntrack.source,
    } : { evidence: 'unknown', hardware: null, total: null, source_age_ms: null },
    zcam_table_slots: view.zcam ? {
      evidence: 'direct', used: view.zcam.used, capacity: view.zcam.capacity,
      source_age_ms: view.zcam.deviceTime - view.zcam.source,
    } : { evidence: 'unknown', used: null, capacity: null, source_age_ms: null },
  } };
}

export async function readMaintenanceReport(origin: () => string | null, fetcher: typeof fetch,
  parent: AbortSignal, clock: () => number): Promise<Result> {
  const start = clock();
  const res = await readFerroNative(XRAY_ROUTE, origin, fetcher, parent);
  if (res.status === 401 || res.status === 403) return { kind: 'denied' };
  return res.status === 200 ? reportFrom(res.data, start, clock()) : unavailable;
}

export function requestReportDownload(report: MaintenanceReport): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + '\n'], { type: 'application/json' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'ferro-diagnostics.json';
  document.body.append(anchor);
  try { anchor.click(); }
  finally {
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
