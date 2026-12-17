// SPDX-License-Identifier: GPL-2.0-only
import type { XrayResponse } from './connection';

export type ReadDiagnostic = (path: string, signal: AbortSignal) => Promise<XrayResponse>;
export type DiagnosticStatus = 'loading' | 'available' | 'denied' | 'unavailable';

export function diagnosticStatus(res: XrayResponse): DiagnosticStatus {
  return res.status === 200 ? 'available' : res.status === 401 || res.status === 403 ? 'denied' : 'unavailable';
}

export function diagnosticMessage(status: DiagnosticStatus): string {
  switch (status) {
    case 'denied': return '设备需要登录后才允许读取。';
    case 'unavailable': return '暂未取得可核实数据。';
    case 'loading': return '正在读取设备上报…';
    case 'available': return '只显示设备的真实上报；缺测不记为零。';
  }
}
