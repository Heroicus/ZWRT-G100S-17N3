// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useRef, useState } from 'react';
import { carryAppsCurrent, flightTransition, historyRowState, nextHistoryCursor, readHistory,
  type AppsCurrentReceipt, type DiagnosticHistory, type FlightTransition } from './diagnostics';
import { diagnosticMessage, diagnosticStatus, type DiagnosticStatus, type ReadDiagnostic } from './diagnostic-read';
import type { XrayResponse } from './connection';
import { FLIGHT_ROUTE } from './native-read';
const CHANGE: Record<Exclude<FlightTransition, 'admit'>, string> = {
  'device-restarted': '设备已重新启动。只显示当前开机后的记录，之前的记录不继续拼接。',
  'recorder-restarted': '记录进程已重新启动。上一次进程的记录不接到本次，具体中断时长未知。',
  unbound: '无法确认是同一次记录进程，未继续读取较早页。',
  invalid: '无法核对返回的记录范围或时间，本次未保留旧分页。',
};
const ROW: Record<ReturnType<typeof historyRowState>, string> = {
  captured: '已记录', missing: '缺测', 'before-recorder': '当前记录进程启动前（未知）',
};

function sinceBoot(ms: number): string {
  const sec = Math.floor(ms / 1000);
  return '开机后 ' + Math.floor(sec / 60) + ' 分 ' + sec % 60 + ' 秒';
}

function bytes(value: string | null): string {
  return value === null ? '未知' : value === 'unlimited' ? '未设上限' : value + ' 字节';
}

function AppsCurrent({ evidence }: { evidence: AppsCurrentReceipt | null }) {
  return <section className="ferro-home__card" aria-labelledby="apps-current-title">
    <h3 id="apps-current-title">当前扩展组内存</h3>
    <p>仅显示 Linux 为整个扩展组记账的当前值，不属于逐秒历史，也不是 PSS。</p>
    <dl>
      <div><dt>当前记账</dt><dd>{bytes(evidence?.current ?? null)}</dd></div>
      <div><dt>内核软限额</dt><dd>{bytes(evidence?.high ?? null)}</dd></div>
      <div><dt>内核硬上限</dt><dd>{bytes(evidence?.maximum ?? null)}</dd></div>
      <div><dt>该组累计内存不足终止次数</dt><dd>{evidence?.oomKills ?? '未知'}</dd></div>
    </dl>
    {!evidence && <p role="status">没有仍有效的当前记录。可读取最新记录；未知不记为零。</p>}
    <p className="ferro-diag__hint">扩展准入默认 64 MiB PSS（按比例分摊共享内存），不是这里显示的内核限额或记账值，也不表示已触发保护。</p>
  </section>;
}

export function FlightHistory({ read }: { read: ReadDiagnostic }) {
  const [history, setHistory] = useState<DiagnosticHistory | null>(null);
  const [status, setStatus] = useState<DiagnosticStatus>('loading');
  const [latest, setLatest] = useState(true);
  const [apps, setApps] = useState<AppsCurrentReceipt | null>(null);
  const [notice, setNotice] = useState('');
  const requestPage = useRef<((before: number | null) => void) | null>(null);

  useEffect(() => {
    let request: AbortController | null = null;
    let present = false;
    let activePage: DiagnosticHistory | null = null;
    let lastSnapshot: DiagnosticHistory | null = null;
    let priorApps: AppsCurrentReceipt | null = null;
    let appsTimer: number | undefined;

    function displayApps(next: AppsCurrentReceipt | null): void {
      window.clearTimeout(appsTimer);
      const current = carryAppsCurrent(next, priorApps);
      if (current) priorApps = current;
      const remaining = current ? current.expiresAt - performance.now() : 0;
      setApps(remaining > 0 ? current : null);
      if (remaining > 0) appsTimer = window.setTimeout(() => setApps((displayed) => displayed === current ? null : displayed),
        Math.max(1, Math.ceil(remaining)));
    }

    async function get(before: number | null): Promise<void> {
      if (!present || request || (before !== null && nextHistoryCursor(activePage) !== before)) return;
      const previous = before === null ? lastSnapshot : activePage;
      const ctrl = new AbortController();
      request = ctrl;
      setStatus('loading');
      setLatest(before === null);
      setNotice('');
      displayApps(null);
      const start = performance.now();
      let response: XrayResponse;
      try {
        response = await read(before === null ? FLIGHT_ROUTE : FLIGHT_ROUTE + '?before_bin=' + before, ctrl.signal);
      } catch { response = { status: 0, data: null }; }
      if (request !== ctrl) return;
      request = null;
      const outcome = diagnosticStatus(response);
      const page = outcome === 'available'
        ? readHistory(response.data, before === null ? { start, observed: performance.now() } : undefined) : null;
      if (!page) {
        activePage = null;
        setHistory(null);
        setStatus(outcome === 'denied' ? 'denied' : 'unavailable');
        if (outcome === 'available') setNotice('设备未提供可核对的历史，记录可能尚未开始或已中断。');
        return;
      }
      const transition = flightTransition(previous, page, before);
      const newScope = transition === 'device-restarted' || transition === 'recorder-restarted';
      if (transition !== 'admit') setNotice(CHANGE[transition]);
      if (transition !== 'admit' && !(before === null && newScope)) {
        activePage = null;
        setHistory(null);
        setStatus('unavailable');
        return;
      }
      activePage = page;
      lastSnapshot = page;
      setHistory(page);
      setStatus('available');
      displayApps(page.appsCurrent);
    }

    function pause(): void {
      present = false;
      request?.abort();
      request = null;
      activePage = null;
      displayApps(null);
      setHistory(null);
      setNotice('');
      setStatus('loading');
    }
    function visibility(): void {
      if (document.hidden) pause();
      else if (!present) { present = true; void get(null); }
    }
    requestPage.current = (before) => { void get(before); };
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('pagehide', pause);
    window.addEventListener('pageshow', visibility);
    visibility();
    return () => {
      request?.abort();
      request = null;
      present = false;
      window.clearTimeout(appsTimer);
      requestPage.current = null;
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('pagehide', pause);
      window.removeEventListener('pageshow', visibility);
    };
  }, [read]);

  const older = nextHistoryCursor(history);
  return <><div className="ferro-diag__history" aria-label="只读历史">
    <div className="ferro-home__card-title">
      <h3>最近 17 分钟记录</h3>
      <button className="ferro-overview__button" type="button" disabled={status === 'loading'}
        onClick={() => requestPage.current?.(null)}>读取最新记录</button>
    </div>
    <p role="status">{notice || (history && status !== 'loading' ? (history.freshness === 'fresh'
      ? '以下是设备逐秒历史。缺测不补零，也不会用现在的值回填。'
      : history.freshness === 'stale' ? '设备没有连续上报，空窗仍标为缺测。'
        : '当前记录尚未取得逐秒样本。') : diagnosticMessage(status))}</p>
    {history?.startedMs != null && <p>当前记录进程从{sinceBoot(history.startedMs)}开始；之前的数据未知。</p>}
    {history && history.next !== null && older === null &&
      <p>设备未提供可确认的记录进程身份，只显示本页，不与较早的记录拼接。</p>}
    {history && history.rows.length > 0 && <div className="ferro-diag__scroll">
      <table>
        <thead><tr><th scope="col">设备启动时间</th><th scope="col">记录</th><th scope="col">ZCAM 已用表槽</th></tr></thead>
        <tbody>
          {[...history.rows].reverse().map((row) => <tr key={row.bin}>
            <td>{sinceBoot(row.observedMs ?? row.bin * 1000)}</td>
            <td>{ROW[historyRowState(row, history.startedMs)]}</td>
            <td>{row.used ?? '未知'}</td>
          </tr>)}
        </tbody>
      </table>
    </div>}
    {!!history?.events.length && <section aria-label="观测到的硬件代际变化">
      <h4>硬件代际变化</h4>
      <ul>{history.events.map((event) => <li key={event.sequence}>
        {sinceBoot(event.observedMs)}：{event.from} → {event.to}
      </li>)}</ul>
      <p className="ferro-diag__hint">仅记录观察到的变化，不推断重置或故障。</p>
    </section>}
    {older !== null &&
      <button className="ferro-overview__button" type="button" disabled={status === 'loading'}
        onClick={() => requestPage.current?.(older)}>查看更多较早记录</button>}
  </div>
  {latest && <AppsCurrent evidence={apps} />}
  </>;
}
