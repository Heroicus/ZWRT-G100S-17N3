// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useState } from 'react';
import { applyDiagnostics, hardwareShare, liveDiagnostics, readDiagnostics, type DiagnosticsSnapshot } from './diagnostics';
import { diagnosticMessage, diagnosticStatus, type DiagnosticStatus, type ReadDiagnostic } from './diagnostic-read';
import { ProductNavigation, ProductToolbar } from './ProductNavigation';
import type { XrayResponse } from './connection';
import { XRAY_ROUTE } from './native-read';

const EMPTY: DiagnosticsSnapshot = { conntrack: null, zcam: null, boot: null };

export function HardwareDiagnostics({ read }: { read: ReadDiagnostic }) {
  const [live, setLive] = useState(EMPTY);
  const [liveStatus, setLiveStatus] = useState<DiagnosticStatus>('loading');

  useEffect(() => {
    let epoch = 0;
    let original = EMPTY;
    let request: AbortController | undefined;
    let timer: number | undefined;
    let expiryTimer: number | undefined;
    let paused = true;

    function updateExpiry(snapshot: DiagnosticsSnapshot): void {
      window.clearTimeout(expiryTimer);
      const now = performance.now();
      setLive(liveDiagnostics(snapshot, now));
      const times = [snapshot.conntrack?.expiresAt ?? 0, snapshot.zcam?.expiresAt ?? 0].filter((end) => end > now);
      if (times.length) {
        expiryTimer = window.setTimeout(() => updateExpiry(snapshot),
          Math.max(1, Math.ceil(Math.min(...times) - now)));
      }
    }
    function pause(): void {
      paused = true;
      epoch++;
      request?.abort();
      request = undefined;
      window.clearTimeout(timer);
      window.clearTimeout(expiryTimer);
      original = EMPTY;
      setLive(EMPTY);
      setLiveStatus('loading');
    }
    async function poll(activeEpoch: number): Promise<void> {
      if (paused || request || activeEpoch !== epoch) return;
      const ctrl = new AbortController();
      request = ctrl;
      const started = performance.now();
      let result: XrayResponse;
      try { result = await read(XRAY_ROUTE, ctrl.signal); }
      catch { result = { status: 0, data: null }; }
      if (paused || ctrl.signal.aborted || activeEpoch !== epoch) return;
      request = undefined;
      const status = diagnosticStatus(result);
      const next = status === 'available' ? readDiagnostics(result.data, started, performance.now()) : EMPTY;
      original = applyDiagnostics(next, original);
      updateExpiry(original);
      setLiveStatus(status);
      if (status !== 'denied') {
        timer = window.setTimeout(() => { void poll(activeEpoch); }, original.zcam ? 900 : 1800);
      }
    }
    function visibility(): void {
      if (document.hidden) {
        if (!paused) pause();
      } else if (paused) {
        paused = false;
        void poll(++epoch);
      }
    }
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('pagehide', pause);
    window.addEventListener('pageshow', visibility);
    visibility();
    return () => {
      pause();
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('pagehide', pause);
      window.removeEventListener('pageshow', visibility);
    };
  }, [read]);

  const ct = live.conntrack;
  const chip = live.zcam;
  return <>
    <ProductToolbar />
    <div className="ferro-home ferro-product">
      <ProductNavigation active="diagnosis" />
      <section className="ferro-home__content">
        <header className="ferro-home__header">
          <h1>硬件加速</h1>
          <p>{diagnosticMessage(liveStatus)}</p>
        </header>
        <div className="ferro-home__checks ferro-product__hardware" aria-label="实时硬件证据">
          <article className="ferro-home__card">
            <h2>硬件卸载连接</h2>
            <dl>
              <div><dt>硬件连接</dt><dd>{ct?.hardware ?? '未知'}</dd></div>
              <div><dt>总连接</dt><dd>{ct?.total ?? '未知'}</dd></div>
              <div><dt>硬件连接占比</dt><dd>{hardwareShare(ct)}</dd></div>
            </dl>
            <p className="ferro-diag__hint">{ct?.total === 0 ? '本次完整记录无连接，无法计算占比。' : '这是连接数口径，不表示流量比例。'}</p>
          </article>
          <article className="ferro-home__card">
            <h2>ZCAM 表槽占用</h2>
            <dl>
              <div><dt>已用 / 容量</dt><dd>{chip ? chip.used + ' / ' + chip.capacity : '未知'}</dd></div>
              <div><dt>硬件代际</dt><dd>{chip?.hardwareGeneration ?? '未知'}</dd></div>
            </dl>
            <p className="ferro-diag__hint">表槽占用不等于活跃流数或冲突次数。</p>
          </article>
        </div>
        <p><a href="/xray#card-xray-pipe">X-Ray 工程视图</a> · <a href="/diagnosis#history">最近 17 分钟</a> ·
          <a href="/maintenance#diagnostics">导出诊断摘要</a></p>
      </section>
    </div>
  </>;
}
