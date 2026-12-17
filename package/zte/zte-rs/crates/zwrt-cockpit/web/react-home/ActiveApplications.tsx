// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useRef, useState } from 'react';
import { DashboardIcon } from './DashboardIcons';
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from './DashboardPrimitives';

export interface ApplicationActivity {
  readonly id: string;
  readonly name: string;
  readonly devices: number | null;
  // Optional, already authorized display aliases; not MAC addresses or IPs.
  readonly terminalLabels?: readonly string[];
  readonly bytes: number | null;
  readonly hits: number | null;
}

// Only consumed after owner/recency validation by a caller. The current
// production transport has no such source; Home always supplies null.
export type ApplicationObservations = readonly ApplicationActivity[] | null;

const count = new Intl.NumberFormat('zh-CN');
const measured = (n: number | null, unit = '') =>
  n !== null && Number.isSafeInteger(n) && n >= 0 ? count.format(n) + unit : '未知';

export function ActiveApplications({ observations }: { observations: ApplicationObservations }) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const selected = selectedId === null ? undefined : observations?.find(({ id }) => id === selectedId);
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (selected && !dialog.open) dialog.showModal();
    if (!selected && dialog.open) dialog.close();
  }, [selected]);

  return <Card id="apps" aria-labelledby="ferro-apps-title" className="ferro-dash__apps">
    <CardHeader>
      <div><CardTitle id="ferro-apps-title">活跃应用</CardTitle>
        <CardDescription>查看最近活跃的应用与流量。</CardDescription></div>
      <CardAction><a className="ferro-dash__button" href="/cgi-bin/luci/admin/status/apps">全部应用<DashboardIcon glyph="arrow" /></a></CardAction>
    </CardHeader>
    <CardContent>
      {observations === null ? <div className="ferro-dash__empty">
        <span className="ferro-dash__tile-icon"><DashboardIcon glyph="apps" /></span>
        <div><strong>暂未取得可核实的应用活动</strong>
          <p>可在原管理界面登录后查看应用详情、关联设备和流量。本页不会用示例或零值代替实测。</p>
          <a href="/cgi-bin/luci/admin/zwrt-home">打开原管理页 → 活跃应用</a>
        </div>
      </div> : observations.length === 0 ? <p className="ferro-home__hint">这份状态未报告活跃应用。</p>
        : <ul className="ferro-dash__app-grid">
          {observations.map((entry) => <li key={entry.id}>
            <button type="button" onClick={() => setSelectedId(entry.id)} aria-haspopup="dialog">
              <span className="ferro-dash__tile-icon"><DashboardIcon glyph="apps" /></span>
              <span>{entry.name}</span>
            </button>
          </li>)}
        </ul>}
      <dialog ref={dialogRef} aria-labelledby="ferro-app-dialog-title"
        className="ferro-dash__app-dialog" onClose={() => setSelectedId(null)}>
        <h2 id="ferro-app-dialog-title">实时应用活动</h2>
        {selected && <>
          <p>{selected.name}</p>
          <dl><div><dt>活跃终端</dt><dd>{measured(selected.devices)}</dd></div>
            <div><dt>累计识别流量</dt><dd>{measured(selected.bytes, ' B')}</dd></div>
            <div><dt>命中数</dt><dd>{measured(selected.hits)}</dd></div></dl>
          {selected.terminalLabels && selected.terminalLabels.length > 0 && <>
            <h3>关联设备</h3>
            <ul>{selected.terminalLabels.map((label, index) => <li key={index}>{label}</li>)}</ul>
          </>}
          <form method="dialog" className="ferro-product__actions">
            <a href="/cgi-bin/luci/admin/status/apps">前往应用流量统计</a>
            <button type="submit">关闭</button>
          </form>
        </>}
      </dialog>
    </CardContent>
  </Card>;
}
