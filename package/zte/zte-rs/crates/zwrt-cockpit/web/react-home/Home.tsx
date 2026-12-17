// SPDX-License-Identifier: GPL-2.0-only
import { useSyncExternalStore } from 'react';
import type { HomeConnection } from './connection';
import { HOME_ACTIONS, type HomeAction, type Tone } from './model';
import { DashboardIcon } from './DashboardIcons';
import { Card, CardContent, CardDescription, CardHeader, CardTitle, PageHeading } from './DashboardPrimitives';
import { interfaceAvailability } from './wan-outlet';
import { ActiveApplications } from './ActiveApplications';

export interface CockpitNavigation {
  readonly navigate: (action: HomeAction) => void;
}

function StatePill({ tone, label }: { tone: Tone; label: string }) {
  return <span className="ferro-home__pill" data-tone={tone}>{label}</span>;
}

function SummaryItem({ glyph, title, tone, label }: {
  glyph: 'fiber' | 'network' | 'wireless'; title: string; tone: Tone; label: string;
}) {
  return <li>
    <DashboardIcon glyph={glyph} />
    <span>{title}</span>
    <StatePill tone={tone} label={label} />
  </li>;
}

function PanelLink({ children, onAction }: { children: string; onAction: () => void }) {
  return <button type="button" className="ferro-dash__quiet" onClick={onAction}>
    {children}<DashboardIcon glyph="arrow" />
  </button>;
}

export function CockpitHome({ connection, navigate }: CockpitNavigation & { connection: HomeConnection }) {
  const view = useSyncExternalStore(connection.subscribe, connection.getSnapshot);
  return <>
    <PageHeading title="网络总览" description="先看接入状态，再查看流量、设备和下一步。" />
    <section className="ferro-dash__status-strip" aria-label="接入状态">
      <ul>
        <SummaryItem glyph="fiber" title="光纤接入" tone={view.pon.tone} label={view.pon.label} />
        <SummaryItem glyph="network" title="WAN 接口" tone={view.wanTone} label={view.wanLabel} />
        <SummaryItem glyph="wireless" title="无线" tone="neutral" label="未知" />
      </ul>
      <a className="ferro-dash__history-shortcut" href="/diagnosis#history">刚才卡过？</a>
    </section>
    <div className="ferro-dash__home-grid">
      <Card id="home-line" className="ferro-dash__home-panel">
        <CardHeader><div className="ferro-dash__card-label"><DashboardIcon glyph="fiber" /><CardTitle>线路与光路</CardTitle></div></CardHeader>
        <CardContent>
          <dl aria-label="光模块实测功率">
            <div><dt>接收功率</dt><dd>{view.optRx === null ? '未知' : view.optRx.toFixed(2) + ' dBm'}</dd></div>
            <div><dt>发送功率</dt><dd>{view.optTx === null ? '未知' : view.optTx.toFixed(2) + ' dBm'}</dd></div>
          </dl>
          <dl aria-label="出口接口观测">
            {view.outlet ? <div><dt>{view.outlet.name}</dt><dd>{view.wanLabel} · {interfaceAvailability(view.outlet)}</dd></div>
              : <div><dt>WAN 接口上报</dt><dd>未知</dd></div>}
          </dl>
          <div className="ferro-dash__home-actions">
            <PanelLink onAction={() => navigate('pon')}>光纤详情</PanelLink>
            <PanelLink onAction={() => navigate('wan')}>宽带上网</PanelLink>
          </div>
        </CardContent>
      </Card>
      <section id="home-next" className="ferro-home__notice ferro-dash__notice" data-tone={view.tone}
        aria-label="下一步检查" aria-live="polite">
        <span className="ferro-dash__tile-icon"><DashboardIcon glyph="notice" /></span>
        <div><h2>{view.headline}</h2><p>{view.next}</p>
          {view.pon.code === 'loss' || view.pon.code === 'waiting'
            ? <PanelLink onAction={() => navigate('pon')}>检查光路</PanelLink> : null}
        </div>
      </section>
      <Card id="home-traffic" className="ferro-dash__home-panel">
        <CardHeader>
          <div><CardTitle>流量</CardTitle><CardDescription>当前上下行速率与最近变化。</CardDescription></div>
          <StatePill tone="neutral" label="未知" />
        </CardHeader>
        <CardContent>
          <dl className="ferro-dash__rates" aria-label="实时流量">
            <div><dt>下行速率</dt><dd>未知</dd></div>
            <div><dt>上行速率</dt><dd>未知</dd></div>
          </dl>
          <div className="ferro-dash__traffic-empty">
            <span className="ferro-dash__tile-icon"><DashboardIcon glyph="diagnosis" /></span>
            <strong>暂无可核实的实时流量</strong>
            <p>暂不显示趋势或累计用量；未知不等于零。</p>
          </div>
        </CardContent>
      </Card>
      <Card id="home-wireless" className="ferro-dash__home-panel">
        <CardHeader>
          <div className="ferro-dash__card-label"><DashboardIcon glyph="wireless" /><CardTitle>无线</CardTitle></div>
          <StatePill tone="neutral" label="未知" />
        </CardHeader>
        <CardContent><p className="ferro-home__hint">尚未取得无线运行状态，不代表无线已关闭。</p>
          <PanelLink onAction={() => navigate('wifi')}>查看无线设置</PanelLink>
        </CardContent>
      </Card>
      <Card id="home-devices" className="ferro-dash__home-panel">
        <CardHeader>
          <div className="ferro-dash__card-label"><DashboardIcon glyph="devices" /><CardTitle>在线设备</CardTitle></div>
          <StatePill tone="neutral" label="未知" />
        </CardHeader>
        <CardContent><p className="ferro-home__hint">暂未取得设备上报，当前在线数量未知。</p>
          <PanelLink onAction={() => navigate('clients')}>查看无线设备</PanelLink>
        </CardContent>
      </Card>
      <ActiveApplications observations={null} />
    </div>
    <details className="ferro-home__card ferro-dash__shortcuts">
      <summary><DashboardIcon glyph="shortcuts" />常用入口</summary>
      <div className="ferro-dash__shortcut-list">
        {(['settings', 'wifi', 'clients', 'maintenance'] as const).map((action) => (
          <button type="button" key={action} onClick={() => navigate(action)}>{HOME_ACTIONS[action].title}</button>
        ))}
      </div>
    </details>
  </>;
}
