// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useState, useSyncExternalStore, type ReactElement } from 'react';
import { Account } from './Account';
import { DashboardShell, PageHeading, Surface } from './DashboardPrimitives';
import { FlightHistory } from './FlightHistory';
import { readNative, XRAY_ROUTE } from './native-read';
import { createHomeConnection, type HomeClock } from './connection';
import { LocalNetworkSettings } from './LocalNetworkSettings';
import type { HomeView, Tone } from './model';
import { diagnosisTime, NAVIGATION, type DiagnosisTime, type ProductScreen } from './navigation';
import { PluginMarket } from './PluginMarket';
import { SectionLinks, useCurrentSection } from './ProductNavigation';
import { interfaceAvailability } from './wan-outlet';
import { WanProfiles } from './WanProfiles';

const clock: HomeClock = {
  now: () => performance.now(),
  after(delay, fn) {
    const timer = window.setTimeout(fn, delay);
    return () => window.clearTimeout(timer);
  },
};

function useAccess(): HomeView {
  const [connection] = useState(() => createHomeConnection(
    (signal) => readNative(XRAY_ROUTE, signal), clock,
  ));
  useEffect(() => {
    const sync = () => connection.setActive(!document.hidden);
    const pause = () => connection.setActive(false);
    document.addEventListener('visibilitychange', sync);
    window.addEventListener('pagehide', pause);
    window.addEventListener('pageshow', sync);
    sync();
    return () => {
      document.removeEventListener('visibilitychange', sync);
      window.removeEventListener('pagehide', pause);
      window.removeEventListener('pageshow', sync);
      connection.dispose();
    };
  }, [connection]);
  return useSyncExternalStore(connection.subscribe, connection.getSnapshot);
}

function StatusPill({ label, tone = 'neutral' }: { label: string; tone?: Tone }) {
  return <span className="ferro-home__pill" data-tone={tone}>{label}</span>;
}

function Facts({ label, values }: {
  label: string;
  values: readonly { name: string; value: string }[];
}) {
  return <dl className="ferro-product__facts" aria-label={label}>
    {values.map(({ name, value }) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}
  </dl>;
}

function power(value: number | null): string {
  return value === null ? '未知' : value.toFixed(2) + ' dBm';
}

function Network() {
  const live = useAccess();
  return <>
    <div className="ferro-product__pair">
      <WanProfiles access={live} />
      <LocalNetworkSettings />
    </div>
    <div className="ferro-product__pair">
      <Surface id="ports" title="网口与 VLAN">
        <p className="ferro-product__status"><StatusPill label="未知" /></p>
        <p>暂无可核实的端口分配、VLAN 或生效状态。</p>
        <p className="ferro-diag__hint">涉及管理网口或共享光路时，需先确认影响范围和恢复路径。</p>
      </Surface>
      <Surface id="multiwan" title="多宽带">
        <p className="ferro-product__status"><StatusPill label="切换策略未知" /></p>
        <p>多条宽带连接可以共用一条光纤；独立拨号不等于自动叠加带宽，也不等于已配置主备切换。</p>
        <p className="ferro-product__actions"><a href="#wan">查看连接与出口状态</a></p>
      </Surface>
    </div>
    <Surface id="firewall" title="防火墙与端口转发">
      <p className="ferro-product__status"><StatusPill label="规则状态未知" /></p>
      <p>只有设备授权的规则回读才能区分托管规则与第三方规则。当前不提供修改。</p>
      <p className="ferro-product__actions"><a href="/net#card-firewall">工程防火墙书签（只读）</a></p>
    </Surface>
  </>;
}

function Wireless() {
  return <>
    <div className="ferro-product__pair">
      <Surface id="wifi" title="名称与密码">
        <p className="ferro-product__status"><StatusPill label="无线状态未知" /></p>
        <p>没有经核实的无线配置回读。本页不显示密码字段或修改表单。</p>
      </Surface>
      <Surface id="guests" title="访客">
        <p className="ferro-product__status"><StatusPill label="访客状态未知" /></p>
        <p>未取得访客网络状态，不能据此判断它已经关闭。</p>
      </Surface>
    </div>
    <div className="ferro-product__pair">
      <Surface id="clients" title="无线设备">
        <p className="ferro-product__status"><StatusPill label="在线终端未知" /></p>
        <p>暂无设备授权的无线关联记录。</p>
        <p className="ferro-product__actions"><a href="/wifi#card-wifi-sta">工程终端书签（只读）</a></p>
      </Surface>
      <Surface id="advanced" title="高级">
        <details>
          <summary>信道、频宽、MLO 和漫游</summary>
          <p>改变这些参数可能短暂中断无线连接。取得射频和驱动证据后才显示可用选项。</p>
        </details>
      </Surface>
    </div>
  </>;
}

function Fiber() {
  const live = useAccess();
  return <>
    <Surface id="optics" title="光路">
      <p className="ferro-product__status" role="status">
        光纤接入 <StatusPill label={live.pon.label} tone={live.pon.tone} />
      </p>
      <Facts label="光模块实测功率" values={[
        { name: '接收功率', value: power(live.optRx) },
        { name: '发送功率', value: power(live.optTx) },
      ]} />
      <p className="ferro-diag__hint">这里只显示有效实测。收到光不等于业务已就绪。</p>
      <p className="ferro-product__actions"><a href="/pon#card-pon-opt">工程光路书签（只读）</a></p>
    </Surface>
    <div className="ferro-product__pair">
      <Surface id="fttr" title="FTTR">
        <p className="ferro-product__status"><StatusPill label="下行设备未知" /></p>
        <p>未取得 FTTR 回读。网口连通不代表下行光设备已纳管。</p>
      </Surface>
      <Surface id="iptv" title="IPTV">
        <p className="ferro-product__status"><StatusPill label="业务状态未知" /></p>
        <p>实际业务绑定和组播转发尚未核实。软件桥存在不等于电视业务已通。</p>
      </Surface>
    </div>
  </>;
}

function DiagnosisNow() {
  const live = useAccess();
  return <div id="now">
    <h3>现在</h3>
    <p role="status">{live.headline}</p>
    <p>{live.next}</p>
    <Facts label="当前接入线索" values={[
      { name: '光路', value: live.pon.label },
      { name: 'WAN 接口阶段', value: live.wanLabel },
      ...(live.outlet ? [{ name: '出口接口', value: live.outlet.name },
        { name: '设备上报', value: interfaceAvailability(live.outlet) }] : []),
    ]} />
    <p className="ferro-diag__hint">仅凭这些线索，不能判断终端延迟的根因。</p>
    <p className="ferro-product__actions"><a href="/fiber#optics">检查光路</a><a href="/network#wan">检查宽带</a></p>
  </div>;
}

function Diagnosis() {
  const [time, setTime] = useState<DiagnosisTime>(() => diagnosisTime(location.hash));
  const history = time === 'history';
  useEffect(() => {
    function followHash(): void {
      setTime((prior) => diagnosisTime(location.hash, prior));
    }
    window.addEventListener('hashchange', followHash);
    return () => window.removeEventListener('hashchange', followHash);
  }, []);
  return <>
    <Surface id="checks" title="网络诊断">
      <nav className="ferro-section-nav" aria-label="网络诊断时间视图">
        <a href="#now" aria-current={!history ? 'location' : undefined} onClick={() => setTime('now')}>现在</a>
        <a href="#history" aria-current={history ? 'location' : undefined} onClick={() => setTime('history')}>最近 17 分钟</a>
      </nav>
      {history ? <div id="history"><FlightHistory read={readNative} /></div> : <DiagnosisNow />}
    </Surface>
    <div className="ferro-product__pair">
      <Surface id="hardware" title="硬件加速与 X-Ray">
        <p>分别查看实时硬件证据与工程拓扑。</p>
        <p className="ferro-product__actions">
          <a href="/observations">实时硬件加速证据</a><a href="/xray#card-xray-pipe">X-Ray 工程拓扑（只读）</a>
        </p>
      </Surface>
      <Surface id="lab" title="Ferro Lab">
        <p className="ferro-product__status"><StatusPill label="当前不可运行" /></p>
        <p>暂无可信设备测量和实验权限。本页不会用路由器测速代替终端实测，也不会启动策略变更。</p>
      </Surface>
    </div>
  </>;
}

function System() {
  const section = useCurrentSection('system');
  useEffect(() => {
    // A hash target may be mounted only after navigation from the other view.
    if (section) document.getElementById(section.id)?.scrollIntoView();
  }, [section]);
  // The signed catalogue does not yet have a session-bound HTTP carrier.
  if (section?.id === 'store') return <PluginMarket page={null} />;
  return <>
    <Account />
    <div className="ferro-product__pair">
      <Surface id="backup" title="备份恢复">
        <p className="ferro-product__status"><StatusPill label="恢复入口未接通" /></p>
        <p>诊断摘要不是备份，不能恢复配置或密码。</p>
        <p className="ferro-product__actions"><a href="/rescue">独立救援指引</a></p>
      </Surface>
      <Surface id="firmware" title="固件">
        <p className="ferro-product__status"><StatusPill label="签名预检未接通" /></p>
        <p>当前页面不接收固件文件。</p>
        <p className="ferro-product__actions"><a href="/upgrade#firmware">固件升级说明</a></p>
      </Surface>
    </div>
    <div className="ferro-product__pair">
      <Surface id="maintenance" title="日志维护">
        <p>只有取得明确维护权限后，才可执行设备操作。</p>
        <p className="ferro-product__actions"><a href="/maintenance#diagnostics">去敏诊断与维护</a></p>
      </Surface>
      <Surface id="extensions" title="扩展">
        <p className="ferro-product__status"><StatusPill label="运行状态未知" /></p>
        <p className="ferro-product__actions"><a href="#store">插件市场</a></p>
      </Surface>
    </div>
  </>;
}

const pages = {
  network: { View: Network, description: '查看宽带接入、局域网和网口。' },
  wireless: { View: Wireless, description: '查看无线、访客网络和在线设备。' },
  fiber: { View: Fiber, description: '核对光纤接入、FTTR 和电视业务。' },
  diagnosis: { View: Diagnosis, description: '检查目前的连接，或回看刚才的异常。' },
  system: { View: System, description: '查看设备账号、救援、固件和维护入口。' },
} satisfies Record<ProductScreen, { View: () => ReactElement; description: string }>;

export function ProductPages({ page }: { page: ProductScreen }) {
  const { View, description } = pages[page];
  return <DashboardShell active={page}>
    <PageHeading title={NAVIGATION[page].title} description={description} />
    <SectionLinks page={page} />
    <div className="ferro-product__stack"><View /></div>
  </DashboardShell>;
}
