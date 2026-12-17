// SPDX-License-Identifier: GPL-2.0-only
import { useEffect, useState, type ReactNode } from 'react';
import { Surface } from './DashboardPrimitives';
import { HelpHint } from './HelpHint';
import { NativeSelect } from './NativeSelect';
import type { HomeView } from './model';
import { interfaceAvailability, WAN_PHASE } from './wan-outlet';
import {
  addWanDraftRow, editWanDraftRow, emptyWanDraft, removeWanDraftRow,
  validDraftName, validDraftVlan, WAN_MODES, type WanDraftRow, type WanMode,
} from './wan-profiles';

const modeNotes: Record<WanMode, string> = {
  pppoe: '每条连接单独拨号。能否并行开通、账号和业务 VLAN 要由运营商确认。',
  'dhcp-client': '由上游给这条 WAN 分配地址，不是给局域网设备分配地址的 DHCP 服务。',
  'bridge-to-port': '只桥接这一条业务到经核实的专用 LAN 口，不选择管理口、不改整机模式或其他业务的防火墙。',
};

function PlanField({ id, label, hint, children }: { id: string; label: string; hint: string; children: ReactNode }) {
  return <div>
    <div className="ferro-dash__card-label">
      <label htmlFor={id}>{label}</label>
      <HelpHint id={id + '-help'} label={label + '说明'}>{hint}</HelpHint>
    </div>
    {children}
  </div>;
}

function DraftRow({ row, edit, remove }: {
  row: WanDraftRow;
  edit: (changes: Partial<Omit<WanDraftRow, 'id'>>) => void;
  remove: () => void;
}) {
  const id = 'wan-plan-row-' + row.id;
  const nameOk = validDraftName(row.name);
  const vlanOk = validDraftVlan(row.vlan);
  return <section id={id} aria-labelledby={id + '-title'}>
    <h4 id={id + '-title'}>计划连接 {row.id}</h4>
    <div className="ferro-inline-form">
      <PlanField id={id + '-name'} label="计划名（选填）" hint="只用于分辨本页的草稿条目。">
        <input id={id + '-name'} type="text" size={14} autoComplete="off" spellCheck={false} value={row.name}
          aria-invalid={!nameOk} aria-describedby={!nameOk ? id + '-name-error' : undefined}
          onChange={(event) => edit({ name: event.currentTarget.value })} />
      </PlanField>
      <PlanField id={id + '-mode'} label="连接方式" hint={modeNotes[row.mode]}>
        <NativeSelect id={id + '-mode'} value={row.mode} onChange={(event) => {
          const value = event.currentTarget.value;
          if (Object.hasOwn(WAN_MODES, value)) edit({ mode: value as WanMode });
        }}>
          {Object.entries(WAN_MODES).map(([value, name]) => <option value={value} key={value}>{name}</option>)}
        </NativeSelect>
      </PlanField>
      <PlanField id={id + '-vlan'} label="业务 VLAN（选填）"
        hint="可留空，或填 1–4094。同一个 VLAN 可记入多条草稿，不表示运营商已允许共用。">
        <input id={id + '-vlan'} type="text" inputMode="numeric" size={6} autoComplete="off" value={row.vlan}
          aria-invalid={!vlanOk} aria-describedby={!vlanOk ? id + '-vlan-error' : undefined}
          onChange={(event) => edit({ vlan: event.currentTarget.value })} />
      </PlanField>
    </div>
    {!nameOk && <p id={id + '-name-error'} className="ferro-diag__hint">计划名只用文字、数字、空格、连字符或下划线。</p>}
    {!vlanOk && <p id={id + '-vlan-error'} className="ferro-diag__hint">业务 VLAN 留空，或填 1–4094 的整数。</p>}
    {row.mode === 'bridge-to-port' && <p className="ferro-diag__hint">草稿不指定真实端口。</p>}
    <button type="button" onClick={remove} aria-label={'移除计划连接 ' + row.id}>移除此条</button>
  </section>;
}

function ChangePreparation() {
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState(emptyWanDraft);
  useEffect(() => {
    function clear() {
      setDraft(emptyWanDraft());
      setOpen(false);
    }
    function visibility() {
      if (document.hidden) clear();
    }
    function restore(event: PageTransitionEvent) {
      if (event.persisted) clear();
    }
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('pagehide', clear);
    window.addEventListener('pageshow', restore);
    return () => {
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('pagehide', clear);
      window.removeEventListener('pageshow', restore);
    };
  }, []);
  return <details open={open} onToggle={(event) => {
    const visible = event.currentTarget.open && !document.hidden;
    setOpen(visible);
    if (!visible) setDraft(emptyWanDraft());
  }}>
    <summary>规划多条宽带连接（不应用）</summary>
    {open && <div id="wan-plan">
      <p>仅本页草稿，不保存、不发送、不应用。请勿填真实业务名、账号或口令。</p>
      <div className="ferro-dash__card-label">
        <p role="status">草稿共 {draft.rows.length} 条</p>
        <HelpHint id="wan-plan-help" label="草稿使用说明">收起、切页或隐藏时清空。这里只核对格式，尚未核实运营商开通、
          线路支持、专用口或管理口冲突，也未核实配置能否回退。</HelpHint>
      </div>
      {draft.rows.map((row) => <DraftRow key={row.id} row={row}
        edit={(changes) => setDraft((prior) => editWanDraftRow(prior, row.id, changes))}
        remove={() => setDraft((prior) => removeWanDraftRow(prior, row.id))} />)}
      <p className="ferro-product__actions">
        <button type="button" onClick={() => setDraft(addWanDraftRow)}>添加计划连接</button>
      </p>
    </div>}
  </details>;
}

export function WanProfiles({ access }: { access: HomeView }) {
  const { outlet } = access;
  return <Surface id="wan" title="宽带上网">
    <p className="ferro-product__status ferro-dash__card-label">
      接入光纤 <HelpHint id="wan-pon-help" label="接入光纤说明">同一根光纤可承载多条独立宽带连接。是否可并行拨号，取决于运营商与实际开通的业务。</HelpHint>
      <span className="ferro-home__pill" data-tone={access.pon.tone}>{access.pon.label}</span>
    </p>
    <section aria-labelledby="wan-services-title">
      <div className="ferro-dash__card-label">
        <h3 id="wan-services-title">已配置的宽带连接</h3>
        <HelpHint id="wan-services-help" label="宽带配置说明">设备未提供可信配置清单，无法确认连接方式，也不能新增、修改或移除设备的宽带配置。</HelpHint>
      </div>
      <p className="ferro-product__status">业务数、拨号数未知 · 暂不可配置</p>
    </section>
    <section id="wan-outlet" aria-labelledby="wan-outlet-title">
      <div className="ferro-dash__card-label">
        <h3 id="wan-outlet-title">出口接口观测</h3>
        <HelpHint id="wan-outlet-help" label="出口接口说明">这里显示设备报告的逻辑接口阶段和可用标记，不能用来计算已配置的宽带连接数。</HelpHint>
      </div>
      <p className="ferro-product__status" role="status">{outlet
        ? <><span className="ferro-home__pill" data-tone="neutral">{WAN_PHASE[outlet.state]}</span>
          {' '}{outlet.name} · {interfaceAvailability(outlet)}</>
        : '未知'}</p>
      <p className="ferro-diag__hint">非拨号或公网状态。</p>
    </section>
    <p className="ferro-product__actions"><a href="/diagnosis#now">检查接入</a><a href="/fiber#optics">查看光路</a>
      <a href="/net#card-pppoe-wan">原工程拨号书签</a></p>
    <ChangePreparation />
  </Surface>;
}
