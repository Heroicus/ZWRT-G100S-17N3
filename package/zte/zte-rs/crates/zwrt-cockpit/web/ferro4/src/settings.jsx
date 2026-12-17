// SPDX-License-Identifier: GPL-2.0-only
import React, { useEffect, useRef, useState } from 'react';
import { ask, networkSnapshot, packageSnapshot, METHODS } from './device.mjs';
import { href } from './navigation.mjs';
import { Card, Facts, Hint, useRead, summary } from './shared.jsx';
import { PHASE, WAN_PROTOCOL, outlet } from './overview.jsx';
import { preview, servicePlan, terminal, transaction, WAN } from './network.mjs';

const newService = () => ({ name:'', mode:'pppoe', vlan:'', routeTable:'', credential:'',share:'',port:'' });
const names = {
  pending:'等待设备处理', applying:'设备正在应用', awaiting_confirmation:'等待设备确认',
  revoked:'当前操作授权已失效', restored:'尚未核对回滚读回', committed:'尚未核对保存读回', unknown:'结果未确认',
};
function Wan({ transport }) {
  const initial = useRead(transport,METHODS.network,networkSnapshot);
  const [fresh,setFresh] = useState(null);
  const [rows,setRows] = useState([]);
  const [plan,setPlan] = useState(null);
  const [ticket,setTicket] = useState(null);
  const [message,setMessage] = useState('');
  const [busy,setBusy] = useState(false);
  const pending = useRef(null);
  const snapshot = initial.kind === 'ready' ? (fresh ?? initial.value) : null;
  const capable = (verb) => !!transport && !transport.revoked?.aborted && transport.authorize(verb);
  const edit = !!snapshot?.revision && capable('network_preview');

  useEffect(() => {
    const clear = () => {
      pending.current?.abort();
      pending.current = null;
      setRows([]);
      setPlan(null);
      setTicket(null);
      setFresh(null);
      setMessage('');
      setBusy(false);
    };
    const hide = () => { if (document.hidden) clear(); };
    document.addEventListener('visibilitychange',hide);
    window.addEventListener('pagehide',clear);
    transport?.revoked?.addEventListener('abort',clear,{once:true});
    return () => {
      pending.current?.abort();
      pending.current = null;
      document.removeEventListener('visibilitychange',hide);
      window.removeEventListener('pagehide',clear);
      transport?.revoked?.removeEventListener('abort',clear);
    };
  }, [transport]);

  async function act(work) {
    if (pending.current || document.hidden) return;
    const op = new AbortController();
    pending.current = op;
    setBusy(true);
    try { await work(op.signal); } finally {
      if (pending.current === op) { pending.current = null;setBusy(false); }
    }
  }
  function update(index,key,value) {
    setRows((r)=>r.map((x,i)=>i === index ? { ...x,[key]:value } : x));
    setPlan(null);
  }
  function prepare() {
    const services = servicePlan(rows);
    if (!edit || ticket || !services) { setMessage('请检查连接名、VLAN 和该模式所需的字段。');return; }
    const head = snapshot.revision;
    void act(async (signal) => {
      const result = await ask(transport,'network_preview',{expected_revision:head,services},signal,
        (body)=>preview(body,head));
      if (signal.aborted) return;
      setPlan(result.kind === 'ready' ? { ...result.value, services } : null);
      setMessage(result.kind === 'ready' ? '仅已预览，设备尚未修改。' : summary(result));
    });
  }
  function apply() {
    if (!plan || !snapshot || plan.revision !== snapshot.revision || ticket || !capable('network_apply')) return;
    const candidate = plan;
    setPlan(null); // Never send the same consumed or uncertain plan again.
    void act(async (signal)=>{
      const reply = await ask(transport,'network_apply',{ plan_id:candidate.id,expected_revision:candidate.revision },signal,transaction);
      if (signal.aborted) return;
      if (reply.kind !== 'ready') {
        setTicket({ id:null, state:'unknown', candidate });
        setMessage('未取得有效事务回执。请先核对设备，不会自动重试。');
        return;
      }
      setTicket({ ...reply.value,candidate });
      setMessage(names[reply.value.state]);
    });
  }
  function inspect(verb) {
    if (!ticket?.id || !capable(verb)) return;
    const selected = ticket;
    void act(async (signal)=>{
      const reply = await ask(transport,verb,{transaction_id:selected.id},signal,
        (body)=>transaction(body,selected.id));
      if (signal.aborted) return;
      if (reply.kind !== 'ready') { setMessage(summary(reply));return; }
      setTicket({ ...reply.value,candidate:selected.candidate });
      setMessage(names[reply.value.state]);
      if (!['committed','restored'].includes(reply.value.state)) return;
      const verified = await ask(transport,METHODS.network,undefined,signal,networkSnapshot);
      if (signal.aborted) return;
      if (verified.kind !== 'ready') { setMessage('暂未取得该事务的配置读回。');return; }
      const result = terminal(reply.value,selected.candidate.revision,verified.value,selected.candidate.services);
      if (!result) { setMessage('设备读回不匹配。暂不能确认结果。');return; }
      setFresh(verified.value);setTicket(null);setRows([]);
      setMessage(result === 'committed' ? '保存并应用已确认。' : '已确认恢复原配置。');
    });
  }
  return <Card title="宽带上网" description="区分设备已确认配置与尚未应用的修改。">
    {snapshot ? <div className="stack">
      <Facts values={snapshot.wan ? [['当前 WAN 协议',WAN_PROTOCOL[snapshot.wan.protocol]],['接口观测',outlet(snapshot)]]
        : [['已确认配置版本',snapshot.revision]] }/>
      {snapshot.services?.length === 0 && <p>已读取的配置没有宽带连接。</p>}
      {snapshot.services?.map((s) => <div className="subcard" key={s.name}>
        <h3>{s.name}</h3><Facts values={ [['连接方式',WAN[s.mode]],['业务 VLAN',s.vlan],['接口观测',PHASE[s.stage]]] }/>
      </div>)}
    </div> : <p className="unknown" role="status">{summary(initial)}</p>}
    <Hint label="宽带接入说明">支持 PPPoE、DHCP 自动获取和桥接。单根光纤共用业务 VLAN，须由运营商分别开通。链路已建立不等于公网可用。</Hint>
    {!edit && <p className="unknown">当前没有已核实的配置授权，无法保存或应用。</p>}
    {edit && !ticket && <div className="stack">
      {rows.map((r,i)=><div className="subcard" key={i}><h3>计划连接 {i+1}</h3>
        <div className="field-row">
          <label>连接名<input maxLength={27} autoComplete="off" disabled={busy} value={r.name} onChange={(e)=>update(i,'name',e.target.value)}/></label>
          <label>连接方式<select disabled={busy} value={r.mode} onChange={(e)=>update(i,'mode',e.target.value)}>
            {Object.entries(WAN).map(([k,label])=><option value={k} key={k}>{label}</option>)}
          </select></label>
          <label>业务 VLAN<input inputMode="numeric" maxLength={4} disabled={busy} value={r.vlan} onChange={(e)=>update(i,'vlan',e.target.value)}/></label>
          {r.mode !== 'bridge' && <label>独立路由表<input inputMode="numeric" maxLength={10} disabled={busy} value={r.routeTable} onChange={(e)=>update(i,'routeTable',e.target.value)}/></label>}
          {r.mode === 'pppoe' && <>
            <label>设备已预配的凭据编号<input autoComplete="off" maxLength={64} disabled={busy} value={r.credential} onChange={(e)=>update(i,'credential',e.target.value)}/></label>
            <label>运营商已预配共享组（选填）<input autoComplete="off" maxLength={64} disabled={busy} value={r.share} onChange={(e)=>update(i,'share',e.target.value)}/></label>
          </>}
          {r.mode === 'bridge' && <label>专用 LAN 口<input maxLength={64} disabled={busy} value={r.port} onChange={(e)=>update(i,'port',e.target.value)}/></label>}
        </div>
        <button type="button" className="button" disabled={busy} onClick={()=>{setRows(rows.filter((_,i2)=>i2!==i));setPlan(null);}}>移除计划</button>
      </div>)}
      <div className="actions">
        <button type="button" className="button" disabled={busy || rows.length >= 8} onClick={()=>{setRows([...rows,newService()]);setPlan(null);}}>添加连接</button>
        {rows.length > 0 && <button type="button" className="button" disabled={busy} onClick={prepare}>预览更改</button>}
      </div>
      {plan && <div className="subcard">
        <h3>设备返回的变更预览</h3>
        <ul>{plan.changes.map((l,i)=><li key={i}>{l}</li>)}</ul>
        {capable('network_apply') && <button type="button" className="button primary-action" disabled={busy} onClick={apply}>保存并应用</button>}
      </div>}
    </div>}
    {ticket?.id && <div className="actions">
      {capable('network_status') && <button type="button" className="button" disabled={busy} onClick={()=>inspect('network_status')}>核对事务状态</button>}
      {capable('network_revert') && ['awaiting_confirmation','applying','pending'].includes(ticket.state) &&
        <button type="button" className="button" disabled={busy} onClick={()=>inspect('network_revert')}>请求恢复</button>}
    </div>}
    {message && <p role="status">{message}</p>}
  </Card>;
}

function Plugins({ transport }) {
  const [offset,setOffset] = useState(0);
  const request = React.useMemo(()=>({ offset, limit:16 }),[offset]);
  const read = useRead(transport,METHODS.packages,packageSnapshot,request);
  const catalog = read.kind === 'ready' ? read.value : null;
  return <Card title="插件市场" description="查询本机安装清单与已验签的软件源。">
    {catalog ? <>
      <Facts values={ [['本机清单',catalog.inventory === 'present' ? '已读取' : null],['软件源',catalog.feed === 'verified' ? '签名已核验' : null]] }/>
      {catalog.items.length === 0 && <p className="unknown">{catalog.inventory === 'unknown' && catalog.feed === 'unknown' ? '设备尚未报告可信目录。' : '当前目录没有条目。'}</p>}
      {catalog.items.map((p) => <details key={p.name} className="subcard"><summary>{p.name}</summary>
        <Facts values={ [['本机版本',p.installed ?? (catalog.inventory === 'present' ? '未安装' : null)],
          ['架构',p.arch],['软件源版本',null]] }/>
      </details>)}
      {(catalog.offset > 0 || catalog.offset + catalog.items.length < catalog.total) && <nav className="actions" aria-label="软件清单翻页">
        {catalog.offset > 0 && <button type="button" className="button" onClick={()=>setOffset(Math.max(0,offset-catalog.limit))}>上一页</button>}
        {catalog.offset + catalog.items.length < catalog.total && <button type="button" className="button" onClick={()=>setOffset(offset+catalog.limit)}>下一页</button>}
      </nav>}
    </> : <p className="unknown" role="status">{summary(read)}</p>}
    <p className="unknown">签名通过不等于依赖兼容或允许安装。当前未接通可信安装通道。</p>
  </Card>;
}

function Diagnostics({ transport }) {
  const r = useRead(transport,METHODS.network,networkSnapshot);
  const [history,setHistory] = useState(false);
  return <Card title="网络诊断" description="状态和历史在一个页面，不用当前数据补历史。">
    <div className="actions" aria-label="时间范围">
      <button type="button" className="button" aria-pressed={!history} onClick={()=>setHistory(false)}>现在</button>
      <button type="button" className="button" aria-pressed={history} onClick={()=>setHistory(true)}>最近 17 分钟</button>
    </div>
    {history ? <p className="unknown">暂未取得授权的历史记录。</p> : r.kind === 'ready'
      ? <Facts values={ [['WAN 接口',outlet(r.value)],['当前 WAN 协议',WAN_PROTOCOL[r.value.wan?.protocol]]] }/>
      : <p className="unknown" role="status">{summary(r)}</p>}
    <div className="actions"><a href={href('fiber','optics')}>看光路</a><a href={href('network','wan')}>看宽带</a></div>
  </Card>;
}
const unavailable = {
  lan:'未取得可确认的局域网地址与分配配置。',
  ports:'未取得实际网口和 VLAN 的分配记录。',
  multiwan:'可在宽带上网中查看各连接；不能从单路连通推断其他线路或切换策略。',
  firewall:'尚未取得本机规则回读。',
  wifi:'未取得设备配置。不会展示密钥、占位开关或未授权修改。',
  guests:'未取得访客网络状态，不等于已关闭。',
  advanced:'未取得当前无线能力与高级参数。',
  optics:'未取得接入光和功率的实际测量，不显示猜测值。',
  clients:'未取得设备授权的无线关联记录。',
  fttr:'未取得全光从设备运行状态。',
  iptv:'未取得电视业务桥接与组播状态。',
  hardware:'暂无已核实的加速运行数据。',
  lab:'设备尚未提供可验证的策略与恢复授权。',
  account:'此处不提供可绕过设备认证的登录入口。',
  backup:'未接通备份与恢复。运行摘要不能用作备份。',
  firmware:'未接通签名验证与设备升级，本页不接收固件文件。',
  maintenance:'未取得设备授权的维护记录。',
};
export default function Settings({ current,transport }) {
  const id = current.section;
  if (id === 'wan') return <Wan transport={transport}/>;
  if (id === 'store') return <Plugins transport={transport}/>;
  if (id === 'checks') return <Diagnostics transport={transport}/>;
  return <Card title={current.sections.find(([key])=>key === id)?.[1] ?? current.title}>
    <p className="unknown">{unavailable[id] ?? '尚未取得设备证据。'}</p>
    {id === 'multiwan' && <a href={href('network','wan')}>查看宽带连接</a>}
  </Card>;
}
