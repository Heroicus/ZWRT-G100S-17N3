// SPDX-License-Identifier: GPL-2.0-only
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { GROUPS, href, route } from '../src/navigation.mjs';
import { ask, dashboard, networkSnapshot, packageSnapshot } from '../src/device.mjs';
import { servicePlan, preview, terminal, transaction } from '../src/network.mjs';

test('six real navigation groups with optional independent sections and no external redirect', () => {
  assert.deepEqual(GROUPS.map(([_,title]) => title), ['总览','网络','无线','光纤与电视','诊断','系统']);
  assert.deepEqual(route(href('system','store')).section,'store');
  assert.equal(route(href('diagnosis','bad')).section,'checks');
  for (const url of ['', 'https://example.test', '#//example.test', '#/network/wan/more']) {
    assert.equal(route(url).group,'overview');
  }
});

test('native revision zero reports observed values, never a configurable WAN or a whole internet verdict', () => {
  assert.deepEqual(dashboard({ schema:1,revision:'0',status:'ready',data:{uptime_seconds:0} }),{uptime:0});
  for (const data of [{}, { uptime_seconds:-5 }, { uptime_seconds:1e11 }, { uptime_seconds:'0' }]) {
    assert.equal(dashboard({ schema:1,revision:'0',status:'ready',data }),null);
  }
  const status = {schema:1,revision:'0',status:'ready',data:{wan:{up:true,protocol:'pppoe'},services:[]}};
  assert.deepEqual(networkSnapshot(status),{revision:null,services:null,wan:{up:true,protocol:'pppoe'}});
  assert.equal(networkSnapshot({...status,data:{wan:{up:null,protocol:'pppoe'}}}),null);
  assert.equal(networkSnapshot({...status,status:'unavailable'}),null);
  assert.equal(networkSnapshot({...status,status:'unknown',data:{wan:{up:null,protocol:null}}}).wan.up,null);
});

test('package inventory and signed feed are not interchangeable', () => {
  const frame = {schema:1,revision:'0',status:'ready',data:{inventory:'present',feed:'unknown',
    offset:0,limit:2,total:1,items:[{name:'test-fixture',version:'1.0-r3',arch:'noarch',kind:'app'}]}};
  assert.equal(packageSnapshot(frame).items[0].installed,'1.0-r3');
  assert.equal(packageSnapshot({...frame,status:'unavailable'}),null);
  assert.equal(packageSnapshot({...frame,data:{...frame.data,feed:'verified'}}),null);
  assert.equal(packageSnapshot({...frame,data:{...frame.data,items:[{name:'<svg>',...frame.data.items[0],kind:'arbitrary'}]}}),null);
});

test('admin scope gates both method groups including callbacks after revocation', async () => {
  const scope = new AbortController(), signal = new AbortController().signal;
  const calls = [];
  const request = (allowed, status) => ({
    revoked:scope.signal, authorize:(m)=>allowed.includes(m),
    invoke:async (m) => { calls.push(m);return {status,data:{}}; }
  });
  assert.deepEqual(await ask(null,'dashboard_get',undefined,signal,dashboard),{kind:'unavailable'});
  assert.deepEqual(await ask(request(['network_get'],200),'network_apply',{},signal,(x)=>x),{kind:'unavailable'});
  assert.deepEqual(await ask(request(['network_get'],401),'network_get',{},signal,networkSnapshot),{kind:'unauthenticated'});
  assert.deepEqual(await ask(request(['network_get'],403),'network_get',{},signal,networkSnapshot),{kind:'forbidden'});
  const pending = ask({
    revoked:scope.signal, authorize:()=>true,
    invoke:async()=>{ scope.abort();return {status:200,data:{}}; }
  },'network_get',{},signal,(x)=>x);
  assert.deepEqual(await pending,{kind:'unavailable'});
  assert.deepEqual(calls,['network_get','network_get']);
});

test('two independent PPPoE plans can share a VLAN; there is no plaintext credential field', () => {
  const p = { mode:'pppoe',vlan:'35',routeTable:'201',name:'fw_wan_a',credential:'line01',share:'same-fiber' };
  const q = { ...p,routeTable:'202',name:'fw_wan_b',credential:'line02' };
  assert.deepEqual(servicePlan([p,q]).map(({vlan,route_table,credential_id})=>[vlan,route_table,credential_id]),
    [[35,201,'line01'],[35,202,'line02']]);
  assert.equal(servicePlan([p,{...q,credential:p.credential}]),null);
  assert.equal(servicePlan([p,{...q,routeTable:p.routeTable}]),null);
  const bridge = servicePlan([{ mode:'bridge',vlan:'110',name:'fw_tv',port:'lan2',credential:'never-sent' }])[0];
  assert.deepEqual(bridge,{name:'fw_tv',mode:'bridge',vlan:110,port:'lan2'});
});

test('preview and transaction correlate; timeout or unmatched generation cannot succeed', () => {
  assert.equal(preview({plan_id:'a',expected_revision:'11',changes:['change']},'10'),null);
  assert.equal(transaction({transaction_id:'wrong',state:'committed',revision:'11'},'a'),null);
  const x = transaction({transaction_id:'a',state:'committed',revision:'11'},'a');
  const wanted = [{name:'fw_wana',mode:'dhcp',vlan:11}];
  const frame = {revision:'11',services:wanted};
  assert.equal(terminal(x,'10',frame,wanted),'committed');
  assert.equal(terminal({...x,state:'awaiting_confirmation'},'10',frame,wanted),null);
  assert.equal(terminal(x,'10',{...frame,revision:'10'},wanted),null);
  assert.equal(terminal(x,'10',{...frame,services:[]},wanted),null);
  assert.equal(terminal({...x,state:'restored',revision:'10'},'10',{revision:'10',services:[]},wanted),'restored');
});
