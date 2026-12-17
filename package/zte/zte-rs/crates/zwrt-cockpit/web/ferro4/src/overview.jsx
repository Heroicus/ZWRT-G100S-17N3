// SPDX-License-Identifier: GPL-2.0-only
import React from 'react';
import { dashboard, METHODS, networkSnapshot } from './device.mjs';
import { href } from './navigation.mjs';
import { Card, Facts, Pill, useRead, summary } from './shared.jsx';

export const PHASE = { up:'接口已建立',down:'接口未建立',pending:'建立中',teardown:'断开中' };

export const WAN_PROTOCOL = { pppoe:'PPPoE 拨号',dhcp:'DHCP 自动获取',static:'静态 IPv4',none:'未指定' };
export function outlet({ wan } = {}) {
  return wan?.up === true ? '接口已建立' : wan?.up === false ? '接口未建立' : null;
}
function duration(seconds) {
  if (seconds == null) return null;
  const d = Math.floor(seconds / 86400), h = Math.floor(seconds / 3600) % 24;
  const m = Math.floor(seconds / 60) % 60;
  return d ? d + ' 天 ' + h + ' 小时' : h ? h + ' 小时 ' + m + ' 分钟' : m + ' 分钟';
}
export function Dashboard({ transport }) {
  const read = useRead(transport,METHODS.dashboard,dashboard);
  const line = useRead(transport,METHODS.network,networkSnapshot);
  const value = read.kind === 'ready' ? read.value : null;
  const wan = line.kind === 'ready' ? line.value : null;
  return <>
    <section className="status-strip" aria-label="接入状态">
      <div>光纤接入 <Pill /></div>
      <div>WAN 接口 <Pill>{outlet(wan ?? undefined)}</Pill></div>
      <div>无线 <Pill /></div>
    </section>
    <Card title="下一步检查" className="notice" action={<a className="action" href={href('diagnosis','checks')}>刚才卡过？</a>}>
      <p role="status">{wan?.wan ? '已读取接口状态，尚未验证互联网是否连通。'
        : read.kind === 'ready' ? '已读取设备运行状态，其余信息正在等待可信上报。' : summary(read)}</p>
    </Card>
    <div className="panels">
      <Card title="实时流量" description="设备实际记录的上下行速率。">
        <Facts values={ [['下行',null],['上行',null]] }/>
      </Card>
      <Card title="线路与光路" description="光功率和接口状态各自独立。">
        <Facts values={ [['接收光功率',null],['发送光功率',null],['当前 WAN 协议',WAN_PROTOCOL[wan?.wan?.protocol]]] }/>
        <div className="actions"><a href={href('fiber','optics')}>查看光路</a><a href={href('network','wan')}>宽带上网</a></div>
      </Card>
      <Card title="在线设备" description="仅展示设备上报；未知不是零。">
        <Facts values={ [['当前在线',null]] }/><a href={href('wireless','clients')}>无线设备</a>
      </Card>
      <Card title="活跃应用" description="查看应用和关联设备。">
        <p className="unknown">未取得设备授权的应用活动记录。</p>
      </Card>
      <Card title="设备运行">
        <Facts values={ [['自开机运行',duration(value?.uptime)]] }/>
      </Card>
    </div>
  </>;
}
