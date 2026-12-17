// SPDX-License-Identifier: GPL-2.0-only
export const GROUPS = [
  ['overview','总览','overview',[]],
  ['network','网络','network',[['wan','宽带上网'],['lan','局域网与地址分配'],['ports','网口与 VLAN'],['multiwan','多宽带'],['firewall','防火墙与端口转发']]],
  ['wireless','无线','wireless',[['wifi','名称与密码'],['guests','访客网络'],['clients','无线设备'],['advanced','高级设置']]],
  ['fiber','光纤与电视','fiber',[['optics','光路状态'],['fttr','全光组网'],['iptv','IPTV 与电视口']]],
  ['diagnosis','诊断','diagnosis',[['checks','网络诊断'],['hardware','硬件加速'],['lab','智能调优']]],
  ['system','系统','system',[['store','插件市场'],['account','账号与安全'],['backup','备份与恢复'],['firmware','固件升级'],['maintenance','日志与维护']]],
];

export function href(group, section = '') {
  return '#/' + group + (section ? '/' + section : '');
}

export function route(hash) {
  const m = /^#\/([a-z]+)(?:\/([a-z]+))?$/.exec(hash);
  const item = GROUPS.find(([id]) => id === m?.[1]) ?? GROUPS[0];
  const section = item[3].find(([id]) => id === m?.[2])?.[0] ?? item[3][0]?.[0] ?? '';
  return { group: item[0], title: item[1], icon: item[2], section, sections: item[3] };
}
