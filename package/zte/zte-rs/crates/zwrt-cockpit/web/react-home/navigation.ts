// SPDX-License-Identifier: GPL-2.0-only
export const NAVIGATION = {
  overview: { href: '/', title: '总览', sections: [] },
  network: { href: '/network', title: '网络', sections: [
    { id: 'wan', title: '宽带上网' }, { id: 'lan', title: '局域网与地址分配' },
    { id: 'ports', title: '网口与 VLAN' }, { id: 'multiwan', title: '多宽带' },
    { id: 'firewall', title: '防火墙与端口转发' },
  ] },
  wireless: { href: '/wireless', title: '无线', sections: [
    { id: 'wifi', title: 'Wi‑Fi 名称与密码' }, { id: 'guests', title: '访客网络' },
    { id: 'clients', title: '无线设备' }, { id: 'advanced', title: '高级无线' },
  ] },
  fiber: { href: '/fiber', title: '光纤与电视', sections: [
    { id: 'optics', title: '光路状态' }, { id: 'fttr', title: '全光组网' }, { id: 'iptv', title: 'IPTV 与电视口' },
  ] },
  diagnosis: { href: '/diagnosis', title: '诊断', sections: [
    { id: 'checks', title: '网络诊断' },
    { id: 'hardware', title: '硬件加速与 X‑Ray' }, { id: 'lab', title: 'Ferro Lab 调优实验' },
  ] },
  system: { href: '/system', title: '系统', sections: [
    { id: 'account', title: '账号与安全' }, { id: 'backup', title: '备份与恢复' },
    { id: 'firmware', title: '固件升级' }, { id: 'maintenance', title: '日志与维护' },
    { id: 'extensions', title: '扩展管理' }, { id: 'store', title: '插件市场' },
  ] },
} as const;

/** Public landing page; not a primary management screen or auth endpoint. */
export function isLoginPath(path: string): boolean {
  return path === '/login' || path === '/login/' || path === '/login.html';
}

export type Screen = keyof typeof NAVIGATION;
export type ProductScreen = Exclude<Screen, 'overview'>;

export function productScreen(path: string): ProductScreen | null {
  switch (path) {
    case '/network': case '/network/':
    case '/settings': case '/settings/': case '/settings.html': return 'network';
    case '/wireless': case '/wireless/': return 'wireless';
    case '/fiber': case '/fiber/': return 'fiber';
    case '/diagnosis': case '/diagnosis/': return 'diagnosis';
    case '/system': case '/system/': return 'system';
    default: return null;
  }
}

export type DiagnosisTime = 'now' | 'history';

export function diagnosisTime(hash: string, prior: DiagnosisTime = 'now'): DiagnosisTime {
  if (hash === '#history') return 'history';
  if (!hash || hash === '#now' || hash === '#checks') return 'now';
  return prior;
}
