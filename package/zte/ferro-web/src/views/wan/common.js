// SPDX-License-Identifier: GPL-2.0-only
// Clean WAN shared helpers (zero jargon)

import { clearEl, renderAlert } from '../../lib/ui-kit.js';

export function renderErrorBox(title, err) {
  return renderAlert('danger', title, String(err?.message || err || '请求失败'));
}

export { clearEl };

const DIAL_ERR = {
  PEER_NOT_RESPONDING: '运营商宽带服务器无响应',
  LOST_CARRIER: '底层物理链路中断',
  DEVICE_CLAIM_FAILED: '物理设备被占用冲突',
  NOT_FOUND: '网络接口未注册',
  AUTH_FAILED: '宽带账号或密码认证失败',
  USER_REQUEST: '链路已断开或手动下线',
  NO_DEVICE: '底层物理设备未就绪',
  CONNECT_FAILED: '拨号建链失败',
  PEER_DEAD: '对端无响应（LCP 保活超时）',
  TIMEOUT: '拨号协商超时',
  PROTOCOL_NOT_SUPPORTED: '协议模块不支持',
};

export function parseErrors(raw) {
  const out = [];
  for (const item of Array.isArray(raw) ? raw : [raw]) {
    const code = String(typeof item === 'string' ? item : item?.code || item?.error || item?.message || '').trim();
    if (!code) continue;
    const label = Object.hasOwn(DIAL_ERR, code) ? DIAL_ERR[code] : item.message || code;
    const detail = item.subsystem ? `${code} [${item.subsystem}]` : code;
    out.push({ code, text: label === code ? detail : `${label} (${detail})`,
      label: typeof item === 'string' || label === code ? label : `${label} (${code})` });
  }
  return out;
}
