// SPDX-License-Identifier: GPL-2.0-only
// Clean WAN shared helpers (zero jargon)

import { h, renderAlert } from '../../lib/ui-kit.js';

export function renderErrorBox(title, err) {
  return renderAlert('danger', title, String(err?.message || err || '请求失败'));
}

export function clearEl(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}
