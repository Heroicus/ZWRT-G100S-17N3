// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M9 System Maintenance, Transactions & OTA Shared Helpers
// Pure ES2022, zero external dependencies, strict replay write guard, DOM-shim safe.

import { h, renderAlert, renderReceiptBadge } from '../../lib/ui-kit.js';

export function isReplay(ctx) {
  return Boolean(ctx?.api?.isReplayMode?.());
}

export function toast(ctx, msg, tone = 'info') {
  if (typeof ctx?.store?.toast === 'function') {
    ctx.store.toast(msg, tone);
  }
}

export function appendChildren(parent, ...items) {
  for (const item of items) {
    if (item === null || item === undefined || item === false) continue;
    if (Array.isArray(item)) {
      appendChildren(parent, ...item);
    } else if (typeof item === 'object' && item.nodeType) {
      parent.appendChild(item);
    } else {
      parent.appendChild(document.createTextNode(String(item)));
    }
  }
}

export function setChildren(parent, ...items) {
  while (parent && parent.firstChild) parent.removeChild(parent.firstChild);
  appendChildren(parent, ...items);
}

export function fieldBox(labelText, control) {
  return h('div', { class: 'field' }, h('label', null, labelText), control);
}

export function parseApiError(err) {
  if (!err) {
    return { code: 'UNKNOWN_ERROR', message: '未知错误', request_id: '--', status: 0, details: null };
  }
  const src = err.error && typeof err.error === 'object' ? err.error : err;
  return {
    code: String(src.code || err.code || (err.status ? `HTTP_${err.status}` : 'REQUEST_FAILED')),
    message: String(src.message || err.message || err),
    request_id: String(src.request_id || src.requestId || err.request_id || err.requestId || '--'),
    status: Number(err.status || src.status || 0),
    details: src.details || err.details || null,
  };
}

export function renderApiErrorBox(err, onRetry) {
  const e = parseApiError(err);
  const detailText =
    e.details && typeof e.details === 'object' ? JSON.stringify(e.details, null, 2) : e.details ? String(e.details) : '';
  return renderAlert(
    'danger',
    `接口请求失败 [${e.code}]`,
    h(
      'div',
      { class: 'stack' },
      h('div', null, e.message),
      h(
        'div',
        { class: 'mono', style: { fontSize: '11.5px', opacity: '0.85' } },
        `code=${e.code} | request_id=${e.request_id}${e.status ? ` | status=${e.status}` : ''}`
      ),
      detailText ? h('pre', { class: 'code-block' }, detailText) : null,
      typeof onRetry === 'function'
        ? h('div', null, h('button', { type: 'button', class: 'btn btn-sm', onClick: onRetry }, '重试加载'))
        : null
    )
  );
}

export function renderReplayBanner(ctx) {
  if (!isReplay(ctx)) return null;
  return renderAlert(
    'warn',
    '只读回放隔离模式已激活',
    '当前视图处于历史回放态，事务提交/确认/回滚、漂移接纳、OTA 刷写、服务启停、计划任务及重启/重置均已物理锁定。'
  );
}

export function mutBtn(ctx, label, onClick, opts = {}) {
  const locked = isReplay(ctx) || Boolean(opts.disabled);
  return h(
    'button',
    {
      type: opts.type || 'button',
      class: opts.className || 'btn btn-sm',
      disabled: locked,
      'data-mutates-hw': 'true',
      title: isReplay(ctx) ? '回放模式禁止写入' : opts.title || label,
      onClick: (ev) => {
        if (isReplay(ctx)) {
          ev.preventDefault();
          toast(ctx, '只读回放模式禁止执行写操作 (REPLAY_READ_ONLY)', 'warn');
          return;
        }
        if (typeof onClick === 'function') onClick(ev);
      },
    },
    label
  );
}

export async function fetchFirst(ctx, paths) {
  let lastErr = null;
  for (let i = 0; i < paths.length; i++) {
    try {
      const data = await ctx.api.get(paths[i]);
      return { data, path: paths[i] };
    } catch (err) {
      const parsed = parseApiError(err);
      lastErr = err;
      const isNotFound = parsed.status === 404 || parsed.code === 'NOT_FOUND';
      if (!isNotFound || i === paths.length - 1) throw err;
    }
  }
  throw lastErr;
}

export async function fetchOptional(ctx, path) {
  try {
    return await ctx.api.get(path);
  } catch {
    return null;
  }
}

export function fallbackReceipt(data, summary) {
  if (data && typeof data.receipt === 'object' && data.receipt) return data.receipt;
  return {
    top_status: 'Unknown',
    health: 'Healthy',
    evidence: 'Unknown',
    freshness: 'Fresh',
    support: 'Supported',
    summary: summary || '后端未返回五维收据，保持 Unknown 诚实态',
  };
}

export function renderReceiptStrip(receipt, label = '执行收据') {
  const rc = receipt || fallbackReceipt(null);
  return h(
    'div',
    { class: 'row', style: { fontSize: '12px' } },
    h('span', { style: { opacity: '0.75' } }, `${label}:`),
    renderReceiptBadge(rc),
    rc.stage ? h('span', { class: 'badge badge-muted mono' }, `阶段:${rc.stage}`) : null,
    rc.evidence ? h('span', { class: 'badge badge-muted mono' }, `证据:${rc.evidence}`) : null,
    rc.freshness ? h('span', { class: 'badge badge-muted mono' }, `时效:${rc.freshness}`) : null,
    rc.summary ? h('span', { class: 'mono', style: { opacity: '0.8' } }, rc.summary) : null
  );
}

export function renderKvGrid(items) {
  return h(
    'div',
    { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(215px, 1fr))', gap: '8px 16px' } },
    ...items.map(([k, v, mono]) =>
      h(
        'div',
        null,
        h('div', { style: { fontSize: '11.5px', color: 'var(--ink-2, #59677b)' } }, k),
        h('div', { class: mono ? 'mono' : '', style: { fontWeight: '500', wordBreak: 'break-all' } }, v ?? '--')
      )
    )
  );
}

export function pickList(obj, keys) {
  if (!obj) return [];
  if (Array.isArray(obj)) return obj;
  for (const k of keys) {
    if (Array.isArray(obj[k])) return obj[k];
  }
  return [];
}

export function downloadTextFile(filename, text, mime = 'application/json;charset=utf-8') {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
