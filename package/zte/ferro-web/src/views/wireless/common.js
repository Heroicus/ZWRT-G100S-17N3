// FerroOS 4.0 M5 Wireless & FTTR Domain — Shared View Helpers (Zero External Dependencies)
import { h, renderAlert, renderReceiptBadge } from '../../lib/ui-kit.js';

export function clearNode(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

export function isReplay(ctx) {
  return Boolean(
    ctx?.api?.isReplayMode?.() ||
      ctx?.store?.getState?.()?.viewMode === 'replay' ||
      (typeof document !== 'undefined' && document.documentElement?.getAttribute?.('data-mode') === 'replay')
  );
}

export function getBoardContext(ctx) {
  const st = ctx?.store?.getState?.() || {};
  const b = ctx?.board || st.overview?.board || {};
  return {
    board_id: b.board_id || st.overview?.board_id || st.capabilities?.board_id || 'unknown',
    compatible: b.compatible || st.overview?.compatible || st.capabilities?.compatible || 'unknown',
    capabilities: b.capabilities || st.capabilities || b || {},
  };
}

export function parseApiError(err) {
  const payload = err?.payload || err?.body || err?.data || err?.response || {};
  const code = err?.code || payload?.code || (err?.status === 409 ? 'CONFLICT' : 'REQUEST_FAILED');
  const message =
    err?.message || payload?.message || (typeof err === 'string' ? err : '后端请求失败');
  const requestId = err?.request_id || err?.requestId || payload?.request_id || '--';
  const status = err?.status || err?.httpStatus || payload?.status || null;
  const details = err?.details || payload?.details || null;
  return { code: String(code), message: String(message), request_id: String(requestId), status, details };
}

export function renderApiError(err, onRetry) {
  const e = parseApiError(err);
  const meta = [`错误码: ${e.code}`, e.status ? `HTTP ${e.status}` : null, `request_id: ${e.request_id}`]
    .filter(Boolean)
    .join(' · ');
  const nodes = [
    h('div', null, e.message),
    h('div', { class: 'mono', style: { fontSize: '12px', marginTop: '4px', opacity: '0.88' } }, meta),
  ];
  if (e.details && typeof e.details === 'object' && Object.keys(e.details).length > 0) {
    nodes.push(
      h(
        'pre',
        {
          class: 'mono code-block',
          style: { fontSize: '11.5px', marginTop: '6px', padding: '8px', borderRadius: '6px', overflowX: 'auto' },
        },
        JSON.stringify(e.details, null, 2)
      )
    );
  }
  if (typeof onRetry === 'function') {
    nodes.push(
      h(
        'div',
        { style: { marginTop: '8px' } },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: onRetry }, '重试加载')
      )
    );
  }
  return renderAlert('danger', `接口异常 [${e.code}]`, h('div', null, ...nodes));
}

export function renderReplayBanner() {
  return renderAlert(
    'warn',
    '只读回放模式（Replay Mode）',
    '当前正在检视黑匣子历史快照，本域全部射频保存、单射频重载、SSID/Mesh/漫游配置与 FTTR 开光写操作已禁用；请切回实时态后再变更。'
  );
}

export function renderReceiptBar(receipt, label = '执行收据') {
  if (!receipt || typeof receipt !== 'object') return null;
  const dims = [
    receipt.stage ? `阶段: ${receipt.stage}` : null,
    receipt.health ? `健康: ${receipt.health}` : null,
    receipt.evidence ? `证据: ${receipt.evidence}` : null,
    receipt.freshness ? `时效: ${receipt.freshness}` : null,
    receipt.support ? `板型支持: ${receipt.support}` : null,
    receipt.hw_programmed !== undefined ? `硬件写入: ${receipt.hw_programmed}` : null,
  ].filter(Boolean);
  return h(
    'div',
    {
      class: 'receipt-bar',
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        gap: '8px',
        padding: '8px 10px',
        borderRadius: '6px',
        border: '1px solid var(--border-subtle, #e6ebf2)',
        background: 'var(--bg-alt, #f8fafc)',
        fontSize: '12px',
      },
    },
    h('strong', null, label),
    renderReceiptBadge(receipt),
    dims.length > 0 ? h('span', { class: 'mono', style: { opacity: '0.85' } }, dims.join(' | ')) : null,
    receipt.summary ? h('span', { style: { flexBasis: '100%', opacity: '0.9' } }, receipt.summary) : null
  );
}

export function notify(ctx, message, tone = 'info') {
  if (typeof ctx?.store?.toast === 'function') {
    ctx.store.toast(message, tone);
  }
}

export function writeButton(ctx, attrs, ...children) {
  const replay = isReplay(ctx);
  const disabled = Boolean(replay || attrs?.disabled);
  const origClick = attrs?.onClick;
  return h(
    'button',
    {
      type: 'button',
      ...attrs,
      disabled,
      'data-mutates-hw': 'true',
      title: replay ? '只读回放模式下禁止写操作' : attrs?.title,
      onClick: (ev) => {
        if (isReplay(ctx)) {
          ev?.preventDefault?.();
          notify(ctx, '只读回放模式下禁止写操作', 'warn');
          return;
        }
        if (attrs?.disabled) return;
        if (typeof origClick === 'function') return origClick(ev);
      },
    },
    ...children
  );
}

export function openConfirmModal(ctx, { title, body, actions = [] }) {
  if (typeof ctx?.store?.openModal === 'function') {
    const close = () => ctx.store.closeModal?.();
    const footer = h(
      'div',
      { class: 'row', style: { justifyContent: 'flex-end', gap: '8px' } },
      ...actions.map((act) =>
        h(
          'button',
          {
            type: 'button',
            class: `btn ${act.primary ? 'btn-primary' : act.danger ? 'btn-danger' : ''}`.trim(),
            onClick: () => {
              const keepOpen = act.onClick?.(close);
              if (keepOpen !== false) close();
            },
          },
          act.label
        )
      )
    );
    ctx.store.openModal(title, body, footer);
    return close;
  }
  if (typeof document === 'undefined') return () => {};
  const backdrop = h('div', {
    class: 'modal-backdrop',
    role: 'dialog',
    'aria-modal': 'true',
    style: {
      position: 'fixed',
      inset: '0',
      zIndex: '9999',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      background: 'var(--bg-backdrop, rgba(15, 23, 42, 0.45))',
      padding: '16px',
    },
  });
  const close = () => backdrop.remove?.();
  const dialog = h(
    'div',
    { class: 'modal' },
    h('div', { class: 'modal-head' }, h('h3', null, title), h('button', { type: 'button', class: 'btn btn-sm', onClick: close }, '关闭')),
    h('div', { class: 'modal-body' }, body),
    h(
      'div',
      { class: 'modal-foot' },
      ...actions.map((act) =>
        h(
          'button',
          {
            type: 'button',
            class: `btn ${act.primary ? 'btn-primary' : act.danger ? 'btn-danger' : ''}`.trim(),
            onClick: () => {
              const keepOpen = act.onClick?.(close);
              if (keepOpen !== false) close();
            },
          },
          act.label
        )
      )
    )
  );
  backdrop.appendChild(dialog);
  backdrop.addEventListener('click', (ev) => {
    if (ev.target === backdrop) close();
  });
  document.body?.appendChild?.(backdrop);
  return close;
}

export function openSideDrawer(ctx, { title, body, subtitle = '' }) {
  if (typeof ctx?.store?.openDrawer === 'function') {
    ctx.store.openDrawer(title, body, { subtitle });
    return () => ctx.store.closeDrawer?.();
  }
  if (typeof document === 'undefined') return () => {};
  const backdrop = h('div', { class: 'backdrop' });
  const close = () => backdrop.remove?.();
  const panel = h(
    'aside',
    { class: 'drawer', role: 'dialog', 'aria-modal': 'true' },
    h(
      'div',
      { class: 'drawer-head' },
      h('h3', null, title),
      h('button', { type: 'button', class: 'btn btn-sm', onClick: close }, '关闭')
    ),
    h('div', { class: 'drawer-body' }, body)
  );
  backdrop.appendChild(panel);
  backdrop.addEventListener('click', (ev) => {
    if (ev.target === backdrop) close();
  });
  document.body?.appendChild?.(backdrop);
  return close;
}

export async function apiGetFirst(ctx, paths) {
  let lastErr = null;
  for (let i = 0; i < paths.length; i++) {
    try {
      return await ctx.api.get(paths[i]);
    } catch (err) {
      lastErr = err;
      const e = parseApiError(err);
      if (i + 1 < paths.length && (e.status === 404 || e.code === 'NOT_FOUND')) continue;
      throw err;
    }
  }
  throw lastErr;
}
