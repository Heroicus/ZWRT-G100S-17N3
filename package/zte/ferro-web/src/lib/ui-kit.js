// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Clean UI Kit & Shared Formatting Helpers (zero external dependencies).

import { renderForgeCheckSvg, renderNavIconSvg } from './icons.js';
import { h, clearEl } from './dom.js';

export { h, clearEl };

export function renderField(label, control, hint) {
  return h('div', { class: 'field' }, h('label', null, label), control, hint ? h('small', { class: 'hint' }, hint) : null);
}

export function renderSelect(options, current, attrs, extraLabel) {
  const value = String(current ?? '');
  const sel = h('select', { class: 'select', ...attrs });
  for (const [key, label] of options) {
    sel.appendChild(h('option', { value: String(key), selected: String(key) === value }, label));
  }
  if (value && extraLabel && !options.some(([key]) => String(key) === value)) {
    sel.appendChild(h('option', { value, selected: true }, extraLabel(value)));
  }
  if (current != null) sel.value = value;
  return sel;
}

export function renderSwitchRow(title, description, control, tag = 'label') {
  return h(tag, { class: 'switch-row' },
    h('div', null, h('div', { class: 'switch-title' }, title), description ? h('div', { class: 'hint' }, description) : null),
    control);
}

export function renderButton(label, cls, onClick, attrs) {
  return h('button', { type: 'button', class: cls ? `btn ${cls}` : 'btn', onClick, ...attrs }, label);
}

export function renderModalActions(ctx, ...actions) {
  return h('div', { class: 'row' }, renderButton('取消', '', () => ctx.store.closeModal()), ...actions);
}

export function renderPasswordToggle(input, cls = 'icon-btn', onToggle) {
  const button = h('button', { type: 'button', class: cls, disabled: input.disabled, onClick: () => {
    input.type = input.type === 'text' ? 'password' : 'text';
    sync();
    onToggle?.(input.type === 'text');
  } });
  function sync() {
    const visible = input.type === 'text';
    button.title = visible ? '隐藏密码' : '显示密码';
    button.setAttribute('aria-label', button.title);
    clearEl(button);
    button.appendChild(renderNavIconSvg(visible ? 'eyeOff' : 'eye'));
    if (cls === 'btn btn-sm') button.appendChild(document.createTextNode(visible ? '隐藏' : '显示'));
  }
  sync();
  return button;
}

export function renderForgeField({ icon, type = 'text', value = '', isValid, onVal, visible, onToggle, ...attrs }) {
  const ck = renderForgeCheckSvg(isValid(value));
  const sync = () => ck.setAttribute('class', `forge-check${isValid(input.value) ? ' is-valid' : ''}`);
  const input = h('input', {
    type: visible ? 'text' : type, ...attrs,
    onInput: () => { sync(); onVal?.(input.value); },
  });
  // Keep secrets out of attributes, including on a wizard step repaint.
  input.value = value;
  const eye = type === 'password' ? renderPasswordToggle(input, 'forge-eye-btn', onToggle) : null;
  return { input, sync, shell: h('div', { class: 'forge-input-shell' }, renderNavIconSvg(icon), input, eye, ck) };
}

// Clipboard actions also work over a local non-secure management connection.
export async function copyText(ctx, text, message = '已复制到剪贴板') {
  const value = String(text || '');
  if (!value.trim()) return ctx.store.toast('当前没有可复制的内容', 'warn');
  let ok = false;
  try {
    await navigator.clipboard.writeText(value);
    ok = true;
  } catch {
    const area = h('textarea', { readonly: true, style: { position: 'fixed', left: '-9999px' } });
    area.value = value;
    document.body.appendChild(area);
    try { area.select(); ok = document.execCommand('copy'); } catch {} finally { area.remove(); }
  }
  ctx.store.toast(ok ? message : '复制失败，请手动选中复制', ok ? 'ok' : 'warn');
}

export function fmtTimestamp(sec, seconds = true) {
  const d = new Date(Number(sec) * 1000);
  if (!+sec || Number.isNaN(d.getTime())) return '--';
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${d.toTimeString().slice(0, seconds ? 8 : 5)}`;
}

export const exportStamp = () => fmtTimestamp(Date.now() / 1000).replace(/[-:]/g, '').replace(' ', '-');

export function downloadBlob(blob, filename) {
  if (typeof globalThis.URL?.createObjectURL !== 'function') return false;
  const href = URL.createObjectURL(blob);
  const a = h('a', { href, download: filename, hidden: true });
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { a.remove(); URL.revokeObjectURL(href); }, 1500);
  return true;
}

export function fmtBytes(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return '--';
  const n = Number(bytes);
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function fmtBitRate(bitPerSec) {
  if (bitPerSec === null || bitPerSec === undefined || Number.isNaN(Number(bitPerSec))) return '--';
  const n = Number(bitPerSec);
  if (n < 0) return `${Math.round(n)} bps`;
  const { val, unit } = fmtSpeedPair(n);
  return `${val} ${unit}`;
}

// Input MUST be bits per second (matching ubus zte.pon.home wan.rx_bps/tx_bps and traffic_history).
export function fmtSpeedPair(bitsPerSec) {
  const bps = Math.max(0, Number(bitsPerSec || 0));
  if (bps < 1000) return { val: String(Math.round(bps)), unit: 'bps' };
  if (bps < 1_000_000) return { val: (bps / 1000).toFixed(1), unit: 'Kbps' };
  if (bps < 1_000_000_000) return { val: (bps / 1_000_000).toFixed(2), unit: 'Mbps' };
  return { val: (bps / 1_000_000_000).toFixed(2), unit: 'Gbps' };
}

export function fmtDuration(sec) {
  if (sec === null || sec === undefined || Number.isNaN(Number(sec))) return '--';
  const s = Math.max(0, Math.floor(Number(sec)));
  const d = Math.floor(s / 86400);
  const hr = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (d > 0) return `${d} 天 ${hr} 小时`;
  if (hr > 0) return `${hr} 小时 ${m} 分`;
  if (m > 0) return `${m} 分 ${rem} 秒`;
  return `${rem} 秒`;
}

export function fmtHwOffloadRatio(hwFlows, totalFlows) {
  const hw = Number(hwFlows || 0);
  const total = Number(totalFlows || 0);
  if (hw <= 0) {
    return { text: '0 (未命中硬解)', tone: total > 0 ? 'warn' : 'muted', pct: 0 };
  }
  if (total <= 0) {
    return { text: `${hw} 条流`, tone: 'info', pct: null };
  }
  const pct = Math.min(100, Math.round((hw / total) * 100));
  return { text: `${pct}% (${hw}/${total})`, tone: pct >= 70 ? 'ok' : 'warn', pct };
}

const STATUS_META = {
  Error: { label: '异常', tone: 'danger' },
  Failed: { label: '失败', tone: 'danger' },
  RollbackRequired: { label: '需恢复', tone: 'danger' },
  Unsupported: { label: '不支持', tone: 'muted' },
  Degraded: { label: '需注意', tone: 'warn' },
  Stale: { label: '已过期', tone: 'warn' },
  Pending: { label: '待确认', tone: 'info' },
  Replay: { label: '回放', tone: 'info' },
  Verified: { label: '正常', tone: 'ok' },
  Direct: { label: '正常', tone: 'ok' },
  Ok: { label: '正常', tone: 'ok' },
  Unknown: { label: '待检测', tone: 'muted' },
};

export function renderReceiptBadge(receipt) {
  if (!receipt || typeof receipt !== 'object') {
    return h('span', { class: 'badge badge-muted' }, '正常');
  }
  const top = receipt.top_status || receipt.top_level_status || 'Ok';
  const meta = STATUS_META[top] || { label: '正常', tone: 'info' };
  return h('span', { class: `badge badge-${meta.tone}` }, meta.label);
}

export function renderBadge(tone, text, dot = false) {
  const t = tone || 'muted';
  return h(
    'span',
    { class: `badge badge-${t}` },
    dot ? h('span', { class: `status-dot is-${t}` }) : null,
    text
  );
}

export function renderSubHead(title, right) {
  return h('div', { class: 'spread sub-head-row' }, h('strong', { class: 'sub-head' }, title), right || null);
}

export function renderSectionHeader(title, subtitle, rightSlot) {
  return h(
    'div',
    { class: 'section-header' },
    h('div', null, h('h2', { class: 'section-title' }, title), subtitle ? h('p', { class: 'section-sub' }, subtitle) : null),
    rightSlot ? h('div', { class: 'section-actions' }, rightSlot) : null
  );
}

export function renderCard(title, body, footer, extraClass = '') {
  return h(
    'section',
    { class: `card ${extraClass}`.trim() },
    title ? h('header', { class: 'card-head card-header' }, typeof title === 'string' ? h('h3', null, title) : title) : null,
    h('div', { class: 'card-body' }, body),
    footer ? h('footer', { class: 'card-foot card-footer' }, footer) : null
  );
}

export function renderStatTile(label, value, sub, tone = 'neutral') {
  return h(
    'div',
    { class: `stat-tile stat-${tone}` },
    h('div', { class: 'stat-label' }, label),
    h('div', { class: 'stat-value mono' }, value),
    sub ? h('div', { class: 'stat-sub' }, sub) : null
  );
}

export function renderAlert(tone, title, body) {
  return h(
    'div',
    { class: `alert alert-${tone}` },
    h('strong', { class: 'alert-title' }, title),
    body ? h('div', { class: 'alert-body' }, body) : null
  );
}

export function renderDataTable(columns, rows, emptyText = '暂无记录', opts = {}) {
  if (!rows || rows.length === 0) {
    return h('div', { class: 'empty-box' }, emptyText);
  }
  const tableCls = opts?.scrollOnly ? 'data-table is-scroll-table' : 'data-table';
  return h(
    'div',
    { class: 'table-wrap' },
    h(
      'table',
      { class: tableCls },
      h('thead', null, h('tr', null, ...columns.map((c) => h('th', { class: c.align ? `ta-${c.align}` : null }, c.label)))),
      h(
        'tbody',
        null,
        ...rows.map((row) =>
          h(
            'tr',
            null,
            ...columns.map((c) => {
              const cls = [c.mono ? 'mono' : '', c.align ? `ta-${c.align}` : ''].filter(Boolean).join(' ') || null;
              return h(
                'td',
                { class: cls, 'data-label': c.label || '' },
                typeof c.render === 'function' ? c.render(row) : row[c.key] ?? '--'
              );
            })
          )
        )
      )
    )
  );
}

export function renderTabs(items, activeId, onChange) {
  return h(
    'div',
    { class: 'subtabs', role: 'tablist' },
    ...items.map((it) =>
      h(
        'button',
        {
          type: 'button',
          role: 'tab',
          class: `subtab ${it.id === activeId ? 'active' : ''}`,
          'aria-selected': it.id === activeId ? 'true' : 'false',
          onClick: () => onChange(it.id),
        },
        it.label
      )
    )
  );
}

export function renderSignalBars(dbm) {
  if (dbm === null || dbm === undefined || Number.isNaN(Number(dbm))) {
    return h('span', { class: 'mono t-caption t-muted' }, '--');
  }
  const n = Number(dbm);
  const level = n >= -55 ? 4 : n >= -66 ? 3 : n >= -76 ? 2 : 1;
  const cls = level >= 3 ? '' : level === 2 ? 'is-mid' : 'is-weak';
  return h(
    'span',
    { class: 'sig-wrap' },
    h(
      'span',
      { class: `sig-bars ${cls}`.trim() },
      ...[4, 7, 10, 13].map((ht, i) => h('i', { class: i < level ? 'on' : '', style: { height: `${ht}px` } }))
    ),
    h('span', { class: 'mono t-caption' }, `${n} dBm`)
  );
}

const PON_MODES = {
  '10gepon_sym': ['10G-EPON 对称', '10G-EPON', '10G/10G', 1],
  '10gepon_asym': ['10G-EPON 非对称', '10G-EPON', '10G/1G', 1],
  epon: ['EPON', 'EPON', '1G/1G', 1],
  xgspon: ['XGS-PON', 'XGS-PON', '10G/10G', 0],
  xgpon: ['XG-PON', 'XG-PON', '10G/2.5G', 0],
  gpon: ['GPON', 'GPON', '2.5G/1.25G', 0],
};

export function ponInfo(pon = {}) {
  const raw = String(pon?.mode || '').trim().toLowerCase().replace(/-/g, '');
  const key = Object.hasOwn(PON_MODES, raw) ? raw : raw.includes('10gepon') ? (raw.includes('asym') ? '10gepon_asym' : '10gepon_sym') : raw.includes('epon') ? 'epon' : raw.includes('xgs') ? 'xgspon' : raw.includes('xg') ? 'xgpon' : raw.includes('gpon') ? 'gpon' : '';
  const [label, short, cap, isEpon] = PON_MODES[key] || [pon?.mode ? String(pon.mode).toUpperCase() : 'PON', 'PON', '10G/2.5G', 0];
  const st = String(pon?.state || '').trim();
  const online = Boolean(
    pon?.state_num === 5 || pon?.service_ready === true || pon?.registered === true ||
    String(pon?.auth_status || '').toLowerCase() === 'authenticated' ||
    /^(?:O5\b|(?:EPON_)?LINK_UP|REGISTERED|AUTHENTICATED)/i.test(st)
  );
  const eponSt = Boolean(isEpon || /LINK_UP/i.test(st));
  const stateTag = online ? (eponSt ? '已上线' : 'O5') : (st || '等待注册');
  const stateText = online ? (eponSt ? `${st || 'EPON_LINK_UP'} 正常上线` : 'O5 正常上线') : (st || '等待注册');
  return { label, short, cap, isEpon: Boolean(isEpon), online, stateTag, stateText, hasMode: Boolean(key || pon?.mode) };
}

export function renderRadarGrid(targets) {
  return h('div', { class: 'radar-grid' }, ...targets.map(t => {
    const ms = t?.ok && t.rtt_ms != null && Number.isFinite(+t.rtt_ms) ? +t.rtt_ms : null;
    const [tone, label] = ms == null ? ['danger', '超时'] : ms < 60 ? ['ok', ms < 25 ? '极佳' : '良好']
      : ms < 120 ? ['warn', '偏高'] : ['danger', '拥堵'];
    return h('div', { class: 'radar-node' },
      h('div', { class: 'rn-top' }, h('span', null, t?.label || '目标节点'), renderBadge(tone, label)),
      h('div', { class: `rn-ms mono text-${tone}` }, ms == null ? '无响应' : `${ms.toFixed(1)} ms`),
      h('div', { class: 'rn-host mono' }, t?.host || '--'));
  }));
}

export function isUserBusyIn(root, ctx) {
  if (typeof document !== 'undefined' && document.hidden) return true;
  const st = ctx?.store?.getState?.();
  if (ctx?.api?.isReplayMode?.() || st?.viewMode === 'replay') return true;
  if (st?.auth?.checked && st?.auth?.authenticated === false) return true;
  if (st?.modal?.open || st?.drawer?.open || st?.cmdkOpen) return true;
  if (root && typeof root._sseBusy === 'function' && root._sseBusy()) return true;
  if (typeof document !== 'undefined' && root && document.activeElement && root.contains?.(document.activeElement)) {
    const tag = String(document.activeElement.tagName || '').toUpperCase();
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  }
  if (typeof window !== 'undefined' && typeof window.getSelection === 'function') {
    try {
      const sel = window.getSelection();
      if (sel && !sel.isCollapsed && String(sel.toString() || '').trim()) {
        if (!root || !sel.anchorNode || root.contains?.(sel.anchorNode)) return true;
      }
    } catch (_) {}
  }
  return false;
}

export function preserveUiState(container, fn) {
  if (!container || typeof container.querySelectorAll !== 'function') return fn();
  const detailStates = new Map();
  const detailByIdx = [];
  try {
    const dets = container.querySelectorAll('details');
    dets.forEach((d, idx) => {
      const key = String(d.querySelector?.('summary')?.textContent || '').trim();
      const open = Boolean(d.open);
      if (key) detailStates.set(key, open);
      detailByIdx[idx] = open;
    });
  } catch (_) {}
  const scrollStates = [];
  try {
    const scrollers = container.querySelectorAll('.code-block, .table-wrap, .subont-mib-table');
    scrollers.forEach((el, idx) => {
      scrollStates[idx] = { top: el.scrollTop || 0, left: el.scrollLeft || 0 };
    });
  } catch (_) {}
  const winY = typeof window !== 'undefined' && typeof window.scrollY === 'number' ? window.scrollY : null;

  const restore = () => {
    try {
      const dets = container.querySelectorAll('details');
      dets.forEach((d, idx) => {
        const key = String(d.querySelector?.('summary')?.textContent || '').trim();
        if (key && detailStates.has(key)) d.open = detailStates.get(key);
        else if (idx < detailByIdx.length) d.open = detailByIdx[idx];
      });
    } catch (_) {}
    try {
      const scrollers = container.querySelectorAll('.code-block, .table-wrap, .subont-mib-table');
      scrollers.forEach((el, idx) => {
        if (scrollStates[idx]) {
          el.scrollTop = scrollStates[idx].top;
          el.scrollLeft = scrollStates[idx].left;
        }
      });
    } catch (_) {}
    if (winY !== null && typeof window !== 'undefined' && typeof window.scrollTo === 'function') {
      try {
        if (Math.abs((window.scrollY || 0) - winY) > 2) window.scrollTo(window.scrollX || 0, winY);
      } catch (_) {}
    }
  };

  const res = fn();
  if (res && typeof res.then === 'function') {
    return res.then((val) => { restore(); return val; });
  }
  restore();
  return res;
}

export function createAutoRefresh({
  root,
  ctx,
  event = null,
  onData = null,
  intervalMs = 5000,
  enabled = true,
  onTick,
  shouldPause,
  label,
} = {}) {
  const hasSseHook = Boolean(event && typeof onData === 'function' && typeof ctx?.sse?.onTopic === 'function');
  if (hasSseHook && root && typeof root === 'object') {
    root._handlesSse = true;
  }
  let active = Boolean(enabled) && !ctx?.store?.getState?.()?.livePaused;
  let stopped = false;
  let running = false;
  let timer = null;
  let pendingData = null;
  let seenConnected = Boolean(root && root.isConnected);
  const unsubs = [];

  const sec = Math.max(1, Math.round(intervalMs / 1000));
  const liveText = label || (hasSseHook ? '实时推送' : `实时 ${sec}s`);
  const dot = h('span', { class: `status-dot${active ? ' is-ok' : ''}` });
  const textEl = h('span', null, active ? liveText : '已暂停');
  const el = h(
    'button',
    {
      type: 'button',
      class: `live-refresh-pill${active ? ' is-live' : ''}`,
      title: '点击暂停或恢复页面实时刷新',
      'aria-pressed': active ? 'true' : 'false',
      onClick: () => {
        if (typeof ctx?.sse?.setPaused === 'function') {
          ctx.sse.setPaused(Boolean(!ctx.store?.getState?.()?.livePaused));
        } else {
          setEnabled(!active);
        }
      },
    },
    dot,
    textEl
  );

  function syncUi() {
    el.className = `live-refresh-pill${active ? ' is-live' : ''}`;
    el.setAttribute('aria-pressed', active ? 'true' : 'false');
    dot.className = `status-dot${active ? ' is-ok' : ''}`;
    textEl.textContent = active ? liveText : '已暂停';
  }

  function isBrowserEnv() {
    return typeof window !== 'undefined' && typeof document !== 'undefined' && typeof setTimeout === 'function';
  }

  function isRootGone() {
    if (!root) return false;
    if (root.isConnected) {
      seenConnected = true;
      return false;
    }
    return seenConnected;
  }

  function isSseLiveNow() {
    if (!hasSseHook) return false;
    const st = ctx?.store?.getState?.();
    return st?.sseStatus === 'connected' || Boolean(ctx?.sse?.isConnected?.());
  }

  function isPausedNow() {
    if (isUserBusyIn(root, ctx)) return true;
    if (typeof shouldPause === 'function' && shouldPause()) return true;
    return false;
  }

  function clearTimer() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function schedule(delay = intervalMs) {
    if (stopped || !active || !isBrowserEnv() || !onTick) return;
    if (isSseLiveNow()) {
      clearTimer();
      return;
    }
    clearTimer();
    timer = setTimeout(tick, delay);
  }

  function flushPending() {
    if (!pendingData || stopped || !active || isRootGone() || isPausedNow()) return;
    const item = pendingData;
    pendingData = null;
    try {
      onData(item.payload, item.ev);
    } catch (_) {}
  }

  async function tick() {
    timer = null;
    if (stopped || !active) return;
    if (isRootGone()) {
      stop();
      return;
    }
    if (isSseLiveNow()) return;
    if (running || isPausedNow()) {
      schedule();
      return;
    }
    running = true;
    try {
      await onTick?.();
    } catch {
      // Background fallback fails silently; manual refresh surfaces errors.
    } finally {
      running = false;
      if (!stopped && active) {
        if (isRootGone()) stop();
        else schedule();
      }
    }
  }

  const onVis = () => {
    if (stopped) return;
    if (isRootGone()) {
      stop();
      return;
    }
    if (!document.hidden && active && !running) {
      if (isSseLiveNow()) flushPending();
      else schedule(600);
    }
  };

  function setEnabled(next) {
    active = Boolean(next);
    syncUi();
    if (!active) {
      clearTimer();
    } else if (!stopped) {
      if (isSseLiveNow()) flushPending();
      else schedule(800);
    }
  }

  function stop() {
    if (stopped) return;
    stopped = true;
    pendingData = null;
    clearTimer();
    while (unsubs.length) {
      try { unsubs.pop()(); } catch (_) {}
    }
    if (isBrowserEnv() && typeof document.removeEventListener === 'function') {
      document.removeEventListener('visibilitychange', onVis);
    }
  }

  if (isBrowserEnv()) {
    if (hasSseHook) {
      const evList = Array.isArray(event) ? event : [event];
      for (const evName of evList) {
        unsubs.push(ctx.sse.onTopic(evName, (payload) => {
          if (stopped) return;
          if (isRootGone()) {
            stop();
            return;
          }
          if (!active || isPausedNow()) {
            pendingData = { ev: evName, payload };
            return;
          }
          pendingData = null;
          try {
            onData(payload, evName);
          } catch (_) {}
        }));
      }
    }
    if (typeof ctx?.store?.subscribe === 'function') {
      unsubs.push(ctx.store.subscribe((st, changed) => {
        if (stopped) return;
        if (isRootGone()) {
          stop();
          return;
        }
        if (!Array.isArray(changed)) return;
        if (changed.includes('livePaused')) {
          setEnabled(!st.livePaused);
        }
        if (changed.includes('sseStatus')) {
          if (isSseLiveNow()) clearTimer();
          else if (active && !timer) schedule(intervalMs);
        }
        if ((changed.includes('modal') || changed.includes('drawer') || changed.includes('viewMode')) && pendingData) {
          flushPending();
        }
      }));
    }
    if (typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', onVis);
    }
    if (root && typeof root === 'object') {
      const prev = root._cleanup;
      root._cleanup = () => {
        stop();
        if (typeof prev === 'function') prev();
      };
    }
    if (active && !isSseLiveNow()) schedule();
  }

  return { el, stop, setEnabled, isEnabled: () => active, triggerNow: () => tick() };
}
