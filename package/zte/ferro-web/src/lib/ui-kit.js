// FerroOS 4.0 Precision Workbench — Shared Zero-Dependency UI Kit & View Contract
// Strict Zero-AI / Zero-MCP / Zero-External-NPM-Runtime.
// All view modules implement:
//   export function renderView(ctx, subRoute) -> HTMLElement | Promise<HTMLElement>
// where ctx = {
//   api: { get, post, del, getCsrf, isReplayMode },
//   store: { getState, subscribe, refreshOverview, openDrawer, closeDrawer, toast, openModal, navigate },
//   board: { board_id, compatible, capabilities },
// }

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs && typeof attrs === 'object') {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class' || k === 'className') {
        el.className = String(v);
      } else if (k === 'style' && typeof v === 'object') {
        Object.assign(el.style, v);
      } else if (k.startsWith('on') && typeof v === 'function') {
        el.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (k === 'dataset' && typeof v === 'object') {
        for (const [dk, dv] of Object.entries(v)) el.dataset[dk] = String(dv);
      } else if (v === true) {
        el.setAttribute(k, '');
      } else {
        el.setAttribute(k, String(v));
      }
    }
  }
  const append = (item) => {
    if (item === null || item === undefined || item === false) return;
    if (Array.isArray(item)) {
      for (const sub of item) append(sub);
    } else if (typeof item === 'object' && item.nodeType) {
      el.appendChild(item);
    } else {
      el.appendChild(document.createTextNode(String(item)));
    }
  };
  for (const c of children) append(c);
  return el;
}

export function fmtBytes(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return '--';
  const n = Number(bytes);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function fmtBitRate(bitPerSec) {
  if (bitPerSec === null || bitPerSec === undefined || Number.isNaN(Number(bitPerSec))) return '--';
  const n = Number(bitPerSec);
  if (n < 1000) return `${Math.round(n)} bit/s`;
  if (n < 1_000_000) return `${(n / 1000).toFixed(1)} kbit/s`;
  if (n < 1_000_000_000) return `${(n / 1_000_000).toFixed(2)} Mbit/s`;
  return `${(n / 1_000_000_000).toFixed(2)} Gbit/s`;
}

export function fmtDuration(sec) {
  if (sec === null || sec === undefined || Number.isNaN(Number(sec))) return '--';
  const s = Math.max(0, Math.floor(Number(sec)));
  const d = Math.floor(s / 86400);
  const hr = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (d > 0) return `${d}d ${hr}h ${m}m`;
  if (hr > 0) return `${hr}h ${m}m`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

// Anti-false-green rule: hw === 0 MUST NEVER render 100% or green hardware hit badge.
export function fmtHwOffloadRatio(hwFlows, totalFlows) {
  const hw = Number(hwFlows || 0);
  const total = Number(totalFlows || 0);
  if (hw <= 0) {
    return { text: '0 (未命中硬解)', tone: total > 0 ? 'warn' : 'muted', pct: 0 };
  }
  if (total <= 0) {
    return { text: `${hw} 流`, tone: 'info', pct: null };
  }
  const pct = Math.min(100, Math.round((hw / total) * 100));
  return { text: `${pct}% (${hw}/${total})`, tone: pct >= 70 ? 'ok' : 'warn', pct };
}

// 9-level Receipt5D visual precedence (weakest dimension governs top_status)
const STATUS_META = {
  Error: { label: '错误', tone: 'danger' },
  Failed: { label: '失败', tone: 'danger' },
  RollbackRequired: { label: '需回滚', tone: 'danger' },
  Unsupported: { label: '硬件不支持', tone: 'muted' },
  Degraded: { label: '降级运行', tone: 'warn' },
  Stale: { label: '证据过期', tone: 'warn' },
  Pending: { label: '等待确认', tone: 'info' },
  Replay: { label: '只读回放', tone: 'info' },
  Verified: { label: '硬件已核验', tone: 'ok' },
  Ok: { label: '正常', tone: 'ok' },
};

export function renderReceiptBadge(receipt) {
  if (!receipt || typeof receipt !== 'object') {
    return h('span', { class: 'badge badge-muted' }, '状态未知');
  }
  const top = receipt.top_status || receipt.top_level_status || 'Pending';
  const meta = STATUS_META[top] || { label: String(top), tone: 'info' };
  const titleParts = [
    `顶层: ${top}`,
    receipt.health ? `健康: ${receipt.health}` : null,
    receipt.evidence ? `证据: ${receipt.evidence}` : null,
    receipt.freshness ? `时效: ${receipt.freshness}` : null,
    receipt.support ? `支持: ${receipt.support}` : null,
  ].filter(Boolean);
  return h('span', { class: `badge badge-${meta.tone}`, title: titleParts.join(' | ') }, meta.label);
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
    title ? h('header', { class: 'card-head' }, typeof title === 'string' ? h('h3', null, title) : title) : null,
    h('div', { class: 'card-body' }, body),
    footer ? h('footer', { class: 'card-foot' }, footer) : null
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

export function renderDataTable(columns, rows, emptyText = '暂无数据') {
  if (!rows || rows.length === 0) {
    return h('div', { class: 'empty-box' }, emptyText);
  }
  return h(
    'div',
    { class: 'table-wrap' },
    h(
      'table',
      { class: 'data-table' },
      h('thead', null, h('tr', null, ...columns.map((c) => h('th', { class: c.align ? `ta-${c.align}` : null }, c.label)))),
      h(
        'tbody',
        null,
        ...rows.map((row) =>
          h(
            'tr',
            null,
            ...columns.map((c) =>
              h('td', { class: c.mono ? 'mono' : c.align ? `ta-${c.align}` : null }, typeof c.render === 'function' ? c.render(row) : row[c.key] ?? '--')
            )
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
