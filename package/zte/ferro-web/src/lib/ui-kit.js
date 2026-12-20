// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Clean UI Kit & Shared Formatting Helpers (zero external dependencies).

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
      } else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'hidden') {
        el[k] = Boolean(v);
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
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function fmtBitRate(bitPerSec) {
  if (bitPerSec === null || bitPerSec === undefined || Number.isNaN(Number(bitPerSec))) return '--';
  const n = Number(bitPerSec);
  if (n < 1000) return `${Math.round(n)} bps`;
  if (n < 1_000_000) return `${(n / 1000).toFixed(1)} Kbps`;
  if (n < 1_000_000_000) return `${(n / 1_000_000).toFixed(2)} Mbps`;
  return `${(n / 1_000_000_000).toFixed(2)} Gbps`;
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

export function renderBadge(tone, text) {
  return h('span', { class: `badge badge-${tone || 'muted'}` }, text);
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

export function renderDataTable(columns, rows, emptyText = '暂无记录') {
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
              h(
                'td',
                { class: c.mono ? 'mono' : c.align ? `ta-${c.align}` : null },
                typeof c.render === 'function' ? c.render(row) : row[c.key] ?? '--'
              )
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

export function renderSignalBars(dbm) {
  if (dbm === null || dbm === undefined || Number.isNaN(Number(dbm))) {
    return h('span', { class: 'mono', style: { color: 'var(--muted)' } }, '--');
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
    h('span', { class: 'mono', style: { fontSize: '12.5px' } }, `${n} dBm`)
  );
}
