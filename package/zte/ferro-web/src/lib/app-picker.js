// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.1 Reusable Multi-Select L7 App Picker Component (Zero Deps, Pure h() DOM)

import { h, clearEl, renderBadge, renderButton } from './ui-kit.js';
import { renderAppIconSvg } from './icons.js';

const MAX_CHIPS = 10;

function formatRuleBadge(rule) {
  if (!rule) return null;
  if (rule.enabled === false) return renderBadge('muted', '已暂停');
  if (rule.action === 'block') return renderBadge('danger', '已阻断');
  if (rule.action === 'limit') return renderBadge('warn', `限速 ${rule.rate_mbps || 0}M`);
  return renderBadge('info', `出口 ${String(rule.wan_iface || 'WAN').toUpperCase()}`);
}

export function createAppMultiPicker({
  apps = [],
  initialSelected = [],
  existingMap = null,
  disabled = false,
  onChange = null,
} = {}) {
  const list = (Array.isArray(apps) ? apps : [])
    .filter((a) => a && a.id != null && String(a.id).trim())
    .map((a) => ({
      id: String(a.id).trim(),
      name: String(a.name || a.id).trim(),
      category: String(a.category || (a.isCustom ? '自定义' : '内置应用')).trim(),
    }));
  const byId = new Map(list.map((a) => [a.id, a]));
  const cats = ['全部', ...new Set(list.map((a) => a.category))];

  let activeCat = '全部';
  let kw = '';
  let exMap = existingMap;
  const selected = new Set(
    (Array.isArray(initialSelected) ? initialSelected : [])
      .map((x) => String(x || '').trim())
      .filter((id) => byId.has(id))
  );

  const searchIn = h('input', {
    type: 'search',
    class: 'input app-picker-search',
    placeholder: '搜索应用名称、分类或特征 ID…',
    disabled,
    onInput: (ev) => { kw = String(ev.target.value || ''); paintGrid(); paintBar(); },
  });
  const catsHost = h('div', { class: 'app-picker-cats', role: 'tablist', 'aria-label': '应用分类筛选' });
  const barHost = h('div', { class: 'app-picker-bar' });
  const chipsHost = h('div', { class: 'app-picker-chips' });
  const gridHost = h('div', { class: 'app-picker-grid' });

  const filtered = () => {
    const q = kw.trim().toLowerCase();
    return list.filter((a) => (
      (activeCat === '全部' || a.category === activeCat)
      && (!q || `${a.name} ${a.category} ${a.id}`.toLowerCase().includes(q))
    ));
  };

  const notify = () => { onChange?.([...selected]); };

  const paintCats = () => {
    clearEl(catsHost);
    for (const c of cats) {
      catsHost.appendChild(h('button', {
        type: 'button',
        class: `scenario-pill app-picker-cat${activeCat === c ? ' active' : ''}`,
        disabled,
        onClick: () => { if (activeCat !== c) { activeCat = c; paintCats(); paintGrid(); paintBar(); } },
      }, c));
    }
  };

  const paintChips = () => {
    clearEl(chipsHost);
    if (!selected.size) { chipsHost.style.display = 'none'; return; }
    chipsHost.style.display = 'flex';
    const ids = [...selected];
    for (const id of ids.slice(0, MAX_CHIPS)) {
      const app = byId.get(id);
      const name = app ? app.name : id;
      chipsHost.appendChild(h('span', { class: 'app-pick-chip' },
        h('span', { class: 'app-pick-chip-lbl' }, name),
        h('button', {
          type: 'button',
          class: 'app-pick-chip-x',
          disabled,
          'aria-label': `移除 ${name}`,
          onClick: () => { selected.delete(id); paintBar(); paintChips(); paintGrid(); notify(); },
        }, '×')
      ));
    }
    if (ids.length > MAX_CHIPS) {
      chipsHost.appendChild(renderBadge('info', `+${ids.length - MAX_CHIPS}`));
    }
  };

  const paintBar = () => {
    clearEl(barHost);
    const vis = filtered();
    const allVisPicked = vis.length > 0 && vis.every((a) => selected.has(a.id));
    barHost.appendChild(h('span', { class: 't-caption app-picker-count' }, `已选 ${selected.size} 个应用`));
    barHost.appendChild(h('div', { class: 'row app-picker-ops' },
      renderButton('全选当前', 'btn-sm btn-ghost', () => {
        for (const a of filtered()) selected.add(a.id);
        paintBar(); paintChips(); paintGrid(); notify();
      }, { disabled: disabled || !vis.length || allVisPicked }),
      renderButton('清空已选', 'btn-sm btn-ghost', () => {
        selected.clear();
        paintBar(); paintChips(); paintGrid(); notify();
      }, { disabled: disabled || !selected.size })
    ));
  };

  const paintGrid = () => {
    clearEl(gridHost);
    const vis = filtered();
    if (!vis.length) {
      gridHost.appendChild(h('div', { class: 'empty-box app-picker-empty' }, list.length ? '未找到匹配的应用' : '暂无可选应用'));
      return;
    }
    for (const app of vis) {
      const picked = selected.has(app.id);
      const ex = exMap?.get?.(app.id) || null;
      const chk = h('input', {
        type: 'checkbox',
        class: 'app-pick-chk',
        checked: picked,
        disabled,
        'data-app-id': app.id,
        onChange: () => {
          if (chk.checked) selected.add(app.id);
          else selected.delete(app.id);
          item.className = `app-pick-item${chk.checked ? ' is-selected' : ''}`;
          paintBar();
          paintChips();
          notify();
        },
      });
      const item = h('label', { class: `app-pick-item${picked ? ' is-selected' : ''}` },
        chk,
        renderAppIconSvg(app.name, 0, 22),
        h('span', { class: 'app-pick-meta' },
          h('strong', { class: 'app-pick-name' }, app.name),
          h('span', { class: 't-micro t-muted app-pick-sub' }, app.category)
        ),
        formatRuleBadge(ex)
      );
      gridHost.appendChild(item);
    }
  };

  paintCats();
  paintBar();
  paintChips();
  paintGrid();

  const el = h('div', { class: 'app-picker' }, searchIn, catsHost, barHost, chipsHost, gridHost);
  return {
    el,
    getSelected: () => [...selected],
    setSelected: (ids) => {
      selected.clear();
      for (const raw of (Array.isArray(ids) ? ids : [])) {
        const id = String(raw || '').trim();
        if (byId.has(id)) selected.add(id);
      }
      paintBar();
      paintChips();
      paintGrid();
      notify();
    },
    setExistingMap: (nextMap) => {
      exMap = nextMap || null;
      paintGrid();
    },
  };
}
