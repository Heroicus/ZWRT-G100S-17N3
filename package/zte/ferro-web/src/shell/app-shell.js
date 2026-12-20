// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Clean Single-Level Shell (Zero Double Menus, Zero Jargon)

import { h, renderAlert, fmtDuration } from '../lib/ui-kit.js';
import { NAV_DOMAINS, findDomain, getSearchableRoutes, renderDomainRoute } from '../lib/router.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

const ICONS = {
  grid: [['rect', { x: 3, y: 3, width: 7, height: 7, rx: 1.5 }], ['rect', { x: 14, y: 3, width: 7, height: 7, rx: 1.5 }], ['rect', { x: 3, y: 14, width: 7, height: 7, rx: 1.5 }], ['rect', { x: 14, y: 14, width: 7, height: 7, rx: 1.5 }]],
  clients: [['rect', { x: 2, y: 4, width: 13, height: 11, rx: 2 }], ['rect', { x: 15, y: 9, width: 7, height: 11, rx: 1.5 }], ['path', { d: 'M6 19h5M8.5 15v4' }]],
  sliders: [['path', { d: 'M4 6h16M4 12h16M4 18h16' }], ['circle', { cx: 9, cy: 6, r: 2 }], ['circle', { cx: 15, cy: 12, r: 2 }], ['circle', { cx: 10, cy: 18, r: 2 }]],
  globe: [['circle', { cx: 12, cy: 12, r: 9 }], ['ellipse', { cx: 12, cy: 12, rx: 4, ry: 9 }], ['path', { d: 'M3 12h18' }]],
  wifi: [['path', { d: 'M2.5 8.5a15 15 0 0 1 19 0M5.8 12.2a10 10 0 0 1 12.4 0M9.2 15.8a4.8 4.8 0 0 1 5.6 0' }], ['circle', { cx: 12, cy: 19.2, r: 0.9 }]],
  shield: [['path', { d: 'M12 2.5 20 6v5.5c0 4.8-3.4 8.6-8 10-4.6-1.4-8-5.2-8-10V6l8-3.5Z' }]],
  layers: [['path', { d: 'm12 3 9 4.5-9 4.5-9-4.5L12 3Zm-9 9 9 4.5 9-4.5M3 16.5 12 21l9-4.5' }]],
  settings: [['circle', { cx: 12, cy: 12, r: 3 }], ['path', { d: 'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z' }]],
  flask: [['path', { d: 'M9 3h6M10 3v5.5L4.5 18a2 2 0 0 0 1.7 3h11.6a2 2 0 0 0 1.7-3L14 8.5V3' }], ['path', { d: 'M7.5 15h9' }]],
  menu: [['path', { d: 'M3 6h18M3 12h18M3 18h18' }]],
  search: [['circle', { cx: 11, cy: 11, r: 7 }], ['path', { d: 'm20 20-3.5-3.5' }]],
  sun: [['circle', { cx: 12, cy: 12, r: 4 }], ['path', { d: 'M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4' }]],
  moon: [['path', { d: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z' }]],
  logout: [['path', { d: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9' }]],
  router: [['rect', { x: 2.5, y: 13, width: 19, height: 7, rx: 2 }], ['path', { d: 'M6 16.5h.01M10 16.5h.01M14 16.5h4M7 13V7M17 13V7' }]],
};

function svgIcon(name, cls = 'nav-ic') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', cls);
  svg.setAttribute('aria-hidden', 'true');
  const spec = ICONS[name] || ICONS.grid;
  for (const [tag, attrs] of spec) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    svg.appendChild(node);
  }
  return svg;
}

function brandLogoSvg() {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 38 38');
  svg.setAttribute('class', 'sb-logo');
  svg.setAttribute('aria-hidden', 'true');
  const p1 = document.createElementNS(SVG_NS, 'path');
  p1.setAttribute('fill', '#1464f7');
  p1.setAttribute('d', 'M6 8Q6 4 10 4H33L29.5 11.5H14.5V16.5H27.5L24.2 23.5H14.5V34H8.5Q6 34 6 31.5Z');
  const p2 = document.createElementNS(SVG_NS, 'path');
  p2.setAttribute('fill', '#0284c7');
  p2.setAttribute('d', 'M21.5 26.5H32.5L29.2 34H18.2Z');
  svg.appendChild(p1);
  svg.appendChild(p2);
  return svg;
}

function clear(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

function extractBoardIdentity(state) {
  const ov = state.overview || {};
  const cap = state.capabilities || {};
  const hl = state.health || {};
  const homeDev = ov.home?.device || {};
  const boardId = ov.board_id || cap.board_id || hl.board_id || 'g100s-17n3';
  const compatible = ov.compatible || cap.compatible || hl.compatible || 'zte,g100s-17n3';
  const model = homeDev.model || cap.model || boardId.toUpperCase();
  return { board_id: boardId, compatible, model, capabilities: cap };
}

export function mountAppShell({ rootEl, store, api, onLoginSuccess, onLogout }) {
  let lastRenderRouteKey = '';
  let renderSeq = 0;
  let shellMounted = false;
  let txTickTimer = null;
  let txRemainingLocal = 0;
  let txBannerKey = '';

  let sidebarHost, topbarHost, bannerHost, viewHost, drawerHost, modalHost, cmdkHost, toastHost, veilHost;

  function buildCtx() {
    const st = store.getState();
    return { api, store, board: extractBoardIdentity(st) };
  }

  function renderLoginScreen() {
    shellMounted = false;
    rootEl.className = '';
    clear(rootEl);
    const st = store.getState();
    const board = extractBoardIdentity(st);

    const userInput = h('input', {
      id: 'ferro-login-user',
      class: 'input',
      type: 'text',
      value: st.auth.username || 'root',
      autocomplete: 'username',
      required: true,
    });
    const passInput = h('input', {
      id: 'ferro-login-pass',
      class: 'input',
      type: 'password',
      placeholder: '请输入管理密码',
      autocomplete: 'current-password',
      required: true,
    });
    const errBox = h('div', { style: { display: st.auth.error ? 'block' : 'none' } },
      st.auth.error ? renderAlert('danger', '登录失败', st.auth.error) : null
    );
    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary', style: { width: '100%', height: '42px', fontSize: '14.5px' } }, '登录管理控制台');

    const form = h(
      'form',
      {
        class: 'login-card',
        onSubmit: async (ev) => {
          ev.preventDefault();
          submitBtn.disabled = true;
          submitBtn.textContent = '正在登录…';
          clear(errBox);
          errBox.style.display = 'none';
          try {
            const resp = await api.login(userInput.value.trim() || 'root', passInput.value);
            store.setState({
              auth: {
                checked: true,
                authenticated: true,
                username: resp?.username || userInput.value.trim() || 'root',
                csrfToken: resp?.csrf_token || api.getCsrf(),
                error: '',
              },
            });
            if (typeof onLoginSuccess === 'function') await onLoginSuccess();
          } catch (err) {
            const msg = err?.code === 'UNAUTHORIZED' ? '用户名或密码不正确，请重试。' : String(err?.message || err);
            errBox.appendChild(renderAlert('danger', '无法登录', msg));
            errBox.style.display = 'block';
            submitBtn.disabled = false;
            submitBtn.textContent = '登录管理控制台';
          }
        },
      },
      h(
        'div',
        { class: 'login-brand' },
        brandLogoSvg(),
        h('div', null, h('h1', null, 'FerroOS'), h('p', null, `${board.model} · 路由器管理中心`))
      ),
      errBox,
      h('div', { class: 'field' }, h('label', { for: 'ferro-login-user' }, '管理员账号'), userInput),
      h('div', { class: 'field' }, h('label', { for: 'ferro-login-pass' }, '管理密码'), passInput),
      submitBtn
    );

    rootEl.appendChild(h('div', { class: 'login-page' }, form));
    setTimeout(() => { try { passInput.focus(); } catch (_) {} }, 20);
  }

  function ensureShellDom() {
    if (shellMounted) return;
    rootEl.className = '';
    clear(rootEl);
    sidebarHost = h('aside', { class: 'wb-sidebar', 'aria-label': '主导航' });
    topbarHost = h('header', { class: 'wb-topbar' });
    bannerHost = h('div', null);
    viewHost = h('main', { class: 'view-host' });
    const mainCol = h('div', { class: 'wb-main-col' }, topbarHost, bannerHost, viewHost);
    veilHost = h('div', null);
    drawerHost = h('div', null);
    modalHost = h('div', null);
    cmdkHost = h('div', null);
    toastHost = h('div', { class: 'toast-stack', 'aria-live': 'polite' });

    rootEl.appendChild(h('div', { class: 'wb-root' }, sidebarHost, mainCol));
    rootEl.appendChild(veilHost);
    rootEl.appendChild(drawerHost);
    rootEl.appendChild(modalHost);
    rootEl.appendChild(cmdkHost);
    rootEl.appendChild(toastHost);
    shellMounted = true;
  }

  function renderSidebar() {
    if (!sidebarHost) return;
    clear(sidebarHost);
    const st = store.getState();
    const board = extractBoardIdentity(st);
    const home = st.overview?.home || null;
    const activeDomain = st.route.domain || 'overview';
    const clientTotal = home?.clients?.total;
    const uptime = home?.device?.uptime_sec;

    sidebarHost.className = `wb-sidebar${st.mobileNavOpen ? ' mobile-open' : ''}`;

    const brand = h(
      'div',
      { class: 'sb-brand' },
      brandLogoSvg(),
      h('strong', null, 'FerroOS'),
      h('span', { class: 'sb-ver' }, '4.0')
    );

    const groups = [
      { id: 'main', label: null },
      { id: 'net', label: '网络与接入' },
      { id: 'sys', label: '系统与维护' },
    ];

    const nav = h('nav', { class: 'sb-nav' });
    for (const grp of groups) {
      if (grp.label) nav.appendChild(h('div', { class: 'sb-group' }, grp.label));
      for (const dom of NAV_DOMAINS.filter((d) => d.group === grp.id)) {
        const isActive = dom.key === activeDomain;
        const badge = dom.key === 'clients' && clientTotal != null
          ? h('span', { class: 'sb-count' }, String(clientTotal))
          : null;
        nav.appendChild(
          h(
            'button',
            {
              type: 'button',
              class: `sb-link ${isActive ? 'active' : ''}`.trim(),
              onClick: () => {
                store.setMobileNav(false);
                store.navigate(dom.key === 'overview' ? 'overview' : `${dom.key}/${dom.defaultSub}`);
              },
            },
            svgIcon(dom.icon),
            h('span', null, dom.title),
            badge
          )
        );
      }
    }

    const deviceCard = h(
      'div',
      { class: 'sb-device-wrap' },
      h(
        'button',
        {
          type: 'button',
          class: 'sb-device',
          onClick: () => {
            store.setMobileNav(false);
            store.navigate('system/ota');
          },
        },
        h('span', { class: 'sb-device-ic' }, svgIcon('router', 'nav-ic')),
        h(
          'div',
          { style: { minWidth: 0 } },
          h('b', null, board.model),
          h('small', null, uptime != null ? `已运行 ${fmtDuration(uptime)}` : 'FerroOS 4.0')
        )
      )
    );

    sidebarHost.appendChild(brand);
    sidebarHost.appendChild(nav);
    sidebarHost.appendChild(deviceCard);

    clear(veilHost);
    if (st.mobileNavOpen) {
      veilHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: () => store.setMobileNav(false) }));
    }
  }

  function renderTopbar() {
    if (!topbarHost) return;
    clear(topbarHost);
    const st = store.getState();
    const dom = findDomain(st.route.domain);
    const home = st.overview?.home || null;
    const netUp = home ? Boolean(home.internet?.up) : true;
    const ponState = home?.pon?.state_num === 5 ? 'XG-PON 在线' : home?.pon?.state || '';
    const rtt = home?.wan?.rtt_ms;
    const uptime = home?.device?.uptime_sec;

    const statusText = home
      ? (netUp ? `已联网${rtt != null ? ` · ${Number(rtt).toFixed(1)} ms` : ''}` : '外网未连接')
      : '运行中';
    const statusCls = home ? (netUp ? '' : 'is-err') : '';

    topbarHost.appendChild(
      h(
        'button',
        {
          type: 'button',
          class: 'wb-menu-btn',
          'aria-label': '展开菜单',
          onClick: () => store.setMobileNav(!st.mobileNavOpen),
        },
        svgIcon('menu')
      )
    );
    topbarHost.appendChild(h('h1', { class: 'tb-title' }, dom.title));
    topbarHost.appendChild(
      h('span', { class: `tb-status ${statusCls}`.trim() }, h('i', { class: 'tb-dot' }), statusText)
    );
    if (ponState || uptime != null) {
      topbarHost.appendChild(h('span', { class: 'tb-sep' }));
      topbarHost.appendChild(
        h('span', { class: 'tb-uptime' }, [ponState, uptime != null ? `运行 ${fmtDuration(uptime)}` : ''].filter(Boolean).join(' · '))
      );
    }

    const tools = h(
      'div',
      { class: 'tb-tools' },
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-sm wizard-pill',
          title: '新手流程化向导：一键体检并配置为满速最优参数',
          onClick: () => store.navigate('system/setup'),
        },
        h('span', null, '⚡ 一键满速优化')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'tb-search',
          onClick: () => store.setCmdkOpen(true),
        },
        svgIcon('search', 'nav-ic'),
        h('span', null, '快速跳转…'),
        h('kbd', null, '⌘K')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn',
          title: st.theme === 'dark' ? '切换浅色外观' : '切换深色外观',
          onClick: () => store.setTheme(st.theme === 'dark' ? 'light' : 'dark'),
        },
        svgIcon(st.theme === 'dark' ? 'sun' : 'moon')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn',
          title: '退出登录',
          onClick: async () => { if (typeof onLogout === 'function') await onLogout(); },
        },
        svgIcon('logout')
      )
    );
    topbarHost.appendChild(tools);
  }

  function renderBanners() {
    if (!bannerHost) return;
    clear(bannerHost);
    const st = store.getState();
    const tx = st.txStatus;
    const isPending = Boolean(
      tx && (
        tx.phase === 'pending_confirm'
        || tx.phase === 'applied'
        || tx.state === 'applied'
        || tx.status === 'pending'
      )
    );
    if (isPending) {
      const key = `${tx.generation ?? tx.tx_id ?? ''}:${tx.deadline_remaining_s ?? tx.remaining_secs ?? ''}:${tx.phase ?? tx.state ?? ''}`;
      if (key !== txBannerKey) {
        txBannerKey = key;
        const rawRem = Number(tx.deadline_remaining_s ?? tx.remaining_secs ?? 60);
        txRemainingLocal = Number.isFinite(rawRem) && rawRem > 0 ? Math.round(rawRem) : 60;
      }
      if (!txTickTimer) {
        txTickTimer = setInterval(() => {
          if (txRemainingLocal > 0) txRemainingLocal -= 1;
          renderBanners();
        }, 1000);
      }
      bannerHost.appendChild(
        h(
          'div',
          { class: 'tx-banner' },
          h('span', null, `新配置正在生效确认期（剩余 ${txRemainingLocal} 秒），如网络正常请点击确认，否则将自动恢复。`),
          h(
            'div',
            { class: 'row' },
            h('button', {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              onClick: async () => {
                await api.post('/api/v2/tx/confirm', {});
                store.toast('配置已确认生效', 'ok');
                await store.refreshTxStatus();
              },
            }, '确认保留'),
            h('button', {
              type: 'button',
              class: 'btn btn-sm btn-danger',
              onClick: async () => {
                await api.post('/api/v2/tx/rollback', {});
                store.toast('已撤销并恢复原配置', 'warn');
                await store.refreshTxStatus();
              },
            }, '立即恢复')
          )
        )
      );
    } else {
      txBannerKey = '';
      if (txTickTimer) {
        clearInterval(txTickTimer);
        txTickTimer = null;
      }
    }
  }

  function renderDrawer() {
    if (!drawerHost) return;
    clear(drawerHost);
    const d = store.getState().drawer;
    if (!d.open) return;
    drawerHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: () => store.closeDrawer() }));
    drawerHost.appendChild(
      h(
        'aside',
        { class: 'drawer' },
        h(
          'div',
          { class: 'drawer-head' },
          h('div', null, h('h3', null, d.title), d.subtitle ? h('p', { style: { fontSize: '12.5px', color: 'var(--muted)', marginTop: '2px' } }, d.subtitle) : null),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.closeDrawer() }, '关闭')
        ),
        h('div', { class: 'drawer-body' }, d.content)
      )
    );
  }

  function renderModal() {
    if (!modalHost) return;
    clear(modalHost);
    const m = store.getState().modal;
    if (!m.open) return;
    modalHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: () => store.closeModal() }));
    modalHost.appendChild(
      h(
        'div',
        { class: 'modal-wrap', onClick: (ev) => { if (ev.target === ev.currentTarget) store.closeModal(); } },
        h(
          'div',
          { class: 'modal-card' },
          h(
            'div',
            { class: 'modal-head' },
            h('h3', null, m.title),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.closeModal() }, '关闭')
          ),
          h('div', { class: 'modal-body' }, m.content),
          m.footer ? h('div', { class: 'modal-foot' }, m.footer) : null
        )
      )
    );
  }

  function renderCmdk() {
    if (!cmdkHost) return;
    clear(cmdkHost);
    if (!store.getState().cmdkOpen) return;
    const allRoutes = getSearchableRoutes();
    const listEl = h('div', { class: 'cmdk-list' });
    const input = h('input', {
      type: 'text',
      class: 'cmdk-input',
      placeholder: '输入功能名称快速跳转，例如：光模块、Wi-Fi、DHCP、限速、重启…',
      onInput: () => populate(input.value),
    });

    function populate(q) {
      clear(listEl);
      const kw = String(q || '').trim().toLowerCase();
      const hits = allRoutes.filter((r) => !kw || `${r.domainTitle} ${r.title} ${r.route} ${r.keywords || ''}`.toLowerCase().includes(kw)).slice(0, 18);
      if (!hits.length) {
        listEl.appendChild(h('div', { class: 'empty-box', style: { margin: '8px' } }, '未找到匹配的功能'));
        return;
      }
      for (const r of hits) {
        listEl.appendChild(
          h(
            'button',
            {
              type: 'button',
              class: 'cmdk-item',
              onClick: () => {
                store.setCmdkOpen(false);
                store.navigate(r.route);
              },
            },
            h('span', null, r.title),
            h('small', null, r.domainTitle)
          )
        );
      }
    }
    populate('');

    cmdkHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: () => store.setCmdkOpen(false) }));
    cmdkHost.appendChild(
      h(
        'div',
        { class: 'modal-wrap', style: { alignItems: 'start', paddingTop: '12vh' }, onClick: (ev) => { if (ev.target === ev.currentTarget) store.setCmdkOpen(false); } },
        h('div', { class: 'cmdk-box' }, input, listEl)
      )
    );
    setTimeout(() => { try { input.focus(); } catch (_) {} }, 20);
  }

  function renderToasts() {
    if (!toastHost) return;
    clear(toastHost);
    for (const t of store.getState().toasts) {
      toastHost.appendChild(h('div', { class: `toast toast-${t.tone}` }, t.message));
    }
  }

  async function renderActiveView(force = false) {
    if (!viewHost) return;
    const st = store.getState();
    const key = `${st.route.domain}/${st.route.subRoute}`;
    if (!force && key === lastRenderRouteKey) return;
    lastRenderRouteKey = key;
    const seq = ++renderSeq;
    clear(viewHost);
    viewHost.appendChild(h('div', { class: 'empty-box' }, '正在加载…'));
    const node = await renderDomainRoute(buildCtx(), st.route.domain, st.route.subRoute);
    if (seq !== renderSeq) return;
    clear(viewHost);
    if (node) viewHost.appendChild(node);
  }

  function onKeyDown(ev) {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
      ev.preventDefault();
      if (store.getState().auth.authenticated) store.setCmdkOpen(!store.getState().cmdkOpen);
    } else if (ev.key === 'Escape') {
      const st = store.getState();
      if (st.cmdkOpen) store.setCmdkOpen(false);
      else if (st.modal.open) store.closeModal();
      else if (st.drawer.open) store.closeDrawer();
      else if (st.mobileNavOpen) store.setMobileNav(false);
    }
  }
  if (typeof window !== 'undefined') window.addEventListener('keydown', onKeyDown);

  const unsub = store.subscribe((st, changed) => {
    if (!st.auth.authenticated) {
      if (changed.includes('auth')) renderLoginScreen();
      return;
    }
    const wasUnmounted = !shellMounted;
    ensureShellDom();
    if (wasUnmounted || changed.some((k) => ['route', 'overview', 'capabilities', 'mobileNavOpen'].includes(k))) {
      renderSidebar();
    }
    if (wasUnmounted || changed.some((k) => ['route', 'overview', 'theme', 'mobileNavOpen'].includes(k))) {
      renderTopbar();
    }
    if (wasUnmounted || changed.includes('txStatus')) renderBanners();
    if (wasUnmounted || changed.includes('drawer')) renderDrawer();
    if (wasUnmounted || changed.includes('modal')) renderModal();
    if (wasUnmounted || changed.includes('cmdkOpen')) renderCmdk();
    if (wasUnmounted || changed.includes('toasts')) renderToasts();
    if (wasUnmounted || changed.includes('route')) {
      renderActiveView(true);
    }
  });

  if (store.getState().auth.authenticated) {
    ensureShellDom();
    renderSidebar();
    renderTopbar();
    renderBanners();
    renderActiveView(true);
  } else if (store.getState().auth.checked) {
    renderLoginScreen();
  }

  return {
    refreshView: () => renderActiveView(true),
    destroy: () => {
      unsub();
      if (txTickTimer) clearInterval(txTickTimer);
      if (typeof window !== 'undefined') window.removeEventListener('keydown', onKeyDown);
    },
  };
}
