// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Clean Single-Level Shell (Zero Double Menus, Zero Jargon)

import { h, renderAlert, fmtDuration } from '../lib/ui-kit.js';
import {
  NAV_DOMAINS,
  SIDEBAR_SUBMENUS,
  findDomain,
  getSearchableRoutes,
  renderDomainRoute,
  resolveSidebarSubItem,
} from '../lib/router.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const SETUP_DONE_KEY = 'ferro_setup_done';

function readSetupDone() {
  try {
    return typeof localStorage !== 'undefined' && localStorage.getItem(SETUP_DONE_KEY) === '1';
  } catch (_) {
    return false;
  }
}

function writeSetupDone(done) {
  try {
    if (typeof localStorage === 'undefined') return;
    if (done) localStorage.setItem(SETUP_DONE_KEY, '1');
    else localStorage.removeItem(SETUP_DONE_KEY);
  } catch (_) {}
}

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
  chevron: [['path', { d: 'M9 6l6 6-6 6' }]],
  user: [['circle', { cx: 12, cy: 8, r: 4 }], ['path', { d: 'M4.5 20a7.5 7.5 0 0 1 15 0' }]],
  lock: [['rect', { x: 4, y: 11, width: 16, height: 10, rx: 2.5 }], ['path', { d: 'M8 11V7.5a4 4 0 0 1 8 0V11' }]],
  eye: [['path', { d: 'M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12Z' }], ['circle', { cx: 12, cy: 12, r: 3 }]],
  eyeOff: [['path', { d: 'M3 3l18 18M10.6 10.6a2.8 2.8 0 0 0 2.8 2.8M9.9 5.3A10.7 10.7 0 0 1 12 5.5c6.2 0 10 6.5 10 6.5a17 17 0 0 1-3.3 4.1M6.4 6.4A17 17 0 0 0 2 12s3.8 6.5 10 6.5c1.5 0 2.9-.3 4.1-.9' }]],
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

function animatedCheckSvg(valid = false) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 20 20');
  svg.setAttribute('class', `forge-check${valid ? ' is-valid' : ''}`);
  svg.setAttribute('aria-hidden', 'true');
  const bg = document.createElementNS(SVG_NS, 'circle');
  bg.setAttribute('cx', '10');
  bg.setAttribute('cy', '10');
  bg.setAttribute('r', '7');
  bg.setAttribute('fill', 'none');
  bg.setAttribute('stroke', 'var(--border)');
  bg.setAttribute('stroke-width', '1.6');
  const ring = document.createElementNS(SVG_NS, 'circle');
  ring.setAttribute('cx', '10');
  ring.setAttribute('cy', '10');
  ring.setAttribute('r', '7');
  ring.setAttribute('class', 'fc-ring');
  const fill = document.createElementNS(SVG_NS, 'circle');
  fill.setAttribute('cx', '10');
  fill.setAttribute('cy', '10');
  fill.setAttribute('r', '7');
  fill.setAttribute('class', 'fc-fill');
  const tick = document.createElementNS(SVG_NS, 'path');
  tick.setAttribute('d', 'M7 10.2l2 2 4-4.2');
  tick.setAttribute('class', 'fc-tick');
  svg.appendChild(bg);
  svg.appendChild(ring);
  svg.appendChild(fill);
  svg.appendChild(tick);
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
  let showSetupPill = false;
  let setupAuditProbed = false;
  let setupDismissedInSession = false;
  let passwordEmpty = Boolean(store.getState().auth?.passwordEmpty);
  let passwordStatusProbed = false;
  let passwordPromptShown = false;
  let loginProbeSeq = 0;
  const isCompactViewport = () => typeof window !== 'undefined' && window.innerWidth <= 640;
  let compactTopbar = isCompactViewport();
  let lastRouteDomain = '';
  let expandedDomains = new Set([store.getState().route?.domain || 'overview']);

  let sidebarHost, topbarHost, bannerHost, viewHost, drawerHost, modalHost, cmdkHost, toastHost, veilHost;

  async function probeSetupStatus() {
    if (setupAuditProbed) return;
    setupAuditProbed = true;
    const localDone = readSetupDone();
    if (localDone) showSetupPill = false;
    try {
      const res = await api.get('/api/v2/system/setup/audit');
      if (setupDismissedInSession) return;
      if (res && typeof res === 'object') {
        if (res.setup_completed === true) {
          writeSetupDone(true);
          showSetupPill = false;
        } else if (res.setup_completed === false) {
          writeSetupDone(false);
          showSetupPill = true;
        } else {
          showSetupPill = !localDone;
        }
        renderTopbar();
      }
    } catch (_) {
      // Keep topbar button hidden on audit failure to avoid stale flashes.
    }
  }

  function pwField(id, ph, ac, onIn) {
    let vis = false;
    const ck = animatedCheckSvg(false);
    const input = h('input', { id, type: 'password', placeholder: ph, autocomplete: ac, onInput: () => onIn(input.value, ck) });
    const eye = h('button', {
      type: 'button',
      class: 'forge-eye-btn',
      'aria-label': '显示密码',
      title: '显示或隐藏密码',
      onClick: () => {
        vis = !vis;
        input.type = vis ? 'text' : 'password';
        eye.setAttribute('aria-label', vis ? '隐藏密码' : '显示密码');
        clear(eye);
        eye.appendChild(svgIcon(vis ? 'eyeOff' : 'eye', 'nav-ic'));
      },
    }, svgIcon('eye', 'nav-ic'));
    return { input, ck, shell: h('div', { class: 'forge-input-shell' }, svgIcon('lock', 'nav-ic'), input, eye, ck) };
  }

  function openSetPasswordModal() {
    passwordPromptShown = true;
    const errBox = h('div', { style: { display: 'none' } });
    const okPw = (v) => v.length >= 4 && v.length <= 128 && !/[\x00\r\n]/.test(v);
    let f1;
    let f2;
    const sync = () => {
      const a = f1.input.value;
      f1.ck.setAttribute('class', `forge-check${okPw(a) ? ' is-valid' : ''}`);
      f2.ck.setAttribute('class', `forge-check${okPw(a) && f2.input.value === a ? ' is-valid' : ''}`);
    };
    f1 = pwField('ferro-setup-new-pass', '请输入新密码（至少 4 位）', 'new-password', sync);
    f2 = pwField('ferro-setup-confirm-pass', '请再次输入新密码', 'new-password', sync);
    const submitBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '立即设置密码');
    const laterBtn = h('button', { type: 'button', class: 'btn', onClick: () => store.closeModal() }, '稍后设置');
    const showErr = (t, m) => { clear(errBox); errBox.appendChild(renderAlert('danger', t, m)); errBox.style.display = 'block'; };
    const setBusy = (b) => {
      submitBtn.disabled = laterBtn.disabled = b;
      clear(submitBtn);
      if (b) submitBtn.appendChild(h('span', { class: 'forge-spin', 'aria-hidden': 'true' }));
      submitBtn.appendChild(document.createTextNode(b ? '正在保存…' : '立即设置密码'));
    };

    async function doSubmit() {
      if (api?.isReplayMode?.() || store.getState().viewMode === 'replay') return showErr('只读回放模式', '回放模式下禁止修改密码。');
      clear(errBox);
      errBox.style.display = 'none';
      const p1 = f1.input.value;
      const p2 = f2.input.value;
      if (p1.length < 4 || p1.length > 128) return showErr('密码长度无效', '新密码需为 4–128 位字符。');
      if (/[\x00\r\n]/.test(p1)) return showErr('格式不支持', '新密码不能包含换行或空字符。');
      if (p1 !== p2) return showErr('两次输入不一致', '请确认两次输入的新密码完全一致。');
      setBusy(true);
      try {
        await api.setPassword(p1, '');
        f1.input.value = f2.input.value = '';
        passwordEmpty = false;
        passwordStatusProbed = true;
        store.setState((cur) => ({ auth: { ...cur.auth, passwordEmpty: false } }));
        store.closeModal();
        renderTopbar();
        store.toast('管理员密码已设置生效', 'ok');
      } catch (err) {
        setBusy(false);
        showErr('设置失败', String(err?.message || err || '请稍后重试'));
      }
    }

    submitBtn.addEventListener('click', doSubmit);
    store.openModal(
      '请设置管理员密码',
      h(
        'form',
        { class: 'stack', onSubmit: (ev) => { ev.preventDefault(); doSubmit(); } },
        renderAlert('info', '保护路由器管理安全', '当前设备尚未设置管理员密码，建议立即设置 4 位以上密码。'),
        errBox,
        h('div', { class: 'field' }, h('label', { for: 'ferro-setup-new-pass' }, '新密码'), f1.shell),
        h('div', { class: 'field' }, h('label', { for: 'ferro-setup-confirm-pass' }, '确认新密码'), f2.shell)
      ),
      h('div', { class: 'row' }, laterBtn, submitBtn)
    );
    setTimeout(() => { try { f1.input.focus(); } catch (_) {} }, 30);
  }

  function maybePromptSetPassword() {
    if (!passwordEmpty || passwordPromptShown || !shellMounted) return;
    passwordPromptShown = true;
    Promise.resolve().then(() => {
      if (!passwordEmpty || !shellMounted || !store.getState().auth.authenticated) return;
      if (store.getState().modal?.open) { passwordPromptShown = false; return; }
      openSetPasswordModal();
    });
  }

  async function probePasswordStatus() {
    if (passwordStatusProbed) {
      if (passwordEmpty) { renderTopbar(); maybePromptSetPassword(); }
      return;
    }
    passwordStatusProbed = true;
    if (typeof api?.authStatus !== 'function') return;
    try {
      const res = await api.authStatus();
      if (!shellMounted || !store.getState().auth.authenticated) return;
      if (res && typeof res.password_empty === 'boolean') {
        passwordEmpty = res.password_empty;
        renderTopbar();
        if (passwordEmpty) maybePromptSetPassword();
      }
    } catch (_) {}
  }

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

    const initUser = st.auth.username || 'root';
    const userCheck = animatedCheckSvg(Boolean(initUser.trim()));
    const userInput = h('input', {
      id: 'ferro-login-user',
      type: 'text',
      value: initUser,
      autocomplete: 'username',
      required: true,
      onInput: () => { userCheck.setAttribute('class', `forge-check${userInput.value.trim() ? ' is-valid' : ''}`); },
    });
    const loginPw = pwField(
      'ferro-login-pass',
      passwordEmpty ? '未设置密码，可直接留空登录' : '请输入管理密码',
      'current-password',
      (v, ck) => { ck.setAttribute('class', `forge-check${passwordEmpty || v.length > 0 ? ' is-valid' : ''}`); }
    );
    const passInput = loginPw.input;
    const passCheck = loginPw.ck;
    const emptyHintBox = h('div', {
      class: 'alert alert-info',
      style: { display: passwordEmpty ? 'block' : 'none', marginTop: '8px', padding: '8px 12px', fontSize: '12.5px', lineHeight: '1.45' },
    }, '新设备尚未设置管理员密码，可直接点击登录');
    if (passwordEmpty) passCheck.setAttribute('class', 'forge-check is-valid');

    const errBox = h(
      'div',
      { style: { display: st.auth.error ? 'block' : 'none' } },
      st.auth.error ? renderAlert('danger', '登录失败', st.auth.error) : null
    );
    const submitBtn = h(
      'button',
      {
        type: 'submit',
        class: 'btn btn-primary forge-stagger forge-d3',
        style: { width: '100%', height: '44px', fontSize: '14.5px', borderRadius: '12px' },
      },
      '登录管理控制台'
    );

    function setSubmitting(busy) {
      submitBtn.disabled = busy;
      clear(submitBtn);
      if (busy) {
        submitBtn.appendChild(h('span', { class: 'forge-spin', 'aria-hidden': 'true' }));
        submitBtn.appendChild(document.createTextNode('正在验证身份…'));
      } else {
        submitBtn.appendChild(document.createTextNode('登录管理控制台'));
      }
    }

    const form = h(
      'form',
      {
        class: 'login-card',
        onSubmit: async (ev) => {
          ev.preventDefault();
          setSubmitting(true);
          form.className = 'login-card';
          clear(errBox);
          errBox.style.display = 'none';
          try {
            const resp = await api.login(userInput.value.trim() || 'root', passInput.value);
            passInput.value = '';
            const hasEmptyFlag = typeof resp?.password_empty === 'boolean';
            const isEmpty = hasEmptyFlag ? resp.password_empty : passwordEmpty;
            passwordEmpty = isEmpty;
            passwordStatusProbed = hasEmptyFlag;
            passwordPromptShown = false;
            store.setState({
              auth: {
                checked: true,
                authenticated: true,
                username: resp?.username || userInput.value.trim() || 'root',
                csrfToken: resp?.csrf_token || api.getCsrf(),
                passwordEmpty: isEmpty,
                error: '',
              },
            });
            if (typeof onLoginSuccess === 'function') await onLoginSuccess();
          } catch (err) {
            const msg = err?.code === 'UNAUTHORIZED' ? '用户名或密码不正确，请重试。' : String(err?.message || err);
            errBox.appendChild(renderAlert('danger', '无法登录', msg));
            errBox.style.display = 'block';
            setSubmitting(false);
            form.className = 'login-card is-shake';
            setTimeout(() => { form.className = 'login-card'; }, 400);
          }
        },
      },
      h(
        'div',
        { class: 'login-brand forge-stagger' },
        brandLogoSvg(),
        h('div', null, h('h1', null, 'FerroOS'), h('p', null, `${board.model} · 路由器管理中心`))
      ),
      errBox,
      h(
        'div',
        { class: 'field forge-stagger forge-d1' },
        h('label', { for: 'ferro-login-user' }, '管理员账号'),
        h('div', { class: 'forge-input-shell' }, svgIcon('user', 'nav-ic'), userInput, userCheck)
      ),
      h(
        'div',
        { class: 'field forge-stagger forge-d2' },
        h('label', { for: 'ferro-login-pass' }, '管理密码'),
        loginPw.shell,
        emptyHintBox
      ),
      submitBtn,
      h(
        'div',
        { class: 'login-meta-strip forge-stagger forge-d3' },
        h('span', { class: 'mono' }, board.model),
        h('span', null, '本地安全会话 · 纯净离线控制台')
      )
    );

    rootEl.appendChild(h('div', { class: 'login-page' }, h('div', { class: 'login-bezel' }, form)));
    const probeId = ++loginProbeSeq;
    if (typeof api?.authStatus === 'function') {
      api.authStatus().then((info) => {
        if (probeId !== loginProbeSeq || shellMounted) return;
        if (info && info.password_empty === true) {
          passwordEmpty = true;
          passInput.placeholder = '未设置密码，可直接留空登录';
          passCheck.setAttribute('class', 'forge-check is-valid');
          emptyHintBox.style.display = 'block';
        } else if (info && info.password_empty === false) {
          passwordEmpty = false;
          passInput.placeholder = '请输入管理密码';
          passCheck.setAttribute('class', `forge-check${passInput.value.length > 0 ? ' is-valid' : ''}`);
          emptyHintBox.style.display = 'none';
        }
      }).catch(() => {});
    }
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
    if (activeDomain !== lastRouteDomain) {
      lastRouteDomain = activeDomain;
      expandedDomains = new Set([activeDomain]);
    }
    const activeSub = resolveSidebarSubItem(activeDomain, st.route.subRoute);
    const activeSubRoute = activeSub ? activeSub.route : '';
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
        const subItems = SIDEBAR_SUBMENUS[dom.key] || [];
        const isOpen = subItems.length > 0 && expandedDomains.has(dom.key);
        const badge = dom.key === 'clients' && clientTotal != null
          ? h('span', { class: 'sb-count' }, String(clientTotal))
          : null;

        const primaryBtn = h(
          'button',
          {
            type: 'button',
            class: `sb-link${isActive ? ' active' : ''}${isOpen ? ' open' : ''}`,
            'aria-expanded': subItems.length ? (isOpen ? 'true' : 'false') : null,
            onClick: () => {
              if (isActive && subItems.length) {
                if (expandedDomains.has(dom.key)) expandedDomains.delete(dom.key);
                else expandedDomains.add(dom.key);
                renderSidebar();
                return;
              }
              expandedDomains = new Set([dom.key]);
              lastRouteDomain = dom.key;
              if (!subItems.length) store.setMobileNav(false);
              store.navigate(dom.key === 'overview' ? 'overview' : `${dom.key}/${dom.defaultSub}`);
            },
          },
          svgIcon(dom.icon),
          h('span', null, dom.title),
          badge,
          subItems.length ? svgIcon('chevron', 'sb-chevron') : null
        );

        const subMenuEl = isOpen
          ? h(
              'div',
              { class: 'sb-sub' },
              ...subItems.map((sub) =>
                h(
                  'button',
                  {
                    type: 'button',
                    class: `sb-sub-link${isActive && sub.route === activeSubRoute ? ' active' : ''}`,
                    onClick: () => {
                      store.setMobileNav(false);
                      store.navigate(sub.route);
                    },
                  },
                  sub.title
                )
              )
            )
          : null;

        nav.appendChild(
          h('div', { class: `sb-group-item${isOpen ? ' open' : ''}` }, primaryBtn, subMenuEl)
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
    const activeSub = resolveSidebarSubItem(st.route.domain, st.route.subRoute);
    const home = st.overview?.home || null;
    const netUp = home ? Boolean(home.internet?.up) : true;
    const pon = home?.pon || null;
    const ponModeMap = { '10gepon_sym': '10G-EPON', '10gepon_asym': '10G-EPON', epon: 'EPON', xgspon: 'XGS-PON', xgpon: 'XG-PON', gpon: 'GPON' };
    const ponRawMode = String(pon?.mode || '').trim().toLowerCase().replace(/-/g, '');
    const ponLbl = ponModeMap[ponRawMode] || (ponRawMode.includes('10gepon') ? '10G-EPON' : pon?.mode ? String(pon.mode).toUpperCase() : 'PON');
    const ponUp = Boolean(
      pon && (pon.state_num === 5 || pon.service_ready === true || pon.registered === true ||
        String(pon.auth_status || '').toLowerCase() === 'authenticated' ||
        /^o5\b|(?:epon_)?link_up|registered|authenticated/i.test(String(pon.state || '')))
    );
    const ponState = ponUp ? `${ponLbl} 在线` : (pon?.state || '');
    const rtt = home?.wan?.rtt_ms;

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
          'aria-label': st.mobileNavOpen ? '收起菜单' : '展开菜单',
          'aria-expanded': st.mobileNavOpen ? 'true' : 'false',
          onClick: () => store.setMobileNav(!st.mobileNavOpen),
        },
        svgIcon('menu')
      )
    );
    topbarHost.appendChild(h('h1', { class: 'tb-title' }, activeSub ? activeSub.title : dom.title));
    topbarHost.appendChild(
      h('span', { class: `tb-status ${statusCls}`.trim() }, h('i', { class: 'tb-dot' }), statusText)
    );
    if (ponState) {
      topbarHost.appendChild(h('span', { class: 'tb-sep' }));
      topbarHost.appendChild(h('span', { class: 'tb-uptime' }, ponState));
    }

    const tools = h(
      'div',
      { class: 'tb-tools' },
      passwordEmpty
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm pw-empty-pill',
              title: '当前尚未设置管理员密码，点击立即设置',
              'aria-label': '未设密码，点击设置管理员密码',
              style: {
                background: 'var(--amber-soft)',
                borderColor: 'rgba(224, 145, 31, 0.36)',
                color: 'var(--amber)',
                fontWeight: '620',
                borderRadius: '999px',
                padding: compactTopbar ? '4px 8px' : '5px 11px',
                fontSize: compactTopbar ? '12px' : '12.5px',
                whiteSpace: 'nowrap',
                flexShrink: '0',
              },
              onClick: () => {
                store.setMobileNav(false);
                openSetPasswordModal();
              },
            },
            '未设密码'
          )
        : null,
      showSetupPill && !(compactTopbar && passwordEmpty)
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm wizard-pill',
              title: '新手流程化向导：一键体检并配置为满速最优参数',
              'aria-label': '一键满速优化',
              style: { whiteSpace: 'nowrap', flexShrink: 0 },
              onClick: () => {
                store.setMobileNav(false);
                store.navigate('system/setup');
              },
            },
            h('span', null, compactTopbar ? '⚡ 满速' : '⚡ 一键满速优化')
          )
        : null,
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
                store.setMobileNav(false);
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
  function onSetupDone() {
    setupDismissedInSession = true;
    writeSetupDone(true);
    if (showSetupPill) {
      showSetupPill = false;
      renderTopbar();
    }
  }
  function onResize() {
    const nextCompact = isCompactViewport();
    if (nextCompact !== compactTopbar) {
      compactTopbar = nextCompact;
      if (shellMounted) renderTopbar();
    }
  }
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('ferro:setup-done', onSetupDone);
    window.addEventListener('resize', onResize);
  }

  const unsub = store.subscribe((st, changed) => {
    if (!st.auth.authenticated) {
      setupAuditProbed = false;
      setupDismissedInSession = false;
      showSetupPill = false;
      passwordEmpty = false;
      passwordStatusProbed = false;
      passwordPromptShown = false;
      if (changed.includes('auth')) renderLoginScreen();
      return;
    }
    const wasUnmounted = !shellMounted;
    ensureShellDom();
    if (wasUnmounted || changed.some((k) => ['route', 'overview', 'capabilities', 'mobileNavOpen'].includes(k))) {
      renderSidebar();
    }
    if (wasUnmounted || changed.some((k) => ['route', 'overview', 'theme', 'mobileNavOpen', 'auth'].includes(k))) {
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
    if (wasUnmounted || changed.includes('auth')) {
      probeSetupStatus();
      probePasswordStatus();
    }
  });

  if (store.getState().auth.authenticated) {
    ensureShellDom();
    renderSidebar();
    renderTopbar();
    renderBanners();
    renderActiveView(true);
    probeSetupStatus();
    probePasswordStatus();
  } else if (store.getState().auth.checked) {
    renderLoginScreen();
  }

  return {
    refreshView: () => renderActiveView(true),
    destroy: () => {
      unsub();
      if (txTickTimer) clearInterval(txTickTimer);
      if (typeof window !== 'undefined') {
        window.removeEventListener('keydown', onKeyDown);
        window.removeEventListener('ferro:setup-done', onSetupDone);
        window.removeEventListener('resize', onResize);
      }
    },
  };
}
