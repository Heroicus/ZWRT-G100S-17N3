// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Apple macOS 27 / iOS 27 Liquid Glass Shell (Zero Jargon, Safe Logout Dialog, Real-Time SSE)

import { overviewLink, optical } from '../views/overview/link.js';
import { h, clearEl as clear, ponInfo, renderAlert, fmtDuration, fmtBitRate, fmtTimestamp, renderForgeField, isUserBusyIn, preserveUiState } from '../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending, isTxFailed, formatTxDomains } from '../lib/api.js';
import {
  NAV_DOMAINS,
  SIDEBAR_SUBMENUS,
  findDomain,
  getSearchableRoutes,
  renderDomainRoute,
  resolveSidebarSubItem,
} from '../lib/router.js';

import { renderNavIconSvg, renderBrandLogoSvg } from '../lib/icons.js';

export const ROUTE_TOPIC_MAP = {
  overview: ['overview', 'clients'],
  'overview/connections': ['connections'],
  'overview/resources': ['overview'],
  'clients/list': ['clients'],
  'clients/policy': ['clients', 'clients_policy'],
  'traffic/qos': ['qos'],
  'traffic/apps': ['apps'],
  'traffic/history': ['history'],
  'wan/pon': ['pon'],
  'wan/multiwan': ['multiwan'],
  'wan/interfaces': ['interfaces'],
  'wan/iptv': ['iptv'],
  'wireless/radios': ['radios'],
  'wireless/mesh': ['mesh', 'clients'],
  'wireless/roaming': ['roaming'],
  'wireless/fttr': ['fttr'],
  'security/proxy': ['proxy', 'app_store'],
  'security/vpn': ['wireguard', 'vpn'],
  'security/firewall': ['firewall'],
  'security/nat': ['nat'],
  'security/access': ['access'],
  'services/dhcp': ['dhcp'],
  'services/dns': ['dns'],
  'services/lan': ['lan'],
  'services/access': ['portal'],
  'services/ddns': ['ddns', 'upnp'],
  'services/storage': ['storage'],
  'services/tools': ['tools'],
  'system/ota': ['sys_general'],
  'system/extensions': ['app_store'],
  'system/services': ['sys_services'],
  'system/logs': ['logs'],
  'system/backup': ['sys_backup'],
  'lab/hwdiag': ['hwdiag', 'overview'],
  'lab/blackbox': [],
};

export function topicsForRoute(route) {
  const domain = String(route?.domain || 'overview').trim() || 'overview';
  const sub = String(route?.subRoute || '').trim();
  const rawKey = sub && sub !== domain ? `${domain}/${sub}` : domain;
  if (rawKey === 'system/setup') return [];
  if (rawKey === 'system/processes') return ['processes'];
  if (rawKey === 'services/access-pppoe' || rawKey === 'services/pppoe') return ['pppoe'];
  if (rawKey === 'services/portal') return ['portal'];
  if (Object.hasOwn(ROUTE_TOPIC_MAP, rawKey)) return [...ROUTE_TOPIC_MAP[rawKey]];
  const item = resolveSidebarSubItem(domain, sub);
  if (item && Object.hasOwn(ROUTE_TOPIC_MAP, item.route)) return [...ROUTE_TOPIC_MAP[item.route]];
  return ['overview'];
}

const DELTA_PRIME_MAP = {
  'iptv.delta': '/api/wan/iptv',
  'radios.delta': '/api/wireless/radios',
  'roaming.delta': '/api/wireless/roaming',
  'proxy.delta': '/api/security/ipsec-gw',
  'wireguard.delta': '/api/security/wireguard',
  'vpn.delta': '/api/security/vpn',
  'firewall.delta': '/api/security/firewall',
  'nat.delta': '/api/security/nat',
  'access.delta': '/api/security/sessions',
  'dhcp.delta': '/api/services/dhcp',
  'dns.delta': '/api/services/dns',
  'lan.delta': '/api/services/lan',
  'portal.delta': '/api/security/portal',
  'pppoe.delta': '/api/security/pppoe-server',
  'ddns.delta': '/api/services/ddns',
  'upnp.delta': '/api/services/upnp',
  'storage.delta': '/api/services/storage',
  'tools.delta': '/api/services/tools',
  'sys_general.delta': '/api/system/general',
  'app_store.delta': '/api/system/app-config?app=all',
  'sys_services.delta': '/api/system/services',
  'sys_backup.delta': '/api/system/backup',
};

const OTA_SNOOZE_KEY = 'ferro_ota_snooze';
const OTA_IGNORE_KEY = 'ferro_ota_ignore';
const OTA_SNOOZE_MS = 6 * 3600 * 1000;
const fmtVer = (v) => String(v || '').trim().replace(/^v/i, '').replace(/^(\d+\.\d+)\.0(?=$|-)/, '$1');

function fmtShortUptime(sec) {
  if (sec == null || Number.isNaN(Number(sec))) return '';
  const s = Math.max(0, Math.floor(Number(sec)));
  const d = Math.floor(s / 86400);
  if (d > 0) return `${d}天`;
  const hr = Math.floor(s / 3600);
  if (hr > 0) return `${hr}小时`;
  const m = Math.floor(s / 60);
  return m > 0 ? `${m}分` : `${s}秒`;
}

function resolveGatewayHost(st) {
  if (typeof location !== 'undefined' && location.hostname) return location.hostname;
  const lanIp = st?.overview?.home?.lan?.ipaddr || st?.overview?.lan?.ipaddr;
  return String(lanIp || '192.168.10.1').trim();
}

function extractBoardIdentity(state) {
  const ov = state.overview || {};
  const cap = state.capabilities || {};
  const hl = state.health || {};
  const ok = (...xs) => xs.map((v) => String(v || '').trim()).find((s) => s && s !== 'unknown') || '';
  const compatible = ok(ov.compatible, cap.compatible, hl.compatible);
  const boardId = ok(ov.board_id, cap.board_id, hl.board_id, compatible.replace(/^zte,(?:zxen-)?/i, ''));
  const model = ok(ov.home?.device?.model, cap.model, hl.model, boardId.toUpperCase()) || '设备型号待确认';
  return { board_id: boardId || 'unknown', compatible, model, capabilities: cap };
}

export function mountAppShell({ rootEl, store, api, sse = null, onLoginSuccess, onLogout }) {
  let lastRenderRouteKey = '';
  let renderSeq = 0;
  let shellMounted = false;
  let viewDirty = false;
  let routeViewState = Object.create(null);
  let silentRefreshInFlight = false;
  let sseTopicUnsub = null;
  let txTickTimer = null;
  let txExpireRetryTimer = null;
  let txExpireRetries = 0;
  let txExpireExhausted = false;
  let shellDestroyed = false;
  let txRemainingLocal = 0;
  let txTotalLocal = 90;
  let txDeadlineAtMs = 0;
  let txBannerKey = '';
  let lastSyncedTxRef = null;
  let txExpireRefreshSent = false;
  let txPendingWaitUsed = false;
  let txWasPending = false;
  let txConfirmSucceeded = false;
  let txActionInFlight = false;
  let txConfirmBtnEl = null;
  let txRollbackBtnEl = null;
  let txProgressBarEl = null;
  let txBannerEl = null;
  let txTimerEl = null;
  let txUrgent = false;
  let txFormatText = null;
  let cmdkClientsCache = null;
  let viewEnterTimer = null;
  let logoutConfirmOpen = false;
  let logoutBusy = false;

  const syncTxProgress = (rem) => {
    if (!txProgressBarEl) return;
    const tot = Math.max(1, txTotalLocal || 90);
    const pct = Math.max(0, Math.min(100, (Math.max(0, rem) / tot) * 100));
    txProgressBarEl.style.width = `${pct.toFixed(1)}%`;
  };
  const clearTxRetryTimer = (resetCount = true) => {
    if (txExpireRetryTimer) {
      clearTimeout(txExpireRetryTimer);
      txExpireRetryTimer = null;
    }
    if (resetCount) {
      txExpireRetries = 0;
      txExpireExhausted = false;
    }
  };
  const clearTxTimer = (resetRetry = true) => {
    if (txTickTimer) {
      clearInterval(txTickTimer);
      txTickTimer = null;
    }
    if (resetRetry) clearTxRetryTimer();
  };
  const scheduleTxExpireRetry = (fn, onExhausted = null) => {
    clearTxRetryTimer(false);
    if (shellDestroyed || txTickTimer) return;
    if (txExpireRetries >= 5) {
      txExpireExhausted = true;
      onExhausted?.();
      return;
    }
    txExpireRetries += 1;
    txExpireRetryTimer = setTimeout(fn, 3000);
  };
  const canRefreshActiveViewOnRevert = () => {
    if (shellDestroyed || !shellMounted || !viewHost) return false;
    const st = store.getState();
    if (!st.auth?.authenticated || st.viewMode === 'replay') return false;
    if (st.modal?.open || st.drawer?.open || st.cmdkOpen || logoutConfirmOpen) return false;
    if (viewDirty || Boolean(viewHost.firstChild?._sseBusy?.())) return false;
    if (typeof document !== 'undefined' && document.activeElement) {
      const ae = document.activeElement;
      const tag = String(ae.tagName || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
        const inView = typeof viewHost.contains === 'function' ? viewHost.contains(ae) : true;
        if (inView) return false;
      }
    }
    return true;
  };
  const notifyTxReverted = () => {
    if (!txWasPending || txConfirmSucceeded) {
      txWasPending = false;
      txConfirmSucceeded = false;
      return;
    }
    txWasPending = false;
    txConfirmSucceeded = false;
    api?.clearCache?.();
    const canRefresh = canRefreshActiveViewOnRevert();
    if (canRefresh) {
      Promise.resolve(renderActiveView(true, { animate: false })).catch(() => {});
    }
    if (
      (!shellMounted || canRefresh)
      && typeof window !== 'undefined'
      && typeof window.dispatchEvent === 'function'
      && typeof CustomEvent === 'function'
    ) {
      window.dispatchEvent(new CustomEvent('ferro:tx-reverted'));
    }
  };

  const isPasswordEmpty = () => Boolean(store.getState().auth?.passwordEmpty);
  const setPasswordEmpty = (val) => {
    const next = Boolean(val);
    if (isPasswordEmpty() !== next) {
      store.setState((cur) => ({ auth: { ...cur.auth, passwordEmpty: next } }));
    }
  };
  let passwordStatusProbed = false;
  let passwordPromptShown = false;
  let otaInfo = null;
  let otaProbed = false;
  let otaPromptShown = false;
  let loginProbeSeq = 0;
  const isCompactViewport = () => typeof window !== 'undefined' && window.innerWidth <= 640;
  let compactTopbar = isCompactViewport();
  let lastRouteDomain = '';
  let expandedDomains = new Set([store.getState().route?.domain || 'overview']);

  let sidebarHost, topbarHost, bannerHost, subnavHost, viewHost, dockHost, moreSheetHost, drawerHost, modalHost, logoutModalHost, cmdkHost, toastHost, veilHost;
  let loginSubEl = null;
  let sbClientCountEl = null, sbBrandSubEl = null, sbHostEl = null, dockClientCountEl = null;
  let tbStatusEl = null, tbStatusTextEl = null, tbRttEl = null, tbSepEl = null, tbUptimeEl = null;
  let tbRateSepEl = null, tbRateEl = null, tbRateDnEl = null, tbRateUpEl = null;
  let txCountdownEl = null;

  function syncLoginBoard(st) {
    const b = extractBoardIdentity(st);
    if (loginSubEl) loginSubEl.textContent = b.model;
  }

  function closeLogoutConfirmModal() {
    if (!logoutConfirmOpen && !logoutModalHost?.firstChild) return;
    logoutConfirmOpen = false;
    logoutBusy = false;
    if (logoutModalHost) clear(logoutModalHost);
  }

  function openLogoutConfirmModal() {
    if (shellDestroyed || !shellMounted || !logoutModalHost) return;
    if (store.getState().mobileNavOpen) store.setMobileNav(false);
    logoutConfirmOpen = true;
    logoutBusy = false;
    clear(logoutModalHost);

    const cancelBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-glass',
        onClick: () => closeLogoutConfirmModal(),
      },
      '取消'
    );
    const confirmBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-danger-solid',
        onClick: async () => {
          if (logoutBusy) return;
          logoutBusy = true;
          cancelBtn.disabled = true;
          confirmBtn.disabled = true;
          confirmBtn.textContent = '正在退出…';
          try {
            closeLogoutConfirmModal();
            if (typeof onLogout === 'function') await onLogout();
          } catch (_) {
            closeLogoutConfirmModal();
          }
        },
      },
      '退出登录'
    );

    logoutModalHost.appendChild(
      h(
        'div',
        {
          class: 'modal-backdrop is-open logout-confirm-backdrop',
          onClick: (ev) => {
            if (ev.target === ev.currentTarget && !logoutBusy) closeLogoutConfirmModal();
          },
        },
        h(
          'div',
          {
            class: 'liquid-card confirm-dialog',
            role: 'alertdialog',
            'aria-modal': 'true',
            'aria-labelledby': 'ferro-logout-dlg-title',
          },
          h('div', { class: 'confirm-title', id: 'ferro-logout-dlg-title' }, '确定要退出登录吗？'),
          h('div', { class: 'confirm-desc' }, '退出后当前管理窗口将锁定，再次访问需重新输入管理员密码。'),
          h('div', { class: 'confirm-actions' }, cancelBtn, confirmBtn)
        )
      )
    );
  }

  function openSetPasswordModal() {
    passwordPromptShown = true;
    const errBox = h('div', { style: { display: 'none' } });
    const okPw = (v) => v.length >= 4 && v.length <= 128 && !/[\x00\r\n]/.test(v);
    const password = (id, placeholder, isValid, onVal) => renderForgeField({
      id, icon: 'lock', type: 'password', autocomplete: 'new-password', placeholder, isValid, onVal,
    });
    const f1 = password('ferro-setup-new-pass', '请输入新密码（至少 4 位）', okPw, () => f2.sync());
    const f2 = password('ferro-setup-confirm-pass', '请再次输入新密码', (v) => okPw(v) && v === f1.input.value);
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
        passwordStatusProbed = true;
        setPasswordEmpty(false);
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
        renderAlert('info', '保护管理安全', '尚未设置管理员密码，建议立即设置 4 位以上密码。'),
        errBox,
        h('div', { class: 'field' }, h('label', { for: 'ferro-setup-new-pass' }, '新密码'), f1.shell),
        h('div', { class: 'field' }, h('label', { for: 'ferro-setup-confirm-pass' }, '确认新密码'), f2.shell)
      ),
      h('div', { class: 'row' }, laterBtn, submitBtn)
    );
    setTimeout(() => { try { f1.input.focus(); } catch (_) {} }, 30);
  }

  function maybePromptSetPassword() {
    if (!isPasswordEmpty() || passwordPromptShown || !shellMounted) return;
    passwordPromptShown = true;
    Promise.resolve().then(() => {
      if (!isPasswordEmpty() || !shellMounted || !store.getState().auth.authenticated) return;
      if (store.getState().modal?.open) { passwordPromptShown = false; return; }
      openSetPasswordModal();
    });
  }

  async function probePasswordStatus() {
    if (passwordStatusProbed) {
      if (isPasswordEmpty()) { renderTopbar(); maybePromptSetPassword(); }
      return;
    }
    passwordStatusProbed = true;
    if (typeof api?.authStatus !== 'function') return;
    try {
      const res = await api.authStatus();
      if (!shellMounted || !store.getState().auth.authenticated) return;
      if (res && typeof res.password_empty === 'boolean') {
        setPasswordEmpty(res.password_empty);
        renderTopbar();
        if (isPasswordEmpty()) maybePromptSetPassword();
      }
    } catch (_) {}
  }

  const otaEligible = (o) => Boolean(
    o && o.update_available && o.latest_version && !o.heyang_read_only_guard
    && o.board_supported !== false && o.compat_matched !== false
    && o.min_version_ok !== false && o.enough_ram !== false
    && !['downloading', 'verifying', 'flashing'].includes(o.phase)
  );

  function otaSuppressed(ver) {
    try {
      if (typeof localStorage === 'undefined') return false;
      if (localStorage.getItem(OTA_IGNORE_KEY) === ver) return true;
      return Number(localStorage.getItem(OTA_SNOOZE_KEY) || 0) > Date.now();
    } catch (_) { return false; }
  }

  function openOtaUpdateModal(o) {
    if (!otaEligible(o)) return;
    const ver = fmtVer(o.latest_version);
    const cur = o.current_version ? `v${fmtVer(o.current_version)}` : '当前';
    const sz = Number(o.download_size) > 0 ? ` · ${(Number(o.download_size) / 1048576).toFixed(1)} MB` : '';
    const set = (k, v) => { try { localStorage.setItem(k, String(v)); } catch (_) {} };
    store.openModal(
      `发现系统新版本 · v${ver}`,
      h('div', { class: 'stack', style: { gap: '12px' } },
        renderAlert('info', `${cur} → v${ver}${sz}`, '已通过签名与兼容校验，支持保留配置在线升级。'),
        h('div', { class: 'ota-notes' }, o.release_notes || '检测到官方签名新版本，建议前往固件升级页面一键更新。')
      ),
      h('div', { class: 'row', style: { gap: '8px' } },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { set(OTA_IGNORE_KEY, ver); store.closeModal(); } }, '忽略此版本'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { set(OTA_SNOOZE_KEY, Date.now() + OTA_SNOOZE_MS); store.closeModal(); } }, '稍后提醒'),
        h('button', { type: 'button', class: 'btn btn-primary', onClick: () => { store.closeModal(); store.navigate('system/ota'); } }, '立即前往升级')
      )
    );
  }

  function maybePromptOtaUpdate() {
    if (!shellMounted || !store.getState().auth.authenticated || otaPromptShown || isPasswordEmpty()) return;
    if (!otaEligible(otaInfo)) return;
    const st = store.getState();
    if (st.modal?.open || (st.route?.domain === 'system' && st.route?.subRoute === 'ota')) return;
    const ver = fmtVer(otaInfo.latest_version);
    if (otaSuppressed(ver)) return;
    otaPromptShown = true;
    Promise.resolve().then(() => {
      if (!shellMounted || !store.getState().auth.authenticated || store.getState().modal?.open) { otaPromptShown = false; return; }
      openOtaUpdateModal(otaInfo);
    });
  }

  let otaProbeTimer = null;
  function scheduleOtaProbe() {
    if (otaProbed || otaProbeTimer || shellDestroyed) return;
    if (typeof window === 'undefined') {
      probeOtaStatus();
      return;
    }
    otaProbeTimer = setTimeout(() => {
      otaProbeTimer = null;
      if (!shellDestroyed && shellMounted && store.getState().auth.authenticated) {
        probeOtaStatus();
      }
    }, 2500);
  }

  async function probeOtaStatus() {
    if (otaProbed) return;
    otaProbed = true;
    try {
      let res = await api.get('/api/system/ota');
      if (!shellMounted || !store.getState().auth.authenticated) return;
      const nowSec = Math.floor(Date.now() / 1000);
      const stale = !res?.checked_at || (nowSec > 1735689600 && Math.abs(nowSec - Number(res.checked_at)) >= 900);
      if (stale && !['downloading', 'verifying', 'flashing'].includes(res?.phase)) {
        const fresh = await api.get('/api/system/ota?check=1').catch(() => null);
        if (fresh) res = fresh;
      }
      if (!shellMounted || !store.getState().auth.authenticated) return;
      otaInfo = res || null;
      renderTopbar();
      maybePromptOtaUpdate();
    } catch (_) {}
  }

  function buildCtx() {
    const st = store.getState();
    const hasTxBanner = (id) => {
      const tx = store.getState().txStatus;
      return tx?.tx_id === id && isTxPending(tx);
    };
    return { api, store, sse, viewState: routeViewState, board: extractBoardIdentity(st), hasTxBanner };
  }

  // Lock-Screen Liquid Glass Login View (#26, #27 — Zero Jargon, Preserves #ferro-login-pass)
  function renderLoginScreen() {
    shellMounted = false;
    logoutConfirmOpen = false;
    logoutBusy = false;
    dockClientCountEl = null;
    subnavHost = dockHost = moreSheetHost = logoutModalHost = null;
    rootEl.className = '';
    clear(rootEl);
    const st = store.getState();
    const board = extractBoardIdentity(st);
    const loginUser = String(st.auth?.username || 'root').trim() || 'root';
    const pwEmpty = isPasswordEmpty();

    const passInput = h('input', {
      id: 'ferro-login-pass',
      type: 'password',
      class: 'login-input',
      autocomplete: 'current-password',
      placeholder: pwEmpty ? '未设置密码，可直接点击登录' : '输入管理员密码',
      'aria-label': '管理员密码',
    });
    passInput.value = '';

    const emptyHintBox = h(
      'div',
      {
        class: 'login-empty-hint',
        style: { display: pwEmpty ? 'block' : 'none' },
      },
      '尚未设置管理员密码，可直接点击登录'
    );

    const errBox = h(
      'div',
      { class: 'login-err-wrap', style: { display: st.auth.error ? 'block' : 'none' } },
      st.auth.error ? renderAlert('danger', '无法登录', st.auth.error) : null
    );

    const submitBtn = h(
      'button',
      {
        type: 'submit',
        class: 'btn btn-primary login-submit',
      },
      '登录'
    );

    function setSubmitting(busy) {
      submitBtn.disabled = busy;
      clear(submitBtn);
      if (busy) {
        submitBtn.appendChild(h('span', { class: 'forge-spin', 'aria-hidden': 'true' }));
        submitBtn.appendChild(document.createTextNode('正在登录…'));
      } else {
        submitBtn.appendChild(document.createTextNode('登录'));
      }
    }

    const platter = h(
      'form',
      {
        class: 'login-card liquid-card login-platter',
        onSubmit: async (ev) => {
          ev.preventDefault();
          setSubmitting(true);
          platter.className = 'login-card liquid-card login-platter';
          clear(errBox);
          errBox.style.display = 'none';
          try {
            const resp = await api.login(loginUser, passInput.value);
            passInput.value = '';
            const hasEmptyFlag = typeof resp?.password_empty === 'boolean';
            const isEmpty = hasEmptyFlag ? resp.password_empty : isPasswordEmpty();
            passwordStatusProbed = hasEmptyFlag;
            passwordPromptShown = false;
            store.setState({
              auth: {
                checked: true,
                authenticated: true,
                username: resp?.username || loginUser,
                csrfToken: resp?.csrf_token || api.getCsrf(),
                passwordEmpty: isEmpty,
                error: '',
              },
            });
            if (typeof onLoginSuccess === 'function') await onLoginSuccess();
          } catch (err) {
            const msg = err?.code === 'UNAUTHORIZED' ? '密码不正确，请重新输入。' : String(err?.message || err);
            errBox.appendChild(renderAlert('danger', '无法登录', msg));
            errBox.style.display = 'block';
            setSubmitting(false);
            platter.className = 'login-card liquid-card login-platter is-shake';
            setTimeout(() => { platter.className = 'login-card liquid-card login-platter'; }, 400);
          }
        },
      },
      h('div', { class: 'bench-brand' }, renderBrandLogoSvg({ size: 62, variant: 'hero' }),
      h(
        'div',
        { class: 'login-brand-head' },
        h('h1', { class: 'login-title' }, 'FerroOS'),
        (loginSubEl = h('p', { class: 'login-sub mono' }, board.model))
      )
      ),
      errBox,
      h(
        'div',
        { class: 'login-form-fields' },
        h('label', { for: 'ferro-login-pass', class: 'bench-login-label' }, '管理员登录'),
        passInput,
        emptyHintBox,
        submitBtn
      )
    );

    rootEl.appendChild(h('div', { class: 'login-page' }, platter));
    const probeId = ++loginProbeSeq;
    if (typeof api?.authStatus === 'function') {
      api.authStatus().then((info) => {
        if (probeId !== loginProbeSeq || shellMounted) return;
        if (typeof info?.password_empty !== 'boolean') return;
        setPasswordEmpty(info.password_empty);
        passInput.placeholder = info.password_empty ? '未设置密码，可直接点击登录' : '输入管理员密码';
        emptyHintBox.style.display = info.password_empty ? 'block' : 'none';
      }).catch(() => {});
    }
    setTimeout(() => { try { passInput.focus(); } catch (_) {} }, 20);
  }

  function ensureShellDom() {
    if (shellMounted) return;
    loginSubEl = null;
    rootEl.className = '';
    clear(rootEl);
    sidebarHost = h('aside', { class: 'wb-sidebar liquid-sidebar', 'aria-label': '主侧栏导航' });
    topbarHost = h('header', { class: 'wb-topbar liquid-pill stage-topbar' });
    bannerHost = h('div', { class: 'wb-banners' });
    subnavHost = h('nav', { class: 'wb-subnav-pills', 'aria-label': '子页面切换' });
    viewHost = h('main', { class: 'view-host page-body' });
    const markViewDirty = (ev) => {
      const t = ev?.target;
      if (!t) return;
      const tag = String(t.tagName || '').toUpperCase();
      if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') return;
      const type = String(t.type || '').toLowerCase();
      const cls = String(t.className || '');
      if (type === 'search' || cls.includes('filter-input')) return;
      viewDirty = true;
    };
    viewHost.addEventListener?.('input', markViewDirty);
    viewHost.addEventListener?.('change', markViewDirty);
    viewHost.addEventListener?.('submit', () => { viewDirty = false; });
    const mainCol = h('div', { class: 'wb-main-col stage-col page-wrapper' }, topbarHost, bannerHost, subnavHost, viewHost);
    dockHost = h('nav', { class: 'wb-bottom-dock mobile-tabbar', 'aria-label': '底部导航' });
    veilHost = h('div', null);
    moreSheetHost = h('div', null);
    drawerHost = h('div', null);
    modalHost = h('div', null);
    logoutModalHost = h('div', null);
    cmdkHost = h('div', null);
    toastHost = h('div', { class: 'toast-stack', 'aria-live': 'polite' });

    rootEl.appendChild(h('div', { class: 'wb-root page' }, sidebarHost, mainCol));
    rootEl.appendChild(dockHost);
    rootEl.appendChild(veilHost);
    rootEl.appendChild(moreSheetHost);
    rootEl.appendChild(drawerHost);
    rootEl.appendChild(modalHost);
    rootEl.appendChild(logoutModalHost);
    rootEl.appendChild(cmdkHost);
    rootEl.appendChild(toastHost);
    shellMounted = true;
  }

  function formatBrandSub(board, uptimeSec) {
    const shortUp = fmtShortUptime(uptimeSec);
    return shortUp ? `${board.model} · ${shortUp}` : board.model;
  }

  function patchSidebarLive(st) {
    if (!shellMounted) return;
    const board = extractBoardIdentity(st);
    const home = st.overview?.home || null;
    const clientTotal = home?.clients?.total;
    const uptime = home?.device?.uptime_sec;
    if (sbClientCountEl) {
      if (clientTotal != null) {
        const txt = String(clientTotal);
        if (sbClientCountEl.textContent !== txt) sbClientCountEl.textContent = txt;
        if (sbClientCountEl.style.display === 'none') sbClientCountEl.style.display = '';
      } else if (sbClientCountEl.style.display !== 'none') {
        sbClientCountEl.style.display = 'none';
      }
    }
    if (dockClientCountEl) {
      if (clientTotal != null) {
        const txt = String(clientTotal);
        if (dockClientCountEl.textContent !== txt) dockClientCountEl.textContent = txt;
        if (dockClientCountEl.style.display === 'none') dockClientCountEl.style.display = '';
      } else if (dockClientCountEl.style.display !== 'none') {
        dockClientCountEl.style.display = 'none';
      }
    }
    if (sbBrandSubEl) {
      const subTxt = formatBrandSub(board, uptime);
      if (sbBrandSubEl.textContent !== subTxt) sbBrandSubEl.textContent = subTxt;
    }
    if (sbHostEl) {
      const hostTxt = resolveGatewayHost(st);
      if (sbHostEl.textContent !== hostTxt) sbHostEl.textContent = hostTxt;
    }
  }

  function renderSidebar() {
    if (!sidebarHost) return;
    clear(sidebarHost);
    sbClientCountEl = sbBrandSubEl = sbHostEl = null;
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
    const username = String(st.auth?.username || 'root').trim() || 'root';
    const avatarInitial = username.slice(0, 1).toUpperCase();

    sidebarHost.className = `wb-sidebar liquid-sidebar${st.mobileNavOpen ? ' mobile-open' : ''}`;

    // Top-Left Sculpted FerroOS Emblem & Device Subline (#24)
    sbBrandSubEl = h('span', { class: 'sb-brand-sub mono' }, formatBrandSub(board, uptime));
    const brand = h(
      'div',
      {
        class: 'sb-brand',
        onClick: () => {
          store.setMobileNav(false);
          store.navigate('overview');
        },
        style: { cursor: 'pointer' },
      },
      renderBrandLogoSvg({ size: 36 }),
      h(
        'div',
        { class: 'sb-brand-text' },
        h('span', { class: 'sb-brand-title' }, 'FerroOS 6.1.0'),
        sbBrandSubEl
      )
    );

    const groups = [
      { id: 'main', label: '核心状态' },
      { id: 'net', label: '网络与策略' },
      { id: 'sys', label: '系统与诊断' },
    ];

    const nav = h('nav', { class: 'sb-nav' });
    for (const grp of groups) {
      if (grp.label) nav.appendChild(h('div', { class: 'sb-group sb-group-label' }, grp.label));
      for (const dom of NAV_DOMAINS.filter((d) => d.group === grp.id)) {
        const isActive = dom.key === activeDomain;
        const subItems = SIDEBAR_SUBMENUS[dom.key] || [];
        const isOpen = subItems.length > 0 && expandedDomains.has(dom.key);
        let badge = null;
        if (dom.key === 'clients') {
          sbClientCountEl = h('span', {
            class: 'sb-count sb-pill-tag mono',
            style: clientTotal == null ? { display: 'none' } : null,
          }, clientTotal != null ? String(clientTotal) : '');
          badge = sbClientCountEl;
        }

        const primaryBtn = h(
          'button',
          {
            type: 'button',
            class: `sb-link sb-item${isActive ? ' active is-active' : ''}${isOpen ? ' open' : ''}`,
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
          renderNavIconSvg(dom.icon),
          h('span', { class: 'nav-link-title' }, dom.title),
          badge,
          subItems.length ? renderNavIconSvg('chevron', 'sb-chevron') : null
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

    // Bottom-Left Account Capsule & Safe Secondary-Confirmation Logout Trigger (#24, #25)
    sbHostEl = h('span', null, resolveGatewayHost(st));
    const accountFooter = h(
      'div',
      { class: 'sb-footer' },
      h(
        'div',
        { class: 'sb-account-row' },
        h(
          'button',
          {
            type: 'button',
            class: 'sb-user sb-user-btn',
            title: '账号与访问安全',
            onClick: () => {
              store.setMobileNav(false);
              store.navigate('security/access');
            },
          },
          h('div', { class: 'sb-avatar' }, avatarInitial),
          h(
            'div',
            { class: 'sb-user-meta' },
            h('span', { class: 'sb-user-name' }, `管理员 · ${username}`),
            h('span', { class: 'sb-user-status mono' }, h('span', { class: 'micro-led is-emerald', 'aria-hidden': 'true' }), sbHostEl)
          )
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'logout-btn',
            title: '退出管理后台',
            onClick: () => openLogoutConfirmModal(),
          },
          '退出'
        )
      )
    );

    sidebarHost.appendChild(brand);
    sidebarHost.appendChild(nav);
    sidebarHost.appendChild(accountFooter);

    clear(veilHost);
    if (st.mobileNavOpen) {
      veilHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: () => store.setMobileNav(false) }));
    }
    renderMobileSubnav(st);
    renderBottomDock(st);
    renderMoreSheet(st);
  }

  function renderMobileSubnav(st = store.getState()) {
    if (!subnavHost) return;
    clear(subnavHost);
    const activeDomain = st.route.domain || 'overview';
    const subItems = SIDEBAR_SUBMENUS[activeDomain] || [];
    if (subItems.length <= 1) {
      subnavHost.hidden = true;
      subnavHost.setAttribute('hidden', '');
      return;
    }
    subnavHost.hidden = false;
    subnavHost.removeAttribute('hidden');
    const activeSub = resolveSidebarSubItem(activeDomain, st.route.subRoute);
    const activeSubRoute = activeSub ? activeSub.route : '';
    for (const sub of subItems) {
      const isCur = sub.route === activeSubRoute;
      subnavHost.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `wb-subnav-pill${isCur ? ' active' : ''}`,
            'aria-current': isCur ? 'page' : null,
            onClick: () => {
              store.setMobileNav(false);
              store.navigate(sub.route);
            },
          },
          sub.title
        )
      );
    }
  }

  function renderBottomDock(st = store.getState()) {
    if (!dockHost) return;
    clear(dockHost);
    dockClientCountEl = null;
    const activeDomain = st.route.domain || 'overview';
    const clientTotal = st.overview?.home?.clients?.total;
    const coreTabs = [
      { key: 'overview', route: 'overview', icon: 'grid', label: '总览' },
      { key: 'clients', route: 'clients/list', icon: 'clients', label: '终端' },
      { key: 'wireless', route: 'wireless/radios', icon: 'wifi', label: '无线' },
      { key: 'lab', route: 'lab/blackbox', icon: 'blackbox', label: '黑盒子' },
    ];
    const coreKeys = new Set(coreTabs.map((t) => t.key));
    for (const tab of coreTabs) {
      const isAct = !st.mobileNavOpen && activeDomain === tab.key;
      let countBadge = null;
      if (tab.key === 'clients') {
        dockClientCountEl = h('span', {
          class: 'wb-dock-badge mono',
          style: clientTotal == null ? { display: 'none' } : null,
        }, clientTotal != null ? String(clientTotal) : '');
        countBadge = dockClientCountEl;
      }
      dockHost.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `wb-dock-btn mob-tab${isAct ? ' active is-active' : ''}`,
            'aria-current': isAct ? 'page' : null,
            onClick: () => {
              store.setMobileNav(false);
              store.navigate(tab.route);
            },
          },
          h('span', { class: 'wb-dock-ic' }, renderNavIconSvg(tab.icon, 'nav-ic'), countBadge),
          h('span', { class: 'wb-dock-lbl' }, tab.label)
        )
      );
    }
    const moreActive = Boolean(st.mobileNavOpen || !coreKeys.has(activeDomain));
    dockHost.appendChild(
      h(
        'button',
        {
          type: 'button',
          class: `wb-dock-btn mob-tab${moreActive ? ' active is-active' : ''}`,
          'aria-expanded': st.mobileNavOpen ? 'true' : 'false',
          onClick: () => store.setMobileNav(!st.mobileNavOpen),
        },
        h('span', { class: 'wb-dock-ic' }, renderNavIconSvg('more', 'nav-ic')),
        h('span', { class: 'wb-dock-lbl' }, '更多')
      )
    );
  }

  function renderMoreSheet(st = store.getState()) {
    if (!moreSheetHost) return;
    clear(moreSheetHost);
    if (!st.mobileNavOpen) return;
    const board = extractBoardIdentity(st);
    const uptime = st.overview?.home?.device?.uptime_sec;
    const activeDomain = st.route.domain || 'overview';
    const activeSub = resolveSidebarSubItem(activeDomain, st.route.subRoute);
    const activeSubRoute = activeSub ? activeSub.route : '';
    const subItems = SIDEBAR_SUBMENUS[activeDomain] || [];

    const domainGrid = h(
      'div',
      { class: 'wb-more-grid' },
      ...NAV_DOMAINS.map((dom) =>
        h(
          'button',
          {
            type: 'button',
            class: `wb-more-tile${dom.key === activeDomain ? ' active' : ''}`,
            onClick: () => {
              store.setMobileNav(false);
              store.navigate(dom.key === 'overview' ? 'overview' : `${dom.key}/${dom.defaultSub}`);
            },
          },
          renderNavIconSvg(dom.icon, 'nav-ic'),
          h('span', null, dom.title)
        )
      )
    );

    const subStrip = subItems.length > 1
      ? h(
          'div',
          { class: 'wb-more-subs' },
          h('div', { class: 'wb-more-sec-lbl' }, `${findDomain(activeDomain).title} · 子页面`),
          h(
            'div',
            { class: 'wb-more-sub-list' },
            ...subItems.map((sub) =>
              h(
                'button',
                {
                  type: 'button',
                  class: `wb-subnav-pill${sub.route === activeSubRoute ? ' active' : ''}`,
                  onClick: () => {
                    store.setMobileNav(false);
                    store.navigate(sub.route);
                  },
                },
                sub.title
              )
            )
          )
        )
      : null;

    moreSheetHost.appendChild(
      h(
        'aside',
        { class: 'wb-more-sheet liquid-card', role: 'dialog', 'aria-modal': 'true', 'aria-label': '全部功能导航' },
        h(
          'div',
          { class: 'wb-more-head' },
          h(
            'div',
            { class: 'wb-more-brand' },
            renderBrandLogoSvg({ size: 32 }),
            h(
              'div',
              { style: { minWidth: 0 } },
              h('strong', null, board.model),
              h('small', { class: 'mono' }, uptime != null ? `已运行 ${fmtDuration(uptime)}` : 'FerroOS 6.1.0')
            )
          ),
          h(
            'div',
            { class: 'row' },
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => {
                  store.setMobileNav(false);
                  store.setCmdkOpen(true);
                },
              },
              renderNavIconSvg('search', 'nav-ic'),
              '搜索'
            ),
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => store.setMobileNav(false),
              },
              '关闭'
            )
          )
        ),
        h('div', { class: 'wb-more-sheet-body' }, domainGrid, subStrip),
        h(
          'div',
          { class: 'wb-more-foot' },
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => store.setTheme(st.theme === 'dark' ? 'light' : 'dark'),
            },
            renderNavIconSvg(st.theme === 'dark' ? 'sun' : 'moon', 'nav-ic'),
            st.theme === 'dark' ? '浅色外观' : '深色外观'
          ),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-danger',
              onClick: () => openLogoutConfirmModal(),
            },
            renderNavIconSvg('logout', 'nav-ic'),
            '退出登录'
          )
        )
      )
    );
  }

  function patchTopbarLive(st) {
    if (!shellMounted || !tbStatusEl) return;
    const home = st.overview?.home || null;
    const link = overviewLink(home || {}, st.circuitVerdict);
    const netUp = link.up;
    const pon = home?.pon || {}, pi = ponInfo(pon), reg = optical(pon, pi);
    const ponState = home ? pi.short + ' · ' + reg.title : '';
    const rtt = home?.wan?.rtt_ms;
    const statusText = link.label;
    const nextCls = 'tb-status live-sync-pill' + (link.tone === 'ok' ? '' : link.tone === 'danger' ? ' is-err' : ' is-warn');
    if (tbStatusEl.className !== nextCls) tbStatusEl.className = nextCls;
    if (tbStatusTextEl && tbStatusTextEl.textContent !== statusText) tbStatusTextEl.textContent = statusText;
    if (tbRttEl) {
      if (netUp && rtt != null) {
        const rttTxt = `· ${Number(rtt).toFixed(1)} ms`;
        if (tbRttEl.textContent !== rttTxt) tbRttEl.textContent = rttTxt;
        if (tbRttEl.style.display === 'none') tbRttEl.style.display = '';
      } else if (tbRttEl.style.display !== 'none') {
        tbRttEl.style.display = 'none';
      }
    }
    if (tbSepEl && tbUptimeEl) {
      if (ponState) {
        if (tbUptimeEl.textContent !== ponState) tbUptimeEl.textContent = ponState;
        if (tbSepEl.style.display === 'none') tbSepEl.style.display = '';
        if (tbUptimeEl.style.display === 'none') tbUptimeEl.style.display = '';
      } else {
        if (tbSepEl.style.display !== 'none') tbSepEl.style.display = 'none';
        if (tbUptimeEl.style.display !== 'none') tbUptimeEl.style.display = 'none';
      }
    }
    if (tbRateEl && tbRateSepEl && tbRateDnEl && tbRateUpEl) {
      const wan = home?.wan || null;
      const hasRate = Boolean(wan && (wan.rx_bps != null || wan.tx_bps != null));
      if (hasRate) {
        const dnTxt = '↓ ' + fmtBitRate(wan.rx_bps);
        const upTxt = '↑ ' + fmtBitRate(wan.tx_bps);
        if (tbRateDnEl.textContent !== dnTxt) tbRateDnEl.textContent = dnTxt;
        if (tbRateUpEl.textContent !== upTxt) tbRateUpEl.textContent = upTxt;
        if (tbRateSepEl.style.display === 'none') tbRateSepEl.style.display = '';
        if (tbRateEl.style.display === 'none') tbRateEl.style.display = '';
      } else {
        if (tbRateSepEl.style.display !== 'none') tbRateSepEl.style.display = 'none';
        if (tbRateEl.style.display !== 'none') tbRateEl.style.display = 'none';
      }
    }
  }

  function renderTopbar() {
    if (!topbarHost) return;
    clear(topbarHost);
    const st = store.getState();
    const dom = findDomain(st.route.domain);
    const activeSub = resolveSidebarSubItem(st.route.domain, st.route.subRoute);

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
        renderNavIconSvg('menu')
      )
    );
    topbarHost.appendChild(h('span', { class: 'mobile-only-logo' }, renderBrandLogoSvg({ size: 28 })));
    topbarHost.appendChild(h('h1', { class: 'tb-title stage-page-title page-title' }, activeSub ? activeSub.title : dom.title));
    tbStatusTextEl = h('span', null, '');
    tbRttEl = h('span', { class: 'mono', style: { display: 'none' } }, '');
    tbStatusEl = h('span', { class: 'tb-status live-sync-pill is-warn' }, h('i', { class: 'tb-dot' }), tbStatusTextEl, tbRttEl);
    tbSepEl = h('span', { class: 'tb-sep', style: { display: 'none' } });
    tbUptimeEl = h('span', { class: 'tb-uptime mono', style: { display: 'none' } }, '');
    tbRateSepEl = h('span', { class: 'tb-sep tb-rate-sep', style: { display: 'none' } });
    tbRateDnEl = h('span', { class: 'tb-rate-dn' }, '↓ 0 bps');
    tbRateUpEl = h('span', { class: 'tb-rate-up' }, '↑ 0 bps');
    tbRateEl = h(
      'button',
      {
        type: 'button',
        class: 'tb-rate latency-capsule mono',
        title: '实时宽带吞吐 · 点击返回运行总览',
        style: { display: 'none' },
        onClick: () => { store.setMobileNav(false); store.navigate('overview'); },
      },
      tbRateDnEl,
      h('span', { class: 'tb-rate-dot' }, '·'),
      tbRateUpEl
    );
    // The overview already shows live path and throughput, so don't repeat them.
    const inOverview = st.route.domain === 'overview' && st.route.subRoute === 'overview';
    if (!inOverview) {
      topbarHost.appendChild(tbStatusEl);
    topbarHost.appendChild(tbSepEl);
    topbarHost.appendChild(tbUptimeEl);
    topbarHost.appendChild(tbRateSepEl);
      topbarHost.appendChild(tbRateEl);
    }
    patchTopbarLive(st);

    const tools = h(
      'div',
      { class: 'tb-tools utility-cluster' },
      isPasswordEmpty()
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm pw-empty-pill',
              title: '点击设置管理员密码',
              'aria-label': '设置管理员密码',
              onClick: () => {
                store.setMobileNav(false);
                openSetPasswordModal();
              },
            },
            '未设密码'
          )
        : null,
      otaEligible(otaInfo)
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm wizard-pill',
              title: `发现系统新版本 v${fmtVer(otaInfo.latest_version)}，点击前往升级`,
              onClick: () => { store.setMobileNav(false); openOtaUpdateModal(otaInfo); },
            },
            `新版 v${fmtVer(otaInfo.latest_version)}`
          )
        : null,
      h(
        'button',
        {
          type: 'button',
          class: 'tb-search cmdk-btn',
          'aria-label': '快捷跳转',
          onClick: () => store.setCmdkOpen(true),
        },
        renderNavIconSvg('search', 'nav-ic'),
        h('span', null, '快捷跳转…'),
        h('kbd', { class: 'mono' }, '⌘K')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn tb-mobile-search',
          title: '快捷跳转 (⌘K)',
          'aria-label': '快捷搜索',
          onClick: () => {
            store.setMobileNav(false);
            store.setCmdkOpen(true);
          },
        },
        renderNavIconSvg('search')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn',
          title: st.theme === 'dark' ? '切换浅色外观' : '切换深色外观',
          onClick: () => store.setTheme(st.theme === 'dark' ? 'light' : 'dark'),
        },
        renderNavIconSvg(st.theme === 'dark' ? 'sun' : 'moon')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn tb-logout-btn',
          title: '退出登录',
          onClick: () => openLogoutConfirmModal(),
        },
        renderNavIconSvg('logout')
      )
    );
    topbarHost.appendChild(tools);
  }

  function renderBanners() {
    if (!bannerHost || shellDestroyed) return;
    clear(bannerHost);
    txCountdownEl = null;
    const st = store.getState();

    if (st.viewMode === 'replay') {
      const rf = st.replayFrame || null;
      const meta = rf
        ? `帧 #${rf.seq ?? '--'}${rf.ts_sec ? ` · ${fmtTimestamp(rf.ts_sec)}` : ''}`
        : '历史快照';
      bannerHost.appendChild(
        h(
          'div',
          { class: 'replay-banner', role: 'status' },
          h('span', null, `黑盒子只读回放模式（${meta}）· 当前已锁定所有修改操作`),
          h(
            'div',
            { class: 'row' },
            h('button', {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => store.navigate('lab/blackbox'),
            }, '返回时间轴'),
            h('button', {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              onClick: () => {
                store.exitReplay();
                renderActiveView(true);
                store.toast('已退出回放，恢复实时状态', 'ok');
              },
            }, '退出回放 · 返回实时')
          )
        )
      );
    }

    const rawTx = st.txStatus;
    const tx = normalizeTxPayload(rawTx);
    const isFailed = Boolean(tx && isTxFailed(tx));
    const isPending = Boolean(!isFailed && tx && isTxPending(tx));
    txConfirmBtnEl = null;
    txRollbackBtnEl = null;
    txProgressBarEl = null;
    txBannerEl = null;
    txTimerEl = null;
    txUrgent = false;
    txFormatText = null;
    if (isFailed) {
      txBannerKey = '';
      lastSyncedTxRef = null;
      txDeadlineAtMs = 0;
      txRemainingLocal = 0;
      txTotalLocal = 90;
      txExpireRefreshSent = false;
      txPendingWaitUsed = false;
      txWasPending = false;
      txConfirmSucceeded = false;
      txActionInFlight = false;
      clearTxTimer();
      const scopeLabel = formatTxDomains(tx) || '配置';
      const errTitle = tx.phase === 'reload_failed' ? `${scopeLabel}重载失败` : `${scopeLabel}回滚失败`;
      const errDetail = String(tx.detail || tx.message || tx.error || '').trim();
      const errMeta = tx.tx_id ? `（记录 ${tx.tx_id}）` : '';
      const errBody = errDetail ? `${errDetail}${errMeta}` : `后台报告${errTitle}${errMeta}，请立即核验当前状态与备份。`;
      bannerHost.appendChild(
        h(
          'div',
          { class: 'tx-banner-alert', role: 'alert' },
          renderAlert(
            'danger',
            errTitle,
            h(
              'div',
              { class: 'spread' },
              h('span', null, errBody),
              h('button', {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => { Promise.resolve(store.refreshTxStatus?.()).catch(() => {}); },
              }, '重新核验')
            )
          )
        )
      );
    } else if (isPending) {
      txWasPending = true;
      if (!txActionInFlight) txConfirmSucceeded = false;
      const cleanTxId = String(tx.tx_id || '').trim();
      const cleanTxKind = String(tx.tx_kind || '').trim();
      const key = `${cleanTxKind}:${cleanTxId}:${tx.generation ?? ''}`;
      const serverRem = Number.isFinite(Number(tx.deadline_remaining_s))
        ? Math.max(0, Math.round(Number(tx.deadline_remaining_s)))
        : 90;
      if (key !== txBannerKey) {
        txBannerKey = key;
        lastSyncedTxRef = rawTx;
        txDeadlineAtMs = Date.now() + serverRem * 1000;
        txRemainingLocal = serverRem;
        txTotalLocal = Math.max(1, Number(tx.deadline_total_s || tx.timeout_s || serverRem || 90), serverRem);
        txExpireRefreshSent = false;
        txPendingWaitUsed = false;
        txActionInFlight = false;
        clearTxRetryTimer();
      } else if (rawTx !== lastSyncedTxRef) {
        lastSyncedTxRef = rawTx;
        if (!txExpireRefreshSent) {
          txDeadlineAtMs = Date.now() + serverRem * 1000;
          txRemainingLocal = serverRem;
          if (serverRem > txTotalLocal) txTotalLocal = serverRem;
        }
      } else {
        txRemainingLocal = txDeadlineAtMs > 0
          ? Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000))
          : 0;
      }
      const txPayload = {
        tx_id: cleanTxId,
        ...(cleanTxKind ? { tx_kind: cleanTxKind } : {}),
      };
      const scopeLabel = formatTxDomains(tx) || '新配置';
      const domainChips = scopeLabel.split('、').filter(Boolean);
      const formatTxText = (sec, exhausted = txExpireExhausted) => (
        sec <= 0
          ? (exhausted
            ? `${scopeLabel}自动恢复核验超时，请点击「重新检测」确认状态。`
            : `${scopeLabel}确认已超时，正在核验自动恢复状态…`)
          : `连接正常请点击确认；失联请勿断电，超时自动回滚（剩余 ${sec} 秒）。`
      );
      const formatTimerChip = (sec, exhausted = txExpireExhausted) => (
        sec <= 0 ? (exhausted ? '核验超时' : '核验中…') : `剩余 ${sec} 秒`
      );
      const syncUrgency = (sec) => {
        const nextUrgent = sec > 0 && sec <= 15;
        txUrgent = nextUrgent;
        if (!txBannerEl) return;
        if (nextUrgent) txBannerEl.setAttribute?.('data-urgent', '1');
        else txBannerEl.removeAttribute?.('data-urgent');
      };
      const syncCountdownDom = (sec, exhausted = false) => {
        if (txCountdownEl) txCountdownEl.textContent = formatTxText(sec, exhausted);
        if (txTimerEl) txTimerEl.textContent = formatTimerChip(sec, exhausted);
        syncUrgency(sec);
        syncTxProgress(sec);
      };
      txFormatText = (sec, exhausted = false) => {
        syncCountdownDom(sec, exhausted);
        return formatTxText(sec, exhausted);
      };
      txTimerEl = h('span', { class: 'tx-timer-pill mono' }, formatTimerChip(txRemainingLocal, txExpireExhausted));
      txCountdownEl = h('span', { class: 'tx-banner-msg' }, formatTxText(txRemainingLocal, txExpireExhausted));
      txProgressBarEl = h('i', null);
      syncTxProgress(txRemainingLocal);
      const txProgressWrap = h('div', { class: 'tx-banner-progress', 'aria-hidden': 'true' }, txProgressBarEl);
      const txMeta = h(
        'div',
        { class: 'tx-banner-main' },
        h(
          'div',
          { class: 'tx-banner-meta' },
          h('span', { class: 'status-dot is-warn tx-pulse-dot', 'aria-hidden': 'true' }),
          ...domainChips.map((lbl) => h('span', { class: 'tx-domain-chip' }, lbl)),
          cleanTxId ? h('span', { class: 'tx-id-chip mono' }, `#${cleanTxId.slice(0, 12)}`) : null,
          txTimerEl
        ),
        txCountdownEl
      );
      const confirmBtn = h('button', { type: 'button', class: 'btn btn-sm btn-primary' }, '确认保留');
      const rollbackBtn = h('button', { type: 'button', class: 'btn btn-sm btn-danger' }, '立即恢复');
      txConfirmBtnEl = confirmBtn;
      txRollbackBtnEl = rollbackBtn;
      confirmBtn.disabled = rollbackBtn.disabled = txActionInFlight || txRemainingLocal <= 0;
      const redirectLink = tx.redirect_url
        ? h('a', { class: 'btn btn-sm', href: tx.redirect_url }, '前往新管理地址 ↗')
        : null;
      const actionsRow = h('div', { class: 'row tx-banner-actions' }, redirectLink, confirmBtn, rollbackBtn);
      let retryBtn = null;
      const checkKey = txBannerKey;
      let runExpireCheck = null;
      const ensureRetryBtn = () => {
        if (shellDestroyed || txBannerKey !== checkKey) return;
        syncCountdownDom(0, true);
        if (!retryBtn) {
          retryBtn = h('button', {
            type: 'button',
            class: 'btn btn-sm',
            onClick: () => {
              if (shellDestroyed || txBannerKey !== checkKey || !runExpireCheck) return;
              txExpireRetries = 0;
              txExpireExhausted = false;
              txPendingWaitUsed = false;
              retryBtn.disabled = true;
              retryBtn.textContent = '检测中…';
              syncCountdownDom(0, false);
              runExpireCheck();
            },
          }, '重新检测');
          actionsRow.appendChild(retryBtn);
        } else {
          retryBtn.disabled = false;
          retryBtn.textContent = '重新检测';
        }
      };
      runExpireCheck = () => {
        txExpireRetryTimer = null;
        if (shellDestroyed || txBannerKey !== checkKey || txTickTimer) return;
        const prevTx = store.getState().txStatus;
        let p;
        try { p = Promise.resolve(store.refreshTxStatus?.()); } catch (err) { p = Promise.reject(err); }
        p.then((res) => {
          if (shellDestroyed || txBannerKey !== checkKey) return;
          if (res === false) throw new Error('tx refresh failed');
          const curRaw = store.getState().txStatus;
          const cur = normalizeTxPayload(curRaw);
          const stillPending = Boolean(cur && isTxPending(cur));
          if (!stillPending || cur?.phase === 'rolled_back' || cur?.phase === 'reverted' || cur?.phase === 'expired') {
            clearTxRetryTimer();
            notifyTxReverted();
            return;
          }
          const srcRaw = (res && typeof res === 'object') ? res : (res !== null && curRaw !== prevTx ? curRaw : null);
          const src = normalizeTxPayload(srcRaw);
          const nextRem = src ? Number(src.deadline_remaining_s) : NaN;
          if (Number.isFinite(nextRem) && nextRem > 0 && !txPendingWaitUsed) {
            txPendingWaitUsed = true;
            const waitSec = Math.max(1, Math.round(nextRem));
            txDeadlineAtMs = Date.now() + waitSec * 1000;
            txRemainingLocal = waitSec;
            txExpireRefreshSent = false;
            txExpireExhausted = false;
            clearTxRetryTimer(false);
            renderBanners();
          } else {
            scheduleTxExpireRetry(runExpireCheck, ensureRetryBtn);
          }
        }).catch(() => {
          if (shellDestroyed || txBannerKey !== checkKey) return;
          scheduleTxExpireRetry(runExpireCheck, ensureRetryBtn);
        });
      };
      const expireTxBanner = () => {
        confirmBtn.disabled = rollbackBtn.disabled = true;
        syncCountdownDom(0, txExpireExhausted);
        clearTxTimer(false);
        if (txExpireExhausted) {
          ensureRetryBtn();
          return;
        }
        if (!txExpireRefreshSent) {
          txExpireRefreshSent = true;
          runExpireCheck();
        }
      };
      clearTxTimer(false);
      if (txRemainingLocal <= 0) {
        expireTxBanner();
      } else {
        txTickTimer = setInterval(() => {
          txRemainingLocal = txDeadlineAtMs > 0
            ? Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000))
            : 0;
          if (txRemainingLocal <= 0) expireTxBanner();
          else syncCountdownDom(txRemainingLocal, false);
        }, 1000);
      }
      const sendTxAction = (url, okMsg, tone, errPrefix) => async () => {
        if (txActionInFlight || txRemainingLocal <= 0) return;
        const isConfirm = url === '/api/tx/confirm';
        const isRollback = url === '/api/tx/rollback';
        txActionInFlight = true;
        if (isConfirm) txConfirmSucceeded = true;
        confirmBtn.disabled = rollbackBtn.disabled = true;
        try {
          const res = await api.post(url, txPayload);
          txActionInFlight = false;
          const normRes = normalizeTxPayload(res);
          if (normRes && isTxFailed(normRes)) {
            if (isConfirm) txConfirmSucceeded = false;
            if (store.getState().txStatus !== normRes) {
              store.setState({ txStatus: normRes });
            }
            store.toast(`${errPrefix}：${normRes.detail || normRes.phase}`, 'danger');
            return;
          }
          store.toast(okMsg, tone);
          if (isTxPending(store.getState().txStatus)) {
            const term = normRes && !normRes.pending
              ? normRes
              : normalizeTxPayload({
                  tx_id: cleanTxId,
                  ...(cleanTxKind ? { tx_kind: cleanTxKind } : {}),
                  phase: isConfirm ? 'confirmed' : 'rolled_back',
                  confirmed: isConfirm,
                  rolled_back: isRollback,
                });
            store.setState({ txStatus: term });
          }
          try {
            await store.refreshTxStatus?.();
          } catch (_) {
            // Settled txStatus from POST response; ignore transient reload drop.
          }
          if (isRollback) notifyTxReverted();
        } catch (err) {
          txActionInFlight = false;
          if (isConfirm) txConfirmSucceeded = false;
          const stillAlive = txDeadlineAtMs > 0
            ? Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000)) > 0
            : txRemainingLocal > 0;
          if (stillAlive) {
            confirmBtn.disabled = rollbackBtn.disabled = false;
            if (txConfirmBtnEl) txConfirmBtnEl.disabled = false;
            if (txRollbackBtnEl) txRollbackBtnEl.disabled = false;
          }
          store.toast(`${errPrefix}：${err?.message || err}`, 'danger');
        }
      };
      confirmBtn.addEventListener('click', sendTxAction('/api/tx/confirm', '配置已确认生效', 'ok', '确认失败'));
      rollbackBtn.addEventListener('click', sendTxAction('/api/tx/rollback', '已撤销并恢复原配置', 'warn', '恢复失败'));
      txBannerEl = h(
        'div',
        { class: 'tx-banner', ...(txRemainingLocal > 0 && txRemainingLocal <= 15 ? { 'data-urgent': '1' } : {}) },
        txMeta,
        actionsRow,
        txProgressWrap
      );
      syncUrgency(txRemainingLocal);
      bannerHost.appendChild(txBannerEl);
    } else {
      txBannerKey = '';
      lastSyncedTxRef = null;
      txDeadlineAtMs = 0;
      txRemainingLocal = 0;
      txTotalLocal = 90;
      txProgressBarEl = null;
      txBannerEl = null;
      txTimerEl = null;
      txUrgent = false;
      txExpireRefreshSent = false;
      txPendingWaitUsed = false;
      txActionInFlight = false;
      clearTxTimer();
      notifyTxReverted();
    }
  }

  function renderDrawer() {
    if (!drawerHost) return;
    clear(drawerHost);
    const d = store.getState().drawer;
    if (!d.open) return;
    if (d.variant === 'modal') {
      drawerHost.appendChild(h('div', { class: 'overlay-backdrop console-backdrop', onClick: () => store.closeDrawer() }));
      drawerHost.appendChild(
        h(
          'div',
          { class: 'modal-wrap console-modal-wrap', onClick: (ev) => { if (ev.target === ev.currentTarget) store.closeDrawer(); } },
          h(
            'div',
            { class: 'modal-card modal-console liquid-card', role: 'dialog', 'aria-modal': 'true', 'aria-label': d.title },
            h(
              'div',
              { class: 'modal-head console-modal-head' },
              h(
                'div',
                { style: { minWidth: 0 } },
                h('h3', null, d.title),
                d.subtitle ? h('p', { class: 't-caption t-muted drawer-sub' }, d.subtitle) : null
              ),
              h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.closeDrawer() }, '关闭')
            ),
            h('div', { class: 'modal-body console-modal-body' }, d.content)
          )
        )
      );
      return;
    }
    drawerHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: () => store.closeDrawer() }));
    drawerHost.appendChild(
      h(
        'aside',
        { class: d.wide ? 'drawer drawer-wide' : 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': d.title },
        h(
          'div',
          { class: 'drawer-head' },
          h('div', null, h('h3', null, d.title), d.subtitle ? h('p', { class: 't-caption t-muted drawer-sub' }, d.subtitle) : null),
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
    modalHost.appendChild(h('div', { class: 'overlay-backdrop modal-top-backdrop', onClick: () => store.closeModal() }));
    modalHost.appendChild(
      h(
        'div',
        { class: 'modal-wrap', onClick: (ev) => { if (ev.target === ev.currentTarget) store.closeModal(); } },
        h(
          'div',
          { class: 'modal-card liquid-card', role: 'dialog', 'aria-modal': 'true', 'aria-label': m.title },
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
    let currentHits = [];
    let selectedIdx = 0;
    let itemEls = [];
    let alive = true;

    const getCachedClients = () => {
      const st = store.getState();
      const raw = Array.isArray(st.clients) ? st.clients
        : Array.isArray(st.overview?.home?.clients?.list) ? st.overview.home.clients.list
        : Array.isArray(cmdkClientsCache) ? cmdkClientsCache : [];
      return raw.filter((c) => c && c.online !== false);
    };

    const quickActions = [
      {
        kind: 'action',
        icon: store.getState().theme === 'dark' ? 'sun' : 'moon',
        title: store.getState().theme === 'dark' ? '切换浅色外观' : '切换深色外观',
        sub: '即时切换明暗视觉主题',
        badge: '快捷操作',
        keywords: '切换深色 浅色 外观 主题 暗黑 dark light theme',
        run: () => {
          const cur = store.getState().theme;
          store.setTheme(cur === 'dark' ? 'light' : 'dark');
        },
      },
      {
        kind: 'action',
        icon: 'shield',
        title: '查看配置变更记录',
        sub: '浏览历史配置提交与一键回滚',
        badge: '配置保护',
        keywords: '配置 记录 账本 回滚 ledger tx 保护',
        run: () => store.navigate('system/ledger'),
      },
      {
        kind: 'action',
        icon: 'bolt',
        title: '运行全链路网络体检',
        sub: '光路、硬件加速、无线与外网延迟综合检测',
        badge: '网络诊断',
        keywords: '体检 健康 评分 诊断 全链路 health audit check',
        run: () => {
          const st = store.getState();
          if (typeof window !== 'undefined') {
            if (st.route?.domain === 'overview' && (!st.route?.subRoute || st.route.subRoute === 'overview')) {
              if (typeof CustomEvent === 'function') window.dispatchEvent(new CustomEvent('ferro:open-health-audit'));
              return;
            }
            window.__ferroPendingHealthAudit = true;
          }
          store.navigate('overview');
        },
      },
    ];

    function selectIndex(idx) {
      if (!itemEls.length) return;
      selectedIdx = (idx + itemEls.length) % itemEls.length;
      for (let i = 0; i < itemEls.length; i++) {
        itemEls[i].className = i === selectedIdx ? 'cmdk-item is-selected' : 'cmdk-item';
      }
      try { itemEls[selectedIdx]?.scrollIntoView?.({ block: 'nearest' }); } catch (_) {}
    }

    function openHit(hit) {
      if (!hit) return;
      alive = false;
      store.setCmdkOpen(false);
      store.setMobileNav(false);
      if (hit.kind === 'action') {
        hit.run?.();
      } else if (hit.kind === 'client') {
        const term = hit.searchTerm || '';
        try { if (typeof sessionStorage !== 'undefined') sessionStorage.setItem('ferro_client_search', term); } catch (_) {}
        if (typeof window !== 'undefined' && typeof CustomEvent === 'function') {
          window.dispatchEvent(new CustomEvent('ferro:client-search', { detail: { q: term, mac: hit.mac || '' } }));
        }
        store.navigate(term ? `clients/list?q=${encodeURIComponent(term)}` : 'clients/list');
      } else {
        store.navigate(hit.route);
      }
    }

    const hitCountEl = h('span', { class: 'cmdk-count mono' }, '');
    const input = h('input', {
      type: 'text',
      class: 'cmdk-input',
      placeholder: '搜索页面、在线设备 (名称/IP/MAC) 或插件功能…',
      onInput: () => populate(input.value),
      onKeydown: (ev) => {
        if (ev.key === 'ArrowDown') { ev.preventDefault(); selectIndex(selectedIdx + 1); }
        else if (ev.key === 'ArrowUp') { ev.preventDefault(); selectIndex(selectedIdx - 1); }
        else if (ev.key === 'Enter' && currentHits[selectedIdx]) {
          ev.preventDefault();
          openHit(currentHits[selectedIdx]);
        }
      },
    });

    const domainIconOf = (route) => {
      const domKey = String(route || '').split('/')[0];
      return findDomain(domKey)?.icon || 'overview';
    };

    const appendGroup = (label, items) => {
      if (!items.length) return;
      listEl.appendChild(
        h('div', { class: 'cmdk-group' }, h('span', null, label), h('span', { class: 'mono' }, String(items.length)))
      );
      for (const hit of items) {
        const idx = currentHits.length;
        currentHits.push(hit);
        const leadEl = hit.kind === 'client'
          ? h('span', { class: 'cmdk-item-ic is-cli' }, h('span', { class: 'status-dot is-ok', 'aria-hidden': 'true' }))
          : h('span', { class: `cmdk-item-ic${hit.kind === 'action' ? ' is-act' : ''}` }, renderNavIconSvg(hit.icon || 'overview', 'nav-ic'));
        const btn = h(
          'button',
          {
            type: 'button',
            class: idx === 0 ? 'cmdk-item is-selected' : 'cmdk-item',
            onMouseenter: () => selectIndex(idx),
            onClick: () => openHit(hit),
          },
          leadEl,
          h(
            'div',
            { class: 'cmdk-item-main' },
            h('span', { class: 'cmdk-item-title' }, hit.title),
            hit.sub ? h('span', { class: `cmdk-item-sub${hit.monoSub ? ' mono' : ''}` }, hit.sub) : null
          ),
          h(
            'div',
            { class: 'cmdk-item-end' },
            h('small', { class: hit.kind === 'action' ? 'cmdk-tag is-act' : hit.kind === 'client' ? 'cmdk-tag is-cli' : 'cmdk-tag' }, hit.badge),
            h('kbd', { class: 'kbd cmdk-enter', 'aria-hidden': 'true' }, '↵')
          )
        );
        itemEls.push(btn);
        listEl.appendChild(btn);
      }
    };

    function populate(q) {
      clear(listEl);
      currentHits = [];
      itemEls = [];
      selectedIdx = 0;
      const kw = String(q || '').trim().toLowerCase();

      const actionHits = quickActions.filter((a) => !kw || `${a.title} ${a.sub} ${a.keywords}`.toLowerCase().includes(kw));
      const clientHits = getCachedClients()
        .map((c) => {
          const name = (c.display_name && c.display_name !== '*') ? c.display_name
            : (c.hostname && c.hostname !== '*') ? c.hostname : (c.ip || c.mac || '在线终端');
          const ip = String(c.ip || '').trim();
          const mac = String(c.mac || '').trim();
          const meta = [ip, mac, c.vendor || c.device_model || ''].filter(Boolean).join(' · ');
          const badge = c.mld_sta ? 'Wi-Fi 7 MLO' : (c.access || c.wifi_standard || '在线终端');
          return {
            kind: 'client',
            title: name,
            sub: meta || '在线设备',
            monoSub: true,
            badge,
            mac,
            searchTerm: (c.hostname && c.hostname !== '*') ? c.hostname : (ip || mac),
            hay: `${name} ${c.hostname || ''} ${ip} ${mac} ${c.vendor || ''} ${c.device_model || ''} ${badge}`.toLowerCase(),
          };
        })
        .filter((c) => !kw || c.hay.includes(kw))
        .slice(0, kw ? 8 : 4);
      const routeHits = allRoutes
        .filter((r) => !kw || `${r.domainTitle} ${r.title} ${r.route} ${r.keywords || ''}`.toLowerCase().includes(kw))
        .slice(0, kw ? 12 : 10)
        .map((r) => ({ kind: 'route', icon: domainIconOf(r.route), title: r.title, sub: `#${r.route}`, monoSub: true, badge: r.domainTitle, route: r.route }));

      if (kw) {
        appendGroup('在线终端', clientHits);
        appendGroup('快捷操作', actionHits);
        appendGroup('功能页面', routeHits);
      } else {
        appendGroup('快捷操作', actionHits);
        appendGroup('在线终端', clientHits);
        appendGroup('常用页面', routeHits);
      }

      hitCountEl.textContent = `${currentHits.length} 项`;
      if (!currentHits.length) {
        listEl.appendChild(h('div', { class: 'empty-box cmdk-empty' }, '未找到匹配的功能、设备或操作'));
      }
    }
    populate('');

    if (!getCachedClients().length && typeof api?.get === 'function') {
      api.get('/api/clients/list').then((res) => {
        const list = Array.isArray(res?.clients) ? res.clients : Array.isArray(res) ? res : [];
        if (list.length) {
          cmdkClientsCache = list;
          if (!Array.isArray(store.getState().clients)) store.setState({ clients: list });
          if (alive && store.getState().cmdkOpen) populate(input.value);
        }
      }).catch(() => {});
    }

    const closeCmdk = () => { alive = false; store.setCmdkOpen(false); };
    cmdkHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: closeCmdk }));
    cmdkHost.appendChild(
      h(
        'div',
        { class: 'modal-wrap cmdk-wrap', onClick: (ev) => { if (ev.target === ev.currentTarget) closeCmdk(); } },
        h(
          'div',
          { class: 'cmdk-box liquid-card', role: 'dialog', 'aria-modal': 'true', 'aria-label': '快捷导航' },
          h(
            'div',
            { class: 'cmdk-head' },
            renderNavIconSvg('search', 'cmdk-search-ic'),
            input,
            hitCountEl,
            h('button', { type: 'button', class: 'kbd cmdk-esc', 'aria-label': '关闭快捷导航', onClick: closeCmdk }, 'ESC')
          ),
          listEl,
          h(
            'div',
            { class: 'cmdk-foot' },
            h(
              'span',
              { class: 'cmdk-hints' },
              h('kbd', { class: 'kbd' }, '↑'),
              h('kbd', { class: 'kbd' }, '↓'),
              h('span', null, '选择'),
              h('kbd', { class: 'kbd' }, '↵'),
              h('span', null, '跳转'),
              h('kbd', { class: 'kbd' }, 'ESC'),
              h('span', null, '关闭')
            ),
            h('span', { class: 'mono' }, 'FerroOS 6.1.0 · ⌘K')
          )
        )
      )
    );
    setTimeout(() => { try { input.focus(); } catch (_) {} }, 20);
  }

  function renderToasts() {
    if (!toastHost) return;
    clear(toastHost);
    for (const t of store.getState().toasts) {
      toastHost.appendChild(h('div', { class: `toast liquid-pill toast-${t.tone}` }, t.message));
    }
  }

  async function renderActiveView(force = false, { animate = true } = {}) {
    if (!viewHost) return;
    const st = store.getState();
    const key = `${st.route.domain}/${st.route.subRoute}`;
    viewHost.setAttribute('data-view', key);
    if (!force && key === lastRenderRouteKey) return;
    const routeChanged = key !== lastRenderRouteKey;
    lastRenderRouteKey = key;
    if (routeChanged) {
      routeViewState = Object.create(null);
    }
    viewDirty = false;
    sse?.setTopics?.(topicsForRoute(st.route));
    const seq = ++renderSeq;
    if (viewEnterTimer) { clearTimeout(viewEnterTimer); viewEnterTimer = null; }
    for (const ch of viewHost.children || []) ch?._cleanup?.();
    clear(viewHost);
    viewHost.appendChild(h('div', { class: 'empty-box' }, '正在加载…'));
    const node = await renderDomainRoute(buildCtx(), st.route.domain, st.route.subRoute);
    if (seq !== renderSeq || shellDestroyed) {
      node?._cleanup?.();
      return;
    }
    clear(viewHost);
    if (node) {
      if (animate) {
        viewHost.setAttribute('data-enter', '');
        viewHost.appendChild(node);
        viewEnterTimer = setTimeout(() => {
          viewEnterTimer = null;
          if (seq === renderSeq && !shellDestroyed) viewHost.removeAttribute('data-enter');
        }, 620);
      } else {
        viewHost.removeAttribute?.('data-enter');
        viewHost.appendChild(node);
      }
    }
  }

  async function silentRefreshActiveView() {
    if (shellDestroyed || !shellMounted || !viewHost || silentRefreshInFlight) return;
    const st = store.getState();
    const activeNode = viewHost.firstChild;
    if (!activeNode || activeNode._handlesSse === true) return;
    if (st.livePaused || logoutConfirmOpen || viewDirty || Boolean(activeNode._sseBusy?.()) || isUserBusyIn(viewHost, buildCtx())) return;

    const seq = renderSeq;
    const routeKey = lastRenderRouteKey;
    silentRefreshInFlight = true;
    try {
      const renderFn = () => renderDomainRoute(buildCtx(), st.route.domain, st.route.subRoute);
      const nextNode = typeof api?.withSilentReuse === 'function'
        ? await api.withSilentReuse(renderFn)
        : await renderFn();
      if (
        shellDestroyed
        || seq !== renderSeq
        || routeKey !== lastRenderRouteKey
        || viewDirty
        || logoutConfirmOpen
        || store.getState().livePaused
        || Boolean(viewHost.firstChild?._sseBusy?.())
        || isUserBusyIn(viewHost, buildCtx())
      ) {
        nextNode?._cleanup?.();
        return;
      }
      if (!nextNode) return;
      preserveUiState(viewHost, () => {
        for (const ch of viewHost.children || []) ch?._cleanup?.();
        clear(viewHost);
        viewHost.appendChild(nextNode);
      });
    } catch (_) {
      // Silent background SSE sync never disrupts the visible screen.
    } finally {
      silentRefreshInFlight = false;
    }
  }

  if (typeof sse?.onTopic === 'function') {
    sseTopicUnsub = sse.onTopic('*', (eventName, payload) => {
      if (shellDestroyed || !shellMounted || !payload || typeof payload !== 'object') return;
      const url = DELTA_PRIME_MAP[eventName];
      if (!url) return;
      const topicName = eventName.slice(0, -6);
      const activeTopics = typeof sse.getTopics === 'function' ? sse.getTopics() : topicsForRoute(store.getState().route);
      if (!Array.isArray(activeTopics) || !activeTopics.includes(topicName)) return;
      api?.primeCache?.(url, payload, 6000);
      silentRefreshActiveView();
    });
  }

  function onKeyDown(ev) {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
      ev.preventDefault();
      if (store.getState().auth.authenticated) store.setCmdkOpen(!store.getState().cmdkOpen);
    } else if (ev.key === 'Escape') {
      const st = store.getState();
      if (logoutConfirmOpen && !logoutBusy) closeLogoutConfirmModal();
      else if (st.cmdkOpen) store.setCmdkOpen(false);
      else if (st.modal.open) store.closeModal();
      else if (st.drawer.open) store.closeDrawer();
      else if (st.mobileNavOpen) store.setMobileNav(false);
    }
  }
  function onResize() {
    const nextCompact = isCompactViewport();
    if (nextCompact !== compactTopbar) {
      compactTopbar = nextCompact;
      if (shellMounted) renderTopbar();
    }
    if (typeof window !== 'undefined' && window.innerWidth > 820 && store.getState().mobileNavOpen) {
      store.setMobileNav(false);
    }
  }
  function onOtaUpdated(ev) {
    if (ev?.detail) { otaInfo = ev.detail; if (shellMounted) renderTopbar(); }
  }
  function onDocVisibility() {
    if (shellDestroyed || !shellMounted) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'visible' && txDeadlineAtMs > 0 && txTickTimer) {
      const rem = Math.max(0, Math.ceil((txDeadlineAtMs - Date.now()) / 1000));
      txRemainingLocal = rem;
      if (rem <= 0) renderBanners();
      else if (txFormatText) txFormatText(rem, false);
    }
  }
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('ferro:ota-updated', onOtaUpdated);
    window.addEventListener('resize', onResize);
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', onDocVisibility);
  }

  const unsub = store.subscribe((st, changed) => {
    if (!st.auth.authenticated) {
      clearTxTimer();
      txBannerKey = '';
      lastSyncedTxRef = null;
      txDeadlineAtMs = 0;
      txRemainingLocal = 0;
      txTotalLocal = 90;
      txExpireRefreshSent = false;
      txPendingWaitUsed = false;
      txWasPending = false;
      txConfirmSucceeded = false;
      txActionInFlight = false;
      txConfirmBtnEl = null;
      txRollbackBtnEl = null;
      txProgressBarEl = null;
      txBannerEl = null;
      txTimerEl = null;
      txUrgent = false;
      txFormatText = null;
      cmdkClientsCache = null;
      closeLogoutConfirmModal();
      if (st.cmdkOpen) store.setCmdkOpen(false);
      if (otaProbeTimer) { clearTimeout(otaProbeTimer); otaProbeTimer = null; }
      if (viewEnterTimer) { clearTimeout(viewEnterTimer); viewEnterTimer = null; }
      passwordStatusProbed = false;
      passwordPromptShown = false;
      otaInfo = null;
      otaProbed = false;
      otaPromptShown = false;
      if (changed.includes('auth')) {
        if (shellMounted && viewHost) {
          for (const ch of viewHost.children || []) ch?._cleanup?.();
        }
        renderLoginScreen();
      } else if (changed.includes('health')) {
        syncLoginBoard(st);
      }
      return;
    }
    const wasUnmounted = !shellMounted;
    ensureShellDom();
    if (wasUnmounted || changed.some((k) => ['route', 'capabilities', 'mobileNavOpen', 'theme', 'auth'].includes(k))) {
      renderSidebar();
    } else if (changed.some((k) => k === 'overview' || k === 'health')) {
      patchSidebarLive(st);
    }
    if (wasUnmounted || changed.some((k) => ['route', 'theme', 'mobileNavOpen', 'auth', 'viewMode'].includes(k))) {
      renderTopbar();
    } else if (changed.includes('overview') || changed.includes('circuitVerdict')) {
      patchTopbarLive(st);
    }
    if (wasUnmounted || changed.some((k) => ['txStatus', 'viewMode', 'replayFrame'].includes(k))) renderBanners();
    if (wasUnmounted || changed.includes('drawer')) renderDrawer();
    if (wasUnmounted || changed.includes('modal')) renderModal();
    if (wasUnmounted || changed.includes('cmdkOpen')) renderCmdk();
    if (wasUnmounted || changed.includes('toasts')) renderToasts();
    if (wasUnmounted || changed.includes('route')) {
      renderActiveView(true);
    }
    if (wasUnmounted || changed.includes('auth')) {
      probePasswordStatus();
      scheduleOtaProbe();
    }
  });

  if (store.getState().auth.authenticated) {
    ensureShellDom();
    renderSidebar();
    renderTopbar();
    renderBanners();
    renderActiveView(true);
    probePasswordStatus();
    scheduleOtaProbe();
  } else if (store.getState().auth.checked) {
    renderLoginScreen();
  }

  return {
    refreshView: () => renderActiveView(true),
    openLogoutConfirm: () => openLogoutConfirmModal(),
    destroy: () => {
      shellDestroyed = true;
      closeLogoutConfirmModal();
      if (otaProbeTimer) { clearTimeout(otaProbeTimer); otaProbeTimer = null; }
      if (viewEnterTimer) { clearTimeout(viewEnterTimer); viewEnterTimer = null; }
      if (sseTopicUnsub) { sseTopicUnsub(); sseTopicUnsub = null; }
      unsub();
      if (viewHost) for (const ch of viewHost.children || []) ch?._cleanup?.();
      clearTxTimer();
      if (typeof window !== 'undefined') {
        window.removeEventListener('keydown', onKeyDown);
        window.removeEventListener('ferro:ota-updated', onOtaUpdated);
        window.removeEventListener('resize', onResize);
      }
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('visibilitychange', onDocVisibility);
      }
    },
  };
}
