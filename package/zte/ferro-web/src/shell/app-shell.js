// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Iron-Core Workbench Shell
// Top 48px HUD + Conditional Tx/Replay Banners + 9-Domain Collapsible Sidebar
// + Main View Host + 440px Right Drawer + Modal + Cmd+K + Bottom 17m Blackbox Bar + Login.

import { h, renderAlert, renderReceiptBadge, fmtDuration } from '../lib/ui-kit.js';
import { NAV_DOMAINS, getAllCanonicalRoutes, renderDomainRoute } from '../lib/router.js';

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
  svg.setAttribute('class', 'hud-logo');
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
  const boardId = ov.board_id || ov.board?.board_id || cap.board_id || hl.board_id || 'unknown';
  const compatible = ov.compatible || ov.board?.compatible || cap.compatible || hl.compatible || 'unknown';
  return { board_id: boardId, compatible, capabilities: cap };
}

function extractTopReceipt(state) {
  const ov = state.overview || {};
  return ov.receipt || ov.offload_receipt || state.capabilities?.receipt || null;
}

function formatTs(tsSec) {
  if (!tsSec) return '--:--:--';
  const d = new Date(Number(tsSec) * 1000);
  return Number.isNaN(d.getTime()) ? String(tsSec) : d.toTimeString().slice(0, 8);
}

function renderReceiptDetails(receipt) {
  if (!receipt) {
    return renderAlert('info', '暂无执行收据', '尚未接收到控制面 Receipt5D 快照。');
  }
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'row' }, renderReceiptBadge(receipt), h('span', { class: 'mono' }, receipt.top_status || '--')),
    h(
      'dl',
      { class: 'kv-list' },
      h('dt', null, '执行阶段 (stage)'), h('dd', { class: 'mono' }, receipt.stage || '--'),
      h('dt', null, '运行健康 (health)'), h('dd', { class: 'mono' }, receipt.health || '--'),
      h('dt', null, '证据级别 (evidence)'), h('dd', { class: 'mono' }, receipt.evidence || '--'),
      h('dt', null, '数据新鲜度 (freshness)'), h('dd', { class: 'mono' }, receipt.freshness || '--'),
      h('dt', null, '板型支持度 (support)'), h('dd', { class: 'mono' }, receipt.support || '--'),
      h('dt', null, '配置落盘 (config_saved)'), h('dd', { class: 'mono' }, String(Boolean(receipt.config_saved))),
      h('dt', null, '执行面应用 (runtime_applied)'), h('dd', { class: 'mono' }, String(Boolean(receipt.runtime_applied))),
      h('dt', null, '硬件编程回读 (hw_programmed)'), h('dd', { class: 'mono' }, String(receipt.hw_programmed ?? 'unknown')),
      h('dt', null, '独立遥测核验 (evidence_verified)'), h('dd', { class: 'mono' }, String(receipt.evidence_verified ?? 'unknown')),
      h('dt', null, '可安全回滚 (rollback_ready)'), h('dd', { class: 'mono' }, String(Boolean(receipt.rollback_ready))),
      h('dt', null, '采样时间 (mono_ms / ttl)'), h('dd', { class: 'mono' }, `${receipt.sampled_mono_ms ?? '--'} ms / ${receipt.ttl_ms ?? '--'} ms`)
    ),
    receipt.summary ? renderAlert('info', '收据摘要', receipt.summary) : null
  );
}

export function mountAppShell({ rootEl, store, api, sse, onLoginSuccess, onLogout }) {
  let txTickTimer = null;
  let txRemainingLocal = 0;
  let lastRenderRouteKey = '';
  let renderSeq = 0;
  let shellMounted = false;

  let hudHost, bannerHost, sidebarHost, viewHost, drawerHost, modalHost, cmdkHost, toastHost, scrubberHost;

  function buildCtx() {
    const st = store.getState();
    return {
      api,
      store,
      board: extractBoardIdentity(st),
    };
  }

  function renderLoginScreen() {
    shellMounted = false;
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
      placeholder: '请输入管理员口令',
      autocomplete: 'current-password',
      required: true,
    });
    const errBox = h('div', { style: { display: st.auth.error ? 'block' : 'none' } },
      st.auth.error ? renderAlert('danger', '登录失败', st.auth.error) : null
    );
    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary', style: { width: '100%', height: '34px' } }, '登录铁核工作台');

    const form = h(
      'form',
      {
        class: 'login-card',
        onSubmit: async (ev) => {
          ev.preventDefault();
          submitBtn.disabled = true;
          submitBtn.textContent = '验证会话中…';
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
            const detail = err?.code ? `[${err.code}] ${err.message}${err.request_id ? ` (req: ${err.request_id})` : ''}` : String(err?.message || err);
            errBox.appendChild(renderAlert('danger', '认证未通过', detail));
            errBox.style.display = 'block';
            submitBtn.disabled = false;
            submitBtn.textContent = '登录铁核工作台';
          }
        },
      },
      h(
        'div',
        { class: 'login-brand' },
        brandLogoSvg(),
        h('div', null, h('h1', null, 'FerroOS 4.0 · 铁核工作台'), h('p', { class: 'mono' }, `${board.board_id} · ${board.compatible}`))
      ),
      errBox,
      h('div', { class: 'field' }, h('label', { for: 'ferro-login-user' }, '管理员账号'), userInput),
      h('div', { class: 'field' }, h('label', { for: 'ferro-login-pass' }, '管理员口令'), passInput),
      submitBtn,
      h('div', { style: { fontSize: '11px', color: 'var(--ink-2)', textAlign: 'center' } }, '同源 HttpOnly + SameSite=Strict Cookie · 零查询参数凭据')
    );

    rootEl.appendChild(h('div', { class: 'login-page' }, form));
    setTimeout(() => { try { passInput.focus(); } catch (_) {} }, 20);
  }

  function ensureShellDom() {
    if (shellMounted) return;
    clear(rootEl);
    hudHost = h('header', { class: 'wb-hud' });
    bannerHost = h('div', null);
    sidebarHost = h('aside', { class: 'wb-sidebar', 'aria-label': '9 域主导航' });
    viewHost = h('div', { class: 'view-host' });
    const mainEl = h('main', { class: 'wb-main' }, viewHost);
    const bodyEl = h('div', { class: 'wb-body' }, sidebarHost, mainEl);
    drawerHost = h('div', null);
    modalHost = h('div', null);
    cmdkHost = h('div', null);
    toastHost = h('div', { class: 'toast-stack', 'aria-live': 'polite' });
    scrubberHost = h('footer', { class: 'scrubber-bar' });

    const rootWrap = h('div', { class: 'wb-root' }, hudHost, bannerHost, bodyEl, scrubberHost);
    rootEl.appendChild(rootWrap);
    rootEl.appendChild(drawerHost);
    rootEl.appendChild(modalHost);
    rootEl.appendChild(cmdkHost);
    rootEl.appendChild(toastHost);
    shellMounted = true;
  }

  function renderHud() {
    if (!hudHost) return;
    clear(hudHost);
    const st = store.getState();
    const board = extractBoardIdentity(st);
    const receipt = extractTopReceipt(st);
    const isReplay = st.viewMode === 'replay';

    const receiptBtn = h(
      'button',
      {
        type: 'button',
        class: 'hud-pill',
        title: '点击检视 5 维执行收据明细',
        onClick: () => store.openDrawer('全局执行收据 (Receipt5D)', renderReceiptDetails(receipt), { subtitle: `${board.board_id} · ${board.compatible}` }),
      },
      renderReceiptBadge(receipt)
    );

    const modeBtn = h(
      'button',
      {
        type: 'button',
        class: `hud-pill ${isReplay ? 'active-replay' : ''}`,
        title: '切换实时态与 17 分钟黑匣子只读回放态',
        onClick: async () => {
          if (isReplay) {
            store.exitReplay();
            store.toast('已返回实时监控态 (LIVE)', 'ok', 2200);
          } else {
            let frames = st.blackboxFrames;
            if (!frames || frames.length === 0) {
              try {
                const res = await api.get('/api/v2/blackbox/frames?limit=180');
                frames = Array.isArray(res?.frames) ? res.frames : [];
                store.setState({ blackboxFrames: frames });
              } catch (_) {
                frames = [];
              }
            }
            store.enterReplay(frames[frames.length - 1] || null);
            store.toast('已切入黑匣子只读回放态，所有写入操作已锁定', 'warn', 3000);
          }
        },
      },
      h('span', { class: `dot ${isReplay ? 'dot-warn' : 'dot-ok'}` }),
      isReplay ? '只读回放 REPLAY' : '实时 LIVE'
    );

    const sseDotCls = st.sseStatus === 'connected' ? 'dot-ok' : st.sseStatus === 'reconnecting' || st.sseStatus === 'connecting' ? 'dot-warn' : 'dot-danger';
    const sseText = st.sseStatus === 'connected' ? 'SSE 实时' : st.sseStatus === 'reconnecting' ? 'SSE 重连中' : st.sseStatus === 'connecting' ? 'SSE 连接中' : 'SSE 离线';

    hudHost.appendChild(
      h(
        'div',
        { class: 'hud-left' },
        h(
          'button',
          {
            type: 'button',
            class: 'hud-pill hud-menu-btn',
            'aria-label': '展开导航菜单',
            onClick: () => store.setMobileNav(!st.mobileNavOpen),
          },
          svgIcon('menu')
        ),
        h('div', { class: 'hud-brand' }, brandLogoSvg(), h('span', null, 'FerroOS 4.0')),
        h(
          'span',
          { class: 'hud-board', title: `compatible: ${board.compatible}` },
          board.board_id,
          board.board_id === 'g100p-17n6' ? h('span', { class: 'badge badge-warn', style: { padding: '0 4px', fontSize: '9.5px' } }, 'Exp') : null
        ),
        receiptBtn
      )
    );

    hudHost.appendChild(
      h(
        'div',
        { class: 'hud-right' },
        modeBtn,
        h('span', { class: 'hud-pill hud-hide-sm', title: `最后事件序号 #${st.sseLastSeq}` }, h('span', { class: `dot ${sseDotCls}` }), sseText),
        h(
          'button',
          {
            type: 'button',
            class: 'hud-pill hud-hide-sm',
            title: '全局快速路由跳转 (⌘K / Ctrl+K)',
            onClick: () => store.setCmdkOpen(true),
          },
          '跳转 ',
          h('kbd', { class: 'mono', style: { fontSize: '10px', opacity: 0.75 } }, '⌘K')
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'hud-pill',
            title: '切换浅色/深色主题',
            onClick: () => store.setTheme(st.theme === 'light' ? 'dark' : 'light'),
          },
          st.theme === 'light' ? '深色' : '浅色'
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'hud-pill hud-hide-sm',
            title: '切换标准/紧凑表格密度',
            onClick: () => store.setDensity(st.density === 'standard' ? 'compact' : 'standard'),
          },
          st.density === 'standard' ? '紧凑' : '标准'
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'hud-pill',
            title: `退出登录 (${st.auth.username || 'root'})`,
            onClick: async () => {
              if (typeof onLogout === 'function') await onLogout();
            },
          },
          '注销'
        )
      )
    );
  }

  function renderBanners() {
    if (!bannerHost) return;
    clear(bannerHost);
    const st = store.getState();
    const tx = st.txStatus;
    const txPhase = String(tx?.phase || tx?.state || '').toLowerCase();
    const isPending = Boolean(tx && (txPhase === 'pending' || txPhase === 'observing' || txPhase === 'applied' || tx.pending === true || Number(tx.deadline_remaining_s || 0) > 0));
    const isDrift = Boolean(tx?.drift_detected);

    if (isPending || isDrift) {
      const rem = txRemainingLocal > 0 ? txRemainingLocal : Number(tx?.deadline_remaining_s || 60);
      const total = Number(tx?.timeout_s || tx?.total_secs || 60);
      const pct = Math.max(0, Math.min(100, Math.round((rem / Math.max(1, total)) * 100)));
      const headGen = tx?.head_gen ?? tx?.head_generation ?? '--';
      const pendGen = tx?.pending_gen ?? tx?.generation ?? '--';
      const domains = Array.isArray(tx?.affected_domains) && tx.affected_domains.length ? tx.affected_domains.join(', ') : '托管配置域';

      bannerHost.appendChild(
        h(
          'div',
          { class: 'tx-banner', role: 'alert' },
          h(
            'div',
            { class: 'row' },
            h('span', { class: 'badge badge-warn' }, isDrift ? '外部配置漂移' : '事务待确认 Commit Confirmed'),
            isPending ? h('span', { class: 'tx-countdown mono' }, `${fmtDuration(rem)}`) : null,
            h('strong', null, isDrift ? '检测到外部修改，已禁止静默覆盖' : `Gen ${headGen} → Gen ${pendGen} · 影响域: ${domains}`)
          ),
          h(
            'div',
            { class: 'row' },
            isPending
              ? h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm btn-ok',
                    'data-mutates-hw': 'true',
                    onClick: async () => {
                      try {
                        await api.post('/api/v2/tx/confirm', { tx_id: tx?.tx_id || '' });
                        store.toast('事务已原子提交为新 HEAD', 'ok');
                        await store.refreshTxStatus();
                        await store.refreshOverview();
                      } catch (err) {
                        store.toast(`[${err.code || 'ERR'}] ${err.message}`, 'danger', 5000);
                      }
                    },
                  },
                  '确认保留'
                )
              : null,
            isPending
              ? h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm btn-danger',
                    'data-mutates-hw': 'true',
                    onClick: async () => {
                      try {
                        await api.post('/api/v2/tx/rollback', { tx_id: tx?.tx_id || '', reason: 'operator_banner_rollback' });
                        store.toast('已安全回滚至上一个已确认代际', 'warn');
                        await store.refreshTxStatus();
                        await store.refreshOverview();
                      } catch (err) {
                        store.toast(`[${err.code || 'ERR'}] ${err.message}`, 'danger', 5000);
                      }
                    },
                  },
                  '立即回滚'
                )
              : null,
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => store.navigate('system/ledger'),
              },
              isDrift ? '查看三方漂移' : '事务账本'
            )
          ),
          isPending ? h('div', { class: 'tx-banner-progress', style: { width: `${pct}%` } }) : null
        )
      );
    }

    if (st.viewMode === 'replay') {
      const f = st.replayFrame;
      bannerHost.appendChild(
        h(
          'div',
          { class: 'replay-banner', role: 'status' },
          h(
            'div',
            { class: 'row' },
            h('span', { class: 'badge badge-warn' }, '只读回放隔离态'),
            h(
              'strong',
              null,
              f
                ? `正在回放帧 #${f.seq} (${formatTs(f.ts_sec)}) · 冻结代际 Gen ${f.config_gen ?? '--'} · 所有硬件写入已物理锁定`
                : '黑匣子只读回放态已激活 · 所有硬件写入已物理锁定'
            )
          ),
          h(
            'div',
            { class: 'row' },
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.navigate('overview/timemachine') }, '选择时间点'),
            h('button', { type: 'button', class: 'btn btn-sm btn-primary', onClick: () => store.exitReplay() }, '返回实时态 LIVE')
          )
        )
      );
    }
  }

  function renderSidebar() {
    if (!sidebarHost) return;
    clear(sidebarHost);
    const st = store.getState();
    sidebarHost.className = `wb-sidebar${st.sidebarCollapsed ? ' collapsed' : ''}${st.mobileNavOpen ? ' mobile-open' : ''}`;

    for (const dom of NAV_DOMAINS) {
      const active = st.route.domain === dom.key;
      sidebarHost.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `nav-item ${active ? 'active' : ''}`,
            title: `${dom.menuId} ${dom.title}`,
            onClick: () => {
              store.setMobileNav(false);
              store.navigate(`${dom.key}/${dom.defaultSub}`);
            },
          },
          svgIcon(dom.icon),
          h('span', { class: 'nav-label' }, dom.title),
          h('span', { class: 'nav-code' }, dom.menuId)
        )
      );
      if (active && dom.routes.length > 1) {
        sidebarHost.appendChild(
          h(
            'div',
            { class: 'nav-sublist' },
            ...dom.routes.map((r) => {
              const subActive = st.route.subRoute === r.id || `${dom.key}/${st.route.subRoute}` === r.route;
              return h(
                'button',
                {
                  type: 'button',
                  class: `nav-subitem ${subActive ? 'active' : ''}`,
                  onClick: () => {
                    store.setMobileNav(false);
                    store.navigate(r.route);
                  },
                },
                r.title
              );
            })
          )
        );
      }
    }

    sidebarHost.appendChild(
      h(
        'div',
        { class: 'sidebar-foot' },
        h(
          'button',
          {
            type: 'button',
            class: 'nav-item',
            title: st.sidebarCollapsed ? '展开侧栏' : '收起侧栏',
            onClick: () => store.toggleSidebar(),
          },
          h('span', { class: 'mono', style: { width: '16px', textAlign: 'center' } }, st.sidebarCollapsed ? '»' : '«'),
          h('span', { class: 'nav-label' }, '收起导航栏')
        )
      )
    );
  }

  async function renderActiveView(force = false) {
    if (!viewHost) return;
    const st = store.getState();
    const routeKey = `${st.route.domain}|${st.route.subRoute}|${st.viewMode}|${st.replayFrame?.seq ?? 'live'}`;
    if (!force && routeKey === lastRenderRouteKey) return;
    lastRenderRouteKey = routeKey;
    const mySeq = ++renderSeq;

    clear(viewHost);
    viewHost.appendChild(h('div', { class: 'empty-box' }, '正在加载工作台视图…'));

    const node = await renderDomainRoute(buildCtx(), st.route.domain, st.route.subRoute);
    if (mySeq !== renderSeq) return;
    clear(viewHost);
    if (node && node.nodeType) {
      viewHost.appendChild(node);
    } else {
      viewHost.appendChild(h('div', { class: 'empty-box' }, '视图返回空节点'));
    }
  }

  function renderDrawer() {
    if (!drawerHost) return;
    clear(drawerHost);
    const { drawer } = store.getState();
    if (!drawer.open) return;

    const panel = h(
      'div',
      { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': drawer.title },
      h(
        'div',
        { class: 'drawer-head' },
        h('div', null, h('h3', null, drawer.title), drawer.subtitle ? h('div', { style: { fontSize: '11.5px', color: 'var(--ink-2)' }, class: 'mono' }, drawer.subtitle) : null),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.closeDrawer() }, '关闭')
      ),
      h('div', { class: 'drawer-body' }, drawer.content)
    );

    drawerHost.appendChild(
      h(
        'div',
        {
          class: 'backdrop',
          onClick: (ev) => {
            if (ev.target === ev.currentTarget) store.closeDrawer();
          },
        },
        panel
      )
    );
  }

  function renderModal() {
    if (!modalHost) return;
    clear(modalHost);
    const { modal } = store.getState();
    if (!modal.open) return;

    const box = h(
      'div',
      { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': modal.title },
      h(
        'div',
        { class: 'modal-head' },
        h('h3', null, modal.title),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.closeModal() }, '关闭')
      ),
      h('div', { class: 'modal-body' }, modal.content),
      modal.footer ? h('div', { class: 'modal-foot' }, modal.footer) : null
    );

    modalHost.appendChild(
      h(
        'div',
        {
          class: 'modal-backdrop',
          onClick: (ev) => {
            if (ev.target === ev.currentTarget) store.closeModal();
          },
        },
        box
      )
    );
  }

  function renderCmdk() {
    if (!cmdkHost) return;
    clear(cmdkHost);
    const st = store.getState();
    if (!st.cmdkOpen) return;

    const allRoutes = getAllCanonicalRoutes();
    const listEl = h('div', { class: 'stack', style: { gap: '4px', maxHeight: '320px', overflowY: 'auto' } });
    const inputEl = h('input', {
      class: 'input',
      type: 'text',
      placeholder: '输入路由/功能关键词跳转（如：限速、光口、FTTR、IPsec、黑匣子、OTA）…',
      style: { width: '100%' },
    });

    function paintHits(q) {
      clear(listEl);
      const kw = String(q || '').trim().toLowerCase();
      const hits = allRoutes.filter(
        (r) =>
          !kw ||
          r.title.toLowerCase().includes(kw) ||
          r.domainTitle.toLowerCase().includes(kw) ||
          r.route.toLowerCase().includes(kw) ||
          r.menuId.toLowerCase().includes(kw)
      );
      if (hits.length === 0) {
        listEl.appendChild(h('div', { class: 'empty-box' }, '无匹配路由'));
        return;
      }
      for (const r of hits.slice(0, 14)) {
        listEl.appendChild(
          h(
            'button',
            {
              type: 'button',
              class: 'nav-item',
              onClick: () => {
                store.setCmdkOpen(false);
                store.navigate(r.route);
              },
            },
            h('span', { class: 'badge' }, r.menuId),
            h('span', null, `${r.domainTitle} · ${r.title}`),
            h('span', { class: 'nav-code' }, r.route)
          )
        );
      }
    }

    inputEl.addEventListener('input', () => paintHits(inputEl.value));
    paintHits('');

    const box = h(
      'div',
      { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': '快速路由跳转' },
      h(
        'div',
        { class: 'modal-head' },
        h('h3', null, '全局快速跳转 (45 条规范路由)'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => store.setCmdkOpen(false) }, 'ESC')
      ),
      h('div', { class: 'modal-body' }, inputEl, listEl)
    );

    cmdkHost.appendChild(
      h(
        'div',
        {
          class: 'modal-backdrop',
          onClick: (ev) => {
            if (ev.target === ev.currentTarget) store.setCmdkOpen(false);
          },
        },
        box
      )
    );
    setTimeout(() => { try { inputEl.focus(); } catch (_) {} }, 10);
  }

  function renderToasts() {
    if (!toastHost) return;
    clear(toastHost);
    for (const t of store.getState().toasts) {
      toastHost.appendChild(h('div', { class: `toast toast-${t.tone}` }, t.message));
    }
  }

  function renderScrubber() {
    if (!scrubberHost) return;
    clear(scrubberHost);
    const st = store.getState();
    const count = st.blackboxFrames?.length || st.health?.blackbox_frames || 0;
    const isReplay = st.viewMode === 'replay';

    scrubberHost.appendChild(
      h(
        'div',
        { class: 'row' },
        h('span', { class: `dot ${isReplay ? 'dot-warn' : 'dot-ok'}` }),
        h('span', { class: 'mono' }, `17m 黑匣子 RAM 环 (${count}/1024 帧 · 0 NAND 写)`),
        st.recentEvents.length > 0
          ? h('span', { class: 'badge badge-warn hud-hide-sm' }, `最近事件: ${st.recentEvents[0].kind || 'event'}`)
          : null
      )
    );

    scrubberHost.appendChild(
      h(
        'div',
        { class: 'row' },
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm btn-warn',
            'data-mutates-hw': 'true',
            disabled: isReplay,
            title: '冻结当前已捕获的 17 分钟黑匣子证据窗口',
            onClick: async () => {
              try {
                await api.post('/api/v2/blackbox/freeze', { reason: 'operator_quick_freeze', pre_frames: 60 });
                store.toast('已冻结黑匣子证据窗口 (0 NAND 写入)', 'ok');
                store.navigate('overview/timemachine');
              } catch (err) {
                store.toast(`[${err.code || 'ERR'}] ${err.message}`, 'danger', 4500);
              }
            },
          },
          '刚才为什么卡了？(冻结取证)'
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm',
            onClick: () => store.navigate('overview/timemachine'),
          },
          '打开时光机'
        )
      )
    );
  }

  function syncTxTimer(txStatus) {
    if (txTickTimer) {
      clearInterval(txTickTimer);
      txTickTimer = null;
    }
    const rem = Number(txStatus?.deadline_remaining_s || 0);
    txRemainingLocal = rem;
    if (rem > 0) {
      txTickTimer = setInterval(() => {
        txRemainingLocal = Math.max(0, txRemainingLocal - 1);
        renderBanners();
        if (txRemainingLocal === 0) {
          clearInterval(txTickTimer);
          txTickTimer = null;
          store.refreshTxStatus();
        }
      }, 1000);
    }
  }

  const unsubscribe = store.subscribe((st, changedKeys) => {
    if (!st.auth.checked) return;
    if (!st.auth.authenticated) {
      renderLoginScreen();
      return;
    }
    ensureShellDom();
    const has = (...ks) => ks.some((k) => changedKeys.includes(k));
    if (has('auth', 'health', 'capabilities', 'overview', 'viewMode', 'sseStatus', 'sseLastSeq', 'theme', 'density')) {
      renderHud();
    }
    if (has('txStatus')) {
      syncTxTimer(st.txStatus);
      renderBanners();
    } else if (has('viewMode', 'replayFrame')) {
      renderBanners();
    }
    if (has('route', 'sidebarCollapsed', 'mobileNavOpen', 'auth')) {
      renderSidebar();
    }
    if (has('route', 'viewMode', 'replayFrame', 'auth')) {
      renderActiveView(false);
    }
    if (has('drawer')) renderDrawer();
    if (has('modal')) renderModal();
    if (has('cmdkOpen')) renderCmdk();
    if (has('toasts')) renderToasts();
    if (has('blackboxFrames', 'health', 'viewMode', 'recentEvents', 'auth')) renderScrubber();
  });

  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('keydown', (ev) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
        ev.preventDefault();
        if (store.getState().auth.authenticated) {
          store.setCmdkOpen(!store.getState().cmdkOpen);
        }
      } else if (ev.key === 'Escape') {
        const st = store.getState();
        if (st.cmdkOpen) store.setCmdkOpen(false);
        else if (st.modal.open) store.closeModal();
        else if (st.drawer.open) store.closeDrawer();
      }
    });
  }

  return {
    forceRenderView: () => renderActiveView(true),
    destroy: () => {
      unsubscribe();
      if (txTickTimer) clearInterval(txTickTimer);
    },
  };
}
