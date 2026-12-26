// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Initial Network & Wi-Fi 7 Guided Setup Assistant

import {
  h,
  clearEl,
  ponInfo,
  renderRadarGrid,
  renderSwitchRow as swRow,
  renderForgeField,
  renderAlert as A,
  renderBadge as B,
  renderDataTable as T,
  renderStatTile as S,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';
import { renderForgeCheckSvg, renderUiIconSvg } from '../../lib/icons.js';

const BAD = /[\x00-\x1f\x7f"'`;$|]/;
const NA = '待检测';
const RO = '只读回放模式下不可修改设置';
const API = '/api/system/setup/';
const API_R = '/api/overview/radar';

const STEPS = [
  [1, '宽带接入与速率', '拨号方式与签约带宽', 'globe'],
  [2, '无线网络与加速', 'Wi-Fi 7 信道、硬件转发与 DNS', 'wifi'],
  [3, '核对并应用生效', '配置体检与一键生效', 'shield'],
];
const BW = [
  [300, 30, '300M / 30M'],
  [500, 50, '500M / 50M'],
  [1000, 50, '1000M / 50M（主流千兆）'],
  [1000, 100, '1000M / 100M'],
  [2000, 100, '2000M / 100M（2.5G 超千兆）'],
];
const MODES = [
  ['max_speed', '高速吞吐优先（推荐）', '满速', 'info', '全线启用有线与无线硬件转发加速'],
  ['gaming', '游戏低延迟优先', '低抖动', 'ok', '智能抑制排队延迟，优先保障实时语音与联机'],
  ['balanced', '家庭均衡共享', '均衡', 'muted', '兼顾 4K 影音、在线办公与后台下载'],
];
const DNS = [
  ['cn_fast', '高速公共 DNS · 223.5.5.5 / 119.29.29.29'],
  ['isp', '宽带运营商默认 DNS'],
  ['keep', '保持当前 DNS 设置'],
];
const WANS = [
  ['keep', '保持当前联网方式（推荐）', '不断网、不改动现有宽带账号'],
  ['pppoe', '设置宽带拨号 (PPPoE)', '首次装机或更换宽带账号密码'],
  ['dhcp', '动态获取 IP (DHCP)', '由上级光猫或主路由负责拨号'],
];
const STM = {
  optimal: ['ok', '正常'],
  warn: ['warn', '可优化'],
  critical: ['danger', '待处理'],
  applied: ['ok', '已应用'],
  pending: ['info', '切换中'],
  skipped: ['muted', '保持不变'],
  failed: ['danger', '失败'],
};
const DEF = {
  wan_action: 'keep',
  pppoe_user: '',
  pppoe_pass: '',
  down_mbps: 1000,
  up_mbps: 50,
  wifi_optimize: true,
  wifi_mlo: true,
  wifi_ssid: '',
  wifi_password: '',
  profile: 'max_speed',
  hw_offload_optimize: true,
  qos_optimize: true,
  dns_optimize: true,
  dns_preset: 'cn_fast',
};

const okN = (v) => v != null && v !== '' && Number.isFinite(+v);
const clp = (v, lo, hi, fb) => (okN(v) ? Math.max(lo, Math.min(hi, Math.round(+v))) : fb);
const numF = (v, d = 1) => (okN(v) ? (+v).toFixed(d) : null);
const dv = (c, ...k) => h('div', c ? { class: c } : null, ...k);
const sub = (t) => dv('section-sub', t);
const bt = (c, t, fn, x) => h('button', { type: 'button', class: c, onClick: fn, ...x }, t);
const bdg = (k) => {
  const m = STM[k];
  return B(m ? m[0] : 'muted', m ? m[1] : NA);
};
const pName = (id) => (MODES.find((m) => m[0] === id)?.[1] || MODES[0][1]).replace('（推荐）', '');
const isAuto = (ch) => {
  const s = String(ch || '').trim().toLowerCase();
  return !s || s === 'auto' || s === '0';
};
const optical = (c) => {
  const i = ponInfo({
    mode: c.pon_mode,
    state: c.pon_o_state,
    service_ready: c.service_ready || c.pon_service_ready,
    auth_status: c.pon_auth_status || c.auth_status,
  });
  return { l: i.hasMode ? i.label : '', on: c.pon_online ?? i.online };
};
const isEth = (c) =>
  c.pon_disabled === true ||
  (c.pon_disabled == null && (c.pon_enabled === false || c.wan_mode === 'eth_wan' || c.pure_router === true || c.pon_o_state === 'DISABLED'));
const wanL = (c) => `以太网 WAN (${c.wan_device || 'lan1'})`;
const enc = new TextEncoder();
const bLen = (v) => enc.encode(v).length;
const okSsid = (v) => !BAD.test(v) && bLen(v.trim()) <= 32;
const okKey = (v) => !v || (!BAD.test(v) && bLen(v) >= 8 && bLen(v) <= 63);
const markDone = () => {
  try {
    localStorage.setItem('ferro_setup_done', '1');
  } catch (_) {}
  try {
    window.dispatchEvent(new CustomEvent('ferro:setup-done'));
  } catch (_) {}
};
const scInfo = (s) => (!okN(s) ? ['var(--muted)', NA] : +s >= 95 ? ['var(--green-dot)', '状态优良'] : +s >= 70 ? ['var(--blue)', '可调优'] : +s >= 50 ? ['var(--amber-dot)', '有待优化'] : ['var(--red-dot)', '存在瓶颈']);

function ringSvg(score) {
  const v = clp(score, 0, 100, null);
  const [col, lbl] = scInfo(v);
  const ci = { cx: 50, cy: 50, r: 43, fill: 'none', 'stroke-width': 7 };
  return svgEl(
    'svg',
    { class: 'score-ring', viewBox: '0 0 100 100', role: 'img', 'aria-label': v == null ? NA : `健康评分 ${v}/100` },
    svgEl('circle', { ...ci, stroke: 'var(--border)' }),
    v
      ? svgEl('circle', {
          ...ci,
          class: 'score-arc',
          stroke: col,
          pathLength: 100,
          'stroke-linecap': 'round',
          'stroke-dasharray': 100,
          'stroke-dashoffset': 100 - v,
          transform: 'rotate(-90 50 50)',
        })
      : null,
    svgEl('text', { x: 50, y: 52, fill: 'var(--ink)' }, v ?? '--'),
    svgEl('text', { x: 50, y: 69, fill: 'var(--muted)' }, lbl)
  );
}

export function resolveSetupMlo(c = {}) {
  const m = c?.wifi7_live?.mlo && typeof c.wifi7_live.mlo === 'object' ? c.wifi7_live.mlo : {};
  const hasLive = Object.keys(m).length > 0;
  const pick = (k, fk) => (m[k] !== undefined ? m[k] : c[fk]);
  const hasNew = hasLive || c.wifi_mlo_managed != null || c.wifi_mlo_can_enable != null || c.wifi_mlo_can_disable != null || c.wifi_mlo_pending != null;
  const rawReq = pick('required_confirmations', 'wifi_mlo_required_confirmations');
  const requiredConfirmations = Array.isArray(rawReq) ? rawReq.map((x) => String(x || '').trim()).filter(Boolean) : [];
  const opPhase = String(pick('op_phase', 'wifi_mlo_op_phase') || '').trim().toLowerCase();
  const opResult = String(pick('op_result', 'wifi_mlo_op_result') || '').trim();
  const managed = pick('managed', 'wifi_mlo_managed') === true;
  const pending = Boolean(pick('pending', 'wifi_mlo_pending') === true || opPhase === 'pending');
  const active = pick('active', 'wifi_mlo_active') ?? null;
  const rawLinks = pick('links', 'wifi_mlo_links');
  const links = rawLinks != null && rawLinks !== '' && !Number.isNaN(Number(rawLinks)) ? Number(rawLinks) : null;
  const configured = m.configured !== undefined ? m.configured : c.wifi_mlo ?? null;
  const rawEn = pick('can_enable', 'wifi_mlo_can_enable');
  const rawDis = pick('can_disable', 'wifi_mlo_can_disable');
  return {
    hasLive,
    hasNew,
    managed,
    thirdParty: hasNew && !managed && (configured === true || active === true),
    pending,
    active,
    links,
    configured,
    requiredConfirmations,
    opPhase,
    opTarget: String(pick('op_target', 'wifi_mlo_op_target') || '').trim().toLowerCase(),
    opResult,
    operationId: String(pick('operation_id', 'wifi_mlo_operation_id') || '').trim(),
    lastError: String(pick('last_error', 'wifi_mlo_last_error') || '').trim(),
    warning: String(pick('warning', 'wifi_mlo_warning') || '').trim(),
    reason: String(pick('reason', 'wifi_mlo_reason') || '').trim(),
    canEnable:
      typeof rawEn === 'boolean' ? rawEn && !pending : !hasNew && c.wifi_mlo_supported === true && configured !== true && active !== true && !pending,
    canDisable: typeof rawDis === 'boolean' ? rawDis && !pending : hasNew ? managed && !pending : configured === true && !pending,
  };
}

const isResPending = (r = {}) =>
  Boolean(
    r.pending === true ||
      r.mlo_pending === true ||
      r.wifi7_live?.mlo?.pending === true ||
      String(r.wifi7_live?.mlo?.op_phase || '').trim().toLowerCase() === 'pending' ||
      (Array.isArray(r.steps) && r.steps.some((s) => s?.pending === true || s?.status === 'pending'))
  );

function heroBdgs(c = {}) {
  const rx = numF(c.pon_rx_dbm);
  const pon = optical(c);
  const mlo = resolveSetupMlo(c);
  const st = (k, v, y, n, t = 'warn') => (v == null ? B('muted', `${k} · ${NA}`) : v ? B('ok', y) : B(t, n));
  const cpu = [c.cpu_governor, c.cpu_cur_mhz ? `${c.cpu_cur_mhz} MHz` : ''].filter(Boolean).join(' · ');
  const mloBadge = mlo.pending
    ? B('info', 'MLO 切换中…')
    : mlo.lastError
      ? B('danger', 'MLO 状态异常')
      : mlo.thirdParty
        ? B('warn', '独立自定义 MLO')
        : mlo.active === true && (!mlo.hasNew || mlo.managed)
          ? B('ok', 'MLO 双频已激活')
          : mlo.configured === true
            ? B('info', mlo.active === false ? 'MLO 待激活' : 'MLO 已启用')
            : !mlo.managed && mlo.requiredConfirmations.length > 0
              ? B('warn', 'MLO 待确认')
              : c.wifi_mlo_supported === false || (mlo.hasNew && !mlo.canEnable)
                ? B('muted', 'MLO 暂不可用')
                : mlo.configured === false
                  ? B('warn', 'MLO 未开启')
                  : B('muted', `MLO · ${NA}`);
  return [
    isEth(c)
      ? B(c.wan_ipv4 ? 'ok' : 'muted', wanL(c))
      : c.pon_o_state
        ? B(pon.on ? 'ok' : 'warn', `${pon.l || '光口'} ${c.pon_o_state}${rx ? ` · ${rx} dBm` : ''}`)
        : B('muted', `光口 · ${NA}`),
    st('硬件转发', c.npu_ready, '硬件转发就绪', '硬件转发待启用', 'danger'),
    st('无线加速', c.woe_active, '无线直通已激活', '无线直通未开启'),
    mloBadge,
    h('span', { class: 'badge badge-info' }, renderUiIconSvg('cpu'), cpu || `处理器 · ${NA}`),
    c.ipsec_gw_dns_active === true ? B('ok', '加密分流 DNS 保护中') : null,
  ];
}

export async function renderSetupWizardView(ctx) {
  const { api, store } = ctx || {};
  const bar = dv('forge-bar');
  const hero = dv('spread wizard-hero');
  const steps = h('div', { class: 'wizard-stepper', role: 'tablist', 'aria-label': '初始化配置向导' });
  const card = dv('forge-card', dv('forge-progress', bar), hero, steps);
  let panels = [];
  const wrap = dv('stack', dv('forge-bezel', card));
  const ro = () => Boolean(api?.isReplayMode?.() || store?.getState?.()?.viewMode === 'replay');
  const toast = (m, t = 'info') => store?.toast?.(m, t);
  const st = {
    step: 1,
    load: false,
    busy: false,
    wait: 0,
    rLoad: false,
    rErr: '',
    done: false,
    err: '',
    shake: false,
    audit: null,
    radar: null,
    res: null,
    resPending: false,
    pendingOpId: '',
    resResolved: false,
    pre: null,
    dirty: false,
    wPw: false,
    fPw: false,
    f: { ...DEF },
  };
  let rTm = null;
  let issuesOnly = false;
  wrap._sseBusy = () => st.dirty || st.busy || st.load || st.resPending;

  const isCurrentlyPending = () => Boolean(st.resPending || st.pendingOpId || resolveSetupMlo(st.audit?.current || {}).pending);
  const syncPendingOp = (current = {}) => {
    const mlo = resolveSetupMlo(current);
    if (mlo.pending) {
      st.resPending = true;
      st.resResolved = false;
      if (!st.pendingOpId && mlo.operationId) st.pendingOpId = mlo.operationId;
      return;
    }
    if (!st.resPending && !st.pendingOpId) return;
    if (st.pendingOpId && mlo.operationId !== st.pendingOpId) return;
    const isEnableOp = mlo.opTarget !== 'disable';
    const dualLinkReady = mlo.active === true && (mlo.links ?? 0) >= 2;
    const ok = mlo.opPhase === 'succeeded' && !mlo.lastError && mlo.opResult.toLowerCase() !== 'failed' && (!isEnableOp || dualLinkReady);
    const detail = ok
      ? mlo.reason || 'MLO 后台切换已完成'
      : mlo.opPhase === 'succeeded' && isEnableOp && !dualLinkReady
        ? mlo.reason || `MLO 未达双链路生效（active=${Boolean(mlo.active)}, links=${mlo.links ?? 0}）`
        : mlo.lastError || mlo.opResult || mlo.reason || 'MLO 后台切换失败';
    if (st.res && typeof st.res === 'object') {
      const stepList = Array.isArray(st.res.steps)
        ? st.res.steps.map((s) => (s && (s.pending === true || s.status === 'pending') ? { ...s, pending: false, status: ok ? 'applied' : 'failed', detail } : s))
        : [];
      const cnt = (k) => stepList.filter((s) => s?.status === k).length;
      st.res = {
        ...st.res,
        ok: ok && st.res.ok !== false && cnt('failed') === 0,
        pending: false,
        mlo_pending: false,
        steps: stepList,
        ...(stepList.length ? { applied_count: cnt('applied'), skipped_count: cnt('skipped'), failed_count: cnt('failed') } : {}),
        note: detail,
      };
    }
    st.pendingOpId = '';
    st.resPending = false;
    st.resResolved = true;
  };

  const tabs = STEPS.map(([id, title, hintTxt, icon]) => {
    const tick = renderForgeCheckSvg();
    const tab = h(
      'button',
      {
        type: 'button',
        role: 'tab',
        dataset: { step: id },
        onClick: () => {
          st.step = id;
          paint();
        },
      },
      h('span', { class: 'step-orb' }, renderUiIconSvg(icon, 16)),
      dv('wizard-step-copy', h('strong', null, `${id}. ${title}`), dv('section-sub wizard-step-hint', hintTxt)),
      tick
    );
    steps.appendChild(tab);
    return { id, tab, tick };
  });

  const set = (k, v, rd) => {
    st.f[k] = v;
    st.dirty = true;
    if (rd) paint();
  };
  const field = (key, lbl, icon, isValid, attrs = {}, pw) => {
    const id = `setup-${key}`;
    const c = renderForgeField({
      id,
      icon,
      isValid,
      value: String(st.f[key] ?? ''),
      disabled: ro(),
      onVal: (v) => set(key, v),
      ...attrs,
      ...(pw && {
        type: 'password',
        autocomplete: 'new-password',
        visible: st[pw],
        onToggle: (v) => {
          st[pw] = v;
        },
      }),
    });
    return { ...c, el: dv('field', h('label', { for: id }, lbl), c.shell) };
  };
  const chk = (k, rd, dis) => {
    const e = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: st.f[k],
      disabled: dis,
      'data-mutates-hw': 'true',
      onChange: () => set(k, e.checked, rd),
    });
    e.checked = Boolean(st.f[k]);
    return e;
  };
  const shake = () => {
    st.shake = true;
    paint();
    setTimeout(() => {
      st.shake = false;
      card.className = 'forge-card';
    }, 380);
  };

  async function fetchAudit(say) {
    st.load = true;
    st.err = '';
    paint(true);
    try {
      const d = await api.get(`${API}audit`, { timeoutMs: 20000 });
      if (!d || typeof d !== 'object') throw new Error('未收到配置检测数据');
      st.audit = d;
      if (d.setup_completed === true) {
        st.done = true;
        markDone();
      }
      if (!st.dirty) {
        const c = d.current || {};
        if (c.wan_username) st.f.pppoe_user = String(c.wan_username);
        st.f.down_mbps = +c.down_mbps >= 10 ? Math.round(+c.down_mbps) : 1000;
        st.f.up_mbps = +c.up_mbps >= 5 ? Math.round(+c.up_mbps) : 50;
      }
      const mlo = resolveSetupMlo(d.current || {});
      syncPendingOp(d.current || {});
      if (mlo.managed) st.f.wifi_mlo = true;
      else if (!mlo.canEnable || mlo.pending || mlo.requiredConfirmations.length > 0) st.f.wifi_mlo = false;
      if (say) toast('网络配置检测完成', 'ok');
    } catch (e) {
      st.err = String(e?.message || e || '检测服务暂不可用');
      if (say) toast(`检测失败：${st.err}`, 'danger');
    } finally {
      st.load = false;
      paint(true);
    }
  }

  async function fetchRadar() {
    st.rLoad = true;
    st.rErr = '';
    paint();
    try {
      st.radar = await api.get(API_R, { timeoutMs: 15000 });
    } catch (e) {
      st.rErr = String(e?.message || e);
      st.radar = null;
    }
    st.rLoad = false;
    paint();
  }

  function checkForm(f) {
    if (f.wan_action === 'pppoe') {
      const u = String(f.pppoe_user || '').trim();
      if (!u) return [1, '请填写宽带拨号账号'];
      if (BAD.test(u) || BAD.test(String(f.pppoe_pass || ''))) return [1, '宽带账号或密码包含不支持的特殊字符'];
    }
    const dn = +f.down_mbps;
    const up = +f.up_mbps;
    if (!Number.isFinite(dn) || dn < 10 || dn > 10000) return [1, '下行带宽须在 10 ~ 10000 Mbps 之间'];
    if (!Number.isFinite(up) || up < 5 || up > 10000) return [1, '上行带宽须在 5 ~ 10000 Mbps 之间'];
    if (f.wifi_optimize) {
      if (!okSsid(String(f.wifi_ssid || ''))) return [2, '无线名称不得超过 32 字节且不含特殊控制字符'];
      if (!okKey(String(f.wifi_password || ''))) return [2, '无线密码长度须为 8 ~ 63 字节'];
    }
    return null;
  }

  async function postRefresh() {
    const [a, r] = await Promise.allSettled([api.get(`${API}audit`, { timeoutMs: 20000 }), api.get(API_R, { timeoutMs: 15000 })]);
    if (a.status === 'fulfilled' && a.value) {
      st.audit = a.value;
      syncPendingOp(a.value.current || {});
      if (!isCurrentlyPending() && a.value.setup_completed === true) {
        st.done = true;
        markDone();
      }
    }
    if (r.status === 'fulfilled' && r.value) {
      st.radar = r.value;
      st.rErr = '';
    } else if (r.status === 'rejected') {
      st.rErr = String(r.reason?.message || r.reason);
    }
    Promise.resolve(store?.refreshOverview?.()).catch(() => {});
  }

  async function runApply() {
    if (ro()) return toast(RO, 'warn');
    if (st.busy) return;
    if (isCurrentlyPending()) return toast('MLO 正在后台切换中，请勿重复提交', 'warn');
    if (st.err || !st.audit) return toast('请先完成配置检测', 'warn');
    const f = st.f;
    const bad = checkForm(f);
    if (bad) {
      st.step = bad[0];
      toast(bad[1], 'warn');
      shake();
      return;
    }
    const mlo = resolveSetupMlo(st.audit?.current || {});
    const effWifiMlo =
      f.wifi_optimize &&
      (mlo.pending || mlo.thirdParty || (!mlo.managed && mlo.requiredConfirmations.length > 0)
        ? mlo.managed
        : f.wifi_mlo
          ? mlo.managed || mlo.canEnable
          : mlo.managed && !mlo.canDisable);
    const togglingMlo = Boolean(f.wifi_optimize && effWifiMlo !== Boolean(mlo.managed));
    const b = {
      ...f,
      down_mbps: clp(f.down_mbps, 10, 10000, 1000),
      up_mbps: clp(f.up_mbps, 5, 10000, 50),
      wifi_mlo: effWifiMlo,
      pppoe_user: f.wan_action === 'pppoe' ? String(f.pppoe_user || '').trim() : '',
      pppoe_pass: f.wan_action === 'pppoe' ? String(f.pppoe_pass || '') : '',
      wifi_ssid: f.wifi_optimize && !togglingMlo ? String(f.wifi_ssid || '').trim() : '',
      wifi_password: f.wifi_optimize && !togglingMlo ? String(f.wifi_password || '') : '',
    };
    for (const k of ['pppoe_user', 'pppoe_pass', 'wifi_ssid', 'wifi_password']) if (!b[k]) delete b[k];

    st.step = 3;
    st.busy = true;
    st.res = null;
    st.resPending = false;
    st.pendingOpId = '';
    st.resResolved = false;
    st.pre = st.audit?.score ?? null;
    st.wait = 0;
    paint(true);
    try {
      const r = await api.post(`${API}optimize`, b, { timeoutMs: 35000 });
      if (typeof r?.ok !== 'boolean') throw new Error('未收到有效响应');
      st.res = r;
      st.f.pppoe_pass = '';
      st.f.wifi_password = '';
      st.wPw = false;
      st.fPw = false;
      const aN = +(r.applied_count ?? 0);
      const fN = +(r.failed_count ?? 0);
      const w = r.ok === false || fN > 0;
      const pend = isResPending(r);
      const opId = String(r.operation_id || r.mlo_operation_id || r.wifi7_live?.mlo?.operation_id || '').trim();
      st.resPending = pend;
      st.pendingOpId = pend ? opId : '';
      st.resResolved = false;
      if (r.applied_live !== false && !pend && (!w || r.setup_completed)) {
        st.done = true;
        markDone();
      }
      toast(
        r.applied_live === false ? '已完成预演检查（未写入硬件）' : pend ? 'MLO 正在后台切换中，请稍候查看结果' : w ? `已应用 ${aN} 项，失败 ${fN} 项` : `配置已生效 (${aN} 项)`,
        r.applied_live === false || pend ? 'info' : w ? 'warn' : 'ok'
      );
      const eta = r.reload_pending ? Math.min(12, Math.max(3, +(r.reload_eta_sec || 6))) : 0;
      if (eta > 0 && r.applied_live !== false) {
        st.wait = eta;
        st.busy = false;
        paint(true);
        if (rTm) clearInterval(rTm);
        rTm = setInterval(async () => {
          if (!wrap.isConnected) {
            clearInterval(rTm);
            rTm = null;
            return;
          }
          st.wait -= 1;
          if (st.wait <= 0) {
            clearInterval(rTm);
            rTm = null;
            st.wait = 0;
            await postRefresh();
            paint(true);
          } else {
            paint(false);
          }
        }, 1000);
        return;
      }
      await postRefresh();
    } catch (e) {
      toast(`应用失败：${e?.message || e}`, 'danger');
    } finally {
      st.busy = false;
      paint(true);
    }
  }

  function confirmApply() {
    if (ro()) return toast(RO, 'warn');
    if (st.busy) return;
    if (isCurrentlyPending()) return toast('MLO 正在后台切换中，请勿重复提交', 'warn');
    if (st.err || !st.audit) return toast('请先完成配置检测', 'warn');
    const bad = checkForm(st.f);
    if (bad) {
      st.step = bad[0];
      toast(bad[1], 'warn');
      shake();
      return;
    }
    const f = st.f;
    const sum = [
      `${pName(f.profile)} (${f.down_mbps}M / ${f.up_mbps}M)`,
      f.wifi_optimize ? `主无线锁定最优低干扰固定信道${f.wifi_mlo ? '并开启 Wi-Fi 7 MLO' : ''}（不影响访客与智能家居热点）` : '无线参数保持不变',
      f.hw_offload_optimize ? '开启有线与无线全链路硬件转发加速' : '硬件转发保持不变',
      f.dns_optimize ? `DNS：${DNS.find((d) => d[0] === f.dns_preset)?.[1] || f.dns_preset}` : 'DNS 保持不变',
    ].join('；');
    const go = () => {
      store?.closeModal?.();
      runApply();
    };
    if (typeof store?.openModal !== 'function') return go();
    store.openModal(
      '确认应用推荐配置',
      A('info', '仅更新所选优化项，保留分流规则与子热点', sum),
      dv(
        'row',
        bt('btn', '取消', () => store.closeModal()),
        bt('btn btn-primary', [renderUiIconSvg('bolt'), '确认应用'], go, { disabled: ro(), 'data-mutates-hw': 'true' })
      )
    );
  }

  async function dismiss() {
    if (ro()) return toast(RO, 'warn');
    st.busy = true;
    paint(true);
    try {
      const r = await api.post(`${API}optimize`, { action: 'dismiss' }, { timeoutMs: 15000 });
      if (r?.ok === true) {
        st.done = true;
        if (st.audit) st.audit.setup_completed = true;
        markDone();
        toast('已关闭向导提醒', 'ok');
      }
    } catch (e) {
      toast(`${e?.message || e}`, 'danger');
    }
    st.busy = false;
    paint(true);
  }

  function step1() {
    const c = st.audit?.current || {};
    const f = st.f;
    const rx = numF(c.pon_rx_dbm, 2);
    const dis = ro();
    const pon = optical(c);
    const low = Boolean(c.sqm_enabled && +c.down_mbps > 0 && +c.down_mbps < 300);
    const pills = [];
    const sync = () =>
      pills.forEach(([b, d, u]) => {
        b.className = `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`;
      });
    const rate = (k, l, ic, mn, mx) =>
      field(k, l, ic, (v) => v !== '' && +v >= mn && +v <= mx, {
        type: 'number',
        min: mn,
        max: mx,
        class: 'mono',
        onVal: (v) => {
          set(k, v === '' ? '' : Math.round(+v));
          sync();
        },
      });
    const dn = rate('down_mbps', '签约下行带宽 (Mbps)', 'down', 10, 10000);
    const up = rate('up_mbps', '签约上行带宽 (Mbps)', 'up', 5, 10000);
    return dv(
      'stack forge-stagger',
      dv(
        'grid-3 forge-stagger forge-d1',
        isEth(c)
          ? S('上联接入模式', wanL(c), c.wan_ipv4 ? '已获取外网地址' : '等待获取地址', c.wan_ipv4 ? 'ok' : 'neutral')
          : S('光纤链路状态', c.pon_o_state || NA, [pon.l, rx ? `${rx} dBm` : ''].filter(Boolean).join(' · ') || NA, c.pon_o_state ? (pon.on ? 'ok' : 'warn') : 'neutral'),
        S('外网 IPv4 地址', c.wan_ipv4 || NA, c.wan_proto ? String(c.wan_proto).toUpperCase() : NA, c.wan_ipv4 ? 'info' : 'neutral'),
        S(
          '当前流控带宽',
          c.down_mbps != null || c.up_mbps != null ? `${c.down_mbps ?? '--'}M / ${c.up_mbps ?? '--'}M` : NA,
          low ? '低于 300M，请核对宽带套餐' : c.sqm_enabled == null ? NA : c.sqm_enabled ? '智能流控已启用' : '流控未开启',
          low ? 'warn' : c.sqm_enabled ? 'ok' : 'neutral'
        )
      ),
      dv(
        'grid-3 forge-stagger forge-d2',
        ...WANS.map(([id, t, s]) =>
          h(
            'button',
            {
              type: 'button',
              class: `forge-opt${f.wan_action === id ? ' is-on' : ''}`,
              dataset: { wanAction: id },
              disabled: dis,
              onClick: () => set('wan_action', id, true),
            },
            h('strong', null, t),
            sub(s)
          )
        )
      ),
      f.wan_action === 'pppoe'
        ? dv(
            'forge-fold',
            dv(
              'form-grid',
              field('pppoe_user', '宽带拨号账号', 'user', (v) => v.trim() && !BAD.test(v), { placeholder: '运营商提供的宽带账号', autocomplete: 'username' }).el,
              field('pppoe_pass', '宽带拨号密码', 'lock', (v) => !v || !BAD.test(v), { placeholder: '留空则保持原密码不变' }, 'wPw').el
            )
          )
        : null,
      dv(
        'stack forge-stagger forge-d3',
        dv('spread', h('strong', null, '宽带套餐速率'), sub('选择与实际宽带匹配的速率以确保流控精准生效')),
        dv(
          'scenario-pills',
          ...BW.map(([d, u, l]) => {
            const b = bt(
              `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`,
              l,
              () => {
                f.down_mbps = d;
                f.up_mbps = u;
                st.dirty = true;
                dn.input.value = String(d);
                up.input.value = String(u);
                dn.sync();
                up.sync();
                sync();
              },
              { dataset: { bwDown: d, bwUp: u }, disabled: dis }
            );
            pills.push([b, d, u]);
            return b;
          })
        ),
        dv('form-grid', dn.el, up.el)
      )
    );
  }

  function step2() {
    const c = st.audit?.current || {};
    const f = st.f;
    const dis = ro();
    const mlo = resolveSetupMlo(c);
    const mloDis = dis || !f.wifi_optimize || mlo.pending || mlo.thirdParty || (mlo.managed ? !mlo.canDisable : !mlo.canEnable || mlo.requiredConfirmations.length > 0);
    const mloDesc = mlo.pending
      ? 'MLO 正在后台切换中，请稍候'
      : mlo.thirdParty
        ? '检测到自定义 MLO 配置，向导不会覆盖'
        : mlo.managed && !mlo.canDisable
          ? mlo.reason || '当前状态下暂不可关闭 MLO'
          : !mlo.managed && mlo.requiredConfirmations.length > 0
            ? '请前往「无线设置」完成 MLO 开启确认'
            : !mlo.managed && !mlo.canEnable
              ? mlo.reason || '当前射频状态暂不满足 MLO 开启条件'
              : mlo.reason || '2.4G + 5G 双频并发聚合，兼顾高速率与穿墙稳定性';
    const c5 = c.wifi_5g_configured_channel || c.wifi_5g_channel || '';
    const c2 = c.wifi_2g_channel || '';
    return dv(
      'stack forge-stagger',
      dv(
        'stack forge-stagger forge-d1',
        isAuto(c5) || isAuto(c2)
          ? A('warn', '建议锁定黄金固定无线信道', '使用自动信道在环境干扰波动时可能触发重新扫描导致 5G 短暂断流。应用后将自动锁定低干扰黄金信道（2.4G 信道 6 · 5G 信道 36）。')
          : A('info', '黄金固定无线信道已就绪', `当前无线信道已固定（2.4G 信道 ${c2 || '6'} · 5G 信道 ${c5 || '36'}），可稳定发挥 160MHz 大频宽与双频聚合性能。`),
        mlo.pending ? A('info', 'Wi-Fi 7 MLO 正在后台切换中…', mlo.reason || '正在重配双频射频链路，请等待切换完成。') : null,
        mlo.warning ? A('warn', 'MLO 状态提示', mlo.warning) : null,
        mlo.lastError ? A('danger', 'MLO 上次切换未成功', mlo.lastError) : null,
        swRow('启用 5G 160MHz 大频宽与固定信道', `当前频宽 ${c.wifi_5g_htmode || NA} · 区域 ${c.wifi_country || NA}`, chk('wifi_optimize', true, dis)),
        swRow('启用 Wi-Fi 7 MLO 双频聚合', mloDesc, chk('wifi_mlo', true, mloDis)),
        f.wifi_optimize
          ? (() => {
              const effMlo =
                mlo.pending || mlo.thirdParty || (!mlo.managed && mlo.requiredConfirmations.length > 0)
                  ? mlo.managed
                  : f.wifi_mlo
                    ? mlo.managed || mlo.canEnable
                    : mlo.managed && !mlo.canDisable;
              const togglingMlo = Boolean(effMlo !== Boolean(mlo.managed));
              return dv(
                'forge-fold',
                dv(
                  'spread',
                  h('strong', null, '修改主无线名称与密码（选填）'),
                  B(togglingMlo ? 'warn' : 'info', togglingMlo ? '切换 MLO 期间暂不改名改密' : '仅修改主网络，不影响访客与智能家居热点')
                ),
                dv(
                  'form-grid',
                  field('wifi_ssid', '主 Wi-Fi 名称', 'wifi', okSsid, {
                    maxlength: 32,
                    disabled: dis || togglingMlo,
                    placeholder: togglingMlo ? '完成 MLO 切换后可单独修改' : c.wifi_ssid || '留空保持现有名称',
                  }).el,
                  field(
                    'wifi_password',
                    '主 Wi-Fi 密码',
                    'lock',
                    okKey,
                    {
                      disabled: dis || togglingMlo,
                      placeholder: togglingMlo ? '完成 MLO 切换后可单独修改' : '8 ~ 63 位字符，留空保持原密码',
                    },
                    'fPw'
                  ).el
                )
              );
            })()
          : null
      ),
      dv(
        'stack forge-stagger forge-d2',
        dv(
          'spread',
          h('strong', null, '网络调度场景'),
          st.dirty
            ? bt(
                'btn btn-sm btn-ghost',
                '恢复默认推荐',
                () => {
                  st.f = {
                    ...DEF,
                    down_mbps: st.f.down_mbps,
                    up_mbps: st.f.up_mbps,
                    wifi_mlo: mlo.managed || (mlo.canEnable && !mlo.pending && mlo.requiredConfirmations.length === 0),
                  };
                  st.dirty = false;
                  toast('已恢复默认推荐参数');
                  paint(true);
                },
                { disabled: dis }
              )
            : null
        ),
        dv(
          'grid-3',
          ...MODES.map(([id, t, tag, tone, d]) => {
            const on = f.profile === id;
            return h(
              'button',
              { type: 'button', class: `forge-opt${on ? ' is-on' : ''}`, disabled: dis, dataset: { profile: id }, onClick: () => set('profile', id, true) },
              dv('spread', B(on ? 'info' : tone, tag), on ? B('info', '当前已选') : null),
              h('strong', null, t),
              sub(d)
            );
          })
        ),
        swRow(
          '有线与无线全链路硬件转发加速',
          `双核中断均衡调度 · 处理器最高频率 ${c.cpu_max_mhz ? `${c.cpu_max_mhz} MHz` : NA}`,
          chk('hw_offload_optimize', false, dis)
        )
      ),
      dv(
        'stack forge-stagger forge-d3',
        dv(
          'spread',
          h('strong', null, '域名解析加速 (DNS)'),
          h('span', { class: 'mono section-sub' }, `${Array.isArray(c.dns_servers) && c.dns_servers.length ? c.dns_servers.join(', ') : '自动获取'} · 缓存容量 ${c.dns_cachesize ?? '--'}`)
        ),
        c.ipsec_gw_dns_active === true ? A('ok', '加密分流 DNS 保护生效中', '将完整保留现有分流解析上游，仅优化本地缓存容量。') : null,
        dv(
          'scenario-pills',
          ...DNS.map(([id, l]) =>
            bt(
              `scenario-pill${f.dns_preset === id ? ' active' : ''}`,
              l,
              () => {
                f.dns_preset = id;
                f.dns_optimize = id !== 'keep';
                st.dirty = true;
                paint();
              },
              { dataset: { dnsPreset: id }, disabled: dis }
            )
          )
        )
      )
    );
  }

  function receipt() {
    const r = st.res;
    if (!r) return null;
    const pre = r.before_score ?? st.pre;
    const aft = r.after_score ?? st.audit?.score ?? null;
    const diff = okN(pre) && okN(aft) ? +aft - +pre : null;
    const prev = r.applied_live === false;
    const pend = !st.resResolved && (st.resPending || isResPending(r));
    const ok = r.ok && !r.failed_count && !pend;
    const tg = Array.isArray(st.radar?.targets) ? st.radar.targets : [];
    return dv(
      'forge-fold forge-stagger',
      pend ? A('info', 'MLO 正在后台切换中…', '请勿重复提交，待双频射频链路就绪后自动完成确认。') : null,
      st.wait > 0 ? A('info', `无线与网络服务正在平滑重载（剩余约 ${st.wait} 秒）`, '重载完成后将自动复检配置评分与出口延迟。') : null,
      dv(
        `spread alert alert-${prev || pend ? 'info' : ok ? 'ok' : 'warn'}`,
        dv(
          null,
          dv(
            'row',
            prev ? B('info', '预演') : B(pend ? 'info' : ok ? 'ok' : 'warn', pend ? '切换中…' : st.wait > 0 ? '已提交待复检' : ok ? '已应用' : '部分失败'),
            h('strong', null, pName(r.profile || st.f.profile))
          ),
          dv('alert-body', `生效 ${+(r.applied_count ?? 0)} · 保持 ${+(r.skipped_count ?? 0)} · 失败 ${+(r.failed_count ?? 0)}${r.note ? ` · ${r.note}` : ''}`)
        ),
        dv(
          'row',
          h('span', { class: 'mono' }, `${pre ?? '--'} →`),
          h('strong', { class: 'mono receipt-score', style: { color: scInfo(aft)[0] } }, `${aft ?? '--'} 分`),
          diff > 0 ? B('ok', `+${diff}`) : null
        )
      ),
      T(
        [
          { label: '优化项目', render: (x) => h('strong', null, x.title || x.id || '--') },
          { label: '执行状态', render: (x) => (prev && x.status === 'applied' ? B('info', '预演') : bdg(x.status)) },
          { key: 'detail', label: '结果说明' },
        ],
        Array.isArray(r.steps) ? r.steps : [],
        '无执行明细'
      ),
      dv('spread', h('strong', null, '外网多节点延迟实测'), bt('btn btn-sm', st.rLoad ? '探测中…' : '执行延迟探测', fetchRadar, { disabled: st.rLoad || st.wait > 0 })),
      st.rErr ? A('warn', '延迟探测暂未完成', st.rErr) : tg.length ? renderRadarGrid(tg) : dv('empty-box', st.rLoad ? '正在探测延迟…' : st.wait > 0 ? '等待网络重载完成后自动探测…' : NA)
    );
  }

  function step3() {
    const checks = Array.isArray(st.audit?.checks) ? st.audit.checks : [];
    const priority = (r) => ({ critical: 0, warn: 1, optimal: 3 }[r.status] ?? 2);
    const issues = checks.filter((r) => r.status !== 'optimal');
    if (!issues.length) issuesOnly = false;
    const ls = [...(issuesOnly ? issues : checks)].sort((a, b) => priority(a) - priority(b));
    const pend = isCurrentlyPending();
    const dis = ro() || st.busy || st.load || Boolean(st.err) || !st.audit || pend;
    return dv(
      'stack forge-stagger',
      checks.length ? dv('spread sys-review',
        dv('row', h('strong', null, '应用前核对'), B(issues.length ? 'warn' : 'ok', `${issues.length} / ${checks.length} 项待核对`)),
        issues.length ? bt('btn btn-sm', issuesOnly ? '查看全部' : '只看待核对项', () => { issuesOnly = !issuesOnly; paint(); }, { disabled: st.busy }) : null) : null,
      ls.length
        ? dv(
            'forge-audit forge-stagger forge-d1',
            ...ls.map((r) => {
              const opt = r.status === 'optimal';
              return dv(
                `forge-chk-card${r.status === 'critical' ? ' is-crit' : r.status === 'warn' ? ' is-warn' : ''}`,
                renderForgeCheckSvg(opt),
                dv(
                  'stack',
                  dv('spread', h('strong', null, r.title || r.id || '--'), dv('row', bdg(r.status), !opt && r.auto_fixable ? B('info', '可自动调优') : null)),
                  h('div', { class: 'mono section-sub' }, `${r.current ?? NA} → ${r.recommended ?? '--'}`),
                  r.impact ? sub(r.impact) : null
                )
              );
            })
          )
        : dv('empty-box', st.load ? '正在检测当前配置…' : '暂无检测项目'),
      dv(
        'spread forge-stagger forge-d2',
        sub(ro() ? RO : pend ? 'MLO 正在后台切换中，请等待完成后再应用' : '仅平滑重载实际变更项，不影响访客网络与智能家居子热点'),
        h(
          'button',
          { type: 'button', class: 'btn btn-primary', disabled: dis, 'data-mutates-hw': 'true', onClick: confirmApply },
          st.busy ? h('span', { class: 'forge-spin', 'aria-hidden': 'true' }) : renderUiIconSvg('bolt', 16),
          st.busy ? '应用中…' : pend ? 'MLO 切换中…' : st.dirty ? '应用当前配置' : '应用推荐配置'
        )
      ),
      receipt()
    );
  }

  function paintHero() {
    clearEl(hero);
    const a = st.audit;
    const sc = a?.score ?? null;
    const iss = okN(a?.issue_count) ? +a.issue_count : null;
    const ttl = st.err ? '配置检测未完成' : !a ? '正在检测网络配置…' : iss > 0 ? `发现 ${iss} 项可调优配置` : !okN(sc) ? '等待检测' : sc >= 95 ? '当前网络配置状态优良' : '网络配置检测摘要';
    hero.appendChild(
      dv(
        'wizard-hero',
        ringSvg(sc),
        dv('stack', h('h2', { class: 'section-title' }, ttl), sub(st.err || (a ? `状态优良 ${a.optimal_count ?? '--'} 项 · 可调优 ${iss ?? '--'} 项` : '正在读取设备状态…')), dv('row', ...heroBdgs(a?.current)))
      )
    );
    hero.appendChild(
      dv(
        'row',
        bt('btn', st.load ? '检测中…' : '重新体检', () => fetchAudit(true), { disabled: st.load || st.busy }),
        !(st.done || a?.setup_completed === true)
          ? bt('btn btn-ghost btn-sm', '不再提醒', dismiss, { disabled: ro() || st.busy || st.load, 'data-mutates-hw': 'true' })
          : null
      )
    );
  }

  function paint(rH = false) {
    if (rH) paintHero();
    const ap = st.res?.ok && !st.res.failed_count && st.res.applied_live !== false && !isCurrentlyPending() && (st.resResolved || !isResPending(st.res));
    const inv = checkForm(st.f)?.[0];
    bar.style.width = `${ap ? 100 : Math.round((st.step / 3) * 100)}%`;
    card.className = `forge-card${st.shake ? ' is-shake' : ''}`;
    for (const { id, tab, tick } of tabs) {
      const on = id === st.step;
      tab.className = `forge-step-btn${on ? ' is-on' : ''}`;
      tab.setAttribute('aria-selected', String(on));
      tab.disabled = st.busy;
      tick.setAttribute('class', `forge-check${ap || (st.step > id && inv !== id) ? ' is-valid' : ''}`);
    }
    for (const el of panels) if (el) card.removeChild(el);
    panels = [
      ro() ? A('warn', RO, '请先退出历史回放模式以修改系统设置。') : null,
      st.err ? A('danger', '配置检测失败', st.err) : null,
      st.step === 1 ? step1() : st.step === 2 ? step2() : step3(),
      dv(
        'spread',
        bt(
          'btn',
          '上一步',
          () => {
            st.step -= 1;
            paint();
          },
          { disabled: st.step <= 1 || st.busy }
        ),
        sub(`步骤 ${st.step} / 3 · ${STEPS[st.step - 1][1]}`),
        st.step < 3
          ? bt(
              'btn btn-primary',
              '下一步',
              () => {
                st.step += 1;
                paint();
              },
              { disabled: st.busy }
            )
          : bt('btn', '返回网络总览', () => store.navigate('overview'))
      ),
    ];
    for (const el of panels) if (el) card.appendChild(el);
  }

  await fetchAudit(false);
  return wrap;
}

export const renderView = renderSetupWizardView;
