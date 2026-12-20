// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Novice Full-Speed Setup Wizard

import { h, renderAlert as A, renderBadge as B, renderCard as C, renderDataTable as T, renderStatTile as S } from '../../lib/ui-kit.js';

const NS = 'http://www.w3.org/2000/svg';
const BAD = /[\x00-\x1f\x7f"'`;$|]/;
const NA = '未采集';
const RO_MSG = '只读回放模式下禁止写入';
const API = '/api/v2/system/setup/';
const API_R = '/api/v2/overview/radar';
const CTA = 'min-height:42px;height:auto;padding:8px 18px;font-weight:660;max-width:100%';
const BOX = 'padding:12px 14px;border-radius:12px;background:var(--soft);border:1px solid var(--line);min-width:0;max-width:100%';
const PILL_ST = 'height:auto;min-height:32px;padding:5px 12px;max-width:100%;white-space:normal;text-align:left;line-height:1.35';

const STEPS = [
  [1, '宽带与签约带宽', '光口/带宽'],
  [2, 'Wi-Fi 7 满速配置', '160MHz/MLO'],
  [3, '加速场景与 DNS', '硬解/解析'],
  [4, '清单对比与应用', '一键验收'],
];

const BW = [
  [300, 30, '300M / 30M'],
  [500, 50, '500M / 50M'],
  [1000, 50, '1000M / 50M（主流千兆）'],
  [1000, 100, '1000M / 100M'],
  [2000, 100, '2000M / 100M（2.5G）'],
];

const MODES = [
  ['max_speed', '极速满血模式（推荐）', '测速首选', 'info', 'NPU 硬件 NAT 卸载 + WOE 无线卸载 + 多核数据包引导 + 满带宽匹配，跑满千兆/2.5G'],
  ['gaming', '电竞低延迟模式', '低抖动', 'ok', '硬件卸载 + 防缓冲膨胀（Autorate）+ 游戏低延迟队列调度（AQL=gaming）'],
  ['balanced', '均衡省心模式', '全家共享', 'muted', '多设备影音、办公与下载稳定不卡顿'],
];

const DNS = [
  ['cn_fast', '国内极速公共 DNS（阿里 223.5.5.5 + 腾讯 119.29.29.29 + 8000 缓存）'],
  ['isp', '运营商原生 DNS'],
  ['keep', '保持当前 DNS'],
];

const WANS = [
  ['keep', '保持当前上网设置不变（推荐，不断网）', '不改账号'],
  ['pppoe', '重新设置 PPPoE 拨号', '新装/改号'],
  ['dhcp', '自动获取 DHCP', '自动 IP'],
];

const STM = {
  optimal: ['ok', '最优'], warn: ['warn', '待优化'], critical: ['danger', '限速瓶颈'],
  applied: ['ok', '已生效'], skipped: ['muted', '跳过'], failed: ['danger', '失败'],
};

const DEF = {
  wan_action: 'keep', pppoe_user: '', pppoe_pass: '', down_mbps: 1000, up_mbps: 50,
  wifi_optimize: true, wifi_mlo: true, wifi_ssid: '', wifi_password: '',
  profile: 'max_speed', hw_offload_optimize: true, qos_optimize: true, dns_optimize: true, dns_preset: 'cn_fast',
};

const clr = (e) => { while (e?.firstChild) e.removeChild(e.firstChild); };
const okN = (v) => v != null && v !== '' && Number.isFinite(+v);
const clp = (v, lo, hi, fb) => (okN(v) ? Math.max(lo, Math.min(hi, Math.round(+v))) : fb);
const numF = (v, d = 1) => (okN(v) ? (+v).toFixed(d) : null);
const dv = (c, ...k) => h('div', c ? { class: c } : null, ...k);
const sub = (t, c = 'section-sub') => h('div', { class: c }, t);
const bt = (c, t, fn, x) => h('button', { type: 'button', class: c, onClick: fn, ...x }, t);
const pill = (l, on, fn, ds) => bt(`scenario-pill${on ? ' active' : ''}`, l, fn, { dataset: ds, style: PILL_ST });
const fl = (l, ...k) => dv('field', h('label', null, l), ...k);
const inEl = (a, fn) => { const e = h('input', { class: 'input', ...a, onInput: () => fn(e.value) }); return e; };
const bdg = (k) => { const m = STM[k]; return B(m ? m[0] : 'muted', m ? m[1] : NA); };
const pName = (id) => (MODES.find((m) => m[0] === id)?.[1] || MODES[0][1]).replace('（推荐）', '');
const PON_MODES = { '10gepon_sym': '10G-EPON 对称', '10gepon_asym': '10G-EPON 非对称', epon: 'EPON', xgspon: 'XGS-PON', xgpon: 'XG-PON', gpon: 'GPON' };
const ponModeLbl = (m) => {
  const k = String(m || '').trim().toLowerCase().replace(/-/g, '');
  return PON_MODES[k] || (m ? String(m).toUpperCase() : '');
};
const isPonOnline = (s, c = {}) => Boolean(
  c.pon_online === true || c.service_ready === true || c.pon_service_ready === true ||
  String(c.pon_auth_status || c.auth_status || '').toLowerCase() === 'authenticated' ||
  /^O5\b|(?:EPON_)?LINK_UP|REGISTERED|AUTHENTICATED/i.test(String(s || ''))
);
const markDone = () => {
  try { localStorage.setItem('ferro_setup_done', '1'); } catch (_) {}
  try { window.dispatchEvent(new CustomEvent('ferro:setup-done')); } catch (_) {}
};

function sEl(tag, a, txt) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(a || {})) if (v != null && v !== false) e.setAttribute(k, String(v));
  if (txt != null) e.textContent = String(txt);
  return e;
}

function eyeSvg(on) {
  const s = sEl('svg', { viewBox: '0 0 24 24', width: 17, height: 17, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.85, 'stroke-linecap': 'round', 'aria-hidden': 'true' });
  s.appendChild(sEl('path', { d: `M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7Z${on ? '' : 'M3 3l18 18'}` }));
  s.appendChild(sEl('circle', { cx: 12, cy: 12, r: 3 }));
  return s;
}

const scInfo = (s) => (!okN(s) ? ['var(--muted)', NA] : +s >= 95 ? ['var(--green-dot)', '满速最优'] : +s >= 70 ? ['var(--blue)', '可再提速'] : +s >= 50 ? ['var(--amber-dot)', '存在瓶颈'] : ['var(--red-dot)', '明显限速']);

function ringSvg(sc) {
  const ok = okN(sc), v = ok ? clp(sc, 0, 100, 0) : 0, [col, lbl] = scInfo(ok ? v : null);
  const svg = sEl('svg', { viewBox: '0 0 120 120', width: 104, height: 104, style: 'flex:none', role: 'img', 'aria-label': ok ? `满速评分 ${v}` : NA });
  const cc = { cx: 60, cy: 60, r: 46, fill: 'none', 'stroke-width': 9 }, tx = { x: 60, 'text-anchor': 'middle' };
  for (const [t, a, x] of [
    ['circle', { cx: 60, cy: 60, r: 53, fill: col, opacity: 0.1 }],
    ['circle', { ...cc, stroke: 'var(--border)' }],
    ok && v > 0 ? ['circle', { ...cc, stroke: col, 'stroke-linecap': 'round', 'stroke-dasharray': 289, 'stroke-dashoffset': (289 * (1 - v / 100)).toFixed(1), transform: 'rotate(-90 60 60)' }] : [],
    ['text', { ...tx, y: 58, fill: 'var(--ink)', 'font-size': 30, 'font-weight': 760, 'font-family': 'var(--mono)' }, ok ? v : '--'],
    ['text', { ...tx, y: 77, fill: 'var(--muted)', 'font-size': 11.5, 'font-weight': 600 }, ok ? `${lbl}/100` : NA],
  ]) if (t) svg.appendChild(sEl(t, a, x));
  return svg;
}

function heroBadges(c = {}) {
  const rx = numF(c.pon_rx_dbm, 1);
  const stB = (k, v, ok, no, nt) => B(v === true ? 'ok' : v === false ? nt : 'muted', v === true ? ok : v === false ? no : `${k}:${NA}`);
  const mlo = c.wifi_mlo_active === true ? B('ok', 'MLO 已激活') : c.wifi_mlo === true && c.wifi_mlo_active === false ? B('warn', 'MLO 待激活') : stB('MLO', c.wifi_mlo ?? c.wifi_mlo_active, 'MLO 已开', 'MLO 未开启', 'warn');
  const pm = ponModeLbl(c.pon_mode);
  const pOk = isPonOnline(c.pon_o_state, c);
  return [
    c.pon_o_state ? B(pOk ? 'ok' : 'warn', `${pm || '光口'} ${c.pon_o_state}${rx ? ` ${rx}dBm` : ''}`) : B('muted', `光口:${NA}`),
    stB('NPU', c.npu_ready, 'NPU 就绪', 'NPU 未就绪', 'danger'),
    stB('WOE', c.woe_active, 'WOE 活跃', 'WOE 未活跃', 'warn'),
    mlo,
  ];
}

const pick = (on, ex, fn, ...k) => h('button', {
  type: 'button', ...ex, onClick: fn,
  style: `padding:12px 14px;border-radius:14px;text-align:left;display:flex;flex-direction:column;gap:5px;min-width:0;max-width:100%;border:${on ? '1.5px solid var(--blue)' : '1px solid var(--border)'};background:var(${on ? '--hl' : '--paper'});${ex?.st || ''}`,
}, ...k);

const swRow = (t, s, cb, dim) => h('label', { class: 'switch-row', style: dim ? 'opacity:.6;cursor:not-allowed' : 'cursor:pointer' }, h('div', { style: 'min-width:0;flex:1' }, h('strong', null, t), sub(s)), cb);

function pwIn(val, vis, ph, dis, onV, onT) {
  const inp = inEl({ type: vis ? 'text' : 'password', value: val, placeholder: ph, disabled: dis, autocomplete: 'new-password', style: 'flex:1 1 0;min-width:0' }, onV);
  const lb = (v) => (v ? '隐藏密码' : '显示密码');
  const btn = h('button', {
    type: 'button', class: 'icon-btn', disabled: dis, title: lb(vis), 'aria-label': lb(vis),
    onClick: () => { const v = onT(); inp.type = v ? 'text' : 'password'; ['title', 'aria-label'].forEach((k) => btn.setAttribute(k, lb(v))); clr(btn); btn.appendChild(eyeSvg(v)); },
  }, eyeSvg(vis));
  return h('div', { class: 'row', style: 'flex-wrap:nowrap;gap:8px;width:100%;min-width:0' }, inp, btn);
}

export async function renderSetupWizardView(ctx) {
  const { api, store } = ctx || {};
  const wrap = h('div', { class: 'stack', style: 'min-width:0;max-width:100%' });
  const ro = () => Boolean(api?.isReplayMode?.() || store?.getState?.()?.viewMode === 'replay');
  const toast = (m, t = 'info') => store?.toast?.(m, t);
  const goHome = () => store?.navigate?.('overview');
  const recheck = () => fetchAudit(true);
  const card = (n, body) => C(`第 ${n} 步 · ${STEPS[n - 1][1]}`, body);
  const st = { step: 1, loading: false, busy: false, rdrLoad: false, done: false, err: '', audit: null, radar: null, res: null, pre: null, dirty: false, wPw: false, fPw: false, f: { ...DEF } };
  const set = (k, v, rd) => { st.f[k] = v; st.dirty = true; if (rd) paint(); };
  const chk = (k, rd, dis) => { const e = h('input', { type: 'checkbox', checked: st.f[k], disabled: dis, onChange: () => set(k, e.checked, rd) }); return e; };

  async function fetchAudit(say) {
    st.loading = true; st.err = ''; paint();
    try {
      const d = await api.get(`${API}audit`);
      st.audit = d && typeof d === 'object' ? d : null;
      if (st.audit?.setup_completed === true) { st.done = true; markDone(); }
      if (st.audit && !st.dirty) {
        const c = st.audit.current || {};
        if (c.wan_username) st.f.pppoe_user = String(c.wan_username);
        if (c.wifi_mlo_supported === false) st.f.wifi_mlo = false;
        st.f.down_mbps = +c.down_mbps >= 300 ? Math.round(+c.down_mbps) : 1000;
        st.f.up_mbps = +c.up_mbps >= 20 ? Math.round(+c.up_mbps) : 50;
      }
      if (say) toast('体检完成', 'ok');
    } catch (e) {
      st.err = String(e?.message || e || '接口不可用');
      if (say) toast(`体检失败：${st.err}`, 'danger');
    } finally {
      st.loading = false; paint();
    }
  }

  async function fetchRadar() {
    st.rdrLoad = true; paint();
    try { st.radar = await api.get(API_R); } catch (_) { st.radar = { targets: [] }; }
    st.rdrLoad = false; paint();
  }

  function checkForm(f) {
    if (f.wan_action === 'pppoe') {
      const u = f.pppoe_user.trim();
      if (!u) return [1, '请填 PPPoE 账号'];
      if (BAD.test(u) || BAD.test(f.pppoe_pass)) return [1, '宽带账号或密码含非法字符'];
    }
    if (f.wifi_optimize) {
      const s = f.wifi_ssid.trim(), p = f.wifi_password;
      const sb = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(s).length : s.length;
      if (s && (BAD.test(s) || sb > 32)) return [2, 'Wi-Fi 名称须 ≤32 字节且无非法字符'];
      if (p && (p.length < 8 || p.length > 63 || BAD.test(p))) return [2, BAD.test(p) ? 'Wi-Fi 密码含非法字符' : `Wi-Fi 密码需 8–63 位（当前 ${p.length} 位）`];
    }
    return null;
  }

  async function runApply(ovr) {
    if (ro()) return toast(RO_MSG, 'warn');
    const f = ovr || st.f, bad = checkForm(f);
    if (bad) { st.step = bad[0]; toast(bad[1], 'warn'); paint(); return; }
    const b = {
      ...f, down_mbps: clp(f.down_mbps, 10, 10000, 1000), up_mbps: clp(f.up_mbps, 5, 5000, 50),
      hw_offload_optimize: !!f.hw_offload_optimize, qos_optimize: !!f.qos_optimize,
      wifi_optimize: !!f.wifi_optimize, wifi_mlo: !!(f.wifi_optimize && f.wifi_mlo), dns_optimize: !!f.dns_optimize,
      pppoe_user: f.wan_action === 'pppoe' ? f.pppoe_user.trim() : '',
      pppoe_pass: f.wan_action === 'pppoe' ? f.pppoe_pass : '',
      wifi_ssid: f.wifi_optimize ? f.wifi_ssid.trim() : '',
      wifi_password: f.wifi_optimize ? f.wifi_password : '',
    };
    for (const k of ['pppoe_user', 'pppoe_pass', 'wifi_ssid', 'wifi_password']) if (!b[k]) delete b[k];

    st.step = 4; st.busy = true; st.pre = st.audit?.score ?? null; paint();
    try {
      const res = await api.post(`${API}optimize`, b, { timeoutMs: 25000 });
      st.res = res && typeof res === 'object' ? res : { ok: true, steps: [] };
      st.f.pppoe_pass = ''; st.f.wifi_password = ''; st.wPw = false; st.fPw = false;
      const aN = +(st.res.applied_count ?? 0), fN = +(st.res.failed_count ?? 0), w = st.res.ok === false || fN > 0;
      if (!w || st.res.setup_completed === true) { st.done = true; markDone(); }
      toast(w ? `生效 ${aN}，失败 ${fN}` : `已应用最优配置（${aN} 项）`, w ? 'warn' : 'ok');
      const [a, r] = await Promise.allSettled([api.get(`${API}audit`), api.get(API_R)]);
      if (a.status === 'fulfilled' && a.value) st.audit = a.value;
      if (r.status === 'fulfilled' && r.value) st.radar = r.value;
      Promise.resolve(store?.refreshOverview?.()).catch(() => {});
    } catch (e) {
      toast(`应用失败：${e?.message || e}`, 'danger');
    } finally {
      st.busy = false; paint();
    }
  }

  function oneClick() {
    if (ro()) return toast(RO_MSG, 'warn');
    const mloDis = st.audit?.current?.wifi_mlo_supported === false;
    const pre = { ...DEF, wifi_mlo: !mloDis, down_mbps: clp(st.f.down_mbps, 10, 10000, 1000), up_mbps: clp(st.f.up_mbps, 5, 5000, 50) };
    const go = () => { store?.closeModal?.(); st.f = { ...st.f, ...pre }; st.dirty = true; runApply(pre); };
    if (typeof store?.openModal !== 'function') return go();
    store.openModal('一键自动调优',
      A('info', '不断网、不改密', `不改账号密码，按 ${pre.down_mbps}M/${pre.up_mbps}M 开启硬解、160MHz/MLO 与极速 DNS。`),
      dv('row', bt('btn', '取消', () => store.closeModal()), bt('btn btn-primary', '⚡ 确认立即优化', go, { disabled: ro() }))
    );
  }

  async function dismissTopbar() {
    if (ro()) return toast(RO_MSG, 'warn');
    st.busy = true; paint();
    try {
      const r = await api.post(`${API}optimize`, { action: 'dismiss' });
      if (r?.ok !== false) { st.done = true; if (st.audit) st.audit.setup_completed = true; markDone(); toast('已隐藏', 'ok'); }
    } catch (e) { toast(`${e?.message || e}`, 'danger'); }
    st.busy = false; paint();
  }

  function hero() {
    const a = st.audit, sc = a?.score ?? null, iss = okN(a?.issue_count) ? +a.issue_count : null;
    const ttl = st.err ? '体检未完成' : !a ? '正在体检…' : iss > 0 ? `发现 ${iss} 项限速瓶颈，一键优化跑满千兆/2.5G` : !okN(sc) ? '待体检' : sc >= 95 ? '当前已处于最优满速状态' : '核心加速就绪';
    const done = st.done || a?.setup_completed === true, dis = ro() || st.busy || st.loading;
    return h('section', { class: 'scenario-bar wizard-hero', style: 'padding:16px 18px;justify-content:space-between' },
      h('div', { class: 'wizard-hero', style: 'flex:1 1 auto;min-width:0;max-width:100%' },
        ringSvg(sc),
        h('div', { class: 'stack', style: 'min-width:0;max-width:100%' },
          h('h2', { class: 'section-title' }, ttl),
          sub(st.err || (a ? `达标 ${a.optimal_count ?? '--'} · 待优化 ${iss ?? '--'}` : '体检中…')),
          dv('row', ...heroBadges(a?.current))
        )
      ),
      h('div', { class: 'row', style: 'justify-content:center;max-width:100%' },
        bt('btn btn-primary', st.busy ? '优化中…' : '⚡ 懒人一键优化（推荐）', oneClick, { disabled: dis, style: CTA }),
        bt('btn', st.loading ? '体检中…' : '重新体检', recheck, { disabled: st.loading || st.busy }),
        !done ? bt('btn btn-ghost btn-sm', '不再在顶栏提示', dismissTopbar, { disabled: dis }) : null
      )
    );
  }

  function stepper() {
    return h('div', {
      class: 'wizard-stepper',
      style: 'grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr))',
      role: 'tablist',
      'aria-label': '配置向导步骤',
    }, ...STEPS.map(([id, t, s]) => {
      const on = st.step === id, dn = st.step > id || Boolean(st.res && st.res.ok !== false);
      return pick(on, { role: 'tab', 'aria-selected': on ? 'true' : 'false', dataset: { step: id }, st: 'flex-direction:row;align-items:center;gap:8px;padding:10px 12px' }, () => { st.step = id; paint(); },
        B(on ? 'info' : dn ? 'ok' : 'muted', dn && !on ? '✓' : String(id)),
        h('div', { style: 'min-width:0' }, h('div', { style: `font-weight:${on ? 680 : 600};font-size:13px;line-height:1.3;${on ? 'color:var(--blue)' : ''}` }, t), sub(s))
      );
    }));
  }

  function step1() {
    const c = st.audit?.current || {}, f = st.f, rx = numF(c.pon_rx_dbm, 2);
    const low = Boolean(c.sqm_enabled && +c.down_mbps > 0 && +c.down_mbps < 300);
    const pills = [], sync = () => pills.forEach(([b, d, u]) => { b.className = `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`; });
    const num = (k, lo, hi) => inEl({ class: 'input mono', type: 'number', min: lo, max: hi, value: String(f[k]) }, (v) => { if (+v > 0) set(k, Math.round(+v)); sync(); });
    const dn = num('down_mbps', 10, 10000), up = num('up_mbps', 5, 5000);

    return card(1, dv('stack',
      dv('grid-3',
        S('PON 注册态', c.pon_o_state || NA, [ponModeLbl(c.pon_mode), rx ? `${rx} dBm` : ''].filter(Boolean).join(' · ') || NA, c.pon_o_state ? (isPonOnline(c.pon_o_state, c) ? 'ok' : 'warn') : 'neutral'),
        S('WAN IPv4', c.wan_ipv4 || NA, c.wan_proto ? String(c.wan_proto).toUpperCase() : NA, c.wan_ipv4 ? 'info' : 'neutral'),
        S('流控带宽', c.down_mbps != null || c.up_mbps != null ? `${c.down_mbps ?? '--'}M/${c.up_mbps ?? '--'}M` : NA, low ? '偏低易限速' : c.sqm_enabled == null ? NA : c.sqm_enabled ? '已开' : '未开', low ? 'danger' : c.sqm_enabled ? 'ok' : 'neutral')
      ),
      dv('grid-3', ...WANS.map(([id, t, s]) => pick(f.wan_action === id, { dataset: { wanAction: id } }, () => set('wan_action', id, true),
        h('strong', { style: f.wan_action === id ? 'color:var(--blue)' : '' }, t), sub(s)))),
      f.wan_action === 'pppoe' ? h('div', { class: 'form-grid', style: BOX },
        fl('PPPoE 账号', inEl({ type: 'text', value: f.pppoe_user, placeholder: '宽带账号' }, (v) => set('pppoe_user', v))),
        fl('PPPoE 密码', pwIn(f.pppoe_pass, st.wPw, '宽带密码（不回显）', false, (v) => set('pppoe_pass', v), () => (st.wPw = !st.wPw)))
      ) : null,
      dv('spread', h('strong', null, '签约带宽'), h('span', { style: 'font-size:12.5px;color:var(--blue);font-weight:560' }, '填写真实签约带宽，防止流控把千兆限成百兆')),
      dv('scenario-pills', ...BW.map(([d, u, l]) => {
        const b = pill(l, +f.down_mbps === d && +f.up_mbps === u, () => { f.down_mbps = d; f.up_mbps = u; st.dirty = true; dn.value = String(d); up.value = String(u); sync(); }, { bwDown: d, bwUp: u });
        pills.push([b, d, u]);
        return b;
      })),
      dv('form-grid', fl('下行 (Mbps)', dn), fl('上行 (Mbps)', up))
    ));
  }

  function step2() {
    const c = st.audit?.current || {}, f = st.f, dis = !f.wifi_optimize, hint = sub('');
    const sh = () => { const n = f.wifi_password.length; hint.textContent = !n ? '留空不变' : n < 8 ? `至少 8 位（当前 ${n} 位）` : `已填 ${n} 位`; hint.style.color = !n ? 'var(--muted)' : n < 8 ? 'var(--red)' : 'var(--green)'; };
    sh();

    return card(2, dv('stack',
      swRow('开启 5GHz 160MHz 满血频宽 + 国家码 CN 满发射功率', `5G:${c.wifi_5g_htmode || NA} · ${c.wifi_country || NA}`, chk('wifi_optimize', true)),
      swRow('开启 Wi-Fi 7 MLO 双频聚合', c.wifi_mlo_supported === false ? (c.wifi_mlo_reason || '当前配置暂不支持 MLO（请先关闭 802.11r 快速漫游）') : '2.4GHz + 5GHz 双链路聚合', chk('wifi_mlo', false, dis || c.wifi_mlo_supported === false), dis || c.wifi_mlo_supported === false),
      h('div', { class: 'stack', style: `${BOX};gap:10px` },
        dv('spread', h('strong', null, '修改主 Wi-Fi（可选）'), B('info', '留空保持现状，不让家中设备重新连网')),
        dv('form-grid',
          fl('新 Wi-Fi 名称', inEl({ type: 'text', maxlength: 32, disabled: dis, value: f.wifi_ssid, placeholder: c.wifi_ssid ? `当前：${c.wifi_ssid}` : '留空不变' }, (v) => set('wifi_ssid', v))),
          fl('新 Wi-Fi 密码（>=8 位）', pwIn(f.wifi_password, st.fPw, '留空不变', dis, (v) => { set('wifi_password', v); sh(); }, () => (st.fPw = !st.fPw)), hint)
        )
      )
    ));
  }

  function step3() {
    const c = st.audit?.current || {}, f = st.f;
    const dnsCur = Array.isArray(c.dns_servers) && c.dns_servers.length ? c.dns_servers.join(', ') : '默认';
    return card(3, dv('stack',
      dv('grid-3', ...MODES.map(([id, t, tag, tone, desc]) => {
        const on = f.profile === id;
        return pick(on, { dataset: { profile: id } }, () => set('profile', id, true),
          dv('spread', B(on ? 'info' : tone, tag), on ? B('info', '已选') : null),
          h('strong', { style: `font-size:15px;${on ? 'color:var(--blue)' : ''}` }, t),
          sub(desc)
        );
      })),
      swRow('NPU 硬件 NAT 卸载 + 双核数据包引导 (packet_steering=1)', '必选：防单核跑满卡 500M', chk('hw_offload_optimize')),
      dv('spread', h('strong', null, 'DNS 加速'), h('div', { class: 'mono section-sub', style: 'overflow-wrap:anywhere;min-width:0' }, `${dnsCur} · 缓存 ${c.dns_cachesize ?? '--'}`)),
      dv('scenario-pills', ...DNS.map(([id, l]) => pill(l, f.dns_preset === id, () => { f.dns_preset = id; f.dns_optimize = id !== 'keep'; st.dirty = true; paint(); }, { dnsPreset: id })))
    ));
  }

  function receipt() {
    const r = st.res;
    if (!r) return null;
    const pre = r.before_score ?? st.pre, aft = r.after_score ?? st.audit?.score ?? null, diff = okN(pre) && okN(aft) ? +aft - +pre : null;
    const ok = r.ok !== false && +(r.failed_count ?? 0) === 0, tg = Array.isArray(st.radar?.targets) ? st.radar.targets : [];

    return C('优化回执与验收', h('div', { class: 'stack', style: 'min-width:0;max-width:100%' },
      dv(`spread alert ${ok ? 'alert-ok' : 'alert-warn'}`,
        h('div', { style: 'min-width:0' }, dv('row', B(ok ? 'ok' : 'warn', ok ? '优化完成' : '部分未生效'), h('strong', null, pName(r.profile || st.f.profile))),
          dv('alert-body', `生效 ${+(r.applied_count ?? 0)} · 跳过 ${+(r.skipped_count ?? 0)} · 失败 ${+(r.failed_count ?? 0)}${r.note ? ` · ${r.note}` : ''}`)),
        dv('row', h('span', { class: 'mono' }, `${pre ?? '--'} →`), h('strong', { class: 'mono', style: `font-size:20px;color:${scInfo(aft)[0]}` }, `${aft ?? '--'} 分`), diff > 0 ? B('ok', `+${diff}`) : null)
      ),
      T([
        { label: '优化项', render: (x) => h('strong', null, x.title || x.id || '--') },
        { label: '结果', render: (x) => bdg(x.status) },
        { key: 'detail', label: '详情' },
      ], Array.isArray(r.steps) ? r.steps : [], '无明细'),
      dv('spread', h('strong', null, '延迟雷达'), bt('btn btn-sm', st.rdrLoad ? '探测中…' : '刷新', fetchRadar, { disabled: st.rdrLoad })),
      tg.length ? dv('radar-grid', ...tg.map((t) => {
        const ms = t?.ok ? numF(t.rtt_ms, 1) : null, n = ms == null ? 999 : +ms;
        const [tn, lb, col] = ms == null ? ['danger', '超时', '--red'] : n < 60 ? ['ok', n < 25 ? '极佳' : '良好', '--green'] : n < 120 ? ['warn', '偏高', '--amber'] : ['danger', '拥堵', '--red'];
        return dv('radar-node', dv('rn-top', h('span', null, t.label || '节点'), B(tn, lb)),
          h('div', { class: 'rn-ms mono', style: `color:var(${col})` }, ms ? `${ms} ms` : '无响应'),
          dv('rn-host mono', t.host || '--'));
      })) : dv('empty-box', st.rdrLoad ? '探测中…' : NA)
    ), dv('spread', h('span', null, '可立即测速验证'), dv('row', bt('btn', '重新体检', recheck), bt('btn btn-primary', '前往网络总览', goHome))));
  }

  function step4() {
    const chkList = Array.isArray(st.audit?.checks) ? st.audit.checks : [];
    return h('div', { class: 'stack', style: 'min-width:0;max-width:100%' },
      card(4, h('div', { class: 'stack', style: 'min-width:0;max-width:100%' },
        T([
          { label: '体检项', render: (r) => dv(null, h('strong', null, r.title || r.id || '--'), r.category ? sub(r.category) : null) },
          { label: '状态', render: (r) => bdg(r.status) },
          { label: '当前', mono: true, render: (r) => r.current ?? NA },
          { label: '推荐最优', mono: true, render: (r) => h('strong', { style: 'color:var(--blue)' }, r.recommended ?? '--') },
          { label: '网速影响', render: (r) => dv('row', h('span', null, r.impact || '--'), r.auto_fixable ? B('info', '可优化') : null) },
        ], chkList, st.loading ? '加载中…' : '暂无清单'),
        dv('spread', sub(ro() ? RO_MSG : '仅重载变更服务'),
          bt('btn btn-primary', st.busy ? '应用中…' : '🚀 立即应用最优配置', () => runApply(), { disabled: ro() || st.busy, style: CTA }))
      )),
      receipt()
    );
  }

  function paint() {
    clr(wrap);
    wrap.appendChild(hero());
    if (ro()) wrap.appendChild(A('warn', RO_MSG, '请切回实时模式后再应用优化。'));
    if (st.err) wrap.appendChild(A('danger', '体检失败', st.err));
    wrap.appendChild(stepper());
    wrap.appendChild(st.step === 1 ? step1() : st.step === 2 ? step2() : st.step === 3 ? step3() : step4());
    wrap.appendChild(dv('spread',
      bt('btn', '← 上一步', () => { st.step -= 1; paint(); }, { disabled: st.step <= 1 || st.busy }),
      sub(`步骤 ${st.step} / 4`),
      st.step < 4 ? bt('btn btn-primary', '下一步 →', () => { st.step += 1; paint(); }, { disabled: st.busy }) : bt('btn', '前往网络总览', goHome)
    ));
  }

  await fetchAudit(false);
  return wrap;
}

export const renderView = renderSetupWizardView;
