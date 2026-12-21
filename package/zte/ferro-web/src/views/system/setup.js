// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 ForgeUI Animated Full-Speed Setup Wizard

import {
  h, clearEl, ponInfo, renderRadarGrid, renderSwitchRow as swRow, renderForgeField,
  renderAlert as A, renderBadge as B, renderDataTable as T, renderStatTile as S,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';
import { renderForgeCheckSvg, renderUiIconSvg } from '../../lib/icons.js';

const BAD = /[\x00-\x1f\x7f"'`;$|]/;
const NA = '未采集';
const RO_MSG = '只读回放模式下禁止写入';
const API = '/api/system/setup/';
const API_R = '/api/overview/radar';

const STEPS = [
  [1, '接入与带宽', 'WAN / 签约速率', 'globe'],
  [2, 'Wi-Fi 7 与加速', '硬解 / IRQ / DNS', 'wifi'],
  [3, '体检清单与生效', '逐项核验 · 应用', 'shield'],
];

const BW = [
  [300, 30, '300M / 30M'],
  [500, 50, '500M / 50M'],
  [1000, 50, '1000M / 50M（主流千兆）'],
  [1000, 100, '1000M / 100M'],
  [2000, 100, '2000M / 100M（2.5G）'],
];

const MODES = [
  ['max_speed', '极速模式（推荐）', '测速首选', 'info', 'NPU 与 WOE 硬件卸载，双核中断隔离'],
  ['gaming', '电竞低延迟模式', '低抖动', 'ok', '自动调速抑制排队延迟，优先处理游戏流量'],
  ['balanced', '均衡省心模式', '全家共享', 'muted', '多设备影音、办公与下载平稳兼顾'],
];

const DNS = [
  ['cn_fast', '公共 DNS · 223.5.5.5 / 119.29.29.29'],
  ['isp', '运营商原生 DNS'],
  ['keep', '保持当前 DNS'],
];

const WANS = [
  ['keep', '保持当前上网设置（推荐）', '不断网、不改账号'],
  ['pppoe', '重新设置 PPPoE 拨号', '新装或更换宽带账号'],
  ['dhcp', '自动获取 DHCP', '上级路由 / 光猫拨号'],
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

const okN = (v) => v != null && v !== '' && Number.isFinite(+v);
const clp = (v, lo, hi, fb) => (okN(v) ? Math.max(lo, Math.min(hi, Math.round(+v))) : fb);
const numF = (v, d = 1) => (okN(v) ? (+v).toFixed(d) : null);
const dv = (c, ...k) => h('div', c ? { class: c } : null, ...k);
const sub = t => dv('section-sub', t);
const bt = (c, t, fn, x) => h('button', { type: 'button', class: c, onClick: fn, ...x }, t);
const bdg = (k) => { const m = STM[k]; return B(m ? m[0] : 'muted', m ? m[1] : NA); };
const pName = (id) => (MODES.find((m) => m[0] === id)?.[1] || MODES[0][1]).replace('（推荐）', '');
const optical = c => {
  const info = ponInfo({ mode: c.pon_mode, state: c.pon_o_state, service_ready: c.service_ready || c.pon_service_ready, auth_status: c.pon_auth_status || c.auth_status });
  return { label: info.hasMode ? info.label : '', online: c.pon_online ?? info.online };
};
const isEthWan = c => c.pon_disabled === true || (c.pon_disabled == null &&
  (c.pon_enabled === false || c.wan_mode === 'eth_wan' || c.pure_router === true || c.pon_o_state === 'DISABLED'));
const wanLabel = c => `纯路由 WAN (${c.wan_device || 'lan1'})`;
const encoder = new TextEncoder();
const bytes = v => encoder.encode(v).length;
const validName = v => !BAD.test(v) && bytes(v.trim()) <= 32;
const validKey = v => !v || (!BAD.test(v) && bytes(v) >= 8 && bytes(v) <= 63);
const markDone = () => {
  try { localStorage.setItem('ferro_setup_done', '1'); } catch (_) {}
  try { window.dispatchEvent(new CustomEvent('ferro:setup-done')); } catch (_) {}
};

const scInfo = (s) => (!okN(s) ? ['var(--muted)', NA] : +s >= 95 ? ['var(--green-dot)', '满速最优'] : +s >= 70 ? ['var(--blue)', '可再提速'] : +s >= 50 ? ['var(--amber-dot)', '存在瓶颈'] : ['var(--red-dot)', '明显限速']);

function ringSvg(score) {
  const v = clp(score, 0, 100, null), [color, label] = scInfo(v);
  const circle = { cx: 50, cy: 50, r: 43, fill: 'none', 'stroke-width': 7 };
  return svgEl('svg', { class: 'score-ring', viewBox: '0 0 100 100', role: 'img', 'aria-label': v == null ? NA : `满速评分 ${v} / 100` },
    svgEl('circle', { ...circle, stroke: 'var(--border)' }),
    v ? svgEl('circle', { ...circle, class: 'score-arc', stroke: color, pathLength: 100,
      'stroke-linecap': 'round', 'stroke-dasharray': 100, 'stroke-dashoffset': 100 - v, transform: 'rotate(-90 50 50)' }) : null,
    svgEl('text', { x: 50, y: 52, fill: 'var(--ink)' }, v ?? '--'),
    svgEl('text', { x: 50, y: 69, fill: 'var(--muted)' }, label));
}

function heroBadges(c = {}) {
  const rx = numF(c.pon_rx_dbm), pon = optical(c);
  const status = (key, value, yes, no, tone = 'warn') => value == null
    ? B('muted', `${key} · ${NA}`) : value ? B('ok', yes) : B(tone, no);
  const cpu = [c.cpu_governor, c.cpu_cur_mhz ? `${c.cpu_cur_mhz} MHz` : ''].filter(Boolean).join(' · ');
  return [
    isEthWan(c) ? B(c.wan_ipv4 ? 'ok' : 'muted', wanLabel(c))
      : c.pon_o_state ? B(pon.online ? 'ok' : 'warn',
        `${pon.label || '光口'} ${c.pon_o_state}${rx ? ` · ${rx} dBm` : ''}`) : B('muted', `光口 · ${NA}`),
    status('NPU', c.npu_ready, 'NPU 就绪', 'NPU 未就绪', 'danger'),
    status('WOE', c.woe_active, 'WOE 活跃', 'WOE 未活跃'),
    c.wifi_mlo_supported === false ? B('muted', 'MLO 暂不可用')
      : c.wifi_mlo_active ? B('ok', 'MLO 已激活')
      : c.wifi_mlo ? B('info', c.wifi_mlo_active === false ? 'MLO 待激活' : 'MLO 已配置')
      : c.wifi_mlo === false ? B('warn', 'MLO 未开') : B('muted', `MLO · ${NA}`),
    h('span', { class: 'badge badge-info' }, renderUiIconSvg('cpu'), cpu || `CPU · ${NA}`),
    c.ipsec_gw_dns_active === true ? B('ok', 'IPsec 分流 DNS 保护中') : null,
  ];
}

export async function renderSetupWizardView(ctx) {
  const { api, store } = ctx || {};
  const bar = dv('forge-bar');
  const hero = dv('spread wizard-hero');
  const steps = h('div', { class: 'wizard-stepper', role: 'tablist', 'aria-label': '配置向导步骤' });
  const card = dv('forge-card', dv('forge-progress', bar), hero, steps);
  let panels = [];
  const wrap = dv('stack', dv('forge-bezel', card));
  const ro = () => Boolean(api?.isReplayMode?.() || store?.getState?.()?.viewMode === 'replay');
  const toast = (m, t = 'info') => store?.toast?.(m, t);
  const st = {
    step: 1, loading: false, busy: false, rdrLoad: false, done: false, err: '', shake: false,
    audit: null, radar: null, res: null, pre: null, dirty: false, wPw: false, fPw: false, f: { ...DEF },
  };
  // Preserve the focused step and progress rail while replacing only the open panel.
  const tabs = STEPS.map(([id, title, hint, icon]) => {
    const tick = renderForgeCheckSvg();
    const tab = h('button', {
      type: 'button', role: 'tab', dataset: { step: id },
      onClick: () => { st.step = id; paint(); },
    }, h('span', { class: 'step-orb' }, renderUiIconSvg(icon, 18)),
    dv(null, h('strong', null, `${id}. ${title}`), sub(hint)), tick);
    steps.appendChild(tab);
    return { id, tab, tick };
  });

  const set = (k, v, rd) => { st.f[k] = v; st.dirty = true; if (rd) paint(); };
  const field = (key, label, icon, isValid, attrs = {}, pw) => {
    const id = `setup-${key}`;
    const control = renderForgeField({
      id, icon, isValid, value: st.f[key], disabled: ro(), onVal: v => set(key, v), ...attrs,
      ...(pw && { type: 'password', autocomplete: 'new-password', visible: st[pw], onToggle: v => { st[pw] = v; } }),
    });
    return { ...control, el: dv('field', h('label', { for: id }, label), control.shell) };
  };
  const chk = (k, rd, dis) => { const e = h('input', { type: 'checkbox', checked: st.f[k], disabled: dis, 'data-mutates-hw': 'true', onChange: () => set(k, e.checked, rd) }); return e; };

  function triggerShake() {
    st.shake = true;
    paint();
    setTimeout(() => { st.shake = false; card.className = 'forge-card'; }, 380);
  }

  async function fetchAudit(say) {
    st.loading = true; st.err = ''; paint(true);
    try {
      const d = await api.get(`${API}audit`);
      if (!d || typeof d !== 'object') throw new Error('未收到体检数据');
      st.audit = d;
      if (st.audit.setup_completed === true) { st.done = true; markDone(); }
      if (!st.dirty) {
        const c = st.audit.current || {};
        if (c.wan_username) st.f.pppoe_user = String(c.wan_username);
        st.f.down_mbps = +c.down_mbps >= 300 ? Math.round(+c.down_mbps) : 1000;
        st.f.up_mbps = +c.up_mbps >= 20 ? Math.round(+c.up_mbps) : 50;
      }
      if (st.audit?.current?.wifi_mlo_supported === false) st.f.wifi_mlo = false;
      if (say) toast('体检完成', 'ok');
    } catch (e) {
      st.err = String(e?.message || e || '接口不可用');
      if (say) toast(`体检失败：${st.err}`, 'danger');
    } finally {
      st.loading = false; paint(true);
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
      if (!u) return [1, '请填写 PPPoE 宽带账号'];
      if (BAD.test(u) || BAD.test(f.pppoe_pass)) return [1, '宽带账号或密码含非法字符'];
    }
    if (f.wifi_optimize) {
      if (!validName(f.wifi_ssid)) return [2, 'Wi-Fi 名称须在 32 字节内且无非法字符'];
      if (!validKey(f.wifi_password)) return [2, 'Wi-Fi 密码须为 8–63 字节且无非法字符'];
    }
    return null;
  }

  async function runApply(ovr) {
    if (ro()) return toast(RO_MSG, 'warn');
    const f = ovr || st.f, bad = checkForm(f);
    if (bad) { st.step = bad[0]; toast(bad[1], 'warn'); triggerShake(); return; }
    const b = {
      ...f, down_mbps: clp(f.down_mbps, 10, 10000, 1000), up_mbps: clp(f.up_mbps, 5, 5000, 50),
      wifi_mlo: f.wifi_optimize && f.wifi_mlo && st.audit?.current?.wifi_mlo_supported !== false,
      pppoe_user: f.wan_action === 'pppoe' ? f.pppoe_user.trim() : '',
      pppoe_pass: f.wan_action === 'pppoe' ? f.pppoe_pass : '',
      wifi_ssid: f.wifi_optimize ? f.wifi_ssid.trim() : '',
      wifi_password: f.wifi_optimize ? f.wifi_password : '',
    };
    for (const k of ['pppoe_user', 'pppoe_pass', 'wifi_ssid', 'wifi_password']) if (!b[k]) delete b[k];

    st.step = 3; st.busy = true; st.res = null; st.pre = st.audit?.score ?? null; paint(true);
    try {
      const res = await api.post(`${API}optimize`, b, { timeoutMs: 25000 });
      if (typeof res?.ok !== 'boolean') throw new Error('未收到有效回执');
      st.res = res;
      st.f.pppoe_pass = ''; st.f.wifi_password = ''; st.wPw = false; st.fPw = false;
      const aN = +(st.res.applied_count ?? 0), fN = +(st.res.failed_count ?? 0), w = st.res.ok === false || fN > 0;
      if (res.applied_live !== false && (!w || res.setup_completed)) { st.done = true; markDone(); }
      if (res.applied_live === false) toast('仅预演，未写入设备');
      else toast(w ? `生效 ${aN}，失败 ${fN}` : `已应用配置（${aN} 项）`, w ? 'warn' : 'ok');
      const [a, r] = await Promise.allSettled([api.get(`${API}audit`), api.get(API_R)]);
      if (a.status === 'fulfilled' && a.value) st.audit = a.value;
      if (r.status === 'fulfilled' && r.value) st.radar = r.value;
      Promise.resolve(store?.refreshOverview?.()).catch(() => {});
    } catch (e) {
      toast(`应用失败：${e?.message || e}`, 'danger');
    } finally {
      st.busy = false; paint(true);
    }
  }

  function oneClick() {
    if (ro()) return toast(RO_MSG, 'warn');
    const mloDis = st.audit?.current?.wifi_mlo_supported === false;
    const pre = { ...DEF, wifi_mlo: !mloDis, down_mbps: clp(st.f.down_mbps, 10, 10000, 1000), up_mbps: clp(st.f.up_mbps, 5, 5000, 50) };
    const go = () => { store?.closeModal?.(); st.f = { ...st.f, ...pre }; st.dirty = true; runApply(pre); };
    if (typeof store?.openModal !== 'function') return go();
    store.openModal('一键满速自动调优',
      A('info', '保留上网账号、无线密码与 IPsec 分流 DNS', `按 ${pre.down_mbps}M/${pre.up_mbps}M 优化硬件卸载、双核 IRQ 隔离和 160 MHz${mloDis ? '' : ' / MLO'}，保留已有 CN、HK、US 地区设置。DNS 缓存设为 2000 条。`),
      dv('row', bt('btn', '取消', () => store.closeModal()), bt('btn btn-primary', [renderUiIconSvg('bolt'), '确认立即优化'], go, { disabled: ro(), 'data-mutates-hw': 'true' }))
    );
  }

  async function dismissTopbar() {
    if (ro()) return toast(RO_MSG, 'warn');
    st.busy = true; paint(true);
    try {
      const r = await api.post(`${API}optimize`, { action: 'dismiss' });
      if (r?.ok === true) { st.done = true; if (st.audit) st.audit.setup_completed = true; markDone(); toast('已隐藏顶栏提示', 'ok'); }
    } catch (e) { toast(`${e?.message || e}`, 'danger'); }
    st.busy = false; paint(true);
  }

  function ctaBtn(label, busyLabel, onClick) {
    const dis = ro() || st.busy || st.loading;
    return h('button', { type: 'button', class: 'btn btn-primary', disabled: dis, 'data-mutates-hw': 'true', onClick },
      st.busy ? h('span', { class: 'forge-spin', 'aria-hidden': 'true' }) : renderUiIconSvg('bolt', 16),
      st.busy ? busyLabel : label
    );
  }

  function step1() {
    const c = st.audit?.current || {}, f = st.f, rx = numF(c.pon_rx_dbm, 2), locked = ro();
    const eth = isEthWan(c), pon = optical(c), low = Boolean(c.sqm_enabled && +c.down_mbps > 0 && +c.down_mbps < 300);
    const pills = [], sync = () => pills.forEach(([b, d, u]) => { b.className = `scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`; });
    const rate = (key, label, icon, min, max) => field(key, label, icon,
      v => +v >= min && +v <= max, {
        type: 'number', min, max, class: 'mono',
        onVal: v => { if (+v > 0) set(key, Math.round(+v)); sync(); },
      });
    const dn = rate('down_mbps', '下行带宽 (Mbps)', 'down', 10, 10000);
    const up = rate('up_mbps', '上行带宽 (Mbps)', 'up', 5, 5000);

    return dv('stack forge-stagger',
      dv('grid-3 forge-stagger forge-d1',
        eth
          ? S('接入模式', wanLabel(c), c.wan_ipv4 ? '已获取地址' : '暂未获取地址', c.wan_ipv4 ? 'ok' : 'neutral')
          : S('PON 注册态', c.pon_o_state || NA, [pon.label, rx ? `${rx} dBm` : ''].filter(Boolean).join(' · ') || NA, c.pon_o_state ? (pon.online ? 'ok' : 'warn') : 'neutral'),
        S('WAN IPv4', c.wan_ipv4 || NA, c.wan_proto ? String(c.wan_proto).toUpperCase() : NA, c.wan_ipv4 ? 'info' : 'neutral'),
        S('流控带宽', c.down_mbps != null || c.up_mbps != null ? `${c.down_mbps ?? '--'}M/${c.up_mbps ?? '--'}M` : NA, low ? '偏低易限速' : c.sqm_enabled == null ? NA : c.sqm_enabled ? '已开' : '未开', low ? 'danger' : c.sqm_enabled ? 'ok' : 'neutral')
      ),
      dv('grid-3 forge-stagger forge-d2', ...WANS.map(([id, t, s]) => h('button', { type: 'button', class: `forge-opt${f.wan_action === id ? ' is-on' : ''}`, dataset: { wanAction: id }, disabled: locked, onClick: () => set('wan_action', id, true) }, h('strong', null, t), sub(s)))),
      f.wan_action === 'pppoe' ? dv('forge-fold', dv('form-grid',
        field('pppoe_user', 'PPPoE 账号', 'user', v => v.trim() && !BAD.test(v), { placeholder: '宽带账号', autocomplete: 'username' }).el,
        field('pppoe_pass', 'PPPoE 密码', 'lock', v => v && !BAD.test(v), { placeholder: '宽带密码（不回显）' }, 'wPw').el
      )) : null,
      dv('stack forge-stagger forge-d3',
        dv('spread', h('strong', null, '签约带宽'), sub('填写真实签约速率，避免流控限速')),
        dv('scenario-pills', ...BW.map(([d, u, l]) => {
          const b = bt(`scenario-pill${+f.down_mbps === d && +f.up_mbps === u ? ' active' : ''}`, l, () => {
            f.down_mbps = d; f.up_mbps = u; st.dirty = true;
            dn.input.value = String(d); up.input.value = String(u); dn.sync(); up.sync(); sync();
          }, { dataset: { bwDown: d, bwUp: u }, disabled: locked });
          pills.push([b, d, u]);
          return b;
        })),
        dv('form-grid', dn.el, up.el)
      )
    );
  }

  function step2() {
    const c = st.audit?.current || {}, f = st.f, locked = ro(), wDis = locked || !f.wifi_optimize;
    const mloDis = wDis || c.wifi_mlo_supported === false;
    const dnsCur = Array.isArray(c.dns_servers) && c.dns_servers.length ? c.dns_servers.join(', ') : '默认';
    const splitDns = c.ipsec_gw_dns_active === true;
    const irq = c.packet_steering == null ? NA : c.packet_steering === 0
      ? '软件 RPS 已关闭（packet_steering=0）' : '软件 RPS 已开启，建议关闭';
    const max = c.cpu_max_mhz ? `${c.cpu_max_mhz} MHz` : NA;

    return dv('stack forge-stagger',
      dv('stack forge-stagger forge-d1',
        swRow('5 GHz · 160 MHz 频宽', `当前 ${c.wifi_5g_htmode || NA} · 地区 ${c.wifi_country || NA}（保留 CN / HK / US 设置）`, chk('wifi_optimize', true, locked)),
        swRow('Wi-Fi 7 MLO 双频聚合', c.wifi_mlo_supported === false ? (c.wifi_mlo_reason || '请先关闭 802.11r 快速漫游再开启 MLO') : '2.4GHz + 5GHz 双链路聚合', chk('wifi_mlo', false, mloDis)),
        f.wifi_optimize ? dv('forge-fold',
          dv('spread', h('strong', null, '修改主 Wi-Fi（可选）'), B('info', '留空保持原名称与密码')),
          dv('form-grid',
            field('wifi_ssid', '新 Wi-Fi 名称', 'wifi', validName, { maxlength: 32, placeholder: c.wifi_ssid || '留空不变' }).el,
            field('wifi_password', '新 Wi-Fi 密码', 'lock', validKey, { placeholder: '8–63 字节，留空不变' }, 'fPw').el)
        ) : null
      ),
      dv('stack forge-stagger forge-d2',
        dv('grid-3', ...MODES.map(([id, t, tag, tone, desc]) => {
          const on = f.profile === id;
          return h('button', { type: 'button', class: `forge-opt${on ? ' is-on' : ''}`, disabled: locked, dataset: { profile: id }, onClick: () => set('profile', id, true) },
            dv('spread', B(on ? 'info' : tone, tag), on ? B('info', '已选') : null),
            h('strong', null, t),
            sub(desc)
          );
        })),
        swRow('NPU 硬件卸载与双核 IRQ 隔离', `${irq} · CPU 上限 ${max}。优化后 CPU0 处理有线、PON 和 WOE，CPU1 处理 Wi-Fi 7。`, chk('hw_offload_optimize', false, locked))
      ),
      dv('stack forge-stagger forge-d3',
        dv('spread', h('strong', null, 'DNS 加速与省内存缓存'), h('span', { class: 'mono section-sub' }, `${dnsCur} · 缓存 ${c.dns_cachesize ?? '--'}`)),
        splitDns ? A('ok', 'IPsec 分流 DNS 保护中', f.dns_optimize ? '保留现有分流上游，仅调整缓存至 2000 条并开启重绑定保护。' : '保持当前上游与缓存不变。') : null,
        dv('scenario-pills', ...DNS.map(([id, l]) => bt(`scenario-pill${f.dns_preset === id ? ' active' : ''}`, l, () => { f.dns_preset = id; f.dns_optimize = id !== 'keep'; st.dirty = true; paint(); }, { dataset: { dnsPreset: id }, disabled: locked })))
      )
    );
  }

  function receipt() {
    const r = st.res;
    if (!r) return null;
    const pre = r.before_score ?? st.pre, aft = r.after_score ?? st.audit?.score ?? null, diff = okN(pre) && okN(aft) ? +aft - +pre : null;
    const preview = r.applied_live === false, ok = r.ok && !r.failed_count;
    const tg = Array.isArray(st.radar?.targets) ? st.radar.targets : [];

    return dv('forge-fold forge-stagger',
      dv(`spread alert alert-${preview ? 'info' : ok ? 'ok' : 'warn'}`,
        dv(null, dv('row', preview ? B('info', '配置预演') : B(ok ? 'ok' : 'warn', ok ? '优化完成' : '部分未生效'), h('strong', null, pName(r.profile || st.f.profile))),
          dv('alert-body', `${preview ? '预演' : '生效'} ${+(r.applied_count ?? 0)} · 跳过 ${+(r.skipped_count ?? 0)} · 失败 ${+(r.failed_count ?? 0)}${r.note ? ` · ${r.note}` : ''}`)),
        dv('row', h('span', { class: 'mono' }, `${pre ?? '--'} →`), h('strong', { class: 'mono receipt-score', style: { color: scInfo(aft)[0] } }, `${aft ?? '--'} 分`), diff > 0 ? B('ok', `+${diff}`) : null)
      ),
      T([
        { label: '优化项', render: (x) => h('strong', null, x.title || x.id || '--') },
        { label: '结果', render: (x) => preview && x.status === 'applied' ? B('info', '预演') : bdg(x.status) },
        { key: 'detail', label: '详情' },
      ], Array.isArray(r.steps) ? r.steps : [], '无明细'),
      dv('spread', h('strong', null, '延迟雷达'), bt('btn btn-sm', st.rdrLoad ? '探测中…' : '刷新', fetchRadar, { disabled: st.rdrLoad })),
      tg.length ? renderRadarGrid(tg) : dv('empty-box', st.rdrLoad ? '探测中…' : NA)
    );
  }

  function step3() {
    const chkList = Array.isArray(st.audit?.checks) ? st.audit.checks : [];
    const cards = chkList.length
      ? dv('forge-audit forge-stagger forge-d1', ...chkList.map((r) => {
          const isOpt = r.status === 'optimal', isCrit = r.status === 'critical', isWarn = r.status === 'warn';
          return dv(`forge-chk-card${isCrit ? ' is-crit' : isWarn ? ' is-warn' : ''}`,
            renderForgeCheckSvg(isOpt),
            dv('stack',
              dv('spread', h('strong', null, r.title || r.id || '--'), dv('row', bdg(r.status), !isOpt && r.auto_fixable ? B('info', '可优化') : null)),
              h('div', { class: 'mono section-sub' }, `当前：${r.current ?? NA} → 推荐：${r.recommended ?? '--'}`),
              r.impact ? sub(r.impact) : null
            )
          );
        }))
      : dv('empty-box', st.loading ? '正在体检…' : '暂无体检项');

    return dv('stack forge-stagger',
      cards,
      dv('spread forge-stagger forge-d2',
        sub(ro() ? RO_MSG : '仅重载变更项，不断开已有配置与分流规则'),
        ctaBtn('立即应用最优配置', '正在应用…', () => runApply())
      ),
      receipt()
    );
  }

  function paintHero() {
    clearEl(hero);
    const a = st.audit, sc = a?.score ?? null, iss = okN(a?.issue_count) ? +a.issue_count : null;
    const ttl = st.err ? '体检未完成' : !a ? '正在体检…' : iss > 0 ? `发现 ${iss} 项可优化设置` : !okN(sc) ? '待体检' : sc >= 95 ? '满速配置已达标' : '网络体检结果';
    const done = st.done || a?.setup_completed === true, dis = ro() || st.busy || st.loading;
    hero.appendChild(dv('wizard-hero', ringSvg(sc),
      dv('stack',
        h('h2', { class: 'section-title' }, ttl),
        sub(st.err || (a ? `达标 ${a.optimal_count ?? '--'} 项 · 待优化 ${iss ?? '--'} 项` : '正在采集实时硬件与网络状态…')),
        dv('row', ...heroBadges(a?.current))
      )
    ));
    hero.appendChild(dv('row',
      ctaBtn('一键满速优化', '优化中…', oneClick),
      bt('btn', st.loading ? '体检中…' : '重新体检', () => fetchAudit(true), { disabled: st.loading || st.busy }),
      !done ? bt('btn btn-ghost btn-sm', '不再顶栏提示', dismissTopbar, { disabled: dis, 'data-mutates-hw': 'true' }) : null
    ));
  }

  function paint(refreshHero = false) {
    if (refreshHero) paintHero();
    const applied = st.res?.ok && !st.res.failed_count && st.res.applied_live !== false;
    const invalid = checkForm(st.f)?.[0];
    bar.style.width = `${applied ? 100 : Math.round(st.step / 3 * 100)}%`;
    card.className = `forge-card${st.shake ? ' is-shake' : ''}`;
    for (const { id, tab, tick } of tabs) {
      const active = id === st.step;
      tab.className = `forge-step-btn${active ? ' is-on' : ''}`;
      tab.setAttribute('aria-selected', String(active));
      tab.disabled = st.busy;
      tick.setAttribute('class', `forge-check${applied || (st.step > id && invalid !== id) ? ' is-valid' : ''}`);
    }
    for (const el of panels) if (el) card.removeChild(el);
    panels = [
      ro() ? A('warn', RO_MSG, '请切回实时模式后再应用优化。') : null,
      st.err ? A('danger', '体检失败', st.err) : null,
      st.step === 1 ? step1() : st.step === 2 ? step2() : step3(),
      dv('spread',
        bt('btn', '← 上一步', () => { st.step -= 1; paint(); }, { disabled: st.step <= 1 || st.busy }),
        sub(`步骤 ${st.step} / 3`),
        st.step < 3 ? bt('btn btn-primary', '下一步 →', () => { st.step += 1; paint(); }, { disabled: st.busy }) : bt('btn', '前往网络总览', () => store.navigate('overview'))
      )
    ];
    for (const el of panels) if (el) card.appendChild(el);
  }

  await fetchAudit(false);
  return wrap;
}

export const renderView = renderSetupWizardView;
