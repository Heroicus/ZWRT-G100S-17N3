// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Global Proxy Workbench, Captive Portal, PPPoE Server & Shared Security Helpers

import {
  h, copyText, clearEl, renderButton as mkBtn, renderModalActions as mkFoot,
  renderSwitchRow, renderSelect, renderPasswordToggle, fmtTimestamp as fmtTs,
  fmtBytes, fmtDuration, renderAlert, renderBadge, renderCard, renderDataTable,
  renderStatTile, renderTabs,
} from '../../lib/ui-kit.js';
import { openMihomoUpload } from '../../lib/mihomo-upload.js';

export const LONG_OPTS = { timeoutMs: 60000 };
export const INSTALL_OPTS = { timeoutMs: 180000 };
export const SEC_API = '/api/security/';
export const ACT_BTN_STYLE = { minHeight: '30px', padding: '0 12px' };

const P_HTTP = ['http', '://'].join('');
const P_HTTPS = ['https', '://'].join('');
const UNSAFE_RE = /[\x00-\x1f\x7f'"`$;|&]/;

export const isReplay = (ctx) => Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
export const errMsg = (e) => String(e?.message || e || '未知错误');
export const muted = (t, mono) => h('div', { class: mono ? 'mono t-caption t-muted' : 't-caption t-muted' }, t);
export const fmtNum = (n) => (Number.isFinite(Number(n || 0)) ? Number(n || 0).toLocaleString('en-US') : '0');
export const statusDot = (t = 'muted') => h('span', { class: `status-dot${t && t !== 'muted' && t !== 'neutral' ? ` is-${t}` : ''}` });
export const stk = (...c) => h('div', { class: 'stack' }, ...c);
export const fgrid = (...c) => h('div', { class: 'form-grid' }, ...c);
export const rowBox = (g, ...c) => h('div', { class: 'row', style: g ? { gap: `${g}px` } : null }, ...c);
export const spread = (...c) => h('div', { class: 'spread' }, ...c);
export const warn = (ctx, m, el) => { ctx.store.toast(m, 'warn'); el?.focus?.(); return false; };
export const intRange = (v, lo, hi) => { const n = Number(v); return Number.isInteger(n) && n >= lo && n <= hi; };
export const sBtn = (l, cls, fn, dis, extra = null) => mkBtn(l, cls, fn, { ...(dis ? { disabled: true } : null), ...extra });
export const subBtn = (l, dis) => h('button', { type: 'submit', class: 'btn btn-primary', disabled: Boolean(dis) }, l);
export const extA = (href, text, cls = 'btn btn-sm') => h('a', { href, target: '_blank', rel: 'noopener noreferrer', class: cls }, text);
export const headB = (title, tone, text, dot = false) => h('span', { class: 'row', style: { gap: '8px' } },
  h('h3', null, title),
  text != null ? renderBadge(tone, text, Boolean(dot)) : null);
export const detailsBox = (sum, body) => h('div', { class: 'soft-panel stack' }, typeof sum === 'string' ? h('strong', { class: 'sub-head' }, sum) : sum, body);
export const symTabs = (items, activeId, onChange) => {
  const bar = renderTabs(items, activeId, onChange);
  bar.className = 'subtabs sym-subtabs';
  return bar;
};
export const tiles = (a) => h('div', { class: 'stat-grid' }, ...a.map(([l, v, s, t]) => renderStatTile(l, v, s, t)));
export const telGrid = (items, cols = 4) => h('div', { class: cols === 3 ? 'sec-tel-grid is-3' : 'sec-tel-grid' },
  ...items.map(([label, val, sub, tone]) => h('div', { class: `sec-tel-cell${tone && tone !== 'neutral' ? ` is-${tone}` : ''}` },
    h('div', { class: 'sec-tel-label' }, label),
    h('div', { class: 'sec-tel-val' }, val),
    sub ? h('div', { class: 'sec-tel-sub mono' }, sub) : null)));
export const mIn = (v, ph, dis, ex = {}) => mkInput({ class: 'input mono', value: v ?? '', placeholder: ph, disabled: dis, ...ex });
export const nIn = (v, min, max, ph, dis) => mIn(v != null && v !== '' ? String(v) : '', ph, dis, { type: 'number', min, max });

export const mkHead = (t, ...a) => {
  const act = a.filter(Boolean);
  return h('div', { class: 'spread', style: { width: '100%' } }, typeof t === 'string' ? h('h3', null, t) : t, act.length === 1 ? act[0] : act.length > 1 ? rowBox(8, ...act) : null);
};
export const mkField = (l, c, b, hint) => h('div', { class: 'field' }, b ? spread(h('label', null, l), b) : h('label', null, l), c, hint ? h('small', { class: 'hint' }, hint) : null);

export function mkInput(attrs = {}) {
  const v = attrs.value != null ? String(attrs.value) : '';
  const el = h('input', { ...attrs, value: v });
  el.value = v;
  return el;
}

export function mkSelect(opts, curVal, extra = {}) {
  const cur = String(curVal ?? '');
  const list = cur && !opts.some((o) => String(o.value) === cur) ? [{ value: cur, label: cur.toUpperCase() }, ...opts] : opts;
  return renderSelect(list.map((o) => [o.value, o.label]), curVal != null ? cur : (list[0]?.value ?? ''), extra);
}

export function mkSwitch(title, desc, checked, onChange, disabled = false) {
  const chk = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(checked), disabled: Boolean(disabled), onChange: onChange ? () => onChange(chk.checked) : null });
  chk.checked = Boolean(checked);
  return { row: renderSwitchRow(title, desc, chk), chk };
}

export function inlineToggle(checked, disabled, onToggle, aria) {
  const chk = h('input', {
    type: 'checkbox', class: 'apple-switch', checked: Boolean(checked), disabled: Boolean(disabled),
    ...(aria ? { 'aria-label': aria } : {}),
    onChange: async () => {
      const next = chk.checked;
      chk.disabled = true;
      try { await onToggle(next); } catch { chk.checked = !next; chk.disabled = Boolean(disabled); }
    },
  });
  chk.checked = Boolean(checked);
  return chk;
}

export function mkSecret({ label, placeholder, hasSaved, savedText = '已保存', clearText = '', disabled = false }) {
  const input = mkInput({ class: 'input mono', type: 'password', autocomplete: 'new-password', placeholder, disabled: Boolean(disabled) });
  const clearChk = h('input', { type: 'checkbox', disabled: Boolean(disabled), onChange: () => { if (clearChk.checked) input.value = ''; input.disabled = Boolean(disabled) || clearChk.checked; } });
  const wrap = h('div', { class: 'stack', style: { gap: '6px' } },
    mkField(label, h('div', { class: 'sec-input-row' }, input, renderPasswordToggle(input)), renderBadge(hasSaved ? 'ok' : 'muted', hasSaved ? savedText : '未配置')),
    hasSaved && clearText ? h('label', { class: 'row t-caption t-muted', style: { gap: '6px', cursor: disabled ? 'not-allowed' : 'pointer' } }, clearChk, h('span', null, clearText)) : null
  );
  return { wrap, input, clearChk };
}

export function confirmModal(ctx, { title, message, confirmLabel = '确认删除', tone = 'danger', onConfirm }) {
  const ok = mkBtn(confirmLabel, tone === 'danger' ? 'btn-danger' : 'btn-primary', async () => {
    ok.disabled = true;
    try { await onConfirm(); ctx.store.closeModal(); } catch (e) { ctx.store.toast(`操作失败：${errMsg(e)}`, 'danger'); ok.disabled = false; }
  });
  ctx.store.openModal(title, renderAlert(tone === 'danger' ? 'warn' : 'info', title, message), mkFoot(ctx, ok));
}

export const renderLoadError = (title, err, onRetry) => renderCard(mkHead(title, onRetry ? mkBtn('重试', 'btn-sm btn-primary', onRetry) : null), renderAlert('danger', '数据加载失败', `${errMsg(err)}（未展示缓存空列表）`));

export const validIpv4 = (ip) => { const ps = String(ip || '').trim().split('.'); return ps.length === 4 && ps.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255); };
export const validIpv4Cidr = (s) => { const t = String(s || '').trim(); const i = t.indexOf('/'); return i > 0 && validIpv4(t.slice(0, i)) && /^\d{1,2}$/.test(t.slice(i + 1)) && Number(t.slice(i + 1)) <= 32; };
export const validIpv4OrCidr = (s) => (String(s || '').includes('/') ? validIpv4Cidr(s) : validIpv4(s));
export const validCidrItem = (s) => {
  const t = String(s || '').trim();
  if (validIpv4Cidr(t)) return true;
  const i = t.indexOf('/');
  return i > 1 && t.includes(':') && /^[0-9a-fA-F:]+$/.test(t.slice(0, i)) && /^\d{1,3}$/.test(t.slice(i + 1)) && Number(t.slice(i + 1)) <= 128;
};
export const validCidrList = (s) => { const ps = String(s || '').trim().split(/[\s,]+/).filter(Boolean); return ps.length > 0 && ps.every(validCidrItem); };
export const validPortSpec = (s, multi = false) => {
  const ps = String(s || '').trim().split(multi ? /[\s,]+/ : /\0/).filter(Boolean);
  return ps.length > 0 && ps.every((pt) => { const m = /^(\d{1,5})(?:[:-](\d{1,5}))?$/.exec(pt); if (!m) return false; const a = +m[1]; const b = m[2] ? +m[2] : a; return a >= 1 && a <= 65535 && b >= a && b <= 65535; });
};
export const validSafeName = (s, max = 128) => { const v = String(s || '').trim(); return v.length > 0 && v.length <= max && !UNSAFE_RE.test(v); };
export const validHttpUrl = (u) => { const s = String(u || '').trim(); if (!s) return true; const l = s.toLowerCase(); return s.length <= 512 && !/[\s"'<>]/.test(s) && (l.startsWith(P_HTTP) || l.startsWith(P_HTTPS)); };
export const utf8ByteLen = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(String(s ?? '')).length : unescape(encodeURIComponent(String(s ?? ''))).length);
export const fmtRemain = (exp) => { const d = Number(exp || 0) - Math.floor(Date.now() / 1000); return !exp || !Number.isFinite(d) ? '--' : d <= 0 ? '即将过期' : `剩余 ${fmtDuration(d)}`; };

export function createRevMount(paintFn) {
  const host = stk();
  let rev = 0;
  const refresh = async () => {
    const my = ++rev;
    try {
      const node = await paintFn(refresh);
      if (my !== rev) return;
      clearEl(host);
      if (node) host.appendChild(node);
    } catch (e) {
      if (my !== rev) return;
      clearEl(host);
      host.appendChild(renderLoadError('加载失败', e, refresh));
    }
  };
  return { host, refresh };
}

export async function installPkg(ctx, pkg, btn, label, reload) {
  if (isReplay(ctx)) return;
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = '安装中…';
  try {
    const r = await ctx.api.post('/api/system/packages', { action: 'install', package: pkg, name: pkg }, INSTALL_OPTS);
    if (r?.ok === false || (r?.exit_code != null && Number(r.exit_code) !== 0)) throw new Error(r?.message || r?.error || r?.output || `退出码 ${r?.exit_code}`);
    ctx.store.toast(`${label} 已安装`, 'ok');
    await reload();
  } catch (e) { ctx.store.toast(`安装失败：${errMsg(e)}`, 'danger'); btn.disabled = isReplay(ctx); btn.textContent = orig; }
}

const mkBusy = () => {
  let n = 0;
  return {
    busy: () => n > 0,
    track: async (fn) => { n += 1; try { return await fn(); } finally { n = Math.max(0, n - 1); } },
  };
};

export function installBanner(ctx, title, desc, pkg, btnText, reload, dis, cls = 'btn-sm btn-primary', track = null) {
  const b = sBtn(btnText, cls, () => (track ? track(() => installPkg(ctx, pkg, b, pkg, reload)) : installPkg(ctx, pkg, b, pkg, reload)), dis);
  return h('div', { class: 'ota-box ota-box-hi spread' }, h('div', { class: 'stack', style: { gap: '2px' } }, h('strong', { class: 't-sub t-accent' }, title), muted(desc)), b);
}

export async function postAct(ctx, url, body, okMsg, reload, btn, opts = LONG_OPTS) {
  if (isReplay(ctx)) return null;
  if (btn) btn.disabled = true;
  try {
    const r = await ctx.api.post(url, body, opts);
    ctx.store.toast(r?.message || okMsg, 'ok');
    if (reload) await reload();
    return r;
  } catch (e) { ctx.store.toast(`操作失败：${errMsg(e)}`, 'danger'); if (btn) btn.disabled = isReplay(ctx); return null; }
}

export const cfmBtn = (ctx, lbl, title, message, url, body, okMsg, reload, dis, confirmLabel = '确认删除') =>
  sBtn(lbl, 'btn-sm btn-danger', () => confirmModal(ctx, {
    title, message, confirmLabel,
    onConfirm: async () => { const r = await ctx.api.post(url, body, LONG_OPTS); ctx.store.toast(r?.message || okMsg, 'ok'); await reload(); },
  }), dis, { style: ACT_BTN_STYLE });

export const rightOps = (...btns) => h('div', { class: 'row sec-row-end' }, ...btns.filter(Boolean));
export const editDel = (onEdit, delBtn, dis) => rightOps(sBtn('编辑', 'btn-sm', onEdit, dis, { style: ACT_BTN_STYLE }), delBtn);

const validMac = (m) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(String(m || '').trim().replace(/-/g, ':'));
function uiUrl(port, p = '/ui') {
  const n = Number(port || 0);
  if (!intRange(n, 1, 65535)) return '';
  const s = String(p || '/ui');
  return `${globalThis.location?.protocol === 'https:' ? P_HTTPS : P_HTTP}${globalThis.location?.hostname || '192.168.10.1'}:${n}${s.startsWith('/') ? s : `/${s}`}`;
}

// ============================================================================
// 1. Global Proxy Workbench (Option A: Hardware IPsec-GW + Option B: Proxy Cores)
// ============================================================================

function openIpsecGwModal(ctx, gw, reload) {
  const rp = isReplay(ctx);
  const rv4 = mIn(gw.remote_v4 || gw.server_v4 || gw.remote_host || '', '远端 IPv4 或域名', rp);
  const rv6 = mIn(gw.remote_v6 || gw.server_v6 || '', '远端 IPv6（选填）', rp);
  const lid = mIn(gw.local_id || '', '如 ferro-router', rp);
  const rid = mIn(gw.remote_id || '', '如 gateway.remote', rp);
  const lv4 = mIn(gw.local_v4 || gw.tunnel_v4 || '', '如 10.250.0.2/30', rp);
  const lv6 = mIn(gw.local_v6 || gw.tunnel_v6 || '', '选填', rp);
  const cnDns = mIn(gw.cn_dns || '', '223.5.5.5', rp);
  const osDns = mIn(gw.overseas_dns || '', '8.8.8.8', rp);
  const modeS = mkSelect([{ value: 'split', label: '国内直连 / 海外分流' }, { value: 'global', label: '全局隧道转发' }], gw.route_mode === 'global' ? 'global' : 'split', { disabled: rp });
  const psk = mkSecret({ label: '预共享密钥 (IKEv2 PSK)', placeholder: gw.has_psk ? '已配置（留空不变）' : '输入 PSK', hasSaved: Boolean(gw.has_psk), savedText: '已配置', clearText: '清空 PSK', disabled: rp });

  const saveB = sBtn('保存配置', 'btn-primary', async () => {
    const a4 = rv4.value.trim(); const a6 = rv6.value.trim(); const l4 = lv4.value.trim(); const l6 = lv6.value.trim();
    const li = lid.value.trim(); const ri = rid.value.trim(); const pv = psk.input.value.trim();
    if (!gw.custom_swanctl && !a4 && !a6) return warn(ctx, '请填写远端服务器 IPv4 或 IPv6', rv4);
    if (l4 && !validIpv4Cidr(l4)) return warn(ctx, '隧道 IPv4 须为有效 CIDR', lv4);
    if (l6 && !validCidrItem(l6)) return warn(ctx, '隧道 IPv6 须为有效 CIDR', lv6);
    if ([a4, a6, li, ri, pv].some((v) => /["\\\r\n]/.test(v))) return warn(ctx, '地址、ID 与 PSK 不可含引号/反斜杠/换行');
    if (cnDns.value.trim() && !validIpv4(cnDns.value.trim())) return warn(ctx, '国内 DNS 须为有效 IPv4', cnDns);
    const p = { action: 'save', remote_v4: a4, remote_v6: a6, local_id: li, remote_id: ri, local_v4: l4, local_v6: l6, auth_mode: 'psk', route_mode: modeS.value, cn_dns: cnDns.value.trim(), overseas_dns: osDns.value.trim() };
    if (psk.clearChk.checked) p.clear_psk = true; else if (pv) p.psk = pv;
    await postAct(ctx, `${SEC_API}ipsec-gw`, p, `节点配置已保存${gw.enabled ? '（修改服务器或密钥请重连生效）' : ''}`, async () => { ctx.store.closeModal(); await reload(); }, saveB);
  }, rp);

  ctx.store.openModal('IPsec 隧道节点配置', stk(
    gw.custom_swanctl ? renderAlert('info', '保留自定义连接配置', '仅更新通用分流参数，不覆盖自定义配置文件。') : null,
    fgrid(mkField('远端 IPv4 / 域名', rv4), mkField('远端 IPv6', rv6), mkField('本地标识', lid), mkField('远端标识', rid), mkField('隧道内网 IPv4 (CIDR)', lv4), mkField('隧道内网 IPv6 (CIDR)', lv6)),
    mkField('出站分流模式', modeS, null, 'IKEv2 认证 · 硬件 AES-GCM 加密卸载'),
    psk.wrap,
    fgrid(mkField('国内直连 DNS', cnDns, null, '默认 223.5.5.5'), mkField('隧道解析 DNS', osDns, null, '默认 8.8.8.8'))
  ), mkFoot(ctx, saveB));
}

function renderIpsecGwSection(ctx, gw, reload, activeProxy, track = null) {
  const rp = isReplay(ctx);
  const inst = Boolean(gw.installed);
  const en = Boolean(gw.enabled);
  const up = inst && en && Boolean(gw.tunnel_up);
  const hwPkts = Number(gw.hw_packets || 0);
  const hwErr = Number(gw.hw_errors || 0);
  const hwFbk = Number(gw.hw_fallbacks || 0);
  const hwActive = up && Boolean(gw.hw_enabled) && hwPkts > 0;
  const rtPkts = Number(gw.routed_packets || 0);
  const rf = [Boolean(gw.geoip_v4_ok), Boolean(gw.geoip_v6_ok), Boolean(gw.cn_domains_ok)];
  const ready = rf.filter(Boolean).length;
  const rSz = Number(gw.geoip_v4_bytes || gw.geoip_v4_size || 0) + Number(gw.geoip_v6_bytes || gw.geoip_v6_size || 0) + Number(gw.cn_domains_bytes || gw.cn_domains_size || 0);
  const tone = !inst ? 'warn' : up ? 'ok' : en ? 'warn' : 'muted';
  const lbl = !inst ? '未安装' : hwActive ? '已连接 · 硬件加密' : up ? '已连接' : en ? '等待建连' : '未开启';
  const wrap = (fn) => (track ? track(fn) : fn());

  const runAct = (action, text, trig, onFail) => {
    if (rp || !inst) return;
    return wrap(async () => {
      if (trig) trig.disabled = true;
      try { const r = await ctx.api.post(`${SEC_API}ipsec-gw`, { action }, LONG_OPTS); ctx.store.toast(r?.message || `已${text}`, 'ok'); await reload(); }
      catch (e) { ctx.store.toast(`${text}失败：${errMsg(e)}`, 'danger'); if (trig) trig.disabled = rp || !inst; onFail?.(); }
    });
  };

  const sw = h('input', {
    type: 'checkbox', class: 'apple-switch', checked: en, disabled: rp || !inst, 'aria-label': 'IPsec 分流网关开关',
    onChange: async () => {
      if (sw.checked) {
        if (activeProxy) {
          sw.checked = false;
          confirmModal(ctx, {
            title: '透明代理互斥提醒', confirmLabel: '继续开启', tone: 'primary',
            message: `「${activeProxy.id}」正在运行 ${String(activeProxy.mode || 'tproxy').toUpperCase()} 代理模式，同时开启 IPsec 隧道可能导致分流路由冲突，建议先停止代理内核。仍要开启吗？`,
            onConfirm: async () => { sw.checked = true; await runAct('up', '开启', sw, () => { sw.checked = false; }); },
          });
          return;
        }
        await runAct('up', '开启', sw, () => { sw.checked = en; });
        return;
      }
      sw.checked = true;
      confirmModal(ctx, {
        title: '关闭 IPsec 分流网关', message: '关闭将断开加密隧道并恢复全网直连转发，确认关闭吗？', confirmLabel: '确认关闭',
        onConfirm: () => wrap(async () => { const r = await ctx.api.post(`${SEC_API}ipsec-gw`, { action: 'down' }, LONG_OPTS); ctx.store.toast(r?.message || '已关闭', 'ok'); await reload(); }),
      });
    },
  });
  sw.checked = en;

  const isG = gw.route_mode === 'global';
  let busy = false;
  const setMode = (next) => {
    if (rp || !inst || busy || next === (isG ? 'global' : 'split')) return;
    return wrap(async () => {
      busy = true; sBtnMode.disabled = gBtnMode.disabled = true;
      try { const r = await ctx.api.post(`${SEC_API}ipsec-gw`, { action: 'set_mode', route_mode: next }, LONG_OPTS); ctx.store.toast(r?.message || (en ? '路由模式已切换' : '模式已保存（开启生效）'), 'ok'); await reload(); }
      catch (e) { ctx.store.toast(`切换失败：${errMsg(e)}`, 'danger'); busy = false; sBtnMode.disabled = gBtnMode.disabled = rp || !inst; }
    });
  };
  const sBtnMode = h('button', { type: 'button', class: `subtab${!isG ? ' active' : ''}`, disabled: rp || !inst, onClick: () => setMode('split') }, '国内直连 / 海外分流');
  const gBtnMode = h('button', { type: 'button', class: `subtab${isG ? ' active' : ''}`, disabled: rp || !inst, onClick: () => setMode('global') }, '全局代理');

  const localEp = gw.xfrm0_v4 || gw.local_v4 || gw.tunnel_v4 || '';
  const remoteEp = gw.remote_v4 || gw.server_v4 || gw.remote_host || gw.remote_id || '';
  const mkEpPill = (prefix, val, emptyTxt) => (val
    ? h('button', { type: 'button', class: 'sec-ep-pill', title: `点击复制 ${val}`, onClick: () => copyText(ctx, val, `已复制 ${val}`) }, `${prefix}${val}`)
    : h('span', { class: 'sec-ep-pill t-muted' }, `${prefix}${emptyTxt}`));

  const epStrip = h('div', { class: 'sec-panel sec-endpoint-strip' },
    h('div', { class: 'sec-ep-chain' },
      mkEpPill('隧道接口 · ', localEp, '未分配'),
      h('span', { class: 't-caption t-muted mono' }, '⇄'),
      mkEpPill('', remoteEp, '未配置远端地址'),
      renderBadge(hwActive ? 'ok' : gw.hw_enabled ? 'info' : 'muted', gw.hw_enabled ? '硬件 AES-GCM 加速' : '内核加密转发', hwActive)
    ),
    h('div', { class: 'subtabs sym-subtabs', role: 'group', 'aria-label': '出站分流模式' }, sBtnMode, gBtnMode)
  );

  const rcB = sBtn('重连隧道', 'btn-sm', () => runAct('restart', '重连', rcB), rp || !inst || !en, { style: ACT_BTN_STYLE });
  const rlB = sBtn('更新分流规则库', 'btn-sm', () => runAct('update_rules', '更新规则', rlB), rp || !inst, { style: ACT_BTN_STYLE });

  return renderCard(
    mkHead(
      headB('硬件加密加速 IPsec 分流网关', tone, lbl, true),
      rowBox(10, h('label', { class: 'row t-caption t-muted', style: { gap: '6px', cursor: rp || !inst ? 'not-allowed' : 'pointer' } }, h('span', null, '总开关'), sw), sBtn('节点配置', 'btn-sm btn-primary', () => openIpsecGwModal(ctx, gw, reload), rp))
    ),
    stk(
      !inst ? renderAlert('warn', '未检测到 IPsec 网关组件', '请先在软件商店安装 strongSwan 与 IPsec 分流网关组件。') : null,
      telGrid([
        ['隧道连接状态', !inst ? '未安装' : up ? '已建立连接' : en ? '等待握手' : '已关闭', [gw.xfrm0_v4, gw.xfrm0_v6].filter(Boolean).join(' · ') || '虚拟隧道接口', tone === 'muted' ? 'neutral' : tone],
        ['硬件加解密吞吐', hwActive ? (gw.hw_bytes != null ? fmtBytes(gw.hw_bytes) : '—') : gw.hw_enabled ? '硬件就绪' : '未启用', hwActive ? `${fmtNum(hwPkts)} 包 · ${fmtNum(hwErr)} 错误 · ${fmtNum(hwFbk)} 回退` : '产生隧道流量后实时统计', hwActive ? (hwErr || hwFbk ? 'warn' : 'ok') : 'neutral'],
        ['隧道分流流量', inst && en && gw.routed_bytes != null ? fmtBytes(gw.routed_bytes) : '--', inst && en ? `${fmtNum(rtPkts)} 包 · ${isG ? '全局模式' : '智能分流'}` : '开启隧道后统计', en && rtPkts > 0 ? 'info' : 'neutral'],
        ['国内分流规则库', `${ready} / 3 就绪`, `IPv4 ${rf[0] ? '正常' : '缺失'} · IPv6 ${rf[1] ? '正常' : '缺失'} · 域名 ${rf[2] ? '正常' : '缺失'}${rSz ? ` (${fmtBytes(rSz)})` : ''}`, ready === 3 ? 'ok' : ready ? 'warn' : 'neutral'],
      ]),
      epStrip,
      spread(
        muted(gw.custom_swanctl ? `自定义连接配置：${(gw.custom_swanctl_files || []).join(', ') || 'custom.conf'}` : (remoteEp ? `IKEv2 PSK · 远端 ${remoteEp}` : '点击右上角「节点配置」填写远端服务器与密钥'), Boolean(remoteEp || gw.custom_swanctl)),
        rowBox(8, rcB, rlB)
      ),
      gw.sa_summary ? h('div', { class: 'soft-panel stack' },
        spread(h('strong', { class: 'sub-head' }, '活跃加密协商摘要（已脱敏）'), mkBtn('复制摘要', 'btn-sm btn-ghost', () => copyText(ctx, gw.sa_summary, '已复制协商摘要'))),
        h('pre', { class: 'code-block sec-log-pre' }, gw.sa_summary)
      ) : null
    )
  );
}

const APP_API = '/api/system/app-config';
const PROXY_CORES = [
  { id: 'mihomo', t: 'Mihomo', sub: 'Clash Meta 规则引擎 · 支持 YAML 订阅与策略组', cfg: '/etc/mihomo/config.yaml', dw: 9090, dt: 7893, wu: 1, rec: 1 },
  { id: 'sing-box', t: 'Sing-box', sub: '多协议透明分流核心 (JSON)', cfg: '/etc/sing-box/config.json', off: 1, dw: 9090, dt: 7895, json: 1, wu: 1 },
  { id: 'xray-core', t: 'Xray-core', sub: 'VLESS / Reality 高速转发核心 (JSON)', cfg: '/etc/xray/config.json', off: 1, dw: 0, dt: 12345, json: 1 },
];
const PROXY_MODES = [{ value: 'tproxy', label: 'TPROXY 透明代理' }, { value: 'tun', label: 'TUN 虚拟网卡' }, { value: 'mixed', label: 'Mixed 本地端口' }];
const validSubUrl = (u) => { const s = String(u || '').trim(); const l = s.toLowerCase(); return s.length > 0 && s.length <= 1024 && !/[\x00-\x20\x7f'"`$;|\\<>(){}]/.test(s) && (l.startsWith(P_HTTP) || l.startsWith(P_HTTPS)); };

export async function installMihomo(ctx, btn, reload) {
  if (isReplay(ctx)) return;
  const o = btn.textContent; btn.disabled = true; btn.textContent = '安装中…';
  try {
    const r = await ctx.api.post(APP_API, { app: 'mihomo', action: 'install_mihomo' }, INSTALL_OPTS);
    if (r?.ok === false) throw new Error(r?.message || r?.error || '安装失败');
    ctx.store.toast(r?.message || `Mihomo${r?.version ? ` ${r.version}` : ''} 已安装`, 'ok'); await reload();
  } catch (e) { ctx.store.toast(`安装失败：${errMsg(e)}`, 'danger'); btn.disabled = isReplay(ctx); btn.textContent = o; }
}

async function openProxyDrawer(ctx, c, reload, ipsecOn = false, focusSub = false, track = null) {
  const rp = isReplay(ctx);
  const body = stk(h('div', { class: 'empty-box' }, `正在加载 ${c.t}…`));
  ctx.store.openDrawer(`${c.t} · 配置与启停`, body, { subtitle: c.sub, wide: true });

  const paint = async (errBanner = null, wantFocus = false) => {
    try {
      const d = await ctx.api.get(`${APP_API}?app=${encodeURIComponent(c.id)}`);
      const cfg = d?.config && typeof d.config === 'object' ? d.config : d || {};
      const inst = d?.installed !== false;
      const run = inst && Boolean(d?.running);
      const hasSaved = Boolean(d?.has_saved_config || d?.has_sub_url || Number(d?.config_bytes || 0) > 0);
      const mark = String(d?.self_mark || '0xff');
      const hasSub = Boolean(d?.has_sub_url);
      const subPrev = String(d?.sub_url_preview || d?.sub_url_host || '');
      const fmtLog = (r) => (Array.isArray(r?.logs) ? r.logs.join('\n') : String(r?.logs || r?.log || '')).trim();
      const errHost = h('div', null, errBanner ? renderAlert('danger', '启动或应用异常', errBanner) : null);

      const applyCore = (pl, lbl, chkRun, btn) => {
        if (rp) return;
        const runOp = async () => {
          if (btn) btn.disabled = true;
          clearEl(errHost);
          try {
            const r = await ctx.api.post(APP_API, { app: c.id, ...pl }, LONG_OPTS);
            if (r?.ok === false) throw new Error(r?.message || r?.error || `${lbl}失败`);
            if (chkRun && r?.running === false) {
              const m = r?.message || `${c.t} 未正常存活（已自动撤回透明拦截规则防断网），请查看下方运行日志`;
              ctx.store.toast(m, 'danger'); await reload(); await paint(m); return;
            }
            ctx.store.toast(r?.message || `${c.t} 已${lbl}`, 'ok'); await reload(); await paint();
          } catch (e) { const m = errMsg(e); ctx.store.toast(`${lbl}失败：${m}`, 'danger'); errHost.appendChild(renderAlert('danger', `${lbl}失败`, m)); if (btn) btn.disabled = false; }
        };
        return track ? track(runOp) : runOp();
      };

      const guardIpsec = (fn) => (!ipsecOn ? fn() : confirmModal(ctx, {
        title: '硬件 IPsec 互斥提醒', confirmLabel: '仍要启动', tone: 'primary',
        message: '方案一硬件 IPsec 隧道已开启，建议先关闭避免出站路由冲突。仍要启动吗？', onConfirm: fn,
      }));

      const subIn = mkInput({ class: 'input mono', type: 'url', disabled: rp, placeholder: hasSub ? '已保存（留空直接更新订阅，或粘贴新链接覆盖）' : `粘贴 ${c.rec ? 'Clash YAML' : 'JSON'} 订阅地址 (${P_HTTPS}...)` });
      const subB = sBtn('立即拉取订阅', 'btn-sm btn-primary', async () => {
        const u = subIn.value.trim();
        if (u && !validSubUrl(u)) return warn(ctx, `须以 ${P_HTTP}/${P_HTTPS} 开头`, subIn);
        if (!u && !hasSub) return warn(ctx, '请先粘贴订阅链接', subIn);
        const o = subB.textContent; subB.textContent = '拉取中…';
        await applyCore({ action: 'fetch_sub', ...(u ? { sub_url: u } : {}) }, '拉取订阅', false, subB);
        subB.textContent = o;
      }, rp);
      const subBox = h('div', { class: `stack sec-panel${c.rec || wantFocus ? ' sec-panel-hi' : ''}`, style: { gap: '8px' } },
        spread(rowBox(8, h('strong', { class: 'sub-head' }, c.rec ? 'Clash 订阅导入' : '订阅链接导入'), renderBadge(hasSub ? 'ok' : 'muted', hasSub ? '已绑定' : '未绑定')), d?.sub_updated_at ? muted(fmtTs(d.sub_updated_at), true) : null),
        hasSub && subPrev ? h('div', { class: 'sec-chip is-ok', title: subPrev }, subPrev) : null,
        h('div', { class: 'sec-input-row sec-sub-bar' }, subIn, subB),
        muted(c.rec ? '拉取 Clash YAML（最大 2 MiB），自动对齐透明代理端口与防环回标记，运行中平滑重载。' : '拉取 JSON 订阅（最大 2 MiB）或在下方直接粘贴配置。')
      );

      const enSw = mkSwitch('开机自动启动', '系统重启后自动拉起代理服务', cfg.enabled ?? d?.enabled ?? false, null, rp);
      const rawMode = String(cfg.mode || d?.mode || 'tproxy').toLowerCase();
      let curMode = PROXY_MODES.some((m) => m.value === rawMode) ? rawMode : 'tproxy';
      const tpIn = nIn(cfg.tproxy_port ?? d?.tproxy_port ?? c.dt, 1, 65535, String(c.dt), rp);
      const wuIn = c.wu ? nIn(cfg.webui_port ?? d?.webui_port ?? c.dw, 0, 65535, '0 关闭', rp) : null;
      const tpField = mkField('透明代理监听端口', tpIn, renderBadge('info', `标记 ${mark}`), `出站防环回标记 ${mark} (255)`);
      const syncM = () => { tpField.style.display = curMode === 'tproxy' ? 'flex' : 'none'; };
      const modeTabsHost = h('div');
      const paintModeTabs = () => {
        clearEl(modeTabsHost);
        modeTabsHost.appendChild(h('div', { class: 'subtabs sym-subtabs', role: 'radiogroup', 'aria-label': '代理模式' },
          ...PROXY_MODES.map((m) => h('button', {
            type: 'button',
            class: `subtab${curMode === m.value ? ' active' : ''}`,
            disabled: rp,
            onClick: () => { if (!rp && curMode !== m.value) { curMode = m.value; paintModeTabs(); syncM(); } },
          }, m.label))));
      };
      paintModeTabs();
      syncM();

      const area = h('textarea', { class: 'textarea mono sec-cfg-area', rows: 10, spellcheck: false, disabled: rp, placeholder: `完整 ${c.json ? 'JSON' : 'YAML'} 配置文件内容（手填 <= 512 KiB，订阅导入 <= 2 MiB）` });
      area.value = String(d?.config_content ?? cfg.config_content ?? d?.raw_config ?? '');
      let dirty = false;
      const initBytes = utf8ByteLen(area.value);
      const szB = renderBadge(initBytes > 524288 ? 'danger' : 'muted', `${fmtBytes(initBytes)} / 512 KB`);
      const szFill = h('i', { style: { width: `${Math.min(100, Math.round((initBytes / 524288) * 100))}%`, background: initBytes > 524288 ? 'var(--danger)' : initBytes > 409600 ? 'var(--warn)' : 'var(--accent)' } });
      const szBar = h('div', { class: 'pbar' }, szFill);
      area.addEventListener('input', () => {
        dirty = true;
        const b = utf8ByteLen(area.value);
        const pct = Math.min(100, Math.round((b / 524288) * 100));
        szB.textContent = `${fmtBytes(b)} / 512 KB`;
        szB.className = `badge badge-${b > 524288 ? 'danger' : b > 409600 ? 'warn' : 'muted'}`;
        szFill.style.width = `${pct}%`;
        szFill.style.background = b > 524288 ? 'var(--danger)' : b > 409600 ? 'var(--warn)' : 'var(--accent)';
      });

      const logText = fmtLog(d) || '暂无运行日志。';
      const pre = h('pre', { class: 'code-block sec-log-pre' }, logText);

      const doSave = (restart, btn) => {
        const tp = Number(tpIn.value || c.dt);
        if (curMode === 'tproxy' && !intRange(tp, 1, 65535)) return warn(ctx, '透明代理端口须为 1–65535', tpIn);
        const wp = c.wu && wuIn.value.trim() ? Number(wuIn.value) : 0;
        if (c.wu && !intRange(wp, 0, 65535)) return warn(ctx, '控制面板端口须为 0–65535', wuIn);
        const sendCfg = dirty || utf8ByteLen(area.value) <= 524288;
        if (sendCfg && utf8ByteLen(area.value) > 524288) return warn(ctx, '配置超过 512 KiB 上限');
        if ((restart || enSw.chk.checked) && !area.value.trim()) return warn(ctx, '请先导入订阅或填入配置', area);
        if (sendCfg && c.json && area.value.trim()) {
          try { const v = JSON.parse(area.value); if (!v || typeof v !== 'object' || Array.isArray(v)) throw 0; } catch { return warn(ctx, 'JSON 须为合法对象', area); }
        }
        const go = () => applyCore({ action: 'save', enabled: enSw.chk.checked, mode: curMode, tproxy_port: tp, webui_port: wp, restart, ...(sendCfg ? { config_content: area.value } : {}) }, restart ? '保存并应用' : '保存', restart, btn);
        return restart ? guardIpsec(go) : go();
      };

      const cfgP = d?.config_path || c.cfg;
      const webH = run && c.wu && Number(d?.webui_port || 0) > 0 ? uiUrl(d.webui_port, d.webui_path || '/ui') : '';
      const recoverReload = async () => { await reload(); await paint(); };
      const ctls = !inst
        ? [(() => {
          const b = sBtn('一键恢复内核', 'btn-sm btn-primary', () => {
            const op = () => (c.off ? installPkg(ctx, c.id, b, c.t, recoverReload) : installMihomo(ctx, b, recoverReload));
            return track ? track(op) : op();
          }, rp);
          return b;
        })()]
        : (!run
          ? [sBtn('启动核心', 'btn-sm btn-primary', (e) => { const b = e?.currentTarget; guardIpsec(() => applyCore({ action: 'start' }, '启动', true, b)); }, rp)]
          : [sBtn('重启', 'btn-sm', (e) => { const b = e?.currentTarget; guardIpsec(() => applyCore({ action: 'restart' }, '重启', true, b)); }, rp), sBtn('停止', 'btn-sm btn-danger', (e) => applyCore({ action: 'stop' }, '停止', false, e?.currentTarget), rp)]);
      if (!inst && c.id === 'mihomo') {
        ctls.push(sBtn('离线恢复', 'btn-sm', () => openMihomoUpload(ctx, recoverReload, track), rp));
      }
      if (webH) ctls.push(extA(webH, '打开面板 ↗'));

      const s1 = sBtn('保存配置', '', () => doSave(false, s1), rp);
      const s2 = inst ? sBtn('保存并应用', 'btn-primary', () => doSave(true, s2), rp) : null;
      const stTone = !inst ? (hasSaved ? 'warn' : 'muted') : run ? 'ok' : 'muted';
      const stLabel = !inst ? (hasSaved ? '待恢复内核' : '未安装') : run ? (d?.pid ? `运行中 · PID ${d.pid}` : '运行中') : '已停止';
      clearEl(body);
      body.appendChild(stk(
        errHost,
        !inst ? renderAlert('warn', '内核程序未安装，历史配置已安全保留', '您的配置文件与订阅链接均已完整保留，点击「一键恢复内核」即可安装核心并按原配置无损恢复。') : null,
        h('div', { class: 'sec-panel sec-drawer-bar' }, rowBox(8, renderBadge(stTone, stLabel, true), muted(cfgP, true)), rowBox(6, ...ctls)),
        subBox,
        enSw.row,
        mkField('代理转发模式', modeTabsHost),
        fgrid(tpField, c.wu ? mkField('Web 控制面板端口', wuIn, null, '0 表示关闭') : null),
        h('div', { class: 'stack', style: { gap: '6px' } }, mkField(`配置文件 (${cfgP})`, area, szB), szBar),
        h('div', { class: 'row sec-row-end' }, s1, s2),
        h('div', { class: 'soft-panel stack' },
          spread(h('strong', { class: 'sub-head' }, '最近运行日志（60 行）'), mkBtn('复制日志', 'btn-sm btn-ghost', () => copyText(ctx, pre.textContent, '已复制日志'))),
          pre)
      ));
      if (wantFocus) setTimeout(() => subIn.focus?.(), 30);
    } catch (e) { clearEl(body); body.appendChild(renderAlert('danger', '读取配置失败', errMsg(e))); }
  };
  await paint(null, focusSub);
}

function buildEnginesCard(ctx, apps, reload, ipsecOn = false, track = null) {
  const rp = isReplay(ctx);
  const map = new Map((apps || []).map((a) => [a.id, a]));
  const running = PROXY_CORES.find((c) => { const a = map.get(c.id); return a?.installed && a?.running; });
  const anyInstalled = PROXY_CORES.some((c) => Boolean(map.get(c.id)?.installed));
  const savedUninst = PROXY_CORES.find((c) => {
    const a = map.get(c.id);
    return !a?.installed && Boolean(a?.has_saved_config || a?.has_sub_url || Number(a?.config_bytes || 0) > 0);
  });
  const guide = !running && !anyInstalled && !savedUninst
    ? h('div', { class: 'row sec-panel', style: { gap: '8px' } }, renderBadge('info', '1. 一键安装内核'), muted('→'), renderBadge('info', '2. 导入订阅链接或配置'), muted('→'), renderBadge('ok', '3. 选择转发模式并启动'))
    : null;
  const wrap = (fn) => (track ? track(fn) : fn());

  const priority = c => c === running ? 0 : c === savedUninst ? 1 : map.get(c.id)?.installed ? 2 : 3;
  const cards = [...PROXY_CORES].sort((a, b) => priority(a) - priority(b)).map((c) => {
    const a = map.get(c.id) || {};
    const inst = Boolean(a.installed);
    const run = inst && Boolean(a.running);
    const hasSaved = Boolean(a.has_saved_config || a.has_sub_url || Number(a.config_bytes || 0) > 0);
    const cfgBytes = Number(a.config_bytes || 0);
    const mode = String(a.mode || 'tproxy').toLowerCase();
    const wp = Number(a.webui_port || 0);
    const href = run && c.wu && wp > 0 ? uiUrl(wp, a.webui_path || '/ui') : '';
    const acts = !inst
      ? (c.off
        ? [(() => { const b = sBtn(hasSaved ? '一键恢复内核' : '一键安装', 'btn-sm btn-primary', () => wrap(() => installPkg(ctx, c.id, b, c.t, reload)), rp); return b; })(),
          hasSaved ? mkBtn('查看配置', 'btn-sm', () => openProxyDrawer(ctx, c, reload, ipsecOn, false, track)) : null].filter(Boolean)
        : [(() => { const b = sBtn(hasSaved ? '一键恢复内核' : '一键安装 Mihomo', 'btn-sm btn-primary', () => wrap(() => installMihomo(ctx, b, reload)), rp); return b; })(),
          hasSaved ? mkBtn('查看配置', 'btn-sm', () => openProxyDrawer(ctx, c, reload, ipsecOn, false, track)) : null,
          sBtn('离线恢复', 'btn-sm btn-ghost', () => openMihomoUpload(ctx, reload, track), rp)].filter(Boolean))
      : [c.rec ? mkBtn('导入订阅', 'btn-sm btn-primary', () => openProxyDrawer(ctx, c, reload, ipsecOn, true, track)) : null, mkBtn('配置与启停', run && !c.rec ? 'btn-sm btn-primary' : 'btn-sm', () => openProxyDrawer(ctx, c, reload, ipsecOn, false, track)), href ? extA(href, '打开面板 ↗', 'btn btn-sm btn-ghost') : null].filter(Boolean);

    const chips = [];
    if (inst || hasSaved) {
      chips.push(h('span', { class: 'sec-chip' }, mode === 'tproxy' ? `TPROXY :${Number(a.tproxy_port || c.dt)}` : mode.toUpperCase()));
      if (mode === 'tproxy') chips.push(h('span', { class: 'sec-chip' }, `mark ${a.self_mark || '0xff'}`));
      if (c.wu && wp > 0) chips.push(h('span', { class: 'sec-chip' }, `面板 :${wp}`));
      if (!inst && hasSaved && cfgBytes > 0) chips.push(h('span', { class: 'sec-chip' }, fmtBytes(cfgBytes)));
    } else {
      chips.push(h('span', { class: 'sec-chip' }, c.cfg));
    }
    const subPrev = a.sub_url_preview || a.sub_url_host || '';
    if (a.has_sub_url && subPrev) {
      const subTxt = `${subPrev}${a.sub_updated_at ? ` · ${fmtTs(a.sub_updated_at, false)}` : ''}`;
      chips.push(h('span', { class: 'sec-chip is-ok', title: subTxt }, subTxt));
    }

    const bTone = !inst ? (hasSaved ? 'warn' : 'muted') : run ? 'ok' : 'info';
    const bText = !inst ? (hasSaved ? '待恢复内核' : '未安装') : run ? '运行中' : '已安装';
    const cardCls = `sec-engine-card${run ? ' is-running' : (!inst && hasSaved) ? ' is-saved' : c.rec ? ' is-rec' : ''}`;
    return h('div', { class: cardCls },
      h('div', { class: 'stack', style: { gap: '8px' } },
        spread(
          rowBox(6, h('strong', { class: 'sub-head' }, c.t), c.rec ? renderBadge('info', '推荐') : null, !inst && hasSaved ? renderBadge('ok', '已保留配置') : null),
          renderBadge(bTone, bText, run)
        ),
        muted(c.sub),
        h('div', { class: 'sec-chips' }, ...chips)
      ),
      h('div', { class: 'sec-card-foot' }, ...acts)
    );
  });

  return renderCard(
    mkHead(headB('订阅分流代理内核', running ? 'ok' : savedUninst ? 'warn' : 'muted', running ? `${running.t} 运行中` : savedUninst ? `${savedUninst.t} 已保留配置 · 待恢复` : '未启用', Boolean(running))),
    stk(
      guide,
      savedUninst ? renderAlert('warn', `已保留 ${savedUninst.t} 配置与订阅`, '系统升级后已完整保留原有配置文件与订阅信息，点击「一键恢复内核」即可无损恢复运行，也可先点击「查看配置」核对。') : null,
      ipsecOn ? renderAlert('warn', '硬件 IPsec 隧道运行中', '与透明代理分流互斥，建议先切回方案一关闭 IPsec 隧道。') : null,
      h('div', { class: 'sec-engine-grid' }, ...cards)
    )
  );
}

export async function renderGlobalProxyView(ctx) {
  const vs = ctx?.viewState || {};
  const requested = new URLSearchParams((ctx.store.getState?.().route?.hash || '').split('?')[1] || '').get('core');
  const selected = PROXY_CORES.find(c => c.id === requested);
  let tab = selected && !vs.proxyOpened ? 'proxy' : ['ipsec', 'proxy'].includes(vs.proxyTab) ? vs.proxyTab : null;
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (reload) => {
    const [gwRes, appRes] = await Promise.allSettled([ctx.api.get(`${SEC_API}ipsec-gw`), ctx.api.get(`${APP_API}?app=all`)]);
    const apps = appRes.status === 'fulfilled' && Array.isArray(appRes.value?.apps) ? appRes.value.apps : [];
    const gw = gwRes.status === 'fulfilled' ? (gwRes.value || {}) : {};
    const gwOk = gwRes.status === 'fulfilled';
    const ipsecEn = gwOk && Boolean(gw.enabled);
    const ipsecUp = Boolean(gw.installed) && ipsecEn && Boolean(gw.tunnel_up);
    const hwOn = ipsecUp && Boolean(gw.hw_enabled) && Number(gw.hw_packets || 0) > 0;
    const anyRun = PROXY_CORES.find((c) => { const a = apps.find((x) => x.id === c.id); return a?.installed && a?.running; });
    const anySavedProxy = PROXY_CORES.find((c) => {
      const a = apps.find((x) => x.id === c.id);
      return !a?.installed && Boolean(a?.has_saved_config || a?.has_sub_url || Number(a?.config_bytes || 0) > 0);
    });
    const activeProxy = apps.find((a) => PROXY_CORES.some((c) => c.id === a.id) && a.installed && a.running && ['tproxy', 'tun', 'mixed'].includes(String(a.mode || 'tproxy').toLowerCase()));
    if (tab === null) tab = vs.proxyTab = ipsecEn ? 'ipsec' : (anyRun || anySavedProxy) ? 'proxy' : 'ipsec';

    const gwNode = gwOk ? renderIpsecGwSection(ctx, gw, reload, activeProxy || null, track) : renderLoadError('硬件加密加速 IPsec 分流网关', gwRes.reason, reload);
    const engNode = appRes.status === 'rejected' ? renderLoadError('订阅分流代理内核', appRes.reason, reload) : buildEnginesCard(ctx, apps, reload, ipsecEn, track);
    const ipB = !gwOk ? ['warn', '异常'] : !gw.installed ? ['warn', '未安装'] : hwOn ? ['ok', '运行中 · 硬件加速'] : ipsecUp ? ['ok', '已连接'] : ipsecEn ? ['warn', '待建连'] : ['muted', '未开启'];
    const pxB = appRes.status === 'rejected' ? ['warn', '读取异常'] : anyRun ? ['ok', `运行中 · ${anyRun.t}`] : anySavedProxy ? ['warn', `待恢复 · ${anySavedProxy.t}`] : ['muted', '未启用'];

    const panel = h('div');
    const btns = [];
    const sync = () => {
      for (const b of btns) {
        b.el.className = `sec-plan-btn${b.id === tab ? ' is-active' : ''}`;
        b.el.setAttribute('aria-pressed', String(b.id === tab));
      }
      clearEl(panel); panel.appendChild(tab === 'proxy' ? engNode : gwNode);
    };
    const mkScen = (id, title, [t, l], spec) => {
      const el = h('button', { type: 'button', class: 'sec-plan-btn', onClick: () => { if (tab !== id) { tab = vs.proxyTab = id; sync(); } } },
        spread(h('strong', { class: 'sub-head' }, title), renderBadge(t, l, t === 'ok')),
        muted(spec, true)
      );
      btns.push({ id, el }); return el;
    };
    const sw = h('div', { class: 'sec-plan-grid' },
      mkScen('ipsec', '方案一 · 自建服务器专线（硬件加密 IPsec）', ipB, '硬件 AES-GCM 加密引擎 · 国内外智能分流 · 极低处理器负载'),
      mkScen('proxy', '方案二 · 订阅规则代理（Mihomo / Sing-box / Xray）', pxB, '支持 Clash YAML / VLESS / Reality · 透明代理与虚拟网卡模式')
    );
    sync();
    if (selected && !vs.proxyOpened && gwOk && appRes.status === 'fulfilled'
        && ctx.store.getState().route?.domain === 'security' && !ctx.store.getState().drawer?.open) {
      vs.proxyOpened = true;
      vs.proxyTab = 'proxy';
      openProxyDrawer(ctx, selected, reload, ipsecEn, false, track);
    }
    return h('div', { class: 'stack sec-desk sec-proxy-bench' },
      h('div', { class: 'sec-chooser' },
        h('div', { class: 'spread' }, h('strong', { class: 'sub-head' }, '分流方案'), muted('切换查看，不会启动或停止服务')),
        sw), panel);
  });
  host._sseBusy = busy;
  await refresh();
  return host;
}

// ============================================================================
// 2. Captive Web Portal (Exported for services/access — 1-arg or 2-arg safe)
// ============================================================================

const AUTH_OPTS = [{ value: 'click_accept', label: '免密欢迎页确认' }, { value: 'password', label: '统一密码认证' }, { value: 'voucher', label: '限时授权码认证' }];
const AUTH_LBL = { click_accept: '免密欢迎页', password: '统一密码', voucher: '限时授权码' };
const genCode = () => Array.from({ length: 8 }, () => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[Math.floor(Math.random() * 32)]).join('');

function openVoucherModal(ctx, reload) {
  const cIn = mIn(genCode(), '3–32 位', false);
  const nIn2 = mkInput({ class: 'input', placeholder: '备注' });
  const tIn = nIn(120, 1, 43200, '120', false);
  const mIn3 = nIn(1, 1, 10000, '1', false);
  const enSw = mkSwitch('立即启用', '关闭暂不可认证', true);
  const saveB = mkBtn('创建', 'btn-primary', async () => {
    const code = cIn.value.trim() || genCode();
    if (!/^[a-zA-Z0-9_-]{3,32}$/.test(code)) return warn(ctx, '授权码须 3–32 位字母数字/_/-', cIn);
    if (!intRange(tIn.value, 1, 43200)) return warn(ctx, '时长须 1–43200 分钟', tIn);
    if (!intRange(mIn3.value, 1, 10000)) return warn(ctx, '次数须 1–10000', mIn3);
    await postAct(ctx, `${SEC_API}portal`, { action: 'add_voucher', code, note: nIn2.value.trim(), ttl_min: +tIn.value, max_uses: +mIn3.value, enabled: enSw.chk.checked }, `授权码「${code}」已创建`, async () => { ctx.store.closeModal(); await reload(); }, saveB);
  });
  ctx.store.openModal('新增授权码', stk(
    mkField('授权码', h('div', { class: 'sec-input-row' }, cIn, mkBtn('随机', 'btn-sm', () => { cIn.value = genCode(); }))),
    mkField('备注', nIn2), fgrid(mkField('时长 (分钟)', tIn), mkField('最大次数', mIn3)), enSw.row
  ), mkFoot(ctx, saveB));
}

function openWhitelistModal(ctx, reload) {
  const macIn = mIn('', 'AA:BB:CC:DD:EE:FF', false);
  const saveB = mkBtn('添加', 'btn-primary', async () => {
    const mac = macIn.value.trim().replace(/-/g, ':').toUpperCase();
    if (!validMac(mac)) return warn(ctx, 'MAC 地址无效', macIn);
    await postAct(ctx, `${SEC_API}portal`, { action: 'whitelist_add', mac }, `已添加 ${mac}`, async () => { ctx.store.closeModal(); await reload(); }, saveB);
  });
  ctx.store.openModal('添加免认证白名单', stk(mkField('MAC 地址', macIn, null, '永久免认证直接上网')), mkFoot(ctx, saveB));
}

export async function renderPortalTab(ctx, externalReload) {
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (selfReload) => {
    const reload = typeof externalReload === 'function' ? async () => { await selfReload(); } : selfReload;
    const rp = isReplay(ctx);
    const d = await ctx.api.get(`${SEC_API}portal`);
    const en = Boolean(d.enabled);
    const active = d.active !== undefined ? Boolean(d.active) : en;
    const iface = String(d.interface || 'br-lan');
    const subnet = String(d.subnet || '192.168.10.0/24');
    const mode = String(d.auth_mode || 'click_accept');
    const ttl = Number(d.session_ttl_min || 120);
    const vouchers = Array.isArray(d.vouchers) ? d.vouchers : [];
    const wl = (Array.isArray(d.whitelist_macs) ? d.whitelist_macs : []).map((m) => (typeof m === 'string' ? { mac: m } : m));
    const sess = Array.isArray(d.active_sessions) ? d.active_sessions : (Array.isArray(d.sessions) ? d.sessions : []);
    const vOk = d.valid_voucher_count != null ? Number(d.valid_voucher_count) : vouchers.filter((v) => v.enabled !== false && (!v.max_uses || +v.used_count < +v.max_uses)).length;
    const stT = !en ? 'muted' : active ? 'ok' : 'warn';
    const stL = !en ? '已关闭' : active ? '运行中' : '待激活规则';

    const enSw = mkSwitch('启用访客网页认证 (Portal)', '仅拦截指定网段未认证终端并引导打开认证页', en, null, rp);
    const ifIn = mIn(iface, 'br-lan', rp);
    const subIn = mIn(subnet, '192.168.10.0/24', rp);
    const mSel = mkSelect(AUTH_OPTS, mode, { disabled: rp });
    const ttlIn = nIn(ttl, 1, 43200, '120', rp);
    const titleIn = mkInput({ class: 'input', value: String(d.title || '欢迎接入访客网络'), disabled: rp });
    const redirIn = mIn(d.redirect_url || '', '选填 http(s)', rp);
    const msgIn = h('textarea', { class: 'textarea', rows: 2, placeholder: '欢迎语', disabled: rp });
    msgIn.value = String(d.welcome_msg || '');
    const pwBox = mkSecret({ label: '统一密码', placeholder: d.has_password ? '已保存（留空不变）' : '设置访客密码', hasSaved: Boolean(d.has_password), clearText: '清空密码', disabled: rp });
    const syncPw = () => { pwBox.wrap.style.display = mSel.value === 'password' ? 'flex' : 'none'; };
    mSel.addEventListener('change', syncPw);
    syncPw();
    const saveB = subBtn('保存并生效', rp);

    const cfgCard = renderCard(
      mkHead(headB('访客认证 Portal', stT, stL, active), mkBtn('预览认证页 ↗', 'btn-sm', () => globalThis.open?.('/portal', '_blank', 'noopener,noreferrer'))),
      h('form', {
        class: 'stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (rp) return;
          const sub = subIn.value.trim(); const redir = redirIn.value.trim();
          if (!validIpv4Cidr(sub)) return warn(ctx, '访客网段须为有效 IPv4 CIDR', subIn);
          if (!intRange(ttlIn.value, 1, 43200)) return warn(ctx, '时长须 1–43200 分钟', ttlIn);
          if (!validHttpUrl(redir)) return warn(ctx, '跳转地址须以 http(s) 开头', redirIn);
          if (mSel.value === 'password' && enSw.chk.checked && (pwBox.clearChk.checked || (!pwBox.input.value && !d.has_password))) return warn(ctx, '密码模式须先设置密码', pwBox.input);
          const p = { action: 'save', enabled: enSw.chk.checked, interface: ifIn.value.trim() || 'br-lan', subnet: sub, auth_mode: mSel.value, title: titleIn.value.trim() || '欢迎接入访客网络', welcome_msg: msgIn.value.trim(), session_ttl_min: +ttlIn.value, redirect_url: redir };
          if (pwBox.clearChk.checked) p.clear_password = true; else if (pwBox.input.value) p.password = pwBox.input.value;
          await track(() => postAct(ctx, `${SEC_API}portal`, p, '访客认证配置已保存', reload, saveB));
        },
      },
      renderAlert('info', '管理终端自动放行保护', '启用时自动将当前管理设备 MAC 加入白名单，仅拦截指定访客网段。'),
      enSw.row,
      fgrid(mkField('监听接口', ifIn), mkField('拦截网段 (CIDR)', subIn), mkField('认证模式', mSel), mkField('放行时长 (分钟)', ttlIn)),
      fgrid(mkField('认证标题', titleIn), mkField('认证后跳转地址', redirIn)),
      mkField('欢迎提示语', msgIn), pwBox.wrap,
      spread(muted('访客密码单向加密保存不回显，关闭服务后自动撤除拦截规则。'), saveB))
    );

    const sessCard = renderCard(
      mkHead(headB('已认证在线访客', sess.length ? 'ok' : 'muted', `${sess.length} 台`)),
      renderDataTable([
        { label: 'MAC 地址', mono: true, render: (r) => h('strong', { class: 'mono' }, String(r.mac || '--').toUpperCase()) },
        { key: 'ip', label: 'IP 地址', mono: true },
        { label: '认证方式', render: (r) => renderBadge('info', AUTH_LBL[r.auth_type] || r.auth_type || '--') },
        { label: '放行时间', mono: true, render: (r) => fmtTs(r.granted_at) },
        { label: '剩余有效', render: (r) => h('div', null, h('div', null, r.remaining_sec != null ? (+r.remaining_sec <= 0 ? '即将过期' : `剩余 ${fmtDuration(r.remaining_sec)}`) : fmtRemain(r.expires_at)), r.expires_at ? muted(fmtTs(r.expires_at), true) : null) },
        { label: '操作', align: 'right', render: (r) => rightOps(cfmBtn(ctx, '踢出', '踢出访客', `确定踢出 ${r.mac} 吗？`, `${SEC_API}portal`, { action: 'kick_session', mac: r.mac }, `已踢出 ${r.mac}`, reload, rp || !r.mac, '确认踢出')) },
      ], sess, '暂无在线访客')
    );

    const vTable = renderDataTable([
      { label: '授权码', render: (r) => mkBtn(r.code || '--', 'btn-sm btn-ghost mono', () => copyText(ctx, r.code, '已复制')) },
      { key: 'note', label: '备注' },
      { label: '时长', mono: true, render: (r) => `${+r.ttl_min || 0} 分钟` },
      { label: '使用次数', mono: true, render: (r) => `${+r.used_count || 0} / ${r.max_uses || '不限'}` },
      { label: '状态', render: (r) => { const ex = r.max_uses && +r.used_count >= +r.max_uses; return renderBadge(r.enabled === false ? 'muted' : ex ? 'warn' : 'ok', r.enabled === false ? '停用' : ex ? '已用尽' : '有效'); } },
      { label: '操作', align: 'right', render: (r) => rightOps(cfmBtn(ctx, '删除', '删除授权码', `确定删除「${r.code}」吗？`, `${SEC_API}portal`, { action: 'delete_voucher', code: r.code }, `已删除 ${r.code}`, reload, rp)) },
    ], vouchers, '暂无限时授权码');
    const addV = sBtn('+ 新增授权码', 'btn-sm btn-primary', () => openVoucherModal(ctx, reload), rp);
    const vCard = renderCard(
      mkHead(headB('限时授权码管理', mode === 'voucher' ? (vOk ? 'info' : 'muted') : 'muted', mode === 'voucher' ? `${vOk}/${vouchers.length} 有效` : `${vouchers.length} 个 · 授权码模式生效`), addV),
      vTable
    );

    const wlCard = renderCard(
      mkHead(headB('免认证 MAC 白名单', 'muted', `${wl.length} 台`), sBtn('+ 添加白名单', 'btn-sm btn-primary', () => openWhitelistModal(ctx, reload), rp)),
      renderDataTable([
        { label: 'MAC 地址', mono: true, render: (r) => h('strong', { class: 'mono' }, String(r.mac || '--').toUpperCase()) },
        { label: '放行策略', render: () => renderBadge('ok', '永久免认证') },
        { label: '操作', align: 'right', render: (r) => rightOps(cfmBtn(ctx, '移除', '移除白名单', `确定移除 ${r.mac} 吗？`, `${SEC_API}portal`, { action: 'whitelist_del', mac: r.mac }, `已移除 ${r.mac}`, reload, rp, '确认移除')) },
      ], wl, '暂无白名单设备')
    );

    return stk(
      telGrid([
        ['认证服务状态', stL, en && !active ? '规则待激活，请重新保存' : `${iface} · ${subnet}`, stT === 'muted' ? 'neutral' : stT],
        ['认证方式', AUTH_LBL[mode] || mode, `单次有效 ${ttl} 分钟`, 'info'],
        ['在线访客', String(d.active_session_count ?? sess.length), '当前已放行终端', sess.length ? 'ok' : 'neutral'],
        ['白名单 / 授权码', `${wl.length} / ${vOk}`, '免认证设备 / 有效授权码', vOk || wl.length ? 'info' : 'neutral'],
      ]),
      cfgCard, sessCard, vCard, wlCard
    );
  });
  host._sseBusy = busy;
  await refresh();
  return host;
}

// ============================================================================
// 3. PPPoE Local Dial-In Server (Exported for services/access — 1-arg or 2-arg safe)
// ============================================================================

function openPppoeModal(ctx, ex, reload) {
  const edit = Boolean(ex);
  const hasPw = Boolean(ex?.has_password);
  const uIn = mIn(ex?.user || '', 'user01', edit);
  const pwBox = mkSecret({ label: '拨号密码', placeholder: edit && hasPw ? '已保存（留空不变）' : '输入密码', hasSaved: edit && hasPw });
  const ipIn = mIn(ex?.static_ip || '', '留空动态分配', false);
  const expIn = mIn(ex?.expire_date || '', '', false, { type: 'date' });
  const enSw = mkSwitch('启用账号', '停用后立即断开活跃拨号会话', ex ? ex.enabled !== false : true);

  const saveB = mkBtn(edit ? '保存账号' : '新增账号', 'btn-primary', async () => {
    const user = uIn.value.trim(); const sip = ipIn.value.trim();
    if (!/^[a-zA-Z0-9._@-]{1,64}$/.test(user) || user.startsWith('-')) return warn(ctx, '用户名格式无效', uIn);
    if (!edit && !pwBox.input.value) return warn(ctx, '须设置拨号密码', pwBox.input);
    if (pwBox.input.value && /["\\\x00-\x1f\x7f]/.test(pwBox.input.value)) return warn(ctx, '密码不可含引号/反斜杠/控制符', pwBox.input);
    if (sip && !validIpv4(sip)) return warn(ctx, '固定 IP 无效', ipIn);
    const p = { action: 'save_account', user, static_ip: sip, up_kbps: +ex?.up_kbps || 0, down_kbps: +ex?.down_kbps || 0, expire_date: expIn.value.trim(), enabled: enSw.chk.checked };
    if (pwBox.input.value) p.password = pwBox.input.value;
    await postAct(ctx, `${SEC_API}pppoe-server`, p, `账号「${user}」已${edit ? '更新' : '创建'}`, async () => { ctx.store.closeModal(); await reload(); }, saveB);
  });

  ctx.store.openModal(edit ? `编辑账号 · ${ex.user}` : '新增 PPPoE 账号', stk(
    mkField('用户名', uIn), pwBox.wrap,
    fgrid(mkField('固定 IP（选填）', ipIn, null, '自动通过内网 NAT 转发上网'), mkField('到期日期（选填）', expIn)),
    enSw.row
  ), mkFoot(ctx, saveB));
}

export async function renderPppoeServerTab(ctx, externalReload) {
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (selfReload) => {
    const reload = typeof externalReload === 'function' ? async () => { await selfReload(); } : selfReload;
    const rp = isReplay(ctx);
    const d = await ctx.api.get(`${SEC_API}pppoe-server`);
    const inst = Boolean(d.installed);
    const en = Boolean(d.enabled);
    const run = inst && Boolean(d.running);
    const iface = String(d.interface || 'br-lan');
    const lip = String(d.local_ip || '10.66.0.1');
    const ps = String(d.pool_start || '10.66.0.10');
    const pc = Number(d.pool_count || 50);
    const dns1 = d.dns1 != null ? String(d.dns1) : '223.5.5.5';
    const dns2 = d.dns2 != null ? String(d.dns2) : '119.29.29.29';
    const mtu = Number(d.mtu || 1480);
    const accs = Array.isArray(d.accounts) ? d.accounts : [];
    const sess = Array.isArray(d.sessions) ? d.sessions : (Array.isArray(d.active_sessions) ? d.active_sessions : []);
    const tone = !inst ? 'warn' : run ? 'ok' : en ? 'warn' : 'neutral';
    const lbl = !inst ? '未安装' : run ? '运行中' : en ? '已启用未运行' : '已关闭';

    const banner = !inst ? installBanner(ctx, '未安装 PPPoE 服务端组件', '按需安装内网 PPPoE 拨号接入服务，供下级路由或专线终端拨号认证。', 'rp-pppoe-server', '一键安装服务端组件', reload, rp, 'btn-sm btn-primary', track) : null;
    const svcB = !inst ? null : !run
      ? sBtn('启动服务', 'btn-sm btn-primary', (e) => track(() => postAct(ctx, `${SEC_API}pppoe-server`, { action: 'start' }, '已启动', reload, e?.currentTarget)), rp)
      : cfmBtn(ctx, '停止服务', '停止 PPPoE 服务', '停止将拒绝新拨号并撤除转发规则，确认停止吗？', `${SEC_API}pppoe-server`, { action: 'stop' }, '已停止', reload, rp, '确认停止');

    const dis = rp || !inst;
    const enSw = mkSwitch('启用内网 PPPoE 拨号服务器', '独立管理内网拨号账号，不影响外网宽带 PPPoE 拨号凭据', en, null, dis);
    const ifIn = mIn(iface, 'br-lan', dis);
    const lIn = mIn(lip, '10.66.0.1', dis);
    const psIn = mIn(ps, '10.66.0.10', dis);
    const pcIn = nIn(pc, 1, 254, '50', dis);
    const d1In = mIn(dns1, '留空不推送', dis);
    const d2In = mIn(dns2, '留空不推送', dis);
    const mtuIn = nIn(mtu, 576, 1492, '1480', dis);
    const saveB = subBtn('保存配置', dis);

    const cfgCard = renderCard(
      mkHead(headB('PPPoE 拨号服务器', tone === 'neutral' ? 'muted' : tone, lbl, run), svcB),
      h('form', {
        class: 'stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (dis) return;
          const lv = lIn.value.trim(); const pv = psIn.value.trim(); const v1 = d1In.value.trim(); const v2 = d2In.value.trim();
          if (!validIpv4(lv) || !validIpv4(pv)) return warn(ctx, '网关 IP 或起始 IP 无效');
          if (!intRange(pcIn.value, 1, 254)) return warn(ctx, '地址池数量须 1–254', pcIn);
          if ((v1 && !validIpv4(v1)) || (v2 && !validIpv4(v2))) return warn(ctx, 'DNS 无效');
          if (!intRange(mtuIn.value, 576, 1492)) return warn(ctx, 'MTU 须 576–1492', mtuIn);
          await track(() => postAct(ctx, `${SEC_API}pppoe-server`, { action: 'save', enabled: enSw.chk.checked, interface: ifIn.value.trim() || 'br-lan', local_ip: lv, pool_start: pv, pool_count: +pcIn.value, dns1: v1, dns2: v2, mtu: +mtuIn.value }, 'PPPoE 配置已保存', reload, saveB));
        },
      }, enSw.row, fgrid(mkField('监听接口', ifIn), mkField('本端网关 IP', lIn), mkField('地址池起始 IP', psIn), mkField('地址池容量 (1–254)', pcIn), mkField('首选 DNS', d1In), mkField('备选 DNS', d2In), mkField('MTU', mtuIn)), spread(muted('动态分配地址池与静态固定 IP 均自动执行 NAT 出站转发。'), saveB))
    );

    const today = new Date().toISOString().slice(0, 10);
    const accCard = renderCard(
      mkHead(headB('PPPoE 拨号账号', 'muted', `${accs.length} 个`), sBtn('+ 新增账号', 'btn-sm btn-primary', () => openPppoeModal(ctx, null, reload), rp)),
      renderDataTable([
        { label: '用户名', mono: true, render: (r) => h('strong', { class: 'mono' }, r.user || '--') },
        { label: '密码状态', render: (r) => renderBadge(r.has_password ? 'ok' : 'muted', r.has_password ? '已设置' : '未配置') },
        { label: '分配 IP', mono: true, render: (r) => r.static_ip || '动态地址池' },
        { label: '有效期', mono: true, render: (r) => !r.expire_date ? '永久有效' : r.expire_date < today ? renderBadge('warn', `${r.expire_date} 已到期`) : r.expire_date },
        {
          label: '启用',
          render: (r) => inlineToggle(r.enabled !== false, rp, (next) => track(async () => {
            try {
              const res = await ctx.api.post(`${SEC_API}pppoe-server`, { action: 'save_account', user: r.user, static_ip: r.static_ip || '', up_kbps: +r.up_kbps || 0, down_kbps: +r.down_kbps || 0, expire_date: r.expire_date || '', enabled: next }, LONG_OPTS);
              ctx.store.toast(res?.message || `${r.user} 已${next ? '启用' : '停用并踢下线'}`, 'ok'); await reload();
            } catch (e) { ctx.store.toast(`切换失败：${errMsg(e)}`, 'danger'); throw e; }
          }), `切换 ${r.user}`),
        },
        { label: '操作', align: 'right', render: (r) => editDel(() => openPppoeModal(ctx, r, reload), cfmBtn(ctx, '删除', '删除账号', `确定删除「${r.user}」并断开其会话吗？`, `${SEC_API}pppoe-server`, { action: 'delete_account', user: r.user }, `已删除 ${r.user}`, reload, rp), rp) },
      ], accs, '暂无拨号账号')
    );

    const sessCard = renderCard(
      mkHead(headB('在线拨号会话', sess.length ? 'ok' : 'muted', `${sess.length} 个`)),
      renderDataTable([
        { label: '隧道接口', mono: true, render: (r) => h('strong', { class: 'mono' }, r.iface || '--') },
        { key: 'user', label: '拨号账号', mono: true },
        { key: 'ip', label: '分配 IP', mono: true },
        { label: '进程编号', mono: true, render: (r) => (r.pid ? String(r.pid) : '--') },
        { label: '在线时长', mono: true, render: (r) => (r.uptime_sec != null ? fmtDuration(r.uptime_sec) : '--') },
        { label: '操作', align: 'right', render: (r) => rightOps(cfmBtn(ctx, '断开', '断开会话', `确定断开「${r.user || r.iface}」吗？`, `${SEC_API}pppoe-server`, { action: 'kick_session', pid: +r.pid || 0 }, `已断开 ${r.iface || r.pid}`, reload, rp || !r.pid, '确认断开')) },
      ], sess, '暂无在线拨号会话')
    );

    return stk(
      telGrid([
        ['服务状态', lbl, !inst ? '按需安装组件' : run ? (d.pid ? `PID ${d.pid}` : '服务在线') : '已停止', tone],
        ['监听接口', iface, `本端网关 ${lip}`, 'info'],
        ['客户端地址池', d.pool_end ? `${ps}–${d.pool_end}` : `${ps} (+${pc})`, `MTU ${mtu}${dns1 ? ` · DNS ${dns1}` : ''}`, 'neutral'],
        ['活跃拨号会话', String(d.active_session_count ?? sess.length), `共 ${accs.length} 个授权账号`, sess.length ? 'ok' : 'neutral'],
      ]),
      banner, cfgCard, accCard, sessCard
    );
  });
  host._sseBusy = busy;
  await refresh();
  return host;
}
