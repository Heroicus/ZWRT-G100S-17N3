// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Intranet Services

import {
  fmtBytes, fmtDuration, fmtTimestamp, h, copyText, clearEl,
  renderField as fi, renderSelect as so, renderModalActions as mf,
  renderSwitchRow as sw, renderPasswordToggle as pwdEye, renderAlert as al,
  renderBadge as bg, renderCard as cd, renderDataTable as dt, renderStatTile as tile, renderTabs as tabs,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending } from '../../lib/api.js';
import { renderPortalTab, renderPppoeServerTab } from '../security/gateway.js';

const SUBS = new Set(['dhcp', 'dns', 'lan', 'access', 'ddns', 'storage', 'tools']);
const S = '/api/services/';
const API = { dhcp: `${S}dhcp`, dns: `${S}dns`, lan: `${S}lan`, rt: `${S}routes`, np: `${S}netports`, ddns: `${S}ddns`, upnp: `${S}upnp`, sc: `${S}socat`, st: `${S}storage`, ft: `${S}filetransfer`, tl: `${S}tools`, ifs: '/api/wan/interfaces' };
const DNS_PRE = [['阿里', '223.5.5.5'], ['腾讯', '119.29.29.29'], ['114DNS', '114.114.114.114'], ['Cloudflare', '1.1.1.1']];
const DDNS_BUILT_IN = new Set([
  'duckdns.org', 'dynv6.com', '3322.org', 'oray.com',
  'alidns.com', 'aliyun.com', 'dnspod.cn', 'dnspod.cn-v3', 'cloudflare.com-v4', 'no-ip.com',
]);
const DDNS_SVCS = [
  ['alidns.com', 'alidns.com (内置)'],
  ['dnspod.cn', 'dnspod.cn (内置)'],
  ['dnspod.cn-v3', 'dnspod.cn-v3 (内置)'],
  ['cloudflare.com-v4', 'cloudflare.com-v4 (内置)'],
  ['duckdns.org', 'duckdns.org (内置)'],
  ['dynv6.com', 'dynv6.com (内置)'],
  ['no-ip.com', 'no-ip.com (内置)'],
  ['3322.org', '3322.org (内置)'],
  ['oray.com', 'oray.com (内置)'],
];
const LTO = { timeoutMs: 60000 }, STO = { timeoutMs: 30000 };
const SM = 'btn btn-sm', PRI = 'btn btn-primary btn-sm', DNG = 'btn btn-danger btn-sm', GHO = 'btn btn-ghost btn-sm';
const REND = { justifyContent: 'flex-end', gap: '6px' };

// --- Compact DOM & Action Primitives ---

const arr = (v) => Array.isArray(v) ? v : [];
const tr = (v) => String(v ?? '').trim();
const lo = (v) => tr(v).toLowerCase();
const up = (v) => tr(v).toUpperCase();
const el = (t, c, ...k) => h(t, c ? { class: c } : null, ...k);
const st = (...k) => el('div', 'stack', ...k);
const rw = (...k) => el('div', 'row', ...k);
const re = (...k) => h('div', { class: 'row', style: REND }, ...k);
const gr = (...k) => el('div', 'form-grid', ...k);
const mn = (t, b) => h(b ? 'strong' : 'span', { class: 'mono' }, t);
const mt = (t) => h('div', { class: 'hint' }, t);
const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}`, 'aria-hidden': 'true' });
const epChip = (c, nodes, copyVal, label) => h('button', {
  type: 'button', class: 'ep-chip', title: '点击复制',
  onClick: () => copyText(c, copyVal, label || `已复制 ${copyVal}`),
}, ...(Array.isArray(nodes) ? nodes : [nodes]));
const inp = (v, ph, o, cls = 'input mono') => h('input', { class: typeof o === 'string' ? o : cls, value: v ?? '', placeholder: ph || '', ...(typeof o === 'object' ? o : null) });
const num = (v, min, max) => inp(String(v), String(v), { type: 'number', min: String(min), max: String(max) });
const chk = (c, ex) => h('input', { type: 'checkbox', checked: Boolean(c), ...ex });
const bt = (t, fn, cls = SM, ex) => h('button', { type: 'button', class: cls, onClick: fn, ...ex }, t);
const on = (x, e, fn) => x.addEventListener(e, fn);
const loc = () => typeof location !== 'undefined' ? location : {};
const kv = (...ps) => el('dl', 'kv-list', ...ps.flatMap(([k, v, m]) => [h('dt', null, k), h('dd', m ? { class: 'mono' } : null, v)]));
const det = (s, b, o) => h('details', o ? { class: 'details-card', open: true } : { class: 'details-card' }, h('summary', null, s), el('div', 'details-body', b));
const pwdR = (x) => h('div', { class: 'svc-pwd-row' }, x, pwdEye(x, 'icon-btn'));
const head = (t, b, r, dtTone) => h('div', { class: 'spread', style: { width: '100%' } }, rw(h('h3', null, dtTone ? dot(dtTone) : null, t), b || null), r || null);
const card = (t, b, r, ...body) => cd(head(t, b, r), body.length === 1 ? body[0] : st(...body));
const modal = (c, t, b, f) => c.store.openModal(t, b, f);
const goHash = (u) => () => { if (globalThis.location) globalThis.location.hash = u; };
const onBg = (v, y = '启用', n = '停用') => bg(v ? 'ok' : 'muted', v ? y : n);

const tbl = (cols, rows, empty) => dt(cols.map(([key, label, opt, fn]) => ({
  key, label, ...(opt === 1 ? { mono: true } : opt === 2 ? { align: 'right' } : {}),
  ...(typeof opt === 'function' ? { render: opt } : fn ? { render: fn } : {}),
})), rows, empty);

const pills = (its, fn, ex) => its.length ? el('div', 'scenario-pills', ...its.map(([l, v, a]) => bt(l, () => fn(v), `scenario-pill${a ? ' active' : ''}`, ex))) : null;
const asB = (v, fb = false) => typeof v === 'boolean' ? v : typeof v === 'number' ? v !== 0 : typeof v === 'string' ? (/^(1|true|yes|on)$/i.test(tr(v)) ? true : /^(0|false|no|off)$/i.test(tr(v)) ? false : fb) : fb;
const isRep = (c) => Boolean(c?.api?.isReplayMode?.() || c?.store?.getState?.()?.viewMode === 'replay');
const msg = (c, m, t = 'info') => { if (typeof c?.store?.toast === 'function') c.store.toast(m, t); };
const eTxt = (e) => String(e?.message || e || '未知错误');
const gW = (c) => isRep(c) ? (msg(c, '回放态只读', 'warn'), false) : true;
const getAll = (c, ...us) => Promise.allSettled(us.map((u) => c.api.get(u))).then((rs) => rs.map((r) => r.status === 'fulfilled' && r.value ? [1, r.value] : [0, r.reason]));

function chkOp(r, fb = '操作失败') {
  if (r && typeof r === 'object' && (r.ok === false || r.accepted === false || r.status === 'failed' || (r.exit_code != null && Number(r.exit_code) !== 0))) {
    throw new Error(r.message || r.error || r.output || r.stderr || `${fb} (${r.exit_code ?? 'err'})`);
  }
  return r;
}

const okMsg = (c, r, m) => msg(c, r?.applied_live === false ? `${m}（暂存）` : m, r?.applied_live === false ? 'info' : 'ok');
const aBtn = (c, l, fn, o = {}) => h('button', {
  type: o.type || 'button', class: o.cls || SM, disabled: isRep(c) || Boolean(o.dis), 'data-mutates-hw': 'true',
  onClick: (ev) => { if (!gW(c)) { ev.preventDefault(); return; } return fn?.(ev); },
}, l);
const errC = (t, e, retry) => card(t, bg('danger', '失败'), retry ? bt('重试', retry) : null, al('danger', `${t}读取失败`, eTxt(e)));

async function post(c, u, b, o = {}) {
  const r = chkOp(await c.api.post(u, b, o.to || STO), o.err || '操作失败');
  if (o.cls) c.store.closeModal();
  if (o.ok) okMsg(c, r, typeof o.ok === 'function' ? o.ok(r) : o.ok);
  if (o.rel) await o.rel();
  return r;
}

function mSave(c, l, build, defRel) {
  const b = bt(l, async () => {
    const q = build(); if (!q) return;
    b.disabled = true;
    try {
      const r = await post(c, q.u, q.b, { ok: q.ok, to: q.to, rel: q.rel === undefined ? defRel : q.rel, cls: 1 });
      if (q.done) await q.done(r);
    } catch (e) { msg(c, `保存失败：${eTxt(e)}`, 'danger'); b.disabled = false; }
  }, 'btn btn-primary');
  return b;
}

function cPost(c, t, m, u, body, ok, rel, o = {}) {
  if (!gW(c)) return;
  const b = bt(o.okL || '确认删除', async () => {
    b.disabled = true;
    try { const r = await post(c, u, body, { ok, to: o.to, rel, cls: 1 }); if (o.done) await o.done(r); }
    catch (e) { msg(c, `操作失败：${eTxt(e)}`, 'danger'); b.disabled = false; }
  }, 'btn btn-danger');
  modal(c, t, al('warn', '请确认', m), mf(c, b));
}

const delB = (c, nm, u, b, rel, o = {}) => aBtn(c, o.lb || '删除', () => cPost(c, o.t || '确认删除', o.m || `确定删除「${nm}」？`, u, b, o.ok || `已删除 ${nm}`, rel, o), { cls: DNG });
const busy = (c, fn, dis) => async (ev) => {
  const b = ev?.currentTarget; if (b) b.disabled = true;
  try { await fn(b); } catch (e) { msg(c, eTxt(e), 'danger'); if (b) b.disabled = isRep(c) || Boolean(dis?.()); }
};

// --- Validators & Utilities ---

const isV4 = (s) => /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(tr(s));
const v4U = (s) => tr(s).split('.').reduce((a, b) => ((a << 8) | Number(b)) >>> 0, 0);
const uV4 = (n) => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
const maskBits = (m) => { if (!isV4(m)) return 0; let u = v4U(m), i = (~u) >>> 0, b = 0; if (!u || ((i & (i + 1)) >>> 0)) return 0; while (u) { b += u & 1; u >>>= 1; } return b; };
const isHostV4 = (ip, m) => { const b = maskBits(m), f = Number(tr(ip).split('.')[0]); if (!isV4(ip) || !b || b >= 31 || !f || f === 127 || f >= 224) return false; const u = v4U(ip), k = v4U(m), n = (u & k) >>> 0; return u !== n && u !== ((n | ((~k) >>> 0)) >>> 0); };
const isV6 = (raw) => { const s = tr(raw); if (!s || !s.includes(':') || !/^[0-9a-fA-F:.]+$/.test(s) || (s.match(/::/g) || []).length > 1) return false; const p = s.split(':').filter(Boolean); return p.length <= 8 && p.every((x) => /^[0-9a-fA-F]{1,4}$/.test(x) || isV4(x)); };
const isCidr = (raw, fn, mx) => { const s = tr(raw), i = s.indexOf('/'); if (i < 0) return fn(s); const p = s.slice(i + 1); return fn(s.slice(0, i)) && /^\d{1,3}$/.test(p) && Number(p) <= mx; };
const isMac = (s) => /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(tr(s));
const isUci = (s) => /^[a-zA-Z0-9_]{1,64}$/.test(tr(s));
const isHost = (s) => /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(tr(s));
const isDom = (s) => { const t = tr(s); return Boolean(t) && t.length <= 253 && t.split('.').every(isHost); };
const isDns = (raw) => {
  let s = tr(raw);
  if (!s || s.length > 128 || /[\s'"`$;|&\\<>]/.test(s)) return false;
  if (s.startsWith('/')) { const j = s.lastIndexOf('/'); if (j <= 1 || j >= s.length - 1 || !s.slice(1, j).split('/').every((d) => !d || isDom(d))) return false; s = s.slice(j + 1); }
  const k = s.lastIndexOf('#');
  if (k >= 0) { const p = s.slice(k + 1); if (!/^\d{1,5}$/.test(p) || Number(p) < 1 || Number(p) > 65535) return false; s = s.slice(0, k); }
  const h0 = s.replace(/^\[|\]$/g, '');
  return isV4(h0) || isV6(h0);
};
const isLease = (s) => { const t = lo(s); if (t === 'infinite') return true; const m = t.match(/^(\d+)([smhdw])?$/); return Boolean(m && Number(m[1]) > 0); };
const fmtRem = (e) => { if (e === 0 || e === '0') return '永久'; const n = Number(e || 0); if (!n) return '--'; const d = n - Math.floor(Date.now() / 1000); return d <= 0 ? '已过期' : fmtDuration(d); };
const pfx = (ip) => (isV4(ip) ? ip : '192.168.10.1').replace(/\.\d+$/, '');
const poolRng = (ip, s, l) => { const a = Number(s || 100), b = Number(l || 150), n = (v4U(isV4(ip) ? ip : '192.168.10.1') & 0xffffff00) >>> 0; return a > 0 && b > 0 ? `${uV4(n + Math.min(254, a))} – ${uV4(n + Math.min(254, a + b - 1))}` : `${pfx(ip)}.x`; };
const getMacs = (e) => (arr(e?.macs).length ? e.macs : tr(e?.mac).split(/[\s,]+/)).map(up).filter(Boolean);
const isWhole = (d) => lo(d?.type) === 'disk' || /^\/dev\/(sd[a-z]|nvme\d+n\d+|mmcblk\d+)$/.test(tr(d?.device));
const smartDev = (s) => (tr(s).match(/^(\/dev\/(?:sd[a-z]|nvme\d+n\d+))/) || [])[1] || '';
const canFmt = (d) => Boolean(d && !d.mounted && /^\/dev\/(sd[a-z][0-9]+|nvme[0-9]+n[0-9]+p[0-9]+)$/.test(tr(d.device)));

async function upBin(c, u, f, ms = 60000) {
  if (isRep(c)) throw new Error('回放态只读');
  if (typeof fetch !== 'function') throw new Error('不支持上传');
  const csrf = c.api?.getCsrf?.() || c.store?.getState?.()?.auth?.csrfToken || '';
  const ct = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const tm = ct && ms > 0 ? setTimeout(() => ct.abort(), ms) : null;
  let r;
  try { r = await fetch(u, { method: 'POST', credentials: 'same-origin', body: f, signal: ct?.signal, headers: { Accept: 'application/json', 'Content-Type': 'application/octet-stream', 'X-Ferro-View-Mode': 'live', ...(csrf ? { 'X-Ferro-CSRF': csrf } : {}) } }); }
  catch (e) { if (tm) clearTimeout(tm); throw e?.name === 'AbortError' ? new Error(`上传超时 (${ms}ms)`) : e; }
  if (tm) clearTimeout(tm);
  const t = await r.text(); let d = null;
  if (t) { try { d = JSON.parse(t); } catch (_) { d = { raw: t }; } }
  if (!r.ok) throw new Error(d?.message || d?.error || `HTTP ${r.status}`);
  return chkOp(d || { ok: true }, '上传失败');
}

// ============================================================================
// 1. DHCP, Static Bindings & Neighbors
// ============================================================================
async function renderDhcp(c, rel, vs) {
  const d = await c.api.get(API.dhcp), pools = arr(d.pools), leases = arr(d.leases), statics = arr(d.static_leases), neighs = arr(d.neighbors);
  const lanIp = isV4(d.lan_ip) ? d.lan_ip : '192.168.10.1', pf = pfx(lanIp);
  const byMac = new Map(), byIp = new Map();
  for (const s of statics) { for (const m of getMacs(s)) byMac.set(lo(m), s); if (s.ip) byIp.set(tr(s.ip), s); }
  const pFl = (r) => (Array.isArray(r) ? r : tr(r).split(/[\s,]+/)).map(tr).filter(Boolean);
  const isWan = (p) => /^wan/i.test(tr(p?.interface || p?.name));
  const pV6 = (p) => ({ w: isWan(p) && Boolean(p.ignore), v6: p.dhcpv6 || 'disabled', ra: p.ra || 'disabled', ndp: p.ndp || 'disabled' });

  function openPool(p) {
    if (!gW(c)) return;
    const v = pV6(p), sI = num(p.start ?? 100, 1, 254), lI = num(p.limit ?? 150, 1, 253), lsI = inp(p.leasetime || '12h', '12h');
    const ms = [['server', '服务器'], ['relay', '中继'], ['hybrid', '混合'], ['disabled', '关闭']];
    const v6S = so(ms, v.v6), raS = so(ms, v.ra), ndpS = so([ms[3], ms[1], ms[2]], v.ndp);
    const defS = so([['0', '有前缀通告'], ['1', '无前缀通告'], ['2', '强制默认路由']], String(p.ra_default ?? '0'));
    const orig = pFl(p.ra_flags), exF = orig.filter((f) => f !== 'managed-config' && f !== 'other-config');
    const slC = chk(asB(p.ra_slaac, !v.w)), mC = chk(orig.includes('managed-config')), oC = chk(orig.includes('other-config')), enC = chk(!p.ignore);

    const sv = mSave(c, '保存', () => {
      const s = Number(sI.value), l = Number(lI.value), lt = tr(lsI.value);
      if (!Number.isInteger(s) || s < 1 || s > 254 || !Number.isInteger(l) || l < 1 || s + l > 255 || !isLease(lt)) { msg(c, '范围或租约无效', 'warn'); return null; }
      const nm = p.name && !tr(p.name).startsWith('@') ? p.name : (p.interface || 'lan');
      return {
        u: API.dhcp, ok: `${p.interface || nm} 地址池已更新`,
        b: { action: 'edit_pool', name: nm, interface: p.interface || nm, start: String(s), limit: String(l), leasetime: lt, dhcpv6: v6S.value, ra: raS.value, ndp: ndpS.value, ra_slaac: slC.checked, ra_default: defS.value, ra_flags: [...exF, ...(mC.checked ? ['managed-config'] : []), ...(oC.checked ? ['other-config'] : [])], ignore: !enC.checked },
      };
    }, rel);
    modal(c, `地址池 — ${p.interface || p.name}`, st(
      isWan(p) ? al('warn', 'WAN 接口', '外网口应保持 DHCP 与 RA 关闭。') : null,
      sw('启用 DHCPv4', '分配 IPv4 地址', enC),
      gr(fi('起始偏移', sI, `${pf}.x`), fi('最大分配数', lI), fi('租约时长', lsI)),
      det('IPv6 / RA / NDP', st(gr(fi('DHCPv6', v6S), fi('RA', raS), fi('NDP', ndpS), fi('默认路由', defS)), sw('SLAAC', '无状态分配', slC), sw('RA M 标志', '有状态地址', mC), sw('RA O 标志', '辅助配置', oC)))
    ), mf(c, sv));
  }

  function openStatic(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex), macs = getMacs(ex);
    const nI = inp(ex?.name || '', 'home-nas'), mI = inp(macs[0] || ex?.mac || '', 'AA:BB:CC:DD:EE:FF'), ipI = inp(ex?.ip || '', `${pf}.50`), hI = inp(ex?.hostid || '', 'Hex 后缀');
    const sv = mSave(c, ed ? '保存修改' : '添加绑定', () => {
      const mac = up(mI.value).replace(/-/g, ':'), ip = tr(ipI.value), hostid = tr(hI.value), name = tr(nI.value) || `host-${ip.split('.').pop() || '1'}`;
      if (!isMac(mac) || !isV4(ip) || !isHost(name) || (hostid && !/^[0-9a-fA-F]{1,16}$/.test(hostid))) { msg(c, '绑定参数格式无效', 'warn'); return null; }
      const oldL = lo(macs[0] || ex?.mac), mh = byMac.get(lo(mac)), ih = byIp.get(ip);
      if (mh && (!ed || lo(mac) !== oldL)) { msg(c, `MAC ${mac} 已绑定至 ${mh.ip}`, 'warn'); return null; }
      if (ih && (!ed || (ex?.ip !== ip && ih.id !== ex?.id))) { msg(c, `IP ${ip} 已被占用`, 'warn'); return null; }
      const b = { action: ed ? 'edit_static' : 'add_static', name, mac, old_mac: ed ? (macs[0] || ex?.mac || mac) : mac, ip, hostid };
      if (ed && ex?.id) b.id = ex.id;
      if (ed && ex?.hostid && !hostid) b.clear_hostid = true;
      return { u: API.dhcp, b, ok: `绑定 ${ip} 已保存` };
    }, rel);
    modal(c, ed ? `编辑绑定 — ${ex.name || ex.ip}` : '新增静态绑定', st(
      !ed ? pills(leases.slice(0, 8).map((l) => [`${l.hostname || l.ip} (${l.ip})`, l]), (l) => { nI.value = tr(l.hostname).replace(/[^a-zA-Z0-9-]/g, '') || `host-${tr(l.ip).split('.').pop() || '1'}`; mI.value = up(l.mac); ipI.value = l.ip || ''; }) : null,
      macs.length > 1 ? al('info', '多 MAC 记录', `原含 ${macs.join(', ')}，保存更新为主 MAC。`) : null,
      gr(fi('主机名', nI), fi('MAC', mI), fi('固定 IPv4', ipI), fi('IPv6 后缀', hI))
    ), mf(c, sv));
  }

  const qPin = (l) => busy(c, async () => {
    const ip = tr(l.ip), mac = up(l.mac), hit = byIp.get(ip);
    if (hit && !getMacs(hit).includes(mac)) return msg(c, `IP ${ip} 已占用`, 'warn');
    const cn = tr(l.hostname).replace(/[^a-zA-Z0-9-]/g, '');
    await post(c, API.dhcp, { action: 'add_static', name: isHost(cn) ? cn : `host-${ip.split('.').pop() || 'dev'}`, mac, ip }, { ok: `已固定 ${ip}`, rel });
  });

  const lanP = pools.find((p) => lo(p.interface || p.name) === 'lan') || pools[0];
  if (!['leases', 'static', 'neighbors'].includes(vs.dTab)) vs.dTab = 'leases';
  let famF = vs.nFam || 'all';
  const qI = inp(vs.dQ || '', '搜索主机名、IP 或 MAC…', { type: 'search' }, 'input filter-input'), tH = h('div'), nH = h('div'), tbH = h('div');

  function paint() {
    const tab = vs.dTab, q = lo(qI.value); vs.dQ = qI.value;
    clearEl(tH); tH.appendChild(tabs([{ id: 'leases', label: `活跃租约 (${leases.length})` }, { id: 'static', label: `静态绑定 (${statics.length})` }, { id: 'neighbors', label: `ARP / NDP 邻居 (${neighs.length})` }], tab, (id) => { vs.dTab = id; paint(); }));
    clearEl(nH); if (tab === 'neighbors') nH.appendChild(pills([['全部', 'all', famF === 'all'], ['IPv4', 'ipv4', famF === 'ipv4'], ['IPv6', 'ipv6', famF === 'ipv6']], (k) => { famF = vs.nFam = k; paint(); }));
    clearEl(tbH);
    if (tab === 'leases') {
      tbH.appendChild(tbl([
        ['hostname', '设备', (r) => h('strong', null, r.hostname || '未命名')], ['ip', 'IP', 1], ['mac', 'MAC', 1, (r) => up(r.mac) || '--'], ['expiry', '剩余租期', 1, (r) => fmtRem(r.expiry)],
        ['_ops', '绑定', 2, (r) => { const b = byMac.get(lo(r.mac)); return b ? (b.ip && b.ip !== r.ip ? bg('warn', `待续租 → ${b.ip}`) : bg('ok', '已固定')) : aBtn(c, '固定 IP', qPin(r)); }],
      ], q ? leases.filter((l) => lo(`${l.hostname || ''} ${l.ip || ''} ${l.mac || ''}`).includes(q)) : leases));
    } else if (tab === 'static') {
      tbH.appendChild(tbl([
        ['name', '主机名', (r) => mn(r.name || '--', 1)], ['mac', 'MAC', 1, (r) => getMacs(r).join(', ') || '--'], ['ip', '固定 IPv4', 1], ['hostid', 'IPv6 后缀', 1, (r) => r.hostid || '--'],
        ['_ops', '操作', 2, (r) => re(aBtn(c, '编辑', () => openStatic(r)), delB(c, r.name || r.ip, API.dhcp, { action: 'delete_static', id: r.id || '', mac: r.mac, ip: r.ip, name: r.name }, rel))],
      ], q ? statics.filter((s) => lo(`${s.name || ''} ${s.ip || ''} ${getMacs(s).join(' ')} ${s.hostid || ''}`).includes(q)) : statics));
    } else {
      tbH.appendChild(tbl([
        ['ip', 'IP', 1], ['mac', 'MAC', 1, (r) => up(r.mac) || '--'], ['device', '接口', 1],
        ['family', '协议', (r) => { const v = lo(r.family) === 'ipv6' || tr(r.ip).includes(':'); return bg(v ? 'info' : 'muted', v ? 'IPv6' : 'IPv4'); }],
        ['state', '状态', (r) => bg(r.state === 'REACHABLE' ? 'ok' : r.state === 'STALE' ? 'warn' : 'muted', r.state || '--')],
      ], neighs.filter((n) => (famF === 'all' || (lo(n.family) || (tr(n.ip).includes(':') ? 'ipv6' : 'ipv4')) === famF) && (!q || lo(`${n.ip || ''} ${n.mac || ''} ${n.device || ''} ${n.state || ''}`).includes(q)))));
    }
  }
  on(qI, 'input', paint); paint();

  const lanTile = h('div', { class: 'stat-tile stat-info' },
    h('div', { class: 'stat-label' }, 'LAN 范围'),
    h('div', { class: 'svc-kpi-val-compact mono' }, lanP ? poolRng(lanIp, lanP.start, lanP.limit) : `${pf}.100 – ${pf}.249`),
    h('div', { class: 'stat-sub' }, `活跃租约 ${leases.length}`));

  return st(
    el('div', 'svc-kpi-grid', lanTile, tile('静态绑定', String(statics.length), '固定预留', 'ok'), tile('ARP / NDP 邻居', String(neighs.length), '内核快照', 'neutral')),
    card('DHCP 地址池', bg('muted', `${pools.length} 接口`), bt('刷新', rel), tbl([
      ['interface', '接口', (r) => mn(r.interface || r.name, 1)],
      ['start', 'IPv4 范围', 1, (r) => r.ignore ? '不分配' : `${r.start ?? 100} 起 · ${r.limit ?? 150} 台`],
      ['leasetime', '租期', 1, (r) => r.ignore ? '--' : (r.leasetime || '12h')],
      ['dhcpv6', 'IPv6 (DHCPv6/RA/NDP)', 1, (r) => {
        const v = pV6(r); if (v.v6 === 'disabled' && v.ra === 'disabled' && v.ndp === 'disabled') return v.w ? '已关闭 (WAN)' : '已关闭';
        const fl = pFl(r.ra_flags).map((f) => f === 'managed-config' ? 'M' : f === 'other-config' ? 'O' : f);
        return `${v.v6}/${v.ra}/${v.ndp} (${[asB(r.ra_slaac, !v.w) ? 'SLAAC' : '关SLAAC', ...(fl.length ? [fl.join('+')] : [])].join(', ')})`;
      }],
      ['ignore', '状态', (r) => onBg(!r.ignore)],
      ['_ops', '操作', 2, (r) => aBtn(c, '配置', () => openPool(r))],
    ], pools)),
    card('租约、绑定与邻居', null, aBtn(c, '+ 新增静态绑定', () => openStatic(null), { cls: PRI }), el('div', 'spread', tH, qI), nH, tbH)
  );
}

// ============================================================================
// 2. DNS Strategy & Local Hosts (A / AAAA)
// ============================================================================
async function renderDns(c, rel) {
  const d = await c.api.get(API.dns);
  let hosts = [...arr(d.hosts || d.custom_hosts || d.domains)], srvs = [...arr(d.servers)], dnsDirty = false;
  const csI = num(d.cachesize ?? 1500, 0, 50000), nrC = chk(asB(d.noresolv)), rbC = chk(d.rebind_protection !== false);
  const newI = inp('', '223.5.5.5 或 1.1.1.1#53，回车添加'), sH = rw();

  function paintS() {
    clearEl(sH);
    if (!srvs.length) { sH.appendChild(mt(nrC.checked ? '已忽略运营商 DNS，请添加上游。' : '自动使用宽带 DNS。')); return; }
    for (const s of srvs) {
      sH.appendChild(h('span', { class: 'svc-chip mono' }, s, bt('×', () => {
        if (!gW(c)) return;
        srvs = srvs.filter((x) => x !== s); dnsDirty = true;
        if (!srvs.length && nrC.checked) { nrC.checked = false; msg(c, '已自动取消忽略运营商 DNS'); }
        paintS();
      }, 'svc-chip-x', { disabled: isRep(c), 'data-mutates-hw': 'true', 'aria-label': `移除 ${s}` })));
    }
  }
  on(nrC, 'change', paintS); paintS();

  function addS(v) {
    if (!gW(c)) return false;
    const x = tr(v); if (!x) return false;
    if (!isDns(x)) { msg(c, `上游 DNS「${x}」格式无效`, 'warn'); return false; }
    if (srvs.includes(x)) { newI.value = ''; return false; }
    srvs = [...srvs, x]; dnsDirty = true; newI.value = ''; paintS(); return true;
  }
  on(newI, 'keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addS(newI.value); } });

  const ovrC = d.managed_by ? chk(false) : null;
  const svB = aBtn(c, '保存 DNS 策略', null, { type: 'submit', cls: 'btn btn-primary' });
  const form = h('form', {
    class: 'stack',
    onSubmit: async (ev) => {
      ev.preventDefault(); if (!gW(c)) return;
      const p = tr(newI.value); if (p && !addS(p) && !srvs.includes(p)) return;
      const cs = Number(csI.value);
      if (srvs.some((s) => !isDns(s)) || !Number.isInteger(cs) || cs < 0 || cs > 50000) return msg(c, 'DNS 参数无效', 'warn');
      if (nrC.checked && !srvs.some((s) => !s.startsWith('/'))) return msg(c, '开启忽略运营商 DNS 须至少配置一个全局上游', 'warn');
      if (d.managed_by && !ovrC?.checked) return msg(c, `DNS 当前由 ${d.managed_by} 接管，请先勾选确认覆盖`, 'warn');
      svB.disabled = true;
      try { await post(c, API.dns, { action: 'update_dns', cachesize: String(cs), noresolv: nrC.checked, rebind_protection: rbC.checked, servers: srvs, ...(d.managed_by ? { force_override: true } : {}) }, { ok: 'DNS 已生效', rel }); }
      catch (e) { msg(c, eTxt(e), 'danger'); } finally { svB.disabled = isRep(c); }
    },
  },
    d.managed_by ? al('info', `DNS 由 ${d.managed_by} 接管`, '修改上游前请确认分流链路，并勾选下方确认覆盖。') : null,
    sH, el('div', 'svc-inline-bar', newI, aBtn(c, '+ 添加', () => addS(newI.value))),
    pills(DNS_PRE.map(([l, ip]) => [`+ ${l}`, ip]), addS, { disabled: isRep(c), 'data-mutates-hw': 'true' }),
    sw('忽略运营商 DNS (noresolv)', '仅转发自定义全局上游', nrC),
    ovrC ? sw(`确认覆盖 ${d.managed_by} 策略`, '强制写入 custom upstream', ovrC) : null,
    det('缓存与安全', st(gr(fi('缓存数', csI)), sw('防 DNS 重绑定', '拦截内网异常响应', rbC))),
    re(svB)
  );

  const hB = bg('muted', `${hosts.length} 条`), hH = h('div');
  const relH = async () => { const l = await c.api.get(API.dns); hosts = [...arr(l.hosts || l.custom_hosts || l.domains)]; paintH(); };
  function openH(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex), dI = inp(ex?.domain || ex?.name || '', 'nas.lan'), iI = inp(ex?.ip || '', '192.168.10.10 / fd00::10');
    const sv = mSave(c, ed ? '保存解析' : '添加解析', () => {
      const domain = lo(dI.value), ip = tr(iI.value);
      if (!isDom(domain) || (!isV4(ip) && !isV6(ip))) { msg(c, '域名或 IP 无效', 'warn'); return null; }
      const dup = hosts.find((r) => lo(r.domain || r.name) === domain && lo(r.ip) === lo(ip));
      if (dup && (!ed || dup !== ex)) { msg(c, '记录已存在', 'warn'); return null; }
      return { u: API.dns, ok: `${domain} → ${ip} 已保存`, rel: relH, b: ed ? { action: 'edit_host', id: ex.id || '', old_domain: ex.domain || ex.name || '', old_ip: ex.ip || '', domain, ip } : { action: 'add_host', domain, ip } };
    }, relH);
    modal(c, ed ? `编辑解析 — ${ex.domain || ex.name}` : '添加解析 (A/AAAA)', gr(fi('域名', dI), fi('目标 IP', iI)), mf(c, sv));
  }
  function paintH() {
    hB.textContent = `${hosts.length} 条`; clearEl(hH);
    hH.appendChild(tbl([
      ['domain', '域名', 1, (r) => mn(r.domain || r.name || '--', 1)], ['ip', '目标 IP', 1],
      ['_t', '类型', (r) => { const v = tr(r.ip).includes(':'); return bg(v ? 'info' : 'muted', v ? 'AAAA' : 'A'); }],
      ['_ops', '操作', 2, (r) => re(aBtn(c, '编辑', () => openH(r)), delB(c, r.domain || r.name, API.dns, { action: 'delete_host', id: r.id || '', domain: r.domain || r.name, ip: r.ip }, relH))],
    ], hosts));
  }
  paintH();

  const node = st(
    card('上游 DNS 与策略', bg(srvs.length ? 'info' : 'muted', srvs.length ? `${srvs.length} 上游` : '自动'), bt('刷新', rel), form),
    card('本地域名解析 (Hosts)', hB, aBtn(c, '+ 添加解析', () => openH(null), { cls: PRI }), hH)
  );
  node._sseBusy = () => dnsDirty;
  return node;
}

const isVirtPort = (p) => {
  if (typeof p?.is_virtual === 'boolean') return p.is_virtual;
  const n = lo(p?.name);
  return n === 'lo' || /^(br-|ip6?tnl|gre|gretap|erspan|sit|tun|tap|wg|veth|docker|ifb|teql|dummy|ip_vti|ip6_vti|xfrm|miireg|bond|pppoe-|ppp\d|zte-mld)/.test(n);
};
const fmtPortSpeed = (p) => {
  const raw = tr(p?.speed);
  const n = raw !== '' && !Number.isNaN(Number(raw)) ? Number(raw) : NaN;
  const upSt = lo(p?.operstate) === 'up';
  if (Number.isFinite(n) && n > 0 && n < 1000000) {
    return n >= 10000 ? `${(n / 1000).toFixed(0)} Gbps` : n >= 2500 ? `${(n / 1000).toFixed(1).replace(/\.0$/, '')} Gbps` : n >= 1000 ? '1 Gbps' : `${n} Mbps`;
  }
  if (raw && raw !== '-1' && !/^-\d+/.test(raw) && !Number.isFinite(n)) return raw;
  return upSt ? '--' : '未连接';
};
const portStateBdg = (p) => {
  const s = lo(p?.operstate);
  if (s === 'up') return bg('ok', '已连接');
  if (s === 'down') return bg('muted', '未连接');
  if (s === 'dormant') return bg('warn', '休眠');
  if (s === 'unknown' && isVirtPort(p)) return bg('info', '虚拟就绪');
  return bg('muted', p?.operstate || '未知');
};

// ============================================================================
// 3. LAN Addressing & Static / Kernel Routes
// ============================================================================
async function renderLan(c, rel, vs, openPorts = false) {
  const [[lOk, lanV], [rOk, rtV], [iOk, ifV], [nOk, npV]] = await getAll(c, API.lan, API.rt, API.ifs, API.np);
  const lan = lOk && isV4(lanV.ipaddr) ? lanV : null, rt = rOk ? rtV : {};
  const ifs = iOk ? arr(ifV.interfaces).filter((i) => i?.name && i.name !== 'loopback') : [];
  const raw6 = lan && Object.prototype.hasOwnProperty.call(lan, 'ip6assign') ? tr(lan.ip6assign) : tr(ifs.find((i) => i.name === 'lan')?.ip6assign);
  const ip6 = !raw6 || raw6 === '0' || raw6 === 'disabled' ? '' : raw6;
  const k4 = arr(rt.routes), k6 = arr(rt.kernel_routes6 || rt.routes6_kernel), allS = arr(rt.static_routes);
  const isV6R = (r) => lo(r.family) === 'ipv6' || tr(r.target || r.destination).includes(':');
  const s4 = allS.filter((r) => !isV6R(r)), s6 = Array.isArray(rt.static_routes6 || rt.routes6 || lan?.routes6) ? (rt.static_routes6 || rt.routes6 || lan?.routes6) : allS.filter(isV6R);
  const netPorts = nOk ? arr(npV.ports) : [];
  const physPorts = netPorts.filter((p) => !isVirtPort(p));
  const virtPorts = netPorts.filter((p) => isVirtPort(p));
  if (!['phys', 'virt', 'all'].includes(vs.pGrp)) vs.pGrp = physPorts.length ? 'phys' : 'all';
  if (vs.pGrp === 'phys' && !physPorts.length && netPorts.length) vs.pGrp = 'all';
  const pF = h('div'), pTb = h('div');
  function paintPorts() {
    clearEl(pF);
    if (netPorts.length) {
      pF.appendChild(pills([
        [`物理端口 (${physPorts.length})`, 'phys', vs.pGrp === 'phys'],
        [`虚拟 / 隧道 (${virtPorts.length})`, 'virt', vs.pGrp === 'virt'],
        [`全部 (${netPorts.length})`, 'all', vs.pGrp === 'all'],
      ], (k) => { vs.pGrp = k; paintPorts(); }));
    }
    const rows = vs.pGrp === 'phys' ? physPorts : vs.pGrp === 'virt' ? virtPorts : netPorts;
    clearEl(pTb);
    pTb.appendChild(tbl([
      ['name', '接口', (r) => rw(mn(r.name || '--', 1), isVirtPort(r) ? bg('muted', '虚拟') : null)],
      ['operstate', '状态', (r) => portStateBdg(r)],
      ['speed', '速率', 1, (r) => fmtPortSpeed(r)],
      ['mtu', 'MTU', 1, (r) => r.mtu || '--'],
      ['address', 'MAC 地址', 1, (r) => up(r.address) || '--'],
    ], rows, vs.pGrp === 'virt' ? '暂无虚拟 / 隧道接口' : '暂无网口设备'));
  }
  if (nOk) paintPorts();
  const physUp = physPorts.filter((p) => lo(p.operstate) === 'up').length;

  function openLan() {
    if (!gW(c) || !lan) return;
    const ipI = inp(lan.ipaddr, '192.168.10.1'), mI = inp(lan.netmask || '255.255.255.0', '255.255.255.0');
    const v6S = so([['60', '/60'], ['64', '/64'], ['56', '/56'], ['48', '/48'], ['62', '/62'], ['disabled', '禁用']], ip6 || 'disabled', null, (v) => `/${v}`);
    let nIp = lan.ipaddr;
    const sv = mSave(c, '保存并应用', () => {
      const ipaddr = tr(ipI.value), netmask = tr(mI.value), ip6assign = v6S.value === 'disabled' ? '' : v6S.value;
      if (!isHostV4(ipaddr, netmask)) { msg(c, '管理 IPv4 或连续掩码无效', 'warn'); return null; }
      nIp = ipaddr; const chg = ipaddr !== lan.ipaddr;
      return {
        u: API.rt, b: { action: 'edit_lan', ipaddr, netmask, ip6assign }, ok: chg ? null : `LAN 已保存 (${ipaddr})`, rel: chg ? null : rel,
        done: async (r) => {
          const tx = normalizeTxPayload(r);
          const rem = isTxPending(tx) ? (tx.deadline_remaining_s || 90) : 90;
          if (isTxPending(tx)) {
            msg(c, `LAN 配置已应用，请在 ${rem} 秒内确认保留，超时自动回滚`, 'warn');
          }
          if (!chg) return rel();
          if (r?.applied_live === false) { okMsg(c, r, `LAN 已暂存为 ${nIp}`); return rel(); }
          const L = loc();
          const u = tx?.redirect_url || `${L.protocol === 'https:' ? 'https:' : 'http:'}//${nIp}${L.port ? `:${L.port}` : ''}/#services/lan`;
          modal(c, '管理地址已变更', st(al('info', `已变更为 ${nIp}`, `网络重载后请访问新地址，并在顶部横幅确认保留（${rem} 秒超时自动回滚）。`), mn(u, 1)), rw(bt('关闭', () => c.store.closeModal(), 'btn'), h('a', { class: 'btn btn-primary', href: u }, '前往新地址 ↗')));
        },
      };
    }, rel);
    modal(c, '修改局域网 IP', st(al('warn', '将重载网络（90s 自动回滚）', `当前 ${lan.ipaddr}`), gr(fi('管理 IPv4', ipI), fi('掩码', mI), fi('IPv6 前缀', v6S))), mf(c, sv));
  }

  const ifOps = ifs.length ? ifs.map((i) => [i.name, `${i.name}${i.proto ? ` (${i.proto})` : ''}`]) : [['lan', 'lan'], ['wan', 'wan'], ['wan6', 'wan6']];
  if (!['ipv4', 'ipv6'].includes(vs.rFam)) vs.rFam = 'ipv4';
  const rT = h('div'), rTb = h('div');

  function openRt(fam = vs.rFam) {
    if (!gW(c)) return;
    const fS = so([['ipv4', 'IPv4'], ['ipv6', 'IPv6']], fam);
    const ifS = so(ifOps, fam === 'ipv6' && ifOps.some(([k]) => k === 'wan6') ? 'wan6' : ifOps.some(([k]) => k === 'lan') ? 'lan' : ifOps[0][0]);
    const tI = inp('', fam === 'ipv6' ? 'fd00:10::/48' : '10.10.0.0/16'), mI = inp('255.255.255.0', '255.255.255.0'), mBox = fi('掩码（无 / 生效）', mI);
    if (fam === 'ipv6') mBox.style.display = 'none';
    const gI = inp('', fam === 'ipv6' ? 'fe80::1' : `${pfx(lan?.ipaddr)}.254`), mtI = num(10, 0, 9999);
    on(fS, 'change', () => { mBox.style.display = fS.value === 'ipv6' ? 'none' : ''; });
    const sv = mSave(c, '添加路由', () => {
      const v6 = fS.value === 'ipv6', target = tr(tI.value), gateway = tr(gI.value), mask = tr(mI.value), metric = Number(mtI.value === '' ? 10 : mtI.value);
      if (!Number.isInteger(metric) || metric < 0 || metric > 9999 || (v6 ? (!isCidr(target, isV6, 128) || (gateway && !isV6(gateway))) : (!isCidr(target, isV4, 32) || (!target.includes('/') && !maskBits(mask)) || (gateway && !isV4(gateway))))) { msg(c, '路由参数无效', 'warn'); return null; }
      vs.rFam = v6 ? 'ipv6' : 'ipv4';
      return { u: API.rt, ok: `路由 ${target} 已添加`, b: { action: v6 ? 'add_route6' : 'add_route', family: vs.rFam, interface: ifS.value, target, netmask: v6 || target.includes('/') ? '' : mask, gateway, metric } };
    }, rel);
    modal(c, '添加静态路由', gr(fi('协议', fS), fi('接口', ifS), fi('目标', tI), mBox, fi('下一跳', gI), fi('跃点', mtI)), mf(c, sv));
  }

  function paintRt() {
    const v6 = vs.rFam === 'ipv6';
    clearEl(rT); rT.appendChild(tabs([{ id: 'ipv4', label: `IPv4 (${s4.length})` }, { id: 'ipv6', label: `IPv6 (${s6.length})` }], vs.rFam, (id) => { vs.rFam = id; paintRt(); }));
    clearEl(rTb); rTb.appendChild(tbl([
      ['target', '目标', 1, (r) => r.target || r.destination || '--'], ...(v6 ? [] : [['netmask', '掩码', 1, (r) => r.netmask || r.mask || '--']]),
      ['gateway', '下一跳', 1, (r) => r.gateway || '--'], ['interface', '接口', 1], ['metric', '跃点', 1, (r) => String(r.metric ?? 0)],
      ['_ops', '操作', 2, (r) => delB(c, r.target || r.destination, API.rt, { action: v6 ? 'delete_route6' : 'delete_route', family: vs.rFam, id: r.id || '', target: r.target || r.destination || '', netmask: r.netmask || r.mask || '', gateway: r.gateway || '', interface: r.interface || '' }, rel)],
    ], v6 ? s6 : s4));
  }
  paintRt();

  return st(
    lan ? card('局域网 (LAN)', bg('ok', `${lan.ipaddr}/${maskBits(lan.netmask || '255.255.255.0') || 24}`), rw(bt('接口与网桥 ↗', goHash('#wan/interfaces'), GHO), aBtn(c, '修改局域网 IP', openLan)),
      kv(['桥接', lan.device || 'br-lan', 1], ['管理 IPv4', lan.ipaddr, 1], ['掩码', lan.netmask || '255.255.255.0', 1], ['IPv6 前缀', ip6 ? `/${ip6}` : '已禁用', 1]))
      : card('局域网 (LAN)', bg('danger', '读取失败'), rw(bt('重试读取', rel), bt('修改局域网 IP', null, SM, { disabled: true })), al('danger', '无法读取 LAN 配置，已锁定编辑', lOk ? '缺少有效 IPv4' : eTxt(lanV))),
    rOk ? card('静态路由', bg('muted', `${s4.length + s6.length} 条`), aBtn(c, '+ 添加静态路由', () => openRt(), { cls: PRI }), rT, rTb) : errC('静态路由', rtV, rel),
    rOk ? det(rw(h('span', null, '内核路由表'), bg('muted', `${k4.length} IPv4 · ${k6.length} IPv6`)), st(
      tbl([
        ['target', 'IPv4 目标', 1, (r) => { const t = r.target || r.destination || '0.0.0.0'; return t === '0.0.0.0' ? '默认路由' : t; }],
        ['gateway', '下一跳', 1, (r) => r.gateway && r.gateway !== '0.0.0.0' ? r.gateway : '直连'], ['netmask', '掩码', 1, (r) => r.netmask || r.mask || '--'], ['interface', '接口', 1], ['metric', '跃点', 1, (r) => String(r.metric ?? 0)],
      ], k4),
      k6.length ? tbl([
        ['target', 'IPv6 目标', 1, (r) => { const t = r.target || r.destination || '::/0'; return t === '::/0' ? '默认路由 (::/0)' : t; }],
        ['gateway', '下一跳', 1, (r) => r.gateway || '直连'], ['interface', '接口', 1], ['metric', '跃点', 1, (r) => String(r.metric ?? 0)],
      ], k6) : mt('暂无内核 IPv6 路由记录。')
    )) : null,
    nOk ? det(
      rw(h('span', null, '网口与网络设备'), bg(physUp ? 'ok' : 'muted', `物理 ${physUp}/${physPorts.length}`), virtPorts.length ? bg('muted', `虚拟 ${virtPorts.length}`) : null),
      st(pF, pTb),
      openPorts
    ) : (openPorts ? errC('网口与网络设备', npV, rel) : null)
  );
}

// ============================================================================
// 4. Access Auth — Portal & PPPoE Server
// ============================================================================
async function renderAccess(c, vs) {
  if (!['portal', 'pppoe'].includes(vs.aTab)) vs.aTab = 'portal';
  const tH = h('div'), bH = st(); let gen = 0;
  async function paint() {
    const cur = ++gen; clearEl(tH);
    c.sse?.setTopics?.([vs.aTab === 'pppoe' ? 'pppoe' : 'portal']);
    tH.appendChild(tabs([{ id: 'portal', label: '访客认证 Portal' }, { id: 'pppoe', label: 'PPPoE 拨号服务器' }], vs.aTab, (id) => { if (vs.aTab !== id) { vs.aTab = id; paint(); } }));
    try {
      const n = vs.aTab === 'pppoe' ? await renderPppoeServerTab(c, paint) : await renderPortalTab(c, paint);
      if (cur === gen) { clearEl(bH); bH.appendChild(n); }
    } catch (e) { if (cur === gen) { clearEl(bH); bH.appendChild(errC(vs.aTab === 'pppoe' ? 'PPPoE 拨号服务器' : '访客认证 Portal', e, paint)); } }
  }
  await paint();
  const node = st(tH, bH);
  node._sseBusy = () => Boolean(bH.firstChild?._sseBusy?.());
  return node;
}

// ============================================================================
// 5. DDNS, UPnP & Hardened Socat IPv4/IPv6 Port Forward
// ============================================================================
const SOCAT_PROTOS = [
  ['tcp6', 'TCP6 (IPv6 监听)'],
  ['tcp', 'TCP (IPv4/IPv6 双栈)'],
  ['tcp4', 'TCP4 (IPv4 监听)'],
  ['udp6', 'UDP6 (IPv6 监听)'],
  ['udp', 'UDP (IPv4/IPv6 双栈)'],
  ['udp4', 'UDP4 (IPv4 监听)'],
];
const fmtEp = (addr, port, fb) => {
  const a = tr(addr) || fb;
  return a.includes(':') ? `[${a}]:${port}` : `${a}:${port}`;
};

async function renderDdns(c, rel, vs) {
  if (!['ddns', 'socat'].includes(vs.ddTab)) vs.ddTab = 'ddns';
  const [[dOk, dd], [uOk, upnp], [sOk, sc]] = await getAll(c, API.ddns, API.upnp, API.sc);
  const list = dOk ? arr(dd.services || dd.entries) : [], ls = uOk ? arr(upnp.leases) : [], uOn = uOk && Boolean(upnp.enabled);

  function openDdns(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex), cur = tr(ex?.service_name || (ed ? '' : DDNS_SVCS[0][0]));
    const inList = cur && DDNS_SVCS.some(([v]) => v === cur);
    const selVal = !cur ? '__none__' : inList ? cur : '__custom__';
    const nI = inp(ex?.name || '', 'myddns_v4', { disabled: ed });
    const sS = so([...DDNS_SVCS, ['__custom__', '自定义服务商…'], ['__none__', '无服务商（自定义脚本 / URL）']], selVal);
    const scI = inp(inList ? '' : cur, '例如 afraid.org');
    const scBox = fi('自定义服务商标识', scI);
    scBox.style.display = sS.value === '__custom__' ? '' : 'none';
    on(sS, 'change', () => { scBox.style.display = sS.value === '__custom__' ? '' : 'none'; });
    const dI = inp(ex?.domain || '', 'home.example.org');
    const lhI = inp(ex?.lookup_host || ex?.domain || '', '留空默认同动态域名');
    const ipSrcS = so([['network', '接口地址 (network)'], ['web', '公网检测 (web)']], ex?.ip_source || 'network');
    const ifOps = [['wan', 'wan (IPv4)'], ['wan6', 'wan6 (IPv6)'], ['wan_6', 'wan_6 (IPv6)']];
    const curIf = ex?.interface || 'wan';
    const ifS = so(ifOps, curIf, null, (v) => v);
    const ifBox = fi('接口', ifS);
    ifBox.style.display = ipSrcS.value === 'web' ? 'none' : '';
    const v6C = chk(asB(ex?.use_ipv6, curIf === 'wan6' || curIf === 'wan_6')), httpsC = chk(asB(ex?.use_https, false)), hint = mt('');
    const sync = () => {
      ifBox.style.display = ipSrcS.value === 'web' ? 'none' : '';
      hint.textContent = v6C.checked ? 'IPv6 (AAAA) 模式。' : 'IPv4 (A) 模式；更新 IPv6 请选 wan6 或 wan_6。';
    };
    on(ipSrcS, 'change', sync);
    on(ifS, 'change', () => { v6C.checked = ifS.value === 'wan6' || ifS.value === 'wan_6'; sync(); });
    on(v6C, 'change', sync); sync();
    const uI = inp(ex?.username || '', '账号 / AK', 'input'), pI = inp('', ed && ex?.has_password ? '留空不变' : 'Token / SK', { type: 'password' }, 'input');
    const clrC = ed && ex?.has_password ? chk(false) : null, enC = chk(ex ? Boolean(ex.enabled) : true);
    const zI = inp(ex?.zone || '', '如 example.org'), lnI = inp(ex?.line || '', '如 default');
    const ttlI = inp(ex?.ttl ? String(ex.ttl) : '', '如 600', { type: 'number', min: '1', max: '86400' });
    const poI = inp(ex?.param_opt || '', '附加参数'), uuI = inp(ex?.update_url || '', 'https://.../[IP]', 'input mono');
    const usI = inp(ex?.update_script || '', '/usr/lib/ddns/update_custom.sh', 'input mono');
    const hasAdv = Boolean(ex?.zone || ex?.line || ex?.ttl || ex?.param_opt || ex?.update_url || ex?.update_script || !cur);

    const sv = mSave(c, ed ? '保存修改' : '添加 DDNS', () => {
      const name = tr(nI.value), domain = tr(dI.value), lookup_host = tr(lhI.value) || domain;
      const service_name = sS.value === '__none__' ? '' : sS.value === '__custom__' ? tr(scI.value) : sS.value;
      const zone = tr(zI.value), line = tr(lnI.value), ttl = tr(ttlI.value), param_opt = tr(poI.value);
      const update_url = tr(uuI.value), update_script = tr(usI.value);
      if ((!ed && !isUci(name)) || !domain || /\s/.test(domain) || (service_name && /\s/.test(service_name)) || (!service_name && !update_url && !update_script)) {
        msg(c, '名称（禁用 -）、域名无效，或须选择服务商 / 填写自定义脚本或 URL', 'warn'); return null;
      }
      const b = {
        action: ed ? 'edit' : 'add', name, service_name, domain, lookup_host,
        ip_source: ipSrcS.value, interface: ipSrcS.value === 'web' ? '' : ifS.value,
        use_ipv6: v6C.checked, use_https: httpsC.checked, username: tr(uI.value), enabled: enC.checked,
        zone, line, ttl, param_opt, update_url, update_script,
      };
      if (pI.value) b.password = pI.value; else if (clrC?.checked) b.clear_password = true;
      return { u: API.ddns, b, ok: `DDNS ${name} 已保存` };
    }, rel);
    modal(c, ed ? `编辑 DDNS — ${ex.name}` : '新增 DDNS', st(
      gr(fi('配置名', nI), fi('服务商', sS), scBox, fi('动态域名 (domain)', dI), fi('查询域名 (lookup_host)', lhI), fi('取址方式', ipSrcS), ifBox, fi('账号', uI), fi('密钥', pwdR(pI))),
      det('高级参数（Zone / 线路 / TTL / 自定义脚本与 URL）', gr(fi('主域 (zone)', zI), fi('线路 (line)', lnI), fi('TTL (秒)', ttlI), fi('附加参数 (param_opt)', poI), fi('自定义 URL (update_url)', uuI), fi('自定义脚本 (update_script)', usI)), hasAdv),
      sw('IPv6 (AAAA)', '选 wan6 / wan_6 自动开启', v6C), sw('启用 HTTPS (cacert)', '使用 /etc/ssl/certs 校验证书', httpsC), hint, clrC ? sw('清空密钥', '清除已存密钥', clrC) : null, sw('启用更新', '自动同步', enC)
    ), mf(c, sv));
  }

  function openSocat(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex);
    const nI = inp(ex?.name || '', '如 NAS-IPv6-Web', 'input');
    const prS = so(SOCAT_PROTOS, ex?.proto || 'tcp6');
    const laI = inp(ex?.listen_addr || '', '留空自动（:: 或 0.0.0.0）');
    const lpI = num(ex?.listen_port ?? '', 1, 65535);
    const daI = inp(ex?.dest_addr || '', '192.168.10.50 / fd00::10 / nas.lan');
    const dpI = num(ex?.dest_port ?? '', 1, 65535);
    const owC = chk(asB(ex?.open_wan, false));
    const enC = chk(ex ? asB(ex.enabled, true) : true);

    const sv = mSave(c, ed ? '保存规则' : '添加转发规则', () => {
      const name = tr(nI.value), proto = prS.value, la = tr(laI.value), da = tr(daI.value);
      const lp = Number(lpI.value), dp = Number(dpI.value);
      const nBytes = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(name).length : name.length;
      if (name && (nBytes > 64 || /[\x00-\x1f\x7f'"\\`$;|&<>]/.test(name))) { msg(c, '规则名称含非法字符或超 64 字节', 'warn'); return null; }
      if (!Number.isInteger(lp) || lp < 1 || lp > 65535 || !Number.isInteger(dp) || dp < 1 || dp > 65535) { msg(c, '监听与目标端口须为 1–65535 的整数', 'warn'); return null; }
      if (la) {
        const v4 = isV4(la), v6 = isV6(la);
        if (!v4 && !v6) { msg(c, '监听地址须留空或填有效 IPv4 / IPv6', 'warn'); return null; }
        if (v4 && (proto === 'tcp6' || proto === 'udp6')) { msg(c, 'IPv4 监听地址与 tcp6/udp6 不兼容', 'warn'); return null; }
        if (v6 && (proto === 'tcp4' || proto === 'udp4')) { msg(c, 'IPv6 监听地址与 tcp4/udp4 不兼容', 'warn'); return null; }
      }
      if (!da || /[\x00-\x1f\x7f,/;`$'\"=\s]/.test(da) || (!isV4(da) && !isV6(da) && !isDom(da))) {
        msg(c, '目标地址须为有效 IPv4、IPv6 或域名（禁止含逗号、斜杠等特殊字符）', 'warn'); return null;
      }
      const b = {
        action: ed ? 'edit' : 'add',
        ...(ed && ex?.id ? { id: ex.id } : {}),
        ...(name ? { name } : {}),
        proto, listen_addr: la, listen_port: lp, dest_addr: da, dest_port: dp,
        enabled: enC.checked, open_wan: owC.checked,
      };
      return { u: API.sc, b, ok: (r) => r?.message || `转发规则「${name || lp}」已保存` };
    }, rel);
    modal(c, ed ? `编辑端口转发 — ${ex.name || ex.id}` : '新增 IPv4/IPv6 端口转发', st(
      gr(fi('规则名称', nI), fi('监听协议', prS), fi('监听地址（可选）', laI), fi('监听端口', lpI), fi('目标地址', daI), fi('目标端口', dpI)),
      sw('自动放行 WAN 入站防火墙', '同步维护受管 ferro_socat_* 防火墙规则', owC),
      sw('启用此规则', '保存后自动同步 socat-fwd 服务', enC)
    ), mf(c, sv));
  }

  let uBusy = false;
  const togU = busy(c, async () => { if (uBusy) return; uBusy = true; try { await post(c, API.upnp, { enabled: !uOn }, { ok: uOn ? 'UPnP 已停用' : 'UPnP 已启用', rel }); } finally { uBusy = false; } }, () => upnp.installed === false);

  function buildDdnsUpnp() {
    return st(
      dOk ? card('DDNS 动态域名', bg('muted', `${list.length} 项`), aBtn(c, '+ 新增 DDNS', () => openDdns(null), { cls: PRI }),
        dd.installed === false ? al('warn', '未安装 ddns-scripts', '请先在软件商店安装。') : null,
        tbl([
          ['name', '配置名', (r) => mn(r.name || '--', 1)],
          ['service_name', '服务商', (r) => {
            const sn = tr(r.service_name);
            if (!sn) return bg('info', r.update_script ? '自定义脚本' : r.update_url ? '自定义 URL' : '自定义');
            return rw(mn(sn), bg(DDNS_BUILT_IN.has(sn) ? 'ok' : 'info', DDNS_BUILT_IN.has(sn) ? '内置' : '自定义'));
          }],
          ['domain', '域名', (r) => { const v = asB(r.use_ipv6, r.interface === 'wan6' || r.interface === 'wan_6'); return st(rw(mn(r.domain || '--'), bg(v ? 'info' : 'muted', v ? 'IPv6' : 'IPv4')), r.last_log ? mt(r.last_log) : null); }],
          ['has_password', '密钥', (r) => bg(r.has_password ? 'info' : 'muted', r.has_password ? '已配' : '未配')],
          ['enabled', '状态', (r) => onBg(r.enabled)],
          ['_ops', '操作', 2, (r) => re(aBtn(c, '更新', busy(c, () => post(c, API.ddns, { action: 'force_update', name: r.name }, { ok: `已触发 ${r.name} 更新`, rel }))), aBtn(c, '编辑', () => openDdns(r)), delB(c, r.name, API.ddns, { action: 'delete', name: r.name }, rel))],
        ], list)
      ) : errC('DDNS 动态域名', dd, rel),
      uOk ? card('UPnP 自动映射', onBg(uOn, `已开 · ${ls.length}`, '已停用'), aBtn(c, uOn ? '停用 UPnP' : '启用 UPnP', togU, { cls: uOn ? SM : PRI, dis: upnp.installed === false }),
        upnp.installed === false ? al('warn', '未安装 miniupnpd', '请先在软件商店安装。') : null,
        tbl([['proto', '协议', 1], ['ext_port', '外网口', 1], ['int_ip', '内网目标', 1, (r) => `${r.int_ip || '--'}:${r.int_port || '--'}`], ['description', '描述', (r) => r.description || '--'], ...(ls.some((l) => l.expiry) ? [['expiry', '剩余', 1, (r) => fmtRem(r.expiry)]] : [])], ls, uOn ? '暂无 UPnP 映射' : 'UPnP 已停用')
      ) : errC('UPnP 自动映射', upnp, rel)
    );
  }

  function buildSocat() {
    if (!sOk) return errC('IPv4/IPv6 端口转发 (socat)', sc, rel);
    const scMeta = sc.socat || {};
    const inst = sc.installed !== false && scMeta.installed !== false;
    const gEn = asB(sc.enabled ?? scMeta.enabled, true);
    const gRun = asB(sc.running ?? scMeta.running, false);
    const rules = arr(sc.rules);
    const enCount = rules.filter((r) => r.enabled !== false).length;
    const actN = Number(sc.active_instances ?? scMeta.active_instances ?? 0);
    const rep = isRep(c);
    const stBdg = !inst
      ? bg('warn', '未安装 socat')
      : !gEn
        ? bg('muted', '已停用')
        : gRun
          ? bg('ok', `运行中 · ${actN || enCount} 条规则`)
          : bg('info', `已启用 · ${enCount} 条规则`);

    const gSw = chk(gEn, { class: 'apple-switch', disabled: rep, 'data-mutates-hw': 'true' });
    on(gSw, 'change', async () => {
      if (!gW(c)) { gSw.checked = !gSw.checked; return; }
      gSw.disabled = true;
      try {
        await post(c, API.sc, { action: 'set_global', enabled: gSw.checked }, { ok: (r) => r?.message || (gSw.checked ? 'Socat 端口转发已启用' : 'Socat 端口转发已停用'), rel });
      } catch (e) {
        gSw.checked = !gSw.checked;
        msg(c, eTxt(e), 'danger');
        gSw.disabled = isRep(c);
      }
    });

    const jumpStore = () => {
      if (typeof c.store?.navigate === 'function') c.store.navigate('system/extensions');
      else goHash('#system/extensions')();
    };

    const scBody = rules.length ? el('div', 'svc-matrix', ...rules.map((r) => {
      const en = r.enabled !== false;
      const lEp = fmtEp(r.listen_addr, r.listen_port, lo(r.proto).includes('6') ? '::' : '0.0.0.0');
      const dEp = fmtEp(r.dest_addr, r.dest_port, '--');
      const tSw = chk(en, { class: 'apple-switch', disabled: rep, 'data-mutates-hw': 'true' });
      on(tSw, 'change', async () => {
        if (!gW(c)) { tSw.checked = !tSw.checked; return; }
        tSw.disabled = true;
        try {
          await post(c, API.sc, { action: 'toggle', id: r.id, enabled: tSw.checked }, { ok: (res) => res?.message || (tSw.checked ? '规则已启用' : '规则已停用'), rel });
        } catch (e) {
          tSw.checked = !tSw.checked;
          msg(c, eTxt(e), 'danger');
          tSw.disabled = isRep(c);
        }
      });
      return el('article', 'svc-card',
        el('div', 'svc-card-head',
          el('div', 'svc-card-title', dot(en && gEn && gRun ? 'ok' : en ? 'info' : ''), mn(r.name || r.id || '--', 1), bg(lo(r.proto).includes('6') ? 'info' : 'muted', up(r.proto || 'tcp6'))),
          tSw),
        epChip(c, [h('span', null, lEp), h('span', { class: 'ep-arrow' }, '→'), h('span', null, dEp)], `${lEp} -> ${dEp}`),
        el('div', 'svc-card-foot',
          rw(onBg(en), bg(asB(r.open_wan) ? 'warn' : 'muted', asB(r.open_wan) ? 'WAN 放行' : '仅内网')),
          el('div', 'svc-card-ops',
            aBtn(c, '编辑', () => openSocat(r)),
            delB(c, r.name || r.id, API.sc, { action: 'delete', id: r.id }, rel))));
    })) : h('div', { class: 'empty-box' }, '暂无端口转发规则');

    return cd(
      head('IPv4/IPv6 端口转发 (socat)', stBdg, rw(
        inst ? aBtn(c, '重启', busy(c, () => post(c, API.sc, { action: 'restart' }, { ok: (r) => r?.message || 'Socat 服务已重启', rel }))) : null,
        aBtn(c, '+ 新增规则', () => openSocat(null), { cls: PRI })
      ), !inst ? 'warn' : gRun ? 'ok' : gEn ? 'info' : ''),
      st(
        !inst ? el('div', 'soft-panel svc-banner-row',
          al('warn', '未安装 socat', '可先保存转发规则，前往软件商店一键安装 socat 后即自动生效。'),
          bt('去软件商店安装 ↗', jumpStore, PRI)
        ) : null,
        sw('启用 Socat 端口转发服务', '支持 IPv6 公网端口转发至内网 IPv4 / IPv6 服务（结构化校验防注入）', gSw),
        scBody
      )
    );
  }

  const tH = h('div'), pH = st();
  function paint() {
    clearEl(tH);
    tH.appendChild(tabs([
      { id: 'ddns', label: 'DDNS 与 UPnP' },
      { id: 'socat', label: 'IPv4/IPv6 端口转发 (socat)' },
    ], vs.ddTab, (id) => { vs.ddTab = id; paint(); }));
    clearEl(pH);
    pH.appendChild(vs.ddTab === 'socat' ? buildSocat() : buildDdnsUpnp());
  }
  paint();
  return st(tH, pH);
}

// ============================================================================
// 6. Storage & Sharing — 3-Tab Split (Local+SMB | Remote CIFS | File Transfer)
// ============================================================================
async function renderStorage(c, rel, vs) {
  if (!['local', 'cifs', 'transfer'].includes(vs.sTab)) vs.sTab = 'local';
  const [[sOk, d], [fOk, fV]] = await getAll(c, API.st, API.ft);
  const files = fOk ? arr(fV.files) : [], mounts = sOk ? arr(d.mounts) : [], k = (sOk && d.ksmbd) || {};
  const shares = sOk ? arr(d.shares || k.shares) : [], cifsOk = !sOk || d.cifs_supported !== false, cifs = sOk ? arr(d.cifs_mounts) : [];
  const btrfsOk = sOk && Boolean(d.btrfs_installed), kInst = k.installed !== false, kRun = asB(k.running), kEn = asB(k.enabled), rep = isRep(c);

  const mMap = new Map();
  for (const m of mounts) if (m.device) { mMap.set(m.device, m); mMap.set(tr(m.device).replace(/^\/dev\//, ''), m); }
  const disks = (sOk ? arr(d.disks || d.partitions) : []).map((x) => {
    const raw = tr(x.device || x.name), dev = raw && !raw.startsWith('/') ? `/dev/${raw}` : raw;
    const m = mMap.get(dev) || mMap.get(raw.replace(/^\/dev\//, '')), mp = x.mountpoint || x.mount_point || m?.mountpoint || '';
    return { ...x, device: dev, fstype: x.fstype || m?.fstype || '--', mountpoint: mp, mounted: asB(x.mounted, Boolean(mp)), size_bytes: x.size_bytes ?? (x.blocks_kib !== undefined ? Number(x.blocks_kib) * 1024 : undefined) };
  });
  const wholeSet = new Set(disks.filter(isWhole).map((x) => x.device)), mntSet = new Map();
  for (const x of [...mounts, ...disks.filter((z) => z.mounted)]) if (tr(x.mountpoint).startsWith('/mnt/') && !mntSet.has(x.mountpoint)) mntSet.set(x.mountpoint, x.fstype || 'fs');
  const mntL = Array.from(mntSet.entries());

  async function instBtrfs(b) {
    if (!gW(c)) return false;
    if (b) { b.disabled = true; b.textContent = '安装中…'; }
    try { await post(c, '/api/system/packages', { action: 'install', package: 'kmod-fs-btrfs,btrfs-progs', name: 'kmod-fs-btrfs,btrfs-progs' }, { ok: 'Btrfs 已安装', to: LTO, rel }); return true; }
    catch (e) { msg(c, eTxt(e), 'danger'); if (b) { b.disabled = isRep(c); b.textContent = '安装 Btrfs'; } return false; }
  }

  function openMnt(x) {
    if (!gW(c)) return;
    const mpI = inp(`/mnt/${tr(x.device || 'sda1').replace(/^\/dev\//, '')}`, '/mnt/sda1');
    const sv = mSave(c, '确认挂载', () => {
      const mountpoint = tr(mpI.value);
      if (!mountpoint.startsWith('/mnt/') || mountpoint.length <= 5 || mountpoint.includes('..')) { msg(c, '挂载点须在 /mnt/ 下且不含 ..', 'warn'); return null; }
      return { u: API.st, b: { action: 'mount', device: x.device, mountpoint }, ok: `已挂载 ${mountpoint}`, to: LTO };
    }, rel);
    modal(c, `挂载 — ${x.device}`, fi('挂载点', mpI), mf(c, sv));
  }

  function openSmart(x) {
    if (!gW(c)) return;
    const base = smartDev(x.device); if (!base) return;
    const body = st(mt(`检测 ${base} SMART…`));
    modal(c, `SMART — ${base}`, body, rw(bt('关闭', () => c.store.closeModal(), 'btn')));
    c.api.post(API.st, { action: 'smart_info', device: base }, STO).then((r) => {
      const i = { ...r, ...(r?.smart || {}) }, hl = i.health || i.health_status || (i.passed === true ? 'PASSED' : i.passed === false ? 'FAILED' : i.status || 'unknown');
      const tp = i.temperature_c ?? i.temp_c ?? i.temperature, hr = i.power_on_hours ?? i.power_on_hrs, sum = i.summary || i.raw_summary || i.output || i.raw || i.message || '';
      clearEl(body);
      body.appendChild(kv(['磁盘', i.device || base, 1], ['健康', bg(/pass|ok|healthy|正常|健康/i.test(String(hl)) || i.passed === true ? 'ok' : i.passed === false ? 'danger' : 'warn', String(hl))], ['温度', tp != null && tp !== '' ? `${tp} °C` : '--', 1], ['通电', hr != null && hr !== '' ? `${hr} h` : '--', 1]));
      if (sum) body.appendChild(h('pre', { class: 'code-block' }, String(sum)));
    }).catch((e) => { clearEl(body); body.appendChild(al('danger', 'SMART 失败', eTxt(e))); });
  }

  function openFmt(x) {
    if (!gW(c)) return;
    let busyF = false;
    const fsS = so([['exfat', 'exFAT'], ['ext4', 'ext4'], ['btrfs', btrfsOk ? 'Btrfs' : 'Btrfs（需安装）']], 'exfat'), cI = inp('', '输入 FORMAT'), bH = h('div');
    const go = bt('确认格式化', async () => {
      if (busyF || tr(cI.value) !== 'FORMAT' || (fsS.value === 'btrfs' && !btrfsOk)) return;
      busyF = true; const fs = fsS.value;
      fsS.disabled = cI.disabled = go.disabled = true; go.textContent = `格式化 ${fs} 中…`;
      try { await post(c, API.st, { action: 'format_part', device: x.device, fstype: fs, confirm: 'FORMAT' }, { ok: (r) => `${x.device} 已格式化为 ${r?.fstype || fs}`, to: LTO, rel, cls: 1 }); }
      catch (e) { busyF = fsS.disabled = cI.disabled = false; go.textContent = '确认格式化'; msg(c, `格式化失败：${eTxt(e)}`, 'danger'); sync(); }
    }, 'btn btn-danger', { disabled: true });
    function sync() {
      if (busyF) { go.disabled = true; return; }
      const need = fsS.value === 'btrfs' && !btrfsOk; go.disabled = tr(cI.value) !== 'FORMAT' || need; clearEl(bH);
      if (need) { const ib = bt('安装 Btrfs', async () => { if (await instBtrfs(ib)) c.store.closeModal(); }); bH.appendChild(el('div', 'soft-panel spread', mt('缺少 Btrfs 支持'), ib)); }
    }
    on(cI, 'input', sync); on(fsS, 'change', sync); sync();
    modal(c, `格式化 — ${x.device}`, st(al('danger', '高危：数据将清空', `${x.device} (${fmtBytes(x.size_bytes)} / ${x.fstype})`), gr(fi('文件系统', fsS), fi('输入 FORMAT', cI)), bH), mf(c, go));
  }

  function openShare(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex), nI = inp(ex?.name || '', 'Media', { disabled: ed }), pI = inp(ex?.path || mntL[0]?.[0] || '/mnt/sda1', '/mnt/sda1');
    const uI = inp(ex?.users || '', '如 root 或 alice,bob', 'input');
    const pwI = inp('', ex?.has_password ? '已设置，留空保持不变' : '留空不设密码（需先关闭访客免密）', { type: 'password', autocomplete: 'new-password' }, 'input');
    const pwWrap = pwdR(pwI), pwEyeBtn = pwWrap.children?.[1];
    const roC = chk(ex ? asB(ex.read_only) : false), gC = chk(ex ? asB(ex.guest_ok, true) : true), bC = chk(ex ? asB(ex.browseable, true) : true);
    const syncGuest = () => {
      const g = gC.checked;
      uI.disabled = g;
      pwI.disabled = g;
      if (pwEyeBtn) pwEyeBtn.disabled = g;
      if (g) pwI.value = '';
    };
    on(gC, 'change', syncGuest);
    syncGuest();
    const pwdUsers = arr(k.pwddb_users);
    const sv = mSave(c, ed ? '保存共享' : '添加共享', () => {
      const name = tr(nI.value), path = tr(pI.value), guest = gC.checked;
      const users = guest ? '' : tr(uI.value), pw = guest ? '' : pwI.value;
      if (!name || /[\/\\\s]/.test(name) || (!ed && shares.some((s) => s.name === name)) || !path.startsWith('/') || path.includes('..')) { msg(c, '共享名或路径无效', 'warn'); return null; }
      if (!guest && users) {
        const uList = users.split(',').map((s) => s.trim()).filter(Boolean);
        if (uList.length > 16 || uList.some((u) => !/^[A-Za-z0-9_.-]{1,32}$/.test(u) || u.startsWith('-') || u === '.' || u === '..')) {
          msg(c, '用户名仅限字母、数字、._-（1–32 位，不能以 - 开头）', 'warn'); return null;
        }
      }
      if (pw) {
        const pwBytes = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(pw).length : pw.length;
        if (!users) { msg(c, '设置 SMB 密码须先填写允许用户', 'warn'); return null; }
        if (pwBytes > 128 || /[\x00-\x1f\x7f]/.test(pw)) { msg(c, 'SMB 密码须 ≤ 128 字节且不含控制字符', 'warn'); return null; }
      }
      return {
        u: API.st, to: LTO, ok: `共享「${name}」已保存`,
        b: {
          action: 'add_share', name, path, read_only: roC.checked, guest_ok: guest, browseable: bC.checked, users,
          ...(pw && !guest ? { password: pw } : {}),
        },
      };
    }, rel);
    modal(c, ed ? `编辑共享 — ${ex.name}` : '添加 SMB 共享', st(
      pills(mntL.map(([mp, fs]) => [`${mp} (${fs})`, mp]), (mp) => { pI.value = mp; if (!ed && !tr(nI.value)) nI.value = mp.split('/').filter(Boolean).pop() || 'share'; }),
      gr(fi('共享名', nI), fi('路径', pI), fi('允许用户', uI, pwdUsers.length ? `已设密用户：${pwdUsers.join(', ')}` : '关闭访客免密后生效'), fi('访问密码', pwWrap)),
      sw('只读', '禁止写入', roC), sw('访客免密', '关闭需凭据', gC), sw('网络可见', '网上邻居展示', bC)
    ), mf(c, sv));
  }

  function openCifs(ex = null) {
    if (!gW(c)) return;
    const ed = Boolean(ex), used = new Set(cifs.map((z) => z.mountpoint));
    let defM = '/mnt/cifs'; for (let i = 2; !ed && used.has(defM); i++) defM = `/mnt/cifs${i}`;
    const sI = inp(ex?.server || '', '192.168.10.50'), shI = inp(ex?.share || '', 'Media'), mpI = inp(ex?.mountpoint || defM, defM);
    const uI = inp(ex?.username || '', '匿名留空', 'input'), pI = inp('', ed && ex?.has_password ? '留空不变' : '密码', { type: 'password' }, 'input'), clrC = ed && ex?.has_password ? chk(false) : null;
    const vS = so(['3.1.1', '3.0', '2.1', '2.0', '1.0'].map((v) => [v, `SMB ${v}`]), ex?.smbver || '3.0'), mS = so([['rw', '读写'], ['ro', '只读']], ex?.mode || 'rw');
    const sv = mSave(c, ed ? '保存修改' : '添加远程共享', () => {
      const server = tr(sI.value), share = tr(shI.value).replace(/^\/+/, ''), mountpoint = tr(mpI.value);
      if (!server || !share || !mountpoint.startsWith('/mnt/') || mountpoint.length <= 5 || mountpoint.includes('..') || (!ed && used.has(mountpoint))) { msg(c, '参数无效或挂载点冲突', 'warn'); return null; }
      const b = { action: 'cifs_save', server, share, mountpoint, username: tr(uI.value), smbver: vS.value, iocharset: ex?.iocharset || 'utf8', mode: mS.value };
      if (ex?.id) b.id = ex.id;
      if (pI.value) b.password = pI.value; else if (clrC?.checked) b.clear_password = true;
      return { u: API.st, b, ok: `//${server}/${share} 已保存` };
    }, rel);
    modal(c, ed ? `编辑 CIFS — //${ex.server}/${ex.share}` : '添加远程 CIFS', st(gr(fi('服务器', sI), fi('共享名', shI), fi('挂载点', mpI), fi('协议', vS), fi('权限', mS), fi('用户名', uI), fi('密码', pwdR(pI))), clrC ? sw('清空密码', '清除已存密码', clrC) : null), mf(c, sv));
  }

  function buildLocal() {
    if (!sOk) return errC('本地磁盘与 SMB', d, rel);
    const enC = chk(kEn, { disabled: rep, 'data-mutates-hw': 'true' }), dis = { disabled: rep };
    const wgI = inp(k.workgroup || 'WORKGROUP', 'WORKGROUP', dis), snI = inp(k.name || 'FerroOS', 'FerroOS', dis), dsI = inp(k.description || '', 'FerroOS SMB', dis, 'input'), ifI = inp(k.interface || 'lan', 'lan', dis);
    const svB = aBtn(c, '保存 SMB', null, { type: 'submit', cls: PRI }), host = loc().hostname || '192.168.10.1';
    const gForm = h('form', {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault(); if (!gW(c)) return; svB.disabled = true;
        try { await post(c, API.st, { action: 'set_global', enabled: enC.checked, workgroup: tr(wgI.value) || 'WORKGROUP', name: tr(snI.value) || 'FerroOS', description: tr(dsI.value), interface: tr(ifI.value) || 'lan' }, { ok: enC.checked ? 'ksmbd 已启动' : 'ksmbd 已停用', to: LTO, rel }); }
        catch (e) { msg(c, eTxt(e), 'danger'); } finally { svB.disabled = isRep(c); }
      },
    }, sw('启用 ksmbd SMB 共享', '无外接盘建议关闭省内存', enC), gr(fi('工作组', wgI), fi('服务器名', snI), fi('描述', dsI), fi('接口', ifI)), re(kRun ? aBtn(c, '重启', busy(c, () => post(c, API.st, { action: 'restart' }, { ok: 'ksmbd 已重启', to: LTO, rel }))) : null, svB));

    const totalDiskBytes = Math.max(1, ...disks.map((x) => Number(x.size_bytes || 0)));
    const diskBody = disks.length ? el('div', 'svc-matrix', ...disks.map((r) => {
      const bs = [], w = isWhole(r), b = smartDev(r.device);
      const hasPart = w && disks.some((dx) => !isWhole(dx) && tr(dx.device).startsWith(tr(r.device)));
      const allowWholeMount = w && /^\/dev\/sd[a-z]$/.test(tr(r.device)) && (r.mounted || !hasPart);
      if (!w || allowWholeMount) bs.push(r.mounted ? delB(c, r.device, API.st, { action: 'umount', device: r.device, mountpoint: r.mountpoint }, rel, { lb: '卸载', t: '卸载分区', m: `卸载「${r.device}」？`, okL: '确认卸载', ok: `已卸载 ${r.device}`, to: LTO }) : aBtn(c, '挂载', () => openMnt(r)));
      if (b && (w || !wholeSet.has(b))) bs.push(aBtn(c, 'SMART', () => openSmart(r), { cls: GHO }));
      if (!w && canFmt(r)) bs.push(aBtn(c, '格式化', () => openFmt(r), { cls: DNG }));
      const sz = Number(r.size_bytes || 0);
      const hasUsed = Number.isFinite(Number(r.used_bytes)) && sz > 0;
      const pct = hasUsed
        ? Math.min(100, Math.max(2, Math.round((Number(r.used_bytes) / sz) * 100)))
        : (sz > 0 ? Math.min(100, Math.max(6, Math.round((sz / totalDiskBytes) * 100))) : 0);
      const barTone = hasUsed ? (pct >= 90 ? 'is-danger' : pct >= 75 ? 'is-warn' : 'is-ok') : (r.mounted ? 'is-ok' : 'is-muted');
      const capText = hasUsed ? `${fmtBytes(r.used_bytes)} / ${fmtBytes(sz)} (${pct}%)` : fmtBytes(sz);
      return el('article', 'svc-card',
        el('div', 'svc-card-head',
          el('div', 'svc-card-title', dot(r.mounted ? 'ok' : ''), mn(r.device || '--', 1), w ? bg('muted', '整盘') : bg('info', r.fstype || '--')),
          onBg(r.mounted, '已挂载', '未挂载')),
        el('div', 'stor-meter',
          el('div', 'spread', h('span', { class: 't-caption t-muted' }, r.label || r.model || (w ? 'USB 存储设备' : '磁盘分区')), h('span', { class: 'mono t-caption' }, capText)),
          h('div', { class: 'stor-bar' }, h('i', { class: barTone, style: { width: `${pct}%` } }))),
        r.mountpoint ? epChip(c, r.mountpoint, r.mountpoint) : mt('未挂载'),
        el('div', 'svc-card-foot', h('span', { class: 'mono t-micro t-muted' }, r.fstype || '--'), el('div', 'svc-card-ops', ...bs)));
    })) : h('div', { class: 'empty-box' }, '未检测到 USB 磁盘');

    const shareBody = shares.length ? el('div', 'svc-matrix', ...shares.map((r) => {
      const rwLbl = asB(r.read_only) ? '只读' : '读写';
      const guest = asB(r.guest_ok, true);
      const authBdg = guest
        ? bg('muted', '免密')
        : r.has_password
          ? bg('ok', '认证 · 已设密')
          : bg('warn', '认证 · 未设密');
      const unc = `\\\\${host}\\${r.name || ''}`;
      return el('article', 'svc-card',
        el('div', 'svc-card-head',
          el('div', 'svc-card-title', dot(kRun ? 'ok' : ''), mn(r.name || '--', 1), onBg(asB(r.browseable, true), '可见', '隐藏')),
          bg(asB(r.read_only) ? 'muted' : 'info', rwLbl)),
        epChip(c, unc, unc, `已复制 ${unc}`),
        el('div', 'spread', h('span', { class: 'mono t-caption t-muted' }, r.path || '--'), rw(authBdg, !guest && r.users ? h('span', { class: 'mono t-micro t-muted' }, r.users) : null)),
        el('div', 'svc-card-foot',
          h('span', { class: 't-micro t-muted' }, guest ? '访客访问' : '凭据加密认证'),
          el('div', 'svc-card-ops', aBtn(c, '编辑', () => openShare(r)), delB(c, r.name, API.st, { action: 'del_share', name: r.name, path: r.path }, rel, { to: LTO }))));
    })) : h('div', { class: 'empty-box' }, '暂无 SMB 共享目录');

    return st(
      !kInst ? el('div', 'soft-panel svc-banner-row', al('info', '未安装 ksmbd-server', '前往软件商店安装。'), bt('软件商店 ↗', goHash('#system/extensions'))) : null,
      el('div', 'svc-kpi-grid', tile('外接磁盘', String(disks.length), `已挂载 ${mntL.length}`, disks.length ? 'ok' : 'neutral'), tile('SMB 服务', kRun ? '运行中' : '已停用', k.workgroup || 'WORKGROUP', kRun ? 'ok' : 'neutral'), tile('共享目录', String(shares.length), btrfsOk ? 'Btrfs/exFAT/ext4' : 'exFAT/ext4/NTFS3', 'info')),
      card('USB 磁盘与分区', bg('muted', `${disks.length} 项`), bt('刷新磁盘', rel), diskBody),
      card('SMB 共享目录', bg('muted', `${shares.length} 个`), aBtn(c, '+ 添加共享目录', () => openShare(null), { cls: PRI }), shareBody),
      det(rw(dot(kRun ? 'ok' : ''), h('span', null, 'SMB 全局设置 (ksmbd)'), onBg(kRun, '运行中', '已停用')), gForm, kRun || kEn)
    );
  }

  function buildCifs() {
    if (!sOk) return errC('远程 CIFS', d, rel);
    const cifsBody = cifs.length ? el('div', 'svc-matrix', ...cifs.map((r) => {
      const m = asB(r.mounted);
      const remote = `//${r.server || '--'}/${r.share || ''}`;
      return el('article', 'svc-card',
        el('div', 'svc-card-head',
          el('div', 'svc-card-title', dot(m ? 'ok' : ''), mn(remote, 1)),
          onBg(m, '已挂载', '未挂载')),
        epChip(c, [h('span', null, remote), h('span', { class: 'ep-arrow' }, '→'), h('span', null, r.mountpoint || '--')], r.mountpoint || remote),
        rw(bg('info', `SMB ${r.smbver || '3.0'}`), bg(r.mode === 'ro' ? 'muted' : 'ok', r.mode === 'ro' ? '只读' : '读写'), bg(r.has_password ? 'ok' : 'muted', `${r.username || '访客'}${r.has_password ? ' · 已设密' : ''}`)),
        el('div', 'svc-card-foot',
          h('span', { class: 'mono t-micro t-muted' }, r.iocharset || 'utf8'),
          el('div', 'svc-card-ops',
            aBtn(c, m ? '卸载' : '挂载', busy(c, () => post(c, API.st, { action: m ? 'cifs_umount' : 'cifs_mount', id: r.id, mountpoint: r.mountpoint }, { ok: `${m ? '已卸载' : '已挂载'} ${r.mountpoint}`, to: LTO, rel }), () => !m && !cifsOk), { dis: !m && !cifsOk }),
            aBtn(c, '编辑', () => openCifs(r)),
            delB(c, remote, API.st, { action: 'cifs_del', id: r.id, mountpoint: r.mountpoint }, rel, { to: LTO }))));
    })) : h('div', { class: 'empty-box' }, '暂无远程 CIFS 挂载');
    return card('远程 CIFS 挂载', bg('muted', `${cifs.length} 项`), aBtn(c, '+ 添加远程共享', () => openCifs(null), { cls: PRI }),
      !cifsOk ? al('warn', '缺少 kmod-fs-cifs', '挂载已禁用。') : null,
      cifsBody
    );
  }

  let upBusy = false, tOut = null;
  function buildTrans() {
    if (!fOk) return errC('文件传输', fV, rel);
    const out = tOut = h('pre', { class: 'code-block', style: { display: 'none' } }), fI = h('input', { type: 'file', style: { display: 'none' }, disabled: rep }), upB = aBtn(c, '上传文件', () => fI.click(), { cls: PRI });
    async function doUp(f) {
      if (!f || !gW(c)) return;
      const n = tr(f.name), sz = Number(f.size || 0);
      if (!n || n.startsWith('.') || /[\/\\]|\.\./.test(n) || sz <= 0 || sz > 16 * 1024 * 1024) return msg(c, '文件无效或超 16 MiB', 'warn');
      upBusy = true; upB.disabled = true; upB.textContent = '上传中…';
      try { okMsg(c, await upBin(c, `${API.ft}?filename=${encodeURIComponent(n)}`, f, 60000), `已上传 ${n}`); upBusy = false; await rel(); }
      catch (e) { upBusy = false; msg(c, eTxt(e), 'danger'); upB.disabled = isRep(c); upB.textContent = '上传文件'; }
    }
    on(fI, 'change', () => { const f = fI.files?.[0]; fI.value = ''; doUp(f); });
    return card('文件传输 (/tmp/upload)', bg('muted', `${files.length} 个`), rw(fI, upB),
      h('div', { class: 'soft-panel drop-zone stack', style: { cursor: rep ? 'not-allowed' : 'pointer' }, onClick: () => { if (!rep) fI.click(); }, onDragover: (e) => e.preventDefault(), onDrop: (e) => { e.preventDefault(); if (!rep && e.dataTransfer?.files?.[0]) doUp(e.dataTransfer.files[0]); } }, h('strong', null, '点击或拖拽上传'), mt('≤ 16 MiB，存至 /tmp/upload，支持安装 .apk')),
      out,
      tbl([
        ['name', '文件名', 1, (r) => rw(mn(r.name || '--', 1), (r.is_apk || /\.apk$/i.test(r.name || '')) ? bg('info', 'APK') : null)],
        ['size_bytes', '大小', 1, (r) => fmtBytes(r.size_bytes)], ['mtime_sec', '时间', 1, (r) => fmtTimestamp(r.mtime_sec, false)],
        ['_ops', '操作', 2, (r) => {
          const apk = Boolean(r.is_apk) || /\.apk$/i.test(tr(r.name));
          return re(h('a', { class: SM, href: `${API.ft}?download=${encodeURIComponent(r.name || '')}`, download: r.name || '' }, '下载'),
            apk ? aBtn(c, '安装 APK', () => cPost(c, '安装 APK', `确定安装「${r.name}」？`, API.ft, { action: 'install_apk', name: r.name }, `${r.name} 已安装`, null, { okL: '确认安装', to: LTO, done: (res) => { out.textContent = String(res?.output || res?.stdout || res?.message || `已安装 ${r.name}`); out.style.display = 'block'; } })) : null,
            delB(c, r.name, API.ft, { action: 'delete', name: r.name }, rel));
        }],
      ], files)
    );
  }

  const tH = h('div'), pH = st();
  function paint() {
    clearEl(tH); tH.appendChild(tabs([{ id: 'local', label: `本地磁盘与 SMB (${disks.length})` }, { id: 'cifs', label: `远程 CIFS 挂载 (${cifs.length})` }, { id: 'transfer', label: `文件传输 (${files.length})` }], vs.sTab, (id) => { vs.sTab = id; paint(); }));
    clearEl(pH); pH.appendChild(vs.sTab === 'cifs' ? buildCifs() : vs.sTab === 'transfer' ? buildTrans() : buildLocal());
  }
  paint();
  const node = st(tH, pH);
  node._sseBusy = () => vs.sTab === 'transfer' && (upBusy || Boolean(tOut && tOut.style.display !== 'none'));
  return node;
}

// ============================================================================
// 7. Network Tools & Web Terminal (ttyd)
// ============================================================================
async function renderTools(c, rel) {
  const [[tOk, info], [iOk, ifV], [dOk, dV]] = await getAll(c, API.tl, API.ifs, API.dhcp);
  if (!tOk) return errC('网络工具箱', info, rel);
  const ifs = iOk ? arr(ifV.interfaces) : [];
  const wanGw = ifs.find((i) => i && /^wan/i.test(i.name) && isV4(i.gateway))?.gateway || '';
  const lanIp = ifs.find((i) => i?.name === 'lan' && isV4(i.ipaddr))?.ipaddr || (dOk && isV4(dV.lan_ip) ? dV.lan_ip : '');
  const wolD = [], seen = new Set();
  if (dOk) {
    for (const s of arr(dV.static_leases)) { const m = getMacs(s)[0]; if (m && !seen.has(m)) { seen.add(m); wolD.push([`${s.name || s.ip} (${m})`, m]); } }
    for (const l of arr(dV.leases)) { const m = up(l.mac); if (isMac(m) && !seen.has(m)) { seen.add(m); wolD.push([`${l.hostname || l.ip} (${m})`, m]); } }
  }
  const netT = [...(wanGw ? [[`宽带网关 (${wanGw})`, wanGw]] : []), ...(lanIp ? [[`本机管理口 (${lanIp})`, lanIp]] : []), ...DNS_PRE.slice(0, 2), DNS_PRE[3]];

  const tS = so([['ping', 'Ping'], ['nslookup', 'DNS'], ['traceroute', '路由追踪'], ['wol', '唤醒 (WOL)']], 'ping');
  const tgI = inp(wanGw || '223.5.5.5', '目标 IP / 域名'), tgL = h('label', null, '目标地址'), qH = h('div', { class: 'svc-target-pills' });
  const runB = aBtn(c, '开始测试', null, { type: 'submit', cls: 'btn btn-primary' }), outT = mn('', 1), outS = h('span'), outP = h('pre', { class: 'svc-console-pre' });
  const outW = h('div', { class: 'console-well', style: { display: 'none' } }, el('div', 'svc-console-bar', rw(dot('info'), outT, outS), rw(bt('复制', () => copyText(c, outP.textContent, '已复制')), bt('清空', () => { outP.textContent = ''; outW.style.display = 'none'; }))), outP);
  let runBsy = false, seq = 0, rec = [...arr(info.recent_tasks)]; const recH = h('div');
  const tBg = (s) => { const x = lo(s); return /^(completed|done|ok)$/.test(x) ? bg('ok', '已完成') : /^(failed|error)$/.test(x) ? bg('danger', '失败') : /^timed?_?out$/.test(x) ? bg('warn', '超时') : /^(queued|running)$/.test(x) ? bg('info', '执行中') : bg('muted', x === 'cancelled' ? '已取消' : (s || '未知')); };

  function paintQ() { clearEl(qH); const p = pills(tS.value === 'wol' ? wolD.slice(0, 8) : netT, (v) => { tgI.value = v; run(tS.value, v); }, { disabled: isRep(c) || runBsy, 'data-mutates-hw': 'true' }); if (p) qH.appendChild(p); }
  function syncUi() {
    const w = tS.value === 'wol'; tgL.textContent = w ? '目标 MAC' : '目标地址';
    if (w && !isMac(tgI.value)) tgI.value = wolD[0]?.[1] || '';
    else if (!w && (!tr(tgI.value) || isMac(tgI.value))) tgI.value = wanGw || '223.5.5.5';
    paintQ();
  }
  on(tS, 'change', syncUi);
  function paintR() {
    clearEl(recH); if (!rec.length) return;
    recH.appendChild(card('最近诊断', bg('muted', `${rec.length} 条`), null, tbl([
      ['tool', '工具', 1], ['target', '目标', 1], ['status', '状态', (r) => tBg(r.status)],
      ['_ops', '操作', 2, (r) => aBtn(c, '再测', () => { tS.value = ['ping', 'nslookup', 'traceroute', 'wol'].includes(r.tool) ? r.tool : 'ping'; syncUi(); tgI.value = r.target || ''; run(tS.value, tgI.value); }, { dis: runBsy })],
    ], rec.slice(0, 10))));
  }

  async function run(tool, target) {
    if (!gW(c) || runBsy) return;
    let cl = tr(target);
    if (!cl) return msg(c, '请输入目标', 'warn');
    if (tool === 'wol') { cl = up(cl).replace(/-/g, ':'); if (!isMac(cl)) return msg(c, 'MAC 无效', 'warn'); tgI.value = cl; }
    else if (/[\s'"`$;|&\\<>\/]/.test(cl)) return msg(c, '目标含非法字符', 'warn');
    const id = ++seq; runBsy = true; runB.disabled = true; runB.textContent = '执行中…'; paintQ(); paintR();
    outW.style.display = 'block'; outT.textContent = `$ ${tool} ${cl}`; clearEl(outS); outS.appendChild(bg('info', '执行中')); outP.textContent = `执行 ${tool} ${cl}…`;
    try {
      const r = await c.api.post(`${API.tl}/run`, { tool, target: cl }, LTO); if (id !== seq) return;
      const out = r?.output || r?.stdout || r?.stderr || '', isTo = /timed?\s*out/i.test(tr(r?.status)) || /timed out/i.test(out);
      const isF = r?.ok === false || r?.status === 'failed' || (r?.exit_code != null && Number(r.exit_code) !== 0), s = isTo ? 'timeout' : isF ? 'failed' : (r?.status || 'completed');
      clearEl(outS); outS.appendChild(tBg(s)); outP.textContent = out || (r?.task_id ? `已记录 (${s})` : tool === 'wol' ? `已唤醒 ${cl}` : '完成');
      try { const l = await c.api.get(API.tl); if (id === seq && Array.isArray(l?.recent_tasks)) rec = l.recent_tasks; } catch (_) {}
    } catch (e) { if (id === seq) { clearEl(outS); outS.appendChild(bg('danger', '请求失败')); outP.textContent = eTxt(e); } }
    finally { if (id === seq) { runBsy = false; runB.disabled = isRep(c); runB.textContent = '开始测试'; paintQ(); paintR(); } }
  }
  paintQ(); paintR();

  const ty = info.ttyd || {}, tCfg = ty.configured !== false, tP = String(ty.port || '7681'), tRun = ty.running === true, L = loc();
  const isHttps = L.protocol === 'https:', tPr = isHttps && ty.ssl ? 'https:' : 'http:', host = L.hostname || lanIp || '192.168.10.1', tUrl = `${tPr}//${host}:${tP}/`;
  const ctlT = (a, lb) => busy(c, () => post(c, `/api/system/services/ttyd/${a}`, {}, { ok: `ttyd 已${lb}`, to: LTO, rel }));
  const openWin = (u, opt) => typeof window !== 'undefined' && typeof window.open === 'function' ? window.open(u, '_blank', opt) : null;

  let tBsy = false;
  async function openT(ev) {
    if (!tCfg) return msg(c, '未配置 ttyd', 'warn');
    if (tRun) { openWin(tUrl, 'noopener,noreferrer'); return; }
    if (!gW(c)) return;
    tBsy = true;
    const b = ev?.currentTarget; if (b) { b.disabled = true; b.textContent = '启动中…'; }
    let pop = null; try { pop = openWin('about:blank'); } catch (_) {}
    let u = tUrl;
    try {
      await post(c, '/api/system/services/ttyd/start', {}, { err: '启动失败', to: LTO });
      let rdy = false; const dl = Date.now() + 4500;
      for (let i = 0; i < 9; i++) {
        let l = null; try { l = await c.api.get(API.tl); } catch (_) {}
        if (l?.ttyd?.port) u = `${tPr}//${host}:${String(l.ttyd.port)}/`;
        if (l?.ttyd?.running === true) { rdy = true; break; }
        const rem = dl - Date.now(); if (rem <= 0) break;
        await new Promise((r) => setTimeout(r, Math.min(500, rem)));
      }
      if (!rdy) throw new Error('ttyd 未就绪');
      if (pop) { try { pop.opener = null; } catch (_) {} pop.location.href = u; } else openWin(u, 'noopener,noreferrer');
      msg(c, 'Web 终端已就绪', 'ok'); tBsy = false; await rel();
    } catch (e) { tBsy = false; if (pop) { try { pop.close(); } catch (_) {} } msg(c, eTxt(e), 'danger'); if (b) { b.disabled = isRep(c); b.textContent = '启动并打开终端 ↗'; } }
  }

  const openB = bt(tRun ? '打开终端 ↗' : '启动并打开终端 ↗', openT, PRI, { disabled: !tCfg || (isRep(c) && !tRun), ...(tRun ? {} : { 'data-mutates-hw': 'true' }) });
  const node = st(
    card('网络诊断与唤醒', null, null, h('form', { class: 'stack', onSubmit: (e) => { e.preventDefault(); run(tS.value, tgI.value); } }, qH, gr(fi('工具', tS), el('div', 'field', tgL, tgI)), re(runB), outW)),
    cd(head('Web 终端 (ttyd)', !tCfg ? bg('warn', '未配置') : onBg(tRun, '运行中', '按需休眠'), bt('刷新', rel), !tCfg ? 'warn' : tRun ? 'ok' : ''), st(
      !tCfg ? al('warn', '未检测到 ttyd', '请安装或改用 SSH。') : null,
      isHttps && !ty.ssl ? al('info', 'HTTPS 提示', `ttyd 监听明文 :${tP}，远程受限时用 SSH。`) : null,
      mt(tRun ? '用毕可点「停止释放内存」回收约 4 MB。' : '默认休眠省内存；点击将按需启动。'),
      kv(['端口', tP, 1], ['接口', ty.interface || '@lan', 1], ['地址', epChip(c, tUrl, tUrl), 0]),
      tRun ? rw(openB, aBtn(c, '重启', ctlT('restart', '重启')), aBtn(c, '停止释放内存', ctlT('stop', '停止'), { cls: DNG })) : rw(openB)
    )),
    recH
  );
  node._sseBusy = () => runBsy || tBsy || outW.style.display !== 'none';
  return node;
}

// ============================================================================
// Main View Export
// ============================================================================
export async function renderView(c, sub) {
  let act = sub, acc = 'portal';
  if (sub === 'access-pppoe' || sub === 'pppoe') { act = 'access'; acc = 'pppoe'; }
  else if (sub === 'portal') act = 'access';
  else if (sub === 'routes' || sub === 'devices') act = 'lan';
  else if (sub === 'upnp' || sub === 'apps' || sub === 'socat') act = 'ddns';
  else if (sub === 'terminal') act = 'tools';
  if (!SUBS.has(act)) act = 'dhcp';

  const defVs = { dTab: 'leases', dQ: '', nFam: 'all', rFam: 'ipv4', pGrp: 'phys', aTab: acc, ddTab: sub === 'socat' ? 'socat' : 'ddns', sTab: 'local' };
  const vs = c?.viewState ? (c.viewState.svc ||= defVs) : defVs;
  if (sub === 'socat') vs.ddTab = 'socat';
  else if (sub === 'upnp') vs.ddTab = 'ddns';
  const host = st(), root = st(host);
  root._sseBusy = () => Boolean(host.firstChild?._sseBusy?.());
  let pG = 0;
  async function paint() {
    const g = ++pG;
    try {
      const n = act === 'dhcp' ? await renderDhcp(c, paint, vs) : act === 'dns' ? await renderDns(c, paint) : act === 'lan' ? await renderLan(c, paint, vs, sub === 'devices')
        : act === 'access' ? await renderAccess(c, vs) : act === 'ddns' ? await renderDdns(c, paint, vs) : act === 'storage' ? await renderStorage(c, paint, vs) : await renderTools(c, paint);
      if (g === pG) { clearEl(host); host.appendChild(n); }
    } catch (e) { if (g === pG) { clearEl(host); host.appendChild(errC('页面加载', e, paint)); } }
  }
  await paint();
  return root;
}
