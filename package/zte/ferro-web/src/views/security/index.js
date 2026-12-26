// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Security Domain: Global Proxy, VPN, Firewall, Port Forwarding Presets & Access/DDNSTO

import { readout } from '../../lib/readout.js';
import {
  h, copyText, clearEl, renderButton as mkBtn, renderModalActions as mkFoot,
  renderPasswordToggle, fmtTimestamp as fmtTs, fmtBytes, fmtDuration,
  renderAlert, renderBadge, renderCard, renderDataTable, renderSubHead,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending } from '../../lib/api.js';
import {
  LONG_OPTS, SEC_API, ACT_BTN_STYLE, isReplay, errMsg, muted, fmtRemain, statusDot,
  stk, fgrid, rowBox, spread, warn, intRange, sBtn, subBtn, extA, headB, symTabs,
  telGrid, mIn, nIn, validIpv4, validIpv4OrCidr, validCidrList, validPortSpec,
  validSafeName, utf8ByteLen, mkField, mkHead, mkInput, mkSelect, mkSwitch,
  inlineToggle, mkSecret, confirmModal, renderLoadError, createRevMount, installBanner,
  postAct, rightOps, editDel, renderGlobalProxyView, renderPortalTab, renderPppoeServerTab,
} from './gateway.js';

const POLICY_OPTS = [{ value: 'ACCEPT', label: '允许 (ACCEPT)' }, { value: 'REJECT', label: '拒绝 (REJECT)' }, { value: 'DROP', label: '丢弃 (DROP)' }];
const NAT_PROTO = [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }, { value: 'tcp udp', label: 'TCP + UDP' }];
const RULE_PROTO = [...NAT_PROTO, { value: 'icmp', label: 'ICMP' }, { value: 'icmpv6', label: 'ICMPv6' }, { value: 'igmp', label: 'IGMP' }, { value: 'all', label: '全部协议' }];
const NAT_PRESETS = [
  { label: '+ NAS 文件服务', name: 'NAS-Service', proto: 'tcp', src_dport: '5001', dest_port: '5001', desc: '远程访问 NAS 管理与文件同步' },
  { label: '+ SSH 安全维护', name: 'SSH-Remote', proto: 'tcp', src_dport: '2222', dest_port: '22', desc: '外网高位端口映射至内网 SSH 22' },
  { label: '+ 游戏主机联机', name: 'Game-Console', proto: 'tcp udp', src_dport: '3074', dest_port: '3074', desc: '主机联机与开放型 NAT 加速端口' },
  { label: '+ 远程桌面 RDP', name: 'Remote-RDP', proto: 'tcp udp', src_dport: '13389', dest_port: '3389', desc: '外网端口映射至电脑 3389 远程桌面' },
  { label: '+ Web / HTTPS', name: 'Web-HTTPS', proto: 'tcp', src_dport: '8443', dest_port: '443', desc: '自建 Web 服务与 HTTPS 反向代理' },
];
const WG_KEY_RE = /^[A-Za-z0-9+/]{42,43}=$/;
const P_HTTP = ['http', '://'].join('');
const P_HTTPS = ['https', '://'].join('');

const clean = (v) => String(v ?? '').replace(/[\t\r\n]+/g, ' ').trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const shortKey = (k) => { const s = String(k || ''); return !s ? '--' : s.length <= 16 ? s : `${s.slice(0, 10)}…${s.slice(-6)}`; };
const devLbl = (c, fb = '在线设备') => (c.hostname && c.hostname !== '*' ? c.hostname : fb);
const mkPwField = (l, i) => mkField(l, h('div', { class: 'sec-input-row' }, i, renderPasswordToggle(i)));

function normProto(p) {
  const s = String(p ?? '').toLowerCase().trim();
  if (!s || s === 'all' || s === 'any') return 'all';
  if (s === 'tcp+udp' || s === 'tcp_udp' || s === 'both' || s === 'tcp/udp' || (s.includes('tcp') && s.includes('udp'))) return 'tcp udp';
  return s;
}
const protoLbl = (p) => { const n = normProto(p); return n === 'tcp udp' ? 'TCP/UDP' : n === 'all' ? '全部' : n.toUpperCase(); };
const policyB = (p) => {
  const u = String(p || 'REJECT').toUpperCase();
  const tone = u === 'ACCEPT' ? 'ok' : u === 'DROP' ? 'danger' : u === 'REJECT' ? 'warn' : 'muted';
  const el = renderBadge(tone, u, true);
  el.className = `${el.className} sec-policy`;
  return el;
};
const zoneTag = (n, _dest) => {
  const r = String(n ?? '').trim();
  let tone = 'info';
  let label = r.toUpperCase();
  if (!r) { tone = 'muted'; label = '本机'; }
  else if (r === '*' || r === 'any') { tone = 'muted'; label = '任意'; }
  else {
    const l = r.toLowerCase();
    tone = l === 'lan' ? 'ok' : l === 'wan' ? 'danger' : 'info';
  }
  const el = renderBadge(tone, label);
  el.className = `${el.className} sec-zone`;
  return el;
};

const mkBusy = () => {
  let n = 0;
  return {
    busy: () => n > 0,
    track: async (fn) => { n += 1; try { return await fn(); } finally { n = Math.max(0, n - 1); } },
  };
};
const passTrack = (fn) => fn();
const trackedCfmBtn = (track, ctx, lbl, title, message, url, body, okMsg, reload, dis, confirmLabel = '确认删除') =>
  sBtn(lbl, 'btn-sm btn-danger', () => confirmModal(ctx, {
    title, message, confirmLabel,
    onConfirm: () => track(async () => { const r = await ctx.api.post(url, body, LONG_OPTS); ctx.store.toast(r?.message || okMsg, 'ok'); await reload(); }),
  }), dis, { style: ACT_BTN_STYLE });

const toggleCell = (ctx, url, bodyFn, nameFn, reload, rp, track = passTrack) => ({
  label: '启用',
  render: (r) => inlineToggle(r.enabled !== false, rp, (next) => track(async () => {
    try {
      await ctx.api.post(url, bodyFn(r, next), LONG_OPTS);
      ctx.store.toast(`${nameFn(r)}已${next ? '启用' : '停用'}`, 'ok');
      await reload();
    } catch (e) { ctx.store.toast(`切换失败：${errMsg(e)}`, 'danger'); throw e; }
  })),
});

function safeHref(addr) {
  const s = String(addr || '').trim();
  if (!s || /\s/.test(s)) return '';
  const lo = s.toLowerCase();
  if (lo.startsWith(P_HTTPS) || lo.startsWith(P_HTTP)) return s;
  return /^[a-z0-9.-]+(?::\d{1,5})?(?:\/[^\s<>"']*)?$/i.test(s) ? P_HTTPS + s : '';
}

function parseSec(raw) {
  let kat = ''; let aesGcm = false;
  for (const rl of String(raw || '').split(/\r?\n/)) {
    const i = rl.indexOf(':');
    if (i < 0) continue;
    const k = rl.slice(0, i).trim(); const v = rl.slice(i + 1).trim().toUpperCase();
    if (k === 'kat_selftest') kat = v.split(/\s+/)[0] || '';
    else if (k === 'aes_gcm_hw') aesGcm = v.startsWith('ENABLED');
  }
  return { kat, aesGcm };
}

function fmtHs(ts) {
  const n = Number(ts || 0);
  if (!n) return { text: '未握手', fresh: false };
  const ago = Math.max(0, Math.floor(Date.now() / 1000) - n);
  return { text: ago < 180 ? `${ago}s 前` : `${fmtDuration(ago)}前`, fresh: ago < 180 };
}

// =========================================================================
// 1. VPN 组网（WireGuard + 站点到站点 IPsec）
// =========================================================================

function openWgIfaceModal(ctx, ex, list, reload, track = passTrack) {
  const edit = Boolean(ex);
  const used = new Set((list || []).map((i) => i.name).filter(Boolean));
  let sug = 'wg0';
  if (!edit) { let n = 0; while (used.has(`wg${n}`)) n += 1; sug = `wg${n}`; }
  const nameIn = mIn(ex?.name || sug, sug, edit);
  const portIn = nIn(ex?.listen_port || '51820', 1, 65535, '51820', false);
  const addrIn = mIn(Array.isArray(ex?.addresses) ? ex.addresses.join(', ') : (ex?.addresses || ex?.ipaddr || ''), '如 10.8.0.1/24', false);
  const mtuIn = nIn(ex?.mtu || '', 576, 9000, '1420', false);
  const enSw = mkSwitch('启用接口', '随网络启动自动拉起', ex ? !ex.disabled : true);
  const privBox = mkSecret({ label: '接口私钥', placeholder: ex?.has_private_key ? '已保存（留空不变）' : '输入或生成密钥对', hasSaved: Boolean(ex?.has_private_key), savedText: '已配置' });

  let genPub = String(ex?.public_key || '');
  const pubHost = h('div', { class: 'spread sec-panel', style: { display: genPub ? 'flex' : 'none' } });
  const paintPub = () => {
    clearEl(pubHost);
    pubHost.style.display = genPub ? 'flex' : 'none';
    if (!genPub) return;
    pubHost.appendChild(h('div', { class: 'sec-break' }, muted('接口公钥'), h('div', { class: 'mono t-caption' }, genPub)));
    pubHost.appendChild(mkBtn('复制公钥', 'btn-sm', () => copyText(ctx, genPub, '已复制公钥')));
  };
  paintPub();

  const genB = mkBtn('生成密钥对', 'btn-sm', async () => {
    genB.disabled = true;
    try {
      const r = await ctx.api.post(`${SEC_API}wireguard`, { action: 'genkey' }, LONG_OPTS);
      if (r?.private_key) privBox.input.value = r.private_key;
      if (r?.public_key) { genPub = r.public_key; paintPub(); }
      ctx.store.toast('已生成新密钥对（点击保存生效）', 'ok');
    } catch (e) { ctx.store.toast(`生成失败：${errMsg(e)}`, 'danger'); } finally { genB.disabled = false; }
  });

  const saveB = mkBtn(edit ? '保存接口' : '创建接口', 'btn-primary', async () => {
    const name = nameIn.value.trim(); const addrs = addrIn.value.trim(); const mtu = mtuIn.value.trim(); const priv = privBox.input.value.trim();
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,14}$/.test(name)) return warn(ctx, '接口名须字母开头 1–15 位', nameIn);
    if (!edit && used.has(name)) return warn(ctx, `接口「${name}」已存在`, nameIn);
    if (!intRange(portIn.value, 1, 65535)) return warn(ctx, '端口须 1–65535', portIn);
    if (addrs && !validCidrList(addrs)) return warn(ctx, '地址须为有效 CIDR', addrIn);
    if (mtu && !intRange(mtu, 576, 9000)) return warn(ctx, 'MTU 须 576–9000', mtuIn);
    if (!edit && !priv) return warn(ctx, '须填写或生成私钥');
    if (priv && !WG_KEY_RE.test(priv)) return warn(ctx, '私钥须 44 位 Base64', privBox.input);
    const p = { action: 'save_interface', name, listen_port: +portIn.value, addresses: addrs, mtu: mtu ? +mtu : 0, disabled: !enSw.chk.checked };
    if (priv) p.private_key = priv;
    await track(() => postAct(ctx, `${SEC_API}wireguard`, p, `接口 ${name} 已${edit ? '更新' : '创建'}`, async () => { ctx.store.closeModal(); await sleep(350); await reload(); }, saveB));
  });

  ctx.store.openModal(edit ? `编辑接口 · ${ex.name}` : '新建 WireGuard 接口', stk(
    fgrid(mkField('接口名称', nameIn), mkField('监听端口', portIn), mkField('隧道地址 (CIDR)', addrIn), mkField('MTU', mtuIn)),
    privBox.wrap, rowBox(10, genB, muted('已有私钥不回显，新生成私钥仅本次填入表单')), pubHost, enSw.row
  ), mkFoot(ctx, saveB));
}

function openWgPeerModal(ctx, ex, ifaces, reload, track = passTrack) {
  const edit = Boolean(ex);
  const names = Array.from(new Set([...(ifaces || []).map((i) => i.name).filter(Boolean), ex?.interface].filter(Boolean)));
  if (!names.length) return warn(ctx, '请先创建 WireGuard 接口');
  const ifSel = mkSelect(names.map((n) => ({ value: n, label: n })), ex?.interface || names[0], { disabled: edit });
  const descIn = mkInput({ class: 'input', placeholder: '对端节点备注', value: ex?.description || '' });
  const pubIn = mIn(ex?.public_key || '', '44 位 Base64 公钥', false);
  const aipsIn = mIn(Array.isArray(ex?.allowed_ips) ? ex.allowed_ips.join(', ') : (ex?.allowed_ips || ''), '如 10.8.0.2/32', false);
  const epIn = mIn(ex?.endpoint_host || '', '远端域名或公网 IP', false);
  const eppIn = nIn(ex?.endpoint_port || '', 1, 65535, '51820', false);
  const kaIn = nIn(ex?.persistent_keepalive != null ? ex.persistent_keepalive : 25, 0, 65535, '25', false);
  const rtSw = mkSwitch('自动下发允许网段路由', '为对端允许网段自动创建本地路由表项', ex ? Boolean(ex.route_allowed_ips) : true);
  const pskBox = mkSecret({ label: '预共享密钥 (PSK)', placeholder: ex?.has_preshared_key ? '已配置（留空不变）' : '选填', hasSaved: Boolean(ex?.has_preshared_key), savedText: '已配置', clearText: '清空 PSK' });

  const doSave = () => track(async () => {
    const p = { action: 'save_peer', id: ex?.id || '', interface: ifSel.value, description: clean(descIn.value), public_key: pubIn.value.trim(), allowed_ips: aipsIn.value.trim(), endpoint_host: epIn.value.trim(), endpoint_port: eppIn.value.trim() ? +eppIn.value : 0, persistent_keepalive: kaIn.value.trim() ? +kaIn.value : 0, route_allowed_ips: rtSw.chk.checked };
    if (pskBox.clearChk.checked) p.clear_preshared_key = true; else if (pskBox.input.value.trim()) p.preshared_key = pskBox.input.value.trim();
    await ctx.api.post(`${SEC_API}wireguard`, p, LONG_OPTS);
    ctx.store.closeModal(); ctx.store.toast(`对端已${edit ? '更新' : '添加'}`, 'ok'); await sleep(300); await reload();
  });

  const saveB = mkBtn(edit ? '保存对端' : '添加对端', 'btn-primary', async () => {
    const pk = pubIn.value.trim(); const aips = aipsIn.value.trim(); const psk = pskBox.input.value.trim();
    if (!WG_KEY_RE.test(pk)) return warn(ctx, '对端公钥须 44 位 Base64', pubIn);
    if (aips && !validCidrList(aips)) return warn(ctx, '允许网段格式无效', aipsIn);
    if (eppIn.value.trim() && !intRange(eppIn.value, 1, 65535)) return warn(ctx, '端口须 1–65535', eppIn);
    if (kaIn.value.trim() && !intRange(kaIn.value, 0, 65535)) return warn(ctx, '保活须 0–65535', kaIn);
    if (psk && !WG_KEY_RE.test(psk)) return warn(ctx, 'PSK 须 44 位 Base64', pskBox.input);
    if (rtSw.chk.checked && aips.split(/[\s,]+/).some((x) => x === '0.0.0.0/0' || x === '::/0')) {
      return confirmModal(ctx, { title: '确认下发默认路由', message: '0.0.0.0/0 或 ::/0 叠加自动路由将接管全网出站流量，确认继续吗？', confirmLabel: '确认保存', onConfirm: doSave });
    }
    saveB.disabled = true;
    try { await doSave(); } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveB.disabled = false; }
  });

  ctx.store.openModal(edit ? `编辑对端 · ${ex.description || ex.interface}` : '添加 WireGuard 对端', stk(
    fgrid(mkField('所属接口', ifSel), mkField('节点备注', descIn)), mkField('对端公钥', pubIn),
    fgrid(mkField('允许网段', aipsIn), mkField('对端地址', epIn), mkField('对端端口', eppIn), mkField('保活间隔 (秒)', kaIn)),
    pskBox.wrap, rtSw.row
  ), mkFoot(ctx, saveB));
}

// Filter the already-rendered cells only. Keep row actions, draft forms and
// drawer handles mounted; no filter text or table contents leave this view.
function tableFinder(state, key, label, cols, rows, empty) {
  const table = renderDataTable(cols, rows, empty);
  if (!rows?.length) return table;
  const matches = h('span', { class: 'mono t-caption t-muted', 'aria-live': 'polite' });
  const field = h('input', { type: 'search', class: 'input', placeholder: label,
    'aria-label': label, autocomplete: 'off', value: state[key] || '' });
  const apply = () => {
    const term = String(field.value || '').trim().toLowerCase();
    state[key] = field.value || '';
    let count = 0;
    for (const tr of table.querySelectorAll?.('tbody tr') || []) {
      const show = !term || [...tr.cells].slice(0, -1).some(cell => cell.textContent.toLowerCase().includes(term));
      tr.hidden = !show;
      if (show) count++;
    }
    matches.textContent = term ? (count ? count + ' / ' + rows.length : '无匹配项') : rows.length + ' 项';
  };
  field.addEventListener('input', apply);
  apply();
  return h('div', { class: 'stack sec-find' },
    h('div', { class: 'sec-find-bar' }, field, matches), table);
}

function securityDesk(...content) {
  return h('div', { class: 'stack sec-desk' }, ...content);
}

function renderWgSection(ctx, wg, reload, track = passTrack) {
  const rp = isReplay(ctx);
  const inst = wg.installed !== false;
  const ifaces = wg.interfaces || [];
  const peers = wg.peers || [];
  const banner = !inst ? installBanner(ctx, '未检测到 WireGuard 组件', '请先安装 wireguard-tools 后即可创建异地组网隧道。', 'wireguard-tools', '一键安装 WireGuard', reload, rp, 'btn-sm btn-primary', track) : null;

  const ifTable = renderDataTable([
    { label: '接口名称', render: (r) => h('div', null, h('strong', { class: 'mono' }, r.name || '—'), (+r.rx_bytes || 0) + (+r.tx_bytes || 0) > 0 ? muted(`↓${fmtBytes(r.rx_bytes || 0)} ↑${fmtBytes(r.tx_bytes || 0)}`, true) : null) },
    { label: '监听端口', mono: true, render: (r) => String(r.listen_port || '—') },
    { label: '隧道地址', mono: true, render: (r) => Array.isArray(r.addresses) ? (r.addresses.join(', ') || '--') : (r.addresses || r.ipaddr || '--') },
    { label: '本机公钥', render: (r) => rowBox(6, r.public_key ? mkBtn(shortKey(r.public_key), 'btn-sm btn-ghost mono', () => copyText(ctx, r.public_key, '已复制公钥')) : muted('拉起后生成'), !r.has_private_key ? renderBadge('warn', '缺少私钥') : null) },
    { label: '状态', render: (r) => renderBadge(!r.disabled ? 'ok' : 'muted', !r.disabled ? '已启用' : '停用', false) },
    { label: '操作', align: 'right', render: (r) => editDel(() => openWgIfaceModal(ctx, r, ifaces, reload, track), trackedCfmBtn(track, ctx, '删除', '删除接口', `确定删除「${r.name}」吗？`, `${SEC_API}wireguard`, { action: 'delete_interface', name: r.name }, `已删除 ${r.name}`, reload, rp), rp || !inst) },
  ], ifaces, '暂无 WireGuard 接口');

  const peerTable = tableFinder(ctx.viewState || {}, 'wgPeerFilter', '查找对端、网段或接口', [
    { label: '对端节点 / 接口', render: (r) => h('div', null, h('strong', null, r.description || '未命名节点'), muted(r.interface || '—', true)) },
    { label: '对端公钥', render: (r) => r.public_key ? mkBtn(shortKey(r.public_key), 'btn-sm btn-ghost mono', () => copyText(ctx, r.public_key, '已复制公钥')) : muted('--') },
    { label: '允许网段', mono: true, render: (r) => Array.isArray(r.allowed_ips) ? (r.allowed_ips.join(', ') || '--') : (r.allowed_ips || '--') },
    { label: '远端端点', mono: true, render: (r) => r.endpoint_host ? `${r.endpoint_host}${r.endpoint_port ? `:${r.endpoint_port}` : ''}` : '--' },
    { label: '最近握手 / 流量', render: (r) => { const hs = fmtHs(r.latest_handshake); return h('div', { class: 'stack', style: { gap: '3px' } }, renderBadge(hs.fresh ? 'ok' : 'muted', hs.text, true), (r.rx_bytes != null || r.tx_bytes != null) ? muted(`↓${fmtBytes(r.rx_bytes || 0)} ↑${fmtBytes(r.tx_bytes || 0)}`, true) : null); } },
    { label: '操作', align: 'right', render: (r) => editDel(() => openWgPeerModal(ctx, r, ifaces, reload, track), trackedCfmBtn(track, ctx, '删除', '删除对端', `确定删除「${r.description || shortKey(r.public_key)}」吗？`, `${SEC_API}wireguard`, { action: 'delete_peer', id: r.id || '', interface: r.interface || '', public_key: r.public_key || '' }, '已删除对端', reload, rp), rp || !inst) },
  ], peers, ifaces.length ? '暂无对端节点' : '请先创建本地接口');

  return renderCard(
    mkHead(headB('WireGuard 异地组网', ifaces.length ? 'info' : 'muted', `${ifaces.length} 接口 · ${peers.length} 对端`), sBtn('+ 新建接口', 'btn-sm btn-primary', () => openWgIfaceModal(ctx, null, ifaces, reload, track), rp || !inst)),
    stk(
      banner,
      h('div', { class: 'stack', style: { gap: '8px' } }, renderSubHead('本地隧道接口'), ifTable),
      h('div', { class: 'stack', style: { gap: '8px' } }, renderSubHead('对端节点列表', sBtn('+ 添加对端', 'btn-sm', () => openWgPeerModal(ctx, null, ifaces, reload, track), rp || !inst || !ifaces.length)), peerTable)
    )
  );
}

async function renderVpnView(ctx) {
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (reload) => {
    const [wgRes, vpnRes] = await Promise.allSettled([ctx.api.get(`${SEC_API}wireguard`), ctx.api.get(`${SEC_API}vpn`)]);
    if (wgRes.status === 'rejected' && vpnRes.status === 'rejected') return renderLoadError('VPN 组网加载失败', wgRes.reason, reload);

    const parts = [];
    if (vpnRes.status === 'fulfilled') {
      const vpn = vpnRes.value || {};
      const sec = parseSec(vpn.sec_stats_raw);
      const tone = sec.kat === 'FAILED' ? 'danger' : vpn.sec_debugfs_present ? 'ok' : 'muted';
      parts.push(h('div', { class: 'spread sec-panel' },
        rowBox(8,
          statusDot(tone),
          h('strong', { class: 'sub-head' }, '硬件安全加解密引擎'),
          renderBadge(tone, sec.kat === 'FAILED' ? '自检异常' : vpn.sec_debugfs_present ? (sec.aesGcm ? 'AES-GCM 硬件加速已就绪' : '硬件引擎已加载') : '内核软件加密'),
          sec.kat && sec.kat !== 'FAILED' ? renderBadge('ok', '算法自检通过') : null
        ),
        mkBtn('硬件引擎详情 →', 'btn-sm btn-ghost', () => ctx.store.navigate?.('lab/hwdiag'))
      ));
    }
    parts.push(wgRes.status === 'fulfilled' ? renderWgSection(ctx, wgRes.value || {}, reload, track) : renderLoadError('WireGuard 加载失败', wgRes.reason, reload));

    if (vpnRes.status === 'fulfilled') {
      const vpn = vpnRes.value || {};
      const tunnels = (vpn.tunnels || []).map((t) => ({ name: t.name || '--', endpoint: t.gateway || '--', cipher: t.cipher || '—', path: vpn.sec_debugfs_present ? '硬件加密 + XFRM' : '内核 XFRM', enabled: t.enabled !== false }));
      parts.push(renderCard(
        mkHead(headB('站点到站点 IPsec 隧道', tunnels.length ? 'info' : 'muted', `${tunnels.length} 条`)),
        tunnels.length
          ? renderDataTable([{ key: 'name', label: '隧道名称' }, { key: 'endpoint', label: '对端网关', mono: true }, { key: 'cipher', label: '加密套件', mono: true }, { key: 'path', label: '转发路径', mono: true }, { label: '状态', align: 'right', render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '已启用' : '已停用', r.enabled) }], tunnels)
          : h('div', { class: 'spread sec-panel' }, muted('暂无传统站点间 IPsec 隧道；如需分流专线或订阅代理，请前往「全局代理」。'), mkBtn('前往全局代理 →', 'btn-sm btn-ghost', () => ctx.store.navigate?.('security/proxy')))
      ));
    } else parts.push(renderLoadError('IPsec 加载失败', vpnRes.reason, reload));
    return securityDesk(...parts);
  });
  host._sseBusy = busy;
  await refresh();
  return host;
}

// =========================================================================
// 2. 防火墙（全平铺全局安全策略 + 严格对齐规则表 + 网络区域 / SNAT）
// =========================================================================

function openZoneModal(ctx, z, reload, track = passTrack) {
  const inS = mkSelect(POLICY_OPTS, z.input || 'REJECT');
  const outS = mkSelect(POLICY_OPTS, z.output || 'ACCEPT');
  const fwdS = mkSelect(POLICY_OPTS, z.forward || 'REJECT');
  const masq = mkSwitch('出站 NAT 伪装', '为该区域出站流量执行源地址转换', Boolean(z.masq));
  const mtu = mkSwitch('TCP MSS 钳制', '自动修正 PPPoE 与加密隧道数据包分段大小', Boolean(z.mtu_fix));
  const doSave = (confirmRisky = false) => track(() => postAct(ctx, `${SEC_API}firewall`, { action: 'edit_zone', zone: z.name, name: z.name, input: inS.value, output: outS.value, forward: fwdS.value, masq: masq.chk.checked, mtu_fix: mtu.chk.checked, ...(confirmRisky ? { confirm_risky: true } : {}) }, `区域 ${String(z.name || '').toUpperCase()} 已更新`, async () => { ctx.store.closeModal(); await reload(); }, saveB));
  const saveB = mkBtn('保存区域', 'btn-primary', async () => {
    const zn = String(z.name || '').toLowerCase();
    const lockLan = zn === 'lan' && (inS.value === 'DROP' || inS.value === 'REJECT' || outS.value === 'DROP' || outS.value === 'REJECT');
    const openWan = zn === 'wan' && inS.value === 'ACCEPT';
    if (lockLan || openWan) {
      return confirmModal(ctx, {
        title: lockLan ? '警告：可能阻断局域网管理' : '警告：外网入站全放行风险',
        message: lockLan ? '将 LAN 区域入站/出站设为 DROP 或 REJECT 可能导致无法访问管理后台，确认继续吗？' : '将 WAN 区域入站策略设为 ACCEPT 会将本机服务直接暴露在公网，确认继续吗？',
        confirmLabel: '确认保存',
        onConfirm: () => track(async () => {
          await ctx.api.post(`${SEC_API}firewall`, { action: 'edit_zone', zone: z.name, name: z.name, input: inS.value, output: outS.value, forward: fwdS.value, masq: masq.chk.checked, mtu_fix: mtu.chk.checked, confirm_risky: true }, LONG_OPTS);
          ctx.store.toast(`区域 ${String(z.name || '').toUpperCase()} 已更新`, 'ok');
          await reload();
        }),
      });
    }
    await doSave(false);
  });
  ctx.store.openModal(`编辑安全区域 · ${String(z.name || '').toUpperCase()}`, stk(fgrid(mkField('入站策略', inS), mkField('出站策略', outS), mkField('区域内转发', fwdS)), masq.row, mtu.row), mkFoot(ctx, saveB));
}

function openRuleModal(ctx, ex, zones, reload, track = passTrack) {
  const edit = Boolean(ex);
  const zOpts = Array.from(new Set([...(zones || []).map((z) => z.name).filter(Boolean), 'wan', 'lan'])).map((n) => ({ value: n, label: n.toUpperCase() }));
  const nameIn = mkInput({ class: 'input', placeholder: '如 Allow-IPv6-Web', value: ex?.name || ex?.id || '' });
  const srcS = mkSelect([{ value: '', label: '路由器本机 (出站)' }, ...zOpts, { value: '*', label: '任意区域 (*)' }], ex ? String(ex.src ?? '') : 'wan');
  const dstS = mkSelect([{ value: '', label: '路由器本机 (入站)' }, ...zOpts, { value: '*', label: '任意区域 (*)' }], ex ? String(ex.dest ?? '') : 'lan');
  const proS = mkSelect(RULE_PROTO, ex ? normProto(ex.proto) : 'tcp');
  const dpIn = mIn(ex?.dest_port || '', '443 或 8000-8080', false);
  const tgtS = mkSelect(POLICY_OPTS, String(ex?.target || 'ACCEPT').toUpperCase());
  const enSw = mkSwitch('立即启用规则', '关闭后规则保留但暂不生效', ex ? ex.enabled !== false : true);
  const zoneDesc = (v) => (v === '*' ? '任意区域 (*)' : v ? v.toUpperCase() : '路由器本机');

  const submit = (name, dport) => track(async () => {
    await ctx.api.post(`${SEC_API}rules`, { action: edit ? 'edit' : 'add', id: edit ? (ex.id || ex.name) : name, name, src: srcS.value, dest: dstS.value, proto: proS.value, family: ex?.family || '', dest_port: dport, target: tgtS.value, enabled: enSw.chk.checked }, LONG_OPTS);
    ctx.store.closeModal(); ctx.store.toast(`规则「${name}」已${edit ? '更新' : '添加'}`, 'ok'); await reload();
  });
  const saveB = mkBtn(edit ? '保存规则' : '添加规则', 'btn-primary', async () => {
    const name = clean(nameIn.value); const dp = clean(dpIn.value);
    if (!validSafeName(name)) return warn(ctx, '请输入有效规则名称', nameIn);
    if (dp && !validPortSpec(dp, true)) return warn(ctx, '目标端口格式无效', dpIn);
    if ((srcS.value === 'wan' || srcS.value === '*') && tgtS.value === 'ACCEPT' && !dp) {
      return confirmModal(ctx, { title: '确认放行全部端口', message: `将放行 ${zoneDesc(srcS.value)} → ${zoneDesc(dstS.value)} 全部端口，确认继续吗？`, confirmLabel: '确认放行', onConfirm: () => submit(name, dp) });
    }
    saveB.disabled = true;
    try { await submit(name, dp); } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveB.disabled = false; }
  });

  ctx.store.openModal(edit ? `编辑规则 · ${ex.name || ex.id}` : '新建防火墙通信规则', stk(mkField('规则名称', nameIn), fgrid(mkField('源区域', srcS), mkField('目标区域', dstS), mkField('协议', proS), mkField('目标端口', dpIn)), mkField('执行动作', tgtS), enSw.row), mkFoot(ctx, saveB));
}

function validIpOrCidr(v) {
  const s = String(v || '').trim();
  if (!s) return false;
  if (validIpv4OrCidr(s)) return true;
  if (s.includes('/')) {
    const i = s.indexOf('/');
    return i > 1 && s.includes(':') && /^[0-9a-fA-F:]+$/.test(s.slice(0, i)) && /^\d{1,3}$/.test(s.slice(i + 1)) && Number(s.slice(i + 1)) <= 128;
  }
  return s.includes(':') && /^[0-9a-fA-F:]+$/.test(s);
}

function validIpAddr(v) {
  const s = String(v || '').trim();
  return validIpv4(s) || (s.includes(':') && /^[0-9a-fA-F:]+$/.test(s));
}

function openSnatModal(ctx, ex, zones, reload, track = passTrack) {
  const edit = Boolean(ex);
  const zOpts = Array.from(new Set([...(zones || []).map((z) => z.name).filter(Boolean), 'wan', 'lan'])).map((n) => ({ value: n, label: n.toUpperCase() }));
  const nameIn = mkInput({ class: 'input', placeholder: 'SNAT 规则名称', value: ex?.name || ex?.id || '' });
  const srcS = mkSelect(zOpts, ex?.src || 'wan');
  const proS = mkSelect(RULE_PROTO, ex ? normProto(ex.proto) : 'all');
  const sIp = mIn(ex?.src_ip || '', '源 IP 或 CIDR', false);
  const dIp = mIn(ex?.dest_ip || '', '目标 IP 或 CIDR', false);
  const tgtS = mkSelect([{ value: 'SNAT', label: 'SNAT（指定固定源地址）' }, { value: 'MASQUERADE', label: 'MASQUERADE（动态伪装）' }, { value: 'ACCEPT', label: 'ACCEPT（不转换）' }], String(ex?.target || 'SNAT').toUpperCase());
  const nIp = mIn(ex?.snat_ip || '', '重写后的源 IP', false);
  const nPt = mIn(ex?.snat_port || '', '端口或范围', false);
  const enSw = mkSwitch('启用 SNAT 规则', '保存后立即生效', ex ? ex.enabled !== false : true);
  const syncT = () => { nIp.disabled = tgtS.value !== 'SNAT'; };
  tgtS.addEventListener('change', syncT);
  syncT();

  const saveB = mkBtn(edit ? '保存 SNAT' : '添加 SNAT', 'btn-primary', async () => {
    const name = clean(nameIn.value); const si = clean(sIp.value); const di = clean(dIp.value); const ni = clean(nIp.value); const np = clean(nPt.value);
    if (!validSafeName(name)) return warn(ctx, '请输入有效名称', nameIn);
    if (si && !validIpOrCidr(si)) return warn(ctx, '源地址无效', sIp);
    if (di && !validIpOrCidr(di)) return warn(ctx, '目标地址无效', dIp);
    if (tgtS.value === 'SNAT' && !validIpAddr(ni)) return warn(ctx, 'SNAT 须填有效 IP 地址', nIp);
    if (np && !validPortSpec(np, false)) return warn(ctx, '端口须为单端口或范围', nPt);
    await track(() => postAct(ctx, `${SEC_API}firewall`, { action: edit ? 'edit_snat' : 'add_snat', id: edit ? (ex.id || ex.name) : name, name, src: srcS.value, proto: proS.value, family: ex?.family || '', src_ip: si, dest_ip: di, target: tgtS.value, snat_ip: tgtS.value === 'SNAT' ? ni : '', snat_port: np, enabled: enSw.chk.checked }, `SNAT「${name}」已${edit ? '更新' : '添加'}`, async () => { ctx.store.closeModal(); await reload(); }, saveB));
  });

  ctx.store.openModal(edit ? `编辑 SNAT · ${ex.name || ex.id}` : '新建 SNAT 规则', stk(fgrid(mkField('规则名称', nameIn), mkField('出站区域', srcS), mkField('协议', proS), mkField('转换方式', tgtS)), fgrid(mkField('匹配源地址', sIp), mkField('匹配目标地址', dIp), mkField('重写源 IP', nIp), mkField('重写端口', nPt)), enSw.row), mkFoot(ctx, saveB));
}

async function renderFirewallView(ctx) {
  const vs = ctx?.viewState || {};
  let subTab = ['rules', 'zones', 'snat'].includes(vs.fwSubTab) ? vs.fwSubTab : 'rules';
  let localDirty = false;
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (reload) => {
    const rp = isReplay(ctx);
    const [fwRes, rRes] = await Promise.allSettled([ctx.api.get(`${SEC_API}firewall`), ctx.api.get(`${SEC_API}rules`)]);
    if (fwRes.status === 'rejected' && rRes.status === 'rejected') return renderLoadError('防火墙加载失败', fwRes.reason, reload);
    localDirty = false;

    const fw = fwRes.status === 'fulfilled' ? (fwRes.value || {}) : null;
    const d = fw?.defaults || {};
    const def = { input: d.input || 'ACCEPT', output: d.output || 'ACCEPT', forward: d.forward || 'REJECT', syn: Boolean(d.synflood_protect), sw: Boolean(d.flow_offloading), hw: Boolean(d.flow_offloading_hw), fc: Boolean(d.fullcone) };
    const zones = fw?.zones || [];
    const snat = fw?.snat || [];
    const rOk = rRes.status === 'fulfilled';
    const rules = rOk ? (rRes.value?.rules || []) : [];
    const enR = rules.filter((r) => r.enabled !== false).length;

    const kpiRow = telGrid([
      !fw ? ['流量转发加速', '—', '读取异常', 'warn'] : ['流量转发加速', def.hw ? '硬件加速已开启' : def.sw ? '软件快速转发' : '常规状态检测', def.hw ? '硬件流表协同卸载运行中' : def.sw ? '内核快速转发已启用' : '逐包软件防火墙检测', def.hw ? 'ok' : def.sw ? 'info' : 'neutral'],
      !fw ? ['默认安全策略', '—', '读取异常', 'warn'] : ['默认安全策略', `入站 ${def.input} / 转发 ${def.forward}`, `出站 ${def.output} · SYN 泛洪保护 ${def.syn ? '已开启' : '已关闭'}`, def.syn ? 'ok' : 'neutral'],
      ['安全规则与 NAT', rOk ? `${enR} / ${rules.length} 条生效` : '读取异常', !fw ? '区域与 NAT 未上报' : `${zones.length} 个区域 · ${snat.length} 条 SNAT · FullCone ${def.fc ? '开启' : '关闭'}`, rOk ? 'info' : 'warn'],
    ], 3);

    const swF = mkSwitch('软件快速转发卸载', '对已建立连接跳过重复协议栈检查', def.sw, (c) => { if (!c) hwF.chk.checked = false; }, rp);
    const hwF = mkSwitch('硬件流量加速卸载', '将成熟连接下发至硬件流表实现线速转发', def.hw, (c) => { if (c) swF.chk.checked = true; }, rp);
    const synS = mkSwitch('SYN 洪水攻击防护', '自动抑制异常高频 TCP 半连接探测', def.syn, null, rp);
    const fcS = mkSwitch('FullCone 全锥形 NAT', '显著改善主机游戏联机与语音 P2P 穿透成功率', def.fc, null, rp);
    const inS = mkSelect(POLICY_OPTS, def.input, { disabled: rp });
    const outS = mkSelect(POLICY_OPTS, def.output, { disabled: rp });
    const fwdS = mkSelect(POLICY_OPTS, def.forward, { disabled: rp });
    const saveB = subBtn('保存全局安全设置', rp);

    const gCard = fw
      ? renderCard(
        mkHead(
          headB('全局安全防护与硬件加速策略', def.hw ? 'ok' : def.sw ? 'info' : 'muted', def.hw ? '硬件加速已启用' : def.sw ? '软件加速' : '标准检测', def.hw),
          h('div', { class: 'sec-chips' },
            renderBadge(def.syn ? 'ok' : 'muted', `SYN 防护 ${def.syn ? '开启' : '关闭'}`),
            renderBadge(def.fc ? 'info' : 'muted', `FullCone ${def.fc ? '开启' : '关闭'}`))
        ),
        h('form', {
          class: 'stack',
          onInput: () => { localDirty = true; },
          onChange: () => { localDirty = true; },
          onSubmit: async (ev) => { ev.preventDefault(); await track(() => postAct(ctx, `${SEC_API}firewall`, { action: 'update_defaults', flow_offloading: swF.chk.checked, flow_offloading_hw: hwF.chk.checked, synflood_protect: synS.chk.checked, fullcone: fcS.chk.checked, input: inS.value, output: outS.value, forward: fwdS.value }, '全局防火墙策略已保存', reload, saveB)); },
        },
        h('div', { class: 'sec-switch-grid' }, hwF.row, swF.row, synS.row, fcS.row),
        fgrid(mkField('默认入站策略', inS), mkField('默认出站策略', outS), mkField('默认跨区转发策略', fwdS)),
        spread(muted('下方自定义通信规则与阻断策略优先于流量加速流表准入执行。'), saveB))
      )
      : renderLoadError('防火墙全局策略加载失败', fwRes.reason, reload);

    const subHost = stk();
    const paintSub = () => {
      clearEl(subHost);
      const tabBar = symTabs([
        { id: 'rules', label: `通信规则 (${rules.length})` },
        { id: 'zones', label: `安全区域 (${zones.length})` },
        { id: 'snat', label: `源地址转换 SNAT (${snat.length})` },
      ], subTab, (id) => { subTab = vs.fwSubTab = id; paintSub(); });

      if (subTab === 'rules') {
        subHost.appendChild(rOk ? renderCard(
          mkHead(rowBox(10, tabBar, renderBadge(enR ? 'ok' : 'muted', `${enR}/${rules.length} 启用`)), sBtn('+ 新建规则', 'btn-sm btn-primary', () => openRuleModal(ctx, null, zones, reload, track), rp)),
          tableFinder(vs, 'fwFilter_' + subTab, '筛选当前列表', [
            { label: '规则名称', render: (r) => h('strong', null, r.name || r.id || '--') },
            { label: '流量方向', render: (r) => h('span', { class: 'sec-flow' }, zoneTag(r.src), h('span', { class: 't-muted' }, '→'), zoneTag(r.dest, true)) },
            { label: '协议', mono: true, render: (r) => h('span', { class: 'sec-chip' }, protoLbl(r.proto)) },
            { label: '目标端口', mono: true, render: (r) => r.dest_port || '全部端口' },
            { label: '动作', render: (r) => policyB(r.target) },
            toggleCell(ctx, `${SEC_API}rules`, (r, next) => ({ action: 'edit', id: r.id || r.name, name: r.name || r.id, src: String(r.src ?? ''), dest: String(r.dest ?? ''), proto: r.proto || 'all', family: r.family || '', dest_port: r.dest_port || '', target: r.target || 'ACCEPT', enabled: next }), (r) => `规则「${r.name || r.id}」`, reload, rp, track),
            {
              label: '操作', align: 'right',
              render: (r) => editDel(() => openRuleModal(ctx, r, zones, reload, track), sBtn('删除', 'btn-sm btn-danger', () => confirmModal(ctx, {
                title: '删除通信规则', message: `确定删除「${r.name || r.id}」吗？`,
                onConfirm: () => track(async () => { const id = r.id || r.name; await ctx.api.del(`${SEC_API}rules?id=${encodeURIComponent(id)}`, { id, name: r.name || id, action: 'delete' }, LONG_OPTS); ctx.store.toast(`已删除 ${r.name || id}`, 'ok'); await reload(); }),
              }), rp, { style: ACT_BTN_STYLE }), rp),
            },
          ], rules, '暂无自定义防火墙通信规则')
        ) : renderLoadError('通信规则加载失败', rRes.reason, reload));
      } else if (subTab === 'zones') {
        subHost.appendChild(renderCard(
          mkHead(rowBox(10, tabBar, renderBadge('muted', `${zones.length} 个区域`))),
          tableFinder(vs, 'fwFilter_' + subTab, '筛选当前列表', [
            { label: '安全区域', render: (r) => zoneTag(r.name) },
            { label: '入站策略', render: (r) => policyB(r.input) },
            { label: '出站策略', render: (r) => policyB(r.output) },
            { label: '转发策略', render: (r) => policyB(r.forward) },
            { label: 'NAT 伪装', render: (r) => renderBadge(r.masq ? 'ok' : 'muted', r.masq ? '已开启' : '已关闭') },
            { label: 'MSS 钳制', render: (r) => renderBadge(r.mtu_fix ? 'info' : 'muted', r.mtu_fix ? '已开启' : '已关闭') },
            { label: '操作', align: 'right', render: (r) => rightOps(sBtn('编辑', 'btn-sm', () => openZoneModal(ctx, r, reload, track), rp, { style: ACT_BTN_STYLE })) },
          ], zones, '暂无安全区域')
        ));
      } else {
        subHost.appendChild(renderCard(
          mkHead(rowBox(10, tabBar, renderBadge(snat.length ? 'info' : 'muted', `${snat.length} 条`)), sBtn('+ 新建 SNAT', 'btn-sm btn-primary', () => openSnatModal(ctx, null, zones, reload, track), rp)),
          tableFinder(vs, 'fwFilter_' + subTab, '筛选当前列表', [
            { label: '规则名称', render: (r) => h('strong', null, r.name || r.id || '--') },
            { label: '出站区域', render: (r) => zoneTag(r.src || 'wan') },
            { label: '协议', mono: true, render: (r) => h('span', { class: 'sec-chip' }, protoLbl(r.proto || 'all')) },
            { label: '源地址 → 目标地址', mono: true, render: (r) => `${r.src_ip || '任意'} → ${r.dest_ip || '任意'}` },
            { label: '转换方式', render: (r) => rowBox(6, renderBadge(r.target === 'MASQUERADE' ? 'ok' : 'info', r.target || 'SNAT'), r.snat_ip ? h('span', { class: 'mono t-caption' }, `${r.snat_ip}${r.snat_port ? `:${r.snat_port}` : ''}`) : null) },
            toggleCell(ctx, `${SEC_API}firewall`, (r, next) => ({ action: 'edit_snat', id: r.id || r.name, name: r.name || r.id, src: r.src || 'wan', proto: r.proto || 'all', src_ip: r.src_ip || '', dest_ip: r.dest_ip || '', target: r.target || 'SNAT', snat_ip: r.snat_ip || '', snat_port: r.snat_port || '', enabled: next }), (r) => `SNAT「${r.name || r.id}」`, reload, rp, track),
            { label: '操作', align: 'right', render: (r) => editDel(() => openSnatModal(ctx, r, zones, reload, track), trackedCfmBtn(track, ctx, '删除', '删除 SNAT', `确定删除「${r.name || r.id}」吗？`, `${SEC_API}firewall`, { action: 'del_snat', id: r.id || r.name, name: r.name || r.id }, `已删除 ${r.name || r.id}`, reload, rp), rp) },
          ], snat, '暂无 SNAT 源地址转换规则')
        ));
      }
    };
    paintSub();
    const refs = readout(ctx, '地址集合与防火墙配置片段', async () => {
      const [sets, ruleset] = await Promise.allSettled([
        ctx.api.get('/api/security/ipsets'), ctx.api.get('/api/security/nftables'),
      ]);
      const rows = sets.value?.ipsets;
      const snippets = ruleset.value?.snippets;
      const generation = ruleset.value?.policy_gen;
      return stk(
        h('strong', { class: 'sub-head' }, 'IP 地址集合'),
        Array.isArray(rows) ? renderDataTable([
          { label: '集合名称', key: 'name', mono: true },
          { label: '地址族', key: 'family' },
          { label: '匹配方式', key: 'match', mono: true },
          { label: '配置条目', key: 'entry_count', align: 'right', mono: true },
        ], rows, '未配置地址集合') : muted('地址集合未上报'),
        spread(h('strong', { class: 'sub-head' }, 'nftables 配置片段'),
          h('span', { class: 'hint mono' }, '策略代次 ' + (generation ?? '—'))),
        Array.isArray(snippets) ? renderDataTable([{ label: '配置文件', mono: true, render: name => name }],
          snippets, '未配置独立片段') : muted('片段清单未上报')
      );
    });
    return securityDesk(kpiRow, gCard, subHost, refs);
  });
  host._sseBusy = () => localDirty || busy() || Boolean(host.querySelector?.('.bench-readout[open]'));
  await refresh();
  return host;
}

// =========================================================================
// 3. 端口转发（顶部概览 + 快捷服务预设栏 + 舒适内联创建表单 + 平铺 DMZ）
// =========================================================================

function openNatModal(ctx, ex, clients, cliErr, reload, track = passTrack) {
  const edit = Boolean(ex);
  const old = ex ? (ex.name || ex.id || '') : '';
  const nameIn = mkInput({ class: 'input', placeholder: '如 NAS-HTTPS', value: old });
  const proS = mkSelect(NAT_PROTO, ex?.proto ? normProto(ex.proto) : 'tcp');
  const srcIn = mIn(ex?.src_dport || '', '8443 或 8000-8010', false);
  const dpIn = mIn(ex?.dest_port || '', '留空同外网端口', false);
  const ipIn = mIn(ex?.dest_ip || '', '192.168.10.50', false);
  const enSw = mkSwitch('启用端口转发', '关闭后规则保留但暂不生效', ex ? ex.enabled !== false : true);

  const on = (clients || []).filter((c) => c && validIpv4(c.ip) && c.online !== false);
  const off = (clients || []).filter((c) => c && validIpv4(c.ip) && c.online === false);
  const pills = [];
  const pillHost = h('div', { class: 'scenario-pills' });
  const syncP = () => { const ip = ipIn.value.trim(); for (const p of pills) p.b.className = `scenario-pill ${p.ip === ip ? 'active' : ''}`.trim(); };
  for (const c of on.slice(0, 10)) {
    const b = h('button', { type: 'button', class: `scenario-pill ${c.ip === ipIn.value.trim() ? 'active' : ''}`.trim(), onClick: () => { ipIn.value = c.ip; syncP(); } }, `${devLbl(c)} · ${c.ip}`);
    pills.push({ ip: c.ip, b });
    pillHost.appendChild(b);
  }
  ipIn.addEventListener('input', syncP);

  let extraS = null;
  if (on.length > 10 || off.length) {
    extraS = mkSelect([
      { value: '', label: `更多设备（在线 ${on.length} · 离线 ${off.length}）…` },
      ...on.map((c) => ({ value: c.ip, label: `${devLbl(c)} (${c.ip})` })),
      ...off.map((c) => ({ value: c.ip, label: `[离线] ${devLbl(c, '设备')} (${c.ip})` })),
    ], '');
    extraS.addEventListener('change', () => { if (extraS.value) { ipIn.value = extraS.value; syncP(); } });
  }

  const saveB = mkBtn(edit ? '保存修改' : '创建转发', 'btn-primary', async () => {
    const name = clean(nameIn.value); const sp = clean(srcIn.value); const ip = clean(ipIn.value); const dp = clean(dpIn.value) || sp;
    if (!validSafeName(name)) return warn(ctx, '请输入有效规则名称', nameIn);
    if (!validPortSpec(sp, false)) return warn(ctx, '外网端口须为单端口或端口段', srcIn);
    if (!validIpv4(ip)) return warn(ctx, '内网目标 IPv4 无效', ipIn);
    if (!validPortSpec(dp, false)) return warn(ctx, '内网端口格式无效', dpIn);
    await track(() => postAct(ctx, `${SEC_API}nat`, { action: edit ? 'edit' : 'add', id: edit ? (ex.id || old) : name, old_name: edit ? old : '', name, src: ex?.src || 'wan', dest: ex?.dest || 'lan', proto: proS.value, src_dport: sp, dest_ip: ip, dest_port: dp, enabled: enSw.chk.checked }, `端口转发「${name}」已${edit ? '更新' : '创建'}`, async () => { ctx.store.closeModal(); await reload(); }, saveB));
  });

  ctx.store.openModal(edit ? `编辑端口转发 · ${old}` : '新建端口转发规则', stk(
    fgrid(mkField('规则名称', nameIn), mkField('转发协议', proS), mkField('外网端口', srcIn), mkField('内网端口', dpIn)),
    mkField('内网目标主机 IPv4', ipIn),
    h('div', { class: 'stack sec-panel', style: { gap: '8px' } }, h('strong', { class: 't-caption' }, `点选在线终端 (${on.length})`), cliErr ? muted('终端列表暂不可用，请手动输入 IPv4') : (on.length ? pillHost : muted('当前无在线终端')), extraS),
    enSw.row
  ), mkFoot(ctx, saveB));
}

async function renderNatView(ctx) {
  let localDirty = false;
  let createExpanded = false;
  const { busy, track } = mkBusy();
  const { host, refresh } = createRevMount(async (reload) => {
    const rp = isReplay(ctx);
    const [nRes, cRes] = await Promise.allSettled([ctx.api.get(`${SEC_API}nat`), ctx.api.get('/api/clients/list')]);
    if (nRes.status === 'rejected') return renderLoadError('端口转发加载失败', nRes.reason, reload);
    localDirty = false;
    const nat = nRes.value || {};
    const rows = nat.redirects || [];
    const cliErr = cRes.status === 'rejected';
    const clients = cRes.status === 'fulfilled' ? (cRes.value?.clients || []) : [];
    const ipHost = new Map();
    for (const c of clients) if (c?.ip && c.hostname && c.hostname !== '*') ipHost.set(c.ip, c.hostname);
    const on = clients.filter((c) => c && validIpv4(c.ip) && c.online !== false);
    const enCnt = rows.filter((r) => r.enabled !== false).length;
    const dmz = nat.dmz || {};
    const dmzEn = Boolean(dmz.enabled);
    const dmzIp = String(dmz.dest_ip || '').trim();
    const dmzZ = String(dmz.src_zone || 'wan');

    const kpiRow = telGrid([
      ['端口映射规则', `${enCnt} / ${rows.length} 条生效`, rows.length ? 'WAN 外网入站精准转发至局域网服务' : '点击下方快捷预设即可一键填充规则', enCnt ? 'ok' : 'info'],
      cliErr ? ['在线目标主机', '—', '终端读取异常', 'warn'] : ['在线目标主机', `${on.length} 台在线可选`, on[0] ? `推荐主机：${devLbl(on[0])} (${on[0].ip})` : '支持绑定局域网任意固定 IPv4 主机', on.length ? 'info' : 'neutral'],
      ['DMZ 全端口暴露', dmzEn ? `已指向 ${dmzIp || '--'}` : '已关闭（安全推荐）', dmzEn ? `${dmzZ.toUpperCase()} 未匹配入站流量全量转发` : '仅开放明确配置的端口转发规则', dmzEn ? 'warn' : 'ok'],
    ], 3);

    // Inline comfortable quick-create panel (expanded by default when empty, or on preset / + 新建转发 click)
    let panelOpen = createExpanded || rows.length === 0;
    const qNameIn = mkInput({ class: 'input', placeholder: '如 NAS 文件服务', disabled: rp });
    const qProtoSel = mkSelect(NAT_PROTO, 'tcp', { disabled: rp });
    const qExtIn = mIn('', '外网端口，如 5001', rp);
    const qIpIn = mIn(on[0]?.ip || '', '内网主机 IPv4，如 192.168.10.10', rp);
    const qIntIn = mIn('', '内网端口（留空同外网）', rp);
    const qHint = h('span', { class: 't-caption t-muted' }, '选择上方服务模板或直接填写端口与目标主机，保存后即时写入硬件 NAT 转发表。');
    const qDevPills = [];
    const qDevStrip = on.length ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
      h('span', { class: 't-caption t-muted' }, '一键选设备：'),
      ...on.slice(0, 6).map((c) => {
        const b = h('button', {
          type: 'button',
          class: `scenario-pill${c.ip === qIpIn.value.trim() ? ' active' : ''}`,
          disabled: rp,
          onClick: () => {
            qIpIn.value = c.ip;
            localDirty = true;
            for (const item of qDevPills) item.b.className = `scenario-pill${item.ip === c.ip ? ' active' : ''}`;
          },
        }, `${devLbl(c)} · ${c.ip}`);
        qDevPills.push({ ip: c.ip, b });
        return b;
      })) : null;
    qIpIn.addEventListener('input', () => {
      const cur = qIpIn.value.trim();
      for (const item of qDevPills) item.b.className = `scenario-pill${item.ip === cur ? ' active' : ''}`;
    });

    const qCreateBtn = subBtn('立即创建转发规则', rp);
    const qCollapseBtn = mkBtn('收起表单', 'btn-sm btn-ghost', () => {
      panelOpen = createExpanded = false;
      localDirty = false;
      syncPanelVis();
    });
    const inlineFormWrap = h('form', {
      class: 'soft-panel stack',
      onInput: () => { localDirty = true; },
      onChange: () => { localDirty = true; },
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (rp) return;
        const name = clean(qNameIn.value); const sp = clean(qExtIn.value); const ip = clean(qIpIn.value); const dp = clean(qIntIn.value) || sp;
        if (!validSafeName(name)) return warn(ctx, '请填写有效的规则名称', qNameIn);
        if (!validPortSpec(sp, false)) return warn(ctx, '外网端口须为 1–65535 单端口或端口段', qExtIn);
        if (!validIpv4(ip)) return warn(ctx, '请填写有效的局域网目标 IPv4 地址', qIpIn);
        if (!validPortSpec(dp, false)) return warn(ctx, '内网端口须为 1–65535 单端口或端口段', qIntIn);
        await track(() => postAct(ctx, `${SEC_API}nat`, {
          action: 'add', id: name, old_name: '', name, src: 'wan', dest: 'lan',
          proto: qProtoSel.value, src_dport: sp, dest_ip: ip, dest_port: dp, enabled: true,
        }, `端口转发「${name}」已创建`, async () => { createExpanded = false; await reload(); }, qCreateBtn));
      },
    },
    spread(h('strong', { class: 'sub-head' }, '快速创建端口转发'), rows.length > 0 ? qCollapseBtn : renderBadge('info', '快捷向导')),
    fgrid(
      mkField('规则名称', qNameIn),
      mkField('转发协议', qProtoSel),
      mkField('外网访问端口', qExtIn),
      mkField('内网目标主机 IPv4', qIpIn),
      mkField('内网服务端口', qIntIn)
    ),
    qDevStrip,
    spread(qHint, qCreateBtn));

    const presetBtns = [];
    const applyPreset = (pr, btnEl) => {
      panelOpen = createExpanded = true;
      localDirty = true;
      syncPanelVis();
      const existingNames = new Set(rows.map((r) => String(r.name || r.id || '').toLowerCase()));
      let cand = pr.name;
      let seq = 2;
      while (existingNames.has(cand.toLowerCase())) { cand = `${pr.name}-${seq++}`; }
      qNameIn.value = cand;
      qProtoSel.value = pr.proto;
      qExtIn.value = pr.src_dport;
      qIntIn.value = pr.dest_port;
      if (!qIpIn.value.trim() && on[0]?.ip) {
        qIpIn.value = on[0].ip;
        for (const item of qDevPills) item.b.className = `scenario-pill${item.ip === on[0].ip ? ' active' : ''}`;
      }
      qHint.textContent = `已预填模板「${pr.label.replace(/^\+\s*/, '')}」：${pr.desc}，确认内网目标主机 IP 后点击右侧创建即可。`;
      for (const b of presetBtns) b.className = `scenario-pill${b === btnEl ? ' active' : ''}`;
      (qIpIn.value.trim() ? qCreateBtn : qIpIn).focus?.();
    };

    const presetBar = h('div', { class: 'preset-pills-bar row', style: { gap: '8px', flexWrap: 'wrap' } },
      h('span', { class: 't-caption t-muted', style: { fontWeight: '600' } }, '常用端口模板：'),
      ...NAT_PRESETS.map((pr) => {
        const b = h('button', {
          type: 'button',
          class: 'scenario-pill',
          disabled: rp,
          title: `${pr.desc} (${pr.proto.toUpperCase()} ${pr.src_dport} -> ${pr.dest_port})`,
          onClick: () => applyPreset(pr, b),
        }, pr.label);
        presetBtns.push(b);
        return b;
      })
    );

    const syncPanelVis = () => {
      inlineFormWrap.style.display = panelOpen ? 'flex' : 'none';
    };
    syncPanelVis();

    const rulesCard = renderCard(
      mkHead(
        headB('端口转发规则', enCnt ? 'ok' : 'muted', `${enCnt}/${rows.length} 启用`),
        sBtn('+ 新建转发', 'btn-sm btn-primary', () => {
          if (!panelOpen) {
            panelOpen = createExpanded = true;
            syncPanelVis();
            qNameIn.focus?.();
          } else {
            openNatModal(ctx, null, clients, cliErr, reload, track);
          }
        }, rp)
      ),
      stk(
        presetBar,
        inlineFormWrap,
        tableFinder(ctx.viewState || {}, 'natFilter', '按规则、端口或内网目标查找', [
          { label: '规则名称', render: (r) => h('div', null, h('strong', null, r.name || r.id || '--'), muted(`${String(r.src || 'wan').toUpperCase()} → ${String(r.dest || 'lan').toUpperCase()}`, true)) },
          { label: '协议', render: (r) => renderBadge('info', protoLbl(r.proto)) },
          { label: '外网端口', mono: true, render: (r) => r.src_dport || '全部' },
          { label: '内网目标地址', render: (r) => h('div', null, h('div', { class: 'mono' }, `${r.dest_ip || '--'} : ${r.dest_port || r.src_dport || '--'}`), ipHost.get(r.dest_ip) ? muted(ipHost.get(r.dest_ip)) : null) },
          toggleCell(ctx, `${SEC_API}nat`, (r, next) => ({ action: 'edit', id: r.id || r.name, old_name: r.name || r.id, name: r.name || r.id, src: r.src || 'wan', dest: r.dest || 'lan', proto: r.proto || 'tcp', src_dport: r.src_dport, dest_ip: r.dest_ip, dest_port: r.dest_port || r.src_dport, enabled: next }), (r) => `「${r.name || r.id}」`, reload, rp, track),
          { label: '操作', align: 'right', render: (r) => editDel(() => openNatModal(ctx, r, clients, cliErr, reload, track), trackedCfmBtn(track, ctx, '删除', '删除转发规则', `确定删除「${r.name || r.id}」吗？`, `${SEC_API}nat`, { action: 'delete', id: r.id || r.name, name: r.name || r.id }, `已删除 ${r.name || r.id}`, reload, rp), rp) },
        ], rows, '暂无已保存的端口转发规则，点选上方常用模板可一键创建')
      )
    );

    const dmzSw = mkSwitch('启用 DMZ 宿主机（全端口映射）', '将外网未匹配其他规则的全部入站连接转发至指定内网主机', dmzEn, null, rp);
    const dmzIn = mIn(dmzIp, '如 192.168.10.50', rp);
    const pick = mkSelect([{ value: '', label: '从在线终端快速填入…' }, ...on.map((c) => ({ value: c.ip, label: `${devLbl(c)} (${c.ip})` }))], '', { disabled: rp });
    pick.addEventListener('change', () => { if (pick.value) { dmzIn.value = pick.value; localDirty = true; } });
    const dmzB = subBtn('保存 DMZ 设置', rp);
    const saveDmz = (enabled, ip) => track(async () => { await ctx.api.post(`${SEC_API}nat`, { action: 'set_dmz', enabled, dest_ip: ip, src_zone: dmzZ }, LONG_OPTS); ctx.store.toast(enabled ? `DMZ 已指向 ${ip}` : 'DMZ 已关闭', 'ok'); await reload(); });

    const dmzCard = renderCard(
      mkHead(headB('DMZ 宿主机设置', dmzEn ? 'warn' : 'muted', dmzEn ? `已暴露 · ${dmzIp || '--'}` : '已关闭', dmzEn)),
      h('form', {
        class: 'stack',
        onInput: () => { localDirty = true; },
        onChange: () => { localDirty = true; },
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (rp) return;
          const ip = dmzIn.value.trim(); const en = dmzSw.chk.checked;
          if (en && !validIpv4(ip)) return warn(ctx, '开启 DMZ 须填写有效局域网 IPv4', dmzIn);
          if (ip && !validIpv4(ip)) return warn(ctx, 'IPv4 地址格式无效', dmzIn);
          if (en && (!dmzEn || ip !== dmzIp)) return confirmModal(ctx, { title: '确认开启 DMZ 全端口暴露', message: `${dmzZ.toUpperCase()} 全部未匹配入站端口将直接暴露至 ${ip}，确认继续吗？`, confirmLabel: '确认开启', onConfirm: () => saveDmz(true, ip) });
          dmzB.disabled = true;
          try { await saveDmz(en, ip); } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); dmzB.disabled = rp; }
        },
      },
      dmzSw.row,
      h('div', { class: 'grid-2' }, mkField('DMZ 内网主机 IPv4', dmzIn), mkField('快速选择在线终端', pick)),
      spread(muted('日常服务建议优先使用上方精确端口转发；若开启 DMZ 请确保目标主机自身防火墙已开启。'), dmzB))
    );

    return securityDesk(kpiRow, rulesCard, dmzCard);
  });
  host._sseBusy = () => localDirty || busy();
  await refresh();
  return host;
}

// =========================================================================
// 4. 访问与远程（密码与会话 | SSH 与 HTTPS | DDNSTO 远程）
// =========================================================================

function openSshKeyModal(ctx, reload, track = passTrack) {
  const area = h('textarea', { class: 'textarea mono', rows: 4, placeholder: '粘贴单行 SSH 公钥（ssh-ed25519 / ssh-rsa / ecdsa-）' });
  const saveB = mkBtn('添加公钥', 'btn-primary', async () => {
    const key = String(area.value || '').trim();
    if (!key || key.includes('\n') || key.includes('\r')) return warn(ctx, '请粘贴单行公钥', area);
    if (!key.startsWith('ssh-') && !key.startsWith('ecdsa-') && !key.startsWith('sk-')) return warn(ctx, '公钥须以 ssh-/ecdsa-/sk- 开头', area);
    await track(() => postAct(ctx, `${SEC_API}access`, { action: 'add_ssh_key', key }, 'SSH 公钥已添加', async () => { ctx.store.closeModal(); await reload(); }, saveB));
  });
  ctx.store.openModal('添加 SSH 授权公钥', stk(mkField('公钥内容', area), muted('自动写入 /etc/dropbear/authorized_keys（权限 0600）。')), mkFoot(ctx, saveB));
}

async function openDdnstoLogs(ctx) {
  const pre = h('pre', { class: 'code-block sec-log-modal' }, '读取中…');
  let raw = '';
  const load = async () => {
    pre.textContent = '读取中…';
    try {
      const r = await ctx.api.get(`${SEC_API}ddnsto/logs`);
      raw = Array.isArray(r?.lines) ? r.lines.join('\n') : Array.isArray(r?.logs) ? r.logs.join('\n') : String(r?.log || r?.logs || r?.output || '');
      pre.textContent = raw.trim() || '暂无日志。';
    } catch (e) { raw = ''; pre.textContent = `日志读取失败：${errMsg(e)}`; }
  };
  ctx.store.openModal('DDNSTO 运行日志', pre, rowBox(8, mkBtn('复制日志', '', () => copyText(ctx, raw || pre.textContent, '已复制')), mkBtn('关闭', 'btn-primary', () => ctx.store.closeModal())));
  await load();
}

async function renderAccountTab(ctx, reload, track = passTrack, setDraftCheck = null) {
  const rp = isReplay(ctx);
  const pwEmpty = Boolean(ctx.store?.getState?.()?.auth?.passwordEmpty);
  const pwIn = (ac, ph) => mkInput({ class: 'input', type: 'password', autocomplete: ac, placeholder: ph, disabled: rp });
  const curIn = pwIn('current-password', pwEmpty ? '当前为空可留空' : '输入当前管理员密码');
  const newIn = pwIn('new-password', '至少 4 位字符');
  const cfmIn = pwIn('new-password', '再次输入新密码');
  const pwB = subBtn('更新管理员密码', rp);

  const pwCard = renderCard('修改管理员密码', h('form', {
    class: 'stack',
    onSubmit: async (ev) => {
      ev.preventDefault();
      if (rp) return;
      const cur = curIn.value; const np = newIn.value;
      if (!pwEmpty && !cur) return warn(ctx, '请输入当前密码', curIn);
      if (np.length < 4 || utf8ByteLen(np) > 128) return warn(ctx, '密码须 >=4 位且 <=128 字节', newIn);
      if (/[\x00-\x1f\x7f]/.test(np)) return warn(ctx, '密码不可含控制符', newIn);
      if (np !== cfmIn.value) return warn(ctx, '两次输入的密码不一致', cfmIn);
      pwB.disabled = true;
      await track(async () => {
        try {
          if (typeof ctx.api.setPassword === 'function') await ctx.api.setPassword(np, cur);
          else await ctx.api.post('/api/auth/password', { new_password: np, current_password: cur }, LONG_OPTS);
          curIn.value = newIn.value = cfmIn.value = '';
          ctx.store.setState?.((s) => ({ auth: { ...s.auth, passwordEmpty: false } }));
          ctx.store.toast('管理员密码已更新', 'ok');
        } catch (e) { ctx.store.toast(e?.code === 'INVALID_CURRENT_PASSWORD' ? '当前密码不正确' : `修改失败：${errMsg(e)}`, 'danger'); } finally { pwB.disabled = rp; }
      });
    },
  }, fgrid(mkPwField('当前密码', curIn), mkPwField('新管理员密码', newIn), mkPwField('确认新密码', cfmIn)), spread(muted('同时更新管理后台与 SSH root 登录密码。'), pwB)));

  let sessCard;
  try {
    const sess = await ctx.api.get(`${SEC_API}sessions`);
    const rows = (Array.isArray(sess?.sessions) ? sess.sessions : []).map((r, i) => ({ ...r, _i: i }));
    sessCard = renderCard(
      mkHead(headB('活跃登录会话', 'info', `${rows.length} 个`)),
      renderDataTable([
        { label: '管理员账号', render: (r) => rowBox(8, h('strong', null, r.username || 'root'), r.current ? renderBadge('info', '当前窗口') : null) },
        { label: '会话编号', mono: true, render: (r) => r.session_ref || r.ref || `会话 #${r._i + 1}` },
        { label: '登录时间', mono: true, render: (r) => fmtTs(r.created_at_sec) },
        { label: '剩余有效期', render: (r) => h('div', null, h('div', null, fmtRemain(r.expires_at_sec)), r.expires_at_sec ? muted(fmtTs(r.expires_at_sec), true) : null) },
        {
          label: '操作', align: 'right',
          render: (r) => {
            const ref = r.session_ref || r.ref || r.id || r.session_id || '';
            const disp = r.session_ref || r.ref || `会话 #${r._i + 1}`;
            return rightOps(sBtn('结束会话', 'btn-sm btn-danger', () => confirmModal(ctx, {
              title: '强制结束登录会话', confirmLabel: '确认结束',
              message: r.current ? '当前窗口会话结束后将立即锁定，需重新输入密码登录，确认继续吗？' : `确定结束「${r.username || 'root'}」（${disp}）吗？`,
              onConfirm: () => track(async () => {
                await ctx.api.del(`${SEC_API}sessions/${encodeURIComponent(ref)}`, null, LONG_OPTS);
                if (r.current) { ctx.store.toast('当前会话已结束', 'warn'); ctx.store.setState((c) => ({ auth: { ...c.auth, checked: true, authenticated: false, username: '', csrfToken: '' } })); return; }
                ctx.store.toast('会话已结束', 'ok'); await reload();
              }),
            }), rp || !ref, { style: ACT_BTN_STYLE }));
          },
        },
      ], rows, '暂无活跃登录会话')
    );
  } catch (e) { sessCard = renderLoadError('活跃会话加载失败', e, reload); }
  setDraftCheck?.(() => Boolean(curIn.value || newIn.value || cfmIn.value));
  return h('div', { class: 'sec-account-grid' }, pwCard, sessCard);
}

async function renderSshTab(ctx, reload, track = passTrack, setDraftCheck = null) {
  const rp = isReplay(ctx);
  let dirty = false;
  setDraftCheck?.(() => dirty);
  let acc;
  try { acc = await ctx.api.get(`${SEC_API}access`); } catch (e) { return renderLoadError('SSH 策略加载失败', e, reload); }
  const db = { port: String(acc.dropbear?.port || '22'), iface: acc.dropbear?.interface != null ? String(acc.dropbear.interface) : 'lan', pw: acc.dropbear?.password_auth !== undefined ? Boolean(acc.dropbear.password_auth) : true, rootPw: acc.dropbear?.root_password_auth !== undefined ? Boolean(acc.dropbear.root_password_auth) : true };
  const uhHttps = Boolean(acc.uhttpd?.redirect_https);
  const keys = (acc.ssh_keys || []).map((it, i) => (typeof it === 'string' ? { index: i, type: it.trim().split(/\s+/)[0] || 'ssh', comment: it.trim().split(/\s+/)[2] || it.slice(0, 40), fingerprint: '' } : it));

  const portIn = nIn(db.port, 1, 65535, '22', rp);
  const ifSel = mkSelect([{ value: 'lan', label: '仅局域网 LAN（安全推荐）' }, { value: 'wan', label: '外网 WAN' }, { value: '', label: '全部接口（不限定）' }], db.iface, { disabled: rp });
  const pwSw = mkSwitch('允许 SSH 密码认证', '关闭前须至少添加一把 SSH 公钥', db.pw, null, rp);
  const rootSw = mkSwitch('允许 root 密码登录', '控制 root 账号是否允许密码方式登录 SSH', db.rootPw, null, rp);
  const httpsSw = mkSwitch('强制 HTTPS 访问管理后台', '切换后自动启动 90 秒保护倒计时，若新协议无法访问将自动回退恢复', uhHttps, null, rp);
  const saveB = subBtn('保存访问策略', rp);

  const cfgCard = renderCard(
    mkHead(headB('SSH 与 HTTPS 访问安全', uhHttps ? 'ok' : 'muted', uhHttps ? '强制 HTTPS' : '允许 HTTP', uhHttps)),
    h('form', {
      class: 'stack',
      onInput: () => { dirty = true; },
      onChange: () => { dirty = true; },
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!intRange(portIn.value, 1, 65535)) return warn(ctx, 'SSH 端口须 1–65535', portIn);
        if ((!pwSw.chk.checked || !rootSw.chk.checked) && !keys.length) { ctx.store.toast('尚未添加任何 SSH 公钥，禁止关闭密码认证以免锁死命令行管理通道！', 'danger'); return; }
        await track(async () => {
          const r = await postAct(ctx, `${SEC_API}access`, { action: 'save_settings', port: String(+portIn.value), ssh_port: String(+portIn.value), interface: ifSel.value, password_auth: pwSw.chk.checked, root_password_auth: rootSw.chk.checked, redirect_https: httpsSw.chk.checked }, '访问策略已保存', null, saveB);
          if (!r) return;
          dirty = false;
          const tx = normalizeTxPayload(r);
          const pending = isTxPending(tx);
          const rem = pending ? (tx.deadline_remaining_s || 90) : 90;
          const protoName = httpsSw.chk.checked ? 'HTTPS' : 'HTTP';
          const targetProto = httpsSw.chk.checked ? P_HTTPS : P_HTTP;
          const loc = globalThis.location;
          const computedUrl = loc && targetProto !== `${loc.protocol}//`
            ? `${targetProto}${loc.hostname}${loc.pathname || '/'}${loc.search || ''}${loc.hash || ''}`
            : '';
          const targetUrl = tx?.redirect_url || computedUrl;
          if (r.reloading_http_plane || (pending && targetUrl)) {
            if (targetUrl) {
              ctx.store.toast(`Web 管理协议已切换至 ${protoName}，请前往新地址并在 ${rem} 秒内确认保留；若不可达将自动回滚`, 'warn', 8000);
              ctx.store.openModal(
                `管理协议已切换至 ${protoName}`,
                stk(
                  renderAlert(
                    'warn',
                    `${rem} 秒自动回滚保护已启动`,
                    `请点击下方按钮前往新地址，并在顶部横幅确认保留。若 ${protoName} 无法访问或证书异常，请勿断电，系统将在 ${rem} 秒倒计时结束后自动回滚至原协议。`
                  ),
                  h('div', { class: 'mono sec-break t-sub' }, targetUrl)
                ),
                rowBox(
                  8,
                  mkBtn('关闭', '', () => ctx.store.closeModal()),
                  h('a', { class: 'btn btn-primary', href: targetUrl }, '前往新管理地址 ↗')
                )
              );
              saveB.disabled = rp;
              return;
            }
            ctx.store.toast(
              pending
                ? `Web 管理服务正在重载，请在 ${rem} 秒内点击顶部横幅确认保留；若失联将自动回滚`
                : `Web 管理协议正在切换至 ${protoName}，约 2 秒后自动刷新…`,
              pending ? 'warn' : 'info',
              6000
            );
            await sleep(2000);
          } else if (pending) {
            ctx.store.toast(`管理访问策略已应用，请在 ${rem} 秒内点击顶部横幅确认保留，超时将自动回滚`, 'warn', 8000);
          }
          await reload();
        });
      },
    }, fgrid(mkField('SSH 监听端口', portIn), mkField('允许访问范围', ifSel)), h('div', { class: 'sec-switch-grid' }, pwSw.row, rootSw.row, httpsSw.row), spread(muted(`当前监听：${db.iface ? db.iface.toUpperCase() : '全部接口'} :${db.port}`, true), saveB))
  );

  const keysCard = renderCard(
    mkHead(headB('SSH 授权公钥', keys.length ? 'ok' : 'muted', `${keys.length} 把`), sBtn('+ 添加公钥', 'btn-sm btn-primary', () => openSshKeyModal(ctx, reload, track), rp)),
    renderDataTable([
      { label: '密钥类型', render: (r) => renderBadge('info', r.type || 'ssh') },
      { key: 'comment', label: '公钥备注' },
      { key: 'fingerprint', label: '指纹摘要', mono: true },
      { label: '操作', align: 'right', render: (r) => rightOps(trackedCfmBtn(track, ctx, '删除', '删除 SSH 公钥', (!db.pw || !db.rootPw) && keys.length <= 1 ? '警告：已禁用密码认证，删除最后一把公钥将无法通过 SSH 登录！确认继续吗？' : `确定移除「${r.comment || r.type}」吗？`, `${SEC_API}access`, { action: 'delete_ssh_key', fingerprint: r.fingerprint || '', index: r.index ?? 0 }, '公钥已删除', reload, rp)) },
    ], keys, '尚未添加 SSH 授权公钥')
  );
  return securityDesk(cfgCard, keysCard);
}

async function renderDdnstoTab(ctx, reload, track = passTrack, setDraftCheck = null) {
  const rp = isReplay(ctx);
  let dirty = false;
  setDraftCheck?.(() => dirty);
  let d;
  try { d = await ctx.api.get(`${SEC_API}ddnsto`); } catch (e) { return renderLoadError('DDNSTO 加载失败', e, reload); }
  if (!d.installed) {
    return renderCard(
      mkHead(headB('DDNSTO 远程访问与内网穿透', 'warn', '未安装')),
      installBanner(ctx, '按需安装 DDNSTO 远程控制组件（约 4.3 MB）', '无需公网 IP 即可安全远程访问管理后台、WebDAV 网盘与远程桌面。', 'ddnsto', '一键安装 DDNSTO', reload, rp, 'btn-primary', track)
    );
  }

  const run = Boolean(d.running);
  const pid = Number(d.pid || 0);
  const ver = String(d.version || '').trim();
  const devId = String(d.device_id || d.router_id || '').trim();
  const addr = String(d.address || '').trim();
  const href = safeHref(addr);
  const hasTok = Boolean(d.has_token);
  const idxV = d.index != null && d.index !== '' ? String(d.index) : '0';
  const featOn = Boolean(d.feat_enabled);
  const featP = d.feat_port != null && d.feat_port !== '' ? String(d.feat_port) : '3033';

  const actB = sBtn(run ? '停止服务' : '启动服务', run ? 'btn-sm btn-danger' : 'btn-sm btn-primary', () => track(async () => {
    const action = run ? 'stop' : 'start';
    actB.disabled = true;
    try {
      const r = await ctx.api.post(`${SEC_API}ddnsto`, { action }, LONG_OPTS);
      const warnSt = action === 'start' && r?.running === false;
      ctx.store.toast(r?.message || (warnSt ? 'DDNSTO 未正常启动，请检查令牌与日志' : run ? '已停止' : '已启动'), warnSt ? 'warn' : 'ok');
      await reload();
    } catch (e) { ctx.store.toast(`操作失败：${errMsg(e)}`, 'danger'); actB.disabled = rp; }
  }), rp);

  const stCard = renderCard(
    mkHead(headB('DDNSTO 远程穿透状态', run ? 'ok' : 'muted', run ? (pid ? `运行中 · PID ${pid}` : '运行中') : '已停止', run), mkBtn('查看日志', 'btn-sm btn-ghost', () => openDdnstoLogs(ctx)), actB),
    h('div', { class: 'grid-2' },
      h('div', { class: 'spread sec-panel' }, h('div', { class: 'sec-break' }, muted(`设备标识 · 编号 #${idxV}${ver ? ` · v${ver}` : ''}`, true), h('div', { class: 'mono t-sub' }, devId || '启动服务后生成')), sBtn('复制', 'btn-sm', () => copyText(ctx, devId, '已复制'), !devId)),
      h('div', { class: 'spread sec-panel' }, h('div', { class: 'sec-break' }, muted('远程访问域名'), href ? extA(href, addr, 'mono t-body') : h('div', { class: `mono t-body${addr ? '' : ' t-muted'}` }, addr || '由云端控制台分配')), href ? extA(href, '打开 ↗') : null)
    )
  );

  const enSw = mkSwitch('启用 DDNSTO 远程穿透', '启动后按授权令牌自动保持加密穿透连接', Boolean(d.enabled), null, rp);
  const tokBox = mkSecret({ label: 'DDNSTO 授权令牌 (Token)', placeholder: hasTok ? '已保存（留空不变）' : '粘贴控制台获取的 Token', hasSaved: hasTok, savedText: '已配置', clearText: '清空 Token', disabled: rp });
  const idxIn = nIn(idxV, 0, 99, '0', rp);
  const addrIn = mIn(addr, 'myrouter.kooldns.cn:443', rp);
  const logSw = mkSwitch('记录详细连接日志', '用于排查穿透握手与网络重连问题', Boolean(d.logger), null, rp);
  const featSw = mkSwitch('启用 WebDAV 文件共享与远程桌面扩展', '通过穿透隧道安全访问本地挂载目录与内网桌面', featOn, null, rp);
  const fpIn = nIn(featP, 1, 65535, '3033', rp);
  const userIn = mkInput({ class: 'input', placeholder: 'admin', value: String(d.feat_username || ''), disabled: rp });
  const diskIn = mIn(d.feat_disk_path_selected || '', '/mnt/sda1', rp);
  const pwBox = mkSecret({ label: '扩展共享访问密码', placeholder: d.has_feat_password ? '已设置（留空不变）' : '设置访问密码', hasSaved: Boolean(d.has_feat_password), savedText: '已设置', clearText: '清空密码', disabled: rp });
  const saveB = subBtn('保存并应用', rp);

  return stk(stCard, renderCard('穿透连接与 WebDAV 共享配置', h('form', {
    class: 'stack',
    onInput: () => { dirty = true; },
    onChange: () => { dirty = true; },
    onSubmit: async (ev) => {
      ev.preventDefault();
      if (rp) return;
      const tv = tokBox.input.value.trim();
      if (enSw.chk.checked && (tokBox.clearChk.checked || (!hasTok && !tv))) return warn(ctx, '启用 DDNSTO 须填写授权令牌', tokBox.input);
      if (!intRange(idxIn.value, 0, 99)) return warn(ctx, '设备编号须 0–99', idxIn);
      if (!intRange(fpIn.value, 1, 65535)) return warn(ctx, '端口须 1–65535', fpIn);
      const p = { action: 'save', enabled: enSw.chk.checked, index: +idxIn.value, logger: logSw.chk.checked, address: addrIn.value.trim(), feat_enabled: featSw.chk.checked, feat_port: +fpIn.value, feat_username: userIn.value.trim(), feat_disk_path_selected: diskIn.value.trim() };
      if (tokBox.clearChk.checked) p.clear_token = true; else if (tv) p.token = tv;
      if (pwBox.clearChk.checked) p.clear_feat_password = true; else if (pwBox.input.value) p.feat_password = pwBox.input.value;
      saveB.disabled = true;
      await track(async () => {
        try {
          const r = await ctx.api.post(`${SEC_API}ddnsto`, p, LONG_OPTS);
          dirty = false;
          ctx.store.toast(r?.message || 'DDNSTO 配置已保存', enSw.chk.checked && r?.running === false ? 'warn' : 'ok');
          await reload();
        } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveB.disabled = rp; }
      });
    },
  },
  enSw.row, tokBox.wrap, fgrid(mkField('设备编号 (0–99)', idxIn), mkField('自定义绑定域名', addrIn)), logSw.row,
  h('div', { class: 'soft-panel stack' },
    rowBox(8, h('strong', { class: 'sub-head' }, 'WebDAV 文件共享与远程桌面扩展'), renderBadge(featOn ? 'info' : 'muted', featOn ? `监听端口 ${featP}` : '未开启')),
    featSw.row,
    fgrid(mkField('本地扩展端口', fpIn), mkField('共享挂载目录', diskIn), mkField('访问用户名', userIn)),
    pwBox.wrap
  ),
  spread(muted('授权令牌与共享密码均单向写入保护，不在前端回显。'), saveB))));
}

async function renderAccessView(ctx, init = 'account') {
  const vs = ctx?.viewState || {};
  let tab = ['account', 'ssh', 'ddnsto'].includes(vs.accTab) ? vs.accTab : (['account', 'ssh', 'ddnsto'].includes(init) ? init : 'account');
  vs.accTab = tab;
  const { busy, track } = mkBusy();
  let accDraft = () => false;
  const setDraft = (fn) => { accDraft = typeof fn === 'function' ? fn : () => false; };
  const { host, refresh } = createRevMount(async (reload) => {
    ctx.sse?.setTopics?.(tab === 'account' ? ['access'] : []);
    accDraft = () => false;
    const tabsBar = symTabs([{ id: 'account', label: '密码与会话' }, { id: 'ssh', label: 'SSH 与 HTTPS' }, { id: 'ddnsto', label: 'DDNSTO 远程' }], tab, (id) => { if (id !== tab) { tab = vs.accTab = id; reload(); } });
    return h('div', { class: 'stack sec-access-bench' }, tabsBar, tab === 'ssh' ? await renderSshTab(ctx, reload, track, setDraft) : tab === 'ddnsto' ? await renderDdnstoTab(ctx, reload, track, setDraft) : await renderAccountTab(ctx, reload, track, setDraft));
  });
  host._sseBusy = () => accDraft() || busy();
  await refresh();
  return host;
}

export async function renderView(ctx, subRoute) {
  const s = String(subRoute || 'proxy').toLowerCase();
  if (s === 'portal') return renderPortalTab(ctx);
  if (s === 'pppoe') return renderPppoeServerTab(ctx);
  if (s === 'vpn' || s === 'ipsec' || s === 'wireguard') return renderVpnView(ctx);
  if (s === 'firewall' || s === 'rules') return renderFirewallView(ctx);
  if (s === 'nat') return renderNatView(ctx);
  if (s === 'access' || s === 'ssh' || s === 'ddnsto') return renderAccessView(ctx, s === 'ddnsto' ? 'ddnsto' : s === 'ssh' ? 'ssh' : 'account');
  return renderGlobalProxyView(ctx);
}
