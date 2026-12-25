// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Chinese App Store & Native Zero-SSH Plugin Config Hub

import {
  h,
  clearEl as clr,
  copyText,
  fmtBytes,
  renderAlert as alrt,
  renderBadge as bdg,
  renderButton as btn,
  renderCard,
  renderDataTable as tbl,
  renderField as fld,
  renderModalActions as mFoot,
  renderPasswordToggle,
  renderSelect as sel,
  renderSwitchRow as swRow,
} from '../../lib/ui-kit.js';
import { openMihomoUpload } from '../../lib/mihomo-upload.js';
import { renderUiIconSvg } from '../../lib/icons.js';

const CORE = new Set('base-files zte-core ferro-web ferro-base-defaults uhttpd netifd busybox dropbear kernel procd procd-ujail ubus ubox uci dnsmasq dnsmasq-full firewall4 libc libgcc1 fstools mtd apk-mbedtls apk-openssl rpcd'.split(' '));
const PKG_RE = /^[a-zA-Z0-9._+-]+$/;
const ZT_RE = /^[0-9a-fA-F]{16}$/;
const HTTP = ['http', '://'].join('');
const HTTPS = ['https', '://'].join('');
const T60 = { timeoutMs: 60000 };
const T180 = { timeoutMs: 180000 };

const CATS = {
  mesh_remote: ['组网远程', 'globe', '#2563eb,#1d4ed8'],
  proxy_sec: ['代理与安全', 'shield', '#7c3aed,#4f46e5'],
  storage_dl: ['下载存储', 'down', '#059669,#0d9488'],
  net_tools: ['网络工具', 'latency', '#0284c7,#0369a1'],
  drivers_fs: ['驱动与文件系统', 'cpu', '#d97706,#b45309'],
  user_ext: ['自装扩展', 'layers', '#0f766e,#115e59'],
  system_core: ['系统基础', 'settings', '#475569,#334155'],
};
const catKey = (c) => { const k = String(c || '').trim().toLowerCase(); return k === 'proxy_security' ? 'proxy_sec' : k; };
const isKnownCat = (c) => Object.hasOwn(CATS, catKey(c));
const normCat = (c) => { const k = catKey(c); return Object.hasOwn(CATS, k) ? k : 'net_tools'; };

const BADGES = {
  tailscale: ['TS', '#2563eb,#1e40af'], zerotier: ['ZT', '#f59e0b,#d97706'], frpc: ['FRP', '#0ea5e9,#0284c7'],
  aria2: ['A2', '#10b981,#047857'], 'sing-box': ['SB', '#6366f1,#4338ca'], 'xray-core': ['XR', '#8b5cf6,#6d28d9'],
  mihomo: ['MH', '#ec4899,#be185d'], lucky: ['LK', '#f97316,#c2410c'], ddnsto: ['DD', '#14b8a6,#0f766e'],
  prplmesh: ['PM', '#3b82f6,#1d4ed8'], 'ipsec-gw': ['IP', '#0d9488,#115e59'], 'rp-pppoe-server': ['PP', '#0891b2,#155e75'],
};
const ALIAS = { 'prplmesh-helper': 'prplmesh', 'ferro-ipsec-gw': 'ipsec-gw', 'kmod-fs-btrfs': 'btrfs-progs' };
const CLI_TOOLS = new Set('wakeonlan etherwake iperf3 tcpdump mtr-nojson ethtool htop nano-full usbutils vnstat2 openssh-sftp-server'.split(' '));
const ROUTES = {
  ddnsto: 'security/ddnsto', prplmesh: 'wireless/mesh', 'ipsec-gw': 'security/proxy', 'rp-pppoe-server': 'services/access-pppoe',
  'wireguard-tools': 'security/vpn', 'ddns-scripts': 'services/ddns', miniupnpd: 'services/ddns', 'miniupnpd-nftables': 'services/ddns',
  mwan3: 'wan/multiwan', 'btrfs-progs': 'services/storage', 'kmod-fs-btrfs': 'services/storage', 'kmod-fs-nfs': 'services/storage',
  'kmod-fs-xfs': 'services/storage', 'samba4-server': 'services/storage',
  'kmod-usb-net-rndis': 'wan/interfaces', 'kmod-usb-net-cdc-ncm': 'wan/interfaces', 'kmod-usb-net-qmi-wwan': 'wan/interfaces',
  'kmod-nft-connlimit': 'clients/policy',
  ...Object.fromEntries([...CLI_TOOLS].map((k) => [k, 'services/tools'])),
};
const MODALS = new Set('tailscale zerotier frpc aria2 sing-box xray-core mihomo lucky'.split(' '));
const PROXIES = new Set(['sing-box', 'xray-core', 'mihomo']);
const DEF_TP = { 'sing-box': 7895, 'xray-core': 12345, mihomo: 7893 };

const EXTRA = {
  'xray-core': ['Xray-core 代理核心', '多协议透明代理与分流引擎', 'proxy_sec'],
  mihomo: ['Mihomo 规则代理', 'TPROXY / TUN 规则分流内核', 'proxy_sec'],
  lucky: ['Lucky 工具箱', 'DDNS、反代、STUN 穿透', 'mesh_remote'],
  'ipsec-gw': ['硬件 IPsec 网关', 'BTTL SEC 硬件全局分流隧道', 'proxy_sec'],
  'rp-pppoe-server': ['PPPoE 拨号服务', '内网 PPPoE 认证与限速', 'mesh_remote'],
};
const MANUAL = {
  mihomo: ['安装 Mihomo 代理核心', '/usr/bin/mihomo', '官方源暂未收录，放入 ARM64 二进制并 chmod +x 后刷新即可托管。'],
  lucky: ['安装 Lucky 工具箱', '/usr/bin/lucky', '官方源暂未收录，放入 ARM64 二进制并 chmod +x 后刷新即可托管 :16601。'],
};

const S_GRID = { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(276px, 1fr))', gap: '14px' };
const S_CARD = { display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: '10px', padding: '14px 16px', borderRadius: '14px', background: 'var(--paper)', border: '1px solid var(--border)', boxShadow: '0 1px 2px rgba(15,23,42,0.04)', minWidth: '0' };
const S_ICON = { width: '42px', height: '42px', borderRadius: '12px', flex: 'none', display: 'grid', placeItems: 'center', color: '#fff', fontWeight: '700', fontSize: '13px', boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.28)' };
const S_DESC = { fontSize: '12.5px', color: 'var(--ink-2)', lineHeight: '1.48', display: '-webkit-box', WebkitLineClamp: '2', WebkitBoxOrient: 'vertical', overflow: 'hidden', minHeight: '37px' };
const S_EL = { whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' };
const S_SUM = { ...S_EL, fontSize: '12px', padding: '5px 9px', borderRadius: '8px', background: 'var(--soft)', border: '1px solid var(--line)' };
const S_FOOT = { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', paddingTop: '10px', borderTop: '1px solid var(--line)' };
const S_RED = { color: 'var(--red)' };
const S_F13 = { fontSize: '13px' };
const S_BRK12 = { fontSize: '12.5px', wordBreak: 'break-all' };

const chk = (on, dis, cls = 'apple-switch') => { const e = h('input', { type: 'checkbox', class: cls || null, checked: Boolean(on), disabled: Boolean(dis) }); e.checked = Boolean(on); return e; };
const inp = (o) => { const e = h('input', { class: 'input', ...o }); if (o?.value != null) e.value = String(o.value); return e; };
const fg = (...k) => h('div', { class: 'form-grid' }, ...k);
const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}`, 'aria-hidden': 'true' });
const errS = (e) => String(e?.message || e);
const normR = (r) => String(r || '').trim().replace(/^#?\/?/, '');
const safeWeb = (p, wp = '/') => {
  const n = +(p || 0);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return '';
  const host = typeof location !== 'undefined' && location.hostname ? location.hostname : '192.168.10.1';
  const path = String(wp || '/').trim() || '/';
  return `${HTTP}${host}:${n}${path.startsWith('/') ? path : `/${path}`}`;
};
const safeExt = (u) => { const s = String(u || '').trim(); return !s || /\s/.test(s) ? '' : (s.startsWith(HTTPS) || s.startsWith(HTTP) ? s : ''); };
const extA = (href, text, cls = 'btn btn-sm') => h('a', { href, target: '_blank', rel: 'noopener noreferrer', class: cls }, text);

function secFld(lbl, has, ph, dis, allowClr) {
  const input = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', disabled: dis, placeholder: has ? '已保存，留空不改' : ph });
  input.value = '';
  const clrBox = allowClr && has ? chk(false, dis, '') : null;
  if (clrBox) clrBox.addEventListener('change', () => { if (clrBox.checked) input.value = ''; input.disabled = Boolean(dis) || clrBox.checked; });
  return {
    input, clrBox,
    node: h('div', { class: 'field' },
      h('div', { class: 'spread' }, h('label', null, lbl), bdg(has ? 'ok' : 'muted', has ? '已保存' : '未设置')),
      h('div', { class: 'row', style: { gap: '6px', flexWrap: 'nowrap' } }, input, renderPasswordToggle(input, 'icon-btn')),
      clrBox ? h('label', { class: 'row hint', style: { gap: '6px', cursor: dis ? 'not-allowed' : 'pointer' } }, clrBox, '清空已存密钥') : null),
  };
}

const appIcon = (it) => {
  const sp = BADGES[it.appId] || BADGES[it.name];
  const ct = CATS[it.category] || CATS.net_tools;
  return h('div', { style: { ...S_ICON, background: `linear-gradient(135deg,${sp ? sp[1] : ct[2]})` }, 'aria-hidden': 'true' }, sp ? sp[0] : renderUiIconSvg(ct[1], 20));
};

export async function renderAppStoreTab(ctx, reload, stateRef = {}, helpers = {}) {
  const { api, store } = ctx;
  const stk = helpers.stk || ((g, ...k) => h('div', { class: 'stack', style: { gap: `${g}px` } }, ...k));
  const row = helpers.row || ((g, ...k) => h('div', { class: 'row', style: { gap: `${g}px` } }, ...k));
  const hd = helpers.headRow || ((l, r) => h('div', { class: 'spread', style: { width: '100%' } }, l, r));
  const pills = helpers.mkPills;

  const [pS, cS] = await Promise.allSettled([api.get('/api/system/packages', T60), api.get('/api/system/app-config?app=all', T60)]);
  if (pS.status === 'rejected') {
    return renderCard('软件商店', alrt('danger', '加载软件包目录失败', stk(8, h('span', null, errS(pS.reason)), btn('重试', 'btn-sm', reload))));
  }

  const data = pS.value || {};
  const cfgErr = cS.status === 'rejected' ? errS(cS.reason) : '';
  const pkgs = Array.isArray(data.packages) ? data.packages : [];
  const rawCat = Array.isArray(data.catalog) ? data.catalog : [];
  const rtApps = Array.isArray(cS.status === 'fulfilled' ? cS.value?.apps : null) ? cS.value.apps : [];
  const locked = Boolean(helpers.isReplay ? helpers.isReplay(ctx) : (api?.isReplayMode?.() || store?.getState?.()?.viewMode === 'replay'));
  const dBtn = (t, c, fn, x) => btn(t, c, fn, { disabled: locked, ...x });
  const isCore = (p) => Boolean(p?.protected_core || CORE.has(String(p?.name || '')));
  const coreN = pkgs.filter(isCore).length;
  const pkgMap = new Map(pkgs.map((p) => [String(p.name || ''), p]));
  const instSet = new Set(pkgMap.keys());
  const rtMap = new Map(rtApps.map((a) => [String(a.id || ''), a]));

  const seen = new Set();
  const items = [];
  const addItem = (name, appId, base, rt, inCat, userExt = false) => {
    const installedPkg = String(base?.installed_pkg || '');
    if (!name || seen.has(name) || (appId && seen.has(appId)) || (installedPkg && seen.has(installedPkg))) return;
    const fb = EXTRA[appId] || [name, 'OpenWrt 扩展组件', userExt ? 'user_ext' : 'net_tools'];
    const iPkgs = Array.isArray(base?.install_pkgs) && base.install_pkgs.length ? base.install_pkgs : [name];
    const pkgInfo = (installedPkg ? pkgMap.get(installedPkg) : null) || pkgMap.get(name) || iPkgs.map((p) => pkgMap.get(p)).find(Boolean) || null;
    const hits = iPkgs.filter((p) => instSet.has(p)).length;
    const partial = iPkgs.length > 1 && hits > 0 && hits < iPkgs.length;
    const installed = Boolean(base?.installed === true || (rt?.installed === true && !partial) || (iPkgs.length > 0 && hits === iPkgs.length));
    const removePkg = installedPkg || name;
    const hasModal = MODALS.has(appId);
    const routeTarget = ROUTES[appId] || ROUTES[name] || normR(rt?.route_hint || '');
    const isCliTool = CLI_TOOLS.has(appId) || CLI_TOOLS.has(name);
    const isLuciPkg = /^luci(-|$)/.test(name);
    const initService = String(base?.init_service || pkgInfo?.init_service || '');
    const configFiles = Array.isArray(base?.config_files) && base.config_files.length ? base.config_files : (Array.isArray(pkgInfo?.config_files) ? pkgInfo.config_files : []);
    const binPaths = Array.isArray(base?.bin_paths) && base.bin_paths.length ? base.bin_paths : (Array.isArray(pkgInfo?.bin_paths) ? pkgInfo.bin_paths : []);
    const webuiPort = +(rt?.webui_port || base?.webui_port || pkgInfo?.webui_port || 0);
    const webuiPath = String(rt?.webui_path || base?.webui_path || pkgInfo?.webui_path || (webuiPort > 0 ? (appId === 'mihomo' ? '/ui/' : '/') : ''));
    items.push({
      ...base, name, appId, installedPkg, removePkg,
      zh_name: base?.zh_name || pkgInfo?.zh_name || rt?.zh_name || fb[0],
      zh_desc: base?.zh_desc || pkgInfo?.zh_desc || rt?.zh_desc || fb[1],
      category: normCat(base?.category || rt?.category || fb[2]),
      install_pkgs: iPkgs, installed, partial,
      userInstalled: Boolean(userExt || base?.user_installed || pkgInfo?.user_installed),
      apkRemovable: !isCore({ name, protected_core: base?.protected_core || pkgInfo?.protected_core })
        && !isCore({ name: removePkg, protected_core: pkgInfo?.protected_core })
        && (instSet.has(name) || (Boolean(installedPkg) && instSet.has(installedPkg)) || hits > 0),
      manualOnly: !inCat && !userExt && Boolean(MANUAL[appId]),
      running: Boolean(rt?.running || base?.running || pkgInfo?.running),
      enabled: Boolean(base?.enabled ?? pkgInfo?.enabled),
      protected_core: Boolean(base?.protected_core || pkgInfo?.protected_core || isCore({ name })),
      hasModal, routeTarget, isCliTool, isLuciPkg, initService, configFiles, binPaths,
      hasGenericModal: !hasModal && !routeTarget && !isLuciPkg && Boolean(initService || configFiles.length || webuiPort > 0),
      hasSavedConfig: Boolean(rt?.has_saved_config || rt?.has_sub_url || +(rt?.config_bytes || 0) > 0),
      webuiPort, webuiPath,
      summary: String(rt?.summary || (rt?.running && rt?.mode ? `模式: ${rt.mode}` : '')),
    });
    seen.add(name);
    if (appId) seen.add(appId);
    if (installedPkg) seen.add(installedPkg);
  };

  for (const c of rawCat) { const n = String(c.name || ''); const id = ALIAS[n] || n; addItem(n, id, c, rtMap.get(id) || rtMap.get(n), true); }
  for (const rt of rtApps) { const id = String(rt.id || ''); if (id) addItem(id === 'ipsec-gw' ? 'ferro-ipsec-gw' : id, id, null, rt, false); }
  if (instSet.has('rp-pppoe-server')) addItem('rp-pppoe-server', 'rp-pppoe-server', { installed: true }, null, true);
  for (const p of pkgs) {
    const pn = String(p?.name || '');
    if (p?.user_installed === true && !isCore(p) && pn && !seen.has(pn)) {
      const pCat = isKnownCat(p.category) && catKey(p.category) !== 'system_core' ? p.category : 'user_ext';
      addItem(pn, pn, { ...p, installed: true, category: pCat }, rtMap.get(pn) || null, false, true);
    }
  }

  const instN = items.filter((x) => x.installed).length;
  const runN = items.filter((x) => x.running).length;
  let fKw = stateRef.pkgKeyword || ''; let scope = stateRef.pkgScope || 'all';
  let cat = stateRef.pkgCat || 'all'; let sKw = stateRef.storeKeyword || '';

  const cntBdg = bdg('info', `${pkgs.length} 个`);
  const cardHost = h('div', null); const tblHost = h('div', null); const srcHost = h('div', null); const cmdHost = h('div', null);
  let busyOps = 0;

  function showCmd(title, out, tone = 'info') {
    clr(cmdHost);
    const txt = String(out || '').trim();
    if (!txt) return;
    let open = true;
    const pre = h('pre', { class: 'code-block', style: { maxHeight: '200px' } }, txt);
    const tog = btn('收起输出', 'btn-sm btn-ghost', () => { open = !open; pre.hidden = !open; tog.textContent = open ? '收起输出' : '展开输出'; });
    cmdHost.appendChild(h('div', { class: 'soft-panel stack', style: { gap: '8px' } }, hd(bdg(tone, title), row(6, tog, btn('关闭', 'btn-sm btn-ghost', () => clr(cmdHost)))), pre));
  }

  async function pkgOp(b, action, spec, okMsg) {
    if (locked) return;
    const orig = b.textContent;
    b.disabled = true; b.textContent = action === 'install' ? '安装中…' : '执行中…';
    busyOps += 1;
    try {
      const r = await api.post('/api/system/packages', spec ? { action, package: spec, name: spec } : { action }, action === 'install' || action === 'update' ? T180 : T60);
      const out = r?.output || r?.stdout || r?.stderr || '';
      if (r?.ok === false || (r?.exit_code != null && +r.exit_code !== 0)) {
        const m = r?.message || r?.error || out || `退出码 ${r.exit_code}`;
        showCmd(`${action} 异常`, m, 'danger'); store.toast(`操作失败：${m}`, 'danger');
        b.disabled = locked; b.textContent = orig; return;
      }
      if (out) showCmd(okMsg, out, 'ok');
      store.toast(okMsg, 'ok');
      if (action === 'install' || action === 'remove') await reload();
      else { b.disabled = locked; b.textContent = orig; }
    } catch (e) {
      const m = errS(e); showCmd('操作失败', m, 'danger'); store.toast(`失败：${m}`, 'danger');
      b.disabled = locked; b.textContent = orig;
    } finally {
      busyOps = Math.max(0, busyOps - 1);
    }
  }

  function confirmRemove(pkg) {
    const rmName = String(pkg.removePkg || pkg.name || '');
    if (locked || !rmName || isCore(pkg) || isCore({ ...pkg, name: rmName })) return;
    const eB = h('div', null);
    const go = btn('确认卸载', 'btn-danger', async () => {
      clr(eB); go.disabled = true; go.textContent = '卸载中…';
      busyOps += 1;
      try {
        const r = await api.post('/api/system/packages', { action: 'remove', package: rmName, name: rmName }, T60);
        if (r?.ok === false || (r?.exit_code != null && +r.exit_code !== 0)) throw new Error(r?.message || r?.error || r?.output || `退出码 ${r.exit_code}`);
        store.closeModal(); store.toast(`已卸载 ${pkg.zh_name || rmName}`, 'warn'); await reload();
      } catch (e) { eB.appendChild(alrt('danger', '卸载失败', errS(e))); go.disabled = false; go.textContent = '确认卸载'; }
      finally { busyOps = Math.max(0, busyOps - 1); }
    });
    store.openModal('确认卸载软件包', stk(12, alrt('warn', '卸载确认', `确定卸载「${pkg.zh_name || rmName}」(${rmName})？`), eB), mFoot(ctx, go));
  }

  function openGuide(it) {
    const [title, binPath, note] = MANUAL[it.appId] || [`安装 ${it.zh_name}`, `/usr/bin/${it.appId}`, '放入可执行文件后刷新本页即可托管。'];
    store.openModal(title, stk(12, alrt('info', '暂未收录于默认软件源', note),
      h('div', { class: 'soft-panel stack', style: { gap: '6px' } }, h('strong', { style: S_F13 }, '目标路径'), h('span', { class: 'mono', style: S_BRK12 }, `${binPath} (chmod +x)`))),
    row(8, btn('关闭', '', () => store.closeModal()), btn('刷新检测', 'btn-primary', async () => { store.closeModal(); await reload(); })));
  }

  // -------------------------------------------------------------------------
  // Native Zero-SSH Plugin Modals (E2E #1 Tailscale + E2E #2 FRPC Fixed)
  // -------------------------------------------------------------------------

  function openModal(it) {
    const id = it.appId;
    const body = stk(12, h('div', { class: 'empty-box' }, `读取 ${it.zh_name}…`));
    const foot = h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, btn('关闭', '', () => store.closeModal()));
    let logsOn = false;
    let selIdx = 0;
    const drafts = new Map();
    store.openModal(`${it.zh_name} · 配置与控制`, body, foot);

    const tIn = (v, ph, o) => inp({ disabled: locked, placeholder: ph, value: v ?? '', ...o });
    const nIn = (v, mn, mx, o) => inp({ type: 'number', min: String(mn), max: String(mx), disabled: locked, value: v ?? '', ...o });
    const rLog = (r) => (Array.isArray(r?.logs) ? r.logs.join('\n') : String(r?.log || r?.logs || r?.output || ''));

    async function load() {
      try { paint(await api.get(`/api/system/app-config?app=${encodeURIComponent(id)}`, T60) || {}); }
      catch (e) { clr(body); body.appendChild(alrt('danger', '读取失败', errS(e))); }
    }

    function paint(d) {
      clr(body); clr(foot);
      const cfg = d.config && typeof d.config === 'object' && !Array.isArray(d.config) ? d.config : d;
      const eB = h('div', null); const lB = h('div', null);
      const run = Boolean(d.running ?? it.running);
      let lTxt = rLog(d);

      const getLog = async () => rLog(locked
        ? await api.get(`/api/system/app-config?app=${encodeURIComponent(id)}`, T60)
        : await api.post('/api/system/app-config', { app: id, action: 'logs' }, T60));

      const paintLog = () => {
        clr(lB);
        if (!logsOn) return;
        lB.appendChild(stk(6,
          hd(h('strong', { style: { fontSize: '12.5px' } }, '运行日志（最近 60 行）'), btn('刷新日志', 'btn-sm btn-ghost', async () => {
            try { lTxt = await getLog(); paintLog(); } catch (e) { store.toast(`获取日志失败：${errS(e)}`, 'danger'); }
          })),
          h('pre', { class: 'code-block', style: { maxHeight: '200px' } }, lTxt.trim() || '暂无日志')));
      };

      const isGen = Boolean(d.generic === true || !MODALS.has(id));
      const logLbl = isGen ? '运行日志' : '日志';
      const logBtn = btn(logsOn ? '隐藏日志' : logLbl, 'btn-sm', async () => {
        logsOn = !logsOn; logBtn.textContent = logsOn ? '隐藏日志' : logLbl;
        if (logsOn && !lTxt.trim()) { try { lTxt = await getLog(); } catch (e) { store.toast(`获取日志失败：${errS(e)}`, 'danger'); } }
        paintLog();
      });
      const unBtn = it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost', () => confirmRemove(it), { style: S_RED }) : null;

      async function act(pl, okMsg, b) {
        if (locked) return false;
        clr(eB);
        const orig = b ? b.textContent : '';
        if (b) { b.disabled = true; b.textContent = '执行中…'; }
        busyOps += 1;
        try {
          const r = await api.post('/api/system/app-config', { app: id, ...pl }, T60);
          if (r?.ok === false) throw new Error(r?.message || r?.error || '操作失败');
          if (pl.action === 'save' && pl.config_path) drafts.delete(String(pl.config_path));
          store.toast(r?.message || okMsg, 'ok');
          if (r?.app === id && (!isGen || Array.isArray(r.config_files))) paint(r); else await load();
          reload().catch(() => {});
          return true;
        } catch (e) {
          const m = errS(e); eB.appendChild(alrt('danger', '执行失败', m)); store.toast(`失败：${m}`, 'danger');
          if (b) { b.disabled = locked; b.textContent = orig; }
          return false;
        } finally {
          busyOps = Math.max(0, busyOps - 1);
        }
      }

      const setFoot = (...bs) => { clr(foot); foot.appendChild(mFoot(ctx, ...bs.filter(Boolean))); };
      const stBar = () => hd(row(8, dot(run ? 'ok' : ''), bdg(run ? 'ok' : 'muted', run ? '运行中' : '已停止')), d.summary ? h('span', { class: 'hint' }, d.summary) : null);
      const stopB = () => dBtn('停止', 'btn-sm btn-danger', (e) => act({ action: 'stop' }, `${it.zh_name} 已停止`, e.currentTarget));
      const svcRow = (sm) => row(8, ...[['start', '启动', sm ? 'btn-sm' : ''], ['restart', '重启', sm ? 'btn-sm' : ''], ['stop', '停止', `${sm ? 'btn-sm ' : ''}btn-danger`]]
        .map(([a, l, c]) => dBtn(l, c, (e) => act({ action: a }, `${it.zh_name} 已${l}`, e.currentTarget))));

      if (locked) body.appendChild(alrt('info', '只读回放模式', '已锁定配置与启停。'));
      body.appendChild(eB);

      if (id === 'tailscale') {
        const online = Boolean(d.online ?? d.connected);
        const ip = String(d.tailscale_ip || (Array.isArray(d.tailscale_ips) ? d.tailscale_ips[0] : '') || d.ip || '');
        const lUrl = safeExt(d.login_url || d.auth_url);
        const peers = Array.isArray(d.peers) ? d.peers : [];
        const authF = secFld('Auth Key（可选）', Boolean(d.has_auth_key ?? cfg.has_auth_key), 'tskey-auth-... 留空将生成浏览器授权链接', locked, false);
        const hIn = tIn(cfg.hostname, 'ferro-g100');
        const rIn = tIn(Array.isArray(cfg.advertise_routes) ? cfg.advertise_routes.join(',') : cfg.advertise_routes, '192.168.10.0/24');
        const exSw = chk(cfg.advertise_exit_node, locked);
        const acSw = chk(cfg.accept_routes, locked);
        const dnsSw = chk(cfg.accept_dns === true, locked);
        const nfRaw = String(cfg.netfilter_mode || d.netfilter_mode || 'off').trim().toLowerCase();
        const nfSel = sel([
          ['off', '关闭 · 由 OpenWrt fw4 接管（推荐，兼容 Mihomo / SQM）'],
          ['nodivert', '仅基础规则 (nodivert)'],
          ['on', '由 Tailscale 全托管 (on)'],
        ], ['off', 'nodivert', 'on'].includes(nfRaw) ? nfRaw : 'off', { disabled: locked });

        body.appendChild(stk(12,
          h('div', { class: 'soft-panel stack', style: { gap: '8px' } },
            hd(row(8, dot(online ? 'ok' : run ? 'warn' : ''), bdg(online ? 'ok' : run ? 'warn' : 'muted', online ? '已上线' : run ? (d.backend_state || '待授权') : '未运行'),
              h('span', { class: 'mono', style: { fontSize: '13px', fontWeight: '600' } }, ip || '未分配 IP')),
            ip ? btn('复制 IP', 'btn-sm btn-ghost', () => copyText(ctx, ip, '已复制 IP')) : null),
            d.summary ? h('div', { class: 'hint' }, d.summary) : null),
          lUrl ? h('div', { class: 'ota-box ota-box-hi stack' },
            h('strong', { style: { color: 'var(--accent)', fontSize: '13.5px' } }, '等待浏览器授权登录 (AuthURL)'),
            h('a', { href: lUrl, target: '_blank', rel: 'noopener noreferrer', class: 'mono', style: S_BRK12 }, lUrl),
            row(8, extA(lUrl, '打开授权页', 'btn btn-sm btn-primary'), btn('复制链接', 'btn-sm', () => copyText(ctx, lUrl, '已复制链接')), btn('刷新状态', 'btn-sm btn-ghost', load))) : null,
          fg(fld('设备主机名', hIn, '字母、数字与 -'), fld('通告子网路由 (CIDR)', rIn, '逗号分隔如 192.168.10.0/24')),
          authF.node,
          stk(8, swRow('作为出口节点 (Exit Node)', '允许对端经本机访问公网', exSw), swRow('接收对端路由 (accept_routes)', '自动接收对端通告子网', acSw)),
          swRow('接管路由器 DNS (accept-dns)', '默认关闭，保留路由器本机解析。与 Mihomo 等透明代理共用时建议保持关闭，避免 DNS 冲突。', dnsSw),
          fld('防火墙接管模式 (netfilter-mode)', nfSel, '默认关闭以由 OpenWrt fw4 统一管理 tailscale0 区域与 NAT，避免与 Mihomo / SQM 规则冲突。'),
          h('strong', { style: S_F13 }, `对等节点 (${peers.length})`),
          tbl([
            { key: 'hostname', label: '节点', render: (p) => p.hostname || p.name || p.dns_name || '--' },
            { key: 'ip', label: 'IP', mono: true, render: (p) => p.ip || p.tailscale_ip || '--' },
            { key: 'online', label: '状态', render: (p) => bdg(p.online ? 'ok' : 'muted', p.online ? '在线' : '离线') },
            { key: 'os', label: '系统 / 链路', render: (p) => { const b = +(p.rx_bytes || 0) + +(p.tx_bytes || 0); return [p.os, p.direct ? '直连' : (p.relay ? `中继 · ${p.relay}` : '中继'), b > 0 ? fmtBytes(b) : ''].filter(Boolean).join(' · ') || '--'; } },
          ], peers, '暂无对等节点'),
          lB));
        const upB = dBtn('应用并上线', 'btn-primary', () => {
          const pl = { action: 'save', hostname: hIn.value.trim(), advertise_routes: rIn.value.trim(), advertise_exit_node: exSw.checked, accept_routes: acSw.checked, accept_dns: dnsSw.checked, netfilter_mode: nfSel.value };
          if (authF.input.value.trim()) pl.auth_key = authF.input.value.trim();
          act(pl, 'Tailscale 已应用', upB);
        });
        setFoot(logBtn, unBtn, dBtn('下线', 'btn-sm', (e) => act({ action: 'stop' }, 'Tailscale 已下线', e.currentTarget)), dBtn('登出', 'btn-sm btn-danger', (e) => act({ action: 'logout' }, 'Tailscale 已登出', e.currentTarget)), upB);
      } else if (id === 'zerotier') {
        const enSw = chk(cfg.enabled ?? run, locked);
        const nets = Array.isArray(cfg.networks) ? cfg.networks : String(cfg.networks || '').split(/[\s,]+/).filter(Boolean);
        const area = h('textarea', { class: 'textarea mono', rows: '3', disabled: locked, placeholder: '16 位十六进制 Network ID' });
        area.value = nets.join('\n');
        const joined = Array.isArray(d.live_networks) ? d.live_networks : Array.isArray(d.joined_networks) ? d.joined_networks : [];
        body.appendChild(stk(10, stBar(), swRow('启用 ZeroTier', '虚拟二层局域网服务', enSw), fld('网络 ID 列表', area, '16 位十六进制，换行或逗号分隔'),
          h('strong', { style: S_F13 }, `已加入网络 (${joined.length})`),
          tbl([
            { key: 'id', label: 'Network ID', mono: true, render: (n) => n.id || n.nwid || n.network_id || '--' },
            { key: 'name', label: '名称', render: (n) => n.name || '--' },
            { key: 'status', label: '状态', render: (n) => bdg(/^ok$/i.test(String(n.status || '')) ? 'ok' : 'warn', n.status || '--') },
            { key: 'ip', label: '分配 IP', mono: true, render: (n) => (Array.isArray(n.assigned_ips) ? n.assigned_ips.join(', ') : (n.assigned_ips || n.assigned_ip || n.ip || '--')) },
          ], joined, '暂未加入网络'), lB));
        const svB = dBtn('保存并应用', 'btn-primary', () => {
          const arr = area.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
          const bad = arr.find((x) => !ZT_RE.test(x));
          if (bad) { clr(eB); eB.appendChild(alrt('danger', 'Network ID 无效', `「${bad}」须为 16 位十六进制`)); return; }
          act({ action: 'save', enabled: enSw.checked, networks: arr }, 'ZeroTier 已保存', svB);
        });
        setFoot(logBtn, unBtn, stopB(), svB);
      } else if (id === 'frpc') {
        const enSw = chk(cfg.enabled ?? run, locked);
        const aIn = tIn(cfg.server_addr || cfg.serverAddr, 'frp.example.com');
        const pIn = nIn(cfg.server_port ?? cfg.serverPort ?? 7000, 1, 65535);
        const tokF = secFld('连接令牌', Boolean(d.has_token ?? cfg.has_token), '输入 FRPS token', locked, true);
        const rules = (Array.isArray(cfg.proxies) ? cfg.proxies : []).map((p) => ({
          name: String(p.name || ''), type: String(p.type || 'tcp').toLowerCase(), local_ip: String(p.local_ip || p.localIP || '127.0.0.1'),
          local_port: String(p.local_port ?? p.localPort ?? ''), remote_port: String(p.remote_port ?? p.remotePort ?? ''),
          custom_domains: Array.isArray(p.custom_domains || p.customDomains) ? (p.custom_domains || p.customDomains).join(',') : String(p.custom_domains || p.customDomains || ''),
        }));
        const pHost = stk(8);
        // E2E #2: Mutate in-place on keystroke; only swap 5th slot on type change!
        const slot5 = (p) => {
          const web = p.type === 'http' || p.type === 'https';
          return fld(web ? '绑定域名' : '远端端口', web
            ? tIn(p.custom_domains, 'nas.example.com', { onInput: (e) => { p.custom_domains = e.target.value; } })
            : nIn(p.remote_port, 1, 65535, { placeholder: '6022', onInput: (e) => { p.remote_port = e.target.value; } }));
        };
        const paintRules = () => {
          clr(pHost);
          if (!rules.length) { pHost.appendChild(h('div', { class: 'empty-box', style: { padding: '14px' } }, '暂无隧道，点击「+ 添加隧道」')); return; }
          rules.forEach((p, i) => {
            const s5 = h('div', null, slot5(p));
            pHost.appendChild(h('div', { class: 'soft-panel stack', style: { gap: '8px', padding: '10px 12px' } },
              hd(h('strong', { style: { fontSize: '12.5px' } }, `隧道 #${i + 1}`), dBtn('删除', 'btn-sm btn-danger', () => { rules.splice(i, 1); paintRules(); })),
              fg(
                fld('名称', tIn(p.name, 'ssh', { onInput: (e) => { p.name = e.target.value; } })),
                fld('协议', sel([['tcp', 'TCP'], ['udp', 'UDP'], ['http', 'HTTP'], ['https', 'HTTPS']], p.type, { disabled: locked, onChange: (e) => { p.type = e.target.value; if (p.type === 'http' || p.type === 'https') p.remote_port = ''; else p.custom_domains = ''; clr(s5); s5.appendChild(slot5(p)); } })),
                fld('内网 IP', tIn(p.local_ip, '127.0.0.1', { onInput: (e) => { p.local_ip = e.target.value; } })),
                fld('内网端口', nIn(p.local_port, 1, 65535, { onInput: (e) => { p.local_port = e.target.value; } })),
                s5)));
          });
        };
        paintRules();
        body.appendChild(stk(10, stBar(), swRow('启用 FRPC', '连接公网 FRPS 映射内网服务', enSw), fg(fld('服务器地址', aIn), fld('端口', pIn)), tokF.node,
          hd(h('strong', { style: S_F13 }, '代理映射隧道'), dBtn('+ 添加隧道', 'btn-sm', () => { rules.push({ name: `rule-${rules.length + 1}`, type: 'tcp', local_ip: '127.0.0.1', local_port: '80', remote_port: '', custom_domains: '' }); paintRules(); })),
          pHost, lB));
        const svB = dBtn('保存并应用', 'btn-primary', () => {
          const vr = [];
          for (const p of rules) {
            const name = p.name.trim();
            if (!name) continue;
            const web = p.type === 'http' || p.type === 'https';
            const lp = +(p.local_port || 0); const rp = web ? 0 : +(p.remote_port || 0);
            if (!Number.isInteger(lp) || lp < 1 || lp > 65535) { clr(eB); eB.appendChild(alrt('warn', '端口无效', `「${name}」内网端口须 1–65535`)); return; }
            if (!web && (!Number.isInteger(rp) || rp < 1 || rp > 65535)) { clr(eB); eB.appendChild(alrt('warn', '远端端口无效', `「${name}」须填 1–65535`)); return; }
            vr.push({ name, type: p.type, local_ip: p.local_ip.trim() || '127.0.0.1', local_port: lp, remote_port: rp, custom_domains: web ? p.custom_domains.split(',').map((s) => s.trim()).filter(Boolean) : [] });
          }
          const pl = { action: 'save', enabled: enSw.checked, server_addr: aIn.value.trim(), server_port: +(pIn.value || 7000), proxies: vr };
          if (tokF.input.value.trim()) pl.token = tokF.input.value.trim(); else if (tokF.clrBox?.checked) pl.clear_token = true;
          act(pl, 'FRPC 已保存', svB);
        });
        setFoot(logBtn, unBtn, stopB(), svB);
      } else if (id === 'aria2') {
        const enSw = chk(cfg.enabled ?? run, locked);
        const dirIn = tIn(cfg.dir || '/mnt/sda1/downloads', '/mnt/sda1/downloads');
        const pIn = nIn(cfg.rpc_listen_port ?? 6800, 1, 65535);
        const cIn = nIn(cfg.max_concurrent_downloads ?? 5, 1, 32);
        const secF = secFld('RPC 密钥', Boolean(d.has_secret ?? cfg.has_secret), '建议设置保护密钥', locked, true);
        const rpc = h('span', { class: 'mono', style: S_BRK12 }, '');
        const syncR = () => { rpc.textContent = safeWeb(+(pIn.value || 6800), '/jsonrpc') || '--'; };
        pIn.addEventListener('input', syncR); syncR();
        body.appendChild(stk(10, stBar(), swRow('启用 Aria2 下载', '配合外接 USB 后台下载', enSw), fld('下载目录', dirIn), fg(fld('RPC 端口', pIn), fld('最大并发', cIn)), secF.node,
          h('div', { class: 'soft-panel spread' }, h('div', { style: { minWidth: '0' } }, h('div', { class: 'hint' }, 'JSON-RPC'), rpc), btn('复制', 'btn-sm', () => copyText(ctx, rpc.textContent, '已复制 RPC'))), lB));
        const svB = dBtn('保存并应用', 'btn-primary', () => {
          const pl = { action: 'save', enabled: enSw.checked, dir: dirIn.value.trim() || '/mnt/sda1/downloads', rpc_listen_port: +(pIn.value || 6800), max_concurrent_downloads: +(cIn.value || 5) };
          if (secF.input.value.trim()) pl.rpc_secret = secF.input.value.trim(); else if (secF.clrBox?.checked) pl.clear_secret = true;
          act(pl, 'Aria2 已保存', svB);
        });
        setFoot(logBtn, unBtn, stopB(), svB);
      } else if (PROXIES.has(id)) {
        const inst = d.installed !== false;
        const enSw = chk(cfg.enabled ?? run, locked);
        const mS = sel([['tproxy', 'TPROXY 透明代理'], ['tun', 'TUN 虚拟网卡'], ['mixed', 'Mixed 混合']], String(cfg.mode || d.mode || 'tproxy').toLowerCase(), { disabled: locked });
        const rawW = +(d.webui_port ?? cfg.webui_port ?? 0);
        const wIn = nIn(rawW, 0, 65535);
        const defTp = DEF_TP[id] || 7895;
        const tpIn = nIn(+(d.tproxy_port ?? cfg.tproxy_port ?? defTp), 1, 65535);
        const mark = String(d.self_mark || '0xff');
        const area = h('textarea', { class: 'textarea mono', rows: '10', disabled: locked, placeholder: id === 'mihomo' ? 'YAML 配置…' : 'JSON 配置…' });
        const origCfg = String(d.config_content ?? d.config_text ?? cfg.config_content ?? '');
        area.value = origCfg;
        const webUrl = inst && rawW > 0 ? safeWeb(rawW, d.webui_path || (id === 'mihomo' ? '/ui/' : '/ui')) : '';
        const tpNote = alrt('info', `TPROXY 防环契约 · self_mark ${mark}`, `透明代理将接管 br-lan 至 :${tpIn.value}，出站须设置路由标记 ${mark} 防回环。`);
        const syncTp = () => { tpNote.style.display = mS.value === 'tproxy' ? 'block' : 'none'; };
        mS.addEventListener('change', syncTp); syncTp();

        const recBtn = !inst
          ? (() => {
            const rb = dBtn('一键恢复内核', 'btn-sm btn-primary', async () => {
              if (id === 'mihomo') {
                await installMihomoApp(rb);
                await load();
              } else {
                await pkgOp(rb, 'install', it.install_pkgs.join(','), `已恢复 ${it.zh_name}`);
                await load();
              }
            });
            return rb;
          })()
          : null;

        body.appendChild(stk(10,
          !inst ? alrt('warn', '内核程序未安装，历史配置已安全保留', '配置文件与订阅信息已完整保留，点击「一键恢复内核」即可无损恢复，不会覆盖已有配置。') : null,
          hd(row(8, dot(!inst ? 'warn' : run ? 'ok' : ''), bdg(!inst ? 'warn' : run ? 'ok' : 'muted', !inst ? '待恢复内核' : run ? '运行中' : '已停止'), d.config_path ? h('span', { class: 'hint mono' }, `${d.config_path}${+(d.config_bytes || 0) > 0 ? ` (${fmtBytes(d.config_bytes)})` : ''}`) : null),
            row(6, recBtn, btn('前往全局代理', 'btn-sm', () => { store.closeModal(); store.navigate('security/proxy'); }), run && webUrl ? extA(webUrl, '打开面板', 'btn btn-sm') : null)),
          inst ? svcRow(true) : null, swRow('开机启用此核心', '与全局代理页面同步', enSw),
          fg(fld('运行模式', mS), fld('TPROXY 端口', tpIn, `默认 ${defTp} · mark ${mark}`), fld('面板端口', wIn, '0 为关闭')),
          tpNote, fld(`配置 (${id === 'mihomo' ? 'YAML' : 'JSON'})`, area), lB));
        const svP = (restart, b) => {
          const tp = +(tpIn.value || defTp); const wp = +(wIn.value || 0);
          if (!Number.isInteger(tp) || tp < 1 || tp > 65535) { clr(eB); eB.appendChild(alrt('warn', 'TPROXY 端口无效', '须 1–65535')); return; }
          if (!Number.isInteger(wp) || wp < 0 || wp > 65535) { clr(eB); eB.appendChild(alrt('warn', '面板端口无效', '须 0–65535')); return; }
          const pl = { action: 'save', enabled: enSw.checked, mode: mS.value, tproxy_port: tp, webui_port: wp, restart };
          if (area.value !== origCfg) pl.config_content = area.value;
          act(pl, `${it.zh_name} 已保存${restart ? '并重启' : ''}`, b);
        };
        const sOnly = dBtn('仅保存', 'btn-sm', () => svP(false, sOnly));
        const sRun = inst ? dBtn('保存并重启', 'btn-primary', () => svP(true, sRun)) : null;
        setFoot(logBtn, unBtn, sOnly, sRun);
      } else if (isGen) {
        const port = +(d.webui_port || it.webuiPort || 0);
        const wUrl = port > 0 ? safeWeb(port, d.webui_path || it.webuiPath || '/') : '';
        const svc = String(d.init_service || it.initService || '');
        const cfgFiles = Array.isArray(d.config_files) ? d.config_files : [];
        const bins = Array.isArray(d.bin_paths) ? d.bin_paths : (it.binPaths || []);
        const sec = [
          h('div', { class: 'soft-panel spread' },
            row(8, dot(run ? 'ok' : ''), bdg(run ? 'ok' : 'muted', run ? '运行中' : '已停止'),
              h('span', { class: 'hint' }, d.summary || (port > 0 ? `:${port}` : (svc || it.name)))),
            run && wUrl ? extA(wUrl, `打开管理台 (:${port})`, 'btn btn-sm btn-primary') : null),
        ];
        if (svc) {
          const enSw = chk(d.enabled ?? it.enabled, locked);
          enSw.addEventListener('change', () => {
            const next = enSw.checked; enSw.disabled = true;
            act({ action: next ? 'enable' : 'disable' }, `${it.zh_name} 已${next ? '开启' : '关闭'}开机自启`)
              .then((ok) => { if (!ok) { enSw.checked = !next; enSw.disabled = locked; } });
          });
          sec.push(swRow('开机自启', `/etc/init.d/${svc}`, enSw), svcRow(false));
          if (!run && cfgFiles.some((f) => String(f?.path || '').startsWith('/etc/config/'))) {
            sec.push(h('div', { class: 'hint' }, '若启动后未持续运行，请在下方配置中确认 enabled 选项为 1 后点「保存并重启」。'));
          }
        }
        const fBs = [logBtn, unBtn];
        if (cfgFiles.length) {
          if (selIdx < 0 || selIdx >= cfgFiles.length) selIdx = 0;
          const roNote = h('span', { class: 'hint' }, '只读文件');
          const area = h('textarea', { class: 'textarea mono', rows: '10' });
          const saveCfg = (restart, b) => {
            const f = cfgFiles[selIdx];
            if (!f || f.writable === false) return;
            act({ action: 'save', config_path: f.path, config_content: area.value, restart }, `${it.zh_name} 配置已保存${restart ? '并重启' : ''}`, b);
          };
          const svCfgB = dBtn('保存配置', '', () => saveCfg(false, svCfgB));
          const svRstB = svc ? dBtn('保存并重启', 'btn-primary', () => saveCfg(true, svRstB)) : null;
          const syncFile = () => {
            const f = cfgFiles[selIdx] || {};
            const fp = String(f.path || '');
            const ro = locked || f.writable === false;
            area.value = drafts.has(fp) ? drafts.get(fp) : String(f.content ?? '');
            area.disabled = ro; roNote.hidden = f.writable !== false;
            svCfgB.disabled = ro; if (svRstB) svRstB.disabled = ro;
          };
          area.addEventListener('input', () => { drafts.set(String(cfgFiles[selIdx]?.path || ''), area.value); });
          const fPick = cfgFiles.length > 1
            ? sel(cfgFiles.map((f, i) => [String(i), `${f.path}${f.writable === false ? ' (只读)' : ''}`]), String(selIdx), { onChange: (e) => { selIdx = +e.target.value || 0; syncFile(); } })
            : h('span', { class: 'mono hint', style: S_BRK12 }, String(cfgFiles[0].path || ''));
          syncFile();
          sec.push(stk(6, hd(h('strong', { style: S_F13 }, '配置文件'), roNote), fPick, area));
          fBs.push(svCfgB, svRstB);
        } else if (bins.length && !svc) {
          sec.push(h('div', { class: 'soft-panel stack', style: { gap: '6px' } },
            h('strong', { style: S_F13 }, '已安装命令行工具'),
            ...bins.map((bp) => h('span', { class: 'mono', style: S_BRK12 }, bp))));
          fBs.push(btn('前往终端使用', 'btn-primary', () => { store.closeModal(); store.navigate('services/tools'); }));
        }
        sec.push(lB);
        body.appendChild(stk(10, ...sec));
        setFoot(...fBs);
      } else {
        const port = +(d.webui_port || it.webuiPort || 16601);
        const wUrl = safeWeb(port, d.webui_path || it.webuiPath || '/');
        body.appendChild(stk(12,
          h('div', { class: 'soft-panel spread' },
            row(8, dot(run ? 'ok' : ''), bdg(run ? 'ok' : 'muted', run ? '运行中' : '已停止'), h('span', { class: 'hint' }, d.summary || `:${port}`)),
            run && wUrl ? extA(wUrl, `打开管理台 (:${port})`, 'btn btn-sm btn-primary') : null),
          svcRow(false), lB));
        setFoot(logBtn, unBtn);
      }
      if (logsOn) paintLog();
    }
    load();
  }

  // -------------------------------------------------------------------------
  // Single-Primary-CTA App Store Cards
  // -------------------------------------------------------------------------

  async function installMihomoApp(b) {
    if (locked) return;
    const orig = b.textContent;
    b.disabled = true; b.textContent = '安装中…';
    busyOps += 1;
    try {
      const r = await api.post('/api/system/app-config', { app: 'mihomo', action: 'install_mihomo' }, T180);
      if (r?.ok === false) throw new Error(r?.message || r?.error || '安装失败');
      store.toast(r?.message || `Mihomo${r?.version ? ` ${r.version}` : ''} 已安装`, 'ok');
      await reload();
    } catch (e) {
      const m = errS(e); showCmd('Mihomo 安装异常', m, 'danger'); store.toast(`安装失败：${m}`, 'danger');
      b.disabled = locked; b.textContent = orig;
    } finally {
      busyOps = Math.max(0, busyOps - 1);
    }
  }

  function cardItem(it) {
    const stDot = it.running ? 'ok' : it.installed ? 'info' : (it.partial || it.hasSavedConfig) ? 'warn' : '';
    const stTxt = it.running ? '运行中' : it.installed ? '已安装' : it.partial ? '缺组件' : it.hasSavedConfig ? '待恢复' : '未安装';
    const sum = it.installed && it.isLuciPkg
      ? 'FerroOS 无 LuCI 界面，请安装底层核心包'
      : it.installed && !it.hasModal && !it.hasGenericModal && !it.routeTarget && it.binPaths.length > 0
        ? `命令行: ${it.binPaths[0]}`
        : it.summary || (it.installed && it.webuiPort > 0 ? `WebUI :${it.webuiPort}` : '') || (it.installed && it.initService ? `服务: ${it.initService}` : '') || (it.installed && it.routeTarget ? '已集成管理页' : '');
    const cLbl = CATS[it.category]?.[0] || '组件';
    let fL; let fR;
    if (it.partial) {
      fL = bdg('warn', '缺组件');
      const fb = dBtn('补齐组件', 'btn-sm btn-primary', () => pkgOp(fb, 'install', it.install_pkgs.join(','), `已补齐 ${it.zh_name}`));
      fR = fb;
    } else if (!it.installed) {
      if (it.appId === 'mihomo') {
        fL = row(6, it.hasSavedConfig ? btn('查看配置', 'btn-sm', () => openModal(it)) : null,
          dBtn('离线恢复', 'btn-sm btn-ghost', () => openMihomoUpload(ctx, reload)));
        const ib = dBtn(it.hasSavedConfig ? '一键恢复内核' : '一键安装', 'btn-sm btn-primary', () => installMihomoApp(ib));
        fR = ib;
      } else if (it.hasSavedConfig && PROXIES.has(it.appId)) {
        fL = btn('查看配置', 'btn-sm', () => openModal(it));
        const ib = dBtn('一键恢复', 'btn-sm btn-primary', () => pkgOp(ib, 'install', it.install_pkgs.join(','), `已恢复 ${it.zh_name}`));
        fR = ib;
      } else {
        fL = bdg('muted', cLbl);
        fR = it.manualOnly ? btn('安装指引', 'btn-sm', () => openGuide(it))
          : (() => { const ib = dBtn('安装', 'btn-sm btn-primary', () => pkgOp(ib, 'install', it.install_pkgs.join(','), `已安装 ${it.zh_name}`)); return ib; })();
      }
    } else if (it.hasModal) {
      fL = h('span', { class: 'hint', style: { fontSize: '12px' } }, cLbl);
      fR = btn('配置', 'btn-sm btn-primary', () => openModal(it));
    } else if (it.hasGenericModal) {
      const wUrl = it.running && it.webuiPort > 0 ? safeWeb(it.webuiPort, it.webuiPath) : '';
      fL = wUrl ? extA(wUrl, `打开 :${it.webuiPort}`, 'btn btn-sm')
        : (it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost', () => confirmRemove(it), { style: { ...S_RED, padding: '0 6px' } }) : h('span', { class: 'hint', style: { fontSize: '12px' } }, cLbl));
      fR = btn('管理', 'btn-sm btn-primary', () => openModal(it));
    } else if (it.routeTarget) {
      fL = it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost', () => confirmRemove(it), { style: { ...S_RED, padding: '0 6px' } }) : bdg('info', '内置');
      fR = btn(it.isCliTool ? '去终端' : '打开', 'btn-sm btn-primary', () => store.navigate(it.routeTarget));
    } else if (it.isLuciPkg) {
      fL = bdg('warn', '无 LuCI');
      fR = isCore(it) ? bdg('info', '核心') : (it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost', () => confirmRemove(it), { style: S_RED }) : bdg('muted', cLbl));
    } else if (it.binPaths.length > 0) {
      fL = it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost', () => confirmRemove(it), { style: { ...S_RED, padding: '0 6px' } }) : bdg('muted', cLbl);
      fR = btn('去终端', 'btn-sm btn-primary', () => store.navigate('services/tools'));
    } else {
      fL = bdg('muted', cLbl);
      fR = isCore(it) ? bdg('info', '核心') : dBtn('卸载', 'btn-sm btn-ghost', () => confirmRemove(it), { style: S_RED });
    }

    return h('article', { style: S_CARD },
      stk(8,
        h('div', { class: 'spread', style: { alignItems: 'flex-start', flexWrap: 'nowrap', gap: '10px' } },
          h('div', { class: 'row', style: { gap: '10px', flexWrap: 'nowrap', minWidth: '0', flex: '1' } },
            appIcon(it),
            h('div', { style: { minWidth: '0', flex: '1' } },
              h('div', { style: { ...S_EL, fontWeight: '650', fontSize: '14px' }, title: it.zh_name }, it.zh_name),
              h('div', { class: 'mono', style: { ...S_EL, fontSize: '11.5px', color: 'var(--muted)' } }, it.name))),
          h('span', { class: 'row', style: { gap: '5px', fontSize: '12px', color: it.running ? 'var(--green)' : 'var(--muted)', flexShrink: 0 } }, dot(stDot), stTxt)),
        h('div', { style: S_DESC, title: it.zh_desc }, it.zh_desc),
        sum ? h('div', { class: 'mono', style: { ...S_SUM, color: it.running ? 'var(--green)' : 'var(--muted)' }, title: sum }, sum) : null),
      h('div', { style: S_FOOT }, fL, fR));
  }

  function paintGrid() {
    const q = sKw.trim().toLowerCase();
    let list = items.filter((it) => (cat === 'all' || (cat === 'installed' ? (it.installed || it.partial) : it.category === cat))
      && (!q || `${it.name} ${it.zh_name} ${it.zh_desc} ${it.summary}`.toLowerCase().includes(q)));
    if (cat === 'installed') list = [...list].sort((a, b) => +b.running - +a.running);
    clr(cardHost);
    cardHost.appendChild(list.length ? h('div', { style: S_GRID }, ...list.map(cardItem)) : h('div', { class: 'empty-box' }, q ? `未找到「${sKw}」，可点「搜索软件源」检索完整仓库` : '当前分类暂无应用'));
  }

  const nameCell = (r, core) => stk(2,
    row(6, h('strong', null, r.zh_name && r.zh_name !== r.name ? r.zh_name : r.name),
      r.category && isKnownCat(r.category) ? bdg(normCat(r.category) === 'system_core' ? 'muted' : 'info', CATS[normCat(r.category)][0]) : null,
      core && isCore(r) ? bdg('ok', '核心') : null),
    h('span', { class: 'mono hint' }, r.name));

  let apkDone = false;
  function paintApk() {
    apkDone = true;
    const q = fKw.trim().toLowerCase();
    const rows = pkgs.filter((p) => { const c = isCore(p); return !((scope === 'core' && !c) || (scope === 'removable' && c)) && (!q || `${p.name || ''} ${p.zh_name || ''} ${p.zh_desc || ''} ${p.version || ''} ${p.description || ''}`.toLowerCase().includes(q)); });
    cntBdg.textContent = rows.length === pkgs.length ? `${pkgs.length} 个` : `${rows.length}/${pkgs.length}`;
    clr(tblHost);
    tblHost.appendChild(tbl([
      { key: 'name', label: '名称 / 包名', render: (r) => nameCell(r, true) },
      { key: 'version', label: '版本', mono: true },
      { key: 'description', label: '大小 / 说明', render: (r) => { const sz = +(r.size_bytes ?? r.installed_size ?? r.size ?? 0); return [sz > 0 ? fmtBytes(sz) : '', r.zh_desc || r.description || ''].filter(Boolean).join(' · ') || '--'; } },
      { key: 'act', label: '操作', align: 'right', render: (r) => (isCore(r) ? bdg('info', '已锁定') : dBtn('卸载', 'btn-sm btn-danger', () => confirmRemove(r))) },
    ], rows, q ? `未找到「${fKw}」` : '暂无已装软件'));
  }

  let sTm = null;
  const qIn = h('input', {
    class: 'input', type: 'search', style: { flex: '1', minWidth: '210px', height: '36px' }, placeholder: '搜索应用或包名（tailscale、frpc、sing-box…）',
    onInput: (e) => { sKw = e.target.value; stateRef.storeKeyword = sKw; if (!sKw.trim()) clr(srcHost); clearTimeout(sTm); sTm = setTimeout(paintGrid, 120); },
    onKeydown: (e) => { if (e.key === 'Enter') sBtn.click(); },
  });
  qIn.value = sKw;

  const sBtn = dBtn('搜索软件源', 'btn-primary', async () => {
    const q = qIn.value.trim();
    if (!q || q.startsWith('-') || q.length > 96) { store.toast('请输入有效关键词', 'warn'); return; }
    sBtn.disabled = true; sBtn.textContent = '搜索中…'; clr(srcHost);
    busyOps += 1;
    try {
      const r = await api.post('/api/system/packages', { action: 'search', query: q, keyword: q, package: q }, T60);
      const raw = Array.isArray(r?.results) ? r.results : Array.isArray(r?.packages) ? r.packages : [];
      const rows = raw.map((x) => (typeof x === 'string' ? { name: x, version: '--', zh_name: x, zh_desc: '' } : {
        name: String(x.name || ''), version: String(x.version || '--'), description: String(x.description || ''),
        zh_name: String(x.zh_name || x.name || ''), zh_desc: String(x.zh_desc || x.description || ''),
        category: String(x.category || ''), install_pkgs: Array.isArray(x.install_pkgs) ? x.install_pkgs : null, installed: Boolean(x.installed),
      })).filter((x) => x.name);
      const pts = [];
      if (r?.exit_code != null && +r.exit_code !== 0) pts.push(alrt('warn', '软件源查询异常', '当前展示本地匹配，可先点「刷新软件源」。'));
      if (rows.length) {
        pts.push(hd(bdg('info', `搜索结果 (${rows.length})`), btn('清除', 'btn-sm btn-ghost', () => clr(srcHost))), tbl([
          { key: 'name', label: '名称 / 包名', render: (x) => nameCell(x, false) },
          { key: 'version', label: '版本', mono: true },
          { key: 'zh_desc', label: '说明', render: (x) => { const d = x.zh_desc || x.description || '--'; return /^luci(-|$)/.test(x.name) ? row(6, bdg('warn', '无 LuCI 框架'), h('span', null, d)) : d; } },
          { key: 'act', label: '操作', align: 'right', render: (x) => { if (x.installed || instSet.has(x.name)) return bdg('ok', '已安装'); const ib = dBtn('安装', 'btn-sm btn-primary', () => pkgOp(ib, 'install', x.install_pkgs?.length ? x.install_pkgs.join(',') : x.name, `已安装 ${x.zh_name || x.name}`)); return ib; } },
        ], rows, '无匹配'));
      } else if (PKG_RE.test(q) && !instSet.has(q)) {
        const db = dBtn(`直装 ${q}`, 'btn-sm btn-primary', () => pkgOp(db, 'install', q, `已安装 ${q}`));
        pts.push(h('div', { class: 'soft-panel spread' }, h('span', { class: 'hint' }, `未命中「${q}」，可刷新源或按包名直装`), db));
      } else pts.push(h('div', { class: 'empty-box' }, `未找到「${q}」`));
      srcHost.appendChild(stk(8, ...pts));
    } catch (e) { srcHost.appendChild(alrt('danger', '搜索失败', errS(e))); }
    finally { busyOps = Math.max(0, busyOps - 1); sBtn.disabled = locked; sBtn.textContent = '搜索软件源'; }
  });

  const updBtn = dBtn('刷新软件源', 'btn-sm', () => pkgOp(updBtn, 'update', '', '软件源索引已刷新'));
  const cnt = (k) => (k === 'all' ? items.length : k === 'installed' ? instN : items.filter((c) => c.category === k).length);
  const extN = cnt('user_ext');
  if (cat === 'user_ext' && !extN) { cat = 'all'; stateRef.pkgCat = 'all'; }
  const catBar = pills([
    ['all', `全部 (${cnt('all')})`], ['installed', `已安装 (${cnt('installed')})`],
    ...['mesh_remote', 'proxy_sec', 'storage_dl', 'net_tools', 'drivers_fs', ...(extN > 0 ? ['user_ext'] : [])].map((k) => [k, `${CATS[k][0]} (${cnt(k)})`]),
  ], cat, (id) => { cat = id; stateRef.pkgCat = id; paintGrid(); });

  let fTm = null;
  const fIn = h('input', { class: 'input filter-input', type: 'search', placeholder: '筛选 APK…', value: fKw, onInput: (e) => { fKw = e.target.value; stateRef.pkgKeyword = fKw; clearTimeout(fTm); fTm = setTimeout(paintApk, 120); } });
  fIn.value = fKw;

  const apkDet = h('details', {
    class: 'details-card', open: Boolean(stateRef.apkOpen || fKw) || null,
    onToggle: (e) => { stateRef.apkOpen = Boolean(e.currentTarget.open); if (stateRef.apkOpen && !apkDone) paintApk(); },
  }, h('summary', null, row(8, h('span', null, '高级：已安装 APK 完整列表'), cntBdg)),
  h('div', { class: 'details-body' },
    h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      pills([['all', `全部 (${pkgs.length})`], ['removable', `可卸载 (${pkgs.length - coreN})`], ['core', `核心 (${coreN})`]], scope, (id) => { scope = id; stateRef.pkgScope = id; paintApk(); }), fIn),
    tblHost));

  paintGrid();
  if (stateRef.apkOpen || fKw) paintApk();

  const root = stk(16,
    renderCard(
      hd(row(8, h('h3', null, '应用商店'), bdg(runN > 0 ? 'ok' : 'info', cfgErr ? `已装 ${instN}` : `已装 ${instN} · 运行中 ${runN}`)), updBtn),
      stk(12, locked ? alrt('info', '只读回放模式', '已锁定安装、配置与卸载。') : null,
        cfgErr ? alrt('warn', '运行态检测异常', stk(8, h('span', null, cfgErr), btn('重试', 'btn-sm', reload))) : null,
        row(8, qIn, sBtn), srcHost, cmdHost, catBar, cardHost)),
    apkDet);
  root._sseBusy = () => busyOps > 0 || Boolean(srcHost.firstChild || srcHost.children?.length) || Boolean(cmdHost.firstChild || cmdHost.children?.length);
  return root;
}
