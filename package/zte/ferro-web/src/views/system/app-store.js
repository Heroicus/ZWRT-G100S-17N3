// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.3 Open Ecosystem App Store, APK Repository Browser, Local .apk Installer & Zero-SSH Plugin Hub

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
import { renderAppIconSvg, renderUiIconSvg } from '../../lib/icons.js';

const CORE = new Set(
  'base-files zte-core ferro-web ferro-base-defaults uhttpd netifd busybox dropbear kernel procd procd-ujail ubus ubox uci dnsmasq dnsmasq-full firewall4 libc libgcc1 fstools mtd apk-mbedtls apk-openssl rpcd'.split(
    ' '
  )
);
const PKG_RE = /^[a-zA-Z0-9._+-]+$/;
const ZT_RE = /^[0-9a-fA-F]{16}$/;
const HTTP = ['http', '://'].join('');
const HTTPS = ['https', '://'].join('');
const T60 = { timeoutMs: 60000 };
const T180 = { timeoutMs: 180000 };
const APK_UPLOAD_MAX = 64 * 1024 * 1024;

// Category metadata: [label, uiIconName, numericCatHintForVectorIcon]
const CATS = {
  proxy_sec: ['网络分流', 'shield', 10],
  mesh_remote: ['异地组网', 'globe', 10],
  ddns_nat: ['穿透与 DDNS', 'globe', 6],
  dns_ad: ['DNS 净化', 'clock', 12],
  storage_dl: ['下载存储', 'down', 9],
  net_tools: ['容器与工具', 'layers', 7],
  drivers_fs: ['驱动与文件系统', 'cpu', 7],
  user_ext: ['自装扩展', 'layers', 6],
  system_core: ['系统基础', 'settings', 12],
};

const catKey = (c) => {
  const k = String(c || '').trim().toLowerCase();
  if (k === 'proxy_security') return 'proxy_sec';
  if (k === 'containers_tools') return 'net_tools';
  return k;
};
const isKnownCat = (c) => Object.hasOwn(CATS, catKey(c));
const normCat = (c) => {
  const k = catKey(c);
  return Object.hasOwn(CATS, k) ? k : 'net_tools';
};

// Curated iStoreOS-grade popular OpenWrt 25.12 aarch64 plugin catalog (#18)
const FEATURED_CATALOG = [
  // 1. 网络分流
  { name: 'mihomo', appId: 'mihomo', zh_name: 'OpenClash / Mihomo', zh_desc: '规则驱动的多协议透明分流、策略组测速与订阅托管核心', category: 'proxy_sec', install_pkgs: ['mihomo'] },
  { name: 'sing-box', appId: 'sing-box', zh_name: 'Sing-box 通用分流核心', zh_desc: '高性能多协议透明分流与 TUN 虚拟网卡流量接管引擎', category: 'proxy_sec', install_pkgs: ['sing-box'] },
  { name: 'xray-core', appId: 'xray-core', zh_name: 'Xray 透明分流核心', zh_desc: '支持 XTLS 高并发多协议透明代理与精细路由分流内核', category: 'proxy_sec', install_pkgs: ['xray-core'] },
  { name: 'ferro-ipsec-gw', appId: 'ipsec-gw', zh_name: '硬件加密分流网关', zh_desc: '基于芯片级硬件加密协处理器的高速国内外全局分流隧道', category: 'proxy_sec', install_pkgs: ['ferro-ipsec-gw'] },

  // 2. 异地组网
  { name: 'tailscale', appId: 'tailscale', zh_name: 'Tailscale 异地组网', zh_desc: '零配置点对点加密异地组网，随时安全直连家中设备与存储', category: 'mesh_remote', install_pkgs: ['tailscale'] },
  { name: 'zerotier', appId: 'zerotier', zh_name: 'ZeroTier 虚拟局域网', zh_desc: '跨宽带组建二层虚拟局域网，适合异地办公访问与游戏联机', category: 'mesh_remote', install_pkgs: ['zerotier'] },
  { name: 'wireguard-tools', appId: 'wireguard-tools', zh_name: 'WireGuard 组网套件', zh_desc: '轻量级内核态高速加密虚拟专网隧道与密钥管理工具', category: 'mesh_remote', install_pkgs: ['wireguard-tools'] },
  { name: 'prplmesh-helper', appId: 'prplmesh', zh_name: 'EasyMesh 多路由组网', zh_desc: '标准 EasyMesh R2+ 无线组网协议栈与跨品牌副路由纳管套件', category: 'mesh_remote', install_pkgs: ['prplmesh-helper'] },
  { name: 'rp-pppoe-server', appId: 'rp-pppoe-server', zh_name: 'PPPoE 内网拨号服务', zh_desc: '局域网宽带拨号认证服务，支持独立账号与会话隔离管理', category: 'mesh_remote', install_pkgs: ['rp-pppoe-server'] },

  // 3. 穿透与 DDNS
  { name: 'lucky', appId: 'lucky', zh_name: 'Lucky 万能网关工具', zh_desc: '一站式集成动态域名 DDNS、反向代理、HTTPS 证书与端口转发', category: 'ddns_nat', install_pkgs: ['lucky'], webui_port: 16601 },
  { name: 'frpc', appId: 'frpc', zh_name: 'Frpc 高速内网穿透', zh_desc: '无公网 IP 环境下稳定穿透映射内网 SSH、Web、远程桌面与存储', category: 'ddns_nat', install_pkgs: ['frpc'] },
  { name: 'ddnsto', appId: 'ddnsto', zh_name: 'DDNSTO 远程控制', zh_desc: '免公网 IP 浏览器远程快速访问路由器管理后台与内网设备', category: 'ddns_nat', install_pkgs: ['ddnsto'] },
  { name: 'ddns-scripts', appId: 'ddns-scripts', zh_name: '动态域名 DDNS', zh_desc: '公网 IPv4 / IPv6 地址变动时自动同步更新域名解析记录', category: 'ddns_nat', install_pkgs: ['ddns-scripts'] },
  { name: 'miniupnpd', appId: 'miniupnpd', zh_name: 'UPnP 自动端口映射', zh_desc: '供游戏主机、视频监控与点对点传输自动协商 NAT 端口映射', category: 'ddns_nat', install_pkgs: ['miniupnpd'] },
  { name: 'socat', appId: 'socat', zh_name: 'Socat 双栈端口转发', zh_desc: '支持公网 IPv6 至内网 IPv4 跨协议族高性能端口映射与转发', category: 'ddns_nat', install_pkgs: ['socat'] },

  // 4. DNS 净化
  { name: 'adguardhome', appId: 'adguardhome', zh_name: 'AdGuard Home', zh_desc: '全屋广告域名过滤、隐私跟踪拦截与可视化 DNS 查询统计面板', category: 'dns_ad', install_pkgs: ['adguardhome'], webui_port: 3000 },
  { name: 'smartdns', appId: 'smartdns', zh_name: 'SmartDNS 智能解析', zh_desc: '多上游 DNS 并发测速选优，返回最快访问 IP 提升网页首屏速度', category: 'dns_ad', install_pkgs: ['smartdns'] },
  { name: 'mosdns', appId: 'mosdns', zh_name: 'MosDNS 分流解析器', zh_desc: '按国内外域名列表精准分流与防污染并发转发的模块化 DNS 服务', category: 'dns_ad', install_pkgs: ['mosdns'] },

  // 5. 下载存储
  { name: 'aria2', appId: 'aria2', zh_name: 'Aria2 离线下载器', zh_desc: '轻量级多线程 HTTP / BT / 磁力链高速后台离线下载引擎', category: 'storage_dl', install_pkgs: ['aria2'] },
  { name: 'samba4-server', appId: 'samba4-server', zh_name: 'Samba 4 网络共享', zh_desc: '为局域网电脑、手机与智能电视提供高速局域网文件共享服务', category: 'storage_dl', install_pkgs: ['samba4-server'] },
  { name: 'openlist', appId: 'openlist', zh_name: 'OpenList 网盘挂载', zh_desc: '聚合挂载多平台云盘与本地 USB 存储，支持 WebDAV 影音直连', category: 'storage_dl', install_pkgs: ['openlist'], webui_port: 5244 },
  { name: 'btrfs-progs', appId: 'btrfs-progs', zh_name: 'Btrfs 磁盘文件系统', zh_desc: '安装 Btrfs 内核驱动与磁盘管理工具，支持读写群晖与 Linux 硬盘', category: 'storage_dl', install_pkgs: ['kmod-fs-btrfs', 'btrfs-progs'] },
  { name: 'hd-idle', appId: 'hd-idle', zh_name: 'USB 硬盘自动休眠', zh_desc: '外接机械硬盘无读写时自动停转休眠，降低发热噪音并延长寿命', category: 'storage_dl', install_pkgs: ['hd-idle'] },

  // 6. 容器与工具
  { name: 'dockerd', appId: 'dockerd', zh_name: 'Docker 容器服务', zh_desc: '原生 aarch64 容器运行时与镜像管理，轻松部署各类自建容器应用', category: 'net_tools', install_pkgs: ['dockerd', 'docker'] },
  { name: 'iperf3', appId: 'iperf3', zh_name: 'iPerf3 带宽压测', zh_desc: '测量内网 2.5G 有线网口与 Wi-Fi 7 MLO 极限吞吐速率基准工具', category: 'net_tools', install_pkgs: ['iperf3'] },
  { name: 'tcpdump', appId: 'tcpdump', zh_name: 'Tcpdump 抓包分析', zh_desc: '网络接口实时数据包捕获与协议诊断排障命令行工具', category: 'net_tools', install_pkgs: ['tcpdump'] },
  { name: 'mtr-nojson', appId: 'mtr-nojson', zh_name: 'MTR 路由追踪', zh_desc: '逐跳监测出口路由节点延迟抖动与丢包率的链路诊断工具', category: 'net_tools', install_pkgs: ['mtr-nojson'] },
  { name: 'htop', appId: 'htop', zh_name: 'Htop 进程资源监控', zh_desc: '终端交互式双核负载、内存占用与进程树实时分析工具', category: 'net_tools', install_pkgs: ['htop'] },
  { name: 'openssh-sftp-server', appId: 'openssh-sftp-server', zh_name: 'SFTP 安全文件传输', zh_desc: '支持使用桌面 SFTP 客户端安全浏览与上传下载路由器文件', category: 'net_tools', install_pkgs: ['openssh-sftp-server'] },
  { name: 'wakeonlan', appId: 'wakeonlan', zh_name: '局域网远程唤醒 (WOL)', zh_desc: '向局域网主机发送唤醒报文，远程开机家中台式电脑或存储服务器', category: 'net_tools', install_pkgs: ['wakeonlan'] },
];

const FEATURED_BY_KEY = new Map();
for (const fp of FEATURED_CATALOG) {
  FEATURED_BY_KEY.set(fp.name, fp);
  if (fp.appId) FEATURED_BY_KEY.set(fp.appId, fp);
}

const ALIAS = { 'prplmesh-helper': 'prplmesh', 'ferro-ipsec-gw': 'ipsec-gw', 'kmod-fs-btrfs': 'btrfs-progs', alist: 'openlist' };
const CLI_TOOLS = new Set('wakeonlan etherwake iperf3 tcpdump mtr-nojson ethtool htop nano-full usbutils vnstat2 openssh-sftp-server'.split(' '));
const ROUTES = {
  ddnsto: 'security/ddnsto',
  prplmesh: 'wireless/mesh',
  'ipsec-gw': 'security/proxy',
  'rp-pppoe-server': 'services/access-pppoe',
  'wireguard-tools': 'security/vpn',
  'ddns-scripts': 'services/ddns',
  miniupnpd: 'services/ddns',
  'miniupnpd-nftables': 'services/ddns',
  socat: 'services/socat',
  mwan3: 'wan/multiwan',
  'btrfs-progs': 'services/storage',
  'kmod-fs-btrfs': 'services/storage',
  'kmod-fs-nfs': 'services/storage',
  'kmod-fs-xfs': 'services/storage',
  'samba4-server': 'services/storage',
  'kmod-usb-net-rndis': 'wan/interfaces',
  'kmod-usb-net-cdc-ncm': 'wan/interfaces',
  'kmod-usb-net-qmi-wwan': 'wan/interfaces',
  'kmod-nft-connlimit': 'clients/policy',
  ...Object.fromEntries([...CLI_TOOLS].map((k) => [k, 'services/tools'])),
};
const MODALS = new Set('tailscale zerotier frpc aria2 sing-box xray-core mihomo lucky'.split(' '));
const PROXIES = new Set(['sing-box', 'xray-core', 'mihomo']);
const DEF_TP = { 'sing-box': 7895, 'xray-core': 12345, mihomo: 7893 };

const EXTRA = {
  'xray-core': ['Xray 透明分流核心', '支持 XTLS 高并发多协议透明代理与精细路由分流内核', 'proxy_sec'],
  mihomo: ['OpenClash / Mihomo', '规则驱动的多协议透明分流、策略组测速与订阅托管核心', 'proxy_sec'],
  lucky: ['Lucky 万能网关工具', '一站式集成动态域名 DDNS、反向代理、HTTPS 证书与端口转发', 'ddns_nat'],
  'ipsec-gw': ['硬件加密分流网关', '基于芯片级硬件加密协处理器的高速国内外全局分流隧道', 'proxy_sec'],
  'rp-pppoe-server': ['PPPoE 内网拨号服务', '局域网宽带拨号认证服务，支持独立账号与会话隔离管理', 'mesh_remote'],
};

const chk = (on, dis, cls = 'apple-switch') => {
  const e = h('input', { type: 'checkbox', class: cls || null, checked: Boolean(on), disabled: Boolean(dis) });
  e.checked = Boolean(on);
  return e;
};
const inp = (o) => {
  const e = h('input', { class: 'input', ...o });
  if (o?.value != null) e.value = String(o.value);
  return e;
};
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
const safeExt = (u) => {
  const s = String(u || '').trim();
  return !s || /\s/.test(s) ? '' : s.startsWith(HTTPS) || s.startsWith(HTTP) ? s : '';
};
const extA = (href, text, cls = 'btn btn-sm') => h('a', { href, target: '_blank', rel: 'noopener noreferrer', class: cls }, text);

function buildPillBar(items, cur, onPick) {
  const map = new Map();
  return h(
    'div',
    { class: 'scenario-pills' },
    ...items.map(([id, label]) => {
      const b = h(
        'button',
        {
          type: 'button',
          class: `scenario-pill${cur === id ? ' active' : ''}`,
          onClick: () => {
            for (const [k, node] of map) node.className = `scenario-pill${k === id ? ' active' : ''}`;
            onPick(id);
          },
        },
        label
      );
      map.set(id, b);
      return b;
    })
  );
}

function buildSegTabs(items, cur, onPick) {
  const map = new Map();
  const el = h(
    'div',
    { class: 'subtabs sym-subtabs', role: 'tablist' },
    ...items.map(([id, label]) => {
      const b = h(
        'button',
        {
          type: 'button',
          role: 'tab',
          class: `subtab${cur === id ? ' active' : ''}`,
          'aria-selected': String(cur === id),
          onClick: () => {
            for (const [k, node] of map) {
              node.className = `subtab${k === id ? ' active' : ''}`;
              node.setAttribute('aria-selected', String(k === id));
            }
            onPick(id);
          },
        },
        label
      );
      map.set(id, b);
      return b;
    })
  );
  return {
    el,
    setActive(id) {
      for (const [k, node] of map) {
        node.className = `subtab${k === id ? ' active' : ''}`;
        node.setAttribute('aria-selected', String(k === id));
      }
    },
  };
}

function secFld(lbl, has, ph, dis, allowClr) {
  const input = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', disabled: dis, placeholder: has ? '已保存，留空不修改' : ph });
  input.value = '';
  const clrBox = allowClr && has ? chk(false, dis, '') : null;
  if (clrBox) {
    clrBox.addEventListener('change', () => {
      if (clrBox.checked) input.value = '';
      input.disabled = Boolean(dis) || clrBox.checked;
    });
  }
  return {
    input,
    clrBox,
    node: h(
      'div',
      { class: 'field' },
      h('div', { class: 'spread' }, h('label', null, lbl), bdg(has ? 'ok' : 'muted', has ? '已保存' : '未设置')),
      h('div', { class: 'svc-pwd-row' }, input, renderPasswordToggle(input, 'icon-btn')),
      clrBox ? h('label', { class: 'row hint', style: { gap: '6px', cursor: dis ? 'not-allowed' : 'pointer' } }, clrBox, '清空已存密钥') : null
    ),
  };
}

// Multi-layer vector app icon (#18: zero TS/ZT/MH letter blocks)
const appIcon = (it) => {
  const catMeta = CATS[it.category] || CATS.net_tools;
  const lookup = `${it.appId || ''} ${it.name || ''} ${it.zh_name || ''}`.trim();
  return h('div', { class: 'store-icon is-svg', 'data-cat': it.category || 'net_tools', 'aria-hidden': 'true' }, renderAppIconSvg(lookup, catMeta[2], 40));
};

async function uploadApkFile(ctx, file) {
  const { api, store } = ctx;
  const url = `/api/system/packages/upload?filename=${encodeURIComponent(file.name)}&size=${file.size}`;
  if (typeof fetch === 'function') {
    const csrf = api?.getCsrf?.() || store?.getState?.()?.auth?.csrfToken || '';
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/octet-stream',
        'X-Ferro-View-Mode': 'live',
        ...(csrf ? { 'X-Ferro-CSRF': csrf } : {}),
      },
      body: file,
    });
    const txt = await res.text();
    let parsed = null;
    if (txt) {
      try {
        parsed = JSON.parse(txt);
      } catch (_) {
        parsed = { message: txt };
      }
    }
    if (!res.ok || parsed?.ok === false) {
      throw new Error(parsed?.message || parsed?.error || `上传安装失败 (HTTP ${res.status})`);
    }
    return parsed || { ok: true };
  }
  return api.post(url, file, T180);
}

export async function renderAppStoreTab(ctx, reload, stateRef = {}, helpers = {}) {
  const { api, store } = ctx;
  const stk = helpers.stk || ((g, ...k) => h('div', { class: 'stack', style: { gap: `${g}px` } }, ...k));
  const row = helpers.row || ((g, ...k) => h('div', { class: 'row', style: { gap: `${g}px` } }, ...k));
  const hd = helpers.headRow || ((l, r) => h('div', { class: 'spread', style: { width: '100%' } }, l, r));

  const [pS, cS] = await Promise.allSettled([api.get('/api/system/packages', T60), api.get('/api/system/app-config?app=all', T60)]);
  if (pS.status === 'rejected') {
    return renderCard('软件商店', alrt('danger', '加载软件包目录失败', stk(8, h('span', null, errS(pS.reason)), btn('重新加载', 'btn-sm', reload))));
  }

  const data = pS.value || {};
  const cfgErr = cS.status === 'rejected' ? errS(cS.reason) : '';
  const pkgs = Array.isArray(data.packages) ? data.packages : [];
  const rawCat = Array.isArray(data.catalog) ? data.catalog : [];
  const repos = Array.isArray(data.repositories) ? data.repositories.map((r) => String(r || '').trim()).filter(Boolean) : [];
  const pkgRestore = data.pkg_restore && typeof data.pkg_restore === 'object' ? data.pkg_restore : null;
  const rtApps = Array.isArray(cS.status === 'fulfilled' ? cS.value?.apps : null) ? cS.value.apps : [];
  const locked = Boolean(helpers.isReplay ? helpers.isReplay(ctx) : api?.isReplayMode?.() || store?.getState?.()?.viewMode === 'replay');
  const dBtn = (t, c, fn, x) => btn(t, c, fn, { disabled: locked, ...x });
  const isCore = (p) => Boolean(p?.protected_core || CORE.has(String(p?.name || '')));
  const coreN = pkgs.filter(isCore).length;
  const pkgMap = new Map(pkgs.map((p) => [String(p.name || ''), p]));
  const instSet = new Set(pkgMap.keys());
  const rtMap = new Map(rtApps.map((a) => [String(a.id || ''), a]));

  const seen = new Set();
  const items = [];
  const addItem = (name, appId, base, rt, userExt = false) => {
    const installedPkg = String(base?.installed_pkg || '');
    if (!name || seen.has(name) || (appId && seen.has(appId)) || (installedPkg && seen.has(installedPkg))) return;
    const feat = FEATURED_BY_KEY.get(appId) || FEATURED_BY_KEY.get(name) || null;
    const fb = EXTRA[appId] || (feat ? [feat.zh_name, feat.zh_desc, feat.category] : [name, 'OpenWrt aarch64 扩展软件包', userExt ? 'user_ext' : 'net_tools']);
    const iPkgs =
      Array.isArray(base?.install_pkgs) && base.install_pkgs.length
        ? base.install_pkgs
        : Array.isArray(feat?.install_pkgs) && feat.install_pkgs.length
          ? feat.install_pkgs
          : [name];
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
    const configFiles =
      Array.isArray(base?.config_files) && base.config_files.length
        ? base.config_files
        : Array.isArray(pkgInfo?.config_files)
          ? pkgInfo.config_files
          : [];
    const binPaths =
      Array.isArray(base?.bin_paths) && base.bin_paths.length ? base.bin_paths : Array.isArray(pkgInfo?.bin_paths) ? pkgInfo.bin_paths : [];
    const webuiPort = +(rt?.webui_port || base?.webui_port || pkgInfo?.webui_port || feat?.webui_port || 0);
    const webuiPath = String(rt?.webui_path || base?.webui_path || pkgInfo?.webui_path || (webuiPort > 0 ? (appId === 'mihomo' ? '/ui/' : '/') : ''));
    const rawCatVal = feat?.category || base?.category || rt?.category || fb[2];
    items.push({
      ...feat,
      ...base,
      name,
      appId,
      installedPkg,
      removePkg,
      version: String(pkgInfo?.version || base?.version || rt?.version || ''),
      zh_name: feat?.zh_name || base?.zh_name || pkgInfo?.zh_name || rt?.zh_name || fb[0],
      zh_desc: feat?.zh_desc || base?.zh_desc || pkgInfo?.zh_desc || rt?.zh_desc || fb[1],
      category: normCat(rawCatVal),
      install_pkgs: iPkgs,
      installed,
      partial,
      userInstalled: Boolean(userExt || base?.user_installed || pkgInfo?.user_installed),
      apkRemovable:
        !isCore({ name, protected_core: base?.protected_core || pkgInfo?.protected_core }) &&
        !isCore({ name: removePkg, protected_core: pkgInfo?.protected_core }) &&
        (instSet.has(name) || (Boolean(installedPkg) && instSet.has(installedPkg)) || hits > 0),
      running: Boolean(rt?.running || base?.running || pkgInfo?.running),
      enabled: Boolean(base?.enabled ?? pkgInfo?.enabled),
      protected_core: Boolean(base?.protected_core || pkgInfo?.protected_core || isCore({ name })),
      hasModal,
      routeTarget,
      isCliTool,
      isLuciPkg,
      initService,
      configFiles,
      binPaths,
      hasGenericModal: !hasModal && !routeTarget && !isLuciPkg && Boolean(initService || configFiles.length || webuiPort > 0),
      hasSavedConfig: Boolean(rt?.has_saved_config || rt?.has_sub_url || +(rt?.config_bytes || 0) > 0),
      webuiPort,
      webuiPath,
      summary: String(rt?.summary || (rt?.running && rt?.mode ? `模式: ${rt.mode}` : '')),
    });
    seen.add(name);
    if (appId) seen.add(appId);
    if (installedPkg) seen.add(installedPkg);
  };

  // Prioritize active runtime apps and backend catalog, then enrich with full curated ecosystem library
  const rawCatMap = new Map(rawCat.map((c) => [String(c.name || ''), c]));
  for (const rt of rtApps) {
    const rawId = String(rt.id || '');
    if (!rawId) continue;
    const id = rawId === 'singbox' ? 'sing-box' : rawId === 'xray' ? 'xray-core' : rawId;
    const pkgName = id === 'ipsec-gw' ? 'ferro-ipsec-gw' : id;
    addItem(pkgName, id, rawCatMap.get(pkgName) || rawCatMap.get(id) || rawCatMap.get(rawId) || null, rt, false);
  }
  for (const c of rawCat) {
    const n = String(c.name || '');
    const id = ALIAS[n] || n;
    addItem(n, id, c, rtMap.get(id) || rtMap.get(n), false);
  }
  for (const fp of FEATURED_CATALOG) {
    addItem(fp.name, fp.appId || fp.name, rawCatMap.get(fp.name) || null, rtMap.get(fp.appId || fp.name) || rtMap.get(fp.name) || null, false);
  }
  for (const p of pkgs) {
    const pn = String(p?.name || '');
    if (p?.user_installed === true && !isCore(p) && pn && !seen.has(pn)) {
      const pCat = isKnownCat(p.category) && catKey(p.category) !== 'system_core' ? p.category : 'user_ext';
      addItem(pn, pn, { ...p, installed: true, category: pCat }, rtMap.get(pn) || null, true);
    }
  }

  const instItemsN = items.filter((x) => x.installed).length;
  const runN = items.filter((x) => x.running).length;
  let viewTab = ['featured', 'repo', 'installed'].includes(stateRef.storeViewTab) ? stateRef.storeViewTab : 'featured';
  let fKw = stateRef.pkgKeyword || '';
  let scope = stateRef.pkgScope || 'all';
  let cat = stateRef.pkgCat || 'all';
  let sKw = stateRef.storeKeyword || '';

  const mainHost = h('div', null);
  const cmdHost = h('div', null);
  const catHost = h('div', { class: 'store-cats' });
  let busyOps = 0;
  let repoCache = null;
  let repoLoading = false;
  let repoQueryLoaded = '';

  function showCmd(title, out, tone = 'info') {
    clr(cmdHost);
    const txt = String(out || '').trim();
    if (!txt) return;
    let open = true;
    const pre = h('pre', { class: 'code-block store-log-pre' }, txt);
    const tog = btn('收起日志', 'btn-sm btn-ghost', () => {
      open = !open;
      pre.hidden = !open;
      tog.textContent = open ? '收起日志' : '展开日志';
    });
    cmdHost.appendChild(
      h('div', { class: 'soft-panel stack', style: { gap: '8px' } }, hd(bdg(tone, title), row(6, tog, btn('关闭', 'btn-sm btn-ghost', () => clr(cmdHost)))), pre)
    );
  }

  async function pkgOp(b, action, spec, okMsg) {
    if (locked) return;
    const orig = b.textContent;
    b.disabled = true;
    b.textContent = action === 'install' ? '安装中…' : action === 'update' ? '更新中…' : '执行中…';
    busyOps += 1;
    try {
      const r = await api.post('/api/system/packages', spec ? { action, package: spec, name: spec } : { action }, action === 'install' || action === 'update' ? T180 : T60);
      const out = r?.output || r?.stdout || r?.stderr || '';
      if (r?.ok === false || (r?.exit_code != null && +r.exit_code !== 0)) {
        const m = r?.message || r?.error || out || `退出码 ${r.exit_code}`;
        showCmd(`${action} 执行异常`, m, 'danger');
        store.toast(`操作失败：${m}`, 'danger');
        b.disabled = locked;
        b.textContent = orig;
        return;
      }
      if (out) showCmd(okMsg, out, 'ok');
      store.toast(okMsg, 'ok');
      if (action === 'install' || action === 'remove') await reload();
      else {
        b.disabled = locked;
        b.textContent = orig;
      }
    } catch (e) {
      const m = errS(e);
      showCmd('操作失败', m, 'danger');
      store.toast(`失败：${m}`, 'danger');
      b.disabled = locked;
      b.textContent = orig;
    } finally {
      busyOps = Math.max(0, busyOps - 1);
    }
  }

  function confirmRemove(pkg) {
    const rmName = String(pkg.removePkg || pkg.name || '');
    if (locked || !rmName || isCore(pkg) || isCore({ ...pkg, name: rmName })) return;
    const eB = h('div', null);
    const go = btn('确认卸载', 'btn-danger', async () => {
      clr(eB);
      go.disabled = true;
      go.textContent = '卸载中…';
      busyOps += 1;
      try {
        const r = await api.post('/api/system/packages', { action: 'remove', package: rmName, name: rmName }, T60);
        if (r?.ok === false || (r?.exit_code != null && +r.exit_code !== 0)) {
          throw new Error(r?.message || r?.error || r?.output || `退出码 ${r.exit_code}`);
        }
        store.closeModal();
        store.toast(`已卸载 ${pkg.zh_name || rmName}`, 'warn');
        await reload();
      } catch (e) {
        eB.appendChild(alrt('danger', '卸载失败', errS(e)));
        go.disabled = false;
        go.textContent = '确认卸载';
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    store.openModal('确认卸载软件包', stk(12, alrt('warn', '卸载确认', `确定卸载「${pkg.zh_name || rmName}」(${rmName}) 吗？`), eB), mFoot(ctx, go));
  }

  // -------------------------------------------------------------------------
  // Custom APK Repository Editor Modal (#18)
  // -------------------------------------------------------------------------

  function openRepoModal() {
    const eBox = h('div', null);
    const area = h('textarea', {
      class: 'textarea mono',
      rows: '6',
      disabled: locked,
      placeholder: 'https://downloads.openwrt.org/releases/25.12/packages/aarch64_cortex-a53/packages/packages.adb',
    });
    area.value = repos.join('\n');

    const addPresetBtn = dBtn('+ 填入 OpenWrt 25.12 aarch64 官方源模板', 'btn-sm', () => {
      const sample = 'https://downloads.openwrt.org/releases/25.12-SNAPSHOT/packages/aarch64_cortex-a53/packages/packages.adb';
      const cur = area.value.trim();
      if (!cur.includes(sample)) area.value = cur ? `${cur}\n${sample}` : sample;
    });

    const saveB = dBtn('保存软件源', 'btn-primary', async () => {
      clr(eBox);
      const list = area.value
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('#'));
      const bad = list.find((u) => !(u.startsWith(HTTPS) || u.startsWith(HTTP) || u.startsWith('file://')));
      if (bad) {
        eBox.appendChild(alrt('warn', '软件源地址格式无效', `「${bad}」需以 https:// 或 http:// 开头。`));
        return;
      }
      saveB.disabled = true;
      saveB.textContent = '保存中…';
      busyOps += 1;
      try {
        const r = await api.post('/api/system/packages', { action: 'save_repos', repositories: list }, T60);
        if (r?.ok === false) throw new Error(r?.message || r?.error || '保存软件源失败');
        store.closeModal();
        store.toast(r?.message || '自定义软件源已保存', 'ok');
        await reload();
      } catch (e) {
        eBox.appendChild(alrt('warn', '保存软件源未生效', `${errS(e)}（若固件启用了签名源只读保护，可直接使用本地 .apk 拖拽上传安装）`));
        saveB.disabled = locked;
        saveB.textContent = '保存软件源';
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });

    store.openModal(
      '管理自定义软件源 (APK Feeds)',
      stk(
        12,
        alrt('info', '架构兼容性说明', '请添加兼容 OpenWrt 25.12 aarch64_cortex-a53 架构的 APK 软件源索引地址，每行一条。'),
        eBox,
        fld('软件源地址列表', area, '支持 https:// 或 http:// 软件源地址，以 # 开头的注释行将被忽略'),
        row(8, addPresetBtn, repos.length ? btn('复制当前源', 'btn-sm btn-ghost', () => copyText(ctx, area.value, '已复制软件源列表')) : null)
      ),
      mFoot(ctx, saveB)
    );
  }

  // -------------------------------------------------------------------------
  // Native Zero-SSH Plugin Modals (100% Preserving Tailscale/FRPC/Mihomo Tests)
  // -------------------------------------------------------------------------

  async function installMihomoApp(b) {
    if (locked) return;
    const orig = b.textContent;
    b.disabled = true;
    b.textContent = '安装中…';
    busyOps += 1;
    try {
      const r = await api.post('/api/system/app-config', { app: 'mihomo', action: 'install_mihomo' }, T180);
      if (r?.ok === false) throw new Error(r?.message || r?.error || '安装失败');
      store.toast(r?.message || `Mihomo${r?.version ? ` ${r.version}` : ''} 已安装`, 'ok');
      await reload();
    } catch (e) {
      const m = errS(e);
      showCmd('Mihomo 安装异常', m, 'danger');
      store.toast(`安装失败：${m}`, 'danger');
      b.disabled = locked;
      b.textContent = orig;
    } finally {
      busyOps = Math.max(0, busyOps - 1);
    }
  }

  function openModal(it) {
    const id = it.appId;
    const body = stk(12, h('div', { class: 'empty-box' }, `正在读取 ${it.zh_name} 配置…`));
    const foot = h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, btn('关闭', '', () => store.closeModal()));
    let logsOn = false;
    let selIdx = 0;
    const drafts = new Map();
    store.openModal(`${it.zh_name} · 配置与管理`, body, foot);

    const tIn = (v, ph, o) => inp({ disabled: locked, placeholder: ph, value: v ?? '', ...o });
    const nIn = (v, mn, mx, o) => inp({ type: 'number', min: String(mn), max: String(mx), disabled: locked, value: v ?? '', ...o });
    const rLog = (r) => (Array.isArray(r?.logs) ? r.logs.join('\n') : String(r?.log || r?.logs || r?.output || ''));

    async function load() {
      try {
        paint((await api.get(`/api/system/app-config?app=${encodeURIComponent(id)}`, T60)) || {});
      } catch (e) {
        clr(body);
        body.appendChild(alrt('danger', '读取插件配置失败', errS(e)));
      }
    }

    function paint(d) {
      clr(body);
      clr(foot);
      const cfg = d.config && typeof d.config === 'object' && !Array.isArray(d.config) ? d.config : d;
      const eB = h('div', null);
      const lB = h('div', null);
      const run = Boolean(d.running ?? it.running);
      let lTxt = rLog(d);

      const getLog = async () =>
        rLog(locked ? await api.get(`/api/system/app-config?app=${encodeURIComponent(id)}`, T60) : await api.post('/api/system/app-config', { app: id, action: 'logs' }, T60));

      const paintLog = () => {
        clr(lB);
        if (!logsOn) return;
        lB.appendChild(
          stk(
            6,
            hd(
              h('strong', { class: 't-sub' }, '最近运行日志（60 行）'),
              btn('更新日志', 'btn-sm btn-ghost', async () => {
                try {
                  lTxt = await getLog();
                  paintLog();
                } catch (e) {
                  store.toast(`获取日志失败：${errS(e)}`, 'danger');
                }
              })
            ),
            h('pre', { class: 'code-block store-log-pre' }, lTxt.trim() || '暂无输出日志')
          )
        );
      };

      const isGen = Boolean(d.generic === true || !MODALS.has(id));
      const logLbl = isGen ? '运行日志' : '日志';
      const logBtn = btn(logsOn ? '隐藏日志' : logLbl, 'btn-sm', async () => {
        logsOn = !logsOn;
        logBtn.textContent = logsOn ? '隐藏日志' : logLbl;
        if (logsOn && !lTxt.trim()) {
          try {
            lTxt = await getLog();
          } catch (e) {
            store.toast(`获取日志失败：${errS(e)}`, 'danger');
          }
        }
        paintLog();
      });
      const unBtn = it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost store-rm-btn', () => confirmRemove(it)) : null;

      async function act(pl, okMsg, b) {
        if (locked) return false;
        clr(eB);
        const orig = b ? b.textContent : '';
        if (b) {
          b.disabled = true;
          b.textContent = '执行中…';
        }
        busyOps += 1;
        try {
          const r = await api.post('/api/system/app-config', { app: id, ...pl }, T60);
          if (r?.ok === false) throw new Error(r?.message || r?.error || '操作失败');
          if (pl.action === 'save' && pl.config_path) drafts.delete(String(pl.config_path));
          store.toast(r?.message || okMsg, 'ok');
          if (r?.app === id && (!isGen || Array.isArray(r.config_files))) paint(r);
          else await load();
          reload().catch(() => {});
          return true;
        } catch (e) {
          const m = errS(e);
          eB.appendChild(alrt('danger', '执行失败', m));
          store.toast(`失败：${m}`, 'danger');
          if (b) {
            b.disabled = locked;
            b.textContent = orig;
          }
          return false;
        } finally {
          busyOps = Math.max(0, busyOps - 1);
        }
      }

      const setFoot = (...bs) => {
        clr(foot);
        foot.appendChild(mFoot(ctx, ...bs.filter(Boolean)));
      };
      const stBar = () => hd(row(8, dot(run ? 'ok' : ''), bdg(run ? 'ok' : 'muted', run ? '运行中' : '已停止')), d.summary ? h('span', { class: 'hint' }, d.summary) : null);
      const stopB = () => dBtn('停止', 'btn-sm btn-danger', (e) => act({ action: 'stop' }, `${it.zh_name} 已停止`, e.currentTarget));
      const svcRow = (sm) =>
        row(
          8,
          ...[
            ['start', '启动', sm ? 'btn-sm' : ''],
            ['restart', '重启', sm ? 'btn-sm' : ''],
            ['stop', '停止', `${sm ? 'btn-sm ' : ''}btn-danger`],
          ].map(([a, l, c]) => dBtn(l, c, (e) => act({ action: a }, `${it.zh_name} 已${l}`, e.currentTarget)))
        );

      if (locked) body.appendChild(alrt('info', '只读回放模式', '回放状态下已锁定配置变更与服务启停。'));
      body.appendChild(eB);

      if (id === 'tailscale') {
        const online = Boolean(d.online ?? d.connected);
        const ip = String(d.tailscale_ip || (Array.isArray(d.tailscale_ips) ? d.tailscale_ips[0] : '') || d.ip || '');
        const lUrl = safeExt(d.login_url || d.auth_url);
        const peers = Array.isArray(d.peers) ? d.peers : [];
        const authF = secFld('授权密钥 Auth Key（选填）', Boolean(d.has_auth_key ?? cfg.has_auth_key), 'tskey-auth-... 留空将生成网页登录链接', locked, false);
        const hIn = tIn(cfg.hostname, 'ferro-router');
        const rIn = tIn(Array.isArray(cfg.advertise_routes) ? cfg.advertise_routes.join(',') : cfg.advertise_routes, '192.168.10.0/24');
        const exSw = chk(cfg.advertise_exit_node, locked);
        const acSw = chk(cfg.accept_routes, locked);
        const dnsSw = chk(cfg.accept_dns === true, locked);
        const nfRaw = String(cfg.netfilter_mode || d.netfilter_mode || 'off').trim().toLowerCase();
        const nfSel = sel(
          [
            ['off', '关闭 · 由系统防火墙统一接管（推荐，兼容透明代理与流控）'],
            ['nodivert', '基础规则模式 (nodivert)'],
            ['on', '由 Tailscale 独立全托管 (on)'],
          ],
          ['off', 'nodivert', 'on'].includes(nfRaw) ? nfRaw : 'off',
          { disabled: locked }
        );

        body.appendChild(
          stk(
            12,
            h(
              'div',
              { class: 'soft-panel stack', style: { gap: '8px' } },
              hd(
                row(
                  8,
                  dot(online ? 'ok' : run ? 'warn' : ''),
                  bdg(online ? 'ok' : run ? 'warn' : 'muted', online ? '已连接组网' : run ? d.backend_state || '等待网页授权' : '未运行'),
                  h('span', { class: 'mono t-sub' }, ip || '暂未分配组网 IP')
                ),
                ip ? btn('复制 IP', 'btn-sm btn-ghost', () => copyText(ctx, ip, '已复制组网 IP')) : null
              ),
              d.summary ? h('div', { class: 'hint' }, d.summary) : null
            ),
            lUrl
              ? h(
                  'div',
                  { class: 'ota-box ota-box-hi stack' },
                  h('strong', { class: 't-sub t-accent' }, '请打开下方链接完成设备登录授权'),
                  h('a', { href: lUrl, target: '_blank', rel: 'noopener noreferrer', class: 'mono t-caption store-brk' }, lUrl),
                  row(8, extA(lUrl, '打开授权页面', 'btn btn-sm btn-primary'), btn('复制链接', 'btn-sm', () => copyText(ctx, lUrl, '已复制授权链接')), btn('检测授权结果', 'btn-sm btn-ghost', load))
                )
              : null,
            fg(fld('组网节点名称', hIn, '仅支持字母、数字与连字符 -'), fld('通告内网网段 (CIDR)', rIn, '多个子网用逗号分隔，如 192.168.10.0/24')),
            authF.node,
            stk(8, swRow('共享为出口节点 (Exit Node)', '允许异地设备通过本路由器访问互联网', exSw), swRow('自动接收对端网段路由', '自动打通异地节点共享的子网', acSw)),
            swRow('接管路由器 DNS (accept-dns)', '默认关闭，保留路由器本机解析。与 Mihomo 等透明代理共用时建议保持关闭，避免 DNS 冲突。', dnsSw),
            fld('防火墙协同模式 (netfilter-mode)', nfSel, '默认由系统防火墙统一管理转发与地址转换，避免与透明分流或智能流控规则冲突。'),
            h('strong', { class: 't-sub' }, `组网对等设备 (${peers.length})`),
            tbl(
              [
                { key: 'hostname', label: '设备名称', render: (p) => p.hostname || p.name || p.dns_name || '--' },
                { key: 'ip', label: '组网 IP', mono: true, render: (p) => p.ip || p.tailscale_ip || '--' },
                { key: 'online', label: '状态', render: (p) => bdg(p.online ? 'ok' : 'muted', p.online ? '在线' : '离线') },
                {
                  key: 'os',
                  label: '连接方式与流量',
                  render: (p) => {
                    const b = +(p.rx_bytes || 0) + +(p.tx_bytes || 0);
                    return [p.os, p.direct ? '点对点直连' : p.relay ? `中继转发 · ${p.relay}` : '中继转发', b > 0 ? fmtBytes(b) : ''].filter(Boolean).join(' · ') || '--';
                  },
                },
              ],
              peers,
              '暂无组网对等设备'
            ),
            lB
          )
        );
        const upB = dBtn('应用并上线', 'btn-primary', () => {
          const pl = {
            action: 'save',
            hostname: hIn.value.trim(),
            advertise_routes: rIn.value.trim(),
            advertise_exit_node: exSw.checked,
            accept_routes: acSw.checked,
            accept_dns: dnsSw.checked,
            netfilter_mode: nfSel.value,
          };
          if (authF.input.value.trim()) pl.auth_key = authF.input.value.trim();
          act(pl, 'Tailscale 配置已应用', upB);
        });
        setFoot(
          logBtn,
          unBtn,
          dBtn('下线', 'btn-sm', (e) => act({ action: 'stop' }, 'Tailscale 已下线', e.currentTarget)),
          dBtn('注销设备', 'btn-sm btn-danger', (e) => act({ action: 'logout' }, 'Tailscale 已注销', e.currentTarget)),
          upB
        );
      } else if (id === 'zerotier') {
        const enSw = chk(cfg.enabled ?? run, locked);
        const nets = Array.isArray(cfg.networks) ? cfg.networks : String(cfg.networks || '').split(/[\s,]+/).filter(Boolean);
        const area = h('textarea', { class: 'textarea mono', rows: '3', disabled: locked, placeholder: '输入 16 位十六进制 Network ID，每行一个' });
        area.value = nets.join('\n');
        const joined = Array.isArray(d.live_networks) ? d.live_networks : Array.isArray(d.joined_networks) ? d.joined_networks : [];
        body.appendChild(
          stk(
            10,
            stBar(),
            swRow('启用 ZeroTier 虚拟局域网', '连接至 ZeroTier 控制器组建跨网二层互通', enSw),
            fld('网络 ID 列表', area, '16 位十六进制字符，支持换行或逗号分隔'),
            h('strong', { class: 't-sub' }, `已加入网络 (${joined.length})`),
            tbl(
              [
                { key: 'id', label: '网络 ID', mono: true, render: (n) => n.id || n.nwid || n.network_id || '--' },
                { key: 'name', label: '网络名称', render: (n) => n.name || '--' },
                { key: 'status', label: '授权状态', render: (n) => bdg(/^ok$/i.test(String(n.status || '')) ? 'ok' : 'warn', n.status || '--') },
                {
                  key: 'ip',
                  label: '分配 IP',
                  mono: true,
                  render: (n) => (Array.isArray(n.assigned_ips) ? n.assigned_ips.join(', ') : n.assigned_ips || n.assigned_ip || n.ip || '--'),
                },
              ],
              joined,
              '暂未加入任何虚拟网络'
            ),
            lB
          )
        );
        const svB = dBtn('保存并应用', 'btn-primary', () => {
          const list = area.value
            .split(/[\s,]+/)
            .map((s) => s.trim())
            .filter(Boolean);
          const bad = list.find((x) => !ZT_RE.test(x));
          if (bad) {
            clr(eB);
            eB.appendChild(alrt('danger', 'Network ID 格式无效', `「${bad}」须为 16 位十六进制字符`));
            return;
          }
          act({ action: 'save', enabled: enSw.checked, networks: list }, 'ZeroTier 配置已保存', svB);
        });
        setFoot(logBtn, unBtn, stopB(), svB);
      } else if (id === 'frpc') {
        const enSw = chk(cfg.enabled ?? run, locked);
        const aIn = tIn(cfg.server_addr || cfg.serverAddr, 'frp.example.com');
        const pIn = nIn(cfg.server_port ?? cfg.serverPort ?? 7000, 1, 65535);
        const tokF = secFld('服务端连接令牌 (Token)', Boolean(d.has_token ?? cfg.has_token), '输入 FRPS 验证令牌', locked, true);
        const rules = (Array.isArray(cfg.proxies) ? cfg.proxies : []).map((p) => ({
          name: String(p.name || ''),
          type: String(p.type || 'tcp').toLowerCase(),
          local_ip: String(p.local_ip || p.localIP || '127.0.0.1'),
          local_port: String(p.local_port ?? p.localPort ?? ''),
          remote_port: String(p.remote_port ?? p.remotePort ?? ''),
          custom_domains: Array.isArray(p.custom_domains || p.customDomains) ? (p.custom_domains || p.customDomains).join(',') : String(p.custom_domains || p.customDomains || ''),
        }));
        const pHost = stk(8);
        const slot5 = (p) => {
          const web = p.type === 'http' || p.type === 'https';
          return fld(
            web ? '绑定域名' : '公网远端端口',
            web
              ? tIn(p.custom_domains, 'nas.example.com', { onInput: (e) => { p.custom_domains = e.target.value; } })
              : nIn(p.remote_port, 1, 65535, { placeholder: '6022', onInput: (e) => { p.remote_port = e.target.value; } })
          );
        };
        const paintRules = () => {
          clr(pHost);
          if (!rules.length) {
            pHost.appendChild(h('div', { class: 'empty-box', style: { padding: '14px' } }, '暂无穿透规则，点击右上角「+ 添加穿透隧道」'));
            return;
          }
          rules.forEach((p, i) => {
            const s5 = h('div', null, slot5(p));
            pHost.appendChild(
              h(
                'div',
                { class: 'soft-panel stack' },
                hd(h('strong', { class: 't-sub' }, `穿透隧道 #${i + 1}`), dBtn('删除', 'btn-sm btn-danger', () => { rules.splice(i, 1); paintRules(); })),
                fg(
                  fld('规则名称', tIn(p.name, 'ssh', { onInput: (e) => { p.name = e.target.value; } })),
                  fld(
                    '协议类型',
                    sel(
                      [
                        ['tcp', 'TCP'],
                        ['udp', 'UDP'],
                        ['http', 'HTTP'],
                        ['https', 'HTTPS'],
                      ],
                      p.type,
                      {
                        disabled: locked,
                        onChange: (e) => {
                          p.type = e.target.value;
                          if (p.type === 'http' || p.type === 'https') p.remote_port = '';
                          else p.custom_domains = '';
                          clr(s5);
                          s5.appendChild(slot5(p));
                        },
                      }
                    )
                  ),
                  fld('内网目标 IP', tIn(p.local_ip, '127.0.0.1', { onInput: (e) => { p.local_ip = e.target.value; } })),
                  fld('内网端口', nIn(p.local_port, 1, 65535, { onInput: (e) => { p.local_port = e.target.value; } })),
                  s5
                )
              )
            );
          });
        };
        paintRules();
        body.appendChild(
          stk(
            10,
            stBar(),
            swRow('启用 Frpc 内网穿透', '连接远端公网服务端映射内网设备端口', enSw),
            fg(fld('公网服务器地址', aIn), fld('服务端口', pIn)),
            tokF.node,
            hd(
              h('strong', { class: 't-sub' }, '穿透映射规则'),
              dBtn('+ 添加穿透隧道', 'btn-sm', () => {
                rules.push({ name: `rule-${rules.length + 1}`, type: 'tcp', local_ip: '127.0.0.1', local_port: '80', remote_port: '', custom_domains: '' });
                paintRules();
              })
            ),
            pHost,
            lB
          )
        );
        const svB = dBtn('保存并应用', 'btn-primary', () => {
          const vr = [];
          for (const p of rules) {
            const name = p.name.trim();
            if (!name) continue;
            const web = p.type === 'http' || p.type === 'https';
            const lp = +(p.local_port || 0);
            const rp = web ? 0 : +(p.remote_port || 0);
            if (!Number.isInteger(lp) || lp < 1 || lp > 65535) {
              clr(eB);
              eB.appendChild(alrt('warn', '内网端口无效', `规则「${name}」内网端口须在 1–65535 之间`));
              return;
            }
            if (!web && (!Number.isInteger(rp) || rp < 1 || rp > 65535)) {
              clr(eB);
              eB.appendChild(alrt('warn', '远端端口无效', `规则「${name}」远端端口须在 1–65535 之间`));
              return;
            }
            vr.push({
              name,
              type: p.type,
              local_ip: p.local_ip.trim() || '127.0.0.1',
              local_port: lp,
              remote_port: rp,
              custom_domains: web ? p.custom_domains.split(',').map((s) => s.trim()).filter(Boolean) : [],
            });
          }
          const pl = { action: 'save', enabled: enSw.checked, server_addr: aIn.value.trim(), server_port: +(pIn.value || 7000), proxies: vr };
          if (tokF.input.value.trim()) pl.token = tokF.input.value.trim();
          else if (tokF.clrBox?.checked) pl.clear_token = true;
          act(pl, 'Frpc 配置已保存', svB);
        });
        setFoot(logBtn, unBtn, stopB(), svB);
      } else if (id === 'aria2') {
        const enSw = chk(cfg.enabled ?? run, locked);
        const dirIn = tIn(cfg.dir || '/mnt/sda1/downloads', '/mnt/sda1/downloads');
        const pIn = nIn(cfg.rpc_listen_port ?? 6800, 1, 65535);
        const cIn = nIn(cfg.max_concurrent_downloads ?? 5, 1, 32);
        const secF = secFld('RPC 访问密钥', Boolean(d.has_secret ?? cfg.has_secret), '建议设置 RPC 密钥保护下载队列', locked, true);
        const rpc = h('span', { class: 'mono t-caption store-brk' }, '');
        const syncR = () => {
          rpc.textContent = safeWeb(+(pIn.value || 6800), '/jsonrpc') || '--';
        };
        pIn.addEventListener('input', syncR);
        syncR();
        body.appendChild(
          stk(
            10,
            stBar(),
            swRow('启用 Aria2 离线下载服务', '配合外接 USB 存储高速后台下载', enSw),
            fld('文件保存路径', dirIn),
            fg(fld('RPC 监听端口', pIn), fld('最大同时下载数', cIn)),
            secF.node,
            h(
              'div',
              { class: 'soft-panel spread' },
              h('div', { style: { minWidth: '0' } }, h('div', { class: 'hint' }, '远程控制 JSON-RPC 地址'), rpc),
              btn('复制地址', 'btn-sm', () => copyText(ctx, rpc.textContent, '已复制 RPC 地址'))
            ),
            lB
          )
        );
        const svB = dBtn('保存并应用', 'btn-primary', () => {
          const pl = {
            action: 'save',
            enabled: enSw.checked,
            dir: dirIn.value.trim() || '/mnt/sda1/downloads',
            rpc_listen_port: +(pIn.value || 6800),
            max_concurrent_downloads: +(cIn.value || 5),
          };
          if (secF.input.value.trim()) pl.rpc_secret = secF.input.value.trim();
          else if (secF.clrBox?.checked) pl.clear_secret = true;
          act(pl, 'Aria2 配置已保存', svB);
        });
        setFoot(logBtn, unBtn, stopB(), svB);
      } else if (PROXIES.has(id)) {
        const inst = d.installed !== false;
        const enSw = chk(cfg.enabled ?? run, locked);
        const mS = sel(
          [
            ['tproxy', '透明代理模式 (TPROXY)'],
            ['tun', '虚拟网卡模式 (TUN)'],
            ['mixed', '本地混合监听 (Mixed)'],
          ],
          String(cfg.mode || d.mode || 'tproxy').toLowerCase(),
          { disabled: locked }
        );
        const rawW = +(d.webui_port ?? cfg.webui_port ?? 0);
        const wIn = nIn(rawW, 0, 65535);
        const defTp = DEF_TP[id] || 7895;
        const tpIn = nIn(+(d.tproxy_port ?? cfg.tproxy_port ?? defTp), 1, 65535);
        const mark = String(d.self_mark || '0xff');
        const area = h('textarea', { class: 'textarea mono', rows: '10', disabled: locked, placeholder: id === 'mihomo' ? 'YAML 规则配置…' : 'JSON 规则配置…' });
        const origCfg = String(d.config_content ?? d.config_text ?? cfg.config_content ?? '');
        area.value = origCfg;
        const webUrl = inst && rawW > 0 ? safeWeb(rawW, d.webui_path || (id === 'mihomo' ? '/ui/' : '/ui')) : '';
        const tpNote = alrt('info', `透明代理防回环保护 · 标记 ${mark}`, `透明分流将接管局域网流量至本地端口 :${tpIn.value}，核心直连出站需保持路由标记 ${mark}。`);
        const syncTp = () => {
          tpNote.style.display = mS.value === 'tproxy' ? 'block' : 'none';
        };
        mS.addEventListener('change', syncTp);
        syncTp();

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

        body.appendChild(
          stk(
            10,
            !inst ? alrt('warn', '内核程序未安装，历史配置已安全保留', '配置文件与订阅信息已完整保留，点击「一键恢复内核」即可无损恢复，不会覆盖已有配置。') : null,
            hd(
              row(
                8,
                dot(!inst ? 'warn' : run ? 'ok' : ''),
                bdg(!inst ? 'warn' : run ? 'ok' : 'muted', !inst ? '待恢复内核' : run ? '运行中' : '已停止'),
                d.config_path ? h('span', { class: 'hint mono' }, `${d.config_path}${+(d.config_bytes || 0) > 0 ? ` (${fmtBytes(d.config_bytes)})` : ''}`) : null
              ),
              row(
                6,
                recBtn,
                !inst && id === 'mihomo' ? dBtn('离线恢复', 'btn-sm', () => openMihomoUpload(ctx, reload)) : null,
                btn('前往全局代理', 'btn-sm', () => {
                  store.closeModal();
                  store.navigate('security/proxy');
                }),
                run && webUrl ? extA(webUrl, '打开控制面板', 'btn btn-sm') : null
              )
            ),
            inst ? svcRow(true) : null,
            swRow('开机自动启动此核心', '与「全局代理」页面配置保持同步', enSw),
            fg(fld('流量接管模式', mS), fld('透明转发端口', tpIn, `默认 ${defTp} · 标记 ${mark}`), fld('Web 面板端口', wIn, '填 0 关闭内置面板')),
            tpNote,
            fld(`配置文件 (${id === 'mihomo' ? 'YAML' : 'JSON'})`, area),
            lB
          )
        );
        const svP = (restart, b) => {
          const tp = +(tpIn.value || defTp);
          const wp = +(wIn.value || 0);
          if (!Number.isInteger(tp) || tp < 1 || tp > 65535) {
            clr(eB);
            eB.appendChild(alrt('warn', '转发端口无效', '须在 1–65535 之间'));
            return;
          }
          if (!Number.isInteger(wp) || wp < 0 || wp > 65535) {
            clr(eB);
            eB.appendChild(alrt('warn', '面板端口无效', '须在 0–65535 之间'));
            return;
          }
          const pl = { action: 'save', enabled: enSw.checked, mode: mS.value, tproxy_port: tp, webui_port: wp, restart };
          if (area.value !== origCfg) pl.config_content = area.value;
          act(pl, `${it.zh_name} 已保存${restart ? '并重启' : ''}`, b);
        };
        const sOnly = dBtn('仅保存配置', 'btn-sm', () => svP(false, sOnly));
        const sRun = inst ? dBtn('保存并重启', 'btn-primary', () => svP(true, sRun)) : null;
        setFoot(logBtn, unBtn, sOnly, sRun);
      } else if (isGen) {
        const port = +(d.webui_port || it.webuiPort || 0);
        const wUrl = port > 0 ? safeWeb(port, d.webui_path || it.webuiPath || '/') : '';
        const svc = String(d.init_service || it.initService || '');
        const cfgFiles = Array.isArray(d.config_files) ? d.config_files : [];
        const bins = Array.isArray(d.bin_paths) ? d.bin_paths : it.binPaths || [];
        const sec = [
          h(
            'div',
            { class: 'soft-panel spread' },
            row(8, dot(run ? 'ok' : ''), bdg(run ? 'ok' : 'muted', run ? '运行中' : '已停止'), h('span', { class: 'hint' }, d.summary || (port > 0 ? `管理端口 :${port}` : svc || it.name))),
            run && wUrl ? extA(wUrl, `打开管理面板 (:${port})`, 'btn btn-sm btn-primary') : null
          ),
        ];
        if (svc) {
          const enSw = chk(d.enabled ?? it.enabled, locked);
          enSw.addEventListener('change', () => {
            const next = enSw.checked;
            enSw.disabled = true;
            act({ action: next ? 'enable' : 'disable' }, `${it.zh_name} 已${next ? '开启' : '关闭'}开机自启`).then((ok) => {
              if (!ok) {
                enSw.checked = !next;
                enSw.disabled = locked;
              }
            });
          });
          sec.push(swRow('开机自动启动', `/etc/init.d/${svc}`, enSw), svcRow(false));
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
            area.disabled = ro;
            roNote.hidden = f.writable !== false;
            svCfgB.disabled = ro;
            if (svRstB) svRstB.disabled = ro;
          };
          area.addEventListener('input', () => {
            drafts.set(String(cfgFiles[selIdx]?.path || ''), area.value);
          });
          const fPick =
            cfgFiles.length > 1
              ? sel(
                  cfgFiles.map((f, i) => [String(i), `${f.path}${f.writable === false ? ' (只读)' : ''}`]),
                  String(selIdx),
                  {
                    onChange: (e) => {
                      selIdx = +e.target.value || 0;
                      syncFile();
                    },
                  }
                )
              : h('span', { class: 'mono hint store-brk' }, String(cfgFiles[0].path || ''));
          syncFile();
          sec.push(stk(6, hd(h('strong', { class: 't-sub' }, '配置文件'), roNote), fPick, area));
          fBs.push(svCfgB, svRstB);
        } else if (bins.length && !svc) {
          sec.push(
            h(
              'div',
              { class: 'soft-panel stack', style: { gap: '6px' } },
              h('strong', { class: 't-sub' }, '已就绪命令行工具'),
              ...bins.map((bp) => h('span', { class: 'mono t-caption store-brk' }, bp))
            )
          );
          fBs.push(
            btn('前往终端工具箱', 'btn-primary', () => {
              store.closeModal();
              store.navigate('services/tools');
            })
          );
        }
        sec.push(lB);
        body.appendChild(stk(10, ...sec));
        setFoot(...fBs);
      } else {
        const port = +(d.webui_port || it.webuiPort || 16601);
        const wUrl = safeWeb(port, d.webui_path || it.webuiPath || '/');
        body.appendChild(
          stk(
            12,
            h(
              'div',
              { class: 'soft-panel spread' },
              row(8, dot(run ? 'ok' : ''), bdg(run ? 'ok' : 'muted', run ? '运行中' : '已停止'), h('span', { class: 'hint' }, d.summary || `Web 端口 :${port}`)),
              run && wUrl ? extA(wUrl, `打开管理面板 (:${port})`, 'btn btn-sm btn-primary') : null
            ),
            svcRow(false),
            lB
          )
        );
        setFoot(logBtn, unBtn);
      }
      if (logsOn) paintLog();
    }
    load();
  }

  // -------------------------------------------------------------------------
  // macOS App Store Liquid Glass Card Item (#18)
  // -------------------------------------------------------------------------

  function cardItem(it) {
    const stDot = it.running ? 'ok' : it.installed ? 'info' : it.partial || it.hasSavedConfig ? 'warn' : '';
    const stTxt = it.running ? '运行中' : it.installed ? '已安装' : it.partial ? '待补齐' : it.hasSavedConfig ? '待恢复' : '可安装';
    const sum =
      it.installed && it.isLuciPkg
        ? '已安装扩展包，请通过对应核心服务配置'
        : it.installed && !it.hasModal && !it.hasGenericModal && !it.routeTarget && it.binPaths.length > 0
          ? `终端命令: ${it.binPaths[0]}`
          : it.summary ||
            (it.installed && it.webuiPort > 0 ? `独立面板 :${it.webuiPort}` : '') ||
            (it.installed && it.initService ? `后台服务: ${it.initService}` : '') ||
            (it.installed && it.routeTarget ? '已集成至系统面板' : '');
    const cLbl = CATS[it.category]?.[0] || '扩展插件';
    let fL;
    let fR;

    if (it.partial) {
      fL = bdg('warn', '缺少依赖组件');
      const fb = dBtn('补齐组件', 'btn-sm btn-primary', () => pkgOp(fb, 'install', it.install_pkgs.join(','), `已补齐 ${it.zh_name}`));
      fR = fb;
    } else if (!it.installed) {
      if (it.appId === 'mihomo') {
        fL = row(6, it.hasSavedConfig ? btn('查看配置', 'btn-sm', () => openModal(it)) : null, dBtn('离线恢复', 'btn-sm btn-ghost', () => openMihomoUpload(ctx, reload)));
        const ib = dBtn(it.hasSavedConfig ? '一键恢复内核' : '一键安装', 'btn-sm btn-primary', () => installMihomoApp(ib));
        fR = ib;
      } else if (it.hasSavedConfig && PROXIES.has(it.appId)) {
        fL = btn('查看配置', 'btn-sm', () => openModal(it));
        const ib = dBtn('一键恢复内核', 'btn-sm btn-primary', () => pkgOp(ib, 'install', it.install_pkgs.join(','), `已恢复 ${it.zh_name}`));
        fR = ib;
      } else {
        fL = bdg('muted', cLbl);
        const ib = dBtn('安装', 'btn-sm btn-primary', () => pkgOp(ib, 'install', it.install_pkgs.join(','), `已安装 ${it.zh_name}`));
        fR = ib;
      }
    } else if (it.hasModal) {
      const wUrl = it.running && it.webuiPort > 0 ? safeWeb(it.webuiPort, it.webuiPath) : '';
      fL = wUrl ? extA(wUrl, `面板 :${it.webuiPort}`, 'btn btn-sm') : h('span', { class: 'hint' }, cLbl);
      fR = btn('配置', 'btn-sm btn-primary', () => openModal(it));
    } else if (it.hasGenericModal) {
      const wUrl = it.running && it.webuiPort > 0 ? safeWeb(it.webuiPort, it.webuiPath) : '';
      fL = wUrl
        ? extA(wUrl, `打开 :${it.webuiPort}`, 'btn btn-sm')
        : it.apkRemovable
          ? dBtn('卸载', 'btn-sm btn-ghost store-rm-btn', () => confirmRemove(it))
          : h('span', { class: 'hint' }, cLbl);
      fR = btn('管理', 'btn-sm btn-primary', () => openModal(it));
    } else if (it.routeTarget) {
      fL = it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost store-rm-btn', () => confirmRemove(it)) : bdg('info', '系统集成');
      fR = btn(it.isCliTool ? '打开终端' : '打开', 'btn-sm btn-primary', () => store.navigate(it.routeTarget));
    } else if (it.binPaths.length > 0) {
      fL = it.apkRemovable ? dBtn('卸载', 'btn-sm btn-ghost store-rm-btn', () => confirmRemove(it)) : bdg('muted', cLbl);
      fR = btn('打开终端', 'btn-sm btn-primary', () => store.navigate('services/tools'));
    } else {
      fL = bdg('muted', cLbl);
      fR = isCore(it) ? bdg('info', '核心组件') : dBtn('卸载', 'btn-sm btn-ghost store-rm-btn', () => confirmRemove(it));
    }

    const stCls = `store-status${stDot ? ` is-${stDot}` : ''}`;
    const cleanVer = it.version ? String(it.version).replace(/^v/i, '') : '';
    const pkgMeta = [it.name, cleanVer ? `v${cleanVer}` : cLbl].filter(Boolean).join(' · ');
    return h(
      'article',
      { class: 'store-card' },
      h(
        'div',
        { class: 'store-body' },
        h(
          'div',
          { class: 'store-head' },
          h(
            'div',
            { class: 'store-id' },
            appIcon(it),
            h(
              'div',
              { class: 'store-id-text' },
              h('div', { class: 'store-title', title: it.zh_name }, it.zh_name),
              h('div', { class: 'store-pkg mono', title: pkgMeta }, pkgMeta)
            )
          ),
          h('span', { class: stCls }, dot(stDot), stTxt)
        ),
        h('div', { class: 'store-desc', title: it.zh_desc }, it.zh_desc),
        sum ? h('div', { class: `store-meta mono${it.running ? ' is-ok' : ''}`, title: sum }, sum) : null
      ),
      h('div', { class: 'store-foot' }, h('div', { class: 'store-foot-l' }, fL), h('div', { class: 'store-foot-r' }, fR))
    );
  }

  // -------------------------------------------------------------------------
  // Full APK Repository Query & Graceful Fallback (#18 ②)
  // -------------------------------------------------------------------------

  const normalizeRepoRows = (rawList) =>
    (Array.isArray(rawList) ? rawList : [])
      .map((x) =>
        typeof x === 'string'
          ? { name: x, version: '--', zh_name: x, zh_desc: '', category: 'net_tools', installed: instSet.has(x) }
          : {
              name: String(x.name || ''),
              version: String(x.version || '--'),
              description: String(x.description || ''),
              zh_name: String(x.zh_name || x.name || ''),
              zh_desc: String(x.zh_desc || x.description || ''),
              category: normCat(x.category || 'net_tools'),
              install_pkgs: Array.isArray(x.install_pkgs) && x.install_pkgs.length ? x.install_pkgs : null,
              installed: Boolean(x.installed || instSet.has(String(x.name || ''))),
            }
      )
      .filter((x) => x.name);

  function buildFallbackRepoList(q) {
    const merged = new Map();
    for (const it of items) {
      merged.set(it.name, {
        name: it.name,
        version: it.version || '软件源',
        zh_name: it.zh_name,
        zh_desc: it.zh_desc,
        category: it.category,
        install_pkgs: it.install_pkgs,
        installed: it.installed,
      });
    }
    for (const p of pkgs) {
      const pn = String(p.name || '');
      if (pn && !merged.has(pn)) {
        merged.set(pn, {
          name: pn,
          version: String(p.version || '--'),
          zh_name: String(p.zh_name || pn),
          zh_desc: String(p.zh_desc || p.description || '已安装 OpenWrt 软件包'),
          category: normCat(p.category || 'system_core'),
          install_pkgs: [pn],
          installed: true,
        });
      }
    }
    const kw = String(q || '').trim().toLowerCase();
    const all = [...merged.values()];
    if (!kw) return all;
    return all.filter((r) => `${r.name} ${r.zh_name} ${r.zh_desc} ${r.version}`.toLowerCase().includes(kw));
  }

  async function queryRepoCatalog(rawQuery) {
    const q = String(rawQuery || '').trim();
    if (q && (q.startsWith('-') || q.length > 96)) {
      store.toast('请输入有效搜索关键词（1–96 字符，勿以 - 开头）', 'warn');
      return;
    }
    repoLoading = true;
    paintMain();
    busyOps += 1;
    try {
      let rows = [];
      if (!q) {
        // Try list_available first, gracefully degrade to broad search + local union without error toast
        try {
          const rList = await api.post('/api/system/packages', { action: 'list_available' }, T60);
          rows = normalizeRepoRows(rList?.results || rList?.packages);
        } catch (_) {
          rows = [];
        }
        if (!rows.length) {
          try {
            const rBroad = await api.post('/api/system/packages', { action: 'search', query: 'a', keyword: 'a', package: 'a' }, T60);
            rows = normalizeRepoRows(rBroad?.results || rBroad?.packages);
          } catch (_) {
            rows = [];
          }
        }
        const byName = new Map(buildFallbackRepoList('').map((x) => [x.name, x]));
        for (const r of rows) byName.set(r.name, r);
        repoCache = [...byName.values()];
      } else {
        try {
          const r = await api.post('/api/system/packages', { action: 'search', query: q, keyword: q, package: q }, T60);
          rows = normalizeRepoRows(r?.results || r?.packages);
        } catch (_) {
          rows = [];
        }
        const localHits = buildFallbackRepoList(q);
        const byName = new Map(rows.map((x) => [x.name, x]));
        for (const lh of localHits) {
          if (!byName.has(lh.name)) byName.set(lh.name, lh);
        }
        repoCache = [...byName.values()];
      }
      repoQueryLoaded = q;
    } finally {
      busyOps = Math.max(0, busyOps - 1);
      repoLoading = false;
      paintMain();
    }
  }

  const nameCell = (r, showCore) =>
    row(
      10,
      h(
        'div',
        { class: 'store-icon is-svg', style: { width: '32px', height: '32px' }, 'aria-hidden': 'true' },
        renderAppIconSvg(`${r.name} ${r.zh_name || ''}`, CATS[normCat(r.category)]?.[2] || 6, 32)
      ),
      stk(
        2,
        row(
          6,
          h('strong', null, r.zh_name && r.zh_name !== r.name ? r.zh_name : r.name),
          r.category && isKnownCat(r.category) ? bdg(normCat(r.category) === 'system_core' ? 'muted' : 'info', CATS[normCat(r.category)][0]) : null,
          showCore && isCore(r) ? bdg('ok', '系统核心') : null
        ),
        h('span', { class: 'mono hint' }, r.name)
      )
    );

  function renderCatBar() {
    clr(catHost);
    if (viewTab === 'installed') {
      catHost.appendChild(
        hd(
          buildPillBar(
            [
              ['all', `全部软件包 (${pkgs.length || instItemsN})`],
              ['removable', `可卸载扩展 (${Math.max(0, pkgs.length - coreN)})`],
              ['core', `系统基础 (${coreN})`],
            ],
            scope,
            (id) => {
              scope = id;
              stateRef.pkgScope = id;
              paintMain();
            }
          ),
          h('span', { class: 'hint' }, '系统核心组件已启用防误删锁定保护')
        )
      );
      return;
    }
    const cnt = (k) => (k === 'all' ? items.length : items.filter((c) => c.category === k).length);
    const catKeys = ['proxy_sec', 'mesh_remote', 'ddns_nat', 'dns_ad', 'storage_dl', 'net_tools'];
    if (cnt('drivers_fs') > 0) catKeys.push('drivers_fs');
    if (cnt('user_ext') > 0) catKeys.push('user_ext');
    if (cat !== 'all' && !catKeys.includes(cat)) {
      cat = 'all';
      stateRef.pkgCat = 'all';
    }
    catHost.appendChild(
      buildPillBar(
        [['all', `全部分类 (${cnt('all')})`], ...catKeys.map((k) => [k, `${CATS[k][0]} (${cnt(k)})`])],
        cat,
        (id) => {
          cat = id;
          stateRef.pkgCat = id;
          paintMain();
        }
      )
    );
  }

  function paintMain() {
    clr(mainHost);
    const q = sKw.trim();
    const ql = q.toLowerCase();

    if (viewTab === 'featured') {
      const list = items.filter(
        (it) => (cat === 'all' || it.category === cat) && (!ql || `${it.name} ${it.zh_name} ${it.zh_desc} ${it.summary}`.toLowerCase().includes(ql))
      );
      if (list.length) {
        mainHost.appendChild(h('div', { class: 'store-grid store-grid-3x3' }, ...list.map(cardItem)));
      } else {
        const directBtn =
          q && PKG_RE.test(q) && !instSet.has(q)
            ? (() => {
                const db = dBtn(`搜索并安装「${q}」`, 'btn-sm btn-primary', () => {
                  viewTab = 'repo';
                  stateRef.storeViewTab = 'repo';
                  topTabs.setActive('repo');
                  renderCatBar();
                  queryRepoCatalog(q);
                });
                return db;
              })()
            : btn('切至全量仓库检索', 'btn-sm btn-primary', () => {
                viewTab = 'repo';
                stateRef.storeViewTab = 'repo';
                topTabs.setActive('repo');
                renderCatBar();
                queryRepoCatalog(q);
              });
        mainHost.appendChild(
          h(
            'div',
            { class: 'soft-panel spread' },
            h('span', { class: 'hint' }, q ? `精选目录未命中「${q}」，可在 OpenWrt aarch64 全量仓库中实时检索安装。` : '当前分类下暂无插件。'),
            directBtn
          )
        );
      }
      return;
    }

    if (viewTab === 'repo') {
      if (repoLoading && !repoCache) {
        mainHost.appendChild(h('div', { class: 'empty-box' }, '正在检索 OpenWrt aarch64 软件源仓库…'));
        return;
      }
      const baseList = repoCache || buildFallbackRepoList(q);
      const filtered = baseList.filter(
        (r) => (cat === 'all' || normCat(r.category) === cat) && (!ql || `${r.name} ${r.zh_name} ${r.zh_desc} ${r.description || ''}`.toLowerCase().includes(ql))
      );
      const parts = [];
      parts.push(
        h(
          'div',
          { class: 'soft-panel spread' },
          row(
            8,
            bdg('info', repoLoading ? '检索中…' : `匹配 ${filtered.length} 款软件包`),
            h('span', { class: 'hint' }, repoQueryLoaded ? `检索词：「${repoQueryLoaded}」` : '支持输入任意 OpenWrt 包名或中文功能词并回车深度搜索软件源')
          ),
          row(
            8,
            q && PKG_RE.test(q) && !instSet.has(q)
              ? (() => {
                  const db = dBtn(`按包名直装 ${q}`, 'btn-sm btn-primary', () => pkgOp(db, 'install', q, `已安装 ${q}`));
                  return db;
                })()
              : null
          )
        )
      );
      parts.push(
        tbl(
          [
            { key: 'name', label: '软件包 / 标识', render: (x) => nameCell(x, false) },
            { key: 'version', label: '版本', mono: true },
            {
              key: 'zh_desc',
              label: '功能说明',
              render: (x) => x.zh_desc || x.description || 'OpenWrt aarch64_cortex-a53 软件包',
            },
            {
              key: 'act',
              label: '操作',
              align: 'right',
              render: (x) => {
                if (x.installed || instSet.has(x.name)) {
                  const hitItem = items.find((it) => it.name === x.name || it.appId === x.name);
                  if (hitItem && (hitItem.hasModal || hitItem.hasGenericModal)) {
                    return btn('配置', 'btn-sm', () => openModal(hitItem));
                  }
                  return bdg('ok', '已安装');
                }
                const ib = dBtn('安装', 'btn-sm btn-primary', () =>
                  pkgOp(ib, 'install', x.install_pkgs?.length ? x.install_pkgs.join(',') : x.name, `已安装 ${x.zh_name || x.name}`)
                );
                return ib;
              },
            },
          ],
          filtered,
          q ? `全量仓库未检索到「${q}」，请核对包名或先更新软件源索引` : '输入包名或关键词检索全量仓库'
        )
      );
      mainHost.appendChild(stk(10, ...parts));
      return;
    }

    // viewTab === 'installed': Installed plugin cards + full installed APK package table (0 <details>)
    const instCards = items
      .filter((it) => (it.installed || it.partial || it.hasSavedConfig) && (!ql || `${it.name} ${it.zh_name} ${it.zh_desc} ${it.summary}`.toLowerCase().includes(ql)))
      .sort((a, b) => +b.running - +a.running);
    const activeKw = (ql || fKw.trim().toLowerCase());
    const pkgRows = pkgs.filter((p) => {
      const c = isCore(p);
      if ((scope === 'core' && !c) || (scope === 'removable' && c)) return false;
      return !activeKw || `${p.name || ''} ${p.zh_name || ''} ${p.zh_desc || ''} ${p.version || ''} ${p.description || ''}`.toLowerCase().includes(activeKw);
    });

    const sections = [];
    if (instCards.length) {
      sections.push(h('div', { class: 'store-grid store-grid-3x3' }, ...instCards.map(cardItem)));
    }
    if (pkgs.length) {
      sections.push(
        stk(
          8,
          hd(h('strong', { class: 't-sub' }, '已安装 APK 底层软件包清单'), bdg('info', `${pkgRows.length} / ${pkgs.length} 个`)),
          tbl(
            [
              { key: 'name', label: '软件包名称', render: (r) => nameCell(r, true) },
              { key: 'version', label: '版本', mono: true },
              {
                key: 'description',
                label: '占用体积与说明',
                render: (r) => {
                  const sz = +(r.size_bytes ?? r.installed_size ?? r.size ?? 0);
                  return [sz > 0 ? fmtBytes(sz) : '', r.zh_desc || r.description || ''].filter(Boolean).join(' · ') || '--';
                },
              },
              {
                key: 'act',
                label: '操作',
                align: 'right',
                render: (r) => (isCore(r) ? bdg('muted', '核心锁定') : dBtn('卸载', 'btn-sm btn-danger', () => confirmRemove(r))),
              },
            ],
            pkgRows,
            activeKw ? `未找到匹配「${sKw || fKw}」的已装软件包` : '暂无已安装软件包'
          )
        )
      );
    } else if (!instCards.length) {
      sections.push(h('div', { class: 'empty-box' }, '当前暂无已安装的扩展插件'));
    }
    mainHost.appendChild(stk(14, ...sections));
  }

  let sTm = null;
  // Exact mobile-safe placeholder mandated by #18 & #1544
  const qIn = h('input', {
    class: 'input',
    type: 'search',
    placeholder: '搜索全部 OpenWrt aarch64 插件包…',
    onInput: (e) => {
      sKw = e.target.value;
      fKw = sKw;
      stateRef.storeKeyword = sKw;
      stateRef.pkgKeyword = sKw;
      clearTimeout(sTm);
      sTm = setTimeout(() => {
        if (viewTab === 'repo' && sKw.trim().length >= 2) queryRepoCatalog(sKw);
        else paintMain();
      }, 180);
    },
    onKeydown: (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        sBtn.click();
      }
    },
  });
  qIn.value = sKw;

  const sBtn = dBtn('搜索软件源', 'btn-primary', async () => {
    const q = qIn.value.trim();
    if (viewTab !== 'repo') {
      viewTab = 'repo';
      stateRef.storeViewTab = 'repo';
      topTabs.setActive('repo');
      renderCatBar();
    }
    await queryRepoCatalog(q);
  });

  const updBtn = dBtn('更新源索引', 'btn-sm', () => pkgOp(updBtn, 'update', '', '软件源索引已更新'));

  const installedBadgeCount = pkgs.length > 0 ? `${instItemsN} 款应用 · ${pkgs.length} 包` : `${instItemsN}`;
  const topTabs = buildSegTabs(
    [
      ['featured', `精选插件 (${items.length})`],
      ['repo', '全量仓库'],
      ['installed', `已安装 (${installedBadgeCount})`],
    ],
    viewTab,
    (nextTab) => {
      viewTab = nextTab;
      stateRef.storeViewTab = nextTab;
      renderCatBar();
      if (nextTab === 'repo' && !repoCache && !repoLoading) {
        queryRepoCatalog(sKw);
      } else {
        paintMain();
      }
    }
  );

  // -------------------------------------------------------------------------
  // Drag-and-Drop Local .apk Manual Install & Custom Feeds Card (#18 ③)
  // -------------------------------------------------------------------------

  const apkStatusHost = h('div', null);
  const apkFileIn = h('input', { type: 'file', accept: '.apk', style: { display: 'none' } });

  async function handleApkFile(file) {
    if (locked || !file) return;
    clr(apkStatusHost);
    const name = String(file.name || '').trim();
    if (!name.toLowerCase().endsWith('.apk')) {
      apkStatusHost.appendChild(alrt('warn', '文件格式不支持', '请选择 .apk 格式的 OpenWrt aarch64_cortex-a53 软件包文件。'));
      return;
    }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > APK_UPLOAD_MAX) {
      apkStatusHost.appendChild(alrt('warn', '软件包大小异常', sz <= 0 ? '所选 .apk 文件为空。' : `文件体积 ${fmtBytes(sz)} 超过 64 MiB 安全上限。`));
      return;
    }

    apkStatusHost.appendChild(
      h(
        'div',
        { class: 'soft-panel spread' },
        row(8, dot('info'), h('strong', { class: 'mono store-brk' }, name)),
        h('span', { class: 'hint mono' }, `正在上传并校验安装 (${fmtBytes(sz)})…`)
      )
    );
    busyOps += 1;
    try {
      const res = await uploadApkFile(ctx, file);
      clr(apkStatusHost);
      const out = res?.output || res?.message || `已成功安装本地软件包 ${name}`;
      showCmd(`本地安装完成 · ${name}`, out, 'ok');
      store.toast(`已安装 ${name}`, 'ok');
      await reload();
    } catch (e) {
      clr(apkStatusHost);
      apkStatusHost.appendChild(alrt('danger', `安装 ${name} 失败`, errS(e)));
      store.toast(`安装失败：${errS(e)}`, 'danger');
    } finally {
      busyOps = Math.max(0, busyOps - 1);
    }
  }

  apkFileIn.addEventListener('change', () => {
    const f = apkFileIn.files?.[0];
    apkFileIn.value = '';
    if (f) handleApkFile(f);
  });

  const pickApkBtn = dBtn('选择 .apk 文件', 'btn-primary', () => {
    if (!locked) apkFileIn.click();
  });
  const repoMgrBtn = dBtn('自定义软件源', '', openRepoModal);

  const dropzone = h(
    'div',
    { class: 'apk-dropzone soft-panel spread' },
    stk(
      2,
      h('strong', { class: 't-sub' }, locked ? '回放只读模式已锁定本地安装' : '拖拽本地 .apk 软件包至此，或点击上传直接安装'),
      h('span', { class: 'hint' }, '支持第三方 OpenWrt 25.12 aarch64_cortex-a53 兼容插件包及自动依赖解析')
    ),
    row(8, repoMgrBtn, pickApkBtn)
  );

  if (!locked) {
    const setHl = (on) => {
      dropzone.style.borderColor = on ? 'var(--accent)' : '';
      dropzone.style.background = on ? 'var(--accent-soft)' : '';
    };
    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      setHl(true);
    });
    dropzone.addEventListener('dragleave', () => setHl(false));
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      setHl(false);
      const f = e.dataTransfer?.files?.[0];
      if (f) handleApkFile(f);
    });
  }

  const repoDisplayList = repos.length
    ? repos.slice(0, 4).map((url, idx) =>
        h(
          'div',
          { class: 'metric-cell' },
          hd(h('span', { class: 't-caption t-muted' }, idx === 0 ? '主软件源仓库' : `扩展软件源 #${idx + 1}`), dot('ok')),
          h('span', { class: 't-micro mono t-muted store-brk' }, url)
        )
      )
    : [
        h(
          'div',
          { class: 'metric-cell' },
          hd(h('span', { class: 't-caption t-muted' }, '官方主软件源 (OpenWrt 25.12 aarch64)'), dot('ok')),
          h('span', { class: 't-micro mono t-muted store-brk' }, 'aarch64_cortex-a53 标准 APK 签名仓库已就绪')
        ),
        h(
          'div',
          { class: 'metric-cell' },
          hd(h('span', { class: 't-caption t-muted' }, '第三方扩展源与离线包支持'), dot('info')),
          h('span', { class: 't-micro t-muted store-brk' }, '支持通过「自定义软件源」添加社区源或直接拖拽 .apk 离线包安装')
        ),
      ];

  const restoreBanner =
    pkgRestore && pkgRestore.has_warnings && !pkgRestore.dismissed
      ? alrt(
          'warn',
          '固件升级后部分自装插件待恢复',
          hd(
            h('span', null, pkgRestore.reason || '检测到跨版本升级后存在尚未自动还原的扩展包，点击右侧按钮可在后台重新拉取恢复。'),
            row(
              6,
              dBtn('立即重试恢复', 'btn-sm btn-primary', (e) => pkgOp(e.currentTarget, 'retry_restore', '', '已触发后台插件自动恢复')),
              dBtn('忽略提示', 'btn-sm btn-ghost', async () => {
                await api.post('/api/system/packages', { action: 'dismiss_restore' }, T60);
                await reload();
              })
            )
          )
        )
      : null;

  renderCatBar();
  paintMain();

  const root = stk(
    16,
    renderCard(
      hd(
        row(
          8,
          h('h3', null, '软件商店'),
          bdg(runN > 0 ? 'ok' : 'info', cfgErr ? `已装 ${instItemsN} 款` : `已装 ${instItemsN} 款 · 运行中 ${runN} 款`)
        ),
        updBtn
      ),
      stk(
        12,
        locked ? alrt('info', '只读回放模式', '当前处于回放查看模式，已锁定安装、配置与卸载操作。') : null,
        restoreBanner,
        cfgErr ? alrt('warn', '部分插件运行状态读取异常', stk(8, h('span', null, cfgErr), btn('重新检测', 'btn-sm', reload))) : null,
        hd(topTabs.el, h('div', { class: 'store-search-row', style: { flex: '1 1 240px', maxWidth: '420px' } }, qIn, sBtn)),
        cmdHost,
        catHost,
        mainHost
      )
    ),
    renderCard(
      hd(
        row(8, h('h3', null, '本地手动安装与自定义软件源'), bdg('muted', data.compatible || 'aarch64_cortex-a53')),
        h('span', { class: 'hint mono' }, `已配置 ${repos.length || 1} 组软件源`)
      ),
      stk(12, apkFileIn, apkStatusHost, dropzone, h('div', { class: 'grid-2' }, ...repoDisplayList))
    )
  );

  root._sseBusy = () => busyOps > 0 || repoLoading || Boolean(cmdHost.firstChild || cmdHost.children?.length) || Boolean(apkStatusHost.firstChild || apkStatusHost.children?.length);
  return root;
}
