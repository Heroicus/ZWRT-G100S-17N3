// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 IPTV Dedicated Network & Multicast Console — Full Flat Dual-Panel Layout

import {
  h, isUserBusyIn, renderAlert, renderBadge, renderButton, renderCard, renderField, renderSelect, renderSwitchRow,
} from '../../lib/ui-kit.js';
import {
  IPV4_RE, WAN_WRITE_TIMEOUT_MS, clearEl, mkHead, mkIn, mkSecret, normMac, parseList, renderErrorBox, validUnicastMac,
} from './common.js';

const PRESETS = [
  { label: '中国电信', desc: '业务 VLAN 45 / 组播 51 · 二层专口桥接', preset: 'ipoe_bridge', vlan_id: 45, mcast_vlan: 51, igmp: true, msd: false, omc: false },
  { label: '中国联通', desc: '业务 VLAN 3964 / 组播 4000 · 路由单线复用', preset: 'ipoe_route', vlan_id: 3964, mcast_vlan: 4000, igmp: true, msd: true, omc: true },
  { label: '中国移动', desc: '业务 VLAN 43 / 组播 4090 · 路由单线复用', preset: 'ipoe_route', vlan_id: 43, mcast_vlan: 4090, igmp: true, msd: true, omc: true },
];

const MODES = [
  ['ipoe_bridge', '二层网口桥接（专口直连电视机顶盒）'],
  ['ipoe_route', '路由专网融合（单线复用 / 全屋终端观看）'],
  ['ipoe_wan_only', '仅上联专网取流（配合内网组播转单播）'],
];

const AUTH_TYPES = [
  ['none', '免认证自动获取 (DHCP)'],
  ['ascii', 'Option 60 文本标识认证 (Vendor ID)'],
  ['hex', 'Option 60 十六进制认证 (Hex)'],
  ['auth', '运营商账号密码认证（动态 Option 60）'],
  ['pppoe', 'PPPoE 专网独立拨号'],
  ['static_unauth', '静态 IPv4 免认证'],
];

const AUTH_ALGOS = [
  ['plain', '明文拼接模板'],
  ['md5_pass', '密码 MD5 摘要'],
  ['md5_user_pass', '账号+密码 MD5 摘要'],
  ['tlv_plain', '电信 TLV 明文封装'],
  ['tlv_md5', '电信 TLV + MD5 封装'],
];

const PPPOE_MCAST_MODES = [
  ['pppoe', '通过 PPPoE 隧道承载'],
  ['vlan', '通过独立组播 VLAN 承载'],
];

const DSA_RESERVED = new Set([59, 60, 61, 62]);
const DEF_PORTS = ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'];
const DEF_VENDOR = 'CTCIPTV';
const DEF_TPL = '{vendor}|{user}|{pass}';

const prioStr = (v) => (v === null || v === undefined ? '' : String(v).trim());
const parseSendopts = (raw) => String(raw || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
const normalizeHex = (raw) => String(raw || '')
  .trim()
  .replace(/^(?:0x3c|3c|60)\s*:/i, '')
  .replace(/^0x/i, '')
  .replace(/[\s:.\-_]+/g, '');

function genLaaMac() {
  const b = new Uint8Array(6);
  if (globalThis.crypto?.getRandomValues) globalThis.crypto.getRandomValues(b);
  else for (let i = 0; i < 6; i += 1) b[i] = Math.floor(Math.random() * 256);
  b[0] = (b[0] | 0x02) & 0xfe;
  return [...b].map((x) => x.toString(16).padStart(2, '0').toUpperCase()).join(':');
}

export async function renderIptvTab(ctx) {
  const wrap = h('div', { class: 'stack iptv-desk' });
  const dis = ctx.api.isReplayMode();
  let localDirty = false;
  let busyOps = 0, revision = 0, renderId = 0;
  wrap._sseBusy = () => localDirty || busyOps > 0;

  let unsubSse = null;
  if (typeof ctx?.sse?.onTopic === 'function') {
    wrap._handlesSse = true;
    unsubSse = ctx.sse.onTopic('iptv.delta', (payload) => {
      if (wrap.isConnected === false) { wrap._cleanup?.(); return; }
      if (isUserBusyIn(wrap, ctx)) return;
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/wan/iptv', payload, 5000);
      }
      paint();
    });
  }
  wrap._cleanup = () => {
    if (typeof unsubSse === 'function') {
      try { unsubSse(); } catch (_) {}
      unsubSse = null;
    }
  };

  async function paint() {
    const requested = ++renderId, snapshot = revision;
    const [iptvRes, modeRes] = await Promise.allSettled([ctx.api.get('/api/wan/iptv'), ctx.api.get('/api/wan/mode')]);
    // A late refresh must not replace edits made while the requests ran.
    if (requested !== renderId || snapshot !== revision) return;
    if (iptvRes.status === 'rejected') {
      localDirty = false;
      clearEl(wrap);
      wrap.appendChild(renderErrorBox('无法读取 IPTV 专网配置', iptvRes.reason, paint));
      return;
    }
    const iptv = iptvRes.value || {};
    const wm = modeRes.status === 'fulfilled' ? modeRes.value : null;
    localDirty = false;
    clearEl(wrap);

    const draftBadge = h('span', { class: 'hint', role: 'status' }, dis ? '只读回放已锁定' : '修改后需保存');
    const changed = () => {
      if (dis) return;
      localDirty = true;
      revision++;
      draftBadge.textContent = '有未保存更改';
      draftBadge.className = 'badge badge-warn';
    };
    const rawP = String(iptv.preset || iptv.mode || 'ipoe_bridge');
    const initMode = MODES.some(([k]) => k === rawP) ? rawP : 'ipoe_route';
    const initBridgeIpoe = Boolean(iptv.bridge_router_ipoe);
    const rawAuth = String(iptv.auth_type || '').trim();
    const initAuthType = AUTH_TYPES.some(([k]) => k === rawAuth)
      ? rawAuth
      : ((Boolean(iptv.pppoe_enabled) || rawP === 'pppoe_auth') ? 'pppoe' : 'none');
    const rawAlgo = String(iptv.auth_algo || '').trim();
    const initAlgo = AUTH_ALGOS.some(([k]) => k === rawAlgo) ? rawAlgo : 'plain';
    const initPppoeMcast = iptv.pppoe_mcast_mode === 'vlan' ? 'vlan' : 'pppoe';
    const initSendopts = Array.isArray(iptv.sendopts) ? iptv.sendopts.join('\n') : String(iptv.sendopts || '');
    const initVlanPrio = prioStr(iptv.vlan_prio);
    const initMcastPrio = prioStr(iptv.mcast_prio);
    const routerDialActive = Boolean(iptv.enabled) && (initMode !== 'ipoe_bridge' || initBridgeIpoe);

    const rawAvail = (Array.isArray(iptv.available_lan_ports) && iptv.available_lan_ports.length)
      ? iptv.available_lan_ports
      : (Array.isArray(iptv.available_ports) && iptv.available_ports.length ? iptv.available_ports : null);
    const avail = (rawAvail || (Array.isArray(wm?.available_ports) && wm.available_ports.length ? wm.available_ports : DEF_PORTS))
      .map((p) => String(p).toLowerCase());
    const brPort = wm?.mode === 'bridge' ? String(wm.bridge_port || '').toLowerCase() : '';
    const selPorts = new Set(parseList(iptv.lan_ports ?? iptv.bound_ports).map((p) => p.toLowerCase()).filter((p) => avail.includes(p)));

    const enChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(iptv.enabled), disabled: dis });
    const modeSel = renderSelect(MODES, initMode, { disabled: dis });
    const vidIn = mkIn(iptv.vlan_id || 45, '1–4094，如 45', dis, { type: 'number', min: 1, max: 4094 });
    const mvidIn = mkIn(Number(iptv.mcast_vlan || 0) > 0 ? iptv.mcast_vlan : '', '留空与业务 VLAN 共用', dis, { type: 'number', min: 0, max: 4094 });
    const igmpChk = h('input', { type: 'checkbox', checked: Boolean(iptv.igmp_snooping ?? iptv.bridge_igmp_snooping), disabled: dis });
    const msdChk = h('input', { type: 'checkbox', checked: Boolean(iptv.msd_enabled), disabled: dis });
    const omcChk = h('input', { type: 'checkbox', checked: Boolean(iptv.omcproxy_enabled), disabled: dis });

    const bridgeIpoeChk = h('input', { type: 'checkbox', checked: initBridgeIpoe, disabled: dis });
    const bridgeIpoeRow = renderSwitchRow(
      '桥接同时建立本机专网拨号',
      '开启后除直连机顶盒外，路由器同步获取专网地址供组播转单播服务取流',
      bridgeIpoeChk
    );

    const authSel = renderSelect(AUTH_TYPES, initAuthType, { disabled: dis });
    const vendorIdIn = mkIn(iptv.vendorid || '', '如 CTCIPTV 或机顶盒标识文本', dis);
    const opt60HexIn = mkIn(iptv.opt60_hex || '', '如 0x3c:435443... 或偶数位十六进制', dis);

    const authUserIn = mkIn(iptv.auth_user || '', 'IPTV 专网认证账号', dis);
    const authPass = mkSecret(Boolean(iptv.has_auth_pass), 'IPTV 专网认证密码', dis);
    const authAlgoSel = renderSelect(AUTH_ALGOS, initAlgo, { disabled: dis });
    const authVendorIn = mkIn(iptv.auth_vendor || DEF_VENDOR, DEF_VENDOR, dis);
    const authTplIn = mkIn(iptv.auth_template || DEF_TPL, DEF_TPL, dis);

    const pppoeUserIn = mkIn(iptv.pppoe_username || iptv.pppoe_user || '', 'IPTV PPPoE 账号', dis);
    const pppoePass = mkSecret(Boolean(iptv.has_pppoe_password), 'IPTV 专网密码', dis);
    const pppoeSvcIn = mkIn(iptv.pppoe_service || '', '留空自动匹配', dis);
    const pppoeMtuIn = mkIn(iptv.pppoe_mtu ?? '', '留空默认（576–1500）', dis, { type: 'number', min: 576, max: 1500 });
    const pppoeMcastSel = renderSelect(PPPOE_MCAST_MODES, initPppoeMcast, { disabled: dis });

    const staticIpIn = mkIn(iptv.static_ipaddr || '', '如 10.20.30.40', dis);
    const staticMaskIn = mkIn(iptv.static_netmask || '', '如 255.255.255.0', dis);
    const staticGwIn = mkIn(iptv.static_gateway || '', '可选，如 10.20.30.1', dis);

    const laaIn = mkIn(iptv.laa_mac || iptv.macaddr || '', iptv.suggested_laa_mac ? `默认 ${iptv.suggested_laa_mac}` : '留空自动生成独立 MAC', dis);

    const boxNone = h('div', { class: 'hint' }, '自动通过 DHCP 获取运营商专网地址，无需附加 Option 60 认证字段。');
    const boxAscii = h('div', { class: 'form-grid' },
      renderField('终端厂商标识 (Option 60)', vendorIdIn, '按运营商机顶盒要求填写明文标识'));
    const boxHex = h('div', { class: 'form-grid' },
      renderField('Option 60 十六进制报文', opt60HexIn, '支持 0x3c:/3c:/60:/0x 前缀与冒号或空格分隔'));
    const boxAuth = h('div', { class: 'stack', style: { gap: '12px' } },
      h('div', { class: 'form-grid', style: { alignItems: 'start' } },
        renderField('专网认证账号', authUserIn),
        renderField('专网认证密码', authPass.node)),
      h('div', { class: 'form-grid' },
        renderField('认证摘要算法', authAlgoSel),
        renderField('厂商标识前缀', authVendorIn, `默认 ${DEF_VENDOR}`),
        renderField('Option 60 拼接模板', authTplIn, `默认 ${DEF_TPL}`)));
    const boxPppoe = h('div', { class: 'stack', style: { gap: '12px' } },
      h('div', { class: 'form-grid', style: { alignItems: 'start' } },
        renderField('IPTV PPPoE 账号', pppoeUserIn),
        renderField('IPTV PPPoE 密码', pppoePass.node)),
      h('div', { class: 'form-grid' },
        renderField('服务名称（可选）', pppoeSvcIn),
        renderField('链路 MTU（可选）', pppoeMtuIn, '576–1500'),
        renderField('直播组播承载通道', pppoeMcastSel)));
    const boxStatic = h('div', { class: 'form-grid' },
      renderField('专网 IPv4 地址', staticIpIn),
      renderField('子网掩码', staticMaskIn),
      renderField('专网网关（可选）', staticGwIn));

    const dialProtoLabel = initAuthType === 'pppoe' || String(iptv.ipoe_proto || '').toLowerCase() === 'pppoe' ? 'PPPoE' : 'IPoE';
    const mkDialBadge = () => {
      if (!routerDialActive) return null;
      const b = iptv.ipoe_up
        ? renderBadge('ok', `${dialProtoLabel} 已连通${iptv.ipoe_ip ? ` · ${iptv.ipoe_ip}` : ''}`)
        : renderBadge('warn', '专网连接建立中');
      if (iptv.ipoe_gw || iptv.ipoe_dev) {
        b.title = [iptv.ipoe_gw && `网关 ${iptv.ipoe_gw}`, iptv.ipoe_dev && `接口 ${iptv.ipoe_dev}`].filter(Boolean).join(' · ');
      }
      return b;
    };

    const dialSection = h('div', { class: 'stack soft-panel' },
      h('div', { class: 'spread' },
        h('strong', { class: 'sub-head' }, '专网认证与机顶盒 MAC'),
        mkDialBadge()),
      renderField('专网认证方式', authSel),
      boxNone, boxAscii, boxHex, boxAuth, boxPppoe, boxStatic,
      renderField('克隆机顶盒 MAC / 专网独立 MAC', h('div', { class: 'input-action-row' }, laaIn,
        renderButton('随机生成', 'btn-sm', () => { laaIn.value = genLaaMac(); changed(); }, { disabled: dis })), '部分地区专网绑定机顶盒背面 MAC，留空则自动派生独立地址防主线冲突'));

    const hostnameIn = mkIn(iptv.hostname || '', '留空不发送主机名', dis);
    const clientidIn = mkIn(iptv.clientid || '', '如 01aabbccddeeff', dis);
    const clientidCloneChk = h('input', { type: 'checkbox', checked: Boolean(iptv.clientid_clone_mac), disabled: dis });
    const reqoptsIn = mkIn(iptv.reqopts || '', '如 1 3 6 15 28 33 121', dis);
    const strictReqoptsChk = h('input', { type: 'checkbox', checked: Boolean(iptv.strict_reqopts), disabled: dis });
    const sendoptsIn = h('textarea', {
      class: 'textarea mono', rows: 2, disabled: dis,
      placeholder: '每行或逗号分隔，如 0x37:0103060f',
    });
    sendoptsIn.value = initSendopts;
    const syncOpt121Chk = h('input', { type: 'checkbox', checked: Boolean(iptv.sync_opt121_main), disabled: dis });
    const vlanPrioIn = mkIn(initVlanPrio, '默认 0（范围 0–7）', dis, { type: 'number', min: 0, max: 7 });
    const mcastPrioIn = mkIn(initMcastPrio, '默认 0（范围 0–7）', dis, { type: 'number', min: 0, max: 7 });

    const syncClientid = () => { clientidIn.disabled = dis || clientidCloneChk.checked; };
    clientidCloneChk.addEventListener('change', syncClientid);
    syncClientid();

    const syncDialUi = () => {
      const isBridge = modeSel.value === 'ipoe_bridge';
      bridgeIpoeRow.style.display = isBridge ? '' : 'none';
      const showDial = !isBridge || bridgeIpoeChk.checked;
      dialSection.style.display = showDial ? '' : 'none';
      const t = authSel.value;
      boxNone.style.display = t === 'none' ? '' : 'none';
      boxAscii.style.display = t === 'ascii' ? '' : 'none';
      boxHex.style.display = t === 'hex' ? '' : 'none';
      boxAuth.style.display = t === 'auth' ? '' : 'none';
      boxPppoe.style.display = t === 'pppoe' ? '' : 'none';
      boxStatic.style.display = t === 'static_unauth' ? '' : 'none';
    };
    bridgeIpoeChk.addEventListener('change', syncDialUi);
    authSel.addEventListener('change', syncDialUi);
    syncDialUi();

    const portHost = h('div', { class: 'stack wan-tight-stack' });
    const portGrid = h('div', { class: 'iptv-port-grid' });
    const portHint = h('div', { class: 'hint' });

    const pipeHost = h('div', { class: 'iptv-pipe' });
    const MODE_SHORT = { ipoe_bridge: '二层专口桥接', ipoe_route: '路由专网融合', ipoe_wan_only: '上联专网取流' };
    const AUTH_SHORT = { none: 'DHCP 免认证', ascii: 'Option 60 文本', hex: 'Option 60 十六进制', auth: '账号密码认证', pppoe: 'PPPoE 专网拨号', static_unauth: '静态 IPv4' };
    function drawPipeline() {
      clearEl(pipeHost);
      const on = Boolean(enChk.checked);
      const v = String(vidIn.value || '').trim();
      const mv = String(mvidIn.value || '').trim();
      const m = modeSel.value;
      const needDial = m !== 'ipoe_bridge' || bridgeIpoeChk.checked;
      const bound = (m === 'ipoe_bridge' || m === 'ipoe_route') ? [...selPorts].filter((p) => p !== brPort) : [];
      const proxies = [igmpChk.checked && 'IGMP 侦听', msdChk.checked && '组播转单播', omcChk.checked && '跨网段组播代理'].filter(Boolean);
      const node = (step, title, main, sub, tone) => h('div', { class: `metric-cell iptv-pipe-node${on ? '' : ' is-off'}` },
        h('div', { class: 'spread' }, h('span', { class: 'mono t-micro t-muted' }, step), renderBadge(on ? tone : 'muted', title)),
        h('strong', { class: 'mono t-body' }, main),
        h('span', { class: 't-micro t-muted' }, sub));
      const arrow = () => h('span', { class: 'iptv-pipe-arrow mono t-muted', 'aria-hidden': 'true' }, '→');
      pipeHost.appendChild(node('1. 光口上联通道', '光纤专网 VLAN', `业务 VLAN ${v || '--'}${mv && mv !== '0' ? ` · 组播 ${mv}` : ''}`,
        [vlanPrioIn.value.trim() && `业务优先级 ${vlanPrioIn.value.trim()}`, mcastPrioIn.value.trim() && `组播优先级 ${mcastPrioIn.value.trim()}`].filter(Boolean).join(' · ') || '802.1Q 专网隔离接入', 'info'));
      pipeHost.appendChild(arrow());
      pipeHost.appendChild(node('2. 专网接入方式', MODE_SHORT[m] || m, needDial ? (AUTH_SHORT[authSel.value] || authSel.value) : '二层透明直通',
        needDial ? '由主网关完成专网认证' : '由电视机顶盒直接拨号', 'info'));
      pipeHost.appendChild(arrow());
      pipeHost.appendChild(node('3. 机顶盒与内网分发', bound.length ? `选中 ${bound.length} 个网口` : '全屋无线 / 单线共享',
        bound.length ? bound.map((x) => x.toUpperCase()).join(' · ') : (proxies.length ? proxies.join(' / ') : '未绑定专口'),
        proxies.length ? `选择：${proxies.join(' · ')}` : '仅直连机顶盒转发', bound.length || proxies.length ? 'ok' : 'warn'));
    }

    function drawPorts() {
      clearEl(portGrid);
      const m = modeSel.value;
      const show = m === 'ipoe_bridge' || m === 'ipoe_route';
      portHost.style.display = show ? '' : 'none';
      if (!show) return;
      const usable = avail.filter((p) => p !== brPort).length;
      for (const p of avail) {
        const usedBr = p === brPort;
        const on = !usedBr && selPorts.has(p);
        const lock = !on && selPorts.size + 1 >= usable;
        portGrid.appendChild(h('button', {
          type: 'button', class: `forge-opt${on ? ' is-on' : ''}`, disabled: dis || usedBr || lock, 'aria-pressed': String(on),
          onClick: () => {
            if (selPorts.has(p)) selPorts.delete(p);
            else if (selPorts.size + 1 >= usable) { ctx.store.toast('安全保护：至少须保留 1 个局域网管理网口', 'warn'); return; }
            else selPorts.add(p);
            changed();
            drawPorts();
            drawPipeline();
          },
        },
        h('div', { class: 'spread', style: { width: '100%' } },
          h('strong', { class: 'mono t-sub' }, p.toUpperCase()),
          on ? renderBadge('info', '机顶盒口') : usedBr ? renderBadge('warn', '宽带桥接') : renderBadge('muted', '局域网')),
        h('span', { class: 'hint' }, usedBr ? '宽带桥接占用' : on ? '已划归 IPTV' : lock ? '保留管理网口' : (p === 'lan1' ? '2.5G 网口可选' : '千兆网口可选'))));
      }
      if (m === 'ipoe_bridge' && selPorts.size === 0) {
        portHint.textContent = '二层网口桥接模式须至少选择 1 个连接电视机顶盒的物理网口。';
        portHint.className = 'hint t-warn';
      } else {
        portHint.textContent = selPorts.size ? `已划归 ${[...selPorts].map((x) => x.toUpperCase()).join('、')} 给机顶盒，关闭 IPTV 后自动归还局域网。` : '不划归专用网口时，全屋网口与无线终端均可共享局域网与直播代理。';
        portHint.className = 'hint';
      }
    }
    portHost.appendChild(h('div', { class: 'field' }, h('label', null, '划归电视机顶盒的物理网口'), portGrid, portHint));

    const presetHint = h('span', { class: 'hint' }, '一键填入三大运营商常见 VLAN 与组播参数，请按本地实际通道核对后保存');
    const pills = PRESETS.map((sp) => {
      const btn = h('button', {
        type: 'button', class: 'scenario-pill', title: sp.desc, disabled: dis,
        onClick: () => {
          enChk.checked = true;
          modeSel.value = sp.preset; vidIn.value = String(sp.vlan_id); mvidIn.value = String(sp.mcast_vlan);
          igmpChk.checked = sp.igmp; msdChk.checked = sp.msd; omcChk.checked = sp.omc;
          if (sp.preset === 'ipoe_bridge' && selPorts.size === 0) {
            const c = avail.find((p) => p !== brPort && p !== 'lan1') || avail.find((p) => p !== brPort);
            if (c && avail.filter((p) => p !== brPort).length > 1) selPorts.add(c);
          }
          changed();
          presetHint.textContent = `已载入「${sp.label}」预设（${sp.desc}），核对后请点击保存`;
          drawPorts(); syncPills(); syncDialUi(); drawPipeline();
        },
      }, sp.label);
      return { sp, btn };
    });
    const syncPills = () => {
      const v = Number(vidIn.value), mv = Number(mvidIn.value || 0), m = modeSel.value;
      for (const { sp, btn } of pills) btn.className = `scenario-pill${m === sp.preset && v === sp.vlan_id && mv === sp.mcast_vlan ? ' active' : ''}`;
    };
    modeSel.addEventListener('change', () => { drawPorts(); syncPills(); syncDialUi(); drawPipeline(); });
    for (const el of [vidIn, mvidIn, vlanPrioIn, mcastPrioIn]) el.addEventListener('input', () => { syncPills(); drawPipeline(); });
    for (const el of [enChk, bridgeIpoeChk, authSel, igmpChk, msdChk, omcChk]) el.addEventListener('change', drawPipeline);
    drawPorts(); syncPills(); drawPipeline();

    const errHost = h('div', null);
    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: dis }, '保存并应用专网配置');
    const renewBtn = routerDialActive ? renderButton('重新建立专网连接', '', async () => {
      clearEl(errHost);
      const started = revision;
      renewBtn.disabled = true;
      renewBtn.textContent = '重连中…';
      busyOps += 1;
      try {
        const res = await ctx.api.post('/api/wan/iptv', { action: 'renew' }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        if (res?.ok === false) throw new Error(res.message || res.error || '重新拨号失败');
        ctx.store.toast(res?.message || '已触发 IPTV 专网重新连接', 'ok');
        if (!localDirty && started === revision) await paint();
        renewBtn.disabled = dis;
        renewBtn.textContent = '重新建立专网连接';
      } catch (err) {
        errHost.appendChild(renderErrorBox('重新连接失败', err));
        renewBtn.disabled = dis;
        renewBtn.textContent = '重新建立专网连接';
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    }, { disabled: dis }) : null;

    const topHeroCard = renderCard(
      mkHead('IPTV 电视专网与组播流媒体', renderBadge(iptv.enabled ? 'ok' : 'muted', iptv.enabled ? `已启用 · VLAN ${iptv.vlan_id || '--'}` : '未启用', Boolean(iptv.enabled)),
        h('div', { class: 'row', style: { gap: '8px' } }, mkDialBadge(), renewBtn)),
      h('div', { class: 'stack' },
        h('div', { class: 'row iptv-applied' },
          h('strong', { class: 't-sub' }, '已保存设置'),
          routerDialActive && Number(iptv.opt121_routes || 0) > 0
            ? renderBadge('info', `已同步专网路由 ${Number(iptv.opt121_routes)} 条`) : null,
          renderBadge(iptv.msd_enabled ? 'info' : 'muted', iptv.msd_enabled ? '组播转单播已启用' : '组播转单播未启用'),
          renderBadge(iptv.omcproxy_enabled ? 'info' : 'muted', iptv.omcproxy_enabled ? '组播代理已启用' : '组播代理未启用')),
        renderSwitchRow('启用 IPTV 电视专网通道', '开启后建立独立光路电视通道，关闭后所有机顶盒网口自动恢复为普通局域网口', enChk),
        h('div', { class: 'scenario-bar' },
          h('div', { class: 'stack wan-tight-stack' }, h('strong', { class: 'sub-head' }, '运营商快捷预设'), presetHint),
          h('div', { class: 'scenario-pills' }, ...pills.map((x) => x.btn))),
        h('div', { class: 'spread' }, h('strong', { class: 't-sub' }, '配置预览'), draftBadge),
        pipeHost)
    );

    const leftTopoCard = renderCard(
      mkHead('专网拓扑、物理网口与认证', renderBadge('info', '接入与绑定')),
      h('div', { class: 'stack' },
        h('div', { class: 'form-grid' },
          renderField('专网接入模式', modeSel),
          renderField('电视业务 VLAN', vidIn, '1–4094（避开 59–62 保留段）'),
          renderField('独立组播 VLAN', mvidIn, '与业务共用同一 VLAN 时留空')),
        portHost,
        bridgeIpoeRow,
        dialSection)
    );

    const rightMcastCard = renderCard(
      mkHead('内网组播服务与 DHCP / 优先级', renderBadge('muted', '内网分发')),
      h('div', { class: 'stack' },
        renderSwitchRow('IGMP 组播侦听优化', '仅向正在播放直播的终端端口转发组播流，防止无线空口拥塞', igmpChk),
        renderSwitchRow('组播转 HTTP 单播服务', '将运营商组播直播流转换为 HTTP 单播流，供手机、平板与电脑流畅观看', msdChk),
        renderSwitchRow('跨网段组播代理转发', '将上游专网组播节目代理转发至内网局域网终端', omcChk),
        h('div', { class: 'form-grid' },
          renderField('业务 VLAN 优先级 (802.1p)', vlanPrioIn, '0–7，留空保持默认'),
          renderField('组播 VLAN 优先级 (802.1p)', mcastPrioIn, '0–7，留空保持默认'),
          renderField('DHCP 主机名 (Option 12)', hostnameIn),
          renderField('客户端标识 (Option 61)', clientidIn, '开启按 MAC 自动派生时无需手填'),
          renderField('请求参数列表 (Option 55)', reqoptsIn, '如 1 3 6 15 28 33 121')),
        h('div', { class: 'stack', style: { gap: '8px' } },
          renderSwitchRow('按专网 MAC 自动生成 Option 61', '动态派生机顶盒客户端标识', clientidCloneChk),
          renderSwitchRow('严格按请求参数列表获取', '不附加系统默认 DHCP 请求项', strictReqoptsChk),
          renderSwitchRow('同步专网静态路由 (Option 121)', '自动将运营商下发的点播专网路由注入主路由表', syncOpt121Chk)),
        renderField('附加 DHCP 发送选项 (sendopts)', sendoptsIn, '多个选项用逗号或换行分隔，如 0x37:0103060f'))
    );

    const form = h('form', {
      class: 'stack',
      onInput: () => { changed(); },
      onChange: () => { changed(); },
      onSubmit: async (ev) => {
        ev.preventDefault(); clearEl(errHost);
        const enabled = Boolean(enChk.checked), mode = modeSel.value;
        const authType = authSel.value;
        const vid = Number(vidIn.value), mvid = mvidIn.value.trim() === '' ? 0 : Number(mvidIn.value);
        const fail = (t, m) => errHost.appendChild(renderAlert('warn', t, m));
        if (!Number.isInteger(vid) || vid < 1 || vid > 4094) return fail('业务 VLAN 无效', '须为 1–4094 整数。');
        if (DSA_RESERVED.has(vid)) return fail('VLAN 冲突', `VLAN ${vid} 为交换机保留通道（59–62）。`);
        if (!Number.isInteger(mvid) || mvid < 0 || mvid > 4094) return fail('组播 VLAN 无效', '须为 1–4094 整数或留空。');
        if (mvid > 0 && DSA_RESERVED.has(mvid)) return fail('组播 VLAN 冲突', `组播 VLAN ${mvid} 与保留通道（59–62）冲突。`);
        const bound = (mode === 'ipoe_bridge' || mode === 'ipoe_route') ? [...selPorts].filter((p) => p !== brPort) : [];
        if (enabled && mode === 'ipoe_bridge' && !bound.length) return fail('请选择机顶盒网口', '二层网口桥接须至少选择 1 个物理 LAN 口。');
        if (bound.length > 0 && bound.length >= avail.filter((p) => p !== brPort).length) return fail('安全拦截', '至少须保留 1 个局域网管理网口。');

        const vlanPrio = vlanPrioIn.value.trim(), mcastPrio = mcastPrioIn.value.trim();
        if (vlanPrio && !/^[0-7]$/.test(vlanPrio)) return fail('业务 VLAN 优先级无效', '须为 0–7 整数或留空。');
        if (mcastPrio && !/^[0-7]$/.test(mcastPrio)) return fail('组播 VLAN 优先级无效', '须为 0–7 整数或留空。');

        const routerDialOn = enabled && (mode !== 'ipoe_bridge' || Boolean(bridgeIpoeChk.checked));
        const hexClean = normalizeHex(opt60HexIn.value);
        const authUser = authUserIn.value.trim();
        const pppoeU = pppoeUserIn.value.trim();
        const pppoeMtu = pppoeMtuIn.value.trim();
        const staticIp = staticIpIn.value.trim();
        const staticMask = staticMaskIn.value.trim();
        const staticGw = staticGwIn.value.trim();

        if (routerDialOn) {
          if (authType === 'hex' && (!hexClean || hexClean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hexClean))) {
            return fail('Option 60 十六进制无效', '请填写非空且长度为偶数的十六进制字符（可带 0x3c: 等前缀）。');
          }
          if (authType === 'auth' && !authUser) return fail('缺少专网认证账号', '启用账号密码认证须填写专网账号。');
          if (authType === 'pppoe') {
            if (!pppoeU) return fail('缺少 PPPoE 账号', '启用 IPTV PPPoE 拨号须填写账号。');
            if (pppoeMtu && (!/^\d+$/.test(pppoeMtu) || Number(pppoeMtu) < 576 || Number(pppoeMtu) > 1500)) {
              return fail('PPPoE MTU 无效', '须为 576–1500 整数或留空。');
            }
          }
          if (authType === 'static_unauth') {
            if (!IPV4_RE.test(staticIp) || !IPV4_RE.test(staticMask)) {
              return fail('静态 IPv4 参数无效', '请填写合法的静态 IPv4 地址与子网掩码。');
            }
            if (staticGw && !IPV4_RE.test(staticGw)) return fail('专网网关无效', '须为合法的 IPv4 地址或留空。');
          }
        }
        const laa = normMac(laaIn.value);
        if (laa && !validUnicastMac(laa)) return fail('专用 MAC 无效', '须为非零单播 MAC 地址。');

        const payload = {
          enabled,
          preset: mode,
          mode,
          auth_type: authType,
          bridge_router_ipoe: mode === 'ipoe_bridge' ? Boolean(bridgeIpoeChk.checked) : false,
          sync_opt121_main: Boolean(syncOpt121Chk.checked),
          vlan_id: vid,
          mcast_vlan: mvid,
          vlan_prio: vlanPrio,
          mcast_prio: mcastPrio,
          lan_ports: bound,
          igmp_snooping: Boolean(igmpChk.checked),
          msd_enabled: Boolean(msdChk.checked),
          omcproxy_enabled: Boolean(omcChk.checked),
          vendorid: vendorIdIn.value.trim(),
          opt60_hex: authType === 'hex' && routerDialOn ? hexClean.toLowerCase() : opt60HexIn.value.trim(),
          auth_algo: authAlgoSel.value,
          auth_vendor: authVendorIn.value.trim() || DEF_VENDOR,
          auth_user: authUser,
          auth_template: authTplIn.value.trim() || DEF_TPL,
          hostname: hostnameIn.value.trim(),
          clientid: clientidIn.value.trim(),
          clientid_clone_mac: Boolean(clientidCloneChk.checked),
          reqopts: reqoptsIn.value.trim(),
          strict_reqopts: Boolean(strictReqoptsChk.checked),
          sendopts: parseSendopts(sendoptsIn.value),
          static_ipaddr: staticIp,
          static_netmask: staticMask,
          static_gateway: staticGw,
          pppoe_enabled: authType === 'pppoe',
          pppoe_username: pppoeU,
          pppoe_service: pppoeSvcIn.value.trim(),
          pppoe_mtu: pppoeMtu,
          pppoe_mcast_mode: pppoeMcastSel.value,
          laa_mac: laa,
        };
        if (authPass.clearChk.checked) payload.clear_auth_pass = true;
        else if (authPass.input.value) payload.auth_pass = authPass.input.value;
        if (pppoePass.clearChk.checked) payload.clear_pppoe_password = true;
        else if (pppoePass.input.value) payload.pppoe_password = pppoePass.input.value;

        const submitted = revision;
        saveBtn.disabled = true; saveBtn.textContent = '应用中…';
        busyOps += 1;
        try {
          const res = await ctx.api.post('/api/wan/iptv', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
          if (res?.ok === false) throw new Error(res.message || res.error || '应用失败');
          if (submitted !== revision) {
            ctx.store.toast('已提交上一版配置，新更改尚未保存', 'warn');
            return;
          }
          localDirty = false;
          ctx.store.toast(res?.message || (enabled ? 'IPTV 专网配置已保存并生效' : 'IPTV 专网已关闭'), 'ok');
          await paint();
        } catch (err) {
          errHost.appendChild(renderErrorBox('保存 IPTV 失败', err));
        } finally {
          saveBtn.disabled = dis; saveBtn.textContent = '保存并应用专网配置';
          busyOps = Math.max(0, busyOps - 1);
        }
      },
    },
    topHeroCard,
    h('div', { class: 'dual-panel-grid' }, leftTopoCard, rightMcastCard),
    errHost,
    h('div', { class: 'iptv-save-row' }, saveBtn));

    wrap.appendChild(form);
  }

  await paint();
  return wrap;
}
