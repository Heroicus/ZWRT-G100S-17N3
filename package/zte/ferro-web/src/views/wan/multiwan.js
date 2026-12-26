// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.2 Unified WAN Mode Switcher, Broadband Dial, Multi-WAN Load Balancing & Policy Routing

import {
  h, createAutoRefresh, isUserBusyIn, preserveUiState, fmtBytes, fmtDuration, renderAlert, renderBadge, renderButton, renderCard,
  renderDataTable, renderField, renderModalActions, renderPasswordToggle,
  renderSelect, renderStatTile, renderSwitchRow,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending } from '../../lib/api.js';
import {
  IPV4_RE, WAN_WRITE_TIMEOUT_MS, clearEl, isDialWanLine, isValidIpv4OrCidr,
  mkActionFoot, mkChoice, mkHead, mkIn, openConfirmModal, openDialLogModal,
  parseErrors, renderErrorBox,
} from './common.js';

export { openDialLogModal };

const SUB_TABS = [['dial', '上网模式与拨号'], ['balance', '多线负载与分流'], ['routes', '自定义策略路由']];
const QUICK_MODES = [
  ['pppoe', 'PPPoE 路由拨号'],
  ['dhcp', '动态 IP (DHCP)'],
  ['static', '静态 IP'],
  ['bridge', '光猫桥接模式'],
];
const PROTOS = [['pppoe', 'PPPoE 宽带拨号'], ['dhcp', '动态 IP 自动获取'], ['static', '静态 IP 地址']];
const PROTO_LBL = { pppoe: 'PPPoE 路由拨号', dhcp: '动态 IP', static: '静态 IP' };
const V6_MODES = [['auto', '自动协商 (推荐)'], ['1', '强制启用 IPv6'], ['0', '关闭 IPv6']];
const MWAN_MODES = [
  ['failover', '主备故障切换', '按优先级跃点走主宽带，主线断网自动无缝切至备线'],
  ['weighted_balance', '带宽权重负载均衡', '按设定的宽带比例在多条线路间并发分流叠加带宽'],
  ['isp_routing', '运营商目标智能分流', '按电信 / 联通 / 移动 / 教育网目标地址定向选路'],
];
const ISPS = [['ct', '中国电信', 'CT'], ['cu', '中国联通', 'CU'], ['cm', '中国移动', 'CM'], ['cernet', '中国教育网', 'CERNET']];
const BRIDGE_VLANS = [
  ['untag', '光猫剥离 VLAN，下级主路由直接拨号（推荐）', '下级路由器 WAN 口直接填写宽带账号密码拨号，无需再设 VLAN。'],
  ['passthrough', '保留原 VLAN 标签透传', '光口原始 VLAN 标签完整透传至桥接网口，由下级路由器自行拆分。'],
];
const BAR_COLS = ['var(--blue)', 'var(--green)', 'var(--amber)', '#0284c7', '#0d9488', '#ea580c'];
const LINE_RE = /^wan[a-z0-9_]{0,12}$/i;
const KA_RE = /^\d+(\s+\d+)?$/;
const DOM_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const pLabel = (p) => (p === 'lan1' ? 'LAN1（2.5G 网口 / SFP 复用）' : String(p || 'lan1').toUpperCase());
const pShort = (p) => (p === 'lan1' ? 'LAN1 2.5G' : String(p || 'lan1').toUpperCase());

function splitDevVlan(line) {
  if (line?.lower_device) return { base: line.lower_device, vlan: Number(line.vlan_id || 0) };
  const raw = String(line?.device || 'pon'), i = raw.lastIndexOf('.');
  if (i > 0) {
    const v = Number(raw.slice(i + 1));
    if (Number.isInteger(v) && v >= 1 && v <= 4094) return { base: raw.slice(0, i), vlan: v };
  }
  return { base: raw, vlan: Number(line?.vlan_id || 0) };
}

function nextLineName(ids) {
  const s = new Set((ids || []).map((x) => String(x).toLowerCase()));
  if (!s.has('wan')) return 'wan';
  for (let i = 2; i <= 16; i += 1) if (!s.has(`wan${i}`)) return `wan${i}`;
  return `wan${Date.now() % 100}`;
}

const lineIp = (l) => String(l?.ip || l?.ipaddr || l?.ipv4 || '').trim();
const isOnline = (l) => (!l || l.disabled === true || l.disabled === '1' ? false : typeof l.ubus_up === 'boolean' ? l.ubus_up : typeof l.up === 'boolean' ? l.up : l.link_up === true);
const carrierOf = (l) => (typeof l?.carrier === 'boolean' ? l.carrier : typeof l?.physical_up === 'boolean' ? l.physical_up : null);

function lineStatus(line, redialing) {
  const errors = parseErrors(line?.errors), online = isOnline(line), carrier = carrierOf(line);
  if (line?.disabled === true || line?.disabled === '1') return { tone: 'warn', label: '已停用', detail: '', errors, online: false, pending: false };
  if (redialing || line?.pending === true) return { tone: 'info', label: '拨号中…', detail: carrier ? '物理链路就绪，正在获取地址' : '正在建立连接', errors, online: false, pending: true };
  if (errors.length && !online) return { tone: 'danger', label: '拨号失败', detail: errors[0].label, errors, online: false, pending: false };
  if (online) return { tone: 'ok', label: '已连接', detail: Number(line?.uptime || 0) > 0 ? `已在线 ${fmtDuration(line.uptime)}` : '', errors, online: true, pending: false };
  if (carrier) return { tone: 'warn', label: '物理连通 · 待拨号', detail: '物理口已连通，尚未取得 IP', errors, online: false, pending: false };
  return { tone: 'muted', label: '未连接', detail: '', errors, online: false, pending: false };
}

function openWanModeModal(ctx, target, wm, onReload) {
  const dis = ctx.api.isReplayMode(), toBr = target === 'bridge';
  const upBase = String(wm.wan_base_device || '').trim().toLowerCase();
  const isBridgeLan = (p) => {
    const s = String(p || '').trim().toLowerCase();
    return /^lan\d+$/.test(s) && s !== upBase;
  };
  const srcP = Array.isArray(wm.available_ports)
    ? wm.available_ports
    : Array.isArray(wm.bridge_port_candidates) && wm.bridge_port_candidates.length
      ? wm.bridge_port_candidates
      : (Array.isArray(wm.br_lan_ports) ? wm.br_lan_ports : []);
  const filtered = [...new Set(srcP.filter(isBridgeLan))];
  const avail = wm.mode === 'bridge' && wm.bridge_port && isBridgeLan(wm.bridge_port) && !filtered.includes(wm.bridge_port)
    ? [wm.bridge_port, ...filtered]
    : filtered;
  let bPort = avail.includes(wm.bridge_port) ? wm.bridge_port : (avail[0] || '');
  let bVlan = wm.bridge_vlan_mode === 'passthrough' ? 'passthrough' : 'untag';
  const lanIp = wm.lan_ip || '192.168.10.1', errHost = h('div', null);
  const body = h('div', { class: 'stack', style: { gap: '12px' } }, errHost);

  if (toBr) {
    body.appendChild(renderAlert('warn', '切换前请确认网线插孔',
      `选中的桥接网口将移出局域网专供下级主路由拨号，请勿将当前管理电脑连接在该网口上。其余网口与 Wi-Fi 仍可通过 ${lanIp} 正常访问后台；原有宽带账号密码将安全保留。`));
    body.appendChild(renderField('桥接输出网口（连接下级主路由 WAN 口）', renderSelect(avail.length ? avail.map((p) => [p, pLabel(p)]) : [['', '无可用物理 LAN 口']], bPort, { disabled: dis || !avail.length, onChange: (e) => { bPort = e.target.value; } })));
    const vWrap = h('div', { class: 'stack', style: { gap: '8px' } });
    const drawV = () => { clearEl(vWrap); for (const [id, t, d] of BRIDGE_VLANS) vWrap.appendChild(mkChoice(bVlan === id, dis, () => { bVlan = id; drawV(); }, t, d, '已选')); };
    drawV();
    body.appendChild(renderField('VLAN 标签处理方式', vWrap));
  } else {
    body.appendChild(renderAlert('info', '恢复路由拨号模式', `将关闭光猫桥接、把 ${pShort(wm.bridge_port || 'lan1')} 归还局域网，并由本机恢复宽带连接。`));
    body.appendChild(h('dl', { class: 'kv-list' },
      h('dt', null, '恢复上网方式'), h('dd', null, PROTO_LBL[wm.wan_proto] || wm.wan_proto || 'PPPoE 路由拨号'),
      h('dt', null, '已存宽带账号'), h('dd', { class: 'mono' }, wm.wan_username || '未填写'),
      h('dt', null, '已存宽带密码'), h('dd', null, wm.has_wan_password ? '已保留' : '未设置'),
      h('dt', null, '上联物理接口'), h('dd', { class: 'mono' }, `${wm.wan_device || 'pon'}${Number(wm.wan_vlan) > 0 ? ` (VLAN ${wm.wan_vlan})` : ''}`),
      h('dt', null, '归还局域网口'), h('dd', { class: 'mono' }, `${pShort(wm.bridge_port || 'lan1')} → br-lan`)));
  }

  ctx.store.openModal(toBr ? '切换为光猫桥接模式' : '切回路由拨号模式', body, mkActionFoot(ctx, {
    label: toBr ? '确认切换为桥接' : '确认切回路由', busyLabel: '切换中…', cls: toBr ? 'btn btn-danger' : 'btn btn-primary',
    dis, errHost, errTitle: '切换失败',
    run: async () => {
      if (toBr && !bPort) { errHost.appendChild(renderAlert('warn', '无可用网口', '当前局域网桥中没有可移作桥接的物理 LAN 网口。')); return false; }
      const res = await ctx.api.post('/api/wan/mode', toBr ? { mode: 'bridge', bridge_port: bPort, bridge_vlan_mode: bVlan } : { mode: 'router' }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '切换失败');
      ctx.store.closeModal();
      const baseMsg = toBr ? `已切换为光猫桥接模式（${pShort(bPort)}）` : '已切回路由拨号模式';
      const tx = normalizeTxPayload(res);
      if (isTxPending(tx)) {
        const rem = tx.deadline_remaining_s || 90;
        ctx.store.toast(`${baseMsg}，请在 ${rem} 秒内点击顶部横幅确认保留，超时将自动恢复原模式`, 'warn', 8000);
      } else {
        ctx.store.toast(baseMsg, 'ok');
      }
      await onReload();
    },
  }));
}

function openLineModal(ctx, { mode, line, physPorts, existingIds, onSaved }) {
  const isEdit = mode === 'edit', dis = ctx.api.isReplayMode();
  const initDev = isEdit ? splitDevVlan(line) : { base: physPorts[0] || 'pon', vlan: 0 };
  const initProto = PROTOS.some(([v]) => v === line?.proto) ? line.proto : 'pppoe';
  const nameIn = mkIn(isEdit ? line.logical_wan_id : nextLineName(existingIds), '如 wan2', isEdit || dis);
  const protoSel = renderSelect(PROTOS, initProto, { disabled: dis });
  const devIn = mkIn(initDev.base, 'pon / lan5 / usb0', dis);
  const vlanIn = mkIn(initDev.vlan > 0 ? initDev.vlan : '', '0 或留空无 VLAN', dis, { type: 'number', min: 0, max: 4094 });
  const metricIn = mkIn(isEdit ? (line.metric ?? 10) : Math.max(10, (existingIds.length + 1) * 10), '10', dis, { type: 'number', min: 1, max: 9999 });
  const userIn = mkIn(line?.username || '', '运营商宽带账号', dis);
  const passIn = h('input', { class: 'input mono', type: 'password', disabled: dis, placeholder: isEdit ? '留空保持原密码' : '运营商宽带密码' });
  const kaIn = mkIn(line?.keepalive || '', '如 6 30（留空使用默认）', dis);
  const v6Sel = renderSelect(V6_MODES, String(line?.ipv6 || 'auto'), { disabled: dis });
  const ipIn = mkIn(line?.ip || line?.ipaddr || '', '192.168.1.2', dis);
  const maskIn = mkIn(line?.netmask || (initProto === 'static' ? '255.255.255.0' : ''), '255.255.255.0', dis);
  const gwIn = mkIn(line?.gateway || '', '192.168.1.1', dis);

  const pppoeBox = h('div', { class: 'form-grid' },
    renderField('宽带账号', userIn),
    renderField('宽带密码', h('div', { class: 'input-action-row' }, passIn, renderPasswordToggle(passIn, 'btn btn-sm'))),
    renderField('链路保活检测', kaIn, '重试次数 间隔秒'),
    renderField('IPv6 双栈获取', v6Sel));
  const staticBox = h('div', { class: 'form-grid' },
    renderField('IPv4 地址', ipIn), renderField('子网掩码', maskIn), renderField('默认网关', gwIn));

  const devPre = h('span', { class: 'mono', style: { fontWeight: '620', color: 'var(--blue)' } }, '');
  const syncDev = () => {
    const b = devIn.value.trim() || 'pon', v = Number(vlanIn.value || 0);
    devPre.textContent = v > 0 && v <= 4094 && !b.includes('.') ? `${b}.${v}` : b;
  };
  const syncProto = () => {
    pppoeBox.style.display = protoSel.value === 'pppoe' ? '' : 'none';
    staticBox.style.display = protoSel.value === 'static' ? '' : 'none';
    if (protoSel.value === 'static' && !maskIn.value.trim()) maskIn.value = '255.255.255.0';
  };
  devIn.addEventListener('input', syncDev); vlanIn.addEventListener('input', syncDev); protoSel.addEventListener('change', syncProto);
  syncDev(); syncProto();

  const errHost = h('div', null);
  const quickDevs = [...new Set([...(physPorts || []), 'pon', 'lan5', 'usb0'])].filter(Boolean);
  const body = h('div', { class: 'stack', style: { gap: '14px' } }, errHost,
    h('div', { class: 'form-grid' },
      renderField('线路标识', nameIn), renderField('上网方式', protoSel),
      renderField('物理上联口', devIn), renderField('宽带 VLAN ID', vlanIn),
      renderField('路由跃点 (Metric)', metricIn, '数值越小优先级越高')),
    h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, h('span', { class: 'hint' }, '常用上联口：'),
      ...quickDevs.map((d) => renderButton(d, 'btn-sm', () => { devIn.value = d; syncDev(); }, { disabled: dis }))),
    pppoeBox, staticBox,
    h('div', { class: 'switch-row' }, h('span', { class: 'hint' }, '实际绑定设备（自动归入外网区域）'), devPre));

  ctx.store.openModal(isEdit ? `编辑宽带线路 · ${line.logical_wan_id.toUpperCase()}` : '新增多拨 / 备用宽带线路', body, mkActionFoot(ctx, {
    label: isEdit ? '保存修改' : '创建线路', dis, errHost, errTitle: '保存线路失败',
    run: async () => {
      const fail = (t, m) => { errHost.appendChild(renderAlert('warn', t, m)); return false; };
      const nm = nameIn.value.trim(), base = devIn.value.trim(), proto = protoSel.value;
      const vid = vlanIn.value.trim() === '' ? 0 : Number(vlanIn.value), metric = Number(metricIn.value || 10);
      if (!nm || !LINE_RE.test(nm)) return fail('名称无效', '须以 wan 开头（如 wan2）。');
      if (!isEdit && existingIds.some((id) => id.toLowerCase() === nm.toLowerCase())) return fail('名称重复', `线路 ${nm} 已存在。`);
      if (!base) return fail('缺少物理接口', '请填写物理上联设备。');
      if (!Number.isInteger(vid) || vid < 0 || vid > 4094) return fail('VLAN 无效', '须为 0–4094 整数。');
      if (!Number.isInteger(metric) || metric < 1 || metric > 9999) return fail('跃点无效', '须为 1–9999 整数。');
      if (proto === 'pppoe') {
        if (!userIn.value.trim()) return fail('缺少宽带账号', 'PPPoE 拨号必须填写账号。');
        if (kaIn.value.trim() && !KA_RE.test(kaIn.value.trim())) return fail('保活格式无效', '如 "6 30" 或留空清除。');
      } else if (proto === 'static') {
        if (!IPV4_RE.test(ipIn.value.trim())) return fail('IPv4 无效', '请填写有效静态 IPv4 地址。');
        if (maskIn.value.trim() && !IPV4_RE.test(maskIn.value.trim())) return fail('子网掩码无效', '请填写有效 IPv4 掩码。');
        if (gwIn.value.trim() && !IPV4_RE.test(gwIn.value.trim())) return fail('网关无效', '请填写有效 IPv4 网关。');
      }
      const payload = {
        action: isEdit ? 'save' : 'create', name: nm, logical_wan_id: nm, proto,
        device: vid > 0 && !base.includes('.') ? `${base}.${vid}` : base, lower_device: base, vlan_id: vid, metric,
      };
      if (!isEdit) { payload.auto = true; payload.zone = 'wan'; }
      if (proto === 'pppoe') {
        payload.username = userIn.value.trim();
        if (passIn.value) payload.password = passIn.value;
        payload.ipv6 = v6Sel.value;
        payload.keepalive = kaIn.value.trim();
      } else if (proto === 'static') {
        payload.ipaddr = ipIn.value.trim();
        if (maskIn.value.trim()) payload.netmask = maskIn.value.trim();
        payload.gateway = gwIn.value.trim();
      }
      await ctx.api.post('/api/wan/multiwan', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      ctx.store.closeModal();
      ctx.store.toast(isEdit ? `线路 ${nm.toUpperCase()} 已更新` : `已新增线路 ${nm.toUpperCase()}`, 'ok');
      if (onSaved) await onSaved();
    },
  }));
}

async function postPolicy(ctx, body, okMsg, onDone, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await ctx.api.post('/api/wan/mwan-policy', body, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
    if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '策略应用失败');
    ctx.store.toast(okMsg, 'ok');
    if (onDone) await onDone();
    return true;
  } catch (e) {
    ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
    if (btn) btn.disabled = ctx.api.isReplayMode();
    return false;
  }
}

function openRouteModal(ctx, wanOpts, route, onSaved) {
  const isEdit = Boolean(route), dis = ctx.api.isReplayMode(), errHost = h('div', null);
  const nameIn = mkIn(route?.name || '', '如：书房电脑走电信主线', dis, { class: 'input' });
  const srcIn = mkIn(route?.src_cidr || '', '可选，如 192.168.10.50 或 192.168.10.0/24', dis);
  const typeSel = renderSelect([['cidr', '目标 IP / 网段 (CIDR)'], ['domain', '目标域名 (Domain)']], route?.match_type || 'cidr', { disabled: dis });
  const valIn = mkIn(route?.value || '', (route?.match_type || 'cidr') === 'domain' ? 'example.com' : '1.2.3.0/24（已填源终端时留空代表全部目标）', dis);
  const wanSel = renderSelect(wanOpts, route?.wan_iface || wanOpts[0]?.[0] || 'wan', { disabled: dis }, (v) => v.toUpperCase());
  const enChk = h('input', { type: 'checkbox', checked: route ? route.enabled !== false : true, disabled: dis });
  typeSel.addEventListener('change', () => { valIn.placeholder = typeSel.value === 'domain' ? 'example.com' : '1.2.3.0/24（已填源终端时留空代表全部目标）'; });

  const go = renderButton(isEdit ? '保存规则' : '添加规则', 'btn-primary', async () => {
    clearEl(errHost);
    const fail = (t, m) => errHost.appendChild(renderAlert('warn', t, m));
    const name = nameIn.value.trim(), src = srcIn.value.trim(), mt = typeSel.value;
    let val = valIn.value.trim();
    if (!name) return fail('缺少名称', '请填写规则名称。');
    if (src && !isValidIpv4OrCidr(src)) return fail('源地址无效', '须为合法 IPv4 或 CIDR。');
    if (!val && mt === 'cidr' && src) val = '0.0.0.0/0';
    const toks = val.split(',').map((t) => t.trim()).filter(Boolean);
    if (!toks.length) return fail('缺少目标', '请填写目标网段或域名。');
    for (const t of toks) {
      if (mt === 'cidr' && !isValidIpv4OrCidr(t)) return fail('目标 CIDR 无效', `无效地址：${t}`);
      if (mt === 'domain' && !DOM_RE.test(t.replace(/^\*\./, '').replace(/^\./, ''))) return fail('目标域名无效', `无效域名：${t}`);
    }
    const payload = { action: 'save_custom_route', name, match_type: mt, value: val, wan_iface: wanSel.value, enabled: enChk.checked };
    if (isEdit && route.id) payload.id = route.id;
    if (src || isEdit) payload.src_cidr = src;
    if (await postPolicy(ctx, payload, isEdit ? `已更新「${name}」` : `已添加「${name}」`, onSaved, go)) ctx.store.closeModal();
  }, { disabled: dis });

  ctx.store.openModal(isEdit ? `编辑策略路由 · ${route.name}` : '新增自定义策略路由',
    h('div', { class: 'stack', style: { gap: '12px' } }, errHost,
      renderField('规则名称', nameIn),
      renderField('源终端 IP / 网段（可选）', srcIn, '留空匹配全部内网终端'),
      h('div', { class: 'form-grid' }, renderField('匹配目标类型', typeSel), renderField('指定宽带出口', wanSel)),
      renderField('目标地址或域名', valIn, '多个目标请用英文逗号分隔'),
      renderSwitchRow('启用该分流规则', '命中流量按此规则定向转发至所选宽带', enChk)),
    renderModalActions(ctx, go));
}

export async function renderMultiwanTab(ctx, subRoute = '') {
  const wrap = h('div', { class: 'stack' });
  const dis = ctx.api.isReplayMode();
  const redialing = new Set(), timers = new Map();
  let tab = subRoute === 'routes' ? 'routes' : subRoute === 'balance' ? 'balance' : 'dial';
  let multi = null, multiErr = null, pol = null, polErr = null, wm = null;
  let selectedModeOverride = null;
  let quickFormDirty = false;
  wrap._sseBusy = () => quickFormDirty || redialing.size > 0;

  const dialLines = (d) => (Array.isArray(d?.lines) ? d.lines : []).filter(isDialWanLine);
  const wanListOf = () => {
    const a = Array.isArray(pol?.available_wans) ? pol.available_wans.filter(isDialWanLine) : [];
    return a.length ? a : dialLines(multi).map((l) => ({ iface: l.logical_wan_id, proto: l.proto, device: l.device, ip: lineIp(l), up: isOnline(l), metric: l.metric ?? 10, weight: l.weight ?? 1 }));
  };

  function checkConv(t, prev) {
    if (!t) return { done: false };
    const errs = parseErrors(t.errors), online = isOnline(t), pending = t.pending === true;
    const ip = lineIp(t), up = t.uptime != null ? Number(t.uptime) : null;
    if (!online && !pending && errs.length) return { done: true, ok: false, error: errs[0].label };
    if (online && !pending && ((ip && ip !== prev.ip) || (up !== null && (prev.uptime === null || up < prev.uptime)) || !prev.online)) {
      return { done: true, ok: true, ip, uptime: up };
    }
    return { done: false, online, pending, ip };
  }

  function pollRedial(id, prev, tick) {
    clearTimeout(timers.get(id)); timers.delete(id);
    timers.set(id, setTimeout(async () => {
      timers.delete(id);
      if (!redialing.has(id) || wrap.isConnected === false) { redialing.delete(id); return; }
      let fresh;
      try { fresh = await ctx.api.get('/api/wan/multiwan'); } catch {
        if (tick < 6) pollRedial(id, prev, tick + 1); else { redialing.delete(id); draw(); }
        return;
      }
      multi = fresh;
      const c = checkConv(dialLines(fresh).find((l) => l.logical_wan_id === id), prev);
      if (c.done || tick >= 6) {
        redialing.delete(id); draw();
        if (c.done && c.ok) ctx.store.toast(`线路 ${id.toUpperCase()} 重拨成功${c.ip ? `（${c.ip}）` : ''}`, 'ok');
        else if (c.done) ctx.store.toast(`线路 ${id.toUpperCase()} 拨号失败：${c.error}`, 'danger');
        else ctx.store.toast(`线路 ${id.toUpperCase()} ${c.online ? '已在线' : '仍在拨号，可查看日志'}`, c.online ? 'ok' : 'info');
        return;
      }
      draw(); pollRedial(id, prev, tick + 1);
    }, 1500));
  }

  async function redial(line, btn) {
    if (dis) return;
    const id = line?.logical_wan_id || 'wan';
    if (redialing.has(id)) return;
    const prev = { online: isOnline(line), ip: lineIp(line), uptime: line?.uptime != null ? Number(line.uptime) : null };
    redialing.add(id);
    if (btn) { btn.disabled = true; btn.textContent = '重拨中…'; }
    try {
      const payload = { logical_wan: id, logical_wan_id: id, name: id };
      if (line?.pppoe_session_id > 0) payload.pppoe_sid = line.pppoe_session_id;
      const r = await ctx.api.post('/api/wan/multiwan/redial', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (r && (r.ok === false || r.redial_ok === false || r.error)) {
        redialing.delete(id); ctx.store.toast(`重拨异常：${r.error || r.message || '失败'}`, 'danger'); await loadAll(); return;
      }
      ctx.store.toast(`已触发 ${id.toUpperCase()} 重拨，正在监测连接…`, 'info');
      multi = await ctx.api.get('/api/wan/multiwan');
      const c = checkConv(dialLines(multi).find((l) => l.logical_wan_id === id), prev);
      if (c.done) {
        redialing.delete(id); draw();
        ctx.store.toast(c.ok ? `线路 ${id.toUpperCase()} 重拨成功${c.ip ? `（${c.ip}）` : ''}` : `拨号失败：${c.error}`, c.ok ? 'ok' : 'danger');
      } else { draw(); pollRedial(id, prev, 1); }
    } catch (e) { redialing.delete(id); ctx.store.toast(`重拨失败：${e?.message || e}`, 'danger'); draw(); }
  }

  function renderTopModeSwitcherCard(lines, phys) {
    const isBr = wm?.mode === 'bridge';
    const primaryLine = lines.find((l) => String(l.logical_wan_id || '').toLowerCase() === 'wan') || lines[0] || null;
    const liveProtoRaw = String(primaryLine?.proto || wm?.wan_proto || 'pppoe').toLowerCase();
    const liveProto = PROTOS.some(([v]) => v === liveProtoRaw) ? liveProtoRaw : 'pppoe';
    const currentActualMode = isBr ? 'bridge' : liveProto;
    const activeQuickMode = selectedModeOverride && QUICK_MODES.some(([k]) => k === selectedModeOverride)
      ? selectedModeOverride
      : currentActualMode;

    const statusBadge = isBr
      ? renderBadge('info', `当前生效：光猫桥接 (${pShort(wm?.bridge_port || 'lan1')})`, true)
      : renderBadge('ok', `当前生效：${PROTO_LBL[liveProto] || 'PPPoE 路由拨号'}`, true);

    const modeActionBtns = wm
      ? h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
          isBr ? renderButton('调整桥接网口', '', () => openWanModeModal(ctx, 'bridge', wm, loadAll), { disabled: dis }) : null,
          renderButton(isBr ? '切回路由模式' : '切换为桥接模式', isBr ? 'btn-primary' : '', () => openWanModeModal(ctx, isBr ? 'router' : 'bridge', wm, loadAll), { disabled: dis }))
      : null;

    const modeTabsBar = h('div', { class: 'sym-subtabs subtabs', role: 'tablist' },
      ...QUICK_MODES.map(([id, label]) => h('button', {
        type: 'button',
        role: 'tab',
        class: `subtab${activeQuickMode === id ? ' active' : ''}`,
        'aria-selected': String(activeQuickMode === id),
        onClick: () => {
          if (id === 'bridge' && wm && !isBr) {
            selectedModeOverride = 'bridge';
            drawSlot();
            return;
          }
          selectedModeOverride = id;
          drawSlot();
        },
      }, label)));

    const panelBody = h('div', { class: 'stack' });
    if (activeQuickMode === 'bridge') {
      const upDev = wm
        ? (isBr ? (wm.bridge_upstream || (wm.bridge_vlan_mode === 'passthrough' ? (wm.wan_base_device || 'pon') : (wm.wan_device || 'pon'))) : (wm.wan_device || 'pon'))
        : 'pon';
      panelBody.appendChild(h('div', { class: 'soft-panel spread' },
        h('div', { class: 'stack wan-tight-stack' },
          h('strong', { class: 'sub-head' }, isBr ? '当前处于光猫桥接模式' : '准备切换至光猫桥接模式'),
          h('span', { class: 'hint mono' }, isBr
            ? `光纤上联 ${upDev} ↔ 桥接输出口 ${pShort(wm?.bridge_port || 'lan1')} · 本机后台管理地址 ${wm?.lan_ip || '192.168.10.1'}`
            : `将选定的物理 LAN 网口直通光纤上联 ${upDev}，由下级主路由器完成 PPPoE 拨号与 NAT 转发（支持 90 秒自动回滚保护）。`)),
        wm
          ? h('div', { class: 'row', style: { gap: '8px' } },
              isBr
                ? renderButton('修改桥接网口 / VLAN', '', () => openWanModeModal(ctx, 'bridge', wm, loadAll), { disabled: dis })
                : renderButton('配置并切换为桥接模式', 'btn-primary', () => openWanModeModal(ctx, 'bridge', wm, loadAll), { disabled: dis }))
          : renderBadge('muted', '读取桥接状态中')));
    } else if (isBr && wm) {
      panelBody.appendChild(h('div', { class: 'soft-panel spread' },
        h('div', { class: 'stack wan-tight-stack' },
          h('strong', { class: 'sub-head' }, `切回路由模式并使用「${PROTO_LBL[activeQuickMode] || 'PPPoE 路由拨号'}」`),
          h('span', { class: 'hint' }, `当前光猫正处于桥接模式（${pShort(wm.bridge_port || 'lan1')}）。请先切回路由模式归还桥接网口，即可由本机直接拨号上网。`)),
        renderButton('立即切回路由模式', 'btn-primary', () => openWanModeModal(ctx, 'router', wm, loadAll), { disabled: dis })));
    } else {
      // Direct 1-screen inline configuration for Primary WAN ('wan')
      const initDev = primaryLine
        ? splitDevVlan(primaryLine)
        : { base: (wm?.wan_base_device || phys[0] || 'pon').split('.')[0], vlan: Number(wm?.wan_vlan || 0) };
      const devIn = mkIn(initDev.base || 'pon', 'pon / lan5 / usb0', dis);
      const vlanIn = mkIn(initDev.vlan > 0 ? initDev.vlan : '', '如 41（无 VLAN 留空）', dis, { type: 'number', min: 0, max: 4094 });
      const userIn = mkIn(primaryLine?.username || wm?.wan_username || '', '运营商宽带账号', dis);
      const hasPass = Boolean(primaryLine?.username || wm?.has_wan_password);
      const passIn = h('input', { class: 'input mono', type: 'password', disabled: dis, placeholder: hasPass ? '已保存密码（留空保持不变）' : '输入宽带拨号密码' });
      const v6Sel = renderSelect(V6_MODES, String(primaryLine?.ipv6 || 'auto'), { disabled: dis });
      const ipIn = mkIn(primaryLine?.ip || primaryLine?.ipaddr || '', '如 192.168.1.2', dis);
      const maskIn = mkIn(primaryLine?.netmask || '255.255.255.0', '255.255.255.0', dis);
      const gwIn = mkIn(primaryLine?.gateway || '', '如 192.168.1.1', dis);
      const qErrHost = h('div', null);
      const qSaveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: dis },
        activeQuickMode === 'pppoe' ? '保存并立即拨号' : `保存${PROTO_LBL[activeQuickMode]}设置`);

      const fieldsGrid = activeQuickMode === 'pppoe'
        ? h('div', { class: 'form-grid' },
            renderField('宽带账号', userIn),
            renderField('宽带密码', h('div', { class: 'input-action-row' }, passIn, renderPasswordToggle(passIn, 'btn btn-sm'))),
            renderField('上联物理口', devIn),
            renderField('宽带 VLAN ID', vlanIn),
            renderField('IPv6 双栈协议', v6Sel))
        : activeQuickMode === 'static'
          ? h('div', { class: 'form-grid' },
              renderField('静态 IPv4 地址', ipIn),
              renderField('子网掩码', maskIn),
              renderField('默认网关', gwIn),
              renderField('上联物理口', devIn),
              renderField('宽带 VLAN ID', vlanIn))
          : h('div', { class: 'form-grid' },
              renderField('上联物理口', devIn, '默认主光口 pon，也可填 lan5 / usb0'),
              renderField('宽带 VLAN ID', vlanIn, '光猫改路由常见如 41，无要求留空'),
              renderField('IPv6 双栈协议', v6Sel));

      const quickForm = h('form', {
        class: 'stack',
        onInput: () => { quickFormDirty = true; },
        onChange: () => { quickFormDirty = true; },
        onSubmit: async (ev) => {
          ev.preventDefault();
          clearEl(qErrHost);
          const fail = (t, m) => qErrHost.appendChild(renderAlert('warn', t, m));
          const targetId = primaryLine?.logical_wan_id || 'wan';
          const base = devIn.value.trim() || 'pon';
          const vid = vlanIn.value.trim() === '' ? 0 : Number(vlanIn.value);
          if (!Number.isInteger(vid) || vid < 0 || vid > 4094) return fail('VLAN 无效', '须为 0–4094 整数或留空。');
          if (activeQuickMode === 'pppoe' && !userIn.value.trim()) return fail('缺少宽带账号', 'PPPoE 路由拨号请填写宽带账号。');
          if (activeQuickMode === 'static') {
            if (!IPV4_RE.test(ipIn.value.trim())) return fail('IPv4 地址无效', '请填写合法的静态 IPv4 地址。');
            if (maskIn.value.trim() && !IPV4_RE.test(maskIn.value.trim())) return fail('子网掩码无效', '请填写合法的子网掩码。');
            if (gwIn.value.trim() && !IPV4_RE.test(gwIn.value.trim())) return fail('默认网关无效', '请填写合法的默认网关地址。');
          }
          const payload = {
            action: primaryLine ? 'save' : 'create',
            name: targetId,
            logical_wan_id: targetId,
            proto: activeQuickMode,
            device: vid > 0 && !base.includes('.') ? `${base}.${vid}` : base,
            lower_device: base,
            vlan_id: vid,
            metric: primaryLine?.metric ?? 10,
          };
          if (!primaryLine) { payload.auto = true; payload.zone = 'wan'; }
          if (activeQuickMode === 'pppoe') {
            payload.username = userIn.value.trim();
            if (passIn.value) payload.password = passIn.value;
            payload.ipv6 = v6Sel.value;
            if (primaryLine?.keepalive) payload.keepalive = primaryLine.keepalive;
          } else if (activeQuickMode === 'dhcp') {
            payload.ipv6 = v6Sel.value;
          } else if (activeQuickMode === 'static') {
            payload.ipaddr = ipIn.value.trim();
            if (maskIn.value.trim()) payload.netmask = maskIn.value.trim();
            payload.gateway = gwIn.value.trim();
          }
          qSaveBtn.disabled = true;
          qSaveBtn.textContent = '保存中…';
          try {
            await ctx.api.post('/api/wan/multiwan', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
            quickFormDirty = false;
            selectedModeOverride = null;
            ctx.store.toast(`主宽带（${PROTO_LBL[activeQuickMode]}）已保存并应用`, 'ok');
            await loadAll();
          } catch (e) {
            qErrHost.appendChild(renderErrorBox('保存主宽带失败', e));
            qSaveBtn.disabled = dis;
            qSaveBtn.textContent = activeQuickMode === 'pppoe' ? '保存并立即拨号' : `保存${PROTO_LBL[activeQuickMode]}设置`;
          }
        },
      },
      qErrHost,
      fieldsGrid,
      h('div', { class: 'spread' },
        h('span', { class: 'hint' }, primaryLine && lineIp(primaryLine)
          ? `主线路 ${primaryLine.logical_wan_id.toUpperCase()} 当前公网/上联地址：${lineIp(primaryLine)}`
          : '填写运营商宽带信息后一键保存生效，支持双栈 IPv4 / IPv6 自动获取'),
        qSaveBtn));
      panelBody.appendChild(quickForm);
    }

    return renderCard(
      mkHead('上网拨号模式', statusBadge, modeActionBtns),
      h('div', { class: 'stack' }, modeTabsBar, panelBody)
    );
  }

  function renderDial(host) {
    if (multiErr && !wm) { host.appendChild(renderErrorBox('无法读取宽带线路', multiErr, loadAll)); return; }
    const lines = dialLines(multi), phys = (multi?.physical_wan_ports || []).filter(Boolean), ids = lines.map((l) => l.logical_wan_id).filter(Boolean);

    host.appendChild(renderTopModeSwitcherCard(lines, phys));
    if (multiErr) { host.appendChild(renderErrorBox('无法读取多线宽带列表', multiErr, loadAll)); return; }

    const sts = lines.map((l) => lineStatus(l, redialing.has(l.logical_wan_id)));
    const onCnt = sts.filter((s) => s.online).length, errCnt = sts.filter((s) => s.errors.length && !s.online).length;
    const pIdx = lines.findIndex((_, i) => sts[i].online), pLine = pIdx >= 0 ? lines[pIdx] : lines[0] || null;
    const pIp = pLine ? lineIp(pLine) : '';

    host.appendChild(h('div', { class: 'flat-metrics-3 grid-3', style: { gap: '12px' } },
      renderStatTile('在线宽带线路', `${onCnt} / ${lines.length}`, errCnt ? `${errCnt} 条拨号异常` : onCnt ? '主宽带转发正常' : '等待拨号建链', errCnt ? 'danger' : onCnt ? 'ok' : 'neutral'),
      renderStatTile('主出口地址', pIp || '--', pLine ? `${pLine.logical_wan_id.toUpperCase()}${Number(pLine.uptime || 0) > 0 ? ` · 在线 ${fmtDuration(pLine.uptime)}` : ''}` : '暂无活跃线路', pIp ? 'info' : 'neutral'),
      renderStatTile('物理上联与多线策略', phys.length ? phys.join(', ').toUpperCase() : 'PON 光口', pol?.enabled ? '已启用多线负载均衡 / 分流' : '单线直通 · 支持多 VLAN 多拨与 USB 备线', pol?.enabled ? 'ok' : 'info')));

    if (subRoute === 'usb') host.appendChild(renderAlert('info', 'USB 移动网卡 / 手机应急共享', '插入 USB 网卡或开启手机 USB 网络共享后，点击下方「+ 新增线路」绑定 usb0（动态 IP）即可作为应急宽带。'));

    const errLines = lines.map((l, i) => ({ l, s: sts[i] })).filter(({ s }) => s.errors.length && !s.online);
    if (errLines.length) {
      host.appendChild(h('div', { class: 'alert alert-danger' },
        h('div', { class: 'spread', style: { gap: '10px' } },
          h('div', null, h('strong', { class: 'alert-title' }, `${errLines.length} 条宽带线路拨号异常`),
            h('div', { class: 'alert-body' }, errLines.map(({ l, s }) => `${l.logical_wan_id.toUpperCase()}：${s.errors[0].label}`).join(' ｜ '))),
          renderButton('查看拨号日志', 'btn-sm btn-danger', () => openDialLogModal(ctx, errLines[0].l.logical_wan_id)))));
    }

    host.appendChild(renderCard(
      mkHead(`宽带线路列表 (${lines.length})`, renderBadge(errCnt ? 'danger' : onCnt ? 'ok' : 'muted', errCnt ? `${errCnt} 异常` : `${onCnt} 在线`),
        h('div', { class: 'row', style: { gap: '8px' } },
          lines.length >= 2 ? renderButton('配置多线负载均衡 →', '', () => { tab = 'balance'; drawSlot(); }) : null,
          renderButton('+ 新增线路', 'btn-primary', () => openLineModal(ctx, { mode: 'create', line: null, physPorts: phys, existingIds: ids, onSaved: loadAll }), { disabled: dis }))),
      renderDataTable([
        { key: 'logical_wan_id', label: '线路与账号', render: (r) => h('div', { class: 'stack', style: { gap: '2px' } }, h('strong', { class: 'mono' }, r.logical_wan_id.toUpperCase()), r.username ? h('span', { class: 'mono hint' }, r.username) : null) },
        { key: 'proto', label: '协议与上联口', render: (r) => h('div', { class: 'stack', style: { gap: '3px' } }, h('div', { class: 'row', style: { gap: '6px' } }, renderBadge('info', (r.proto || 'dhcp').toUpperCase()), r.vlan_id > 0 ? renderBadge('muted', `VLAN ${r.vlan_id}`) : null), h('span', { class: 'mono hint' }, r.device || '--')) },
        { key: 'ip', label: '出口 IP 地址', render: (r) => h('div', { class: 'stack', style: { gap: '2px' } }, h('span', { class: 'mono', style: { fontWeight: '620' } }, lineIp(r) || '--'), Number(r.uptime || 0) > 0 ? h('span', { class: 'mono hint' }, fmtDuration(r.uptime)) : r.gateway ? h('span', { class: 'mono hint' }, `网关 ${r.gateway}`) : null) },
        { key: 'metric', label: '优先级', mono: true, render: (r) => `跃点 ${r.metric ?? 10}` },
        { key: 'st', label: '状态', render: (r) => { const s = lineStatus(r, redialing.has(r.logical_wan_id)); return h('div', { class: 'stack', style: { gap: '3px', alignItems: 'flex-start' } }, renderBadge(s.tone, s.label), s.detail ? h('span', { class: 'hint', style: { color: s.tone === 'danger' ? 'var(--red)' : 'var(--muted)' } }, s.detail) : null); } },
        {
          key: 'ops', label: '操作', align: 'right',
          render: (r) => {
            const busy = redialing.has(r.logical_wan_id);
            const rb = renderButton(busy ? '重拨中…' : '重拨', '', () => redial(r, rb), { disabled: dis || busy });
            return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px', flexWrap: 'wrap' } },
              rb,
              renderButton('日志', '', () => openDialLogModal(ctx, r.logical_wan_id)),
              renderButton('编辑', '', () => openLineModal(ctx, { mode: 'edit', line: r, physPorts: phys, existingIds: ids, onSaved: loadAll }), { disabled: dis }),
              r.logical_wan_id !== 'wan'
                ? renderButton('删除', 'btn-danger', () => openConfirmModal(ctx, {
                    title: `移除线路 · ${r.logical_wan_id.toUpperCase()}`, summary: `确认移除宽带线路「${r.logical_wan_id.toUpperCase()}」？`, detail: '移除后将自动更新默认路由与多线策略。', confirmLabel: '确认移除', danger: true,
                    onConfirm: async () => {
                      try { await ctx.api.post('/api/wan/multiwan', { action: 'delete', name: r.logical_wan_id, logical_wan_id: r.logical_wan_id }, { timeoutMs: WAN_WRITE_TIMEOUT_MS }); ctx.store.toast(`已移除 ${r.logical_wan_id.toUpperCase()}`, 'warn'); await loadAll(); }
                      catch (e) { ctx.store.toast(`移除失败：${e?.message || e}`, 'danger'); }
                    },
                  }), { disabled: dis })
                : null);
          },
        },
      ], lines, '暂无宽带线路，可直接在上方填写主宽带或点击「+ 新增线路」创建。'),
      h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
        h('span', null, dis ? '只读回放已锁定修改' : '支持单光口多 VLAN 多拨、LAN 口第二宽带或 USB 应急备线并发接入'),
        renderButton('查看全部拨号日志', 'btn-sm', () => openDialLogModal(ctx)))));
  }

  function renderBalance(host) {
    if (polErr) { host.appendChild(renderErrorBox('无法读取多线分流策略', polErr, loadAll)); return; }
    const p = pol || {}, wans = wanListOf(), lines = dialLines(multi), phys = (multi?.physical_wan_ports || []).filter(Boolean);
    const ids = lines.map((l) => l.logical_wan_id).filter(Boolean);
    const ispWanOpts = [['', '跟随默认权重出口'], ...wans.map((w) => [w.iface, `${w.iface.toUpperCase()}（${w.up ? '在线' : '离线'}）`])];

    if (wans.length < 2) {
      host.appendChild(h('div', { class: 'alert alert-info' },
        h('div', { class: 'spread', style: { gap: '10px' } },
          h('div', null, h('strong', { class: 'alert-title' }, `当前已接入 ${wans.length} 条宽带线路`), h('div', { class: 'alert-body' }, '新增第 2 条宽带线路后，即可启用双宽带带宽叠加、故障自动切换或运营商定向分流。')),
          renderButton('+ 新增第 2 条线路', 'btn-primary', () => openLineModal(ctx, { mode: 'create', line: null, physPorts: phys, existingIds: ids, onSaved: loadAll }), { disabled: dis }))));
    }

    const enChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(p.enabled), disabled: dis });
    const stickyChk = h('input', { type: 'checkbox', checked: p.sticky_hash !== false, disabled: dis });
    let curMode = MWAN_MODES.some(([id]) => id === p.mode) ? p.mode : 'failover';
    const wVals = new Map(wans.map((w) => [w.iface, Math.max(1, Math.min(100, Math.round(Number(p.weights?.[w.iface] ?? w.weight ?? 1) || 1)))]));
    const ispById = new Map((p.isps || []).map((it) => [String(it.id), it]));
    const ispVals = new Map(ISPS.map(([id]) => { const sv = p.isp_routes?.[id] ?? ispById.get(id)?.wan_iface ?? ''; return [id, wans.some((w) => w.iface === sv) ? sv : '']; }));
    const modeBody = h('div', { class: 'stack', style: { gap: '14px' } }), modeBtns = new Map();

    const mkWeights = () => {
      if (!wans.length) return h('div', { class: 'empty-box' }, '暂无可用宽带线路');
      const bar = h('div', { class: 'mwan-split-bar' });
      const pcts = new Map();
      const sync = () => {
        clearEl(bar);
        const tot = wans.reduce((a, w) => a + (wVals.get(w.iface) || 1), 0);
        wans.forEach((w, i) => {
          const v = wVals.get(w.iface) || 1, pc = tot ? Math.round((v / tot) * 100) : 0;
          bar.appendChild(h('div', { class: 'mwan-split-seg mono t-micro', style: { flex: String(v), background: BAR_COLS[i % BAR_COLS.length] } }, pc >= 16 ? `${w.iface.toUpperCase()} ${pc}%` : ''));
          if (pcts.has(w.iface)) pcts.get(w.iface).textContent = `${pc}%`;
        });
      };
      const rows = wans.map((w, i) => {
        const col = BAR_COLS[i % BAR_COLS.length], pc = h('span', { class: 'mono t-sub mwan-pct' }, '');
        pcts.set(w.iface, pc);
        const rng = h('input', { type: 'range', class: 'mwan-range', min: 1, max: 100, value: String(wVals.get(w.iface)), disabled: dis, style: { accentColor: col } });
        const num = mkIn(wVals.get(w.iface), '1', dis, { type: 'number', min: 1, max: 100, class: 'input mono mwan-weight-num' });
        const upd = (v) => { const c = Math.max(1, Math.min(100, Math.round(Number(v) || 1))); wVals.set(w.iface, c); rng.value = num.value = String(c); sync(); };
        rng.addEventListener('input', () => upd(rng.value)); num.addEventListener('change', () => upd(num.value));
        return h('div', { class: 'metric-cell mwan-weight-row' },
          h('div', { class: 'spread' },
            h('div', { class: 'row' },
              h('span', { class: 'mwan-dot', style: { background: col } }),
              h('strong', { class: 'mono t-body' }, w.iface.toUpperCase()), renderBadge(w.up ? 'ok' : 'muted', w.up ? '在线' : '离线', w.up),
              w.ip ? h('span', { class: 'mono hint' }, w.ip) : null), pc),
          h('div', { class: 'mwan-slider-row' }, rng, num));
      });
      sync();
      return h('div', { class: 'stack wan-tight-stack' }, bar, ...rows);
    };

    const drawMode = () => {
      clearEl(modeBody);
      for (const [id, b] of modeBtns) { b.className = `forge-opt iface-choice${id === curMode ? ' is-on' : ''}`; b.setAttribute('aria-pressed', String(id === curMode)); }
      if (curMode === 'weighted_balance') {
        modeBody.appendChild(h('div', { class: 'field' }, h('label', null, '各线路带宽流量分配权重'), mkWeights()));
        modeBody.appendChild(renderSwitchRow('源终端出口会话保持（推荐）', '同一终端访问网银、支付或游戏对局时固定走同一出口，防止IP跳变掉线', stickyChk));
      } else if (curMode === 'isp_routing') {
        const totIspPkts = ISPS.reduce((acc, [id]) => acc + Number(ispById.get(id)?.packets || 0), 0);
        modeBody.appendChild(h('div', { class: 'dual-panel-grid' },
          h('div', { class: 'stack' },
            h('strong', { class: 'sub-head' }, '四大运营商目标地址库定向出口'),
            h('div', { class: 'grid-2' }, ...ISPS.map(([id, t, c]) => {
              const info = ispById.get(id) || {}, pk = Number(info.packets || 0), by = Number(info.bytes || 0);
              const hitPct = totIspPkts > 0 ? Math.min(100, (pk / totIspPkts) * 100) : 0;
              return h('div', { class: 'metric-cell mwan-isp-card' },
                h('div', { class: 'spread' },
                  h('div', { class: 'row' }, h('strong', { class: 't-sub' }, t), h('span', { class: 'mono hint' }, c)),
                  h('div', { class: 'row' }, renderBadge('muted', `${Number(info.cidr_count || 0)} 段`), pk > 0 ? renderBadge('ok', `命中 ${pk}${by > 0 ? ` · ${fmtBytes(by)}` : ''}`) : null)),
                totIspPkts > 0 ? h('div', { class: 'meter-track' }, h('i', { class: 'is-info', style: { width: `${hitPct.toFixed(1)}%` } })) : null,
                renderSelect(ispWanOpts, ispVals.get(id) || '', { disabled: dis, onChange: (e) => ispVals.set(id, e.target.value) }, (v) => v.toUpperCase()));
            }))),
          h('div', { class: 'soft-panel stack' },
            h('strong', { class: 'sub-head' }, '其他海外 / 未归属目标兜底分流权重'),
            mkWeights(),
            renderSwitchRow('源终端出口会话保持', '保持同一设备的 HTTPS 与游戏长连接出口稳定', stickyChk))));
      } else {
        const sorted = [...wans].sort((a, b) => Number(a.metric ?? 10) - Number(b.metric ?? 10));
        modeBody.appendChild(h('div', { class: 'stack wan-tight-stack' },
          h('label', { class: 't-caption t-muted' }, '主备切换顺序（按线路跃点数升序排列）'),
          ...(sorted.length
            ? sorted.map((w, i) => h('div', { class: 'metric-cell mwan-failover-row' },
                h('div', { class: 'spread' },
                  h('div', { class: 'row' }, renderBadge(i === 0 ? 'info' : 'muted', i === 0 ? '主宽带' : `备用线 ${i}`), h('strong', { class: 'mono' }, w.iface.toUpperCase()), w.ip ? h('span', { class: 'mono hint' }, w.ip) : null),
                  h('div', { class: 'row' }, h('span', { class: 'mono hint' }, `跃点 ${w.metric ?? 10}`), renderBadge(w.up ? 'ok' : 'muted', w.up ? '在线' : '离线', w.up)))))
            : [h('div', { class: 'empty-box' }, '暂无可用宽带线路')])));
      }
    };

    const modeGrid = h('div', { class: 'grid-3', style: { gap: '10px' } }, ...MWAN_MODES.map(([id, t, d]) => {
      const b = mkChoice(false, dis, () => { curMode = id; drawMode(); }, t, d);
      modeBtns.set(id, b);
      return b;
    }));
    const saveB = renderButton('保存多线策略', 'btn-primary', () => {
      const payload = { action: 'save', enabled: enChk.checked, mode: curMode, sticky_hash: stickyChk.checked, weights: Object.fromEntries(wVals) };
      if (curMode === 'isp_routing') payload.isp_routes = Object.fromEntries(ispVals);
      postPolicy(ctx, payload,
        enChk.checked ? '多线负载均衡策略已保存生效' : '多线分流已关闭', loadAll, saveB);
    }, { disabled: dis });
    drawMode();

    host.appendChild(renderCard(
      mkHead('多线负载均衡与运营商分流', renderBadge(p.nft_active ? 'ok' : p.enabled ? 'warn' : 'muted', p.nft_active ? '策略已生效' : p.enabled ? '待激活' : '未启用'), saveB),
      h('div', { class: 'stack', style: { gap: '16px' } },
        renderSwitchRow('启用多线负载均衡与故障切换', '开启后按下方所选调度模式在多条宽带之间自动选路与故障容灾', enChk),
        h('div', { class: 'field' }, h('label', null, '多线调度模式'), modeGrid),
        modeBody)));
  }

  function renderRoutes(host) {
    if (polErr) { host.appendChild(renderErrorBox('无法读取自定义策略路由', polErr, loadAll)); return; }
    const p = pol || {}, wans = wanListOf();
    const wanOpts = wans.map((w) => [w.iface, `${w.iface.toUpperCase()}（${w.up ? '在线' : '离线'}）`]);
    const routes = Array.isArray(p.custom_routes) ? p.custom_routes : [];

    if (!p.enabled) {
      const enB = renderButton('开启多线分流总开关', 'btn-primary', () => postPolicy(ctx, { action: 'save', enabled: true }, '多线分流已开启', loadAll, enB), { disabled: dis });
      host.appendChild(h('div', { class: 'alert alert-warn' },
        h('div', { class: 'spread', style: { gap: '10px' } },
          h('div', null, h('strong', { class: 'alert-title' }, '多线分流总开关当前未开启'), h('div', { class: 'alert-body' }, '开启总开关后，下方自定义源终端或目标域名分流规则将立即生效。')), enB)));
    }

    host.appendChild(renderCard(
      mkHead(`自定义策略路由规则 (${routes.length})`, renderBadge(p.nft_active ? 'ok' : p.enabled ? 'warn' : 'muted', p.nft_active ? '规则生效中' : p.enabled ? '待激活' : '总开关未开'),
        renderButton('+ 新增分流规则', 'btn-primary', () => openRouteModal(ctx, wanOpts, null, loadAll), { disabled: dis || !wanOpts.length })),
      renderDataTable([
        { key: 'name', label: '规则名称', render: (r) => h('strong', null, r.name || '--') },
        { key: 'src_cidr', label: '源终端 / 网段', mono: true, render: (r) => r.src_cidr || h('span', { class: 'hint' }, '全部内网终端') },
        { key: 'value', label: '匹配目标', render: (r) => h('div', { class: 'row' }, renderBadge(r.match_type === 'domain' ? 'info' : 'muted', r.match_type === 'domain' ? '域名' : 'CIDR'), h('span', { class: 'mono t-caption wan-break' }, r.value || '--')) },
        { key: 'wan_iface', label: '指定出口', render: (r) => renderBadge('ok', String(r.wan_iface || 'wan').toUpperCase()) },
        {
          key: 'enabled', label: '启用',
          render: (r) => h('input', {
            type: 'checkbox', class: 'apple-switch', checked: r.enabled !== false, disabled: dis,
            onChange: async (e) => {
              const body = { action: 'save_custom_route', id: r.id, name: r.name, match_type: r.match_type || 'cidr', value: r.value, wan_iface: r.wan_iface, enabled: e.target.checked };
              if (r.src_cidr) body.src_cidr = r.src_cidr;
              if (!(await postPolicy(ctx, body, e.target.checked ? '规则已启用' : '规则已停用', loadAll))) e.target.checked = !e.target.checked;
            },
          }),
        },
        {
          key: 'ops', label: '操作', align: 'right',
          render: (r) => h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
            renderButton('编辑', '', () => openRouteModal(ctx, wanOpts, r, loadAll), { disabled: dis }),
            renderButton('删除', 'btn-danger', () => openConfirmModal(ctx, {
              title: `删除规则 · ${r.name || ''}`, summary: `确认删除「${r.name || r.value}」？`, detail: '删除后匹配该规则的流量将恢复走默认出口策略。', confirmLabel: '确认删除', danger: true,
              onConfirm: () => postPolicy(ctx, { action: 'delete_custom_route', id: r.id }, `已删除「${r.name || ''}」`, loadAll),
            }), { disabled: dis })),
        },
      ], routes, '暂无自定义策略路由，支持按源设备 IP、目标网段或域名指定宽带出口。')));
  }

  const slot = h('div', { class: 'stack' }), tabBtns = new Map();
  function drawSlot() {
    for (const [id, b] of tabBtns) { b.className = `subtab${id === tab ? ' active' : ''}`; b.setAttribute('aria-selected', String(id === tab)); }
    clearEl(slot);
    if (tab === 'dial') renderDial(slot); else if (tab === 'balance') renderBalance(slot); else renderRoutes(slot);
  }
  function draw() {
    quickFormDirty = false;
    clearEl(wrap);
    wrap.appendChild(h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      h('div', { class: 'sym-subtabs subtabs', role: 'tablist' }, ...SUB_TABS.map(([id, l]) => {
        const b = h('button', { type: 'button', role: 'tab', class: `subtab${tab === id ? ' active' : ''}`, 'aria-selected': String(tab === id), onClick: () => { if (tab !== id) { tab = id; drawSlot(); } } }, l);
        tabBtns.set(id, b);
        return b;
      })),
      dis ? renderBadge('info', '只读回放') : null));
    wrap.appendChild(slot);
    drawSlot();
  }

  async function loadAll() {
    const [mR, pR, wR] = await Promise.allSettled([ctx.api.get('/api/wan/multiwan'), ctx.api.get('/api/wan/mwan-policy'), ctx.api.get('/api/wan/mode')]);
    multi = mR.status === 'fulfilled' ? mR.value : null; multiErr = mR.status === 'rejected' ? mR.reason : null;
    pol = pR.status === 'fulfilled' ? pR.value : null; polErr = pR.status === 'rejected' ? pR.reason : null;
    wm = wR.status === 'fulfilled' && wR.value?.mode ? wR.value : null;
    draw();
  }

  const onTxReverted = () => {
    if (wrap.isConnected === false) { wrap._cleanup?.(); return; }
    if (isUserBusyIn(wrap, ctx)) return;
    loadAll();
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('ferro:tx-reverted', onTxReverted);
  }
  wrap._cleanup = () => {
    for (const id of timers.values()) clearTimeout(id);
    timers.clear();
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('ferro:tx-reverted', onTxReverted);
    }
  };
  createAutoRefresh({
    root: wrap,
    ctx,
    event: 'multiwan.delta',
    onData: (d) => {
      if (!d || typeof d !== 'object') return;
      multi = d;
      multiErr = null;
      preserveUiState(wrap, draw);
    },
    intervalMs: 8000,
    shouldPause: () => tab === 'balance' || quickFormDirty || redialing.size > 0,
    onTick: loadAll,
  });

  await loadAll();
  return wrap;
}
