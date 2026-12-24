// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Unified WAN Mode, Multi-WAN Dial, Load Balancing & Policy Routing Console

import {
  h, createAutoRefresh, preserveUiState, fmtBytes, fmtDuration, renderAlert, renderBadge, renderButton, renderCard,
  renderDataTable, renderField, renderModalActions, renderPasswordToggle,
  renderSelect, renderStatTile, renderSwitchRow,
} from '../../lib/ui-kit.js';
import {
  IPV4_RE, WAN_WRITE_TIMEOUT_MS, clearEl, isDialWanLine, isValidIpv4OrCidr,
  mkActionFoot, mkChoice, mkHead, mkIn, openConfirmModal, openDialLogModal,
  parseErrors, renderErrorBox,
} from './common.js';

export { openDialLogModal };

const SUB_TABS = [['dial', '上网方式与拨号'], ['balance', '多线负载与分流'], ['routes', '自定义策略路由']];
const PROTOS = [['pppoe', 'PPPoE 宽带拨号'], ['dhcp', 'DHCP 自动获取'], ['static', '静态 IP']];
const PROTO_LBL = { pppoe: 'PPPoE 拨号', dhcp: 'DHCP 自动获取', static: '静态 IP' };
const V6_MODES = [['auto', '自动协商 (auto)'], ['1', '强制启用 (1)'], ['0', '关闭 (0)']];
const MWAN_MODES = [
  ['failover', '主备切换', '按跃点数优先走主线，断线自动切备线'],
  ['weighted_balance', '权重负载均衡', '按设定带宽比例多线并发分流'],
  ['isp_routing', '运营商智能分流', '电信 / 联通 / 移动 / 教育网定向出口'],
];
const ISPS = [['ct', '中国电信', 'CT'], ['cu', '中国联通', 'CU'], ['cm', '中国移动', 'CM'], ['cernet', '中国教育网', 'CERNET']];
const BRIDGE_VLANS = [
  ['untag', '光猫解 VLAN，下级主路由直接拨号（推荐）', '下级主路由直接填账号密码拨号，无需再设 VLAN。'],
  ['passthrough', '全 VLAN 透传', '保留原 VLAN 标签，由下级主路由自行拆分。'],
];
const BAR_COLS = ['var(--blue)', 'var(--green)', 'var(--amber)', '#8b5cf6', '#06b6d4', '#ec4899'];
const LINE_RE = /^wan[a-z0-9_]{0,12}$/i;
const KA_RE = /^\d+(\s+\d+)?$/;
const DOM_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const pLabel = (p) => (p === 'lan1' ? 'LAN1（2.5G 电口/SFP 复用）' : String(p || 'lan1').toUpperCase());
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
  if (redialing || line?.pending === true) return { tone: 'info', label: '拨号中…', detail: carrier ? '物理已联通，等待地址' : '正在建链', errors, online: false, pending: true };
  if (errors.length && !online) return { tone: 'danger', label: '拨号失败', detail: errors[0].label, errors, online: false, pending: false };
  if (online) return { tone: 'ok', label: '已连接', detail: Number(line?.uptime || 0) > 0 ? `运行 ${fmtDuration(line.uptime)}` : '', errors, online: true, pending: false };
  if (carrier) return { tone: 'warn', label: '物理在线 · 未拨通', detail: '物理已联通，尚未获取 IP', errors, online: false, pending: false };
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
    body.appendChild(renderAlert('warn', '切换前请核对网线连接',
      `选中的桥接网口会立即移出 br-lan，请勿把当前管理电脑插在该口上。其余 LAN 口与 Wi-Fi 仍可通过 ${lanIp} 管理；原宽带凭据将保留。`));
    body.appendChild(renderField('桥接出口（接下级主路由 WAN）', renderSelect(avail.length ? avail.map((p) => [p, pLabel(p)]) : [['', '无可用物理 LAN 口']], bPort, { disabled: dis || !avail.length, onChange: (e) => { bPort = e.target.value; } })));
    const vWrap = h('div', { class: 'stack', style: { gap: '8px' } });
    const drawV = () => { clearEl(vWrap); for (const [id, t, d] of BRIDGE_VLANS) vWrap.appendChild(mkChoice(bVlan === id, dis, () => { bVlan = id; drawV(); }, t, d, '已选')); };
    drawV();
    body.appendChild(renderField('VLAN 处理方式', vWrap));
  } else {
    body.appendChild(renderAlert('info', '切回路由模式', `将关闭桥接、把 ${pShort(wm.bridge_port || 'lan1')} 归还 br-lan 并恢复本机拨号。`));
    body.appendChild(h('dl', { class: 'kv-list' },
      h('dt', null, '恢复协议'), h('dd', null, PROTO_LBL[wm.wan_proto] || wm.wan_proto || 'PPPoE 拨号'),
      h('dt', null, '保留账号'), h('dd', { class: 'mono' }, wm.wan_username || '未填写'),
      h('dt', null, '宽带密码'), h('dd', null, wm.has_wan_password ? '已保留' : '未设置'),
      h('dt', null, '上联设备'), h('dd', { class: 'mono' }, `${wm.wan_device || 'pon'}${Number(wm.wan_vlan) > 0 ? ` (VLAN ${wm.wan_vlan})` : ''}`),
      h('dt', null, '归还网口'), h('dd', { class: 'mono' }, `${pShort(wm.bridge_port || 'lan1')} → br-lan`)));
  }

  ctx.store.openModal(toBr ? '切换为光猫桥接模式' : '切回路由模式', body, mkActionFoot(ctx, {
    label: toBr ? '确认切换为桥接' : '确认切回路由', busyLabel: '切换中…', cls: toBr ? 'btn btn-danger' : 'btn btn-primary',
    dis, errHost, errTitle: '切换失败',
    run: async () => {
      if (toBr && !bPort) { errHost.appendChild(renderAlert('warn', '无可用网口', '当前 br-lan 中没有可移作桥接的物理 LAN 口。')); return false; }
      const res = await ctx.api.post('/api/wan/mode', toBr ? { mode: 'bridge', bridge_port: bPort, bridge_vlan_mode: bVlan } : { mode: 'router' }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
      if (res?.ok === false || res?.error) throw new Error(res.message || res.error || '切换失败');
      ctx.store.closeModal();
      const baseMsg = toBr ? `已切换为桥接模式（${pShort(bPort)}）` : '已切回路由模式';
      if (res?.confirm_required === true || (res?.tx_id && res?.confirmed !== true && res?.confirm_required !== false)) {
        const raw = res.deadline_remaining_s ?? res.rollback_timeout_s;
        const rem = raw != null && raw !== '' && Number.isFinite(Number(raw)) ? Math.max(0, Math.round(Number(raw))) : 90;
        const txId = String(res.tx_id || '').trim();
        const txKind = String(res.tx_kind || 'net_tx').trim() || 'net_tx';
        ctx.store.setState?.({ txStatus: { tx_id: txId, tx_kind: txKind, phase: 'pending_confirm', state: 'applied', deadline_remaining_s: rem } });
        ctx.store.toast(`${baseMsg}，请在 ${rem} 秒内点击顶部横幅确认保留，超时将自动恢复`, 'warn', 8000);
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
  const userIn = mkIn(line?.username || '', '宽带拨号账号', dis);
  const passIn = h('input', { class: 'input mono', type: 'password', style: { flex: '1', minWidth: '0' }, disabled: dis, placeholder: isEdit ? '留空保持原密码' : '宽带拨号密码' });
  const kaIn = mkIn(line?.keepalive || '', '如 6 30（留空清除）', dis);
  const v6Sel = renderSelect(V6_MODES, String(line?.ipv6 || 'auto'), { disabled: dis });
  const ipIn = mkIn(line?.ip || line?.ipaddr || '', '192.168.1.2', dis);
  const maskIn = mkIn(line?.netmask || (initProto === 'static' ? '255.255.255.0' : ''), '255.255.255.0', dis);
  const gwIn = mkIn(line?.gateway || '', '192.168.1.1', dis);

  const pppoeBox = h('div', { class: 'form-grid' },
    renderField('宽带账号', userIn),
    renderField('宽带密码', h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, passIn, renderPasswordToggle(passIn, 'btn btn-sm'))),
    renderField('LCP 保活', kaIn, '失败次数 间隔秒'),
    renderField('IPv6 协商', v6Sel));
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
      renderField('线路名称', nameIn), renderField('拨号协议', protoSel),
      renderField('物理接口', devIn), renderField('VLAN ID', vlanIn),
      renderField('路由跃点 (Metric)', metricIn, '越小主备优先级越高；负载均衡权重在「多线负载与分流」调整')),
    h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, h('span', { class: 'hint' }, '快捷：'),
      ...quickDevs.map((d) => renderButton(d, 'btn-sm', () => { devIn.value = d; syncDev(); }, { disabled: dis }))),
    pppoeBox, staticBox,
    h('div', { class: 'switch-row' }, h('span', { class: 'hint' }, '绑定逻辑设备（归属 WAN 区域）'), devPre));

  ctx.store.openModal(isEdit ? `编辑线路 · ${line.logical_wan_id.toUpperCase()}` : '新增宽带线路', body, mkActionFoot(ctx, {
    label: isEdit ? '保存修改' : '创建线路', dis, errHost, errTitle: '保存线路失败',
    run: async () => {
      const fail = (t, m) => { errHost.appendChild(renderAlert('warn', t, m)); return false; };
      const nm = nameIn.value.trim(), base = devIn.value.trim(), proto = protoSel.value;
      const vid = vlanIn.value.trim() === '' ? 0 : Number(vlanIn.value), metric = Number(metricIn.value || 10);
      if (!nm || !LINE_RE.test(nm)) return fail('名称无效', '须以 wan 开头（如 wan2）。');
      if (!isEdit && existingIds.some((id) => id.toLowerCase() === nm.toLowerCase())) return fail('名称重复', `线路 ${nm} 已存在。`);
      if (!base) return fail('缺少物理接口', '请填写物理绑定设备。');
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
  const nameIn = mkIn(route?.name || '', '如：书房 PC 走电信', dis, { class: 'input' });
  const srcIn = mkIn(route?.src_cidr || '', '可选，如 192.168.10.50 或 192.168.10.0/24', dis);
  const typeSel = renderSelect([['cidr', '目标 IP / 网段 (CIDR)'], ['domain', '目标域名 (Domain)']], route?.match_type || 'cidr', { disabled: dis });
  const valIn = mkIn(route?.value || '', (route?.match_type || 'cidr') === 'domain' ? 'example.com' : '1.2.3.0/24（填源 IP 时留空匹配全部）', dis);
  const wanSel = renderSelect(wanOpts, route?.wan_iface || wanOpts[0]?.[0] || 'wan', { disabled: dis }, (v) => v.toUpperCase());
  const enChk = h('input', { type: 'checkbox', checked: route ? route.enabled !== false : true, disabled: dis });
  typeSel.addEventListener('change', () => { valIn.placeholder = typeSel.value === 'domain' ? 'example.com' : '1.2.3.0/24（填源 IP 时留空匹配全部）'; });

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
      h('div', { class: 'form-grid' }, renderField('目标类型', typeSel), renderField('指定出口', wanSel)),
      renderField('目标地址 / 域名', valIn, '多个目标用英文逗号分隔'),
      renderSwitchRow('启用该规则', '命中流量按此规则定向转发', enChk)),
    renderModalActions(ctx, go));
}

export async function renderMultiwanTab(ctx, subRoute = '') {
  const wrap = h('div', { class: 'stack' });
  const dis = ctx.api.isReplayMode();
  const redialing = new Set(), timers = new Map();
  let tab = subRoute === 'routes' ? 'routes' : subRoute === 'balance' ? 'balance' : 'dial';
  let multi = null, multiErr = null, pol = null, polErr = null, wm = null;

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
      ctx.store.toast(`已触发 ${id.toUpperCase()} 重拨，正在监测…`, 'info');
      multi = await ctx.api.get('/api/wan/multiwan');
      const c = checkConv(dialLines(multi).find((l) => l.logical_wan_id === id), prev);
      if (c.done) {
        redialing.delete(id); draw();
        ctx.store.toast(c.ok ? `线路 ${id.toUpperCase()} 重拨成功${c.ip ? `（${c.ip}）` : ''}` : `拨号失败：${c.error}`, c.ok ? 'ok' : 'danger');
      } else { draw(); pollRedial(id, prev, 1); }
    } catch (e) { redialing.delete(id); ctx.store.toast(`重拨失败：${e?.message || e}`, 'danger'); draw(); }
  }

  function renderDial(host) {
    if (wm) {
      const isBr = wm.mode === 'bridge', protoL = PROTO_LBL[wm.wan_proto] || String(wm.wan_proto || 'PPPoE').toUpperCase();
      const upDev = isBr ? (wm.bridge_upstream || (wm.bridge_vlan_mode === 'passthrough' ? (wm.wan_base_device || 'pon') : (wm.wan_device || 'pon'))) : (wm.wan_device || 'pon');
      host.appendChild(h('section', { class: 'card wan-mode-card' },
        h('div', { class: 'spread', style: { gap: '12px', flexWrap: 'wrap' } },
          h('div', { class: 'stack', style: { gap: '4px', minWidth: '0', flex: '1 1 260px' } },
            h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
              h('strong', { style: { fontSize: '15px' } }, '上网工作模式'),
              renderBadge(isBr ? 'info' : 'ok', isBr ? '光猫桥接' : `路由 · ${protoL}`)),
            h('div', { class: 'hint' }, isBr
              ? `桥接通道 ${upDev} ↔ ${pShort(wm.bridge_port || 'lan1')} · 管理地址 ${wm.lan_ip || '192.168.10.1'}`
              : `拨号出口 ${upDev}${wm.wan_username ? ` · 账号 ${wm.wan_username}` : ''}`)),
          h('div', { class: 'row', style: { gap: '8px' } },
            isBr ? renderButton('调整桥接口', 'btn-sm', () => openWanModeModal(ctx, 'bridge', wm, loadAll), { disabled: dis }) : null,
            renderButton(isBr ? '切回路由模式' : '切换为桥接模式', isBr ? 'btn-sm btn-primary' : 'btn-sm', () => openWanModeModal(ctx, isBr ? 'router' : 'bridge', wm, loadAll), { disabled: dis })))));
    }

    if (multiErr) { host.appendChild(renderErrorBox('无法读取宽带线路', multiErr, loadAll)); return; }
    const lines = dialLines(multi), phys = (multi?.physical_wan_ports || []).filter(Boolean), ids = lines.map((l) => l.logical_wan_id).filter(Boolean);
    const sts = lines.map((l) => lineStatus(l, redialing.has(l.logical_wan_id)));
    const onCnt = sts.filter((s) => s.online).length, errCnt = sts.filter((s) => s.errors.length && !s.online).length;
    const pIdx = lines.findIndex((_, i) => sts[i].online), pLine = pIdx >= 0 ? lines[pIdx] : lines[0] || null;
    const pIp = pLine ? lineIp(pLine) : '';

    host.appendChild(h('div', { class: 'grid-3', style: { gap: '12px' } },
      renderStatTile('宽带线路', `${onCnt} / ${lines.length}`, errCnt ? `${errCnt} 条异常` : onCnt ? `${onCnt} 条在线` : '等待拨号', errCnt ? 'danger' : onCnt ? 'ok' : 'neutral'),
      renderStatTile('主出口地址', pIp || '--', pLine ? `${pLine.logical_wan_id.toUpperCase()}${Number(pLine.uptime || 0) > 0 ? ` · ${fmtDuration(pLine.uptime)}` : ''}` : '暂无线路', pIp ? 'info' : 'neutral'),
      renderStatTile('物理上联口', phys.length ? phys.join(', ').toUpperCase() : '未检出', phys.includes('pon') ? '内置光口 · 支持多 VLAN / USB 备线' : '以太网上联 · 支持多拨', phys.length ? 'info' : 'neutral')));

    if (subRoute === 'usb') host.appendChild(renderAlert('info', 'USB 应急宽带', '接入 USB 网卡或手机共享后，点击「+ 新增线路」绑定 usb0（DHCP）即可。'));

    const errLines = lines.map((l, i) => ({ l, s: sts[i] })).filter(({ s }) => s.errors.length && !s.online);
    if (errLines.length) {
      host.appendChild(h('div', { class: 'alert alert-danger' },
        h('div', { class: 'spread', style: { gap: '10px' } },
          h('div', null, h('strong', { class: 'alert-title' }, `${errLines.length} 条线路拨号异常`),
            h('div', { class: 'alert-body' }, errLines.map(({ l, s }) => `${l.logical_wan_id.toUpperCase()}：${s.errors[0].label}`).join(' ｜ '))),
          renderButton('排查拨号日志', 'btn-sm btn-danger', () => openDialLogModal(ctx, errLines[0].l.logical_wan_id)))));
    }

    host.appendChild(renderCard(
      mkHead(`宽带线路 (${lines.length})`, renderBadge(errCnt ? 'danger' : onCnt ? 'ok' : 'muted', errCnt ? `${errCnt} 异常` : `${onCnt} 在线`),
        renderButton('+ 新增线路', 'btn-sm btn-primary', () => openLineModal(ctx, { mode: 'create', line: null, physPorts: phys, existingIds: ids, onSaved: loadAll }), { disabled: dis })),
      renderDataTable([
        { key: 'logical_wan_id', label: '线路与账号', render: (r) => h('div', { class: 'stack', style: { gap: '2px' } }, h('strong', { class: 'mono' }, r.logical_wan_id.toUpperCase()), r.username ? h('span', { class: 'mono hint' }, r.username) : null) },
        { key: 'proto', label: '协议与接口', render: (r) => h('div', { class: 'stack', style: { gap: '3px' } }, h('div', { class: 'row', style: { gap: '6px' } }, renderBadge('info', (r.proto || 'dhcp').toUpperCase()), r.vlan_id > 0 ? renderBadge('muted', `VLAN ${r.vlan_id}`) : null), h('span', { class: 'mono hint' }, r.device || '--')) },
        { key: 'ip', label: '出口地址', render: (r) => h('div', { class: 'stack', style: { gap: '2px' } }, h('span', { class: 'mono', style: { fontWeight: '620' } }, lineIp(r) || '--'), Number(r.uptime || 0) > 0 ? h('span', { class: 'mono hint' }, fmtDuration(r.uptime)) : r.gateway ? h('span', { class: 'mono hint' }, `网关 ${r.gateway}`) : null) },
        { key: 'metric', label: '优先级', mono: true, render: (r) => `跃点 ${r.metric ?? 10}` },
        { key: 'st', label: '状态', render: (r) => { const s = lineStatus(r, redialing.has(r.logical_wan_id)); return h('div', { class: 'stack', style: { gap: '3px', alignItems: 'flex-start' } }, renderBadge(s.tone, s.label), s.detail ? h('span', { class: 'hint', style: { color: s.tone === 'danger' ? 'var(--red)' : 'var(--muted)' } }, s.detail) : null); } },
        {
          key: 'ops', label: '操作', align: 'right',
          render: (r) => {
            const busy = redialing.has(r.logical_wan_id);
            const rb = renderButton(busy ? '重拨中…' : '重拨', 'btn-sm', () => redial(r, rb), { disabled: dis || busy });
            return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px', flexWrap: 'wrap' } },
              rb,
              renderButton('日志', 'btn-sm', () => openDialLogModal(ctx, r.logical_wan_id)),
              renderButton('编辑', 'btn-sm', () => openLineModal(ctx, { mode: 'edit', line: r, physPorts: phys, existingIds: ids, onSaved: loadAll }), { disabled: dis }),
              r.logical_wan_id !== 'wan'
                ? renderButton('删除', 'btn-sm btn-danger', () => openConfirmModal(ctx, {
                    title: `移除线路 · ${r.logical_wan_id.toUpperCase()}`, summary: `确认移除宽带线路「${r.logical_wan_id.toUpperCase()}」？`, detail: '操作后将重载路由表。', confirmLabel: '确认移除', danger: true,
                    onConfirm: async () => {
                      try { await ctx.api.post('/api/wan/multiwan', { action: 'delete', name: r.logical_wan_id, logical_wan_id: r.logical_wan_id }, { timeoutMs: WAN_WRITE_TIMEOUT_MS }); ctx.store.toast(`已移除 ${r.logical_wan_id.toUpperCase()}`, 'warn'); await loadAll(); }
                      catch (e) { ctx.store.toast(`移除失败：${e?.message || e}`, 'danger'); }
                    },
                  }), { disabled: dis })
                : null);
          },
        },
      ], lines, '暂无宽带线路，点击右上角「+ 新增线路」开始配置。'),
      h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
        h('span', null, dis ? '只读回放已锁定修改' : '支持单光口多 VLAN 拨号或多物理口双宽带接入'),
        renderButton('查看全部拨号日志', 'btn-sm', () => openDialLogModal(ctx)))));
  }

  function renderBalance(host) {
    if (polErr) { host.appendChild(renderErrorBox('无法读取多线分流策略', polErr, loadAll)); return; }
    const p = pol || {}, wans = wanListOf(), lines = dialLines(multi), phys = (multi?.physical_wan_ports || []).filter(Boolean);
    const ids = lines.map((l) => l.logical_wan_id).filter(Boolean);
    const ispWanOpts = [['', '跟随默认出口'], ...wans.map((w) => [w.iface, `${w.iface.toUpperCase()}（${w.up ? '在线' : '离线'}）`])];

    if (wans.length < 2) {
      host.appendChild(h('div', { class: 'alert alert-info' },
        h('div', { class: 'spread', style: { gap: '10px' } },
          h('div', null, h('strong', { class: 'alert-title' }, `当前仅有 ${wans.length} 条宽带线路`), h('div', { class: 'alert-body' }, '新增第 2 条宽带后即可启用负载均衡与运营商智能分流。')),
          renderButton('+ 新增备用线路', 'btn-sm btn-primary', () => openLineModal(ctx, { mode: 'create', line: null, physPorts: phys, existingIds: ids, onSaved: loadAll }), { disabled: dis }))));
    }

    const enChk = h('input', { type: 'checkbox', checked: Boolean(p.enabled), disabled: dis });
    const stickyChk = h('input', { type: 'checkbox', checked: p.sticky_hash !== false, disabled: dis });
    let curMode = MWAN_MODES.some(([id]) => id === p.mode) ? p.mode : 'failover';
    const wVals = new Map(wans.map((w) => [w.iface, Math.max(1, Math.min(100, Math.round(Number(p.weights?.[w.iface] ?? w.weight ?? 1) || 1)))]));
    const ispById = new Map((p.isps || []).map((it) => [String(it.id), it]));
    const ispVals = new Map(ISPS.map(([id]) => { const sv = p.isp_routes?.[id] ?? ispById.get(id)?.wan_iface ?? ''; return [id, wans.some((w) => w.iface === sv) ? sv : '']; }));
    const modeBody = h('div', { class: 'stack', style: { gap: '14px' } }), modeBtns = new Map();

    const mkWeights = () => {
      if (!wans.length) return h('div', { class: 'empty-box' }, '暂无可用线路');
      const bar = h('div', { style: { display: 'flex', height: '10px', borderRadius: '999px', overflow: 'hidden', background: 'var(--line)', gap: '2px' } });
      const pcts = new Map();
      const sync = () => {
        clearEl(bar);
        const tot = wans.reduce((a, w) => a + (wVals.get(w.iface) || 1), 0);
        wans.forEach((w, i) => {
          const v = wVals.get(w.iface) || 1, pc = tot ? Math.round((v / tot) * 100) : 0;
          bar.appendChild(h('div', { style: { flex: String(v), background: BAR_COLS[i % BAR_COLS.length] } }));
          if (pcts.has(w.iface)) pcts.get(w.iface).textContent = `${pc}%`;
        });
      };
      const rows = wans.map((w, i) => {
        const col = BAR_COLS[i % BAR_COLS.length], pc = h('span', { class: 'mono', style: { fontWeight: '650', minWidth: '42px', textAlign: 'right' } }, '');
        pcts.set(w.iface, pc);
        const rng = h('input', { type: 'range', min: 1, max: 100, value: String(wVals.get(w.iface)), disabled: dis, style: { flex: '1', accentColor: col } });
        const num = mkIn(wVals.get(w.iface), '1', dis, { type: 'number', min: 1, max: 100, style: { width: '70px', height: '32px', padding: '0 8px' } });
        const upd = (v) => { const c = Math.max(1, Math.min(100, Math.round(Number(v) || 1))); wVals.set(w.iface, c); rng.value = num.value = String(c); sync(); };
        rng.addEventListener('input', () => upd(rng.value)); num.addEventListener('change', () => upd(num.value));
        return h('div', { class: 'soft-panel stack', style: { gap: '8px', padding: '12px' } },
          h('div', { class: 'spread' },
            h('div', { class: 'row', style: { gap: '8px' } },
              h('span', { style: { width: '10px', height: '10px', borderRadius: '50%', background: col } }),
              h('strong', { class: 'mono' }, w.iface.toUpperCase()), renderBadge(w.up ? 'ok' : 'muted', w.up ? '在线' : '离线'),
              w.ip ? h('span', { class: 'mono hint' }, w.ip) : null), pc),
          h('div', { class: 'row', style: { gap: '10px', flexWrap: 'nowrap' } }, rng, num));
      });
      sync();
      return h('div', { class: 'stack', style: { gap: '10px' } }, bar, ...rows);
    };

    const drawMode = () => {
      clearEl(modeBody);
      for (const [id, b] of modeBtns) { b.className = `forge-opt iface-choice${id === curMode ? ' is-on' : ''}`; b.setAttribute('aria-pressed', String(id === curMode)); }
      if (curMode === 'weighted_balance') {
        modeBody.appendChild(h('div', { class: 'field' }, h('label', null, '带宽流量分配比例'), mkWeights()));
        modeBody.appendChild(renderSwitchRow('源 IP 黏性保持（推荐）', '防网银/游戏切线掉线', stickyChk));
      } else if (curMode === 'isp_routing') {
        modeBody.appendChild(h('div', { class: 'field' }, h('label', null, '运营商目标地址库分流'),
          h('div', { class: 'grid-2', style: { gap: '12px' } }, ...ISPS.map(([id, t, c]) => {
            const info = ispById.get(id) || {}, pk = Number(info.packets || 0), by = Number(info.bytes || 0);
            return h('div', { class: 'soft-panel stack', style: { gap: '10px', padding: '14px' } },
              h('div', { class: 'spread' },
                h('div', { class: 'row', style: { gap: '6px' } }, h('strong', null, t), h('span', { class: 'mono hint' }, c)),
                h('div', { class: 'row', style: { gap: '6px' } }, renderBadge('muted', `${Number(info.cidr_count || 0)} 段`), pk > 0 ? renderBadge('ok', `命中 ${pk}${by > 0 ? ` · ${fmtBytes(by)}` : ''}`) : null)),
              renderSelect(ispWanOpts, ispVals.get(id) || '', { disabled: dis, onChange: (e) => ispVals.set(id, e.target.value) }, (v) => v.toUpperCase()));
          }))));
        modeBody.appendChild(h('details', { class: 'details-card' },
          h('summary', null, h('span', null, '未匹配流量兜底权重与黏性'), h('span', { class: 'hint' }, '可选')),
          h('div', { class: 'details-body stack', style: { gap: '12px' } }, mkWeights(), renderSwitchRow('源 IP 黏性保持', '保持同设备出口稳定', stickyChk))));
      } else {
        const sorted = [...wans].sort((a, b) => Number(a.metric ?? 10) - Number(b.metric ?? 10));
        modeBody.appendChild(h('div', { class: 'stack', style: { gap: '8px' } },
          h('label', { style: { fontSize: '13px', fontWeight: '600' } }, '主备顺序（按跃点数升序）'),
          ...(sorted.length
            ? sorted.map((w, i) => h('div', { class: 'soft-panel spread', style: { padding: '12px' } },
                h('div', { class: 'row', style: { gap: '8px' } }, renderBadge(i === 0 ? 'info' : 'muted', i === 0 ? '主线' : `备线 ${i}`), h('strong', { class: 'mono' }, w.iface.toUpperCase()), w.ip ? h('span', { class: 'mono hint' }, w.ip) : null),
                h('div', { class: 'row', style: { gap: '8px' } }, h('span', { class: 'mono hint' }, `跃点 ${w.metric ?? 10}`), renderBadge(w.up ? 'ok' : 'muted', w.up ? '在线' : '离线'))))
            : [h('div', { class: 'empty-box' }, '暂无可用宽带线路')])));
      }
    };

    const modeGrid = h('div', { class: 'grid-3', style: { gap: '10px' } }, ...MWAN_MODES.map(([id, t, d]) => {
      const b = mkChoice(false, dis, () => { curMode = id; drawMode(); }, t, d);
      modeBtns.set(id, b);
      return b;
    }));
    const saveB = renderButton('保存并应用', 'btn-sm btn-primary', () => {
      const payload = { action: 'save', enabled: enChk.checked, mode: curMode, sticky_hash: stickyChk.checked, weights: Object.fromEntries(wVals) };
      if (curMode === 'isp_routing') payload.isp_routes = Object.fromEntries(ispVals);
      postPolicy(ctx, payload,
        enChk.checked ? '多线分流策略已应用' : '多线分流已关闭', loadAll, saveB);
    }, { disabled: dis });
    drawMode();

    host.appendChild(renderCard(
      mkHead('多线负载与运营商分流', renderBadge(p.nft_active ? 'ok' : p.enabled ? 'warn' : 'muted', p.nft_active ? '规则已激活' : p.enabled ? '待激活' : '未启用'), saveB),
      h('div', { class: 'stack', style: { gap: '16px' } },
        renderSwitchRow('启用多线分流', '关闭时自动卸载内核规则，零转发开销', enChk),
        h('div', { class: 'field' }, h('label', null, '调度模式'), modeGrid),
        modeBody)));
  }

  function renderRoutes(host) {
    if (polErr) { host.appendChild(renderErrorBox('无法读取自定义策略路由', polErr, loadAll)); return; }
    const p = pol || {}, wans = wanListOf();
    const wanOpts = wans.map((w) => [w.iface, `${w.iface.toUpperCase()}（${w.up ? '在线' : '离线'}）`]);
    const routes = Array.isArray(p.custom_routes) ? p.custom_routes : [];

    if (!p.enabled) {
      const enB = renderButton('开启总开关', 'btn-sm btn-primary', () => postPolicy(ctx, { action: 'save', enabled: true }, '多线分流已开启', loadAll, enB), { disabled: dis });
      host.appendChild(h('div', { class: 'alert alert-warn' },
        h('div', { class: 'spread', style: { gap: '10px' } },
          h('div', null, h('strong', { class: 'alert-title' }, '多线分流总开关未开启'), h('div', { class: 'alert-body' }, '开启后以下自定义策略路由将立即生效。')), enB)));
    }

    host.appendChild(renderCard(
      mkHead(`自定义策略路由 (${routes.length})`, renderBadge(p.nft_active ? 'ok' : p.enabled ? 'warn' : 'muted', p.nft_active ? '规则已激活' : p.enabled ? '待激活' : '总开关未开'),
        renderButton('+ 新增分流规则', 'btn-sm btn-primary', () => openRouteModal(ctx, wanOpts, null, loadAll), { disabled: dis || !wanOpts.length })),
      renderDataTable([
        { key: 'name', label: '规则名称', render: (r) => h('strong', null, r.name || '--') },
        { key: 'src_cidr', label: '源终端 / 网段', mono: true, render: (r) => r.src_cidr || h('span', { class: 'hint' }, '全部内网') },
        { key: 'value', label: '目标', render: (r) => h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, renderBadge(r.match_type === 'domain' ? 'info' : 'muted', r.match_type === 'domain' ? '域名' : 'CIDR'), h('span', { class: 'mono', style: { fontSize: '12.5px' } }, r.value || '--')) },
        { key: 'wan_iface', label: '出口', render: (r) => renderBadge('ok', String(r.wan_iface || 'wan').toUpperCase()) },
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
            renderButton('编辑', 'btn-sm', () => openRouteModal(ctx, wanOpts, r, loadAll), { disabled: dis }),
            renderButton('删除', 'btn-sm btn-danger', () => openConfirmModal(ctx, {
              title: `删除规则 · ${r.name || ''}`, summary: `确认删除「${r.name || r.value}」？`, detail: '匹配流量将恢复默认策略。', confirmLabel: '确认删除', danger: true,
              onConfirm: () => postPolicy(ctx, { action: 'delete_custom_route', id: r.id }, `已删除「${r.name || ''}」`, loadAll),
            }), { disabled: dis })),
        },
      ], routes, '暂无策略路由，支持按源终端 IP、目标网段或域名指定宽带出口。')));
  }

  const slot = h('div', { class: 'stack' }), tabBtns = new Map();
  function drawSlot() {
    for (const [id, b] of tabBtns) { b.className = `subtab${id === tab ? ' active' : ''}`; b.setAttribute('aria-selected', String(id === tab)); }
    clearEl(slot);
    if (tab === 'dial') renderDial(slot); else if (tab === 'balance') renderBalance(slot); else renderRoutes(slot);
  }
  function draw() {
    clearEl(wrap);
    wrap.appendChild(h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      h('div', { class: 'subtabs', role: 'tablist' }, ...SUB_TABS.map(([id, l]) => {
        const b = h('button', { type: 'button', role: 'tab', class: `subtab${tab === id ? ' active' : ''}`, onClick: () => { if (tab !== id) { tab = id; drawSlot(); } } }, l);
        tabBtns.set(id, b);
        return b;
      })),
      h('div', { class: 'row', style: { gap: '8px' } }, dis ? renderBadge('info', '只读回放') : null, renderButton('刷新', 'btn-sm', loadAll))));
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
    shouldPause: () => tab === 'balance' || redialing.size > 0,
    onTick: loadAll,
  });

  await loadAll();
  return wrap;
}
