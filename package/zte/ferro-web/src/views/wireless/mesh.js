// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Mesh Networking View — Interactive Multi-Level SVG Topology, Room Grouping & Engine Isolation

import {
  h, clearEl, createAutoRefresh, preserveUiState, renderAlert as alrt, renderBadge as bdg,
  renderCard as crd, renderDataTable as tbl, renderStatTile as tile, renderSwitchRow as swRow,
} from '../../lib/ui-kit.js';
import { svgEl } from '../../lib/dom.js';
import { UI_ICONS } from '../../lib/icons.js';
import { openSubOntConsole } from './subont-drawer.js';

const API = '/api/wireless/mesh';
const ARCH = [['zmesh_hybrid', 'ZMesh 混合模式'], ['prplmesh', 'prplMesh EasyMesh']];
const ROLE = [['controller', '主路由 (Controller)'], ['agent', '子节点 (Agent)']];
const BH = [['auto', '有线优先 / 无线回程'], ['wired', '仅有线回程'], ['wireless', '无线回程']];
const ENC = [
  ['sae-mixed', 'WPA2 / WPA3 混合'],
  ['sae-compat', 'WPA2 / WPA3 兼容模式（RSN Override）'],
  ['sae', 'WPA3-SAE'],
  ['psk2', 'WPA2-PSK'],
];
const PROTOS = [
  ['zte_oem', 'ZTE FTTR'], ['easymesh', 'EasyMesh'], ['owrt_ubus', 'QWRT / OpenWrt'],
  ['aimesh', 'ASUS AiMesh'], ['tplink_tpds', 'TP-Link TPDS'], ['zml2', 'ZMesh L2'], ['zmesh_ext', 'ZMesh 扩展'],
];
const P_MAP = Object.fromEntries(PROTOS);
const ROOMS = ['客厅', '主卧', '次卧', '书房', '餐厅', '阳台', '走廊'];
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const CLI_MAX = 5;

const cls = (c, ...ch) => h('div', { class: c }, ...ch);
const row = (g, ...ch) => h('div', { class: 'row', style: { gap: `${g}px` } }, ...ch);
const spr = (g, ...ch) => h('div', { class: 'spread', style: { gap: `${g}px` } }, ...ch);
const fld = (l, el, hint) => h('div', { class: 'field' }, h('label', null, l), el, hint ? h('small', { class: 'hint' }, hint) : null);
const btn = (t, c, dis, onClick) => h('button', { type: 'button', class: c ? `btn ${c}` : 'btn', disabled: !!dis, onClick }, t);
const chk = (on, dis) => h('input', { type: 'checkbox', checked: !!on, disabled: !!dis });
const inp = (o) => h('input', { class: 'input', ...o });
const pwIn = (placeholder, disabled) => inp({ type: 'password', autocomplete: 'new-password', disabled: !!disabled, placeholder });
const sel = (opts, val, dis) => {
  const s = h('select', { class: 'select', disabled: !!dis }, ...opts.map(([v, l, d]) => h('option', { value: v, selected: val === v, disabled: !!d }, l)));
  s.value = opts.some(([v]) => v === val) ? val : opts[0][0];
  return s;
};
const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}` });

const isCtrl = (n) => /^(controller|master)$/i.test(n?.role || '') || String(n?.backhaul_type || n?.backhaul || '').toLowerCase() === 'root';
const isOn = (n) => (typeof n?.online === 'boolean' ? n.online : String(n?.backhaul_type || n?.backhaul || '').toLowerCase() === 'root');
const nMac = (m) => String(m || '').trim().replace(/-/g, ':').toLowerCase();
const macOf = (n) => String(n?.al_mac || n?.mac || n?.br_mac || '').trim();
const utf8Len = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(String(s)).length : String(s).length);
const isLocalCtrl = (n, d) => {
  if (!n || !d) return false;
  const lm = nMac(d.al_mac), nm = nMac(macOf(n));
  if (lm) {
    if (nm && nm !== lm) return false;
    if (nm === lm) return true;
  }
  const lid = String(d.local_node_id || '').trim();
  return Boolean(lid && String(n.node_id || '').trim() === lid);
};
const cliOf = (n) => (n?.client_count != null && !Number.isNaN(+n.client_count) ? +n.client_count : Array.isArray(n?.clients) ? n.clients.length : null);
const pLbl = (n) => { const id = String(n?.proto_id || n?.protocol || ''); return n?.protocol_label || P_MAP[id] || id || '--'; };
const fmtSpd = (v) => { const n = +v || 0; return n >= 9500 ? '10G' : n >= 4500 ? '5G' : n >= 2300 ? '2.5G' : n >= 950 && n <= 1050 ? '1G' : n > 0 ? `${Math.round(n)}M` : ''; };
const cliNm = (c) => c?.nickname || c?.note || c?.alias || (c?.hostname && c.hostname !== '*' ? c.hostname : '') || c?.ip || c?.mac || '在线终端';
const finNum = (v) => (v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null);

export function summarizeRadio(r) {
  if (!r || typeof r !== 'object') return null;
  const rawB = String(r.subband || r.band || '').trim().toLowerCase();
  const band = rawB === '5gh' ? '5GH'
    : /6g|6\s*ghz|radio2|phy2/.test(rawB) ? '6G'
    : /5g|5\s*ghz|radio1|phy1/.test(rawB) ? '5G'
    : '2.4G';
  const ch = finNum(r.channel);
  const bwRaw = finNum(r.bw_mhz);
  const htBw = bwRaw != null && bwRaw > 0 ? Math.round(bwRaw)
    : (typeof r.htmode === 'string' && r.htmode ? finNum(r.htmode.match(/(\d{2,3})$/)?.[1]) : null);
  const isOff = Boolean(r.disabled || r.mesh_off);
  const cfgState = String(r.cfg_state || '').trim().toLowerCase();
  const cfgTag = cfgState === 'pending' ? '待生效' : cfgState === 'rejected' ? '被拒绝' : '';
  const cfgErr = String(r.cfg_error || '').trim();

  let detail = '';
  if (isOff) {
    detail = '已关';
  } else {
    const parts = [];
    if (ch != null && ch > 0) parts.push(`ch${Math.round(ch)}`);
    if (htBw != null && htBw > 0) parts.push(`${Math.round(htBw)}M`);
    detail = parts.join(' · ');
  }
  const text = detail
    ? (cfgTag ? `${band} ${detail} · ${cfgTag}` : `${band} ${detail}`)
    : (cfgTag ? `${band} ${cfgTag}` : `${band} --`);
  const tone = cfgState === 'rejected' ? 'danger'
    : cfgState === 'pending' ? 'warn'
    : isOff ? 'muted'
    : (r.live === false || (ch == null && htBw == null)) ? 'muted'
    : r.up === false ? 'warn'
    : 'ok';
  const title = [
    band,
    r.mesh_off ? '全网频段已关' : r.disabled ? '射频已关' : (r.live === false ? '离线/未上报' : '运行中'),
    ch != null && ch > 0 ? `CH ${Math.round(ch)}` : '',
    typeof r.htmode === 'string' && r.htmode ? r.htmode : (htBw != null ? `${Math.round(htBw)} MHz` : ''),
    finNum(r.txpower) != null && finNum(r.txpower) > 0 ? `${Math.round(finNum(r.txpower))} dBm` : '',
    cfgTag ? `${cfgTag}${cfgErr ? ` (${cfgErr})` : ''}` : '',
  ].filter(Boolean).join(' · ');
  return { band, text, tone, title };
}

function renderRadioPills(node) {
  const list = (Array.isArray(node?.radios) ? node.radios : []).map(summarizeRadio).filter(Boolean);
  if (!list.length) return h('span', { class: 'hint' }, '--');
  return h('div', { class: 'mesh-radio-pills' }, ...list.map((it) => {
    const el = bdg(it.tone, it.text);
    if (it.title) el.title = it.title;
    return el;
  }));
}

function formatNodeRadioLine(node) {
  const list = (Array.isArray(node?.radios) ? node.radios : []).map(summarizeRadio).filter(Boolean);
  return list.length ? list.map((it) => it.text).join(' / ') : '';
}

function fitTxt(s, max, f) {
  let w = 0, out = '';
  const str = String(s || '');
  for (const c of str) {
    const cw = c.charCodeAt(0) > 127 ? f * 0.96 : f * 0.58;
    if (w + cw + f * 0.85 <= max) out += c;
    w += cw;
  }
  return w <= max ? [str, Math.ceil(w)] : [`${out || str[0] || ''}…`, Math.min(max, Math.ceil(w))];
}

export function cliLink(c) {
  const t = String(c?.conn_type || c?.access_type || c?.kind || '').trim().toLowerCase();
  const conn = String(c?.connection || '').trim().toLowerCase();
  const f = String(c?.interface || c?.ifname || '').trim();
  const ifaceLo = f.toLowerCase();
  const rawBand = String(c?.band || '').trim().toLowerCase();
  const rawStd = String(c?.wifi_standard || '').trim().toLowerCase();
  const r = c?.signal_dbm ?? c?.rssi ?? c?.signal, okR = r != null && Number.isFinite(+r) && +r < 0;
  const spd = +(c?.port_speed_mbps || c?.tx_rate_mbps || c?.tx_mbps || c?.rx_rate_mbps || c?.rx_mbps || 0);

  const explicitWired = /^(wired|lan|eth)/.test(t) || conn === 'wired' || conn === 'mesh_eth' || ifaceLo === 'mesh-eth';
  const explicitWifi = /^(wifi|wireless|wlan|mlo)/.test(t)
    || /^(wifi|mesh_(?:2g|5g|6g|wifi))/.test(conn)
    || /^mesh-(?:2(?:\.?4)?g?|5g|6g|wifi)$/.test(ifaceLo)
    || /^(phy|wl|ra|ap|zte-mld)/i.test(f)
    || c?.access === 'MLO' || c?.mld_sta === true || Boolean(rawStd) || Boolean(rawBand) || okR;

  if (explicitWired || !explicitWifi) {
    const p = /^lan\d/i.test(f) ? f.toUpperCase() : c?.port_label || 'LAN', s = fmtSpd(spd);
    return { wifi: 0, rssi: -999, label: s ? `${p} · ${s}` : p, color: 'var(--green-dot)' };
  }

  const isMloSta = c?.mld_sta === true || (c?.mld_sta !== false && (c?.access === 'MLO' || /\bmlo\b/.test(rawBand) || conn === 'wifi_mlo' || /\bmlo\b/.test(rawStd)));
  const bf = `${rawBand} ${conn} ${ifaceLo} ${rawStd}`;
  const band = isMloSta ? 'MLO'
    : /\b6g\b|6\s*ghz|phy\d+\.2\b|phy2\b|radio2\b|mesh[-_]6g|wifi_6g/.test(bf) ? '6G'
    : /\b5g\b|5\s*ghz|phy\d+\.1\b|phy1\b|radio1\b|wlan1\b|rax\d*|ra1\b|mesh[-_]5g|wifi_5g/.test(bf) ? '5G'
    : /(?:^|[\s_-])2\.?4(?:\s*g(?:hz)?)?\b|\b2g\b|phy\d+\.0\b|phy0\b|radio0\b|wlan0\b|ra0\b|mesh[-_]2(?:\.?4)?g?|wifi_2g/.test(bf) ? '2.4G'
    : 'Wi-Fi';
  return { wifi: 1, rssi: okR ? +r : -999, label: okR ? `${band} · ${Math.round(+r)} dBm` : spd > 0 ? `${band} · ${Math.round(spd)}M` : band, color: 'var(--blue)' };
}

export function isLocalClientAssoc(g) {
  if (!g || g.online === false) return false;
  if (g.via_mesh === true) return false;
  if (nMac(g.mesh_node || g.parent_mac || g.parent_al_mac || g.node_mac) || String(g.mesh_node || g.parent_node_id || '').trim()) return false;
  const conn = String(g.connection || '').trim().toLowerCase();
  if (conn.startsWith('mesh_')) return false;
  const iface = String(g.interface || g.ifname || '').trim().toLowerCase();
  if (g.via_mesh === false) return Boolean(iface || conn);
  return Boolean(iface && !iface.startsWith('mesh-'));
}

function bhOf(n, isRoot = false) {
  const raw = String(n?.backhaul_type || n?.backhaul || '').toLowerCase();
  if (isRoot || raw === 'root') return { k: 'root', tone: 'info', label: '主路由', color: 'var(--blue)', dash: null };
  const spd = fmtSpd(n?.link_tx_mbps || n?.tx_mbps || n?.link_rx_mbps || n?.rx_mbps);
  if (raw === 'fttr' || raw.includes('光')) {
    const rx = n?.onu_rx_dbm, ok = rx != null && Number.isFinite(+rx) && +rx > -39.5;
    return { k: 'fttr', tone: 'ok', label: `FTTR 光纤${spd ? ` · ${spd}` : ''}${ok ? ` · ${(+rx).toFixed(1)}dBm` : ''}`, color: 'var(--green-dot)', dash: null };
  }
  // Check wireless BEFORE wired so "wireless" never matches /wire/.
  if (/wireless|wifi|wlan|4addr|wds|11s|无线/.test(raw)) {
    const r = n?.link_rssi_dbm ?? n?.rssi, ok = r != null && Number.isFinite(+r) && +r !== 0;
    return { k: 'wireless', tone: ok && +r < -75 ? 'warn' : 'info', label: `无线回程${ok ? ` · ${Math.round(+r)} dBm` : spd ? ` · ${spd}` : ''}`, color: 'var(--amber-dot)', dash: '6,4' };
  }
  if (/eth|wired|ethernet|lan|有线/.test(raw)) {
    const bp = n?.backhaul_port ? `${String(n.backhaul_port).toUpperCase()} ` : '';
    return { k: 'wired', tone: 'ok', label: `${bp}有线${spd ? ` · ${spd}` : '回程'}`, color: 'var(--green-dot)', dash: null };
  }
  return { k: 'unknown', tone: 'muted', label: (raw && raw !== 'unknown') ? raw : '回程未知', color: 'var(--muted)', dash: '4,4' };
}

async function mPost(ctx, body, okMsg, reload, b, busy, ro, closeModal = false) {
  const idle = b ? b.textContent : '';
  if (b) { b.disabled = true; b.textContent = busy; }
  try {
    const res = await ctx.api.post(API, body, { timeoutMs: 60000 });
    if (res?.ok === false) throw new Error(res.message || res.error || '操作被主控拒绝');
    if (res?.rpc_result?.ok === false) throw new Error(res.rpc_result.error || res.rpc_result.message || 'Mesh 守护进程返回执行失败');
    if (closeModal) ctx.store.closeModal();
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (Array.isArray(res?.warnings) && res.warnings.length) {
      ctx.store.toast(res.warnings.join('；'), 'warn', 6000);
    }
    if (reload) await reload();
    return res;
  } catch (e) {
    ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
    if (b) { b.disabled = ro; b.textContent = idle; }
    return null;
  }
}

function pairDlg(ctx, st, ro, reload) {
  let mode = 'wired';
  const box = cls('stack'), list = cls('stack');
  const paint = () => {
    clearEl(list);
    for (const [n, t, d] of mode === 'wired'
      ? [['1', '网线直连', '子节点 WAN/LAN 直连主路由 LAN 口。'], ['2', '开启 120s 发现窗', '按需拉起引擎并扫描周边子节点。'], ['3', '一键纳管入网', '已配对自动上拓扑，待纳管可一键纳管。']]
      : [['1', '近距通电', '子节点置于主路由 2 米内通电。'], ['2', '开启配对窗口', '开放 120s 配对窗并按子节点配对键。'], ['3', '移位回连', '同步无线凭据后移至目标房间回连。']]
    ) list.appendChild(cls('switch-row', cls('row', bdg('info', n), h('div', null, h('strong', null, t), cls('hint', d)))));
  };
  const setM = (m) => { mode = m; wB.className = `scenario-pill${m === 'wired' ? ' active' : ''}`; aB.className = `scenario-pill${m === 'wireless' ? ' active' : ''}`; paint(); };
  const wB = btn('有线连接', 'scenario-pill active', false, () => setM('wired'));
  const aB = btn('无线配网', 'scenario-pill', false, () => setM('wireless'));
  paint();
  if (!st.running) box.appendChild(alrt('info', 'Mesh 引擎当前待机', '开启配对窗口将按当前所选引擎按需拉起服务。'));

  const go = async (act, b, busy) => {
    const idle = b.textContent, r = await mPost(ctx, { action: act, arch_mode: st.arch }, null, null, b, busy, ro);
    if (!r) return;
    clearEl(box);
    const on = act === 'open_pair_window', rem = r.pair_remaining != null ? +r.pair_remaining : on ? 120 : 0;
    box.appendChild(alrt(on && rem > 0 ? 'ok' : 'info', on ? (rem > 0 ? `配对窗已开启（剩余 ${rem}s）` : '已发送配对触发指令') : '配对窗已关闭', on ? '10–30 秒内将自动发现周边节点并更新拓扑。' : '已恢复常规态。'));
    if (st.arch !== 'prplmesh') stopB.style.display = on && rem > 0 ? '' : 'none';
    ctx.store.toast(on ? (rem > 0 ? `配对窗已开启（${rem}s）` : '已触发配对扫描') : '已关闭配对窗', 'ok');
    b.disabled = ro; b.textContent = idle;
    await reload();
  };
  const pairB = btn('开启 120s 配对窗', 'btn-primary', ro, () => go('open_pair_window', pairB, '开启中…'));
  const stopB = btn('关闭窗口', 'btn-danger', ro, () => go('stop_pair', stopB, '关闭中…'));
  stopB.style.display = st.arch !== 'prplmesh' && st.pairRem > 0 ? '' : 'none';
  ctx.store.openModal('添加节点 / 开启配对', cls('stack', cls('spread', h('strong', null, '组网方式'), cls('scenario-pills', wB, aB)), list, box), cls('row', btn('关闭', '', false, () => ctx.store.closeModal()), stopB, pairB));
}

function adoptDlg(ctx, item, cfg, ro, reload) {
  const hostIn = inp({ class: 'input mono', placeholder: '192.168.10.2', value: item?.ip || '' });
  const pSel = sel([['owrt_ubus', 'QWRT / OpenWrt (ubus)'], ...PROTOS.filter(([v]) => v !== 'owrt_ubus')], item?.proto_id || item?.protocol || 'owrt_ubus');
  const macIn = inp({ class: 'input mono', placeholder: '可选 AL MAC (xx:xx:xx:xx:xx:xx)', value: MAC_RE.test(macOf(item)) ? macOf(item) : '' });
  const portIn = inp({ class: 'input mono', type: 'number', min: 1, max: 65535, value: '80' });
  const uIn = inp({ placeholder: '留空使用全局账号', value: cfg.u || 'root' });
  const pIn = pwIn(cfg.hasP ? '留空沿用全局纳管密码' : '设备管理密码（可选）', false);
  const goB = btn('确认纳管', 'btn-primary', ro, () => {
    const host = hostIn.value.trim(), mac = macIn.value.trim(), pt = +portIn.value;
    if (!host && !mac) return ctx.store.toast('请填写设备 IP 或 AL MAC', 'warn');
    const body = { action: 'adopt', proto: pSel.value };
    if (host) body.host = host;
    if (mac) body.al_mac = mac;
    if (uIn.value.trim()) body.username = uIn.value.trim();
    if (pIn.value) body.password = pIn.value;
    if (pt > 0 && pt <= 65535) body.port = Math.round(pt);
    mPost(ctx, body, `已下发纳管（${host || mac}）`, reload, goB, '纳管中…', ro, true);
  });
  ctx.store.openModal(
    item ? `纳管子节点 · ${item.name || item.model || item.ip || macOf(item)}` : '手动纳管设备',
    cls('stack', alrt('info', '本机受控直连通道', '凭据经本机 Socket 直接提交，不落命令行、不回显明文。'), cls('grid-2', fld('设备 IP / 主机', hostIn), fld('纳管协议', pSel), fld('AL MAC', macIn), fld('端口', portIn), fld('管理账号', uIn), fld('管理密码', pIn))),
    cls('row', btn('取消', '', false, () => ctx.store.closeModal()), goB)
  );
}

function nodeDrw(ctx, node, disc, clis, arch, aCfg, ro, reload, isRoot = false, localIsAgent = false, ctrlIp = '', meshData = null, allNodes = null) {
  const mac = macOf(node), vMac = MAC_RE.test(mac), ctrl = Boolean(isRoot && !localIsAgent), bh = bhOf(node, ctrl);
  const isUpCtrl = Boolean(localIsAgent && !isRoot && (isCtrl(node) || (ctrlIp && node?.ip && String(node.ip).trim() === String(ctrlIp).trim())));

  // Managed sub-nodes open the unified 5-tab Sub-ONT Full Control Console
  if (!isRoot && !disc && !isUpCtrl) {
    return openSubOntConsole(ctx, {
      node,
      allNodes: Array.isArray(allNodes) ? allNodes : (Array.isArray(meshData?.nodes) ? meshData.nodes : []),
      meshData,
      clients: clis,
      isReplay: ro,
      reload,
      from: 'mesh',
    });
  }

  const roNode = ro || isUpCtrl;
  const name = node.name || node.model || node.ip || mac || 'Mesh 节点', curRm = String(node.room || '').trim();
  const cTotal = Math.max(Array.isArray(clis) ? clis.length : 0, cliOf(node) ?? 0);
  const closeR = async () => { ctx.store.closeDrawer(); await reload(); };

  const roomIn = inp({ placeholder: '如 客厅 / 主卧（留空清除）', maxlength: 64, disabled: roNode || !vMac, value: curRm });
  const saveRmB = btn('保存房间标签', 'btn-sm btn-primary', roNode || !vMac, () => {
    const rm = roomIn.value.trim();
    return mPost(ctx, { action: 'set_node_room', al_mac: mac, mac, room: rm }, rm ? `已将「${name}」房间标签设为「${rm}」` : `已清除「${name}」房间标签`, closeR, saveRmB, '保存中…', roNode || !vMac);
  });

  const protoId = String(node.proto_id || node.protocol || '').toLowerCase();
  const isL2DirectAdopt = protoId === 'easymesh' || protoId === 'zte_oem';
  const acts = [];
  if (disc) {
    if (!localIsAgent && !isUpCtrl) {
      if (isL2DirectAdopt && vMac) {
        const directB = btn('一键纳管此节点', 'btn-primary', ro || arch === 'prplmesh', () =>
          mPost(ctx, { action: 'adopt', proto: protoId, al_mac: mac }, `已下发二层 WSC 纳管并同步 Wi-Fi（${name}）`, closeR, directB, '纳管中…', ro || arch === 'prplmesh'));
        acts.push(directB);
      } else {
        acts.push(btn('一键纳管此节点', 'btn-primary', ro || arch === 'prplmesh', () => { ctx.store.closeDrawer(); adoptDlg(ctx, node, aCfg, ro, reload); }));
      }
    }
  } else if (!isRoot && !isUpCtrl && vMac && arch !== 'prplmesh') {
    const addA = (l, body, ok, busy, cb = reload, dis = ro) => {
      const b = btn(l, '', dis, () => mPost(ctx, body, ok, cb, b, busy, dis));
      acts.push(b);
    };
    const addC = (l, c, t, w, okL, busy, body, ok, dis = ro) => {
      const b = btn(l, c, dis, () => {
        const okB = btn(okL, 'btn-danger', dis, () => mPost(ctx, body, ok, closeR, okB, busy, dis, true));
        ctx.store.openModal(t, alrt('warn', `确定${t.slice(0, 2)}「${name}」？`, w), cls('row', btn('取消', '', false, () => ctx.store.closeModal()), okB));
      });
      acts.push(b);
    };
    addA('同步 Wi-Fi 配置', { action: 'node_action', al_mac: mac, node_action: 'wireless_sync' }, `已向「${name}」下发 Wi-Fi 同步`, '同步中…', reload, ro);
    if (node.capabilities?.locate) addA('指示灯定位', { action: 'node_action', al_mac: mac, node_action: 'locate' }, `已触发「${name}」闪烁定位`, '触发中…', null);
    addC('重启子节点', '', '重启子节点', '重启期间连接到该节点的终端将短暂漫游至其他节点。', '确认重启', '重启中…', { action: 'node_action', al_mac: mac, node_action: 'reboot' }, `已向「${name}」发送重启指令`, ro);
    addC('解绑移除', 'btn-danger', '解绑子节点', `将移除 ${mac} 并停止 Wi-Fi 同步。`, '确认解绑', '解绑中…', { action: 'unpair', al_mac: mac }, `已解绑「${name}」`);
  }

  const ports = Array.isArray(node.ports) ? node.ports : [];
  const pCount = node.port_count > 0 ? +node.port_count : ports.length;
  const pUpCnt = node.ports_up != null ? +node.ports_up : ports.filter((p) => Boolean(p?.up ?? p?.link)).length;
  const portSummary = pCount > 0 ? `${pUpCnt} / ${pCount} 口在线` : '--';
  const portPills = ports.length > 0
    ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap', marginTop: '6px' } }, ...ports.map((p, idx) => {
        const up = Boolean(p?.up ?? p?.link);
        const nm = p?.name ? String(p.name).toUpperCase() : `LAN${p?.port ?? p?.slot ?? (idx + 1)}`;
        const spd = +(p?.speed_mbps ?? p?.speed ?? 0);
        const st = up ? (spd > 0 ? `${Math.round(spd)}M` : '已连接') : '未连接';
        const pill = bdg(up ? 'ok' : 'muted', `${nm} ${st}`);
        const maxSpd = +(p?.max_speed_mbps || 0);
        pill.title = [nm, up ? (spd > 0 ? `${Math.round(spd)} Mbps` : '已连接') : '未连接', maxSpd > 0 ? `最高 ${Math.round(maxSpd)} Mbps` : '', p?.vlan_id > 0 ? `VLAN ${p.vlan_id}` : ''].filter(Boolean).join(' · ');
        return pill;
      }))
    : null;
  const portVal = portPills ? h('div', null, h('div', { class: 'mono' }, portSummary), portPills) : portSummary;

  const kvs = [
    ['角色', isRoot ? (localIsAgent ? '本机节点 (Agent)' : '主路由 (Controller)') : disc ? '待纳管子节点' : isCtrl(node) ? (localIsAgent ? '主路由 (Controller)' : '远端节点 (对端主控)') : '已纳管子节点 (Agent)'],
    ['厂商 / 型号', [node.vendor, node.model].filter(Boolean).join(' · ') || '--'],
    ['管理 IP', node.ip || '--', 1], ['AL MAC', mac || '--', 1],
    ['网口状态', portVal, portPills ? 0 : 1],
    ...(Array.isArray(node.radios) && node.radios.length ? [['射频状态', renderRadioPills(node), 0]] : []),
    ['关联终端数', cTotal > 0 || cliOf(node) != null ? `${cTotal} 台` : '--', 1],
    ...(node.fw_ver ? [['固件版本', node.fw_ver, 1]] : []),
  ];
  ctx.store.openDrawer(name, cls(
    'stack',
    cls('row', bdg(ctrl || isOn(node) ? 'ok' : 'muted', ctrl || isOn(node) ? '在线' : '离线'), bdg(bh.tone, bh.label), bdg('info', pLbl(node)), disc ? bdg('warn', '待纳管') : null),
    vMac && !isUpCtrl ? h('div', { class: 'rf-band-col' }, spr(8, h('strong', { class: 'sub-head' }, '房间标签'), h('span', { class: 'hint' }, '节点分组标签')), row(6, ...ROOMS.map((rm) => h('button', { type: 'button', class: `scenario-pill${curRm === rm ? ' active' : ''}`, disabled: roNode || !vMac, onClick: () => { roomIn.value = rm; } }, rm))), row(8, roomIn, saveRmB)) : null,
    isUpCtrl ? alrt('info', '上游主控只读', '当前本机处于子节点 (Agent) 模式，无法对上游 Controller 执行纳管、同步或解绑操作。') : null,
    h('dl', { class: 'kv-list', style: { gridTemplateColumns: 'minmax(96px,128px) minmax(0,1fr)' } }, ...kvs.flatMap(([k, v, m]) => [h('dt', null, k), h('dd', m ? { class: 'mono' } : null, v)])),
    acts.length ? h('div', { class: 'row', style: { gap: '8px', paddingTop: '8px', borderTop: '1px solid var(--line)' } }, ...acts) : null
  ), { subtitle: [curRm || '未设房间标签', node.ip || mac].filter(Boolean).join(' · '), wide: true });
}

function rootPortsOf(safeCtrl, d, ov) {
  if (Array.isArray(safeCtrl?.ports) && safeCtrl.ports.length > 0) {
    const up = safeCtrl.ports_up != null ? +safeCtrl.ports_up : safeCtrl.ports.filter((p) => Boolean(p?.up ?? p?.link)).length;
    return { ports: safeCtrl.ports, port_count: safeCtrl.port_count > 0 ? +safeCtrl.port_count : safeCtrl.ports.length, ports_up: up };
  }
  if (Array.isArray(d?.local_ports) && d.local_ports.length > 0) {
    const up = d.local_ports_up != null ? +d.local_ports_up : d.local_ports.filter((p) => Boolean(p?.up ?? p?.link)).length;
    return { ports: d.local_ports, port_count: d.local_port_count > 0 ? +d.local_port_count : d.local_ports.length, ports_up: up };
  }
  const raw = Array.isArray(ov?.home?.ports) && ov.home.ports.length ? ov.home.ports
    : Array.isArray(ov?.npu_live?.ports) && ov.npu_live.ports.length ? ov.npu_live.ports : [];
  const eth = raw
    .filter((p) => /^lan\d+$/i.test(String(p?.name || '').trim()))
    .map((p) => {
      const nm = String(p.name).trim().toUpperCase();
      const up = Boolean(p.up);
      return { name: nm, port: +nm.slice(3) || 0, up, speed_mbps: up ? +(p.speed_mbps ?? p.speed ?? 0) : 0 };
    })
    .sort((a, b) => a.port - b.port);
  return { ports: eth, port_count: eth.length, ports_up: eth.filter((p) => p.up).length };
}

function buildTopo(ctx, ctrlNode, managed, disc, d, clients) {
  const ov = ctx.store?.getState?.()?.overview || {};
  const rawMdl = String(ov?.home?.device?.model || ctx.board?.model || '').replace(/^ZTE\s+ZXEN\s+/i, '').trim();
  const localIsAgent = String(d.role || '').toLowerCase() === 'agent';
  const safeCtrl = !localIsAgent && ctrlNode && isLocalCtrl(ctrlNode, d) ? ctrlNode : null;
  const mdl = rawMdl || safeCtrl?.model || (localIsAgent ? '本机节点' : '本机主路由');
  const hIp = safeCtrl?.ip || d.local_ip || (!localIsAgent ? d.controller_ip : '') || ov?.lan?.ip || ov?.home?.lan?.ip || (typeof location !== 'undefined' && /^\d+(\.\d+){3}$/.test(location.hostname) ? location.hostname : '');
  const lMac = nMac(d.al_mac);
  const rPorts = rootPortsOf(safeCtrl, d, ov);
  const rn = {
    ...(safeCtrl || (localIsAgent && ctrlNode ? ctrlNode : {})),
    node_id: d.local_node_id || safeCtrl?.node_id || '__root__',
    al_mac: d.al_mac || safeCtrl?.al_mac || '',
    name: rawMdl || safeCtrl?.name || mdl,
    model: mdl,
    ip: safeCtrl?.ip || hIp,
    room: safeCtrl?.room || (lMac && d.node_rooms?.[lMac]) || '',
    role: localIsAgent ? 'agent' : 'controller',
    online: true,
    ports: rPorts.ports,
    port_count: rPorts.port_count,
    ports_up: rPorts.ports_up,
    clients: Array.isArray(safeCtrl?.clients) ? safeCtrl.clients : [],
  };

  const gMap = new Map(clients.map((c) => [nMac(c?.mac), c]).filter(([m]) => m));
  const mIds = new Set(), byRef = new Map();
  const mk = (node, isD, i) => {
    const e = { node, disc: isD, bh: bhOf(node, !i), key: !i ? '__root__' : nMac(macOf(node)) || String(node.node_id || node.ip || i), p: null, ch: [], clis: [], _s: new Set() };
    for (const k of [nMac(node?.al_mac), nMac(node?.mac), nMac(node?.br_mac), String(node?.node_id || '').trim().toLowerCase()]) if (k) { if (!byRef.has(k)) byRef.set(k, e); if (k.includes(':')) mIds.add(k); }
    for (const r of Array.isArray(node?.radios) ? node.radios : []) {
      const bm = nMac(r?.bssid);
      if (bm && !byRef.has(bm)) byRef.set(bm, e);
    }
    if (node?.ip) mIds.add(String(node.ip).trim());
    return e;
  };
  const root = mk(rn, false, 0);
  const kids = [...managed.map((n, i) => mk(n, false, i + 1)), ...disc.map((n, i) => mk(n, true, managed.length + i + 1))];
  const findNodeByRefs = (o) => {
    if (!o || o.via_mesh === false) return null;
    const refs = [
      nMac(o.mesh_node),
      String(o.mesh_node || '').trim().toLowerCase(),
      nMac(o.parent_mac),
      nMac(o.parent_al_mac),
      nMac(o.uplink_mac),
      nMac(o.node_mac),
      String(o.parent_node_id || '').trim().toLowerCase(),
      nMac(o.ap_mac),
      nMac(o.bssid),
    ];
    for (const k of refs) {
      if (k && byRef.has(k)) return byRef.get(k);
    }
    return null;
  };
  for (const e of kids) {
    let pe = findNodeByRefs(e.node);
    for (let x = pe; x; x = x.p) if (x === e) { pe = null; break; }
    (e.p = pe || root).ch.push(e);
  }
  const sortR = (a) => { a.sort((x, y) => (x.disc - y.disc) || (isOn(y.node) - isOn(x.node)) || String(x.node.room || x.node.name || '').localeCompare(String(y.node.room || y.node.name || ''))); a.forEach((x) => sortR(x.ch)); };
  sortR(root.ch);

  const claimed = new Set();
  const addC = (e, raw) => {
    const g = gMap.get(nMac(raw?.mac)), c = g ? { ...g } : {};
    for (const [k, v] of Object.entries(raw || {})) if (v !== '' && v != null && !(k === 'hostname' && v === '*')) c[k] = v;
    if (g && !c.nickname && g.note) c.nickname = g.note;
    if (c.online === false) return;
    const m = nMac(c.mac), ip = String(c.ip || '').trim(), dk = m || ip;
    if ((m && mIds.has(m)) || (ip && mIds.has(ip)) || (dk && e._s.has(dk))) return;
    if (dk) e._s.add(dk);
    e.clis.push({ ...c, _l: cliLink(c) });
    if (e !== root && m) claimed.add(m);
  };
  for (const e of [...kids, root]) {
    if (e !== root && !isOn(e.node)) continue;
    const isUnmanaged = e !== root && (e.disc === true || e.node?.managed === false);
    for (const rc of Array.isArray(e.node.clients) ? e.node.clients : []) {
      const m = nMac(rc?.mac);
      if (e !== root && rc?.age_ms != null && +rc.age_ms > 120000) continue;
      if (isUnmanaged && m && isLocalClientAssoc(gMap.get(m))) continue;
      if (e !== root || !claimed.has(m)) addC(e, rc);
    }
  }
  for (const gc of clients) {
    if (gc?.online === false || claimed.has(nMac(gc?.mac))) continue;
    const dst = findNodeByRefs(gc);
    addC(dst && (dst === root || isOn(dst.node)) ? dst : root, gc);
  }
  for (const e of [root, ...kids]) e.clis.sort((x, y) => (y._l.wifi - x._l.wifi) || (x._l.wifi ? y._l.rssi - x._l.rssi : 0) || cliNm(x).localeCompare(cliNm(y)));
  return { root, kids };
}

function svgTopo(ctx, topo, expSet, onToggle, d, arch, aCfg, ro, reload, cliErr, onPair) {
  const { root, kids } = topo, BG = 'var(--bg-card)', BD = 'var(--border-strong)';
  const mkT = (e) => {
    const rSum = formatNodeRadioLine(e.node);
    const it = { k: 'r', e, rSum, w: 256, h: rSum ? 116 : 100, ch: e.ch.map(mkT) }, cs = e.clis;
    if (cs.length && (isOn(e.node) || e === root)) {
      const exp = expSet.has(e.key);
      for (const c of !exp && cs.length > CLI_MAX ? cs.slice(0, CLI_MAX) : cs) it.ch.push({ k: 'c', c, pe: e, w: 212, h: 46, ch: [] });
      if (cs.length > CLI_MAX) it.ch.push({ k: 'm', exp, more: cs.length - CLI_MAX, pe: e, w: 212, h: 34, ch: [] });
    } else if (e === root && !kids.length && !cs.length) it.ch.push({ k: 'e', w: 212, h: 54, ch: [] });
    return it;
  };
  const gy = (a, b) => (a.k === 'r' || b.k === 'r' ? 18 : 8);
  const sumH = (it) => { it.chH = it.ch.reduce((s, c, i) => s + sumH(c) + (i ? gy(it.ch[i - 1], c) : 0), 0); return (it.sh = Math.max(it.h, it.chH)); };
  const tree = mkT(root);
  sumH(tree);
  const items = [], edges = [];
  let maxR = 0;
  const place = (it, x, y0, p) => {
    it.x = x; it.cy = Math.round(y0 + it.sh / 2); it.y = Math.round(it.cy - it.h / 2);
    maxR = Math.max(maxR, x + it.w);
    items.push(it);
    if (p) edges.push([p, it]);
    let cy = y0 + Math.round((it.sh - it.chH) / 2);
    it.ch.forEach((c, i) => { if (i) cy += gy(it.ch[i - 1], c); place(c, x + it.w + (c.k === 'r' ? 136 : 108), cy, it); cy += c.sh; });
  };
  place(tree, 20, 18, null);

  const W = Math.max(620, maxR + 20), H = Math.max(144, tree.sh + 36);
  const sr = (x, y, w, h, rx, fill, stroke, sw = 1.2, ex) => svgEl('rect', { x, y, width: w, height: h, rx, fill, stroke, 'stroke-width': sw, ...ex });
  const st = (x, y, s, fill, fs = 11, ex) => svgEl('text', { x, y, fill, 'font-size': Math.max(11, fs), ...ex }, s);
  const sp = (dp, stroke, sw, dash, op) => svgEl('path', { d: dp, fill: 'none', stroke, 'stroke-width': sw, 'stroke-dasharray': dash || null, 'stroke-opacity': op });
  const sc = (cx, cy, r, fill, op, tip) => svgEl('circle', { cx, cy, r, fill, 'fill-opacity': op }, tip ? svgEl('title', {}, tip) : null);
  const ic = (x, y, sz, rx, bg, bd, fg, dp, s2 = 1, fo) => [
    sr(x, y, sz, sz, rx, bg, bd, 1),
    svgEl('g', { class: 'mi', stroke: fg, transform: `translate(${x + (sz - 24 * s2) / 2},${y + (sz - 24 * s2) / 2}) scale(${s2})` }, svgEl('path', { d: dp, fill: fo ? fg : 'none', 'fill-opacity': fo || null })),
  ];
  const svg = svgEl('svg', { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Mesh 网络拓扑图', style: `min-width:${W}px;width:${W}px;height:${H}px;margin:0 auto;user-select:none` },
    svgEl('style', {}, '.mt{cursor:pointer}.mt:hover .mb{stroke-width:2.2}.mc{text-anchor:middle;font-weight:600}.mm{font-family:var(--font-mono)}.mi{fill:none;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}.b6{font-weight:600}.b7{font-weight:600}'));
  const hit = (c, sty, fn, ...ch) => { const g = svgEl('g', { class: c, style: sty }, ...ch); if (fn) g.addEventListener('click', fn); svg.appendChild(g); };
  const pill = (mx, my, txt, stroke, fg, fs, hp, mw) => {
    const nfs = Math.max(11, fs);
    const [fit, tw] = fitTxt(txt, mw - 14, nfs), pw = Math.min(mw, Math.max(46, tw + 16));
    svg.appendChild(sr(Math.round(mx - pw / 2), Math.round(my - hp / 2), Math.round(pw), hp, 6, BG, stroke, 1, { 'stroke-opacity': 0.55 }));
    svg.appendChild(st(mx, my + nfs * 0.34, fit, fg, nfs, { class: 'mc' }));
  };

  for (const [p, c] of edges) {
    const x1 = p.x + p.w, y1 = p.cy, x2 = c.x, y2 = c.cy, mx = Math.round((x1 + x2) / 2), my = Math.round((y1 + y2) / 2);
    const dp = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
    if (c.k === 'r') {
      const { node: n, bh, disc } = c.e, on = isOn(n), warn = disc || n.need_re_pair;
      const col = !on ? 'var(--muted)' : warn ? 'var(--amber-dot)' : bh.color;
      svg.appendChild(sp(dp, col, on && bh.k === 'fttr' ? 2.4 : 2, !on ? '4,4' : warn ? '5,3' : bh.dash, on ? 0.9 : 0.55));
      pill(mx, my, !on ? '节点离线' : disc ? `待纳管 · ${bh.label}` : n.need_re_pair ? '需重同步' : bh.label, col, on ? 'var(--ink)' : 'var(--muted)', 11, 22, Math.max(84, x2 - x1 - 14));
    } else if (c.k === 'c') {
      svg.appendChild(sp(dp, c.c._l.color, 1.5, '4,3', 0.62));
      pill(mx, my, c.c._l.label, BD, 'var(--muted)', 11, 20, Math.max(58, x2 - x1 - 12));
    } else svg.appendChild(sp(dp, 'var(--muted)', 1.3, '3,3', 0.45));
  }

  const localIsAgent = String(d.role || '').toLowerCase() === 'agent';
  const allNodes = [root.node, ...kids.filter((k) => !k.disc).map((k) => k.node)];
  for (const it of items) {
    const cx = Math.round(it.x + it.w / 2);
    if (it.k === 'r') {
      const { node: n, disc, clis, bh } = it.e, isR = it.e === root, on = isR || isOn(n), warn = disc || n.need_re_pair;
      const isNodeCtrl = isR ? !localIsAgent : (localIsAgent && isCtrl(n));
      const acc = isNodeCtrl ? 'var(--blue)' : !on ? 'var(--muted)' : warn ? 'var(--amber-dot)' : bh.color;
      const [tBg, tBd, tFg] = isNodeCtrl ? ['var(--blue-soft)', 'var(--blue-line)', 'var(--blue)'] : !on ? ['var(--soft)', 'var(--line)', 'var(--muted)'] : disc || bh.k === 'wireless' ? ['var(--amber-soft)', 'var(--amber-border)', 'var(--amber)'] : ['var(--mint)', 'var(--mint-border)', 'var(--green)'];
      const rm = String(n.room || '').trim(), bn = n.name || n.model || n.ip || macOf(n) || (isR ? (localIsAgent ? '本机节点' : '本机主路由') : '子节点');
      const ttl = isNodeCtrl ? `[主路由] ${bn}` : isR ? `[本机节点] ${bn}` : `${!on ? '[离线] ' : ''}${rm ? `[${rm}] ` : ''}${bn}`;
      const [pTxt, pTw] = fitTxt(isR ? (localIsAgent ? 'Agent' : d.arch_mode === 'prplmesh' ? 'prplMesh' : 'ZMesh') : disc ? '待纳管' : pLbl(n), 82, 11), pw = Math.max(46, pTw + 12);
      const rootSsid = d.smart_connect === false && d.ssid && d.ssid_5g && d.ssid_5g !== d.ssid ? `${d.ssid} / ${d.ssid_5g}` : d.ssid;
      const [mdl] = fitTxt(n.model && n.model !== bn ? n.model : n.vendor || (isR && rootSsid ? `SSID ${rootSsid}` : ''), 170 - pw, 11);
      const wN = clis.filter((x) => x._l.wifi).length, cN = Math.max(clis.length, cliOf(n) ?? 0);
      const foot = isR ? [kids.length ? `节点 ${kids.length}` : '', clis.length ? `无线 ${wN} · 有线 ${clis.length - wN}` : kids.length ? `终端 ${cN} 台` : (localIsAgent ? '本机节点在线' : '主路由在线')].filter(Boolean).join(' · ')
        : disc ? (localIsAgent ? '待纳管 · Agent 只读' : '待纳管 · 点击纳管') : n.need_re_pair ? '需重同步 Wi-Fi' : !on ? '节点离线' : `关联终端: ${cN} 台${n.port_count > 0 ? ` · ${n.ports_up ?? 0}/${n.port_count} 口` : ''}`;
      const tx = it.x + 54, dc = !on ? 'var(--muted)' : warn ? 'var(--amber-dot)' : 'var(--green-dot)';
      hit('mt', on ? '' : 'opacity:.72', () => nodeDrw(ctx, n, disc, clis, arch, aCfg, ro, reload, isR, localIsAgent, d.controller_ip || '', d, allNodes),
        sr(it.x, it.y, it.w, it.h, 10, BG, acc, isR ? 2 : 1.5, { class: 'mb', 'stroke-dasharray': !on ? '5,4' : disc ? '5,3' : null }),
        ...ic(it.x + 10, it.cy - 17, 34, 8, tBg, tBd, tFg, UI_ICONS.router, 0.9, 0.14),
        on ? sc(it.x + it.w - 13, it.y + 15, 7, dc, 0.18) : null,
        sc(it.x + it.w - 13, it.y + 15, 4, dc, null, on ? '在线' : '离线'),
        st(tx, it.y + 23, fitTxt(ttl, 174, 13)[0], on ? 'var(--ink)' : 'var(--muted)', 13, { class: 'b7' }),
        sr(tx, it.y + 31, pw, 18, 4, tBg, tBd, 0.9),
        st(tx + pw / 2, it.y + 44, pTxt, tFg, 11, { class: 'mc' }),
        mdl ? st(tx + pw + 6, it.y + 44, mdl, 'var(--muted)', 11) : null,
        st(tx, it.y + 65, fitTxt(n.ip || macOf(n) || '--', 184, 11)[0], 'var(--muted)', 11, { class: 'mm' }),
        st(tx, it.y + 84, fitTxt(foot, 188, 11)[0], tFg, 11, { class: 'b6' }),
        it.rSum ? st(tx, it.y + 103, fitTxt(it.rSum, 190, 11)[0], 'var(--muted)', 11, { class: 'mm' }) : null
      );
    } else if (it.k === 'c') {
      const c = it.c, lm = c._l, nm = cliNm(c), sub = c.blocked ? `已禁网 · ${c.ip || c.mac || ''}` : c.ip || c.mac || '--';
      hit('mt', null, () => (ctx.store?.navigate ? ctx.store.navigate('clients/list') : nodeDrw(ctx, it.pe.node, it.pe.disc, it.pe.clis, arch, aCfg, ro, reload, it.pe === root, localIsAgent, d.controller_ip || '', d, allNodes)),
        svgEl('title', {}, `${nm} (${c.ip || c.mac || '--'}) · ${lm.label}`),
        sr(it.x, it.y, it.w, it.h, 8, BG, c.blocked ? 'var(--red-dot)' : BD, 1.1, { class: 'mb' }),
        ...ic(it.x + 8, it.cy - 13, 26, 6, 'var(--soft)', 'var(--line)', lm.wifi ? 'var(--blue)' : 'var(--green)', lm.wifi ? UI_ICONS.wifi : UI_ICONS.devices, 0.72),
        st(it.x + 41, it.y + 19, fitTxt(nm, 148, 12)[0], 'var(--ink)', 12, { class: 'b6' }),
        st(it.x + 41, it.y + 35, fitTxt(sub, 152, 11)[0], c.blocked ? 'var(--red)' : 'var(--muted)', 11, { class: 'mm' }),
        sc(it.x + it.w - 11, it.cy, 3.2, c.blocked ? 'var(--red-dot)' : 'var(--green-dot)')
      );
    } else {
      const isM = it.k === 'm', exp = it.exp;
      hit(!isM && ro ? '' : 'mt', null, isM ? () => onToggle(it.pe.key) : !ro ? onPair : null,
        sr(it.x, it.y, it.w, it.h, 8, isM && !exp ? 'var(--blue-soft)' : isM ? 'var(--soft)' : BG, isM && !exp ? 'var(--blue)' : BD, 1.1, { class: 'mb', 'stroke-opacity': isM && !exp ? 0.45 : 0.85, 'stroke-dasharray': isM && exp ? null : '4,3' }),
        ...(isM
          ? [st(cx, it.cy + 4, fitTxt(exp ? `收起终端（仅显示前 ${CLI_MAX} 台）` : `+ 还有 ${it.more} 台终端（点击查看全部）`, it.w - 14, 11)[0], exp ? 'var(--muted)' : 'var(--blue)', 11, { class: 'mc' })]
          : [st(cx, it.y + 23, '暂无子节点与在线终端', 'var(--ink-2)', 12, { class: 'mc' }), st(cx, it.y + 41, ro ? '回放模式只读' : '点击开启配对 / 扫描 →', 'var(--blue)', 11, { 'text-anchor': 'middle' })])
      );
    }
  }

  const leg = (col, l, ds) => h('span', { class: 'row hint', style: { gap: '5px' } }, h('i', { class: 'mesh-legend-line', style: { borderTopColor: col, borderTopStyle: ds ? 'dashed' : 'solid' } }), l);
  return cls('stack',
    h('div', { class: 'topo-scroll-pane mesh-topo-box' }, svg),
    spr(8, row(12, leg('var(--blue)', '主路由/Wi-Fi'), leg('var(--green-dot)', '有线/FTTR'), leg('var(--amber-dot)', '无线/待纳管', 1)),
      cliErr ? h('span', { class: 'hint' }, `终端暂不可用（${cliErr}）`) : !kids.length ? h('span', { class: 'hint' }, '暂无子路由，网线直连或点击配对即可扩展。') : null)
  );
}

function nodeTbl(ctx, topo, arch, aCfg, ro, reload, localIsAgent = false, ctrlIp = '', meshData = null) {
  const allNodes = [topo.root.node, ...topo.kids.filter((k) => !k.disc).map((k) => k.node)];
  return tbl([
    { label: '节点 / 房间标签', render: (e) => {
      const n = e.node, isR = e === topo.root, isNodeCtrl = isR ? !localIsAgent : (localIsAgent && isCtrl(n));
      return row(7, dot(e.disc ? 'warn' : isNodeCtrl ? 'info' : isOn(n) ? 'ok' : ''), h('div', null, h('strong', null, `${isNodeCtrl ? '[主路由] ' : isR ? '[本机节点] ' : ''}${n.name || n.model || n.ip || macOf(n) || '节点'}`), h('div', { class: 'hint' }, [n.room || (isNodeCtrl ? 'Controller' : isR ? 'Agent' : '未设房间标签'), n.model].filter(Boolean).join(' · '))));
    } },
    { label: '状态', render: (e) => bdg(e.disc ? 'warn' : e === topo.root || isOn(e.node) ? 'ok' : 'muted', e.disc ? '待纳管' : e === topo.root || isOn(e.node) ? '在线' : '离线') },
    { label: '回程 / 协议', render: (e) => row(6, bdg(e.bh.tone, e.bh.label), bdg('muted', pLbl(e.node))) },
    { label: '射频状态', render: (e) => renderRadioPills(e.node) },
    { label: 'IP / MAC', mono: true, render: (e) => h('div', null, h('div', null, e.node.ip || '--'), h('div', { class: 'hint' }, macOf(e.node) || '--')) },
    { label: '终端', mono: true, align: 'right', render: (e) => `${Math.max(e.clis.length, cliOf(e.node) ?? 0)} 台` },
    { label: '操作', align: 'right', render: (e) => {
      const isR = e === topo.root;
      const isUpCtrl = localIsAgent && !isR && (isCtrl(e.node) || Boolean(ctrlIp && e.node?.ip && String(e.node.ip).trim() === String(ctrlIp).trim()));
      const isSub = !isR && !e.disc && !isUpCtrl;
      const lbl = localIsAgent && (e.disc || isUpCtrl) ? '查看' : (e.disc ? '纳管' : isSub ? '全控台' : '管理');
      return btn(lbl, isSub ? 'btn-sm btn-primary' : 'btn-sm', false, () => nodeDrw(ctx, e.node, e.disc, e.clis, arch, aCfg, ro, reload, isR, localIsAgent, ctrlIp, meshData, allNodes));
    } },
  ], [topo.root, ...topo.kids], '暂无 Mesh 节点');
}

export async function renderMeshTab(ctx) {
  const wrap = cls('stack'), host = cls('stack air-desk');
  wrap.appendChild(host);
  const mobileDefault = typeof window !== 'undefined' && window.innerWidth > 0 && window.innerWidth <= 768;
  let pairTick = null, pollTick = null, topoView = mobileDefault ? 'list' : 'graph', formDirty = false, loadSeq = 0;
  const expCli = new Set();
  const expanded = new Map();
  const section = (key, initial) => ({
    class: 'details-card', open: (expanded.get(key) ?? initial) || undefined,
    onToggle: ev => { if (ev.currentTarget.isConnected) expanded.set(key, ev.currentTarget.open); },
  });
  const clearTimers = () => { if (pairTick) clearInterval(pairTick); if (pollTick) clearTimeout(pollTick); pairTick = pollTick = null; };
  wrap._cleanup = clearTimers;
  createAutoRefresh({
    root: wrap,
    ctx,
    event: ['mesh.delta', 'clients.delta'],
    onData: (payload, ev) => {
      if (payload && typeof payload === 'object') {
        if (ev === 'mesh.delta') ctx.api?.primeCache?.(API, payload, 5000);
        else if (ev === 'clients.delta') ctx.api?.primeCache?.('/api/clients/list', payload, 5000);
      }
      const run = () => (typeof ctx.api?.withSilentReuse === 'function' ? ctx.api.withSilentReuse(load) : load());
      preserveUiState(wrap, run);
    },
    intervalMs: 8000,
    shouldPause: () => Boolean(pollTick) || formDirty,
    onTick: () => load(),
  });
  host.addEventListener('input', () => { formDirty = true; });
  host.addEventListener('change', () => { formDirty = true; });

  async function load() {
    const seq = ++loadSeq;
    const [mRes, cRes] = await Promise.allSettled([ctx.api.get(API), ctx.api.get('/api/clients/list')]);
    if (seq !== loadSeq) return;
    formDirty = false;
    clearTimers();
    clearEl(host);
    if (mRes.status === 'rejected') {
      host.appendChild(alrt('danger', '读取 Mesh 组网状态失败', spr(10, h('span', null, String(mRes.reason?.message || mRes.reason)), btn('重试', 'btn-sm', false, load))));
      return;
    }
    const d = mRes.value || {};
    const clients = cRes.status === 'fulfilled' && Array.isArray(cRes.value?.clients) ? cRes.value.clients : [];
    const cliErr = cRes.status === 'rejected' ? String(cRes.reason?.message || cRes.reason || '请求失败') : '';
    const ro = !!(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    const nodes = Array.isArray(d.nodes) ? d.nodes : [], disc = Array.isArray(d.discovered) ? d.discovered : [], protos = Array.isArray(d.protocols) ? d.protocols : [];
    const run = !!(d.running || d.zmeshd_running || d.prplmesh_running);
    const arch = d.arch_mode || (d.engine === 'prplmesh' ? 'prplmesh' : 'zmesh_hybrid'), isPrpl = arch === 'prplmesh';
    const eng = isPrpl ? 'prplMesh EasyMesh' : 'ZMesh 混合模式';
    let rem = +(d.pair_remaining || 0);
    const ctrlNode = nodes.find((n) => isLocalCtrl(n, d)) || null, managed = nodes.filter((n) => n !== ctrlNode);
    const onN = d.nodes_online ?? nodes.filter(isOn).length, totN = d.nodes_total ?? nodes.length;
    const aCfg = { u: d.ubus_user || 'root', hasP: !!d.has_ubus_pass };
    const localIsAgent = String(d.role || '').toLowerCase() === 'agent';

    if (disc.length) {
      const adoptAllB = !localIsAgent ? btn('一键全部纳管', 'btn-sm btn-primary', ro || isPrpl, () =>
        mPost(ctx, { action: 'adopt_all_discovered' }, (r) => {
          const rpc = r?.rpc_result || r || {}, okC = rpc.adopted ?? disc.length, fC = rpc.failed ?? 0;
          return fC > 0 ? `已纳管 ${okC} 台，${fC} 台失败（请点击节点单独配置凭据）` : `已一键纳管全部 ${okC} 台子节点`;
        }, load, adoptAllB, '正在批量纳管…', ro || isPrpl)) : null;
      host.appendChild(alrt('info', `发现 ${disc.length} 台在线子节点尚未纳管`, spr(10, h('span', null, localIsAgent ? '当前本机处于 Agent 模式，仅主路由可执行纳管操作。' : isPrpl ? 'prplMesh 引擎请通过配对窗或节点详情查看入网状态。' : '点击右侧一键纳管并同步主路由 Wi-Fi；也可点击拓扑节点单独配置房间标签与凭据。'), !isPrpl && !localIsAgent ? adoptAllB : null)));
    }

    const topo = buildTopo(ctx, ctrlNode, managed, disc, d, clients);
    const fttrCnt = managed.filter((n) => bhOf(n, false).k === 'fttr').length;
    const wiredCnt = managed.filter((n) => bhOf(n, false).k === 'wired').length;
    const wlCnt = managed.filter((n) => bhOf(n, false).k === 'wireless').length;
    const bhSummary = [fttrCnt ? `光纤 ${fttrCnt}` : '', wiredCnt ? `有线 ${wiredCnt}` : '', wlCnt ? `无线 ${wlCnt}` : ''].filter(Boolean).join(' · ') || (managed.length ? '回程类型未知' : '单机运行');
    const totalCli = [topo.root, ...topo.kids].reduce((acc, e) => acc + Math.max(e.clis.length, cliOf(e.node) ?? 0), 0);
    host.appendChild(h('div', { class: 'stat-grid' },
      tile('Mesh 节点', `${onN}/${totN}`, disc.length ? `待纳管 ${disc.length} 台` : localIsAgent ? '本机 Agent' : '主控运行中', run ? 'ok' : 'neutral'),
      tile('回程构成', String(managed.length), bhSummary, fttrCnt || wiredCnt ? 'info' : wlCnt ? 'warn' : 'neutral'),
      tile('拓扑终端', cliErr ? '—' : String(totalCli), cliErr ? '终端采集异常' : '全网实时关联', 'info'),
      tile('组网引擎', isPrpl ? 'prplMesh' : 'ZMesh', run ? '守护进程运行中' : d.enabled ? '待启动' : '已待机', run ? 'ok' : d.enabled ? 'warn' : 'neutral')
    ));
    const topoSlot = cls('stack air-topology');
    const openPair = () => pairDlg(ctx, { running: run, pairRem: rem, arch }, ro, load);
    const pLbl = (s) => (s > 0 ? `配对扫描中 (${s}s)` : '开启配对 / 扫描');
    const pairBtn = btn(pLbl(rem), 'btn-sm btn-primary', ro, openPair);
    const tabs = [['graph', '拓扑图'], ['list', '节点列表']].map(([id, l]) => [id, h('button', { type: 'button', class: `scenario-chip${topoView === id ? ' active' : ''}`, onClick: () => { if (topoView !== id) { topoView = id; paintTopo(); } } }, l)]);
    const paintTopo = () => {
      tabs.forEach(([id, b]) => { b.setAttribute('aria-pressed', String(topoView === id)); b.className = `scenario-chip${topoView === id ? ' active' : ''}`; });
      clearEl(topoSlot);
      topoSlot.appendChild(topoView === 'graph'
        ? svgTopo(ctx, topo, expCli, (k) => { expCli.has(k) ? expCli.delete(k) : expCli.add(k); paintTopo(); }, d, arch, aCfg, ro, load, cliErr, openPair)
        : nodeTbl(ctx, topo, arch, aCfg, ro, load, localIsAgent, d.controller_ip || '', d));
    };
    paintTopo();

    if (rem > 0) {
      pairTick = setInterval(() => { if (!wrap.isConnected) return clearTimers(); rem = Math.max(0, rem - 1); pairBtn.textContent = pLbl(rem); if (rem <= 0) clearInterval(pairTick); }, 1000);
      pollTick = setTimeout(() => { if (wrap.isConnected) load(); }, 6000);
    }

    const topoHead = spr(10,
      row(8, h('h3', null, 'Mesh 组网拓扑'), bdg(run ? 'ok' : d.enabled ? 'warn' : 'muted', h('span', { class: 'row', style: { gap: '6px' } }, dot(run ? 'ok' : d.enabled ? 'warn' : ''), run ? `${eng} · ${onN}/${totN} 在线` : d.enabled ? `${eng} · 待运行` : '未启用'))),
      row(8, h('div', { class: 'scenario-inline', role: 'group', 'aria-label': '拓扑显示方式' }, ...tabs.map(([, b]) => b)), pairBtn)
    );
    const syncDis = ro || localIsAgent;
    const syncB = !isPrpl ? btn('同步主路由 Wi-Fi 到节点', 'btn-sm', syncDis, () => mPost(ctx, { action: 'sync_all' }, (r) => `已下发全网同步${r?.dispatched != null ? `（${r.dispatched} 台节点）` : ''}`, load, syncB, '同步中…', syncDis)) : null;
    if (syncB && localIsAgent) syncB.title = '当前本机处于子节点 (Agent) 模式，不可发起主路由 Wi-Fi 同步';

    const bhPolicy = String(d.backhaul_policy || d.backhaul_mode || d.backhaul || 'wired').toLowerCase();
    const hasWirelessBhPolicy = bhPolicy === 'auto' || bhPolicy === 'wireless';
    const wirelessSatCount = managed.filter((n) => bhOf(n, false).k === 'wireless').length;
    const mkBandSwitch = (band, label, isDisabled) => {
      const cb = chk(!isDisabled, ro);
      cb.className = 'apple-switch';
      cb.dataset.meshBand = band;
      cb.setAttribute('aria-label', label);
      cb.addEventListener('change', async (ev) => {
        ev?.stopPropagation?.();
        const nextDisabled = !cb.checked;
        if (!nextDisabled) {
          cb.disabled = true;
          const res = await mPost(ctx, { action: 'switch_bands', band, disabled: false }, `已开启${label}频段`, load, null, '', ro);
          if (!res) { cb.checked = false; cb.disabled = ro; }
          return;
        }
        // Revert until confirmed so ESC/backdrop dismiss never leaves toggle out of sync.
        cb.checked = true;
        const riskLines = [`关闭${label}将同时停用主路由及支持远程射频控制的有线子节点的对应频段（90 秒内未确认将自动回滚）。`];
        if (hasWirelessBhPolicy || wirelessSatCount > 0) {
          const policyTxt = bhPolicy === 'wireless' ? '无线回程' : '自动/无线回程';
          riskLines.push(
            band === '5g' && hasWirelessBhPolicy
              ? `回程风险警告：当前回程策略为「${policyTxt}」${wirelessSatCount > 0 ? `且存在 ${wirelessSatCount} 台无线回程子节点` : ''}，关闭 5G 可能导致无线子节点失联或被主控拒绝。`
              : `回程风险提示：${wirelessSatCount > 0 ? `检测到 ${wirelessSatCount} 台无线回程子节点（关闭时将自动跳过非有线节点以免失联）` : `当前回程策略为「${policyTxt}」`}，请确认回程链路不受影响。`
          );
        }
        const cancelB = btn('取消', '', false, () => { cb.checked = true; ctx.store.closeModal(); });
        const confirmB = btn(`确认关闭${label}`, 'btn-danger', ro, () =>
          mPost(ctx, { action: 'switch_bands', band, disabled: true }, `已关闭${label}频段`, load, confirmB, '应用中…', ro, true)
        );
        ctx.store.openModal(
          `关闭${label}频段`,
          cls('stack', alrt(hasWirelessBhPolicy || wirelessSatCount > 0 ? 'warn' : 'info', `确定关闭${label}？`, riskLines.join(' '))),
          cls('row', cancelB, confirmB)
        );
      });
      return h('label', { class: 'mesh-band-toggle' }, cb, h('span', null, label));
    };
    const bandBar = !isPrpl && !localIsAgent
      ? h('div', { class: 'mesh-band-bar' },
          mkBandSwitch('2g', '全网 2.4G', !!d.band_2g_disabled),
          mkBandSwitch('5g', '全网 5G', !!d.band_5g_disabled)
        )
      : null;

    host.appendChild(crd(topoHead, cls('stack',
      h('div', { class: 'spread air-toolbar' },
        bandBar || h('span', { class: 'hint' }, localIsAgent ? '当前本机为子节点 (Agent)，上游主控为只读视图。' : '点击节点可设置房间标签、查看回程速率/终端或执行定位与解绑。'),
        row(8, syncB, !isPrpl && !localIsAgent ? btn('+ 手动纳管', 'btn-sm', ro, () => adoptDlg(ctx, null, aCfg, ro, load)) : null)
      ), topoSlot
    )));

    const noPrpl = d.prplmesh_installed === false;
    const enC = chk(d.enabled, ro);
    enC.className = 'apple-switch';
    const scC = chk(d.smart_connect !== false, ro);
    scC.className = 'apple-switch';
    const archS = sel(ARCH.map(([v, l]) => [v, v === 'prplmesh' && noPrpl ? `${l}（未安装）` : l, v === 'prplmesh' && noPrpl]), arch, ro);
    const roleS = sel(ROLE, d.role === 'agent' ? 'agent' : 'controller', ro);
    const bhS = sel(BH, d.backhaul_policy || d.backhaul_mode || (d.backhaul === 'ethernet' ? 'wired' : d.backhaul) || 'wired', ro);
    const encS = sel(ENC, d.encryption || 'sae-mixed', ro);
    const rawSsid = String(d.ssid || '');
    const ssidI = inp({ disabled: ro, maxlength: 32, placeholder: '留空沿用主路由 SSID', value: rawSsid === 'ZMesh' && !d.enabled ? '' : rawSsid });
    const keepHint = '留空保持原密码不变，不改开放网络';
    const passI = pwIn(d.has_passphrase ? '已保存，留空不改' : keepHint, ro);
    const enc5S = sel(ENC, d.encryption_5g || d.encryption || 'sae-mixed', ro);
    const ssid5I = inp({ disabled: ro, maxlength: 32, placeholder: '留空沿用主路由 5G SSID', value: String(d.ssid_5g || '') });
    const pass5I = pwIn(d.has_passphrase_5g ? '已保存，留空不改' : keepHint, ro);
    const blC = chk(d.blind_plug_wan, ro), oemC = chk(d.oem_direct_pair, ro), wpsC = chk(d.wps_gate_1905, ro);
    const ftAutoC = chk(d.fttr_auto_enroll !== false, ro), ftCascC = chk(d.fttr_cascade, ro);
    const uUsrI = inp({ disabled: ro, placeholder: 'root', value: d.ubus_user || 'root' });
    const uPasI = pwIn(d.has_ubus_pass ? '已存，留空不改' : 'OpenWrt / QWRT 纳管密码', ro);
    const clrU = chk(false, ro || !d.has_ubus_pass);

    const b2Title = h('strong', { class: 'sub-head' });
    const b2Bdg = bdg('info', '双频合一');
    const bandBox = (t, b, sEl, eEl, pEl) => h('div', { class: 'rf-band-col' },
      h('div', { class: 'rf-band-head' }, t, b),
      fld('Wi-Fi 名称 (SSID)', sEl),
      fld('加密方式', eEl),
      fld('Wi-Fi 密码', pEl, keepHint)
    );
    const box2g = bandBox(b2Title, b2Bdg, ssidI, encS, passI);
    const box5g = bandBox(h('strong', { class: 'sub-head' }, '5 GHz 同步网络'), bdg('info', '5 GHz'), ssid5I, enc5S, pass5I);
    const wifiGrid = cls('rf-dual-grid', box2g, box5g);
    const syncSc = () => {
      const on = scC.checked;
      b2Title.textContent = on ? '统一同步网络 (2.4G + 5G)' : '2.4 GHz 同步网络';
      b2Bdg.textContent = on ? '双频合一' : '2.4 GHz';
      b2Bdg.className = `badge ${on ? 'badge-info' : 'badge-ok'}`;
      box5g.style.display = on ? 'none' : '';
      wifiGrid.className = on ? 'stack' : 'rf-dual-grid';
    };
    syncSc();
    scC.addEventListener('change', syncSc);

    const r5 = d.roam_rssi_5g ?? d.roam_rssi_threshold, r2 = d.roam_rssi_2g;
    const rProtos = [d.roam_11k !== false ? '11k' : '', d.roam_11v !== false ? '11v' : '', d.roam_11r ? '11r' : ''].filter(Boolean);
    const rssiTxt = [r5 != null ? `5G ${r5} dBm` : '', r2 != null ? `2.4G ${r2} dBm` : '', rProtos.join('/')].filter(Boolean).join(' · ');
    const roamRow = rssiTxt
      ? h('div', { class: 'switch-row' },
          h('div', null, h('div', { class: 'switch-title' }, '漫游协同阈值'), h('div', { class: 'hint mono' }, rssiTxt)),
          ctx.store?.navigate ? btn('漫游设置', 'btn-sm', false, () => ctx.store.navigate('wireless/roaming')) : null)
      : null;

    const zOnly = cls('stack',
      cls('grid-3', swRow('盲插 WAN 纳管', '直连自动转有线 AP', blC), swRow('原厂直连配对', 'FTTR / 中兴直连', oemC), swRow('1905 WPS 门控', '仅配对窗放行入网', wpsC)),
      cls('grid-2', swRow('FTTR 自动纳管', '从光猫上线自动入网', ftAutoC), swRow('FTTR 级联扩展', '允许从光猫下挂子节点', ftCascC)),
      cls('grid-2', fld('OpenWrt / QWRT 纳管账号', uUsrI), fld('OpenWrt / QWRT 纳管密码', cls('stack', uPasI, d.has_ubus_pass ? h('label', { class: 'row hint' }, clrU, '清空已存纳管密码') : null))),
      protos.length ? row(6, h('span', { class: 'hint' }, '已加载协议：'), ...protos.map((p) => bdg(p.loaded !== false && p.enabled !== false ? 'info' : 'muted', `${p.label || p.name || P_MAP[p.id] || p.id}${p.rx_matched > 0 ? ` · ${p.rx_matched}` : ''}`))) : cls('hint', '协议模块在 Mesh 引擎运行后按需加载。')
    );
    const syncArch = () => { zOnly.style.display = archS.value === 'prplmesh' ? 'none' : ''; };
    syncArch();
    archS.addEventListener('change', syncArch);

    const instB = noPrpl ? btn('一键安装 prplMesh 插件', 'btn-sm btn-primary', ro, async () => {
      const idle = instB.textContent;
      instB.disabled = true; instB.textContent = '正在下载安装…';
      try {
        const r = await ctx.api.post('/api/system/packages', { action: 'install', package: 'prplmesh-helper', name: 'prplmesh-helper' }, { timeoutMs: 60000 });
        if (r?.ok === false || (r?.exit_code != null && +r.exit_code !== 0)) throw new Error(r?.message || r?.error || r?.output || `退出码 ${r?.exit_code}`);
        ctx.store.toast('prplMesh 插件已安装就绪，可切换至 EasyMesh 引擎', 'ok');
        await load();
      } catch (e) {
        ctx.store.toast(`安装失败：${e?.message || e}`, 'danger');
        instB.disabled = ro; instB.textContent = idle;
      }
    }) : null;

    const saveB = h('button', { type: 'submit', class: 'btn btn-primary btn-sm', disabled: ro }, '保存并应用');
    const cfgForm = h('form', {
      class: 'stack',
      onSubmit: (ev) => {
        ev.preventDefault();
        if (noPrpl && enC.checked && archS.value === 'prplmesh') return ctx.store.toast('请先安装 prplMesh 插件', 'warn');
        const s2 = ssidI.value.trim(), s5 = ssid5I.value.trim(), badPw = (p) => p && (utf8Len(p) < 8 || utf8Len(p) > 63);
        if ((s2 && utf8Len(s2) > 32) || (!scC.checked && s5 && utf8Len(s5) > 32)) return ctx.store.toast('Wi-Fi 名称不能超过 32 字节', 'warn');
        if (badPw(passI.value) || (!scC.checked && badPw(pass5I.value))) return ctx.store.toast('Wi-Fi 密码需为 8–63 字节（留空保持不变）', 'warn');
        const body = { action: 'save', enabled: enC.checked, arch_mode: archS.value, role: roleS.value, backhaul_policy: bhS.value, backhaul_mode: bhS.value, smart_connect: scC.checked, ssid: s2, encryption: encS.value };
        if (passI.value) body.passphrase = passI.value;
        if (!scC.checked) {
          let effS5 = s5;
          if (!effS5) {
            const prev5 = String(d.ssid_5g || '').trim();
            const base = s2 || String(d.ssid || '').trim();
            const suf = String(d.ssid_5g_suffix || '-5G');
            if (prev5 && !/^(zmesh|zwrt)$/i.test(prev5)) effS5 = prev5;
            else if (base && !/^(zmesh|zwrt)$/i.test(base)) {
              const cand = `${base}${suf}`;
              if (utf8Len(cand) <= 32) effS5 = cand;
              else if (enc5S.value !== encS.value) return ctx.store.toast(`请填写 5 GHz Wi-Fi 名称（自动拼接 ${suf} 超过 32 字节）`, 'warn');
            }
          }
          body.ssid_5g = effS5;
          body.encryption_5g = enc5S.value;
          if (pass5I.value) body.passphrase_5g = pass5I.value;
        }
        if (archS.value !== 'prplmesh') {
          Object.assign(body, { blind_plug_wan: blC.checked, oem_direct_pair: oemC.checked, wps_gate_1905: wpsC.checked, fttr_auto_enroll: ftAutoC.checked, fttr_cascade: ftCascC.checked, ubus_user: uUsrI.value.trim() || 'root' });
          if (uPasI.value) body.ubus_pass = uPasI.value;
          else if (clrU.checked) body.clear_ubus_pass = true;
        }
        mPost(ctx, body, enC.checked ? 'Mesh 引擎配置已保存并应用' : 'Mesh 引擎已停用', load, saveB, '应用中…', ro);
      },
    },
      instB ? h('div', { class: 'ota-box ota-box-hi spread', style: { gap: '12px' } }, h('div', { class: 'stack', style: { gap: '3px' } }, h('strong', { style: { color: 'var(--accent)' } }, 'prplMesh EasyMesh 插件未安装（按需下载）'), h('span', { class: 'hint' }, '内置 ZMesh 可直接启用；需 EasyMesh 异品牌组网可一键安装。')), instB) : null,
      swRow('启用多协议 Mesh 组网', '按需启动所选组网引擎，自动同步子节点无线配置', enC),
      cls('grid-3', fld('组网引擎', archS), fld('节点角色', roleS), fld('回程策略', bhS)),
      swRow('双频合一 (Smart Connect)', '关闭后可独立配置 2.4G / 5G 同步网络', scC),
      wifiGrid,
      roamRow,
      zOnly,
      cls('spread', h('span', { class: 'hint mono' }, d.al_mac ? `本机 AL ${d.al_mac}` : eng), saveB)
    );

    host.appendChild(h('details', section('engine', !d.enabled),
      h('summary', null, h('span', { class: 'row', style: { gap: '8px' } }, h('span', null, 'Mesh 引擎与同步配置'), bdg(d.enabled ? 'info' : 'muted', eng))),
      cls('details-body', cfgForm)
    ));

    // ZTE OEM Advanced Sync (zte_acd) Configuration Card (ZMesh only)
    if (!isPrpl) {
      const acdC = chk(d.zte_acd, ro);
      acdC.className = 'apple-switch';
      const guestEnC = chk(d.guest_enabled, ro);
      guestEnC.className = 'apple-switch';
      const guestSsidI = inp({ disabled: ro, maxlength: 32, placeholder: '如 ZMesh-Guest', value: String(d.guest_ssid || '') });
      const guestKeyI = pwIn(d.has_guest_key ? '已保存，留空不改' : '8–63 位密码（留空为开放网络）', ro);
      const iotEnC = chk(d.iot_enabled, ro);
      iotEnC.className = 'apple-switch';
      const iotSsidI = inp({ disabled: ro, maxlength: 32, placeholder: '如 ZMesh-IoT（仅 2.4G）', value: String(d.iot_ssid || '') });
      const iotKeyI = pwIn(d.has_iot_key ? '已保存，留空不改' : '8–63 位密码（留空为开放网络）', ro);
      const hiddenC = chk(d.hidden, ro);
      hiddenC.className = 'apple-switch';
      const aclModeS = sel([
        ['disabled', '关闭 MAC 访问控制'],
        ['allow', '白名单（仅允许列表内 MAC 接入）'],
        ['deny', '黑名单（拒绝列表内 MAC 接入）'],
      ], d.acl_mode || 'disabled', ro);
      const initMacs = Array.isArray(d.acl_macs) ? d.acl_macs : [];
      const aclMacsTa = h('textarea', {
        class: 'textarea mono',
        disabled: ro,
        placeholder: '每行一个 MAC 地址（如 aa:bb:cc:dd:ee:ff），支持逗号或空格分隔',
        rows: 3,
      });
      aclMacsTa.value = initMacs.join('\n');
      const beaconI = inp({ type: 'number', min: 20, max: 1000, disabled: ro, value: String(d.beacon_interval ?? 100) });
      const maxHopI = inp({ type: 'number', min: 1, max: 8, disabled: ro, value: String(d.max_hop ?? 4) });
      const txp2gI = inp({ type: 'number', min: 0, max: 100, disabled: ro, value: String(d.txpower_2g ?? 0) });
      const txp5gI = inp({ type: 'number', min: 0, max: 100, disabled: ro, value: String(d.txpower_5g ?? 0) });

      const guestFields = cls('grid-2', fld('访客 Wi-Fi 名称 (SSID)', guestSsidI), fld('访客 Wi-Fi 密码', guestKeyI, '留空保持原密码不变'));
      const iotFields = cls('grid-2', fld('IoT Wi-Fi 名称 (SSID)', iotSsidI), fld('IoT Wi-Fi 密码', iotKeyI, '留空保持原密码不变'));
      const aclListBox = fld('MAC 访问控制列表', aclMacsTa, '中兴原厂从猫单频段最多应用前 32 条（双频合计 64 条）');
      const syncAcdVis = () => {
        guestFields.style.display = guestEnC.checked ? '' : 'none';
        iotFields.style.display = iotEnC.checked ? '' : 'none';
        aclListBox.style.display = aclModeS.value === 'disabled' ? 'none' : '';
      };
      syncAcdVis();
      guestEnC.addEventListener('change', syncAcdVis);
      iotEnC.addEventListener('change', syncAcdVis);
      aclModeS.addEventListener('change', syncAcdVis);

      const acdSaveB = btn('保存并同步到节点', 'btn-primary btn-sm', ro || localIsAgent, async () => {
        const gSsid = guestSsidI.value.trim(), iSsid = iotSsidI.value.trim();
        const badPw = (p) => p && (utf8Len(p) < 8 || utf8Len(p) > 63);
        if (gSsid && utf8Len(gSsid) > 32) return ctx.store.toast('访客 SSID 不能超过 32 字节', 'warn');
        if (iSsid && utf8Len(iSsid) > 32) return ctx.store.toast('IoT SSID 不能超过 32 字节', 'warn');
        if (badPw(guestKeyI.value)) return ctx.store.toast('访客 Wi-Fi 密码需为 8–63 字节（留空不改）', 'warn');
        if (badPw(iotKeyI.value)) return ctx.store.toast('IoT Wi-Fi 密码需为 8–63 字节（留空不改）', 'warn');

        const rawTokens = aclMacsTa.value.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
        const aclMacs = [];
        for (const tok of rawTokens) {
          const norm = nMac(tok);
          if (!MAC_RE.test(norm) || norm === '00:00:00:00:00:00' || norm === 'ff:ff:ff:ff:ff:ff') {
            return ctx.store.toast(`MAC 列表包含无效地址：${tok}`, 'warn');
          }
          if (!aclMacs.includes(norm)) aclMacs.push(norm);
        }
        if (aclMacs.length > 128) return ctx.store.toast('MAC 列表最多支持 128 条', 'warn');

        const bInt = Math.round(Number(beaconI.value));
        if (!Number.isFinite(bInt) || bInt < 20 || bInt > 1000) return ctx.store.toast('Beacon 间隔需在 20–1000 ms 之间', 'warn');
        const mHop = Math.round(Number(maxHopI.value));
        if (!Number.isFinite(mHop) || mHop < 1 || mHop > 8) return ctx.store.toast('最大跳数需在 1–8 之间', 'warn');
        const p2 = Math.round(Number(txp2gI.value));
        const p5 = Math.round(Number(txp5gI.value));
        if (!Number.isFinite(p2) || p2 < 0 || p2 > 100 || !Number.isFinite(p5) || p5 < 0 || p5 > 100) {
          return ctx.store.toast('发射功率百分比需在 0–100 之间（0=跟随从猫默认）', 'warn');
        }

        const payload = {
          action: 'save',
          zte_acd: acdC.checked,
          guest_enabled: guestEnC.checked,
          guest_ssid: gSsid,
          iot_enabled: iotEnC.checked,
          iot_ssid: iSsid,
          hidden: hiddenC.checked,
          acl_mode: aclModeS.value,
          acl_macs: aclMacs,
          beacon_interval: bInt,
          max_hop: mHop,
          txpower_2g: p2,
          txpower_5g: p5,
        };
        if (guestKeyI.value) payload.guest_key = guestKeyI.value;
        if (iotKeyI.value) payload.iot_key = iotKeyI.value;
        await mPost(ctx, payload, 'ZTE OEM 高级同步配置已保存并触发下发', load, acdSaveB, '保存并同步中…', ro || localIsAgent);
      });

      const acdBody = cls('stack',
        swRow('开启 ZTE OEM 高级同步 (zte_acd)', '开启后向中兴原厂从猫同步多 BSS（访客/IoT）、隐藏 SSID、MAC ACL、Beacon 间隔与发射功率百分比', acdC),
        h('div', { class: 'rf-band-col' },
          swRow('访客 Wi-Fi (2.4G + 5G)', '为来访设备提供独立访客网络同步下发至从猫', guestEnC),
          guestFields
        ),
        h('div', { class: 'rf-band-col' },
          swRow('IoT 物联网专网 (2.4G)', '为智能家居设备下发独立 2.4G IoT SSID', iotEnC),
          iotFields
        ),
        swRow('隐藏主 Wi-Fi 广播 (Hidden SSID)', '主网络不广播 SSID，仅已知设备连接', hiddenC),
        h('div', { class: 'rf-band-col' },
          fld('MAC 访问控制模式', aclModeS),
          aclListBox
        ),
        cls('grid-2',
          fld('Beacon 广播间隔 (ms)', beaconI, '范围 20–1000 ms，默认 100 ms'),
          fld('Mesh 最大级联跳数', maxHopI, '范围 1–8 跳，默认 4'),
          fld('2.4G 发射功率百分比 (%)', txp2gI, '0 = 跟随从猫默认，1–100%'),
          fld('5G 发射功率百分比 (%)', txp5gI, '0 = 跟随从猫默认，1–100%')
        ),
        spr(8, h('span', { class: 'hint' }, localIsAgent ? '当前本机为 Agent 模式，仅主路由可修改高级同步策略。' : '保存后将重载 zmeshd 并通过 1905.1 / ZTE 0x0B 自动推送至在线从猫。'), acdSaveB)
      );

      host.appendChild(h('details', section('sync', !!d.zte_acd),
        h('summary', null, h('span', { class: 'row', style: { gap: '8px' } }, h('span', null, 'ZTE OEM 高级同步 (zte_acd)'), bdg(d.zte_acd ? 'ok' : 'muted', d.zte_acd ? '已开启' : '未开启'))),
        cls('details-body', acdBody)
      ));
    }
  }

  await load();
  return wrap;
}
