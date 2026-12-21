// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 ZMesh Multi-Protocol & prplmesh View (Zero Plaintext Secrets)

import {
  h,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';

const API = '/api/wireless/mesh';
const ARCH = [['zmesh_hybrid', 'ZMesh 全协议引擎'], ['prplmesh', 'prplmesh EasyMesh']];
const ROLE = [['controller', '主路由 (Controller)'], ['agent', '子节点 (Agent)']];
const BH = [['auto', '有线优先 / 无线回程'], ['wired', '仅有线回程'], ['wireless', '无线回程']];
const ENC = [['sae-mixed', 'WPA2 / WPA3 混合'], ['sae', 'WPA3-SAE'], ['psk2', 'WPA2-PSK']];
const PROTOS = [
  ['zte_oem', 'ZTE 原厂'],
  ['easymesh', 'EasyMesh'],
  ['owrt_ubus', 'QWRT / OpenWrt'],
  ['aimesh', 'ASUS AiMesh'],
  ['tplink_tpds', 'TP-Link TPDS'],
];
const P_MAP = Object.fromEntries([...PROTOS, ['zml2', 'ZMesh L2'], ['zmesh_ext', 'ZMesh 扩展']]);
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

const cls = (c, ...ch) => h('div', { class: c }, ...ch);
const clearEl = (el) => { while (el.firstChild) el.removeChild(el.firstChild); };
const fld = (l, el) => h('div', { class: 'field' }, h('label', null, l), el);
const btn = (t, c, dis, onClick) => h('button', { type: 'button', class: c ? `btn ${c}` : 'btn', disabled: !!dis, onClick }, t);
const chk = (on, dis) => h('input', { type: 'checkbox', checked: !!on, disabled: !!dis });
const inp = (o) => h('input', { class: 'input', ...o });
const sel = (opts, val, dis) => {
  const s = h('select', { class: 'select', disabled: !!dis }, ...opts.map(([v, l, d]) => h('option', { value: v, selected: val === v, disabled: !!d }, l)));
  s.value = opts.some(([v]) => v === val) ? val : opts[0][0];
  return s;
};
const sw = (t, s, c) => cls('switch-row', h('div', null, h('strong', null, t), s ? cls('hint', s) : null), c);
const pwdFld = (l, i, has, c) => fld(l, cls('stack', i, has ? h('label', { class: 'row hint' }, c, '清空已存密码') : null));

const isCtrl = (n) => /^(controller|master)$/i.test(n?.role || '') || String(n?.backhaul_type || n?.backhaul || '').toLowerCase() === 'root';
const isOn = (n) => (typeof n?.online === 'boolean' ? n.online : isCtrl(n));
const macOf = (n) => n?.al_mac || n?.mac || n?.br_mac || n?.node_id || '';
const cliOf = (n) => (n?.client_count != null && !Number.isNaN(Number(n.client_count)) ? Number(n.client_count) : Array.isArray(n?.clients) ? n.clients.length : null);
const pBadge = (n) => {
  const id = String(n?.proto_id || n?.protocol || '');
  return renderBadge(id === 'zte_oem' || id === 'easymesh' ? 'info' : id ? 'ok' : 'muted', n?.protocol_label || P_MAP[id] || id || '--');
};
const bhBadge = (n) => {
  const r = String(n?.backhaul_type || n?.backhaul || '').toLowerCase();
  if (r === 'root' || isCtrl(n)) return renderBadge('info', '主路由');
  if (r === 'fttr' || r.includes('光')) return renderBadge('ok', 'FTTR 光纤');
  if (/eth|wire|有线/.test(r)) {
    const tx = Number(n?.link_tx_mbps || n?.tx_mbps || 0);
    return renderBadge('ok', `有线${tx >= 2500 ? ' 2.5G' : tx >= 1000 ? ' 1G' : tx > 0 ? ` ${tx}M` : ''}`);
  }
  const rssi = n?.link_rssi_dbm ?? n?.rssi;
  return r ? renderBadge('info', `无线${rssi != null ? ` (${rssi} dBm)` : ''}`) : renderBadge('muted', '--');
};
const colName = (r, withRole) => {
  const sub = [r.vendor, r.model].filter(Boolean).join(' · ');
  return h('div', null, cls('row', h('strong', null, r.name || r.model || r.ip || macOf(r) || '节点'), withRole ? renderBadge(isCtrl(r) ? 'info' : 'muted', isCtrl(r) ? '主节点' : '子节点') : null), sub ? cls('hint', sub) : null);
};
const colIpMac = (r) => h('div', null, r.ip ? h('div', null, r.ip) : null, cls('hint mono', macOf(r) || '--'));

async function runPost(ctx, body, okMsg, reload, b, busy, idle, ro, close) {
  if (b) { b.disabled = true; b.textContent = busy; }
  try {
    const res = await ctx.api.post(API, body);
    if (close) ctx.store.closeModal();
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (reload) await reload();
    return res;
  } catch (e) {
    ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
    if (b) { b.disabled = ro; b.textContent = idle; }
    return null;
  }
}

function openPairModal(ctx, st, ro, reload) {
  let mode = 'wired';
  const box = cls('stack');
  const list = cls('stack');
  const paint = () => {
    clearEl(list);
    const steps = mode === 'wired'
      ? [['1', '网线盲插', '子节点 WAN/LAN 直连主路由 LAN 口。'], ['2', '开启 120s 发现窗', '按需拉起引擎并发现多协议周边设备。'], ['3', '上表 / 纳管', '已配对自动上表，待纳管见发现表。']]
      : [['1', '近距通电', '子节点置主路由 2 米内通电待配。'], ['2', '开启 WPS 窗口', '主路由开放 120s 门控并触发子节点配对。'], ['3', '移位回连', '同步完成后移至目标位置通电回连。']];
    for (const [n, t, d] of steps) {
      list.appendChild(cls('switch-row', cls('row', renderBadge('info', n), h('div', null, h('strong', null, t), cls('hint', d)))));
    }
  };
  const wB = btn('有线盲插', 'scenario-pill active', false, () => { mode = 'wired'; wB.className = 'scenario-pill active'; aB.className = 'scenario-pill'; paint(); });
  const aB = btn('无线配网', 'scenario-pill', false, () => { mode = 'wireless'; aB.className = 'scenario-pill active'; wB.className = 'scenario-pill'; paint(); });
  paint();
  if (!st.running) box.appendChild(renderAlert('info', '引擎未运行', '开启配对窗将按需拉起服务。'));

  const go = async (act, b, idle, busy) => {
    const r = await runPost(ctx, { action: act, arch_mode: st.arch }, null, null, b, busy, idle, ro, false);
    if (!r) return;
    clearEl(box);
    const on = act === 'open_pair_window';
    const rem = Number(r.pair_remaining || 120);
    box.appendChild(renderAlert(on ? 'ok' : 'info', on ? `配对窗已开启（${rem}s）` : '配对窗已关闭', on ? '10–30 秒后刷新拓扑或查看待纳管表。' : '已恢复常规态。'));
    stopB.style.display = on ? '' : 'none';
    ctx.store.toast(on ? `配对窗已开启（${rem}s）` : '已关闭配对窗', 'ok');
    b.disabled = ro; b.textContent = idle;
    await reload();
  };
  const pairB = btn('开启 120s 配对窗', 'btn-primary', ro, () => go('open_pair_window', pairB, '开启 120s 配对窗', '开启中…'));
  const stopB = btn('关闭窗口', 'btn-danger', ro, () => go('stop_pair', stopB, '关闭窗口', '关闭中…'));
  stopB.style.display = st.pairRem > 0 ? '' : 'none';

  ctx.store.openModal(
    '开启配对 / 扫描节点',
    cls('stack', cls('spread', h('strong', null, '组网方式'), cls('scenario-pills', wB, aB)), list, box),
    cls('row', btn('关闭', '', false, () => ctx.store.closeModal()), stopB, pairB)
  );
}

function openAdoptModal(ctx, item, cfg, ro, reload) {
  const hostIn = inp({ class: 'input mono', placeholder: '192.168.10.2', value: item?.ip || '' });
  const pSel = sel([['owrt_ubus', 'QWRT / OpenWrt (ubus)'], ...PROTOS.filter(([v]) => v !== 'owrt_ubus')], item?.proto_id || item?.protocol || 'owrt_ubus', false);
  const macIn = inp({ class: 'input mono', placeholder: '可选 AL MAC', value: MAC_RE.test(macOf(item)) ? macOf(item) : '' });
  const portIn = inp({ class: 'input mono', type: 'number', min: 1, max: 65535, value: '80' });
  const uIn = inp({ placeholder: '留空用全局账号', value: cfg.u || 'root' });
  const pIn = inp({ type: 'password', autocomplete: 'new-password', placeholder: cfg.hasP ? '留空沿用全局密码' : '设备密码（可选）' });

  const goB = btn('确认纳管', 'btn-primary', ro, () => {
    const host = hostIn.value.trim(), mac = macIn.value.trim();
    if (!host && !mac) { ctx.store.toast('请填写 IP 或 MAC', 'warn'); return; }
    const body = { action: 'adopt', proto: pSel.value };
    if (host) body.host = host;
    if (mac) body.al_mac = mac;
    if (uIn.value.trim()) body.username = uIn.value.trim();
    if (pIn.value) body.password = pIn.value;
    const pt = Number(portIn.value);
    if (pt > 0 && pt <= 65535) body.port = Math.round(pt);
    runPost(ctx, body, `已下发纳管（${host || mac}）`, reload, goB, '纳管中…', '确认纳管', ro, true);
  });

  ctx.store.openModal(
    item ? `一键纳管 · ${item.name || item.model || item.ip || macOf(item)}` : '手动纳管设备',
    cls('stack', renderAlert('info', '受控通道直连', '凭据经本机 Socket 直交主控，不进命令行、不回显明文。'), cls('grid-2', fld('设备 IP / 主机', hostIn), fld('纳管协议', pSel), fld('AL MAC', macIn), fld('端口', portIn), fld('管理账号', uIn), fld('管理密码', pIn))),
    cls('row', btn('取消', '', false, () => ctx.store.closeModal()), goB)
  );
}

function openUnpairModal(ctx, n, ro, reload) {
  const mac = macOf(n), name = n?.name || n?.model || mac;
  const okB = btn('确认解绑', 'btn-danger', ro, () => runPost(ctx, { action: 'unpair', al_mac: mac }, `已解绑「${name}」`, reload, okB, '解绑中…', '确认解绑', ro, true));
  ctx.store.openModal('解绑节点', renderAlert('warn', `确定解绑「${name}」？`, `将移除 ${mac} 并停止同步。`), cls('row', btn('取消', '', false, () => ctx.store.closeModal()), okB));
}

export async function renderMeshTab(ctx) {
  const wrap = cls('stack');
  const host = cls('stack');
  wrap.appendChild(host);

  async function loadAndRender() {
    clearEl(host);
    let d;
    try { d = await ctx.api.get(API); } catch (e) {
      host.appendChild(renderAlert('danger', '读取 Mesh 状态失败', String(e?.message || e)));
      return;
    }

    const ro = !!(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    const nodes = Array.isArray(d.nodes) ? d.nodes : [];
    const disc = Array.isArray(d.discovered) ? d.discovered : [];
    const protos = Array.isArray(d.protocols) && d.protocols.length ? d.protocols : PROTOS.map(([id, label]) => ({ id, label }));
    const run = !!(d.running || d.zmeshd_running || d.prplmesh_running);
    const arch = d.arch_mode || (d.engine === 'prplmesh' ? 'prplmesh' : 'zmesh_hybrid');
    const eng = arch === 'prplmesh' ? 'prplmesh EasyMesh' : 'ZMesh 全协议';
    const rem = Number(d.pair_remaining || 0);
    const onN = d.nodes_online ?? nodes.filter(isOn).length;
    const totN = d.nodes_total ?? nodes.length;
    const dCnt = d.discovered_count ?? disc.length;
    const cli = nodes.reduce((s, n) => s + (cliOf(n) || 0), 0);

    host.appendChild(
      cls(
        'stat-grid',
        renderStatTile('Mesh 运行状态', run ? '运行中' : d.enabled ? '已启用 · 未运行' : '未启用', rem > 0 ? `${eng} · 配对 ${rem}s` : `${eng}${d.version ? ` v${d.version}` : ''}`, run ? 'ok' : d.enabled ? 'warn' : 'neutral'),
        renderStatTile('在线拓扑节点', `${onN} / ${totN} 台`, cli > 0 ? `已纳管 · ${cli} 终端` : '已纳管拓扑', onN > 0 ? 'ok' : 'neutral'),
        renderStatTile('待纳管设备', `${dCnt} 台`, dCnt > 0 ? '下方一键纳管' : '扫描周边设备', dCnt > 0 ? 'info' : 'neutral'),
        renderStatTile('协议与同步', `${protos.filter((p) => p.loaded !== false && p.enabled !== false).length} 协议就绪`, `WSC ${d.wsc_handshakes ?? 0} · 漫游 ${d.roam_events ?? 0}`, 'info')
      )
    );

    const syncB = btn('全网同步 Wi-Fi 配置', 'btn-sm', ro, () =>
      runPost(ctx, { action: 'sync_all' }, (r) => `已下发同步${r?.dispatched != null ? `（${r.dispatched} 节点）` : ''}`, loadAndRender, syncB, '同步中…', '全网同步 Wi-Fi 配置', ro, false)
    );

    host.appendChild(
      cls(
        'scenario-bar',
        cls('row', ...protos.map((p) => {
          const ok = p.loaded !== false && p.enabled !== false;
          return renderBadge(ok ? (p.id === 'zte_oem' || p.id === 'easymesh' ? 'info' : 'ok') : 'muted', `${p.label || p.name || P_MAP[p.id] || p.id}${p.rx_matched > 0 ? ` · ${p.rx_matched}` : ''}`);
        })),
        cls('row', btn(rem > 0 ? `配对中 (${rem}s)` : '开启配对 / 扫描节点', 'btn-sm btn-primary', ro, () => openPairModal(ctx, { running: run, pairRem: rem, arch }, ro, loadAndRender)), syncB, btn('刷新拓扑', 'btn-sm', false, loadAndRender))
      )
    );

    const enC = chk(d.enabled, ro);
    const archS = sel(ARCH.map(([v, l]) => [v, v === 'prplmesh' && d.prplmesh_installed === false ? `${l}（未安装）` : l, v === 'prplmesh' && d.prplmesh_installed === false]), arch, ro);
    const roleS = sel(ROLE, d.role === 'agent' ? 'agent' : 'controller', ro);
    const bhS = sel(BH, d.backhaul_mode || (d.backhaul === 'ethernet' ? 'wired' : d.backhaul) || 'auto', ro);
    const encS = sel(ENC, d.encryption || 'sae-mixed', ro);
    const ssidI = inp({ disabled: ro, placeholder: '留空沿用主路由 SSID', value: d.ssid || '' });
    const passI = inp({ type: 'password', autocomplete: 'new-password', disabled: ro, placeholder: d.has_passphrase ? '已存，留空不改' : '留空沿用主路由密码' });
    const clrP = chk(false, ro || !d.has_passphrase);
    const blC = chk(d.blind_plug_wan, ro);
    const oemC = chk(d.oem_direct_pair, ro);
    const wpsC = chk(d.wps_gate_1905, ro);
    const uUsrI = inp({ disabled: ro, placeholder: 'root', value: d.ubus_user || 'root' });
    const uPasI = inp({ type: 'password', autocomplete: 'new-password', disabled: ro, placeholder: d.has_ubus_pass ? '已存，留空不改' : 'OpenWrt / QWRT 纳管密码' });
    const clrU = chk(false, ro || !d.has_ubus_pass);

    const zOnly = cls(
      'stack',
      cls('grid-3', sw('盲插 WAN 纳管', '直连转有线 AP', blC), sw('原厂直连配对', '中兴原厂直连', oemC), sw('1905 WPS 门控', '仅配对窗入网', wpsC)),
      cls('grid-2', fld('OpenWrt / QWRT 纳管账号', uUsrI), pwdFld('OpenWrt / QWRT 纳管密码', uPasI, d.has_ubus_pass, clrU))
    );
    zOnly.style.display = archS.value === 'prplmesh' ? 'none' : '';
    archS.addEventListener('change', () => { zOnly.style.display = archS.value === 'prplmesh' ? 'none' : ''; });

    const installPrplB = d.prplmesh_installed === false
      ? btn('一键下载并安装 prplMesh 插件', 'btn-sm btn-primary', ro, async () => {
        installPrplB.disabled = true; installPrplB.textContent = '正在下载安装…';
        try {
          const r = await ctx.api.post('/api/system/packages', { action: 'install', package: 'prplmesh-helper', name: 'prplmesh-helper' });
          if (r?.ok === false || (r?.exit_code != null && Number(r.exit_code) !== 0)) {
            throw new Error(r?.message || r?.error || r?.output || `退出码 ${r?.exit_code}`);
          }
          ctx.store.toast('prplMesh 插件已安装就绪，可切换至 EasyMesh 引擎', 'ok');
          await loadAndRender();
        } catch (e) {
          ctx.store.toast(`安装失败：${e?.message || e}`, 'danger');
          installPrplB.disabled = ro; installPrplB.textContent = '一键下载并安装 prplMesh 插件';
        }
      })
      : null;

    const saveB = h('button', { type: 'submit', class: 'btn btn-primary', disabled: ro }, '保存并应用');
    host.appendChild(
      renderCard(
        'Mesh 引擎与核心配置',
        h(
          'form',
          {
            class: 'stack',
            onSubmit: (ev) => {
              ev.preventDefault();
              if (d.prplmesh_installed === false && enC.checked && archS.value === 'prplmesh') {
                ctx.store.toast('请先点击上方「一键下载并安装 prplMesh 插件」后再切换至 EasyMesh 引擎', 'warn');
                return;
              }
              const body = { action: 'save', enabled: enC.checked, arch_mode: archS.value, role: roleS.value, backhaul_mode: bhS.value, blind_plug_wan: blC.checked, oem_direct_pair: oemC.checked, wps_gate_1905: wpsC.checked, ssid: ssidI.value.trim(), encryption: encS.value, ubus_user: uUsrI.value.trim() || 'root' };
              if (passI.value) body.passphrase = passI.value; else if (clrP.checked) body.clear_passphrase = true;
              if (uPasI.value) body.ubus_pass = uPasI.value; else if (clrU.checked) body.clear_ubus_pass = true;
              runPost(ctx, body, enC.checked ? 'Mesh 配置已应用' : 'Mesh 已停用', loadAndRender, saveB, '应用中…', '保存并应用', ro, false);
            },
          },
          installPrplB
            ? h('div', { class: 'ota-box ota-box-hi spread', style: { gap: '12px', flexWrap: 'wrap' } },
              h('div', { class: 'stack', style: { gap: '3px' } },
                h('strong', { style: { color: 'var(--accent)' } }, 'prplMesh 异品牌组网插件未安装（按需下载）'),
                h('span', { class: 'hint' }, '固件内置轻量 ZMesh 可直接开启；如需切换标准 EasyMesh (prplMesh)，请先点击右侧一键安装（约 5 MB）。')
              ),
              installPrplB
            )
            : null,
          sw('启用多协议 Mesh', '默认关闭不占内存，启用后按需拉起引擎', enC),
          cls('grid-2', fld('引擎模式', archS), fld('节点角色', roleS), fld('回程策略', bhS), fld('加密方式', encS), fld('同步 SSID', ssidI), pwdFld('同步 Wi-Fi 口令', passI, d.has_passphrase, clrP)),
          zOnly,
          cls('spread', cls('row', renderBadge(run ? 'ok' : d.enabled ? 'warn' : 'muted', run ? `${eng} 运行中` : d.enabled ? '已启用待运行' : '未启用'), d.al_mac ? h('span', { class: 'hint mono' }, `AL ${d.al_mac}`) : null), saveB)
        )
      )
    );

    const nAct = (n, act, msg) => runPost(ctx, { action: 'node_action', al_mac: macOf(n), node_action: act }, msg, loadAndRender, null, '', '', ro, false);

    host.appendChild(
      renderCard(
        cls('spread', h('h3', null, `已纳管 Mesh 拓扑节点 (${nodes.length})`), renderBadge(onN > 0 ? 'ok' : 'muted', `${onN} 在线`)),
        renderDataTable(
          [
            { key: 'name', label: '节点 / 型号', render: (r) => colName(r, true) },
            { key: 'proto_id', label: '协议', render: pBadge },
            { key: 'ip', label: 'IP / MAC', mono: true, render: colIpMac },
            { key: 'backhaul', label: '回程', render: bhBadge },
            { key: 'clients', label: '网口 / 终端', mono: true, render: (r) => [r.port_count > 0 ? `${r.ports_up ?? 0}/${r.port_count} 口` : '', cliOf(r) != null ? `${cliOf(r)} 终端` : ''].filter(Boolean).join(' · ') || '--' },
            { key: 'online', label: '状态', render: (r) => cls('row', renderBadge(isOn(r) ? 'ok' : 'muted', isOn(r) ? '在线' : '离线'), r.need_re_pair ? renderBadge('warn', '需重配') : null) },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (r) =>
                isCtrl(r) || !MAC_RE.test(macOf(r))
                  ? h('span', { class: 'hint' }, isCtrl(r) ? '本机主控' : '--')
                  : h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, r.capabilities?.locate ? btn('定位', 'btn-sm', ro, () => nAct(r, 'locate', '已触发定位')) : null, btn('同步', 'btn-sm', ro, () => nAct(r, 'wireless_sync', '已下发同步')), btn('解绑', 'btn-sm btn-danger', ro, () => openUnpairModal(ctx, r, ro, loadAndRender))),
            },
          ],
          nodes,
          '暂无已纳管节点；请先启用 Mesh 并开启配对扫描。'
        )
      )
    );

    const aCfg = { u: d.ubus_user || 'root', hasP: !!d.has_ubus_pass };
    host.appendChild(
      renderCard(
        cls('spread', h('h3', null, `周边待纳管设备 (${disc.length})`), btn('+ 手动纳管', 'btn-sm', ro, () => openAdoptModal(ctx, null, aCfg, ro, loadAndRender))),
        renderDataTable(
          [
            { key: 'name', label: '设备 / 型号', render: (r) => colName(r, false) },
            { key: 'proto_id', label: '协议', render: pBadge },
            { key: 'ip', label: 'IP / MAC', mono: true, render: colIpMac },
            { key: 'tx_status', label: '状态', render: (r) => renderBadge(r.tx_status === 'adopting' ? 'info' : r.need_re_pair ? 'warn' : 'muted', r.tx_status === 'adopting' ? '纳管中' : r.need_re_pair ? '待重配' : '待纳管') },
            { key: 'actions', label: '操作', align: 'right', render: (r) => btn(r.tx_status === 'adopting' ? '纳管中…' : '一键纳管', 'btn-sm btn-primary', ro || r.tx_status === 'adopting', () => openAdoptModal(ctx, r, aCfg, ro, loadAndRender)) },
          ],
          disc,
          '暂未发现待纳管设备；请直连网线或开启配对扫描。'
        )
      )
    );
  }

  await loadAndRender();
  return wrap;
}
