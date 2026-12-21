// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Mesh Networking View — Issue #35 Topology, Room Grouping, Batch Adoption & Engine Isolation

import {
  h,
  clearEl,
  renderAlert,
  renderBadge,
  renderCard,
  renderSwitchRow,
} from '../../lib/ui-kit.js';

const API = '/api/wireless/mesh';
const ARCH = [
  ['zmesh_hybrid', 'ZMesh 混合模式'],
  ['prplmesh', 'prplMesh EasyMesh'],
];
const ROLE = [
  ['controller', '主路由 (Controller)'],
  ['agent', '子节点 (Agent)'],
];
const BH = [
  ['auto', '有线优先 / 无线回程'],
  ['wired', '仅有线回程'],
  ['wireless', '无线回程'],
];
const ENC = [
  ['sae-mixed', 'WPA2 / WPA3 混合'],
  ['sae', 'WPA3-SAE'],
  ['psk2', 'WPA2-PSK'],
];
const PROTOS = [
  ['zte_oem', 'ZTE 原厂'],
  ['easymesh', 'EasyMesh'],
  ['owrt_ubus', 'QWRT / OpenWrt'],
  ['aimesh', 'ASUS AiMesh'],
  ['tplink_tpds', 'TP-Link TPDS'],
  ['zml2', 'ZMesh L2'],
  ['zmesh_ext', 'ZMesh 扩展'],
];
const P_MAP = Object.fromEntries(PROTOS);
const ROOM_PRESETS = ['客厅', '主卧', '次卧', '书房', '餐厅', '阳台', '走廊'];
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

const cls = (c, ...ch) => h('div', { class: c }, ...ch);
const fld = (l, el, hint) =>
  h('div', { class: 'field' }, h('label', null, l), el, hint ? h('small', { class: 'hint' }, hint) : null);
const btn = (t, c, dis, onClick) =>
  h('button', { type: 'button', class: c ? `btn ${c}` : 'btn', disabled: !!dis, onClick }, t);
const chk = (on, dis) => h('input', { type: 'checkbox', checked: !!on, disabled: !!dis });
const inp = (o) => h('input', { class: 'input', ...o });
const sel = (opts, val, dis) => {
  const s = h(
    'select',
    { class: 'select', disabled: !!dis },
    ...opts.map(([v, l, d]) => h('option', { value: v, selected: val === v, disabled: !!d }, l))
  );
  s.value = opts.some(([v]) => v === val) ? val : opts[0][0];
  return s;
};
const dot = (tone) => h('span', { class: `status-dot ${tone ? `is-${tone}` : ''}`.trim() });

const isCtrl = (n) =>
  /^(controller|master)$/i.test(n?.role || '') ||
  String(n?.backhaul_type || n?.backhaul || '').toLowerCase() === 'root';
const isOn = (n) => (typeof n?.online === 'boolean' ? n.online : isCtrl(n));
const macOf = (n) => String(n?.al_mac || n?.mac || n?.br_mac || '').trim();
const idOf = (n) => macOf(n) || String(n?.node_id || n?.ip || '');
const cliOf = (n) =>
  n?.client_count != null && !Number.isNaN(Number(n.client_count))
    ? Number(n.client_count)
    : Array.isArray(n?.clients)
      ? n.clients.length
      : null;

function classifyBackhaul(n) {
  const raw = String(n?.backhaul_type || n?.backhaul || '').toLowerCase();
  if (raw === 'root' || isCtrl(n)) {
    return { kind: 'root', tone: 'info', label: '主路由', color: 'var(--blue)' };
  }
  if (raw === 'fttr' || raw.includes('光') || String(n?.proto_id || '') === 'zte_oem') {
    const tx = Number(n?.link_tx_mbps || n?.tx_mbps || 0);
    return {
      kind: 'fttr',
      tone: 'ok',
      label: `FTTR 光纤${tx >= 2000 ? ' 2.5G' : tx >= 1000 ? ' 1G' : ''}`,
      color: 'var(--green-dot)',
    };
  }
  // IMPORTANT: Check wireless BEFORE wired so "wireless" never matches /wire/!
  if (/wireless|wifi|wlan|4addr|无线/.test(raw)) {
    const rssi = n?.link_rssi_dbm ?? n?.rssi;
    const hasRssi = rssi != null && Number(rssi) !== 0;
    const tone = hasRssi && Number(rssi) < -75 ? 'warn' : 'info';
    return {
      kind: 'wireless',
      tone,
      label: `无线回程${hasRssi ? ` (${rssi} dBm)` : ''}`,
      color: 'var(--amber-dot)',
    };
  }
  if (/eth|wired|ethernet|lan|有线/.test(raw)) {
    const tx = Number(n?.link_tx_mbps || n?.tx_mbps || 0);
    return {
      kind: 'wired',
      tone: 'ok',
      label: `有线${tx >= 2500 ? ' 2.5G' : tx >= 1000 ? ' 1G' : tx > 0 ? ` ${tx}M` : ''}`,
      color: 'var(--blue)',
    };
  }
  return { kind: 'unknown', tone: 'muted', label: raw || '回程未知', color: 'var(--muted)' };
}

function protoLabel(n) {
  const id = String(n?.proto_id || n?.protocol || '');
  return n?.protocol_label || P_MAP[id] || id || '--';
}

function checkMeshRpcOk(res) {
  if (!res || typeof res !== 'object') return;
  if (res.ok === false) {
    throw new Error(res.message || res.error || '操作被主控拒绝');
  }
  const rpc = res.rpc_result;
  if (rpc && typeof rpc === 'object' && rpc.ok === false) {
    throw new Error(rpc.error || rpc.message || 'Mesh 守护进程返回执行失败');
  }
}

async function runMeshPost(ctx, body, okMsg, reload, b, busy, idle, ro, closeModal = false) {
  if (b) {
    b.disabled = true;
    b.textContent = busy;
  }
  try {
    const res = await ctx.api.post(API, body, { timeoutMs: 60000 });
    checkMeshRpcOk(res);
    if (closeModal) ctx.store.closeModal();
    if (okMsg) ctx.store.toast(typeof okMsg === 'function' ? okMsg(res) : okMsg, 'ok');
    if (reload) await reload();
    return res;
  } catch (e) {
    ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
    if (b) {
      b.disabled = ro;
      b.textContent = idle;
    }
    return null;
  }
}

function openPairModal(ctx, st, ro, reload) {
  let mode = 'wired';
  const box = cls('stack');
  const list = cls('stack');
  const paint = () => {
    clearEl(list);
    const steps =
      mode === 'wired'
        ? [
            ['1', '网线直连', '子节点 WAN/LAN 直连主路由 LAN 口。'],
            ['2', '开启 120s 发现窗', '按需拉起引擎并扫描周边可纳管子节点。'],
            ['3', '一键纳管入网', '已配对自动上拓扑，待纳管节点可一键全部纳管。'],
          ]
        : [
            ['1', '近距通电', '子节点置于主路由 2 米内通电待配。'],
            ['2', '开启配对窗口', '主路由开放 120s 配对门控并触发子节点配对按键。'],
            ['3', '移位回连', '同步主路由无线凭据后移至目标房间通电回连。'],
          ];
    for (const [n, t, d] of steps) {
      list.appendChild(
        cls('switch-row', cls('row', renderBadge('info', n), h('div', null, h('strong', null, t), cls('hint', d))))
      );
    }
  };
  const wB = btn('有线连接', 'scenario-pill active', false, () => {
    mode = 'wired';
    wB.className = 'scenario-pill active';
    aB.className = 'scenario-pill';
    paint();
  });
  const aB = btn('无线配网', 'scenario-pill', false, () => {
    mode = 'wireless';
    aB.className = 'scenario-pill active';
    wB.className = 'scenario-pill';
    paint();
  });
  paint();
  if (!st.running) {
    box.appendChild(renderAlert('info', 'Mesh 引擎当前待机', '开启配对窗口将按当前所选引擎按需拉起服务。'));
  }

  const go = async (act, b, idle, busy) => {
    const r = await runMeshPost(ctx, { action: act, arch_mode: st.arch }, null, null, b, busy, idle, ro, false);
    if (!r) return;
    clearEl(box);
    const on = act === 'open_pair_window';
    const rem = r.pair_remaining != null ? Number(r.pair_remaining) : on ? 120 : 0;
    box.appendChild(
      renderAlert(
        on && rem > 0 ? 'ok' : 'info',
        on ? (rem > 0 ? `配对窗已开启（剩余 ${rem}s）` : '已发送配对触发指令') : '配对窗已关闭',
        on ? '10–30 秒内将自动发现周边节点并更新拓扑。' : '已恢复常规态。'
      )
    );
    if (st.arch !== 'prplmesh') stopB.style.display = on && rem > 0 ? '' : 'none';
    ctx.store.toast(on ? (rem > 0 ? `配对窗已开启（${rem}s）` : '已触发配对扫描') : '已关闭配对窗', 'ok');
    b.disabled = ro;
    b.textContent = idle;
    await reload();
  };

  const pairB = btn('开启 120s 配对窗', 'btn-primary', ro, () =>
    go('open_pair_window', pairB, '开启 120s 配对窗', '开启中…')
  );
  const stopB = btn('关闭窗口', 'btn-danger', ro, () => go('stop_pair', stopB, '关闭窗口', '关闭中…'));
  stopB.style.display = st.arch !== 'prplmesh' && st.pairRem > 0 ? '' : 'none';

  ctx.store.openModal(
    '添加节点 / 开启配对',
    cls('stack', cls('spread', h('strong', null, '组网方式'), cls('scenario-pills', wB, aB)), list, box),
    cls('row', btn('关闭', '', false, () => ctx.store.closeModal()), stopB, pairB)
  );
}

function openAdoptModal(ctx, item, cfg, ro, reload) {
  const hostIn = inp({ class: 'input mono', placeholder: '192.168.10.2', value: item?.ip || '' });
  const pSel = sel(
    [['owrt_ubus', 'QWRT / OpenWrt (ubus)'], ...PROTOS.filter(([v]) => v !== 'owrt_ubus')],
    item?.proto_id || item?.protocol || 'owrt_ubus',
    false
  );
  const macIn = inp({
    class: 'input mono',
    placeholder: '可选 AL MAC (xx:xx:xx:xx:xx:xx)',
    value: MAC_RE.test(macOf(item)) ? macOf(item) : '',
  });
  const portIn = inp({ class: 'input mono', type: 'number', min: 1, max: 65535, value: '80' });
  const uIn = inp({ placeholder: '留空使用全局账号', value: cfg.u || 'root' });
  const pIn = inp({
    type: 'password',
    autocomplete: 'new-password',
    placeholder: cfg.hasP ? '留空沿用全局纳管密码' : '设备管理密码（可选）',
  });

  const goB = btn('确认纳管', 'btn-primary', ro, () => {
    const host = hostIn.value.trim();
    const mac = macIn.value.trim();
    if (!host && !mac) {
      ctx.store.toast('请填写设备 IP 或 AL MAC', 'warn');
      return;
    }
    const body = { action: 'adopt', proto: pSel.value };
    if (host) body.host = host;
    if (mac) body.al_mac = mac;
    if (uIn.value.trim()) body.username = uIn.value.trim();
    if (pIn.value) body.password = pIn.value;
    const pt = Number(portIn.value);
    if (pt > 0 && pt <= 65535) body.port = Math.round(pt);
    runMeshPost(ctx, body, `已下发纳管（${host || mac}）`, reload, goB, '纳管中…', '确认纳管', ro, true);
  });

  ctx.store.openModal(
    item ? `纳管子节点 · ${item.name || item.model || item.ip || macOf(item)}` : '手动纳管设备',
    cls(
      'stack',
      renderAlert('info', '受控本机直连通道', '管理凭据经本机 Socket 直接提交给主控，不落命令行、不回显明文。'),
      cls(
        'grid-2',
        fld('设备 IP / 主机', hostIn),
        fld('纳管协议', pSel),
        fld('AL MAC', macIn),
        fld('端口', portIn),
        fld('管理账号', uIn),
        fld('管理密码', pIn)
      )
    ),
    cls('row', btn('取消', '', false, () => ctx.store.closeModal()), goB)
  );
}

function openNodeInspectorDrawer(ctx, { node, isDiscovered, arch, aCfg, ro, reload }) {
  const mac = macOf(node);
  const validMac = MAC_RE.test(mac);
  const ctrl = isCtrl(node);
  const bh = classifyBackhaul(node);
  const displayName = node.name || node.model || node.ip || mac || 'Mesh 节点';
  const curRoom = String(node.room || '').trim();

  const roomIn = inp({
    placeholder: '如 客厅 / 主卧 / 书房（留空取消分组）',
    maxlength: 64,
    disabled: ro || !validMac,
    value: curRoom,
  });

  const saveRoomB = btn('保存房间标签', 'btn-sm btn-primary', ro || !validMac, async () => {
    const res = await runMeshPost(
      ctx,
      { action: 'set_node_room', al_mac: mac, mac, room: roomIn.value.trim() },
      roomIn.value.trim() ? `已将「${displayName}」归入「${roomIn.value.trim()}」` : `已清除「${displayName}」房间标签`,
      async () => {
        ctx.store.closeDrawer();
        await reload();
      },
      saveRoomB,
      '保存中…',
      '保存房间标签',
      ro || !validMac,
      false
    );
    return res;
  });

  const roomPills = h(
    'div',
    { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
    ...ROOM_PRESETS.map((rm) =>
      h(
        'button',
        {
          type: 'button',
          class: `scenario-pill ${curRoom === rm ? 'active' : ''}`.trim(),
          disabled: ro || !validMac,
          onClick: () => {
            roomIn.value = rm;
          },
        },
        rm
      )
    )
  );

  const actionNodes = [];
  if (isDiscovered) {
    const adoptBtn = btn('一键纳管此节点', 'btn-primary', ro || arch === 'prplmesh', () => {
      ctx.store.closeDrawer();
      openAdoptModal(ctx, node, aCfg, ro, reload);
    });
    actionNodes.push(adoptBtn);
  } else if (!ctrl && validMac && arch !== 'prplmesh') {
    const syncB = btn('同步 Wi-Fi 配置', '', ro, () =>
      runMeshPost(
        ctx,
        { action: 'node_action', al_mac: mac, node_action: 'wireless_sync' },
        `已向「${displayName}」下发 Wi-Fi 同步`,
        reload,
        syncB,
        '同步中…',
        '同步 Wi-Fi 配置',
        ro,
        false
      )
    );
    actionNodes.push(syncB);
    if (node.capabilities?.locate) {
      const locB = btn('指示灯定位', '', ro, () =>
        runMeshPost(
          ctx,
          { action: 'node_action', al_mac: mac, node_action: 'locate' },
          `已触发「${displayName}」闪烁定位`,
          null,
          locB,
          '触发中…',
          '指示灯定位',
          ro,
          false
        )
      );
      actionNodes.push(locB);
    }
    const rebB = btn('重启子节点', '', ro, () => {
      const okB = btn('确认重启', 'btn-danger', ro, () =>
        runMeshPost(
          ctx,
          { action: 'node_action', al_mac: mac, node_action: 'reboot' },
          `已向「${displayName}」发送重启指令`,
          async () => {
            ctx.store.closeDrawer();
            await reload();
          },
          okB,
          '重启中…',
          '确认重启',
          ro,
          true
        )
      );
      ctx.store.openModal(
        '重启子节点',
        renderAlert('warn', `确定重启「${displayName}」？`, '重启期间连接到该节点的终端将短暂漫游至其他节点。'),
        cls('row', btn('取消', '', false, () => ctx.store.closeModal()), okB)
      );
    });
    const unpB = btn('解绑移除', 'btn-danger', ro, () => {
      const okB = btn('确认解绑', 'btn-danger', ro, () =>
        runMeshPost(
          ctx,
          { action: 'unpair', al_mac: mac },
          `已解绑「${displayName}」`,
          async () => {
            ctx.store.closeDrawer();
            await reload();
          },
          okB,
          '解绑中…',
          '确认解绑',
          ro,
          true
        )
      );
      ctx.store.openModal(
        '解绑子节点',
        renderAlert('warn', `确定解绑「${displayName}」？`, `将移除 ${mac} 并停止 Wi-Fi 同步。`),
        cls('row', btn('取消', '', false, () => ctx.store.closeModal()), okB)
      );
    });
    actionNodes.push(rebB, unpB);
  }

  const kvStyle = { gridTemplateColumns: 'minmax(96px, 128px) minmax(0, 1fr)' };
  const body = cls(
    'stack',
    cls(
      'row',
      renderBadge(isOn(node) ? 'ok' : 'muted', isOn(node) ? '在线' : '离线'),
      renderBadge(bh.tone, bh.label),
      renderBadge('info', protoLabel(node)),
      isDiscovered ? renderBadge('warn', '待纳管') : null
    ),
    validMac
      ? h(
          'div',
          { class: 'rf-band-col' },
          h('strong', { style: { fontSize: '13.5px' } }, '房间 / 区域标签'),
          roomPills,
          h('div', { class: 'row', style: { gap: '8px' } }, roomIn, saveRoomB)
        )
      : null,
    h(
      'dl',
      { class: 'kv-list', style: kvStyle },
      h('dt', null, '角色'),
      h('dd', null, ctrl ? '主路由 (Controller)' : isDiscovered ? '待纳管子节点' : '已纳管子节点 (Agent)'),
      h('dt', null, '厂商 / 型号'),
      h('dd', null, [node.vendor, node.model].filter(Boolean).join(' · ') || '--'),
      h('dt', null, '管理 IP'),
      h('dd', { class: 'mono' }, node.ip || '--'),
      h('dt', null, 'AL MAC'),
      h('dd', { class: 'mono' }, mac || '--'),
      h('dt', null, '网口状态'),
      h('dd', { class: 'mono' }, node.port_count > 0 ? `${node.ports_up ?? 0} / ${node.port_count} 口在线` : '--'),
      h('dt', null, '关联终端数'),
      h('dd', { class: 'mono' }, cliOf(node) != null ? `${cliOf(node)} 台` : '--'),
      node.fw_ver ? h('dt', null, '固件版本') : null,
      node.fw_ver ? h('dd', { class: 'mono' }, node.fw_ver) : null
    ),
    actionNodes.length
      ? h(
          'div',
          { class: 'row', style: { gap: '8px', flexWrap: 'wrap', paddingTop: '8px', borderTop: '1px solid var(--line)' } },
          ...actionNodes
        )
      : null
  );

  ctx.store.openDrawer(displayName, body, {
    subtitle: [curRoom || '未分配房间', node.ip || mac].filter(Boolean).join(' · '),
    wide: true,
  });
}

function renderTopologyView(ctx, { controllerNode, managedChildren, discovered, d, arch, aCfg, ro, reload }) {
  const allChildren = [
    ...managedChildren.map((n) => ({ node: n, isDiscovered: false })),
    ...discovered.map((n) => ({ node: n, isDiscovered: true })),
  ];

  // Group children by room label (ordered: named rooms first, then 未分组)
  const roomMap = new Map();
  for (const item of allChildren) {
    const rm = String(item.node.room || '').trim() || '未分组';
    if (!roomMap.has(rm)) roomMap.set(rm, []);
    roomMap.get(rm).push(item);
  }
  const rooms = [...roomMap.entries()].sort(([a], [b]) => {
    if (a === '未分组') return 1;
    if (b === '未分组') return -1;
    return a.localeCompare(b, 'zh-Hans-CN');
  });

  const rootTitle = controllerNode?.name || controllerNode?.model || '本机主路由';
  const rootSub = [
    d.al_mac ? `AL ${d.al_mac}` : controllerNode?.ip || '',
    cliOf(controllerNode) != null ? `${cliOf(controllerNode)} 终端` : '',
  ]
    .filter(Boolean)
    .join(' · ');

  const rootCard = h(
    'div',
    {
      class: 'mlo-shared-box',
      style: {
        cursor: controllerNode ? 'pointer' : 'default',
        padding: '14px 16px',
      },
      onClick: () => {
        if (controllerNode) {
          openNodeInspectorDrawer(ctx, { node: controllerNode, isDiscovered: false, arch, aCfg, ro, reload });
        }
      },
    },
    h(
      'div',
      { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      h(
        'div',
        { class: 'row', style: { gap: '10px' } },
        dot('info'),
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 650, fontSize: '14.5px' } }, rootTitle),
          rootSub ? h('div', { class: 'mono hint' }, rootSub) : null
        )
      ),
      h(
        'div',
        { class: 'row', style: { gap: '6px' } },
        renderBadge('info', '主路由 · Controller'),
        renderBadge('muted', `${managedChildren.length} 已纳管${discovered.length ? ` · ${discovered.length} 待纳管` : ''}`)
      )
    )
  );

  if (allChildren.length === 0) {
    return cls(
      'stack',
      rootCard,
      h(
        'div',
        { class: 'empty-box' },
        '当前暂无已发现或已纳管的子节点。网线直连子路由或点击右上角「开启配对 / 扫描」即可自动发现。'
      )
    );
  }

  // Lightweight inline SVG stem linking controller to room groups
  const stemSvg = h(
    'div',
    { style: { display: 'flex', justifyContent: 'center', height: '20px', overflow: 'hidden' } },
    h('div', { style: { width: '2px', height: '20px', background: 'var(--border-strong)' } })
  );

  const groupsWrap = cls('stack');
  for (const [roomName, items] of rooms) {
    const grid = h(
      'div',
      {
        style: {
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(min(100%, 250px), 1fr))',
          gap: '12px',
        },
      },
      ...items.map(({ node, isDiscovered }) => {
        const bh = classifyBackhaul(node);
        const on = isOn(node);
        const name = node.name || node.model || node.ip || macOf(node) || '子节点';
        const cNum = cliOf(node);
        return h(
          'button',
          {
            type: 'button',
            class: 'rf-band-col',
            style: {
              textAlign: 'left',
              cursor: 'pointer',
              borderColor: isDiscovered ? 'var(--amber-border)' : 'var(--line)',
              background: isDiscovered ? 'var(--amber-soft)' : 'var(--soft)',
            },
            onClick: () => openNodeInspectorDrawer(ctx, { node, isDiscovered, arch, aCfg, ro, reload }),
          },
          h(
            'div',
            { class: 'rf-band-head', style: { width: '100%' } },
            h(
              'div',
              { class: 'row', style: { gap: '7px', minWidth: 0 } },
              dot(isDiscovered ? 'warn' : on ? 'ok' : ''),
              h(
                'strong',
                { style: { fontSize: '13.5px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } },
                name
              )
            ),
            renderBadge(isDiscovered ? 'warn' : on ? 'ok' : 'muted', isDiscovered ? '待纳管' : on ? '在线' : '离线')
          ),
          h(
            'div',
            { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
            renderBadge(bh.tone, bh.label),
            renderBadge('muted', protoLabel(node)),
            node.need_re_pair ? renderBadge('warn', '需重配') : null
          ),
          h(
            'div',
            { class: 'spread', style: { width: '100%', fontSize: '12px', color: 'var(--muted)' } },
            h('span', { class: 'mono' }, node.ip || macOf(node) || '--'),
            h(
              'span',
              { class: 'mono' },
              [node.port_count > 0 ? `${node.ports_up ?? 0}/${node.port_count} 口` : '', cNum != null ? `${cNum} 终端` : '']
                .filter(Boolean)
                .join(' · ') || '点击管理 →'
            )
          )
        );
      })
    );

    groupsWrap.appendChild(
      h(
        'div',
        { class: 'stack', style: { gap: '8px' } },
        h(
          'div',
          { class: 'row', style: { gap: '8px' } },
          h('strong', { style: { fontSize: '13px', color: 'var(--ink-2)' } }, roomName),
          renderBadge('muted', `${items.length} 台`)
        ),
        grid
      )
    );
  }

  return cls('stack', rootCard, stemSvg, groupsWrap);
}

export async function renderMeshTab(ctx) {
  const wrap = cls('stack');
  const host = cls('stack');
  wrap.appendChild(host);

  let pairTick = null;
  let pollTick = null;

  function clearTimers() {
    if (pairTick) {
      clearInterval(pairTick);
      pairTick = null;
    }
    if (pollTick) {
      clearTimeout(pollTick);
      pollTick = null;
    }
  }

  async function loadAndRender() {
    clearTimers();
    clearEl(host);
    let d;
    try {
      d = await ctx.api.get(API);
    } catch (e) {
      host.appendChild(
        renderAlert(
          'danger',
          '读取 Mesh 组网状态失败',
          h(
            'div',
            { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } },
            h('span', null, String(e?.message || e)),
            btn('重试', 'btn-sm', false, loadAndRender)
          )
        )
      );
      return;
    }

    const ro = !!(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    const nodes = Array.isArray(d.nodes) ? d.nodes : [];
    const disc = Array.isArray(d.discovered) ? d.discovered : [];
    // Honest protocol reporting: never fabricate 5 ready protocols when backend returns []
    const protos = Array.isArray(d.protocols) ? d.protocols : [];
    const run = !!(d.running || d.zmeshd_running || d.prplmesh_running);
    const arch = d.arch_mode || (d.engine === 'prplmesh' ? 'prplmesh' : 'zmesh_hybrid');
    const isPrpl = arch === 'prplmesh';
    const eng = isPrpl ? 'prplMesh EasyMesh' : 'ZMesh 混合模式';
    let rem = Number(d.pair_remaining || 0);

    const controllerNode = nodes.find(isCtrl) || null;
    const managedChildren = nodes.filter((n) => n !== controllerNode);
    const onN = d.nodes_online ?? nodes.filter(isOn).length;
    const totN = d.nodes_total ?? nodes.length;
    const aCfg = { u: d.ubus_user || 'root', hasP: !!d.has_ubus_pass };

    // 1. Issue #35 #1: Prominent top onboarding bar whenever discovered/unmanaged online nodes exist
    if (disc.length > 0) {
      const adoptAllB = btn('一键全部纳管', 'btn-sm btn-primary', ro || isPrpl, async () => {
        const res = await runMeshPost(
          ctx,
          { action: 'adopt_all_discovered' },
          (r) => {
            const rpc = r?.rpc_result || r || {};
            const okC = rpc.adopted ?? disc.length;
            const failC = rpc.failed ?? 0;
            return failC > 0 ? `已纳管 ${okC} 台，${failC} 台失败（请点击节点单独配置凭据）` : `已一键纳管全部 ${okC} 台子节点`;
          },
          loadAndRender,
          adoptAllB,
          '正在批量纳管…',
          '一键全部纳管',
          ro || isPrpl,
          false
        );
        return res;
      });
      host.appendChild(
        renderAlert(
          'info',
          `发现 ${disc.length} 台在线子节点尚未纳管`,
          h(
            'div',
            { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } },
            h(
              'span',
              null,
              isPrpl
                ? '当前为 prplMesh 引擎，请通过配对窗或节点详情查看 EasyMesh 入网状态。'
                : '这些设备已连接局域网或光口，点击右侧按钮一键纳管并同步主路由 Wi-Fi 凭据；也可点击下方拓扑节点单独设置房间与凭据。'
            ),
            !isPrpl ? adoptAllB : null
          )
        )
      );
    }

    // 2. Primary Topology Card (Topology + Room Grouping + Single Primary CTA)
    const pairBtnLabel = (s) => (s > 0 ? `配对扫描中 (${s}s)` : '开启配对 / 扫描');
    const pairBtn = btn(pairBtnLabel(rem), 'btn-sm btn-primary', ro, () =>
      openPairModal(ctx, { running: run, pairRem: rem, arch }, ro, loadAndRender)
    );

    if (rem > 0) {
      pairTick = setInterval(() => {
        if (!wrap.isConnected) {
          clearTimers();
          return;
        }
        rem = Math.max(0, rem - 1);
        pairBtn.textContent = pairBtnLabel(rem);
        if (rem <= 0) clearInterval(pairTick);
      }, 1000);
      pollTick = setTimeout(() => {
        if (wrap.isConnected) loadAndRender();
      }, 6000);
    }

    const topoHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        h('h3', null, 'Mesh 组网拓扑'),
        renderBadge(
          run ? 'ok' : d.enabled ? 'warn' : 'muted',
          h(
            'span',
            { class: 'row', style: { gap: '6px' } },
            dot(run ? 'ok' : d.enabled ? 'warn' : ''),
            run ? `${eng} · ${onN}/${totN} 在线` : d.enabled ? `${eng} · 待运行` : '未启用'
          )
        )
      ),
      pairBtn
    );

    const topoTools = h(
      'div',
      { class: 'spread', style: { gap: '8px', flexWrap: 'wrap', paddingTop: '8px', borderTop: '1px solid var(--line)' } },
      h(
        'span',
        { class: 'hint' },
        '点击任意节点卡片可设置房间标签、查看回程速率/终端或执行定位与解绑。'
      ),
      h(
        'div',
        { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
        !isPrpl
          ? (() => {
              const syncB = btn('同步主路由 Wi-Fi 到节点', 'btn-sm', ro, () =>
                runMeshPost(
                  ctx,
                  { action: 'sync_all' },
                  (r) => `已下发全网同步${r?.dispatched != null ? `（${r.dispatched} 台节点）` : ''}`,
                  loadAndRender,
                  syncB,
                  '同步中…',
                  '同步主路由 Wi-Fi 到节点',
                  ro,
                  false
                )
              );
              return syncB;
            })()
          : null,
        !isPrpl ? btn('+ 手动纳管', 'btn-sm', ro, () => openAdoptModal(ctx, null, aCfg, ro, loadAndRender)) : null,
        btn('刷新拓扑', 'btn-sm', false, loadAndRender)
      )
    );

    host.appendChild(
      renderCard(
        topoHead,
        cls(
          'stack',
          renderTopologyView(ctx, { controllerNode, managedChildren, discovered: disc, d, arch, aCfg, ro, reload: loadAndRender }),
          topoTools
        )
      )
    );

    // 3. Collapsed Engine & Sync Configuration Card (Progressive Disclosure)
    const enC = chk(d.enabled, ro);
    enC.className = 'apple-switch';
    const archS = sel(
      ARCH.map(([v, l]) => [
        v,
        v === 'prplmesh' && d.prplmesh_installed === false ? `${l}（未安装）` : l,
        v === 'prplmesh' && d.prplmesh_installed === false,
      ]),
      arch,
      ro
    );
    const roleS = sel(ROLE, d.role === 'agent' ? 'agent' : 'controller', ro);
    const bhS = sel(BH, d.backhaul_mode || (d.backhaul === 'ethernet' ? 'wired' : d.backhaul) || 'auto', ro);
    const encS = sel(ENC, d.encryption || 'sae-mixed', ro);

    // Avoid pre-filling backend fallback "ZMesh" as a forced override when user wanted inherit-from-main
    const rawSsid = String(d.ssid || '');
    const ssidI = inp({
      disabled: ro,
      placeholder: '留空沿用主路由当前 SSID',
      value: rawSsid === 'ZMesh' && !d.enabled ? '' : rawSsid,
    });
    const passI = inp({
      type: 'password',
      autocomplete: 'new-password',
      disabled: ro,
      placeholder: d.has_passphrase ? '已保存，留空保持不变' : '留空将保持主路由当前 Wi-Fi 密码不变',
    });
    const blC = chk(d.blind_plug_wan, ro);
    const oemC = chk(d.oem_direct_pair, ro);
    const wpsC = chk(d.wps_gate_1905, ro);
    const uUsrI = inp({ disabled: ro, placeholder: 'root', value: d.ubus_user || 'root' });
    const uPasI = inp({
      type: 'password',
      autocomplete: 'new-password',
      disabled: ro,
      placeholder: d.has_ubus_pass ? '已存，留空不改' : 'OpenWrt / QWRT 纳管密码',
    });
    const clrU = chk(false, ro || !d.has_ubus_pass);

    const zOnly = cls(
      'stack',
      cls(
        'grid-3',
        renderSwitchRow('盲插 WAN 纳管', '直连自动转有线 AP', blC),
        renderSwitchRow('原厂直连配对', '中兴原厂直连', oemC),
        renderSwitchRow('1905 WPS 门控', '仅配对窗放行入网', wpsC)
      ),
      cls(
        'grid-2',
        fld('OpenWrt / QWRT 纳管账号', uUsrI),
        fld(
          'OpenWrt / QWRT 纳管密码',
          cls('stack', uPasI, d.has_ubus_pass ? h('label', { class: 'row hint' }, clrU, '清空已存纳管密码') : null)
        )
      ),
      protos.length > 0
        ? h(
            'div',
            { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
            h('span', { class: 'hint' }, '已加载协议：'),
            ...protos.map((p) => {
              const ok = p.loaded !== false && p.enabled !== false;
              return renderBadge(
                ok ? 'info' : 'muted',
                `${p.label || p.name || P_MAP[p.id] || p.id}${p.rx_matched > 0 ? ` · ${p.rx_matched}` : ''}`
              );
            })
          )
        : h('div', { class: 'hint' }, '协议模块在 Mesh 引擎运行后按需加载。')
    );

    const syncArchUi = () => {
      zOnly.style.display = archS.value === 'prplmesh' ? 'none' : '';
    };
    syncArchUi();
    archS.addEventListener('change', syncArchUi);

    const installPrplB =
      d.prplmesh_installed === false
        ? btn('一键安装 prplMesh 插件', 'btn-sm btn-primary', ro, async () => {
            installPrplB.disabled = true;
            installPrplB.textContent = '正在下载安装…';
            try {
              const r = await ctx.api.post(
                '/api/system/packages',
                { action: 'install', package: 'prplmesh-helper', name: 'prplmesh-helper' },
                { timeoutMs: 60000 }
              );
              if (r?.ok === false || (r?.exit_code != null && Number(r.exit_code) !== 0)) {
                throw new Error(r?.message || r?.error || r?.output || `退出码 ${r?.exit_code}`);
              }
              ctx.store.toast('prplMesh 插件已安装就绪，可切换至 EasyMesh 引擎', 'ok');
              await loadAndRender();
            } catch (e) {
              ctx.store.toast(`安装失败：${e?.message || e}`, 'danger');
              installPrplB.disabled = ro;
              installPrplB.textContent = '一键安装 prplMesh 插件';
            }
          })
        : null;

    const saveB = h('button', { type: 'submit', class: 'btn btn-primary btn-sm', disabled: ro }, '保存并应用');
    const cfgForm = h(
      'form',
      {
        class: 'stack',
        onSubmit: (ev) => {
          ev.preventDefault();
          if (d.prplmesh_installed === false && enC.checked && archS.value === 'prplmesh') {
            ctx.store.toast('请先点击「一键安装 prplMesh 插件」后再切换至 EasyMesh 引擎', 'warn');
            return;
          }
          if (passI.value && passI.value.length < 8) {
            ctx.store.toast('同步 Wi-Fi 密码至少 8 位字符（留空则沿用主路由当前密码）', 'warn');
            return;
          }
          const body = {
            action: 'save',
            enabled: enC.checked,
            arch_mode: archS.value,
            role: roleS.value,
            backhaul_mode: bhS.value,
            ssid: ssidI.value.trim(),
            encryption: encS.value,
          };
          if (passI.value) body.passphrase = passI.value;
          // Only transmit ZMesh-exclusive options when arch_mode is zmesh_hybrid
          if (archS.value !== 'prplmesh') {
            body.blind_plug_wan = blC.checked;
            body.oem_direct_pair = oemC.checked;
            body.wps_gate_1905 = wpsC.checked;
            body.ubus_user = uUsrI.value.trim() || 'root';
            if (uPasI.value) body.ubus_pass = uPasI.value;
            else if (clrU.checked) body.clear_ubus_pass = true;
          }
          runMeshPost(
            ctx,
            body,
            enC.checked ? 'Mesh 引擎配置已保存并应用' : 'Mesh 引擎已停用',
            loadAndRender,
            saveB,
            '应用中…',
            '保存并应用',
            ro,
            false
          );
        },
      },
      installPrplB
        ? h(
            'div',
            { class: 'ota-box ota-box-hi spread', style: { gap: '12px', flexWrap: 'wrap' } },
            h(
              'div',
              { class: 'stack', style: { gap: '3px' } },
              h('strong', { style: { color: 'var(--accent)' } }, 'prplMesh EasyMesh 插件未安装（按需下载）'),
              h('span', { class: 'hint' }, '固件内置 ZMesh 混合模式可直接启用；如需标准 EasyMesh 异品牌组网可点击右侧一键安装。')
            ),
            installPrplB
          )
        : null,
      renderSwitchRow('启用多协议 Mesh 组网', '按需拉起所选引擎，停用时不占内存', enC),
      cls(
        'grid-2',
        fld('组网引擎', archS),
        fld('节点角色', roleS),
        fld('回程策略', bhS),
        fld('同步加密方式', encS),
        fld('同步 Wi-Fi 名称', ssidI, '留空自动沿用主路由当前 Wi-Fi 名称'),
        fld('同步 Wi-Fi 密码', passI, '留空将保持主路由当前 Wi-Fi 密码不变，绝不会改为无密码')
      ),
      zOnly,
      cls('spread', h('span', { class: 'hint mono' }, d.al_mac ? `本机 AL ${d.al_mac}` : eng), saveB)
    );

    host.appendChild(
      h(
        'details',
        { class: 'details-card', open: !d.enabled ? true : undefined },
        h(
          'summary',
          null,
          h(
            'span',
            { class: 'row', style: { gap: '8px' } },
            h('span', null, 'Mesh 引擎与同步配置'),
            renderBadge(d.enabled ? 'info' : 'muted', eng)
          )
        ),
        h('div', { class: 'details-body' }, cfgForm)
      )
    );
  }

  await loadAndRender();
  return wrap;
}
