// FerroOS 4.0 M5.3 — 5-Node Mesh Topology, Wired vs Wireless Backhaul, Zone SSID Policy & Sync Preview
import {
  h,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  clearNode,
  isReplay,
  notify,
  openSideDrawer,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const MAX_MESH_NODES = 5;

const ZONE_POLICY_LABELS = {
  follow_global: '跟随全局主 SSID',
  custom_zone: '节点独立分区 SSID',
  backhaul_only: '仅回程（不发射业务 SSID）',
};

function normalizeMesh(raw) {
  const rawNodes = Array.isArray(raw?.nodes) ? raw.nodes : [];
  const nodes = rawNodes.slice(0, MAX_MESH_NODES).map((n, idx) => {
    const roleRaw = String(n.role || (idx === 0 ? 'controller' : 'satellite')).toLowerCase();
    const isController = roleRaw === 'controller' || roleRaw === 'master' || idx === 0;
    const bhRaw = String(n.backhaul_type || n.backhaul || (isController ? 'local' : 'wired')).toLowerCase();
    const bhType = isController ? 'local' : bhRaw.includes('wire') && !bhRaw.includes('wireless') ? 'wired' : bhRaw.includes('eth') ? 'wired' : 'wireless';
    return {
      id: n.id || n.mac || `node_${idx}`,
      name: n.name || n.hostname || (isController ? '主路由 (Controller)' : `子节点 #${idx}`),
      mac: n.mac || '--',
      ip: n.ip || n.ipaddr || '--',
      role: isController ? 'controller' : 'satellite',
      online: Boolean(n.online ?? n.status === 'online' ?? isController),
      backhaul_type: bhType,
      backhaul_detail: n.backhaul_detail || (bhType === 'wired' ? (n.port || '有线以太网回程') : `${n.backhaul_band || '5G'} ${n.rssi ?? '--'} dBm`),
      link_rate_mbps: n.link_rate_mbps ?? null,
      rssi: n.rssi ?? null,
      clients: Number(n.clients ?? 0),
      zone_policy: n.zone_policy || 'follow_global',
      zone_ssid: n.zone_ssid || '',
      extra_bss_count: Number(n.extra_bss_count ?? 0),
      synced: Boolean(n.synced ?? true),
    };
  });

  const syncPreview = raw?.sync_preview || {
    global_ssid: raw?.ssid || raw?.global_ssid || '--',
    encryption: raw?.encryption || 'sae-mixed',
    guest_enabled: Boolean(raw?.guest_enabled ?? false),
    roaming_sync: Boolean(raw?.ieee80211k ?? true),
    deduped_extra_bss: Number(raw?.deduped_extra_bss ?? 0),
    target_nodes: nodes.filter((n) => n.role !== 'controller' && n.online).map((n) => n.name),
  };

  return {
    enabled: Boolean(raw?.enabled ?? false),
    arch_mode: raw?.arch_mode || 'zwrt_hybrid',
    wired_bh_active: Boolean(raw?.wired_bh_active ?? nodes.some((n) => n.backhaul_type === 'wired')),
    mesh0_suppressed: Boolean(raw?.mesh0_suppressed ?? raw?.wired_bh_active ?? true),
    nodes,
    syncPreview,
    receipt: raw?.receipt || null,
  };
}

export async function renderMeshSubView(ctx) {
  const root = h('div', { class: 'stack wireless-mesh-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    data: null,
    showPreview: false,
    selectedNodeId: null,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/wireless/mesh');
      state.data = normalizeMesh(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function triggerSync() {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止下发 Mesh 同步', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/wireless/mesh', {
        action: 'sync',
        dedupe_extra_bss: true,
      });
      state.lastReceipt = res?.receipt || null;
      notify(ctx, '已触发 Mesh 配置同步（已启用 extra_bss 去重与 5G 主射频保护）', 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `同步失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function openNodePolicyDrawer(node) {
    const replay = isReplay(ctx);
    const draft = {
      zone_policy: node.zone_policy,
      zone_ssid: node.zone_ssid,
    };
    let close = () => {};

    const body = h(
      'form',
      {
        style: { display: 'grid', gap: '10px' },
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (isReplay(ctx)) return;
          if (draft.zone_policy === 'custom_zone' && !draft.zone_ssid.trim()) {
            notify(ctx, '独立分区策略必须填写分区 SSID 名称', 'warn');
            return;
          }
          try {
            const res = await ctx.api.post('/api/v2/wireless/mesh', {
              action: 'set_node_policy',
              node_id: node.id,
              mac: node.mac,
              zone_policy: draft.zone_policy,
              zone_ssid: draft.zone_policy === 'custom_zone' ? draft.zone_ssid.trim() : '',
            });
            state.lastReceipt = res?.receipt || null;
            notify(ctx, `节点「${node.name}」分区 SSID 策略已更新`, 'ok');
            close();
            await load();
          } catch (err) {
            const e = parseApiError(err);
            notify(ctx, `策略保存失败 [${e.code}]: ${e.message}`, 'danger');
          }
        },
      },
      h('div', { class: 'mono', style: { fontSize: '12px', opacity: '0.85' } }, `${node.name} · MAC ${node.mac} · IP ${node.ip}`),
      h('div', { style: { fontSize: '12px' } }, `回程方式: ${node.backhaul_type === 'local' ? '主控节点' : node.backhaul_type === 'wired' ? '有线回程' : '无线回程'} (${node.backhaul_detail})`),
      h(
        'label',
        { class: 'field' },
        h('span', null, '节点分区 SSID 策略'),
        h(
          'select',
          {
            class: 'select',
            disabled: replay,
            onChange: (e) => {
              draft.zone_policy = e.target.value;
            },
          },
          ...Object.entries(ZONE_POLICY_LABELS).map(([k, label]) =>
            h('option', { value: k, selected: draft.zone_policy === k }, label)
          )
        )
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '自定义分区 SSID（仅 custom_zone 时生效）'),
        h('input', {
          class: 'input',
          disabled: replay,
          value: draft.zone_ssid,
          placeholder: '如 FerroNet-Study',
          onInput: (e) => {
            draft.zone_ssid = e.target.value;
          },
        })
      ),
      h('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: '8px' } }, writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, '保存分区策略'))
    );
    close = openSideDrawer(ctx, { title: `节点分区策略 · ${node.name}`, body }) || (() => {});
  }

  function renderTopology(d) {
    const controller = d.nodes.find((n) => n.role === 'controller') || {
      id: 'local_master',
      name: '主路由 (Controller)',
      mac: '本地主控',
      ip: '--',
      role: 'controller',
      online: true,
      backhaul_type: 'local',
      backhaul_detail: '主控核心',
      clients: 0,
      zone_policy: 'follow_global',
      zone_ssid: '',
    };
    const satellites = d.nodes.filter((n) => n !== controller).slice(0, MAX_MESH_NODES - 1);

    const nodeCard = (n, isMaster) => {
      const bhBadge = isMaster
        ? h('span', { class: 'badge badge-info' }, 'Controller 主节点')
        : !n.online
        ? h('span', { class: 'badge badge-danger' }, '离线')
        : n.backhaul_type === 'wired'
        ? h('span', { class: 'badge badge-ok' }, '有线回程 (Wired)')
        : h('span', { class: 'badge badge-warn' }, `无线回程 (${n.rssi !== null ? `${n.rssi} dBm` : 'Wireless'})`);
      const selected = state.selectedNodeId === n.id;
      return h(
        'div',
        {
          role: 'button',
          tabindex: '0',
          style: {
            padding: '10px 12px',
            borderRadius: '8px',
            border: selected
              ? '2px solid var(--accent-primary, #1464f7)'
              : !n.online
              ? '1px dashed var(--rc-fail-border, #fca5a5)'
              : '1px solid var(--border-default, #d6dee9)',
            background: isMaster ? 'var(--accent-soft, #e9f1ff)' : 'var(--bg-surface-alt, #f8fafc)',
            cursor: 'pointer',
            display: 'grid',
            gap: '4px',
          },
          onClick: () => {
            state.selectedNodeId = n.id;
            openNodePolicyDrawer(n);
          },
        },
        h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' } }, h('strong', null, n.name), bhBadge),
        h('div', { class: 'mono', style: { fontSize: '11.5px', opacity: '0.82' } }, `${n.mac} · ${n.ip}`),
        h('div', { style: { fontSize: '11.5px', opacity: '0.85' } }, `链路: ${n.backhaul_detail}${n.link_rate_mbps ? ` · ${n.link_rate_mbps} Mbps` : ''} · 终端 ${n.clients}`),
        h('div', { style: { fontSize: '11.5px' } }, `分区策略: ${ZONE_POLICY_LABELS[n.zone_policy] || n.zone_policy}${n.zone_ssid ? ` (${n.zone_ssid})` : ''}`)
      );
    };

    const emptySlots = Math.max(0, MAX_MESH_NODES - 1 - satellites.length);
    const satRow = [];
    for (const sat of satellites) {
      const lineStyle = !sat.online
        ? '2px dashed #dc2626'
        : sat.backhaul_type === 'wired'
        ? '2px solid #0284c7'
        : '2px dashed #d97706';
      satRow.push(
        h(
          'div',
          { style: { display: 'grid', gap: '6px', justifyItems: 'stretch' } },
          h('div', { style: { height: '16px', width: '0', justifySelf: 'center', borderLeft: lineStyle } }),
          nodeCard(sat, false)
        )
      );
    }
    for (let i = 0; i < emptySlots; i++) {
      satRow.push(
        h(
          'div',
          {
            style: {
              marginTop: '22px',
              padding: '12px',
              borderRadius: '8px',
              border: '1px dashed var(--border-default, #d6dee9)',
              textAlign: 'center',
              fontSize: '12px',
              opacity: '0.6',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            },
          },
          `空闲 Mesh 槽位 #${satellites.length + i + 2} / ${MAX_MESH_NODES}`
        )
      );
    }

    return h(
      'div',
      { style: { display: 'grid', gap: '8px' } },
      h('div', { style: { maxWidth: '380px', margin: '0 auto', width: '100%' } }, nodeCard(controller, true)),
      h('div', { style: { height: '2px', background: 'var(--border-default, #cbd5e1)', width: '80%', margin: '4px auto 0 auto' } }),
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '10px' } },
        ...satRow
      ),
      h(
        'div',
        { style: { display: 'flex', flexWrap: 'wrap', gap: '10px', fontSize: '11.5px', opacity: '0.85', marginTop: '4px' } },
        h('span', null, '━ 蓝色实线 = 有线回程 (Wired)'),
        h('span', null, '┄ 琥珀虚线 = 无线回程 (Wireless)'),
        h('span', null, '┄ 红色虚线 = 离线节点 · 点击任意节点编辑分区 SSID 策略')
      )
    );
  }

  function render() {
    clearNode(root);
    const d = state.data;

    root.appendChild(
      renderSectionHeader(
        'Mesh 5 节点全屋拓扑、回程状态与同步预览',
        '支持主控 + 4 子节点（共 5 节点）拓扑可视化，清晰区分有线回程与无线回程，支持节点分区 SSID 策略与配置下发前去重预览。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新拓扑')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, 'Mesh 同步 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载 1905 / LLDP Mesh 5 节点拓扑...'));
      return;
    }
    if (!d) return;

    const onlineCnt = d.nodes.filter((n) => n.online).length;
    const wiredCnt = d.nodes.filter((n) => n.backhaul_type === 'wired').length;
    const wirelessCnt = d.nodes.filter((n) => n.backhaul_type === 'wireless').length;

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('Mesh 节点容量', `${d.nodes.length} / ${MAX_MESH_NODES}`, `在线 ${onlineCnt} · 模式 ${d.arch_mode}`, d.enabled ? 'ok' : 'muted'),
        renderStatTile('有线 / 无线回程', `${wiredCnt} 有线 / ${wirelessCnt} 无线`, d.wired_bh_active ? 'wired_bh_active=true' : '混合/无线回程', wiredCnt > 0 ? 'ok' : 'info'),
        renderStatTile('5G 回程冲突防护', d.mesh0_suppressed ? 'mesh0 已收起保护' : '单回程受控', '严禁同 5G 叠加 mesh0+zmesh_bh_ap', 'ok')
      )
    );

    root.appendChild(
      renderAlert(
        'info',
        '5G 主射频防假启动护栏（回程互斥与 extra_bss 去重）',
        '当全有线回程（wired_bh_active）或已启用 zmesh_bh_ap 时自动收起 802.11s mesh0，严禁在同一 5G 射频叠加双回程；同步导入 extra_bss 时自动按 SSID 去重过滤与主 BSS 冲突的残留节。'
      )
    );

    root.appendChild(renderCard('Mesh 5 节点可视化拓扑图', renderTopology(d)));

    const nodeCols = [
      { label: '节点名 / MAC', render: (r) => h('div', null, h('strong', null, r.name), h('div', { class: 'mono', style: { fontSize: '11px', opacity: '0.78' } }, `${r.mac} · ${r.ip}`)) },
      {
        label: '回程状态',
        render: (r) =>
          r.role === 'controller'
            ? h('span', { class: 'badge badge-info' }, '主控节点')
            : h('span', { class: `badge ${r.backhaul_type === 'wired' ? 'badge-ok' : 'badge-warn'}` }, `${r.backhaul_type === 'wired' ? '有线回程' : '无线回程'} · ${r.backhaul_detail}`),
      },
      { label: '在线终端', key: 'clients', mono: true },
      {
        label: '节点分区 SSID 策略',
        render: (r) => `${ZONE_POLICY_LABELS[r.zone_policy] || r.zone_policy}${r.zone_ssid ? ` (${r.zone_ssid})` : ''}`,
      },
      {
        label: '操作',
        render: (r) => writeButton(ctx, { class: 'btn btn-sm', onClick: () => openNodePolicyDrawer(r) }, '分区策略'),
      },
    ];

    root.appendChild(renderCard('Mesh 节点明细与分区策略表', renderDataTable(nodeCols, d.nodes, '当前未加入任何 Mesh 子节点（仅主路由独立运行）')));

    // Sync Preview Card
    const sp = d.syncPreview;
    const previewBody = h(
      'div',
      { style: { display: 'grid', gap: '10px' } },
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' } },
        h('span', { style: { fontSize: '12.5px' } }, '下发前可预览即将同步至在线子节点的无线、访客、漫游与 extra_bss 去重清单。'),
        h(
          'div',
          { style: { display: 'flex', gap: '8px' } },
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => {
                state.showPreview = !state.showPreview;
                render();
              },
            },
            state.showPreview ? '收起同步预览' : '展开同步预览'
          ),
          writeButton(ctx, { class: 'btn btn-sm btn-primary', onClick: triggerSync }, '确认下发配置同步')
        )
      ),
      state.showPreview
        ? renderDataTable(
            [
              { label: '同步项', key: 'k' },
              { label: '待下发摘要', key: 'v', mono: true },
            ],
            [
              { k: '目标在线子节点', v: sp.target_nodes?.length ? sp.target_nodes.join(', ') : '无在线子节点' },
              { k: '主 SSID / 加密', v: `${sp.global_ssid} (${sp.encryption})` },
              { k: '访客网同步', v: sp.guest_enabled ? '启用' : '关闭' },
              { k: '802.11k/v/r 漫游同步', v: sp.roaming_sync ? '同步一致' : '关闭' },
              { k: 'extra_bss 去重过滤数', v: `${sp.deduped_extra_bss} 条重复项已拦截（防 5G VAP 冲突）` },
            ]
          )
        : null
    );
    root.appendChild(renderCard('Mesh 配置同步预览与下发', previewBody));
  }

  await load();
  return root;
}
