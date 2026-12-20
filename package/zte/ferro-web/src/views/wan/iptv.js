// FerroOS 4.0 M2.4 — IPTV Dedicated Network (Three One-Click Presets + Advanced Parameters)
import {
  h,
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
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const IPTV_PRESETS = [
  {
    id: 'ipoe_wan_only',
    title: '1. 单线复用（纯上游 IPoE / 组播）',
    desc: '不占用物理 LAN 口，通过 omcproxy / msd 将 IPTV 组播转发至全屋 LAN / 无线终端观看。',
    defaults: { mode: 'ipoe_wan_only', lan_ports: '', bridge_router_ipoe: false, l2_mcast_offload: true },
  },
  {
    id: 'ipoe_route',
    title: '2. 独立口路由（IPoE 路由 + 物理口绑定）',
    desc: '将指定物理口（如 lan4）划入独立 IPTV 路由网段并启用机顶盒 DHCP / 组播代理。',
    defaults: { mode: 'ipoe_route', lan_ports: 'lan4', bridge_router_ipoe: false, l2_mcast_offload: true },
  },
  {
    id: 'ipoe_bridge',
    title: '3. 纯光猫透传（二层 VLAN 桥接）',
    desc: '在硬件二层直通运营商 IPTV VLAN 至机顶盒物理口，完整保留原生 L2 硬件组播卸载。',
    defaults: { mode: 'ipoe_bridge', lan_ports: 'lan4', bridge_router_ipoe: false, l2_mcast_offload: true },
  },
];

function normalizeIptv(raw) {
  const cfg = raw?.config || raw || {};
  const runtime = raw?.runtime || raw?.status || {};
  return {
    enabled: Boolean(cfg.enabled ?? false),
    mode: cfg.preset || cfg.mode || 'ipoe_wan_only',
    wan_dev: String(cfg.wan_dev || 'pon'),
    vlan_id: String(cfg.vlan_id ?? ''),
    vlan_prio: String(cfg.vlan_prio ?? '0'),
    mcast_vlan: String(cfg.mcast_vlan ?? ''),
    mcast_prio: String(cfg.mcast_prio ?? '0'),
    lan_ports: Array.isArray(cfg.lan_ports) ? cfg.lan_ports.join(' ') : String(cfg.lan_ports || ''),
    auth_type: String(cfg.auth_type || 'dhcp'),
    macaddr: String(cfg.macaddr || ''),
    option60: String(cfg.option60 || cfg.vendor_class || ''),
    igmp_version: String(cfg.igmp_version || 'v2'),
    l2_mcast_offload: Boolean(cfg.l2_mcast_offload ?? true),
    bridge_router_ipoe: Boolean(cfg.bridge_router_ipoe ?? false),
    omcproxy_running: Boolean(runtime.omcproxy_running ?? raw?.omcproxy_running ?? raw?.omcproxy_enabled ?? false),
    msd_running: Boolean(runtime.msd_running ?? raw?.msd_running ?? raw?.msd_enabled ?? false),
    active_groups: Array.isArray(runtime.groups) ? runtime.groups : Array.isArray(raw?.groups) ? raw.groups : [],
    receipt: raw?.receipt || null,
  };
}

export async function renderIptvSubView(ctx) {
  const root = h('div', { class: 'stack wan-iptv-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    draft: null,
    showAdvanced: false,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/wan/iptv');
      state.draft = normalizeIptv(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function save(payloadOverride) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止修改 IPTV 专网配置', 'warn');
      return;
    }
    const d = state.draft;
    if (!d) return;
    const effectiveMode = payloadOverride?.mode || payloadOverride?.preset || d.mode;
    const payload = {
      enabled: d.enabled,
      preset: effectiveMode,
      mode: effectiveMode,
      wan_dev: d.wan_dev.trim() || 'pon',
      vlan_id: d.vlan_id === '' ? 0 : Number(d.vlan_id),
      vlan_prio: Number(d.vlan_prio) || 0,
      mcast_vlan: d.mcast_vlan === '' ? 0 : Number(d.mcast_vlan),
      mcast_prio: Number(d.mcast_prio) || 0,
      lan_ports: d.lan_ports.trim(),
      auth_type: d.auth_type,
      macaddr: d.macaddr.trim(),
      option60: d.option60.trim(),
      igmp_version: d.igmp_version,
      l2_mcast_offload: d.l2_mcast_offload,
      bridge_router_ipoe: d.bridge_router_ipoe,
      ...(payloadOverride || {}),
    };
    try {
      const res = await ctx.api.post('/api/v2/wan/iptv', payload);
      state.lastReceipt = res?.receipt || null;
      notify(ctx, `IPTV 专网配置已应用（模式: ${payload.mode}）`, 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `保存失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function applyPreset(preset) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止切换 IPTV 预设', 'warn');
      return;
    }
    Object.assign(state.draft, preset.defaults, { enabled: true });
    render();
    save({ ...preset.defaults, enabled: true });
  }

  function render() {
    clearNode(root);
    const d = state.draft;
    const replay = isReplay(ctx);

    root.appendChild(
      renderSectionHeader(
        'IPTV 专网与原生 L2 硬件组播',
        '支持三种标准运营场景一键切换（单线复用 / 路由绑定 / 二层桥接），并按需展开 VLAN、Option 60、MAC 克隆与 IGMP 高级参数。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新状态')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, 'IPTV 变更 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载 IPTV 专网与组播运行态...'));
      return;
    }
    if (!d) return;

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('IPTV 状态', d.enabled ? '已启用' : '未启用', `模式: ${d.mode}`, d.enabled ? 'ok' : 'muted'),
        renderStatTile('omcproxy / msd', `${d.omcproxy_running ? '运行中' : '停止'} / ${d.msd_running ? '运行中' : '停止'}`, `IGMP ${d.igmp_version}`, d.omcproxy_running || d.msd_running ? 'ok' : 'neutral'),
        renderStatTile('活跃组播频道', String(d.active_groups.length), d.l2_mcast_offload ? 'L2 硬件组播卸载开' : '仅软件代理', 'info'),
        renderStatTile('VLAN / 绑定口', `VID ${d.vlan_id || '--'} / 组播 ${d.mcast_vlan || '--'}`, `绑定 LAN: ${d.lan_ports || '无'}`, 'neutral')
      )
    );

    // Three One-Click Presets
    const presetCards = h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: '10px' } },
      ...IPTV_PRESETS.map((p) => {
        const isActive = d.mode === p.id;
        return h(
          'div',
          {
            style: {
              padding: '12px',
              borderRadius: '8px',
              border: isActive ? '2px solid var(--accent-primary, #1464f7)' : '1px solid var(--border-default, #d6dee9)',
              background: isActive ? 'var(--accent-soft, #e9f1ff)' : 'var(--bg-surface-alt, #f8fafc)',
              display: 'grid',
              gap: '8px',
              alignContent: 'space-between',
            },
          },
          h(
            'div',
            null,
            h(
              'div',
              { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px' } },
              h('strong', { style: { fontSize: '13px' } }, p.title),
              isActive ? h('span', { class: 'badge badge-ok' }, '当前模式') : null
            ),
            h('p', { style: { margin: '6px 0 0 0', fontSize: '12px', opacity: '0.86' } }, p.desc)
          ),
          h(
            'div',
            { style: { display: 'flex', justifyContent: 'flex-end' } },
            writeButton(
              ctx,
              {
                class: `btn btn-sm ${isActive ? '' : 'btn-primary'}`.trim(),
                onClick: () => applyPreset(p),
              },
              isActive ? '重新应用此预设' : '一键切换此预设'
            )
          )
        );
      })
    );

    root.appendChild(renderCard('三场景一键预设切换', presetCards));

    // Advanced Parameters Card
    const advBody = h(
      'form',
      {
        style: { display: 'grid', gap: '10px' },
        onSubmit: (ev) => {
          ev.preventDefault();
          return save();
        },
      },
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
        h(
          'label',
          { class: 'field' },
          h('span', null, '总开关'),
          h(
            'select',
            {
              class: 'select',
              disabled: replay,
              onChange: (e) => {
                d.enabled = e.target.value === '1';
              },
            },
            h('option', { value: '1', selected: d.enabled }, '启用 IPTV 专网'),
            h('option', { value: '0', selected: !d.enabled }, '停用')
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '上游物理接口 (wan_dev)'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: d.wan_dev,
            onInput: (e) => {
              d.wan_dev = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, 'IPTV 业务 VLAN ID'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '0',
            max: '4094',
            disabled: replay,
            value: d.vlan_id,
            placeholder: '如 43',
            onInput: (e) => {
              d.vlan_id = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '802.1p 优先级 (0–7)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '0',
            max: '7',
            disabled: replay,
            value: d.vlan_prio,
            onInput: (e) => {
              d.vlan_prio = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '组播 VLAN ID (可选)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '0',
            max: '4094',
            disabled: replay,
            value: d.mcast_vlan,
            placeholder: '与单播同 VLAN 可留空',
            onInput: (e) => {
              d.mcast_vlan = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '绑定机顶盒物理口 (lan_ports)'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: d.lan_ports,
            placeholder: '如 lan4（单线复用留空）',
            onInput: (e) => {
              d.lan_ports = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '认证方式 (auth_type)'),
          h(
            'select',
            {
              class: 'select',
              disabled: replay,
              onChange: (e) => {
                d.auth_type = e.target.value;
              },
            },
            h('option', { value: 'dhcp', selected: d.auth_type === 'dhcp' }, 'IPoE DHCP 自动获取'),
            h('option', { value: 'dhcp_option60', selected: d.auth_type === 'dhcp_option60' }, 'IPoE DHCP Option 60'),
            h('option', { value: 'pppoe', selected: d.auth_type === 'pppoe' }, 'PPPoE 专网认证'),
            h('option', { value: 'static_unauth', selected: d.auth_type === 'static_unauth' }, '静态 / 免认证纯组播')
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, 'IGMP 协议版本'),
          h(
            'select',
            {
              class: 'select mono',
              disabled: replay,
              onChange: (e) => {
                d.igmp_version = e.target.value;
              },
            },
            h('option', { value: 'v2', selected: d.igmp_version === 'v2' }, 'IGMPv2'),
            h('option', { value: 'v3', selected: d.igmp_version === 'v3' }, 'IGMPv3')
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, 'DHCP Option 60 / Vendor Class'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: d.option60,
            placeholder: '运营商机顶盒 Option 60 字符串',
            onInput: (e) => {
              d.option60 = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '克隆机顶盒 MAC'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: d.macaddr,
            placeholder: 'aa:bb:cc:dd:ee:ff',
            onInput: (e) => {
              d.macaddr = e.target.value;
            },
          })
        )
      ),
      h(
        'div',
        { style: { display: 'flex', flexWrap: 'wrap', gap: '14px', alignItems: 'center', fontSize: '12.5px' } },
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.l2_mcast_offload,
            disabled: replay,
            onChange: (e) => {
              d.l2_mcast_offload = e.target.checked;
            },
          }),
          '启用原生 L2 硬件组播卸载'
        ),
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.bridge_router_ipoe,
            disabled: replay,
            onChange: (e) => {
              d.bridge_router_ipoe = e.target.checked;
            },
          }),
          '桥接模式兼任路由器 IPoE 组播代理'
        )
      ),
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'flex-end', gap: '8px' } },
        writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, '保存 IPTV 高级参数')
      )
    );

    root.appendChild(
      renderCard(
        h(
          'div',
          { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' } },
          h('h3', { style: { margin: '0' } }, '高级参数（VLAN / Option 60 / MAC 克隆 / 硬件组播）'),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => {
                state.showAdvanced = !state.showAdvanced;
                render();
              },
            },
            state.showAdvanced ? '收起高级参数' : '展开高级参数'
          )
        ),
        state.showAdvanced ? advBody : h('div', { style: { fontSize: '12.5px', opacity: '0.8' } }, '点击右上角「展开高级参数」可精调 VLAN ID/802.1p、Option 60、克隆 MAC 与组播桥接开关。')
      )
    );

    if (d.active_groups.length > 0) {
      root.appendChild(
        renderCard(
          '当前活跃组播组',
          renderDataTable(
            [
              { label: '组播地址', key: 'group', mono: true },
              { label: '来源接口', key: 'source_if', mono: true },
              { label: '成员数', key: 'members', mono: true },
              { label: '转发路径', key: 'path', mono: true },
            ],
            d.active_groups
          )
        )
      );
    }
  }

  await load();
  return root;
}
