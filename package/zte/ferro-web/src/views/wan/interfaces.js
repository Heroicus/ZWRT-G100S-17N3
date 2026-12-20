// FerroOS 4.0 M2.3 — Logical Network Interfaces Summary & Edit Entry
import {
  h,
  fmtBytes,
  fmtDuration,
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

function normalizeInterfaces(raw) {
  const list = Array.isArray(raw?.interfaces)
    ? raw.interfaces
    : Array.isArray(raw?.items)
    ? raw.items
    : Array.isArray(raw)
    ? raw
    : [];
  return {
    interfaces: list.map((ifc) => ({
      name: ifc.name || ifc.interface || '--',
      proto: ifc.proto || ifc.protocol || 'none',
      device: ifc.device || ifc.ifname || '--',
      l3_device: ifc.l3_device || ifc.device || '--',
      up: Boolean(ifc.up ?? ifc.carrier ?? ifc.state === 'up' ?? ifc.operstate === 'up'),
      operstate: ifc.operstate || (ifc.up ? 'up' : 'unknown'),
      mac: ifc.mac || '',
      ipv4: Array.isArray(ifc.ipv4)
        ? ifc.ipv4.join(', ')
        : ifc.ipv4 || (ifc.ipaddr ? `${ifc.ipaddr}${ifc.netmask ? ` / ${ifc.netmask}` : ''}` : '--'),
      ipv6: Array.isArray(ifc.ipv6) ? ifc.ipv6.join(', ') : ifc.ipv6 || ifc.ipv6_prefix || '--',
      gateway: ifc.gateway || '--',
      mtu: ifc.mtu ?? 1500,
      metric: ifc.metric ?? 0,
      zone: ifc.zone || ifc.firewall_zone || '--',
      uptime: ifc.uptime ?? null,
      rx_bytes: ifc.rx_bytes ?? null,
      tx_bytes: ifc.tx_bytes ?? null,
      disabled: Boolean(ifc.disabled ?? false),
    })),
    receipt: raw?.receipt || null,
  };
}

export async function renderInterfacesSubView(ctx) {
  const root = h('div', { class: 'stack wan-interfaces-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    data: null,
    filter: 'all',
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/wan/interfaces');
      state.data = normalizeInterfaces(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  function openEditDrawer(ifc) {
    const draft = {
      name: ifc.name,
      proto: ifc.proto,
      device: ifc.device === '--' ? '' : ifc.device,
      ipaddr: ifc.ipv4 === '--' ? '' : ifc.ipv4.split(',')[0].trim(),
      gateway: ifc.gateway === '--' ? '' : ifc.gateway,
      mtu: String(ifc.mtu || 1500),
      metric: String(ifc.metric || 0),
      username: '',
      password: '',
      disabled: ifc.disabled,
    };
    const replay = isReplay(ctx);
    let close = () => {};

    const body = h(
      'form',
      {
        style: { display: 'grid', gap: '10px' },
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (isReplay(ctx)) return;
          const payload = {
            name: draft.name,
            proto: draft.proto,
            device: draft.device.trim(),
            mtu: Math.max(576, Math.min(9000, Number(draft.mtu) || 1500)),
            metric: Math.max(0, Number(draft.metric) || 0),
            disabled: Boolean(draft.disabled),
          };
          if (draft.proto === 'static') {
            payload.ipaddr = draft.ipaddr.trim();
            payload.gateway = draft.gateway.trim();
          }
          if (draft.proto === 'pppoe') {
            if (draft.username.trim()) payload.username = draft.username.trim();
            if (draft.password) payload.password = draft.password;
          }
          try {
            const res = await ctx.api.post('/api/v2/wan/interfaces', payload);
            state.lastReceipt = res?.receipt || null;
            notify(ctx, `接口 ${draft.name} 配置已提交`, 'ok');
            close();
            await load();
          } catch (err) {
            const e = parseApiError(err);
            notify(ctx, `保存失败 [${e.code}]: ${e.message}`, 'danger');
          }
        },
      },
      h('div', { class: 'mono', style: { fontSize: '12px', opacity: '0.85' } }, `逻辑接口: ${ifc.name} · L3 设备: ${ifc.l3_device} · 防火墙区域: ${ifc.zone}`),
      h(
        'label',
        { class: 'field' },
        h('span', null, '协议类型 (proto)'),
        h(
          'select',
          {
            class: 'select mono',
            disabled: replay,
            onChange: (e) => {
              draft.proto = e.target.value;
            },
          },
          ...['dhcp', 'dhcpv6', 'pppoe', 'static', 'none', 'wireguard', 'gre'].map((p) =>
            h('option', { value: p, selected: draft.proto === p }, p)
          )
        )
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '绑定设备 (device)'),
        h('input', {
          class: 'input mono',
          disabled: replay,
          value: draft.device,
          onInput: (e) => {
            draft.device = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, 'IPv4 地址 / CIDR（static 模式）'),
        h('input', {
          class: 'input mono',
          disabled: replay,
          value: draft.ipaddr,
          placeholder: '192.168.100.1/24',
          onInput: (e) => {
            draft.ipaddr = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '网关（static 模式可选）'),
        h('input', {
          class: 'input mono',
          disabled: replay,
          value: draft.gateway,
          onInput: (e) => {
            draft.gateway = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, 'PPPoE 宽带账号（可选更新）'),
        h('input', {
          class: 'input mono',
          disabled: replay,
          value: draft.username,
          placeholder: '留空保持原有账号',
          onInput: (e) => {
            draft.username = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, 'PPPoE 密码（只写不回显）'),
        h('input', {
          class: 'input mono',
          type: 'password',
          disabled: replay,
          value: draft.password,
          placeholder: '留空保持 SecretRef 凭据',
          onInput: (e) => {
            draft.password = e.target.value;
          },
        })
      ),
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' } },
        h(
          'label',
          { class: 'field' },
          h('span', null, 'MTU'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '576',
            max: '9000',
            disabled: replay,
            value: draft.mtu,
            onInput: (e) => {
              draft.mtu = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '跃点 Metric'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '0',
            disabled: replay,
            value: draft.metric,
            onInput: (e) => {
              draft.metric = e.target.value;
            },
          })
        )
      ),
      h(
        'label',
        { style: { display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12.5px' } },
        h('input', {
          type: 'checkbox',
          checked: draft.disabled,
          disabled: replay,
          onChange: (e) => {
            draft.disabled = e.target.checked;
          },
        }),
        '停用该逻辑接口 (disabled=1)'
      ),
      h('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: '8px' } }, writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, '保存接口配置'))
    );
    close = openSideDrawer(ctx, { title: `编辑逻辑接口 · ${ifc.name}`, body }) || (() => {});
  }

  function render() {
    clearNode(root);
    const d = state.data;

    root.appendChild(
      renderSectionHeader(
        '全部逻辑网络接口与协议摘要',
        '统一检视 /etc/config/network 与 netifd 运行态接口（LAN / WAN / IPv6 / IPTV / 隧道），点击右侧编辑入口进入抽屉配置。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新接口')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, '接口变更 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载全部逻辑网络接口...'));
      return;
    }
    if (!d) return;

    const upCnt = d.interfaces.filter((i) => i.up).length;
    const wanCnt = d.interfaces.filter((i) => i.zone === 'wan' || i.name.startsWith('wan')).length;

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('逻辑接口总数', String(d.interfaces.length), `在线 ${upCnt} · 离线 ${d.interfaces.length - upCnt}`, 'info'),
        renderStatTile('WAN 区域接口', String(wanCnt), '含 IPv4 / IPv6 / 多拨子口', 'neutral'),
        renderStatTile('协议分布', [...new Set(d.interfaces.map((i) => i.proto))].slice(0, 4).join(', ') || '--', '统一 Managed 事务保护', 'ok')
      )
    );

    const filtered = d.interfaces.filter((i) => {
      if (state.filter === 'up') return i.up;
      if (state.filter === 'wan') return i.zone === 'wan' || i.name.startsWith('wan');
      if (state.filter === 'lan') return i.zone === 'lan' || i.name.startsWith('lan');
      return true;
    });

    const cols = [
      {
        label: '逻辑接口',
        render: (r) =>
          h(
            'div',
            null,
            h('strong', { class: 'mono' }, r.name),
            ' ',
            h('span', { class: `badge ${r.disabled ? 'badge-muted' : r.up ? 'badge-ok' : 'badge-warn'}` }, r.disabled ? '已禁用' : r.up ? 'UP' : 'DOWN'),
            h('div', { style: { fontSize: '11px', opacity: '0.78' } }, `区域: ${r.zone} · Metric ${r.metric}`)
          ),
      },
      {
        label: '协议 / 设备',
        mono: true,
        render: (r) => `${r.proto} @ ${r.device}${r.l3_device && r.l3_device !== r.device ? ` (${r.l3_device})` : ''}`,
      },
      {
        label: 'IPv4 / IPv6 摘要',
        mono: true,
        render: (r) =>
          h(
            'div',
            { style: { fontSize: '12px' } },
            h('div', null, `v4: ${r.ipv4}`),
            h('div', { style: { opacity: '0.82' } }, `v6: ${r.ipv6}`)
          ),
      },
      {
        label: 'MTU / 在线时长',
        mono: true,
        render: (r) => `${r.mtu} · ${r.uptime !== null ? fmtDuration(r.uptime) : '--'}`,
      },
      {
        label: '累计流量 RX / TX',
        mono: true,
        align: 'right',
        render: (r) => `${fmtBytes(r.rx_bytes)} / ${fmtBytes(r.tx_bytes)}`,
      },
      {
        label: '编辑入口',
        render: (r) => writeButton(ctx, { class: 'btn btn-sm', onClick: () => openEditDrawer(r) }, '编辑'),
      },
    ];

    root.appendChild(
      renderCard(
        h(
          'div',
          { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%', flexWrap: 'wrap', gap: '8px' } },
          h('h3', { style: { margin: '0' } }, '网络接口清单'),
          h(
            'div',
            { style: { display: 'flex', gap: '6px', flexWrap: 'wrap' } },
            ...[
              { id: 'all', label: `全部 (${d.interfaces.length})` },
              { id: 'up', label: `仅在线 (${upCnt})` },
              { id: 'wan', label: 'WAN 域' },
              { id: 'lan', label: 'LAN 域' },
            ].map((f) =>
              h(
                'button',
                {
                  type: 'button',
                  class: `btn btn-sm ${state.filter === f.id ? 'btn-primary' : ''}`.trim(),
                  onClick: () => {
                    state.filter = f.id;
                    render();
                  },
                },
                f.label
              )
            )
          )
        ),
        renderDataTable(cols, filtered, '当前无匹配逻辑网络接口')
      )
    );
  }

  await load();
  return root;
}
