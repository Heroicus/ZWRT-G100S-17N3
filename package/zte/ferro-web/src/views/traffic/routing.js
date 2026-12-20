// FerroOS 4.0 M4.4 — Multi-WAN Domain/Protocol Split Routing & PolicyMetadataContract Inspector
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
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const CANONICAL_META_OWNERS = [
  { owner: 'multiwan_routing', plane: 'meta_mark', mask_hex: '0x000000ff', mask: 0x000000ff, bits: '7:0', widthPct: 25, color: '#1464f7', description: '多线出口选择 [7:0] (0x01..0xFE，对应 ip rule fwmark)' },
  { owner: 'proxy_bypass', plane: 'meta_mark', mask_hex: '0x0000ff00', mask: 0x0000ff00, bits: '15:8', widthPct: 25, color: '#0284c7', description: 'TUN-XDP 代理/直连分流位 [15:8] (0x0100 / 0x0200)' },
  { owner: 'vpn_exemption', plane: 'meta_mark', mask_hex: '0x000f0000', mask: 0x000f0000, bits: '19:16', widthPct: 12.5, color: '#4f46e5', description: 'IPsec xfrm0 / IKE-ESP / WireGuard / IPv6 NAT66 豁免 [19:16]' },
  { owner: 'flowtable_gate', plane: 'meta_mark', mask_hex: '0x00f00000', mask: 0x00f00000, bits: '23:20', widthPct: 12.5, color: '#d97706', description: '统一 flowtable 准入 / FullCone 984 / 会话粘滞 [23:20]' },
  { owner: 'policy_generation', plane: 'meta_mark', mask_hex: '0xff000000', mask: 0xff000000, bits: '31:24', widthPct: 25, color: '#059669', description: '滚动 8-bit 策略代际 epoch [31:24] (1..255)' },
];

const CANONICAL_CT_OWNERS = [
  { owner: 'sqm_classifier', plane: 'ct_mark', mask_hex: '0xffffffff', mask: 0xffffffff, bits: '31:0', description: 'Patch 317 SQM 独占全部 32 位 ([31:16]=0x5351, [15:8]=观测/元数据, [7:3]=标志, [2:0]=Q0..Q7)' },
];

function computeOrthogonalAudit(owners) {
  let union = 0;
  let overlap = 0;
  for (const o of owners) {
    const m = Number(o.mask ?? Number.parseInt(o.mask_hex || '0', 16)) >>> 0;
    overlap = (overlap | (union & m)) >>> 0;
    union = (union | m) >>> 0;
  }
  return {
    disjoint: overlap === 0,
    fullCoverage: union === 0xffffffff,
    unionHex: `0x${union.toString(16).padStart(8, '0')}`,
    overlapHex: `0x${overlap.toString(16).padStart(8, '0')}`,
  };
}

function normalizeRouting(raw) {
  const contract = raw?.metadata_contract || raw?.contract || raw || {};
  const metaOwners = Array.isArray(contract.meta_mark_owners) && contract.meta_mark_owners.length > 0
    ? contract.meta_mark_owners.map((o, idx) => ({
        ...CANONICAL_META_OWNERS[idx % CANONICAL_META_OWNERS.length],
        ...o,
      }))
    : CANONICAL_META_OWNERS;
  const ctOwners = Array.isArray(contract.ct_mark_owners) && contract.ct_mark_owners.length > 0
    ? contract.ct_mark_owners
    : CANONICAL_CT_OWNERS;
  const rules = Array.isArray(raw?.rules) ? raw.rules : Array.isArray(raw?.routing_rules) ? raw.routing_rules : [];
  return {
    contract_version: contract.contract_version ?? 1,
    policy_generation: contract.policy_generation ?? 1,
    generation_epoch: contract.generation_epoch ?? 1,
    ct_mark_exclusive_sqm: contract.ct_mark_exclusive_sqm ?? true,
    metaOwners,
    ctOwners,
    rules,
    receipt: raw?.receipt || null,
  };
}

export async function renderRoutingSubView(ctx) {
  const root = h('div', { class: 'stack traffic-routing-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    data: null,
    lastReceipt: null,
    draft: {
      name: '',
      match_type: 'domain_nftset',
      match_value: '',
      line_selector: '1',
      routing_table: '100',
    },
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/traffic/routing');
      state.data = normalizeRouting(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function addRule(ev) {
    ev?.preventDefault?.();
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止新增分流规则', 'warn');
      return;
    }
    const sel = Number(state.draft.line_selector);
    if (!Number.isInteger(sel) || sel < 1 || sel > 254) {
      notify(ctx, '多线出口标识 line_selector 必须位于 1..=254（0x00 与 0xFF 保留）', 'warn');
      return;
    }
    if (!state.draft.name.trim() || !state.draft.match_value.trim()) {
      notify(ctx, '请填写规则名称与匹配目标（域名集 / 协议端口 / 源 CIDR）', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/traffic/routing', {
        name: state.draft.name.trim(),
        target_wan: `wan${sel - 1}`,
        match: state.draft.match_value.trim(),
        match_type: state.draft.match_type,
        match_value: state.draft.match_value.trim(),
        line_selector: sel,
        routing_table: Number(state.draft.routing_table) || 100,
        target_plane: 'meta_mark',
      });
      state.lastReceipt = res?.receipt || null;
      state.draft.name = '';
      state.draft.match_value = '';
      notify(ctx, '分流规则已提交（严格写入 packet meta mark [7:0]）', 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `分流规则提交失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function renderBitfieldStrip(metaOwners) {
    return h(
      'div',
      { style: { display: 'grid', gap: '8px' } },
      h(
        'div',
        {
          style: {
            display: 'flex',
            width: '100%',
            borderRadius: '8px',
            overflow: 'hidden',
            border: '1px solid var(--border-default, #d6dee9)',
            minHeight: '42px',
          },
        },
        ...metaOwners
          .slice()
          .reverse()
          .map((seg) =>
            h(
              'div',
              {
                title: `${seg.owner} · ${seg.mask_hex} · ${seg.description}`,
                style: {
                  flex: `0 0 ${seg.widthPct || 20}%`,
                  background: seg.color || '#334155',
                  color: '#ffffff',
                  padding: '6px 8px',
                  fontSize: '11px',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'center',
                  borderRight: '1px solid rgba(255,255,255,0.22)',
                  minWidth: '0',
                },
              },
              h('strong', { class: 'mono', style: { whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' } }, seg.owner),
              h('span', { class: 'mono', style: { fontSize: '10px', opacity: '0.9' } }, seg.mask_hex)
            )
          )
      ),
      h(
        'div',
        {
          style: {
            display: 'flex',
            width: '100%',
            borderRadius: '8px',
            overflow: 'hidden',
            border: '1px solid var(--border-default, #d6dee9)',
            background: 'var(--bg-surface-alt, #f8fafc)',
            padding: '8px 10px',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '6px',
            fontSize: '12px',
          },
        },
        h('span', { class: 'mono' }, 'ct mark [31:0] = 0xffffffff (Patch 317 SQM 独占): [31:16] 0x5351 前缀 · [15:8] 元数据 · [7:3] 标志 · [2:0] Q0..Q7'),
        h('span', { class: 'badge badge-ok' }, '多线写入 ct mark: 严格禁止 (0 bits)')
      )
    );
  }

  function render() {
    clearNode(root);
    const d = state.data;
    const replay = isReplay(ctx);

    root.appendChild(
      renderSectionHeader(
        '多线分流策略与 PolicyMetadataContract 正交掩码检视',
        '所有多线出口、代理分流与 VPN 豁免严格隔离在 packet meta mark 互不相交位段，绝不侵入 Patch 317 SQM 独占的 ct mark。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新契约')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, '分流策略变更 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载多线分流策略与 PolicyMetadataContract...'));
      return;
    }
    if (!d) return;

    const audit = computeOrthogonalAudit(d.metaOwners);

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('契约版本 / 策略代际', `v${d.contract_version} · Gen ${d.policy_generation}`, `Epoch [31:24] = ${d.generation_epoch}`, 'info'),
        renderStatTile('meta mark 正交校验', audit.disjoint ? '0 重叠 (通过)' : `冲突 ${audit.overlapHex}`, `并集覆盖 ${audit.unionHex}`, audit.disjoint && audit.fullCoverage ? 'ok' : 'danger'),
        renderStatTile('ct mark 独占护栏', d.ct_mark_exclusive_sqm ? 'SQM 独占 32 bit' : '异常', 'Multi-WAN 可用位 = 0', d.ct_mark_exclusive_sqm ? 'ok' : 'danger'),
        renderStatTile('活跃分流规则', String(d.rules.length), 'dnsmasq nftset + ip rule fwmark', 'neutral')
      )
    );

    // 1. Multi-WAN Domain / Protocol Routing Rules
    const ruleCols = [
      { label: '规则名', key: 'name' },
      {
        label: '匹配方式与目标',
        mono: true,
        render: (r) => `${r.match_type || 'domain_nftset'}: ${r.match_value || r.dst_match || r.src_cidr || '--'}`,
      },
      {
        label: '出口线路 / 路由表',
        mono: true,
        render: (r) => `WAN#${r.line_selector ?? '--'} (0x${Number(r.line_selector || 0).toString(16).padStart(2, '0')}) → table ${r.routing_table ?? 100}`,
      },
      {
        label: '执行路径收据',
        render: (r) => (r.receipt ? renderReceiptBadge(r.receipt) : h('span', { class: 'badge badge-info' }, 'meta mark + NPU 749')),
      },
    ];

    const ruleForm = h(
      'form',
      { onSubmit: addRule, style: { display: 'grid', gap: '10px', marginTop: '10px' } },
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '8px' } },
        h(
          'label',
          { class: 'field' },
          h('span', null, '规则名称'),
          h('input', {
            class: 'input',
            placeholder: '例如: 办公域名走 WAN0',
            disabled: replay,
            value: state.draft.name,
            onInput: (e) => {
              state.draft.name = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '匹配维度'),
          h(
            'select',
            {
              class: 'select',
              disabled: replay,
              onChange: (e) => {
                state.draft.match_type = e.target.value;
              },
            },
            h('option', { value: 'domain_nftset', selected: state.draft.match_type === 'domain_nftset' }, '域名集 (dnsmasq → nftset)'),
            h('option', { value: 'proto_port', selected: state.draft.match_type === 'proto_port' }, '协议与端口 (TCP/UDP)'),
            h('option', { value: 'src_cidr', selected: state.draft.match_type === 'src_cidr' }, '源网段 / 终端 IP')
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '匹配值'),
          h('input', {
            class: 'input mono',
            placeholder: '@corp_domains 或 tcp:443,873',
            disabled: replay,
            value: state.draft.match_value,
            onInput: (e) => {
              state.draft.match_value = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '出口 WAN 编号 (1..254)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '1',
            max: '254',
            disabled: replay,
            value: state.draft.line_selector,
            onInput: (e) => {
              state.draft.line_selector = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '目标路由表 ID'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '1',
            disabled: replay,
            value: state.draft.routing_table,
            onInput: (e) => {
              state.draft.routing_table = e.target.value;
            },
          })
        )
      ),
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' } },
        h('span', { style: { fontSize: '12px', opacity: '0.82' } }, '诚实边界：dnsmasq --nftset 仅对经由本机 DNS 解析的域名生效，共享 CDN IP 与终端自建 DoH 可能产生偏差。'),
        writeButton(ctx, { type: 'submit', class: 'btn btn-primary btn-sm' }, '新增分流规则')
      )
    );

    root.appendChild(
      renderCard(
        '多线域名与协议分流策略',
        h(
          'div',
          null,
          renderDataTable(ruleCols, d.rules, '当前尚未配置自定义多线分流规则（默认全部流量走主路由表 / 多线默认均衡）'),
          ruleForm
        )
      )
    );

    // 2. Read-only PolicyMetadataContract Orthogonal Bitmask Inspector
    const allOwners = [...d.metaOwners, ...d.ctOwners];
    const ownerCols = [
      { label: '平面 (Plane)', key: 'plane', mono: true },
      { label: '归属子系统 (Owner)', key: 'owner', mono: true },
      { label: '32-bit 掩码', key: 'mask_hex', mono: true },
      { label: '说明与隔离约束', key: 'description' },
    ];

    root.appendChild(
      renderCard(
        'PolicyMetadataContract 32-bit 正交掩码只读检视器（zwrt-fw 静态编译强制校验）',
        h(
          'div',
          { style: { display: 'grid', gap: '12px' } },
          renderBitfieldStrip(d.metaOwners),
          renderDataTable(ownerCols, allOwners)
        ),
        h(
          'span',
          { class: 'mono', style: { fontSize: '11.5px', opacity: '0.85' } },
          '只读审计：所有 meta mark 写入均使用 masked read-modify-write (meta mark & ~mask) | value，严禁裸写覆盖兄弟位段。'
        )
      )
    );
  }

  await load();
  return root;
}
