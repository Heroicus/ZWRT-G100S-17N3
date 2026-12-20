// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M6 Security & VPN View Entry
// Sub-routes: firewall, nat, rules, ipsec, wireguard, access (aliases: vpn, ipsets, nftables, ssh, sessions)

import {
  h,
  renderAlert,
  renderCard,
  renderDataTable,
  renderSectionHeader,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';
import {
  appendChildren,
  boolBadge,
  fallbackReceipt,
  fetchFirst,
  fetchOptional,
  fieldBox,
  isReplay,
  mutBtn,
  pickList,
  renderApiErrorBox,
  renderKvGrid,
  renderReceiptStrip,
  renderReplayBanner,
  setChildren,
  toast,
} from './shared.js';
import { renderIpsecPanel, renderWireguardPanel } from './vpn.js';

const TABS = [
  { id: 'firewall', label: '防火墙与策略' },
  { id: 'nat', label: 'NAT 与 IPSet' },
  { id: 'rules', label: '通信规则' },
  { id: 'ipsec', label: 'IPsec (SEC 硬解)' },
  { id: 'wireguard', label: 'WireGuard' },
  { id: 'access', label: 'SSH 与访问安全' },
];

function normalizeTab(subRoute) {
  const raw = String(subRoute || '').replace(/^#?\/?security\/?/, '').replace(/^\/+/, '').split('/')[0].toLowerCase();
  if (raw === 'vpn') return 'ipsec';
  if (raw === 'ipsets') return 'nat';
  if (raw === 'nftables') return 'firewall';
  if (raw === 'ssh' || raw === 'sessions') return 'access';
  return TABS.some((t) => t.id === raw) ? raw : 'firewall';
}

async function renderFirewallPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载防火墙与统一流表审计数据...'));
  let fwData;
  let nftData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/security/firewall']);
    fwData = res.data || {};
    nftData = await fetchOptional(ctx, '/api/v2/security/nftables');
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const zones = pickList(fwData, ['zones', 'firewall_zones']);
  const defaults = fwData.defaults || {};
  const fullcone = fwData.fullcone || {};
  const fullconeLevel = Number(fullcone.level ?? defaults.fullcone ?? (fullcone.enabled ? 2 : 0));
  const flowtable = fwData.flowtable || nftData?.flowtable || {};
  const extHooks = pickList(nftData || fwData, ['ext_hooks', 'd3_hooks', 'unmanaged_hooks']);
  const contract = fwData.policy_metadata || fwData;
  const rc = fallbackReceipt(fwData, 'fw4 权威链与 PolicyMetadataContract 校验');
  const feedbackSlot = h('div');

  const toggleFullcone = async (nextLevel) => {
    try {
      await ctx.api.post('/api/v2/security/firewall', { action: 'set_fullcone', fullcone: nextLevel });
      toast(ctx, `FullCone 模式已提交为 fullcone=${nextLevel}`, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const zoneCols = [
    { label: '区域', key: 'name', mono: true },
    { label: '入站 (Input)', render: (r) => h('span', { class: 'mono' }, r.input || '--') },
    { label: '出站 (Output)', render: (r) => h('span', { class: 'mono' }, r.output || '--') },
    { label: '转发 (Forward)', render: (r) => h('span', { class: 'mono' }, r.forward || '--') },
    { label: 'MASQ / MTU 修正', render: (r) => `${r.masq ? 'MASQ' : '--'} / ${r.mtu_fix ? 'MTU' : '--'}` },
    {
      label: '绑定网络',
      render: (r) => h('span', { class: 'mono' }, Array.isArray(r.network) ? r.network.join(', ') : r.network || '--'),
    },
  ];

  const stats = h(
    'div',
    { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
    renderStatTile('防火墙区域数', String(zones.length), `SYN Flood: ${defaults.synflood_protect !== false ? '开启' : '关闭'}`, 'info'),
    renderStatTile(
      'Broadcom FullCone (984)',
      fullconeLevel === 2 ? 'fullcone=2 (开启)' : fullconeLevel === 1 ? 'fullcone=1' : '关闭 (0)',
      '仅 IPv4 UDP BCM NAT 通配符',
      fullconeLevel > 0 ? 'ok' : 'muted'
    ),
    renderStatTile(
      '统一 Flowtable 准入',
      flowtable.enabled === false ? '未启用' : 'LAN/多WAN/MLD 纳管',
      flowtable.hw_offload ? 'HW Offload 链挂载' : '只读审计态',
      flowtable.enabled === false ? 'warn' : 'ok'
    ),
    renderStatTile(
      '元数据位域隔离',
      contract.policy_generation ? `Gen ${contract.policy_generation}` : 'ct/meta 正交',
      'ct mark SQM 专属 · meta mark 分流',
      'ok'
    )
  );

  const flowAudit = renderCard(
    '统一 flowtable 准入序与 D3 扩展挂载点（只读审计）',
    h(
      'div',
      { class: 'stack' },
      renderKvGrid([
        ['权威防火墙栈', 'fw4 (nftables 原子校验)', true],
        ['flowtable 准入顺序', flowtable.admission_order || '1. 无效状态丢弃 → 2. 客户端阻断/隔离 → 3. 策略/限速打标 → 4. 统一 flowtable 准入', false],
        ['ct mark 位域', contract.ct_mark_owner || 'SQM/NPU 队列独占 (禁止外部覆写)', true],
        ['meta mark 位域', contract.multiwan_fwmark_mask || '0x0000ff00 (与 SQM 严格正交)', true],
        ['FullCone 984 条件边界', '仅覆盖已确认 IPv4 UDP BCM NAT 永久通配符预期；真实 ALG 自动排除，多线/重拨/VPN/限速须符合组合门禁', false],
        ['D3 非托管挂载点 (只读可见)', extHooks.length ? extHooks.map((x) => x.name || x).join(', ') : '95-ext-*.nft (0 规则 / 托管投影永不覆写)', true],
      ]),
      h(
        'div',
        { class: 'row' },
        h('span', { style: { fontSize: '12px', color: 'var(--ink-2, #59677b)' } }, 'FullCone 984 切换:'),
        mutBtn(ctx, '开启 fullcone=2', () => toggleFullcone(2), { className: `btn btn-sm ${fullconeLevel === 2 ? 'btn-primary' : ''}` }),
        mutBtn(ctx, '关闭 fullcone=0', () => toggleFullcone(0), { className: `btn btn-sm ${fullconeLevel === 0 ? 'btn-primary' : ''}` })
      )
    )
  );

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(ctx, rc, '防火墙收据'),
    stats,
    renderCard(`区域转发策略 (${zones.length})`, renderDataTable(zoneCols, zones, '当前未读取到防火墙区域配置')),
    flowAudit
  );
}

async function renderNatPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 DNAT / SNAT / IPSet 配置...'));
  let natData;
  let ipsetData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/security/nat']);
    natData = res.data || {};
    ipsetData = await fetchOptional(ctx, '/api/v2/security/ipsets');
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const redirects = pickList(natData, ['redirects', 'dnat', 'port_forwards', 'rules']);
  const snats = pickList(natData, ['snat', 'snats', 'masquerade']);
  const ipsets = pickList(ipsetData || natData, ['ipsets', 'sets', 'items']);
  const dmz = natData.dmz || {};
  const rc = fallbackReceipt(natData, 'DNAT/SNAT 与 nftset/IPSet 状态');
  const feedbackSlot = h('div');

  const nameIn = h('input', { class: 'input', placeholder: '规则名称，如 NAS-HTTPS', required: true });
  const protoIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'tcp udp' }, 'TCP+UDP'),
    h('option', { value: 'tcp' }, 'TCP'),
    h('option', { value: 'udp' }, 'UDP')
  );
  const srcDportIn = h('input', { class: 'input mono', placeholder: '外网端口，如 8443', required: true });
  const destIpIn = h('input', { class: 'input mono', placeholder: '内网 IP，如 192.168.100.10', required: true });
  const destPortIn = h('input', { class: 'input mono', placeholder: '内网端口，如 443', required: true });

  const submitDnat = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) {
      toast(ctx, '回放模式禁止新增端口转发', 'warn');
      return;
    }
    try {
      await ctx.api.post('/api/v2/security/nat', {
        action: 'add_dnat',
        name: nameIn.value.trim(),
        proto: protoIn.value,
        src_dport: srcDportIn.value.trim(),
        dest_ip: destIpIn.value.trim(),
        dest_port: destPortIn.value.trim(),
        enabled: true,
      });
      toast(ctx, 'DNAT 端口转发规则已提交', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const dnatCols = [
    { label: '名称', key: 'name' },
    { label: '协议', render: (r) => h('span', { class: 'mono' }, r.proto || 'tcp udp') },
    { label: '源区域 / 外口', render: (r) => h('span', { class: 'mono' }, `${r.src || 'wan'}:${r.src_dport ?? '--'}`) },
    { label: '内网目标', render: (r) => h('span', { class: 'mono' }, `${r.dest_ip || '--'}:${r.dest_port ?? r.src_dport ?? '--'}`) },
    { label: '状态', render: (r) => boolBadge(r.enabled !== false) },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          async () => {
            try {
              await ctx.api.post('/api/v2/security/nat', { action: 'delete_dnat', id: r.id || r.name });
              toast(ctx, `已删除转发 ${r.name || r.id}`, 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  const snatCols = [
    { label: '名称', key: 'name' },
    { label: '出区域', render: (r) => h('span', { class: 'mono' }, r.src || 'wan') },
    { label: '源网段', render: (r) => h('span', { class: 'mono' }, r.src_ip || 'any') },
    { label: '目标 / 动作', render: (r) => h('span', { class: 'mono' }, `${r.target || 'MASQUERADE'} ${r.snat_ip || ''}`.trim()) },
    { label: '状态', render: (r) => boolBadge(r.enabled !== false) },
  ];

  const ipsetCols = [
    { label: '集合名', key: 'name', mono: true },
    { label: '家族', render: (r) => h('span', { class: 'mono' }, r.family || 'ipv4') },
    { label: '匹配类型', render: (r) => h('span', { class: 'mono' }, Array.isArray(r.match) ? r.match.join(',') : r.match || '--') },
    { label: '条目数', align: 'right', mono: true, render: (r) => String(r.count ?? (Array.isArray(r.entries) ? r.entries.length : 0)) },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(ctx, rc, 'NAT 收据'),
    renderCard(
      '新增 DNAT 端口转发',
      h(
        'form',
        { onSubmit: submitDnat, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(165px, 1fr))', gap: '10px' } },
        fieldBox('规则名', nameIn),
        fieldBox('协议', protoIn),
        fieldBox('外部端口', srcDportIn),
        fieldBox('内网目标 IP', destIpIn),
        fieldBox('内网端口', destPortIn),
        h('div', { style: { display: 'flex', alignItems: 'flex-end' } }, mutBtn(ctx, '+ 添加 DNAT', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
      )
    ),
    renderCard(`DNAT 端口转发表 (${redirects.length})`, renderDataTable(dnatCols, redirects, '暂无 DNAT 端口转发规则')),
    renderCard(
      `SNAT / MASQUERADE 规则 (${snats.length})`,
      renderDataTable(snatCols, snats, '暂无自定义 SNAT 规则（默认由 WAN 区域 MASQUERADE 托管）'),
      h('div', { class: 'mono', style: { fontSize: '12px' } }, `DMZ 主机: ${dmz.enabled ? dmz.dest_ip || '已启用' : '未启用'}`)
    ),
    renderCard(`IPSet / nftset 集合 (${ipsets.length})`, renderDataTable(ipsetCols, ipsets, '暂无自定义 IPSet/nftset 集合'))
  );
}

async function renderRulesPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载自定义通信规则...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/security/rules', '/api/v2/security/firewall']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const rules = pickList(data, ['rules', 'traffic_rules', 'items']);
  const rc = fallbackReceipt(data, '自定义通信规则排序与启停');
  const feedbackSlot = h('div');

  const ruleOp = async (payload, okMsg) => {
    try {
      await ctx.api.post('/api/v2/security/rules', payload);
      toast(ctx, okMsg, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const nameIn = h('input', { class: 'input', placeholder: '规则名', required: true });
  const srcIn = h('input', { class: 'input mono', value: 'wan', placeholder: '源区域' });
  const destIn = h('input', { class: 'input mono', value: 'lan', placeholder: '目的区域 (空=本机)' });
  const protoIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'tcp udp' }, 'TCP+UDP'),
    h('option', { value: 'tcp' }, 'TCP'),
    h('option', { value: 'udp' }, 'UDP'),
    h('option', { value: 'icmp' }, 'ICMP'),
    h('option', { value: 'all' }, 'ALL')
  );
  const portIn = h('input', { class: 'input mono', placeholder: '目标端口，如 443' });
  const targetIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'ACCEPT' }, 'ACCEPT 允许'),
    h('option', { value: 'REJECT' }, 'REJECT 拒绝'),
    h('option', { value: 'DROP' }, 'DROP 丢弃')
  );

  const submitRule = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) {
      toast(ctx, '回放模式禁止添加通信规则', 'warn');
      return;
    }
    await ruleOp(
      {
        action: 'create',
        name: nameIn.value.trim(),
        src: srcIn.value.trim(),
        dest: destIn.value.trim(),
        proto: protoIn.value,
        dest_port: portIn.value.trim(),
        target: targetIn.value,
        enabled: true,
      },
      '通信规则已创建'
    );
  };

  const cols = [
    { label: '#', align: 'right', mono: true, render: (r) => String(r._idx + 1) },
    { label: '规则名', key: 'name' },
    { label: '源 → 目的', render: (r) => h('span', { class: 'mono' }, `${r.src || 'any'} → ${r.dest || 'router'}`) },
    { label: '协议 / 端口', render: (r) => h('span', { class: 'mono' }, `${r.proto || 'all'} ${r.dest_port || '*'}`) },
    {
      label: '动作',
      render: (r) => {
        const t = String(r.target || 'ACCEPT').toUpperCase();
        const tone = t === 'ACCEPT' ? 'ok' : t === 'DROP' || t === 'REJECT' ? 'danger' : 'info';
        return h('span', { class: `badge badge-${tone} mono` }, t);
      },
    },
    { label: '状态', render: (r) => boolBadge(r.enabled !== false) },
    {
      label: '排序与操作',
      render: (r) =>
        h(
          'div',
          { class: 'row' },
          mutBtn(ctx, r.enabled !== false ? '停用' : '启用', () => ruleOp({ action: 'toggle', id: r.id || r.name, enabled: r.enabled === false }, '规则启停已更新')),
          mutBtn(ctx, '↑', () => ruleOp({ action: 'reorder', id: r.id || r.name, direction: 'up' }, '规则已上移'), { disabled: r._idx === 0 }),
          mutBtn(ctx, '↓', () => ruleOp({ action: 'reorder', id: r.id || r.name, direction: 'down' }, '规则已下移'), { disabled: r._idx === rules.length - 1 }),
          mutBtn(ctx, '删除', () => ruleOp({ action: 'delete', id: r.id || r.name }, '规则已删除'), { className: 'btn btn-danger btn-sm' })
        ),
    },
  ];

  const indexed = rules.map((r, _idx) => ({ ...r, _idx }));

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(ctx, rc, '规则收据'),
    renderCard(
      '新增自定义通信规则',
      h(
        'form',
        { onSubmit: submitRule, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))', gap: '10px' } },
        fieldBox('规则名', nameIn),
        fieldBox('源区域', srcIn),
        fieldBox('目的区域', destIn),
        fieldBox('协议', protoIn),
        fieldBox('目的端口', portIn),
        fieldBox('动作', targetIn),
        h('div', { style: { display: 'flex', alignItems: 'flex-end' } }, mutBtn(ctx, '+ 新增规则', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
      )
    ),
    renderCard(`自定义通信规则 (${indexed.length})`, renderDataTable(cols, indexed, '暂无自定义通信规则'))
  );
}

async function renderAccessPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 Dropbear SSH / uHTTPd HTTPS / 会话安全状态...'));
  let accessData;
  let sshData;
  let sessData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/security/access']);
    accessData = res.data || {};
    [sshData, sessData] = await Promise.all([
      fetchOptional(ctx, '/api/v2/security/ssh'),
      fetchOptional(ctx, '/api/v2/security/sessions'),
    ]);
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const sshInstances = pickList(sshData || accessData, ['dropbear', 'instances', 'ssh_instances']);
  const sshKeys = pickList(sshData || accessData, ['authorized_keys', 'ssh_keys', 'keys']);
  const sessions = pickList(sessData || accessData, ['sessions', 'active_sessions']);
  const uhttpd = accessData.uhttpd || accessData.https || {};
  const vault = accessData.vault || {};
  const rc = fallbackReceipt(accessData, 'SSH / uHTTPd / 会话管理安全状态');
  const feedbackSlot = h('div');

  const keyArea = h('textarea', {
    class: 'textarea mono',
    rows: '3',
    placeholder: '粘贴 OpenSSH 公钥（ssh-ed25519 AAAA... user@host）',
    style: { width: '100%' },
  });

  const importKey = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) {
      toast(ctx, '回放模式禁止导入 SSH 公钥', 'warn');
      return;
    }
    const pub = keyArea.value.trim();
    if (!/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com)\s+\S+/.test(pub)) {
      setChildren(feedbackSlot, renderAlert('warn', '公钥格式校验未通过', '请粘贴标准 OpenSSH 公钥行（如 ssh-ed25519 AAAA...）。'));
      return;
    }
    try {
      await ctx.api.post('/api/v2/security/access', { action: 'add_ssh_key', public_key: pub });
      toast(ctx, 'SSH 公钥已导入', 'ok');
      keyArea.value = '';
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const dropbearCols = [
    { label: '实例', render: (r) => h('span', { class: 'mono' }, r.name || r.id || 'dropbear') },
    { label: '接口', render: (r) => h('span', { class: 'mono' }, r.interface || 'lan') },
    { label: '端口', mono: true, render: (r) => String(r.port ?? 22) },
    { label: '密码登录', render: (r) => boolBadge(r.password_auth !== false, '允许', '仅公钥') },
    { label: 'Root 口令', render: (r) => boolBadge(r.root_password_auth !== false, '允许', '禁用') },
    {
      label: '策略快捷切换',
      render: (r) =>
        mutBtn(ctx, r.password_auth !== false ? '切为仅公钥' : '允许口令', async () => {
          try {
            await ctx.api.post('/api/v2/security/access', {
              action: 'update_dropbear',
              id: r.id || r.name || 'dropbear',
              password_auth: r.password_auth === false,
            });
            toast(ctx, 'Dropbear SSH 口令策略已更新', 'ok');
            await reload();
          } catch (err) {
            setChildren(feedbackSlot, renderApiErrorBox(err));
          }
        }),
    },
  ];

  const keyCols = [
    { label: '算法', render: (r) => h('span', { class: 'mono' }, r.type || r.algorithm || '--') },
    { label: '指纹', render: (r) => h('span', { class: 'mono' }, r.fingerprint || r.sha256 || '--') },
    { label: '备注', render: (r) => r.comment || '--' },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          async () => {
            try {
              await ctx.api.post('/api/v2/security/access', {
                action: 'delete_ssh_key',
                fingerprint: r.fingerprint || r.id || r.line,
              });
              toast(ctx, 'SSH 公钥已删除', 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  const sessCols = [
    { label: '会话 ID', render: (r) => h('span', { class: 'mono' }, String(r.session_id || r.id || '--').slice(0, 12)) },
    { label: '用户', key: 'username', mono: true },
    { label: '来源 IP', render: (r) => h('span', { class: 'mono' }, r.remote_addr || r.ip || '--') },
    { label: '状态', render: (r) => h('span', { class: 'badge badge-ok' }, r.current ? '当前会话' : '活跃') },
    {
      label: '操作',
      render: (r) =>
        r.current
          ? h('span', { style: { fontSize: '12px', color: 'var(--ink-2, #59677b)' } }, '本机')
          : mutBtn(
              ctx,
              '踢出',
              async () => {
                try {
                  await ctx.api.del(`/api/v2/security/sessions/${encodeURIComponent(r.session_id || r.id)}`);
                  toast(ctx, '已吊销目标会话并中断其 SSE 推送', 'ok');
                  await reload();
                } catch (err) {
                  setChildren(feedbackSlot, renderApiErrorBox(err));
                }
              },
              { className: 'btn btn-danger btn-sm' }
            ),
    },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(ctx, rc, '管理安全收据'),
    renderCard(`Dropbear SSH 实例 (${sshInstances.length})`, renderDataTable(dropbearCols, sshInstances, '未读取到 Dropbear 实例配置')),
    renderCard(
      `SSH 公钥 (/etc/dropbear/authorized_keys · ${sshKeys.length})`,
      h(
        'div',
        { class: 'stack' },
        renderDataTable(keyCols, sshKeys, '当前未导入任何 SSH 公钥'),
        h(
          'form',
          { onSubmit: importKey, class: 'stack' },
          keyArea,
          h('div', null, mutBtn(ctx, '导入 SSH 公钥', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
        )
      )
    ),
    renderCard(
      'uHTTPd HTTPS 监听与证书状态',
      renderKvGrid([
        ['HTTP 监听', Array.isArray(uhttpd.listen_http) ? uhttpd.listen_http.join(', ') : uhttpd.listen_http || '0.0.0.0:80', true],
        ['HTTPS 监听', Array.isArray(uhttpd.listen_https) ? uhttpd.listen_https.join(', ') : uhttpd.listen_https || '0.0.0.0:443', true],
        ['HTTPS 强制跳转', uhttpd.redirect_https ? '开启' : '未强制', false],
        ['证书状态 / 有效期', uhttpd.cert_status || uhttpd.cert_not_after || '本地自签证书就绪', true],
        ['API 反代通道', '/api/v2 → unix:/run/ferro/apid.sock (501-4)', true],
        ['认证机制', 'HttpOnly; SameSite=Strict Cookie + X-Ferro-CSRF (禁 URL query token)', false],
      ])
    ),
    renderCard(`活跃管理会话 (${sessions.length})`, renderDataTable(sessCols, sessions, '仅当前已认证会话活跃')),
    renderAlert(
      'info',
      `Vault 安全边界 · ${vault.mode === 'mode_b' ? '模式 B（外部解锁）' : '模式 A（自动启动）'}`,
      '双模式 Vault 保护配置导出/Git/非特权进程零明文泄露；在无独立硬件可信根且需无人值守开机时，不承诺防御整盘 NAND 离线提取或获取 root 权限后的内存窃取。'
    )
  );
}

export async function renderView(ctx, subRoute) {
  let active = normalizeTab(subRoute);
  const root = h('div', { class: 'stack' });
  const tabsHost = h('div');
  const bodyHost = h('div', { class: 'stack' });

  const renderTabContent = async () => {
    setChildren(
      tabsHost,
      renderTabs(TABS, active, (nextId) => {
        if (nextId === active) return;
        active = nextId;
        if (typeof ctx?.store?.navigate === 'function') {
          ctx.store.navigate(`security/${nextId}`);
        } else {
          renderTabContent();
        }
      })
    );
    const reload = () => renderTabContent();
    if (active === 'firewall') await renderFirewallPanel(ctx, bodyHost, reload);
    else if (active === 'nat') await renderNatPanel(ctx, bodyHost, reload);
    else if (active === 'rules') await renderRulesPanel(ctx, bodyHost, reload);
    else if (active === 'ipsec') await renderIpsecPanel(ctx, bodyHost, reload);
    else if (active === 'wireguard') await renderWireguardPanel(ctx, bodyHost, reload);
    else if (active === 'access') await renderAccessPanel(ctx, bodyHost, reload);
  };

  appendChildren(
    root,
    renderSectionHeader(
      'M6 安全与 VPN',
      'fw4 区域防火墙、FullCone 984 与流表审计、NAT/IPSet、BTTL SEC IPsec 硬件加解密、WireGuard 与 SSH/HTTPS 访问安全',
      h('button', { type: 'button', class: 'btn btn-sm', onClick: () => renderTabContent() }, '刷新')
    ),
    renderReplayBanner(ctx),
    tabsHost,
    bodyHost
  );

  await renderTabContent();
  return root;
}
