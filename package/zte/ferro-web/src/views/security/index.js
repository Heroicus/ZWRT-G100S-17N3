// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Security, Firewall, Port Forward, Hardware IPsec VPN & Access Control

import {
  h,
  fmtBytes,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';

const TABS = [
  { id: 'firewall', label: '防火墙' },
  { id: 'nat', label: '端口转发' },
  { id: 'vpn', label: 'IPsec / VPN' },
  { id: 'access', label: '访问安全' },
];

const POLICY_OPTIONS = [
  { value: 'ACCEPT', label: 'ACCEPT（允许）' },
  { value: 'REJECT', label: 'REJECT（拒绝）' },
  { value: 'DROP', label: 'DROP（丢弃）' },
];

const NAT_PROTO_OPTIONS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp udp', label: 'TCP + UDP' },
];

const RULE_PROTO_OPTIONS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp udp', label: 'TCP + UDP' },
  { value: 'icmp', label: 'ICMP' },
  { value: 'all', label: '全部协议' },
];

function clearEl(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

function sanitizeTsvText(val) {
  return String(val ?? '').replace(/[\t\r\n]+/g, ' ').trim();
}

function fmtNum(n) {
  const v = Number(n || 0);
  if (!Number.isFinite(v)) return '0';
  return v.toLocaleString('en-US');
}

function fmtTimestamp(sec) {
  const n = Number(sec || 0);
  if (!n || !Number.isFinite(n)) return '--';
  const d = new Date(n * 1000);
  const pad = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtRemainingSec(expiresSec) {
  const now = Math.floor(Date.now() / 1000);
  const diff = Number(expiresSec || 0) - now;
  if (!expiresSec || !Number.isFinite(diff)) return '--';
  if (diff <= 0) return '即将过期';
  return `剩余 ${fmtDuration(diff)}`;
}

function maskSessionId(sid) {
  const s = String(sid || '');
  if (!s) return '--';
  if (s.length <= 12) return s;
  return `${s.slice(0, 8)}…${s.slice(-4)}`;
}

function normalizeProtoValue(proto) {
  const raw = String(proto || 'tcp').toLowerCase().trim();
  if (raw === 'tcp+udp' || raw === 'tcp_udp' || raw === 'both' || raw === 'tcp/udp' || (raw.includes('tcp') && raw.includes('udp'))) {
    return 'tcp udp';
  }
  if (raw === 'udp') return 'udp';
  if (raw === 'icmp') return 'icmp';
  if (raw === 'all' || raw === 'any') return 'all';
  return 'tcp';
}

function formatProtoLabel(proto) {
  const norm = normalizeProtoValue(proto);
  if (norm === 'tcp udp') return 'TCP+UDP';
  if (norm === 'all') return '全部';
  return norm.toUpperCase();
}

function renderPolicyBadge(policy) {
  const up = String(policy || 'REJECT').toUpperCase();
  if (up === 'ACCEPT') return renderBadge('ok', 'ACCEPT');
  if (up === 'DROP') return renderBadge('danger', 'DROP');
  if (up === 'REJECT') return renderBadge('warn', 'REJECT');
  return renderBadge('muted', up);
}

function renderZoneTag(name) {
  const raw = String(name || '*');
  if (raw === '*' || raw === 'any') return renderBadge('muted', '任意');
  const lower = raw.toLowerCase();
  const tone = lower === 'lan' ? 'ok' : lower === 'wan' ? 'danger' : 'info';
  return renderBadge(tone, raw.toUpperCase());
}

function isValidPortSpec(spec) {
  const s = String(spec || '').trim();
  if (!s) return false;
  const parts = s.split(/[\s,]+/).filter(Boolean);
  if (!parts.length) return false;
  for (const part of parts) {
    const m = /^(\d{1,5})(?:[:-](\d{1,5}))?$/.exec(part);
    if (!m) return false;
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || a > 65535 || b < 1 || b > 65535 || a > b) return false;
  }
  return true;
}

function isValidIpv4(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function makeInput(attrs = {}) {
  const initVal = attrs.value !== undefined && attrs.value !== null ? String(attrs.value) : '';
  const el = h('input', { ...attrs, value: initVal });
  el.value = initVal;
  return el;
}

function makeSelect(options, currentValue, extraAttrs = {}) {
  const cur = String(currentValue ?? '');
  const list = [...options];
  if (cur && !list.some((o) => String(o.value) === cur)) {
    list.unshift({ value: cur, label: cur.toUpperCase() });
  }
  const el = h(
    'select',
    { class: 'select', ...extraAttrs },
    ...list.map((o) => h('option', { value: o.value, selected: String(o.value) === cur }, o.label))
  );
  el.value = cur || (list[0] ? String(list[0].value) : '');
  return el;
}

function makeSwitchRow(title, desc, checked, onChange) {
  const chk = h('input', {
    type: 'checkbox',
    checked: Boolean(checked),
    onChange: onChange ? () => onChange(chk.checked) : null,
  });
  chk.checked = Boolean(checked);
  const row = h(
    'label',
    { class: 'switch-row', style: { cursor: 'pointer' } },
    h(
      'div',
      null,
      h('div', { style: { fontWeight: 600, fontSize: '13.5px' } }, title),
      desc ? h('div', { style: { fontSize: '12px', color: 'var(--muted)', marginTop: '2px' } }, desc) : null
    ),
    chk
  );
  return { row, chk };
}

function openConfirmModal(ctx, { title, message, confirmLabel = '确认删除', tone = 'danger', onConfirm }) {
  const confirmBtn = h(
    'button',
    {
      type: 'button',
      class: `btn ${tone === 'danger' ? 'btn-danger' : 'btn-primary'}`,
      onClick: async () => {
        confirmBtn.disabled = true;
        try {
          await onConfirm();
          ctx.store.closeModal();
        } catch (err) {
          ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
          confirmBtn.disabled = false;
        }
      },
    },
    confirmLabel
  );
  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    renderAlert(tone === 'danger' ? 'warn' : 'info', title, message)
  );
  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    confirmBtn
  );
  ctx.store.openModal(title, body, footer);
}

// ============================================================================
// Tab 1: 防火墙 (Global Defaults Form + Zone Edit Modal + Traffic Rules CRUD)
// ============================================================================

function openZoneEditModal(ctx, zone, onSaved) {
  const inSel = makeSelect(POLICY_OPTIONS, zone.input || 'REJECT');
  const outSel = makeSelect(POLICY_OPTIONS, zone.output || 'ACCEPT');
  const fwdSel = makeSelect(POLICY_OPTIONS, zone.forward || 'REJECT');
  const masqSw = makeSwitchRow('NAT 地址伪装 (Masquerade)', '对经由该区域发往外网的数据包执行源地址转换', Boolean(zone.masq));
  const mtuSw = makeSwitchRow('MSS 钳制 (MTU Fix)', '自动修正 PPPoE 或隧道链路下的 TCP 分段大小', Boolean(zone.mtu_fix));

  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      onClick: async () => {
        saveBtn.disabled = true;
        try {
          const updated = {
            ...zone,
            input: inSel.value,
            output: outSel.value,
            forward: fwdSel.value,
            masq: masqSw.chk.checked,
            mtu_fix: mtuSw.chk.checked,
          };
          await ctx.api.post('/api/v2/security/firewall', {
            action: 'edit_zone',
            zone: zone.name,
            name: zone.name,
            input: updated.input,
            output: updated.output,
            forward: updated.forward,
            masq: updated.masq,
            mtu_fix: updated.mtu_fix,
          });
          ctx.store.closeModal();
          ctx.store.toast(`防火墙区域 ${String(zone.name || '').toUpperCase()} 已更新`, 'ok');
          if (onSaved) onSaved(updated);
        } catch (err) {
          ctx.store.toast(`保存区域失败：${err?.message || err}`, 'danger');
          saveBtn.disabled = false;
        }
      },
    },
    '保存区域策略'
  );

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h('div', { class: 'row' }, h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, '当前编辑区域：'), renderZoneTag(zone.name)),
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '入站策略 (Input)'), inSel),
      h('div', { class: 'field' }, h('label', null, '出站策略 (Output)'), outSel),
      h('div', { class: 'field' }, h('label', null, '转发策略 (Forward)'), fwdSel)
    ),
    masqSw.row,
    mtuSw.row
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );
  ctx.store.openModal(`编辑防火墙区域 · ${String(zone.name || '').toUpperCase()}`, body, footer);
}

function openAddRuleModal(ctx, zones, reload) {
  const zoneNames = Array.from(new Set((zones || []).map((z) => z.name).filter(Boolean)));
  if (!zoneNames.includes('wan')) zoneNames.push('wan');
  if (!zoneNames.includes('lan')) zoneNames.push('lan');
  const zoneOpts = [
    ...zoneNames.map((n) => ({ value: n, label: n.toUpperCase() })),
    { value: '*', label: '任意区域 (*)' },
  ];

  const nameIn = makeInput({ class: 'input', placeholder: '例如 允许外部 HTTPS / 阻止某端口' });
  const srcSel = makeSelect(zoneOpts, 'wan');
  const destSel = makeSelect([{ value: '*', label: '路由器本机 / 任意 (*)' }, ...zoneNames.map((n) => ({ value: n, label: n.toUpperCase() }))], 'lan');
  const protoSel = makeSelect(RULE_PROTO_OPTIONS, 'tcp');
  const dportIn = makeInput({ class: 'input mono', placeholder: '例如 443 或 8000-8080（留空为全部）' });
  const targetSel = makeSelect(POLICY_OPTIONS, 'ACCEPT');

  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      onClick: async () => {
        const name = sanitizeTsvText(nameIn.value);
        const dport = sanitizeTsvText(dportIn.value);
        if (!name) {
          ctx.store.toast('请输入防火墙规则名称', 'warn');
          nameIn.focus();
          return;
        }
        if (dport && !isValidPortSpec(dport)) {
          ctx.store.toast('目标端口格式不正确，请输入 1-65535 或端口段（如 8000-8080）', 'warn');
          dportIn.focus();
          return;
        }
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/security/rules', {
            action: 'add',
            id: name,
            name,
            src: srcSel.value,
            dest: destSel.value,
            proto: protoSel.value,
            dest_port: String(dport),
            target: targetSel.value,
          });
          ctx.store.closeModal();
          ctx.store.toast(`通信规则「${name}」已添加`, 'ok');
          await reload();
        } catch (err) {
          ctx.store.toast(`添加规则失败：${err?.message || err}`, 'danger');
          saveBtn.disabled = false;
        }
      },
    },
    '添加规则'
  );

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h('div', { class: 'field' }, h('label', null, '规则名称'), nameIn),
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '源区域'), srcSel),
      h('div', { class: 'field' }, h('label', null, '目标区域'), destSel),
      h('div', { class: 'field' }, h('label', null, '协议类型'), protoSel),
      h('div', { class: 'field' }, h('label', null, '目标端口'), dportIn)
    ),
    h('div', { class: 'field' }, h('label', null, '匹配动作'), targetSel)
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );
  ctx.store.openModal('添加防火墙通信规则', body, footer);
}

async function renderFirewallTab(ctx, reload) {
  const [fwData, rulesData] = await Promise.all([
    ctx.api.get('/api/v2/security/firewall'),
    ctx.api.get('/api/v2/security/rules').catch(() => ({ rules: [] })),
  ]);

  const def = {
    input: fwData.defaults?.input || 'ACCEPT',
    output: fwData.defaults?.output || 'ACCEPT',
    forward: fwData.defaults?.forward || 'REJECT',
    synflood_protect: Boolean(fwData.defaults?.synflood_protect),
    flow_offloading: Boolean(fwData.defaults?.flow_offloading),
    flow_offloading_hw: Boolean(fwData.defaults?.flow_offloading_hw),
    fullcone: Boolean(fwData.defaults?.fullcone),
  };
  let zones = (fwData.zones || []).map((z) => ({ ...z }));
  const rules = rulesData.rules || [];

  const kpiHost = h('div', { class: 'stat-grid' });
  function paintKpis() {
    clearEl(kpiHost);
    const enabledRules = rules.filter((r) => r.enabled !== false).length;
    const hwText = def.flow_offloading_hw ? '已开启' : def.flow_offloading ? '仅软件卸载' : '未开启';
    const hwSub = def.flow_offloading_hw
      ? 'ZX279133 NPU 硬件流表生效中'
      : def.flow_offloading
        ? '内核 Flow Offloading 生效中'
        : '当前为纯软件转发';
    const hwTone = def.flow_offloading_hw ? 'ok' : def.flow_offloading ? 'info' : 'warn';
    kpiHost.appendChild(renderStatTile('硬件加速卸载', hwText, hwSub, hwTone));
    kpiHost.appendChild(
      renderStatTile('SYN Flood 防护', def.synflood_protect ? '已开启' : '已关闭', '抵御半连接泛洪攻击', def.synflood_protect ? 'ok' : 'neutral')
    );
    kpiHost.appendChild(
      renderStatTile('默认转发策略', def.forward, `入站 ${def.input} · 出站 ${def.output}`, 'info')
    );
    kpiHost.appendChild(
      renderStatTile('通信规则', `${rules.length} 条`, `${enabledRules} 条已启用 · ${zones.length} 个区域`, 'neutral')
    );
  }
  paintKpis();

  const swFlow = makeSwitchRow(
    '软件流量卸载 (Flow Offloading)',
    '启用内核快速路径转发，显著降低高吞吐场景 CPU 负载',
    def.flow_offloading,
    (checked) => {
      if (!checked) hwFlow.chk.checked = false;
    }
  );
  const hwFlow = makeSwitchRow(
    '硬件加速卸载 (NPU Hardware Offload)',
    '将已建立的转发流卸载至 ZX279133 芯片硬件流表执行线速转发',
    def.flow_offloading_hw,
    (checked) => {
      if (checked) swFlow.chk.checked = true;
    }
  );
  const synSw = makeSwitchRow(
    'SYN Flood 防护',
    '自动拦截异常半连接风暴，保护网关控制面与内网服务',
    def.synflood_protect
  );
  const fullconeSw = makeSwitchRow(
    'FullCone 锥形 NAT',
    '提升联机游戏与 P2P 穿透成功率（降低 NAT 类型限制）',
    def.fullcone
  );

  const inSel = makeSelect(POLICY_OPTIONS, def.input);
  const outSel = makeSelect(POLICY_OPTIONS, def.output);
  const fwdSel = makeSelect(POLICY_OPTIONS, def.forward);
  const saveDefaultsBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存全局防火墙设置');

  const defaultsForm = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        saveDefaultsBtn.disabled = true;
        try {
          const payload = {
            action: 'update_defaults',
            flow_offloading: swFlow.chk.checked,
            flow_offloading_hw: hwFlow.chk.checked,
            synflood_protect: synSw.chk.checked,
            fullcone: fullconeSw.chk.checked,
            input: inSel.value,
            output: outSel.value,
            forward: fwdSel.value,
          };
          await ctx.api.post('/api/v2/security/firewall', payload);
          Object.assign(def, payload);
          paintKpis();
          ctx.store.toast('全局防火墙策略与卸载设置已保存', 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveDefaultsBtn.disabled = false;
        }
      },
    },
    h('div', { class: 'grid-2' }, hwFlow.row, swFlow.row, synSw.row, fullconeSw.row),
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '默认入站策略 (Input)'), inSel),
      h('div', { class: 'field' }, h('label', null, '默认出站策略 (Output)'), outSel),
      h('div', { class: 'field' }, h('label', null, '默认转发策略 (Forward)'), fwdSel)
    ),
    h(
      'div',
      { class: 'spread' },
      h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '安全过滤规则始终优先于硬件流表准入执行，确保策略不被绕过。'),
      saveDefaultsBtn
    )
  );

  const zoneTableHost = h('div', null);
  function paintZones() {
    clearEl(zoneTableHost);
    zoneTableHost.appendChild(
      renderDataTable(
        [
          { key: 'name', label: '区域', render: (r) => renderZoneTag(r.name) },
          { key: 'input', label: '入站', render: (r) => renderPolicyBadge(r.input) },
          { key: 'output', label: '出站', render: (r) => renderPolicyBadge(r.output) },
          { key: 'forward', label: '转发', render: (r) => renderPolicyBadge(r.forward) },
          {
            key: 'masq',
            label: 'NAT 伪装',
            render: (r) => renderBadge(r.masq ? 'ok' : 'muted', r.masq ? '开启' : '关闭'),
          },
          {
            key: 'mtu_fix',
            label: 'MSS 钳制',
            render: (r) => renderBadge(r.mtu_fix ? 'info' : 'muted', r.mtu_fix ? '开启' : '关闭'),
          },
          {
            key: 'actions',
            label: '操作',
            align: 'right',
            render: (r) =>
              h(
                'button',
                {
                  type: 'button',
                  class: 'btn btn-sm',
                  onClick: () =>
                    openZoneEditModal(ctx, r, (updated) => {
                      zones = zones.map((z) => (z.name === updated.name ? updated : z));
                      paintZones();
                    }),
                },
                '编辑'
              ),
          },
        ],
        zones,
        '暂无防火墙区域数据'
      )
    );
  }
  paintZones();

  const rulesCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, `通信规则 (${rules.length})`),
      h(
        'div',
        { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新'),
        h('button', { type: 'button', class: 'btn btn-sm btn-primary', onClick: () => openAddRuleModal(ctx, zones, reload) }, '+ 添加防火墙规则')
      )
    ),
    renderDataTable(
      [
        { key: 'name', label: '规则名称', render: (r) => h('strong', null, r.name || r.id || '--') },
        {
          key: 'src',
          label: '方向（源 → 目标）',
          render: (r) =>
            h('div', { class: 'row', style: { gap: '6px' } }, renderZoneTag(r.src || '*'), h('span', { style: { color: 'var(--muted)' } }, '→'), renderZoneTag(r.dest || '*')),
        },
        { key: 'proto', label: '协议', mono: true, render: (r) => formatProtoLabel(r.proto) },
        { key: 'dest_port', label: '目标端口', mono: true, render: (r) => r.dest_port || '全部' },
        { key: 'target', label: '动作', render: (r) => renderPolicyBadge(r.target) },
        {
          key: 'enabled',
          label: '状态',
          render: (r) => renderBadge(r.enabled !== false ? 'ok' : 'muted', r.enabled !== false ? '启用' : '停用'),
        },
        {
          key: 'actions',
          label: '操作',
          align: 'right',
          render: (r) =>
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm btn-danger',
                onClick: () =>
                  openConfirmModal(ctx, {
                    title: '删除防火墙通信规则',
                    message: `确定要删除通信规则「${r.name || r.id}」吗？删除后立即生效。`,
                    confirmLabel: '确认删除',
                    onConfirm: async () => {
                      const ruleId = r.id || r.name;
                      await ctx.api.del(`/api/v2/security/rules?id=${encodeURIComponent(ruleId)}`, {
                        id: ruleId,
                        name: r.name || ruleId,
                        action: 'delete',
                      });
                      ctx.store.toast(`通信规则「${r.name || ruleId}」已删除`, 'ok');
                      await reload();
                    },
                  }),
              },
              '删除'
            ),
        },
      ],
      rules,
      '暂无自定义通信规则，可点击右上角按钮添加'
    )
  );

  return h(
    'div',
    { class: 'stack' },
    kpiHost,
    renderCard('全局防火墙与硬件卸载设置', defaultsForm),
    renderCard(`防火墙区域 (${zones.length})`, zoneTableHost),
    rulesCard
  );
}

// ============================================================================
// Tab 2: 端口转发 (Full CRUD + Online Client Quick Picker)
// ============================================================================

function openNatModal(ctx, existing, clients, reload) {
  const isEdit = Boolean(existing);
  const oldKey = existing ? (existing.name || existing.id || '') : '';
  const nameIn = makeInput({
    class: 'input',
    placeholder: '例如 NAS-HTTPS / 远程桌面 / 游戏联机',
    value: existing?.name || existing?.id || '',
  });
  const protoSel = makeSelect(NAT_PROTO_OPTIONS, normalizeProtoValue(existing?.proto || 'tcp'));
  const srcPortIn = makeInput({
    class: 'input mono',
    placeholder: '例如 8443 或 8000-8010',
    value: existing?.src_dport || '',
  });
  const destIpIn = makeInput({
    class: 'input mono',
    placeholder: '例如 192.168.10.50',
    value: existing?.dest_ip || '',
  });
  const destPortIn = makeInput({
    class: 'input mono',
    placeholder: '留空默认与外网端口一致',
    value: existing?.dest_port || '',
  });
  const enableSw = makeSwitchRow(
    '启用此端口转发规则',
    '关闭后规则将保留在列表中，但暂时不对外转发流量',
    existing ? Boolean(existing.enabled !== false) : true
  );

  // Build online client quick-pick pills
  const usableClients = (clients || [])
    .filter((c) => c && isValidIpv4(c.ip))
    .sort((a, b) => Number(Boolean(b.online)) - Number(Boolean(a.online)));

  const pillHost = h('div', { class: 'scenario-pills' });
  const pillButtons = [];

  function syncActivePills() {
    const curIp = destIpIn.value.trim();
    for (const item of pillButtons) {
      item.btn.className = `scenario-pill ${item.ip === curIp ? 'active' : ''}`.trim();
    }
  }

  for (const cli of usableClients.slice(0, 12)) {
    const hostLabel = cli.hostname && cli.hostname !== '*' ? cli.hostname : '内网设备';
    const btn = h(
      'button',
      {
        type: 'button',
        class: `scenario-pill ${cli.ip === destIpIn.value.trim() ? 'active' : ''}`.trim(),
        title: `${hostLabel} (${cli.ip}${cli.mac ? ` / ${cli.mac}` : ''})`,
        onClick: () => {
          destIpIn.value = cli.ip;
          syncActivePills();
        },
      },
      `${hostLabel} · ${cli.ip}`
    );
    pillButtons.push({ ip: cli.ip, btn });
    pillHost.appendChild(btn);
  }

  destIpIn.addEventListener('input', syncActivePills);

  let extraSelectRow = null;
  if (usableClients.length > 12) {
    const cliSel = makeSelect(
      [
        { value: '', label: `从全部 ${usableClients.length} 台设备中选择…` },
        ...usableClients.map((c) => ({
          value: c.ip,
          label: `${c.hostname && c.hostname !== '*' ? c.hostname : '内网设备'} (${c.ip})`,
        })),
      ],
      ''
    );
    cliSel.addEventListener('change', () => {
      if (cliSel.value) {
        destIpIn.value = cliSel.value;
        syncActivePills();
      }
    });
    extraSelectRow = cliSel;
  }

  const quickPickBox = h(
    'div',
    {
      class: 'stack',
      style: {
        gap: '8px',
        padding: '12px 14px',
        borderRadius: '12px',
        background: 'var(--soft)',
        border: '1px solid var(--line)',
      },
    },
    h('div', { style: { fontSize: '12.5px', fontWeight: 600, color: 'var(--ink-2)' } }, `快捷点选在线设备 (${usableClients.length})`),
    usableClients.length > 0
      ? pillHost
      : h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '当前未发现带 IPv4 地址的在线终端，请直接输入内网 IP 地址。'),
    extraSelectRow
  );

  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      onClick: async () => {
        const name = sanitizeTsvText(nameIn.value);
        const srcDport = sanitizeTsvText(srcPortIn.value);
        const destIp = sanitizeTsvText(destIpIn.value);
        const destPort = sanitizeTsvText(destPortIn.value) || srcDport;
        if (!name) {
          ctx.store.toast('请输入端口转发规则名称', 'warn');
          nameIn.focus();
          return;
        }
        if (!isValidPortSpec(srcDport)) {
          ctx.store.toast('外网端口无效，请输入 1-65535 或端口范围', 'warn');
          srcPortIn.focus();
          return;
        }
        if (!isValidIpv4(destIp)) {
          ctx.store.toast('请输入有效的内网 IPv4 地址，或点选上方在线设备', 'warn');
          destIpIn.focus();
          return;
        }
        if (!isValidPortSpec(destPort)) {
          ctx.store.toast('内网目标端口无效，请输入 1-65535 或端口范围', 'warn');
          destPortIn.focus();
          return;
        }
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/security/nat', {
            action: isEdit ? 'edit' : 'add',
            id: isEdit ? (existing.id || oldKey) : name,
            old_name: isEdit ? oldKey : '',
            name,
            src: existing?.src || 'wan',
            dest: existing?.dest || 'lan',
            proto: protoSel.value,
            src_dport: String(srcDport),
            dest_ip: destIp,
            dest_port: String(destPort),
            enabled: enableSw.chk.checked,
          });
          ctx.store.closeModal();
          ctx.store.toast(isEdit ? `端口转发「${name}」已更新` : `端口转发「${name}」已创建`, 'ok');
          await reload();
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
          saveBtn.disabled = false;
        }
      },
    },
    isEdit ? '保存修改' : '创建端口转发'
  );

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '规则名称'), nameIn),
      h('div', { class: 'field' }, h('label', null, '转发协议'), protoSel),
      h('div', { class: 'field' }, h('label', null, '外网端口'), srcPortIn),
      h('div', { class: 'field' }, h('label', null, '内网端口'), destPortIn)
    ),
    h('div', { class: 'field' }, h('label', null, '内网目标 IP'), destIpIn),
    quickPickBox,
    enableSw.row
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );
  ctx.store.openModal(isEdit ? `编辑端口转发 · ${oldKey}` : '新建端口转发', body, footer);
}

async function renderNatTab(ctx, reload) {
  const [natData, cliData] = await Promise.all([
    ctx.api.get('/api/v2/security/nat'),
    ctx.api.get('/api/v2/clients/list').catch(() => ({ clients: [] })),
  ]);
  const rows = natData.redirects || [];
  const clients = cliData.clients || [];
  const ipHostMap = new Map();
  for (const c of clients) {
    if (c && c.ip && c.hostname && c.hostname !== '*') {
      ipHostMap.set(c.ip, c.hostname);
    }
  }

  const enabledCnt = rows.filter((r) => r.enabled !== false).length;
  const tcpCnt = rows.filter((r) => normalizeProtoValue(r.proto) === 'tcp').length;
  const udpCnt = rows.filter((r) => normalizeProtoValue(r.proto) === 'udp').length;
  const bothCnt = rows.filter((r) => normalizeProtoValue(r.proto) === 'tcp udp').length;
  const onlineWithIp = clients.filter((c) => c && isValidIpv4(c.ip)).length;

  return h(
    'div',
    { class: 'stack' },
    h(
      'div',
      { class: 'stat-grid' },
      renderStatTile('端口转发规则', String(rows.length), `已启用 ${enabledCnt} 条`, rows.length > 0 ? 'info' : 'neutral'),
      renderStatTile('协议分布', `${tcpCnt} / ${udpCnt} / ${bothCnt}`, 'TCP / UDP / 双协议', 'neutral'),
      renderStatTile('可点选内网设备', String(onlineWithIp), '实时联动终端列表自动填 IP', onlineWithIp > 0 ? 'ok' : 'neutral')
    ),
    renderCard(
      h(
        'div',
        { class: 'spread', style: { width: '100%' } },
        h('h3', null, `端口转发规则 (${rows.length})`),
        h(
          'div',
          { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新'),
          h(
            'button',
            { type: 'button', class: 'btn btn-sm btn-primary', onClick: () => openNatModal(ctx, null, clients, reload) },
            '+ 新建端口转发'
          )
        )
      ),
      renderDataTable(
        [
          {
            key: 'name',
            label: '规则名称',
            render: (r) =>
              h(
                'div',
                null,
                h('strong', null, r.name || r.id || '--'),
                h('div', { style: { fontSize: '11.5px', color: 'var(--muted)' } }, `${String(r.src || 'wan').toUpperCase()} → ${String(r.dest || 'lan').toUpperCase()}`)
              ),
          },
          {
            key: 'proto',
            label: '协议',
            render: (r) => renderBadge('info', formatProtoLabel(r.proto)),
          },
          { key: 'src_dport', label: '外网端口', mono: true, render: (r) => r.src_dport || '全部' },
          {
            key: 'dest_ip',
            label: '内网目标',
            render: (r) => {
              const host = ipHostMap.get(r.dest_ip);
              const port = r.dest_port || r.src_dport || '--';
              return h(
                'div',
                null,
                h('div', { class: 'mono' }, `${r.dest_ip || '--'}:${port}`),
                host ? h('div', { style: { fontSize: '11.5px', color: 'var(--muted)' } }, host) : null
              );
            },
          },
          {
            key: 'enabled',
            label: '状态',
            render: (r) => renderBadge(r.enabled !== false ? 'ok' : 'muted', r.enabled !== false ? '启用' : '停用'),
          },
          {
            key: 'actions',
            label: '操作',
            align: 'right',
            render: (r) =>
              h(
                'div',
                { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
                h(
                  'button',
                  { type: 'button', class: 'btn btn-sm', onClick: () => openNatModal(ctx, r, clients, reload) },
                  '编辑'
                ),
                h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm btn-danger',
                    onClick: () =>
                      openConfirmModal(ctx, {
                        title: '删除端口转发规则',
                        message: `确定要删除端口转发「${r.name || r.id}」（外网端口 ${r.src_dport || '--'} → ${r.dest_ip || '--'}:${r.dest_port || r.src_dport || '--'}）吗？`,
                        confirmLabel: '确认删除',
                        onConfirm: async () => {
                          await ctx.api.post('/api/v2/security/nat', {
                            action: 'delete',
                            id: r.id || r.name,
                            name: r.name || r.id,
                          });
                          ctx.store.toast(`端口转发「${r.name || r.id}」已删除`, 'ok');
                          await reload();
                        },
                      }),
                  },
                  '删除'
                )
              ),
          },
        ],
        rows,
        '暂无端口转发规则，可点击右上角「+ 新建端口转发」添加'
      )
    )
  );
}

// ============================================================================
// Tab 3: IPsec / VPN (Parsed SEC Hardware Engine KPIs + Collapsible Raw + Tunnels)
// ============================================================================

function extractKvNum(text, key) {
  const m = new RegExp(`(?:^|[\\s(,])${key}=(\\d+)`).exec(String(text || ''));
  return m ? Number(m[1]) : 0;
}

function parseSecStats(raw) {
  const out = {
    hasData: Boolean(raw && String(raw).trim()),
    katStatus: null,
    katDetail: '',
    aesGcmSummary: '',
    aesGcmEnabled: false,
    sm4Supported: false,
    sm3Supported: false,
    pd0Free: null,
    pd0Total: null,
    pd0Irqs: 0,
    pd0Tasklets: 0,
    pd0Full: 0,
    pd1SecIrqs: 0,
    pd1Full: 0,
    pd1Enq: 0,
    pd1Cmp: 0,
    pd1Bytes: 0,
    pd1Err: 0,
    cdevOps: 0,
    cdevBytes: 0,
    cdevErr: 0,
    errIrqs: 0,
    trngBytes: 0,
    bpoolState: '',
    secQueue: '',
    algorithms: [],
    algEnqueued: 0,
    algCompleted: 0,
    algBytes: 0,
    algErrors: 0,
    algFallbacks: 0,
  };
  if (!out.hasData) return out;

  let inAlgTable = false;
  for (const rawLine of String(raw).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    if (/^Algorithm\s+Enqueued\s+Completed/i.test(line)) {
      inAlgTable = true;
      continue;
    }

    if (inAlgTable) {
      const m = /^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$/.exec(line);
      if (m) {
        const entry = {
          name: m[1],
          enqueued: Number(m[2]),
          completed: Number(m[3]),
          bytes: Number(m[4]),
          errors: Number(m[5]),
          fallbacks: Number(m[6]),
        };
        out.algorithms.push(entry);
        out.algEnqueued += entry.enqueued;
        out.algCompleted += entry.completed;
        out.algBytes += entry.bytes;
        out.algErrors += entry.errors;
        out.algFallbacks += entry.fallbacks;
      }
      continue;
    }

    const sep = line.indexOf(':');
    if (sep < 0) continue;
    const key = line.slice(0, sep).trim();
    const val = line.slice(sep + 1).trim();

    if (key === 'kat_selftest') {
      const statusToken = val.split(/\s+/)[0] || '';
      out.katStatus = statusToken.toUpperCase();
      out.katDetail = val;
    } else if (key === 'aes_gcm_hw') {
      out.aesGcmEnabled = val.toUpperCase().startsWith('ENABLED');
      out.aesGcmSummary = val;
    } else if (key === 'sm4_hw_opcodes') {
      out.sm4Supported = val.includes('cbc=0x');
      out.sm3Supported = val.includes('sm3=1');
    } else if (key === 'ring_phys') {
      const qm = /sec_q=([^\s,)]+)/.exec(val);
      if (qm) out.secQueue = qm[1];
    } else if (key === 'pd0_slots_free') {
      const sm = /(\d+)\s*\/\s*(\d+)/.exec(val);
      if (sm) {
        out.pd0Free = Number(sm[1]);
        out.pd0Total = Number(sm[2]);
      }
    } else if (key === 'pd0_bpool') {
      const stM = /state=([a-zA-Z0-9_-]+)/.exec(val);
      if (stM) out.bpoolState = stM[1];
    } else if (key === 'pd0_hw_fifo') {
      out.pd0Irqs = extractKvNum(val, 'irqs');
      out.pd0Tasklets = extractKvNum(val, 'tasklets');
      out.pd0Full = extractKvNum(val, 'full');
    } else if (key === 'pd1_hw_fifo') {
      out.pd1Enq = extractKvNum(val, 'enq');
      out.pd1Cmp = extractKvNum(val, 'cmp');
      out.pd1Bytes = extractKvNum(val, 'bytes');
      out.pd1Err = extractKvNum(val, 'err');
    } else if (key === 'pd1_completion') {
      out.pd1SecIrqs = extractKvNum(val, 'sec_irqs');
      out.pd1Full = extractKvNum(val, 'full');
    } else if (key === 'cdev_crypto') {
      out.cdevOps = extractKvNum(val, 'ops');
      out.cdevBytes = extractKvNum(val, 'bytes');
      out.cdevErr = extractKvNum(val, 'err');
    } else if (key === 'err_irqs') {
      out.errIrqs = Number(val.split(/\s+/)[0] || 0) || 0;
    } else if (key === 'trng_bytes_out') {
      out.trngBytes = Number(val.split(/\s+/)[0] || 0) || 0;
    }
  }

  out.totalIrqs = out.pd0Irqs + out.pd1SecIrqs;
  out.totalPackets = out.algCompleted + out.pd1Cmp + out.cdevOps;
  if (out.totalPackets === 0 && (out.algEnqueued + out.pd1Enq) > 0) {
    out.totalPackets = out.algEnqueued + out.pd1Enq;
  }
  out.totalBytes = out.algBytes + out.pd1Bytes + out.cdevBytes;
  out.totalErrors = out.errIrqs + out.pd1Err + out.cdevErr + out.algErrors;
  return out;
}

async function renderVpnTab(ctx, reload) {
  const [vpnData, wgData] = await Promise.all([
    ctx.api.get('/api/v2/security/vpn'),
    ctx.api.get('/api/v2/security/wireguard').catch(() => ({ interfaces: [], peers: [] })),
  ]);

  const parsed = parseSecStats(vpnData.sec_stats_raw);
  const tunnels = vpnData.tunnels || [];
  const wgIfaces = wgData.interfaces || [];
  const wgPeers = wgData.peers || [];

  const katLabel = parsed.katStatus === 'PASSED'
    ? 'PASSED'
    : parsed.katStatus === 'FAILED'
      ? 'FAILED'
      : vpnData.sec_debugfs_present
        ? '已就绪'
        : '未加载';
  const katTone = parsed.katStatus === 'PASSED' ? 'ok' : parsed.katStatus === 'FAILED' ? 'danger' : 'neutral';
  const katSub = parsed.aesGcmEnabled
    ? `AES-GCM 硬解启用${parsed.sm4Supported ? ' · 支持 SM4/SM3' : ''}`
    : 'ZX279133 BTTL SEC 密码引擎';

  const irqSub = parsed.hasData
    ? `PD0 ${fmtNum(parsed.pd0Irqs)} · PD1 ${fmtNum(parsed.pd1SecIrqs)}${parsed.secQueue ? ` (${parsed.secQueue})` : ''}`
    : '等待硬件加密引擎统计';

  const pktSub = parsed.hasData
    ? `累计吞吐 ${fmtBytes(parsed.totalBytes)}${parsed.algFallbacks > 0 ? ` · 软回退 ${fmtNum(parsed.algFallbacks)}` : ''}`
    : '硬件加解密计数';

  const errTone = !parsed.hasData ? 'neutral' : parsed.totalErrors === 0 ? 'ok' : 'danger';
  const errSub = parsed.hasData
    ? `中断错误 ${fmtNum(parsed.errIrqs)} · 队列满 ${fmtNum(parsed.pd0Full + parsed.pd1Full)}`
    : '硬件异常监控';

  const trngLabel = parsed.hasData ? fmtBytes(parsed.trngBytes) : '--';
  const trngTone = parsed.trngBytes > 0 ? 'ok' : 'neutral';
  const trngSub = parsed.hasData
    ? `累计 ${fmtNum(parsed.trngBytes)} 字节硬件真随机熵`
    : '片上硬件随机数生成器';

  const kpiGrid = h(
    'div',
    { class: 'stat-grid' },
    renderStatTile('算法自检 (KAT)', katLabel, katSub, katTone),
    renderStatTile('硬件中断次数', parsed.hasData ? fmtNum(parsed.totalIrqs) : '--', irqSub, parsed.hasData ? 'info' : 'neutral'),
    renderStatTile('硬件加密包数', parsed.hasData ? fmtNum(parsed.totalPackets) : '--', pktSub, parsed.totalPackets > 0 ? 'ok' : 'neutral'),
    renderStatTile('硬件错误次数', parsed.hasData ? fmtNum(parsed.totalErrors) : '--', errSub, errTone),
    renderStatTile('TRNG 随机数产出', trngLabel, trngSub, trngTone),
    renderStatTile(
      'IPsec SEC 引擎',
      vpnData.sec_debugfs_present ? '在线运行' : '未加载',
      vpnData.sec_debugfs_present ? 'AES-GCM 硬件加密 · XFRM 内核隧道转发' : '未检测到 SEC 硬件统计节点',
      vpnData.sec_debugfs_present ? 'ok' : 'neutral'
    )
  );

  // Tunnel overview rows (IPsec + WireGuard)
  const combinedTunnels = [
    ...tunnels.map((t) => ({
      kind: 'IPsec',
      name: t.name || '--',
      endpoint: t.gateway || '--',
      cipher: t.cipher || 'aes128gcm16',
      path: vpnData.sec_debugfs_present ? 'SEC 硬件加解密 + XFRM 隧道' : '内核 XFRM 隧道',
      enabled: t.enabled !== false,
    })),
    ...wgIfaces.map((i) => ({
      kind: 'WireGuard',
      name: i.name || 'wg0',
      endpoint: `监听端口 ${i.listen_port || '51820'}`,
      cipher: 'ChaCha20-Poly1305',
      path: '内核 WireGuard 隧道',
      enabled: true,
    })),
    ...wgPeers.map((p) => ({
      kind: 'WG 对端',
      name: `${p.interface || 'wg0'} / ${p.description || '对端节点'}`,
      endpoint: p.endpoint_host ? `${p.endpoint_host}${p.endpoint_port ? `:${p.endpoint_port}` : ''}` : '--',
      cipher: p.has_preshared_key ? '预共享密钥保护' : '公钥认证',
      path: '内核 WireGuard 隧道',
      enabled: true,
    })),
  ];

  const tunnelsCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, `隧道状态一览 (${combinedTunnels.length})`),
      h(
        'div',
        { class: 'row' },
        renderBadge(vpnData.sec_debugfs_present ? 'ok' : 'muted', vpnData.sec_debugfs_present ? 'SEC 加密卸载就绪' : '软件模式'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新')
      )
    ),
    renderDataTable(
      [
        {
          key: 'kind',
          label: '协议类型',
          render: (r) => renderBadge(r.kind === 'IPsec' ? 'info' : 'ok', r.kind),
        },
        { key: 'name', label: '隧道名称', render: (r) => h('strong', null, r.name) },
        { key: 'endpoint', label: '对端地址 / 端口', mono: true },
        { key: 'cipher', label: '加密算法', mono: true },
        { key: 'path', label: '数据路径' },
        {
          key: 'enabled',
          label: '状态',
          align: 'right',
          render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '已启用' : '已停用'),
        },
      ],
      combinedTunnels,
      '当前暂未配置 IPsec 或 WireGuard 隧道'
    )
  );

  const algCard = parsed.algorithms.length > 0
    ? renderCard(
      `硬件算法实时计数 (${parsed.algorithms.length})`,
      renderDataTable(
        [
          { key: 'name', label: '密码算法', mono: true, render: (r) => h('strong', { class: 'mono' }, r.name) },
          { key: 'enqueued', label: '入队包数', mono: true, render: (r) => fmtNum(r.enqueued) },
          { key: 'completed', label: '完成包数', mono: true, render: (r) => fmtNum(r.completed) },
          { key: 'bytes', label: '处理流量', mono: true, render: (r) => fmtBytes(r.bytes) },
          {
            key: 'errors',
            label: '错误数',
            mono: true,
            render: (r) => renderBadge(r.errors === 0 ? 'ok' : 'danger', fmtNum(r.errors)),
          },
          { key: 'fallbacks', label: '软回退', mono: true, render: (r) => fmtNum(r.fallbacks) },
        ],
        parsed.algorithms
      )
    )
    : null;

  // Collapsible raw SEC hardware engine stats block
  const rawSummaryHint = parsed.pd0Total != null
    ? `PD0 空闲槽位 ${parsed.pd0Free}/${parsed.pd0Total}${parsed.bpoolState ? ` · 缓冲池 ${parsed.bpoolState}` : ''}`
    : '点击展开完整调试统计文本';

  const copyRawBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm',
      onClick: async (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        try {
          if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
            await navigator.clipboard.writeText(vpnData.sec_stats_raw || '');
            ctx.store.toast('已复制 SEC 硬件引擎原始详情', 'ok');
          } else {
            ctx.store.toast('当前浏览器不支持一键复制，请手动展开选中', 'warn');
          }
        } catch (_) {
          ctx.store.toast('复制失败，请手动展开选中', 'warn');
        }
      },
    },
    '复制原始详情'
  );

  const rawDetailsCard = renderCard(
    'SEC 硬件加密引擎原始详情',
    vpnData.sec_stats_raw
      ? h(
        'details',
        {
          style: {
            borderRadius: '12px',
            border: '1px solid var(--border)',
            background: 'var(--soft)',
            padding: '10px 14px',
          },
        },
        h(
          'summary',
          {
            class: 'spread',
            style: { cursor: 'pointer', listStyle: 'none', fontWeight: 600, fontSize: '13.5px', color: 'var(--ink)' },
          },
          h(
            'span',
            null,
            '展开 / 收起硬件寄存器与队列统计原文 ',
            h('small', { style: { fontWeight: 400, color: 'var(--muted)', marginLeft: '6px' } }, rawSummaryHint)
          ),
          copyRawBtn
        ),
        h('pre', { class: 'code-block', style: { marginTop: '12px' } }, vpnData.sec_stats_raw)
      )
      : h('div', { class: 'empty-box' }, '暂未检测到 SEC 硬件加密统计输出（/sys/kernel/debug/zx279133-ipsec/stats 未就绪）')
  );

  return h('div', { class: 'stack' }, kpiGrid, tunnelsCard, algCard, rawDetailsCard);
}

// ============================================================================
// Tab 4: 访问安全 (SSH/HTTPS Form + SSH Key CRUD + Active Session Kick)
// ============================================================================

function openAddSshKeyModal(ctx, reload) {
  const keyArea = h('textarea', {
    class: 'textarea mono',
    rows: 4,
    placeholder: '粘贴单行 SSH 公钥，例如：ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... admin@workstation',
  });
  const saveBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      onClick: async () => {
        const key = String(keyArea.value || '').trim();
        if (!key) {
          ctx.store.toast('请粘贴 SSH 公钥内容', 'warn');
          keyArea.focus();
          return;
        }
        if (key.includes('\n') || key.includes('\r')) {
          ctx.store.toast('每次只能添加一条单行 SSH 公钥', 'warn');
          keyArea.focus();
          return;
        }
        if (!key.startsWith('ssh-') && !key.startsWith('ecdsa-') && !key.startsWith('sk-')) {
          ctx.store.toast('公钥格式无效，需以 ssh-、ecdsa- 或 sk- 开头', 'warn');
          keyArea.focus();
          return;
        }
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/security/access', {
            action: 'add_ssh_key',
            key,
          });
          ctx.store.closeModal();
          ctx.store.toast('SSH 公钥已添加到授权列表', 'ok');
          await reload();
        } catch (err) {
          ctx.store.toast(`添加公钥失败：${err?.message || err}`, 'danger');
          saveBtn.disabled = false;
        }
      },
    },
    '添加公钥'
  );

  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    h('div', { class: 'field' }, h('label', null, 'SSH 公钥内容'), keyArea),
    h(
      'div',
      { style: { fontSize: '12.5px', color: 'var(--muted)' } },
      '支持 ssh-ed25519、ssh-rsa、ecdsa-sha2-*、sk-ssh-* 格式，写入 /etc/dropbear/authorized_keys 并自动设置 0600 权限。'
    )
  );
  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );
  ctx.store.openModal('添加 SSH 公钥', body, footer);
}

async function renderAccessTab(ctx, reload) {
  const [acc, sess] = await Promise.all([
    ctx.api.get('/api/v2/security/access'),
    ctx.api.get('/api/v2/security/sessions').catch(() => ({ sessions: null })),
  ]);

  const db = {
    port: String(acc.dropbear?.port || '22'),
    interface: String(acc.dropbear?.interface || 'lan'),
    password_auth: acc.dropbear?.password_auth !== undefined ? Boolean(acc.dropbear.password_auth) : true,
    root_password_auth: acc.dropbear?.root_password_auth !== undefined ? Boolean(acc.dropbear.root_password_auth) : true,
  };
  const uh = {
    redirect_https: Boolean(acc.uhttpd?.redirect_https),
  };
  const sshKeys = (acc.ssh_keys || []).map((item, idx) => {
    if (typeof item === 'string') {
      const toks = item.trim().split(/\s+/);
      return { index: idx, type: toks[0] || 'ssh', comment: toks[2] || item.slice(0, 40), fingerprint: '' };
    }
    return item;
  });
  const sessions = Array.isArray(sess.sessions) ? sess.sessions : [];
  const activeSessCount = Array.isArray(sess.sessions) ? sess.sessions.length : Number(acc.active_sessions || 0);

  const kpiHost = h('div', { class: 'stat-grid' });
  function paintKpis() {
    clearEl(kpiHost);
    kpiHost.appendChild(
      renderStatTile('活跃管理会话', String(activeSessCount), '当前已认证管理终端', 'info')
    );
    kpiHost.appendChild(
      renderStatTile('SSH 服务端口', String(db.port), `监听接口 ${db.interface}`, 'ok')
    );
    kpiHost.appendChild(
      renderStatTile(
        'SSH 密码认证',
        db.password_auth ? '已允许' : '仅公钥登录',
        db.root_password_auth ? 'root 允许密码登录' : '已禁止 root 密码登录',
        db.password_auth ? 'neutral' : 'ok'
      )
    );
    kpiHost.appendChild(
      renderStatTile(
        'Web 访问模式',
        uh.redirect_https ? '强制 HTTPS' : 'HTTP + HTTPS',
        uh.redirect_https ? '自动跳转至加密连接' : '支持局域网明文与加密访问',
        uh.redirect_https ? 'ok' : 'warn'
      )
    );
  }
  paintKpis();

  const portIn = makeInput({ class: 'input mono', type: 'number', min: 1, max: 65535, value: db.port });
  const ifaceSel = makeSelect(
    [
      { value: 'lan', label: 'LAN（仅局域网，推荐）' },
      { value: 'wan', label: 'WAN（外网接口）' },
      { value: '', label: '全部接口（不限定）' },
    ],
    db.interface
  );
  const passAuthSw = makeSwitchRow(
    '允许 SSH 密码认证',
    '关闭后仅允许使用下方已配置的 SSH 公钥登录',
    db.password_auth
  );
  const rootPassSw = makeSwitchRow(
    '允许 root 密码登录',
    '控制 root 超级管理员是否允许使用口令登录 SSH',
    db.root_password_auth
  );
  const httpsSw = makeSwitchRow(
    '强制跳转 HTTPS',
    '自动将 HTTP 管理访问请求重定向至加密 HTTPS 端口',
    uh.redirect_https
  );

  const saveAccessBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存访问安全设置');

  const settingsForm = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        const portNum = Number(portIn.value);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          ctx.store.toast('SSH 端口必须为 1–65535 之间的整数', 'warn');
          portIn.focus();
          return;
        }
        if (!passAuthSw.chk.checked && sshKeys.length === 0) {
          ctx.store.toast('提示：当前未配置任何 SSH 公钥，建议先添加公钥后再关闭密码认证', 'warn');
        }
        saveAccessBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/security/access', {
            action: 'save_settings',
            port: String(portNum),
            ssh_port: String(portNum),
            interface: ifaceSel.value,
            password_auth: passAuthSw.chk.checked,
            root_password_auth: rootPassSw.chk.checked,
            redirect_https: httpsSw.chk.checked,
          });
          db.port = String(portNum);
          db.interface = ifaceSel.value || '全部接口';
          db.password_auth = passAuthSw.chk.checked;
          db.root_password_auth = rootPassSw.chk.checked;
          uh.redirect_https = httpsSw.chk.checked;
          paintKpis();
          ctx.store.toast('SSH 与管理访问安全设置已保存', 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveAccessBtn.disabled = false;
        }
      },
    },
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, 'SSH 服务端口'), portIn),
      h('div', { class: 'field' }, h('label', null, 'SSH 监听接口'), ifaceSel)
    ),
    h('div', { class: 'grid-3' }, passAuthSw.row, rootPassSw.row, httpsSw.row),
    h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, saveAccessBtn)
  );

  const keysCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, `已配置 SSH 公钥 (${sshKeys.length})`),
      h(
        'button',
        { type: 'button', class: 'btn btn-sm btn-primary', onClick: () => openAddSshKeyModal(ctx, reload) },
        '+ 添加 SSH 公钥'
      )
    ),
    renderDataTable(
      [
        { key: 'type', label: '算法', render: (r) => renderBadge('info', r.type || 'ssh') },
        { key: 'comment', label: '标识备注', render: (r) => r.comment || '--' },
        { key: 'fingerprint', label: '指纹', mono: true, render: (r) => r.fingerprint || '--' },
        {
          key: 'actions',
          label: '操作',
          align: 'right',
          render: (r) =>
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm btn-danger',
                onClick: () =>
                  openConfirmModal(ctx, {
                    title: '删除 SSH 公钥',
                    message: `确定移除公钥「${r.comment || r.fingerprint || r.type}」吗？移除后该密钥将无法继续 SSH 登录。`,
                    confirmLabel: '确认删除',
                    onConfirm: async () => {
                      await ctx.api.post('/api/v2/security/access', {
                        action: 'delete_ssh_key',
                        fingerprint: r.fingerprint || '',
                        index: r.index ?? 0,
                      });
                      ctx.store.toast('SSH 公钥已删除', 'ok');
                      await reload();
                    },
                  }),
              },
              '删除'
            ),
        },
      ],
      sshKeys,
      '未配置 SSH 公钥，点击右上角「+ 添加 SSH 公钥」录入'
    )
  );

  const sessionsCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, `活跃登录会话 (${sessions.length})`),
      h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新')
    ),
    renderDataTable(
      [
        {
          key: 'username',
          label: '管理员账号',
          render: (r) =>
            h(
              'div',
              { class: 'row', style: { gap: '8px' } },
              h('strong', null, r.username || 'root'),
              r.current ? renderBadge('info', '当前会话') : null
            ),
        },
        {
          key: 'session_id',
          label: '会话标识',
          mono: true,
          render: (r) => maskSessionId(r.session_id || r.id),
        },
        {
          key: 'created_at_sec',
          label: '登录时间',
          mono: true,
          render: (r) => fmtTimestamp(r.created_at_sec),
        },
        {
          key: 'expires_at_sec',
          label: '有效状态',
          render: (r) =>
            h(
              'div',
              null,
              h('div', { style: { fontSize: '13px' } }, fmtRemainingSec(r.expires_at_sec)),
              r.expires_at_sec ? h('div', { class: 'mono', style: { fontSize: '11.5px', color: 'var(--muted)' } }, fmtTimestamp(r.expires_at_sec)) : null
            ),
        },
        {
          key: 'actions',
          label: '操作',
          align: 'right',
          render: (r) => {
            const sid = r.session_id || r.id || '';
            return h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm btn-danger',
                disabled: !sid,
                onClick: () =>
                  openConfirmModal(ctx, {
                    title: '强制会话下线',
                    message: r.current
                      ? '该会话为您当前正在使用的管理登录态，踢下线后将立即退出控制台并需重新登录。确认继续吗？'
                      : `确定强制结束账号「${r.username || 'root'}」的登录会话（${maskSessionId(sid)}）并断开其推送连接吗？`,
                    confirmLabel: '确认踢下线',
                    onConfirm: async () => {
                      await ctx.api.del(`/api/v2/security/sessions/${encodeURIComponent(sid)}`);
                      if (r.current) {
                        ctx.store.toast('当前会话已下线，请重新登录', 'warn');
                        ctx.store.setState((cur) => ({
                          auth: { ...cur.auth, checked: true, authenticated: false, username: '', csrfToken: '' },
                        }));
                        return;
                      }
                      ctx.store.toast('已将该登录会话踢下线', 'ok');
                      await reload();
                    },
                  }),
              },
              '踢下线'
            );
          },
        },
      ],
      sessions,
      '当前暂无活跃管理会话'
    )
  );

  return h('div', { class: 'stack' }, kpiHost, renderCard('SSH 与 Web 访问安全设置', settingsForm), keysCard, sessionsCard);
}

// ============================================================================
// Root View Entrypoint
// ============================================================================

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'ipsec' || subRoute === 'wireguard' ? 'vpn'
    : subRoute === 'rules' ? 'firewall'
    : subRoute === 'ssh' ? 'access'
    : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'firewall';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`security/${id}`)));
  wrap.appendChild(host);

  async function paint() {
    clearEl(host);
    try {
      if (active === 'firewall') host.appendChild(await renderFirewallTab(ctx, paint));
      else if (active === 'nat') host.appendChild(await renderNatTab(ctx, paint));
      else if (active === 'vpn') host.appendChild(await renderVpnTab(ctx, paint));
      else host.appendChild(await renderAccessTab(ctx, paint));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return wrap;
}
