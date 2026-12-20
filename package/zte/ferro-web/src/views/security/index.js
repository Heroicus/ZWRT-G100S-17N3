// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Security, Firewall, Port Forward, Hardware IPsec VPN, DDNSTO & Access Control

import {
  h,
  fmtBytes,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';

const VALID_SUB = new Set(['firewall', 'nat', 'vpn', 'ddnsto', 'access']);
const SVG_NS = 'http://www.w3.org/2000/svg';
const MUTED = { fontSize: '12px', color: 'var(--muted)' };
const ROW_END = { justifyContent: 'flex-end', gap: '6px' };
const SOFT_BOX = { padding: '12px 14px', borderRadius: '12px', background: 'var(--soft)', border: '1px solid var(--line)' };

const POLICY_OPTS = [
  { value: 'ACCEPT', label: 'ACCEPT（允许）' },
  { value: 'REJECT', label: 'REJECT（拒绝）' },
  { value: 'DROP', label: 'DROP（丢弃）' },
];
const NAT_PROTO_OPTS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp udp', label: 'TCP + UDP' },
];
const RULE_PROTO_OPTS = [...NAT_PROTO_OPTS, { value: 'icmp', label: 'ICMP' }, { value: 'all', label: '全部协议' }];

const clearEl = (el) => { while (el && el.firstChild) el.removeChild(el.firstChild); };
const cleanTsv = (v) => String(v ?? '').replace(/[\t\r\n]+/g, ' ').trim();
const isReplay = (ctx) => Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
const fmtNum = (n) => (Number.isFinite(Number(n || 0)) ? Number(n || 0).toLocaleString('en-US') : '0');
const errMsg = (e) => String(e?.message || e);
const muted = (t, mono) => h('div', { class: mono ? 'mono' : null, style: MUTED }, t);

function fmtTs(sec) {
  const n = Number(sec || 0);
  if (!n || !Number.isFinite(n)) return '--';
  const d = new Date(n * 1000);
  const p = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function fmtRemain(exp) {
  const diff = Number(exp || 0) - Math.floor(Date.now() / 1000);
  return !exp || !Number.isFinite(diff) ? '--' : diff <= 0 ? '即将过期' : `剩余 ${fmtDuration(diff)}`;
}

function maskSid(s) {
  const t = String(s || '');
  return !t ? '--' : t.length <= 12 ? t : `${t.slice(0, 8)}…${t.slice(-4)}`;
}

function normProto(p) {
  const s = String(p || 'tcp').toLowerCase().trim();
  if (s === 'tcp+udp' || s === 'tcp_udp' || s === 'both' || s === 'tcp/udp' || (s.includes('tcp') && s.includes('udp'))) return 'tcp udp';
  return s === 'udp' || s === 'icmp' ? s : (s === 'all' || s === 'any' ? 'all' : 'tcp');
}

const protoLabel = (p) => { const n = normProto(p); return n === 'tcp udp' ? 'TCP+UDP' : n === 'all' ? '全部' : n.toUpperCase(); };
const policyBadge = (p) => { const u = String(p || 'REJECT').toUpperCase(); return renderBadge(u === 'ACCEPT' ? 'ok' : u === 'DROP' ? 'danger' : u === 'REJECT' ? 'warn' : 'muted', u); };
const zoneTag = (n) => {
  const r = String(n || '*');
  if (r === '*' || r === 'any') return renderBadge('muted', '任意');
  const l = r.toLowerCase();
  return renderBadge(l === 'lan' ? 'ok' : l === 'wan' ? 'danger' : 'info', r.toUpperCase());
};

function validPort(spec) {
  const parts = String(spec || '').trim().split(/[\s,]+/).filter(Boolean);
  return parts.length > 0 && parts.every((pt) => {
    const m = /^(\d{1,5})(?:[:-](\d{1,5}))?$/.exec(pt);
    if (!m) return false;
    const a = Number(m[1]); const b = m[2] ? Number(m[2]) : a;
    return a >= 1 && a <= 65535 && b >= 1 && b <= 65535 && a <= b;
  });
}

function validIpv4(ip) {
  const ps = String(ip || '').trim().split('.');
  return ps.length === 4 && ps.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function safeRemoteHref(addr) {
  const s = String(addr || '').trim();
  if (!s || /\s/.test(s)) return '';
  const hs = ['https', '://'].join('');
  const h0 = ['http', '://'].join('');
  const lo = s.toLowerCase();
  if (lo.startsWith(hs) || lo.startsWith(h0)) return s;
  return /^[a-z0-9.-]+(?::\d{1,5})?(?:\/[^\s<>"']*)?$/i.test(s) ? hs + s : '';
}

async function copyText(ctx, text, okMsg) {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(String(text || ''));
      ctx.store.toast(okMsg, 'ok');
      return;
    }
  } catch (_) {}
  ctx.store.toast('不支持一键复制，请手动选中', 'warn');
}

function eyeSvg(visible) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'nav-ic');
  svg.setAttribute('aria-hidden', 'true');
  const ds = visible
    ? ['M 3 3l18 18', 'M 10.6 10.6a2 2 0 0 0 2.8 2.8', 'M 9.9 5.1A10.6 10.6 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-4.2 5.2', 'M 6.6 6.6C3.9 8.5 2 12 2 12s3.5 7 10 7c1.5 0 2.9-.3 4.1-.8']
    : ['M 2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z', 'M 12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z'];
  for (const d of ds) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
  }
  return svg;
}

const mkField = (label, ctrl, badge) =>
  h('div', { class: 'field' }, badge ? h('div', { class: 'spread' }, h('label', null, label), badge) : h('label', null, label), ctrl);
const mkBtn = (label, cls, onClick, extra = {}) =>
  h('button', { type: 'button', class: cls ? `btn ${cls}` : 'btn', onClick, ...extra }, label);
const mkHead = (title, ...acts) =>
  h('div', { class: 'spread', style: { width: '100%' } }, typeof title === 'string' ? h('h3', null, title) : title, acts.length === 1 ? acts[0] : h('div', { class: 'row' }, ...acts));
const mkFoot = (ctx, okBtn) => h('div', { class: 'row' }, mkBtn('取消', '', () => ctx.store.closeModal()), okBtn);

function mkInput(attrs = {}) {
  const v = attrs.value != null ? String(attrs.value) : '';
  const el = h('input', { ...attrs, value: v });
  el.value = v;
  return el;
}

function mkSelect(opts, curVal, extra = {}) {
  const cur = String(curVal ?? '');
  const list = cur && !opts.some((o) => String(o.value) === cur) ? [{ value: cur, label: cur.toUpperCase() }, ...opts] : opts;
  const el = h('select', { class: 'select', ...extra }, ...list.map((o) => h('option', { value: o.value, selected: String(o.value) === cur }, o.label)));
  el.value = cur || (list[0] ? String(list[0].value) : '');
  return el;
}

function mkSwitch(title, desc, checked, onChange, disabled = false) {
  const chk = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(checked), disabled: Boolean(disabled), onChange: onChange ? () => onChange(chk.checked) : null });
  chk.checked = Boolean(checked);
  const row = h(
    'label',
    { class: 'switch-row', style: { cursor: disabled ? 'not-allowed' : 'pointer' } },
    h('div', { style: { minWidth: 0 } }, h('div', { style: { fontWeight: 600 } }, title), desc ? muted(desc) : null),
    chk
  );
  return { row, chk };
}

function mkSecret({ label, placeholder, hasSaved, savedText, clearText, disabled }) {
  let shown = false;
  const input = mkInput({ class: 'input mono', type: 'password', autocomplete: 'new-password', placeholder, disabled: Boolean(disabled), style: { flex: '1', minWidth: 0 } });
  const eyeBtn = h('button', {
    type: 'button',
    class: 'icon-btn',
    'aria-label': '显示或隐藏',
    disabled: Boolean(disabled),
    onClick: () => {
      shown = !shown;
      input.type = shown ? 'text' : 'password';
      input.setAttribute('type', input.type);
      clearEl(eyeBtn);
      eyeBtn.appendChild(eyeSvg(shown));
    },
  }, eyeSvg(false));
  const clearChk = h('input', {
    type: 'checkbox',
    disabled: Boolean(disabled),
    onChange: () => { if (clearChk.checked) input.value = ''; input.disabled = Boolean(disabled) || clearChk.checked; },
  });
  const wrap = h(
    'div',
    { class: 'stack', style: { gap: '6px', minWidth: 0 } },
    mkField(label, h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '8px' } }, input, eyeBtn), renderBadge(hasSaved ? 'ok' : 'muted', hasSaved ? savedText : '未配置')),
    hasSaved && clearText ? h('label', { class: 'row', style: { gap: '6px', ...MUTED, cursor: disabled ? 'not-allowed' : 'pointer' } }, clearChk, h('span', null, clearText)) : null
  );
  return { wrap, input, clearChk };
}

function confirmModal(ctx, { title, message, confirmLabel = '确认删除', tone = 'danger', onConfirm }) {
  const okBtn = mkBtn(confirmLabel, tone === 'danger' ? 'btn-danger' : 'btn-primary', async () => {
    okBtn.disabled = true;
    try { await onConfirm(); ctx.store.closeModal(); } catch (e) { ctx.store.toast(`操作失败：${errMsg(e)}`, 'danger'); okBtn.disabled = false; }
  });
  ctx.store.openModal(title, renderAlert(tone === 'danger' ? 'warn' : 'info', title, message), mkFoot(ctx, okBtn));
}

// --- 1. 防火墙 ---

function openZoneModal(ctx, zone, onSaved) {
  const inSel = mkSelect(POLICY_OPTS, zone.input || 'REJECT');
  const outSel = mkSelect(POLICY_OPTS, zone.output || 'ACCEPT');
  const fwdSel = mkSelect(POLICY_OPTS, zone.forward || 'REJECT');
  const masqSw = mkSwitch('NAT 伪装 (Masquerade)', '出站流量执行源地址转换', Boolean(zone.masq));
  const mtuSw = mkSwitch('MSS 钳制 (MTU Fix)', '自动修正 PPPoE / 隧道分段', Boolean(zone.mtu_fix));
  const saveBtn = mkBtn('保存区域策略', 'btn-primary', async () => {
    saveBtn.disabled = true;
    try {
      const u = { ...zone, input: inSel.value, output: outSel.value, forward: fwdSel.value, masq: masqSw.chk.checked, mtu_fix: mtuSw.chk.checked };
      await ctx.api.post('/api/v2/security/firewall', { action: 'edit_zone', zone: zone.name, name: zone.name, input: u.input, output: u.output, forward: u.forward, masq: u.masq, mtu_fix: u.mtu_fix });
      ctx.store.closeModal();
      ctx.store.toast(`区域 ${String(zone.name || '').toUpperCase()} 已更新`, 'ok');
      onSaved?.(u);
    } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = false; }
  });
  ctx.store.openModal(
    `编辑防火墙区域 · ${String(zone.name || '').toUpperCase()}`,
    h('div', { class: 'stack' }, h('div', { class: 'row' }, muted('当前区域：'), zoneTag(zone.name)), h('div', { class: 'form-grid' }, mkField('入站', inSel), mkField('出站', outSel), mkField('转发', fwdSel)), masqSw.row, mtuSw.row),
    mkFoot(ctx, saveBtn)
  );
}

function openRuleModal(ctx, zones, reload) {
  const zNames = Array.from(new Set([...(zones || []).map((z) => z.name).filter(Boolean), 'wan', 'lan']));
  const zOpts = zNames.map((n) => ({ value: n, label: n.toUpperCase() }));
  const nameIn = mkInput({ class: 'input', placeholder: '例如 允许外部 HTTPS' });
  const srcSel = mkSelect([...zOpts, { value: '*', label: '任意 (*)' }], 'wan');
  const destSel = mkSelect([{ value: '*', label: '本机 / 任意 (*)' }, ...zOpts], 'lan');
  const protoSel = mkSelect(RULE_PROTO_OPTS, 'tcp');
  const dportIn = mkInput({ class: 'input mono', placeholder: '443 或 8000-8080（留空全部）' });
  const targetSel = mkSelect(POLICY_OPTS, 'ACCEPT');
  const saveBtn = mkBtn('添加规则', 'btn-primary', async () => {
    const name = cleanTsv(nameIn.value); const dport = cleanTsv(dportIn.value);
    if (!name) { ctx.store.toast('请输入规则名称', 'warn'); nameIn.focus(); return; }
    if (dport && !validPort(dport)) { ctx.store.toast('目标端口格式无效', 'warn'); dportIn.focus(); return; }
    saveBtn.disabled = true;
    try {
      await ctx.api.post('/api/v2/security/rules', { action: 'add', id: name, name, src: srcSel.value, dest: destSel.value, proto: protoSel.value, dest_port: dport, target: targetSel.value });
      ctx.store.closeModal();
      ctx.store.toast(`规则「${name}」已添加`, 'ok');
      await reload();
    } catch (e) { ctx.store.toast(`添加失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = false; }
  });
  ctx.store.openModal(
    '添加防火墙通信规则',
    h('div', { class: 'stack' }, mkField('规则名称', nameIn), h('div', { class: 'form-grid' }, mkField('源区域', srcSel), mkField('目标区域', destSel), mkField('协议', protoSel), mkField('目标端口', dportIn)), mkField('动作', targetSel)),
    mkFoot(ctx, saveBtn)
  );
}

async function renderFirewallTab(ctx, reload) {
  const replay = isReplay(ctx);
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
  const paintKpis = () => {
    clearEl(kpiHost);
    const enCnt = rules.filter((r) => r.enabled !== false).length;
    kpiHost.appendChild(renderStatTile('硬件加速卸载', def.flow_offloading_hw ? '已开启' : def.flow_offloading ? '仅软件卸载' : '未开启', def.flow_offloading_hw ? 'NPU 硬件流表生效中' : def.flow_offloading ? '内核流卸载生效中' : '纯软件转发', def.flow_offloading_hw ? 'ok' : def.flow_offloading ? 'info' : 'warn'));
    kpiHost.appendChild(renderStatTile('SYN Flood 防护', def.synflood_protect ? '已开启' : '已关闭', '抵御半连接泛洪', def.synflood_protect ? 'ok' : 'neutral'));
    kpiHost.appendChild(renderStatTile('默认转发策略', def.forward, `入站 ${def.input} · 出站 ${def.output}`, 'info'));
    kpiHost.appendChild(renderStatTile('通信规则', `${rules.length} 条`, `${enCnt} 条启用 · ${zones.length} 个区域`, 'neutral'));
  };
  paintKpis();

  const swFlow = mkSwitch('软件流量卸载 (Flow Offloading)', '内核快速路径转发，降低 CPU 负载', def.flow_offloading, (c) => { if (!c) hwFlow.chk.checked = false; }, replay);
  const hwFlow = mkSwitch('NPU 硬件加速卸载', '转发流卸载至 ZX279133 硬件流表', def.flow_offloading_hw, (c) => { if (c) swFlow.chk.checked = true; }, replay);
  const synSw = mkSwitch('SYN Flood 防护', '拦截异常半连接攻击风暴', def.synflood_protect, null, replay);
  const fcSw = mkSwitch('FullCone 锥形 NAT', '提升游戏联机与 P2P 穿透率', def.fullcone, null, replay);
  const inSel = mkSelect(POLICY_OPTS, def.input, { disabled: replay });
  const outSel = mkSelect(POLICY_OPTS, def.output, { disabled: replay });
  const fwdSel = mkSelect(POLICY_OPTS, def.forward, { disabled: replay });
  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: replay }, '保存全局防火墙设置');

  const form = h('form', {
    class: 'stack',
    onSubmit: async (ev) => {
      ev.preventDefault();
      saveBtn.disabled = true;
      try {
        const p = { action: 'update_defaults', flow_offloading: swFlow.chk.checked, flow_offloading_hw: hwFlow.chk.checked, synflood_protect: synSw.chk.checked, fullcone: fcSw.chk.checked, input: inSel.value, output: outSel.value, forward: fwdSel.value };
        await ctx.api.post('/api/v2/security/firewall', p);
        Object.assign(def, p);
        paintKpis();
        ctx.store.toast('全局防火墙策略已保存', 'ok');
      } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); } finally { saveBtn.disabled = replay; }
    },
  },
  h('div', { class: 'grid-2' }, hwFlow.row, swFlow.row, synSw.row, fcSw.row),
  h('div', { class: 'form-grid' }, mkField('默认入站策略', inSel), mkField('默认出站策略', outSel), mkField('默认转发策略', fwdSel)),
  h('div', { class: 'spread' }, muted('安全过滤规则优先于硬件流表准入执行。'), saveBtn));

  const zoneHost = h('div', null);
  const paintZones = () => {
    clearEl(zoneHost);
    zoneHost.appendChild(renderDataTable([
      { key: 'name', label: '区域', render: (r) => zoneTag(r.name) },
      { key: 'input', label: '入站', render: (r) => policyBadge(r.input) },
      { key: 'output', label: '出站', render: (r) => policyBadge(r.output) },
      { key: 'forward', label: '转发', render: (r) => policyBadge(r.forward) },
      { key: 'masq', label: 'NAT 伪装', render: (r) => renderBadge(r.masq ? 'ok' : 'muted', r.masq ? '开启' : '关闭') },
      { key: 'mtu_fix', label: 'MSS 钳制', render: (r) => renderBadge(r.mtu_fix ? 'info' : 'muted', r.mtu_fix ? '开启' : '关闭') },
      { key: 'actions', label: '操作', align: 'right', render: (r) => mkBtn('编辑', 'btn-sm', () => openZoneModal(ctx, r, (u) => { zones = zones.map((z) => (z.name === u.name ? u : z)); paintZones(); }), { disabled: replay }) },
    ], zones, '暂无防火墙区域'));
  };
  paintZones();

  const rulesCard = renderCard(
    mkHead(`通信规则 (${rules.length})`, mkBtn('刷新', 'btn-sm', reload), mkBtn('+ 添加防火墙规则', 'btn-sm btn-primary', () => openRuleModal(ctx, zones, reload), { disabled: replay })),
    renderDataTable([
      { key: 'name', label: '规则名称', render: (r) => h('strong', null, r.name || r.id || '--') },
      { key: 'src', label: '方向', render: (r) => h('div', { class: 'row', style: { gap: '6px' } }, zoneTag(r.src || '*'), muted('→'), zoneTag(r.dest || '*')) },
      { key: 'proto', label: '协议', mono: true, render: (r) => protoLabel(r.proto) },
      { key: 'dest_port', label: '目标端口', mono: true, render: (r) => r.dest_port || '全部' },
      { key: 'target', label: '动作', render: (r) => policyBadge(r.target) },
      { key: 'enabled', label: '状态', render: (r) => renderBadge(r.enabled !== false ? 'ok' : 'muted', r.enabled !== false ? '启用' : '停用') },
      {
        key: 'actions', label: '操作', align: 'right',
        render: (r) => mkBtn('删除', 'btn-sm btn-danger', () => confirmModal(ctx, {
          title: '删除通信规则',
          message: `确定删除规则「${r.name || r.id}」吗？`,
          onConfirm: async () => {
            const id = r.id || r.name;
            await ctx.api.del(`/api/v2/security/rules?id=${encodeURIComponent(id)}`, { id, name: r.name || id, action: 'delete' });
            ctx.store.toast(`规则「${r.name || id}」已删除`, 'ok');
            await reload();
          },
        }), { disabled: replay }),
      },
    ], rules, '暂无自定义通信规则')
  );

  const snatRows = fwData.snat || [];

  function openSnatModal() {
    const zNames = Array.from(new Set([...(zones || []).map((z) => z.name).filter(Boolean), 'wan', 'lan']));
    const nameIn = mkInput({ class: 'input', placeholder: '例如 出站指定源 IP' });
    const srcSel = mkSelect(zNames.map((n) => ({ value: n, label: n.toUpperCase() })), 'wan');
    const protoSel = mkSelect(RULE_PROTO_OPTS, 'all');
    const srcIpIn = mkInput({ class: 'input mono', placeholder: '例如 192.168.10.0/24（选填）' });
    const dstIpIn = mkInput({ class: 'input mono', placeholder: '目标 IP/网段（选填）' });
    const tgtSel = mkSelect([{ value: 'SNAT', label: 'SNAT（指定源地址）' }, { value: 'MASQUERADE', label: 'MASQUERADE（动态伪装）' }], 'SNAT');
    const snatIpIn = mkInput({ class: 'input mono', placeholder: '转换后源 IPv4（SNAT 必填）' });
    const snatPortIn = mkInput({ class: 'input mono', placeholder: '端口或范围（选填）' });
    const enSw = mkSwitch('启用此 SNAT 规则', '立即生效源地址转换', true);
    const syncTgt = () => { snatIpIn.disabled = tgtSel.value !== 'SNAT'; };
    tgtSel.addEventListener('change', syncTgt);
    syncTgt();
    const saveBtn = mkBtn('添加 SNAT', 'btn-primary', async () => {
      const name = cleanTsv(nameIn.value); const sip = cleanTsv(snatIpIn.value); const sport = cleanTsv(snatPortIn.value);
      if (!name) { ctx.store.toast('请输入 SNAT 规则名称', 'warn'); nameIn.focus(); return; }
      if (tgtSel.value === 'SNAT' && !validIpv4(sip)) { ctx.store.toast('SNAT 模式须填写有效源 IPv4', 'warn'); snatIpIn.focus(); return; }
      if (sport && !validPort(sport)) { ctx.store.toast('源端口格式无效', 'warn'); snatPortIn.focus(); return; }
      saveBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/security/firewall', {
          action: 'add_snat', name, src: srcSel.value, proto: protoSel.value,
          src_ip: cleanTsv(srcIpIn.value), dest_ip: cleanTsv(dstIpIn.value),
          target: tgtSel.value, snat_ip: tgtSel.value === 'SNAT' ? sip : '', snat_port: sport, enabled: enSw.chk.checked,
        });
        ctx.store.closeModal();
        ctx.store.toast(`SNAT 规则「${name}」已添加`, 'ok');
        await reload();
      } catch (e) { ctx.store.toast(`添加失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = false; }
    });
    ctx.store.openModal(
      '添加 SNAT 源地址转换',
      h('div', { class: 'stack' },
        h('div', { class: 'form-grid' }, mkField('规则名称', nameIn), mkField('出口区域', srcSel), mkField('协议', protoSel), mkField('转换方式', tgtSel)),
        h('div', { class: 'form-grid' }, mkField('源地址 / 网段', srcIpIn), mkField('目标地址 / 网段', dstIpIn), mkField('转换后源 IP', snatIpIn), mkField('转换后端口', snatPortIn)),
        enSw.row
      ),
      mkFoot(ctx, saveBtn)
    );
  }

  const snatCard = renderCard(
    mkHead(`SNAT 源地址转换 (${snatRows.length})`, mkBtn('刷新', 'btn-sm', reload), mkBtn('+ 添加 SNAT 规则', 'btn-sm btn-primary', openSnatModal, { disabled: replay })),
    renderDataTable([
      { key: 'name', label: '规则名称', render: (r) => h('strong', null, r.name || r.id || '--') },
      { key: 'src', label: '出口区域', render: (r) => zoneTag(r.src || 'wan') },
      { key: 'proto', label: '协议', mono: true, render: (r) => protoLabel(r.proto || 'all') },
      { key: 'src_ip', label: '匹配地址（源 → 目标）', mono: true, render: (r) => `${r.src_ip || '任意'} → ${r.dest_ip || '任意'}` },
      {
        key: 'target', label: '转换方式',
        render: (r) => h('div', { class: 'row', style: { gap: '6px' } }, renderBadge(r.target === 'MASQUERADE' ? 'ok' : 'info', r.target || 'SNAT'), r.snat_ip ? h('span', { class: 'mono' }, `${r.snat_ip}${r.snat_port ? `:${r.snat_port}` : ''}`) : null),
      },
      { key: 'enabled', label: '状态', render: (r) => renderBadge(r.enabled !== false ? 'ok' : 'muted', r.enabled !== false ? '启用' : '停用') },
      {
        key: 'actions', label: '操作', align: 'right',
        render: (r) => mkBtn('删除', 'btn-sm btn-danger', () => confirmModal(ctx, {
          title: '删除 SNAT 规则',
          message: `确定删除 SNAT 规则「${r.name || r.id}」吗？`,
          onConfirm: async () => {
            await ctx.api.post('/api/v2/security/firewall', { action: 'del_snat', id: r.id || r.name, name: r.name || r.id });
            ctx.store.toast(`SNAT 规则「${r.name || r.id}」已删除`, 'ok');
            await reload();
          },
        }), { disabled: replay }),
      },
    ], snatRows, '暂无自定义 SNAT 源地址转换规则')
  );

  return h('div', { class: 'stack' }, kpiHost, renderCard('全局防火墙与硬件卸载设置', form), renderCard(`防火墙区域 (${zones.length})`, zoneHost), rulesCard, snatCard);
}

// --- 2. 端口转发 ---

function openNatModal(ctx, existing, clients, reload) {
  const isEdit = Boolean(existing);
  const oldKey = existing ? (existing.name || existing.id || '') : '';
  const nameIn = mkInput({ class: 'input', placeholder: '例如 NAS-HTTPS / 远程桌面', value: oldKey });
  const protoSel = mkSelect(NAT_PROTO_OPTS, normProto(existing?.proto || 'tcp'));
  const srcIn = mkInput({ class: 'input mono', placeholder: '8443 或 8000-8010', value: existing?.src_dport || '' });
  const dstPortIn = mkInput({ class: 'input mono', placeholder: '留空同外网端口', value: existing?.dest_port || '' });
  const dstIpIn = mkInput({ class: 'input mono', placeholder: '192.168.10.50', value: existing?.dest_ip || '' });
  const enSw = mkSwitch('启用此端口转发规则', '关闭后暂不对外转发', existing ? existing.enabled !== false : true);

  const usable = (clients || []).filter((c) => c && validIpv4(c.ip)).sort((a, b) => Number(Boolean(b.online)) - Number(Boolean(a.online)));
  const pillHost = h('div', { class: 'scenario-pills' });
  const pills = [];
  const syncPills = () => { const ip = dstIpIn.value.trim(); for (const p of pills) p.btn.className = `scenario-pill ${p.ip === ip ? 'active' : ''}`.trim(); };
  for (const c of usable.slice(0, 12)) {
    const label = c.hostname && c.hostname !== '*' ? c.hostname : '内网设备';
    const b = h('button', { type: 'button', class: `scenario-pill ${c.ip === dstIpIn.value.trim() ? 'active' : ''}`.trim(), onClick: () => { dstIpIn.value = c.ip; syncPills(); } }, `${label} · ${c.ip}`);
    pills.push({ ip: c.ip, btn: b });
    pillHost.appendChild(b);
  }
  dstIpIn.addEventListener('input', syncPills);

  let extraSel = null;
  if (usable.length > 12) {
    extraSel = mkSelect([{ value: '', label: `全部 ${usable.length} 台设备…` }, ...usable.map((c) => ({ value: c.ip, label: `${c.hostname && c.hostname !== '*' ? c.hostname : '内网设备'} (${c.ip})` }))], '');
    extraSel.addEventListener('change', () => { if (extraSel.value) { dstIpIn.value = extraSel.value; syncPills(); } });
  }

  const saveBtn = mkBtn(isEdit ? '保存修改' : '创建端口转发', 'btn-primary', async () => {
    const name = cleanTsv(nameIn.value); const sp = cleanTsv(srcIn.value); const ip = cleanTsv(dstIpIn.value); const dp = cleanTsv(dstPortIn.value) || sp;
    if (!name) { ctx.store.toast('请输入规则名称', 'warn'); nameIn.focus(); return; }
    if (!validPort(sp)) { ctx.store.toast('外网端口无效', 'warn'); srcIn.focus(); return; }
    if (!validIpv4(ip)) { ctx.store.toast('请输入有效内网 IPv4', 'warn'); dstIpIn.focus(); return; }
    if (!validPort(dp)) { ctx.store.toast('内网端口无效', 'warn'); dstPortIn.focus(); return; }
    saveBtn.disabled = true;
    try {
      await ctx.api.post('/api/v2/security/nat', {
        action: isEdit ? 'edit' : 'add', id: isEdit ? (existing.id || oldKey) : name, old_name: isEdit ? oldKey : '', name,
        src: existing?.src || 'wan', dest: existing?.dest || 'lan', proto: protoSel.value, src_dport: sp, dest_ip: ip, dest_port: dp, enabled: enSw.chk.checked,
      });
      ctx.store.closeModal();
      ctx.store.toast(`端口转发「${name}」已${isEdit ? '更新' : '创建'}`, 'ok');
      await reload();
    } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = false; }
  });

  const body = h(
    'div',
    { class: 'stack' },
    h('div', { class: 'form-grid' }, mkField('规则名称', nameIn), mkField('转发协议', protoSel), mkField('外网端口', srcIn), mkField('内网端口', dstPortIn)),
    mkField('内网目标 IP', dstIpIn),
    h('div', { class: 'stack', style: { gap: '8px', ...SOFT_BOX } }, h('div', { style: { fontSize: '12.5px', fontWeight: 600 } }, `快捷点选在线设备 (${usable.length})`), usable.length ? pillHost : muted('暂无带 IPv4 的在线设备，请手动输入'), extraSel),
    enSw.row
  );
  ctx.store.openModal(isEdit ? `编辑端口转发 · ${oldKey}` : '新建端口转发', body, mkFoot(ctx, saveBtn));
}

async function renderNatTab(ctx, reload) {
  const replay = isReplay(ctx);
  const [natData, cliData] = await Promise.all([
    ctx.api.get('/api/v2/security/nat'),
    ctx.api.get('/api/v2/clients/list').catch(() => ({ clients: [] })),
  ]);
  const rows = natData.redirects || [];
  const clients = cliData.clients || [];
  const ipHost = new Map();
  for (const c of clients) if (c?.ip && c.hostname && c.hostname !== '*') ipHost.set(c.ip, c.hostname);
  const cnt = (p) => rows.filter((r) => normProto(r.proto) === p).length;
  const onlineIp = clients.filter((c) => c && validIpv4(c.ip)).length;

  const dmz = natData.dmz || {};
  const dmzEn = Boolean(dmz.enabled);
  const dmzIp = String(dmz.dest_ip || '').trim();
  const dmzZone = String(dmz.src_zone || 'wan');
  const dmzSw = mkSwitch('启用 DMZ 宿主机', '将外网未匹配端口转发的全部流量直接转发至指定内网主机', dmzEn, null, replay);
  const dmzIpIn = mkInput({ class: 'input mono', placeholder: '例如 192.168.10.50', value: dmzIp, disabled: replay });
  const cliOpts = clients.filter((c) => c && validIpv4(c.ip));
  const dmzPickSel = mkSelect([{ value: '', label: '从在线设备快捷选择…' }, ...cliOpts.map((c) => ({ value: c.ip, label: `${c.hostname && c.hostname !== '*' ? c.hostname : '内网设备'} (${c.ip})` }))], '', { disabled: replay });
  dmzPickSel.addEventListener('change', () => { if (dmzPickSel.value) dmzIpIn.value = dmzPickSel.value; });
  const dmzSaveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: replay }, '保存 DMZ 设置');
  const dmzCard = renderCard(
    mkHead(h('span', { class: 'row', style: { gap: '8px' } }, h('h3', null, 'DMZ 宿主机'), renderBadge(dmzEn ? 'warn' : 'muted', dmzEn ? `已暴露 · ${dmzIp || '--'}` : '已关闭'))),
    h('form', {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (replay) return;
        const ip = dmzIpIn.value.trim();
        if (dmzSw.chk.checked && !validIpv4(ip)) { ctx.store.toast('开启 DMZ 时须输入有效内网 IPv4', 'warn'); dmzIpIn.focus(); return; }
        dmzSaveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/security/nat', { action: 'set_dmz', enabled: dmzSw.chk.checked, dest_ip: ip, src_zone: dmzZone });
          ctx.store.toast(dmzSw.chk.checked ? `DMZ 宿主机已指向 ${ip}` : 'DMZ 宿主机已关闭', 'ok');
          await reload();
        } catch (e) { ctx.store.toast(`保存 DMZ 失败：${errMsg(e)}`, 'danger'); dmzSaveBtn.disabled = replay; }
      },
    },
    dmzSw.row,
    h('div', { class: 'form-grid' }, mkField('DMZ 内网主机 IPv4', dmzIpIn), mkField('快捷选择在线设备', dmzPickSel)),
    h('div', { class: 'spread' }, muted('开启 DMZ 会暴露主机全部端口，请确保该设备已开启本地防火墙。'), dmzSaveBtn))
  );

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('端口转发规则', String(rows.length), `已启用 ${rows.filter((r) => r.enabled !== false).length} 条`, rows.length ? 'info' : 'neutral'),
      renderStatTile('DMZ 宿主机', dmzEn ? (dmzIp || '已开启') : '已关闭', dmzEn ? `来源区域 ${dmzZone.toUpperCase()}` : '未暴露全端口主机', dmzEn ? 'warn' : 'neutral'),
      renderStatTile('协议分布', `${cnt('tcp')} / ${cnt('udp')} / ${cnt('tcp udp')}`, 'TCP / UDP / 双协议', 'neutral'),
      renderStatTile('可点选内网设备', String(onlineIp), '联动终端列表自动填 IP', onlineIp ? 'ok' : 'neutral')
    ),
    dmzCard,
    renderCard(
      mkHead(`端口转发规则 (${rows.length})`, mkBtn('刷新', 'btn-sm', reload), mkBtn('+ 新建端口转发', 'btn-sm btn-primary', () => openNatModal(ctx, null, clients, reload), { disabled: replay })),
      renderDataTable([
        { key: 'name', label: '规则名称', render: (r) => h('div', null, h('strong', null, r.name || r.id || '--'), muted(`${String(r.src || 'wan').toUpperCase()} → ${String(r.dest || 'lan').toUpperCase()}`)) },
        { key: 'proto', label: '协议', render: (r) => renderBadge('info', protoLabel(r.proto)) },
        { key: 'src_dport', label: '外网端口', mono: true, render: (r) => r.src_dport || '全部' },
        { key: 'dest_ip', label: '内网目标', render: (r) => { const host = ipHost.get(r.dest_ip); return h('div', null, h('div', { class: 'mono' }, `${r.dest_ip || '--'}:${r.dest_port || r.src_dport || '--'}`), host ? muted(host) : null); } },
        { key: 'enabled', label: '状态', render: (r) => renderBadge(r.enabled !== false ? 'ok' : 'muted', r.enabled !== false ? '启用' : '停用') },
        {
          key: 'actions', label: '操作', align: 'right',
          render: (r) => h('div', { class: 'row', style: ROW_END },
            mkBtn('编辑', 'btn-sm', () => openNatModal(ctx, r, clients, reload), { disabled: replay }),
            mkBtn('删除', 'btn-sm btn-danger', () => confirmModal(ctx, {
              title: '删除端口转发',
              message: `确定删除「${r.name || r.id}」（${r.src_dport || '--'} → ${r.dest_ip || '--'}:${r.dest_port || r.src_dport || '--'}）吗？`,
              onConfirm: async () => {
                await ctx.api.post('/api/v2/security/nat', { action: 'delete', id: r.id || r.name, name: r.name || r.id });
                ctx.store.toast(`端口转发「${r.name || r.id}」已删除`, 'ok');
                await reload();
              },
            }), { disabled: replay })
          ),
        },
      ], rows, '暂无端口转发规则')
    )
  );
}

// --- 3. IPsec / VPN ---

const kvNum = (t, k) => { const m = new RegExp(`(?:^|[\\s(,])${k}=(\\d+)`).exec(String(t || '')); return m ? Number(m[1]) : 0; };

function parseSecStats(raw) {
  const o = { hasData: Boolean(raw && String(raw).trim()), katStatus: null, aesGcm: false, sm4: false, pd0Free: null, pd0Total: null, pd0Irqs: 0, pd0Full: 0, pd1Irqs: 0, pd1Full: 0, pd1Enq: 0, pd1Cmp: 0, pd1Bytes: 0, pd1Err: 0, cdevOps: 0, cdevBytes: 0, cdevErr: 0, errIrqs: 0, trngBytes: 0, bpool: '', secQ: '', algs: [], algEnq: 0, algCmp: 0, algBytes: 0, algErr: 0, algFbk: 0 };
  if (!o.hasData) return o;
  let inAlg = false;
  for (const rl of String(raw).split(/\r?\n/)) {
    const l = rl.trim();
    if (!l) continue;
    if (/^Algorithm\s+Enqueued\s+Completed/i.test(l)) { inAlg = true; continue; }
    if (inAlg) {
      const m = /^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$/.exec(l);
      if (m) {
        const e = { name: m[1], enqueued: +m[2], completed: +m[3], bytes: +m[4], errors: +m[5], fallbacks: +m[6] };
        o.algs.push(e); o.algEnq += e.enqueued; o.algCmp += e.completed; o.algBytes += e.bytes; o.algErr += e.errors; o.algFbk += e.fallbacks;
      }
      continue;
    }
    const sep = l.indexOf(':');
    if (sep < 0) continue;
    const k = l.slice(0, sep).trim(); const v = l.slice(sep + 1).trim();
    if (k === 'kat_selftest') o.katStatus = (v.split(/\s+/)[0] || '').toUpperCase();
    else if (k === 'aes_gcm_hw') o.aesGcm = v.toUpperCase().startsWith('ENABLED');
    else if (k === 'sm4_hw_opcodes') o.sm4 = v.includes('cbc=0x');
    else if (k === 'ring_phys') { const m = /sec_q=([^\s,)]+)/.exec(v); if (m) o.secQ = m[1]; }
    else if (k === 'pd0_slots_free') { const m = /(\d+)\s*\/\s*(\d+)/.exec(v); if (m) { o.pd0Free = +m[1]; o.pd0Total = +m[2]; } }
    else if (k === 'pd0_bpool') { const m = /state=([a-zA-Z0-9_-]+)/.exec(v); if (m) o.bpool = m[1]; }
    else if (k === 'pd0_hw_fifo') { o.pd0Irqs = kvNum(v, 'irqs'); o.pd0Full = kvNum(v, 'full'); }
    else if (k === 'pd1_hw_fifo') { o.pd1Enq = kvNum(v, 'enq'); o.pd1Cmp = kvNum(v, 'cmp'); o.pd1Bytes = kvNum(v, 'bytes'); o.pd1Err = kvNum(v, 'err'); }
    else if (k === 'pd1_completion') { o.pd1Irqs = kvNum(v, 'sec_irqs'); o.pd1Full = kvNum(v, 'full'); }
    else if (k === 'cdev_crypto') { o.cdevOps = kvNum(v, 'ops'); o.cdevBytes = kvNum(v, 'bytes'); o.cdevErr = kvNum(v, 'err'); }
    else if (k === 'err_irqs') o.errIrqs = Number(v.split(/\s+/)[0] || 0) || 0;
    else if (k === 'trng_bytes_out') o.trngBytes = Number(v.split(/\s+/)[0] || 0) || 0;
  }
  o.totalIrqs = o.pd0Irqs + o.pd1Irqs;
  o.totalPkts = (o.algCmp + o.pd1Cmp + o.cdevOps) || (o.algEnq + o.pd1Enq);
  o.totalBytes = o.algBytes + o.pd1Bytes + o.cdevBytes;
  o.totalErr = o.errIrqs + o.pd1Err + o.cdevErr + o.algErr;
  return o;
}

function openIpsecGwModal(ctx, gw, reload) {
  const remoteV4 = mkInput({ class: 'input mono', placeholder: '远端服务器 IPv4 或域名', value: gw.remote_v4 || gw.server_v4 || gw.remote_host || '' });
  const remoteV6 = mkInput({ class: 'input mono', placeholder: '远端服务器 IPv6（选填）', value: gw.remote_v6 || gw.server_v6 || '' });
  const localId = mkInput({ class: 'input mono', placeholder: '例如 router.local', value: gw.local_id || '' });
  const remoteId = mkInput({ class: 'input mono', placeholder: '例如 gateway.remote', value: gw.remote_id || '' });
  const localV4 = mkInput({ class: 'input mono', placeholder: '例如 10.255.0.2/30（选填）', value: gw.local_v4 || gw.tunnel_v4 || '' });
  const localV6 = mkInput({ class: 'input mono', placeholder: '隧道内网 IPv6 CIDR（选填）', value: gw.local_v6 || gw.tunnel_v6 || '' });
  const authSel = mkSelect([{ value: 'psk', label: '预共享密钥 (PSK)' }, { value: 'pubkey', label: '证书 / 公钥认证' }], gw.auth_mode || 'psk');
  const pskBox = mkSecret({ label: '预共享密钥 (PSK)', placeholder: gw.has_psk ? '已保存（留空不变，输入新值覆盖）' : '输入节点预共享密钥', hasSaved: Boolean(gw.has_psk), savedText: '已配置', clearText: '清空已保存 PSK' });

  const saveBtn = mkBtn('保存节点配置', 'btn-primary', async () => {
    saveBtn.disabled = true;
    try {
      const payload = {
        action: 'save',
        remote_v4: remoteV4.value.trim(),
        remote_v6: remoteV6.value.trim(),
        local_id: localId.value.trim(),
        remote_id: remoteId.value.trim(),
        local_v4: localV4.value.trim(),
        local_v6: localV6.value.trim(),
        auth_mode: authSel.value,
      };
      if (pskBox.clearChk.checked) payload.clear_psk = true;
      else if (pskBox.input.value.trim()) payload.psk = pskBox.input.value.trim();
      await ctx.api.post('/api/v2/security/ipsec-gw', payload);
      ctx.store.closeModal();
      ctx.store.toast('IPsec 分流网关节点配置已保存', 'ok');
      await reload();
    } catch (e) {
      ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger');
      saveBtn.disabled = false;
    }
  });

  const body = h(
    'div',
    { class: 'stack' },
    gw.custom_swanctl ? renderAlert('info', '检测到现有自定义 swanctl 配置', '仅保存通用 UCI 节点参数，绝不覆盖您的手调配置文件。') : null,
    h('div', { class: 'form-grid' }, mkField('远端服务器 IPv4 / 域名', remoteV4), mkField('远端服务器 IPv6', remoteV6), mkField('本地身份 ID', localId), mkField('远端身份 ID', remoteId), mkField('隧道内网 IPv4', localV4), mkField('隧道内网 IPv6', localV6)),
    mkField('认证方式', authSel),
    pskBox.wrap
  );
  ctx.store.openModal('IPsec 分流网关节点配置', body, mkFoot(ctx, saveBtn));
}

function renderIpsecGwCard(ctx, gw, reload) {
  const replay = isReplay(ctx);
  const inst = Boolean(gw.installed);
  const en = Boolean(gw.enabled);
  const up = inst && Boolean(gw.tunnel_up);
  const hwOn = Boolean(gw.hw_enabled);
  const hwPkts = Number(gw.hw_packets || 0);
  const hwBytes = Number(gw.hw_bytes || 0);
  const hwErr = Number(gw.hw_errors || 0);
  const hwFbk = Number(gw.hw_fallbacks || 0);
  const rtPkts = Number(gw.routed_packets || 0);
  const rtBytes = Number(gw.routed_bytes || 0);
  const ruleFlags = [Boolean(gw.geoip_v4_ok), Boolean(gw.geoip_v6_ok), Boolean(gw.cn_domains_ok)];
  const readyRules = ruleFlags.filter(Boolean).length;
  const ruleSize = Number(gw.geoip_v4_bytes || gw.geoip_v4_size || 0) + Number(gw.geoip_v6_bytes || gw.geoip_v6_size || 0) + Number(gw.cn_domains_bytes || gw.cn_domains_size || 0);

  const badgeTone = !inst ? 'warn' : up ? 'ok' : en ? 'warn' : 'muted';
  const badgeText = !inst ? '未安装组件' : up ? (hwOn ? '隧道在线 · 硬解中' : '隧道在线') : en ? '已启用 · 待建连' : '已关闭';

  const runGwAction = async (action, label, trigger) => {
    if (replay || !inst) return;
    if (trigger) trigger.disabled = true;
    try {
      await ctx.api.post('/api/v2/security/ipsec-gw', { action });
      ctx.store.toast(`IPsec 分流网关已${label}`, 'ok');
      await reload();
    } catch (e) {
      ctx.store.toast(`${label}失败：${errMsg(e)}`, 'danger');
      if (trigger) trigger.disabled = false;
    }
  };

  const toggleChk = h('input', {
    type: 'checkbox',
    class: 'apple-switch',
    checked: en,
    disabled: replay || !inst,
    'aria-label': '硬件加速 IPsec 分流网关开关',
    onChange: async () => {
      if (toggleChk.checked) {
        await runGwAction('up', '开启', toggleChk);
        return;
      }
      toggleChk.checked = true;
      confirmModal(ctx, {
        title: '关闭 IPsec 分流网关',
        message: '关闭后将立即断开当前硬件加速 IPsec 隧道并恢复直连转发，确认关闭吗？',
        confirmLabel: '确认关闭',
        onConfirm: async () => {
          await ctx.api.post('/api/v2/security/ipsec-gw', { action: 'down' });
          ctx.store.toast('IPsec 分流网关已关闭', 'ok');
          await reload();
        },
      });
    },
  });
  toggleChk.checked = en;

  const reconnBtn = mkBtn('重连隧道', 'btn-sm', () => runGwAction('restart', '重连', reconnBtn), { disabled: replay || !inst });
  const rulesBtn = mkBtn('更新分流规则', 'btn-sm', () => runGwAction('update_rules', '更新分流规则', rulesBtn), { disabled: replay || !inst });
  const cfgBtn = mkBtn('节点配置', 'btn-sm', () => openIpsecGwModal(ctx, gw, reload), { disabled: replay });

  const xfrmSub = [gw.xfrm0_v4, gw.xfrm0_v6].filter(Boolean).join(' · ') || gw.sa_summary || 'xfrm0 虚拟接口';
  const rulesSub = `v4 ${ruleFlags[0] ? '✓' : '×'} · v6 ${ruleFlags[1] ? '✓' : '×'} · 域名 ${ruleFlags[2] ? '✓' : '×'}${ruleSize > 0 ? ` (${fmtBytes(ruleSize)})` : ''}`;

  return renderCard(
    mkHead(
      h('span', { class: 'row', style: { gap: '8px' } }, h('h3', null, '硬件加速 IPsec 分流网关'), renderBadge(badgeTone, badgeText)),
      h('label', { class: 'row', style: { gap: '8px', cursor: replay || !inst ? 'not-allowed' : 'pointer' } }, muted('总开关'), toggleChk),
      reconnBtn,
      rulesBtn,
      cfgBtn
    ),
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      !inst ? renderAlert('warn', '未检测到 IPsec 分流网关组件', '请先安装 strongSwan 与无头 ipsec-gw 组件后再开启。') : null,
      replay ? renderAlert('info', '只读回放态', '已锁定隧道开关与配置修改。') : null,
      h(
        'div',
        { class: 'stat-grid' },
        renderStatTile('隧道状态', !inst ? '未安装' : up ? '已建立' : en ? '待建连' : '已关闭', xfrmSub, badgeTone),
        renderStatTile('ZX279133 AES-GCM', hwOn ? fmtBytes(hwBytes) : '未激活', hwOn ? `${fmtNum(hwPkts)} 包 · ${fmtNum(hwFbk)} 回退 · ${fmtNum(hwErr)} 错` : '等待 SEC 硬解统计', hwOn ? (hwErr > 0 || hwFbk > 0 ? 'warn' : 'ok') : 'neutral'),
        renderStatTile('分流命中流量', inst ? fmtBytes(rtBytes) : '--', inst ? `${fmtNum(rtPkts)} 包经 xfrm0 转发` : 'nftables 分流统计', rtPkts > 0 ? 'info' : 'neutral'),
        renderStatTile('GeoIP & 域名规则库', `${readyRules} / 3 就绪`, rulesSub, readyRules === 3 ? 'ok' : readyRules > 0 ? 'warn' : 'neutral')
      ),
      h(
        'div',
        { class: 'spread', style: SOFT_BOX },
        h(
          'div',
          { style: { minWidth: 0, wordBreak: 'break-all' } },
          gw.sa_summary ? h('div', { class: 'mono', style: { fontSize: '12.5px', fontWeight: 600 } }, gw.sa_summary) : null,
          muted(gw.custom_swanctl ? '已检测到手调 swanctl 配置（升级原样保留，可直接通过上方开关控制）' : '新用户可点击右上角「节点配置」填写远端服务器与认证参数')
        ),
        gw.custom_swanctl ? renderBadge('info', '保留手调配置') : null
      )
    )
  );
}

function fmtWgHandshake(ts) {
  const n = Number(ts || 0);
  if (!n) return '未握手';
  const ago = Math.max(0, Math.floor(Date.now() / 1000) - n);
  return ago < 180 ? `${ago} 秒前` : fmtDuration(ago) + '前';
}

function openWgIfaceModal(ctx, existing, reload) {
  const isEdit = Boolean(existing);
  const nameIn = mkInput({ class: 'input mono', placeholder: '例如 wg0', value: existing?.name || 'wg0', disabled: isEdit });
  const portIn = mkInput({ class: 'input mono', type: 'number', min: 1, max: 65535, value: String(existing?.listen_port || '51820') });
  const addrStr = Array.isArray(existing?.addresses) ? existing.addresses.join(', ') : String(existing?.addresses || existing?.ipaddr || '');
  const addrIn = mkInput({ class: 'input mono', placeholder: '例如 10.8.0.1/24', value: addrStr });
  const mtuIn = mkInput({ class: 'input mono', type: 'number', min: 576, max: 9000, placeholder: '1420', value: existing?.mtu ? String(existing.mtu) : '' });
  const enSw = mkSwitch('启用 WireGuard 接口', '开启后随网络服务自动拉起隧道', existing ? !existing.disabled : true);
  const privBox = mkSecret({
    label: '接口私钥 (Private Key)',
    placeholder: existing?.has_private_key ? '已保存私钥（留空保持不变，不回显明文）' : '输入或点击下方生成新密钥对',
    hasSaved: Boolean(existing?.has_private_key),
    savedText: '已配置私钥',
    clearText: '',
  });
  let genPub = String(existing?.public_key || '');
  const pubHost = h('div', { class: 'spread', style: { ...SOFT_BOX, display: genPub ? 'flex' : 'none' } });
  const paintPub = () => {
    clearEl(pubHost);
    pubHost.style.display = genPub ? 'flex' : 'none';
    if (!genPub) return;
    pubHost.appendChild(h('div', { style: { minWidth: 0, wordBreak: 'break-all' } }, muted('接口公钥 (Public Key)'), h('div', { class: 'mono', style: { fontSize: '12px' } }, genPub)));
    pubHost.appendChild(mkBtn('复制公钥', 'btn-sm', () => copyText(ctx, genPub, '已复制 WireGuard 公钥')));
  };
  paintPub();

  const genBtn = mkBtn('一键生成密钥对', 'btn-sm', async () => {
    genBtn.disabled = true;
    try {
      const r = await ctx.api.post('/api/v2/security/wireguard', { action: 'genkey' });
      if (r?.private_key) privBox.input.value = r.private_key;
      if (r?.public_key) { genPub = r.public_key; paintPub(); }
      ctx.store.toast('已生成新的 WireGuard 密钥对（保存后生效）', 'ok');
    } catch (e) { ctx.store.toast(`生成密钥失败：${errMsg(e)}`, 'danger'); } finally { genBtn.disabled = false; }
  });

  const saveBtn = mkBtn(isEdit ? '保存接口' : '创建接口', 'btn-primary', async () => {
    const name = nameIn.value.trim();
    const lp = Number(portIn.value);
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,14}$/.test(name)) { ctx.store.toast('接口名须为字母开头的 1–15 位字母数字', 'warn'); nameIn.focus(); return; }
    if (!Number.isInteger(lp) || lp < 1 || lp > 65535) { ctx.store.toast('监听端口须为 1–65535', 'warn'); portIn.focus(); return; }
    if (!isEdit && !privBox.input.value.trim()) { ctx.store.toast('新建接口请填写或一键生成私钥', 'warn'); return; }
    saveBtn.disabled = true;
    try {
      const payload = { action: 'save_interface', name, listen_port: lp, addresses: addrIn.value.trim(), mtu: mtuIn.value.trim() ? Number(mtuIn.value) : 0, disabled: !enSw.chk.checked };
      if (privBox.input.value.trim()) payload.private_key = privBox.input.value.trim();
      await ctx.api.post('/api/v2/security/wireguard', payload);
      ctx.store.closeModal();
      ctx.store.toast(`WireGuard 接口 ${name} 已${isEdit ? '更新' : '创建'}`, 'ok');
      await reload();
    } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = false; }
  });

  ctx.store.openModal(
    isEdit ? `编辑 WireGuard 接口 · ${existing.name}` : '新建 WireGuard 接口',
    h('div', { class: 'stack' },
      h('div', { class: 'form-grid' }, mkField('接口名称', nameIn), mkField('监听端口', portIn), mkField('接口 IP / CIDR', addrIn), mkField('MTU（选填）', mtuIn)),
      privBox.wrap,
      h('div', { class: 'row' }, genBtn, muted('私钥仅单向写入，服务端绝不回显')),
      pubHost,
      enSw.row
    ),
    mkFoot(ctx, saveBtn)
  );
}

function openWgPeerModal(ctx, existing, ifaces, reload) {
  const isEdit = Boolean(existing);
  const ifNames = Array.from(new Set([...(ifaces || []).map((i) => i.name).filter(Boolean), existing?.interface || 'wg0']));
  const ifSel = mkSelect(ifNames.map((n) => ({ value: n, label: n })), existing?.interface || ifNames[0] || 'wg0', { disabled: isEdit });
  const descIn = mkInput({ class: 'input', placeholder: '例如 手机客户端 / 分支路由', value: existing?.description || '' });
  const pubIn = mkInput({ class: 'input mono', placeholder: '44 位 Base64 对端公钥', value: existing?.public_key || '' });
  const aipsStr = Array.isArray(existing?.allowed_ips) ? existing.allowed_ips.join(', ') : String(existing?.allowed_ips || '');
  const aipsIn = mkInput({ class: 'input mono', placeholder: '例如 10.8.0.2/32 或 0.0.0.0/0', value: aipsStr });
  const epHostIn = mkInput({ class: 'input mono', placeholder: '远端域名或 IP（选填）', value: existing?.endpoint_host || '' });
  const epPortIn = mkInput({ class: 'input mono', type: 'number', min: 1, max: 65535, placeholder: '51820', value: existing?.endpoint_port ? String(existing.endpoint_port) : '' });
  const kaIn = mkInput({ class: 'input mono', type: 'number', min: 0, max: 65535, placeholder: '25', value: existing?.persistent_keepalive != null ? String(existing.persistent_keepalive) : '25' });
  const routeSw = mkSwitch('自动添加允许网段路由', '启用 route_allowed_ips 自动下发内核路由', existing ? Boolean(existing.route_allowed_ips) : true);
  const pskBox = mkSecret({ label: '预共享密钥 (PSK，选填)', placeholder: existing?.has_preshared_key ? '已配置 PSK（留空不变）' : '留空表示不使用预共享密钥', hasSaved: Boolean(existing?.has_preshared_key), savedText: '已配置', clearText: '清空已保存 PSK' });

  const saveBtn = mkBtn(isEdit ? '保存 Peer' : '添加 Peer', 'btn-primary', async () => {
    const pk = pubIn.value.trim();
    if (!pk) { ctx.store.toast('请输入对端公钥 (Public Key)', 'warn'); pubIn.focus(); return; }
    saveBtn.disabled = true;
    try {
      const payload = {
        action: 'save_peer', id: existing?.id || '', interface: ifSel.value, description: descIn.value.trim(),
        public_key: pk, allowed_ips: aipsIn.value.trim(), endpoint_host: epHostIn.value.trim(),
        endpoint_port: epPortIn.value.trim() ? Number(epPortIn.value) : 0,
        persistent_keepalive: kaIn.value.trim() ? Number(kaIn.value) : 0,
        route_allowed_ips: routeSw.chk.checked,
      };
      if (pskBox.clearChk.checked) payload.clear_preshared_key = true;
      else if (pskBox.input.value.trim()) payload.preshared_key = pskBox.input.value.trim();
      await ctx.api.post('/api/v2/security/wireguard', payload);
      ctx.store.closeModal();
      ctx.store.toast(`WireGuard Peer 已${isEdit ? '更新' : '添加'}`, 'ok');
      await reload();
    } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = false; }
  });

  ctx.store.openModal(
    isEdit ? `编辑 WireGuard Peer · ${existing.description || existing.interface}` : '添加 WireGuard Peer',
    h('div', { class: 'stack' },
      h('div', { class: 'form-grid' }, mkField('所属接口', ifSel), mkField('节点备注', descIn)),
      mkField('对端公钥 (Public Key)', pubIn),
      h('div', { class: 'form-grid' }, mkField('允许网段 (Allowed IPs)', aipsIn), mkField('对端地址', epHostIn), mkField('对端端口', epPortIn), mkField('保活间隔 (秒)', kaIn)),
      pskBox.wrap,
      routeSw.row
    ),
    mkFoot(ctx, saveBtn)
  );
}

function renderWireguardCard(ctx, wg, reload) {
  const replay = isReplay(ctx);
  const ifaces = wg.interfaces || [];
  const peers = wg.peers || [];
  const shortKey = (k) => { const s = String(k || ''); return !s ? '--' : s.length <= 16 ? s : `${s.slice(0, 10)}…${s.slice(-6)}`; };

  const ifTable = renderDataTable([
    { key: 'name', label: '接口', render: (r) => h('strong', { class: 'mono' }, r.name || 'wg0') },
    { key: 'listen_port', label: '监听端口', mono: true, render: (r) => String(r.listen_port || '51820') },
    { key: 'addresses', label: '接口地址', mono: true, render: (r) => Array.isArray(r.addresses) ? (r.addresses.join(', ') || '--') : (r.addresses || r.ipaddr || '--') },
    {
      key: 'public_key', label: '本机公钥 / 密钥态',
      render: (r) => h('div', { class: 'row', style: { gap: '6px' } },
        r.public_key ? mkBtn(shortKey(r.public_key), 'btn-sm btn-ghost mono', () => copyText(ctx, r.public_key, '已复制本机公钥'), { title: '点击复制公钥' }) : muted('--'),
        renderBadge(r.has_private_key ? 'ok' : 'warn', r.has_private_key ? '私钥已保护' : '缺私钥')
      ),
    },
    { key: 'disabled', label: '状态', render: (r) => renderBadge(!r.disabled ? 'ok' : 'muted', !r.disabled ? '启用' : '停用') },
    {
      key: 'actions', label: '操作', align: 'right',
      render: (r) => h('div', { class: 'row', style: ROW_END },
        mkBtn('编辑', 'btn-sm', () => openWgIfaceModal(ctx, r, reload), { disabled: replay }),
        mkBtn('删除', 'btn-sm btn-danger', () => confirmModal(ctx, {
          title: '删除 WireGuard 接口',
          message: `确定删除接口「${r.name}」及其关联配置吗？`,
          onConfirm: async () => { await ctx.api.post('/api/v2/security/wireguard', { action: 'delete_interface', name: r.name }); ctx.store.toast(`接口 ${r.name} 已删除`, 'ok'); await reload(); },
        }), { disabled: replay })
      ),
    },
  ], ifaces, '暂无 WireGuard 接口，可点击右上角「+ 新建接口」创建');

  const peerTable = renderDataTable([
    { key: 'interface', label: '接口 / 备注', render: (r) => h('div', null, h('strong', null, r.description || '未命名节点'), muted(r.interface || 'wg0', true)) },
    { key: 'public_key', label: '对端公钥', mono: true, render: (r) => shortKey(r.public_key) },
    { key: 'allowed_ips', label: '允许网段', mono: true, render: (r) => Array.isArray(r.allowed_ips) ? (r.allowed_ips.join(', ') || '--') : (r.allowed_ips || '--') },
    { key: 'endpoint_host', label: '对端端点', mono: true, render: (r) => r.endpoint_host ? `${r.endpoint_host}${r.endpoint_port ? `:${r.endpoint_port}` : ''}` : '--' },
    {
      key: 'latest_handshake', label: '握手 / 流量',
      render: (r) => h('div', null, h('div', null, fmtWgHandshake(r.latest_handshake)), (r.rx_bytes != null || r.tx_bytes != null) ? muted(`↓${fmtBytes(r.rx_bytes || 0)} ↑${fmtBytes(r.tx_bytes || 0)}`, true) : null),
    },
    {
      key: 'actions', label: '操作', align: 'right',
      render: (r) => h('div', { class: 'row', style: ROW_END },
        mkBtn('编辑', 'btn-sm', () => openWgPeerModal(ctx, r, ifaces, reload), { disabled: replay }),
        mkBtn('删除', 'btn-sm btn-danger', () => confirmModal(ctx, {
          title: '删除 WireGuard Peer',
          message: `确定删除对端「${r.description || shortKey(r.public_key)}」吗？`,
          onConfirm: async () => { await ctx.api.post('/api/v2/security/wireguard', { action: 'delete_peer', id: r.id || '', interface: r.interface || '', public_key: r.public_key || '' }); ctx.store.toast('Peer 已删除', 'ok'); await reload(); },
        }), { disabled: replay })
      ),
    },
  ], peers, '暂无 WireGuard 对端节点');

  return renderCard(
    mkHead(`WireGuard 隧道与对端 (${ifaces.length} 接口 · ${peers.length} 对端)`,
      mkBtn('+ 新建接口', 'btn-sm btn-primary', () => openWgIfaceModal(ctx, null, reload), { disabled: replay }),
      mkBtn('+ 添加 Peer', 'btn-sm', () => openWgPeerModal(ctx, null, ifaces, reload), { disabled: replay }),
      mkBtn('刷新', 'btn-sm', reload)
    ),
    h('div', { class: 'stack' },
      h('div', { class: 'stack', style: { gap: '8px' } }, h('div', { style: { fontSize: '13px', fontWeight: 600 } }, '本地接口'), ifTable),
      h('div', { class: 'stack', style: { gap: '8px' } }, h('div', { style: { fontSize: '13px', fontWeight: 600 } }, '对端节点 (Peers)'), peerTable)
    )
  );
}

async function renderVpnTab(ctx, reload) {
  const [vpn, wg, gw] = await Promise.all([
    ctx.api.get('/api/v2/security/vpn'),
    ctx.api.get('/api/v2/security/wireguard').catch(() => ({ interfaces: [], peers: [] })),
    ctx.api.get('/api/v2/security/ipsec-gw').catch(() => null),
  ]);
  const p = parseSecStats(vpn.sec_stats_raw);
  const kat = p.katStatus === 'PASSED' ? 'PASSED' : p.katStatus === 'FAILED' ? 'FAILED' : vpn.sec_debugfs_present ? '已就绪' : '未加载';

  const gwCard = gw ? renderIpsecGwCard(ctx, gw, reload) : null;
  const wgCard = renderWireguardCard(ctx, wg, reload);

  const kpiGrid = h('div', { class: 'stat-grid' },
    renderStatTile('算法自检 (KAT)', kat, p.aesGcm ? `AES-GCM 硬解${p.sm4 ? ' · SM4/SM3' : ''}` : 'ZX279133 SEC 引擎', p.katStatus === 'PASSED' ? 'ok' : p.katStatus === 'FAILED' ? 'danger' : 'neutral'),
    renderStatTile('硬件中断次数', p.hasData ? fmtNum(p.totalIrqs) : '--', p.hasData ? `PD0 ${fmtNum(p.pd0Irqs)} · PD1 ${fmtNum(p.pd1Irqs)}${p.secQ ? ` (${p.secQ})` : ''}` : '待采集', p.hasData ? 'info' : 'neutral'),
    renderStatTile('硬件加密包数', p.hasData ? fmtNum(p.totalPkts) : '--', p.hasData ? `吞吐 ${fmtBytes(p.totalBytes)}${p.algFbk ? ` · 回退 ${fmtNum(p.algFbk)}` : ''}` : '硬件加解密计数', p.totalPkts > 0 ? 'ok' : 'neutral'),
    renderStatTile('硬件错误次数', p.hasData ? fmtNum(p.totalErr) : '--', p.hasData ? `中断错 ${fmtNum(p.errIrqs)} · 满队 ${fmtNum(p.pd0Full + p.pd1Full)}` : '异常监控', !p.hasData ? 'neutral' : p.totalErr === 0 ? 'ok' : 'danger'),
    renderStatTile('TRNG 随机数产出', p.hasData ? fmtBytes(p.trngBytes) : '--', p.hasData ? `${fmtNum(p.trngBytes)} B 硬件熵源` : '片上随机数发生器', p.trngBytes > 0 ? 'ok' : 'neutral'),
    renderStatTile('IPsec SEC 引擎', vpn.sec_debugfs_present ? '在线运行' : '未加载', vpn.sec_debugfs_present ? 'AES-GCM 硬解 · XFRM 隧道' : '未检测到 SEC 统计节点', vpn.sec_debugfs_present ? 'ok' : 'neutral')
  );

  const ipsecTunnels = (vpn.tunnels || []).map((t) => ({
    name: t.name || '--', endpoint: t.gateway || '--', cipher: t.cipher || 'aes128gcm16',
    path: vpn.sec_debugfs_present ? 'SEC 硬解 + XFRM 隧道' : '内核 XFRM 隧道', enabled: t.enabled !== false,
  }));

  const tunnelsCard = renderCard(
    mkHead(`IPsec 隧道状态一览 (${ipsecTunnels.length})`, renderBadge(vpn.sec_debugfs_present ? 'ok' : 'muted', vpn.sec_debugfs_present ? 'SEC 卸载就绪' : '软件模式'), mkBtn('刷新', 'btn-sm', reload)),
    renderDataTable([
      { key: 'name', label: '隧道名称', render: (r) => h('strong', null, r.name) },
      { key: 'endpoint', label: '对端网关', mono: true },
      { key: 'cipher', label: '加密套件', mono: true },
      { key: 'path', label: '数据路径' },
      { key: 'enabled', label: '状态', align: 'right', render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '已启用' : '已停用') },
    ], ipsecTunnels, '暂未配置传统 IPsec 站点隧道')
  );

  const algCard = p.algs.length ? renderCard(`硬件算法计数 (${p.algs.length})`, renderDataTable([
    { key: 'name', label: '算法', mono: true, render: (r) => h('strong', { class: 'mono' }, r.name) },
    { key: 'enqueued', label: '入队', mono: true, render: (r) => fmtNum(r.enqueued) },
    { key: 'completed', label: '完成', mono: true, render: (r) => fmtNum(r.completed) },
    { key: 'bytes', label: '流量', mono: true, render: (r) => fmtBytes(r.bytes) },
    { key: 'errors', label: '错误', mono: true, render: (r) => renderBadge(r.errors === 0 ? 'ok' : 'danger', fmtNum(r.errors)) },
    { key: 'fallbacks', label: '软回退', mono: true, render: (r) => fmtNum(r.fallbacks) },
  ], p.algs)) : null;

  const rawHint = p.pd0Total != null ? `PD0 空闲 ${p.pd0Free}/${p.pd0Total}${p.bpool ? ` · 缓冲池 ${p.bpool}` : ''}` : '点击展开原始详情';
  const rawCard = renderCard(
    'SEC 硬件加密引擎原始详情',
    vpn.sec_stats_raw
      ? h('details', { style: SOFT_BOX },
        h('summary', { class: 'spread', style: { cursor: 'pointer', listStyle: 'none', fontWeight: 600 } },
          h('span', null, '展开 / 收起原始硬件统计 ', h('small', { style: { fontWeight: 400, ...MUTED } }, rawHint)),
          mkBtn('复制原始详情', 'btn-sm', (ev) => { ev.preventDefault(); ev.stopPropagation(); copyText(ctx, vpn.sec_stats_raw, '已复制 SEC 原始详情'); })
        ),
        h('pre', { class: 'code-block', style: { marginTop: '12px' } }, vpn.sec_stats_raw)
      )
      : h('div', { class: 'empty-box' }, '未检测到 SEC 硬件加密统计输出')
  );

  return h('div', { class: 'stack' }, gwCard, wgCard, kpiGrid, tunnelsCard, algCard, rawCard);
}

// --- 4. DDNSTO 远程控制 ---

async function openDdnstoLogsModal(ctx) {
  const pre = h('pre', { class: 'code-block', style: { minHeight: '160px', maxHeight: '55vh' } }, '正在读取运行日志…');
  let raw = '';
  const load = async () => {
    pre.textContent = '正在读取运行日志…';
    try {
      const r = await ctx.api.get('/api/v2/security/ddnsto/logs');
      raw = Array.isArray(r?.lines) ? r.lines.join('\n') : Array.isArray(r?.logs) ? r.logs.join('\n') : String(r?.log || r?.logs || r?.output || '');
      pre.textContent = raw.trim() || '暂无 DDNSTO 运行日志。';
    } catch (e) { raw = ''; pre.textContent = `日志读取失败：${errMsg(e)}`; }
  };
  ctx.store.openModal('DDNSTO 运行日志', pre, h('div', { class: 'row' }, mkBtn('刷新', '', load), mkBtn('复制', '', () => copyText(ctx, raw || pre.textContent, '已复制运行日志')), mkBtn('关闭', 'btn-primary', () => ctx.store.closeModal())));
  await load();
}

async function renderDdnstoTab(ctx, reload) {
  const replay = isReplay(ctx);
  const d = await ctx.api.get('/api/v2/security/ddnsto');
  const installed = Boolean(d.installed);
  const running = installed && Boolean(d.running);
  const pid = Number(d.pid || 0);
  const ver = String(d.version || '').trim();
  const devId = String(d.device_id || d.router_id || '').trim();
  const addr = String(d.address || '').trim();
  const href = safeRemoteHref(addr);
  const hasTok = Boolean(d.has_token);
  const idxVal = d.index != null && d.index !== '' ? String(d.index) : '0';
  const featOn = Boolean(d.feat_enabled);
  const featPort = d.feat_port != null && d.feat_port !== '' ? String(d.feat_port) : '3033';
  const hasFeatPw = Boolean(d.has_feat_password);

  const runTxt = !installed ? '未安装组件' : running ? '运行中' : '已停用';
  const runSub = !installed ? '未检测到 /usr/sbin/ddnstod' : running ? [pid ? `PID ${pid}` : '进程在线', ver ? `v${ver}` : ''].filter(Boolean).join(' · ') : [ver ? `v${ver}` : '组件已就绪', '服务未运行'].join(' · ');
  const runTone = !installed ? 'warn' : running ? 'ok' : 'neutral';

  const kpiGrid = h('div', { class: 'stat-grid' },
    renderStatTile('服务运行态', runTxt, runSub, runTone),
    renderStatTile('设备 ID', devId || '--', `编号 #${idxVal}${d.identity_mode ? ` · ${d.identity_mode}` : ''}`, devId ? 'info' : 'neutral'),
    renderStatTile('远程访问地址', addr || '控制台分配', hasTok ? 'Token 已配置' : '待配置 Token', hasTok && running ? 'ok' : 'neutral'),
    renderStatTile('远程控制 / 共享', featOn ? `端口 ${featPort}` : '未开启', featOn ? (d.feat_disk_path_selected || 'WebDAV / 远程桌面就绪') : 'WebDAV 与远程桌面', featOn ? 'info' : 'neutral')
  );

  const svcAct = async (action, label, b) => {
    if (replay || !installed) return;
    b.disabled = true;
    try { await ctx.api.post('/api/v2/security/ddnsto', { action }); ctx.store.toast(`DDNSTO 已${label}`, 'ok'); await reload(); }
    catch (e) { ctx.store.toast(`${label}失败：${errMsg(e)}`, 'danger'); b.disabled = false; }
  };
  const startB = mkBtn('启动', 'btn-sm btn-primary', () => svcAct('start', '启动', startB), { disabled: replay || !installed || running });
  const restartB = mkBtn('重启', 'btn-sm', () => svcAct('restart', '重启', restartB), { disabled: replay || !installed });
  const stopB = mkBtn('停止', 'btn-sm btn-danger', () => svcAct('stop', '停止', stopB), { disabled: replay || !installed || !running });

  const stripStyle = { ...SOFT_BOX, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap' };
  const statusCard = renderCard(
    mkHead(h('span', { class: 'row', style: { gap: '8px' } }, h('h3', null, 'DDNSTO 远程控制与内网穿透'), renderBadge(runTone, running && pid ? `运行中 · PID ${pid}` : runTxt)), startB, restartB, stopB, mkBtn('查看运行日志', 'btn-sm', () => openDdnstoLogsModal(ctx)), mkBtn('刷新', 'btn-sm', reload)),
    h('div', { class: 'stack', style: { gap: '12px' } },
      !installed ? renderAlert('warn', '未安装 DDNSTO 组件', '未检测到 /usr/sbin/ddnstod，请刷入含无头 ddnsto 组件的固件。') : null,
      replay ? renderAlert('info', '只读回放态', '已锁定服务启停与配置保存操作。') : null,
      h('div', { class: 'grid-2' },
        h('div', { style: stripStyle },
          h('div', { style: { minWidth: 0 } }, muted('DDNSTO 设备 ID'), h('div', { class: 'mono', style: { fontWeight: 650, wordBreak: 'break-all' } }, devId || '待启动生成')),
          mkBtn('复制设备 ID', 'btn-sm', () => copyText(ctx, devId, '已复制设备 ID'), { disabled: !devId })
        ),
        h('div', { style: stripStyle },
          h('div', { style: { minWidth: 0 } }, muted('当前远程访问地址'),
            href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer', class: 'mono', style: { fontWeight: 600, wordBreak: 'break-all' } }, addr)
              : h('div', { class: 'mono', style: { color: addr ? 'var(--ink)' : 'var(--muted)', wordBreak: 'break-all' } }, addr || '由 DDNSTO 控制台分配')
          ),
          href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer', class: 'btn btn-sm' }, '打开访问') : null
        )
      )
    )
  );

  const enSw = mkSwitch('启用 DDNSTO 服务', '按 Token 自动建立内网穿透通道', Boolean(d.enabled), null, replay);
  const tokBox = mkSecret({ label: 'DDNSTO Token', placeholder: hasTok ? '已保存（留空不变，输入新值覆盖）' : '粘贴 DDNSTO 控制台 Token', hasSaved: hasTok, savedText: '已配置', clearText: '清空已保存 Token', disabled: replay });
  const idxIn = mkInput({ class: 'input mono', type: 'number', min: 0, max: 99, value: idxVal, disabled: replay });
  const addrIn = mkInput({ class: 'input mono', placeholder: '例如 myrouter.kooldns.cn:443（选填）', value: addr, disabled: replay });
  const logSw = mkSwitch('启用运行日志 (Logger)', '输出详细连接状态便于排障', Boolean(d.logger), null, replay);

  const featSw = mkSwitch('启用远程控制与文件共享', '开启远程桌面与 WebDAV 文件共享', featOn, null, replay);
  const portIn = mkInput({ class: 'input mono', type: 'number', min: 1, max: 65535, value: featPort, disabled: replay });
  const userIn = mkInput({ class: 'input', placeholder: '例如 admin', value: String(d.feat_username || ''), disabled: replay });
  const diskIn = mkInput({ class: 'input mono', placeholder: '例如 /mnt 或 /mnt/sda1', value: String(d.feat_disk_path_selected || ''), disabled: replay });
  const pwBox = mkSecret({ label: '认证密码', placeholder: hasFeatPw ? '已设置（留空不变，输入新值覆盖）' : '设置远程控制 / WebDAV 密码', hasSaved: hasFeatPw, savedText: '已设置', clearText: '清空已保存密码', disabled: replay });
  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: replay }, '保存并应用配置');

  const form = h('form', {
    class: 'stack',
    onSubmit: async (ev) => {
      ev.preventDefault();
      if (replay) return;
      const idx = Number(idxIn.value); const fp = Number(portIn.value);
      if (!Number.isInteger(idx) || idx < 0 || idx > 99) { ctx.store.toast('设备编号须为 0–99 整数', 'warn'); idxIn.focus(); return; }
      if (!Number.isInteger(fp) || fp < 1 || fp > 65535) { ctx.store.toast('监听端口须为 1–65535 整数', 'warn'); portIn.focus(); return; }
      const payload = {
        action: 'save', enabled: enSw.chk.checked, index: idx, logger: logSw.chk.checked, address: addrIn.value.trim(),
        feat_enabled: featSw.chk.checked, feat_port: fp, feat_username: userIn.value.trim(), feat_disk_path_selected: diskIn.value.trim(),
      };
      if (tokBox.clearChk.checked) payload.clear_token = true; else if (tokBox.input.value.trim()) payload.token = tokBox.input.value.trim();
      if (pwBox.clearChk.checked) payload.clear_feat_password = true; else if (pwBox.input.value) payload.feat_password = pwBox.input.value;
      saveBtn.disabled = true;
      try { await ctx.api.post('/api/v2/security/ddnsto', payload); ctx.store.toast('DDNSTO 配置已保存并应用', 'ok'); await reload(); }
      catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = replay; }
    },
  },
  renderCard('核心配置', h('div', { class: 'stack' }, enSw.row, tokBox.wrap, h('div', { class: 'form-grid' }, mkField('设备编号 (index)', idxIn), mkField('自定义绑定域名 / 地址', addrIn)), logSw.row)),
  renderCard('远程控制与文件共享（WebDAV / 远程桌面）', h('div', { class: 'stack' }, featSw.row, h('div', { class: 'form-grid' }, mkField('监听端口', portIn), mkField('共享目录路径', diskIn), mkField('认证用户名', userIn)), pwBox.wrap, h('div', { class: 'spread' }, muted('Token 与密码仅单向写入，服务端不回显明文。'), saveBtn))));

  return h('div', { class: 'stack' }, kpiGrid, statusCard, form);
}

// --- 5. 访问安全 ---

function openSshKeyModal(ctx, reload) {
  const area = h('textarea', { class: 'textarea mono', rows: 4, placeholder: '粘贴单行 SSH 公钥（ssh-ed25519 / ssh-rsa / ecdsa-）' });
  const saveBtn = mkBtn('添加公钥', 'btn-primary', async () => {
    const key = String(area.value || '').trim();
    if (!key) { ctx.store.toast('请粘贴 SSH 公钥', 'warn'); area.focus(); return; }
    if (key.includes('\n') || key.includes('\r')) { ctx.store.toast('每次仅支持单行公钥', 'warn'); area.focus(); return; }
    if (!key.startsWith('ssh-') && !key.startsWith('ecdsa-') && !key.startsWith('sk-')) { ctx.store.toast('公钥须以 ssh-、ecdsa- 或 sk- 开头', 'warn'); area.focus(); return; }
    saveBtn.disabled = true;
    try { await ctx.api.post('/api/v2/security/access', { action: 'add_ssh_key', key }); ctx.store.closeModal(); ctx.store.toast('SSH 公钥已添加', 'ok'); await reload(); }
    catch (e) { ctx.store.toast(`添加失败：${errMsg(e)}`, 'danger'); saveBtn.disabled = false; }
  });
  ctx.store.openModal('添加 SSH 公钥', h('div', { class: 'stack' }, mkField('SSH 公钥内容', area), muted('写入 /etc/dropbear/authorized_keys（权限 0600）。')), mkFoot(ctx, saveBtn));
}

async function renderAccessTab(ctx, reload) {
  const replay = isReplay(ctx);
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
  const uh = { redirect_https: Boolean(acc.uhttpd?.redirect_https) };
  const keys = (acc.ssh_keys || []).map((it, idx) => typeof it === 'string' ? { index: idx, type: it.trim().split(/\s+/)[0] || 'ssh', comment: it.trim().split(/\s+/)[2] || it.slice(0, 40), fingerprint: '' } : it);
  const sessions = Array.isArray(sess.sessions) ? sess.sessions : [];
  const activeCnt = Array.isArray(sess.sessions) ? sess.sessions.length : Number(acc.active_sessions || 0);

  const kpiHost = h('div', { class: 'stat-grid' });
  const paintKpis = () => {
    clearEl(kpiHost);
    kpiHost.appendChild(renderStatTile('活跃管理会话', String(activeCnt), '当前已认证终端', 'info'));
    kpiHost.appendChild(renderStatTile('SSH 服务端口', String(db.port), `监听 ${db.interface}`, 'ok'));
    kpiHost.appendChild(renderStatTile('SSH 密码认证', db.password_auth ? '已允许' : '仅公钥', db.root_password_auth ? 'root 允许密码' : '已禁 root 密码', db.password_auth ? 'neutral' : 'ok'));
    kpiHost.appendChild(renderStatTile('Web 访问模式', uh.redirect_https ? '强制 HTTPS' : 'HTTP + HTTPS', uh.redirect_https ? '自动跳转加密连接' : '支持明文与加密', uh.redirect_https ? 'ok' : 'warn'));
  };
  paintKpis();

  const pwEmpty = Boolean(ctx.store?.getState?.()?.auth?.passwordEmpty);
  const curPwIn = mkInput({ class: 'input', type: 'password', autocomplete: 'current-password', placeholder: pwEmpty ? '当前为空密码，可留空' : '输入当前登录密码', disabled: replay });
  const newPwIn = mkInput({ class: 'input', type: 'password', autocomplete: 'new-password', placeholder: '至少 4 位字符', disabled: replay });
  const cfmPwIn = mkInput({ class: 'input', type: 'password', autocomplete: 'new-password', placeholder: '再次输入新密码', disabled: replay });
  const pwBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: replay }, '更新管理员密码');

  const pwCard = renderCard(
    '修改管理员密码',
    h('form', {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (replay) return;
        const cur = curPwIn.value;
        const np = newPwIn.value;
        if (!pwEmpty && !cur) { ctx.store.toast('请输入当前密码', 'warn'); curPwIn.focus(); return; }
        if (np.length < 4 || np.length > 128) { ctx.store.toast('新密码长度须为 4–128 位', 'warn'); newPwIn.focus(); return; }
        if (np !== cfmPwIn.value) { ctx.store.toast('两次输入的新密码不一致', 'warn'); cfmPwIn.focus(); return; }
        pwBtn.disabled = true;
        try {
          if (typeof ctx.api.setPassword === 'function') await ctx.api.setPassword(np, cur);
          else await ctx.api.post('/api/v2/auth/password', { new_password: np, current_password: cur });
          curPwIn.value = ''; newPwIn.value = ''; cfmPwIn.value = '';
          ctx.store.setState?.((s) => ({ auth: { ...s.auth, passwordEmpty: false } }));
          ctx.store.toast('管理员密码已更新，当前会话保持有效', 'ok');
        } catch (e) {
          ctx.store.toast(e?.code === 'INVALID_CURRENT_PASSWORD' ? '当前密码不正确' : `修改密码失败：${errMsg(e)}`, 'danger');
        } finally { pwBtn.disabled = replay; }
      },
    },
    h('div', { class: 'form-grid' }, mkField('当前密码', curPwIn), mkField('新密码', newPwIn), mkField('确认新密码', cfmPwIn)),
    h('div', { class: 'spread' }, muted('同时同步更新 Web 控制台与 SSH root 登录密码，绝不回显明文。'), pwBtn))
  );

  const portIn = mkInput({ class: 'input mono', type: 'number', min: 1, max: 65535, value: db.port, disabled: replay });
  const ifSel = mkSelect([{ value: 'lan', label: 'LAN（仅局域网，推荐）' }, { value: 'wan', label: 'WAN（外网接口）' }, { value: '', label: '全部接口（不限定）' }], db.interface, { disabled: replay });
  const passSw = mkSwitch('允许 SSH 密码认证', '关闭后仅允许已配置 SSH 公钥登录', db.password_auth, null, replay);
  const rootSw = mkSwitch('允许 root 密码登录', '控制 root 账号密码登录权限', db.root_password_auth, null, replay);
  const httpsSw = mkSwitch('强制跳转 HTTPS', '自动重定向 HTTP 管理请求至 HTTPS', uh.redirect_https, null, replay);
  const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: replay }, '保存访问安全设置');

  const form = h('form', {
    class: 'stack',
    onSubmit: async (ev) => {
      ev.preventDefault();
      const pNum = Number(portIn.value);
      if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) { ctx.store.toast('SSH 端口须为 1–65535 整数', 'warn'); portIn.focus(); return; }
      if (!passSw.chk.checked && !keys.length) ctx.store.toast('提示：当前未配置 SSH 公钥，建议先添加公钥', 'warn');
      saveBtn.disabled = true;
      try {
        await ctx.api.post('/api/v2/security/access', { action: 'save_settings', port: String(pNum), ssh_port: String(pNum), interface: ifSel.value, password_auth: passSw.chk.checked, root_password_auth: rootSw.chk.checked, redirect_https: httpsSw.chk.checked });
        db.port = String(pNum); db.interface = ifSel.value || '全部接口'; db.password_auth = passSw.chk.checked; db.root_password_auth = rootSw.chk.checked; uh.redirect_https = httpsSw.chk.checked;
        paintKpis();
        ctx.store.toast('访问安全设置已保存', 'ok');
      } catch (e) { ctx.store.toast(`保存失败：${errMsg(e)}`, 'danger'); } finally { saveBtn.disabled = replay; }
    },
  },
  h('div', { class: 'form-grid' }, mkField('SSH 服务端口', portIn), mkField('SSH 监听接口', ifSel)),
  h('div', { class: 'grid-3' }, passSw.row, rootSw.row, httpsSw.row),
  h('div', { class: 'row', style: ROW_END }, saveBtn));

  const keysCard = renderCard(
    mkHead(`已配置 SSH 公钥 (${keys.length})`, mkBtn('+ 添加 SSH 公钥', 'btn-sm btn-primary', () => openSshKeyModal(ctx, reload), { disabled: replay })),
    renderDataTable([
      { key: 'type', label: '算法', render: (r) => renderBadge('info', r.type || 'ssh') },
      { key: 'comment', label: '标识备注', render: (r) => r.comment || '--' },
      { key: 'fingerprint', label: '指纹', mono: true, render: (r) => r.fingerprint || '--' },
      {
        key: 'actions', label: '操作', align: 'right',
        render: (r) => mkBtn('删除', 'btn-sm btn-danger', () => confirmModal(ctx, {
          title: '删除 SSH 公钥',
          message: `确定移除公钥「${r.comment || r.fingerprint || r.type}」吗？`,
          onConfirm: async () => { await ctx.api.post('/api/v2/security/access', { action: 'delete_ssh_key', fingerprint: r.fingerprint || '', index: r.index ?? 0 }); ctx.store.toast('SSH 公钥已删除', 'ok'); await reload(); },
        }), { disabled: replay }),
      },
    ], keys, '未配置 SSH 公钥')
  );

  const sessCard = renderCard(
    mkHead(`活跃登录会话 (${sessions.length})`, mkBtn('刷新', 'btn-sm', reload)),
    renderDataTable([
      { key: 'username', label: '账号', render: (r) => h('div', { class: 'row', style: { gap: '8px' } }, h('strong', null, r.username || 'root'), r.current ? renderBadge('info', '当前会话') : null) },
      { key: 'session_id', label: '会话标识', mono: true, render: (r) => maskSid(r.session_id || r.id) },
      { key: 'created_at_sec', label: '登录时间', mono: true, render: (r) => fmtTs(r.created_at_sec) },
      { key: 'expires_at_sec', label: '有效期', render: (r) => h('div', null, h('div', null, fmtRemain(r.expires_at_sec)), r.expires_at_sec ? muted(fmtTs(r.expires_at_sec), true) : null) },
      {
        key: 'actions', label: '操作', align: 'right',
        render: (r) => {
          const sid = r.session_id || r.id || '';
          return mkBtn('踢下线', 'btn-sm btn-danger', () => confirmModal(ctx, {
            title: '强制会话下线',
            message: r.current ? '当前正在使用的会话被踢下线后需重新登录，确认继续吗？' : `确定强制结束「${r.username || 'root'}」（${maskSid(sid)}）会话吗？`,
            confirmLabel: '确认踢下线',
            onConfirm: async () => {
              await ctx.api.del(`/api/v2/security/sessions/${encodeURIComponent(sid)}`);
              if (r.current) {
                ctx.store.toast('当前会话已下线，请重新登录', 'warn');
                ctx.store.setState((cur) => ({ auth: { ...cur.auth, checked: true, authenticated: false, username: '', csrfToken: '' } }));
                return;
              }
              ctx.store.toast('会话已踢下线', 'ok');
              await reload();
            },
          }), { disabled: replay || !sid });
        },
      },
    ], sessions, '当前暂无活跃管理会话')
  );

  return h('div', { class: 'stack' }, kpiHost, pwCard, renderCard('SSH 与 Web 访问安全设置', form), keysCard, sessCard);
}

// --- Root ---

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'ipsec' || subRoute === 'wireguard' ? 'vpn' : subRoute === 'rules' ? 'firewall' : subRoute === 'ssh' ? 'access' : subRoute;
  const active = VALID_SUB.has(norm) ? norm : 'firewall';
  const host = h('div', { class: 'stack' });
  const paint = async () => {
    clearEl(host);
    try {
      if (active === 'firewall') host.appendChild(await renderFirewallTab(ctx, paint));
      else if (active === 'nat') host.appendChild(await renderNatTab(ctx, paint));
      else if (active === 'vpn') host.appendChild(await renderVpnTab(ctx, paint));
      else if (active === 'ddnsto') host.appendChild(await renderDdnstoTab(ctx, paint));
      else host.appendChild(await renderAccessTab(ctx, paint));
    } catch (e) {
      host.appendChild(renderAlert('danger', '加载失败', errMsg(e)));
    }
  };
  await paint();
  return host;
}
