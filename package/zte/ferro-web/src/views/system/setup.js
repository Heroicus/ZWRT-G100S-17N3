// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Single-Page Setup Wizard — 光猫模式 (PON + VLAN + 桥接/拨号) / 路由模式 (2.5G WAN)

import { h, renderAlert as A, renderBadge as B, renderCard as C } from '../../lib/ui-kit.js';

const IP_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const BAD = /[\x00-\x1f\x7f"'`;$|]/;
const RO_MSG = '只读回放模式下禁止写入';
const utf8Len = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(s).length : s.length);
const trim = (v) => String(v == null ? '' : v).trim();
const clr = (e) => { while (e && e.firstChild) e.removeChild(e.firstChild); };

const PON_MODES = [['xgpon', 'XG-PON'], ['gpon', 'GPON'], ['xgspon', 'XGS-PON'], ['epon', 'EPON'], ['10gepon_asym', '10G-EPON 非对称'], ['10gepon_sym', '10G-EPON 对称']];
const OPERATORS = [['CTC', '中国电信 (CTC)'], ['CMCC', '中国移动 (CMCC)'], ['CUCC', '中国联通 (CUCC)']];
const PROTOS = [['dhcp', '自动获取 DHCP', '上级自动分配 IP（推荐）'], ['pppoe', 'PPPoE 宽带拨号', '本机用宽带账号拨号'], ['static', '静态 IP', '手动指定 IP/掩码/网关']];
const PROTOS_LBL = Object.fromEntries(PROTOS.map(([id, l]) => [id, l]));
const MODE_LBL = Object.fromEntries(PON_MODES.map(([id, l]) => [id, l]));
const BRIDGE_PORTS = [['lan1', 'LAN1（2.5G，推荐）'], ['lan2', 'LAN2（1G）'], ['lan3', 'LAN3（1G）'], ['lan4', 'LAN4（1G）'], ['lan5', 'LAN5（1G）']];
const BRIDGE_VLANS = [['untag', '解 VLAN（untag，推荐）'], ['passthrough', 'VLAN 透传（passthrough）']];
const PON_T = { mode: 'PON 光制式', operator_id: '运营商', loid: '宽带逻辑标识 (LOID)', loid_password: 'LOID 认证密码', serial_number: '光猫序列号 (SN)', registration_id: 'Registration ID', vlan_id: '上网 VLAN ID', conn: '连接模式', pppoe_user: '宽带账号', pppoe_password: '宽带密码', bridge_port: '桥接输出口', bridge_vlan_mode: '桥接 VLAN 处理' };
const parseDns = (s) => String(s || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
let HELP = {};

const ponTailKeys = (conn) => (conn === 'bridge' ? ['bridge_port', 'bridge_vlan_mode'] : ['pppoe_user', 'pppoe_password']);
const modeLabel = (m) => MODE_LBL[m] || (m ? String(m).toUpperCase() : '');

export async function renderSetupWizardView(ctx) {
  const { api, store } = ctx || {};
  const ro = () => Boolean(api?.isReplayMode?.() || store?.getState?.()?.viewMode === 'replay');
  const toast = (m, t = 'info') => store?.toast?.(m, t);
  const wrap = h('div', { class: 'stack', style: 'min-width:0;max-width:100%' });
  let sideHost = null, mainHost = null;

  const newPon = () => ({ vals: { mode: 'xgpon', operator_id: 'CTC', loid: '', loid_password: '', serial_number: '', registration_id: '', vlan_id: '41', conn: 'pppoe', pppoe_user: '', pppoe_password: '', bridge_port: 'lan1', bridge_vlan_mode: 'untag' } });
  const newRouter = () => ({ r: { proto: 'dhcp', username: '', password: '', hostname: '', ipaddr: '', netmask: '255.255.255.0', gateway: '', dns: '' } });
  const st = { mode: '', pon: newPon(), router: newRouter(), busy: false, err: '', applied: null, cur: null, hasCurPw: false, hasWanPw: false };

  async function loadCurrent() {
    try {
      const [pon, ifs, wm] = await Promise.all([
        api.get('/api/v2/wan/pon').catch(() => null),
        api.get('/api/v2/wan/interfaces').catch(() => null),
        api.get('/api/v2/wan/mode').catch(() => null),
      ]);
      st.cur = { pon, ifs, wm };
      if (pon && typeof pon === 'object') {
        if (PON_MODES.some((m) => m[0] === pon.mode)) st.pon.vals.mode = pon.mode;
        if (OPERATORS.some((o) => o[0] === pon.operator_id)) st.pon.vals.operator_id = pon.operator_id;
        if (pon.loid && pon.loid !== '-') st.pon.vals.loid = String(pon.loid);
        if (pon.serial_number && pon.serial_number !== '-') st.pon.vals.serial_number = String(pon.serial_number);
        st.hasCurPw = pon.has_loid_password === true;
      }
      if (wm && typeof wm === 'object') {
        if (wm.mode === 'bridge') {
          st.pon.vals.conn = 'bridge';
          if (BRIDGE_PORTS.some((p) => p[0] === wm.bridge_port)) st.pon.vals.bridge_port = wm.bridge_port;
          if (BRIDGE_VLANS.some((x) => x[0] === wm.bridge_vlan_mode)) st.pon.vals.bridge_vlan_mode = wm.bridge_vlan_mode;
        }
        if (wm.wan_proto === 'pppoe' && wm.wan_username) st.pon.vals.pppoe_user = String(wm.wan_username);
        const vl = trim(wm.wan_vlan);
        if (/^\d+$/.test(vl) && +vl >= 1 && +vl <= 4094) st.pon.vals.vlan_id = vl;
      }
      const wan = (ifs?.interfaces || []).find((i) => i && i.name === 'wan');
      if (wan) {
        if (PROTOS.some((p) => p[0] === wan.proto)) st.router.r.proto = wan.proto;
        if (wan.username) st.router.r.username = String(wan.username);
        if (wan.proto === 'static') {
          if (wan.ipaddr) st.router.r.ipaddr = String(wan.ipaddr);
          if (wan.netmask) st.router.r.netmask = String(wan.netmask);
          if (wan.gateway) st.router.r.gateway = String(wan.gateway);
        }
        st.hasWanPw = wan.has_password === true;
      }
    } catch (_) {}
  }

  function helpEntry(x) {
    return h('div', { style: 'padding:6px 0;border-bottom:1px solid var(--line);min-width:0' },
      h('strong', { style: 'font-size:12.5px;color:var(--ink)' }, x.t),
      ...['a', 'b', 'c', 'd', 'e'].map((k, i) => h('div', { style: 'font-size:12px;line-height:1.5;color:var(--ink-2);overflow-wrap:anywhere' }, h('strong', null, ['作用', '适用场景', '获取/启用位置', '使用方式', '注意事项'][i] + '：'), x[k])));
  }
  function helpGroup(keys) {
    const items = keys.map((k) => HELP[k]).filter(Boolean);
    if (!items.length) return null;
    return h('details', { class: 'wizard-help', style: 'margin-top:2px;padding:7px 10px;border:1px solid var(--line);border-radius:10px;background:var(--soft);min-width:0;max-width:100%' },
      h('summary', { style: 'cursor:pointer;font-size:12.5px;font-weight:620;color:var(--ink-2)' }, '功能说明（作用 / 场景 / 获取 / 用法 / 注意，点击展开）'),
      h('div', { style: 'margin-top:4px;display:flex;flex-direction:column;gap:2px;min-width:0' }, ...items.map(helpEntry)));
  }

  const field = (label, tag, ctrl, hint) => h('div', { class: 'field' }, h('label', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:12.5px' }, label, tag ? B(tag[0], tag[1]) : null), ctrl, hint ? h('div', { class: 'section-sub', style: 'font-size:12px;line-height:1.4' }, hint) : null);

  function inputEl(attrs, onV) {
    const el = h('input', { class: 'input', ...attrs });
    el.addEventListener('input', () => { onV(el.value); if (st.applied) st.applied = null; refreshSide(); });
    return el;
  }
  function selectEl(options, val, onV) {
    const el = h('select', { class: 'input' }, ...options.map(([id, lbl]) => h('option', { value: id }, lbl)));
    el.value = options.some((o) => o[0] === val) ? val : options[0][0];
    el.addEventListener('change', () => { onV(el.value); if (st.applied) st.applied = null; refreshSide(); });
    return el;
  }
  function pwControl(val, onV, placeholder) {
    const inp = h('input', { class: 'input', type: 'password', value: val, placeholder: placeholder || '', autocomplete: 'new-password', style: 'flex:1 1 0;min-width:0' });
    inp.addEventListener('input', () => { onV(inp.value); if (st.applied) st.applied = null; refreshSide(); });
    const btn = h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { const show = inp.type === 'password'; inp.type = show ? 'text' : 'password'; btn.textContent = show ? '隐藏' : '显示'; } }, '显示');
    return h('div', { class: 'row', style: 'flex-wrap:nowrap;gap:8px;width:100%;min-width:0' }, inp, btn);
  }

  function seg(current, items, onPick, style) {
    return h('div', { class: 'row', style: `display:inline-flex;gap:4px;padding:3px;border-radius:10px;background:var(--soft);border:1px solid var(--border);flex-wrap:wrap;max-width:100%;${style || ''}` },
      ...items.map(([id, lbl]) => h('button', { type: 'button', disabled: st.busy, onClick: () => onPick(id), style: `padding:6px 11px;border:0;border-radius:8px;font-size:12.5px;cursor:pointer;background:${current === id ? 'var(--paper)' : 'transparent'};color:${current === id ? 'var(--blue)' : 'var(--ink-2)'};font-weight:${current === id ? '650' : '520'};box-shadow:${current === id ? 'var(--shadow)' : 'none'}` }, lbl)));
  }

  // ---- validation ----
  function validatePon(key, raw) {
    const v = trim(raw);
    if (key === 'mode') return PON_MODES.some((m) => m[0] === v) ? null : '请选择有效的光制式';
    if (key === 'operator_id') return OPERATORS.some((o) => o[0] === v) ? null : '请选择运营商';
    if (key === 'conn') return v === 'pppoe' || v === 'bridge' ? null : '请选择连接模式';
    if (key === 'vlan_id') return /^\d{1,4}$/.test(v) && +v >= 1 && +v <= 4094 ? null : 'VLAN ID 须为 1–4094 的整数';
    if (key === 'bridge_port') return BRIDGE_PORTS.some((p) => p[0] === v) ? null : '请选择桥接输出口';
    if (key === 'bridge_vlan_mode') return BRIDGE_VLANS.some((x) => x[0] === v) ? null : '请选择 VLAN 处理方式';
    if (key === 'pppoe_user') {
      if (!v) return '请填写宽带账号';
      return BAD.test(v) || utf8Len(v) > 64 ? '宽带账号含非法字符或超过 64 字节' : null;
    }
    if (key === 'pppoe_password') {
      const pw = String(raw == null ? '' : raw);
      if (!pw) return '请填写宽带密码';
      if (BAD.test(pw)) return '宽带密码含非法字符';
      return utf8Len(pw) > 128 ? '宽带密码超过 128 字节' : null;
    }
    if (BAD.test(v)) return '输入包含非法字符';
    if (key === 'loid') return utf8Len(v) > 24 ? 'LOID 最多允许 24 字节' : null;
    if (key === 'loid_password') return utf8Len(v) > 12 ? 'LOID 密码最多允许 12 字节' : null;
    if (key === 'serial_number') {
      if (!v) return null;
      return /^([A-Za-z0-9]{4}[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16})$/.test(v) ? null : 'SN 须为 12 位（如 ZTEG12345678）或 16 位 Hex';
    }
    if (key === 'registration_id') {
      if (!v) return null;
      if (utf8Len(v) <= 36) return null;
      return /^[0-9A-Fa-f]{2,72}$/.test(v) && v.length % 2 === 0 ? null : 'Registration ID 不超过 36 字节或须为偶数位 72 位 Hex';
    }
    return null;
  }
  function routerParamsMsg() {
    const r = st.router.r;
    if (r.proto === 'pppoe') {
      const u = trim(r.username);
      if (!u) return '请填写 PPPoE 宽带账号';
      if (BAD.test(u) || utf8Len(u) > 64) return '宽带账号含非法字符或超过 64 字节';
      if (BAD.test(r.password)) return '宽带密码含非法字符';
      if (!r.password && !st.hasWanPw) return '请填写 PPPoE 宽带密码';
      return null;
    }
    if (r.proto === 'static') {
      if (!IP_RE.test(trim(r.ipaddr))) return '请输入有效的 IPv4 地址';
      if (!IP_RE.test(trim(r.netmask) || '255.255.255.0')) return '请输入有效的子网掩码';
      if (!IP_RE.test(trim(r.gateway))) return '请输入有效的默认网关 IPv4 地址';
      return null;
    }
    const h0 = trim(r.hostname);
    if (h0 && (BAD.test(h0) || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(h0))) return '主机名仅支持字母/数字/._-，≤63 字符';
    return null;
  }
  function routerDnsMsg() {
    const bad = parseDns(st.router.r.dns).find((x) => !IP_RE.test(x));
    return bad ? `DNS 地址格式无效：${bad}` : null;
  }
  function validateDraft() {
    if (st.mode === 'pon') {
      const conn = st.pon.vals.conn === 'bridge' ? 'bridge' : 'pppoe';
      for (const key of ['mode', 'operator_id', 'loid', 'loid_password', 'serial_number', 'registration_id', 'vlan_id', 'conn', ...ponTailKeys(conn)]) {
        const m = validatePon(key, st.pon.vals[key]);
        if (m) return { msg: m };
      }
      return null;
    }
    const m2 = routerParamsMsg();
    if (m2) return { msg: m2 };
    const m3 = routerDnsMsg();
    return m3 ? { msg: m3 } : null;
  }

  // ---- forms ----
  function renderPonForm() {
    const v = st.pon.vals;
    const conn = v.conn === 'bridge' ? 'bridge' : 'pppoe';
    const upd = (k) => (val) => { v[k] = val; };
    const reg = h('div', { class: 'form-grid', style: 'gap:10px 14px' },
      field('PON 光制式', ['info', '必填'], selectEl(PON_MODES, v.mode, upd('mode'))),
      field('运营商', ['info', '必填'], selectEl(OPERATORS, v.operator_id, upd('operator_id'))),
      field('LOID', ['muted', '选填'], inputEl({ type: 'text', value: v.loid, placeholder: '如 CT10000_12345678，留空保持当前' }, upd('loid'))),
      field('LOID 认证密码', ['muted', '选填'], pwControl(v.loid_password, upd('loid_password'), st.hasCurPw ? '留空保持当前密码' : '留空不修改'), `最多 12 字节；不回显${st.hasCurPw ? '（当前已设置）' : ''}`),
      field('光猫序列号 (SN)', ['muted', '选填'], inputEl({ type: 'text', value: v.serial_number, placeholder: '如 ZTEGDAA93933，留空保持当前' }, upd('serial_number'))),
      field('Registration ID', ['muted', '选填'], inputEl({ type: 'text', value: v.registration_id, placeholder: '≤36 字节或偶数位 72 位 Hex，留空保持当前' }, upd('registration_id')))
    );
    const dial = conn === 'pppoe';
    const wan = h('div', { class: 'form-grid', style: 'gap:10px 14px;margin-top:2px' },
      field('上网 VLAN ID', ['danger', '必填'], inputEl({ type: 'text', inputmode: 'numeric', maxlength: 4, value: v.vlan_id || '41', placeholder: '1–4094，默认 41' }, upd('vlan_id')), '默认 41；WAN 设备绑定 pon.<VLAN>'),
      field('连接模式', ['danger', '必选'], seg(conn, [['pppoe', '拨号模式'], ['bridge', '桥接模式']], (id) => { v.conn = id; if (st.applied) st.applied = null; st.err = ''; paint(); }), dial ? '本机用宽带账号 PPPoE 拨号' : '光猫仅桥接，由下级路由/电脑拨号'),
      dial
        ? field('宽带账号', ['danger', '必填'], inputEl({ type: 'text', value: v.pppoe_user, placeholder: '运营商宽带账号' }, upd('pppoe_user')))
        : field('桥接输出口', ['danger', '必选'], selectEl(BRIDGE_PORTS, v.bridge_port || 'lan1', upd('bridge_port'))),
      dial
        ? field('宽带密码', ['danger', '必填'], pwControl(v.pppoe_password, upd('pppoe_password'), '请输入宽带密码'), '不回显；最多 128 字节')
        : field('桥接 VLAN 处理', ['danger', '必选'], selectEl(BRIDGE_VLANS, v.bridge_vlan_mode || 'untag', upd('bridge_vlan_mode')))
    );
    return h('div', { class: 'stack', style: 'gap:10px;min-width:0;max-width:100%' },
      C('光猫模式配置', h('div', { class: 'stack', style: 'gap:10px;min-width:0;max-width:100%' },
        h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' }, h('strong', { style: 'font-size:13.5px' }, '光猫注册参数'), B('muted', '前两项必填，其余留空保持当前')),
        reg,
        helpGroup(['mode', 'operator_id', 'loid', 'loid_password', 'serial_number', 'registration_id']),
        h('div', { class: 'spread', style: 'border-top:1px solid var(--line);padding-top:10px' }, h('strong', { style: 'font-size:13.5px' }, '上网连接'), B('danger', 'VLAN / 连接模式必填')),
        wan,
        helpGroup(['vlan_id', 'conn', 'pppoe_user', 'pppoe_password', 'bridge_port', 'bridge_vlan_mode'])
      )));
  }

  function renderRouterForm() {
    const r = st.router.r;
    let params;
    if (r.proto === 'dhcp') params = field('主机名', ['muted', '选填 · 留空自动分配'], inputEl({ type: 'text', value: r.hostname, placeholder: '留空由上级 DHCP 自动分配' }, (v) => { r.hostname = v; }));
    else if (r.proto === 'pppoe') params = h('div', { class: 'form-grid', style: 'gap:10px 14px' },
      field('宽带账号', ['danger', '必填'], inputEl({ type: 'text', value: r.username, placeholder: '运营商宽带账号' }, (v) => { r.username = v; })),
      field('宽带密码', st.hasWanPw ? ['muted', '选填 · 留空保持'] : ['danger', '必填'], pwControl(r.password, (v) => { r.password = v; }, st.hasWanPw ? '留空保持当前密码' : '请输入宽带密码'), st.hasWanPw ? '当前已保存密码（不回显）' : '首次配置须填写宽带密码'));
    else params = h('div', { class: 'form-grid', style: 'gap:10px 14px' },
      field('IP 地址', ['danger', '必填'], inputEl({ type: 'text', value: r.ipaddr, placeholder: '例如 192.168.1.100' }, (v) => { r.ipaddr = v; })),
      field('子网掩码', ['danger', '必填'], inputEl({ type: 'text', value: r.netmask, placeholder: '255.255.255.0' }, (v) => { r.netmask = v; })),
      field('默认网关', ['danger', '必填'], inputEl({ type: 'text', value: r.gateway, placeholder: '例如 192.168.1.1' }, (v) => { r.gateway = v; }), '与上级同网段'));
    return C('路由模式配置', h('div', { class: 'stack', style: 'gap:10px;min-width:0;max-width:100%' },
      h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' }, h('strong', { style: 'font-size:13.5px' }, '连接方式'), B('danger', '必选')),
      seg(r.proto, PROTOS.map(([id, lbl]) => [id, lbl]), (id) => { r.proto = id; if (st.applied) st.applied = null; st.err = ''; paint(); }),
      h('div', { class: 'section-sub', style: 'font-size:12px' }, (PROTOS.find((x) => x[0] === r.proto) || [0, '', ''])[2]),
      h('div', { class: 'spread', style: 'border-top:1px solid var(--line);padding-top:10px' }, h('strong', { style: 'font-size:13.5px' }, '上网参数')),
      params,
      field('自定义 DNS 服务器', ['muted', '选填 · 留空自动获取'], inputEl({ type: 'text', value: r.dns, placeholder: '例如 223.5.5.5 119.29.29.29（空格/逗号分隔）' }, (v) => { r.dns = v; }), '仅 IPv4；留空则自动获取 / 保持当前'),
      helpGroup(['r_proto', 'r_' + r.proto, 'r_dns']),
      h('div', { class: 'section-sub', style: 'font-size:12px' }, '应用将关闭内置 PON，并把 2.5G LAN1 口绑定为 WAN（原 LAN1 下挂设备改接 LAN2–LAN5，Wi-Fi 不变）。')
    ));
  }

  // ---- summary ----
  function summaryRows() {
    const rows = [];
    const push = (label, val) => rows.push({ label, val });
    if (st.mode === 'pon') {
      const v = st.pon.vals, conn = v.conn === 'bridge' ? 'bridge' : 'pppoe';
      push('工作模式', '光猫模式（启用内置 PON）');
      const FMT = {
        mode: (x) => modeLabel(x) || '保持当前配置',
        operator_id: (x) => (OPERATORS.find((o) => o[0] === x) || [0, '保持当前配置'])[1],
        loid: (x) => x || '留空 · 保持当前配置',
        loid_password: (x, r) => r ? '已填写（不回显）' : '留空 · 保持当前密码',
        serial_number: (x) => x || '留空 · 保持当前配置',
        registration_id: (x) => x || '留空 · 保持当前配置',
        vlan_id: (x) => 'VLAN ' + (x || '41'),
        conn: (x) => x === 'bridge' ? '桥接模式' : '拨号模式（PPPoE）',
        pppoe_user: (x) => x || '未填写',
        pppoe_password: (x, r) => r ? '已填写（不回显）' : '未填写',
        bridge_port: (x) => String(x || 'lan1').toUpperCase(),
        bridge_vlan_mode: (x) => x === 'passthrough' ? 'VLAN 透传' : '解 VLAN (untag)',
      };
      for (const k of ['mode', 'operator_id', 'loid', 'loid_password', 'serial_number', 'registration_id', 'vlan_id', 'conn', ...ponTailKeys(conn)]) {
        const raw = v[k];
        push(PON_T[k], FMT[k](trim(raw), raw));
      }
      return rows;
    }
    const r = st.router.r, dns = parseDns(r.dns);
    push('工作模式', '路由模式 · 2.5G LAN1 作 WAN');
    push('连接方式', PROTOS_LBL[r.proto] || r.proto);
    if (r.proto === 'pppoe') {
      push('宽带账号', trim(r.username) || '未填写');
      push('宽带密码', r.password ? '已填写（不回显）' : st.hasWanPw ? '留空 · 保持当前密码' : '未填写');
    } else if (r.proto === 'static') {
      push('IP 地址', trim(r.ipaddr) || '未填写');
      push('子网掩码', trim(r.netmask) || '255.255.255.0');
      push('默认网关', trim(r.gateway) || '未填写');
    } else {
      push('主机名', trim(r.hostname) || '自动分配（未指定）');
    }
    push('DNS 服务器', dns.length ? dns.join(', ') : '自动获取 / 保持当前');
    return rows;
  }

  function renderSide() {
    if (!sideHost) return;
    clr(sideHost);
    if (!st.mode) {
      sideHost.appendChild(C('配置摘要', h('div', { class: 'empty-box', style: 'padding:14px' }, '选择工作模式后实时显示配置摘要。')));
      return;
    }
    const rows = summaryRows(), chk = validateDraft();
    sideHost.appendChild(C('配置摘要', h('div', { class: 'stack', style: 'gap:9px;min-width:0;max-width:100%' },
      h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' },
        B(st.mode === 'pon' ? 'info' : 'ok', st.mode === 'pon' ? '光猫模式' : '路由模式 · 2.5G WAN'),
        B('muted', `${rows.length} 项`), st.applied?.ok ? B('ok', '已应用') : null),
      h('div', { class: 'stack', style: 'gap:0;min-width:0;max-width:100%' }, ...rows.map((row) =>
        h('div', { class: 'spread', style: 'padding:6px 0;border-bottom:1px solid var(--line);gap:8px;flex-wrap:wrap;min-width:0;align-items:flex-start' },
          h('span', { style: 'color:var(--muted);font-size:12px;min-width:86px' }, row.label),
          h('span', { class: 'mono', style: 'font-size:12px;font-weight:540;overflow-wrap:anywhere;text-align:right;min-width:0;flex:1 1 110px' }, row.val)))),
      chk ? A('warn', '待完善', chk.msg) : A('ok', '校验通过', '可确认并应用。'),
      h('div', { class: 'stack', style: 'gap:8px;min-width:0' },
        h('button', { type: 'button', class: 'btn btn-primary', style: 'width:100%;justify-content:center', disabled: st.busy || ro(), onClick: onApplyClick }, st.busy ? '正在应用…' : st.applied?.ok ? '✓ 已应用（可重新应用）' : '✓ 确认并应用设置'),
        h('button', { type: 'button', class: 'btn btn-ghost btn-sm', disabled: st.busy, onClick: resetMode }, '重置当前模式填写'),
        h('div', { class: 'section-sub', style: 'font-size:12px' }, '摘要随填写实时更新。')),
      helpGroup(['summary', 'nav'])
    )));
  }
  function refreshSide() { renderSide(); }

  function resetMode() {
    if (!st.mode || st.busy) return;
    if (st.mode === 'pon') st.pon = newPon(); else st.router = newRouter();
    st.applied = null; st.err = ''; paint();
  }

  function renderTop() {
    const curPon = st.cur?.pon?.enabled === true;
    const wan = (st.cur?.ifs?.interfaces || []).find((i) => i && i.name === 'wan');
    const netUp = Boolean(store?.getState?.()?.overview?.home?.internet?.up);
    return h('section', { class: 'card', style: 'padding:12px 16px;display:flex;flex-direction:column;gap:8px;min-width:0;max-width:100%' },
      h('div', { class: 'spread', style: 'gap:10px;flex-wrap:wrap' },
        h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap;min-width:0' },
          h('strong', { style: 'font-size:15.5px' }, '初始化设置向导'),
          seg(st.mode, [['pon', '光猫模式'], ['router', '路由模式']], (id) => { if (!st.busy && st.mode !== id) { st.mode = id; st.err = ''; st.applied = null; paint(); } }),
          B(st.mode === 'pon' ? 'info' : 'muted', st.mode === 'pon' ? '内置 PON' : st.mode === 'router' ? '2.5G LAN1 作 WAN' : '请选择模式')
        ),
        h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' },
          B(netUp ? 'ok' : 'warn', netUp ? '外网已连接' : '外网未连接'),
          wan ? B('muted', `当前出口 ${wan.device || '--'} · ${PROTOS_LBL[wan.proto] || wan.proto}`) : null,
          curPon ? B('info', '内置 PON 已启用') : null,
          store?.openModal ? h('button', { type: 'button', class: 'btn btn-sm', disabled: st.busy, onClick: () => store.openModal('工作模式说明', h('div', { class: 'stack', style: 'gap:10px' }, ...['pon', 'router'].map((k) => HELP[k]).filter(Boolean).map(helpEntry))) }, '模式说明') : null
        )
      )
    );
  }

  function appliedCard() {
    const a = st.applied;
    return C('设置已应用', h('div', { class: 'stack', style: 'gap:10px;min-width:0;max-width:100%' },
      A('ok', a.title, a.desc),
      h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' },
        h('button', { type: 'button', class: 'btn btn-primary', onClick: () => store?.navigate?.('overview') }, '前往网络总览'),
        h('button', { type: 'button', class: 'btn', onClick: () => { st.applied = null; st.err = ''; paint(); } }, '返回继续修改'))));
  }

  function renderMain() {
    if (!mainHost) return;
    clr(mainHost);
    if (!st.mode) {
      mainHost.appendChild(C('选择工作模式', h('div', { class: 'stack', style: 'gap:8px;min-width:0;max-width:100%' },
        A('info', '请在上方选择「光猫模式」或「路由模式」', '光猫模式：使用内置 PON 光口并配置光猫注册、VLAN 与桥接/拨号；路由模式：关闭 PON，2.5G LAN1 作 WAN 连接上级光猫/路由。两模式分别保留已填草稿，可点右上角「模式说明」查看详情。'))));
      return;
    }
    if (ro()) mainHost.appendChild(A('warn', RO_MSG, '请切回实时模式后再应用。'));
    if (st.err) mainHost.appendChild(A('warn', '请检查填写内容', st.err));
    if (st.applied?.ok) { mainHost.appendChild(appliedCard()); return; }
    if (st.applied && !st.applied.ok) mainHost.appendChild(A('danger', st.applied.title, st.applied.desc));
    mainHost.appendChild(st.mode === 'pon' ? renderPonForm() : renderRouterForm());
  }

  function paint() {
    clr(wrap);
    wrap.appendChild(renderTop());
    mainHost = h('div', { class: 'stack', style: 'gap:10px;min-width:0;max-width:100%' });
    sideHost = h('div', { class: 'stack', style: 'gap:10px;min-width:0;max-width:100%' });
    wrap.appendChild(h('div', { class: 'wizard-layout' }, mainHost, sideHost));
    renderMain();
    renderSide();
  }

  function onApplyClick() {
    if (ro()) return toast(RO_MSG, 'warn');
    const chk = validateDraft();
    if (chk) { st.err = chk.msg; toast(chk.msg, 'warn'); paint(); return; }
    st.err = ''; apply();
  }

  async function apply() {
    if (ro()) return toast(RO_MSG, 'warn');
    st.busy = true; st.applied = null; paint();
    try {
      if (st.mode === 'pon') {
        const v = st.pon.vals, p = { enabled: true, mode: v.mode, operator_id: v.operator_id };
        if (trim(v.loid)) p.loid = trim(v.loid);
        if (v.loid_password) p.loid_password = v.loid_password;
        if (trim(v.serial_number)) p.serial_number = trim(v.serial_number);
        if (trim(v.registration_id)) p.registration_id = trim(v.registration_id);
        const vlan = trim(v.vlan_id) || '41';
        p.vlan_id = vlan;
        await api.post('/api/v2/wan/pon', p, { timeoutMs: 30000 });
        const wanDev = `pon.${vlan}`;
        if (v.conn === 'bridge') {
          await api.post('/api/v2/wan/interfaces', { action: 'save', name: 'wan', proto: 'pppoe', device: wanDev, auto: true, disabled: false, zone: 'wan' }, { timeoutMs: 30000 });
          await api.post('/api/v2/wan/mode', { mode: 'bridge', bridge_port: v.bridge_port || 'lan1', bridge_vlan_mode: v.bridge_vlan_mode || 'untag' }, { timeoutMs: 30000 });
        } else {
          await api.post('/api/v2/wan/mode', { mode: 'router' }, { timeoutMs: 30000 });
          await api.post('/api/v2/wan/interfaces', { action: 'save', name: 'wan', proto: 'pppoe', device: wanDev, auto: true, disabled: false, zone: 'wan', username: trim(v.pppoe_user), password: v.pppoe_password, ipv6: 'auto', defaultroute: true }, { timeoutMs: 30000 });
        }
        st.pon.vals.loid_password = ''; st.pon.vals.pppoe_password = '';
        st.applied = { ok: true, title: '光猫模式配置已保存并应用', desc: v.conn === 'bridge' ? `已启用 PON（VLAN ${vlan}）桥接模式：${String(v.bridge_port || 'lan1').toUpperCase()} 输出，${v.bridge_vlan_mode === 'passthrough' ? 'VLAN 透传' : '解 VLAN'}。` : `已启用 PON（VLAN ${vlan}）拨号模式（PPPoE）。` };
      } else {
        await api.post('/api/v2/wan/pon', { enabled: false }, { timeoutMs: 30000 });
        const r = st.router.r, p = { action: 'save', name: 'wan', proto: r.proto, device: 'lan1', auto: true, disabled: false, zone: 'wan' };
        if (r.proto === 'pppoe') { p.username = trim(r.username); if (r.password) p.password = r.password; p.ipv6 = 'auto'; p.defaultroute = true; }
        else if (r.proto === 'static') { p.ipaddr = trim(r.ipaddr); p.netmask = trim(r.netmask) || '255.255.255.0'; p.gateway = trim(r.gateway); }
        else { if (trim(r.hostname)) p.hostname = trim(r.hostname); p.defaultroute = true; }
        const dns = parseDns(r.dns);
        if (dns.length) { p.dns = dns; p.peerdns = false; }
        await api.post('/api/v2/wan/interfaces', p, { timeoutMs: 30000 });
        st.router.r.password = '';
        st.applied = { ok: true, title: '路由模式配置已保存并应用', desc: `已关闭 PON，2.5G LAN1 设为 WAN（${PROTOS_LBL[r.proto] || r.proto}）。` };
      }
      try { localStorage.setItem('ferro_init_wizard_done', '1'); } catch (_) {}
      toast('初始化设置已应用', 'ok');
      Promise.resolve(store?.refreshOverview?.()).catch(() => {});
      if (st.mode === 'pon') { try { st.cur.pon = await api.get('/api/v2/wan/pon').catch(() => st.cur?.pon); st.cur.wm = await api.get('/api/v2/wan/mode').catch(() => st.cur?.wm); } catch (_) {} } else {
        try { st.cur.ifs = await api.get('/api/v2/wan/interfaces').catch(() => st.cur?.ifs); } catch (_) {}
      }
    } catch (e) {
      const m = String(e?.message || e);
      st.applied = { ok: false, title: '应用配置失败', desc: m };
      toast(`应用失败：${m}`, 'danger');
    } finally {
      st.busy = false; paint();
    }
  }

  async function loadHelp() {
    try {
      const r = await fetch('/ferro/help/wizard-help.json', { credentials: 'same-origin', cache: 'no-store' });
      if (r.ok) { const j = await r.json(); if (j && typeof j === 'object') HELP = j; }
    } catch (_) {}
  }

  await Promise.all([loadCurrent(), loadHelp()]);
  paint();
  return wrap;
}

export const renderView = renderSetupWizardView;
