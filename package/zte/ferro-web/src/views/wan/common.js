// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Shared WAN Helpers, Validators, SFP Catalog & Wide Dial-Log Drawer

import {
  h, clearEl, copyText, renderAlert, renderBadge, renderButton, renderPasswordToggle,
} from '../../lib/ui-kit.js';

export { clearEl };

export const WAN_WRITE_TIMEOUT_MS = 60000;
export const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
export const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;

export const SFP_CORE_MODES = [
  ['eth', 'RJ45 2.5G 电口（默认）'],
  ['auto', '自动识别 SFP 光口（推荐）'],
  ['sfp', '强制 SFP 2.5G · 2500BASE-X'],
];

export const SFP_EXPERT_MODES = [
  ['hsgmii', 'SFP 2.5G · HSGMII'],
  ['hsgmii_an', 'SFP 2.5G · HSGMII 自协商'],
  ['2500x_an', 'SFP 2.5G · 2500BASE-X 自协商'],
  ['sfp1g', 'SFP 1G · 1000BASE-X'],
  ['1000x_an', 'SFP 1G · 1000BASE-X 自协商'],
  ['sgmii1g', 'SFP 1G · SGMII 电口模块'],
  ['sgmii1g_an', 'SFP 1G · SGMII 自协商'],
  ['usxgmii', 'USXGMII 自协商'],
  ['usxgmii_noan', 'USXGMII 无自协商'],
];

export const ALL_SFP_MODES = [...SFP_CORE_MODES, ...SFP_EXPERT_MODES];

export const mkIn = (val, ph, dis, extra = {}) => {
  const el = h('input', { class: 'input mono', value: val ?? '', placeholder: ph, disabled: dis, ...extra });
  el.value = String(val ?? '');
  return el;
};

export const mkHead = (title, badge, right) => h(
  'div',
  { class: 'spread', style: { width: '100%' } },
  badge ? h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, title), badge) : h('h3', null, title),
  right || null
);

export const mkChoice = (sel, dis, onClick, title, desc, rightBadge, left = null) => h(
  'button',
  { type: 'button', disabled: dis, onClick, class: `forge-opt iface-choice${sel ? ' is-on' : ''}`, 'aria-pressed': String(sel) },
  left,
  h('div', { style: { flex: '1', minWidth: '0', textAlign: 'left' } },
    h('div', { style: { fontSize: '13.5px', fontWeight: '620' } }, title),
    desc ? h('div', { class: 'hint', style: { marginTop: '2px' } }, desc) : null),
  sel && rightBadge ? renderBadge('info', rightBadge) : null
);

export function mkSecret(has, ph, dis) {
  const input = h('input', {
    class: 'input mono', type: 'password', style: { flex: '1', minWidth: '0' },
    placeholder: has ? '已设置（留空保持不变）' : ph, disabled: dis,
  });
  const clearChk = h('input', { type: 'checkbox', disabled: dis });
  clearChk.addEventListener('change', () => {
    if (clearChk.checked) input.value = '';
    input.disabled = dis || clearChk.checked;
  });
  return {
    input, clearChk,
    node: h('div', { class: 'stack', style: { gap: '6px' } },
      h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, input, renderPasswordToggle(input, 'btn btn-sm')),
      h('div', { class: 'spread', style: { gap: '8px' } },
        renderBadge(has ? 'ok' : 'muted', has ? '已设置' : '未设置'),
        has ? h('label', { class: 'hint', style: { display: 'inline-flex', alignItems: 'center', gap: '5px' } }, clearChk, '清空已保存值') : null)),
  };
}

export function mkActionFoot(ctx, { label, busyLabel = '保存中…', cls = 'btn btn-primary', dis = false, errHost, errTitle = '操作失败', run }) {
  const btn = h('button', {
    type: 'button', class: cls, disabled: dis,
    onClick: async () => {
      if (errHost) clearEl(errHost);
      btn.disabled = true; btn.textContent = busyLabel;
      try {
        if ((await run()) === false) { btn.disabled = dis; btn.textContent = label; }
      } catch (err) {
        if (errHost) errHost.appendChild(renderErrorBox(errTitle, err));
        else ctx.store.toast(`${errTitle}：${err?.message || err}`, 'danger');
        btn.disabled = dis; btn.textContent = label;
      }
    },
  }, label);
  return h('div', { class: 'row' }, renderButton('取消', '', () => ctx.store.closeModal()), btn);
}

export function renderErrorBox(title, err, onRetry = null) {
  const msg = String(err?.message || err || '请求失败');
  if (typeof onRetry !== 'function') return renderAlert('danger', title, msg);
  return h('div', { class: 'alert alert-danger' },
    h('div', { class: 'spread', style: { gap: '10px' } },
      h('div', null, h('strong', { class: 'alert-title' }, title), h('div', { class: 'alert-body' }, msg)),
      renderButton('重试', 'btn-sm btn-danger', onRetry)));
}

export function normMac(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  return /^[0-9a-fA-F]{12}$/.test(s)
    ? s.toUpperCase().match(/.{2}/g).join(':')
    : s.replace(/-/g, ':').toUpperCase();
}

export function validUnicastMac(mac) {
  if (!mac) return true;
  if (!MAC_RE.test(mac)) return false;
  const hex = mac.replace(/:/g, '');
  return !/^0{12}$/.test(hex) && (parseInt(hex.slice(0, 2), 16) & 1) === 0;
}

export function isValidIpv4OrCidr(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  const i = s.indexOf('/');
  if (i < 0) return IPV4_RE.test(s);
  const p = s.slice(i + 1);
  return IPV4_RE.test(s.slice(0, i)) && /^\d{1,2}$/.test(p) && Number(p) <= 32;
}

export const parseList = (v) => (
  Array.isArray(v) ? v.map((x) => String(x || '').trim()).filter(Boolean)
    : typeof v === 'string' ? v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean) : []
);

export const fmtList = (v) => (Array.isArray(v) ? parseList(v).join(', ') : String(v || '').trim());

export const inRange = (v, lo, hi) => v !== '' && v != null && Number.isInteger(Number(v)) && Number(v) >= lo && Number(v) <= hi;

export function fmtIpv4(ip, mask) {
  if (!ip) return '';
  if (String(ip).includes('/')) return String(ip);
  if (mask && IPV4_RE.test(mask)) {
    let bits = 0, zero = false, ok = true;
    for (const o of mask.split('.').map(Number)) {
      for (let i = 7; i >= 0; i -= 1) {
        if ((o >> i) & 1) { if (zero) ok = false; bits += 1; } else zero = true;
      }
    }
    if (ok) return `${ip}/${bits}`;
  }
  return mask ? `${ip} (${mask})` : String(ip);
}

export function isDialWanLine(item) {
  const name = String(item?.logical_wan_id || item?.iface || item?.name || '').trim().toLowerCase();
  const proto = String(item?.proto || '').trim().toLowerCase();
  return Boolean(name && name.startsWith('wan') && name !== 'wan_bridge' && name !== 'wan6' && !name.endsWith('_6') && proto !== 'dhcpv6' && proto !== 'none');
}

const DIAL_ERR = {
  PEER_NOT_RESPONDING: '运营商宽带服务器无响应',
  LOST_CARRIER: '物理链路中断',
  DEVICE_CLAIM_FAILED: '物理口被其他接口占用',
  NOT_FOUND: '接口尚未注册',
  AUTH_FAILED: '宽带账号或密码错误',
  USER_REQUEST: '链路已手动断开',
  NO_DEVICE: '底层物理口未就绪',
  CONNECT_FAILED: '拨号建链失败',
  PEER_DEAD: '保活超时断线',
  TIMEOUT: '拨号协商超时',
  PROTOCOL_NOT_SUPPORTED: '未启用该拨号协议',
};

export function parseErrors(raw) {
  const out = [];
  for (const item of Array.isArray(raw) ? raw : [raw]) {
    if (!item) continue;
    const code = String(typeof item === 'string' ? item : item?.code || item?.error || item?.message || '').trim();
    if (!code) continue;
    const label = Object.hasOwn(DIAL_ERR, code) ? DIAL_ERR[code] : (item.message || code);
    const detail = item.subsystem ? `${code} [${item.subsystem}]` : code;
    out.push({ code, text: label === code ? detail : `${label} (${detail})`, label });
  }
  return out;
}

export function openConfirmModal(ctx, { title, summary, detail = '', confirmLabel = '确认执行', danger = true, onConfirm, onCancel = null }) {
  const okBtn = renderButton(confirmLabel, danger ? 'btn-danger' : 'btn-primary', async () => {
    okBtn.disabled = true;
    ctx.store.closeModal();
    if (onConfirm) await onConfirm();
  });
  ctx.store.openModal(
    title,
    renderAlert(danger ? 'danger' : 'warn', summary, detail),
    h('div', { class: 'row' }, renderButton('取消', '', () => { ctx.store.closeModal(); if (onCancel) onCancel(); }), okBtn)
  );
}

function extractDialLines(res) {
  if (!res) return [];
  if (Array.isArray(res.lines)) return res.lines.map(String);
  if (Array.isArray(res.logs)) return res.logs.map(String);
  if (Array.isArray(res.entries)) {
    return res.entries.map((e) => (typeof e === 'string' ? e : [e.ts || e.time, e.tag || e.daemon, e.message || e.text].filter(Boolean).join(' ')));
  }
  const t = res.log || res.output || res.text || '';
  return typeof t === 'string' && t ? t.split(/\r?\n/).filter((l) => l.trim()) : [];
}

export function openDialLogModal(ctx, ifaceName = '') {
  const clean = String(ifaceName || '').trim();
  const url = `/api/wan/dial-log${clean ? `?interface=${encodeURIComponent(clean)}` : ''}`;
  let all = [], onlyErr = false, loading = true, err = null;

  const badge = renderBadge('muted', '读取中…');
  const host = h('div', null);
  const search = mkIn('', '筛选（pppd / AUTH / PADT / IP）', false, { style: { height: '34px' }, onInput: draw });
  const allB = h('button', { type: 'button', class: 'subtab active' }, '全部');
  const errB = h('button', { type: 'button', class: 'subtab' }, '仅异常');
  const refB = renderButton('刷新', 'btn-sm', () => load());

  const isErr = (l) => /error|fail|auth_failed|timeout|terminated|padt|refused|no response|lost carrier|denied/i.test(l);
  const isOk = (l) => /local\s+ip|remote\s+ip|authentication succeeded|connected|interface .* is now up|primary dns/i.test(l);
  const filtered = () => {
    const kw = search.value.trim().toLowerCase();
    return all.filter((l) => (!onlyErr || isErr(l)) && (!kw || l.toLowerCase().includes(kw)));
  };

  for (const b of [allB, errB]) {
    b.addEventListener('click', () => {
      onlyErr = b === errB;
      allB.className = `subtab${!onlyErr ? ' active' : ''}`;
      errB.className = `subtab${onlyErr ? ' active' : ''}`;
      draw();
    });
  }

  function draw() {
    clearEl(host);
    if (loading) { badge.textContent = '读取中…'; host.appendChild(h('div', { class: 'empty-box' }, '正在采集拨号日志…')); return; }
    if (err) { badge.textContent = '失败'; host.appendChild(renderErrorBox('无法读取拨号日志', err, load)); return; }
    const items = filtered();
    badge.textContent = `${items.length}/${all.length} 行`;
    if (!items.length) {
      host.appendChild(renderAlert('info', all.length ? '无匹配行' : '暂无拨号记录', all.length ? '请清空筛选关键词。' : '近期尚无 pppd / netifd 事件。'));
      return;
    }
    host.appendChild(h('pre', { class: 'code-block', style: { maxHeight: 'calc(100vh - 240px)', fontSize: '12px', lineHeight: '1.6' } },
      ...items.map((l) => h('div', { style: { color: isErr(l) ? 'var(--red)' : isOk(l) ? 'var(--green)' : 'var(--ink)', wordBreak: 'break-word' } }, l))));
  }

  async function load() {
    loading = true; err = null; refB.disabled = true; draw();
    try {
      const res = await ctx.api.get(url);
      if (res?.ok === false) throw new Error(res.message || res.error || '无有效日志');
      all = extractDialLines(res);
    } catch (e) { err = e; }
    finally { loading = false; refB.disabled = false; draw(); }
  }

  const root = h('div', { class: 'stack', style: { gap: '12px' } },
    h('div', { class: 'spread', style: { gap: '8px' } },
      h('div', { class: 'subtabs' }, allB, errB),
      h('div', { class: 'row', style: { gap: '6px' } }, badge, renderButton('复制', 'btn-sm', () => copyText(ctx, filtered().join('\n'), '日志已复制')), refB)),
    search, host);

  ctx.store.openDrawer(clean ? `拨号日志 · ${clean.toUpperCase()}` : '宽带拨号日志', root, { subtitle: 'pppd / netifd 连接事件（已脱敏）', wide: true });
  return load();
}
