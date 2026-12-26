// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Unified Wi-Fi 7 MLO Settings — Single Merged Shared Form + Side-by-Side Physical RF Panels

import {
  h,
  clearEl,
  isUserBusyIn,
  renderPasswordToggle,
  renderSelect,
  renderSwitchRow,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
} from '../../lib/ui-kit.js';
import { instrument } from '../../lib/workbench.js';

const COUNTRY_OPTIONS = [
  ['CN', 'CN · 中国大陆'],
  ['HK', 'HK · 中国香港'],
  ['US', 'US · 美国'],
  ['JP', 'JP · 日本'],
  ['DE', 'DE · 德国'],
  ['GB', 'GB · 英国'],
  ['SG', 'SG · 新加坡'],
  ['TW', 'TW · 中国台湾'],
  ['AU', 'AU · 澳大利亚'],
];
const HTMODE_2G = [
  ['EHT40', 'Wi-Fi 7 · 40 MHz (EHT40)'],
  ['EHT20', 'Wi-Fi 7 · 20 MHz (EHT20)'],
  ['HE40', 'Wi-Fi 6 · 40 MHz (HE40)'],
  ['HE20', 'Wi-Fi 6 · 20 MHz (HE20)'],
  ['HT40', 'Wi-Fi 4 · 40 MHz (HT40)'],
  ['HT20', 'Wi-Fi 4 · 20 MHz (HT20)'],
];
const HTMODE_5G = [
  ['EHT160', 'Wi-Fi 7 · 160 MHz (EHT160)'],
  ['EHT80', 'Wi-Fi 7 · 80 MHz (EHT80)'],
  ['EHT40', 'Wi-Fi 7 · 40 MHz (EHT40)'],
  ['EHT20', 'Wi-Fi 7 · 20 MHz (EHT20)'],
  ['HE160', 'Wi-Fi 6 · 160 MHz (HE160)'],
  ['HE80', 'Wi-Fi 6 · 80 MHz (HE80)'],
  ['HE40', 'Wi-Fi 6 · 40 MHz (HE40)'],
  ['VHT80', 'Wi-Fi 5 · 80 MHz (VHT80)'],
];
const MLO_HTMODE_2G = HTMODE_2G.filter(([v]) => v.startsWith('EHT'));
const MLO_HTMODE_5G = HTMODE_5G.filter(([v]) => v.startsWith('EHT'));
const TXPOWER_OPTIONS = [
  ['auto', '自动增强满功 (Auto)'],
  ['23', '23 dBm (高功率)'],
  ['20', '20 dBm (标准满功)'],
  ['17', '17 dBm (均衡覆盖)'],
  ['14', '14 dBm (卧室节能)'],
  ['10', '10 dBm (近距低干扰)'],
  ['custom', '自定义功率 (dBm)…'],
];
const ENC_OPTIONS = [
  ['sae', 'WPA3-SAE（推荐 · Wi-Fi 7）'],
  ['sae-compat', 'WPA2 / WPA3 兼容模式（Wi-Fi 7 RSN Override）'],
  ['sae-mixed', 'WPA2 / WPA3 混合（传统终端兼容）'],
  ['psk2', 'WPA2-PSK（智能家居兼容）'],
  ['none', '开放无密码（不加密）'],
];
const MLO_ENC_OPTIONS = [
  ['sae-compat', 'WPA2/WPA3 兼容模式 (RSN Override 2，推荐)'],
  ['sae', '纯 WPA3-SAE'],
];
const ENC_SHORT = {
  sae: 'WPA3-SAE',
  'sae-compat': 'WPA2/WPA3 兼容 (RSN Override)',
  'sae-mixed': 'WPA2/WPA3 混合',
  psk2: 'WPA2-PSK',
  'psk-mixed': 'WPA/WPA2 混合',
  psk: 'WPA-PSK',
  owe: 'OWE 增强开放',
  none: '开放无密码',
};
const CH_5G_160 = [36, 40, 44, 48, 52, 56, 60, 64];
const CH_5G_80_40 = [36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161];
const CH_5G_20 = [36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165];

const dot = (t) => h('span', { class: `status-dot ${t ? `is-${t}` : ''}`.trim() });
const fld = (l, el) => h('div', { class: 'field' }, h('label', null, l), el);
const row = (gap, ...ch) => h('div', { class: 'row', style: { gap: `${gap}px`, flexWrap: 'wrap' } }, ...ch);
const pwdWrap = (inp, eye) => h('div', { style: { display: 'flex', gap: '8px', alignItems: 'center', width: '100%' } }, inp, eye);
const utf8Len = (s) => (typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(String(s)).length : String(s).length);
const widthOf = (ht) => Number(String(ht || '').match(/(\d{2,3})$/)?.[1] || 80);
const buildSel = (opts, cur, dis = false, extra = null) =>
  renderSelect(opts, String(cur ?? '') || opts[0]?.[0] || '', { disabled: dis }, extra);

function setOpts(sel, opts, val) {
  clearEl(sel);
  for (const [v, l] of opts) sel.appendChild(h('option', { value: String(v), selected: String(v) === String(val) }, l));
  sel.value = String(val);
}

// Fixed-only 2.4G channels (ZERO 'auto' — prevents MT7993 single-wiphy ACS -EBUSY)
function ch2gOpts(country) {
  const max = country === 'US' || country === 'TW' ? 11 : 13;
  return Array.from({ length: max }, (_, i) => {
    const n = i + 1;
    const rec = n === 1 || n === 6 || n === 11 ? ' · 推荐' : '';
    return [String(n), `信道 ${n} (${2407 + n * 5} MHz${rec})`];
  });
}

// Fixed-only 5G channels constrained by width & country
function ch5gOpts(htmode, country = 'CN') {
  const w = widthOf(htmode);
  const cc = String(country || 'CN').toUpperCase();
  const base = w >= 160 ? CH_5G_160 : w <= 20 ? CH_5G_20 : CH_5G_80_40;
  const nums = cc === 'JP' ? base.filter((n) => n < 149) : base;
  return nums.map((n) => {
    const dfs = n >= 52 && n <= 64;
    const rec = w >= 160 || cc === 'JP' ? n === 36 : n === 36 || n === 149;
    return [String(n), `信道 ${n} (${5000 + n * 5} MHz${dfs ? ' · DFS' : rec ? ' · 推荐' : ''})`];
  });
}

function fix2gCh(raw, country) {
  const opts = ch2gOpts(country);
  const s = String(raw || '').trim();
  if (opts.some(([v]) => v === s)) return { value: s, adjusted: false, reason: '' };
  if (!s || s === 'auto' || s === '0') {
    return { value: '6', adjusted: true, reason: '双频单芯片须使用固定信道，已自动预选最优信道 6。' };
  }
  const fb = Number(s) > 11 ? '11' : '6';
  return { value: fb, adjusted: true, reason: `${country} 地区不支持 2.4G 信道 ${s}，已调整为信道 ${fb}。` };
}

function fix5gCh(raw, htmode, country = 'CN') {
  const w = widthOf(htmode);
  const cc = String(country || 'CN').toUpperCase();
  const opts = ch5gOpts(htmode, cc);
  const s = String(raw || '').trim();
  if (opts.some(([v]) => v === s)) {
    const n = Number(s);
    const reason =
      w >= 160
        ? '160 MHz 超宽频跨越 52–64 频段，生效需约 60 秒雷达避让检测。'
        : n >= 52 && n <= 64
          ? '所选为雷达避让信道 (DFS)，生效需约 60 秒安静检测。'
          : '';
    return { value: s, adjusted: false, reason };
  }
  const fb = w >= 160 || cc === 'JP' ? '36' : '149';
  const reason =
    !s || s === 'auto' || s === '0'
      ? `双频单芯片须使用固定信道，已自动预选信道 ${fb}。`
      : cc === 'JP' && Number(s) >= 149
        ? `JP 地区不支持 5G 信道 ${s}，已调整为信道 ${fb}。`
        : w >= 160
          ? `160 MHz 频宽不支持信道 ${s}，已自动调整至信道 36（含 60 秒雷达避让检测）。`
          : `${w} MHz 频宽不支持信道 ${s}，已调整至固定信道 ${fb}。`;
  return { value: fb, adjusted: true, reason };
}

const normBand = (raw) => {
  const s = String(raw || '').trim().toLowerCase();
  if (s === '2g' || s === '2.4g' || s === '2.4ghz') return '2g';
  if (s === '5g' || s === '5ghz') return '5g';
  return '';
};

export function resolveRadios(radios) {
  const list = Array.isArray(radios) ? radios : [];
  const radio2g = list.find((r) => normBand(r?.band) === '2g') || list.find((r) => !normBand(r?.band) && r?.name === 'radio0') || null;
  const radio5g = list.find((r) => normBand(r?.band) === '5g') || list.find((r) => r !== radio2g && !normBand(r?.band) && r?.name === 'radio1') || null;
  return { radio2g, radio5g, radioMap: { r2g: radio2g?.name || '', r5g: radio5g?.name || '' } };
}

export function bandOf(item, rm = {}) {
  const dev = String(item?.device || '').trim();
  const role = String(item?.role || '').trim().toLowerCase();
  if (item?.mlo || item?.mld || dev.includes(',') || role === 'mlo' || role === 'third_party_mlo') return 'mlo';
  const explicitBand = normBand(item?.band);
  if (explicitBand) return explicitBand;
  if (rm?.r5g && dev === rm.r5g) return '5g';
  if (rm?.r2g && dev === rm.r2g) return '2g';
  if (dev.toLowerCase().includes('5g')) return '5g';
  if (dev.toLowerCase().includes('2g')) return '2g';
  return '2g';
}
const devOf = (k, rm) => (k === 'mlo' ? [rm.r2g || 'radio0', rm.r5g || 'radio1'].join(',') : k === '5g' ? (rm.r5g || 'radio1') : (rm.r2g || 'radio0'));
const bandBadge = (it, rm) => {
  const k = bandOf(it, rm);
  return renderBadge(k === '2g' ? 'ok' : 'info', k === 'mlo' ? '2.4G + 5G (MLO)' : k === '5g' ? '5 GHz' : '2.4 GHz');
};
const secRef = (it) => String(it?.uci_section || it?.section || it?.name || '').trim();
const isManagedMloRef = (it) => [it?.section, it?.uci_section, it?.name].some((v) => String(v || '').trim().toLowerCase() === 'zte_wifi7_mlo');
const isThirdPartyMloItem = (it, radioMap = {}) => {
  if (!it) return false;
  if (String(it.role || '').trim().toLowerCase() === 'third_party_mlo') return true;
  const multi = bandOf(it, radioMap) === 'mlo' || Boolean(it.mlo || it.mld || String(it.device || '').includes(','));
  return multi && !isManagedMloRef(it) && it.managed !== true;
};
const isZmeshAp = (it) => /^zmesh_ap_/i.test(secRef(it));
const isZmeshExt = (it) => /^zmesh_ext/i.test(secRef(it));
const isDefaultRadio = (it) => /^default_radio/i.test(secRef(it));
const matchesRef = (it, ref) => {
  const target = String(ref || '').trim();
  return Boolean(target && [secRef(it), it?.section, it?.uci_section, it?.name].some((v) => String(v || '').trim() === target));
};
const isNonPrimary = (it) => {
  const role = String(it?.role || '').trim().toLowerCase();
  if (role === 'third_party_mlo') return true;
  if (it?.is_primary === true || role === 'primary' || role === 'mlo' || isManagedMloRef(it) || it?.managed === true) return false;
  if (it?.readonly === true) return true;
  if (role === 'guest' || role === 'iot' || role === 'extra' || role === 'backhaul') return true;
  if (it?.is_primary === false) return true;
  const ref = secRef(it).toLowerCase();
  return Boolean(
    it?.isolate ||
    it?.network === 'guest' ||
    it?.network === 'iot' ||
    /(?:^|_)iot(?:_|$)|(?:^|_)guest(?:_|$)|(?:^|_)ext(?:_|$)|backhaul|^zmesh_ext/i.test(ref)
  );
};

function pickActiveFirst(list) {
  return (
    list.find((s) => !s.disabled && s.ap_enabled === true && isZmeshAp(s)) ||
    list.find((s) => !s.disabled && s.ap_enabled === true && isDefaultRadio(s)) ||
    list.find((s) => !s.disabled && s.ap_enabled === true) ||
    list.find((s) => !s.disabled && isZmeshAp(s)) ||
    list.find((s) => !s.disabled && isDefaultRadio(s)) ||
    list.find((s) => !s.disabled) ||
    list[0] ||
    null
  );
}

export function pickPrimarySsid(ssids, radioMap, band, mlo = null) {
  const list = (Array.isArray(ssids) ? ssids : []).filter((s) => bandOf(s, radioMap) === band);
  const hint = band === '5g' ? mlo?.primary_5g : mlo?.primary_2g;
  if (hint) {
    const byHint = list.find((s) => matchesRef(s, hint));
    if (byHint) return byHint;
  }
  const byFlag = list.filter((s) => s?.is_primary === true || String(s?.role || '').toLowerCase() === 'primary');
  if (byFlag.length) return pickActiveFirst(byFlag);
  const fallback = list.filter((s) => !isNonPrimary(s));
  return pickActiveFirst(fallback);
}

export function pickPrimaryMlo(_ssids, mloIfaces) {
  const list = (Array.isArray(mloIfaces) ? mloIfaces : []).filter(
    (s) => s && isManagedMloRef(s) && s.managed !== false && String(s.role || '').trim().toLowerCase() !== 'third_party_mlo'
  );
  return list.length ? pickActiveFirst(list) : null;
}

const fmtLive = (r) => {
  if (!r) return '未检出射频';
  const ch = r.active_channel && r.active_channel !== 'auto' ? `CH ${r.active_channel}` : r.channel && r.channel !== 'auto' ? `CH ${r.channel}` : '待定信道';
  return `${ch} · ${r.active_width_mhz ? `${r.active_width_mhz} MHz` : r.htmode || '--'}`;
};

export function resolveMlo(mlo, mloIfaces = []) {
  const hasStatus = Boolean(mlo && typeof mlo === 'object' && Object.keys(mlo).length > 0);
  const managed = mlo?.managed === true;
  const configured = Boolean(mlo?.configured);
  const active = Boolean(mlo?.active);
  const opPhase = String(mlo?.op_phase || '').trim().toLowerCase();
  const opTarget = String(mlo?.op_target || '').trim().toLowerCase();
  const opResult = String(mlo?.op_result || '').trim();
  const pending = mlo?.pending === true || opPhase === 'pending';
  const lastError = String(mlo?.last_error || '').trim();
  const warning = String(mlo?.warning || '').trim();
  const reason = String(mlo?.reason || '').trim();
  const restoreMode = String(mlo?.restore_mode || 'none').trim().toLowerCase() || 'none';
  const snapshotAvailable = typeof mlo?.snapshot_available === 'boolean' ? mlo.snapshot_available : restoreMode === 'snapshot';
  const credentialsChanged = mlo?.credentials_changed === true;
  const hasRequiredConfirmationsField = Array.isArray(mlo?.required_confirmations);
  const requiredConfirmations = hasRequiredConfirmationsField
    ? mlo.required_confirmations.map((x) => String(x || '').trim()).filter(Boolean)
    : [];
  const operationId = String(mlo?.operation_id || '').trim();
  const thirdParty = !managed && (configured || active || (Array.isArray(mloIfaces) && mloIfaces.length > 0));
  const canEnable = hasStatus && typeof mlo.can_enable === 'boolean' ? mlo.can_enable && !pending : false;
  const canDisable = hasStatus && typeof mlo.can_disable === 'boolean' ? mlo.can_disable && !pending : false;
  const links = mlo?.links != null && !Number.isNaN(Number(mlo.links)) ? Number(mlo.links) : active ? 2 : 0;
  const max = Math.max(2, Number(mlo?.max_links || mlo?.total_links || 2));

  const [tone, badgeText] = pending ? ['info', '正在切换中…']
    : managed ? (active && links >= 2 ? [lastError || warning ? 'warn' : 'ok', `MLO 双频合一已启用 · ${mlo?.ifname || 'zte-mld0'}`]
      : links === 1 ? ['warn', `单链路运行 (${links}/${max})`]
        : [lastError ? 'danger' : 'warn', `待就绪 (${links}/${max})`])
      : thirdParty ? ['warn', '非受管 MLD']
        : !hasStatus ? ['muted', '状态未获取']
          : (canEnable || requiredConfirmations.length > 0) ? ['muted', '独立分频模式']
            : lastError ? ['danger', '切换失败']
              : ['warn', '暂不可开启'];

  return {
    hasStatus, managed, thirdParty, configured, active, pending, supported: mlo?.supported === true,
    canEnable, canDisable, restoreMode, snapshotAvailable, credentialsChanged,
    requiredConfirmations, hasRequiredConfirmationsField,
    operationId, opTarget, opPhase, opResult, warning,
    links, max, lastError, reason, tone, badgeText,
  };
}

export function evaluateMloPoll({ expectMlo, res, ssidsRes = null, ssidFailed = false, expectedOpId = '' }) {
  const m = res?.wifi7_live?.mlo;
  if (!m || typeof m !== 'object' || !Object.keys(m).length) {
    return { done: true, ok: false, pending: false, status: 'unknown', error: '缺少 wifi7_live 状态，无法确认 MLO 切换结果' };
  }
  const liveOpId = String(m.operation_id || '').trim();
  const expId = String(expectedOpId || '').trim();
  if (expId && liveOpId !== expId) return { done: false, ok: false, pending: true, status: 'pending' };

  const phase = String(m.op_phase || '').trim().toLowerCase();
  const result = String(m.op_result || '').trim().toLowerCase();
  if (m.pending === true || phase === 'pending') return { done: false, ok: false, pending: true, status: 'pending' };

  const lastError = String(m.last_error || '').trim();
  if (lastError || phase === 'failed' || result === 'failed') {
    return { done: true, ok: false, pending: false, status: 'failed', error: lastError || String(m.reason || 'MLO 切换失败') };
  }

  const links = Number(m.links || 0);
  const checkEnabled = () => (m.managed === true && m.configured === true && m.active === true && links >= 2
    ? { done: true, ok: true, pending: false, status: 'ok' }
    : { done: true, ok: false, pending: false, status: 'failed', error: String(m.reason || `MLO 开启未就绪（active=${Boolean(m.active)}, links=${links}）`) });

  const checkDisabled = () => {
    if (m.managed === true || m.configured === true || m.active === true) {
      return { done: true, ok: false, pending: false, status: 'failed', error: String(m.reason || 'MLO 关闭后受管 MLD 仍在配置或运行中') };
    }
    if (ssidFailed || !Array.isArray(ssidsRes?.ssids)) {
      return { done: true, ok: false, pending: false, status: 'unknown', error: '无法读取热点列表，无法确认普通 2.4G / 5G 主热点已恢复' };
    }
    const { radioMap } = resolveRadios(res?.radios);
    const hasAp = (band, hint) => {
      const hSec = String(hint || '').trim();
      const ap = hSec
        ? ssidsRes.ssids.find((s) => bandOf(s, radioMap) === band && String(s?.uci_section || s?.section || '').trim() === hSec)
        : null;
      return Boolean(ap && !ap.disabled && ap.ap_enabled === true);
    };
    if (!String(m.primary_2g || '').trim() || !String(m.primary_5g || '').trim()) {
      return { done: true, ok: false, pending: false, status: 'unknown', error: '缺少主热点 section 标识 (primary_2g / primary_5g)，无法确认普通双频主热点已恢复' };
    }
    return hasAp('2g', m.primary_2g) && hasAp('5g', m.primary_5g)
      ? { done: true, ok: true, pending: false, status: 'ok' }
      : { done: true, ok: false, pending: false, status: 'failed', error: String(m.reason || 'MLO 已关闭，但普通 2.4G / 5G 主热点尚未全部就绪') };
  };

  if (expectMlo === true) return checkEnabled();
  if (expectMlo === false) return checkDisabled();
  if (m.managed === true && m.configured === true && m.active === true && links >= 2) return { done: true, ok: true, pending: false, status: 'ok' };
  if (m.managed === false && m.configured === false && m.active === false) return checkDisabled();
  return { done: true, ok: false, pending: false, status: 'unknown', error: String(m.reason || 'MLO 切换已结束，但当前状态仍需确认') };
}

function resolveMru(mruLive) {
  const m = mruLive?.mru || null;
  if (!m) return { supported: true, on: false, tone: 'muted', badgeText: '按需开启', reason: '宽频信道遇邻道干扰时自动绕开受扰子载波。' };
  const sup = m.supported !== false;
  const cfg = Boolean(m.configured);
  if (!sup) return { supported: false, on: false, tone: 'muted', badgeText: '不可用', reason: m.reason || '需先在 5G 频段启用 Wi-Fi 7 协议。' };
  if (m.pending) return { supported: true, on: cfg, tone: 'warn', badgeText: '待生效', reason: m.reason || '无线配置应用后生效。' };
  if (m.active === true) return { supported: true, on: true, tone: 'ok', badgeText: '已启用', reason: m.reason || '5G 宽频自动抗干扰已激活。' };
  if (m.active === false) return { supported: true, on: cfg, tone: cfg ? 'warn' : 'muted', badgeText: cfg ? '待激活' : '已关闭', reason: m.reason || '宽频自动打孔抗干扰已关闭。' };
  return { supported: true, on: cfg, tone: cfg ? 'warn' : 'muted', badgeText: cfg ? '待确认' : '默认', reason: m.reason || '沿用系统默认宽频抗干扰策略。' };
}

function buildTxPower(raw, dis) {
  const clean = String(raw ?? 'auto').trim() || 'auto';
  const preset = TXPOWER_OPTIONS.some(([v]) => v === clean && v !== 'custom');
  const sel = buildSel(TXPOWER_OPTIONS, preset ? clean : 'custom', dis);
  const customIn = h('input', { class: 'input mono', type: 'number', min: 1, max: 30, disabled: dis, placeholder: '1–30 dBm', value: preset ? '' : clean });
  const customWrap = h('div', { class: 'field', style: { display: preset ? 'none' : 'flex' } }, h('label', null, '自定义功率 (dBm)'), customIn);
  sel.addEventListener('change', () => { customWrap.style.display = sel.value === 'custom' ? 'flex' : 'none'; });
  return {
    sel,
    customWrap,
    read() {
      if (sel.value !== 'custom') return { ok: true, value: sel.value || 'auto' };
      const n = Number(customIn.value);
      return Number.isFinite(n) && n >= 1 && n <= 30 ? { ok: true, value: String(Math.round(n)) } : { ok: false, error: '自定义功率需为 1–30 dBm 整数' };
    },
  };
}

function openExtraModal(ctx, { mode, item = null, radioMap, isReplay, onDone }) {
  const isEdit = mode === 'edit' && item;
  if (isEdit && (item.readonly === true || isThirdPartyMloItem(item, radioMap) || bandOf(item, radioMap) === 'mlo')) {
    ctx.store.toast('只读或 MLD 接口禁止通过通用热点编辑器修改', 'warn');
    return;
  }
  let tpl = isEdit ? (item.isolate ? 'guest' : 'standard') : 'guest';
  const ssidIn = h('input', { class: 'input', type: 'text', maxlength: 32, disabled: isReplay, placeholder: '1–32 字节名称', value: isEdit ? item.ssid || '' : 'FerroOS-Guest' });
  const bandOpts = [['2g', `2.4 GHz (${radioMap.r2g} · 智能家居兼容)`], ['5g', `5 GHz (${radioMap.r5g} · 高速频段)`]];
  const bInit = isEdit ? bandOf(item, radioMap) : '2g';
  const bandSel = buildSel(bandOpts, bandOpts.some(([v]) => v === bInit) ? bInit : '2g', isReplay);
  const encSel = buildSel(ENC_OPTIONS, isEdit ? String(item.encryption || 'none') : 'sae-mixed', isReplay, (v) => ENC_SHORT[v] || v);
  const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay, style: { flex: '1 1 0', minWidth: 0 }, placeholder: isEdit && item.has_key ? '留空保持原密码不变' : '8–63 字节无线密码' });
  const pwdLbl = h('label', null, '无线密码');
  const pwdF = h('div', { class: 'field' }, pwdLbl, pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
  const openW = renderAlert('warn', '开放无密码网络', '周边设备无需密码即可接入，建议同时开启下方无线终端隔离。');
  const hidC = h('input', { type: 'checkbox', checked: Boolean(isEdit && item.hidden), disabled: isReplay });
  const isoC = h('input', { type: 'checkbox', checked: Boolean(isEdit ? item.isolate : true), disabled: isReplay });
  const enC = h('input', { type: 'checkbox', checked: isEdit ? !item.disabled : true, disabled: isReplay });

  const syncEnc = () => {
    const open = encSel.value === 'none' || encSel.value === 'owe';
    pwdF.style.display = open ? 'none' : 'flex';
    openW.style.display = encSel.value === 'none' ? 'block' : 'none';
    pwdLbl.textContent = !open && (!isEdit || !item.has_key) ? '无线密码（必填 · 8–63 字节）' : '无线密码（留空保持不变）';
  };
  encSel.addEventListener('change', syncEnc);
  syncEnc();

  const tplWrap = h('div', { class: 'scenario-pills' });
  if (!isEdit) {
    const btns = [];
    for (const [id, lbl, fn] of [
      ['guest', '访客 Wi-Fi', () => { isoC.checked = true; bandSel.value = '2g'; encSel.value = 'sae-mixed'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-IoT') ssidIn.value = 'FerroOS-Guest'; }],
      ['iot', '智能家居专网 (2.4G WPA2)', () => { isoC.checked = false; bandSel.value = '2g'; encSel.value = 'psk2'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-Guest') ssidIn.value = 'FerroOS-IoT'; }],
      ['standard', '自定义附加网络', () => { isoC.checked = false; if (ssidIn.value === 'FerroOS-Guest' || ssidIn.value === 'FerroOS-IoT') ssidIn.value = ''; }],
    ]) {
      const b = h('button', { type: 'button', class: `scenario-pill ${tpl === id ? 'active' : ''}`.trim(), onClick: () => { tpl = id; btns.forEach((x) => { x.b.className = `scenario-pill ${x.id === tpl ? 'active' : ''}`.trim(); }); fn(); syncEnc(); } }, lbl);
      btns.push({ id, b });
      tplWrap.appendChild(b);
    }
  }

  const subB = h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay }, isEdit ? '保存更改' : '创建无线网络');
  subB.addEventListener('click', async () => {
    const ssid = ssidIn.value.trim();
    if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的无线名称', 'warn');
    const enc = encSel.value;
    const open = enc === 'none' || enc === 'owe';
    const key = pwdIn.value;
    if (!open && (!isEdit || !item.has_key) && !key) return ctx.store.toast('加密网络必须填写 8–63 字节密码', 'warn');
    if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('无线密码需在 8–63 字节之间', 'warn');

    const payload = {
      action: isEdit ? 'save' : 'create',
      ssid,
      device: devOf(bandSel.value, radioMap),
      band: bandSel.value,
      mlo: false,
      encryption: enc,
      hidden: hidC.checked,
      isolate: isoC.checked,
      guest: isoC.checked,
      network: isEdit ? item.network || 'lan' : 'lan',
      disabled: !enC.checked,
      enabled: enC.checked,
    };
    if (isEdit) {
      payload.section = secRef(item);
      payload.has_existing_key = Boolean(item.has_key);
      if (item.uci_section) payload.uci_section = item.uci_section;
      else payload.name = item.name;
    }
    if (!open && key) payload.key = key;

    subB.disabled = true;
    subB.textContent = isEdit ? '保存中…' : '创建中…';
    try {
      const res = await ctx.api.post('/api/wireless/ssids', payload, { timeoutMs: 60000 });
      if (res?.ok === false) throw new Error(res?.message || res?.error || '操作被拒绝');
      ctx.store.closeModal();
      ctx.store.toast(isEdit ? `已更新「${ssid}」` : `已创建「${ssid}」`, 'ok');
      if (onDone) await onDone();
    } catch (e) {
      ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
      subB.disabled = isReplay;
      subB.textContent = isEdit ? '保存更改' : '创建无线网络';
    }
  });

  ctx.store.openModal(
    isEdit ? `编辑无线网络 · ${item.ssid || item.name}` : '新建访客 / 智能家居独立 Wi-Fi',
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      !isEdit ? h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } }, h('span', { class: 'hint' }, '快捷模板'), tplWrap) : null,
      fld('无线名称 (SSID)', ssidIn),
      h('div', { class: 'grid-2' }, fld('工作频段', bandSel), fld('安全加密方式', encSel)),
      pwdF,
      openW,
      renderSwitchRow('隐藏无线网络名称', '不对外广播名称，需手动输入名称连接', hidC),
      renderSwitchRow('无线终端隔离', '禁止接入该热点的设备互相访问，保护内网隐私', isoC),
      renderSwitchRow('启用该无线网络', '关闭后保留配置并停止信号广播', enC)
    ),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), subB)
  );
}

function openDeleteModal(ctx, item, enabledCnt, radioMap, onDone) {
  if (!item.disabled && isZmeshAp(item)) {
    ctx.store.toast('Mesh 主用热点受保护，不可直接删除', 'warn');
    return;
  }
  const isActiveExt = !item.disabled && isZmeshExt(item);
  const delB = h('button', { type: 'button', class: 'btn btn-danger' }, '确认删除');
  delB.addEventListener('click', async () => {
    delB.disabled = true;
    delB.textContent = '删除中…';
    try {
      const res = await ctx.api.post(
        '/api/wireless/ssids',
        { action: 'delete', section: secRef(item), uci_section: item.uci_section || undefined, name: item.name, ssid: item.ssid || '' },
        { timeoutMs: 60000 }
      );
      if (res?.ok === false) throw new Error(res?.message || res?.error || '删除失败');
      ctx.store.closeModal();
      ctx.store.toast(`已删除「${item.ssid || item.name}」`, 'ok');
      if (onDone) await onDone();
    } catch (e) {
      ctx.store.toast(`删除失败：${e?.message || e}`, 'danger');
      delB.disabled = false;
      delB.textContent = '确认删除';
    }
  });
  ctx.store.openModal(
    isActiveExt ? '删除启用中的 Mesh 扩展网络' : '删除无线网络',
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      h('p', null, `确定删除无线网络「${item.ssid || item.name}」？当前已连设备将立即断开。`),
      row(8, h('span', { class: 'hint' }, '工作频段：'), bandBadge(item, radioMap)),
      isActiveExt
        ? renderAlert('warn', '启用中的 Mesh 扩展热点', `${secRef(item)} 由 Mesh 同步管理，删除后主路由及子节点将停止广播并断开已连设备。`)
        : null,
      !item.disabled && enabledCnt <= 1 ? renderAlert('warn', '最后一个启用中的热点', '删除后将无可用 Wi-Fi，请确认有线网口可管理。') : null
    ),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), delB)
  );
}

function openMloModal(ctx, { nextVal, has11r, mlo, mloState, primary2g, primary5g, onAccepted, onImmediate }) {
  const errHost = h('div', null);
  const alertHost = h('div', null);
  const extraHost = h('div', { class: 'stack', style: { gap: '10px' } });
  const reqSet = new Set(Array.isArray(mloState?.requiredConfirmations) ? mloState.requiredConfirmations : []);
  const enc2 = String(primary2g?.encryption || '').trim().toLowerCase();
  const enc5 = String(primary5g?.encryption || '').trim().toLowerCase();
  const bothPureSae = Boolean(primary2g && primary5g && enc2 === 'sae' && enc5 === 'sae');
  const show11rHint = nextVal && (Boolean(has11r) || reqSet.has('disable_80211r'));
  const credsDiffer = Boolean(
    primary2g && primary5g && (
      (primary2g.ssid && primary5g.ssid && primary2g.ssid !== primary5g.ssid) ||
      Boolean(primary2g.has_key) !== Boolean(primary5g.has_key)
    )
  );
  let showSourceBand = nextVal && (
    credsDiffer ||
    reqSet.has('select_source_band') ||
    /source_band|名称.*不同|密码.*不同|不一致/i.test(mloState?.reason || '')
  );
  let sourceBand = '5g';
  let mloEncryption = bothPureSae ? 'sae' : 'sae-compat';
  let keepCurrentCreds = true;
  const canRestoreSnapshot = Boolean(mloState?.snapshotAvailable);

  const drawAlert = () => {
    clearEl(alertHost);
    const node = nextVal
      ? renderAlert('info', '开启 Wi-Fi 7 MLO 双频融合', '开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 入口，关闭时可无损恢复原配置。')
      : renderAlert('warn', '关闭 Wi-Fi 7 MLO', '关闭后恢复独立 2.4G / 5G 热点，终端将短暂重连。');
    alertHost.appendChild(node);
  };

  const drawExtras = () => {
    drawAlert();
    clearEl(extraHost);
    if (mloState?.warning) {
      extraHost.appendChild(renderAlert('warn', 'MLO 状态提醒', mloState.warning));
    }
    if (nextVal) {
      const encPick = buildSel(MLO_ENC_OPTIONS, mloEncryption, false);
      encPick.addEventListener('change', () => { mloEncryption = encPick.value; });
      extraHost.appendChild(fld('安全加密模式', encPick));
      if (showSourceBand) {
        const mkBandOpt = (val, title, subTxt) => {
          const r = h('input', { type: 'radio', name: 'mlo-source-band', value: val, checked: sourceBand === val, onChange: () => { sourceBand = val; } });
          return h('label', { class: 'soft-panel row rf-band-opt' }, r, h('div', null, h('div', { class: 'sub-head' }, title), h('div', { class: 'hint mono' }, subTxt)));
        };
        extraHost.appendChild(h('div', { class: 'stack', style: { gap: '6px' } },
          h('div', { class: 't-caption t-muted' }, '2.4G 与 5G 名称或密码不同，合并时采用：'),
          h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            mkBandOpt('5g', '5 GHz 主热点（推荐）', primary5g?.ssid || '5 GHz 主热点'),
            mkBandOpt('2g', '2.4 GHz 主热点', primary2g?.ssid || '2.4 GHz 主热点'))));
      }
      if (show11rHint) {
        extraHost.appendChild(h('div', { class: 'hint' }, '将自动临时关闭 802.11r 快速漫游，关闭 MLO 后自动恢复。'));
      }
    } else if (canRestoreSnapshot) {
      const mkRestoreOpt = (val, title, desc) => {
        const r = h('input', { type: 'radio', name: 'mlo-restore-creds', value: String(val), checked: keepCurrentCreds === val, onChange: () => { keepCurrentCreds = val; } });
        return h('label', { class: 'soft-panel row rf-restore-opt' }, r, h('div', null, h('div', { class: 'sub-head' }, title), h('div', { class: 'hint' }, desc)));
      };
      extraHost.appendChild(h('div', { class: 'stack', style: { gap: '6px' } },
        h('strong', { class: 'sub-head' }, '关闭后凭据恢复策略：'),
        mloState?.credentialsChanged ? renderAlert('info', '检测到 MLO 期间凭据已变更', '可保留当前名称和密码拆回双频，或还原开启 MLO 前的旧配置快照。') : null,
        mkRestoreOpt(true, '保留当前 Wi-Fi 名称和密码拆回双频（推荐）', '若 MLO 期间修改过凭据，保留当前 SSID 与密码拆回双频；未修改则等效还原。'),
        mkRestoreOpt(false, '恢复开启 MLO 前的旧配置', '强制还原开启 MLO 前快照保存的原双频名称、密码与参数。')));
    } else if (mloState?.restoreMode === 'split') {
      extraHost.appendChild(renderAlert('info', '安全拆分模式', '当前无可用旧快照，将按当前名称和密码安全拆回独立 2.4G / 5G 热点。'));
    } else if (mloState?.restoreMode === 'legacy') {
      extraHost.appendChild(renderAlert('info', '旧版 MLO 兼容恢复', '将移除旧版 MLO 配置并核验原有双频主热点。'));
    }
  };
  drawExtras();

  const label = nextVal ? '确认开启 MLO' : '确认关闭 MLO';
  const okB = h('button', { type: 'button', class: `btn ${nextVal ? 'btn-primary' : 'btn-danger'}` }, label);
  okB.addEventListener('click', async () => {
    clearEl(errHost);
    okB.disabled = true;
    okB.textContent = '正在下发…';
    try {
      const body = { action: 'set_mlo', mlo: nextVal, enabled: nextVal };
      if (nextVal) {
        body.disable_80211r = true;
        body.upgrade_wpa3 = true;
        body.encryption = mloEncryption;
        if (showSourceBand) body.source_band = sourceBand;
      } else if (canRestoreSnapshot) {
        body.keep_current_creds = Boolean(keepCurrentCreds);
      } else if (mloState?.restoreMode === 'split') {
        body.keep_current_creds = true;
      }
      const res = await ctx.api.post('/api/wireless/radios', body, { timeoutMs: 60000 });
      if (res?.ok === false) throw new Error(res?.message || res?.error || '切换失败');
      ctx.store.closeModal();
      const pending = Boolean(res?.pending ?? res?.mlo?.pending);
      const opId = String(res?.operation_id || res?.mlo?.operation_id || '').trim();
      const opDeadlineSec = res?.mlo?.op_deadline_sec ?? res?.op_deadline_sec ?? null;
      if (pending) {
        ctx.store.toast(nextVal ? '已受理开启 MLO，正在后台切换并核验双链路…' : '已受理关闭 MLO，正在后台恢复分频热点…', 'info', 5000);
        if (onAccepted) onAccepted(nextVal, opId, opDeadlineSec);
      } else {
        ctx.store.toast(res?.message || (nextVal ? 'MLO 已处于开启状态' : 'MLO 已处于关闭状态'), 'ok', 4000);
        if (onImmediate) onImmediate();
      }
    } catch (e) {
      const msg = String(e?.message || e || '切换失败');
      const reqs = Array.isArray(e?.details?.required_confirmations) ? e.details.required_confirmations : [];
      if (nextVal && !showSourceBand && (reqs.includes('select_source_band') || /source_band|名称.*不同|密码.*不同|不一致/i.test(msg))) {
        showSourceBand = true;
        drawExtras();
      }
      errHost.appendChild(renderAlert('danger', e?.status === 409 ? '切换被拒绝 (409)' : '切换 MLO 失败', msg));
      okB.disabled = false;
      okB.textContent = label;
    }
  });

  ctx.store.openModal(
    nextVal ? '开启 Wi-Fi 7 MLO 双频融合' : '关闭 Wi-Fi 7 MLO 双频融合',
    h('div', { class: 'stack', style: { gap: '12px' } }, errHost, alertHost, extraHost, mlo?.ssid ? h('div', { class: 'hint mono' }, `融合网络：${mlo.ssid}`) : null),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), okB)
  );
}

function buildFlatSpectrumCard(ctx, { radio5g, radio2g, openByDefault, isReplay, onApply, vs = null, onBusyChange = null }) {
  const body = h('div', { class: 'stack' });
  const scanBtn = h('button', { type: 'button', class: 'btn btn-sm', disabled: false }, '采样信道环境');

  function fallbackRows() {
    const out = [];
    if (radio5g) out.push({ band: '5g', channel: radio5g.active_channel || radio5g.channel || null, htmode: radio5g.htmode, active_width_mhz: radio5g.active_width_mhz, noise_dbm: null, busy_pct: null });
    if (radio2g) out.push({ band: '2g', channel: radio2g.active_channel || radio2g.channel || null, htmode: radio2g.htmode, active_width_mhz: radio2g.active_width_mhz, noise_dbm: null, busy_pct: null });
    return out;
  }

  function paint(spec) {
    clearEl(body);
    const apiRows = Array.isArray(spec?.channels) && spec.channels.length ? spec.channels : null;
    const rows = apiRows
      ? [...apiRows].sort((a, b) => (String(b.band || '').toLowerCase() === '5g' ? 1 : 0) - (String(a.band || '').toLowerCase() === '5g' ? 1 : 0))
      : fallbackRows();
    if (!rows.length) {
      body.appendChild(h('div', { class: 'empty-box' }, '暂未读取到无线射频信道环境信息。'));
      return;
    }
    const grid = h('div', { class: 'dual-panel-grid rf-dual-grid' });
    for (const r of rows) {
      const is5g = String(r.band || '').toLowerCase() === '5g';
      const busy = r.busy_pct != null && !Number.isNaN(Number(r.busy_pct)) ? Number(r.busy_pct) : null;
      const barCol = busy == null ? 'var(--muted)' : busy < 35 ? 'var(--green-dot)' : busy < 65 ? 'var(--amber-dot)' : 'var(--red-dot)';
      const bwTxt = r.active_width_mhz ? `${r.active_width_mhz} MHz` : r.width_mhz ? `${r.width_mhz} MHz` : r.htmode || '--';
      const curCh = String(r.channel || '');
      const is160 = Number(r.active_width_mhz || widthOf(r.htmode)) >= 160;
      const recCh = is5g ? (is160 ? '36' : curCh === '149' && busy >= 50 ? '36' : '149') : curCh === '6' && busy >= 50 ? '11' : '6';

      grid.appendChild(
        h(
          'div',
          { class: 'metric-cell stack', style: { gap: '8px' } },
          h('div', { class: 'spread' },
            h('strong', { class: 'sub-head' }, is5g ? '5 GHz 空口环境' : '2.4 GHz 空口环境'),
            renderBadge(is5g ? 'info' : 'ok', `CH ${curCh || '--'} · ${bwTxt}`)),
          h('div', { class: 'grid-2' },
            h('div', null, h('span', { class: 't-micro t-muted' }, '环境底噪'), h('div', { class: 'mono t-body' }, r.noise_dbm != null ? `${r.noise_dbm} dBm` : '点击右上角采样')),
            h('div', null, h('span', { class: 't-micro t-muted' }, '空口繁忙度'), h('div', { class: 'mono t-body' }, busy != null ? `${busy}%` : '待采样'))),
          busy != null
            ? h('div', { class: 'rf-busy-track' }, h('i', { class: 'rf-busy-fill', style: { width: `${Math.min(100, Math.max(0, busy))}%`, background: barCol } }))
            : null,
          onApply
            ? h('div', { class: 'spread' },
                h('span', { class: 'hint' }, `固定信道参考：CH ${recCh}`),
                h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: () => onApply(is5g ? '5g' : '2g', recCh) }, `采用信道 ${recCh}`))
            : null
        )
      );
    }
    body.appendChild(grid);
  }

  async function load() {
    scanBtn.disabled = true;
    scanBtn.textContent = '采样中…';
    onBusyChange?.(true);
    try {
      const spec = await ctx.api.get('/api/wireless/spectrum');
      if (vs) vs.spectrumData = spec;
      paint(spec);
    } catch (e) {
      clearEl(body);
      body.appendChild(renderAlert('danger', '读取信道环境失败', h('div', { class: 'spread' }, h('span', null, String(e?.message || e)), h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '重试'))));
    } finally {
      scanBtn.disabled = false;
      scanBtn.textContent = '重新采样频谱';
      onBusyChange?.(false);
    }
  }

  scanBtn.addEventListener('click', load);
  if (vs?.spectrumData) paint(vs.spectrumData);
  else if (openByDefault) load();
  else paint(null);

  return renderCard(
    h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      row(8, h('h3', null, '无线空口底噪与推荐信道'), renderBadge('muted', '参考值 · 非全频扫描')),
      scanBtn),
    body
  );
}

export async function renderRadiosTab(ctx, opts = {}) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack air-desk' });
  const vs = ctx?.viewState ? (ctx.viewState.radios ||= {}) : null;

  const MLO_POLL_DEFAULT_MS = 40_000;
  const MLO_POLL_MAX_MS = 260_000;
  const MLO_POLL_INTERVAL_MS = 2000;
  let pollTimer = null;
  let refreshTimer = null;
  let pendingRetryCount = 0;
  let pollSeq = 0;
  let pollingActive = false;
  let pollStoppedOnTimeout = false;
  let transientErr = '';
  let timedOutBanner = '';
  let submitting = 0;
  let loading = false;
  let spectrumLoading = false;
  let localDirty = false;
  let unsubSse = null;
  const bannerHost = h('div', null);
  wrap.appendChild(bannerHost);
  wrap.appendChild(host);

  const stopPoll = () => { pollSeq += 1; pollingActive = false; if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; } };
  const stopAllTimers = () => {
    stopPoll();
    if (refreshTimer) { clearTimeout(refreshTimer); refreshTimer = null; }
    if (typeof unsubSse === 'function') {
      try { unsubSse(); } catch (_) {}
      unsubSse = null;
    }
  };
  wrap._cleanup = stopAllTimers;
  wrap._sseBusy = () => (
    pollingActive
    || Boolean(pollTimer)
    || Boolean(refreshTimer)
    || Boolean(timedOutBanner)
    || Boolean(transientErr)
    || submitting > 0
    || loading
    || spectrumLoading
    || localDirty
  );

  if (typeof ctx?.sse?.onTopic === 'function') {
    wrap._handlesSse = true;
    unsubSse = ctx.sse.onTopic('radios.delta', (payload) => {
      if (wrap.isConnected === false) { wrap._cleanup?.(); return; }
      if (isUserBusyIn(wrap, ctx)) return;
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/wireless/radios', payload, 5000);
      }
      loadAndRender();
    });
  }

  const setBanner = (node) => {
    clearEl(bannerHost);
    if (node) bannerHost.appendChild(node);
  };
  const renderTimeoutBanner = () => renderAlert(
    'warn',
    'MLO 状态等待超时',
    h(
      'div',
      { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } },
      h('span', null, timedOutBanner),
      h('button', {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => {
          pollStoppedOnTimeout = false;
          timedOutBanner = '';
          transientErr = '';
          loadAndRender();
        },
      }, '重新检测')
    )
  );

  function scheduleSimpleRefresh(delayMs = 1500) {
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      if (wrap.isConnected) loadAndRender();
    }, delayMs);
  }

  function startMloPoll(target, opId = '', opDeadlineSec = null) {
    stopPoll();
    const normTarget = target === 'enable' || target === 'disable' ? target : 'unknown';
    const cleanId = String(opId || '').trim();
    const expectMlo = normTarget === 'enable' ? true : normTarget === 'disable' ? false : null;
    const startedAtMs = Date.now();
    const rawSec = Number(opDeadlineSec);
    const backendMs = Number.isFinite(rawSec) && rawSec > 1_000_000_000 ? Math.round(rawSec * 1000) : 0;
    const deadlineMs = backendMs > startedAtMs
      ? Math.min(startedAtMs + MLO_POLL_MAX_MS, backendMs)
      : startedAtMs + MLO_POLL_DEFAULT_MS;
    const totalSec = Math.max(1, Math.round((deadlineMs - startedAtMs) / 1000));
    const seq = pollSeq;
    pollingActive = true;
    pollStoppedOnTimeout = false;
    timedOutBanner = '';
    transientErr = '';

    const finishTimeout = async () => {
      stopPoll();
      pollStoppedOnTimeout = true;
      timedOutBanner = '配置较慢，请手动刷新查看';
      ctx.store.toast(timedOutBanner, 'warn', 6000);
      await loadAndRender();
    };

    const tick = (tried = 0) => {
      if (seq !== pollSeq) return;
      const elapsedSec = Math.max(0, Math.round((Date.now() - startedAtMs) / 1000));
      const label = normTarget === 'enable' ? '正在开启并核验 MLO…' : normTarget === 'disable' ? '正在关闭 MLO 并恢复双频…' : '正在核验 MLO 切换状态…';
      setBanner(renderAlert('info', label, `第 ${tried + 1} 次核验（已等待约 ${elapsedSec}/${totalSec} 秒）。`));
      const delay = Math.min(MLO_POLL_INTERVAL_MS, Math.max(0, deadlineMs - Date.now()));
      pollTimer = setTimeout(async () => {
        pollTimer = null;
        if (seq !== pollSeq || !wrap.isConnected) return;
        try {
          const res = await ctx.api.get('/api/wireless/radios');
          if (seq !== pollSeq || !wrap.isConnected) return;
          const liveMlo = res?.wifi7_live?.mlo;
          const livePhase = String(liveMlo?.op_phase || '').trim().toLowerCase();
          let ssidsRes = null;
          let ssidFailed = false;
          const needSsids = Boolean(
            liveMlo && !liveMlo.last_error && livePhase !== 'failed' && liveMlo.pending !== true && livePhase !== 'pending'
            && (expectMlo === false || (expectMlo === null && !liveMlo.managed && !liveMlo.configured && !liveMlo.active))
          );
          if (needSsids) {
            try { ssidsRes = await ctx.api.get('/api/wireless/ssids'); } catch (_) { ssidFailed = true; }
            if (seq !== pollSeq || !wrap.isConnected) return;
          }
          const ev = evaluateMloPoll({ expectMlo, res, ssidsRes, ssidFailed, expectedOpId: cleanId });
          if (ev.pending) {
            if (Date.now() >= deadlineMs) return finishTimeout();
            tick(tried + 1);
            return;
          }
          stopPoll();
          if (ev.ok) {
            transientErr = '';
            ctx.store.toast(expectMlo === true ? 'MLO 双链路已就绪' : expectMlo === false ? 'MLO 已关闭，普通双频主热点已恢复' : 'MLO 状态切换已完成', 'ok', 4500);
          } else {
            transientErr = ev.error || 'MLO 切换未达预期状态';
            ctx.store.toast(ev.status === 'unknown' ? transientErr : `MLO 切换失败：${transientErr}`, ev.status === 'unknown' ? 'warn' : 'danger', 7000);
          }
          await loadAndRender();
        } catch (_) {
          if (seq !== pollSeq || !wrap.isConnected) return;
          if (Date.now() >= deadlineMs) return finishTimeout();
          tick(tried + 1);
        }
      }, delay);
    };
    tick(0);
  }

  async function loadAndRender() {
    loading = true;
    localDirty = false;
    try {
      stopPoll();
      if (refreshTimer) { clearTimeout(refreshTimer); refreshTimer = null; }
      clearEl(host);
      const [radioRes, ssidRes, roamRes] = await Promise.allSettled([
        ctx.api.get('/api/wireless/radios'),
        ctx.api.get('/api/wireless/ssids'),
        ctx.api.get('/api/wireless/roaming'),
      ]);

      if (radioRes.status === 'rejected') {
        const err = radioRes.reason;
        host.appendChild(renderAlert('danger', '无法读取无线射频状态', h('div', { class: 'spread' }, h('span', null, String(err?.message || err)), h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '重试'))));
        return;
      }

      const data = radioRes.value || {};
      const ssidFailed = ssidRes.status === 'rejected';
      const ssidsData = ssidRes.status === 'fulfilled' ? ssidRes.value || { ssids: [] } : { ssids: [] };
      const roamData = roamRes.status === 'fulfilled' ? roamRes.value || {} : {};
      if (ssidFailed) {
        host.appendChild(renderAlert('warn', '热点列表读取失败', `${String(ssidRes.reason?.message || ssidRes.reason)}。已暂停热点写入以防误覆盖。`));
      }

      const radios = Array.isArray(data.radios) ? data.radios : [];
      const ssids = Array.isArray(ssidsData.ssids) ? ssidsData.ssids : [];
      const { radio2g, radio5g, radioMap } = resolveRadios(radios);
      const isReplay = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
      const mlo = data.wifi7_live?.mlo || ssidsData.wifi7_live?.mlo || {};
      const mloIfaces = ssids.filter((s) => bandOf(s, radioMap) === 'mlo');
      const mloState = resolveMlo(mlo, mloIfaces);
      const mruState = resolveMru(data.mru_live || ssidsData.mru_live);
      const has11r = Boolean(roamData.ieee80211r)
        || mloState.requiredConfirmations.includes('disable_80211r')
        || /802\.11r|快速漫游/i.test(mloState.reason);
      const roamEnabled = roamData.enabled !== false;
      const chHooks = {};

      if (timedOutBanner) {
        setBanner(renderTimeoutBanner());
      } else if (transientErr && transientErr !== mloState.lastError) {
        setBanner(renderAlert('danger', 'MLO 切换失败', transientErr));
      } else if (mloState.pending) {
        setBanner(renderAlert('info', '正在切换中…', '后台正在处理 MLO 状态切换，已暂停重复提交。'));
      } else {
        setBanner(null);
      }

      const renderMloAlerts = () => [
        mloState.lastError ? renderAlert('danger', 'MLO 上次操作失败', mloState.lastError) : null,
        mloState.warning ? renderAlert('warn', 'MLO 状态提醒', mloState.warning) : null,
        mloState.thirdParty ? renderAlert('warn', '检测到非本系统管理的 MLD', '当前存在第三方或手工创建的 MLD 接口；为防误覆盖，系统不会自动修改或删除它。') : null,
        !mloState.lastError && mloState.pending ? renderAlert('info', '正在切换中…', mloState.reason || '无线链路切换中，完成后自动更新。') : null,
      ].filter(Boolean);

      const buildMruRow = () => {
        const mruChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: mruState.on, disabled: isReplay || !mruState.supported });
        mruChk.addEventListener('change', async () => {
          const next = mruChk.checked;
          mruChk.disabled = true;
          submitting += 1;
          try {
            const r = await ctx.api.post('/api/wireless/radios', { action: 'set_mru', enabled: next, mru: next }, { timeoutMs: 60000 });
            if (r?.ok === false) throw new Error(r?.message || r?.error || '切换失败');
            ctx.store.toast(next ? '已开启 5 GHz 宽频抗干扰' : '已关闭 5 GHz 宽频抗干扰', 'ok');
            await loadAndRender();
          } catch (e) {
            mruChk.checked = !next;
            mruChk.disabled = isReplay || !mruState.supported;
            ctx.store.toast(`切换抗干扰失败：${e?.message || e}`, 'danger');
          } finally {
            submitting = Math.max(0, submitting - 1);
          }
        });
        return renderSwitchRow(row(8, h('span', null, '5 GHz 宽频抗干扰 (MRU)'), renderBadge(mruState.tone, mruState.badgeText)), mruState.reason, mruChk);
      };

      let extraSsids = [];
      let primaryMlo = null;
      const channel = r => Number(r?.active_channel) > 0 ? 'CH ' + r.active_channel : '—';
      const ssidsKnown = !ssidFailed && Array.isArray(ssidRes.value?.ssids);
      const appendReadings = () => host.appendChild(instrument('radios', '无线状态', [
        { label: '主网络 · 5 GHz', value: channel(radio5g) },
        { label: '主网络 · 2.4 GHz', value: channel(radio2g) },
        { label: '独立网络', value: ssidsKnown ? extraSsids.length + ' 个' : '—' },
      ]));

      if (mloState.managed) {
        // ====================================================================
        // MLO ENABLED: SINGLE MERGED SHARED NETWORK FORM + SIDE-BY-SIDE RF
        // ====================================================================
        primaryMlo = pickPrimaryMlo(ssids, mloIfaces, mlo);
        extraSsids = ssids.filter((s) => {
          if (primaryMlo && (s === primaryMlo || (s.mld && primaryMlo.mld && s.mld === primaryMlo.mld))) return false;
          if (s.disabled && isDefaultRadio(s) && primaryMlo && !primaryMlo.disabled) return false;
          return true;
        });
        appendReadings();

        const initCountry = radio5g?.country || radio2g?.country || 'CN';
        const initHt2 = MLO_HTMODE_2G.some(([v]) => v === radio2g?.htmode) ? radio2g.htmode : 'EHT40';
        const initHt5 = MLO_HTMODE_5G.some(([v]) => v === radio5g?.htmode) ? radio5g.htmode : 'EHT160';
        const s2 = fix2gCh(radio2g?.channel, initCountry);
        const s5 = fix5gCh(radio5g?.channel, initHt5, initCountry);

        const openDisableMlo = () => {
          if (!isReplay && !mloState.pending && mloState.canDisable) {
            openMloModal(ctx, {
              nextVal: false,
              has11r: false,
              mlo,
              mloState,
              onAccepted: (acceptedVal, opId, opDeadlineSec) => {
                mloSw.disabled = true;
                startMloPoll(acceptedVal ? 'enable' : 'disable', opId, opDeadlineSec);
              },
              onImmediate: () => { timedOutBanner = ''; transientErr = ''; loadAndRender(); },
            });
          }
        };

        const mloSw = h('input', {
          type: 'checkbox',
          class: 'apple-switch',
          checked: true,
          disabled: isReplay || mloState.pending || !mloState.canDisable,
          'aria-label': 'MLO 总开关',
        });
        mloSw.addEventListener('change', () => {
          mloSw.checked = true;
          openDisableMlo();
        });

        const mloTargetMissing = !primaryMlo;
        const mloEditDisabled = isReplay || ssidFailed || mloState.pending || mloTargetMissing;
        const bcSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: primaryMlo ? !primaryMlo.disabled : false, disabled: mloEditDisabled });
        const ssidIn = h('input', { class: 'input', type: 'text', maxlength: 32, disabled: mloEditDisabled, placeholder: '统一无线名称 (1–32 字节)', value: primaryMlo?.ssid || mlo.ssid || '' });
        const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: mloEditDisabled, style: { flex: '1 1 0', minWidth: 0 }, placeholder: primaryMlo?.has_key ? '已设密码，留空保持不变' : '8–63 字节无线密码' });
        const initMloEnc = String(primaryMlo?.encryption || mlo?.encryption || 'sae').trim().toLowerCase() === 'sae-compat' ? 'sae-compat' : 'sae';
        const mloEncSel = buildSel(MLO_ENC_OPTIONS, initMloEnc, mloEditDisabled);
        const hidChk = h('input', { type: 'checkbox', checked: Boolean(primaryMlo?.hidden), disabled: mloEditDisabled });
        const ctrySel = buildSel(COUNTRY_OPTIONS, initCountry, isReplay || mloTargetMissing, (v) => `${v} · 自定义地区`);

        const ch5Sel = buildSel(ch5gOpts(initHt5, initCountry), s5.value, isReplay || !radio5g || mloTargetMissing);
        const ht5Sel = buildSel(MLO_HTMODE_5G, initHt5, isReplay || !radio5g || mloTargetMissing);
        const pwr5 = buildTxPower(radio5g?.txpower ?? 'auto', isReplay || !radio5g || mloTargetMissing);
        const h5 = h('div', { class: 'hint', style: { color: s5.adjusted || s5.reason ? 'var(--amber)' : 'var(--muted)' } }, s5.reason);

        const ch2Sel = buildSel(ch2gOpts(initCountry), s2.value, isReplay || !radio2g || mloTargetMissing);
        const ht2Sel = buildSel(MLO_HTMODE_2G, initHt2, isReplay || !radio2g || mloTargetMissing);
        const pwr2 = buildTxPower(radio2g?.txpower ?? 'auto', isReplay || !radio2g || mloTargetMissing);
        const h2 = h('div', { class: 'hint', style: { color: s2.adjusted ? 'var(--amber)' : 'var(--muted)' } }, s2.reason);

        const sync2 = () => {
          const r = fix2gCh(ch2Sel.value, ctrySel.value);
          setOpts(ch2Sel, ch2gOpts(ctrySel.value), r.value);
          h2.textContent = r.reason;
          h2.style.color = r.adjusted ? 'var(--amber)' : 'var(--muted)';
        };
        const sync5 = () => {
          const r = fix5gCh(ch5Sel.value, ht5Sel.value, ctrySel.value);
          setOpts(ch5Sel, ch5gOpts(ht5Sel.value, ctrySel.value), r.value);
          h5.textContent = r.reason;
          h5.style.color = r.adjusted || r.reason ? 'var(--amber)' : 'var(--muted)';
        };
        ctrySel.addEventListener('change', () => { sync2(); sync5(); });
        ht5Sel.addEventListener('change', sync5);
        ch5Sel.addEventListener('change', sync5);

        chHooks['2g'] = (ch) => {
          const r = fix2gCh(ch, ctrySel.value);
          setOpts(ch2Sel, ch2gOpts(ctrySel.value), r.value);
          localDirty = true;
          h2.textContent = `已采用推荐固定信道 ${r.value}，点击保存生效。`;
          h2.style.color = 'var(--blue)';
          ctx.store.toast(`2.4 GHz 已填入推荐信道 ${r.value}`, 'info');
        };
        chHooks['5g'] = (ch) => {
          const r = fix5gCh(ch, ht5Sel.value, ctrySel.value);
          setOpts(ch5Sel, ch5gOpts(ht5Sel.value, ctrySel.value), r.value);
          localDirty = true;
          h5.textContent = `已采用推荐固定信道 ${r.value}，点击保存生效。`;
          h5.style.color = 'var(--blue)';
          ctx.store.toast(`5 GHz 已填入推荐信道 ${r.value}`, 'info');
        };

        const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: mloEditDisabled }, '保存无线配置');
        const form = h(
          'form',
          {
            class: 'stack',
            style: { gap: '16px' },
            onInput: () => { localDirty = true; },
            onChange: () => { localDirty = true; },
            onSubmit: async (ev) => {
              ev.preventDefault();
              if (mloTargetMissing) {
                return ctx.store.toast('未定位到受管 MLD 热点记录，已阻止保存以防覆盖', 'warn');
              }
              const ssid = ssidIn.value.trim();
              if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的统一无线名称', 'warn');
              const key = pwdIn.value;
              if (!primaryMlo?.has_key && !key) return ctx.store.toast('MLO 无线网络必须设置 8–63 字节密码', 'warn');
              if (key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('无线密码需在 8–63 字节之间', 'warn');
              const p2 = pwr2.read();
              if (!p2.ok) return ctx.store.toast(`2.4 GHz：${p2.error}`, 'warn');
              const p5 = pwr5.read();
              if (!p5.ok) return ctx.store.toast(`5 GHz：${p5.error}`, 'warn');

              const country = ctrySel.value || 'CN';
              const ch2 = fix2gCh(ch2Sel.value, country).value;
              const ch5 = fix5gCh(ch5Sel.value, ht5Sel.value, country).value;
              const radiosPatch = [];
              if (radio2g || radioMap.r2g) {
                if (!MLO_HTMODE_2G.some(([v]) => v === ht2Sel.value)) {
                  return ctx.store.toast('MLO 2.4 GHz 仅支持 Wi-Fi 7 EHT20 / EHT40 模式', 'warn');
                }
                radiosPatch.push({
                  name: radio2g?.name || radioMap.r2g,
                  band: '2g',
                  channel: ch2,
                  htmode: ht2Sel.value,
                  txpower: p2.value,
                  country,
                });
              }
              if (radio5g || radioMap.r5g) {
                if (!MLO_HTMODE_5G.some(([v]) => v === ht5Sel.value)) {
                  return ctx.store.toast('MLO 5 GHz 仅支持 Wi-Fi 7 EHT20 / EHT40 / EHT80 / EHT160 模式', 'warn');
                }
                radiosPatch.push({
                  name: radio5g?.name || radioMap.r5g,
                  band: '5g',
                  channel: ch5,
                  htmode: ht5Sel.value,
                  txpower: p5.value,
                  country,
                });
              }
              const payload = {
                action: 'save_mlo_unified',
                ssid,
                encryption: mloEncSel.value === 'sae-compat' ? 'sae-compat' : 'sae',
                hidden: hidChk.checked,
                disabled: !bcSw.checked,
                enabled: bcSw.checked,
                country,
                radios: radiosPatch,
              };
              if (key) payload.key = key;

              const bcChanged = Boolean(primaryMlo) && Boolean(primaryMlo.disabled) !== !bcSw.checked;
              saveBtn.disabled = true;
              saveBtn.textContent = '正在平滑下发配置…';
              submitting += 1;
              try {
                const res = await ctx.api.post('/api/wireless/radios', payload, { timeoutMs: 60000 });
                if (res?.ok === false) throw new Error(res?.message || res?.error || '保存被拒绝');
                transientErr = '';
                localDirty = false;
                ctx.store.toast(bcChanged && !bcSw.checked ? '已关闭 MLO 广播，正在同步状态…' : 'MLO 统一无线配置已保存并生效', 'ok', 4000);
                scheduleSimpleRefresh(1500);
              } catch (e) {
                ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
                saveBtn.disabled = mloEditDisabled;
                saveBtn.textContent = '保存无线配置';
              } finally {
                submitting = Math.max(0, submitting - 1);
              }
            },
          },
          ...renderMloAlerts(),
          mloTargetMissing
            ? renderAlert('warn', '未找到受管 MLD 热点详情', h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } }, h('span', null, '热点列表暂未返回受管 MLD 记录，已锁定保存按钮以防误覆盖。'), h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '重新核验')))
            : null,
          s2.adjusted || s5.adjusted
            ? renderAlert('warn', '已自动预选安全固定信道', `${[s5.adjusted ? `5G：${s5.reason}` : '', s2.adjusted ? `2.4G：${s2.reason}` : ''].filter(Boolean).join(' ')} 点击保存立即生效。`)
            : !mloState.active && mloState.reason
              ? renderAlert('warn', 'MLO 双链路尚未就绪', mloState.reason)
              : !mloState.canDisable && !mloState.pending && mloState.reason
                ? renderAlert('info', '当前暂不可关闭 MLO', mloState.reason)
                : null,

          // 1. Unified Shared MLO Settings Block (SSID, Encryption, Password, Roaming & Master Toggle appear ONCE)
          h(
            'div',
            { class: 'mlo-shared-box' },
            h(
              'div',
              { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
              h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
                h('strong', { class: 'sub-head' }, '统一无线网络共用参数'),
                renderBadge('info', '5G + 2.4G 双频聚合共用'),
                renderBadge(roamEnabled ? 'ok' : 'muted', roamEnabled ? '无缝漫游 802.11k/v 已协同' : '漫游引导未开启'),
                ctx.store?.navigate
                  ? h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wireless/roaming') }, '漫游阈值 →')
                  : null),
              h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: mloEditDisabled ? 'not-allowed' : 'pointer' } }, '无线总广播', bcSw)
            ),
            h(
              'div',
              { class: 'form-grid' },
              fld('统一无线名称 (SSID)', ssidIn),
              fld('安全加密模式', mloEncSel),
              fld(primaryMlo?.has_key ? '无线密码（留空保持不变）' : '无线密码', pwdWrap(pwdIn, renderPasswordToggle(pwdIn))),
              fld('国家 / 地区码', ctrySel)
            ),
            h(
              'div',
              { class: 'dual-panel-grid' },
              renderSwitchRow('隐藏无线网络名称', '不广播无线名称，仅允许手动输入名称连接', hidChk),
              buildMruRow()
            )
          ),

          // 2. Side-by-Side Independent Physical RF Parameters ONLY (Left: 5G, Right: 2.4G; Zero duplicate SSID/Password/Encryption!)
          h(
            'div',
            { class: 'dual-panel-grid rf-dual-grid' },
            h(
              'div',
              { class: 'rf-band-col' },
              h('div', { class: 'rf-band-head' },
                row(7, dot(radio5g?.ap_enabled ? 'ok' : 'warn'), h('strong', { class: 'sub-head' }, '5G 射频独立参数')),
                renderBadge(radio5g?.ap_enabled ? 'info' : 'warn', `${fmtLive(radio5g)} · MLO 主高速链`)),
              h('div', { class: 'grid-3' },
                fld('信道', ch5Sel),
                fld('频宽', ht5Sel),
                fld('发射功率', pwr5.sel)),
              pwr5.customWrap,
              h5
            ),
            h(
              'div',
              { class: 'rf-band-col' },
              h('div', { class: 'rf-band-head' },
                row(7, dot(radio2g?.ap_enabled ? 'ok' : 'warn'), h('strong', { class: 'sub-head' }, '2.4G 射频独立参数')),
                renderBadge(radio2g?.ap_enabled ? 'ok' : 'warn', `${fmtLive(radio2g)} · MLO 广覆盖副链`)),
              h('div', { class: 'grid-3' },
                fld('信道', ch2Sel),
                fld('频宽', ht2Sel),
                fld('发射功率', pwr2.sel)),
              pwr2.customWrap,
              h2
            )
          ),
          h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
            h('span', { class: 'hint' }, '统一无线参数与双频物理射频一次原子提交生效（约 6–8 秒平滑重连）。'),
            saveBtn)
        );

        host.appendChild(
          renderCard(
            h(
              'div',
              { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
              row(8, h('h3', null, 'Wi-Fi 7 MLO 统一无线网络'), renderBadge(mloState.tone, row(6, dot(mloState.tone === 'ok' ? 'ok' : 'warn'), mloState.badgeText))),
              row(10,
                h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: isReplay || mloState.pending || !mloState.canDisable ? 'not-allowed' : 'pointer' } },
                  mloState.pending ? '正在切换中…' : 'MLO 双频合一', mloSw))
            ),
            form
          )
        );
      } else {
        // ====================================================================
        // MLO DISABLED: 1-CLICK ENABLE HEADER + INDEPENDENT 5G / 2.4G CARDS
        // ====================================================================
        const primary2g = pickPrimarySsid(ssids, radioMap, '2g', mlo);
        const primary5g = pickPrimarySsid(ssids, radioMap, '5g', mlo);
        extraSsids = ssids.filter((s) => {
          if (s === primary2g || s === primary5g) return false;
          const band = bandOf(s, radioMap);
          if (s.disabled && isDefaultRadio(s) && ((band === '2g' && primary2g && !primary2g.disabled) || (band === '5g' && primary5g && !primary5g.disabled))) return false;
          return true;
        });
        appendReadings();

        const canOpenEnableModal = mloState.canEnable || mloState.requiredConfirmations.length > 0;
        const enDisabled = isReplay || mloState.pending || !canOpenEnableModal;
        const enBtnLabel = mloState.pending ? '正在切换中…' : '开启 Wi-Fi 7 MLO';
        const enMloBtn = h(
          'button',
          {
            type: 'button',
            class: 'btn btn-primary',
            disabled: enDisabled,
            title: !canOpenEnableModal && mloState.reason ? mloState.reason : undefined,
            onClick: () => openMloModal(ctx, {
              nextVal: true,
              has11r,
              mlo,
              mloState,
              primary2g,
              primary5g,
              onAccepted: (acceptedVal, opId, opDeadlineSec) => {
                enMloBtn.disabled = true;
                enMloBtn.textContent = '正在切换中…';
                startMloPoll(acceptedVal ? 'enable' : 'disable', opId, opDeadlineSec);
              },
              onImmediate: () => { timedOutBanner = ''; transientErr = ''; loadAndRender(); },
            }),
          },
          enBtnLabel
        );

        const mloHint = mloState.pending
          ? '后台正在处理 MLO 切换，完成后将自动更新。'
          : mloState.thirdParty
            ? '当前检测到非本系统管理的 MLD 配置，已锁定自动开启以防覆写。'
            : canOpenEnableModal
              ? (has11r
                  ? '开启后将合并 5G 与 2.4G 为单一 Wi-Fi 7 MLO 统一无线网络（自动临时关闭互斥的 802.11r，关闭 MLO 后自动恢复）。'
                  : '开启后将自动调优双频射频与信道，合并为单一 Wi-Fi 7 MLO 统一无线网络，关闭时可无损还原原双频配置。')
              : (mloState.reason || '当前未满足 MLO 开启条件，暂不可开启。');

        host.appendChild(
          renderCard(
            h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
              row(8, h('h3', null, 'Wi-Fi 7 MLO 双频合一'), renderBadge(mloState.tone, mloState.badgeText)),
              enMloBtn),
            h(
              'div',
              { class: 'stack', style: { gap: '10px' } },
              ...renderMloAlerts(),
              h('div', { class: 'hint' }, mloHint),
              buildMruRow()
            )
          )
        );

        const renderBandCard = (bandKey, radio, pSsid) => {
          const is5g = bandKey === '5g';
          const title = is5g ? '5 GHz 独立无线网络' : '2.4 GHz 独立无线网络';
          const initC = radio?.country || radio5g?.country || radio2g?.country || 'CN';
          const initHt = radio?.htmode || (is5g ? 'EHT160' : 'EHT40');
          const san = is5g ? fix5gCh(radio?.channel, initHt, initC) : fix2gCh(radio?.channel, initC);

          const enSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: radio ? !radio.disabled : false, disabled: isReplay || !radio });
          const ssidIn = h('input', { class: 'input', type: 'text', maxlength: 32, disabled: isReplay || !radio || ssidFailed, placeholder: `${is5g ? '5G' : '2.4G'} 无线名称`, value: pSsid?.ssid || '' });
          const encSel = buildSel(ENC_OPTIONS, pSsid ? String(pSsid.encryption || 'none') : 'sae-mixed', isReplay || !radio || ssidFailed, (v) => ENC_SHORT[v] || v);
          const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay || !radio || ssidFailed, style: { flex: '1 1 0', minWidth: 0 }, placeholder: pSsid?.has_key ? '留空不改密码' : '8–63 字节无线密码' });
          const pwdF = fld(pSsid?.has_key ? '无线密码（留空不改）' : '无线密码', pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
          const syncP = () => { pwdF.style.display = encSel.value === 'none' || encSel.value === 'owe' ? 'none' : 'flex'; };
          encSel.addEventListener('change', syncP);
          syncP();

          const ctrySel = buildSel(COUNTRY_OPTIONS, initC, isReplay || !radio, (v) => `${v} · 自定义地区`);
          const chSel = buildSel(is5g ? ch5gOpts(initHt, initC) : ch2gOpts(initC), san.value, isReplay || !radio);
          const htSel = buildSel(is5g ? HTMODE_5G : HTMODE_2G, initHt, isReplay || !radio);
          const pwr = buildTxPower(radio?.txpower ?? 'auto', isReplay || !radio);
          const hEl = h('div', { class: 'hint', style: { color: san.adjusted || san.reason ? 'var(--amber)' : 'var(--muted)' } }, san.reason);

          const syncCh = () => {
            const r = is5g ? fix5gCh(chSel.value, htSel.value, ctrySel.value) : fix2gCh(chSel.value, ctrySel.value);
            setOpts(chSel, is5g ? ch5gOpts(htSel.value, ctrySel.value) : ch2gOpts(ctrySel.value), r.value);
            hEl.textContent = r.reason;
            hEl.style.color = r.adjusted || r.reason ? 'var(--amber)' : 'var(--muted)';
          };
          (is5g ? [htSel, chSel, ctrySel] : [ctrySel]).forEach((el) => el.addEventListener('change', syncCh));

          chHooks[bandKey] = (ch) => {
            const r = is5g ? fix5gCh(ch, htSel.value, ctrySel.value) : fix2gCh(ch, ctrySel.value);
            setOpts(chSel, is5g ? ch5gOpts(htSel.value, ctrySel.value) : ch2gOpts(ctrySel.value), r.value);
            localDirty = true;
            hEl.textContent = `已采用推荐信道 ${r.value}，点击保存生效。`;
            hEl.style.color = 'var(--blue)';
            ctx.store.toast(`${title} 已填入推荐信道 ${r.value}`, 'info');
          };

          const saveB = h('button', { type: 'submit', class: 'btn btn-primary', disabled: isReplay || !radio }, `保存 ${is5g ? '5G' : '2.4G'} 设置`);
          const form = h(
            'form',
            {
              class: 'stack',
              onInput: () => { localDirty = true; },
              onChange: () => { localDirty = true; },
              onSubmit: async (ev) => {
                ev.preventDefault();
                if (!radio) return;
                const pv = pwr.read();
                if (!pv.ok) return ctx.store.toast(pv.error, 'warn');
                const ssid = ssidIn.value.trim();
                const enc = encSel.value;
                const open = enc === 'none' || enc === 'owe';
                const key = pwdIn.value;
                if (!ssidFailed && ssid) {
                  if (utf8Len(ssid) > 32) return ctx.store.toast('无线名称不能超过 32 字节', 'warn');
                  if (!open && !pSsid?.has_key && !key) return ctx.store.toast(`${title} 开启加密必须设密码`, 'warn');
                  if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('密码需在 8–63 字节之间', 'warn');
                }
                const safeCh = is5g ? fix5gCh(chSel.value, htSel.value, ctrySel.value).value : fix2gCh(chSel.value, ctrySel.value).value;
                saveB.disabled = true;
                saveB.textContent = '保存中…';
                submitting += 1;
                let ssidSaved = false;
                try {
                  if (!ssidFailed && ssid) {
                    const sp = {
                      action: pSsid ? 'save' : 'create',
                      ssid,
                      device: radio.name,
                      band: bandKey,
                      mlo: false,
                      encryption: enc,
                      hidden: Boolean(pSsid?.hidden),
                      isolate: Boolean(pSsid?.isolate),
                      network: pSsid?.network || 'lan',
                      disabled: !enSw.checked,
                      enabled: enSw.checked,
                      skip_reload: true,
                    };
                    if (pSsid) {
                      sp.section = secRef(pSsid);
                      sp.has_existing_key = Boolean(pSsid.has_key);
                      if (pSsid.uci_section) sp.uci_section = pSsid.uci_section;
                      else sp.name = pSsid.name;
                    }
                    if (!open && key) sp.key = key;
                    const sr = await ctx.api.post('/api/wireless/ssids', sp, { timeoutMs: 60000 });
                    if (sr?.ok === false) throw new Error(sr?.message || sr?.error || '热点保存失败');
                    ssidSaved = true;
                  }
                  const radioPayload = { name: radio.name, device: radio.name, band: radio.band || bandKey, disabled: !enSw.checked, enabled: enSw.checked, channel: safeCh, htmode: htSel.value, txpower: pv.value, country: ctrySel.value || 'CN' };
                  let rr;
                  try {
                    rr = await ctx.api.post('/api/wireless/radios', radioPayload, { timeoutMs: 60000 });
                  } catch (re) {
                    if (re?.status === 409 || re?.code === 'WIFI_BUSY') {
                      await new Promise((r) => setTimeout(r, 600));
                      rr = await ctx.api.post('/api/wireless/radios', radioPayload, { timeoutMs: 60000 });
                    } else {
                      throw re;
                    }
                  }
                  if (rr?.ok === false) throw new Error(rr?.message || rr?.error || '射频保存失败');
                  ctx.store.toast(`${title} 已保存并生效`, 'ok', 4000);
                  transientErr = '';
                  localDirty = false;
                  scheduleSimpleRefresh(1500);
                } catch (e) {
                  if (ssidSaved) {
                    ctx.api.post('/api/wireless/radios', { action: 'reload' }, { timeoutMs: 10000 }).catch(() => {});
                  }
                  ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
                  saveB.disabled = isReplay || !radio;
                  saveB.textContent = `保存 ${is5g ? '5G' : '2.4G'} 设置`;
                } finally {
                  submitting = Math.max(0, submitting - 1);
                }
              },
            },
            !radio
              ? h('div', { class: 'empty-box' }, `未检出 ${title} 硬件射频。`)
              : h(
                  'div',
                  { class: 'stack rf-band-form-body' },
                  san.adjusted ? renderAlert('warn', '已预选安全固定信道', san.reason) : null,
                  fld('无线名称 (SSID)', ssidIn),
                  fld('安全加密方式', encSel),
                  pwdF,
                  h('div', { class: 'grid-2' },
                    fld('固定信道', chSel),
                    fld('协议与频宽', htSel),
                    fld('发射功率', pwr.sel),
                    fld('国家 / 地区码', ctrySel)),
                  pwr.customWrap,
                  hEl,
                  h('div', { class: 'spread rf-band-foot' }, h('span', { class: 'hint mono' }, fmtLive(radio)), saveB)
                )
          );
          return renderCard(
            h('div', { class: 'spread', style: { width: '100%' } },
              row(8, dot(radio?.ap_enabled ? 'ok' : radio?.disabled ? '' : 'warn'), h('h3', null, title), renderBadge(is5g ? 'info' : 'ok', fmtLive(radio))),
              enSw),
            form,
            null,
            'rf-band-card'
          );
        };

        host.appendChild(h('div', { class: 'dual-panel-grid rf-dual-grid' },
          renderBandCard('5g', radio5g, primary5g),
          renderBandCard('2g', radio2g, primary2g)));
      }

      // EXTRA / GUEST / IoT SSIDs
      const enabledCnt = ssids.filter((s) => !s.disabled).length;
      host.appendChild(
        renderCard(
          h(
            'div',
            { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
            row(8, h('h3', null, `访客与智能家居独立网络 (${ssidsKnown ? extraSsids.length : '—'})`), mloState.managed ? renderBadge('muted', '独立 SSID · 不影响 MLO 主网') : null),
            h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay || ssidFailed, onClick: () => openExtraModal(ctx, { mode: 'create', radioMap, isReplay, onDone: loadAndRender }) }, '+ 新建访客 / 独立 Wi-Fi')
          ),
          renderDataTable(
            [
              { key: 'ssid', label: '无线名称', render: (r) => row(6, h('strong', null, r.ssid || '(未命名)'), isThirdPartyMloItem(r, radioMap) ? renderBadge('warn', '第三方 MLD · 只读') : null, r.hidden ? renderBadge('muted', '隐藏') : null, r.isolate || r.network === 'guest' ? renderBadge('warn', '终端隔离') : null) },
              { key: 'device', label: '频段', render: (r) => bandBadge(r, radioMap) },
              { key: 'encryption', label: '加密模式', render: (r) => ENC_SHORT[r.encryption] || r.encryption || '开放无密码' },
              { key: 'ap_enabled', label: '广播状态', render: (r) => row(6, dot(r.disabled ? '' : r.ap_enabled ? 'ok' : 'warn'), r.disabled ? '已停用' : r.ap_enabled ? '广播中' : '待就绪') },
              {
                key: 'actions',
                label: '操作',
                align: 'right',
                render: (r) => {
                  if (isThirdPartyMloItem(r, radioMap)) {
                    return renderBadge('warn', '第三方 MLD · 只读');
                  }
                  const role = String(r.role || '').toLowerCase();
                  const lockedPrimary = !r.disabled && (isZmeshAp(r) || role === 'mlo' || r.is_primary === true);
                  const editLocked = isReplay || r.readonly === true || isManagedMloRef(r) || role === 'mlo';
                  return h(
                    'div',
                    { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
                    h('button', { type: 'button', class: 'btn', disabled: editLocked, title: editLocked && !isReplay ? '受管或只读热点不可通过通用编辑器修改' : undefined, onClick: () => openExtraModal(ctx, { mode: 'edit', item: r, radioMap, isReplay, onDone: loadAndRender }) }, '编辑'),
                    h('button', { type: 'button', class: 'btn btn-danger', disabled: isReplay || lockedPrimary, title: lockedPrimary ? '主用 / 受管热点受保护，不可直接删除' : undefined, onClick: () => openDeleteModal(ctx, r, enabledCnt, radioMap, loadAndRender) }, '删除')
                  );
                },
              },
            ],
            extraSsids,
            mloState.managed ? '暂无附加独立网络；如需连接仅支持 2.4G WPA2 的老旧智能家电，可点击右上角新建。' : '暂无访客或附加独立网络，点击右上角即可创建。'
          )
        )
      );

      // FLAT SPECTRUM & CHANNEL RECOMMENDATION CARD (Zero <details>)
      host.appendChild(
        buildFlatSpectrumCard(ctx, {
          radio5g,
          radio2g,
          openByDefault: Boolean(opts.openSpectrum),
          isReplay,
          onApply: (k, ch) => chHooks[k]?.(ch),
          vs,
          onBusyChange: (b) => { spectrumLoading = Boolean(b); },
        })
      );
      opts.openSpectrum = false;

      const isActiveMloOp = (mloState.opPhase === 'running' || mloState.opPhase === 'pending')
        && (mloState.opTarget === 'enable' || mloState.opTarget === 'disable')
        && Boolean(mloState.operationId);
      if (mloState.pending && isActiveMloOp && !pollStoppedOnTimeout) {
        pendingRetryCount = 0;
        startMloPoll(mloState.opTarget, mloState.operationId, mlo.op_deadline_sec);
      } else if (mloState.pending && mloState.opPhase !== 'running' && mloState.opPhase !== 'pending' && !pollStoppedOnTimeout) {
        if (pendingRetryCount < 8) {
          pendingRetryCount += 1;
          scheduleSimpleRefresh(2000);
        }
      } else {
        pendingRetryCount = 0;
      }

      if (typeof window !== 'undefined' && vs && !vs.spectrumData && !vs.spectrumAutoFetched && !mloState.pending) {
        vs.spectrumAutoFetched = true;
        ctx.api.get('/api/wireless/spectrum').then((spec) => {
          if (!wrap.isConnected || !spec || !Array.isArray(spec.channels) || !spec.channels.length) return;
          vs.spectrumData = spec;
          if (!localDirty && submitting === 0 && !loading && !pollingActive) loadAndRender();
        }).catch(() => {});
      }
    } finally {
      loading = false;
    }
  }

  await loadAndRender();
  return wrap;
}
