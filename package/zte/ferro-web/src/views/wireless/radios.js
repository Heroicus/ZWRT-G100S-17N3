// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Unified Wi-Fi Settings — Strict MLO Single-Entry, Zero-Auto Safe RF Matrix & Spectrum Panel

import {
  h,
  clearEl,
  renderPasswordToggle,
  renderSelect,
  renderSwitchRow,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
} from '../../lib/ui-kit.js';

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
const TXPOWER_OPTIONS = [
  ['auto', '自动满功 (Auto)'],
  ['23', '23 dBm (高功率)'],
  ['20', '20 dBm (标准满功)'],
  ['17', '17 dBm (均衡)'],
  ['14', '14 dBm (节能)'],
  ['10', '10 dBm (低干扰)'],
  ['custom', '自定义功率 (dBm)…'],
];
const ENC_OPTIONS = [
  ['sae', 'WPA3-SAE（推荐 · Wi-Fi 7）'],
  ['sae-mixed', 'WPA2 / WPA3 混合（最佳兼容）'],
  ['psk2', 'WPA2-PSK（传统终端兼容）'],
  ['none', '开放无密码（不加密）'],
];
const ENC_SHORT = {
  sae: 'WPA3-SAE',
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

// Fixed-only 2.4G channels (ZERO 'auto' — prevents MT7993 single-wiphy ACS -EBUSY!)
function ch2gOpts(country) {
  const max = country === 'US' || country === 'TW' ? 11 : 13;
  return Array.from({ length: max }, (_, i) => {
    const n = i + 1;
    const rec = n === 1 || n === 6 || n === 11 ? ' · 推荐' : '';
    return [String(n), `信道 ${n} (${2407 + n * 5} MHz${rec})`];
  });
}

// Fixed-only 5G channels constrained by width (ZERO 'auto', NO 149+160MHz, NO 165+>=40MHz!)
function ch5gOpts(htmode) {
  const w = widthOf(htmode);
  const nums = w >= 160 ? CH_5G_160 : w <= 20 ? CH_5G_20 : CH_5G_80_40;
  return nums.map((n) => {
    const dfs = n >= 52 && n <= 64;
    const rec = w >= 160 ? n === 36 : n === 36 || n === 149;
    return [String(n), `信道 ${n} (${5000 + n * 5} MHz${dfs ? ' · DFS' : rec ? ' · 推荐' : ''})`];
  });
}

function fix2gCh(raw, country) {
  const opts = ch2gOpts(country);
  const s = String(raw || '').trim();
  if (opts.some(([v]) => v === s)) return { value: s, adjusted: false, reason: '' };
  if (!s || s === 'auto' || s === '0') {
    return { value: '6', adjusted: true, reason: '单芯多频禁止自动信道 (Auto)，已预选固定信道 6。' };
  }
  const fb = Number(s) > 11 ? '11' : '6';
  return { value: fb, adjusted: true, reason: `${country} 地区不支持 2.4G 信道 ${s}，已调整为信道 ${fb}。` };
}

function fix5gCh(raw, htmode) {
  const w = widthOf(htmode);
  const opts = ch5gOpts(htmode);
  const s = String(raw || '').trim();
  if (opts.some(([v]) => v === s)) {
    const n = Number(s);
    const reason =
      w >= 160
        ? '160 MHz 跨 52–64 雷达段，生效需约 60 秒 DFS 检测。'
        : n >= 52 && n <= 64
          ? '所选为 DFS 雷达信道，生效需约 60 秒检测。'
          : '';
    return { value: s, adjusted: false, reason };
  }
  const fb = w >= 160 ? '36' : '149';
  const reason =
    !s || s === 'auto' || s === '0'
      ? `单芯多频禁止自动信道 (Auto)，已预选固定信道 ${fb}。`
      : w >= 160
        ? `160 MHz 不支持信道 ${s}，已自动调整至信道 36（含 60 秒 DFS 检测）。`
        : `${w} MHz 不支持信道 ${s}，已调整至固定信道 ${fb}。`;
  return { value: fb, adjusted: true, reason };
}

function resolveRadios(radios) {
  const list = Array.isArray(radios) ? radios : [];
  const radio2g = list.find((r) => String(r.band || '').toLowerCase() === '2g') || list.find((r) => r.name === 'radio0' && String(r.band || '').toLowerCase() !== '5g') || null;
  const radio5g = list.find((r) => String(r.band || '').toLowerCase() === '5g') || list.find((r) => r.name === 'radio1' && r !== radio2g) || null;
  return { radio2g, radio5g, radioMap: { r2g: radio2g?.name || 'radio0', r5g: radio5g?.name || 'radio1' } };
}

function bandOf(item, rm) {
  const dev = String(item?.device || '').trim();
  if (item?.mlo || item?.mld || dev.includes(',')) return 'mlo';
  return dev === rm.r5g || dev === 'radio1' || dev.includes('5g') ? '5g' : '2g';
}
const devOf = (k, rm) => (k === 'mlo' ? `${rm.r2g},${rm.r5g}` : k === '5g' ? rm.r5g : rm.r2g);
const bandBadge = (it, rm) => {
  const k = bandOf(it, rm);
  return renderBadge(k === '2g' ? 'ok' : 'info', k === 'mlo' ? '2.4G + 5G (MLO)' : k === '5g' ? '5 GHz' : '2.4 GHz');
};
const secRef = (it) => it?.uci_section || it?.name || '';
const isExtra = (it) => Boolean(it?.isolate || it?.network === 'guest');
const isZmeshAp = (it) => /^zmesh_ap_/i.test(secRef(it));
const isZmeshExt = (it) => /^zmesh_ext/i.test(secRef(it));
const isDefaultRadio = (it) => /^default_radio/i.test(secRef(it));

function pickActiveFirst(list) {
  return (
    list.find((s) => !s.disabled && s.ap_enabled === true && isZmeshAp(s)) ||
    list.find((s) => !s.disabled && s.ap_enabled === true && !isDefaultRadio(s)) ||
    list.find((s) => !s.disabled && s.ap_enabled === true) ||
    list.find((s) => !s.disabled && isZmeshAp(s)) ||
    list.find((s) => !s.disabled) ||
    list[0] ||
    null
  );
}

function pickPrimarySsid(ssids, radioMap, band) {
  return pickActiveFirst(ssids.filter((s) => !isExtra(s) && bandOf(s, radioMap) === band));
}

function pickPrimaryMlo(ssids, mloIfaces, mlo) {
  return (
    pickActiveFirst(mloIfaces.filter((s) => !isExtra(s))) ||
    (mlo?.ssid ? pickActiveFirst(ssids.filter((s) => !isExtra(s) && s.ssid === mlo.ssid)) : null) ||
    pickActiveFirst(ssids.filter((s) => !isExtra(s)))
  );
}
const fmtLive = (r) => {
  if (!r) return '未检出射频';
  const ch = r.active_channel && r.active_channel !== 'auto' ? `信道 ${r.active_channel}` : r.channel && r.channel !== 'auto' ? `信道 ${r.channel}` : '待定信道';
  return `${ch} · ${r.active_width_mhz ? `${r.active_width_mhz} MHz` : r.htmode || '--'}`;
};

function resolveMlo(mlo, mloIfaces, mloFlag) {
  const supported = mlo?.supported !== false;
  const reason = String(mlo?.reason || mlo?.last_error || '').trim();
  const active = Boolean(mlo?.active);
  const managed = Boolean(mlo?.managed || mlo?.configured || mloIfaces.length > 0 || mloFlag);
  const links = mlo?.links != null && !Number.isNaN(Number(mlo.links)) ? Number(mlo.links) : active ? 2 : 0;
  const max = Math.max(2, Number(mlo?.max_links || mlo?.total_links || 2));
  if (managed) {
    if (active && links >= 2) return { managed: true, supported, active: true, links, reason, tone: 'ok', badgeText: `2.4G + 5G 双链路聚合 · ${mlo?.ifname || 'zte-mld0'}` };
    if (links === 1) return { managed: true, supported, active: false, links, reason: reason || '仅单链路在线 (1/2)，请核查 2.4G / 5G 固定信道。', tone: 'warn', badgeText: `单链路运行 (${links}/${max})` };
    return { managed: true, supported, active: false, links, reason, tone: 'warn', badgeText: `待就绪 (${links}/${max})` };
  }
  return { managed: false, supported, active: false, links: 0, reason, tone: supported ? 'muted' : 'warn', badgeText: supported ? '未开启' : '需调整条件' };
}

function resolveMru(mruLive) {
  const m = mruLive?.mru || null;
  if (!m) return { supported: true, on: false, tone: 'muted', badgeText: '未采集', reason: '未采集到 5G MRU 状态，切换将直接下发。' };
  const sup = m.supported !== false;
  const cfg = Boolean(m.configured);
  if (!sup) return { supported: false, on: false, tone: 'muted', badgeText: '不可用', reason: m.reason || '需先在 5G 启用 Wi-Fi 7。' };
  if (m.pending) return { supported: true, on: cfg, tone: 'warn', badgeText: '待生效', reason: m.reason || '无线重载后生效。' };
  if (m.active === true) return { supported: true, on: true, tone: 'ok', badgeText: '已激活', reason: m.reason || '5G 自动打孔抗干扰已开启。' };
  if (m.active === false) return { supported: true, on: cfg, tone: cfg ? 'warn' : 'muted', badgeText: cfg ? '未激活' : '已关闭', reason: m.reason || '自动打孔已关闭。' };
  return { supported: true, on: cfg, tone: cfg ? 'warn' : 'muted', badgeText: cfg ? '待确认' : '默认', reason: m.reason || '沿用固件默认策略。' };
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
  let tpl = isEdit ? (item.isolate ? 'guest' : 'standard') : 'guest';
  const ssidIn = h('input', { class: 'input', type: 'text', maxlength: 32, disabled: isReplay, placeholder: '1–32 字节名称', value: isEdit ? item.ssid || '' : 'FerroOS-Guest' });
  const bandOpts = [['2g', `2.4 GHz (${radioMap.r2g} · 兼容 IoT)`], ['5g', `5 GHz (${radioMap.r5g} · 高速)`]];
  const bInit = isEdit ? bandOf(item, radioMap) : '2g';
  const bandSel = buildSel(bandOpts, bandOpts.some(([v]) => v === bInit) ? bInit : '2g', isReplay);
  const encSel = buildSel(ENC_OPTIONS, isEdit ? String(item.encryption || 'none') : 'sae-mixed', isReplay, (v) => ENC_SHORT[v] || v);
  const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay, style: { flex: '1 1 0', minWidth: 0 }, placeholder: isEdit && item.has_key ? '留空保持原密码不变' : '8–63 字节 Wi-Fi 密码' });
  const pwdLbl = h('label', null, 'Wi-Fi 密码');
  const pwdF = h('div', { class: 'field' }, pwdLbl, pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
  const openW = renderAlert('warn', '开放无密码网络', '周边设备无需密码即可连接，请谨慎使用并开启隔离。');
  const hidC = h('input', { type: 'checkbox', checked: Boolean(isEdit && item.hidden), disabled: isReplay });
  const isoC = h('input', { type: 'checkbox', checked: Boolean(isEdit ? item.isolate : true), disabled: isReplay });
  const enC = h('input', { type: 'checkbox', checked: isEdit ? !item.disabled : true, disabled: isReplay });

  const syncEnc = () => {
    const open = encSel.value === 'none' || encSel.value === 'owe';
    pwdF.style.display = open ? 'none' : 'flex';
    openW.style.display = encSel.value === 'none' ? 'block' : 'none';
    pwdLbl.textContent = !open && (!isEdit || !item.has_key) ? 'Wi-Fi 密码（必填 · 8–63 字节）' : 'Wi-Fi 密码（留空保持不变）';
  };
  encSel.addEventListener('change', syncEnc);
  syncEnc();

  const tplWrap = h('div', { class: 'scenario-pills' });
  if (!isEdit) {
    const btns = [];
    for (const [id, lbl, fn] of [
      ['guest', '访客 Wi-Fi', () => { isoC.checked = true; bandSel.value = '2g'; encSel.value = 'sae-mixed'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-IoT') ssidIn.value = 'FerroOS-Guest'; }],
      ['iot', '智能家居 (2.4G WPA2)', () => { isoC.checked = false; bandSel.value = '2g'; encSel.value = 'psk2'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-Guest') ssidIn.value = 'FerroOS-IoT'; }],
      ['standard', '普通附加网络', () => { isoC.checked = false; if (ssidIn.value === 'FerroOS-Guest' || ssidIn.value === 'FerroOS-IoT') ssidIn.value = ''; }],
    ]) {
      const b = h('button', { type: 'button', class: `scenario-pill ${tpl === id ? 'active' : ''}`.trim(), onClick: () => { tpl = id; btns.forEach((x) => { x.b.className = `scenario-pill ${x.id === tpl ? 'active' : ''}`.trim(); }); fn(); syncEnc(); } }, lbl);
      btns.push({ id, b });
      tplWrap.appendChild(b);
    }
  }

  const subB = h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay }, isEdit ? '保存更改' : '创建无线网络');
  subB.addEventListener('click', async () => {
    const ssid = ssidIn.value.trim();
    if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的 Wi-Fi 名称', 'warn');
    const enc = encSel.value;
    const open = enc === 'none' || enc === 'owe';
    const key = pwdIn.value;
    if (!open && (!isEdit || !item.has_key) && !key) return ctx.store.toast('加密网络必须填写 8–63 字节密码', 'warn');
    if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('Wi-Fi 密码需在 8–63 字节之间', 'warn');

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
    isEdit ? `编辑无线网络 · ${item.ssid || item.name}` : '新建独立 / 访客 Wi-Fi',
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      !isEdit ? h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } }, h('span', { class: 'hint' }, '网络模板'), tplWrap) : null,
      fld('Wi-Fi 名称 (SSID)', ssidIn),
      h('div', { class: 'grid-2' }, fld('工作频段', bandSel), fld('加密方式', encSel)),
      pwdF,
      openW,
      renderSwitchRow('隐藏无线网络名称', '扫描不可见，需手动输入名称连接', hidC),
      renderSwitchRow('无线终端隔离 (AP Isolation)', '禁止同热点无线终端互访（无线层客户端隔离）', isoC),
      renderSwitchRow('启用该无线网络', '关闭后保留配置并暂停广播', enC)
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

function openMloModal(ctx, { nextVal, has11r, mlo, onDone }) {
  const label = nextVal ? (has11r ? '关闭 802.11r 并开启 MLO' : '确认开启 MLO') : '确认关闭 MLO';
  const okB = h('button', { type: 'button', class: `btn ${nextVal ? 'btn-primary' : 'btn-danger'}` }, label);
  okB.addEventListener('click', async () => {
    okB.disabled = true;
    okB.textContent = '正在下发…';
    try {
      const body = { action: 'set_mlo', mlo: nextVal, enabled: nextVal };
      if (nextVal && has11r) body.disable_80211r = true;
      const res = await ctx.api.post('/api/wireless/radios', body, { timeoutMs: 60000 });
      if (res?.ok === false) throw new Error(res?.message || res?.error || '切换失败');
      ctx.store.closeModal();
      ctx.store.toast(nextVal ? '已下发开启 MLO，正在平滑重载双链路…' : '已下发关闭 MLO，正在恢复分频热点…', 'ok', 5000);
      if (onDone) onDone(nextVal);
    } catch (e) {
      ctx.store.toast(`切换 MLO 失败：${e?.message || e}`, 'danger');
      okB.disabled = false;
      okB.textContent = label;
    }
  });

  const alert = nextVal
    ? has11r
      ? renderAlert('warn', '已开启 802.11r 快速漫游，与 MLO 冲突', '确认后将自动关闭 802.11r 并开启 MLO（WPA3-SAE，重启约 6–10 秒）。')
      : renderAlert('info', '开启 Wi-Fi 7 MLO 双频融合', '2.4G 与 5G 将合并为单一 WPA3-SAE 融合入口，重启约 6–10 秒。')
    : renderAlert('warn', '关闭 Wi-Fi 7 MLO', '关闭后恢复独立 2.4G / 5G 热点，设备将短暂重连 6–10 秒。');

  ctx.store.openModal(
    nextVal ? (has11r ? '自动关闭 802.11r 并开启 MLO' : '开启 Wi-Fi 7 MLO 双频融合') : '关闭 Wi-Fi 7 MLO 双频融合',
    h('div', { class: 'stack', style: { gap: '12px' } }, alert, mlo?.ssid ? h('div', { class: 'hint mono' }, `融合网络：${mlo.ssid}`) : null),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), okB)
  );
}

function buildSpectrumDetails(ctx, { openByDefault, isReplay, onApply }) {
  const body = h('div', { class: 'details-body' }, h('div', { class: 'hint' }, '展开查看 2.4G / 5G 实时底噪与信道占用率。'));
  let loaded = false;

  async function load() {
    clearEl(body);
    body.appendChild(h('div', { class: 'hint' }, '正在读取频谱遥测…'));
    try {
      const spec = await ctx.api.get('/api/wireless/spectrum');
      const rows = Array.isArray(spec?.channels) ? spec.channels : [];
      clearEl(body);
      if (spec?.telemetry_state === 'unsupported' && rows.every((r) => r.noise_dbm == null && r.busy_pct == null)) {
        body.appendChild(renderAlert('info', '当前驱动未上报底噪或占用率', '仍展示各频段实测信道与频宽。'));
      }
      if (!rows.length) {
        body.appendChild(h('div', { class: 'empty-box' }, '暂未读取到频谱信道数据。'));
        return;
      }
      const grid = h('div', { class: 'rf-dual-grid' });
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
            { class: 'rf-band-col' },
            h('div', { class: 'rf-band-head' }, h('strong', null, is5g ? '5 GHz 频谱' : '2.4 GHz 频谱'), renderBadge(is5g ? 'info' : 'ok', `信道 ${curCh || '--'} · ${bwTxt}`)),
            h('div', { class: 'spread', style: { fontSize: '12.5px' } }, h('span', { class: 'hint' }, '环境底噪'), h('strong', { class: 'mono' }, r.noise_dbm != null ? `${r.noise_dbm} dBm` : '未上报')),
            h(
              'div',
              { class: 'stack', style: { gap: '4px' } },
              h('div', { class: 'spread', style: { fontSize: '12.5px' } }, h('span', { class: 'hint' }, '信道占用率'), h('strong', { class: 'mono' }, busy != null ? `${busy}%` : '未上报')),
              h('div', { style: { height: '7px', borderRadius: '99px', background: 'var(--line)', overflow: 'hidden' } }, h('div', { style: { height: '100%', width: `${busy != null ? Math.min(100, Math.max(4, busy)) : 0}%`, background: barCol, borderRadius: '99px' } }))
            ),
            onApply
              ? h('div', { class: 'spread' }, h('span', { class: 'hint' }, `安全固定推荐：信道 ${recCh}`), h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: () => onApply(is5g ? '5g' : '2g', recCh) }, `采用信道 ${recCh}`))
              : null
          )
        );
      }
      body.appendChild(grid);
      body.appendChild(h('div', { class: 'spread' }, h('span', { class: 'hint' }, '固定信道推荐永不选用 Auto，规避单芯扫描冲突。'), h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '重新采样')));
      loaded = true;
    } catch (e) {
      clearEl(body);
      body.appendChild(renderAlert('danger', '读取频谱失败', h('div', { class: 'spread' }, h('span', null, String(e?.message || e)), h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '重试'))));
    }
  }

  const det = h(
    'details',
    { class: 'details-card', open: openByDefault ? true : undefined },
    h('summary', null, row(8, h('span', null, '信道频谱扫描与推荐'), renderBadge('muted', '实时底噪 / 占用率'))),
    body
  );
  det.addEventListener('toggle', () => { if (det.open && !loaded) load(); });
  if (openByDefault) load();
  return det;
}

export async function renderRadiosTab(ctx, opts = {}) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);

  let pollTimer = null;
  const stopPoll = () => { if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; } };
  wrap._cleanup = stopPoll;

  function pollReady(expectMlo, left = 8) {
    stopPoll();
    pollTimer = setTimeout(async () => {
      if (!wrap.isConnected) return;
      try {
        const res = await ctx.api.get('/api/wireless/radios');
        const liveMlo = res?.wifi7_live?.mlo || {};
        const ready = expectMlo
          ? Boolean(liveMlo.active && Number(liveMlo.links || 0) >= 2)
          : (res?.radios || []).filter((r) => !r.disabled).every((r) => r.ap_enabled);
        if (ready || left <= 1) return loadAndRender();
      } catch (_) {}
      if (left > 1) pollReady(expectMlo, left - 1);
      else loadAndRender();
    }, 2000);
  }

  async function loadAndRender() {
    stopPoll();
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
    const mloState = resolveMlo(mlo, mloIfaces, data.mlo_enabled);
    const mruState = resolveMru(data.mru_live || ssidsData.mru_live);
    const has11r = Boolean(roamData.ieee80211r) || /802\.11r|快速漫游/i.test(mloState.reason);
    const chHooks = {};

    const buildMruRow = () => {
      const mruChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: mruState.on, disabled: isReplay || !mruState.supported });
      mruChk.addEventListener('change', async () => {
        const next = mruChk.checked;
        mruChk.disabled = true;
        try {
          const r = await ctx.api.post('/api/wireless/radios', { action: 'set_mru', enabled: next, mru: next }, { timeoutMs: 60000 });
          if (r?.ok === false) throw new Error(r?.message || r?.error || '切换失败');
          ctx.store.toast(next ? '已开启 5 GHz MRU 抗干扰' : '已关闭 5 GHz MRU 抗干扰', 'ok');
          await loadAndRender();
        } catch (e) {
          mruChk.checked = !next;
          mruChk.disabled = isReplay || !mruState.supported;
          ctx.store.toast(`切换 MRU 失败：${e?.message || e}`, 'danger');
        }
      });
      return renderSwitchRow(row(8, h('span', null, '5 GHz 宽频抗干扰 (MRU 打孔)'), renderBadge(mruState.tone, mruState.badgeText)), mruState.reason, mruChk);
    };

    let extraSsids = [];

    if (mloState.managed) {
      // STRICT SINGLE UNIFIED MLO ENTRY
      const primaryMlo = pickPrimaryMlo(ssids, mloIfaces, mlo);
      extraSsids = ssids.filter((s) => {
        if (primaryMlo && (s === primaryMlo || (s.mld && primaryMlo.mld && s.mld === primaryMlo.mld))) return false;
        if (s.disabled && isDefaultRadio(s) && primaryMlo && !primaryMlo.disabled) return false;
        return true;
      });

      const initCountry = radio5g?.country || radio2g?.country || 'CN';
      const initHt2 = radio2g?.htmode || 'EHT40';
      const initHt5 = radio5g?.htmode || 'EHT160';
      const s2 = fix2gCh(radio2g?.channel, initCountry);
      const s5 = fix5gCh(radio5g?.channel, initHt5);

      const mloSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: true, disabled: isReplay, 'aria-label': 'MLO 总开关' });
      mloSw.addEventListener('change', () => {
        mloSw.checked = true;
        if (!isReplay) openMloModal(ctx, { nextVal: false, has11r: false, mlo, onDone: () => { mloSw.disabled = true; pollReady(false, 8); } });
      });
      const bcSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: primaryMlo ? !primaryMlo.disabled : true, disabled: isReplay || ssidFailed });
      const ssidIn = h('input', { class: 'input', type: 'text', maxlength: 32, disabled: isReplay || ssidFailed, placeholder: '统一 Wi-Fi 名称 (1–32 字节)', value: primaryMlo?.ssid || mlo.ssid || '' });
      const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay || ssidFailed, style: { flex: '1 1 0', minWidth: 0 }, placeholder: primaryMlo?.has_key ? '已设密码，留空保持不变' : '8–63 字节 Wi-Fi 密码' });
      const hidChk = h('input', { type: 'checkbox', checked: Boolean(primaryMlo?.hidden), disabled: isReplay || ssidFailed });
      const ctrySel = buildSel(COUNTRY_OPTIONS, initCountry, isReplay, (v) => `${v} · 自定义地区`);

      const ch2Sel = buildSel(ch2gOpts(initCountry), s2.value, isReplay || !radio2g);
      const ht2Sel = buildSel(HTMODE_2G, initHt2, isReplay || !radio2g);
      const pwr2 = buildTxPower(radio2g?.txpower ?? 'auto', isReplay || !radio2g);
      const h2 = h('div', { class: 'hint', style: { color: s2.adjusted ? 'var(--amber)' : 'var(--muted)' } }, s2.reason);

      const ch5Sel = buildSel(ch5gOpts(initHt5), s5.value, isReplay || !radio5g);
      const ht5Sel = buildSel(HTMODE_5G, initHt5, isReplay || !radio5g);
      const pwr5 = buildTxPower(radio5g?.txpower ?? 'auto', isReplay || !radio5g);
      const h5 = h('div', { class: 'hint', style: { color: s5.adjusted || s5.reason ? 'var(--amber)' : 'var(--muted)' } }, s5.reason);

      const sync2 = () => {
        const r = fix2gCh(ch2Sel.value, ctrySel.value);
        setOpts(ch2Sel, ch2gOpts(ctrySel.value), r.value);
        h2.textContent = r.reason;
        h2.style.color = r.adjusted ? 'var(--amber)' : 'var(--muted)';
      };
      const sync5 = () => {
        const r = fix5gCh(ch5Sel.value, ht5Sel.value);
        setOpts(ch5Sel, ch5gOpts(ht5Sel.value), r.value);
        h5.textContent = r.reason;
        h5.style.color = r.adjusted || r.reason ? 'var(--amber)' : 'var(--muted)';
      };
      ctrySel.addEventListener('change', sync2);
      ht5Sel.addEventListener('change', sync5);
      ch5Sel.addEventListener('change', sync5);

      chHooks['2g'] = (ch) => {
        const r = fix2gCh(ch, ctrySel.value);
        setOpts(ch2Sel, ch2gOpts(ctrySel.value), r.value);
        h2.textContent = `已采用推荐固定信道 ${r.value}，请保存生效。`;
        h2.style.color = 'var(--blue)';
        ctx.store.toast(`2.4 GHz 已填入推荐信道 ${r.value}`, 'info');
      };
      chHooks['5g'] = (ch) => {
        const r = fix5gCh(ch, ht5Sel.value);
        setOpts(ch5Sel, ch5gOpts(ht5Sel.value), r.value);
        h5.textContent = `已采用推荐固定信道 ${r.value}，请保存生效。`;
        h5.style.color = 'var(--blue)';
        ctx.store.toast(`5 GHz 已填入推荐信道 ${r.value}`, 'info');
      };

      const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: isReplay || ssidFailed }, '保存并应用全部 MLO 设置');
      const form = h(
        'form',
        {
          class: 'stack',
          style: { gap: '16px' },
          onSubmit: async (ev) => {
            ev.preventDefault();
            const ssid = ssidIn.value.trim();
            if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的统一 Wi-Fi 名称', 'warn');
            const key = pwdIn.value;
            if (!primaryMlo?.has_key && !key) return ctx.store.toast('MLO 必须设置 8–63 字节密码', 'warn');
            if (key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('Wi-Fi 密码需在 8–63 字节之间', 'warn');
            const p2 = pwr2.read();
            if (!p2.ok) return ctx.store.toast(`2.4 GHz：${p2.error}`, 'warn');
            const p5 = pwr5.read();
            if (!p5.ok) return ctx.store.toast(`5 GHz：${p5.error}`, 'warn');

            const country = ctrySel.value || 'CN';
            const ch2 = fix2gCh(ch2Sel.value, country).value;
            const ch5 = fix5gCh(ch5Sel.value, ht5Sel.value).value;
            const radiosPatch = [];
            if (radio2g || radioMap.r2g) {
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
              encryption: 'sae',
              hidden: hidChk.checked,
              country,
              radios: radiosPatch,
            };
            if (key) payload.key = key;

            const bcChanged = Boolean(primaryMlo) && Boolean(primaryMlo.disabled) !== !bcSw.checked;
            saveBtn.disabled = true;
            saveBtn.textContent = '正在原子下发并重启双频…';
            try {
              if (bcChanged) {
                const sp = {
                  action: 'save',
                  section: secRef(primaryMlo),
                  ...(primaryMlo.uci_section ? { uci_section: primaryMlo.uci_section } : { name: primaryMlo.name }),
                  ssid,
                  mlo: true,
                  encryption: 'sae',
                  has_existing_key: Boolean(primaryMlo.has_key || key),
                  disabled: !bcSw.checked,
                  enabled: bcSw.checked,
                };
                if (key) sp.key = key;
                const sr = await ctx.api.post('/api/wireless/ssids', sp, { timeoutMs: 60000 });
                if (sr?.ok === false) throw new Error(sr?.message || sr?.error || '广播开关更新失败');
              }
              const res = await ctx.api.post('/api/wireless/radios', payload, { timeoutMs: 60000 });
              if (res?.ok === false) throw new Error(res?.message || res?.error || '保存被拒绝');
              ctx.store.toast('MLO 融合与双频射频已下发，正在核验双链路…', 'ok', 5000);
              pollReady(true, 9);
            } catch (e) {
              ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
              saveBtn.disabled = isReplay || ssidFailed;
              saveBtn.textContent = '保存并应用全部 MLO 设置';
            }
          },
        },
        s2.adjusted || s5.adjusted
          ? renderAlert('warn', '已自动预选安全固定信道', `${[s2.adjusted ? `2.4G：${s2.reason}` : '', s5.adjusted ? `5G：${s5.reason}` : ''].filter(Boolean).join(' ')} 点击下方保存立即修复。`)
          : !mloState.active && mloState.reason
            ? renderAlert('warn', 'MLO 双链路尚未就绪', mloState.reason)
            : null,
        h(
          'div',
          { class: 'mlo-shared-box' },
          h(
            'div',
            { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
            h('div', null, h('strong', null, '统一共享设置'), h('div', { class: 'hint' }, '共享参数由此统一提交生效。')),
            h('label', { class: 'row', style: { gap: '8px', fontWeight: 600, fontSize: '13px', cursor: isReplay || ssidFailed ? 'not-allowed' : 'pointer' } }, '无线广播', bcSw)
          ),
          h(
            'div',
            { class: 'grid-2' },
            fld('统一 Wi-Fi 名称 (SSID)', ssidIn),
            fld(primaryMlo?.has_key ? '统一 Wi-Fi 密码（留空不改）' : '统一 Wi-Fi 密码', pwdWrap(pwdIn, renderPasswordToggle(pwdIn))),
            fld(
              '加密方式（已锁定防冲突）',
              h('div', { class: 'input spread', style: { background: 'var(--soft)', cursor: 'default' } }, h('strong', { style: { fontSize: '13.5px' } }, 'WPA3-SAE'), renderBadge('info', 'WPA3-SAE (MLO 强制要求)'))
            ),
            fld('国家 / 地区码（双频统一）', ctrySel)
          ),
          renderSwitchRow('隐藏无线网络名称 (隐藏 SSID)', '周边扫描不可见，需手动输入名称连接', hidChk),
          h('details', { class: 'details-card' }, h('summary', null, row(8, h('span', null, '高级 MLO 选项'), renderBadge(mruState.tone, `MRU ${mruState.badgeText}`))), h('div', { class: 'details-body' }, buildMruRow()))
        ),
        h(
          'div',
          { class: 'rf-dual-grid' },
          h(
            'div',
            { class: 'rf-band-col' },
            h('div', { class: 'rf-band-head' }, row(7, dot(radio2g?.ap_enabled ? 'ok' : 'warn'), h('strong', null, '2.4 GHz 射频')), renderBadge(radio2g?.ap_enabled ? 'ok' : 'warn', fmtLive(radio2g))),
            fld('固定信道（已禁用 Auto）', ch2Sel),
            fld('协议与频宽', ht2Sel),
            fld('发射功率', pwr2.sel),
            pwr2.customWrap,
            h2
          ),
          h(
            'div',
            { class: 'rf-band-col' },
            h('div', { class: 'rf-band-head' }, row(7, dot(radio5g?.ap_enabled ? 'ok' : 'warn'), h('strong', null, '5 GHz 射频')), renderBadge(radio5g?.ap_enabled ? 'info' : 'warn', fmtLive(radio5g))),
            fld('固定信道（已禁用 Auto · 联动频宽）', ch5Sel),
            fld('协议与频宽', ht5Sel),
            fld('发射功率', pwr5.sel),
            pwr5.customWrap,
            h5
          )
        ),
        h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } }, h('span', { class: 'hint' }, '原子提交平滑重启双频（约 6–8 秒），规避并发 ACS 冲突。'), saveBtn)
      );

      host.appendChild(
        renderCard(
          h(
            'div',
            { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
            row(8, h('h3', null, 'Wi-Fi 7 双频融合 (MLO)'), renderBadge(mloState.tone, row(6, dot(mloState.tone === 'ok' ? 'ok' : 'warn'), mloState.badgeText))),
            h('label', { class: 'row', style: { gap: '8px', fontWeight: 600, fontSize: '13px', cursor: isReplay ? 'not-allowed' : 'pointer' } }, 'MLO 融合', mloSw)
          ),
          form
        )
      );
    } else {
      // MLO OFF — CLEAN ENABLE BAR + INDEPENDENT 2.4G / 5G CARDS
      const primary2g = pickPrimarySsid(ssids, radioMap, '2g');
      const primary5g = pickPrimarySsid(ssids, radioMap, '5g');
      extraSsids = ssids.filter((s) => {
        if (s === primary2g || s === primary5g) return false;
        const band = bandOf(s, radioMap);
        if (s.disabled && isDefaultRadio(s) && ((band === '2g' && primary2g && !primary2g.disabled) || (band === '5g' && primary5g && !primary5g.disabled))) return false;
        return true;
      });

      const enMloBtn = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-sm btn-primary',
          disabled: isReplay || !(mloState.supported || has11r),
          onClick: () => openMloModal(ctx, { nextVal: true, has11r, mlo, onDone: () => { enMloBtn.disabled = true; enMloBtn.textContent = '切换中…'; pollReady(true, 10); } }),
        },
        has11r ? '开启 MLO (自动关 802.11r)' : '开启 Wi-Fi 7 MLO'
      );

      host.appendChild(
        renderCard(
          h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } }, row(8, h('h3', null, 'Wi-Fi 7 双频融合 (MLO)'), renderBadge(has11r || !mloState.supported ? 'warn' : 'muted', has11r ? '需关闭 802.11r' : mloState.supported ? '独立分频模式' : '需调整条件')), enMloBtn),
          h(
            'div',
            { class: 'stack', style: { gap: '10px' } },
            h('div', { class: 'hint' }, has11r ? '已开启 802.11r 快速漫游（与 MLO 互斥），点击右上角确认将自动关闭 802.11r 并开启 MLO。' : mloState.supported ? '开启后 2.4G 与 5G 合并为单一 Wi-Fi 7 MLO 入口。' : mloState.reason || '需同时启用同名同密码的 2.4G 与 5G EHT 主热点。'),
            h('details', { class: 'details-card' }, h('summary', null, row(8, h('span', null, '高级抗干扰选项'), renderBadge(mruState.tone, `MRU ${mruState.badgeText}`))), h('div', { class: 'details-body' }, buildMruRow()))
          )
        )
      );

      const renderBandCard = (bandKey, radio, pSsid) => {
        const is5g = bandKey === '5g';
        const title = is5g ? '5 GHz Wi-Fi' : '2.4 GHz Wi-Fi';
        const initC = radio?.country || radio5g?.country || radio2g?.country || 'CN';
        const initHt = radio?.htmode || (is5g ? 'EHT160' : 'EHT40');
        const san = is5g ? fix5gCh(radio?.channel, initHt) : fix2gCh(radio?.channel, initC);

        const enSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: radio ? !radio.disabled : false, disabled: isReplay || !radio });
        const ssidIn = h('input', { class: 'input', type: 'text', maxlength: 32, disabled: isReplay || !radio || ssidFailed, placeholder: `${title} 名称`, value: pSsid?.ssid || '' });
        const encSel = buildSel(ENC_OPTIONS, pSsid ? String(pSsid.encryption || 'none') : 'sae-mixed', isReplay || !radio || ssidFailed, (v) => ENC_SHORT[v] || v);
        const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay || !radio || ssidFailed, style: { flex: '1 1 0', minWidth: 0 }, placeholder: pSsid?.has_key ? '留空不改密码' : '8–63 字节密码' });
        const pwdF = fld(pSsid?.has_key ? 'Wi-Fi 密码（留空不改）' : 'Wi-Fi 密码', pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
        const syncP = () => { pwdF.style.display = encSel.value === 'none' || encSel.value === 'owe' ? 'none' : 'flex'; };
        encSel.addEventListener('change', syncP);
        syncP();

        const ctrySel = buildSel(COUNTRY_OPTIONS, initC, isReplay || !radio, (v) => `${v} · 自定义地区`);
        const chSel = buildSel(is5g ? ch5gOpts(initHt) : ch2gOpts(initC), san.value, isReplay || !radio);
        const htSel = buildSel(is5g ? HTMODE_5G : HTMODE_2G, initHt, isReplay || !radio);
        const pwr = buildTxPower(radio?.txpower ?? 'auto', isReplay || !radio);
        const hEl = h('div', { class: 'hint', style: { color: san.adjusted || san.reason ? 'var(--amber)' : 'var(--muted)' } }, san.reason);

        const syncCh = () => {
          const r = is5g ? fix5gCh(chSel.value, htSel.value) : fix2gCh(chSel.value, ctrySel.value);
          setOpts(chSel, is5g ? ch5gOpts(htSel.value) : ch2gOpts(ctrySel.value), r.value);
          hEl.textContent = r.reason;
          hEl.style.color = r.adjusted || r.reason ? 'var(--amber)' : 'var(--muted)';
        };
        (is5g ? [htSel, chSel] : [ctrySel]).forEach((el) => el.addEventListener('change', syncCh));

        chHooks[bandKey] = (ch) => {
          const r = is5g ? fix5gCh(ch, htSel.value) : fix2gCh(ch, ctrySel.value);
          setOpts(chSel, is5g ? ch5gOpts(htSel.value) : ch2gOpts(ctrySel.value), r.value);
          hEl.textContent = `已采用推荐信道 ${r.value}，请保存生效。`;
          hEl.style.color = 'var(--blue)';
          ctx.store.toast(`${title} 已填入推荐信道 ${r.value}`, 'info');
        };

        const saveB = h('button', { type: 'submit', class: 'btn btn-primary btn-sm', disabled: isReplay || !radio }, `保存 ${is5g ? '5G' : '2.4G'} 设置`);
        const form = h(
          'form',
          {
            class: 'stack',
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
                if (utf8Len(ssid) > 32) return ctx.store.toast('名称不能超过 32 字节', 'warn');
                if (!open && !pSsid?.has_key && !key) return ctx.store.toast(`${title} 开启加密必须设密码`, 'warn');
                if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('密码需在 8–63 字节之间', 'warn');
              }
              const safeCh = is5g ? fix5gCh(chSel.value, htSel.value).value : fix2gCh(chSel.value, ctrySel.value).value;
              saveB.disabled = true;
              saveB.textContent = '保存中…';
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
                }
                const rr = await ctx.api.post('/api/wireless/radios', { name: radio.name, device: radio.name, band: radio.band || bandKey, disabled: !enSw.checked, enabled: enSw.checked, channel: safeCh, htmode: htSel.value, txpower: pv.value, country: ctrySel.value || 'CN' }, { timeoutMs: 60000 });
                if (rr?.ok === false) throw new Error(rr?.message || rr?.error || '射频保存失败');
                ctx.store.toast(`${title} 已下发，正在重载…`, 'ok', 4000);
                pollReady(false, 7);
              } catch (e) {
                ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
                saveB.disabled = isReplay || !radio;
                saveB.textContent = `保存 ${is5g ? '5G' : '2.4G'} 设置`;
              }
            },
          },
          !radio
            ? h('div', { class: 'empty-box' }, `未检出 ${title} 硬件射频。`)
            : h(
                'div',
                { class: 'stack', style: { gap: '12px' } },
                san.adjusted ? renderAlert('warn', '已预选安全固定信道', san.reason) : null,
                fld('Wi-Fi 名称 (SSID)', ssidIn),
                fld('加密方式', encSel),
                pwdF,
                h('div', { class: 'grid-2' }, fld('固定信道（禁止 Auto）', chSel), fld('协议与频宽', htSel), fld('发射功率', pwr.sel), fld('国家 / 地区码', ctrySel)),
                pwr.customWrap,
                hEl,
                h('div', { class: 'spread' }, h('span', { class: 'hint mono' }, fmtLive(radio)), saveB)
              )
        );
        return renderCard(h('div', { class: 'spread', style: { width: '100%' } }, row(8, dot(radio?.ap_enabled ? 'ok' : radio?.disabled ? '' : 'warn'), h('h3', null, title)), enSw), form);
      };

      host.appendChild(h('div', { class: 'rf-dual-grid' }, renderBandCard('2g', radio2g, primary2g), renderBandCard('5g', radio5g, primary5g)));
    }

    // EXTRA / GUEST / IoT SSIDs
    const enabledCnt = ssids.filter((s) => !s.disabled).length;
    host.appendChild(
      renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
          row(8, h('h3', null, `访客与独立附加网络 (${extraSsids.length})`), mloState.managed ? renderBadge('muted', '兼容 WPA2 智能家居') : null),
          h('button', { type: 'button', class: 'btn btn-sm btn-primary', disabled: isReplay || ssidFailed, onClick: () => openExtraModal(ctx, { mode: 'create', radioMap, isReplay, onDone: loadAndRender }) }, '+ 新建独立 / 访客 Wi-Fi')
        ),
        renderDataTable(
          [
            { key: 'ssid', label: 'Wi-Fi 名称', render: (r) => row(6, h('strong', null, r.ssid || '(未命名)'), r.hidden ? renderBadge('muted', '隐藏') : null, r.isolate || r.network === 'guest' ? renderBadge('warn', '终端隔离') : null) },
            { key: 'device', label: '频段', render: (r) => bandBadge(r, radioMap) },
            { key: 'encryption', label: '加密', render: (r) => ENC_SHORT[r.encryption] || r.encryption || '开放无密码' },
            { key: 'ap_enabled', label: '状态', render: (r) => row(6, dot(r.disabled ? '' : r.ap_enabled ? 'ok' : 'warn'), r.disabled ? '已停用' : r.ap_enabled ? '广播中' : '未就绪') },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (r) => {
                const lockedPrimary = !r.disabled && isZmeshAp(r);
                return h(
                  'div',
                  { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
                  h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: () => openExtraModal(ctx, { mode: 'edit', item: r, radioMap, isReplay, onDone: loadAndRender }) }, '编辑'),
                  h('button', { type: 'button', class: 'btn btn-sm btn-danger', disabled: isReplay || lockedPrimary, title: lockedPrimary ? 'Mesh 主用热点受保护，不可直接删除' : undefined, onClick: () => openDeleteModal(ctx, r, enabledCnt, radioMap, loadAndRender) }, '删除')
                );
              },
            },
          ],
          extraSsids,
          mloState.managed ? '暂无附加网络；老旧 WPA2 设备可点右上角创建独立 2.4G 热点。' : '暂无访客或附加网络，点右上角创建。'
        )
      )
    );

    // COLLAPSED SPECTRUM SCAN
    host.appendChild(
      buildSpectrumDetails(ctx, {
        openByDefault: Boolean(opts.openSpectrum),
        isReplay,
        onApply: (k, ch) => chHooks[k]?.(ch),
      })
    );
    opts.openSpectrum = false;
  }

  await loadAndRender();
  return wrap;
}
