// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Optical PON, Full 23-Item Config & Diagnostics View

import { h, renderAlert, renderBadge, renderCard, renderDataTable, renderStatTile } from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const MODE_LBL = {
  xgpon: 'XG-PON (10G / 2.5G)',
  gpon: 'GPON (2.5G / 1.25G)',
  xgspon: 'XGS-PON (10G 对称)',
  epon: '1G-EPON (1.25G)',
  '10gepon_asym': '10G-EPON (10G / 1G)',
  '10gepon_sym': '10G-EPON (10G 对称)',
};
const DEF_MODES = Object.keys(MODE_LBL);
const OPTS = {
  opId: [['', '默认 / 不指定'], ['CTC', '中国电信 (CTC)'], ['CMCC', '中国移动 (CMCC)'], ['CUCC', '中国联通 (CUCC)']],
  omcc: [['', '自动匹配制式（默认）'], ['0x86', '0x86 (G.984/G.988 基础)'], ['0xa0', '0xa0 (G.988 标准 / 华为移动卡 O5 推荐)'], ['0xb0', '0xb0 (G.988 扩展)'], ['0xb4', '0xb4 (XG-PON / XGS-PON)'], ['0xc0', '0xc0 (G.988 扩展 v2)']],
  enh: [['auto', '自动协商（AES-CMAC / 华为 HMAC-SHA256 / 中兴 17B）'], ['itu-hmac-sha256', 'ITU-HMAC-SHA256（华为 MA5800）'], ['itu', 'ITU-T G.988 16B AES-CMAC'], ['zte', '中兴局端 17B AES-CMAC']],
  tx: [['5', '5 — 双通道自动（推荐）'], ['0', '0 — 原生硬件 FIFO'], ['1', '1 — UGEM DMA 环形队列'], ['2', '2 — 双路镜像']],
  ik: [['1', '1 — SetResp 下一帧激活（推荐）'], ['0', '0 — 立即激活'], ['2', '2 — SetResp+AVC 后激活']],
  oam: [['ctc', '中国电信 (CTC)'], ['cmcc', '中国移动 (CMCC)'], ['cucc', '中国联通 (CUCC)'], ['standard', 'IEEE 802.3ah 标准']],
  eponAuth: [['auto', '自动协商 (auto)'], ['loid', 'LOID 认证 (loid)'], ['mac', 'MAC 认证 (mac)']],
};

const normMode = (m) => { const s = String(m || '').trim().toLowerCase(); return !s || s === 'auto' ? 'xgpon' : s === '10gepon' ? '10gepon_asym' : s; };
const isEpon = (m) => ['epon', '10gepon_asym', '10gepon_sym'].includes(normMode(m));
const utf8Len = (s) => new TextEncoder().encode(String(s || '')).length;
const shortEquip = (m) => (m ? String(m).trim().split(/\s+/).pop().slice(0, 20) : '');
const fmtCnt = (v) => (v == null || Number.isNaN(Number(v)) ? '--' : Number(v).toLocaleString('en-US'));
const normMac = (raw) => {
  const s = String(raw || '').trim();
  return /^[0-9a-fA-F]{12}$/.test(s) ? s.toUpperCase().match(/.{2}/g).join(':') : s.replace(/-/g, ':').toUpperCase();
};
const tri = (v, ok, fail, okT = 'ok', failT = 'danger', inv = false) => {
  const t = v === true || v === 1 || v === '1';
  const f = v === false || v === 0 || v === '0';
  if (!t && !f) return { tone: 'muted', label: '未采集' };
  return (inv ? f : t) ? { tone: okT, label: ok } : { tone: failT, label: fail };
};
const rxPctOf = (v) => (v == null || Number.isNaN(Number(v)) ? null : ((Math.max(-32, Math.min(-5, Number(v))) + 32) / 27) * 100);
const rxQualOf = (v) => {
  if (v == null || Number.isNaN(Number(v))) return { tone: 'muted', text: '未检测到光信号' };
  const n = Number(v);
  if (n < -28) return { tone: 'danger', text: '光衰过大 (接近掉线)' };
  if (n < -24) return { tone: 'warn', text: '光衰偏大' };
  if (n <= -8) return { tone: 'ok', text: '光功率正常' };
  if (n <= -5) return { tone: 'warn', text: '收光偏强' };
  return { tone: 'danger', text: '收光过载' };
};

const mkField = (lbl, ctl, hint = '') => h('div', { class: 'field' }, h('label', null, lbl), ctl, hint ? h('small', { style: { fontSize: '12px', color: 'var(--muted)' } }, hint) : null);
const mkIn = (val, ph, dis, extra = {}) => {
  const el = h('input', { class: 'input mono', value: val ?? '', placeholder: ph, disabled: dis, ...extra });
  el.value = String(val ?? '');
  return el;
};
const mkSel = (opts, val, dis) => {
  const cur = String(val ?? '');
  const list = opts.some(([v]) => v === cur) || !cur ? opts : [...opts, [cur, `${cur}（当前配置）`]];
  const sel = h('select', { class: 'select', disabled: dis }, ...list.map(([v, l]) => h('option', { value: v, selected: v === cur }, l)));
  sel.value = cur;
  return sel;
};
const mkSw = (title, sub, chk, dis) => h('label', { class: 'switch-row', style: { cursor: dis ? 'not-allowed' : 'pointer' } },
  h('div', null, h('div', { style: { fontWeight: 600 } }, title), h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, sub)), chk);

function mkSecret(has, ph, dis) {
  let shown = false;
  const input = h('input', { class: 'input mono', type: 'password', style: { flex: '1', minWidth: '0' }, placeholder: has ? '已设置（留空保持不变）' : ph, disabled: dis });
  const tog = h('button', {
    type: 'button', class: 'btn btn-sm', style: { height: '38px', flex: 'none' }, disabled: dis,
    onClick: () => { shown = !shown; input.setAttribute('type', shown ? 'text' : 'password'); tog.textContent = shown ? '隐藏' : '显示'; },
  }, '显示');
  const clearChk = h('input', { type: 'checkbox', disabled: dis });
  clearChk.addEventListener('change', () => { if (clearChk.checked) input.value = ''; input.disabled = dis || clearChk.checked; });
  return {
    input, clearChk,
    node: h('div', { class: 'stack', style: { gap: '6px' } },
      h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, input, tog),
      h('div', { class: 'spread', style: { gap: '8px' } },
        renderBadge(has ? 'ok' : 'muted', has ? '已设置' : '未设置'),
        has ? h('label', { style: { display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '12px', color: 'var(--muted)' } }, clearChk, '清空已保存值') : null)),
  };
}

function openConfirm(ctx, title, summary, detail, confirmLbl, danger, onOk, onCancel = null) {
  ctx.store.openModal(title, renderAlert(danger ? 'danger' : 'warn', summary, detail),
    h('div', { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => { ctx.store.closeModal(); if (onCancel) onCancel(); } }, '取消'),
      h('button', { type: 'button', class: `btn ${danger ? 'btn-danger' : 'btn-primary'}`, onClick: async () => { ctx.store.closeModal(); await onOk(); } }, confirmLbl)));
}

function openOpticalDiagModal(ctx, pon, onRefresh) {
  const ddm = pon.optical_ddm || {}, omci = pon.omci || {}, dp = pon.datapath || {}, sd = pon.serdes || {};
  const losVal = pon.los ?? sd.los ?? omci.rx_los ?? null;
  const authOk = omci.authentication_meaning === 'authenticated' || pon.auth_status === 'authenticated';
  const oltVendor = omci.olt_vendor_id || pon.vendor_id || '--';
  const oltExtra = [omci.olt_equipment_id, omci.olt_version].filter(Boolean).join(' / ');
  const laser = tri(pon.tx_laser, '激光开启', '激光关闭', 'ok', 'warn');
  const srv = tri(dp.service_ready, '已就绪', '未就绪', 'ok', 'warn');
  const box = { padding: '14px 16px', borderRadius: '12px', background: 'var(--soft)', border: '1px solid var(--line)' };
  const pill = (t, s, st) => h('div', { style: { ...box, padding: '12px', display: 'flex', flexDirection: 'column', gap: '6px' } },
    h('div', { style: { fontSize: '12px', color: 'var(--muted)', fontWeight: 560 } }, t),
    h('div', null, renderBadge(st.tone, st.label)),
    h('div', { style: { fontSize: '12px', color: 'var(--sub)' } }, s));

  const body = h('div', { class: 'stack', style: { gap: '14px' } },
    h('div', { class: 'grid-4' },
      pill('SerDes PLL', '锁相环时钟锁定', tri(pon.pll_lock ?? sd.pll_lock ?? omci.pll_locked, '已锁定', '未锁定')),
      pill('SerDes CDR', '数据时钟恢复', tri(pon.cdr_lock ?? sd.cdr_lock ?? omci.cdr_locked, '已锁定', '未锁定')),
      pill('SerDes SYNC', 'PON 帧同步状态', tri(pon.sync_lock ?? sd.sync_lock ?? omci.sync_locked, '已锁定', '未锁定')),
      pill('光信号 LOS', losVal === true ? '请检查光纤衰减' : '收光链路检测', tri(losVal, '无光丢失', '信号丢失', 'ok', 'danger', true))),
    h('div', { style: box },
      h('div', { style: { fontSize: '13px', fontWeight: 640, marginBottom: '8px' } }, 'OMCI 管理通道与 OLT 信息'),
      h('dl', { class: 'kv-list' },
        h('dt', null, 'OLT 厂商'), h('dd', { class: 'mono' }, oltExtra ? `${oltVendor} (${oltExtra})` : oltVendor),
        h('dt', null, 'PON 状态 / 制式'), h('dd', { class: 'mono' }, `${pon.o_state_label || pon.o_state || '--'} · ${(pon.mode || '--').toUpperCase()}`),
        h('dt', null, 'ONU-ID / EqD'), h('dd', { class: 'mono' }, `${pon.onu_id ?? '--'} / ${pon.eqd ?? '--'}`),
        h('dt', null, 'OMCI 认证状态'), h('dd', null, renderBadge(authOk ? 'ok' : 'info', authOk ? '认证通过' : (pon.auth_status || '等待 OLT 认证'))),
        h('dt', null, 'OMCI 收发计数'), h('dd', { class: 'mono' }, `收 ${fmtCnt(omci.rx_messages ?? pon.omci_rx_messages)} / 发 ${fmtCnt(omci.tx_messages ?? pon.omci_tx_messages)}`),
        h('dt', null, 'MIB 实体数'), h('dd', { class: 'mono' }, (omci.mib_count ?? pon.mib_count) != null ? `${fmtCnt(omci.mib_count ?? pon.mib_count)} 项` : '--'),
        h('dt', null, '发射激光 / 光模块'), h('dd', null, `${pon.bosa_model || '未识别'} · `, renderBadge(laser.tone, laser.label)))),
    h('div', { style: box },
      h('div', { style: { fontSize: '13px', fontWeight: 640, marginBottom: '8px' } }, '光口网卡与收发统计'),
      h('dl', { class: 'kv-list' },
        h('dt', null, '光口 MAC'), h('dd', { class: 'mono' }, pon.pon_mac || '--'),
        h('dt', null, '克隆 MAC 配置'), h('dd', { class: 'mono' }, pon.macaddr || '未启用（出厂 MAC）'),
        h('dt', null, '光口收发包数'), h('dd', { class: 'mono' }, `收 ${fmtCnt(pon.pon_rx_pkts)} 包 / 发 ${fmtCnt(pon.pon_tx_pkts)} 包`),
        h('dt', null, '业务通道状态'), h('dd', null, renderBadge(srv.tone, srv.label), h('span', { class: 'mono', style: { marginLeft: '8px', fontSize: '12px', color: 'var(--muted)' } }, `${(dp.candidates || []).length} 条硬件流 · ${(omci.vlan_ids || []).length} 个 VLAN`)),
        h('dt', null, 'DDM 实时读数'), h('dd', { class: 'mono' }, `RX ${ddm.rx_dbm != null ? `${Number(ddm.rx_dbm).toFixed(2)} dBm` : '--'} · TX ${ddm.tx_dbm != null ? `${Number(ddm.tx_dbm).toFixed(2)} dBm` : '--'} · ${ddm.temp_c != null ? `${Number(ddm.temp_c).toFixed(1)} °C` : '--'} · ${ddm.voltage_v != null ? `${Number(ddm.voltage_v).toFixed(3)} V` : '--'} · ${ddm.bias_ma != null ? `${Number(ddm.bias_ma).toFixed(2)} mA` : '--'}`))));

  const refBtn = h('button', {
    type: 'button', class: 'btn',
    onClick: async () => {
      refBtn.disabled = true; refBtn.textContent = '采集中…';
      try {
        const fresh = await ctx.api.get('/api/v2/wan/pon');
        if (onRefresh) await onRefresh(fresh);
        openOpticalDiagModal(ctx, fresh, onRefresh);
        ctx.store.toast('光路诊断数据已更新', 'ok');
      } catch (err) {
        ctx.store.toast(`采集失败：${err?.message || err}`, 'danger');
        refBtn.disabled = false; refBtn.textContent = '重新检测';
      }
    },
  }, '重新检测');
  ctx.store.openModal('光路深度诊断', body, h('div', { class: 'row' }, refBtn, h('button', { type: 'button', class: 'btn btn-primary', onClick: () => ctx.store.closeModal() }, '关闭')));
}

function openToolModal(ctx, title, action, res, onRerun) {
  const peers = Array.isArray(res?.peers) ? res.peers : Array.isArray(res?.data?.peers) ? res.data.peers : null;
  let content;
  if (action === 'peers' && peers?.length && typeof peers[0] === 'object') {
    content = h('div', { class: 'stack', style: { gap: '10px' } },
      renderBadge('info', `发现 ${peers.length} 台同口 ONU`),
      renderDataTable([
        { key: 'onu_id', label: 'ONU-ID', mono: true },
        { key: 'serial_number', label: '序列号', mono: true, render: (r) => r.serial_number || r.sn || '--' },
        { key: 'vendor_id', label: '厂商', mono: true, render: (r) => r.vendor_id || r.vendor || '--' },
        { key: 'state', label: '状态', render: (r) => renderBadge('muted', String(r.state || r.o_state || '--')) },
      ], peers, '未发现同口 ONU'));
  } else {
    const txt = typeof res === 'string' ? res
      : Array.isArray(res?.lines) ? res.lines.join('\n')
        : Array.isArray(res?.events) && res.events.every((x) => typeof x === 'string') ? res.events.join('\n')
          : (typeof res?.output === 'string' && res.output.trim()) ? res.output
            : (typeof res?.raw === 'string' && res.raw.trim()) ? res.raw
              : JSON.stringify(res?.data ?? res?.frames ?? res?.events ?? res?.peers ?? res ?? {}, null, 2);
    content = h('div', { class: 'stack', style: { gap: '10px' } },
      res?.message ? renderAlert(res.ok === false ? 'warn' : 'info', res.message) : null,
      h('pre', { class: 'code-block' }, txt || '暂无输出'));
  }
  const rerun = h('button', {
    type: 'button', class: 'btn',
    onClick: async () => {
      rerun.disabled = true; rerun.textContent = '采集中…';
      try { openToolModal(ctx, title, action, await onRerun(), onRerun); }
      catch (err) { ctx.store.toast(`采集失败：${err?.message || err}`, 'danger'); rerun.disabled = false; rerun.textContent = '重新采集'; }
    },
  }, '重新采集');
  ctx.store.openModal(title, content, h('div', { class: 'row' }, rerun, h('button', { type: 'button', class: 'btn btn-primary', onClick: () => ctx.store.closeModal() }, '关闭')));
}

export async function renderPonTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const isReplay = ctx.api.isReplayMode();

  async function paint(prefetched = null) {
    let pon = prefetched;
    let fttr = null;
    try {
      const [ponRes, fttrRes] = await Promise.all([
        pon ? Promise.resolve(pon) : ctx.api.get('/api/v2/wan/pon'),
        ctx.api.get('/api/v2/wireless/fttr').catch(() => null),
      ]);
      pon = ponRes;
      fttr = fttrRes;
    } catch (err) {
      clearEl(wrap);
      wrap.appendChild(renderErrorBox('无法读取光模块状态', err));
      return;
    }
    clearEl(wrap);

    const ddm = pon.optical_ddm || {}, omci = pon.omci || {}, dp = pon.datapath || {};
    const fac = pon.factory || {}, caps = pon.capabilities || {};
    const isO5 = pon.o_state === 'O5';
    const authOk = omci.authentication_meaning === 'authenticated' || pon.auth_status === 'authenticated';
    const rxPct = rxPctOf(ddm.rx_dbm), rxQual = rxQualOf(ddm.rx_dbm);
    const laser = tri(pon.tx_laser, '激光开启', '激光关闭', 'ok', 'warn');
    const vlans = Array.isArray(omci.vlan_ids) ? omci.vlan_ids : [];
    const flows = Array.isArray(dp.candidates) ? dp.candidates : [];
    const facMac = fac.pon_mac || fac.mac || pon.pon_mac || '';

    if (pon.apply_state === 'failed') wrap.appendChild(renderAlert('danger', '上次光猫配置应用失败', '请核对光口参数或查看下方 PON 事件日志。'));
    else if (pon.apply_state === 'pending') wrap.appendChild(renderAlert('warn', '光猫配置正在应用中', '光口重新协商通常需数秒，请稍候刷新查看状态。'));

    wrap.appendChild(h('div', { class: 'stat-grid-5' },
      renderStatTile('PON 注册状态', isO5 ? 'O5 在线' : (pon.o_state || '--'), `${normMode(pon.mode).toUpperCase()} · ONU-ID ${pon.onu_id ?? '--'} · EqD ${pon.eqd ?? '--'}`, isO5 ? 'ok' : pon.o_state === 'NOT_PRESENT' ? 'neutral' : 'warn'),
      renderStatTile('LOID / OMCI 认证', authOk ? '认证通过' : (pon.loid ? '已配置' : '未配置'), `OLT ${omci.olt_vendor_id || '--'} · MIB ${omci.mib_count ?? '--'} · 收发 ${omci.rx_messages ?? 0}/${omci.tx_messages ?? 0}`, authOk ? 'ok' : 'info'),
      renderStatTile('接收光功率 RX', ddm.rx_dbm != null ? `${Number(ddm.rx_dbm).toFixed(2)} dBm` : '--', rxQual.text, rxQual.tone === 'muted' ? 'neutral' : rxQual.tone),
      renderStatTile('发射光功率 TX', ddm.tx_dbm != null ? `${Number(ddm.tx_dbm).toFixed(2)} dBm` : '--', `${pon.bosa_model ? `光模块 ${pon.bosa_model}` : '光模块未识别'} · ${laser.label}`, ddm.tx_dbm != null ? 'info' : 'neutral'),
      renderStatTile('温度 / 电压 / 偏流', ddm.temp_c != null ? `${Number(ddm.temp_c).toFixed(1)} °C` : '--', `${ddm.voltage_v != null ? `${Number(ddm.voltage_v).toFixed(2)} V` : '--'} · ${ddm.bias_ma != null ? `${Number(ddm.bias_ma).toFixed(1)} mA` : '--'}`, ddm.temp_c != null && Number(ddm.temp_c) >= 70 ? 'warn' : 'neutral')));

    // Symmetric dual-column Apple switches: Upstream PON & Downstream FTTR laser control
    const initEn = pon.enabled !== false && pon.enabled !== '0' && pon.enabled !== 0;
    const ponPresent = pon.pon_hardware_present !== false;
    const upSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: initEn && ponPresent, disabled: isReplay || !ponPresent, 'aria-label': '上行 PON 光口开关' });
    const applyPonEnabled = async (next) => {
      upSw.disabled = true;
      try {
        await ctx.api.post('/api/v2/wan/pon', { enabled: next });
        ctx.store.toast(next ? '已开启上行 PON 光口' : '已关闭上行 PON 光口', next ? 'ok' : 'warn');
        await paint();
      } catch (err) {
        upSw.checked = !next; upSw.disabled = isReplay || !ponPresent;
        ctx.store.toast(`切换上行光口失败：${err?.message || err}`, 'danger');
      }
    };
    upSw.addEventListener('change', () => {
      const next = Boolean(upSw.checked);
      if (!next) {
        upSw.checked = true;
        openConfirm(ctx, '确认关闭上行 PON 光口', '关闭上行 PON 光口将立即断开宽带', '停用内置光猫会中断运营商光纤连接，确认关闭吗？', '确认关闭上行光口', true, () => applyPonEnabled(false));
      } else applyPonEnabled(true);
    });

    const fttrCap = fttr?.capabilities || null;
    const fttrSup = fttrCap ? Boolean(fttrCap.supported) : null;
    const fttrConflict = Boolean(fttr?.ownership?.has_conflict);
    const oltLive = fttr?.olt_live || null;
    const fttrOpt = oltLive?.['光模块'] || {};
    const fttrLaserRaw = oltLive?.['下行激光已开启'] ?? fttrOpt?.['激光已开启'] ?? fttr?.laser_enabled ?? null;
    const fttrLaser = tri(fttrLaserRaw, '激光开启', '激光关闭', 'ok', 'muted');
    const fttrRun = oltLive?.['运行状态'] === 'running';
    const fttrTx = fttrOpt?.['发射光功率dBm'] ?? fttr?.tx_dbm ?? null;
    const fttrRx = fttrOpt?.['接收光功率dBm'] ?? fttr?.rx_dbm ?? null;
    const fttrOn = fttrLaserRaw === true || fttrLaserRaw === 1 || fttrLaserRaw === '1';
    const fttrDis = isReplay || fttrSup !== true || fttrConflict;
    const dnSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: fttrSup === true && fttrOn, disabled: fttrDis, 'aria-label': '下行 FTTR 光口开关' });
    const applyFttrLaser = async (next) => {
      dnSw.disabled = true;
      try {
        await ctx.api.post('/api/v2/wireless/fttr/laser', { enabled: next, action: next ? 'laser_on' : 'laser_off', confirm: true });
        ctx.store.toast(next ? '已开启下行 FTTR 光口激光' : '已关闭下行 FTTR 光口激光', next ? 'ok' : 'warn');
        await paint();
      } catch (err) {
        dnSw.checked = !next; dnSw.disabled = fttrDis;
        ctx.store.toast(`切换下行光口失败：${err?.message || err}`, 'danger');
      }
    };
    dnSw.addEventListener('change', () => {
      const next = Boolean(dnSw.checked);
      if (!next) {
        dnSw.checked = true;
        openConfirm(ctx, '确认关闭下行 FTTR 光口', '关闭下行光口将断开所有 FTTR 从光猫', '将立即关闭下行激光发射，所有 FTTR 从光猫将离线，确认继续吗？', '确认关闭下行光口', true, () => applyFttrLaser(false));
      } else applyFttrLaser(true);
    });

    const swTile = { padding: '14px 16px', borderRadius: '14px', background: 'var(--soft)', border: '1px solid var(--line)', display: 'flex', flexDirection: 'column', gap: '10px', minWidth: '0' };
    wrap.appendChild(renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, '上下行光口激光开关'),
        isReplay ? renderBadge('warn', '只读回放已锁定') : h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '实时独立控制上行入户光口与下行 FTTR 激光')),
      h('div', { class: 'grid-2' },
        h('div', { style: swTile },
          h('div', { class: 'spread' },
            h('div', { style: { minWidth: '0' } }, h('div', { style: { fontWeight: 640, fontSize: '14px' } }, '上行 PON 光口'), h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '接运营商入户光纤')),
            upSw),
          h('div', { class: 'row', style: { gap: '8px' } },
            ponPresent ? renderBadge(laser.tone, laser.label) : renderBadge('muted', '硬件未检出'),
            ponPresent ? renderBadge(isO5 ? 'ok' : initEn ? 'warn' : 'muted', isO5 ? 'O5 在线' : initEn ? (pon.o_state || '待注册') : '已停用') : null),
          h('div', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--ink-2)' } },
            `发 TX ${ddm.tx_dbm != null ? `${Number(ddm.tx_dbm).toFixed(2)} dBm` : '--'} · 收 RX ${ddm.rx_dbm != null ? `${Number(ddm.rx_dbm).toFixed(2)} dBm` : '--'}`)),
        h('div', { style: swTile },
          h('div', { class: 'spread' },
            h('div', { style: { minWidth: '0' } }, h('div', { style: { fontWeight: 640, fontSize: '14px' } }, '下行 FTTR 光口'), h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '接从光猫光口')),
            dnSw),
          fttrSup === false
            ? h('div', { class: 'row', style: { gap: '8px' } }, renderBadge('muted', '当前机型硬件不支持'), h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, fttrCap?.user_facing_note || '未配备 FTTR 下行光模块'))
            : fttrSup === null
              ? h('div', { class: 'row', style: { gap: '8px' } }, renderBadge('muted', '状态未采集'), h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '无法读取 FTTR 光口遥测'))
              : h('div', { class: 'stack', style: { gap: '8px' } },
                  h('div', { class: 'row', style: { gap: '8px' } },
                    fttrConflict ? renderBadge('danger', '控制器冲突已锁定') : null,
                    renderBadge(fttrLaser.tone, fttrLaser.label),
                    renderBadge(fttrRun ? 'ok' : 'muted', fttrRun ? 'OLT 运行中' : 'OLT 已停止'),
                    oltLive?.['在线从光猫数'] != null ? renderBadge('info', `从光猫 ${oltLive['在线从光猫数']}/${oltLive['已登记从光猫总数'] ?? oltLive['在线从光猫数']}`) : null),
                  h('div', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--ink-2)' } },
                    `发 TX ${fttrTx != null ? `${Number(fttrTx).toFixed(2)} dBm` : '--'} · 收 RX ${fttrRx != null ? `${Number(fttrRx).toFixed(2)} dBm` : '--'}`))))));

    wrap.appendChild(renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, '光功率健康标尺与 OLT 业务通道'),
        h('div', { class: 'row' },
          renderBadge(rxQual.tone, ddm.rx_dbm != null ? `当前 ${Number(ddm.rx_dbm).toFixed(2)} dBm · ${rxQual.text}` : rxQual.text),
          h('button', { type: 'button', class: 'btn btn-sm btn-primary', onClick: () => openOpticalDiagModal(ctx, pon, paint) }, '光路深度诊断'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => paint() }, '刷新'))),
      h('div', { class: 'stack', style: { gap: '16px' } },
        h('div', { class: 'pon-meter-wrap' },
          h('div', { class: 'pon-meter-bar' }, rxPct != null ? h('div', { class: 'pon-meter-pin', style: { left: `${rxPct.toFixed(1)}%` } }) : null),
          h('div', { class: 'pon-meter-scale' }, h('span', null, '-32 dBm (无光)'), h('span', null, '-28 dBm (灵敏度下限)'), h('span', null, '-18 dBm (理想)'), h('span', null, '-8 dBm (上限)'), h('span', null, '-5 dBm (过载)'))),
        vlans.length
          ? h('div', { class: 'row' }, h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, 'OLT 已下发业务 VLAN：'), ...vlans.map((v) => renderBadge('info', `VLAN ${v}`)), pon.pon_mac ? h('span', { class: 'mono', style: { marginLeft: 'auto', fontSize: '12.5px', color: 'var(--muted)' } }, `光口 MAC ${pon.pon_mac}`) : null)
          : h('div', { class: 'spread', style: { fontSize: '13px', color: 'var(--muted)' } }, h('span', null, '尚未检测到 OLT 下发业务 VLAN。'), pon.pon_mac ? h('span', { class: 'mono', style: { fontSize: '12.5px' } }, `光口 MAC ${pon.pon_mac}`) : null),
        flows.length ? renderDataTable([
          { key: 'alloc_id', label: 'Alloc-ID', mono: true }, { key: 'gem_id', label: 'GEM-ID', mono: true },
          { key: 'uni_vid', label: 'UNI VLAN', mono: true }, { key: 'ani_vid', label: 'ANI VLAN', mono: true },
          { key: 'vlan_act_str', label: 'VLAN 动作' },
          { key: 'multicast', label: '通道类型', render: (r) => renderBadge(r.multicast ? 'info' : 'muted', r.multicast ? '组播' : '单播') },
          { key: 'aes_enable', label: '加密', render: (r) => renderBadge(r.aes_enable ? 'ok' : 'muted', r.aes_enable ? 'AES 加密' : '明文') },
        ], flows) : null)));

    // 23-item configuration controls
    const initMode = normMode(pon.mode);
    const modes = [...new Set((Array.isArray(caps.supported_modes) && caps.supported_modes.length ? caps.supported_modes : DEF_MODES).map(normMode))];
    const initDisEnh = pon.disable_enhanced_security === true || pon.disable_enhanced_security === '1' || pon.disable_enhanced_security === 1;
    const initAutoCal = pon.auto_calibrate !== false && pon.auto_calibrate !== '0' && pon.auto_calibrate !== 0;

    const enChk = h('input', { type: 'checkbox', checked: initEn, disabled: isReplay });
    const modeSel = mkSel(modes.map((m) => [m, MODE_LBL[m] || m.toUpperCase()]), initMode, isReplay);
    const gemIn = mkIn(pon.gemport || 'auto', 'auto', true);
    const opIdSel = mkSel(OPTS.opId, String(pon.operator_id || '').trim().toUpperCase(), isReplay);
    const loidIn = mkIn(pon.loid || '', fac.loid || '最多 24 字节', isReplay);
    const loidPass = mkSecret(Boolean(pon.has_loid_password), '最多 12 字节，无要求可留空', isReplay);
    const regId = mkSecret(Boolean(pon.has_registration_id), '最多 36 字节或偶数位 72 位 Hex', isReplay);
    const snIn = mkIn(pon.serial_number || '', fac.sn ? `留空用出厂 SN (${fac.sn})` : '如 ZTEG12345678', isReplay);
    const macIn = mkIn(pon.macaddr || '', facMac ? `留空用出厂 MAC (${facMac})` : 'AA:BB:CC:11:22:33', isReplay, { style: { flex: '1', minWidth: '0' } });

    const vendorIn = mkIn(pon.vendor_id || '', fac.vendor_id || 'ZTEG', isReplay);
    const equipIn = mkIn(pon.equipment_id || '', shortEquip(fac.model) || 'G100S-17N3', isReplay);
    const hwIn = mkIn(pon.hardware_version || '', fac.hw_ver || 'V1.0', isReplay);
    const swAIn = mkIn(pon.software_version_a || '', 'V6.0.10P1N1', isReplay);
    const swBIn = mkIn(pon.software_version_b || '', 'V6.0.10P1N1', isReplay);
    const geIn = mkIn(pon.ge_ports ?? '', '如 5 (1–8)', isReplay, { type: 'number', min: '1', max: '8' });
    const omccSel = mkSel(OPTS.omcc, pon.omcc_version || '', isReplay);

    const autoCalChk = h('input', { type: 'checkbox', checked: initAutoCal, disabled: isReplay });
    const disEnhChk = h('input', { type: 'checkbox', checked: initDisEnh, disabled: isReplay });
    const enhSel = mkSel(OPTS.enh, pon.enh_sec_mode || 'auto', isReplay);
    const enhPsk = mkSecret(Boolean(pon.has_enh_sec_psk), 'sn_sn / zero / 32 位 Hex', isReplay);
    const txSel = mkSel(OPTS.tx, pon.omci_tx_mode != null && pon.omci_tx_mode !== '' ? String(pon.omci_tx_mode) : '5', isReplay);
    const ikSel = mkSel(OPTS.ik, pon.omci_ik_mode != null && pon.omci_ik_mode !== '' ? String(pon.omci_ik_mode) : '1', isReplay);
    const devIn = mkIn(pon.device || '', 'pon', isReplay);
    const i2cIn = mkIn(pon.i2c_bus ?? '', '留空自动探测 (0–15)', isReplay, { type: 'number', min: '0', max: '15' });

    const rawOam = String(pon.oam_operator || 'ctc').trim().toLowerCase();
    const oamSel = mkSel(OPTS.oam, rawOam === 'cu' ? 'cucc' : rawOam, isReplay);
    const ouiIn = mkIn(pon.ctc_oui || '', '111111 (6 位 Hex)', isReplay);
    const eponAuthSel = mkSel(OPTS.eponAuth, pon.epon_auth_mode || 'auto', isReplay);

    const eponTag = renderBadge('muted', 'EPON 制式生效');
    const eponBox = h('div', { class: 'stack', style: { gap: '12px', padding: '14px 16px', borderRadius: '12px', background: 'var(--soft)', border: '1px solid var(--line)' } },
      h('div', { class: 'spread' }, h('strong', { style: { fontSize: '13.5px' } }, 'EPON 专属扩展 OAM 参数'), eponTag),
      h('div', { class: 'form-grid' },
        mkField('EPON 扩展 OAM 运营商规范', oamSel, '与 OMCI Operator ID 独立'),
        mkField('EPON 扩展 OAM OUI', ouiIn, '6 位十六进制（电信 111111）'),
        mkField('EPON 认证模式', eponAuthSel)));

    const syncEponStyle = () => {
      const e = isEpon(modeSel.value);
      eponBox.style.background = e ? 'var(--hl)' : 'var(--soft)';
      eponBox.style.borderColor = e ? 'var(--hl-border)' : 'var(--line)';
      eponTag.className = `badge badge-${e ? 'info' : 'muted'}`;
      eponTag.textContent = e ? '当前制式生效中' : 'EPON 制式生效';
    };
    modeSel.addEventListener('change', syncEponStyle);
    syncEponStyle();

    const fillFactory = () => {
      let n = 0;
      const put = (el, v) => { if (!el.value.trim() && v) { el.value = String(v); n += 1; } return el.value.trim(); };
      const sn = put(snIn, fac.sn);
      const pfx = /^[0-9a-f]{16}$/i.test(sn) ? sn.slice(0, 8).replace(/../g, (x) => String.fromCharCode(parseInt(x, 16))) : sn.slice(0, 4);
      put(vendorIn, /^[A-Za-z0-9]{4}$/.test(pfx) ? pfx.toUpperCase() : fac.vendor_id);
      put(equipIn, shortEquip(fac.model));
      put(hwIn, String(fac.hw_ver || '').slice(0, 14));
      ctx.store.toast(n ? `已补全 ${n} 项出厂标识，请核对后保存` : '没有可补全的空白出厂项', 'info');
    };

    const fillXgpon = () => {
      let n = 0;
      const sv = (el, v) => { if (String(el.value) !== String(v)) { el.value = String(v); n += 1; } };
      const sc = (el, v) => { if (Boolean(el.checked) !== v) { el.checked = v; n += 1; } };
      sv(omccSel, '0xa0'); sc(autoCalChk, true); sc(disEnhChk, false); sv(enhSel, 'auto'); sv(txSel, '5'); sv(ikSel, '1');
      ctx.store.toast(n ? `已填入 ${n} 项 XG-PON 兼容推荐值（OMCC 0xa0 / ME 332 自动 / 双通道 OMCI，未改账号密码），请核对后保存` : '当前已是 XG-PON 兼容推荐值', 'info');
    };

    const rstMacBtn = h('button', {
      type: 'button', class: 'btn btn-sm', style: { height: '38px', whiteSpace: 'nowrap', flex: 'none' }, disabled: isReplay,
      onClick: async () => {
        if (!pon.macaddr && !macIn.value.trim()) { ctx.store.toast('当前已使用设备出厂 MAC', 'info'); return; }
        macIn.value = '';
        if (!pon.macaddr) { ctx.store.toast('已清空克隆 MAC 输入框', 'info'); return; }
        rstMacBtn.disabled = true;
        try { await ctx.api.post('/api/v2/wan/pon', { action: 'clear_mac' }); ctx.store.toast('已恢复设备出厂 MAC', 'ok'); await paint(); }
        catch (err) { ctx.store.toast(`恢复失败：${err?.message || err}`, 'danger'); rstMacBtn.disabled = isReplay; }
      },
    }, '恢复出厂');

    const errHost = h('div', null);
    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: isReplay }, '保存并应用 PON 配置');

    const validateAll = () => {
      const sn = snIn.value.trim();
      if (sn && !/^[A-Za-z0-9]{4}[0-9A-Fa-f]{8}$/.test(sn) && !/^[0-9A-Fa-f]{16}$/.test(sn)) return '光猫 SN 须为 12 位字符（如 ZTEG12345678）或 16 位十六进制';
      const mac = normMac(macIn.value);
      if (mac) {
        const hex = mac.replace(/:/g, '');
        if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac) || /^0{12}$/.test(hex) || (parseInt(hex.slice(0, 2), 16) & 1) !== 0) return 'MAC 地址须为非零单播地址（AA:BB:CC:11:22:33）';
      }
      if (loidIn.value.trim() && utf8Len(loidIn.value.trim()) > 24) return 'LOID 最多允许 24 字节';
      if (loidPass.input.value && utf8Len(loidPass.input.value) > 12) return 'LOID 密码最多允许 12 字节';
      const rg = regId.input.value.trim();
      if (rg && utf8Len(rg) > 36 && !(/^[0-9A-Fa-f]{2,72}$/.test(rg) && rg.length % 2 === 0)) return 'Registration ID 最多 36 字节或偶数位 72 位 Hex';
      if (vendorIn.value.trim() && vendorIn.value.trim().length !== 4) return 'Vendor ID 须为 4 位字符';
      if (equipIn.value.trim().length > 20) return 'Equipment ID 最多 20 字符';
      if (hwIn.value.trim().length > 14 || swAIn.value.trim().length > 14 || swBIn.value.trim().length > 14) return '硬件/固件版本号最多 14 字符';
      const om = omccSel.value.trim();
      if (om && (!Number.isInteger(Number(om)) || Number(om) < 0x80 || Number(om) > 0xff)) return 'OMCC 版本须在 0x80–0xff 之间';
      if (geIn.value.trim() !== '' && (!Number.isInteger(Number(geIn.value)) || Number(geIn.value) < 1 || Number(geIn.value) > 8)) return '上报千兆口数须为 1–8 整数';
      const psk = enhPsk.input.value.trim();
      if (psk && !['sn_sn', 'auto', 'zero', 'zeros'].includes(psk.toLowerCase()) && !/^[0-9A-Fa-f]{32}$/.test(psk)) return 'ME 332 PSK 须为 sn_sn、zero 或 32 位 Hex';
      if (devIn.value.trim() && !/^[a-zA-Z0-9_.-]{1,15}$/.test(devIn.value.trim())) return '光口接口名须为 1–15 位合法字符';
      if (i2cIn.value.trim() !== '' && (!Number.isInteger(Number(i2cIn.value)) || Number(i2cIn.value) < 0 || Number(i2cIn.value) > 15)) return 'I2C 总线号须为 0–15 整数';
      if (ouiIn.value.trim() && !/^[0-9A-Fa-f]{6}$/.test(ouiIn.value.trim())) return 'EPON OUI 须为 6 位十六进制';
      return null;
    };

    const doSave = async () => {
      const payload = {
        enabled: Boolean(enChk.checked), mode: modeSel.value, operator_id: opIdSel.value.trim().toUpperCase(),
        loid: loidIn.value.trim(), serial_number: snIn.value.trim(), macaddr: normMac(macIn.value),
        vendor_id: vendorIn.value.trim().toUpperCase(), equipment_id: equipIn.value.trim(),
        hardware_version: hwIn.value.trim(), software_version_a: swAIn.value.trim(), software_version_b: swBIn.value.trim(),
        omcc_version: omccSel.value.trim(), ge_ports: geIn.value.trim() === '' ? '' : Number(geIn.value),
        auto_calibrate: Boolean(autoCalChk.checked), disable_enhanced_security: Boolean(disEnhChk.checked),
        enh_sec_mode: enhSel.value, omci_tx_mode: txSel.value, omci_ik_mode: ikSel.value,
        device: devIn.value.trim(), i2c_bus: i2cIn.value.trim() === '' ? '' : Number(i2cIn.value),
        oam_operator: oamSel.value, ctc_oui: ouiIn.value.trim().toUpperCase(), epon_auth_mode: eponAuthSel.value,
      };
      if (loidPass.clearChk.checked) payload.clear_loid_password = true; else if (loidPass.input.value) payload.loid_password = loidPass.input.value;
      if (regId.clearChk.checked) payload.clear_registration_id = true; else if (regId.input.value.trim()) payload.registration_id = regId.input.value.trim();
      if (enhPsk.clearChk.checked) payload.clear_enh_sec_psk = true; else if (enhPsk.input.value.trim()) payload.enh_sec_psk = enhPsk.input.value.trim();

      saveBtn.disabled = true; saveBtn.textContent = '保存并应用中…';
      try {
        await ctx.api.post('/api/v2/wan/pon', payload);
        ctx.store.toast('PON 配置已写入并触发 zte-pon-mgr 应用', 'ok');
        await paint();
      } catch (err) {
        clearEl(errHost); errHost.appendChild(renderErrorBox('保存 PON 配置失败', err));
        ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        saveBtn.disabled = isReplay; saveBtn.textContent = '保存并应用 PON 配置';
      }
    };

    wrap.appendChild(h('form', {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault(); clearEl(errHost);
        const ve = validateAll();
        if (ve) { errHost.appendChild(renderAlert('warn', '参数校验未通过', ve)); ctx.store.toast(ve, 'warn'); return; }
        const risks = [];
        if (initEn && !enChk.checked) risks.push('停用内置光猫将中断光纤上联（配置不代表激光器物理关闭）');
        if (modeSel.value !== initMode) risks.push(`变更工作制式（${initMode} → ${modeSel.value}）将重新初始化光口`);
        if (!initDisEnh && disEnhChk.checked) risks.push('关闭 ME 332 增强安全握手仅用于老旧局端排障');
        if (risks.length) { openConfirm(ctx, '高风险 PON 变更确认', '确认保存并应用以下变更？', risks.join('；'), '确认保存并应用', true, doSave); return; }
        await doSave();
      },
    },
    errHost,
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, '基础与运营商认证'), h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: fillFactory }, '补全出厂标识')),
      h('div', { class: 'stack', style: { gap: '14px' } },
        mkSw('启用内置光猫', '取消勾选将请求停用光口并可能中断宽带（保存需二次确认）', enChk, isReplay),
        h('div', { class: 'form-grid' },
          mkField('光猫工作制式', modeSel, '须与局端光纤制式一致'),
          mkField('GEM 通道绑定 (GEM Port)', gemIn, '由局端自动协商下发'),
          mkField('运营商代码 (Operator ID)', opIdSel, 'OMCI 上报：CTC / CMCC / CUCC'),
          mkField('宽带逻辑标识 (LOID)', loidIn, '电信/联通注册账号，最多 24 字节'),
          mkField('LOID 认证密码', loidPass.node, '留空保持不变'),
          mkField('Registration ID / Password', regId.node, '移动 XG-PON 常用；最多 36 字节或 72 位 Hex'),
          mkField('光猫序列号 (PON SN)', snIn, '12 位字符或 16 位 Hex，留空用出厂 SN'),
          mkField('光口克隆 MAC 地址', h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '8px' } }, macIn, rstMacBtn), facMac ? `出厂 MAC：${facMac}` : '留空使用出厂 MAC')))),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, '设备克隆与 OMCI 标识'), h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: fillFactory }, '补全出厂标识')),
      h('div', { class: 'form-grid' },
        mkField('厂商代码 (Vendor ID)', vendorIn, '4 位字符，留空按 SN 派生'),
        mkField('设备型号 (Equipment ID)', equipIn, 'OMCI ME 257 上报，最多 20 字符'),
        mkField('硬件版本号', hwIn, 'OMCI ME 256 上报，最多 14 字符'),
        mkField('固件版本（主槽 A）', swAIn, 'OMCI ME 7 主槽，最多 14 字符'),
        mkField('固件版本（备槽 B）', swBIn, 'OMCI ME 7 备槽，最多 14 字符'),
        mkField('上报虚拟 UNI 千兆口数', geIn, '范围 1–8'),
        mkField('OMCC 协议版本', omccSel, '华为/移动 XG-PON 卡 O5 可切 0xa0'))),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, '高级协议微调与光模块（ME 332 / OMCI / EPON）'), h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: fillXgpon }, '填入 XG-PON 兼容推荐值')),
      h('div', { class: 'stack', style: { gap: '14px' } },
        h('div', { class: 'grid-2' },
          mkSw('开机自动加载 BOSA 校准表', '建议保持开启', autoCalChk, isReplay),
          mkSw('关闭增强安全握手 (ME 332)', '仅老旧/特殊局端排障开启（需二次确认）', disEnhChk, isReplay)),
        h('div', { class: 'form-grid' },
          mkField('ME 332 增强安全协商模式', enhSel, '华为 MA5800 可选 auto 或 itu-hmac-sha256'),
          mkField('ME 332 预共享密钥 (PSK)', enhPsk.node, 'sn_sn / zero / 32 位 Hex，不回显明文'),
          mkField('内核 OMCI 发送通道', txSel, '推荐 5（双通道自动）'),
          mkField('OMCI 完整性密钥激活时机', ikSel, '卡 O5 可切换 0 / 1 / 2'),
          mkField('光口网络接口名', devIn, '默认 pon'),
          mkField('BOSA I2C 总线号', i2cIn, '0–15，留空自动探测')),
        eponBox),
      h('div', { class: 'spread' },
        h('span', null, isReplay ? '只读回放已锁定写入' : `${pon.macaddr ? `当前克隆 MAC：${pon.macaddr}` : `当前使用出厂 MAC${facMac ? `（${facMac}）` : ''}`} · 通过 zte-pon-mgr apply 生效`),
        saveBtn))));

    // Card 4: PON Troubleshooting & Ops Tools
    const tools = [
      { action: 'reregister', label: '重新注册', cls: 'btn btn-sm', ask: ['重新向 OLT 发起 PON 注册？', '光口注册将短暂重连约 5–15 秒。', false] },
      { action: 'reinit', label: '重新初始化', cls: 'btn btn-sm btn-danger', ask: ['重新初始化光口驱动与 BOSA？', '将重启光口硬件状态机并短暂断网。', true] },
      { action: 'omci_capture', label: 'OMCI 抓包', cls: 'btn btn-sm', modal: true },
      { action: 'events', label: 'PON 事件日志', cls: 'btn btn-sm', modal: true },
      { action: 'peers', label: '同口 ONU', cls: 'btn btn-sm', modal: true },
      { action: 'clear_mac', label: '清除 PON MAC', cls: 'btn btn-sm btn-danger', ask: ['清除克隆 MAC 并恢复出厂 MAC？', '将重载光口 MAC 绑定，可能需要重拨。', true] },
    ];
    wrap.appendChild(renderCard(
      h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, 'PON 排障与运维工具'), h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '调用本地 zte-pon-mgr 实时诊断与控制')),
      h('div', { class: 'row', style: { gap: '10px' } }, ...tools.map((t) => {
        const exec = async () => {
          try {
            const res = await ctx.api.post('/api/v2/wan/pon', { action: t.action });
            if (res?.ok === false) { ctx.store.toast(`${t.label}失败：${res.message || res.error || '执行失败'}`, 'danger'); return; }
            if (t.modal) openToolModal(ctx, t.label, t.action, res, () => ctx.api.post('/api/v2/wan/pon', { action: t.action }));
            else { ctx.store.toast(res?.message || `${t.label}已执行`, 'ok'); await paint(); }
          } catch (err) { ctx.store.toast(`${t.label}失败：${err?.message || err}`, 'danger'); }
        };
        const btn = h('button', {
          type: 'button', class: t.cls, disabled: isReplay && !t.modal,
          onClick: async () => {
            if (t.ask) { openConfirm(ctx, `确认执行 · ${t.label}`, t.ask[0], t.ask[1], `确认${t.label}`, t.ask[2], exec); return; }
            btn.disabled = true; try { await exec(); } finally { btn.disabled = isReplay && !t.modal; }
          },
        }, t.label);
        return btn;
      }))));
  }

  await paint();
  return wrap;
}
