// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Optical PON Telemetry, Registration & Flat Configuration Console (Zero Folded Details)

import { createCircuitPanel } from '../../lib/workbench.js';
import {
  h, createAutoRefresh, fmtTimestamp, ponInfo, renderAlert, renderBadge, renderButton, renderCard,
  renderDataTable, renderField, renderSelect, renderSwitchRow,
} from '../../lib/ui-kit.js';
import {
  WAN_WRITE_TIMEOUT_MS, clearEl, mkHead, mkIn, mkSecret, normMac,
  openConfirmModal, renderErrorBox, validUnicastMac,
} from './common.js';

const MODE_LBL = {
  xgpon: 'XG-PON (10G / 2.5G)', gpon: 'GPON (2.5G / 1.25G)', xgspon: 'XGS-PON (10G 对称)',
  epon: '1G-EPON (1.25G)', '10gepon_asym': '10G-EPON (10G / 1G)', '10gepon_sym': '10G-EPON (10G 对称)',
};
const DEF_MODES = Object.keys(MODE_LBL);
const OPTS = {
  opId: [['', '默认 / 自动识别'], ['CTC', '中国电信 (CTC)'], ['CMCC', '中国移动 (CMCC)'], ['CUCC', '中国联通 (CUCC)']],
  omcc: [['', '自动匹配制式'], ['0x86', '0x86 基础协议'], ['0xa0', '0xa0 华为 / 移动推荐'], ['0xb0', '0xb0 扩展协议'], ['0xb4', '0xb4 10G PON 标准'], ['0xc0', '0xc0 扩展协议 v2']],
  enh: [['auto', '自动协商'], ['itu-hmac-sha256', 'ITU-HMAC-SHA256（华为局端）'], ['itu', 'ITU-T 16 字节 AES-CMAC'], ['zte', '中兴 17 字节 AES-CMAC']],
  tx: [['5', '双通道自动（推荐）'], ['0', '硬件队列通道'], ['1', '高速直接内存通道'], ['2', '双路冗余镜像']],
  ik: [['1', '应答下一帧激活（推荐）'], ['0', '立即激活'], ['2', '确认事件后激活']],
  oam: [['ctc', '中国电信 (CTC)'], ['cmcc', '中国移动 (CMCC)'], ['cucc', '中国联通 (CUCC)'], ['standard', 'IEEE 802.3ah 标准']],
  eponAuth: [['auto', '自动协商'], ['loid', 'LOID 逻辑标识认证'], ['mac', 'MAC 地址认证']],
};
const TICKS = [
  [-32, '-32', 0, 'is-start', false],
  [-28, '-28', 14.8, 'is-mid', true],
  [-24, '-24', 29.6, 'is-mid', false],
  [-18, '-18 理想', 51.9, 'is-mid is-ideal', false],
  [-8, '-8', 88.9, 'is-mid', true],
  [-5, '-5 dBm', 100, 'is-end', false],
];

const cleanCli = (v) => { const s = String(v ?? '').trim(); return s === '-' || s === '--' ? '' : s; };
const normMode = (m) => { const s = String(m || '').trim().toLowerCase(); return !s || s === 'auto' ? 'xgpon' : s === '10gepon' ? '10gepon_asym' : s; };
const isEpon = (m) => ['epon', '10gepon_asym', '10gepon_sym'].includes(normMode(m));
const utf8Len = (s) => new TextEncoder().encode(String(s || '')).length;
const shortEquip = (m) => (m ? String(m).trim().split(/\s+/).pop().slice(0, 20) : '');
const fmtCnt = (v) => (v == null || Number.isNaN(Number(v)) ? '--' : Number(v).toLocaleString('en-US'));
const mkSel = (opts, val, dis) => renderSelect(opts, val, { disabled: dis }, (v) => `${v}（当前）`);

const tri = (v, ok, fail, okT = 'ok', failT = 'danger', inv = false) => {
  const t = v === true || v === 1 || v === '1', f = v === false || v === 0 || v === '0';
  return !t && !f ? { tone: 'muted', label: '未采集' } : (inv ? f : t) ? { tone: okT, label: ok } : { tone: failT, label: fail };
};

const rxPctOf = (v) => (v == null || Number.isNaN(Number(v)) ? null : ((Math.max(-32, Math.min(-5, Number(v))) + 32) / 27) * 100);
const rxQualOf = (v) => {
  if (v == null || Number.isNaN(Number(v))) return { tone: 'muted', dot: '', text: '收光功率未采集' };
  const n = Number(v);
  if (n < -28) return { tone: 'danger', dot: 'is-danger', text: '光衰过大（接近临界）' };
  if (n < -24) return { tone: 'warn', dot: 'is-warn', text: '光衰偏大' };
  if (n <= -8) return { tone: 'ok', dot: 'is-ok', text: '正常范围 -8 ~ -24 dBm' };
  if (n <= -6) return { tone: 'warn', dot: 'is-warn', text: '收光偏强' };
  return { tone: 'danger', dot: 'is-danger', text: '收光过载' };
};

function resolvePonState(pon) {
  const present = pon?.pon_hardware_present !== false && String(pon?.o_state || '').toUpperCase() !== 'NOT_PRESENT';
  const enabled = pon?.enabled !== false && pon?.enabled !== '0' && pon?.enabled !== 0;
  if (!present) return { present: false, enabled, online: false, tone: 'muted', label: '硬件未检出' };
  if (!enabled) return { present: true, enabled: false, online: false, tone: 'muted', label: '已停用' };
  const info = ponInfo({
    mode: pon?.mode, state: pon?.o_state || pon?.state, state_num: pon?.o_state_num ?? pon?.state_num,
    service_ready: pon?.datapath?.service_ready, registered: pon?.registered, auth_status: pon?.auth_status,
  });
  const st = String(pon?.o_state || pon?.state || '').trim();
  const code = st.match(/^O(\d+)\b/i)?.[1] ?? pon?.o_state_num ?? pon?.state_num;
  if (!st && !Number(code) && pon?.registered == null) return { present, enabled, online: false, tone: 'muted', label: '注册待确认' };
  const o5 = !info.isEpon && String(code) === '5';
  const online = !info.isEpon && /^\d+$/.test(String(code)) ? o5
    : /^(?:(?:EPON_)?LINK_UP|REGISTERED)\b/i.test(st) || pon?.registered === true;
  return online
    ? { present: true, enabled: true, online: true, tone: 'ok', label: info.isEpon ? 'EPON 已注册' : o5 ? 'O5 已注册' : 'PON 已注册' }
    : { present: true, enabled: true, online: false, tone: 'warn', label: st || '等待注册' };
}

function resolveAuth(pon) {
  const m = String(pon?.omci?.authentication_meaning || pon?.auth_status || '').trim();
  const l = m.toLowerCase();
  if (l === 'authenticated' || l === 'ok' || l === 'success') return { tone: 'ok', label: '已认证通过' };
  if (/fail|reject|mismatch|deny|error|invalid|refuse/i.test(l)) return { tone: 'danger', label: '认证未通过，请核对账号' };
  if (cleanCli(pon?.loid) || pon?.has_registration_id) return { tone: 'info', label: m || '已配置 · 待验证' };
  return { tone: 'muted', label: '免填 / 未配置' };
}

function deriveVendor(sn) {
  const s = String(sn || '').trim();
  if (/^[A-Za-z0-9]{4}[0-9A-Fa-f]{8}$/.test(s)) return s.slice(0, 4).toUpperCase();
  if (/^[0-9A-Fa-f]{16}$/.test(s)) {
    const a = s.slice(0, 8).replace(/../g, (x) => String.fromCharCode(parseInt(x, 16)));
    if (/^[A-Za-z0-9]{4}$/.test(a)) return a.toUpperCase();
  }
  return '--';
}

function renderGauge(rx) {
  const pct = rxPctOf(rx), q = rxQualOf(rx);
  const valStr = rx != null && !Number.isNaN(Number(rx)) ? Number(rx).toFixed(2) : '--';
  return h('div', { class: 'pon-gauge-block stack' },
    h('div', { class: 'spread pon-gauge-head' },
      h('div', { class: 'row pon-gauge-readout' },
        h('span', { class: 'mono t-hero' }, valStr),
        h('span', { class: 't-caption t-muted' }, 'dBm 接收光功率标尺')),
      h('div', { class: 'row' },
        renderBadge(q.tone, q.text, Boolean(q.dot)),
        h('span', { class: 'mono t-micro t-muted' }, '最佳区间 -24 ~ -8 dBm'))),
    h('div', { class: 'pon-meter-wrap' },
      h('div', { class: 'pon-meter-bar' },
        h('span', { class: 'pon-safe-band', 'aria-hidden': 'true' }),
        pct != null ? h('div', { class: 'pon-meter-pin', style: { left: `${pct.toFixed(1)}%` } }) : null),
      h('div', { class: 'pon-ticks' },
        ...TICKS.map(([, lbl, p, cls, opt]) => h('span', {
          class: `pon-tick mono t-micro ${cls}${opt ? ' pon-tick-opt' : ''}`,
          style: { left: `${p}%` },
        }, lbl)))));
}

function renderFlatTelemetryTiles(pon, st, auth) {
  const ddm = pon.optical_ddm || {}, omci = pon.omci || {}, sd = pon.serdes || {};
  const laser = tri(pon.tx_laser, '突发激光器正常', '激光器已关闭', 'ok', 'warn');
  const losRaw = pon.los ?? sd.los ?? omci.rx_los ?? null;
  const losLost = losRaw === true || losRaw === 1 || losRaw === '1';

  const rxN = ddm.rx_dbm != null && !Number.isNaN(Number(ddm.rx_dbm)) ? Number(ddm.rx_dbm) : null;
  const txN = ddm.tx_dbm != null && !Number.isNaN(Number(ddm.tx_dbm)) ? Number(ddm.tx_dbm) : null;
  const tempN = ddm.temp_c != null && !Number.isNaN(Number(ddm.temp_c)) ? Number(ddm.temp_c) : null;
  const biasN = ddm.bias_ma != null && !Number.isNaN(Number(ddm.bias_ma)) ? Number(ddm.bias_ma) : null;
  const voltN = ddm.voltage_v != null && !Number.isNaN(Number(ddm.voltage_v)) ? Number(ddm.voltage_v) : null;

  const rxTone = rxN == null ? '' : (rxN < -28 || rxN > -6) ? 't-danger' : (rxN < -24 || rxN > -8) ? 't-warn' : 't-ok';
  const txTone = txN == null ? '' : (txN < -1 || txN > 7) ? 't-warn' : 't-ok';
  const tempTone = tempN == null ? '' : tempN >= 75 ? 't-danger' : tempN >= 65 ? 't-warn' : 't-ok';
  const voltTone = voltN == null ? '' : (voltN < 3.05 || voltN > 3.55) ? 't-warn' : '';
  const pct = (v, lo, hi) => (v == null ? null : Math.max(4, Math.min(100, ((v - lo) / (hi - lo)) * 100)));

  const oltVendor = omci.olt_vendor_id || '--';
  const regVal = st.online ? `${st.label.split(' ')[0]} · OLT ${oltVendor}` : st.label;
  const regSub = losLost ? '光信号丢失告警 (LOS)' : `LOID ${auth.label}`;

  const mkTile = (label, dotTone, val, sub, toneCls, barPct, barTone) => h('div', { class: 'metric-cell ddm-cell' },
    h('div', { class: 'spread', style: { gap: '6px' } },
      h('span', { class: 't-caption t-muted' }, label),
      dotTone ? h('span', { class: `status-dot is-${dotTone}` }) : null),
    h('strong', { class: `mono t-title ${toneCls || ''}`.trim() }, val),
    barPct != null ? h('div', { class: 'meter-track' }, h('i', { class: barTone || '', style: { width: `${barPct.toFixed(0)}%` } })) : null,
    h('span', { class: 't-micro t-muted ddm-sub' }, sub));

  return h('div', { class: 'flat-metrics-3 grid-3', style: { gap: '10px' } },
    mkTile('接收光功率 (RX)', rxN == null ? '' : rxTone === 't-danger' ? 'danger' : rxTone === 't-warn' ? 'warn' : 'ok',
      rxN != null ? `${rxN.toFixed(2)} dBm` : '--', rxQualOf(rxN).text, rxTone, rxN != null ? rxPctOf(rxN) : null, rxTone === 't-danger' ? 'is-danger' : rxTone === 't-warn' ? 'is-warn' : 'is-ok'),
    mkTile('发射光功率 (TX)', txN == null ? '' : txTone === 't-warn' ? 'warn' : 'ok',
      txN != null ? `${txN > 0 ? '+' : ''}${txN.toFixed(2)} dBm` : '--', laser.label, txTone, txN != null ? pct(txN, -2, 8) : null, txTone === 't-warn' ? 'is-warn' : 'is-ok'),
    mkTile('光模块温度', tempN == null ? '' : tempTone === 't-danger' ? 'danger' : tempTone === 't-warn' ? 'warn' : 'ok',
      tempN != null ? `${tempN.toFixed(1)} °C` : '--', tempN != null ? (tempN >= 75 ? '模块温度偏高' : tempN >= 65 ? '温升需注意通风' : '散热余量充足') : '未采集', tempTone, tempN != null ? pct(tempN, 15, 90) : null, tempTone === 't-danger' ? 'is-danger' : tempTone === 't-warn' ? 'is-warn' : 'is-ok'),
    mkTile('供电电压', voltN == null ? '' : voltTone ? 'warn' : 'ok',
      voltN != null ? `${voltN.toFixed(2)} V` : '--', '标准供电 3.30 V', voltTone, voltN != null ? pct(voltN, 2.9, 3.6) : null, voltTone === 't-warn' ? 'is-warn' : 'is-ok'),
    mkTile('激光偏置电流', biasN != null ? 'info' : '',
      biasN != null ? `${biasN.toFixed(1)} mA` : '--', '激光驱动电流平稳', '', biasN != null ? pct(biasN, 0, 60) : null, 'is-info'),
    mkTile('局端注册与认证', losLost ? 'danger' : st.online ? 'ok' : 'warn',
      regVal, regSub, losLost ? 't-danger' : st.online ? 't-ok' : 't-warn', null, ''));
}

function renderIdentityAndAlarmStrip(pon) {
  const fac = pon.factory || {}, omci = pon.omci || {}, dp = pon.datapath || {}, sd = pon.serdes || {};
  const losRaw = pon.los ?? sd.los ?? omci.rx_los ?? null;
  const losSt = tri(losRaw, '无光衰断纤告警', '光信号丢失 (LOS)', 'ok', 'danger', true);
  const pllOk = (pon.pll_lock ?? sd.pll_lock ?? omci.pll_locked) === true || (pon.pll_lock ?? sd.pll_lock ?? omci.pll_locked) === 1;
  const cdrOk = (pon.cdr_lock ?? sd.cdr_lock ?? omci.cdr_locked) === true || (pon.cdr_lock ?? sd.cdr_lock ?? omci.cdr_locked) === 1;
  const syncOk = (pon.sync_lock ?? sd.sync_lock ?? omci.sync_locked) === true || (pon.sync_lock ?? sd.sync_lock ?? omci.sync_locked) === 1;
  const serdesKnown = (pon.pll_lock ?? sd.pll_lock ?? omci.pll_locked) != null;
  const flows = Array.isArray(dp.candidates) ? dp.candidates : [];
  const allocs = new Set(flows.map((f) => f?.alloc_id).filter((x) => x != null && x !== '')).size;
  const vlans = Array.isArray(omci.vlan_ids) ? omci.vlan_ids : [];

  const curLoid = cleanCli(pon.loid) || cleanCli(fac.loid) || (pon.has_registration_id ? '已设 Registration ID' : '免填');
  const curSn = cleanCli(pon.serial_number) || cleanCli(fac.sn) || '--';
  const curMac = cleanCli(pon.macaddr) || cleanCli(pon.pon_mac) || cleanCli(fac.pon_mac || fac.mac) || '--';

  const cell = (k, v, subNode = null) => h('div', { class: 'metric-cell', style: { gap: '4px' } },
    h('span', { class: 't-micro t-muted' }, k),
    h('strong', { class: 'mono t-body wan-break' }, v),
    subNode);

  return h('div', { class: 'flat-metrics-4 grid-4', style: { gap: '10px' } },
    cell('注册账号 / LOID', curLoid, h('span', { class: 't-micro t-muted mono' }, `ONU-ID ${pon.onu_id ?? '--'} · EqD ${pon.eqd ?? '--'}`)),
    cell('光猫序列号 (SN)', curSn, h('span', { class: 't-micro t-muted mono' }, `厂商标识 ${cleanCli(pon.vendor_id) || deriveVendor(curSn)}`)),
    cell('光口物理 / 克隆 MAC', curMac, h('span', { class: 't-micro t-muted' }, cleanCli(pon.macaddr) ? '已启用自定义克隆 MAC' : '当前使用出厂光口 MAC')),
    cell('物理告警与业务流表', serdesKnown ? (pllOk && cdrOk && syncOk ? '物理时钟与帧同步锁定' : '光口时钟同步协商中') : `硬件业务流 ${flows.length} 条`,
      h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
        renderBadge(losSt.tone, losSt.label, true),
        flows.length ? renderBadge('info', `T-CONT ${allocs || 1} · GEM ${flows.length}`) : null,
        ...vlans.slice(0, 3).map((v) => renderBadge('info', `VLAN ${v}`)))));
}

function openDiagDrawer(ctx, pon, onHero) {
  const ddm = pon.optical_ddm || {}, omci = pon.omci || {}, dp = pon.datapath || {}, sd = pon.serdes || {}, l2br = pon.l2br || {};
  const flows = Array.isArray(dp.candidates) ? dp.candidates : [];
  const los = pon.los ?? sd.los ?? omci.rx_los ?? null;
  const auth = resolveAuth(pon), laser = tri(pon.tx_laser, '激光开启', '激光关闭', 'ok', 'warn'), srv = tri(dp.service_ready, '业务就绪', '未就绪', 'ok', 'warn');
  const unmapped = Array.isArray(l2br.pon_omci_unmapped) ? l2br.pon_omci_unmapped : [];
  const l2Flag = (v) => (v === true ? '开启' : v === false ? '关闭' : '--');
  const olt = [omci.olt_vendor_id || pon.vendor_id || '--', [omci.olt_equipment_id, omci.olt_version].filter(Boolean).join(' / ')].filter(Boolean).join(' · ');
  const lock = (t, s, st) => h('div', { class: 'metric-cell' },
    h('span', { class: 't-caption t-muted' }, t), h('div', null, renderBadge(st.tone, st.label, true)), h('span', { class: 't-micro t-muted' }, s));

  const rerunB = renderButton('重新采集', 'btn-sm btn-primary', async () => {
    rerunB.disabled = true; rerunB.textContent = '采集中…';
    try {
      const f = await ctx.api.get('/api/wan/pon');
      if (onHero) onHero(f);
      openDiagDrawer(ctx, f, onHero);
      ctx.store.toast('光路深度诊断已更新', 'ok');
    } catch (e) { ctx.store.toast(`采集失败：${e?.message || e}`, 'danger'); rerunB.disabled = false; rerunB.textContent = '重新采集'; }
  });

  const body = h('div', { class: 'stack', style: { gap: '14px' } },
    h('div', { class: 'spread' }, h('span', { class: 'hint' }, '光口高速串行链路锁定与收发光信号'), rerunB),
    h('div', { class: 'grid-2', style: { gap: '10px' } },
      lock('时钟锁相环 (PLL)', '高速载波时钟锁定', tri(pon.pll_lock ?? sd.pll_lock ?? omci.pll_locked, '已锁定', '未锁定')),
      lock('时钟数据恢复 (CDR)', '下行光信号比特恢复', tri(pon.cdr_lock ?? sd.cdr_lock ?? omci.cdr_locked, '已锁定', '未锁定')),
      lock('帧同步锁定 (SYNC)', 'PON 下行帧定界同步', tri(pon.sync_lock ?? sd.sync_lock ?? omci.sync_locked, '已锁定', '未锁定')),
      lock('光信号告警 (LOS)', los === true ? '请检查光纤跳线与法兰头衰减' : '收光链路连续无丢失', tri(los, '无丢失', '信号丢失', 'ok', 'danger', true))),
    h('div', { class: 'soft-panel stack' },
      h('strong', { class: 'sub-head' }, '局端 OLT 会话与硬件转发信息'),
      h('dl', { class: 'kv-list' },
        h('dt', null, '局端 OLT 厂商'), h('dd', { class: 'mono' }, olt),
        h('dt', null, '注册状态与制式'), h('dd', { class: 'mono' }, `${pon.o_state_label || pon.o_state || '--'} · ${normMode(pon.mode).toUpperCase()}`),
        h('dt', null, 'ONU 编号与测距'), h('dd', { class: 'mono' }, `${pon.onu_id ?? '--'} / ${pon.eqd ?? '--'}`),
        h('dt', null, '局端认证状态'), h('dd', null, renderBadge(auth.tone, auth.label)),
        h('dt', null, '管理报文计数'), h('dd', { class: 'mono' }, `收 ${fmtCnt(omci.rx_messages ?? pon.omci_rx_messages)} / 发 ${fmtCnt(omci.tx_messages ?? pon.omci_tx_messages)}`),
        h('dt', null, '管理实体数量'), h('dd', { class: 'mono' }, (omci.mib_count ?? pon.mib_count) != null ? `${fmtCnt(omci.mib_count ?? pon.mib_count)} 项` : '--'),
        h('dt', null, '光器件型号'), h('dd', null, `${pon.bosa_model || '内置对称光组件'} · `, renderBadge(laser.tone, laser.label)),
        h('dt', null, '光口 MAC 与包数'), h('dd', { class: 'mono' }, `${pon.pon_mac || '--'} · 收 ${fmtCnt(pon.pon_rx_pkts)} / 发 ${fmtCnt(pon.pon_tx_pkts)}`),
        h('dt', null, '业务数据通道'), h('dd', null, renderBadge(srv.tone, srv.label), h('span', { class: 'mono hint', style: { marginLeft: '8px' } }, `${flows.length} 条硬件流 · ${(omci.vlan_ids || []).length} 个下发 VLAN`)),
        h('dt', null, '二层硬件桥接'), h('dd', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
          renderBadge(l2br.ppu_armed ? 'ok' : 'muted', l2br.ppu_armed ? '硬件二层转发已就绪' : '软件桥接待命'),
          renderBadge(l2br.d13u_armed ? 'ok' : 'muted', l2br.d13u_armed ? '上行硬件通道已激活' : '上行通道待命'),
          h('span', { class: 'mono hint' }, `EPON无标签=${l2Flag(l2br.epon_untagged)} · GPON无标签=${l2Flag(l2br.gpon_untagged)}`)),
        h('dt', null, '光模块读数'), h('dd', { class: 'mono' }, `RX ${ddm.rx_dbm != null ? `${Number(ddm.rx_dbm).toFixed(2)} dBm` : '--'} · TX ${ddm.tx_dbm != null ? `${Number(ddm.tx_dbm).toFixed(2)} dBm` : '--'} · ${ddm.temp_c != null ? `${Number(ddm.temp_c).toFixed(1)} °C` : '--'} · ${ddm.voltage_v != null ? `${Number(ddm.voltage_v).toFixed(2)} V` : '--'} · ${ddm.bias_ma != null ? `${Number(ddm.bias_ma).toFixed(1)} mA` : '--'}`))),
    unmapped.length ? renderAlert('warn', '二层桥接存在未映射接口', `以下接口当前通过处理器转发：${unmapped.join(', ')}`) : null,
    flows.length
      ? h('div', { class: 'stack' },
          h('strong', { class: 'sub-head' }, `局端下发硬件业务流表 (${flows.length})`),
          renderDataTable([
            { key: 'alloc_id', label: 'Alloc', mono: true }, { key: 'gem_id', label: 'GEM', mono: true },
            { key: 'uni_vid', label: '用户侧 VLAN', mono: true }, { key: 'ani_vid', label: '光路侧 VLAN', mono: true },
            { key: 'vlan_act_str', label: '标签动作' },
            { key: 'multicast', label: '流类型', render: (r) => renderBadge(r.multicast ? 'info' : 'muted', r.multicast ? '组播' : '单播') },
            { key: 'aes_enable', label: '下行加密', render: (r) => renderBadge(r.aes_enable ? 'ok' : 'muted', r.aes_enable ? 'AES 加密' : '明文') },
          ], flows))
      : renderAlert('info', '暂无局端下发硬件业务流', '光口完成 O5 注册且局端下发宽带/语音/专网模板后将在此展示流映射。'));

  ctx.store.openDrawer('光路深度诊断', body, { subtitle: '物理层锁定、局端会话与硬件业务流表', wide: true });
}

function openToolDrawer(ctx, title, action, res, onRerun) {
  const peers = Array.isArray(res?.peers) ? res.peers : Array.isArray(res?.data?.peers) ? res.data.peers : null;
  let content;
  if (action === 'peers' && peers?.length && typeof peers[0] === 'object') {
    content = h('div', { class: 'stack', style: { gap: '10px' } },
      renderBadge('info', `发现 ${peers.length} 台同分光器光猫`),
      renderDataTable([
        { key: 'onu_id', label: 'ONU-ID', mono: true, render: (r) => (r.onu_id != null ? String(r.onu_id) : '--') },
        { key: 'sn', label: '序列号', mono: true, render: (r) => r.sn || r.serial_number || '--' },
        { key: 'vendor', label: '厂商', mono: true, render: (r) => r.vendor_id || deriveVendor(r.sn || r.serial_number) },
        { key: 'regs', label: '注册次数', mono: true, render: (r) => (r.regs != null ? String(r.regs) : '--') },
        { key: 'last', label: '最近活跃', mono: true, render: (r) => (r.last ? fmtTimestamp(r.last) : '--') },
        { key: 'role', label: '状态', render: (r) => renderBadge(r.self ? 'ok' : r.replaced ? 'warn' : 'info', r.self ? '本机' : r.replaced ? '已替换' : '同口在线') },
      ], peers, '未发现同分光器其他光猫'));
  } else {
    const txt = typeof res === 'string' ? res : Array.isArray(res?.lines) ? res.lines.join('\n')
      : Array.isArray(res?.events) && res.events.every((x) => typeof x === 'string') ? res.events.join('\n')
        : (res?.output?.trim() || res?.raw?.trim() || JSON.stringify(res?.data ?? res?.frames ?? res?.events ?? res?.peers ?? res ?? {}, null, 2));
    content = h('div', { class: 'stack', style: { gap: '10px' } },
      res?.message ? renderAlert(res.ok === false ? 'warn' : 'info', res.message) : null,
      h('pre', { class: 'code-block', style: { maxHeight: 'calc(100vh - 200px)' } }, txt || '暂无输出'));
  }
  const rerun = renderButton('重新采集', 'btn-sm btn-primary', async () => {
    rerun.disabled = true; rerun.textContent = '采集中…';
    try { openToolDrawer(ctx, title, action, await onRerun(), onRerun); }
    catch (e) { ctx.store.toast(`采集失败：${e?.message || e}`, 'danger'); rerun.disabled = false; rerun.textContent = '重新采集'; }
  });
  ctx.store.openDrawer(title, h('div', { class: 'stack', style: { gap: '12px' } }, h('div', { class: 'spread' }, h('span', { class: 'hint' }, '实时采集输出'), rerun), content), { subtitle: '只读在线诊断输出', wide: true });
}

export async function renderPonTab(ctx) {
  const heroHost = h('div', { class: 'stack' });
  const formHost = h('div', { class: 'stack' });
  const wrap = h('div', { class: 'stack' }, heroHost, formHost);
  const route = ctx.store.getState?.()?.route;
  const circuits = route?.domain === 'wan' && route.subRoute === 'pon' ? createCircuitPanel(ctx, 'pon') : null;
  let frame;
  if (circuits) { clearEl(wrap); wrap.appendChild(circuits.el); wrap.appendChild(heroHost); wrap.appendChild(formHost); }
  wrap._cleanup = () => {
    if (frame != null) cancelAnimationFrame(frame);
    circuits?.stop();
  };
  const dis = ctx.api.isReplayMode();
  let curPon = null, curFttr = null, curEn = true;

  async function refreshHeroOnly() {
    const [p, f] = await Promise.all([ctx.api.get('/api/wan/pon'), ctx.api.get('/api/wireless/fttr').catch(() => curFttr)]);
    curPon = p;
    curFttr = f;
    renderHero(p, f);
  }
  createAutoRefresh({
    root: wrap,
    ctx,
    event: 'pon.delta',
    onData: (p) => { if (p && typeof p === 'object') { curPon = p; renderHero(p, curFttr); } },
    intervalMs: 6000,
    onTick: refreshHeroOnly,
  });

  function renderHero(pon, fttr) {
    circuits?.update({ pon });
    clearEl(heroHost);
    const ddm = pon.optical_ddm || {};
    const st = resolvePonState(pon), auth = resolveAuth(pon);
    const modeInfo = ponInfo({ mode: pon?.mode, state: pon?.o_state || pon?.state });
    curEn = st.enabled;

    if (pon.apply_state === 'failed') heroHost.appendChild(renderAlert('danger', '上次光口认证配置应用失败', '请核对下方运营商认证参数或打开光路事件日志排查。'));
    else if (pon.apply_state === 'pending') heroHost.appendChild(renderAlert('warn', '光口参数正在重新协商', '光纤重新向局端注册约需数秒，状态将自动同步更新。'));
    if (Array.isArray(pon?.l2br?.pon_omci_unmapped) && pon.l2br.pon_omci_unmapped.length) {
      heroHost.appendChild(renderAlert('warn', '光口桥接存在未映射通道', `以下接口当前由处理器软件桥接：${pon.l2br.pon_omci_unmapped.join(', ')}`));
    }

    const ponSw = h('input', { type: 'checkbox', class: 'apple-switch', checked: st.present && st.enabled, disabled: dis || !st.present, 'aria-label': '内置光猫服务' });
    const setEn = async (next) => {
      ponSw.disabled = true;
      try {
        await ctx.api.post('/api/wan/pon', { enabled: next }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        ctx.store.toast(next ? '已开启内置光猫服务' : '已关闭内置光猫服务', next ? 'ok' : 'warn');
        curPon = await ctx.api.get('/api/wan/pon');
        renderHero(curPon, curFttr);
      } catch (e) { ponSw.checked = !next; ponSw.disabled = dis || !st.present; ctx.store.toast(`切换失败：${e?.message || e}`, 'danger'); }
    };
    ponSw.addEventListener('change', () => {
      if (!ponSw.checked) {
        ponSw.checked = true;
        openConfirmModal(ctx, { title: '关闭内置光猫服务', summary: '停用后将立即断开光纤宽带上联', detail: '所有通过光纤的外网连接会随之断开，确认继续？', confirmLabel: '确认关闭', danger: true, onConfirm: () => setEn(false) });
      } else setEn(true);
    });

    const openDiag = () => openDiagDrawer(ctx, curPon || pon, (f) => { curPon = f; renderHero(f, curFttr); });
    const fttrLive = fttr?.olt_live || {};
    const fttrLink = fttr?.capabilities?.supported
      ? renderButton(
          fttrLive['在线从光猫数'] != null ? `下行 FTTR（在线 ${fttrLive['在线从光猫数']}/${fttrLive['已登记从光猫总数'] ?? fttrLive['在线从光猫数']}）→` : '下行 FTTR 光网 →',
          'btn-sm', () => ctx.store.navigate('wireless/fttr'))
      : null;

    const headRight = h('div', { class: 'row', style: { gap: '10px', flexWrap: 'wrap' } },
      h('span', { class: 'mono t-caption t-muted' }, `${pon.mode && pon.mode !== 'auto' ? MODE_LBL[normMode(pon.mode)] || modeInfo.label : '制式待确认'}`),
      renderButton('光路深度诊断 →', 'btn-sm', openDiag));

    heroHost.appendChild(renderCard(
      mkHead(`${modeInfo.short} 光模块与链路状态`, renderBadge(st.tone, st.label, true), headRight),
      h('div', { class: 'stack' },
        renderFlatTelemetryTiles(pon, st, auth),
        renderGauge(ddm.rx_dbm),
        renderIdentityAndAlarmStrip(pon)),
      h('div', { class: 'spread' },
        h('div', { class: 'row' }, ponSw,
          h('div', null, h('div', { class: 'switch-title' }, '内置光口上联服务'),
            h('div', { class: 'hint' }, dis ? '只读回放模式已锁定' : st.present ? '控制主光口激光收发、局端 OLT 注册与数据通道' : '未检测到内置 PON 光模块'))),
        fttrLink)));
  }

  function renderForm(pon) {
    clearEl(formHost);
    const fac = pon.factory || {}, caps = pon.capabilities || {};
    const present = pon.pon_hardware_present !== false && String(pon.o_state || '').toUpperCase() !== 'NOT_PRESENT';
    const facMac = cleanCli(fac.pon_mac || fac.mac || pon.pon_mac);
    const initMode = normMode(pon.mode);
    const modes = [...new Set((Array.isArray(caps.supported_modes) && caps.supported_modes.length ? caps.supported_modes : DEF_MODES).map(normMode))];
    const initDisEnh = pon.disable_enhanced_security === true || pon.disable_enhanced_security === '1' || pon.disable_enhanced_security === 1;
    const initAutoCal = pon.auto_calibrate !== false && pon.auto_calibrate !== '0' && pon.auto_calibrate !== 0;

    const modeSel = mkSel(modes.map((m) => [m, MODE_LBL[m] || m.toUpperCase()]), initMode, dis);
    const opIdSel = mkSel(OPTS.opId, String(pon.operator_id || '').trim().toUpperCase(), dis);
    const loidIn = mkIn(cleanCli(pon.loid), cleanCli(fac.loid) || '电信 / 联通逻辑标识（≤24 字节）', dis);
    const loidPass = mkSecret(Boolean(pon.has_loid_password), '≤12 字节，无密码要求留空', dis);
    const regId = mkSecret(Boolean(pon.has_registration_id), '移动 Password / Registration ID（≤36 字节或 72 位 Hex）', dis);
    const snIn = mkIn(cleanCli(pon.serial_number), cleanCli(fac.sn) ? `出厂 SN (${cleanCli(fac.sn)})` : 'ZTEG12345678', dis);
    const macIn = mkIn(cleanCli(pon.macaddr), facMac ? `出厂 MAC (${facMac})` : 'AA:BB:CC:11:22:33', dis);

    const vendorIn = mkIn(cleanCli(pon.vendor_id), cleanCli(fac.vendor_id) || 'ZTEG', dis);
    const equipIn = mkIn(cleanCli(pon.equipment_id), shortEquip(fac.model) || 'G100S-17N3', dis);
    const hwIn = mkIn(cleanCli(pon.hardware_version), cleanCli(fac.hw_ver) || 'V1.0', dis);
    const swAIn = mkIn(cleanCli(pon.software_version_a), 'V6.0.10P1N1', dis);
    const swBIn = mkIn(cleanCli(pon.software_version_b), 'V6.0.10P1N1', dis);
    const geIn = mkIn(pon.ge_ports ?? '', '1–8', dis, { type: 'number', min: 1, max: 8 });
    const omccSel = mkSel(OPTS.omcc, cleanCli(pon.omcc_version), dis);

    const autoCalChk = h('input', { type: 'checkbox', checked: initAutoCal, disabled: dis });
    const disEnhChk = h('input', { type: 'checkbox', checked: initDisEnh, disabled: dis });
    const enhSel = mkSel(OPTS.enh, pon.enh_sec_mode || 'auto', dis);
    const enhPsk = mkSecret(Boolean(pon.has_enh_sec_psk), 'sn_sn / zero / 32 位 Hex', dis);
    const txSel = mkSel(OPTS.tx, pon.omci_tx_mode != null && pon.omci_tx_mode !== '' ? String(pon.omci_tx_mode) : '5', dis);
    const ikSel = mkSel(OPTS.ik, pon.omci_ik_mode != null && pon.omci_ik_mode !== '' ? String(pon.omci_ik_mode) : '1', dis);
    const devIn = mkIn(cleanCli(pon.device), 'pon', dis);
    const i2cIn = mkIn(pon.i2c_bus ?? '', '自动探测 (0–15)', dis, { type: 'number', min: 0, max: 15 });

    const rawOam = String(pon.oam_operator || 'ctc').trim().toLowerCase();
    const oamSel = mkSel(OPTS.oam, rawOam === 'cu' ? 'cucc' : rawOam, dis);
    const ouiIn = mkIn(cleanCli(pon.ctc_oui), '111111 (6 位 Hex)', dis);
    const eponAuthSel = mkSel(OPTS.eponAuth, pon.epon_auth_mode || 'auto', dis);

    const eponBox = h('div', { class: 'soft-panel stack' },
      h('div', { class: 'spread' }, h('strong', { class: 'sub-head' }, 'EPON 运营商扩展参数'), renderBadge('info', 'EPON 模式生效')),
      h('div', { class: 'form-grid' },
        renderField('OAM 运营商规范', oamSel),
        renderField('运营商 OUI', ouiIn, '6 位十六进制（如电信 111111）'),
        renderField('EPON 认证模式', eponAuthSel)));
    const syncEpon = () => { eponBox.hidden = !isEpon(modeSel.value); };
    modeSel.addEventListener('change', syncEpon);
    syncEpon();

    const fillFactory = () => {
      let n = 0;
      const put = (el, v) => { const c = cleanCli(v); if (!el.value.trim() && c) { el.value = c; n += 1; } return el.value.trim(); };
      const sn = put(snIn, fac.sn), pfx = deriveVendor(sn);
      put(vendorIn, pfx !== '--' ? pfx : fac.vendor_id);
      put(equipIn, shortEquip(fac.model));
      put(hwIn, String(fac.hw_ver || '').slice(0, 14));
      ctx.store.toast(n ? `已补全 ${n} 项空白出厂标识，核对后请保存` : '无空白出厂项需补全', 'info');
    };

    const fillXgpon = () => {
      omccSel.value = '0xa0'; autoCalChk.checked = true; disEnhChk.checked = false;
      enhSel.value = 'auto'; txSel.value = '5'; ikSel.value = '1';
      ctx.store.toast('已填入 XG-PON 推荐兼容参数（未改动认证账号），点击保存即可应用', 'info');
    };

    const errHost = h('div', null);
    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: dis }, '保存光口认证配置');

    const validate = () => {
      const sn = snIn.value.trim();
      if (sn && !/^[A-Za-z0-9]{4}[0-9A-Fa-f]{8}$/.test(sn) && !/^[0-9A-Fa-f]{16}$/.test(sn)) return 'SN 须为 12 位字符或 16 位 Hex';
      if (macIn.value.trim() && !validUnicastMac(normMac(macIn.value))) return '克隆 MAC 须为非零单播地址';
      if (loidIn.value.trim() && utf8Len(loidIn.value.trim()) > 24) return 'LOID 最多 24 字节';
      if (loidPass.input.value && utf8Len(loidPass.input.value) > 12) return 'LOID 密码最多 12 字节';
      const rg = regId.input.value.trim();
      const rgValid = !rg || (/^0[xX]/.test(rg)
        ? /^0[xX](?:[0-9A-Fa-f]{2}){1,36}$/.test(rg)
        : (utf8Len(rg) <= 36 || /^[0-9A-Fa-f]{72}$/.test(rg)));
      if (!rgValid) return 'Registration ID 须为 ≤36 字节、72 位 Hex 或 0x 开头偶数位 Hex（≤74 位）';
      if (vendorIn.value.trim() && vendorIn.value.trim().length !== 4) return '厂商代码 (Vendor ID) 须为 4 位字符';
      if (equipIn.value.trim().length > 20) return '设备型号 (Equipment ID) 最多 20 字符';
      if (hwIn.value.trim().length > 14 || swAIn.value.trim().length > 14 || swBIn.value.trim().length > 14) return '软硬件版本号最多 14 字符';
      const om = omccSel.value.trim();
      if (om && (!Number.isInteger(Number(om)) || Number(om) < 0x80 || Number(om) > 0xff)) return 'OMCC 协议版本须为 0x80–0xff';
      if (geIn.value.trim() !== '' && (!Number.isInteger(Number(geIn.value)) || Number(geIn.value) < 1 || Number(geIn.value) > 8)) return '上报千兆口数须为 1–8';
      const psk = enhPsk.input.value.trim();
      if (psk && !['sn_sn', 'zero'].includes(psk.toLowerCase()) && !/^[0-9A-Fa-f]{32}$/.test(psk)) return '增强安全密钥仅支持 sn_sn、zero 或 32 位 Hex';
      if (devIn.value.trim() && !/^[a-zA-Z0-9_.-]{1,15}$/.test(devIn.value.trim())) return '光口设备名无效';
      if (i2cIn.value.trim() !== '' && (!Number.isInteger(Number(i2cIn.value)) || Number(i2cIn.value) < 0 || Number(i2cIn.value) > 15)) return 'I2C 总线号须为 0–15';
      if (ouiIn.value.trim() && !/^[0-9A-Fa-f]{6}$/.test(ouiIn.value.trim())) return 'EPON OUI 须为 6 位 Hex';
      return null;
    };

    const doSave = async () => {
      const payload = {
        enabled: curEn, mode: modeSel.value, operator_id: opIdSel.value.trim().toUpperCase(),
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

      saveBtn.disabled = true; saveBtn.textContent = '应用中…';
      try {
        await ctx.api.post('/api/wan/pon', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        ctx.store.toast('光口认证与设备参数已保存并应用', 'ok');
        await loadAll();
      } catch (e) {
        clearEl(errHost); errHost.appendChild(renderErrorBox('保存失败', e));
        saveBtn.disabled = dis; saveBtn.textContent = '保存光口认证配置';
      }
    };

    const leftAuthCard = renderCard(
      mkHead('运营商注册与认证参数', renderBadge('info', 'LOID / SN / MAC'), renderButton('补全出厂标识', 'btn-sm', fillFactory, { disabled: dis })),
      h('div', { class: 'stack' },
        h('div', { class: 'form-grid' },
          renderField('光口工作制式', modeSel),
          renderField('运营商区域规范', opIdSel),
          renderField('宽带逻辑标识 (LOID)', loidIn),
          renderField('LOID 认证密码', loidPass.node),
          renderField('移动 Password / Registration ID', regId.node),
          renderField('光猫序列号 (SN)', snIn)),
        renderField('光口克隆 MAC 地址', h('div', { class: 'input-action-row' }, macIn,
          renderButton('恢复出厂值', 'btn-sm', () => {
            macIn.value = '';
            ctx.store.toast('已清空克隆草稿，点击保存即可恢复出厂 MAC', 'info');
          }, { disabled: dis })), facMac ? `出厂物理 MAC：${facMac}` : '留空默认使用出厂物理 MAC'),
        eponBox)
    );

    const rightCompatCard = renderCard(
      mkHead('设备克隆标识与局端兼容', renderBadge('muted', '全平铺直改'), renderButton('填入 10G PON 推荐值', 'btn-sm', fillXgpon, { disabled: dis })),
      h('div', { class: 'stack' },
        h('div', { class: 'form-grid' },
          renderField('厂商代码 (Vendor ID)', vendorIn, '4 位字符，留空按 SN 自动派生'),
          renderField('上报设备型号', equipIn, '≤20 字符'),
          renderField('硬件版本号', hwIn, '≤14 字符'),
          renderField('主分区上报版本', swAIn, '≤14 字符'),
          renderField('备分区上报版本', swBIn, '≤14 字符'),
          renderField('上报千兆网口数', geIn, '1–8 口'),
          renderField('OMCC 协议版本', omccSel, '注册停留在 O4/O5 时可选 0xa0'),
          renderField('安全认证协商模式', enhSel),
          renderField('安全认证密钥', enhPsk.node, 'sn_sn / zero / 32 位 Hex'),
          renderField('管理报文发送通道', txSel),
          renderField('加密密钥激活时机', ikSel),
          renderField('底层光口名 / I2C 总线', h('div', { class: 'grid-2', style: { gap: '8px' } }, devIn, i2cIn))),
        h('div', { class: 'grid-2', style: { gap: '10px' } },
          renderSwitchRow('开机加载光模块校准表', '保持收发光功率采样与激光驱动精准', autoCalChk),
          renderSwitchRow('兼容旧局端免增强加密', '仅在老旧局端无法完成安全握手时开启', disEnhChk)))
    );

    formHost.appendChild(h('form', {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault(); clearEl(errHost);
        const ve = validate();
        if (ve) { errHost.appendChild(renderAlert('warn', '参数校验未通过', ve)); return; }
        const risks = [];
        if (modeSel.value !== initMode) risks.push(`变更工作制式（${initMode.toUpperCase()} → ${modeSel.value.toUpperCase()}）将重新初始化光口`);
        if (!initDisEnh && disEnhChk.checked) risks.push('开启免增强加密仅适用于老旧局端兼容排障');
        if (risks.length) openConfirmModal(ctx, { title: '光口参数变更确认', summary: '保存后将重新向局端注册光口', detail: risks.join('；'), confirmLabel: '确认保存并应用', danger: true, onConfirm: doSave });
        else await doSave();
      },
    },
    errHost,
    h('div', { class: 'dual-panel-grid' }, leftAuthCard, rightCompatCard),
    h('div', { class: 'card' },
      h('div', { class: 'card-body spread' },
        h('span', { class: 'hint' }, dis ? '当前处于只读回放模式，已锁定配置写入' : '修改运营商认证、SN/MAC 克隆或局端兼容参数后，点击右侧按钮一次性原子保存生效。'),
        saveBtn))));

    const diags = [['omci_capture', 'OMCI 报文实时抓包'], ['events', '光口注册事件日志'], ['peers', '同分光器在线光猫探测']];
    const ops = [
      ['reregister', '重新注册局端 OLT', false, '重新向局端注册光口？', '将触发光口重新握手上线，约耗时 5–15 秒。'],
      ['clear_mac', '恢复出厂光口 MAC', false, '恢复出厂光口物理 MAC？', '将清除自定义克隆 MAC 并重新加载光口绑定。'],
      ['reinit', '重新初始化光模块', true, '重新初始化光口硬件？', '将重启光模块状态机，光纤连接短暂中断约 10–20 秒。'],
    ];
    const runTool = async (action, label, isDiag, btn) => {
      if (btn) btn.disabled = true;
      try {
        const res = await ctx.api.post('/api/wan/pon', { action }, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
        if (res?.ok === false) { ctx.store.toast(`${label}失败：${res.message || res.error || '执行失败'}`, 'danger'); return; }
        if (isDiag) openToolDrawer(ctx, label, action, res, () => ctx.api.post('/api/wan/pon', { action }, { timeoutMs: WAN_WRITE_TIMEOUT_MS }));
        else { ctx.store.toast(res?.message || `${label}已执行`, 'ok'); await loadAll(); }
      } catch (e) { ctx.store.toast(`${label}失败：${e?.message || e}`, 'danger'); }
      finally { if (btn) btn.disabled = dis || (action !== 'clear_mac' && !present); }
    };

    formHost.appendChild(renderCard(
      mkHead('光路在线诊断与硬件维护', renderBadge('muted', dis ? '只读回放' : '一键直达')),
      h('div', { class: 'dual-panel-grid' },
        h('div', { class: 'soft-panel stack' },
          h('strong', { class: 'sub-head' }, '在线报文抓包与光路探测'),
          h('span', { class: 'hint' }, '实时采集局端管理交互报文、注册状态变迁与同分光器下挂设备信息。'),
          h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            ...diags.map(([a, l]) => { const b = renderButton(l, '', () => runTool(a, l, true, b), { disabled: dis || !present }); return b; }))),
        h('div', { class: 'soft-panel stack' },
          h('strong', { class: 'sub-head' }, '光口重注册与硬件复位'),
          h('span', { class: 'hint' }, '光纤插拔或局端数据刷新后，可执行软重注册或硬件状态机复位。'),
          h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            ...ops.map(([a, l, danger, sum, det]) => {
              const b = renderButton(l, danger ? 'btn-danger' : '',
                () => openConfirmModal(ctx, { title: `确认${l}`, summary: sum, detail: det, confirmLabel: `确认${l}`, danger, onConfirm: () => runTool(a, l, false, b) }),
                { disabled: dis || (a !== 'clear_mac' && !present) });
              return b;
            }))))));
  }

  async function loadAll() {
    try {
      const [p, f] = await Promise.all([ctx.api.get('/api/wan/pon'), ctx.api.get('/api/wireless/fttr').catch(() => null)]);
      curPon = p; curFttr = f; renderHero(p, f); renderForm(p);
    } catch (e) {
      clearEl(heroHost); clearEl(formHost);
      heroHost.appendChild(renderErrorBox('无法读取光模块与 PON 状态', e, loadAll));
    }
  }

  await loadAll();
  if (circuits && typeof requestAnimationFrame === 'function') frame = requestAnimationFrame(() => {
    if (wrap.isConnected) circuits.start();
  });
  return wrap;
}
