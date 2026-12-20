// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Hardware Engine Diagnostics & 17-Minute RAM Blackbox

import {
  h,
  fmtBitRate,
  fmtBytes,
  fmtHwOffloadRatio,
  renderAlert,
  renderBadge,
  renderCard,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
let svgUid = 0;

const ANOMALY_BITS = [
  [1 << 0, 'PPU 队列丢包'],
  [1 << 1, 'ZCAM 同步错'],
  [1 << 2, 'WOE 回退'],
  [1 << 3, 'TCP 乱序突增'],
  [1 << 4, '光功率漂移'],
  [1 << 5, 'WAN 丢包'],
  [1 << 6, 'MLD 节能异常'],
  [1 << 7, '内存紧张'],
  [1 << 8, '加密回退'],
  [1 << 9, '计数器重置'],
];

// Unified 3-tier typography & layout tokens (KPI 22-24px | Heading 15px | Body 13.5px | Sub >=12.5px)
const STYLE_CARD_H3 = { fontSize: '15px', fontWeight: 650, lineHeight: 1.4 };
const STYLE_SUB_TITLE = { fontSize: '15px', fontWeight: 650, color: 'var(--ink)', lineHeight: 1.4 };
const STYLE_KPI_NUM = { fontSize: '23px', fontWeight: 700, letterSpacing: '-0.4px', lineHeight: 1.2, color: 'var(--ink)' };
const STYLE_BODY = { fontSize: '13.5px', lineHeight: 1.6, color: 'var(--ink-2)' };
const STYLE_SUB = { fontSize: '12.5px', lineHeight: 1.5, color: 'var(--muted)' };
const STYLE_KV_LIST = { fontSize: '13.5px', lineHeight: 1.6, gap: '10px 16px', gridTemplateColumns: '168px 1fr' };
const STYLE_SUB_CELL = { padding: '10px 12px', borderRadius: '10px', background: 'var(--paper)', border: '1px solid var(--line)' };
const STYLE_SOFT_PANEL = {
  padding: '16px 18px',
  borderRadius: '14px',
  background: 'var(--soft)',
  border: '1px solid var(--line)',
  display: 'flex',
  flexDirection: 'column',
  gap: '12px',
};

function sEl(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined && v !== false) el.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    el.appendChild(typeof c === 'object' && c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
}

function clearNode(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

function pickNum(...vals) {
  for (const v of vals) {
    if (v !== null && v !== undefined && v !== '' && !Number.isNaN(Number(v))) return Number(v);
  }
  return null;
}

function pickPos(...vals) {
  for (const v of vals) {
    if (v !== null && v !== undefined && v !== '' && !Number.isNaN(Number(v)) && Number(v) > 0) return Number(v);
  }
  return null;
}

function fmtInt(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return '--';
  return Math.round(Number(val)).toLocaleString('en-US');
}

function fmtPkts(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return '--';
  const n = Number(val);
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)} G 包`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)} M 包`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)} K 包`;
  return `${fmtInt(n)} 包`;
}

function fmtClock(tsSec) {
  if (!tsSec || Number.isNaN(Number(tsSec))) return '--:--:--';
  const d = new Date(Number(tsSec) * 1000);
  const p = (x) => String(x).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function fmtSpan(secs) {
  const s = Math.max(0, Math.round(Number(secs || 0)));
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m === 0) return `${r} 秒`;
  return r > 0 ? `${m} 分 ${r} 秒` : `${m} 分钟`;
}

function parseHtWidthMhz(htmode) {
  const m = String(htmode || '').trim().match(/(\d{2,3})$/);
  return m ? Number(m[1]) : null;
}

function tempMeta(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) {
    return { tone: 'muted', label: '未采集', color: 'var(--border-strong)', pct: 0 };
  }
  const t = Number(val);
  const pct = Math.max(8, Math.min(100, Math.round(((t - 20) / 75) * 100)));
  if (t >= 80) return { tone: 'danger', label: '温度偏高', color: 'var(--red-dot)', pct };
  if (t >= 65) return { tone: 'warn', label: '温升注意', color: 'var(--amber-dot)', pct };
  return { tone: 'ok', label: '正常', color: 'var(--green-dot)', pct };
}

function opticalMeta(rxDbm) {
  if (rxDbm === null || rxDbm === undefined || Number.isNaN(Number(rxDbm))) {
    return { tone: 'muted', label: '未采集', text: '--' };
  }
  const v = Number(rxDbm);
  const text = `${v.toFixed(2)} dBm`;
  if (v < -28) return { tone: 'danger', label: '光衰过大', text };
  if (v < -24) return { tone: 'warn', label: '光衰偏大', text };
  if (v <= -8) return { tone: 'ok', label: '光功率正常', text };
  if (v <= -5) return { tone: 'warn', label: '收光偏强', text };
  return { tone: 'danger', label: '收光过载', text };
}

function tierBadge(tier) {
  if (tier === 'viewer_active') return renderBadge('info', '实时观测');
  if (tier === 'post_freeze_elevated') return renderBadge('warn', '冻结后置');
  if (tier === 'unattended_1hz') return renderBadge('muted', '1Hz 后台');
  return renderBadge('muted', '常规采集');
}

function decodeAnomalies(mask) {
  const m = Number(mask || 0);
  if (!m) return [];
  const out = [];
  for (const [bit, label] of ANOMALY_BITS) {
    if ((m & bit) !== 0) out.push(label);
  }
  return out;
}

function renderProgressBar(pct, color = 'var(--blue)', height = 8) {
  const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
  return h(
    'div',
    { style: { width: '100%', height: `${height}px`, borderRadius: '999px', background: 'var(--line)', overflow: 'hidden' } },
    h('div', { style: { width: `${clamped > 0 ? Math.max(2, clamped) : 0}%`, height: '100%', borderRadius: '999px', background: color, transition: 'width 0.25s ease' } })
  );
}

function renderMiniCell(label, value) {
  return h(
    'div',
    { style: STYLE_SUB_CELL },
    h('div', { style: STYLE_SUB }, label),
    h('div', { class: 'mono', style: { fontSize: '13.5px', fontWeight: 650, lineHeight: 1.5, marginTop: '3px', color: 'var(--ink)' } }, value)
  );
}

function frameCpuPct(f) {
  return pickNum(f?.cpu_total_pct, f?.cpu_pct, f?.cpu_util_pct);
}

function triggerFileDownload(blob, filename) {
  if (typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') return false;
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: filename, style: { display: 'none' } });
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    a.remove();
    URL.revokeObjectURL(url);
  }, 500);
  return true;
}

function buildExportStamp() {
  const d = new Date();
  const p = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

function isWirelessClient(c) {
  if (!c || c.online === false) return false;
  return (
    c.access_type === 'wireless' ||
    c.kind === 'wireless' ||
    c.access === 'MLO' ||
    Boolean(c.wifi_standard) ||
    c.signal_dbm != null
  );
}

function resolveBandTelemetry(band, radio, mloInfo, mloEnabledFlag) {
  const liveCh = pickPos(band?.channel);
  const radioChRaw = String(radio?.active_channel ?? radio?.channel ?? '').trim();
  let chTxt = '信道未采集';
  if (liveCh !== null) {
    chTxt = `信道 ${liveCh}`;
  } else if (radioChRaw) {
    if (radioChRaw.toLowerCase() === 'auto') chTxt = '自动信道 (auto)';
    else if (/^\d+$/.test(radioChRaw) && Number(radioChRaw) > 0) chTxt = `信道 ${radioChRaw}`;
    else chTxt = `信道 ${radioChRaw}`;
  }

  const liveBw = pickPos(band?.width_mhz, radio?.active_width_mhz);
  const htmode = String(radio?.htmode || '').trim();
  const cfgBw = parseHtWidthMhz(htmode);
  let bwTxt = '频宽未采集';
  if (liveBw !== null) {
    bwTxt = `${liveBw} MHz`;
  } else if (cfgBw !== null) {
    bwTxt = `${cfgBw} MHz (${htmode})`;
  } else if (htmode) {
    bwTxt = htmode;
  }

  let mldTxt = '';
  if (band?.mld === true) {
    mldTxt = 'MLD';
  } else if (radio?.disabled === true) {
    mldTxt = '射频已停用';
  } else if (mloEnabledFlag || mloInfo?.configured) {
    if (mloInfo?.active === true) mldTxt = 'MLD';
    else if (liveCh === null) mldTxt = 'MLD 链路待就绪';
    else if (radio?.mlo_capable) mldTxt = 'MLD';
  }

  const enabled =
    band?.en === true
      ? true
      : band?.en === false
      ? false
      : radio?.disabled === true
      ? false
      : null;

  return {
    enabled,
    pkts: pickNum(band?.hw_free, radio?.woe_hw_free),
    batches: pickNum(band?.batches, radio?.woe_batches),
    summary: [chTxt, bwTxt, mldTxt].filter(Boolean).join(' · '),
  };
}

/* ============================================================================
 * Tab 1: ZX279133 硬件引擎诊断
 * ============================================================================ */

function buildHwDiagContent(diag, ov, radiosData, clientsData, onRefresh) {
  const home = ov?.home || {};
  const npuLive = ov?.npu_live || {};
  const offload = npuLive.offload || {};
  const sysLive = npuLive.system || {};
  const wifiLive = npuLive.wifi || {};
  const homeCpu = home.cpu || {};
  const homeMem = home.memory || {};
  const homeThermal = home.thermal || {};
  const homeNpu = home.npu || {};
  const homeWifi = home.wifi || {};
  const homePon = home.pon || {};
  const homeClients = home.clients || {};

  // 1. NPU DDR 硬件流表 vs 片上 ZCAM 查找表（严格区分两个物理层次）
  const ddrMb = pickPos(offload.ddr_mb, 16);
  const ageDepth = pickPos(offload.age_depth, 131072);
  const ikeyDepth = pickPos(offload.ikey_depth, null);
  const statDepth = pickPos(offload.stat_depth, null);
  const seddrMb = pickPos(offload.seddr_mb, null);
  const plcrBuckets = pickPos(offload.plcr_buckets, null);
  const ctTotal = pickNum(offload.conntrack_total, diag.conntrack_total, ov?.npu?.ct_total, 0);
  const ctHw = pickNum(offload.conntrack_hw, diag.conntrack_hw_offload, ov?.npu?.ct_hw_offload, 0);
  const ctSw = pickNum(
    diag.conntrack_sw_offload,
    ov?.npu?.ct_sw_offload,
    offload.conntrack_offload != null && offload.conntrack_hw != null
      ? Math.max(0, Number(offload.conntrack_offload) - Number(offload.conntrack_hw))
      : null,
    0
  );
  const hwFlows = pickNum(offload.hw_flows, ctHw, 0);
  const ddrUsagePct = ageDepth > 0 ? Math.min(100, (hwFlows / ageDepth) * 100) : 0;
  const hwRatio = fmtHwOffloadRatio(ctHw, ctTotal);

  const zcamUsed = pickNum(offload.zcam_used, diag.zcam_used, ov?.npu?.zcam_used, homeNpu.zcam_used, 0);
  const zcamCap = pickPos(offload.zcam_capacity, diag.zcam_capacity, ov?.npu?.zcam_capacity, homeNpu.zcam_capacity, 5120);
  const zcamPct = zcamCap > 0 ? Math.min(100, (zcamUsed / zcamCap) * 100) : 0;
  const zcamReady = diag.zcam_ready ?? ov?.npu?.zcam_ready ?? offload.ready;
  const rateSlotsUsed = pickNum(diag.hw_rate_slots_used, 0);
  const rateSlotsMax = pickPos(diag.hw_rate_slots_max, 32);

  const npuPending = pickNum(offload.pending, 0);
  const npuErrors = pickNum(offload.error, 0);
  const hwZeroWarn = Boolean(diag.hw_offload_zero_warning || (ctTotal > 0 && ctHw === 0 && hwFlows === 0));

  // 2. 双核 CPU0 / CPU1
  const oppMaxMhz = pickPos(diag.cpu_opp_max_mhz, 1200);
  const cpu0Khz = pickPos(homeCpu.cpu0_khz, sysLive.cpu_cur_khz, oppMaxMhz * 1000);
  const cpu1Khz = pickPos(homeCpu.cpu1_khz, homeCpu.cpu0_khz, sysLive.cpu_cur_khz, oppMaxMhz * 1000);
  const cpuMinKhz = pickPos(homeCpu.min_khz, sysLive.cpu_min_khz, null);
  const cpuMaxKhz = pickPos(homeCpu.max_khz, sysLive.cpu_max_khz, oppMaxMhz * 1000);
  const cpu0Mhz = Math.round(cpu0Khz / 1000);
  const cpu1Mhz = Math.round(cpu1Khz / 1000);
  const cpu0Pct = pickNum(homeCpu.cpu0_pct, homeCpu.total_pct);
  const cpu1Pct = pickNum(homeCpu.cpu1_pct, homeCpu.total_pct);
  const cpuTotalPct = pickNum(homeCpu.total_pct);
  const cpuSirqPct = pickNum(homeCpu.sirq_pct);
  const cpuIrqPct = pickNum(homeCpu.irq_pct);
  const cpuGov = homeCpu.governor || sysLive.cpu_gov || '--';
  const load1 = homeCpu.load1 || sysLive.load1 || '--';
  const load5 = homeCpu.load5 || '--';
  const load15 = homeCpu.load15 || '--';

  const memTotalKb = pickNum(homeMem.total_kb, sysLive.mem_total_kb, ov?.memory?.total_kb);
  const memAvailKb = pickNum(homeMem.avail_kb, sysLive.mem_avail_kb, diag.mem_available_kib, ov?.memory?.available_kb);

  // 3. 4 路芯片温度
  const socTemp = pickNum(homeThermal.soc_c, sysLive.temp_cpu_c, diag.soc_temp_millic != null ? diag.soc_temp_millic / 1000 : null);
  const wifi5Temp = pickNum(homeThermal.wifi5_c, sysLive.temp_wifi5_c);
  const wifi24Temp = pickNum(homeThermal.wifi24_c, sysLive.temp_wifi24_c);
  const opticalTemp = pickNum(homeThermal.optical_c);

  // 4. 10G 光口伴侣芯片 ZX279201 & 引擎特性
  const zxReady = offload.zx279201_ready ?? homeNpu.zx279201_ready;
  const zxChipId = offload.zx279201_chip_id || '';
  const zx10gLink = offload.zx279201_10g_link;
  const zx2500xLink = offload.zx279201_2500basex_link;
  const zxPhyLink = offload.zx279201_phy_link;
  const zxSpeed = offload.zx279201_speed_mbps ?? homeNpu.zx279201_speed_mbps;
  const zxDuplex = offload.zx279201_duplex || '';

  const fullconeOn = Boolean(offload.fullcone_active || Number(offload.fullcone || 0) > 0 || Number(homeNpu.fullcone || 0) > 0);
  const espRss = offload.esp_rss;
  const espIpv6 = offload.esp_ipv6;
  const tcpCc = offload.tcp_cc ? String(offload.tcp_cc) : '';
  const flowHwFlag = offload.flow_offloading_hw ?? homeNpu.hw_offload_enabled;
  const flowSwFlag = offload.flow_offloading ?? homeNpu.offload_enabled;
  const mcastOn = offload.mcast_offload ?? homeNpu.mcast_offload;
  const mcastGroups = pickNum(offload.mcast_active_groups, homeNpu.mcast_active_groups);
  const tcfPoolMib = pickNum(diag.tcf_pool_mib, 18);

  // 5. WOE 2.4G / 5G 硬件卸载（关联 /api/v2/wireless/radios 与 /api/v2/clients/list 实测对齐）
  const bands = Array.isArray(wifiLive.bands) ? wifiLive.bands : [];
  const radioList = Array.isArray(radiosData?.radios) ? radiosData.radios : [];
  const radio24 = radioList.find((r) => String(r?.band || '').toLowerCase().includes('2') || r?.name === 'radio0') || null;
  const radio5 = radioList.find((r) => String(r?.band || '').toLowerCase().includes('5') || r?.name === 'radio1') || null;
  const mloInfo = ov?.wifi7_live?.mlo || radiosData?.wifi7_live?.mlo || {};
  const mloEnabledFlag = Boolean(radiosData?.mlo_enabled || mloInfo?.configured);

  const b24 = resolveBandTelemetry(bands[0] || {}, radio24, mloInfo, mloEnabledFlag);
  const b5 = resolveBandTelemetry(bands[1] || {}, radio5, mloInfo, mloEnabledFlag);
  const woeEnabled = wifiLive.woe_enabled ?? homeWifi.woe_enabled;
  const woeTotalPkts = b24.pkts != null || b5.pkts != null ? (b24.pkts || 0) + (b5.pkts || 0) : null;
  const wifiPeers = wifiLive.peers || null;

  // Align wireless client count with Homepage / Clients list (not instant WOE flow table count)
  const clientList = Array.isArray(clientsData?.clients) ? clientsData.clients : null;
  const apiWirelessCount = clientList ? clientList.filter(isWirelessClient).length : null;
  const homeWirelessCount = pickNum(homeClients.wireless);
  const woeActiveStas = pickNum(wifiLive.stas, homeWifi.stas);
  const wirelessClientsCount =
    apiWirelessCount !== null && homeWirelessCount !== null
      ? Math.max(apiWirelessCount, homeWirelessCount)
      : pickNum(apiWirelessCount, homeWirelessCount, woeActiveStas, 0);

  const modelName = home.device?.model || diag.board_id?.toUpperCase() || 'ZX279133 平台';

  let topTone = 'ok';
  let topText = 'NPU 数据面正常';
  if (npuErrors > 0) {
    topTone = 'danger';
    topText = `NPU 错误 ${fmtInt(npuErrors)}`;
  } else if (offload.ready === false || zcamReady === false) {
    topTone = 'warn';
    topText = 'NPU 待就绪';
  } else if (hwZeroWarn) {
    topTone = 'warn';
    topText = '硬件加速未命中';
  } else if (flowHwFlag === false) {
    topTone = 'warn';
    topText = '硬件流表未启用';
  }

  const ddrTileTone = hwZeroWarn || offload.ready === false ? 'warn' : (hwFlows > 0 || ctHw > 0 ? 'ok' : 'info');
  const zxTitleVal = zx10gLink === true ? '10G 已锁定' : zxReady === true ? '芯片在线' : zx10gLink === false || zxReady === false ? '未锁定' : '未采集';

  const root = h('div', { class: 'stack' });

  root.appendChild(
    renderSectionHeader(
      'ZX279133 芯片级硬件引擎诊断',
      `${modelName} · 双核 ARM Cortex-A53 · NPU / ZCAM / WOE / ZX279201 实时遥测`,
      h('div', { class: 'row' }, renderBadge(topTone, topText), h('button', { type: 'button', class: 'btn btn-sm', onClick: onRefresh }, '刷新遥测'))
    )
  );

  root.appendChild(
    h(
      'div',
      { class: 'stat-grid' },
      renderStatTile('NPU DDR 硬件流表', `${fmtInt(hwFlows)} / ${fmtInt(ageDepth)}`, `${ddrMb} MiB DDR 容量 · 总连接 ${fmtInt(ctTotal)}`, ddrTileTone),
      renderStatTile('片上 ZCAM 查找表', `${fmtInt(zcamUsed)} / ${fmtInt(zcamCap)}`, '片上高速物理槽位（非最大流表上限）', zcamPct >= 85 ? 'warn' : 'info'),
      renderStatTile(
        '10G 光口芯片 (ZX279201)',
        zxTitleVal,
        zxSpeed ? `PHY 速率 ${zxSpeed} Mbps${zxDuplex ? ` · ${zxDuplex}` : ''}` : `芯片 ${zxChipId || 'ZX279201'}`,
        zx10gLink === true ? 'ok' : zxReady === true ? 'info' : 'neutral'
      ),
      renderStatTile(
        'NPU 硬件错误计数',
        fmtInt(npuErrors),
        npuErrors === 0 ? `零异常 · 待同步 ${fmtInt(npuPending)}` : `检测到 ${fmtInt(npuErrors)} 次硬件/同步错误`,
        npuErrors === 0 ? 'ok' : 'danger'
      )
    )
  );

  if (hwZeroWarn) {
    root.appendChild(
      renderAlert(
        'warn',
        '当前活跃连接尚未命中 NPU 硬件流表',
        `检测到 ${fmtInt(ctTotal)} 条活跃连接，但硬件加速流为 0（软件快转 ${fmtInt(ctSw)} 条）。请确认防火墙硬件卸载已开启。`
      )
    );
  }

  // Hero Architecture Card: NPU DDR Hardware Flow Table vs On-Chip ZCAM Lookup Table
  const ddrPanel = h(
    'div',
    { style: { ...STYLE_SOFT_PANEL, border: '1px solid var(--hl-border)' } },
    h(
      'div',
      { class: 'spread' },
      h('div', null,
        h('div', { style: STYLE_SUB_TITLE }, 'NPU DDR 硬件流表（主转发流表）'),
        h('div', { style: { ...STYLE_SUB, marginTop: '3px' } }, `外部独立 ${ddrMb} MiB DDR 硬件老化表 (age_depth=${fmtInt(ageDepth)})`)
      ),
      renderBadge('info', `${ddrMb} MiB DDR`)
    ),
    h(
      'div',
      { class: 'spread', style: { alignItems: 'baseline' } },
      h('div', { class: 'mono', style: STYLE_KPI_NUM },
        fmtInt(hwFlows),
        h('span', { style: { fontSize: '13.5px', fontWeight: 500, color: 'var(--muted)', marginLeft: '6px' } }, `/ ${fmtInt(ageDepth)} 条`)
      ),
      h('span', { class: 'mono', style: { fontSize: '13.5px', fontWeight: 600, color: 'var(--blue)' } }, `已用 ${ddrUsagePct > 0 && ddrUsagePct < 0.01 ? '<0.01' : ddrUsagePct.toFixed(2)}%`)
    ),
    renderProgressBar(ddrUsagePct, 'var(--blue)', 9),
    h(
      'div',
      { class: 'grid-3', style: { gap: '10px' } },
      renderMiniCell('老化表容量', fmtInt(ageDepth)),
      renderMiniCell('索引 / 统计深度', `${ikeyDepth ? fmtInt(ikeyDepth) : '--'} / ${statDepth ? fmtInt(statDepth) : '--'}`),
      renderMiniCell('连接硬解占比', hwRatio.text)
    ),
    h(
      'div',
      { style: STYLE_BODY },
      `主硬件转发流表驻留于 ${ddrMb} MiB 专用 DDR，可承载多达 ${fmtInt(ageDepth)} 条并发 NAT/路由硬件加速流` +
      `${seddrMb ? `（SE-DDR ${seddrMb} MiB${plcrBuckets ? ` · PLCR 限速桶 ${fmtInt(plcrBuckets)}` : ''}）` : ''}。`
    )
  );

  const zcamPanel = h(
    'div',
    { style: { ...STYLE_SOFT_PANEL, border: '1px solid var(--mint-border)' } },
    h(
      'div',
      { class: 'spread' },
      h('div', null,
        h('div', { style: STYLE_SUB_TITLE }, '片上 ZCAM 查找表（高速物理槽位）'),
        h('div', { style: { ...STYLE_SUB, marginTop: '3px' } }, `ZX279133 片内硬件 CAM 规则/热点槽位（固定 ${fmtInt(zcamCap)} 槽）`)
      ),
      renderBadge(zcamReady === false ? 'warn' : 'ok', zcamReady === false ? '未就绪' : '片上高速 CAM')
    ),
    h(
      'div',
      { class: 'spread', style: { alignItems: 'baseline' } },
      h('div', { class: 'mono', style: STYLE_KPI_NUM },
        fmtInt(zcamUsed),
        h('span', { style: { fontSize: '13.5px', fontWeight: 500, color: 'var(--muted)', marginLeft: '6px' } }, `/ ${fmtInt(zcamCap)} 物理槽位`)
      ),
      h('span', { class: 'mono', style: { fontSize: '13.5px', fontWeight: 600, color: zcamPct >= 85 ? 'var(--amber)' : 'var(--green)' } }, `占用 ${zcamPct.toFixed(1)}%`)
    ),
    renderProgressBar(zcamPct, zcamPct >= 85 ? 'var(--amber-dot)' : 'var(--green-dot)', 9),
    h(
      'div',
      { class: 'grid-3', style: { gap: '10px' } },
      renderMiniCell('无线 WOE 槽位', wifiLive.zcam != null ? fmtInt(wifiLive.zcam) : '--'),
      renderMiniCell('硬件限速槽位', `${fmtInt(rateSlotsUsed)} / ${fmtInt(rateSlotsMax)}`),
      renderMiniCell('TCF 专用池', `${tcfPoolMib} MiB`)
    ),
    h(
      'div',
      { style: STYLE_BODY },
      `ZCAM 仅负责芯片内部高速分类、热点命中与策略匹配（${fmtInt(zcamCap)} 物理槽位），并非系统最大流表上限；海量并发连接由左侧 ${fmtInt(ageDepth)} 容量的 DDR 硬件流表承载。`
    )
  );

  root.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', { style: STYLE_CARD_H3 }, 'NPU 分层流表架构：DDR 硬件流表 vs 片上 ZCAM 查找表'),
        h('div', { class: 'row' }, renderBadge('info', `活跃硬流 ${fmtInt(hwFlows)}`), renderBadge('ok', `ZCAM ${fmtInt(zcamUsed)}/${fmtInt(zcamCap)}`))
      ),
      h('div', { class: 'grid-2' }, ddrPanel, zcamPanel)
    )
  );

  // Middle Row: Dual-Core CPU0/CPU1 & 4-Channel Chip Temperatures
  const renderCoreTile = (name, mhz, pct) => {
    const val = pct != null ? Math.round(pct) : null;
    const barColor = val != null && val >= 85 ? 'var(--red-dot)' : val != null && val >= 65 ? 'var(--amber-dot)' : 'var(--blue)';
    return h(
      'div',
      { class: 'core-pill', style: { padding: '12px 14px' } },
      h('div', { class: 'core-pill-top', style: { marginBottom: '8px' } },
        h('span', { style: { fontSize: '13.5px', fontWeight: 600 } }, `${name} · `, h('span', { class: 'mono', style: { color: 'var(--blue)' } }, `${mhz} MHz`)),
        h('strong', { class: 'mono', style: { fontSize: '15px', fontWeight: 700 } }, val != null ? `${val}%` : '--')
      ),
      renderProgressBar(val ?? 0, barColor, 7)
    );
  };

  const cpuCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } }, h('h3', { style: STYLE_CARD_H3 }, '双核处理器频率与负载'), renderBadge('info', `OPP 最高 ${oppMaxMhz} MHz`)),
    h(
      'div',
      { class: 'stack', style: { gap: '16px' } },
      h('div', { class: 'dual-core-grid', style: { marginBottom: 0, gap: '12px' } }, renderCoreTile('CPU0 (A53)', cpu0Mhz, cpu0Pct), renderCoreTile('CPU1 (A53)', cpu1Mhz, cpu1Pct)),
      h(
        'dl',
        { class: 'kv-list', style: STYLE_KV_LIST },
        h('dt', null, '总体占用 / 中断'),
        h('dd', { class: 'mono' }, `总计 ${cpuTotalPct != null ? `${cpuTotalPct}%` : '--'} · 软中断 ${cpuSirqPct != null ? `${cpuSirqPct}%` : '--'} · 硬中断 ${cpuIrqPct != null ? `${cpuIrqPct}%` : '--'}`),
        h('dt', null, '调频策略与范围'),
        h('dd', { class: 'mono' }, `${cpuGov} · ${cpuMinKhz ? Math.round(cpuMinKhz / 1000) : '--'}–${Math.round(cpuMaxKhz / 1000)} MHz`),
        h('dt', null, '平均负载 (1/5/15m)'),
        h('dd', { class: 'mono' }, `${load1} / ${load5} / ${load15}`),
        h('dt', null, '可用 / 总内存'),
        h('dd', { class: 'mono' }, memAvailKb != null ? `${Math.round(memAvailKb / 1024)} MB${memTotalKb ? ` / ${Math.round(memTotalKb / 1024)} MB` : ''}` : '--')
      )
    )
  );

  const thermalItems = [
    { name: 'SoC 主芯片', sub: 'ZX279133', val: socTemp },
    { name: '5G Wi-Fi', sub: 'MT7996 射频', val: wifi5Temp },
    { name: '2.4G Wi-Fi', sub: 'MT7996 射频', val: wifi24Temp },
    { name: '光模块 DDM', sub: 'XG-PON BOSA', val: opticalTemp },
  ];
  const maxTemp = thermalItems.reduce((acc, it) => (it.val != null && (acc === null || it.val > acc) ? it.val : acc), null);
  const overallTempMeta = tempMeta(maxTemp);
  const ponOpt = opticalMeta(homePon.rx_dbm);

  const thermalCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('h3', { style: STYLE_CARD_H3 }, '4 路芯片温度监测'),
      renderBadge(overallTempMeta.tone, maxTemp != null ? `峰值 ${maxTemp.toFixed(1)} °C · ${overallTempMeta.label}` : '等待传感器')
    ),
    h(
      'div',
      { class: 'stack', style: { gap: '16px' } },
      h(
        'div',
        { class: 'thermal-strip', style: { marginTop: 0, paddingTop: 0, borderTop: 0 } },
        ...thermalItems.map((it) => {
          const meta = tempMeta(it.val);
          const numColor = it.val != null && it.val >= 80 ? 'var(--red)' : it.val != null && it.val >= 65 ? 'var(--amber)' : 'var(--ink)';
          return h(
            'div',
            { class: 'thermal-cell', style: { padding: '6px 8px' } },
            h(
              'strong',
              { class: 'mono', style: { ...STYLE_KPI_NUM, color: numColor, display: 'block' } },
              it.val != null ? it.val.toFixed(1) : '--',
              h('small', { style: { fontSize: '12.5px', fontWeight: 500, color: 'var(--muted)', marginLeft: '2px' } }, '°C')
            ),
            h('span', { style: { display: 'block', fontSize: '13.5px', fontWeight: 600, color: 'var(--ink-2)', marginTop: '4px' } }, it.name),
            h('span', { style: { ...STYLE_SUB, display: 'block', marginTop: '2px' } }, it.sub),
            h('div', { style: { marginTop: '10px', padding: '0 6px' } }, renderProgressBar(meta.pct, meta.color, 6))
          );
        })
      ),
      h(
        'div',
        { class: 'switch-row', style: { fontSize: '13.5px', lineHeight: 1.6 } },
        h('span', { style: { color: 'var(--muted)' } },
          '光口实测功率：',
          h('strong', { class: 'mono', style: { color: 'var(--ink)' } }, `RX ${ponOpt.text}`),
          homePon.tx_dbm != null ? h('span', { class: 'mono', style: { color: 'var(--ink-2)' } }, ` · TX ${Number(homePon.tx_dbm).toFixed(2)} dBm`) : null
        ),
        renderBadge(ponOpt.tone, ponOpt.label)
      )
    )
  );

  root.appendChild(h('div', { class: 'grid-2' }, cpuCard, thermalCard));

  // Bottom Row: WOE 2.4G/5G Offload & ZX279201 + Feature Matrix
  const renderBandBox = (label, info, accentColor) =>
    h(
      'div',
      { style: STYLE_SOFT_PANEL },
      h('div', { class: 'spread', style: { alignItems: 'center' } },
        h('strong', { style: STYLE_SUB_TITLE }, label),
        renderBadge(info.enabled === true ? 'ok' : 'muted', info.enabled === true ? 'WOE 硬解开启' : info.enabled === false ? '未启用' : '未采集')
      ),
      h('div', { class: 'spread', style: { alignItems: 'baseline', gap: '16px' } },
        h('div', { style: { display: 'flex', flexDirection: 'column', gap: '4px' } },
          h('span', { style: STYLE_SUB }, '硬件卸载包数 (hw_free)'),
          h('span', { class: 'mono', style: { fontSize: '13.5px', lineHeight: 1.5, color: 'var(--ink-2)' } }, info.summary)
        ),
        h('div', { style: { textAlign: 'right' } },
          h('div', { class: 'mono', style: { fontSize: '22px', fontWeight: 700, lineHeight: 1.2, color: accentColor } }, fmtPkts(info.pkts)),
          h('div', { class: 'mono', style: { ...STYLE_SUB, marginTop: '3px' } }, `累计 ${fmtInt(info.pkts)} 包 · ${fmtInt(info.batches)} 批`)
        )
      )
    );

  const woeCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('h3', { style: STYLE_CARD_H3 }, 'WOE 无线硬件卸载（2.4G / 5G）'),
      h('div', { class: 'row' },
        renderBadge(woeEnabled === true ? 'ok' : 'muted', woeEnabled === true ? 'WOE 已激活' : woeEnabled === false ? 'WOE 关闭' : '待采集'),
        renderBadge('info', `无线终端 ${fmtInt(wirelessClientsCount)} 台`)
      )
    ),
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      renderBandBox('2.4 GHz 射频卸载引擎', b24, 'var(--blue)'),
      renderBandBox('5 GHz 射频卸载引擎', b5, 'var(--green)'),
      h('div', { class: 'switch-row', style: { fontSize: '13.5px', lineHeight: 1.6 } },
        h('span', { style: { color: 'var(--muted)' } },
          woeActiveStas != null && woeActiveStas !== wirelessClientsCount
            ? `双频 WOE 硬件卸载总计（硬解活跃 ${fmtInt(woeActiveStas)} 台）`
            : '双频 WOE 硬件卸载总计'
        ),
        h('strong', { class: 'mono', style: { color: 'var(--ink)' } }, woeTotalPkts != null ? `${fmtInt(woeTotalPkts)} 包 (${fmtPkts(woeTotalPkts)})` : '--')
      ),
      wifiPeers
        ? h('div', { style: STYLE_SUB },
            `分组硬解：MLO 并发 ${fmtInt(wifiPeers.mlo?.hw_free ?? 0)} 包 · MLD 单链 ${fmtInt(wifiPeers.mld_single?.hw_free ?? 0)} 包 · 常规终端 ${fmtInt(wifiPeers.ordinary?.hw_free ?? 0)} 包`)
        : null
    )
  );

  const featureCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('h3', { style: STYLE_CARD_H3 }, 'ZX279201 10G 芯片与引擎特性'),
      renderBadge(zx10gLink === true ? 'ok' : 'muted', zx10gLink === true ? 'ZX279201 10G 锁定' : 'ZX279201 待机')
    ),
    h(
      'dl',
      { class: 'kv-list', style: STYLE_KV_LIST },
      h('dt', null, '10G 伴侣芯片 ZX279201'),
      h('dd', { class: 'row', style: { gap: '6px' } },
        renderBadge(zxReady === true ? 'ok' : 'muted', zxReady === true ? '芯片就绪' : zxReady === false ? '未就绪' : '未采集'),
        renderBadge(zx10gLink === true ? 'ok' : 'muted', zx10gLink === true ? '10G 互连锁定' : '10G 未锁定'),
        zx2500xLink != null ? renderBadge(zx2500xLink ? 'info' : 'muted', zx2500xLink ? '2500BASE-X 锁定' : '2500BASE-X 断开') : null
      ),
      h('dt', null, 'ZX279201 物理口 / ID'),
      h('dd', { class: 'mono' },
        `${zxPhyLink ? `已连接${zxSpeed ? ` ${zxSpeed} Mbps` : ''}${zxDuplex ? ` ${zxDuplex}` : ''}` : '物理口未接入'}` +
        `${zxChipId ? ` · ID ${zxChipId}` : ''}` +
        `${homeNpu.sfp_combo ? ` · 介质 ${homeNpu.sfp_active ? 'SFP 光口' : 'RJ45 电口'}` : ''}`
      ),
      h('dt', null, '硬件流表 / 软件快转'),
      h('dd', { class: 'row', style: { gap: '6px' } },
        renderBadge(flowHwFlag === true ? 'ok' : flowHwFlag === false ? 'warn' : 'muted', flowHwFlag === true ? '硬件加速已启用' : flowHwFlag === false ? '硬件加速关闭' : '未采集'),
        renderBadge(flowSwFlag === true ? 'info' : 'muted', flowSwFlag === true ? '软件快转开启' : flowSwFlag === false ? '软件快转关闭' : '未采集')
      ),
      h('dt', null, 'FullCone NAT'),
      h('dd', null, renderBadge(fullconeOn ? 'ok' : 'muted', fullconeOn ? '已启用 (NAT1)' : '关闭')),
      h('dt', null, 'ESP RSS / IPv6'),
      h('dd', { class: 'row', style: { gap: '6px' } },
        renderBadge(espRss === true ? 'ok' : 'muted', espRss === true ? 'ESP RSS 开启' : espRss === false ? 'ESP RSS 关闭' : 'ESP RSS 未采集'),
        renderBadge(espIpv6 === true ? 'info' : 'muted', espIpv6 === true ? 'IPv6 开启' : 'IPv6 关闭'),
        diag.sec_debugfs_present === true ? renderBadge('ok', 'SEC 硬加在线') : null
      ),
      h('dt', null, 'TCP 拥塞控制'),
      h('dd', { class: 'row', style: { gap: '8px' } },
        renderBadge(tcpCc.toLowerCase() === 'bbr' ? 'ok' : tcpCc ? 'info' : 'muted', tcpCc ? tcpCc.toUpperCase() : '未采集'),
        offload.tcp_available ? h('span', { class: 'mono', style: STYLE_SUB }, `可选：${offload.tcp_available}`) : null
      ),
      h('dt', null, '硬件 QoS / 组播硬解'),
      h('dd', { class: 'mono' }, `QoS ${offload.qos_enabled ? '开启' : '关闭'} · 组播 ${mcastOn ? `开启 (${fmtInt(mcastGroups ?? 0)} 组)` : '关闭'} · L2 桥接 ${offload.l2br_armed ? '已启用' : '常规'}`),
      h('dt', null, 'NPU 错误计数'),
      h('dd', { class: 'row', style: { gap: '8px' } },
        renderBadge(npuErrors === 0 ? 'ok' : 'danger', `${fmtInt(npuErrors)} 次`),
        h('span', { class: 'mono', style: STYLE_SUB }, `待同步队列 ${fmtInt(npuPending)}`)
      )
    )
  );

  root.appendChild(h('div', { class: 'grid-2' }, woeCard, featureCard));
  return root;
}

async function renderHwDiagTab(ctx) {
  const container = h('div', { class: 'stack' });

  async function load() {
    const [diag, ov, radiosData, clientsData] = await Promise.all([
      ctx.api.get('/api/v2/lab/hwdiag').catch(() => ({})),
      ctx.api.get('/api/v2/overview').catch(() => ({})),
      ctx.api.get('/api/v2/wireless/radios').catch(() => ({})),
      ctx.api.get('/api/v2/clients/list').catch(() => ({})),
    ]);
    if (ov && typeof ov === 'object' && Object.keys(ov).length > 0 && ctx.store?.setState) {
      ctx.store.setState({ overview: ov });
    }
    clearNode(container);
    container.appendChild(
      buildHwDiagContent(
        diag || {},
        ov || ctx.store?.getState?.()?.overview || {},
        radiosData || {},
        clientsData || {},
        async () => {
          try {
            await load();
            ctx.store?.toast?.('硬件引擎遥测已更新', 'ok', 2200);
          } catch (err) {
            ctx.store?.toast?.(`刷新失败：${err?.message || err}`, 'danger');
          }
        }
      )
    );
  }

  await load();
  return container;
}

/* ============================================================================
 * Tab 2: 17 分钟运行黑匣子（纯内存 128B/帧环形缓冲 + 时间轴滑块 + 迷你 SVG 图）
 * ============================================================================ */

function buildMiniTrendChart({ title, unit, frames, series, minBound = null, maxBound = null, freezeIdx = -1, onSelectIndex }) {
  const W = 420;
  const H = 104;
  const padL = 6;
  const padR = 6;
  const padT = 10;
  const padB = 12;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const n = frames.length;

  const allVals = [];
  const extracted = series.map((s) => {
    const vals = frames.map((f) => {
      const v = s.get(f);
      if (v === null || v === undefined || Number.isNaN(Number(v))) return null;
      const num = Number(v);
      allVals.push(num);
      return num;
    });
    return { ...s, vals };
  });

  const hasData = allVals.length > 0;
  let yMin = minBound !== null ? minBound : (hasData ? Math.min(...allVals) : 0);
  let yMax = maxBound !== null ? maxBound : (hasData ? Math.max(...allVals) : 100);
  if (hasData && yMax <= yMin) {
    const delta = Math.max(1, Math.abs(yMax) * 0.15);
    yMin = minBound !== null ? Math.min(minBound, yMin - delta) : yMin - delta;
    yMax += delta;
  } else if (hasData && maxBound === null) {
    const span = yMax - yMin;
    yMax += span * 0.12;
    if (minBound === null) yMin = Math.max(0, yMin - span * 0.08);
  }

  const xAt = (idx) => (n <= 1 ? padL + plotW / 2 : padL + (idx / (n - 1)) * plotW);
  const yAt = (v) => padT + (1 - Math.max(0, Math.min(1, (v - yMin) / (yMax - yMin || 1)))) * plotH;

  const defs = sEl('defs');
  const svgChildren = [
    defs,
    sEl('line', { x1: padL, y1: padT + plotH * 0.33, x2: W - padR, y2: padT + plotH * 0.33, stroke: 'var(--line)', 'stroke-width': 1 }),
    sEl('line', { x1: padL, y1: padT + plotH * 0.67, x2: W - padR, y2: padT + plotH * 0.67, stroke: 'var(--line)', 'stroke-width': 1 }),
  ];

  const activeDots = [];
  for (const s of extracted) {
    const gradId = `labBbG${++svgUid}`;
    if (s.fill) {
      defs.appendChild(
        sEl('linearGradient', { id: gradId, x1: '0', y1: '0', x2: '0', y2: '1' },
          sEl('stop', { offset: '0%', 'stop-color': s.color, 'stop-opacity': '0.22' }),
          sEl('stop', { offset: '100%', 'stop-color': s.color, 'stop-opacity': '0.01' })
        )
      );
    }

    const segments = [];
    let cur = [];
    for (let i = 0; i < n; i++) {
      const v = s.vals[i];
      if (v === null) {
        if (cur.length) {
          segments.push(cur);
          cur = [];
        }
      } else {
        cur.push({ x: xAt(i), y: yAt(v) });
      }
    }
    if (cur.length) segments.push(cur);

    for (const seg of segments) {
      if (seg.length === 1) {
        svgChildren.push(sEl('circle', { cx: seg[0].x.toFixed(1), cy: seg[0].y.toFixed(1), r: 2.8, fill: s.color }));
        continue;
      }
      const dLine = `M ${seg.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' L ')}`;
      if (s.fill) {
        const baseY = (padT + plotH).toFixed(1);
        svgChildren.push(sEl('path', { d: `${dLine} L ${seg[seg.length - 1].x.toFixed(1)},${baseY} L ${seg[0].x.toFixed(1)},${baseY} Z`, fill: `url(#${gradId})` }));
      }
      svgChildren.push(
        sEl('path', {
          d: dLine,
          fill: 'none',
          stroke: s.color,
          'stroke-width': s.width || 2,
          'stroke-dasharray': s.dashed ? '4,3' : null,
          'vector-effect': 'non-scaling-stroke',
        })
      );
    }

    activeDots.push({
      dot: sEl('circle', { cx: 0, cy: 0, r: 3.6, fill: s.color, stroke: 'var(--paper)', 'stroke-width': 1.8, style: 'display:none' }),
      vals: s.vals,
      format: s.format,
    });
  }

  if (freezeIdx >= 0 && freezeIdx < n) {
    const fx = xAt(freezeIdx).toFixed(1);
    svgChildren.push(sEl('line', { x1: fx, y1: padT, x2: fx, y2: padT + plotH, stroke: 'var(--amber-dot)', 'stroke-width': 1.4, 'stroke-dasharray': '2,2' }));
  }

  const guide = sEl('line', { x1: padL, y1: padT, x2: padL, y2: padT + plotH, stroke: 'var(--blue)', 'stroke-width': 1.3, 'stroke-dasharray': '3,3', style: n > 0 ? '' : 'display:none' });
  svgChildren.push(guide);
  for (const ad of activeDots) svgChildren.push(ad.dot);

  if (!hasData) {
    svgChildren.push(sEl('text', { x: W / 2, y: H / 2 + 4, 'text-anchor': 'middle', fill: 'var(--muted)', 'font-size': 12.5 }, '当前缓冲帧未采集该项指标'));
  }

  const svg = sEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', style: 'width:100%;height:104px;display:block;' }, ...svgChildren);
  const readoutEl = h('span', { class: 'mono', style: { fontSize: '13.5px', fontWeight: 650, color: 'var(--ink)' } }, '--');

  const chartBox = h(
    'div',
    { style: { position: 'relative', cursor: n > 1 ? 'crosshair' : 'default', borderRadius: '10px', background: 'var(--paper)', border: '1px solid var(--line)', padding: '4px 6px' } },
    svg
  );

  if (n > 1 && typeof onSelectIndex === 'function') {
    const pickFromPointer = (ev) => {
      const rect = chartBox.getBoundingClientRect();
      if (!rect.width) return;
      const ratio = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
      onSelectIndex(Math.round(ratio * (n - 1)));
    };
    let dragging = false;
    chartBox.addEventListener('mousedown', (ev) => {
      dragging = true;
      pickFromPointer(ev);
      if (typeof window !== 'undefined') {
        window.addEventListener('mouseup', () => { dragging = false; }, { once: true });
      }
    });
    chartBox.addEventListener('mousemove', (ev) => { if (dragging) pickFromPointer(ev); });
    chartBox.addEventListener('click', pickFromPointer);
  }

  const legendNodes = extracted.map((s) =>
    h('span', { style: { display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12.5px', color: 'var(--muted)' } },
      h('i', { style: { width: '10px', height: '3px', borderRadius: '2px', background: s.color, display: 'inline-block' } }),
      s.label
    )
  );
  const rangeTxt = hasData ? `${yMin.toFixed(unit === 'dBm' ? 1 : 0)} ~ ${yMax.toFixed(unit === 'dBm' ? 1 : 0)}${unit ? ` ${unit}` : ''}` : '无有效样本';

  const cardEl = h(
    'div',
    { style: { ...STYLE_SOFT_PANEL, padding: '14px 16px', gap: '10px' } },
    h('div', { class: 'spread' }, h('strong', { style: STYLE_SUB_TITLE }, title), readoutEl),
    chartBox,
    h('div', { class: 'spread' }, h('div', { class: 'row', style: { gap: '12px' } }, ...legendNodes), h('span', { class: 'mono', style: STYLE_SUB }, rangeTxt))
  );

  function setCursor(idx) {
    if (n === 0) return;
    const clamped = Math.max(0, Math.min(n - 1, idx));
    const cx = xAt(clamped).toFixed(1);
    guide.setAttribute('x1', cx);
    guide.setAttribute('x2', cx);
    guide.style.display = '';
    const parts = [];
    for (const ad of activeDots) {
      const v = ad.vals[clamped];
      if (v !== null && v !== undefined) {
        ad.dot.setAttribute('cx', cx);
        ad.dot.setAttribute('cy', yAt(v).toFixed(1));
        ad.dot.style.display = '';
        parts.push(ad.format ? ad.format(v) : `${v}${unit ? ` ${unit}` : ''}`);
      } else {
        ad.dot.style.display = 'none';
      }
    }
    readoutEl.textContent = parts.length ? parts.join(' / ') : '--';
  }

  return { el: cardEl, setCursor };
}

function buildBlackboxContent(ctx, data, onReload) {
  const frames = Array.isArray(data?.frames) ? data.frames : [];
  const freeze = data?.freeze || {};
  const ringCap = pickPos(data?.ring_capacity, 1024);
  const buffered = pickNum(data?.buffered_frames, frames.length);
  const ringKb = Math.round((data?.ring_ram_bytes || 131072) / 1024);
  const freezeKb = Math.round((data?.freeze_ram_bytes || 65536) / 1024);
  const nandWrites = pickNum(data?.nand_writes, 0);
  const frameBytes = pickPos(data?.frame_bytes, 128);
  const freezeIdx = freeze.trigger_seq > 0 ? frames.findIndex((f) => Number(f.seq) === Number(freeze.trigger_seq)) : -1;

  let selectedIdx = Math.max(0, frames.length - 1);
  let tableMode = 'cursor';

  const root = h('div', { class: 'stack' });

  const freezeBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm btn-primary',
    onClick: async () => {
      freezeBtn.disabled = true;
      const orig = freezeBtn.textContent;
      freezeBtn.textContent = '正在冻结…';
      try {
        const res = await ctx.api.post('/api/v2/blackbox/freeze', { reason: 'manual_freeze' });
        ctx.store?.toast?.(`已冻结快照 #${res?.freeze_id ?? 1}（触发序号 #${res?.trigger_seq ?? '--'}，前置 ${res?.pre_trigger_count ?? 0} 帧）`, 'ok');
        await onReload();
      } catch (err) {
        ctx.store?.toast?.(`冻结失败：${err?.message || err}`, 'danger');
        freezeBtn.disabled = false;
        freezeBtn.textContent = orig;
      }
    },
  }, '冻结当前快照');

  const exportJsonBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm',
    onClick: async () => {
      exportJsonBtn.disabled = true;
      try {
        const payload = await ctx.api.get('/api/v2/blackbox/export?format=json');
        const txt = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
        const blob = new Blob([txt], { type: 'application/json;charset=utf-8' });
        triggerFileDownload(blob, `ferroos-blackbox-${buildExportStamp()}.json`);
        ctx.store?.toast?.(`已导出 JSON 黑匣子数据 (${fmtBytes(blob.size)})`, 'ok');
      } catch (err) {
        ctx.store?.toast?.(`导出 JSON 失败：${err?.message || err}`, 'danger');
      } finally {
        exportJsonBtn.disabled = false;
      }
    },
  }, '导出 JSON');

  const exportBinBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm',
    onClick: async () => {
      exportBinBtn.disabled = true;
      try {
        const buf = await ctx.api.get('/api/v2/blackbox/export', { raw: true });
        const blob = new Blob([buf], { type: 'application/octet-stream' });
        triggerFileDownload(blob, `ferroos-blackbox-${buildExportStamp()}.f4bb`);
        ctx.store?.toast?.(`已导出二进制黑匣子 (${fmtBytes(blob.size)})`, 'ok');
      } catch (err) {
        ctx.store?.toast?.(`导出二进制失败：${err?.message || err}`, 'danger');
      } finally {
        exportBinBtn.disabled = false;
      }
    },
  }, '导出二进制');

  const reloadBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm btn-ghost',
    onClick: async () => {
      reloadBtn.disabled = true;
      try {
        await onReload();
        ctx.store?.toast?.('黑匣子采样帧已更新', 'info', 2000);
      } finally {
        reloadBtn.disabled = false;
      }
    },
  }, '刷新');

  root.appendChild(
    renderSectionHeader(
      '17 分钟纯内存运行黑匣子',
      `1 Hz 无值守环形记录（${frameBytes} B/帧 · CRC32 逐帧校验 · 零闪存磨损）`,
      h('div', { class: 'row' }, freezeBtn, exportJsonBtn, exportBinBtn, reloadBtn)
    )
  );

  const freezeSub = freeze.freeze_id > 0
    ? `触发 #${freeze.trigger_seq} · 前置 ${freeze.pre_trigger_count ?? 0} / 后置 ${freeze.post_trigger_count ?? 0} 帧`
    : '随时可冻结异常现场前/后窗口';

  root.appendChild(
    h(
      'div',
      { class: 'stat-grid' },
      renderStatTile('已记录帧数', `${fmtInt(buffered)} / ${fmtInt(ringCap)}`, `每秒 1 帧 · 最长 17 分 04 秒${frames.length ? `（已覆盖 ${fmtSpan(frames.length)}）` : ''}`, 'info'),
      renderStatTile('内存占用', `${ringKb} KB`, `纯内存环形缓冲 · 冻结窗 ${freezeKb} KB`, 'ok'),
      renderStatTile('闪存写入次数', `${fmtInt(nandWrites)} 次`, nandWrites === 0 ? '零闪存磨损保护生效' : '检测到非零闪存写入', nandWrites === 0 ? 'ok' : 'warn'),
      renderStatTile(
        '快照冻结状态',
        freeze.freeze_id > 0 ? (freeze.sealed ? `快照 #${freeze.freeze_id} 已封存` : `快照 #${freeze.freeze_id} 录制中`) : '实时记录中',
        freezeSub,
        freeze.freeze_id > 0 ? (freeze.active ? 'warn' : 'ok') : 'neutral'
      )
    )
  );

  if (freeze.freeze_id > 0) {
    root.appendChild(
      renderAlert(
        freeze.active ? 'warn' : 'ok',
        `已捕获冻结快照 #${freeze.freeze_id}（原因：${freeze.reason || 'manual_freeze'}）`,
        `触发帧序号 #${freeze.trigger_seq}（${fmtClock(freeze.trigger_ts_sec)}）· 已保留前置 ${freeze.pre_trigger_count ?? 0} 帧、后置 ${freeze.post_trigger_count ?? 0} 帧。可通过上方「导出 JSON / 导出二进制」离线留存。`
      )
    );
  }

  if (frames.length === 0) {
    root.appendChild(
      renderCard(h('h3', { style: STYLE_CARD_H3 }, '时间轴回看与趋势图'), h('div', { class: 'empty-box' }, '黑匣子正在采集首批 1 Hz 采样帧，请稍候数秒后点击右上角「刷新」。'))
    );
    return root;
  }

  const cursorBadgeEl = h('span', { class: 'badge badge-info mono' });
  const offsetBadgeEl = h('span', { class: 'badge badge-muted mono' });
  const tierSlotEl = h('span', null);
  const anomSlotEl = h('span', null);

  const makeFrameMetric = (label, tone) => {
    const valEl = h('div', { class: 'stat-value mono', style: { fontSize: '22px', fontWeight: 700 } }, '--');
    const subEl = h('div', { class: 'stat-sub', style: { fontSize: '12.5px' } }, '--');
    const tile = h('div', { class: `stat-tile stat-${tone}` }, h('div', { class: 'stat-label', style: { fontSize: '12.5px' } }, label), valEl, subEl);
    return { tile, valEl, subEl };
  };

  const mCpu = makeFrameMetric('CPU 占用率', 'info');
  const mMem = makeFrameMetric('可用内存', 'ok');
  const mConn = makeFrameMetric('总连接数', 'neutral');
  const mHw = makeFrameMetric('硬件加速流', 'ok');
  const mOpt = makeFrameMetric('光功率状态', 'info');

  const extraMetaEl = h('div', {
    class: 'row',
    style: { gap: '16px', padding: '12px 16px', borderRadius: '12px', background: 'var(--soft)', border: '1px solid var(--line)', fontSize: '13.5px', lineHeight: 1.6, color: 'var(--muted)' },
  });

  // Set min/max BEFORE value so browsers never clamp value > 100
  const slider = h('input', {
    type: 'range',
    'aria-label': '17 分钟黑匣子时间轴滑块',
    style: { width: '100%', height: '24px', accentColor: 'var(--blue)', cursor: 'pointer', margin: '4px 0' },
  });
  slider.min = '0';
  slider.max = String(Math.max(0, frames.length - 1));
  slider.step = '1';
  slider.value = String(selectedIdx);

  const firstFrame = frames[0];
  const midFrame = frames[Math.floor((frames.length - 1) / 2)];
  const lastFrame = frames[frames.length - 1];

  const stepBtn = (label, delta) =>
    h('button', { type: 'button', class: 'btn btn-sm', onClick: () => selectIndex(delta === 'latest' ? frames.length - 1 : selectedIdx + delta) }, label);

  const hasOptical = frames.some((f) => f.optical_rx_dbm != null);
  const charts = [
    buildMiniTrendChart({
      title: 'CPU 占用趋势 (%)',
      unit: '%',
      frames,
      minBound: 0,
      maxBound: 100,
      freezeIdx,
      series: [
        { label: '总 CPU %', color: 'var(--chart-down)', fill: true, get: (f) => frameCpuPct(f), format: (v) => `${v.toFixed(1)}%` },
        { label: '软中断 %', color: 'var(--amber-dot)', dashed: true, width: 1.5, get: (f) => f.cpu_softirq_pct, format: (v) => `SIRQ ${v.toFixed(1)}%` },
      ],
      onSelectIndex: (i) => selectIndex(i),
    }),
    buildMiniTrendChart({
      title: '可用内存趋势 (MB)',
      unit: 'MB',
      frames,
      minBound: 0,
      freezeIdx,
      series: [{ label: '可用内存', color: 'var(--chart-up)', fill: true, get: (f) => (f.mem_avail_kb != null ? Number(f.mem_avail_kb) / 1024 : null), format: (v) => `${Math.round(v)} MB` }],
      onSelectIndex: (i) => selectIndex(i),
    }),
    buildMiniTrendChart({
      title: '总连接与硬件加速流',
      unit: '条',
      frames,
      minBound: 0,
      freezeIdx,
      series: [
        { label: '总连接', color: 'var(--amber-dot)', dashed: true, width: 1.6, get: (f) => f.ct_total, format: (v) => `总 ${fmtInt(v)}` },
        { label: '硬件加速流', color: 'var(--chart-down)', fill: true, get: (f) => f.ct_hw_offload, format: (v) => `硬解 ${fmtInt(v)}` },
      ],
      onSelectIndex: (i) => selectIndex(i),
    }),
    hasOptical
      ? buildMiniTrendChart({
          title: '光功率趋势 (RX dBm)',
          unit: 'dBm',
          frames,
          minBound: -32,
          maxBound: -5,
          freezeIdx,
          series: [{ label: '接收光功率 RX', color: 'var(--blue)', fill: true, get: (f) => f.optical_rx_dbm, format: (v) => `${v.toFixed(2)} dBm` }],
          onSelectIndex: (i) => selectIndex(i),
        })
      : buildMiniTrendChart({
          title: '片上 ZCAM 槽位与光功率趋势',
          unit: '槽',
          frames,
          minBound: 0,
          freezeIdx,
          series: [{ label: 'ZCAM 槽位', color: 'var(--blue)', fill: true, get: (f) => f.zcam_used, format: (v) => `${fmtInt(v)} 槽` }],
          onSelectIndex: (i) => selectIndex(i),
        }),
  ];

  const tableBodyEl = h('tbody');
  const tableCountEl = h('span', { style: STYLE_SUB });
  const modeCursorBtn = h('button', { type: 'button', class: 'btn btn-sm btn-primary' }, '游标附近');
  const modeLatestBtn = h('button', { type: 'button', class: 'btn btn-sm' }, '最新 30 帧');

  modeCursorBtn.addEventListener('click', () => {
    tableMode = 'cursor';
    modeCursorBtn.className = 'btn btn-sm btn-primary';
    modeLatestBtn.className = 'btn btn-sm';
    renderDetailTable();
  });
  modeLatestBtn.addEventListener('click', () => {
    tableMode = 'latest';
    modeLatestBtn.className = 'btn btn-sm btn-primary';
    modeCursorBtn.className = 'btn btn-sm';
    renderDetailTable();
  });

  function renderDetailTable() {
    clearNode(tableBodyEl);
    const indices = [];
    if (tableMode === 'latest') {
      const start = Math.max(0, frames.length - 30);
      for (let i = frames.length - 1; i >= start; i--) indices.push(i);
      tableCountEl.textContent = `显示最新 ${indices.length} 帧（点击任意行跳转滑块）`;
    } else {
      const half = 12;
      let start = Math.max(0, selectedIdx - half);
      const end = Math.min(frames.length - 1, start + half * 2);
      start = Math.max(0, end - half * 2);
      for (let i = end; i >= start; i--) indices.push(i);
      tableCountEl.textContent = `游标 #${frames[selectedIdx]?.seq ?? '--'} 前后 ${indices.length} 帧（点击任意行跳转）`;
    }

    for (const idx of indices) {
      const f = frames[idx];
      const isSelected = idx === selectedIdx;
      const cpu = frameCpuPct(f);
      const opt = opticalMeta(f.optical_rx_dbm);
      const anoms = decodeAnomalies(f.anomaly_flags);
      tableBodyEl.appendChild(
        h(
          'tr',
          { style: { cursor: 'pointer', background: isSelected ? 'var(--hl)' : null, fontWeight: isSelected ? 600 : null }, onClick: () => selectIndex(idx) },
          h('td', { class: 'mono' }, `#${f.seq ?? idx}`, isSelected ? h('span', { class: 'badge badge-info', style: { marginLeft: '6px', padding: '1px 8px', fontSize: '12.5px' } }, '当前') : null),
          h('td', { class: 'mono' }, fmtClock(f.ts_sec)),
          h('td', null, tierBadge(f.sampling_tier)),
          h('td', { class: 'mono' }, cpu != null ? `${cpu.toFixed(1)}%` : '--'),
          h('td', { class: 'mono' }, f.mem_avail_kb != null ? `${Math.round(f.mem_avail_kb / 1024)} MB` : '--'),
          h('td', { class: 'mono' }, f.ct_total != null ? fmtInt(f.ct_total) : '--'),
          h('td', { class: 'mono' }, f.ct_hw_offload != null ? fmtInt(f.ct_hw_offload) : '--'),
          h('td', { class: 'mono' }, f.zcam_used != null ? fmtInt(f.zcam_used) : '--'),
          h('td', { class: 'mono' }, f.optical_rx_dbm != null ? opt.text : '--'),
          h('td', null, anoms.length ? renderBadge('warn', anoms.slice(0, 2).join(' / ')) : renderBadge('ok', '正常'))
        )
      );
    }
  }

  function updateInspector(idx) {
    const f = frames[idx];
    if (!f) return;

    const latestTs = Number(lastFrame.ts_sec || 0);
    const curTs = Number(f.ts_sec || 0);
    const diffSec = latestTs && curTs ? Math.max(0, latestTs - curTs) : Math.max(0, frames.length - 1 - idx);

    cursorBadgeEl.textContent = `序号 #${f.seq ?? idx} · ${fmtClock(f.ts_sec)}`;
    offsetBadgeEl.textContent = idx === frames.length - 1 ? '最新 1 秒' : `回溯 -${fmtSpan(diffSec)}`;
    clearNode(tierSlotEl);
    tierSlotEl.appendChild(tierBadge(f.sampling_tier));

    const anoms = decodeAnomalies(f.anomaly_flags);
    clearNode(anomSlotEl);
    anomSlotEl.appendChild(anoms.length ? renderBadge('warn', anoms.join(' · ')) : renderBadge('ok', '帧状态正常'));

    const cpu = frameCpuPct(f);
    mCpu.valEl.textContent = cpu != null ? `${cpu.toFixed(1)}%` : '--';
    mCpu.subEl.textContent = cpu != null
      ? `软中断 ${f.cpu_softirq_pct != null ? `${Number(f.cpu_softirq_pct).toFixed(1)}%` : '--'}${f.soc_temp_c != null ? ` · SoC ${Number(f.soc_temp_c).toFixed(1)}°C` : ''}`
      : '低开销 1Hz 帧未采样 CPU';

    mMem.valEl.textContent = f.mem_avail_kb != null ? `${Math.round(Number(f.mem_avail_kb) / 1024)} MB` : '--';
    mMem.subEl.textContent = f.mem_avail_kb != null
      ? `${fmtInt(f.mem_avail_kb)} KB${f.zram_used_kb != null ? ` · zRAM ${Math.round(Number(f.zram_used_kb) / 1024)} MB` : ''}`
      : '该帧未采集内存';

    mConn.valEl.textContent = f.ct_total != null ? fmtInt(f.ct_total) : '--';
    mConn.subEl.textContent = f.ct_total != null
      ? `软快转 ${f.ct_sw_offload != null ? fmtInt(f.ct_sw_offload) : '--'} · 连接表完整`
      : '低开销 1Hz 帧未扫描连接表';

    mHw.valEl.textContent = f.ct_hw_offload != null ? fmtInt(f.ct_hw_offload) : '--';
    mHw.subEl.textContent = f.ct_hw_offload != null
      ? (f.hw_offload_pct != null ? `硬解占比 ${Number(f.hw_offload_pct).toFixed(1)}%${f.zcam_used != null ? ` · ZCAM ${f.zcam_used}` : ''}` : `ZCAM 槽位 ${f.zcam_used ?? '--'}`)
      : (f.zcam_used != null ? `片上 ZCAM 占用 ${fmtInt(f.zcam_used)} 槽` : '低开销 1Hz 帧未采样');

    const opt = opticalMeta(f.optical_rx_dbm);
    mOpt.valEl.textContent = opt.text;
    mOpt.subEl.textContent = f.optical_rx_dbm != null
      ? `${opt.label}${f.optical_tx_dbm != null ? ` · TX ${Number(f.optical_tx_dbm).toFixed(2)} dBm` : ''}`
      : '低开销 1Hz 帧未采集光功率';

    clearNode(extraMetaEl);
    const crcHex = f.crc32 != null ? `0x${(Number(f.crc32) >>> 0).toString(16).padStart(8, '0')}` : '--';
    const wanTxt = f.wan_rx_kbps != null || f.wan_tx_kbps != null
      ? `↓ ${f.wan_rx_kbps != null ? fmtBitRate(f.wan_rx_kbps * 1000) : '--'} / ↑ ${f.wan_tx_kbps != null ? fmtBitRate(f.wan_tx_kbps * 1000) : '--'}`
      : '--';
    const extras = [
      ['ZCAM 槽位', f.zcam_used != null ? `${fmtInt(f.zcam_used)} / 5,120` : '--'],
      ['ZCAM 同步错', f.zcam_sync_err_delta != null ? String(f.zcam_sync_err_delta) : '--'],
      ['TCP 乱序增量', f.tcp_ofo_delta != null ? fmtInt(f.tcp_ofo_delta) : '--'],
      ['WAN 吞吐', wanTxt],
      ['帧校验 CRC32', crcHex],
    ];
    for (const [k, v] of extras) {
      extraMetaEl.appendChild(h('span', null, `${k}：`, h('strong', { class: 'mono', style: { color: 'var(--ink)' } }, v)));
    }

    for (const ch of charts) ch.setCursor(idx);
  }

  function selectIndex(nextIdx) {
    const clamped = Math.max(0, Math.min(frames.length - 1, Math.round(nextIdx)));
    selectedIdx = clamped;
    slider.value = String(clamped);
    updateInspector(clamped);
    renderDetailTable();
  }

  slider.addEventListener('input', () => {
    selectedIdx = Math.max(0, Math.min(frames.length - 1, Number(slider.value)));
    updateInspector(selectedIdx);
    renderDetailTable();
  });
  slider.addEventListener('change', () => selectIndex(Number(slider.value)));

  root.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', { style: STYLE_CARD_H3 }, '时间轴回溯（拖动滑块回看任意 1 秒）'),
        h('div', { class: 'row' }, cursorBadgeEl, offsetBadgeEl, tierSlotEl, anomSlotEl)
      ),
      h(
        'div',
        { class: 'stack', style: { gap: '14px' } },
        h(
          'div',
          { style: { padding: '14px 16px', borderRadius: '14px', background: 'var(--soft)', border: '1px solid var(--line)' } },
          h('div', { class: 'spread', style: { marginBottom: '6px' } },
            h('span', { style: { fontSize: '13.5px', color: 'var(--ink-2)', fontWeight: 560 } }, `拖动滑块或点击下方折线图精确定位（共 ${fmtInt(frames.length)} 秒记录）`),
            h('div', { class: 'row', style: { gap: '6px' } }, stepBtn('-10s', -10), stepBtn('-1s', -1), stepBtn('+1s', 1), stepBtn('+10s', 10), stepBtn('最新', 'latest'))
          ),
          slider,
          h('div', { class: 'spread mono', style: { ...STYLE_SUB, marginTop: '4px' } },
            h('span', null, `起点 #${firstFrame.seq} · ${fmtClock(firstFrame.ts_sec)}`),
            h('span', null, `中点 #${midFrame.seq} · ${fmtClock(midFrame.ts_sec)}`),
            h('span', null, `最新 #${lastFrame.seq} · ${fmtClock(lastFrame.ts_sec)}`)
          )
        ),
        h('div', { class: 'stat-grid-5' }, mCpu.tile, mMem.tile, mConn.tile, mHw.tile, mOpt.tile),
        extraMetaEl
      )
    )
  );

  root.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', { style: STYLE_CARD_H3 }, '迷你趋势折线图（与时间轴实时联动）'),
        h('span', { style: STYLE_SUB }, freezeIdx >= 0 ? '橙虚线为冻结触发点 · 点击曲线可联动跳转' : '点击或拖动曲线可联动跳转游标')
      ),
      h('div', { class: 'grid-2' }, ...charts.map((c) => c.el))
    )
  );

  root.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', { style: STYLE_CARD_H3 }, '采样帧明细表'),
        h('div', { class: 'row' }, tableCountEl, modeCursorBtn, modeLatestBtn)
      ),
      h(
        'div',
        { class: 'table-wrap' },
        h(
          'table',
          { class: 'data-table', style: { fontSize: '13.5px', lineHeight: 1.6 } },
          h('thead', null,
            h('tr', null,
              ...['序号', '采样时间', '采集模式', 'CPU %', '可用内存', '总连接', '硬件加速流', 'ZCAM 槽位', '光功率 RX', '状态'].map((lbl) => h('th', { style: { fontSize: '12.5px' } }, lbl))
            )
          ),
          tableBodyEl
        )
      )
    )
  );

  updateInspector(selectedIdx);
  renderDetailTable();
  return root;
}

async function renderBlackboxTab(ctx) {
  const container = h('div', { class: 'stack' });

  async function load() {
    const data = await ctx.api.get('/api/v2/blackbox/frames?limit=1024');
    if (Array.isArray(data?.frames) && ctx.store?.setState) {
      ctx.store.setState({ blackboxFrames: data.frames });
    }
    clearNode(container);
    container.appendChild(buildBlackboxContent(ctx, data || {}, load));
  }

  await load();
  return container;
}

export async function renderView(ctx, subRoute) {
  const active = subRoute === 'blackbox' ? 'blackbox' : 'hwdiag';
  const host = h('div', { class: 'stack' });

  try {
    host.appendChild(active === 'blackbox' ? await renderBlackboxTab(ctx) : await renderHwDiagTab(ctx));
  } catch (err) {
    host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
  }
  return host;
}
