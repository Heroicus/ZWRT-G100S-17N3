// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 FTTR Sub-ONT Optical Network View — Full Flat Optical Telemetry, Topology Overview & Eye-Safety Guard

import {
  h,
  clearEl,
  createAutoRefresh,
  preserveUiState,
  fmtDuration,
  renderAlert as alrt,
  renderBadge as bdg,
  renderCard as crd,
  renderDataTable as tbl,
  renderStatTile as statTile,
  renderSwitchRow as swRow,
} from '../../lib/ui-kit.js';
import { openSubOntConsole, isOltRxUnsupported, fmtOltRxText } from './subont-drawer.js';

const mkBtn = (label, cls, dis, onClick) => h('button', { type: 'button', class: cls ? `btn ${cls}` : 'btn', disabled: Boolean(dis), onClick }, label);
const kvList = (rows, cols = 'minmax(118px, 158px) minmax(0, 1fr)') =>
  h('dl', { class: 'kv-list', style: { gridTemplateColumns: cols } }, ...rows.filter(Boolean).flatMap(([k, v, m]) => [h('dt', null, k), h('dd', m ? { class: 'mono' } : null, v)]));
const cardHead = (left, right) => h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } }, left, right);

function fmtNum(val, digits = 2, suffix = '') {
  if (val === null || val === undefined || val === '' || !Number.isFinite(Number(val))) return '--';
  return `${Number(val).toFixed(digits)}${suffix}`;
}

function dot(tone) {
  return h('span', { class: `status-dot ${tone ? `is-${tone}` : ''}`.trim() });
}

function extractOnuList(data, olt) {
  const candidates = [
    olt?.['从光猫列表'],
    olt?.onus?.['从光猫列表'],
    data?.onus_live?.['从光猫列表'],
    data?.onus?.['从光猫列表'],
    olt?.onus,
    data?.onus,
  ];
  for (const c of candidates) {
    if (Array.isArray(c)) return c;
  }
  return null;
}

function resolveLaserState(data, olt, opt) {
  const raw =
    olt?.['下行激光已开启'] ?? opt?.['激光已开启'] ?? olt?.laser_on ?? data?.laser_on;
  if (raw === true) return { label: '下行激光已开启', shortLabel: '已开启', tone: 'ok', isOn: true, known: true };
  if (raw === false) return { label: '下行激光已关闭', shortLabel: '已关闭', tone: 'muted', isOn: false, known: true };
  return { label: '激光状态待检测', shortLabel: '待检测', tone: 'warn', isOn: false, known: false };
}

function resolveConfiguredState(data, ownership) {
  if (typeof data?.configured_enabled === 'boolean') return data.configured_enabled;
  return Array.isArray(ownership?.enabled_in_uci) ? ownership.enabled_in_uci.length > 0 : null;
}

const autoLabel = enabled => enabled == null ? '未上报' : enabled ? '已开启' : '已关闭';

function resolveRunningState(data, olt, ownership) {
  const rawRun = String(olt?.['运行状态'] || '').toLowerCase();
  if (rawRun === 'failed' || rawRun === 'error' || olt?.['故障状态'] === true) {
    return { running: false, failed: true, label: '运行异常', tone: 'danger' };
  }
  if (rawRun === 'running' || olt?.running === true || data?.service_running === true) {
    return { running: true, failed: false, label: '服务运行中', tone: 'ok' };
  }
  if (ownership?.holder_alive && ownership?.active_owner) {
    return { running: true, failed: false, label: '服务运行中', tone: 'info' };
  }
  if (olt?.running === false || data?.service_running === false || ownership?.holder_alive === false || ['stopped', 'disabled', 'inactive', '已停用'].includes(rawRun)) {
    return { running: false, failed: false, label: '已停用', tone: 'muted' };
  }
  return { running: false, failed: false, unknown: true, label: '未上报', tone: 'muted' };
}

function collectConflictStacks(ownership) {
  const set = new Set();
  if (ownership?.active_owner) set.add(String(ownership.active_owner));
  for (const s of ownership?.enabled_in_uci || []) if (s) set.add(String(s));
  for (const s of ownership?.legacy_locks_present || []) if (s) set.add(String(s));
  return [...set];
}

function onuStatus(r) {
  return r['状态'] || (r.blocked ? '已隔离' : r.state || (r.online === true ? '在线' : r.online === false ? '离线' : '已登记'));
}

function onuStatusTone(statusText, row) {
  if (row?.blocked) return 'danger';
  const s = String(statusText || '');
  if (/已桥接|在线|运行|正常|o5|online|active/i.test(s)) return 'ok';
  if (/认证|发现|测距|下发|o2|o3|o4|rang|discov/i.test(s)) return 'info';
  if (/拒绝|阻断|拦截|告警|失败|异常|block|rogue|reject/i.test(s)) return 'danger';
  return 'muted';
}

function opticalHealthTone(healthText) {
  const s = String(healthText || '');
  if (/良好|正常|优秀|在线/.test(s)) return 'ok';
  if (/预警|偏低|偏高|注意/.test(s)) return 'warn';
  if (/严重|断纤|过载|故障|异常|阻断/.test(s)) return 'danger';
  return 'muted';
}

function assertBackendOk(res, fallbackMsg) {
  if (!res || typeof res !== 'object') return;
  if (res.ok === false || (res.exit_code != null && Number(res.exit_code) !== 0)) {
    throw new Error(res.message || res.error || `${fallbackMsg}（状态码 ${res.exit_code ?? 'error'}）`);
  }
}

function fmtOltRxScalar(val, supported) {
  if (supported === false || val === null || val === undefined || val === '') return '未采样';
  const n = Number(val);
  if (!Number.isFinite(n) || n <= -39.9) return '未采样';
  return `${n.toFixed(2)} dBm`;
}

function buildOpticalGauge(rxDbm, txDbm, rxSupported = true) {
  const rxRaw = rxSupported !== false && rxDbm !== null && rxDbm !== undefined && rxDbm !== '' && !Number.isNaN(Number(rxDbm)) ? Number(rxDbm) : null;
  const rxNum = rxRaw != null && rxRaw > -39.9 ? rxRaw : null;
  const pct = rxNum != null ? Math.max(0, Math.min(100, ((rxNum - -32) / (-5 - -32)) * 100)) : null;
  const rxQuality =
    rxNum == null
      ? { label: rxSupported === false ? '主光口未采样回光' : '待接入从光猫回光', tone: 'muted' }
      : rxNum < -28
        ? { label: '回光信号偏弱', tone: 'warn' }
        : rxNum > -8
          ? { label: '回光功率偏强', tone: 'warn' }
          : { label: '光路衰减正常', tone: 'ok' };

  return h(
    'div',
    { class: 'stack fttr-gauge-col' },
    h(
      'div',
      { class: 'spread', style: { gap: '8px', flexWrap: 'wrap' } },
      h(
        'div',
        { class: 'row fttr-power-pair' },
        h(
          'div',
          { class: 'fttr-power-item' },
          h('div', { class: 't-caption t-muted' }, '下行发射光功率 (TX)'),
          h('div', { class: 'mono t-kpi' }, fmtNum(txDbm, 2, ' dBm'))
        ),
        h(
          'div',
          { class: 'fttr-power-item' },
          h('div', { class: 't-caption t-muted' }, '上行回光参考 (RX)'),
          rxNum != null
            ? h('div', { class: 'mono t-kpi t-accent' }, `${rxNum.toFixed(2)} dBm`)
            : h('div', { class: 'mono t-kpi t-muted' }, '未采样')
        )
      ),
      bdg(rxQuality.tone, rxQuality.label)
    ),
    h(
      'div',
      { class: 'pon-meter-wrap' },
      h(
        'div',
        { class: 'pon-meter-bar' },
        pct != null ? h('div', { class: 'pon-meter-pin', style: { left: `${pct.toFixed(1)}%` } }) : null
      ),
      h(
        'div',
        { class: 'pon-meter-scale mono t-micro t-muted' },
        h('span', null, '-32 dBm'),
        h('span', { class: 'fttr-mid-tick' }, '-27 下限'),
        h('span', null, '-18 理想'),
        h('span', { class: 'fttr-mid-tick' }, '-8 上限'),
        h('span', null, '-5 dBm')
      )
    )
  );
}

const ACTION_CONFIG = {
  start: {
    title: '启用 FTTR 服务并开启下行激光',
    btnText: '确认启用并开启激光',
    btnClass: 'btn btn-primary',
    alertTone: 'warn',
    alertTitle: '不可见红外激光安全确认（Class 1M / 1490nm）',
    alertBody: '启用后将开启开机自启、启动 FTTR 主控服务并点亮下行光口激光。请确认下行光纤跳线已牢固插入且无裸露端面，严禁直视光口。',
    requireEyeCheck: true,
    okToast: 'FTTR 服务已启用，正在自动发现从光猫',
  },
  laser_on: {
    title: '开启 FTTR 下行激光',
    btnText: '确认开启下行激光',
    btnClass: 'btn btn-primary',
    alertTone: 'warn',
    alertTitle: '不可见红外激光安全确认（1490nm）',
    alertBody: '即将恢复下行光口激光发射，请确认光纤跳线连接稳固且无裸露端面，切勿直视光口。',
    requireEyeCheck: true,
    okToast: '已开启 FTTR 下行激光',
  },
  laser_off: {
    title: '仅关闭下行激光（保持服务在线）',
    btnText: '仅关闭下行激光',
    btnClass: 'btn btn-danger',
    alertTone: 'warn',
    alertTitle: '仅切断下行激光发射（不停止控制服务）',
    alertBody: '关闭激光后可安全插拔尾纤，从光猫将暂时离线；FTTR 控制服务与开机自启配置保持不变。如需彻底关闭 FTTR，请使用「停用 FTTR 服务」。',
    requireEyeCheck: false,
    okToast: '已关闭下行激光（FTTR 服务仍保持运行）',
  },
  stop: {
    title: '停用 FTTR 服务（彻底关闭）',
    btnText: '确认彻底停用 FTTR',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '关闭激光、停止控制服务并取消开机自启',
    alertBody: '将立即切断下行激光、停止 FTTR 控制服务并设为开机不自启，所有下挂从光猫将离线。临时插拔光纤可使用「仅关闭下行激光」。',
    requireEyeCheck: false,
    okToast: '已彻底停用 FTTR 服务并关闭开机自启',
  },
};

function openSafetyConfirmModal(ctx, { action, configuredEnabled, runState, laser, txDbm, rxDbm, supportsLaserOnlyOff = true, onDone }) {
  const baseCfg = ACTION_CONFIG[action];
  if (!baseCfg) return;
  const cfg = action === 'laser_off' && !supportsLaserOnlyOff
    ? {
        ...baseCfg,
        title: '关闭下行激光并停止控制服务',
        btnText: '确认关闭激光并停服',
        alertTitle: '当前模式关闭激光将同步停止控制服务',
        alertBody: '当前光口控制器不支持保持服务在线时单独关闭激光，确认后将关闭下行激光并停止服务。',
        okToast: '已关闭下行激光并停止控制服务',
      }
    : baseCfg;

  const eyeChk = h('input', { type: 'checkbox' });
  const confirmBtn = h(
    'button',
    {
      type: 'button',
      class: cfg.btnClass,
      disabled: Boolean(cfg.requireEyeCheck),
    },
    cfg.btnText
  );

  if (cfg.requireEyeCheck) {
    eyeChk.addEventListener('change', () => {
      confirmBtn.disabled = !eyeChk.checked;
    });
  }

  confirmBtn.addEventListener('click', async () => {
    confirmBtn.disabled = true;
    confirmBtn.textContent = '执行中…';
    try {
      const res = await ctx.api.post(
        '/api/wireless/fttr/laser',
        { action, confirm: true },
        { timeoutMs: 60000 }
      );
      assertBackendOk(res, `执行 ${action} 失败`);
      ctx.store.closeModal();
      ctx.store.toast(cfg.okToast, 'ok');
      if (onDone) await onDone();
    } catch (err) {
      let msg = String(err?.message || err);
      if (err?.code === 'OLT_OWNER_CONFLICT') {
        msg = '下行光口被其他服务占用，请先在页面顶部点击「解决光口占用冲突」';
      } else if (err?.code === 'BOARD_CAPABILITY_UNSUPPORTED') {
        msg = '当前设备未配备 FTTR 下行光口硬件';
      }
      ctx.store.toast(`操作失败：${msg}`, 'danger');
      confirmBtn.textContent = cfg.btnText;
      confirmBtn.disabled = Boolean(cfg.requireEyeCheck && !eyeChk.checked);
    }
  });

  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    alrt(cfg.alertTone, cfg.alertTitle, cfg.alertBody),
    kvList([
      ['开机自启状态', bdg(configuredEnabled ? 'ok' : 'muted', autoLabel(configuredEnabled))],
      ['服务运行状态', bdg(runState.tone, runState.label)],
      ['下行激光状态', bdg(laser.tone, laser.label)],
      ['当前光功率 (TX / RX)', `${fmtNum(txDbm, 2, ' dBm')} / ${fmtOltRxScalar(rxDbm)}`, 1],
    ], 'minmax(108px, 145px) minmax(0, 1fr)'),
    cfg.requireEyeCheck
      ? swRow('安全护眼二次确认', '我已确认下行光纤跳线连接稳固且无裸露端面，允许发射不可见红外激光', eyeChk)
      : null
  );

  ctx.store.openModal(cfg.title, body, h('div', { class: 'row', style: { gap: '8px' } }, mkBtn('取消', '', false, () => ctx.store.closeModal()), confirmBtn));
}

async function runQuickOnuAction(ctx, row, { action, title, warnTitle, warnMsg, okLabel, okToast, confirmNeeded = true, danger = true, onDone, button, busyText, isReplay }) {
  const onuId = Number(row['编号'] ?? row.onu_id);
  if (!Number.isFinite(onuId)) return;
  const exec = async () => {
    const idle = button ? button.textContent : '';
    if (button) { button.disabled = true; button.textContent = busyText; }
    try {
      const res = await ctx.api.post('/api/wireless/fttr/onu', { onu_id: onuId, action, confirm: true }, { timeoutMs: 60000 });
      assertBackendOk(res, `执行 ${action} 失败`);
      ctx.store.toast(okToast, 'ok');
      if (onDone) await onDone();
    } catch (err) {
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
      if (button) { button.disabled = Boolean(isReplay); button.textContent = idle; }
    }
  };
  if (!confirmNeeded) return exec();
  const confirmBtn = mkBtn(okLabel, danger ? 'btn-danger' : 'btn-primary', isReplay, async () => {
    ctx.store.closeModal();
    await exec();
  });
  ctx.store.openModal(
    title,
    alrt(danger ? 'warn' : 'info', warnTitle, warnMsg),
    h('div', { class: 'row', style: { gap: '8px' } }, mkBtn('取消', '', false, () => ctx.store.closeModal()), confirmBtn)
  );
}

function openOnuConsole(ctx, row, fttrData, isReplay, reload) {
  openSubOntConsole(ctx, {
    onu: row,
    fttrData,
    isReplay,
    reload,
    from: 'fttr',
  });
}

function hasOltDiag(olt) {
  return Boolean(olt && typeof olt === 'object' && Object.keys(olt).length > 0);
}

function readOltMetrics(data, olt, opt, ownership) {
  return {
    hwReady: opt['硬件就绪'] ?? olt?.hw_ready ?? null,
    calibrated: opt['标定已加载'] ?? olt?.calibrated ?? null,
    txDbm: opt['发射光功率dBm'] ?? olt?.olt_tx_dbm ?? null,
    rxDbm: opt['接收光功率dBm'] ?? olt?.olt_rx_dbm ?? null,
    rxSupported: olt?.olt_rx_supported ?? opt['接收光功率已采样'] ?? true,
    biasMa: opt['偏置电流mA'] ?? olt?.olt_bias_ma ?? null,
    tempC: opt['模块温度C'] ?? olt?.olt_temp_c ?? null,
    vccV: opt['供电电压V'] ?? olt?.olt_vcc_v ?? null,
    rogueAlarm: Boolean(olt?.rogue_alarm || opt['流氓光猫告警']),
    bipErrors: olt?.bip_errors ?? null,
    configuredEnabled: resolveConfiguredState(data, ownership),
    laser: resolveLaserState(data, olt, opt),
    runState: resolveRunningState(data, olt, ownership),
    activeStack: ownership.active_owner || ownership.owner || olt?.controller || olt?.stack || '待命',
  };
}

function buildFlatHardwareTiles(olt, opt, ownership, m) {
  const mkCell = (label, val, sub) => h('div', { class: 'metric-cell', style: { gap: '3px' } },
    h('span', { class: 't-micro t-muted' }, label),
    h('strong', { class: 'mono t-body wan-break' }, val),
    sub ? h('span', { class: 't-micro t-muted' }, sub) : null);

  return h('div', { class: 'flat-metrics-3 grid-3', style: { gap: '10px' } },
    mkCell('下行光模块型号', opt['光模块型号'] || '未上报', m.calibrated == null ? '标定状态未上报' : m.calibrated ? '出厂光学标定已加载' : '等待加载标定数据'),
    mkCell('光路工作制式', olt?.['制式名称'] ? `${olt['制式名称']}${olt['光口号'] != null ? ` · 光口 ${olt['光口号']}` : ''}` : '未上报', `承载模式：${olt?.['业务模式'] || '未上报'}`),
    mkCell('温度 / 电压 / 偏置电流', `${fmtNum(m.tempC, 1, ' °C')} · ${fmtNum(m.vccV, 2, ' V')}`, `激光驱动电流 ${fmtNum(m.biasMa, 1, ' mA')}`),
    mkCell('光链路误码累计 (BIP)', m.bipErrors != null && m.bipErrors !== '' && Number.isFinite(Number(m.bipErrors)) ? Number(m.bipErrors).toLocaleString() : '—', m.rogueAlarm ? '检测到异常常发光告警' : '下行链路累计计数'),
    mkCell('激光安全保护看门狗', olt?.laser_guard ? `${olt.laser_guard}${olt.laser_lease_ms ? ` (${olt.laser_lease_ms} ms)` : ''}` : '未上报', `异常强制关光次数：${olt?.laser_forced_off != null ? String(olt.laser_forced_off) : '—'}`),
    mkCell('主控服务与自启策略', m.runState.label, `开机自动启动：${autoLabel(m.configuredEnabled)}`));
}

function renderFttrTopologyStrip(ctx, m, onlineCnt, totalCnt, onus) {
  const knownPorts = onus.flatMap(r => Array.isArray(r.unis) ? r.unis.filter(u => u.link != null) : []);
  const portSummary = knownPorts.length
    ? `已上报网口 · ${knownPorts.filter(u => u.link).length} / ${knownPorts.length} 活跃`
    : '暂无网口链路数据';

  const stepNode = (tag, badgeTone, badgeTxt, title, sub) => h('div', { class: 'metric-cell iptv-pipe-node' },
    h('div', { class: 'spread' }, h('span', { class: 'mono t-micro t-muted' }, tag), bdg(badgeTone, badgeTxt)),
    h('strong', { class: 't-body' }, title),
    h('span', { class: 't-micro t-muted mono' }, sub));

  return h('div', { class: 'iptv-pipe' },
    stepNode('主网关光口', m.laser.isOn ? 'ok' : m.runState.running ? 'warn' : 'muted', m.laser.shortLabel,
      '主光猫下行光口 (1490nm)', `发射 ${fmtNum(m.txDbm, 2, ' dBm')} · ${fmtNum(m.tempC, 1, ' °C')}`),
    h('span', { class: 'iptv-pipe-arrow mono t-muted', 'aria-hidden': 'true' }, '→'),
    stepNode('全屋分光链路', m.rogueAlarm ? 'danger' : m.laser.isOn ? 'info' : 'muted', m.rogueAlarm ? '异常发光告警' : onlineCnt > 0 ? '从光猫在线' : m.laser.isOn ? '待确认' : m.laser.shortLabel,
      '室内分光器与隐形光纤', `回光参考 ${fmtOltRxScalar(m.rxDbm, m.rxSupported)} · 误码 ${m.bipErrors != null && m.bipErrors !== '' && Number.isFinite(Number(m.bipErrors)) ? Number(m.bipErrors).toLocaleString() : '—'}`),
    h('span', { class: 'iptv-pipe-arrow mono t-muted', 'aria-hidden': 'true' }, '→'),
    stepNode('房间从光猫', onlineCnt > 0 ? 'ok' : 'muted', `${onlineCnt} / ${totalCnt} 台在线`,
      onlineCnt === '—' ? '在线数量未上报' : onlineCnt > 0 ? `已上线 ${onlineCnt} 台房间从光猫` : '等待从光猫接入上线',
      portSummary));
}

export async function renderFttrTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack air-desk' });
  wrap.appendChild(host);
  let loadSeq = 0;
  createAutoRefresh({
    root: wrap,
    ctx,
    event: 'fttr.delta',
    onData: (payload) => {
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/wireless/fttr', payload, 5000);
      }
      preserveUiState(wrap, loadAndRender);
    },
    intervalMs: 8000,
    onTick: () => loadAndRender(),
  });

  async function loadAndRender() {
    const seq = ++loadSeq;
    let data;
    try {
      data = await ctx.api.get('/api/wireless/fttr');
    } catch (err) {
      if (seq !== loadSeq) return;
      clearEl(host);
      host.appendChild(alrt('danger', '无法读取 FTTR 从光猫状态', h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } }, h('span', null, String(err?.message || err)), mkBtn('重试', 'btn-sm', false, loadAndRender))));
      return;
    }
    if (seq !== loadSeq) return;
    clearEl(host);

    const cap = data.capabilities || {};
    const ownership = data.ownership || {};
    const olt = data.olt_live || null;
    const opt = olt?.['光模块'] || {};
    const isReplay = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
    const m = readOltMetrics(data, olt, opt, ownership);

    if (!cap.supported) {
      host.appendChild(cap.supported === false
        ? alrt('info', '当前设备未配备 FTTR 下行光口硬件', cap.user_facing_note || '如需扩展全屋无线覆盖，请前往 Mesh 组网连接有线或无线子路由。')
        : alrt('info', 'FTTR 下行光口能力未上报', cap.user_facing_note || '暂未获取设备能力信息。'));
      if (hasOltDiag(olt)) {
        host.appendChild(
          crd(
            cardHead(
              h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, h('h3', null, '下行光口硬件只读状态'), bdg('muted', '只读'), bdg(m.laser.tone, `${m.runState.label} · ${m.laser.label}`)),
              ctx.store?.navigate ? mkBtn('前往 Mesh 组网 →', 'btn-sm', false, () => ctx.store.navigate('wireless/mesh')) : null
            ),
            buildFlatHardwareTiles(olt, opt, ownership, m)
          )
        );
      }
      return;
    }

    const conflictStacks = collectConflictStacks(ownership);
    if (ownership.has_conflict) {
      const resolveBtn = mkBtn('解决光口占用冲突', 'btn-sm btn-primary', isReplay, async () => {
        resolveBtn.disabled = true;
        resolveBtn.textContent = '清理冲突中…';
        try {
          const res = await ctx.api.post('/api/wireless/fttr/laser', { action: 'resolve_conflict', confirm: true }, { timeoutMs: 60000 });
          assertBackendOk(res, '解决光口占用冲突失败');
          if (res?.resolved === false) ctx.store.toast(res?.message || '仍有其他进程占用光口锁，请稍后重试', 'warn', 5000);
          else ctx.store.toast('已清理冲突锁并恢复唯一 FTTR 主控服务', 'ok');
          await loadAndRender();
        } catch (err) {
          ctx.store.toast(`解决冲突失败：${err?.message || err}`, 'danger');
          resolveBtn.disabled = isReplay;
          resolveBtn.textContent = '解决光口占用冲突';
        }
      });

      host.appendChild(
        alrt(
          'danger',
          '检测到下行光口服务占用冲突',
          h(
            'div',
            { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
            h('div', { style: { flex: '1 1 240px', minWidth: 0 } }, `${conflictStacks.length ? `当前存在多个光口控制实例（${conflictStacks.join(' / ')}）。` : ''}点击右侧按钮将自动停止冗余实例并恢复唯一 FTTR 主控。`),
            resolveBtn
          )
        )
      );
    }

    const { hwReady, txDbm, rxDbm, biasMa, tempC, vccV, rogueAlarm, configuredEnabled, laser, runState, activeStack } = m;
    const supportsLaserOnlyOff = typeof data?.supports_laser_only_off === 'boolean'
      ? data.supports_laser_only_off
      : activeStack === 'zte-fttrd';
    const reportedOnus = extractOnuList(data, olt);
    const onus = reportedOnus ?? [];
    const totalCnt = olt?.['已登记从光猫总数'] ?? reportedOnus?.length ?? '—';
    const states = onus.map(o => {
      if (typeof o.online === 'boolean') return o.online;
      const status = String(o['状态'] || o.state || '');
      if (/在线|已桥接|^o5$|^online$/i.test(status)) return true;
      if (/离线|^offline$/i.test(status)) return false;
      return null;
    });
    const complete = reportedOnus && Number(totalCnt) === onus.length && !states.includes(null);
    const onlineCnt = olt?.['在线从光猫数'] ?? olt?.online_count ?? (complete ? states.filter(Boolean).length : '—');

    const actBtn = (action, label, cls, dis) =>
      mkBtn(label, cls, dis, () => openSafetyConfirmModal(ctx, { action, configuredEnabled, runState, laser, txDbm, rxDbm, supportsLaserOnlyOff, onDone: loadAndRender }));

    const runningLaserOff = runState.running && laser.known && !laser.isOn;
    const runningLaserUnknown = runState.running && !laser.known;
    const configuredButStopped = !runState.running && configuredEnabled;

    const heroBadgeTone = rogueAlarm || runState.failed
      ? 'danger'
      : runningLaserOff || runningLaserUnknown || configuredButStopped
        ? 'warn'
        : runState.running
          ? 'ok'
          : 'muted';
    const heroDotTone = rogueAlarm || runState.failed
      ? 'danger'
      : runningLaserOff || runningLaserUnknown || configuredButStopped
        ? 'warn'
        : runState.running
          ? 'ok'
          : '';
    const heroBadgeText = !rogueAlarm && (runState.unknown || runState.failed)
      ? `服务${runState.unknown ? '未上报' : '异常'} · ${laser.label}`
      : rogueAlarm
      ? '异常常发光告警'
      : runningLaserOff
        ? '服务运行中 · 下行激光已关闭'
        : runningLaserUnknown
          ? '服务运行中 · 激光状态待确认'
          : configuredButStopped
            ? '开机自启开启 · 服务未运行'
            : runState.running
              ? `${runState.label} · ${laser.label}`
              : laser.known
                ? `已停用 · ${laser.label}`
                : '已停用';

    const headerActions = runState.running
      ? h(
          'div',
          { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
          laser.known && !laser.isOn
            ? actBtn('laser_on', '开启下行激光', 'btn-primary', isReplay || ownership.has_conflict)
            : supportsLaserOnlyOff
              ? actBtn('laser_off', '仅关闭下行激光', '', isReplay)
              : null,
          actBtn('stop', '停用 FTTR 服务', 'btn-danger', isReplay)
        )
      : configuredButStopped
        ? h(
            'div',
            { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            actBtn('start', '启动 FTTR 服务', 'btn-primary', isReplay || ownership.has_conflict),
            actBtn('stop', '停用 FTTR 服务', 'btn-danger', isReplay)
          )
        : actBtn('start', '启用 FTTR 服务', 'btn-primary', isReplay || ownership.has_conflict);

    // Top 4-tile summary strip
    host.appendChild(h('div', { class: 'flat-metrics-4 stat-grid' },
      statTile('下行光网服务', runState.running ? '运行中' : runState.label, `开机自启：${autoLabel(configuredEnabled)}`, runState.failed ? 'danger' : runState.running ? 'ok' : 'neutral'),
      statTile('1490nm 下行激光', laser.shortLabel, txDbm != null ? `发射功率 ${fmtNum(txDbm, 2, ' dBm')}` : '发射功率未上报', laser.isOn ? 'ok' : 'neutral'),
      statTile('在线从光猫', `${onlineCnt} / ${totalCnt}`, '当前在线 / 已登记', onlineCnt > 0 ? 'info' : 'neutral'),
      statTile('光模块温压状态', fmtNum(tempC, 1, ' °C'), `供电 ${fmtNum(vccV, 2, ' V')} · 偏流 ${fmtNum(biasMa, 1, ' mA')}`, rogueAlarm ? 'danger' : tempC == null ? 'neutral' : 'ok')));

    const stateBanner = runningLaserOff
      ? alrt(
          'warn',
          'FTTR 服务运行中 · 下行激光已临时关闭',
          h(
            'div',
            { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
            h('div', { style: { flex: '1 1 240px', minWidth: 0 } }, '当前处于光纤插拔安全关光状态，从光猫暂时离线。插好尾纤后可点击顶部「开启下行激光」恢复通信，或彻底停用服务。'),
            actBtn('stop', '彻底停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
          )
        )
      : runningLaserUnknown
        ? alrt(
            'warn',
            'FTTR 服务运行中 · 激光状态待确认',
            h(
              'div',
              { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
              h('div', { style: { flex: '1 1 240px', minWidth: 0 } }, '主控服务已运行，正在同步底层光模块激光器开关读数。如需关闭光网可直接停用服务。'),
              actBtn('stop', '彻底停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
            )
          )
        : configuredButStopped && !runState.unknown
          ? alrt(
              'warn',
              '开机自启已开启 · FTTR 服务当前未运行',
              h(
                'div',
                { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
                h('div', { style: { flex: '1 1 240px', minWidth: 0 } }, '当前配置保留了开机自启，但后台主控进程尚未启动。可点击上方启动服务，或彻底停用并取消开机自启。'),
                actBtn('stop', '彻底停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
              )
            )
          : null;

    const heroHead = cardHead(
      h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
        h('h3', null, 'FTTR 全屋光链路与拓扑概览'),
        bdg(heroBadgeTone, h('span', { class: 'row', style: { gap: '6px' } }, dot(heroDotTone), heroBadgeText))),
      headerActions
    );

    const heroBody = h(
      'div',
      { class: 'stack' },
      stateBanner,
      renderFttrTopologyStrip(ctx, m, onlineCnt, totalCnt, onus),
      h(
        'div',
        { class: 'fttr-hero-grid' },
        buildOpticalGauge(rxDbm, txDbm, m.rxSupported),
        h(
          'div',
          { class: 'rf-band-col fttr-hero-meta' },
          h('div', { class: 'spread' }, h('span', { class: 't-caption t-muted' }, '配置 / 服务 / 激光'), h('span', { class: 'row', style: { gap: '4px', flexWrap: 'wrap' } }, bdg(configuredEnabled ? 'ok' : 'muted', configuredEnabled == null ? '自启未知' : configuredEnabled ? '自启开' : '自启关'), bdg(runState.tone, runState.running ? '运行中' : runState.label), bdg(laser.tone, `激光${laser.shortLabel}`))),
          h('div', { class: 'spread' }, h('span', { class: 't-caption t-muted' }, '在线 / 已登记从光猫'), h('strong', { class: 'mono t-sub' }, `${onlineCnt} / ${totalCnt} 台`)),
          h('div', { class: 'spread' }, h('span', { class: 't-caption t-muted' }, '光模块温度 / 电压 / 偏流'), h('span', { class: 'mono t-caption' }, `${fmtNum(tempC, 1, ' °C')} · ${fmtNum(vccV, 2, ' V')} · ${fmtNum(biasMa, 1, ' mA')}`)),
          ctx.store?.navigate
            ? h('div', { class: 'spread' }, h('span', { class: 't-caption t-muted' }, '无线漫游与房间拓扑'), mkBtn('Mesh 无线协同 →', 'btn-sm', false, () => ctx.store.navigate('wireless/mesh')))
            : null
        )
      )
    );

    host.appendChild(crd(heroHead, heroBody));

    // Layer 2: Primary Sub-ONT Registry Table
    const rescanBtn = mkBtn('扫描发现从光猫', 'btn-primary', isReplay || !runState.running || !laser.isOn, async () => {
      rescanBtn.disabled = true;
      rescanBtn.textContent = '扫描中…';
      try {
        const res = await ctx.api.post('/api/wireless/fttr/laser', { action: 'rescan', confirm: true }, { timeoutMs: 60000 });
        assertBackendOk(res, '触发从光猫发现失败');
        ctx.store.toast('已下发从光猫发现扫描指令', 'ok');
        await loadAndRender();
      } catch (err) {
        ctx.store.toast(`扫描失败：${err?.message || err}`, 'danger');
        rescanBtn.disabled = isReplay || !runState.running || !laser.isOn;
        rescanBtn.textContent = '扫描发现从光猫';
      }
    });

    const onuHead = cardHead(
      h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, `下挂从光猫设备列表 (${totalCnt})`), bdg(onlineCnt > 0 ? 'ok' : 'muted', `${onlineCnt} 台在线`)),
      rescanBtn
    );

    let onuBody;
    if (onus.length > 0) {
      onuBody = tbl(
        [
          {
            key: '序列号',
            label: '从光猫 / 型号',
            render: (r) => {
              const sn = r['序列号'] || r.sn || r.serial || '--';
              const title = r.alias && r.alias !== sn ? r.alias : `#${r['编号'] ?? r.onu_id ?? '--'} · ${sn}`;
              const sub = [r.model, r.alias && r.alias !== sn ? sn : ''].filter(Boolean).join(' · ');
              return h(
                'button',
                {
                  type: 'button',
                  class: 'fttr-onu-link',
                  onClick: () => openOnuConsole(ctx, r, data, isReplay, loadAndRender),
                },
                h('div', { class: 't-sub t-accent' }, title),
                sub ? h('div', { class: 'mono t-caption t-muted' }, sub) : null
              );
            },
          },
          {
            key: '状态',
            label: '链路状态',
            render: (r) => {
              const st = onuStatus(r);
              return bdg(onuStatusTone(st, r), st);
            },
          },
          {
            key: '接收光功率dBm',
            label: '从光猫收发光功率 (RX / TX)',
            mono: true,
            render: (r) => {
              const rx = r['接收光功率dBm'] ?? r.onu_rx_dbm;
              const tx = r['发射光功率dBm'] ?? r.onu_tx_dbm;
              const health = r['光链路健康'];
              return h(
                'div',
                { class: 'stack fttr-opt-cell' },
                h('div', { class: 'row', style: { gap: '6px' } }, h('span', null, `${fmtNum(rx, 2, ' dBm')} / ${fmtNum(tx, 2, ' dBm')}`), health ? bdg(opticalHealthTone(health), health) : null),
                h('div', { class: 't-micro t-muted' }, `主口回光 ${isOltRxUnsupported(r) ? '未采样' : fmtOltRxText(r, '未采样')}`)
              );
            },
          },
          {
            key: 'unis',
            label: '网口与在线时长',
            mono: true,
            render: (r) => {
              const parts = [];
              if (Array.isArray(r.unis) && r.unis.length) parts.push(`${r.unis.filter((u) => u.link).length}/${r.unis.length} 网口`);
              else if (r['已桥接网口数'] != null) parts.push(`${r['已桥接网口数']} 网口`);
              if (r.uptime_s != null && Number(r.uptime_s) > 0) parts.push(fmtDuration(r.uptime_s));
              else if (r.distance_m != null) parts.push(fmtNum(r.distance_m, 0, ' m'));
              return parts.join(' · ') || '--';
            },
          },
          {
            key: 'actions',
            label: '操作',
            align: 'right',
            render: (r) => {
              const oid = r['编号'] ?? r.onu_id;
              const labelName = r.alias || `从光猫 #${oid ?? '--'}`;
              const consoleB = mkBtn('全控台', 'btn-primary', false, (ev) => {
                ev.stopPropagation();
                openOnuConsole(ctx, r, data, isReplay, loadAndRender);
              });
              const softRebootB = mkBtn('软重启', '', isReplay, (ev) => {
                ev.stopPropagation();
                runQuickOnuAction(ctx, r, {
                  action: 'omci_reboot',
                  title: '软重启从光猫',
                  warnTitle: `确认软重启「${labelName}」？`,
                  warnMsg: '向从光猫下发远程重启指令，约 20–60 秒后自动恢复上线。',
                  okLabel: '确认软重启',
                  okToast: `已向 ${labelName} 发送远程软重启指令`,
                  onDone: loadAndRender,
                  button: softRebootB,
                  busyText: '重启中…',
                  isReplay,
                });
              });
              const reregB = mkBtn('重注册', '', isReplay, (ev) => {
                ev.stopPropagation();
                runQuickOnuAction(ctx, r, {
                  action: 'reboot_onu',
                  title: '重新注册与测距',
                  warnTitle: `确认对「${labelName}」执行重注册测距？`,
                  warnMsg: '触发从光猫重新发现、光纤测距并重建二层业务通道。',
                  okLabel: '确认重注册',
                  okToast: `已触发 ${labelName} 重新注册测距`,
                  onDone: loadAndRender,
                  button: reregB,
                  busyText: '重注册…',
                  isReplay,
                });
              });
              const toggleIsoB = r.blocked
                ? mkBtn('恢复', '', isReplay, (ev) => {
                    ev.stopPropagation();
                    runQuickOnuAction(ctx, r, {
                      action: 'unisolate_onu',
                      confirmNeeded: false,
                      okToast: `已恢复 ${labelName} 入网`,
                      onDone: loadAndRender,
                      button: toggleIsoB,
                      busyText: '恢复中…',
                      isReplay,
                    });
                  })
                : mkBtn('禁用', 'btn-danger', isReplay, (ev) => {
                    ev.stopPropagation();
                    runQuickOnuAction(ctx, r, {
                      action: 'isolate_onu',
                      title: '禁用并隔离从光猫',
                      warnTitle: `确定禁用「${labelName}」？`,
                      warnMsg: '将立即关闭该从光猫上行光路并暂停业务转发，直至手动点击「恢复」。',
                      okLabel: '确认禁用',
                      okToast: `已禁用并隔离 ${labelName}`,
                      onDone: loadAndRender,
                      button: toggleIsoB,
                      busyText: '禁用中…',
                      isReplay,
                    });
                  });
              return h('div', { class: 'row cli-ops-row', style: { justifyContent: 'flex-end', gap: '6px' } }, consoleB, softRebootB, reregB, toggleIsoB);
            },
          },
        ],
        onus
      );
      const trs = onuBody.querySelectorAll?.('tbody tr');
      if (trs && trs.length === onus.length) {
        trs.forEach((tr, idx) => {
          tr.style.cursor = 'pointer';
          tr.addEventListener('click', (ev) => {
            if (ev.target && ev.target.closest && ev.target.closest('button, a, input, select')) return;
            openOnuConsole(ctx, onus[idx], data, isReplay, loadAndRender);
          });
        });
      }
    } else if (totalCnt > 0) {
      onuBody = alrt('info', `已登记 ${totalCnt} 台从光猫（当前在线 ${onlineCnt} 台）`, '正在同步各房间从光猫详细端口与光衰遥测数据，稍后将自动呈现。');
    } else {
      onuBody = h(
        'div',
        { class: 'empty-box' },
        !reportedOnus || runState.unknown || runState.failed || runningLaserUnknown
          ? '暂无从光猫列表，请核对上方服务与下行激光状态。'
          : runningLaserOff
          ? 'FTTR 服务正在运行，但下行激光已临时关闭；插好光纤后点击上方「开启下行激光」即可自动发现从光猫。'
          : runState.running
            ? 'FTTR 服务已就绪，暂未检测到房间从光猫上线；请检查分光器与房间尾纤连接，或点击右上角「扫描发现从光猫」。'
            : 'FTTR 下行光网当前处于关闭待机状态；接入分光器与从光猫后，点击顶部「启用 FTTR 服务」即可自动组网。'
      );
    }

    host.appendChild(crd(onuHead, onuBody));

    // Layer 3: Flat Unfolded Optical Hardware & Laser Safety Telemetry Card (Zero <details>)
    host.appendChild(
      crd(
        cardHead(
          h('div', { class: 'row', style: { gap: '8px' } },
            h('h3', null, '下行光模块硬件与激光安全保护'),
            bdg(hwReady ? 'ok' : 'muted', hwReady == null ? '未上报' : hwReady ? '硬件就绪' : '未就绪')),
          h('span', { class: 'mono t-caption t-muted' }, '光模块遥测')
        ),
        buildFlatHardwareTiles(olt, opt, ownership, m)
      )
    );
  }

  await loadAndRender();
  return wrap;
}
