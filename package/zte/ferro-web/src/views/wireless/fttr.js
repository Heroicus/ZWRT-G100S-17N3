// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 FTTR Sub-ONT (Mini-OLT) View — Optical Gauge Hero, Mandatory Eye-Safety Guard & Live ONU Drawer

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
  renderSwitchRow as swRow,
} from '../../lib/ui-kit.js';
import { openSubOntConsole, isOltRxUnsupported, fmtOltRxText } from './subont-drawer.js';

const mkBtn = (label, cls, dis, onClick) => h('button', { type: 'button', class: cls ? `btn ${cls}` : 'btn', disabled: Boolean(dis), onClick }, label);
const kvList = (rows, cols = 'minmax(118px, 158px) minmax(0, 1fr)') =>
  h('dl', { class: 'kv-list', style: { gridTemplateColumns: cols } }, ...rows.filter(Boolean).flatMap(([k, v, m]) => [h('dt', null, k), h('dd', m ? { class: 'mono' } : null, v)]));
const cardHead = (left, right) => h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } }, left, right);

function fmtNum(val, digits = 2, suffix = '') {
  if (val === null || val === undefined || val === '' || Number.isNaN(Number(val))) return '--';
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
  return [];
}

function resolveLaserState(data, olt, opt) {
  const raw =
    olt?.['下行激光已开启'] ?? opt?.['激光已开启'] ?? olt?.laser_on ?? data?.laser_on;
  if (raw === true) return { label: '下行激光已开启', shortLabel: '已开启', tone: 'ok', isOn: true, known: true };
  if (raw === false) return { label: '下行激光已关闭', shortLabel: '已关闭', tone: 'muted', isOn: false, known: true };
  return { label: '激光状态未知', shortLabel: '未知', tone: 'warn', isOn: false, known: false };
}

function resolveConfiguredState(data, ownership) {
  if (typeof data?.configured_enabled === 'boolean') return data.configured_enabled;
  return Array.isArray(ownership?.enabled_in_uci) && ownership.enabled_in_uci.length > 0;
}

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
  return { running: false, failed: false, label: '已停用', tone: 'muted' };
}

function collectConflictStacks(ownership) {
  const set = new Set();
  if (ownership?.active_owner) set.add(String(ownership.active_owner));
  for (const s of ownership?.enabled_in_uci || []) if (s) set.add(String(s));
  for (const s of ownership?.legacy_locks_present || []) if (s) set.add(String(s));
  return [...set];
}

function onuStatus(r) {
  return r['状态'] || (r.blocked ? '已阻断' : r.state || (r.online === true ? '在线' : r.online === false ? '离线' : '已登记'));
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
  if (/严重|断纤|过载|故障|流氓|阻断|异常/.test(s)) return 'danger';
  return 'muted';
}

function assertBackendOk(res, fallbackMsg) {
  if (!res || typeof res !== 'object') return;
  if (res.ok === false || (res.exit_code != null && Number(res.exit_code) !== 0)) {
    throw new Error(res.message || res.error || `${fallbackMsg}（退出码 ${res.exit_code ?? 'error'}）`);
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
      ? { label: rxSupported === false ? '主光口未采样' : '无上行回光 / 未接从光猫', tone: 'muted' }
      : rxNum < -28
        ? { label: '光信号偏低', tone: 'warn' }
        : rxNum > -8
          ? { label: '光功率偏高', tone: 'warn' }
          : { label: '光路健康', tone: 'ok' };

  return h(
    'div',
    { class: 'stack', style: { gap: '10px', flex: '1 1 280px', minWidth: 0 } },
    h(
      'div',
      { class: 'spread', style: { gap: '8px', flexWrap: 'wrap' } },
      h(
        'div',
        { class: 'row', style: { gap: '14px', flexWrap: 'wrap' } },
        h(
          'div',
          null,
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '下行发射 (TX)'),
          h('div', { class: 'mono', style: { fontSize: '20px', fontWeight: 700 } }, fmtNum(txDbm, 2, ' dBm'))
        ),
        h(
          'div',
          null,
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '回光参考 (RX)'),
          rxNum != null
            ? h('div', { class: 'mono', style: { fontSize: '20px', fontWeight: 700, color: 'var(--blue)' } }, `${rxNum.toFixed(2)} dBm`)
            : h('div', { style: { fontSize: '15px', fontWeight: 600, color: 'var(--muted)', marginTop: '4px' } }, '未采样')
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
        { class: 'pon-meter-scale' },
        h('span', null, '-32 dBm 无光'),
        h('span', null, '-27 dBm 下限'),
        h('span', null, '-18 dBm 理想'),
        h('span', null, '-8 dBm 上限'),
        h('span', null, '-5 dBm 过载')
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
    alertBody: '启用后将写入开机自启配置、启动 FTTR 控制服务并点亮下行光口激光。请确认尾纤已牢固插入、无裸露端面，严禁直视光口。',
    requireEyeCheck: true,
    okToast: 'FTTR 服务已启用，正在发现从光猫',
  },
  laser_on: {
    title: '开启 FTTR 下行激光',
    btnText: '确认开启下行激光',
    btnClass: 'btn btn-primary',
    alertTone: 'warn',
    alertTitle: '不可见红外激光安全确认（1490nm）',
    alertBody: '即将恢复下行光口激光发射，请确认光纤跳线连接牢固且无裸露端面，切勿直视光口。',
    requireEyeCheck: true,
    okToast: '已开启 FTTR 下行激光',
  },
  laser_off: {
    title: '仅紧急关闭下行激光（保持服务在线）',
    btnText: '仅关闭下行激光',
    btnClass: 'btn btn-danger',
    alertTone: 'warn',
    alertTitle: '仅切断下行激光发射（不停止 FTTR 服务）',
    alertBody: '关闭激光后可安全插拔尾纤，从光猫将暂时断链；FTTR 控制进程、光口安全联锁与开机启用配置保持不变。如需彻底关闭 FTTR，请使用「停用 FTTR 服务」。',
    requireEyeCheck: false,
    okToast: '已关闭下行激光（FTTR 服务仍保持运行）',
  },
  stop: {
    title: '停用 FTTR 服务（彻底关闭）',
    btnText: '确认彻底停用 FTTR',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '关闭激光、停止控制服务并关闭开机自启',
    alertBody: '将立即切断下行激光、停止 FTTR 控制进程、释放光口硬件锁并将配置设为停用（开机不自启），全部从光猫将离线。临时插拔尾纤请使用「仅关闭下行激光」。',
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
        alertTitle: '当前控制栈关闭激光将同时停止服务',
        alertBody: '当前 OLT 控制器不支持在保持进程在线的情况下单独热关激光，确认后将关闭下行激光并停止该控制服务。如需彻底停用并关闭开机自启，也可直接使用「停用 FTTR 服务」。',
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
        msg = '光口硬件锁被其他控制器占用，请先在页面顶部点击「解决控制器冲突」';
      } else if (err?.code === 'BOARD_CAPABILITY_UNSUPPORTED') {
        msg = '当前板型未配备 FTTR 下行光口硬件';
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
      ['配置 / 开机自启', bdg(configuredEnabled ? 'ok' : 'muted', configuredEnabled ? '已启用' : '已停用')],
      ['服务进程状态', bdg(runState.tone, runState.label)],
      ['下行激光状态', bdg(laser.tone, laser.label)],
      ['实测光功率 (TX / RX)', `${fmtNum(txDbm, 2, ' dBm')} / ${fmtOltRxScalar(rxDbm)}`, 1],
    ], 'minmax(108px, 145px) minmax(0, 1fr)'),
    cfg.requireEyeCheck
      ? swRow('安全护眼二次确认', '我已确认下行光纤跳线连接稳固、无裸露端面，允许发射不可见红外激光', eyeChk)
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
    hwReady: olt ? Boolean(opt['硬件就绪'] ?? olt.hw_ready) : false,
    calibrated: olt ? Boolean(opt['标定已加载'] ?? olt.calibrated) : false,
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
    activeStack: ownership.active_owner || ownership.owner || olt?.controller || olt?.stack || '未占用',
  };
}

function buildOltDiagGrid(olt, opt, ownership, m, includeOptPower = false) {
  const uciStacks = Array.isArray(ownership?.enabled_in_uci) && ownership.enabled_in_uci.length
    ? ownership.enabled_in_uci.join(' / ')
    : '未启用';
  return h(
    'div',
    { class: 'grid-2' },
    kvList([
      ['光模块型号', opt['光模块型号'] || '--', 1],
      ['PON 制式 / 光口', olt?.['制式名称'] ? `${olt['制式名称']}${olt['光口号'] != null ? ` · 光口 ${olt['光口号']}` : ''}` : '--'],
      includeOptPower ? ['光功率 (TX / RX)', `${fmtNum(m.txDbm, 2, ' dBm')} / ${fmtOltRxScalar(m.rxDbm, m.rxSupported)}`, 1] : null,
      includeOptPower ? ['温压与偏流', `${fmtNum(m.tempC, 1, '°C')} · ${fmtNum(m.vccV, 2, 'V')} · ${fmtNum(m.biasMa, 1, 'mA')}`, 1] : null,
      ['标定状态', olt ? (m.calibrated ? '已标定' : '未标定') : '--'],
      ['BIP 误码累计', m.bipErrors != null ? Number(m.bipErrors).toLocaleString() : '--', 1],
    ]),
    kvList([
      ['配置启用栈', uciStacks, 1],
      ['独占控制服务', `${m.activeStack}${ownership.holder_pid && ownership.holder_alive ? ` (PID ${ownership.holder_pid})` : ''}`, 1],
      ['激光租约保护', olt?.laser_guard ? `${olt.laser_guard}${olt.laser_lease_ms ? ` (${olt.laser_lease_ms}ms)` : ''}` : '硬件看门狗护航', 1],
      ['激光强制切断次数', olt?.laser_forced_off != null ? String(olt.laser_forced_off) : '--', 1],
      ['承载业务模式', olt?.['业务模式'] || '--'],
    ])
  );
}

export async function renderFttrTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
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
      host.appendChild(alrt('danger', '无法读取 FTTR 状态', h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } }, h('span', null, String(err?.message || err)), mkBtn('重试', 'btn-sm', false, loadAndRender))));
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
      host.appendChild(alrt('info', '当前机型未启用或未配备 FTTR 下行光口', cap.user_facing_note || '当前硬件能力检测显示不含可用下行 Mini-OLT 光模块，无需配置从光猫。'));
      if (hasOltDiag(olt)) {
        host.appendChild(
          crd(
            cardHead(
              h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, h('h3', null, 'OLT 硬件只读诊断摘要'), bdg('muted', '只读诊断'), bdg(m.laser.tone, `${m.runState.label} · ${m.laser.label}`)),
              mkBtn('刷新诊断', 'btn-sm', false, loadAndRender)
            ),
            h('div', { class: 'stack', style: { gap: '12px' } }, h('div', { class: 'hint' }, '底层光口只读诊断信息，不提供激光控制。'), buildOltDiagGrid(olt, opt, ownership, m, true))
          )
        );
      }
      return;
    }

    const conflictStacks = collectConflictStacks(ownership);
    if (ownership.has_conflict) {
      const resolveBtn = mkBtn('解决控制器冲突', 'btn-sm btn-primary', isReplay, async () => {
        resolveBtn.disabled = true;
        resolveBtn.textContent = '清理冲突中…';
        try {
          const res = await ctx.api.post('/api/wireless/fttr/laser', { action: 'resolve_conflict', confirm: true }, { timeoutMs: 60000 });
          assertBackendOk(res, '解决控制器冲突失败');
          if (res?.resolved === false) ctx.store.toast(res?.message || '仍有存活竞争进程占用光口锁，请检查冲突控制栈后重试', 'warn', 5000);
          else ctx.store.toast('已清理残留锁并保留唯一 OLT 控制器', 'ok');
          await loadAndRender();
        } catch (err) {
          ctx.store.toast(`解决冲突失败：${err?.message || err}`, 'danger');
          resolveBtn.disabled = isReplay;
          resolveBtn.textContent = '解决控制器冲突';
        }
      });

      const details = [
        conflictStacks.length ? `竞争栈：${conflictStacks.join(' / ')}` : '',
        (ownership.enabled_in_uci || []).length > 1 ? `UCI 同时启用：${ownership.enabled_in_uci.join('、')}` : '',
        (ownership.legacy_locks_present || []).length ? `锁目录：${ownership.legacy_locks_present.join('、')}` : '',
      ].filter(Boolean);

      host.appendChild(
        alrt(
          'danger',
          '检测到 FTTR 光口控制器占用冲突',
          h(
            'div',
            { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
            h('div', { style: { flex: '1 1 240px', minWidth: 0 } }, `${details.length ? `${details.join('；')}。` : ''}点击右侧按钮将停止冲突控制器（zwrt-olt / zte-miniolt）、清理残留锁并保留 zte-fttrd 为唯一主控。`),
            resolveBtn
          )
        )
      );
    }

    const { hwReady, txDbm, rxDbm, biasMa, tempC, vccV, rogueAlarm, configuredEnabled, laser, runState, activeStack } = m;
    const supportsLaserOnlyOff = typeof data?.supports_laser_only_off === 'boolean'
      ? data.supports_laser_only_off
      : activeStack === 'zte-fttrd';
    const onus = extractOnuList(data, olt);
    const onlineCnt = olt?.['在线从光猫数'] ?? olt?.online_count ?? onus.filter((o) => o.online === true || /在线|已桥接|o5/i.test(String(o['状态'] || o.state || ''))).length;
    const totalCnt = olt?.['已登记从光猫总数'] ?? onus.length;

    const actBtn = (action, label, cls, dis) =>
      mkBtn(label, cls, dis, () => openSafetyConfirmModal(ctx, { action, configuredEnabled, runState, laser, txDbm, rxDbm, supportsLaserOnlyOff, onDone: loadAndRender }));

    const runningLaserOff = runState.running && laser.known && !laser.isOn;
    const runningLaserUnknown = runState.running && !laser.known;
    const configuredButStopped = !runState.running && configuredEnabled;

    const heroBadgeTone = rogueAlarm
      ? 'danger'
      : runState.failed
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
    const heroBadgeText = rogueAlarm
      ? '流氓光猫告警'
      : runningLaserOff
        ? '服务运行中 · 下行激光已关闭'
        : runningLaserUnknown
          ? '服务运行中 · 激光状态未知'
          : configuredButStopped
            ? '配置已启用 · 服务未运行'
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
            ? actBtn('laser_on', '开启下行激光', 'btn-sm btn-primary', isReplay || ownership.has_conflict)
            : supportsLaserOnlyOff
              ? actBtn('laser_off', '仅关闭下行激光', 'btn-sm', isReplay)
              : null,
          actBtn('stop', '停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
        )
      : configuredButStopped
        ? h(
            'div',
            { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            actBtn('start', '启动 FTTR 服务', 'btn-sm btn-primary', isReplay || ownership.has_conflict),
            actBtn('stop', '停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
          )
        : actBtn('start', '启用 FTTR 服务', 'btn-sm btn-primary', isReplay || ownership.has_conflict);

    const heroHead = cardHead(
      h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, h('h3', null, 'FTTR 光网络（下行 Mini-OLT）'), bdg(heroBadgeTone, h('span', { class: 'row', style: { gap: '6px' } }, dot(heroDotTone), heroBadgeText))),
      headerActions
    );

    const stateBanner = runningLaserOff
      ? alrt(
          'warn',
          '服务运行中 · 下行激光已关闭',
          h(
            'div',
            { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
            h(
              'div',
              { style: { flex: '1 1 240px', minWidth: 0 } },
              `当前仅关闭了下行激光，控制服务（${activeStack}${ownership.holder_pid && ownership.holder_alive ? ` · PID ${ownership.holder_pid}` : ''}）仍在运行并保持光口安全联锁${configuredEnabled ? '，且开机自启仍为启用状态' : '（配置已设为停用，建议立即停用服务释放资源）'}。如需彻底关闭 FTTR，请点击右侧按钮。`
            ),
            actBtn('stop', '彻底停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
          )
        )
      : runningLaserUnknown
        ? alrt(
            'warn',
            '服务运行中 · 激光状态未知',
            h(
              'div',
              { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
              h(
                'div',
                { style: { flex: '1 1 240px', minWidth: 0 } },
                `控制服务（${activeStack}${ownership.holder_pid && ownership.holder_alive ? ` · PID ${ownership.holder_pid}` : ''}）正在运行，但实时光口遥测未返回明确的激光开关状态。可点击刷新重采，或直接停用 FTTR 服务。`
              ),
              actBtn('stop', '彻底停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
            )
          )
        : configuredButStopped
        ? alrt(
            'warn',
            '配置已启用 · FTTR 控制服务未运行',
            h(
              'div',
              { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
              h('div', { style: { flex: '1 1 240px', minWidth: 0 } }, 'UCI 配置仍标记 FTTR 为开机启用，但后台控制进程当前未运行。可重新启动服务，或彻底停用并关闭开机自启。'),
              actBtn('stop', '彻底停用 FTTR 服务', 'btn-sm btn-danger', isReplay)
            )
          )
        : null;

    const heroBody = h(
      'div',
      { class: 'stack', style: { gap: '14px' } },
      stateBanner,
      h(
        'div',
        { class: 'spread', style: { gap: '18px', flexWrap: 'wrap', alignItems: 'center' } },
        buildOpticalGauge(rxDbm, txDbm, m.rxSupported),
        h(
          'div',
          { class: 'rf-band-col', style: { flex: '1 1 240px', maxWidth: '360px' } },
          h('div', { class: 'spread' }, h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '配置 / 进程 / 激光'), h('span', { class: 'row', style: { gap: '4px', flexWrap: 'wrap' } }, bdg(configuredEnabled ? 'ok' : 'muted', configuredEnabled ? '配置开' : '配置关'), bdg(runState.tone, runState.running ? '运行中' : '已停'), bdg(laser.tone, `激光${laser.shortLabel}`))),
          h('div', { class: 'spread' }, h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '在线 / 已登记从光猫'), h('strong', { class: 'mono', style: { fontSize: '14px' } }, `${onlineCnt} / ${totalCnt} 台`)),
          h('div', { class: 'spread' }, h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '光模块温压与偏流'), h('span', { class: 'mono', style: { fontSize: '12.5px' } }, `${fmtNum(tempC, 1, '°C')} · ${fmtNum(vccV, 2, 'V')} · ${fmtNum(biasMa, 1, 'mA')}`)),
          h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap', paddingTop: '4px' } }, mkBtn('刷新状态', 'btn-sm', false, loadAndRender))
        )
      )
    );

    host.appendChild(crd(heroHead, heroBody));

    // Layer 2: Primary Sub-ONT Registry Table
    const rescanBtn = mkBtn('重新发现从光猫', 'btn-sm', isReplay || !runState.running || !laser.isOn, async () => {
      rescanBtn.disabled = true;
      rescanBtn.textContent = '扫描中…';
      try {
        const res = await ctx.api.post('/api/wireless/fttr/laser', { action: 'rescan', confirm: true }, { timeoutMs: 60000 });
        assertBackendOk(res, '触发从光猫发现失败');
        ctx.store.toast('已下发从光猫重新发现扫描', 'ok');
        await loadAndRender();
      } catch (err) {
        ctx.store.toast(`扫描失败：${err?.message || err}`, 'danger');
        rescanBtn.disabled = isReplay || !runState.running || !laser.isOn;
        rescanBtn.textContent = '重新发现从光猫';
      }
    });

    const onuHead = cardHead(
      h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, `从光猫列表 (${totalCnt})`), bdg(onlineCnt > 0 ? 'ok' : 'muted', `${onlineCnt} 在线`)),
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
                  style: { border: 0, background: 'transparent', padding: 0, textAlign: 'left', cursor: 'pointer', color: 'inherit' },
                  onClick: () => openOnuConsole(ctx, r, data, isReplay, loadAndRender),
                },
                h('div', { style: { fontWeight: 600, color: 'var(--blue)' } }, title),
                sub ? h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, sub) : null
              );
            },
          },
          {
            key: '状态',
            label: '状态',
            render: (r) => {
              const st = onuStatus(r);
              return bdg(onuStatusTone(st, r), st);
            },
          },
          {
            key: '接收光功率dBm',
            label: '从光猫光功率 (RX / TX)',
            mono: true,
            render: (r) => {
              // Strict endpoint separation: never substitute olt_rx_dbm for missing onu_rx_dbm
              const rx = r['接收光功率dBm'] ?? r.onu_rx_dbm;
              const tx = r['发射光功率dBm'] ?? r.onu_tx_dbm;
              const health = r['光链路健康'];
              return h(
                'div',
                { class: 'stack', style: { gap: '2px' } },
                h('div', { class: 'row', style: { gap: '6px' } }, h('span', null, `${fmtNum(rx, 2, ' dBm')} / ${fmtNum(tx, 2, ' dBm')}`), health ? bdg(opticalHealthTone(health), health) : null),
                h('div', { class: 'hint', style: { fontSize: '11.5px' } }, `回光 ${isOltRxUnsupported(r) ? '未采样' : fmtOltRxText(r, '未采样')}`)
              );
            },
          },
          {
            key: 'unis',
            label: '网口 / 在线时长',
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
              const labelName = r.alias || `ONU #${oid ?? '--'}`;
              const consoleB = mkBtn('全控台', 'btn-sm btn-primary', false, (ev) => {
                ev.stopPropagation();
                openOnuConsole(ctx, r, data, isReplay, loadAndRender);
              });
              const softRebootB = mkBtn('软重启', 'btn-sm', isReplay, (ev) => {
                ev.stopPropagation();
                runQuickOnuAction(ctx, r, {
                  action: 'omci_reboot',
                  title: 'OMCI 软重启从光猫',
                  warnTitle: `确认软重启「${labelName}」？`,
                  warnMsg: '通过 OMCI ME 256 重启从光猫，约 20–60 秒后自动恢复上线。',
                  okLabel: '确认软重启',
                  okToast: `已向 ${labelName} 发送 OMCI 软重启指令`,
                  onDone: loadAndRender,
                  button: softRebootB,
                  busyText: '重启中…',
                  isReplay,
                });
              });
              const reregB = mkBtn('重注册', 'btn-sm', isReplay, (ev) => {
                ev.stopPropagation();
                runQuickOnuAction(ctx, r, {
                  action: 'reboot_onu',
                  title: '重新注册测距',
                  warnTitle: `确认对「${labelName}」执行重注册测距？`,
                  warnMsg: '强制从光猫退回 O2/O3 重新发现、测距并重建 OMCI 业务通道。',
                  okLabel: '确认重注册',
                  okToast: `已触发 ${labelName} 重新注册测距`,
                  onDone: loadAndRender,
                  button: reregB,
                  busyText: '重注册…',
                  isReplay,
                });
              });
              const toggleIsoB = r.blocked
                ? mkBtn('恢复', 'btn-sm', isReplay, (ev) => {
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
                : mkBtn('禁用', 'btn-sm btn-danger', isReplay, (ev) => {
                    ev.stopPropagation();
                    runQuickOnuAction(ctx, r, {
                      action: 'isolate_onu',
                      title: '禁用并隔离从光猫',
                      warnTitle: `确定禁用「${labelName}」？`,
                      warnMsg: '将立即切断该从光猫上行激光并阻断业务，直到手动点击「恢复」。',
                      okLabel: '确认禁用',
                      okToast: `已禁用并隔离 ${labelName}`,
                      onDone: loadAndRender,
                      button: toggleIsoB,
                      busyText: '禁用中…',
                      isReplay,
                    });
                  });
              return h('div', { class: 'row', style: { gap: '6px', justifyContent: 'flex-end' } }, consoleB, softRebootB, reregB, toggleIsoB);
            },
          },
        ],
        onus
      );
      // Make clicking anywhere on an ONU row open the unified Sub-ONT Control Console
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
      onuBody = alrt('info', `已登记 ${totalCnt} 台从光猫（当前在线 ${onlineCnt} 台）`, '实时快照未附带逐台明细列表，请点击「刷新状态」重试。');
    } else {
      onuBody = h(
        'div',
        { class: 'empty-box' },
        runningLaserOff
          ? 'FTTR 服务运行中，但下行激光已关闭，当前不会发现或接入从光猫；可点击上方「开启下行激光」恢复，或点击「停用 FTTR 服务」彻底关闭。'
          : runState.running
            ? 'FTTR 服务运行中，暂未发现从光猫上线；请检查下行分光器与房间尾纤连接，或点击「重新发现从光猫」。'
            : 'FTTR 服务当前已停用，点击上方「启用 FTTR 服务」后将自动发现接入的从光猫。'
      );
    }

    host.appendChild(crd(onuHead, onuBody));

    // Layer 3: Collapsed Hardware & Laser Guard Diagnostics
    host.appendChild(
      h(
        'details',
        { class: 'details-card' },
        h('summary', null, h('span', { class: 'row', style: { gap: '8px' } }, h('span', null, '光模块与硬件诊断'), bdg(hwReady ? 'ok' : 'muted', hwReady ? '硬件就绪' : '待检测'))),
        h('div', { class: 'details-body' }, buildOltDiagGrid(olt, opt, ownership, m, false))
      )
    );
  }

  await loadAndRender();
  return wrap;
}
