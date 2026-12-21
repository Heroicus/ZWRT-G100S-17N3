// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 FTTR Sub-ONT (Mini-OLT) View — Optical Gauge Hero, Mandatory Eye-Safety Guard & Live ONU Drawer

import {
  h,
  clearEl,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderSwitchRow,
} from '../../lib/ui-kit.js';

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
  if (raw === true) return { label: '激光已开启', tone: 'ok', isOn: true, known: true };
  if (raw === false) return { label: '激光已关闭', tone: 'muted', isOn: false, known: true };
  return { label: '状态未知', tone: 'warn', isOn: false, known: false };
}

function resolveRunningState(olt, ownership) {
  const rawRun = String(olt?.['运行状态'] || '').toLowerCase();
  if (rawRun === 'failed' || rawRun === 'error' || olt?.['故障状态'] === true) {
    return { running: false, failed: true, label: '运行异常', tone: 'danger' };
  }
  if (rawRun === 'running' || olt?.running === true) {
    return { running: true, failed: false, label: '运行中', tone: 'ok' };
  }
  if (rawRun === 'stopped' || olt?.running === false) {
    return { running: false, failed: false, label: '已停止', tone: 'muted' };
  }
  if (ownership?.holder_alive && ownership?.active_owner) {
    return { running: true, failed: false, label: '服务在线', tone: 'info' };
  }
  return { running: false, failed: false, label: '已停止', tone: 'muted' };
}

function collectConflictStacks(ownership) {
  const set = new Set();
  if (ownership?.active_owner) set.add(String(ownership.active_owner));
  for (const s of ownership?.enabled_in_uci || []) if (s) set.add(String(s));
  for (const s of ownership?.legacy_locks_present || []) if (s) set.add(String(s));
  return [...set];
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

function buildOpticalGauge(rxDbm, txDbm) {
  const rxNum = rxDbm !== null && rxDbm !== undefined && !Number.isNaN(Number(rxDbm)) ? Number(rxDbm) : null;
  const pct = rxNum != null ? Math.max(0, Math.min(100, ((rxNum - -32) / (-5 - -32)) * 100)) : null;
  const rxQuality =
    rxNum == null
      ? { label: '无上行回光 / 未接从光猫', tone: 'muted' }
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
          h('div', { class: 'mono', style: { fontSize: '20px', fontWeight: 700, color: 'var(--blue)' } }, fmtNum(rxDbm, 2, ' dBm'))
        )
      ),
      renderBadge(rxQuality.tone, rxQuality.label)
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
    title: '启动 FTTR OLT 并开启下行激光',
    btnText: '确认启动并开启激光',
    btnClass: 'btn btn-primary',
    alertTone: 'warn',
    alertTitle: '不可见红外激光安全确认（Class 1M / 1490nm）',
    alertBody:
      '启动 OLT 服务将自动点亮 UX3326S 下行光口激光并发现从光猫。请先确认尾纤已牢固插入、无裸露光纤端面，严禁肉眼直视光口。',
    requireEyeCheck: true,
    okToast: 'FTTR OLT 已启动，正在发现从光猫',
  },
  laser_on: {
    title: '开启 FTTR 下行激光',
    btnText: '确认开启下行激光',
    btnClass: 'btn btn-primary',
    alertTone: 'warn',
    alertTitle: '不可见红外激光安全确认（1490nm）',
    alertBody:
      '即将通过热控指令开启下行光口激光发射，请确保 FC/SC 光纤跳线连接牢固且无裸露端面，切勿直视光口。',
    requireEyeCheck: true,
    okToast: '已开启 FTTR 下行激光',
  },
  laser_off: {
    title: '紧急关闭 FTTR 下行激光',
    btnText: '立即关闭激光',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '安全维护：立即切断下行激光（保留 OLT 遥测监控）',
    alertBody:
      '关闭下行激光后可安全插拔尾纤，期间所有通过光纤接入的从光猫将暂时断链；OLT 守护进程与温压监控将保持在线。',
    requireEyeCheck: false,
    okToast: '已确认关闭 FTTR 下行激光',
  },
  stop: {
    title: '停止 FTTR OLT 服务',
    btnText: '确认停止 OLT',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '将关闭激光并停止 OLT 主控服务（开机不再自启）',
    alertBody:
      '停止后系统会先安全关闭下行激光器再释放硬件资源，全部 FTTR 从光猫将离线。如仅为临时插拔光纤，建议使用「紧急关闭激光」。',
    requireEyeCheck: false,
    okToast: '已停止 FTTR OLT 服务',
  },
};

function openSafetyConfirmModal(ctx, { action, runState, laser, txDbm, rxDbm, onDone }) {
  const cfg = ACTION_CONFIG[action];
  if (!cfg) return;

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
    renderAlert(cfg.alertTone, cfg.alertTitle, cfg.alertBody),
    h(
      'dl',
      { class: 'kv-list', style: { gridTemplateColumns: 'minmax(108px, 145px) minmax(0, 1fr)' } },
      h('dt', null, '当前 OLT 状态'),
      h('dd', null, renderBadge(runState.tone, runState.label)),
      h('dt', null, '下行激光状态'),
      h('dd', null, renderBadge(laser.tone, laser.label)),
      h('dt', null, '实测光功率 (TX / RX)'),
      h('dd', { class: 'mono' }, `${fmtNum(txDbm, 2, ' dBm')} / ${fmtNum(rxDbm, 2, ' dBm')}`)
    ),
    cfg.requireEyeCheck
      ? renderSwitchRow(
          '安全护眼二次确认',
          '我已确认下行光纤跳线连接稳固、无裸露端面，允许发射不可见红外激光',
          eyeChk
        )
      : null
  );

  ctx.store.openModal(
    cfg.title,
    body,
    h(
      'div',
      { class: 'row', style: { gap: '8px' } },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      confirmBtn
    )
  );
}

function openOnuDrawer(ctx, row) {
  const sn = row['序列号'] || row.sn || row.serial || '--';
  const title = row.alias && row.alias !== sn ? `${row.alias}` : `从光猫 #${row['编号'] ?? row.onu_id ?? '--'}`;
  const st =
    row['状态'] ||
    (row.blocked ? '已阻断' : row.state || (row.online === true ? '在线' : row.online === false ? '离线' : '已登记'));
  const onuRx = row['接收光功率dBm'] ?? row.onu_rx_dbm;
  const onuTx = row['发射光功率dBm'] ?? row.onu_tx_dbm;
  const oltRx = row.olt_rx_dbm;

  const uniList = Array.isArray(row.unis) ? row.unis : [];
  const kvStyle = { gridTemplateColumns: 'minmax(112px, 150px) minmax(0, 1fr)' };

  const content = h(
    'div',
    { class: 'stack', style: { gap: '16px' } },
    h(
      'div',
      { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
      renderBadge(onuStatusTone(st, row), st),
      row.model ? renderBadge('muted', row.model) : null,
      row['光链路健康'] ? renderBadge(opticalHealthTone(row['光链路健康']), row['光链路健康']) : null
    ),
    h(
      'dl',
      { class: 'kv-list', style: kvStyle },
      h('dt', null, 'ONU 编号'),
      h('dd', { class: 'mono' }, `#${row['编号'] ?? row.onu_id ?? '--'}`),
      h('dt', null, '序列号 (SN)'),
      h('dd', { class: 'mono' }, sn),
      h('dt', null, '厂商 / 型号'),
      h('dd', null, [row['厂商识别码'] || row.vendor_oui, row.model].filter(Boolean).join(' · ') || '--'),
      row.loid ? h('dt', null, 'LOID') : null,
      row.loid ? h('dd', { class: 'mono' }, row.loid) : null,
      h('dt', null, '从光猫接收光功率'),
      h('dd', { class: 'mono' }, fmtNum(onuRx, 2, ' dBm')),
      h('dt', null, '从光猫发射光功率'),
      h('dd', { class: 'mono' }, fmtNum(onuTx, 2, ' dBm')),
      h('dt', null, '主光口收到回光 (OLT RX)'),
      h('dd', { class: 'mono' }, fmtNum(oltRx, 2, ' dBm')),
      h('dt', null, '光纤测距 / 在线时长'),
      h(
        'dd',
        { class: 'mono' },
        [
          row.distance_m != null ? `${fmtNum(row.distance_m, 0, ' m')}` : '',
          row.uptime_s != null && Number(row.uptime_s) > 0 ? fmtDuration(row.uptime_s) : '',
        ]
          .filter(Boolean)
          .join(' · ') || '--'
      ),
      h('dt', null, '业务通道 (Alloc / GEM)'),
      h(
        'dd',
        { class: 'mono' },
        [
          row['分配通道ID'] != null ? `Alloc ${row['分配通道ID']}` : '',
          (row['业务GEM通道'] ?? row.data_gem) != null ? `GEM ${row['业务GEM通道'] ?? row.data_gem}` : '',
          row['隔离VLAN'] != null ? `VLAN ${row['隔离VLAN']}` : '',
        ]
          .filter(Boolean)
          .join(' · ') || '--'
      )
    ),
    uniList.length
      ? h(
          'div',
          { class: 'stack', style: { gap: '8px' } },
          h('strong', { style: { fontSize: '13.5px' } }, `从光猫以太网口 (${uniList.length})`),
          renderDataTable(
            [
              { key: 'port', label: '端口', mono: true, render: (u) => `LAN ${u.port ?? '--'}` },
              {
                key: 'link',
                label: '链路',
                render: (u) => renderBadge(u.link ? 'ok' : 'muted', u.link ? '已连接' : '空闲'),
              },
              {
                key: 'speed_mbps',
                label: '速率 / 上限',
                mono: true,
                render: (u) => {
                  const cur = Number(u.speed_mbps || 0);
                  const max = Number(u.max_speed_mbps || 0);
                  const fmtS = (v) => (v >= 1000 ? `${+(v / 1000).toFixed(1)}G` : v > 0 ? `${v}M` : '--');
                  return `${u.link ? fmtS(cur) : '--'} / ${fmtS(max)}`;
                },
              },
              { key: 'vlan_id', label: 'VLAN', mono: true, render: (u) => (u.vlan_id ? String(u.vlan_id) : '--') },
            ],
            uniList
          )
        )
      : null
  );

  ctx.store.openDrawer(title, content, { subtitle: `SN ${sn}`, wide: true });
}

export async function renderFttrTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);

  async function loadAndRender() {
    clearEl(host);
    let data;
    try {
      data = await ctx.api.get('/api/wireless/fttr');
    } catch (err) {
      host.appendChild(
        renderAlert(
          'danger',
          '无法读取 FTTR 状态',
          h(
            'div',
            { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } },
            h('span', null, String(err?.message || err)),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '重试')
          )
        )
      );
      return;
    }

    const cap = data.capabilities || {};
    const ownership = data.ownership || {};
    const olt = data.olt_live || null;
    const opt = olt?.['光模块'] || {};
    const isReplay = Boolean(
      ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
    );

    if (!cap.supported) {
      host.appendChild(
        renderAlert(
          'info',
          '当前机型未启用或未配备 FTTR 下行光口',
          cap.user_facing_note || '当前硬件能力检测显示不含可用下行 Mini-OLT 光模块，无需配置从光猫。'
        )
      );
      return;
    }

    const conflictStacks = collectConflictStacks(ownership);
    if (ownership.has_conflict) {
      const resolveBtn = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-sm btn-primary',
          disabled: isReplay,
          onClick: async () => {
            resolveBtn.disabled = true;
            resolveBtn.textContent = '清理冲突中…';
            try {
              const res = await ctx.api.post(
                '/api/wireless/fttr/laser',
                { action: 'resolve_conflict', confirm: true },
                { timeoutMs: 60000 }
              );
              assertBackendOk(res, '解决控制器冲突失败');
              if (res?.resolved === false) {
                ctx.store.toast(
                  res?.message || '仍有存活竞争进程占用光口锁，请检查冲突控制栈后重试',
                  'warn',
                  5000
                );
              } else {
                ctx.store.toast('已清理残留锁并保留唯一 OLT 控制器', 'ok');
              }
              await loadAndRender();
            } catch (err) {
              ctx.store.toast(`解决冲突失败：${err?.message || err}`, 'danger');
              resolveBtn.disabled = isReplay;
              resolveBtn.textContent = '解决控制器冲突';
            }
          },
        },
        '解决控制器冲突'
      );

      const details = [];
      if (conflictStacks.length) details.push(`竞争栈：${conflictStacks.join(' / ')}`);
      if ((ownership.enabled_in_uci || []).length > 1) {
        details.push(`UCI 同时启用：${ownership.enabled_in_uci.join('、')}`);
      }
      if ((ownership.legacy_locks_present || []).length) {
        details.push(`锁目录：${ownership.legacy_locks_present.join('、')}`);
      }

      host.appendChild(
        renderAlert(
          'danger',
          '检测到 FTTR 光口控制器占用冲突',
          h(
            'div',
            { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', marginTop: '6px' } },
            h(
              'div',
              { style: { flex: '1 1 240px', minWidth: 0 } },
              `${details.length ? `${details.join('；')}。` : ''}点击右侧按钮将停止冲突控制器（zwrt-olt / zte-miniolt）、清理残留锁并保留 zte-fttrd 为唯一主控。`
            ),
            resolveBtn
          )
        )
      );
    }

    const hwReady = olt ? Boolean(opt['硬件就绪'] ?? olt.hw_ready) : false;
    const calibrated = olt ? Boolean(opt['标定已加载'] ?? olt.calibrated) : false;
    const txDbm = opt['发射光功率dBm'] ?? olt?.olt_tx_dbm ?? null;
    const rxDbm = opt['接收光功率dBm'] ?? olt?.olt_rx_dbm ?? null;
    const biasMa = opt['偏置电流mA'] ?? olt?.olt_bias_ma ?? null;
    const tempC = opt['模块温度C'] ?? olt?.olt_temp_c ?? null;
    const vccV = opt['供电电压V'] ?? olt?.olt_vcc_v ?? null;
    const rogueAlarm = Boolean(olt?.rogue_alarm || opt['流氓光猫告警']);
    const bipErrors = olt?.bip_errors ?? null;

    const laser = resolveLaserState(data, olt, opt);
    const runState = resolveRunningState(olt, ownership);
    const onus = extractOnuList(data, olt);
    const onlineCnt =
      olt?.['在线从光猫数'] ??
      olt?.online_count ??
      onus.filter((o) => o.online === true || /在线|已桥接|o5/i.test(String(o['状态'] || o.state || ''))).length;
    const totalCnt = olt?.['已登记从光猫总数'] ?? onus.length;
    const activeStack =
      ownership.active_owner || ownership.owner || olt?.controller || olt?.stack || '未占用';

    // Layer 1: Unified Optical Hero Card (replaces redundant 5 KPI + 12 KV duplication)
    const primaryAction = laser.isOn
      ? h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm btn-danger',
            disabled: isReplay,
            onClick: () =>
              openSafetyConfirmModal(ctx, {
                action: 'laser_off',
                runState,
                laser,
                txDbm,
                rxDbm,
                onDone: loadAndRender,
              }),
          },
          '紧急关闭激光'
        )
      : runState.running
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              disabled: isReplay || Boolean(ownership.has_conflict),
              onClick: () =>
                openSafetyConfirmModal(ctx, {
                  action: 'laser_on',
                  runState,
                  laser,
                  txDbm,
                  rxDbm,
                  onDone: loadAndRender,
                }),
            },
            '开启下行激光'
          )
        : h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              disabled: isReplay || Boolean(ownership.has_conflict),
              onClick: () =>
                openSafetyConfirmModal(ctx, {
                  action: 'start',
                  runState,
                  laser,
                  txDbm,
                  rxDbm,
                  onDone: loadAndRender,
                }),
            },
            '启动 OLT'
          );

    const heroHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        h('h3', null, 'FTTR 光网络（下行 Mini-OLT）'),
        renderBadge(
          rogueAlarm ? 'danger' : runState.tone,
          h(
            'span',
            { class: 'row', style: { gap: '6px' } },
            dot(rogueAlarm ? 'danger' : runState.tone === 'ok' ? 'ok' : runState.tone === 'danger' ? 'danger' : ''),
            rogueAlarm ? '流氓光猫告警' : `${runState.label} · ${laser.label}`
          )
        )
      ),
      primaryAction
    );

    const heroBody = h(
      'div',
      { class: 'stack', style: { gap: '14px' } },
      h(
        'div',
        { class: 'spread', style: { gap: '18px', flexWrap: 'wrap', alignItems: 'center' } },
        buildOpticalGauge(rxDbm, txDbm),
        h(
          'div',
          {
            class: 'rf-band-col',
            style: { flex: '1 1 240px', maxWidth: '340px' },
          },
          h(
            'div',
            { class: 'spread' },
            h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '在线 / 已登记从光猫'),
            h('strong', { class: 'mono', style: { fontSize: '14px' } }, `${onlineCnt} / ${totalCnt} 台`)
          ),
          h(
            'div',
            { class: 'spread' },
            h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '光模块温压与偏流'),
            h(
              'span',
              { class: 'mono', style: { fontSize: '12.5px' } },
              `${fmtNum(tempC, 1, '°C')} · ${fmtNum(vccV, 2, 'V')} · ${fmtNum(biasMa, 1, 'mA')}`
            )
          ),
          h(
            'div',
            { class: 'row', style: { gap: '8px', flexWrap: 'wrap', paddingTop: '4px' } },
            h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新状态'),
            runState.running
              ? h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm',
                    disabled: isReplay,
                    onClick: () =>
                      openSafetyConfirmModal(ctx, {
                        action: 'stop',
                        runState,
                        laser,
                        txDbm,
                        rxDbm,
                        onDone: loadAndRender,
                      }),
                  },
                  '停止 OLT 服务'
                )
              : null
          )
        )
      )
    );

    host.appendChild(renderCard(heroHead, heroBody));

    // Layer 2: Primary Sub-ONT Registry Table
    const rescanBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        disabled: isReplay || !runState.running,
        onClick: async () => {
          rescanBtn.disabled = true;
          rescanBtn.textContent = '扫描中…';
          try {
            const res = await ctx.api.post(
              '/api/wireless/fttr/laser',
              { action: 'rescan', confirm: true },
              { timeoutMs: 60000 }
            );
            assertBackendOk(res, '触发从光猫发现失败');
            ctx.store.toast('已下发从光猫重新发现扫描', 'ok');
            await loadAndRender();
          } catch (err) {
            ctx.store.toast(`扫描失败：${err?.message || err}`, 'danger');
            rescanBtn.disabled = isReplay || !runState.running;
            rescanBtn.textContent = '重新发现从光猫';
          }
        },
      },
      '重新发现从光猫'
    );

    const onuHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        h('h3', null, `从光猫列表 (${totalCnt})`),
        renderBadge(onlineCnt > 0 ? 'ok' : 'muted', `${onlineCnt} 在线`)
      ),
      rescanBtn
    );

    let onuBody;
    if (onus.length > 0) {
      onuBody = renderDataTable(
        [
          {
            key: '序列号',
            label: '从光猫 / 型号',
            render: (r) => {
              const sn = r['序列号'] || r.sn || r.serial || '--';
              const title = r.alias && r.alias !== sn ? r.alias : `#${r['编号'] ?? r.onu_id ?? '--'} · ${sn}`;
              const sub = [r.model, r.alias && r.alias !== sn ? sn : ''].filter(Boolean).join(' · ');
              return h(
                'div',
                null,
                h('div', { style: { fontWeight: 600 } }, title),
                sub ? h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, sub) : null
              );
            },
          },
          {
            key: '状态',
            label: '状态',
            render: (r) => {
              const st =
                r['状态'] ||
                (r.blocked ? '已阻断' : r.state || (r.online === true ? '在线' : r.online === false ? '离线' : '已登记'));
              return renderBadge(onuStatusTone(st, r), st);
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
                { class: 'row', style: { gap: '6px' } },
                h('span', null, `${fmtNum(rx, 2, ' dBm')} / ${fmtNum(tx, 2, ' dBm')}`),
                health ? renderBadge(opticalHealthTone(health), health) : null
              );
            },
          },
          {
            key: 'unis',
            label: '网口 / 在线时长',
            mono: true,
            render: (r) => {
              const parts = [];
              if (Array.isArray(r.unis) && r.unis.length) {
                const upUnis = r.unis.filter((u) => u.link).length;
                parts.push(`${upUnis}/${r.unis.length} 网口`);
              } else if (r['已桥接网口数'] != null) {
                parts.push(`${r['已桥接网口数']} 网口`);
              }
              if (r.uptime_s != null && Number(r.uptime_s) > 0) parts.push(fmtDuration(r.uptime_s));
              else if (r.distance_m != null) parts.push(`${fmtNum(r.distance_m, 0, ' m')}`);
              return parts.join(' · ') || '--';
            },
          },
          {
            key: 'actions',
            label: '操作',
            align: 'right',
            render: (r) =>
              h(
                'button',
                { type: 'button', class: 'btn btn-sm', onClick: () => openOnuDrawer(ctx, r) },
                '详情'
              ),
          },
        ],
        onus
      );
    } else if (totalCnt > 0) {
      onuBody = renderAlert(
        'info',
        `已登记 ${totalCnt} 台从光猫（当前在线 ${onlineCnt} 台）`,
        '实时快照未附带逐台明细列表，请点击「刷新状态」重试。'
      );
    } else {
      onuBody = h(
        'div',
        { class: 'empty-box' },
        runState.running
          ? 'OLT 运行中，暂未发现从光猫上线；请检查下行分光器与房间尾纤连接，或点击「重新发现从光猫」。'
          : 'FTTR OLT 当前未运行，点击上方「启动 OLT」后将自动发现接入的从光猫。'
      );
    }

    host.appendChild(renderCard(onuHead, onuBody));

    // Layer 3: Collapsed Hardware & Laser Guard Diagnostics
    const kvStyle = { gridTemplateColumns: 'minmax(118px, 158px) minmax(0, 1fr)' };
    host.appendChild(
      h(
        'details',
        { class: 'details-card' },
        h(
          'summary',
          null,
          h(
            'span',
            { class: 'row', style: { gap: '8px' } },
            h('span', null, '光模块与硬件诊断'),
            renderBadge(hwReady ? 'ok' : 'muted', hwReady ? '硬件就绪' : '待检测')
          )
        ),
        h(
          'div',
          { class: 'details-body' },
          h(
            'div',
            { class: 'grid-2' },
            h(
              'dl',
              { class: 'kv-list', style: kvStyle },
              h('dt', null, '光模块型号'),
              h('dd', { class: 'mono' }, opt['光模块型号'] || '--'),
              h('dt', null, 'PON 制式 / 光口'),
              h('dd', null, olt?.['制式名称'] ? `${olt['制式名称']}${olt['光口号'] != null ? ` · 光口 ${olt['光口号']}` : ''}` : '--'),
              h('dt', null, '标定状态'),
              h('dd', null, olt ? (calibrated ? '已标定' : '未标定') : '--'),
              h('dt', null, 'BIP 误码累计'),
              h('dd', { class: 'mono' }, bipErrors != null ? Number(bipErrors).toLocaleString() : '--')
            ),
            h(
              'dl',
              { class: 'kv-list', style: kvStyle },
              h('dt', null, '独占控制服务'),
              h(
                'dd',
                { class: 'mono' },
                `${activeStack}${ownership.holder_pid && ownership.holder_alive ? ` (PID ${ownership.holder_pid})` : ''}`
              ),
              h('dt', null, '激光租约保护'),
              h(
                'dd',
                { class: 'mono' },
                olt?.laser_guard
                  ? `${olt.laser_guard}${olt.laser_lease_ms ? ` (${olt.laser_lease_ms}ms)` : ''}`
                  : '硬件看门狗护航'
              ),
              h('dt', null, '激光强制切断次数'),
              h('dd', { class: 'mono' }, olt?.laser_forced_off != null ? String(olt.laser_forced_off) : '--'),
              h('dt', null, '承载业务模式'),
              h('dd', null, olt?.['业务模式'] || '--')
            )
          )
        )
      )
    );
  }

  await loadAndRender();
  return wrap;
}
