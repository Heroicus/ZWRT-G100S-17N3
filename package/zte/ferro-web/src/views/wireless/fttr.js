// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 FTTR Sub-ONT (Mini-OLT) View — Real UX3326S Optical DDM, Conflict Resolution, Laser Safety & ONU Registry

import {
  h,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function fmtNum(val, digits = 2, suffix = '') {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return '--';
  return `${Number(val).toFixed(digits)}${suffix}`;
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

function formatLaserState(data, olt, opt) {
  const raw = olt?.['下行激光已开启'] ?? opt?.['激光已开启'] ?? olt?.laser_on ?? data?.laser_on;
  if (raw === true) return { label: '已开启', tone: 'ok', isOn: true };
  if (raw === false) return { label: '已关闭', tone: 'muted', isOn: false };
  return { label: '待检测', tone: 'neutral', isOn: false };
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
  if (/拒绝|阻断|告警|失败|异常|block|rogue|reject/i.test(s)) return 'danger';
  return 'muted';
}

function opticalHealthTone(healthText) {
  const s = String(healthText || '');
  if (/良好|正常|优秀|在线/.test(s)) return 'ok';
  if (/预警|偏低|偏高|注意/.test(s)) return 'warn';
  if (/严重|断纤|过载|故障|流氓|阻断/.test(s)) return 'danger';
  return 'muted';
}

const ACTION_META = {
  start: {
    btnText: '确认启动 OLT',
    btnClass: 'btn btn-primary',
    alertTone: 'info',
    alertTitle: '即将初始化 UX3326S 下行光口并拉起 OLT 控制服务',
    alertBody: '启动后将初始化本地 Mini-OLT 并自动发现已连接的 FTTR 从光猫，请确保下行尾纤连接完好。',
    requireSafetyCheck: false,
    okToast: 'FTTR OLT 启动指令已下发',
  },
  stop: {
    btnText: '确认停止 OLT',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '高风险操作：停止 OLT 将切断全部从光猫网络连接',
    alertBody: '停止后系统会先安全关闭下行激光器再释放硬件资源，所有通过 FTTR 光纤接入的从光猫将立即离线。',
    requireSafetyCheck: false,
    okToast: 'FTTR OLT 停止指令已下发',
  },
  laser_on: {
    btnText: '确认开启下行激光',
    btnClass: 'btn btn-primary',
    alertTone: 'warn',
    alertTitle: '激光安全提示（不可见红外激光）',
    alertBody: '请确认下行 FC/SC 光纤跳线已牢固插入且无裸露光纤端面，严禁用肉眼直视光口端面。',
    requireSafetyCheck: true,
    okToast: '已下发开启下行激光指令',
  },
  laser_off: {
    btnText: '确认立即关闭激光',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '安全保护：立即切断 UX3326S 下行激光发射',
    alertBody: '此操作会立即关闭下行激光输出便于安全拔插光纤与施工维护，关闭期间所有从光猫将暂时断链。',
    requireSafetyCheck: false,
    okToast: '已紧急关闭 FTTR 下行激光',
  },
};

function openOltSafetyModal(ctx, { initialAction, running, laser, txDbm, rxDbm, onDone }) {
  let selectedAction = initialAction;
  const detailHost = h('div', { class: 'stack', style: { gap: '12px' } });
  const safetyChk = h('input', { type: 'checkbox' });
  const confirmBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '确认执行');

  const actionOptions = [
    ['start', '启动 OLT'],
    ['stop', '停止 OLT'],
    ['laser_on', '开启下行激光'],
    ['laser_off', '紧急关闭激光'],
  ];

  const pillNodes = [];
  const pillsWrap = h('div', { class: 'scenario-pills' });

  function syncActionUi() {
    const meta = ACTION_META[selectedAction] || ACTION_META.laser_off;
    for (const { id, btn } of pillNodes) {
      btn.className = `scenario-pill ${id === selectedAction ? 'active' : ''}`.trim();
    }
    safetyChk.checked = false;
    clearEl(detailHost);
    detailHost.appendChild(renderAlert(meta.alertTone, meta.alertTitle, meta.alertBody));

    if (meta.requireSafetyCheck) {
      detailHost.appendChild(
        h(
          'div',
          { class: 'switch-row' },
          h(
            'div',
            { style: { minWidth: 0, flex: '1' } },
            h('div', { style: { fontWeight: 600 } }, '安全二次确认'),
            h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '我已确认下行光纤跳线连接稳固、无裸露端面，允许开启下行激光')
          ),
          safetyChk
        )
      );
    }

    confirmBtn.textContent = meta.btnText;
    confirmBtn.className = meta.btnClass;
    confirmBtn.disabled = Boolean(meta.requireSafetyCheck);
  }

  safetyChk.addEventListener('change', () => {
    const meta = ACTION_META[selectedAction];
    if (meta?.requireSafetyCheck) confirmBtn.disabled = !safetyChk.checked;
  });

  for (const [id, label] of actionOptions) {
    const btn = h(
      'button',
      {
        type: 'button',
        class: 'scenario-pill',
        onClick: () => {
          selectedAction = id;
          syncActionUi();
        },
      },
      label
    );
    pillNodes.push({ id, btn });
    pillsWrap.appendChild(btn);
  }

  confirmBtn.addEventListener('click', async () => {
    const meta = ACTION_META[selectedAction] || ACTION_META.laser_off;
    confirmBtn.disabled = true;
    confirmBtn.textContent = '执行中…';
    try {
      await ctx.api.post('/api/v2/wireless/fttr/laser', {
        action: selectedAction,
        confirm: true,
      });
      ctx.store.closeModal();
      ctx.store.toast(meta.okToast, 'ok');
      if (onDone) await onDone();
    } catch (err) {
      let msg = String(err?.message || err);
      if (err?.code === 'OLT_OWNER_CONFLICT') {
        msg = '检测到其他 OLT 控制服务正在占用光口硬件锁，请先在页面顶部点击「一键解决冲突」';
      } else if (err?.code === 'BOARD_CAPABILITY_UNSUPPORTED') {
        msg = '当前板型未配备 FTTR 下行光口硬件';
      }
      ctx.store.toast(`操作失败：${msg}`, 'danger');
      syncActionUi();
    }
  });

  syncActionUi();

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h(
      'div',
      { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } },
      h('span', { style: { fontSize: '13px', fontWeight: 600, color: 'var(--ink-2)' } }, '选择安全控制动作'),
      pillsWrap
    ),
    h(
      'dl',
      { class: 'kv-list', style: { gridTemplateColumns: 'minmax(108px, 145px) minmax(0, 1fr)' } },
      h('dt', null, '当前 OLT 状态'),
      h('dd', null, renderBadge(running ? 'ok' : 'muted', running ? '运行中' : '已停止')),
      h('dt', null, '下行激光状态'),
      h('dd', null, renderBadge(laser.tone === 'neutral' ? 'muted' : laser.tone, laser.label)),
      h('dt', null, '当前光功率 (TX / RX)'),
      h('dd', { class: 'mono' }, `${fmtNum(txDbm, 2, ' dBm')} / ${fmtNum(rxDbm, 2, ' dBm')}`)
    ),
    detailHost
  );

  ctx.store.openModal(
    'OLT 启停与激光安全控制',
    body,
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      confirmBtn
    )
  );
}

export async function renderFttrTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);

  async function loadAndRender() {
    clearEl(host);
    let data;
    try {
      data = await ctx.api.get('/api/v2/wireless/fttr');
    } catch (err) {
      host.appendChild(renderAlert('danger', '无法读取 FTTR 状态', String(err?.message || err)));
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
          '当前机型未配备 FTTR 光口',
          cap.user_facing_note || '该板型不包含下行 OLT 光模块，无须配置从光猫。'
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
            resolveBtn.textContent = '正在解决冲突…';
            try {
              await ctx.api.post('/api/v2/wireless/fttr/laser', {
                action: 'resolve_conflict',
                confirm: true,
              });
              ctx.store.toast('已清理残留锁并解决 OLT 控制器冲突', 'ok');
              await loadAndRender();
            } catch (err) {
              ctx.store.toast(`解决冲突失败：${err?.message || err}`, 'danger');
              resolveBtn.disabled = isReplay;
              resolveBtn.textContent = '一键解决冲突';
            }
          },
        },
        '一键解决冲突'
      );

      const details = [];
      if (conflictStacks.length) details.push(`涉及控制栈：${conflictStacks.join(' / ')}`);
      if ((ownership.enabled_in_uci || []).length > 1) {
        details.push(`UCI 同时启用：${ownership.enabled_in_uci.join('、')}`);
      }
      if ((ownership.legacy_locks_present || []).length) {
        details.push(`检测到锁目录：${ownership.legacy_locks_present.join('、')}`);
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
              details.length
                ? `${details.join('；')}。点击右侧按钮将清理死残留锁、保留主控服务并停用冲突栈以立即解锁控制入口。`
                : '系统发现多个 OLT 控制栈竞争下行光口硬件锁，点击右侧按钮一键清理冲突并恢复控制。'
            ),
            resolveBtn
          )
        )
      );
    }

    // Unified telemetry extraction supporting both zte-fttrd fused JSON and zwrt-olt JSON
    const hwReady = Boolean(opt['硬件就绪'] ?? olt?.hw_ready);
    const calibrated = Boolean(opt['标定已加载'] ?? olt?.calibrated);
    const initVerified = Boolean(opt['初始化校验通过'] ?? olt?.hw_ready);
    const txDbm = opt['发射光功率dBm'] ?? olt?.olt_tx_dbm;
    const rxDbm = opt['接收光功率dBm'] ?? olt?.olt_rx_dbm;
    const biasMa = opt['偏置电流mA'] ?? olt?.olt_bias_ma;
    const tempC = opt['模块温度C'] ?? olt?.olt_temp_c;
    const vccV = opt['供电电压V'] ?? olt?.olt_vcc_v;
    const rogueAlarm = Boolean(olt?.rogue_alarm || opt['流氓光猫告警']);
    const bipErrors = olt?.bip_errors;

    const laser = formatLaserState(data, olt, opt);
    const running = Boolean(
      olt?.['运行状态'] === 'running' ||
        olt?.running === true ||
        olt?.hw_ready === true ||
        (ownership.holder_alive && Boolean(ownership.active_owner))
    );

    const onus = extractOnuList(data, olt);
    const onlineCnt =
      olt?.['在线从光猫数'] ??
      olt?.online_count ??
      onus.filter((o) => o.online === true || /在线|已桥接|o5/i.test(String(o['状态'] || o.state || ''))).length;
    const totalCnt = olt?.['已登记从光猫总数'] ?? onus.length;
    const bridgedCnt =
      olt?.['已完成桥接下发数'] ??
      onus.filter((o) => o.online === true || /已桥接|o5/i.test(String(o['状态'] || o.state || ''))).length;
    const alarmCnt = olt?.['当前活跃告警数'] ?? (rogueAlarm ? 1 : 0);
    const alarmLevel =
      opt['光衰告警级别'] || (rogueAlarm ? '流氓光猫告警' : hwReady ? '正常' : '待检测');
    const activeStack =
      ownership.active_owner ||
      ownership.owner ||
      olt?.stack ||
      (running ? 'zte-fttrd' : '未占用');

    host.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 155px), 1fr))' } },
        renderStatTile('OLT 运行状态', running ? '运行中' : '已停止', `${olt?.['制式名称'] || 'GPON'} · ${activeStack}`, running ? 'ok' : 'neutral'),
        renderStatTile('下行激光器', laser.label, `光衰状态：${alarmLevel}`, laser.tone),
        renderStatTile('在线 / 登记从光猫', `${onlineCnt} / ${totalCnt}`, `${olt?.['业务模式'] || '通用透传模式'} · 已桥接 ${bridgedCnt} 台`, onlineCnt > 0 ? 'ok' : 'info'),
        renderStatTile(
          '下行发射光功率 (TX)',
          fmtNum(txDbm, 2, ' dBm'),
          rxDbm != null ? `接收 RX ${fmtNum(rxDbm, 2, ' dBm')}` : calibrated ? 'UX3326S 已标定' : 'UX3326S 光模块',
          'info'
        ),
        renderStatTile(
          '光模块温压 / 偏流',
          fmtNum(tempC, 1, ' °C'),
          `${fmtNum(vccV, 2, ' V')} · ${fmtNum(biasMa, 1, ' mA')}`,
          'neutral'
        )
      )
    );

    const ctrlHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h(
        'div',
        { class: 'row', style: { gap: '8px', flex: '1 1 200px', minWidth: 0 } },
        h('h3', { style: { wordBreak: 'break-word' } }, 'FTTR 光模块诊断与激光安全控制'),
        renderBadge(hwReady ? 'ok' : 'muted', hwReady ? '硬件就绪' : '硬件待就绪'),
        renderBadge(laser.tone === 'neutral' ? 'muted' : laser.tone, `激光：${laser.label}`),
        rogueAlarm ? renderBadge('danger', '流氓光猫告警') : null
      ),
      h(
        'div',
        { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新状态'),
        h(
          'button',
          {
            type: 'button',
            class: `btn btn-sm ${running ? 'btn-danger' : 'btn-primary'}`,
            disabled: isReplay || (!running && Boolean(ownership.has_conflict)),
            onClick: () =>
              openOltSafetyModal(ctx, {
                initialAction: running ? 'stop' : 'start',
                running,
                laser,
                txDbm,
                rxDbm,
                onDone: loadAndRender,
              }),
          },
          running ? '停止 OLT' : '启动 OLT'
        ),
        h(
          'button',
          {
            type: 'button',
            class: `btn btn-sm ${laser.isOn ? 'btn-danger' : ''}`.trim(),
            disabled: isReplay || (!laser.isOn && Boolean(ownership.has_conflict)),
            onClick: () =>
              openOltSafetyModal(ctx, {
                initialAction: laser.isOn ? 'laser_off' : 'laser_on',
                running,
                laser,
                txDbm,
                rxDbm,
                onDone: loadAndRender,
              }),
          },
          laser.isOn ? '紧急关闭激光' : '激光安全控制'
        )
      )
    );

    const kvStyle = { gridTemplateColumns: 'minmax(108px, 145px) minmax(0, 1fr)' };
    const diagGrid = h(
      'div',
      { class: 'grid-2' },
      h(
        'dl',
        { class: 'kv-list', style: kvStyle },
        h('dt', null, '光模块型号'),
        h('dd', { class: 'mono' }, opt['光模块型号'] || 'UX3326S'),
        h('dt', null, '下行发射光功率 (TX)'),
        h('dd', { class: 'mono' }, fmtNum(txDbm, 2, ' dBm')),
        h('dt', null, '上行接收光功率 (RX)'),
        h('dd', { class: 'mono' }, fmtNum(rxDbm, 2, ' dBm')),
        h('dt', null, '激光偏置电流'),
        h('dd', { class: 'mono' }, fmtNum(biasMa, 1, ' mA')),
        h('dt', null, '供电电压 / 模块温度'),
        h('dd', { class: 'mono' }, `${fmtNum(vccV, 2, ' V')} · ${fmtNum(tempC, 1, ' °C')}`),
        h('dt', null, '光衰与流氓告警'),
        h('dd', null, renderBadge(opticalHealthTone(alarmLevel), alarmLevel))
      ),
      h(
        'dl',
        { class: 'kv-list', style: kvStyle },
        h('dt', null, 'PON 制式 / 光口'),
        h('dd', null, `${olt?.['制式名称'] || 'GPON'}${olt?.['光口号'] != null ? ` · 光口 ${olt['光口号']}` : ''}`),
        h('dt', null, '业务承载模式'),
        h('dd', null, olt?.['业务模式'] || '通用透传模式'),
        h('dt', null, '硬件标定与校验'),
        h('dd', null, `${calibrated ? '已标定' : '待标定'} · ${initVerified ? '校验通过' : '待初始化'}`),
        h('dt', null, 'BIP 误码 / 告警'),
        h(
          'dd',
          { class: 'row', style: { gap: '6px' } },
          bipErrors != null ? h('span', { class: 'mono' }, `BIP ${Number(bipErrors).toLocaleString()}`) : null,
          renderBadge(alarmCnt > 0 ? 'warn' : 'ok', `${alarmCnt} 条告警`)
        ),
        h('dt', null, '从光猫横向隔离'),
        h('dd', null, olt?.['客户端横向隔离'] ? '已开启' : '未开启'),
        h('dt', null, '光口独占控制者'),
        h(
          'dd',
          { class: 'mono' },
          `${activeStack}${ownership.holder_pid && ownership.holder_alive ? ` (PID ${ownership.holder_pid})` : ''}`
        )
      )
    );

    host.appendChild(renderCard(ctrlHead, diagGrid));

    const onuHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '8px' } },
      h('h3', null, `从光猫登记表 (${totalCnt})`),
      h(
        'div',
        { class: 'row', style: { gap: '6px' } },
        renderBadge(onlineCnt > 0 ? 'ok' : 'muted', `在线 ${onlineCnt}`),
        renderBadge('info', `已桥接 ${bridgedCnt}`),
        alarmCnt > 0 ? renderBadge('warn', `告警 ${alarmCnt}`) : null
      )
    );

    let onuBody;
    if (onus.length > 0) {
      onuBody = renderDataTable(
        [
          {
            key: '编号',
            label: 'ONU 编号',
            mono: true,
            render: (r) => `#${r['编号'] ?? r.onu_id ?? '--'}`,
          },
          {
            key: '序列号',
            label: '序列号 / 型号',
            render: (r) => {
              const sn = r['序列号'] || r.sn || r.serial || '--';
              const subParts = [
                r.alias && r.alias !== sn ? r.alias : '',
                r.model || '',
                r['厂商识别码'] || r.vendor_oui || '',
                r.loid ? `LOID ${r.loid}` : '',
              ].filter(Boolean);
              return h(
                'div',
                null,
                h('div', { class: 'mono', style: { fontWeight: 620 } }, sn),
                subParts.length
                  ? h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, subParts.join(' · '))
                  : null
              );
            },
          },
          {
            key: '状态',
            label: '注册状态',
            render: (r) => {
              const st =
                r['状态'] ||
                (r.blocked ? '已阻断' : r.state || (r.online === true ? '在线' : r.online === false ? '离线' : '已登记'));
              return renderBadge(onuStatusTone(st, r), st);
            },
          },
          {
            key: '接收光功率dBm',
            label: '光功率 (RX / TX)',
            mono: true,
            render: (r) => {
              const rx = r['接收光功率dBm'] ?? r.onu_rx_dbm ?? r.olt_rx_dbm;
              const tx = r['发射光功率dBm'] ?? r.onu_tx_dbm;
              return `${fmtNum(rx, 2, ' dBm')} / ${fmtNum(tx, 2, ' dBm')}`;
            },
          },
          {
            key: '模块温度C',
            label: '温流 / 距纤时长',
            mono: true,
            render: (r) => {
              if (r['模块温度C'] != null || r['偏置电流mA'] != null) {
                return `${fmtNum(r['模块温度C'], 1, ' °C')} · ${fmtNum(r['偏置电流mA'], 1, ' mA')}`;
              }
              const parts = [];
              if (r.distance_m != null) parts.push(`${fmtNum(r.distance_m, 0, ' m')}`);
              if (r.uptime_s != null && Number(r.uptime_s) > 0) parts.push(fmtDuration(r.uptime_s));
              return parts.join(' · ') || '--';
            },
          },
          {
            key: '光链路健康',
            label: '光链路健康',
            render: (r) => {
              const hText =
                r['光链路健康'] ||
                (r.blocked ? '已阻断' : r.online === true ? '在线正常' : r.online === false ? '离线' : '待检测');
              const drift = r['相对基线光衰dB'];
              return h(
                'div',
                { class: 'row', style: { gap: '6px' } },
                renderBadge(opticalHealthTone(hText), hText),
                drift != null ? h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `${Number(drift).toFixed(2)} dB`) : null
              );
            },
          },
          {
            key: '分配通道ID',
            label: '通道 / 桥接口',
            mono: true,
            render: (r) => {
              const alloc = r['分配通道ID'] != null ? `Alloc ${r['分配通道ID']}` : '';
              const gemVal = r['业务GEM通道'] ?? r.data_gem;
              const gem = gemVal != null ? `GEM ${gemVal}` : '';
              let uni = r['已桥接网口数'] != null ? `${r['已桥接网口数']} 网口` : '';
              if (!uni && Array.isArray(r.unis) && r.unis.length) {
                const upUnis = r.unis.filter((u) => u.link).length;
                uni = `${upUnis}/${r.unis.length} 网口`;
              }
              const vlan = r['隔离VLAN'] != null ? `VLAN ${r['隔离VLAN']}` : '';
              return [alloc, gem, uni, vlan].filter(Boolean).join(' · ') || '--';
            },
          },
        ],
        onus
      );
    } else if (totalCnt > 0) {
      onuBody = renderAlert(
        'info',
        `已登记 ${totalCnt} 台从光猫（当前在线 ${onlineCnt} 台，已完成桥接 ${bridgedCnt} 台）`,
        '实时状态摘要已检测到已登记从光猫，当前接口快照未返回逐台明细列表，可稍后点击「刷新状态」重试。'
      );
    } else {
      onuBody = renderDataTable(
        [
          { key: '编号', label: 'ONU 编号' },
          { key: '序列号', label: '序列号 / 型号' },
          { key: '状态', label: '注册状态' },
          { key: '光功率', label: '光功率 (RX / TX)' },
          { key: '光链路健康', label: '光链路健康' },
          { key: '通道', label: '通道 / 桥接口' },
        ],
        [],
        running
          ? 'OLT 正在运行中，当前暂未检测到从光猫上线登记，请检查下行分光器与房间从光猫光纤连接。'
          : 'FTTR OLT 当前处于停止状态，点击上方「启动 OLT」后将自动发现并登记接入的从光猫。'
      );
    }

    host.appendChild(renderCard(onuHead, onuBody));
  }

  await loadAndRender();
  return wrap;
}
