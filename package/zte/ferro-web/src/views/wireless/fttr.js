// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 FTTR Sub-ONT (Mini-OLT) View — Real UX3326S Optical DDM, Laser Safety Control & ONU Registry

import {
  h,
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
    data?.onus,
    olt?.onus,
  ];
  for (const c of candidates) {
    if (Array.isArray(c)) return c;
  }
  return [];
}

function formatLaserState(olt, opt) {
  const raw = olt?.['下行激光已开启'] ?? opt?.['激光已开启'];
  if (raw === true) return { label: '已开启', tone: 'ok', isOn: true };
  if (raw === false) return { label: '已关闭', tone: 'muted', isOn: false };
  return { label: '待检测', tone: 'neutral', isOn: false };
}

function onuStatusTone(statusText) {
  const s = String(statusText || '');
  if (/已桥接|在线|运行|正常/.test(s)) return 'ok';
  if (/认证|发现|测距|下发/.test(s)) return 'info';
  if (/拒绝|告警|失败|异常/.test(s)) return 'danger';
  return 'muted';
}

function opticalHealthTone(healthText) {
  const s = String(healthText || '');
  if (/良好|正常|优秀/.test(s)) return 'ok';
  if (/预警|偏低|偏高|注意/.test(s)) return 'warn';
  if (/严重|断纤|过载|故障/.test(s)) return 'danger';
  return 'muted';
}

const ACTION_META = {
  start: {
    title: '启动 FTTR OLT 服务',
    btnText: '确认启动 OLT',
    btnClass: 'btn btn-primary',
    alertTone: 'info',
    alertTitle: '即将初始化 UX3326S 下行光口并拉起 OLT 控制服务',
    alertBody: '启动后将初始化本地 Mini-OLT 并自动发现已连接的 FTTR 从光猫。请确保下行光口尾纤连接完好。',
    requireSafetyCheck: false,
    okToast: 'FTTR OLT 启动指令已下发',
  },
  stop: {
    title: '停止 FTTR OLT 服务',
    btnText: '确认停止 OLT',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '高风险操作：停止 OLT 将切断全部从光猫网络连接',
    alertBody: '停止后系统会先安全关闭下行激光器再释放硬件资源，所有通过 FTTR 光纤接入的房间从光猫将立即离线。',
    requireSafetyCheck: false,
    okToast: 'FTTR OLT 停止指令已下发',
  },
  laser_on: {
    title: '开启下行激光发射器',
    btnText: '确认开启下行激光',
    btnClass: 'btn btn-primary',
    alertTone: 'warn',
    alertTitle: '激光安全提示（不可见红外激光）',
    alertBody: '请务必确认下行 FC/SC 光纤跳线已牢固插入且无裸露光纤端面，严禁用肉眼直视光口端面，以免造成不可逆视力损伤。',
    requireSafetyCheck: true,
    okToast: '已下发开启下行激光指令',
  },
  laser_off: {
    title: '紧急关闭下行激光发射器',
    btnText: '确认立即关闭激光',
    btnClass: 'btn btn-danger',
    alertTone: 'danger',
    alertTitle: '安全保护：立即切断 UX3326S 下行激光发射',
    alertBody: '此操作会绕过等待期立即关闭下行激光输出，便于安全拔插光纤与施工维护；关闭期间所有从光猫将暂时断链。',
    requireSafetyCheck: false,
    okToast: '已紧急关闭 FTTR 下行激光',
  },
};

function openOltSafetyModal(ctx, { initialAction, running, laser, opt, onDone }) {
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
            null,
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
    if (meta?.requireSafetyCheck) {
      confirmBtn.disabled = !safetyChk.checked;
    }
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
        msg = '检测到其他 OLT 控制服务正在占用光口硬件锁，已安全拦截本次操作';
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
      { class: 'spread' },
      h('span', { style: { fontSize: '13px', fontWeight: 600, color: 'var(--ink-2)' } }, '选择安全控制动作'),
      pillsWrap
    ),
    h(
      'dl',
      { class: 'kv-list' },
      h('dt', null, '当前 OLT 状态'),
      h('dd', null, renderBadge(running ? 'ok' : 'muted', running ? '运行中' : '已停止')),
      h('dt', null, '下行激光状态'),
      h('dd', null, renderBadge(laser.tone === 'neutral' ? 'muted' : laser.tone, laser.label)),
      h('dt', null, '当前光功率 (TX / RX)'),
      h(
        'dd',
        { class: 'mono' },
        `${fmtNum(opt?.['发射光功率dBm'], 2, ' dBm')} / ${fmtNum(opt?.['接收光功率dBm'], 2, ' dBm')}`
      )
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

    if (ownership.has_conflict) {
      host.appendChild(
        renderAlert(
          'danger',
          '检测到 FTTR 光口控制器占用冲突',
          '系统发现多个 OLT 控制栈同时尝试访问下行光口，为保障激光安全已锁定控制入口，请先停用冲突服务。'
        )
      );
    }

    const running = olt?.['运行状态'] === 'running';
    const laser = formatLaserState(olt, opt);
    const onus = extractOnuList(data, olt);
    const onlineCnt = olt?.['在线从光猫数'] ?? onus.filter((o) => /在线|已桥接/.test(String(o['状态'] || ''))).length;
    const totalCnt = olt?.['已登记从光猫总数'] ?? onus.length;
    const bridgedCnt = olt?.['已完成桥接下发数'] ?? 0;
    const alarmCnt = olt?.['当前活跃告警数'] ?? 0;

    host.appendChild(
      h(
        'div',
        { class: 'stat-grid' },
        renderStatTile('OLT 运行状态', running ? '运行中' : '已停止', olt?.['制式名称'] || 'GPON 下行光口', running ? 'ok' : 'neutral'),
        renderStatTile('下行激光器', laser.label, `光衰状态：${opt['光衰告警级别'] || '待检测'}`, laser.tone),
        renderStatTile('在线 / 登记从光猫', `${onlineCnt} / ${totalCnt}`, `${olt?.['业务模式'] || '通用透传模式'} · 已桥接 ${bridgedCnt} 台`, 'info'),
        renderStatTile(
          '下行发射光功率 (TX)',
          fmtNum(opt['发射光功率dBm'], 2, ' dBm'),
          `接收 RX ${fmtNum(opt['接收光功率dBm'], 2, ' dBm')}`,
          'info'
        ),
        renderStatTile(
          '光模块温压 / 偏流',
          fmtNum(opt['模块温度C'], 1, ' °C'),
          `${fmtNum(opt['供电电压V'], 2, ' V')} · ${fmtNum(opt['偏置电流mA'], 1, ' mA')}`,
          'neutral'
        )
      )
    );

    const ctrlHead = h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        h('h3', null, 'FTTR 光模块诊断与激光安全控制'),
        renderBadge(opt['硬件就绪'] ? 'ok' : 'muted', opt['硬件就绪'] ? '硬件就绪' : '硬件待就绪'),
        renderBadge(laser.tone === 'neutral' ? 'muted' : laser.tone, `激光：${laser.label}`)
      ),
      h(
        'div',
        { class: 'row' },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新状态'),
        h(
          'button',
          {
            type: 'button',
            class: `btn btn-sm ${running ? 'btn-danger' : 'btn-primary'}`,
            disabled: Boolean(ownership.has_conflict),
            onClick: () =>
              openOltSafetyModal(ctx, {
                initialAction: running ? 'stop' : 'start',
                running,
                laser,
                opt,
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
            disabled: Boolean(ownership.has_conflict),
            onClick: () =>
              openOltSafetyModal(ctx, {
                initialAction: laser.isOn ? 'laser_off' : 'laser_on',
                running,
                laser,
                opt,
                onDone: loadAndRender,
              }),
          },
          laser.isOn ? '紧急关闭激光' : '激光安全控制'
        )
      )
    );

    const diagGrid = h(
      'div',
      { class: 'grid-2' },
      h(
        'dl',
        { class: 'kv-list' },
        h('dt', null, '光模块型号'),
        h('dd', { class: 'mono' }, opt['光模块型号'] || 'UX3326S'),
        h('dt', null, '下行发射光功率 (TX)'),
        h('dd', { class: 'mono' }, fmtNum(opt['发射光功率dBm'], 2, ' dBm')),
        h('dt', null, '上行接收光功率 (RX)'),
        h('dd', { class: 'mono' }, fmtNum(opt['接收光功率dBm'], 2, ' dBm')),
        h('dt', null, '激光偏置电流'),
        h('dd', { class: 'mono' }, fmtNum(opt['偏置电流mA'], 1, ' mA')),
        h('dt', null, '供电电压 / 模块温度'),
        h('dd', { class: 'mono' }, `${fmtNum(opt['供电电压V'], 2, ' V')} · ${fmtNum(opt['模块温度C'], 1, ' °C')}`),
        h('dt', null, '光衰告警级别'),
        h('dd', null, renderBadge(opticalHealthTone(opt['光衰告警级别']), opt['光衰告警级别'] || '待检测'))
      ),
      h(
        'dl',
        { class: 'kv-list' },
        h('dt', null, 'PON 制式 / 光口'),
        h('dd', null, `${olt?.['制式名称'] || 'GPON'}${olt?.['光口号'] != null ? ` · 光口 ${olt['光口号']}` : ''}`),
        h('dt', null, '业务承载模式'),
        h('dd', null, olt?.['业务模式'] || '通用透传模式'),
        h('dt', null, '从光猫横向隔离'),
        h('dd', null, olt?.['客户端横向隔离'] ? '已开启' : '未开启'),
        h('dt', null, '硬件标定与校验'),
        h(
          'dd',
          null,
          `${opt['标定已加载'] ? '标定已加载' : '待加载'} · ${opt['初始化校验通过'] ? '校验通过' : '待初始化'}`
        ),
        h('dt', null, '当前活跃告警'),
        h('dd', null, renderBadge(alarmCnt > 0 ? 'warn' : 'ok', `${alarmCnt} 条`)),
        h('dt', null, '光口独占控制者'),
        h('dd', { class: 'mono' }, ownership.owner || (running ? 'zwrt-olt' : '未占用'))
      )
    );

    host.appendChild(renderCard(ctrlHead, diagGrid));

    const onuHead = h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, `从光猫登记表 (${totalCnt})`),
      h(
        'div',
        { class: 'row', style: { gap: '6px' } },
        renderBadge('ok', `在线 ${onlineCnt}`),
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
            label: '序列号 / 厂商',
            render: (r) =>
              h(
                'div',
                null,
                h('div', { class: 'mono', style: { fontWeight: 620 } }, r['序列号'] || r.serial || '--'),
                h(
                  'div',
                  { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } },
                  [r['厂商识别码'] || r.vendor_oui, r.loid ? `LOID ${r.loid}` : ''].filter(Boolean).join(' · ') || '--'
                )
              ),
          },
          {
            key: '状态',
            label: '注册状态',
            render: (r) => {
              const st = r['状态'] || r.state || '已登记';
              return renderBadge(onuStatusTone(st), st);
            },
          },
          {
            key: '接收光功率dBm',
            label: '光功率 (RX / TX)',
            mono: true,
            render: (r) => `${fmtNum(r['接收光功率dBm'], 2, ' dBm')} / ${fmtNum(r['发射光功率dBm'], 2, ' dBm')}`,
          },
          {
            key: '模块温度C',
            label: '温度 / 偏流',
            mono: true,
            render: (r) => `${fmtNum(r['模块温度C'], 1, ' °C')} · ${fmtNum(r['偏置电流mA'], 1, ' mA')}`,
          },
          {
            key: '光链路健康',
            label: '光链路健康',
            render: (r) => {
              const hText = r['光链路健康'] || '待检测';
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
              const gem = r['业务GEM通道'] != null ? `GEM ${r['业务GEM通道']}` : '';
              const uni = r['已桥接网口数'] != null ? `${r['已桥接网口数']} 网口` : '';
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
          { key: '序列号', label: '序列号 / 厂商' },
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
