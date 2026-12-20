// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M9 Core Transaction Center (WAL Diff/Commit/Confirm/Rollback/Drift/Backup/Reset)
// Pure ES2022, zero external dependencies, power-loss-safe transaction UX, DOM-shim safe.

import {
  h,
  fmtDuration,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  downloadTextFile,
  fallbackReceipt,
  fetchFirst,
  fetchOptional,
  fieldBox,
  isReplay,
  mutBtn,
  pickList,
  renderApiErrorBox,
  renderKvGrid,
  renderReceiptStrip,
  setChildren,
  toast,
} from './shared.js';

export async function renderTransactionsPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载事务中心状态、外部漂移检测与备份清单...'));
  let txStatus;
  let driftData;
  let backupData;
  let ledgerData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/tx/status']);
    txStatus = res.data || {};
    [driftData, backupData, ledgerData] = await Promise.all([
      fetchOptional(ctx, '/api/v2/tx/drift'),
      fetchOptional(ctx, '/api/v2/system/backup'),
      fetchOptional(ctx, '/api/v2/tx/ledger'),
    ]);
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const headGen = Number(txStatus.head_generation ?? txStatus.generation ?? 0);
  const phase = String(txStatus.phase || 'idle');
  const txId = txStatus.tx_id || '--';
  const txguardState = txStatus.txguard_state || 'idle';
  const remaining = Number(txStatus.deadline_remaining_s ?? 0);
  const hasPending = phase === 'applied' || phase === 'observing' || phase === 'journaled' || remaining > 0;
  const hasDrift = Boolean(driftData?.has_drift ?? txStatus.drift_detected);
  const heyangGuard = Boolean(ctx?.board?.capabilities?.nand_read_only_guard);
  const rc = fallbackReceipt(txStatus, `HEAD Gen ${headGen} · phase=${phase} · txguard=${txguardState}`);
  const feedbackSlot = h('div');

  const execTxAction = async (path, payload, okLabel) => {
    try {
      const r = await ctx.api.post(path, payload || {});
      toast(ctx, okLabel, 'ok');
      if (r?.receipt) {
        setChildren(
          feedbackSlot,
          renderAlert('ok', okLabel, h('div', { class: 'row' }, renderReceiptBadge(r.receipt), h('span', { class: 'mono' }, r.receipt.summary || '')))
        );
      }
      if (typeof ctx?.store?.refreshTxStatus === 'function') {
        try { await ctx.store.refreshTxStatus(); } catch {}
      }
      if (typeof ctx?.store?.refreshOverview === 'function') {
        try { await ctx.store.refreshOverview(); } catch {}
      }
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  // --- Preview Diff (POST /api/v2/tx/diff) + Commit (POST /api/v2/tx/commit) ---
  const hostIn = h('input', { class: 'input mono', placeholder: '可选：新主机名，如 Ferro-G100S' });
  const lanIpIn = h('input', { class: 'input mono', placeholder: '可选：LAN IP，如 192.168.100.1' });
  const cpuMhzIn = h(
    'select',
    { class: 'select mono' },
    h('option', { value: '' }, '不修改 CPU 上限'),
    h('option', { value: '1200' }, '1200 MHz (法定最高 OPP)'),
    h('option', { value: '1100' }, '1100 MHz'),
    h('option', { value: '1000' }, '1000 MHz'),
    h('option', { value: '900' }, '900 MHz'),
    h('option', { value: '688' }, '688 MHz')
  );
  const sqmUpIn = h('input', { class: 'input mono', type: 'number', min: '0', placeholder: '可选：SQM 上行 kbit/s' });
  const sqmDownIn = h('input', { class: 'input mono', type: 'number', min: '0', placeholder: '可选：SQM 下行 kbit/s' });
  const timeoutIn = h('input', { class: 'input mono', type: 'number', value: '60', min: '15', max: '600' });
  const tomlIn = h('textarea', {
    class: 'textarea mono',
    rows: '4',
    placeholder: '可选专家模式：粘贴完整 Ferrofile TOML 候选配置（优先级高于上方快捷字段，严禁明文口令）',
    style: { width: '100%' },
  });

  const diffPreviewSlot = h('div');
  let lastPayload = null;
  let lastPreviewOk = false;

  const buildPayload = () => {
    const rawToml = tomlIn.value.trim();
    if (rawToml) return { config_toml: rawToml, base_generation: headGen, expected_generation: headGen };
    const body = { base_generation: headGen, expected_generation: headGen };
    let mutated = false;
    if (hostIn.value.trim()) { body.hostname = hostIn.value.trim(); mutated = true; }
    if (lanIpIn.value.trim()) { body.lan_ipaddr = lanIpIn.value.trim(); mutated = true; }
    if (cpuMhzIn.value) { body.cpu_max_mhz = Number(cpuMhzIn.value); mutated = true; }
    if (sqmUpIn.value !== '') { body.sqm_upload_kbps = Number(sqmUpIn.value); mutated = true; }
    if (sqmDownIn.value !== '') { body.sqm_download_kbps = Number(sqmDownIn.value); mutated = true; }
    return mutated ? body : null;
  };

  const renderDiffResult = (res) => {
    const preflightOk = res.preflight_ok !== false && (!Array.isArray(res.conflicts) || res.conflicts.length === 0);
    lastPreviewOk = preflightOk;
    const diffItems = pickList(res.diff || res, ['normalized_changes', 'projection_diff', 'entries', 'changes', 'items']);
    const warnings = [
      ...(Array.isArray(res.warnings) ? res.warnings : []),
      ...(Array.isArray(res.impact?.shared_fault_domain_warnings) ? res.impact.shared_fault_domain_warnings : []),
    ];
    const conflicts = Array.isArray(res.conflicts) ? res.conflicts : [];
    const affected = res.impact?.affected_domains || [];

    const diffCols = [
      { label: '字段路径', render: (r) => h('span', { class: 'mono' }, r.path || r.field || r.object_id || '--') },
      { label: '变更类型', render: (r) => h('span', { class: 'badge badge-info mono' }, r.op || r.operation || r.kind || 'update') },
      { label: '当前值 (已脱敏)', render: (r) => h('span', { class: 'mono' }, r.before ?? r.old ?? '--') },
      { label: '候选值 (已脱敏)', render: (r) => h('span', { class: 'mono' }, r.after ?? r.new ?? '--') },
    ];

    setChildren(
      diffPreviewSlot,
      renderCard(
        'POST /api/v2/tx/diff 脱敏差异预览结果',
        h(
          'div',
          { class: 'stack' },
          renderKvGrid([
            ['Preflight 校验', preflightOk ? '通过 (OK)' : '拒绝 (存在错误或冲突)', false],
            ['需要 Commit Confirmed', res.confirmation_required ? '是 (自动挂载 txguard 看门狗)' : '否 (结构化补偿域)', false],
            ['回滚类别', res.rollback_class || '--', true],
            ['预计中断', res.estimated_disruption || 'none', true],
            ['管理面保护路径', res.expected_management_path || 'lan_bridge_preserved', true],
            ['计划版本', res.plan_revision || '--', true],
            ['影响域', affected.length ? affected.join(', ') : '无实质变更', true],
          ]),
          warnings.length
            ? renderAlert('warn', `预检与共故障域警告 (${warnings.length})`, h('ul', { style: { margin: '4px 0 0 18px' } }, ...warnings.map((w) => h('li', { class: 'mono' }, String(w)))))
            : null,
          conflicts.length
            ? renderAlert('danger', `检测到冲突 (${conflicts.length})`, h('pre', { class: 'code-block' }, JSON.stringify(conflicts, null, 2)))
            : null,
          diffItems.length
            ? renderDataTable(diffCols, diffItems)
            : h('pre', { class: 'code-block' }, JSON.stringify(res.diff || res, null, 2)),
          h(
            'div',
            { class: 'row' },
            mutBtn(
              ctx,
              `提交事务 (Commit Confirmed · ${timeoutIn.value || 60}s)`,
              () => {
                if (!lastPayload || !lastPreviewOk) return;
                execTxAction(
                  '/api/v2/tx/commit',
                  { ...lastPayload, timeout_secs: Number(timeoutIn.value || 60) },
                  '事务已提交并进入观察/应用阶段'
                );
              },
              { className: 'btn btn-primary btn-sm', disabled: !preflightOk }
            ),
            h('span', { style: { fontSize: '12px', color: 'var(--ink-2, #59677b)' } }, '所有口令字段已通过 Vault SecretRef 脱敏，零明文落盘')
          )
        )
      )
    );
  };

  const runDiffPreview = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) {
      toast(ctx, '回放模式禁止调用事务预览/提交', 'warn');
      return;
    }
    const payload = buildPayload();
    if (!payload) {
      setChildren(feedbackSlot, renderAlert('warn', '未填写候选变更', '请至少修改一项快捷字段或在下方提供 config_toml 候选配置。'));
      return;
    }
    lastPayload = payload;
    try {
      const res = await ctx.api.post('/api/v2/tx/diff', payload);
      setChildren(feedbackSlot);
      renderDiffResult(res || {});
    } catch (err) {
      lastPreviewOk = false;
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  // --- Drift Section ---
  const driftItems = pickList(driftData, ['drifted_files', 'diffs', 'entries', 'items']);
  const driftCard = hasDrift
    ? renderCard(
        '⚠ 检测到外部配置漂移（已拒绝静默覆盖）',
        h(
          'div',
          { class: 'stack' },
          renderAlert(
            'warn',
            '托管域实机文件指纹与已确认 HEAD 不一致',
            '可能由 SSH 手动编辑 UCI 或第三方脚本引起。FerroOS 4.0 绝不静默覆盖您的修改，请明确决定是否将外部漂移接纳为新代际。'
          ),
          driftItems.length
            ? renderDataTable(
                [
                  { label: '路径 / 域', render: (r) => h('span', { class: 'mono' }, r.path || r.domain || String(r)) },
                  { label: 'HEAD 预期 SHA256', render: (r) => h('span', { class: 'mono' }, r.expected_sha256 ? String(r.expected_sha256).slice(0, 16) : '--') },
                  { label: '实机当前 SHA256', render: (r) => h('span', { class: 'mono' }, r.actual_sha256 ? String(r.actual_sha256).slice(0, 16) : '--') },
                ],
                driftItems
              )
            : h('pre', { class: 'code-block' }, JSON.stringify(driftData, null, 2)),
          h(
            'div',
            { class: 'row' },
            mutBtn(ctx, '接纳外部漂移为新代际 (Import Drift)', () => execTxAction('/api/v2/tx/drift-resolve', { action: 'import' }, '已接纳外部漂移并升级 HEAD 代际'), {
              className: 'btn btn-primary btn-sm',
            })
          )
        )
      )
    : renderAlert('ok', '托管域投影指纹校验一致（0 外部漂移）', '当前实机配置与已确认 HEAD 代际完全一致，可安全发起新事务。');

  // --- Backup / Artifacts / Factory Reset ---
  const exportArtifact = async (kind, endpoint, filename) => {
    try {
      const data = await ctx.api.get(endpoint);
      const text = typeof data === 'string' ? data : data?.toml || data?.content || JSON.stringify(data, null, 2);
      downloadTextFile(filename, text, filename.endsWith('.toml') ? 'text/plain;charset=utf-8' : 'application/json;charset=utf-8');
      toast(ctx, `已导出 ${kind} (${filename})`, 'ok');
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const backupImportArea = h('textarea', {
    class: 'textarea mono',
    rows: '3',
    placeholder: '粘贴 Ferrofile / 备份 JSON 内容以导入校验',
    style: { width: '100%' },
  });

  const importBackup = async () => {
    const content = backupImportArea.value.trim();
    if (!content) {
      toast(ctx, '请先粘贴备份内容', 'warn');
      return;
    }
    await execTxAction('/api/v2/system/backup', { action: 'import', content }, '配置备份已提交导入校验');
    backupImportArea.value = '';
  };

  const confirmTextIn = h('input', { class: 'input mono', placeholder: '输入 RESET 确认恢复出厂' });
  const doFactoryReset = async () => {
    if (confirmTextIn.value.trim() !== 'RESET') {
      toast(ctx, '请先输入大写 RESET 完成二次确认', 'warn');
      return;
    }
    await execTxAction('/api/v2/system/factory-reset', { confirm: 'RESET' }, '已触发恢复出厂任务');
  };

  const doReboot = async () => {
    await execTxAction('/api/v2/system/reboot', { reason: 'operator_reboot' }, '已触发安全重启任务');
  };

  const ledgerRows = pickList(ledgerData, ['generations', 'ledger', 'history', 'items']);

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '事务引擎收据'),
    hasPending
      ? renderAlert(
          'warn',
          `事务待确认观察期 · tx=${txId} · 剩余 ${fmtDuration(remaining)}`,
          h(
            'div',
            { class: 'row', style: { marginTop: '6px' } },
            mutBtn(ctx, '确认保留 (Commit HEAD)', () => execTxAction('/api/v2/tx/confirm', {}, '已确认保留并原子切换 HEAD'), { className: 'btn btn-ok btn-sm' }),
            mutBtn(ctx, '立即回滚', () => execTxAction('/api/v2/tx/rollback', { reason: 'operator_rollback' }, '已回滚至上一确认代际'), { className: 'btn btn-danger btn-sm' })
          )
        )
      : null,
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(165px, 1fr))', gap: '10px' } },
      renderStatTile('已确认 HEAD 代际', `Gen ${headGen}`, txStatus.head_valid !== false ? 'HEAD 校验通过' : 'HEAD 异常需恢复', txStatus.head_valid !== false ? 'ok' : 'danger'),
      renderStatTile('当前事务阶段', phase, `tx_id: ${txId}`, hasPending ? 'warn' : 'info'),
      renderStatTile('观察期 / txguard', hasPending ? fmtDuration(remaining) : txguardState, '独立 txguard 断电安全看门狗', hasPending ? 'warn' : 'muted'),
      renderStatTile('外部配置漂移', hasDrift ? '检测到漂移' : '0 漂移', '三方对账拒绝静默覆盖', hasDrift ? 'warn' : 'ok')
    ),
    driftCard,
    renderCard(
      h(
        'div',
        { class: 'row-between', style: { width: '100%' } },
        h('span', null, '事务变更预检 (POST /api/v2/tx/diff) 与受控提交'),
        h(
          'div',
          { class: 'row' },
          mutBtn(ctx, 'WAL 崩溃恢复检查', () => execTxAction('/api/v2/tx/recover', {}, 'WAL 崩溃恢复检查已完成')),
          mutBtn(ctx, '回滚至 HEAD', () => execTxAction('/api/v2/tx/rollback', { reason: 'manual_rollback' }, '已执行事务回滚'), { className: 'btn btn-danger btn-sm' })
        )
      ),
      h(
        'form',
        { onSubmit: runDiffPreview, class: 'stack' },
        h(
          'div',
          { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(175px, 1fr))', gap: '8px' } },
          fieldBox('主机名', hostIn),
          fieldBox('LAN 管理 IP', lanIpIn),
          fieldBox('CPU OPP 上限 (≤1200MHz)', cpuMhzIn),
          fieldBox('SQM 上行 (kbit/s)', sqmUpIn),
          fieldBox('SQM 下行 (kbit/s)', sqmDownIn),
          fieldBox('确认观察窗 (15-600s)', timeoutIn)
        ),
        tomlIn,
        h('div', { class: 'row' }, mutBtn(ctx, '预览脱敏差异 (tx/diff)', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
      )
    ),
    diffPreviewSlot,
    ledgerRows.length
      ? renderCard(
          `不可变事务代际账本 (${ledgerRows.length})`,
          renderDataTable(
            [
              { label: '代际', mono: true, render: (r) => `Gen ${r.generation ?? '--'}` },
              { label: '时间', mono: true, render: (r) => r.timestamp || r.confirmed_at || '--' },
              { label: '变更摘要', render: (r) => r.summary || r.tx_id || '--' },
              { label: '指纹', mono: true, render: (r) => (r.sha256 ? String(r.sha256).slice(0, 14) : '--') },
            ],
            ledgerRows
          )
        )
      : null,
    renderCard(
      '配置备份、三制品导出与恢复出厂',
      h(
        'div',
        { class: 'stack' },
        h(
          'div',
          { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => exportArtifact('系统配置备份', '/api/v2/system/backup', `ferro-backup-gen${headGen}.json`) }, '导出系统备份 (.json)'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => exportArtifact('Ferrofile (含 SecretRef 零明文)', '/api/v2/artifacts/ferrofile', `Ferrofile-gen${headGen}.toml`) }, '导出 Ferrofile.toml'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => exportArtifact('FerroProfile (可分享脱敏模板)', '/api/v2/artifacts/ferroprofile', `FerroProfile-gen${headGen}.toml`) }, '导出 FerroProfile.toml')
        ),
        backupData?.last_backup
          ? h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--ink-2, #59677b)' } }, `最近备份记录: ${backupData.last_backup}`)
          : null,
        h(
          'div',
          { class: 'stack' },
          backupImportArea,
          h('div', null, mutBtn(ctx, '导入配置备份', importBackup))
        ),
        renderAlert(
          heyangGuard ? 'danger' : 'warn',
          heyangGuard ? '恢复出厂已被禾扬 256M 只读防护禁用 (HEYANG_FLASH_READ_ONLY)' : '危险运维操作（重启 / 恢复出厂）',
          h(
            'div',
            { class: 'row', style: { marginTop: '6px' } },
            mutBtn(ctx, '安全重启设备', doReboot),
            confirmTextIn,
            mutBtn(ctx, '执行恢复出厂 (fstools factoryreset)', doFactoryReset, {
              className: 'btn btn-danger btn-sm',
              disabled: heyangGuard,
            })
          )
        )
      )
    )
  );
}
