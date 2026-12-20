// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M8 Controlled A/B Latency/Throughput Experiment Wizard & Verdicts
// Pure deterministic statistical experimentation: AB/BA randomized crossover blocks,
// 20s settling window exclusion, Ferro Probe LAN coordination, 5 honest verdict types.

import {
  h,
  renderAlert,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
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

const LOCKED_HIGH_RISK_DOMAINS = [
  'PON / OMCI',
  'FTTR Mini-OLT',
  'WAN 重拨 / PPPoE',
  '射频重启 / MLO / DFS',
  'NPU 微码',
];

const VERDICT_META = {
  Improved: { tone: 'ok', label: 'Improved · 实证有效' },
  Equivalent: { tone: 'info', label: 'Equivalent · 无显著改善 (已撤回建议)' },
  Regressed: { tone: 'warn', label: 'Regressed · 出现退化 (禁提交)' },
  Inconclusive: { tone: 'muted', label: 'Inconclusive · 证据不足' },
  Aborted: { tone: 'danger', label: 'Aborted · 异常中止 (已恢复 A)' },
};

export async function renderAbPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载受控 A/B 对照实验向导与历史裁决...'));
  let data;
  let probeData;
  let verdictsData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/lab/ab', '/api/v2/lab/experiments']);
    data = res.data || {};
    [probeData, verdictsData] = await Promise.all([
      fetchOptional(ctx, '/api/v2/lab/probe'),
      fetchOptional(ctx, '/api/v2/lab/verdicts'),
    ]);
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const activeLease = data.active_experiment || data.lease || null;
  const verdicts = pickList(verdictsData || data, ['verdicts', 'history', 'results']);
  const probe = probeData || data.probe || {};
  const rc = fallbackReceipt(data, '受控 A/B 统计学实验租约与样本窗校验');
  const feedbackSlot = h('div');

  const tierIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'standard_8m' }, '8–15m 标准交叉实证（≥8 区组 AB/BA · 含 20s 过渡清洗）'),
    h('option', { value: 'quick_30s' }, '30s 快速体检（仅异常初筛，严禁直接作为调参证明）'),
    h('option', { value: 'multi_window' }, '多时段稳健对照（跨早晚高峰区组）')
  );
  const varIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'mt7993_aql' }, '单变量：MT7993 AQL 档位 (Auto vs Gaming)'),
    h('option', { value: 'auto_vip_q0' }, '单变量：Auto-VIP / Q0 队列权重保护'),
    h('option', { value: 'tcp_cc_bbr' }, '单变量：TCP 拥塞控制 (Cubic vs BBR)')
  );
  const blocksIn = h('input', { class: 'input mono', type: 'number', value: '8', min: '8', max: '24' });
  const settlingIn = h('input', { class: 'input mono', type: 'number', value: '20', min: '15', max: '60' });
  const sampleWinIn = h('input', { class: 'input mono', type: 'number', value: '40', min: '30', max: '120' });
  const tierHintSlot = h('div');

  const updateTierHint = () => {
    if (tierIn.value === 'quick_30s') {
      setChildren(
        tierHintSlot,
        renderAlert(
          'warn',
          '30s 快速体检严禁越界声明',
          '30 秒短窗受抖动与队列滞后影响，二项假阳性风险极高（参考 15s/15s 假阳性率约 24.95%）；结果仅用于初筛显著异常，绝不提供直接提交方案 B 按钮。'
        )
      );
    } else {
      setChildren(
        tierHintSlot,
        renderAlert(
          'info',
          '样本有效窗口规则（消除切换瞬态污染）',
          `每个交叉区组（AB / BA 预随机排列）严格执行：[前 ${settlingIn.value || 20}s 过渡滞后清洗窗（强制剔除不计入统计）] + [后 ${sampleWinIn.value || 40}s 有效样本窗口 + 硬件回读 100% 一致校验]。实验结束自动恢复基准 A，未经正式事务绝不私自留存 B。`
        )
      );
    }
  };
  tierIn.addEventListener('change', updateTierHint);
  settlingIn.addEventListener('input', updateTierHint);
  sampleWinIn.addEventListener('input', updateTierHint);
  updateTierHint();

  const startExperiment = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    try {
      const r = await ctx.api.post('/api/v2/lab/ab', {
        action: 'start',
        tier: tierIn.value,
        variable: varIn.value,
        blocks: tierIn.value === 'quick_30s' ? 2 : Number(blocksIn.value || 8),
        settling_window_s: Number(settlingIn.value || 20),
        valid_sample_window_s: Number(sampleWinIn.value || 40),
      });
      toast(ctx, r?.message || '已申请独占实验租约并启动受控 A/B 对照', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const abortExperiment = async () => {
    const expId = activeLease?.id || activeLease?.experiment_id || 'current';
    try {
      try {
        await ctx.api.post(`/api/v2/lab/experiments/${encodeURIComponent(expId)}/abort`, { reason: 'operator_abort' });
      } catch {
        await ctx.api.post('/api/v2/lab/ab', { action: 'abort', experiment_id: expId });
      }
      toast(ctx, '已中止实验并立即恢复基准配置 A', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const origin = typeof window !== 'undefined' && window.location ? window.location.origin : '';
  const probeRelPath = probe.path || `/probe?exp=${encodeURIComponent(activeLease?.id || 'pending')}&n=${encodeURIComponent(probe.nonce || 'lan')}`;
  const probeDisplayUrl = origin ? `${origin}${probeRelPath}` : probeRelPath;

  const verdictCols = [
    { label: '实验 ID', render: (r) => h('span', { class: 'mono' }, r.experiment_id || r.id || '--') },
    { label: '单变量', render: (r) => h('span', { class: 'mono' }, r.variable || r.name || '--') },
    {
      label: '统计学裁决',
      render: (r) => {
        const meta = VERDICT_META[r.verdict] || { tone: 'muted', label: String(r.verdict || 'Unknown') };
        return h('span', { class: `badge badge-${meta.tone}` }, meta.label);
      },
    },
    { label: 'p95 延迟变化', mono: true, render: (r) => r.p95_delta || (r.p95_a_ms !== undefined ? `${r.p95_a_ms}→${r.p95_b_ms} ms` : '--') },
    { label: '同向区组 / p 值', mono: true, render: (r) => `${r.concordant_blocks ?? '--'} · p=${r.p_value ?? '--'}` },
    { label: '吞吐变化', mono: true, render: (r) => (r.throughput_delta_pct !== undefined ? `${r.throughput_delta_pct}%` : '--') },
    {
      label: '后续动作',
      render: (r) =>
        r.verdict === 'Improved' && r.gates_passed !== false && r.tier !== 'quick_30s'
          ? mutBtn(
              ctx,
              '经事务提交方案 B',
              () => {
                if (typeof ctx?.store?.navigate === 'function') ctx.store.navigate('system/transactions');
                else toast(ctx, '请前往 M9 事务中心执行 Commit Confirmed 正式提交', 'info');
              },
              { className: 'btn btn-primary btn-sm' }
            )
          : h('span', { class: 'badge badge-muted' }, '已自动恢复基准 A'),
    },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, 'A/B 实验台收据'),
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
      renderStatTile('实验租约状态', activeLease ? `运行中 (#${activeLease.id || 'active'})` : '空闲（单实验互斥）', activeLease ? `区组 ${activeLease.block_index ?? 0}/${activeLease.total_blocks ?? 8}` : '运行期锁定常规写操作与 OTA', activeLease ? 'warn' : 'ok'),
      renderStatTile('过渡滞后清洗窗', `${settlingIn.value}s 剔除`, '仅采后段稳态有效窗口', 'info'),
      renderStatTile('Ferro Probe 探针', probe.connected ? `已连接 (${probe.client_ip || 'LAN'})` : '未连接', probe.connected ? '应用层 RTT Direct' : '无探针时无线体验记 Unknown', probe.connected ? 'ok' : 'muted'),
      renderStatTile('历史裁决记录', String(verdicts.length), '5 类诚实统计学裁决', 'neutral')
    ),
    activeLease
      ? renderAlert(
          'warn',
          `受控实验进行中 · ${activeLease.variable || '--'} · 当前臂 ${activeLease.arm || '--'}`,
          h(
            'div',
            { class: 'row', style: { marginTop: '6px' } },
            h('span', { class: 'mono' }, activeLease.in_settling_window ? '处于 20s 过渡滞后清洗窗（样本不计入）' : '处于有效采样窗口（硬件回读校验中）'),
            mutBtn(ctx, '立即中止并恢复基准 A', abortExperiment, { className: 'btn btn-danger btn-sm' })
          )
        )
      : null,
    renderCard(
      '受控 A/B 延迟/吞吐对照实验向导（严格单变量热切）',
      h(
        'form',
        { onSubmit: startExperiment, class: 'stack' },
        h(
          'div',
          { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(210px, 1fr))', gap: '10px' } },
          fieldBox('实验档位', tierIn),
          fieldBox('允许单变量白名单（仅选 1 项）', varIn),
          fieldBox('AB/BA 交叉区组数 (≥8)', blocksIn),
          fieldBox('过渡清洗剔除窗 (秒)', settlingIn),
          fieldBox('有效采样窗口 (秒)', sampleWinIn)
        ),
        tierHintSlot,
        h(
          'div',
          { class: 'row', style: { fontSize: '12px' } },
          h('span', { style: { color: 'var(--ink-2, #59677b)' } }, '物理锁死禁区（绝不自动触碰）:'),
          ...LOCKED_HIGH_RISK_DOMAINS.map((d) => h('span', { class: 'badge badge-muted mono' }, `LOCK: ${d}`))
        ),
        h('div', null, mutBtn(ctx, '申请独占租约并启动 A/B 实验', null, { type: 'submit', className: 'btn btn-primary btn-sm', disabled: Boolean(activeLease) }))
      )
    ),
    renderCard(
      'Ferro Probe 零安装局域网探针协同',
      renderKvGrid([
        ['LAN 本地入口（零外网）', probeDisplayUrl, true],
        ['探针连接状态', probe.connected ? `已接入 · ${probe.client_name || probe.client_ip || 'LAN 终端'}` : '未接入（缺少客户端协作时无线端体验诚实记为 Unknown）', false],
        ['预注册统计门禁', 'p95 改善 ≥ max(2ms, 10%) · 区组同向 ≥ 7/8 · 吞吐退化 ≤ 5% · 硬件回读 100% · 0 断联', false],
      ])
    ),
    renderCard(`诚实统计学裁决账本 (${verdicts.length})`, renderDataTable(verdictCols, verdicts, '暂无历史 A/B 实验裁决记录'))
  );
}
