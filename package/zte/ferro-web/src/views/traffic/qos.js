// FerroOS 4.0 M4.2 — NPU TM Q0-Q7 Queues, TCP Congestion Control (BBR/Cubic/Reno) & QoS Mode
import {
  h,
  fmtBitRate,
  renderAlert,
  renderCard,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  clearNode,
  isReplay,
  notify,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const DEFAULT_WEIGHTS = [245760, 65536, 65536, 16384, 16384, 16384, 4096, 1536];
const QUEUE_NAMES = [
  'Q0 电竞 / 控制 (最高优)',
  'Q1 语音 / ACK',
  'Q2 实时会议',
  'Q3 高优交互',
  'Q4 流媒体',
  'Q5 默认均衡 (BE)',
  'Q6 网盘同步',
  'Q7 BT / 大象流 (最低优)',
];

function normalizeQos(raw) {
  const weights = Array.isArray(raw?.wan_weights) && raw.wan_weights.length === 8
    ? raw.wan_weights.map((x) => Number(x))
    : Array.isArray(raw?.queues) && raw.queues.length === 8
    ? raw.queues.map((q, i) => Number(q?.weight ?? DEFAULT_WEIGHTS[i]))
    : [...DEFAULT_WEIGHTS];

  const queues = QUEUE_NAMES.map((label, i) => {
    const qObj = Array.isArray(raw?.queues) ? raw.queues[i] || {} : {};
    return {
      index: i,
      id: `Q${i}`,
      label: qObj.name || label,
      weight: weights[i] ?? DEFAULT_WEIGHTS[i],
      packets: qObj.packets ?? null,
      drops: qObj.drops ?? qObj.red_drops ?? null,
    };
  });

  const tcpCc = String(raw?.tcp_congestion_control || raw?.tcp_cc || raw?.congestion_control || 'bbr').toLowerCase();
  const availCc = Array.isArray(raw?.available_tcp_cc) && raw.available_tcp_cc.length > 0
    ? raw.available_tcp_cc
    : ['bbr', 'cubic', 'reno'];

  return {
    enabled: Boolean(raw?.enabled ?? false),
    mode: raw?.mode || raw?.profile || 'smart',
    upload_bit_s: Number(raw?.upload_bit_s ?? Number(raw?.upload_kbps ?? raw?.upload ?? 0) * 1000),
    download_bit_s: Number(raw?.download_bit_s ?? Number(raw?.download_kbps ?? raw?.download ?? 0) * 1000),
    strict_q0: Boolean(raw?.strict_q0 ?? false),
    q0_cap_percent: Number(raw?.q0_cap_percent ?? 25),
    obs_pkts: Number(raw?.obs_pkts ?? 12),
    elephant_mb: Number(raw?.elephant_mb ?? 24),
    aql_mode: raw?.aql_mode || 'auto',
    autorate: Boolean(raw?.autorate ?? false),
    autorate_reflectors: Array.isArray(raw?.autorate_reflectors)
      ? raw.autorate_reflectors.join(' ')
      : String(raw?.autorate_reflectors || '223.5.5.5 119.29.29.29 114.114.114.114'),
    tcp_cc: tcpCc,
    available_tcp_cc: availCc,
    queues,
    receipt: raw?.receipt || null,
  };
}

export async function renderQosSubView(ctx) {
  const root = h('div', { class: 'stack traffic-qos-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    draft: null,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/traffic/qos');
      state.draft = normalizeQos(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function save(ev) {
    ev?.preventDefault?.();
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止保存流控策略', 'warn');
      return;
    }
    const d = state.draft;
    if (!d) return;
    try {
      const payload = {
        enabled: d.enabled,
        profile: d.mode,
        mode: d.mode,
        upload_bit_s: Math.max(0, Math.round(Number(d.upload_bit_s) || 0)),
        download_bit_s: Math.max(0, Math.round(Number(d.download_bit_s) || 0)),
        strict_q0: d.strict_q0,
        q0_cap_percent: Math.min(80, Math.max(5, Math.round(Number(d.q0_cap_percent) || 25))),
        wan_weights: d.queues.map((q, idx) => (idx === 0 && d.strict_q0 ? 0 : Math.max(0, Math.round(Number(q.weight) || 0)))),
        obs_pkts: Math.min(64, Math.max(4, Math.round(Number(d.obs_pkts) || 12))),
        elephant_mb: Math.max(1, Math.round(Number(d.elephant_mb) || 24)),
        aql_mode: d.aql_mode,
        autorate: d.autorate,
        autorate_reflectors: d.autorate_reflectors.trim(),
        tcp_cc: d.tcp_cc,
        tcp_congestion_control: d.tcp_cc,
      };
      const res = await ctx.api.post('/api/v2/traffic/qos', payload);
      state.lastReceipt = res?.receipt || null;
      notify(ctx, 'NPU Q0–Q7 队列与拥塞控制策略已保存', 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `保存失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function render() {
    clearNode(root);
    const d = state.draft;
    const replay = isReplay(ctx);

    root.appendChild(
      renderSectionHeader(
        'NPU TM 8 队列流控与 TCP 拥塞控制',
        'Q0（最高优）至 Q7（最低优）硬件调度队列、流控模式、MT7993 AQL 档位与内核 TCP BBR / Cubic / Reno 切换。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新状态')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, '流控变更 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载 NPU TM Q0–Q7 队列与 TCP 拥塞控制状态...'));
      return;
    }
    if (!d) return;

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(155px, 1fr))', gap: '10px' } },
        renderStatTile('硬件流控状态', d.enabled ? '已启用' : '未启用', `模式: ${d.mode}`, d.enabled ? 'ok' : 'muted'),
        renderStatTile('TCP 拥塞控制', d.tcp_cc.toUpperCase(), `支持: ${d.available_tcp_cc.join(' / ')}`, d.tcp_cc === 'bbr' ? 'ok' : 'info'),
        renderStatTile('Q0 最高优保护', d.strict_q0 ? 'Strict SP' : 'DWRR 加权', `Q0 上限封顶 ${d.q0_cap_percent}% 防饿死`, 'info'),
        renderStatTile('下行 / 上行基准', `${fmtBitRate(d.download_bit_s)}`, `上行 ${fmtBitRate(d.upload_bit_s)}`, 'neutral')
      )
    );

    // Visual Q0-Q7 Queue Bars + Inline Weight Inputs
    const maxWeight = Math.max(...d.queues.map((q) => Number(q.weight) || 1), 1);
    const queueGrid = h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
      ...d.queues.map((q, idx) => {
        const pct = Math.max(4, Math.round((Math.log2(Math.max(2, q.weight)) / Math.log2(Math.max(2, maxWeight))) * 100));
        return h(
          'div',
          {
            style: {
              padding: '10px',
              borderRadius: '8px',
              border: '1px solid var(--border-subtle, #e2e8f0)',
              background: 'var(--bg-surface-alt, #f8fafc)',
              display: 'grid',
              gap: '6px',
            },
          },
          h(
            'div',
            { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px', fontWeight: '600' } },
            h('span', null, q.label),
            h('span', { class: `badge ${idx === 0 ? 'badge-info' : idx >= 6 ? 'badge-warn' : 'badge-muted'}` }, q.id)
          ),
          h(
            'div',
            { style: { height: '8px', borderRadius: '4px', background: 'var(--bg-subtle, #e2e8f0)', overflow: 'hidden' } },
            h('div', {
              style: {
                height: '100%',
                width: `${pct}%`,
                background: idx === 0 ? 'var(--accent-primary, #1464f7)' : idx >= 6 ? 'var(--viz-warn, #d97706)' : 'var(--viz-ul, #059669)',
              },
            })
          ),
          h(
            'label',
            { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '6px', fontSize: '11.5px' } },
            h('span', null, 'DWRR 权重'),
            h('input', {
              class: 'input mono',
              type: 'number',
              min: '256',
              max: '524288',
              disabled: replay,
              value: String(q.weight),
              style: { width: '92px', padding: '3px 6px' },
              onInput: (e) => {
                q.weight = Number(e.target.value) || DEFAULT_WEIGHTS[idx];
              },
            })
          ),
          q.packets !== null || q.drops !== null
            ? h('div', { class: 'mono', style: { fontSize: '11px', opacity: '0.8' } }, `包: ${q.packets ?? '--'} · 丢包/RED: ${q.drops ?? '--'}`)
            : null
        );
      })
    );

    const form = h(
      'form',
      { onSubmit: save, style: { display: 'grid', gap: '12px' } },
      renderCard(
        'ZX279133 NPU TM 8 硬件队列（Q0 最高优 → Q7 最低优）',
        queueGrid,
        h(
          'div',
          { style: { display: 'flex', flexWrap: 'wrap', gap: '12px', alignItems: 'center', fontSize: '12px' } },
          h(
            'label',
            { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
            h('input', {
              type: 'checkbox',
              checked: d.strict_q0,
              disabled: replay,
              onChange: (e) => {
                d.strict_q0 = e.target.checked;
              },
            }),
            '启用 Q0 Strict SP（严格优先，默认关闭）'
          ),
          h(
            'label',
            { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
            'Q0 防饿死封顶 (%)',
            h('input', {
              class: 'input mono',
              type: 'number',
              min: '5',
              max: '80',
              disabled: replay,
              value: String(d.q0_cap_percent),
              style: { width: '68px' },
              onInput: (e) => {
                d.q0_cap_percent = Number(e.target.value) || 25;
              },
            })
          ),
          writeButton(
            ctx,
            {
              class: 'btn btn-sm',
              onClick: () => {
                d.queues.forEach((q, idx) => {
                  q.weight = DEFAULT_WEIGHTS[idx];
                });
                d.strict_q0 = false;
                d.q0_cap_percent = 25;
                render();
              },
            },
            '恢复默认权重'
          )
        )
      ),
      renderCard(
        '流控模式、TCP 拥塞控制与 AQL 协同',
        h(
          'div',
          { style: { display: 'grid', gap: '12px' } },
          h(
            'div',
            { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '10px' } },
            h(
              'label',
              { class: 'field' },
              h('span', null, '启用 NPU 智能流控'),
              h(
                'select',
                {
                  class: 'select',
                  disabled: replay,
                  onChange: (e) => {
                    d.enabled = e.target.value === '1';
                  },
                },
                h('option', { value: '1', selected: d.enabled }, '开启 (Hardware TM)'),
                h('option', { value: '0', selected: !d.enabled }, '关闭')
              )
            ),
            h(
              'label',
              { class: 'field' },
              h('span', null, '流控模式 (Profile)'),
              h(
                'select',
                {
                  class: 'select',
                  disabled: replay,
                  onChange: (e) => {
                    d.mode = e.target.value;
                  },
                },
                h('option', { value: 'smart', selected: d.mode === 'smart' }, '智能流控 (Smart · 推荐)'),
                h('option', { value: 'gaming', selected: d.mode === 'gaming' }, '低延迟优先 (Gaming)'),
                h('option', { value: 'balanced', selected: d.mode === 'balanced' }, '均衡带宽 (Balanced)'),
                h('option', { value: 'throughput', selected: d.mode === 'throughput' }, '极限吞吐 (Throughput)')
              )
            ),
            h(
              'label',
              { class: 'field' },
              h('span', null, 'TCP 拥塞控制算法'),
              h(
                'select',
                {
                  class: 'select mono',
                  disabled: replay,
                  onChange: (e) => {
                    d.tcp_cc = e.target.value;
                  },
                },
                ...['bbr', 'cubic', 'reno'].map((alg) =>
                  h('option', { value: alg, selected: d.tcp_cc === alg }, alg === 'bbr' ? 'BBR (低排队延迟)' : alg === 'cubic' ? 'Cubic (Linux 标准)' : 'Reno (传统兼容)')
                )
              )
            ),
            h(
              'label',
              { class: 'field' },
              h('span', null, 'MT7993 空口 AQL 模式'),
              h(
                'select',
                {
                  class: 'select',
                  disabled: replay,
                  onChange: (e) => {
                    d.aql_mode = e.target.value;
                  },
                },
                h('option', { value: 'auto', selected: d.aql_mode === 'auto' }, 'Auto (自动滞后切换)'),
                h('option', { value: 'balanced', selected: d.aql_mode === 'balanced' }, 'Balanced (均衡默认)'),
                h('option', { value: 'gaming', selected: d.aql_mode === 'gaming' }, 'Gaming (低延迟队列上限)'),
                h('option', { value: 'throughput', selected: d.aql_mode === 'throughput' }, 'Throughput (高聚合吞吐)')
              )
            ),
            h(
              'label',
              { class: 'field' },
              h('span', null, '宽带下行基准 (Mbit/s)'),
              h('input', {
                class: 'input mono',
                type: 'number',
                min: '0',
                step: 'any',
                disabled: replay,
                value: String(Number((d.download_bit_s / 1_000_000).toFixed(2))),
                onInput: (e) => {
                  d.download_bit_s = Math.round((Number(e.target.value) || 0) * 1_000_000);
                },
              })
            ),
            h(
              'label',
              { class: 'field' },
              h('span', null, '宽带上行基准 (Mbit/s)'),
              h('input', {
                class: 'input mono',
                type: 'number',
                min: '0',
                step: 'any',
                disabled: replay,
                value: String(Number((d.upload_bit_s / 1_000_000).toFixed(2))),
                onInput: (e) => {
                  d.upload_bit_s = Math.round((Number(e.target.value) || 0) * 1_000_000);
                },
              })
            ),
            h(
              'label',
              { class: 'field' },
              h('span', null, '首包观测窗口 obs_pkts'),
              h('input', {
                class: 'input mono',
                type: 'number',
                min: '4',
                max: '64',
                disabled: replay,
                value: String(d.obs_pkts),
                onInput: (e) => {
                  d.obs_pkts = Number(e.target.value) || 12;
                },
              })
            ),
            h(
              'label',
              { class: 'field' },
              h('span', null, '大象流阈值 elephant_mb (MiB)'),
              h('input', {
                class: 'input mono',
                type: 'number',
                min: '1',
                disabled: replay,
                value: String(d.elephant_mb),
                onInput: (e) => {
                  d.elephant_mb = Number(e.target.value) || 24;
                },
              })
            )
          ),
          renderAlert(
            'info',
            'MT7993 AQL 工程边界提示',
            'AQL 档位影响范围覆盖整个无线射频 phy*，具备 2 秒进入延迟与 20 秒退出滞后（hysteresis）。Autorate 多反射器仅在显式授权后接管带宽限速，与 Ferro Lab 实验互斥。'
          )
        ),
        h(
          'div',
          { style: { display: 'flex', justifyContent: 'flex-end', gap: '8px' } },
          writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, '保存队列与拥塞控制配置')
        )
      )
    );

    root.appendChild(form);
  }

  await load();
  return root;
}
