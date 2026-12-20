// FerroOS 4.0 M4.3 — Application Traffic Ranking, Source Attribution & False-Positive Override (Issue #25)
import {
  h,
  fmtBitRate,
  fmtBytes,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  clearNode,
  isReplay,
  notify,
  openConfirmModal,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const POLICY_BADGE = {
  allow: { label: '正常识别', tone: 'ok' },
  observe: { label: '正常识别', tone: 'ok' },
  normal: { label: '正常识别', tone: 'ok' },
  clear: { label: '正常识别', tone: 'ok' },
  block: { label: '已禁用 (L7 Drop)', tone: 'danger' },
  blocked: { label: '已禁用 (L7 Drop)', tone: 'danger' },
  rate_limit: { label: '已限速', tone: 'warn' },
  limit: { label: '已限速', tone: 'warn' },
  limited: { label: '已限速', tone: 'warn' },
  ignore: { label: '已忽略误报', tone: 'muted' },
  ignored: { label: '已忽略误报', tone: 'muted' },
};

function normalizeApps(raw) {
  const list = Array.isArray(raw?.apps)
    ? raw.apps
    : Array.isArray(raw?.ranking)
    ? raw.ranking
    : Array.isArray(raw?.items)
    ? raw.items
    : [];
  const overrides = Array.isArray(raw?.overrides) ? raw.overrides : [];
  const overrideMap = new Map();
  for (const ov of overrides) {
    if (ov?.app_id !== undefined) overrideMap.set(String(ov.app_id), ov);
  }
  const apps = list.map((item, idx) => {
    const appId = String(item.app_id ?? item.id ?? idx + 1);
    const ov = overrideMap.get(appId);
    const status = String(item.override_action || ov?.action || item.action || item.status || 'observe').toLowerCase();
    const domains = Array.isArray(item.domains)
      ? item.domains
      : item.domain
      ? [item.domain]
      : item.sni
      ? [item.sni]
      : [];
    return {
      app_id: appId,
      name: item.name || item.app_name || `应用 #${appId}`,
      category: item.category || '未分类',
      protocol: item.protocol || item.proto || 'TLS/SNI',
      match_source: item.match_source || item.source || (domains.length > 0 ? 'SNI / DNS' : '特征库 oaf.db'),
      domains,
      ports: Array.isArray(item.ports) ? item.ports.join(', ') : item.port ? String(item.port) : '',
      bytes: Number(item.bytes ?? item.total_bytes ?? 0),
      rate_bit_s: Number(item.rate_bit_s ?? item.bps ?? 0),
      flows: Number(item.flows ?? item.active_flows ?? 0),
      status,
      limit_down_bit_s: Number(item.limit_down_bit_s ?? ov?.download_bit_s ?? 0),
      limit_up_bit_s: Number(item.limit_up_bit_s ?? ov?.upload_bit_s ?? 0),
      note: item.note || ov?.reason || '',
    };
  });
  return {
    apps,
    overrides,
    obsPkts: raw?.obs_pkts ?? 12,
    ramOnly24h: raw?.ram_only_24h ?? true,
    signatureDb: raw?.signature_audit || raw?.signature_db || 'oaf.db (精确域名/SNI)',
    classificationMode: raw?.classification_mode || 'dns_nftset_sni_narrow_port',
    receipt: raw?.receipt || null,
  };
}

export async function renderAppsSubView(ctx) {
  const root = h('div', { class: 'stack traffic-apps-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    data: null,
    query: '',
    filter: 'all',
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/traffic/apps');
      state.data = normalizeApps(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function applyOverride(app, action, extra = {}) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止修改应用策略或误报纠正', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/traffic/apps/override', {
        app_id: app.app_id,
        app_name: app.name,
        action,
        ...extra,
      });
      state.lastReceipt = res?.receipt || null;
      const actionText =
        action === 'block'
          ? '已禁用'
          : action === 'rate_limit'
          ? '已应用限速'
          : action === 'ignore'
          ? '已标记忽略纠正误报'
          : '已恢复正常识别';
      notify(ctx, `${app.name}：${actionText}`, 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `操作失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function openLimitModal(app) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止设置应用限速', 'warn');
      return;
    }
    let downMbps = app.limit_down_bit_s > 0 ? String(Number((app.limit_down_bit_s / 1_000_000).toFixed(2))) : '20';
    let upMbps = app.limit_up_bit_s > 0 ? String(Number((app.limit_up_bit_s / 1_000_000).toFixed(2))) : '10';
    const body = h(
      'div',
      { style: { display: 'grid', gap: '10px' } },
      h('div', null, `为应用「${app.name}」设置流控速率上限（以标准 bit/s 提交）：`),
      h(
        'label',
        { class: 'field' },
        h('span', null, '下行上限 (Mbit/s)'),
        h('input', {
          class: 'input mono',
          type: 'number',
          min: '0',
          step: 'any',
          value: downMbps,
          onInput: (e) => {
            downMbps = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '上行上限 (Mbit/s)'),
        h('input', {
          class: 'input mono',
          type: 'number',
          min: '0',
          step: 'any',
          value: upMbps,
          onInput: (e) => {
            upMbps = e.target.value;
          },
        })
      )
    );
    openConfirmModal(ctx, {
      title: `应用限速 · ${app.name}`,
      body,
      actions: [
        { label: '取消' },
        {
          label: '保存限速',
          primary: true,
          onClick: () => {
            const download_bit_s = Math.max(0, Math.round((Number(downMbps) || 0) * 1_000_000));
            const upload_bit_s = Math.max(0, Math.round((Number(upMbps) || 0) * 1_000_000));
            if (download_bit_s === 0 && upload_bit_s === 0) {
              notify(ctx, '上行与下行上限不能同时为 0', 'warn');
              return false;
            }
            applyOverride(app, 'rate_limit', { download_bit_s, upload_bit_s });
          },
        },
      ],
    });
  }

  function render() {
    clearNode(root);
    const d = state.data;

    root.appendChild(
      renderSectionHeader(
        '应用流量识别榜单与误报纠偏',
        '基于首 12 包精确 SNI / Host / DNS 特征识别（零宽段裸 UDP 端口猜游戏），支持一键禁用、限速及手动忽略误报标签。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新榜单')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, '应用策略覆盖 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在读取 24h RAM 应用识别统计榜单...'));
      return;
    }
    if (!d) return;

    const blockedCnt = d.apps.filter((a) => a.status === 'block' || a.status === 'blocked').length;
    const limitedCnt = d.apps.filter((a) => a.status === 'rate_limit' || a.status === 'limit' || a.status === 'limited').length;
    const ignoredCnt = d.apps.filter((a) => a.status === 'ignore' || a.status === 'ignored').length;
    const totalBytes = d.apps.reduce((acc, a) => acc + (a.bytes || 0), 0);

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('已识别应用', String(d.apps.length), `24h 内存累计 ${fmtBytes(totalBytes)}`, 'info'),
        renderStatTile('首包观测窗口', `${d.obsPkts} pkts`, d.signatureDb, 'ok'),
        renderStatTile('已禁用 / 已限速', `${blockedCnt} / ${limitedCnt}`, '禁用写 L7 Drop 0x5351fffe', blockedCnt > 0 ? 'warn' : 'neutral'),
        renderStatTile('手动忽略误报', String(ignoredCnt), '纠正 IoT / 电视等误报标签', ignoredCnt > 0 ? 'info' : 'muted')
      )
    );

    root.appendChild(
      renderAlert(
        'info',
        '反误报识别说明（精确 SNI/DNS 归属）',
        '已移除对小米/绿米/云米 IoT（UDP 8053/8000）及电视随机高端口 P2P 产生误报的宽段裸 UDP 端口游戏归属规则。每条记录均透明展示匹配协议与域名来源，如发现残余误报可一键「忽略误报」。'
      )
    );

    const q = state.query.trim().toLowerCase();
    const filtered = d.apps.filter((a) => {
      if (state.filter === 'block' && a.status !== 'block' && a.status !== 'blocked') return false;
      if (state.filter === 'limit' && a.status !== 'rate_limit' && a.status !== 'limit' && a.status !== 'limited') return false;
      if (state.filter === 'ignore' && a.status !== 'ignore' && a.status !== 'ignored') return false;
      if (!q) return true;
      const hay = `${a.name} ${a.category} ${a.protocol} ${a.match_source} ${a.domains.join(' ')} ${a.ports}`.toLowerCase();
      return hay.includes(q);
    });

    const toolbar = h(
      'div',
      { style: { display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center', justifyContent: 'space-between', marginBottom: '10px' } },
      h('input', {
        class: 'input',
        type: 'search',
        placeholder: '按应用名 / 域名 / 协议 / 端口筛选...',
        value: state.query,
        style: { minWidth: '220px', flex: '1 1 220px' },
        onInput: (e) => {
          state.query = e.target.value;
          render();
        },
      }),
      h(
        'div',
        { style: { display: 'flex', flexWrap: 'wrap', gap: '6px' } },
        ...[
          { id: 'all', label: `全部 (${d.apps.length})` },
          { id: 'block', label: `已禁用 (${blockedCnt})` },
          { id: 'limit', label: `已限速 (${limitedCnt})` },
          { id: 'ignore', label: `已忽略误报 (${ignoredCnt})` },
        ].map((f) =>
          h(
            'button',
            {
              type: 'button',
              class: `btn btn-sm ${state.filter === f.id ? 'btn-primary' : ''}`.trim(),
              onClick: () => {
                state.filter = f.id;
                render();
              },
            },
            f.label
          )
        )
      )
    );

    const columns = [
      {
        label: '应用名称 / 分类',
        render: (r) =>
          h(
            'div',
            null,
            h('strong', null, r.name),
            h('div', { style: { fontSize: '11.5px', opacity: '0.75' } }, `${r.category} · ID ${r.app_id}`)
          ),
      },
      {
        label: '协议与域名/SNI 来源明细',
        render: (r) =>
          h(
            'div',
            { style: { display: 'grid', gap: '2px', fontSize: '12px' } },
            h('span', { class: 'mono' }, `${r.protocol} · 来源: ${r.match_source}`),
            r.domains.length > 0
              ? h('span', { class: 'mono', style: { fontSize: '11px', opacity: '0.82' } }, `域名: ${r.domains.slice(0, 3).join(', ')}${r.domains.length > 3 ? ` 等 ${r.domains.length} 项` : ''}`)
              : r.ports
              ? h('span', { class: 'mono', style: { fontSize: '11px', opacity: '0.82' } }, `端口: ${r.ports}`)
              : h('span', { style: { fontSize: '11px', opacity: '0.65' } }, '未上报具体域名明细')
          ),
      },
      {
        label: '24h 流量 / 实时速率',
        mono: true,
        align: 'right',
        render: (r) =>
          h(
            'div',
            null,
            h('div', null, fmtBytes(r.bytes)),
            h('div', { style: { fontSize: '11px', opacity: '0.75' } }, `${fmtBitRate(r.rate_bit_s)} · ${r.flows} 流`)
          ),
      },
      {
        label: '当前策略',
        render: (r) => {
          const meta = POLICY_BADGE[r.status] || POLICY_BADGE.normal;
          const limitSub =
            (r.status === 'rate_limit' || r.status === 'limit' || r.status === 'limited') && (r.limit_down_bit_s > 0 || r.limit_up_bit_s > 0)
              ? h('div', { class: 'mono', style: { fontSize: '11px', marginTop: '2px' } }, `↓${fmtBitRate(r.limit_down_bit_s)} ↑${fmtBitRate(r.limit_up_bit_s)}`)
              : null;
          return h('div', null, h('span', { class: `badge badge-${meta.tone}` }, meta.label), limitSub);
        },
      },
      {
        label: '一键管控 / 纠偏',
        render: (r) => {
          const isBlocked = r.status === 'block' || r.status === 'blocked';
          const isIgnored = r.status === 'ignore' || r.status === 'ignored';
          return h(
            'div',
            { style: { display: 'flex', flexWrap: 'wrap', gap: '5px' } },
            writeButton(
              ctx,
              {
                class: `btn btn-sm ${isBlocked ? '' : 'btn-danger'}`.trim(),
                onClick: () => applyOverride(r, isBlocked ? 'clear' : 'block'),
              },
              isBlocked ? '解除禁用' : '禁用'
            ),
            writeButton(ctx, { class: 'btn btn-sm', onClick: () => openLimitModal(r) }, '限速'),
            writeButton(
              ctx,
              {
                class: 'btn btn-sm',
                title: '若该设备（如电视/IoT）被误归类为此应用，可一键忽略纠正',
                onClick: () =>
                  applyOverride(r, isIgnored ? 'clear' : 'ignore', {
                    reason: isIgnored ? 'operator_clear' : 'manual_false_positive_correction',
                  }),
              },
              isIgnored ? '恢复识别' : '忽略误报'
            )
          );
        },
      },
    ];

    root.appendChild(
      renderCard(
        '应用流量排行与来源透明审计',
        h(
          'div',
          null,
          toolbar,
          renderDataTable(
            columns,
            filtered,
            d.apps.length === 0
              ? '当前 24h RAM 环中暂无已识别应用流量（产生连接并完成首 12 包识别后自动展示）'
              : '当前筛选条件下无匹配应用'
          )
        )
      )
    );

    if (d.overrides.length > 0) {
      const ovCols = [
        { label: '应用 ID / 名称', render: (o) => `${o.app_name || o.name || '--'} (${o.app_id ?? '--'})` },
        {
          label: '覆盖动作',
          render: (o) => {
            const m = POLICY_BADGE[String(o.action || '').toLowerCase()] || { label: o.action, tone: 'info' };
            return h('span', { class: `badge badge-${m.tone}` }, m.label);
          },
        },
        { label: '原因 / 备注', key: 'reason' },
        {
          label: '操作',
          render: (o) =>
            writeButton(
              ctx,
              {
                class: 'btn btn-sm',
                onClick: () => applyOverride({ app_id: String(o.app_id), name: o.app_name || String(o.app_id) }, 'clear'),
              },
              '撤销覆盖'
            ),
        },
      ];
      root.appendChild(renderCard('已生效手动覆盖与误报忽略清单', renderDataTable(ovCols, d.overrides)));
    }
  }

  await load();
  return root;
}
