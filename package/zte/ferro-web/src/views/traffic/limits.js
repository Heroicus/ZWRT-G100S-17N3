// FerroOS 4.0 M4.1 — 32-Slot Hardware MAC Rate-Limit Manager (ZTE_NPU_CTL_MAX_CLIENTS = 32)
// Strictly separates online / offline / programmed counters and enforces reject-on-33rd
// without auto-eviction, offline slot release, or silent software fallback.
import {
  h,
  fmtBitRate,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  clearNode,
  fmtCount,
  isReplay,
  notify,
  openConfirmModal,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const MAX_SLOTS = 32;
const MAC_RE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;

const SLOT_STATE_META = {
  configured_offline: { label: '离线等待上线', tone: 'muted', dot: '○' },
  configured_waiting_online: { label: '离线等待上线', tone: 'muted', dot: '○' },
  allocated_pending_hw: { label: '已占槽待硬件绑定', tone: 'info', dot: '◐' },
  slot_allocated_waiting_hw_bind: { label: '已占槽待硬件绑定', tone: 'info', dot: '◐' },
  hw_programmed: { label: '硬件已下发', tone: 'ok', dot: '●' },
  hw_enforced_observed: { label: '硬件限速已实测', tone: 'ok', dot: '●' },
  rate_limit_observed: { label: '硬件限速已实测', tone: 'ok', dot: '●' },
  hw_error: { label: '硬件写入失败', tone: 'danger', dot: '✕' },
  failed_or_exhausted: { label: '失败 / 槽满拒绝', tone: 'danger', dot: '✕' },
};

function renderSlotStateBadge(slot) {
  const raw = slot.state || (slot.error ? 'hw_error' : slot.programmed ? 'hw_programmed' : slot.online ? 'allocated_pending_hw' : 'configured_offline');
  const meta = SLOT_STATE_META[raw] || { label: String(raw), tone: 'info', dot: '◐' };
  const extra = slot.error ? ` (errno=${slot.error})` : '';
  return h('span', { class: `badge badge-${meta.tone}`, title: `state=${raw}` }, `${meta.dot} ${meta.label}${extra}`);
}

function normalizeSlotsData(raw) {
  const slots = Array.isArray(raw?.slots) ? raw.slots : Array.isArray(raw?.entries) ? raw.entries : [];
  const counts = raw?.counts || raw || {};
  const used = Number(counts.used ?? slots.length ?? 0);
  const max = Number(counts.max ?? MAX_SLOTS);
  const online = Number(counts.online ?? slots.filter((s) => s.online).length);
  const offline = Number(counts.offline ?? slots.filter((s) => !s.online).length);
  const programmed = Number(counts.programmed ?? slots.filter((s) => s.programmed && !s.error).length);
  const pendingHw = Number(counts.pending_hw ?? slots.filter((s) => !s.programmed && !s.error).length);
  const failedHw = Number(counts.failed_hw ?? slots.filter((s) => Number(s.error || 0) !== 0).length);
  return {
    used,
    max,
    remaining: Math.max(0, max - used),
    online,
    offline,
    programmed,
    pendingHw,
    failedHw,
    overflowPolicy: raw?.overflow_policy || 'reject_default',
    receipt: raw?.receipt || null,
    slots,
  };
}

function toBitPerSec(value, unit) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return 0;
  if (unit === 'mbps') return Math.round(num * 1_000_000);
  if (unit === 'kbps') return Math.round(num * 1_000);
  return Math.round(num);
}

export async function renderLimitsSubView(ctx) {
  const root = h('div', { class: 'stack traffic-limits-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    data: null,
    filter: 'all',
    lastReceipt: null,
    form: {
      mac: '',
      downVal: '100',
      upVal: '30',
      unit: 'mbps',
      burstBytes: '0',
      online: true,
    },
  };

  let tableAnchor = null;
  let macInputEl = null;

  function showSlotsExhaustedModal(apiErr, currentData) {
    const d = apiErr?.details || {};
    const used = d.used ?? currentData?.used ?? MAX_SLOTS;
    const max = d.max ?? currentData?.max ?? MAX_SLOTS;
    const online = d.online ?? currentData?.online ?? 0;
    const offline = d.offline ?? currentData?.offline ?? 0;
    const programmed = d.programmed ?? currentData?.programmed ?? 0;

    const body = h(
      'div',
      { style: { display: 'grid', gap: '10px' } },
      h(
        'p',
        { style: { margin: '0', fontWeight: '600', color: 'var(--rc-deg-ink, #9a4e08)' } },
        `硬件限速槽已满 ${used}/${max}，原有策略保持不变。`
      ),
      h(
        'div',
        {
          class: 'mono',
          style: {
            padding: '8px 10px',
            borderRadius: '6px',
            background: 'var(--bg-surface-alt, #f8fafc)',
            border: '1px solid var(--border-subtle, #e2e8f0)',
            fontSize: '12px',
          },
        },
        `当前占用: ${used}/${max} · 在线 ${online} · 离线保留 ${offline} · 硬件已下发 ${programmed}`
      ),
      h(
        'p',
        { style: { margin: '0', fontSize: '12.5px', opacity: '0.9' } },
        'ZX279133 NPU MAC 硬件限速表硬上限为 32 槽。系统严禁自动淘汰已有规则、严禁自动释放离线终端槽位、严禁静默降级为软件限速。请先手动管理并释放不需要的规则，或取消本次新增。'
      ),
      h(
        'div',
        { class: 'mono', style: { fontSize: '11.5px', opacity: '0.75' } },
        `code=${apiErr.code} · default_action=${d.default_action || 'reject_no_evict_no_silent_fallback'} · request_id=${apiErr.request_id}`
      )
    );

    openConfirmModal(ctx, {
      title: `硬件限速槽已满 ${used}/${max}`,
      body,
      actions: [
        {
          label: '取消新增',
          onClick: () => {
            notify(ctx, '已取消新增，原有 32 条硬件限速策略保持不变', 'info');
          },
        },
        {
          label: '管理已有规则',
          primary: true,
          onClick: () => {
            state.filter = offline > 0 ? 'offline' : 'all';
            render();
            tableAnchor?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
          },
        },
      ],
    });
  }

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/traffic/limits');
      state.data = normalizeSlotsData(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function submitSlot(ev) {
    ev?.preventDefault?.();
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止新增或修改硬件限速槽', 'warn');
      return;
    }
    const mac = state.form.mac.trim().toLowerCase();
    if (!MAC_RE.test(mac)) {
      notify(ctx, '请输入合法的单播 MAC 地址（例如 aa:bb:cc:dd:ee:ff）', 'warn');
      return;
    }
    const downBps = toBitPerSec(state.form.downVal, state.form.unit);
    const upBps = toBitPerSec(state.form.upVal, state.form.unit);
    if (downBps === 0 && upBps === 0) {
      notify(ctx, '上行与下行限速不能同时为 0；如需取消限速请点击释放槽位', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/traffic/limits', {
        mac,
        download_bit_s: downBps,
        upload_bit_s: upBps,
        burst_bytes: Math.max(0, Math.floor(Number(state.form.burstBytes) || 0)),
        online: Boolean(state.form.online),
      });
      state.lastReceipt = res?.receipt || null;
      notify(ctx, `已提交 MAC ${mac} 硬限速规则（${res?.action || 'updated'}）`, 'ok');
      await load();
    } catch (err) {
      const apiErr = parseApiError(err);
      if (apiErr.code === 'HARDWARE_SLOTS_EXHAUSTED' || apiErr.status === 409 && String(apiErr.message).includes('32')) {
        showSlotsExhaustedModal(apiErr, state.data);
        return;
      }
      state.error = err;
      notify(ctx, `提交失败 [${apiErr.code}]: ${apiErr.message}`, 'danger');
      render();
    }
  }

  async function releaseSlot(mac) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止释放硬件限速槽', 'warn');
      return;
    }
    openConfirmModal(ctx, {
      title: '确认释放硬件限速槽',
      body: h(
        'div',
        null,
        `确认显式释放终端 `,
        h('span', { class: 'mono' }, mac),
        ' 的 NPU 硬件限速槽？释放后该槽位立即可供新规则使用。'
      ),
      actions: [
        { label: '取消' },
        {
          label: '确认释放',
          danger: true,
          onClick: async () => {
            try {
              await ctx.api.del(`/api/v2/traffic/limits?mac=${encodeURIComponent(mac)}`);
              notify(ctx, `已释放 ${mac} 硬件限速槽`, 'ok');
              await load();
            } catch (err) {
              const apiErr = parseApiError(err);
              notify(ctx, `释放失败 [${apiErr.code}]: ${apiErr.message}`, 'danger');
            }
          },
        },
      ],
    });
  }

  function prefillSlot(slot) {
    state.form.mac = slot.mac || '';
    const downBps = Number(slot.download_bit_s ?? Number(slot.down_kbps || 0) * 1000);
    const upBps = Number(slot.upload_bit_s ?? Number(slot.up_kbps || 0) * 1000);
    state.form.unit = 'mbps';
    state.form.downVal = downBps > 0 ? String(Number((downBps / 1_000_000).toFixed(2))) : '0';
    state.form.upVal = upBps > 0 ? String(Number((upBps / 1_000_000).toFixed(2))) : '0';
    state.form.burstBytes = String(slot.burst_bytes || 0);
    state.form.online = Boolean(slot.online);
    render();
    macInputEl?.focus?.();
  }

  function renderSlotMatrix(data) {
    const cells = [];
    for (let i = 0; i < data.max; i++) {
      const entry = data.slots.find((s) => s.slot === i) || data.slots[i] || null;
      const occupied = Boolean(entry);
      const st = entry?.state || (entry?.error ? 'hw_error' : entry?.programmed ? 'hw_programmed' : entry?.online ? 'allocated_pending_hw' : 'configured_offline');
      const toneBg = !occupied
        ? 'var(--bg-surface-alt, #f8fafc)'
        : st === 'hw_error'
        ? 'var(--rc-fail-bg, #fef2f2)'
        : st === 'hw_programmed' || st === 'hw_enforced_observed'
        ? 'var(--rc-direct-bg, #ecfdf5)'
        : st === 'allocated_pending_hw'
        ? 'var(--rc-corr-bg, #eff4f9)'
        : 'var(--rc-unk-bg, #f3f4f6)';
      const toneBorder = !occupied
        ? '1px dashed var(--border-default, #d6dee9)'
        : st === 'hw_error'
        ? '1px solid var(--rc-fail-border, #fca5a5)'
        : st === 'hw_programmed' || st === 'hw_enforced_observed'
        ? '1px solid var(--rc-direct-border, #a7f3d0)'
        : st === 'allocated_pending_hw'
        ? '1px solid var(--rc-corr-border, #c3d4e6)'
        : '1px dashed var(--rc-unk-border, #9ca3af)';
      cells.push(
        h(
          'button',
          {
            type: 'button',
            class: 'slot-cell mono',
            title: occupied
              ? `槽位 #${i} · ${entry.mac} · ${SLOT_STATE_META[st]?.label || st}`
              : `空闲硬件槽 #${i}（点击填写新增规则）`,
            style: {
              padding: '6px 4px',
              borderRadius: '6px',
              border: toneBorder,
              background: toneBg,
              fontSize: '11px',
              cursor: 'pointer',
              textAlign: 'center',
              color: 'var(--ink-primary, #0f172a)',
            },
            onClick: () => {
              if (occupied) {
                prefillSlot(entry);
              } else {
                state.form.mac = '';
                render();
                macInputEl?.focus?.();
              }
            },
          },
          h('div', { style: { fontWeight: '700' } }, `#${String(i).padStart(2, '0')}`),
          h(
            'div',
            { style: { fontSize: '10px', opacity: occupied ? '0.9' : '0.5', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } },
            occupied ? entry.mac.slice(-8) : '空闲'
          )
        )
      );
    }
    return h(
      'div',
      {
        style: {
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(74px, 1fr))',
          gap: '6px',
        },
      },
      ...cells
    );
  }

  function render() {
    clearNode(root);
    const d = state.data;
    const replay = isReplay(ctx);

    root.appendChild(
      renderSectionHeader(
        '32 槽硬件 MAC 精准限速（NPU PPU D-14）',
        '严格分离在线、离线保留与内核硬件已写入三计数；第 33 条默认拒绝并保持原有策略不变，绝不自动淘汰或静默降级软限速。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新回读')
        )
      )
    );

    if (state.error) {
      root.appendChild(renderApiError(state.error, load));
    }

    if (state.lastReceipt) {
      root.appendChild(renderReceiptBar(state.lastReceipt, '最近槽位操作 5D 收据'));
    }

    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在读取 ZX279133 NPU 32 硬限速槽位状态...'));
      return;
    }

    if (!d) return;

    // 1. Separated KPI counters (NEVER conflate online / offline / programmed!)
    const fullTone = d.used >= d.max ? 'danger' : d.used >= 28 ? 'warn' : 'ok';
    root.appendChild(
      h(
        'div',
        {
          class: 'stat-grid',
          style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' },
        },
        renderStatTile('硬件槽位总占用', `${d.used} / ${d.max}`, `剩余空闲 ${d.remaining} 槽 · 满槽策略: 拒绝第 33 槽`, fullTone),
        renderStatTile('在线占用 (online)', fmtCount(d.online), '当前在线且已配置限速的终端', 'info'),
        renderStatTile('离线保留 (offline)', fmtCount(d.offline), '离线不自动释放，须人工回收', d.offline > 0 ? 'warn' : 'neutral'),
        renderStatTile('硬件已下发 (programmed)', fmtCount(d.programmed), `待硬件绑定 ${d.pendingHw} · 错误 ${d.failedHw}`, d.failedHw > 0 ? 'danger' : d.programmed > 0 ? 'ok' : 'muted')
      )
    );

    if (d.used >= d.max) {
      root.appendChild(
        renderAlert(
          'warn',
          `硬件限速槽已满 ${d.used}/${d.max}`,
          '已达 ZX279133 NPU 32 槽硬上限：仍可原地修改已有 MAC 速率；新增第 33 条将被后端以 409 HARDWARE_SLOTS_EXHAUSTED 拒绝，原有策略保持不变。'
        )
      );
    }

    // 2. 32-Slot Visual Matrix Card
    root.appendChild(
      renderCard(
        '32 槽硬件槽位矩阵（点击已占槽位回填编辑，点击空闲槽位新增）',
        renderSlotMatrix(d),
        h(
          'div',
          { style: { display: 'flex', flexWrap: 'wrap', gap: '8px', fontSize: '11.5px' } },
          h('span', { class: 'badge badge-muted' }, '○ 离线等待上线'),
          h('span', { class: 'badge badge-info' }, '◐ 已占槽待硬件绑定'),
          h('span', { class: 'badge badge-ok' }, '● 硬件已下发 / 已实测'),
          h('span', { class: 'badge badge-danger' }, '✕ 硬件写入失败')
        )
      )
    );

    // 3. Add / Update Hardware MAC Rate-Limit Form
    macInputEl = h('input', {
      class: 'input mono',
      type: 'text',
      placeholder: 'aa:bb:cc:dd:ee:ff',
      value: state.form.mac,
      disabled: replay,
      onInput: (e) => {
        state.form.mac = e.target.value;
      },
    });
    const downInput = h('input', {
      class: 'input mono',
      type: 'number',
      min: '0',
      step: 'any',
      value: state.form.downVal,
      disabled: replay,
      onInput: (e) => {
        state.form.downVal = e.target.value;
      },
    });
    const upInput = h('input', {
      class: 'input mono',
      type: 'number',
      min: '0',
      step: 'any',
      value: state.form.upVal,
      disabled: replay,
      onInput: (e) => {
        state.form.upVal = e.target.value;
      },
    });
    const unitSelect = h(
      'select',
      {
        class: 'select',
        disabled: replay,
        onChange: (e) => {
          state.form.unit = e.target.value;
        },
      },
      h('option', { value: 'mbps', selected: state.form.unit === 'mbps' }, 'Mbit/s'),
      h('option', { value: 'kbps', selected: state.form.unit === 'kbps' }, 'kbit/s'),
      h('option', { value: 'bps', selected: state.form.unit === 'bps' }, 'bit/s')
    );
    const burstInput = h('input', {
      class: 'input mono',
      type: 'number',
      min: '0',
      value: state.form.burstBytes,
      disabled: replay,
      onInput: (e) => {
        state.form.burstBytes = e.target.value;
      },
    });

    const presets = [
      { label: '10M / 5M', down: '10', up: '5' },
      { label: '50M / 20M', down: '50', up: '20' },
      { label: '100M / 30M', down: '100', up: '30' },
      { label: '500M / 100M', down: '500', up: '100' },
    ];

    const formEl = h(
      'form',
      { onSubmit: submitSlot, style: { display: 'grid', gap: '10px' } },
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '10px' } },
        h('label', { class: 'field' }, h('span', null, '单播 MAC 地址'), macInputEl),
        h('label', { class: 'field' }, h('span', null, '下行限速 (Download)'), downInput),
        h('label', { class: 'field' }, h('span', null, '上行限速 (Upload)'), upInput),
        h('label', { class: 'field' }, h('span', null, '速率单位（提交自动换算 bit/s）'), unitSelect),
        h('label', { class: 'field' }, h('span', null, '突发缓冲 Burst (Bytes)'), burstInput)
      ),
      h(
        'div',
        { style: { display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center', justifyContent: 'space-between' } },
        h(
          'div',
          { style: { display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center' } },
          h('span', { style: { fontSize: '12px', opacity: '0.8' } }, '常用档位:'),
          ...presets.map((p) =>
            writeButton(
              ctx,
              {
                class: 'btn btn-sm',
                onClick: () => {
                  state.form.unit = 'mbps';
                  state.form.downVal = p.down;
                  state.form.upVal = p.up;
                  render();
                },
              },
              p.label
            )
          )
        ),
        writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, d.used >= d.max ? '提交（原地更新或校验 32 槽上限）' : '写入硬件限速槽')
      )
    );

    root.appendChild(
      renderCard(
        '新增 / 更新终端硬件限速规则',
        formEl,
        h(
          'span',
          { style: { fontSize: '12px', opacity: '0.85' } },
          '统一按标准 API 单位 bit/s 提交（upload_bit_s / download_bit_s）；占槽返回 OK 不等于硬件已下发，需待内核 GET_CLIENTS 回读 programmed=true。'
        )
      )
    );

    // 4. Filterable Existing Rules Table
    const filterItems = [
      { id: 'all', label: `全部 (${d.slots.length})` },
      { id: 'online', label: `在线 (${d.online})` },
      { id: 'offline', label: `离线保留 (${d.offline})` },
      { id: 'programmed', label: `硬件已下发 (${d.programmed})` },
      { id: 'pending', label: `待绑定/失败 (${d.pendingHw + d.failedHw})` },
    ];

    const filtered = d.slots.filter((s) => {
      if (state.filter === 'online') return Boolean(s.online);
      if (state.filter === 'offline') return !s.online;
      if (state.filter === 'programmed') return Boolean(s.programmed && !s.error);
      if (state.filter === 'pending') return !s.programmed || Number(s.error || 0) !== 0;
      return true;
    });

    const columns = [
      { label: '槽位', mono: true, render: (r) => (r.slot !== null && r.slot !== undefined ? `#${r.slot}` : '待分配') },
      { label: '终端 MAC', key: 'mac', mono: true },
      {
        label: '在线状态',
        render: (r) => h('span', { class: `badge ${r.online ? 'badge-ok' : 'badge-muted'}` }, r.online ? '在线' : '离线保留'),
      },
      {
        label: '5 态硬件生命周期',
        render: (r) => renderSlotStateBadge(r),
      },
      {
        label: '下行上限',
        mono: true,
        align: 'right',
        render: (r) => fmtBitRate(r.download_bit_s ?? Number(r.down_kbps || 0) * 1000),
      },
      {
        label: '上行上限',
        mono: true,
        align: 'right',
        render: (r) => fmtBitRate(r.upload_bit_s ?? Number(r.up_kbps || 0) * 1000),
      },
      {
        label: '硬件回读',
        mono: true,
        render: (r) => (r.error ? `ERR ${r.error}` : r.programmed ? 'programmed=true' : 'programmed=false'),
      },
      {
        label: '操作',
        render: (r) =>
          h(
            'div',
            { style: { display: 'flex', gap: '6px' } },
            writeButton(ctx, { class: 'btn btn-sm', onClick: () => prefillSlot(r) }, '编辑'),
            writeButton(ctx, { class: 'btn btn-sm btn-danger', onClick: () => releaseSlot(r.mac) }, '释放槽位')
          ),
      },
    ];

    tableAnchor = renderCard(
      h(
        'div',
        { style: { display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center', justifyContent: 'space-between', width: '100%' } },
        h('h3', { style: { margin: '0' } }, '已有硬件限速槽明细'),
        h(
          'div',
          { style: { display: 'flex', flexWrap: 'wrap', gap: '6px' } },
          ...filterItems.map((fi) =>
            h(
              'button',
              {
                type: 'button',
                class: `btn btn-sm ${state.filter === fi.id ? 'btn-primary' : ''}`.trim(),
                onClick: () => {
                  state.filter = fi.id;
                  render();
                },
              },
              fi.label
            )
          )
        )
      ),
      renderDataTable(
        columns,
        filtered,
        state.filter === 'all' ? '当前尚未配置硬件 MAC 限速规则（32/32 槽位全部空闲）' : '当前筛选条件下无匹配槽位'
      )
    );
    root.appendChild(tableAnchor);
  }

  await load();
  return root;
}
