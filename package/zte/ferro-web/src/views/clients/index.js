// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Client Panorama — iKuai Pro Device Manager, Multi-Tab Control Modal & Group Policy Workbench

import {
  h,
  fmtBitRate,
  fmtBytes,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderSignalBars,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';
import { renderDeviceIconSvg } from '../../lib/icons.js';

const GROUPS_STORAGE_KEY = 'ferro_client_groups_v1';
const POLICIES_STORAGE_KEY = 'ferro_client_policies_v1';

const LIMIT_PRESETS = [
  { label: '不限速', up: 0, down: 0 },
  { label: '10M', up: 10, down: 10 },
  { label: '50M', up: 20, down: 50 },
  { label: '100M', up: 50, down: 100 },
  { label: '200M', up: 50, down: 200 },
];

const QUEUE_OPTIONS = [
  { value: 'Q0', label: 'Q0 · 电竞极速' },
  { value: 'Q1', label: 'Q1 · 语音会议' },
  { value: 'Q2', label: 'Q2 · 网页交互' },
  { value: 'Q4', label: 'Q4 · 常规默认' },
  { value: 'Q6', label: 'Q6 · 影音下载' },
  { value: 'Q7', label: 'Q7 · 后台低优' },
];

const SCHEDULE_OPTIONS = [
  { value: '全天生效', label: '全天生效 (00:00-24:00)' },
  { value: '工作日夜间 22:00-07:00', label: '工作日夜间 (22:00-07:00)' },
  { value: '学习时段 19:00-21:30', label: '学习时段 (19:00-21:30)' },
  { value: '周末白天 09:00-18:00', label: '周末白天 (09:00-18:00)' },
];

function normMac(mac) {
  return String(mac || '').trim().toUpperCase();
}

function readLocalList(key) {
  try {
    if (typeof localStorage === 'undefined') return [];
    const raw = localStorage.getItem(key);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function writeLocalList(key, list) {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(key, JSON.stringify(list));
  } catch (_) {
    // ignore storage quota errors
  }
}

function isWifiClient(c) {
  return c?.access_type === 'wifi' || c?.access === 'MLO' || Boolean(c?.mld_sta) || Boolean(c?.wifi_standard);
}

function isMloClient(c) {
  return Boolean(c?.mld_sta) || c?.access === 'MLO' || String(c?.wifi_standard || '').toUpperCase().includes('MLO');
}

function isLimitedClient(c) {
  return c?.hw_slot_index != null || Number(c?.upload_bit_s || 0) > 0 || Number(c?.download_bit_s || 0) > 0;
}

function isSlotExhaustedError(err) {
  if (!err) return false;
  if (typeof err.isSlotExhausted === 'function' && err.isSlotExhausted()) return true;
  return err.status === 409 && err.code === 'HARDWARE_SLOTS_EXHAUSTED';
}

function formatAccessLabel(c) {
  if (!isWifiClient(c)) return '有线网口';
  if (c.wifi_standard) return c.wifi_standard;
  return isMloClient(c) ? 'Wi-Fi 7 MLO' : 'Wi-Fi';
}

function formatPhyRate(c) {
  if (isWifiClient(c)) {
    const rx = c.rx_rate_mbps != null ? `${c.rx_rate_mbps}M` : '--';
    const tx = c.tx_rate_mbps != null ? `${c.tx_rate_mbps}M` : '--';
    if (rx !== '--' || tx !== '--') return `↓${rx} / ↑${tx}`;
  }
  if (Number(c.rx_bit_s || 0) > 0 || Number(c.tx_bit_s || 0) > 0) {
    return `↓${fmtBitRate(c.rx_bit_s)} / ↑${fmtBitRate(c.tx_bit_s)}`;
  }
  return '--';
}

function ipToSortableNum(ip) {
  const parts = String(ip || '').split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return 0xffffffff;
  return ((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3];
}

function formatErrorHint(err) {
  if (!err) return '未知错误';
  const reqId = err.request_id ? ` [${err.request_id}]` : '';
  return `${err.message || err.code || String(err)}${reqId}`;
}

async function applyHardwareLimit(ctx, mac, upMbps, downMbps, online = true) {
  const up = Math.max(0, Number(upMbps || 0));
  const down = Math.max(0, Number(downMbps || 0));
  if (up === 0 && down === 0) {
    await ctx.api.del(`/api/v2/traffic/limits?mac=${encodeURIComponent(mac)}`);
    return 'cleared';
  }
  await ctx.api.post('/api/v2/traffic/limits', {
    mac,
    upload_bit_s: Math.round(up * 1_000_000),
    download_bit_s: Math.round(down * 1_000_000),
    online: Boolean(online),
  });
  return 'applied';
}

function openClientControlModal(ctx, client, initialTab, onDone) {
  const replay = Boolean(ctx.api?.isReplayMode?.());
  let currentTab = initialTab || 'info';
  let currentClient = { ...client };
  let connState = { loading: false, loaded: false, error: null, complete: true, rows: [] };
  let connFilter = 'all';

  const bodyRoot = h('div', { class: 'stack', style: { gap: '14px' } });
  const tabsHost = h('div', { class: 'modal-tabs', role: 'tablist' });
  const panelHost = h('div', { class: 'stack', style: { gap: '14px' } });
  const noticeHost = h('div', null);

  function showInlineAlert(tone, title, msg) {
    while (noticeHost.firstChild) noticeHost.removeChild(noticeHost.firstChild);
    if (title || msg) noticeHost.appendChild(renderAlert(tone, title, msg));
  }

  function renderHeaderBanner() {
    const wifi = isWifiClient(currentClient);
    const mlo = isMloClient(currentClient);
    const badges = [
      currentClient.blocked
        ? renderBadge('danger', '已断网')
        : renderBadge(currentClient.online === false ? 'muted' : 'ok', currentClient.online === false ? '离线' : '在线'),
      renderBadge(mlo ? 'info' : wifi ? 'ok' : 'muted', formatAccessLabel(currentClient)),
    ];
    if (isLimitedClient(currentClient)) {
      badges.push(
        renderBadge(
          'warn',
          `限速 ↑${fmtBitRate(currentClient.upload_bit_s)} / ↓${fmtBitRate(currentClient.download_bit_s)}`
        )
      );
    }
    return h(
      'div',
      {
        class: 'row',
        style: {
          padding: '12px 14px',
          borderRadius: '14px',
          background: 'var(--soft)',
          border: '1px solid var(--line)',
          justifyContent: 'space-between',
        },
      },
      h(
        'div',
        { class: 'row', style: { gap: '12px' } },
        renderDeviceIconSvg(currentClient.hostname, wifi ? 'wifi' : 'wired', mlo),
        h(
          'div',
          null,
          h('div', { style: { fontSize: '15px', fontWeight: 660 } }, currentClient.hostname || '未命名设备'),
          h(
            'div',
            { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } },
            `${currentClient.ip || '--'} · ${currentClient.mac}`
          )
        )
      ),
      h('div', { class: 'row', style: { gap: '6px' } }, ...badges)
    );
  }

  const headerHost = h('div', null, renderHeaderBanner());

  function refreshHeaderBanner() {
    while (headerHost.firstChild) headerHost.removeChild(headerHost.firstChild);
    headerHost.appendChild(renderHeaderBanner());
  }

  const modalTabs = [
    { id: 'info', label: '基本信息与备注' },
    { id: 'limit', label: '硬件限速' },
    { id: 'conns', label: '实时连接明细' },
    { id: 'block', label: '断网管控' },
  ];

  function paintTabs() {
    while (tabsHost.firstChild) tabsHost.removeChild(tabsHost.firstChild);
    for (const t of modalTabs) {
      tabsHost.appendChild(
        h(
          'button',
          {
            type: 'button',
            role: 'tab',
            class: `btn btn-sm ${currentTab === t.id ? 'btn-primary' : ''}`.trim(),
            'aria-selected': currentTab === t.id ? 'true' : 'false',
            onClick: () => {
              currentTab = t.id;
              showInlineAlert('', '', '');
              paintTabs();
              paintPanel();
            },
          },
          t.label
        )
      );
    }
  }

  async function loadClientConnections() {
    connState = { ...connState, loading: true, error: null };
    paintPanel();
    try {
      const res = await ctx.api.get('/api/v2/overview/connections?limit=512');
      const allRows = Array.isArray(res?.connections) ? res.connections : [];
      const ip = String(currentClient.ip || '').trim();
      const matched = ip
        ? allRows.filter((row) => row.src === ip || row.dst === ip)
        : [];
      connState = {
        loading: false,
        loaded: true,
        error: null,
        complete: res?.complete !== false,
        rows: matched,
      };
    } catch (err) {
      connState = {
        loading: false,
        loaded: true,
        error: formatErrorHint(err),
        complete: true,
        rows: [],
      };
    }
    if (currentTab === 'conns') paintPanel();
  }

  function renderInfoTab() {
    const wifi = isWifiClient(currentClient);
    const nameInput = h('input', {
      class: 'input',
      type: 'text',
      placeholder: '输入便于识别的设备备注名，如：客厅电视 / 主力 Mac',
      value: currentClient.hostname || '',
      disabled: replay,
    });
    const ipInput = h('input', {
      class: 'input mono',
      type: 'text',
      placeholder: '例如 192.168.100.20',
      value: currentClient.ip || '',
      disabled: replay,
    });

    const sigText =
      wifi && currentClient.signal_dbm != null && Number(currentClient.signal_dbm) < 0
        ? h(
            'div',
            { class: 'row', style: { gap: '8px' } },
            renderSignalBars(currentClient.signal_dbm),
            currentClient.snr != null
              ? h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `信噪比 ${currentClient.snr} dB`)
              : null
          )
        : h('span', { class: 'mono', style: { color: 'var(--muted)' } }, wifi ? '未上报' : '有线直连');

    const infoDl = h(
      'dl',
      { class: 'kv-list' },
      h('dt', null, 'MAC 地址'),
      h('dd', { class: 'mono' }, currentClient.mac || '--'),
      h('dt', null, 'IP 地址'),
      h('dd', { class: 'mono' }, currentClient.ip || '--'),
      h('dt', null, '接入方式'),
      h('dd', null, `${formatAccessLabel(currentClient)}${currentClient.interface ? ` (${currentClient.interface})` : ''}`),
      h('dt', null, '无线信号'),
      h('dd', null, sigText),
      h('dt', null, '协商速率'),
      h('dd', { class: 'mono' }, formatPhyRate(currentClient)),
      h('dt', null, '活跃连接 / 硬解'),
      h('dd', { class: 'mono' }, `${currentClient.active_conns || 0} 条活跃 / ${currentClient.hw_offload_conns || 0} 条硬件加速`)
    );

    const renameBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        disabled: replay,
        onClick: async () => {
          const newName = String(nameInput.value || '').trim();
          if (!newName) {
            showInlineAlert('warn', '请输入设备备注名', '备注名称不能为空。');
            return;
          }
          try {
            await ctx.api.post(`/api/v2/clients/${encodeURIComponent(currentClient.mac)}/action`, {
              action: 'rename',
              hostname: newName,
              name: newName,
              ip: currentClient.ip || '',
            });
            currentClient = { ...currentClient, hostname: newName };
            refreshHeaderBanner();
            showInlineAlert('ok', '备注名已保存', `设备已重命名为「${newName}」并持久化生效。`);
            ctx.store.toast(`已更新设备备注：${newName}`, 'ok');
            if (onDone) await onDone();
          } catch (err) {
            showInlineAlert('danger', '保存备注失败', formatErrorHint(err));
          }
        },
      },
      '保存备注'
    );

    const bindBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn',
        disabled: replay,
        onClick: async () => {
          const bindIp = String(ipInput.value || '').trim();
          const host = String(nameInput.value || currentClient.hostname || 'host').trim();
          if (!bindIp) {
            showInlineAlert('warn', '请输入静态 IP 地址', '绑定静态租约需要填写有效的局域网 IPv4 地址。');
            return;
          }
          try {
            await ctx.api.post(`/api/v2/clients/${encodeURIComponent(currentClient.mac)}/action`, {
              action: 'static_bind',
              ip: bindIp,
              hostname: host,
            });
            currentClient = { ...currentClient, ip: bindIp, hostname: host };
            refreshHeaderBanner();
            showInlineAlert('ok', '静态 IP 绑定成功', `${currentClient.mac} 已固定分配 ${bindIp}。`);
            ctx.store.toast(`已绑定静态 IP：${bindIp}`, 'ok');
            if (onDone) await onDone();
          } catch (err) {
            showInlineAlert('danger', '静态 IP 绑定失败', formatErrorHint(err));
          }
        },
      },
      '一键绑定静态 IP'
    );

    return h(
      'div',
      { class: 'stack', style: { gap: '16px' } },
      infoDl,
      h(
        'div',
        { style: { borderTop: '1px solid var(--line)', paddingTop: '14px' }, class: 'stack' },
        h(
          'div',
          { class: 'field' },
          h('label', null, '修改设备备注名'),
          h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, nameInput, renameBtn)
        ),
        h(
          'div',
          { class: 'field' },
          h('label', null, '固定局域网 IP（DHCP 静态租约）'),
          h('div', { class: 'row', style: { flexWrap: 'nowrap' } }, ipInput, bindBtn)
        )
      )
    );
  }

  function renderLimitTab() {
    const upInput = h('input', {
      class: 'input mono',
      type: 'number',
      min: 0,
      max: 10000,
      placeholder: '0 表示不限速',
      value: currentClient.upload_bit_s ? Math.round(currentClient.upload_bit_s / 1_000_000) : '',
      disabled: replay,
    });
    const downInput = h('input', {
      class: 'input mono',
      type: 'number',
      min: 0,
      max: 10000,
      placeholder: '0 表示不限速',
      value: currentClient.download_bit_s ? Math.round(currentClient.download_bit_s / 1_000_000) : '',
      disabled: replay,
    });

    const presetRow = h(
      'div',
      { class: 'row', style: { gap: '6px' } },
      ...LIMIT_PRESETS.map((p) =>
        h(
          'button',
          {
            type: 'button',
            class: 'scenario-pill',
            disabled: replay,
            onClick: () => {
              upInput.value = p.up === 0 ? '0' : String(p.up);
              downInput.value = p.down === 0 ? '0' : String(p.down);
            },
          },
          p.up === 0 && p.down === 0 ? p.label : `${p.label} (↑${p.up}/↓${p.down})`
        )
      )
    );

    const slotInfo =
      currentClient.hw_slot_index != null
        ? renderAlert(
            'info',
            `已分配硬件限速槽位 #${currentClient.hw_slot_index}`,
            `当前生效：上行 ${fmtBitRate(currentClient.upload_bit_s)} · 下行 ${fmtBitRate(currentClient.download_bit_s)}（由 ZX279133 NPU 令牌桶硬件执行）。`
          )
        : renderAlert(
            'info',
            '当前未启用硬件限速',
            '全机共 32 个硬件 MAC 限速槽位，下发后直入 NPU 硬件令牌桶，不消耗双核 CPU 转发算力。'
          );

    const applyBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        disabled: replay,
        onClick: async () => {
          const upMbps = Math.max(0, Number(upInput.value || 0));
          const downMbps = Math.max(0, Number(downInput.value || 0));
          try {
            const res = await applyHardwareLimit(ctx, currentClient.mac, upMbps, downMbps, currentClient.online !== false);
            if (res === 'cleared') {
              currentClient = { ...currentClient, hw_slot_index: null, upload_bit_s: 0, download_bit_s: 0 };
              refreshHeaderBanner();
              showInlineAlert('ok', '已解除硬件限速', '该终端已恢复不限速，对应硬件槽位已释放。');
              ctx.store.toast('已解除该终端限速', 'ok');
            } else {
              currentClient = {
                ...currentClient,
                hw_slot_index: currentClient.hw_slot_index ?? 0,
                upload_bit_s: Math.round(upMbps * 1_000_000),
                download_bit_s: Math.round(downMbps * 1_000_000),
              };
              refreshHeaderBanner();
              showInlineAlert('ok', '硬件限速已下发', `上行 ${upMbps || '不限'} Mbps · 下行 ${downMbps || '不限'} Mbps 已写入 32 槽硬件限速表。`);
              ctx.store.toast('终端硬件限速已生效', 'ok');
            }
            if (onDone) await onDone();
          } catch (err) {
            if (isSlotExhaustedError(err)) {
              showInlineAlert(
                'danger',
                '硬件限速槽位已满（32/32）',
                '原有 32 条硬件限速策略保持不变，不会自动淘汰已有规则，也不会静默降级为软件限速。请先释放闲置槽位后再新增。'
              );
              ctx.store.toast('硬件限速槽位已满 32/32，原有策略保持不变', 'danger');
            } else {
              showInlineAlert('danger', '限速下发失败', formatErrorHint(err));
            }
          }
        },
      },
      '应用硬件限速'
    );

    const clearBtn = isLimitedClient(currentClient)
      ? h(
          'button',
          {
            type: 'button',
            class: 'btn btn-danger',
            disabled: replay,
            onClick: async () => {
              try {
                await applyHardwareLimit(ctx, currentClient.mac, 0, 0, currentClient.online !== false);
                upInput.value = '0';
                downInput.value = '0';
                currentClient = { ...currentClient, hw_slot_index: null, upload_bit_s: 0, download_bit_s: 0 };
                refreshHeaderBanner();
                paintPanel();
                showInlineAlert('ok', '已解除硬件限速', '该终端已恢复满速并释放硬件槽位。');
                ctx.store.toast('已释放终端限速槽位', 'ok');
                if (onDone) await onDone();
              } catch (err) {
                showInlineAlert('danger', '解除限速失败', formatErrorHint(err));
              }
            },
          },
          '解除限速'
        )
      : null;

    return h(
      'div',
      { class: 'stack', style: { gap: '14px' } },
      slotInfo,
      h('div', { class: 'field' }, h('label', null, '快捷限速预设'), presetRow),
      h(
        'div',
        { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps)'), upInput),
        h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps)'), downInput)
      ),
      h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, clearBtn, applyBtn)
    );
  }

  function renderConnsTab() {
    if (!connState.loaded && !connState.loading) {
      loadClientConnections();
    }
    if (connState.loading) {
      return h('div', { class: 'empty-box' }, '正在读取该终端的实时活跃连接与硬件加速状态…');
    }
    if (connState.error) {
      return renderAlert('danger', '连接明细加载失败', connState.error);
    }

    const total = connState.rows.length;
    const hwCnt = connState.rows.filter((r) => r.hw_offload).length;
    const swCnt = connState.rows.filter((r) => !r.hw_offload).length;
    const filtered = connState.rows.filter((r) => {
      if (connFilter === 'hw') return Boolean(r.hw_offload);
      if (connFilter === 'sw') return !r.hw_offload;
      return true;
    });

    const toolbar = h(
      'div',
      { class: 'spread' },
      h(
        'div',
        { class: 'row', style: { gap: '6px' } },
        ...[
          { id: 'all', label: `全部 (${total})` },
          { id: 'hw', label: `NPU 硬解 (${hwCnt})` },
          { id: 'sw', label: `软件转发 (${swCnt})` },
        ].map((f) =>
          h(
            'button',
            {
              type: 'button',
              class: `btn btn-sm ${connFilter === f.id ? 'btn-primary' : ''}`.trim(),
              onClick: () => {
                connFilter = f.id;
                paintPanel();
              },
            },
            f.label
          )
        )
      ),
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        connState.complete ? null : renderBadge('warn', '仅展示前 512 条'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: loadClientConnections }, '刷新')
      )
    );

    const table = renderDataTable(
      [
        {
          key: 'proto',
          label: '协议',
          render: (r) => renderBadge(r.proto === 'tcp' ? 'info' : 'muted', String(r.proto || '--').toUpperCase()),
        },
        {
          key: 'src',
          label: '源地址',
          mono: true,
          render: (r) => `${r.src || '--'}${r.sport ? `:${r.sport}` : ''}`,
        },
        {
          key: 'dst',
          label: '目标地址',
          mono: true,
          render: (r) => `${r.dst || '--'}${r.dport ? `:${r.dport}` : ''}`,
        },
        {
          key: 'hw_offload',
          label: '加速路径',
          render: (r) => {
            if (r.hw_offload) return renderBadge('ok', 'NPU 硬件加速');
            if (r.sw_offload) return renderBadge('info', '软件流表');
            return renderBadge('muted', '内核转发');
          },
        },
        {
          key: 'bytes',
          label: '累计流量',
          mono: true,
          align: 'right',
          render: (r) => fmtBytes(r.bytes),
        },
      ],
      filtered.slice(0, 80),
      currentClient.ip
        ? `当前未发现 ${currentClient.ip} 的活跃连接`
        : '该终端暂无有效 IP 地址，无法匹配连接表'
    );

    return h('div', { class: 'stack', style: { gap: '12px' } }, toolbar, table);
  }

  function renderBlockTab() {
    const blocked = Boolean(currentClient.blocked);
    const cardNotice = blocked
      ? renderAlert(
          'danger',
          '当前状态：已禁止联网（黑名单生效中）',
          '该终端的所有 IPv4/IPv6 上网转发流量均已被拦截。点击下方按钮可立即恢复正常上网。'
        )
      : renderAlert(
          'ok',
          '当前状态：正常允许联网',
          '一键拉黑将立即阻断该设备的互联网访问并写入持久化黑名单，适用于防蹭网或临时管控。'
        );

    const toggleBtn = h(
      'button',
      {
        type: 'button',
        class: `btn ${blocked ? 'btn-primary' : 'btn-danger'}`,
        disabled: replay,
        onClick: async () => {
          const nextAction = blocked ? 'unblock' : 'block';
          try {
            await ctx.api.post(`/api/v2/clients/${encodeURIComponent(currentClient.mac)}/action`, {
              action: nextAction,
            });
            currentClient = { ...currentClient, blocked: !blocked };
            refreshHeaderBanner();
            paintPanel();
            showInlineAlert(
              blocked ? 'ok' : 'warn',
              blocked ? '已恢复该终端联网' : '已禁止该终端联网',
              blocked ? '终端已移出黑名单，网络访问已恢复。' : '终端已加入黑名单，转发流量已阻断。'
            );
            ctx.store.toast(blocked ? '已解除拉黑' : '已禁止该设备联网', 'ok');
            if (onDone) await onDone();
          } catch (err) {
            showInlineAlert('danger', '断网管控操作失败', formatErrorHint(err));
          }
        },
      },
      blocked ? '解除拉黑 · 恢复联网' : '一键断网 · 加入黑名单'
    );

    return h(
      'div',
      { class: 'stack', style: { gap: '16px' } },
      cardNotice,
      h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, toggleBtn)
    );
  }

  function paintPanel() {
    while (panelHost.firstChild) panelHost.removeChild(panelHost.firstChild);
    if (replay) {
      panelHost.appendChild(renderAlert('warn', '只读回放模式', '当前处于历史快照回放态，所有写入与管控操作已安全锁定。'));
    }
    if (currentTab === 'info') panelHost.appendChild(renderInfoTab());
    else if (currentTab === 'limit') panelHost.appendChild(renderLimitTab());
    else if (currentTab === 'conns') panelHost.appendChild(renderConnsTab());
    else panelHost.appendChild(renderBlockTab());
  }

  paintTabs();
  paintPanel();
  bodyRoot.appendChild(headerHost);
  bodyRoot.appendChild(tabsHost);
  bodyRoot.appendChild(noticeHost);
  bodyRoot.appendChild(panelHost);

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭')
  );
  ctx.store.openModal(`终端控制 · ${currentClient.hostname || currentClient.mac}`, bodyRoot, footer);
}

function openCreateGroupModal(ctx, onlineClients, editGroup, onSaved) {
  const replay = Boolean(ctx.api?.isReplayMode?.());
  const selectedMacs = new Set((editGroup?.members || []).map(normMac));

  const labelInput = h('input', {
    class: 'input',
    type: 'text',
    placeholder: '例如：家庭影音 / 儿童设备 / 智能家居',
    value: editGroup?.label || editGroup?.name || '',
    disabled: replay,
  });
  const queueSelect = h(
    'select',
    { class: 'select', disabled: replay },
    ...QUEUE_OPTIONS.map((q) =>
      h('option', { value: q.value, selected: (editGroup?.queue || 'Q4') === q.value }, q.label)
    )
  );
  const manualMacInput = h('input', {
    class: 'input mono',
    type: 'text',
    placeholder: '可选：补充手动 MAC（多个用逗号分隔）',
    disabled: replay,
  });

  const memberList = onlineClients.length
    ? h(
        'div',
        {
          class: 'stack',
          style: {
            gap: '6px',
            maxHeight: '220px',
            overflowY: 'auto',
            padding: '8px',
            borderRadius: '12px',
            background: 'var(--soft)',
            border: '1px solid var(--line)',
          },
        },
        ...onlineClients.map((c) => {
          const m = normMac(c.mac);
          const chk = h('input', {
            type: 'checkbox',
            checked: selectedMacs.has(m),
            disabled: replay,
            onChange: () => {
              if (chk.checked) selectedMacs.add(m);
              else selectedMacs.delete(m);
            },
          });
          return h(
            'label',
            { class: 'switch-row', style: { padding: '8px 10px', cursor: 'pointer' } },
            h(
              'div',
              { class: 'row', style: { gap: '10px' } },
              renderDeviceIconSvg(c.hostname, isWifiClient(c) ? 'wifi' : 'wired', isMloClient(c)),
              h(
                'div',
                null,
                h('div', { style: { fontWeight: 600, fontSize: '13px' } }, c.hostname || '未命名设备'),
                h('div', { class: 'mono', style: { fontSize: '11.5px', color: 'var(--muted)' } }, `${c.ip || '--'} · ${m}`)
              )
            ),
            chk
          );
        })
      )
    : h('div', { class: 'empty-box' }, '当前暂无在线设备，可直接在下方手动输入 MAC 地址');

  const errHost = h('div', null);
  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    errHost,
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '分组名称'), labelInput),
      h('div', { class: 'field' }, h('label', null, '默认加速队列'), queueSelect)
    ),
    h('div', { class: 'field' }, h('label', null, '勾选成员设备'), memberList),
    h('div', { class: 'field' }, h('label', null, '手动补充 MAC（可选）'), manualMacInput)
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        disabled: replay,
        onClick: async () => {
          const label = String(labelInput.value || '').trim();
          if (!label) {
            while (errHost.firstChild) errHost.removeChild(errHost.firstChild);
            errHost.appendChild(renderAlert('warn', '请填写分组名称', '分组名称不能为空。'));
            return;
          }
          const extraMacs = String(manualMacInput.value || '')
            .split(/[,;\s]+/)
            .map(normMac)
            .filter((x) => /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(x));
          for (const m of extraMacs) selectedMacs.add(m);
          const members = [...selectedMacs];
          const groupObj = {
            id: editGroup?.id || `grp_${Date.now()}`,
            name: editGroup?.name || label,
            label,
            queue: queueSelect.value || 'Q4',
            members,
            member_count: members.length,
            local: true,
          };

          try {
            await ctx.api.post('/api/v2/clients/groups', {
              action: editGroup ? 'update' : 'create',
              name: groupObj.name,
              label: groupObj.label,
              queue: groupObj.queue,
              members: groupObj.members,
            });
          } catch (_) {
            // Backend read-only fallback: persist custom group locally for batch hardware actions
          }

          const stored = readLocalList(GROUPS_STORAGE_KEY).filter((g) => g.id !== groupObj.id && g.label !== groupObj.label);
          stored.push(groupObj);
          writeLocalList(GROUPS_STORAGE_KEY, stored);
          ctx.store.closeModal();
          ctx.store.toast(`终端分组「${label}」已保存（${members.length} 台设备）`, 'ok');
          if (onSaved) await onSaved();
        },
      },
      editGroup ? '保存修改' : '创建分组'
    )
  );

  ctx.store.openModal(editGroup ? '编辑终端分组' : '新建终端分组', body, footer);
}

function openGroupBatchLimitModal(ctx, group, onDone) {
  const replay = Boolean(ctx.api?.isReplayMode?.());
  const upInput = h('input', { class: 'input mono', type: 'number', min: 0, placeholder: '0 表示解除限速', value: '20', disabled: replay });
  const downInput = h('input', { class: 'input mono', type: 'number', min: 0, placeholder: '0 表示解除限速', value: '50', disabled: replay });
  const members = group.members || [];

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    renderAlert('info', `批量应用于分组「${group.label || group.name}」`, `将对组内 ${members.length} 台设备逐一下发 NPU 硬件限速（受全机 32 槽上限保护）。`),
    h(
      'div',
      { class: 'row', style: { gap: '6px' } },
      ...LIMIT_PRESETS.map((p) =>
        h(
          'button',
          {
            type: 'button',
            class: 'scenario-pill',
            disabled: replay,
            onClick: () => {
              upInput.value = String(p.up);
              downInput.value = String(p.down);
            },
          },
          p.label
        )
      )
    ),
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps)'), upInput),
      h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps)'), downInput)
    )
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        disabled: replay || members.length === 0,
        onClick: async () => {
          let okCnt = 0;
          let failMsg = '';
          for (const mac of members) {
            try {
              await applyHardwareLimit(ctx, mac, Number(upInput.value || 0), Number(downInput.value || 0), true);
              okCnt += 1;
            } catch (err) {
              failMsg = isSlotExhaustedError(err)
                ? '硬件限速槽位已满（32/32），剩余设备保持不变'
                : formatErrorHint(err);
              break;
            }
          }
          ctx.store.closeModal();
          if (failMsg) {
            ctx.store.toast(`已成功下发 ${okCnt}/${members.length} 台；${failMsg}`, 'warn');
          } else {
            ctx.store.toast(`分组「${group.label || group.name}」${okCnt} 台设备限速已生效`, 'ok');
          }
          if (onDone) await onDone();
        },
      },
      '批量下发限速'
    )
  );

  ctx.store.openModal('分组批量硬件限速', body, footer);
}

function openCreatePolicyModal(ctx, onlineClients, groups, onSaved) {
  const replay = Boolean(ctx.api?.isReplayMode?.());
  const nameInput = h('input', {
    class: 'input',
    type: 'text',
    placeholder: '例如：电视限速 50M / 深夜断网管控',
    disabled: replay,
  });

  const targetOptions = [
    ...onlineClients.map((c) => ({
      value: `mac:${normMac(c.mac)}`,
      label: `设备 · ${c.hostname || '未命名'} (${c.ip || '--'} / ${normMac(c.mac)})`,
    })),
    ...groups
      .filter((g) => (g.members || []).length > 0)
      .map((g) => ({
        value: `group:${g.label || g.name}`,
        label: `分组 · ${g.label || g.name} (${(g.members || []).length} 台设备)`,
      })),
    { value: 'manual', label: '手动输入 MAC 地址…' },
  ];

  const targetSelect = h(
    'select',
    { class: 'select', disabled: replay },
    ...targetOptions.map((o) => h('option', { value: o.value }, o.label))
  );
  const manualMacField = h(
    'div',
    { class: 'field', style: { display: targetOptions[0]?.value === 'manual' ? 'flex' : 'none' } },
    h('label', null, '目标设备 MAC'),
    h('input', { class: 'input mono', type: 'text', placeholder: 'AA:BB:CC:DD:EE:FF', disabled: replay })
  );

  const actionSelect = h(
    'select',
    { class: 'select', disabled: replay },
    h('option', { value: 'rate_limit' }, '硬件限速（NPU 32 槽）'),
    h('option', { value: 'block' }, '禁止联网（拉黑）'),
    h('option', { value: 'unblock' }, '允许联网（解封）')
  );
  const scheduleSelect = h(
    'select',
    { class: 'select', disabled: replay },
    ...SCHEDULE_OPTIONS.map((s) => h('option', { value: s.value }, s.label))
  );

  const upInput = h('input', { class: 'input mono', type: 'number', min: 0, value: '20', disabled: replay });
  const downInput = h('input', { class: 'input mono', type: 'number', min: 0, value: '50', disabled: replay });
  const rateBox = h(
    'div',
    { class: 'stack', style: { gap: '10px' } },
    h(
      'div',
      { class: 'row', style: { gap: '6px' } },
      ...LIMIT_PRESETS.filter((p) => p.down > 0).map((p) =>
        h(
          'button',
          {
            type: 'button',
            class: 'scenario-pill',
            disabled: replay,
            onClick: () => {
              upInput.value = String(p.up);
              downInput.value = String(p.down);
            },
          },
          `${p.label} (↑${p.up}/↓${p.down})`
        )
      )
    ),
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '上行限速 (Mbps)'), upInput),
      h('div', { class: 'field' }, h('label', null, '下行限速 (Mbps)'), downInput)
    )
  );

  targetSelect.addEventListener('change', () => {
    manualMacField.style.display = targetSelect.value === 'manual' ? 'flex' : 'none';
  });
  actionSelect.addEventListener('change', () => {
    rateBox.style.display = actionSelect.value === 'rate_limit' ? 'flex' : 'none';
  });

  const errHost = h('div', null);
  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    errHost,
    h('div', { class: 'field' }, h('label', null, '策略名称'), nameInput),
    h('div', { class: 'field' }, h('label', null, '作用目标'), targetSelect),
    manualMacField,
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '执行动作'), actionSelect),
      h('div', { class: 'field' }, h('label', null, '生效时段'), scheduleSelect)
    ),
    rateBox
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        disabled: replay,
        onClick: async () => {
          const policyName = String(nameInput.value || '').trim() || '自定义管控策略';
          const sel = targetSelect.value;
          let targetMacs = [];
          let targetLabel = '';
          if (sel === 'manual') {
            const m = normMac(manualMacField.children[1].value);
            if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(m)) {
              while (errHost.firstChild) errHost.removeChild(errHost.firstChild);
              errHost.appendChild(renderAlert('warn', 'MAC 格式无效', '请输入形如 AA:BB:CC:DD:EE:FF 的标准 MAC 地址。'));
              return;
            }
            targetMacs = [m];
            targetLabel = m;
          } else if (sel.startsWith('mac:')) {
            const m = sel.slice(4);
            const found = onlineClients.find((c) => normMac(c.mac) === m);
            targetMacs = [m];
            targetLabel = found?.hostname ? `${found.hostname} (${m})` : m;
          } else if (sel.startsWith('group:')) {
            const gName = sel.slice(6);
            const grp = groups.find((g) => (g.label || g.name) === gName);
            targetMacs = (grp?.members || []).map(normMac);
            targetLabel = `分组：${gName}`;
          }

          if (targetMacs.length === 0) {
            while (errHost.firstChild) errHost.removeChild(errHost.firstChild);
            errHost.appendChild(renderAlert('warn', '未选中有效终端', '请选择至少一台在线设备或包含成员的分组。'));
            return;
          }

          const act = actionSelect.value;
          const upMbps = Math.max(0, Number(upInput.value || 0));
          const downMbps = Math.max(0, Number(downInput.value || 0));
          const schedule = scheduleSelect.value || '全天生效';

          try {
            for (const mac of targetMacs) {
              if (act === 'rate_limit') {
                await applyHardwareLimit(ctx, mac, upMbps, downMbps, true);
              } else {
                await ctx.api.post(`/api/v2/clients/${encodeURIComponent(mac)}/action`, { action: act });
              }
            }
          } catch (err) {
            while (errHost.firstChild) errHost.removeChild(errHost.firstChild);
            if (isSlotExhaustedError(err)) {
              errHost.appendChild(
                renderAlert(
                  'danger',
                  '硬件限速槽位已满（32/32）',
                  '原有 32 条策略保持不变，请先释放闲置槽位后再新增。'
                )
              );
            } else {
              errHost.appendChild(renderAlert('danger', '策略下发失败', formatErrorHint(err)));
            }
            return;
          }

          const actionLabel =
            act === 'rate_limit'
              ? `硬件限速 ↑${upMbps}M / ↓${downMbps}M`
              : act === 'block'
              ? '禁止联网'
              : '允许联网';

          const stored = readLocalList(POLICIES_STORAGE_KEY);
          stored.push({
            id: `pol_${Date.now()}`,
            name: policyName,
            target: targetLabel,
            macs: targetMacs,
            action_kind: act,
            action: actionLabel,
            schedule,
            enabled: true,
            local: true,
          });
          writeLocalList(POLICIES_STORAGE_KEY, stored);
          ctx.store.closeModal();
          ctx.store.toast(`管控策略「${policyName}」已下发生效`, 'ok');
          if (onSaved) await onSaved();
        },
      },
      '保存并生效'
    )
  );

  ctx.store.openModal('新建终端管控策略', body, footer);
}

export async function renderView(ctx, subRoute) {
  const activeTab = subRoute === 'policy' ? 'policy' : 'list';
  let filter = 'all';
  let sortBy = 'conns';
  let keyword = '';
  let clientsData = { counts: {}, clients: [] };

  const wrap = h('div', { class: 'stack' });
  const bodyHost = h('div', { class: 'stack' });

  wrap.appendChild(
    renderTabs(
      [
        { id: 'list', label: '在线终端' },
        { id: 'policy', label: '分组与管控' },
      ],
      activeTab,
      (id) => ctx.store.navigate(`clients/${id}`)
    )
  );
  wrap.appendChild(bodyHost);

  async function loadAndRender() {
    while (bodyHost.firstChild) bodyHost.removeChild(bodyHost.firstChild);
    const replay = Boolean(ctx.api?.isReplayMode?.());

    if (activeTab === 'policy') {
      const [polRes, grpRes, cliRes, limRes] = await Promise.all([
        ctx.api.get('/api/v2/clients/policy').catch(() => ({ policies: [] })),
        ctx.api.get('/api/v2/clients/groups').catch(() => ({ groups: [] })),
        ctx.api.get('/api/v2/clients/list').catch(() => ({ clients: [] })),
        ctx.api.get('/api/v2/traffic/limits').catch(() => ({ used: 0, max: 32, entries: [] })),
      ]);

      const onlineClients = cliRes?.clients || [];
      const hostByMac = new Map(onlineClients.map((c) => [normMac(c.mac), c.hostname || c.ip || c.mac]));

      const serverGroups = (grpRes?.groups || []).map((g) => ({
        ...g,
        label: g.label || g.name,
        members: Array.isArray(g.members) ? g.members : [],
        member_count: Array.isArray(g.members) ? g.members.length : Number(g.member_count || 0),
        local: false,
      }));
      const localGroups = readLocalList(GROUPS_STORAGE_KEY).filter(
        (lg) => !serverGroups.some((sg) => sg.label === lg.label)
      );
      const groups = [...serverGroups, ...localGroups];

      const serverPolicies = (polRes?.policies || []).map((p) => ({
        id: `srv_${p.name}_${p.mac || ''}`,
        name: p.name || '硬件规则',
        target: p.mac ? `${hostByMac.get(normMac(p.mac)) || p.mac}` : '--',
        macs: p.mac ? [normMac(p.mac)] : [],
        action_kind: 'rate_limit',
        action: p.action || `限速 ↑${p.upload || 0} / ↓${p.download || 0}`,
        schedule: p.schedule || '全天生效',
        enabled: p.enabled !== false,
        local: false,
      }));
      const localPolicies = readLocalList(POLICIES_STORAGE_KEY);
      const policies = [...serverPolicies, ...localPolicies];

      const limitedCount = limRes?.used ?? 0;
      const maxSlots = limRes?.max ?? 32;

      bodyHost.appendChild(
        h(
          'div',
          { class: 'stat-grid' },
          renderStatTile('已建分组', String(groups.length), '支持按组批量下发限速', 'info'),
          renderStatTile('管控策略', String(policies.length), '限速与断网策略实时生效', 'ok'),
          renderStatTile('在线终端', String(onlineClients.length), '可直接勾选加入分组', 'neutral'),
          renderStatTile('硬件限速槽位', `${limitedCount}/${maxSlots}`, 'ZX279133 硬件令牌桶', limitedCount >= 28 ? 'warn' : 'neutral')
        )
      );

      const groupCard = renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          h('h3', null, '终端分组'),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              disabled: replay,
              onClick: () => openCreateGroupModal(ctx, onlineClients, null, loadAndRender),
            },
            '+ 新建分组'
          )
        ),
        renderDataTable(
          [
            {
              key: 'label',
              label: '分组名称',
              render: (g) =>
                h(
                  'div',
                  null,
                  h('div', { style: { fontWeight: 620 } }, g.label || g.name),
                  h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, `优先级 ${g.queue || 'Q4'}`)
                ),
            },
            {
              key: 'member_count',
              label: '设备数',
              mono: true,
              render: (g) => `${g.member_count ?? (g.members || []).length} 台`,
            },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (g) =>
                h(
                  'div',
                  { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
                  h(
                    'button',
                    {
                      type: 'button',
                      class: 'btn btn-sm',
                      disabled: replay || !(g.members || []).length,
                      onClick: () => openGroupBatchLimitModal(ctx, g, loadAndRender),
                    },
                    '批量限速'
                  ),
                  h(
                    'button',
                    {
                      type: 'button',
                      class: 'btn btn-sm',
                      disabled: replay,
                      onClick: () => openCreateGroupModal(ctx, onlineClients, g, loadAndRender),
                    },
                    '编辑'
                  ),
                  g.local
                    ? h(
                        'button',
                        {
                          type: 'button',
                          class: 'btn btn-sm btn-danger',
                          disabled: replay,
                          onClick: async () => {
                            const next = readLocalList(GROUPS_STORAGE_KEY).filter((x) => x.id !== g.id);
                            writeLocalList(GROUPS_STORAGE_KEY, next);
                            ctx.store.toast(`已删除分组「${g.label || g.name}」`, 'ok');
                            await loadAndRender();
                          },
                        },
                        '删除'
                      )
                    : null
                ),
            },
          ],
          groups,
          '暂未创建终端分组，点击右上角「+ 新建分组」快速建立'
        )
      );

      const policyCard = renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          h('h3', null, '管控策略'),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              disabled: replay,
              onClick: () => openCreatePolicyModal(ctx, onlineClients, groups, loadAndRender),
            },
            '+ 新建管控策略'
          )
        ),
        renderDataTable(
          [
            {
              key: 'name',
              label: '策略名称',
              render: (p) =>
                h(
                  'div',
                  null,
                  h('div', { style: { fontWeight: 620 } }, p.name),
                  p.target ? h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, p.target) : null
                ),
            },
            {
              key: 'action',
              label: '动作',
              render: (p) =>
                renderBadge(
                  p.action_kind === 'block' ? 'danger' : p.action_kind === 'rate_limit' ? 'warn' : 'ok',
                  p.action || '限速'
                ),
            },
            { key: 'schedule', label: '生效时段' },
            {
              key: 'ops',
              label: '操作',
              align: 'right',
              render: (p) =>
                h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm btn-danger',
                    disabled: replay,
                    onClick: async () => {
                      try {
                        for (const mac of p.macs || []) {
                          if (p.action_kind === 'rate_limit') {
                            await applyHardwareLimit(ctx, mac, 0, 0, true);
                          } else if (p.action_kind === 'block') {
                            await ctx.api.post(`/api/v2/clients/${encodeURIComponent(mac)}/action`, { action: 'unblock' });
                          }
                        }
                        if (p.local) {
                          const next = readLocalList(POLICIES_STORAGE_KEY).filter((x) => x.id !== p.id);
                          writeLocalList(POLICIES_STORAGE_KEY, next);
                        }
                        ctx.store.toast(`已撤销策略「${p.name}」`, 'ok');
                        await loadAndRender();
                      } catch (err) {
                        ctx.store.toast(`撤销失败：${formatErrorHint(err)}`, 'danger');
                      }
                    },
                  },
                  '撤销'
                ),
            },
          ],
          policies,
          '暂未配置管控策略，点击右上角「+ 新建管控策略」立即添加'
        )
      );

      bodyHost.appendChild(h('div', { class: 'grid-2' }, groupCard, policyCard));
      return;
    }

    const [cliRes, limRes] = await Promise.all([
      ctx.api.get('/api/v2/clients/list').catch(() => ({ counts: {}, clients: [] })),
      ctx.api.get('/api/v2/traffic/limits').catch(() => ({ used: 0, max: 32, online: 0, offline: 0, programmed: 0, entries: [] })),
    ]);
    clientsData = cliRes || { counts: {}, clients: [] };
    const limitByMac = new Map();
    for (const entry of limRes?.entries || []) {
      limitByMac.set(normMac(entry.mac), entry);
    }

    const all = (clientsData.clients || []).map((c) => {
      const lim = limitByMac.get(normMac(c.mac));
      if (!lim) return c;
      return {
        ...c,
        hw_slot_index: c.hw_slot_index ?? lim.slot_index ?? 0,
        upload_bit_s: c.upload_bit_s || lim.upload_bit_s || 0,
        download_bit_s: c.download_bit_s || lim.download_bit_s || 0,
      };
    });

    const wifiCnt = all.filter(isWifiClient).length;
    const mloCnt = all.filter(isMloClient).length;
    const wiredCnt = all.length - wifiCnt;
    const blockedCnt = all.filter((c) => c.blocked).length;
    const limitedCnt = limRes?.used ?? all.filter(isLimitedClient).length;
    const maxSlots = limRes?.max ?? 32;
    const slotSub =
      limRes?.programmed != null
        ? `在线 ${limRes.online ?? 0} · 离线 ${limRes.offline ?? 0} · 硬表 ${limRes.programmed}`
        : 'ZX279133 硬件令牌桶';

    const stats = h(
      'div',
      { class: 'stat-grid' },
      renderStatTile(
        '在线终端',
        String(clientsData.counts?.online ?? all.length),
        blockedCnt > 0 ? `共发现 ${all.length} 台 · 已断网 ${blockedCnt} 台` : `共发现 ${all.length} 台设备`,
        'ok'
      ),
      renderStatTile('无线接入', String(wifiCnt), mloCnt > 0 ? `含 Wi-Fi 7 MLO ${mloCnt} 台` : 'Wi-Fi 7 / Wi-Fi 6', 'info'),
      renderStatTile('有线接入', String(wiredCnt), '2.5G / 千兆网口', 'neutral'),
      renderStatTile('硬件限速槽位', `${limitedCnt}/${maxSlots}`, slotSub, limitedCnt >= 28 ? 'warn' : 'neutral')
    );

    const searchInput = h('input', {
      class: 'input',
      style: { width: '230px', height: '34px' },
      placeholder: '搜索设备名、IP、MAC 或制式…',
      value: keyword,
      onInput: (ev) => {
        keyword = ev.target.value;
        repaintTable();
      },
    });

    const sortSelect = h(
      'select',
      {
        class: 'select',
        style: { width: '142px', height: '34px', fontSize: '12.5px' },
        onChange: (ev) => {
          sortBy = ev.target.value;
          repaintTable();
        },
      },
      h('option', { value: 'conns', selected: sortBy === 'conns' }, '按活跃连接排序'),
      h('option', { value: 'name', selected: sortBy === 'name' }, '按设备名排序'),
      h('option', { value: 'ip', selected: sortBy === 'ip' }, '按 IP 地址排序'),
      h('option', { value: 'signal', selected: sortBy === 'signal' }, '按信号强度排序')
    );

    const filterBarHost = h('div', { class: 'row', style: { gap: '6px' } });
    const tableHost = h('div', null);

    function paintFilterPills() {
      while (filterBarHost.firstChild) filterBarHost.removeChild(filterBarHost.firstChild);
      const defs = [
        { id: 'all', label: `全部 (${all.length})` },
        { id: 'wifi', label: `无线 (${wifiCnt})` },
        { id: 'wired', label: `有线 (${wiredCnt})` },
        { id: 'limited', label: `已限速 (${limitedCnt})` },
      ];
      if (blockedCnt > 0) defs.push({ id: 'blocked', label: `已断网 (${blockedCnt})` });
      for (const f of defs) {
        filterBarHost.appendChild(
          h(
            'button',
            {
              type: 'button',
              class: `btn btn-sm ${filter === f.id ? 'btn-primary' : ''}`.trim(),
              onClick: () => {
                filter = f.id;
                paintFilterPills();
                repaintTable();
              },
            },
            f.label
          )
        );
      }
    }

    function repaintTable() {
      const list = all
        .filter((c) => {
          if (filter === 'wifi' && !isWifiClient(c)) return false;
          if (filter === 'wired' && isWifiClient(c)) return false;
          if (filter === 'limited' && !isLimitedClient(c)) return false;
          if (filter === 'blocked' && !c.blocked) return false;
          if (keyword) {
            const hay = `${c.hostname || ''} ${c.ip || ''} ${c.mac || ''} ${c.wifi_standard || ''} ${c.access || ''}`.toLowerCase();
            if (!hay.includes(keyword.toLowerCase())) return false;
          }
          return true;
        })
        .sort((a, b) => {
          if (sortBy === 'name') return String(a.hostname || 'zzz').localeCompare(String(b.hostname || 'zzz'), 'zh-CN');
          if (sortBy === 'ip') return ipToSortableNum(a.ip) - ipToSortableNum(b.ip);
          if (sortBy === 'signal') return Number(b.signal_dbm ?? -999) - Number(a.signal_dbm ?? -999);
          return Number(b.active_conns || 0) - Number(a.active_conns || 0);
        });

      while (tableHost.firstChild) tableHost.removeChild(tableHost.firstChild);
      tableHost.appendChild(
        renderDataTable(
          [
            {
              key: 'hostname',
              label: '设备名称',
              render: (r) => {
                const wifi = isWifiClient(r);
                const mlo = isMloClient(r);
                return h(
                  'div',
                  {
                    class: 'row',
                    style: { gap: '11px', flexWrap: 'nowrap', cursor: 'pointer' },
                    title: '点击打开终端控制弹窗',
                    onClick: () => openClientControlModal(ctx, r, 'info', loadAndRender),
                  },
                  renderDeviceIconSvg(r.hostname, wifi ? 'wifi' : 'wired', mlo),
                  h(
                    'div',
                    { style: { minWidth: 0 } },
                    h(
                      'div',
                      { class: 'row', style: { gap: '6px', flexWrap: 'nowrap' } },
                      h('span', { style: { fontWeight: 630, color: 'var(--ink)' } }, r.hostname || '未命名设备'),
                      r.blocked ? renderBadge('danger', '已断网') : null
                    ),
                    h(
                      'div',
                      { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } },
                      r.interface ? `${r.mac} · ${r.interface}` : r.mac
                    )
                  )
                );
              },
            },
            {
              key: 'ip',
              label: 'IP 地址',
              mono: true,
              render: (r) =>
                h(
                  'div',
                  { class: 'row', style: { gap: '6px' } },
                  h('span', { class: 'mono' }, r.ip || '--'),
                  r.online === false ? renderBadge('muted', '离线') : null
                ),
            },
            {
              key: 'access_type',
              label: '接入方式',
              render: (r) => {
                if (isWifiClient(r)) {
                  return renderBadge(isMloClient(r) ? 'info' : 'ok', formatAccessLabel(r));
                }
                return renderBadge('muted', '有线网口');
              },
            },
            {
              key: 'signal_dbm',
              label: '信号强度',
              render: (r) =>
                isWifiClient(r) && r.signal_dbm != null && Number(r.signal_dbm) < 0
                  ? renderSignalBars(r.signal_dbm)
                  : h('span', { class: 'mono', style: { color: 'var(--muted)' } }, '--'),
            },
            {
              key: 'rx_rate_mbps',
              label: '协商 / 速率',
              mono: true,
              render: (r) => formatPhyRate(r),
            },
            {
              key: 'active_conns',
              label: '连接 / 硬解',
              mono: true,
              render: (r) =>
                h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-ghost btn-sm mono',
                    title: '查看该终端实时连接与硬件加速明细',
                    onClick: () => openClientControlModal(ctx, r, 'conns', loadAndRender),
                  },
                  `${r.active_conns || 0} / ${r.hw_offload_conns || 0}`
                ),
            },
            {
              key: 'hw_slot_index',
              label: '限速状态',
              render: (r) => {
                if (r.blocked) {
                  return h(
                    'button',
                    {
                      type: 'button',
                      class: 'btn btn-ghost btn-sm',
                      onClick: () => openClientControlModal(ctx, r, 'block', loadAndRender),
                    },
                    renderBadge('danger', '已拉黑')
                  );
                }
                if (isLimitedClient(r)) {
                  return h(
                    'button',
                    {
                      type: 'button',
                      class: 'btn btn-ghost btn-sm',
                      onClick: () => openClientControlModal(ctx, r, 'limit', loadAndRender),
                    },
                    renderBadge('warn', `↑${fmtBitRate(r.upload_bit_s)} ↓${fmtBitRate(r.download_bit_s)}`)
                  );
                }
                return h(
                  'span',
                  {
                    style: { color: 'var(--muted)', fontSize: '12.5px', cursor: 'pointer' },
                    onClick: () => openClientControlModal(ctx, r, 'limit', loadAndRender),
                  },
                  '不限速'
                );
              },
            },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (r) =>
                h(
                  'div',
                  { class: 'row', style: { justifyContent: 'flex-end', gap: '6px', flexWrap: 'nowrap' } },
                  h(
                    'button',
                    {
                      type: 'button',
                      class: 'btn btn-sm btn-primary',
                      onClick: () => openClientControlModal(ctx, r, 'info', loadAndRender),
                    },
                    '管理'
                  ),
                  h(
                    'button',
                    {
                      type: 'button',
                      class: 'btn btn-sm',
                      onClick: () => openClientControlModal(ctx, r, 'limit', loadAndRender),
                    },
                    '限速'
                  ),
                  h(
                    'button',
                    {
                      type: 'button',
                      class: `btn btn-sm ${r.blocked ? 'btn-primary' : 'btn-danger'}`,
                      disabled: replay,
                      onClick: async () => {
                        try {
                          await ctx.api.post(`/api/v2/clients/${encodeURIComponent(r.mac)}/action`, {
                            action: r.blocked ? 'unblock' : 'block',
                          });
                          ctx.store.toast(r.blocked ? '已解除拉黑' : '已禁止该设备联网', 'ok');
                          await loadAndRender();
                        } catch (err) {
                          ctx.store.toast(`操作失败：${formatErrorHint(err)}`, 'danger');
                        }
                      },
                    },
                    r.blocked ? '解封' : '断网'
                  )
                ),
            },
          ],
          list,
          '暂无匹配的终端设备'
        )
      );
    }

    paintFilterPills();
    repaintTable();

    bodyHost.appendChild(stats);
    bodyHost.appendChild(
      renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          filterBarHost,
          h(
            'div',
            { class: 'row', style: { gap: '8px' } },
            searchInput,
            sortSelect,
            h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新')
          )
        ),
        tableHost
      )
    );
  }

  await loadAndRender();
  return wrap;
}
