// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M8 Ferro Lab View Entry
// Sub-routes: blackbox, ab, hwdiag (aliases: experiments/probe/verdicts -> ab, timemachine -> blackbox)

import {
  h,
  fmtBytes,
  fmtHwOffloadRatio,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';
import {
  appendChildren,
  fallbackReceipt,
  fetchFirst,
  fetchOptional,
  renderApiErrorBox,
  renderKvGrid,
  renderReceiptStrip,
  renderReplayBanner,
  setChildren,
} from './shared.js';
import { renderBlackboxPanel } from './blackbox.js';
import { renderAbPanel } from './ab.js';

const TABS = [
  { id: 'blackbox', label: '17 分钟 RAM 黑匣子' },
  { id: 'ab', label: '受控 A/B 对照实验' },
  { id: 'hwdiag', label: '硬件计数体检 (NPU/WOE/SEC)' },
];

function normalizeTab(subRoute) {
  const raw = String(subRoute || '').replace(/^#?\/?lab\/?/, '').replace(/^\/+/, '').split('/')[0].toLowerCase();
  if (raw === 'experiments' || raw === 'probe' || raw === 'verdicts') return 'ab';
  if (raw === 'timemachine') return 'blackbox';
  return TABS.some((t) => t.id === raw) ? raw : 'blackbox';
}

async function renderHwDiagPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在采集 NPU / WOE / TCF / ZCAM / SEC 硬件计数器...'));

  let hwData = null;
  let primaryErr = null;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/lab/hwdiag', '/api/v2/overview']);
    hwData = res.data || {};
  } catch (err) {
    primaryErr = err;
  }

  const [overviewData, capsData] = await Promise.all([
    hwData && (hwData.conntrack || hwData.npu) ? Promise.resolve(hwData) : fetchOptional(ctx, '/api/v2/overview'),
    fetchOptional(ctx, '/api/v2/capabilities'),
  ]);

  if (!hwData && !overviewData && !capsData) {
    setChildren(container, renderApiErrorBox(primaryErr, reload));
    return;
  }

  const d = hwData || overviewData || {};
  const ov = overviewData || d;
  const caps = capsData || ctx?.board?.capabilities || {};

  const npu = d.npu || ov.npu || {};
  const zcam = d.zcam || ov.zcam || {};
  const woe = d.woe || ov.woe || {};
  const tcf = d.tcf || ov.tcf || {};
  const sec = d.sec || ov.sec || {};
  const ct = d.conntrack || ov.conntrack || {};

  const hwFlows = Number(npu.ct_hw_offload ?? npu.hw_offload_flows ?? ct.hw_offload ?? ct.hw_flows ?? d.hw_offload_flows ?? 0);
  const swFlows = Number(npu.ct_sw_offload ?? npu.sw_offload_flows ?? ct.sw_offload ?? 0);
  const totalFlows = Number(npu.ct_total ?? npu.total_flows ?? ct.total ?? ct.total_flows ?? d.total_flows ?? 0);
  const ctComplete = npu.conntrack_complete !== false && ct.complete !== false;

  const ratio = fmtHwOffloadRatio(hwFlows, totalFlows);
  const zcamUsed = Number(zcam.used ?? npu.zcam_used ?? d.zcam_used ?? 0);
  const zcamCap = Number(zcam.capacity ?? npu.zcam_capacity ?? 5120);
  const tcfPoolMib = Number(tcf.pool_mib ?? caps.tcf_pool_mib ?? (caps.board_id === 'g100s-17n3' ? 18 : 0));
  const secPkts = Number(sec.hw_packets ?? sec.packets ?? 0);
  const secBytes = Number(sec.hw_bytes ?? sec.bytes ?? 0);
  const secErrors = Number(sec.errors ?? 0);
  const secFallbacks = Number(sec.fallbacks ?? 0);

  const rc = fallbackReceipt(d.receipt ? d : ov.receipt ? ov : caps, '五大硅片子系统计数体检');

  const hwZeroAlert =
    hwFlows <= 0
      ? renderAlert(
          'warn',
          '诚实告警：硬件卸载计数 hw = 0（未命中硬解）',
          `当前 [HW_OFFLOAD] 硬件卸载流数为 0（总活跃流 ${totalFlows}，内核软件 [OFFLOAD] 流 ${swFlows} 严禁混入硬解分子）。系统严格禁止在 hw=0 时渲染假绿灯或 100% 命中率！`
        )
      : !ctComplete
        ? renderAlert(
            'warn',
            'conntrack 有界扫描已截断 (complete=false)',
            '连接表超过单次有界扫描上限，硬件卸载占比诚实降级为 Unknown，不输出伪精确百分比。'
          )
        : null;

  const subsystemRows = [
    {
      name: 'NPU / ZFP 硬件流卸载',
      metric: ctComplete ? ratio.text : `>${hwFlows} (截断 · Unknown)`,
      detail: `hw=${hwFlows}, sw_offload=${swFlows}, total=${totalFlows}（字节卸载占比诚实保留 Unknown）`,
      tone: hwFlows <= 0 ? (totalFlows > 0 ? 'warn' : 'muted') : ratio.tone,
      receipt: npu.receipt || rc,
    },
    {
      name: 'ZCAM 硬件流表容量',
      metric: `${zcamUsed} / ${zcamCap}`,
      detail: `使用率 ${Math.round((zcamUsed / Math.max(1, zcamCap)) * 100)}% · 32 槽硬件 MAC 限速上限`,
      tone: zcamUsed > zcamCap * 0.85 ? 'warn' : 'info',
      receipt: zcam.receipt || rc,
    },
    {
      name: 'MT7993 Wi-Fi 7 WOE 卸载',
      metric: `TX ${woe.tx_packets ?? '--'} / RX ${woe.rx_packets ?? '--'}`,
      detail: `PS 省电回退 ${woe.ps_fallback ?? '--'} · 丢包 ${woe.drops ?? '--'} · CPU1 绑核数据面`,
      tone: Number(woe.drops || 0) > 0 ? 'warn' : 'info',
      receipt: woe.receipt || rc,
    },
    {
      name: 'TCF 无线流控共享池',
      metric: tcfPoolMib > 0 ? `${tcfPoolMib} MiB 共享池` : '0 MiB (本板未保留)',
      detail: tcf.state || (tcfPoolMib > 0 ? 'G100S-17N3 18 MiB TCF 池就绪' : '该板型非 CMA 内存多保留 18 MiB'),
      tone: tcfPoolMib > 0 ? 'ok' : 'muted',
      receipt: tcf.receipt || rc,
    },
    {
      name: 'BTTL SEC 硬件加解密引擎',
      metric: `${secPkts.toLocaleString()} pkts / ${fmtBytes(secBytes)}`,
      detail: `Errors=${secErrors} · Fallbacks=${secFallbacks}（加解密硬解，XFRM 路由走 CPU 软转发）`,
      tone: secErrors > 0 || secFallbacks > 0 ? 'warn' : secPkts > 0 ? 'ok' : 'muted',
      receipt: sec.receipt || rc,
    },
  ];

  const subCols = [
    { label: '硅片子系统', key: 'name' },
    { label: '实测计数', render: (r) => h('span', { class: `badge badge-${r.tone} mono` }, r.metric) },
    { label: '诚实口径说明', key: 'detail' },
    { label: '执行收据', render: (r) => renderReceiptBadge(r.receipt) },
  ];

  setChildren(
    container,
    renderReceiptStrip(rc, '硬件体检收据'),
    hwZeroAlert,
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
      renderStatTile('NPU 硬件连接占比', ctComplete ? ratio.text : `>${hwFlows} (截断)`, '严禁混入内核 [OFFLOAD]', hwFlows <= 0 ? 'warn' : ratio.tone),
      renderStatTile('硬件卸载字节占比', '-- (Unknown)', '待硬件统计组校准 · 绝不拿连接占比冒充', 'muted'),
      renderStatTile('ZCAM 流表占用', `${zcamUsed} / ${zcamCap}`, `32 槽硬限速上限: ${caps.hw_rate_slots_max ?? 32}`, 'info'),
      renderStatTile('BTTL SEC 硬解统计', `${secPkts.toLocaleString()} pkts`, `Errors=${secErrors} · Fallbacks=${secFallbacks}`, secErrors > 0 ? 'danger' : 'info')
    ),
    renderCard('NPU / WOE / TCF / ZCAM / SEC 硬件计数体检矩阵', renderDataTable(subCols, subsystemRows)),
    renderCard(
      '当前板型硬件能力真值表 (/api/v2/capabilities)',
      renderKvGrid([
        ['Board ID / Compatible', `${caps.board_id || ctx?.board?.board_id || 'unknown'} (${caps.compatible || ctx?.board?.compatible || 'unknown'})`, true],
        ['compat_version', String(caps.compat_version ?? '--'), true],
        ['CPU OPP 硬上限', `${caps.cpu_opp_max_mhz ?? 1200} MHz (严禁 1300/1400)`, true],
        ['USB WAN D-22 硬解', `${caps.usb_wan_d22 || 'Unsupported'} (SMAC0 已被 lan5 占用)`, true],
        ['FTTR UNI56 能力', `${caps.fttr_uni56 || 'Unknown'} (${caps.board_id === 'g100p-17n6' ? '17N6 硬件不支持' : '实验性，待实机从猫带载验收'})`, false],
        ['256M 禾扬只读防护', caps.nand_read_only_guard ? '已激活 (Patch 191)' : '未触发', true],
      ])
    )
  );
}

export async function renderView(ctx, subRoute) {
  let active = normalizeTab(subRoute);
  const root = h('div', { class: 'stack' });
  const tabsHost = h('div');
  const bodyHost = h('div', { class: 'stack' });

  const renderTabContent = async () => {
    setChildren(
      tabsHost,
      renderTabs(TABS, active, (nextId) => {
        if (nextId === active) return;
        active = nextId;
        if (typeof ctx?.store?.navigate === 'function') {
          ctx.store.navigate(`lab/${nextId}`);
        } else {
          renderTabContent();
        }
      })
    );
    const reload = () => renderTabContent();
    if (active === 'blackbox') await renderBlackboxPanel(ctx, bodyHost, reload);
    else if (active === 'ab') await renderAbPanel(ctx, bodyHost, reload);
    else if (active === 'hwdiag') await renderHwDiagPanel(ctx, bodyHost, reload);
  };

  appendChildren(
    root,
    renderSectionHeader(
      'M8 Ferro Lab 工程实验台',
      '1024 帧 / 17 分钟纯 RAM 黑匣子 (0 NAND 写入)、受控 A/B 交叉实证实验与 NPU/WOE/TCF/ZCAM/SEC 诚实硬件计数体检',
      h('button', { type: 'button', class: 'btn btn-sm', onClick: () => renderTabContent() }, '刷新')
    ),
    renderReplayBanner(ctx),
    tabsHost,
    bodyHost
  );

  await renderTabContent();
  return root;
}
