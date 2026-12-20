// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M9 System Maintenance & Upgrade View Entry
// Sub-routes: transactions, general, services, cron, processes, logs, packages, ota
// Aliases: ledger/artifacts -> transactions, extensions -> packages, setup/maintenance -> general

import {
  h,
  fmtBytes,
  renderAlert,
  renderCard,
  renderDataTable,
  renderSectionHeader,
  renderStatTile,
  renderTabs,
} from '../../lib/ui-kit.js';
import {
  appendChildren,
  fallbackReceipt,
  fetchFirst,
  fieldBox,
  isReplay,
  mutBtn,
  pickList,
  renderApiErrorBox,
  renderReceiptStrip,
  renderReplayBanner,
  setChildren,
  toast,
} from './shared.js';
import { renderTransactionsPanel } from './transactions.js';
import { renderOtaPanel } from './ota.js';
import {
  renderCronPanel,
  renderLogsPanel,
  renderPackagesPanel,
  renderProcessesPanel,
  renderServicesPanel,
} from './ops.js';

const TABS = [
  { id: 'transactions', label: '事务中心与备份' },
  { id: 'general', label: '常规与 CPU/LED' },
  { id: 'services', label: '启动项与服务' },
  { id: 'cron', label: '计划任务' },
  { id: 'processes', label: '进程监控' },
  { id: 'logs', label: '系统与内核日志' },
  { id: 'packages', label: 'APK 与软件源' },
  { id: 'ota', label: '签名 OTA 升级' },
];

// Strictly enforces ZX279133 legal OPP table (500..1200 MHz); 1300/1400 MHz forbidden.
const LEGAL_CPU_OPPS_MHZ = [500, 688, 900, 1000, 1100, 1200];

function normalizeTab(subRoute) {
  const raw = String(subRoute || '').replace(/^#?\/?system\/?/, '').replace(/^\/+/, '').split('/')[0].toLowerCase();
  if (raw === 'ledger' || raw === 'artifacts' || raw === 'backup') return 'transactions';
  if (raw === 'extensions' || raw === 'repos') return 'packages';
  if (raw === 'setup' || raw === 'maintenance') return 'general';
  return TABS.some((t) => t.id === raw) ? raw : 'transactions';
}

async function renderGeneralPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载系统常规属性、CPUFreq、ZRAM 与 LED 状态...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/system/general', '/api/v2/system/maintenance']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const cpufreq = data.cpufreq || {};
  const zram = data.zram || {};
  const ntp = data.ntp || {};
  const leds = pickList(data, ['leds', 'led_list']);
  const currentMaxMhz = Math.min(1200, Number(cpufreq.max_mhz ?? data.cpu_max_mhz ?? 1200));
  const rc = fallbackReceipt(data, '系统常规属性、CPU 1200MHz OPP 上限与 ZRAM 状态');
  const feedbackSlot = h('div');

  const hostIn = h('input', { class: 'input mono', value: data.hostname || 'FerroOS' });
  const notesIn = h('input', { class: 'input', value: data.notes || data.description || '', placeholder: '设备位置或用途备注' });
  const tzIn = h('input', { class: 'input mono', value: data.zonename || data.timezone || 'Asia/Shanghai' });
  const ntpServersIn = h('input', {
    class: 'input mono',
    value: Array.isArray(ntp.servers) ? ntp.servers.join(', ') : ntp.servers || 'ntp.aliyun.com, time.cloudflare.com',
  });
  const govIn = h(
    'select',
    { class: 'select mono' },
    ...['performance', 'schedutil', 'ondemand', 'powersave'].map((g) =>
      h('option', { value: g, selected: (cpufreq.governor || 'performance') === g }, g)
    )
  );
  const maxMhzIn = h(
    'select',
    { class: 'select mono' },
    ...LEGAL_CPU_OPPS_MHZ.map((m) =>
      h('option', { value: String(m), selected: currentMaxMhz === m }, `${m} MHz${m === 1200 ? ' (法定上限)' : ''}`)
    )
  );
  const zramEnIn = h(
    'select',
    { class: 'select' },
    h('option', { value: '1', selected: zram.enabled !== false }, '启用 ZRAM 压缩交换（独立统计）'),
    h('option', { value: '0', selected: zram.enabled === false }, '关闭 ZRAM')
  );

  const saveGeneral = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    const chosenMhz = Math.min(1200, Number(maxMhzIn.value || 1200));
    try {
      await ctx.api.post('/api/v2/system/general', {
        hostname: hostIn.value.trim(),
        notes: notesIn.value.trim(),
        zonename: tzIn.value.trim(),
        ntp_servers: ntpServersIn.value.split(',').map((s) => s.trim()).filter(Boolean),
        cpufreq_governor: govIn.value,
        cpu_max_mhz: chosenMhz,
        zram_enabled: zramEnIn.value === '1',
      });
      toast(ctx, '系统常规属性与 CPUFreq 配置已提交', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const ledCols = [
    { label: 'LED 名称', key: 'name', mono: true },
    { label: 'SysFS 设备', render: (r) => h('span', { class: 'mono' }, r.sysfs || '--') },
    { label: '触发模式', render: (r) => h('span', { class: 'mono' }, r.trigger || 'none') },
    { label: '当前亮度', align: 'right', mono: true, render: (r) => String(r.brightness ?? '--') },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '系统属性收据'),
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
      renderStatTile('CPU 调频与上限', `${cpufreq.cur_mhz ?? currentMaxMhz} / 1200 MHz`, `策略 ${cpufreq.governor || 'performance'} · 禁 1300/1400 OPP`, 'ok'),
      renderStatTile('物理 MemAvailable', data.mem_available_bytes ? fmtBytes(data.mem_available_bytes) : '--', '严禁把 ZRAM 计入物理内存', 'info'),
      renderStatTile('ZRAM (独立展示)', zram.enabled === false ? '已关闭' : zram.size_bytes ? fmtBytes(zram.size_bytes) : '已启用', `算法 ${zram.comp_algorithm || 'zstd/lzo'}`, 'muted'),
      renderStatTile('NTP 对时', ntp.enabled !== false ? '已启用' : '已停用', data.local_time || tzIn.value, 'info')
    ),
    renderAlert(
      'info',
      '硬件安全约束：CPU 1200 MHz OPP 上限 & 独立 ZRAM 统计',
      'ZX279133 双核 Cortex-A53 法定频率范围为 500–1200 MHz（默认 performance @ 1200 MHz），1300/1400 MHz OPP 已被内核与前端物理移除；ZRAM 仅作为独立交换指标展示，绝不用于伪造物理可用内存。'
    ),
    renderCard(
      '常规属性、NTP、CPUFreq 与 ZRAM 配置',
      h(
        'form',
        { onSubmit: saveGeneral, class: 'stack' },
        h(
          'div',
          { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(210px, 1fr))', gap: '10px' } },
          fieldBox('主机名 (Hostname)', hostIn),
          fieldBox('设备备注', notesIn),
          fieldBox('时区', tzIn),
          fieldBox('NTP 服务器（逗号分隔）', ntpServersIn),
          fieldBox('CPU 调频策略', govIn),
          fieldBox('CPU 最高频率 (上限 1200 MHz)', maxMhzIn),
          fieldBox('ZRAM 压缩交换', zramEnIn)
        ),
        h('div', null, mutBtn(ctx, '保存系统设置', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
      )
    ),
    renderCard(`LED 指示灯配置 (${leds.length})`, renderDataTable(ledCols, leds, '当前未读取到受控 LED 条目'))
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
          ctx.store.navigate(`system/${nextId}`);
        } else {
          renderTabContent();
        }
      })
    );
    const reload = () => renderTabContent();
    if (active === 'transactions') await renderTransactionsPanel(ctx, bodyHost, reload);
    else if (active === 'general') await renderGeneralPanel(ctx, bodyHost, reload);
    else if (active === 'services') await renderServicesPanel(ctx, bodyHost, reload);
    else if (active === 'cron') await renderCronPanel(ctx, bodyHost, reload);
    else if (active === 'processes') await renderProcessesPanel(ctx, bodyHost, reload);
    else if (active === 'logs') await renderLogsPanel(ctx, bodyHost, reload);
    else if (active === 'packages') await renderPackagesPanel(ctx, bodyHost, reload);
    else if (active === 'ota') await renderOtaPanel(ctx, bodyHost, reload);
  };

  appendChildren(
    root,
    renderSectionHeader(
      'M9 系统维护与升级',
      '事务中心 (tx/diff · Commit Confirmed · 漂移接纳)、单 UBI 防砖签名 OTA、常规/CPUFreq/ZRAM、服务、计划任务、进程、日志与 APK 管理',
      h('button', { type: 'button', class: 'btn btn-sm', onClick: () => renderTabContent() }, '刷新')
    ),
    renderReplayBanner(ctx),
    tabsHost,
    bodyHost
  );

  await renderTabContent();
  return root;
}
