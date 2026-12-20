// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Hardware Diagnostics & 17-Minute RAM Blackbox — Clean & Real Data

import { h, renderAlert, renderCard, renderDataTable, renderStatTile, renderTabs } from '../../lib/ui-kit.js';

const TABS = [
  { id: 'hwdiag', label: '硬件引擎诊断' },
  { id: 'blackbox', label: '17 分钟运行黑匣子' },
];

async function renderHwDiagTab(ctx) {
  const [diag, ov] = await Promise.all([
    ctx.api.get('/api/v2/lab/hwdiag').catch(() => ({})),
    ctx.api.get('/api/v2/overview').catch(() => ({})),
  ]);
  const offload = ov?.npu_live?.offload || {};
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('CPU 最高频率', `${diag.cpu_opp_max_mhz || 1200} MHz`, 'ZX279133 双核 A53', 'info'),
      renderStatTile('NPU ZCAM 占用', `${offload.zcam_used ?? diag.zcam_used ?? 0} / ${offload.zcam_capacity ?? 5120}`, '硬件流表实时状态', 'ok'),
      renderStatTile('硬件转发流', String(offload.conntrack_hw ?? diag.conntrack_hw_offload ?? 0), `总连接 ${offload.conntrack_total ?? diag.conntrack_total ?? 0}`, 'ok'),
      renderStatTile('10G 光口链路', offload.zx279201_10g_link ? '已锁定' : '未锁定', 'ZX279201 外置芯片', offload.zx279201_10g_link ? 'ok' : 'neutral')
    ),
    renderCard(
      '硬件引擎详情',
      h('dl', { class: 'kv-list' },
        h('dt', null, 'FullCone NAT'), h('dd', null, offload.fullcone_active ? '已启用' : '关闭'),
        h('dt', null, 'ESP RSS / IPv6'), h('dd', null, `${offload.esp_rss ? '开启' : '关闭'} / ${offload.esp_ipv6 ? '开启' : '关闭'}`),
        h('dt', null, 'TCP 拥塞算法'), h('dd', { class: 'mono' }, offload.tcp_cc || 'bbr'),
        h('dt', null, 'TCF 专用池'), h('dd', { class: 'mono' }, `${diag.tcf_pool_mib ?? 18} MiB`),
        h('dt', null, 'NPU 错误计数'), h('dd', { class: 'mono' }, String(offload.error ?? 0))
      )
    )
  );
}

async function renderBlackboxTab(ctx) {
  const data = await ctx.api.get('/api/v2/blackbox/frames?limit=60');
  const frames = (data.frames || []).slice(-30).reverse();
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('已记录帧数', `${data.buffered_frames ?? 0} / ${data.ring_capacity ?? 1024}`, '每秒 1 帧，约保留 17 分钟', 'info'),
      renderStatTile('内存占用', `${Math.round((data.ring_ram_bytes || 131072) / 1024)} KB`, '纯内存循环缓冲', 'ok'),
      renderStatTile('闪存写入次数', String(data.nand_writes ?? 0), '零闪存磨损保护', 'ok')
    ),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, '最近运行采样帧'),
        h('a', { class: 'btn btn-sm', href: '/api/v2/blackbox/export?format=json', target: '_blank' }, '导出 JSON')
      ),
      renderDataTable([
        { key: 'seq', label: '序号', mono: true },
        { key: 'cpu_pct', label: 'CPU %', mono: true, render: (r) => `${r.cpu_pct ?? r.cpu_util_pct ?? 0}%` },
        { key: 'mem_avail_kb', label: '可用内存', mono: true, render: (r) => (r.mem_avail_kb ? `${Math.round(r.mem_avail_kb / 1024)} MB` : '--') },
        { key: 'ct_total', label: '总连接', mono: true },
        { key: 'ct_hw_offload', label: '硬件加速流', mono: true },
      ], frames, '正在采集运行数据…')
    )
  );
}

export async function renderView(ctx, subRoute) {
  const active = subRoute === 'blackbox' ? 'blackbox' : 'hwdiag';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`lab/${id}`)));
  wrap.appendChild(host);

  try {
    host.appendChild(active === 'blackbox' ? await renderBlackboxTab(ctx) : await renderHwDiagTab(ctx));
  } catch (err) {
    host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
  }
  return wrap;
}
