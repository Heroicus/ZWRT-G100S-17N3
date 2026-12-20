// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 System Maintenance, OTA, Services, Logs & Backup — Clean & Real Data

import { h, renderAlert, renderBadge, renderCard, renderDataTable, renderStatTile, renderTabs } from '../../lib/ui-kit.js';

const TABS = [
  { id: 'ota', label: '固件与升级' },
  { id: 'services', label: '系统服务' },
  { id: 'logs', label: '系统日志' },
  { id: 'backup', label: '备份恢复' },
  { id: 'maintenance', label: '重启维护' },
];

async function renderOtaTab(ctx) {
  const ota = await ctx.api.get('/api/v2/system/ota');
  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('设备型号', ota.board_label || 'ZTE G100S-17N3', ota.layout_description || '464 MiB 单系统 UBI', 'info'),
      renderStatTile('当前系统版本', 'FerroOS 4.0 Alpha', `兼容版本 ${ota.compat_version || '2.0'}`, 'ok'),
      renderStatTile('启动校验', ota.boot_confirmed ? '已确认稳定' : '待确认', '防砖健康校验正常', ota.boot_confirmed ? 'ok' : 'warn')
    ),
    renderCard(
      '固件与分区信息',
      h('dl', { class: 'kv-list' },
        h('dt', null, '当前分支'), h('dd', null, 'FerroOS 4.0 Alpha（本地测试版，已关闭公开 OTA 推送）'),
        h('dt', null, '分区布局'), h('dd', null, ota.layout_description || '464 MiB UBI 单系统布局'),
        h('dt', null, '升级通道'), h('dd', null, '本地签名固件刷写（sysupgrade）')
      )
    )
  );
}

async function renderServicesTab(ctx, reload) {
  const data = await ctx.api.get('/api/v2/system/services');
  const list = data.services || [];
  return renderCard(
    `后台服务管理 (${list.length})`,
    renderDataTable([
      { key: 'name', label: '服务名称', mono: true, render: (r) => h('strong', null, r.name) },
      { key: 'enabled', label: '开机自启', render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '已启用' : '未启用') },
      {
        key: 'act',
        label: '操作',
        align: 'right',
        render: (r) => h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
          h('button', {
            type: 'button',
            class: 'btn btn-sm',
            onClick: async () => {
              try {
                await ctx.api.post(`/api/v2/system/services/${encodeURIComponent(r.name)}/restart`, {});
                ctx.store.toast(`已重启服务 ${r.name}`, 'ok');
              } catch (err) {
                ctx.store.toast(`重启失败：${err?.message || err}`, 'danger');
              }
            },
          }, '重启'),
          !r.protected_core
            ? h('button', {
                type: 'button',
                class: 'btn btn-sm btn-danger',
                onClick: async () => {
                  try {
                    await ctx.api.post(`/api/v2/system/services/${encodeURIComponent(r.name)}/stop`, {});
                    ctx.store.toast(`已停止服务 ${r.name}`, 'warn');
                    await reload();
                  } catch (err) {
                    ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
                  }
                },
              }, '停止')
            : renderBadge('info', '核心保护')
        ),
      },
    ], list, '暂无服务')
  );
}

async function renderLogsTab(ctx) {
  const [sys, klog] = await Promise.all([
    ctx.api.get('/api/v2/system/logs').catch(() => ({ lines: [] })),
    ctx.api.get('/api/v2/system/dmesg').catch(() => ({ lines: [] })),
  ]);
  const sysText = Array.isArray(sys.lines) ? sys.lines.join('\n') : (sys.logs || '暂无系统日志');
  const dmesgText = Array.isArray(klog.lines) ? klog.lines.join('\n') : (klog.dmesg || '暂无内核日志');
  return h(
    'div',
    { class: 'stack' },
    renderCard('系统运行日志', h('pre', { class: 'code-block' }, sysText || '暂无日志')),
    renderCard('内核日志 (dmesg)', h('pre', { class: 'code-block' }, dmesgText || '暂无内核日志'))
  );
}

async function renderBackupTab(ctx) {
  const data = await ctx.api.get('/api/v2/system/backup');
  const toml = data.toml || '';
  return renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('h3', null, '当前配置快照（已自动脱敏）'),
      h('button', {
        type: 'button',
        class: 'btn btn-sm btn-primary',
        onClick: () => {
          const blob = new Blob([toml], { type: 'text/plain;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const a = h('a', { href: url, download: 'ferroos-config.toml' });
          a.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        },
      }, '下载配置文件')
    ),
    h('pre', { class: 'code-block' }, toml || '暂无配置内容')
  );
}

async function renderMaintenanceTab(ctx) {
  return renderCard(
    '设备电源与维护',
    h('div', { class: 'stack' },
      h('div', { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 620 } }, '重新启动路由器'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '安全重启设备，约需 60 秒恢复联网')
        ),
        h('button', {
          type: 'button',
          class: 'btn btn-danger',
          onClick: () => {
            ctx.store.openModal(
              '确认重启路由器',
              h('p', null, '重启期间所有有线与无线连接将短暂中断约 1 分钟，确定立即重启吗？'),
              h('div', { class: 'row' },
                h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
                h('button', {
                  type: 'button',
                  class: 'btn btn-danger',
                  onClick: async () => {
                    ctx.store.closeModal();
                    try {
                      await ctx.api.post('/api/v2/system/reboot', { confirm: true });
                      ctx.store.toast('设备正在重启…', 'warn');
                    } catch (err) {
                      ctx.store.toast(`重启失败：${err?.message || err}`, 'danger');
                    }
                  },
                }, '立即重启')
              )
            );
          },
        }, '立即重启')
      )
    )
  );
}

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'artifacts' ? 'backup'
    : subRoute === 'processes' || subRoute === 'cron' ? 'logs'
    : subRoute === 'general' || subRoute === 'setup' || subRoute === 'ledger' ? 'ota'
    : subRoute;
  const active = TABS.some((t) => t.id === norm) ? norm : 'ota';
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });

  wrap.appendChild(renderTabs(TABS, active, (id) => ctx.store.navigate(`system/${id}`)));
  wrap.appendChild(host);

  async function paint() {
    while (host.firstChild) host.removeChild(host.firstChild);
    try {
      if (active === 'ota') host.appendChild(await renderOtaTab(ctx));
      else if (active === 'services') host.appendChild(await renderServicesTab(ctx, paint));
      else if (active === 'logs') host.appendChild(await renderLogsTab(ctx));
      else if (active === 'backup') host.appendChild(await renderBackupTab(ctx));
      else host.appendChild(await renderMaintenanceTab(ctx));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return wrap;
}
