// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 FTTR Sub-ONT (Mini-OLT) View — Real UX3326S Optical DDM

import { h, renderAlert, renderBadge, renderCard, renderStatTile } from '../../lib/ui-kit.js';

export async function renderFttrTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let data;
  try {
    data = await ctx.api.get('/api/v2/wireless/fttr');
  } catch (err) {
    wrap.appendChild(renderAlert('danger', '无法读取 FTTR 状态', String(err?.message || err)));
    return wrap;
  }

  const cap = data.capabilities || {};
  const olt = data.olt_live || null;
  const opt = olt?.['光模块'] || {};

  if (!cap.supported) {
    wrap.appendChild(renderAlert('info', '当前机型未配备 FTTR 光口', '该板型不包含下行 OLT 光模块，无须配置从光猫。'));
    return wrap;
  }

  const running = olt?.['运行状态'] === 'running';
  wrap.appendChild(
    h('div', { class: 'stat-grid' },
      renderStatTile('OLT 状态', running ? '运行中' : '已停止', olt?.['制式名称'] || 'GPON 下行光口', running ? 'ok' : 'neutral'),
      renderStatTile('在线从光猫', `${olt?.['在线从光猫数'] ?? 0} / ${olt?.['已登记从光猫总数'] ?? 0}`, olt?.['业务模式'] || '通用透传模式', 'info'),
      renderStatTile('下行发射光功率', opt['发射光功率dBm'] != null ? `${Number(opt['发射光功率dBm']).toFixed(2)} dBm` : '--', `光模块 ${opt['光模块型号'] || 'UX3326S'}`, 'info'),
      renderStatTile('光模块温度 / 电压', opt['模块温度C'] != null ? `${Number(opt['模块温度C']).toFixed(1)} °C` : '--', `${opt['供电电压V'] != null ? `${Number(opt['供电电压V']).toFixed(2)} V` : '--'} · ${opt['偏置电流mA'] != null ? `${Number(opt['偏置电流mA']).toFixed(1)} mA` : '--'}`, 'neutral')
    )
  );

  wrap.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, 'FTTR 光模块与接口信息'),
        renderBadge(opt['硬件就绪'] ? 'ok' : 'muted', opt['硬件就绪'] ? '硬件就绪' : '未就绪')
      ),
      h('dl', { class: 'kv-list' },
        h('dt', null, '光模块型号'), h('dd', { class: 'mono' }, opt['光模块型号'] || 'UX3326S'),
        h('dt', null, '接收光功率 RX'), h('dd', { class: 'mono' }, opt['接收光功率dBm'] != null ? `${Number(opt['接收光功率dBm']).toFixed(2)} dBm` : '--'),
        h('dt', null, '发射光功率 TX'), h('dd', { class: 'mono' }, opt['发射光功率dBm'] != null ? `${Number(opt['发射光功率dBm']).toFixed(2)} dBm` : '--'),
        h('dt', null, '光衰状态'), h('dd', null, opt['光衰告警级别'] || '正常'),
        h('dt', null, '业务模式'), h('dd', null, olt?.['业务模式'] || '通用透传模式')
      )
    )
  );
  return wrap;
}
