// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Wi-Fi 7 & Radios View — Real Runtime Channels, Widths, MLO & WOE Stats

import { h, renderAlert, renderBadge, renderCard, renderStatTile } from '../../lib/ui-kit.js';

export async function renderRadiosTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let data;
  try {
    data = await ctx.api.get('/api/v2/wireless/radios');
  } catch (err) {
    wrap.appendChild(renderAlert('danger', '无法读取无线射频状态', String(err?.message || err)));
    return wrap;
  }

  const radios = data.radios || [];
  const mlo = data.wifi7_live?.mlo || {};

  wrap.appendChild(
    h('div', { class: 'stat-grid' },
      renderStatTile('Wi-Fi 7 MLO', mlo.active || data.mlo_enabled ? '已开启' : '未开启', mlo.ssid ? `网络名 ${mlo.ssid} · ${mlo.links || 2} 频段聚合` : '多链路并发加速', mlo.active || data.mlo_enabled ? 'ok' : 'neutral'),
      renderStatTile('射频运行态', `${data.ap_enabled_count ?? 0} / ${data.enabled_radios ?? radios.length} 正常`, '双频独立加速', (data.ap_enabled_count ?? 0) === (data.enabled_radios ?? 0) ? 'ok' : 'warn'),
      renderStatTile('国家地区码', radios[0]?.country || 'CN', '决定可用信道与发射功率', 'info')
    )
  );

  const cards = radios.map((r) => {
    const is5g = r.band === '5g';
    const title = is5g ? '5 GHz 高速频段' : '2.4 GHz 广覆盖频段';
    const chVal = r.active_channel && r.active_channel !== 'auto' ? `信道 ${r.active_channel}` : (r.channel || '自动');
    const widthVal = r.active_width_mhz ? `${r.active_width_mhz} MHz` : (r.htmode || '--');

    const chIn = h('input', { class: 'input mono', value: r.channel || 'auto', placeholder: 'auto 或信道号' });
    const htSel = h('select', { class: 'select' },
      ...(is5g ? ['EHT160', 'EHT80', 'HE80', 'HE40'] : ['EHT40', 'EHT20', 'HE40', 'HE20'])
        .map((m) => h('option', { value: m, selected: (r.htmode || '') === m }, m))
    );
    const pwrIn = h('input', { class: 'input mono', value: r.txpower || 'auto', placeholder: 'dBm 或 auto' });

    const saveBtn = h('button', {
      type: 'button',
      class: 'btn btn-primary btn-sm',
      onClick: async () => {
        try {
          await ctx.api.post('/api/v2/wireless/radios', {
            name: r.name,
            channel: chIn.value.trim() || 'auto',
            htmode: htSel.value,
            txpower: pwrIn.value.trim() || 'auto',
          });
          ctx.store.toast(`${title} 参数已保存`, 'ok');
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        }
      },
    }, '保存设置');

    return renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('h3', null, title),
        renderBadge(r.ap_enabled ? 'ok' : r.disabled ? 'muted' : 'warn', r.ap_enabled ? '运行正常' : r.disabled ? '已关闭' : '未就绪')
      ),
      h('div', { class: 'stack', style: { gap: '14px' } },
        h('div', { class: 'row' },
          renderBadge('info', `当前 ${chVal}`),
          renderBadge('info', `实测频宽 ${widthVal}`),
          r.woe_hw_free != null ? renderBadge('ok', `WOE 硬解包 ${r.woe_hw_free.toLocaleString()}`) : null
        ),
        h('div', { class: 'form-grid' },
          h('div', { class: 'field' }, h('label', null, '配置信道'), chIn),
          h('div', { class: 'field' }, h('label', null, '协议与频宽'), htSel),
          h('div', { class: 'field' }, h('label', null, '发射功率 (dBm)'), pwrIn)
        ),
        h('div', { class: 'spread' },
          h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `接口 ${r.primary_ifname || r.name}`),
          saveBtn
        )
      )
    );
  });

  wrap.appendChild(h('div', { class: 'grid-2' }, ...cards));
  return wrap;
}
