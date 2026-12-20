// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Optical PON & DDM View — 100% Real Hardware Data, Zero Jargon

import { h, renderBadge, renderCard, renderDataTable, renderStatTile } from '../../lib/ui-kit.js';
import { renderErrorBox } from './common.js';

function rxMeterPercent(rxDbm) {
  if (rxDbm == null || Number.isNaN(Number(rxDbm))) return null;
  // Map -32 dBm .. -5 dBm across 0% .. 100%
  const clamped = Math.max(-32, Math.min(-5, Number(rxDbm)));
  return ((clamped - (-32)) / 27) * 100;
}

function rxQuality(rxDbm) {
  if (rxDbm == null || Number.isNaN(Number(rxDbm))) return { tone: 'muted', text: '未检测到光信号' };
  const v = Number(rxDbm);
  if (v < -28) return { tone: 'danger', text: '光衰过大 (接近掉线)' };
  if (v < -24) return { tone: 'warn', text: '光衰偏大' };
  if (v <= -8) return { tone: 'ok', text: '光功率正常' };
  if (v <= -5) return { tone: 'warn', text: '收光偏强' };
  return { tone: 'danger', text: '收光过载' };
}

export async function renderPonTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  let pon;
  try {
    pon = await ctx.api.get('/api/v2/wan/pon');
  } catch (err) {
    wrap.appendChild(renderErrorBox('无法读取光模块状态', err));
    return wrap;
  }

  const ddm = pon.optical_ddm || {};
  const omci = pon.omci || {};
  const datapath = pon.datapath || {};
  const isO5 = pon.o_state === 'O5';
  const rxPct = rxMeterPercent(ddm.rx_dbm);
  const rxQual = rxQuality(ddm.rx_dbm);
  const bosa = pon.bosa_model || 'GN28L95';
  const vlans = Array.isArray(omci.vlan_ids) ? omci.vlan_ids : [];
  const flows = Array.isArray(datapath.candidates) ? datapath.candidates : [];

  // 5 Key Optical KPI Tiles on a single balanced row
  wrap.appendChild(
    h(
      'div',
      { class: 'stat-grid-5' },
      renderStatTile(
        'PON 注册状态',
        isO5 ? 'O5 在线' : (pon.o_state || '--'),
        `${(pon.mode || 'xgpon').toUpperCase()} · ONU-ID ${pon.onu_id ?? '--'} · EqD ${pon.eqd ?? '--'}`,
        isO5 ? 'ok' : 'warn'
      ),
      renderStatTile(
        'LOID / OMCI 认证',
        omci.authentication_meaning === 'authenticated' || pon.auth_status === 'authenticated' ? '认证通过' : (pon.loid ? '已配置' : '未配置'),
        `OLT ${omci.olt_vendor_id || '--'} · MIB ${omci.mib_count ?? '--'} · 收发 ${omci.rx_messages ?? 0}/${omci.tx_messages ?? 0}`,
        omci.authentication_meaning === 'authenticated' ? 'ok' : 'info'
      ),
      renderStatTile(
        '接收光功率 RX',
        ddm.rx_dbm != null ? `${Number(ddm.rx_dbm).toFixed(2)} dBm` : '--',
        rxQual.text,
        rxQual.tone === 'ok' ? 'ok' : rxQual.tone === 'warn' ? 'warn' : rxQual.tone === 'danger' ? 'danger' : 'neutral'
      ),
      renderStatTile(
        '发射光功率 TX',
        ddm.tx_dbm != null ? `${Number(ddm.tx_dbm).toFixed(2)} dBm` : '--',
        `光模块 ${bosa} · 激光${pon.tx_laser === false ? '关闭' : '开启'}`,
        ddm.tx_dbm != null ? 'info' : 'neutral'
      ),
      renderStatTile(
        '温度 / 电压 / 偏流',
        ddm.temp_c != null ? `${Number(ddm.temp_c).toFixed(1)} °C` : '--',
        `${ddm.voltage_v != null ? `${Number(ddm.voltage_v).toFixed(2)} V` : '--'} · ${ddm.bias_ma != null ? `${Number(ddm.bias_ma).toFixed(1)} mA` : '--'}`,
        'neutral'
      )
    )
  );

  // ITU-T G.987.2 Optical Power Meter + OLT VLANs
  const meterCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('h3', null, '光功率健康标尺与 OLT 业务通道'),
      h('div', { class: 'row' },
        renderBadge(rxQual.tone, ddm.rx_dbm != null ? `当前 ${Number(ddm.rx_dbm).toFixed(2)} dBm · ${rxQual.text}` : rxQual.text),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wan/pon') }, '刷新')
      )
    ),
    h(
      'div',
      { class: 'stack', style: { gap: '16px' } },
      h(
        'div',
        { class: 'pon-meter-wrap' },
        h(
          'div',
          { class: 'pon-meter-bar' },
          rxPct != null ? h('div', { class: 'pon-meter-pin', style: { left: `${rxPct.toFixed(1)}%` } }) : null
        ),
        h(
          'div',
          { class: 'pon-meter-scale' },
          h('span', null, '-32 dBm (无光)'),
          h('span', null, '-28 dBm (灵敏度下限)'),
          h('span', null, '-18 dBm (理想区间)'),
          h('span', null, '-8 dBm (上限)'),
          h('span', null, '-5 dBm (过载)')
        )
      ),
      vlans.length
        ? h(
            'div',
            { class: 'row' },
            h('span', { style: { fontSize: '13px', color: 'var(--muted)' } }, 'OLT 已下发业务 VLAN：'),
            ...vlans.map((v) => renderBadge('info', `VLAN ${v}`)),
            pon.pon_mac ? h('span', { class: 'mono', style: { marginLeft: 'auto', fontSize: '12.5px', color: 'var(--muted)' } }, `光口 MAC ${pon.pon_mac}`) : null
          )
        : h('div', { style: { fontSize: '13px', color: 'var(--muted)' } }, '尚未检测到 OLT 下发业务 VLAN。'),
      flows.length
        ? renderDataTable(
            [
              { key: 'alloc_id', label: 'Alloc-ID', mono: true },
              { key: 'gem_id', label: 'GEM-ID', mono: true },
              { key: 'uni_vid', label: 'UNI VLAN', mono: true },
              { key: 'ani_vid', label: 'ANI VLAN', mono: true },
              { key: 'vlan_act_str', label: 'VLAN 动作' },
              { key: 'multicast', label: '通道类型', render: (r) => renderBadge(r.multicast ? 'info' : 'muted', r.multicast ? '组播' : '单播') },
              { key: 'aes_enable', label: '加密', render: (r) => renderBadge(r.aes_enable ? 'ok' : 'muted', r.aes_enable ? 'AES 加密' : '明文') },
            ],
            flows
          )
        : null
    )
  );
  wrap.appendChild(meterCard);

  // Clean Operator Auth & MAC Clone Form (zero jargon)
  const modeSel = h(
    'select',
    { class: 'select' },
    ...[
      ['xgpon', 'XG-PON (10G/2.5G)'],
      ['gpon', 'GPON (2.5G/1.25G)'],
      ['xgspon', 'XGS-PON (对称 10G)'],
      ['epon', 'EPON (1G/1G)'],
      ['auto', '自动识别'],
    ].map(([v, lbl]) => h('option', { value: v, selected: (pon.mode || 'xgpon') === v }, lbl))
  );
  const loidIn = h('input', { class: 'input mono', value: pon.loid || '', placeholder: '请输入运营商 LOID' });
  const passIn = h('input', { class: 'input', type: 'password', placeholder: '留空保持当前密码不变' });
  const snIn = h('input', { class: 'input mono', value: pon.serial_number || '', placeholder: '例如 ZTEG12345678' });
  const macIn = h('input', { class: 'input mono', value: pon.macaddr || '', placeholder: '留空使用出厂 MAC' });
  const opSel = h(
    'select',
    { class: 'select' },
    ...[
      ['ctc', '中国电信'],
      ['cu', '中国联通'],
      ['cmcc', '中国移动'],
      ['standard', '标准通用'],
    ].map(([v, lbl]) => h('option', { value: v, selected: (pon.operator || 'ctc') === v }, lbl))
  );

  const saveBtn = h('button', {
    type: 'submit',
    class: 'btn btn-primary',
  }, '保存光口认证设置');

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (ev) => {
        ev.preventDefault();
        saveBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/wan/pon', {
            mode: modeSel.value,
            loid: loidIn.value.trim(),
            loid_password: passIn.value || undefined,
            serial_number: snIn.value.trim(),
            macaddr: macIn.value.trim(),
            operator: opSel.value,
          });
          ctx.store.toast('光口认证参数已保存', 'ok');
          passIn.value = '';
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = false;
        }
      },
    },
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '光口接入模式'), modeSel),
      h('div', { class: 'field' }, h('label', null, 'LOID 逻辑标识'), loidIn),
      h('div', { class: 'field' }, h('label', null, 'LOID 密码'), passIn),
      h('div', { class: 'field' }, h('label', null, '光猫序列号 (SN)'), snIn),
      h('div', { class: 'field' }, h('label', null, '克隆 MAC 地址'), macIn),
      h('div', { class: 'field' }, h('label', null, '运营商配置'), opSel)
    ),
    h('div', { class: 'spread' },
      h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, pon.macaddr ? `当前克隆 MAC：${pon.macaddr}` : '当前使用设备出厂 MAC'),
      saveBtn
    )
  );

  wrap.appendChild(renderCard('运营商认证与克隆 MAC', form));
  return wrap;
}
