// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Optical PON & DDM View

import { h, renderBadge, renderCard, renderDataTable, renderStatTile } from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;

function rxMeterPercent(rxDbm) {
  if (rxDbm == null || Number.isNaN(Number(rxDbm))) return null;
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

function fmtCount(val) {
  if (val == null || Number.isNaN(Number(val))) return '--';
  return Number(val).toLocaleString('en-US');
}

function normalizeMac(raw) {
  const s = String(raw || '').trim().replace(/-/g, ':').toUpperCase();
  return s;
}

function resolveLock(val) {
  if (val === true || val === 1 || val === '1') return { tone: 'ok', label: '已锁定' };
  if (val === false || val === 0 || val === '0') return { tone: 'danger', label: '未锁定' };
  return { tone: 'muted', label: '未采集' };
}

function resolveLos(val) {
  if (val === false || val === 0 || val === '0') return { tone: 'ok', label: '无光丢失' };
  if (val === true || val === 1 || val === '1') return { tone: 'danger', label: '信号丢失' };
  return { tone: 'muted', label: '未采集' };
}

function resolveLaser(val) {
  if (val === true || val === 1 || val === '1') return { tone: 'ok', label: '激光开启' };
  if (val === false || val === 0 || val === '0') return { tone: 'warn', label: '激光关闭' };
  return { tone: 'muted', label: '激光未采集' };
}

function renderDiagPill(title, subtitle, state) {
  return h(
    'div',
    {
      style: {
        padding: '12px 14px',
        borderRadius: '12px',
        background: 'var(--soft)',
        border: '1px solid var(--line)',
        display: 'flex',
        flexDirection: 'column',
        gap: '6px',
      },
    },
    h('div', { style: { fontSize: '12px', color: 'var(--muted)', fontWeight: 560 } }, title),
    h('div', null, renderBadge(state.tone, state.label)),
    h('div', { style: { fontSize: '11.5px', color: 'var(--sub)' } }, subtitle)
  );
}

function openOpticalDiagModal(ctx, pon, onRefresh) {
  const ddm = pon.optical_ddm || {};
  const omci = pon.omci || {};
  const datapath = pon.datapath || {};
  const serdes = pon.serdes || {};

  const pllVal = pon.pll_lock ?? serdes.pll_lock ?? omci.pll_locked ?? null;
  const cdrVal = pon.cdr_lock ?? serdes.cdr_lock ?? omci.cdr_locked ?? null;
  const syncVal = pon.sync_lock ?? serdes.sync_lock ?? omci.sync_locked ?? null;
  const losVal = pon.los ?? serdes.los ?? omci.rx_los ?? null;

  const pllState = resolveLock(pllVal);
  const cdrState = resolveLock(cdrVal);
  const syncState = resolveLock(syncVal);
  const losState = resolveLos(losVal);

  const authOk = omci.authentication_meaning === 'authenticated' || pon.auth_status === 'authenticated';
  const laserState = resolveLaser(pon.tx_laser);
  const serviceReady = datapath.service_ready;
  const bosaLabel = pon.bosa_model || '未识别';
  const oltVendor = omci.olt_vendor_id || pon.vendor_id || '--';
  const oltExtra = [omci.olt_equipment_id, omci.olt_version].filter(Boolean).join(' / ');
  const omciRx = omci.rx_messages ?? pon.omci_rx_messages;
  const omciTx = omci.tx_messages ?? pon.omci_tx_messages;
  const mibCnt = omci.mib_count ?? pon.mib_count;
  const vlans = Array.isArray(omci.vlan_ids) ? omci.vlan_ids : [];
  const flows = Array.isArray(datapath.candidates) ? datapath.candidates : [];

  const body = h(
    'div',
    { class: 'stack', style: { gap: '16px' } },
    h(
      'div',
      { class: 'grid-4' },
      renderDiagPill('SerDes PLL', '锁相环时钟锁定', pllState),
      renderDiagPill('SerDes CDR', '数据时钟恢复', cdrState),
      renderDiagPill('SerDes SYNC', 'PON 帧同步状态', syncState),
      renderDiagPill('光信号 LOS', losVal === true ? '请检查光纤弯折或衰减' : '光口收光链路检测', losState)
    ),
    h(
      'div',
      {
        style: {
          padding: '14px 16px',
          borderRadius: '12px',
          background: 'var(--soft)',
          border: '1px solid var(--line)',
        },
      },
      h('div', { style: { fontSize: '13px', fontWeight: 640, marginBottom: '10px', color: 'var(--ink)' } }, 'OMCI 管理通道与 OLT 信息'),
      h(
        'dl',
        { class: 'kv-list' },
        h('dt', null, 'OLT 厂商'),
        h('dd', { class: 'mono' }, oltExtra ? `${oltVendor} (${oltExtra})` : oltVendor),
        h('dt', null, 'PON 状态 / 模式'),
        h('dd', { class: 'mono' }, `${pon.o_state_label || pon.o_state || '--'} · ${(pon.mode || '--').toUpperCase()}`),
        h('dt', null, 'ONU-ID / EqD'),
        h('dd', { class: 'mono' }, `${pon.onu_id ?? '--'} / ${pon.eqd ?? '--'}`),
        h('dt', null, 'OMCI 认证状态'),
        h('dd', null, renderBadge(authOk ? 'ok' : 'info', authOk ? '认证通过' : (pon.auth_status || '等待 OLT 认证'))),
        h('dt', null, 'OMCI 收发计数'),
        h(
          'dd',
          { class: 'mono' },
          `收 ${fmtCount(omciRx)} / 发 ${fmtCount(omciTx)}${omci.parse_errors ? `（解析异常 ${fmtCount(omci.parse_errors)}）` : ''}`
        ),
        h('dt', null, 'MIB 实体数'),
        h('dd', { class: 'mono' }, mibCnt != null ? `${fmtCount(mibCnt)} 项` : '--'),
        h('dt', null, '发射激光 / 光模块'),
        h(
          'dd',
          null,
          `${bosaLabel} · `,
          renderBadge(laserState.tone, laserState.label)
        )
      )
    ),
    h(
      'div',
      {
        style: {
          padding: '14px 16px',
          borderRadius: '12px',
          background: 'var(--soft)',
          border: '1px solid var(--line)',
        },
      },
      h('div', { style: { fontSize: '13px', fontWeight: 640, marginBottom: '10px', color: 'var(--ink)' } }, '光口网卡与收发统计'),
      h(
        'dl',
        { class: 'kv-list' },
        h('dt', null, '光口 MAC'),
        h('dd', { class: 'mono' }, pon.pon_mac || '--'),
        h('dt', null, '克隆 MAC 配置'),
        h('dd', { class: 'mono' }, pon.macaddr || '未启用（使用出厂 MAC）'),
        h('dt', null, '光口收发包数'),
        h('dd', { class: 'mono' }, `收 ${fmtCount(pon.pon_rx_pkts)} 包 / 发 ${fmtCount(pon.pon_tx_pkts)} 包`),
        h('dt', null, '业务通道状态'),
        h(
          'dd',
          null,
          renderBadge(
            serviceReady === true ? 'ok' : serviceReady === false ? 'warn' : 'muted',
            serviceReady === true ? '已就绪' : serviceReady === false ? '未就绪' : '未采集'
          ),
          h('span', { class: 'mono', style: { marginLeft: '8px', fontSize: '12.5px', color: 'var(--muted)' } }, `${flows.length} 条硬件流 · ${vlans.length} 个 VLAN`)
        ),
        h('dt', null, 'DDM 实时读数'),
        h(
          'dd',
          { class: 'mono' },
          `RX ${ddm.rx_dbm != null ? `${Number(ddm.rx_dbm).toFixed(2)} dBm` : '--'} · TX ${ddm.tx_dbm != null ? `${Number(ddm.tx_dbm).toFixed(2)} dBm` : '--'} · ${ddm.temp_c != null ? `${Number(ddm.temp_c).toFixed(1)} °C` : '--'} · ${ddm.voltage_v != null ? `${Number(ddm.voltage_v).toFixed(3)} V` : '--'} · ${ddm.bias_ma != null ? `${Number(ddm.bias_ma).toFixed(2)} mA` : '--'}`
        )
      )
    )
  );

  const refreshBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn',
      onClick: async () => {
        refreshBtn.disabled = true;
        refreshBtn.textContent = '采集光路数据…';
        try {
          const fresh = await ctx.api.get('/api/v2/wan/pon');
          if (onRefresh) await onRefresh(fresh);
          openOpticalDiagModal(ctx, fresh, onRefresh);
          ctx.store.toast('光路诊断数据已更新', 'ok');
        } catch (err) {
          ctx.store.toast(`采集失败：${err?.message || err}`, 'danger');
          refreshBtn.disabled = false;
          refreshBtn.textContent = '重新检测';
        }
      },
    },
    '重新检测'
  );

  const footer = h(
    'div',
    { class: 'row' },
    refreshBtn,
    h('button', { type: 'button', class: 'btn btn-primary', onClick: () => ctx.store.closeModal() }, '关闭')
  );

  ctx.store.openModal('光路深度诊断', body, footer);
}

export async function renderPonTab(ctx) {
  const wrap = h('div', { class: 'stack' });

  async function paint(prefetched = null) {
    let pon = prefetched;
    if (!pon) {
      try {
        pon = await ctx.api.get('/api/v2/wan/pon');
      } catch (err) {
        clearEl(wrap);
        wrap.appendChild(renderErrorBox('无法读取光模块状态', err));
        return;
      }
    }

    clearEl(wrap);

    const ddm = pon.optical_ddm || {};
    const omci = pon.omci || {};
    const datapath = pon.datapath || {};
    const isO5 = pon.o_state === 'O5';
    const authOk = omci.authentication_meaning === 'authenticated' || pon.auth_status === 'authenticated';
    const rxPct = rxMeterPercent(ddm.rx_dbm);
    const rxQual = rxQuality(ddm.rx_dbm);
    const bosa = pon.bosa_model || '';
    const laserState = resolveLaser(pon.tx_laser);
    const vlans = Array.isArray(omci.vlan_ids) ? omci.vlan_ids : [];
    const flows = Array.isArray(datapath.candidates) ? datapath.candidates : [];

    // 5 real optical KPI tiles
    wrap.appendChild(
      h(
        'div',
        { class: 'stat-grid-5' },
        renderStatTile(
          'PON 注册状态',
          isO5 ? 'O5 在线' : (pon.o_state || '--'),
          `${(pon.mode || 'xgpon').toUpperCase()} · ONU-ID ${pon.onu_id ?? '--'} · EqD ${pon.eqd ?? '--'}`,
          isO5 ? 'ok' : (pon.o_state === 'NOT_PRESENT' ? 'neutral' : 'warn')
        ),
        renderStatTile(
          'LOID / OMCI 认证',
          authOk ? '认证通过' : (pon.loid ? '已配置' : '未配置'),
          `OLT ${omci.olt_vendor_id || '--'} · MIB ${omci.mib_count ?? '--'} · 收发 ${omci.rx_messages ?? 0}/${omci.tx_messages ?? 0}`,
          authOk ? 'ok' : 'info'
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
          `${bosa ? `光模块 ${bosa}` : '光模块未识别'} · ${laserState.label}`,
          ddm.tx_dbm != null ? 'info' : 'neutral'
        ),
        renderStatTile(
          '温度 / 电压 / 偏流',
          ddm.temp_c != null ? `${Number(ddm.temp_c).toFixed(1)} °C` : '--',
          `${ddm.voltage_v != null ? `${Number(ddm.voltage_v).toFixed(2)} V` : '--'} · ${ddm.bias_ma != null ? `${Number(ddm.bias_ma).toFixed(1)} mA` : '--'}`,
          ddm.temp_c != null && Number(ddm.temp_c) >= 70 ? 'warn' : 'neutral'
        )
      )
    );

    // ITU-T G.987.2 Optical Power Meter + OLT VLANs & GEM flows + Deep Diag trigger
    const meterCard = renderCard(
      h(
        'div',
        { class: 'spread', style: { width: '100%' } },
        h('h3', null, '光功率健康标尺与 OLT 业务通道'),
        h(
          'div',
          { class: 'row' },
          renderBadge(rxQual.tone, ddm.rx_dbm != null ? `当前 ${Number(ddm.rx_dbm).toFixed(2)} dBm · ${rxQual.text}` : rxQual.text),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              onClick: () => openOpticalDiagModal(ctx, pon, paint),
            },
            '光路深度诊断'
          ),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => paint(),
            },
            '刷新'
          )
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
          : h(
              'div',
              { class: 'spread', style: { fontSize: '13px', color: 'var(--muted)' } },
              h('span', null, '尚未检测到 OLT 下发业务 VLAN。'),
              pon.pon_mac ? h('span', { class: 'mono', style: { fontSize: '12.5px' } }, `光口 MAC ${pon.pon_mac}`) : null
            ),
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

    // Operator auth, SN & MAC clone form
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
    modeSel.value = pon.mode || 'xgpon';

    const loidIn = h('input', { class: 'input mono', value: pon.loid || '', placeholder: '请输入运营商 LOID' });
    loidIn.value = pon.loid || '';
    const passIn = h('input', { class: 'input', type: 'password', placeholder: '留空保持当前密码不变' });
    const snIn = h('input', { class: 'input mono', value: pon.serial_number || '', placeholder: '例如 ZTEG12345678' });
    snIn.value = pon.serial_number || '';
    const macIn = h('input', {
      class: 'input mono',
      style: { flex: '1' },
      value: pon.macaddr || '',
      placeholder: '留空使用出厂 MAC，如 AA:BB:CC:11:22:33',
    });
    macIn.value = pon.macaddr || '';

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
    opSel.value = pon.operator || 'ctc';

    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存光口认证设置');
    const restoreMacBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-sm',
        style: { height: '38px', whiteSpace: 'nowrap' },
        onClick: async () => {
          if (!pon.macaddr && !macIn.value.trim()) {
            ctx.store.toast('当前已使用设备出厂 MAC', 'info');
            return;
          }
          macIn.value = '';
          if (!pon.macaddr) {
            ctx.store.toast('已清空克隆 MAC 输入框', 'info');
            return;
          }
          restoreMacBtn.disabled = true;
          saveBtn.disabled = true;
          try {
            await ctx.api.post('/api/v2/wan/pon', {
              mode: modeSel.value,
              loid: loidIn.value.trim(),
              serial_number: snIn.value.trim(),
              macaddr: '',
              operator: opSel.value,
            });
            ctx.store.toast('已恢复设备出厂 MAC', 'ok');
            await paint();
          } catch (err) {
            ctx.store.toast(`恢复失败：${err?.message || err}`, 'danger');
            restoreMacBtn.disabled = false;
            saveBtn.disabled = false;
          }
        },
      },
      '恢复出厂'
    );

    const form = h(
      'form',
      {
        class: 'stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          const macNorm = normalizeMac(macIn.value);
          if (macNorm && !MAC_RE.test(macNorm)) {
            ctx.store.toast('克隆 MAC 格式不正确，请输入如 AA:BB:CC:11:22:33', 'warn');
            return;
          }
          saveBtn.disabled = true;
          restoreMacBtn.disabled = true;
          try {
            await ctx.api.post('/api/v2/wan/pon', {
              mode: modeSel.value,
              loid: loidIn.value.trim(),
              loid_password: passIn.value || undefined,
              serial_number: snIn.value.trim(),
              macaddr: macNorm,
              operator: opSel.value,
            });
            ctx.store.toast('光口认证参数已保存', 'ok');
            passIn.value = '';
            await paint();
          } catch (err) {
            ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
            saveBtn.disabled = false;
            restoreMacBtn.disabled = false;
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
        h(
          'div',
          { class: 'field' },
          h('label', null, '克隆 MAC 地址'),
          h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '8px' } }, macIn, restoreMacBtn)
        ),
        h('div', { class: 'field' }, h('label', null, '运营商配置'), opSel)
      ),
      h(
        'div',
        { class: 'spread' },
        h(
          'span',
          { style: { fontSize: '12.5px', color: 'var(--muted)' } },
          pon.macaddr
            ? `当前克隆 MAC：${pon.macaddr}${pon.pon_mac ? ` · 实时光口 MAC：${pon.pon_mac}` : ''}`
            : `当前使用设备出厂 MAC${pon.pon_mac ? `（${pon.pon_mac}）` : ''}`
        ),
        saveBtn
      )
    );

    wrap.appendChild(renderCard('运营商认证与克隆 MAC', form));
  }

  await paint();
  return wrap;
}
