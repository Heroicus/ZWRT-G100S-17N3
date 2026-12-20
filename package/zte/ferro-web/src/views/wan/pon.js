// FerroOS 4.0 M2.1 — PON Optical Uplink (O5 / LOID / OMCI / DDM / Cloned MAC Persistence)
import {
  h,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  clearNode,
  fmtNum,
  getBoardContext,
  isReplay,
  notify,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const MAC_RE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;

function normalizePon(raw, boardCtx) {
  const ddm = raw?.optical_ddm || raw?.ddm || raw?.optical || {};
  const omci = raw?.omci || {};
  const cfg = raw?.config || raw?.identity || raw || {};
  const rxDbm = ddm.rx_power_dbm ?? ddm.rx_dbm ?? raw?.rx_power_dbm ?? null;
  const txDbm = ddm.tx_power_dbm ?? ddm.tx_dbm ?? raw?.tx_power_dbm ?? null;
  const tempC = ddm.temperature_c ?? ddm.temp_c ?? raw?.temperature_c ?? null;
  const voltV = ddm.voltage_v ?? ddm.vcc_v ?? raw?.voltage_v ?? null;
  const biasMa = ddm.bias_ma ?? ddm.tx_bias_ma ?? raw?.bias_ma ?? null;
  const regState = String(raw?.o_state || raw?.pon_state || raw?.state || raw?.onu_state || 'Unknown');
  const ponHwPresent = raw?.pon_hardware_present ?? regState !== 'NOT_PRESENT';
  const bosa =
    raw?.bosa ||
    (boardCtx.board_id === 'g100p-17n6' ? 'GN28L96' : boardCtx.board_id.includes('17n3') ? 'GN28L95' : '--');

  return {
    regState,
    ponHwPresent,
    ponMode: String(cfg.mode || raw?.pon_mode || 'xgpon').toLowerCase(),
    onuId: raw?.onu_id ?? '--',
    eqd: raw?.eqd ?? '--',
    loidAuth: raw?.loid_status || raw?.loid_auth || (cfg.loid ? '已配置' : '未配置'),
    omciState: omci.state || raw?.omci_state || (regState.startsWith('O5') ? '同步正常' : '未同步'),
    oltVendor: omci.olt_vendor || raw?.olt_vendor || '--',
    omciRxFrames: omci.rx_frames ?? raw?.omci_rx_frames ?? null,
    omciTxFrames: omci.tx_frames ?? raw?.omci_tx_frames ?? null,
    bosa,
    rxDbm: rxDbm === null || rxDbm === undefined ? null : Number(rxDbm),
    txDbm: txDbm === null || txDbm === undefined ? null : Number(txDbm),
    tempC: tempC === null || tempC === undefined ? null : Number(tempC),
    voltV: voltV === null || voltV === undefined ? null : Number(voltV),
    biasMa: biasMa === null || biasMa === undefined ? null : Number(biasMa),
    vlans: Array.isArray(raw?.discovered_vlans) ? raw.discovered_vlans : Array.isArray(omci.vlans) ? omci.vlans : [],
    clonedMacPersisted: Boolean(raw?.cloned_mac_persisted ?? cfg.macaddr),
    receipt: raw?.receipt || null,
    form: {
      mode: String(cfg.mode || raw?.pon_mode || 'xgpon').toLowerCase(),
      loid: String(cfg.loid || ''),
      loid_password: '',
      serial_number: String(cfg.serial_number || cfg.sn || ''),
      macaddr: String(cfg.macaddr || cfg.cloned_mac || ''),
      operator_id: String(cfg.operator_id || 'CTC'),
      vendor_id: String(cfg.vendor_id || ''),
      equipment_id: String(cfg.equipment_id || ''),
    },
  };
}

function rxRangeInfo(rxDbm) {
  if (rxDbm === null || Number.isNaN(rxDbm)) {
    return { label: '无光 / 未采集', tone: 'muted' };
  }
  if (rxDbm <= -30) return { label: '断纤 LOS / 极弱光', tone: 'danger' };
  if (rxDbm < -27) return { label: '临界弱光', tone: 'warn' };
  if (rxDbm > -7) return { label: '光功率过载告警', tone: 'danger' };
  if (rxDbm > -9) return { label: '偏强光', tone: 'warn' };
  return { label: 'ITU-T G.987.2 理想区间', tone: 'ok' };
}

function renderOpticalRuler(rxDbm) {
  const min = -32;
  const max = -5;
  const hasVal = rxDbm !== null && !Number.isNaN(rxDbm);
  const clamped = hasVal ? Math.min(max, Math.max(min, rxDbm)) : null;
  const pct = hasVal ? ((clamped - min) / (max - min)) * 100 : null;

  return h(
    'div',
    { style: { display: 'grid', gap: '6px', marginTop: '6px' } },
    h(
      'div',
      {
        style: {
          position: 'relative',
          height: '14px',
          borderRadius: '7px',
          overflow: 'hidden',
          background:
            'linear-gradient(90deg, #dc2626 0%, #dc2626 14%, #d97706 14%, #d97706 22%, #059669 22%, #059669 85%, #d97706 85%, #d97706 92%, #dc2626 92%, #dc2626 100%)',
        },
      },
      hasVal
        ? h('div', {
            title: `实测 RX: ${rxDbm.toFixed(2)} dBm`,
            style: {
              position: 'absolute',
              top: '0',
              bottom: '0',
              left: `calc(${pct.toFixed(2)}% - 2px)`,
              width: '4px',
              background: '#0f172a',
              boxShadow: '0 0 0 1.5px #ffffff',
            },
          })
        : null
    ),
    h(
      'div',
      {
        class: 'mono',
        style: { display: 'flex', justifyContent: 'space-between', fontSize: '11px', opacity: '0.8' },
      },
      h('span', null, '-32 dBm (LOS)'),
      h('span', null, '-28 dBm 灵敏度下限'),
      h('span', null, hasVal ? `当前 ${rxDbm.toFixed(2)} dBm` : '当前 -- dBm'),
      h('span', null, '-8 dBm'),
      h('span', null, '-5 dBm 过载')
    )
  );
}

export async function renderPonSubView(ctx) {
  const root = h('div', { class: 'stack wan-pon-view', style: { display: 'grid', gap: '12px' } });
  const boardCtx = getBoardContext(ctx);
  const state = {
    loading: true,
    error: null,
    data: null,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await ctx.api.get('/api/v2/wan/pon');
      state.data = normalizePon(raw, boardCtx);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function savePon(ev) {
    ev?.preventDefault?.();
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止修改 PON 认证与克隆 MAC', 'warn');
      return;
    }
    const f = state.data?.form;
    if (!f) return;
    const mac = f.macaddr.trim();
    if (mac && !MAC_RE.test(mac)) {
      notify(ctx, '克隆 MAC 地址格式无效，应为 AA:BB:CC:DD:EE:FF', 'warn');
      return;
    }
    const payload = {
      mode: f.mode,
      loid: f.loid.trim(),
      serial_number: f.serial_number.trim(),
      macaddr: mac,
      operator_id: f.operator_id.trim(),
      vendor_id: f.vendor_id.trim(),
      equipment_id: f.equipment_id.trim(),
      persist_cloned_mac: true,
    };
    if (f.loid_password) {
      payload.loid_password = f.loid_password;
    }
    try {
      const res = await ctx.api.post('/api/v2/wan/pon', payload);
      state.lastReceipt = res?.receipt || null;
      notify(ctx, 'PON 参数与克隆 MAC 持久化配置已提交', 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `保存失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function render() {
    clearNode(root);
    const d = state.data;
    const replay = isReplay(ctx);

    root.appendChild(
      renderSectionHeader(
        '上联光接入 PON 与 DDM 光模块遥测',
        `实时检视 O5 注册态、LOID 认证、OMCI 同步、DDM 实测光功/温度/电压/偏置电流及克隆 MAC 持久化（光模块 ${d?.bosa || '--'}）。`,
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新 DDM')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, 'PON 配置提交 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在读取 PON SHM v4 与 DDM 光模块遥测...'));
      return;
    }
    if (!d) return;

    const regUpper = d.regState.toUpperCase();
    const regTone = regUpper.includes('O5') || regUpper === 'UP'
      ? 'ok'
      : regUpper === 'NOT_PRESENT' || regUpper === 'UNKNOWN'
      ? 'muted'
      : regUpper.includes('LOS') || regUpper.includes('O1') || regUpper.includes('DOWN')
      ? 'danger'
      : 'warn';
    const rxInfo = rxRangeInfo(d.rxDbm);

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('PON 注册态', d.regState, `${d.ponMode.toUpperCase()} · ONU-ID ${d.onuId} · EqD ${d.eqd}`, regTone),
        renderStatTile('LOID / OMCI 状态', `${d.loidAuth}`, `OMCI: ${d.omciState} · OLT ${d.oltVendor}`, regTone === 'ok' ? 'ok' : 'info'),
        renderStatTile('接收光功率 RX', fmtNum(d.rxDbm, 2, 'dBm'), rxInfo.label, rxInfo.tone),
        renderStatTile('发射光功率 TX', fmtNum(d.txDbm, 2, 'dBm'), `BOSA: ${d.bosa}`, d.txDbm !== null ? 'info' : 'muted'),
        renderStatTile('温度 / 电压 / 偏流', fmtNum(d.tempC, 1, '°C'), `${fmtNum(d.voltV, 2, 'V')} · ${fmtNum(d.biasMa, 1, 'mA')}`, d.tempC !== null && d.tempC > 70 ? 'warn' : 'neutral')
      )
    );

    root.appendChild(
      renderCard(
        h(
          'div',
          { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%', flexWrap: 'wrap', gap: '6px' } },
          h('h3', { style: { margin: '0' } }, 'ITU-T G.987.2 收光功率标尺与 OMCI 诊断'),
          h('span', { class: `badge badge-${rxInfo.tone}` }, rxInfo.label)
        ),
        h(
          'div',
          { style: { display: 'grid', gap: '10px' } },
          renderOpticalRuler(d.rxDbm),
          d.omciRxFrames !== null || d.omciTxFrames !== null
            ? h('div', { class: 'mono', style: { fontSize: '12px', opacity: '0.85' } }, `OMCI 帧计数: RX ${d.omciRxFrames ?? '--'} / TX ${d.omciTxFrames ?? '--'} · OLT 厂商 ${d.oltVendor}`)
            : null,
          d.vlans.length > 0
            ? renderDataTable(
                [
                  { label: '发现业务 VLAN', key: 'vlan_id', mono: true },
                  { label: '业务类型', key: 'service' },
                  { label: '802.1p / GEM', mono: true, render: (v) => `p${v.prio ?? 0} / GEM ${v.gemport ?? '--'}` },
                ],
                d.vlans
              )
            : h('div', { style: { fontSize: '12px', opacity: '0.78' } }, '当前未收到 OLT 下发的额外业务 VLAN 发现记录。')
        )
      )
    );

    const f = d.form;
    const formEl = h(
      'form',
      { onSubmit: savePon, style: { display: 'grid', gap: '10px' } },
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '10px' } },
        h(
          'label',
          { class: 'field' },
          h('span', null, 'PON 接入模式'),
          h(
            'select',
            {
              class: 'select',
              disabled: replay,
              onChange: (e) => {
                f.mode = e.target.value;
              },
            },
            h('option', { value: 'xgpon', selected: f.mode === 'xgpon' }, 'XG-PON (10G/2.5G)'),
            h('option', { value: 'xgspon', selected: f.mode === 'xgspon' }, 'XGS-PON (10G 对称)'),
            h('option', { value: 'gpon', selected: f.mode === 'gpon' }, 'GPON (2.5G/1.25G)'),
            h('option', { value: 'epon', selected: f.mode === 'epon' }, 'EPON / 10G-EPON')
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, 'LOID 逻辑标识'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: f.loid,
            placeholder: '运营商下发 LOID',
            onInput: (e) => {
              f.loid = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, 'LOID 认证密码（只写不回显）'),
          h('input', {
            class: 'input mono',
            type: 'password',
            disabled: replay,
            value: f.loid_password,
            placeholder: '留空保持已有 SecretRef 凭据',
            onInput: (e) => {
              f.loid_password = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '光猫序列号 SN'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: f.serial_number,
            placeholder: '如 ZTEG9011XXXX',
            onInput: (e) => {
              f.serial_number = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '克隆 MAC 地址（重启持久化）'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: f.macaddr,
            placeholder: 'aa:bb:cc:dd:ee:ff',
            onInput: (e) => {
              f.macaddr = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '运营商档案 (Operator)'),
          h(
            'select',
            {
              class: 'select',
              disabled: replay,
              onChange: (e) => {
                f.operator_id = e.target.value;
              },
            },
            h('option', { value: 'CTC', selected: f.operator_id === 'CTC' }, '中国电信 (CTC)'),
            h('option', { value: 'CU', selected: f.operator_id === 'CU' }, '中国联通 (CU)'),
            h('option', { value: 'CMCC', selected: f.operator_id === 'CMCC' }, '中国移动 (CMCC)')
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '厂商标识 Vendor ID'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: f.vendor_id,
            placeholder: '如 ZTEG / HWTC',
            onInput: (e) => {
              f.vendor_id = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '设备型号 Equipment ID'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: f.equipment_id,
            placeholder: '原光猫 Equipment ID',
            onInput: (e) => {
              f.equipment_id = e.target.value;
            },
          })
        )
      ),
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' } },
        h(
          'span',
          { class: 'badge ' + (d.clonedMacPersisted ? 'badge-ok' : 'badge-muted') },
          d.clonedMacPersisted ? `克隆 MAC 已持久化: ${f.macaddr || '已保存'}` : '未启用克隆 MAC（使用出厂 MAC）'
        ),
        writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, '保存 PON 标识与持久化克隆 MAC')
      )
    );

    root.appendChild(
      renderCard(
        '运营商认证标识与克隆 MAC 持久化（/etc/config/pon）',
        formEl,
        h('span', { style: { fontSize: '12px', opacity: '0.82' } }, '提示：修改 PON 认证与克隆 MAC 属于 Managed 域，密码经 Vault 封装绝不明文回显。')
      )
    );
  }

  await load();
  return root;
}
