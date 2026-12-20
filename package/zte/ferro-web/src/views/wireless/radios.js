// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Wi-Fi 7 & Radios View — Editable 2.4G / 5G RF Controls with Real Runtime & WOE Telemetry

import {
  h,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';

const COUNTRY_OPTIONS = [
  ['CN', 'CN · 中国大陆'],
  ['US', 'US · 美国'],
  ['JP', 'JP · 日本'],
  ['DE', 'DE · 德国'],
  ['GB', 'GB · 英国'],
  ['SG', 'SG · 新加坡'],
  ['TW', 'TW · 中国台湾'],
  ['AU', 'AU · 澳大利亚'],
];

const CHANNELS_2G = [
  ['auto', '自动优选 (Auto)'],
  ['1', '信道 1 (2412 MHz)'],
  ['2', '信道 2 (2417 MHz)'],
  ['3', '信道 3 (2422 MHz)'],
  ['4', '信道 4 (2427 MHz)'],
  ['5', '信道 5 (2432 MHz)'],
  ['6', '信道 6 (2437 MHz · 推荐)'],
  ['7', '信道 7 (2442 MHz)'],
  ['8', '信道 8 (2447 MHz)'],
  ['9', '信道 9 (2452 MHz)'],
  ['10', '信道 10 (2457 MHz)'],
  ['11', '信道 11 (2462 MHz · 推荐)'],
  ['12', '信道 12 (2467 MHz)'],
  ['13', '信道 13 (2472 MHz)'],
];

const CHANNELS_5G = [
  ['auto', '自动优选 (Auto)'],
  ['36', '信道 36 (5180 MHz)'],
  ['40', '信道 40 (5200 MHz)'],
  ['44', '信道 44 (5220 MHz)'],
  ['48', '信道 48 (5240 MHz)'],
  ['52', '信道 52 (5260 MHz · DFS)'],
  ['56', '信道 56 (5280 MHz · DFS)'],
  ['60', '信道 60 (5300 MHz · DFS)'],
  ['64', '信道 64 (5320 MHz · DFS)'],
  ['149', '信道 149 (5745 MHz · 推荐)'],
  ['153', '信道 153 (5765 MHz)'],
  ['157', '信道 157 (5785 MHz)'],
  ['161', '信道 161 (5805 MHz)'],
  ['165', '信道 165 (5825 MHz)'],
];

const HTMODE_5G = [
  ['EHT160', 'Wi-Fi 7 · 160 MHz (EHT160)'],
  ['EHT80', 'Wi-Fi 7 · 80 MHz (EHT80)'],
  ['EHT40', 'Wi-Fi 7 · 40 MHz (EHT40)'],
  ['HE160', 'Wi-Fi 6 · 160 MHz (HE160)'],
  ['HE80', 'Wi-Fi 6 · 80 MHz (HE80)'],
  ['HE40', 'Wi-Fi 6 · 40 MHz (HE40)'],
  ['VHT80', 'Wi-Fi 5 · 80 MHz (VHT80)'],
];

const HTMODE_2G = [
  ['EHT40', 'Wi-Fi 7 · 40 MHz (EHT40)'],
  ['EHT20', 'Wi-Fi 7 · 20 MHz (EHT20)'],
  ['HE40', 'Wi-Fi 6 · 40 MHz (HE40)'],
  ['HE20', 'Wi-Fi 6 · 20 MHz (HE20)'],
  ['HT40', 'Wi-Fi 4 · 40 MHz (HT40)'],
  ['HT20', 'Wi-Fi 4 · 20 MHz (HT20)'],
];

const TXPOWER_OPTIONS = [
  ['auto', '自动调节 (Auto)'],
  ['23', '23 dBm (强穿墙)'],
  ['20', '20 dBm (标准满功)'],
  ['17', '17 dBm (均衡)'],
  ['14', '14 dBm (节能)'],
  ['10', '10 dBm (近距低干扰)'],
  ['custom', '自定义功率 (dBm)…'],
];

function buildSelect(options, currentValue, extraLabelFn) {
  const cur = String(currentValue ?? '');
  const list = [...options];
  if (cur && !list.some(([v]) => v === cur)) {
    list.push([cur, extraLabelFn ? extraLabelFn(cur) : cur]);
  }
  const sel = h(
    'select',
    { class: 'select' },
    ...list.map(([v, label]) => h('option', { value: v, selected: cur === v }, label))
  );
  sel.value = cur || list[0]?.[0] || '';
  return sel;
}

function fmtCountryLabel(code) {
  const found = COUNTRY_OPTIONS.find(([v]) => v === code);
  return found ? found[1] : code || 'CN';
}

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

async function openSpectrumModal(ctx) {
  const holder = h('div', { class: 'empty-box' }, '正在读取射频信道分布…');
  ctx.store.openModal(
    '射频信道分布概览',
    holder,
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭')
  );
  try {
    const spec = await ctx.api.get('/api/v2/wireless/spectrum');
    const rows = spec?.channels || [];
    clearEl(holder);
    holder.className = 'stack';
    holder.appendChild(
      renderDataTable(
        [
          { key: 'radio', label: '射频接口', mono: true },
          {
            key: 'band',
            label: '频段',
            render: (r) => renderBadge(r.band === '5g' ? 'info' : 'ok', r.band === '5g' ? '5 GHz' : '2.4 GHz'),
          },
          { key: 'channel', label: '当前信道', mono: true },
          { key: 'htmode', label: '频宽协议', mono: true },
          {
            key: 'noise_dbm',
            label: '环境底噪',
            mono: true,
            render: (r) => (r.noise_dbm != null ? `${r.noise_dbm} dBm` : '待采样'),
          },
          {
            key: 'busy_pct',
            label: '信道占用率',
            mono: true,
            render: (r) => (r.busy_pct != null ? `${r.busy_pct}%` : '待采样'),
          },
        ],
        rows,
        '暂未读取到射频信道数据'
      )
    );
  } catch (err) {
    clearEl(holder);
    holder.className = 'stack';
    holder.appendChild(renderAlert('danger', '无法读取信道分析数据', String(err?.message || err)));
  }
}

export async function renderRadiosTab(ctx, opts = {}) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);

  async function loadAndRender() {
    clearEl(host);
    let data;
    try {
      data = await ctx.api.get('/api/v2/wireless/radios');
    } catch (err) {
      host.appendChild(renderAlert('danger', '无法读取无线射频状态', String(err?.message || err)));
      return;
    }

    const radios = data.radios || [];
    const mlo = data.wifi7_live?.mlo || {};
    const mloOn = Boolean(mlo.active || data.mlo_enabled);
    const enabledCount = data.enabled_radios ?? radios.filter((r) => !r.disabled).length;
    const readyCount = data.ap_enabled_count ?? radios.filter((r) => r.ap_enabled).length;

    let woePackets = 0;
    let woeBatches = 0;
    let hasWoe = false;
    for (const r of radios) {
      if (r.woe_hw_free != null) {
        hasWoe = true;
        woePackets += Number(r.woe_hw_free || 0);
      }
      if (r.woe_batches != null) {
        woeBatches += Number(r.woe_batches || 0);
      }
    }

    host.appendChild(
      h(
        'div',
        { class: 'stat-grid' },
        renderStatTile(
          'Wi-Fi 7 MLO',
          mloOn ? '已开启' : '未开启',
          mlo.ssid ? `网络名 ${mlo.ssid} · ${mlo.links || 2} 频段聚合` : '2.4G + 5G 多链路并发加速',
          mloOn ? 'ok' : 'neutral'
        ),
        renderStatTile(
          '射频运行态',
          `${readyCount} / ${enabledCount} 正常`,
          enabledCount === 0 ? '全部射频已关闭' : 'hostapd 广播就绪状态',
          enabledCount === 0 ? 'neutral' : readyCount === enabledCount ? 'ok' : 'warn'
        ),
        renderStatTile(
          'WOE 硬件卸载包数',
          hasWoe ? woePackets.toLocaleString() : '--',
          hasWoe && woeBatches > 0 ? `累计硬解 ${woeBatches.toLocaleString()} 批次` : '无线数据面硬件卸载计数',
          hasWoe && woePackets > 0 ? 'info' : 'neutral'
        ),
        renderStatTile(
          '国家地区码',
          radios[0]?.country || 'CN',
          fmtCountryLabel(radios[0]?.country || 'CN'),
          'info'
        )
      )
    );

    host.appendChild(
      h(
        'div',
        { class: 'spread' },
        h(
          'div',
          { style: { fontSize: '13px', color: 'var(--muted)' } },
          '修改信道、频宽、发射功率或国家地区码保存后将写入无线配置并重载射频（无线连接会短暂重连 3–8 秒）。'
        ),
        h(
          'div',
          { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => openSpectrumModal(ctx) }, '信道概览'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新射频状态')
        )
      )
    );

    if (!radios.length) {
      host.appendChild(renderAlert('warn', '未检测到无线射频配置', '请检查 /etc/config/wireless 是否存在 wifi-device 节点。'));
      return;
    }

    const cards = radios.map((r) => {
      const is5g = r.band === '5g';
      const title = is5g ? '5 GHz 高速频段' : '2.4 GHz 广覆盖频段';
      const activeCh =
        r.active_channel && r.active_channel !== 'auto'
          ? `信道 ${r.active_channel}`
          : r.channel && r.channel !== 'auto'
            ? `信道 ${r.channel}`
            : '自动分配';
      const widthVal = r.active_width_mhz ? `${r.active_width_mhz} MHz` : r.htmode || '--';
      const woeVal = r.woe_hw_free != null ? `${Number(r.woe_hw_free).toLocaleString()} 包` : '未上报';
      const woeSub = r.woe_batches != null ? `${Number(r.woe_batches).toLocaleString()} 批次` : '硬件卸载';

      const enabledChk = h('input', { type: 'checkbox', checked: !r.disabled });
      const chSel = buildSelect(is5g ? CHANNELS_5G : CHANNELS_2G, r.channel || 'auto', (v) => `信道 ${v}`);
      const htSel = buildSelect(is5g ? HTMODE_5G : HTMODE_2G, r.htmode || (is5g ? 'EHT160' : 'EHT40'));
      const countrySel = buildSelect(COUNTRY_OPTIONS, r.country || 'CN', (v) => `${v} · 自定义地区`);

      const rawPwr = String(r.txpower ?? 'auto').trim() || 'auto';
      const isPresetPwr = TXPOWER_OPTIONS.some(([v]) => v === rawPwr && v !== 'custom');
      const pwrSel = buildSelect(TXPOWER_OPTIONS, isPresetPwr ? rawPwr : 'custom');
      const customPwrIn = h('input', {
        class: 'input mono',
        type: 'number',
        min: 1,
        max: 30,
        placeholder: '1–30 dBm',
        value: isPresetPwr ? '' : rawPwr,
      });
      const customPwrWrap = h(
        'div',
        { class: 'field', style: { display: isPresetPwr ? 'none' : 'flex' } },
        h('label', null, '自定义发射功率 (dBm)'),
        customPwrIn
      );

      pwrSel.addEventListener('change', () => {
        customPwrWrap.style.display = pwrSel.value === 'custom' ? 'flex' : 'none';
      });

      const disabledHint = h(
        'div',
        {
          style: {
            fontSize: '12px',
            color: 'var(--amber)',
            display: enabledChk.checked ? 'none' : 'block',
          },
        },
        '关闭射频后，该频段下所有无线网络将暂停广播。'
      );

      enabledChk.addEventListener('change', () => {
        disabledHint.style.display = enabledChk.checked ? 'none' : 'block';
      });

      const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary btn-sm' }, '保存射频设置');

      const form = h(
        'form',
        {
          class: 'stack',
          style: { gap: '14px' },
          onSubmit: async (ev) => {
            ev.preventDefault();
            let txpower = pwrSel.value;
            if (txpower === 'custom') {
              const num = Number(customPwrIn.value);
              if (!Number.isFinite(num) || num < 1 || num > 30) {
                ctx.store.toast('自定义发射功率请填写 1–30 dBm 之间的整数', 'warn');
                return;
              }
              txpower = String(Math.round(num));
            }

            saveBtn.disabled = true;
            saveBtn.textContent = '保存生效中…';
            try {
              await ctx.api.post('/api/v2/wireless/radios', {
                name: r.name,
                device: r.name,
                band: r.band,
                disabled: !enabledChk.checked,
                enabled: enabledChk.checked,
                channel: chSel.value || 'auto',
                htmode: htSel.value,
                txpower: txpower || 'auto',
                country: countrySel.value || 'CN',
              });
              ctx.store.toast(`${title} 参数已保存并下发生效`, 'ok');
              await loadAndRender();
            } catch (err) {
              ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
            } finally {
              saveBtn.disabled = false;
              saveBtn.textContent = '保存射频设置';
            }
          },
        },
        h(
          'div',
          { class: 'grid-3', style: { gap: '10px' } },
          h(
            'div',
            { class: 'core-pill' },
            h('div', { class: 'core-pill-top' }, h('span', null, '当前实测信道')),
            h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--ink)' } }, activeCh)
          ),
          h(
            'div',
            { class: 'core-pill' },
            h('div', { class: 'core-pill-top' }, h('span', null, '实测频宽')),
            h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--blue)' } }, widthVal)
          ),
          h(
            'div',
            { class: 'core-pill' },
            h('div', { class: 'core-pill-top' }, h('span', null, woeSub)),
            h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--green)' } }, woeVal)
          )
        ),
        h(
          'div',
          { class: 'switch-row' },
          h(
            'div',
            null,
            h('div', { style: { fontWeight: 600 } }, `启用 ${is5g ? '5 GHz' : '2.4 GHz'} 射频`),
            h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, `无线设备 ${r.name} · 主接口 ${r.primary_ifname || r.name}`)
          ),
          enabledChk
        ),
        disabledHint,
        h(
          'div',
          { class: 'form-grid' },
          h('div', { class: 'field' }, h('label', null, '工作信道'), chSel),
          h('div', { class: 'field' }, h('label', null, '协议与频宽'), htSel),
          h('div', { class: 'field' }, h('label', null, '发射功率'), pwrSel),
          h('div', { class: 'field' }, h('label', null, '国家地区码'), countrySel),
          customPwrWrap
        ),
        h(
          'div',
          { class: 'spread', style: { paddingTop: '4px' } },
          h(
            'div',
            { class: 'row', style: { gap: '6px' } },
            r.mlo_capable ? renderBadge('info', 'Wi-Fi 7 MLO 就绪') : null,
            h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, r.primary_ifname || r.name)
          ),
          saveBtn
        )
      );

      return renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          h('h3', null, title),
          renderBadge(
            r.ap_enabled ? 'ok' : r.disabled ? 'muted' : 'warn',
            r.ap_enabled ? '运行正常' : r.disabled ? '已关闭' : '未就绪'
          )
        ),
        form
      );
    });

    host.appendChild(h('div', { class: 'grid-2' }, ...cards));

    if (opts.openSpectrum) {
      opts.openSpectrum = false;
      openSpectrumModal(ctx);
    }
  }

  await loadAndRender();
  return wrap;
}
