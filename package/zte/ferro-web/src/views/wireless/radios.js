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

function resolveMloState(mlo, mloConfiguredFlag) {
  const active = Boolean(mlo?.active);
  const configured = Boolean(mlo?.configured || mloConfiguredFlag);
  const hasLinksNum = mlo?.links !== null && mlo?.links !== undefined && !Number.isNaN(Number(mlo.links));
  const links = hasLinksNum ? Number(mlo.links) : active ? 2 : 0;
  const maxLinks = Math.max(2, Number(mlo?.max_links || mlo?.total_links || 2));

  if (active && links >= 2) {
    return {
      on: true,
      badgeTone: 'ok',
      badgeText: `双链路已激活 (${links}/${maxLinks})`,
      tileValue: '双链路已激活',
      tileTone: 'ok',
      links,
      maxLinks,
    };
  }
  if (active && links > 0) {
    return {
      on: true,
      badgeTone: 'warn',
      badgeText: `单链路运行 (${links}/${maxLinks})`,
      tileValue: '单链路运行',
      tileTone: 'warn',
      links,
      maxLinks,
    };
  }
  if (configured) {
    return {
      on: true,
      badgeTone: 'warn',
      badgeText: '已配置 · 待就绪',
      tileValue: '待就绪',
      tileTone: 'warn',
      links,
      maxLinks,
    };
  }
  return {
    on: false,
    badgeTone: 'muted',
    badgeText: '未开启',
    tileValue: '未开启',
    tileTone: 'neutral',
    links: 0,
    maxLinks,
  };
}

function resolveMruState(mruLive) {
  const mru = mruLive?.mru || null;
  if (!mru) {
    return {
      supported: true,
      on: false,
      badgeTone: 'muted',
      badgeText: '未采集',
      reason: '暂未获取到 5 GHz MRU 前导码打孔硬件状态，切换将直接下发至无线驱动。',
    };
  }
  const supported = mru.supported !== false;
  const configured = Boolean(mru.configured);
  const pending = Boolean(mru.pending);
  const active = mru.active;
  const reason = mru.reason || '';

  if (!supported) {
    return {
      supported: false,
      on: false,
      badgeTone: 'muted',
      badgeText: '暂不可用',
      reason: reason || '请先在 5 GHz 启用 Wi-Fi 7 热点。',
    };
  }
  if (pending) {
    return {
      supported: true,
      on: configured,
      badgeTone: 'warn',
      badgeText: '已配置 · 待生效',
      reason: reason || '已写入驱动策略，将在无线射频下一次生效时同步。',
    };
  }
  if (active === true) {
    return {
      supported: true,
      on: true,
      badgeTone: 'ok',
      badgeText: '固件已激活',
      reason: reason || '固件已确认开启 5 GHz 自动前导码打孔抗干扰。',
    };
  }
  if (active === false) {
    return {
      supported: true,
      on: configured,
      badgeTone: configured ? 'warn' : 'muted',
      badgeText: configured ? '已配置 · 未激活' : '已关闭',
      reason: reason || '固件已确认关闭 5 GHz 自动前导码打孔。',
    };
  }
  return {
    supported: true,
    on: configured,
    badgeTone: configured ? 'warn' : 'muted',
    badgeText: configured ? '已配置 · 待确认' : '沿用固件默认',
    reason: reason || '尚未取得固件确认，当前可能沿用固件默认策略。',
  };
}

function openMloConfirmModal(ctx, { nextVal, mlo, onConfirmed }) {
  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    nextVal
      ? renderAlert(
          'info',
          '即将开启 Wi-Fi 7 MLO 双频多链路聚合',
          '开启后 2.4G 与 5G 将自动聚合为同一 Wi-Fi 7 MLO 网络（需 WPA3-SAE 加密），无线射频会完整重启，切换约需 5–8 秒。'
        )
      : renderAlert(
          'warn',
          '即将关闭 Wi-Fi 7 MLO 双频聚合',
          '关闭后将自动恢复原 2.4G / 5G 分频热点，当前无线终端会短暂断开重连，切换约需 5–8 秒。'
        ),
    mlo?.ssid
      ? h(
          'dl',
          { class: 'kv-list', style: { gridTemplateColumns: 'minmax(96px, 128px) minmax(0, 1fr)' } },
          h('dt', null, '当前 MLO 网络名'),
          h('dd', { class: 'mono' }, mlo.ssid),
          h('dt', null, '操作后状态'),
          h('dd', null, nextVal ? '2.4G + 5G 多链路聚合 (Wi-Fi 7 MLO)' : '2.4G / 5G 独立分频热点')
        )
      : null
  );

  const confirmBtn = h(
    'button',
    { type: 'button', class: `btn ${nextVal ? 'btn-primary' : 'btn-danger'}` },
    nextVal ? '确认开启 MLO' : '确认关闭 MLO'
  );

  confirmBtn.addEventListener('click', async () => {
    confirmBtn.disabled = true;
    confirmBtn.textContent = '正在下发…';
    try {
      await ctx.api.post('/api/v2/wireless/ssids', {
        action: 'set_mlo',
        mlo: nextVal,
        enabled: nextVal,
      });
      ctx.store.closeModal();
      ctx.store.toast('正在切换 MLO，约 5–8 秒恢复', 'ok', 5000);
      if (onConfirmed) onConfirmed(nextVal);
    } catch (err) {
      ctx.store.toast(`切换 MLO 失败：${err?.message || err}`, 'danger');
      confirmBtn.disabled = false;
      confirmBtn.textContent = nextVal ? '确认开启 MLO' : '确认关闭 MLO';
    }
  });

  ctx.store.openModal(
    nextVal ? '开启 Wi-Fi 7 MLO 双频聚合' : '关闭 Wi-Fi 7 MLO 双频聚合',
    body,
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      confirmBtn
    )
  );
}

export async function renderRadiosTab(ctx, opts = {}) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);
  let pendingMloTimer = null;

  async function loadAndRender() {
    if (pendingMloTimer) {
      clearTimeout(pendingMloTimer);
      pendingMloTimer = null;
    }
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
    const mloState = resolveMloState(mlo, data.mlo_enabled);
    const mloSupported = mlo.supported !== false;
    const isReplay = Boolean(
      ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
    );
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
        { class: 'stat-grid', style: { gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 155px), 1fr))' } },
        renderStatTile(
          'Wi-Fi 7 MLO',
          mloState.tileValue,
          mlo.ssid ? `网络名 ${mlo.ssid} · ${mloState.links || 2}/${mloState.maxLinks} 频段聚合` : '2.4G + 5G 多链路并发加速',
          mloState.tileTone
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

    const mloNote = h(
      'div',
      { style: { fontSize: '12.5px', color: 'var(--muted)', lineHeight: '1.55' } },
      '开启后 2.4G 与 5G 自动聚合为同一 Wi-Fi 7 MLO 网络，需 WPA3-SAE；关闭将自动恢复原分频热点，切换约需 5–8 秒。'
    );
    const mloChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: mloState.on,
      disabled: isReplay || !mloSupported,
      'aria-label': 'Wi-Fi 7 MLO 双频多链路聚合开关',
    });
    const mloStatusText = h(
      'span',
      { style: { fontSize: '13px', fontWeight: 600, color: 'var(--ink-2)' } },
      mloState.on ? '已开启' : '已关闭'
    );

    mloChk.addEventListener('change', () => {
      if (isReplay || !mloSupported) {
        mloChk.checked = mloState.on;
        return;
      }
      const nextVal = mloChk.checked;
      // Revert visual toggle until user confirms in modal
      mloChk.checked = !nextVal;
      openMloConfirmModal(ctx, {
        nextVal,
        mlo,
        onConfirmed: (confirmedVal) => {
          mloChk.checked = confirmedVal;
          mloChk.disabled = true;
          mloStatusText.textContent = '切换中…';
          mloNote.textContent = '正在切换 Wi-Fi 7 MLO 并重载双频射频，约 5–8 秒恢复并自动刷新状态…';
          pendingMloTimer = setTimeout(() => {
            pendingMloTimer = null;
            if (wrap.isConnected !== false) loadAndRender();
          }, 6000);
        },
      });
    });

    const mloCard = renderCard(
      h(
        'div',
        { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
        h(
          'div',
          { class: 'row', style: { gap: '8px', flex: '1 1 180px', minWidth: 0 } },
          h('h3', { style: { wordBreak: 'break-word' } }, 'Wi-Fi 7 MLO 双频多链路聚合'),
          renderBadge(mloState.badgeTone, mloState.badgeText)
        ),
        h(
          'label',
          {
            style: {
              display: 'inline-flex',
              alignItems: 'center',
              gap: '8px',
              flex: 'none',
              whiteSpace: 'nowrap',
              cursor: isReplay || !mloSupported ? 'not-allowed' : 'pointer',
              userSelect: 'none',
            },
          },
          mloStatusText,
          mloChk
        )
      ),
      h(
        'div',
        { class: 'stack', style: { gap: '8px' } },
        h(
          'div',
          { class: 'row', style: { gap: '6px' } },
          renderBadge('info', mlo.ssid ? `网络名 ${mlo.ssid}` : '2.4G + 5G 双频聚合'),
          isReplay ? renderBadge('warn', '只读回放态已锁定') : null,
          !mloSupported ? renderBadge('muted', '当前机型未启用 MLO') : null
        ),
        mloNote
      )
    );

    const mruState = resolveMruState(data.mru_live);
    const mruNote = h(
      'div',
      { style: { fontSize: '12.5px', color: 'var(--muted)', lineHeight: '1.55' } },
      mruState.reason
    );
    const mruChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: mruState.on,
      disabled: isReplay || !mruState.supported,
      'aria-label': 'Wi-Fi 7 MRU 前导码打孔抗干扰开关',
    });
    const mruStatusText = h(
      'span',
      { style: { fontSize: '13px', fontWeight: 600, color: 'var(--ink-2)' } },
      mruState.on ? '已开启' : '已关闭'
    );

    mruChk.addEventListener('change', async () => {
      if (isReplay || !mruState.supported) {
        mruChk.checked = mruState.on;
        return;
      }
      const nextVal = mruChk.checked;
      mruChk.disabled = true;
      mruStatusText.textContent = '应用中…';
      try {
        await ctx.api.post('/api/v2/wireless/radios', {
          action: 'set_mru',
          enabled: nextVal,
          mru: nextVal,
        });
        ctx.store.toast(nextVal ? '已开启 Wi-Fi 7 MRU 前导码打孔抗干扰' : '已关闭 Wi-Fi 7 MRU 前导码打孔', 'ok');
        await loadAndRender();
      } catch (err) {
        mruChk.checked = !nextVal;
        mruChk.disabled = false;
        mruStatusText.textContent = mruChk.checked ? '已开启' : '已关闭';
        ctx.store.toast(`切换 MRU 失败：${err?.message || err}`, 'danger');
      }
    });

    const mruCard = renderCard(
      h(
        'div',
        { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
        h(
          'div',
          { class: 'row', style: { gap: '8px', flex: '1 1 180px', minWidth: 0 } },
          h('h3', { style: { wordBreak: 'break-word' } }, 'Wi-Fi 7 MRU 前导码打孔抗干扰'),
          renderBadge(mruState.badgeTone, mruState.badgeText)
        ),
        h(
          'label',
          {
            style: {
              display: 'inline-flex',
              alignItems: 'center',
              gap: '8px',
              flex: 'none',
              whiteSpace: 'nowrap',
              cursor: isReplay || !mruState.supported ? 'not-allowed' : 'pointer',
              userSelect: 'none',
            },
          },
          mruStatusText,
          mruChk
        )
      ),
      h(
        'div',
        { class: 'stack', style: { gap: '8px' } },
        h(
          'div',
          { class: 'row', style: { gap: '6px' } },
          renderBadge('info', '5 GHz 自动前导码打孔'),
          isReplay ? renderBadge('warn', '只读回放态已锁定') : null
        ),
        mruNote,
        h(
          'div',
          { style: { fontSize: '12px', color: 'var(--sub)' } },
          '在 80 / 160 MHz 宽频段遭遇邻频干扰时自动避让受扰子信道，减少降频并保持高速稳定。'
        )
      )
    );

    host.appendChild(h('div', { class: 'grid-2' }, mloCard, mruCard));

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

      const enabledChk = h('input', {
        type: 'checkbox',
        class: 'apple-switch',
        checked: !r.disabled,
        'aria-label': `启用 ${is5g ? '5 GHz' : '2.4 GHz'} 射频`,
      });
      const enabledToggle = h(
        'label',
        {
          style: {
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            flex: 'none',
            whiteSpace: 'nowrap',
            fontSize: '12.5px',
            fontWeight: 560,
            color: 'var(--ink-2)',
            cursor: 'pointer',
            userSelect: 'none',
          },
        },
        h('span', null, `启用 ${is5g ? '5G' : '2.4G'}`),
        enabledChk
      );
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
        { class: 'field', style: { display: isPresetPwr ? 'none' : 'flex', gridColumn: '1 / -1' } },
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
            fontSize: '12.5px',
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
          {
            style: {
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 136px), 1fr))',
              gap: '10px',
            },
          },
          h(
            'div',
            { class: 'core-pill', style: { minWidth: 0 } },
            h('div', { class: 'core-pill-top' }, h('span', null, '当前实测信道')),
            h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--ink)', overflowWrap: 'anywhere' } }, activeCh)
          ),
          h(
            'div',
            { class: 'core-pill', style: { minWidth: 0 } },
            h('div', { class: 'core-pill-top' }, h('span', null, '实测频宽')),
            h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--blue)', overflowWrap: 'anywhere' } }, widthVal)
          ),
          h(
            'div',
            { class: 'core-pill', style: { minWidth: 0 } },
            h('div', { class: 'core-pill-top' }, h('span', null, woeSub)),
            h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--green)', overflowWrap: 'anywhere' } }, woeVal)
          )
        ),
        disabledHint,
        h(
          'div',
          { class: 'grid-2', style: { gap: '14px 16px', alignItems: 'end' } },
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
            h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `主接口 ${r.primary_ifname || r.name}`)
          ),
          saveBtn
        )
      );

      return renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
          h(
            'div',
            { class: 'row', style: { gap: '8px', flex: '1 1 160px', minWidth: 0 } },
            h('h3', { style: { wordBreak: 'break-word' } }, title),
            renderBadge('muted', r.name)
          ),
          h(
            'div',
            { class: 'row', style: { gap: '8px', flexShrink: 0 } },
            renderBadge(
              r.ap_enabled ? 'ok' : r.disabled ? 'muted' : 'warn',
              r.ap_enabled ? '运行正常' : r.disabled ? '已关闭' : '未就绪'
            ),
            enabledToggle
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
