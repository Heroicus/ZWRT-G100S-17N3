// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Unified Wi-Fi Settings — MLO-Aware Single/Dual-Band RF + SSID + MRU + Guest Wi-Fi

import {
  h,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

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

const ENC_OPTIONS = [
  ['sae', 'WPA3-SAE（推荐 · Wi-Fi 7）'],
  ['sae-mixed', 'WPA2 / WPA3 混合（最佳兼容）'],
  ['psk2', 'WPA2-PSK（传统终端兼容）'],
  ['none', '开放无密码（不加密）'],
];

const ENC_SHORT = {
  sae: 'WPA3-SAE',
  'sae-mixed': 'WPA2/WPA3 混合',
  psk2: 'WPA2-PSK',
  'psk-mixed': 'WPA/WPA2 混合',
  psk: 'WPA-PSK',
  none: '开放无密码',
};

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function makeEyeSvg(visible) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '17');
  svg.setAttribute('height', '17');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.85');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const add = (tag, attrs) => {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    svg.appendChild(node);
  };

  if (visible) {
    add('path', { d: 'M 2 12 s 3.8 -7 10 -7 10 7 10 7 -3.8 7 -10 7 -10 -7 -10 -7 Z' });
    add('circle', { cx: 12, cy: 12, r: 3 });
  } else {
    add('path', { d: 'M 17.94 17.94 A 10.94 10.94 0 0 1 12 19 c -6.2 0 -10 -7 -10 -7 a 18.5 18.5 0 0 1 5.06 -5.94' });
    add('path', { d: 'M 9.9 4.24 A 10.9 10.9 0 0 1 12 5 c 6.2 0 10 7 10 7 a 18.4 18.4 0 0 1 -2.16 3.19' });
    add('path', { d: 'M 14.12 14.12 a 3 3 0 1 1 -4.24 -4.24' });
    add('path', { d: 'M 3 3 l 18 18' });
  }
  return svg;
}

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

function resolveRadioMap(radios) {
  const map = { r2g: 'radio0', r5g: 'radio1' };
  for (const r of radios || []) {
    if (r.band === '2g' && r.name) map.r2g = r.name;
    if (r.band === '5g' && r.name) map.r5g = r.name;
  }
  return map;
}

function detectBandKey(item, radioMap) {
  const dev = String(item?.device || '').trim();
  if (item?.mlo || item?.mld || dev.includes(',')) return 'mlo';
  if (dev === radioMap.r5g || dev === 'radio1' || dev.includes('5g')) return '5g';
  return '2g';
}

function formatBandBadge(item, radioMap) {
  const key = detectBandKey(item, radioMap);
  if (key === 'mlo') return renderBadge('info', '2.4G / 5G 双频合一 (MLO)');
  if (key === '5g') return renderBadge('info', '5 GHz');
  return renderBadge('ok', '2.4 GHz');
}

function bandKeyToDevice(bandKey, radioMap) {
  if (bandKey === 'mlo') return `${radioMap.r2g},${radioMap.r5g}`;
  if (bandKey === '5g') return radioMap.r5g;
  return radioMap.r2g;
}

function isExtraNetwork(item) {
  return Boolean(
    item?.isolate ||
      item?.network === 'guest' ||
      /guest|访客|iot|smart/i.test(String(item?.ssid || '')) ||
      /guest|iot/i.test(String(item?.name || ''))
  );
}

function sectionRef(item) {
  return item?.uci_section || item?.name || '';
}

function utf8ByteLen(str) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str).length;
  return str.length;
}

function fmtRadioChannel(r) {
  if (!r) return '--';
  if (r.active_channel && r.active_channel !== 'auto') return `信道 ${r.active_channel}`;
  if (r.channel && r.channel !== 'auto') return `信道 ${r.channel}`;
  return '自动分配';
}

function fmtRadioWidth(r) {
  if (!r) return '--';
  return r.active_width_mhz ? `${r.active_width_mhz} MHz` : r.htmode || '--';
}

function resolveMloState(mlo, mloConfiguredFlag) {
  const supported = mlo?.supported !== false;
  const reason = String(mlo?.reason || mlo?.last_error || '').trim();
  const active = Boolean(mlo?.active);
  const configured = Boolean(mlo?.configured || mloConfiguredFlag);
  const hasLinksNum = mlo?.links !== null && mlo?.links !== undefined && !Number.isNaN(Number(mlo.links));
  const links = hasLinksNum ? Number(mlo.links) : active ? 2 : 0;
  const maxLinks = Math.max(2, Number(mlo?.max_links || mlo?.total_links || 2));

  if (!supported && !active) {
    return {
      on: false,
      supported: false,
      reason,
      badgeTone: 'warn',
      badgeText: '暂不可用',
      tileValue: '暂不可用',
      tileTone: 'warn',
      links: 0,
      maxLinks,
    };
  }
  if (active && links >= 2) {
    return {
      on: true,
      supported: true,
      reason,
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
      supported: true,
      reason,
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
      supported: true,
      reason,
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
    supported: true,
    reason,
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
    const topUnsupported = spec?.telemetry_state === 'unsupported';
    const anyUnsupported = topUnsupported || (rows.length > 0 && rows.every((r) => r.telemetry_state === 'unsupported'));
    clearEl(holder);
    holder.className = 'stack';
    if (anyUnsupported) {
      holder.appendChild(
        renderAlert('info', '当前无线驱动未上报底噪与信道占用率', '下方展示各频段当前配置的生效信道与频宽协议。')
      );
    }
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
            render: (r) => {
              if (r.noise_dbm != null) return `${r.noise_dbm} dBm`;
              return r.telemetry_state === 'unsupported' || topUnsupported ? '当前驱动未上报' : '待采样';
            },
          },
          {
            key: 'busy_pct',
            label: '信道占用率',
            mono: true,
            render: (r) => {
              if (r.busy_pct != null) return `${r.busy_pct}%`;
              return r.telemetry_state === 'unsupported' || topUnsupported ? '当前驱动未上报' : '待采样';
            },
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
          '关闭后将自动恢复原 2.4G / 5G 独立分频热点，当前无线终端会短暂断开重连，切换约需 5–8 秒。'
        ),
    mlo?.ssid
      ? h(
          'dl',
          { class: 'kv-list', style: { gridTemplateColumns: 'minmax(96px, 128px) minmax(0, 1fr)' } },
          h('dt', null, '当前 MLO 网络名'),
          h('dd', { class: 'mono' }, mlo.ssid),
          h('dt', null, '操作后模式'),
          h('dd', null, nextVal ? '2.4G / 5G 双频合一 (Wi-Fi 7 MLO)' : '2.4G / 5G 独立分频热点')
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

function openSsidModal(
  ctx,
  {
    mode,
    item = null,
    radioMap,
    mloOn = false,
    lockBand = null,
    defaultBand = null,
    presetGuest = false,
    onDone,
  }
) {
  const isEdit = mode === 'edit' && item;
  let isGuest = isEdit
    ? isExtraNetwork(item) && Boolean(item.isolate || item.network === 'guest' || /guest|访客/i.test(item.ssid || ''))
    : Boolean(presetGuest);

  const lockedToMlo = lockBand === 'mlo' || (isEdit && mloOn && detectBandKey(item, radioMap) === 'mlo');
  const initBand =
    lockBand ||
    (isEdit
      ? detectBandKey(item, radioMap)
      : defaultBand || (presetGuest ? '2g' : mloOn ? '2g' : '5g'));

  const initEnc = isEdit
    ? ENC_OPTIONS.some(([v]) => v === item.encryption)
      ? item.encryption
      : 'sae-mixed'
    : 'sae-mixed';

  const ssidIn = h('input', {
    class: 'input',
    type: 'text',
    maxlength: 32,
    placeholder: '请输入 Wi-Fi 名称 (1–32 字节)',
    value: isEdit ? item.ssid || '' : presetGuest ? 'FerroOS-Guest' : '',
  });

  const bandOptions = lockedToMlo
    ? [['mlo', '2.4G / 5G 双频合一 (Wi-Fi 7 MLO)']]
    : [
        ['2g', `2.4 GHz 广覆盖频段 (${radioMap.r2g})`],
        ['5g', `5 GHz 高速频段 (${radioMap.r5g})`],
      ];

  const resolvedInitBand = bandOptions.some(([v]) => v === initBand) ? initBand : bandOptions[0][0];
  const bandSel = h(
    'select',
    { class: 'select', disabled: Boolean(lockedToMlo || lockBand) },
    ...bandOptions.map(([v, label]) => h('option', { value: v, selected: resolvedInitBand === v }, label))
  );
  bandSel.value = resolvedInitBand;

  const encSel = h(
    'select',
    { class: 'select' },
    ...ENC_OPTIONS.map(([v, label]) => h('option', { value: v, selected: initEnc === v }, label))
  );
  encSel.value = initEnc;

  let pwdVisible = false;
  const pwdIn = h('input', {
    class: 'input mono',
    type: 'password',
    autocomplete: 'new-password',
    maxlength: 63,
    style: { flex: '1 1 0', minWidth: 0 },
    placeholder: isEdit
      ? '留空保持原密码不变（输入 8–63 位修改密码）'
      : '请输入 8–63 位 Wi-Fi 密码',
  });

  const eyeBtn = h(
    'button',
    {
      type: 'button',
      class: 'icon-btn',
      title: '显示密码',
      'aria-label': '显示密码',
      style: { flex: 'none', width: '38px', height: '38px' },
      onClick: () => {
        pwdVisible = !pwdVisible;
        pwdIn.type = pwdVisible ? 'text' : 'password';
        eyeBtn.title = pwdVisible ? '隐藏密码' : '显示密码';
        eyeBtn.setAttribute('aria-label', eyeBtn.title);
        clearEl(eyeBtn);
        eyeBtn.appendChild(makeEyeSvg(pwdVisible));
      },
    },
    makeEyeSvg(false)
  );

  const pwdField = h(
    'div',
    { class: 'field' },
    h(
      'label',
      null,
      isEdit ? `Wi-Fi 密码${item.has_key ? '（当前已设置密码，留空则不修改）' : ''}` : 'Wi-Fi 密码'
    ),
    h('div', { style: { display: 'flex', gap: '8px', alignItems: 'center', width: '100%', minWidth: 0 } }, pwdIn, eyeBtn)
  );

  const openWarn = renderAlert(
    'warn',
    '当前为开放无密码网络',
    '周围任意设备无需密码即可接入此 Wi-Fi，建议仅在临时访客或隔离场景使用。'
  );

  const mloEncWarn = h('div', { style: { display: 'none' } });
  const fixMloEncBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm btn-primary',
      style: { marginTop: '8px' },
      onClick: () => {
        encSel.value = 'sae-mixed';
        syncEncUi();
      },
    },
    '切换为 WPA2 / WPA3 混合'
  );
  mloEncWarn.appendChild(
    renderAlert(
      'warn',
      'Wi-Fi 7 MLO 加密提醒',
      h('div', null, '双频 Wi-Fi 7 MLO 协议要求启用 WPA3-SAE 或 WPA2/WPA3 混合加密。', h('div', null, fixMloEncBtn))
    )
  );

  const hiddenChk = h('input', { type: 'checkbox', checked: Boolean(isEdit && item.hidden) });
  const isolateChk = h('input', { type: 'checkbox', checked: Boolean(isEdit ? item.isolate : isGuest) });
  const enabledChk = h('input', { type: 'checkbox', checked: isEdit ? !item.disabled : true });

  function syncEncUi() {
    const isOpen = encSel.value === 'none';
    pwdField.style.display = isOpen ? 'none' : 'flex';
    openWarn.style.display = isOpen ? 'block' : 'none';
    const mloConflict = bandSel.value === 'mlo' && (encSel.value === 'psk2' || encSel.value === 'none');
    mloEncWarn.style.display = mloConflict ? 'block' : 'none';
  }
  encSel.addEventListener('change', syncEncUi);
  bandSel.addEventListener('change', syncEncUi);
  syncEncUi();

  const presetHost = h('div', { class: 'scenario-pills' });
  if (!isEdit && !lockBand) {
    const stdPill = h('button', {
      type: 'button',
      class: `scenario-pill ${!isGuest ? 'active' : ''}`.trim(),
      onClick: () => {
        isGuest = false;
        stdPill.className = 'scenario-pill active';
        guestPill.className = 'scenario-pill';
        isolateChk.checked = false;
        if (!ssidIn.value.trim() || ssidIn.value.trim() === 'FerroOS-Guest') {
          ssidIn.value = '';
        }
        bandSel.value = bandOptions[0][0];
        encSel.value = 'sae-mixed';
        syncEncUi();
      },
    }, mloOn ? '附加分频网络' : '标准无线网络');

    const guestPill = h('button', {
      type: 'button',
      class: `scenario-pill ${isGuest ? 'active' : ''}`.trim(),
      onClick: () => {
        isGuest = true;
        guestPill.className = 'scenario-pill active';
        stdPill.className = 'scenario-pill';
        isolateChk.checked = true;
        if (!ssidIn.value.trim()) ssidIn.value = 'FerroOS-Guest';
        bandSel.value = '2g';
        encSel.value = 'sae-mixed';
        syncEncUi();
      },
    }, '访客 Wi-Fi 快速创建');

    presetHost.appendChild(stdPill);
    presetHost.appendChild(guestPill);
  }

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    !isEdit && !lockBand
      ? h(
          'div',
          { class: 'spread' },
          h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '快速创建模板'),
          presetHost
        )
      : isEdit
        ? h(
            'div',
            { class: 'row', style: { fontSize: '12.5px', color: 'var(--muted)' } },
            h('span', null, `配置段：${sectionRef(item)}`),
            item.ifname ? renderBadge('muted', `接口 ${item.ifname}`) : null
          )
        : null,
    lockedToMlo
      ? renderAlert(
          'info',
          '当前为 Wi-Fi 7 MLO 双频合一网络',
          '工作频段已锁定为 2.4G / 5G 聚合以防误拆；如需独立设置 2.4G 与 5G 名称密码，请先在页面顶部关闭 Wi-Fi 7 MLO。'
        )
      : null,
    h('div', { class: 'field' }, h('label', null, 'Wi-Fi 名称 (SSID)'), ssidIn),
    h(
      'div',
      {
        style: {
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 200px), 1fr))',
          gap: '14px 16px',
        },
      },
      h('div', { class: 'field' }, h('label', null, '工作频段'), bandSel),
      h('div', { class: 'field' }, h('label', null, '加密方式'), encSel)
    ),
    mloEncWarn,
    pwdField,
    openWarn,
    h(
      'div',
      { class: 'switch-row' },
      h(
        'div',
        { style: { minWidth: 0, flex: '1' } },
        h('div', { style: { fontWeight: 600 } }, '隐藏无线网络名称 (隐藏 SSID)'),
        h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '开启后终端扫描不可见，需手动输入名称连接')
      ),
      hiddenChk
    ),
    !lockedToMlo
      ? h(
          'div',
          { class: 'switch-row' },
          h(
            'div',
            { style: { minWidth: 0, flex: '1' } },
            h('div', { style: { fontWeight: 600 } }, '访客客户端隔离 (AP Isolation)'),
            h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '阻止同网络无线终端相互访问，推荐访客 Wi-Fi 开启')
          ),
          isolateChk
        )
      : null,
    h(
      'div',
      { class: 'switch-row' },
      h(
        'div',
        { style: { minWidth: 0, flex: '1' } },
        h('div', { style: { fontWeight: 600 } }, '启用该无线网络'),
        h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '关闭后保留配置并立即暂停广播')
      ),
      enabledChk
    )
  );

  const submitBtn = h('button', { type: 'button', class: 'btn btn-primary' }, isEdit ? '保存更改' : '创建无线网络');
  submitBtn.addEventListener('click', async () => {
    const ssid = ssidIn.value.trim();
    if (!ssid) {
      ctx.store.toast('请输入 Wi-Fi 名称 (SSID)', 'warn');
      ssidIn.focus();
      return;
    }
    if (utf8ByteLen(ssid) > 32) {
      ctx.store.toast('Wi-Fi 名称不能超过 32 字节', 'warn');
      ssidIn.focus();
      return;
    }

    const encryption = encSel.value;
    const bandKey = lockedToMlo ? 'mlo' : bandSel.value;
    if (bandKey === 'mlo' && (encryption === 'psk2' || encryption === 'none')) {
      ctx.store.toast('双频 Wi-Fi 7 MLO 请使用 WPA3-SAE 或 WPA2/WPA3 混合加密', 'warn');
      return;
    }

    const key = pwdIn.value;
    if (encryption !== 'none') {
      if (!isEdit && !key) {
        ctx.store.toast('请设置 8–63 位 Wi-Fi 密码', 'warn');
        pwdIn.focus();
        return;
      }
      if (key && (key.length < 8 || key.length > 63)) {
        ctx.store.toast('Wi-Fi 密码长度需在 8–63 个字符之间', 'warn');
        pwdIn.focus();
        return;
      }
    }

    const device = bandKeyToDevice(bandKey, radioMap);
    const mlo = bandKey === 'mlo';
    const mld = mlo ? (isEdit && item.mld ? item.mld : 'zte-mld0') : '';
    const network = isEdit ? item.network || 'lan' : 'lan';

    const payload = {
      action: isEdit ? 'save' : 'create',
      ssid,
      device,
      band: bandKey,
      mlo,
      mld,
      encryption,
      hidden: hiddenChk.checked,
      isolate: lockedToMlo ? Boolean(isEdit && item.isolate) : isolateChk.checked,
      guest: !lockedToMlo && (isGuest || isolateChk.checked),
      network,
      disabled: !enabledChk.checked,
      enabled: enabledChk.checked,
    };
    if (isEdit) {
      payload.name = item.name;
      payload.section = sectionRef(item);
      if (item.uci_section) payload.uci_section = item.uci_section;
    }
    if (encryption !== 'none' && key) {
      payload.key = key;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = isEdit ? '保存中…' : '创建中…';
    try {
      await ctx.api.post('/api/v2/wireless/ssids', payload);
      ctx.store.closeModal();
      ctx.store.toast(isEdit ? `无线网络「${ssid}」已保存生效` : `已新建无线网络「${ssid}」`, 'ok');
      if (onDone) await onDone();
    } catch (err) {
      ctx.store.toast(`${isEdit ? '保存' : '创建'}失败：${err?.message || err}`, 'danger');
      submitBtn.disabled = false;
      submitBtn.textContent = isEdit ? '保存更改' : '创建无线网络';
    }
  });

  ctx.store.openModal(
    isEdit
      ? `编辑 Wi-Fi · ${item.ssid || item.name}`
      : presetGuest
        ? '新建访客 Wi-Fi'
        : lockBand === '2g'
          ? '新建 2.4 GHz Wi-Fi'
          : lockBand === '5g'
            ? '新建 5 GHz Wi-Fi'
            : '新建附加无线网络',
    body,
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      submitBtn
    )
  );
  setTimeout(() => {
    try {
      ssidIn.focus();
    } catch (_) {}
  }, 20);
}

function openDeleteSsidModal(ctx, item, totalCount, radioMap, onDone) {
  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    h(
      'p',
      { style: { fontSize: '14px', color: 'var(--ink)' } },
      `确定要删除无线网络「${item.ssid || item.name}」吗？删除后当前连接此 Wi-Fi 的终端将立即断开。`
    ),
    h(
      'dl',
      { class: 'kv-list', style: { gridTemplateColumns: 'minmax(96px, 128px) minmax(0, 1fr)' } },
      h('dt', null, 'Wi-Fi 名称'),
      h('dd', null, item.ssid || '(未命名)'),
      h('dt', null, '工作频段'),
      h('dd', null, formatBandBadge(item, radioMap)),
      h('dt', null, '无线接口'),
      h('dd', { class: 'mono' }, item.ifname || item.name)
    ),
    totalCount <= 1
      ? renderAlert('warn', '即将删除最后一个无线网络', '删除后路由器将无可用 Wi-Fi 广播，请确保可通过有线网口访问管理控制台。')
      : null
  );

  const delBtn = h('button', { type: 'button', class: 'btn btn-danger' }, '确认删除');
  delBtn.addEventListener('click', async () => {
    delBtn.disabled = true;
    delBtn.textContent = '删除中…';
    try {
      await ctx.api.post('/api/v2/wireless/ssids', {
        action: 'delete',
        name: item.name,
        section: sectionRef(item),
        uci_section: item.uci_section || undefined,
        ssid: item.ssid || '',
      });
      ctx.store.closeModal();
      ctx.store.toast(`已删除无线网络「${item.ssid || item.name}」`, 'ok');
      if (onDone) await onDone();
    } catch (err) {
      ctx.store.toast(`删除失败：${err?.message || err}`, 'danger');
      delBtn.disabled = false;
      delBtn.textContent = '确认删除';
    }
  });

  ctx.store.openModal(
    '删除无线网络',
    body,
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      delBtn
    )
  );
}

function buildTxPowerControl(rawVal) {
  const clean = String(rawVal ?? 'auto').trim() || 'auto';
  const isPreset = TXPOWER_OPTIONS.some(([v]) => v === clean && v !== 'custom');
  const sel = buildSelect(TXPOWER_OPTIONS, isPreset ? clean : 'custom');
  const customIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 1,
    max: 30,
    placeholder: '1–30 dBm',
    value: isPreset ? '' : clean,
  });
  const customWrap = h(
    'div',
    { class: 'field', style: { display: isPreset ? 'none' : 'flex', gridColumn: '1 / -1' } },
    h('label', null, '自定义发射功率 (dBm)'),
    customIn
  );
  sel.addEventListener('change', () => {
    customWrap.style.display = sel.value === 'custom' ? 'flex' : 'none';
  });
  return {
    sel,
    customWrap,
    readValue() {
      if (sel.value !== 'custom') return { ok: true, value: sel.value || 'auto' };
      const num = Number(customIn.value);
      if (!Number.isFinite(num) || num < 1 || num > 30) {
        return { ok: false, error: '自定义发射功率请填写 1–30 dBm 之间的整数' };
      }
      return { ok: true, value: String(Math.round(num)) };
    },
  };
}

function renderUnifiedMloCard(
  ctx,
  { radio2g, radio5g, primaryMlo, mloLive, mloState, radioMap, isReplay, onDone }
) {
  const anyApReady = Boolean(
    (primaryMlo && primaryMlo.ap_enabled) || radio2g?.ap_enabled || radio5g?.ap_enabled
  );
  const broadcastDisabled = primaryMlo ? Boolean(primaryMlo.disabled) : false;

  const broadcastChk = primaryMlo
    ? h('input', {
        type: 'checkbox',
        class: 'apple-switch',
        checked: !broadcastDisabled,
        disabled: isReplay,
        'aria-label': '双频合一网络广播总开关',
      })
    : null;

  if (broadcastChk && primaryMlo) {
    broadcastChk.addEventListener('change', async () => {
      const nextEnabled = broadcastChk.checked;
      const nextDisabled = !nextEnabled;
      broadcastChk.disabled = true;
      try {
        await ctx.api.post('/api/v2/wireless/ssids', {
          action: 'save',
          name: primaryMlo.name,
          section: sectionRef(primaryMlo),
          uci_section: primaryMlo.uci_section || undefined,
          ssid: primaryMlo.ssid || '',
          device: primaryMlo.device || `${radioMap.r2g},${radioMap.r5g}`,
          mlo: true,
          mld: primaryMlo.mld || 'zte-mld0',
          encryption: primaryMlo.encryption || 'sae-mixed',
          hidden: Boolean(primaryMlo.hidden),
          isolate: Boolean(primaryMlo.isolate),
          network: primaryMlo.network || 'lan',
          disabled: nextDisabled,
          enabled: nextEnabled,
        });
        ctx.store.toast(
          nextDisabled
            ? `已暂停「${primaryMlo.ssid || '双频合一网络'}」广播`
            : `已恢复「${primaryMlo.ssid || '双频合一网络'}」广播`,
          'ok'
        );
        await onDone();
      } catch (err) {
        broadcastChk.checked = !nextEnabled;
        broadcastChk.disabled = isReplay;
        ctx.store.toast(`切换广播失败：${err?.message || err}`, 'danger');
      }
    });
  }

  const head = h(
    'div',
    { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
    h(
      'div',
      { class: 'row', style: { gap: '8px', flex: '1 1 200px', minWidth: 0 } },
      h('h3', { style: { wordBreak: 'break-word' } }, '2.4G / 5G 双频合一网络 (Wi-Fi 7 MLO)'),
      renderBadge(
        broadcastDisabled ? 'muted' : anyApReady ? 'ok' : 'warn',
        broadcastDisabled ? '已停用' : anyApReady ? '广播中' : '未就绪'
      )
    ),
    h(
      'div',
      { class: 'row', style: { gap: '8px', flexWrap: 'wrap', flexShrink: 0 } },
      broadcastChk
        ? h(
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
                cursor: isReplay ? 'not-allowed' : 'pointer',
              },
            },
            h('span', null, broadcastDisabled ? '已停用' : '总广播'),
            broadcastChk
          )
        : null,
      primaryMlo
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              disabled: isReplay,
              onClick: () =>
                openSsidModal(ctx, {
                  mode: 'edit',
                  item: primaryMlo,
                  radioMap,
                  mloOn: true,
                  lockBand: 'mlo',
                  onDone,
                }),
            },
            '编辑名称与密码'
          )
        : h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              disabled: isReplay,
              onClick: () =>
                openSsidModal(ctx, {
                  mode: 'create',
                  radioMap,
                  mloOn: true,
                  lockBand: 'mlo',
                  defaultBand: 'mlo',
                  onDone,
                }),
            },
            '+ 配置 MLO 名称与密码'
          )
    )
  );

  // Upper half: unified SSID + 2.4G link telemetry + 5G link telemetry
  const ssidName = primaryMlo?.ssid || mloLive?.ssid || '(未设置名称)';
  const encLabel = primaryMlo ? ENC_SHORT[primaryMlo.encryption] || primaryMlo.encryption || '--' : 'WPA3-SAE';
  const woe2g = radio2g?.woe_hw_free != null ? `${Number(radio2g.woe_hw_free).toLocaleString()} 包` : '未上报';
  const woe5g = radio5g?.woe_hw_free != null ? `${Number(radio5g.woe_hw_free).toLocaleString()} 包` : '未上报';

  const summaryGrid = h(
    'div',
    {
      style: {
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 220px), 1fr))',
        gap: '12px',
      },
    },
    h(
      'div',
      { class: 'core-pill', style: { minWidth: 0 } },
      h('div', { class: 'core-pill-top' }, h('span', null, '聚合 Wi-Fi 名称与加密')),
      h(
        'div',
        { class: 'row', style: { gap: '6px', marginTop: '4px' } },
        h('strong', { style: { fontSize: '16px', color: 'var(--ink)', wordBreak: 'break-word' } }, ssidName),
        primaryMlo?.hidden ? renderBadge('muted', '隐藏') : null
      ),
      h(
        'div',
        { class: 'row', style: { gap: '6px', marginTop: '6px' } },
        renderBadge('info', encLabel),
        primaryMlo
          ? primaryMlo.encryption !== 'none'
            ? renderBadge(primaryMlo.has_key ? 'ok' : 'warn', primaryMlo.has_key ? '已设密码' : '未设密码')
            : renderBadge('warn', '无密码')
          : null,
        renderBadge(mloState.badgeTone, mloState.badgeText)
      )
    ),
    h(
      'div',
      { class: 'core-pill', style: { minWidth: 0 } },
      h(
        'div',
        { class: 'core-pill-top' },
        h('span', null, `2.4 GHz 链路 (${radio2g?.name || radioMap.r2g})`),
        renderBadge(radio2g?.ap_enabled ? 'ok' : 'warn', radio2g?.ap_enabled ? '链路正常' : '待就绪')
      ),
      h(
        'div',
        { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--ink)', marginTop: '4px', overflowWrap: 'anywhere' } },
        `${fmtRadioChannel(radio2g)} · ${fmtRadioWidth(radio2g)}`
      ),
      h(
        'div',
        { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)', marginTop: '4px' } },
        `WOE 硬解 ${woe2g}`
      )
    ),
    h(
      'div',
      { class: 'core-pill', style: { minWidth: 0 } },
      h(
        'div',
        { class: 'core-pill-top' },
        h('span', null, `5 GHz 链路 (${radio5g?.name || radioMap.r5g})`),
        renderBadge(radio5g?.ap_enabled ? 'ok' : 'warn', radio5g?.ap_enabled ? '链路正常' : '待就绪')
      ),
      h(
        'div',
        { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--blue)', marginTop: '4px', overflowWrap: 'anywhere' } },
        `${fmtRadioChannel(radio5g)} · ${fmtRadioWidth(radio5g)}`
      ),
      h(
        'div',
        { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)', marginTop: '4px' } },
        `WOE 硬解 ${woe5g}`
      )
    )
  );

  // Lower half: unified dual-band RF & country parameters with single save button
  const countrySel = buildSelect(
    COUNTRY_OPTIONS,
    radio5g?.country || radio2g?.country || 'CN',
    (v) => `${v} · 自定义地区`
  );
  const ch2gSel = buildSelect(CHANNELS_2G, radio2g?.channel || 'auto', (v) => `信道 ${v}`);
  const ht2gSel = buildSelect(HTMODE_2G, radio2g?.htmode || 'EHT40');
  const ch5gSel = buildSelect(CHANNELS_5G, radio5g?.channel || 'auto', (v) => `信道 ${v}`);
  const ht5gSel = buildSelect(HTMODE_5G, radio5g?.htmode || 'EHT160');
  const pwr5gCtrl = buildTxPowerControl(radio5g?.txpower ?? 'auto');

  const saveAllBtn = h(
    'button',
    { type: 'submit', class: 'btn btn-primary btn-sm', disabled: isReplay },
    '保存双频射频设置'
  );

  const rfForm = h(
    'form',
    {
      class: 'stack',
      style: { gap: '14px', paddingTop: '14px', borderTop: '1px solid var(--line)' },
      onSubmit: async (ev) => {
        ev.preventDefault();
        const pwr5g = pwr5gCtrl.readValue();
        if (!pwr5g.ok) {
          ctx.store.toast(pwr5g.error, 'warn');
          return;
        }
        const country = countrySel.value || 'CN';
        saveAllBtn.disabled = true;
        saveAllBtn.textContent = '正在保存双频…';
        try {
          if (radio2g) {
            await ctx.api.post('/api/v2/wireless/radios', {
              name: radio2g.name,
              device: radio2g.name,
              band: '2g',
              disabled: false,
              enabled: true,
              channel: ch2gSel.value || 'auto',
              htmode: ht2gSel.value,
              txpower: String(radio2g.txpower || 'auto'),
              country,
            });
          }
          if (radio5g) {
            await ctx.api.post('/api/v2/wireless/radios', {
              name: radio5g.name,
              device: radio5g.name,
              band: '5g',
              disabled: false,
              enabled: true,
              channel: ch5gSel.value || 'auto',
              htmode: ht5gSel.value,
              txpower: pwr5g.value,
              country,
            });
          }
          ctx.store.toast('双频射频与国家地区码已保存生效', 'ok');
          await onDone();
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveAllBtn.disabled = isReplay;
          saveAllBtn.textContent = '保存双频射频设置';
        }
      },
    },
    h(
      'div',
      { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } },
      h('strong', { style: { fontSize: '14px', color: 'var(--ink)' } }, '双频射频与国家码参数'),
      h(
        'span',
        { style: { fontSize: '12px', color: 'var(--muted)' } },
        'MLO 模式下双频协同工作，保存后成对同步重载以保持双链路在线'
      )
    ),
    h(
      'div',
      { class: 'grid-3', style: { gap: '14px 16px', alignItems: 'end' } },
      h('div', { class: 'field' }, h('label', null, '国家地区码 (双频统一)'), countrySel),
      h('div', { class: 'field' }, h('label', null, '2.4 GHz 信道'), ch2gSel),
      h('div', { class: 'field' }, h('label', null, '2.4 GHz 协议与频宽'), ht2gSel),
      h('div', { class: 'field' }, h('label', null, '5 GHz 信道'), ch5gSel),
      h('div', { class: 'field' }, h('label', null, '5 GHz 协议与频宽'), ht5gSel),
      h('div', { class: 'field' }, h('label', null, '5 GHz 发射功率'), pwr5gCtrl.sel),
      pwr5gCtrl.customWrap
    ),
    h(
      'div',
      { class: 'spread', style: { paddingTop: '4px', flexWrap: 'wrap', gap: '8px' } },
      h(
        'span',
        { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } },
        `聚合接口 ${primaryMlo?.ifname || 'zte-mld0'} · ${radioMap.r2g} + ${radioMap.r5g}`
      ),
      saveAllBtn
    )
  );

  return renderCard(head, h('div', { class: 'stack', style: { gap: '14px' } }, summaryGrid, rfForm));
}

function renderSplitBandCard(
  ctx,
  { radio, primarySsid, bandKey, radioMap, totalSsidCount, isReplay, onDone }
) {
  const is5g = bandKey === '5g';
  const title = is5g ? '5 GHz Wi-Fi' : '2.4 GHz Wi-Fi';
  const radioName = radio?.name || (is5g ? radioMap.r5g : radioMap.r2g);
  const woeVal = radio?.woe_hw_free != null ? `${Number(radio.woe_hw_free).toLocaleString()} 包` : '未上报';
  const woeSub = radio?.woe_batches != null ? `${Number(radio.woe_batches).toLocaleString()} 批次` : '硬件卸载';

  const enabledChk = h('input', {
    type: 'checkbox',
    class: 'apple-switch',
    checked: radio ? !radio.disabled : false,
    disabled: isReplay || !radio,
    'aria-label': `启用 ${title}`,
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
        cursor: isReplay || !radio ? 'not-allowed' : 'pointer',
        userSelect: 'none',
      },
    },
    h('span', null, `启用 ${is5g ? '5G' : '2.4G'}`),
    enabledChk
  );

  const chSel = buildSelect(is5g ? CHANNELS_5G : CHANNELS_2G, radio?.channel || 'auto', (v) => `信道 ${v}`);
  const htSel = buildSelect(is5g ? HTMODE_5G : HTMODE_2G, radio?.htmode || (is5g ? 'EHT160' : 'EHT40'));
  const countrySel = buildSelect(COUNTRY_OPTIONS, radio?.country || 'CN', (v) => `${v} · 自定义地区`);
  const pwrCtrl = buildTxPowerControl(radio?.txpower ?? 'auto');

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

  // Integrated SSID panel for this band
  let ssidPanel;
  if (primarySsid) {
    const encText = ENC_SHORT[primarySsid.encryption] || primarySsid.encryption || '--';
    ssidPanel = h(
      'div',
      {
        class: 'core-pill',
        style: { display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '10px', minWidth: 0 },
      },
      h(
        'div',
        { style: { flex: '1 1 180px', minWidth: 0 } },
        h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '无线网络名称 (SSID) 与安全'),
        h(
          'div',
          { class: 'row', style: { gap: '6px', marginTop: '4px' } },
          h('strong', { style: { fontSize: '15.5px', color: 'var(--ink)', wordBreak: 'break-word' } }, primarySsid.ssid || '(未设置名称)'),
          primarySsid.hidden ? renderBadge('muted', '隐藏') : null,
          renderBadge('info', encText),
          primarySsid.encryption !== 'none'
            ? renderBadge(primarySsid.has_key ? 'ok' : 'warn', primarySsid.has_key ? '已设密码' : '未设密码')
            : renderBadge('warn', '无密码'),
          primarySsid.disabled ? renderBadge('muted', '已停用') : null
        )
      ),
      h(
        'div',
        { class: 'row', style: { gap: '6px', flexShrink: 0 } },
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: isReplay,
            onClick: () =>
              openSsidModal(ctx, {
                mode: 'edit',
                item: primarySsid,
                radioMap,
                mloOn: false,
                onDone,
              }),
          },
          '编辑名称与密码'
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm btn-danger',
            disabled: isReplay,
            onClick: () => openDeleteSsidModal(ctx, primarySsid, totalSsidCount, radioMap, onDone),
          },
          '删除'
        )
      )
    );
  } else {
    ssidPanel = h(
      'div',
      {
        class: 'core-pill',
        style: { display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '10px', minWidth: 0 },
      },
      h(
        'div',
        { style: { flex: '1 1 160px', minWidth: 0 } },
        h('div', { style: { fontWeight: 600, color: 'var(--ink)' } }, `暂未配置 ${title} 热点`),
        h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '点击右侧按钮快速创建该频段独立 Wi-Fi')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-sm btn-primary',
          disabled: isReplay,
          onClick: () =>
            openSsidModal(ctx, {
              mode: 'create',
              radioMap,
              mloOn: false,
              lockBand: bandKey,
              defaultBand: bandKey,
              onDone,
            }),
        },
        `+ 一键创建 ${title}`
      )
    );
  }

  const saveBtn = h(
    'button',
    { type: 'submit', class: 'btn btn-primary btn-sm', disabled: isReplay || !radio },
    `保存 ${is5g ? '5G' : '2.4G'} 射频设置`
  );

  const form = h(
    'form',
    {
      class: 'stack',
      style: { gap: '14px' },
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!radio) return;
        const pwr = pwrCtrl.readValue();
        if (!pwr.ok) {
          ctx.store.toast(pwr.error, 'warn');
          return;
        }
        saveBtn.disabled = true;
        saveBtn.textContent = '保存生效中…';
        try {
          await ctx.api.post('/api/v2/wireless/radios', {
            name: radio.name,
            device: radio.name,
            band: radio.band,
            disabled: !enabledChk.checked,
            enabled: enabledChk.checked,
            channel: chSel.value || 'auto',
            htmode: htSel.value,
            txpower: pwr.value,
            country: countrySel.value || 'CN',
          });
          ctx.store.toast(`${title} 参数已保存并下发生效`, 'ok');
          await onDone();
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
        } finally {
          saveBtn.disabled = isReplay;
          saveBtn.textContent = `保存 ${is5g ? '5G' : '2.4G'} 射频设置`;
        }
      },
    },
    ssidPanel,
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
        h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--ink)', overflowWrap: 'anywhere' } }, fmtRadioChannel(radio))
      ),
      h(
        'div',
        { class: 'core-pill', style: { minWidth: 0 } },
        h('div', { class: 'core-pill-top' }, h('span', null, '实测频宽')),
        h('div', { class: 'mono', style: { fontSize: '15px', fontWeight: 700, color: 'var(--blue)', overflowWrap: 'anywhere' } }, fmtRadioWidth(radio))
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
      h('div', { class: 'field' }, h('label', null, '发射功率'), pwrCtrl.sel),
      h('div', { class: 'field' }, h('label', null, '国家地区码'), countrySel),
      pwrCtrl.customWrap
    ),
    h(
      'div',
      { class: 'spread', style: { paddingTop: '4px', flexWrap: 'wrap', gap: '8px' } },
      h(
        'div',
        { class: 'row', style: { gap: '6px' } },
        radio?.mlo_capable ? renderBadge('info', 'Wi-Fi 7 就绪') : null,
        h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `主接口 ${radio?.primary_ifname || radioName}`)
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
        { class: 'row', style: { gap: '8px', flex: '1 1 150px', minWidth: 0 } },
        h('h3', { style: { wordBreak: 'break-word' } }, title),
        renderBadge('muted', radioName)
      ),
      h(
        'div',
        { class: 'row', style: { gap: '8px', flexShrink: 0 } },
        renderBadge(
          radio?.ap_enabled ? 'ok' : radio?.disabled ? 'muted' : 'warn',
          radio?.ap_enabled ? '运行正常' : radio?.disabled ? '已关闭' : '未就绪'
        ),
        enabledToggle
      )
    ),
    form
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
    let ssidsData = { ssids: [] };
    try {
      const [radioRes, ssidRes] = await Promise.all([
        ctx.api.get('/api/v2/wireless/radios'),
        ctx.api.get('/api/v2/wireless/ssids').catch(() => ({ ssids: [] })),
      ]);
      data = radioRes;
      ssidsData = ssidRes || { ssids: [] };
    } catch (err) {
      host.appendChild(renderAlert('danger', '无法读取无线设置状态', String(err?.message || err)));
      return;
    }

    const radios = data.radios || [];
    const ssids = ssidsData.ssids || [];
    const radioMap = resolveRadioMap(radios);
    const radio2g = radios.find((r) => r.band === '2g') || radios[0] || null;
    const radio5g = radios.find((r) => r.band === '5g') || (radios.length > 1 ? radios[1] : null);

    const mlo = data.wifi7_live?.mlo || ssidsData.wifi7_live?.mlo || {};
    const mloIfaces = ssids.filter((s) => detectBandKey(s, radioMap) === 'mlo');
    const hasLiveMlo = Boolean(mlo && ('active' in mlo || 'configured' in mlo));
    const mloConfiguredFlag = hasLiveMlo ? Boolean(mlo.configured) : Boolean(data.mlo_enabled || mloIfaces.length > 0);
    const mloState = resolveMloState(mlo, mloConfiguredFlag);
    const mloOn = mloState.on;
    const mloSupported = mloState.supported;
    const mloReason = mloState.reason;

    const isReplay = Boolean(
      ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
    );
    const enabledCount = data.enabled_radios ?? radios.filter((r) => !r.disabled).length;
    const readyCount = data.ap_enabled_count ?? radios.filter((r) => r.ap_enabled).length;
    const activeSsidCount = ssids.filter((s) => !s.disabled && s.ap_enabled).length;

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

    // 1. Top compact KPI strip
    host.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 155px), 1fr))' } },
        renderStatTile(
          'Wi-Fi 7 MLO',
          mloState.tileValue,
          !mloSupported && mloReason
            ? mloReason
            : mlo.ssid
              ? `网络名 ${mlo.ssid} · ${mloState.links || 2}/${mloState.maxLinks} 频段聚合`
              : '2.4G + 5G 多链路并发加速',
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
          '无线网络 / 地区码',
          `${activeSsidCount} / ${ssids.length} 广播中`,
          fmtCountryLabel(radio5g?.country || radio2g?.country || 'CN'),
          activeSsidCount > 0 ? 'ok' : 'neutral'
        )
      )
    );

    // 2. Wi-Fi 7 MLO & MRU symmetric dual Apple-switch cards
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
      !mloSupported ? '暂不可用' : mloState.on ? '已开启' : '已关闭'
    );

    mloChk.addEventListener('change', () => {
      if (isReplay || !mloSupported) {
        mloChk.checked = mloState.on;
        return;
      }
      const nextVal = mloChk.checked;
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
          isReplay ? renderBadge('warn', '只读回放态已锁定') : null
        ),
        !mloSupported
          ? renderAlert(
              'warn',
              '当前无法开启 Wi-Fi 7 MLO',
              h(
                'div',
                { class: 'stack', style: { gap: '8px', marginTop: '4px' } },
                h('div', null, mloReason || '当前无线配置不满足 Wi-Fi 7 MLO 开启条件，已禁用开关防误触。'),
                /802\.11r|漫游/i.test(mloReason)
                  ? h(
                      'div',
                      null,
                      h(
                        'button',
                        {
                          type: 'button',
                          class: 'btn btn-sm',
                          onClick: () => ctx.store.navigate('wireless/roaming'),
                        },
                        '前往无缝漫游关闭 802.11r →'
                      )
                    )
                  : null
              )
            )
          : mloNote
      )
    );

    const mruState = resolveMruState(data.mru_live || ssidsData.mru_live);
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

    // Compact action strip
    host.appendChild(
      h(
        'div',
        { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
        h(
          'div',
          { style: { fontSize: '13px', color: 'var(--muted)', flex: '1 1 240px', minWidth: 0 } },
          mloOn
            ? '当前已开启 Wi-Fi 7 MLO 双频合一模式：名称密码与双频射频已在下方统一管理（防误关单频导致断链）。'
            : '当前为独立分频模式：可分别为 2.4 GHz 与 5 GHz 配置独立名称密码与射频参数（修改射频会短暂重连 3–8 秒）。'
        ),
        h(
          'div',
          { class: 'row', style: { gap: '8px' } },
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => openSpectrumModal(ctx) }, '信道概览'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新状态')
        )
      )
    );

    // 3. Main configuration area — strictly single unified MLO card when MLO ON, split 2.4G/5G cards when MLO OFF
    let extraSsids = [];

    if (mloOn) {
      const primaryMlo =
        mloIfaces.find((s) => !isExtraNetwork(s)) ||
        ssids.find((s) => mlo.ssid && s.ssid === mlo.ssid && !isExtraNetwork(s)) ||
        ssids.find((s) => !isExtraNetwork(s)) ||
        null;

      extraSsids = ssids.filter((s) => {
        if (primaryMlo && s === primaryMlo) return false;
        if (isExtraNetwork(s)) return true;
        if (primaryMlo && s.ssid && primaryMlo.ssid && s.ssid === primaryMlo.ssid) return false;
        if (s.mld && primaryMlo?.mld && s.mld === primaryMlo.mld) return false;
        if (/^default_radio\d+$/i.test(String(s.name || ''))) return false;
        return true;
      });

      host.appendChild(
        renderUnifiedMloCard(ctx, {
          radio2g,
          radio5g,
          primaryMlo,
          mloLive: mlo,
          mloState,
          radioMap,
          isReplay,
          onDone: loadAndRender,
        })
      );
    } else {
      const primary2g = ssids.find((s) => !isExtraNetwork(s) && detectBandKey(s, radioMap) === '2g') || null;
      const primary5g = ssids.find((s) => !isExtraNetwork(s) && detectBandKey(s, radioMap) === '5g') || null;
      extraSsids = ssids.filter((s) => s !== primary2g && s !== primary5g);

      host.appendChild(
        h(
          'div',
          { class: 'grid-2' },
          renderSplitBandCard(ctx, {
            radio: radio2g,
            primarySsid: primary2g,
            bandKey: '2g',
            radioMap,
            totalSsidCount: ssids.length,
            isReplay,
            onDone: loadAndRender,
          }),
          renderSplitBandCard(ctx, {
            radio: radio5g,
            primarySsid: primary5g,
            bandKey: '5g',
            radioMap,
            totalSsidCount: ssids.length,
            isReplay,
            onDone: loadAndRender,
          })
        )
      );
    }

    // 4. Guest & Additional Wi-Fi Networks card
    const extraHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h('h3', null, `访客与附加网络 (${extraSsids.length})`),
      h(
        'div',
        { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm',
            disabled: isReplay,
            onClick: () =>
              openSsidModal(ctx, {
                mode: 'create',
                radioMap,
                mloOn,
                presetGuest: true,
                onDone: loadAndRender,
              }),
          },
          '+ 访客 Wi-Fi'
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm btn-primary',
            disabled: isReplay,
            onClick: () =>
              openSsidModal(ctx, {
                mode: 'create',
                radioMap,
                mloOn,
                presetGuest: false,
                onDone: loadAndRender,
              }),
          },
          '+ 新建附加网络'
        )
      )
    );

    const extraTable = renderDataTable(
      [
        {
          key: 'ssid',
          label: 'Wi-Fi 名称 (SSID)',
          render: (r) =>
            h(
              'div',
              null,
              h(
                'div',
                { class: 'row', style: { gap: '6px' } },
                h('strong', null, r.ssid || '(未设置名称)'),
                r.hidden ? renderBadge('muted', '隐藏') : null,
                r.isolate || r.network === 'guest' ? renderBadge('warn', '访客隔离') : null
              ),
              h(
                'div',
                { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)', marginTop: '2px' } },
                `${r.ifname || '--'} · ${sectionRef(r)}`
              )
            ),
        },
        {
          key: 'device',
          label: '工作频段',
          render: (r) => formatBandBadge(r, radioMap),
        },
        {
          key: 'encryption',
          label: '加密方式',
          render: (r) =>
            h(
              'div',
              { class: 'row', style: { gap: '6px' } },
              h('span', null, ENC_SHORT[r.encryption] || r.encryption || '--'),
              r.encryption !== 'none'
                ? renderBadge(r.has_key ? 'ok' : 'warn', r.has_key ? '已设密码' : '未设密码')
                : renderBadge('warn', '无密码')
            ),
        },
        {
          key: 'ap_enabled',
          label: '状态',
          render: (r) =>
            renderBadge(
              r.disabled ? 'muted' : r.ap_enabled ? 'ok' : 'warn',
              r.disabled ? '已停用' : r.ap_enabled ? '广播中' : '未就绪'
            ),
        },
        {
          key: 'actions',
          label: '操作',
          align: 'right',
          render: (r) =>
            h(
              'div',
              { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
              h(
                'button',
                {
                  type: 'button',
                  class: 'btn btn-sm',
                  disabled: isReplay,
                  onClick: async (ev) => {
                    const btn = ev.currentTarget;
                    btn.disabled = true;
                    const nextDisabled = !r.disabled;
                    try {
                      await ctx.api.post('/api/v2/wireless/ssids', {
                        action: 'save',
                        name: r.name,
                        section: sectionRef(r),
                        uci_section: r.uci_section || undefined,
                        ssid: r.ssid || '',
                        device: r.device || radioMap.r2g,
                        mlo: Boolean(r.mlo),
                        mld: r.mld || '',
                        encryption: r.encryption || 'sae-mixed',
                        hidden: Boolean(r.hidden),
                        isolate: Boolean(r.isolate),
                        network: r.network || 'lan',
                        disabled: nextDisabled,
                        enabled: !nextDisabled,
                      });
                      ctx.store.toast(
                        nextDisabled ? `已停用「${r.ssid || r.name}」` : `已启用「${r.ssid || r.name}」`,
                        'ok'
                      );
                      await loadAndRender();
                    } catch (err) {
                      ctx.store.toast(`切换状态失败：${err?.message || err}`, 'danger');
                      btn.disabled = isReplay;
                    }
                  },
                },
                r.disabled ? '启用' : '停用'
              ),
              h(
                'button',
                {
                  type: 'button',
                  class: 'btn btn-sm btn-primary',
                  disabled: isReplay,
                  onClick: () =>
                    openSsidModal(ctx, {
                      mode: 'edit',
                      item: r,
                      radioMap,
                      mloOn,
                      onDone: loadAndRender,
                    }),
                },
                '编辑'
              ),
              h(
                'button',
                {
                  type: 'button',
                  class: 'btn btn-sm btn-danger',
                  disabled: isReplay,
                  onClick: () => openDeleteSsidModal(ctx, r, ssids.length, radioMap, loadAndRender),
                },
                '删除'
              )
            ),
        },
      ],
      extraSsids,
      '暂无访客或附加无线网络，点击右上角「+ 访客 Wi-Fi」可快速创建带客户端隔离的访客热点。'
    );

    host.appendChild(renderCard(extraHead, extraTable));

    if (opts.openSpectrum) {
      opts.openSpectrum = false;
      openSpectrumModal(ctx);
    }
  }

  await loadAndRender();
  return wrap;
}
