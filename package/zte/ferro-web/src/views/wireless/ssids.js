// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Wireless SSIDs View — MLO-Aware Smart Layout & Full Editable CRUD

import {
  h,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
} from '../../lib/ui-kit.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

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

function utf8ByteLen(str) {
  if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str).length;
  return str.length;
}

function sectionRef(item) {
  return item?.uci_section || item?.name || '';
}

function openMloSwitchModal(ctx, { nextVal, mlo, onDone }) {
  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    nextVal
      ? renderAlert(
          'info',
          '开启 Wi-Fi 7 MLO 双频合一模式',
          '开启后 2.4G 与 5G 将自动聚合为同一 Wi-Fi 7 MLO 无线网络（需 WPA3-SAE 加密），无线终端会短暂重连（约 5–8 秒）。'
        )
      : renderAlert(
          'warn',
          '关闭 Wi-Fi 7 MLO 并恢复分频热点',
          '关闭后将自动恢复原 2.4 GHz 与 5 GHz 独立分频热点，无线终端会短暂重连（约 5–8 秒）。'
        ),
    mlo?.ssid
      ? h(
          'dl',
          { class: 'kv-list', style: { gridTemplateColumns: 'minmax(96px, 128px) minmax(0, 1fr)' } },
          h('dt', null, '当前 MLO 网络名'),
          h('dd', { class: 'mono' }, mlo.ssid)
        )
      : null
  );

  const btn = h(
    'button',
    { type: 'button', class: `btn ${nextVal ? 'btn-primary' : 'btn-danger'}` },
    nextVal ? '确认开启 MLO' : '确认关闭 MLO'
  );
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    btn.textContent = '切换中…';
    try {
      await ctx.api.post('/api/v2/wireless/ssids', {
        action: 'set_mlo',
        mlo: nextVal,
        enabled: nextVal,
      });
      ctx.store.closeModal();
      ctx.store.toast('正在切换 MLO，约 5–8 秒恢复', 'ok', 5000);
      if (onDone) onDone();
    } catch (err) {
      ctx.store.toast(`切换失败：${err?.message || err}`, 'danger');
      btn.disabled = false;
      btn.textContent = nextVal ? '确认开启 MLO' : '确认关闭 MLO';
    }
  });

  ctx.store.openModal(
    nextVal ? '开启 Wi-Fi 7 MLO 双频合一' : '关闭 Wi-Fi 7 MLO 切换为分频模式',
    body,
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      btn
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
    : lockedToMlo
      ? 'sae-mixed'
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
    : mloOn
      ? [
          ['2g', `2.4 GHz 广覆盖频段 (${radioMap.r2g})`],
          ['5g', `5 GHz 高速频段 (${radioMap.r5g})`],
        ]
      : [
          ['5g', `5 GHz 高速频段 (${radioMap.r5g})`],
          ['2g', `2.4 GHz 广覆盖频段 (${radioMap.r2g})`],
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
          '工作频段已锁定为 2.4G / 5G 聚合以防误拆；如需独立设置 2.4G 与 5G 名称密码，请先关闭 Wi-Fi 7 MLO 模式。'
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

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    submitBtn
  );

  ctx.store.openModal(
    isEdit
      ? `编辑无线网络 · ${item.ssid || item.name}`
      : presetGuest
        ? '新建访客 Wi-Fi'
        : lockBand === '2g'
          ? '新建 2.4 GHz 主网络'
          : lockBand === '5g'
            ? '新建 5 GHz 主网络'
            : '新建无线网络 (SSID)',
    body,
    footer
  );
  setTimeout(() => {
    try {
      ssidIn.focus();
    } catch (_) {}
  }, 20);
}

function openDeleteModal(ctx, item, totalCount, radioMap, onDone) {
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
      { class: 'kv-list' },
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

function renderPrimaryNetworkCard(
  ctx,
  {
    title,
    bandKey,
    bandLabel,
    bandTone,
    item,
    radioMap,
    mloOn,
    mloLive,
    totalCount,
    isReplay,
    onDone,
  }
) {
  if (!item) {
    return renderCard(
      h(
        'div',
        { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
        h('div', { class: 'row', style: { gap: '8px', flex: '1 1 160px', minWidth: 0 } }, h('h3', { style: { wordBreak: 'break-word' } }, title), renderBadge(bandTone, bandLabel)),
        renderBadge('muted', '未配置')
      ),
      h(
        'div',
        { class: 'empty-box' },
        h('div', { style: { marginBottom: '12px' } }, `尚未配置 ${title}，点击下方按钮一键创建。`),
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-primary btn-sm',
            disabled: isReplay,
            onClick: () =>
              openSsidModal(ctx, {
                mode: 'create',
                radioMap,
                mloOn,
                lockBand: bandKey,
                defaultBand: bandKey,
                onDone,
              }),
          },
          `+ 一键创建 ${title}`
        )
      )
    );
  }

  const toggleChk = h('input', {
    type: 'checkbox',
    class: 'apple-switch',
    checked: !item.disabled,
    disabled: isReplay,
    'aria-label': `启用或停用 ${item.ssid || title}`,
  });

  toggleChk.addEventListener('change', async () => {
    const nextEnabled = toggleChk.checked;
    const nextDisabled = !nextEnabled;
    toggleChk.disabled = true;
    try {
      await ctx.api.post('/api/v2/wireless/ssids', {
        action: 'save',
        name: item.name,
        section: sectionRef(item),
        uci_section: item.uci_section || undefined,
        ssid: item.ssid || '',
        device: item.device || bandKeyToDevice(bandKey, radioMap),
        mlo: bandKey === 'mlo' || Boolean(item.mlo),
        mld: item.mld || (bandKey === 'mlo' ? 'zte-mld0' : ''),
        encryption: item.encryption || 'sae-mixed',
        hidden: Boolean(item.hidden),
        isolate: Boolean(item.isolate),
        network: item.network || 'lan',
        disabled: nextDisabled,
        enabled: nextEnabled,
      });
      ctx.store.toast(
        nextDisabled ? `已停用「${item.ssid || title}」` : `已启用「${item.ssid || title}」`,
        'ok'
      );
      await onDone();
    } catch (err) {
      toggleChk.checked = !nextEnabled;
      toggleChk.disabled = isReplay;
      ctx.store.toast(`切换状态失败：${err?.message || err}`, 'danger');
    }
  });

  const encText = ENC_SHORT[item.encryption] || item.encryption || '--';
  const linkInfo =
    bandKey === 'mlo'
      ? mloLive?.active
        ? `2.4G + 5G 双频并发 (${mloLive.links || 2}/2 链路)`
        : '2.4G + 5G 聚合（待就绪）'
      : bandKey === '5g'
        ? `高速 5 GHz (${radioMap.r5g})`
        : `广覆盖 2.4 GHz (${radioMap.r2g})`;

  const head = h(
    'div',
    { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
    h(
      'div',
      { class: 'row', style: { gap: '8px', flex: '1 1 180px', minWidth: 0 } },
      h('h3', { style: { wordBreak: 'break-word' } }, title),
      renderBadge(bandTone, bandLabel),
      renderBadge(
        item.disabled ? 'muted' : item.ap_enabled ? 'ok' : 'warn',
        item.disabled ? '已停用' : item.ap_enabled ? '广播中' : '未就绪'
      )
    ),
    h(
      'div',
      { class: 'row', style: { gap: '8px', flexWrap: 'wrap', flexShrink: 0 } },
      h(
        'label',
        {
          style: {
            display: 'inline-flex',
            alignItems: 'center',
            gap: '6px',
            flex: 'none',
            whiteSpace: 'nowrap',
            fontSize: '12.5px',
            color: 'var(--ink-2)',
            cursor: isReplay ? 'not-allowed' : 'pointer',
          },
        },
        h('span', null, item.disabled ? '已停用' : '广播'),
        toggleChk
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
              item,
              radioMap,
              mloOn,
              lockBand: bandKey === 'mlo' ? 'mlo' : null,
              onDone,
            }),
        },
        '编辑'
      ),
      bandKey !== 'mlo'
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-danger',
              disabled: isReplay,
              onClick: () => openDeleteModal(ctx, item, totalCount, radioMap, onDone),
            },
            '删除'
          )
        : null
    )
  );

  const infoGrid = h(
    'div',
    {
      style: {
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 210px), 1fr))',
        gap: '12px',
      },
    },
    h(
      'div',
      { class: 'core-pill', style: { minWidth: 0 } },
      h('div', { class: 'core-pill-top' }, h('span', null, 'Wi-Fi 名称 (SSID)')),
      h(
        'div',
        { class: 'row', style: { gap: '6px', marginTop: '4px' } },
        h('strong', { style: { fontSize: '16px', color: 'var(--ink)', wordBreak: 'break-word' } }, item.ssid || '(未设置名称)'),
        item.hidden ? renderBadge('muted', '隐藏 SSID') : null
      ),
      h(
        'div',
        { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)', marginTop: '4px', overflowWrap: 'anywhere' } },
        `接口 ${item.ifname || '--'} · ${sectionRef(item)}`
      )
    ),
    h(
      'div',
      { class: 'core-pill', style: { minWidth: 0 } },
      h('div', { class: 'core-pill-top' }, h('span', null, '加密与安全')),
      h(
        'div',
        { class: 'row', style: { gap: '6px', marginTop: '4px' } },
        h('strong', { style: { fontSize: '15px', color: 'var(--ink)' } }, encText),
        item.encryption !== 'none'
          ? renderBadge(item.has_key ? 'ok' : 'warn', item.has_key ? '已设密码' : '未设密码')
          : renderBadge('warn', '无密码')
      ),
      h(
        'div',
        { style: { fontSize: '12px', color: 'var(--muted)', marginTop: '4px' } },
        item.hidden ? '已开启隐藏广播，终端需手动输入名称' : '公开广播 SSID，支持设备直接搜索连接'
      )
    ),
    bandKey === 'mlo'
      ? h(
          'div',
          { class: 'core-pill', style: { minWidth: 0 } },
          h('div', { class: 'core-pill-top' }, h('span', null, '多链路聚合状态')),
          h('div', { style: { fontSize: '15px', fontWeight: 650, color: 'var(--blue)', marginTop: '4px', wordBreak: 'break-word' } }, linkInfo),
          h(
            'div',
            { style: { fontSize: '12px', color: 'var(--muted)', marginTop: '4px' } },
            '终端按信号与负载自动在 2.4G / 5G 并发传输'
          )
        )
      : null
  );

  return renderCard(head, infoGrid);
}

export async function renderSsidsTab(ctx) {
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
    let radiosData = { radios: [] };
    try {
      const [ssidRes, radioRes] = await Promise.all([
        ctx.api.get('/api/v2/wireless/ssids'),
        ctx.api.get('/api/v2/wireless/radios').catch(() => ({ radios: [] })),
      ]);
      data = ssidRes;
      radiosData = radioRes || { radios: [] };
    } catch (err) {
      host.appendChild(renderAlert('danger', '无法读取无线网络列表', String(err?.message || err)));
      return;
    }

    const isReplay = Boolean(
      ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
    );
    const radioMap = resolveRadioMap(radiosData.radios);
    const ssids = data.ssids || [];
    const mloLive = data.wifi7_live?.mlo || radiosData.wifi7_live?.mlo || {};
    const mloIfaces = ssids.filter((s) => detectBandKey(s, radioMap) === 'mlo');
    const hasLiveMlo = Boolean(mloLive && ('active' in mloLive || 'configured' in mloLive));
    const mloOn = hasLiveMlo ? Boolean(mloLive.active || mloLive.configured) : mloIfaces.length > 0;

    const scheduleReloadAfterMlo = () => {
      pendingMloTimer = setTimeout(() => {
        pendingMloTimer = null;
        if (wrap.isConnected !== false) loadAndRender();
      }, 6000);
    };

    // Mode banner at top
    const modeBar = h(
      'div',
      { class: 'scenario-bar' },
      h(
        'div',
        { class: 'row', style: { gap: '8px', flex: '1 1 220px', minWidth: 0 } },
        h(
          'strong',
          { style: { fontSize: '14px', color: 'var(--ink)', wordBreak: 'break-word' } },
          mloOn ? '当前为 Wi-Fi 7 MLO 双频合一模式 · 2.4G / 5G 聚合' : '当前为独立分频模式 · 2.4 GHz / 5 GHz 独立管理'
        ),
        mloOn
          ? renderBadge(
              mloLive.active ? 'ok' : 'warn',
              mloLive.active ? `双链路已激活 (${mloLive.links || 2}/2)` : '已配置 · 待就绪'
            )
          : renderBadge('muted', 'MLO 已关闭'),
        isReplay ? renderBadge('warn', '只读回放态') : null
      ),
      h(
        'div',
        { class: 'row', style: { gap: '8px' } },
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm',
            onClick: () => ctx.store.navigate('wireless/radios'),
          },
          '前往射频设置'
        ),
        h(
          'button',
          {
            type: 'button',
            class: `btn btn-sm ${mloOn ? '' : 'btn-primary'}`.trim(),
            disabled: isReplay,
            onClick: () =>
              openMloSwitchModal(ctx, {
                nextVal: !mloOn,
                mlo: mloLive,
                onDone: scheduleReloadAfterMlo,
              }),
          },
          mloOn ? '关闭 MLO 并分频' : '开启 Wi-Fi 7 MLO'
        ),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '刷新')
      )
    );
    host.appendChild(modeBar);

    let extraSsids = [];

    if (mloOn) {
      // Primary unified MLO card only (hide split 2.4G/5G main cards to prevent accidental misconfig)
      const primaryMlo =
        mloIfaces.find((s) => !isExtraNetwork(s)) ||
        ssids.find((s) => mloLive.ssid && s.ssid === mloLive.ssid && !isExtraNetwork(s)) ||
        ssids.find((s) => !isExtraNetwork(s)) ||
        null;

      extraSsids = ssids.filter((s) => {
        if (primaryMlo && s === primaryMlo) return false;
        if (isExtraNetwork(s)) return true;
        // Hide split-band primary entries that belong to the unified MLO network
        if (primaryMlo && s.ssid && primaryMlo.ssid && s.ssid === primaryMlo.ssid) return false;
        if (s.mld && primaryMlo?.mld && s.mld === primaryMlo.mld) return false;
        if (/^default_radio\d+$/i.test(String(s.name || ''))) return false;
        return true;
      });

      host.appendChild(
        renderPrimaryNetworkCard(ctx, {
          title: '2.4G / 5G 双频合一网络 (Wi-Fi 7 MLO)',
          bandKey: 'mlo',
          bandLabel: 'Wi-Fi 7 MLO',
          bandTone: 'info',
          item: primaryMlo,
          radioMap,
          mloOn: true,
          mloLive,
          totalCount: ssids.length,
          isReplay,
          onDone: loadAndRender,
        })
      );
    } else {
      // MLO off: symmetric 2-column 2.4G & 5G independent primary network cards
      const primary2g = ssids.find((s) => !isExtraNetwork(s) && detectBandKey(s, radioMap) === '2g') || null;
      const primary5g = ssids.find((s) => !isExtraNetwork(s) && detectBandKey(s, radioMap) === '5g') || null;
      extraSsids = ssids.filter((s) => s !== primary2g && s !== primary5g);

      host.appendChild(
        h(
          'div',
          { class: 'grid-2' },
          renderPrimaryNetworkCard(ctx, {
            title: '2.4 GHz 无线网络',
            bandKey: '2g',
            bandLabel: '2.4 GHz',
            bandTone: 'ok',
            item: primary2g,
            radioMap,
            mloOn: false,
            mloLive,
            totalCount: ssids.length,
            isReplay,
            onDone: loadAndRender,
          }),
          renderPrimaryNetworkCard(ctx, {
            title: '5 GHz 无线网络',
            bandKey: '5g',
            bandLabel: '5 GHz',
            bandTone: 'info',
            item: primary5g,
            radioMap,
            mloOn: false,
            mloLive,
            totalCount: ssids.length,
            isReplay,
            onDone: loadAndRender,
          })
        )
      );
    }

    const extraHead = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h('h3', null, `访客与附加网络 (${extraSsids.length})`),
      h(
        'div',
        { class: 'row' },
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
          '+ 新建附加网络 (SSID)'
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
                  onClick: () => openDeleteModal(ctx, r, ssids.length, radioMap, loadAndRender),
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
  }

  await loadAndRender();
  return wrap;
}
