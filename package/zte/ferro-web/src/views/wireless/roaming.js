// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Roaming View (802.11k/v/r) — Real Configuration & Sensitivity Presets

import { h, renderAlert, renderCard, renderStatTile } from '../../lib/ui-kit.js';

const PRESETS = [
  { id: 'aggressive', label: '激进切换 (-65 dBm)', rssi: -65, k: true, v: true, r: true, desc: '适合多节点大户型，优先切往近端强信号' },
  { id: 'balanced', label: '标准均衡 (-72 dBm)', rssi: -72, k: true, v: true, r: true, desc: '推荐默认，兼顾切换速度与连接稳定' },
  { id: 'conservative', label: '保守稳定 (-78 dBm)', rssi: -78, k: true, v: true, r: false, desc: '减少边缘频繁切换，兼容老旧智能家居设备' },
];

function clearEl(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

export async function renderRoamingTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);

  async function loadAndRender() {
    clearEl(host);
    let data;
    try {
      data = await ctx.api.get('/api/v2/wireless/roaming');
    } catch (err) {
      host.appendChild(renderAlert('danger', '无法读取无线漫游设置', String(err?.message || err)));
      return;
    }

    const rssiVal = Number(data.roam_rssi_threshold ?? -72);
    const activeProtos = [
      data.ieee80211k ? '802.11k' : null,
      data.ieee80211v ? '802.11v' : null,
      data.ieee80211r ? '802.11r' : null,
    ].filter(Boolean);

    host.appendChild(
      h(
        'div',
        { class: 'stat-grid' },
        renderStatTile('弱信号漫游引导', data.enabled ? '已开启' : '未开启', '多节点间平滑切换无线接入点', data.enabled ? 'ok' : 'neutral'),
        renderStatTile('协同协议', activeProtos.length ? activeProtos.join(' / ') : '未启用', '邻居发现、引导与快速密钥握手', activeProtos.length ? 'info' : 'neutral'),
        renderStatTile('漫游触发门限', `${Number.isFinite(rssiVal) ? rssiVal : -72} dBm`, '终端信号低于该值时触发漫游引导', 'info')
      )
    );

    const enChk = h('input', { type: 'checkbox', checked: Boolean(data.enabled) });
    const kChk = h('input', { type: 'checkbox', checked: Boolean(data.ieee80211k) });
    const vChk = h('input', { type: 'checkbox', checked: Boolean(data.ieee80211v) });
    const rChk = h('input', { type: 'checkbox', checked: Boolean(data.ieee80211r) });
    const initRssi = Number.isFinite(rssiVal) ? Math.min(-50, Math.max(-90, rssiVal)) : -72;

    const rssiIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: -90,
      max: -50,
      step: 1,
      value: String(initRssi),
    });
    const rssiRange = h('input', {
      type: 'range',
      min: -90,
      max: -50,
      step: 1,
      value: String(initRssi),
      style: { width: '100%', accentColor: 'var(--blue)' },
    });

    const presetHint = h('span', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '一键套用场景策略后点击保存即可生效');
    const pillNodes = [];

    function syncPresetPills() {
      const cur = Number(rssiIn.value);
      for (const { btn, preset } of pillNodes) {
        const hit = cur === preset.rssi && kChk.checked === preset.k && vChk.checked === preset.v && rChk.checked === preset.r;
        btn.className = `scenario-pill ${hit ? 'active' : ''}`.trim();
        if (hit) presetHint.textContent = preset.desc;
      }
    }

    rssiRange.addEventListener('input', () => {
      rssiIn.value = rssiRange.value;
      syncPresetPills();
    });
    rssiIn.addEventListener('input', () => {
      const n = Number(rssiIn.value);
      if (Number.isFinite(n) && n >= -90 && n <= -50) rssiRange.value = String(n);
      syncPresetPills();
    });

    const pillsWrap = h('div', { class: 'scenario-pills' });
    for (const preset of PRESETS) {
      const btn = h(
        'button',
        {
          type: 'button',
          class: 'scenario-pill',
          onClick: () => {
            enChk.checked = true;
            kChk.checked = preset.k;
            vChk.checked = preset.v;
            rChk.checked = preset.r;
            rssiIn.value = String(preset.rssi);
            rssiRange.value = String(preset.rssi);
            presetHint.textContent = preset.desc;
            syncPresetPills();
          },
        },
        preset.label
      );
      pillNodes.push({ btn, preset });
      pillsWrap.appendChild(btn);
    }
    syncPresetPills();

    host.appendChild(
      h(
        'div',
        { class: 'scenario-bar' },
        h('div', { class: 'row' }, h('strong', { style: { fontSize: '13.5px' } }, '漫游灵敏度预设'), pillsWrap),
        presetHint
      )
    );

    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存漫游设置');
    const form = h(
      'form',
      {
        class: 'stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          const num = Number(rssiIn.value);
          if (!Number.isFinite(num) || num < -90 || num > -50) {
            ctx.store.toast('弱信号触发阈值需在 -90 到 -50 dBm 之间', 'warn');
            return;
          }
          saveBtn.disabled = true;
          saveBtn.textContent = '保存中…';
          try {
            await ctx.api.post('/api/v2/wireless/roaming', {
              enabled: enChk.checked,
              ieee80211k: kChk.checked,
              ieee80211v: vChk.checked,
              ieee80211r: rChk.checked,
              roam_rssi_threshold: String(Math.round(num)),
            });
            ctx.store.toast('无缝漫游参数已保存生效', 'ok');
            await loadAndRender();
          } catch (err) {
            ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
            saveBtn.disabled = false;
            saveBtn.textContent = '保存漫游设置';
          }
        },
      },
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 600 } }, '启用弱信号自动漫游引导'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '配合多节点与双频 MLO 实现移动中无感切换')
        ),
        enChk
      ),
      h(
        'div',
        { class: 'grid-3' },
        h(
          'div',
          { class: 'switch-row' },
          h('div', null, h('div', { style: { fontWeight: 560 } }, '802.11k 邻居报告'), h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '主动下发周边节点列表')),
          kChk
        ),
        h(
          'div',
          { class: 'switch-row' },
          h('div', null, h('div', { style: { fontWeight: 560 } }, '802.11v 漫游引导'), h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '引导弱信号终端平滑切换')),
          vChk
        ),
        h(
          'div',
          { class: 'switch-row' },
          h('div', null, h('div', { style: { fontWeight: 560 } }, '802.11r 快速切换'), h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '缩短跨节点认证握手耗时')),
          rChk
        )
      ),
      h(
        'div',
        { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', null, '弱信号触发阈值 (dBm)'), rssiIn),
        h(
          'div',
          { class: 'field' },
          h('label', null, '微调滑块 (-90 保守 ← → -50 激进)'),
          rssiRange
        )
      ),
      h(
        'div',
        { class: 'spread' },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '重置刷新'),
        saveBtn
      )
    );

    host.appendChild(renderCard('无缝漫游参数', form));
  }

  await loadAndRender();
  return wrap;
}
