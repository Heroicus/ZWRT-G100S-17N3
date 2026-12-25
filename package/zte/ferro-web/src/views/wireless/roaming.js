// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 Seamless Roaming View — Real zte_roam / usteer Controls + Wi-Fi 7 MLO 802.11r Guard

import {
  h,
  clearEl,
  renderAlert,
  renderBadge,
  renderCard,
  renderSwitchRow,
} from '../../lib/ui-kit.js';

const PRESETS = [
  {
    id: 'conservative',
    label: '保守稳定',
    rssi5g: -78,
    rssi2g: -82,
    k: true,
    v: true,
    r: false,
    desc: '放宽漫游触发门限，仅在信号较弱时温和引导，兼顾老旧终端稳定。',
  },
  {
    id: 'balanced',
    label: '标准均衡 · 推荐',
    rssi5g: -72,
    rssi2g: -78,
    k: true,
    v: true,
    r: false,
    desc: '默认推荐，平衡漫游灵敏度与连接稳定，全面兼容 Wi-Fi 7 MLO 终端。',
  },
  {
    id: 'aggressive',
    label: '积极切频',
    rssi5g: -66,
    rssi2g: -72,
    k: true,
    v: true,
    r: false,
    desc: '更早触发跨节点切换与高速频段引导，适合多节点大户型或 FTTR 全光覆盖。',
  },
];

const clamp = (v, lo, hi, fb) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : fb;
};
const dot = (tone) => h('span', { class: `status-dot ${tone ? `is-${tone}` : ''}`.trim() });

export async function renderRoamingTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const host = h('div', { class: 'stack' });
  wrap.appendChild(host);
  let localDirty = false;
  let busyOps = 0;
  wrap._sseBusy = () => localDirty || busyOps > 0;

  async function loadAndRender() {
    localDirty = false;
    clearEl(host);
    const [roamRes, radioRes] = await Promise.allSettled([
      ctx.api.get('/api/wireless/roaming'),
      ctx.api.get('/api/wireless/radios'),
    ]);

    if (roamRes.status === 'rejected') {
      const err = roamRes.reason;
      host.appendChild(
        renderAlert(
          'danger',
          '无法读取无缝漫游设置',
          h(
            'div',
            { class: 'spread', style: { gap: '10px', flexWrap: 'wrap', marginTop: '6px' } },
            h('span', null, String(err?.message || err)),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '重试')
          )
        )
      );
      return;
    }

    const data = roamRes.value || {};
    const radioData = radioRes.status === 'fulfilled' ? radioRes.value || {} : null;
    const mloLive = radioData?.wifi7_live?.mlo || {};
    const mloActive = Boolean(
      data.mlo_active || mloLive.active || mloLive.configured || mloLive.managed || radioData?.mlo_enabled
    );
    const isReplay = Boolean(
      ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay'
    );

    const enabledInit = Boolean(data.enabled);
    const rssi5gInit = clamp(data.roam_rssi_5g ?? data.roam_rssi_threshold, -95, -40, -72);
    const rssi2gInit = clamp(data.roam_rssi_2g, -95, -40, -78);
    const kInit = data.ieee80211k !== undefined ? Boolean(data.ieee80211k) : true;
    const vInit =
      data.bss_transition !== undefined
        ? Boolean(data.bss_transition)
        : data.ieee80211v !== undefined
          ? Boolean(data.ieee80211v)
          : true;
    const rInit = mloActive ? false : Boolean(data.ieee80211r);
    const roam11rModeInit = String(data.roam_11r_mode || '').trim().toLowerCase();

    // Only surface optional daemon flags when backend actually returns them (no silent-revert controls)
    const hasFdb = Object.prototype.hasOwnProperty.call(data, 'fdb_evict_enabled');
    const hasAutoDis = Object.prototype.hasOwnProperty.call(data, 'auto_disassoc_imminent');
    const hasLocal = Object.prototype.hasOwnProperty.call(data, 'local_mode');

    const enChk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: enabledInit,
      disabled: isReplay,
      'aria-label': '启用无缝漫游引导',
    });
    const kChk = h('input', { type: 'checkbox', checked: kInit, disabled: isReplay });
    const vChk = h('input', { type: 'checkbox', checked: vInit, disabled: isReplay });
    const rChk = h('input', { type: 'checkbox', checked: rInit, disabled: isReplay || mloActive });
    const fdbChk = hasFdb ? h('input', { type: 'checkbox', checked: Boolean(data.fdb_evict_enabled), disabled: isReplay }) : null;
    const autoDisChk = hasAutoDis ? h('input', { type: 'checkbox', checked: Boolean(data.auto_disassoc_imminent), disabled: isReplay }) : null;
    const localChk = hasLocal ? h('input', { type: 'checkbox', checked: Boolean(data.local_mode), disabled: isReplay }) : null;

    const rssi5gIn = h('input', { class: 'input mono', type: 'number', min: -95, max: -40, step: 1, disabled: isReplay, value: String(rssi5gInit) });
    const rssi5gRange = h('input', { type: 'range', min: -90, max: -50, step: 1, disabled: isReplay, value: String(clamp(rssi5gInit, -90, -50, -72)), style: { width: '100%', accentColor: 'var(--blue)' } });
    const rssi2gIn = h('input', { class: 'input mono', type: 'number', min: -95, max: -40, step: 1, disabled: isReplay, value: String(rssi2gInit) });
    const rssi2gRange = h('input', { type: 'range', min: -90, max: -50, step: 1, disabled: isReplay, value: String(clamp(rssi2gInit, -90, -50, -78)), style: { width: '100%', accentColor: 'var(--blue)' } });

    let selectedProfile =
      PRESETS.find((p) => p.id === data.profile)?.id ||
      PRESETS.find((p) => p.rssi5g === rssi5gInit && p.rssi2g === rssi2gInit)?.id ||
      'custom';

    const presetDesc = h('div', { class: 'hint' });
    const pillNodes = [];

    const mkRuler = (initVal) => {
      const fill = h('i', { class: 'roam-ruler-fill' });
      const pin = h('i', { class: 'roam-ruler-pin' });
      const sync = (v) => {
        const clamped = clamp(v, -90, -50, -72);
        const pct = ((clamped - -90) / 40) * 100;
        fill.style.width = `${pct.toFixed(1)}%`;
        pin.style.left = `${pct.toFixed(1)}%`;
      };
      sync(initVal);
      return {
        sync,
        el: h('div', { class: 'roam-ruler' },
          h('div', { class: 'roam-ruler-track' }, fill, pin),
          h('div', { class: 'roam-ruler-scale mono t-micro t-muted' }, h('span', null, '-90 保守'), h('span', null, '-70 均衡'), h('span', null, '-50 积极'))
        ),
      };
    };
    const ruler5g = mkRuler(rssi5gInit);
    const ruler2g = mkRuler(rssi2gInit);

    function syncPresetState() {
      const c5 = Number(rssi5gIn.value);
      const c2 = Number(rssi2gIn.value);
      ruler5g.sync(c5);
      ruler2g.sync(c2);
      let matched = null;
      for (const { btn, preset } of pillNodes) {
        const hit = c5 === preset.rssi5g && c2 === preset.rssi2g && kChk.checked === preset.k && vChk.checked === preset.v && rChk.checked === preset.r;
        btn.className = `scenario-pill ${hit ? 'active' : ''}`.trim();
        if (hit) matched = preset;
      }
      selectedProfile = matched ? matched.id : 'custom';
      presetDesc.textContent = matched ? matched.desc : '当前为自定义门限参数（点击保存生效，默认保持 MLO 兼容）。';
    }

    const bindRange = (numIn, rngIn) => {
      rngIn.addEventListener('input', () => { numIn.value = rngIn.value; syncPresetState(); });
      numIn.addEventListener('input', () => {
        const n = Number(numIn.value);
        if (Number.isFinite(n) && n >= -90 && n <= -50) rngIn.value = String(Math.round(n));
        syncPresetState();
      });
    };
    bindRange(rssi5gIn, rssi5gRange);
    bindRange(rssi2gIn, rssi2gRange);
    for (const el of [kChk, vChk, rChk]) el.addEventListener('change', syncPresetState);

    const pillsWrap = h('div', { class: 'scenario-pills' });
    for (const preset of PRESETS) {
      const btn = h(
        'button',
        {
          type: 'button',
          class: 'scenario-pill',
          disabled: isReplay,
          onClick: () => {
            enChk.checked = true;
            if (enLabel) enLabel.textContent = '已开启';
            kChk.checked = preset.k;
            vChk.checked = preset.v;
            rChk.checked = mloActive ? false : preset.r;
            rssi5gIn.value = String(preset.rssi5g);
            rssi5gRange.value = String(preset.rssi5g);
            rssi2gIn.value = String(preset.rssi2g);
            rssi2gRange.value = String(preset.rssi2g);
            localDirty = true;
            syncPresetState();
          },
        },
        preset.label
      );
      pillNodes.push({ btn, preset });
      pillsWrap.appendChild(btn);
    }

    const enLabel = h('span', null, enabledInit ? '已开启' : '未开启');
    enChk.addEventListener('change', () => { localDirty = true; enLabel.textContent = enChk.checked ? '已开启' : '未开启'; });
    syncPresetState();

    const activeProtos = [kInit ? '802.11k' : null, vInit ? '802.11v' : null, rInit ? '802.11r' : null].filter(Boolean);
    const statusBadge = renderBadge(
      enabledInit ? 'ok' : 'muted',
      h('span', { class: 'row', style: { gap: '6px' } }, dot(enabledInit ? 'ok' : ''), enabledInit ? `已启用 · ${activeProtos.join(' / ') || '基础引导'}` : '未启用')
    );

    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: isReplay }, '保存漫游设置');
    const form = h(
      'form',
      {
        class: 'stack',
        onInput: () => { localDirty = true; },
        onChange: () => { localDirty = true; },
        onSubmit: async (ev) => {
          ev.preventDefault();
          const n5 = Number(rssi5gIn.value);
          const n2 = Number(rssi2gIn.value);
          if (!Number.isFinite(n5) || n5 < -95 || n5 > -40) return ctx.store.toast('5 GHz 漫游阈值需在 -95 到 -40 dBm 之间', 'warn');
          if (!Number.isFinite(n2) || n2 < -95 || n2 > -40) return ctx.store.toast('2.4 GHz 漫游阈值需在 -95 到 -40 dBm 之间', 'warn');

          const body = {
            enabled: enChk.checked,
            profile: selectedProfile === 'custom' ? (data.profile || 'balanced') : selectedProfile,
            ieee80211k: kChk.checked,
            bss_transition: vChk.checked,
            roam_rssi_5g: Math.round(n5),
            roam_rssi_2g: Math.round(n2),
            roam_rssi_threshold: String(Math.round(n5)),
          };
          if (mloActive) {
            body.ieee80211r = false;
          } else if (roam11rModeInit === 'auto' && rChk.checked === rInit) {
            body.roam_11r_mode = 'auto';
          } else {
            body.ieee80211r = rChk.checked;
          }
          if (fdbChk) body.fdb_evict_enabled = fdbChk.checked;
          if (autoDisChk) body.auto_disassoc_imminent = autoDisChk.checked;
          if (localChk) body.local_mode = localChk.checked;

          saveBtn.disabled = true;
          saveBtn.textContent = '应用中…';
          busyOps += 1;
          try {
            const res = await ctx.api.post('/api/wireless/roaming', body, { timeoutMs: 60000 });
            if (res?.ok === false) throw new Error(res?.message || res?.error || '后端未确认保存');
            localDirty = false;
            ctx.store.toast('无缝漫游策略已保存并生效', 'ok');
            await loadAndRender();
          } catch (err) {
            ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
            saveBtn.disabled = isReplay;
            saveBtn.textContent = '保存漫游设置';
          } finally {
            busyOps = Math.max(0, busyOps - 1);
          }
        },
      },
      mloActive
        ? renderAlert('info', '已启用 Wi-Fi 7 MLO 兼容保护', '当前主路由开启了 Wi-Fi 7 MLO 双频融合，802.11r 快速切换已自动锁定关闭；802.11k 与 802.11v (BSS Transition) 正常运行。')
        : null,
      h(
        'div',
        { class: 'scenario-bar' },
        h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', width: '100%' } }, h('strong', { class: 'sub-head' }, '场景策略预设'), pillsWrap),
        presetDesc
      ),
      h(
        'div',
        { class: 'rf-dual-grid' },
        h(
          'div',
          { class: 'rf-band-col' },
          h('div', { class: 'rf-band-head' }, h('strong', { class: 'sub-head' }, '5 GHz 弱信号切换门限'), renderBadge('info', '主频段优先')),
          ruler5g.el,
          h('div', { class: 'field' }, h('label', null, '触发门限 (dBm · 低于该值引导漫游)'), rssi5gIn),
          h('div', { class: 'field' }, h('label', null, '微调 (-90 保守 ← → -50 积极)'), rssi5gRange)
        ),
        h(
          'div',
          { class: 'rf-band-col' },
          h('div', { class: 'rf-band-head' }, h('strong', { class: 'sub-head' }, '2.4 GHz 弱信号切换门限'), renderBadge('ok', '边缘漫游')),
          ruler2g.el,
          h('div', { class: 'field' }, h('label', null, '触发门限 (dBm · 低于该值引导漫游)'), rssi2gIn),
          h('div', { class: 'field' }, h('label', null, '微调 (-90 保守 ← → -50 积极)'), rssi2gRange)
        )
      ),
      h(
        'details',
        { class: 'details-card' },
        h(
          'summary',
          null,
          h('span', { class: 'row', style: { gap: '8px' } }, h('span', null, '高级漫游协议与兼容控制'), mloActive ? renderBadge('info', 'MLO 已开启，802.11r 自动锁定关闭') : null)
        ),
        h(
          'div',
          { class: 'details-body' },
          renderSwitchRow('802.11k 邻居报告', '向终端主动下发周边节点与频段列表，减少扫描耗时', kChk),
          renderSwitchRow('802.11v 漫游引导 (BSS Transition)', '通过标准 bss_transition 建议弱信号终端平滑迁移至信号更佳节点', vChk),
          renderSwitchRow(
            h('span', { class: 'row', style: { gap: '8px' } }, h('span', null, '802.11r 快速切换'), mloActive ? renderBadge('warn', 'MLO 已开启，802.11r 自动锁定关闭') : renderBadge('muted', '默认关闭以兼容 MLO')),
            mloActive ? 'Wi-Fi 7 MLO 协议与 802.11r 快速切换互斥，已自动锁定关闭。' : '缩短跨节点认证耗时；开启后将与 Wi-Fi 7 MLO 冲突（开启 MLO 时会自动关闭）。',
            rChk
          ),
          fdbChk ? renderSwitchRow('跨节点转发表清理', '终端切换节点后立即清理旧转发表项，避免短暂丢包', fdbChk) : null,
          autoDisChk ? renderSwitchRow('弱信号自动升级 BTM 强切', '终端长期粘滞极弱信号且忽略建议时触发温和重连', autoDisChk) : null,
          localChk ? renderSwitchRow('仅本机双频引导 (单路由模式)', '无 Mesh / FTTR 子节点时仅在本机 2.4G 与 5G 间协同', localChk) : null
        )
      ),
      h(
        'div',
        { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
        h('span', { class: 'hint' }, '协同驱动：zte_roam / usteer · 门限变更不影响正在进行的连接'),
        h('div', { class: 'row', style: { gap: '8px' } }, h('button', { type: 'button', class: 'btn btn-sm', onClick: loadAndRender }, '放弃修改'), saveBtn)
      )
    );

    const head = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h('div', { class: 'row', style: { gap: '10px' } }, h('h3', null, '无缝漫游与频段引导'), statusBadge),
      h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: isReplay ? 'not-allowed' : 'pointer' } }, enLabel, enChk)
    );

    host.appendChild(renderCard(head, form));
  }

  await loadAndRender();
  return wrap;
}
