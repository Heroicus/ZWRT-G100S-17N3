// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Seamless Roaming & Band Steering View — Full Flat Dual-Panel Layout & MLO 802.11r Guard

import {
  h,
  clearEl,
  isUserBusyIn,
  renderAlert,
  renderBadge,
  renderCard,
  renderStatTile,
  renderSwitchRow,
} from '../../lib/ui-kit.js';

const PRESETS = [
  {
    id: 'conservative',
    label: '保守稳定',
    shortLabel: '保守稳定',
    rssi5g: -78,
    rssi2g: -82,
    k: true,
    v: true,
    r: false,
    desc: '放宽漫游触发门限，仅在信号较弱时温和引导切换，兼顾远端边缘与老旧终端稳定。',
  },
  {
    id: 'balanced',
    label: '标准均衡 · 推荐',
    shortLabel: '标准均衡',
    rssi5g: -72,
    rssi2g: -78,
    k: true,
    v: true,
    r: false,
    desc: '默认推荐方案，平衡漫游灵敏度与连接稳定，全面兼容 Wi-Fi 7 MLO 双频终端。',
  },
  {
    id: 'aggressive',
    label: '积极切频',
    shortLabel: '积极切频',
    rssi5g: -66,
    rssi2g: -72,
    k: true,
    v: true,
    r: false,
    desc: '更早触发跨节点切换与高速 5G 频段引导，适合多节点大户型或全屋光纤组网。',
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

  let unsubSse = null;
  if (typeof ctx?.sse?.onTopic === 'function') {
    wrap._handlesSse = true;
    unsubSse = ctx.sse.onTopic('roaming.delta', (payload) => {
      if (wrap.isConnected === false) { wrap._cleanup?.(); return; }
      if (isUserBusyIn(wrap, ctx)) return;
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/wireless/roaming', payload, 5000);
      }
      loadAndRender();
    });
  }
  wrap._cleanup = () => {
    if (typeof unsubSse === 'function') {
      try { unsubSse(); } catch (_) {}
      unsubSse = null;
    }
  };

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
    const summaryStrip = h('div', { class: 'flat-metrics-4 stat-grid air-preview' });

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
          h('div', { class: 'roam-ruler-scale mono t-micro t-muted' }, h('span', null, '-90 dBm 保守'), h('span', null, '-70 dBm 均衡'), h('span', null, '-50 dBm 积极'))
        ),
      };
    };
    const ruler5g = mkRuler(rssi5gInit);
    const ruler2g = mkRuler(rssi2gInit);

    function syncSummaryTiles(matched) {
      clearEl(summaryStrip);
      const isOn = Boolean(enChk.checked);
      const protos = [kChk.checked ? '802.11k' : null, vChk.checked ? '802.11v' : null, (!mloActive && rChk.checked) ? '802.11r' : null].filter(Boolean);
      const modeName = matched ? matched.shortLabel : '自定义策略';
      const c5 = clamp(rssi5gIn.value, -95, -40, rssi5gInit);
      const c2 = clamp(rssi2gIn.value, -95, -40, rssi2gInit);
      summaryStrip.appendChild(renderStatTile('漫游引导服务', isOn ? '开启' : '关闭', `所选档位：${modeName}`, isOn ? 'ok' : 'neutral'));
      summaryStrip.appendChild(renderStatTile('协同协议组合', protos.length ? protos.join(' / ') : '基础信号引导', mloActive ? 'Wi-Fi 7 MLO 兼容保护已生效' : '支持多节点与双频段无感切换', protos.length ? 'info' : 'neutral'));
      summaryStrip.appendChild(renderStatTile('5G 切换阈值', `${c5} dBm`, '低于该强度主动引导至更优节点或频段', 'info'));
      summaryStrip.appendChild(renderStatTile('2.4G 切换阈值', `${c2} dBm`, '远距边缘覆盖门限，防止弱信号粘滞', 'ok'));
    }

    function syncPresetState() {
      const c5 = Number(rssi5gIn.value);
      const c2 = Number(rssi2gIn.value);
      ruler5g.sync(c5);
      ruler2g.sync(c2);
      let matched = null;
      for (const { btn, preset } of pillNodes) {
        const hit = c5 === preset.rssi5g && c2 === preset.rssi2g && kChk.checked === preset.k && vChk.checked === preset.v && rChk.checked === preset.r;
        btn.setAttribute('aria-pressed', String(hit));
        btn.className = `scenario-pill ${hit ? 'active' : ''}`.trim();
        if (hit) matched = preset;
      }
      selectedProfile = matched ? matched.id : 'custom';
      presetDesc.textContent = matched ? matched.desc : '当前为自定义漫游门限与协议组合，点击「保存漫游设置」立即生效。';
      syncSummaryTiles(matched);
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
    enChk.addEventListener('change', () => {
      localDirty = true;
      enLabel.textContent = enChk.checked ? '已开启' : '未开启';
      syncPresetState();
    });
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
        class: 'stack air-desk',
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
      h('div', { class: 'air-summary' },
        h('div', { class: 'spread' }, h('strong', { class: 'sub-head' }, '策略预览'),
          h('span', { class: 't-caption t-muted' }, '随选择更新 · 保存后生效')),
        summaryStrip),
      mloActive
        ? renderAlert('info', 'Wi-Fi 7 MLO 双频漫游保护已生效', '当前无线网络已开启 Wi-Fi 7 MLO 双频合一，系统自动保持 802.11k 邻居发现与 802.11v 平滑漫游引导，并锁定关闭互斥的 802.11r。')
        : null,
      h(
        'div',
        { class: 'scenario-bar' },
        h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '10px', width: '100%' } }, h('strong', { class: 'sub-head' }, '漫游灵敏度预设'), pillsWrap),
        presetDesc
      ),
      h(
        'div',
        { class: 'dual-panel-grid rf-dual-grid' },
        h(
          'div',
          { class: 'stack' },
          h(
            'div',
            { class: 'rf-band-col' },
            h('div', { class: 'rf-band-head' }, h('strong', { class: 'sub-head' }, '5 GHz 弱信号切换门限'), renderBadge('info', '高速主频段')),
            ruler5g.el,
            h('div', { class: 'grid-2', style: { alignItems: 'end' } },
              h('div', { class: 'field' }, h('label', null, '触发门限 (dBm)'), rssi5gIn),
              h('div', { class: 'field' }, h('label', null, '滑动微调 (-90 ← → -50)'), rssi5gRange))
          ),
          h(
            'div',
            { class: 'rf-band-col' },
            h('div', { class: 'rf-band-head' }, h('strong', { class: 'sub-head' }, '2.4 GHz 弱信号切换门限'), renderBadge('ok', '广覆盖频段')),
            ruler2g.el,
            h('div', { class: 'grid-2', style: { alignItems: 'end' } },
              h('div', { class: 'field' }, h('label', null, '触发门限 (dBm)'), rssi2gIn),
              h('div', { class: 'field' }, h('label', null, '滑动微调 (-90 ← → -50)'), rssi2gRange))
          )
        ),
        h(
          'div',
          { class: 'rf-band-col' },
          h(
            'div',
            { class: 'rf-band-head' },
            h('strong', { class: 'sub-head' }, '漫游协同协议与引导策略'),
            mloActive ? renderBadge('info', 'MLO 协同已激活') : renderBadge('ok', '全量平铺配置')
          ),
          renderSwitchRow('802.11k 邻居信道报告', '向终端主动下发周边可用节点与频段列表，大幅缩短漫游扫描耗时', kChk),
          renderSwitchRow('802.11v 智能漫游引导', '当终端信号低于左侧门限时，主动建议终端平滑切换至更优节点或频段', vChk),
          renderSwitchRow(
            h('span', { class: 'row', style: { gap: '8px' } },
              h('span', null, '802.11r 快速漫游切换'),
              mloActive ? renderBadge('warn', 'MLO 开启时自动锁定关闭') : renderBadge('muted', '默认关闭以兼容 MLO')),
            mloActive
              ? 'Wi-Fi 7 MLO 多链路机制已内置跨频段无损切换，无需开启 802.11r。'
              : '缩短跨节点重认证时间；开启 MLO 双频合一时将自动关闭以保障兼容性。',
            rChk
          ),
          fdbChk ? renderSwitchRow('跨节点转发表即时刷新', '终端漫游至新节点后立即更新二层转发表，避免切换瞬间丢包', fdbChk) : null,
          autoDisChk ? renderSwitchRow('极弱信号粘滞终端主动重连', '终端长期滞留极弱信号且忽略切换建议时，温和触发重新选优关联', autoDisChk) : null,
          localChk ? renderSwitchRow('单路由双频协同引导', '无子节点时也在本机 5 GHz 与 2.4 GHz 频段之间智能引导切换', localChk) : null,
          h(
            'div',
            { class: 'soft-panel stack', style: { marginTop: 'auto' } },
            h('div', { class: 'spread' },
              h('strong', { class: 't-caption' }, '覆盖与组网联动'),
              ctx.store?.navigate
                ? h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wireless/mesh') }, '查看 Mesh 节点拓扑 →')
                : null),
            h('div', { class: 'hint' }, '调整门限后，可在 Mesh 拓扑查看各节点的终端关联情况。')
          )
        )
      ),
      h(
        'div',
        { class: 'spread air-save', style: { flexWrap: 'wrap', gap: '10px' } },
        h('span', { class: 'hint' }, isReplay ? '当前处于只读回放模式' : '支持与主网关、有线子路由及 FTTR 从光猫统一漫游协同'),
        h('div', { class: 'row', style: { gap: '8px' } },
          h('button', { type: 'button', class: 'btn', disabled: isReplay, onClick: loadAndRender }, '恢复已存配置'),
          saveBtn)
      )
    );

    const head = h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      h('div', { class: 'row', style: { gap: '10px' } }, h('h3', null, '无缝漫游与双频引导'), statusBadge),
      h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: isReplay ? 'not-allowed' : 'pointer' } }, enLabel, enChk)
    );

    host.appendChild(renderCard(head, form));
  }

  await loadAndRender();
  return wrap;
}
