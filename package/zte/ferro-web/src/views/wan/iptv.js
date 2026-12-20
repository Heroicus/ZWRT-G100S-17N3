// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 IPTV Dedicated Network View

import { h, renderBadge, renderCard } from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const CARRIER_PRESETS = [
  {
    id: 'telecom',
    label: '电信 IPTV',
    desc: 'VLAN 45 / 组播 51 · IPoE 桥接（接机顶盒）',
    enabled: true,
    preset: 'ipoe_bridge',
    vlan_id: 45,
    mcast_vlan: 51,
    igmp_snooping: true,
    msd_enabled: false,
  },
  {
    id: 'unicom',
    label: '联通 IPTV',
    desc: 'VLAN 3964 / 组播 4000 · IPoE 路由（单线复用）',
    enabled: true,
    preset: 'ipoe_route',
    vlan_id: 3964,
    mcast_vlan: 4000,
    igmp_snooping: true,
    msd_enabled: true,
  },
  {
    id: 'mobile',
    label: '移动 IPTV',
    desc: 'VLAN 43 / 组播 4090 · IPoE 路由（单线复用）',
    enabled: true,
    preset: 'ipoe_route',
    vlan_id: 43,
    mcast_vlan: 4090,
    igmp_snooping: true,
    msd_enabled: true,
  },
];

export async function renderIptvTab(ctx) {
  const wrap = h('div', { class: 'stack' });

  async function paint() {
    let iptv;
    try {
      iptv = await ctx.api.get('/api/v2/wan/iptv');
    } catch (err) {
      clearEl(wrap);
      wrap.appendChild(renderErrorBox('无法读取 IPTV 配置', err));
      return;
    }

    clearEl(wrap);

    const initPreset = iptv.preset || iptv.mode || 'ipoe_bridge';
    const enChk = h('input', { type: 'checkbox', checked: Boolean(iptv.enabled) });
    const presetSel = h(
      'select',
      { class: 'select' },
      ...[
        ['ipoe_bridge', 'IPoE 桥接模式 (接机顶盒)'],
        ['ipoe_route', 'IPoE 路由模式 (单线复用)'],
        ['ipoe_wan_only', '仅 WAN 侧组播转发'],
      ].map(([v, l]) => h('option', { value: v, selected: initPreset === v }, l))
    );
    presetSel.value = initPreset;

    const vidIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: 0,
      max: 4094,
      value: String(iptv.vlan_id ?? 45),
    });
    vidIn.value = String(iptv.vlan_id ?? 45);

    const mvidIn = h('input', {
      class: 'input mono',
      type: 'number',
      min: 0,
      max: 4094,
      value: String(iptv.mcast_vlan ?? 51),
    });
    mvidIn.value = String(iptv.mcast_vlan ?? 51);

    const igmpChk = h('input', { type: 'checkbox', checked: Boolean(iptv.igmp_snooping ?? iptv.bridge_igmp_snooping) });
    const msdChk = h('input', { type: 'checkbox', checked: Boolean(iptv.msd_enabled) });

    const presetHint = h(
      'span',
      { style: { fontSize: '12px', color: 'var(--muted)' } },
      '点击运营商胶囊快捷填充常用参数，可按当地 OLT 下发 VLAN 微调后保存'
    );

    const pillRefs = [];
    function syncActivePreset() {
      const curVid = Number(vidIn.value);
      const curMvid = Number(mvidIn.value);
      const curMode = presetSel.value;
      for (const { spec, btn } of pillRefs) {
        const matched = curMode === spec.preset && curVid === spec.vlan_id && curMvid === spec.mcast_vlan;
        btn.className = `scenario-pill${matched ? ' active' : ''}`;
      }
    }

    for (const spec of CARRIER_PRESETS) {
      const btn = h(
        'button',
        {
          type: 'button',
          class: 'scenario-pill',
          title: spec.desc,
          onClick: () => {
            enChk.checked = spec.enabled;
            presetSel.value = spec.preset;
            vidIn.value = String(spec.vlan_id);
            mvidIn.value = String(spec.mcast_vlan);
            igmpChk.checked = spec.igmp_snooping;
            msdChk.checked = spec.msd_enabled;
            presetHint.textContent = `已填充「${spec.label}」参考参数（${spec.desc}），点击下方保存生效`;
            syncActivePreset();
            ctx.store.toast(`已填充 ${spec.label} 预设参数`, 'info');
          },
        },
        spec.label
      );
      pillRefs.push({ spec, btn });
    }

    presetSel.addEventListener('change', syncActivePreset);
    vidIn.addEventListener('input', syncActivePreset);
    mvidIn.addEventListener('input', syncActivePreset);
    syncActivePreset();

    const presetBar = h(
      'div',
      { class: 'scenario-bar' },
      h(
        'div',
        { class: 'stack', style: { gap: '2px' } },
        h('strong', { style: { fontSize: '13.5px', color: 'var(--ink)' } }, '运营商常见 IPTV 预设'),
        presetHint
      ),
      h('div', { class: 'scenario-pills' }, ...pillRefs.map((p) => p.btn))
    );

    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, '保存 IPTV 设置');
    const form = h(
      'form',
      {
        class: 'stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          const vlanId = Number(vidIn.value);
          const mcastVlan = Number(mvidIn.value);
          if (!Number.isInteger(vlanId) || vlanId < 0 || vlanId > 4094) {
            ctx.store.toast('IPTV 业务 VLAN 必须为 0 到 4094 之间的整数', 'warn');
            return;
          }
          if (!Number.isInteger(mcastVlan) || mcastVlan < 0 || mcastVlan > 4094) {
            ctx.store.toast('组播 VLAN 必须为 0 到 4094 之间的整数', 'warn');
            return;
          }
          saveBtn.disabled = true;
          try {
            await ctx.api.post('/api/v2/wan/iptv', {
              enabled: enChk.checked,
              preset: presetSel.value,
              vlan_id: vlanId,
              mcast_vlan: mcastVlan,
              igmp_snooping: igmpChk.checked,
              msd_enabled: msdChk.checked,
            });
            ctx.store.toast('IPTV 设置已保存', 'ok');
            await paint();
          } catch (err) {
            ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
            saveBtn.disabled = false;
          }
        },
      },
      presetBar,
      h(
        'div',
        { class: 'switch-row' },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 600 } }, '启用 IPTV 专网'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '支持组播硬件转发与单线复用')
        ),
        enChk
      ),
      h(
        'div',
        { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', null, '接入模式'), presetSel),
        h('div', { class: 'field' }, h('label', null, 'IPTV 业务 VLAN'), vidIn),
        h('div', { class: 'field' }, h('label', null, '组播 VLAN'), mvidIn)
      ),
      h(
        'div',
        { class: 'grid-2' },
        h('div', { class: 'switch-row' }, h('span', null, 'IGMP 组播侦听与硬件加速'), igmpChk),
        h('div', { class: 'switch-row' }, h('span', null, '组播转单播 (udpxy / msd)'), msdChk)
      ),
      h(
        'div',
        { class: 'spread' },
        renderBadge(
          iptv.l2_mcast_offload === true ? 'ok' : 'muted',
          iptv.l2_mcast_offload === true ? 'L2 组播硬解已就绪' : iptv.l2_mcast_offload === false ? '软件组播转发' : '组播加速未采集'
        ),
        saveBtn
      )
    );

    wrap.appendChild(
      renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          h('h3', null, 'IPTV 专网配置'),
          h(
            'div',
            { class: 'row' },
            renderBadge(iptv.enabled ? 'ok' : 'muted', iptv.enabled ? '已启用' : '未启用'),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => paint() }, '刷新')
          )
        ),
        form
      )
    );
  }

  await paint();
  return wrap;
}
