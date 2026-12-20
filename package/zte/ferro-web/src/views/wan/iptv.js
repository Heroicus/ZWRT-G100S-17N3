// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 IPTV Dedicated Network & Authenticated PPPoE View

import { h, renderBadge, renderCard } from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const CARRIER_PRESETS = [
  { id: 'telecom', label: '电信 IPTV', desc: 'VLAN 45 / 组播 51 · IPoE 桥接（接机顶盒）', enabled: true, preset: 'ipoe_bridge', vlan_id: 45, mcast_vlan: 51, igmp_snooping: true, msd_enabled: false },
  { id: 'unicom', label: '联通 IPTV', desc: 'VLAN 3964 / 组播 4000 · IPoE 路由（单线复用）', enabled: true, preset: 'ipoe_route', vlan_id: 3964, mcast_vlan: 4000, igmp_snooping: true, msd_enabled: true },
  { id: 'mobile', label: '移动 IPTV', desc: 'VLAN 43 / 组播 4090 · IPoE 路由（单线复用）', enabled: true, preset: 'ipoe_route', vlan_id: 43, mcast_vlan: 4090, igmp_snooping: true, msd_enabled: true },
];

const MODES = [
  ['ipoe_bridge', 'IPoE 桥接模式 (接机顶盒)'],
  ['ipoe_route', 'IPoE 路由模式 (单线复用)'],
  ['ipoe_wan_only', '仅 WAN 侧组播转发'],
];

function normMac(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  return /^[0-9a-fA-F]{12}$/.test(s) ? s.toUpperCase().match(/.{2}/g).join(':') : s.replace(/-/g, ':').toUpperCase();
}

function validUnicastMac(mac) {
  if (!mac) return true;
  if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac)) return false;
  const hex = mac.replace(/:/g, '');
  return !/^0{12}$/.test(hex) && (parseInt(hex.slice(0, 2), 16) & 1) === 0;
}

function genLaaMac() {
  const bytes = new Uint8Array(6);
  if (globalThis.crypto?.getRandomValues) globalThis.crypto.getRandomValues(bytes);
  else for (let i = 0; i < 6; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  bytes[0] = (bytes[0] | 0x02) & 0xfe;
  return [...bytes].map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
}

export async function renderIptvTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const isReplay = ctx.api.isReplayMode();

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
    const enChk = h('input', { type: 'checkbox', checked: Boolean(iptv.enabled), disabled: isReplay });
    const presetSel = h('select', { class: 'select', disabled: isReplay },
      ...MODES.map(([v, l]) => h('option', { value: v, selected: initPreset === v }, l)));
    presetSel.value = initPreset;

    const vidIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 4094, value: String(iptv.vlan_id ?? 45), disabled: isReplay });
    vidIn.value = String(iptv.vlan_id ?? 45);
    const mvidIn = h('input', { class: 'input mono', type: 'number', min: 0, max: 4094, value: String(iptv.mcast_vlan ?? 51), disabled: isReplay });
    mvidIn.value = String(iptv.mcast_vlan ?? 51);
    const igmpChk = h('input', { type: 'checkbox', checked: Boolean(iptv.igmp_snooping ?? iptv.bridge_igmp_snooping), disabled: isReplay });
    const msdChk = h('input', { type: 'checkbox', checked: Boolean(iptv.msd_enabled), disabled: isReplay });

    // Authenticated IPTV PPPoE controls (masked password + anti-conflict LAA MAC)
    const pppoeEnChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(iptv.pppoe_enabled), disabled: isReplay, 'aria-label': '启用认证型 IPTV PPPoE 专网' });
    const pppoeUserIn = h('input', {
      class: 'input mono',
      value: iptv.pppoe_username || '',
      placeholder: '请输入运营商 IPTV 专网拨号账号',
      disabled: isReplay,
    });
    pppoeUserIn.value = iptv.pppoe_username || '';

    const hasPwd = Boolean(iptv.has_pppoe_password);
    let showPwd = false;
    const pppoePassIn = h('input', {
      class: 'input mono',
      type: 'password',
      style: { flex: '1', minWidth: '0' },
      placeholder: hasPwd ? '已设置（留空保持不变）' : '请输入 IPTV 专网拨号密码',
      disabled: isReplay,
    });
    const pwdTogBtn = h('button', {
      type: 'button',
      class: 'btn btn-sm',
      style: { height: '38px', flex: 'none' },
      disabled: isReplay,
      onClick: () => {
        showPwd = !showPwd;
        pppoePassIn.setAttribute('type', showPwd ? 'text' : 'password');
        pwdTogBtn.textContent = showPwd ? '隐藏' : '显示';
      },
    }, '显示');
    const clearPwdChk = h('input', { type: 'checkbox', disabled: isReplay });
    clearPwdChk.addEventListener('change', () => {
      if (clearPwdChk.checked) pppoePassIn.value = '';
      pppoePassIn.disabled = isReplay || clearPwdChk.checked;
    });

    const laaMacIn = h('input', {
      class: 'input mono',
      style: { flex: '1', minWidth: '0' },
      value: iptv.laa_mac || '',
      placeholder: '留空自动生成唯一 LAA MAC（如 02:xx:xx:xx:xx:xx）',
      disabled: isReplay,
    });
    laaMacIn.value = iptv.laa_mac || '';
    const genLaaBtn = h('button', {
      type: 'button',
      class: 'btn btn-sm',
      style: { height: '38px', whiteSpace: 'nowrap', flex: 'none' },
      disabled: isReplay,
      onClick: () => {
        laaMacIn.value = genLaaMac();
        ctx.store.toast(`已生成防冲突唯一 LAA MAC：${laaMacIn.value}`, 'info');
      },
    }, '生成 LAA MAC');

    const pppoeFields = h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, 'IPTV 拨号账号'), pppoeUserIn),
      h(
        'div',
        { class: 'field' },
        h('label', null, 'IPTV 拨号密码'),
        h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, pppoePassIn, pwdTogBtn),
        h(
          'div',
          { class: 'spread', style: { gap: '8px', marginTop: '2px' } },
          renderBadge(hasPwd ? 'ok' : 'muted', hasPwd ? '已设置' : '未设置'),
          hasPwd
            ? h('label', { style: { display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '12px', color: 'var(--muted)' } }, clearPwdChk, '清空已保存密码')
            : null
        )
      ),
      h(
        'div',
        { class: 'field' },
        h('label', null, '专用 LAA 本地 MAC（防冲突）'),
        h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, laaMacIn, genLaaBtn),
        h('small', { style: { fontSize: '12px', color: 'var(--muted)' } }, '避免与主宽带光口 MAC 冲突；留空由系统自动生成唯一本地管理 MAC')
      )
    );

    const syncPppoeBox = () => { pppoeFields.style.display = pppoeEnChk.checked ? '' : 'none'; };
    pppoeEnChk.addEventListener('change', syncPppoeBox);
    syncPppoeBox();

    const pppoeSection = h(
      'div',
      { class: 'stack', style: { gap: '12px', padding: '14px 16px', borderRadius: '14px', background: 'var(--soft)', border: '1px solid var(--line)' } },
      h(
        'label',
        { class: 'spread', style: { cursor: isReplay ? 'not-allowed' : 'pointer', gap: '12px' } },
        h(
          'div',
          null,
          h('div', { style: { fontWeight: 620 } }, '启用认证型 IPTV PPPoE 专网'),
          h('div', { style: { fontSize: '12px', color: 'var(--muted)' } }, '支持独立 PPPoE 认证账号与防冲突自动唯一 LAA MAC（绝不回显明文密码）')
        ),
        h('div', { class: 'row', style: { gap: '8px' } },
          iptv.pppoe_enabled ? renderBadge('info', 'PPPoE 认证已启用') : null,
          pppoeEnChk)
      ),
      pppoeFields
    );

    const presetHint = h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '点击运营商胶囊快捷填充常用参数，可按当地 OLT 下发 VLAN 微调后保存');
    const pillRefs = [];
    function syncActivePreset() {
      const curVid = Number(vidIn.value), curMvid = Number(mvidIn.value), curMode = presetSel.value;
      for (const { spec, btn } of pillRefs) {
        btn.className = `scenario-pill${curMode === spec.preset && curVid === spec.vlan_id && curMvid === spec.mcast_vlan ? ' active' : ''}`;
      }
    }

    for (const spec of CARRIER_PRESETS) {
      const btn = h('button', {
        type: 'button',
        class: 'scenario-pill',
        title: spec.desc,
        disabled: isReplay,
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
      }, spec.label);
      pillRefs.push({ spec, btn });
    }

    presetSel.addEventListener('change', syncActivePreset);
    vidIn.addEventListener('input', syncActivePreset);
    mvidIn.addEventListener('input', syncActivePreset);
    syncActivePreset();

    const presetBar = h('div', { class: 'scenario-bar' },
      h('div', { class: 'stack', style: { gap: '2px' } }, h('strong', { style: { fontSize: '13.5px', color: 'var(--ink)' } }, '运营商常见 IPTV 预设'), presetHint),
      h('div', { class: 'scenario-pills' }, ...pillRefs.map((p) => p.btn)));

    const saveBtn = h('button', { type: 'submit', class: 'btn btn-primary', disabled: isReplay }, '保存 IPTV 设置');
    const form = h(
      'form',
      {
        class: 'stack',
        onSubmit: async (ev) => {
          ev.preventDefault();
          const vlanId = Number(vidIn.value), mcastVlan = Number(mvidIn.value);
          if (!Number.isInteger(vlanId) || vlanId < 0 || vlanId > 4094) {
            ctx.store.toast('IPTV 业务 VLAN 必须为 0 到 4094 之间的整数', 'warn');
            return;
          }
          if (!Number.isInteger(mcastVlan) || mcastVlan < 0 || mcastVlan > 4094) {
            ctx.store.toast('组播 VLAN 必须为 0 到 4094 之间的整数', 'warn');
            return;
          }
          const pppoeOn = Boolean(pppoeEnChk.checked);
          const pppoeUser = pppoeUserIn.value.trim();
          if (pppoeOn && !pppoeUser) {
            ctx.store.toast('启用认证型 IPTV PPPoE 时必须填写拨号账号', 'warn');
            return;
          }
          const laaNorm = normMac(laaMacIn.value);
          if (laaNorm && !validUnicastMac(laaNorm)) {
            ctx.store.toast('专用 LAA MAC 格式无效，须为非零单播 MAC（如 02:11:22:33:44:55）', 'warn');
            return;
          }
          const payload = {
            enabled: Boolean(enChk.checked),
            preset: presetSel.value,
            vlan_id: vlanId,
            mcast_vlan: mcastVlan,
            igmp_snooping: Boolean(igmpChk.checked),
            msd_enabled: Boolean(msdChk.checked),
            pppoe_enabled: pppoeOn,
            pppoe_username: pppoeUser,
            laa_mac: laaNorm,
          };
          if (clearPwdChk.checked) payload.clear_pppoe_password = true;
          else if (pppoePassIn.value) payload.pppoe_password = pppoePassIn.value;

          saveBtn.disabled = true;
          try {
            await ctx.api.post('/api/v2/wan/iptv', payload);
            ctx.store.toast('IPTV 设置已保存', 'ok');
            await paint();
          } catch (err) {
            ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
            saveBtn.disabled = isReplay;
          }
        },
      },
      presetBar,
      h('label', { class: 'switch-row', style: { cursor: isReplay ? 'not-allowed' : 'pointer' } },
        h('div', null, h('div', { style: { fontWeight: 600 } }, '启用 IPTV 专网'), h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '支持组播硬件转发与单线复用')),
        enChk),
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', null, '接入模式'), presetSel),
        h('div', { class: 'field' }, h('label', null, 'IPTV 业务 VLAN'), vidIn),
        h('div', { class: 'field' }, h('label', null, '组播 VLAN'), mvidIn)),
      h('div', { class: 'grid-2' },
        h('label', { class: 'switch-row', style: { cursor: isReplay ? 'not-allowed' : 'pointer' } }, h('span', null, 'IGMP 组播侦听与硬件加速'), igmpChk),
        h('label', { class: 'switch-row', style: { cursor: isReplay ? 'not-allowed' : 'pointer' } }, h('span', null, '组播转单播 (udpxy / msd)'), msdChk)),
      pppoeSection,
      h('div', { class: 'spread' },
        renderBadge(
          iptv.l2_mcast_offload === true ? 'ok' : 'muted',
          iptv.l2_mcast_offload === true ? 'L2 组播硬解已就绪' : iptv.l2_mcast_offload === false ? '软件组播转发' : '组播加速未采集'
        ),
        saveBtn)
    );

    wrap.appendChild(
      renderCard(
        h('div', { class: 'spread', style: { width: '100%' } },
          h('h3', null, 'IPTV 专网配置'),
          h('div', { class: 'row' },
            isReplay ? renderBadge('warn', '只读回放') : null,
            renderBadge(iptv.enabled ? 'ok' : 'muted', iptv.enabled ? '已启用' : '未启用'),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => paint() }, '刷新'))),
        form
      )
    );
  }

  await paint();
  return wrap;
}
