// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 IPTV Dedicated Network View

import {
  h, renderAlert, renderBadge, renderButton, renderCard, renderField, renderSelect, renderSwitchRow,
} from '../../lib/ui-kit.js';
import {
  WAN_WRITE_TIMEOUT_MS, clearEl, mkHead, mkIn, mkSecret, normMac, parseList, renderErrorBox, validUnicastMac,
} from './common.js';

const PRESETS = [
  { label: '中国电信', desc: 'VLAN 45 / 组播 51 · 二层桥接', preset: 'ipoe_bridge', vlan_id: 45, mcast_vlan: 51, igmp: true, msd: false, omc: false },
  { label: '中国联通', desc: 'VLAN 3964 / 组播 4000 · 路由单线复用', preset: 'ipoe_route', vlan_id: 3964, mcast_vlan: 4000, igmp: true, msd: true, omc: true },
  { label: '中国移动', desc: 'VLAN 43 / 组播 4090 · 路由单线复用', preset: 'ipoe_route', vlan_id: 43, mcast_vlan: 4090, igmp: true, msd: true, omc: true },
];

const MODES = [
  ['ipoe_bridge', 'IPoE 二层桥接（专口直连机顶盒）'],
  ['ipoe_route', 'IPoE 路由专网（单线复用 / 独立子网）'],
  ['ipoe_wan_only', '仅 WAN 侧接入（配合组播代理）'],
];

const DSA_RESERVED = new Set([59, 60, 61, 62]);
const DEF_PORTS = ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'];

function genLaaMac() {
  const b = new Uint8Array(6);
  if (globalThis.crypto?.getRandomValues) globalThis.crypto.getRandomValues(b);
  else for (let i = 0; i < 6; i += 1) b[i] = Math.floor(Math.random() * 256);
  b[0] = (b[0] | 0x02) & 0xfe;
  return [...b].map((x) => x.toString(16).padStart(2, '0').toUpperCase()).join(':');
}

export async function renderIptvTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const dis = ctx.api.isReplayMode();

  async function paint() {
    const [iptvRes, modeRes] = await Promise.allSettled([ctx.api.get('/api/wan/iptv'), ctx.api.get('/api/wan/mode')]);
    if (iptvRes.status === 'rejected') {
      clearEl(wrap);
      wrap.appendChild(renderErrorBox('无法读取 IPTV 专网配置', iptvRes.reason, paint));
      return;
    }
    const iptv = iptvRes.value || {};
    const wm = modeRes.status === 'fulfilled' ? modeRes.value : null;
    clearEl(wrap);

    const rawP = String(iptv.preset || iptv.mode || 'ipoe_bridge');
    const initMode = MODES.some(([k]) => k === rawP) ? rawP : 'ipoe_route';
    const initPppoe = Boolean(iptv.pppoe_enabled) || rawP === 'pppoe_auth' || iptv.auth_type === 'pppoe';
    const avail = (Array.isArray(iptv.available_ports) && iptv.available_ports.length
      ? iptv.available_ports : (Array.isArray(wm?.available_ports) && wm.available_ports.length ? wm.available_ports : DEF_PORTS))
      .map((p) => String(p).toLowerCase());
    const brPort = wm?.mode === 'bridge' ? String(wm.bridge_port || '').toLowerCase() : '';
    const selPorts = new Set(parseList(iptv.lan_ports ?? iptv.bound_ports).map((p) => p.toLowerCase()).filter((p) => avail.includes(p)));

    const enChk = h('input', { type: 'checkbox', checked: Boolean(iptv.enabled), disabled: dis });
    const modeSel = renderSelect(MODES, initMode, { disabled: dis });
    const vidIn = mkIn(iptv.vlan_id || 45, '1–4094，如 45', dis, { type: 'number', min: 1, max: 4094 });
    const mvidIn = mkIn(Number(iptv.mcast_vlan || 0) > 0 ? iptv.mcast_vlan : '', '留空与业务 VLAN 共用', dis, { type: 'number', min: 0, max: 4094 });
    const igmpChk = h('input', { type: 'checkbox', checked: Boolean(iptv.igmp_snooping ?? iptv.bridge_igmp_snooping), disabled: dis });
    const msdChk = h('input', { type: 'checkbox', checked: Boolean(iptv.msd_enabled), disabled: dis });
    const omcChk = h('input', { type: 'checkbox', checked: Boolean(iptv.omcproxy_enabled), disabled: dis });

    const pppoeChk = h('input', { type: 'checkbox', checked: initPppoe, disabled: dis });
    const pppoeUser = mkIn(iptv.pppoe_username || iptv.pppoe_user || '', 'IPTV 专网账号', dis);
    const pppoePass = mkSecret(Boolean(iptv.has_pppoe_password), 'IPTV 专网密码', dis);
    const laaIn = mkIn(iptv.laa_mac || iptv.macaddr || '', iptv.suggested_laa_mac ? `默认 ${iptv.suggested_laa_mac}` : '留空自动派生', dis, { style: { flex: '1', minWidth: '0' } });
    const pppoeBox = h('div', { class: 'form-grid' },
      renderField('IPTV 专网账号', pppoeUser),
      renderField('IPTV 专网密码', pppoePass.node),
      renderField('专用防冲突 MAC', h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, laaIn,
        renderButton('随机', 'btn-sm', () => { laaIn.value = genLaaMac(); }, { disabled: dis, style: { height: '38px' } })), '避免与宽带主线冲突'));
    const syncPppoe = () => { pppoeBox.style.display = pppoeChk.checked ? '' : 'none'; };
    pppoeChk.addEventListener('change', syncPppoe);
    syncPppoe();

    const portHost = h('div', { class: 'stack', style: { gap: '8px' } });
    const portGrid = h('div', { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(112px, 1fr))', gap: '8px' } });
    const portHint = h('div', { class: 'hint' });

    function drawPorts() {
      clearEl(portGrid);
      const m = modeSel.value;
      const show = m === 'ipoe_bridge' || m === 'ipoe_route';
      portHost.style.display = show ? '' : 'none';
      if (!show) return;
      const usable = avail.filter((p) => p !== brPort).length;
      for (const p of avail) {
        const usedBr = p === brPort;
        const on = !usedBr && selPorts.has(p);
        const lock = !on && selPorts.size + 1 >= usable;
        portGrid.appendChild(h('button', {
          type: 'button', class: `forge-opt${on ? ' is-on' : ''}`, disabled: dis || usedBr || lock, 'aria-pressed': String(on),
          onClick: () => {
            if (selPorts.has(p)) selPorts.delete(p);
            else if (selPorts.size + 1 >= usable) { ctx.store.toast('防锁死：至少保留 1 个 LAN 管理口', 'warn'); return; }
            else selPorts.add(p);
            drawPorts();
          },
        },
        h('div', { class: 'spread', style: { width: '100%' } },
          h('strong', { class: 'mono', style: { fontSize: '13.5px' } }, p.toUpperCase()),
          on ? renderBadge('info', 'IPTV') : usedBr ? renderBadge('warn', '桥接') : renderBadge('muted', 'LAN')),
        h('span', { class: 'hint' }, usedBr ? '光猫桥接口' : on ? '已绑机顶盒' : lock ? '保留管理口' : (p === 'lan1' ? '2.5G 可选' : '千兆可选'))));
      }
      if (m === 'ipoe_bridge' && selPorts.size === 0) {
        portHint.textContent = '二层桥接须至少绑定 1 个物理口（自动保留 1 个 LAN 管理口）。';
        portHint.style.color = 'var(--amber)';
      } else {
        portHint.textContent = selPorts.size ? `已绑定 ${[...selPorts].map((x) => x.toUpperCase()).join('、')}，停用后自动归还局域网。` : '路由模式不选口时仅通过单播/组播代理观看。';
        portHint.style.color = 'var(--muted)';
      }
    }
    portHost.appendChild(h('div', { class: 'field' }, h('label', null, '绑定机顶盒物理网口'), portGrid, portHint));

    const presetHint = h('span', { class: 'hint' }, '快捷填充运营商参考值，请核对 VLAN 与端口后保存');
    const pills = PRESETS.map((sp) => {
      const btn = h('button', {
        type: 'button', class: 'scenario-pill', title: sp.desc, disabled: dis,
        onClick: () => {
          modeSel.value = sp.preset; vidIn.value = String(sp.vlan_id); mvidIn.value = String(sp.mcast_vlan);
          igmpChk.checked = sp.igmp; msdChk.checked = sp.msd; omcChk.checked = sp.omc;
          if (sp.preset === 'ipoe_bridge' && selPorts.size === 0) {
            const c = avail.find((p) => p !== brPort && p !== 'lan1') || avail.find((p) => p !== brPort);
            if (c && avail.filter((p) => p !== brPort).length > 1) selPorts.add(c);
          }
          presetHint.textContent = `已填充「${sp.label}」（${sp.desc}），核对后请保存`;
          drawPorts(); syncPills();
        },
      }, sp.label);
      return { sp, btn };
    });
    const syncPills = () => {
      const v = Number(vidIn.value), mv = Number(mvidIn.value || 0), m = modeSel.value;
      for (const { sp, btn } of pills) btn.className = `scenario-pill${m === sp.preset && v === sp.vlan_id && mv === sp.mcast_vlan ? ' active' : ''}`;
    };
    modeSel.addEventListener('change', () => { drawPorts(); syncPills(); });
    vidIn.addEventListener('input', syncPills);
    mvidIn.addEventListener('input', syncPills);
    drawPorts(); syncPills();

    const errHost = h('div', null);
    const saveBtn = h('button', { type: 'submit', class: 'btn btn-sm btn-primary', disabled: dis }, '保存并应用');

    const form = h('form', {
      class: 'stack', style: { gap: '16px' },
      onSubmit: async (ev) => {
        ev.preventDefault(); clearEl(errHost);
        const enabled = Boolean(enChk.checked), mode = modeSel.value;
        const vid = Number(vidIn.value), mvid = mvidIn.value.trim() === '' ? 0 : Number(mvidIn.value);
        const fail = (t, m) => errHost.appendChild(renderAlert('warn', t, m));
        if (!Number.isInteger(vid) || vid < 1 || vid > 4094) return fail('业务 VLAN 无效', '须为 1–4094 整数。');
        if (DSA_RESERVED.has(vid)) return fail('VLAN 冲突', `VLAN ${vid} 为内部保留通道（59–62）。`);
        if (!Number.isInteger(mvid) || mvid < 0 || mvid > 4094) return fail('组播 VLAN 无效', '须为 1–4094 整数或留空。');
        if (mvid > 0 && DSA_RESERVED.has(mvid)) return fail('组播 VLAN 冲突', `组播 VLAN ${mvid} 与保留通道（59–62）冲突。`);
        const bound = (mode === 'ipoe_bridge' || mode === 'ipoe_route') ? [...selPorts].filter((p) => p !== brPort) : [];
        if (enabled && mode === 'ipoe_bridge' && !bound.length) return fail('请选择机顶盒网口', '二层桥接须至少绑定 1 个物理 LAN 口。');
        if (bound.length > 0 && bound.length >= avail.filter((p) => p !== brPort).length) return fail('防锁死拦截', '至少保留 1 个管理 LAN 口。');
        const pppoeOn = enabled && Boolean(pppoeChk.checked), user = pppoeUser.value.trim();
        if (pppoeOn && !user) return fail('缺少 IPTV 账号', '启用认证型 IPTV 须填写账号。');
        const laa = normMac(laaIn.value);
        if (laa && !validUnicastMac(laa)) return fail('专用 MAC 无效', '须为非零单播 MAC 地址。');

        const payload = {
          enabled, preset: mode, mode, vlan_id: vid, mcast_vlan: mvid, lan_ports: bound,
          igmp_snooping: Boolean(igmpChk.checked), msd_enabled: Boolean(msdChk.checked), omcproxy_enabled: Boolean(omcChk.checked),
          pppoe_enabled: pppoeOn, pppoe_username: user, laa_mac: laa,
        };
        if (pppoePass.clearChk.checked) payload.clear_pppoe_password = true;
        else if (pppoePass.input.value) payload.pppoe_password = pppoePass.input.value;

        saveBtn.disabled = true; saveBtn.textContent = '应用中…';
        try {
          const res = await ctx.api.post('/api/wan/iptv', payload, { timeoutMs: WAN_WRITE_TIMEOUT_MS });
          if (res?.ok === false) throw new Error(res.message || res.error || '应用失败');
          ctx.store.toast(res?.message || (enabled ? 'IPTV 专网已保存并应用' : 'IPTV 专网已关闭'), 'ok');
          await paint();
        } catch (err) {
          errHost.appendChild(renderErrorBox('保存 IPTV 失败', err));
          saveBtn.disabled = dis; saveBtn.textContent = '保存并应用';
        }
      },
    },
    renderCard(
      mkHead('IPTV 专网', renderBadge(iptv.enabled ? 'ok' : 'muted', iptv.enabled ? `已启用 · VLAN ${iptv.vlan_id || 45}` : '未启用'), saveBtn),
      h('div', { class: 'stack', style: { gap: '16px' } },
        errHost,
        h('div', { class: 'scenario-bar' },
          h('div', { class: 'stack', style: { gap: '2px' } }, h('strong', { style: { fontSize: '13.5px' } }, '运营商参考预设'), presetHint),
          h('div', { class: 'scenario-pills' }, ...pills.map((x) => x.btn))),
        renderSwitchRow('启用 IPTV 专网', '开启建立隔离通道，关闭自动归还已绑网口', enChk),
        h('div', { class: 'form-grid' },
          renderField('接入模式', modeSel),
          renderField('业务 VLAN', vidIn, '1–4094（避开 59–62）'),
          renderField('独立组播 VLAN', mvidIn, '无独立通道时留空')),
        portHost,
        h('div', { class: 'grid-3' },
          renderSwitchRow('IGMP 侦听', '仅向订阅终端转发组播', igmpChk),
          renderSwitchRow('组播转单播 (zte_msd)', 'HTTP 单播中继，手机流畅看', msdChk),
          renderSwitchRow('组播代理 (omcproxy)', '跨网段转发上游组播流', omcChk)),
        h('details', { class: 'details-card', open: initPppoe },
          h('summary', null, h('span', null, '高级：认证型 IPTV（PPPoE 拨号与专用 MAC）'), renderBadge(initPppoe ? 'info' : 'muted', initPppoe ? '已启用认证' : '免认证 IPoE')),
          h('div', { class: 'details-body' },
            renderSwitchRow('启用认证型 IPTV 拨号', '通过 zte_iptv 专网配置建立独立拨号', pppoeChk),
            pppoeBox))),
      h('div', { class: 'spread' },
        h('div', { class: 'row', style: { gap: '8px' } },
          renderBadge(iptv.msd_enabled ? 'ok' : 'muted', iptv.msd_enabled ? 'zte_msd 运行' : 'zte_msd 未启用'),
          renderBadge(iptv.omcproxy_enabled ? 'ok' : 'muted', iptv.omcproxy_enabled ? 'omcproxy 运行' : 'omcproxy 未启用')),
        renderButton('刷新', 'btn-sm', paint))));

    wrap.appendChild(form);
  }

  await paint();
  return wrap;
}
