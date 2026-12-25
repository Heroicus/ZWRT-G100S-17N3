// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.2 L7 App Policy Engine & Custom Protocol Library

import {
  h, clearEl, createAutoRefresh, preserveUiState, renderAlert, renderBadge, renderButton, renderCard,
  renderDataTable, renderField, renderModalActions, renderSelect, renderSwitchRow,
} from '../../lib/ui-kit.js';
import { renderAppIconSvg } from '../../lib/icons.js';
import { createAppMultiPicker } from '../../lib/app-picker.js';

const ACTS = [['limit', '限速'], ['block', '阻断'], ['route_wan', '指定 WAN 出口']];
const UNITS = [['mbps', 'Mbps'], ['kbps', 'Kbps']];
const CATS = ['自定义协议', '办公协作', '影音流媒', '游戏对战', '社交通讯', '下载传输'].map((c) => [c, c]);
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const normMac = (v) => String(v || '').trim().replace(/-/g, ':').toLowerCase();
const mkIn = (a, v = '') => { const e = h('input', { ...a, value: String(v) }); e.value = String(v); return e; };
const headRow = (title, badge, right) => h('div', { class: 'spread' }, h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, title), badge), right);
const drawerFoot = (ctx, btn) => h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '8px', paddingTop: '12px', borderTop: '1px solid var(--line)' } },
  renderButton('取消', '', () => ctx.store.closeDrawer()), btn);
const showErr = (el, title, err, retry) => {
  clearEl(el);
  el.appendChild(renderAlert('danger', title, String(err?.message || err)));
  el.appendChild(h('div', { class: 'row' }, renderButton('重试', 'btn-sm btn-primary', retry)));
};

function extractWans(mw) {
  const seen = new Set(), out = [];
  for (const l of (Array.isArray(mw?.lines) ? mw.lines : [])) {
    const id = String(l.logical_wan_id || l.name || '').trim(), low = id.toLowerCase();
    if (!id || seen.has(low) || low === 'wan6' || low === 'wan_bridge' || low.endsWith('_6')) continue;
    seen.add(low);
    out.push({ id, up: Boolean(l.link_up), label: `${id.toUpperCase()}${l.proto ? ` · ${String(l.proto).toUpperCase()}` : ''}${l.link_up ? '（在线）' : '（未连）'}` });
  }
  return out;
}

async function fetchCtx(ctx) {
  const [ik, mw, cl] = await Promise.allSettled([
    ctx.api.get('/api/traffic/ikuai'),
    ctx.api.get('/api/wan/multiwan'),
    ctx.api.get('/api/clients/list'),
  ]);
  if (ik.status !== 'fulfilled') throw ik.reason || new Error('无法读取 L7 管控状态');
  const data = ik.value || {};
  const builtin = Array.isArray(data.builtin_apps) ? data.builtin_apps : [];
  const custom = Array.isArray(data.custom_apps) ? data.custom_apps : [];
  const policies = Array.isArray(data.app_policies) ? data.app_policies : [];
  const wanLines = mw.status === 'fulfilled' ? extractWans(mw.value) : [];
  const wanErr = mw.status === 'rejected' ? String(mw.reason?.message || mw.reason) : '';
  const clients = cl.status === 'fulfilled' && Array.isArray(cl.value?.clients) ? cl.value.clients : [];
  const allApps = [
    ...builtin.map((a) => ({ id: String(a.id), name: String(a.name || a.id), category: String(a.category || '内置应用'), enabled: true, label: `[内置] ${a.name || a.id}${a.category ? ` · ${a.category}` : ''}` })),
    ...custom.map((a) => ({ id: String(a.id), name: String(a.name || a.id), category: String(a.category || '自定义'), isCustom: true, enabled: a.enabled !== false, label: `[自定义] ${a.name || a.id}${a.enabled === false ? '（停用）' : ''}` })),
  ];
  return {
    data, builtin, custom, policies, wanLines, wanErr, clients, allApps,
    appName: new Map(allApps.map((a) => [a.id, a.name])),
    cliName: new Map(clients.map((c) => [normMac(c.mac), c.hostname || c.ip || c.mac])),
  };
}

async function sendIkuai(ctx, body, okMsg, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await ctx.api.post('/api/traffic/ikuai', body, { timeoutMs: 25000 });
    const warn = res?.applied === false;
    ctx.store.toast(warn ? `${okMsg}，但内核规则未完全同步${res.message ? `：${res.message}` : ''}` : okMsg, warn ? 'warn' : 'ok');
    return true;
  } catch (err) {
    ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
    if (btn) btn.disabled = false;
    return false;
  }
}

const mkToggle = (checked, readOnly, fn) => h('input', {
  type: 'checkbox', class: 'apple-switch', checked, disabled: readOnly,
  onChange: async (e) => { if (!(await fn(e.target.checked))) e.target.checked = !e.target.checked; },
});

function matchPrefill(app, list) {
  if (!app) return '';
  if (app.id && list.some((a) => a.id === String(app.id))) return String(app.id);
  if (app.appId > 0) { const hit = list.find((a) => a.id === `oaf:${app.appId}` || a.id === String(app.appId)); if (hit) return hit.id; }
  const nm = String(app.shortName || app.name || '').trim().toLowerCase();
  return nm ? (list.find((a) => a.name.toLowerCase() === nm)?.id || '') : '';
}

function openPolicyDrawer(ctx, st, { ex = null, prefillApp = null, readOnly, onDone, onGoCustom }) {
  const apps = st.allApps.filter((a) => a.enabled || (ex && a.id === String(ex.app_id)));
  if (!apps.length) {
    ctx.store.openModal('暂无可用应用特征',
      renderAlert('warn', '未载入内置或已启用的自定义协议', '请先在「自定义协议库」中新增特征，再创建 L7 管控策略。'),
      renderModalActions(ctx, onGoCustom ? renderButton('前往自定义协议库', 'btn-primary', () => { ctx.store.closeModal(); onGoCustom(); }) : null));
    return;
  }
  const curMac = ex?.target_mac ? (ex.target_mac === 'all' ? 'all' : normMac(ex.target_mac)) : 'all';
  const appOpts = apps.map((a) => [a.id, a.label]);
  const appSel = ex
    ? renderSelect(appOpts, String(ex.app_id || ''), { disabled: readOnly }, (v) => `${ex?.app_name || v} (${v})`)
    : null;
  const preId = !ex ? matchPrefill(prefillApp, apps) : '';
  const buildExistingMap = (target) => {
    const key = !target || target === 'all' ? 'all' : normMac(target);
    return new Map(st.policies.filter((p) => (p.target_mac ? normMac(p.target_mac) : 'all') === key).map((p) => [String(p.app_id), p]));
  };
  const existingMap = !ex ? buildExistingMap(curMac) : null;
  let btn = null;
  const syncBtnLabel = (ids) => {
    if (!btn || ex) return;
    const n = Array.isArray(ids) ? ids.length : 0;
    btn.textContent = n > 1 ? `批量创建 (${n} 条策略)` : '创建策略';
  };
  const picker = !ex
    ? createAppMultiPicker({
      apps,
      initialSelected: preId ? [preId] : [],
      existingMap,
      disabled: readOnly,
      onChange: syncBtnLabel,
    })
    : null;
  const cliOpts = [
    ['all', '所有设备 (全网)'],
    ...st.clients.filter((c) => c.mac).map((c) => { const m = normMac(c.mac); return [m, `${c.hostname || '未命名'} (${c.ip || '--'}) · ${m.toUpperCase()}`]; }),
    ['__manual__', '手动输入 MAC…'],
  ];
  const targetSel = renderSelect(cliOpts, cliOpts.some(([k]) => k === curMac) ? curMac : '__manual__', { disabled: readOnly });
  const macIn = mkIn({ class: 'input mono', placeholder: 'AA:BB:CC:DD:EE:FF', disabled: readOnly }, curMac !== 'all' ? curMac : '');
  const macFld = renderField('终端 MAC', macIn);
  const actSel = renderSelect(ACTS, ex?.action || 'limit', { disabled: readOnly });
  const unitSel = renderSelect(UNITS, 'mbps', { class: 'select rate-unit-sel', disabled: readOnly });
  const rateIn = mkIn({ class: 'input mono', type: 'number', min: 1, max: 10000, step: 1, disabled: readOnly }, ex?.rate_mbps || 10);
  const rateHint = h('small', { class: 'hint' }, '范围 1 ~ 10000 Mbps');
  const rateFld = h('div', { class: 'field' }, h('label', null, '限速上限'), h('div', { class: 'input-action-row' }, rateIn, unitSel), rateHint);

  const wanOpts = st.wanLines.map((w) => [w.id, w.label]);
  const wanSel = renderSelect(wanOpts.length ? wanOpts : [['', '暂无可用 WAN 出口']], ex?.wan_iface || (st.wanLines[0]?.id || ''), { disabled: readOnly || !wanOpts.length }, (v) => v.toUpperCase());
  const wanFld = h('div', { class: 'stack', style: { gap: '8px' } }, renderField('指定 WAN 出口', wanSel),
    !wanOpts.length ? renderAlert('warn', st.wanErr ? '获取多线失败' : '暂无可用 WAN 出口', st.wanErr || '请先在「多线与分流」配置可用线路。') : null);
  const warnAll = renderAlert('warn', '全网阻断提示', '该策略将阻断局域网全部终端访问所选应用，请确认影响范围。');
  const enChk = h('input', { type: 'checkbox', checked: ex ? ex.enabled !== false : true, disabled: readOnly });

  unitSel.addEventListener('change', () => {
    const v = Number(rateIn.value || 0);
    if (unitSel.value === 'kbps') {
      rateIn.min = '1000'; rateIn.max = '10000000';
      if (v > 0 && v <= 10000) rateIn.value = String(Math.round(v * 1000));
      rateHint.textContent = '1000 Kbps 起步，下发时换算为整数 Mbps';
    } else {
      rateIn.min = '1'; rateIn.max = '10000';
      if (v >= 1000) rateIn.value = String(Math.max(1, Math.round(v / 1000)));
      rateHint.textContent = '范围 1 ~ 10000 Mbps';
    }
  });
  const sync = () => {
    macFld.style.display = targetSel.value === '__manual__' ? 'flex' : 'none';
    rateFld.style.display = actSel.value === 'limit' ? 'flex' : 'none';
    wanFld.style.display = actSel.value === 'route_wan' ? 'flex' : 'none';
    warnAll.style.display = (actSel.value === 'block' && targetSel.value === 'all') ? 'block' : 'none';
    if (picker) {
      const tgt = targetSel.value === '__manual__' ? normMac(macIn.value) : targetSel.value;
      picker.setExistingMap(tgt ? buildExistingMap(tgt) : null);
    }
  };
  targetSel.addEventListener('change', sync);
  macIn.addEventListener('input', sync);
  actSel.addEventListener('change', sync);
  sync();

  btn = renderButton(ex ? '保存策略' : '创建策略', 'btn-primary', async () => {
    let mac = targetSel.value;
    if (mac === '__manual__') { mac = normMac(macIn.value); if (!MAC_RE.test(mac)) return ctx.store.toast('请输入合法 MAC 地址', 'warn'); }
    const pa = actSel.value;
    let rate = 0;
    if (pa === 'limit') {
      const raw = Number(rateIn.value || 0);
      rate = unitSel.value === 'kbps' ? Math.round(raw / 1000) : Math.round(raw);
      if (!Number.isFinite(raw) || rate < 1 || rate > 10000) return ctx.store.toast('限速需在 1 ~ 10000 Mbps（1000 Kbps 起）', 'warn');
    }
    if (pa === 'route_wan' && !wanSel.value) return ctx.store.toast('请选择有效 WAN 出口', 'warn');

    if (ex) {
      const appId = String(appSel.value || '').trim();
      if (!appId) return ctx.store.toast('请选择目标应用', 'warn');
      if (await sendIkuai(ctx, {
        action: 'save_app_policy', id: ex.id,
        app_id: appId, app_name: st.appName.get(appId) || ex?.app_name || appId,
        target_mac: mac || 'all', policy_action: pa, rate_mbps: rate,
        wan_iface: pa === 'route_wan' ? wanSel.value : '', enabled: enChk.checked,
      }, 'L7 策略已更新', btn)) { ctx.store.closeDrawer(); await onDone(); }
      return;
    }

    const appIds = picker.getSelected();
    if (!appIds.length) return ctx.store.toast('请至少选择一个目标应用', 'warn');
    if (await sendIkuai(ctx, {
      action: 'save_app_policies',
      app_ids: appIds,
      target_mac: mac || 'all',
      policy_action: pa,
      rate_mbps: rate,
      wan_iface: pa === 'route_wan' ? wanSel.value : '',
      enabled: enChk.checked,
    }, appIds.length > 1 ? `已批量创建 ${appIds.length} 条 L7 策略` : 'L7 策略已创建', btn)) {
      ctx.store.closeDrawer();
      await onDone();
    }
  }, { disabled: readOnly });
  if (picker) syncBtnLabel(picker.getSelected());

  ctx.store.openDrawer(ex ? '编辑 L7 管控策略' : '新建 L7 管控策略', h('div', { class: 'stack', style: { gap: '12px' } },
    ex ? renderField('目标应用', appSel) : renderField('目标应用（支持多选批量下发）', picker.el),
    renderField('作用终端', targetSel), macFld,
    renderField('管控动作', actSel), rateFld, wanFld, warnAll,
    renderSwitchRow('启用该策略', '保存后自动同步内核 DPI 识别引擎与 nftables / dnsmasq nftset', enChk),
    drawerFoot(ctx, btn)
  ), { subtitle: '阻断、限速或指定多线 WAN 出口', wide: true });
}

function openCustomDrawer(ctx, { ex = null, readOnly, onDone }) {
  const nameIn = mkIn({ class: 'input', placeholder: '如：内部会议 / 游戏服', disabled: readOnly }, ex?.name || '');
  const catSel = renderSelect(CATS, ex?.category || '自定义协议', { disabled: readOnly }, (v) => v);
  const portsIn = mkIn({ class: 'input mono', placeholder: 'tcp:8080,udp:3478-3480', disabled: readOnly }, ex?.ports || '');
  const domIn = mkIn({ class: 'input mono', placeholder: 'example.com,cdn.test', disabled: readOnly }, ex?.domains || '');
  const cidrIn = mkIn({ class: 'input mono', placeholder: '10.10.0.0/16', disabled: readOnly }, ex?.cidrs || '');
  const enChk = h('input', { type: 'checkbox', checked: ex ? ex.enabled !== false : true, disabled: readOnly });

  const btn = renderButton(ex ? '保存协议' : '创建协议', 'btn-primary', async () => {
    const name = nameIn.value.trim(), ports = portsIn.value.trim(), domains = domIn.value.trim(), cidrs = cidrIn.value.trim();
    if (!name) return ctx.store.toast('请填写协议名称', 'warn');
    if (!ports && !domains && !cidrs) return ctx.store.toast('请至少填写端口、域名或网段中的一项', 'warn');
    if (await sendIkuai(ctx, {
      action: 'save_custom_app', ...(ex?.id ? { id: ex.id } : {}),
      name, category: catSel.value, ports, domains, cidrs, enabled: enChk.checked,
    }, `自定义协议「${name}」已保存`, btn)) { ctx.store.closeDrawer(); await onDone(); }
  }, { disabled: readOnly });

  ctx.store.openDrawer(ex ? '编辑自定义协议' : '新建自定义协议', h('div', { class: 'stack', style: { gap: '12px' } },
    h('div', { class: 'form-grid' }, renderField('协议名称', nameIn), renderField('所属分类', catSel)),
    renderField('端口特征', portsIn, 'tcp/udp 端口或范围，逗号分隔'),
    renderField('域名特征', domIn, '自动同步 dnsmasq nftset，逗号分隔'),
    renderField('网段 CIDR', cidrIn, 'IPv4 网段，逗号分隔'),
    renderSwitchRow('启用该协议', '可在 L7 管控策略中引用', enChk),
    drawerFoot(ctx, btn)
  ), { subtitle: '自定义端口 / 域名 / IPv4 特征', wide: true });
}

export async function renderIkuaiPoliciesTab(ctx, readOnly = false, opts = {}) {
  const host = h('div', { class: 'stack' });
  let reqSeq = 0, busyOps = 0, prefill = opts.prefillApp || null;
  const runBusy = async (fn) => {
    busyOps += 1;
    try { return await fn(); } finally { busyOps = Math.max(0, busyOps - 1); }
  };
  host._sseBusy = () => busyOps > 0;

  async function load() {
    const seq = ++reqSeq;
    let st;
    try { st = await fetchCtx(ctx); } catch (err) { if (seq === reqSeq) showErr(host, '加载 L7 管控策略失败', err, load); return; }
    if (seq !== reqSeq) return;
    clearEl(host);

    const { data, policies, appName, cliName } = st;
    const enabledN = policies.filter((p) => p.enabled !== false).length;
    const nftOn = Boolean(data.nft_active);
    const badge = nftOn
      ? h('span', { class: 'badge badge-ok' }, h('span', { class: 'status-dot is-ok' }), `nftables 已生效 · ${enabledN} 条启用`)
      : enabledN === 0
        ? renderBadge('muted', '空闲 · 无启用策略')
        : h('span', { class: 'badge badge-warn' }, h('span', { class: 'status-dot is-warn' }), '未同步到内核');

    if (enabledN > 0 && !nftOn) {
      const retry = renderButton('重试同步', 'btn-sm btn-primary', () => runBusy(async () => {
        if (await sendIkuai(ctx, { action: 'apply' }, 'L7 策略已同步至 nftables', retry)) await load();
      }), { disabled: readOnly });
      host.appendChild(h('div', { class: 'alert alert-warn' },
        h('div', { class: 'spread' },
          h('div', null, h('strong', { class: 'alert-title' }, `${enabledN} 条启用策略尚未激活到内核`), h('div', { class: 'alert-body' }, '点击重试同步重新下发 nftables 规则表。')),
          retry)));
    }

    host.appendChild(renderCard(
      headRow(`L7 管控策略 (${policies.length})`, badge,
        renderButton('+ 新建策略', 'btn-sm btn-primary', () => openPolicyDrawer(ctx, st, { readOnly, onDone: load, onGoCustom: opts.onGoCustom }), { disabled: readOnly })),
      renderDataTable([
        {
          key: 'app_id', label: '目标应用',
          render: (r) => {
            const title = r.app_name || appName.get(String(r.app_id)) || r.app_id;
            return h('div', { class: 'row app-tbl-cell' },
              renderAppIconSvg(title, 0, 24),
              h('div', null, h('strong', null, title), h('div', { class: 'mono hint' }, String(r.app_id || ''))));
          },
        },
        {
          key: 'target_mac', label: '作用终端',
          render: (r) => (!r.target_mac || r.target_mac === 'all') ? renderBadge('info', '所有设备')
            : h('div', null, cliName.get(normMac(r.target_mac)) ? h('div', null, cliName.get(normMac(r.target_mac))) : null, h('div', { class: 'mono hint' }, String(r.target_mac).toUpperCase())),
        },
        {
          key: 'action', label: '管控动作',
          render: (r) => r.action === 'block' ? renderBadge('danger', '阻断')
            : r.action === 'limit' ? renderBadge('warn', `限速 ${r.rate_mbps || 0} Mbps`)
              : renderBadge('info', `指定出口 ${String(r.wan_iface || 'wan').toUpperCase()}`),
        },
        {
          key: 'enabled', label: '启用',
          render: (r) => mkToggle(r.enabled !== false, readOnly, (en) => runBusy(async () => {
            const ok = await sendIkuai(ctx, {
              action: 'save_app_policy', id: r.id, app_id: r.app_id, app_name: r.app_name || '',
              target_mac: r.target_mac || 'all', policy_action: r.action || 'limit',
              rate_mbps: Number(r.rate_mbps || 0), wan_iface: r.wan_iface || '', enabled: en,
            }, en ? '策略已启用' : '策略已暂停');
            if (ok) await load();
            return ok;
          })),
        },
        {
          key: 'ops', label: '操作', align: 'right',
          render: (r) => h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
            renderButton('编辑', 'btn-sm', () => openPolicyDrawer(ctx, st, { ex: r, readOnly, onDone: load, onGoCustom: opts.onGoCustom }), { disabled: readOnly }),
            renderButton('删除', 'btn-sm btn-danger', () => runBusy(async () => { if (await sendIkuai(ctx, { action: 'delete_app_policy', id: r.id }, '已删除策略')) await load(); }), { disabled: readOnly })
          ),
        },
      ], policies, '暂无 L7 应用管控策略，点击右上角「+ 新建策略」配置'),
      h('span', null, '应用特征由内核 DPI 引擎与 nftables / dnsmasq nftset 双引擎联动下发。')
    ));

    if (prefill && !readOnly) {
      const target = prefill; prefill = null;
      openPolicyDrawer(ctx, st, { prefillApp: target, readOnly, onDone: load, onGoCustom: opts.onGoCustom });
    }
  }
  createAutoRefresh({
    root: host,
    ctx,
    event: 'clients_policy.delta',
    onData: (payload) => {
      if (payload && typeof payload === 'object') {
        ctx.api?.primeCache?.('/api/traffic/ikuai', payload, 5000);
        preserveUiState(host, () => (typeof ctx.api?.withSilentReuse === 'function' ? ctx.api.withSilentReuse(load) : load()));
      }
    },
    intervalMs: 8000,
    shouldPause: () => busyOps > 0,
    onTick: load,
  });
  await load();
  return host;
}

export async function renderIkuaiCustomTab(ctx, readOnly = false, opts = {}) {
  const host = h('div', { class: 'stack' });
  let reqSeq = 0;

  async function load() {
    const seq = ++reqSeq;
    let st;
    try { st = await fetchCtx(ctx); } catch (err) { if (seq === reqSeq) showErr(host, '加载协议库失败', err, load); return; }
    if (seq !== reqSeq) return;
    clearEl(host);

    const { builtin, custom, policies } = st;
    const delCustom = (r) => {
      const refs = policies.filter((p) => String(p.app_id) === String(r.id)).length;
      if (!refs) return sendIkuai(ctx, { action: 'delete_custom_app', id: r.id }, `已删除「${r.name || r.id}」`).then((ok) => ok && load());
      const go = renderButton('确认删除', 'btn-danger', async () => {
        if (await sendIkuai(ctx, { action: 'delete_custom_app', id: r.id }, `已删除「${r.name || r.id}」`, go)) { ctx.store.closeModal(); await load(); }
      }, { disabled: readOnly });
      ctx.store.openModal('确认删除协议', renderAlert('warn', `${refs} 条 L7 策略正引用「${r.name || r.id}」`, '删除后引用该协议的策略将失效。'), renderModalActions(ctx, go));
    };

    host.appendChild(renderCard(
      headRow(`自定义协议库 (${custom.length})`, renderBadge('muted', `内置 ${builtin.length} 项`),
        renderButton('+ 新建协议', 'btn-sm btn-primary', () => openCustomDrawer(ctx, { readOnly, onDone: load }), { disabled: readOnly })),
      renderDataTable([
        { key: 'name', label: '协议名称', render: (r) => h('div', { class: 'row', style: { gap: '8px' } }, h('strong', null, r.name || r.id), renderBadge('muted', r.category || '自定义协议')) },
        { key: 'ports', label: '端口', mono: true, render: (r) => h('span', { class: 'mono-clamp', title: r.ports || '' }, r.ports || '--') },
        { key: 'domains', label: '域名 / 网段', mono: true, render: (r) => { const s = [r.domains, r.cidrs].filter(Boolean).join(' | '); return h('span', { class: 'mono-clamp', title: s }, s || '--'); } },
        {
          key: 'enabled', label: '启用',
          render: (r) => mkToggle(r.enabled !== false, readOnly, async (en) => {
            const ok = await sendIkuai(ctx, { action: 'save_custom_app', id: r.id, name: r.name, category: r.category || '自定义协议', ports: r.ports || '', domains: r.domains || '', cidrs: r.cidrs || '', enabled: en }, en ? '已启用协议' : '已停用协议');
            if (ok) await load();
            return ok;
          }),
        },
        {
          key: 'ops', label: '操作', align: 'right',
          render: (r) => h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
            renderButton('编辑', 'btn-sm', () => openCustomDrawer(ctx, { ex: r, readOnly, onDone: load }), { disabled: readOnly }),
            renderButton('删除', 'btn-sm btn-danger', () => delCustom(r), { disabled: readOnly })
          ),
        },
      ], custom, '暂无自定义协议，点击右上角「+ 新建协议」添加')
    ));

    let kw = '';
    const listHost = h('div', null);
    const paintBuiltin = () => {
      clearEl(listHost);
      const q = kw.trim().toLowerCase();
      const rows = q ? builtin.filter((b) => `${b.name} ${b.category} ${b.id}`.toLowerCase().includes(q)) : builtin;
      listHost.appendChild(renderDataTable([
        { key: 'name', label: '应用', render: (b) => h('strong', null, b.name || b.id) },
        { key: 'category', label: '分类', render: (b) => renderBadge('muted', b.category || '内置') },
        { key: 'id', label: '特征 ID', mono: true, render: (b) => b.id },
        { key: 'act', label: '操作', align: 'right', render: (b) => renderButton('创建策略', 'btn-sm', () => opts.onCreatePolicyFor?.(b), { disabled: readOnly || !opts.onCreatePolicyFor }) },
      ], rows.slice(0, 60), '未找到匹配的内置特征'));
      if (rows.length > 60) listHost.appendChild(h('div', { class: 'hint', style: { marginTop: '8px' } }, `显示前 60 / ${rows.length} 项，可输入关键词筛选。`));
    };
    paintBuiltin();

    host.appendChild(h('details', { class: 'details-card' },
      h('summary', null, h('span', null, `内置应用特征目录 (${builtin.length})`), h('span', { class: 'hint' }, '只读目录，可快速创建策略')),
      h('div', { class: 'details-body' },
        h('input', { class: 'input filter-input', placeholder: '搜索内置应用名、分类或 ID…', onInput: (e) => { kw = e.target.value; paintBuiltin(); } }),
        listHost)
    ));
  }
  await load();
  return host;
}

export async function renderIkuaiAppsSection(ctx, _reload, readOnly = false) {
  const wrap = h('div', { class: 'stack' });
  wrap.appendChild(await renderIkuaiPoliciesTab(ctx, readOnly));
  wrap.appendChild(await renderIkuaiCustomTab(ctx, readOnly));
  wrap._cleanup = () => { for (const ch of wrap.children || []) ch?._cleanup?.(); };
  return wrap;
}
