// FerroOS 4.0 M5.2 — SSID / Encryption / Guest / Hidden Management
import {
  h,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  apiGetFirst,
  clearNode,
  isReplay,
  notify,
  openSideDrawer,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const ENC_LABELS = {
  sae: 'WPA3-SAE (推荐 · MLO 兼容)',
  'sae-mixed': 'WPA2/WPA3 混合 (sae-mixed)',
  'psk2+ccmp': 'WPA2-PSK AES',
  psk2: 'WPA2-PSK',
  none: '开放网络 (无加密)',
};

function normalizeSsids(raw) {
  const list = Array.isArray(raw?.ssids)
    ? raw.ssids
    : Array.isArray(raw?.vaps)
    ? raw.vaps
    : Array.isArray(raw?.ifaces)
    ? raw.ifaces
    : [];
  return {
    ssids: list.map((s, idx) => ({
      id: s.id || s.name || s.section || `vap_${idx}`,
      ssid: s.ssid || '--',
      device: s.device || s.radio || 'radio0',
      ifname: s.ifname || '',
      mld: s.mld || '',
      has_key: Boolean(s.has_key ?? false),
      band: s.band || (String(s.device || '').includes('1') ? '5G' : '2.4G'),
      encryption: s.encryption || 'sae-mixed',
      guest: Boolean(s.guest ?? String(s.network || '').includes('guest')),
      hidden: Boolean(s.hidden ?? false),
      isolate: Boolean(s.isolate ?? s.guest ?? false),
      disabled: Boolean(s.disabled ?? false),
      network: s.network || (s.guest ? 'guest' : 'lan'),
      ap_enabled: s.ap_enabled ?? null,
      hostapd_state: s.ready_state || s.hostapd_state || null,
    })),
    receipt: raw?.receipt || null,
  };
}

export async function renderSsidsSubView(ctx) {
  const root = h('div', { class: 'stack wireless-ssids-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    data: null,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await apiGetFirst(ctx, ['/api/v2/wireless/ssids', '/api/v2/wireless/wifi7']);
      state.data = normalizeSsids(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  function openSsidDrawer(existing) {
    const isNew = !existing;
    const replay = isReplay(ctx);
    const draft = {
      id: existing?.id || '',
      ssid: existing?.ssid && existing.ssid !== '--' ? existing.ssid : '',
      device: existing?.device || 'radio1',
      encryption: existing?.encryption || 'sae-mixed',
      key: '',
      guest: Boolean(existing?.guest ?? false),
      hidden: Boolean(existing?.hidden ?? false),
      isolate: Boolean(existing?.isolate ?? false),
      disabled: Boolean(existing?.disabled ?? false),
    };
    let close = () => {};

    const form = h(
      'form',
      {
        style: { display: 'grid', gap: '10px' },
        onSubmit: async (ev) => {
          ev.preventDefault();
          if (isReplay(ctx)) return;
          if (!draft.ssid.trim()) {
            notify(ctx, 'SSID 名称不能为空', 'warn');
            return;
          }
          if (draft.encryption !== 'none' && draft.key && draft.key.length < 8) {
            notify(ctx, 'WPA2/WPA3 无线密码长度至少为 8 个字符', 'warn');
            return;
          }
          const payload = {
            action: isNew ? 'create' : 'update',
            id: draft.id || undefined,
            ssid: draft.ssid.trim(),
            device: draft.device,
            encryption: draft.encryption,
            guest: draft.guest,
            hidden: draft.hidden,
            isolate: draft.isolate || draft.guest,
            disabled: draft.disabled,
            network: draft.guest ? 'guest' : 'lan',
          };
          if (draft.key) payload.key = draft.key;
          try {
            const res = await ctx.api.post('/api/v2/wireless/ssids', payload);
            state.lastReceipt = res?.receipt || null;
            notify(ctx, `SSID「${draft.ssid}」配置已提交`, 'ok');
            close();
            await load();
          } catch (err) {
            const e = parseApiError(err);
            notify(ctx, `保存失败 [${e.code}]: ${e.message}`, 'danger');
          }
        },
      },
      h(
        'label',
        { class: 'field' },
        h('span', null, 'SSID 名称'),
        h('input', {
          class: 'input',
          disabled: replay,
          value: draft.ssid,
          placeholder: '如 FerroNet-7',
          onInput: (e) => {
            draft.ssid = e.target.value;
          },
        })
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '绑定射频'),
        h(
          'select',
          {
            class: 'select mono',
            disabled: replay,
            onChange: (e) => {
              draft.device = e.target.value;
            },
          },
          h('option', { value: 'radio0', selected: draft.device === 'radio0' }, 'radio0 (2.4 GHz)'),
          h('option', { value: 'radio1', selected: draft.device === 'radio1' }, 'radio1 (5 GHz)'),
          h('option', { value: 'both', selected: draft.device === 'both' }, '双频合一 (2.4G + 5G)')
        )
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '加密方式'),
        h(
          'select',
          {
            class: 'select',
            disabled: replay,
            onChange: (e) => {
              draft.encryption = e.target.value;
            },
          },
          ...Object.entries(ENC_LABELS).map(([k, label]) =>
            h('option', { value: k, selected: draft.encryption === k }, label)
          )
        )
      ),
      h(
        'label',
        { class: 'field' },
        h('span', null, '无线密码（只写不回显）'),
        h('input', {
          class: 'input mono',
          type: 'password',
          disabled: replay,
          value: draft.key,
          placeholder: isNew ? '至少 8 位字符（开放网络可留空）' : '留空保持已有 SecretRef 密码',
          onInput: (e) => {
            draft.key = e.target.value;
          },
        })
      ),
      h(
        'label',
        { style: { display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12.5px' } },
        h('input', {
          type: 'checkbox',
          checked: draft.guest,
          disabled: replay,
          onChange: (e) => {
            draft.guest = e.target.checked;
            if (draft.guest) draft.isolate = true;
          },
        }),
        '访客网络（独立网段 + 自动启用客户端隔离）'
      ),
      h(
        'label',
        { style: { display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12.5px' } },
        h('input', {
          type: 'checkbox',
          checked: draft.hidden,
          disabled: replay,
          onChange: (e) => {
            draft.hidden = e.target.checked;
          },
        }),
        '隐藏 SSID 广播 (hidden=1)'
      ),
      h(
        'label',
        { style: { display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12.5px' } },
        h('input', {
          type: 'checkbox',
          checked: draft.isolate,
          disabled: replay,
          onChange: (e) => {
            draft.isolate = e.target.checked;
          },
        }),
        '二层客户端隔离 (isolate=1)'
      ),
      h(
        'label',
        { style: { display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12.5px' } },
        h('input', {
          type: 'checkbox',
          checked: draft.disabled,
          disabled: replay,
          onChange: (e) => {
            draft.disabled = e.target.checked;
          },
        }),
        '停用该 SSID'
      ),
      h('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: '8px' } }, writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, isNew ? '新增 SSID' : '保存修改'))
    );
    close = openSideDrawer(ctx, { title: isNew ? '新增无线 SSID' : `编辑 SSID · ${existing.ssid}`, body: form }) || (() => {});
  }

  function render() {
    clearNode(root);
    const d = state.data;

    root.appendChild(
      renderSectionHeader(
        '无线 SSID、加密策略与访客网络管理',
        '集中管理主网、访客网与隐藏 SSID，所有无线密钥均采用只写封装，绝不在接口或页面明文回显。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          writeButton(ctx, { class: 'btn btn-sm btn-primary', onClick: () => openSsidDrawer(null) }, '+ 新增 SSID'),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, 'SSID 变更 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载无线 SSID 列表...'));
      return;
    }
    if (!d) return;

    const activeCnt = d.ssids.filter((s) => !s.disabled).length;
    const guestCnt = d.ssids.filter((s) => s.guest).length;
    const hiddenCnt = d.ssids.filter((s) => s.hidden).length;

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('SSID 总数', String(d.ssids.length), `启用 ${activeCnt} · 停用 ${d.ssids.length - activeCnt}`, 'info'),
        renderStatTile('访客网络', String(guestCnt), '自动启用客户端隔离', guestCnt > 0 ? 'ok' : 'muted'),
        renderStatTile('隐藏广播', String(hiddenCnt), 'hidden=1 不广播信标名', 'neutral')
      )
    );

    const cols = [
      {
        label: 'SSID 名称',
        render: (r) =>
          h(
            'div',
            null,
            h('strong', null, r.ssid),
            ' ',
            r.guest ? h('span', { class: 'badge badge-info' }, '访客') : null,
            ' ',
            r.hidden ? h('span', { class: 'badge badge-muted' }, '隐藏') : null
          ),
      },
      { label: '绑定射频 / 网段', mono: true, render: (r) => `${r.device} (${r.band}) · ${r.network}` },
      { label: '加密策略', render: (r) => ENC_LABELS[r.encryption] || r.encryption },
      { label: '客户端隔离', render: (r) => (r.isolate ? '已隔离' : '互通') },
      {
        label: '运行实态',
        render: (r) => {
          if (r.disabled) return h('span', { class: 'badge badge-muted' }, '已停用');
          if (r.ap_enabled === true) return h('span', { class: 'badge badge-ok' }, 'AP-ENABLED');
          if (r.ap_enabled === false) return h('span', { class: 'badge badge-danger' }, r.hostapd_state || '未就绪');
          return h('span', { class: 'badge badge-info' }, '已配置');
        },
      },
      {
        label: '操作',
        render: (r) => writeButton(ctx, { class: 'btn btn-sm', onClick: () => openSsidDrawer(r) }, '编辑'),
      },
    ];

    root.appendChild(renderCard('SSID 配置与状态表', renderDataTable(cols, d.ssids, '当前尚未配置无线 SSID')));
  }

  await load();
  return root;
}
