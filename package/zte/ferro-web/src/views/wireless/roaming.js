// FerroOS 4.0 M5.4 — Seamless Roaming (802.11r/k/v + MLO Compatibility Notice + Threshold Presets)
import {
  h,
  renderAlert,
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
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const ROAM_PRESETS = [
  {
    id: 'conservative',
    title: '保守稳定',
    desc: '2.4G -82 dBm / 5G -78 dBm · 减少边缘乒乓切换，适合小户型或老旧终端较多的环境。',
    values: { roam_rssi_2g: -82, roam_rssi_5g: -78, rssi_steer_threshold: -78, roam_force: false },
  },
  {
    id: 'balanced',
    title: '均衡推荐（默认）',
    desc: '2.4G -78 dBm / 5G -74 dBm · 平衡切换及时性与连接稳定，适合大多数多节点家庭。',
    values: { roam_rssi_2g: -78, roam_rssi_5g: -74, rssi_steer_threshold: -74, roam_force: false },
  },
  {
    id: 'aggressive',
    title: '积极切换',
    desc: '2.4G -72 dBm / 5G -68 dBm · 快速引导弱信号终端切往近端 AP，适合多 AP 密集覆盖。',
    values: { roam_rssi_2g: -72, roam_rssi_5g: -68, rssi_steer_threshold: -68, roam_force: true },
  },
];

function detectPreset(d) {
  for (const p of ROAM_PRESETS) {
    if (d.roam_rssi_2g === p.values.roam_rssi_2g && d.roam_rssi_5g === p.values.roam_rssi_5g) {
      return p.id;
    }
  }
  return 'custom';
}

function normalizeRoaming(raw) {
  const cfg = raw?.config || raw || {};
  const baseRssi = cfg.roam_rssi_threshold !== undefined ? Number(cfg.roam_rssi_threshold) : null;
  return {
    ieee80211r: Boolean(cfg.ieee80211r ?? true),
    ieee80211k: Boolean(cfg.ieee80211k ?? true),
    ieee80211v: Boolean(cfg.ieee80211v ?? true),
    mobility_domain: String(cfg.mobility_domain || '4f57'),
    ft_over_ds: Boolean(cfg.ft_over_ds ?? false),
    band_steer: Boolean(cfg.band_steer ?? true),
    roam_force: Boolean(cfg.roam_force ?? false),
    roam_rssi_2g: Number(cfg.roam_rssi_2g ?? (baseRssi !== null ? baseRssi - 4 : -78)),
    roam_rssi_5g: Number(cfg.roam_rssi_5g ?? baseRssi ?? -74),
    rssi_steer_threshold: Number(cfg.rssi_steer_threshold ?? baseRssi ?? -74),
    mlo_enabled: Boolean(raw?.mlo_enabled ?? true),
    events: Array.isArray(raw?.events) ? raw.events : [],
    receipt: raw?.receipt || null,
  };
}

export async function renderRoamingSubView(ctx) {
  const root = h('div', { class: 'stack wireless-roaming-view', style: { display: 'grid', gap: '12px' } });
  const state = {
    loading: true,
    error: null,
    draft: null,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await apiGetFirst(ctx, ['/api/v2/wireless/roaming', '/api/v2/wireless/roam']);
      state.draft = normalizeRoaming(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function save(ev) {
    ev?.preventDefault?.();
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止保存漫游策略', 'warn');
      return;
    }
    const d = state.draft;
    if (!d) return;
    const md = d.mobility_domain.trim();
    if (d.ieee80211r && !/^[0-9a-fA-F]{4}$/.test(md)) {
      notify(ctx, '802.11r Mobility Domain 必须为 4 位十六进制字符（例如 4f57）', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/wireless/roaming', {
        ieee80211r: d.ieee80211r,
        ieee80211k: d.ieee80211k,
        ieee80211v: d.ieee80211v,
        mobility_domain: md.toLowerCase(),
        ft_over_ds: d.ft_over_ds,
        band_steer: d.band_steer,
        roam_force: d.roam_force,
        roam_rssi_2g: Math.max(-95, Math.min(-45, Math.round(Number(d.roam_rssi_2g) || -78))),
        roam_rssi_5g: Math.max(-95, Math.min(-45, Math.round(Number(d.roam_rssi_5g) || -74))),
        roam_rssi_threshold: String(Math.max(-95, Math.min(-45, Math.round(Number(d.roam_rssi_5g) || -74)))),
        rssi_steer_threshold: Math.max(-95, Math.min(-45, Math.round(Number(d.rssi_steer_threshold) || -74))),
      });
      state.lastReceipt = res?.receipt || null;
      notify(ctx, '802.11r/k/v 与漫游阈值配置已保存', 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `保存失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function render() {
    clearNode(root);
    const d = state.draft;
    const replay = isReplay(ctx);

    root.appendChild(
      renderSectionHeader(
        '802.11r/k/v 无缝漫游与 MLO 协同策略',
        '统一配置 Fast BSS Transition (11r)、邻居报告 (11k)、BSS 漫游引导 (11v) 与三档弱信号切换阈值预设。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, '漫游策略 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在加载 802.11r/k/v 与 usteer / zte_roam 漫游配置...'));
      return;
    }
    if (!d) return;

    const activePreset = detectPreset(d);

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' } },
        renderStatTile('802.11 协议栈', `${d.ieee80211r ? 'r' : '-'}/${d.ieee80211k ? 'k' : '-'}/${d.ieee80211v ? 'v' : '-'}`, `Domain: ${d.mobility_domain} · FT-DS: ${d.ft_over_ds ? '开' : '关'}`, 'info'),
        renderStatTile('2.4G / 5G 阈值', `${d.roam_rssi_2g} / ${d.roam_rssi_5g} dBm`, `预设档位: ${activePreset}`, 'ok'),
        renderStatTile('频段引导 / 强制踢除', `${d.band_steer ? '开' : '关'} / ${d.roam_force ? '开' : '关'}`, `引导阈值 ${d.rssi_steer_threshold} dBm`, d.roam_force ? 'warn' : 'neutral')
      )
    );

    // Explicit 802.11r/k/v + Wi-Fi 7 MLO Compatibility Notice
    root.appendChild(
      renderAlert(
        d.ieee80211r && d.ft_over_ds ? 'warn' : 'info',
        '802.11r/k/v 与 Wi-Fi 7 MLO 兼容性提示',
        h(
          'div',
          { style: { display: 'grid', gap: '4px' } },
          h('div', null, '• 802.11k（邻居测量）与 802.11v（BSS 引导）与 Wi-Fi 7 原位 MLO (zte-mld0) 良好协同，推荐长期保持开启。'),
          h('div', null, '• 802.11r (FT) 与 WPA3-SAE / MLO 共存时，须保证全部节点 Mobility Domain 一致且关闭 FT-over-DS（优先 FT-over-Air）；若老旧 IoT 或部分早期 MLO 终端出现切换断联，请关闭 802.11r 或将 IoT 移至独立 SSID。'),
          d.ieee80211r && d.ft_over_ds
            ? h('strong', { style: { color: 'var(--rc-deg-ink, #9a4e08)' } }, '⚠ 当前已勾选 FT-over-DS，在 MLO 场景下易触发部分手机快速切换握手失败，建议关闭 FT-over-DS！')
            : null
        )
      )
    );

    // Three Roaming Threshold Presets
    root.appendChild(
      renderCard(
        '漫游阈值三档预设（一键应用到下方参数）',
        h(
          'div',
          { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px' } },
          ...ROAM_PRESETS.map((p) => {
            const isSel = activePreset === p.id;
            return h(
              'div',
              {
                style: {
                  padding: '10px 12px',
                  borderRadius: '8px',
                  border: isSel ? '2px solid var(--accent-primary, #1464f7)' : '1px solid var(--border-default, #d6dee9)',
                  background: isSel ? 'var(--accent-soft, #e9f1ff)' : 'var(--bg-surface-alt, #f8fafc)',
                  display: 'grid',
                  gap: '6px',
                  alignContent: 'space-between',
                },
              },
              h(
                'div',
                null,
                h('strong', null, p.title),
                ' ',
                isSel ? h('span', { class: 'badge badge-ok' }, '当前匹配') : null,
                h('p', { style: { margin: '4px 0 0 0', fontSize: '12px', opacity: '0.85' } }, p.desc)
              ),
              h(
                'div',
                { style: { display: 'flex', justifyContent: 'flex-end' } },
                writeButton(
                  ctx,
                  {
                    class: `btn btn-sm ${isSel ? '' : 'btn-primary'}`.trim(),
                    onClick: () => {
                      Object.assign(d, p.values);
                      render();
                      notify(ctx, `已填充「${p.title}」漫游阈值预设，请点击保存生效`, 'info');
                    },
                  },
                  '选用此预设'
                )
              )
            );
          })
        )
      )
    );

    const form = h(
      'form',
      { onSubmit: save, style: { display: 'grid', gap: '12px' } },
      h(
        'div',
        { style: { display: 'flex', flexWrap: 'wrap', gap: '16px', fontSize: '13px' } },
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.ieee80211r,
            disabled: replay,
            onChange: (e) => {
              d.ieee80211r = e.target.checked;
              render();
            },
          }),
          '802.11r (快速漫游 FT)'
        ),
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.ieee80211k,
            disabled: replay,
            onChange: (e) => {
              d.ieee80211k = e.target.checked;
            },
          }),
          '802.11k (邻居报告)'
        ),
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.ieee80211v,
            disabled: replay,
            onChange: (e) => {
              d.ieee80211v = e.target.checked;
            },
          }),
          '802.11v (BSS 漫游引导)'
        ),
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.ft_over_ds,
            disabled: replay || !d.ieee80211r,
            onChange: (e) => {
              d.ft_over_ds = e.target.checked;
              render();
            },
          }),
          'FT-over-DS（MLO 建议关闭）'
        ),
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.band_steer,
            disabled: replay,
            onChange: (e) => {
              d.band_steer = e.target.checked;
            },
          }),
          '双频优选 (Band Steering)'
        ),
        h(
          'label',
          { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
          h('input', {
            type: 'checkbox',
            checked: d.roam_force,
            disabled: replay,
            onChange: (e) => {
              d.roam_force = e.target.checked;
            },
          }),
          '弱信号强制解除关联 (roam_force)'
        )
      ),
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '10px' } },
        h(
          'label',
          { class: 'field' },
          h('span', null, 'Mobility Domain (4 位 HEX)'),
          h('input', {
            class: 'input mono',
            maxlength: '4',
            disabled: replay || !d.ieee80211r,
            value: d.mobility_domain,
            onInput: (e) => {
              d.mobility_domain = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '2.4 GHz 漫游阈值 (dBm)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '-95',
            max: '-45',
            disabled: replay,
            value: String(d.roam_rssi_2g),
            onInput: (e) => {
              d.roam_rssi_2g = Number(e.target.value);
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '5 GHz 漫游阈值 (dBm)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '-95',
            max: '-45',
            disabled: replay,
            value: String(d.roam_rssi_5g),
            onInput: (e) => {
              d.roam_rssi_5g = Number(e.target.value);
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '频段引导阈值 (dBm)'),
          h('input', {
            class: 'input mono',
            type: 'number',
            min: '-95',
            max: '-45',
            disabled: replay,
            value: String(d.rssi_steer_threshold),
            onInput: (e) => {
              d.rssi_steer_threshold = Number(e.target.value);
            },
          })
        )
      ),
      h('div', { style: { display: 'flex', justifyContent: 'flex-end' } }, writeButton(ctx, { type: 'submit', class: 'btn btn-primary' }, '保存漫游配置'))
    );

    root.appendChild(renderCard('漫游协议与精细阈值配置', form));

    root.appendChild(
      renderCard(
        '最近漫游切换事件日志',
        renderDataTable(
          [
            { label: '时间', key: 'time', mono: true },
            { label: '终端 MAC', key: 'mac', mono: true },
            { label: '切换路径', render: (e) => `${e.from_ap || '--'} → ${e.to_ap || '--'}` },
            { label: 'RSSI (dBm)', key: 'rssi', mono: true },
            { label: '触发原因', key: 'reason' },
          ],
          d.events,
          '暂无近期终端漫游切换记录'
        )
      )
    );
  }

  await load();
  return root;
}
