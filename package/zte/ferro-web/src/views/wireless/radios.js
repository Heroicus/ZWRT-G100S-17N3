// FerroOS 4.0 M5.1 — Wi-Fi 7 Radios (2.4G / 5G / MLO + Real hostapd AP-ENABLED & Self-Heal Reload · Issue #24)
import {
  h,
  renderAlert,
  renderCard,
  renderReceiptBadge,
  renderSectionHeader,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  apiGetFirst,
  clearNode,
  getBoardContext,
  isReplay,
  notify,
  parseApiError,
  renderApiError,
  renderReceiptBar,
  writeButton,
} from './common.js';

const CH_2G = ['auto', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13'];
const CH_5G = ['auto', '36', '40', '44', '48', '52', '56', '60', '64', '149', '153', '157', '161', '165'];
const HT_2G = ['EHT20', 'EHT40', 'HE20', 'HE40', 'HT20', 'HT40'];
const HT_5G = ['EHT20', 'EHT40', 'EHT80', 'EHT160', 'HE80', 'HE160'];
const DFS_CHANNELS = new Set(['52', '56', '60', '64']);

function isApEnabled(radio) {
  if (typeof radio.ap_enabled === 'boolean') return radio.ap_enabled;
  const st = String(radio.ready_state || radio.hostapd_state || radio.state || '').toUpperCase();
  return st === 'AP-ENABLED' || st === 'ENABLED';
}

function normalizeRadios(raw) {
  const list = Array.isArray(raw?.radios) ? raw.radios : Array.isArray(raw?.devices) ? raw.devices : [];
  const radios = list.map((r, idx) => {
    const bandRaw = String(r.band || (idx === 0 ? '2g' : '5g')).toLowerCase();
    const is5g = bandRaw.includes('5');
    const hostapdState = String(
      r.ready_state || r.hostapd_state || (r.ap_enabled === true ? 'AP-ENABLED' : r.disabled ? 'DISABLED' : 'DEGRADED_NOT_ENABLED')
    );
    return {
      name: r.name || (is5g ? 'radio1' : 'radio0'),
      phy: r.primary_ifname || r.phy || (is5g ? 'phy0.1' : 'phy0.0'),
      band: is5g ? '5g' : '2g',
      disabled: Boolean(r.disabled ?? false),
      channel: String(r.channel ?? (is5g ? '36' : 'auto')),
      htmode: String(r.htmode || (is5g ? 'EHT160' : 'EHT40')),
      txpower: String(r.txpower ?? 'auto'),
      country: String(r.country || 'CN'),
      hostapd_state: hostapdState,
      ap_enabled: isApEnabled(r),
      beacon_set_done: r.beacon_set_done ?? (isApEnabled(r) ? true : false),
      clients: r.clients ?? r.sta_count ?? 0,
      temp_c: r.temp_c ?? r.temperature_c ?? null,
      error_detail: r.error_detail || r.reason || '',
      enfile_detected: Boolean(r.enfile_detected ?? false),
      vaps: Array.isArray(r.vaps) ? r.vaps : [],
      receipt: r.receipt || null,
    };
  });

  const mldGroups = Array.isArray(raw?.mld_groups) ? raw.mld_groups : [];
  return {
    radios,
    mlo_enabled: Boolean(raw?.mlo_enabled ?? raw?.mlo?.enabled ?? mldGroups.length > 0),
    mlo_ifname: raw?.mlo_ifname || raw?.mlo?.ifname || mldGroups[0] || 'zte-mld0',
    woe_enabled: Boolean(raw?.woe_enabled ?? true),
    receipt: raw?.receipt || null,
  };
}

export async function renderRadiosSubView(ctx) {
  const root = h('div', { class: 'stack wireless-radios-view', style: { display: 'grid', gap: '12px' } });
  const boardCtx = getBoardContext(ctx);
  const state = {
    loading: true,
    error: null,
    data: null,
    reloadingRadio: null,
    lastReceipt: null,
  };

  async function load() {
    state.loading = true;
    state.error = null;
    render();
    try {
      const raw = await apiGetFirst(ctx, ['/api/v2/wireless/radios', '/api/v2/wireless/wifi7']);
      state.data = normalizeRadios(raw);
    } catch (err) {
      state.error = err;
    } finally {
      state.loading = false;
      render();
    }
  }

  async function saveRadio(radio) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止修改无线射频参数', 'warn');
      return;
    }
    if (radio.band === '2g' && (radio.htmode.includes('80') || radio.htmode.includes('160'))) {
      notify(ctx, '2.4 GHz 射频硬件护栏仅允许 20 MHz / 40 MHz 频宽', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/wireless/radios', {
        action: 'update',
        device: radio.name,
        radio: radio.name,
        band: radio.band,
        disabled: radio.disabled,
        channel: radio.channel,
        htmode: radio.htmode,
        txpower: String(radio.txpower || 'auto'),
        country: radio.country,
        mlo_enabled: state.data?.mlo_enabled,
      });
      state.lastReceipt = res?.receipt || null;
      notify(ctx, `射频 ${radio.name} 配置已提交，等待 hostapd AP-ENABLED 实测就绪`, 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `保存失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  async function selfHealReload(radio) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止执行单射频自愈重载', 'warn');
      return;
    }
    state.reloadingRadio = radio.name;
    render();
    try {
      const res = await ctx.api.post('/api/v2/wireless/radios', {
        action: 'self_heal_reload',
        device: radio.name,
        radio: radio.name,
        band: radio.band,
      });
      state.lastReceipt = res?.receipt || null;
      notify(ctx, `已对 ${radio.name} 触发单射频自愈重载（wifi down → 清理残留 → wifi up）`, 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `自愈重载失败 [${e.code}]: ${e.message}`, 'danger');
    } finally {
      state.reloadingRadio = null;
      render();
    }
  }

  async function saveMloToggle(enabled) {
    if (isReplay(ctx)) {
      notify(ctx, '只读回放模式下禁止切换 MLO 开关', 'warn');
      return;
    }
    try {
      const res = await ctx.api.post('/api/v2/wireless/radios', {
        action: 'set_mlo',
        mlo_enabled: enabled,
      });
      state.lastReceipt = res?.receipt || null;
      notify(ctx, `原位 MLO (${state.data?.mlo_ifname || 'zte-mld0'}) 已${enabled ? '启用' : '关闭'}`, 'ok');
      await load();
    } catch (err) {
      const e = parseApiError(err);
      state.error = err;
      notify(ctx, `MLO 切换失败 [${e.code}]: ${e.message}`, 'danger');
      render();
    }
  }

  function renderRadioCard(r) {
    const replay = isReplay(ctx);
    const is5g = r.band === '5g';
    const ready = !r.disabled && r.ap_enabled;
    const falseStart = !r.disabled && !r.ap_enabled;
    const chList = is5g ? CH_5G : CH_2G;
    const htList = is5g ? HT_5G : HT_2G;
    const isDfs = is5g && (DFS_CHANNELS.has(r.channel) || r.htmode.includes('160'));

    const stateBadge = r.disabled
      ? h('span', { class: 'badge badge-muted' }, '已关闭 (DISABLED)')
      : ready
      ? h('span', { class: 'badge badge-ok' }, '● hostapd AP-ENABLED 就绪')
      : h('span', { class: 'badge badge-danger' }, `✕ 未就绪 (${r.hostapd_state})`);

    const bodyNodes = [];

    if (falseStart) {
      bodyNodes.push(
        renderAlert(
          'danger',
          `射频 ${r.name} 未达到真实 hostapd AP-ENABLED 就绪态（疑似假启动）`,
          h(
            'div',
            { style: { display: 'grid', gap: '6px' } },
            h(
              'div',
              null,
              `UCI 配置为启用，但真实 hostapd 状态为 `,
              h('strong', { class: 'mono' }, r.hostapd_state),
              `（beacon_set_done=${String(r.beacon_set_done)}${r.enfile_detected ? ' · 检测到 -ENFILE' : ''}）。`,
              r.error_detail ? ` 详情: ${r.error_detail}` : ' 可能因多回程接口冲突或信标未落盘导致终端搜不到信号。'
            ),
            h(
              'div',
              null,
              writeButton(
                ctx,
                {
                  class: 'btn btn-sm btn-danger',
                  disabled: state.reloadingRadio === r.name,
                  onClick: () => selfHealReload(r),
                },
                state.reloadingRadio === r.name ? `正在自愈重载 ${r.name}...` : `单射频自愈重载 (${r.name})`
              )
            )
          )
        )
      );
    }

    bodyNodes.push(
      h(
        'div',
        { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '8px' } },
        h(
          'label',
          { class: 'field' },
          h('span', null, '射频开关'),
          h(
            'select',
            {
              class: 'select',
              disabled: replay,
              onChange: (e) => {
                r.disabled = e.target.value === '1';
              },
            },
            h('option', { value: '0', selected: !r.disabled }, '启用'),
            h('option', { value: '1', selected: r.disabled }, '停用')
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '工作信道'),
          h(
            'select',
            {
              class: 'select mono',
              disabled: replay,
              onChange: (e) => {
                r.channel = e.target.value;
                render();
              },
            },
            ...chList.map((ch) =>
              h('option', { value: ch, selected: r.channel === ch }, DFS_CHANNELS.has(ch) ? `CH ${ch} (DFS 雷达)` : ch === 'auto' ? '自动 (Auto)' : `CH ${ch}`)
            )
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, is5g ? '频宽 (Wi-Fi 7 EHT)' : '频宽 (2.4G 护栏 ≤40MHz)'),
          h(
            'select',
            {
              class: 'select mono',
              disabled: replay,
              onChange: (e) => {
                r.htmode = e.target.value;
                render();
              },
            },
            ...htList.map((m) => h('option', { value: m, selected: r.htmode === m }, m))
          )
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '发射功率 (dBm)'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: r.txpower,
            placeholder: 'auto 或 10..23',
            onInput: (e) => {
              r.txpower = e.target.value;
            },
          })
        ),
        h(
          'label',
          { class: 'field' },
          h('span', null, '国家码'),
          h('input', {
            class: 'input mono',
            disabled: replay,
            value: r.country,
            onInput: (e) => {
              r.country = e.target.value.toUpperCase();
            },
          })
        )
      )
    );

    if (isDfs) {
      bodyNodes.push(
        h(
          'div',
          { style: { fontSize: '12px', color: 'var(--rc-deg-ink, #9a4e08)' } },
          'CN 合规提示：5 GHz 160 MHz 或 CH 52–64 涉及 DFS 雷达信道，切换后可能触发约 60 秒 CAC 静默检测（默认关闭后台雷达）。'
        )
      );
    }

    if (r.vaps.length > 0) {
      bodyNodes.push(
        h(
          'div',
          { class: 'mono', style: { fontSize: '11.5px', opacity: '0.84', display: 'flex', flexWrap: 'wrap', gap: '6px' } },
          ...r.vaps.map((v) =>
            h(
              'span',
              { class: `badge ${v.ap_enabled ? 'badge-ok' : 'badge-warn'}` },
              `${v.ifname || v.ssid}: ${v.ap_enabled ? 'AP-ENABLED' : v.hostapd_state || 'NOT_READY'}`
            )
          )
        )
      );
    }

    return renderCard(
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%', flexWrap: 'wrap', gap: '8px' } },
        h('h3', { style: { margin: '0' } }, `${is5g ? '5 GHz' : '2.4 GHz'} 射频 (${r.name} · ${r.phy})`),
        h(
          'div',
          { style: { display: 'flex', gap: '6px', alignItems: 'center' } },
          stateBadge,
          r.receipt ? renderReceiptBadge(r.receipt) : null
        )
      ),
      h('div', { style: { display: 'grid', gap: '10px' } }, ...bodyNodes),
      h(
        'div',
        { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' } },
        h('span', { class: 'mono', style: { fontSize: '12px', opacity: '0.82' } }, `关联终端: ${r.clients} · 射频温度: ${r.temp_c !== null ? `${r.temp_c}°C` : '--'}`),
        h(
          'div',
          { style: { display: 'flex', gap: '6px' } },
          writeButton(
            ctx,
            {
              class: 'btn btn-sm',
              disabled: state.reloadingRadio === r.name,
              onClick: () => selfHealReload(r),
            },
            state.reloadingRadio === r.name ? '自愈重载中...' : '单射频自愈重载'
          ),
          writeButton(ctx, { class: 'btn btn-sm btn-primary', onClick: () => saveRadio(r) }, '保存此射频')
        )
      )
    );
  }

  function render() {
    clearNode(root);
    const d = state.data;
    const tcfLabel =
      boardCtx.board_id === 'g100s-17n3'
        ? 'MT7993 WOE + 18 MiB TCF 池'
        : 'MT7993 WOE（本板无 TCF 池，标准路径）';

    root.appendChild(
      renderSectionHeader(
        'Wi-Fi 7 双频射频与原位 MLO 控制',
        '严格按真实 hostapd AP-ENABLED 展示射频就绪状态（绝不将 UCI 启用误报为已发射信标），未就绪直接高亮告警并提供单射频自愈重载。',
        h(
          'div',
          { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
          d?.receipt ? renderReceiptBadge(d.receipt) : null,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '刷新实态')
        )
      )
    );

    if (state.error) root.appendChild(renderApiError(state.error, load));
    if (state.lastReceipt) root.appendChild(renderReceiptBar(state.lastReceipt, '射频操作 5D 收据'));
    if (state.loading && !d) {
      root.appendChild(h('div', { class: 'empty-box' }, '正在读取 MT7993 射频配置与 hostapd AP-ENABLED 实时状态...'));
      return;
    }
    if (!d) return;

    const readyCount = d.radios.filter((r) => !r.disabled && r.ap_enabled).length;
    const faultCount = d.radios.filter((r) => !r.disabled && !r.ap_enabled).length;

    root.appendChild(
      h(
        'div',
        { class: 'stat-grid', style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '10px' } },
        renderStatTile('hostapd AP-ENABLED', `${readyCount} / ${d.radios.length}`, faultCount > 0 ? `${faultCount} 路未就绪告警` : '全部已启用射频就绪', faultCount > 0 ? 'danger' : readyCount > 0 ? 'ok' : 'muted'),
        renderStatTile('原位 MLO (zte-mld0)', d.mlo_enabled ? '已启用' : '未启用', '2.4G + 5G 原位协同，无伪热点', d.mlo_enabled ? 'ok' : 'muted'),
        renderStatTile('无线硬件卸载', d.woe_enabled ? 'WOE 启用' : '标准路径', tcfLabel, 'info')
      )
    );

    // MLO Master Control Card
    root.appendChild(
      renderCard(
        'Wi-Fi 7 原位 MLO（Multi-Link Operation）开关',
        h(
          'div',
          { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' } },
          h(
            'div',
            { style: { fontSize: '12.5px' } },
            h('strong', { class: 'mono' }, d.mlo_ifname),
            '：在现有 2.4 GHz + 5 GHz 主 SSID 上原位开启双频协同（须搭配 WPA3-SAE 或 WPA2/WPA3 混合加密），绝不创建多余伪 MLO 专用 SSID。'
          ),
          writeButton(
            ctx,
            {
              class: `btn btn-sm ${d.mlo_enabled ? '' : 'btn-primary'}`.trim(),
              onClick: () => saveMloToggle(!d.mlo_enabled),
            },
            d.mlo_enabled ? '关闭原位 MLO' : '启用原位 MLO'
          )
        )
      )
    );

    if (d.radios.length === 0) {
      root.appendChild(h('div', { class: 'empty-box' }, '当前未检测到无线射频设备（/etc/config/wireless 无 wifi-device 节）。'));
      return;
    }

    for (const r of d.radios) {
      root.appendChild(renderRadioCard(r));
    }
  }

  await load();
  return root;
}
