// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Multi-WAN & PPPoE Dial Console

import {
  h,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const PROTO_OPTIONS = [
  ['pppoe', 'PPPoE 宽带拨号'],
  ['dhcp', 'DHCP 自动获取'],
  ['static', '静态 IP'],
  ['dhcpv6', 'DHCPv6'],
];

const IPV6_MODES = [
  ['auto', '自动协商 (auto)'],
  ['1', '强制启用 (1)'],
  ['0', '关闭 (0)'],
];

const DIAL_ERROR_MAP = {
  AUTH_FAILED: '宽带认证失败（账号或密码错误）',
  USER_REQUEST: '连接已手动或由对端断开',
  NO_DEVICE: '底层物理设备不存在',
  PEER_NOT_RESPONDING: '运营商宽带服务器无响应',
  LOST_CARRIER: '底层物理链路中断',
  DEVICE_CLAIM_FAILED: '物理设备被占用冲突',
  NOT_FOUND: '网络接口未注册',
  CONNECT_FAILED: '拨号建链失败',
};

const LINE_NAME_RE = /^wan[a-z0-9_]{0,12}$/i;
const REDIAL_POLL_INTERVAL_MS = 1500;
const REDIAL_POLL_MAX_TICKS = 6;

function splitDeviceVlan(line) {
  if (line?.lower_device) {
    return { base: line.lower_device, vlan: Number(line.vlan_id || 0) };
  }
  const raw = String(line?.device || 'pon');
  const dot = raw.lastIndexOf('.');
  if (dot > 0) {
    const maybeVid = Number(raw.slice(dot + 1));
    if (Number.isInteger(maybeVid) && maybeVid >= 1 && maybeVid <= 4094) {
      return { base: raw.slice(0, dot), vlan: maybeVid };
    }
  }
  return { base: raw, vlan: Number(line?.vlan_id || 0) };
}

function nextSuggestedLineName(existingIds) {
  const taken = new Set((existingIds || []).map((s) => String(s).toLowerCase()));
  if (!taken.has('wan')) return 'wan';
  for (let i = 2; i <= 16; i += 1) {
    const candidate = `wan${i}`;
    if (!taken.has(candidate)) return candidate;
  }
  return `wan${Date.now() % 100}`;
}

function normalizeDialErrors(rawErrors) {
  if (!Array.isArray(rawErrors)) return [];
  const out = [];
  for (const item of rawErrors) {
    if (!item) continue;
    if (typeof item === 'string') {
      const code = item.trim();
      if (!code) continue;
      out.push({ code, label: DIAL_ERROR_MAP[code] || code });
    } else if (typeof item === 'object') {
      const code = String(item.code || item.error || item.message || '').trim();
      if (!code) continue;
      const mapped = DIAL_ERROR_MAP[code] || item.message || code;
      out.push({ code, label: mapped === code ? code : `${mapped} (${code})` });
    }
  }
  return out;
}

function extractLineIp(line) {
  return String(line?.ip || line?.ipaddr || line?.ipv4 || line?.ipv6 || line?.ipv6addr || '').trim();
}

function isLineOnline(line) {
  if (!line || line.disabled === true) return false;
  if (typeof line.ubus_up === 'boolean') return line.ubus_up;
  if (typeof line.up === 'boolean') return line.up;
  return line.link_up === true;
}

function isPhysicalCarrierUp(line) {
  if (typeof line?.carrier === 'boolean') return line.carrier;
  if (typeof line?.physical_up === 'boolean') return line.physical_up;
  return null;
}

function resolveLineStatus(line, isRedialing) {
  const errors = normalizeDialErrors(line?.errors);
  const online = isLineOnline(line);
  const carrier = isPhysicalCarrierUp(line);

  if (line?.disabled === true) {
    return { tone: 'warn', label: '已停用', detail: '', errors, online: false, pending: false };
  }
  if (isRedialing || line?.pending === true) {
    return {
      tone: 'info',
      label: '拨号中…',
      detail: carrier === true ? '物理口已联通，等待分配地址' : '正在重新建链',
      errors,
      online: false,
      pending: true,
    };
  }
  if (errors.length > 0 && !online) {
    return {
      tone: 'danger',
      label: '拨号失败',
      detail: errors[0].label,
      errors,
      online: false,
      pending: false,
    };
  }
  if (online) {
    const uptime = Number(line?.uptime || 0);
    return {
      tone: 'ok',
      label: '已连接',
      detail: uptime > 0 ? `运行 ${fmtDuration(uptime)}` : '',
      errors,
      online: true,
      pending: false,
    };
  }
  if (carrier === true) {
    return {
      tone: 'warn',
      label: '物理在线 · 未拨通',
      detail: '光口/网口已联通，尚未获取拨号地址',
      errors,
      online: false,
      pending: false,
    };
  }
  return { tone: 'muted', label: '未连接', detail: '', errors, online: false, pending: false };
}

function extractDialLogLines(res) {
  if (!res) return [];
  if (Array.isArray(res.lines)) return res.lines.map((l) => String(l));
  if (Array.isArray(res.logs)) return res.logs.map((l) => String(l));
  if (Array.isArray(res.entries)) {
    return res.entries.map((e) => (typeof e === 'string' ? e : [e.ts || e.time, e.tag || e.daemon, e.message || e.text].filter(Boolean).join(' ')));
  }
  const text = typeof res.log === 'string'
    ? res.log
    : typeof res.output === 'string'
      ? res.output
      : typeof res.text === 'string'
        ? res.text
        : '';
  return text ? text.split(/\r?\n/).filter((l) => l.trim().length > 0) : [];
}

function openDialLogModal(ctx) {
  let allLines = [];
  let onlyErrors = false;
  let keyword = '';
  let loading = true;
  let loadError = null;

  const root = h('div', { class: 'stack', style: { gap: '12px' } });
  const toolbar = h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } });
  const countBadge = renderBadge('muted', '读取中…');
  const logHost = h('div', null);

  const searchIn = h('input', {
    type: 'text',
    class: 'input mono',
    style: { flex: '1', minWidth: '160px', height: '32px', fontSize: '12.5px' },
    placeholder: '搜索关键词（如 pppd、AUTH、PADT、IP）',
    onInput: () => {
      keyword = searchIn.value.trim().toLowerCase();
      drawLogs();
    },
  });

  const allPill = h('button', { type: 'button', class: 'scenario-pill active' }, '全部日志');
  const errPill = h('button', { type: 'button', class: 'scenario-pill' }, '仅错误与断开');
  const refreshBtn = h('button', { type: 'button', class: 'btn btn-sm' }, '刷新日志');

  function syncPills() {
    allPill.className = `scenario-pill ${!onlyErrors ? 'active' : ''}`.trim();
    errPill.className = `scenario-pill ${onlyErrors ? 'active' : ''}`.trim();
  }

  allPill.addEventListener('click', () => {
    onlyErrors = false;
    syncPills();
    drawLogs();
  });
  errPill.addEventListener('click', () => {
    onlyErrors = true;
    syncPills();
    drawLogs();
  });

  function isErrorLine(line) {
    return /error|fail|auth_failed|timeout|terminated|padt|refused|no response|lost carrier|denied/i.test(line);
  }

  function isOkLine(line) {
    return /local\s+ip|remote\s+ip|authentication succeeded|connected|interface .* is now up|primary dns/i.test(line);
  }

  function filteredLines() {
    return allLines.filter((line) => {
      if (onlyErrors && !isErrorLine(line)) return false;
      if (keyword && !line.toLowerCase().includes(keyword)) return false;
      return true;
    });
  }

  function drawLogs() {
    clearEl(logHost);
    if (loading) {
      countBadge.textContent = '读取中…';
      logHost.appendChild(h('div', { class: 'empty-box' }, '正在拉取近期 pppd / netifd 拨号日志…'));
      return;
    }
    if (loadError) {
      countBadge.textContent = '读取失败';
      logHost.appendChild(renderErrorBox('无法读取拨号日志', loadError));
      return;
    }
    const items = filteredLines();
    countBadge.textContent = `显示 ${items.length} / ${allLines.length} 行`;
    if (items.length === 0) {
      logHost.appendChild(
        h(
          'div',
          { class: 'empty-box' },
          allLines.length === 0 ? '暂无近期拨号日志（pppd / netifd 尚无记录）' : '没有符合当前筛选条件的日志行'
        )
      );
      return;
    }

    const box = h(
      'div',
      { class: 'code-block', style: { maxHeight: '380px', fontSize: '12px', lineHeight: '1.65' } },
      ...items.map((line) => {
        const color = isErrorLine(line) ? 'var(--red)' : isOkLine(line) ? 'var(--green)' : 'var(--ink)';
        return h('div', { style: { color, wordBreak: 'break-word' } }, line);
      })
    );
    logHost.appendChild(box);
  }

  async function fetchLogs() {
    loading = true;
    loadError = null;
    refreshBtn.disabled = true;
    drawLogs();
    try {
      const res = await ctx.api.get('/api/v2/wan/dial-log');
      allLines = extractDialLogLines(res);
    } catch (err) {
      loadError = err;
    } finally {
      loading = false;
      refreshBtn.disabled = false;
      drawLogs();
    }
  }

  refreshBtn.addEventListener('click', () => fetchLogs());

  toolbar.appendChild(allPill);
  toolbar.appendChild(errPill);
  toolbar.appendChild(searchIn);
  toolbar.appendChild(countBadge);
  toolbar.appendChild(refreshBtn);

  root.appendChild(toolbar);
  root.appendChild(logHost);

  const copyBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm',
      onClick: async () => {
        const text = filteredLines().join('\n');
        if (!text) {
          ctx.store.toast('当前没有可复制的日志内容', 'warn');
          return;
        }
        try {
          if (globalThis.navigator?.clipboard?.writeText) {
            await globalThis.navigator.clipboard.writeText(text);
            ctx.store.toast('拨号日志已复制到剪贴板', 'ok');
          } else {
            ctx.store.toast('当前浏览器不支持自动复制，请手动选择日志文本', 'info');
          }
        } catch {
          ctx.store.toast('复制失败，请手动选中日志内容复制', 'warn');
        }
      },
    },
    '复制日志'
  );

  const footer = h(
    'div',
    { class: 'row' },
    copyBtn,
    h('button', { type: 'button', class: 'btn btn-primary', onClick: () => ctx.store.closeModal() }, '关闭')
  );

  ctx.store.openModal('宽带拨号日志 (pppd / netifd)', root, footer);
  return fetchLogs();
}

function openLineModal(ctx, { mode, line, physPorts, existingIds, onSaved }) {
  const isEdit = mode === 'edit';
  const isReplay = ctx.api.isReplayMode();
  const initDev = isEdit ? splitDeviceVlan(line) : { base: physPorts[0] || 'pon', vlan: 0 };
  const suggestedName = isEdit ? line.logical_wan_id : nextSuggestedLineName(existingIds);
  const defaultMetric = isEdit ? Number(line.metric ?? 10) : Math.max(10, (existingIds.length + 1) * 10);

  const nameIn = h('input', {
    class: 'input mono',
    value: suggestedName,
    disabled: isEdit || isReplay,
    placeholder: '必须以 wan 开头，如 wan2',
  });
  nameIn.value = suggestedName;

  const protoSel = h(
    'select',
    { class: 'select', disabled: isReplay },
    ...PROTO_OPTIONS.map(([v, lbl]) => h('option', { value: v, selected: (line?.proto || 'pppoe') === v }, lbl))
  );
  protoSel.value = line?.proto || 'pppoe';

  const devIn = h('input', {
    class: 'input mono',
    value: initDev.base,
    disabled: isReplay,
    placeholder: '例如 pon、lan5、usb0',
  });
  devIn.value = initDev.base;

  const vlanIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 0,
    max: 4094,
    value: initDev.vlan > 0 ? String(initDev.vlan) : '',
    disabled: isReplay,
    placeholder: '0 或留空表示不带 VLAN',
  });
  vlanIn.value = initDev.vlan > 0 ? String(initDev.vlan) : '';

  const weightIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 1,
    max: 100,
    value: String(line?.weight ?? 1),
    disabled: isReplay,
  });
  weightIn.value = String(line?.weight ?? 1);

  const metricIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 1,
    max: 9999,
    value: String(defaultMetric),
    disabled: isReplay,
  });
  metricIn.value = String(defaultMetric);

  const userIn = h('input', {
    class: 'input mono',
    value: line?.username || '',
    disabled: isReplay,
    placeholder: isEdit ? '留空保持原宽带账号不变' : '请输入宽带拨号账号',
  });
  userIn.value = line?.username || '';

  let showPass = false;
  const passIn = h('input', {
    class: 'input mono',
    style: { flex: '1', minWidth: '0' },
    type: 'password',
    disabled: isReplay,
    placeholder: isEdit ? '留空保持原宽带密码不变' : '请输入宽带拨号密码',
  });
  const passToggleBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-sm',
      style: { flex: 'none' },
      disabled: isReplay,
      onClick: () => {
        showPass = !showPass;
        passIn.setAttribute('type', showPass ? 'text' : 'password');
        passToggleBtn.textContent = showPass ? '隐藏' : '显示';
      },
    },
    '显示'
  );

  const keepaliveIn = h('input', {
    class: 'input mono',
    value: line?.keepalive || '',
    disabled: isReplay,
    placeholder: '可选，例如 6 30（失败次数 间隔秒）',
  });
  keepaliveIn.value = line?.keepalive || '';

  const ipv6Sel = h(
    'select',
    { class: 'select', disabled: isReplay },
    ...IPV6_MODES.map(([v, lbl]) => h('option', { value: v, selected: String(line?.ipv6 || 'auto') === v }, lbl))
  );
  ipv6Sel.value = String(line?.ipv6 || 'auto');

  const ipIn = h('input', {
    class: 'input mono',
    value: line?.ip || line?.ipaddr || '',
    disabled: isReplay,
    placeholder: '例如 192.168.1.2',
  });
  ipIn.value = line?.ip || line?.ipaddr || '';
  const maskIn = h('input', {
    class: 'input mono',
    value: line?.netmask || '255.255.255.0',
    disabled: isReplay,
    placeholder: '255.255.255.0',
  });
  maskIn.value = line?.netmask || '255.255.255.0';
  const gwIn = h('input', {
    class: 'input mono',
    value: line?.gateway || '',
    disabled: isReplay,
    placeholder: '例如 192.168.1.1',
  });
  gwIn.value = line?.gateway || '';

  const pppoeBox = h(
    'div',
    { class: 'form-grid' },
    h('div', { class: 'field' }, h('label', null, '宽带账号 (PPPoE)'), userIn),
    h(
      'div',
      { class: 'field' },
      h('label', null, '宽带密码 (PPPoE)'),
      h('div', { class: 'row', style: { flexWrap: 'nowrap', gap: '6px' } }, passIn, passToggleBtn)
    ),
    h('div', { class: 'field' }, h('label', null, 'LCP 保活 (keepalive)'), keepaliveIn),
    h('div', { class: 'field' }, h('label', null, 'PPPoE IPv6 协商'), ipv6Sel)
  );
  const staticBox = h(
    'div',
    { class: 'form-grid' },
    h('div', { class: 'field' }, h('label', null, 'IPv4 地址'), ipIn),
    h('div', { class: 'field' }, h('label', null, '子网掩码'), maskIn),
    h('div', { class: 'field' }, h('label', null, '默认网关'), gwIn)
  );

  const devPreview = h('span', { class: 'mono', style: { fontWeight: 620, color: 'var(--blue)' } }, '');
  const updatePreview = () => {
    const base = devIn.value.trim() || 'pon';
    const vid = Number(vlanIn.value || 0);
    devPreview.textContent = vid > 0 && vid <= 4094 && !base.includes('.') ? `${base}.${vid}` : base;
  };
  const syncProtoBoxes = () => {
    pppoeBox.style.display = protoSel.value === 'pppoe' ? '' : 'none';
    staticBox.style.display = protoSel.value === 'static' ? '' : 'none';
  };
  devIn.addEventListener('input', updatePreview);
  vlanIn.addEventListener('input', updatePreview);
  protoSel.addEventListener('change', syncProtoBoxes);
  updatePreview();
  syncProtoBoxes();

  const quickDevs = Array.from(new Set([...(physPorts || []), 'pon', 'lan5', 'usb0'])).filter(Boolean);
  const devPills = h(
    'div',
    { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
    h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '快捷选择设备：'),
    ...quickDevs.map((devName) =>
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-sm',
          disabled: isReplay,
          onClick: () => {
            devIn.value = devName;
            updatePreview();
          },
        },
        devName
      )
    )
  );

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', null, '线路名称'), nameIn),
      h('div', { class: 'field' }, h('label', null, '拨号协议'), protoSel),
      h('div', { class: 'field' }, h('label', null, '物理设备'), devIn),
      h('div', { class: 'field' }, h('label', null, 'VLAN ID (0-4094)'), vlanIn),
      h('div', { class: 'field' }, h('label', null, '负载权重 (1-100)'), weightIn),
      h('div', { class: 'field' }, h('label', null, '路由跃点数 (Metric)'), metricIn)
    ),
    devPills,
    pppoeBox,
    staticBox,
    h(
      'div',
      { class: 'switch-row', style: { fontSize: '12.5px' } },
      h('span', { style: { color: 'var(--muted)' } }, '最终绑定逻辑设备（防火墙默认归属 WAN 区域）'),
      devPreview
    )
  );

  const submitBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      disabled: isReplay,
      onClick: async () => {
        const lineName = nameIn.value.trim();
        if (!lineName || !LINE_NAME_RE.test(lineName)) {
          ctx.store.toast('线路名称必须以 wan 开头，仅允许字母、数字与下划线（如 wan2）', 'warn');
          return;
        }
        if (!isEdit && existingIds.some((id) => id.toLowerCase() === lineName.toLowerCase())) {
          ctx.store.toast(`线路 ${lineName} 已存在，请换一个名称`, 'warn');
          return;
        }
        const baseDev = devIn.value.trim();
        if (!baseDev) {
          ctx.store.toast('请填写物理绑定设备（如 pon 或 lan5）', 'warn');
          return;
        }
        const vid = vlanIn.value.trim() === '' ? 0 : Number(vlanIn.value);
        if (!Number.isInteger(vid) || vid < 0 || vid > 4094) {
          ctx.store.toast('VLAN ID 必须为 0 到 4094 之间的整数', 'warn');
          return;
        }
        const weight = Number(weightIn.value || 1);
        const metric = Number(metricIn.value || 10);
        if (!Number.isInteger(weight) || weight < 1 || weight > 100) {
          ctx.store.toast('负载权重必须为 1 到 100 之间的整数', 'warn');
          return;
        }
        if (!Number.isInteger(metric) || metric < 1 || metric > 9999) {
          ctx.store.toast('跃点数必须为 1 到 9999 之间的整数', 'warn');
          return;
        }

        const fullDevice = vid > 0 && !baseDev.includes('.') ? `${baseDev}.${vid}` : baseDev;
        const payload = {
          action: isEdit ? 'save' : 'create',
          name: lineName,
          logical_wan_id: lineName,
          proto: protoSel.value,
          device: fullDevice,
          lower_device: baseDev,
          vlan_id: vid,
          weight,
          metric,
          zone: line?.zone || 'wan',
        };
        if (!isEdit) payload.auto = true;

        if (protoSel.value === 'pppoe') {
          if (userIn.value.trim()) payload.username = userIn.value.trim();
          if (passIn.value) payload.password = passIn.value;
          payload.ipv6 = ipv6Sel.value;
          if (keepaliveIn.value.trim()) payload.keepalive = keepaliveIn.value.trim();
        } else if (protoSel.value === 'static') {
          if (ipIn.value.trim()) payload.ipaddr = ipIn.value.trim();
          if (maskIn.value.trim()) payload.netmask = maskIn.value.trim();
          if (gwIn.value.trim()) payload.gateway = gwIn.value.trim();
        }

        submitBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/wan/multiwan', payload);
          ctx.store.closeModal();
          ctx.store.toast(isEdit ? `线路 ${lineName} 配置已保存` : `已新增线路 ${lineName}（已加入 WAN 防火墙区域）`, 'ok');
          if (onSaved) await onSaved();
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
          submitBtn.disabled = isReplay;
        }
      },
    },
    isEdit ? '保存修改' : '创建线路'
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    submitBtn
  );

  ctx.store.openModal(isEdit ? `编辑线路 · ${line.logical_wan_id}` : '新增多拨 / 多线', body, footer);
}

function openDeleteLineModal(ctx, line, onDeleted) {
  const isReplay = ctx.api.isReplayMode();
  const confirmBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-danger',
      disabled: isReplay,
      onClick: async () => {
        confirmBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/wan/multiwan', {
            action: 'delete',
            name: line.logical_wan_id,
            logical_wan_id: line.logical_wan_id,
          });
          ctx.store.closeModal();
          ctx.store.toast(`已移除线路 ${line.logical_wan_id}`, 'warn');
          if (onDeleted) await onDeleted();
        } catch (err) {
          ctx.store.toast(`移除失败：${err?.message || err}`, 'danger');
          confirmBtn.disabled = isReplay;
        }
      },
    },
    '确认移除'
  );
  ctx.store.openModal(
    `移除线路 · ${line.logical_wan_id}`,
    h('p', { style: { fontSize: '13.5px', lineHeight: '1.6' } }, `确定移除多线配置「${line.logical_wan_id}」（设备 ${line.device || '--'}）吗？操作后将重载网络路由表。`),
    h(
      'div',
      { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      confirmBtn
    )
  );
}

export async function renderMultiwanTab(ctx) {
  const wrap = h('div', { class: 'stack' });
  const isReplay = ctx.api.isReplayMode();
  const redialingIds = new Set();
  const pollTimers = new Map();
  let lastData = null;

  function stopPoll(id) {
    const t = pollTimers.get(id);
    if (t) {
      clearTimeout(t);
      pollTimers.delete(id);
    }
  }

  function findLineById(data, id) {
    return (data?.lines || []).find((l) => l.logical_wan_id === id) || null;
  }

  function checkRedialConvergence(target, prev) {
    if (!target) return { done: false };
    const errs = normalizeDialErrors(target.errors);
    const online = isLineOnline(target);
    const pending = target.pending === true;
    const ip = extractLineIp(target);
    const uptime = target.uptime != null ? Number(target.uptime) : null;

    if (!online && !pending && errs.length > 0) {
      return { done: true, ok: false, error: errs[0].label };
    }
    if (online && !pending) {
      const ipChanged = Boolean(ip && ip !== prev.ip);
      const uptimeReset = uptime !== null && (prev.uptime === null || uptime < prev.uptime);
      const cameOnline = !prev.online;
      if (ipChanged || uptimeReset || cameOnline) {
        return { done: true, ok: true, ip, uptime };
      }
    }
    return { done: false, online, pending, ip, uptime };
  }

  function scheduleRedialPoll(id, prev, tick) {
    stopPoll(id);
    const timer = setTimeout(async () => {
      pollTimers.delete(id);
      if (!redialingIds.has(id) || wrap.isConnected === false) {
        redialingIds.delete(id);
        return;
      }
      let fresh;
      try {
        fresh = await ctx.api.get('/api/v2/wan/multiwan');
      } catch {
        if (tick < REDIAL_POLL_MAX_TICKS) {
          scheduleRedialPoll(id, prev, tick + 1);
        } else {
          redialingIds.delete(id);
          if (lastData) renderContent(lastData);
        }
        return;
      }

      lastData = fresh;
      const target = findLineById(fresh, id);
      const conv = checkRedialConvergence(target, prev);

      if (conv.done) {
        redialingIds.delete(id);
        renderContent(fresh);
        if (conv.ok) {
          const detail = [conv.ip, conv.uptime > 0 ? `运行 ${fmtDuration(conv.uptime)}` : ''].filter(Boolean).join(' · ');
          ctx.store.toast(`线路 ${id} 重拨成功${detail ? `（${detail}）` : ''}`, 'ok');
        } else {
          ctx.store.toast(`线路 ${id} 拨号失败：${conv.error}`, 'danger');
        }
        return;
      }

      if (tick >= REDIAL_POLL_MAX_TICKS) {
        redialingIds.delete(id);
        renderContent(fresh);
        if (conv.pending) {
          ctx.store.toast(`线路 ${id} 仍在拨号协商中，可点击「查看拨号日志」跟踪进度`, 'info');
        } else if (conv.online) {
          ctx.store.toast(`线路 ${id} 已在线${conv.ip ? `（${conv.ip}）` : ''}`, 'ok');
        } else {
          ctx.store.toast(`线路 ${id} 暂未拨通，请点击「查看拨号日志」排查原因`, 'warn');
        }
        return;
      }

      renderContent(fresh);
      scheduleRedialPoll(id, prev, tick + 1);
    }, REDIAL_POLL_INTERVAL_MS);
    pollTimers.set(id, timer);
  }

  async function triggerRedial(line, btn) {
    if (isReplay) return;
    const id = line?.logical_wan_id || 'wan';
    if (redialingIds.has(id)) return;

    const prev = {
      online: isLineOnline(line),
      ip: extractLineIp(line),
      uptime: line?.uptime != null ? Number(line.uptime) : null,
    };

    redialingIds.add(id);
    if (btn) {
      btn.disabled = true;
      btn.textContent = '重拨中…';
    }

    try {
      const payload = { logical_wan: id, logical_wan_id: id, name: id };
      if (line?.pppoe_session_id > 0) payload.pppoe_sid = line.pppoe_session_id;
      const resp = await ctx.api.post('/api/v2/wan/multiwan/redial', payload);

      if (resp && (resp.ok === false || resp.redial_ok === false || resp.error)) {
        redialingIds.delete(id);
        ctx.store.toast(`重拨异常：${resp.error || resp.message || '后端未完成重拨'}`, 'danger');
        await paint();
        return;
      }

      ctx.store.toast(`已向线路 ${id} 下发重拨，正在监测上线与新 IP…`, 'info');
      const fresh = await fetchData();
      if (!fresh) {
        redialingIds.delete(id);
        return;
      }
      const target = findLineById(fresh, id);
      const conv = checkRedialConvergence(target, prev);
      if (conv.done) {
        redialingIds.delete(id);
        renderContent(fresh);
        if (conv.ok) {
          const detail = [conv.ip, conv.uptime > 0 ? `运行 ${fmtDuration(conv.uptime)}` : ''].filter(Boolean).join(' · ');
          ctx.store.toast(`线路 ${id} 重拨成功${detail ? `（${detail}）` : ''}`, 'ok');
        } else {
          ctx.store.toast(`线路 ${id} 拨号失败：${conv.error}`, 'danger');
        }
      } else {
        renderContent(fresh);
        scheduleRedialPoll(id, prev, 1);
      }
    } catch (err) {
      redialingIds.delete(id);
      ctx.store.toast(`重拨失败：${err?.message || err}`, 'danger');
      if (lastData) renderContent(lastData);
      else if (btn) {
        btn.disabled = isReplay;
        btn.textContent = '重拨';
      }
    }
  }

  async function fetchData() {
    try {
      const data = await ctx.api.get('/api/v2/wan/multiwan');
      lastData = data;
      return data;
    } catch (err) {
      clearEl(wrap);
      wrap.appendChild(renderErrorBox('无法读取多线状态', err));
      return null;
    }
  }

  function renderContent(data) {
    clearEl(wrap);

    const lines = Array.isArray(data.lines) ? data.lines : [];
    const physPorts = Array.isArray(data.physical_wan_ports) ? data.physical_wan_ports.filter(Boolean) : [];
    const existingIds = lines.map((l) => l.logical_wan_id).filter(Boolean);
    const usbInfo = data.usb_wan_d22 || null;

    const statuses = lines.map((l) => resolveLineStatus(l, redialingIds.has(l.logical_wan_id)));
    const onlineCnt = statuses.filter((s) => s.online).length;
    const pendingCnt = statuses.filter((s) => s.pending).length;
    const errCnt = statuses.filter((s) => s.errors.length > 0 && !s.online).length;

    const primaryIdx = lines.findIndex((_, i) => statuses[i].online);
    const primaryLine = primaryIdx >= 0 ? lines[primaryIdx] : lines[0] || null;
    const primaryIp = primaryLine ? extractLineIp(primaryLine) : '';
    const primaryUptime = primaryLine && Number(primaryLine.uptime || 0) > 0 ? fmtDuration(primaryLine.uptime) : '';

    const lineSummarySub = [
      `${onlineCnt} 条已拨通`,
      pendingCnt > 0 ? `${pendingCnt} 条拨号中` : '',
      errCnt > 0 ? `${errCnt} 条异常` : '',
    ].filter(Boolean).join(' · ');

    wrap.appendChild(
      h(
        'div',
        { class: 'stat-grid' },
        renderStatTile(
          '已配置线路',
          String(lines.length),
          lineSummarySub,
          errCnt > 0 ? 'danger' : onlineCnt > 0 ? 'ok' : pendingCnt > 0 ? 'info' : 'warn'
        ),
        renderStatTile(
          '主线出口地址',
          primaryIp || '--',
          primaryLine
            ? `${primaryLine.logical_wan_id.toUpperCase()}${primaryUptime ? ` · 运行 ${primaryUptime}` : (primaryIdx >= 0 ? ' · 已连接' : ' · 等待拨号')}`
            : '暂无活跃宽带线路',
          primaryIp ? 'info' : 'neutral'
        ),
        renderStatTile(
          '物理上联口',
          physPorts.length ? physPorts.join(', ').toUpperCase() : '未检测到',
          physPorts.includes('pon') ? 'XG-PON 硬件直连' : (physPorts.length ? '以太网硬件直连' : '等待检测物理上联口'),
          physPorts.length ? 'info' : 'neutral'
        ),
        renderStatTile(
          'USB 应急宽带',
          usbInfo?.usb_wan_d22_supported === true ? '支持硬件加速' : usbInfo ? '仅软件转发可用' : '未采集',
          '本机 LAN5 占用 SMAC0 通道',
          'neutral'
        )
      )
    );

    const erroredLines = lines
      .map((l, i) => ({ line: l, st: statuses[i] }))
      .filter(({ st }) => st.errors.length > 0 && !st.online);
    if (erroredLines.length > 0) {
      const errSummary = erroredLines
        .map(({ line, st }) => `${line.logical_wan_id.toUpperCase()}：${st.errors.map((e) => e.label).join('；')}`)
        .join(' ｜ ');
      wrap.appendChild(
        h(
          'div',
          { class: 'alert alert-danger' },
          h(
            'div',
            { class: 'spread', style: { gap: '10px' } },
            h(
              'div',
              null,
              h('strong', { class: 'alert-title' }, `检测到 ${erroredLines.length} 条线路拨号异常`),
              h('div', { class: 'alert-body' }, errSummary)
            ),
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm btn-danger',
                onClick: () => openDialLogModal(ctx),
              },
              '查看拨号日志'
            )
          )
        )
      );
    }

    const mainLine = lines[0] || null;
    const mainRedialing = mainLine ? redialingIds.has(mainLine.logical_wan_id) : false;
    const mainRedialBtn = mainLine
      ? h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm',
            disabled: isReplay || mainRedialing,
            onClick: () => triggerRedial(mainLine, mainRedialBtn),
          },
          mainRedialing ? '主线重拨中…' : '主线重拨'
        )
      : null;

    wrap.appendChild(
      renderCard(
        h(
          'div',
          { class: 'spread', style: { width: '100%' } },
          h('h3', null, `拨号与多线列表 (${lines.length})`),
          h(
            'div',
            { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => openDialLogModal(ctx),
              },
              '查看拨号日志'
            ),
            mainRedialBtn,
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => paint() }, '刷新')
          )
        ),
        renderDataTable(
          [
            {
              key: 'logical_wan_id',
              label: '线路名称与账号',
              render: (r) =>
                h(
                  'div',
                  { style: { display: 'flex', flexDirection: 'column', gap: '3px' } },
                  h(
                    'div',
                    { class: 'row', style: { gap: '6px' } },
                    h('strong', null, r.logical_wan_id),
                    r.routing_table != null
                      ? h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `表 ${r.routing_table}`)
                      : null
                  ),
                  r.username
                    ? h('div', { class: 'mono', style: { fontSize: '12px', color: 'var(--ink-2)' } }, `账号 ${r.username}`)
                    : null
                ),
            },
            {
              key: 'proto',
              label: '协议与设备',
              render: (r) =>
                h(
                  'div',
                  { style: { display: 'flex', flexDirection: 'column', gap: '4px' } },
                  h(
                    'div',
                    { class: 'row', style: { gap: '6px' } },
                    renderBadge('info', (r.proto || 'dhcp').toUpperCase()),
                    r.vlan_id > 0 ? renderBadge('muted', `VLAN ${r.vlan_id}`) : null
                  ),
                  h('span', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--ink-2)' } }, r.device || '--')
                ),
            },
            {
              key: 'ip',
              label: '出口地址与时长',
              render: (r) => {
                const ip = extractLineIp(r);
                const uptime = Number(r.uptime || 0);
                return h(
                  'div',
                  { style: { display: 'flex', flexDirection: 'column', gap: '3px' } },
                  h('span', { class: 'mono', style: { fontWeight: '620', color: ip ? 'var(--ink)' : 'var(--muted)' } }, ip || '--'),
                  uptime > 0
                    ? h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `运行 ${fmtDuration(uptime)}`)
                    : r.gateway
                      ? h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, `网关 ${r.gateway}`)
                      : null
                );
              },
            },
            {
              key: 'weight',
              label: '权重 / 跃点',
              mono: true,
              render: (r) => `权重 ${r.weight ?? 1} · 跃点 ${r.metric ?? 10}`,
            },
            {
              key: 'link_up',
              label: '拨号状态',
              render: (r) => {
                const st = resolveLineStatus(r, redialingIds.has(r.logical_wan_id));
                return h(
                  'div',
                  { style: { display: 'flex', flexDirection: 'column', gap: '4px', alignItems: 'flex-start' } },
                  renderBadge(st.tone, st.label),
                  st.detail
                    ? h(
                        'span',
                        {
                          style: {
                            fontSize: '12px',
                            color: st.tone === 'danger' ? 'var(--red)' : 'var(--muted)',
                            lineHeight: '1.35',
                          },
                        },
                        st.detail
                      )
                    : null
                );
              },
            },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (r) => {
                const busy = redialingIds.has(r.logical_wan_id);
                const redialBtn = h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm',
                    disabled: isReplay || busy,
                    onClick: () => triggerRedial(r, redialBtn),
                  },
                  busy ? '重拨中…' : '重拨'
                );
                const editBtn = h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm',
                    disabled: isReplay,
                    onClick: () => openLineModal(ctx, { mode: 'edit', line: r, physPorts, existingIds, onSaved: paint }),
                  },
                  '编辑'
                );
                const delBtn = r.logical_wan_id !== 'wan'
                  ? h(
                      'button',
                      {
                        type: 'button',
                        class: 'btn btn-sm btn-danger',
                        disabled: isReplay,
                        onClick: () => openDeleteLineModal(ctx, r, paint),
                      },
                      '删除'
                    )
                  : null;
                return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px', flexWrap: 'wrap' } }, redialBtn, editBtn, delBtn);
              },
            },
          ],
          lines,
          '暂无多线配置'
        ),
        h(
          'div',
          { class: 'spread', style: { gap: '10px' } },
          h(
            'span',
            null,
            isReplay
              ? '当前处于只读回放模式，重拨与线路编辑已锁定'
              : '支持同物理口按 VLAN 拆分多拨，或按权重与跃点数做多线负载均衡与主备切换'
          ),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              disabled: isReplay,
              onClick: () => openLineModal(ctx, { mode: 'create', line: null, physPorts, existingIds, onSaved: paint }),
            },
            '+ 新增多拨/多线'
          )
        )
      )
    );
  }

  async function paint() {
    const data = await fetchData();
    if (data) renderContent(data);
  }

  await paint();
  return wrap;
}
