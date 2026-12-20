// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Multi-WAN & PPPoE View

import { h, renderBadge, renderCard, renderDataTable, renderStatTile } from '../../lib/ui-kit.js';
import { clearEl, renderErrorBox } from './common.js';

const PROTO_OPTIONS = [
  ['pppoe', 'PPPoE 宽带拨号'],
  ['dhcp', 'DHCP 自动获取'],
  ['static', '静态 IP'],
  ['dhcpv6', 'DHCPv6'],
];

const LINE_NAME_RE = /^wan[a-z0-9_]{0,12}$/i;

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

function openLineModal(ctx, { mode, line, physPorts, existingIds, onSaved }) {
  const isEdit = mode === 'edit';
  const initDev = isEdit ? splitDeviceVlan(line) : { base: physPorts[0] || 'pon', vlan: 0 };
  const suggestedName = isEdit ? line.logical_wan_id : nextSuggestedLineName(existingIds);
  const defaultMetric = isEdit ? Number(line.metric ?? 10) : Math.max(10, (existingIds.length + 1) * 10);

  const nameIn = h('input', {
    class: 'input mono',
    value: suggestedName,
    disabled: isEdit,
    placeholder: '必须以 wan 开头，如 wan2',
  });
  nameIn.value = suggestedName;

  const protoSel = h(
    'select',
    { class: 'select' },
    ...PROTO_OPTIONS.map(([v, lbl]) => h('option', { value: v, selected: (line?.proto || 'pppoe') === v }, lbl))
  );
  protoSel.value = line?.proto || 'pppoe';

  const devIn = h('input', {
    class: 'input mono',
    value: initDev.base,
    placeholder: '例如 pon、lan5、usb0',
  });
  devIn.value = initDev.base;

  const vlanIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 0,
    max: 4094,
    value: initDev.vlan > 0 ? String(initDev.vlan) : '',
    placeholder: '0 或留空表示不带 VLAN',
  });
  vlanIn.value = initDev.vlan > 0 ? String(initDev.vlan) : '';

  const weightIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 1,
    max: 100,
    value: String(line?.weight ?? 1),
  });
  weightIn.value = String(line?.weight ?? 1);

  const metricIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 1,
    max: 9999,
    value: String(defaultMetric),
  });
  metricIn.value = String(defaultMetric);

  const userIn = h('input', {
    class: 'input mono',
    placeholder: isEdit ? '留空保持原宽带账号不变' : '请输入宽带拨号账号',
  });
  const passIn = h('input', {
    class: 'input',
    type: 'password',
    placeholder: isEdit ? '留空保持原宽带密码不变' : '请输入宽带拨号密码',
  });

  const ipIn = h('input', { class: 'input mono', placeholder: '例如 192.168.1.2' });
  const maskIn = h('input', { class: 'input mono', value: '255.255.255.0', placeholder: '255.255.255.0' });
  maskIn.value = '255.255.255.0';
  const gwIn = h('input', { class: 'input mono', placeholder: '例如 192.168.1.1' });

  const pppoeBox = h(
    'div',
    { class: 'form-grid' },
    h('div', { class: 'field' }, h('label', null, '宽带账号 (PPPoE)'), userIn),
    h('div', { class: 'field' }, h('label', null, '宽带密码 (PPPoE)'), passIn)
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
    { class: 'row', style: { gap: '6px' } },
    h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '快捷选择设备：'),
    ...quickDevs.map((devName) =>
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-sm',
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
      h('span', { style: { color: 'var(--muted)' } }, '最终绑定逻辑设备预览'),
      devPreview
    )
  );

  const submitBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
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
        };
        if (protoSel.value === 'pppoe') {
          if (userIn.value.trim()) payload.username = userIn.value.trim();
          if (passIn.value) payload.password = passIn.value;
        } else if (protoSel.value === 'static') {
          if (ipIn.value.trim()) payload.ipaddr = ipIn.value.trim();
          if (maskIn.value.trim()) payload.netmask = maskIn.value.trim();
          if (gwIn.value.trim()) payload.gateway = gwIn.value.trim();
        }

        submitBtn.disabled = true;
        try {
          await ctx.api.post('/api/v2/wan/multiwan', payload);
          ctx.store.closeModal();
          ctx.store.toast(isEdit ? `线路 ${lineName} 配置已保存` : `已新增线路 ${lineName}`, 'ok');
          if (onSaved) await onSaved();
        } catch (err) {
          ctx.store.toast(`保存失败：${err?.message || err}`, 'danger');
          submitBtn.disabled = false;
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
  const confirmBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-danger',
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
          confirmBtn.disabled = false;
        }
      },
    },
    '确认移除'
  );
  ctx.store.openModal(
    `移除线路 · ${line.logical_wan_id}`,
    h('p', null, `确定移除多线配置「${line.logical_wan_id}」（设备 ${line.device || '--'}）吗？操作后将重载网络路由表。`),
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

  async function triggerRedial(line, btn) {
    const id = line?.logical_wan_id || 'wan';
    if (btn) btn.disabled = true;
    try {
      const payload = { logical_wan: id, logical_wan_id: id };
      if (line?.pppoe_session_id > 0) payload.pppoe_sid = line.pppoe_session_id;
      await ctx.api.post('/api/v2/wan/multiwan/redial', payload);
      ctx.store.toast(`线路 ${id} 已触发重拨`, 'ok');
      await paint();
    } catch (err) {
      ctx.store.toast(`重拨失败：${err?.message || err}`, 'danger');
      if (btn) btn.disabled = false;
    }
  }

  async function paint() {
    let data;
    try {
      data = await ctx.api.get('/api/v2/wan/multiwan');
    } catch (err) {
      clearEl(wrap);
      wrap.appendChild(renderErrorBox('无法读取多线状态', err));
      return;
    }

    clearEl(wrap);

    const lines = Array.isArray(data.lines) ? data.lines : [];
    const physPorts = Array.isArray(data.physical_wan_ports) ? data.physical_wan_ports.filter(Boolean) : [];
    const existingIds = lines.map((l) => l.logical_wan_id).filter(Boolean);
    const upCnt = lines.filter((l) => l.link_up).length;
    const usbInfo = data.usb_wan_d22 || null;

    wrap.appendChild(
      h(
        'div',
        { class: 'stat-grid' },
        renderStatTile('已配置线路', String(lines.length), `${upCnt} 条在线`, upCnt > 0 ? 'ok' : 'warn'),
        renderStatTile(
          '物理上联口',
          physPorts.length ? physPorts.join(', ').toUpperCase() : '未检测到',
          physPorts.includes('pon') ? 'XG-PON 硬件直连' : (physPorts.length ? '以太网硬件直连' : '等待检测物理上联口'),
          physPorts.length ? 'info' : 'neutral'
        ),
        renderStatTile(
          'USB 应急宽带',
          usbInfo?.usb_wan_d22_supported === true ? '支持硬件加速' : usbInfo ? '软件转发可用' : '未采集',
          '本机 LAN5 占用 SMAC0 通道',
          'neutral'
        )
      )
    );

    const mainRedialBtn = lines.length
      ? h(
          'button',
          {
            type: 'button',
            class: 'btn btn-sm',
            onClick: () => triggerRedial(lines[0], mainRedialBtn),
          },
          '主线重拨'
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
            { class: 'row' },
            mainRedialBtn,
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => paint() }, '刷新')
          )
        ),
        renderDataTable(
          [
            {
              key: 'logical_wan_id',
              label: '线路名称',
              render: (r) =>
                h(
                  'div',
                  null,
                  h('strong', null, r.logical_wan_id),
                  r.routing_table != null
                    ? h('div', { class: 'mono', style: { fontSize: '11.5px', color: 'var(--muted)' } }, `表 ${r.routing_table}`)
                    : null
                ),
            },
            { key: 'proto', label: '拨号方式', render: (r) => renderBadge('info', (r.proto || 'dhcp').toUpperCase()) },
            { key: 'device', label: '绑定接口', mono: true },
            { key: 'vlan_id', label: 'VLAN', mono: true, render: (r) => (r.vlan_id > 0 ? String(r.vlan_id) : '--') },
            { key: 'metric', label: '跃点数', mono: true },
            { key: 'weight', label: '负载权重', mono: true },
            { key: 'link_up', label: '状态', render: (r) => renderBadge(r.link_up ? 'ok' : 'muted', r.link_up ? '在线' : '未连接') },
            {
              key: 'actions',
              label: '操作',
              align: 'right',
              render: (r) => {
                const redialBtn = h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm',
                    onClick: () => triggerRedial(r, redialBtn),
                  },
                  '重拨'
                );
                const editBtn = h(
                  'button',
                  {
                    type: 'button',
                    class: 'btn btn-sm',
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
                        onClick: () => openDeleteLineModal(ctx, r, paint),
                      },
                      '删除'
                    )
                  : null;
                return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } }, redialBtn, editBtn, delBtn);
              },
            },
          ],
          lines,
          '暂无多线配置'
        ),
        h(
          'div',
          { class: 'spread' },
          h('span', null, '支持同物理口按 VLAN 拆分多拨，或按权重与跃点数做多线负载均衡与主备切换'),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-primary',
              onClick: () => openLineModal(ctx, { mode: 'create', line: null, physPorts, existingIds, onSaved: paint }),
            },
            '+ 新增多拨/多线'
          )
        )
      )
    );
  }

  await paint();
  return wrap;
}
