// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M7 Storage (USB/fstab/Btrfs/SMART/ksmbd/CIFS) & Tools (WOL/Files/ttyd/Diag)
// Pure ES2022, zero external dependencies, zero external links, DOM-shim safe.

import {
  h,
  fmtBytes,
  renderAlert,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  boolBadge,
  fallbackReceipt,
  fetchFirst,
  fetchOptional,
  fieldBox,
  isReplay,
  mutBtn,
  pickList,
  renderApiErrorBox,
  renderKvGrid,
  renderReceiptStrip,
  setChildren,
  toast,
} from './shared.js';

export async function renderStoragePanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 USB 磁盘、fstab 挂载、SMART/Btrfs、ksmbd 与 CIFS 状态...'));
  let data = null;
  let disksRes = null;
  let mountsRes = null;
  let cifsRes = null;
  let smartRes = null;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/services/storage', '/api/v2/storage/disks']);
    data = res.data || {};
    if (res.path === '/api/v2/storage/disks') {
      disksRes = data;
      [mountsRes, cifsRes, smartRes] = await Promise.all([
        fetchOptional(ctx, '/api/v2/storage/mounts'),
        fetchOptional(ctx, '/api/v2/storage/cifs'),
        fetchOptional(ctx, '/api/v2/storage/smart'),
      ]);
    }
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const disks = pickList(disksRes || data, ['disks', 'block_devices', 'usb_disks']);
  const partitions = pickList(disksRes || data, ['partitions', 'volumes']);
  const mounts = pickList(mountsRes || data, ['mounts', 'fstab', 'mount_points']);
  const smartList = pickList(smartRes || data, ['smart', 'smart_health', 'health']);
  const btrfsVols = pickList(data, ['btrfs', 'btrfs_volumes']);
  const ksmbd = data.ksmbd || {};
  const shares = pickList(ksmbd.shares ? ksmbd : data, ['shares', 'ksmbd_shares']);
  const cifsList = pickList(cifsRes || data, ['cifs', 'cifs_mounts', 'network_mounts']);
  const rc = fallbackReceipt(data, 'USB 存储、fstab 与按需 ksmbd 状态');
  const feedbackSlot = h('div');

  const ksmbdRunning = Boolean(ksmbd.running ?? ksmbd.enabled);
  const noUsb = disks.length === 0 && partitions.length === 0;

  const storageAction = async (path, payload, okMsg) => {
    try {
      await ctx.api.post(path, payload);
      toast(ctx, okMsg, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const shareNameIn = h('input', { class: 'input', placeholder: '共享名，如 usb-share', required: true });
  const sharePathIn = h('input', { class: 'input mono', placeholder: '/mnt/sda1', required: true });
  const shareRoIn = h('select', { class: 'select' }, h('option', { value: '0' }, '可读写'), h('option', { value: '1' }, '只读'));
  const shareGuestIn = h('select', { class: 'select' }, h('option', { value: '1' }, '允许访客'), h('option', { value: '0' }, '仅认证用户'));

  const submitShare = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    await storageAction(
      '/api/v2/services/storage',
      {
        action: 'add_ksmbd_share',
        name: shareNameIn.value.trim(),
        path: sharePathIn.value.trim(),
        read_only: shareRoIn.value === '1',
        guest_ok: shareGuestIn.value === '1',
      },
      'ksmbd 共享目录已添加'
    );
  };

  const cifsRemoteIn = h('input', { class: 'input mono', placeholder: '//nas.lan/share', required: true });
  const cifsMountIn = h('input', { class: 'input mono', placeholder: '/mnt/cifs-nas', required: true });
  const cifsVerIn = h(
    'select',
    { class: 'select' },
    h('option', { value: '3.0' }, 'SMB 3.0'),
    h('option', { value: '3.1.1' }, 'SMB 3.1.1'),
    h('option', { value: '2.1' }, 'SMB 2.1')
  );
  const cifsUserIn = h('input', { class: 'input', placeholder: '用户名（可空）' });

  const submitCifs = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    await storageAction(
      '/api/v2/services/storage',
      {
        action: 'add_cifs_mount',
        remote: cifsRemoteIn.value.trim(),
        mount_point: cifsMountIn.value.trim(),
        smb_version: cifsVerIn.value,
        username: cifsUserIn.value.trim(),
      },
      'CIFS 网络挂载已配置'
    );
  };

  const stats = h(
    'div',
    { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '10px' } },
    renderStatTile('USB 物理磁盘', String(disks.length), `${partitions.length} 个分区`, disks.length > 0 ? 'ok' : 'muted'),
    renderStatTile('fstab 挂载点', String(mounts.length), `${cifsList.length} 个 CIFS 挂载`, 'info'),
    renderStatTile('ksmbd 服务', ksmbdRunning ? '按需运行中' : '休眠 (0 B RAM)', `${shares.length} 个共享目录`, ksmbdRunning ? 'ok' : 'muted'),
    renderStatTile('SMART / Btrfs', smartList.length || btrfsVols.length ? '已采集' : '待接入磁盘', '硬件健康监控', smartList.length ? 'ok' : 'muted')
  );

  const diskCols = [
    { label: '设备节点', render: (r) => h('span', { class: 'mono' }, r.device || r.name || '--') },
    { label: '型号 / 厂商', render: (r) => r.model || r.vendor || '--' },
    { label: '容量', align: 'right', mono: true, render: (r) => fmtBytes(r.size_bytes ?? r.size) },
    { label: '文件系统', render: (r) => h('span', { class: 'mono' }, r.fstype || r.fs || '--') },
    { label: '挂载点', render: (r) => h('span', { class: 'mono' }, r.mount_point || r.target || '未挂载') },
  ];

  const fstabCols = [
    { label: '设备 / UUID', render: (r) => h('span', { class: 'mono' }, r.uuid || r.device || '--') },
    { label: '挂载点', render: (r) => h('span', { class: 'mono' }, r.target || r.mount_point || '--') },
    { label: '文件系统', render: (r) => h('span', { class: 'mono' }, r.fstype || 'auto') },
    { label: '选项', render: (r) => h('span', { class: 'mono' }, r.options || 'defaults') },
    { label: '状态', render: (r) => boolBadge(r.mounted ?? r.enabled, '已挂载', '未挂载') },
    {
      label: '操作',
      render: (r) =>
        mutBtn(ctx, r.mounted ? '卸载' : '挂载', () =>
          storageAction('/api/v2/storage/tasks', { action: r.mounted ? 'umount' : 'mount', target: r.target || r.device }, r.mounted ? '已触发卸载任务' : '已触发挂载任务')
        ),
    },
  ];

  const smartCols = [
    { label: '设备', render: (r) => h('span', { class: 'mono' }, r.device || '--') },
    { label: '健康评估', render: (r) => h('span', { class: `badge ${r.passed === false ? 'badge-danger' : 'badge-ok'}` }, r.status || (r.passed === false ? '异常' : 'PASSED')) },
    { label: '温度', align: 'right', mono: true, render: (r) => (r.temp_c !== undefined && r.temp_c !== null ? `${r.temp_c}°C` : '--') },
    { label: '通电小时', align: 'right', mono: true, render: (r) => (r.power_on_hours !== undefined ? `${r.power_on_hours} h` : '--') },
    { label: '重映射扇区', align: 'right', mono: true, render: (r) => String(r.reallocated_sectors ?? 0) },
  ];

  const shareCols = [
    { label: '共享名', key: 'name', mono: true },
    { label: '本地路径', render: (r) => h('span', { class: 'mono' }, r.path || '--') },
    { label: '权限', render: (r) => `${r.read_only ? '只读' : '读写'} · ${r.guest_ok ? '允许访客' : '认证访问'}` },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          () => storageAction('/api/v2/services/storage', { action: 'delete_ksmbd_share', name: r.name }, `已删除共享 ${r.name}`),
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  const cifsCols = [
    { label: '远端路径', render: (r) => h('span', { class: 'mono' }, r.remote || r.source || '--') },
    { label: '本地挂载点', render: (r) => h('span', { class: 'mono' }, r.mount_point || r.target || '--') },
    { label: 'SMB 版本', render: (r) => h('span', { class: 'mono' }, r.smb_version || '3.0') },
    { label: '状态', render: (r) => boolBadge(r.mounted, '已挂载', '未挂载') },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '移除',
          () => storageAction('/api/v2/services/storage', { action: 'delete_cifs_mount', mount_point: r.mount_point || r.target }, '已移除 CIFS 挂载'),
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '存储子系统收据'),
    noUsb
      ? renderAlert('info', '未检测到 USB 存储设备', 'ksmbd 按需共享服务在无 USB 挂载时保持休眠（0 B 常驻内存），已禁止占用内存的 samba4-server。')
      : null,
    stats,
    renderCard(`USB 磁盘与分区 (${disks.length + partitions.length})`, renderDataTable(diskCols, partitions.length ? partitions : disks, '当前未插入 USB 磁盘或分区')),
    renderCard(`fstab 挂载点管理 (${mounts.length})`, renderDataTable(fstabCols, mounts, '暂无配置 fstab 挂载点')),
    renderCard(
      `Btrfs 与 SMART 健康监测 (${smartList.length} 盘 · ${btrfsVols.length} Btrfs 卷)`,
      h(
        'div',
        { class: 'stack' },
        renderDataTable(smartCols, smartList, '无可读 SMART 设备属性（插入支持 SMART 的 USB 桥接磁盘后可查看）'),
        btrfsVols.length
          ? renderKvGrid(btrfsVols.map((v) => [v.label || v.mount_point || 'Btrfs', `${fmtBytes(v.used_bytes)} / ${fmtBytes(v.total_bytes)} (${v.status || 'healthy'})`, true]))
          : null
      )
    ),
    renderCard(
      h(
        'div',
        { class: 'row-between', style: { width: '100%' } },
        h('span', null, `ksmbd 共享目录（按需启停 · ${shares.length}）`),
        mutBtn(
          ctx,
          ksmbdRunning ? '停止 ksmbd' : '按需启动 ksmbd',
          () => storageAction('/api/v2/services/storage', { action: ksmbdRunning ? 'stop_ksmbd' : 'start_ksmbd' }, ksmbdRunning ? '已请求停止 ksmbd' : '已请求按需启动 ksmbd'),
          { className: ksmbdRunning ? 'btn btn-sm' : 'btn btn-primary btn-sm' }
        )
      ),
      h(
        'div',
        { class: 'stack' },
        renderDataTable(shareCols, shares, '暂无 ksmbd 共享目录'),
        h(
          'form',
          { onSubmit: submitShare, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(160px, 1fr))', gap: '8px' } },
          fieldBox('共享名', shareNameIn),
          fieldBox('目录路径', sharePathIn),
          fieldBox('读写策略', shareRoIn),
          fieldBox('访客权限', shareGuestIn),
          h('div', { style: { display: 'flex', alignItems: 'flex-end' } }, mutBtn(ctx, '+ 添加共享', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
        )
      )
    ),
    renderCard(
      `CIFS 客户端网络挂载 (${cifsList.length})`,
      h(
        'div',
        { class: 'stack' },
        renderDataTable(cifsCols, cifsList, '暂无 CIFS 客户端挂载'),
        h(
          'form',
          { onSubmit: submitCifs, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(160px, 1fr))', gap: '8px' } },
          fieldBox('远端共享', cifsRemoteIn),
          fieldBox('本地挂载点', cifsMountIn),
          fieldBox('SMB 协议', cifsVerIn),
          fieldBox('用户名', cifsUserIn),
          h('div', { style: { display: 'flex', alignItems: 'flex-end' } }, mutBtn(ctx, '+ 添加 CIFS', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
        )
      )
    )
  );
}

export async function renderToolsPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载网络唤醒、文件传输、Web 终端与排障工具状态...'));
  let toolsData;
  let ttydData;
  let filesData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/services/tools']);
    toolsData = res.data || {};
    [ttydData, filesData] = await Promise.all([
      fetchOptional(ctx, '/api/v2/services/ttyd'),
      fetchOptional(ctx, '/api/v2/services/files'),
    ]);
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const wolHosts = pickList(toolsData, ['wol_hosts', 'hosts']);
  const ttyd = ttydData || toolsData.ttyd || {};
  const files = pickList(filesData || toolsData, ['files', 'entries', 'items']);
  const rc = fallbackReceipt(toolsData, '运维工具箱与按需终端状态');
  const feedbackSlot = h('div');

  // 1. WOL
  const macIn = h('input', { class: 'input mono', placeholder: 'AA:BB:CC:DD:EE:FF', required: true });
  const ifaceIn = h('input', { class: 'input mono', value: 'br-lan', placeholder: 'br-lan' });
  const sendWol = async (mac, iface = 'br-lan') => {
    try {
      const r = await ctx.api.post('/api/v2/services/wol', { mac, interface: iface });
      toast(ctx, r?.message || `已向 ${mac} 发送 WOL 魔术包`, 'ok');
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const wolCols = [
    { label: '主机名', key: 'name' },
    { label: 'MAC 地址', key: 'mac', mono: true },
    { label: '接口', render: (r) => h('span', { class: 'mono' }, r.interface || 'br-lan') },
    { label: '操作', render: (r) => mutBtn(ctx, '唤醒', () => sendWol(r.mac, r.interface || 'br-lan'), { className: 'btn btn-primary btn-sm' }) },
  ];

  // 2. ttyd on-demand control
  const ttydRunning = Boolean(ttyd.running ?? ttyd.enabled);
  const ttydPort = Number(ttyd.port || 7681);
  const ttydPath = ttyd.path || '/ttyd/';
  const toggleTtyd = async () => {
    try {
      await ctx.api.post('/api/v2/services/tools', { action: ttydRunning ? 'stop_ttyd' : 'start_ttyd' });
      toast(ctx, ttydRunning ? '已请求停止 ttyd 终端服务' : '已请求按需启动 ttyd 终端服务', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  // 3. File transfer
  const filePathIn = h('input', { class: 'input mono', value: filesData?.dir || '/tmp/ferro-upload', placeholder: '受限目录路径' });
  const fileInput = h('input', { type: 'file', class: 'input' });
  const uploadFile = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    const f = fileInput.files?.[0];
    if (!f) {
      toast(ctx, '请先选择待传输文件', 'warn');
      return;
    }
    if (f.size > 8 * 1024 * 1024) {
      setChildren(feedbackSlot, renderAlert('warn', '超出单文件保护阈值', `文件大小 ${fmtBytes(f.size)} 超过 8 MiB tmpfs 保护上限，请先确认可用内存。`));
      return;
    }
    try {
      const buf = await f.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      await ctx.api.post('/api/v2/services/tools', {
        action: 'upload_file',
        dir: filePathIn.value.trim(),
        filename: f.name,
        size: f.size,
        content_base64: btoa(bin),
      });
      toast(ctx, `文件 ${f.name} 已上传至 ${filePathIn.value.trim()}`, 'ok');
      fileInput.value = '';
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const fileCols = [
    { label: '文件名', key: 'name', mono: true },
    { label: '大小', align: 'right', mono: true, render: (r) => fmtBytes(r.size) },
    { label: '修改时间', mono: true, render: (r) => r.mtime || '--' },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          async () => {
            try {
              await ctx.api.post('/api/v2/services/tools', { action: 'delete_file', path: r.path || r.name });
              toast(ctx, `已删除 ${r.name}`, 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  // 4. Network diagnostic runner
  const diagTypeIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'ping' }, 'Ping 连通性探测'),
    h('option', { value: 'traceroute' }, 'Traceroute 路径追踪'),
    h('option', { value: 'nslookup' }, 'Nslookup 域名解析'),
    h('option', { value: 'port_probe' }, 'TCP/UDP 端口探测'),
    h('option', { value: 'route_sim' }, '策略路由模拟 (fwmark)'),
    h('option', { value: 'capture' }, '限时轻量抓包 (≤60s / ≤4MiB)')
  );
  const diagTargetIn = h('input', { class: 'input mono', value: '223.5.5.5', placeholder: '目标主机或 IP' });
  const diagOut = h('pre', { class: 'code-block' }, '等待执行排障命令...');

  const runDiag = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) {
      toast(ctx, '回放模式禁止发起主动探测/抓包', 'warn');
      return;
    }
    diagOut.textContent = `正在执行 ${diagTypeIn.value} ${diagTargetIn.value.trim()} ...`;
    try {
      const r = await ctx.api.post('/api/v2/services/tools/run', {
        tool: diagTypeIn.value,
        target: diagTargetIn.value.trim(),
        count: 4,
      });
      diagOut.textContent = r?.output || JSON.stringify(r, null, 2);
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
      diagOut.textContent = '执行失败，请查看上方错误详情。';
    }
  };

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '工具箱收据'),
    renderCard(
      '网络唤醒 (Wake-on-LAN / etherwake)',
      h(
        'div',
        { class: 'stack' },
        h(
          'form',
          {
            class: 'row',
            style: { alignItems: 'flex-end' },
            onSubmit: (ev) => {
              ev.preventDefault();
              if (isReplay(ctx)) return;
              sendWol(macIn.value.trim(), ifaceIn.value.trim() || 'br-lan');
            },
          },
          fieldBox('目标 MAC', macIn),
          fieldBox('发送接口', ifaceIn),
          mutBtn(ctx, '发送唤醒包', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
        ),
        renderDataTable(wolCols, wolHosts, '暂无已保存 WOL 主机（可在上方直接输入 MAC 发送魔术包）')
      )
    ),
    renderCard(
      '按需 Web 终端 (ttyd · 默认关闭零常驻内存)',
      h(
        'div',
        { class: 'stack' },
        renderKvGrid([
          ['运行状态', ttydRunning ? '运行中' : '已停机 (0 B RAM)', false],
          ['监听端口', String(ttydPort), true],
          ['同源入口路径', ttydPath, true],
          ['安全约束', '仅允许 LAN 内网访问，使用完建议立即停止释放内存', false],
        ]),
        h(
          'div',
          { class: 'row' },
          mutBtn(ctx, ttydRunning ? '停止 ttyd' : '按需启动 ttyd', toggleTtyd, {
            className: ttydRunning ? 'btn btn-danger btn-sm' : 'btn btn-primary btn-sm',
          }),
          ttydRunning
            ? h('a', { class: 'btn btn-sm', href: ttydPath, target: '_blank', rel: 'noopener noreferrer' }, '打开 Web 终端窗口 ↗')
            : h('span', { class: 'badge badge-muted' }, '启动后可打开同源终端入口')
        )
      )
    ),
    renderCard(
      `通用文件传输 (受控目录 · ${files.length})`,
      h(
        'div',
        { class: 'stack' },
        h(
          'form',
          { onSubmit: uploadFile, class: 'row', style: { alignItems: 'flex-end' } },
          fieldBox('目标目录', filePathIn),
          fieldBox('选择文件 (≤8 MiB)', fileInput),
          mutBtn(ctx, '上传文件', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
        ),
        renderDataTable(fileCols, files, '当前受控目录为空')
      )
    ),
    renderCard(
      '工程师网络排障台',
      h(
        'div',
        { class: 'stack' },
        renderAlert('info', '轻量抓包硬护栏', '限时 ≤60s · tmpfs 上限 ≤4 MiB · 仅写 /tmp 零 NAND 写入 · MemAvailable < 128 MiB 自动拒启 · 并发上限 1 实例。'),
        h(
          'form',
          { onSubmit: runDiag, class: 'row', style: { alignItems: 'flex-end' } },
          fieldBox('诊断工具', diagTypeIn),
          fieldBox('目标地址', diagTargetIn),
          mutBtn(ctx, '开始执行', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
        ),
        diagOut
      )
    )
  );
}
