// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M6 VPN Panels: IPsec (BTTL SEC Hardware Crypto) & WireGuard (Kernel NEON)
// Pure ES2022, zero external dependencies, honest hardware/software boundary reporting.

import {
  h,
  fmtBytes,
  fmtDuration,
  renderAlert,
  renderCard,
  renderDataTable,
  renderReceiptBadge,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  boolBadge,
  fallbackReceipt,
  fetchFirst,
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

const STRONGSWAN_ALLOWLIST = [
  'aes', 'attr', 'curve25519', 'gcm', 'gmp', 'hmac', 'kdf',
  'kernel-netlink', 'pem', 'pubkey', 'random', 'sha1', 'sha2', 'socket-default', 'vici',
];

export async function renderIpsecPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 IPsec / BTTL SEC 状态...'));
  let res;
  try {
    res = await fetchFirst(ctx, ['/api/v2/security/ipsec', '/api/v2/security/vpn']);
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const data = res.data || {};
  const ipsec = data.ipsec && typeof data.ipsec === 'object' ? data.ipsec : data;
  const sec = ipsec.sec_stats || ipsec.sec || ipsec.bttl_sec || {};
  const tunnels = pickList(ipsec, ['tunnels', 'connections', 'sas', 'ipsec_tunnels']);
  const modules = Array.isArray(ipsec.strongswan_modules)
    ? ipsec.strongswan_modules
    : Array.isArray(ipsec.modules)
      ? ipsec.modules
      : STRONGSWAN_ALLOWLIST;

  const cryptoPkts = Number(sec.hw_packets ?? sec.packets ?? sec.encrypted_packets ?? 0);
  const cryptoBytes = Number(sec.hw_bytes ?? sec.bytes ?? sec.encrypted_bytes ?? 0);
  const hwErrors = Number(sec.errors ?? sec.hw_errors ?? 0);
  const fallbacks = Number(sec.fallbacks ?? sec.sw_fallbacks ?? 0);
  const pd0State = String(ipsec.pd0_pool_state || sec.bpool_state || (tunnels.length ? 'active' : 'uninit'));
  const secPath = sec.debugfs_path || '/sys/kernel/debug/zx279133-ipsec/stats';
  const rc = fallbackReceipt(ipsec, 'BTTL SEC 硬件加解密统计与 XFRM 隧道状态');
  const feedbackSlot = h('div');

  const doPd0Reclaim = async () => {
    try {
      const r = await ctx.api.post('/api/v2/security/vpn/pd0-reclaim', { action: 'reclaim' });
      toast(ctx, r?.message || '已触发 PD0 懒池回收 / SA 重建任务', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const formOpen = { open: false };
  const formHost = h('div');

  const renderTunnelForm = () => {
    if (!formOpen.open) {
      setChildren(formHost);
      return;
    }
    const nameIn = h('input', { class: 'input', placeholder: '如 vps-core', required: true });
    const remoteIn = h('input', { class: 'input', placeholder: '对端 IP 或域名', required: true });
    const ifaceIn = h('input', { class: 'input mono', value: 'xfrm0' });
    const cipherIn = h(
      'select',
      { class: 'select' },
      h('option', { value: 'aes128gcm16-prfsha256-curve25519' }, 'AES_GCM_16-128 / Curve25519 (SEC 硬解)'),
      h('option', { value: 'aes256gcm16-prfsha384-curve25519' }, 'AES_GCM_16-256 / Curve25519 (SEC 硬解)')
    );
    const localTsIn = h('input', { class: 'input mono', value: '192.168.100.0/24', placeholder: '本地网段' });
    const remoteTsIn = h('input', { class: 'input mono', value: '10.250.0.0/24', placeholder: '远端网段' });
    const secretRefIn = h('input', { class: 'input mono', placeholder: 'vault://ipsec.psk#v1 (不存明文)' });

    const submit = async (ev) => {
      ev.preventDefault();
      if (isReplay(ctx)) {
        toast(ctx, '回放模式禁止新增 IPsec 隧道', 'warn');
        return;
      }
      try {
        await ctx.api.post('/api/v2/security/ipsec', {
          action: 'upsert',
          name: nameIn.value.trim(),
          remote: remoteIn.value.trim(),
          interface: ifaceIn.value.trim() || 'xfrm0',
          proposal: cipherIn.value,
          local_ts: localTsIn.value.trim(),
          remote_ts: remoteTsIn.value.trim(),
          secret_ref: secretRefIn.value.trim(),
        });
        toast(ctx, 'IPsec 隧道配置已提交', 'ok');
        formOpen.open = false;
        await reload();
      } catch (err) {
        setChildren(feedbackSlot, renderApiErrorBox(err));
      }
    };

    setChildren(
      formHost,
      renderCard(
        '新增 / 更新 IPsec IKEv2 隧道（xfrm0）',
        h(
          'form',
          { onSubmit: submit, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: '10px' } },
          fieldBox('隧道名称', nameIn),
          fieldBox('对端地址', remoteIn),
          fieldBox('XFRM 接口', ifaceIn),
          fieldBox('硬件推荐套件', cipherIn),
          fieldBox('本地流量选择器', localTsIn),
          fieldBox('远端流量选择器', remoteTsIn),
          fieldBox('Vault SecretRef', secretRefIn),
          h(
            'div',
            { class: 'row', style: { alignItems: 'flex-end' } },
            mutBtn(ctx, '保存隧道', null, { type: 'submit', className: 'btn btn-primary btn-sm' }),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { formOpen.open = false; renderTunnelForm(); } }, '取消')
          )
        )
      )
    );
  };

  const secAlert =
    hwErrors > 0 || fallbacks > 0
      ? renderAlert(
          'warn',
          `检测到 SEC 引擎异常或软件回退 (Errors=${hwErrors}, Fallbacks=${fallbacks})`,
          '请核对隧道 ESP 套件是否为硬件支持的 rfc4106(gcm(aes))（AES-GCM-128/256），避免非硬解算法退回 CPU 软算。'
        )
      : renderAlert(
          'info',
          '诚实路径边界：加解密硬解 vs 路由软转发',
          'ZX279133 BTTL SEC (12000000.crypto, rfc4106(gcm(aes)) priority 400) 负责 ESP 硬件加解密；隧道路由与封装转发走 CPU 内核 XFRM (esp_hw_offload=false)。Fallbacks=0 仅表明加密未回退软算，不代表整包路由走 NPU 硬件转发。建议 MTU=1360、TCPMSS clamp=1260。'
        );

  const pd0Banner =
    pd0State === 'uninit'
      ? renderAlert('ok', 'PD0 5 MiB DMA 懒池待机 (uninit)', '当前无激活 IPsec SA，未预占 5 MiB 连续物理内存。')
      : null;

  const statsRow = h(
    'div',
    { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
    renderStatTile('SEC 硬件加解密包数', cryptoPkts.toLocaleString(), secPath, cryptoPkts > 0 ? 'ok' : 'muted'),
    renderStatTile('SEC 硬件加解密字节', fmtBytes(cryptoBytes), 'rfc4106(gcm(aes))', cryptoBytes > 0 ? 'ok' : 'muted'),
    renderStatTile('硬件错误 (Errors)', String(hwErrors), hwErrors === 0 ? '无硬件错包' : '需核查套件/SA', hwErrors > 0 ? 'danger' : 'ok'),
    renderStatTile('软件回退 (Fallbacks)', String(fallbacks), '≠ 100% NPU 路由转发', fallbacks > 0 ? 'warn' : 'info'),
    renderStatTile('PD0 5 MiB 懒池', pd0State, '空闲可按需释放 5 MiB', pd0State === 'uninit' ? 'ok' : 'info')
  );

  const tunnelCols = [
    { label: '隧道名称', key: 'name', mono: true },
    { label: '接口', render: (r) => h('span', { class: 'mono' }, r.interface || r.ifname || 'xfrm0') },
    { label: '对端地址', render: (r) => h('span', { class: 'mono' }, r.remote || r.peer || '--') },
    { label: 'IKEv2 / ESP 套件', render: (r) => h('span', { class: 'mono' }, r.proposal || r.cipher || 'AES_GCM_16-128') },
    {
      label: 'SA / 加密流量',
      mono: true,
      render: (r) => `${r.sa_state || r.state || '--'} · ↓${fmtBytes(r.rx_bytes ?? r.bytes_in)} / ↑${fmtBytes(r.tx_bytes ?? r.bytes_out)}`,
    },
    { label: '收据', render: (r) => renderReceiptBadge(r.receipt || rc) },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '删除',
          async () => {
            try {
              await ctx.api.post('/api/v2/security/ipsec', { action: 'delete', name: r.name });
              toast(ctx, `已删除隧道 ${r.name}`, 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(ctx, rc, 'IPsec SEC 收据'),
    secAlert,
    pd0Banner,
    statsRow,
    formHost,
    renderCard(
      h(
        'div',
        { class: 'row-between', style: { width: '100%' } },
        h('span', null, `IPsec xfrm0 IKEv2/ESP 隧道与 SA (${tunnels.length})`),
        h(
          'div',
          { class: 'row' },
          mutBtn(ctx, '回收 PD0 / 重建 SA', doPd0Reclaim),
          mutBtn(
            ctx,
            '+ 新增 IPsec 隧道',
            () => {
              formOpen.open = !formOpen.open;
              renderTunnelForm();
            },
            { className: 'btn btn-primary btn-sm' }
          )
        )
      ),
      renderDataTable(tunnelCols, tunnels, '暂无配置 IPsec 隧道（PD0 懒池保持休眠，零常驻 5 MiB 占用）'),
      h(
        'div',
        { style: { fontSize: '12px' } },
        `strongSwan 核准模块 (${modules.length}): `,
        h('span', { class: 'mono' }, modules.join(', '))
      )
    )
  );
}

export async function renderWireguardPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 WireGuard 接口与 Peer 状态...'));
  let res;
  try {
    res = await fetchFirst(ctx, ['/api/v2/security/wireguard', '/api/v2/security/vpn']);
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const data = res.data || {};
  const wg = data.wireguard && typeof data.wireguard === 'object' ? data.wireguard : data;
  const ifaces = pickList(wg, ['interfaces', 'wg_interfaces']);
  const peers = pickList(wg, ['peers', 'wg_peers']);
  const rc = fallbackReceipt(wg, 'WireGuard 内核态 NEON ChaCha20 路径');
  const feedbackSlot = h('div');

  const formOpen = { open: false };
  const formHost = h('div');

  const renderPeerForm = () => {
    if (!formOpen.open) {
      setChildren(formHost);
      return;
    }
    const ifaceIn = h('input', { class: 'input mono', value: ifaces[0]?.name || 'wg0' });
    const descIn = h('input', { class: 'input', placeholder: '节点备注，如 移动终端' });
    const pubIn = h('input', { class: 'input mono', placeholder: 'Base64 公钥 (44 字符)', required: true });
    const allowedIn = h('input', { class: 'input mono', value: '10.251.0.2/32', required: true });
    const endpointIn = h('input', { class: 'input mono', placeholder: '可选 host:port' });
    const kaIn = h('input', { class: 'input mono', type: 'number', value: '25', min: '0', max: '3600' });

    const submit = async (ev) => {
      ev.preventDefault();
      if (isReplay(ctx)) {
        toast(ctx, '回放模式禁止修改 WireGuard Peer', 'warn');
        return;
      }
      try {
        await ctx.api.post('/api/v2/security/wireguard', {
          action: 'add_peer',
          interface: ifaceIn.value.trim() || 'wg0',
          description: descIn.value.trim(),
          public_key: pubIn.value.trim(),
          allowed_ips: allowedIn.value.trim(),
          endpoint: endpointIn.value.trim(),
          persistent_keepalive: Number(kaIn.value || 0),
        });
        toast(ctx, 'WireGuard Peer 已添加', 'ok');
        formOpen.open = false;
        await reload();
      } catch (err) {
        setChildren(feedbackSlot, renderApiErrorBox(err));
      }
    };

    setChildren(
      formHost,
      renderCard(
        '新增 WireGuard Peer（私钥永不回显）',
        h(
          'form',
          { onSubmit: submit, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: '10px' } },
          fieldBox('所属接口', ifaceIn),
          fieldBox('备注名', descIn),
          fieldBox('对端公钥', pubIn),
          fieldBox('允许网段 (AllowedIPs)', allowedIn),
          fieldBox('Endpoint (可选)', endpointIn),
          fieldBox('Keepalive (秒)', kaIn),
          h(
            'div',
            { class: 'row', style: { alignItems: 'flex-end' } },
            mutBtn(ctx, '保存 Peer', null, { type: 'submit', className: 'btn btn-primary btn-sm' }),
            h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { formOpen.open = false; renderPeerForm(); } }, '取消')
          )
        )
      )
    );
  };

  const ifaceCols = [
    { label: '接口', key: 'name', mono: true },
    { label: '状态', render: (r) => boolBadge(r.up ?? r.enabled ?? true, 'UP', 'DOWN') },
    { label: '监听 UDP 端口', render: (r) => h('span', { class: 'mono' }, r.listen_port ?? '--') },
    { label: '本地地址', render: (r) => h('span', { class: 'mono' }, Array.isArray(r.addresses) ? r.addresses.join(', ') : r.address || '--') },
    { label: '公钥指纹', render: (r) => h('span', { class: 'mono' }, r.public_key ? `${String(r.public_key).slice(0, 18)}...` : '--') },
    { label: '私钥保护', render: () => h('span', { class: 'badge badge-info' }, 'Vault 隔离 / 不回显') },
  ];

  const peerCols = [
    { label: '接口', render: (r) => h('span', { class: 'mono' }, r.interface || 'wg0') },
    { label: '备注', render: (r) => r.description || r.name || '--' },
    { label: '对端公钥', render: (r) => h('span', { class: 'mono' }, r.public_key ? `${String(r.public_key).slice(0, 16)}...` : '--') },
    { label: 'AllowedIPs', render: (r) => h('span', { class: 'mono' }, Array.isArray(r.allowed_ips) ? r.allowed_ips.join(', ') : r.allowed_ips || '--') },
    { label: 'Endpoint', render: (r) => h('span', { class: 'mono' }, r.endpoint || '--') },
    {
      label: '最近握手',
      mono: true,
      render: (r) => (r.latest_handshake_ago_s !== undefined && r.latest_handshake_ago_s !== null ? `${fmtDuration(r.latest_handshake_ago_s)} 前` : r.latest_handshake || '从未握手'),
    },
    { label: '收 / 发流量', mono: true, render: (r) => `↓${fmtBytes(r.rx_bytes)} / ↑${fmtBytes(r.tx_bytes)}` },
    { label: '执行路径', render: () => h('span', { class: 'badge badge-info' }, 'Kernel WG NEON') },
    {
      label: '操作',
      render: (r) =>
        mutBtn(
          ctx,
          '移除',
          async () => {
            try {
              await ctx.api.post('/api/v2/security/wireguard', {
                action: 'delete_peer',
                interface: r.interface || 'wg0',
                public_key: r.public_key,
              });
              toast(ctx, '已移除 WireGuard Peer', 'ok');
              await reload();
            } catch (err) {
              setChildren(feedbackSlot, renderApiErrorBox(err));
            }
          },
          { className: 'btn btn-danger btn-sm' }
        ),
    },
  ];

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(ctx, rc, 'WireGuard 收据'),
    renderAlert(
      'info',
      '执行路径诚实声明：Kernel CPU NEON ChaCha20',
      'kmod-wireguard 采用 ARMv8 NEON 确定性内核转发，不使用 BTTL SEC 引擎亦不进入 NPU 硬件卸载表，绝不冒充硬件卸载路径。'
    ),
    renderKvGrid([
      ['活跃接口数', String(ifaces.length), true],
      ['已配置 Peer 数', String(peers.length), true],
      ['加密引擎', 'Kernel CPU NEON ChaCha20-Poly1305', true],
      ['使用 BTTL SEC', '否 (false)', true],
    ]),
    renderCard('WireGuard 接口状态', renderDataTable(ifaceCols, ifaces, '未检测到已配置的 WireGuard 接口')),
    formHost,
    renderCard(
      h(
        'div',
        { class: 'row-between', style: { width: '100%' } },
        h('span', null, `WireGuard Peer 列表 (${peers.length})`),
        mutBtn(
          ctx,
          '+ 新增 Peer',
          () => {
            formOpen.open = !formOpen.open;
            renderPeerForm();
          },
          { className: 'btn btn-primary btn-sm' }
        )
      ),
      renderDataTable(peerCols, peers, '暂无 WireGuard Peer 节点')
    )
  );
}
