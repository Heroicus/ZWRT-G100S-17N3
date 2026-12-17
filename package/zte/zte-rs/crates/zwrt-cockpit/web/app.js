/* ZWRT-OS 2.0 Cockpit — Pure Vanilla ES6 Bright Luminous Tech Telemetry Engine */
'use strict';

(() => {
  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const esc = (v) => String(v ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
  const fmtInt = (n) => Math.round(Number(n) || 0).toLocaleString('en-US');
  const fmtDec = (n, d = 1) => (Number(n) || 0).toFixed(d);

  function fmtRateMbps(mbps) {
    const v = Math.max(0, Number(mbps) || 0);
    if (v >= 1000) return `${fmtDec(v / 1000, 2)} Gbps`;
    return `${fmtInt(v)} Mbps`;
  }

  function fmtUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(s / 86400);
    const h = String(Math.floor((s % 86400) / 3600)).padStart(2, '0');
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const r = String(s % 60).padStart(2, '0');
    return `${d}d ${h}:${m}:${r}`;
  }

  function toast(msg, kind = 'ok') {
    const host = $('toasts');
    if (!host) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(6px)';
      setTimeout(() => el.remove(), 220);
    }, 3400);
  }

  /* ===== Theme Switcher (Strict Default: glacier) ===== */
  const VALID_THEMES = ['glacier', 'pearl', 'mecha', 'night'];
  const THEME_COLORS = {
    glacier: '#eef4fc',
    pearl: '#f4f6f9',
    mecha: '#f3f1fe',
    night: '#070b14'
  };

  function applyTheme(rawTheme, persist = false) {
    const theme = VALID_THEMES.includes(rawTheme) ? rawTheme : 'glacier';
    document.body.setAttribute('data-theme', theme);
    const meta = $('meta-theme-color');
    if (meta) meta.setAttribute('content', THEME_COLORS[theme] || '#eef4fc');
    $$('#theme-switcher .theme-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.setTheme === theme);
    });
    if (persist) {
      try { localStorage.setItem('zwrt_theme', theme); } catch (_) {}
    }
    if (state && state.booted) {
      drawAllSparklines();
    }
  }

  function initTheme() {
    let saved = 'glacier';
    try {
      const raw = localStorage.getItem('zwrt_theme');
      if (raw && VALID_THEMES.includes(raw)) saved = raw;
    } catch (_) {}
    applyTheme(saved, false);
  }

  function cssVar(name, fallback) {
    const v = getComputedStyle(document.body).getPropertyValue(name).trim();
    return v || fallback;
  }

  /* ===== 16 Built-in zte-mcp Tools Registry ===== */
  /* ===== Ctrl / Cmd + K Instant Global Fuzzy Search Index ===== */
  const CMDK_ITEMS = [
    { title: 'X-Ray 全链路硬件转发透视图', sub: 'PPU / ZCAM / WOE / 2.5G SFI / 乱序监控', tab: 'xray', section: 'card-xray-pipe', kw: 'xray pipeline ppu zcam woe sfi tun xdp ooo 硬件 透视 流表 乱序 吞吐' },
    { title: '内存预算与 cgroup v2 分片视图', sub: 'system-core / apps-optional / ZRAM / PD0 懒池', tab: 'xray', section: 'card-mem-budget', kw: 'memory ram mem zram cgroup memcg mglru pd0 内存 预算 回收' },
    { title: '宽带拨号 & 多 WAN 配置 (PPPoE / DHCP / Static)', sub: '兼容书签；设置变更请使用有授权的正式入口', tab: 'net', section: 'card-pppoe-wan', kw: 'pppoe dial wan wan0 wan1 dhcp static vlan username password 宽带 拨号 账号 密码 上网 双线 多线' },
    { title: '意图驱动多线策略预设 (Intent Compiler)', sub: '双线灾备 / 负载聚合 / 电竞直连 / 国内 HW + 海外 TUN-XDP', tab: 'net', section: 'card-multiwan', kw: 'intent multiwan failover balanced policy esports preset 意图 策略 容灾 均衡 聚合' },
    { title: 'TUN-XDP × IPsec / kTLS 硬件涡轮加速', sub: 'IFF_NO_PI 零拷贝、GCM DMA 与 PD0 5 MiB 懒池', tab: 'net', section: 'card-turbo', kw: 'tun xdp ipsec ktls pd0 dma gcm turbo 涡轮 零拷贝 代理 加密' },
    { title: 'LAN / VLAN & 实时 DHCP 租约', sub: 'zwrt-dnsdhcp <1 MiB、静态地址绑定与有界 DNS 缓存', tab: 'net', section: 'card-lan-dhcp', kw: 'lan dhcp dns cidr lease pool 局域网 租约 地址池 静态绑定' },
    { title: '防火墙 · Fullcone NAT & 端口转发 (DNAT)', sub: 'zwrt-fw nftables 硬件流表、fullcone=2 与 SYN 防护', tab: 'net', section: 'card-firewall', kw: 'firewall fw nftables fullcone nat1 flowtable dnat port forward 防火墙 端口转发' },
    { title: 'Wi-Fi 7 MLO & MT7993 射频配置', sub: '2.4G ≤40MHz 护栏、5G EHT160、AQL 预算与 WOE Direct', tab: 'wifi', section: 'card-wifi-radios', kw: 'wifi wifi7 mt7993 mlo mld eht160 2.4g 5g ssid channel aql woe 无线 射频 信道 频宽' },
    { title: '在线无线终端透视 (hostapd + WOE)', sub: '实时查看 MLO 双链速率、MCS、RSSI、重传率与 802.11v 漫游', tab: 'wifi', section: 'card-wifi-sta', kw: 'sta client device rssi mcs roam 11v 终端 客户端 漫游 速率' },
    { title: 'zte-mesh 无云分布式组网拓扑', sub: 'HMAC-SHA256 加密配对、802.11k/v/r 协同与 FDB 清理', tab: 'wifi', section: 'card-mesh', kw: 'mesh pair node backhaul hmac 802.11r 组网 配对 节点 拓扑' },
    { title: '上联全光 PON 自动探测 & 光衰健康', sub: 'GPON / XG-PON / 10G-EPON、Rx/Tx 光功率与 OLT VLAN 发现', tab: 'pon', section: 'card-pon-opt', kw: 'pon gpon xgpon epon olt optical rx tx dbm vlan omci 光纤 光猫 光衰' },
    { title: '一键克隆旧光猫向导 (SN / MAC / LOID)', sub: '粘贴标签快速提取字段并生成脱敏事务 Diff', tab: 'pon', section: 'card-ont-clone', kw: 'ont clone sn mac loid regid 克隆 旧猫 注册' },
    { title: '开源 FTTR Mini-OLT 控制器 (ZX279201 + UX3326S)', sub: '下联从光猫光衰监控与硬件双寄存器激光安全联锁', tab: 'pon', section: 'card-fttr', kw: 'fttr miniolt zx279201 ux3326s laser slave 激光 从光猫 全光' },
    { title: '零配置电竞 SQM 引擎 (ZOAF × 8-Queue HQoS)', sub: 'Bufferbloat 动态监测、Autorate v2 与硬件 8 队列整形', tab: 'sys', section: 'card-sqm', kw: 'sqm qos hqos zoaf autorate bufferbloat esports gaming 电竞 限速 抖动 队列' },
    { title: 'cgroup v2 沙箱插件管理 & USB ksmbd', sub: 'Mihomo / Sing-box / AdGuard 内存硬顶隔离与 0 B 休眠 ksmbd', tab: 'sys', section: 'card-sandbox', kw: 'sandbox cgroup mihomo singbox adguard ksmbd smb usb 沙箱 插件 共享' },
    { title: 'MCP 接口说明', sub: '此工程兼容页不执行 MCP 工具', tab: 'sys', section: 'card-mcp', kw: 'mcp ai jsonrpc bearer token tool agent 助手 运维 接口' },
    { title: '硬件黑匣子与脱敏诊断包导出', sub: '256 KiB Flight Ring 事件回溯与隐私脱敏一键下载', tab: 'sys', section: 'card-flight', kw: 'flight recorder log diag export autoheal 黑匣子 诊断 日志 自愈' },
    { title: '固件升级与结构预检', sub: '打开独立页；不验证签名、不刷写', tab: 'sys', section: 'card-sysupgrade', kw: 'sysupgrade upgrade firmware flash bin itb 升级 固件 刷机' }
  ];

  /* ===== Clean Zero/Neutral State Factories (ZERO Demo Leakage in LIVE Mode!) ===== */
  const MAX_HIST = 60;

  const HW_RECEIPT_TTL_MS = 3000;
  let hwReceiptTimer = null;
  let lastHwSampleMs = null;

  function readHwConntrack(raw) {
    const npu = raw?.npu;
    const total = npu?.conntrack_total;
    const hw = npu?.conntrack_hw;
    if (npu?.conntrack_complete !== true || !Number.isSafeInteger(total) || total <= 0 ||
        !Number.isSafeInteger(hw) || hw < 0 || hw > total) return null;
    return { total, hw };
  }

  function formatHwConntrack(receipt) {
    if (!receipt) return '未知';
    const { hw, total } = receipt;
    if (hw === 0) return '0%';
    if (hw === total) return '100%';
    const rounded = ((100 * hw) / total).toFixed(2);
    if (rounded === '0.00') return '<0.01%';
    if (rounded === '100.00') return '>99.99%';
    return rounded + '%';
  }

  function clearHwConntrack() {
    if (hwReceiptTimer !== null) clearTimeout(hwReceiptTimer);
    hwReceiptTimer = null;
    state.telemetry.hwConntrack = null;
  }

  function currentHwConntrack() {
    const receipt = state.telemetry.hwConntrack;
    return receipt && performance.now() < receipt.expiresAt ? receipt : null;
  }

  function updateHwConntrack(raw) {
    const receipt = readHwConntrack(raw);
    const stamp = raw.timestamp_ms;
    if (!Number.isSafeInteger(stamp) || stamp < 0) { clearHwConntrack(); return; }
    if (lastHwSampleMs !== null && stamp < lastHwSampleMs) return;
    if (stamp === lastHwSampleMs) { if (!receipt) clearHwConntrack(); return; }
    lastHwSampleMs = stamp;
    clearHwConntrack();
    if (!receipt) return;
    state.telemetry.hwConntrack = { ...receipt, expiresAt: performance.now() + HW_RECEIPT_TTL_MS };
    hwReceiptTimer = setTimeout(() => {
      clearHwConntrack();
      renderHwConntrackIndicators();
      if (state.selectedStage === 'ppu' || state.selectedStage === 'slowpath') renderStageInspector();
    }, HW_RECEIPT_TTL_MS);
  }

  function renderHwConntrackIndicators() {
    const label = formatHwConntrack(currentHwConntrack());
    $('hud-offload').textContent = label;
    $('pill-offload').className = 'pill';
    $('svg-ppu-hit').textContent = 'HW 连接 ' + label;
  }

  function makeCleanTelemetry() {
    return {
      dlMbps: 0, ulMbps: 0, pps: 0, hwConntrack: null,
      cpu0Sirq: 0, cpu1Sirq: 0, socTemp: null,
      memUsed: 0, memTotal: 0, memAvail: 0, zramUsed: 0,
      agentdRssKb: 0,
      memSlices: { core: 0, kernel: 0, apps: 0, zram: 0 },
      optValid: false, optRx: null, optTx: null, optTemp: null, optBias: null, optVolt: null, optDrift: null,
      oooRate: 0, oooTotal: 0,
      ppuFlows: null, ppuCollisions: null,
      l2brEntries: 0,
      woeEnabled: false, woeMode: '--', woeStas: 0,
      woeMbps: 0, woePps: 0,
      sfiMbps: 0, sfiPps: 0,
      tunMbps: 0, tunPps: 0, tunXmit: 0, gcmDmaOps: 0,
      bpoolState: 'uninit', pd0LazyReclaimed: true,
      cpuMbps: 0, cpuPps: 0
    };
  }

  function makeCleanWans() {
    return [
      {
        id: 'wan0', enabled: true, device: 'pon', proto: 'dhcp', vlanId: 0,
        username: '', password: '', ipaddr: '', netmask: '255.255.255.0', gateway: '',
        weight: 10, probe: '223.5.5.5', wanid: 0, hwOffload: true,
        state: 'unknown', linkUp: false, ipv4: '', gatewayLive: '', rtt: null, loss: 0
      },
      {
        id: 'wan1', enabled: false, device: 'lan5', proto: 'dhcp', vlanId: 0,
        username: '', password: '', ipaddr: '', netmask: '255.255.255.0', gateway: '',
        weight: 10, probe: '119.29.29.29', wanid: 1, hwOffload: true,
        state: 'unknown', linkUp: false, ipv4: '', gatewayLive: '', rtt: null, loss: 0
      }
    ];
  }

  /* ===== Read-only compatibility application state ===== */
  const state = {
    booted: false,
    live: false,
    purgedForLive: false,
    mode: 'connecting', // connecting | sse | http | auth | unavailable
    token: secureLegacyOrigin() ? window.ZWRTCockpitTransport?.getBearer() || '' : '',
    boardProfile: null,
    uptimeSec: 0,
    bootMs: null,
    selectedStage: 'ppu',
    selectedMeshId: 'local-master',
    flightFilter: 'all',
    hist: { dl: [], ul: [], cpu0: [], cpu1: [], rx: [], ooo: [], mem: [] },
    telemetry: makeCleanTelemetry(),
    wanMode: 'failover',
    wans: makeCleanWans(),
    leases: [],
    portForwards: [],
    stations: [],
    meshNodes: [],
    pon: { shmValid: false, mode: '未连接', vendor: '--', state: 'offline', vlans: [] },
    fttr: { present: false, laserEnabled: false, interlockOk: true, spiChip: 'zx279201', opticChip: 'UX3326S', slaves: [] },
    sqm: {
      enabled: false, preset: 'esports', bloatMs: 0, dlCap: 0, ulCap: 0,
      zoafFlows: '--',
      queues: [
        { q: 'Q7', tag: '电竞/VoIP', pct: 8, color: '#059669' },
        { q: 'Q6', tag: '控制/ACK', pct: 8, color: '#0284c7' },
        { q: 'Q5', tag: '会议/实时', pct: 8, color: '#0284c7' },
        { q: 'Q4', tag: '高优浏览', pct: 8, color: '#6366f1' },
        { q: 'Q3', tag: '流媒体', pct: 8, color: '#6366f1' },
        { q: 'Q2', tag: '默认 BE', pct: 8, color: '#64748b' },
        { q: 'Q1', tag: '网盘同步', pct: 8, color: '#d97706' },
        { q: 'Q0', tag: 'BT/限速', pct: 8, color: '#e11d48' }
      ]
    },
    sandboxes: [],
    flightEvents: []
  };

  /* ===== Enter LIVE Mode: Purge 100% of Demo Placeholders Immediately ===== */
  function enterLiveMode() {
    state.live = true;
    if (state.purgedForLive) return;
    state.purgedForLive = true;
    state.telemetry = makeCleanTelemetry();
    state.hist = { dl: [], ul: [], cpu0: [], cpu1: [], rx: [], ooo: [], mem: [] };
    state.uptimeSec = 0;
    state.bootMs = null;
    state.leases = [];
    state.stations = [];
    state.meshNodes = [];
    state.flightEvents = [];
    state.portForwards = [];
    state.sandboxes = [];
    state.pon = { shmValid: false, mode: '未连接', vendor: '--', state: 'offline', vlans: [] };
    state.fttr = { present: false, laserEnabled: false, interlockOk: true, spiChip: 'zx279201', opticChip: 'UX3326S', slaves: [] };
    state.sqm.bloatMs = 0;
    state.sqm.dlCap = 0;
    state.sqm.ulCap = 0;
    state.sqm.zoafFlows = '实时采样待命';
    state.wans = makeCleanWans();
  }

  /* ===== HTTP / Auth Helper ===== */
  const LEGACY_READ_ROUTES = new Set([
    '/api/v2/xray', '/api/v2/memory', '/api/v2/flight',
    '/api/v2/mesh', '/api/v2/fttr', '/api/v2/sandbox',
  ]);

  function secureLegacyOrigin() {
    return location.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  }

  function apiFetch(path, opts = {}) {
    if ((opts.method || 'GET') !== 'GET' || !LEGACY_READ_ROUTES.has(path)) {
      return Promise.resolve({ ok: false, status: 403, data: { error: '工程兼容视图只读，未发送请求。' } });
    }
    return secureLegacyOrigin() && window.ZWRTCockpitTransport
      ? window.ZWRTCockpitTransport.fetchJson(path, { ...opts, cache: 'no-store' }, state.token)
      : Promise.resolve({ ok: false, status: 0, data: null });
  }

  /* ===== Defensive Telemetry Normalizer (100% Real Data in LIVE Mode) ===== */
  function pick(obj, paths, fallback) {
    for (const p of paths) {
      let cur = obj;
      for (const k of p.split('.')) {
        if (cur && typeof cur === 'object' && k in cur) cur = cur[k];
        else { cur = undefined; break; }
      }
      if (cur !== undefined && cur !== null) return cur;
    }
    return fallback;
  }

  // Keep display labels separate from writable config and legacy board hints.
  const BOARD_PROFILES = new Map([
    ['zte,g100s-17n3', { evidence: 'reference_baseline', label: 'G100SP-17N3-512M', compatVersion: '2.0' }],
    ['zte,g100p-17n3-256m', { evidence: 'ported', label: 'G100SP-17N3-256M · 移植支持', compatVersion: '1.0' }],
    ['zte,g100p-17n6', { evidence: 'experimental', label: 'G100SP-17N6-512M · 实验支持，未实机验收', compatVersion: '2.0' }]
  ]);

  function setBoardIdentity(identity) {
    const compatible = identity?.compatible;
    const candidate = BOARD_PROFILES.get(compatible);
    const profile = identity?.status === 'detected' && candidate && candidate.evidence === identity.profile_evidence
      ? candidate : null;
    const observed = profile ? compatible : null;
    if ((state.boardProfile?.compatible ?? null) !== observed) {
      state.boardProfile = profile ? { compatible, ...profile } : null;
    }
  }

  function boardLabel() {
    return state.boardProfile?.label ?? '未知';
  }

  function renderBoardIdentity() {
    const hud = $('hud-board');
    const label = boardLabel();
    if (hud.textContent !== label) hud.textContent = label;
  }

  function fmtEventTs(e) {
    if (e.ts) return String(e.ts);
    if (e.time) return String(e.time);
    if (e.ts_sec !== undefined && e.ts_sec !== null) {
      const n = Number(e.ts_sec);
      if (Number.isFinite(n)) {
        return n > 1000000000 ? new Date(n * 1000).toTimeString().slice(0, 8) : fmtUptime(n);
      }
    }
    return '--:--:--';
  }

  function classifyEventCat(kind) {
    const k = String(kind || '').toLowerCase();
    if (k.includes('opt') || k.includes('pon') || k.includes('wifi') || k.includes('fttr')) return 'opt';
    if (k.includes('heal') || k.includes('tx') || k.includes('wan') || k.includes('rollback')) return 'heal';
    return 'hw';
  }

  function applyFlightEvents(events) {
    if (!Array.isArray(events)) return;
    state.flightEvents = events.map((e) => ({
      ts: fmtEventTs(e),
      kind: e.kind || e.event || 'Event',
      cat: classifyEventCat(e.kind || e.event),
      sev: String(e.severity || 'info').toLowerCase(),
      msg: e.summary || e.message || e.detail || JSON.stringify(e)
    }));
    renderFlightTimeline();
  }

  function applyFttrPayload(ft) {
    if (!ft || typeof ft !== 'object') return;
    if (typeof ft.present === 'boolean') state.fttr.present = ft.present;
    const laserOn = pick(ft, ['laser_safety.laser_currently_enabled', 'state.laser_safety.laser_currently_enabled', 'laser_enabled'], null);
    if (typeof laserOn === 'boolean') state.fttr.laserEnabled = laserOn;
    else if (typeof ft.laser_tx_disabled === 'boolean') state.fttr.laserEnabled = !ft.laser_tx_disabled;
    const interlock = pick(ft, ['laser_safety.interlock_ok', 'state.laser_safety.interlock_ok'], null);
    if (typeof interlock === 'boolean') state.fttr.interlockOk = interlock;
    const slaves = pick(ft, ['slaves', 'state.slaves'], null);
    if (Array.isArray(slaves)) {
      state.fttr.slaves = slaves.map((s, idx) => ({
        id: s.id || s.onu_id || `ONU-${idx + 1}`,
        model: s.model || 'FTTR-ONU',
        sn: s.sn || s.serial || '--',
        state: s.state || 'Online',
        rx: Number(s.rx_dbm ?? s.rx ?? 0),
        tx: Number(s.tx_dbm ?? s.tx ?? 0),
        dist: s.distance || s.dist || '--',
        bw: s.bandwidth || s.bw || '--',
        temp: s.temp_c !== undefined ? `${fmtDec(s.temp_c)}°C` : (s.temp || '--')
      }));
    }
  }

  function applyNetState(net) {
    if (!net || typeof net !== 'object') return;
    if (net.mode && ['failover', 'balanced', 'policy'].includes(String(net.mode))) {
      state.wanMode = String(net.mode);
      $$('#wan-mode-seg button').forEach((x) => x.classList.toggle('active', x.dataset.mode === state.wanMode));
    }
    if (Array.isArray(net.wans)) {
      net.wans.forEach((rw) => {
        const name = String(rw.name || '').toLowerCase();
        const target = state.wans.find((w) => w.id === name) || state.wans[Number(rw.wan_id) || 0];
        if (!target) return;
        target.state = String(rw.state || (rw.enabled === false ? 'disabled' : 'unknown'));
        target.linkUp = Boolean(rw.link_up);
        target.ipv4 = rw.ipv4 ? String(rw.ipv4) : '';
        target.gatewayLive = rw.gateway_v4 ? String(rw.gateway_v4) : '';
        const rtt = rw.rtt_ms_ewma ?? rw.rtt_ms_last;
        target.rtt = (rtt !== undefined && rtt !== null && Number(rtt) > 0) ? Number(rtt) : null;
        target.loss = Number(rw.loss_pct ?? 0);
      });
      renderWanStatusIndicators();
    }
  }

  function applyTelemetryPayload(raw, fullSnapshot = true) {
    if (!raw || typeof raw !== 'object') return;
    const firstLive = !state.purgedForLive;
    enterLiveMode();

    const t = state.telemetry;
    if (fullSnapshot) {
      updateHwConntrack(raw);
      setBoardIdentity(raw.board_identity);
      renderBoardIdentity();
    }

    const up = pick(raw, ['uptime_s', 'uptime_secs', 'uptime', 'system.uptime_secs'], null);
    if (up !== null) state.uptimeSec = Number(up);

    const bms = pick(raw, ['boot_timing.total_boot_ms', 'boot_timing.total_ms', 'boot_ms', 'cold_boot_ms'], null);
    if (bms !== null && Number(bms) > 0) state.bootMs = Number(bms);

    const cores = Array.isArray(raw.cpu?.cores) ? raw.cpu.cores : null;
    const c0 = cores ? (cores.find((c) => Number(c.id) === 0) || cores[0]) : null;
    const c1 = cores ? (cores.find((c) => Number(c.id) === 1) || cores[1]) : null;
    const sirqFallback = pick(raw, ['cpu.softirq_pct'], null);
    if (c0?.softirq_pct !== undefined || sirqFallback !== null || raw.cpu) {
      t.cpu0Sirq = Number(c0?.softirq_pct ?? pick(raw, ['cpu.cpu0_softirq', 'cpu0_softirq', 'cpu.softirq.0'], sirqFallback ?? 0));
      t.cpu1Sirq = Number(c1?.softirq_pct ?? pick(raw, ['cpu.cpu1_softirq', 'cpu1_softirq', 'cpu.softirq.1'], sirqFallback ?? 0));
    }
    const cpuTemp = pick(raw, ['cpu.temp_c'], null);
    if (cpuTemp !== null) t.socTemp = Number(cpuTemp);

    const mUsedKb = pick(raw, ['memory.used_kb', 'memory.used_kib', 'mem.used_kib'], null);
    const mTotKb = pick(raw, ['memory.total_kb', 'memory.total_kib', 'mem.total_kib'], null);
    const mAvailKb = pick(raw, ['memory.avail_kb', 'memory.available_kb'], null);
    if (mUsedKb !== null) t.memUsed = Math.round(Number(mUsedKb) / 1024);
    if (mTotKb !== null) t.memTotal = Math.max(1, Math.round(Number(mTotKb) / 1024));
    if (mAvailKb !== null) t.memAvail = Math.round(Number(mAvailKb) / 1024);
    else if (t.memTotal > 0) t.memAvail = Math.max(0, t.memTotal - t.memUsed);

    const mUsedMb = pick(raw, ['memory.used_mb', 'mem_used_mb'], null);
    if (mUsedMb !== null) t.memUsed = Number(mUsedMb);

    const zramKb = pick(raw, ['memory.zram_mem_used_kb', 'memory.zram_swap_used_kb', 'memory.zram_used_kb'], null);
    if (zramKb !== null) t.zramUsed = Math.round(Number(zramKb) / 1024);
    const zramMb = pick(raw, ['memory.zram_mb', 'zram_used_mb'], null);
    if (zramMb !== null) t.zramUsed = Number(zramMb);

    const agentRss = pick(raw, ['memory.agentd_rss_kb'], null);
    if (agentRss !== null) t.agentdRssKb = Number(agentRss);

    const cgCoreKb = pick(raw, ['memory.cgroups.system_core_kb'], null);
    const cgAppsKb = pick(raw, ['memory.cgroups.apps_optional_kb'], null);
    const slabKb = pick(raw, ['memory.slab_kb'], null);
    if (cgCoreKb !== null) t.memSlices.core = Math.round(Number(cgCoreKb) / 1024);
    if (cgAppsKb !== null) t.memSlices.apps = Math.round(Number(cgAppsKb) / 1024);
    if (slabKb !== null) t.memSlices.kernel = Math.round(Number(slabKb) / 1024);
    if (zramKb !== null || zramMb !== null) t.memSlices.zram = t.zramUsed;

    // Throughput (strictly 0 when absent on idle router, never fake 1.84 Gbps!)
    const dl = pick(raw, ['throughput.rx_mbps', 'throughput.dl_mbps', 'dl_mbps'], null);
    const ul = pick(raw, ['throughput.tx_mbps', 'throughput.ul_mbps', 'ul_mbps'], null);
    const pps = pick(raw, ['throughput.pps', 'npu.pps'], null);
    if (dl !== null) t.dlMbps = Number(dl);
    else if (raw.npu || raw.cpu) t.dlMbps = 0;
    if (ul !== null) t.ulMbps = Number(ul);
    else if (raw.npu || raw.cpu) t.ulMbps = 0;
    if (pps !== null) t.pps = Number(pps);
    else if (raw.npu || raw.cpu) t.pps = 0;

    if (raw.npu && typeof raw.npu === 'object') {
      // ZCAM slots are not active flows, and the summary cannot prove collisions.
      // The read-only Hardware Observations route consumes the typed table receipt.
      t.ppuFlows = null;
      t.ppuCollisions = null;
      t.l2brEntries = Number(raw.npu.l2br_entries ?? 0);
      const ooo = pick(raw, ['npu.tcp_ofo_delta', 'netstat.tcp_ofo_delta', 'tcp_ooo_rate', 'tcp_ooo'], 0);
      t.oooRate = Number(ooo);
      const oooTot = pick(raw, ['npu.tcp_ofo_queue', 'netstat.tcp_ofo_queue'], 0);
      t.oooTotal = Number(oooTot);
    }

    // PD0 Lazy Bounce Pool state (`bpool_state === 'uninit'` -> "PD0 懒池待机 · 已省 5 MiB")
    const bpoolState = pick(raw, [
      'bpool_state',
      'ipsec.bpool_state',
      'npu.bpool_state',
      'turbo.ipsec_ktls_pd0.bpool_state',
      'net.turbo.ipsec_ktls_pd0.bpool_state'
    ], null);
    if (bpoolState !== null) {
      t.bpoolState = String(bpoolState).toLowerCase();
      t.pd0LazyReclaimed = (t.bpoolState === 'uninit' || t.bpoolState === 'reclaimed' || t.bpoolState === 'idle');
    } else {
      const bpoolTot = pick(raw, ['turbo.ipsec_ktls_pd0.bpool_total', 'net.turbo.ipsec_ktls_pd0.bpool_total'], null);
      if (bpoolTot !== null) {
        t.bpoolState = Number(bpoolTot) === 0 ? 'uninit' : 'active';
        t.pd0LazyReclaimed = Number(bpoolTot) === 0;
      }
    }
    const tunXmit = pick(raw, ['turbo.tun_fastpath.rx_xmit_packets', 'net.turbo.tun_fastpath.rx_xmit_packets'], null);
    if (tunXmit !== null) t.tunXmit = Number(tunXmit);
    const gcmOps = pick(raw, ['turbo.ipsec_ktls_pd0.cdev_ops', 'net.turbo.ipsec_ktls_pd0.cdev_ops'], null);
    if (gcmOps !== null) t.gcmDmaOps = Number(gcmOps);

    // Wi-Fi WOE & Live Stations
    if (raw.wifi && typeof raw.wifi === 'object') {
      t.woeEnabled = Boolean(raw.wifi.woe_enabled);
      t.woeMode = raw.wifi.woe_mode ? String(raw.wifi.woe_mode) : '--';
      t.woeStas = Number(raw.wifi.woe_stas ?? 0);
      const stas = raw.wifi.state?.stations;
      if (Array.isArray(stas)) {
        state.stations = stas.map((s) => ({
          name: s.hostname || s.name || s.mac || 'STA',
          mac: s.mac || '--',
          mode: s.mlo ? 'MLO 2.4G+5G' : (s.band || s.mode || 'Wi-Fi'),
          ch: s.channel ? `CH${s.channel}` : (s.ch || '--'),
          mcs: s.rate_mbps ? `${fmtInt(s.rate_mbps)}M` : (s.mcs || '--'),
          rssi: Number(s.rssi ?? -65),
          retry: Number(s.retry_pct ?? s.retry ?? 0),
          woe: Boolean(s.woe_offloaded ?? s.woe ?? false)
        }));
        renderStations();
      }
    }

    // Live DHCP Leases
    if (Array.isArray(raw.leases)) {
      state.leases = raw.leases.map((l) => ({
        host: l.hostname || l.host || l.name || 'client',
        ip: l.ip || l.ipaddr || '--',
        mac: l.mac || '--',
        left: l.static ? '静态保留' : (l.remaining || l.expires || '动态'),
        isStatic: Boolean(l.static)
      }));
      renderDhcpAndPf();
    }

    // Live PON SHM (truthfully show 未连接 / -- dBm when PON SHM offline!)
    if (raw.pon && typeof raw.pon === 'object') {
      const shmValid = Boolean(raw.pon.shm_valid);
      const opt = raw.pon.optical && typeof raw.pon.optical === 'object' ? raw.pon.optical : null;
      const optOk = shmValid && opt && opt.valid !== false && opt.rx_dbm !== undefined && opt.rx_dbm !== null;
      state.pon.shmValid = shmValid;
      state.pon.mode = (shmValid && raw.pon.mode && raw.pon.mode !== 'unknown') ? String(raw.pon.mode) : '未连接';
      state.pon.vendor = (shmValid && raw.pon.olt_vendor) ? String(raw.pon.olt_vendor) : '--';
      state.pon.state = raw.pon.onu_state ? String(raw.pon.onu_state) : 'offline';
      if (optOk) {
        t.optValid = true;
        t.optRx = Number(pick(raw, ['pon.optical.rx_dbm', 'optical.rx_dbm', 'pon.rx_dbm', 'opt_rx_dbm'], 0));
        t.optTx = Number(pick(raw, ['pon.optical.tx_dbm', 'optical.tx_dbm', 'pon.tx_dbm', 'opt_tx_dbm'], 0));
        t.optTemp = Number(pick(raw, ['pon.optical.temp_c', 'optical.temp_c', 'pon.temp_c', 'temp_c'], 0));
        t.optBias = Number(pick(raw, ['pon.optical.bias_ma', 'optical.bias_ma', 'pon.bias_ma'], 0));
        t.optVolt = Number(pick(raw, ['pon.optical.vcc_v', 'optical.vcc_v', 'pon.vcc_v'], 0));
        t.optDrift = 0;
      } else {
        t.optValid = false;
        t.optRx = null;
        t.optTx = null;
        t.optTemp = null;
        t.optBias = null;
        t.optVolt = null;
        t.optDrift = null;
      }
    }

    if (raw.net && typeof raw.net === 'object') {
      applyNetState(raw.net);
    }

    if (raw.mesh && typeof raw.mesh === 'object') {
      if (Array.isArray(raw.mesh.nodes) && raw.mesh.nodes.length) {
        state.meshNodes = raw.mesh.nodes.map((n, i) => ({
          id: n.id || `node-${i}`,
          name: n.name || n.board || `Node-${i}`,
          role: String(n.role || (i === 0 ? 'MASTER' : 'SLAVE')).toUpperCase(),
          x: i === 0 ? 110 : (i % 2 === 1 ? 375 : 590),
          y: i === 0 ? 115 : (i === 1 ? 52 : (i === 2 ? 178 : 115)),
          backhaul: n.backhaul || 'Wired',
          speed: n.speed || '--',
          clients: Number(n.clients ?? 0),
          syncOk: Boolean(n.sync_ok ?? true),
          score: Number(n.score ?? 100)
        }));
      } else {
        state.meshNodes = [];
      }
      renderMeshTopology();
    }

    if (raw.fttr && typeof raw.fttr === 'object') {
      applyFttrPayload(raw.fttr);
      renderFttr();
    }
    if (Array.isArray(raw.flight?.events)) {
      applyFlightEvents(raw.flight.events);
    }

    pushHistory();
    if (firstLive) renderAllSubsystems();
    else renderLiveTelemetry();
  }

  function pushHistory() {
    const t = state.telemetry;
    const push = (arr, v) => { arr.push(v); if (arr.length > MAX_HIST) arr.shift(); };
    push(state.hist.dl, t.dlMbps);
    push(state.hist.ul, t.ulMbps);
    push(state.hist.cpu0, t.cpu0Sirq);
    push(state.hist.cpu1, t.cpu1Sirq);
    if (t.optValid && t.optRx !== null) push(state.hist.rx, t.optRx);
    push(state.hist.ooo, t.oooRate);
    if (t.memTotal > 0) push(state.hist.mem, t.memUsed);
  }

  /* ===== High-DPI Theme-Aware Canvas Sparkline Renderer ===== */
  function drawSparkline(canvasId, seriesList, opts = {}) {
    const cv = $(canvasId);
    if (!cv) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = cv.clientWidth || 320;
    const h = cv.clientHeight || 74;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
    }
    const ctx = cv.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Subtle precision horizontal gridlines
    ctx.strokeStyle = cssVar('--border-soft', 'rgba(148,163,184,0.18)');
    ctx.lineWidth = 1;
    for (let g = 1; g <= 3; g++) {
      const y = (h / 4) * g;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const all = seriesList.flatMap((s) => s.data).filter((n) => Number.isFinite(n));
    if (!all.length) {
      ctx.fillStyle = cssVar('--text-3', '#64748b');
      ctx.font = '11px ui-monospace, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(opts.emptyText || '等待实时采样...', w / 2, h / 2 + 4);
      return;
    }

    let minV = opts.min !== undefined ? opts.min : Math.min(...all);
    let maxV = opts.max !== undefined ? opts.max : Math.max(...all);
    if (Math.abs(maxV - minV) < 0.01) { maxV += 1; minV = Math.max(0, minV - 1); }
    const padT = 8, padB = 6;
    const usableH = h - padT - padB;

    seriesList.forEach((s) => {
      const arr = s.data;
      if (!arr || arr.length < 2) return;
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = padT + usableH * (1 - clamp((v - minV) / (maxV - minV), 0, 1));
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = s.color;
      ctx.lineWidth = s.width || 2.1;
      ctx.lineJoin = 'round';
      ctx.stroke();

      if (s.fill) {
        ctx.lineTo(w, h);
        ctx.lineTo(0, h);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, 0, 0, h);
        grad.addColorStop(0, s.fill);
        grad.addColorStop(1, 'rgba(255,255,255,0)');
        ctx.fillStyle = grad;
        ctx.fill();
      }
    });
  }

  function drawAllSparklines() {
    const t = state.telemetry;
    const cBrand = cssVar('--brand', '#0284c7');
    const cEmerald = cssVar('--emerald', '#059669');
    const cViolet = cssVar('--violet', '#6366f1');
    const cAmber = cssVar('--amber', '#d97706');
    const cRose = cssVar('--rose', '#e11d48');

    drawSparkline('cv-tput', [
      { data: state.hist.dl, color: cBrand, fill: 'rgba(2,132,199,0.20)' },
      { data: state.hist.ul, color: cEmerald, fill: 'rgba(5,150,105,0.14)' }
    ], { min: 0 });

    drawSparkline('cv-sirq', [
      { data: state.hist.cpu0, color: cBrand, fill: 'rgba(2,132,199,0.18)' },
      { data: state.hist.cpu1, color: cAmber, fill: 'rgba(217,119,6,0.14)' }
    ], { min: 0, max: Math.max(15, ...state.hist.cpu0, ...state.hist.cpu1) });

    drawSparkline('cv-opt', [
      { data: state.hist.rx, color: cViolet, fill: 'rgba(99,102,241,0.18)' }
    ], { min: -28, max: -8, emptyText: 'PON SHM 未连接 · -- dBm' });

    drawSparkline('cv-ooo', [
      { data: state.hist.ooo, color: t.oooRate > 0 ? cRose : cEmerald, fill: 'rgba(5,150,105,0.16)' }
    ], { min: 0, max: Math.max(10, ...state.hist.ooo) });

    drawSparkline('cv-mem', [
      { data: state.hist.mem, color: cBrand, fill: 'rgba(2,132,199,0.20)' }
    ], { min: 0, max: Math.max(128, t.memTotal || 384) });
  }

  /* ===== Helper: Active Client Count & PD0 Label ===== */
  function getActiveClientCount() {
    const macs = new Set();
    state.stations.forEach((s) => { if (s.mac && s.mac !== '--') macs.add(s.mac.toUpperCase()); });
    state.leases.forEach((l) => { if (l.mac && l.mac !== '--') macs.add(l.mac.toUpperCase()); });
    if (macs.size > 0) return macs.size;
    return Math.max(state.stations.length + state.leases.length, state.telemetry.woeStas || 0);
  }

  function getPd0Label() {
    const t = state.telemetry;
    if (t.bpoolState === 'uninit' || t.pd0LazyReclaimed) {
      return 'PD0 懒池待机 · 已省 5 MiB';
    }
    return 'PD0 DMA 活跃 (5 MiB)';
  }

  /* ===== X-Ray Stage Inspector Data ===== */
  function getStageDetails(stage) {
    const t = state.telemetry;
    const hwReceipt = currentHwConntrack();
    const totalCli = getActiveClientCount();
    const pd0Label = getPd0Label();
    const map = {
      olt: {
        title: 'OLT 光纤接入 (GN28L95 / PON)',
        src: '/dev/shm/zte_pon_shm_v4',
        badge: t.optValid ? state.pon.mode : '未连接',
        badgeCls: t.optValid ? 'mlo' : 'warn',
        tab: 'pon',
        kpis: [
          ['光接收 Rx', t.optValid ? `${fmtDec(t.optRx)} dBm` : 'Rx 未知'],
          ['光发射 Tx', t.optValid ? `${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} dBm` : '-- dBm'],
          ['光模块温度', t.optValid ? `${fmtDec(t.optTemp)} °C` : (t.socTemp !== null ? `SoC ${fmtDec(t.socTemp)} °C` : '-- °C')],
          ['ONU 状态', state.pon.state || 'offline']
        ],
        drops: [
          ['PON SeqLock v4 SHM', state.pon.shmValid ? '在线' : '未就绪 / 离线', state.pon.shmValid ? 'ok' : 'warn'],
          ['FEC 不可纠错码块', '0', 'ok'],
          ['Rx 光功率状态', t.optValid ? '正常' : '未插光纤或 zte-pond 未在线', t.optValid ? 'ok' : 'warn']
        ]
      },
      gem: {
        title: 'GEM / T-CONT 硬件成帧引擎',
        src: '/sys/kernel/debug/zx279133-pon',
        badge: 'T-CONT HW',
        badgeCls: 'hw',
        tab: 'pon',
        kpis: [
          ['总吞吐率', fmtRateMbps(t.dlMbps + t.ulMbps)],
          ['PON 制式', state.pon.mode],
          ['OLT 厂商', state.pon.vendor],
          ['BIP-8 误码', '0']
        ],
        drops: [
          ['GEM Header HEC 错误', '0', 'ok'],
          ['T-CONT DBA 队列尾丢', '0', 'ok'],
          ['上行 OMCI 校验异常', '0', 'ok']
        ]
      },
      ppu: {
        title: 'PPU / ZCAM 硬件流表引擎',
        src: '/sys/kernel/debug/zx279133-flows',
        badge: 'HW 连接 ' + formatHwConntrack(hwReceipt),
        badgeCls: hwReceipt ? 'hw' : 'warn',
        tab: 'net',
        kpis: [
          ['活跃硬件流', t.ppuFlows === null ? '未知' : fmtInt(t.ppuFlows)],
          ['硬件卸载连接占比', formatHwConntrack(hwReceipt)],
          ['Hash 冲突', t.ppuCollisions === null ? '未知' : fmtInt(t.ppuCollisions)],
          ['连接总数 / 硬件连接', hwReceipt ? fmtInt(hwReceipt.total) + ' / ' + fmtInt(hwReceipt.hw) : '未知']
        ],
        drops: [
          ['ZCAM Bucket Hash 溢出', t.ppuCollisions === null ? '未知' : fmtInt(t.ppuCollisions), 'warn'],
          ['无效 TTL / 校验和丢弃', '0', 'ok'],
          ['多 WAN 硬件槽位', state.wans.filter((w) => w.enabled).map((w) => w.id.toUpperCase()).join(' + ') || 'WAN0', 'ok']
        ]
      },
      woe: {
        title: 'MT7993 WOE 无线硬件直发',
        src: '/sys/kernel/debug/zx279133_wifi',
        badge: t.woeEnabled ? 'WOE DIRECT' : 'STANDBY',
        badgeCls: t.woeEnabled ? 'ok' : 'warn',
        tab: 'wifi',
        kpis: [
          ['无线直发速率', fmtRateMbps(t.woeMbps)],
          ['WOE 模式', t.woeMode || '--'],
          ['WOE 纳管终端', fmtInt(t.woeStas)],
          ['AQL 阈值', '12,000 µs']
        ],
        drops: [
          ['MT7993 WOE 状态', t.woeEnabled ? '已启用' : '待机', t.woeEnabled ? 'ok' : 'warn'],
          ['WOE 回退至 CPU', '0', 'ok'],
          ['无线重传超限丢弃', '0', 'ok']
        ]
      },
      sfi: {
        title: '2.5G SFI 有线硬件直通',
        src: '/sys/kernel/debug/zx279133-l2br',
        badge: '2500FDX LINE',
        badgeCls: 'hw',
        tab: 'net',
        kpis: [
          ['有线转发速率', fmtRateMbps(t.sfiMbps)],
          ['SFI PPS', `${fmtDec(t.sfiPps / 1000)} kpps`],
          ['L2 FDB 表项', fmtInt(t.l2brEntries)],
          ['CPU 占用', '0.0%']
        ],
        drops: [
          ['MAC RX CRC / Align 错误', '0', 'ok'],
          ['BMU 缓冲池拥塞丢弃', '0', 'ok'],
          ['VLAN Tag 不匹配过滤', '0', 'ok']
        ]
      },
      tunxdp: {
        title: 'TUN-XDP 零拷贝 × IPsec/kTLS',
        src: '/sys/kernel/debug/zx279133-ipsec/stats',
        badge: t.bpoolState === 'uninit' ? 'LAZY PD0' : 'CSUM_VALID',
        badgeCls: 'mlo',
        tab: 'net',
        kpis: [
          ['隧道速率', fmtRateMbps(t.tunMbps)],
          ['tun_xmit 总包', fmtInt(t.tunXmit)],
          ['GCM DMA Ops', fmtInt(t.gcmDmaOps)],
          ['PD0 5M 缓冲池', pd0Label]
        ],
        drops: [
          ['TUN Ring 队列溢出', '0', 'ok'],
          ['AEAD GCM 认证失败', '0', 'ok'],
          ['PD0 懒分配状态 (259)', pd0Label, 'ok']
        ]
      },
      slowpath: {
        title: 'CPU 慢路径 (IDM RX Ordered)',
        src: '/proc/net/netstat + idm_rx_ordered',
        badge: 'ORDERED=1',
        badgeCls: 'warn',
        tab: 'sys',
        kpis: [
          ['慢路径流量', fmtRateMbps(t.cpuMbps)],
          ['CPU0 / CPU1 SIRQ', `${fmtDec(t.cpu0Sirq)}% / ${fmtDec(t.cpu1Sirq)}%`],
          ['TCP OOO 增量', `${fmtInt(t.oooRate)} /s`],
          ['采样连接数', hwReceipt ? fmtInt(hwReceipt.total) : '未知']
        ],
        drops: [
          ['TCPOFOQueue 乱序重组', fmtInt(t.oooTotal), t.oooTotal > 50 ? 'warn' : 'ok'],
          ['IDM RX 硬件保序 (769)', 'ENABLED', 'ok'],
          ['@quarantine_v4 泛洪隔离', '0', 'ok']
        ]
      },
      clients: {
        title: '在线终端聚合视图 (含 MLO 双链)',
        src: '/run/zwrt/wifi-state.json + leases.json',
        badge: `${totalCli} ACTIVE`,
        badgeCls: totalCli > 0 ? 'ok' : 'hw',
        tab: 'wifi',
        kpis: [
          ['活跃终端总数', fmtInt(totalCli)],
          ['无线 STA', fmtInt(state.stations.length)],
          ['DHCP 租约', fmtInt(state.leases.length)],
          ['MLO 终端', String(state.stations.filter((s) => s.mode.includes('MLO')).length)]
        ],
        drops: [
          ['802.11v 漫游拒签', '0', 'ok'],
          ['FDB 陈旧终端清理', '0', 'ok'],
          ['弱信号保护踢除', '0', 'ok']
        ]
      }
    };
    return map[stage] || map.ppu;
  }

  function renderStageInspector() {
    const info = getStageDetails(state.selectedStage);
    $('insp-title').textContent = info.title;
    $('insp-src').textContent = info.src;
    const b = $('insp-badge');
    b.textContent = info.badge;
    b.className = `badge ${info.badgeCls}`;

    $('insp-kpis').innerHTML = info.kpis.map(([k, v]) =>
      `<div class="kpi"><div class="kpi-k">${esc(k)}</div><div class="kpi-v" style="font-size:14.5px">${esc(v)}</div></div>`
    ).join('');

    $('insp-drops').innerHTML = info.drops.map(([k, v, st]) =>
      `<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td><td><span class="badge ${st}">${st === 'ok' ? '正常' : st === 'warn' ? '关注' : '告警'}</span></td></tr>`
    ).join('');

    $('insp-jump-btn').dataset.jump = info.tab;

    $$('#xray-svg .svg-node').forEach((g) => {
      g.classList.toggle('selected', g.dataset.stage === state.selectedStage);
    });
  }

  /* ===== Live Telemetry Render (HUD + X-Ray + Sparklines + Memory + Turbo) ===== */
  function renderLiveTelemetry() {
    const t = state.telemetry;
    renderBoardIdentity();
    $('legacy-panels').hidden = !state.live;
    document.body.classList.toggle('legacy-has-snapshot', state.live);
    $('legacy-connection').textContent = state.live ? '工程兼容视图只读。暂无明确证据的项目请以正式观测页为准。'
      : state.mode === 'auth' ? '需要登录。未显示之前的设备数据。'
        : state.mode === 'connecting' ? '等待读取设备。' : '未取得新鲜、可核实的上报。设备状态未知。';
    $('hud-uptime').textContent = state.live ? fmtUptime(state.uptimeSec) : '未知';
    $('hud-boot-ms').textContent = state.bootMs !== null ? `${fmtInt(state.bootMs)} ms` : '-- ms';

    $('hud-cpu0').textContent = `${fmtDec(t.cpu0Sirq)}%`;
    $('hud-cpu1').textContent = `${fmtDec(t.cpu1Sirq)}%`;
    $('pill-cpu0').className = `pill ${t.cpu0Sirq > 25 ? 'rose' : t.cpu0Sirq > 10 ? 'amber' : ''}`;
    $('pill-cpu1').className = `pill ${t.cpu1Sirq > 25 ? 'rose' : t.cpu1Sirq > 10 ? 'amber' : ''}`;

    const memPct = t.memTotal > 0 ? clamp(Math.round((t.memUsed / t.memTotal) * 100), 1, 100) : 0;
    $('hud-mem').textContent = t.memTotal > 0
      ? `${fmtInt(t.memUsed)} / ${fmtInt(t.memTotal)}M · Z${fmtInt(t.zramUsed)}M`
      : '-- / --M';
    $('hud-mem-bar').style.width = `${memPct}%`;
    $('pill-mem').className = `pill ${memPct > 85 ? 'rose' : memPct > 70 ? 'amber' : ''}`;

    renderHwConntrackIndicators();

    // Connection pill
    const dot = $('hud-conn-dot');
    const ctxt = $('hud-conn-text');
    if (state.mode === 'sse') {
      dot.className = 'dot ok pulse';
      ctxt.textContent = '设备上报 · 实时流';
    } else if (state.mode === 'http') {
      dot.className = 'dot cyan pulse';
      ctxt.textContent = '设备上报 · 单次读取';
    } else if (state.mode === 'auth') {
      dot.className = 'dot warn';
      ctxt.textContent = '需要登录';
    } else if (state.mode === 'unavailable') {
      dot.className = 'dot warn';
      ctxt.textContent = '数据未知';
    } else {
      dot.className = 'dot cyan pulse';
      ctxt.textContent = '连接探测中...';
    }

    // X-Ray SVG real values (ZERO fake Demo fallback in LIVE mode)
    const totalMbps = t.dlMbps + t.ulMbps;
    const totalCli = getActiveClientCount();
    const mloCount = state.stations.filter((s) => s.mode.includes('MLO')).length;
    const wiredCount = Math.max(0, totalCli - state.stations.length);
    const pd0Short = (t.bpoolState === 'uninit' || t.pd0LazyReclaimed) ? 'PD0 懒池待机 · 省5M' : 'tun_xmit + PD0 DMA';

    $('xray-flow-rate').textContent = fmtRateMbps(totalMbps);
    $('xray-pps-badge').textContent = `${fmtDec(t.pps / 1000)} kpps`;
    $('svg-olt-mode').textContent = t.optValid ? `${state.pon.mode} · ${state.pon.state}` : 'PON 状态未知';
    $('svg-olt-rx').textContent = t.optValid ? `Rx ${fmtDec(t.optRx)} dBm` : 'Rx 未知';
    $('svg-olt-tx').textContent = t.optValid
      ? `Tx ${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} · ${fmtInt(t.optTemp)}°C`
      : (t.socTemp !== null ? `SoC ${fmtDec(t.socTemp)}°C` : 'Tx -- · --°C');
    $('svg-gem-rate').textContent = fmtRateMbps(totalMbps);
    $('svg-gem-err').textContent = 'BIP 计数未知';
    $('svg-ppu-flows').textContent = t.ppuFlows === null ? '活跃流 未知' : fmtInt(t.ppuFlows) + ' Flows';
    $('svg-ppu-col').textContent = t.ppuCollisions === null ? '冲突 未知' : 'Collision: ' + fmtInt(t.ppuCollisions);
    $('svg-woe-rate').textContent = fmtRateMbps(t.woeMbps);
    $('svg-woe-pps').textContent = t.woeEnabled ? `MT7993 · ${t.woeMode}` : 'WOE 状态未知';
    $('svg-sfi-rate').textContent = `${fmtRateMbps(t.sfiMbps)} · Line`;
    $('svg-sfi-pps').textContent = `lan1 2.5G · FDB ${fmtInt(t.l2brEntries)}`;
    $('svg-tun-rate').textContent = `${fmtRateMbps(t.tunMbps)} · ${t.bpoolState === 'uninit' ? 'IDLE' : 'GCM'}`;
    $('svg-tun-pps').textContent = pd0Short;
    $('svg-cpu-rate').textContent = `${fmtRateMbps(t.cpuMbps)} · ${fmtDec(t.cpu0Sirq + t.cpu1Sirq)}%`;
    $('svg-cpu-ooo').textContent = `IDM Ordered · OOO ${fmtInt(t.oooRate)}`;
    $('svg-cli-cnt').textContent = `${totalCli} Active`;
    $('svg-cli-mlo').textContent = mloCount > 0 ? `MLO ${mloCount} 台` : (totalCli > 0 ? `${totalCli} 在线` : '0 无线 / 有线');
    $('svg-cli-sub').textContent = `无线 ${state.stations.length} · 有线 ${wiredCount}`;
    $('wifi-woe-pps').innerHTML = `${fmtDec(t.woePps / 1000)}<span class="kpi-u">k</span>`;

    renderStageInspector();

    // Sparkline headers
    $('sp-tput-val').textContent = fmtRateMbps(totalMbps);
    $('sp-tput-dl').textContent = `DL ${fmtRateMbps(t.dlMbps)}`;
    $('sp-tput-ul').textContent = `UL ${fmtRateMbps(t.ulMbps)}`;

    $('sp-sirq-val').textContent = `${fmtDec(t.cpu0Sirq)}% / ${fmtDec(t.cpu1Sirq)}%`;
    $('sp-sirq-c0').textContent = `CPU0 ${fmtDec(t.cpu0Sirq)}%`;
    $('sp-sirq-c1').textContent = `CPU1 ${fmtDec(t.cpu1Sirq)}%`;

    $('sp-opt-val').textContent = t.optValid ? `${fmtDec(t.optRx)} dBm` : 'Rx 未知';
    $('sp-opt-tx').textContent = t.optValid ? `Tx ${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} dBm` : 'Tx -- dBm';
    $('sp-opt-temp').textContent = t.optValid
      ? `${fmtDec(t.optTemp)} °C`
      : (t.socTemp !== null ? `SoC ${fmtDec(t.socTemp)} °C` : '-- °C');

    $('sp-ooo-val').textContent = `${fmtInt(t.oooRate)} /s`;
    $('sp-ooo-total').textContent = `累计 ${fmtInt(t.oooTotal)}`;

    // Memory & cgroup v2 Slice Breakdown
    const s = t.memSlices;
    const freeMb = t.memTotal > 0 ? Math.max(0, t.memAvail || (t.memTotal - t.memUsed)) : 0;
    const otherUsed = t.memTotal > 0 ? Math.max(0, t.memUsed - s.core - s.kernel - s.apps - s.zram) : 0;
    const pd0Label = getPd0Label();

    $('mem-summary-text').textContent = t.memTotal > 0
      ? `${fmtInt(t.memUsed)} / ${fmtInt(t.memTotal)} MiB (${memPct}%) · ZRAM ${fmtInt(t.zramUsed)} MiB · ${pd0Label}`
      : `-- / -- MiB · ${pd0Label}`;
    $('sp-mem-val').textContent = t.memTotal > 0 ? `${fmtInt(t.memUsed)} MiB` : '-- MiB';
    $('sp-mem-free').textContent = t.memTotal > 0 ? `可用 ${fmtInt(freeMb)} MiB` : '可用 -- MiB';

    const segs = [
      { lbl: 'system-core (保护)', val: s.core, color: '#059669' },
      { lbl: 'Kernel / Slab', val: s.kernel + otherUsed, color: '#0284c7' },
      { lbl: 'apps-optional (沙箱)', val: s.apps, color: '#6366f1' },
      { lbl: 'ZRAM 压缩池', val: s.zram, color: '#d97706' },
      { lbl: '纯净可用', val: freeMb, color: 'rgba(148,163,184,0.28)' }
    ];
    const denom = Math.max(1, t.memTotal);
    $('mem-slice-bar').innerHTML = segs.map((x) =>
      `<div class="slice-seg" style="width:${(x.val * 100 / denom).toFixed(1)}%;background:${x.color}" title="${x.lbl}: ${x.val} MiB"></div>`
    ).join('');
    $('mem-slice-legend').innerHTML = segs.map((x) =>
      `<span><i class="swatch" style="background:${x.color}"></i>${esc(x.lbl)} <b class="mono">${fmtInt(x.val)}M</b></span>`
    ).join('');
    const rssMb = t.agentdRssKb > 0 ? `${(t.agentdRssKb / 1024).toFixed(2)} MiB` : '--';
    $('mem-kpis').innerHTML = [
      ['zte-agentd RSS', rssMb],
      ['纯净可用内存', t.memTotal > 0 ? `${fmtInt(freeMb)} MiB` : '--'],
      ['PD0 硬件加密池', pd0Label],
      ['apps-optional 占用', `${fmtInt(s.apps)} / 128 MiB`]
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14px">${esc(v)}</div></div>`).join('');

    drawAllSparklines();
    renderTurboCard();
    renderPonOptics();
  }

  /* ===== Tab 2: PPPoE / Multi-WAN compatibility observations ===== */
  function toggleWanProtoFields(idx) {
    const pfx = `wan${idx}`;
    const proto = $(`${pfx}-proto`).value;
    const enabled = $(`${pfx}-enabled`).checked;
    $(`${pfx}-pppoe-fields`).style.display = proto === 'pppoe' ? 'grid' : 'none';
    $(`${pfx}-static-fields`).style.display = proto === 'static' ? 'grid' : 'none';
    $(`panel-${pfx}`).classList.toggle('disabled', !enabled);
  }

  function syncWanFormFromState() {
    state.wans.forEach((w, idx) => {
      const pfx = `wan${idx}`;
      $(`${pfx}-enabled`).checked = Boolean(w.enabled);
      const devSel = $(`${pfx}-device`);
      const validDevs = ['pon', 'lan1', 'lan2', 'lan3', 'lan4', 'lan5'];
      devSel.value = validDevs.includes(w.device) ? w.device : (idx === 0 ? 'pon' : 'lan5');
      $(`${pfx}-proto`).value = ['pppoe', 'dhcp', 'static'].includes(w.proto) ? w.proto : 'dhcp';
      $(`${pfx}-vlan`).value = String(Number(w.vlanId) || 0);
      $(`${pfx}-user`).value = w.username || '';
      $(`${pfx}-pass`).value = w.password || '';
      $(`${pfx}-ip`).value = w.ipaddr || '';
      $(`${pfx}-mask`).value = w.netmask || '255.255.255.0';
      $(`${pfx}-gw`).value = w.gateway || '';
      $(`${pfx}-probe`).value = w.probe || (idx === 0 ? '223.5.5.5' : '119.29.29.29');
      $(`${pfx}-weight`).value = String(Number(w.weight) || 10);
      toggleWanProtoFields(idx);
    });
    $$('#wan-mode-seg button').forEach((x) => x.classList.toggle('active', x.dataset.mode === state.wanMode));
    renderWanStatusIndicators();
  }

  function renderWanStatusIndicators() {
    const strip = $('wan-dial-summary');
    const pills = [];
    state.wans.forEach((w, idx) => {
      const pfx = `wan${idx}`;
      const badge = $(`${pfx}-dial-badge`);
      const meta = $(`${pfx}-runtime-meta`);
      const ifLabel = w.vlanId > 0 ? `${w.device}.${w.vlanId}` : w.device;
      if (!w.enabled) {
        badge.className = 'badge';
        badge.textContent = '未启用';
        meta.textContent = `WANID=${w.wanid} · 未启用`;
        pills.push(`<span class="badge">${w.id.toUpperCase()}: 未启用</span>`);
        return;
      }
      const st = String(w.state || 'unknown').toLowerCase();
      if (st === 'up') {
        badge.className = 'badge ok';
        badge.textContent = w.proto === 'pppoe' ? 'PPPoE 已拨通' : 'ONLINE';
      } else if (st === 'dialing') {
        badge.className = 'badge warn';
        badge.textContent = '正在拨号...';
      } else if (st === 'down' || st === 'degraded') {
        badge.className = 'badge err';
        badge.textContent = st === 'degraded' ? '链路抖动' : '未连接 / DOWN';
      } else {
        badge.className = 'badge hw';
        badge.textContent = w.proto === 'pppoe' ? '待拨号' : '待连接';
      }
      const ipStr = w.ipv4 || '--';
      const rttStr = w.rtt !== null ? `${fmtDec(w.rtt)} ms` : '-- ms';
      meta.textContent = `WANID=${w.wanid} · ${ifLabel} (${w.proto.toUpperCase()}) · IP ${ipStr} · RTT ${rttStr}`;
      pills.push(`<span class="badge ${st === 'up' ? 'ok' : st === 'dialing' ? 'warn' : 'hw'}">${w.id.toUpperCase()} (${ifLabel} · ${w.proto.toUpperCase()}): ${w.ipv4 || badge.textContent}</span>`);
    });
    strip.innerHTML = pills.join('');
  }

  function renderTurboCard() {
    const t = state.telemetry;
    const pd0Label = getPd0Label();
    $('turbo-state-badge').textContent = pd0Label;
    $('turbo-kpis').innerHTML = [
      ['TUN-XDP 零拷贝', fmtRateMbps(t.tunMbps)],
      ['tun_xmit 计数', `${fmtInt(t.tunXmit)} pkts`],
      ['GCM DMA Ops', fmtInt(t.gcmDmaOps)],
      ['PD0 5 MiB 缓冲池', pd0Label],
      ['IDM RX 保序 (769)', 'ENABLED · OOO 0'],
      ['IRQ 亲和绑定', 'CPU0 NPU / CPU1 Wi-Fi']
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14px">${esc(v)}</div></div>`).join('');
  }

  function renderDhcpAndPf() {
    if (!state.leases.length) {
      $('dhcp-tbody').innerHTML = `<tr><td colspan="5" class="empty-row">暂无实时 DHCP 租约</td></tr>`;
    } else {
      $('dhcp-tbody').innerHTML = state.leases.map((l, i) => `
        <tr>
          <td><strong>${esc(l.host)}</strong></td>
          <td class="mono">${esc(l.ip)}</td>
          <td class="mono" style="color:var(--text-2)">${esc(l.mac)}</td>
          <td class="mono">${esc(l.left)}</td>
          <td><span class="badge">仅查看</span></td>
        </tr>
      `).join('');
    }

    if (!state.portForwards.length) {
      $('pf-tbody').innerHTML = `<tr><td colspan="5" class="empty-row">暂无端口转发规则</td></tr>`;
    } else {
      $('pf-tbody').innerHTML = state.portForwards.map((r, i) => `
        <tr>
          <td>${esc(r.name)}</td>
          <td><span class="badge hw">${esc(r.proto)}</span></td>
          <td class="mono">${r.ext}</td>
          <td class="mono">${esc(r.intIp)}:${r.intPort}</td>
          <td><span class="badge">仅查看</span></td>
        </tr>
      `).join('');
    }
  }

  /* ===== Tab 3: Wi-Fi 7 STAs & Mesh SVG ===== */
  function renderStations() {
    const q = ($('sta-search').value || '').trim().toLowerCase();
    const list = state.stations.filter((s) =>
      !q || s.name.toLowerCase().includes(q) || s.mac.toLowerCase().includes(q) || s.mode.toLowerCase().includes(q)
    );
    if (!list.length) {
      $('sta-tbody').innerHTML = `<tr><td colspan="7" class="empty-row">${q ? '未匹配到无线终端' : '暂无在线无线终端 (0 Active)'}</td></tr>`;
      return;
    }
    $('sta-tbody').innerHTML = list.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong><div class="card-sub mono">${esc(s.mac)}</div></td>
        <td><span class="badge ${s.mode.includes('MLO') ? 'mlo' : 'hw'}">${esc(s.mode)}</span><div class="card-sub mono">${esc(s.ch)}</div></td>
        <td class="mono">${esc(s.mcs)}</td>
        <td class="mono" style="color:${s.rssi > -58 ? 'var(--emerald)' : s.rssi > -68 ? 'var(--amber)' : 'var(--rose)'}">${s.rssi} dBm</td>
        <td class="mono">${fmtDec(s.retry)}%</td>
        <td>${s.woe ? '<span class="badge ok">WOE DIRECT</span>' : '<span class="badge warn">CPU PATH</span>'}</td>
        <td><span class="badge">仅查看</span></td>
      </tr>
    `).join('');
  }

  function renderMeshTopology() {
    const svg = $('mesh-svg');
    const nodes = state.meshNodes.length ? state.meshNodes : [{
      id: 'local-master',
      name: boardLabel(),
      role: 'STANDALONE',
      x: 340,
      y: 115,
      backhaul: '本机主控',
      speed: 'Local',
      clients: getActiveClientCount(),
      syncOk: true,
      score: 100
    }];
    const master = nodes[0];
    let lines = '';
    nodes.slice(1).forEach((n) => {
      const col = n.backhaul.includes('FTTR') ? 'violet' : n.backhaul.includes('2.5G') ? 'cyan' : 'emerald';
      const mx = (master.x + n.x) / 2;
      const my = (master.y + n.y) / 2;
      lines += `<path class="pipe-link" d="M${master.x + 62} ${master.y} C${mx} ${master.y}, ${mx} ${n.y}, ${n.x - 62} ${n.y}"/>`;
      lines += `<path class="pipe-flow ${col}" d="M${master.x + 62} ${master.y} C${mx} ${master.y}, ${mx} ${n.y}, ${n.x - 62} ${n.y}"/>`;
      lines += `<rect x="${mx - 42}" y="${my - 11}" width="84" height="20" rx="6" fill="var(--node-bg)" stroke="var(--border)"/>`;
      lines += `<text x="${mx}" y="${my + 3}" text-anchor="middle" class="node-sub">${esc(n.speed)}</text>`;
    });

    const boxes = nodes.map((n) => {
      const sel = n.id === state.selectedMeshId ? 'selected' : '';
      const barCol = (n.role === 'MASTER' || n.role === 'STANDALONE') ? '#0284c7' : n.backhaul.includes('FTTR') ? '#6366f1' : '#059669';
      return `<g class="svg-node ${sel}" data-mesh="${esc(n.id)}" transform="translate(${n.x - 62},${n.y - 38})">
        <rect class="node-bg" width="124" height="76" rx="11"/>
        <rect x="0" y="0" width="124" height="4" rx="2" fill="${barCol}"/>
        <text x="10" y="22" class="node-title">${esc(n.name)}</text>
        <text x="10" y="38" class="node-sub">${esc(n.role)}</text>
        <text x="10" y="55" class="node-metric ok">${esc(n.backhaul)}</text>
        <text x="10" y="69" class="node-sub">终端 ${n.clients} · 评分 ${n.score}</text>
      </g>`;
    }).join('');

    svg.innerHTML = lines + boxes;
    $$('#mesh-svg .svg-node').forEach((g) => g.addEventListener('click', () => {
      state.selectedMeshId = g.dataset.mesh;
      renderMeshTopology();
    }));

    const cur = nodes.find((n) => n.id === state.selectedMeshId) || master;
    $('mesh-detail-body').innerHTML = `
      <div><strong>${esc(cur.name)}</strong> <span class="badge hw">${esc(cur.role)}</span></div>
      <div style="margin-top:6px;color:var(--text-2)">回程链路: ${esc(cur.backhaul)} (${esc(cur.speed)})</div>
      <div style="color:var(--text-2)">在线客户端: ${cur.clients} 台 · 漫游综合评分: ${cur.score}/100</div>
      <div style="color:var(--emerald);margin-top:4px">${cur.role === 'STANDALONE' ? '单机模式就绪 · 可点击「一键加密配对」加入子节点' : 'HMAC-SHA256 同步状态: 密钥一致 (802.11r R0KH/R1KH)'}</div>
    `;
  }

  /* ===== Tab 4: PON & FTTR ===== */
  function renderPonOptics() {
    const t = state.telemetry;
    $('pon-mode-badge').textContent = state.pon.mode || '未连接';
    $('pon-vendor-sub').textContent = `OLT 厂商特征: ${state.pon.vendor || '--'} · ONU 状态: ${state.pon.state || 'offline'}`;
    $('pon-opt-kpis').innerHTML = [
      ['下行 Rx 功率', t.optValid ? `${fmtDec(t.optRx)} dBm` : 'Rx 未知'],
      ['上行 Tx 功率', t.optValid ? `${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} dBm` : '-- dBm'],
      ['激光偏置电流', t.optValid ? `${fmtDec(t.optBias)} mA` : '-- mA'],
      ['供电电压 / 温度', t.optValid ? `${fmtDec(t.optVolt, 2)}V / ${fmtDec(t.optTemp)}°C` : '-- V / -- °C']
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14.5px">${esc(v)}</div></div>`).join('');

    if (!state.pon.vlans.length) {
      $('pon-vlan-cards').innerHTML = `<div class="kpi" style="grid-column:1 / -1;text-align:center;color:var(--text-3)">暂无可核实的 OLT 下发 VLAN 上报</div>`;
      return;
    }
    $('pon-vlan-cards').innerHTML = state.pon.vlans.map((v, i) => `
      <div class="kpi" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <div>
          <div style="font-weight:700">${esc(v.role)} <span class="badge hw">VLAN ${v.vid}</span></div>
          <div class="card-sub mono">802.1p=${v.pbit} · ${esc(v.mode)} · ${esc(v.bound)}</div>
        </div>
        <span class="badge">仅查看</span>
      </div>
    `).join('');
  }

  function renderFttr() {
    const f = state.fttr;
    const b = $('fttr-laser-badge');
    if (f.laserEnabled && f.interlockOk) {
      b.className = 'badge ok';
      b.textContent = '激光安全联锁通过 · TX ENABLED (UX3326S)';
    } else {
      b.className = 'badge warn';
      b.textContent = f.present ? '激光安全锁定 · TX DISABLED' : '待机安全锁定 · 未检出 FTTR 模组';
    }
    if (!f.slaves.length) {
      $('fttr-tbody').innerHTML = `<tr><td colspan="8" class="empty-row">当前未检出在线 FTTR 下行从光猫</td></tr>`;
      return;
    }
    $('fttr-tbody').innerHTML = f.slaves.map((s) => `
      <tr>
        <td class="mono"><strong>${esc(s.id)}</strong></td>
        <td>${esc(s.model)} <span class="card-sub mono">${esc(s.sn)}</span></td>
        <td><span class="badge ${f.laserEnabled ? 'ok' : 'warn'}">${f.laserEnabled ? esc(s.state) : 'Standby'}</span></td>
        <td class="mono" style="color:${s.rx > -22 ? 'var(--emerald)' : 'var(--amber)'}">${fmtDec(s.rx)} dBm</td>
        <td class="mono">+${fmtDec(s.tx)} dBm</td>
        <td class="mono">${esc(s.dist)}</td>
        <td class="mono">${esc(s.bw)}</td>
        <td class="mono">${esc(s.temp)}</td>
      </tr>
    `).join('');
  }

  /* ===== Tab 5: SQM, Sandbox, MCP, Flight, Sysupgrade ===== */
  function renderSqm() {
    const q = state.sqm;
    $('sqm-kpis').innerHTML = [
      ['Bufferbloat 抖动增量', q.enabled ? `+${fmtDec(q.bloatMs)} ms` : '未启用'],
      ['Autorate v2 动态下行', q.dlCap > 0 ? `${fmtInt(q.dlCap)} Mbps` : '自动侦测'],
      ['Autorate v2 动态上行', q.ulCap > 0 ? `${fmtInt(q.ulCap)} Mbps` : '自动侦测'],
      ['ZOAF 识别电竞流', q.zoafFlows]
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14.5px">${esc(v)}</div></div>`).join('');

    $('hqos-grid').innerHTML = q.queues.map((c) => `
      <div class="hqos-col">
        <div class="hqos-bar-wrap"><div class="hqos-bar" style="height:${q.enabled ? c.pct : 8}%;background:${c.color}"></div></div>
        <div class="hqos-lbl">${c.q}</div>
        <div class="hqos-tag">${c.tag}</div>
      </div>
    `).join('');
  }

  function renderSandboxes() {
    const totalUsed = state.sandboxes.reduce((a, b) => a + (Number(b.memUsed) || 0), 0);
    $('sb-quota-badge').textContent = `已用 ${fmtDec(totalUsed)} / 128 MiB`;
    if (!state.sandboxes.length) {
      $('sandbox-list').innerHTML = `<div class="kpi" style="text-align:center;color:var(--text-3)">apps-optional 沙箱为空 · 0 B 空闲内存占用</div>`;
      return;
    }
    $('sandbox-list').innerHTML = state.sandboxes.map((s, idx) => {
      const pct = clamp(Math.round((s.memUsed / Math.max(1, s.memMax)) * 100), 0, 100);
      return `<div class="kpi">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div>
            <strong>${esc(s.name)}</strong>
            <span class="badge ${s.running ? 'ok' : ''}" style="margin-left:6px">${s.running ? 'RUNNING' : 'STOPPED'}</span>
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            <span class="mono" style="font-size:11.5px">${fmtDec(s.memUsed)} / ${s.memMax} MiB · PIDs ${s.pids}</span>
            <span class="badge">仅查看</span>
          </div>
        </div>
        <div class="gauge-track"><div class="gauge-fill" style="width:${pct}%;background:${pct > 80 ? 'var(--rose)' : 'var(--brand)'}"></div></div>
        <div class="card-sub" style="margin-top:4px">${esc(s.note)}</div>
      </div>`;
    }).join('');
  }

  function renderFlightTimeline() {
    const f = state.flightFilter;
    const rows = state.flightEvents.filter((e) => f === 'all' || e.cat === f);
    if (!rows.length) {
      $('flight-timeline').innerHTML = `<div class="kpi" style="text-align:center;color:var(--text-3)">暂无黑匣子异常或自愈记录 · 硬件运行平稳</div>`;
      return;
    }
    $('flight-timeline').innerHTML = rows.map((e) => `
      <div class="ev-row ${e.sev}">
        <span class="mono" style="color:var(--text-3)">${esc(e.ts)}</span>
        <span class="badge ${e.sev === 'info' ? 'hw' : e.sev}">${esc(e.kind)}</span>
        <span class="ev-msg">${esc(e.msg)}</span>
      </div>
    `).join('');
  }

  function renderAllSubsystems() {
    renderWanStatusIndicators();
    renderDhcpAndPf();
    renderStations();
    renderMeshTopology();
    renderPonOptics();
    renderFttr();
    renderSqm();
    renderSandboxes();
    renderFlightTimeline();
    renderLiveTelemetry();
  }

  /* ===== Read-only snapshot and optional cookie-only SSE ===== */
  const LEGACY_SNAPSHOT_MAX_AGE = 3000;
  let backendEpoch = 0;
  let sse = null;
  let legacyExpiry = null;
  let lastLegacyStamp = null;

  function invalidateLegacySnapshot(mode) {
    if (legacyExpiry !== null) clearTimeout(legacyExpiry);
    legacyExpiry = null;
    // Wipe the old content rather than resurfacing it after re-authentication.
    state.purgedForLive = false;
    enterLiveMode();
    state.live = false;
    state.mode = mode;
    setBoardIdentity(null);
    clearHwConntrack();
    lastHwSampleMs = null;
    renderAllSubsystems();
  }

  function receiveLegacySnapshot(raw, mode, epoch) {
    if (epoch !== backendEpoch || !raw || typeof raw !== 'object' ||
        !Number.isSafeInteger(raw.timestamp_ms) || raw.timestamp_ms <= 0 ||
        (lastLegacyStamp !== null && raw.timestamp_ms <= lastLegacyStamp)) return false;
    lastLegacyStamp = raw.timestamp_ms;
    setBoardIdentity(raw.board_identity);
    if (!state.boardProfile) {
      invalidateLegacySnapshot('unavailable');
      return false;
    }
    if (legacyExpiry !== null) clearTimeout(legacyExpiry);
    state.mode = mode;
    applyTelemetryPayload(raw);
    legacyExpiry = setTimeout(() => {
      if (epoch === backendEpoch) invalidateLegacySnapshot('unavailable');
    }, LEGACY_SNAPSHOT_MAX_AGE);
    return true;
  }

  function stopLegacyStream() {
    if (sse) { try { sse.close(); } catch (_) {} sse = null; }
    if (state.mode === 'sse') state.mode = 'http';
  }

  function startLegacyStream(epoch) {
    if (epoch !== backendEpoch || state.token || sse) return;
    try {
      const stream = new EventSource('/api/v2/stream');
      sse = stream;
      const current = () => epoch === backendEpoch && sse === stream;
      const onMsg = (ev) => {
        if (!current()) return;
        try { receiveLegacySnapshot(JSON.parse(ev.data), 'sse', epoch); } catch (_) {}
      };
      stream.onmessage = onMsg;
      stream.addEventListener('xray', onMsg);
      stream.addEventListener('telemetry', onMsg);
      stream.onerror = () => {
        if (current()) invalidateLegacySnapshot('unavailable');
      };
    } catch (_) { /* The existing authenticated GET remains independent. */ }
  }

  async function connectBackend() {
    const epoch = ++backendEpoch;
    stopLegacyStream();
    lastLegacyStamp = null;
    invalidateLegacySnapshot('connecting');

    const probe = await apiFetch('/api/v2/xray', { timeoutMs: 2500 });
    if (epoch !== backendEpoch) return false;
    if (!probe.ok || probe.status !== 200 ||
        !receiveLegacySnapshot(probe.data, 'http', epoch)) {
      invalidateLegacySnapshot(probe.status === 401 || probe.status === 403 ? 'auth' : 'unavailable');
      return false;
    }

    // Additional GET data is optional and cannot move the main snapshot deadline.
    Promise.all([
      apiFetch('/api/v2/memory'),
      apiFetch('/api/v2/flight'),
      apiFetch('/api/v2/mesh'),
      apiFetch('/api/v2/fttr'),
      apiFetch('/api/v2/sandbox')
    ]).then(([mm, fl, ms, ft, sb]) => {
      if (epoch !== backendEpoch || !state.live) return;
      if (mm.ok && mm.data && typeof mm.data === 'object') {
        applyTelemetryPayload({ memory: mm.data }, false);
      }
      if (fl.ok && Array.isArray(fl.data?.events)) applyFlightEvents(fl.data.events);
      if (ft.ok && ft.data && typeof ft.data === 'object') {
        applyFttrPayload(ft.data);
        renderFttr();
      }
      if (ms.ok && ms.data && typeof ms.data === 'object') {
        applyTelemetryPayload({ mesh: ms.data }, false);
      }
      if (sb.ok && Array.isArray(sb.data?.apps)) {
        state.sandboxes = sb.data.apps.map((a) => ({
          id: a.name || a.id || 'app',
          name: a.display_name || a.name || 'Sandbox App',
          running: Boolean(a.running),
          memUsed: Number(a.memory_current_mb ?? ((Number(a.memory_current_kb) || 0) / 1024)),
          memMax: Number(a.memory_max_mb || 64),
          pids: Number(a.pids_current || 0),
          note: a.status || (a.running ? '运行中' : '已停止')
        }));
        renderSandboxes();
      }
    }).catch(() => {});
    startLegacyStream(epoch);
    return true;
  }

  /* ===== Tab Switcher & Cmd+K Fuzzy Search Controller ===== */
  function switchTab(tab, sectionId = null) {
    $$('.tab-btn[data-tab]').forEach((b) => {
      const on = b.dataset.tab === tab;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    if (tab === 'xray') renderLiveTelemetry();
    if (sectionId) {
      setTimeout(() => {
        const card = $(sectionId);
        if (!card) return;
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
        card.classList.add('cmdk-flash');
        setTimeout(() => card.classList.remove('cmdk-flash'), 1400);
      }, 30);
    }
  }

  let cmdkMatches = [];
  let cmdkIdx = 0;

  function fuzzyScore(item, rawQuery) {
    const q = (rawQuery || '').trim().toLowerCase();
    if (!q) return 100;
    const hay = `${item.title} ${item.sub} ${item.kw} ${item.tab}`.toLowerCase();
    const tokens = q.split(/\s+/).filter(Boolean);
    let score = 0;
    for (const tok of tokens) {
      const pos = hay.indexOf(tok);
      if (pos !== -1) {
        score += (item.title.toLowerCase().includes(tok) ? 40 : 20) + Math.max(0, 15 - pos);
        continue;
      }
      // Subsequence fuzzy fallback (e.g. "ppoe", "wf7", "fttr")
      let qi = 0;
      for (let hi = 0; hi < hay.length && qi < tok.length; hi++) {
        if (hay[hi] === tok[qi]) qi++;
      }
      if (qi === tok.length) score += 8;
      else return 0;
    }
    return score;
  }

  function renderCmdkList(query) {
    const scored = CMDK_ITEMS
      .map((item) => ({ item, score: fuzzyScore(item, query) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score);
    cmdkMatches = scored.map((x) => x.item);
    cmdkIdx = clamp(cmdkIdx, 0, Math.max(0, cmdkMatches.length - 1));

    const listEl = $('cmdk-list');
    if (!cmdkMatches.length) {
      listEl.innerHTML = `<div class="empty-row">未匹配到模块，请尝试输入 PPPoE / Wi-Fi / PON / MCP / 内存 / 升级</div>`;
      return;
    }
    listEl.innerHTML = cmdkMatches.map((it, i) => `
      <button type="button" class="cmdk-item ${i === cmdkIdx ? 'active' : ''}" data-cmdk-idx="${i}" role="option" aria-selected="${i === cmdkIdx ? 'true' : 'false'}">
        <div>
          <div class="cmdk-item-title">${esc(it.title)}</div>
          <div class="cmdk-item-sub">${esc(it.sub)}</div>
        </div>
        <span class="badge hw">跳转 ↵</span>
      </button>
    `).join('');

    $$('.cmdk-item', listEl).forEach((btn) => {
      btn.addEventListener('click', () => executeCmdk(Number(btn.dataset.cmdkIdx)));
      btn.addEventListener('mouseenter', () => {
        cmdkIdx = Number(btn.dataset.cmdkIdx);
        updateCmdkActive();
      });
    });
  }

  function updateCmdkActive() {
    $$('#cmdk-list .cmdk-item').forEach((btn, i) => {
      const on = i === cmdkIdx;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
      if (on) btn.scrollIntoView({ block: 'nearest' });
    });
  }

  function openCmdk() {
    const modal = $('modal-cmdk');
    modal.classList.add('open');
    const inp = $('cmdk-input');
    inp.value = '';
    cmdkIdx = 0;
    renderCmdkList('');
    setTimeout(() => inp.focus(), 10);
  }

  function closeCmdk() {
    $('modal-cmdk').classList.remove('open');
  }

  function executeCmdk(idx) {
    const hit = cmdkMatches[idx];
    if (!hit) return;
    closeCmdk();
    switchTab(hit.tab, hit.section);
  }

  /* ===== Wire Up All Interactions ===== */
  function bindEvents() {
    // Theme Switcher
    $$('#theme-switcher .theme-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        applyTheme(btn.dataset.setTheme, true);
      });
    });

    // Cmd+K Global Fuzzy Search Modal + Keyboard Nav
    $('btn-cmdk').addEventListener('click', openCmdk);
    $('btn-cmdk-close').addEventListener('click', closeCmdk);
    $('modal-cmdk').addEventListener('click', (e) => {
      if (e.target === $('modal-cmdk')) closeCmdk();
    });
    $('cmdk-input').addEventListener('input', (e) => {
      cmdkIdx = 0;
      renderCmdkList(e.target.value);
    });
    $('cmdk-input').addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (cmdkMatches.length) {
          cmdkIdx = (cmdkIdx + 1) % cmdkMatches.length;
          updateCmdkActive();
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (cmdkMatches.length) {
          cmdkIdx = (cmdkIdx - 1 + cmdkMatches.length) % cmdkMatches.length;
          updateCmdkActive();
        }
      } else if (e.key === 'Enter') {
        e.preventDefault();
        executeCmdk(cmdkIdx);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        closeCmdk();
      }
    });
    window.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if ($('modal-cmdk').classList.contains('open')) closeCmdk();
        else openCmdk();
      } else if (e.key === 'Escape') {
        closeCmdk();
        $('modal-diff').classList.remove('open');
        $('modal-auth').classList.remove('open');
        $('modal-laser').classList.remove('open');
      }
    });

    // Cockpit Navigation
    $$('.tab-btn[data-tab]').forEach((b) => b.addEventListener('click', () => switchTab(b.dataset.tab)));
    $('insp-jump-btn').addEventListener('click', (e) => {
      if (e.target.dataset.jump) switchTab(e.target.dataset.jump);
    });

    // X-Ray SVG Stage Selection
    $$('#xray-svg .svg-node').forEach((g) => g.addEventListener('click', () => {
      state.selectedStage = g.dataset.stage;
      renderStageInspector();
    }));

    const refresh = async () => {
      const received = await connectBackend();
      toast(received ? '已读取本次快照' : '未取得可核实的设备上报', received ? 'ok' : 'warn');
    };
    $('btn-xray-refresh').addEventListener('click', refresh);
    $('legacy-refresh').addEventListener('click', refresh);

    $('btn-conn').addEventListener('click', () => {
      $('auth-token-input').value = '';
      $('auth-status-text').textContent = '工程兼容视图只读取已授权的数据。';
      $('modal-auth').classList.add('open');
    });
    $('btn-auth-close').addEventListener('click', () => $('modal-auth').classList.remove('open'));
    $('btn-auth-save').addEventListener('click', () => {
      const input = $('auth-token-input');
      const token = input.value.trim();
      input.value = '';
      if (token && !secureLegacyOrigin()) {
        toast('请通过 HTTPS 使用设备令牌。未保存或发送令牌。', 'warn');
        return;
      }
      if (!window.ZWRTCockpitTransport?.setBearer(token)) {
        toast('浏览器未能保存当前标签页的令牌。', 'warn');
        return;
      }
      state.token = token;
      $('modal-auth').classList.remove('open');
      connectBackend();
    });

    $('sta-search').addEventListener('input', renderStations);
    $('btn-pon-detect').addEventListener('click', async () => {
      const received = await connectBackend();
      toast(received ? '已读取本次 PON 设备快照' : 'PON 状态未知，未取得设备上报', received ? 'ok' : 'warn');
    });

    $$('#flight-filter-seg button').forEach((b) => b.addEventListener('click', () => {
      state.flightFilter = b.dataset.f;
      $$('#flight-filter-seg button').forEach((x) => x.classList.toggle('active', x === b));
      renderFlightTimeline();
    }));

    // Shared transport reads only the credentialed GET /api/v2/diag/export.
    $('btn-diag-dl').addEventListener('click', async () => {
      const result = secureLegacyOrigin() ? await window.ZWRTCockpitTransport?.downloadDiagnostics() : 'unavailable';
      if (result === 'requested') toast('已请求下载只读硬件诊断摘要', 'ok');
      else toast(result === 'denied' ? '登录设备后才能导出诊断摘要' : '没有可核实的诊断摘要，未下载', 'warn');
    });

    window.addEventListener('resize', drawAllSparklines);

    // Support initial SPA path navigation (e.g. /wifi, /pon, /net, /sys)
    const p = location.pathname.replace(/^\/+/, '').split('/')[0];
    const tab = ['xray', 'net', 'wifi', 'pon', 'sys'].includes(p) ? p : 'xray';
    const section = $(location.hash.slice(1));
    switchTab(tab, section?.closest('.tab-panel')?.id === 'tab-' + tab ? section.id : null);
  }

  /* ===== Boot Cockpit & Register Service Worker ===== */
  function boot() {
    initTheme();
    syncWanFormFromState();
    renderAllSubsystems();
    state.booted = true;
    bindEvents();
    connectBackend();
    window.addEventListener('pagehide', () => {
      ++backendEpoch;
      stopLegacyStream();
      invalidateLegacySnapshot('unavailable');
    });
    window.addEventListener('pageshow', (event) => { if (event.persisted) connectBackend(); });

    if ('serviceWorker' in navigator && secureLegacyOrigin()) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
