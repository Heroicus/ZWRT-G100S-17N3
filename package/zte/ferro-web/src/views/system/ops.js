// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 — M9 Operational Sub-panels: services, cron, processes, logs, packages
// Pure ES2022, zero external dependencies, strict replay write guard, DOM-shim safe.

import {
  h,
  fmtBytes,
  renderAlert,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';
import {
  downloadTextFile,
  fallbackReceipt,
  fetchFirst,
  fetchOptional,
  fieldBox,
  isReplay,
  mutBtn,
  pickList,
  renderApiErrorBox,
  renderReceiptStrip,
  setChildren,
  toast,
} from './shared.js';

const MANAGED_CORE_SERVICES = new Set(['ferro-apid', 'uhttpd', 'network', 'firewall', 'dnsmasq', 'dropbear']);

// 1. init.d services + rc.local expert view
export async function renderServicesPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 init.d 服务列表与 rc.local...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/system/services']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const services = pickList(data, ['services', 'init_scripts', 'items']);
  const rcLocalText = typeof data.rc_local === 'string' ? data.rc_local : '# /etc/rc.local\nexit 0\n';
  const rc = fallbackReceipt(data, 'init.d 服务托管域控制');
  const feedbackSlot = h('div');

  const act = async (name, action) => {
    try {
      await ctx.api.post(`/api/v2/system/services/${encodeURIComponent(name)}/${encodeURIComponent(action)}`, {});
      toast(ctx, `服务 ${name} 已执行 ${action}`, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const cols = [
    { label: '优先级', align: 'right', mono: true, render: (r) => String(r.start_priority ?? r.priority ?? '--') },
    { label: '服务名称', key: 'name', mono: true },
    {
      label: '托管域归属',
      render: (r) => {
        const tier = r.authority || (MANAGED_CORE_SERVICES.has(r.name) ? 'Managed' : 'Structured');
        const tone = tier === 'Managed' ? 'warn' : tier === 'External' ? 'muted' : 'info';
        return h('span', { class: `badge badge-${tone} mono` }, tier);
      },
    },
    {
      label: '运行 / 自启',
      render: (r) => h('span', { class: 'mono', style: { fontSize: '12px' } }, `${r.running ? '运行中' : '已停止'} · ${r.enabled ? '开机自启' : '已禁用'}`),
    },
    {
      label: '受控操作',
      render: (r) => {
        const isCore = r.protected || MANAGED_CORE_SERVICES.has(r.name);
        return h(
          'div',
          { class: 'row' },
          mutBtn(ctx, '重启', () => act(r.name, 'restart')),
          mutBtn(ctx, r.running ? '停止' : '启动', () => act(r.name, r.running ? 'stop' : 'start'), {
            disabled: isCore && r.name === 'ferro-apid',
            title: isCore && r.name === 'ferro-apid' ? '核心控制面守护进程禁止在前端直接停止' : undefined,
          }),
          mutBtn(ctx, r.enabled ? '禁用自启' : '启用自启', () => act(r.name, r.enabled ? 'disable' : 'enable'), {
            disabled: isCore && r.name === 'ferro-apid',
          })
        );
      },
    },
  ];

  const rcArea = h('textarea', { class: 'textarea mono', rows: '6', style: { width: '100%' } });
  rcArea.value = rcLocalText;
  const saveRcLocal = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    try {
      await ctx.api.post('/api/v2/system/services', { action: 'save_rc_local', rc_local: rcArea.value });
      toast(ctx, 'rc.local 本地启动脚本已保存', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '服务托管收据'),
    renderAlert('info', '托管域保护策略', 'Managed 核心服务（ferro-apid / uhttpd / network / firewall / dnsmasq / dropbear）受控管理，防止误停导致管理面失联。'),
    renderCard(`init.d 系统服务 (${services.length})`, renderDataTable(cols, services, '未读取到 init.d 服务列表')),
    renderCard(
      'rc.local 专家视图 (/etc/rc.local · 非托管启动脚本)',
      h(
        'form',
        { onSubmit: saveRcLocal, class: 'stack' },
        rcArea,
        h('div', null, mutBtn(ctx, '保存 rc.local', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
      )
    )
  );
}

// 2. crontab + scheduled reboot
function validateCrontab(text) {
  const errors = [];
  const lines = String(text || '').split('\n');
  const fieldRe = /^(\*|\d+(-\d+)?(\/\d+)?|\*\/\d+)(,(\*|\d+(-\d+)?(\/\d+)?|\*\/\d+))*$/;
  lines.forEach((raw, idx) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const parts = line.split(/\s+/);
    if (parts.length < 6) {
      errors.push(`第 ${idx + 1} 行：字段少于 6 项（需 5 个时间字段 + 命令）`);
      return;
    }
    for (let f = 0; f < 5; f++) {
      if (!fieldRe.test(parts[f])) {
        errors.push(`第 ${idx + 1} 行第 ${f + 1} 字段 "${parts[f]}" 语法非法`);
        break;
      }
    }
  });
  return errors;
}

export async function renderCronPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 crontab 计划任务...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/system/cron']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const initialText = typeof data.crontab === 'string'
    ? data.crontab
    : Array.isArray(data.entries)
      ? data.entries.map((e) => (typeof e === 'string' ? e : `${e.schedule || '* * * * *'} ${e.command || ''}`)).join('\n')
      : '';
  const rc = fallbackReceipt(data, '/etc/crontabs/root 计划任务');
  const feedbackSlot = h('div');
  const validateSlot = h('div');

  const cronArea = h('textarea', { class: 'textarea mono', rows: '8', style: { width: '100%' }, placeholder: '# 分 时 日 月 周 命令' });
  cronArea.value = initialText;

  const dayIn = h(
    'select',
    { class: 'select' },
    h('option', { value: '*' }, '每天'),
    h('option', { value: '0' }, '每周日'),
    h('option', { value: '1' }, '每周一'),
    h('option', { value: '6' }, '每周六')
  );
  const hourIn = h('input', { class: 'input mono', type: 'number', value: '4', min: '0', max: '23', style: { width: '76px' } });
  const minIn = h('input', { class: 'input mono', type: 'number', value: '30', min: '0', max: '59', style: { width: '76px' } });

  const runValidate = () => {
    const errs = validateCrontab(cronArea.value);
    if (errs.length) {
      setChildren(
        validateSlot,
        renderAlert('danger', `语法校验未通过 (${errs.length} 处)`, h('ul', { style: { margin: '4px 0 0 18px' } }, ...errs.map((e) => h('li', { class: 'mono' }, e))))
      );
      return false;
    }
    setChildren(validateSlot, renderAlert('ok', 'crontab 5 字段语法校验通过', '所有有效行均符合标准 5 字段调度格式。'));
    return true;
  };

  const appendRebootRule = () => {
    const line = `${Number(minIn.value || 0)} ${Number(hourIn.value || 4)} * * ${dayIn.value} sleep 70 && touch /etc/banner && reboot`;
    cronArea.value = `${cronArea.value.trimEnd()}\n# FerroOS 计划重启\n${line}\n`.trimStart();
    runValidate();
  };

  const saveCron = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx) || !runValidate()) return;
    try {
      await ctx.api.post('/api/v2/system/cron', { crontab: cronArea.value });
      toast(ctx, 'crontab 计划任务已保存生效', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '计划任务收据'),
    renderCard(
      '计划重启快捷生成',
      h(
        'div',
        { class: 'row', style: { alignItems: 'flex-end' } },
        fieldBox('周期', dayIn),
        fieldBox('小时 (0-23)', hourIn),
        fieldBox('分钟 (0-59)', minIn),
        mutBtn(ctx, '+ 插入计划重启条目', appendRebootRule)
      )
    ),
    renderCard(
      'crontab 编辑器与实时校验 (/etc/crontabs/root)',
      h(
        'form',
        { onSubmit: saveCron, class: 'stack' },
        cronArea,
        validateSlot,
        h(
          'div',
          { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-sm', onClick: runValidate }, '校验语法'),
          mutBtn(ctx, '保存 crontab', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
        )
      )
    )
  );
}

// 3. processes monitor & safe signal actions
export async function renderProcessesPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载系统进程列表...'));
  let data;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/system/processes']);
    data = res.data || {};
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const allProcs = pickList(data, ['processes', 'items', 'list']);
  const rc = fallbackReceipt(data, '系统进程快照');
  const feedbackSlot = h('div');
  const filterIn = h('input', { class: 'input', placeholder: '按 PID / 用户 / 命令行过滤...' });
  const tableSlot = h('div');

  const sendSignal = async (proc, signal) => {
    try {
      await ctx.api.post('/api/v2/system/processes', { action: 'signal', pid: Number(proc.pid), signal });
      toast(ctx, `已向 PID ${proc.pid} 发送 ${signal}`, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const cols = [
    { label: 'PID', align: 'right', mono: true, render: (r) => String(r.pid ?? '--') },
    { label: '用户', mono: true, render: (r) => r.user || 'root' },
    { label: '状态', mono: true, render: (r) => r.state || r.stat || '--' },
    { label: 'CPU%', align: 'right', mono: true, render: (r) => (r.cpu_pct !== undefined ? `${Number(r.cpu_pct).toFixed(1)}%` : r.cpu || '--') },
    { label: '内存 RSS', align: 'right', mono: true, render: (r) => (r.rss_bytes !== undefined ? fmtBytes(r.rss_bytes) : r.rss_kib !== undefined ? fmtBytes(r.rss_kib * 1024) : r.mem || '--') },
    { label: '命令行', render: (r) => h('span', { class: 'mono', style: { wordBreak: 'break-all' } }, r.command || r.cmd || r.name || '--') },
    {
      label: '安全信号',
      render: (r) => {
        const pid = Number(r.pid || 0);
        const cmd = String(r.command || r.cmd || r.name || '');
        const protectedProc = pid <= 1 || cmd.includes('ferro-apid') || cmd.includes('procd');
        return protectedProc
          ? h('span', { class: 'badge badge-muted' }, '受保护')
          : h(
              'div',
              { class: 'row' },
              mutBtn(ctx, 'HUP', () => sendSignal(r, 'SIGHUP')),
              mutBtn(ctx, 'TERM', () => sendSignal(r, 'SIGTERM')),
              mutBtn(ctx, 'KILL', () => sendSignal(r, 'SIGKILL'), { className: 'btn btn-danger btn-sm' })
            );
      },
    },
  ];

  const drawTable = () => {
    const q = filterIn.value.trim().toLowerCase();
    const rows = q
      ? allProcs.filter((p) => `${p.pid} ${p.user} ${p.command || p.cmd || p.name}`.toLowerCase().includes(q))
      : allProcs;
    setChildren(tableSlot, renderDataTable(cols, rows, '无匹配进程'));
  };
  filterIn.addEventListener('input', drawTable);
  drawTable();

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '进程列表收据'),
    renderCard(
      h('div', { class: 'row-between', style: { width: '100%' } }, h('span', null, `系统进程监控 (${allProcs.length})`), filterIn),
      tableSlot
    )
  );
}

// 4. real-time syslog & kernel dmesg + remote syslog config
export async function renderLogsPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载系统日志与内核 dmesg...'));
  let logData;
  let dmesgData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/system/logs']);
    logData = res.data || {};
    dmesgData = await fetchOptional(ctx, '/api/v2/system/dmesg');
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const sysLines = pickList(logData, ['lines', 'logs', 'syslog', 'entries']);
  const kernLines = pickList(dmesgData || logData, ['dmesg', 'kernel_logs', 'lines']);
  const cfg = logData.config || logData.syslog_config || {};
  const rc = fallbackReceipt(logData, 'Syslog 与内核环形日志');
  const feedbackSlot = h('div');

  let source = 'syslog';
  const kwIn = h('input', { class: 'input', placeholder: '关键字过滤...' });
  const levelIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'ALL' }, '全部级别'),
    h('option', { value: 'ERR' }, 'ERR / CRIT'),
    h('option', { value: 'WARN' }, 'WARN'),
    h('option', { value: 'INFO' }, 'INFO / NOTICE')
  );
  const preOut = h('pre', { class: 'code-block' });

  const renderLines = () => {
    const raw = source === 'syslog' ? sysLines : kernLines;
    const kw = kwIn.value.trim().toLowerCase();
    const lv = levelIn.value;
    const formatted = raw
      .map((l) => (typeof l === 'string' ? l : `${l.time || ''} [${l.level || 'info'}] ${l.facility || ''} ${l.message || ''}`.trim()))
      .filter((line) => {
        if (kw && !line.toLowerCase().includes(kw)) return false;
        if (lv !== 'ALL' && !line.toUpperCase().includes(lv)) return false;
        return true;
      });
    preOut.textContent = formatted.length ? formatted.join('\n') : '（当前过滤条件下无日志条目）';
  };
  kwIn.addEventListener('input', renderLines);
  levelIn.addEventListener('change', renderLines);
  renderLines();

  const bufIn = h('input', { class: 'input mono', type: 'number', value: String(cfg.log_size ?? 64), min: '16', max: '1024' });
  const remoteIpIn = h('input', { class: 'input mono', value: cfg.log_ip || '', placeholder: 'syslog.lan 或 IP（留空停用）' });
  const remotePortIn = h('input', { class: 'input mono', type: 'number', value: String(cfg.log_port ?? 514), min: '1', max: '65535' });
  const remoteProtoIn = h(
    'select',
    { class: 'select' },
    h('option', { value: 'udp', selected: (cfg.log_proto || 'udp') === 'udp' }, 'UDP'),
    h('option', { value: 'tcp', selected: cfg.log_proto === 'tcp' }, 'TCP')
  );

  const saveLogCfg = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    try {
      await ctx.api.post('/api/v2/system/logs', {
        action: 'update_config',
        log_size: Number(bufIn.value || 64),
        log_ip: remoteIpIn.value.trim(),
        log_port: Number(remotePortIn.value || 514),
        log_proto: remoteProtoIn.value,
      });
      toast(ctx, '日志缓冲与远程 Syslog 配置已保存', 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, '日志收据'),
    renderCard(
      h(
        'div',
        { class: 'row-between', style: { width: '100%' } },
        h(
          'div',
          { class: 'row' },
          h('button', { type: 'button', class: 'btn btn-sm btn-primary', onClick: () => { source = 'syslog'; renderLines(); } }, `系统日志 (${sysLines.length})`),
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { source = 'dmesg'; renderLines(); } }, `内核 dmesg (${kernLines.length})`)
        ),
        h(
          'div',
          { class: 'row' },
          kwIn,
          levelIn,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: () => downloadTextFile(`ferro-${source}.log`, preOut.textContent, 'text/plain;charset=utf-8') }, '导出文本')
        )
      ),
      preOut
    ),
    renderCard(
      '日志缓冲与远程 Syslog 转发配置',
      h(
        'form',
        { onSubmit: saveLogCfg, style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(170px, 1fr))', gap: '8px', alignItems: 'flex-end' } },
        fieldBox('环形缓冲 (KiB)', bufIn),
        fieldBox('远程 Syslog 服务器', remoteIpIn),
        fieldBox('端口', remotePortIn),
        fieldBox('协议', remoteProtoIn),
        mutBtn(ctx, '保存日志配置', null, { type: 'submit', className: 'btn btn-primary btn-sm' })
      )
    )
  );
}

// 5. APK packages + signed repos + repokeys + D3 quota
export async function renderPackagesPanel(ctx, container, reload) {
  setChildren(container, h('div', { class: 'empty-box' }, '正在加载 APK 软件包、签名软件源与仓库公钥...'));
  let pkgData;
  let repoData;
  let extData;
  let compatData;
  try {
    const res = await fetchFirst(ctx, ['/api/v2/system/packages']);
    pkgData = res.data || {};
    [repoData, extData, compatData] = await Promise.all([
      fetchOptional(ctx, '/api/v2/system/repos'),
      fetchOptional(ctx, '/api/v2/system/extensions'),
      fetchOptional(ctx, '/api/v2/system/compat'),
    ]);
  } catch (err) {
    setChildren(container, renderApiErrorBox(err, reload));
    return;
  }

  const pkgs = pickList(pkgData, ['packages', 'installed', 'items']);
  const repos = pickList(repoData || pkgData, ['repositories', 'repos']);
  const repokeys = pickList(repoData || pkgData, ['repokeys', 'keys', 'signing_keys']);
  const d3Used = Number(extData?.d3_used_mib ?? pkgData.d3_used_mib ?? 0);
  const d3Cap = Number(extData?.d3_cap_mib ?? 64);
  const rc = fallbackReceipt(pkgData, 'APK 软件包与签名源状态');
  const feedbackSlot = h('div');

  const searchIn = h('input', { class: 'input', placeholder: '筛选包名或版本...' });
  const pkgTableSlot = h('div');

  const pkgAction = async (payload, okMsg) => {
    try {
      await ctx.api.post('/api/v2/system/packages', payload);
      toast(ctx, okMsg, 'ok');
      await reload();
    } catch (err) {
      setChildren(feedbackSlot, renderApiErrorBox(err));
    }
  };

  const pkgCols = [
    { label: '软件包名', key: 'name', mono: true },
    { label: '版本', render: (r) => h('span', { class: 'mono' }, r.version || '--') },
    { label: '体积', align: 'right', mono: true, render: (r) => (r.size_bytes !== undefined ? fmtBytes(r.size_bytes) : r.size || '--') },
    { label: '描述', render: (r) => r.description || '--' },
    {
      label: '操作',
      render: (r) =>
        r.essential
          ? h('span', { class: 'badge badge-muted' }, '核心依赖')
          : mutBtn(ctx, '卸载', () => pkgAction({ action: 'remove', name: r.name }, `已提交卸载 ${r.name}`), { className: 'btn btn-danger btn-sm' }),
    },
  ];

  const drawPkgs = () => {
    const q = searchIn.value.trim().toLowerCase();
    const rows = q ? pkgs.filter((p) => `${p.name} ${p.version} ${p.description || ''}`.toLowerCase().includes(q)) : pkgs;
    setChildren(pkgTableSlot, renderDataTable(pkgCols, rows.slice(0, 200), '无匹配 APK 软件包'));
  };
  searchIn.addEventListener('input', drawPkgs);
  drawPkgs();

  const repoCols = [
    { label: '软件源路径 / 标识', render: (r) => h('span', { class: 'mono' }, r.uri || r.url || r.name || String(r)) },
    { label: '签名校验', render: (r) => h('span', { class: 'badge badge-ok' }, r.signed === false ? '未签名' : 'APK 签名校验') },
  ];

  const keyCols = [
    { label: '公钥文件 (repokeys)', render: (r) => h('span', { class: 'mono' }, r.name || r.filename || String(r)) },
    { label: '指纹 / 算法', render: (r) => h('span', { class: 'mono' }, r.fingerprint || r.algorithm || '--') },
    {
      label: '操作',
      render: (r) =>
        mutBtn(ctx, '移除公钥', () => pkgAction({ action: 'delete_repokey', name: r.name || r.filename }, '已移除仓库公钥'), { className: 'btn btn-danger btn-sm' }),
    },
  ];

  const keyNameIn = h('input', { class: 'input mono', placeholder: '公钥文件名，如 ferro-release.pem' });
  const keyPemIn = h('textarea', { class: 'textarea mono', rows: '3', placeholder: '粘贴 PEM 仓库公钥内容', style: { width: '100%' } });

  const addKey = async (ev) => {
    ev.preventDefault();
    if (isReplay(ctx)) return;
    await pkgAction({ action: 'add_repokey', name: keyNameIn.value.trim(), pem: keyPemIn.value.trim() }, '仓库公钥已添加');
    keyNameIn.value = '';
    keyPemIn.value = '';
  };

  setChildren(
    container,
    feedbackSlot,
    renderReceiptStrip(rc, 'APK 包管理收据'),
    h(
      'div',
      { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '10px' } },
      renderStatTile('已安装 APK 包', String(pkgs.length), '仅展示前 200 条匹配项', 'info'),
      renderStatTile('D3 扩展 cgroup 配额', `${d3Used.toFixed(1)} / ${d3Cap} MiB`, '默认 0 新增常驻', d3Used > d3Cap * 0.8 ? 'warn' : 'ok'),
      renderStatTile('签名软件源 / 公钥', `${repos.length} 源 / ${repokeys.length} 公钥`, '/etc/apk/repositories.d & keys', 'info'),
      renderStatTile('兼容逃生舱', compatData?.installed ? compatData.mode || 'Compat-Safe' : '未安装 (按需)', 'ferro-luci-compat', 'muted')
    ),
    renderCard(
      h(
        'div',
        { class: 'row-between', style: { width: '100%' } },
        h('span', null, `APK 软件包列表 (${pkgs.length})`),
        h('div', { class: 'row' }, searchIn, mutBtn(ctx, '刷新索引 (apk update)', () => pkgAction({ action: 'update_index' }, '已触发 apk update')))
      ),
      pkgTableSlot
    ),
    renderCard(`签名软件源 (${repos.length})`, renderDataTable(repoCols, repos, '未读取到 APK 软件源配置')),
    renderCard(
      `仓库签名公钥 repokeys (${repokeys.length})`,
      h(
        'div',
        { class: 'stack' },
        renderDataTable(keyCols, repokeys, '未读取到仓库公钥文件'),
        h(
          'form',
          { onSubmit: addKey, class: 'stack' },
          keyNameIn,
          keyPemIn,
          h('div', null, mutBtn(ctx, '导入仓库公钥', null, { type: 'submit', className: 'btn btn-primary btn-sm' }))
        )
      )
    )
  );
}
