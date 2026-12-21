// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 System Settings: Firmware OTA/Upload, CPU Freq, Services, Logs, Backup & Power

import {
  h,
  copyText,
  clearEl as clr,
  renderButton as mkBtn,
  renderSelect,
  exportStamp as nowStamp,
  downloadBlob,
  renderModalActions as modalFoot,
  fmtBytes,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';
import { renderBrandLogoSvg } from '../../lib/icons.js';
import { renderSetupWizardView } from './setup.js';

const VALID_SUBVIEWS = new Set(['setup', 'ota', 'services', 'logs', 'backup', 'maintenance', 'extensions']);
const CORE_PKGS = new Set([
  'base-files', 'zte-core', 'ferro-web', 'uhttpd', 'netifd', 'busybox',
  'dropbear', 'kernel', 'procd', 'ubus', 'uci', 'dnsmasq', 'dnsmasq-full', 'firewall4',
]);
const OPT_PLUGINS = [
  ['ddnsto', 'DDNSTO 远程控制'],
  ['swanctl', 'IPsec / VPN 网关'],
  ['ttyd', '网页终端'],
  ['ksmbd', 'SMB 文件共享'],
  ['miniupnpd', 'UPnP 端口映射'],
  ['ddns', '动态域名'],
  ['usteer', 'Wi-Fi 无缝漫游'],
  ['zmeshd', 'ZMesh 多协议组网'],
  ['prplmesh', 'EasyMesh (prplMesh)'],
  ['sqm-npu', '智能流控 SQM'],
  ['g100s-lowlat', '低延迟加速'],
];
const PKG_NAME_RE = /^[a-zA-Z0-9._+-]+$/;
const TIMEZONES = [
  ['Asia/Shanghai', 'CST-8', '中国标准时间 (UTC+8)'],
  ['Asia/Hong_Kong', 'HKT-8', '中国香港 (UTC+8)'],
  ['Asia/Taipei', 'CST-8', '中国台北 (UTC+8)'],
  ['Asia/Singapore', 'SGT-8', '新加坡 (UTC+8)'],
  ['Asia/Tokyo', 'JST-9', '东京 (UTC+9)'],
  ['Asia/Seoul', 'KST-9', '首尔 (UTC+9)'],
  ['Australia/Sydney', 'AEST-10', '悉尼 (UTC+10)'],
  ['UTC', 'UTC0', '协调世界时 (UTC)'],
  ['Europe/London', 'GMT0', '伦敦 (UTC+0)'],
  ['Europe/Berlin', 'CET-1', '柏林 (UTC+1)'],
  ['America/New_York', 'EST5', '纽约 (UTC-5)'],
  ['America/Los_Angeles', 'PST8', '洛杉矶 (UTC-8)'],
].map(([zonename, timezone, city]) => ({ zonename, timezone, label: `${city} · ${zonename}` }));

const WEEKDAYS = '日一二三四五六'.split('').map((d, i) => ({ value: String(i), label: `每周${d}` }));
const REBOOT_MARK = '# ferro-scheduled-reboot';
const REBOOT_CMD = 'sleep 70 && touch /etc/banner && reboot';
const OTA_CHUNK = 1024 * 1024;
const OTA_MAX = 64 * 1024 * 1024;
const OTA_WAIT_S = 90;
const CPU_SAFE_KHZ = 1200000;
const DEF_FREQS = [500000, 688128, 900000, 1000000, 1100000, 1200000];
const GOV_LABEL = {
  performance: '满速运行',
  schedutil: '自动调频',
  ondemand: '按需调频',
  powersave: '节能模式',
  conservative: '保守调频',
  userspace: '手动定频',
};

let generalPatch = null;

const p2 = (n) => String(n).padStart(2, '0');
const isReplay = (ctx) => Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
const mkField = (label, ...kids) => h('div', { class: 'field' }, h('label', null, label), ...kids);
const mkHint = (txt) => h('span', { class: 'hint' }, txt);
const stk = (gap, ...kids) => h('div', { class: 'stack', style: { gap: `${gap}px` } }, ...kids);
const row = (gap, ...kids) => h('div', { class: 'row', style: { gap: `${gap}px` } }, ...kids);
const headRow = (left, right) => h('div', { class: 'spread', style: { width: '100%' } }, left, right);
const mkPills = (items, cur, onPick) => {
  const map = new Map();
  return h('div', { class: 'scenario-pills' }, ...items.map(([id, lbl]) => {
    const b = h('button', {
      type: 'button', class: `scenario-pill ${cur === id ? 'active' : ''}`.trim(),
      onClick: () => {
        for (const [k, n] of map.entries()) n.className = `scenario-pill ${k === id ? 'active' : ''}`.trim();
        onPick(id);
      },
    }, lbl);
    map.set(id, b);
    return b;
  }));
};
const mkSel = (options, value, cls = 'select', attrs) => renderSelect(options, value, { class: cls, ...attrs });
const kvList = (pairs) => h('dl', { class: 'kv-list' }, ...pairs.flatMap(([k, v, a]) => [h('dt', null, k), h('dd', a || null, v)]));
const barBox = (fill) => h('div', { class: 'pbar' }, fill);

const fmtMhz = (khz) => (Number.isFinite(Number(khz)) && Number(khz) > 0 ? `${Math.round(Number(khz) / 1000)} MHz` : '--');
const fmtGov = (g) => { const k = String(g || '').trim().toLowerCase(); return GOV_LABEL[k] || k || '未采集'; };
const nearFreq = (arr, t) => (!arr.length || arr.includes(t) ? t : arr.reduce((b, f) => (Math.abs(f - t) < Math.abs(b - t) ? f : b), arr[0]));
const nowClock = () => new Date().toTimeString().slice(0, 8);
const dictLbl = (m, v, fb) => m[String(v || '').toLowerCase()] || fb;
const fmtTopo = (t) => (t === 'single_ubi_no_rescue' ? '单系统 UBI（无救援分区）' : t === 'single_ubi_with_rescue' ? '单系统 UBI（含救援分区）' : '标准 UBI 布局');
const fmtOtaPhase = (p) => dictLbl({ idle: '就绪', checking: '检查中', downloading: '下载中', verifying: '校验中', ready: '待刷写', applying: '刷写中', flashing: '刷写中', pending_reboot: '待重启', confirmed: '已确认', completed: '已完成', error: '异常', failed: '异常' }, p, '就绪');
const fmtTxPhase = (p) => dictLbl({ idle: '已就绪', applied: '待确认', pending_confirm: '待确认', confirmed: '已确认', staging: '提交中', journaled: '提交中', rolled_back: '已回退' }, p, '已就绪');
const fmtVer = (r) => { const v = String(r || '').trim(); return !v || v.toLowerCase() === 'n/a' ? '待采集' : v; };
const fmtDisrupt = (v) => dictLbl({ none: '无中断', minimal: '极低', moderate: '中等', high: '较高', reboot: '需重启' }, v, v ? String(v) : '低影响');
const fmtRbCls = (v) => dictLbl({ automatic: '自动回退', confirmed_tx: '超时自动回退', manual: '手动回退', none: '无自动回退' }, v, v ? String(v) : '事务保护');
const fmtProcSt = (r) => {
  const s = String(r || '').trim();
  return { R: ['ok', '运行中 (R)'], S: ['muted', '休眠 (S)'], I: ['muted', '空闲 (I)'], D: ['warn', '磁盘等待 (D)'], T: ['warn', '已暂停 (T)'], Z: ['danger', '僵尸 (Z)'] }[s.charAt(0).toUpperCase()] || ['muted', s || '常规'];
};

function logLevel(line) {
  const s = String(line || '');
  if (/(?:\b(?:err|error|crit|critical|alert|emerg|panic|fatal|oops|segfault|failed|failure|bug)\b|\.(?:err|crit|alert|emerg)\b)/i.test(s)) return 'error';
  if (/(?:\b(?:warn|warning|notice|degraded|timeout|timed out|retry|dropped)\b|\.(?:warn|warning)\b)/i.test(s)) return 'warn';
  return 'info';
}

function saveTextFile(name, content) {
  if (typeof Blob === 'undefined' || typeof URL?.createObjectURL !== 'function') return false;
  return downloadBlob(new Blob([String(content || '')], { type: 'text/plain;charset=utf-8' }), name);
}

function parseCron(content) {
  const out = [];
  for (const raw of String(content || '').split(/\r?\n/)) {
    const t = raw.trim();
    if (!t || t.startsWith('#')) continue;
    const p = t.split(/\s+/);
    if (p.length < 6) continue;
    const command = p.slice(5).join(' ');
    out.push({ raw: t, min: p[0], hour: p[1], dom: p[2], mon: p[3], dow: p[4], schedule: p.slice(0, 5).join(' '), command, isReboot: /\breboot\b/i.test(command) });
  }
  return out;
}

function fmtRebootDesc(e) {
  if (!e) return '未配置定时重启';
  const hh = /^\d+$/.test(e.hour) ? p2(e.hour) : e.hour;
  const mm = /^\d+$/.test(e.min) ? p2(e.min) : e.min;
  if (e.dom === '*' && e.mon === '*' && e.dow === '*') return `每天 ${hh}:${mm} 自动重启`;
  if (e.dom === '*' && e.mon === '*') {
    const wd = WEEKDAYS.find((w) => w.value === e.dow || (e.dow === '7' && w.value === '0'));
    if (wd) return `${wd.label} ${hh}:${mm} 自动重启`;
  }
  return `计划表达式 ${e.schedule}`;
}

function upsertRebootCron(raw, mode, dow, hour, min) {
  const kept = [];
  for (const line of String(raw || '').split(/\r?\n/)) {
    const t = line.trim();
    if (t === REBOOT_MARK) continue;
    if (t && !t.startsWith('#')) {
      const p = t.split(/\s+/);
      if (p.length >= 6 && /\breboot\b/i.test(p.slice(5).join(' '))) continue;
    }
    kept.push(line);
  }
  while (kept.length && !kept[kept.length - 1].trim()) kept.pop();
  if (mode === 'daily' || mode === 'weekly') {
    const df = mode === 'weekly' ? String(dow || '0') : '*';
    const hv = Math.max(0, Math.min(23, Number(hour || 4)));
    const mv = Math.max(0, Math.min(59, Number(min || 0)));
    if (kept.length) kept.push('');
    kept.push(REBOOT_MARK, `${mv} ${hv} * * ${df} ${REBOOT_CMD}`);
  }
  return kept.length ? `${kept.join('\n')}\n` : '';
}

function checkCrontab(content) {
  const lines = String(content || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t && !t.startsWith('#') && t.split(/\s+/).length < 6) {
      return `第 ${i + 1} 行格式无效（需 5 个时间字段加命令）`;
    }
  }
  return '';
}

// ---------------------------------------------------------------------------
// Firmware, Manual Upload, CPU Frequency & General Settings
// ---------------------------------------------------------------------------

function openGeneralModal(ctx, cur, onSaved) {
  const curH = cur.hostname || 'FerroOS';
  const curZ = cur.zonename || 'Asia/Shanghai';
  const curT = cur.timezone || 'CST-8';
  const hostIn = h('input', { class: 'input mono', type: 'text', value: curH, placeholder: '例如 FerroOS-Router' });
  hostIn.value = curH;
  const opts = TIMEZONES.some((o) => o.zonename === curZ)
    ? TIMEZONES
    : [{ zonename: curZ, timezone: curT, label: `${curZ} (${curT})` }, ...TIMEZONES];
  const zoneSel = mkSel(opts.map((o) => [o.zonename, o.label]), curZ);
  const tzIn = h('input', { class: 'input mono', type: 'text', value: curT, placeholder: '例如 CST-8' });
  tzIn.value = curT;
  zoneSel.addEventListener('change', () => {
    const hit = opts.find((o) => o.zonename === zoneSel.value);
    if (hit) tzIn.value = hit.timezone;
  });

  const errHost = h('div', null);
  const saveBtn = mkBtn('保存常规设置', 'btn-primary', async () => {
    clr(errHost);
    const hostname = hostIn.value.trim();
    const zonename = zoneSel.value.trim() || 'Asia/Shanghai';
    const timezone = tzIn.value.trim() || 'CST-8';
    if (!hostname || hostname.length > 63 || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(hostname)) {
      errHost.appendChild(renderAlert('warn', '主机名格式不正确', '仅支持字母、数字、-、_ 与 .，长度 1~63 位。'));
      return;
    }
    saveBtn.disabled = true;
    saveBtn.textContent = '正在保存…';
    try {
      await ctx.api.post('/api/system/general', { hostname, timezone, zonename });
      generalPatch = { prevH: curH, prevT: curT, prevZ: curZ, hostname, timezone, zonename };
      ctx.store.closeModal();
      ctx.store.toast(`常规设置已保存（${hostname} · ${zonename}）`, 'ok');
      if (onSaved) await onSaved();
    } catch (err) {
      errHost.appendChild(renderAlert('danger', '保存失败', String(err?.message || err)));
      saveBtn.disabled = false;
      saveBtn.textContent = '保存常规设置';
    }
  });

  ctx.store.openModal(
    '常规设置',
    stk(14,
      errHost,
      mkField('路由器主机名', hostIn, mkHint('用于局域网与日志标识。')),
      mkField('地区与时区', zoneSel),
      mkField('POSIX 时区', tzIn, mkHint('切换地区自动同步，可自定义。'))
    ),
    modalFoot(ctx, saveBtn)
  );
}

function renderCpuFreqCard(ctx, general, reload) {
  const cf = general.cpufreq && typeof general.cpufreq === 'object' ? general.cpufreq : {};
  const safeMax = Math.min(CPU_SAFE_KHZ, Number(cf.safe_max_khz || (general.cpu_opp_max_mhz || 1200) * 1000) || CPU_SAFE_KHZ);
  const fSet = new Set();
  for (const f of Array.isArray(cf.available_freqs_khz) ? cf.available_freqs_khz : []) {
    const n = Number(f);
    if (Number.isFinite(n) && n > 0 && n <= safeMax) fSet.add(Math.round(n));
  }
  if (!fSet.size) for (const f of DEF_FREQS) if (f <= safeMax) fSet.add(f);
  const freqs = [...fSet].sort((a, b) => a - b);
  const lowF = freqs[0] || 500000;
  const ecoF = freqs.includes(688128) ? 688128 : (freqs[1] || lowF);
  const hiF = freqs[freqs.length - 1] || safeMax;

  const availGovs = (Array.isArray(cf.available_governors) ? cf.available_governors : []).map((g) => String(g || '').trim().toLowerCase()).filter(Boolean);
  const hasPs = availGovs.includes('powersave');
  const curKhz = Number(cf.cur_freq_khz || 0) || (general.cpu_cur_mhz != null ? Number(general.cpu_cur_mhz) * 1000 : 0);
  const curGov = String(cf.governor || cf.saved_governor || '').trim().toLowerCase();
  const locked = isReplay(ctx);

  const initMin = nearFreq(freqs, Number(cf.min_freq_khz || cf.saved_min_khz || lowF));
  const initMax = Math.max(initMin, nearFreq(freqs, Number(cf.max_freq_khz || cf.saved_max_khz || hiF)));
  const ecoGov = hasPs ? 'powersave' : (availGovs.includes('schedutil') || !availGovs.length ? 'schedutil' : availGovs[0]);
  const ecoMax = hasPs ? hiF : ecoF;

  const presets = [
    { id: 'perf', gov: 'performance', label: '满速运行（推荐）', min: nearFreq(freqs, 688128), max: hiF },
    { id: 'auto', gov: 'schedutil', label: '自动调频', min: nearFreq(freqs, 500000), max: hiF },
    { id: 'eco', gov: ecoGov, label: '节能模式', min: lowF, max: ecoMax },
  ];
  const detectId = (g, mx) => (g === 'performance' ? 'perf' : g === 'powersave' ? 'eco' : g === 'schedutil' ? (!hasPs && Number(mx) <= ecoMax ? 'eco' : 'auto') : '');

  let selGov = curGov || 'performance';
  let activeId = detectId(curGov, initMax);

  const minSel = mkSel(freqs.map((f) => [f, fmtMhz(f)]), initMin, 'select mono', { disabled: locked });
  const maxSel = mkSel(freqs.map((f) => [f, f === hiF ? `${fmtMhz(f)}（安全上限）` : fmtMhz(f)]), initMax, 'select mono', { disabled: locked });
  const segBtns = new Map();
  const paintSeg = () => {
    for (const [id, b] of segBtns.entries()) {
      const on = activeId === id;
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
      b.className = on ? 'subtab active' : 'subtab';
    }
  };

  minSel.addEventListener('change', () => {
    if (Number(minSel.value) > Number(maxSel.value)) maxSel.value = minSel.value;
    activeId = detectId(selGov, Number(maxSel.value));
    paintSeg();
  });
  maxSel.addEventListener('change', () => {
    if (Number(maxSel.value) < Number(minSel.value)) minSel.value = maxSel.value;
    activeId = detectId(selGov, Number(maxSel.value));
    paintSeg();
  });

  const segBar = h(
    'div',
    {
      role: 'group',
      'aria-label': '处理器调频快捷模式',
      class: 'subtabs cpu-presets',
    },
    ...presets.map((p) => {
      const b = h('button', {
        type: 'button',
        disabled: locked,
        onClick: () => {
          if (locked) return;
          selGov = p.gov;
          activeId = p.id;
          minSel.value = String(p.min);
          maxSel.value = String(Math.max(p.min, p.max));
          paintSeg();
        },
      }, p.label);
      segBtns.set(p.id, b);
      return b;
    })
  );
  paintSeg();

  const errHost = h('div', null);
  const applyBtn = mkBtn('应用处理器设置', 'btn-primary', async () => {
    if (locked) return;
    clr(errHost);
    const minKhz = Number(minSel.value);
    const maxKhz = Number(maxSel.value);
    if (!Number.isFinite(minKhz) || !Number.isFinite(maxKhz) || minKhz <= 0 || minKhz > maxKhz || maxKhz > safeMax) {
      errHost.appendChild(renderAlert('warn', '频率范围无效', `需满足 最小频率 <= 最大频率 <= ${fmtMhz(safeMax)}。`));
      return;
    }
    applyBtn.disabled = true;
    applyBtn.textContent = '正在应用…';
    try {
      const res = await ctx.api.post('/api/system/general', { action: 'set_cpufreq', governor: selGov, min_freq_khz: minKhz, max_freq_khz: maxKhz });
      ctx.store.toast(`处理器调频已生效：${fmtGov(res?.cpufreq?.governor || selGov)} (${fmtMhz(minKhz)} ~ ${fmtMhz(maxKhz)})`, 'ok');
      if (reload) await reload();
    } catch (err) {
      const msg = String(err?.message || err);
      errHost.appendChild(renderAlert('danger', '应用处理器设置失败', msg));
      ctx.store.toast(`处理器调频失败：${msg}`, 'danger');
      applyBtn.disabled = false;
      applyBtn.textContent = '应用处理器设置';
    }
  }, { disabled: locked });

  return renderCard(
    headRow(
      h('h3', null, '处理器调频设置'),
      row(8,
        renderBadge(curKhz > 0 ? 'info' : 'muted', curKhz > 0 ? `当前 ${fmtMhz(curKhz)}` : '未采集'),
        renderBadge(curGov === 'performance' ? 'ok' : curGov ? 'info' : 'muted', fmtGov(curGov))
      )
    ),
    stk(14,
      errHost,
      segBar,
      h('div', { class: 'form-grid' }, mkField('最小频率', minSel), mkField('最大频率（安全上限 1200 MHz）', maxSel)),
      h('div', { class: 'spread', style: { gap: '12px' } },
        mkHint(locked ? '回放模式下已锁定修改' : `硬件上限 ${fmtMhz(safeMax)}，点击应用生效`),
        applyBtn
      )
    )
  );
}

async function uploadChunk(ctx, url, buf, signal, ct = 'application/octet-stream') {
  if (isReplay(ctx)) throw new Error('当前处于黑匣子只读回放态，已拦截上传操作');
  if (typeof fetch !== 'function') throw new Error('当前环境不支持二进制上传');
  const csrf = ctx.api?.getCsrf?.() || ctx.store?.getState?.()?.auth?.csrfToken || '';
  const headers = { Accept: 'application/json', 'Content-Type': ct, 'X-Ferro-View-Mode': 'live' };
  if (csrf) headers['X-Ferro-CSRF'] = csrf;
  const res = await fetch(url, { method: 'POST', credentials: 'same-origin', headers, body: buf, signal });
  const txt = await res.text();
  let data = null;
  if (txt) { try { data = JSON.parse(txt); } catch (_) { data = { raw: txt }; } }
  if (!res.ok) throw new Error(data?.message || data?.error || `上传失败 (HTTP ${res.status})`);
  return data || { ok: true };
}

function mountRebootProbe(ctx, host, getCard, { waitSec = 60, title, detail, onBadge }) {
  let timer = null;
  let sec = 0; let seenDown = false; let okBack = false; let busy = false;
  const stop = () => { if (timer) { clearInterval(timer); timer = null; } };
  const reloadPage = () => { if (typeof location !== 'undefined' && typeof location.reload === 'function') location.reload(); };
  if (onBadge) onBadge('warn', '正在重启恢复');

  const cdEl = h('strong', { class: 'mono', style: { fontSize: '15px' } }, `预计剩余 ${waitSec} 秒`);
  const stEl = mkHint('设备重启中，请勿断电或拔网线…');
  const fill = h('div', { style: { width: '4%', background: 'var(--amber-dot)' } });
  const alHost = h('div', null, renderAlert('warn', title, detail));
  const reBtn = mkBtn('立即检测连接', 'btn-sm', () => (okBack ? reloadPage() : probe(true)), { style: { display: 'none' } });

  async function probe(manual = false) {
    if (okBack || busy || typeof fetch !== 'function') return;
    busy = true;
    if (manual) stEl.textContent = '正在探测设备恢复…';
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const tm = ctrl ? setTimeout(() => ctrl.abort(), 2500) : null;
    try {
      const res = await fetch('/api/auth/status', { method: 'GET', credentials: 'same-origin', cache: 'no-store', signal: ctrl ? ctrl.signal : undefined });
      if (tm) clearTimeout(tm);
      if (res && (res.ok || res.status === 401)) {
        if (seenDown || sec >= 25 || manual) {
          okBack = true; stop();
          if (onBadge) onBadge('ok', '已重启上线');
          fill.style.width = '100%'; fill.style.background = 'var(--green-dot)';
          cdEl.textContent = '设备已重新上线'; stEl.textContent = '重启完成，即将刷新页面…';
          clr(alHost); alHost.appendChild(renderAlert('ok', '路由器已恢复在线', '若未自动刷新，请点击下方按钮。'));
          reBtn.textContent = '立即刷新页面'; reBtn.className = 'btn btn-sm btn-primary'; reBtn.style.display = 'inline-flex';
          ctx.store.toast('路由器已重启恢复在线', 'ok');
          setTimeout(reloadPage, 1500);
        }
      } else { seenDown = true; }
    } catch (_) {
      if (tm) clearTimeout(tm);
      seenDown = true; stEl.textContent = '路由器重启初始化中，自动探活中…';
    } finally { busy = false; }
  }

  clr(host);
  host.appendChild(alHost);
  host.appendChild(h('div', { class: 'stack', style: { gap: '8px' } }, h('div', { class: 'spread' }, cdEl, stEl), barBox(fill), h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, reBtn)));

  if (typeof setInterval === 'function') {
    timer = setInterval(() => {
      const card = getCard();
      if (card && card.isConnected === false) { stop(); return; }
      sec += 1;
      const rem = Math.max(0, waitSec - sec);
      fill.style.width = `${Math.min(98, Math.max(4, Math.round((sec / waitSec) * 100)))}%`;
      if (rem > 0) cdEl.textContent = `预计剩余 ${rem} 秒`;
      else { cdEl.textContent = '等待控制面恢复…'; reBtn.style.display = 'inline-flex'; }
      if (sec >= 15 && sec % 3 === 0) probe(false);
    }, 1000);
  }
  return stop;
}

function renderFirmwareUploadCard(ctx, ota, general) {
  const locked = isReplay(ctx);
  const nandRo = Boolean(general.heyang_nand_read_only_guard || ota.heyang_read_only_guard);
  let phase = 'idle';
  let errMsg = '';
  let staged = null;
  let keepCfg = true;
  let abortCtrl = null;
  let stopProbe = null;
  let fName = '';
  let doneB = 0;
  let totalB = 0;
  let upNote = '';
  let cardEl = null;

  const badge = renderBadge('info', '本地 .bin 刷写');
  const host = h('div', { class: 'stack', style: { gap: '12px' } });
  const fileIn = h('input', { type: 'file', accept: '.bin', style: { display: 'none' } });
  const setBadge = (t, s) => { badge.className = `badge badge-${t}`; badge.textContent = s; };
  const clearServer = async () => { try { await ctx.api.del('/api/system/ota/upload'); } catch (_) {} };

  async function cancelUp() {
    if (abortCtrl) { try { abortCtrl.abort(); } catch (_) {} abortCtrl = null; }
    phase = 'idle'; errMsg = ''; staged = null;
    await clearServer();
    ctx.store.toast('已取消上传并清理临时文件', 'warn');
    paint();
  }

  async function startUp(file) {
    if (locked || nandRo || !file) return;
    errMsg = ''; staged = null;
    const name = String(file.name || '').trim();
    const lo = name.toLowerCase();
    if (!name) { errMsg = '无法读取文件名。'; paint(); return; }
    if (lo.endsWith('.itb') || lo.includes('transit')) {
      errMsg = '已拦截 .itb 临时引导镜像，请选择正式 *-sysupgrade.bin。';
      ctx.store.toast('已拦截临时镜像 (.itb)', 'danger');
      paint();
      return;
    }
    if (!lo.endsWith('.bin')) { errMsg = '仅支持 .bin 固件文件。'; paint(); return; }
    const total = Number(file.size || 0);
    if (total <= 0) { errMsg = '固件文件为空。'; paint(); return; }
    if (total > OTA_MAX) { errMsg = `固件体积 ${fmtBytes(total)} 超过 64 MiB 上限。`; paint(); return; }

    phase = 'uploading'; fName = name; doneB = 0; totalB = total; upNote = '正在分片上传固件…';
    abortCtrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    paint();

    try {
      let last = null;
      for (let off = 0; off < total; off += OTA_CHUNK) {
        if (abortCtrl?.signal?.aborted) return;
        const end = Math.min(total, off + OTA_CHUNK);
        const fin = end >= total ? 1 : 0;
        const sl = file.slice(off, end);
        const buf = typeof sl.arrayBuffer === 'function' ? await sl.arrayBuffer() : sl;
        if (fin) { doneB = end; upNote = '分片上传完毕，正在计算 SHA-256 并执行 sysupgrade --test…'; paint(); }
        const url = `/api/system/ota/upload?offset=${off}&total=${total}&filename=${encodeURIComponent(name)}&final=${fin}`;
        last = await uploadChunk(ctx, url, buf, abortCtrl ? abortCtrl.signal : undefined);
        doneB = end;
        if (!fin) paint();
      }
      if (abortCtrl?.signal?.aborted) return;
      abortCtrl = null; staged = last || {}; phase = 'staged'; keepCfg = true;
      ctx.store.toast(staged.sysupgrade_test_ok ? '固件校验通过，可安全刷写' : '固件未通过 sysupgrade 校验', staged.sysupgrade_test_ok ? 'ok' : 'danger');
      paint();
    } catch (err) {
      if (err && err.name === 'AbortError') return;
      abortCtrl = null; phase = 'idle'; errMsg = String(err?.message || err);
      await clearServer();
      ctx.store.toast(`固件上传失败：${errMsg}`, 'danger');
      paint();
    }
  }

  function startFlashing(info) {
    if (stopProbe) stopProbe();
    phase = 'flashing';
    stopProbe = mountRebootProbe(ctx, host, () => cardEl, {
      waitSec: OTA_WAIT_S,
      title: '正在刷写固件并重启，切勿断电！',
      detail: `${info.keep_config ? '保留当前配置' : '清除配置恢复默认'} · SHA-256 ${String(info.sha256 || '').slice(0, 16)}…`,
      onBadge: setBadge,
    });
  }

  function confirmFlash() {
    if (!staged?.sysupgrade_test_ok || locked || nandRo) return;
    const errBox = h('div', null);
    const goBtn = mkBtn('确认立即刷写', 'btn-danger', async () => {
      clr(errBox); goBtn.disabled = true; goBtn.textContent = '正在下发刷写…';
      try {
        const res = await ctx.api.post('/api/system/ota/flash', { expected_sha256: staged.sha256, keep_config: Boolean(keepCfg) });
        ctx.store.closeModal();
        startFlashing({ keep_config: res?.keep_config ?? keepCfg, sha256: res?.sha256 || staged.sha256 });
      } catch (err) {
        errBox.appendChild(renderAlert('danger', '触发刷写失败', String(err?.message || err)));
        goBtn.disabled = false; goBtn.textContent = '确认立即刷写';
      }
    });

    ctx.store.openModal(
      '确认刷写本地固件',
      stk(12,
        renderAlert('danger', '高风险 · 刷写期间严禁断电', '即将执行 sysupgrade 并自动重启（约 90 秒）。'),
        errBox,
        kvList([
          ['固件文件', staged.filename || fName, { class: 'mono', style: { wordBreak: 'break-all' } }],
          ['文件大小', fmtBytes(staged.size_bytes || totalB), { class: 'mono' }],
          ['SHA-256', staged.sha256 || '--', { class: 'mono', style: { wordBreak: 'break-all', fontSize: '12px' } }],
          ['配置策略', keepCfg ? '保留配置' : '清除配置'],
        ])
      ),
      modalFoot(ctx, goBtn)
    );
  }

  fileIn.addEventListener('change', () => {
    const f = fileIn.files?.[0];
    fileIn.value = '';
    return f ? startUp(f) : undefined;
  });

  function paint() {
    clr(host);
    if (phase === 'uploading') {
      const pct = totalB > 0 ? Math.min(100, Math.round((doneB / totalB) * 100)) : 0;
      setBadge('info', `上传中 ${pct}%`);
      host.appendChild(
        h('div', { class: 'stack soft-panel' },
          h('div', { class: 'spread' }, h('strong', { class: 'mono', style: { fontSize: '13px', wordBreak: 'break-all' } }, fName), h('span', { class: 'mono', style: { fontSize: '12.5px', color: 'var(--muted)' } }, `${fmtBytes(doneB)} / ${fmtBytes(totalB)} (${pct}%)`)),
          barBox(h('div', { style: { width: `${pct}%`, background: 'var(--blue)' } })),
          h('div', { class: 'spread' }, mkHint(upNote), mkBtn('取消上传', 'btn-sm btn-danger', cancelUp))
        )
      );
      return;
    }

    if (phase === 'staged' && staged) {
      const ok = Boolean(staged.sysupgrade_test_ok);
      setBadge(ok ? 'ok' : 'danger', ok ? '校验通过' : '校验未通过');
      const chk = h('input', { type: 'checkbox', class: 'apple-switch', checked: keepCfg, disabled: !ok || locked || nandRo });
      chk.checked = keepCfg;
      chk.addEventListener('change', () => { keepCfg = Boolean(chk.checked); });

      host.appendChild(renderAlert(ok ? 'ok' : 'danger', ok ? 'sysupgrade --test 校验通过' : 'sysupgrade --test 校验未通过', ok ? '固件兼容校验无误，可安全刷写。' : '未通过校验，禁止刷写。'));
      host.appendChild(kvList([
        ['固件文件名', staged.filename || fName, { class: 'mono', style: { wordBreak: 'break-all' } }],
        ['固件大小', fmtBytes(staged.size_bytes || totalB), { class: 'mono' }],
        ['SHA-256', staged.sha256 || '--', { class: 'mono', style: { wordBreak: 'break-all', fontSize: '12px' } }],
        ['目标 / 兼容', `${staged.board || ota.compatible || '--'} · ${staged.compat_version || ota.compat_version || '--'}`, { class: 'mono' }],
      ]));
      if (staged.test_output && String(staged.test_output).trim()) {
        host.appendChild(h('pre', { class: 'code-block', style: { maxHeight: '110px' } }, String(staged.test_output).trim()));
      }
      host.appendChild(h('div', { class: 'switch-row' }, h('div', null, h('div', { style: { fontWeight: 620, fontSize: '13.5px' } }, '保留当前配置'), mkHint('保留网络、Wi-Fi 与防火墙设置')), chk));
      host.appendChild(h('div', { class: 'spread', style: { gap: '10px' } },
        mkBtn('清除重选', '', async () => { await clearServer(); staged = null; phase = 'idle'; errMsg = ''; ctx.store.toast('已清除待刷写固件', 'info'); paint(); }),
        mkBtn('立即刷写固件', 'btn-danger', confirmFlash, { disabled: !ok || locked || nandRo })
      ));
      return;
    }

    setBadge(locked || nandRo ? 'muted' : 'info', locked ? '回放只读' : nandRo ? '只读保护' : '支持 .bin');
    if (errMsg) host.appendChild(renderAlert('danger', '固件校验异常', errMsg));
    const dis = locked || nandRo;
    const dz = h(
      'div',
      { class: 'stack soft-panel drop-zone' },
      h('div', { style: { fontWeight: 620, fontSize: '14px', color: 'var(--ink)' } }, dis ? (locked ? '回放模式已锁定刷写' : 'NAND 只读保护已锁定') : '拖放 .bin 固件至此，或点击选择'),
      h('div', { style: { fontSize: '12.5px', color: 'var(--muted)', maxWidth: '520px' } }, '分片上传并自动校验 SHA-256 与 sysupgrade --test（自动拦截 .itb）。'),
      mkBtn('选择本地固件 (.bin)', 'btn-primary', () => { if (!dis) fileIn.click(); }, { disabled: dis })
    );
    if (!dis) {
      const hl = (on) => { dz.style.borderColor = on ? 'var(--blue)' : 'var(--border-strong)'; dz.style.background = on ? 'var(--hl)' : 'var(--soft)'; };
      dz.addEventListener('dragover', (e) => { e.preventDefault(); hl(true); });
      dz.addEventListener('dragleave', () => hl(false));
      dz.addEventListener('drop', (e) => { e.preventDefault(); hl(false); const f = e.dataTransfer?.files?.[0]; return f ? startUp(f) : undefined; });
    }
    host.appendChild(dz);
  }

  paint();
  cardEl = renderCard(h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, '手动上传固件刷写'), badge), h('div', { class: 'stack', style: { gap: '12px' } }, fileIn, host));
  return cardEl;
}

async function renderOtaTab(ctx, reload) {
  const [otaRes, genRes] = await Promise.all([ctx.api.get('/api/system/ota'), ctx.api.get('/api/system/general').catch(() => ({}))]);
  const ota = otaRes || {};
  const rawG = { hostname: genRes?.hostname || 'FerroOS', timezone: genRes?.timezone || 'CST-8', zonename: genRes?.zonename || 'Asia/Shanghai' };
  let ov = null;
  if (generalPatch) {
    if (rawG.hostname === generalPatch.prevH && rawG.timezone === generalPatch.prevT && rawG.zonename === generalPatch.prevZ) {
      ov = { hostname: generalPatch.hostname, timezone: generalPatch.timezone, zonename: generalPatch.zonename };
    } else generalPatch = null;
  }
  const general = {
    ...rawG,
    uptime_sec: genRes?.uptime_sec,
    loadavg: genRes?.loadavg || '',
    mem_total_kib: genRes?.mem_total_kib,
    mem_available_kib: genRes?.mem_available_kib,
    cpu_opp_max_mhz: genRes?.cpu_opp_max_mhz || 1200,
    cpu_cur_mhz: genRes?.cpu_cur_mhz,
    soc_temp_millic: genRes?.soc_temp_millic,
    cpufreq: genRes?.cpufreq || null,
    heyang_nand_read_only_guard: Boolean(genRes?.heyang_nand_read_only_guard || ota.heyang_read_only_guard),
    ...(ov || {}),
  };

  const ver = fmtVer(ota.current_version);
  const memTot = ota.mem_total_bytes || (general.mem_total_kib ? general.mem_total_kib * 1024 : 0);
  const memAvl = ota.mem_available_bytes || (general.mem_available_kib ? general.mem_available_kib * 1024 : 0);
  const tempC = general.soc_temp_millic != null ? `${(Number(general.soc_temp_millic) / 1000).toFixed(1)} °C` : '--';
  const freqTxt = general.cpu_cur_mhz != null ? `${general.cpu_cur_mhz} MHz / 上限 ${general.cpu_opp_max_mhz} MHz` : `上限 ${general.cpu_opp_max_mhz} MHz`;

  const locked = isReplay(ctx);
  const nandRo = Boolean(general.heyang_nand_read_only_guard || ota.heyang_read_only_guard);
  let otaSt = { ...ota }, keepCfg = ota.keep_config !== false, autoApply = false, pollTm = null, stopRb = null, hero = null;
  const upBanner = h('div', { style: { display: 'none' } });
  const stopPoll = () => { if (pollTm) { clearInterval(pollTm); pollTm = null; } };
  const isBusy = (p) => p === 'downloading' || p === 'verifying';

  async function triggerApply() {
    autoApply = false; stopPoll();
    try {
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'apply', keep_config: keepCfg });
      otaSt = { ...otaSt, phase: 'flashing', keep_config: keepCfg, state_message: r?.message || '正在刷写固件并重启…' };
      paintOta(otaSt, '');
      ctx.store.toast('已启动在线刷写，请勿断电', 'warn');
    } catch (e) {
      otaSt = { ...otaSt, phase: 'error', state_error: String(e?.message || e) };
      paintOta(otaSt, '');
      ctx.store.toast(`启动刷写失败：${e?.message || e}`, 'danger');
    }
  }

  function startPoll() {
    stopPoll();
    if (typeof setInterval !== 'function') return;
    pollTm = setInterval(async () => {
      if (!upBanner.isConnected) return stopPoll();
      try {
        const r = await ctx.api.get('/api/system/ota');
        if (!upBanner.isConnected) return stopPoll();
        otaSt = { ...otaSt, ...(r || {}) };
        if (otaSt.phase === 'ready' && otaSt.ready_to_flash && autoApply) return triggerApply();
        paintOta(otaSt, '');
        if (!isBusy(otaSt.phase)) stopPoll();
      } catch (_) {}
    }, 1500);
  }

  function startOnlineUpgrade() {
    const nv = fmtVer(otaSt.latest_version || otaSt.target_version || '新版本');
    const go = mkBtn('开始下载并升级', 'btn-primary', async () => {
      ctx.store.closeModal();
      autoApply = true;
      try {
        const r = await ctx.api.post('/api/system/ota/apply', { action: 'download', keep_config: keepCfg });
        otaSt = { ...otaSt, ...(r || {}), phase: r?.phase && r.phase !== 'idle' ? r.phase : 'downloading', state_error: null };
        paintOta(otaSt, '');
        if (otaSt.phase === 'ready' && otaSt.ready_to_flash) await triggerApply();
        else startPoll();
      } catch (e) {
        autoApply = false;
        otaSt = { ...otaSt, phase: 'error', state_error: String(e?.message || e) };
        paintOta(otaSt, '');
        ctx.store.toast(`启动下载失败：${e?.message || e}`, 'danger');
      }
    });
    ctx.store.openModal(
      `确认在线升级至 ${nv}`,
      stk(12,
        renderAlert('warn', '升级期间请勿断电', `从 ${fmtVer(otaSt.current_version)} 升级至 ${nv}（${keepCfg ? '保留配置' : '清除配置'}），将自动下载、校验签名并刷写重启（约 2–3 分钟）。`),
        otaSt.release_notes ? h('div', { class: 'ota-notes' }, otaSt.release_notes) : null
      ),
      modalFoot(ctx, go)
    );
  }

  async function cancelOta() {
    autoApply = false; stopPoll();
    try {
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'cancel' });
      otaSt = { ...otaSt, ...(r || {}), phase: 'idle', ready_to_flash: false, state_error: null };
      paintOta(otaSt, '');
      ctx.store.toast('已取消升级任务', 'info');
    } catch (e) { ctx.store.toast(`取消失败：${e?.message || e}`, 'danger'); }
  }

  const mkKeepChk = () => {
    const c = h('input', { type: 'checkbox', checked: keepCfg, onChange: () => { keepCfg = c.checked; } });
    return h('label', { class: 'row', style: { gap: '8px', cursor: 'pointer', fontSize: '13px' } }, c, h('span', null, '保留当前配置升级'));
  };

  function paintOta(st, atLabel) {
    clr(upBanner);
    const ph = st.phase || 'idle', vL = fmtVer(st.current_version || ota.current_version), nv = st.latest_version || st.target_version || '';
    if (ph === 'flashing') {
      stopPoll(); upBanner.style.display = 'block';
      if (!stopRb) stopRb = mountRebootProbe(ctx, upBanner, () => hero, { waitSec: 90, title: `正在刷写 ${nv ? fmtVer(nv) : '新固件'}`, detail: st.state_message || '正在写入闪存并自动重启，请勿断电。' });
      return;
    }
    if (isBusy(ph)) {
      const pct = Math.max(2, Math.min(100, Number(st.percent || 0)));
      const fill = h('div', { style: { width: `${pct}%`, background: ph === 'verifying' ? 'var(--amber-dot)' : 'var(--accent)' } });
      const info = st.bytes_total > 0
        ? `${fmtBytes(st.bytes_done)} / ${fmtBytes(st.bytes_total)} (${pct}%)${st.speed_bps > 0 ? ` · ${fmtBytes(st.speed_bps)}/s` : ''}${st.eta_sec > 0 ? ` · 约 ${st.eta_sec}s` : ''}`
        : (st.state_message || '正在连接更新源…');
      upBanner.appendChild(h('div', { class: 'ota-box stack' },
        h('div', { class: 'spread' }, h('strong', null, `${ph === 'verifying' ? '正在校验签名' : '正在下载固件'} · ${fmtVer(nv || st.state_version)}`), mkBtn('取消下载', 'btn-sm btn-danger', cancelOta)),
        barBox(fill), mkHint(info)
      ));
      upBanner.style.display = 'block';
      return;
    }
    if (ph === 'ready' && st.ready_to_flash) {
      upBanner.appendChild(stk(10,
        renderAlert('ok', `新固件 ${fmtVer(nv || st.state_version)} 已校验就绪`, st.state_message || 'SHA-256、签名与 sysupgrade 预检已通过。'),
        h('div', { class: 'spread' }, mkKeepChk(), h('div', { class: 'row', style: { gap: '8px' } }, mkBtn('清除暂存', 'btn-sm', cancelOta), mkBtn('立即刷写并重启', 'btn-primary', triggerApply, { disabled: locked || nandRo })))
      ));
      upBanner.style.display = 'block';
      return;
    }
    const items = [];
    if (ph === 'error' || st.state_error || st.check_error || st.error) {
      items.push(renderAlert('warn', `更新状态异常${atLabel ? `（${atLabel}）` : ''}`, String(st.state_error || st.check_error || st.error || '在线升级异常')));
    }
    if (st.update_available && nv) {
      const sz = Number(st.download_size) > 0 ? ` · ${fmtBytes(st.download_size)}` : '';
      const gErr = nandRo ? '禾扬只读守卫生效，禁止刷写。' : st.board_supported === false ? '当前机型不受支持。' : st.compat_matched === false ? '分区布局不兼容。' : st.enough_ram === false ? (st.ram_message || '可用内存不足。') : '';
      items.push(h('div', { class: 'ota-box ota-box-hi stack' },
        h('div', { class: 'spread' }, h('strong', { style: { color: 'var(--accent)' } }, `发现新版本 · ${fmtVer(nv)}${sz}${atLabel ? `（${atLabel}）` : ''}`), renderBadge('info', `${vL} → ${fmtVer(nv)}`)),
        st.release_notes || st.message ? h('div', { class: 'ota-notes' }, st.release_notes || st.message) : null,
        gErr ? h('span', { class: 'hint', style: { color: 'var(--red)' } }, gErr) : null,
        h('div', { class: 'spread' }, mkKeepChk(), mkBtn('一键下载并升级', 'btn-primary', startOnlineUpgrade, { disabled: locked || Boolean(gErr) }))
      ));
    } else if (atLabel && !items.length) {
      items.push(renderAlert(st.boot_confirmed ? 'ok' : 'warn', `当前版本 ${vL}（${atLabel}）`, st.check_message || st.message || `${st.boot_confirmed ? '引导已确认稳定' : '引导待确认'}，已是最新签名版本。`));
    }
    for (const n of items) upBanner.appendChild(n);
    upBanner.style.display = items.length ? 'block' : 'none';
  }

  const checkBtn = mkBtn('检查系统更新', 'btn-primary', async () => {
    checkBtn.disabled = true; checkBtn.textContent = '正在检查…';
    try {
      const res = await ctx.api.get('/api/system/ota?check=1');
      otaSt = { ...otaSt, ...(res || {}) };
      paintOta(otaSt, nowClock());
      if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent('ferro:ota-updated', { detail: otaSt }));
      ctx.store.toast(otaSt.update_available ? `发现更新：${otaSt.latest_version}` : (otaSt.check_error || otaSt.error) ? `检查异常：${otaSt.check_error || otaSt.error}` : `检查完成：${fmtVer(otaSt.current_version)}`, otaSt.update_available ? 'info' : (otaSt.check_error || otaSt.error) ? 'warn' : 'ok');
    } catch (e) {
      clr(upBanner); upBanner.appendChild(renderAlert('danger', '检查更新失败', String(e?.message || e))); upBanner.style.display = 'block';
      ctx.store.toast(`检查更新失败：${e?.message || e}`, 'danger');
    } finally { checkBtn.disabled = false; checkBtn.textContent = '检查系统更新'; }
  });

  hero = renderCard(
    null,
    h('div', { class: 'stack', style: { gap: '14px' } },
      h('div', { class: 'spread', style: { gap: '16px', alignItems: 'center' } },
        h('div', { class: 'row', style: { gap: '14px', flexWrap: 'nowrap', minWidth: 0 } },
          renderBrandLogoSvg(),
          h('div', { class: 'stack', style: { gap: '5px', minWidth: 0 } },
            h('div', { class: 'row', style: { gap: '8px' } },
              h('h2', { class: 'section-title' }, ota.board_label || ota.board_id || ctx.board?.model || '路由器设备'),
              renderBadge('info', ver),
              renderBadge(ota.boot_confirmed ? 'ok' : 'warn', ota.boot_confirmed ? '引导已确认' : '引导待确认')
            ),
            h('div', { style: { fontSize: '13.5px', color: 'var(--ink-2)' } }, `主机名 ${general.hostname} · 时区 ${general.zonename} (${general.timezone}) · ${ota.layout_description || fmtTopo(ota.flash_topology)}`)
          )
        ),
        h('div', { class: 'row', style: { gap: '8px', flex: 'none' } }, checkBtn, mkBtn('常规设置', '', () => openGeneralModal(ctx, general, reload)))
      ),
      upBanner
    )
  );
  if (otaSt.update_available || otaSt.phase !== 'idle') {
    paintOta(otaSt, '');
    if (isBusy(otaSt.phase)) startPoll();
  }

  const stats = h('div', { class: 'stat-grid' },
    renderStatTile('设备型号', ota.board_label || ota.board_id || ctx.board?.model || '--', ota.compatible || ota.board_id || ctx.board?.compatible || '--', 'info'),
    renderStatTile('当前系统版本', ver, `兼容基线 ${ota.compat_version || '--'}`, ota.current_version ? 'ok' : 'neutral'),
    renderStatTile('引导确认状态', ota.boot_confirmed ? '已确认稳定' : '待确认', `升级状态：${fmtOtaPhase(ota.phase)}`, ota.boot_confirmed ? 'ok' : 'warn'),
    renderStatTile('可用内存', memAvl > 0 ? fmtBytes(memAvl) : '--', memTot > 0 ? `总内存 ${fmtBytes(memTot)}` : (general.uptime_sec != null ? `已运行 ${fmtDuration(general.uptime_sec)}` : '运行正常'), 'neutral')
  );

  const devCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } }, h('h3', null, '设备与常规信息'), mkBtn('编辑常规设置', 'btn-sm', () => openGeneralModal(ctx, general, reload))),
    kvList([
      ['设备主机名', general.hostname, { class: 'mono' }],
      ['系统时区', `${general.zonename} (${general.timezone})`],
      ['主板硬件标识', ota.compatible || ota.board_id || '--', { class: 'mono' }],
      ['已运行时长', general.uptime_sec != null ? fmtDuration(general.uptime_sec) : '--'],
      ['处理器频率 / 温度', `${freqTxt} · ${tempC}`, { class: 'mono' }],
      ['系统负载', general.loadavg || '--', { class: 'mono' }],
    ])
  );

  const partCard = renderCard(
    '闪存分区与固件保护',
    h('div', { class: 'stack', style: { gap: '12px' } },
      general.heyang_nand_read_only_guard ? renderAlert('warn', 'NAND 闪存只读守卫已生效', '常规固件写盘操作已自动锁定，防止误刷损坏分区。') : null,
      kvList([
        ['分区布局', ota.layout_description || fmtTopo(ota.flash_topology)],
        ['闪存拓扑', fmtTopo(ota.flash_topology)],
        ['内核分区 / FIT 上限', `${fmtBytes(ota.kernel_partition_bytes || 16 * 1024 * 1024)} / ${fmtBytes(ota.fit_hard_limit_bytes || 15 * 1024 * 1024)}`, { class: 'mono' }],
        ['兼容版本号', ota.compat_version || '--', { class: 'mono' }],
        ['回退保护机制', ota.supports_automatic_slot_rollback ? '支持独立救援分区回退' : '单系统防砖校验 + 事务回退'],
        ['升级通道', '在线签名 OTA 更新 / 手动上传本地固件（sysupgrade）'],
      ])
    )
  );

  return h('div', { class: 'stack' }, hero, stats, renderFirmwareUploadCard(ctx, ota, general), renderCpuFreqCard(ctx, general, reload), h('div', { class: 'grid-2' }, devCard, partCard));
}

// ---------------------------------------------------------------------------
// System Services
// ---------------------------------------------------------------------------

async function renderServicesTab(ctx, reload, stateRef) {
  const data = await ctx.api.get('/api/system/services');
  const list = Array.isArray(data?.services) ? data.services : [];
  const enCnt = list.filter((s) => s.enabled).length;
  const coreCnt = list.filter((s) => s.protected_core).length;
  const locked = isReplay(ctx);
  let kw = stateRef.serviceKeyword || '';
  let scope = stateRef.serviceScope || 'all';

  const cntBadge = renderBadge('info', `${list.length} 项`);
  const tableHost = h('div', null);
  const byName = new Map(list.map((s) => [s.name, s]));
  const plugins = OPT_PLUGINS.filter(([id]) => byName.has(id));
  const fmtMb = (kb) => (Number(kb) > 0 ? `${(Number(kb) / 1024).toFixed(1)} MB` : '0 MB');
  let plugOn = 0;
  let plugRss = 0;
  const plugRows = plugins.map(([id, label]) => {
    const s = byName.get(id);
    const active = s.running != null ? Boolean(s.running) : Boolean(s.enabled);
    if (active) plugOn++;
    plugRss += Number(s.rss_kb || 0);
    const stTxt = s.running === true ? '运行中' : s.running === false ? (s.enabled ? '未运行' : '已关闭') : (s.enabled ? '已启用' : '已关闭');
    const chk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: active,
      disabled: locked,
      'data-mutates-hw': 'true',
      onChange: async () => {
        const want = chk.checked;
        chk.disabled = true;
        try {
          const res = await ctx.api.post(`/api/system/services/${encodeURIComponent(id)}/${want ? 'on' : 'off'}`, {});
          if (res && ((res.exit_code != null && Number(res.exit_code) !== 0) || res.ok === false || res.accepted === false)) {
            chk.checked = !want;
            ctx.store.toast(`${label} 切换失败：${res.output || res.stderr || res.message || `退出码 ${res.exit_code}`}`, 'danger');
          } else {
            ctx.store.toast(`${label} 已${want ? '开启' : '关闭'}`, want ? 'ok' : 'warn');
            await reload();
          }
        } catch (err) {
          chk.checked = !want;
          ctx.store.toast(`${label} 切换失败：${err?.message || err}`, 'danger');
        } finally {
          chk.disabled = locked;
        }
      },
    });
    return h(
      'div',
      { class: 'switch-row' },
      h(
        'div',
        null,
        h('div', { class: 'row', style: { gap: '8px' } }, h('strong', null, label), h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, id)),
        h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, `${stTxt} · ${fmtMb(s.rss_kb)}`)
      ),
      chk
    );
  });
  const pluginCard = plugins.length
    ? renderCard(
        headRow(h('h3', null, '可选插件按需开关'), renderBadge(plugOn ? 'ok' : 'muted', `已开启 ${plugOn}/${plugins.length} · ${fmtMb(plugRss)}`)),
        stk(10, mkHint('关闭后立即停用并释放内存，重启保持关闭。'), h('div', { class: 'form-grid' }, ...plugRows))
      )
    : null;

  async function act(btn, name, op, lbl, tone = 'ok', doReload = false) {
    const orig = btn.textContent;
    btn.disabled = true; btn.textContent = '执行中…';
    try {
      const res = await ctx.api.post(`/api/system/services/${encodeURIComponent(name)}/${op}`, {});
      if (res && ((res.exit_code != null && Number(res.exit_code) !== 0) || res.ok === false || res.accepted === false)) {
        ctx.store.toast(`服务 ${name} 执行异常：${res.output || res.stderr || res.message || `退出码 ${res.exit_code}`}`, 'danger');
      } else {
        ctx.store.toast(`${lbl} ${name}`, tone);
      }
      if (doReload) await reload();
    } catch (err) {
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
    } finally {
      btn.disabled = false; btn.textContent = orig;
    }
  }

  function repaint() {
    const q = kw.trim().toLowerCase();
    const rows = list.filter((s) => (scope === 'core' ? s.protected_core : scope === 'normal' ? !s.protected_core : true) && (!q || String(s.name || '').toLowerCase().includes(q)));
    cntBadge.textContent = rows.length === list.length ? `${list.length} 项` : `匹配 ${rows.length} / ${list.length}`;
    clr(tableHost);
    tableHost.appendChild(renderDataTable([
      { key: 'name', label: '服务名称', render: (r) => h('div', { class: 'row', style: { gap: '8px' } }, h('strong', { class: 'mono' }, r.name), r.protected_core ? renderBadge('info', '核心保护') : null) },
      {
        key: 'enabled',
        label: '开机自启',
        render: (r) => h('div', { class: 'row', style: { gap: '6px' } },
          renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '已启用' : '未启用'),
          r.running != null ? renderBadge(r.running ? 'ok' : 'muted', r.running ? '运行中' : '未运行') : null
        ),
      },
      {
        key: 'act',
        label: '操作',
        align: 'right',
        render: (r) => {
          const bStart = mkBtn('启动', 'btn-sm', () => act(bStart, r.name, 'start', '已启动服务'), { disabled: locked, 'data-mutates-hw': 'true' });
          const bRest = mkBtn('重启', 'btn-sm', () => act(bRest, r.name, 'restart', '已重启服务'), { disabled: locked, 'data-mutates-hw': 'true' });
          const bStop = r.protected_core
            ? h('span', { title: '核心服务受保护' }, renderBadge('info', '保护中'))
            : mkBtn('停止', 'btn-sm btn-danger', () => act(bStop, r.name, 'stop', '已停止服务', 'warn', true), { disabled: locked, 'data-mutates-hw': 'true' });
          return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } }, bStart, bRest, bStop);
        },
      },
    ], rows, q ? `未找到「${kw}」` : '暂无系统服务'));
  }

  const searchIn = h('input', {
    class: 'input filter-input', type: 'search', placeholder: '搜索服务名称…', value: kw,
    onInput: (e) => { kw = e.target.value; stateRef.serviceKeyword = kw; repaint(); },
  });
  searchIn.value = kw;

  const scopeBar = mkPills([
    ['all', `全部 (${list.length})`],
    ['core', `核心保护 (${coreCnt})`],
    ['normal', `常规服务 (${list.length - coreCnt})`],
  ], scope, (id) => { scope = id; stateRef.serviceScope = id; repaint(); });

  repaint();
  return h('div', { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('系统服务总数', String(list.length), 'init.d 托管服务', 'info'),
      renderStatTile('开机自启', String(enCnt), '开机自动拉起', 'ok'),
      renderStatTile('核心保护服务', String(coreCnt), '防误停保护', 'neutral')
    ),
    pluginCard,
    renderCard(
      headRow(row(10, h('h3', null, '后台服务管理'), cntBadge), row(8, searchIn, mkBtn('刷新', 'btn-sm', reload))),
      stk(14, scopeBar, tableHost)
    )
  );
}

// ---------------------------------------------------------------------------
// System Logs, Kernel dmesg & Running Processes
// ---------------------------------------------------------------------------

async function renderLogsTab(ctx, initialMode = 'syslog') {
  let mode = ['syslog', 'dmesg', 'processes'].includes(initialMode) ? initialMode : 'syslog';
  let level = 'all';
  let pState = 'all';
  let pSort = 'rss';
  let kw = '';
  const cache = { syslog: null, dmesg: null, processes: null };

  const root = h('div', { class: 'stack' });
  const modeBtns = new Map();
  const titleEl = h('h3', null, '系统运行日志');
  const cntBadge = renderBadge('info', '0 条');
  const filterHost = h('div', { class: 'scenario-pills' });
  const bodyHost = h('div', { class: 'stack', style: { gap: '12px' } });
  const searchIn = h('input', {
    class: 'input', type: 'search', style: { flex: '1', minWidth: '220px', maxWidth: '380px', height: '34px' }, placeholder: '按关键词实时搜索日志…',
    onInput: (e) => { kw = e.target.value; paintBody(); },
  });

  const filterLines = (lines) => {
    const q = kw.trim().toLowerCase();
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      const text = String(lines[i] ?? '');
      const lvl = logLevel(text);
      if ((level === 'all' || lvl === level) && (!q || text.toLowerCase().includes(q))) out.push({ idx: i + 1, text, lvl });
    }
    return out;
  };

  const filterProcs = (procs) => {
    const q = kw.trim().toLowerCase();
    return procs.filter((p) => {
      const c = String(p.state || '').trim().charAt(0).toUpperCase();
      if (pState === 'running' && c !== 'R') return false;
      if (pState === 'sleeping' && c !== 'S' && c !== 'I') return false;
      return !q || `${p.pid} ${p.name || ''} ${p.state || ''}`.toLowerCase().includes(q);
    }).sort((a, b) => (pSort === 'pid' ? Number(a.pid || 0) - Number(b.pid || 0) : Number(b.rss_kib || 0) - Number(a.rss_kib || 0) || Number(a.pid || 0) - Number(b.pid || 0)));
  };

  const exportText = () => (mode === 'processes'
    ? ['PID\tNAME\tSTATE\tRSS_KIB', ...filterProcs(cache.processes || []).map((p) => `${p.pid}\t${p.name}\t${p.state}\t${p.rss_kib || 0}`)].join('\n')
    : filterLines(mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || [])).map((r) => r.text).join('\n'));

  function paintPills() {
    clr(filterHost);
    if (mode === 'processes') {
      const ps = cache.processes || [];
      const rCnt = ps.filter((p) => String(p.state || '').trim().charAt(0).toUpperCase() === 'R').length;
      const sCnt = ps.filter((p) => ['S', 'I'].includes(String(p.state || '').trim().charAt(0).toUpperCase())).length;
      for (const [id, lbl] of [['all', `全部 (${ps.length})`], ['running', `运行中 (${rCnt})`], ['sleeping', `休眠 (${sCnt})`]]) {
        filterHost.appendChild(h('button', { type: 'button', class: `scenario-pill ${pState === id ? 'active' : ''}`.trim(), onClick: () => { pState = id; paintBody(); } }, lbl));
      }
      filterHost.appendChild(mkBtn(pSort === 'rss' ? '排序：内存降序' : '排序：按 PID', 'btn-sm', () => { pSort = pSort === 'rss' ? 'pid' : 'rss'; paintBody(); }));
      return;
    }
    const raw = mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || []);
    let eCnt = 0; let wCnt = 0;
    for (const ln of raw) { const c = logLevel(ln); if (c === 'error') eCnt += 1; else if (c === 'warn') wCnt += 1; }
    for (const [id, lbl] of [['all', `全部 (${raw.length})`], ['error', `错误 (${eCnt})`], ['warn', `警告 (${wCnt})`]]) {
      filterHost.appendChild(h('button', { type: 'button', class: `scenario-pill ${level === id ? 'active' : ''}`.trim(), onClick: () => { level = id; paintBody(); } }, lbl));
    }
  }

  function paintBody() {
    paintPills();
    clr(bodyHost);
    if (mode === 'processes') {
      titleEl.textContent = '运行进程列表';
      searchIn.setAttribute('placeholder', '搜索进程名或 PID…');
      const all = cache.processes || [];
      const rows = filterProcs(all);
      const rss = all.reduce((a, p) => a + Number(p.rss_kib || 0), 0);
      const rCnt = all.filter((p) => String(p.state || '').trim().charAt(0).toUpperCase() === 'R').length;
      cntBadge.textContent = rows.length === all.length ? `${all.length} 个进程` : `匹配 ${rows.length} / ${all.length}`;
      bodyHost.appendChild(h('div', { class: 'stat-grid' },
        renderStatTile('活跃进程', String(all.length), '/proc 实时快照', 'info'),
        renderStatTile('运行中 (R)', String(rCnt), '占用 CPU 调度', 'ok'),
        renderStatTile('常驻内存', fmtBytes(rss * 1024), '进程 RSS 合计', 'neutral')
      ));
      bodyHost.appendChild(renderDataTable([
        { key: 'pid', label: 'PID', mono: true },
        { key: 'name', label: '进程名称', render: (r) => h('strong', { class: 'mono' }, r.name || '--') },
        { key: 'state', label: '状态', render: (r) => { const [t, l] = fmtProcSt(r.state); return renderBadge(t, l); } },
        { key: 'rss_kib', label: '常驻内存 (RSS)', align: 'right', render: (r) => h('span', { class: 'mono' }, Number(r.rss_kib || 0) > 0 ? fmtBytes(Number(r.rss_kib) * 1024) : '内核线程') },
      ], rows, kw ? `未找到「${kw}」` : '暂无进程'));
      return;
    }

    titleEl.textContent = mode === 'dmesg' ? '内核日志 (dmesg)' : '系统运行日志';
    searchIn.setAttribute('placeholder', '搜索日志关键词…');
    const raw = mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || []);
    const hits = filterLines(raw);
    cntBadge.textContent = hits.length === raw.length ? `${raw.length} 行` : `匹配 ${hits.length} / ${raw.length}`;
    if (!hits.length) {
      bodyHost.appendChild(h('div', { class: 'empty-box' }, raw.length ? '无匹配日志' : '暂无日志'));
      return;
    }
    bodyHost.appendChild(h('div', { class: 'code-block', style: { maxHeight: '520px', padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '2px' } },
      ...hits.map((it) => {
        const st = { display: 'grid', gridTemplateColumns: '42px 1fr', gap: '10px', padding: '2px 6px', borderRadius: '6px', alignItems: 'baseline' };
        if (it.lvl === 'error') { st.background = 'var(--rose)'; st.color = 'var(--red)'; }
        else if (it.lvl === 'warn') { st.background = 'var(--amber-soft)'; st.color = 'var(--amber)'; }
        return h('div', { style: st }, h('span', { style: { textAlign: 'right', color: 'var(--sub)', userSelect: 'none', fontSize: '12px' } }, String(it.idx)), h('span', null, it.text));
      })
    ));
  }

  async function loadMode(target, force = false) {
    mode = target;
    for (const [id, n] of modeBtns.entries()) {
      n.className = `subtab ${id === mode ? 'active' : ''}`.trim();
      n.setAttribute('aria-selected', id === mode ? 'true' : 'false');
    }
    if (force || cache[mode] === null) {
      clr(bodyHost); bodyHost.appendChild(h('div', { class: 'empty-box' }, '正在拉取实时数据…'));
      try {
        if (mode === 'syslog') {
          const r = await ctx.api.get('/api/system/logs');
          cache.syslog = Array.isArray(r?.lines) ? r.lines : (r?.logs ? String(r.logs).split(/\r?\n/) : []);
        } else if (mode === 'dmesg') {
          const r = await ctx.api.get('/api/system/dmesg');
          cache.dmesg = Array.isArray(r?.lines) ? r.lines : (r?.dmesg ? String(r.dmesg).split(/\r?\n/) : []);
        } else {
          const r = await ctx.api.get('/api/system/processes');
          cache.processes = Array.isArray(r?.processes) ? r.processes : [];
        }
      } catch (err) {
        clr(bodyHost); bodyHost.appendChild(renderAlert('danger', '数据加载失败', String(err?.message || err))); return;
      }
    }
    paintBody();
  }

  const modeBar = h('div', { class: 'subtabs', role: 'tablist', 'aria-label': '日志与进程切换' }, ...[['syslog', '系统日志'], ['dmesg', '内核 dmesg'], ['processes', '运行进程']].map(([id, lbl]) => {
    const b = h('button', { type: 'button', role: 'tab', class: `subtab ${mode === id ? 'active' : ''}`.trim(), 'aria-selected': mode === id ? 'true' : 'false', onClick: () => loadMode(id, false) }, lbl);
    modeBtns.set(id, b);
    return b;
  }));

  root.appendChild(h('div', { class: 'spread' }, modeBar, h('div', { class: 'row', style: { gap: '8px' } },
    mkBtn('一键复制', 'btn-sm', () => copyText(ctx, exportText())),
    mkBtn('下载日志文件', 'btn-sm btn-primary', () => {
      const t = exportText();
      if (!t.trim()) { ctx.store.toast('当前没有可下载的内容', 'warn'); return; }
      const fn = `${mode === 'dmesg' ? 'ferroos-dmesg' : mode === 'processes' ? 'ferroos-processes' : 'ferroos-syslog'}-${nowStamp()}.${mode === 'processes' ? 'txt' : 'log'}`;
      const ok = saveTextFile(fn, t);
      ctx.store.toast(ok ? `已开始下载 ${fn}` : '当前浏览器不支持文件下载', ok ? 'ok' : 'warn');
    }),
    mkBtn('刷新', 'btn-sm', () => loadMode(mode, true))
  )));

  root.appendChild(renderCard(
    headRow(row(10, titleEl, cntBadge), searchIn),
    stk(14, filterHost, bodyHost)
  ));

  await loadMode(mode, true);
  return root;
}

// ---------------------------------------------------------------------------
// Backup & Restore
// ---------------------------------------------------------------------------

function openImportModal(ctx, curToml, onImported) {
  let okToml = null;
  const ta = h('textarea', { class: 'textarea mono', rows: 11, placeholder: '粘贴或导入 TOML 配置…' });
  ta.value = '';
  const resHost = stk(10);
  const reset = () => { okToml = null; applyBtn.disabled = true; };
  ta.addEventListener('input', reset);

  const fileIn = h('input', { type: 'file', accept: '.toml,.txt,text/plain', style: { display: 'none' } });
  fileIn.addEventListener('change', async () => {
    const f = fileIn.files?.[0];
    if (!f) return;
    try {
      const c = typeof f.text === 'function' ? await f.text() : '';
      ta.value = c; reset(); clr(resHost);
      resHost.appendChild(renderAlert('info', `已读取 ${f.name}`, `共 ${c.split(/\r?\n/).length} 行，点击「检查配置」预检。`));
    } catch (err) { ctx.store.toast(`读取失败：${err?.message || err}`, 'danger'); }
  });

  const checkBtn = mkBtn('检查配置', 'btn-primary', async () => {
    const c = ta.value.trim();
    if (!c) { clr(resHost); resHost.appendChild(renderAlert('warn', '请输入配置内容', '请选择 .toml 或粘贴配置。')); return; }
    checkBtn.disabled = true; checkBtn.textContent = '预检中…'; reset();
    try {
      const res = await ctx.api.post('/api/system/backup', { config_toml: c });
      clr(resHost);
      const ok = Boolean(res?.preflight_ok);
      const chg = Array.isArray(res?.normalized_changes) ? res.normalized_changes : [];
      const warns = [...(Array.isArray(res?.warnings) ? res.warnings : []), ...(Array.isArray(res?.impact?.shared_fault_domain_warnings) ? res.impact.shared_fault_domain_warnings : [])];
      const confs = Array.isArray(res?.conflicts) ? res.conflicts : [];
      const doms = Array.isArray(res?.impact?.affected_domains) ? res.impact.affected_domains : [];
      resHost.appendChild(renderAlert(ok ? 'ok' : 'danger', ok ? '配置预检通过' : '预检发现冲突', `${chg.length} 项变更 · ${doms.length ? doms.join('、') : '无变更'} · ${fmtDisrupt(res?.estimated_disruption)} · ${fmtRbCls(res?.rollback_class)}`));
      if (warns.length) resHost.appendChild(renderAlert('warn', `注意事项 (${warns.length})`, warns.map((w) => (typeof w === 'string' ? w : (w?.message || JSON.stringify(w)))).join('；')));
      if (confs.length) resHost.appendChild(renderAlert('danger', `配置冲突 (${confs.length})`, confs.map((x) => (typeof x === 'string' ? x : `${x.path || ''}: ${x.message || x.code || ''}`)).join('；')));
      if (chg.length) {
        const lines = chg.slice(0, 12).map((x) => (typeof x === 'string' ? x : `${x.op || x.action || '变更'}: ${x.path || x.key || '配置项'}`));
        if (chg.length > 12) lines.push(`… 其余 ${chg.length - 12} 项`);
        resHost.appendChild(h('pre', { class: 'code-block', style: { maxHeight: '140px' } }, lines.join('\n')));
      }
      if (ok) { okToml = c; applyBtn.disabled = false; }
    } catch (err) {
      clr(resHost); resHost.appendChild(renderAlert('danger', '校验未通过', String(err?.message || err)));
    } finally { checkBtn.disabled = false; checkBtn.textContent = '检查配置'; }
  });

  const applyBtn = mkBtn('确认导入', 'btn-danger', async () => {
    if (!okToml || ta.value.trim() !== okToml) { ctx.store.toast('配置已变动，请重新检查', 'warn'); reset(); return; }
    applyBtn.disabled = true; applyBtn.textContent = '导入中…';
    try {
      const res = await ctx.api.post('/api/tx/commit', { config_toml: okToml });
      ctx.store.closeModal();
      ctx.store.toast(res?.confirmation_required ? '配置已导入，请在顶部确认保留' : '配置快照已导入生效', res?.confirmation_required ? 'warn' : 'ok');
      await ctx.store.refreshTxStatus();
      if (onImported) await onImported();
    } catch (err) {
      clr(resHost); resHost.appendChild(renderAlert('danger', '导入失败', String(err?.message || err)));
      applyBtn.disabled = false; applyBtn.textContent = '确认导入';
    }
  }, { disabled: true });

  ctx.store.openModal(
    '导入 / 检查配置',
    stk(12,
      fileIn,
      h('div', { class: 'spread' },
        row(8,
          mkBtn('选择本地文件 (.toml)', 'btn-sm', () => fileIn.click()),
          mkBtn('载入当前模板', 'btn-sm btn-ghost', () => { ta.value = curToml || ''; reset(); clr(resHost); resHost.appendChild(renderAlert('info', '已载入模板', '修改后点击「检查配置」预检。')); })
        ),
        renderBadge('muted', 'TOML')
      ),
      mkField('配置快照内容', ta),
      resHost
    ),
    modalFoot(ctx, checkBtn, applyBtn)
  );
}

function renderArchiveBackupCard(ctx) {
  const locked = isReplay(ctx);
  const badge = renderBadge('info', 'OpenWrt .tar.gz');
  const setBadge = (t, s) => { badge.className = `badge badge-${t}`; badge.textContent = s; };
  const host = h('div', { class: 'stack', style: { gap: '12px' } });
  const errHost = h('div', null);
  const fileIn = h('input', { type: 'file', accept: '.tar.gz,.tgz,application/gzip,application/x-gzip', style: { display: 'none' } });
  let cardEl = null;

  const dlBtn = mkBtn('下载完整备份 (.tar.gz)', 'btn-primary', async () => {
    clr(errHost);
    if (typeof fetch !== 'function' || typeof URL?.createObjectURL !== 'function') {
      h('a', { href: '/api/system/backup/archive', download: `ferroos-backup-${nowStamp()}.tar.gz` }).click();
      return;
    }
    dlBtn.disabled = true; dlBtn.textContent = '正在打包…';
    try {
      const res = await fetch('/api/system/backup/archive', { method: 'GET', credentials: 'same-origin' });
      if (!res.ok) {
        const txt = await res.text().catch(() => '');
        let j = null; try { j = JSON.parse(txt); } catch (_) {}
        throw new Error(j?.message || j?.error || `下载失败 (HTTP ${res.status})`);
      }
      const blob = await res.blob();
      const fn = `ferroos-backup-${nowStamp()}.tar.gz`;
      downloadBlob(blob, fn);
      ctx.store.toast(`已下载完整备份 ${fn}`, 'ok');
    } catch (err) {
      const msg = String(err?.message || err);
      errHost.appendChild(renderAlert('danger', '生成完整备份失败', msg));
      ctx.store.toast(`下载失败：${msg}`, 'danger');
    } finally {
      dlBtn.disabled = false; dlBtn.textContent = '下载完整备份 (.tar.gz)';
    }
  });

  function confirmRestore(file) {
    clr(errHost);
    const name = String(file.name || '').trim();
    const lo = name.toLowerCase();
    if (!lo.endsWith('.tar.gz') && !lo.endsWith('.tgz')) {
      errHost.appendChild(renderAlert('warn', '文件格式不支持', '请选择 OpenWrt 导出的 .tar.gz / .tgz 完整备份包。'));
      return;
    }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > 8 * 1024 * 1024) {
      errHost.appendChild(renderAlert('warn', '备份包大小异常', sz <= 0 ? '所选文件为空。' : `文件体积 ${fmtBytes(sz)} 超过 8 MiB 上限。`));
      return;
    }
    const mErr = h('div', null);
    const goBtn = mkBtn('确认恢复并重启', 'btn-danger', async () => {
      clr(mErr); goBtn.disabled = true; goBtn.textContent = '正在上传恢复…';
      try {
        await uploadChunk(ctx, '/api/system/backup/restore', file, undefined, 'application/gzip');
        ctx.store.closeModal();
        ctx.store.toast('完整配置已恢复，设备正在重启…', 'warn');
        mountRebootProbe(ctx, host, () => cardEl, {
          waitSec: 60,
          title: '正在应用配置备份并重启路由器，请勿断电！',
          detail: `已恢复 ${name}（${fmtBytes(sz)}），设备重启约需 60 秒后自动恢复联网。`,
          onBadge: setBadge,
        });
      } catch (err) {
        mErr.appendChild(renderAlert('danger', '恢复失败', String(err?.message || err)));
        goBtn.disabled = false; goBtn.textContent = '确认恢复并重启';
      }
    });

    ctx.store.openModal(
      '确认恢复完整系统配置',
      stk(12,
        renderAlert('danger', '将覆盖全部系统配置并自动重启', '包含 /etc/config、SSH、IPsec 与 DDNSTO，重启期间连接短暂中断。'),
        mErr,
        kvList([['备份文件', name, { class: 'mono', style: { wordBreak: 'break-all' } }], ['文件大小', fmtBytes(sz), { class: 'mono' }]])
      ),
      modalFoot(ctx, goBtn)
    );
  }

  fileIn.addEventListener('change', () => {
    const f = fileIn.files?.[0];
    fileIn.value = '';
    if (f && !locked) confirmRestore(f);
  });

  host.appendChild(errHost);
  host.appendChild(h('div', { class: 'spread', style: { gap: '12px' } },
    mkHint(locked ? '回放模式下仅支持下载，已锁定恢复。' : '打包或恢复 /etc/config、SSH、IPsec 与 DDNSTO 配置。'),
    row(8,
      dlBtn,
      mkBtn('上传 .tar.gz 恢复配置', '', () => { if (!locked) fileIn.click(); }, { disabled: locked })
    )
  ));

  cardEl = renderCard(
    headRow(h('h3', null, '完整配置备份与恢复 (.tar.gz)'), badge),
    stk(12, fileIn, host)
  );
  return cardEl;
}

async function renderBackupTab(ctx, reload) {
  const [bk, led] = await Promise.all([ctx.api.get('/api/system/backup'), ctx.api.get('/api/tx/ledger').catch(() => null)]);
  const toml = String(bk?.toml || '');
  const lines = toml ? toml.split(/\r?\n/).length : 0;
  const bytes = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(toml).length : toml.length;
  const gen = Number(led?.head_generation || 0);

  return h('div', { class: 'stack' },
    renderArchiveBackupCard(ctx),
    h('div', { class: 'stat-grid' },
      renderStatTile('敏感信息脱敏', bk?.secrets_redacted !== false ? '已自动脱敏' : '标准导出', '导出不含明文密码与私钥', 'ok'),
      renderStatTile('快照规模', `${lines} 行`, `约 ${fmtBytes(bytes)} · TOML 格式`, 'info'),
      renderStatTile('配置事务状态', gen > 0 ? `版本 #${gen}` : '初始基线', `当前状态：${fmtTxPhase(led?.current_phase)}`, 'neutral')
    ),
    renderCard(
      headRow(
        row(8, h('h3', null, '当前配置快照（已脱敏）'), renderBadge('ok', '零明文')),
        row(8,
          mkBtn('复制配置', 'btn-sm', () => copyText(ctx, toml, '已复制脱敏配置')),
          mkBtn('导入 / 检查配置', 'btn-sm', () => openImportModal(ctx, toml, reload)),
          mkBtn('下载配置快照', 'btn-sm btn-primary', () => { const fn = `ferroos-config-${nowStamp()}.toml`; const ok = saveTextFile(fn, toml); ctx.store.toast(ok ? `已下载 ${fn}` : '不支持下载', ok ? 'ok' : 'warn'); })
        )
      ),
      stk(12,
        renderAlert('info', '脱敏说明', '已隐藏宽带与 Wi-Fi 密码；导入前支持差异预检。'),
        h('pre', { class: 'code-block', style: { maxHeight: '460px' } }, toml || '暂无配置内容')
      )
    )
  );
}

// ---------------------------------------------------------------------------
// Maintenance: Scheduled Cron Reboot, Safe Reboot & Factory Reset
// ---------------------------------------------------------------------------

function openCronModal(ctx, raw, onSaved) {
  const ex = parseCron(raw).find((e) => e.isReboot) || null;
  let m0 = 'off'; let d0 = '0'; let h0 = '4'; let n0 = '0';
  if (ex) {
    if (ex.dom === '*' && ex.mon === '*' && ex.dow === '*') m0 = 'daily';
    else { m0 = 'weekly'; if (/^[0-7]$/.test(ex.dow)) d0 = ex.dow === '7' ? '0' : ex.dow; }
    if (/^\d+$/.test(ex.hour)) h0 = String(Math.max(0, Math.min(23, Number(ex.hour))));
    if (/^\d+$/.test(ex.min)) n0 = String(Math.max(0, Math.min(59, Number(ex.min))));
  }
  const modeSel = mkSel([['off', '关闭定时重启'], ['daily', '每天定时重启'], ['weekly', '每周定时重启']], m0);
  const dowSel = mkSel(WEEKDAYS.map((w) => [w.value, w.label]), d0);
  const hourSel = mkSel(Array.from({ length: 24 }, (_, i) => [i, `${p2(i)} 时`]), h0, 'select mono');
  const minSel = mkSel(Array.from({ length: 60 }, (_, i) => [i, `${p2(i)} 分`]), n0, 'select mono');
  const dowF = mkField('重启日期', dowSel);
  const hrF = mkField('小时', hourSel);
  const mnF = mkField('分钟', minSel);
  const syncVis = () => {
    const m = modeSel.value;
    dowF.style.display = m === 'weekly' ? 'flex' : 'none';
    hrF.style.display = m === 'off' ? 'none' : 'flex';
    mnF.style.display = m === 'off' ? 'none' : 'flex';
  };
  syncVis();
  modeSel.addEventListener('change', syncVis);

  const ta = h('textarea', { class: 'textarea mono', rows: 8, placeholder: '# 格式：分 时 日 月 周 执行命令\n# 示例：0 4 * * 0 sleep 70 && touch /etc/banner && reboot' });
  ta.value = String(raw || '');
  const errHost = h('div', null);

  const saveBtn = mkBtn('保存计划任务', 'btn-primary', async () => {
    clr(errHost);
    const err = checkCrontab(ta.value);
    if (err) { errHost.appendChild(renderAlert('warn', '计划任务语法错误', err)); return; }
    saveBtn.disabled = true; saveBtn.textContent = '正在保存…';
    try {
      await ctx.api.post('/api/system/cron', { content: ta.value });
      ctx.store.closeModal();
      ctx.store.toast('计划任务已保存并生效', 'ok');
      if (onSaved) await onSaved();
    } catch (e) {
      errHost.appendChild(renderAlert('danger', '保存失败', String(e?.message || e)));
      saveBtn.disabled = false; saveBtn.textContent = '保存计划任务';
    }
  });

  ctx.store.openModal(
    '编辑定时重启与计划任务',
    stk(14,
      errHost,
      h('div', { class: 'stack soft-panel' },
        h('div', { class: 'spread' }, h('strong', { style: { fontSize: '13.5px' } }, '定时重启快捷生成'), mkBtn('应用到计划列表', 'btn-sm', () => {
          clr(errHost);
          ta.value = upsertRebootCron(ta.value, modeSel.value, dowSel.value, hourSel.value, minSel.value);
          ctx.store.toast(modeSel.value === 'off' ? '已移除定时重启规则' : '已同步定时重启规则', 'info');
        })),
        h('div', { class: 'form-grid' }, mkField('重启周期', modeSel), dowF, hrF, mnF)
      ),
      mkField('计划任务 (/etc/crontabs/root)', ta, mkHint('每行 5 个时间字段加命令（# 注释保留）。'))
    ),
    modalFoot(ctx, saveBtn)
  );
}

function openRebootModal(ctx) {
  const goBtn = mkBtn('确认立即重启', 'btn-danger', async () => {
    goBtn.disabled = true; goBtn.textContent = '正在下发重启…';
    try {
      await ctx.api.post('/api/system/reboot', { confirm: true });
      ctx.store.closeModal();
      ctx.store.toast('设备正在安全重启，约 60 秒后恢复…', 'warn');
    } catch (err) {
      ctx.store.toast(`重启失败：${err?.message || err}`, 'danger');
      goBtn.disabled = false; goBtn.textContent = '确认立即重启';
    }
  });
  ctx.store.openModal(
    '确认安全重启',
    stk(12, renderAlert('warn', '连接将短暂中断', '重启约需 60 秒，已保存配置不丢失。')),
    modalFoot(ctx, goBtn)
  );
}

function openResetModal(ctx, nandRo) {
  const errHost = h('div', null);
  const phIn = h('input', { class: 'input mono', type: 'text', placeholder: '请输入 RESET', autocomplete: 'off' });
  phIn.value = '';
  const goBtn = mkBtn('确认恢复出厂设置', 'btn-danger', async () => {
    clr(errHost);
    if (phIn.value.trim() !== 'RESET') { errHost.appendChild(renderAlert('warn', '确认词不匹配', '请输入大写 RESET。')); return; }
    goBtn.disabled = true; goBtn.textContent = '正在执行重置…';
    try {
      await ctx.api.post('/api/system/factory-reset', { confirm_phrase: 'FACTORY-RESET' });
      ctx.store.closeModal();
      ctx.store.toast('已受理恢复出厂设置，设备即将重启…', 'warn');
    } catch (err) {
      errHost.appendChild(renderAlert('danger', '恢复出厂失败', String(err?.message || err)));
      goBtn.disabled = false; goBtn.textContent = '确认恢复出厂设置';
    }
  }, { disabled: true });
  phIn.addEventListener('input', () => { clr(errHost); goBtn.disabled = phIn.value.trim() !== 'RESET'; });

  ctx.store.openModal(
    '恢复出厂设置确认',
    stk(14,
      renderAlert('danger', '不可逆操作', '将清除全部用户配置并重启恢复出厂默认。'),
      nandRo ? renderAlert('info', '只读守卫提示', '仅安全清理用户配置层。') : null,
      errHost,
      mkField('输入确认词 RESET 解锁', phIn)
    ),
    modalFoot(ctx, goBtn)
  );
}

async function renderMaintenanceTab(ctx, reload) {
  const [cronData, genData] = await Promise.all([ctx.api.get('/api/system/cron').catch(() => ({ content: '' })), ctx.api.get('/api/system/general').catch(() => ({}))]);
  const raw = String(cronData?.content || '');
  const rows = parseCron(raw);
  const rb = rows.find((e) => e.isReboot) || null;
  const nandRo = Boolean(genData?.heyang_nand_read_only_guard);

  return h('div', { class: 'stack' },
    renderCard(
      headRow(
        row(8, h('h3', null, '定时重启与计划任务'), renderBadge(rb ? 'ok' : 'muted', rb ? '已开启' : '未开启')),
        mkBtn('编辑计划任务', 'btn-sm btn-primary', () => openCronModal(ctx, raw, reload))
      ),
      stk(12,
        rb ? renderAlert('ok', '定时重启已生效', `${fmtRebootDesc(rb)}（${rb.schedule}）`) : null,
        renderDataTable([
          { key: 'schedule', label: '计划周期', mono: true },
          { key: 'command', label: '执行命令', mono: true },
          { key: 'isReboot', label: '类型', align: 'right', render: (r) => renderBadge(r.isReboot ? 'info' : 'muted', r.isReboot ? '定时重启' : '自定义') },
        ], rows, '暂无定时重启或计划任务')
      )
    ),
    renderCard(
      '电源与出厂恢复',
      stk(12,
        h('div', { class: 'switch-row' }, h('div', null, h('div', { style: { fontWeight: 620 } }, '重新启动路由器'), mkHint('安全重启设备，约 60 秒恢复')), mkBtn('安全重启', 'btn-danger', () => openRebootModal(ctx))),
        h('div', { class: 'switch-row' }, h('div', null, h('div', { style: { fontWeight: 620, color: 'var(--red)' } }, '恢复出厂设置'), mkHint('清空全部用户配置（需输入 RESET）')), mkBtn('恢复出厂设置', 'btn-danger', () => openResetModal(ctx, nandRo)))
      )
    )
  );
}

// ---------------------------------------------------------------------------
// APK Package Manager (extensions / packages)
// ---------------------------------------------------------------------------

async function renderPackagesTab(ctx, reload, stateRef) {
  const data = await ctx.api.get('/api/system/packages');
  const pkgs = Array.isArray(data?.packages) ? data.packages : [];
  const catalog = Array.isArray(data?.catalog) ? data.catalog : [];
  const repos = Array.isArray(data?.repositories) ? data.repositories : [];
  const locked = isReplay(ctx);
  const isCore = (p) => Boolean(p?.protected_core || CORE_PKGS.has(String(p?.name || '')));
  const coreCnt = pkgs.filter(isCore).length;
  const installedSet = new Set(pkgs.map((p) => String(p.name || '')));
  const CAT_LBL = { all: '全部', mesh_remote: '组网远程', storage_dl: '下载存储', net_tools: '网络工具', drivers_fs: '驱动与文件系统', proxy_sec: '代理与安全', system_core: '系统基础' };

  let filterKw = stateRef.pkgKeyword || '';
  let scope = stateRef.pkgScope || 'all';
  let cat = stateRef.pkgCat || 'all';

  const cntBadge = renderBadge('info', `${pkgs.length} 个`);
  const catHost = h('div', null);
  const tableHost = h('div', null);
  const searchHost = h('div', null);
  const cmdOutHost = h('div', null);

  function showCmdOut(title, output, tone = 'info') {
    clr(cmdOutHost);
    const txt = String(output || '').trim();
    if (!txt) return;
    cmdOutHost.appendChild(stk(8,
      h('div', { class: 'spread' }, renderBadge(tone, title), mkBtn('关闭日志', 'btn-sm btn-ghost', () => clr(cmdOutHost))),
      h('pre', { class: 'code-block', style: { maxHeight: '200px' } }, txt)
    ));
  }

  async function runPkgOp(btn, action, pkgSpec, okMsg) {
    if (locked) return;
    const orig = btn.textContent;
    btn.disabled = true; btn.textContent = action === 'install' ? '安装中…' : '执行中…';
    try {
      const payload = pkgSpec ? { action, package: pkgSpec, name: pkgSpec } : { action };
      const res = await ctx.api.post('/api/system/packages', payload);
      const out = res?.output || res?.stdout || res?.stderr || '';
      if (res?.ok === false || (res?.exit_code != null && Number(res.exit_code) !== 0)) {
        const msg = res?.message || res?.error || out || `退出码 ${res.exit_code}`;
        showCmdOut(`${action} 执行异常`, msg, 'danger');
        ctx.store.toast(`操作失败：${msg}`, 'danger');
        btn.disabled = false; btn.textContent = orig;
        return;
      }
      if (out) showCmdOut(okMsg, out, 'ok');
      ctx.store.toast(okMsg, 'ok');
      if (action === 'install' || action === 'remove') await reload();
      else { btn.disabled = false; btn.textContent = orig; }
    } catch (err) {
      const msg = String(err?.message || err);
      showCmdOut('操作失败', msg, 'danger');
      ctx.store.toast(`操作失败：${msg}`, 'danger');
      btn.disabled = false; btn.textContent = orig;
    }
  }

  function confirmRemove(pkg) {
    if (locked || isCore(pkg)) return;
    const errBox = h('div', null);
    const goBtn = mkBtn('确认卸载', 'btn-danger', async () => {
      clr(errBox); goBtn.disabled = true; goBtn.textContent = '正在卸载…';
      try {
        const res = await ctx.api.post('/api/system/packages', { action: 'remove', package: pkg.name, name: pkg.name });
        if (res?.ok === false || (res?.exit_code != null && Number(res.exit_code) !== 0)) {
          throw new Error(res?.message || res?.error || res?.output || `退出码 ${res.exit_code}`);
        }
        ctx.store.closeModal();
        ctx.store.toast(`已卸载 ${pkg.zh_name || pkg.name}`, 'warn');
        await reload();
      } catch (err) {
        errBox.appendChild(renderAlert('danger', '卸载失败', String(err?.message || err)));
        goBtn.disabled = false; goBtn.textContent = '确认卸载';
      }
    });
    ctx.store.openModal(
      '确认卸载软件包',
      stk(12, renderAlert('warn', '卸载确认', `确定卸载「${pkg.zh_name || pkg.name}」(${pkg.name} ${pkg.version || ''}) 吗？`), errBox),
      modalFoot(ctx, goBtn)
    );
  }

  const pkgNameCell = (r, showCore = false) => h('div', { class: 'stack', style: { gap: '2px' } },
    row(6,
      h('strong', null, r.zh_name && r.zh_name !== r.name ? r.zh_name : r.name),
      r.category && CAT_LBL[r.category] ? renderBadge(r.category === 'system_core' ? 'muted' : 'info', CAT_LBL[r.category]) : null,
      showCore && isCore(r) ? renderBadge('ok', '核心保护') : null
    ),
    h('span', { class: 'mono', style: { fontSize: '12px', color: 'var(--muted)' } }, r.name)
  );

  function renderCatalogTable() {
    const rows = cat === 'all' ? catalog : catalog.filter((c) => c.category === cat);
    clr(catHost);
    catHost.appendChild(renderDataTable([
      { key: 'name', label: '软件名称 / 包名', render: (r) => pkgNameCell(r, false) },
      { key: 'zh_desc', label: '中文说明', render: (r) => r.zh_desc || '--' },
      {
        key: 'act',
        label: '操作',
        align: 'right',
        render: (r) => {
          const inst = Boolean(r.installed) || installedSet.has(r.name);
          if (inst) {
            return row(6, renderBadge('ok', '已安装'), !isCore(r) ? mkBtn('卸载', 'btn-sm btn-danger', () => confirmRemove(r), { disabled: locked }) : null);
          }
          const spec = Array.isArray(r.install_pkgs) && r.install_pkgs.length ? r.install_pkgs.join(',') : r.name;
          const ib = mkBtn('一键安装', 'btn-sm btn-primary', () => runPkgOp(ib, 'install', spec, `已安装 ${r.zh_name || r.name}`), { disabled: locked });
          return ib;
        },
      },
    ], rows, '当前分类暂无推荐软件'));
  }

  function renderInstalledTable() {
    const q = filterKw.trim().toLowerCase();
    const rows = pkgs.filter((p) => {
      const core = isCore(p);
      if (scope === 'core' && !core) return false;
      if (scope === 'removable' && core) return false;
      if (!q) return true;
      return `${p.name || ''} ${p.zh_name || ''} ${p.zh_desc || ''} ${p.version || ''} ${p.description || ''}`.toLowerCase().includes(q);
    });
    cntBadge.textContent = rows.length === pkgs.length ? `${pkgs.length} 个` : `匹配 ${rows.length} / ${pkgs.length}`;
    clr(tableHost);
    tableHost.appendChild(renderDataTable([
      { key: 'name', label: '软件名称 / 包名', render: (r) => pkgNameCell(r, true) },
      { key: 'version', label: '版本', mono: true },
      {
        key: 'description',
        label: '大小 / 中文说明',
        render: (r) => {
          const sz = Number(r.size_bytes ?? r.installed_size ?? r.size ?? 0);
          const desc = r.zh_desc || r.description || '';
          return [sz > 0 ? fmtBytes(sz) : '', desc].filter(Boolean).join(' · ') || '--';
        },
      },
      {
        key: 'act',
        label: '操作',
        align: 'right',
        render: (r) => (isCore(r)
          ? h('span', { title: '核心包防误删锁定' }, renderBadge('info', '已锁定'))
          : mkBtn('卸载', 'btn-sm btn-danger', () => confirmRemove(r), { disabled: locked })),
      },
    ], rows, q ? `未找到「${filterKw}」` : '暂无已安装软件包'));
  }

  const queryIn = h('input', { class: 'input', type: 'search', style: { flex: '1', minWidth: '210px', height: '36px' }, placeholder: '搜索中文或英文包名（如 穿透、组网、测速、磁盘、ddnsto、iperf3）…' });

  const searchBtn = mkBtn('搜索软件源', 'btn-primary', async () => {
    if (locked) return;
    const q = queryIn.value.trim();
    if (!q || q.startsWith('-') || q.length > 96) {
      ctx.store.toast('请输入有效的中英文搜索关键词', 'warn');
      return;
    }
    searchBtn.disabled = true; searchBtn.textContent = '搜索中…';
    clr(searchHost);
    try {
      const res = await ctx.api.post('/api/system/packages', { action: 'search', query: q, keyword: q, package: q });
      const raw = Array.isArray(res?.results) ? res.results : Array.isArray(res?.packages) ? res.packages : [];
      const normRows = raw.map((it) => (typeof it === 'string'
        ? { name: it, version: '--', description: '', zh_name: it, zh_desc: '' }
        : {
          name: String(it.name || ''),
          version: String(it.version || '--'),
          description: String(it.description || ''),
          zh_name: String(it.zh_name || it.name || ''),
          zh_desc: String(it.zh_desc || it.description || ''),
          category: String(it.category || ''),
          install_pkgs: Array.isArray(it.install_pkgs) ? it.install_pkgs : null,
          installed: Boolean(it.installed),
        })).filter((r) => r.name);
      if (normRows.length) {
        searchHost.appendChild(renderDataTable([
          { key: 'name', label: '软件名称 / 包名', render: (r) => pkgNameCell(r, false) },
          { key: 'version', label: '版本', mono: true },
          { key: 'zh_desc', label: '中文说明', render: (r) => r.zh_desc || r.description || '--' },
          {
            key: 'act',
            label: '操作',
            align: 'right',
            render: (r) => {
              if (r.installed || installedSet.has(r.name)) return renderBadge('ok', '已安装');
              const spec = r.install_pkgs?.length ? r.install_pkgs.join(',') : r.name;
              const ib = mkBtn('一键安装', 'btn-sm btn-primary', () => runPkgOp(ib, 'install', spec, `已安装 ${r.zh_name || r.name}`), { disabled: locked });
              return ib;
            },
          },
        ], normRows, '未找到匹配软件包'));
      } else if (res?.output) {
        showCmdOut(`搜索结果 (${q})`, res.output, 'info');
      } else {
        searchHost.appendChild(h('div', { class: 'empty-box' }, `软件源中未找到匹配「${q}」的软件包（可先点击右上角「刷新软件源」）`));
      }
    } catch (err) {
      searchHost.appendChild(renderAlert('danger', '搜索失败', String(err?.message || err)));
    } finally {
      searchBtn.disabled = locked; searchBtn.textContent = '搜索软件源';
    }
  }, { disabled: locked });

  const installDirectBtn = mkBtn('按包名直装', '', () => {
    const pkg = queryIn.value.trim();
    if (!pkg || !PKG_NAME_RE.test(pkg)) {
      ctx.store.toast('按包名直装仅允许英文包名（字母、数字及 . _ + -）', 'warn');
      return;
    }
    return runPkgOp(installDirectBtn, 'install', pkg, `已安装软件包 ${pkg}`);
  }, { disabled: locked });

  const updateBtn = mkBtn('刷新软件源', 'btn-sm', () => runPkgOp(updateBtn, 'update', '', '软件源索引已刷新'), { disabled: locked });

  const filterIn = h('input', {
    class: 'input filter-input', type: 'search', placeholder: '输入中文或包名筛选已装软件…', value: filterKw,
    onInput: (e) => { filterKw = e.target.value; stateRef.pkgKeyword = filterKw; renderInstalledTable(); },
  });
  filterIn.value = filterKw;

  const catCounts = (k) => (k === 'all' ? catalog.length : catalog.filter((c) => c.category === k).length);
  const catBar = mkPills([
    ['all', `全部 (${catCounts('all')})`],
    ['mesh_remote', `组网远程 (${catCounts('mesh_remote')})`],
    ['storage_dl', `下载存储 (${catCounts('storage_dl')})`],
    ['net_tools', `网络工具 (${catCounts('net_tools')})`],
    ['drivers_fs', `驱动与文件系统 (${catCounts('drivers_fs')})`],
    ['proxy_sec', `代理与安全 (${catCounts('proxy_sec')})`],
  ], cat, (id) => { cat = id; stateRef.pkgCat = id; renderCatalogTable(); });

  const scopeBar = mkPills([
    ['all', `全部 (${pkgs.length})`],
    ['removable', `可卸载 (${pkgs.length - coreCnt})`],
    ['core', `核心保护 (${coreCnt})`],
  ], scope, (id) => { scope = id; stateRef.pkgScope = id; renderInstalledTable(); });

  renderCatalogTable();
  renderInstalledTable();

  return h('div', { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('精选中文软件', String(catalog.length), '官方签名源 + 25.12 源', 'info'),
      renderStatTile('已安装软件包', String(pkgs.length), `核心防砖锁定 ${coreCnt} 个`, 'ok'),
      renderStatTile('软件源仓库', String(repos.length), 'APK 签名软件源', 'neutral')
    ),
    renderCard(
      headRow(
        row(8, h('h3', null, '软件源中文商店（按分类一键安装）'), renderBadge('info', String(data?.package_manager || 'apk').toUpperCase())),
        row(8, updateBtn, mkBtn('刷新列表', 'btn-sm', reload))
      ),
      stk(12,
        locked ? renderAlert('info', '只读回放模式', '已锁定软件包安装、更新与卸载。') : null,
        row(8, queryIn, searchBtn, installDirectBtn),
        searchHost,
        cmdOutHost,
        catBar,
        catHost
      )
    ),
    renderCard(
      headRow(row(10, h('h3', null, '已安装软件包'), cntBadge), filterIn),
      stk(14, scopeBar, tableHost)
    )
  );
}

// ---------------------------------------------------------------------------
// View Entrypoint
// ---------------------------------------------------------------------------

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'artifacts' ? 'backup'
    : subRoute === 'processes' ? 'logs'
    : subRoute === 'cron' ? 'maintenance'
    : subRoute === 'setup' ? 'setup'
    : subRoute === 'extensions' || subRoute === 'packages' ? 'extensions'
    : subRoute === 'general' || subRoute === 'ledger' ? 'ota'
    : subRoute;
  const active = VALID_SUBVIEWS.has(norm) ? norm : 'ota';
  const host = h('div', { class: 'stack' });
  const stateRef = { serviceKeyword: '', serviceScope: 'all', pkgKeyword: '', pkgScope: 'all' };

  async function paint() {
    clr(host);
    try {
      if (active === 'setup') host.appendChild(await renderSetupWizardView(ctx));
      else if (active === 'ota') host.appendChild(await renderOtaTab(ctx, paint));
      else if (active === 'services') host.appendChild(await renderServicesTab(ctx, paint, stateRef));
      else if (active === 'logs') host.appendChild(await renderLogsTab(ctx, subRoute === 'processes' ? 'processes' : 'syslog'));
      else if (active === 'backup') host.appendChild(await renderBackupTab(ctx, paint));
      else if (active === 'extensions') host.appendChild(await renderPackagesTab(ctx, paint, stateRef));
      else host.appendChild(await renderMaintenanceTab(ctx, paint));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return host;
}
