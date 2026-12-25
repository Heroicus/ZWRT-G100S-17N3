// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0.0 System Settings: General & OTA, Services & Cron, Logs & Processes, Backup & Maintenance

import {
  h,
  copyText,
  createAutoRefresh,
  preserveUiState,
  clearEl as clr,
  renderButton as mkB,
  renderSelect as mkSel,
  exportStamp as nowStamp,
  downloadBlob,
  renderModalActions as mFoot,
  renderSwitchRow as swRow,
  fmtBytes,
  fmtDuration,
  renderAlert as A,
  renderBadge as B,
  renderCard as C,
  renderDataTable as T,
  renderStatTile as S,
} from '../../lib/ui-kit.js';
import { renderBrandLogoSvg } from '../../lib/icons.js';
import { normalizeTxPayload, formatTxDomains } from '../../lib/api.js';
import { renderSetupWizardView } from './setup.js';
import { renderAppStoreTab } from './app-store.js';

const PLUGS = [
  ['ddnsto', 'DDNSTO 远程'], ['swanctl', 'IPsec 网关'], ['ttyd', '网页终端'], ['ksmbd', 'SMB 共享'],
  ['miniupnpd', 'UPnP 映射'], ['ddns', '动态域名'], ['usteer', 'Wi-Fi 漫游'], ['zte-fttrd', 'FTTR 从光猫'],
  ['zmeshd', 'ZMesh 组网'], ['zmesh-agent', 'ZMesh 代理'], ['prplmesh', 'EasyMesh (prplMesh)'],
  ['sqm-npu', '智能流控 SQM'], ['g100s-lowlat', '低延迟加速'],
];

const TZS = [
  ['Asia/Shanghai', 'CST-8', '中国标准', '+8'], ['Asia/Hong_Kong', 'HKT-8', '中国香港', '+8'],
  ['Asia/Taipei', 'CST-8', '中国台北', '+8'], ['Asia/Singapore', 'SGT-8', '新加坡', '+8'],
  ['Asia/Tokyo', 'JST-9', '东京', '+9'], ['Asia/Seoul', 'KST-9', '首尔', '+9'],
  ['Australia/Sydney', 'AEST-10', '悉尼', '+10'], ['UTC', 'UTC0', '协调世界时', '+0'],
  ['Europe/London', 'GMT0', '伦敦', '+0'], ['Europe/Berlin', 'CET-1', '柏林', '+1'],
  ['America/New_York', 'EST5', '纽约', '-5'], ['America/Los_Angeles', 'PST8', '洛杉矶', '-8'],
].map(([z, t, c, o]) => ({ z, t, l: `${c} (UTC${o}) · ${z}` }));

const WDAYS = '日一二三四五六'.split('').map((d, i) => [String(i), `每周${d}`]);
const RB_MARK = '# ferro-auto-reboot';
const RB_MARKS = new Set(['# ferro-auto-reboot', '# ferro-scheduled-reboot', '# FerroOS 定时重启']);
const RB_CMD = 'sleep 70 && touch /etc/banner && /sbin/reboot';
const isRbCmd = (c) => c === RB_CMD || c === 'sleep 70 && touch /etc/banner && reboot';
const HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$/;
const OTA_CH = 1048576;
const OTA_MAX = 67108864;
const CPU_MAX = 1200000;
const DEF_F = [500000, 688128, 900000, 1000000, 1100000, 1200000];
const GOV = { performance: '满速运行', schedutil: '自动调频', ondemand: '按需调频', powersave: '节能模式', conservative: '保守调频', userspace: '手动定频' };
const T15 = { timeoutMs: 15000 };
const T30 = { timeoutMs: 30000 };
const ST_BRK = { wordBreak: 'break-all' };
const ST_WRAP = { gap: '10px', flexWrap: 'wrap' };
const ST_END = { justifyContent: 'flex-end' };
const MN = { class: 'mono' };
const MN_B = { class: 'mono sys-brk' };
const MN_S = { class: 'mono t-caption sys-brk' };

const p2 = (n) => String(n).padStart(2, '0');
const isRo = (ctx) => Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');
const fld = (l, ...k) => h('div', { class: 'field' }, h('label', null, l), ...k);
const hint = (t) => h('span', { class: 'hint' }, t);
const stk = (g, ...k) => h('div', { class: 'stack', style: { gap: `${g}px` } }, ...k);
const row = (g, ...k) => h('div', { class: 'row', style: { gap: `${g}px` } }, ...k);
const hd = (l, r) => h('div', { class: 'spread', style: { width: '100%' } }, l, r);
const dot = (t) => h('span', { class: `status-dot${t ? ` is-${t}` : ''}`, 'aria-hidden': 'true' });
const kv = (ps) => h('dl', { class: 'kv-list' }, ...ps.flatMap(([k, v, a]) => [h('dt', null, k), h('dd', a || null, v)]));
const det = (t, b, body, open) => h('details', { class: 'details-card', open: open || null }, h('summary', null, row(8, h('span', null, t), b || null)), h('div', { class: 'details-body' }, body));
const errRetry = (t, m, fn) => A('danger', t, stk(8, h('span', null, m), mkB('重试', 'btn-sm', fn)));
const mkTabs = (its, cur, lbl, onPick) => {
  const mp = new Map();
  const el = h('div', { class: 'subtabs', role: 'tablist', 'aria-label': lbl }, ...its.map(([id, l]) => {
    const b = h('button', { type: 'button', role: 'tab', class: `subtab${cur === id ? ' active' : ''}`, 'aria-selected': String(cur === id), onClick: () => onPick(id) }, l);
    mp.set(id, b); return b;
  }));
  const sync = (id) => { for (const [k, b] of mp) { b.className = `subtab${k === id ? ' active' : ''}`; b.setAttribute('aria-selected', String(k === id)); } };
  return { el, sync };
};
const sel = (opts, val, cls = 'select', a) => mkSel(opts, val, { class: cls, ...a });
const errS = (e) => String(e?.message || e);
const fMhz = (k) => (Number.isFinite(+k) && +k > 0 ? `${Math.round(+k / 1000)} MHz` : '--');
const fGov = (g) => { const k = String(g || '').trim().toLowerCase(); return GOV[k] || k || '未采集'; };
const nearF = (a, t) => (!a.length || a.includes(t) ? t : a.reduce((b, f) => (Math.abs(f - t) < Math.abs(b - t) ? f : b), a[0]));
const clock = () => new Date().toTimeString().slice(0, 8);
const fmtVer = (r) => String(r || '').trim().replace(/^v/i, '').replace(/^(\d+\.\d+)\.0(?=$|-)/, '$1');
const fVer = (r) => { const v = fmtVer(r); return !v || v.toLowerCase() === 'n/a' ? '待采集' : v; };
const fTopo = (t) => (t === 'single_ubi_no_rescue' ? '单系统 UBI（无救援分区）' : t === 'single_ubi_with_rescue' ? '单系统 UBI（含救援分区）' : '标准 UBI');
const fProc = (r) => ({ R: ['ok', '运行中 (R)'], S: ['muted', '休眠 (S)'], I: ['muted', '空闲 (I)'], D: ['warn', '磁盘等待 (D)'], T: ['warn', '暂停 (T)'], Z: ['danger', '僵尸 (Z)'] }[String(r || '').trim().charAt(0).toUpperCase()] || ['muted', r || '常规']);

function mkPills(items, cur, onPick) {
  const m = new Map();
  return h('div', { class: 'scenario-pills' }, ...items.map(([id, l]) => {
    const b = h('button', {
      type: 'button',
      class: `scenario-pill${cur === id ? ' active' : ''}`,
      onClick: () => { for (const [k, n] of m) n.className = `scenario-pill${k === id ? ' active' : ''}`; onPick(id); },
    }, l);
    m.set(id, b);
    return b;
  }));
}

function logLvl(s) {
  const t = String(s || '');
  if (/(?:\b(?:err|error|crit|critical|alert|emerg|panic|fatal|oops|segfault|failed|failure|bug)\b|\.(?:err|crit|alert|emerg)\b)/i.test(t)) return 'error';
  if (/(?:\b(?:warn|warning|notice|degraded|timeout|timed out|retry|dropped)\b|\.(?:warn|warning)\b)/i.test(t)) return 'warn';
  return 'info';
}

function saveTxt(name, content) {
  if (typeof Blob === 'undefined' || typeof URL?.createObjectURL !== 'function') return false;
  return downloadBlob(new Blob([String(content || '')], { type: 'text/plain;charset=utf-8' }), name);
}

function on401(ctx, res) {
  if (res?.status === 401 && ctx.store?.setState) {
    ctx.api?.setCsrf?.('');
    ctx.store.setState((cur) => ({ auth: { ...cur.auth, checked: true, authenticated: false, username: '', csrfToken: '' } }));
  }
}

async function fetchTimed(url, opts, ms) {
  const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  let to = false;
  const sig = opts?.signal;
  const onAb = () => { if (ctrl) ctrl.abort(); };
  if (sig && ctrl) { if (sig.aborted) ctrl.abort(); else sig.addEventListener('abort', onAb, { once: true }); }
  const tm = ctrl && ms > 0 ? setTimeout(() => { to = true; ctrl.abort(); }, ms) : null;
  try {
    return await fetch(url, { credentials: 'same-origin', ...opts, signal: ctrl ? ctrl.signal : sig });
  } catch (e) {
    if (to) throw new Error(`请求超时 (${Math.round(ms / 1000)}s)`);
    throw e;
  } finally {
    if (tm) clearTimeout(tm);
    if (sig) sig.removeEventListener('abort', onAb);
  }
}

// ---------------------------------------------------------------------------
// Safe Crontab Parser & Managed Scheduled Reboot (preserves user rules!)
// ---------------------------------------------------------------------------

function parseCron(raw) {
  const out = [];
  let mg = false;
  for (const ln of String(raw || '').split(/\r?\n/)) {
    const t = ln.trim();
    if (!t) continue;
    if (RB_MARKS.has(t)) { mg = true; continue; }
    if (t.startsWith('#')) { mg = false; continue; }
    const lo = t.toLowerCase();
    const hasInlineMark = lo.includes('# ferro-auto-reboot') || lo.includes('# ferro-scheduled-reboot');
    const clean = hasInlineMark ? t.replace(/\s+#\s*ferro-(?:auto|scheduled)-reboot\b.*$/i, '').trim() : t;
    const p = clean.split(/\s+/);
    if (p.length < 6) { mg = false; continue; }
    const command = p.slice(5).join(' ');
    const isReboot = mg || hasInlineMark || isRbCmd(command);
    mg = false;
    out.push({ raw: t, min: p[0], hour: p[1], dom: p[2], mon: p[3], dow: p[4], schedule: p.slice(0, 5).join(' '), command, isReboot });
  }
  return out;
}

function fRbDesc(e) {
  if (!e) return '未开启';
  const hh = /^\d+$/.test(e.hour) ? p2(e.hour) : e.hour;
  const mm = /^\d+$/.test(e.min) ? p2(e.min) : e.min;
  if (e.dom === '*' && e.mon === '*' && e.dow === '*') return `每天 ${hh}:${mm}`;
  if (e.dom === '*' && e.mon === '*') {
    const w = WDAYS.find(([v]) => v === e.dow || (e.dow === '7' && v === '0'));
    if (w) return `${w[1]} ${hh}:${mm}`;
  }
  return `表达式 ${e.schedule}`;
}

function upsertRebootCron(raw, mode, dow, hr, mn) {
  const kept = [];
  let skip = false;
  for (const ln of String(raw || '').split(/\r?\n/)) {
    const t = ln.trim();
    const lo = t.toLowerCase();
    if (lo.includes('# ferro-auto-reboot') || lo.includes('# ferro-scheduled-reboot')) {
      skip = RB_MARKS.has(t);
      continue;
    }
    if (RB_MARKS.has(t)) { skip = true; continue; }
    if (skip) {
      if (!t) continue;
      skip = false;
      if (!t.startsWith('#')) continue;
    }
    if (t && !t.startsWith('#')) {
      const p = t.split(/\s+/);
      if (p.length >= 6 && isRbCmd(p.slice(5).join(' '))) continue;
    }
    kept.push(ln);
  }
  while (kept.length && !kept[kept.length - 1].trim()) kept.pop();
  if (mode === 'daily' || mode === 'weekly') {
    const parsedHr = Number(hr);
    const parsedMn = Number(mn);
    const safeHr = Number.isFinite(parsedHr) ? Math.max(0, Math.min(23, Math.trunc(parsedHr))) : 4;
    const safeMn = Number.isFinite(parsedMn) ? Math.max(0, Math.min(59, Math.trunc(parsedMn))) : 0;
    if (kept.length) kept.push('');
    kept.push(`${safeMn} ${safeHr} * * ${mode === 'weekly' ? String(dow || '0') : '*'} ${RB_CMD} ${RB_MARK}`);
  }
  return kept.length ? `${kept.join('\n')}\n` : '';
}

function checkCron(raw) {
  const ls = String(raw || '').split(/\r?\n/);
  for (let i = 0; i < ls.length; i++) {
    const t = ls[i].trim();
    if (t && !t.startsWith('#') && t.split(/\s+/).length < 6) return `第 ${i + 1} 行格式无效（需 5 个时间字段加命令）`;
  }
  return '';
}

// ---------------------------------------------------------------------------
// Binary Upload + Boot-ID Verified Reboot Probe
// ---------------------------------------------------------------------------

async function uploadBin(ctx, url, buf, { signal, ct = 'application/octet-stream', timeoutMs = 60000 } = {}) {
  if (isRo(ctx)) throw new Error('回放只读态禁止上传');
  if (typeof fetch !== 'function') throw new Error('环境不支持二进制上传');
  const csrf = ctx.api?.getCsrf?.() || ctx.store?.getState?.()?.auth?.csrfToken || '';
  const headers = { Accept: 'application/json', 'Content-Type': ct, 'X-Ferro-View-Mode': 'live', ...(csrf ? { 'X-Ferro-CSRF': csrf } : {}) };
  const res = await fetchTimed(url, { method: 'POST', headers, body: buf, signal }, timeoutMs);
  const txt = await res.text();
  let d = null;
  if (txt) { try { d = JSON.parse(txt); } catch (_) { d = { raw: txt }; } }
  if (!res.ok) { on401(ctx, res); throw new Error(d?.message || d?.error || `上传失败 (HTTP ${res.status})`); }
  return d || { ok: true };
}

async function readBootId() {
  if (typeof fetch !== 'function') return '';
  try {
    const res = await fetchTimed('/api/healthz', { method: 'GET', cache: 'no-store' }, 2500);
    if (!res?.ok) return '';
    const d = await res.json().catch(() => null);
    return String(d?.boot_id || '').trim();
  } catch (_) { return ''; }
}

function mountProbe(ctx, host, getCard, { waitSec = 60, title, detail, prevBootId = '', targetVersion = '', onBadge }) {
  let tm = null; let sec = 0; let seenDown = false; let okBack = false; let busy = false;
  const baseBoot = String(prevBootId || '').trim();
  const stop = () => { if (tm) { clearInterval(tm); tm = null; } };
  const reloadPage = () => { if (typeof location !== 'undefined' && typeof location.reload === 'function') location.reload(); };
  if (onBadge) onBadge('warn', '重启恢复中');

  const cdEl = h('strong', { class: 'mono t-sub' }, `预计剩余 ${waitSec} 秒`);
  const stEl = hint('重启中，请勿断电…');
  const fill = h('div', { style: { width: '4%', background: 'var(--amber-dot)' } });
  const alHost = h('div', null, A('warn', title, detail));
  const reBtn = mkB('立即检测恢复', 'btn-sm', () => (okBack ? reloadPage() : probe(true)), { style: { display: 'none' } });

  async function probe(manual = false) {
    if (okBack || busy || typeof fetch !== 'function') return;
    busy = true;
    if (manual) stEl.textContent = '正在核验设备启动 ID…';
    try {
      const res = await fetchTimed('/api/healthz', { method: 'GET', cache: 'no-store' }, 2500);
      if (res && res.ok) {
        const d = await res.json().catch(() => null);
        const cur = String(d?.boot_id || '').trim();
        const chg = Boolean(baseBoot && cur && cur !== baseBoot);
        if (baseBoot ? chg : seenDown) {
          okBack = true; stop();
          if (onBadge) onBadge('ok', '已上线');
          fill.style.width = '100%'; fill.style.background = 'var(--green-dot)';
          cdEl.textContent = '设备已完成重启并上线';
          stEl.textContent = chg ? `已验证新启动 ID (${cur.slice(0, 8)})` : '断连后重新上线';
          clr(alHost);
          alHost.appendChild(A('ok', '路由器已恢复在线', targetVersion ? `刷新后核对目标版本 ${targetVersion}。` : '即将自动刷新页面…'));
          reBtn.textContent = '立即刷新'; reBtn.className = 'btn btn-sm btn-primary'; reBtn.style.display = 'inline-flex';
          ctx.store.toast('路由器已重启上线', 'ok');
          setTimeout(reloadPage, 1600);
        } else if (manual || sec >= waitSec) {
          stEl.textContent = '服务仍在线，尚未检测到新启动会话（可能仍在准备重启）。';
          reBtn.style.display = 'inline-flex';
        }
      } else { seenDown = true; stEl.textContent = '设备断连重启中，自动探活…'; }
    } catch (_) { seenDown = true; stEl.textContent = '路由器重启初始化中，自动探活…'; }
    finally { busy = false; }
  }

  clr(host);
  host.appendChild(alHost);
  host.appendChild(stk(8, h('div', { class: 'spread' }, cdEl, stEl), h('div', { class: 'pbar' }, fill), h('div', { class: 'row', style: ST_END }, reBtn)));

  if (typeof setInterval === 'function') {
    tm = setInterval(() => {
      const card = getCard();
      if (card && card.isConnected === false) { stop(); return; }
      sec += 1;
      const rem = Math.max(0, waitSec - sec);
      fill.style.width = `${Math.min(98, Math.max(4, Math.round((sec / waitSec) * 100)))}%`;
      cdEl.textContent = rem > 0 ? `预计剩余 ${rem} 秒` : (seenDown ? '等待控制面恢复…' : '等待设备重启确认…');
      if (rem === 0) reBtn.style.display = 'inline-flex';
      if (sec >= 12 && sec % 3 === 0) probe(false);
    }, 1000);
  }
  return stop;
}

// ---------------------------------------------------------------------------
// View 1: General Settings, CPU Freq, Online OTA & Collapsed Local Flash
// ---------------------------------------------------------------------------

function genCard(ctx, g, genErr, ota, reload) {
  const dis = isRo(ctx) || Boolean(genErr);
  const hIn = h('input', { class: 'input mono', type: 'text', value: g.hostname, disabled: dis, placeholder: '如 FerroOS-Router' });
  hIn.value = g.hostname;
  const opts = TZS.some((o) => o.z === g.zonename) ? TZS : [{ z: g.zonename, t: g.timezone, l: `${g.zonename} (${g.timezone})` }, ...TZS];
  const zSel = sel(opts.map((o) => [o.z, o.l]), g.zonename, 'select', { disabled: dis });
  const tIn = h('input', { class: 'input mono', type: 'text', value: g.timezone, disabled: dis, placeholder: 'CST-8' });
  tIn.value = g.timezone;
  zSel.addEventListener('change', () => { const hit = opts.find((o) => o.z === zSel.value); if (hit) tIn.value = hit.t; });
  const ntpChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(g.ntp_enabled), disabled: dis });
  ntpChk.checked = Boolean(g.ntp_enabled);
  const ntpIn = h('input', { class: 'input mono', type: 'text', value: (g.ntp_servers || []).join(', '), disabled: dis, placeholder: 'ntp.aliyun.com, ntp.tencent.com' });
  ntpIn.value = (g.ntp_servers || []).join(', ');

  const errBox = h('div', null);
  const svBtn = mkB('保存设置', 'btn-sm btn-primary', async () => {
    if (dis) return;
    clr(errBox);
    const hostname = hIn.value.trim();
    const zonename = zSel.value.trim() || 'Asia/Shanghai';
    const timezone = tIn.value.trim() || 'CST-8';
    const ntp_enabled = Boolean(ntpChk.checked);
    const ntp_servers = ntpIn.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    if (!hostname || hostname.length > 63 || !HOST_RE.test(hostname)) {
      errBox.appendChild(A('warn', '主机名无效', '须符合 RFC 1123（字母/数字/-/.，1~63 位，不支持 _）。'));
      return;
    }
    svBtn.disabled = true; svBtn.textContent = '保存中…';
    try {
      await ctx.api.post('/api/system/general', { hostname, timezone, zonename, ntp_enabled, ntp_servers }, T15);
      ctx.store.toast(`常规设置已保存 (${hostname})`, 'ok');
      if (reload) await reload();
    } catch (e) {
      errBox.appendChild(A('danger', '保存失败', errS(e)));
      svBtn.disabled = dis; svBtn.textContent = '保存设置';
    }
  }, { disabled: dis });

  return C(
    hd(row(8, h('h3', null, '设备与常规设置'), B('muted', ota.board_id || ctx.board?.board_id || 'Router')), svBtn),
    stk(12,
      genErr ? errRetry('读取常规设置失败', genErr, reload) : null,
      errBox,
      fld('路由器主机名', hIn, hint('字母、数字、- 与 .（RFC 1123）')),
      fld('地区与时区', zSel),
      fld('POSIX 时区', tIn, hint('切换地区自动同步')),
      swRow('NTP 时间同步', g.current_time_utc ? `UTC ${g.current_time_utc}` : '自动校时', ntpChk),
      fld('NTP 服务器', ntpIn, hint('多个地址用逗号或空格分隔')),
      h('div', { class: 'soft-panel spread', style: { gap: '10px' } },
        h('div', null, h('div', { class: 'sub-head' }, '一键满速优化向导'), hint('Wi-Fi 7 固定信道、NPU 卸载与 DNS 体检')),
        mkB('打开向导', 'btn-sm', () => ctx.store.navigate('system/setup'))
      )
    )
  );
}

function cpuCard(ctx, g, genErr, reload) {
  const cf = g.cpufreq && typeof g.cpufreq === 'object' ? g.cpufreq : {};
  const safeMax = Math.min(CPU_MAX, Number(cf.safe_max_khz || (g.cpu_opp_max_mhz || 1200) * 1000) || CPU_MAX);
  const fSet = new Set();
  for (const f of Array.isArray(cf.available_freqs_khz) ? cf.available_freqs_khz : []) {
    const n = +f;
    if (Number.isFinite(n) && n > 0 && n <= safeMax) fSet.add(Math.round(n));
  }
  if (!fSet.size) for (const f of DEF_F) if (f <= safeMax) fSet.add(f);
  const freqs = [...fSet].sort((a, b) => a - b);
  const lowF = freqs[0] || 500000;
  const ecoF = freqs.includes(688128) ? 688128 : (freqs[1] || lowF);
  const hiF = freqs[freqs.length - 1] || safeMax;

  const govs = (Array.isArray(cf.available_governors) ? cf.available_governors : []).map((x) => String(x || '').trim().toLowerCase()).filter(Boolean);
  const hasG = (x) => !govs.length || govs.includes(x);
  const hasPs = govs.includes('powersave');
  const autoG = hasG('schedutil') ? 'schedutil' : (hasG('ondemand') ? 'ondemand' : (govs[0] || 'schedutil'));
  const ecoMax = hasPs ? hiF : ecoF;

  const curK = Number(cf.cur_freq_khz || 0) || (g.cpu_cur_mhz != null ? +g.cpu_cur_mhz * 1000 : 0);
  const curG = String(cf.governor || cf.saved_governor || '').trim().toLowerCase();
  const dis = isRo(ctx) || Boolean(genErr);
  const iMin = nearF(freqs, Number(cf.saved_min_khz || cf.min_freq_khz || lowF));
  const iMax = Math.max(iMin, nearF(freqs, Number(cf.saved_max_khz || cf.max_freq_khz || hiF)));

  const ps = [
    { id: 'perf', g: hasG('performance') ? 'performance' : autoG, l: '满速运行（推荐）', mn: nearF(freqs, 688128), mx: hiF },
    { id: 'auto', g: autoG, l: '自动调频', mn: nearF(freqs, 500000), mx: hiF },
    { id: 'eco', g: hasPs ? 'powersave' : autoG, l: '节能模式', mn: lowF, mx: ecoMax },
  ];
  const detId = (gv, mx) => (gv === 'performance' ? 'perf' : gv === 'powersave' ? 'eco' : (gv === 'schedutil' || gv === 'ondemand') ? (!hasPs && +mx <= ecoMax ? 'eco' : 'auto') : '');
  let selG = curG || ps[0].g;
  let actId = detId(curG, iMax);

  const mnS = sel(freqs.map((f) => [f, fMhz(f)]), iMin, 'select mono', { disabled: dis });
  const mxS = sel(freqs.map((f) => [f, f === hiF ? `${fMhz(f)}（安全上限）` : fMhz(f)]), iMax, 'select mono', { disabled: dis });
  const segM = new Map();
  const syncSeg = () => { for (const [id, b] of segM) { b.setAttribute('aria-pressed', String(actId === id)); b.className = actId === id ? 'subtab active' : 'subtab'; } };
  mnS.addEventListener('change', () => { if (+mnS.value > +mxS.value) mxS.value = mnS.value; actId = detId(selG, +mxS.value); syncSeg(); });
  mxS.addEventListener('change', () => { if (+mxS.value < +mnS.value) mnS.value = mxS.value; actId = detId(selG, +mxS.value); syncSeg(); });

  const seg = h('div', { role: 'group', 'aria-label': '处理器调频模式', class: 'subtabs cpu-presets' }, ...ps.map((p) => {
    const b = h('button', { type: 'button', disabled: dis, onClick: () => { if (dis) return; selG = p.g; actId = p.id; mnS.value = String(p.mn); mxS.value = String(Math.max(p.mn, p.mx)); syncSeg(); } }, p.l);
    segM.set(p.id, b);
    return b;
  }));
  syncSeg();

  const errBox = h('div', null);
  const apBtn = mkB('应用策略', 'btn-sm btn-primary', async () => {
    if (dis) return;
    clr(errBox);
    const mn = +mnS.value; const mx = +mxS.value;
    if (!Number.isFinite(mn) || !Number.isFinite(mx) || mn <= 0 || mn > mx || mx > safeMax) {
      errBox.appendChild(A('warn', '频率无效', `需满足 最小 <= 最大 <= ${fMhz(safeMax)}。`)); return;
    }
    apBtn.disabled = true; apBtn.textContent = '应用中…';
    try {
      const r = await ctx.api.post('/api/system/general', { action: 'set_cpufreq', governor: selG, min_freq_khz: mn, max_freq_khz: mx }, T15);
      ctx.store.toast(`调频已生效：${fGov(r?.cpufreq?.governor || selG)} (${fMhz(mn)}~${fMhz(mx)})`, 'ok');
      if (reload) await reload();
    } catch (e) {
      const m = errS(e);
      errBox.appendChild(A('danger', '应用失败', m)); ctx.store.toast(`调频失败：${m}`, 'danger');
      apBtn.disabled = dis; apBtn.textContent = '应用策略';
    }
  }, { disabled: dis });

  const temp = g.soc_temp_millic != null ? `${(+g.soc_temp_millic / 1000).toFixed(1)} °C` : '--';
  const liveBdg = B(curG === 'performance' ? 'ok' : 'info', `${curK > 0 ? fMhz(curK) : '--'} · ${fGov(curG)}`);
  const tempDd = h('dd', MN, `${temp} · ${g.loadavg || '--'}`);
  const el = C(
    hd(row(8, h('h3', null, '处理器调频'), liveBdg), apBtn),
    stk(12,
      errBox, seg,
      h('div', { class: 'form-grid' }, fld('最小频率', mnS), fld(`最大频率（上限 ${fMhz(safeMax)}）`, mxS)),
      h('dl', { class: 'kv-list' },
        h('dt', null, 'SoC 温度 / 负载'), tempDd,
        h('dt', null, 'OPP 安全上限'), h('dd', MN, fMhz(safeMax))
      )
    )
  );
  let lastKhz = curK;
  let lastGov = curG;
  let lastTemp = g.soc_temp_millic;
  let lastLoad = g.loadavg || '';
  function patchLive(nextG) {
    if (!nextG || typeof nextG !== 'object') return;
    if ('cpufreq' in nextG || 'cpu_cur_mhz' in nextG) {
      const ncf = nextG.cpufreq && typeof nextG.cpufreq === 'object' ? nextG.cpufreq : {};
      const nk = Number(ncf.cur_freq_khz || 0) || (nextG.cpu_cur_mhz != null ? +nextG.cpu_cur_mhz * 1000 : 0);
      const ng = String(ncf.governor || ncf.saved_governor || '').trim().toLowerCase();
      if (nk > 0 || ncf.cur_freq_khz != null || nextG.cpu_cur_mhz != null) lastKhz = nk;
      if (ng || ncf.governor != null || ncf.saved_governor != null) lastGov = ng;
      liveBdg.className = `badge badge-${lastGov === 'performance' ? 'ok' : 'info'}`;
      liveBdg.textContent = `${lastKhz > 0 ? fMhz(lastKhz) : '--'} · ${fGov(lastGov)}`;
    }
    if ('soc_temp_millic' in nextG) lastTemp = nextG.soc_temp_millic;
    if ('loadavg' in nextG) lastLoad = nextG.loadavg || '';
    if ('soc_temp_millic' in nextG || 'loadavg' in nextG) {
      const nt = lastTemp != null ? `${(+lastTemp / 1000).toFixed(1)} °C` : '--';
      tempDd.textContent = `${nt} · ${lastLoad || '--'}`;
    }
  }
  el._patchLive = patchLive;
  return { el, patchLive };
}

function localFlashSec(ctx, ota, g) {
  const locked = isRo(ctx);
  const nandRo = Boolean(g.heyang_nand_read_only_guard || ota.heyang_read_only_guard);
  const dis = locked || nandRo;
  let ph = 'idle'; let err = ''; let stg = null; let keep = true;
  let ctrl = null; let seq = 0; let stopP = null;
  let fName = ''; let done = 0; let tot = 0; let note = ''; let wrap = null;

  const bdg = B(dis ? 'muted' : 'info', locked ? '回放只读' : nandRo ? '只读保护' : '支持 .bin');
  const setB = (t, s) => { bdg.className = `badge badge-${t}`; bdg.textContent = s; };
  const host = stk(12);
  const fIn = h('input', { type: 'file', accept: '.bin', style: { display: 'none' } });
  const clrSrv = async () => { try { await ctx.api.del('/api/system/ota/upload', undefined, T15); } catch (_) {} };

  async function cancelUp() {
    seq += 1;
    if (ctrl) { try { ctrl.abort(); } catch (_) {} ctrl = null; }
    ph = 'idle'; err = ''; stg = null;
    await clrSrv();
    ctx.store.toast('已取消上传并清理临时文件', 'warn');
    paint();
  }

  async function startUp(file) {
    if (dis || !file) return;
    err = ''; stg = null;
    const name = String(file.name || '').trim();
    const lo = name.toLowerCase();
    if (!name) { err = '无法读取文件名'; paint(); return; }
    if (lo.endsWith('.itb') || lo.includes('transit')) { err = '已拦截 .itb 临时引导镜像，请选 *-sysupgrade.bin。'; ctx.store.toast('已拦截 .itb', 'danger'); paint(); return; }
    if (!lo.endsWith('.bin')) { err = '仅支持 .bin 固件文件'; paint(); return; }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > OTA_MAX) { err = sz <= 0 ? '固件文件为空' : `体积 ${fmtBytes(sz)} 超过 64 MiB 上限`; paint(); return; }

    const my = ++seq;
    const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    ctrl = ac; ph = 'uploading'; fName = name; done = 0; tot = sz; note = '分片上传中…';
    paint();
    try {
      let last = null;
      for (let off = 0; off < sz; off += OTA_CH) {
        if (my !== seq || ac?.signal?.aborted) return;
        const end = Math.min(sz, off + OTA_CH);
        const fin = end >= sz ? 1 : 0;
        const sl = file.slice(off, end);
        const buf = typeof sl.arrayBuffer === 'function' ? await sl.arrayBuffer() : sl;
        if (my !== seq || ac?.signal?.aborted) return;
        if (fin) { note = '上传末片并执行 SHA-256 与 sysupgrade --test 校验…'; paint(); }
        last = await uploadBin(ctx, `/api/system/ota/upload?offset=${off}&total=${sz}&filename=${encodeURIComponent(name)}&final=${fin}`, buf, { signal: ac?.signal });
        if (my !== seq || ac?.signal?.aborted) return;
        done = end;
        if (!fin) paint();
      }
      if (my !== seq || ac?.signal?.aborted) return;
      ctrl = null; stg = last || {}; ph = 'staged'; keep = true;
      ctx.store.toast(stg.sysupgrade_test_ok ? '固件校验通过' : '未通过 sysupgrade 校验', stg.sysupgrade_test_ok ? 'ok' : 'danger');
      paint();
    } catch (e) {
      if (my !== seq || e?.name === 'AbortError') return;
      ctrl = null; ph = 'idle'; err = errS(e);
      await clrSrv();
      ctx.store.toast(`上传失败：${err}`, 'danger');
      paint();
    }
  }

  function confirmFlash() {
    if (!stg?.sysupgrade_test_ok || dis) return;
    const eBox = h('div', null);
    const go = mkB('确认立即刷写', 'btn-danger', async () => {
      clr(eBox); go.disabled = true; go.textContent = '刷写中…';
      try {
        const prevBootId = await readBootId();
        const r = await ctx.api.post('/api/system/ota/flash', { expected_sha256: stg.sha256, keep_config: Boolean(keep) }, { timeoutMs: 60000 });
        ctx.store.closeModal();
        if (stopP) stopP();
        ph = 'flashing';
        stopP = mountProbe(ctx, host, () => wrap, {
          waitSec: 90, prevBootId,
          title: '正在刷写固件并重启，切勿断电！',
          detail: `${(r?.keep_config ?? keep) ? '保留配置' : '清除配置'} · SHA-256 ${String(r?.sha256 || stg.sha256 || '').slice(0, 16)}…`,
          onBadge: setB,
        });
      } catch (e) { eBox.appendChild(A('danger', '刷写失败', errS(e))); go.disabled = false; go.textContent = '确认立即刷写'; }
    });
    ctx.store.openModal('确认刷写本地固件', stk(12,
      A('danger', '刷写期间严禁断电', keep ? '执行 sysupgrade 并保留配置，约 90 秒。' : '清除全部配置恢复出厂默认，请确认已备份！'),
      eBox,
      kv([['固件', stg.filename || fName, MN_B], ['大小', fmtBytes(stg.size_bytes || tot), MN], ['SHA-256', stg.sha256 || '--', MN_S], ['策略', keep ? '保留配置' : '清除配置']])
    ), mFoot(ctx, go));
  }

  fIn.addEventListener('change', () => { const f = fIn.files?.[0]; fIn.value = ''; if (f) startUp(f); });

  function paint() {
    clr(host);
    if (ph === 'uploading') {
      const pct = tot > 0 ? Math.min(100, Math.round((done / tot) * 100)) : 0;
      setB('info', `上传中 ${pct}%`);
      host.appendChild(h('div', { class: 'stack soft-panel' },
        h('div', { class: 'spread' }, h('strong', { class: 'mono t-body sys-brk' }, fName), h('span', { class: 'mono hint' }, `${fmtBytes(done)}/${fmtBytes(tot)} (${pct}%)`)),
        h('div', { class: 'pbar' }, h('div', { style: { width: `${Math.max(2, pct)}%`, background: 'var(--accent)' } })),
        h('div', { class: 'spread' }, hint(note), mkB('取消上传', 'btn-sm btn-danger', cancelUp))
      ));
      return;
    }
    if (ph === 'staged' && stg) {
      const ok = Boolean(stg.sysupgrade_test_ok);
      setB(ok ? 'ok' : 'danger', ok ? '校验通过' : '校验未通过');
      const chk = h('input', { type: 'checkbox', class: 'apple-switch', checked: keep, disabled: !ok || dis });
      chk.checked = keep;
      chk.addEventListener('change', () => { keep = Boolean(chk.checked); });
      host.appendChild(A(ok ? 'ok' : 'danger', ok ? 'sysupgrade --test 通过' : 'sysupgrade --test 未通过', ok ? '兼容校验无误，可刷写。' : '不兼容，禁止刷写。'));
      host.appendChild(kv([['固件', stg.filename || fName, MN_B], ['大小', fmtBytes(stg.size_bytes || tot), MN], ['SHA-256', stg.sha256 || '--', MN_S], ['兼容', `${stg.board || ota.compatible || '--'} · ${stg.compat_version || ota.compat_version || '--'}`, MN]]));
      if (stg.test_output && String(stg.test_output).trim()) host.appendChild(h('pre', { class: 'code-block', style: { maxHeight: '110px' } }, String(stg.test_output).trim()));
      host.appendChild(swRow('保留当前配置', '保留网络、Wi-Fi 与防火墙', chk));
      host.appendChild(h('div', { class: 'spread', style: { gap: '10px' } },
        mkB('清除重选', '', async () => { await clrSrv(); stg = null; ph = 'idle'; err = ''; ctx.store.toast('已清除待刷写固件', 'info'); paint(); }, { disabled: locked }),
        mkB('立即刷写固件', 'btn-danger', confirmFlash, { disabled: !ok || dis })
      ));
      return;
    }
    setB(dis ? 'muted' : 'info', locked ? '回放只读' : nandRo ? '只读保护' : '支持 .bin');
    if (err) host.appendChild(A('danger', '固件校验异常', err));
    if (nandRo) host.appendChild(A('warn', 'NAND 只读守卫生效', '已锁定写盘操作以防误刷。'));
    const dz = h('div', { class: 'stack soft-panel drop-zone' },
      h('div', { class: 'sub-head' }, dis ? (locked ? '回放只读已锁定' : 'NAND 只读保护已锁定') : '拖放 .bin 固件至此或点击选择'),
      hint('自动校验 SHA-256 与 sysupgrade --test（拦截 .itb）'),
      mkB('选择本地固件 (.bin)', 'btn-primary', () => { if (!dis) fIn.click(); }, { disabled: dis })
    );
    if (!dis) {
      const hl = (on) => { dz.style.borderColor = on ? 'var(--blue)' : 'var(--border-strong)'; dz.style.background = on ? 'var(--hl)' : 'var(--soft)'; };
      dz.addEventListener('dragover', (e) => { e.preventDefault(); hl(true); });
      dz.addEventListener('dragleave', () => hl(false));
      dz.addEventListener('drop', (e) => { e.preventDefault(); hl(false); const f = e.dataTransfer?.files?.[0]; if (f) startUp(f); });
    }
    host.appendChild(dz);
  }

  paint();
  wrap = det('本地固件上传与闪存分区 (.bin)', bdg, stk(14, fIn, host, kv([
    ['分区布局', ota.layout_description || fTopo(ota.flash_topology)],
    ['内核 / FIT 上限', `${fmtBytes(ota.kernel_partition_bytes || 16777216)} / ${fmtBytes(ota.fit_hard_limit_bytes || 15728640)}`, MN],
    ['硬件兼容', `${ota.compatible || ota.board_id || '--'} · ${ota.compat_version || '--'}`, MN],
    ['固件回退', ota.supports_automatic_slot_rollback ? '独立救援分区自动回退' : '单系统无自动固件回退（含预检防砖保护）'],
  ])), false);
  wrap._uploadBusy = () => ph !== 'idle';
  wrap._cleanup = () => { if (stopP) { stopP(); stopP = null; } };
  return wrap;
}

async function otaTab(ctx, reload) {
  const [oS, gS] = await Promise.allSettled([ctx.api.get('/api/system/ota', T15), ctx.api.get('/api/system/general', T15)]);
  const oErr = oS.status === 'rejected' ? errS(oS.reason) : '';
  const gErr = gS.status === 'rejected' ? errS(gS.reason) : '';
  const ota = oS.status === 'fulfilled' && oS.value ? oS.value : {};
  const gr = gS.status === 'fulfilled' && gS.value ? gS.value : {};
  const g = {
    hostname: gr.hostname || 'FerroOS', timezone: gr.timezone || 'CST-8', zonename: gr.zonename || 'Asia/Shanghai',
    current_time_utc: gr.current_time_utc || '', ntp_enabled: gr.ntp_enabled !== false,
    ntp_servers: Array.isArray(gr.ntp_servers) ? gr.ntp_servers : [],
    uptime_sec: gr.uptime_sec, loadavg: gr.loadavg || '', mem_total_kib: gr.mem_total_kib, mem_available_kib: gr.mem_available_kib,
    cpu_opp_max_mhz: gr.cpu_opp_max_mhz || 1200, cpu_cur_mhz: gr.cpu_cur_mhz, soc_temp_millic: gr.soc_temp_millic, cpufreq: gr.cpufreq || null,
    heyang_nand_read_only_guard: Boolean(gr.heyang_nand_read_only_guard || ota.heyang_read_only_guard),
  };

  const ver = fVer(ota.current_version);
  const memT = ota.mem_total_bytes || (g.mem_total_kib ? g.mem_total_kib * 1024 : 0);
  const memA = ota.mem_available_bytes || (g.mem_available_kib ? g.mem_available_kib * 1024 : 0);
  const locked = isRo(ctx);
  const nandRo = g.heyang_nand_read_only_guard;
  const defaultKeepFor = (s) => (s?.phase === 'ready' ? s.keep_config !== false : true);
  let st = { ...ota }; let keep = defaultKeepFor(ota); let keepLocked = false; let autoAp = false;
  let pollTm = null; let stopRb = null; let hero = null;
  const bn = h('div', { style: { display: 'none' } });
  const stopP = () => { if (pollTm) { clearInterval(pollTm); pollTm = null; } };
  const busyP = (p) => p === 'downloading' || p === 'verifying';

  async function execApply() {
    autoAp = false; stopP();
    try {
      const prevBootId = await readBootId();
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'apply', keep_config: keep }, { timeoutMs: 35000 });
      st = { ...st, phase: 'flashing', keep_config: keep, state_message: r?.message || '正在刷写并重启…' };
      paintOta(st, '', prevBootId);
      ctx.store.toast('已启动在线刷写，请勿断电', 'warn');
    } catch (e) {
      st = { ...st, phase: 'error', state_error: errS(e) };
      keep = true;
      paintOta(st, '');
      ctx.store.toast(`刷写失败：${errS(e)}`, 'danger');
    }
  }

  function trigApply(forceConfirm) {
    if (locked || nandRo) return;
    if (forceConfirm || !keep) {
      const sv = fVer(st.state_version || st.latest_version || '新固件');
      const go = mkB('确认立即刷写', 'btn-danger', () => { ctx.store.closeModal(); execApply(); });
      ctx.store.openModal(`确认刷写 ${sv}`, A(keep ? 'warn' : 'danger', keep ? '刷写期间严禁断电' : '高风险 · 将清除全部用户配置', keep ? `刷写 ${sv} 并保留配置，重启约 90 秒。` : `未勾选保留配置，刷写 ${sv} 后将恢复出厂默认！`), mFoot(ctx, go));
      return;
    }
    execApply();
  }

  function startPoll() {
    stopP();
    if (typeof setInterval !== 'function') return;
    pollTm = setInterval(async () => {
      if (!bn.isConnected) return stopP();
      try {
        const r = await ctx.api.get('/api/system/ota', { timeoutMs: 12000 });
        if (!bn.isConnected) return stopP();
        st = { ...st, ...(r || {}) };
        if (st.phase === 'ready' && st.ready_to_flash && autoAp) return execApply();
        if (!busyP(st.phase) && st.phase !== 'flashing') {
          autoAp = false; keepLocked = false;
          keep = defaultKeepFor(st);
        }
        paintOta(st, '');
        if (!busyP(st.phase)) stopP();
      } catch (_) {}
    }, 1500);
  }

  function startUpgrade() {
    if (locked || nandRo) return;
    const nv = fVer(st.latest_version || st.target_version || '新版本');
    const go = mkB('开始下载并升级', 'btn-primary', async () => {
      ctx.store.closeModal(); autoAp = true; keepLocked = true;
      try {
        const r = await ctx.api.post('/api/system/ota/apply', { action: 'download', keep_config: keep }, { timeoutMs: 25000 });
        st = { ...st, ...(r || {}), phase: r?.phase && r.phase !== 'idle' ? r.phase : 'downloading', state_error: null };
        paintOta(st, '');
        if (st.phase === 'ready' && st.ready_to_flash) await execApply(); else startPoll();
      } catch (e) {
        autoAp = false; keepLocked = false; keep = true; st = { ...st, phase: 'error', state_error: errS(e) }; paintOta(st, '');
        ctx.store.toast(`启动下载失败：${errS(e)}`, 'danger');
      }
    });
    ctx.store.openModal(`确认在线升级至 ${nv}`, stk(12,
      A(keep ? 'warn' : 'danger', '升级期间请勿断电', `${fVer(st.current_version)} → ${nv}（${keep ? '保留配置' : '清除配置'}），自动校验签名并刷写重启。`),
      st.release_notes ? h('div', { class: 'ota-notes' }, st.release_notes) : null
    ), mFoot(ctx, go));
  }

  async function cancelOta() {
    if (locked) return;
    autoAp = false; stopP();
    try {
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'cancel' }, T15);
      st = { ...st, ...(r || {}) };
      if ((st.phase || 'idle') === 'idle') { keepLocked = false; keep = true; }
      paintOta(st, '');
      ctx.store.toast(st.phase === 'idle' ? '已取消升级' : `当前状态：${st.phase}`, st.phase === 'idle' ? 'info' : 'warn');
    } catch (e) { ctx.store.toast(`取消失败：${errS(e)}`, 'danger'); }
  }

  const mkKeep = () => {
    const dis = locked || keepLocked || autoAp || busyP(st.phase) || st.phase === 'flashing';
    const c = h('input', { type: 'checkbox', checked: keep, disabled: dis, onChange: () => { keep = c.checked; } });
    return h('label', { class: `ota-keep-lbl${dis ? ' is-disabled' : ''}` }, c, h('span', null, '保留当前配置'));
  };

  function paintOta(s, at, prevBootId = '') {
    clr(bn);
    const ph = s.phase || 'idle';
    const vL = fVer(s.current_version || ota.current_version);
    const nv = s.latest_version || s.target_version || '';
    const sv = s.state_version || nv;
    if (ph === 'flashing') {
      stopP(); bn.style.display = 'block';
      if (!stopRb) stopRb = mountProbe(ctx, bn, () => hero, { waitSec: 90, prevBootId, targetVersion: sv ? fVer(sv) : '', title: `正在刷写 ${sv ? fVer(sv) : '新固件'}`, detail: s.state_message || '写入闪存并重启，请勿断电。' });
      return;
    }
    if (busyP(ph)) {
      const pct = Math.max(2, Math.min(100, +(s.percent || 0)));
      const info = s.bytes_total > 0 ? `${fmtBytes(s.bytes_done)}/${fmtBytes(s.bytes_total)} (${pct}%)${s.speed_bps > 0 ? ` · ${fmtBytes(s.speed_bps)}/s` : ''}${s.eta_sec > 0 ? ` · 约 ${s.eta_sec}s` : ''}` : (s.state_message || '连接更新源…');
      bn.appendChild(h('div', { class: 'ota-box stack' },
        h('div', { class: 'spread' }, h('strong', null, `${ph === 'verifying' ? '校验签名' : '下载固件'} · ${fVer(sv)}`), mkB('取消下载', 'btn-sm btn-danger', cancelOta, { disabled: locked })),
        h('div', { class: 'pbar' }, h('div', { style: { width: `${pct}%`, background: ph === 'verifying' ? 'var(--amber-dot)' : 'var(--accent)' } })),
        hint(info)
      ));
      bn.style.display = 'block'; return;
    }
    if (ph === 'ready' && s.ready_to_flash) {
      bn.appendChild(stk(10,
        A('ok', `暂存固件 ${fVer(sv)} 已就绪`, s.state_message || 'SHA-256、签名与 sysupgrade 预检通过。'),
        h('div', { class: 'spread' }, mkKeep(), row(8, mkB('清除暂存', 'btn-sm', cancelOta, { disabled: locked }), mkB('立即刷写并重启', 'btn-primary', () => trigApply(true), { disabled: locked || nandRo })))
      ));
      bn.style.display = 'block'; return;
    }
    const items = [];
    if (ph === 'error' || s.state_error || s.check_error || s.error) {
      items.push(A('warn', `更新异常${at ? `（${at}）` : ''}`, String(s.state_error || s.check_error || s.error || '在线升级异常')));
    }
    if (s.update_available && nv) {
      const gErr = nandRo ? 'NAND 只读守卫禁止刷写' : s.board_supported === false ? '机型不支持' : s.compat_matched === false ? '分区不兼容' : s.enough_ram === false ? (s.ram_message || '内存不足') : '';
      items.push(h('div', { class: 'ota-box ota-box-hi stack' },
        h('div', { class: 'spread' }, h('strong', { style: { color: 'var(--accent)' } }, `发现新版本 ${fVer(nv)}${+s.download_size > 0 ? ` · ${fmtBytes(s.download_size)}` : ''}${at ? `（${at}）` : ''}`), B('info', `${vL} → ${fVer(nv)}`)),
        s.release_notes || s.message ? h('div', { class: 'ota-notes' }, s.release_notes || s.message) : null,
        gErr ? h('span', { class: 'hint', style: { color: 'var(--red)' } }, gErr) : null,
        h('div', { class: 'spread' }, mkKeep(), mkB('立即升级', 'btn-primary', startUpgrade, { disabled: locked || Boolean(gErr) }))
      ));
    } else if (at && !items.length) {
      const ok = +(s.checked_at || 0) > 0;
      items.push(A(ok ? (s.boot_confirmed ? 'ok' : 'warn') : 'warn',
        ok ? `已是最新版本 ${vL}（${at}）` : `未能连接更新源（${at}）`,
        ok ? (s.check_message || s.message || (s.boot_confirmed ? '引导已确认稳定。' : '当前引导待确认。')) : '未获取到远程清单，请检查外网后重试。'));
    }
    for (const n of items) bn.appendChild(n);
    bn.style.display = items.length ? 'block' : 'none';
  }

  let chkBusy = false;
  const chkBtn = mkB('检查更新', 'btn-primary', async () => {
    if (locked || chkBusy) return;
    chkBusy = true;
    chkBtn.disabled = true; chkBtn.textContent = '检查中…';
    try {
      const r = await ctx.api.get('/api/system/ota?check=1', { timeoutMs: 25000 });
      st = { ...st, ...(r || {}) };
      keep = defaultKeepFor(st);
      paintOta(st, clock());
      if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent('ferro:ota-updated', { detail: st }));
      const hasE = Boolean(st.check_error || st.error);
      const ok = +(st.checked_at || 0) > 0;
      ctx.store.toast(st.update_available ? `发现更新：${fVer(st.latest_version)}` : hasE ? `检查异常：${st.check_error || st.error}` : ok ? `已是最新：${fVer(st.current_version)}` : '未获取到更新清单', st.update_available ? 'info' : hasE || !ok ? 'warn' : 'ok');
    } catch (e) {
      clr(bn); bn.appendChild(A('danger', '检查更新失败', errS(e))); bn.style.display = 'block';
      ctx.store.toast(`检查失败：${errS(e)}`, 'danger');
    } finally { chkBusy = false; chkBtn.disabled = locked; chkBtn.textContent = '检查更新'; }
  }, { disabled: locked });

  let liveHost = g.hostname;
  let liveZone = g.zonename;
  let liveUp = g.uptime_sec;
  let liveMemT = memT;
  let liveMemA = memA;
  const fmtMeta = () => [liveHost, liveZone, liveUp != null ? `已运行 ${fmtDuration(liveUp)}` : '', liveMemA > 0 && liveMemT > 0 ? `内存 ${fmtBytes(liveMemA)}/${fmtBytes(liveMemT)}` : ''].filter(Boolean).join(' · ');
  const metaEl = h('div', { class: 't-caption t-muted mono' }, fmtMeta());
  hero = C(null, stk(14,
    oErr ? errRetry('读取升级状态失败', oErr, reload) : null,
    h('div', { class: 'ota-hero-row' },
      h('div', { class: 'ota-hero-id' },
        renderBrandLogoSvg({ size: 36, variant: 'brand' }),
        h('div', { class: 'ota-hero-copy' },
          row(8, h('h2', { class: 'section-title' }, ota.board_label || ota.board_id || ctx.board?.model || 'FerroOS 路由器'), B('info', ver),
            h('span', { class: 'ota-boot-chip' }, dot(ota.boot_confirmed ? 'ok' : 'warn'), ota.boot_confirmed ? '引导已确认' : '引导待确认')),
          metaEl
        )
      ),
      chkBtn
    ),
    bn
  ));
  if (st.update_available || (st.phase && st.phase !== 'idle')) { paintOta(st, ''); if (busyP(st.phase)) startPoll(); }

  const cpuLive = cpuCard(ctx, g, gErr, reload);
  const flashSec = localFlashSec(ctx, ota, g);
  const wrap = stk(16, hero, h('div', { class: 'grid-2' }, genCard(ctx, g, gErr, ota, reload), cpuLive.el), flashSec);
  wrap._handlesSse = true;
  let unsubGen = ctx.sse?.onTopic?.('sys_general.delta', (nextG) => {
    if (!nextG || typeof nextG !== 'object' || !wrap.isConnected || isRo(ctx) || ctx.store?.getState?.()?.livePaused) return;
    if (nextG.hostname) liveHost = nextG.hostname;
    if (nextG.zonename) liveZone = nextG.zonename;
    if (nextG.uptime_sec != null) liveUp = nextG.uptime_sec;
    if (nextG.mem_total_kib != null && +nextG.mem_total_kib > 0) liveMemT = +nextG.mem_total_kib * 1024;
    if (nextG.mem_available_kib != null && +nextG.mem_available_kib > 0) liveMemA = +nextG.mem_available_kib * 1024;
    metaEl.textContent = fmtMeta();
    cpuLive.patchLive(nextG);
  });
  wrap._sseBusy = () => chkBusy || busyP(st.phase) || st.phase === 'flashing' || Boolean(flashSec._uploadBusy?.());
  wrap._cleanup = () => {
    if (unsubGen) { const fn = unsubGen; unsubGen = null; fn(); }
    stopP();
    if (stopRb) { stopRb(); stopRb = null; }
    flashSec._cleanup?.();
  };
  return wrap;
}

// ---------------------------------------------------------------------------
// View 2: Services & Scheduled Reboot / Cron (`system/services` | `system/cron`)
// ---------------------------------------------------------------------------

async function svcPanel(ctx, reload, stateRef) {
  let data;
  try { data = await ctx.api.get('/api/system/services', T15); }
  catch (e) { return C('系统服务', errRetry('读取服务失败', errS(e), reload)); }

  const list = Array.isArray(data?.services) ? data.services : [];
  const coreN = list.filter((s) => s.protected_core).length;
  const hasRun = list.some((s) => s.running !== undefined && s.running !== null);
  const runN = list.filter((s) => s.running === true).length;
  const locked = isRo(ctx);
  let kw = stateRef.serviceKeyword || '';
  let scope = stateRef.serviceScope || 'all';
  if (scope === 'running' && !hasRun) scope = 'all';
  const cBdg = B(hasRun && runN > 0 ? 'ok' : 'info', hasRun ? `运行 ${runN}/${list.length}` : `${list.length} 项`);
  const tHost = h('div', null);
  const byN = new Map(list.map((s) => [s.name, s]));
  const plugs = PLUGS.filter(([id]) => byN.has(id));
  const fMb = (kb) => (+kb > 0 ? `${(+kb / 1024).toFixed(1)} MB` : '0 MB');
  let pOn = 0; let pRss = 0; let busyOps = 0;

  async function togglePlug(id, lbl, want, chk) {
    busyOps += 1;
    chk.disabled = true;
    try {
      const r = await ctx.api.post(`/api/system/services/${encodeURIComponent(id)}/${want ? 'on' : 'off'}`, {}, T30);
      if (r && ((r.exit_code != null && +r.exit_code !== 0) || r.ok === false || r.accepted === false)) {
        chk.checked = !want;
        ctx.store.toast(`${lbl} 切换失败：${r.output || r.stderr || r.message || `码 ${r.exit_code}`}`, 'danger');
      } else {
        ctx.store.toast(`${lbl} 已${want ? '开启' : '关闭'}`, want ? 'ok' : 'warn');
        await reload();
      }
    } catch (e) { chk.checked = !want; ctx.store.toast(`${lbl} 失败：${errS(e)}`, 'danger'); }
    finally { busyOps = Math.max(0, busyOps - 1); chk.disabled = locked; }
  }

  const pRows = plugs.map(([id, lbl]) => {
    const s = byN.get(id);
    const on = s.running != null ? Boolean(s.running) : Boolean(s.enabled);
    if (on) pOn++;
    pRss += +(s.rss_kb || 0);
    const st = s.running === true ? '运行中' : s.running === false ? (s.enabled ? '开机自启 · 未运行' : '已关闭') : (s.enabled ? '开机自启' : '已关闭');
    const runBdg = s.running !== undefined && s.running !== null ? B(s.running ? 'ok' : 'muted', s.running ? '运行中' : '未运行') : null;
    const chk = h('input', {
      type: 'checkbox', class: 'apple-switch', checked: on, disabled: locked, 'data-mutates-hw': 'true',
      onChange: () => {
        const w = chk.checked;
        const cf = w && id === 'zmeshd' && (byN.get('prplmesh')?.running || byN.get('prplmesh')?.enabled) ? 'EasyMesh (prplMesh)'
          : w && id === 'prplmesh' && (byN.get('zmeshd')?.running || byN.get('zmeshd')?.enabled) ? 'ZMesh 组网' : '';
        if (cf) {
          ctx.store.openModal('Mesh 协议栈互斥确认',
            A('warn', `开启「${lbl}」将停止「${cf}」`, '两套 Mesh 控制器互斥，切换时节点短暂重连。'),
            row(8, mkB('取消', '', () => { chk.checked = false; ctx.store.closeModal(); }), mkB('确认切换', 'btn-primary', () => { ctx.store.closeModal(); togglePlug(id, lbl, true, chk); })));
          return;
        }
        togglePlug(id, lbl, w, chk);
      },
    });
    chk.checked = on;
    return swRow(
      row(6, h('span', null, lbl), h('span', { class: 'mono hint' }, id)),
      row(6, runBdg, h('span', null, `${runBdg ? (s.enabled ? '开机自启' : '未设自启') : st} · ${fMb(s.rss_kb)}`)),
      chk
    );
  });

  async function act(b, name, op, lbl, tone = 'ok') {
    const orig = b.textContent;
    busyOps += 1;
    b.disabled = true; b.textContent = '执行中…';
    try {
      const r = await ctx.api.post(`/api/system/services/${encodeURIComponent(name)}/${op}`, {}, T30);
      if (r && ((r.exit_code != null && +r.exit_code !== 0) || r.ok === false || r.accepted === false)) {
        ctx.store.toast(`${name} 异常：${r.output || r.stderr || r.message || `码 ${r.exit_code}`}`, 'danger');
        b.disabled = locked; b.textContent = orig;
      } else { ctx.store.toast(`${lbl} ${name}`, tone); await reload(); }
    } catch (e) { ctx.store.toast(`失败：${errS(e)}`, 'danger'); b.disabled = locked; b.textContent = orig; }
    finally { busyOps = Math.max(0, busyOps - 1); }
  }

  let sTm = null;
  function paintTbl() {
    const q = kw.trim().toLowerCase();
    const rows = list.filter((s) => (scope === 'core' ? s.protected_core : scope === 'normal' ? !s.protected_core : scope === 'running' ? s.running === true : true) && (!q || String(s.name || '').toLowerCase().includes(q)));
    cBdg.textContent = rows.length === list.length ? (hasRun ? `运行 ${runN}/${list.length}` : `${list.length} 项`) : `${rows.length}/${list.length}`;
    clr(tHost);
    tHost.appendChild(T([
      { key: 'name', label: '服务名称', render: (r) => row(8, h('strong', { class: 'mono' }, r.name), r.protected_core ? B('info', '核心保护') : null) },
      {
        key: 'enabled', label: '运行与自启状态',
        render: (r) => row(6,
          r.running !== undefined && r.running !== null
            ? B(r.running ? 'ok' : 'muted', row(5, dot(r.running ? 'ok' : ''), h('span', null, r.running ? '运行中' : '未运行')))
            : null,
          B(r.enabled ? 'info' : 'muted', r.enabled ? '开机自启' : '未设自启'),
          +r.rss_kb > 0 ? h('span', { class: 'mono hint' }, fMb(r.rss_kb)) : null
        ),
      },
      {
        key: 'act', label: '操作', align: 'right',
        render: (r) => {
          const xs = [];
          if (r.running === false) {
            const b = mkB('启动', 'btn-sm btn-primary', () => act(b, r.name, 'start', '已启动'), { disabled: locked, 'data-mutates-hw': 'true' });
            xs.push(b);
          } else {
            const b = mkB('重启', 'btn-sm', () => act(b, r.name, 'restart', '已重启'), { disabled: locked, 'data-mutates-hw': 'true' });
            xs.push(b);
            if (!r.protected_core) {
              const s = mkB('停止', 'btn-sm btn-danger', () => act(s, r.name, 'stop', '已停止', 'warn'), { disabled: locked, 'data-mutates-hw': 'true' });
              xs.push(s);
            }
          }
          return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } }, ...xs);
        },
      },
    ], rows, q ? `未找到「${kw}」` : '暂无服务'));
  }

  const sIn = h('input', {
    class: 'input filter-input', type: 'search', placeholder: '搜索服务…', value: kw,
    onInput: (e) => { kw = e.target.value; stateRef.serviceKeyword = kw; clearTimeout(sTm); sTm = setTimeout(paintTbl, 120); },
  });
  sIn.value = kw;
  paintTbl();

  const node = stk(16,
    plugs.length ? C(hd(h('h3', null, '常用可选功能'), B(pOn ? 'ok' : 'muted', `已开 ${pOn}/${plugs.length} · ${fMb(pRss)}`)), stk(10, hint('按需启停并同步自启，关闭释放内存。'), h('div', { class: 'form-grid' }, ...pRows))) : null,
    C(hd(row(8, h('h3', null, '后台服务 (init.d)'), cBdg), mkB('刷新', 'btn-sm', reload)),
      stk(12, h('div', { class: 'spread', style: ST_WRAP }, mkPills([['all', `全部 (${list.length})`], ...(hasRun ? [['running', `运行中 (${runN})`]] : []), ['core', `核心 (${coreN})`], ['normal', `常规 (${list.length - coreN})`]], scope, (id) => { scope = id; stateRef.serviceScope = id; paintTbl(); }), sIn), tHost))
  );
  node._sseBusy = () => busyOps > 0;
  return node;
}

async function cronPanel(ctx, reload) {
  const locked = isRo(ctx);
  let raw = '';
  try { raw = String((await ctx.api.get('/api/system/cron', T15))?.content || ''); }
  catch (e) { return C('计划任务与定时重启', errRetry('读取失败（已禁保存防误覆写）', errS(e), reload)); }

  const rows = parseCron(raw);
  const rb = rows.find((e) => e.isReboot) || null;
  let m0 = 'off'; let d0 = '0'; let h0 = '4'; let n0 = '0';
  if (rb) {
    m0 = rb.dom === '*' && rb.mon === '*' && rb.dow === '*' ? 'daily' : 'weekly';
    if (m0 === 'weekly' && /^[0-7]$/.test(rb.dow)) d0 = rb.dow === '7' ? '0' : rb.dow;
    if (/^\d+$/.test(rb.hour)) h0 = String(Math.max(0, Math.min(23, +rb.hour)));
    if (/^\d+$/.test(rb.min)) n0 = String(Math.max(0, Math.min(59, +rb.min)));
  }

  const mS = sel([['off', '关闭定时重启'], ['daily', '每天定时重启'], ['weekly', '每周定时重启']], m0, 'select', { disabled: locked });
  const dS = sel(WDAYS, d0, 'select', { disabled: locked });
  const hS = sel(Array.from({ length: 24 }, (_, i) => [i, `${p2(i)} 时`]), h0, 'select mono', { disabled: locked });
  const nS = sel(Array.from({ length: 60 }, (_, i) => [i, `${p2(i)} 分`]), n0, 'select mono', { disabled: locked });
  const dF = fld('星期', dS); const hF = fld('小时', hS); const nF = fld('分钟', nS);
  const syncV = () => { dF.style.display = mS.value === 'weekly' ? 'flex' : 'none'; hF.style.display = nF.style.display = mS.value === 'off' ? 'none' : 'flex'; };
  syncV(); mS.addEventListener('change', syncV);

  const rbE = h('div', null);
  const svRb = mkB('保存定时重启', 'btn-sm btn-primary', async () => {
    if (locked) return;
    clr(rbE);
    const next = upsertRebootCron(raw, mS.value, dS.value, hS.value, nS.value);
    svRb.disabled = true; svRb.textContent = '保存中…';
    try {
      await ctx.api.post('/api/system/cron', { content: next }, T15);
      ctx.store.toast(mS.value === 'off' ? '已关闭定时重启（自定义任务已保留）' : '定时重启已生效', 'ok');
      await reload();
    } catch (e) { rbE.appendChild(A('danger', '保存失败', errS(e))); svRb.disabled = locked; svRb.textContent = '保存定时重启'; }
  }, { disabled: locked });

  const ta = h('textarea', { class: 'textarea mono', rows: 8, disabled: locked, placeholder: '# 分 时 日 月 周 命令' });
  ta.value = raw;
  const rE = h('div', null);
  const svRaw = mkB('保存原始 Crontab', 'btn-sm btn-primary', async () => {
    if (locked) return;
    clr(rE);
    const ce = checkCron(ta.value);
    if (ce) { rE.appendChild(A('warn', '语法错误', ce)); return; }
    svRaw.disabled = true; svRaw.textContent = '保存中…';
    try {
      await ctx.api.post('/api/system/cron', { content: ta.value }, T15);
      ctx.store.toast('计划任务已保存', 'ok'); await reload();
    } catch (e) { rE.appendChild(A('danger', '保存失败', errS(e))); svRaw.disabled = locked; svRaw.textContent = '保存原始 Crontab'; }
  }, { disabled: locked });

  return stk(16,
    C(hd(row(8, h('h3', null, '定时重启'), B(rb ? 'ok' : 'muted', fRbDesc(rb))), svRb),
      stk(12, rbE, h('div', { class: 'form-grid' }, fld('周期', mS), dF, hF, nF), hint(`仅更新 ${RB_MARK} 受管项，不影响其他自定义任务。`))),
    C(hd(row(8, h('h3', null, '生效计划列表'), B('info', `${rows.length} 条`)), null),
      T([{ key: 'schedule', label: '周期', mono: true }, { key: 'command', label: '命令', mono: true }, { key: 'isReboot', label: '来源', align: 'right', render: (r) => B(r.isReboot ? 'info' : 'muted', r.isReboot ? '受管重启' : '自定义') }], rows, '暂无计划任务')),
    det('高级：编辑 Crontab (/etc/crontabs/root)', B('muted', '高级'), stk(12, rE, fld('原始 Crontab', ta), h('div', { class: 'row', style: ST_END }, svRaw)), false)
  );
}

async function svcCronTab(ctx, stateRef, initTab = 'services') {
  let tab = initTab === 'cron' ? 'cron' : 'services';
  stateRef.svcTab = tab;
  const root = stk(16); const body = stk(16);
  let loadingOps = 0;
  root._sseBusy = () => tab === 'cron' || loadingOps > 0 || Boolean(body.firstChild?._sseBusy?.());
  const tabs = mkTabs([['services', '系统服务'], ['cron', '计划任务与定时重启']], tab, '服务与计划', (id) => paint(id));

  async function paint(t) {
    tab = t; stateRef.svcTab = t; tabs.sync(tab);
    ctx.sse?.setTopics?.(tab === 'cron' ? [] : ['sys_services']);
    loadingOps += 1;
    try {
      clr(body); body.appendChild(h('div', { class: 'empty-box' }, '加载中…'));
      const node = tab === 'cron' ? await cronPanel(ctx, () => paint('cron')) : await svcPanel(ctx, () => paint('services'), stateRef);
      clr(body); body.appendChild(node);
    } finally { loadingOps = Math.max(0, loadingOps - 1); }
  }

  root.appendChild(tabs.el);
  root.appendChild(body);
  await paint(tab);
  return root;
}

// ---------------------------------------------------------------------------
// View 3: Logs, dmesg & Processes (`system/logs`)
// ---------------------------------------------------------------------------

async function logsTab(ctx, initMode = 'syslog') {
  let mode = ['syslog', 'dmesg', 'processes'].includes(initMode) ? initMode : 'syslog';
  let lvl = 'all'; let pSt = 'all'; let pSort = 'rss'; let kw = '';
  const cache = { syslog: null, dmesg: null, processes: null };
  const stamp = { syslog: '', dmesg: '', processes: '' };
  const root = stk(16);
  const titleEl = h('h3', null, '系统日志');
  const cBdg = B('info', '0 条');
  const metaEl = hint('');
  const fHost = h('div', { class: 'scenario-pills' });
  const bHost = stk(12);
  let sTm = null;
  const sIn = h('input', { class: 'input filter-input', type: 'search', placeholder: '搜索关键词…', onInput: (e) => { kw = e.target.value; clearTimeout(sTm); sTm = setTimeout(paint, 140); } });

  const fLines = (ls) => {
    const q = kw.trim().toLowerCase();
    const out = [];
    for (let i = 0; i < ls.length; i++) {
      const text = String(ls[i] ?? '');
      const l = logLvl(text);
      if ((lvl === 'all' || l === lvl) && (!q || text.toLowerCase().includes(q))) out.push({ idx: i + 1, text, l });
    }
    return out;
  };
  const fProcs = (ps) => {
    const q = kw.trim().toLowerCase();
    return ps.filter((p) => {
      const c = String(p.state || '').trim().charAt(0).toUpperCase();
      if (pSt === 'running' && c !== 'R') return false;
      if (pSt === 'sleeping' && c !== 'S' && c !== 'I') return false;
      return !q || `${p.pid} ${p.name || ''} ${p.state || ''}`.toLowerCase().includes(q);
    }).sort((a, b) => (pSort === 'pid' ? +(a.pid || 0) - +(b.pid || 0) : +(b.rss_kib || 0) - +(a.rss_kib || 0) || +(a.pid || 0) - +(b.pid || 0)));
  };
  const expTxt = () => (mode === 'processes'
    ? ['PID\tNAME\tSTATE\tRSS_KIB', ...fProcs(cache.processes || []).map((p) => `${p.pid}\t${p.name}\t${p.state}\t${p.rss_kib || 0}`)].join('\n')
    : fLines(mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || [])).map((r) => r.text).join('\n'));

  function paint() {
    clr(fHost); clr(bHost);
    const ts = stamp[mode] ? ` · ${stamp[mode]} 更新` : '';
    if (mode === 'processes') {
      const all = cache.processes || [];
      const rN = all.filter((p) => String(p.state || '').trim().charAt(0).toUpperCase() === 'R').length;
      const sN = all.filter((p) => ['S', 'I'].includes(String(p.state || '').trim().charAt(0).toUpperCase())).length;
      for (const [id, l] of [['all', `全部 (${all.length})`], ['running', `运行 (${rN})`], ['sleeping', `休眠 (${sN})`]]) {
        fHost.appendChild(h('button', { type: 'button', class: `scenario-pill${pSt === id ? ' active' : ''}`, onClick: () => { pSt = id; paint(); } }, l));
      }
      fHost.appendChild(mkB(pSort === 'rss' ? '按内存降序' : '按 PID 排序', 'btn-sm', () => { pSort = pSort === 'rss' ? 'pid' : 'rss'; paint(); }));
      titleEl.textContent = '运行进程';
      sIn.setAttribute('placeholder', '搜索进程名或 PID…');
      const rows = fProcs(all);
      const rss = all.reduce((a, p) => a + +(p.rss_kib || 0), 0);
      cBdg.textContent = rows.length === all.length ? `${all.length} 个` : `${rows.length}/${all.length}`;
      metaEl.textContent = `已采集 ${all.length} 进程${all.length >= 256 ? '（上限 256 截断）' : ''} · 运行 ${rN} · RSS ${fmtBytes(rss * 1024)}${ts}`;
      bHost.appendChild(T([
        { key: 'pid', label: 'PID', mono: true },
        { key: 'name', label: '进程名称', render: (r) => h('strong', { class: 'mono' }, r.name || '--') },
        { key: 'state', label: '状态', render: (r) => { const [t, l] = fProc(r.state); return B(t, l); } },
        { key: 'rss_kib', label: 'RSS 内存', align: 'right', render: (r) => h('span', { class: 'mono' }, +(r.rss_kib || 0) > 0 ? fmtBytes(+r.rss_kib * 1024) : '0 / 内核或未统计') },
      ], rows, kw ? `未找到「${kw}」` : '暂无进程'));
      return;
    }

    const raw = mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || []);
    let eN = 0; let wN = 0;
    for (const ln of raw) { const c = logLvl(ln); if (c === 'error') eN++; else if (c === 'warn') wN++; }
    for (const [id, l] of [['all', `全部 (${raw.length})`], ['error', `错误 (${eN})`], ['warn', `警告 (${wN})`]]) {
      fHost.appendChild(h('button', { type: 'button', class: `scenario-pill${lvl === id ? ' active' : ''}`, onClick: () => { lvl = id; paint(); } }, l));
    }
    titleEl.textContent = mode === 'dmesg' ? '内核日志 (dmesg)' : '系统日志';
    sIn.setAttribute('placeholder', '搜索日志关键词…');
    const hits = fLines(raw);
    cBdg.textContent = hits.length === raw.length ? `${raw.length} 行` : `${hits.length}/${raw.length}`;
    metaEl.textContent = `最近 ${raw.length} 行（接口上限 200 行）${ts}`;
    if (!hits.length) { bHost.appendChild(h('div', { class: 'empty-box' }, raw.length ? '无匹配日志' : '暂无日志')); return; }
    bHost.appendChild(
      h('div', { class: 'console-well' },
        h('div', { class: 'console-bar' },
          row(6, dot('ok'), h('span', { class: 'mono' }, mode === 'dmesg' ? 'dmesg --kernel' : '/var/log/syslog')),
          h('span', { class: 'mono' }, `${hits.length}/${raw.length} 行${stamp[mode] ? ` · ${stamp[mode]}` : ''}`)
        ),
        h('div', { class: 'console-body' },
          ...hits.map((it) => h('div', { class: `log-row${it.l === 'error' ? ' is-error' : it.l === 'warn' ? ' is-warn' : ''}` },
            h('span', { class: 'log-ln' }, String(it.idx)),
            h('span', { class: 'log-txt' }, it.text)
          ))
        )
      )
    );
  }

  const tabs = mkTabs([['syslog', '系统日志'], ['dmesg', '内核 dmesg'], ['processes', '运行进程']], mode, '日志与进程', (id) => load(id, false));
  async function load(t, force, silent = false) {
    mode = t; tabs.sync(mode);
    ctx.sse?.setTopics?.([mode === 'syslog' ? 'logs' : mode]);
    if (force || cache[mode] === null) {
      if (!silent) { clr(bHost); bHost.appendChild(h('div', { class: 'empty-box' }, '拉取数据中…')); }
      try {
        if (mode === 'syslog') { const r = await ctx.api.get('/api/system/logs', T15); cache.syslog = Array.isArray(r?.lines) ? r.lines : (r?.logs ? String(r.logs).split(/\r?\n/) : []); }
        else if (mode === 'dmesg') { const r = await ctx.api.get('/api/system/dmesg', T15); cache.dmesg = Array.isArray(r?.lines) ? r.lines : (r?.dmesg ? String(r.dmesg).split(/\r?\n/) : []); }
        else { const r = await ctx.api.get('/api/system/processes', T15); cache.processes = Array.isArray(r?.processes) ? r.processes : []; }
        stamp[mode] = clock();
      } catch (e) { if (!silent) { clr(bHost); bHost.appendChild(errRetry('加载失败', errS(e), () => load(mode, true))); } return; }
    }
    if (silent) preserveUiState(bHost, paint);
    else paint();
  }
  createAutoRefresh({
    root,
    ctx,
    event: ['logs.delta', 'dmesg.delta', 'processes.delta'],
    onData: (payload, ev) => {
      if (!payload || typeof payload !== 'object') return;
      if (ev === 'logs.delta' && mode === 'syslog') {
        cache.syslog = Array.isArray(payload.lines) ? payload.lines : (payload.logs ? String(payload.logs).split(/\r?\n/) : []);
        stamp.syslog = clock();
        preserveUiState(bHost, paint);
      } else if (ev === 'dmesg.delta' && mode === 'dmesg') {
        cache.dmesg = Array.isArray(payload.lines) ? payload.lines : (payload.dmesg ? String(payload.dmesg).split(/\r?\n/) : []);
        stamp.dmesg = clock();
        preserveUiState(bHost, paint);
      } else if (ev === 'processes.delta' && mode === 'processes') {
        cache.processes = Array.isArray(payload.processes) ? payload.processes : [];
        stamp.processes = clock();
        preserveUiState(bHost, paint);
      }
    },
    intervalMs: 5000,
    onTick: () => load(mode, true, true),
  });

  root.appendChild(h('div', { class: 'spread', style: ST_WRAP },
    tabs.el,
    row(8,
      mkB('复制', 'btn-sm', () => copyText(ctx, expTxt())),
      mkB('导出', 'btn-sm', () => {
        const t = expTxt();
        if (!t.trim()) { ctx.store.toast('无可导出内容', 'warn'); return; }
        const fn = `ferroos-${mode}-${nowStamp()}.${mode === 'processes' ? 'txt' : 'log'}`;
        const ok = saveTxt(fn, t);
        ctx.store.toast(ok ? `已导出 ${fn}` : '浏览器不支持下载', ok ? 'ok' : 'warn');
      }),
      mkB('刷新', 'btn-sm btn-primary', () => load(mode, true))
    )
  ));
  root.appendChild(C(hd(row(8, titleEl, cBdg), sIn), stk(12, h('div', { class: 'spread', style: ST_WRAP }, fHost, metaEl), bHost)));
  await load(mode, true);
  return root;
}

// ---------------------------------------------------------------------------
// View 4: Backup & Maintenance (`system/backup` | `system/maintenance`)
// ---------------------------------------------------------------------------

function archiveCard(ctx, nandRo, archiveUrl = '/api/system/backup/archive', restoreUrl = '/api/system/backup/restore') {
  const locked = isRo(ctx);
  const bdg = B('info', 'sysupgrade 归档');
  const setB = (t, s) => { bdg.className = `badge badge-${t}`; bdg.textContent = s; };
  const host = stk(12); const eHost = h('div', null);
  const fIn = h('input', { type: 'file', accept: '.tar.gz,.tgz,application/gzip,application/x-gzip', style: { display: 'none' } });
  let card = null;
  let busyOps = 0;
  let probing = false;
  let stopProbe = null;

  const dlBtn = mkB('下载完整配置包', 'btn-sm btn-primary', async () => {
    clr(eHost);
    if (typeof fetch !== 'function' || typeof URL?.createObjectURL !== 'function') { h('a', { href: archiveUrl, download: `ferroos-backup-${nowStamp()}.tar.gz` }).click(); return; }
    busyOps += 1;
    dlBtn.disabled = true; dlBtn.textContent = '打包中…';
    try {
      const res = await fetchTimed(archiveUrl, { method: 'GET' }, 60000);
      if (!res.ok) {
        on401(ctx, res);
        const txt = await res.text().catch(() => '');
        let j = null; try { j = JSON.parse(txt); } catch (_) {}
        throw new Error(j?.message || j?.error || `下载失败 (HTTP ${res.status})`);
      }
      const fn = `ferroos-backup-${nowStamp()}.tar.gz`;
      downloadBlob(await res.blob(), fn);
      ctx.store.toast(`已下载 ${fn}`, 'ok');
    } catch (e) {
      const m = errS(e);
      eHost.appendChild(A('danger', '生成备份失败', m)); ctx.store.toast(`下载失败：${m}`, 'danger');
    } finally { busyOps = Math.max(0, busyOps - 1); dlBtn.disabled = false; dlBtn.textContent = '下载完整配置包'; }
  });

  function confirmRestore(file) {
    clr(eHost);
    const name = String(file.name || '').trim();
    if (!/\.(tar\.gz|tgz)$/i.test(name)) { eHost.appendChild(A('warn', '格式不支持', '请选 .tar.gz / .tgz 备份包。')); return; }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > 8388608) { eHost.appendChild(A('warn', '文件大小异常', sz <= 0 ? '文件为空。' : `超过 8 MiB 上限 (${fmtBytes(sz)})。`)); return; }
    const mE = h('div', null);
    const go = mkB('确认恢复并重启', 'btn-danger', async () => {
      clr(mE); busyOps += 1; go.disabled = true; go.textContent = '恢复中…';
      try {
        const prevBootId = await readBootId();
        await uploadBin(ctx, restoreUrl, file, { ct: 'application/gzip' });
        probing = true;
        ctx.store.closeModal();
        ctx.store.toast('配置已恢复，设备重启中…', 'warn');
        if (stopProbe) stopProbe();
        stopProbe = mountProbe(ctx, host, () => card, { waitSec: 60, prevBootId, title: '正在应用备份并重启，请勿断电！', detail: `已恢复 ${name} (${fmtBytes(sz)})，约 60 秒恢复。`, onBadge: setB });
      } catch (e) { mE.appendChild(A('danger', '恢复失败', errS(e))); go.disabled = false; go.textContent = '确认恢复并重启'; }
      finally { busyOps = Math.max(0, busyOps - 1); }
    });
    ctx.store.openModal('确认恢复系统配置', stk(12,
      A('danger', '将覆盖全部系统配置并重启', '含 /etc/config、SSH、IPsec 与 DDNSTO 配置。'), mE,
      kv([['备份文件', name, MN_B], ['大小', fmtBytes(sz), MN]])), mFoot(ctx, go));
  }

  fIn.addEventListener('change', () => { const f = fIn.files?.[0]; fIn.value = ''; if (f && !locked && !nandRo) confirmRestore(f); });
  const rDis = locked || nandRo;
  host.appendChild(eHost);
  if (nandRo) host.appendChild(A('warn', 'NAND 只读守卫生效', '仅支持下载备份，已锁定覆写恢复。'));
  host.appendChild(h('div', { class: 'switch-row' },
    h('div', null, h('div', { style: { fontWeight: 620 } }, '一键下载完整配置包 (.tar.gz)'), hint('通过 OpenWrt 原生 sysupgrade -b 打包完整 /etc/config/*、SSH、IPsec 与网络配置')),
    dlBtn
  ));
  host.appendChild(h('div', { class: 'switch-row' },
    h('div', null, h('div', { style: { fontWeight: 620 } }, '上传 .tar.gz 恢复配置'), hint(nandRo ? 'NAND 只读守卫已锁定覆写恢复' : locked ? '回放只读态已锁定恢复操作' : '上传先前导出的 .tar.gz / .tgz 备份包并重启生效')),
    mkB('上传 .tar.gz 恢复', 'btn-sm', () => { if (!rDis) fIn.click(); }, { disabled: rDis })
  ));
  card = C(hd(h('h3', null, '系统配置备份与恢复（OpenWrt 原生 .tar.gz）'), bdg), stk(12, fIn, host));
  card._busy = () => busyOps > 0 || probing;
  card._cleanup = () => { if (stopProbe) { stopProbe(); stopProbe = null; } };
  return card;
}

function uciSummaryCard(ctx, bk, bE, reload) {
  if (bE) {
    return C(
      hd(row(8, h('h3', null, '原生 UCI 配置摘要 (/etc/config/*)'), B('warn', '读取异常')), mkB('刷新', 'btn-sm', reload)),
      errRetry('读取原生 UCI 配置失败', bE, reload)
    );
  }
  const pkgs = Array.isArray(bk?.packages) ? bk.packages : [];
  const pkgCount = bk?.package_count != null && Number.isFinite(+bk.package_count) ? +bk.package_count : pkgs.length;
  const failedPkgs = Array.isArray(bk?.failed_packages) ? bk.failed_packages : [];
  const uciSha = String(bk?.uci_sha256 || '').trim();
  const uciText = String(bk?.uci_snapshot || '');
  const redacted = bk?.secrets_redacted !== false;
  const lines = uciText ? uciText.split(/\r?\n/).length : 0;
  const totalPkgBytes = pkgs.reduce((acc, p) => acc + Math.max(0, Number(p?.size_bytes || 0)), 0);
  const snapBytes = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(uciText).length : uciText.length;

  const previewBody = stk(12,
    hint('仅用于只读查看与故障排查，明文密码与密钥已自动脱敏；备份恢复请使用上方 OpenWrt 原生 .tar.gz 归档。'),
    uciSha ? kv([['完整 SHA-256 指纹', uciSha, MN_S]]) : null,
    pkgs.length ? h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
      ...pkgs.map((p) => B('muted', `${p?.name || '--'} · ${fmtBytes(Number(p?.size_bytes || 0))}`))) : null,
    h('div', { class: 'row', style: { gap: '8px', ...ST_END } },
      mkB('复制配置', 'btn-sm', () => copyText(ctx, uciText, '已复制脱敏 UCI 配置')),
      mkB('下载 .txt', 'btn-sm btn-primary', () => {
        if (!uciText.trim()) { ctx.store.toast('暂无可下载的 UCI 配置内容', 'warn'); return; }
        const fn = `ferroos-uci-${nowStamp()}.txt`;
        const ok = saveTxt(fn, uciText);
        ctx.store.toast(ok ? `已下载 ${fn}` : '浏览器不支持下载', ok ? 'ok' : 'warn');
      })
    ),
    h('pre', { class: 'code-block', style: { maxHeight: '340px' } }, uciText || '暂无 UCI 配置内容')
  );

  return C(
    hd(row(8, h('h3', null, '原生 UCI 配置摘要 (/etc/config/*)'), B(redacted ? 'ok' : 'info', redacted ? '只读 · 已脱敏' : '只读查看')), mkB('刷新', 'btn-sm', reload)),
    stk(12,
      failedPkgs.length ? A('warn', `部分配置文件读取失败 (${failedPkgs.length})`, failedPkgs.map((x) => (typeof x === 'string' ? x : (x?.name || String(x)))).join('、')) : null,
      h('div', { class: 'stat-grid' },
        S('配置文件数量', `${pkgCount} 个`, totalPkgBytes > 0 ? `/etc/config/* · ${fmtBytes(totalPkgBytes)}` : '/etc/config/* 原生配置', pkgCount > 0 ? 'ok' : 'neutral'),
        S('指纹摘要 (SHA-256)', uciSha ? `${uciSha.slice(0, 12)}…` : '--', uciSha ? '实时汇总校验指纹' : '未生成指纹', uciSha ? 'info' : 'neutral'),
        S('只读预览规模', `${lines} 行`, `${fmtBytes(snapBytes)} · ${redacted ? '敏感字段已脱敏' : '标准导出'}`, 'ok')
      ),
      det('展开只读脱敏 UCI 配置预览', B('muted', `${lines} 行 · 只读`), previewBody, false)
    )
  );
}

function maintCard(ctx, nandRo) {
  const locked = isRo(ctx);
  const host = stk(12);
  let card = null;
  let busyOps = 0;
  let probing = false;
  let stopProbe = null;

  const openRb = () => {
    if (locked) return;
    const go = mkB('确认立即重启', 'btn-danger', async () => {
      busyOps += 1; go.disabled = true; go.textContent = '下发中…';
      try {
        const prevBootId = await readBootId();
        await ctx.api.post('/api/system/reboot', { confirm: true }, T15);
        probing = true;
        ctx.store.closeModal();
        ctx.store.toast('设备正在安全重启…', 'warn');
        if (stopProbe) stopProbe();
        stopProbe = mountProbe(ctx, host, () => card, { waitSec: 60, prevBootId, title: '正在重启路由器，请勿断电', detail: '已保存配置不丢失，约 60 秒后自动恢复。' });
      } catch (e) { ctx.store.toast(`重启失败：${errS(e)}`, 'danger'); go.disabled = false; go.textContent = '确认立即重启'; }
      finally { busyOps = Math.max(0, busyOps - 1); }
    });
    ctx.store.openModal('确认安全重启', A('warn', '连接将短暂中断', '重启约 60 秒，配置不会丢失。'), mFoot(ctx, go));
  };

  const openReset = () => {
    if (locked || nandRo) return;
    const eH = h('div', null);
    const ph = h('input', { class: 'input mono', type: 'text', placeholder: '输入 RESET', autocomplete: 'off' });
    ph.value = '';
    const go = mkB('确认恢复出厂', 'btn-danger', async () => {
      clr(eH);
      if (ph.value.trim() !== 'RESET') { eH.appendChild(A('warn', '确认词错误', '请输入大写 RESET。')); return; }
      busyOps += 1; go.disabled = true; go.textContent = '重置中…';
      try {
        const prevBootId = await readBootId();
        await ctx.api.post('/api/system/factory-reset', { confirm_phrase: 'FACTORY-RESET' }, T15);
        probing = true;
        ctx.store.closeModal();
        ctx.store.toast('已受理出厂重置，即将重启…', 'warn');
        if (stopProbe) stopProbe();
        stopProbe = mountProbe(ctx, host, () => card, { waitSec: 75, prevBootId, title: '正在恢复出厂设置并重启，请勿断电', detail: '全部用户配置将清空并恢复默认 IP 与无线。' });
      } catch (e) { eH.appendChild(A('danger', '重置失败', errS(e))); go.disabled = false; go.textContent = '确认恢复出厂'; }
      finally { busyOps = Math.max(0, busyOps - 1); }
    }, { disabled: true });
    ph.addEventListener('input', () => { clr(eH); go.disabled = ph.value.trim() !== 'RESET'; });
    ctx.store.openModal('恢复出厂设置', stk(14, A('danger', '不可逆操作', '清除全部用户配置、宽带账号与无线密码并重启。'), eH, fld('输入大写 RESET 解锁', ph)), mFoot(ctx, go));
  };

  host.appendChild(h('div', { class: 'switch-row' },
    h('div', null, h('div', { style: { fontWeight: 620 } }, '重启路由器'), hint(locked ? '回放态已锁定' : '安全重启并自动探活恢复')),
    mkB('安全重启', 'btn-sm btn-danger', openRb, { disabled: locked })
  ));
  host.appendChild(h('div', { class: 'switch-row' },
    h('div', null, h('div', { style: { fontWeight: 620, color: 'var(--red)' } }, '恢复出厂设置'), hint(nandRo ? 'NAND 只读守卫已禁止出厂重置' : locked ? '回放态已锁定' : '清空配置恢复默认（需输入 RESET）')),
    mkB('恢复出厂设置', 'btn-sm btn-danger', openReset, { disabled: locked || nandRo })
  ));
  card = C(hd(h('h3', null, '系统维护'), B('muted', '电源与重置')), host);
  card._busy = () => busyOps > 0 || probing;
  card._cleanup = () => { if (stopProbe) { stopProbe(); stopProbe = null; } };
  return card;
}

function netTxLedgerCard(ctx, led, lE, reload) {
  const locked = isRo(ctx);
  const rawPend = led?.pending_tx && typeof led.pending_tx === 'object' ? led.pending_tx : null;
  const pend = rawPend ? (normalizeTxPayload(rawPend) || rawPend) : null;
  const phase = String(led?.current_phase || (pend ? pend.phase || 'pending_confirm' : 'idle'));
  const sha = String(led?.live_config_sha256 || '').trim();
  const pkgs = +(led?.package_count || 0);
  const srcTag = String(led?.config_source || 'native_uci');
  const txId = String(pend?.tx_id || rawPend?.tx_id || rawPend?.id || '').trim();
  const txKind = String(pend?.tx_kind || rawPend?.tx_kind || rawPend?.kind || led?.tx_kind || '').trim();
  const txPayload = { tx_id: txId, ...(txKind ? { tx_kind: txKind } : {}) };
  const scopeLabel = formatTxDomains(pend || led) || '配置';
  const scopeChips = scopeLabel.split('、').filter(Boolean);
  const remSec = pend ? (pend.deadline_remaining_s ?? +(rawPend?.remaining_sec || 0)) : 0;
  const totSec = Math.max(1, Number(rawPend?.rollback_timeout_s || pend?.rollback_timeout_s || remSec || 90));
  const remPct = Math.max(0, Math.min(100, Math.round((Math.max(0, remSec) / totSec) * 100)));
  const entries = Array.isArray(led?.entries) ? led.entries : (Array.isArray(led?.history) ? led.history : []);
  const phaseMeta = (p) => {
    const k = String(p || '').toLowerCase();
    if (k === 'confirmed') return ['ok', '已确认'];
    if (k === 'rolled_back' || k === 'reverted' || k === 'expired') return ['warn', '已回滚'];
    if (k === 'rollback_failed' || k === 'reload_failed') return ['danger', '异常'];
    if (k === 'pending_confirm' || k === 'applied' || k === 'pending') return ['warn', '待确认'];
    return ['muted', k || 'idle'];
  };
  let busyOps = 0;
  const acts = [];
  if (pend && !locked) {
    let cfBtn;
    let rbBtn;
    const setActionBusy = (busy) => {
      if (cfBtn) cfBtn.disabled = busy;
      if (rbBtn) rbBtn.disabled = busy;
    };
    cfBtn = mkB('确认保留改动', 'btn-sm btn-primary', async () => {
      if (busyOps > 0) return;
      busyOps += 1; setActionBusy(true);
      try {
        await ctx.api.post('/api/tx/confirm', txPayload, T15);
        ctx.store.toast(`${scopeLabel}改动已确认生效`, 'ok');
        try { await ctx.store.refreshTxStatus(); } catch (_) {}
        await reload();
      } catch (e) { ctx.store.toast(`确认失败：${errS(e)}`, 'danger'); setActionBusy(false); }
      finally { busyOps = Math.max(0, busyOps - 1); }
    });
    rbBtn = mkB('立即回滚', 'btn-sm btn-danger', async () => {
      if (busyOps > 0) return;
      busyOps += 1; setActionBusy(true);
      try {
        await ctx.api.post('/api/tx/rollback', txPayload, T15);
        ctx.store.toast(`已受理回滚并恢复原${scopeLabel}`, 'warn');
        try { await ctx.store.refreshTxStatus(); } catch (_) {}
        await reload();
      } catch (e) { ctx.store.toast(`回滚失败：${errS(e)}`, 'danger'); setActionBusy(false); }
      finally { busyOps = Math.max(0, busyOps - 1); }
    });
    acts.push(cfBtn, rbBtn);
  }

  const isErrPhase = phase === 'rollback_failed' || phase === 'reload_failed';
  const shaChip = sha
    ? h('button', {
        type: 'button',
        class: 'sha-chip mono',
        title: `点击复制完整 SHA-256：${sha}`,
        onClick: () => copyText(ctx, sha, `已复制配置指纹 ${sha.slice(0, 12)}`),
      }, `# ${sha.slice(0, 12)}`)
    : h('span', { class: 'badge badge-muted mono' }, '# --');

  const commitBar = h('div', { class: 'ledger-commit-bar' },
    row(8,
      B(pend ? 'warn' : isErrPhase ? 'danger' : 'ok', pend ? '90s 护盾激活' : isErrPhase ? '回滚异常' : '稳定基线', true),
      shaChip,
      B('muted', srcTag),
      B('info', `${pkgs} 个 UCI 包`)
    ),
    h('span', { class: 't-caption t-muted mono' }, pend ? `tx:${txId || '--'}` : `phase:${phase}`)
  );

  const pendingCard = pend ? h('div', { class: 'ledger-pending' },
    h('div', { class: 'spread' },
      row(6,
        dot('warn'),
        h('strong', { class: 't-sub' }, `待确认的${scopeLabel}变更`),
        ...scopeChips.map((lbl) => B('warn', lbl)),
        txId ? h('span', { class: 'tx-id-chip mono' }, `tx:${txId}`) : null
      ),
      h('span', { class: 'tx-timer-pill mono' }, `剩余 ${remSec} 秒`)
    ),
    h('div', { class: 'pbar' }, h('div', { style: { width: `${remPct}%`, background: remSec <= 15 ? 'var(--danger)' : 'var(--warn)' } })),
    h('div', { class: 'spread' },
      hint(pend.detail ? `${pend.detail} · 超时自动恢复上一稳定基线` : `阶段 ${pend.phase || phase} · 如连接正常请确认，超时自动回滚原配置`),
      acts.length ? row(8, ...acts) : null
    )
  ) : null;

  const timelineRows = entries.length
    ? entries.map((e) => {
        const [tone, label] = phaseMeta(e?.phase);
        const eDomains = formatTxDomains(e);
        const eChips = eDomains ? eDomains.split('、').filter(Boolean) : [];
        return h('div', { class: 'ledger-entry' },
          h('div', { class: 'ledger-entry-main' },
            row(6,
              B(tone, label, true),
              e?.tx_id ? h('span', { class: 'tx-id-chip mono' }, `tx:${String(e.tx_id).slice(0, 12)}`) : null,
              ...eChips.map((d) => B('muted', d))
            ),
            h('span', { class: 't-caption t-muted' }, e?.detail || `${eDomains || '配置'}事务记录`)
          ),
          e?.mono_ms != null ? h('span', { class: 't-micro t-sub-ink mono' }, `${Math.round(+e.mono_ms / 1000)}s`) : null
        );
      })
    : [h('div', { class: 'ledger-entry' },
        h('div', { class: 'ledger-entry-main' },
          row(6, B('ok', '原生基线', true), h('span', { class: 't-body' }, '当前无待确认或近期异常回滚事务')),
          h('span', { class: 't-caption t-muted' }, String(led?.receipt?.summary || '系统与网络配置以原生 /etc/config/* 为准，高风险变更自动启用 90 秒限时回滚保护。'))
        ),
        sha ? h('span', { class: 't-micro t-sub-ink mono' }, sha.slice(0, 12)) : null
      )];

  const body = stk(12,
    lE ? A('warn', '读取配置事务状态失败', lE) : null,
    commitBar,
    pendingCard,
    stk(8,
      h('div', { class: 'spread' }, h('span', { class: 'sub-head' }, '原子事务审计记录'), h('span', { class: 't-micro t-muted mono' }, `${entries.length} 条回执`)),
      h('div', { class: 'ledger-timeline' }, ...timelineRows)
    )
  );
  const card = C(hd(row(8, h('h3', null, '配置事务与回滚账本'), B(pend ? 'warn' : isErrPhase ? 'danger' : 'ok', pend ? '待确认' : isErrPhase ? '异常' : '原生空闲', true)), mkB('刷新', 'btn-sm', reload)), body);
  card._busy = () => busyOps > 0;
  return card;
}

async function backupPanel(ctx, reload) {
  const [bS, gS] = await Promise.allSettled([ctx.api.get('/api/system/backup', T15), ctx.api.get('/api/system/general', T15)]);
  const bk = bS.status === 'fulfilled' ? bS.value : null;
  const bE = bS.status === 'rejected' ? errS(bS.reason) : '';
  const nandRo = Boolean((gS.status === 'fulfilled' ? gS.value : null)?.heyang_nand_read_only_guard);
  const archiveUrl = typeof bk?.archive_endpoint === 'string' && bk.archive_endpoint.startsWith('/api/') ? bk.archive_endpoint : '/api/system/backup/archive';
  const restoreUrl = typeof bk?.restore_endpoint === 'string' && bk.restore_endpoint.startsWith('/api/') ? bk.restore_endpoint : '/api/system/backup/restore';
  const archive = archiveCard(ctx, nandRo, archiveUrl, restoreUrl);
  const maint = maintCard(ctx, nandRo);
  const wrap = stk(16, archive, uciSummaryCard(ctx, bk, bE, reload), maint);
  wrap._sseBusy = () => Boolean(archive._busy?.() || maint._busy?.());
  wrap._cleanup = () => { archive._cleanup?.(); maint._cleanup?.(); };
  return wrap;
}

async function ledgerPanel(ctx, reload) {
  const [lS] = await Promise.allSettled([ctx.api.get('/api/tx/ledger', T15)]);
  const led = lS.status === 'fulfilled' ? lS.value : null;
  const lE = lS.status === 'rejected' ? errS(lS.reason) : '';
  const card = netTxLedgerCard(ctx, led, lE, reload);
  const wrap = stk(16, card);
  wrap._sseBusy = () => Boolean(card._busy?.());
  return wrap;
}

async function backupTab(ctx, stateRef, initTab = 'backup') {
  let tab = initTab === 'ledger' ? 'ledger' : 'backup';
  stateRef.backupTab = tab;
  const root = stk(16);
  const body = stk(16);
  let loadingOps = 0;
  let gen = 0;
  root._sseBusy = () => loadingOps > 0 || Boolean(body.firstChild?._sseBusy?.());
  root._cleanup = () => { for (const ch of body.children || []) ch?._cleanup?.(); };
  const tabs = mkTabs([['backup', '备份与维护'], ['ledger', '事务账本']], tab, '备份与账本', (id) => paint(id));

  async function paint(t) {
    const cur = ++gen;
    tab = t === 'ledger' ? 'ledger' : 'backup';
    stateRef.backupTab = tab;
    tabs.sync(tab);
    ctx.sse?.setTopics?.(tab === 'ledger' ? [] : ['sys_backup']);
    loadingOps += 1;
    try {
      for (const ch of body.children || []) ch?._cleanup?.();
      clr(body);
      body.appendChild(h('div', { class: 'empty-box' }, '加载中…'));
      const node = tab === 'ledger'
        ? await ledgerPanel(ctx, () => paint('ledger'))
        : await backupPanel(ctx, () => paint('backup'));
      if (cur === gen) {
        clr(body);
        body.appendChild(node);
      } else {
        node?._cleanup?.();
      }
    } finally {
      loadingOps = Math.max(0, loadingOps - 1);
    }
  }

  root.appendChild(tabs.el);
  root.appendChild(body);
  await paint(tab);
  return root;
}

// ---------------------------------------------------------------------------
// View Entrypoint
// ---------------------------------------------------------------------------

export async function renderView(ctx, subRoute) {
  const host = stk(16);
  const initBackupTab = (subRoute === 'ledger' || subRoute === 'transactions') ? 'ledger' : 'backup';
  const defSt = { svcTab: subRoute === 'cron' ? 'cron' : 'services', backupTab: initBackupTab, serviceKeyword: '', serviceScope: 'all', pkgKeyword: '', pkgScope: 'all', pkgCat: 'all', storeKeyword: '', apkOpen: false };
  const st = ctx.viewState ? (ctx.viewState.sys ||= defSt) : defSt;
  if (subRoute === 'ledger' || subRoute === 'transactions') st.backupTab = 'ledger';
  else if (!st.backupTab) st.backupTab = initBackupTab;
  const act = subRoute === 'setup' ? 'setup'
    : subRoute === 'extensions' || subRoute === 'packages' ? 'extensions'
    : subRoute === 'services' || subRoute === 'cron' ? 'services'
    : subRoute === 'logs' || subRoute === 'processes' ? 'logs'
    : subRoute === 'backup' || subRoute === 'artifacts' || subRoute === 'maintenance' || subRoute === 'transactions' || subRoute === 'ledger' ? 'backup'
    : 'ota';
  if (act === 'logs') host._handlesSse = true;
  host._sseBusy = () => Boolean(host.firstChild?._sseBusy?.());

  async function paint() {
    for (const ch of host.children || []) ch?._cleanup?.();
    clr(host);
    try {
      if (act === 'setup') host.appendChild(await renderSetupWizardView(ctx));
      else if (act === 'ota') host.appendChild(await otaTab(ctx, paint));
      else if (act === 'services') host.appendChild(await svcCronTab(ctx, st, st.svcTab));
      else if (act === 'logs') host.appendChild(await logsTab(ctx, subRoute === 'processes' ? 'processes' : 'syslog'));
      else if (act === 'extensions') host.appendChild(await renderAppStoreTab(ctx, paint, st, { isReplay: isRo, mkPills, row, stk, headRow: hd }));
      else host.appendChild(await backupTab(ctx, st, st.backupTab));
      if (host.firstChild?._handlesSse === true) host._handlesSse = true;
    } catch (e) { host.appendChild(A('danger', '加载失败', errS(e))); }
  }
  host._cleanup = () => { for (const ch of host.children || []) ch?._cleanup?.(); };

  await paint();
  return host;
}
