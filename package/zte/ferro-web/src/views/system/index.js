// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 System Settings: General, Processor & Logging, Firmware Partitions & OTA, Services & Cron, Graded Logs, Backup & Change Ledger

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
  ['ddnsto', 'DDNSTO 远程访问'],
  ['swanctl', 'IPsec 加密网关'],
  ['ksmbd', '局域网文件共享 (SMB)'],
  ['miniupnpd', 'UPnP 自动端口映射'],
  ['ddns', '动态域名解析'],
  ['usteer', '无线无缝漫游引导'],
  ['zte-fttrd', 'FTTR 全光组网服务'],
  ['zmeshd', 'ZMesh 组网控制器'],
  ['prplmesh', 'EasyMesh 异品牌组网'],
  ['sqm-npu', '硬件智能流控队列'],
  ['g100s-lowlat', '游戏低延迟调度'],
];

const TZS = [
  ['Asia/Shanghai', 'CST-8', '中国标准时间', '+8'],
  ['Asia/Hong_Kong', 'HKT-8', '中国香港', '+8'],
  ['Asia/Taipei', 'CST-8', '中国台北', '+8'],
  ['Asia/Singapore', 'SGT-8', '新加坡', '+8'],
  ['Asia/Tokyo', 'JST-9', '东京', '+9'],
  ['Asia/Seoul', 'KST-9', '首尔', '+9'],
  ['Australia/Sydney', 'AEST-10', '悉尼', '+10'],
  ['UTC', 'UTC0', '协调世界时', '+0'],
  ['Europe/London', 'GMT0', '伦敦', '+0'],
  ['Europe/Berlin', 'CET-1', '柏林', '+1'],
  ['America/New_York', 'EST5', '纽约', '-5'],
  ['America/Los_Angeles', 'PST8', '洛杉矶', '-8'],
].map(([z, t, c, o]) => ({ z, t, l: `${c} (UTC${o}) · ${z}` }));

const NTP_PRESETS = [
  ['阿里云 + 苹果授时', 'ntp.aliyun.com, time.apple.com'],
  ['腾讯云 + 国家授时', 'ntp.tencent.com, ntp.ntsc.ac.cn'],
];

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
const GOV = {
  performance: '满速运行',
  schedutil: '自动调频',
  ondemand: '按需调频',
  powersave: '节能模式',
  conservative: '平稳调频',
  userspace: '手动定频',
};
const T15 = { timeoutMs: 15000 };
const T30 = { timeoutMs: 30000 };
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
const errRetry = (t, m, fn) => A('danger', t, stk(8, h('span', null, m), mkB('重试', 'btn-sm', fn)));
const mkTabs = (its, cur, lbl, onPick) => {
  const mp = new Map();
  const el = h(
    'div',
    { class: 'subtabs sym-subtabs', role: 'tablist', 'aria-label': lbl },
    ...its.map(([id, l]) => {
      const b = h(
        'button',
        {
          type: 'button',
          role: 'tab',
          class: `subtab${cur === id ? ' active' : ''}`,
          'aria-selected': String(cur === id),
          onClick: () => onPick(id),
        },
        l
      );
      mp.set(id, b);
      return b;
    })
  );
  const sync = (id) => {
    for (const [k, b] of mp) {
      b.className = `subtab${k === id ? ' active' : ''}`;
      b.setAttribute('aria-selected', String(k === id));
    }
  };
  return { el, sync };
};
const sel = (opts, val, cls = 'select', a) => mkSel(opts, val, { class: cls, ...a });
const errS = (e) => String(e?.message || e);
const fMhz = (k) => (Number.isFinite(+k) && +k > 0 ? `${Math.round(+k / 1000)} MHz` : '--');
const fGov = (g) => {
  const k = String(g || '').trim().toLowerCase();
  return GOV[k] || k || '自动调频';
};
const nearF = (a, t) => (!a.length || a.includes(t) ? t : a.reduce((b, f) => (Math.abs(f - t) < Math.abs(b - t) ? f : b), a[0]));
const clock = () => new Date().toTimeString().slice(0, 8);
const fmtVer = (r) => String(r || '').trim().replace(/^v/i, '').replace(/^(\d+\.\d+)\.0(?=$|-)/, '$1');
const fVer = (r) => {
  const v = fmtVer(r);
  return !v || v.toLowerCase() === 'n/a' ? '--' : v;
};
const fTopo = (t) =>
  t === 'single_ubi_no_rescue'
    ? '单主分区闪存布局（含升级前自动防损预检）'
    : t === 'single_ubi_with_rescue'
      ? '主分区 + 独立救援分区布局'
      : t || '闪存布局未上报';
const fProc = (r) =>
  ({
    R: ['ok', '运行中'],
    S: ['muted', '休眠中'],
    I: ['muted', '空闲线程'],
    D: ['warn', '磁盘等待'],
    T: ['warn', '已暂停'],
    Z: ['danger', '待回收'],
  })[String(r || '').trim().charAt(0).toUpperCase()] || ['muted', r || '常规'];

function mkPills(items, cur, onPick) {
  const m = new Map();
  return h(
    'div',
    { class: 'scenario-pills' },
    ...items.map(([id, l]) => {
      const b = h(
        'button',
        {
          type: 'button',
          class: `scenario-pill${cur === id ? ' active' : ''}`,
          onClick: () => {
            for (const [k, n] of m) n.className = `scenario-pill${k === id ? ' active' : ''}`;
            onPick(id);
          },
        },
        l
      );
      m.set(id, b);
      return b;
    })
  );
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
  const onAb = () => {
    if (ctrl) ctrl.abort();
  };
  if (sig && ctrl) {
    if (sig.aborted) ctrl.abort();
    else sig.addEventListener('abort', onAb, { once: true });
  }
  const tm =
    ctrl && ms > 0
      ? setTimeout(() => {
          to = true;
          ctrl.abort();
        }, ms)
      : null;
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
    if (RB_MARKS.has(t)) {
      mg = true;
      continue;
    }
    if (t.startsWith('#')) {
      mg = false;
      continue;
    }
    const lo = t.toLowerCase();
    const hasInlineMark = lo.includes('# ferro-auto-reboot') || lo.includes('# ferro-scheduled-reboot');
    const clean = hasInlineMark ? t.replace(/\s+#\s*ferro-(?:auto|scheduled)-reboot\b.*$/i, '').trim() : t;
    const p = clean.split(/\s+/);
    if (p.length < 6) {
      mg = false;
      continue;
    }
    const command = p.slice(5).join(' ');
    const isReboot = mg || hasInlineMark || isRbCmd(command);
    mg = false;
    out.push({ raw: t, min: p[0], hour: p[1], dom: p[2], mon: p[3], dow: p[4], schedule: p.slice(0, 5).join(' '), command, isReboot });
  }
  return out;
}

function fRbDesc(e) {
  if (!e) return '未启用';
  const hh = /^\d+$/.test(e.hour) ? p2(e.hour) : e.hour;
  const mm = /^\d+$/.test(e.min) ? p2(e.min) : e.min;
  if (e.dom === '*' && e.mon === '*' && e.dow === '*') return `每天 ${hh}:${mm}`;
  if (e.dom === '*' && e.mon === '*') {
    const w = WDAYS.find(([v]) => v === e.dow || (e.dow === '7' && v === '0'));
    if (w) return `${w[1]} ${hh}:${mm}`;
  }
  return `定时表达式 ${e.schedule}`;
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
    if (RB_MARKS.has(t)) {
      skip = true;
      continue;
    }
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
  for (let i = 0; i < ls.length; i += 1) {
    const t = ls[i].trim();
    if (t && !t.startsWith('#') && t.split(/\s+/).length < 6) return `第 ${i + 1} 行格式无效（需 5 个时间字段加执行命令）`;
  }
  return '';
}

// ---------------------------------------------------------------------------
// Binary Upload + Boot-ID Verified Reboot Probe
// ---------------------------------------------------------------------------

async function uploadBin(ctx, url, buf, { signal, ct = 'application/octet-stream', timeoutMs = 60000 } = {}) {
  if (isRo(ctx)) throw new Error('回放只读模式下禁止上传文件');
  if (typeof fetch !== 'function') throw new Error('当前环境不支持二进制上传');
  const csrf = ctx.api?.getCsrf?.() || ctx.store?.getState?.()?.auth?.csrfToken || '';
  const headers = {
    Accept: 'application/json',
    'Content-Type': ct,
    'X-Ferro-View-Mode': 'live',
    ...(csrf ? { 'X-Ferro-CSRF': csrf } : {}),
  };
  const res = await fetchTimed(url, { method: 'POST', headers, body: buf, signal }, timeoutMs);
  const txt = await res.text();
  let d = null;
  if (txt) {
    try {
      d = JSON.parse(txt);
    } catch (_) {
      d = { raw: txt };
    }
  }
  if (!res.ok) {
    on401(ctx, res);
    throw new Error(d?.message || d?.error || `上传失败 (HTTP ${res.status})`);
  }
  return d || { ok: true };
}

async function readBootId() {
  if (typeof fetch !== 'function') return '';
  try {
    const res = await fetchTimed('/api/healthz', { method: 'GET', cache: 'no-store' }, 2500);
    if (!res?.ok) return '';
    const d = await res.json().catch(() => null);
    return String(d?.boot_id || '').trim();
  } catch (_) {
    return '';
  }
}

function mountProbe(ctx, host, getCard, { waitSec = 60, title, detail, prevBootId = '', targetVersion = '', onBadge }) {
  let tm = null;
  let sec = 0;
  let seenDown = false;
  let okBack = false;
  let busy = false;
  const baseBoot = String(prevBootId || '').trim();
  const stop = () => {
    if (tm) {
      clearInterval(tm);
      tm = null;
    }
  };
  const reloadPage = () => {
    if (typeof location !== 'undefined' && typeof location.reload === 'function') location.reload();
  };
  if (onBadge) onBadge('warn', '重启恢复中');

  const cdEl = h('strong', { class: 'mono t-sub' }, `预计剩余 ${waitSec} 秒`);
  const stEl = hint('正在重启路由器，请保持电源接通…');
  const fill = h('div', { style: { width: '4%', background: 'var(--amber-dot)' } });
  const alHost = h('div', null, A('warn', title, detail));
  const reBtn = mkB('立即检测上线状态', 'btn-sm', () => (okBack ? reloadPage() : probe(true)), { style: { display: 'none' } });

  async function probe(manual = false) {
    if (okBack || busy || typeof fetch !== 'function') return;
    busy = true;
    if (manual) stEl.textContent = '正在核验设备新启动会话…';
    try {
      const res = await fetchTimed('/api/healthz', { method: 'GET', cache: 'no-store' }, 2500);
      if (res && res.ok) {
        const d = await res.json().catch(() => null);
        const cur = String(d?.boot_id || '').trim();
        const chg = Boolean(baseBoot && cur && cur !== baseBoot);
        if (baseBoot ? chg : seenDown) {
          okBack = true;
          stop();
          if (onBadge) onBadge('ok', '已上线');
          fill.style.width = '100%';
          fill.style.background = 'var(--green-dot)';
          cdEl.textContent = '路由器已完成重启并恢复在线';
          stEl.textContent = chg ? `新会话已就绪 (${cur.slice(0, 8)})` : '重连验证成功';
          clr(alHost);
          alHost.appendChild(A('ok', '路由器已恢复在线', targetVersion ? `即将重新载入工作台（目标版本 ${targetVersion}）。` : '即将自动重新载入页面…'));
          reBtn.textContent = '立即进入后台';
          reBtn.className = 'btn btn-sm btn-primary';
          reBtn.style.display = 'inline-flex';
          ctx.store.toast('路由器已重启上线', 'ok');
          setTimeout(reloadPage, 1600);
        } else if (manual || sec >= waitSec) {
          stEl.textContent = '当前服务仍在线，正在等待系统重启切换…';
          reBtn.style.display = 'inline-flex';
        }
      } else {
        seenDown = true;
        stEl.textContent = '路由器正在引导启动，自动检测中…';
      }
    } catch (_) {
      seenDown = true;
      stEl.textContent = '路由器正在初始化网络接口，自动检测中…';
    } finally {
      busy = false;
    }
  }

  clr(host);
  host.appendChild(alHost);
  host.appendChild(stk(8, h('div', { class: 'spread' }, cdEl, stEl), h('div', { class: 'pbar' }, fill), h('div', { class: 'row', style: ST_END }, reBtn)));

  if (typeof setInterval === 'function') {
    tm = setInterval(() => {
      const card = getCard();
      if (card && card.isConnected === false) {
        stop();
        return;
      }
      sec += 1;
      const rem = Math.max(0, waitSec - sec);
      fill.style.width = `${Math.min(98, Math.max(4, Math.round((sec / waitSec) * 100)))}%`;
      cdEl.textContent = rem > 0 ? `预计剩余 ${rem} 秒` : seenDown ? '等待管理后台响应…' : '等待设备重启完成…';
      if (rem === 0) reBtn.style.display = 'inline-flex';
      if (sec >= 12 && sec % 3 === 0) probe(false);
    }, 1000);
  }
  return stop;
}

// ---------------------------------------------------------------------------
// View 1: Comprehensive Apple-Style System Settings & Firmware Partitions (#17, #21)
// ---------------------------------------------------------------------------

function panelLedSwitch(ctx, initial) {
  if (typeof initial !== 'boolean') return null;
  let enabled = initial;
  let busy = false;
  const status = h('span', { 'aria-live': 'polite' });
  const input = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', 'aria-label': '面板指示灯', disabled: isRo(ctx) });
  const paint = (next) => {
    if (busy || typeof next !== 'boolean') return;
    enabled = next;
    input.checked = enabled;
    status.textContent = enabled ? '开启' : '已熄灯';
  };
  paint(initial);
  input.addEventListener('change', async () => {
    if (busy || isRo(ctx)) return;
    const next = input.checked;
    busy = input.disabled = true;
    status.textContent = '正在切换…';
    try {
      const result = await ctx.api.post('/api/system/general', { action: 'set_led', enabled: next }, T15);
      if (!result?.applied_live || result.led_enabled !== next) throw new Error('设备未确认灯光状态');
      enabled = next;
      ctx.store.toast(enabled ? '面板指示灯已开启' : '面板指示灯已熄灭', 'ok');
    } catch (e) {
      ctx.store.toast('灯光切换失败：' + errS(e), 'danger');
    } finally {
      busy = false;
      input.disabled = isRo(ctx);
      paint(enabled);
    }
  });
  return { el: swRow('面板指示灯', status, input), paint };
}

function genCard(ctx, g, genErr, ota, reload, ledRow, onSaved) {
  const dis = isRo(ctx) || Boolean(genErr);
  const hIn = h('input', { class: 'input mono', type: 'text', value: g.hostname, disabled: dis, placeholder: '如 FerroOS-G100S' });
  hIn.value = g.hostname;
  const opts = TZS.some((o) => o.z === g.zonename) ? TZS : [{ z: g.zonename, t: g.timezone, l: `${g.zonename} (${g.timezone})` }, ...TZS];
  const zSel = sel(
    opts.map((o) => [o.z, o.l]),
    g.zonename,
    'select',
    { disabled: dis }
  );
  const tIn = h('input', { class: 'input mono', type: 'text', value: g.timezone, disabled: dis, placeholder: 'CST-8' });
  tIn.value = g.timezone;
  zSel.addEventListener('change', () => {
    const hit = opts.find((o) => o.z === zSel.value);
    if (hit) tIn.value = hit.t;
  });
  const ntpChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(g.ntp_enabled), disabled: dis });
  ntpChk.checked = Boolean(g.ntp_enabled);
  const lanNtpChk = h('input', { type: 'checkbox', class: 'apple-switch', checked: g.ntp_server_enabled !== false, disabled: dis });
  lanNtpChk.checked = g.ntp_server_enabled !== false;
  const ntpIn = h('input', {
    class: 'input mono',
    type: 'text',
    value: (g.ntp_servers || []).join(', '),
    disabled: dis,
    placeholder: 'ntp.aliyun.com, time.apple.com',
  });
  ntpIn.value = (g.ntp_servers || []).join(', ');

  const errBox = h('div', null);
  const svBtn = mkB(
    '保存常规设置',
    'btn-sm btn-primary',
    async () => {
      if (dis) return;
      clr(errBox);
      const hostname = hIn.value.trim();
      const zonename = zSel.value.trim() || 'Asia/Shanghai';
      const timezone = tIn.value.trim() || 'CST-8';
      const ntp_enabled = Boolean(ntpChk.checked);
      const ntp_server_enabled = Boolean(lanNtpChk.checked);
      const ntp_servers = ntpIn.value
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!hostname || hostname.length > 63 || !HOST_RE.test(hostname)) {
        errBox.appendChild(A('warn', '主机名格式无效', '仅支持字母、数字、连字符 - 与点号 .（1~63 位，不支持下划线 _）。'));
        return;
      }
      svBtn.disabled = true;
      svBtn.textContent = '保存中…';
      try {
        await ctx.api.post('/api/system/general', { hostname, timezone, zonename, ntp_enabled, ntp_server_enabled, ntp_servers }, T15);
        ctx.store.toast(`常规与时间设置已保存 (${hostname})`, 'ok');
        onSaved(hostname, zonename);
      } catch (e) {
        errBox.appendChild(A('danger', '保存失败', errS(e)));
      } finally {
        svBtn.disabled = dis;
        svBtn.textContent = '保存常规设置';
      }
    },
    { disabled: dis }
  );

  return C(
    hd(row(8, h('h3', null, '常规信息与时间授时'), B('muted', ota.board_id || ctx.board?.board_id || 'Router')), svBtn),
    stk(
      12,
      genErr ? errRetry('读取常规设置失败', genErr, reload) : null,
      errBox,
      fld('路由器主机名', hIn, hint('显示于局域网设备发现与系统标识中')),
      ledRow,
      h('div', { class: 'form-grid' }, fld('所在地区与时区', zSel), fld('时区编码', tIn)),
      swRow('自动同步网络时间 (NTP)', g.current_time_utc ? `当前标准时 UTC ${g.current_time_utc}` : '连接互联网后自动校准系统时钟', ntpChk),
      swRow('局域网内网 NTP 授时服务', '为内网摄像头、智能家居与局域网主机提供本地高精度时间同步', lanNtpChk),
      fld(
        '上游授时服务器',
        ntpIn,
        row(
          6,
          hint('快捷填入：'),
          ...NTP_PRESETS.map(([lbl, val]) =>
            mkB(
              lbl,
              'btn-sm btn-ghost',
              () => {
                if (!dis) ntpIn.value = val;
              },
              { disabled: dis }
            )
          )
        )
      )
    )
  );
}

function cpuCard(ctx, g, genErr) {
  const cf = g.cpufreq && typeof g.cpufreq === 'object' ? g.cpufreq : {};
  const safeMax = Math.min(CPU_MAX, Number(cf.safe_max_khz || (g.cpu_opp_max_mhz || 1200) * 1000) || CPU_MAX);
  const fSet = new Set();
  for (const f of Array.isArray(cf.available_freqs_khz) ? cf.available_freqs_khz : []) {
    const n = +f;
    if (Number.isFinite(n) && n > 0 && n <= safeMax) fSet.add(Math.round(n));
  }
  if (!fSet.size) {
    for (const f of DEF_F) if (f <= safeMax) fSet.add(f);
  }
  const freqs = [...fSet].sort((a, b) => a - b);
  const lowF = freqs[0] || 500000;
  const ecoF = freqs.includes(688128) ? 688128 : freqs[1] || lowF;
  const hiF = freqs[freqs.length - 1] || safeMax;

  const govs = (Array.isArray(cf.available_governors) ? cf.available_governors : []).map((x) => String(x || '').trim().toLowerCase()).filter(Boolean);
  const hasG = (x) => !govs.length || govs.includes(x);
  const hasPs = govs.includes('powersave');
  const autoG = hasG('schedutil') ? 'schedutil' : hasG('ondemand') ? 'ondemand' : govs[0] || 'schedutil';
  const ecoMax = hasPs ? hiF : ecoF;

  const curK = Number(cf.cur_freq_khz || 0) || (g.cpu_cur_mhz != null ? +g.cpu_cur_mhz * 1000 : 0);
  const curG = String(cf.governor || cf.saved_governor || '').trim().toLowerCase();
  const dis = isRo(ctx) || Boolean(genErr);
  const iMin = nearF(freqs, Number(cf.saved_min_khz || cf.min_freq_khz || lowF));
  const iMax = Math.max(iMin, nearF(freqs, Number(cf.saved_max_khz || cf.max_freq_khz || hiF)));

  const ps = [
    { id: 'perf', g: hasG('performance') ? 'performance' : autoG, l: '满速性能（推荐）', mn: nearF(freqs, 688128), mx: hiF },
    { id: 'auto', g: autoG, l: '智能自动调频', mn: nearF(freqs, 500000), mx: hiF },
    { id: 'eco', g: hasPs ? 'powersave' : autoG, l: '低功耗节能', mn: lowF, mx: ecoMax },
  ];
  const detId = (gv, mx) =>
    gv === 'performance' ? 'perf' : gv === 'powersave' ? 'eco' : gv === 'schedutil' || gv === 'ondemand' ? (!hasPs && +mx <= ecoMax ? 'eco' : 'auto') : '';
  let selG = curG || ps[0].g;
  let actId = detId(curG, iMax);

  const mnS = sel(
    freqs.map((f) => [f, fMhz(f)]),
    iMin,
    'select mono',
    { disabled: dis }
  );
  const mxS = sel(
    freqs.map((f) => [f, f === hiF ? `${fMhz(f)}（安全上限）` : fMhz(f)]),
    iMax,
    'select mono',
    { disabled: dis }
  );
  const segM = new Map();
  const syncSeg = () => {
    for (const [id, b] of segM) {
      b.setAttribute('aria-pressed', String(actId === id));
      b.className = actId === id ? 'subtab active' : 'subtab';
    }
  };
  mnS.addEventListener('change', () => {
    if (+mnS.value > +mxS.value) mxS.value = mnS.value;
    actId = detId(selG, +mxS.value);
    syncSeg();
  });
  mxS.addEventListener('change', () => {
    if (+mxS.value < +mnS.value) mnS.value = mxS.value;
    actId = detId(selG, +mxS.value);
    syncSeg();
  });

  const seg = h(
    'div',
    { role: 'group', 'aria-label': '处理器调频模式', class: 'subtabs cpu-presets' },
    ...ps.map((p) => {
      const b = h(
        'button',
        {
          type: 'button',
          disabled: dis,
          onClick: () => {
            if (dis) return;
            selG = p.g;
            actId = p.id;
            mnS.value = String(p.mn);
            mxS.value = String(Math.max(p.mn, p.mx));
            syncSeg();
          },
        },
        p.l
      );
      segM.set(p.id, b);
      return b;
    })
  );
  syncSeg();

  const errBox = h('div', null);
  const apBtn = mkB(
    '应用调频策略',
    'btn-sm btn-primary',
    async () => {
      if (dis) return;
      clr(errBox);
      const mn = +mnS.value;
      const mx = +mxS.value;
      if (!Number.isFinite(mn) || !Number.isFinite(mx) || mn <= 0 || mn > mx || mx > safeMax) {
        errBox.appendChild(A('warn', '频率范围无效', `请确保最小频率不超过最大频率（上限 ${fMhz(safeMax)}）。`));
        return;
      }
      apBtn.disabled = true;
      apBtn.textContent = '应用中…';
      try {
        const r = await ctx.api.post('/api/system/general', { action: 'set_cpufreq', governor: selG, min_freq_khz: mn, max_freq_khz: mx }, T15);
        ctx.store.toast(`处理器策略已更新：${fGov(r?.cpufreq?.governor || selG)} (${fMhz(mn)} ~ ${fMhz(mx)})`, 'ok');
        if (r?.cpufreq) patchLive(r);
      } catch (e) {
        const m = errS(e);
        errBox.appendChild(A('danger', '应用失败', m));
        ctx.store.toast(`调频失败：${m}`, 'danger');
      } finally {
        apBtn.disabled = dis;
        apBtn.textContent = '应用调频策略';
      }
    },
    { disabled: dis }
  );

  const temp = g.soc_temp_millic != null ? `${(+g.soc_temp_millic / 1000).toFixed(1)} °C` : '--';
  const liveBdg = B(curG === 'performance' ? 'ok' : 'info', `${curK > 0 ? fMhz(curK) : '--'} · ${fGov(curG)}`);
  const tempValEl = h('strong', { class: 'mono t-sub' }, `${temp} · ${g.loadavg || '--'}`);
  const freqValEl = h('strong', { class: 'mono t-sub' }, `${curK > 0 ? fMhz(curK) : '--'} · ${fGov(curG)}`);

  const el = C(
    hd(row(8, h('h3', null, '处理器调频与运行温控'), liveBdg), apBtn),
    stk(
      12,
      errBox,
      seg,
      h('div', { class: 'form-grid' }, fld('最低运行频率', mnS), fld(`最高运行频率（上限 ${fMhz(safeMax)}）`, mxS)),
      h(
        'div',
        { class: 'grid-2' },
        h('div', { class: 'metric-cell' }, h('span', { class: 't-caption t-muted' }, '当前主频与调度策略'), freqValEl, hint(`长期稳定安全上限 ${fMhz(safeMax)}`)),
        h('div', { class: 'metric-cell' }, h('span', { class: 't-caption t-muted' }, '处理器温度与平均负载'), tempValEl, hint('1分钟 / 5分钟 / 15分钟系统负载'))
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
      const freqTxt = `${lastKhz > 0 ? fMhz(lastKhz) : '--'} · ${fGov(lastGov)}`;
      liveBdg.className = `badge badge-${lastGov === 'performance' ? 'ok' : 'info'}`;
      liveBdg.textContent = freqTxt;
      freqValEl.textContent = freqTxt;
    }
    if ('soc_temp_millic' in nextG) lastTemp = nextG.soc_temp_millic;
    if ('loadavg' in nextG) lastLoad = nextG.loadavg || '';
    if ('soc_temp_millic' in nextG || 'loadavg' in nextG) {
      const nt = lastTemp != null ? `${(+lastTemp / 1000).toFixed(1)} °C` : '--';
      tempValEl.textContent = `${nt} · ${lastLoad || '--'}`;
    }
  }
  el._patchLive = patchLive;
  return { el, patchLive };
}

function syslogConfigCard(ctx, g, genErr) {
  const dis = isRo(ctx) || Boolean(genErr);
  const initSize = String(g.log_size_kb || 512);
  const initIp = String(g.log_ip || '');
  const initPort = String(g.log_port || 514);
  const initProto = String(g.log_proto || 'udp').toLowerCase() === 'tcp' ? 'tcp' : 'udp';

  const sizes = [
    ['128', '128 KB（轻量设备）'],
    ['256', '256 KB（标准缓冲）'],
    ['512', '512 KB（推荐容量）'],
    ['1024', '1024 KB（长周期排障）'],
  ];
  if (!sizes.some(([size]) => size === initSize)) sizes.push([initSize, `${initSize} KB（当前容量）`]);
  const sizeSel = sel(sizes, initSize, 'select', { disabled: dis });
  const status = B('muted', '读取异常');
  function showLogConfig(ip, port, size) {
    status.className = `badge badge-${ip ? 'info' : 'muted'}`;
    status.textContent = ip ? `转发目标 ${ip.includes(':') ? '[' + ip + ']' : ip}:${port}` : `本机缓冲 ${size} KB`;
  }
  if (!genErr) showLogConfig(initIp, initPort, initSize);
  const ipIn = h('input', { class: 'input mono', type: 'text', value: initIp, disabled: dis, placeholder: '留空仅保存在本机内存，如 192.168.10.10' });
  ipIn.value = initIp;
  const portIn = h('input', { class: 'input mono', type: 'number', min: '1', max: '65535', value: initPort, disabled: dis });
  portIn.value = initPort;
  const protoSel = sel(
    [
      ['udp', 'UDP（标准低开销）'],
      ['tcp', 'TCP（可靠顺序传输）'],
    ],
    initProto,
    'select',
    { disabled: dis }
  );

  const errBox = h('div', null);
  const saveB = mkB(
    '保存日志设置',
    'btn-sm btn-primary',
    async () => {
      if (dis) return;
      clr(errBox);
      const remoteIp = ipIn.value.trim();
      const remotePort = +(portIn.value || 514);
      if (remoteIp && /\s/.test(remoteIp)) {
        errBox.appendChild(A('warn', '远程服务器地址无效', '请输入有效的 IPv4 / IPv6 地址或主机域名。'));
        return;
      }
      if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
        errBox.appendChild(A('warn', '端口无效', '远程 Syslog 端口须在 1–65535 之间。'));
        return;
      }
      saveB.disabled = true;
      saveB.textContent = '保存中…';
      const size = +sizeSel.value;
      try {
        // The endpoint accepts partial updates. Do not replay stale hostname or NTP settings.
        await ctx.api.post('/api/system/general', { log_size_kb: size, log_ip: remoteIp, log_port: remotePort, log_proto: protoSel.value }, T15);
        showLogConfig(remoteIp, remotePort, size);
        ctx.store.toast('系统日志缓冲与远程转发设置已保存', 'ok');
      } catch (e) {
        errBox.appendChild(A('danger', '保存失败', errS(e)));
      } finally {
        saveB.disabled = dis;
        saveB.textContent = '保存日志设置';
      }
    },
    { disabled: dis }
  );

  return C(
    hd(row(8, h('h3', null, '日志缓冲区与远程 Syslog 转发'), status), saveB),
    stk(
      12,
      errBox,
      fld('内存日志缓冲区大小', sizeSel, hint('日志驻留于环形内存中，自动轮转覆盖旧记录，零闪存写入磨损')),
      fld('远程 Syslog 接收服务器', ipIn, hint('可将路由器拨号、无线关联与防火墙日志实时同步至群晖 NAS 或日志服务器')),
      h('div', { class: 'form-grid' }, fld('远程接收端口', portIn), fld('传输协议', protoSel))
    )
  );
}

// Flat Firmware Partitions & Local .bin Upgrade Card (0 <details>!)
function localFlashCard(ctx, ota, g) {
  const locked = isRo(ctx);
  const nandRo = Boolean(g.heyang_nand_read_only_guard || ota.heyang_read_only_guard);
  const dis = locked || nandRo;
  const ver = fVer(ota.current_version);
  let ph = 'idle';
  let err = '';
  let stg = null;
  let keep = true;
  let ctrl = null;
  let seq = 0;
  let stopP = null;
  let fName = '';
  let done = 0;
  let tot = 0;
  let note = '';
  let wrap = null;

  const bdg = B(dis || ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn', locked ? '回放只读' : nandRo ? '只读保护' : ota.boot_confirmed == null ? '启动状态未知' : ota.boot_confirmed ? '分区状态正常' : '启动待确认');
  const setB = (t, s) => {
    bdg.className = `badge badge-${t}`;
    bdg.textContent = s;
  };
  const host = stk(12);
  const fIn = h('input', { type: 'file', accept: '.bin', style: { display: 'none' } });
  const clrSrv = async () => {
    try {
      await ctx.api.del('/api/system/ota/upload', undefined, T15);
    } catch (_) {}
  };

  async function cancelUp() {
    seq += 1;
    if (ctrl) {
      try {
        ctrl.abort();
      } catch (_) {}
      ctrl = null;
    }
    ph = 'idle';
    err = '';
    stg = null;
    await clrSrv();
    ctx.store.toast('已取消上传并清理临时固件文件', 'warn');
    paint();
  }

  async function startUp(file) {
    if (dis || !file) return;
    err = '';
    stg = null;
    const name = String(file.name || '').trim();
    const lo = name.toLowerCase();
    if (!name) {
      err = '无法读取所选固件文件名';
      paint();
      return;
    }
    if (lo.endsWith('.itb') || lo.includes('transit')) {
      err = '已拦截 .itb 过渡引导镜像，请选择正式的 *-sysupgrade.bin 升级固件。';
      ctx.store.toast('已拦截不兼容的 .itb 镜像', 'danger');
      paint();
      return;
    }
    if (!lo.endsWith('.bin')) {
      err = '仅支持 .bin 格式的路由器升级固件包';
      paint();
      return;
    }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > OTA_MAX) {
      err = sz <= 0 ? '固件文件为空' : `固件大小 ${fmtBytes(sz)} 超过 64 MiB 安全上限`;
      paint();
      return;
    }

    const my = ++seq;
    const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    ctrl = ac;
    ph = 'uploading';
    fName = name;
    done = 0;
    tot = sz;
    note = '正在分片上传至内存暂存区…';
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
        if (fin) {
          note = '正在完成完整性校验与硬件兼容性预检…';
          paint();
        }
        last = await uploadBin(ctx, `/api/system/ota/upload?offset=${off}&total=${sz}&filename=${encodeURIComponent(name)}&final=${fin}`, buf, { signal: ac?.signal });
        if (my !== seq || ac?.signal?.aborted) return;
        done = end;
        if (!fin) paint();
      }
      if (my !== seq || ac?.signal?.aborted) return;
      ctrl = null;
      stg = last || {};
      ph = 'staged';
      keep = true;
      ctx.store.toast(stg.sysupgrade_test_ok ? '本地固件兼容性预检通过' : '固件未通过兼容性校验', stg.sysupgrade_test_ok ? 'ok' : 'danger');
      paint();
    } catch (e) {
      if (my !== seq || e?.name === 'AbortError') return;
      ctrl = null;
      ph = 'idle';
      err = errS(e);
      await clrSrv();
      ctx.store.toast(`上传失败：${err}`, 'danger');
      paint();
    }
  }

  function confirmFlash() {
    if (!stg?.sysupgrade_test_ok || dis) return;
    const eBox = h('div', null);
    const go = mkB('确认立即刷写', 'btn-danger', async () => {
      clr(eBox);
      go.disabled = true;
      go.textContent = '刷写中…';
      try {
        const prevBootId = await readBootId();
        const r = await ctx.api.post('/api/system/ota/flash', { expected_sha256: stg.sha256, keep_config: Boolean(keep) }, { timeoutMs: 60000 });
        ctx.store.closeModal();
        if (stopP) stopP();
        ph = 'flashing';
        stopP = mountProbe(ctx, host, () => wrap, {
          waitSec: 90,
          prevBootId,
          title: '正在写入新固件并重启，请勿切断电源！',
          detail: `${(r?.keep_config ?? keep) ? '保留当前配置与已装插件列表' : '清除配置恢复初始设置'} · 校验指纹 ${String(r?.sha256 || stg.sha256 || '').slice(0, 16)}…`,
          onBadge: setB,
        });
      } catch (e) {
        eBox.appendChild(A('danger', '刷写失败', errS(e)));
        go.disabled = false;
        go.textContent = '确认立即刷写';
      }
    });
    ctx.store.openModal(
      '确认刷写本地固件',
      stk(
        12,
        A('danger', '升级期间请勿断电', keep ? '将写入新固件并无损保留现有宽带、无线与防火墙配置，耗时约 90 秒。' : '将清空全部个人配置并恢复出厂默认，请确认已完成配置备份！'),
        eBox,
        kv([
          ['固件文件名', stg.filename || fName, MN_B],
          ['固件体积', fmtBytes(stg.size_bytes || tot), MN],
          ['SHA-256 指纹', stg.sha256 || '--', MN_S],
          ['升级策略', keep ? '保留当前配置' : '清除全部配置'],
        ])
      ),
      mFoot(ctx, go)
    );
  }

  fIn.addEventListener('change', () => {
    const f = fIn.files?.[0];
    fIn.value = '';
    if (f) startUp(f);
  });

  function paint() {
    clr(host);
    if (ph === 'uploading') {
      const pct = tot > 0 ? Math.min(100, Math.round((done / tot) * 100)) : 0;
      setB('info', `上传中 ${pct}%`);
      host.appendChild(
        h(
          'div',
          { class: 'stack soft-panel' },
          h('div', { class: 'spread' }, h('strong', { class: 'mono t-body sys-brk' }, fName), h('span', { class: 'mono hint' }, `${fmtBytes(done)} / ${fmtBytes(tot)} (${pct}%)`)),
          h('div', { class: 'pbar' }, h('div', { style: { width: `${Math.max(2, pct)}%`, background: 'var(--accent)' } })),
          h('div', { class: 'spread' }, hint(note), mkB('取消上传', 'btn-sm btn-danger', cancelUp))
        )
      );
      return;
    }
    if (ph === 'staged' && stg) {
      const ok = Boolean(stg.sysupgrade_test_ok);
      setB(ok ? 'ok' : 'danger', ok ? '预检通过' : '预检未通过');
      const chk = h('input', { type: 'checkbox', class: 'apple-switch', checked: keep, disabled: !ok || dis });
      chk.checked = keep;
      chk.addEventListener('change', () => {
        keep = Boolean(chk.checked);
      });
      host.appendChild(A(ok ? 'ok' : 'danger', ok ? '固件签名与机型兼容性校验通过' : '固件兼容性校验未通过', ok ? '已验证镜像完整且适配当前硬件，可安全升级。' : '当前镜像与本机硬件或分区不匹配，已拦截刷写。'));
      host.appendChild(
        kv([
          ['固件文件', stg.filename || fName, MN_B],
          ['镜像大小', fmtBytes(stg.size_bytes || tot), MN],
          ['SHA-256', stg.sha256 || '--', MN_S],
          ['兼容机型', `${stg.board || ota.compatible || '--'}`, MN],
        ])
      );
      if (stg.test_output && String(stg.test_output).trim()) {
        host.appendChild(h('pre', { class: 'code-block', style: { maxHeight: '100px' } }, String(stg.test_output).trim()));
      }
      host.appendChild(swRow('保留当前配置', '保留宽带账号、Wi-Fi 密码、端口转发及插件配置', chk));
      host.appendChild(
        h(
          'div',
          { class: 'spread', style: { gap: '10px' } },
          mkB(
            '取消并重选',
            '',
            async () => {
              await clrSrv();
              stg = null;
              ph = 'idle';
              err = '';
              ctx.store.toast('已清除暂存固件', 'info');
              paint();
            },
            { disabled: locked }
          ),
          mkB('立即刷写并重启', 'btn-primary', confirmFlash, { disabled: !ok || dis })
        )
      );
      return;
    }
    setB(dis || ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn', locked ? '回放只读' : nandRo ? '只读保护' : ota.boot_confirmed == null ? '启动状态未知' : ota.boot_confirmed ? '分区正常' : '启动待确认');
    if (err) host.appendChild(A('danger', '本地固件校验未通过', err));
    if (nandRo) host.appendChild(A('warn', '闪存只读保护已开启', '当前硬件闪存处于只读保护模式，已锁定刷写操作。'));
    const dz = h(
      'div',
      { class: 'apk-dropzone soft-panel spread' },
      stk(
        2,
        h('strong', { class: 't-sub' }, dis ? (locked ? '回放只读模式已锁定本地升级' : '闪存只读保护已锁定刷写') : '拖放本地 .bin 固件包至此，或点击选择文件升级'),
        hint('自动核验 SHA-256 指纹与机型分区兼容性（默认保留全部用户配置）')
      ),
      mkB(
        '选择本地固件 (.bin)',
        'btn-primary',
        () => {
          if (!dis) fIn.click();
        },
        { disabled: dis }
      )
    );
    if (!dis) {
      const hl = (on) => {
        dz.style.borderColor = on ? 'var(--accent)' : '';
        dz.style.background = on ? 'var(--accent-soft)' : '';
      };
      dz.addEventListener('dragover', (e) => {
        e.preventDefault();
        hl(true);
      });
      dz.addEventListener('dragleave', () => hl(false));
      dz.addEventListener('drop', (e) => {
        e.preventDefault();
        hl(false);
        const f = e.dataTransfer?.files?.[0];
        if (f) startUp(f);
      });
    }
    host.appendChild(dz);
  }

  paint();
  const hasDualSlot = Boolean(ota.supports_automatic_slot_rollback || ota.backup_slot_version);
  const partitionTiles = h(
    'div',
    { class: 'grid-2' },
    h(
      'div',
      { class: 'metric-cell' },
      hd(h('span', { class: 't-caption t-muted' }, '当前运行系统'), dot(ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn')),
      h('strong', { class: 'mono t-title' }, `FerroOS ${ver}`),
      hint(ota.boot_confirmed == null ? '启动状态未上报' : ota.boot_confirmed ? '启动正常 · 已确认持久化运行' : '启动验证中 · 待确认稳定运行')
    ),
    h(
      'div',
      { class: 'metric-cell' },
      hd(
        h('span', { class: 't-caption t-muted' }, hasDualSlot ? '备用回退分区' : '闪存分区与升级防损保护'),
        dot(hasDualSlot ? 'info' : 'ok')
      ),
      h(
        'strong',
        { class: 'mono t-sub' },
        hasDualSlot ? `FerroOS ${fVer(ota.backup_slot_version)}` : ota.layout_description || fTopo(ota.flash_topology)
      ),
      hint(ota.kernel_partition_bytes ? `内核分区上限 ${fmtBytes(ota.kernel_partition_bytes)}` : '内核分区上限未上报')
    )
  );

  wrap = C(hd(row(8, h('h3', null, '固件分区状态与本地升级 (.bin)'), bdg), null), stk(12, partitionTiles, fIn, host));
  wrap._uploadBusy = () => ph !== 'idle';
  wrap._cleanup = () => {
    if (stopP) {
      stopP();
      stopP = null;
    }
  };
  return wrap;
}

function maintCard(ctx, nandRo) {
  const locked = isRo(ctx);
  const host = stk(10);
  let card = null;
  let busyOps = 0;
  let probing = false;
  let stopProbe = null;

  const openRb = () => {
    if (locked) return;
    const go = mkB('确认立即重启', 'btn-danger', async () => {
      busyOps += 1;
      go.disabled = true;
      go.textContent = '下发中…';
      try {
        const prevBootId = await readBootId();
        await ctx.api.post('/api/system/reboot', { confirm: true }, T15);
        probing = true;
        ctx.store.closeModal();
        ctx.store.toast('设备正在安全重启…', 'warn');
        if (stopProbe) stopProbe();
        stopProbe = mountProbe(ctx, host, () => card, {
          waitSec: 60,
          prevBootId,
          title: '正在重启路由器，请勿断电',
          detail: '已保存的全部配置不会丢失，约 60 秒后自动恢复连接。',
        });
      } catch (e) {
        ctx.store.toast(`重启失败：${errS(e)}`, 'danger');
        go.disabled = false;
        go.textContent = '确认立即重启';
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    ctx.store.openModal('确认重启路由器', A('warn', '网络连接将短暂中断', '重启过程约需 60 秒，所有已保存配置保持不变。'), mFoot(ctx, go));
  };

  const openReset = () => {
    if (locked || nandRo) return;
    const eH = h('div', null);
    const ph = h('input', { class: 'input mono', type: 'text', placeholder: '输入大写 RESET 确认', autocomplete: 'off' });
    ph.value = '';
    const go = mkB(
      '确认恢复出厂',
      'btn-danger',
      async () => {
        clr(eH);
        if (ph.value.trim() !== 'RESET') {
          eH.appendChild(A('warn', '确认词不匹配', '请输入大写英文字母 RESET。'));
          return;
        }
        busyOps += 1;
        go.disabled = true;
        go.textContent = '重置中…';
        try {
          const prevBootId = await readBootId();
          await ctx.api.post('/api/system/factory-reset', { confirm_phrase: 'FACTORY-RESET' }, T15);
          probing = true;
          ctx.store.closeModal();
          ctx.store.toast('已受理恢复出厂设置，设备即将重启…', 'warn');
          if (stopProbe) stopProbe();
          stopProbe = mountProbe(ctx, host, () => card, {
            waitSec: 75,
            prevBootId,
            title: '正在恢复出厂设置并重启，请勿断电',
            detail: '全部自定义配置将被清空，并恢复至初始默认管理地址与无线名称。',
          });
        } catch (e) {
          eH.appendChild(A('danger', '恢复出厂失败', errS(e)));
          go.disabled = false;
          go.textContent = '确认恢复出厂';
        } finally {
          busyOps = Math.max(0, busyOps - 1);
        }
      },
      { disabled: true }
    );
    ph.addEventListener('input', () => {
      clr(eH);
      go.disabled = ph.value.trim() !== 'RESET';
    });
    ctx.store.openModal(
      '恢复出厂设置',
      stk(14, A('danger', '高风险不可逆操作', '将清空宽带拨号、无线密码、静态绑定、防火墙与已装插件配置并重启设备。'), eH, fld('请输入大写 RESET 解锁确认按钮', ph)),
      mFoot(ctx, go)
    );
  };

  host.appendChild(
    h(
      'div',
      { class: 'switch-row' },
      h('div', null, h('div', { class: 'switch-title' }, '安全重启路由器'), hint(locked ? '回放只读模式已锁定重启操作' : '重新引导系统并自动检测恢复，不丢失任何已存设置')),
      mkB('重启路由器', 'btn-sm', openRb, { disabled: locked })
    )
  );
  host.appendChild(
    h(
      'div',
      { class: 'switch-row' },
      h('div', null, h('div', { class: 'switch-title', style: { color: 'var(--danger-text)' } }, '恢复出厂默认设置'), hint(nandRo ? '闪存只读保护已禁止恢复出厂' : locked ? '回放只读模式已锁定' : '清除所有个人配置恢复初始出厂状态（需输入 RESET 二次确认）')),
      mkB('恢复出厂设置', 'btn-sm btn-danger', openReset, { disabled: locked || nandRo })
    )
  );
  card = C(hd(h('h3', null, '设备电源与恢复出厂维护'), B('muted', '系统维护')), host);
  card._busy = () => busyOps > 0 || probing;
  card._cleanup = () => {
    if (stopProbe) {
      stopProbe();
      stopProbe = null;
    }
  };
  return card;
}

async function otaTab(ctx, reload) {
  const [oS, gS] = await Promise.allSettled([ctx.api.get('/api/system/ota', T15), ctx.api.get('/api/system/general', T15)]);
  const oErr = oS.status === 'rejected' ? errS(oS.reason) : '';
  const gErr = gS.status === 'rejected' ? errS(gS.reason) : '';
  const ota = oS.status === 'fulfilled' && oS.value ? oS.value : {};
  const gr = gS.status === 'fulfilled' && gS.value ? gS.value : {};
  const g = {
    hostname: gr.hostname || 'FerroOS',
    timezone: gr.timezone || 'CST-8',
    zonename: gr.zonename || 'Asia/Shanghai',
    current_time_utc: gr.current_time_utc || '',
    ntp_enabled: gr.ntp_enabled !== false,
    ntp_server_enabled: gr.ntp_server_enabled !== false,
    ntp_servers: Array.isArray(gr.ntp_servers) ? gr.ntp_servers : [],
    log_size_kb: gr.log_size_kb || 512,
    log_ip: gr.log_ip || '',
    log_port: gr.log_port || 514,
    log_proto: gr.log_proto || 'udp',
    uptime_sec: gr.uptime_sec,
    loadavg: gr.loadavg || '',
    mem_total_kib: gr.mem_total_kib,
    mem_available_kib: gr.mem_available_kib,
    cpu_opp_max_mhz: gr.cpu_opp_max_mhz || 1200,
    cpu_cur_mhz: gr.cpu_cur_mhz,
    soc_temp_millic: gr.soc_temp_millic,
    cpufreq: gr.cpufreq || null,
    heyang_nand_read_only_guard: Boolean(gr.heyang_nand_read_only_guard || ota.heyang_read_only_guard),
  };

  const ver = fVer(ota.current_version);
  const memT = ota.mem_total_bytes || (g.mem_total_kib ? g.mem_total_kib * 1024 : 0);
  const memA = ota.mem_available_bytes || (g.mem_available_kib ? g.mem_available_kib * 1024 : 0);
  const locked = isRo(ctx);
  const nandRo = g.heyang_nand_read_only_guard;
  const defaultKeepFor = (s) => (s?.phase === 'ready' ? s.keep_config !== false : true);
  let st = { ...ota };
  let keep = defaultKeepFor(ota);
  let keepLocked = false;
  let autoAp = false;
  let pollTm = null;
  let stopRb = null;
  let hero = null;
  const bn = h('div', { style: { display: 'none' } });
  const stopP = () => {
    if (pollTm) {
      clearInterval(pollTm);
      pollTm = null;
    }
  };
  const busyP = (p) => p === 'downloading' || p === 'verifying';

  async function execApply() {
    autoAp = false;
    stopP();
    try {
      const prevBootId = await readBootId();
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'apply', keep_config: keep }, { timeoutMs: 35000 });
      st = { ...st, phase: 'flashing', keep_config: keep, state_message: r?.message || '正在写入固件并重启…' };
      paintOta(st, '', prevBootId);
      ctx.store.toast('已启动固件升级刷写，请勿断电', 'warn');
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
      const go = mkB('确认立即刷写', 'btn-danger', () => {
        ctx.store.closeModal();
        execApply();
      });
      ctx.store.openModal(
        `确认刷写 ${sv}`,
        A(
          keep ? 'warn' : 'danger',
          keep ? '升级期间请勿切断电源' : '高风险 · 将清除全部用户配置',
          keep ? `刷写 ${sv} 并完整保留现有配置，设备重启约需 90 秒。` : `您未勾选保留当前配置，刷写 ${sv} 后路由器将恢复出厂默认状态！`
        ),
        mFoot(ctx, go)
      );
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
          autoAp = false;
          keepLocked = false;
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
      ctx.store.closeModal();
      autoAp = true;
      keepLocked = true;
      try {
        const r = await ctx.api.post('/api/system/ota/apply', { action: 'download', keep_config: keep }, { timeoutMs: 25000 });
        st = { ...st, ...(r || {}), phase: r?.phase && r.phase !== 'idle' ? r.phase : 'downloading', state_error: null };
        paintOta(st, '');
        if (st.phase === 'ready' && st.ready_to_flash) await execApply();
        else startPoll();
      } catch (e) {
        autoAp = false;
        keepLocked = false;
        keep = true;
        st = { ...st, phase: 'error', state_error: errS(e) };
        paintOta(st, '');
        ctx.store.toast(`启动下载失败：${errS(e)}`, 'danger');
      }
    });
    ctx.store.openModal(
      `确认在线升级至 ${nv}`,
      stk(
        12,
        A(keep ? 'warn' : 'danger', '升级期间请保持供电稳定', `${fVer(st.current_version)} → ${nv}（${keep ? '保留当前配置' : '清除配置恢复默认'}），下载校验通过后自动写入重启。`),
        st.release_notes ? h('div', { class: 'ota-notes' }, st.release_notes) : null
      ),
      mFoot(ctx, go)
    );
  }

  async function cancelOta() {
    if (locked) return;
    autoAp = false;
    stopP();
    try {
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'cancel' }, T15);
      st = { ...st, ...(r || {}) };
      if ((st.phase || 'idle') === 'idle') {
        keepLocked = false;
        keep = true;
      }
      paintOta(st, '');
      ctx.store.toast(st.phase === 'idle' ? '已取消在线升级任务' : `当前状态：${st.phase}`, st.phase === 'idle' ? 'info' : 'warn');
    } catch (e) {
      ctx.store.toast(`取消失败：${errS(e)}`, 'danger');
    }
  }

  const mkKeep = () => {
    const dis = locked || keepLocked || autoAp || busyP(st.phase) || st.phase === 'flashing';
    const c = h('input', {
      type: 'checkbox',
      checked: keep,
      disabled: dis,
      onChange: () => {
        keep = c.checked;
      },
    });
    c.checked = keep;
    return h('label', { class: `ota-keep-lbl${dis ? ' is-disabled' : ''}` }, c, h('span', null, '保留当前配置'));
  };

  function paintOta(s, at, prevBootId = '') {
    clr(bn);
    const ph = s.phase || 'idle';
    const vL = fVer(s.current_version || ota.current_version);
    const nv = s.latest_version || s.target_version || '';
    const sv = s.state_version || nv;
    if (ph === 'flashing') {
      stopP();
      bn.style.display = 'block';
      if (!stopRb) {
        stopRb = mountProbe(ctx, bn, () => hero, {
          waitSec: 90,
          prevBootId,
          targetVersion: sv ? fVer(sv) : '',
          title: `正在写入新固件 ${sv ? fVer(sv) : ''}`.trim(),
          detail: s.state_message || '正在写入闪存并重新引导设备，请勿断电。',
        });
      }
      return;
    }
    if (busyP(ph)) {
      const pct = Math.max(2, Math.min(100, +(s.percent || 0)));
      const info =
        s.bytes_total > 0
          ? `${fmtBytes(s.bytes_done)} / ${fmtBytes(s.bytes_total)} (${pct}%)${s.speed_bps > 0 ? ` · ${fmtBytes(s.speed_bps)}/s` : ''}${s.eta_sec > 0 ? ` · 预计剩余 ${s.eta_sec}s` : ''}`
          : s.state_message || '正在连接固件更新源…';
      bn.appendChild(
        h(
          'div',
          { class: 'ota-box stack' },
          h(
            'div',
            { class: 'spread' },
            h('strong', null, `${ph === 'verifying' ? '正在校验数字签名' : '正在下载更新包'} · ${fVer(sv)}`),
            mkB('取消下载', 'btn-sm btn-danger', cancelOta, { disabled: locked })
          ),
          h('div', { class: 'pbar' }, h('div', { style: { width: `${pct}%`, background: ph === 'verifying' ? 'var(--amber-dot)' : 'var(--accent)' } })),
          hint(info)
        )
      );
      bn.style.display = 'block';
      return;
    }
    if (ph === 'ready' && s.ready_to_flash) {
      bn.appendChild(
        stk(
          10,
          A('ok', `更新包 ${fVer(sv)} 已就绪`, s.state_message || '数字签名、SHA-256 指纹与硬件兼容性预检均已通过。'),
          h(
            'div',
            { class: 'spread' },
            mkKeep(),
            row(8, mkB('清除暂存包', 'btn-sm', cancelOta, { disabled: locked }), mkB('立即刷写并重启', 'btn-primary', () => trigApply(true), { disabled: locked || nandRo }))
          )
        )
      );
      bn.style.display = 'block';
      return;
    }
    const items = [];
    if (ph === 'error' || s.state_error || s.check_error || s.error) {
      items.push(A('warn', `更新状态提醒${at ? `（${at}）` : ''}`, String(s.state_error || s.check_error || s.error || '在线升级检测异常')));
    }
    if (s.update_available && nv) {
      const guardErr = nandRo
        ? '闪存只读保护已开启，禁止刷写'
        : s.board_supported === false
          ? '当前硬件型号不在支持列表中'
          : s.compat_matched === false
            ? '分区结构不兼容，需使用指定过渡包'
            : s.enough_ram === false
              ? s.ram_message || '当前可用内存不足，请重启释放内存后再试'
              : '';
      items.push(
        h(
          'div',
          { class: 'ota-box ota-box-hi stack' },
          h(
            'div',
            { class: 'spread' },
            h('strong', { style: { color: 'var(--accent)' } }, `发现新版本 ${fVer(nv)}${+s.download_size > 0 ? ` · ${fmtBytes(s.download_size)}` : ''}${at ? `（${at}）` : ''}`),
            B('info', `${vL} → ${fVer(nv)}`)
          ),
          s.release_notes || s.message ? h('div', { class: 'ota-notes' }, s.release_notes || s.message) : null,
          guardErr ? h('span', { class: 'hint', style: { color: 'var(--red)' } }, guardErr) : null,
          h('div', { class: 'spread' }, mkKeep(), mkB('立即升级', 'btn-primary', startUpgrade, { disabled: locked || Boolean(guardErr) }))
        )
      );
    } else if (at && !items.length) {
      const ok = +(s.checked_at || 0) > 0;
      items.push(
        A(
          ok ? (s.boot_confirmed ? 'ok' : 'warn') : 'warn',
          ok ? `已是最新版本 ${vL}（${at}）` : `未能连接更新源（${at}）`,
          ok ? s.check_message || s.message || (s.boot_confirmed ? '当前固件运行稳定。' : '当前分区启动状态待确认。') : '暂未获取到远程版本清单，请检查外网连接后重试。'
        )
      );
    }
    for (const n of items) bn.appendChild(n);
    bn.style.display = items.length ? 'block' : 'none';
  }

  let chkBusy = false;
  const chkBtn = mkB(
    '检查更新',
    'btn-primary',
    async () => {
      if (locked || chkBusy) return;
      chkBusy = true;
      chkBtn.disabled = true;
      chkBtn.textContent = '检查中…';
      try {
        const r = await ctx.api.get('/api/system/ota?check=1', { timeoutMs: 25000 });
        st = { ...st, ...(r || {}) };
        keep = defaultKeepFor(st);
        paintOta(st, clock());
        if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent('ferro:ota-updated', { detail: st }));
        const hasE = Boolean(st.check_error || st.error);
        const ok = +(st.checked_at || 0) > 0;
        ctx.store.toast(
          st.update_available
            ? `发现新版本：${fVer(st.latest_version)}`
            : hasE
              ? `检查异常：${st.check_error || st.error}`
              : ok
                ? `已是最新版本：${fVer(st.current_version)}`
                : '暂未获取到远程更新清单',
          st.update_available ? 'info' : hasE || !ok ? 'warn' : 'ok'
        );
      } catch (e) {
        clr(bn);
        bn.appendChild(A('danger', '检查更新失败', errS(e)));
        bn.style.display = 'block';
        ctx.store.toast(`检查失败：${errS(e)}`, 'danger');
      } finally {
        chkBusy = false;
        chkBtn.disabled = locked;
        chkBtn.textContent = '检查更新';
      }
    },
    { disabled: locked }
  );

  let liveHost = gr.hostname;
  let liveZone = gr.zonename;
  let liveUp = g.uptime_sec;
  let liveMemT = memT;
  let liveMemA = memA;
  const fmtMeta = () =>
    [
      liveHost,
      liveZone,
      liveUp != null ? `已运行 ${fmtDuration(liveUp)}` : '',
      liveMemA > 0 && liveMemT > 0 ? `可用内存 ${fmtBytes(liveMemA)} / ${fmtBytes(liveMemT)}` : '',
    ]
      .filter(Boolean)
      .join(' · ');
  const metaEl = h('div', { class: 't-caption t-muted mono' }, fmtMeta());

  hero = C(
    null,
    stk(
      14,
      oErr ? errRetry('读取系统升级状态失败', oErr, reload) : null,
      h(
        'div',
        { class: 'ota-hero-row' },
        h(
          'div',
          { class: 'ota-hero-id' },
          renderBrandLogoSvg({ size: 38, variant: 'brand' }),
          h(
            'div',
            { class: 'ota-hero-copy' },
            row(
              8,
              h('h2', { class: 'section-title' }, ota.board_label || ota.board_id || ctx.board?.model || 'FerroOS 智能网关'),
              B('info', `FerroOS ${ver}`),
              h('span', { class: 'ota-boot-chip' }, dot(ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn'), ota.boot_confirmed == null ? '启动状态未知' : ota.boot_confirmed ? '系统分区稳定' : '启动待确认')
            ),
            metaEl
          )
        ),
        chkBtn
      ),
      bn
    )
  );
  if (st.update_available || (st.phase && st.phase !== 'idle')) {
    paintOta(st, '');
    if (busyP(st.phase)) startPoll();
  }

  // Keep forms mounted across saves, live data patches and firmware checks.
  const led = !gErr ? panelLedSwitch(ctx, gr.led_enabled) : null;
  const general = genCard(ctx, g, gErr, ota, reload, led?.el, (hostname, zonename) => {
    liveHost = hostname;
    liveZone = zonename;
    metaEl.textContent = fmtMeta();
  });
  const cpuLive = cpuCard(ctx, g, gErr);
  const logs = syslogConfigCard(ctx, g, gErr);
  const flashCard = localFlashCard(ctx, ota, g);
  const wrap = stk(
    16,
    hero,
    h('div', { class: 'dual-panel-grid grid-2' }, general, cpuLive.el),
    h('div', { class: 'dual-panel-grid grid-2' }, logs, flashCard)
  );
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
    led?.paint(nextG.led_enabled);
  });
  wrap._sseBusy = () => chkBusy || busyP(st.phase) || st.phase === 'flashing' || Boolean(flashCard._uploadBusy?.());
  wrap._cleanup = () => {
    if (unsubGen) {
      const fn = unsubGen;
      unsubGen = null;
      fn();
    }
    stopP();
    if (stopRb) {
      stopRb();
      stopRb = null;
    }
    flashCard._cleanup?.();
  };
  return wrap;
}

// ---------------------------------------------------------------------------
// View 2: Services & Scheduled Reboot / Cron (`system/services` | `system/cron`)
// ---------------------------------------------------------------------------

async function svcPanel(ctx, reload, stateRef) {
  let data;
  try {
    data = await ctx.api.get('/api/system/services', T15);
  } catch (e) {
    return C('系统服务', errRetry('读取系统服务列表失败', errS(e), reload));
  }

  const list = Array.isArray(data?.services) ? data.services : [];
  const coreN = list.filter((s) => s.protected_core).length;
  const hasRun = list.some((s) => s.running !== undefined && s.running !== null);
  const runN = list.filter((s) => s.running === true).length;
  const stopped = list.filter((s) => s.running === false).length;
  const locked = isRo(ctx);
  let kw = stateRef.serviceKeyword || '';
  let scope = stateRef.serviceScope || 'all';
  if ((scope === 'running' || scope === 'stopped') && !hasRun) scope = 'all';
  const cBdg = B(hasRun && runN > 0 ? 'ok' : 'info', hasRun ? `运行中 ${runN} / ${list.length}` : `共 ${list.length} 项`);
  const tHost = h('div', null);
  const byN = new Map(list.map((s) => [s.name, s]));
  const plugs = PLUGS.filter(([id]) => byN.has(id));
  const fMb = (kb) => (+kb > 0 ? `${(+kb / 1024).toFixed(1)} MB` : '0 MB');
  let pOn = 0;
  let pRss = 0;
  let busyOps = 0;

  async function togglePlug(id, lbl, want, chk) {
    busyOps += 1;
    chk.disabled = true;
    try {
      const r = await ctx.api.post(`/api/system/services/${encodeURIComponent(id)}/${want ? 'on' : 'off'}`, {}, T30);
      if (r && ((r.exit_code != null && +r.exit_code !== 0) || r.ok === false || r.accepted === false)) {
        chk.checked = !want;
        ctx.store.toast(`${lbl} 切换失败：${r.output || r.stderr || r.message || `退出码 ${r.exit_code}`}`, 'danger');
      } else {
        ctx.store.toast(`${lbl} 已${want ? '开启' : '关闭'}`, want ? 'ok' : 'warn');
        await reload();
      }
    } catch (e) {
      chk.checked = !want;
      ctx.store.toast(`${lbl} 操作失败：${errS(e)}`, 'danger');
    } finally {
      busyOps = Math.max(0, busyOps - 1);
      chk.disabled = locked;
    }
  }

  const pRows = plugs.map(([id, lbl]) => {
    const s = byN.get(id);
    const on = s.running != null ? Boolean(s.running) : Boolean(s.enabled);
    if (on) pOn += 1;
    pRss += +(s.rss_kb || 0);
    const st = s.running === true ? '运行中' : s.running === false ? (s.enabled ? '开机自启 · 当前停止' : '已关闭') : s.enabled ? '开机自启' : '已关闭';
    const runBdg = s.running !== undefined && s.running !== null ? B(s.running ? 'ok' : 'muted', s.running ? '运行中' : '已停止') : null;
    const chk = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      checked: on,
      disabled: locked,
      'data-mutates-hw': 'true',
      onChange: () => {
        const w = chk.checked;
        const cf =
          w && id === 'zmeshd' && (byN.get('prplmesh')?.running || byN.get('prplmesh')?.enabled)
            ? 'EasyMesh 异品牌组网'
            : w && id === 'prplmesh' && (byN.get('zmeshd')?.running || byN.get('zmeshd')?.enabled)
              ? 'ZMesh 组网控制器'
              : '';
        if (cf) {
          ctx.store.openModal(
            '无线组网服务切换确认',
            A('warn', `开启「${lbl}」将自动停用「${cf}」`, '两套多路由组网控制器不可同时运行，切换期间副路由将短暂重连。'),
            row(
              8,
              mkB('取消', '', () => {
                chk.checked = false;
                ctx.store.closeModal();
              }),
              mkB('确认切换', 'btn-primary', () => {
                ctx.store.closeModal();
                togglePlug(id, lbl, true, chk);
              })
            )
          );
          return;
        }
        togglePlug(id, lbl, w, chk);
      },
    });
    chk.checked = on;
    return swRow(
      row(6, h('span', null, lbl), h('span', { class: 'mono hint' }, id)),
      row(6, runBdg, h('span', null, `${runBdg ? (s.enabled ? '开机自启' : '手动启动') : st} · ${fMb(s.rss_kb)}`)),
      chk
    );
  });

  async function act(b, name, op, lbl, tone = 'ok') {
    const orig = b.textContent;
    busyOps += 1;
    b.disabled = true;
    b.textContent = '执行中…';
    try {
      const r = await ctx.api.post(`/api/system/services/${encodeURIComponent(name)}/${op}`, {}, T30);
      if (r && ((r.exit_code != null && +r.exit_code !== 0) || r.ok === false || r.accepted === false)) {
        ctx.store.toast(`${name} 操作异常：${r.output || r.stderr || r.message || `退出码 ${r.exit_code}`}`, 'danger');
        b.disabled = locked;
        b.textContent = orig;
      } else {
        ctx.store.toast(`${lbl} ${name}`, tone);
        await reload();
      }
    } catch (e) {
      ctx.store.toast(`失败：${errS(e)}`, 'danger');
      b.disabled = locked;
      b.textContent = orig;
    } finally {
      busyOps = Math.max(0, busyOps - 1);
    }
  }

  let sTm = null;
  function paintTbl() {
    const q = kw.trim().toLowerCase();
    const rows = list.filter(
      (s) =>
        (scope === 'core' ? s.protected_core : scope === 'normal' ? !s.protected_core : scope === 'running' ? s.running === true : scope === 'stopped' ? s.running === false : true) &&
        (!q || String(s.name || '').toLowerCase().includes(q))
    );
    if (stateRef.serviceSort === 'rss') rows.sort((a, b) => Number(b.rss_kb ?? -1) - Number(a.rss_kb ?? -1));
    if (stateRef.serviceSort === 'name') rows.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    cBdg.textContent = rows.length === list.length ? (hasRun ? `运行中 ${runN} / ${list.length}` : `共 ${list.length} 项`) : `${rows.length} / ${list.length}`;
    clr(tHost);
    tHost.appendChild(
      T(
        [
          { key: 'name', label: '服务名称', render: (r) => row(8, h('strong', { class: 'mono' }, r.name), r.protected_core ? B('info', '系统核心') : null) },
          {
            key: 'enabled',
            label: '运行与自启状态',
            render: (r) =>
              row(
                6,
                r.running !== undefined && r.running !== null
                  ? B(r.running ? 'ok' : 'muted', row(5, dot(r.running ? 'ok' : ''), h('span', null, r.running ? '运行中' : '已停止')))
                  : null,
                B(r.enabled ? 'info' : 'muted', r.enabled ? '开机自启' : '未设自启'),
                +r.rss_kb > 0 ? h('span', { class: 'mono hint' }, fMb(r.rss_kb)) : null
              ),
          },
          {
            key: 'act',
            label: '操作',
            align: 'right',
            render: (r) => {
              // Terminal lifecycle is owned by the toolbox.
              if (r.name === 'ttyd') return h('span', { class: 'hint' }, '由网络工具箱管理');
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
        ],
        rows,
        q ? `未找到匹配「${kw}」的服务` : '暂无系统服务'
      )
    );
  }

  const sIn = h('input', {
    class: 'input filter-input',
    type: 'search',
    placeholder: '筛选守护服务名称…',
    value: kw,
    onInput: (e) => {
      kw = e.target.value;
      stateRef.serviceKeyword = kw;
      clearTimeout(sTm);
      sTm = setTimeout(paintTbl, 120);
    },
  });
  sIn.value = kw;
  paintTbl();

  const serviceSort = mkSel([['default', '默认顺序'], ['rss', '按内存降序'], ['name', '按名称排序']], stateRef.serviceSort || 'default', {
    'aria-label': '服务排序', onChange: () => { stateRef.serviceSort = serviceSort.value; paintTbl(); },
  });
  const node = stk(
    16,
    C(
      hd(row(8, h('h3', null, '系统守护服务列表 (init.d)'), cBdg), h('div', { class: 'sys-tools' }, sIn, serviceSort)),
      stk(
        12,
        mkPills(
          [
            ['all', `全部 (${list.length})`],
            ...(hasRun ? [['running', `运行中 (${runN})`], ['stopped', `未运行 (${stopped})`]] : []),
            ['core', `系统核心 (${coreN})`],
            ['normal', `可选扩展 (${list.length - coreN})`],
          ],
          scope,
          (id) => {
            scope = id;
            stateRef.serviceScope = id;
            paintTbl();
          }
        ),
        tHost
      )
    ),
    plugs.length
      ? C(
          hd(h('h3', null, '常用可选功能开关'), B(pOn ? 'ok' : 'muted', `已启用 ${pOn} / ${plugs.length} · 内存占用 ${fMb(pRss)}`)),
          stk(10, hint('按需一键启停可选服务并同步更新开机自启，关闭闲置服务可释放物理内存。'), h('div', { class: 'form-grid' }, ...pRows))
        )
      : null
  );
  node._cleanup = () => clearTimeout(sTm);
  node._sseBusy = () => busyOps > 0;
  return node;
}

async function cronPanel(ctx, reload) {
  const locked = isRo(ctx);
  let raw = '';
  try {
    raw = String((await ctx.api.get('/api/system/cron', T15))?.content || '');
  } catch (e) {
    return C('计划任务与定时重启', errRetry('读取计划任务失败（已禁用保存防止覆盖原有规则）', errS(e), reload));
  }

  const rows = parseCron(raw);
  const rb = rows.find((e) => e.isReboot) || null;
  let m0 = 'off';
  let d0 = '0';
  let h0 = '4';
  let n0 = '0';
  if (rb) {
    m0 = rb.dom === '*' && rb.mon === '*' && rb.dow === '*' ? 'daily' : 'weekly';
    if (m0 === 'weekly' && /^[0-7]$/.test(rb.dow)) d0 = rb.dow === '7' ? '0' : rb.dow;
    if (/^\d+$/.test(rb.hour)) h0 = String(Math.max(0, Math.min(23, +rb.hour)));
    if (/^\d+$/.test(rb.min)) n0 = String(Math.max(0, Math.min(59, +rb.min)));
  }

  const mS = sel(
    [
      ['off', '关闭定时自动重启'],
      ['daily', '每天定时重启'],
      ['weekly', '每周定时重启'],
    ],
    m0,
    'select',
    { disabled: locked }
  );
  const dS = sel(WDAYS, d0, 'select', { disabled: locked });
  const hS = sel(
    Array.from({ length: 24 }, (_, i) => [i, `${p2(i)} 时`]),
    h0,
    'select mono',
    { disabled: locked }
  );
  const nS = sel(
    Array.from({ length: 60 }, (_, i) => [i, `${p2(i)} 分`]),
    n0,
    'select mono',
    { disabled: locked }
  );
  const dF = fld('执行星期', dS);
  const hF = fld('执行小时', hS);
  const nF = fld('执行分钟', nS);
  const syncV = () => {
    dF.style.display = mS.value === 'weekly' ? 'flex' : 'none';
    hF.style.display = nF.style.display = mS.value === 'off' ? 'none' : 'flex';
  };
  syncV();
  mS.addEventListener('change', syncV);

  const rbE = h('div', null);
  const svRb = mkB(
    '保存定时重启',
    'btn-sm btn-primary',
    async () => {
      if (locked) return;
      clr(rbE);
      const next = upsertRebootCron(raw, mS.value, dS.value, hS.value, nS.value);
      svRb.disabled = true;
      svRb.textContent = '保存中…';
      try {
        await ctx.api.post('/api/system/cron', { content: next }, T15);
        ctx.store.toast(mS.value === 'off' ? '已关闭定时重启（自定义计划任务完整保留）' : '定时重启计划已保存生效', 'ok');
        await reload();
      } catch (e) {
        rbE.appendChild(A('danger', '保存失败', errS(e)));
        svRb.disabled = locked;
        svRb.textContent = '保存定时重启';
      }
    },
    { disabled: locked }
  );

  const ta = h('textarea', { class: 'textarea mono', rows: 6, disabled: locked, placeholder: '# 分 时 日 月 周 执行命令\n30 4 * * * /usr/bin/logger daily-check' });
  ta.value = raw;
  const rE = h('div', null);
  const svRaw = mkB(
    '保存自定义任务',
    'btn-sm btn-primary',
    async () => {
      if (locked) return;
      clr(rE);
      const ce = checkCron(ta.value);
      if (ce) {
        rE.appendChild(A('warn', '计划任务格式有误', ce));
        return;
      }
      svRaw.disabled = true;
      svRaw.textContent = '保存中…';
      try {
        await ctx.api.post('/api/system/cron', { content: ta.value }, T15);
        ctx.store.toast('自定义计划任务已保存', 'ok');
        await reload();
      } catch (e) {
        rE.appendChild(A('danger', '保存失败', errS(e)));
        svRaw.disabled = locked;
        svRaw.textContent = '保存自定义任务';
      }
    },
    { disabled: locked }
  );

  // Flat dual-panel layout + active cron table (0 <details>!)
  return stk(
    16,
    C(
      hd(row(8, h('h3', null, '当前生效计划列表'), B('info', `${rows.length} 条生效中`)), null),
      T(
        [
          { key: 'schedule', label: '时间表达式', mono: true },
          { key: 'command', label: '执行命令', mono: true },
          { key: 'isReboot', label: '任务类型', align: 'right', render: (r) => B(r.isReboot ? 'info' : 'muted', r.isReboot ? '定时重启' : '自定义任务') },
        ],
        rows,
        '当前暂无已启用的计划任务'
      )
    ),
    h(
      'div',
      { class: 'dual-panel-grid grid-2' },
      C(
        hd(row(8, h('h3', null, '定时自动重启'), B(rb ? 'ok' : 'muted', fRbDesc(rb))), svRb),
        stk(12, rbE, h('div', { class: 'form-grid' }, fld('重启周期', mS), dF, hF, nF), hint('建议设置在凌晨空闲时段执行，仅管理自动重启条目，绝不覆盖自定义任务。'))
      ),
      C(
        hd(row(8, h('h3', null, '自定义计划任务 (Crontab)'), B('muted', '/etc/crontabs/root')), svRaw),
        stk(10, rE, fld('标准 5 字段时间表达式 + 执行命令（每行一条）', ta))
      )
    )
  );
}

async function svcCronTab(ctx, stateRef, initTab = 'services') {
  let tab = initTab === 'cron' ? 'cron' : 'services';
  stateRef.svcTab = tab;
  const root = stk(16);
  const body = stk(16);
  let loadingOps = 0;
  root._sseBusy = () => tab === 'cron' || loadingOps > 0 || Boolean(body.firstChild?._sseBusy?.());
  const tabs = mkTabs(
    [
      ['services', '系统守护服务'],
      ['cron', '计划任务与定时重启'],
    ],
    tab,
    '服务与计划',
    (id) => paint(id)
  );

  let generation = 0;
  let cronDraft = null;
  root._cleanup = () => { ++generation; body.firstChild?._cleanup?.(); };
  async function paint(t, reset = false) {
    const current = ++generation;
    if (reset) cronDraft = null;
    body.firstChild?._cleanup?.();
    tab = t;
    stateRef.svcTab = t;
    tabs.sync(tab);
    ctx.sse?.setTopics?.(tab === 'cron' ? [] : ['sys_services']);
    loadingOps += 1;
    try {
      clr(body);
      body.appendChild(h('div', { class: 'empty-box' }, '正在读取配置…'));
      const node = t === 'cron' ? (cronDraft || await cronPanel(ctx, () => paint('cron', true))) : await svcPanel(ctx, () => paint('services'), stateRef);
      if (current !== generation) { node?._cleanup?.(); return; }
      if (t === 'cron') cronDraft = node;
      clr(body);
      body.appendChild(node);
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
// View 3: Graded System Logs, Kernel dmesg & Processes (#19, #20, #1 — Zero Refresh Button)
// ---------------------------------------------------------------------------

async function logsTab(ctx, initMode = 'syslog') {
  let mode = ['syslog', 'dmesg', 'processes'].includes(initMode) ? initMode : 'syslog';
  let lvl = 'all';
  let pSt = 'all';
  let pSort = 'rss';
  let kw = '';
  const cache = { syslog: null, dmesg: null, processes: null };
  const stamp = { syslog: '', dmesg: '', processes: '' };
  const root = stk(16);
  const titleEl = h('h3', null, '系统日志');
  const cBdg = B('info', '0 条');
  const metaEl = hint('');
  const summaryHost = h('div', { class: 'sys-telemetry' });
  const fHost = h('div', { class: 'scenario-pills' });
  const bHost = stk(8);
  let sTm = null;
  const sIn = h('input', {
    class: 'input filter-input',
    type: 'search',
    placeholder: '搜索日志关键字或模块名…',
    onInput: (e) => {
      kw = e.target.value;
      clearTimeout(sTm);
      sTm = setTimeout(paint, 140);
    },
  });

  const fLines = (ls) => {
    const q = kw.trim().toLowerCase();
    const out = [];
    for (let i = 0; i < ls.length; i += 1) {
      const text = String(ls[i] ?? '');
      if (!text.trim() && ls.length > 1) continue;
      const l = logLvl(text);
      if ((lvl === 'all' || l === lvl || (lvl === 'issues' && (l === 'warn' || l === 'error'))) && (!q || text.toLowerCase().includes(q))) out.push({ idx: i + 1, text, l });
    }
    return out;
  };
  const fProcs = (ps) => {
    const q = kw.trim().toLowerCase();
    return ps
      .filter((p) => {
        const c = String(p.state || '').trim().charAt(0).toUpperCase();
        if (pSt === 'running' && c !== 'R') return false;
        if (pSt === 'sleeping' && c !== 'S' && c !== 'I') return false;
        return !q || `${p.pid} ${p.name || ''} ${p.state || ''}`.toLowerCase().includes(q);
      })
      .sort((a, b) => (pSort === 'pid' ? +(a.pid || 0) - +(b.pid || 0) : +(b.rss_kib || 0) - +(a.rss_kib || 0) || +(a.pid || 0) - +(b.pid || 0)));
  };
  const expTxt = () =>
    mode === 'processes'
      ? ['PID\tNAME\tSTATE\tRSS_KIB', ...fProcs(cache.processes || []).map((p) => `${p.pid}\t${p.name}\t${p.state}\t${p.rss_kib || 0}`)].join('\n')
      : fLines(mode === 'dmesg' ? cache.dmesg || [] : cache.syslog || [])
          .map((r) => r.text)
          .join('\n');

  function paint() {
    clr(summaryHost);
    clr(fHost);
    clr(bHost);
    const ts = stamp[mode] ? ` · 实时同步于 ${stamp[mode]}` : '';

    if (mode === 'processes') {
      const all = cache.processes || [];
      const rN = all.filter((p) => String(p.state || '').trim().charAt(0).toUpperCase() === 'R').length;
      const sN = all.filter((p) => ['S', 'I'].includes(String(p.state || '').trim().charAt(0).toUpperCase())).length;
      const rss = all.reduce((a, p) => a + +(p.rss_kib || 0), 0);

      summaryHost.appendChild(
        h(
          'div',
          { class: 'flat-metrics-4 grid-4' },
          S('采集进程总数', `${all.length} 个`, all.length >= 256 ? '已达单次采样上限 256' : '系统全部活跃进程与内核线程', 'info'),
          S('活跃运行中', `${rN} 个`, '正在占用处理器时间片', rN > 8 ? 'warn' : 'ok'),
          S('休眠待命', `${sN} 个`, '零处理器开销后台等待', 'neutral'),
          S('物理内存占用合计', fmtBytes(rss * 1024), '用户态进程驻留内存总和', 'ok')
        )
      );

      for (const [id, l] of [
        ['all', `全部 (${all.length})`],
        ['running', `活跃运行 (${rN})`],
        ['sleeping', `休眠待命 (${sN})`],
      ]) {
        fHost.appendChild(
          h(
            'button',
            {
              type: 'button',
              class: `scenario-pill${pSt === id ? ' active' : ''}`,
              onClick: () => {
                pSt = id;
                paint();
              },
            },
            l
          )
        );
      }
      fHost.appendChild(
        mkB(pSort === 'rss' ? '当前：按内存降序' : '当前：按 PID 排序', 'btn-sm', () => {
          pSort = pSort === 'rss' ? 'pid' : 'rss';
          paint();
        })
      );
      titleEl.textContent = '系统运行进程';
      sIn.setAttribute('placeholder', '搜索进程名称或 PID…');
      const rows = fProcs(all);
      cBdg.textContent = rows.length === all.length ? `${all.length} 个` : `${rows.length} / ${all.length}`;
      metaEl.textContent = `实时自动同步${ts}`;
      bHost.appendChild(
        T(
          [
            { key: 'pid', label: 'PID', mono: true },
            { key: 'name', label: '进程名称', render: (r) => h('strong', { class: 'mono' }, r.name || '--') },
            {
              key: 'state',
              label: '运行状态',
              render: (r) => {
                const [t, l] = fProc(r.state);
                return B(t, l);
              },
            },
            {
              key: 'rss_kib',
              label: '驻留内存',
              align: 'right',
              render: (r) => h('span', { class: 'mono' }, +(r.rss_kib || 0) > 0 ? fmtBytes(+r.rss_kib * 1024) : '内核线程'),
            },
          ],
          rows,
          kw ? `未找到匹配「${kw}」的进程` : '暂无进程数据'
        )
      );
      return;
    }

    // Graded System Logs & Kernel dmesg (#20: All / Error Only / Warn Only / Info + stats + keyword search + export)
    const raw = (mode === 'dmesg' ? cache.dmesg || [] : cache.syslog || []).filter((ln, idx, a) => String(ln ?? '').trim() || a.length === 1);
    let eN = 0;
    let wN = 0;
    let iN = 0;
    for (const ln of raw) {
      if (!String(ln ?? '').trim()) continue;
      const c = logLvl(ln);
      if (c === 'error') eN += 1;
      else if (c === 'warn') wN += 1;
      else iN += 1;
    }
    const totalValid = eN + wN + iN;

    summaryHost.appendChild(
      h(
        'div',
        { class: 'flat-metrics-4 grid-4' },
        S('最近日志总计', `${totalValid} 条`, mode === 'dmesg' ? '内核环形缓冲最新记录' : '系统环形缓冲最新记录', 'info'),
        S('错误级别', `${eN} 条`, eN === 0 ? '无异常错误事件' : '建议优先排查的故障记录', eN > 0 ? 'danger' : 'ok'),
        S('警告级别', `${wN} 条`, wN === 0 ? '无告警或超时重试' : '超时重试或状态变更提醒', wN > 0 ? 'warn' : 'ok'),
        S('常规信息', `${iN} 条`, '拨号、无线关联与服务常规记录', 'neutral')
      )
    );

    for (const [id, l] of [
      ['all', `全部 (${totalValid})`],
      ['issues', `错误与警告 (${wN + eN})`],
      ['error', `仅错误 (${eN})`],
      ['warn', `仅警告 (${wN})`],
      ['info', `信息 (${iN})`],
    ]) {
      fHost.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `scenario-pill${lvl === id ? ' active' : ''}`,
            onClick: () => {
              lvl = id;
              paint();
            },
          },
          l
        )
      );
    }

    titleEl.textContent = mode === 'dmesg' ? '内核日志 (dmesg)' : '系统运行日志';
    sIn.setAttribute('placeholder', '搜索日志关键字、MAC 或模块名…');
    const hits = fLines(raw);
    cBdg.textContent = hits.length === totalValid ? `${totalValid} 条` : `${hits.length} / ${totalValid} 条`;
    metaEl.textContent = `密码与令牌已自动脱敏${ts}`;

    if (!hits.length) {
      bHost.appendChild(h('div', { class: 'empty-box' }, totalValid ? '当前分级或搜索条件下无匹配日志' : '当前暂无系统日志记录'));
      return;
    }

    // Light/Dark clean glass log list (zero ugly pitch-black box in daylight mode!)
    const lvlMeta = {
      error: ['danger', '错误', 'border-left: 3px solid var(--danger); background: var(--danger-soft);'],
      warn: ['warn', '警告', 'border-left: 3px solid var(--warn); background: var(--warn-soft);'],
      info: ['ok', '信息', ''],
    };
    bHost.appendChild(
      h(
        'div',
        { class: 'stack', style: { gap: '6px', maxHeight: '540px', overflowY: 'auto', paddingRight: '2px' } },
        ...hits.map((it) => {
          const [tone, badgeTxt] = lvlMeta[it.l] || lvlMeta.info;
          const rowStyle =
            it.l === 'error'
              ? { padding: '8px 12px', borderLeft: '3px solid var(--danger)', background: 'var(--danger-soft)' }
              : it.l === 'warn'
                ? { padding: '8px 12px', borderLeft: '3px solid var(--warn)', background: 'var(--warn-soft)' }
                : { padding: '8px 12px' };
          return h(
            'div',
            { class: 'soft-panel spread', style: rowStyle },
            row(
              10,
              h('span', { class: 'mono t-micro t-muted', style: { minWidth: '28px', textAlign: 'right' } }, `#${it.idx}`),
              h('span', { class: 'mono t-caption sys-brk', style: { flex: '1 1 0' } }, it.text)
            ),
            B(tone, badgeTxt)
          );
        })
      )
    );
  }

  const tabs = mkTabs(
    [
      ['syslog', '系统日志'],
      ['dmesg', '内核日志 (dmesg)'],
      ['processes', '运行进程'],
    ],
    mode,
    '日志与进程',
    (id) => load(id, false)
  );

  const searches = new Map();
  async function load(t, force, silent = false) {
    if (mode !== t) {
      searches.set(mode, kw);
      kw = searches.get(t) || '';
      sIn.value = kw;
      clearTimeout(sTm);
    }
    mode = t;
    tabs.sync(mode);
    ctx.sse?.setTopics?.([mode === 'syslog' ? 'logs' : mode]);
    if (force || cache[mode] === null) {
      if (!silent) {
        clr(bHost);
        bHost.appendChild(h('div', { class: 'empty-box' }, '正在读取日志数据…'));
      }
      try {
        if (mode === 'syslog') {
          const r = await ctx.api.get('/api/system/logs', T15);
          cache.syslog = Array.isArray(r?.lines) ? r.lines : r?.logs ? String(r.logs).split(/\r?\n/) : [];
        } else if (mode === 'dmesg') {
          const r = await ctx.api.get('/api/system/dmesg', T15);
          cache.dmesg = Array.isArray(r?.lines) ? r.lines : r?.dmesg ? String(r.dmesg).split(/\r?\n/) : [];
        } else {
          const r = await ctx.api.get('/api/system/processes', T15);
          cache.processes = Array.isArray(r?.processes) ? r.processes : [];
        }
        stamp[t] = clock();
        if (mode !== t) return;
      } catch (e) {
        if (mode !== t) return;
        if (!silent) {
          clr(bHost);
          bHost.appendChild(errRetry('读取日志失败', errS(e), () => load(mode, true)));
        }
        return;
      }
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
        cache.syslog = Array.isArray(payload.lines) ? payload.lines : payload.logs ? String(payload.logs).split(/\r?\n/) : [];
        stamp.syslog = clock();
        preserveUiState(bHost, paint);
      } else if (ev === 'dmesg.delta' && mode === 'dmesg') {
        cache.dmesg = Array.isArray(payload.lines) ? payload.lines : payload.dmesg ? String(payload.dmesg).split(/\r?\n/) : [];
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

  root.appendChild(
    h(
      'div',
      { class: 'spread', style: ST_WRAP },
      tabs.el,
      row(
        8,
        mkB('复制当前视图', 'btn-sm', () => copyText(ctx, expTxt(), '已复制当前日志内容')),
        mkB('导出日志', 'btn-sm btn-primary', () => {
          const t = expTxt();
          if (!t.trim()) {
            ctx.store.toast('当前没有可导出的内容', 'warn');
            return;
          }
          const fn = `ferroos-${mode}-${nowStamp()}.${mode === 'processes' ? 'txt' : 'log'}`;
          const ok = saveTxt(fn, t);
          ctx.store.toast(ok ? `已导出 ${fn}` : '当前浏览器不支持文件下载', ok ? 'ok' : 'warn');
        })
      )
    )
  );
  root.appendChild(summaryHost);
  root.appendChild(C(hd(row(8, titleEl, cBdg), sIn), stk(12, h('div', { class: 'spread', style: ST_WRAP }, fHost, metaEl), bHost)));
  await load(mode, true);
  return root;
}

// ---------------------------------------------------------------------------
// View 4: Backup, Maintenance & Change Ledger (`system/backup` | `system/ledger`) (#21, #27)
// ---------------------------------------------------------------------------

function archiveCard(ctx, nandRo, archiveUrl = '/api/system/backup/archive', restoreUrl = '/api/system/backup/restore') {
  const locked = isRo(ctx);
  const bdg = B('ok', '完整加密归档');
  const setB = (t, s) => {
    bdg.className = `badge badge-${t}`;
    bdg.textContent = s;
  };
  const host = stk(12);
  const eHost = h('div', null);
  const fIn = h('input', { type: 'file', accept: '.tar.gz,.tgz,application/gzip,application/x-gzip', style: { display: 'none' } });
  let card = null;
  let busyOps = 0;
  let probing = false;
  let stopProbe = null;

  const dlBtn = mkB('下载配置备份 (.tar.gz)', 'btn-primary', async () => {
    clr(eHost);
    if (typeof fetch !== 'function' || typeof URL?.createObjectURL !== 'function') {
      h('a', { href: archiveUrl, download: `ferroos-backup-${nowStamp()}.tar.gz` }).click();
      return;
    }
    busyOps += 1;
    dlBtn.disabled = true;
    dlBtn.textContent = '正在打包…';
    try {
      const res = await fetchTimed(archiveUrl, { method: 'GET' }, 60000);
      if (!res.ok) {
        on401(ctx, res);
        const txt = await res.text().catch(() => '');
        let j = null;
        try {
          j = JSON.parse(txt);
        } catch (_) {}
        throw new Error(j?.message || j?.error || `下载失败 (HTTP ${res.status})`);
      }
      const fn = `ferroos-backup-${nowStamp()}.tar.gz`;
      downloadBlob(await res.blob(), fn);
      ctx.store.toast(`已导出配置备份 ${fn}`, 'ok');
    } catch (e) {
      const m = errS(e);
      eHost.appendChild(A('danger', '导出配置备份失败', m));
      ctx.store.toast(`导出失败：${m}`, 'danger');
    } finally {
      busyOps = Math.max(0, busyOps - 1);
      dlBtn.disabled = false;
      dlBtn.textContent = '下载配置备份 (.tar.gz)';
    }
  });

  function confirmRestore(file) {
    clr(eHost);
    const name = String(file.name || '').trim();
    if (!/\.(tar\.gz|tgz)$/i.test(name)) {
      eHost.appendChild(A('warn', '备份包格式不支持', '请选择此前导出的 .tar.gz 或 .tgz 格式备份文件。'));
      return;
    }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > 8388608) {
      eHost.appendChild(A('warn', '备份包体积异常', sz <= 0 ? '备份文件为空。' : `备份包超过 8 MiB 安全上限 (${fmtBytes(sz)})。`));
      return;
    }
    const mE = h('div', null);
    const go = mkB('确认恢复并重启', 'btn-danger', async () => {
      clr(mE);
      busyOps += 1;
      go.disabled = true;
      go.textContent = '正在恢复…';
      try {
        const prevBootId = await readBootId();
        await uploadBin(ctx, restoreUrl, file, { ct: 'application/gzip' });
        probing = true;
        ctx.store.closeModal();
        ctx.store.toast('配置备份已导入，路由器正在重启生效…', 'warn');
        if (stopProbe) stopProbe();
        stopProbe = mountProbe(ctx, host, () => card, {
          waitSec: 60,
          prevBootId,
          title: '正在还原系统配置并重启，请勿断电！',
          detail: `已写入备份包 ${name} (${fmtBytes(sz)})，预计约 60 秒恢复在线。`,
          onBadge: setB,
        });
      } catch (e) {
        mE.appendChild(A('danger', '恢复配置失败', errS(e)));
        go.disabled = false;
        go.textContent = '确认恢复并重启';
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    ctx.store.openModal(
      '确认从备份恢复系统配置',
      stk(
        12,
        A('warn', '将覆盖现有配置并自动重启', '恢复内容包含宽带拨号、无线网络、静态绑定、防火墙规则、SSH 密钥与插件设置。'),
        mE,
        kv([
          ['备份文件名', name, MN_B],
          ['文件大小', fmtBytes(sz), MN],
        ])
      ),
      mFoot(ctx, go)
    );
  }

  fIn.addEventListener('change', () => {
    const f = fIn.files?.[0];
    fIn.value = '';
    if (f && !locked && !nandRo) confirmRestore(f);
  });

  const rDis = locked || nandRo;
  const upBtn = mkB(
    '上传备份文件恢复',
    '',
    () => {
      if (!rDis) fIn.click();
    },
    { disabled: rDis }
  );

  const dz = h(
    'div',
    { class: 'apk-dropzone soft-panel spread' },
    stk(
      2,
      h('strong', { class: 't-sub' }, '导出或拖拽还原完整路由器系统配置 (.tar.gz)'),
      hint(
        nandRo
          ? '当前闪存只读保护已开启，仅支持下载备份'
          : locked
            ? '回放只读模式已锁定恢复操作'
            : '包含宽带账号、Wi-Fi 密码、静态 DHCP 绑定、防火墙策略与插件配置，支持拖拽 .tar.gz 至此还原'
      )
    ),
    row(8, upBtn, dlBtn)
  );

  if (!rDis) {
    const hl = (on) => {
      dz.style.borderColor = on ? 'var(--accent)' : '';
      dz.style.background = on ? 'var(--accent-soft)' : '';
    };
    dz.addEventListener('dragover', (e) => {
      e.preventDefault();
      hl(true);
    });
    dz.addEventListener('dragleave', () => hl(false));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      hl(false);
      const f = e.dataTransfer?.files?.[0];
      if (f) confirmRestore(f);
    });
  }

  host.appendChild(eHost);
  if (nandRo) host.appendChild(A('warn', '闪存只读保护生效中', '当前仅允许导出备份，已锁定配置覆盖写入。'));
  host.appendChild(dz);

  card = C(hd(h('h3', null, '配置备份与恢复'), bdg), stk(12, fIn, host));
  card._busy = () => busyOps > 0 || probing;
  card._cleanup = () => {
    if (stopProbe) {
      stopProbe();
      stopProbe = null;
    }
  };
  return card;
}

// Flat Configuration Inventory & Redacted Preview Card (0 <details>, 0 manual refresh button!)
function uciSummaryCard(ctx, bk, bE, reload) {
  if (bE) {
    return C(hd(row(8, h('h3', null, '当前系统配置清单与脱敏快照'), B('warn', '读取异常')), null), errRetry('读取系统配置摘要失败', bE, reload));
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

  return C(
    hd(
      row(8, h('h3', null, '当前系统配置清单与脱敏快照'), B(redacted ? 'ok' : 'info', redacted ? '密码已自动脱敏' : '只读快照')),
      row(
        8,
        mkB('复制脱敏配置', 'btn-sm', () => copyText(ctx, uciText, '已复制脱敏配置文本')),
        mkB('导出配置文本 (.txt)', 'btn-sm', () => {
          if (!uciText.trim()) {
            ctx.store.toast('当前暂无可导出的配置文本', 'warn');
            return;
          }
          const fn = `ferroos-config-summary-${nowStamp()}.txt`;
          const ok = saveTxt(fn, uciText);
          ctx.store.toast(ok ? `已导出 ${fn}` : '浏览器不支持下载', ok ? 'ok' : 'warn');
        })
      )
    ),
    stk(
      12,
      failedPkgs.length
        ? A(
            'warn',
            `部分配置文件读取受限 (${failedPkgs.length})`,
            failedPkgs.map((x) => (typeof x === 'string' ? x : x?.name || String(x))).join('、')
          )
        : null,
      h(
        'div',
        { class: 'stat-grid' },
        S('受管配置模块', `${pkgCount} 个`, totalPkgBytes > 0 ? `/etc/config/* · 共 ${fmtBytes(totalPkgBytes)}` : '网络、无线、防火墙与服务配置', pkgCount > 0 ? 'ok' : 'neutral'),
        S('配置校验指纹', uciSha ? `${uciSha.slice(0, 12)}…` : '--', uciSha ? '用于核对当前生效配置一致性' : '待生成校验摘要', uciSha ? 'info' : 'neutral'),
        S('脱敏快照行数', `${lines} 行`, `${fmtBytes(snapBytes)} · 宽带与无线密码已隐藏保护`, 'ok')
      ),
      pkgs.length
        ? h(
            'div',
            { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
            ...pkgs.map((p) => B('muted', `${p?.name || '--'} · ${fmtBytes(Number(p?.size_bytes || 0))}`))
          )
        : null,
      uciText
        ? h('pre', { class: 'code-block', style: { maxHeight: '220px' } }, uciText)
        : null
    )
  );
}

function netTxLedgerCard(ctx, led, lE, reload) {
  const locked = isRo(ctx);
  const rawPend = led?.pending_tx && typeof led.pending_tx === 'object' ? led.pending_tx : null;
  const pend = rawPend ? normalizeTxPayload(rawPend) || rawPend : null;
  const phase = String(led?.current_phase || (pend ? pend.phase || 'pending_confirm' : 'idle'));
  const sha = String(led?.live_config_sha256 || '').trim();
  const pkgs = +(led?.package_count || 0);
  const txId = String(pend?.tx_id || rawPend?.tx_id || rawPend?.id || '').trim();
  const txKind = String(pend?.tx_kind || rawPend?.tx_kind || rawPend?.kind || led?.tx_kind || '').trim();
  const txPayload = { tx_id: txId, ...(txKind ? { tx_kind: txKind } : {}) };
  const scopeLabel = formatTxDomains(pend || led) || '系统配置';
  const scopeChips = scopeLabel.split('、').filter(Boolean);
  const remSec = pend ? pend.deadline_remaining_s ?? +(rawPend?.remaining_sec || 0) : 0;
  const totSec = Math.max(1, Number(rawPend?.rollback_timeout_s || pend?.rollback_timeout_s || remSec || 90));
  const remPct = Math.max(0, Math.min(100, Math.round((Math.max(0, remSec) / totSec) * 100)));
  const entries = Array.isArray(led?.entries) ? led.entries : Array.isArray(led?.history) ? led.history : [];
  const phaseMeta = (p) => {
    const k = String(p || '').toLowerCase();
    if (k === 'confirmed') return ['ok', '已确认生效'];
    if (k === 'rolled_back' || k === 'reverted' || k === 'expired') return ['warn', '已自动回滚'];
    if (k === 'rollback_failed' || k === 'reload_failed') return ['danger', '应用异常'];
    if (k === 'pending_confirm' || k === 'applied' || k === 'pending') return ['warn', '等待确认'];
    return ['muted', '空闲'];
  };

  let busyOps = 0;
  const acts = [];
  const inBanner = txId && ctx.hasTxBanner?.(txId);
  if (pend && !locked && !inBanner) {
    let cfBtn;
    let rbBtn;
    const setActionBusy = (busy) => {
      if (cfBtn) cfBtn.disabled = busy;
      if (rbBtn) rbBtn.disabled = busy;
    };
    cfBtn = mkB('确认保留改动', 'btn-sm btn-primary', async () => {
      if (busyOps > 0) return;
      busyOps += 1;
      setActionBusy(true);
      try {
        await ctx.api.post('/api/tx/confirm', txPayload, T15);
        ctx.store.toast(`${scopeLabel}改动已确认持久化`, 'ok');
        try {
          await ctx.store.refreshTxStatus();
        } catch (_) {}
        await reload();
      } catch (e) {
        ctx.store.toast(`确认失败：${errS(e)}`, 'danger');
        setActionBusy(false);
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    rbBtn = mkB('立即回滚', 'btn-sm btn-danger', async () => {
      if (busyOps > 0) return;
      busyOps += 1;
      setActionBusy(true);
      try {
        await ctx.api.post('/api/tx/rollback', txPayload, T15);
        ctx.store.toast(`已恢复修改前的${scopeLabel}`, 'warn');
        try {
          await ctx.store.refreshTxStatus();
        } catch (_) {}
        await reload();
      } catch (e) {
        ctx.store.toast(`回滚失败：${errS(e)}`, 'danger');
        setActionBusy(false);
      } finally {
        busyOps = Math.max(0, busyOps - 1);
      }
    });
    acts.push(cfBtn, rbBtn);
  }

  const isErrPhase = phase === 'rollback_failed' || phase === 'reload_failed';
  const shaChip = sha
    ? h(
        'button',
        {
          type: 'button',
          class: 'sha-chip mono',
          title: `点击复制完整配置校验指纹：${sha}`,
          onClick: () => copyText(ctx, sha, `已复制配置指纹 ${sha.slice(0, 12)}`),
        },
        `指纹 #${sha.slice(0, 12)}`
      )
    : h('span', { class: 'badge badge-muted mono' }, '指纹 #--');

  const commitBar = h(
    'div',
    { class: 'ledger-commit-bar' },
    row(
      8,
      B(pend ? 'warn' : isErrPhase ? 'danger' : 'ok', pend ? '90 秒防断联自动回退保护中' : isErrPhase ? '回滚状态异常' : '当前配置已稳定生效', true),
      shaChip,
      pkgs > 0 ? B('info', `守护 ${pkgs} 组配置模块`) : null
    ),
    h('span', { class: 't-caption t-muted mono' }, pend ? `变更单号 ${txId || '--'}` : '无待确认变更')
  );

  const pendingCard = pend
    ? h(
        'div',
        { class: 'ledger-pending' },
        h(
          'div',
          { class: 'spread' },
          row(
            6,
            dot('warn'),
            h('strong', { class: 't-sub' }, `待确认的${scopeLabel}变更`),
            ...scopeChips.map((lbl) => B('warn', lbl)),
            txId ? h('span', { class: 'tx-id-chip mono' }, txId) : null
          ),
          h('span', { class: 'tx-timer-pill mono' }, `剩余 ${remSec} 秒`)
        ),
        h('div', { class: 'pbar' }, h('div', { style: { width: `${remPct}%`, background: remSec <= 15 ? 'var(--danger)' : 'var(--warn)' } })),
        h(
          'div',
          { class: 'spread' },
          hint(pend.detail ? `${pend.detail} · 若超时未确认将自动恢复修改前配置以防断网失联` : '如当前网络连接正常请点击「确认保留改动」，倒计时结束未确认将自动还原旧配置'),
          acts.length ? h('div', { class: 'row ledger-fallback-actions' }, ...acts) : null
        )
      )
    : null;

  const timelineRows = entries.length
    ? entries.map((e) => {
        const [tone, label] = phaseMeta(e?.phase);
        const eDomains = formatTxDomains(e);
        const eChips = eDomains ? eDomains.split('、').filter(Boolean) : [];
        return h(
          'div',
          { class: 'ledger-entry' },
          h(
            'div',
            { class: 'ledger-entry-main' },
            row(6, B(tone, label, true), e?.tx_id ? h('span', { class: 'tx-id-chip mono' }, String(e.tx_id).slice(0, 12)) : null, ...eChips.map((d) => B('muted', d))),
            h('span', { class: 't-caption t-muted' }, e?.detail || `${eDomains || '系统配置'}变更记录`)
          ),
          e?.mono_ms != null ? h('span', { class: 't-micro t-sub-ink mono' }, `运行第 ${Math.round(+e.mono_ms / 1000)} 秒`) : null
        );
      })
    : [
        h(
          'div',
          { class: 'ledger-entry' },
          h(
            'div',
            { class: 'ledger-entry-main' },
            row(6, B('muted', '暂无历史', true), h('span', { class: 't-body' }, lE ? '未获取账本数据' : '当前无历史变更记录')),
            h('span', { class: 't-caption t-muted' }, '修改关键网络、无线或防火墙设置时，系统将自动开启 90 秒防失联确认保护，误配断网可自动恢复。')
          ),
          sha ? h('span', { class: 't-micro t-sub-ink mono' }, sha.slice(0, 12)) : null
        ),
      ];

  const ledgerFilter = mkSel([['all', '全部记录'], ['issues', '回滚与异常'], ['confirmed', '已确认']], 'all', {
    'aria-label': '配置变更筛选',
    onChange: () => {
      let shown = 0;
      entries.forEach((entry, i) => {
        const phase = String(entry?.phase || '').toLowerCase();
        const hit = ledgerFilter.value === 'all' || (ledgerFilter.value === 'confirmed' ? phase === 'confirmed'
          : ['rolled_back', 'reverted', 'expired', 'rollback_failed', 'reload_failed'].includes(phase));
        timelineRows[i].hidden = !hit;
        if (hit) shown++;
      });
      ledgerCount.textContent = `${shown} / ${entries.length} 条记录`;
    },
  });
  const ledgerCount = h('span', { class: 't-micro t-muted mono' }, `共 ${entries.length} 条记录`);
  const body = stk(
    12,
    lE ? A('warn', '读取配置变更记录失败', lE) : null,
    commitBar,
    pendingCard,
    stk(
      8,
      h('div', { class: 'spread' }, h('span', { class: 'sub-head' }, '历史配置变更与回滚记录'), h('div', { class: 'sys-tools' }, ledgerCount, entries.length ? ledgerFilter : null)),
      h('div', { class: 'ledger-timeline' }, ...timelineRows)
    )
  );
  const card = C(
    hd(row(8, h('h3', null, '配置变更与自动回滚记录'), B(lE ? 'muted' : pend ? 'warn' : isErrPhase ? 'danger' : 'ok', lE ? '未获取状态' : pend ? '等待确认' : isErrPhase ? '状态异常' : '运行稳定', true)), null),
    body
  );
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
  const summary = uciSummaryCard(ctx, bk, bE, reload);
  const wrap = stk(16, h('div', { class: 'dual-panel-grid grid-2' }, archive, maint), summary);
  wrap._sseBusy = () => Boolean(archive._busy?.() || maint._busy?.());
  wrap._cleanup = () => {
    archive._cleanup?.();
    maint._cleanup?.();
  };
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
  root._cleanup = () => {
    for (const ch of body.children || []) ch?._cleanup?.();
  };
  // Exact 2-tab labels ['备份与维护', '事务账本'] required by test_ferro_web.mjs
  const tabs = mkTabs(
    [
      ['backup', '备份与维护'],
      ['ledger', '事务账本'],
    ],
    tab,
    '备份与账本',
    (id) => paint(id)
  );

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
      body.appendChild(h('div', { class: 'empty-box' }, '正在读取数据…'));
      const node = tab === 'ledger' ? await ledgerPanel(ctx, () => paint('ledger')) : await backupPanel(ctx, () => paint('backup'));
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
  host.className = 'stack system-bench';
  const initBackupTab = subRoute === 'ledger' || subRoute === 'transactions' ? 'ledger' : 'backup';
  const defSt = {
    svcTab: subRoute === 'cron' ? 'cron' : 'services',
    backupTab: initBackupTab,
    serviceKeyword: '',
    serviceScope: 'all',
    pkgKeyword: '',
    pkgScope: 'all',
    pkgCat: 'all',
    storeKeyword: '',
    storeViewTab: 'featured',
  };
  const st = ctx.viewState ? (ctx.viewState.sys ||= defSt) : defSt;
  if (subRoute === 'ledger' || subRoute === 'transactions') st.backupTab = 'ledger';
  else if (!st.backupTab) st.backupTab = initBackupTab;
  const act =
    subRoute === 'setup'
      ? 'setup'
      : subRoute === 'extensions' || subRoute === 'packages'
        ? 'extensions'
        : subRoute === 'services' || subRoute === 'cron'
          ? 'services'
          : subRoute === 'logs' || subRoute === 'processes'
            ? 'logs'
            : subRoute === 'backup' || subRoute === 'artifacts' || subRoute === 'maintenance' || subRoute === 'transactions' || subRoute === 'ledger'
              ? 'backup'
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
    } catch (e) {
      host.appendChild(A('danger', '系统设置页面加载失败', errS(e)));
    }
  }
  host._cleanup = () => {
    for (const ch of host.children || []) ch?._cleanup?.();
  };

  await paint();
  return host;
}
