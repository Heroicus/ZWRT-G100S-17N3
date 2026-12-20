// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 System Maintenance, Firmware, Services, Logs, Backup & Power Control

import {
  h,
  fmtBytes,
  fmtDuration,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
  renderStatTile,
} from '../../lib/ui-kit.js';
import { renderSetupWizardView } from './setup.js';

const VALID_SUBVIEWS = new Set(['setup', 'ota', 'services', 'logs', 'backup', 'maintenance']);

const TIMEZONE_OPTIONS = [
  { zonename: 'Asia/Shanghai', timezone: 'CST-8', label: '中国标准时间 (Asia/Shanghai · UTC+8)' },
  { zonename: 'Asia/Hong_Kong', timezone: 'HKT-8', label: '中国香港 (Asia/Hong_Kong · UTC+8)' },
  { zonename: 'Asia/Taipei', timezone: 'CST-8', label: '中国台北 (Asia/Taipei · UTC+8)' },
  { zonename: 'Asia/Singapore', timezone: 'SGT-8', label: '新加坡 (Asia/Singapore · UTC+8)' },
  { zonename: 'Asia/Tokyo', timezone: 'JST-9', label: '日本东京 (Asia/Tokyo · UTC+9)' },
  { zonename: 'Asia/Seoul', timezone: 'KST-9', label: '韩国首尔 (Asia/Seoul · UTC+9)' },
  { zonename: 'Australia/Sydney', timezone: 'AEST-10', label: '澳大利亚悉尼 (Australia/Sydney · UTC+10)' },
  { zonename: 'UTC', timezone: 'UTC0', label: '协调世界时 (UTC · UTC+0)' },
  { zonename: 'Europe/London', timezone: 'GMT0', label: '英国伦敦 (Europe/London · UTC+0)' },
  { zonename: 'Europe/Berlin', timezone: 'CET-1', label: '德国柏林 (Europe/Berlin · UTC+1)' },
  { zonename: 'America/New_York', timezone: 'EST5', label: '美国纽约 (America/New_York · UTC-5)' },
  { zonename: 'America/Los_Angeles', timezone: 'PST8', label: '美国洛杉矶 (America/Los_Angeles · UTC-8)' },
];

const WEEKDAYS = [
  { value: '0', label: '每周日' },
  { value: '1', label: '每周一' },
  { value: '2', label: '每周二' },
  { value: '3', label: '每周三' },
  { value: '4', label: '每周四' },
  { value: '5', label: '每周五' },
  { value: '6', label: '每周六' },
];

const REBOOT_CRON_MARKER = '# ferro-scheduled-reboot';
const REBOOT_CRON_CMD = 'sleep 70 && touch /etc/banner && reboot';
const CPU_SAFE_MAX_KHZ = 1200000;
const DEFAULT_CPU_FREQS_KHZ = [500000, 688128, 900000, 1000000, 1100000, 1200000];
const CPU_GOV_LABELS = {
  performance: '满速运行',
  schedutil: '自动调频',
  ondemand: '按需调频',
  powersave: '节能模式',
  conservative: '保守调频',
  userspace: '手动定频',
};

let savedGeneralOverride = null;

function fmtFreqMhz(khz) {
  const n = Number(khz);
  if (!Number.isFinite(n) || n <= 0) return '--';
  return `${Math.round(n / 1000)} MHz`;
}

function fmtGovernorLabel(gov) {
  const g = String(gov || '').trim().toLowerCase();
  return CPU_GOV_LABELS[g] || (g || '未采集');
}

function pickClosestFreq(freqs, targetKhz) {
  if (!freqs.length) return targetKhz;
  if (freqs.includes(targetKhz)) return targetKhz;
  let best = freqs[0];
  let bestDiff = Math.abs(best - targetKhz);
  for (const f of freqs) {
    const d = Math.abs(f - targetKhz);
    if (d < bestDiff) {
      best = f;
      bestDiff = d;
    }
  }
  return best;
}

function clearNode(el) {
  while (el && el.firstChild) el.removeChild(el.firstChild);
}

function nowTimeLabel() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function nowFileStamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function fmtFlashTopology(topo) {
  if (topo === 'single_ubi_no_rescue') return '单系统 UBI（无独立救援分区）';
  if (topo === 'single_ubi_with_rescue') return '单系统 UBI（含独立救援分区）';
  return '标准 UBI 闪存布局';
}

function fmtOtaPhase(phase) {
  const map = {
    idle: '空闲就绪',
    checking: '检查中',
    downloading: '下载中',
    verifying: '校验中',
    applying: '刷写中',
    flashing: '刷写中',
    pending_reboot: '等待重启生效',
    completed: '已完成',
    failed: '校验异常',
  };
  return map[String(phase || '').toLowerCase()] || '空闲就绪';
}

function fmtTxPhase(phase) {
  const map = {
    idle: '已就绪',
    applied: '待确认',
    pending_confirm: '待确认',
    confirmed: '已确认',
    staging: '提交中',
    journaled: '提交中',
    rolled_back: '已回退',
  };
  return map[String(phase || '').toLowerCase()] || '已就绪';
}

function fmtVersionLabel(raw) {
  const v = String(raw || '').trim();
  if (!v || v.toLowerCase() === 'n/a') return '待采集';
  return v;
}

function fmtDisruption(val) {
  const map = {
    none: '无业务中断',
    minimal: '极低（短暂重连）',
    moderate: '中等（服务重载）',
    high: '较高（链路重建）',
    reboot: '需重启设备',
  };
  return map[String(val || '').toLowerCase()] || (val ? String(val) : '低影响');
}

function fmtRollbackClass(val) {
  const map = {
    automatic: '支持自动回退',
    confirmed_tx: '支持确认超时自动回退',
    manual: '需手动回退',
    none: '无自动回退',
  };
  return map[String(val || '').toLowerCase()] || (val ? String(val) : '标准事务保护');
}

function fmtProcState(stateRaw) {
  const raw = String(stateRaw || '').trim();
  const code = raw.charAt(0).toUpperCase();
  if (code === 'R') return { tone: 'ok', label: '运行中 (R)' };
  if (code === 'S') return { tone: 'muted', label: '休眠 (S)' };
  if (code === 'I') return { tone: 'muted', label: '空闲 (I)' };
  if (code === 'D') return { tone: 'warn', label: '磁盘等待 (D)' };
  if (code === 'T') return { tone: 'warn', label: '已暂停 (T)' };
  if (code === 'Z') return { tone: 'danger', label: '僵尸 (Z)' };
  return { tone: 'muted', label: raw || '常规' };
}

function classifyLogLine(line) {
  const s = String(line || '');
  if (/(?:\b(?:err|error|crit|critical|alert|emerg|panic|fatal|oops|segfault|failed|failure|bug)\b|\.(?:err|crit|alert|emerg)\b)/i.test(s)) {
    return 'error';
  }
  if (/(?:\b(?:warn|warning|notice|degraded|timeout|timed out|retry|dropped)\b|\.(?:warn|warning)\b)/i.test(s)) {
    return 'warn';
  }
  return 'info';
}

async function copyToClipboard(text) {
  const value = String(text || '');
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch (_) {
      // Fallback for non-HTTPS LAN origins
    }
  }
  if (typeof document !== 'undefined' && document.body) {
    const ta = document.createElement('textarea');
    ta.value = value;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    ta.style.top = '0';
    document.body.appendChild(ta);
    try {
      ta.focus();
      ta.select();
      const ok = typeof document.execCommand === 'function' ? document.execCommand('copy') : false;
      document.body.removeChild(ta);
      return Boolean(ok);
    } catch (_) {
      try { document.body.removeChild(ta); } catch (__) {}
    }
  }
  return false;
}

function downloadTextFile(filename, content) {
  if (typeof Blob === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
    return false;
  }
  const blob = new Blob([String(content || '')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: filename });
  a.click();
  setTimeout(() => {
    try { URL.revokeObjectURL(url); } catch (_) {}
  }, 1200);
  return true;
}

function parseCronEntries(content) {
  const entries = [];
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const t = rawLine.trim();
    if (!t || t.startsWith('#')) continue;
    const parts = t.split(/\s+/);
    if (parts.length < 6) continue;
    const schedule = parts.slice(0, 5).join(' ');
    const command = parts.slice(5).join(' ');
    const isReboot = /\breboot\b/i.test(command);
    entries.push({
      raw: t,
      min: parts[0],
      hour: parts[1],
      dom: parts[2],
      mon: parts[3],
      dow: parts[4],
      schedule,
      command,
      isReboot,
    });
  }
  return entries;
}

function describeRebootSchedule(entry) {
  if (!entry) return '未配置定时重启';
  const hh = /^\d+$/.test(entry.hour) ? entry.hour.padStart(2, '0') : entry.hour;
  const mm = /^\d+$/.test(entry.min) ? entry.min.padStart(2, '0') : entry.min;
  if (entry.dom === '*' && entry.mon === '*' && entry.dow === '*') {
    return `每天 ${hh}:${mm} 自动重启`;
  }
  if (entry.dom === '*' && entry.mon === '*') {
    const wd = WEEKDAYS.find((w) => w.value === entry.dow || (entry.dow === '7' && w.value === '0'));
    if (wd) return `${wd.label} ${hh}:${mm} 自动重启`;
  }
  return `计划表达式 ${entry.schedule}`;
}

function upsertRebootCron(rawContent, mode, dow, hour, min) {
  const lines = String(rawContent || '').split(/\r?\n/);
  const kept = [];
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t === REBOOT_CRON_MARKER) continue;
    if (t && !t.startsWith('#')) {
      const parts = t.split(/\s+/);
      if (parts.length >= 6 && /\breboot\b/i.test(parts.slice(5).join(' '))) {
        continue;
      }
    }
    kept.push(lines[i]);
  }
  while (kept.length && !kept[kept.length - 1].trim()) kept.pop();

  if (mode === 'daily' || mode === 'weekly') {
    const dowField = mode === 'weekly' ? String(dow || '0') : '*';
    const hVal = Math.max(0, Math.min(23, Number(hour || 4)));
    const mVal = Math.max(0, Math.min(59, Number(min || 0)));
    if (kept.length) kept.push('');
    kept.push(REBOOT_CRON_MARKER);
    kept.push(`${mVal} ${hVal} * * ${dowField} ${REBOOT_CRON_CMD}`);
  }
  return kept.length ? `${kept.join('\n')}\n` : '';
}

function validateCrontab(content) {
  const lines = String(content || '').split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const t = lines[idx].trim();
    if (!t || t.startsWith('#')) continue;
    if (t.split(/\s+/).length < 6) {
      return `第 ${idx + 1} 行格式无效：需要 5 个时间字段加执行命令（分 时 日 月 周 命令）`;
    }
  }
  return '';
}

// ---------------------------------------------------------------------------
// Tab 1: Firmware & Upgrade + General Settings Modal
// ---------------------------------------------------------------------------

function openGeneralSettingsModal(ctx, current, onSaved) {
  const curHostname = current.hostname || 'FerroOS';
  const curZonename = current.zonename || 'Asia/Shanghai';
  const curTimezone = current.timezone || 'CST-8';

  const hostInput = h('input', {
    class: 'input mono',
    type: 'text',
    value: curHostname,
    placeholder: '例如 FerroOS-Router',
  });
  hostInput.value = curHostname;

  const matched = TIMEZONE_OPTIONS.some((o) => o.zonename === curZonename);
  const options = matched
    ? TIMEZONE_OPTIONS
    : [{ zonename: curZonename, timezone: curTimezone, label: `${curZonename} (${curTimezone})` }, ...TIMEZONE_OPTIONS];

  const zoneSel = h(
    'select',
    { class: 'select' },
    ...options.map((o) => h('option', { value: o.zonename, selected: o.zonename === curZonename }, o.label))
  );
  zoneSel.value = curZonename;

  const tzInput = h('input', {
    class: 'input mono',
    type: 'text',
    value: curTimezone,
    placeholder: '例如 CST-8',
  });
  tzInput.value = curTimezone;

  zoneSel.addEventListener('change', () => {
    const hit = options.find((o) => o.zonename === zoneSel.value);
    if (hit) tzInput.value = hit.timezone;
  });

  const errHost = h('div', null);
  const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '保存常规设置');

  saveBtn.addEventListener('click', async () => {
    clearNode(errHost);
    const hostname = hostInput.value.trim();
    const zonename = zoneSel.value.trim() || 'Asia/Shanghai';
    const timezone = tzInput.value.trim() || 'CST-8';

    if (!hostname || hostname.length > 63 || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(hostname)) {
      errHost.appendChild(renderAlert('warn', '主机名格式不正确', '仅支持字母、数字、连字符(-)、下划线(_)与点(.)，长度 1~63 位。'));
      return;
    }

    saveBtn.disabled = true;
    saveBtn.textContent = '正在保存…';
    try {
      await ctx.api.post('/api/v2/system/general', { hostname, timezone, zonename });
      savedGeneralOverride = {
        prevHostname: curHostname,
        prevTimezone: curTimezone,
        prevZonename: curZonename,
        hostname,
        timezone,
        zonename,
      };
      ctx.store.closeModal();
      ctx.store.toast(`常规设置已保存（${hostname} · ${zonename}）`, 'ok');
      if (onSaved) await onSaved();
    } catch (err) {
      errHost.appendChild(renderAlert('danger', '保存失败', String(err?.message || err)));
      saveBtn.disabled = false;
      saveBtn.textContent = '保存常规设置';
    }
  });

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    errHost,
    h('div', { class: 'field' },
      h('label', null, '路由器主机名'),
      hostInput,
      h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '将显示于局域网标识、系统日志与终端提示符。')
    ),
    h('div', { class: 'field' },
      h('label', null, '地区与时区'),
      zoneSel
    ),
    h('div', { class: 'field' },
      h('label', null, 'POSIX 时区字串'),
      tzInput,
      h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '切换上方地区时自动同步，也可按需自定义。')
    )
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );

  ctx.store.openModal('常规设置', body, footer);
}

function openFirmwarePrecheckModal(ctx, ota) {
  const board = ota.compatible || ota.board_id || ctx.board?.compatible || '--';
  const compat = ota.compat_version || '--';

  const fileInput = h('input', {
    class: 'input mono',
    type: 'text',
    placeholder: '例如 ferroos-4.0-squashfs-sysupgrade.bin',
  });
  const resultHost = h('div', null);
  const checkBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '执行兼容性校验');

  checkBtn.addEventListener('click', async () => {
    clearNode(resultHost);
    const filename = fileInput.value.trim();
    if (!filename) {
      resultHost.appendChild(renderAlert('warn', '请输入固件包文件名', '仅正式 -sysupgrade.bin 固件可进入常规升级流程。'));
      return;
    }
    checkBtn.disabled = true;
    checkBtn.textContent = '正在校验…';
    try {
      const res = await ctx.api.post('/api/v2/system/ota/apply', {
        filename,
        board,
        compat_version: compat,
      });
      resultHost.appendChild(
        renderAlert(
          'ok',
          '固件兼容性校验通过',
          `目标主板 ${res.board || board} · 兼容版本 ${res.compat_version || compat} · ${fmtFlashTopology(res.flash_topology)}`
        )
      );
    } catch (err) {
      resultHost.appendChild(renderAlert('danger', '固件已被防砖守卫拦截', String(err?.message || err)));
    } finally {
      checkBtn.disabled = false;
      checkBtn.textContent = '执行兼容性校验';
    }
  });

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    renderAlert(
      'info',
      '单系统 UBI 防砖预检',
      `当前设备要求匹配主板 ${board} 且兼容版本 ${compat}，内核 FIT 上限 ${fmtBytes(ota.fit_hard_limit_bytes || 15 * 1024 * 1024)}。临时内存引导镜像 (.itb) 会被自动拦截。`
    ),
    h('div', { class: 'field' }, h('label', null, '待校验固件文件名'), fileInput),
    resultHost
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '关闭'),
    checkBtn
  );

  ctx.store.openModal('本地固件包兼容性预检', body, footer);
}

function renderCpuFreqCard(ctx, general, reload) {
  const cpufreq = general.cpufreq && typeof general.cpufreq === 'object' ? general.cpufreq : {};
  const safeMaxKhz = Math.min(
    CPU_SAFE_MAX_KHZ,
    Number(cpufreq.safe_max_khz || (general.cpu_opp_max_mhz || 1200) * 1000) || CPU_SAFE_MAX_KHZ
  );
  const rawFreqs = Array.isArray(cpufreq.available_freqs_khz) ? cpufreq.available_freqs_khz : [];
  const freqSet = new Set();
  for (const f of rawFreqs) {
    const n = Number(f);
    if (Number.isFinite(n) && n > 0 && n <= safeMaxKhz) freqSet.add(Math.round(n));
  }
  if (freqSet.size === 0) {
    for (const f of DEFAULT_CPU_FREQS_KHZ) {
      if (f <= safeMaxKhz) freqSet.add(f);
    }
  }
  const freqs = [...freqSet].sort((a, b) => a - b);
  const lowestFreq = freqs[0] || 500000;
  const secondLowestFreq = freqs.includes(688128) ? 688128 : (freqs[1] || lowestFreq);
  const highestFreq = freqs[freqs.length - 1] || safeMaxKhz;

  const availGovs = Array.isArray(cpufreq.available_governors)
    ? cpufreq.available_governors.map((g) => String(g || '').trim().toLowerCase()).filter(Boolean)
    : [];
  const hasPowersave = availGovs.includes('powersave');

  const curKhz = Number(cpufreq.cur_freq_khz || 0) || (general.cpu_cur_mhz != null ? Number(general.cpu_cur_mhz) * 1000 : 0);
  const curGov = String(cpufreq.governor || cpufreq.saved_governor || '').trim().toLowerCase();
  const isReplay = Boolean(ctx.api?.isReplayMode?.() || ctx.store?.getState?.()?.viewMode === 'replay');

  const initMin = pickClosestFreq(freqs, Number(cpufreq.min_freq_khz || cpufreq.saved_min_khz || lowestFreq));
  const initMax = Math.max(initMin, pickClosestFreq(freqs, Number(cpufreq.max_freq_khz || cpufreq.saved_max_khz || highestFreq)));

  const ecoGov = hasPowersave ? 'powersave' : (availGovs.includes('schedutil') || !availGovs.length ? 'schedutil' : (availGovs[0] || 'schedutil'));
  const ecoMaxFreq = hasPowersave ? highestFreq : secondLowestFreq;

  const presets = [
    { id: 'perf', gov: 'performance', label: '满速运行（推荐）', min: pickClosestFreq(freqs, 688128), max: highestFreq },
    { id: 'auto', gov: 'schedutil', label: '自动调频', min: pickClosestFreq(freqs, 500000), max: highestFreq },
    { id: 'eco', gov: ecoGov, label: '节能模式', min: lowestFreq, max: ecoMaxFreq },
  ];

  function detectPresetId(gov, maxKhz) {
    if (gov === 'performance') return 'perf';
    if (gov === 'powersave') return 'eco';
    if (gov === 'schedutil') {
      if (!hasPowersave && Number(maxKhz) <= ecoMaxFreq) return 'eco';
      return 'auto';
    }
    return '';
  }

  let selectedGov = curGov || 'performance';
  let activePresetId = detectPresetId(curGov, initMax);

  const minSel = h(
    'select',
    { class: 'select mono', disabled: isReplay },
    ...freqs.map((f) => h('option', { value: String(f), selected: f === initMin }, fmtFreqMhz(f)))
  );
  minSel.value = String(initMin);

  const maxSel = h(
    'select',
    { class: 'select mono', disabled: isReplay },
    ...freqs.map((f) =>
      h(
        'option',
        { value: String(f), selected: f === initMax },
        f === highestFreq ? `${fmtFreqMhz(f)}（安全上限）` : fmtFreqMhz(f)
      )
    )
  );
  maxSel.value = String(initMax);

  const segBtns = new Map();
  function syncSegmentStyles() {
    for (const [id, btn] of segBtns.entries()) {
      const active = activePresetId === id;
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      Object.assign(btn.style, {
        background: active ? 'var(--paper)' : 'transparent',
        color: active ? 'var(--blue)' : 'var(--ink-2)',
        fontWeight: active ? '640' : '520',
        border: active ? '1px solid var(--hl-border)' : '1px solid transparent',
        boxShadow: active ? '0 1px 4px rgba(15, 23, 42, 0.08)' : 'none',
      });
    }
  }

  minSel.addEventListener('change', () => {
    if (Number(minSel.value) > Number(maxSel.value)) maxSel.value = minSel.value;
    activePresetId = detectPresetId(selectedGov, Number(maxSel.value));
    syncSegmentStyles();
  });
  maxSel.addEventListener('change', () => {
    if (Number(maxSel.value) < Number(minSel.value)) minSel.value = maxSel.value;
    activePresetId = detectPresetId(selectedGov, Number(maxSel.value));
    syncSegmentStyles();
  });

  const segBar = h(
    'div',
    {
      role: 'group',
      'aria-label': '处理器调频快捷模式',
      style: {
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(118px, 1fr))',
        gap: '4px',
        padding: '4px',
        borderRadius: '12px',
        background: 'var(--soft)',
        border: '1px solid var(--line)',
      },
    },
    ...presets.map((p) => {
      const btn = h('button', {
        type: 'button',
        disabled: isReplay,
        style: {
          minHeight: '36px',
          padding: '6px 10px',
          borderRadius: '9px',
          fontSize: '13px',
          lineHeight: '1.3',
          cursor: isReplay ? 'not-allowed' : 'pointer',
          transition: 'background-color 0.15s, color 0.15s, box-shadow 0.15s',
        },
        onClick: () => {
          if (isReplay) return;
          selectedGov = p.gov;
          activePresetId = p.id;
          minSel.value = String(p.min);
          maxSel.value = String(Math.max(p.min, p.max));
          syncSegmentStyles();
        },
      }, p.label);
      segBtns.set(p.id, btn);
      return btn;
    })
  );
  syncSegmentStyles();

  const errHost = h('div', null);
  const applyBtn = h('button', {
    type: 'button',
    class: 'btn btn-primary',
    disabled: isReplay,
  }, '应用处理器设置');

  applyBtn.addEventListener('click', async () => {
    if (isReplay) return;
    clearNode(errHost);
    const minKhz = Number(minSel.value);
    const maxKhz = Number(maxSel.value);
    if (!Number.isFinite(minKhz) || !Number.isFinite(maxKhz) || minKhz <= 0 || minKhz > maxKhz || maxKhz > safeMaxKhz) {
      errHost.appendChild(renderAlert('warn', '频率范围无效', `需满足 最小频率 <= 最大频率 <= ${fmtFreqMhz(safeMaxKhz)}。`));
      return;
    }
    applyBtn.disabled = true;
    applyBtn.textContent = '正在应用…';
    try {
      const res = await ctx.api.post('/api/v2/system/general', {
        action: 'set_cpufreq',
        governor: selectedGov,
        min_freq_khz: minKhz,
        max_freq_khz: maxKhz,
      });
      const appliedGov = res?.cpufreq?.governor || selectedGov;
      ctx.store.toast(`处理器调频已生效：${fmtGovernorLabel(appliedGov)} (${fmtFreqMhz(minKhz)} ~ ${fmtFreqMhz(maxKhz)})`, 'ok');
      if (reload) await reload();
    } catch (err) {
      const msg = String(err?.message || err);
      errHost.appendChild(renderAlert('danger', '应用处理器设置失败', msg));
      ctx.store.toast(`处理器调频失败：${msg}`, 'danger');
      applyBtn.disabled = false;
      applyBtn.textContent = '应用处理器设置';
    }
  });

  return renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('h3', null, '处理器调频设置'),
      h('div', { class: 'row', style: { gap: '8px' } },
        renderBadge(curKhz > 0 ? 'info' : 'muted', curKhz > 0 ? `当前 ${fmtFreqMhz(curKhz)}` : '主频未采集'),
        renderBadge(curGov === 'performance' ? 'ok' : curGov ? 'info' : 'muted', fmtGovernorLabel(curGov))
      )
    ),
    h('div', { class: 'stack', style: { gap: '14px' } },
      errHost,
      segBar,
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', null, '最小频率'), minSel),
        h('div', { class: 'field' }, h('label', null, '最大频率（硬件安全上限 1200 MHz）'), maxSel)
      ),
      h('div', { class: 'spread', style: { gap: '12px' } },
        h(
          'span',
          { style: { fontSize: '12.5px', color: 'var(--muted)' } },
          isReplay
            ? '只读回放模式下已锁定处理器调频修改'
            : `严格受限于 ${fmtFreqMhz(safeMaxKhz)} 硬件稳定上限，修改后点击右侧按钮立即生效`
        ),
        applyBtn
      )
    )
  );
}

async function renderOtaTab(ctx, reload) {
  const [otaRes, genRes] = await Promise.all([
    ctx.api.get('/api/v2/system/ota'),
    ctx.api.get('/api/v2/system/general').catch(() => ({})),
  ]);
  const ota = otaRes || {};
  const rawGeneral = {
    hostname: genRes?.hostname || 'FerroOS',
    timezone: genRes?.timezone || 'CST-8',
    zonename: genRes?.zonename || 'Asia/Shanghai',
  };
  let overlay = null;
  if (savedGeneralOverride) {
    const unchangedOnDisk =
      rawGeneral.hostname === savedGeneralOverride.prevHostname &&
      rawGeneral.timezone === savedGeneralOverride.prevTimezone &&
      rawGeneral.zonename === savedGeneralOverride.prevZonename;
    if (unchangedOnDisk) {
      overlay = {
        hostname: savedGeneralOverride.hostname,
        timezone: savedGeneralOverride.timezone,
        zonename: savedGeneralOverride.zonename,
      };
    } else {
      savedGeneralOverride = null;
    }
  }
  const general = {
    ...rawGeneral,
    uptime_sec: genRes?.uptime_sec,
    loadavg: genRes?.loadavg || '',
    mem_total_kib: genRes?.mem_total_kib,
    mem_available_kib: genRes?.mem_available_kib,
    cpu_opp_max_mhz: genRes?.cpu_opp_max_mhz || 1200,
    cpu_cur_mhz: genRes?.cpu_cur_mhz,
    soc_temp_millic: genRes?.soc_temp_millic,
    cpufreq: genRes?.cpufreq || null,
    heyang_nand_read_only_guard: Boolean(genRes?.heyang_nand_read_only_guard || ota.heyang_read_only_guard),
    ...(overlay || {}),
  };

  const versionLabel = fmtVersionLabel(ota.current_version);
  const memTotalBytes = ota.mem_total_bytes || (general.mem_total_kib ? general.mem_total_kib * 1024 : 0);
  const memAvailBytes = ota.mem_available_bytes || (general.mem_available_kib ? general.mem_available_kib * 1024 : 0);
  const cpuTempC = general.soc_temp_millic != null ? `${(Number(general.soc_temp_millic) / 1000).toFixed(1)} °C` : '--';
  const cpuFreqTxt = general.cpu_cur_mhz != null
    ? `${general.cpu_cur_mhz} MHz / 上限 ${general.cpu_opp_max_mhz} MHz`
    : `上限 ${general.cpu_opp_max_mhz} MHz`;

  const updateBannerHost = h('div', { style: { display: 'none' } });
  const checkUpdateBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '检查系统更新');
  const generalBtn = h('button', {
    type: 'button',
    class: 'btn',
    onClick: () => openGeneralSettingsModal(ctx, general, reload),
  }, '常规设置');

  checkUpdateBtn.addEventListener('click', async () => {
    checkUpdateBtn.disabled = true;
    checkUpdateBtn.textContent = '正在检查…';
    clearNode(updateBannerHost);
    updateBannerHost.style.display = 'none';
    try {
      const latest = await ctx.api.get('/api/v2/system/ota?check=1');
      const vLabel = fmtVersionLabel(latest?.current_version || ota.current_version);
      const bootTxt = latest?.boot_confirmed ? '引导已确认稳定' : '引导待确认';
      const checkedAt = nowTimeLabel();
      if (latest?.update_available) {
        const nextVer = latest.latest_version || latest.target_version || '新版本';
        updateBannerHost.appendChild(
          renderAlert(
            'info',
            `发现可用更新 · ${nextVer}（检查于 ${checkedAt}）`,
            latest.release_notes || latest.message || `当前版本 ${vLabel}，主板 ${latest.board_label || ota.board_label || '--'} · 兼容版本 ${latest.compat_version || ota.compat_version || '--'}。`
          )
        );
        ctx.store.toast(`发现可用更新：${nextVer}`, 'info');
      } else if (latest?.check_error || latest?.error) {
        const reason = String(latest.check_error || latest.error);
        updateBannerHost.appendChild(renderAlert('warn', `更新检查返回异常（${checkedAt}）`, reason));
        ctx.store.toast(`检查更新异常：${reason}`, 'warn');
      } else {
        const detail = latest?.check_message || latest?.message
          || `设备 ${latest?.board_label || ota.board_label || '--'} · 兼容版本 ${latest?.compat_version || ota.compat_version || '--'} · ${bootTxt}。本地分支已关闭公开云端推送，如需刷写本地固件请使用下方「固件包预检」。`;
        updateBannerHost.appendChild(
          renderAlert(
            latest?.boot_confirmed ? 'ok' : 'warn',
            `当前版本 ${vLabel} · 已完成校验（${checkedAt}）`,
            detail
          )
        );
        ctx.store.toast(`检查完成：当前版本 ${vLabel}`, 'ok');
      }
      updateBannerHost.style.display = 'block';
    } catch (err) {
      updateBannerHost.appendChild(renderAlert('danger', '检查更新失败', String(err?.message || err)));
      updateBannerHost.style.display = 'block';
      ctx.store.toast(`检查更新失败：${err?.message || err}`, 'danger');
    } finally {
      checkUpdateBtn.disabled = false;
      checkUpdateBtn.textContent = '检查系统更新';
    }
  });

  const brandMark = h(
    'div',
    {
      'aria-hidden': 'true',
      style: {
        width: '48px',
        height: '48px',
        borderRadius: '14px',
        background: 'linear-gradient(135deg, var(--blue) 0%, #0284c7 100%)',
        color: '#ffffff',
        display: 'grid',
        placeItems: 'center',
        flex: 'none',
        boxShadow: '0 6px 16px -6px rgba(20, 100, 247, 0.45)',
        fontWeight: 780,
        fontSize: '20px',
        letterSpacing: '-0.6px',
      },
    },
    'F'
  );

  const heroCard = renderCard(
    null,
    h('div', { class: 'stack', style: { gap: '14px' } },
      h('div', { class: 'spread', style: { gap: '16px', alignItems: 'center' } },
        h('div', { class: 'row', style: { gap: '14px', flexWrap: 'nowrap', minWidth: 0 } },
          brandMark,
          h('div', { class: 'stack', style: { gap: '5px', minWidth: 0 } },
            h('div', { class: 'row', style: { gap: '8px' } },
              h('h2', { style: { fontSize: '20px', fontWeight: 720, letterSpacing: '-0.4px' } }, ota.board_label || ota.board_id || ctx.board?.model || '路由器设备'),
              renderBadge('info', versionLabel),
              renderBadge(ota.boot_confirmed ? 'ok' : 'warn', ota.boot_confirmed ? '引导已确认' : '引导待确认')
            ),
            h('div', { style: { fontSize: '13.5px', color: 'var(--ink-2)' } },
              `主机名 ${general.hostname} · 时区 ${general.zonename} (${general.timezone}) · ${ota.layout_description || fmtFlashTopology(ota.flash_topology)}`
            )
          )
        ),
        h('div', { class: 'row', style: { gap: '8px', flex: 'none' } },
          checkUpdateBtn,
          generalBtn
        )
      ),
      updateBannerHost
    )
  );

  const stats = h('div', { class: 'stat-grid' },
    renderStatTile('设备型号', ota.board_label || ota.board_id || ctx.board?.model || '--', ota.compatible || ota.board_id || ctx.board?.compatible || '--', 'info'),
    renderStatTile('当前系统版本', versionLabel, `兼容基线 ${ota.compat_version || '--'}`, ota.current_version ? 'ok' : 'neutral'),
    renderStatTile('引导确认状态', ota.boot_confirmed ? '已确认稳定' : '待确认', `升级状态：${fmtOtaPhase(ota.phase)}`, ota.boot_confirmed ? 'ok' : 'warn'),
    renderStatTile(
      '可用内存',
      memAvailBytes > 0 ? fmtBytes(memAvailBytes) : '--',
      memTotalBytes > 0 ? `总内存 ${fmtBytes(memTotalBytes)}` : (general.uptime_sec != null ? `已运行 ${fmtDuration(general.uptime_sec)}` : '运行正常'),
      'neutral'
    )
  );

  const deviceCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('h3', null, '设备与常规信息'),
      h('button', {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => openGeneralSettingsModal(ctx, general, reload),
      }, '编辑常规设置')
    ),
    h('dl', { class: 'kv-list' },
      h('dt', null, '设备主机名'), h('dd', { class: 'mono' }, general.hostname),
      h('dt', null, '系统时区'), h('dd', null, `${general.zonename} (${general.timezone})`),
      h('dt', null, '主板硬件标识'), h('dd', { class: 'mono' }, ota.compatible || ota.board_id || '--'),
      h('dt', null, '已运行时长'), h('dd', null, general.uptime_sec != null ? fmtDuration(general.uptime_sec) : '--'),
      h('dt', null, '处理器频率 / 温度'), h('dd', { class: 'mono' }, `${cpuFreqTxt} · ${cpuTempC}`),
      h('dt', null, '系统负载'), h('dd', { class: 'mono' }, general.loadavg || '--')
    )
  );

  const partitionCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('h3', null, '闪存分区与固件保护'),
      h('button', {
        type: 'button',
        class: 'btn btn-sm',
        onClick: () => openFirmwarePrecheckModal(ctx, ota),
      }, '固件包预检')
    ),
    h('div', { class: 'stack', style: { gap: '12px' } },
      general.heyang_nand_read_only_guard
        ? renderAlert('warn', 'NAND 闪存只读守卫已生效', '检测到受保护闪存颗粒，常规固件写盘操作已自动锁定，防止误刷损坏分区。')
        : null,
      h('dl', { class: 'kv-list' },
        h('dt', null, '分区布局'), h('dd', null, ota.layout_description || fmtFlashTopology(ota.flash_topology)),
        h('dt', null, '闪存拓扑'), h('dd', null, fmtFlashTopology(ota.flash_topology)),
        h('dt', null, '内核分区 / FIT 上限'), h('dd', { class: 'mono' }, `${fmtBytes(ota.kernel_partition_bytes || 16 * 1024 * 1024)} / ${fmtBytes(ota.fit_hard_limit_bytes || 15 * 1024 * 1024)}`),
        h('dt', null, '兼容版本号'), h('dd', { class: 'mono' }, ota.compat_version || '--'),
        h('dt', null, '回退保护机制'), h('dd', null, ota.supports_automatic_slot_rollback ? '支持独立救援分区回退' : '单系统防砖校验 + 事务回退'),
        h('dt', null, '升级通道'), h('dd', null, '本地签名固件刷写（sysupgrade）')
      )
    )
  );

  const cpufreqCard = renderCpuFreqCard(ctx, general, reload);

  return h('div', { class: 'stack' }, heroCard, stats, cpufreqCard, h('div', { class: 'grid-2' }, deviceCard, partitionCard));
}

// ---------------------------------------------------------------------------
// Tab 2: System Services (Real-time Search + Start / Restart / Stop + Core Shield)
// ---------------------------------------------------------------------------

async function renderServicesTab(ctx, reload, stateRef) {
  const data = await ctx.api.get('/api/v2/system/services');
  const list = Array.isArray(data?.services) ? data.services : [];
  const enabledCount = list.filter((s) => s.enabled).length;
  const coreCount = list.filter((s) => s.protected_core).length;

  let keyword = stateRef.serviceKeyword || '';
  let scope = stateRef.serviceScope || 'all';

  const countBadge = renderBadge('info', `${list.length} 项`);
  const tableHost = h('div', null);

  async function runServiceAction(btn, svcName, action, okLabel, okTone = 'ok', needReload = false) {
    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = '执行中…';
    try {
      const res = await ctx.api.post(`/api/v2/system/services/${encodeURIComponent(svcName)}/${action}`, {});
      if (res && ((res.exit_code != null && Number(res.exit_code) !== 0) || res.ok === false || res.accepted === false)) {
        const detail = res.output || res.stderr || res.message || `退出码 ${res.exit_code}`;
        ctx.store.toast(`服务 ${svcName} 执行异常：${detail}`, 'danger');
      } else {
        ctx.store.toast(`${okLabel} ${svcName}`, okTone);
      }
      if (needReload) await reload();
    } catch (err) {
      ctx.store.toast(`操作失败：${err?.message || err}`, 'danger');
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
  }

  function repaintTable() {
    const kw = keyword.trim().toLowerCase();
    const filtered = list.filter((item) => {
      if (scope === 'core' && !item.protected_core) return false;
      if (scope === 'normal' && item.protected_core) return false;
      if (kw && !String(item.name || '').toLowerCase().includes(kw)) return false;
      return true;
    });

    countBadge.textContent = filtered.length === list.length
      ? `${list.length} 项`
      : `匹配 ${filtered.length} / ${list.length}`;

    clearNode(tableHost);
    tableHost.appendChild(
      renderDataTable(
        [
          {
            key: 'name',
            label: '服务名称',
            render: (r) => h('div', { class: 'row', style: { gap: '8px' } },
              h('strong', { class: 'mono' }, r.name),
              r.protected_core ? renderBadge('info', '核心保护') : null
            ),
          },
          {
            key: 'enabled',
            label: '开机自启',
            render: (r) => renderBadge(r.enabled ? 'ok' : 'muted', r.enabled ? '已启用' : '未启用'),
          },
          {
            key: 'act',
            label: '操作',
            align: 'right',
            render: (r) => {
              const startBtn = h('button', { type: 'button', class: 'btn btn-sm' }, '启动');
              startBtn.addEventListener('click', () => runServiceAction(startBtn, r.name, 'start', '已启动服务', 'ok', false));

              const restartBtn = h('button', { type: 'button', class: 'btn btn-sm' }, '重启');
              restartBtn.addEventListener('click', () => runServiceAction(restartBtn, r.name, 'restart', '已重启服务', 'ok', false));

              let stopSlot;
              if (r.protected_core) {
                stopSlot = h(
                  'span',
                  { title: '核心控制面与基础网络服务受保护，禁止直接停止' },
                  renderBadge('info', '保护中')
                );
              } else {
                const stopBtn = h('button', { type: 'button', class: 'btn btn-sm btn-danger' }, '停止');
                stopBtn.addEventListener('click', () => runServiceAction(stopBtn, r.name, 'stop', '已停止服务', 'warn', true));
                stopSlot = stopBtn;
              }

              return h('div', { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
                startBtn,
                restartBtn,
                stopSlot
              );
            },
          },
        ],
        filtered,
        kw ? `未找到包含「${keyword}」的服务` : '暂无系统服务'
      )
    );
  }

  const searchInput = h('input', {
    class: 'input',
    type: 'search',
    style: { width: '260px', height: '34px' },
    placeholder: '实时搜索服务名称…',
    value: keyword,
    onInput: (ev) => {
      keyword = ev.target.value;
      stateRef.serviceKeyword = keyword;
      repaintTable();
    },
  });
  searchInput.value = keyword;

  const scopeBtns = [
    { id: 'all', label: `全部 (${list.length})` },
    { id: 'core', label: `核心保护 (${coreCount})` },
    { id: 'normal', label: `常规服务 (${list.length - coreCount})` },
  ];
  const scopePillNodes = new Map();
  const scopeBar = h(
    'div',
    { class: 'scenario-pills' },
    ...scopeBtns.map((it) => {
      const btn = h('button', {
        type: 'button',
        class: `scenario-pill ${scope === it.id ? 'active' : ''}`.trim(),
        onClick: () => {
          scope = it.id;
          stateRef.serviceScope = scope;
          for (const [id, node] of scopePillNodes.entries()) {
            node.className = `scenario-pill ${id === scope ? 'active' : ''}`.trim();
          }
          repaintTable();
        },
      }, it.label);
      scopePillNodes.set(it.id, btn);
      return btn;
    })
  );

  repaintTable();

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('系统服务总数', String(list.length), 'init.d 后台托管服务', 'info'),
      renderStatTile('开机自启', String(enabledCount), '系统引导自动拉起', 'ok'),
      renderStatTile('核心保护服务', String(coreCount), '控制面与关键网络防误停保护', 'neutral')
    ),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('div', { class: 'row', style: { gap: '10px' } },
          h('h3', null, '后台服务管理'),
          countBadge
        ),
        h('div', { class: 'row', style: { gap: '8px' } },
          searchInput,
          h('button', { type: 'button', class: 'btn btn-sm', onClick: reload }, '刷新')
        )
      ),
      h('div', { class: 'stack', style: { gap: '14px' } },
        scopeBar,
        tableHost
      )
    )
  );
}

// ---------------------------------------------------------------------------
// Tab 3: System Logs / Kernel dmesg / Running Processes
// ---------------------------------------------------------------------------

async function renderLogsTab(ctx, initialMode = 'syslog') {
  let mode = ['syslog', 'dmesg', 'processes'].includes(initialMode) ? initialMode : 'syslog';
  let level = 'all';
  let procState = 'all';
  let procSort = 'rss';
  let keyword = '';

  const cache = {
    syslog: null,
    dmesg: null,
    processes: null,
  };

  const root = h('div', { class: 'stack' });
  const modePillMap = new Map();
  const cardTitleEl = h('h3', null, '系统运行日志');
  const countBadgeEl = renderBadge('info', '0 条');
  const filterHost = h('div', { class: 'scenario-pills' });
  const bodyHost = h('div', { class: 'stack', style: { gap: '12px' } });

  const searchInput = h('input', {
    class: 'input',
    type: 'search',
    style: { flex: '1', minWidth: '220px', maxWidth: '380px', height: '34px' },
    placeholder: '按关键词实时搜索日志…',
    onInput: (ev) => {
      keyword = ev.target.value;
      renderBody();
    },
  });

  function getFilteredLines(lines) {
    const kw = keyword.trim().toLowerCase();
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      const text = String(lines[i] ?? '');
      const lvl = classifyLogLine(text);
      if (level !== 'all' && lvl !== level) continue;
      if (kw && !text.toLowerCase().includes(kw)) continue;
      out.push({ idx: i + 1, text, lvl });
    }
    return out;
  }

  function getFilteredProcesses(procs) {
    const kw = keyword.trim().toLowerCase();
    const filtered = procs.filter((p) => {
      const code = String(p.state || '').trim().charAt(0).toUpperCase();
      if (procState === 'running' && code !== 'R') return false;
      if (procState === 'sleeping' && code !== 'S' && code !== 'I') return false;
      if (kw) {
        const hay = `${p.pid} ${p.name || ''} ${p.state || ''}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
    return filtered.sort((a, b) => {
      if (procSort === 'pid') return Number(a.pid || 0) - Number(b.pid || 0);
      return Number(b.rss_kib || 0) - Number(a.rss_kib || 0) || Number(a.pid || 0) - Number(b.pid || 0);
    });
  }

  function buildExportText() {
    if (mode === 'processes') {
      const rows = getFilteredProcesses(cache.processes || []);
      const header = 'PID\tNAME\tSTATE\tRSS_KIB';
      return [header, ...rows.map((p) => `${p.pid}\t${p.name}\t${p.state}\t${p.rss_kib || 0}`)].join('\n');
    }
    const rawLines = mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || []);
    return getFilteredLines(rawLines).map((r) => r.text).join('\n');
  }

  function renderFilterPills() {
    clearNode(filterHost);
    if (mode === 'processes') {
      const procs = cache.processes || [];
      const runningCnt = procs.filter((p) => String(p.state || '').trim().charAt(0).toUpperCase() === 'R').length;
      const sleepCnt = procs.filter((p) => {
        const c = String(p.state || '').trim().charAt(0).toUpperCase();
        return c === 'S' || c === 'I';
      }).length;
      const pills = [
        { id: 'all', label: `全部 (${procs.length})` },
        { id: 'running', label: `运行中 (${runningCnt})` },
        { id: 'sleeping', label: `休眠 (${sleepCnt})` },
      ];
      for (const p of pills) {
        filterHost.appendChild(
          h('button', {
            type: 'button',
            class: `scenario-pill ${procState === p.id ? 'active' : ''}`.trim(),
            onClick: () => {
              procState = p.id;
              renderBody();
            },
          }, p.label)
        );
      }
      filterHost.appendChild(
        h('button', {
          type: 'button',
          class: 'btn btn-sm',
          onClick: () => {
            procSort = procSort === 'rss' ? 'pid' : 'rss';
            renderBody();
          },
        }, procSort === 'rss' ? '排序：内存降序' : '排序：按 PID')
      );
      return;
    }

    const rawLines = mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || []);
    let errCnt = 0;
    let warnCnt = 0;
    for (const ln of rawLines) {
      const c = classifyLogLine(ln);
      if (c === 'error') errCnt += 1;
      else if (c === 'warn') warnCnt += 1;
    }
    const levelPills = [
      { id: 'all', label: `全部 (${rawLines.length})` },
      { id: 'error', label: `错误 (${errCnt})` },
      { id: 'warn', label: `警告 (${warnCnt})` },
    ];
    for (const p of levelPills) {
      filterHost.appendChild(
        h('button', {
          type: 'button',
          class: `scenario-pill ${level === p.id ? 'active' : ''}`.trim(),
          onClick: () => {
            level = p.id;
            renderBody();
          },
        }, p.label)
      );
    }
  }

  function renderBody() {
    renderFilterPills();
    clearNode(bodyHost);

    if (mode === 'processes') {
      cardTitleEl.textContent = '运行进程列表';
      searchInput.setAttribute('placeholder', '按进程名、PID 或状态搜索…');
      const allProcs = cache.processes || [];
      const rows = getFilteredProcesses(allProcs);
      const totalRssKib = allProcs.reduce((acc, p) => acc + Number(p.rss_kib || 0), 0);
      const runningCnt = allProcs.filter((p) => String(p.state || '').trim().charAt(0).toUpperCase() === 'R').length;
      countBadgeEl.textContent = rows.length === allProcs.length
        ? `${allProcs.length} 个进程`
        : `匹配 ${rows.length} / ${allProcs.length}`;

      bodyHost.appendChild(
        h('div', { class: 'stat-grid' },
          renderStatTile('活跃进程总数', String(allProcs.length), '内核 /proc 实时快照', 'info'),
          renderStatTile('正在运行 (R)', String(runningCnt), '当前占用 CPU 调度', 'ok'),
          renderStatTile('用户态常驻内存', fmtBytes(totalRssKib * 1024), '进程 VmRSS 合计', 'neutral')
        )
      );

      bodyHost.appendChild(
        renderDataTable(
          [
            { key: 'pid', label: 'PID', mono: true },
            { key: 'name', label: '进程名称', render: (r) => h('strong', { class: 'mono' }, r.name || '--') },
            {
              key: 'state',
              label: '状态',
              render: (r) => {
                const st = fmtProcState(r.state);
                return renderBadge(st.tone, st.label);
              },
            },
            {
              key: 'rss_kib',
              label: '常驻内存 (RSS)',
              align: 'right',
              render: (r) => h('span', { class: 'mono' }, Number(r.rss_kib || 0) > 0 ? fmtBytes(Number(r.rss_kib) * 1024) : '内核线程'),
            },
          ],
          rows,
          keyword ? `未找到包含「${keyword}」的进程` : '暂无进程记录'
        )
      );
      return;
    }

    cardTitleEl.textContent = mode === 'dmesg' ? '内核日志 (dmesg)' : '系统运行日志';
    searchInput.setAttribute('placeholder', mode === 'dmesg' ? '按关键词搜索内核 dmesg 日志…' : '按关键词搜索系统日志…');

    const rawLines = mode === 'dmesg' ? (cache.dmesg || []) : (cache.syslog || []);
    const matched = getFilteredLines(rawLines);
    countBadgeEl.textContent = matched.length === rawLines.length
      ? `${rawLines.length} 行`
      : `匹配 ${matched.length} / ${rawLines.length}`;

    if (matched.length === 0) {
      bodyHost.appendChild(
        h('div', { class: 'empty-box' }, rawLines.length === 0 ? '当前暂无日志输出' : '没有匹配当前搜索或级别条件的日志记录')
      );
      return;
    }

    const logBox = h(
      'div',
      {
        class: 'code-block',
        style: { maxHeight: '520px', padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: '2px' },
      },
      ...matched.map((item) => {
        const lineStyle = {
          display: 'grid',
          gridTemplateColumns: '42px 1fr',
          gap: '10px',
          padding: '2px 6px',
          borderRadius: '6px',
          alignItems: 'baseline',
        };
        if (item.lvl === 'error') {
          lineStyle.background = 'var(--rose)';
          lineStyle.color = 'var(--red)';
        } else if (item.lvl === 'warn') {
          lineStyle.background = 'var(--amber-soft)';
          lineStyle.color = 'var(--amber)';
        }
        return h('div', { style: lineStyle },
          h('span', { style: { textAlign: 'right', color: 'var(--sub)', userSelect: 'none', fontSize: '11px' } }, String(item.idx)),
          h('span', null, item.text)
        );
      })
    );
    bodyHost.appendChild(logBox);
  }

  async function loadMode(targetMode, forceRefresh = false) {
    mode = targetMode;
    for (const [id, node] of modePillMap.entries()) {
      node.className = `subtab ${id === mode ? 'active' : ''}`.trim();
      node.setAttribute('aria-selected', id === mode ? 'true' : 'false');
    }

    if (forceRefresh || cache[mode] === null) {
      clearNode(bodyHost);
      bodyHost.appendChild(h('div', { class: 'empty-box' }, '正在拉取实时数据…'));
      try {
        if (mode === 'syslog') {
          const res = await ctx.api.get('/api/v2/system/logs');
          cache.syslog = Array.isArray(res?.lines)
            ? res.lines
            : (res?.logs ? String(res.logs).split(/\r?\n/) : []);
        } else if (mode === 'dmesg') {
          const res = await ctx.api.get('/api/v2/system/dmesg');
          cache.dmesg = Array.isArray(res?.lines)
            ? res.lines
            : (res?.dmesg ? String(res.dmesg).split(/\r?\n/) : []);
        } else {
          const res = await ctx.api.get('/api/v2/system/processes');
          cache.processes = Array.isArray(res?.processes) ? res.processes : [];
        }
      } catch (err) {
        clearNode(bodyHost);
        bodyHost.appendChild(renderAlert('danger', '数据加载失败', String(err?.message || err)));
        return;
      }
    }
    renderBody();
  }

  const modeBar = h(
    'div',
    { class: 'subtabs', role: 'tablist', 'aria-label': '日志与进程切换' },
    ...[
      { id: 'syslog', label: '系统日志' },
      { id: 'dmesg', label: '内核 dmesg' },
      { id: 'processes', label: '运行进程' },
    ].map((m) => {
      const btn = h('button', {
        type: 'button',
        role: 'tab',
        class: `subtab ${mode === m.id ? 'active' : ''}`.trim(),
        'aria-selected': mode === m.id ? 'true' : 'false',
        onClick: () => loadMode(m.id, false),
      }, m.label);
      modePillMap.set(m.id, btn);
      return btn;
    })
  );

  const copyBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm',
    onClick: async () => {
      const text = buildExportText();
      if (!text.trim()) {
        ctx.store.toast('当前没有可复制的内容', 'warn');
        return;
      }
      const ok = await copyToClipboard(text);
      ctx.store.toast(ok ? '已复制当前筛选结果到剪贴板' : '复制失败，请手动选中复制', ok ? 'ok' : 'warn');
    },
  }, '一键复制');

  const downloadBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm btn-primary',
    onClick: () => {
      const text = buildExportText();
      if (!text.trim()) {
        ctx.store.toast('当前没有可下载的内容', 'warn');
        return;
      }
      const prefix = mode === 'dmesg' ? 'ferroos-dmesg' : mode === 'processes' ? 'ferroos-processes' : 'ferroos-syslog';
      const ext = mode === 'processes' ? 'txt' : 'log';
      const fname = `${prefix}-${nowFileStamp()}.${ext}`;
      const ok = downloadTextFile(fname, text);
      ctx.store.toast(ok ? `已开始下载 ${fname}` : '当前浏览器不支持文件下载', ok ? 'ok' : 'warn');
    },
  }, '下载日志文件');

  const refreshBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm',
    onClick: () => loadMode(mode, true),
  }, '刷新');

  root.appendChild(
    h('div', { class: 'spread' },
      modeBar,
      h('div', { class: 'row', style: { gap: '8px' } }, copyBtn, downloadBtn, refreshBtn)
    )
  );

  root.appendChild(
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('div', { class: 'row', style: { gap: '10px' } }, cardTitleEl, countBadgeEl),
        searchInput
      ),
      h('div', { class: 'stack', style: { gap: '14px' } },
        filterHost,
        bodyHost
      )
    )
  );

  await loadMode(mode, true);
  return root;
}

// ---------------------------------------------------------------------------
// Tab 4: Backup & Restore (Redacted Preview + Download + Import/Validate Modal)
// ---------------------------------------------------------------------------

function openImportConfigModal(ctx, currentToml, onImported) {
  let verifiedToml = null;

  const ta = h('textarea', {
    class: 'textarea mono',
    rows: 11,
    placeholder: '请粘贴 TOML 配置快照内容，或点击上方「选择本地配置文件」导入…',
  });
  ta.value = '';

  const resultHost = h('div', { class: 'stack', style: { gap: '10px' } });
  const checkBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '检查配置');
  const applyBtn = h('button', { type: 'button', class: 'btn btn-danger', disabled: true }, '确认导入并应用');

  function invalidateCheck() {
    verifiedToml = null;
    applyBtn.disabled = true;
  }

  ta.addEventListener('input', invalidateCheck);

  const fileInput = h('input', {
    type: 'file',
    accept: '.toml,.txt,text/plain',
    style: { display: 'none' },
  });
  fileInput.addEventListener('change', async () => {
    const file = fileInput.files && fileInput.files[0];
    if (!file) return;
    try {
      const content = typeof file.text === 'function' ? await file.text() : '';
      ta.value = content;
      invalidateCheck();
      clearNode(resultHost);
      resultHost.appendChild(renderAlert('info', `已读取文件 ${file.name}`, `共 ${content.split(/\r?\n/).length} 行，请点击「检查配置」执行差异预检。`));
    } catch (err) {
      ctx.store.toast(`读取文件失败：${err?.message || err}`, 'danger');
    }
  });

  function renderDiffSummary(res) {
    clearNode(resultHost);
    const ok = Boolean(res?.preflight_ok);
    const changes = Array.isArray(res?.normalized_changes) ? res.normalized_changes : [];
    const warnings = [
      ...(Array.isArray(res?.warnings) ? res.warnings : []),
      ...(Array.isArray(res?.impact?.shared_fault_domain_warnings) ? res.impact.shared_fault_domain_warnings : []),
    ];
    const conflicts = Array.isArray(res?.conflicts) ? res.conflicts : [];
    const domains = Array.isArray(res?.impact?.affected_domains) ? res.impact.affected_domains : [];

    resultHost.appendChild(
      renderAlert(
        ok ? 'ok' : 'danger',
        ok ? '配置格式与兼容性预检通过' : '预检发现冲突，请修正后再导入',
        `检测到 ${changes.length} 项变更 · 影响范围：${domains.length ? domains.join('、') : '无变更'} · 预计影响：${fmtDisruption(res?.estimated_disruption)} · ${fmtRollbackClass(res?.rollback_class)}`
      )
    );

    if (warnings.length) {
      resultHost.appendChild(
        renderAlert(
          'warn',
          `注意事项 (${warnings.length})`,
          warnings.map((w) => (typeof w === 'string' ? w : (w?.message || JSON.stringify(w)))).join('；')
        )
      );
    }

    if (conflicts.length) {
      resultHost.appendChild(
        renderAlert(
          'danger',
          `配置冲突 (${conflicts.length})`,
          conflicts.map((c) => (typeof c === 'string' ? c : `${c.path || ''}: ${c.message || c.code || ''}`)).join('；')
        )
      );
    }

    if (changes.length) {
      const previewLines = changes.slice(0, 12).map((ch) => {
        if (typeof ch === 'string') return ch;
        const p = ch.path || ch.key || '配置项';
        const op = ch.op || ch.action || '变更';
        return `${op}: ${p}`;
      });
      if (changes.length > 12) previewLines.push(`… 以及其余 ${changes.length - 12} 项变更`);
      resultHost.appendChild(h('pre', { class: 'code-block', style: { maxHeight: '140px' } }, previewLines.join('\n')));
    }
  }

  checkBtn.addEventListener('click', async () => {
    const content = ta.value.trim();
    if (!content) {
      clearNode(resultHost);
      resultHost.appendChild(renderAlert('warn', '请输入或导入配置内容', '请先选择本地 .toml 文件或粘贴配置快照。'));
      return;
    }
    checkBtn.disabled = true;
    checkBtn.textContent = '正在预检…';
    invalidateCheck();
    try {
      const res = await ctx.api.post('/api/v2/system/backup', { config_toml: content });
      renderDiffSummary(res);
      if (res?.preflight_ok) {
        verifiedToml = content;
        applyBtn.disabled = false;
      }
    } catch (err) {
      clearNode(resultHost);
      resultHost.appendChild(renderAlert('danger', '配置校验未通过', String(err?.message || err)));
    } finally {
      checkBtn.disabled = false;
      checkBtn.textContent = '检查配置';
    }
  });

  applyBtn.addEventListener('click', async () => {
    if (!verifiedToml || ta.value.trim() !== verifiedToml) {
      ctx.store.toast('配置内容已变动，请重新点击「检查配置」', 'warn');
      invalidateCheck();
      return;
    }
    applyBtn.disabled = true;
    applyBtn.textContent = '正在导入…';
    try {
      const res = await ctx.api.post('/api/v2/tx/commit', { config_toml: verifiedToml });
      ctx.store.closeModal();
      if (res?.confirmation_required) {
        ctx.store.toast('配置已导入，请在顶部确认保留以完成生效', 'warn');
      } else {
        ctx.store.toast('配置快照已安全导入并生效', 'ok');
      }
      await ctx.store.refreshTxStatus();
      if (onImported) await onImported();
    } catch (err) {
      clearNode(resultHost);
      resultHost.appendChild(renderAlert('danger', '导入应用失败', String(err?.message || err)));
      applyBtn.disabled = false;
      applyBtn.textContent = '确认导入并应用';
    }
  });

  const body = h(
    'div',
    { class: 'stack', style: { gap: '12px' } },
    fileInput,
    h('div', { class: 'spread' },
      h('div', { class: 'row', style: { gap: '8px' } },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => fileInput.click() }, '选择本地配置文件 (.toml)'),
        h('button', {
          type: 'button',
          class: 'btn btn-sm btn-ghost',
          onClick: () => {
            ta.value = currentToml || '';
            invalidateCheck();
            clearNode(resultHost);
            resultHost.appendChild(renderAlert('info', '已填入当前脱敏配置', '修改后点击「检查配置」可预览差异并校验合法性。'));
          },
        }, '载入当前快照作为模板')
      ),
      renderBadge('muted', 'TOML 格式')
    ),
    h('div', { class: 'field' },
      h('label', null, '配置快照内容'),
      ta
    ),
    resultHost
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    checkBtn,
    applyBtn
  );

  ctx.store.openModal('导入 / 检查配置', body, footer);
}

async function renderBackupTab(ctx, reload) {
  const [backupData, ledgerData] = await Promise.all([
    ctx.api.get('/api/v2/system/backup'),
    ctx.api.get('/api/v2/tx/ledger').catch(() => null),
  ]);

  const toml = String(backupData?.toml || '');
  const lineCount = toml ? toml.split(/\r?\n/).length : 0;
  const byteSize = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(toml).length : toml.length;
  const headGen = Number(ledgerData?.head_generation || 0);
  const revisionLabel = headGen > 0 ? `版本 #${headGen}` : '初始基线';
  const phaseLabel = fmtTxPhase(ledgerData?.current_phase);

  const downloadBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm btn-primary',
    onClick: () => {
      const fname = `ferroos-config-${nowFileStamp()}.toml`;
      const ok = downloadTextFile(fname, toml);
      ctx.store.toast(ok ? `已下载配置快照 ${fname}` : '当前浏览器不支持文件下载', ok ? 'ok' : 'warn');
    },
  }, '一键下载配置快照');

  const copyBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm',
    onClick: async () => {
      const ok = await copyToClipboard(toml);
      ctx.store.toast(ok ? '已复制脱敏配置到剪贴板' : '复制失败，请手动复制', ok ? 'ok' : 'warn');
    },
  }, '复制配置');

  const importBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm',
    onClick: () => openImportConfigModal(ctx, toml, reload),
  }, '导入 / 检查配置');

  return h(
    'div',
    { class: 'stack' },
    h('div', { class: 'stat-grid' },
      renderStatTile('敏感信息脱敏', backupData?.secrets_redacted !== false ? '已自动脱敏' : '标准导出', '导出不含明文密码与私钥', 'ok'),
      renderStatTile('快照规模', `${lineCount} 行`, `约 ${fmtBytes(byteSize)} · TOML 格式`, 'info'),
      renderStatTile('配置事务状态', revisionLabel, `当前状态：${phaseLabel}`, 'neutral')
    ),
    renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('div', { class: 'row', style: { gap: '8px' } },
          h('h3', null, '当前配置快照（已自动脱敏）'),
          renderBadge('ok', '零明文导出')
        ),
        h('div', { class: 'row', style: { gap: '8px' } },
          copyBtn,
          importBtn,
          downloadBtn
        )
      ),
      h('div', { class: 'stack', style: { gap: '12px' } },
        renderAlert('info', '备份与恢复说明', '当前快照已自动隐藏宽带口令、Wi-Fi 密码等敏感凭据。点击「导入 / 检查配置」可在写入前先执行格式与影响范围预检。'),
        h('pre', { class: 'code-block', style: { maxHeight: '460px' } }, toml || '暂无配置内容')
      )
    )
  );
}

// ---------------------------------------------------------------------------
// Tab 5: Reboot, Scheduled Cron Reboot & Factory Reset
// ---------------------------------------------------------------------------

function openCronEditorModal(ctx, rawContent, onSaved) {
  const existing = parseCronEntries(rawContent).find((e) => e.isReboot) || null;
  let initMode = 'off';
  let initDow = '0';
  let initHour = '4';
  let initMin = '0';

  if (existing) {
    if (existing.dom === '*' && existing.mon === '*' && existing.dow === '*') {
      initMode = 'daily';
    } else if (existing.dom === '*' && existing.mon === '*' && /^[0-7]$/.test(existing.dow)) {
      initMode = 'weekly';
      initDow = existing.dow === '7' ? '0' : existing.dow;
    } else {
      initMode = 'weekly';
    }
    if (/^\d+$/.test(existing.hour)) initHour = String(Math.max(0, Math.min(23, Number(existing.hour))));
    if (/^\d+$/.test(existing.min)) initMin = String(Math.max(0, Math.min(59, Number(existing.min))));
  }

  const modeSel = h(
    'select',
    { class: 'select' },
    h('option', { value: 'off', selected: initMode === 'off' }, '关闭定时重启'),
    h('option', { value: 'daily', selected: initMode === 'daily' }, '每天定时重启'),
    h('option', { value: 'weekly', selected: initMode === 'weekly' }, '每周定时重启')
  );
  modeSel.value = initMode;

  const dowSel = h(
    'select',
    { class: 'select' },
    ...WEEKDAYS.map((w) => h('option', { value: w.value, selected: w.value === initDow }, w.label))
  );
  dowSel.value = initDow;

  const hourSel = h(
    'select',
    { class: 'select mono' },
    ...Array.from({ length: 24 }, (_, i) => h('option', { value: String(i), selected: String(i) === initHour }, `${String(i).padStart(2, '0')} 时`))
  );
  hourSel.value = initHour;

  const minSel = h(
    'select',
    { class: 'select mono' },
    ...Array.from({ length: 60 }, (_, i) => h('option', { value: String(i), selected: String(i) === initMin }, `${String(i).padStart(2, '0')} 分`))
  );
  minSel.value = initMin;

  const dowField = h('div', { class: 'field' }, h('label', null, '重启日期'), dowSel);
  const hourField = h('div', { class: 'field' }, h('label', null, '小时'), hourSel);
  const minField = h('div', { class: 'field' }, h('label', null, '分钟'), minSel);

  function syncQuickFieldVisibility() {
    const m = modeSel.value;
    dowField.style.display = m === 'weekly' ? 'flex' : 'none';
    hourField.style.display = m === 'off' ? 'none' : 'flex';
    minField.style.display = m === 'off' ? 'none' : 'flex';
  }
  syncQuickFieldVisibility();
  modeSel.addEventListener('change', syncQuickFieldVisibility);

  const ta = h('textarea', {
    class: 'textarea mono',
    rows: 8,
    placeholder: '# 格式：分 时 日 月 周 执行命令\n# 示例：0 4 * * 0 sleep 70 && touch /etc/banner && reboot',
  });
  ta.value = String(rawContent || '');

  const errHost = h('div', null);

  const syncQuickBtn = h('button', {
    type: 'button',
    class: 'btn btn-sm',
    onClick: () => {
      clearNode(errHost);
      ta.value = upsertRebootCron(ta.value, modeSel.value, dowSel.value, hourSel.value, minSel.value);
      ctx.store.toast(
        modeSel.value === 'off' ? '已从下方列表移除定时重启规则' : '已将定时重启规则同步至下方计划列表',
        'info'
      );
    },
  }, '应用到下方计划列表');

  const saveBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '保存计划任务');
  saveBtn.addEventListener('click', async () => {
    clearNode(errHost);
    const content = ta.value;
    const errMsg = validateCrontab(content);
    if (errMsg) {
      errHost.appendChild(renderAlert('warn', '计划任务语法错误', errMsg));
      return;
    }
    saveBtn.disabled = true;
    saveBtn.textContent = '正在保存…';
    try {
      await ctx.api.post('/api/v2/system/cron', { content });
      ctx.store.closeModal();
      ctx.store.toast('计划任务已保存并生效', 'ok');
      if (onSaved) await onSaved();
    } catch (err) {
      errHost.appendChild(renderAlert('danger', '保存失败', String(err?.message || err)));
      saveBtn.disabled = false;
      saveBtn.textContent = '保存计划任务';
    }
  });

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    errHost,
    h(
      'div',
      {
        class: 'stack',
        style: {
          gap: '12px',
          padding: '14px',
          borderRadius: '12px',
          background: 'var(--soft)',
          border: '1px solid var(--line)',
        },
      },
      h('div', { class: 'spread' },
        h('strong', { style: { fontSize: '13.5px' } }, '定时重启快捷生成'),
        syncQuickBtn
      ),
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', null, '重启周期'), modeSel),
        dowField,
        hourField,
        minField
      )
    ),
    h('div', { class: 'field' },
      h('label', null, '完整计划任务 (/etc/crontabs/root)'),
      ta,
      h('span', { style: { fontSize: '12px', color: 'var(--muted)' } }, '每条有效规则需包含 5 个时间字段与执行命令（以 # 开头的注释行将被保留）。')
    )
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    saveBtn
  );

  ctx.store.openModal('编辑定时重启与计划任务', body, footer);
}

function openRebootConfirmModal(ctx) {
  const confirmBtn = h('button', { type: 'button', class: 'btn btn-danger' }, '确认立即重启');
  confirmBtn.addEventListener('click', async () => {
    confirmBtn.disabled = true;
    confirmBtn.textContent = '正在下发重启…';
    try {
      await ctx.api.post('/api/v2/system/reboot', { confirm: true });
      ctx.store.closeModal();
      ctx.store.toast('设备正在安全重启，约 60 秒后自动恢复联网…', 'warn');
    } catch (err) {
      ctx.store.toast(`重启失败：${err?.message || err}`, 'danger');
      confirmBtn.disabled = false;
      confirmBtn.textContent = '确认立即重启';
    }
  });

  ctx.store.openModal(
    '确认安全重启路由器',
    h('div', { class: 'stack', style: { gap: '12px' } },
      renderAlert('warn', '连接将短暂中断', '重启期间所有有线与无线连接将暂停约 60 秒，当前已保存配置不会丢失。'),
      h('p', { style: { fontSize: '13.5px', color: 'var(--ink-2)' } }, '确认要立即安全重启设备吗？')
    ),
    h('div', { class: 'row' },
      h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
      confirmBtn
    )
  );
}

function openFactoryResetModal(ctx, nandReadOnlyGuard) {
  const errHost = h('div', null);
  const phraseInput = h('input', {
    class: 'input mono',
    type: 'text',
    placeholder: '请输入 RESET',
    autocomplete: 'off',
  });
  phraseInput.value = '';

  const confirmBtn = h('button', { type: 'button', class: 'btn btn-danger', disabled: true }, '确认恢复出厂设置');

  phraseInput.addEventListener('input', () => {
    clearNode(errHost);
    confirmBtn.disabled = phraseInput.value.trim() !== 'RESET';
  });

  confirmBtn.addEventListener('click', async () => {
    clearNode(errHost);
    if (phraseInput.value.trim() !== 'RESET') {
      errHost.appendChild(renderAlert('warn', '确认词不匹配', '请完整输入大写确认词 RESET 后再提交。'));
      return;
    }
    confirmBtn.disabled = true;
    confirmBtn.textContent = '正在执行重置…';
    try {
      await ctx.api.post('/api/v2/system/factory-reset', { confirm_phrase: 'FACTORY-RESET' });
      ctx.store.closeModal();
      ctx.store.toast('已受理恢复出厂设置请求，设备即将重置并重启…', 'warn');
    } catch (err) {
      errHost.appendChild(renderAlert('danger', '恢复出厂设置失败', String(err?.message || err)));
      confirmBtn.disabled = false;
      confirmBtn.textContent = '确认恢复出厂设置';
    }
  });

  const body = h(
    'div',
    { class: 'stack', style: { gap: '14px' } },
    renderAlert(
      'danger',
      '高风险不可逆操作',
      '恢复出厂设置将清除所有自定义宽带拨号、Wi-Fi 名称密码、端口转发、防火墙与计划任务配置，并自动重启恢复初始出厂状态。'
    ),
    nandReadOnlyGuard
      ? renderAlert('info', '硬件只读守卫提示', '当前设备已启用 NAND 闪存只读保护，本次重置仅安全清理用户配置层。')
      : null,
    errHost,
    h('div', { class: 'field' },
      h('label', null, '请输入确认词 RESET 以解锁操作'),
      phraseInput
    )
  );

  const footer = h(
    'div',
    { class: 'row' },
    h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'),
    confirmBtn
  );

  ctx.store.openModal('恢复出厂设置二次确认', body, footer);
}

async function renderMaintenanceTab(ctx, reload) {
  const [cronData, genData] = await Promise.all([
    ctx.api.get('/api/v2/system/cron').catch(() => ({ content: '' })),
    ctx.api.get('/api/v2/system/general').catch(() => ({})),
  ]);

  const rawCron = String(cronData?.content || '');
  const entries = parseCronEntries(rawCron);
  const rebootEntry = entries.find((e) => e.isReboot) || null;
  const nandGuard = Boolean(genData?.heyang_nand_read_only_guard);

  const cronCard = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      h('div', { class: 'row', style: { gap: '8px' } },
        h('h3', null, '定时重启与计划任务'),
        renderBadge(rebootEntry ? 'ok' : 'muted', rebootEntry ? '已开启定时重启' : '未开启定时重启')
      ),
      h('button', {
        type: 'button',
        class: 'btn btn-sm btn-primary',
        onClick: () => openCronEditorModal(ctx, rawCron, reload),
      }, '编辑计划任务')
    ),
    h('div', { class: 'stack', style: { gap: '12px' } },
      rebootEntry
        ? renderAlert('ok', '定时重启策略已生效', `${describeRebootSchedule(rebootEntry)}（表达式：${rebootEntry.schedule}）`)
        : null,
      renderDataTable(
        [
          { key: 'schedule', label: '计划周期 (分 时 日 月 周)', mono: true },
          { key: 'command', label: '执行命令', mono: true },
          {
            key: 'isReboot',
            label: '任务类型',
            align: 'right',
            render: (r) => renderBadge(r.isReboot ? 'info' : 'muted', r.isReboot ? '定时重启' : '自定义任务'),
          },
        ],
        entries,
        '当前未配置定时重启或自定义计划任务，点击右上角「编辑计划任务」即可设置'
      )
    )
  );

  const powerCard = renderCard(
    '设备电源与出厂恢复',
    h('div', { class: 'stack', style: { gap: '12px' } },
      h('div', { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 620 } }, '重新启动路由器'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '安全重启设备并重新初始化系统服务，约需 60 秒恢复联网')
        ),
        h('button', {
          type: 'button',
          class: 'btn btn-danger',
          onClick: () => openRebootConfirmModal(ctx),
        }, '安全重启')
      ),
      h('div', { class: 'switch-row' },
        h('div', null,
          h('div', { style: { fontWeight: 620, color: 'var(--red)' } }, '恢复出厂设置'),
          h('div', { style: { fontSize: '12.5px', color: 'var(--muted)' } }, '清空全部用户配置并恢复默认设置（需二次输入确认词 RESET）')
        ),
        h('button', {
          type: 'button',
          class: 'btn btn-danger',
          onClick: () => openFactoryResetModal(ctx, nandGuard),
        }, '恢复出厂设置')
      )
    )
  );

  return h('div', { class: 'stack' }, cronCard, powerCard);
}

// ---------------------------------------------------------------------------
// View Entrypoint
// ---------------------------------------------------------------------------

export async function renderView(ctx, subRoute) {
  const norm = subRoute === 'artifacts' ? 'backup'
    : subRoute === 'processes' ? 'logs'
    : subRoute === 'cron' ? 'maintenance'
    : subRoute === 'setup' ? 'setup'
    : subRoute === 'general' || subRoute === 'ledger' || subRoute === 'extensions' || subRoute === 'packages' ? 'ota'
    : subRoute;
  const active = VALID_SUBVIEWS.has(norm) ? norm : 'ota';
  const host = h('div', { class: 'stack' });
  const stateRef = { serviceKeyword: '', serviceScope: 'all' };

  async function paint() {
    clearNode(host);
    try {
      if (active === 'setup') host.appendChild(await renderSetupWizardView(ctx));
      else if (active === 'ota') host.appendChild(await renderOtaTab(ctx, paint));
      else if (active === 'services') host.appendChild(await renderServicesTab(ctx, paint, stateRef));
      else if (active === 'logs') host.appendChild(await renderLogsTab(ctx, subRoute === 'processes' ? 'processes' : 'syslog'));
      else if (active === 'backup') host.appendChild(await renderBackupTab(ctx, paint));
      else host.appendChild(await renderMaintenanceTab(ctx, paint));
    } catch (err) {
      host.appendChild(renderAlert('danger', '加载失败', String(err?.message || err)));
    }
  }

  await paint();
  return host;
}
