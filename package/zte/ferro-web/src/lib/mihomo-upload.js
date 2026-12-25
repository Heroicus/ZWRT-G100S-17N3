// SPDX-License-Identifier: GPL-2.0-only
import { h, copyText, fmtBytes, renderButton as button, renderAlert } from './ui-kit.js';

const CHUNK = 1024 * 1024;
const UPLOAD = '/api/system/app-config/mihomo-upload';
const SCP_CMD = "scp ./mihomo root@ROUTER:/usr/bin/mihomo\nssh root@ROUTER 'chmod 0755 /usr/bin/mihomo && /usr/bin/mihomo -v'";

export async function uploadMihomo(api, file, progress) {
  if (!file?.size || file.size > 80 * CHUNK) throw new Error('请选择非空的内核文件，最大 80 MiB。');
  let generation = 0;
  for (let offset = 0; offset < file.size; offset += CHUNK) {
    const end = Math.min(offset + CHUNK, file.size);
    const last = end === file.size;
    progress(offset, file.size, last);
    const query = `offset=${offset}&total=${file.size}&final=${last ? 1 : 0}&generation=${generation}`;
    const result = await api.post(`${UPLOAD}?${query}`, file.slice(offset, end), { timeoutMs: last ? 120000 : 60000 });
    if (!result?.ok || result.received_bytes !== end || result.final !== last
      || !Number.isSafeInteger(result.generation) || result.generation < 1
      || (generation && generation !== result.generation)) {
      throw new Error(result?.message || '设备确认的上传进度不匹配，请重新上传。');
    }
    generation = result.generation;
    if (last) {
      progress(end, file.size, false);
      return result;
    }
  }
}

export function openMihomoUpload(ctx, reload, track = null) {
  const { api, store } = ctx;
  if (api.isReplayMode?.() || store.getState?.()?.viewMode === 'replay') return;
  // Do not filter by extension: the uncompressed Linux executable often has none.
  const meta = h('div', { class: 't-caption t-muted mono' }, '支持 Linux ARM64 mihomo 二进制或 .gz · 最大 80 MiB');
  const file = h('input', {
    type: 'file',
    class: 'input sec-upload-file',
    'aria-label': '选择本地 Mihomo 内核',
    onChange: () => {
      const f = file.files?.[0];
      meta.textContent = f ? `${f.name || 'mihomo'} · ${fmtBytes(f.size)}` : '支持 Linux ARM64 mihomo 二进制或 .gz · 最大 80 MiB';
    },
  });
  const bar = h('progress', { max: 100, value: 0, class: 'sec-upload-progress', 'aria-label': '上传进度' });
  const status = h('div', { role: 'status', 'aria-live': 'polite', class: 'hint mono' });
  const close = button('关闭', '', () => store.closeModal());
  const progress = (sent, total, last) => {
    bar.value = Math.floor(100 * sent / total);
    status.textContent = last ? `已上传 ${bar.value}% · 正在发送最后一片并校验内核…` : `已上传 ${bar.value}%`;
  };
  const run = async () => {
    if (send.disabled) return;
    file.disabled = send.disabled = close.disabled = true;
    bar.value = 0;
    try {
      const result = await uploadMihomo(api, file.files?.[0], progress);
      status.textContent = result.message || 'Mihomo 内核已恢复';
      store.toast(status.textContent, result.start_failed ? 'warn' : 'ok');
      send.textContent = '已恢复';
      try { await reload(); } catch { status.textContent += '；请刷新页面查看最新状态。'; }
    } catch (err) {
      status.textContent = `恢复失败：${err.message || '请重新选择文件'}`;
      file.disabled = send.disabled = false;
    } finally {
      close.disabled = false;
    }
  };
  const send = button('上传并恢复', 'btn-primary', () => (track ? track(run) : run()));
  store.openModal('离线恢复 Mihomo', h('div', { class: 'stack' },
    renderAlert('info', '选择可信的 Linux ARM64 内核', '支持 mihomo 二进制或 .gz，上传和解压后均不超过 80 MiB。保留配置与订阅，原先已启用且配置非空时自动启动。'),
    h('div', { class: 'drop-zone sec-upload-zone' }, file, meta),
    bar,
    status,
    h('details', { class: 'details-card' }, h('summary', null, '也可使用 SCP 手动安装'),
      h('div', { class: 'details-body' },
        h('div', { class: 'spread' },
          h('p', { class: 'hint' }, '先解压并将文件命名为 mihomo，把 ROUTER 换成路由器主机名。'),
          button('复制命令', 'btn-sm btn-ghost', () => copyText(ctx, SCP_CMD, '已复制 SCP 命令'))),
        h('pre', { class: 'code-block' }, SCP_CMD)))),
  h('div', { class: 'row' }, close, send));
}
