// SPDX-License-Identifier: GPL-2.0-only
import { h, clearEl, fmtBitRate } from './ui-kit.js';
import { circuitRows } from './circuits.js';

// Bootstrap list-group and progress, scoped locally. No Bootstrap runtime.
export function instrument(kind, title, items) {
  return h('section', { class: 'bench-strip bench-' + kind, 'aria-label': title },
    h('strong', { class: 'bench-title' }, title),
    h('dl', { class: 'list-group list-group-horizontal' },
      ...items.map(({label, value, tone}) => h('div', { class: 'list-group-item' },
        h('dt', null, label), h('dd', { class: 'mono', 'data-tone': tone || 'neutral' }, value ?? '—')))));
}

const labels = { online: '在线', down: '断开', pending: '连接中', unknown: '待确认', disabled: '停用' };
export function createCircuitPanel(ctx, mode) {
  const rowsHost = h('div', { class: 'bench-lines' });
  const label = h('strong', { class: 'mono' }, '—');
  const meter = h('div', { class: 'progress-bar' });
  const gauge = h('div', { class: 'progress', 'aria-hidden': 'true' }, meter);
  const el = h('section', { class: 'bench-circuits', hidden: true },
    h('div', { class: 'bench-lines-top' }, h('b', null, '宽带会话'), label, gauge,
      mode !== 'multiwan' ? h('button', { type: 'button', class: 'btn btn-ghost btn-sm', onClick: () => ctx.store.navigate('wan/multiwan') }, '多线与分流 →') : null),
    rowsHost);
  let change = null;
  let running = false, timer = null, stamp = null, prev = null, multi = null, verdict = null;
  let pending = false, signature = '', seq = 0;
  function publish() {
    if (running && el.isConnected) ctx.store.setState({ circuitVerdict: verdict });
    change?.();
  }
  function reset() {
    const notify = verdict !== null;
    prev = stamp = verdict = null;
    signature = '';
    el.hidden = true;
    clearEl(rowsHost);
    if (notify) publish();
  }
  function render(data, time) {
    if (!Array.isArray(data?.interfaces)) { reset(); return; }
    const rows = circuitRows(data, prev, stamp == null ? 0 : time - stamp, multi);
    // Retain only the small subset required to difference byte counters.
    prev = {
      interfaces: data.interfaces.map(({name, proto, device, config_device, up, pending, disabled, dynamic,
        rx_bytes, tx_bytes, carrier, operstate, uptime, ipaddr, ipv6addr, zone}) => ({
        name, proto, device, config_device, up, pending, disabled, dynamic, rx_bytes, tx_bytes,
        carrier, operstate, uptime, ipaddr, ipv6addr, zone })),
      devices: (data.devices || []).map(({name, vid, ifname, rx_bytes, tx_bytes}) => ({name, vid, ifname, rx_bytes, tx_bytes})),
    };
    stamp = time;
    const active = rows.filter(r => r.state !== 'disabled');
    const total = active.length;
    const online = active.filter(r => r.state === 'online').length;
    const down = active.filter(r => r.state === 'down').length;
    const before = JSON.stringify(verdict);
    const next = total ? {total, online, down, unknown: total - online - down} : null;
    if (JSON.stringify(next) !== before) { verdict = next; publish(); }
    el.hidden = !rows.length;
    const key = JSON.stringify(rows);
    if (key === signature) return;
    signature = key;
    label.textContent = total ? online + '/' + total + ' 在线' : '全部停用';
    gauge.hidden = !total;
    meter.style.width = (total ? 100 * online / total : 0) + '%';
    clearEl(rowsHost);
    for (const r of rows) {
      rowsHost.appendChild(h('div', { class: 'bench-line', 'data-state': r.state },
        h('b', {class: 'mono'}, r.id),
        h('span', {class: 'mono bench-parent'}, (r.parent || '承载待确认') + ' · ' + (r.proto === 'pppoe' ? 'PPPoE' : r.proto.toUpperCase())),
        h('span', {class: 'bench-line-status'}, labels[r.state]),
        h('span', {class: 'mono bench-dn'}, '↓ ' + fmtBitRate(r.down)),
        h('span', {class: 'mono bench-up'}, '↑ ' + fmtBitRate(r.up))));
    }
  }
  function update(data) {
    if (Array.isArray(data.multiwan?.lines)) {
      multi = {lines: data.multiwan.lines.map(({logical_wan_id, lower_device, device, vlan_id, disabled, pending, carrier, proto}) =>
        ({logical_wan_id, lower_device, device, vlan_id, disabled, pending, carrier, proto}))};
    }
    if (data.interfaces) { seq++; render(data.interfaces, Date.now()); }
  }
  function pause() {
    const st = ctx.store.getState();
    return document.hidden || st.livePaused || st.viewMode === 'replay' || ctx.api.isReplayMode?.() ||
      st.auth?.authenticated === false;
  }
  async function poll() {
    if (!running || !el.isConnected) return;
    if (pause()) { prev = stamp = null; return; }
    if (pending) return;
    pending = true;
    const token = ++seq;
    try {
      const data = await ctx.api.get('/api/wan/interfaces');
      if (running && el.isConnected && token === seq && !pause()) render(data, Date.now());
    } catch {
      if (token === seq) reset();
    } finally { pending = false; }
  }
  function visible() {
    if (timer != null) clearInterval(timer);
    timer = null;
    if (!running || !el.isConnected || document.hidden) { seq++; prev = stamp = null; return; }
    if (mode !== 'interfaces') {
      poll();
      timer = setInterval(poll, 4000);
    }
  }
  function start() {
    if (running || typeof document === 'undefined' || !el.isConnected || ctx.api.isReplayMode?.()) return;
    running = true;
    if (verdict) publish();
    document.addEventListener('visibilitychange', visible);
    visible();
  }
  function stop() {
    if (running && verdict && ctx.store.getState().circuitVerdict === verdict) ctx.store.setState({circuitVerdict:null});
    running = false;
    change = null;
    seq++;
    clearInterval(timer);
    if (typeof document !== 'undefined') document.removeEventListener?.('visibilitychange', visible);
    timer = prev = multi = stamp = null;
  }
  return { el, update, verdict: () => verdict, start, stop, onChange(fn) { change = fn; } };
}
