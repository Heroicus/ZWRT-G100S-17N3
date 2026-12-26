// /api/wan/interfaces: config_device is the bearer; device is the live L3.
// Never sum a bearer and its children or infer a default route from configuration.
const list = x => Array.isArray(x) ? x.filter(v => v && typeof v === 'object') : [];
const name = x => typeof x === 'string' ? x.trim() : '';
const valid = x => Number.isSafeInteger(x) && x >= 0;

function snapshot(payload, multiwan) {
  const devices = new Map(list(payload?.devices).map(d => [d.name, d]));
  const lines = new Map(list(multiwan?.lines).map(l => [l.logical_wan_id, l]));
  const rows = new Map();
  for (const i of list(payload?.interfaces)) {
    const id = name(i.name);
    const line = lines.get(id);
    const proto = name(i.proto || line?.proto).toLowerCase();
    const zone = name(i.zone).toLowerCase();
    if (!id || /^(lan\d*|loopback|wan6|wan_bridge)$|_6$/i.test(id) ||
        i.dynamic || zone === 'lan' || !['pppoe', 'dhcp', 'static'].includes(proto)) continue;
    const live = name(i.device);
    const cfg = name(i.config_device) || name(line?.device);
    if (cfg.startsWith('@')) continue;
    const lower = name(line?.lower_device);
    const raw = cfg || lower || (proto !== 'pppoe' ? live : '');
    const d = devices.get(raw);
    const vid = Number(d?.vid || line?.vlan_id);
    const base = name(d?.ifname) || lower || raw;
    const parent = base && Number.isInteger(vid) && vid > 0 && vid < 4095
      ? (base.endsWith('.' + vid) ? base : base + '.' + vid) : raw;
    if (/^br-lan(?:\.|$)/.test(parent)) continue;
    if (!line && zone !== 'wan' && !/^wan/i.test(id) && !/^pon(?:\.\d+)?$/.test(parent)) continue;

    // On a failed dial the backend may return config_device as the live device.
    const ppp = proto === 'pppoe';
    const device = ppp && (live === raw || live === parent || live === lower) ? '' : live;
    const state = i.disabled || line?.disabled ? 'disabled'
      : (i.pending ?? line?.pending) ? 'pending'
      : i.up === false || i.carrier === false || line?.carrier === false || i.operstate === 'down' ? 'down'
      : i.up === true && device && (!ppp || i.ipaddr || i.ipv6addr || i.uptime != null) ? 'online'
      : 'unknown';
    const net = devices.get(device);
    const row = { id, device, parent, state, proto };
    rows.set(id, { row, rx: i.rx_bytes ?? net?.rx_bytes, tx: i.tx_bytes ?? net?.tx_bytes, uptime: i.uptime });
  }
  return rows;
}

export function circuitRows(payload, previous, deltaMs, multiwan = null) {
  const old = snapshot(previous, multiwan);
  const result = new Map();
  for (const { row, rx, tx, uptime } of snapshot(payload, multiwan).values()) {
    const { id, device, parent, state, proto } = row;
    const prev = old.get(id);
    const continuous = state === 'online' && prev?.row.state === 'online' &&
      device === prev.row.device && parent === prev.row.parent && proto === prev.row.proto &&
      Number.isFinite(deltaMs) && deltaMs > 0 &&
      !(valid(uptime) && valid(prev.uptime) && uptime < prev.uptime);
    const rate = (a, b) => continuous && valid(a) && valid(b) && a >= b
      ? Math.round((a - b) * 8000 / deltaMs) : null;
    // Offline dial attempts have no unique L3 yet; keep each logical line.
    const key = device && state === 'online' ? 'dev:' + device : 'id:' + id;
    if (!result.has(key)) result.set(key, { ...row, down: rate(rx, prev?.rx), up: rate(tx, prev?.tx) });
  }
  return [...result.values()];
}
