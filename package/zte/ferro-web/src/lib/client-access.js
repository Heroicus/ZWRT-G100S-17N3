// SPDX-License-Identifier: GPL-2.0-only
// Use the same evidence for badges, device icons, counters and filters.
// An empty value leaves the device icon unbadged; br-lan is not a physical port.
const lower = (s) => String(s || '').trim().toLowerCase();
const lanPort = (s) => /^lan[1-5]$/i.test(String(s || '').trim());

export function clientAccess(c) {
  if (!c) return '';
  const type = lower(c.access_type || c.kind);
  if (type === 'unknown') return '';
  if (type === 'wifi' || type === 'wireless') return 'wifi';
  if (type === 'wired' || type === 'mesh_eth') return 'wired';

  // Legacy snapshots sometimes carry only a connection or interface name.
  const conn = lower(c.connection), iface = lower(c.interface || c.iface);
  if (conn === 'wired' || conn === 'mesh_eth' || iface === 'mesh-eth' || lanPort(iface) || lanPort(c.port_label)) return 'wired';
  if (conn.startsWith('wifi') || /^mesh_(?:2g|5g|6g|wifi)$/.test(conn)
    || /^mesh-(?:2(?:\.?4)?g?|5g|6g|wifi)$/.test(iface) || /^(?:phy|wl|ra|ap|zte-mld)/.test(iface)
    || c.access === 'MLO' || c.mld_sta || c.wifi_standard || c.band || (c.online !== false && Number(c.signal_dbm) < 0)) return 'wifi';
  return '';
}

export const isWifi = (c) => clientAccess(c) === 'wifi';
export const isWired = (c) => clientAccess(c) === 'wired';
export const isMlo = (c) => isWifi(c) && Boolean(
  c.mld_sta || c.access === 'MLO' || c.connection === 'wifi_mlo' || lower(c.band) === 'mlo' || /mlo/i.test(c.wifi_standard || '')
);
export const hasSignal = (c) => c.online !== false && isWifi(c) && Number(c.signal_dbm) < 0;

export function accessLabel(c) {
  if (isWired(c)) return c.via_mesh || lower(c.connection) === 'mesh_eth' || lower(c.interface) === 'mesh-eth' ? 'Mesh 有线' : '有线网口';
  if (!isWifi(c)) return '接入未知';
  if (isMlo(c) && !/mlo/i.test(c.wifi_standard || '')) return `${c.wifi_standard || 'Wi-Fi 7'} MLO`;
  if (c.wifi_standard) return c.wifi_standard;
  if (c.band) return `${c.via_mesh ? 'Mesh' : 'Wi-Fi'} ${c.band}`;
  return c.via_mesh ? 'Mesh Wi-Fi' : 'Wi-Fi';
}

export function offlineHint(c) {
  if (isWifi(c)) return `上次 ${accessLabel(c)}`;
  if (isWired(c)) {
    const label = String(c.port_label || '').trim();
    const port = label && lower(label) !== 'br-lan' ? label : lanPort(c.interface) ? c.interface.toUpperCase() : '有线接入';
    return `上次 ${port}`;
  }
  return '暂无连接';
}
