// SPDX-License-Identifier: GPL-2.0-only
// Shared link evidence for badges, .band-pill indicators, device icons, counters and filters.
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

export function clientBand(c) {
  if (!isWifi(c)) return '';
  if (isMlo(c)) return 'MLO';
  // On a shared zte-mld interface only the station, not AP configuration, identifies the band.
  for (const raw of [c.band, c.primary_band]) {
    const value = lower(raw);
    if (/^2(?:\.?4)?\s*g(?:hz)?$/.test(value) || value === '2.4') return '2.4G';
    if (/^[56]\s*(?:g(?:hz)?)?$/.test(value)) return value[0] + 'G';
  }
  for (const raw of [c.freq_mhz, c.frequency_mhz, c.freq, c.frequency]) {
    if (typeof raw !== 'number' && typeof raw !== 'string') continue;
    const mhz = Number(raw);
    if (mhz >= 2400 && mhz <= 2500) return '2.4G';
    if (mhz >= 5000 && mhz <= 5900) return '5G';
    if (mhz >= 5925 && mhz <= 7125) return '6G';
  }
  const conn = lower(c.connection);
  const iface = lower(c.interface || c.iface);
  if (conn.includes('6g') || /^mesh-6g$/.test(iface)) return '6G';
  if (conn.includes('5g') || /^mesh-5g$/.test(iface)) return '5G';
  if (conn.includes('2g') || /^mesh-2(?:\.?4)?g?$/.test(iface)) return '2.4G';
  const ch = +(c.channel || 0);
  if (ch >= 36) return '5G';
  if (ch >= 1 && ch <= 14) return '2.4G';
  return '';
}

export const isBand5g = (c) => isWifi(c) && !isMlo(c) && clientBand(c) === '5G';
export const isBand2g = (c) => isWifi(c) && !isMlo(c) && clientBand(c) === '2.4G';

// Mesh fallback labels and MLO alone are not protocol generations.
export function clientStandard(c) {
  if (!isWifi(c) || typeof c.wifi_standard !== 'string') return '';
  const raw = c.wifi_standard.replace(/\bMLO\b/ig, '').trim();
  return /^(?:(?:mesh\s+)?(?:wi-?fi|2(?:\.4)?g|5g|6g)|unknown|n\/a|null|待确认|未知|[-—]+)$/i.test(raw) ? '' : raw;
}

export function accessLabel(c) {
  if (isWired(c)) return c.via_mesh || lower(c.connection) === 'mesh_eth' || lower(c.interface) === 'mesh-eth' ? 'Mesh 有线' : '有线网口';
  if (!isWifi(c)) return '接入未知';
  const protocol = clientStandard(c);
  if (isMlo(c)) return protocol ? protocol + ' MLO' : 'MLO';
  if (protocol) return protocol;
  const band = clientBand(c);
  if (band) return (c.via_mesh ? 'Mesh ' : 'Wi-Fi ') + band;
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

function classifyRadioBand(b, idx) {
  const s = lower(b?.band);
  const ch = +(b?.channel || 0);
  if (s === '2' || s.includes('6')) return '6G';
  if (s === '0' || s.includes('2')) return '2.4G';
  if (s === '1' || s.includes('5')) return '5G';
  if (ch >= 1 && ch <= 14) return '2.4G';
  if (ch >= 36) return '5G';
  return idx === 0 ? '2.4G' : '5G';
}

export function resolveRadioBands(ov) {
  const list = Array.isArray(ov?.npu_live?.wifi?.bands)
    ? ov.npu_live.wifi.bands
    : Array.isArray(ov?.home?.wifi?.bands)
      ? ov.home.wifi.bands
      : [];
  let b24 = null, b5 = null, b6 = null;
  list.forEach((b, i) => {
    const k = classifyRadioBand(b, i);
    if (k === '2.4G') b24 = b;
    else if (k === '6G') b6 = b;
    else b5 = b;
  });
  return { b24, b5, b6, mlo: ov?.wifi7_live?.mlo || {} };
}

export function resolvePortMap(ov) {
  const raw = Array.isArray(ov?.home?.ports) && ov.home.ports.length
    ? ov.home.ports
    : Array.isArray(ov?.npu_live?.ports)
      ? ov.npu_live.ports
      : [];
  const map = Object.create(null);
  for (const p of raw) {
    if (p?.name) map[lower(p.name)] = p;
  }
  return map;
}

function fmtPhyPair(c) {
  const rv = c?.rx_rate_mbps != null && c.rx_rate_mbps !== '' ? +c.rx_rate_mbps : NaN;
  const tv = c?.tx_rate_mbps != null && c.tx_rate_mbps !== '' ? +c.tx_rate_mbps : NaN;
  const hr = Number.isFinite(rv) && rv > 0;
  const ht = Number.isFinite(tv) && tv > 0;
  const f = (n) => (n < 1 ? '<1M' : `${Math.round(n)}M`);
  if (hr && ht) return `协商 ↓${f(rv)} / ↑${f(tv)}`;
  if (ht) return `协商 ↑${f(tv)}`;
  if (hr) return `协商 ↓${f(rv)}`;
  return '';
}

function fmtSpeedTag(mbps) {
  const s = +(mbps || 0);
  if (s >= 10000) return '10G';
  if (s >= 2500) return '2.5G';
  if (s >= 1000) return '1G';
  if (s > 0) return `${Math.round(s)}M`;
  return '';
}

export function resolveBandMeta(c, ov = null) {
  if (!c || c.online === false) {
    return { pillText: '已离线', pillClass: 'badge badge-muted', variant: 'offline', detailText: offlineHint(c) };
  }
  const isFttrSub = Boolean(c.is_mesh_node) && (
    lower(c.interface) === 'fttr0' || /fttr/i.test(String(c.port_label || '')) || /fttr/i.test(String(c.connection || ''))
  );
  if (c.is_mesh_node) {
    return isFttrSub
      ? { pillText: 'FTTR · 2.5G', pillClass: 'band-pill is-wired', variant: 'fttr', detailText: 'FTTR 从光猫' }
      : { pillText: 'Mesh 节点', pillClass: 'band-pill', variant: 'mesh', detailText: 'Mesh 子节点' };
  }

  const { b24, b5, b6 } = resolveRadioBands(ov);
  if (isMlo(c)) {
    // An AP's radio configuration is not evidence of a client's links.
    const pair = String(c.mld_bands || c.links_summary || '').trim();
    const phy = fmtPhyPair(c);
    const linkParts = [];
    if (c.primary_band) linkParts.push(String(c.primary_band) + ' 主链');
    if (!pair && !c.primary_band) linkParts.push('未上报逐链路频段');
    if (phy) linkParts.push(phy);
    return {
      pillText: pair ? 'MLO · ' + pair : 'MLO',
      pillClass: 'band-pill is-mlo',
      variant: 'mlo', band: 'MLO', protocol: clientStandard(c),
      detailText: linkParts.join(' · '),
    };
  }

  if (isWifi(c)) {
    const band = clientBand(c);
    const rb = band === '5G' ? b5 : band === '2.4G' ? b24 : band === '6G' ? b6 : null;
    const bw = +(c.width_mhz || c.bw_mhz || rb?.width_mhz || 0);
    const ch = +(c.channel || rb?.channel || 0);
    const phy = fmtPhyPair(c);
    let pillText = accessLabel(c);
    let pillClass = 'band-pill';
    if (band === '5G') {
      pillClass = 'band-pill is-5g';
      pillText = bw > 0 ? `5G · ${bw}MHz` : ch > 0 ? `5G · CH${ch}` : c.via_mesh ? 'Mesh · 5G' : '5G';
    } else if (band === '2.4G') {
      pillClass = 'band-pill is-24g';
      pillText = bw > 0 ? `2.4G · ${bw}MHz` : ch > 0 ? `2.4G · CH${ch}` : c.via_mesh ? 'Mesh · 2.4G' : '2.4G';
    } else if (band === '6G') {
      pillClass = 'band-pill is-6g';
      pillText = bw > 0 ? `6G · ${bw}MHz` : '6G';
    }
    const detailParts = [
      c.via_mesh ? (c.mesh_node ? `节点 ${c.mesh_node}` : 'Mesh 漫游') : '',
      ch > 0 && bw > 0 ? `CH${ch}` : '',
      phy,
    ].filter(Boolean);
    return {
      pillText,
      pillClass,
      variant: band === '2.4G' ? '24g' : band ? lower(band) : 'wifi',
      band, protocol: clientStandard(c),
      detailText: detailParts.join(' · '),
    };
  }

  if (isWired(c)) {
    const ports = resolvePortMap(ov);
    const rawLbl = String(c.port_label || '').trim();
    const rawIf = String(c.interface || c.iface || '').trim();
    const cleanLbl = rawLbl && lower(rawLbl) !== 'br-lan' ? rawLbl : '';
    const cleanIf = rawIf && lower(rawIf) !== 'br-lan' ? rawIf : '';
    const portKey = lower(cleanIf || cleanLbl);
    const portObj = portKey ? ports[portKey] : null;
    const spd = +(c.speed_mbps || c.link_speed_mbps || c.speed || (portObj?.up ? portObj.speed : 0) || 0);
    const spdTag = fmtSpeedTag(spd);
    const isMeshEth = Boolean(c.via_mesh || lower(c.connection) === 'mesh_eth' || portKey === 'mesh-eth');
    let dispPort = '有线网口';
    if (isMeshEth) {
      dispPort = cleanLbl && lower(cleanLbl) !== 'mesh-eth' ? `Mesh ${cleanLbl.toUpperCase()}` : 'Mesh 有线';
    } else if (/^lan[1-5]$/i.test(portKey)) {
      dispPort = portKey.toUpperCase();
    } else if (/^fttr/i.test(portKey)) {
      dispPort = 'FTTR 光口';
    } else if (cleanLbl) {
      dispPort = cleanLbl;
    }
    const detailParts = [
      portObj?.duplex === 'full' ? '全双工' : portObj?.duplex === 'half' ? '半双工' : '',
      c.via_mesh && c.mesh_node ? `节点 ${c.mesh_node}` : '',
    ].filter(Boolean);
    return {
      pillText: spdTag ? `${dispPort} · ${spdTag}` : dispPort,
      pillClass: 'band-pill is-wired',
      variant: 'wired',
      detailText: detailParts.join(' · '),
    };
  }

  return { pillText: '待识别', pillClass: 'badge badge-muted', variant: 'unknown', detailText: '' };
}
