// SPDX-License-Identifier: GPL-2.0-only
// Display fallback for boards using a physical LAN port (e.g. 2.5G LAN1) as WAN while PON is off.
// The backend overview probe may only track PON / legacy WAN names, so derive live WAN state
// from /api/v2/wan/lines when home.wan points at the internal conduit (eth0) or is unknown.

export function applyWanFallback(ov, wanLines) {
  const home = ov?.home;
  if (!home) return ov;
  const internet = home.internet || {};
  if (internet.up) return ov;
  const lines = Array.isArray(wanLines?.lines) ? wanLines.lines : [];
  const line = lines.find((l) => l && l.up === true && l.device && l.link_up !== false && l.disabled !== true && !/^pon(\.|$)/i.test(String(l.device)));
  if (!line) return ov;
  const cur = String(home.wan?.ifname || '');
  if (cur && cur !== 'eth0') return ov;
  return {
    ...ov,
    home: {
      ...home,
      wan: { ...(home.wan || {}), ifname: String(line.device), up: true, default_route: true },
      internet: { ...internet, up: true, reason: 'ok', wan_known: true, wan_up: true },
    },
  };
}
