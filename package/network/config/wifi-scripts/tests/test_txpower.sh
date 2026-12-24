#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Host test: the power limit of a radio on a shared wiphy is set on each of
# its interfaces before the interface has a channel, and only there.
#
#   UCODE=/path/to/ucode sh tests/test_txpower.sh
#
# Needs a host ucode with the fs module. nl80211, rtnl, ubus and uloop are
# replaced by modules that log the calls.

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPTS="${SCRIPTS:-$HERE/../files/usr/share/hostap}"
HOSTAP="${HOSTAP:-$HERE/../../../services/hostapd/files}"
UCODE="${UCODE:-ucode}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

mkdir -p "$T/class/ieee80211/phy0" "$T/run"
echo 0 > "$T/class/ieee80211/phy0/index"
echo 02:00:5e:00:53:00 > "$T/class/ieee80211/phy0/macaddress"
echo 00:00:00:00:00:00 > "$T/class/ieee80211/phy0/address_mask"

for f in "$SCRIPTS/common.uc" "$SCRIPTS/wdev.uc" "$HOSTAP/hostapd.uc" "$HOSTAP/wpa_supplicant.uc"; do
	sed -e "s|/sys/class/|$T/class/|g" -e "s|/var/run/|$T/run/|g" \
	    -e 's|"/usr/share/hostap/common.uc"|"common"|' "$f" > "$T/${f##*/}"
done

cat > "$T/nl80211.uc" <<'EOT'
import { mkdir, writefile, unlink, rmdir } from "fs";

const consts = proto({}, { });
for (let i, name in [ "CMD_DEL_INTERFACE", "CMD_GET_WIPHY", "CMD_GET_INTERFACE", "CMD_SET_INTERFACE",
		      "CMD_NEW_INTERFACE", "CMD_SET_POWER_SAVE", "CMD_SET_MESH_CONFIG", "CMD_SET_WIPHY",
		      "IFTYPE_AP", "IFTYPE_MESH_POINT", "IFTYPE_STATION", "IFTYPE_ADHOC", "IFTYPE_MONITOR",
		      "IFTYPE_AP_VLAN" ])
	consts["NL80211_" + name] = i + 1;

function request(cmd, flags, req) {
	let dir = `${global.netdir}/${req.dev ?? req.ifname}`;

	switch (cmd) {
	case consts.NL80211_CMD_GET_WIPHY:
		return { software_iftypes: { monitor: true } };
	case consts.NL80211_CMD_GET_INTERFACE:
		return [];
	case consts.NL80211_CMD_NEW_INTERFACE:
		mkdir(dir);
		writefile(dir + "/ifindex", "1");
		global.trace(`new ${req.ifname}`);
		break;
	case consts.NL80211_CMD_DEL_INTERFACE:
		if (unlink(dir + "/ifindex")) {
			rmdir(dir);
			global.trace(`del ${req.dev}`);
		}
		break;
	case consts.NL80211_CMD_SET_WIPHY:
		global.trace(`power ${req.dev} ${req.wiphy_tx_power_setting ? req.wiphy_tx_power_level : "auto"}`);
		break;
	}
}

function error() {}

export { consts as "const", request, error };
EOT
cat > "$T/rtnl.uc" <<'EOT'
const consts = { RTM_SETLINK: 1 };
function request(cmd, flags, req) {
	if (req.change)
		global.trace(`${req.flags ? "up" : "down"} ${req.dev}`);
}
export { consts as "const", request };
EOT
echo 'export function timer(ms, cb) { push(global.pending, cb); };' > "$T/uloop.uc"
cat > "$T/ubus.uc" <<'EOT'
return {
	guard: () => null,
	connect: () => ({
		publish: (name, obj) => { if (length(obj)) global.methods = obj; return { notify: () => null }; },
		call: () => null,
		disconnect: () => null,
		defer: (obj, method, arg, cb) => {
			if (cb)
				push(global.pending, cb);
			return { abort: () => null };
		},
	}),
};
EOT

mkdir "$T/class/net"
"$UCODE" -L "$T" "$HERE/test_txpower.uc" "$T"
