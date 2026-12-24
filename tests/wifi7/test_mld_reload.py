# SPDX-License-Identifier: GPL-2.0-only
"""Offline netifd/hostapd MLD contract. Use the real ucode VM, not a JS translation."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
WIFI = ROOT / "package/network/config/wifi-scripts"
SHARE = WIFI / "files-ucode/usr/share"
AP = ROOT / "package/network/services/hostapd/files/hostapd.uc"
SCHEMA = SHARE / "schema/wireless.wifi-iface.json"
UCODE = shutil.which("ucode")


class MldReload(unittest.TestCase):
    def test_radio_macaddr_schema(self):
        prop = json.loads(SCHEMA.read_text())["properties"]["radio_macaddr"]
        self.assertEqual((prop["type"], prop["items"]["type"]), ("array", "string"))
        self.assertNotIn("default", prop)

    @unittest.skipUnless(UCODE, "requires host ucode")
    def test_radio_macaddr_validation(self):
        wireless = (WIFI / "files/lib/netifd/wireless.uc").read_text()
        select = wireless[wireless.index("function mlo_vif_macaddr("):wireless.index("function update_config(")]
        validate = (SHARE / "ucode/wifi/validate.uc").read_text()
        body = validate[validate.index("function abort("):].replace("export function", "function")
        prog = """
let schemas = { iface: spec.properties };
let notices = [];
function log(msg) { push(notices, msg); }
""" + select + body + """
let devices = [ "radio0", "radio1" ];
let addresses = [ "02:00:00:00:00:01", "02:00:00:00:00:02" ];
for (let i, dev in devices) {
    let cfg = { radio_macaddr: addresses };
    mlo_vif_macaddr(cfg, devices, dev);
    validate("iface", cfg);
    assert(cfg.macaddr == addresses[i]);
}
assert(!length(notices));
validate("iface", { unrecognised_option: 1 });
assert(length(notices) == 1);
"""
        subprocess.run([UCODE, "-F", f"spec={SCHEMA}", "-e", prog], check=True)

    @unittest.skipUnless(UCODE, "requires host ucode")
    def test_remove_last_link_before_netdev(self):
        subprocess.run([UCODE, "-cdynlink=common,dynlink=fs", "-o", "/dev/null", AP], check=True)
        # Only imports and I/O are mocked. Enter via the registered ubus handlers.
        src = AP.read_text()
        prog = """
let events = [];
let api;
let libubus = {
    connect: () => ({
        publish: (name, methods) => { if (name == "hostapd") api = methods; }
    }),
    guard: () => {}
};
let hostapd = {
    data: {}, bss: {}, getpid: () => 1, printf: () => {}, udebug_set: () => {},
    remove_iface: (name) => push(events, "remove:" + name)
};
function phy_open(phy, radio) { return { phy, radio }; }
function open() { return null; }
function wdev_remove(name) { push(events, "delete:" + name); }
function wdev_set_radio_mask(name, mask) { push(events, "mask:" + mask); }
function init() {
""" + src[src.index("let ubus = libubus.connect"):] + """
}
let callbacks = init();
function setup() {
    events = [];
    hostapd.data.mld = { shared: {
        ifname: "shared", has_wdev: true, iface: { "phy0.0": true, "phy0.1": true }
    }};
    for (let r in [0, 1]) {
        let bss = [{ ifname: "shared", mld_ap: 1 }];
        hostapd.data.config["phy0." + r] = { phy: "phy0", radio_idx: r, bss, orig_bss: bss };
    }
    hostapd.data.pending_config["phy0.1"] = { abort: () => push(events, "abort") };
}
function down(r) { api.config_set.call({ args: { phy: "phy0", radio: r, config: "" } }); }
setup();
callbacks.bss_create("phy0.0", "shared");
callbacks.bss_create("phy0.1", "shared");
assert(!length(events));
callbacks.bss_create("phy0.1", "ordinary");
assert(join(",", events) == "mask:2");
events = [];
down(0);
assert(join(",", events) == "remove:phy0.0");
down(1);
assert(join(",", events) == "remove:phy0.0,abort,remove:phy0.1,delete:shared");
setup();
down(1);
down(0);
assert(join(",", events) == "abort,remove:phy0.1,remove:phy0.0,delete:shared");
setup();
hostapd.bss = { "phy0.0": { shared: true } };
api.mld_set.call({ args: { config: {} } });
assert(events[-1] == "delete:shared");
assert(index(events, "abort") >= 0 && index(events, "remove:phy0.1") > index(events, "abort"));
assert(index(events, "remove:phy0.0") >= 0);
"""
        subprocess.run([UCODE, "-e", prog], check=True)


if __name__ == "__main__":
    unittest.main()
