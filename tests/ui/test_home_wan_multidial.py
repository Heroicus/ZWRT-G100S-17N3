# SPDX-License-Identifier: GPL-2.0-only
"""Regression guard for the homepage WAN selector after enabling multidial.

luci.zte-pon creates network.mdialN (L3 device pppoe-mdialN) and disables the
original network.wan.auto=0.  The homepage rpc_read_wan() must therefore know
about the multidial devices instead of only ranking pppoe-wan/pon.*/pon/eth0,
otherwise the overview reports the underlying pon VLAN as the WAN and shows
stale cumulative traffic.
"""
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[2]
HOME_NETWORK = REPO / "package/zte/zte-pon-tools/rpcd/home_network.inc"
MULTIDIAL_RPCD = REPO / "package/zte/luci-app-zte-pon/root/usr/libexec/rpcd/luci.zte-pon"


def rpc_read_wan_body():
    text = HOME_NETWORK.read_text(encoding="utf-8")
    start = text.index("static void rpc_read_wan(")
    end = text.index("\n}\n", start) + 3
    return text[start:end]


class HomeWanMultidial(unittest.TestCase):
    def test_multidial_generates_mdial_and_pppoe_mdial_devices(self):
        rpcd = MULTIDIAL_RPCD.read_text(encoding="utf-8")
        self.assertIn('iface="mdial$i"', rpcd)
        self.assertIn('l3="pppoe-$iface"', rpcd)
        # The original WAN is only suspended, not deleted, on enable.
        self.assertIn("md_set_opt network.wan.auto='0'", rpcd)

    def test_home_wan_selector_understands_multidial_interfaces(self):
        body = rpc_read_wan_body()
        self.assertRegex(
            body,
            r"mdial",
            "rpc_read_wan() does not reference mdial/pppoe-mdial devices; "
            "enabling multidial makes the homepage select pon/pon.* instead",
        )

    def test_home_wan_selector_keeps_existing_single_dial_support(self):
        body = rpc_read_wan_body()
        for needle in ("pppoe-wan", '"pon."', '"pon"', '"eth0"'):
            with self.subTest(interface=needle):
                self.assertIn(needle, body)


if __name__ == "__main__":
    unittest.main()
