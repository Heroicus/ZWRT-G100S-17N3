# SPDX-License-Identifier: GPL-2.0-only
"""Guard the homepage connectivity verdict against PON-only false positives.

PON O5 means the fiber link is registered; it does not mean PPPoE/WAN is
online.  The verdict is now computed once in the backend (home.internet.*)
and the UI must consume it instead of re-deriving its own policy.
"""
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[2]
HOME_JS = REPO / "package/zte/luci-app-zte-home/htdocs/luci-static/resources/view/zte-home/index.js"
HOME_NET = REPO / "package/zte/zte-pon-tools/rpcd/home_network.inc"
HOME_RPC = REPO / "package/zte/zte-pon-tools/rpcd/home_rpc.inc"


class HomeConnectivityLogic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = HOME_JS.read_text(encoding="utf-8")
        cls.net = HOME_NET.read_text(encoding="utf-8")
        cls.rpc = HOME_RPC.read_text(encoding="utf-8")

    def test_backend_is_single_source_of_truth(self):
        self.assertIn("static bool rpc_pon_is_online(", self.net)
        self.assertIn('blobmsg_open_table(&g_rbuf, "internet")', self.rpc)
        for field in ('"up"', '"reason"', '"wan_known"', '"wan_up"', '"pon_online"'):
            self.assertIn(field, self.rpc)
        self.assertIn('bool wan_up = wan.up && wan.has_default;', self.rpc)
        self.assertIn('bool internet_up = wan_known ? wan_up : pon_online;', self.rpc)
        self.assertIn('internet_up ? "ok"', self.rpc)
        self.assertIn('"default_route"', self.rpc)
        self.assertIn('wan->has_default = c->has_default;', self.net)

    def test_ui_consumes_backend_verdict(self):
        self.assertIn("var netOk = typeof internet.up === 'boolean'", self.text)
        self.assertIn("? internet.up === true", self.text)
        self.assertIn("var internet = d.internet || {};", self.text)

    def test_ui_fallback_keeps_wan_authoritative(self):
        self.assertIn("var wanKnown = !!wan.ifname && typeof wan.up === 'boolean';", self.text)
        self.assertIn(": (wanKnown ? wan.up === true : ponOnline);", self.text)
        # The old PON-OR-WAN expression made a disconnected PPPoE session look online.
        self.assertNotIn("var netOk = ponOnline || wan.up === true;", self.text)
        self.assertNotIn("if (ponOnline || wan.up === true)", self.text)

    def test_header_distinguishes_broadband_down_from_pon_offline(self):
        self.assertIn("refs.statusText.textContent = '宽带未连接';", self.text)
        self.assertIn("refs.statusText.textContent = '光口离线';", self.text)

    def test_netOk_defined_once_and_reused(self):
        self.assertEqual(self.text.count("var netOk = "), 1)
        self.assertIn("if (netOk) {", self.text)
        self.assertNotIn('glanceNetVal', self.text)


if __name__ == "__main__":
    unittest.main()
