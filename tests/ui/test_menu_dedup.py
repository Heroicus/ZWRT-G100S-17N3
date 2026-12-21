# SPDX-License-Identifier: GPL-2.0-only
"""Menu de-duplication regression checks for the 3.1.0 theme/menu cleanup.

The single-entry policy is:
- custom pages own their navigation path (admin/zwrt-home, admin/ont/*),
- overlapping stock LuCI/iStoreOS entries stay routable but hidden from the
  sidebar and quick search by luci-theme-zwrt/menu-zwrt.js,
- the stock ttyd menu descriptor is removed at build time so only the
  base-files zwrt-ttyd.json registers admin/services/ttyd.
"""
import json
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[2]
ZTE = REPO / "package/zte"
BASE = REPO / "target/linux/zte/zx279133/base-files"
THEME_MENU = ZTE / "luci-theme-zwrt/htdocs/luci-static/resources/menu-zwrt.js"
VERIFY = REPO / "tools/g100s-17n3/verify-dual-images.py"
PREPARE_TTYD = REPO / "tools/g100s-17n3/prepare-ttyd.sh"


def menu_documents():
    paths = list(ZTE.rglob("root/usr/share/luci/menu.d/*.json"))
    paths += list(BASE.rglob("usr/share/luci/menu.d/*.json"))
    return paths


def menu_nodes():
    nodes = {}
    for path in sorted(menu_documents()):
        data = json.loads(path.read_text(encoding="utf-8"))
        for route, node in data.items():
            nodes.setdefault(route, []).append((path.relative_to(REPO).as_posix(), node))
    return nodes


class MenuDedup(unittest.TestCase):
    def test_admin_ont_parent_is_defined_exactly_once(self):
        nodes = menu_nodes()
        self.assertEqual(len(nodes.get("admin/ont", [])), 1,
                         "admin/ont parent must be defined once across all menu descriptors: %r"
                         % (nodes.get("admin/ont", []),))
        for child in ("config", "multidial", "npu", "olt", "roam", "mesh", "diagnostics"):
            route = "admin/ont/" + child
            self.assertEqual(len(nodes.get(route, [])), 1, route + " must have exactly one menu node")

    def test_custom_pages_are_unique_entries(self):
        nodes = menu_nodes()
        for route in ("admin/zwrt-home", "admin/status/apps", "admin/network/zte-iptv"):
            self.assertEqual(len(nodes.get(route, [])), 1, route + " must have exactly one menu node")
        # Hidden stock duplicates must not also be re-declared by our packages.
        # admin/network/network and admin/network/diagnostics stay visible stock entries.
        for hidden in ("admin/status/overview", "admin/network/usteer"):
            self.assertNotIn(hidden, nodes, "hidden stock route must not be declared by zte packages")

    def test_theme_hides_overlapping_stock_entries_in_sidebar_and_search(self):
        import re
        text = THEME_MENU.read_text(encoding="utf-8")
        match = re.search(r"var HIDDEN_MENU_PATHS\s*=\s*\{(.*?)\};", text, re.S)
        self.assertIsNotNone(match, "HIDDEN_MENU_PATHS object must exist")
        hidden_paths = set(re.findall(r"'([^']+)'\s*:\s*true", match.group(1)))
        self.assertEqual(hidden_paths, {"admin/status/overview", "admin/network/usteer"},
                         "only the duplicate overview and usteer entries may be hidden")
        # iStoreOS-only interface and network-diagnostics entries must stay visible.
        self.assertNotIn("admin/network/network", hidden_paths)
        self.assertNotIn("admin/network/diagnostics", hidden_paths)
        self.assertIn("function isHiddenMenuPath(parts)", text)
        # applied for top-level items, sub-items and quick search results
        self.assertGreaterEqual(text.count("isHiddenMenuPath("), 4,
                                "isHiddenMenuPath must be used by sidebar, submenu and search")
        self.assertIn("if (!subList.children.length)", text,
                      "empty top-level groups left after hiding must be omitted")

    def test_ttyd_has_one_menu_registration(self):
        nodes = menu_nodes()
        for route in ("admin/services/ttyd", "admin/services/ttyd/ttyd", "admin/services/ttyd/config"):
            owners = [src for src, _ in nodes.get(route, [])]
            self.assertEqual(len(owners), 1, route + " must be defined once: %r" % owners)
            self.assertTrue(owners[0].endswith("target/linux/zte/zx279133/base-files/usr/share/luci/menu.d/zwrt-ttyd.json"),
                            route + " must come from base-files zwrt-ttyd.json")
        ttyd = nodes["admin/services/ttyd/config"][0][1]
        self.assertEqual(ttyd["action"], {"type": "view", "path": "ttyd/zwrt-config"})

    def test_build_removes_and_verifies_absent_stock_ttyd_menu(self):
        prep = PREPARE_TTYD.read_text(encoding="utf-8")
        self.assertIn("luci-app-ttyd/root/usr/share/luci/menu.d/luci-app-ttyd.json", prep)
        self.assertIn('rm -f "$menu"', prep)
        verify = VERIFY.read_text(encoding="utf-8")
        self.assertNotIn('"usr/share/luci/menu.d/luci-app-ttyd.json",\n', verify)
        self.assertIn("Stock luci-app-ttyd menu registration must be removed", verify)
        self.assertIn("zwrt-ttyd.json", verify)

    def test_relay_verify_accepts_no_stock_ttyd_menu_and_rejects_it(self):
        # runpy executes only constants/function definitions (no image I/O at import time).
        import runpy
        verify = runpy.run_path(str(VERIFY))
        self.assertNotIn("usr/share/luci/menu.d/luci-app-ttyd.json", verify["WORLD_FILES"])
        # Keep a source-level contract too: the mock test in tests/release/test_dual.py
        # covers the positive/negative rootfs listing paths.

    def test_home_detail_modals_do_not_add_duplicate_navigation_entries(self):
        """Detail modals are read-only; every function has exactly one entry."""
        home = (ZTE / "luci-app-zte-home/htdocs/luci-static/resources/view/zte-home/index.js").read_text(encoding="utf-8")
        self.assertNotIn("appendJumpButton(", home)
        self.assertNotIn("appendRouteJump(", home)
        for label in ("打开硬件加速", "查看内存详情", "查看温度传感器", "查看处理器状态", "查看硬件状态"):
            self.assertNotIn(label, home)


if __name__ == "__main__":
    unittest.main()
