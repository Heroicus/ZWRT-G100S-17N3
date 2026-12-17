# SPDX-License-Identifier: GPL-2.0-only
import importlib.util
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE = ROOT / "package/zte/zte-rs/crates/zwrt-cockpit"
sys.path.insert(0, str(CRATE / "tools"))
spec = importlib.util.spec_from_file_location("stage_raw_site", CRATE / "tools/stage_static_cockpit.py")
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)


class RawSiteInventory(unittest.TestCase):
    def setUp(self):
        self.objects = {
            filename: (CRATE / "web" / filename).read_bytes()
            for _, _, filename, _ in stage.ASSET_SPECS
        }
        self.routes = {
            path: name for _, route, name, _ in stage.ASSET_SPECS
            for path in (route, *stage.ROUTE_ALIASES.get(name, ()))
        }

    def closure(self, *roots):
        return stage.resource_closure(roots, self.objects, self.routes)

    def test_modern_attested_startup_dependencies_do_not_preload_legacy(self):
        home = self.closure("/")
        core = self.closure(*stage.CORE_ENTRIES)
        legacy = self.closure("/xray")
        self.assertEqual(home, {self.routes[route] for route in stage.HOME_ROUTES})
        self.assertFalse(core & stage.LEGACY_ON_DEMAND)
        self.assertEqual(core | stage.LEGACY_ON_DEMAND, set(self.objects))
        self.assertLessEqual(sum(len(self.objects[name]) for name in home), 307200)
        self.assertLessEqual(sum(len(self.objects[name]) for name in core), 409600)
        self.assertTrue(stage.LEGACY_ON_DEMAND <= legacy)

    def test_actual_preload_or_import_into_modern_routes_cannot_be_excluded_by_label(self):
        self.objects["index.html"] += b'<link rel="preload" href="/app.js" as="script">'
        self.assertIn("app.js", self.closure("/"))
        self.objects["react-settings.js"] += b'import "/app.css";'
        self.assertIn("app.css", self.closure(*stage.CORE_ENTRIES))

    def test_worker_network_policy_covers_the_actual_home_resource_graph(self):
        source = self.objects["sw.js"].decode()
        declaration = re.search(r"const HOME_NETWORK_ONLY = new Set\(\[([^\]]*)\]\);", source)
        self.assertIsNotNone(declaration)
        explicit = set(re.findall(r"'(/[^']*)'", declaration[1]))
        self.assertEqual(explicit, stage.HOME_ROUTES | {"/"})
        self.assertEqual({self.routes[route] for route in explicit}, self.closure("/"))

    def test_standalone_login_is_an_exact_independent_route(self):
        self.assertEqual({self.routes[x] for x in ("/login", "/login/", "/login.html")}, {"login.html"})
        for unrelated in ("/login/child", "/api/v2/ferro-auth/login", "/cgi-bin/luci/admin/store"):
            self.assertNotIn(unrelated, self.routes)
        login = self.closure("/login")
        self.assertTrue({"login.html", "login.css", "react-login.js"} <= login)
        self.assertFalse(login & {"product.html", "react-settings.js", "transport.js"})
        self.assertFalse(self.closure("/") & {"login.html", "login.css", "react-login.js"})

    def test_first_visit_does_not_use_worker_install_to_fetch_any_assets(self):
        self.assertEqual(stage.dependencies("sw.js", self.objects["sw.js"]), set())
        self.objects["sw.js"] += b"self.addEventListener('install', (event) => fetch('/'));"
        with self.assertRaisesRegex(ValueError, "service worker"):
            self.closure("/")

    def test_automatic_remote_or_unowned_dependencies_are_rejected(self):
        for resource in (b"https://example.invalid/index.js", b"/api/v2/xray", b"/unowned.js"):
            with self.subTest(resource=resource):
                original = self.objects["index.html"]
                self.objects["index.html"] += b'<script src="' + resource + b'"></script>'
                with self.assertRaisesRegex(ValueError, "automatic browser resource"):
                    self.closure("/")
                self.objects["index.html"] = original


if __name__ == "__main__":
    unittest.main()
