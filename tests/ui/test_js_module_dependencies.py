# SPDX-License-Identifier: GPL-2.0-only
"""Static LuCI module/ACL dependency checks.

These checks are deliberately host-only: they parse the shipped views and
rpcd ACL descriptors, so a missing 'require rpc'/'require fs' or an RPC method
without an ACL grant is caught before flashing a release image.
"""
import json
import re
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[2]
ZTE = REPO / "package/zte"
APPS = sorted(ZTE.glob("luci-app-zte-*")) + sorted(ZTE.glob("luci-theme-*"))

# LuCI modules whose conventional identifier is the last module path segment.
# 'view' is included because every view calls view.extend().
CHECKED_MODULES = ("rpc", "fs", "uci", "ui", "poll", "dom", "form", "baseclass", "view")
LOCAL_DECL = {
    name: re.compile(r"\b(?:var|let|const|function)\s+" + name + r"\b")
    for name in CHECKED_MODULES
}


def js_files():
    for app in APPS:
        htdocs = app / "htdocs"
        if htdocs.is_dir():
            for path in sorted(htdocs.rglob("*.js")):
                yield path


def requires(text):
    """Return (bound identifiers, module names) declared by LuCI 'require' lines."""
    bound = set()
    modules = set()
    for match in re.finditer(r"""^\s*'require\s+([^']+?)(?:\s+as\s+([A-Za-z_$][\w$]*))?'\s*;""", text, re.M):
        module, alias = match.group(1).strip(), match.group(2)
        modules.add(module)
        bound.add(alias or re.split(r"[./]", module)[-1])
    return bound, modules


class JsModuleDependencies(unittest.TestCase):
    def test_menu_view_paths_and_required_acls_exist(self):
        views = set()
        for app in APPS:
            view_root = app / "htdocs/luci-static/resources/view"
            if view_root.is_dir():
                for path in view_root.rglob("*.js"):
                    views.add(path.relative_to(view_root).with_suffix("").as_posix())

        acl_groups = set()
        for acl_path in sorted(ZTE.rglob("acl.d/*.json")):
            acl_groups.update(json.loads(acl_path.read_text(encoding="utf-8")).keys())

        missing = []
        menus = list(ZTE.rglob("menu.d/*.json"))
        self.assertTrue(menus, "no LuCI menu descriptors found")
        for menu_path in menus:
            data = json.loads(menu_path.read_text(encoding="utf-8"))
            for route, node in data.items():
                action = node.get("action", {})
                if action.get("type") == "view":
                    view = action.get("path", "")
                    if view not in views:
                        missing.append(f"{menu_path.relative_to(REPO)}: {route} -> missing view {view}")
                for group in node.get("depends", {}).get("acl", []) or []:
                    if group not in acl_groups:
                        missing.append(f"{menu_path.relative_to(REPO)}: {route} -> missing ACL {group}")
        self.assertEqual(missing, [])

    def test_every_used_luci_module_is_required(self):
        bad = []
        files = list(js_files())
        self.assertTrue(files, "no LuCI JavaScript files found")
        for path in files:
            text = path.read_text(encoding="utf-8")
            bound, _ = requires(text)
            for name in CHECKED_MODULES:
                # `name.` is how every LuCI module API is called (rpc.declare,
                # fs.exec, ui.addNotification, ...). Bare global E()/L are not
                # checked here because LuCI intentionally provides them.
                if not re.search(r"\b" + name + r"\s*\.", text):
                    continue
                if name in bound:
                    continue
                # A page may shadow a module name with a local variable (e.g.
                # status.js computes a local `fs` from api.fttrState()); that
                # is not a missing require.
                if LOCAL_DECL[name].search(text):
                    continue
                bad.append(f"{path.relative_to(REPO)}: uses {name}.* without 'require {name}'")
        self.assertEqual(bad, [])

    def test_every_view_declares_view_module(self):
        bad = []
        for path in js_files():
            if "/resources/view/" not in path.as_posix():
                continue
            text = path.read_text(encoding="utf-8")
            bound, modules = requires(text)
            if "view" not in modules or "view" not in bound:
                bad.append(str(path.relative_to(REPO)))
            if "return view.extend(" not in text:
                bad.append(str(path.relative_to(REPO)) + ": does not return view.extend()")
        self.assertEqual(bad, [])

    def test_declared_rpc_methods_are_granted_by_acl(self):
        grants = {}
        for acl_path in sorted(ZTE.rglob("acl.d/*.json")):
            data = json.loads(acl_path.read_text(encoding="utf-8"))
            for group in data.values():
                for section in ("read", "write"):
                    for obj, methods in (group.get(section, {}).get("ubus", {}) or {}).items():
                        grants.setdefault(obj, set()).update(methods)

        calls = []
        for path in js_files():
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r"rpc\.declare\(\s*\{(.*?)\}\s*\)", text, re.S):
                body = match.group(1)
                obj = re.search(r"object\s*:\s*['\"]([^'\"]+)['\"]", body)
                method = re.search(r"method\s*:\s*['\"]([^'\"]+)['\"]", body)
                if obj and method:
                    calls.append((path.relative_to(REPO), obj.group(1), method.group(1)))

        self.assertTrue(calls, "no rpc.declare() calls found")
        missing = []
        for path, obj, method in calls:
            if obj in ("uci", "luci-rpc", "luci", "file", "session"):
                # These generic objects are granted by LuCI base ACLs or by
                # multiple app ACLs; only require that some shipped ACL names
                # the method so a new dependency cannot silently rely on root.
                pass
            if method not in grants.get(obj, set()):
                missing.append(f"{path}: {obj}.{method}")
        self.assertEqual(sorted(set(missing)), [])


if __name__ == "__main__":
    unittest.main()
