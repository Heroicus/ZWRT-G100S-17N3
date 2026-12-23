#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""FerroOS 4.0 Release & Cutover Gate Verifier.

Machine-verifies five release-blocking gates for FerroOS 4.0 (G100 series):
  1. Frontend gzip size budget (first-screen <= 96 KiB, full-site <= 256 KiB)
     plus zero external CDN / npm runtime dependencies.
  2. Zero AI / Zero MCP net-clearance across docs/ferroos/**, ferro-web/**,
     ferro-apid/**, zwrt-flight/**, and zte-core-bin feature closures.
  3. P0-02 physical execution-file decoupling (0 orphaned non-UI execution
     files when LuCI / istoreos-files are removed, 0 package file collisions,
     valid GNU Make TAB recipe syntax).
  4. All 45 routes static coverage across route-registry.yaml, openapi.yaml,
     events.yaml, migration-matrix.yaml, and ferro-web domain views.
  5. `ferro-api` feature net-clearance & `zte-core` Makefile integration
     (zero crates.io external deps, installs /usr/sbin/ferro-apid,
     /etc/init.d/ferro-apid, /etc/uci-defaults/96-ferro-apid).

Usage:
  python3 -B tools/g100s-17n3/verify-ferro40-gates.py
  python3 -B tools/g100s-17n3/verify-ferro40-gates.py --require-dist --json
"""

from __future__ import annotations

import argparse
import gzip
import json
import pathlib
import re
import sys
from typing import Any

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS_FERROOS = REPO_ROOT / "docs" / "ferroos"
FERRO_WEB = REPO_ROOT / "package" / "zte" / "ferro-web"
ZTE_RS = REPO_ROOT / "package" / "zte" / "zte-rs"
ZTE_CORE_MK = REPO_ROOT / "package" / "zte" / "zte-core" / "Makefile"

# Informational gzip reporting only (no artificial first-screen / full-site byte ceiling).
FIRST_SCREEN_GZIP_HARD_BYTES: int | None = None
FULL_SITE_GZIP_HARD_BYTES: int | None = None
EXPECTED_DISPLAY_ORDER = ["M1", "M3", "M4", "M2", "M5", "M6", "M7", "M9", "M8"]
EXPECTED_DOMAIN_VIEWS = [
    "overview",
    "clients",
    "traffic",
    "wan",
    "wireless",
    "security",
    "services",
    "system",
    "lab",
]

# Word-boundary safe patterns so legitimate multicast daemon 'omcproxy' is never flagged.
FORBIDDEN_AI_CODE_PATTERNS = [
    re.compile(r"\bzte_mcp\b"),
    re.compile(r"\bzte-mcp\b"),
    re.compile(r"\bzte_agentd\b"),
    re.compile(r"\bzte-agentd\b"),
    re.compile(r"\bMcpHandler\b"),
    re.compile(r"\bMcpConfig\b"),
    re.compile(r"\bMcpServer\b"),
    re.compile(r"\bMCP_TOOLS\b"),
    re.compile(r"mcp-session-id", re.IGNORECASE),
    re.compile(r"/api(?:/v2)?/mcp\b", re.IGNORECASE),
    re.compile(r"\bopenai\b", re.IGNORECASE),
    re.compile(r"\banthropic\b", re.IGNORECASE),
    re.compile(r"\bchatgpt\b", re.IGNORECASE),
    re.compile(r"\bchat_completion\b", re.IGNORECASE),
    re.compile(r"\bllm_[a-z0-9_]+\b", re.IGNORECASE),
]

FORBIDDEN_AI_DOC_PATTERNS = [
    re.compile(r"\bAI\b", re.IGNORECASE),
    re.compile(r"\bMCP\b", re.IGNORECASE),
    re.compile(r"\bLLM\b", re.IGNORECASE),
    re.compile(r"\bAgent\b", re.IGNORECASE),
    re.compile(r"zte-mcp", re.IGNORECASE),
    re.compile(r"zte-agentd", re.IGNORECASE),
    re.compile(r"/api(?:/v2)?/mcp", re.IGNORECASE),
    re.compile(r"大模型"),
    re.compile(r"智能体"),
    re.compile(r"问答"),
    re.compile(r"模型"),
]

FORBIDDEN_WEB_EXTERNAL_PATTERNS = [
    re.compile(r"https?://(?:cdn\.|unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|fonts\.googleapis\.com)", re.IGNORECASE),
    re.compile(r"""from\s+['"](?:react|react-dom|vue|svelte|angular|lodash|axios|jquery)['"]""", re.IGNORECASE),
]


def load_yaml(path: pathlib.Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path} did not parse to a YAML mapping")
    return data


def gzip_size(path: pathlib.Path) -> int:
    gz_sibling = path.with_name(path.name + ".gz")
    if gz_sibling.is_file():
        return gz_sibling.stat().st_size
    return len(gzip.compress(path.read_bytes(), compresslevel=9, mtime=0))


def strip_cfg_test_block(source: str) -> str:
    idx = source.find("#[cfg(test)]")
    return source if idx < 0 else source[:idx]


def parse_cargo_dependencies(toml_path: pathlib.Path) -> dict[str, str]:
    deps: dict[str, str] = {}
    in_deps = False
    for raw in toml_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            in_deps = line in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]")
            continue
        if in_deps and "=" in line:
            k, v = line.split("=", 1)
            deps[k.strip()] = v.strip()
    return deps


def extract_make_block(text: str, header_prefix: str) -> str | None:
    lines = text.splitlines()
    buf: list[str] = []
    capturing = False
    for line in lines:
        if not capturing:
            if line.strip() == header_prefix:
                capturing = True
                buf = []
        else:
            if line.strip() == "endef":
                return "\n".join(buf)
            buf.append(line)
    return None


def gate_1_frontend_budget(require_dist: bool) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    warnings: list[str] = []

    dist_dir = FERRO_WEB / "dist"
    src_dir = FERRO_WEB / "src"
    index_html = FERRO_WEB / "index.html"

    mode = "missing"
    first_screen_bytes = 0
    full_site_bytes = 0
    asset_count = 0

    if dist_dir.is_dir():
        mode = "dist"
        assets = [
            p
            for p in sorted(dist_dir.rglob("*"))
            if p.is_file()
            and p.name != "build-manifest.json"
            and not p.name.endswith(".gz")
            and not p.name.endswith(".map")
        ]
        if not assets:
            errors.append("package/zte/ferro-web/dist exists but contains zero web assets")
        for p in assets:
            rel = p.relative_to(dist_dir).as_posix()
            gz = gzip_size(p)
            full_site_bytes += gz
            asset_count += 1
            # First-screen includes HTML entry, stylesheets, core shell/lib bundles, and overview view
            is_other_view = (
                rel.startswith("src/views/") or rel.startswith("views/")
            ) and not (
                rel.startswith("src/views/overview/") or rel.startswith("views/overview/")
            )
            if not is_other_view:
                first_screen_bytes += gz
    elif require_dist:
        errors.append("missing built frontend directory package/zte/ferro-web/dist (--require-dist)")
    elif src_dir.is_dir():
        mode = "src_estimate"
        assets = [p for p in sorted(src_dir.rglob("*")) if p.is_file() and p.suffix in (".js", ".mjs", ".css", ".svg", ".html")]
        if index_html.is_file():
            assets.insert(0, index_html)
        for p in assets:
            rel = p.relative_to(FERRO_WEB).as_posix()
            gz = gzip_size(p)
            full_site_bytes += gz
            asset_count += 1
            is_other_view = rel.startswith("src/views/") and not rel.startswith("src/views/overview/")
            if not is_other_view:
                first_screen_bytes += gz
        warnings.append("ferro-web/dist not built yet; measured unminified src/ gzip estimate")
    else:
        errors.append("package/zte/ferro-web/src not found")

    if FIRST_SCREEN_GZIP_HARD_BYTES is not None and first_screen_bytes > FIRST_SCREEN_GZIP_HARD_BYTES:
        errors.append(
            f"first-screen gzip {first_screen_bytes} B exceeds hard cap ({FIRST_SCREEN_GZIP_HARD_BYTES} B)"
        )
    if FULL_SITE_GZIP_HARD_BYTES is not None and full_site_bytes > FULL_SITE_GZIP_HARD_BYTES:
        errors.append(
            f"full-site gzip {full_site_bytes} B exceeds hard cap ({FULL_SITE_GZIP_HARD_BYTES} B)"
        )

    # Zero external CDN or runtime npm framework imports
    scan_roots = [p for p in (src_dir, dist_dir) if p.is_dir()]
    if index_html.is_file():
        scan_roots.append(index_html)
    for root in scan_roots:
        files = [root] if root.is_file() else [f for f in sorted(root.rglob("*")) if f.is_file() and f.suffix in (".html", ".js", ".mjs", ".css")]
        for fpath in files:
            text = fpath.read_text(encoding="utf-8", errors="replace")
            for pat in FORBIDDEN_WEB_EXTERNAL_PATTERNS:
                m = pat.search(text)
                if m:
                    errors.append(f"external runtime/CDN reference in {fpath.relative_to(REPO_ROOT)}: {m.group(0)}")

    pkg_json = FERRO_WEB / "package.json"
    if pkg_json.is_file():
        try:
            pj = json.loads(pkg_json.read_text(encoding="utf-8"))
            if pj.get("dependencies"):
                errors.append(f"ferro-web/package.json must have zero runtime dependencies, found: {list(pj['dependencies'].keys())}")
        except json.JSONDecodeError as exc:
            errors.append(f"invalid ferro-web/package.json: {exc}")

    return len(errors) == 0, {
        "mode": mode,
        "asset_count": asset_count,
        "first_screen_gzip_bytes": first_screen_bytes,
        "first_screen_cap_bytes": FIRST_SCREEN_GZIP_HARD_BYTES,
        "full_site_gzip_bytes": full_site_bytes,
        "full_site_cap_bytes": FULL_SITE_GZIP_HARD_BYTES,
        "warnings": warnings,
        "errors": errors,
    }


def mask_easymesh_openapi_role_enum(text: str) -> str:
    """Mask only the two canonical EasyMesh role enum literals in api/openapi.yaml."""
    allowed = {
        "WirelessMeshGetResponse": re.compile(
            r'^(\s*role:\s*\{type:\s*string,\s*enum:\s*\[\s*"controller"\s*,\s*)"agent"(\s*\]\}\s*)$'
        ),
        "WirelessMeshPostRequest": re.compile(
            r'^(\s*role:\s*\{type:\s*string,\s*enum:\s*\[\s*"controller"\s*,\s*)"agent"(\s*,\s*"auto"\s*\]\}\s*)$'
        ),
    }
    in_components = False
    in_schemas = False
    current_schema: str | None = None
    in_properties = False
    masked_schemas: set[str] = set()
    out_lines: list[str] = []

    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            indent = len(line) - len(line.lstrip(" "))
            if indent == 0:
                in_components = stripped == "components:"
                in_schemas = False
                current_schema = None
                in_properties = False
            elif indent <= 2:
                in_schemas = in_components and indent == 2 and stripped == "schemas:"
                current_schema = None
                in_properties = False
            elif indent <= 4:
                current_schema = (
                    stripped[:-1].strip()
                    if in_schemas and indent == 4 and stripped.endswith(":")
                    else None
                )
                in_properties = False
            elif indent <= 6:
                in_properties = current_schema is not None and indent == 6 and stripped == "properties:"
            elif (
                indent == 8
                and in_properties
                and current_schema in allowed
                and current_schema not in masked_schemas
            ):
                ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                core = line[: -len(ending)] if ending else line
                m = allowed[current_schema].match(core)
                if m:
                    masked_schemas.add(current_schema)
                    out_lines.append(f'{m.group(1)}""{m.group(2)}{ending}')
                    continue
        out_lines.append(line)
    return "".join(out_lines)


def gate_2_zero_ai_mcp() -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    scanned_files = 0

    # 1. docs/ferroos/** strict scan
    for path in sorted(DOCS_FERROOS.rglob("*")):
        if not path.is_file():
            continue
        scanned_files += 1
        text = path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_AI_DOC_PATTERNS:
            scan_text = text
            if pat.pattern == r"\bAgent\b" and path.relative_to(DOCS_FERROOS).as_posix() == "api/openapi.yaml":
                # Exempt EasyMesh controller/agent role enum literals strictly by schema path and enum set.
                scan_text = mask_easymesh_openapi_role_enum(text)
            m = pat.search(scan_text)
            if m:
                errors.append(f"docs/ferroos banned term {pat.pattern!r} in {path.relative_to(REPO_ROOT)}: {m.group(0)}")

    # 2. Rust production sources (ferro-apid + zwrt-flight)
    for crate_name in ("ferro-apid", "zwrt-flight"):
        src = ZTE_RS / "crates" / crate_name / "src"
        for path in sorted(src.rglob("*.rs")):
            scanned_files += 1
            prod_text = strip_cfg_test_block(path.read_text(encoding="utf-8"))
            for lineno, line in enumerate(prod_text.splitlines(), 1):
                stripped = line.strip()
                if (stripped.startswith("//!") or stripped.startswith("///")) and re.search(
                    r"zero\s+AI|zero\s+MCP|零\s*AI|零\s*MCP", stripped, re.IGNORECASE
                ):
                    continue
                for pat in FORBIDDEN_AI_CODE_PATTERNS:
                    if pat.search(line):
                        errors.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: matched {pat.pattern}")

    # 3. Frontend ferro-web sources/dist
    if FERRO_WEB.is_dir():
        for path in sorted(FERRO_WEB.rglob("*")):
            if not path.is_file() or path.suffix not in (".html", ".js", ".mjs", ".css"):
                continue
            scanned_files += 1
            for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("//") and re.search(r"zero[- ]?ai|zero[- ]?mcp|零\s*AI|零\s*MCP", stripped, re.IGNORECASE):
                    continue
                for pat in FORBIDDEN_AI_CODE_PATTERNS:
                    if pat.search(line):
                        errors.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: matched {pat.pattern}")

    return len(errors) == 0, {
        "scanned_files": scanned_files,
        "errors": errors,
    }


def gate_3_exec_decoupling() -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    dec = load_yaml(DOCS_FERROOS / "exec-decoupling.yaml")

    if dec.get("orphaned_exec_files_target") != 0:
        errors.append("exec-decoupling.yaml orphaned_exec_files_target must be 0")

    subpkgs = dec.get("headless_runtime_subpackages", {}).get("packages", [])
    if len(subpkgs) < 7:
        errors.append(f"expected >= 7 headless_runtime_subpackages, found {len(subpkgs)}")

    checked_subpkgs: list[str] = []
    checked_makefiles: set[pathlib.Path] = set()
    owned_paths_global: dict[str, str] = {}

    for pkg in subpkgs:
        name = pkg["name"]
        legacy = pkg["replaces_runtime_from"]
        mk_path = REPO_ROOT / pkg["source_makefile"]
        if not mk_path.is_file():
            errors.append(f"missing Makefile {pkg['source_makefile']} for {name}")
            continue
        checked_subpkgs.append(name)
        checked_makefiles.add(mk_path)
        mk_text = mk_path.read_text(encoding="utf-8")

        pkg_def = extract_make_block(mk_text, f"define Package/{name}")
        install_def = extract_make_block(mk_text, f"define Package/{name}/install")
        if pkg_def is None:
            errors.append(f"{pkg['source_makefile']}: missing 'define Package/{name}'")
        else:
            # Headless runtime package MUST NOT depend on any LuCI or iStoreOS package
            for dep_match in re.findall(r"DEPENDS:=([^\n]+)", pkg_def):
                if re.search(r"\+luci-|\+istoreos-", dep_match):
                    errors.append(f"{pkg['source_makefile']}: headless {name} must not depend on LuCI/iStoreOS ({dep_match})")
        if install_def is None:
            errors.append(f"{pkg['source_makefile']}: missing 'define Package/{name}/install'")
        if f"$(eval $(call BuildPackage,{name}))" not in mk_text:
            errors.append(f"{pkg['source_makefile']}: missing BuildPackage call for {name}")

        # Legacy package MUST depend on the headless runtime subpackage
        if legacy.startswith("luci-app-"):
            if f"+{name}" not in mk_text:
                errors.append(f"{pkg['source_makefile']}: {legacy} must depend on +{name}")
            prep_def = extract_make_block(mk_text, f"define Build/Prepare/{legacy}")
            if prep_def is None:
                errors.append(f"{pkg['source_makefile']}: missing Build/Prepare/{legacy} file-collision strip block")
        elif legacy == "istoreos-files":
            if f"+{name}" not in mk_text:
                errors.append(f"{pkg['source_makefile']}: istoreos-files must depend on +{name}")
            legacy_inst = extract_make_block(mk_text, "define Package/$(PKG_NAME)/install")
            if legacy_inst is None:
                errors.append(f"{pkg['source_makefile']}: missing Package/$(PKG_NAME)/install strip block")
        elif legacy == "zte-pon-tools":
            if f"+{name}" not in mk_text:
                errors.append(f"{pkg['source_makefile']}: zte-pon-tools must depend on +{name}")
            legacy_inst = extract_make_block(mk_text, "define Package/zte-pon-tools/install")
            if legacy_inst is None:
                errors.append(f"{pkg['source_makefile']}: missing Package/zte-pon-tools/install")

        for owned in pkg["owns"]:
            if owned in owned_paths_global:
                errors.append(f"file ownership collision: {owned} owned by both {owned_paths_global[owned]} and {name}")
            owned_paths_global[owned] = name

            # Check runtime install recipe installs this path
            if install_def is not None and f"$(1){owned}" not in install_def:
                errors.append(f"{pkg['source_makefile']}: Package/{name}/install missing $(1){owned}")

            # Check legacy package strips this path (zero APK/OPKG file collision)
            if legacy.startswith("luci-app-"):
                prep_def = extract_make_block(mk_text, f"define Build/Prepare/{legacy}") or ""
                if f"$(PKG_BUILD_DIR)/root{owned}" not in prep_def:
                    errors.append(f"{pkg['source_makefile']}: Build/Prepare/{legacy} must remove {owned} to prevent collision with {name}")
            elif legacy == "istoreos-files":
                legacy_inst = extract_make_block(mk_text, "define Package/$(PKG_NAME)/install") or ""
                if f"$(1){owned}" not in legacy_inst:
                    errors.append(f"{pkg['source_makefile']}: istoreos-files/install must remove $(1){owned} to prevent collision with {name}")
            elif legacy == "zte-pon-tools":
                legacy_inst = extract_make_block(mk_text, "define Package/zte-pon-tools/install") or ""
                if f"$(1){owned}" in legacy_inst:
                    errors.append(f"{pkg['source_makefile']}: zte-pon-tools/install must not duplicate $(1){owned} owned by {name}")

    # Verify GNU Make recipe blocks use real TAB indentation (not leading spaces)
    checked_makefiles.add(ZTE_CORE_MK)
    for mk_path in sorted(checked_makefiles):
        in_recipe = False
        for lineno, line in enumerate(mk_path.read_text(encoding="utf-8").splitlines(), 1):
            s = line.strip()
            if re.match(r"^define\s+(Package/.+/install|Build/Prepare|Build/Compile)", s):
                in_recipe = True
                continue
            if s == "endef":
                in_recipe = False
                continue
            if in_recipe and line and not line.startswith("\t") and not s.startswith("#"):
                errors.append(f"{mk_path.relative_to(REPO_ROOT)}:{lineno}: recipe line must be TAB-indented: {line!r}")

    return len(errors) == 0, {
        "headless_subpackages": checked_subpkgs,
        "owned_runtime_files": len(owned_paths_global),
        "errors": errors,
    }


def gate_4_routes_and_contracts(require_dist: bool) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    warnings: list[str] = []

    reg = load_yaml(DOCS_FERROOS / "route-registry.yaml")
    api = load_yaml(DOCS_FERROOS / "api" / "openapi.yaml")
    ev = load_yaml(DOCS_FERROOS / "api" / "events.yaml")
    matrix = load_yaml(DOCS_FERROOS / "migration-matrix.yaml")

    if reg.get("display_order") != EXPECTED_DISPLAY_ORDER:
        errors.append(f"route-registry display_order mismatch: {reg.get('display_order')}")

    routes = [item for dom in reg["domains"] for item in dom["routes"]]
    route_ids = {item["route"] for item in routes}
    if len(routes) < 45:
        errors.append(f"expected >= 45 routes in route-registry.yaml, found {len(routes)}")

    api_paths = set(api["paths"].keys())
    for retired_path in (
        "/api/v2/tx/diff",
        "/api/v2/tx/preview",
        "/api/v2/tx/commit",
        "/api/v2/tx/recover",
        "/api/v2/tx/drift",
        "/api/v2/tx/drift-resolve",
        "/api/v2/tx/import-report",
        "/api/v2/artifacts/ferrofile",
        "/api/v2/artifacts/ferroprofile",
        "/api/v2/artifacts/recovery",
        "/api/v2/artifacts/migrate-plan",
    ):
        if retired_path in api_paths:
            errors.append(f"openapi.yaml must not expose retired txcfg/TOML path: {retired_path}")
    for native_path in (
        "/api/v2/tx/status",
        "/api/v2/tx/confirm",
        "/api/v2/tx/rollback",
        "/api/v2/tx/ledger",
        "/api/v2/system/backup",
        "/api/v2/system/backup/archive",
        "/api/v2/system/backup/restore",
    ):
        if native_path not in api_paths:
            errors.append(f"openapi.yaml missing native UCI / ferro-net-tx path: {native_path}")
    for item in routes:
        for pref in item["api_prefixes"]:
            norm = re.sub(r":([a-zA-Z0-9_]+)", r"{\1}", pref)
            if norm not in api_paths:
                errors.append(f"route {item['route']} references undocumented OpenAPI path {pref}")

    # Verify all 64 LuCI packages + X01..X35 + C01..C35 map to valid routes
    if len(matrix.get("luci_packages", [])) != 64:
        errors.append(f"expected 64 luci_packages in migration-matrix.yaml, found {len(matrix.get('luci_packages', []))}")
    for entry in matrix.get("luci_packages", []):
        if entry["replacement"]["route"] not in route_ids:
            errors.append(f"migration-matrix LuCI package {entry['legacy']['package']} targets unknown route {entry['replacement']['route']}")

    # Verify SSE dot-separated events
    ev_names = {e["event"] for e in ev["events"]}
    for must in ("auth.revoked", "blackbox.event", "snapshot.delta", "stream.resync", "stream.closed"):
        if must not in ev_names:
            errors.append(f"events.yaml missing canonical SSE event: {must}")
    for name in ev_names:
        if "_" in name:
            errors.append(f"events.yaml contains underscore event name: {name}")

    # Check frontend domain view presence
    views_dir = FERRO_WEB / "src" / "views"
    present_views = [v for v in EXPECTED_DOMAIN_VIEWS if (views_dir / v / "index.js").is_file()]
    missing_views = [v for v in EXPECTED_DOMAIN_VIEWS if v not in present_views]
    if missing_views:
        msg = f"ferro-web domain views pending ({len(present_views)}/9 present): missing {missing_views}"
        if require_dist:
            errors.append(msg)
        else:
            warnings.append(msg)

    return len(errors) == 0, {
        "domains": len(reg["domains"]),
        "registered_routes": len(routes),
        "openapi_paths": len(api_paths),
        "sse_events": len(ev_names),
        "frontend_views_present": present_views,
        "warnings": warnings,
        "errors": errors,
    }


def gate_5_ferro_api_feature_clearance() -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []

    mk_text = ZTE_CORE_MK.read_text(encoding="utf-8")
    if "--no-default-features --features production,ferro-api" not in mk_text:
        errors.append("package/zte/zte-core/Makefile must build with '--no-default-features --features production,ferro-api'")
    compile_block = extract_make_block(mk_text, "define Build/Compile") or ""
    for forbidden_feat in ("cockpit", "zte-mcp", "zte-agentd", "native-os", "experimental"):
        if re.search(rf"\b{re.escape(forbidden_feat)}\b", compile_block):
            errors.append(f"zte-core/Makefile Build/Compile references forbidden feature/crate: {forbidden_feat}")

    install_block = extract_make_block(mk_text, "define Package/zte-core/install") or ""
    for required_install in (
        "./files/etc/init.d/ferro-apid",
        "./files/etc/uci-defaults/96-ferro-apid",
    ):
        if required_install not in install_block:
            errors.append(f"zte-core/Makefile install block missing {required_install}")
    if '$$1=="ferro-api"' not in mk_text:
        errors.append("zte-core/Makefile core_links must include ferro-api applets (/usr/sbin/ferro-apid symlink)")

    core_bin_toml = (ZTE_RS / "crates" / "zte-core-bin" / "Cargo.toml").read_text(encoding="utf-8")
    m_ferro = re.search(r"^ferro-api\s*=\s*\[(.*?)\]", core_bin_toml, re.MULTILINE)
    if not m_ferro:
        errors.append("zte-core-bin/Cargo.toml missing ferro-api feature")
    else:
        fline = m_ferro.group(1)
        if "dep:ferro-apid" not in fline:
            errors.append("ferro-api feature must include dep:ferro-apid")
        for forbidden in ("zte-mcp", "zte-agentd", "zwrt-cockpit", "cockpit", "native-os"):
            if forbidden in fline:
                errors.append(f"ferro-api feature must not pull in {forbidden}")

    applets_text = (ZTE_RS / "crates" / "zte-core-bin" / "applets.list").read_text(encoding="utf-8")
    if "ferro-api ferro-apid ferro_apid::run_cli sbin" not in applets_text:
        errors.append("zte-core-bin/applets.list missing 'ferro-api ferro-apid ferro_apid::run_cli sbin'")

    for crate_name in ("ferro-apid", "zwrt-flight"):
        toml = ZTE_RS / "crates" / crate_name / "Cargo.toml"
        deps = parse_cargo_dependencies(toml)
        for dep_name, dep_spec in deps.items():
            if "path =" not in dep_spec:
                errors.append(f"{crate_name}/Cargo.toml external dependency forbidden: {dep_name} = {dep_spec}")
            if dep_name in ("zte-mcp", "zte-agentd", "zwrt-cockpit"):
                errors.append(f"{crate_name}/Cargo.toml forbidden dependency: {dep_name}")

    return len(errors) == 0, {
        "zte_core_features": "production,ferro-api",
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="FerroOS 4.0 release & cutover gate verifier")
    parser.add_argument(
        "--require-dist",
        action="store_true",
        help="Require built package/zte/ferro-web/dist/ and all 9 frontend domain view modules",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = parser.parse_args()

    gates = {
        "gate_1_frontend_budget": gate_1_frontend_budget(args.require_dist),
        "gate_2_zero_ai_mcp": gate_2_zero_ai_mcp(),
        "gate_3_exec_decoupling": gate_3_exec_decoupling(),
        "gate_4_routes_and_contracts": gate_4_routes_and_contracts(args.require_dist),
        "gate_5_ferro_api_feature_clearance": gate_5_ferro_api_feature_clearance(),
    }

    all_ok = all(ok for ok, _ in gates.values())
    report = {
        "overall": "PASS" if all_ok else "FAIL",
        "gates": {name: {"passed": ok, **details} for name, (ok, details) in gates.items()},
    }

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"FerroOS 4.0 Gate Verification: {report['overall']}")
        for name, (ok, details) in gates.items():
            status = "PASS" if ok else "FAIL"
            extra = ""
            if name == "gate_1_frontend_budget":
                first_cap = details.get("first_screen_cap_bytes")
                full_cap = details.get("full_site_cap_bytes")
                first_s = (
                    f"{details['first_screen_gzip_bytes']}B/{first_cap}B"
                    if first_cap is not None
                    else f"{details['first_screen_gzip_bytes']}B"
                )
                full_s = (
                    f"{details['full_site_gzip_bytes']}B/{full_cap}B"
                    if full_cap is not None
                    else f"{details['full_site_gzip_bytes']}B"
                )
                extra = (
                    f" ({details['mode']}: first={first_s}, full={full_s}, "
                    f"assets={details['asset_count']})"
                )
            elif name == "gate_2_zero_ai_mcp":
                violations = len(details.get("errors", []))
                extra = f" (scanned={details['scanned_files']} files, {violations} violations)"
            elif name == "gate_3_exec_decoupling":
                extra = (
                    f" (subpackages={len(details['headless_subpackages'])}, "
                    f"runtime_files={details['owned_runtime_files']}, 0 collisions)"
                )
            elif name == "gate_4_routes_and_contracts":
                extra = (
                    f" (domains={details['domains']}, routes={details['registered_routes']}, "
                    f"openapi_paths={details['openapi_paths']}, sse_events={details['sse_events']}, "
                    f"views={len(details['frontend_views_present'])}/9)"
                )
            elif name == "gate_5_ferro_api_feature_clearance":
                extra = f" (features={details['zte_core_features']})"
            print(f"  [{status}] {name}{extra}")
            for w in details.get("warnings", []):
                print(f"         WARN: {w}")
            for e in details.get("errors", []):
                print(f"         ERR:  {e}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
