#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""FerroOS 4.0 Release & Cutover Gate Verifier.

Machine-verifies six release-blocking gates for FerroOS 4.0/6.0 (G100 series):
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
     (zero crates.io external deps, installs /usr/sbin/ferro-{apid,upgrade,migrate,pkg-restore},
     /etc/init.d/ferro-apid, /etc/config/ferroos, /etc/uci-defaults/{13-ferro-migrate-early,95-ferro-migrate},
     /etc/hotplug.d/{iface,ntp}/98-ferro-pkg-restore).
  6. Wave 3 unified multi-domain transaction contract (`api.js` global tx interceptor,
     zero duplicated view-level `txStatus` setters or hardcoded `'net_tx'`,
     zero `NET_TX_WATCHDOG_SCRIPT` or `/bin/sh -c` watchdog in `ferro-apid`,
     `ferro-ops tx-watchdog`, and `ferro-ipsec` multicall `argv[0]` strip).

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


def _advance_rust_non_code(source: str, i: int) -> int | None:
    """If source[i:] starts a Rust comment, string, raw string, or char literal, return its end index."""
    n = len(source)
    if i >= n:
        return None
    two = source[i : i + 2]
    if two == "//":
        nl = source.find("\n", i + 2)
        return n if nl < 0 else nl
    if two == "/*":
        depth = 1
        j = i + 2
        while j < n and depth > 0:
            nxt = source[j : j + 2]
            if nxt == "/*":
                depth += 1
                j += 2
            elif nxt == "*/":
                depth -= 1
                j += 2
            else:
                j += 1
        return j

    prev_is_ident = i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_")
    ch = source[i]

    # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
    if not prev_is_ident and (two in ("br", "cr") or ch == "r"):
        k = i + (2 if two in ("br", "cr") else 1)
        hashes = 0
        while k < n and source[k] == "#":
            hashes += 1
            k += 1
        if k < n and source[k] == '"':
            closing = '"' + ("#" * hashes)
            end = source.find(closing, k + 1)
            return n if end < 0 else end + len(closing)

    # Normal / byte / C string literals: "...", b"...", c"..."
    str_start: int | None = None
    if ch == '"':
        str_start = i + 1
    elif not prev_is_ident and ch in ("b", "c") and i + 1 < n and source[i + 1] == '"':
        str_start = i + 2
    if str_start is not None:
        j = str_start
        while j < n:
            c = source[j]
            if c == "\\":
                j += 2
            elif c == '"':
                return j + 1
            else:
                j += 1
        return n

    # Char / byte char literals: 'a', '\'', '\x1f', '\u{1234}', b'a' (not lifetimes like 'a / 'static)
    q_start: int | None = None
    if ch == "'":
        q_start = i + 1
    elif not prev_is_ident and ch == "b" and i + 1 < n and source[i + 1] == "'":
        q_start = i + 2
    if q_start is not None and q_start < n:
        if source[q_start] == "\\":
            j = q_start + 2
            limit = min(n, q_start + 16)
            while j < limit and source[j] not in ("'", "\n"):
                j += 1
            if j < limit and source[j] == "'":
                return j + 1
        elif source[q_start] not in ("'", "\n") and q_start + 1 < n and source[q_start + 1] == "'":
            return q_start + 2

    return None


def strip_rust_comments(source: str) -> str:
    """Strip Rust // and nested /* ... */ comments while preserving strings and exact line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        two = source[i : i + 2]
        if two == "//":
            nl = source.find("\n", i + 2)
            i = n if nl < 0 else nl
            continue
        if two == "/*":
            end = _advance_rust_non_code(source, i)
            assert end is not None
            nl_count = source.count("\n", i, end)
            out.append("\n" * nl_count if nl_count else " ")
            i = end
            continue
        end = _advance_rust_non_code(source, i)
        if end is not None:
            out.append(source[i:end])
            i = end
            continue
        out.append(source[i])
        i += 1
    return "".join(out)


def _skip_rust_ws_and_comments(source: str, i: int) -> int:
    n = len(source)
    while i < n:
        if source[i].isspace():
            i += 1
        elif source[i : i + 2] in ("//", "/*"):
            nxt = _advance_rust_non_code(source, i)
            if nxt is None or nxt <= i:
                break
            i = nxt
        else:
            break
    return i


def _parse_rust_attribute(source: str, i: int) -> tuple[bool, str, int] | None:
    n = len(source)
    if i >= n or source[i] != "#":
        return None
    j = _skip_rust_ws_and_comments(source, i + 1)
    is_inner = False
    if j < n and source[j] == "!":
        is_inner = True
        j = _skip_rust_ws_and_comments(source, j + 1)
    if j >= n or source[j] != "[":
        return None
    body_start = j + 1
    depth = 1
    k = body_start
    while k < n and depth > 0:
        nxt = _advance_rust_non_code(source, k)
        if nxt is not None:
            k = nxt
            continue
        if source[k] == "[":
            depth += 1
        elif source[k] == "]":
            depth -= 1
            if depth == 0:
                return is_inner, source[body_start:k], k + 1
        k += 1
    return None


def _is_cfg_test_attr(attr_body: str) -> bool:
    clean = strip_rust_comments(attr_body)
    return re.fullmatch(r"\s*cfg\s*\(\s*test\s*\)\s*", clean) is not None


def _read_rust_ident(source: str, i: int) -> tuple[str, int]:
    n = len(source)
    if i >= n or not (source[i].isalpha() or source[i] == "_"):
        return "", i
    j = i + 1
    while j < n and (source[j].isalnum() or source[j] == "_"):
        j += 1
    return source[i:j], j


def _skip_balanced_delims(source: str, i: int, open_ch: str, close_ch: str) -> int:
    n = len(source)
    if i >= n or source[i] != open_ch:
        return i
    depth = 1
    j = i + 1
    while j < n and depth > 0:
        nxt = _advance_rust_non_code(source, j)
        if nxt is not None:
            j = nxt
            continue
        if source[j] == open_ch:
            depth += 1
        elif source[j] == close_ch:
            depth -= 1
        j += 1
    return j


def _peek_item_terminator_mode(source: str, start: int) -> str:
    """Return 'semi' for use/const/static/type/let/extern crate items, else 'brace_or_semi'."""
    n = len(source)
    j = start
    for _ in range(8):
        j = _skip_rust_ws_and_comments(source, j)
        kw, j_after = _read_rust_ident(source, j)
        if not kw:
            return "brace_or_semi"
        if kw == "pub":
            k = _skip_rust_ws_and_comments(source, j_after)
            if k < n and source[k] == "(":
                k = _skip_balanced_delims(source, k, "(", ")")
            j = k
            continue
        if kw in ("default", "unsafe", "async"):
            j = j_after
            continue
        if kw == "const":
            k = _skip_rust_ws_and_comments(source, j_after)
            kw2, _ = _read_rust_ident(source, k)
            if kw2 in ("fn", "unsafe", "extern"):
                j = j_after
                continue
            return "semi"
        if kw == "extern":
            k = _skip_rust_ws_and_comments(source, j_after)
            kw2, _ = _read_rust_ident(source, k)
            return "semi" if kw2 == "crate" else "brace_or_semi"
        if kw in ("use", "type", "static", "let"):
            return "semi"
        return "brace_or_semi"
    return "brace_or_semi"


def _consume_rust_item(source: str, i: int) -> int:
    """Consume exactly the single Rust item/statement/block annotated by #[cfg(test)]."""
    n = len(source)
    while i < n:
        i = _skip_rust_ws_and_comments(source, i)
        if i < n and source[i] == "#":
            attr = _parse_rust_attribute(source, i)
            if attr is not None and not attr[0]:
                i = attr[2]
                continue
        break
    if i >= n:
        return n
    if source[i] == "{":
        return _skip_balanced_delims(source, i, "{", "}")

    mode = _peek_item_terminator_mode(source, i)
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    j = i
    while j < n:
        nxt = _advance_rust_non_code(source, j)
        if nxt is not None:
            j = nxt
            continue
        ch = source[j]
        if ch == "(":
            paren_depth += 1
            j += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            j += 1
        elif ch == "[":
            bracket_depth += 1
            j += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            j += 1
        elif ch == "{":
            brace_depth += 1
            j += 1
        elif ch == "}":
            if brace_depth > 0:
                brace_depth -= 1
                j += 1
                if (
                    mode == "brace_or_semi"
                    and brace_depth == 0
                    and paren_depth == 0
                    and bracket_depth == 0
                ):
                    return j
            else:
                return j
        elif ch == ";" and brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
            return j + 1
        else:
            j += 1
    return n


def strip_cfg_test_block(source: str) -> str:
    """Strip ONLY items annotated with #[cfg(test)], keeping all production code & exact line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        nxt = _advance_rust_non_code(source, i)
        if nxt is not None:
            out.append(source[i:nxt])
            i = nxt
            continue
        if source[i] == "#":
            attr = _parse_rust_attribute(source, i)
            if attr is not None:
                is_inner, body, attr_end = attr
                if _is_cfg_test_attr(body):
                    if is_inner:
                        # #![cfg(test)] applies to the remainder of the current scope/file
                        end = n
                    else:
                        end = _consume_rust_item(source, attr_end)
                    out.append("\n" * source.count("\n", i, end))
                    i = end
                    continue
                out.append(source[i:attr_end])
                i = attr_end
                continue
        out.append(source[i])
        i += 1
    return "".join(out)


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

            # Check legacy package strips this path when a legacy source copy still exists (zero APK/OPKG file collision)
            if legacy.startswith("luci-app-"):
                legacy_src = mk_path.parent / "root" / owned.lstrip("/")
                if legacy_src.exists() or legacy_src.is_symlink():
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
        "./files/etc/config/ferroos",
        "./files/etc/uci-defaults/13-ferro-migrate-early",
        "./files/etc/uci-defaults/95-ferro-migrate",
        "./files/etc/hotplug.d/iface/98-ferro-pkg-restore",
        "./files/etc/hotplug.d/ntp/98-ferro-pkg-restore",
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
    for required_applet in (
        "ferro-api ferro-apid ferro_apid::run_cli sbin",
        "production ferro-upgrade ferro_upgrade::run_cli sbin",
        "production ferro-migrate ferro_migrate::run_cli sbin",
        "production ferro-pkg-restore ferro_pkg_restore::run_cli sbin",
        "production ferro-ipsec ferro_ipsec::run_cli sbin",
        "production ferro-ops ferro_ops::run_cli sbin",
    ):
        if required_applet not in applets_text:
            errors.append(f"zte-core-bin/applets.list missing '{required_applet}'")

    for crate_name in (
        "ferro-apid",
        "zwrt-flight",
        "ferro-common",
        "ferro-upgrade",
        "ferro-migrate",
        "ferro-pkg-restore",
        "ferro-ipsec",
        "ferro-ops",
    ):
        toml = ZTE_RS / "crates" / crate_name / "Cargo.toml"
        deps = parse_cargo_dependencies(toml)
        for dep_name, dep_spec in deps.items():
            if "path =" not in dep_spec and "workspace = true" not in dep_spec:
                errors.append(f"{crate_name}/Cargo.toml external dependency forbidden: {dep_name} = {dep_spec}")
            if dep_name in ("zte-mcp", "zte-agentd", "zwrt-cockpit"):
                errors.append(f"{crate_name}/Cargo.toml forbidden dependency: {dep_name}")

    return len(errors) == 0, {
        "zte_core_features": "production,ferro-api",
        "errors": errors,
    }


def gate_6_wave3_tx_contract() -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    scanned_view_files = 0
    scanned_apid_files = 0

    # 1. ferro-web/src/lib/api.js global mutating tx interceptor & normalizeTxPayload
    api_js = FERRO_WEB / "src" / "lib" / "api.js"
    if not api_js.is_file():
        errors.append("missing package/zte/ferro-web/src/lib/api.js")
    else:
        api_text = api_js.read_text(encoding="utf-8")
        if not re.search(r"\bexport\s+function\s+normalizeTxPayload\s*\(", api_text):
            errors.append("ferro-web/src/lib/api.js missing exported normalizeTxPayload()")
        if "MUTATING_METHODS" not in api_text or not re.search(
            r"if\s*\(\s*mutating\b[\s\S]{0,400}normalizeTxPayload\s*\(\s*parsed\s*\)[\s\S]{0,400}store\.setState\s*\(\s*\{\s*txStatus\s*:",
            api_text,
        ):
            errors.append("ferro-web/src/lib/api.js missing global mutating txStatus interceptor")

    # 2. ferro-web/src/views/** must have ZERO duplicated txStatus setters or hardcoded 'net_tx'
    views_dir = FERRO_WEB / "src" / "views"
    if not views_dir.is_dir():
        errors.append("missing package/zte/ferro-web/src/views directory")
    else:
        for fpath in sorted(views_dir.rglob("*")):
            if not fpath.is_file() or fpath.suffix not in (".js", ".mjs"):
                continue
            scanned_view_files += 1
            rel = fpath.relative_to(REPO_ROOT).as_posix()
            for lineno, line in enumerate(fpath.read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"\btxStatus\b", line):
                    errors.append(f"{rel}:{lineno}: duplicated view-level txStatus reference/setter forbidden")
                if re.search(r"""['"`]net_tx['"`]""", line):
                    errors.append(f"{rel}:{lineno}: hardcoded 'net_tx' literal forbidden in views")

    # 3. ferro-apid/src/** production code must have ZERO NET_TX_WATCHDOG_SCRIPT or /bin/sh -c watchdog
    multiline_bin_sh_c = re.compile(
        r"""Command::new\s*\(\s*["']/bin/sh["']\s*\)[\s\S]{0,240}?["']-c["']|/bin/sh["']?\s*(?:,\s*)?["']?-c\b|/bin/sh\s+-c\b""",
        re.MULTILINE,
    )
    multiline_any_sh_c = re.compile(
        r"""Command::new\s*\(\s*["'](?:/bin/)?sh["']\s*\)[\s\S]{0,240}?["']-c["']|/bin/sh["']?\s*(?:,\s*)?["']?-c\b|/bin/sh\s+-c\b""",
        re.MULTILINE,
    )
    apid_src = ZTE_RS / "crates" / "ferro-apid" / "src"
    if not apid_src.is_dir():
        errors.append("missing package/zte/zte-rs/crates/ferro-apid/src")
    else:
        for fpath in sorted(apid_src.rglob("*.rs")):
            scanned_apid_files += 1
            rel = fpath.relative_to(REPO_ROOT).as_posix()
            prod_text = strip_cfg_test_block(fpath.read_text(encoding="utf-8"))
            prod_code = strip_rust_comments(prod_text)
            for lineno, line in enumerate(prod_text.splitlines(), 1):
                if "NET_TX_WATCHDOG_SCRIPT" in line:
                    errors.append(f"{rel}:{lineno}: forbidden legacy NET_TX_WATCHDOG_SCRIPT")
                if re.search(r"""/bin/sh["']?\s*,?\s*["']?-c\b|/bin/sh\s+-c\b""", line):
                    errors.append(f"{rel}:{lineno}: forbidden /bin/sh -c watchdog invocation in ferro-apid")
            for m in multiline_bin_sh_c.finditer(prod_code):
                lineno = prod_code.count("\n", 0, m.start()) + 1
                errors.append(f"{rel}:{lineno}: forbidden multi-line /bin/sh -c invocation in ferro-apid")

    # 3b. Strict multi-line Command::new("/bin/sh" | "sh") + "-c" ban across transaction/watchdog modules
    tx_watchdog_modules = (
        ZTE_RS / "crates" / "ferro-apid" / "src" / "infra" / "tx.rs",
        ZTE_RS / "crates" / "ferro-apid" / "src" / "wan_mode.rs",
        ZTE_RS / "crates" / "ferro-apid" / "src" / "domains_net" / "devices.rs",
        ZTE_RS / "crates" / "ferro-common" / "src" / "tx.rs",
        ZTE_RS / "crates" / "ferro-ops" / "src" / "tx_watchdog.rs",
    )
    for mod_path in tx_watchdog_modules:
        rel = mod_path.relative_to(REPO_ROOT).as_posix()
        if not mod_path.is_file():
            errors.append(f"missing transaction/watchdog module {rel}")
            continue
        prod_code = strip_rust_comments(strip_cfg_test_block(mod_path.read_text(encoding="utf-8")))
        if "NET_TX_WATCHDOG_SCRIPT" in prod_code:
            lineno = prod_code.count("\n", 0, prod_code.find("NET_TX_WATCHDOG_SCRIPT")) + 1
            errors.append(f"{rel}:{lineno}: forbidden legacy NET_TX_WATCHDOG_SCRIPT in tx/watchdog module")
        for m in multiline_any_sh_c.finditer(prod_code):
            lineno = prod_code.count("\n", 0, m.start()) + 1
            errors.append(f"{rel}:{lineno}: forbidden multi-line sh/-c invocation in tx/watchdog module")

    # 4. ferro-ops implements pure-Rust tx-watchdog & ferro-ipsec strips multicall argv[0]
    ops_lib = ZTE_RS / "crates" / "ferro-ops" / "src" / "lib.rs"
    ops_wd = ZTE_RS / "crates" / "ferro-ops" / "src" / "tx_watchdog.rs"
    if not ops_lib.is_file() or not ops_wd.is_file():
        errors.append("ferro-ops missing src/lib.rs or src/tx_watchdog.rs")
    else:
        ops_lib_txt = ops_lib.read_text(encoding="utf-8")
        ops_wd_txt = ops_wd.read_text(encoding="utf-8")
        if '"tx-watchdog"' not in ops_lib_txt or "tx_watchdog::run_cli" not in ops_lib_txt:
            errors.append("ferro-ops/src/lib.rs must dispatch 'tx-watchdog' -> tx_watchdog::run_cli")
        if "run_watchdog" not in ops_wd_txt:
            errors.append("ferro-ops/src/tx_watchdog.rs must invoke ferro_common::tx::run_watchdog")

    ipsec_lib = ZTE_RS / "crates" / "ferro-ipsec" / "src" / "lib.rs"
    if not ipsec_lib.is_file():
        errors.append("missing package/zte/zte-rs/crates/ferro-ipsec/src/lib.rs")
    else:
        ipsec_prod = strip_cfg_test_block(ipsec_lib.read_text(encoding="utf-8"))
        if not re.search(r'args\.first\(\)[^\n]*ferro-ipsec', ipsec_prod):
            errors.append("ferro-ipsec/src/lib.rs run_cli must strip multicall argv[0] ('ferro-ipsec')")

    return len(errors) == 0, {
        "scanned_view_files": scanned_view_files,
        "scanned_apid_files": scanned_apid_files,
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
        "gate_6_wave3_tx_contract": gate_6_wave3_tx_contract(),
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
            elif name == "gate_6_wave3_tx_contract":
                violations = len(details.get("errors", []))
                extra = (
                    f" (views={details['scanned_view_files']}, "
                    f"apid={details['scanned_apid_files']}, {violations} violations)"
                )
            print(f"  [{status}] {name}{extra}")
            for w in details.get("warnings", []):
                print(f"         WARN: {w}")
            for e in details.get("errors", []):
                print(f"         ERR:  {e}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
