#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""FerroOS 4.0 P1-08 Four-Layer Zero-AI / Zero-MCP Gate + P0-03 uhttpd Patch Gate.

Validates:
  Layer 1: Cargo workspace & crate dependency isolation (zero external crates,
           zero dependency on zte-mcp / zte-agentd in ferro-apid & zwrt-flight,
           production feature excludes MCP).
  Layer 2: Active source code scan across ferro-apid, zwrt-flight, and uhttpd
           501-4 patch (zero active AI/LLM/MCP handlers, routes, or headers;
           word-boundary aware so legitimate `omcproxy` is never false-flagged).
  Layer 3: Registry & API YAML contracts under docs/ferroos/** (zero active
           /api/v2/mcp endpoints or AI/LLM/MCP capabilities).
  Layer 4: P0-03 uhttpd 501-4 HTTP-over-UDS + SSE patch structural checks and
           real `patch -p1 --fuzz=0` clean application over 501-1..501-3.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ZTE_RS = REPO_ROOT / "package" / "zte" / "zte-rs"
FERRO_APID = ZTE_RS / "crates" / "ferro-apid"
ZWRT_FLIGHT = ZTE_RS / "crates" / "zwrt-flight"
UHTTPD_PATCHES = REPO_ROOT / "package" / "network" / "services" / "uhttpd" / "patches"
DOCS_FERROOS = REPO_ROOT / "docs" / "ferroos"

# Active forbidden symbols in production Rust/C code (word-boundary safe: ignores omcproxy).
FORBIDDEN_CODE_PATTERNS = [
    re.compile(r"\bzte_mcp\b"),
    re.compile(r"\bzte-mcp\b"),
    re.compile(r"\bMcpHandler\b"),
    re.compile(r"\bMcpConfig\b"),
    re.compile(r"\bMcpServer\b"),
    re.compile(r"\bMCP_TOOLS\b"),
    re.compile(r"mcp-session-id", re.IGNORECASE),
    re.compile(r"/api(?:/v2)?/mcp\b", re.IGNORECASE),
    re.compile(r"\bopenai\b", re.IGNORECASE),
    re.compile(r"\banthropic\b", re.IGNORECASE),
    re.compile(r"\bchat_completion\b", re.IGNORECASE),
    re.compile(r"\bllm_[a-z0-9_]+\b", re.IGNORECASE),
]

FORBIDDEN_CONTRACT_PATTERNS = [
    re.compile(r"/api(?:/v2)?/mcp\b", re.IGNORECASE),
    re.compile(r"\bmcp-session-id\b", re.IGNORECASE),
    re.compile(r"\bMcpHandler\b"),
    re.compile(r"\bMcpConfig\b"),
    re.compile(r"\bMCP_TOOLS\b"),
    re.compile(r"\bopenai\b", re.IGNORECASE),
    re.compile(r"\banthropic\b", re.IGNORECASE),
    re.compile(r"\bchatgpt\b", re.IGNORECASE),
    re.compile(r"\bllm\b", re.IGNORECASE),
    re.compile(r"大模型|智能体"),
]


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


def strip_cfg_test_block(source: str) -> str:
    """Return non-test production code portion of a Rust file (before `#[cfg(test)]`)."""
    marker = "#[cfg(test)]"
    idx = source.find(marker)
    return source if idx < 0 else source[:idx]


class TestZeroAiFourLayerGate(unittest.TestCase):
    # ------------------------------------------------------------------
    # Layer 1: Crate Dependency Graph & Production Build Feature Gate
    # ------------------------------------------------------------------
    def test_layer1_ferro_apid_and_flight_have_zero_mcp_and_zero_external_deps(self) -> None:
        for crate_dir in (FERRO_APID, ZWRT_FLIGHT):
            toml = crate_dir / "Cargo.toml"
            self.assertTrue(toml.is_file(), f"missing {toml}")
            deps = parse_cargo_dependencies(toml)
            for forbidden in ("zte-mcp", "zte-agentd", "zwrt-cockpit"):
                self.assertNotIn(
                    forbidden,
                    deps,
                    f"{toml} must never depend on {forbidden}",
                )
            for name, spec in deps.items():
                self.assertIn(
                    "path =",
                    spec,
                    f"{toml} dependency '{name}' must be a workspace path dep (zero crates.io external deps)",
                )

    def test_layer1_production_build_excludes_mcp_and_agentd(self) -> None:
        core_makefile = REPO_ROOT / "package" / "zte" / "zte-core" / "Makefile"
        mk_text = core_makefile.read_text(encoding="utf-8")
        self.assertIn("--no-default-features --features production", mk_text)

        core_bin_toml = ZTE_RS / "crates" / "zte-core-bin" / "Cargo.toml"
        toml_text = core_bin_toml.read_text(encoding="utf-8")
        m = re.search(r"^production\s*=\s*\[(.*?)\]", toml_text, re.MULTILINE)
        self.assertIsNotNone(m, "zte-core-bin/Cargo.toml must define production feature")
        prod_line = m.group(1)
        self.assertNotIn("zte-mcp", prod_line)
        self.assertNotIn("zte-agentd", prod_line)

        m_ferro = re.search(r"^ferro-api\s*=\s*\[(.*?)\]", toml_text, re.MULTILINE)
        self.assertIsNotNone(m_ferro, "zte-core-bin/Cargo.toml must define orthogonal ferro-api feature")
        ferro_line = m_ferro.group(1)
        self.assertIn("dep:ferro-apid", ferro_line)
        for forbidden in ("zte-mcp", "zte-agentd", "zwrt-cockpit", "native-os", "cockpit"):
            self.assertNotIn(
                forbidden,
                ferro_line,
                f"ferro-api feature closure must never pull in {forbidden}",
            )

        applets = (ZTE_RS / "crates" / "zte-core-bin" / "applets.list").read_text(encoding="utf-8")
        self.assertIn("ferro-api ferro-apid ferro_apid::run_cli sbin", applets)

    # ------------------------------------------------------------------
    # Layer 2: Source Code Zero-AI / Zero-MCP Gate
    # ------------------------------------------------------------------
    def test_layer2_ferro_apid_and_flight_production_sources_are_zero_ai_mcp(self) -> None:
        targets = (
            list((FERRO_APID / "src").rglob("*.rs"))
            + list((ZWRT_FLIGHT / "src").rglob("*.rs"))
            + [UHTTPD_PATCHES / "501-4-feat-uds-proxy-and-sse-flush.patch"]
        )
        self.assertGreaterEqual(len(targets), 10)

        violations: list[str] = []
        for path in targets:
            text = path.read_text(encoding="utf-8")
            prod_text = strip_cfg_test_block(text) if path.suffix == ".rs" else text
            for lineno, line in enumerate(prod_text.splitlines(), 1):
                stripped = line.strip()
                # Skip pure doc-comments stating the "zero AI / zero MCP" invariant
                if stripped.startswith("//!") or stripped.startswith("///"):
                    if re.search(r"zero\s+AI|zero\s+MCP|零\s*AI|零\s*MCP", stripped, re.IGNORECASE):
                        continue
                for pat in FORBIDDEN_CODE_PATTERNS:
                    if pat.search(line):
                        violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: matched {pat.pattern} -> {stripped}")

        self.assertEqual(violations, [], "Forbidden AI/MCP artifacts found:\n" + "\n".join(violations))

    def test_layer2_omcproxy_word_boundary_no_false_positive(self) -> None:
        sample = "zte-iptv-omcproxy handles IGMP/MLD multicast without any external engine"
        for pat in FORBIDDEN_CODE_PATTERNS + FORBIDDEN_CONTRACT_PATTERNS:
            self.assertIsNone(pat.search(sample), f"{pat.pattern} falsely matched omcproxy")

    def test_layer2_ferro_apid_enforces_no_query_token_and_128b_blackbox_invariants(self) -> None:
        auth_rs = strip_cfg_test_block((FERRO_APID / "src" / "auth.rs").read_text(encoding="utf-8"))
        self.assertIn("has_forbidden_query_token", auth_rs)
        self.assertIn("query_token_forbidden", auth_rs)
        self.assertIn("SameSite=Strict", auth_rs)
        self.assertIn("HttpOnly", auth_rs)
        self.assertNotIn(
            "ferro-initial-change-me",
            auth_rs,
            "production auth.rs must never contain a hardcoded default password",
        )

        http_rs = strip_cfg_test_block((FERRO_APID / "src" / "http.rs").read_text(encoding="utf-8"))
        self.assertIn("transfer-encoding", http_rs)
        self.assertIn("duplicate Content-Length", http_rs)

        sse_rs = strip_cfg_test_block((FERRO_APID / "src" / "sse.rs").read_text(encoding="utf-8"))
        self.assertIn("DEFAULT_SSE_RETRY_MS: u64 = 2000", sse_rs)
        self.assertIn("DEFAULT_CLIENT_QUEUE_CAP: usize = 64", sse_rs)
        self.assertIn('": heartbeat\\n\\n"', sse_rs)

        receipt_rs = (FERRO_APID / "src" / "receipt.rs").read_text(encoding="utf-8")
        for dim in (
            "config_saved",
            "runtime_applied",
            "hw_programmed",
            "evidence_verified",
            "rollback_ready",
            "top_status",
        ):
            self.assertIn(dim, receipt_rs)

        bb_rs = (ZWRT_FLIGHT / "src" / "blackbox.rs").read_text(encoding="utf-8")
        self.assertIn("size_of::<FlightFrame128>() == BLACKBOX_FRAME_BYTES", bb_rs)
        self.assertIn("BLACKBOX_FRAME_BYTES: usize = 128", bb_rs)

    # ------------------------------------------------------------------
    # Layer 3: API & Registry Contracts Zero-AI / Zero-MCP Gate
    # ------------------------------------------------------------------
    def test_layer3_docs_ferroos_contracts_have_zero_active_ai_or_mcp(self) -> None:
        if not DOCS_FERROOS.is_dir():
            self.skipTest("docs/ferroos directory not present yet")

        yaml_files = sorted(DOCS_FERROOS.rglob("*.yaml")) + sorted(DOCS_FERROOS.rglob("*.yml"))
        self.assertTrue(yaml_files, "docs/ferroos contains no YAML contract files")

        violations: list[str] = []
        for path in yaml_files:
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                # Allow explicit zero-AI / retirement audit notes if present
                if re.search(r"zero[_ -]?ai|no[_ -]?ai|retire|forbidden|removed|剔除|零\s*AI", line, re.IGNORECASE):
                    continue
                for pat in FORBIDDEN_CONTRACT_PATTERNS:
                    if pat.search(line):
                        violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: matched {pat.pattern} -> {line.strip()}")

        self.assertEqual(violations, [], "Active AI/MCP terms in docs/ferroos:\n" + "\n".join(violations))

        openapi = DOCS_FERROOS / "api" / "openapi.yaml"
        if openapi.is_file():
            oa_text = openapi.read_text(encoding="utf-8")
            self.assertNotRegex(oa_text, r"^\s*/api/v2/mcp\b", "openapi.yaml must not define /api/v2/mcp")

    # ------------------------------------------------------------------
    # Layer 4: P0-03 uhttpd 501-4 HTTP-over-UDS & SSE Patch Gate
    # ------------------------------------------------------------------
    def test_layer4_uhttpd_501_4_uds_sse_patch_structure_and_zero_fuzz_apply(self) -> None:
        p1 = UHTTPD_PATCHES / "501-1-feat-add-raw-proxy.patch"
        p2 = UHTTPD_PATCHES / "501-2-fix-force-backend-close-for-proxied-http.patch"
        p3 = UHTTPD_PATCHES / "501-3-feat-forward-original-request-headers-to-backend.patch"
        p4 = UHTTPD_PATCHES / "501-4-feat-uds-proxy-and-sse-flush.patch"

        for p in (p1, p2, p3, p4):
            self.assertTrue(p.is_file(), f"missing uhttpd patch {p}")

        p4_text = p4.read_text(encoding="utf-8")
        # Structural requirements: touches all 4 files, supports AF_UNIX + SSE + write_error, preserves http://
        for expected in (
            "--- a/client.c",
            "--- a/main.c",
            "--- a/proxy_prefix.c",
            "--- a/uhttpd.h",
            "AF_UNIX",
            "sockaddr_un",
            "unix://",
            "unix:",
            "FD_CLOEXEC",
            "text/event-stream",
            "is_sse",
            "write_error",
            "proxy_parse_backend_addr",
            "EAGAIN",
            "proxy_sniff_response_sse",
            "resp_hdr",
        ):
            self.assertIn(expected, p4_text, f"501-4 patch missing required token: {expected}")

        # Reconstruct proxy_prefix.c from 501-1..501-3 and verify 0-fuzz application of 501-4
        with tempfile.TemporaryDirectory(prefix="uhttpd_501_4_gate_") as td:
            work = pathlib.Path(td)
            p1_text = p1.read_text(encoding="utf-8")
            start = p1_text.index("+++ b/proxy_prefix.c\n")
            rest = p1_text[start:]
            end = rest.index("--- a/uhttpd.h\n")
            proxy_lines = rest[:end].splitlines()[2:]
            (work / "proxy_prefix.c").write_text(
                "\n".join(l[1:] for l in proxy_lines if l.startswith("+")) + "\n",
                encoding="utf-8",
            )

            for patch_file in (p2, p3):
                r = subprocess.run(
                    ["patch", "-p1", "--fuzz=0", "-i", str(patch_file)],
                    cwd=work,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, f"{patch_file.name} failed: {r.stdout}\n{r.stderr}")

            # Extract the proxy_prefix.c portion of 501-4 and apply with --fuzz=0
            p4_start = p4_text.index("--- a/proxy_prefix.c\n")
            p4_end = p4_text.index("--- a/uhttpd.h\n")
            proxy_only_patch = work / "501-4-proxy.patch"
            proxy_only_patch.write_text(p4_text[p4_start:p4_end], encoding="utf-8")

            r4 = subprocess.run(
                ["patch", "-p1", "--fuzz=0", "-i", str(proxy_only_patch)],
                cwd=work,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r4.returncode, 0, f"501-4 proxy_prefix.c failed 0-fuzz apply: {r4.stdout}\n{r4.stderr}")

            patched_src = (work / "proxy_prefix.c").read_text(encoding="utf-8")
            self.assertIn("http_prefix", patched_src)
            self.assertIn("proxy_parse_backend_addr", patched_src)
            self.assertIn("proxy_parse_unix_backend", patched_src)
            self.assertIn("proxy_request_accepts_sse", patched_src)
            self.assertIn("proxy_response_is_sse", patched_src)
            self.assertIn("proxy_sniff_response_sse", patched_src)
            self.assertIn("p->target->family == AF_UNIX && errno == EAGAIN", patched_src)


if __name__ == "__main__":
    unittest.main()
