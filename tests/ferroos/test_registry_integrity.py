#!/usr/bin/env python3
"""Machine-verifiable integrity tests for FerroOS 4.0 docs/ferroos/*.yaml contracts.

Covers:
  - P0-01: 100% coverage of all 64 installed LuCI packages + istoreos-files + X01..X35
  - P0-02: Zero orphaned non-UI execution files when removing LuCI / istoreos-files
  - P0-04..P0-09: Silicon capability truth, disjoint bitmasks, 3-class authority, OTA decoupling
  - P1-06: OpenAPI 3.1, WHATWG SSE events, and 5D anti-fake-green receipts contracts
  - Zero non-deterministic / deprecated protocol residuals across docs/ferroos/**
"""

from pathlib import Path
import hashlib
import importlib.util
import re
import unittest
from unittest import mock

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]
FERRO_DOCS = REPO_ROOT / "docs" / "ferroos"
EXTERNAL_MANIFEST = Path(
    "/Users/heroicus/ChatGPT/光猫优化/firmware/FerroOS-G100-v3.3.0/release/G100SP-17N3-256M.manifest"
)

CANONICAL_64_LUCI_PACKAGES = {
    "luci",
    "luci-app-cifs-mount",
    "luci-app-cpufreq",
    "luci-app-ddns",
    "luci-app-diskman",
    "luci-app-filetransfer",
    "luci-app-firewall",
    "luci-app-ksmbd",
    "luci-app-package-manager",
    "luci-app-store",
    "luci-app-tn-netports",
    "luci-app-ttyd",
    "luci-app-upnp",
    "luci-app-usteer",
    "luci-app-wol",
    "luci-app-zte-fttr",
    "luci-app-zte-home",
    "luci-app-zte-iptv",
    "luci-app-zte-mesh",
    "luci-app-zte-pon",
    "luci-app-zte-roam",
    "luci-app-zte-sqm",
    "luci-base",
    "luci-compat",
    "luci-i18n-base-zh-cn",
    "luci-i18n-cifs-mount-zh-cn",
    "luci-i18n-cpufreq-zh-cn",
    "luci-i18n-ddns-zh-cn",
    "luci-i18n-diskman-zh-cn",
    "luci-i18n-filetransfer-zh-cn",
    "luci-i18n-firewall-zh-cn",
    "luci-i18n-ksmbd-zh-cn",
    "luci-i18n-package-manager-zh-cn",
    "luci-i18n-tn-netports-zh-cn",
    "luci-i18n-ttyd-zh-cn",
    "luci-i18n-upnp-zh-cn",
    "luci-i18n-usteer-zh-cn",
    "luci-i18n-wol-zh-cn",
    "luci-i18n-zte-iptv-zh-cn",
    "luci-i18n-zte-pon-zh-cn",
    "luci-i18n-zte-sqm-zh-cn",
    "luci-lib-base",
    "luci-lib-fs",
    "luci-lib-ip",
    "luci-lib-ipkg",
    "luci-lib-jsonc",
    "luci-lib-mac-vendor",
    "luci-lib-nixio",
    "luci-lib-taskd",
    "luci-lib-uqr",
    "luci-lib-xterm",
    "luci-light",
    "luci-lua-runtime",
    "luci-mod-admin-full",
    "luci-mod-network",
    "luci-mod-status",
    "luci-mod-system",
    "luci-proto-gre",
    "luci-proto-ipv6",
    "luci-proto-ppp",
    "luci-proto-wireguard",
    "luci-proto-xfrm",
    "luci-ssl-openssl",
    "luci-theme-zwrt",
}

EXPECTED_BOARDS = {"g100s-17n3", "g100p-17n3-256m", "g100p-17n6"}
VALID_DISPOSITIONS = {"replace", "keep", "retire", "delegate"}
VALID_OWNERSHIP_MODES = {"managed", "structured", "external"}
VALID_BOARD_SUPPORT = {"supported", "experimental", "unsupported"}
VALID_GATES = {f"G{i:02d}" for i in range(1, 17)}


def load_yaml(rel_path: str):
    path = FERRO_DOCS / rel_path
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    assert isinstance(data, dict), f"{rel_path} did not parse to a YAML mapping"
    return data


def load_manifest_luci_packages():
    if EXTERNAL_MANIFEST.is_file():
        pkgs = set()
        for raw_line in EXTERNAL_MANIFEST.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or " - " not in line:
                continue
            name = line.split(" - ", 1)[0].strip()
            if name == "luci" or name.startswith("luci-"):
                pkgs.add(name)
        return pkgs, True
    return set(CANONICAL_64_LUCI_PACKAGES), False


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
    current_schema = None
    in_properties = False
    masked_schemas = set()
    out_lines = []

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


def load_ferro40_gates_module():
    gate_path = REPO_ROOT / "tools" / "g100s-17n3" / "verify-ferro40-gates.py"
    spec = importlib.util.spec_from_file_location("verify_ferro40_gates", gate_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class FerroRegistryIntegrityTest(unittest.TestCase):
    def test_01_all_contract_yaml_files_exist_and_parse(self):
        required_files = [
            "migration-matrix.yaml",
            "exec-decoupling.yaml",
            "hw-capabilities.yaml",
            "policy-metadata.yaml",
            "transaction-domains.yaml",
            "cutover-gates.yaml",
            "route-registry.yaml",
            "api/openapi.yaml",
            "api/events.yaml",
            "api/receipts.yaml",
        ]
        for rel in required_files:
            path = FERRO_DOCS / rel
            self.assertTrue(path.is_file(), f"missing contract file: {path}")
            data = load_yaml(rel)
            self.assertTrue(data, f"empty YAML file: {rel}")

    def test_02_route_registry_stable_ids_and_display_order(self):
        reg = load_yaml("route-registry.yaml")
        self.assertEqual(
            reg["display_order"],
            ["M1", "M3", "M4", "M2", "M5", "M6", "M7", "M9", "M8"],
            "Navigation display order must match frequency-first decision while keeping M1-M9 stable IDs",
        )
        domains = reg["domains"]
        self.assertEqual(len(domains), 9)
        self.assertEqual({d["id"] for d in domains}, {f"F{i}" for i in range(1, 10)})
        self.assertEqual({d["menu_id"] for d in domains}, {f"M{i}" for i in range(1, 10)})
        self.assertEqual([d["menu_id"] for d in domains], reg["display_order"])

        seen_routes = set()
        for dom in domains:
            self.assertTrue(dom["routes"], f"domain {dom['id']} has no routes")
            for item in dom["routes"]:
                r = item["route"]
                self.assertNotIn(r, seen_routes, f"duplicate route id: {r}")
                seen_routes.add(r)
            self.assertIn(dom["default_route"], seen_routes)
        self.assertGreaterEqual(len(seen_routes), 43)

    def test_03_migration_matrix_100pct_64_luci_packages_and_istoreos(self):
        matrix = load_yaml("migration-matrix.yaml")
        routes_doc = load_yaml("route-registry.yaml")
        valid_routes = {
            r["route"] for d in routes_doc["domains"] for r in d["routes"]
        }

        manifest_luci, from_disk = load_manifest_luci_packages()
        self.assertEqual(len(manifest_luci), 64)
        if from_disk:
            self.assertEqual(manifest_luci, CANONICAL_64_LUCI_PACKAGES)
            actual_sha = hashlib.sha256(EXTERNAL_MANIFEST.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, matrix["manifest_sha256"])
            total_lines = [
                ln.strip()
                for ln in EXTERNAL_MANIFEST.read_text(encoding="utf-8").splitlines()
                if " - " in ln
            ]
            self.assertEqual(len(total_lines), matrix["manifest_total_packages"])

        entries = matrix["luci_packages"]
        self.assertEqual(len(entries), 64)
        registered_pkgs = []
        for entry in entries:
            pkg = entry["legacy"]["package"]
            registered_pkgs.append(pkg)
            self.assertIn(entry["disposition"], VALID_DISPOSITIONS, f"bad disposition for {pkg}")
            self.assertIn(entry["ownership"]["mode"], VALID_OWNERSHIP_MODES, f"bad ownership for {pkg}")
            self.assertIn(entry["cutover_gate"], VALID_GATES, f"bad gate for {pkg}")
            self.assertEqual(set(entry["boards"].keys()), EXPECTED_BOARDS, f"bad boards for {pkg}")
            for b_state in entry["boards"].values():
                self.assertIn(b_state, VALID_BOARD_SUPPORT, f"bad board state for {pkg}")
            self.assertIn(
                entry["replacement"]["route"],
                valid_routes,
                f"unregistered route {entry['replacement']['route']} for {pkg}",
            )

        self.assertEqual(len(registered_pkgs), len(set(registered_pkgs)), "duplicate LuCI package entries")
        self.assertEqual(set(registered_pkgs), manifest_luci, "LuCI package set does not match manifest 100%")

        # Verify all 21 luci-app-* packages are explicitly accounted for
        apps = {p for p in registered_pkgs if p.startswith("luci-app-")}
        self.assertEqual(len(apps), 21)

        # Verify istoreos-files non-UI assets are registered
        istore_entries = matrix["istoreos_files_assets"]
        self.assertGreaterEqual(len(istore_entries), 6)
        for item in istore_entries:
            self.assertEqual(item["legacy"]["package"], "istoreos-files")
            self.assertIn(item["disposition"], VALID_DISPOSITIONS)
            self.assertIn(item["ownership"]["mode"], VALID_OWNERSHIP_MODES)
            self.assertIn(item["cutover_gate"], VALID_GATES)
            self.assertIn(item["replacement"]["route"], valid_routes)

    def test_04_all_omissions_x01_to_x35_and_closures_resolved(self):
        matrix = load_yaml("migration-matrix.yaml")
        routes_doc = load_yaml("route-registry.yaml")
        valid_routes = {
            r["route"] for d in routes_doc["domains"] for r in d["routes"]
        }

        features = matrix["feature_migrations"]
        ids = [f["id"] for f in features]
        self.assertEqual(len(ids), len(set(ids)), "duplicate feature_migrations id")
        id_set = set(ids)

        expected_x = {f"X{i:02d}" for i in range(1, 36)}
        missing_x = expected_x - id_set
        self.assertEqual(missing_x, set(), f"missing X-omission entries: {sorted(missing_x)}")

        expected_c = {f"C{i:02d}" for i in range(1, 36)}
        missing_c = expected_c - id_set
        self.assertEqual(missing_c, set(), f"missing C-closure entries: {sorted(missing_c)}")

        for feat in features:
            fid = feat["id"]
            self.assertIn(feat["disposition"], VALID_DISPOSITIONS, f"invalid disposition for {fid}")
            self.assertIn(feat["ownership"]["mode"], VALID_OWNERSHIP_MODES, f"invalid ownership for {fid}")
            self.assertEqual(set(feat["boards"].keys()), EXPECTED_BOARDS, f"invalid boards for {fid}")
            self.assertIn(feat["cutover_gate"], VALID_GATES, f"invalid gate for {fid}")
            self.assertIn(
                feat["replacement"]["route"],
                valid_routes,
                f"unregistered route {feat['replacement']['route']} for {fid}",
            )

    def test_05_exec_decoupling_zero_orphans_and_repo_file_coverage(self):
        dec = load_yaml("exec-decoupling.yaml")
        self.assertEqual(dec["orphaned_exec_files_target"], 0)
        valid_targets = set(dec["target_packages"].keys())
        self.assertIn("ferro-base", valid_targets)
        self.assertIn("zte-core", valid_targets)
        self.assertIn("zte-olt-control", valid_targets)
        self.assertIn("zte-iptv-control", valid_targets)
        self.assertIn("ferro-system-policy", valid_targets)
        self.assertIn("ferro-apid", valid_targets)

        by_pkg = {}
        all_paths_text = []
        for pkg_block in dec["packages"]:
            name = pkg_block["legacy_package"]
            by_pkg[name] = pkg_block["entries"]
            for e in pkg_block["entries"]:
                self.assertIn(
                    e["target_package"],
                    valid_targets,
                    f"unknown target_package {e['target_package']} in {name}:{e['path']}",
                )
                self.assertTrue(e["path"].strip())
                all_paths_text.append(e["path"])

        joined_paths = "\n".join(all_paths_text)

        # Every ZTE LuCI non-UI file in ferroos-400 worktree must be covered
        zte_luci_pkgs = [
            "luci-app-zte-pon",
            "luci-app-zte-sqm",
            "luci-app-zte-iptv",
            "luci-app-zte-roam",
            "luci-app-zte-fttr",
            "luci-app-zte-mesh",
            "luci-app-zte-home",
        ]
        for pkg in zte_luci_pkgs:
            self.assertIn(pkg, by_pkg, f"{pkg} missing from exec-decoupling.yaml")
            root_dir = REPO_ROOT / "package" / "zte" / pkg / "root"
            if root_dir.is_dir():
                for fpath in root_dir.rglob("*"):
                    if not fpath.is_file() and not fpath.is_symlink():
                        continue
                    rel = "/" + str(fpath.relative_to(root_dir))
                    if rel.startswith("/usr/share/luci/menu.d/") or rel.startswith("/usr/share/rpcd/acl.d/"):
                        continue
                    self.assertIn(
                        rel,
                        joined_paths,
                        f"orphaned non-UI file in {pkg}: {rel}",
                    )

        # Every file under package/istoreos-files/files must be covered
        self.assertIn("istoreos-files", by_pkg)
        istore_root = REPO_ROOT / "package" / "istoreos-files" / "files"
        if istore_root.is_dir():
            for fpath in istore_root.rglob("*"):
                if not fpath.is_file():
                    continue
                rel = "/" + str(fpath.relative_to(istore_root))
                if rel.startswith("/www/luci-static/resources/easepi/"):
                    self.assertIn("/www/luci-static/resources/easepi/*", joined_paths)
                    continue
                self.assertIn(rel, joined_paths, f"orphaned istoreos-files asset: {rel}")

    def test_06_hw_capabilities_three_board_silicon_truth(self):
        hw_raw = (FERRO_DOCS / "hw-capabilities.yaml").read_text(encoding="utf-8")
        self.assertNotIn("1020", hw_raw, "stale 1020 blackbox ring capacity must not appear in hw-capabilities.yaml")

        hw = load_yaml("hw-capabilities.yaml")
        inv = hw["platform_invariants"]
        self.assertEqual(inv["cpu_max_mhz"], 1200)
        self.assertEqual(inv["cpu_forbidden_opp_mhz"], [1300, 1400])
        self.assertEqual(inv["cpu_default_governor_v330"], "performance")
        self.assertEqual(inv["shm_v4_frozen_bytes"], 3224)
        self.assertEqual(inv["flight_frame_bytes"], 128)
        self.assertEqual(inv["flight_ring_frames"], 1024)
        self.assertEqual(inv["flight_ring_ram_kib"], 128)
        self.assertEqual(inv["flight_window_duration_s"], 1024)
        self.assertEqual(inv["flight_window_duration_human"], "17m04s")
        self.assertEqual(inv["flight_export_magic"], "F4BB")
        self.assertEqual(inv["flight_total_fixed_ram_bytes"], 262144)
        self.assertEqual(inv["flight_zero_viewer_sampling_hz"], 1)
        self.assertEqual(inv["flight_nand_writes"], 0)
        self.assertFalse(inv["fxs_voip_rj11_supported"])

        # Dual board identity contract (board_id + compatible)
        bic = inv["board_identity_contract"]
        self.assertTrue(bic["dual_fields_required"])
        self.assertEqual(bic["canonical_fields"], ["board_id", "compatible"])

        # P0-05: USB-WAN D-22 must NOT be claimed supported on any of the 3 boards
        self.assertEqual(hw["usb_wan_contract"]["all_three_boards_usb_wan_d22_offload"], "unsupported")
        self.assertEqual(hw["usb_wan_contract"]["all_three_boards_smac0_owner"], "lan5")

        # P0-06: 32 HW MAC slots, 33rd rejected by default
        npu = hw["npu_resources"]
        self.assertEqual(npu["hw_mac_rate_limit_slots"], 32)
        self.assertTrue(npu["reject_33rd_default"])
        self.assertFalse(npu["auto_evict_on_slot_full"])
        self.assertFalse(npu["silent_software_fallback"])
        self.assertFalse(npu["auto_release_offline_slots"])
        self.assertEqual(npu["qos_queues"]["highest_priority"], "Q0")
        self.assertEqual(npu["qos_queues"]["lowest_priority"], "Q7")
        self.assertFalse(npu["qos_queues"]["default_strict_q0"])

        # P0-07: FTTR PC 11316 VID 0 limitation + single OLT owner
        fttr = hw["fttr_contract"]
        self.assertTrue(fttr["single_olt_owner_required"])
        self.assertTrue(fttr["tx_microcode_pc_11316_fixed_vid0"])
        self.assertFalse(fttr["vlan_aware_tx_microcode"])

        # Per-board invariants
        boards = hw["boards"]
        self.assertEqual(set(boards.keys()), EXPECTED_BOARDS)
        for bname, b in boards.items():
            self.assertEqual(b["board_id"], bname, f"{bname} must explicitly declare matching board_id")
            self.assertEqual(b["compatible"], f"zte,{bname}", f"{bname} must explicitly declare matching compatible")
            self.assertEqual(b["usb_wan_d22_offload"], "unsupported", f"{bname} falsely claims USB D-22")
            self.assertEqual(b["dtb_smac0_port0_label"], "lan5", f"{bname} SMAC0 label mismatch")
            self.assertFalse(b["fttr_vlan_aware_tx_microcode"])
            self.assertFalse(b["permanent_rescue_partition"])

        self.assertEqual(boards["g100s-17n3"]["default_first_boot_lan_ip"], "192.168.100.1")
        self.assertEqual(boards["g100p-17n3-256m"]["default_first_boot_lan_ip"], "192.168.1.1")
        self.assertEqual(boards["g100p-17n6"]["default_first_boot_lan_ip"], "192.168.1.1")
        self.assertAlmostEqual(boards["g100s-17n3"]["ddr_non_cma_theoretical_mib"], 389.4375, places=4)
        self.assertTrue(boards["g100p-17n3-256m"]["heyang_write_blocked"])
        self.assertEqual(boards["g100p-17n6"]["fttr_capability"], "unsupported")
        self.assertEqual(
            boards["g100p-17n6"]["ga_board_qualification"],
            "experimental_until_real_hardware_signoff",
        )

    def test_07_policy_metadata_disjoint_masks_and_ct_mark_exclusive(self):
        pol = load_yaml("policy-metadata.yaml")
        ct = pol["conntrack_mark_contract"]
        self.assertTrue(ct["exclusive"])
        self.assertEqual(ct["free_bits_for_multiwan"], 0)
        self.assertTrue(ct["multiwan_write_forbidden"])
        self.assertEqual(int(ct["l7_app_drop_sentinel"], 16), 0x5300FFFE)
        self.assertEqual(int(ct["l7_app_drop_sentinel"], 16) & 0x00FF0000, 0)

        ct_masks = []
        ct_union = 0
        for field in ct["bit_layout"]:
            mask = int(field["mask"], 16)
            self.assertGreater(mask, 0)
            self.assertEqual(ct_union & mask, 0, f"overlapping ct->mark mask in {field['name']}")
            ct_union |= mask
            ct_masks.append((field["name"], mask))
        self.assertEqual(ct_union, 0xFFFFFFFF, "ct->mark layout must account for all 32 bits")

        # Canonical 32-bit meta mark layout aligned 1:1 with zwrt-fw/src/metadata.rs:48-56
        expected_meta = [
            ("multiwan_line_slot", "7:0", "META_MASK_MULTIWAN", 0x000000FF),
            ("proxy_bypass_plane", "15:8", "META_MASK_PROXY_BYPASS", 0x0000FF00),
            ("vpn_exemption_flags", "19:16", "META_MASK_VPN_EXEMPT", 0x000F0000),
            ("flowtable_gate_flags", "23:20", "META_MASK_FLOWTABLE_GATE", 0x00F00000),
            ("policy_generation_tag", "31:24", "META_MASK_POLICY_GEN", 0xFF000000),
        ]
        meta_layout = pol["packet_meta_mark_contract"]["bit_layout"]
        self.assertEqual(len(meta_layout), len(expected_meta))

        meta_masks = []
        meta_union = 0
        for field, (exp_name, exp_bits, exp_const, exp_mask) in zip(meta_layout, expected_meta):
            self.assertEqual(field["name"], exp_name)
            self.assertEqual(field["bits"], exp_bits)
            self.assertEqual(field["const_name"], exp_const)
            mask = int(field["mask"], 16)
            self.assertEqual(mask, exp_mask, f"meta mark mask mismatch for {exp_name}")
            self.assertEqual(meta_union & mask, 0, f"overlapping meta mark mask in {exp_name}")
            meta_union |= mask
            meta_masks.append((exp_name, mask))
        self.assertEqual(meta_union, 0xFFFFFFFF, "meta mark layout must cover all 32 bits cleanly")

        # Explicit pairwise disjointness verification across all slices
        for i in range(len(meta_masks)):
            for j in range(i + 1, len(meta_masks)):
                self.assertEqual(
                    meta_masks[i][1] & meta_masks[j][1],
                    0,
                    f"pairwise overlap between {meta_masks[i][0]} and {meta_masks[j][0]}",
                )

        # Preserve legacy TUN-XDP proxy bypass values 0x0100 / 0x0200 inside [15:8]
        proxy_slice = meta_layout[1]
        self.assertEqual(int(proxy_slice["legacy_values"]["proxy"], 16), 0x00000100)
        self.assertEqual(int(proxy_slice["legacy_values"]["direct"], 16), 0x00000200)
        self.assertEqual(int(proxy_slice["legacy_values"]["proxy"], 16) & ~0x0000FF00, 0)
        self.assertEqual(int(proxy_slice["legacy_values"]["direct"], 16) & ~0x0000FF00, 0)

        # Cross-verify YAML masks directly against zwrt-fw/src/metadata.rs constants
        metadata_rs = REPO_ROOT / "package" / "zte" / "zte-rs" / "crates" / "zwrt-fw" / "src" / "metadata.rs"
        self.assertTrue(metadata_rs.is_file(), f"missing Rust metadata contract: {metadata_rs}")
        rs_text = metadata_rs.read_text(encoding="utf-8")
        for _, _, const_name, exp_mask in expected_meta:
            m = re.search(rf"pub\s+const\s+{const_name}\s*:\s*u32\s*=\s*0x([0-9A-Fa-f_]+)\s*;", rs_text)
            self.assertIsNotNone(m, f"missing {const_name} in zwrt-fw/src/metadata.rs")
            rs_mask = int(m.group(1).replace("_", ""), 16)
            self.assertEqual(rs_mask, exp_mask, f"{const_name} drifted between Rust and policy-metadata.yaml")

        # Verify flowtable admission order uses bit20 META_FT_DENY_OFFLOAD (not stale bit16)
        admission_steps = "\n".join(pol["flowtable_admission_contract"]["admission_order"])
        self.assertIn("META_FT_DENY_OFFLOAD", admission_steps)
        self.assertIn("bit20", admission_steps)
        self.assertNotIn("bit16 bypass_hw_and_sw_flowtable", admission_steps)

        self.assertEqual(pol["rate_unit_contract"]["canonical_api_unit"], "bit/s")
        self.assertEqual(
            pol["multiwan_line_identity"]["patch_749_flush_contract"]["tuple_key"],
            ["ifindex", "vlan_id", "pppoe_sid"],
        )
        self.assertFalse(pol["flowtable_admission_contract"]["unlearn_semantics"]["sync_mac_hw_flow_delete_guaranteed"])

    def test_08_transaction_domains_unique_writers_and_ota_decoupled(self):
        tx = load_yaml("transaction-domains.yaml")
        classes = tx["authority_classes"]
        self.assertEqual(set(classes.keys()), {"managed", "structured", "external"})

        # Verify zero duplicate UCI config owners across managed + structured domains
        seen_uci = {}
        for cls_name in ("managed", "structured"):
            for dom in classes[cls_name]["domains"]:
                for cfg in dom.get("uci_configs", []):
                    self.assertNotIn(
                        cfg,
                        seen_uci,
                        f"duplicate authoritative writer for UCI '{cfg}': {seen_uci.get(cfg)} vs {dom['id']}",
                    )
                    seen_uci[cfg] = dom["id"]

        # Verify real UCI names fixed for lossless import
        imp = tx["lossless_uci_import_contract"]
        self.assertTrue(imp["reject_lossy_import_by_default"])
        self.assertEqual(imp["undeclared_field_drops_allowed"], 0)
        self.assertIn("pon", seen_uci)
        self.assertIn("sqm-npu", seen_uci)

        # P0-09: OTA boot confirm decoupled from LuCI ubus
        ota = tx["ota_and_upgrade_contract"]
        self.assertTrue(ota["boot_confirmation_probe"]["decoupled_from_luci_ubus"])
        self.assertIn("/api/v2/healthz", ota["boot_confirmation_probe"]["primary_probe"])
        self.assertFalse(ota["boot_confirmation_probe"]["wan_internet_required_for_confirm"])

    def test_09_cutover_gates_complete_and_zero_defect_metrics(self):
        cg = load_yaml("cutover-gates.yaml")
        gate_ids = [g["id"] for g in cg["gates"]]
        self.assertEqual(len(gate_ids), 16)
        self.assertEqual(set(gate_ids), VALID_GATES)

        metrics = cg["ga_zero_defect_metrics"]
        self.assertEqual(metrics["rom_core_discovery_coverage_pct"], 100)
        self.assertEqual(metrics["legacy_disposition_coverage_pct"], 100)
        self.assertEqual(metrics["undeclared_config_loss_max"], 0)
        self.assertEqual(metrics["orphaned_exec_files_max"], 0)
        self.assertEqual(metrics["duplicate_managed_writers_max"], 0)
        self.assertEqual(metrics["hw_capability_false_claims_max"], 0)
        self.assertFalse(cg["board_ga_qualification"]["g100p-17n6"]["ga_eligible"])

    def test_10_openapi_events_and_receipts_schemas(self):
        api = load_yaml("api/openapi.yaml")
        self.assertEqual(api["openapi"], "3.1.0")
        tc = api["x-transport-contract"]
        self.assertFalse(tc["query_token_auth_allowed"])
        self.assertEqual(tc["canonical_rate_unit"], "bit/s")
        self.assertEqual(tc["uds_socket_path"], "/run/ferro/apid.sock")
        self.assertEqual(tc["error_envelope_fields"], ["code", "message", "request_id", "details"])
        self.assertEqual(tc["error_code_casing"], "UPPER_SNAKE_CASE")
        self.assertEqual(tc["board_identity_fields"], ["board_id", "compatible"])

        required_paths = [
            "/api/v2/healthz",
            "/api/v2/auth/login",
            "/api/v2/auth/logout",
            "/api/v2/stream",
            "/api/v2/overview",
            "/api/v2/xray",
            "/api/v2/capabilities",
            "/api/v2/blackbox/frames",
            "/api/v2/blackbox/freeze",
            "/api/v2/blackbox/export",
            "/api/v2/tx/status",
            "/api/v2/tx/confirm",
            "/api/v2/tx/rollback",
            "/api/v2/tx/ledger",
            "/api/v2/clients",
            "/api/v2/traffic/limits",
            "/api/v2/traffic/apps/override",
            "/api/v2/wan/lines",
            "/api/v2/wan/flush",
            "/api/v2/wan/multiwan/redial",
            "/api/v2/wireless/radios",
            "/api/v2/wireless/ssids",
            "/api/v2/wireless/roaming",
            "/api/v2/wireless/fttr/laser",
            "/api/v2/security/rules",
            "/api/v2/security/ipsec",
            "/api/v2/security/wireguard",
            "/api/v2/security/vpn/pd0-reclaim",
            "/api/v2/services/ddns",
            "/api/v2/services/upnp",
            "/api/v2/services/storage",
            "/api/v2/lab/ab",
            "/api/v2/lab/hwdiag",
            "/api/v2/lab/probe/report",
            "/api/v2/storage/disks",
            "/api/v2/ota/status",
            "/api/v2/system/backup",
            "/api/v2/system/backup/archive",
            "/api/v2/system/backup/restore",
            "/api/v2/system/services",
            "/api/v2/system/ota/apply",
        ]
        for p in required_paths:
            self.assertIn(p, api["paths"], f"missing OpenAPI path: {p}")

        retired_txcfg_paths = [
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
        ]
        for p in retired_txcfg_paths:
            self.assertNotIn(p, api["paths"], f"retired txcfg/TOML path must not exist in OpenAPI: {p}")

        # Verify GET /api/v2/blackbox/export supports ?format=bin|json with F4BB binary + JSON
        bb_export = api["paths"]["/api/v2/blackbox/export"]["get"]
        fmt_params = [param for param in bb_export["parameters"] if param["name"] == "format"]
        self.assertEqual(len(fmt_params), 1, "/api/v2/blackbox/export must declare format query parameter")
        self.assertEqual(fmt_params[0]["in"], "query")
        self.assertEqual(fmt_params[0]["schema"]["enum"], ["bin", "json"])
        bb_200_content = bb_export["responses"]["200"]["content"]
        self.assertIn("application/octet-stream", bb_200_content)
        self.assertIn("F4BB", bb_200_content["application/octet-stream"]["schema"]["description"])
        self.assertIn("application/json", bb_200_content)

        # Verify POST and DELETE /api/v2/traffic/limits registered alongside GET
        self.assertIn("post", api["paths"]["/api/v2/traffic/limits"])
        self.assertIn("delete", api["paths"]["/api/v2/traffic/limits"])

        schemas = api["components"]["schemas"]
        for s in (
            "BoardIdentity",
            "ApiError",
            "SlotAllocationErrorDetails",
            "Receipt5D",
            "HealthResponse",
            "CapabilitiesResponse",
            "OverviewResponse",
            "BlackboxJsonExport",
            "WanFlushRequest",
            "WanFlushResponse",
            "OtaStatusResponse",
            "TxStatusResponse",
            "TxControlRequest",
            "TxControlResponse",
            "TxLedgerResponse",
            "SystemBackupStatusResponse",
            "TaskRecord",
            "RateLimitSpec",
        ):
            self.assertIn(s, schemas, f"missing OpenAPI schema: {s}")

        for retired_schema in ("TxChangeItem", "TxDiffRequest", "TxDiffResponse", "ImportReport"):
            self.assertNotIn(retired_schema, schemas, f"retired txcfg/TOML schema must not exist: {retired_schema}")

        for tx_schema in ("TxStatusResponse", "TxControlRequest", "TxControlResponse"):
            self.assertEqual(
                schemas[tx_schema]["properties"]["tx_kind"]["enum"],
                ["net_tx"],
                f"{tx_schema}.tx_kind must only allow ['net_tx']",
            )
        self.assertNotIn("txguard_state", schemas["TxStatusResponse"]["properties"])

        backup_props = schemas["SystemBackupStatusResponse"]["properties"]
        self.assertEqual(backup_props["config_source"]["const"], "native_uci")
        self.assertEqual(backup_props["backup_format"]["const"], "openwrt_tar_gz")
        self.assertIs(backup_props["secrets_redacted"]["const"], True)

        # Unified ApiError envelope check ({code, message, request_id, details}, UPPER_SNAKE_CASE)
        err_schema = schemas["ApiError"]
        self.assertEqual(err_schema["required"], ["code", "message", "request_id"])
        self.assertIn("details", err_schema["properties"])
        for code in err_schema["properties"]["code"]["enum"]:
            self.assertRegex(code, r"^[A-Z][A-Z0-9_]+$", f"non-UPPER_SNAKE_CASE error code: {code}")

        # Flat Receipt5D check (top_status PascalCase + 5 dimensions + health, no nested dimensions wrapper)
        r5d = schemas["Receipt5D"]
        self.assertEqual(r5d["x-wire-format"], "flat_object_no_nested_dimensions")
        self.assertNotIn("dimensions", r5d["properties"])
        for req_f in (
            "config_saved",
            "runtime_applied",
            "hw_programmed",
            "evidence_verified",
            "rollback_ready",
            "top_status",
            "stage",
            "health",
            "evidence",
            "freshness",
            "support",
        ):
            self.assertIn(req_f, r5d["required"], f"Receipt5D missing required flat field {req_f}")
        for status_val in r5d["properties"]["top_status"]["enum"]:
            self.assertRegex(status_val, r"^[A-Z][a-zA-Z]+$", f"top_status must be PascalCase: {status_val}")

        # Dual board identity check across schemas
        self.assertEqual(schemas["BoardIdentity"]["required"], ["board_id", "compatible"])
        for id_schema_name in (
            "HealthResponse",
            "CapabilitiesResponse",
            "OverviewResponse",
            "BlackboxJsonExport",
            "OtaStatusResponse",
            "SystemBackupStatusResponse",
            "TxLedgerResponse",
        ):
            req = schemas[id_schema_name]["required"]
            self.assertIn("board_id", req, f"{id_schema_name} missing required board_id")
            self.assertIn("compatible", req, f"{id_schema_name} missing required compatible")

        ev = load_yaml("api/events.yaml")
        auth_lc = ev["authentication_and_lifecycle"]
        self.assertTrue(auth_lc["cookie_only"])
        self.assertTrue(auth_lc["query_token_forbidden"])
        self.assertTrue(auth_lc["supports_last_event_id_resume"])
        self.assertEqual(auth_lc["default_retry_ms"], 2000)
        self.assertEqual(auth_lc["heartbeat_wire_format"], ": heartbeat\\n\\n")
        self.assertEqual(auth_lc["per_client_bounded_queue_depth"], 64)
        self.assertEqual(ev["sampling_schedule"]["zero_viewers"]["blackbox_128b_ring_hz"], 1.0)
        event_names = {item["event"] for item in ev["events"]}
        for required_ev in ("auth.revoked", "blackbox.event", "snapshot.delta", "hud.delta", "tx.state", "stream.resync", "stream.closed"):
            self.assertIn(required_ev, event_names, f"missing SSE event {required_ev}")
        for ev_name in event_names:
            self.assertNotIn("_", ev_name, f"SSE event name must use dot-separated lowercase, not underscore: {ev_name}")
            self.assertRegex(ev_name, r"^[a-z0-9]+(\.[a-z0-9]+)+$")

        rc = load_yaml("api/receipts.yaml")
        self.assertEqual(set(rc["orthogonal_dimensions"].keys()), {"stage", "health", "evidence", "freshness", "support"})
        self.assertEqual(rc["execution_receipt_5d"]["wire_layout"], "flat_json_object")
        self.assertEqual(rc["execution_receipt_5d"]["top_status_field"], "top_status")
        self.assertEqual(rc["execution_receipt_5d"]["top_status_casing"], "PascalCase")
        self.assertEqual(rc["execution_receipt_5d"]["forbidden_nested_wrapper"], "dimensions")
        self.assertEqual(rc["execution_receipt_5d"]["board_identity_companion_fields"], ["board_id", "compatible"])
        exec_fields = [f["name"] for f in rc["execution_receipt_5d"]["fields"]]
        self.assertEqual(
            exec_fields,
            ["config_saved", "runtime_applied", "hw_programmed", "evidence_verified", "rollback_ready"],
        )
        precedence = [item["status"] for item in rc["visual_precedence_order"]["order_highest_to_lowest"]]
        self.assertEqual(precedence[0], "Unsupported")
        self.assertEqual(precedence[-1], "Direct")

    def test_11_route_registry_api_prefixes_100pct_in_openapi(self):
        reg = load_yaml("route-registry.yaml")
        api = load_yaml("api/openapi.yaml")
        api_paths = set(api["paths"].keys())
        for dom in reg["domains"]:
            for route in dom["routes"]:
                for pref in route["api_prefixes"]:
                    norm = re.sub(r":([a-zA-Z0-9_]+)", r"{\1}", pref)
                    self.assertIn(
                        norm,
                        api_paths,
                        f"route {route['route']} references undocumented OpenAPI path {pref} (normalized {norm})",
                    )

    def test_12_zero_deprecated_intelligence_or_protocol_terms_in_docs_ferroos(self):
        # Verify zero retired zwrt-txcfg / txguard / TOML artifact residuals in docs/ferroos/**
        retired_txcfg_patterns = [
            re.compile(r"\bzwrt[-_]txcfg\b", re.IGNORECASE),
            re.compile(r"\bzwrt-config\.toml\b", re.IGNORECASE),
            re.compile(r"\btxguard\b", re.IGNORECASE),
            re.compile(r"\bferrofile\b", re.IGNORECASE),
            re.compile(r"\bferroprofile\b", re.IGNORECASE),
        ]
        for path in sorted(FERRO_DOCS.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for pat in retired_txcfg_patterns:
                hit = pat.search(text)
                self.assertIsNone(
                    hit,
                    f"retired txcfg/TOML term matched {pat.pattern!r} in {path.relative_to(REPO_ROOT)}: {hit.group(0) if hit else ''}",
                )

        # Case-insensitive word-boundary scan across all docs/ferroos/** ensuring zero banned terms.
        # (Legitimate multicast daemon 'omcproxy' does not match word-bounded MCP.)
        banned_patterns = [
            re.compile(r"\bAI\b", re.IGNORECASE),
            re.compile(r"\bMCP\b", re.IGNORECASE),
            re.compile(r"\bLLM\b", re.IGNORECASE),
            re.compile(r"\bAgent\b", re.IGNORECASE),
            re.compile(r"zte-mcp", re.IGNORECASE),
            re.compile(r"zte-agentd", re.IGNORECASE),
            re.compile(r"/api/v2/mcp", re.IGNORECASE),
            re.compile(r"大模型"),
            re.compile(r"智能体"),
            re.compile(r"问答"),
            re.compile(r"模型"),
        ]
        for path in sorted(FERRO_DOCS.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for pat in banned_patterns:
                scan_text = text
                if pat.pattern == r"\bAgent\b" and path.relative_to(FERRO_DOCS).as_posix() == "api/openapi.yaml":
                    # Exempt EasyMesh controller/agent role enum literals strictly by schema path and enum set.
                    scan_text = mask_easymesh_openapi_role_enum(text)
                hit = pat.search(scan_text)
                self.assertIsNone(
                    hit,
                    f"forbidden term matched {pat.pattern!r} in {path.relative_to(REPO_ROOT)}: {hit.group(0) if hit else ''}",
                )

    def test_12b_easymesh_agent_exemption_rejects_non_mesh_schemas(self):
        openapi_path = (FERRO_DOCS / "api" / "openapi.yaml").resolve()
        orig_lines = openapi_path.read_text(encoding="utf-8").splitlines()
        insert_idx = next(
            i for i, ln in enumerate(orig_lines) if ln.strip() == "WirelessRoamingPostRequest:"
        )
        # Advance to the properties block inside WirelessRoamingPostRequest
        while orig_lines[insert_idx].strip() != "properties:":
            insert_idx += 1
        bad_cases = [
            '        role: {type: string, enum: ["user", "agent"]}',
            '        role: {type: string, enum: ["controller", "agent"]}',
            '        description: agent',
        ]
        agent_re = re.compile(r"\bAgent\b", re.IGNORECASE)
        gates = load_ferro40_gates_module()
        orig_read_text = Path.read_text

        for bad_line in bad_cases:
            mutated = "\n".join(orig_lines[: insert_idx + 1] + [bad_line] + orig_lines[insert_idx + 1 :]) + "\n"
            self.assertIsNotNone(
                agent_re.search(mask_easymesh_openapi_role_enum(mutated)),
                f"registry masker must reject non-Mesh line: {bad_line}",
            )

            def fake_read_text(self, *args, _mut=mutated, **kwargs):
                if self.resolve() == openapi_path:
                    return _mut
                return orig_read_text(self, *args, **kwargs)

            with mock.patch.object(Path, "read_text", fake_read_text):
                ok, details = gates.gate_2_zero_ai_mcp()
            self.assertFalse(ok, f"gate_2_zero_ai_mcp must reject non-Mesh line: {bad_line}")
            self.assertTrue(details["errors"], f"expected violation details for: {bad_line}")

    def test_13_p002_headless_makefile_decoupling_and_ferro_api_wiring(self):
        dec = load_yaml("exec-decoupling.yaml")
        subpkgs = dec["headless_runtime_subpackages"]["packages"]
        subpkg_names = {p["name"] for p in subpkgs}
        for required_subpkg in (
            "zte-pon-core",
            "zte-pon-runtime",
            "zte-sqm-runtime",
            "zte-wifi7-runtime",
            "zte-iptv-runtime",
            "zte-roam-runtime",
            "ferro-base-defaults",
        ):
            self.assertIn(required_subpkg, subpkg_names, f"missing headless subpackage {required_subpkg}")

        for pkg in subpkgs:
            name = pkg["name"]
            legacy = pkg["replaces_runtime_from"]
            mk_text = (REPO_ROOT / pkg["source_makefile"]).read_text(encoding="utf-8")
            self.assertIn(f"define Package/{name}\n", mk_text)
            self.assertIn(f"define Package/{name}/install\n", mk_text)
            self.assertIn(f"$(eval $(call BuildPackage,{name}))", mk_text)
            self.assertIn(f"+{name}", mk_text, f"{legacy} must depend on +{name}")

            # Verify no LuCI/iStoreOS dependency on the headless runtime subpackage
            m_pkg = re.search(rf"define Package/{re.escape(name)}\n(.*?)\nendef", mk_text, re.DOTALL)
            self.assertIsNotNone(m_pkg)
            self.assertNotRegex(m_pkg.group(1), r"DEPENDS:=.*\+(?:luci-|istoreos-)")

            # Verify every owned file is installed by the runtime subpackage
            m_inst = re.search(rf"define Package/{re.escape(name)}/install\n(.*?)\nendef", mk_text, re.DOTALL)
            self.assertIsNotNone(m_inst)
            for owned in pkg["owns"]:
                self.assertIn(f"$(1){owned}", m_inst.group(1), f"{name}/install missing {owned}")

        # Verify zte-core/Makefile enables ferro-api (never cockpit/MCP/agentd) and installs Wave 1 hooks
        core_mk = (REPO_ROOT / "package" / "zte" / "zte-core" / "Makefile").read_text(encoding="utf-8")
        self.assertIn("--no-default-features --features production,ferro-api", core_mk)
        self.assertIn('$$1=="ferro-api"', core_mk)
        self.assertIn("/etc/config/ferroos", core_mk)
        for required_file in (
            "./files/etc/init.d/ferro-apid",
            "./files/etc/config/ferroos",
            "./files/etc/uci-defaults/13-ferro-migrate-early",
            "./files/etc/uci-defaults/95-ferro-migrate",
            "./files/etc/hotplug.d/iface/98-ferro-pkg-restore",
            "./files/etc/hotplug.d/ntp/98-ferro-pkg-restore",
        ):
            self.assertIn(required_file, core_mk)


if __name__ == "__main__":
    unittest.main()
