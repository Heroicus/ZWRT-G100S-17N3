#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Always-on host unit tests for EHT160 background_radar safety guard, G100S/G100P Wi-Fi lowlat parity migration (ferro-migrate S12-S14), hotplug guards, and SoC defaults (S04-S05)."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MIGRATE_EARLY = ROOT / "package/zte/zte-core/files/etc/uci-defaults/13-ferro-migrate-early"
MIGRATE_MAIN = ROOT / "package/zte/zte-core/files/etc/uci-defaults/95-ferro-migrate"
LOWLAT_INIT = ROOT / "target/linux/zte/zx279133/base-files/etc/init.d/g100s-lowlat"
HOTPLUG_FW4 = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/net/99-zte-wifi-fw4"
HOTPLUG_IEEE80211 = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/ieee80211/99-g100s-lowlat"

sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import parse_uci_file, run_applet

MU_EDCA_V213 = {
    "he_mu_edca_ac_vo_aifsn": "2",
    "he_mu_edca_ac_vo_ecwmin": "3",
    "he_mu_edca_ac_vo_ecwmax": "4",
    "he_mu_edca_ac_vo_timer": "2",
    "he_mu_edca_ac_vi_aifsn": "3",
    "he_mu_edca_ac_vi_ecwmin": "4",
    "he_mu_edca_ac_vi_ecwmax": "5",
    "he_mu_edca_ac_vi_timer": "2",
    "he_mu_edca_ac_be_aifsn": "3",
    "he_mu_edca_ac_be_ecwmin": "4",
    "he_mu_edca_ac_be_ecwmax": "7",
    "he_mu_edca_ac_be_timer": "2",
    "he_mu_edca_ac_bk_aifsn": "15",
    "he_mu_edca_ac_bk_ecwmin": "6",
    "he_mu_edca_ac_bk_ecwmax": "9",
    "he_mu_edca_ac_bk_timer": "8",
}

MU_EDCA_V212 = {
    "he_mu_edca_ac_vo_aifsn": "2",
    "he_mu_edca_ac_vo_ecwmin": "3",
    "he_mu_edca_ac_vo_ecwmax": "4",
    "he_mu_edca_ac_vo_timer": "4",
    "he_mu_edca_ac_vi_aifsn": "3",
    "he_mu_edca_ac_vi_ecwmin": "4",
    "he_mu_edca_ac_vi_ecwmax": "5",
    "he_mu_edca_ac_vi_timer": "4",
    "he_mu_edca_ac_be_aifsn": "6",
    "he_mu_edca_ac_be_ecwmin": "5",
    "he_mu_edca_ac_be_ecwmax": "7",
    "he_mu_edca_ac_be_timer": "8",
    "he_mu_edca_ac_bk_aifsn": "15",
    "he_mu_edca_ac_bk_ecwmin": "6",
    "he_mu_edca_ac_bk_ecwmax": "9",
    "he_mu_edca_ac_bk_timer": "8",
}

MU_EDCA_V20 = {
    "he_mu_edca_ac_vo_aifsn": "5",
    "he_mu_edca_ac_vo_ecwmin": "5",
    "he_mu_edca_ac_vo_ecwmax": "7",
    "he_mu_edca_ac_vo_timer": "8",
    "he_mu_edca_ac_vi_aifsn": "5",
    "he_mu_edca_ac_vi_ecwmin": "5",
    "he_mu_edca_ac_vi_ecwmax": "7",
    "he_mu_edca_ac_vi_timer": "8",
    "he_mu_edca_ac_be_aifsn": "8",
    "he_mu_edca_ac_be_ecwmin": "4",
    "he_mu_edca_ac_be_ecwmax": "10",
    "he_mu_edca_ac_be_timer": "8",
    "he_mu_edca_ac_bk_aifsn": "15",
    "he_mu_edca_ac_bk_ecwmin": "5",
    "he_mu_edca_ac_bk_ecwmax": "10",
    "he_mu_edca_ac_bk_timer": "8",
}


def mu_edca_for(radio: str, profile: dict) -> dict:
    return {f"wireless.{radio}.{k}": v for k, v in profile.items()}


def _write_uci_kv_to_files(cfg_dir: Path, kv: dict[str, str]):
    """Materialize flat `pkg.sec[.opt]=val` fixtures into real OpenWrt UCI files."""
    by_pkg: dict[str, dict[str, tuple[str, dict[str, str]]]] = {}
    section_order: dict[str, list[str]] = {}
    for key, val in kv.items():
        parts = key.split(".", 2)
        pkg = parts[0]
        sec = parts[1]
        by_pkg.setdefault(pkg, {})
        section_order.setdefault(pkg, [])
        if sec not in by_pkg[pkg]:
            default_type = sec[1:].split("[", 1)[0] if sec.startswith("@") else pkg
            by_pkg[pkg][sec] = (default_type, {})
            section_order[pkg].append(sec)
        if len(parts) == 2:
            _, opts = by_pkg[pkg][sec]
            by_pkg[pkg][sec] = (val, opts)
        else:
            by_pkg[pkg][sec][1][parts[2]] = val

    for pkg, order in section_order.items():
        lines: list[str] = []
        for sec in order:
            stype, opts = by_pkg[pkg][sec]
            if sec.startswith("@"):
                lines.append(f"config {stype}")
            else:
                lines.append(f"config {stype} '{sec}'")
            for k, v in opts.items():
                lines.append(f"\toption {k} '{v}'")
            lines.append("")
        (cfg_dir / pkg).write_text("\n".join(lines), encoding="utf-8")


def _read_uci_dir_as_kv(cfg_dir: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for path in sorted(cfg_dir.iterdir()):
        if not path.is_file():
            continue
        pkg = path.name
        parsed = parse_uci_file(path)
        for sec_key, sec_data in parsed.items():
            stype = str(sec_data.get(".type", ""))
            # For named sections, emit under the named key (skip duplicate @type[idx] alias)
            if sec_key.startswith("@") and ".name" in sec_data:
                continue
            out[f"{pkg}.{sec_key}"] = stype
            for k, v in sec_data.items():
                if k.startswith("."):
                    continue
                if isinstance(v, list):
                    out[f"{pkg}.{sec_key}.{k}"] = " ".join(v)
                else:
                    out[f"{pkg}.{sec_key}.{k}"] = str(v)
    return out


class Wifi160DefaultsAndLowlatTests(unittest.TestCase):
    def factory_wireless(self) -> dict:
        return {
            "system.@system[0]": "system",
            "wireless.radio0": "wifi-device",
            "wireless.radio0.type": "mac80211",
            "wireless.radio0.band": "2g",
            "wireless.radio0.channel": "1",
            "wireless.radio0.path": "test/phy",
            "wireless.radio0.htmode": "EHT20",
            "wireless.default_radio0": "wifi-iface",
            "wireless.default_radio0.device": "radio0",
            "wireless.default_radio0.mode": "ap",
            "wireless.default_radio0.ssid": "OpenWrt",
            "wireless.default_radio0.encryption": "none",
            "wireless.default_radio0.disabled": "1",
            "wireless.radio1": "wifi-device",
            "wireless.radio1.type": "mac80211",
            "wireless.radio1.band": "5g",
            "wireless.radio1.channel": "36",
            "wireless.radio1.path": "test/phy",
            "wireless.radio1.htmode": "EHT80",
            "wireless.default_radio1": "wifi-iface",
            "wireless.default_radio1.device": "radio1",
            "wireless.default_radio1.mode": "ap",
            "wireless.default_radio1.ssid": "OpenWrt",
            "wireless.default_radio1.encryption": "none",
            "wireless.default_radio1.disabled": "1",
        }

    def make_migrate_env(
        self,
        initial_kv: dict,
        *,
        board: str = "g100s-17n3",
        modes: str = "EHT160",
        staged: bool = False,
        has_phy: bool = True,
        create_wireless_file: bool = True,
        schema_version: int = 0,
    ):
        tmp = tempfile.TemporaryDirectory(prefix="ferro-wifi-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for sub in ("etc/config", "proc/device-tree", "tmp/.uci", "usr/sbin"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        if has_phy:
            (root / "sys/class/ieee80211/phy0").mkdir(parents=True, exist_ok=True)
        (root / "proc/device-tree/compatible").write_bytes(
            f"zte,{board}\0zte,zx279133\0".encode("utf-8")
        )
        (root / "etc/board.json").write_text(
            json.dumps(
                {
                    "wlan": {
                        "phy0": {
                            "path": "test/phy",
                            "info": {"bands": {"5G": {"modes": [modes]}}},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        (root / "etc/config/ferroos").write_text(
            f"config migration 'migration'\n\toption schema_version '{schema_version}'\n\toption last_firmware ''\n",
            encoding="utf-8",
        )

        # Mock /usr/sbin/zte-wifi7 so S14 managed MLO invocation is observable
        calls_file = root / "wifi7.calls"
        wifi7_mock = root / "usr/sbin/zte-wifi7"
        wifi7_mock.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{calls_file}"\n'
            'if [ "${MIGRATE_REPLY+set}" = "set" ]; then\n'
            '  printf "%s\\n" "$MIGRATE_REPLY"\n'
            'else\n'
            '  printf \'{"ok":true}\\n\'\n'
            'fi\n'
            'exit "${MIGRATE_RC:-0}"\n',
            encoding="utf-8",
        )
        wifi7_mock.chmod(0o755)

        cfg_dir = root / "etc/config"
        kv_copy = dict(initial_kv)
        if not create_wireless_file:
            kv_copy = {k: v for k, v in kv_copy.items() if not k.startswith("wireless.")}
        _write_uci_kv_to_files(cfg_dir, kv_copy)
        if staged:
            (root / "tmp/.uci/wireless").write_text("pending\n", encoding="utf-8")

        def run_with_rc(extra_env: dict | None = None):
            env = {**os.environ, **(extra_env or {})}
            proc = run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root), check=False, env=env)
            return proc.returncode, _read_uci_dir_as_kv(cfg_dir), proc.stderr

        def run_once(extra_env: dict | None = None):
            rc, state, stderr = run_with_rc(extra_env)
            self.assertEqual(rc, 0, f"ferro-migrate exited with rc={rc}: {stderr}")
            return state

        return run_once, run_with_rc, root, cfg_dir

    def run_migrate(self, initial_kv: dict, **kwargs) -> dict:
        run_once, _, _, _ = self.make_migrate_env(initial_kv, **kwargs)
        return run_once()

    def assert_mu_edca_monotonic_and_legal(self, out: dict, radio: str, label: str = ""):
        for field in ("aifsn", "ecwmin", "ecwmax", "timer"):
            vals = [int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_{field}"]) for ac in ("vo", "vi", "be", "bk")]
            self.assertEqual(vals, sorted(vals), f"{label} {radio} {field} non-monotonic: {vals}")
        for ac in ("vo", "vi", "be", "bk"):
            timer = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_timer"])
            ecwmin = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_ecwmin"])
            ecwmax = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_ecwmax"])
            aifsn = int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_aifsn"])
            self.assertGreaterEqual(timer, 1)
            self.assertLessEqual(timer, 255)
            self.assertLessEqual(ecwmin, ecwmax)
            self.assertLessEqual(ecwmax, 15)
            self.assertTrue(2 <= aifsn <= 15)
        ecwmax_vals = [int(out[f"wireless.{radio}.he_mu_edca_ac_{ac}_ecwmax"]) for ac in ("vo", "vi", "be", "bk")]
        self.assertTrue(
            ecwmax_vals[0] < ecwmax_vals[1] < ecwmax_vals[2] < ecwmax_vals[3],
            f"{label} {radio} ecwmax: {ecwmax_vals}",
        )

    def test_eht160_keeps_background_radar_unset_for_cn_dfs_boot_safety(self):
        out = self.run_migrate(self.factory_wireless())
        self.assertEqual(out.get("wireless.radio1.htmode"), "EHT160")
        self.assertNotIn("wireless.radio1.background_radar", out)
        self.assertNotIn("wireless.radio0.background_radar", out)
        self.assertEqual(out.get("ferroos.migration.schema_version"), "14")

    def test_non_eht160_does_not_enable_background_radar(self):
        out = self.run_migrate(self.factory_wireless(), modes="EHT80")
        self.assertEqual(out.get("wireless.radio1.htmode"), "EHT80")
        self.assertNotIn("wireless.radio1.background_radar", out)

    def test_scripts_mode_0755_and_sh_syntax(self):
        for script in (MIGRATE_EARLY, MIGRATE_MAIN, HOTPLUG_IEEE80211, LOWLAT_INIT, HOTPLUG_FW4):
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755, str(script))
            subprocess.run(["sh", "-n", str(script)], check=True)

    def test_fresh_install_applies_lowlat_parity_defaults_on_both_g100_boards(self):
        for board in ("g100s-17n3", "g100p-17n3-256m", "g100p-17n6"):
            out = self.run_migrate(self.factory_wireless(), board=board)
            self.assertEqual(out.get("wireless.radio1.htmode"), "EHT160", board)
            self.assertEqual(out.get("wireless.radio1.country"), "CN", board)
            self.assertEqual(out.get("wireless.radio0.country"), "CN", board)
            self.assertNotIn("wireless.radio1.background_radar", out)
            self.assertNotIn("wireless.radio0.background_radar", out)
            for idx in (0, 1):
                self.assertEqual(out.get(f"wireless.default_radio{idx}.ssid"), "ZWRT", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.encryption"), "none", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.disabled"), "0", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.ieee80211k"), "1", board)
                self.assertEqual(out.get(f"wireless.default_radio{idx}.bss_transition"), "1", board)
            self.assertEqual(out.get("ferroos.migration.schema_version"), "14", board)

            for radio in ("radio0", "radio1"):
                for key in mu_edca_for(radio, MU_EDCA_V213):
                    self.assertNotIn(key, out, f"{board}: {key}")
                self.assertIn("he_twt_responder=0", out.get(f"wireless.{radio}.hostapd_options", "").split())

            self.assertNotIn("wireless.radio1.tx_burst", out, board)
            self.assertNotIn("wireless.radio1.vht_txop_ps", out, board)
            self.assertNotIn("wireless.radio0.tx_burst", out)
            self.assertNotIn("wireless.radio0.vht_txop_ps", out)

            self.assertNotIn("wireless.default_radio1.dtim_period", out, board)
            self.assertEqual(out.get("wireless.default_radio1.uapsd"), "1", board)
            self.assertNotIn("wireless.default_radio0.dtim_period", out)
            self.assertNotIn("wireless.default_radio0.uapsd", out)

        # Fresh G100P-17N6 where 09-zte-mt76-mac pre-seeded country=CN + disabled=0 on radios
        kv_17n6 = self.factory_wireless()
        kv_17n6.update(
            {
                "wireless.radio0.zte_defaults_seeded": "1",
                "wireless.radio0.country": "CN",
                "wireless.radio0.disabled": "0",
                "wireless.radio0.htmode": "HE40",
                "wireless.radio1.zte_defaults_seeded": "1",
                "wireless.radio1.country": "CN",
                "wireless.radio1.disabled": "0",
                "wireless.radio1.htmode": "HE160",
            }
        )
        out_17n6 = self.run_migrate(kv_17n6, board="g100p-17n6")
        self.assertEqual(out_17n6.get("wireless.radio0.htmode"), "HE20")
        for idx in (0, 1):
            self.assertEqual(out_17n6.get(f"wireless.default_radio{idx}.ssid"), "ZWRT")
            self.assertEqual(out_17n6.get(f"wireless.default_radio{idx}.encryption"), "none")
            self.assertEqual(out_17n6.get(f"wireless.default_radio{idx}.disabled"), "0")

        # Preserved sysupgrade where user explicitly kept Wi-Fi disabled must NEVER be auto-enabled
        kv_disabled = self.factory_wireless()
        kv_disabled.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio0.disabled": "1",
                "wireless.radio1.disabled": "1",
                "wireless.default_radio0.ssid": "OpenWrt",
                "wireless.default_radio0.disabled": "1",
                "wireless.default_radio1.ssid": "OpenWrt",
                "wireless.default_radio1.disabled": "1",
            }
        )
        out_disabled = self.run_migrate(kv_disabled)
        for idx in (0, 1):
            self.assertEqual(out_disabled.get(f"wireless.radio{idx}.disabled"), "1")
            self.assertEqual(out_disabled.get(f"wireless.default_radio{idx}.disabled"), "1")
            self.assertEqual(out_disabled.get(f"wireless.default_radio{idx}.ssid"), "OpenWrt")

    def test_managed_mlo_s14_invokes_wifi7_helper_once_without_boot_loop(self):
        # Wave 1 S14 delegates managed zte_wifi7_mlo migration to `zte-wifi7 migrate-lowlat`,
        # logs warnings on failure without boot-looping, advances schema to 14, and never re-runs.
        kv = {
            "system.@system[0]": "system",
            "system.@system[0].g100s_wifi_mesh_init": "1",
            "system.@system[0].g100s_wifi_lowlat_v213": "1",
            "wireless.radio0": "wifi-device",
            "wireless.zte_wifi7_mlo": "wifi-iface",
            "wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2",
        }
        failures = [
            {"MIGRATE_RC": "1"},
            {"MIGRATE_REPLY": '{"ok":false,"error":"unknown command"}'},
            {"MIGRATE_REPLY": '{"ok":"true"}'},
            {"MIGRATE_REPLY": '{"nested":{"ok":true}}'},
            {"MIGRATE_REPLY": "invalid"},
            {"MIGRATE_REPLY": ""},
        ]
        for case in failures:
            with self.subTest(case=case):
                _, run_with_rc, root, _ = self.make_migrate_env(kv)
                rc, state, stderr = run_with_rc(case)
                self.assertEqual(rc, 0, "S14 must advance without boot-loop on helper error")
                self.assertIn("S14 warning", stderr)
                self.assertEqual(state.get("ferroos.migration.schema_version"), "14")
                self.assertEqual((root / "wifi7.calls").read_text().splitlines(), ["migrate-lowlat"])
                # Second run must NOT re-invoke zte-wifi7 (strict one-shot!)
                rc2, _, _ = run_with_rc(case)
                self.assertEqual(rc2, 0)
                self.assertEqual((root / "wifi7.calls").read_text().splitlines(), ["migrate-lowlat"])

        # Clean ok=true run produces zero S14 warnings and advances to schema 14
        _, run_with_rc, root, _ = self.make_migrate_env(kv)
        rc, state, stderr = run_with_rc({"MIGRATE_REPLY": '{"ok":true}'})
        self.assertEqual(rc, 0)
        self.assertNotIn("S14 warning", stderr)
        self.assertEqual(state.get("ferroos.migration.schema_version"), "14")
        self.assertEqual((root / "wifi7.calls").read_text().splitlines(), ["migrate-lowlat"])

    def test_smooth_upgrade_from_v212_and_legacy_v20_profiles(self):
        # 1. Config-preserving upgrade from v2.1.2
        kv = self.factory_wireless()
        kv.update(mu_edca_for("radio1", MU_EDCA_V212))
        kv.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "system.@system[0].g100s_wifi_lowlat_v212": "1",
                "wireless.radio1.hostapd_options": "foo=1",
                "wireless.default_radio1.dtim_period": "1",
                "wireless.default_radio1.uapsd": "0",
                "wireless.guest_5g": "wifi-iface",
                "wireless.guest_5g.device": "radio1",
                "wireless.guest_5g.mode": "ap",
                "wireless.guest_5g.ssid": "Guest5G",
                "wireless.zte_wifi7_mlo": "wifi-iface",
                "wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2",
                "wireless.zte_wifi7_mlo.ifname": "zte-mld0",
                "wireless.zte_wifi7_mlo.device": "radio0 radio1",
                "wireless.zte_wifi7_mlo.mode": "ap",
                "wireless.zte_wifi7_mlo.mlo": "1",
                "wireless.zte_wifi7_mlo.ssid": "HomeMLO",
            }
        )
        run_once, _, _, _ = self.make_migrate_env(kv)
        out = run_once()
        self.assertEqual(out.get("ferroos.migration.schema_version"), "14")
        for radio in ("radio0", "radio1"):
            for key in mu_edca_for(radio, MU_EDCA_V213):
                self.assertNotIn(key, out, key)
        self.assertEqual(out.get("wireless.radio1.hostapd_options"), "foo=1 he_twt_responder=0")
        self.assertEqual(out.get("wireless.radio0.hostapd_options"), "he_twt_responder=0")
        self.assertNotIn("wireless.radio1.tx_burst", out)
        self.assertNotIn("wireless.radio1.vht_txop_ps", out)
        self.assertNotIn("wireless.guest_5g.dtim_period", out)
        self.assertEqual(out.get("wireless.default_radio1.dtim_period"), "2")
        self.assertEqual(out.get("wireless.guest_5g.uapsd"), "1")
        self.assertEqual(out.get("wireless.default_radio1.uapsd"), "1")
        # zte_wifi7_mlo credentials/ownership remain preserved across runs
        for state in (out, run_once()):
            self.assertEqual(
                {k: v for k, v in state.items() if k.startswith("wireless.zte_wifi7_mlo")},
                {k: v for k, v in kv.items() if k.startswith("wireless.zte_wifi7_mlo")},
            )

        # 2. Config-preserving upgrade from v1.5.0
        kv_v150 = self.factory_wireless()
        kv_v150.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio0.country": "CN",
                "wireless.radio0.channel": "6",
                "wireless.radio1.country": "CN",
                "wireless.radio1.channel": "149",
                "wireless.radio1.htmode": "EHT160",
                "wireless.default_radio0.ssid": "HomeV150",
                "wireless.default_radio0.key": "secret1234",
                "wireless.default_radio0.encryption": "sae-mixed",
                "wireless.default_radio0.disabled": "0",
                "wireless.default_radio1.ssid": "HomeV150",
                "wireless.default_radio1.key": "secret1234",
                "wireless.default_radio1.encryption": "sae-mixed",
                "wireless.default_radio1.disabled": "0",
            }
        )
        out_v150 = self.run_migrate(kv_v150)
        self.assertEqual(out_v150.get("wireless.default_radio1.ssid"), "HomeV150")
        self.assertEqual(out_v150.get("wireless.default_radio1.key"), "secret1234")
        self.assertEqual(out_v150.get("wireless.radio1.channel"), "149")
        for radio in ("radio0", "radio1"):
            for key in mu_edca_for(radio, MU_EDCA_V213):
                self.assertNotIn(key, out_v150, f"v150-upgrade {key}")
            self.assertEqual(out_v150.get(f"wireless.{radio}.hostapd_options"), "he_twt_responder=0")
        self.assertNotIn("wireless.radio1.tx_burst", out_v150)
        self.assertNotIn("wireless.radio1.vht_txop_ps", out_v150)
        self.assertNotIn("wireless.default_radio1.dtim_period", out_v150)
        self.assertEqual(out_v150.get("wireless.default_radio1.uapsd"), "1")
        self.assertNotIn("wireless.default_radio0.dtim_period", out_v150)
        self.assertNotIn("wireless.default_radio0.uapsd", out_v150)

        # 3. Materialized full v2.0/v2.1/v2.1.3 legacy MU-EDCA profile is cleanly stripped on v6.0.2 upgrade
        kv_v20 = self.factory_wireless()
        kv_v20.update(mu_edca_for("radio0", MU_EDCA_V20))
        kv_v20.update(mu_edca_for("radio1", MU_EDCA_V213))
        kv_v20["wireless.radio1.tx_burst"] = "0"
        kv_v20["wireless.radio1.vht_txop_ps"] = "0"
        kv_v20["wireless.radio0.htmode"] = "EHT40"
        kv_v20["wireless.default_radio1.dtim_period"] = "1"
        kv_v20["system.@system[0].g100s_wifi_mesh_init"] = "1"
        out_v20 = self.run_migrate(kv_v20)
        for radio in ("radio0", "radio1"):
            for key in mu_edca_for(radio, MU_EDCA_V213):
                self.assertNotIn(key, out_v20, f"v20-upgrade {key}")
        self.assertNotIn("wireless.radio1.tx_burst", out_v20)
        self.assertNotIn("wireless.radio1.vht_txop_ps", out_v20)
        self.assertEqual(out_v20.get("wireless.radio0.htmode"), "EHT20")
        self.assertEqual(out_v20.get("wireless.default_radio1.dtim_period"), "2")

    def test_sysupgrade_preserves_every_explicit_user_override(self):
        kv = self.factory_wireless()
        kv.update(mu_edca_for("radio1", MU_EDCA_V212))
        kv.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "system.@system[0].g100s_wifi_lowlat_v212": "1",
                "wireless.radio1.country": "US",
                "wireless.radio1.htmode": "EHT80",
                "wireless.radio1.txpower": "20",
                "wireless.radio1.hostapd_options": "foo=1 he_twt_responder=1",
                "wireless.radio0.hostapd_options": "he_twt_responder=0",
                "wireless.radio1.tx_burst": "1.5",
                "wireless.radio1.vht_txop_ps": "1",
                "wireless.radio1.he_mu_edca_ac_vo_timer": "16",
                "wireless.radio1.he_mu_edca_ac_be_aifsn": "8",
                "wireless.radio1.he_mu_edca_ac_be_timer": "32",
                "wireless.radio0.he_mu_edca_ac_be_ecwmax": "10",
                "wireless.default_radio1.ssid": "MyHome5G",
                "wireless.default_radio1.disabled": "0",
                "wireless.default_radio1.dtim_period": "3",
                "wireless.default_radio1.uapsd": "1",
            }
        )
        out = self.run_migrate(kv)

        self.assertEqual(out["wireless.radio1.country"], "US")
        self.assertEqual(out["wireless.radio1.htmode"], "EHT80")
        self.assertEqual(out["wireless.radio1.txpower"], "20")
        self.assertEqual(out["wireless.radio1.hostapd_options"], "foo=1 he_twt_responder=1")
        self.assertEqual(out["wireless.radio0.hostapd_options"], "he_twt_responder=0")
        self.assertEqual(out["wireless.radio1.tx_burst"], "1.5")
        self.assertEqual(out["wireless.radio1.vht_txop_ps"], "1")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_vo_timer"], "16")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_be_aifsn"], "8")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_be_timer"], "32")
        self.assertEqual(out["wireless.radio0.he_mu_edca_ac_be_ecwmax"], "10")
        self.assertEqual(out["wireless.default_radio1.ssid"], "MyHome5G")
        self.assertEqual(out["wireless.default_radio1.disabled"], "0")
        self.assertEqual(out["wireless.default_radio1.dtim_period"], "3")
        self.assertEqual(out["wireless.default_radio1.uapsd"], "1")
        self.assertNotIn("wireless.radio1.background_radar", out)
        # User modified 3 fields on top of MU_EDCA_V212, so it no longer matches a stock preset and is preserved
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_vi_timer"], "4")
        self.assertEqual(out["wireless.radio1.he_mu_edca_ac_be_ecwmin"], "5")
        for key in mu_edca_for("radio0", MU_EDCA_V213):
            if key == "wireless.radio0.he_mu_edca_ac_be_ecwmax":
                continue
            self.assertNotIn(key, out, key)

        kv_manual = self.factory_wireless()
        kv_manual.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio1.he_mu_edca_ac_be_aifsn": "6",
                "wireless.radio1.he_mu_edca_ac_vo_timer": "4",
                "wireless.radio1.he_mu_edca_ac_vi_timer": "4",
                "wireless.radio1.he_mu_edca_ac_be_timer": "8",
            }
        )
        out_manual = self.run_migrate(kv_manual)
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_be_aifsn"], "6")
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_vo_timer"], "4")
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_vi_timer"], "4")
        self.assertEqual(out_manual["wireless.radio1.he_mu_edca_ac_be_timer"], "8")
        self.assertNotIn("wireless.radio1.he_mu_edca_ac_vo_aifsn", out_manual)
        self.assertNotIn("wireless.radio1.he_mu_edca_ac_bk_timer", out_manual)

        kv_alias = self.factory_wireless()
        kv_alias.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.radio1.tx_queue_data2_burst": "2.5",
                "wireless.default_radio1.uapsd_advertisement_enabled": "1",
            }
        )
        out_alias = self.run_migrate(kv_alias)
        self.assertEqual(out_alias.get("wireless.radio1.tx_queue_data2_burst"), "2.5")
        self.assertNotIn("wireless.radio1.tx_burst", out_alias)
        self.assertEqual(out_alias.get("wireless.default_radio1.uapsd_advertisement_enabled"), "1")
        self.assertNotIn("wireless.default_radio1.uapsd", out_alias)
        self.assertNotIn("wireless.default_radio1.dtim_period", out_alias)

    def test_dynamic_radio_discovery_handles_non_radio1_names_hwmode_channel_and_6g(self):
        kv = {
            "system.@system[0]": "system",
            "system.@system[0].g100s_wifi_mesh_init": "1",
            "wireless.wifi24": "wifi-device",
            "wireless.wifi24.type": "mac80211",
            "wireless.wifi24.hwmode": "11g",
            "wireless.wifi5a": "wifi-device",
            "wireless.wifi5a.type": "mac80211",
            "wireless.wifi5a.band": "5g",
            "wireless.wifi5b": "wifi-device",
            "wireless.wifi5b.type": "mac80211",
            "wireless.wifi5b.channel": "149",
            "wireless.wifi6g": "wifi-device",
            "wireless.wifi6g.type": "mac80211",
            "wireless.wifi6g.band": "6g",
            "wireless.wifi6g.channel": "37",
            "wireless.ap24": "wifi-iface",
            "wireless.ap24.device": "wifi24",
            "wireless.ap24.mode": "ap",
            "wireless.ap5a": "wifi-iface",
            "wireless.ap5a.device": "wifi5a",
            "wireless.ap5a.mode": "ap",
            "wireless.sta5a": "wifi-iface",
            "wireless.sta5a.device": "wifi5a",
            "wireless.sta5a.mode": "sta",
            "wireless.@wifi-iface[3]": "wifi-iface",
            "wireless.@wifi-iface[3].device": "wifi5b",
            "wireless.ap6g": "wifi-iface",
            "wireless.ap6g.device": "wifi6g",
            "wireless.ap6g.mode": "ap",
        }
        out = self.run_migrate(kv)

        for radio in ("wifi24", "wifi5a", "wifi5b"):
            for key in mu_edca_for(radio, MU_EDCA_V213):
                self.assertNotIn(key, out, key)
            self.assertEqual(out.get(f"wireless.{radio}.hostapd_options"), "he_twt_responder=0")

        for radio5 in ("wifi5a", "wifi5b"):
            self.assertNotIn(f"wireless.{radio5}.tx_burst", out)
            self.assertNotIn(f"wireless.{radio5}.vht_txop_ps", out)
        self.assertNotIn("wireless.wifi24.tx_burst", out)
        self.assertNotIn("wireless.wifi24.vht_txop_ps", out)

        for ap5 in ("ap5a", "@wifi-iface[3]"):
            self.assertNotIn(f"wireless.{ap5}.dtim_period", out, ap5)
            self.assertEqual(out.get(f"wireless.{ap5}.uapsd"), "1", ap5)
        for untouched_if in ("ap24", "sta5a", "ap6g"):
            self.assertNotIn(f"wireless.{untouched_if}.dtim_period", out)
            self.assertNotIn(f"wireless.{untouched_if}.uapsd", out)

        for k in out:
            self.assertFalse(k.startswith("wireless.wifi6g.he_mu_edca_"), k)
        self.assertNotIn("wireless.wifi6g.hostapd_options", out)
        self.assertNotIn("wireless.wifi6g.tx_burst", out)
        self.assertNotIn("wireless.wifi6g.vht_txop_ps", out)

    def test_second_run_is_strictly_idempotent_with_no_wireless_commit(self):
        run_once, _, _, cfg_dir = self.make_migrate_env(self.factory_wireless())
        first = run_once()
        self.assertEqual(first.get("ferroos.migration.schema_version"), "14")
        self.assertNotIn("wireless.default_radio1.dtim_period", first)
        self.assertEqual(first.get("wireless.radio1.hostapd_options"), "he_twt_responder=0")

        # User later deletes/edits lowlat options and reverts htmode & uapsd=0
        mutated = {k: v for k, v in first.items() if k.startswith("wireless.")}
        mutated.pop("wireless.radio1.hostapd_options", None)
        mutated["wireless.default_radio1.uapsd"] = "0"
        mutated["wireless.radio1.vht_txop_ps"] = "1"
        mutated["wireless.radio1.htmode"] = "EHT80"
        _write_uci_kv_to_files(cfg_dir, mutated)
        before_bytes = (cfg_dir / "wireless").read_bytes()

        second = run_once()
        self.assertEqual((cfg_dir / "wireless").read_bytes(), before_bytes)
        self.assertEqual(second.get("wireless.default_radio1.uapsd"), "0")
        self.assertEqual(second.get("wireless.radio1.htmode"), "EHT80")

    def test_usteer_staged_guard_preserves_rom_and_applies_once_unstaged(self):
        base = {**self.factory_wireless(), "system.@system[0].g100s_wifi_lowlat_v213": "1"}
        run_once, _, root, cfg_dir = self.make_migrate_env(base)
        for d in ("etc/config", "rom/etc/config"):
            (root / d).mkdir(parents=True, exist_ok=True)
            (root / d / "usteer").write_text("config usteer\n", encoding="utf-8")
        staged = root / "tmp/.uci/usteer"
        staged.write_text("pending\n", encoding="utf-8")

        run_once()
        # Staged /tmp/.uci/usteer prevents mutating /etc/config/usteer
        self.assertEqual((cfg_dir / "usteer").read_bytes(), (root / "rom/etc/config/usteer").read_bytes())

        # Clearing staged file and running S12 populates passive ROM defaults atomically
        staged.unlink()
        (cfg_dir / "ferroos").write_text(
            "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
            encoding="utf-8",
        )
        retried = run_once()
        self.assertEqual(retried.get("usteer.@usteer[0].min_snr"), "0")
        self.assertEqual(retried.get("usteer.@usteer[0].band_steering_interval"), "120000")
        self.assertEqual(retried.get("usteer.@usteer[0].band_steering_min_snr"), "-60")

    def test_lowlat_migration_guards_board_staged_and_iface_mode(self):
        # 1. Non-G100 board leaves wireless untouched
        base = self.factory_wireless()
        run_other, _, _, cfg_other = self.make_migrate_env(base, board="other-board")
        before_other = (cfg_other / "wireless").read_bytes()
        run_other()
        self.assertEqual((cfg_other / "wireless").read_bytes(), before_other)

        # 2. Staged uncommitted /tmp/.uci/wireless defers S13 cleanly, leaving wireless untouched
        #    and NOT stamping schema 14, so clearing staged file retries automatically.
        run_staged, run_staged_rc, root_staged, cfg_staged = self.make_migrate_env(
            {**base, "system.@system[0].g100s_wifi_mesh_init": "1"},
            staged=True,
        )
        before_staged = (cfg_staged / "wireless").read_bytes()
        rc_staged, state_staged, stderr_staged = run_staged_rc()
        self.assertNotEqual(rc_staged, 0, "Staged /tmp/.uci/wireless with PHY must defer S13")
        self.assertIn("S13 deferred", stderr_staged)
        self.assertEqual((cfg_staged / "wireless").read_bytes(), before_staged)
        self.assertNotEqual(state_staged.get("ferroos.migration.schema_version"), "14")

        # Clearing staged file and retrying completes S13->S14 cleanly without manual schema reset
        (root_staged / "tmp/.uci/wireless").unlink()
        out_retry = run_staged()
        self.assertEqual(out_retry.get("wireless.default_radio1.uapsd"), "1")
        self.assertNotIn("wireless.default_radio1.dtim_period", out_retry)
        self.assertEqual(out_retry.get("ferroos.migration.schema_version"), "14")

        # 2b. PHY-less board advances schema cleanly with zero boot loop
        run_nophy, _, _, cfg_nophy = self.make_migrate_env({}, has_phy=False, create_wireless_file=False)
        out_nophy = run_nophy()
        self.assertEqual(out_nophy.get("ferroos.migration.schema_version"), "14")
        self.assertFalse((cfg_nophy / "wireless").exists())

        # 3. default_radio1 in sta mode skips AP-only dtim_period/uapsd, still tunes radio1 he_twt_responder=0
        kv_sta = {**base, "system.@system[0].g100s_wifi_mesh_init": "1", "wireless.default_radio1.mode": "sta"}
        out_sta = self.run_migrate(kv_sta)
        self.assertNotIn("wireless.radio1.he_mu_edca_ac_vo_aifsn", out_sta)
        self.assertEqual(out_sta.get("wireless.radio1.hostapd_options"), "he_twt_responder=0")
        self.assertNotIn("wireless.radio1.tx_burst", out_sta)
        self.assertNotIn("wireless.radio1.vht_txop_ps", out_sta)
        self.assertNotIn("wireless.default_radio1.dtim_period", out_sta)
        self.assertNotIn("wireless.default_radio1.uapsd", out_sta)

        # 4. Custom MLO AP skips AP-only dtim_period/uapsd while never writing destructive tx_burst=0
        out_mlo = self.run_migrate({**base, "wireless.default_radio1.mlo": "1"})
        self.assertEqual(out_mlo.get("wireless.default_radio1.mlo"), "1")
        self.assertNotIn("wireless.default_radio1.dtim_period", out_mlo)
        self.assertNotIn("wireless.default_radio1.uapsd", out_mlo)
        self.assertNotIn("wireless.radio1.tx_burst", out_mlo)

    def test_lowlat_pins_mt76_tx_threads_to_cpu1_and_skips_cleanly(self):
        subprocess.run(["sh", "-n", str(LOWLAT_INIT)], check=True)
        init_src = LOWLAT_INIT.read_text(encoding="utf-8")
        self.assertIn("USE_PROCD=1", init_src)
        self.assertIn('procd_set_param command "$LOWLAT_BIN" daemon', init_src)
        self.assertNotIn("taskset", init_src)

        lowlat_rs = (ROOT / "package/zte/zte-rs/crates/zte-npu-ctl/src/lowlat.rs").read_text(encoding="utf-8")
        self.assertIn('pub const WIFI_KTHREAD_COMMS: &str = "mt76-tx*";', lowlat_rs)
        self.assertIn('"--kthread-only"', lowlat_rs)
        self.assertIn("run_cpupin(", lowlat_rs)
        self.assertIn("restore_defaults(", lowlat_rs)

    def test_ieee80211_and_net_hotplug_trigger_lowlat_reload_and_respect_stopped_guard(self):
        for script in (HOTPLUG_IEEE80211, HOTPLUG_FW4):
            subprocess.run(["sh", "-n", str(script)], check=True)

        with tempfile.TemporaryDirectory(prefix="lowlat-hp-") as tmp:
            root = Path(tmp)
            call_log = root / "lowlat.log"
            stopped = root / "g100s-lowlat.stopped"
            mock_init = root / "g100s-lowlat"
            mock_init.write_text(
                '#!/bin/sh\n[ "$1" = "enabled" ] && exit "${LOWLAT_ENABLED:-0}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_init.chmod(0o755)
            mock_bin = root / "zte-lowlat"
            mock_bin.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{call_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)

            base_env = dict(
                os.environ,
                LOWLAT_BIN=str(mock_bin),
                LOWLAT_INIT=str(mock_init),
                LOWLAT_STOPPED=str(stopped),
            )

            for action in ("add", "change"):
                call_log.write_text("", encoding="utf-8")
                subprocess.run(
                    ["sh", str(HOTPLUG_IEEE80211)],
                    env=dict(base_env, ACTION=action, LOWLAT_ENABLED="0"),
                    check=True,
                    timeout=5,
                )
                self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["reload"])

            stopped.write_text("", encoding="utf-8")
            for action in ("add", "change"):
                call_log.write_text("", encoding="utf-8")
                subprocess.run(
                    ["sh", str(HOTPLUG_IEEE80211)],
                    env=dict(base_env, ACTION=action, LOWLAT_ENABLED="0"),
                    check=True,
                    timeout=5,
                )
                self.assertEqual(call_log.read_text(encoding="utf-8"), "", f"stopped guard failed on {action}")

            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(base_env, ACTION="add", INTERFACE="phy0-ap0", LOWLAT_ENABLED="0"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["notify-wifi-add --fw4-only"])
            stopped.unlink()

            call_log.write_text("", encoding="utf-8")
            subprocess.run(
                ["sh", str(HOTPLUG_IEEE80211)],
                env=dict(base_env, ACTION="add", LOWLAT_ENABLED="1"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")
            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(base_env, ACTION="add", INTERFACE="zte-mld0", LOWLAT_ENABLED="1"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["notify-wifi-add --fw4-only"])

            call_log.write_text("", encoding="utf-8")
            subprocess.run(
                ["sh", str(HOTPLUG_IEEE80211)],
                env=dict(base_env, ACTION="remove", LOWLAT_ENABLED="0"),
                check=True,
                timeout=5,
            )
            subprocess.run(
                ["sh", str(HOTPLUG_FW4)],
                env=dict(base_env, ACTION="remove", INTERFACE="phy0-ap0", LOWLAT_ENABLED="0"),
                check=True,
                timeout=5,
            )
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")

    def test_mlo_ownership_rejects_unverified_sections_and_preserves_2g_peer_compatibility(self):
        # 1. Foreign / legacy zte_wifi7_mlo MUST NOT be touched or sent to zte-wifi7 migrate-lowlat
        for case_name, extra in (
            ("missing_owner", {}),
            ("legacy_owner", {"wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v1", "wireless.zte_wifi7_mlo.ifname": "zte-mld0"}),
            ("managed_owner", {"wireless.zte_wifi7_mlo.zte_owner": "zte-wifi7-v2", "wireless.zte_wifi7_mlo.ifname": "zte-mld0"}),
        ):
            kv = self.factory_wireless()
            kv.update(
                {
                    "system.@system[0].g100s_wifi_mesh_init": "1",
                    "wireless.zte_wifi7_mlo": "wifi-iface",
                    "wireless.zte_wifi7_mlo.device": "radio0 radio1",
                    "wireless.zte_wifi7_mlo.mode": "ap",
                    "wireless.zte_wifi7_mlo.mlo": "1",
                    "wireless.zte_wifi7_mlo.ssid": "UserMLO",
                }
            )
            kv.update(extra)
            _, run_with_rc, root, _ = self.make_migrate_env(kv)
            rc, out, _ = run_with_rc({"MIGRATE_RC": "1"})
            self.assertEqual(rc, 0, case_name)
            managed = extra.get("wireless.zte_wifi7_mlo.zte_owner") == "zte-wifi7-v2"
            self.assertEqual((root / "wifi7.calls").exists(), managed, case_name)
            self.assertNotIn("wireless.zte_wifi7_mlo.dtim_period", out, case_name)
            self.assertNotIn("wireless.zte_wifi7_mlo.uapsd", out, case_name)

        # 2. Matching 2.4 GHz peer AP with explicit dtim_period=3 and uapsd=0 prevents conflicting 5G values
        kv_peer = self.factory_wireless()
        kv_peer.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.default_radio0.ssid": "DualHome",
                "wireless.default_radio0.network": "lan",
                "wireless.default_radio0.dtim_period": "3",
                "wireless.default_radio0.uapsd": "0",
                "wireless.default_radio1.ssid": "DualHome",
                "wireless.default_radio1.network": "lan",
                "wireless.guest_5g": "wifi-iface",
                "wireless.guest_5g.device": "radio1",
                "wireless.guest_5g.mode": "ap",
                "wireless.guest_5g.network": "lan",
                "wireless.guest_5g.ssid": "Guest5G",
            }
        )
        out_peer = self.run_migrate(kv_peer)
        self.assertNotIn("wireless.default_radio1.dtim_period", out_peer)
        self.assertNotIn("wireless.default_radio1.uapsd", out_peer)
        self.assertEqual(out_peer.get("wireless.default_radio0.dtim_period"), "3")
        self.assertEqual(out_peer.get("wireless.default_radio0.uapsd"), "0")
        self.assertNotIn("wireless.guest_5g.dtim_period", out_peer)
        self.assertEqual(out_peer.get("wireless.guest_5g.uapsd"), "1")

        # 2b. 2.4 GHz peer with uapsd_advertisement_enabled=off only -> 5 GHz skips uapsd=1
        kv_peer_u = self.factory_wireless()
        kv_peer_u.update(
            {
                "system.@system[0].g100s_wifi_mesh_init": "1",
                "wireless.default_radio0.ssid": "DualHome",
                "wireless.default_radio0.uapsd_advertisement_enabled": "off",
                "wireless.default_radio1.ssid": "DualHome",
            }
        )
        out_peer_u = self.run_migrate(kv_peer_u)
        self.assertNotIn("wireless.default_radio1.dtim_period", out_peer_u)
        self.assertNotIn("wireless.default_radio1.uapsd", out_peer_u)

    def test_lowlat_stop_reload_serialization_and_stopped_marker(self):
        with tempfile.TemporaryDirectory(prefix="lowlat-race-") as tmp:
            root = Path(tmp)
            stopped = root / "g100s-lowlat.stopped"
            call_log = root / "lowlat.log"
            mock_bin = root / "zte-lowlat"
            mock_bin.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{call_log}"\nexit 0\n',
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)
            base_snippet = (
                f'LOWLAT_BIN="{mock_bin}"\n'
                f'LOWLAT_STOPPED="{stopped}"\n'
                'procd_open_instance() { :; }\n'
                'procd_set_param() { :; }\n'
                'procd_close_instance() { :; }\n'
                f'. "{LOWLAT_INIT}"\n'
                'is_ram_rescue() { return 1; }\n'
            )

            subprocess.run(["sh", "-c", base_snippet + "stop_service\n"], check=True, timeout=5)
            self.assertTrue(stopped.exists())
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["stop"])

            call_log.write_text("", encoding="utf-8")
            subprocess.run(["sh", "-c", base_snippet + "reload_service\n"], check=True, timeout=5)
            self.assertTrue(stopped.exists(), "reload_service() must never remove stopped marker")
            self.assertEqual(call_log.read_text(encoding="utf-8"), "")

            subprocess.run(["sh", "-c", base_snippet + "start_service\nreload_service\n"], check=True, timeout=5)
            self.assertFalse(stopped.exists(), "start_service() must clear stopped marker")
            self.assertEqual(call_log.read_text(encoding="utf-8").splitlines(), ["reload"])

    def test_sr1010_and_soc_accel_defaults_preserve_explicit_config(self):
        def run_accel(initial_kv: dict, *, schema_version: int = 0):
            kv = {
                "firewall.@defaults[0]": "defaults",
                "network.@globals[0]": "globals",
                "system.@system[0]": "system",
                **initial_kv,
            }
            return self.run_migrate(kv, board="zx279133-sr1010", has_phy=False, create_wireless_file=False, schema_version=schema_version)

        # 1) Fresh install sets offload defaults & packet_steering=0
        out = run_accel({})
        self.assertEqual(out.get("firewall.@defaults[0].flow_offloading"), "1")
        self.assertEqual(out.get("firewall.@defaults[0].flow_offloading_hw"), "1")
        self.assertEqual(out.get("network.@globals[0].packet_steering"), "0")
        self.assertEqual(out.get("ferroos.migration.schema_version"), "14")

        # 2) Explicit user acceleration settings preserved
        explicit = {
            "firewall.@defaults[0].flow_offloading": "0",
            "firewall.@defaults[0].flow_offloading_hw": "0",
            "network.@globals[0].packet_steering": "1",
        }
        out_exp = run_accel(explicit)
        self.assertEqual(out_exp.get("firewall.@defaults[0].flow_offloading"), "0")
        self.assertEqual(out_exp.get("firewall.@defaults[0].flow_offloading_hw"), "0")
        self.assertEqual(out_exp.get("network.@globals[0].packet_steering"), "1")

        # 3) Explicit software-only offloading or flow_offloading='0' alone never injects flow_offloading_hw='1'
        for fw_kv in (
            {"firewall.@defaults[0].flow_offloading": "1", "firewall.@defaults[0].flow_offloading_hw": "0"},
            {"firewall.@defaults[0].flow_offloading": "1"},
            {"firewall.@defaults[0].flow_offloading": "0"},
        ):
            out_fw = run_accel(fw_kv)
            self.assertEqual(out_fw.get("firewall.@defaults[0].flow_offloading"), fw_kv["firewall.@defaults[0].flow_offloading"])
            self.assertEqual(out_fw.get("firewall.@defaults[0].flow_offloading_hw"), fw_kv.get("firewall.@defaults[0].flow_offloading_hw"))
            self.assertEqual(out_fw.get("network.@globals[0].packet_steering"), "0")

        # 4) Explicit packet_steering='2' preserved while unset offload gets default 1/1
        out_ps = run_accel({"network.@globals[0].packet_steering": "2"})
        self.assertEqual(out_ps.get("firewall.@defaults[0].flow_offloading"), "1")
        self.assertEqual(out_ps.get("firewall.@defaults[0].flow_offloading_hw"), "1")
        self.assertEqual(out_ps.get("network.@globals[0].packet_steering"), "2")

        # 5) Already at schema 14 leaves explicit settings untouched
        out_again = run_accel(
            {"firewall.@defaults[0].flow_offloading": "0", "network.@globals[0].packet_steering": "1"},
            schema_version=14,
        )
        self.assertEqual(out_again.get("firewall.@defaults[0].flow_offloading"), "0")
        self.assertEqual(out_again.get("network.@globals[0].packet_steering"), "1")


if __name__ == "__main__":
    unittest.main()
