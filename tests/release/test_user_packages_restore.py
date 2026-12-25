#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Contracts & regression tests for Wave 1 sysupgrade (ferro-upgrade), pkg-restore (ferro-pkg-restore), and migration (ferro-migrate)."""
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "package/base-files/files"
ZTE_CORE_FILES = ROOT / "package/zte/zte-core/files"
SYSUPGRADE_PATH = BASE / "sbin/sysupgrade"
TAR_SH_PATH = BASE / "lib/upgrade/tar.sh"
KEEP_FERROOS_PATH = ROOT / "target/linux/zte/zx279133/base-files/lib/upgrade/keep.d/ferroos"
HOTPLUG_PKG_IFACE = ZTE_CORE_FILES / "etc/hotplug.d/iface/98-ferro-pkg-restore"
HOTPLUG_PKG_NTP = ZTE_CORE_FILES / "etc/hotplug.d/ntp/98-ferro-pkg-restore"

SYSUPGRADE = SYSUPGRADE_PATH.read_text(encoding="utf-8")
RESTORE = (BASE / "usr/sbin/restore-user-packages").read_text(encoding="utf-8")
INIT = (BASE / "etc/init.d/restore-user-packages").read_text(encoding="utf-8")

sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import parse_uci_file, run_applet


class UserPackageRestoreContract(unittest.TestCase):
    def test_sysupgrade_delegates_to_ferro_upgrade_and_preserves_packages(self):
        subprocess.run(["sh", "-n", str(SYSUPGRADE_PATH)], check=True)
        # Flash mode passes include_upgrade_bins=1 (`--profile upgrade`), Web backup (-b) passes 0 (`--profile web-config`).
        self.assertIn('FERRO_UPGRADE=/usr/sbin/ferro-upgrade', SYSUPGRADE)
        self.assertIn('create_backup_archive "$CONF_TAR" 1', SYSUPGRADE)
        self.assertIn('create_backup_archive "$CONF_BACKUP" 0', SYSUPGRADE)
        self.assertIn('"$tool" pack "$@" --output', SYSUPGRADE)
        self.assertIn('"$tool" list "$@"', SYSUPGRADE)
        self.assertIn('"$tool" unpack --mode live-restore --target / "$CONF_RESTORE"', SYSUPGRADE)
        self.assertIn('"$tool" verify --mode upgrade', SYSUPGRADE)
        # -l must always include /etc/backup/installed_packages.txt
        self.assertIn('grep -Fxq "$INSTALLED_PACKAGES" "$CONFFILES"', SYSUPGRADE)
        # Dead shell tar_print_member loop is gone
        self.assertNotIn('tar_print_member', SYSUPGRADE)

    def test_sysupgrade_transit_itb_fallback_without_ferro_upgrade(self):
        # Rescue transit.itb omits zte-core/ferro-upgrade; sysupgrade -f/-T must still work
        # via BusyBox gunzip -t + tar tzf fallback and reject corrupt archives.
        self.assertIn('gunzip -t "$CONF_TMP"', SYSUPGRADE)
        self.assertIn('tar tzf "$CONF_TMP"', SYSUPGRADE)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good_tgz = root / "good.tar.gz"
            bad_tgz = root / "bad.tar.gz"
            sample = root / "sample.txt"
            sample.write_text("ok\n", encoding="utf-8")
            with tarfile.open(good_tgz, "w:gz") as tf:
                tf.add(sample, arcname="etc/config/system")
            bad_tgz.write_bytes(b"\x1f\x8b\x08\x00corrupt-gzip-payload")

            snippet = r'''
set -eu
CONF_IMAGE="$1"
CONF_TAR="$2"
TEST="$3"
CONF_TMP="${CONF_TAR}.new.$$"
cat "$CONF_IMAGE" > "$CONF_TMP"
if ! gunzip -t "$CONF_TMP" 2>/dev/null || ! tar tzf "$CONF_TMP" >/dev/null 2>&1; then
    rm -f "$CONF_TMP"
    exit 1
fi
if [ "$TEST" -eq 1 ]; then
    rm -f "$CONF_TMP"
else
    mv -f "$CONF_TMP" "$CONF_TAR"
fi
'''
            staged = root / "sysupgrade.tgz"
            # -T -f valid archive passes and leaves no staged file
            res_test = subprocess.run(["sh", "-c", snippet, "_", str(good_tgz), str(staged), "1"],
                                      capture_output=True)
            self.assertEqual(res_test.returncode, 0, res_test.stderr.decode(errors="replace"))
            self.assertFalse(staged.exists())
            # -f valid archive stages atomically
            res_stage = subprocess.run(["sh", "-c", snippet, "_", str(good_tgz), str(staged), "0"],
                                       capture_output=True)
            self.assertEqual(res_stage.returncode, 0, res_stage.stderr.decode(errors="replace"))
            self.assertTrue(staged.is_file())
            # -f corrupt archive fails closed and leaves no temp file
            staged2 = root / "sysupgrade2.tgz"
            res_bad = subprocess.run(["sh", "-c", snippet, "_", str(bad_tgz), str(staged2), "0"],
                                     capture_output=True)
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertFalse(staged2.exists())
            self.assertEqual(list(root.glob("sysupgrade2.tgz.new.*")), [])

    def test_restore_and_hotplug_triggers_delegate_to_ferro_pkg_restore(self):
        for script in (
            BASE / "usr/sbin/restore-user-packages",
            BASE / "etc/init.d/restore-user-packages",
            HOTPLUG_PKG_IFACE,
            HOTPLUG_PKG_NTP,
        ):
            self.assertTrue(script.is_file(), f"Missing {script}")
            subprocess.run(["sh", "-n", str(script)], check=True)
        self.assertTrue(os.access(BASE / "usr/sbin/restore-user-packages", os.X_OK))
        self.assertTrue(os.access(BASE / "etc/init.d/restore-user-packages", os.X_OK))
        self.assertIn("exec /usr/sbin/ferro-pkg-restore run --reason boot", RESTORE)
        self.assertIn("START=99", INIT)
        self.assertIn("USE_PROCD=1", INIT)
        self.assertIn("procd_set_param command /usr/sbin/ferro-pkg-restore run --reason boot", INIT)
        self.assertNotIn("procd_set_param respawn", INIT)
        self.assertIn("pkg-restore-state.json", INIT)
        self.assertIn("/usr/sbin/ferro-pkg-restore run --reason iface", HOTPLUG_PKG_IFACE.read_text(encoding="utf-8"))
        self.assertIn("/usr/sbin/ferro-pkg-restore run --reason ntp", HOTPLUG_PKG_NTP.read_text(encoding="utf-8"))
        self.assertIn('"waiting_ntp"', HOTPLUG_PKG_NTP.read_text(encoding="utf-8"))

    def test_tar_sh_padding_for_zero_and_512_multiples(self):
        for size, expected_total in ((0, 512), (1, 1024), (511, 1024), (512, 1024), (513, 1536), (1024, 1536)):
            with self.subTest(size=size):
                payload = "X" * size
                proc = subprocess.run(
                    ["bash", "-c", f'. "{TAR_SH_PATH}" && tar_print_member "/etc/test.txt" "$P" 1700000000'],
                    env={**os.environ, "P": payload},
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
                self.assertEqual(len(proc.stdout), expected_total)
                info = tarfile.TarInfo.frombuf(proc.stdout[:512], "utf-8", "surrogateescape")
                self.assertEqual(info.name, "etc/test.txt")
                self.assertEqual(info.size, size)
                self.assertEqual(proc.stdout[512:512 + size], payload.encode())

    def test_keep_d_ferroos_preserves_required_configs_without_cache_bloat(self):
        lines = [ln.strip() for ln in KEEP_FERROOS_PATH.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        for required in (
            "/etc/config/ferroos",
            "/etc/ferro/",
            "/etc/ferro-setup.done",
            "/etc/apk/repositories.d/customfeeds.list",
            "/etc/zte/UX3326.ini",
            "/etc/config/mihomo",
            "/etc/mihomo/config.yaml",
            "/etc/mihomo/config.yml",
            "/etc/mihomo/mixin.yaml",
            "/etc/mihomo/profiles/",
            "/etc/mihomo/providers/",
            "/etc/mihomo/proxy-providers/",
            "/etc/mihomo/rule-providers/",
            "/etc/mihomo/ruleset/",
            "/etc/mihomo/rules/",
            "/etc/mihomo/certs/",
            "/etc/mihomo/ui/",
            "/etc/config/sing-box",
            "/etc/sing-box/config.json",
            "/etc/sing-box/conf.d/",
            "/etc/sing-box/providers/",
            "/etc/sing-box/ruleset/",
            "/etc/sing-box/rules/",
            "/etc/sing-box/certs/",
            "/etc/config/xray",
            "/etc/config/xray-core",
            "/etc/xray/config.json",
            "/etc/xray/conf.d/",
            "/etc/xray/rules/",
            "/etc/xray/certs/",
            "/etc/config/frpc",
            "/etc/frp/",
            "/etc/config/tailscale",
            "/etc/tailscale/",
            "/var/lib/tailscale/",
            "/etc/config/zerotier",
            "/etc/zerotier/",
            "/var/lib/zerotier-one/",
            "/etc/config/aria2",
            "/etc/aria2/",
            "/etc/config/lucky",
            "/etc/lucky/",
            "/etc/config/ddnsto",
            "/etc/smartdns/",
            "/etc/adguardhome.yaml",
            "/etc/adguardhome/AdGuardHome.yaml",
        ):
            self.assertIn(required, lines)
        for forbidden in (
            "/etc/mihomo/",
            "/etc/sing-box/",
            "/etc/xray/",
            "/usr/bin/mihomo",
            "/usr/sbin/mihomo",
            "/usr/bin/lucky",
        ):
            self.assertNotIn(forbidden, lines)
        for ln in lines:
            self.assertNotIn("*", ln, f"keep.d/ferroos must not use globs (breaks zte-overlay-rescue): {ln}")

    def test_ferro_upgrade_web_backup_vs_flash_profile_excludes_bins_and_geo(self):
        with tempfile.TemporaryDirectory(prefix="ferro-pack-") as tmp:
            root = Path(tmp)
            for rel in (
                "etc/config",
                "etc/mihomo",
                "etc/init.d",
                "etc/rc.d",
                "etc/backup",
                "usr/bin",
                "rom/usr/bin",
                "lib/upgrade/keep.d",
                "lib/apk/db",
                "proc",
            ):
                (root / rel).mkdir(parents=True, exist_ok=True)
            (root / "proc/meminfo").write_text("MemTotal: 524288 kB\nMemAvailable: 262144 kB\n")
            (root / "etc/config/network").write_text("config interface 'lan'\n\toption ipaddr '192.168.10.1'\n")
            (root / "etc/mihomo/config.yaml").write_text("port: 7890\n")
            (root / "etc/mihomo/Country.mmdb").write_bytes(b"MMDB" * 256)
            (root / "etc/backup/upgrade-preserved-skipped.txt").write_text("stale receipt\n")
            (root / "usr/bin/mihomo").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\xb7\x00" + b"M" * 4096)
            (root / "usr/bin/mihomo").chmod(0o755)
            (root / "etc/init.d/mihomo").write_text("#!/bin/sh\n")
            (root / "etc/init.d/mihomo").chmod(0o755)
            os.symlink("../init.d/mihomo", root / "etc/rc.d/S99mihomo")
            os.symlink("../init.d/mihomo", root / "etc/rc.d/K10mihomo")
            (root / "usr/bin/lucky").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\xb7\x00" + b"L" * 2048)
            (root / "usr/bin/lucky").chmod(0o755)
            (root / "etc/init.d/lucky").write_text("#!/bin/sh\n")
            (root / "etc/init.d/lucky").chmod(0o755)
            (root / "lib/upgrade/keep.d/ferroos").write_text("/etc/config/network\n/etc/mihomo/config.yaml\n")
            (root / "etc/sysupgrade.conf").write_text(
                "/etc/config/network\n/etc/mihomo/config.yaml\n/etc/mihomo/Country.mmdb\n/usr/bin/mihomo\n"
            )
            (root / "lib/apk/db/installed").write_text("P:base-files\nV:1.0\n\n")

            web_tgz = root / "web.tgz"
            run_applet("ferro-upgrade", "pack", "--profile", "web-config", "--sysroot", str(root), "--output", str(web_tgz))
            with tarfile.open(web_tgz, "r:gz") as tf:
                web_names = set(tf.getnames())
            self.assertIn("etc/config/network", web_names)
            self.assertIn("etc/mihomo/config.yaml", web_names)
            self.assertIn("etc/backup/ferro-manifest.json", web_names)
            self.assertIn("etc/backup/installed_packages.txt", web_names)
            for excluded in ("usr/bin/mihomo", "usr/bin/lucky", "etc/mihomo/Country.mmdb",
                             "etc/backup/upgrade-preserved-skipped.txt"):
                self.assertNotIn(excluded, web_names)

            upg_tgz = root / "upg.tgz"
            run_applet("ferro-upgrade", "pack", "--profile", "upgrade", "--sysroot", str(root), "--output", str(upg_tgz))
            with tarfile.open(upg_tgz, "r:gz") as tf:
                upg_names = set(tf.getnames())
            for expected in (
                "etc/config/network",
                "etc/mihomo/config.yaml",
                "usr/bin/mihomo",
                "usr/bin/lucky",
                "etc/init.d/mihomo",
                "etc/rc.d/S99mihomo",
                "etc/rc.d/K10mihomo",
                "etc/mihomo/Country.mmdb",
                "etc/backup/pkg-restore-manifest.json",
                "etc/backup/ferro-manifest.json",
            ):
                self.assertIn(expected, upg_names)

    def test_ferro_pkg_restore_plan_sanitizes_and_detects_manifest(self):
        with tempfile.TemporaryDirectory(prefix="ferro-pkg-plan-") as tmp:
            root = Path(tmp)
            for rel in ("etc/backup", "lib/apk/db", "etc/ferro"):
                (root / rel).mkdir(parents=True, exist_ok=True)
            (root / "lib/apk/db/installed").write_text("P:base-files\nV:1.0\n\n")
            (root / "etc/backup/user_world_packages.txt").write_text(
                "# comment\n"
                "!negated\n"
                "@tag\n"
                "--allow-untrusted\n"
                "../escape\n"
                "base-files\n"
                "sing-box\n"
                "frpc\n"
                "zerotier\n",
                encoding="utf-8",
            )
            res = run_applet("ferro-pkg-restore", "plan", "--root", str(root))
            plan = json.loads(res.stdout)
            pkgs = plan.get("packages", [])
            names = [p["name"] if isinstance(p, dict) else p for p in pkgs]
            for good in ("sing-box", "frpc", "zerotier"):
                self.assertIn(good, names)
            for bad in ("--allow-untrusted", "../escape", "!negated", "@tag", "# comment"):
                self.assertNotIn(bad, names)


class UciDefaultsPreservationTests(unittest.TestCase):
    """Verify Wave 1 ferro-migrate (S04, S07, S08, S10, S11) preserves all user settings across upgrades."""

    def _init_root(self, root: Path, *, schema_version: int = 0):
        for rel in ("etc/config", "rom/etc/config", "etc/init.d", "etc/rc.d", "etc/sysctl.d", "proc/device-tree", "www/ferro"):
            (root / rel).mkdir(parents=True, exist_ok=True)
        (root / "proc/device-tree/compatible").write_bytes(b"zte,g100s-17n3\0zte,zx279133\0")
        (root / "etc/config/ferroos").write_text(
            f"config migration 'migration'\n\toption schema_version '{schema_version}'\n\toption last_firmware ''\n",
            encoding="utf-8",
        )

    def _enable_svc(self, root: Path, name: str, order: str = "50"):
        init_script = root / "etc/init.d" / name
        init_script.write_text(f"#!/bin/sh /etc/rc.common\nSTART={order}\n", encoding="utf-8")
        init_script.chmod(0o755)
        rc_link = root / "etc/rc.d" / f"S{order}{name}"
        if not rc_link.exists():
            os.symlink(f"../init.d/{name}", rc_link)

    def _is_enabled(self, root: Path, name: str) -> bool:
        return any((root / "etc/rc.d").glob(f"S[0-9][0-9]{name}"))

    def test_s07_mem_slim_preserves_user_enabled_ttyd_ddnsto_usteer(self):
        # 1. Fresh install disables uncustomized ttyd, unconfigured ddnsto, stock usteer
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/config/ttyd").write_text("config ttyd\n\toption interface '@lan'\n\toption command '/bin/login'\n")
            (root / "etc/config/ddnsto").write_text("config ddnsto\n\toption enabled '0'\n")
            (root / "etc/config/usteer").write_text("config usteer\n\toption network 'lan'\n")
            (root / "rom/etc/config/usteer").write_text("config usteer\n\toption network 'lan'\n")
            (root / "etc/config/zte_roam").write_text("config global 'global'\n\toption enabled '0'\n")
            for svc in ("ttyd", "rpcd", "ddnsto", "usteer"):
                self._enable_svc(root, svc)

            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertEqual(parse_uci_file(root / "etc/config/ttyd")["@ttyd[0]"]["enable"], "0")
            self.assertEqual(parse_uci_file(root / "etc/config/ddnsto")["@ddnsto[0]"]["enabled"], "0")
            self.assertFalse(self._is_enabled(root, "ddnsto"))
            self.assertFalse(self._is_enabled(root, "usteer"))
            self.assertEqual(parse_uci_file(root / "etc/config/ferroos")["migration"]["schema_version"], "14")

        # 2. Upgrade with user-enabled ttyd, ddnsto token, and usteer roaming preserves all 3!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/config/ttyd").write_text("config ttyd\n\toption enable '1'\n\toption port '7681'\n")
            (root / "etc/config/ddnsto").write_text("config ddnsto\n\toption enabled '1'\n\toption token 'user-secret-token'\n")
            (root / "etc/config/usteer").write_text("config usteer\n\toption network 'lan'\n")
            (root / "rom/etc/config/usteer").write_text("config usteer\n\toption network 'lan'\n")
            (root / "etc/config/zte_roam").write_text("config global 'global'\n\toption enabled '1'\n")
            for svc in ("ttyd", "rpcd", "ddnsto", "usteer"):
                self._enable_svc(root, svc)

            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertEqual(parse_uci_file(root / "etc/config/ttyd")["@ttyd[0]"]["enable"], "1")
            self.assertEqual(parse_uci_file(root / "etc/config/ddnsto")["@ddnsto[0]"]["enabled"], "1")
            self.assertTrue(self._is_enabled(root, "ddnsto"))
            self.assertTrue(self._is_enabled(root, "usteer"))

    def test_s11_ferro_apid_uhttpd_runs_once_and_preserves_custom_uhttpd_on_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/config/uhttpd").write_text(
                "config uhttpd 'main'\n"
                "\toption home '/www/old'\n"
                "\toption cgi_prefix '/cgi-bin'\n"
                "\n"
                "config cert 'defaults'\n"
                "\toption commonname 'iStoreOS'\n"
            )
            (root / "www/ferro/index.html").write_text("<html></html>")
            self._enable_svc(root, "uhttpd")

            # First boot: applies FerroOS defaults
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            uh1 = parse_uci_file(root / "etc/config/uhttpd")
            self.assertEqual(uh1["main"]["home"], "/www")
            self.assertEqual(uh1["defaults"]["commonname"], "FerroOS")
            self.assertIn("/api=unix:/run/ferro/apid.sock", uh1["main"].get("proxy_prefix", []))
            self.assertNotIn("cgi_prefix", uh1["main"])
            self.assertFalse(self._is_enabled(root, "uhttpd"))

            # Subsequent upgrade: user customized uhttpd & enabled HTTPS redirect -> preserved!
            (root / "etc/config/uhttpd").write_text(
                "config uhttpd 'main'\n"
                "\toption home '/srv/custom-www'\n"
                "\toption cgi_prefix '/custom-cgi'\n"
                "\toption redirect_https '1'\n"
            )
            self._enable_svc(root, "uhttpd")
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            uh2 = parse_uci_file(root / "etc/config/uhttpd")
            self.assertEqual(uh2["main"]["home"], "/srv/custom-www")
            self.assertEqual(uh2["main"]["cgi_prefix"], "/custom-cgi")
            self.assertTrue(self._is_enabled(root, "uhttpd"))

    def test_s07_upnp_force_preserves_user_stun_on_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/config/upnpd").write_text(
                "config upnpd 'config'\n\toption use_stun '0'\n\toption stun_host 'stun.miwifi.com'\n"
            )
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            u1 = parse_uci_file(root / "etc/config/upnpd")["config"]
            self.assertNotIn("use_stun", u1)
            self.assertEqual(u1["stun_host"], "stun.sipgate.net")
            self.assertEqual(u1["force_forwarding"], "1")

            # Subsequent upgrade: preserves user's custom STUN & force_forwarding=0
            (root / "etc/config/upnpd").write_text(
                "config upnpd 'config'\n\toption use_stun '1'\n\toption stun_host 'stun.example.org'\n\toption force_forwarding '0'\n"
            )
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            u2 = parse_uci_file(root / "etc/config/upnpd")["config"]
            self.assertEqual(u2["use_stun"], "1")
            self.assertEqual(u2["stun_host"], "stun.example.org")
            self.assertEqual(u2["force_forwarding"], "0")

    def test_s04_preserves_argon_and_wwan_on_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_root(root)
            (root / "etc/config/system").write_text("config system\n\toption istoreos_defaults_init '1'\n")
            (root / "etc/config/argon").write_text("config global\n\toption mode 'dark'\n")
            (root / "etc/config/network").write_text("config interface 'wwan'\n\toption proto 'none'\n")
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertEqual(parse_uci_file(root / "etc/config/argon")["@global[0]"]["mode"], "dark")
            self.assertEqual(parse_uci_file(root / "etc/config/network")["wwan"]["proto"], "none")

    def test_s08_fttr_bridge_and_s10_wan_ports_preserve_user_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._init_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/config/network").write_text(
                "config device\n\toption name 'br-lan'\n\tlist ports 'eth0'\n"
            )
            (root / "etc/config/firewall").write_text("config defaults\n")
            dt_fttr = root / "proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"
            dt_fttr.parent.mkdir(parents=True, exist_ok=True)
            dt_fttr.write_text("1")
            wan_init = root / "etc/init.d/zx279133-wan-ports"
            wan_init.write_text("#!/bin/sh /etc/rc.common\nSTART=15\n")
            wan_init.chmod(0o755)

            # First run: adds fttr0, enables zx279133-wan-ports, sets firewall include
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertIn("fttr0", parse_uci_file(root / "etc/config/network")["@device[0]"]["ports"])
            self.assertTrue(self._is_enabled(root, "zx279133-wan-ports"))
            self.assertEqual(
                parse_uci_file(root / "etc/config/firewall")["zx279133_wan_ports"]["path"],
                "/usr/share/zx279133/fw4-wan-ports.sh",
            )

            # Subsequent upgrade: user removes fttr0, disables wan-ports, customizes firewall path -> preserved!
            (root / "etc/config/network").write_text(
                "config device\n\toption name 'br-lan'\n\tlist ports 'eth0'\n"
            )
            for link in (root / "etc/rc.d").glob("*zx279133-wan-ports"):
                link.unlink()
            (root / "etc/config/firewall").write_text(
                "config defaults\n\nconfig include 'zx279133_wan_ports'\n\toption path '/etc/custom-wan.sh'\n"
            )
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertNotIn("fttr0", parse_uci_file(root / "etc/config/network")["@device[0]"]["ports"])
            self.assertFalse(self._is_enabled(root, "zx279133-wan-ports"))
            self.assertEqual(
                parse_uci_file(root / "etc/config/firewall")["zx279133_wan_ports"]["path"],
                "/etc/custom-wan.sh",
            )


if __name__ == "__main__":
    unittest.main()
