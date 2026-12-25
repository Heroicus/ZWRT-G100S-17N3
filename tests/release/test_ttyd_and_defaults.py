# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end offline tests for TTYD stock fixes, ucitrack, zwrt-ttyd-reload, and Wave 1 ferro-migrate defaults."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BASE_FILES = ROOT / "target/linux/zte/zx279133/base-files"
MIGRATE_EARLY = ROOT / "package/zte/zte-core/files/etc/uci-defaults/13-ferro-migrate-early"
MIGRATE_MAIN = ROOT / "package/zte/zte-core/files/etc/uci-defaults/95-ferro-migrate"
TTYD_RELOAD = BASE_FILES / "usr/libexec/zwrt-ttyd-reload"

sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import parse_uci_file, run_applet

# Logical-interface lookup from the OpenWrt 25.12 packages feed.
TTYD_INIT = """#!/bin/sh /etc/rc.common
enabled() { [ "$STARTUP" = 1 ]; }
ttyd_instance() {
\tinterface=@lan
\t[ "${interface::1}" = @ ] && {
\t\tinterface=$(
\t\t\t. /lib/functions/network.sh
\t\t\tnetwork_get_device device "${interface:1}"
\t\t\techo -n "$device"
\t\t)
\t}
\tprintf 'started:%s' "$interface"
}
"""


UCI_SHIM = r'''#!/bin/sh
STATE="${UCI_STATE:?}"
touch "$STATE"

run_cmd() {
    [ "$1" = "-q" ] && shift
    local cmd="$1"
    shift || return 0
    case "$cmd" in
        get)
            awk -F= -v k="$1" '$1==k {found=1; val=substr($0, length(k)+2)} END {if (found) {print val; exit 0} exit 1}' "$STATE"
            ;;
        set)
            local k v
            k="${1%%=*}"
            v="${1#*=}"
            v="${v#\'}"
            v="${v%\'}"
            awk -F= -v k="$k" '$1!=k' "$STATE" > "$STATE.tmp"
            printf '%s=%s\n' "$k" "$v" >> "$STATE.tmp"
            mv "$STATE.tmp" "$STATE"
            ;;
        commit|show)
            return 0
            ;;
    esac
}

run_cmd "$@"
'''


def _write_uci_state(path: Path, data: dict):
    lines = [f"{k}={v}" for k, v in data.items()]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _make_init_stub(path: Path, enabled_flag: Path, log_path: Path, svc_name: str):
    path.write_text(
        "#!/bin/sh\n"
        f'FLAG="{enabled_flag}"\n'
        f'LOG="{log_path}"\n'
        f'SVC="{svc_name}"\n'
        'case "$1" in\n'
        '  enabled) [ -f "$FLAG" ] && exit 0 || exit 1 ;;\n'
        '  enable) touch "$FLAG"; printf "%s:enable\\n" "$SVC" >> "$LOG" ;;\n'
        '  disable) rm -f "$FLAG"; printf "%s:disable\\n" "$SVC" >> "$LOG" ;;\n'
        '  start|reload|restart|stop) printf "%s:%s\\n" "$SVC" "$1" >> "$LOG" ;;\n'
        'esac\n'
        'exit 0\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


class TtydAndDefaultsTests(unittest.TestCase):
    def test_scripts_permissions_syntax_and_zero_apk_conflicts(self):
        for script in (MIGRATE_EARLY, MIGRATE_MAIN, TTYD_RELOAD):
            self.assertTrue(script.is_file(), f"Missing {script}")
            self.assertEqual(stat.S_IMODE(script.stat().st_mode), 0o755, f"Expected 0755 on {script}")
            subprocess.run(["sh", "-n", str(script)], check=True)

        # Zero APK file collisions with upstream ttyd package
        forbidden_base_paths = (
            "usr/bin/ttyd",
            "etc/config/ttyd",
            "etc/init.d/ttyd",
            "www/luci-static/resources/view/ttyd/term.js",
            "www/luci-static/resources/view/ttyd/config.js",
            "usr/share/luci/menu.d/luci-app-ttyd.json",
            "usr/share/rpcd/acl.d/luci-app-ttyd.json",
        )
        for rel in forbidden_base_paths:
            self.assertFalse((BASE_FILES / rel).exists(), f"APK conflict path must not exist in base-files: {rel}")

    def _make_root(self, root: Path, board_compat: str = "zte,g100s-17n3\0"):
        for sub in (
            "etc/config",
            "etc/init.d",
            "etc/rc.d",
            "etc/avahi/services",
            "etc/ksmbd",
            "etc/apk/repositories.d",
            "proc/device-tree",
            "usr/libexec",
        ):
            (root / sub).mkdir(parents=True, exist_ok=True)
        (root / "proc/device-tree/compatible").write_bytes(board_compat.encode("utf-8"))
        (root / "proc/mtd").write_text('mtd1: 1d000000 00020000 "ubi"\n', encoding="utf-8")
        (root / "etc/openwrt_release").write_text("DISTRIB_REVISION='r12345'\n", encoding="utf-8")
        (root / "etc/config/ferroos").write_text(
            "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
            encoding="utf-8",
        )
        reload_bin = root / "usr/libexec/zwrt-ttyd-reload"
        reload_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        reload_bin.chmod(0o755)

    def _enable_svc(self, root: Path, name: str, order: str = "50"):
        init_script = root / "etc/init.d" / name
        if not init_script.exists():
            init_script.write_text(f"#!/bin/sh /etc/rc.common\nSTART={order}\n", encoding="utf-8")
            init_script.chmod(0o755)
        rc_link = root / "etc/rc.d" / f"S{order}{name}"
        if not rc_link.exists():
            os.symlink(f"../init.d/{name}", rc_link)

    def _is_enabled(self, root: Path, name: str) -> bool:
        return any((root / "etc/rc.d").glob(f"S[0-9][0-9]{name}"))

    def test_s04_s07_exempts_g100_ttyd_and_preserves_upgrade_settings(self):
        # G100S and G100P preserve explicit TTYD bindings (device, IP, Unix socket)
        for compat in ("zte,g100s-17n3\0", "zte,g100p-17n3-256m\0", "zte,g100p-17n6\0"):
            for iface in ("@lan", "br-lan", "192.168.100.1", "/var/run/ttyd.sock"):
                with self.subTest(compat=compat, iface=iface), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    self._make_root(root, compat)
                    (root / "etc/config/system").write_text("config system\n\toption zonename 'UTC'\n")
                    (root / "etc/config/ttyd").write_text(f"config ttyd\n\toption interface '{iface}'\n")
                    (root / "etc/config/samba4").write_text("config samba\n\toption interface 'lan'\n")
                    (root / "etc/config/luci").write_text("config core 'main'\n\nconfig internal 'apply'\n")
                    run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
                    self.assertEqual(parse_uci_file(root / "etc/config/ttyd")["@ttyd[0]"]["interface"], iface)
                    self.assertEqual(parse_uci_file(root / "etc/config/samba4")["@samba[0]"]["interface"], "lan")
                    self.assertEqual(parse_uci_file(root / "etc/config/system")["@system[0]"]["zonename"], "Asia/Shanghai")
                    self.assertEqual(parse_uci_file(root / "etc/config/luci")["apply"]["rollback"], "30")
                    self.assertEqual(parse_uci_file(root / "etc/config/luci")["apply"]["holdoff"], "2")

        # Keep-config upgrade preserves custom timezone, Docker data_root, LuCI timers, and ttyd interface
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_root(root, "zte,g100s-17n3\0")
            (root / "etc/config/system").write_text(
                "config system\n\toption g100s_idle_svc_init '1'\n\toption zonename 'America/Los_Angeles'\n"
            )
            (root / "etc/config/dockerd").write_text(
                "config globals 'globals'\n\toption data_root '/mnt/usb/docker'\n"
            )
            (root / "etc/config/luci").write_text(
                "config internal 'apply'\n\toption rollback '60'\n\toption holdoff '5'\n"
            )
            (root / "etc/config/ttyd").write_text("config ttyd\n\toption interface '192.168.100.1'\n")
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertEqual(parse_uci_file(root / "etc/config/system")["@system[0]"]["zonename"], "America/Los_Angeles")
            self.assertEqual(parse_uci_file(root / "etc/config/dockerd")["globals"]["data_root"], "/mnt/usb/docker")
            self.assertEqual(parse_uci_file(root / "etc/config/luci")["apply"]["rollback"], "60")
            self.assertEqual(parse_uci_file(root / "etc/config/luci")["apply"]["holdoff"], "5")
            self.assertEqual(parse_uci_file(root / "etc/config/ttyd")["@ttyd[0]"]["interface"], "192.168.100.1")

    def test_fresh_install_ttyd_lan_zero_idle_and_ucitrack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/config/dhcp").write_text("config dnsmasq\n\toption filter_aaaa '1'\n")
            (root / "etc/config/ttyd").write_text("config ttyd\n\toption interface '@lan'\n\toption command '/bin/login'\n")
            (root / "etc/config/ucitrack").write_text("")
            (root / "etc/smartd.conf").write_text("/dev/hdb -H\n")
            (root / "etc/rc.local").write_text("# Put custom commands here\nexit 0\n")
            (root / "etc/init.d/ttyd").write_text(TTYD_INIT)
            (root / "etc/init.d/ttyd").chmod(0o755)
            for svc in ("zram", "cpufreq", "g100s-lowlat", "ttyd", "ksmbd", "wsdd2", "avahi-daemon", "dbus", "mdadm", "smartd"):
                self._enable_svc(root, svc)

            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            ttyd_cfg = parse_uci_file(root / "etc/config/ttyd")["@ttyd[0]"]
            self.assertEqual(ttyd_cfg["interface"], "@lan")
            self.assertEqual(ttyd_cfg["enable"], "0")
            # Never disables /etc/init.d/ttyd startup link
            self.assertTrue(self._is_enabled(root, "ttyd"))
            self.assertEqual(
                parse_uci_file(root / "etc/config/ucitrack")["@ttyd[0]"]["exec"],
                "/usr/libexec/zwrt-ttyd-reload",
            )
            self.assertEqual(parse_uci_file(root / "etc/config/dhcp")["@dnsmasq[0]"]["filter_aaaa"], "0")
            for idle_svc in ("wsdd2", "avahi-daemon", "dbus", "mdadm", "smartd"):
                self.assertFalse(self._is_enabled(root, idle_svc), f"{idle_svc} should be disabled on clean install")
            self.assertNotIn("mt7996e", (root / "etc/rc.local").read_text())

    def test_r8_unmatched_ttyd_init_warns_nonfatally_without_blocking_boot(self):
        # Wave 1 R8 is strictly non-fatal: an unrecognized ttyd init logs a warning
        # without aborting boot or blocking ucitrack registration and schema completion.
        for changed in (
            TTYD_INIT.replace("interface::1", "interface:0:1"),
            TTYD_INIT.replace("network_get_device", "network_get_physdev"),
            "#!/bin/sh\n# /usr/libexec/zwrt-ttyd-reload check\n",
        ):
            with self.subTest(source=changed), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self._make_root(root)
                (root / "etc/config/system").write_text("config system\n")
                (root / "etc/config/ttyd").write_text("config ttyd\n\toption enable '1'\n")
                (root / "etc/init.d/ttyd").write_text(changed)
                (root / "etc/init.d/ttyd").chmod(0o755)
                self._enable_svc(root, "ttyd")
                res = run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
                self.assertIn("R8 warning", res.stderr)
                self.assertEqual(parse_uci_file(root / "etc/config/ferroos")["migration"]["schema_version"], "14")
                self.assertEqual(
                    parse_uci_file(root / "etc/config/ucitrack")["@ttyd[0]"]["exec"],
                    "/usr/libexec/zwrt-ttyd-reload",
                )
                self.assertTrue((root / "etc/init.d/ttyd").is_file())
                self.assertEqual((root / "etc/init.d/ttyd").read_text(), changed)

    def test_upgrade_preserves_user_dns_ttyd_disabled_services_and_migrates_rc_local(self):
        legacy_rc = (
            "# User header\n"
            "echo custom-user-cmd\n"
            "MT_IRQ=$(awk -F: '/mt7996e/{gsub(/ /,\"\",$1); print $1; exit}' /proc/interrupts)\n"
            '[ -n "$MT_IRQ" ] && [ -w "/proc/irq/$MT_IRQ/smp_affinity" ] && echo 2 > "/proc/irq/$MT_IRQ/smp_affinity" 2>/dev/null || true\n'
            "exit 0\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_root(root)
            (root / "etc/config/system").write_text("config system\n\toption g100s_idle_svc_init '1'\n")
            (root / "etc/config/dhcp").write_text("config dnsmasq\n\toption filter_aaaa '1'\n")
            (root / "etc/config/ttyd").write_text(
                "config ttyd\n\toption interface '192.168.100.1'\n\toption enable '1'\n"
            )
            (root / "etc/rc.local").write_text(legacy_rc)
            (root / "etc/rc.local").chmod(0o755)
            # zram, cpufreq, g100s-lowlat, ttyd all user-disabled (no S* link in rc.d)
            for svc in ("zram", "cpufreq", "g100s-lowlat", "ttyd"):
                p = root / "etc/init.d" / svc
                p.write_text("#!/bin/sh /etc/rc.common\nSTART=50\n")
                p.chmod(0o755)

            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertEqual(parse_uci_file(root / "etc/config/dhcp")["@dnsmasq[0]"]["filter_aaaa"], "1")
            ttyd_cfg = parse_uci_file(root / "etc/config/ttyd")["@ttyd[0]"]
            self.assertEqual(ttyd_cfg["interface"], "192.168.100.1")
            self.assertEqual(ttyd_cfg["enable"], "1")
            for svc in ("zram", "cpufreq", "g100s-lowlat", "ttyd"):
                self.assertFalse(self._is_enabled(root, svc), f"User-disabled {svc} must stay disabled on upgrade")
            rc_after = (root / "etc/rc.local").read_text()
            self.assertIn("echo custom-user-cmd", rc_after)
            self.assertNotIn("MT_IRQ=", rc_after)
            self.assertNotIn("smp_affinity", rc_after)

    def test_ksmbd_and_standalone_smartd_evaluated_independently(self):
        # Active ksmbd share preserves wsdd2, avahi-daemon, dbus
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/config/ksmbd").write_text("config share\n\toption path '/mnt/sda1'\n")
            for svc in ("ksmbd", "wsdd2", "avahi-daemon", "dbus"):
                self._enable_svc(root, svc)
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            for svc in ("ksmbd", "wsdd2", "avahi-daemon", "dbus"):
                self.assertTrue(self._is_enabled(root, svc), f"Active ksmbd share must keep {svc} enabled")

        # Standalone disk smartd.conf preserves smartd even when mdadm has zero RAID arrays
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/smartd.conf").write_text("DEVICESCAN -a -o on -S on\n")
            for svc in ("smartd", "mdadm"):
                self._enable_svc(root, svc)
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertTrue(self._is_enabled(root, "smartd"))
            self.assertFalse(self._is_enabled(root, "mdadm"))

        # Custom Avahi service preserves avahi-daemon & dbus while wsdd2 stays disabled without SMB
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_root(root)
            (root / "etc/config/system").write_text("config system\n")
            (root / "etc/avahi/services/timemachine.service").write_text("<service-group/>\n")
            for svc in ("avahi-daemon", "dbus", "wsdd2"):
                self._enable_svc(root, svc)
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertTrue(self._is_enabled(root, "avahi-daemon"))
            self.assertTrue(self._is_enabled(root, "dbus"))
            self.assertFalse(self._is_enabled(root, "wsdd2"))

    def test_zwrt_ttyd_reload_preserves_startup_and_guards_logical_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            uci_bin = bin_dir / "uci"
            uci_bin.write_text(UCI_SHIM, encoding="utf-8")
            uci_bin.chmod(0o755)
            logger_bin = bin_dir / "logger"
            logger_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            logger_bin.chmod(0o755)

            state = root / "uci.state"
            conf = root / "ttyd.conf"
            conf.write_text("config ttyd\n", encoding="utf-8")
            flag = root / "ttyd.enabled"
            log_path = root / "ttyd.log"
            log_path.write_text("", encoding="utf-8")
            init_stub = root / "ttyd.init"
            _make_init_stub(init_stub, flag, log_path, "ttyd")

            resolver = root / "resolve.sh"
            resolver.write_text('#!/bin/sh\nprintf "%s" "$MOCK_LAN_DEV"\n', encoding="utf-8")
            resolver.chmod(0o755)

            base_env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_STATE": str(state),
                "UCI_BIN": str(uci_bin),
                "TTYD_INIT": str(init_stub),
                "TTYD_CONF": str(conf),
                "TTYD_NET_RESOLVER": str(resolver),
            }

            _write_uci_state(state, {
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "1",
                "ttyd.@ttyd[0].interface": "@lan",
            })
            res = subprocess.run(["sh", str(TTYD_RELOAD)], env={**base_env, "MOCK_LAN_DEV": "br-lan"}, check=False)
            self.assertEqual(res.returncode, 0)
            self.assertFalse(flag.exists())
            self.assertEqual(log_path.read_text(), "")
            subprocess.run(["sh", str(TTYD_RELOAD), "enable_and_start"],
                           env={**base_env, "MOCK_LAN_DEV": "br-lan"}, check=True)
            self.assertTrue(flag.exists())
            self.assertEqual(log_path.read_text(encoding="utf-8").splitlines(), ["ttyd:enable", "ttyd:reload"])

            # 2) Unresolved @lan must refuse silent all-interface WAN exposure
            log_path.write_text("", encoding="utf-8")
            res2 = subprocess.run(["sh", str(TTYD_RELOAD)], env={**base_env, "MOCK_LAN_DEV": ""}, check=False)
            self.assertNotEqual(res2.returncode, 0)
            self.assertEqual(log_path.read_text(encoding="utf-8"), "")

            # 3) Disabled ttyd reloads cleanly so procd stops idle daemon
            _write_uci_state(state, {
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "0",
                "ttyd.@ttyd[0].interface": "@lan",
            })
            res3 = subprocess.run(["sh", str(TTYD_RELOAD)], env={**base_env, "MOCK_LAN_DEV": "br-lan"}, check=False)
            self.assertEqual(res3.returncode, 0)
            self.assertEqual(log_path.read_text(encoding="utf-8").splitlines(), ["ttyd:reload"])

    def test_ttyd_boot_and_direct_init_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_root(root)
            init = root / "etc/init.d/ttyd"
            init.write_text(TTYD_INIT, encoding="utf-8")
            init.chmod(0o755)
            (root / "etc/config/ttyd").write_text("config ttyd\n\toption interface '@lan'\n", encoding="utf-8")

            # Run real ferro-migrate R8 twice to verify atomic patch & idempotency
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            patched_text = init.read_text(encoding="utf-8")
            self.assertEqual(patched_text.count("zwrt-ttyd-reload check"), 1)
            self.assertIn('[ -n "$interface" ] || return 1', patched_text)

            # Execute patched init script across all 5 actions verifying fail-closed guard
            state = root / "state"
            uci = root / "uci"
            resolver = root / "resolver"
            network = root / "network.sh"
            uci.write_text(UCI_SHIM, encoding="utf-8")
            uci.chmod(0o755)
            resolver.write_text('#!/bin/sh\nprintf %s "$DEVICE"\n', encoding="utf-8")
            resolver.chmod(0o755)
            network.write_text('network_get_device() { device="$SECOND_DEVICE"; }\n', encoding="utf-8")
            _write_uci_state(state, {"ttyd.@ttyd[0]": "ttyd", "ttyd.@ttyd[0].interface": "@lan"})

            test_init = root / "ttyd.test"
            test_init.write_text(
                patched_text
                .replace("/usr/libexec/zwrt-ttyd-reload", str(TTYD_RELOAD))
                .replace("/lib/functions/network.sh", str(network)),
                encoding="utf-8",
            )
            test_init.chmod(0o755)
            env = dict(
                os.environ,
                UCI_BIN=str(uci),
                UCI_STATE=str(state),
                TTYD_INIT=str(test_init),
                TTYD_CONF=str(root / "etc/config/ttyd"),
                TTYD_NET_RESOLVER=str(resolver),
                STARTUP="1",
                DEVICE="br-lan",
                SECOND_DEVICE="br-lan",
            )

            def invoke(action, **overrides):
                return subprocess.run(
                    ["bash", "-c", '. "$TTYD_INIT"; ttyd_instance'],
                    env={**env, "action": action, **overrides},
                    capture_output=True,
                )

            for action in ("boot", "start", "restart", "reload", "trace"):
                with self.subTest(action=action):
                    for override in ({"DEVICE": ""}, {"SECOND_DEVICE": ""}):
                        result = invoke(action, **override)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, b"")
                    self.assertEqual(invoke(action).stdout, b"started:br-lan")
            for action in ("boot", "reload"):
                self.assertNotEqual(invoke(action, STARTUP="0").returncode, 0)


if __name__ == "__main__":
    unittest.main()
