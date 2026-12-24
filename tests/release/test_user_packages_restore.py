#!/usr/bin/env python3
"""Contracts & regression tests for sysupgrade config preservation, tar.sh padding, and uci-defaults sentinels."""
import gzip
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "package/base-files/files"
SYSUPGRADE_PATH = BASE / "sbin/sysupgrade"
TAR_SH_PATH = BASE / "lib/upgrade/tar.sh"
KEEP_FERROOS_PATH = ROOT / "target/linux/zte/zx279133/base-files/lib/upgrade/keep.d/ferroos"
SCRIPT_MEM_SLIM = ROOT / "package/istoreos-files/files/etc/uci-defaults/95-ferro-mem-slim"
SCRIPT_FERRO_APID = ROOT / "package/zte/zte-core/files/etc/uci-defaults/96-ferro-apid"
SCRIPT_UPNP_FORCE = ROOT / "package/istoreos-files/files/etc/uci-defaults/41_upnp_force"
SCRIPT_09_ISTOREOS = ROOT / "package/istoreos-files/files/etc/uci-defaults/09_istoreos"
SCRIPT_FTTR_BRIDGE = ROOT / "package/zte/zte-fttrd/files/96_zte-fttr-bridge"
SCRIPT_WAN_PORTS = ROOT / "target/linux/zte/zx279133/base-files/etc/uci-defaults/99-zx279133-wan-ports"

SYSUPGRADE = SYSUPGRADE_PATH.read_text()
RESTORE = (BASE / "usr/sbin/restore-user-packages").read_text()
INIT = (BASE / "etc/init.d/restore-user-packages").read_text()

UCI_SHIM = r'''#!/bin/sh
STATE="${UCI_STATE:?}"
touch "$STATE"

norm_key() {
    case "$1" in
        system.@system\[-1\].*) printf 'system.@system[0].%s\n' "${1#system.@system\[-1\].}" ;;
        system.@system\[-1\]) printf 'system.@system[0]\n' ;;
        *) printf '%s\n' "$1" ;;
    esac
}

run_cmd() {
    [ "$1" = "-q" ] && shift
    local cmd="$1"
    shift || return 0
    case "$cmd" in
        get)
            local k
            k="$(norm_key "$1")"
            awk -F= -v k="$k" '$1==k {found=1; val=substr($0, length(k)+2)} END {if (found) {print val; exit 0} exit 1}' "$STATE"
            ;;
        set)
            local k v
            k="$(norm_key "${1%%=*}")"
            v="${1#*=}"
            v="${v#\'}"
            v="${v%\'}"
            awk -F= -v k="$k" '$1!=k' "$STATE" > "$STATE.tmp"
            printf '%s=%s\n' "$k" "$v" >> "$STATE.tmp"
            mv "$STATE.tmp" "$STATE"
            ;;
        delete)
            local k
            k="$(norm_key "$1")"
            awk -F= -v k="$k" '$1!=k && index($1, k ".") != 1' "$STATE" > "$STATE.tmp"
            mv "$STATE.tmp" "$STATE"
            ;;
        add_list)
            local k v cur
            k="$(norm_key "${1%%=*}")"
            v="${1#*=}"
            v="${v#\'}"
            v="${v%\'}"
            cur="$(awk -F= -v k="$k" '$1==k {val=substr($0, length(k)+2)} END {print val}' "$STATE")"
            awk -F= -v k="$k" '$1!=k' "$STATE" > "$STATE.tmp"
            if [ -n "$cur" ]; then
                printf '%s=%s %s\n' "$k" "$cur" "$v" >> "$STATE.tmp"
            else
                printf '%s=%s\n' "$k" "$v" >> "$STATE.tmp"
            fi
            mv "$STATE.tmp" "$STATE"
            ;;
        del_list)
            local k v cur out="" item
            k="$(norm_key "${1%%=*}")"
            v="${1#*=}"
            v="${v#\'}"
            v="${v%\'}"
            cur="$(awk -F= -v k="$k" '$1==k {val=substr($0, length(k)+2)} END {print val}' "$STATE")"
            for item in $cur; do
                [ "$item" = "$v" ] || out="${out:+$out }$item"
            done
            awk -F= -v k="$k" '$1!=k' "$STATE" > "$STATE.tmp"
            [ -n "$out" ] && printf '%s=%s\n' "$k" "$out" >> "$STATE.tmp"
            mv "$STATE.tmp" "$STATE"
            ;;
        show)
            local pkg="$1"
            awk -F= -v p="$pkg." 'index($1, p) == 1 {
                k=$1; v=substr($0, length(k)+2);
                gsub(/ /, "\x27 \x27", v);
                printf "%s=\x27%s\x27\n", k, v
            }' "$STATE"
            ;;
        commit)
            return 0
            ;;
        batch)
            while IFS= read -r line; do
                line="${line#"${line%%[![:space:]]*}"}"
                [ -z "$line" ] && continue
                eval "set -- $line"
                run_cmd "$@"
            done
            ;;
    esac
}

run_cmd "$@"
'''


def _write_uci(path: Path, data: dict):
    path.write_text("".join(f"{k}={v}\n" for k, v in data.items()), encoding="utf-8")


def _read_uci(path: Path) -> dict:
    out = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
    return out


def _make_init_stub(path: Path, flag: Path, log: Path, name: str):
    path.write_text(
        "#!/bin/sh\n"
        f'FLAG="{flag}"\nLOG="{log}"\nSVC="{name}"\n'
        'case "$1" in\n'
        '  enabled) [ -f "$FLAG" ] && exit 0 || exit 1 ;;\n'
        '  enable) touch "$FLAG"; echo "$SVC:enable" >> "$LOG" ;;\n'
        '  disable) rm -f "$FLAG"; echo "$SVC:disable" >> "$LOG" ;;\n'
        '  start|stop|restart|reload) echo "$SVC:$1" >> "$LOG" ;;\n'
        'esac\nexit 0\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


class UserPackageRestoreContract(unittest.TestCase):
    def test_sysupgrade_always_saves_installed_packages(self):
        # The package list must be in the config backup even without -k.
        marker = 'tar_print_member "$INSTALLED_PACKAGES"'
        self.assertIn(marker, SYSUPGRADE)
        before = SYSUPGRADE.split(marker, 1)[0]
        self.assertNotIn('if [ "$SAVE_INSTALLED_PKGS" -eq 1 ]; then', before,
                         "installed package list must not be gated on -k")

    def test_restore_only_overlay_packages(self):
        self.assertIn('$2 == "overlay"', RESTORE)
        self.assertIn("/etc/backup/installed_packages.txt", RESTORE)
        self.assertIn("/etc/backup/restore-user-packages.done", RESTORE)
        self.assertIn("apk add", RESTORE)
        self.assertIn("apk update", RESTORE)

    def test_restore_is_executable_and_starts_first_boot_after_upgrade(self):
        self.assertTrue(os.access(BASE / "usr/sbin/restore-user-packages", os.X_OK))
        self.assertTrue(os.access(BASE / "etc/init.d/restore-user-packages", os.X_OK))
        self.assertIn("START=99", INIT)
        self.assertIn("/etc/backup/installed_packages.txt", INIT)
        self.assertIn("restore-user-packages.done", INIT)
        self.assertIn("procd_set_param command /usr/sbin/restore-user-packages", INIT)

    def test_failed_restore_does_not_mark_done_and_will_retry(self):
        # A first-boot failure (WAN not up, repo unreachable) must stay retryable
        # without causing procd crash-loop respawns on clean exit 0.
        self.assertIn("will retry, .done not written", RESTORE)
        self.assertIn("exit 2", RESTORE)
        self.assertIn('rm -f "$DONE"', RESTORE)
        self.assertIn("max_attempts=3", RESTORE)
        self.assertNotIn("procd_set_param respawn", INIT)
        self.assertIn("user_world_packages.txt", SYSUPGRADE)
        self.assertIn("restore-user-packages\\.done", SYSUPGRADE)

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
                # Verify valid tar header and zero extra 512B zero blocks
                info = tarfile.TarInfo.frombuf(proc.stdout[:512], "utf-8", "surrogateescape")
                self.assertEqual(info.name, "etc/test.txt")
                self.assertEqual(info.size, size)
                self.assertEqual(proc.stdout[512:512 + size], payload.encode())

    def test_sysupgrade_conffiles_apk_and_opkg_and_empty_world_guard(self):
        # 1. Empty user_world_pkgs must not invoke tar_print_member
        self.assertIn('if [ $ret -eq 0 ] && [ -n "$user_world_pkgs" ]; then', SYSUPGRADE)
        # 2. build_list_of_backup_overlay_files must extract $1 for both APK and OPKG formats
        self.assertNotIn("list_conffiles | cut -f2 -d ' '", SYSUPGRADE)
        self.assertIn("list_conffiles | awk 'NF {print $1}'", SYSUPGRADE)
        sample = " /etc/config/network deadbeef\n/etc/config/wireless cafebabe\n\n"
        out = subprocess.check_output(["awk", "NF {print $1}"], input=sample, text=True)
        self.assertEqual(out.splitlines(), ["/etc/config/network", "/etc/config/wireless"])

    def test_sysupgrade_restore_passes_ignore_zeros_only_on_gnu_tar(self):
        # Extract the CONF_RESTORE block from real /sbin/sysupgrade and run with GNU & BusyBox stubs
        block = SYSUPGRADE[SYSUPGRADE.index('if [ -n "$CONF_RESTORE" ]; then'):
                           SYSUPGRADE.index('type platform_check_image')]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "backup.tgz"
            archive.write_bytes(gzip.compress(b"\x00" * 1024))
            args_log = root / "tar.args"

            # GNU tar stub: must receive --ignore-zeros
            gnu_tar = root / "tar"
            gnu_tar.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--version" ]; then echo "tar (GNU tar) 1.35"; exit 0; fi\n'
                f'printf "%s\\n" "$*" > "{args_log}"\nexit 0\n'
            )
            gnu_tar.chmod(0o755)
            cmd = (
                f'PATH="{root}:/usr/bin:/bin"\nVERBOSE=0\nCONF_RESTORE="{archive}"\n'
                'v() { :; }\n' + block
            )
            subprocess.run(["bash", "-c", cmd], check=True)
            self.assertIn("--ignore-zeros", args_log.read_text())

            # BusyBox tar stub: must NOT receive --ignore-zeros
            args_log.unlink()
            gnu_tar.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--version" ]; then exit 1; fi\n'
                f'printf "%s\\n" "$*" > "{args_log}"\nexit 0\n'
            )
            subprocess.run(["bash", "-c", cmd], check=True)
            recorded = args_log.read_text()
            self.assertNotIn("--ignore-zeros", recorded)
            self.assertIn("-xzf", recorded)

    def test_keep_d_ferroos_preserves_required_configs_without_cache_bloat(self):
        lines = [ln.strip() for ln in KEEP_FERROOS_PATH.read_text().splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        for required in (
            "/etc/ferro/",
            "/etc/ferro-setup.done",
            "/etc/apk/repositories.d/customfeeds.list",
            "/etc/zte/UX3326.ini",
            "/etc/frp/",
            "/etc/mihomo/config.yaml",
            "/etc/mihomo/rules/",
            "/etc/mihomo/certs/",
            "/etc/sing-box/config.json",
            "/etc/xray/config.json",
        ):
            self.assertIn(required, lines)
        # Never keep whole proxy data dirs (avoid cache.db / *.mmdb / *.dat bloat) or globs
        for forbidden in ("/etc/mihomo/", "/etc/sing-box/", "/etc/xray/"):
            self.assertNotIn(forbidden, lines)
        for ln in lines:
            self.assertNotIn("*", ln, f"keep.d/ferroos must not use globs (breaks zte-overlay-rescue): {ln}")


class UciDefaultsPreservationTests(unittest.TestCase):
    def _prep_env(self, root: Path, initial_uci: dict):
        bin_dir = root / "bin"
        etc_cfg = root / "etc/config"
        rom_cfg = root / "rom/etc/config"
        init_d = root / "etc/init.d"
        flags_d = root / "flags"
        for d in (bin_dir, etc_cfg, rom_cfg, init_d, flags_d):
            d.mkdir(parents=True, exist_ok=True)
        uci_bin = bin_dir / "uci"
        uci_bin.write_text(UCI_SHIM, encoding="utf-8")
        uci_bin.chmod(0o755)
        state = root / "uci.state"
        _write_uci(state, initial_uci)
        log = root / "init.log"
        log.write_text("", encoding="utf-8")
        return bin_dir, uci_bin, etc_cfg, rom_cfg, init_d, flags_d, state, log

    def test_95_ferro_mem_slim_preserves_user_enabled_ttyd_ddnsto_usteer(self):
        # 1. Fresh install disables default ttyd, unconfigured ddnsto, default usteer
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, uci_bin, etc_cfg, rom_cfg, init_d, flags_d, state, log = self._prep_env(root, {
                "system.@system[0]": "system",
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].interface": "@lan",
                "ttyd.@ttyd[0].command": "/bin/login",
                "ddnsto.@ddnsto[0]": "ddnsto",
                "ddnsto.@ddnsto[0].enabled": "0",
                "usteer.@usteer[0]": "usteer",
                "usteer.@usteer[0].network": "lan",
                "zte_roam.global.enabled": "0",
            })
            for name in ("ttyd", "ddnsto", "usteer"):
                (etc_cfg / name).write_text(f"config {name}\n")
                (rom_cfg / name).write_text(f"config {name}\n")
            for svc in ("ttyd", "rpcd", "ddnsto", "usteer"):
                (flags_d / svc).write_text("1")
                _make_init_stub(init_d / svc, flags_d / svc, log, svc)
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_BIN": str(uci_bin),
                "UCI_STATE": str(state),
                "SYSCTL_D": str(root / "sysctl.d"),
                "INIT_D": str(init_d),
                "ETC_CONFIG": str(etc_cfg),
                "ROM_ETC_CONFIG": str(rom_cfg),
                "IPSEC_ENABLED_FLAG": str(root / "no-ipsec"),
            }
            subprocess.run(["sh", str(SCRIPT_MEM_SLIM)], env=env, check=True)
            out = _read_uci(state)
            self.assertEqual(out["ttyd.@ttyd[0].enable"], "0")
            self.assertEqual(out["ddnsto.@ddnsto[0].enabled"], "0")
            self.assertFalse((flags_d / "ddnsto").exists())
            self.assertFalse((flags_d / "usteer").exists())
            self.assertEqual(out["system.@system[0].ferro402_mem_slim_migrated"], "1")
            self.assertEqual(out["system.@system[0].ferro402_plugins_ondemand_migrated"], "1")

        # 2. Upgrade from 3.x/4.0.x with user-configured ttyd, ddnsto token, and usteer roaming
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, uci_bin, etc_cfg, rom_cfg, init_d, flags_d, state, log = self._prep_env(root, {
                "system.@system[0]": "system",
                "ttyd.@ttyd[0]": "ttyd",
                "ttyd.@ttyd[0].enable": "1",
                "ttyd.@ttyd[0].port": "7681",
                "ddnsto.@ddnsto[0]": "ddnsto",
                "ddnsto.@ddnsto[0].enabled": "1",
                "ddnsto.@ddnsto[0].token": "user-secret-token",
                "usteer.@usteer[0]": "usteer",
                "zte_roam.global.enabled": "1",
            })
            for name in ("ttyd", "ddnsto", "usteer"):
                (etc_cfg / name).write_text(f"config {name}\n")
                (rom_cfg / name).write_text(f"config {name}\n")
            for svc in ("ttyd", "rpcd", "ddnsto", "usteer"):
                (flags_d / svc).write_text("1")
                _make_init_stub(init_d / svc, flags_d / svc, log, svc)
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_BIN": str(uci_bin),
                "UCI_STATE": str(state),
                "SYSCTL_D": str(root / "sysctl.d"),
                "INIT_D": str(init_d),
                "ETC_CONFIG": str(etc_cfg),
                "ROM_ETC_CONFIG": str(rom_cfg),
                "IPSEC_ENABLED_FLAG": str(root / "no-ipsec"),
            }
            subprocess.run(["sh", str(SCRIPT_MEM_SLIM)], env=env, check=True)
            out = _read_uci(state)
            self.assertEqual(out["ttyd.@ttyd[0].enable"], "1")
            self.assertEqual(out["ddnsto.@ddnsto[0].enabled"], "1")
            self.assertTrue((flags_d / "ddnsto").exists())
            self.assertTrue((flags_d / "usteer").exists())
            actions = log.read_text().splitlines()
            self.assertNotIn("ttyd:stop", actions)
            self.assertNotIn("ddnsto:disable", actions)
            self.assertNotIn("usteer:disable", actions)

    def test_96_ferro_apid_runs_once_and_preserves_custom_uhttpd_on_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, uci_bin, _, _, init_d, flags_d, state, log = self._prep_env(root, {
                "system.@system[0]": "system",
                "uhttpd.main": "uhttpd",
                "uhttpd.main.home": "/www/old",
                "uhttpd.main.cgi_prefix": "/cgi-bin",
                "uhttpd.defaults.commonname": "iStoreOS",
            })
            www = root / "www"
            (www / "ferro").mkdir(parents=True)
            (www / "ferro/index.html").write_text("<html></html>")
            run_dir = root / "run/ferro"
            (flags_d / "uhttpd").write_text("1")
            _make_init_stub(init_d / "uhttpd", flags_d / "uhttpd", log, "uhttpd")
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_BIN": str(uci_bin),
                "UCI_STATE": str(state),
                "INIT_D": str(init_d),
                "WWW_ROOT": str(www),
                "RUN_DIR": str(run_dir),
            }
            # First boot: applies FerroOS defaults and writes sentinel
            subprocess.run(["sh", str(SCRIPT_FERRO_APID)], env=env, check=True)
            out1 = _read_uci(state)
            self.assertEqual(out1["uhttpd.main.home"], "/www")
            self.assertEqual(out1["uhttpd.defaults.commonname"], "FerroOS")
            self.assertIn("/api=unix:/run/ferro/apid.sock", out1["uhttpd.main.proxy_prefix"])
            self.assertNotIn("uhttpd.main.cgi_prefix", out1)
            self.assertFalse((flags_d / "uhttpd").exists())
            self.assertEqual(out1["system.@system[0].ferro_apid_uhttpd_init"], "1")

            # Subsequent upgrade: user customized uhttpd & re-enabled it -> sentinel protects all changes
            out1["uhttpd.main.home"] = "/srv/custom-www"
            out1["uhttpd.main.cgi_prefix"] = "/custom-cgi"
            _write_uci(state, out1)
            (flags_d / "uhttpd").write_text("1")
            log.write_text("")
            subprocess.run(["sh", str(SCRIPT_FERRO_APID)], env=env, check=True)
            out2 = _read_uci(state)
            self.assertEqual(out2["uhttpd.main.home"], "/srv/custom-www")
            self.assertEqual(out2["uhttpd.main.cgi_prefix"], "/custom-cgi")
            self.assertTrue((flags_d / "uhttpd").exists())
            self.assertEqual(log.read_text(), "")

    def test_41_upnp_force_sentinel_and_upgrade_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, uci_bin, _, _, _, _, state, _ = self._prep_env(root, {
                "system.@system[0]": "system",
                "upnpd.config": "upnpd",
                "upnpd.config.use_stun": "0",
                "upnpd.config.stun_host": "stun.miwifi.com",
            })
            env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "UCI_BIN": str(uci_bin), "UCI_STATE": str(state)}
            # Fresh install: applies default and sets sentinel
            subprocess.run(["sh", str(SCRIPT_UPNP_FORCE)], env=env, check=True)
            out1 = _read_uci(state)
            self.assertNotIn("upnpd.config.use_stun", out1)
            self.assertEqual(out1["upnpd.config.stun_host"], "stun.sipgate.net")
            self.assertEqual(out1["upnpd.config.force_forwarding"], "1")
            self.assertEqual(out1["system.@system[0].istoreos_upnp_force_init"], "1")

            # Subsequent upgrade: preserves user's custom STUN & force_forwarding=0
            out1["upnpd.config.use_stun"] = "1"
            out1["upnpd.config.stun_host"] = "stun.example.org"
            out1["upnpd.config.force_forwarding"] = "0"
            _write_uci(state, out1)
            subprocess.run(["sh", str(SCRIPT_UPNP_FORCE)], env=env, check=True)
            out2 = _read_uci(state)
            self.assertEqual(out2["upnpd.config.use_stun"], "1")
            self.assertEqual(out2["upnpd.config.stun_host"], "stun.example.org")
            self.assertEqual(out2["upnpd.config.force_forwarding"], "0")

    def test_09_istoreos_preserves_argon_and_wwan_on_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, _, etc_cfg, _, etc_init, _, state, _ = self._prep_env(root, {
                "system.@system[0]": "system",
                "system.@system[0].istoreos_defaults_init": "1",
                "argon.@global[0]": "global",
                "argon.@global[0].mode": "dark",
                "network.wwan.proto": "none",
            })
            (etc_cfg / "fstab").write_text("# mock\n")
            (etc_cfg / "argon").write_text("config global\n")
            dt_compat = root / "compat"
            dt_compat.write_text("zte,g100s-17n3\0")
            src = SCRIPT_09_ISTOREOS.read_text()
            src = src.replace("/etc/config/", str(etc_cfg) + "/")
            src = src.replace("/etc/init.d/", str(etc_init) + "/")
            src = src.replace("/bin/rescan_nic", str(root / "no-rescan"))
            script = root / "09_istoreos"
            script.write_text(src)
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_STATE": str(state),
                "ZWRT_DT_COMPAT": str(dt_compat),
                "ZWRT_BOARD_NAME": str(root / "no-board"),
                "ZWRT_DT_FW": str(root / "no-fw"),
            }
            subprocess.run(["sh", str(script)], env=env, check=True)
            out = _read_uci(state)
            self.assertEqual(out["argon.@global[0].mode"], "dark")
            self.assertEqual(out["network.wwan.proto"], "none")

    def test_96_zte_fttr_bridge_and_99_wan_ports_sentinels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir, uci_bin, etc_cfg, _, init_d, flags_d, state, log = self._prep_env(root, {
                "system.@system[0]": "system",
                "network.@device[0]": "device",
                "network.@device[0].name": "br-lan",
                "network.@device[0].ports": "eth0",
            })
            dt_node = root / "zte,companion-fttr"
            dt_node.write_text("1")
            env_fttr = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_BIN": str(uci_bin),
                "UCI_STATE": str(state),
                "FTTR_DT_NODE": str(dt_node),
            }
            # First run: adds fttr0 and writes sentinel
            subprocess.run(["sh", str(SCRIPT_FTTR_BRIDGE)], env=env_fttr, check=True)
            out1 = _read_uci(state)
            self.assertIn("fttr0", out1["network.@device[0].ports"])
            self.assertEqual(out1["system.@system[0].zte_fttr_bridge_init"], "1")

            # Subsequent upgrade after user removes fttr0 from br-lan: stays removed
            out1["network.@device[0].ports"] = "eth0"
            _write_uci(state, out1)
            subprocess.run(["sh", str(SCRIPT_FTTR_BRIDGE)], env=env_fttr, check=True)
            out2 = _read_uci(state)
            self.assertNotIn("fttr0", out2["network.@device[0].ports"])

            # 99-zx279133-wan-ports: first run enables service & sets firewall include + sentinel
            fw_conf = etc_cfg / "firewall"
            fw_conf.write_text("config defaults\n")
            _make_init_stub(init_d / "zx279133-wan-ports", flags_d / "wan-ports", log, "wan-ports")
            env_wan = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_BIN": str(uci_bin),
                "UCI_STATE": str(state),
                "INIT_SCRIPT": str(init_d / "zx279133-wan-ports"),
                "FIREWALL_CONF": str(fw_conf),
            }
            subprocess.run(["sh", str(SCRIPT_WAN_PORTS)], env=env_wan, check=True)
            w1 = _read_uci(state)
            self.assertTrue((flags_d / "wan-ports").exists())
            self.assertEqual(w1["firewall.zx279133_wan_ports.path"], "/usr/share/zx279133/fw4-wan-ports.sh")
            self.assertEqual(w1["system.@system[0].zx279133_wan_ports_init"], "1")

            # Subsequent upgrade after user disables service & customizes path: preserved!
            (flags_d / "wan-ports").unlink()
            w1["firewall.zx279133_wan_ports.path"] = "/etc/custom-wan.sh"
            _write_uci(state, w1)
            log.write_text("")
            subprocess.run(["sh", str(SCRIPT_WAN_PORTS)], env=env_wan, check=True)
            w2 = _read_uci(state)
            self.assertFalse((flags_d / "wan-ports").exists())
            self.assertEqual(w2["firewall.zx279133_wan_ports.path"], "/etc/custom-wan.sh")
            self.assertEqual(log.read_text(), "")


if __name__ == "__main__":
    unittest.main()
