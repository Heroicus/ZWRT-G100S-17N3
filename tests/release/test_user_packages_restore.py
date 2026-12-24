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
        # Never keep whole proxy data dirs (avoid cache.db / *.mmdb / *.dat bloat),
        # bare binaries (would blow up Web backup 8 MiB cap), or globs.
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

    def test_sysupgrade_preserves_bare_binaries_only_in_flash_mode_not_web_backup(self):
        # Contract: real flash calls create_backup_archive "$CONF_TAR" 1;
        # Web backup (-b) calls create_backup_archive "$CONF_BACKUP" (default 0).
        self.assertIn('create_backup_archive "$CONF_TAR" 1', SYSUPGRADE)
        self.assertIn('create_backup_archive "$CONF_BACKUP"\n', SYSUPGRADE)
        fn_start = SYSUPGRADE.index("append_upgrade_preserved_binaries()")
        fn_end = SYSUPGRADE.index("create_backup_archive()")
        fn_src = SYSUPGRADE[fn_start:fn_end]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("usr/bin", "etc/init.d", "etc/rc.d", "rom/usr/bin", "tmp"):
                (root / rel).mkdir(parents=True, exist_ok=True)
            (root / "usr/bin/mihomo").write_bytes(b"\x7fELF" + b"M" * 4096)
            (root / "etc/init.d/mihomo").write_text("#!/bin/sh\n")
            os.symlink("../init.d/mihomo", root / "etc/rc.d/S99mihomo")
            (root / "usr/bin/lucky").write_bytes(b"\x7fELF" + b"L" * 2048)
            (root / "etc/init.d/lucky").write_text("#!/bin/sh\n")

            conffiles = root / "conffiles"
            conffiles.write_text("/etc/config/network\n")
            # Redirect root paths to our temp root while keeping df -Pk /tmp functional
            patched = "logger() { :; }\n" + fn_src
            for prefix in ("/etc/", "/usr/bin/", "/usr/sbin/", "/rom"):
                patched = patched.replace(prefix, f"{root}{prefix}")
            # 1. Normal headroom: mihomo, init.d/mihomo, S99mihomo, lucky, init.d/lucky all appended
            subprocess.run(
                ["sh", "-c", f'v() {{ :; }}\n{patched}\nappend_upgrade_preserved_binaries "{conffiles}"'],
                check=True,
            )
            entries = conffiles.read_text().splitlines()
            self.assertIn(f"{root}/usr/bin/mihomo", entries)
            self.assertIn(f"{root}/etc/init.d/mihomo", entries)
            self.assertIn(f"{root}/etc/rc.d/S99mihomo", entries)
            self.assertIn(f"{root}/usr/bin/lucky", entries)
            self.assertIn(f"{root}/etc/init.d/lucky", entries)

            # 2. Low /tmp headroom: huge binaries skipped safely while init scripts & configs remain!
            conffiles.write_text("/etc/config/network\n")
            low_df = 'df() { printf "Filesystem 1024-blocks Used Available Capacity Mounted\\ntmpfs 10000 9000 1024 90%% /tmp\\n"; }\n'
            subprocess.run(
                ["sh", "-c", f'v() {{ :; }}\n{low_df}{patched}\nappend_upgrade_preserved_binaries "{conffiles}"'],
                check=True,
            )
            entries_low = conffiles.read_text().splitlines()
            self.assertIn("/etc/config/network", entries_low)
            self.assertIn(f"{root}/etc/init.d/mihomo", entries_low)
            self.assertNotIn(f"{root}/usr/bin/mihomo", entries_low)
            self.assertNotIn(f"{root}/usr/bin/lucky", entries_low)

    def test_offline_geo_budget_and_skip_receipt_never_enter_config_backup(self):
        geo = [
            "etc/mihomo/country.mmdb", "etc/mihomo/Country.mmdb", "etc/mihomo/geoip.metadb",
            "etc/mihomo/geoip.dat", "etc/mihomo/geosite.dat", "etc/mihomo/ASN.mmdb",
            "etc/sing-box/geoip.db", "etc/sing-box/geosite.db", "etc/xray/geoip.dat",
            "etc/xray/geosite.dat",
        ]
        report = "etc/backup/upgrade-preserved-skipped.txt"
        config = "etc/mihomo/config.yaml"
        binary = "usr/bin/mihomo"
        lucky = "usr/bin/lucky"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in [*geo, config, binary, lucky, report]:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_bytes(b"fixture")
            src = SYSUPGRADE[SYSUPGRADE.index("append_upgrade_preserved_binaries()"):
                             SYSUPGRADE.index("create_backup_archive()")]
            for prefix in ("/etc/", "/usr/", "/rom", "/proc/meminfo"):
                src = src.replace(prefix, f"{root}{prefix}")
            self.assertEqual(SYSUPGRADE.count('filter_upgrade_preserved "$CONFFILES"'), 2)

            def collect(flash, free):
                listing = root / "list"
                listing.write_text("".join(f"{root}/{rel}\n" for rel in [*geo, config, binary, lucky, report]))
                cmd = src + """
df() { echo 'header'; echo "tmpfs 0 0 $FREE"; }
logger() { echo "$*" >> logs; }
filter_upgrade_preserved list || exit 1
if [ "$FLASH" = 1 ]; then append_upgrade_preserved_binaries list || exit 1; fi
"""
                run = subprocess.run(["sh", "-c", cmd], cwd=root, capture_output=True, text=True,
                                     env=dict(os.environ, FREE=str(free), FLASH=str(int(flash))))
                self.assertEqual(run.returncode, 0, run.stderr)
                members = [str(Path(line).relative_to(root)) for line in listing.read_text().splitlines()]
                subprocess.run(["tar", "czf", "backup.tgz", *members], cwd=root, check=True)
                with tarfile.open(root / "backup.tgz") as tf:
                    if report in tf.getnames():
                        self.assertEqual(tf.extractfile(report).read().decode(), run.stderr)
                    return set(tf.getnames()), run.stderr

            # Even a broad user keep-list cannot leak offline payloads or a stale receipt.
            self.assertEqual(collect(False, 999999), ({config}, ""))
            with (root / binary).open("wb") as f:
                f.truncate(55 * 1024 * 1024)
            self.assertEqual(collect(True, 40000), ({config, binary, lucky, *geo}, ""))
            self.assertFalse((root / report).exists())
            # Individually both files fit, but not together. The second one must be reported.
            for rel in (binary, lucky):
                (root / rel).write_bytes(os.urandom(1024 * 1024))
            with (root / geo[-1]).open("wb") as f:
                f.truncate(81920 * 1024 + 1)
            names, stderr = collect(True, 24576 + 1500)
            self.assertIn(binary, names)
            self.assertNotIn(lucky, names)
            self.assertNotIn(geo[-1], names)
            self.assertIn(report, names)
            self.assertIn("low /tmp", stderr)
            self.assertIn("exceeds 81920 KiB", stderr)
            for line in stderr.splitlines():
                self.assertIn(line, (root / "logs").read_text())
            self.assertEqual(collect(False, 999999), ({config}, ""))
            (root / geo[-1]).unlink()
            names, stderr = collect(True, 999999)
            self.assertNotIn(report, names)
            self.assertEqual(stderr, "")
            self.assertFalse((root / report).exists())

    def test_restore_user_packages_starts_enabled_services_and_signals_ferro_apid(self):
        restore_script = BASE / "usr/sbin/restore-user-packages"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            etc_cfg = root / "etc/config"
            init_d = root / "etc/init.d"
            ferro_d = root / "etc/ferro"
            ts_dir = root / "var/lib/tailscale"
            flags_d = root / "flags"
            for d in (bin_dir, etc_cfg, init_d, ferro_d, ts_dir, flags_d):
                d.mkdir(parents=True, exist_ok=True)

            # Stubs: ip, nslookup, apk, uci, logger
            (bin_dir / "ip").write_text("#!/bin/sh\necho 'default via 192.168.1.1 dev wan'\n")
            (bin_dir / "nslookup").write_text("#!/bin/sh\nexit 0\n")
            (bin_dir / "logger").write_text("#!/bin/sh\nexit 0\n")
            (bin_dir / "uci").write_text(UCI_SHIM, encoding="utf-8")
            apk_log = root / "apk.log"
            apk_db = root / "installed"
            apk_db.write_text("P:base-files\n")
            (bin_dir / "apk").write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> "{apk_log}"\n'
                'if [ "$1" = "add" ]; then\n'
                '  if [ "$2" = "broken-pkg" ]; then exit 1; fi\n'
                f'  printf "P:%s\\n" "$2" >> "{apk_db}"\n'
                'fi\nexit 0\n'
            )
            for tool in ("ip", "nslookup", "logger", "uci", "apk"):
                (bin_dir / tool).chmod(0o755)

            state = root / "uci.state"
            _write_uci(state, {
                "zerotier.@zerotier[0]": "zerotier",
                "zerotier.@zerotier[0].enabled": "1",
                "aria2.@aria2[0]": "aria2",
                "aria2.@aria2[0].enabled": "0",
                "ddnsto.@ddnsto[0]": "ddnsto",
                "ddnsto.@ddnsto[0].enabled": "1",
                "ddnsto.@ddnsto[0].token": "valid-token",
            })
            (etc_cfg / "zerotier").write_text("config zerotier 'sample_config'\n\toption enabled '1'\n")
            (etc_cfg / "aria2").write_text("config aria2 'main'\n\toption enabled '0'\n")
            (etc_cfg / "ddnsto").write_text("config ddnsto\n\toption enabled '1'\n\toption token 'valid-token'\n")
            (ferro_d / "proxy-sing-box.json").write_text('{"enabled":true,"mode":"tproxy"}\n')
            (ferro_d / "app-frpc.json").write_text('{"enabled":true}\n')
            (ts_dir / "tailscaled.state").write_text("saved-tailscale-node-key\n")

            init_log = root / "init.log"
            init_log.write_text("")
            for svc in ("zerotier", "aria2", "ddnsto", "tailscale", "sing-box", "frpc"):
                _make_init_stub(init_d / svc, flags_d / svc, init_log, svc)

            world = root / "user_world_packages.txt"
            world.write_text("sing-box\nfrpc\nzerotier\naria2\nddnsto\ntailscale\n")
            trigger = root / "run/ferro/reconcile-apps.trigger"
            done = root / "done"
            failed = root / "failed"
            log_file = root / "restore.log"

            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "UCI_STATE": str(state),
                "UCI_BIN": str(bin_dir / "uci"),
                "LIST": str(root / "no-list"),
                "WORLD_LIST": str(world),
                "DONE": str(done),
                "FAILED": str(failed),
                "LOG": str(log_file),
                "APK_INSTALLED": str(apk_db),
                "INIT_D": str(init_d),
                "ETC_CONFIG": str(etc_cfg),
                "FERRO_DIR": str(ferro_d),
                "RECONCILE_TRIGGER": str(trigger),
                "TAILSCALE_STATE_DIRS": str(ts_dir),
                "UPDATE_RETRY_SLEEP": "0",
                "ADD_RETRY_SLEEP": "0",
                "RETRY_SLEEP": "0",
            }
            subprocess.run(["sh", str(restore_script)], env=env, check=True)
            self.assertTrue(done.exists())
            self.assertFalse(failed.exists())
            actions = init_log.read_text().splitlines()
            # Enabled services started; disabled aria2 stays stopped; ferro-managed sing-box & frpc deferred to trigger!
            self.assertIn("zerotier:start", actions)
            self.assertIn("ddnsto:start", actions)
            self.assertIn("tailscale:start", actions)
            self.assertNotIn("aria2:start", actions)
            self.assertNotIn("sing-box:start", actions)
            self.assertNotIn("frpc:start", actions)
            self.assertTrue(trigger.exists())
            self.assertIn("sing-box", trigger.read_text())
            self.assertIn("frpc", trigger.read_text())

            # Partial failure: succeeded packages still start & trigger ferro-apid, while .done is NOT written!
            done.unlink()
            trigger.unlink()
            init_log.write_text("")
            apk_db.write_text("P:base-files\n")
            world.write_text("zerotier\nbroken-pkg\n")
            proc = subprocess.run(["sh", str(restore_script)], env=env)
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(done.exists())
            self.assertTrue(failed.exists())
            self.assertIn("broken-pkg", failed.read_text())
            self.assertIn("zerotier:start", init_log.read_text().splitlines())
            self.assertTrue(trigger.exists())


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
