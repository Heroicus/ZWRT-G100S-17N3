#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""FerroOS 6.0 Offline Cross-Version, Applet Fault-Injection & Live UDS Multi-Domain TX E2E Gate.

Three fast, deterministic, zero-flakiness host test suites sharing one cached
`zte-core` (`production,ferro-api`) binary:
  Suite 1 — Cross-Version Chained Upgrade Matrix (`v4.6.5`, `v5.0.6`, `v5.0.10` -> `v6.0`
            x boards `17N3` / `17N6` / `256M`) + corrupt-CRC negative guard + transitive
            APK dependency regression (`#1333`).
  Suite 2 — Wave 2 Compiled-Applet CLI Fault-Injection & Real OS Symlink Multicall Dispatch
            (locking `d882b0ef` `argv[0]` dispatch across all Wave 1/2/3 applets).
  Suite 3 — Wave 3 Live UDS `ferro-apid` Multi-Domain Transaction & Schema E2E across all 8
            lockout domains (`network_core`, `wireless_core`, `firewall_core`, `pon_uplink`,
            `multiwan_routing`, `proxy`, `ipsec_gw`, `system_access`) + Class B non-lockout.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import install_applet_symlinks, parse_uci_file, run_applet, zte_core_binary


BOARDS = {
    "17N3": {
        "compat": b"zte,g100s-17n3\0zte,zx279133\0",
        "board_name": "zte,g100s-17n3",
        "mtd": (
            "dev: size erasesize name\n"
            'mtd1: 00080000 00040000 "u-boot-env"\n'
            'mtd4: 01000000 00040000 "kernel"\n'
            'mtd5: 1d000000 00040000 "ubi"\n'
        ),
    },
    "17N6": {
        "compat": b"zte,g100p-17n6\0zte,zx279133\0",
        "board_name": "zte,g100p-17n6",
        "mtd": (
            "dev: size erasesize name\n"
            'mtd1: 00080000 00040000 "u-boot-env"\n'
            'mtd6: 01000000 00040000 "kernel"\n'
            'mtd7: 1d000000 00040000 "ubi"\n'
        ),
    },
    "256M": {
        "compat": b"zte,g100p-17n3-256m\0zte,zx279133\0",
        "board_name": "zte,g100p-17n3-256m",
        "mtd": (
            "dev: size erasesize name\n"
            'mtd1: 00080000 00020000 "u-boot-env"\n'
            'mtd4: 01000000 00020000 "kernel"\n'
            'mtd5: 0d500000 00020000 "ubi"\n'
        ),
    },
}

TEST_BUILD_ID = "0123456789abcdef0123456789abcdef01234567"
TEST_BOOT_ID = "22222222-3333-4444-5555-666666666666"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot_dir_hashes(directory: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not directory.is_dir():
        return out
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            out[path.relative_to(directory).as_posix()] = sha256_bytes(path.read_bytes())
    return out


def make_tar_gz(members: list[tuple[str, bytes, int]], *, lone_zero_after_first: bool = False) -> bytes:
    """Build a deterministic .tgz archive (optionally injecting a legacy lone 512B zero block)."""
    if lone_zero_after_first and len(members) >= 2:
        head_name, head_data, head_mode = members[0]
        buf1 = io.BytesIO()
        with tarfile.open(fileobj=buf1, mode="w") as tf:
            ti = tarfile.TarInfo(head_name)
            ti.size = len(head_data)
            ti.mode = head_mode
            ti.mtime = 1735000000
            tf.addfile(ti, io.BytesIO(head_data))
        data_blocks = ((len(head_data) + 511) // 512) * 512
        first_member_plus_lone_zero = buf1.getvalue()[: 512 + data_blocks] + (b"\x00" * 512)

        buf2 = io.BytesIO()
        with tarfile.open(fileobj=buf2, mode="w") as tf:
            for name, data, mode in members[1:]:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                ti.mode = mode
                ti.mtime = 1735000000
                tf.addfile(ti, io.BytesIO(data))
        return gzip.compress(first_member_plus_lone_zero + buf2.getvalue(), mtime=0)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data, mode in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = 1735000000
            tf.addfile(ti, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), mtime=0)


def seed_upgrade_base_sysroot(root: Path, board_key: str) -> None:
    board = BOARDS[board_key]
    for rel in (
        "etc/config",
        "rom/etc/config",
        "etc/init.d",
        "etc/rc.d",
        "etc/sysctl.d",
        "etc/backup",
        "etc/ferro",
        "lib/apk/db",
        "overlay/.zwrt",
        "proc/device-tree",
        "proc/sys/kernel/random",
        "run/ferro",
        "tmp/sysinfo",
        "dev",
        "var/lock",
        "www/ferro",
    ):
        (root / rel).mkdir(parents=True, exist_ok=True)

    (root / "proc/device-tree/compatible").write_bytes(board["compat"])
    (root / "tmp/sysinfo/board_name").write_text(board["board_name"] + "\n", encoding="utf-8")
    (root / "proc/mtd").write_text(board["mtd"], encoding="utf-8")
    (root / "dev/mtd1").write_bytes(b"")
    (root / "proc/sys/kernel/random/boot_id").write_text(TEST_BOOT_ID + "\n", encoding="utf-8")
    (root / "proc/mounts").write_text(
        "ubi0_1 /overlay ubifs rw,relatime 0 0\noverlayfs:/overlay / overlay rw 0 0\n",
        encoding="utf-8",
    )
    (root / "www/ferro/index.html").write_text("<html></html>\n", encoding="utf-8")

    for sub in ("etc", "rom/etc"):
        (root / sub / "zwrt_version").write_text("6.0.0\n", encoding="utf-8")
        (root / sub / "zwrt_build").write_text(TEST_BUILD_ID + "\n", encoding="utf-8")
        (root / sub / "zwrt_sequence").write_text("600\n", encoding="utf-8")

    for acct in ("passwd", "group", "shadow"):
        (root / "etc" / acct).write_text("root:x:0:\n", encoding="utf-8")

    (root / "etc/config/ferroos").write_text(
        "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
        encoding="utf-8",
    )
    (root / "lib/apk/db/installed").write_text(
        "P:base-files\nV:1.0\n\nP:libc\nV:1.2.5\n\n",
        encoding="utf-8",
    )
    (root / "run/ferro/control-plane.ready").write_text(f"ok:{TEST_BOOT_ID}\n", encoding="utf-8")

    # Seed an OTA receipt ready for post-upgrade boot-watchdog confirmation.
    receipt = {
        "transaction_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "boot_id_before": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "target_version": "6.0.0",
        "target_build_id": TEST_BUILD_ID,
        "release_sequence": 600,
        "image_sha256": "a" * 64,
        "keep_config": True,
        "backup_verified": True,
        "board": board["board_name"],
        "compat_version": "1.0" if board_key == "256M" else "2.0",
    }
    (root / "overlay/.zwrt/upgrade-receipt.json").write_text(
        json.dumps(receipt) + "\n", encoding="utf-8"
    )


def build_version_archive(version: str) -> bytes:
    """Synthesize realistic v4.6.5 / v5.0.6 / v5.0.10 keep-config .tgz fixtures."""
    common_net = (
        "config device\n"
        "\toption name 'br-lan'\n"
        "\toption type 'bridge'\n"
        "\tlist ports 'lan1'\n"
        "\tlist ports 'lan2'\n"
        "\tlist ports 'lan3'\n"
        "\tlist ports 'lan4'\n"
        "\n"
        "config interface 'lan'\n"
        "\toption device 'br-lan'\n"
        "\toption proto 'static'\n"
        "\toption ipaddr '192.168.10.1'\n"
        "\toption netmask '255.255.255.0'\n"
        "\n"
        "config interface 'wan'\n"
        "\toption device 'pon.41'\n"
        "\toption proto 'pppoe'\n"
    ).encode("utf-8")

    common_sys = (
        "config system\n"
        "\toption hostname 'FerroRouter'\n"
        "\toption timezone 'CST-8'\n"
        "\toption istoreos_defaults_init '1'\n"
    ).encode("utf-8")

    world_with_injections = (
        "# user world packages\n"
        "--allow-untrusted\n"
        "../escape\n"
        "!negated\n"
        "@testing\n"
        "base-files\n"
        "iperf3\n"
        "iperf3\n"
        "frpc\n"
    ).encode("utf-8")

    if version == "v4.6.5":
        members = [
            ("etc/backup/user_world_packages.txt", world_with_injections, 0o644),
            ("etc/config/network", common_net, 0o600),
            ("etc/config/system", common_sys, 0o600),
            (
                "etc/config/zte_pon",
                (
                    "config pon 'main'\n"
                    "\toption enabled '1'\n"
                    "\toption mode 'xgpon'\n"
                    "\toption serial_number 'ZTEG4650CAFE'\n"
                    "\toption loid 'LOID465'\n"
                ).encode("utf-8"),
                0o600,
            ),
            (
                "etc/ipsec-gw/dns.pre.state",
                b"NORESOLV='0'\nSERVERS='223.5.5.5 119.29.29.29'\n",
                0o600,
            ),
        ]
        return make_tar_gz(members, lone_zero_after_first=True)

    if version == "v5.0.6":
        manifest = json.dumps(
            {
                "schema": 1,
                "source": "sysupgrade",
                "apk_world": ["iperf3", "iperf3", "tailscale", "frpc"],
                "raw_binaries": [],
                "geo_assets": [],
                "disabled_services": [],
            }
        ).encode("utf-8")
        members = [
            ("etc/config/network", common_net, 0o600),
            ("etc/config/system", common_sys, 0o600),
            ("etc/mihomo/config.yaml", b"mixed-port: 7890\nallow-lan: true\nmode: rule\n", 0o600),
            ("etc/config/mihomo", b"config mihomo 'config'\n\toption enabled '1'\n", 0o600),
            ("etc/config/tailscale", b"config settings 'settings'\n\toption enabled '1'\n", 0o600),
            ("var/lib/tailscale/tailscaled.state", b'{"state":"preserved-v506"}\n', 0o600),
            (
                "etc/config/uhttpd",
                (
                    "config uhttpd 'main'\n"
                    "\toption home '/srv/custom-www'\n"
                    "\toption redirect_https '1'\n"
                ).encode("utf-8"),
                0o644,
            ),
            (
                "etc/config/ttyd",
                b"config ttyd\n\toption enable '1'\n\toption port '7681'\n",
                0o644,
            ),
            (
                "etc/config/ddnsto",
                b"config ddnsto\n\toption enabled '1'\n\toption token 'tok-506-user'\n",
                0o600,
            ),
            (
                "etc/config/ferroos",
                b"config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '5.0.6'\n",
                0o644,
            ),
            ("etc/backup/pkg-restore-manifest.json", manifest, 0o644),
            ("etc/backup/user_world_packages.txt", world_with_injections, 0o644),
        ]
        return make_tar_gz(members)

    if version == "v5.0.10":
        members = [
            ("etc/config/network", common_net, 0o600),
            ("etc/config/system", common_sys, 0o600),
            (
                "etc/config/wireless",
                (
                    "config wifi-device 'radio0'\n"
                    "\toption type 'mac80211'\n"
                    "\toption band '2g'\n"
                    "\toption country 'CN'\n"
                    "\toption channel '6'\n"
                    "\toption htmode 'EHT40'\n"
                    "\n"
                    "config wifi-device 'radio1'\n"
                    "\toption type 'mac80211'\n"
                    "\toption band '5g'\n"
                    "\toption country 'CN'\n"
                    "\toption channel '36'\n"
                    "\toption htmode 'EHT160'\n"
                    "\n"
                    "config wifi-iface 'zte_wifi7_mlo'\n"
                    "\toption device 'radio1'\n"
                    "\toption mode 'ap'\n"
                    "\toption network 'lan'\n"
                    "\toption ssid 'Ferro-MLO-510'\n"
                    "\toption encryption 'sae-mixed'\n"
                    "\toption key 'SuperSecret510'\n"
                    "\toption mlo '1'\n"
                    "\toption uapsd '1'\n"
                ).encode("utf-8"),
                0o600,
            ),
            (
                "etc/swanctl/conf.d/vps.conf",
                b"connections {\n  vps {\n    version = 2\n  }\n}\n",
                0o600,
            ),
            (
                "etc/ferro/mwan-isp.json",
                b'{"enabled":true,"mode":"weighted_balance","weights":{"wan":7,"wan2":3}}\n',
                0o644,
            ),
            (
                "etc/config/upnpd",
                b"config upnpd 'config'\n\toption use_stun '1'\n\toption stun_host 'stun.custom.example'\n\toption force_forwarding '0'\n",
                0o644,
            ),
            (
                "etc/config/zte_fttr",
                b"config global 'global'\n\toption enabled '0'\n",
                0o644,
            ),
            (
                "etc/config/zmesh",
                b"config global 'global'\n\toption enabled '0'\n",
                0o644,
            ),
            (
                "etc/config/ferroos",
                b"config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '5.0.10'\n",
                0o644,
            ),
            ("etc/backup/user_world_packages.txt", world_with_injections, 0o644),
        ]
        return make_tar_gz(members)

    raise ValueError(f"unknown synthetic version: {version}")


class Suite1CrossVersionUpgradeMatrix(unittest.TestCase):
    """Suite 1: Cross-version chained upgrade matrix (v4.6.5/v5.0.6/v5.0.10 -> v6.0 x 3 boards)."""

    def test_cross_version_chained_upgrade_matrix_all_9_combinations(self):
        for version in ("v4.6.5", "v5.0.6", "v5.0.10"):
            archive_bytes = build_version_archive(version)
            for board_key in ("17N3", "17N6", "256M"):
                with self.subTest(version=version, board=board_key):
                    with tempfile.TemporaryDirectory(prefix=f"f6u-{version}-{board_key}-") as tmp:
                        root = Path(tmp)
                        seed_upgrade_base_sysroot(root, board_key)

                        # Enable user services in v5.0.6 to verify preservation across migration.
                        if version == "v5.0.6":
                            for svc in ("uhttpd", "ttyd", "ddnsto"):
                                init_p = root / "etc/init.d" / svc
                                init_p.write_text("#!/bin/sh /etc/rc.common\nSTART=50\n", encoding="utf-8")
                                init_p.chmod(0o755)
                                os.symlink(f"../init.d/{svc}", root / "etc/rc.d" / f"S50{svc}")

                        tgz = root / "sysupgrade.tgz"
                        tgz.write_bytes(archive_bytes)
                        marker = root / "tmp/zwrt-config-restored"
                        pmarker = root / "overlay/.zwrt/config-restored.json"

                        # 1. ferro-upgrade unpack --mode preinit
                        r_unpack = run_applet(
                            "ferro-upgrade",
                            "unpack",
                            "--mode",
                            "preinit",
                            "--target",
                            str(root),
                            "--state-file",
                            str(marker),
                            "--persistent-marker",
                            str(pmarker),
                            str(tgz),
                            check=False,
                        )
                        self.assertEqual(r_unpack.returncode, 0, r_unpack.stderr)
                        self.assertEqual(marker.read_text(encoding="utf-8").strip(), "ok")
                        self.assertEqual(json.loads(pmarker.read_text(encoding="utf-8"))["status"], "ok")

                        # 2. ferro-migrate run --phase early
                        r_early = run_applet(
                            "ferro-migrate", "run", "--phase", "early", "--root", str(root), check=False
                        )
                        self.assertEqual(r_early.returncode, 0, r_early.stderr)

                        # 3. ferro-migrate run --phase main (Pass 1)
                        r_main1 = run_applet(
                            "ferro-migrate", "run", "--phase", "main", "--root", str(root), check=False
                        )
                        self.assertEqual(r_main1.returncode, 0, r_main1.stderr)

                        ferroos_uci = parse_uci_file(root / "etc/config/ferroos")
                        self.assertEqual(ferroos_uci["migration"]["schema_version"], "14")
                        self.assertEqual(
                            parse_uci_file(root / "etc/config/network")["lan"]["ipaddr"],
                            "192.168.10.1",
                        )

                        if version == "v4.6.5":
                            self.assertTrue((root / "etc/ipsec-gw/dns.pre.state").is_file())
                            # Legacy zte_pon preserved or consolidated cleanly into pon
                            pon_exists = (root / "etc/config/pon").is_file() or (
                                root / "etc/config/zte_pon"
                            ).is_file()
                            self.assertTrue(pon_exists)
                        elif version == "v5.0.6":
                            self.assertIn("mixed-port: 7890", (root / "etc/mihomo/config.yaml").read_text())
                            self.assertIn(
                                "preserved-v506",
                                (root / "var/lib/tailscale/tailscaled.state").read_text(),
                            )
                            self.assertEqual(
                                parse_uci_file(root / "etc/config/uhttpd")["main"]["home"],
                                "/srv/custom-www",
                            )
                            self.assertEqual(
                                parse_uci_file(root / "etc/config/ttyd")["@ttyd[0]"]["enable"],
                                "1",
                            )
                            self.assertEqual(
                                parse_uci_file(root / "etc/config/ddnsto")["@ddnsto[0]"]["enabled"],
                                "1",
                            )
                        elif version == "v5.0.10":
                            wifi = parse_uci_file(root / "etc/config/wireless")
                            self.assertEqual(wifi["zte_wifi7_mlo"]["uapsd"], "1")
                            self.assertEqual(wifi["zte_wifi7_mlo"]["ssid"], "Ferro-MLO-510")
                            self.assertIn("vps {", (root / "etc/swanctl/conf.d/vps.conf").read_text())
                            self.assertEqual(
                                json.loads((root / "etc/ferro/mwan-isp.json").read_text())["mode"],
                                "weighted_balance",
                            )
                            self.assertEqual(
                                parse_uci_file(root / "etc/config/upnpd")["config"]["force_forwarding"],
                                "0",
                            )

                        # 4. Pass 2 idempotency: ZERO byte mutations across /etc/config/*!
                        before_pass2 = snapshot_dir_hashes(root / "etc/config")
                        r_main2 = run_applet(
                            "ferro-migrate", "run", "--phase", "main", "--root", str(root), check=False
                        )
                        self.assertEqual(r_main2.returncode, 0, r_main2.stderr)
                        after_pass2 = snapshot_dir_hashes(root / "etc/config")
                        self.assertEqual(
                            before_pass2,
                            after_pass2,
                            f"{version}/{board_key} Pass 2 mutated /etc/config/*",
                        )

                        # 5. ferro-pkg-restore plan: injection sanitized & deduplicated
                        r_plan = run_applet("ferro-pkg-restore", "plan", "--root", str(root), check=False)
                        self.assertEqual(r_plan.returncode, 0, r_plan.stderr)
                        plan = json.loads(r_plan.stdout)
                        names = [p["name"] for p in plan.get("packages", [])]
                        self.assertIn("iperf3", names)
                        self.assertEqual(names.count("iperf3"), 1, f"duplicate iperf3 in plan: {names}")
                        for bad in ("--allow-untrusted", "--bad-flag", "../escape", "!negated", "@testing"):
                            self.assertNotIn(bad, names)

                        # 6. zte-ota boot-watchdog: confirms & clears receipt, AND RAM-rescue is noop
                        r_ota = run_applet(
                            "zte-ota", "boot-watchdog", "--ota-only", "--root", str(root), check=False
                        )
                        self.assertEqual(r_ota.returncode, 0, r_ota.stderr)
                        ota_out = json.loads(r_ota.stdout)
                        self.assertTrue(ota_out["confirmed"], ota_out)
                        self.assertTrue(ota_out["ota_receipt_confirmed"], ota_out)
                        self.assertFalse((root / "overlay/.zwrt/upgrade-receipt.json").exists())

                        # RAM-rescue noop verification
                        (root / "proc/mounts").write_text("rootfs / rootfs rw 0 0\n", encoding="utf-8")
                        r_rescue = run_applet("zte-ota", "boot-watchdog", "--root", str(root), check=False)
                        self.assertEqual(r_rescue.returncode, 0, r_rescue.stderr)
                        rescue_out = json.loads(r_rescue.stdout)
                        self.assertTrue(rescue_out["skipped_noop"], rescue_out)
                        self.assertEqual(rescue_out["backend"], "ram-rescue")

    def test_corrupt_gzip_crc_fails_closed_and_migrate_refuses_to_clobber(self):
        with tempfile.TemporaryDirectory(prefix="f6u-crc-") as tmp:
            root = Path(tmp)
            seed_upgrade_base_sysroot(root, "17N3")
            orig_net = (
                "config interface 'lan'\n"
                "\toption device 'br-lan'\n"
                "\toption proto 'static'\n"
                "\toption ipaddr '192.168.10.1'\n"
                "\toption netmask '255.255.255.0'\n"
            )
            (root / "etc/config/network").write_text(orig_net, encoding="utf-8")
            (root / "etc/config/ferroos").write_text(
                "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '5.0.10'\n",
                encoding="utf-8",
            )

            good = make_tar_gz(
                [
                    ("etc/config/corrupt-probe", b"should-never-extract\n", 0o600),
                    ("etc/config/network", b"config interface 'lan'\n\toption ipaddr '10.0.0.1'\n", 0o600),
                ]
            )
            corrupt = bytearray(good)
            corrupt[-8] ^= 0xFF  # Corrupt gzip CRC32 trailer
            tgz = root / "sysupgrade.tgz"
            tgz.write_bytes(bytes(corrupt))
            marker = root / "tmp/zwrt-config-restored"
            pmarker = root / "overlay/.zwrt/config-restored.json"

            r_unpack = run_applet(
                "ferro-upgrade",
                "unpack",
                "--mode",
                "preinit",
                "--target",
                str(root),
                "--state-file",
                str(marker),
                "--persistent-marker",
                str(pmarker),
                str(tgz),
                check=False,
            )
            self.assertNotEqual(r_unpack.returncode, 0)
            self.assertEqual(marker.read_text(encoding="utf-8").strip(), "failed")
            self.assertFalse((root / "etc/config/corrupt-probe").exists())
            self.assertEqual((root / "etc/config/network").read_text(encoding="utf-8"), orig_net)

            # ferro-migrate must NOT clobber existing user LAN config after failed unpack
            r_mig = run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root), check=False)
            self.assertEqual(r_mig.returncode, 0, r_mig.stderr)
            self.assertEqual(
                parse_uci_file(root / "etc/config/network")["lan"]["ipaddr"],
                "192.168.10.1",
            )

    def test_transitive_apk_dependency_missing_libiperf3_regression_1333(self):
        """Locks #1333: P:iperf3 with D:libc libiperf3 missing libiperf3 MUST NOT be satisfied."""
        with tempfile.TemporaryDirectory(prefix="f6u-apk-") as tmp:
            root = Path(tmp)
            (root / "etc/backup").mkdir(parents=True)
            (root / "lib/apk/db").mkdir(parents=True)
            (root / "etc/backup/user_world_packages.txt").write_text("iperf3\n", encoding="utf-8")

            # Partial APK transaction: iperf3 recorded in installed DB, but libiperf3 missing!
            partial_db = (
                "P:libc\nV:1.2.5\n\n"
                "P:iperf3\nV:3.22-r1\nD:libc libiperf3\n\n"
            )
            (root / "lib/apk/db/installed").write_text(partial_db, encoding="utf-8")

            r1 = run_applet("ferro-pkg-restore", "plan", "--root", str(root), check=False)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            plan1 = {p["name"]: p["action"] for p in json.loads(r1.stdout)["packages"]}
            self.assertEqual(
                plan1.get("iperf3"),
                "install",
                f"iperf3 with missing transitive dep libiperf3 MUST NOT be satisfied: {plan1}",
            )

            # Once libiperf3 lands in installed DB, iperf3 becomes satisfied_in_rom
            (root / "lib/apk/db/installed").write_text(
                partial_db + "P:libiperf3\nV:3.22-r1\nD:libc\n\n",
                encoding="utf-8",
            )
            r2 = run_applet("ferro-pkg-restore", "plan", "--root", str(root), check=False)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            plan2 = {p["name"]: p["action"] for p in json.loads(r2.stdout)["packages"]}
            self.assertEqual(plan2.get("iperf3"), "satisfied_in_rom", plan2)


class Suite2Wave2AppletCliFaultInjection(unittest.TestCase):
    """Suite 2: Real OS symlink multicall argv[0] dispatch + Wave 2 CLI fault injection."""

    APPLETS = (
        "ferro-ipsec",
        "ferro-ops",
        "ferro-upgrade",
        "ferro-migrate",
        "ferro-pkg-restore",
        "zte-iptv-ctl",
        "zte-iptv-omcproxy",
        "zte-iptv-msd",
        "zte-ota",
        "zx279133-wan-ports",
    )

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="f6w2-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.bin_dir = self.tmp / "bin"
        install_applet_symlinks(self.bin_dir, self.APPLETS)

    def run_symlink(self, applet: str, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        merged_env = dict(os.environ)
        if env:
            merged_env.update(env)
        return subprocess.run(
            [str(self.bin_dir / applet), *args],
            env=merged_env,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_real_symlink_multicall_argv0_dispatch_all_wave2_applets(self):
        """Permanently locks d882b0ef: invoking compiled symlinks directly via argv[0] must work."""
        for applet in (
            "ferro-ipsec",
            "ferro-ops",
            "ferro-upgrade",
            "ferro-migrate",
            "ferro-pkg-restore",
            "zte-ota",
        ):
            with self.subTest(applet=applet):
                res = self.run_symlink(applet, "--help")
                self.assertEqual(res.returncode, 0, f"{applet} --help failed: {res.stderr}")
                self.assertNotIn("unknown subcommand", res.stderr.lower())

        # zte-iptv-ctl & zx279133-wan-ports real symlink invocation against empty sysroot
        sr = self.tmp / "argv0-sysroot"
        (sr / "etc/config").mkdir(parents=True)
        (sr / "var/lock").mkdir(parents=True)
        r_iptv = self.run_symlink("zte-iptv-ctl", "preview-opt60", env={"ZTE_SYSROOT": str(sr)})
        self.assertEqual(r_iptv.returncode, 0, r_iptv.stderr)
        self.assertTrue(json.loads(r_iptv.stdout)["ok"])

        r_wan = self.run_symlink("zx279133-wan-ports", "--usb-wan-cap", env={"ZTE_SYSROOT": str(sr)})
        self.assertEqual(r_wan.returncode, 0, r_wan.stderr)
        self.assertIsInstance(json.loads(r_wan.stdout), dict)

    def test_ferro_ops_cpufreq_dhcp_fp_and_blockmount_fault_injection(self):
        root = self.tmp / "ops-root"
        p0 = root / "sys/devices/system/cpu/cpufreq/policy0"
        cdev = root / "sys/class/thermal/cooling_device0"
        (root / "etc/config").mkdir(parents=True)
        (root / "var/lock").mkdir(parents=True)
        p0.mkdir(parents=True)
        cdev.mkdir(parents=True)

        (p0 / "scaling_available_governors").write_text("powersave schedutil performance\n")
        (p0 / "scaling_available_frequencies").write_text("500000 688128 1000000 1200000 1400000\n")
        (p0 / "scaling_min_freq").write_text("688128\n")
        (p0 / "scaling_max_freq").write_text("1000000\n")
        (p0 / "scaling_governor").write_text("schedutil\n")
        (cdev / "type").write_text("cpufreq-cpu0\n")
        (cdev / "max_state").write_text("5\n")
        (cdev / "cur_state").write_text("2\n")

        # 1. cpufreq-apply rejects >1200 MHz OPP (1400000 kHz) and keeps governor untouched
        (root / "etc/config/cpufreq").write_text(
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1400000'\n"
        )
        r_bad_opp = self.run_symlink("ferro-ops", "cpufreq-apply", "--root", str(root))
        self.assertNotEqual(r_bad_opp.returncode, 0)
        self.assertIn("1200000", r_bad_opp.stderr)
        self.assertEqual((p0 / "scaling_governor").read_text().strip(), "schedutil")

        # Valid 1200 MHz OPP succeeds with thermal device present and switches governor
        (root / "etc/config/cpufreq").write_text(
            "config settings\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n"
        )
        r_ok_opp = self.run_symlink("ferro-ops", "cpufreq-apply", "--root", str(root))
        self.assertEqual(r_ok_opp.returncode, 0, r_ok_opp.stderr)
        self.assertEqual((p0 / "scaling_governor").read_text().strip(), "performance")
        self.assertEqual((p0 / "scaling_max_freq").read_text().strip(), "1200000")

        # 2. dhcp-fp UTF-8 char-boundary truncation & control-char sanitization
        chinese_120b = "小米平板七超级智能终端设备测试名称一二三四五六七八九十甲乙丙丁戊己庚辛壬癸子丑寅"
        r_fp = self.run_symlink(
            "ferro-ops",
            "dhcp-fp",
            "--root",
            str(root),
            env={
                "ACTION": "add",
                "MACADDR": "AA-BB-CC-DD-EE-01",
                "DNSMASQ_VENDOR_CLASS": "android-dhcp-15\x07\tEVIL",
                "DNSMASQ_REQUESTED_OPTIONS": "1,3,6,15",
                "DNSMASQ_SUPPLIED_HOSTNAME": chinese_120b,
            },
        )
        self.assertEqual(r_fp.returncode, 0, r_fp.stderr)
        tsv_raw = (root / "tmp/ferro-dhcp-fp.tsv").read_bytes()
        tsv_text = tsv_raw.decode("utf-8")  # Must be strictly valid UTF-8
        cols = tsv_text.strip().split("\t")
        self.assertEqual(len(cols), 5, cols)
        self.assertEqual(cols[0], "aa:bb:cc:dd:ee:01")
        self.assertNotIn("\x07", cols[1])
        self.assertLessEqual(len(cols[3].encode("utf-8")), 96)

        # 3. blockmount malformed input fail-closed, zero shell eval
        pwn_sentinel = self.tmp / "pwn-blockmount"
        r_bm_bad = self.run_symlink("ferro-ops", "blockmount", "--event", "bogus", "--root", str(root))
        self.assertEqual(r_bm_bad.returncode, 2)
        r_bm_inj = self.run_symlink(
            "ferro-ops",
            "blockmount",
            "--dev",
            f"sda1;touch {pwn_sentinel}",
            "--root",
            str(root),
        )
        self.assertFalse(pwn_sentinel.exists(), "blockmount must NEVER shell-eval DEVNAME")
        self.assertIn(r_bm_inj.returncode, (0, 1, 2))

    def test_ferro_ipsec_status_and_poisoned_dns_pre_state_fail_closed(self):
        root = self.tmp / "ipsec-root"
        (root / "etc/swanctl/conf.d").mkdir(parents=True)
        (root / "etc/ipsec-gw").mkdir(parents=True)
        (root / "etc/config").mkdir(parents=True)
        (root / "var/lock").mkdir(parents=True)

        vps_conf = root / "etc/swanctl/conf.d/vps.conf"
        vps_bytes = b"connections {\n  vps {\n    remote_addrs = 203.0.113.88\n  }\n}\n"
        vps_conf.write_bytes(vps_bytes)
        vps_conf.chmod(0o600)

        pwn_sentinel = self.tmp / "pwn-ipsec-dns"
        (root / "etc/ipsec-gw/dns.pre.state").write_text(
            f"NORESOLV='$(touch {pwn_sentinel})'\n"
            f"SERVERS='223.5.5.5;touch {pwn_sentinel}'\n",
            encoding="utf-8",
        )
        (root / "etc/config/dhcp").write_text(
            "config dnsmasq\n\toption noresolv '1'\n\tlist server '1.1.1.1'\n",
            encoding="utf-8",
        )
        (root / "etc/config/ipsec_gw").write_text(
            "config ipsec_gw 'main'\n\toption enabled '1'\n\toption route_mode 'split'\n",
            encoding="utf-8",
        )

        # Symlink argv[0] dispatch for ferro-ipsec status --root --json
        r_st = self.run_symlink("ferro-ipsec", "status", "--root", str(root), "--json")
        self.assertEqual(r_st.returncode, 0, r_st.stderr)
        st = json.loads(r_st.stdout)
        self.assertIn("vps.conf", st.get("custom_swanctl_files", []))

        # ferro-ipsec down parses poisoned dns.pre.state in pure Rust: NEVER executes shell metachars & preserves vps.conf!
        r_down = self.run_symlink("ferro-ipsec", "down", "--root", str(root))
        self.assertEqual(r_down.returncode, 0, r_down.stderr)
        self.assertFalse(pwn_sentinel.exists(), "dns.pre.state shell metachars must NEVER execute")
        self.assertEqual(vps_conf.read_bytes(), vps_bytes, "vps.conf must remain byte-identical")
        dhcp_after = (root / "etc/config/dhcp").read_text(encoding="utf-8")
        self.assertNotIn("touch ", dhcp_after)

    def test_zte_iptv_ctl_corrupt_state_and_omc_msd_init_triggers(self):
        root = self.tmp / "iptv-root"
        (root / "etc/config").mkdir(parents=True)
        (root / "var/lock").mkdir(parents=True)
        (root / "sys/class/net/pon.51").mkdir(parents=True)
        (root / "sys/class/net/br-lan").mkdir(parents=True)
        (root / "etc/config/network").write_text(
            "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.10.1/24'\n"
            "config interface 'zte_iptv_mcast'\n\toption device 'pon.51'\n",
            encoding="utf-8",
        )
        (root / "etc/config/zte_iptv").write_text(
            "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_wan_only'\n",
            encoding="utf-8",
        )
        (root / "etc/config/zte_omcproxy").write_text(
            "config omcproxy 'main'\n\toption enabled '1'\n\toption uplink 'zte_iptv_mcast'\n\tlist downlink 'lan'\n",
            encoding="utf-8",
        )
        (root / "etc/config/zte_msd").write_text(
            "config msd 'main'\n\toption enabled '1'\n\toption bind_scope 'lan'\n\toption mcast_iface 'pon.51'\n",
            encoding="utf-8",
        )
        env = {"ZTE_SYSROOT": str(root)}

        # omc-init & msd-init triggers/prepare/stop via symlink
        r_omc_t = self.run_symlink("zte-iptv-ctl", "omc-init", "triggers", env=env)
        self.assertEqual(r_omc_t.returncode, 0, r_omc_t.stderr)
        self.assertIn("cfg:network", r_omc_t.stdout)
        self.assertIn("if:zte_iptv_mcast", r_omc_t.stdout)

        r_omc_p = self.run_symlink("zte-iptv-ctl", "omc-init", "prepare", env=env)
        self.assertEqual(r_omc_p.returncode, 0, r_omc_p.stderr)
        self.assertTrue((root / "var/run/zte-iptv-omcproxy/runtime.cfg").is_file())

        r_msd_t = self.run_symlink("zte-iptv-ctl", "msd-init", "triggers", env=env)
        self.assertEqual(r_msd_t.returncode, 0, r_msd_t.stderr)
        self.assertIn("if:pon.51", r_msd_t.stdout)
        self.assertIn("if:lan", r_msd_t.stdout)

        r_msd_p = self.run_symlink("zte-iptv-ctl", "msd-init", "prepare", env=env)
        self.assertEqual(r_msd_p.returncode, 0, r_msd_p.stderr)
        self.assertTrue((root / "var/run/zte-iptv-msd/runtime.cfg").is_file())

        # Corrupt --from-state file MUST fail closed (non-zero) on both daemons
        corrupt_state = root / "corrupt-state.cfg"
        corrupt_state.write_text("bad_key=evil\r\ninjection\n", encoding="utf-8")
        self.assertNotEqual(
            self.run_symlink("zte-iptv-omcproxy", "--from-state", str(corrupt_state)).returncode, 0
        )
        self.assertNotEqual(
            self.run_symlink("zte-iptv-msd", "--from-state", str(corrupt_state)).returncode, 0
        )

        # Clean stop removes runtime state
        self.assertEqual(self.run_symlink("zte-iptv-ctl", "omc-init", "stop", env=env).returncode, 0)
        self.assertEqual(self.run_symlink("zte-iptv-ctl", "msd-init", "stop", env=env).returncode, 0)
        self.assertFalse((root / "var/run/zte-iptv-omcproxy/runtime.cfg").exists())
        self.assertFalse((root / "var/run/zte-iptv-msd/runtime.cfg").exists())

    def test_zte_ota_boot_watchdog_zero_byte_receipt_and_missing_uboot_env(self):
        root = self.tmp / "ota-root"
        seed_upgrade_base_sysroot(root, "17N3")
        # 1. 0-byte receipt -> non-blocking warning, exits 0 cleanly
        (root / "overlay/.zwrt/upgrade-receipt.json").write_bytes(b"")
        r_zero = self.run_symlink("zte-ota", "boot-watchdog", "--root", str(root))
        self.assertEqual(r_zero.returncode, 0, r_zero.stderr)
        out_zero = json.loads(r_zero.stdout)
        self.assertTrue(out_zero["ok"], out_zero)
        self.assertIn("0-byte", out_zero.get("warning") or "")

        # 2. Missing u-boot-env partition in /proc/mtd -> fail-closed (never re-arms bootcmd)
        (root / "overlay/.zwrt/upgrade-receipt.json").unlink()
        (root / "proc/mtd").write_text('dev: size erasesize name\nmtd4: 01000000 00040000 "kernel"\n')
        r_nomtd = self.run_symlink("zte-ota", "boot-watchdog", "--root", str(root))
        self.assertEqual(r_nomtd.returncode, 0, r_nomtd.stderr)
        out_nomtd = json.loads(r_nomtd.stdout)
        self.assertFalse(out_nomtd["uboot_rearmed"], out_nomtd)
        self.assertTrue(out_nomtd["skipped_noop"], out_nomtd)

    def test_zx279133_wan_ports_excludes_companion_and_resolves_dsa_pon(self):
        root = self.tmp / "wanports-root"
        for d in ("eth0", "fttr0", "lan1", "lan2", "pon", "pon.41"):
            (root / f"sys/class/net/{d}").mkdir(parents=True)
        # Companion FTTR DT marker + DSA switch driver marker + PON platform driver symlink
        dt_eth = root / "proc/device-tree/soc/ethernet@19000000"
        dt_eth.mkdir(parents=True)
        (dt_eth / "zte,companion-fttr").write_text("1")
        (root / "sys/class/net/pon/device").mkdir(parents=True)
        os.symlink("../../../bus/platform/drivers/zx279133-pon", root / "sys/class/net/pon/device/driver")
        (root / "etc/config").mkdir(parents=True)
        (root / "var/lock").mkdir(parents=True)
        (root / "etc/config/network").write_text(
            "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\tlist ports 'fttr0'\n"
            "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n"
            "config interface 'wan'\n\toption device 'pon.41'\n\toption proto 'pppoe'\n"
            "config interface 'companion'\n\toption device 'eth0'\n\toption proto 'static'\n",
            encoding="utf-8",
        )
        (root / "etc/config/firewall").write_text(
            "config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
            encoding="utf-8",
        )
        env = {"ZTE_SYSROOT": str(root)}

        # Default sync succeeds cleanly under ZTE_SYSROOT (tolerate no kernel ioctl on host)
        r_sync = self.run_symlink("zx279133-wan-ports", env=env)
        self.assertEqual(r_sync.returncode, 0, r_sync.stderr)

        # USB WAN offload capability report succeeds cleanly and excludes companion eth0/fttr0
        r_cap = self.run_symlink("zx279133-wan-ports", "--usb-wan-cap", env=env)
        self.assertEqual(r_cap.returncode, 0, r_cap.stderr)
        cap = json.loads(r_cap.stdout)
        self.assertNotIn("eth0", json.dumps(cap))
        self.assertNotIn("fttr0", json.dumps(cap))

        # PPPoE SID capture writes /run/zwrt-pppoe/<iface>.sid and --ppp-down cleans it up
        (root / "proc/net").mkdir(parents=True)
        (root / "proc/net/pppoe").write_text(
            "Id       Address              Device\n00001A2B 00:11:22:33:44:55 pon.41\n",
            encoding="utf-8",
        )
        (root / "sys/class/net/pppoe-wan").mkdir(parents=True)
        r_up = self.run_symlink("zx279133-wan-ports", "--ppp-up", "wan", "pppoe-wan", env=env)
        self.assertEqual(r_up.returncode, 0, r_up.stderr)
        sid_file = root / "run/zwrt-pppoe/wan.sid"
        self.assertTrue(sid_file.is_file(), "expected /run/zwrt-pppoe/wan.sid")
        self.assertEqual(sid_file.read_text(encoding="utf-8").strip().lower(), "0x1a2b")
        r_dn = self.run_symlink("zx279133-wan-ports", "--ppp-down", "wan", "pppoe-wan", env=env)
        self.assertEqual(r_dn.returncode, 0, r_dn.stderr)
        self.assertFalse(sid_file.exists())


class UdsHttpClient:
    """Minimal HTTP/1.1-over-UDS client supporting immediate socket disconnect testing."""

    def __init__(self, sock_path: Path):
        self.sock_path = sock_path
        self.cookie = ""
        self.csrf = ""

    def request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        host: str = "192.168.10.1",
        auth: bool = True,
    ) -> tuple[int, dict[str, str], dict]:
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else b""
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host}",
            "Connection: close",
        ]
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            lines.append(f"Origin: http://{host}")
            if auth and self.csrf:
                lines.append(f"X-Ferro-CSRF: {self.csrf}")
        if auth and self.cookie:
            lines.append(f"Cookie: {self.cookie}")
        if payload is not None:
            lines.append("Content-Type: application/json")
            lines.append(f"Content-Length: {len(body_bytes)}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body_bytes

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(8.0)
            s.connect(str(self.sock_path))
            s.sendall(raw_req)
            chunks: list[bytes] = []
            while True:
                data = s.recv(65536)
                if not data:
                    break
                chunks.append(data)

        raw_resp = b"".join(chunks)
        head_b, _, body_b = raw_resp.partition(b"\r\n\r\n")
        head_lines = head_b.decode("utf-8", errors="replace").split("\r\n")
        status_code = int(head_lines[0].split()[1])
        headers: dict[str, str] = {}
        for ln in head_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        parsed = json.loads(body_b.decode("utf-8")) if body_b.strip() else {}
        return status_code, headers, parsed

    def login(self, password: str) -> None:
        status, headers, body = self.request(
            "POST",
            "/api/auth/login",
            {"username": "root", "password": password},
            auth=False,
        )
        if status != 200:
            raise AssertionError(f"login failed ({status}): {body}")
        set_cookie = headers.get("set-cookie", "")
        self.cookie = set_cookie.split(";", 1)[0].strip()
        self.csrf = body["csrf_token"]


class Suite3Wave3LiveUdsTransactionE2E(unittest.TestCase):
    """Suite 3: Live compiled `ferro-apid` over UDS testing all 8 Wave 3 lockout domains + Class B."""

    TX_TIMEOUT_MS = 750
    TEST_PASSWORD = "FerroE2ePassword!"

    @staticmethod
    def _stop_proc(proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)

    @classmethod
    def setUpClass(cls):
        # Short /tmp path guarantees Unix socket sun_path stays well under macOS 104-byte cap.
        cls._tmp = tempfile.TemporaryDirectory(prefix="f6e2e_", dir="/tmp")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.tmp = Path(cls._tmp.name)
        cls.bin_dir = cls.tmp / "bin"
        install_applet_symlinks(cls.bin_dir, ("ferro-apid", "ferro-ops", "ferro-ipsec"))

        cls.sysroot = cls.tmp / "sys"
        cls.sock_path = cls.tmp / "apid.sock"
        cls.hook_log = cls.tmp / "hooks.log"
        cls.hash_file = cls.tmp / "auth.hash"
        cls.log_path = cls.tmp / "ferro-apid.log"

        cls._seed_sysroot()

        # Salted SHA-256 hash format matching ferro-apid/src/crypto.rs::hash_password_salted
        salt = "e2esalt01"
        digest = hashlib.sha256(f"{salt}:{cls.TEST_PASSWORD}".encode("utf-8")).hexdigest()
        cls.hash_file.write_text(f"$sha256${salt}${digest}\n", encoding="utf-8")

        env = dict(os.environ)
        env["FERRO_TX_TIMEOUT_MS"] = str(cls.TX_TIMEOUT_MS)
        env["FERRO_TX_HOOK_LOG"] = str(cls.hook_log)
        env["FERRO_TX_WATCHDOG_BIN"] = str(cls.bin_dir / "ferro-ops")

        cls._log_fh = cls.log_path.open("wb")
        cls.addClassCleanup(cls._log_fh.close)

        cls.proc = subprocess.Popen(
            [
                str(cls.bin_dir / "ferro-apid"),
                "--socket",
                str(cls.sock_path),
                "--sysroot",
                str(cls.sysroot),
                "--hash-file",
                str(cls.hash_file),
                "--allow-http",
            ],
            env=env,
            stdout=cls._log_fh,
            stderr=subprocess.STDOUT,
        )
        cls.addClassCleanup(cls._stop_proc, cls.proc)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if cls.sock_path.exists():
                try:
                    c = UdsHttpClient(cls.sock_path)
                    st, _, _ = c.request("GET", "/api/healthz", auth=False)
                    if st == 200:
                        break
                except OSError:
                    pass
            if cls.proc.poll() is not None:
                cls._log_fh.flush()
                log_txt = cls.log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(
                    f"ferro-apid exited early ({cls.proc.returncode}): {log_txt}"
                )
            time.sleep(0.04)
        else:
            cls._log_fh.flush()
            log_txt = cls.log_path.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(f"timed out waiting for ferro-apid UDS socket: {log_txt}")

        cls.client = UdsHttpClient(cls.sock_path)
        cls.client.login(cls.TEST_PASSWORD)

    @classmethod
    def _seed_sysroot(cls):
        sr = cls.sysroot
        for rel in (
            "etc/config",
            "etc/ferro",
            "etc/dropbear",
            "etc/mihomo",
            "etc/ipsec-gw/dnsmasq.d",
            "etc/swanctl/conf.d",
            "usr/sbin",
            "var/lock",
            "var/run",
            "proc/device-tree/soc/ethernet@19000000/ge-ports/port@0",
            "proc/net",
            "proc/sys/kernel/random",
            "sys/devices/platform/19000000.ethernet",
            "sys/module/npu_pon/parameters",
            "sys/block/zram0",
            "run/zwrt/tx",
            "tmp",
        ):
            (sr / rel).mkdir(parents=True, exist_ok=True)

        (sr / "proc/device-tree/compatible").write_bytes(b"zte,g100s-17n3\0zte,zx279133\0")
        (sr / "proc/device-tree/soc/ethernet@19000000/zte,direct-multi-port").write_bytes(b"")
        (sr / "proc/device-tree/soc/ethernet@19000000/ge-ports/port@0/reg").write_bytes(b"\x00\x00\x00\x00")
        (sr / "proc/device-tree/soc/ethernet@19000000/ge-ports/port@0/label").write_bytes(b"lan1\0")
        (sr / "proc/mtd").write_text(
            'dev: size erasesize name\nmtd4: 01000000 00040000 "kernel"\nmtd5: 1d000000 00040000 "ubi"\n'
        )
        (sr / "proc/meminfo").write_text("MemTotal: 405504 kB\nMemAvailable: 256000 kB\n")
        (sr / "proc/net/nf_conntrack").write_text("")
        (sr / "proc/net/netstat").write_text("TcpExt: SyncookiesSent\nTcpExt: 0\n")
        (sr / "proc/sys/kernel/random/boot_id").write_text(TEST_BOOT_ID + "\n")
        (sr / "sys/block/zram0/mm_stat").write_text("8192000 2048000 4194304 0 0 0 0\n")
        (sr / "sys/devices/platform/19000000.ethernet/offload_summary").write_text(
            "version=1 generation=1 ready=1 zcam_used=0 zcam_capacity=5120 error=0\n"
        )
        (sr / "sys/module/npu_pon/parameters/l2br_epon_untagged").write_text("N\n")
        (sr / "sys/module/npu_pon/parameters/l2br_gpon_untagged").write_text("N\n")

        (sr / "etc/config/network").write_text(
            "config device\n"
            "\toption name 'br-lan'\n"
            "\toption type 'bridge'\n"
            "\tlist ports 'lan1'\n"
            "\tlist ports 'lan2'\n"
            "\tlist ports 'lan3'\n"
            "\tlist ports 'lan4'\n"
            "\n"
            "config interface 'lan'\n"
            "\toption device 'br-lan'\n"
            "\toption proto 'static'\n"
            "\toption ipaddr '192.168.10.1'\n"
            "\toption netmask '255.255.255.0'\n"
            "\n"
            "config interface 'wan'\n"
            "\toption device 'pon.41'\n"
            "\toption proto 'pppoe'\n"
            "\toption username 'isp-user'\n"
            "\toption password 'isp-pass'\n"
            "\toption weight '5'\n"
            "\n"
            "config interface 'wan2'\n"
            "\toption device 'eth1'\n"
            "\toption proto 'dhcp'\n"
            "\toption weight '5'\n"
        )
        (sr / "etc/config/wireless").write_text(
            "config wifi-device 'radio0'\n"
            "\toption type 'mac80211'\n"
            "\toption band '2g'\n"
            "\toption country 'CN'\n"
            "\toption channel '6'\n"
            "\toption htmode 'EHT40'\n"
            "\n"
            "config wifi-device 'radio1'\n"
            "\toption type 'mac80211'\n"
            "\toption band '5g'\n"
            "\toption country 'CN'\n"
            "\toption channel '36'\n"
            "\toption htmode 'EHT160'\n"
            "\n"
            "config wifi-iface 'default_radio0'\n"
            "\toption device 'radio0'\n"
            "\toption mode 'ap'\n"
            "\toption network 'lan'\n"
            "\toption ssid 'Ferro-2G'\n"
            "\toption encryption 'sae-mixed'\n"
            "\toption key 'FerroPass1234'\n"
            "\n"
            "config wifi-iface 'default_radio1'\n"
            "\toption device 'radio1'\n"
            "\toption mode 'ap'\n"
            "\toption network 'lan'\n"
            "\toption ssid 'Ferro-5G'\n"
            "\toption encryption 'sae-mixed'\n"
            "\toption key 'FerroPass1234'\n"
        )
        (sr / "etc/config/firewall").write_text(
            "config defaults\n"
            "\toption input 'REJECT'\n"
            "\toption output 'ACCEPT'\n"
            "\toption forward 'REJECT'\n"
            "\toption synflood_protect '1'\n"
            "\n"
            "config zone 'lan'\n"
            "\toption name 'lan'\n"
            "\tlist network 'lan'\n"
            "\toption input 'ACCEPT'\n"
            "\toption output 'ACCEPT'\n"
            "\toption forward 'ACCEPT'\n"
            "\n"
            "config zone 'wan'\n"
            "\toption name 'wan'\n"
            "\tlist network 'wan'\n"
            "\tlist network 'wan2'\n"
            "\toption input 'REJECT'\n"
            "\toption output 'ACCEPT'\n"
            "\toption forward 'REJECT'\n"
            "\toption masq '1'\n"
        )
        (sr / "etc/config/dhcp").write_text(
            "config dnsmasq\n"
            "\toption domainneeded '1'\n"
            "\toption rebind_protection '1'\n"
            "\tlist server '223.5.5.5'\n"
            "\n"
            "config dhcp 'lan'\n"
            "\toption interface 'lan'\n"
            "\toption start '100'\n"
            "\toption limit '150'\n"
            "\toption leasetime '12h'\n"
        )
        (sr / "etc/config/pon").write_text(
            "config pon 'main'\n"
            "\toption enabled '1'\n"
            "\toption mode 'xgpon'\n"
            "\toption serial_number 'ZTEG1234ABCD'\n"
            "\toption loid 'LOID0001'\n"
            "\toption macaddr '02:11:22:33:44:55'\n"
        )
        (sr / "etc/config/dropbear").write_text(
            "config dropbear\n"
            "\toption Port '22'\n"
            "\toption PasswordAuth 'on'\n"
            "\toption RootPasswordAuth 'on'\n"
        )
        (sr / "etc/config/uhttpd").write_text(
            "config uhttpd 'main'\n"
            "\toption redirect_https '0'\n"
            "\toption cert '/etc/uhttpd.crt'\n"
            "\toption key '/etc/uhttpd.key'\n"
        )
        (sr / "etc/config/ipsec_gw").write_text(
            "config ipsec_gw 'main'\n"
            "\toption enabled '0'\n"
            "\toption route_mode 'split'\n"
            "\toption cn_dns '223.5.5.5'\n"
            "\toption overseas_dns '1.1.1.1 8.8.8.8'\n"
        )
        (sr / "etc/config/zte_roam").write_text("config global 'global'\n\toption enabled '0'\n")
        (sr / "etc/config/zmesh").write_text("config global 'global'\n\toption enabled '0'\n")
        (sr / "etc/config/ddns").write_text("")
        (sr / "etc/ferro/mwan-isp.json").write_text(
            '{"enabled":false,"mode":"failover","weights":{"wan":5,"wan2":5}}\n'
        )
        (sr / "etc/mihomo/config.yaml").write_text("mixed-port: 7890\nallow-lan: true\nmode: rule\n")
        (sr / "usr/sbin/mihomo").write_bytes(b"stub")
        (sr / "usr/sbin/ipsec-gw-ctl").write_text("#!/bin/sh\n")
        (sr / "etc/swanctl/conf.d/vps.conf").write_text("# hand-tuned vps conf\n")

    def _clear_tx_artifacts(self):
        tx_dir = self.sysroot / "tmp/ferro-net-tx"
        if tx_dir.exists():
            shutil.rmtree(tx_dir)
        if self.hook_log.exists():
            self.hook_log.unlink()

    def _wait_for_auto_rollback(self, expected_hook: str, timeout_s: float = 4.5) -> dict:
        deadline = time.monotonic() + timeout_s
        last_status = {}
        while time.monotonic() < deadline:
            code, _, body = self.client.request("GET", "/api/tx/status")
            self.assertEqual(code, 200, body)
            last_status = body
            hooks_txt = self.hook_log.read_text(encoding="utf-8") if self.hook_log.exists() else ""
            if (
                body.get("phase") == "rolled_back"
                and body.get("pending") is False
                and expected_hook in hooks_txt.splitlines()
            ):
                return body
            time.sleep(0.05)
        raise AssertionError(
            f"auto-rollback timed out waiting for phase=rolled_back & hook={expected_hook!r}; "
            f"last_status={last_status}, hooks={self.hook_log.read_text() if self.hook_log.exists() else '<none>'}"
        )

    def _assert_watchdog_dead(self, pid: int, timeout_s: float = 1.5) -> None:
        if pid <= 1:
            return
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.03)
        self.fail(f"disarmed watchdog PID {pid} is still alive")

    def _exercise_lockout_domain(
        self,
        *,
        name: str,
        path: str,
        invalid_payload: dict,
        valid_payload: dict,
        watched_files: list[Path],
        expected_domain: str,
        expected_hook: str,
        expected_invalid_statuses: tuple[int, ...] = (400, 409),
        confirm_path: str = "/api/tx/confirm",
        wait_past_deadline_on_confirm: bool = False,
        expected_after_confirm_substr: tuple[Path, str] | None = None,
    ) -> None:
        tx_dir = self.sysroot / "tmp/ferro-net-tx"
        self._clear_tx_artifacts()

        # Snapshot original bytes + sha256
        orig_bytes = {p: (p.read_bytes() if p.exists() else None) for p in watched_files}
        orig_shas = {p: (sha256_bytes(b) if b is not None else None) for p, b in orig_bytes.items()}

        # 1. Pre-commit schema-invalid POST -> 400/409, byte-identical files, /tmp/ferro-net-tx NOT created
        st_bad, _, body_bad = self.client.request("POST", path, invalid_payload)
        self.assertIn(
            st_bad,
            expected_invalid_statuses,
            f"[{name}] invalid POST expected {expected_invalid_statuses}, got {st_bad}: {body_bad}",
        )
        for p in watched_files:
            cur = p.read_bytes() if p.exists() else None
            self.assertEqual(cur, orig_bytes[p], f"[{name}] invalid POST mutated {p}")
            self.assertEqual(
                sha256_bytes(cur) if cur is not None else None,
                orig_shas[p],
                f"[{name}] sha256 changed on invalid POST for {p}",
            )
        self.assertFalse(tx_dir.exists(), f"[{name}] invalid POST must NOT create /tmp/ferro-net-tx")

        # 2. Valid lockout POST + client disconnect (no confirm) -> auto-rollback after timeout!
        st_ok, _, body_ok = self.client.request("POST", path, valid_payload)
        self.assertEqual(st_ok, 200, f"[{name}] valid POST failed ({st_ok}): {body_ok}")
        tx_id = body_ok.get("tx_id")
        self.assertTrue(isinstance(tx_id, str) and tx_id.startswith("tx-"), f"[{name}] missing tx_id: {body_ok}")
        self.assertIn(expected_domain, body_ok.get("domains", []), f"[{name}] missing domain: {body_ok}")
        nested_tx = body_ok.get("tx")
        self.assertIsInstance(nested_tx, dict, f"[{name}] missing nested tx object: {body_ok}")
        self.assertEqual(nested_tx.get("tx_id"), tx_id)
        self.assertTrue(nested_tx.get("pending"), nested_tx)

        # While pending, wrong tx_id confirm MUST return 409 TX_MISMATCH
        st_mis, _, body_mis = self.client.request("POST", "/api/tx/confirm", {"tx_id": "tx-wrong-mismatch"})
        self.assertEqual(st_mis, 409, f"[{name}] wrong tx_id expected 409: {body_mis}")
        self.assertEqual(body_mis.get("code"), "TX_MISMATCH")

        # Wait for detached ferro-ops tx-watchdog to expire and roll back
        rb_status = self._wait_for_auto_rollback(expected_hook)
        self.assertEqual(rb_status["phase"], "rolled_back")
        self.assertFalse(rb_status["pending"])
        self.assertFalse((tx_dir / "manifest.json").exists())

        # Verify byte-identical restore of all watched files!
        for p in watched_files:
            cur = p.read_bytes() if p.exists() else None
            self.assertEqual(cur, orig_bytes[p], f"[{name}] auto-rollback did not restore {p} byte-identically")

        # Verify late confirm after rollback is rejected cleanly (404 NET_TX_NOT_FOUND / 409 NET_TX_EXPIRED)
        st_late, _, body_late = self.client.request("POST", "/api/tx/confirm", {"tx_id": tx_id})
        self.assertIn(st_late, (404, 409), f"[{name}] late confirm must fail: {st_late} {body_late}")
        self.assertIn(body_late.get("code"), ("NET_TX_NOT_FOUND", "NET_TX_EXPIRED"))

        # 3. Valid lockout POST + confirm -> persists new config, disarms watchdog, 0 rollback hooks!
        self._clear_tx_artifacts()
        st_ok2, _, body_ok2 = self.client.request("POST", path, valid_payload)
        self.assertEqual(st_ok2, 200, f"[{name}] 2nd valid POST failed: {body_ok2}")
        tx_id2 = body_ok2["tx_id"]
        manifest_data = json.loads((tx_dir / "manifest.json").read_text(encoding="utf-8"))
        wd_pid = int(manifest_data["watchdog_pid"])

        st_cf, _, body_cf = self.client.request("POST", confirm_path, {"tx_id": tx_id2})
        self.assertEqual(st_cf, 200, f"[{name}] confirm via {confirm_path} failed: {body_cf}")
        self.assertEqual(body_cf.get("phase"), "confirmed")
        self.assertFalse((tx_dir / "manifest.json").exists())
        self._assert_watchdog_dead(wd_pid)

        if wait_past_deadline_on_confirm:
            time.sleep((self.TX_TIMEOUT_MS / 1000.0) + 0.35)

        if expected_after_confirm_substr is not None:
            chk_path, needle = expected_after_confirm_substr
            self.assertIn(needle, chk_path.read_text(encoding="utf-8"))
        self.assertFalse(
            self.hook_log.exists() and self.hook_log.read_text(encoding="utf-8").strip(),
            f"[{name}] confirmed tx must log ZERO rollback hooks",
        )

        # Restore original fixture bytes so subsequent domains start from clean baseline
        for p, raw in orig_bytes.items():
            if raw is None:
                if p.exists():
                    p.unlink()
            else:
                p.write_bytes(raw)
        self._clear_tx_artifacts()

    def test_01_all_8_lockout_domains_precommit_autorollback_and_confirm_over_uds(self):
        sr = self.sysroot

        # 1a. network_core (edit_lan) — also verifies /api/network/tx/confirm alias + post-deadline persistence!
        self._exercise_lockout_domain(
            name="network_core:edit_lan",
            path="/api/services/routes",
            invalid_payload={"action": "edit_lan", "ipaddr": "0.0.0.0", "netmask": "255.255.255.0"},
            valid_payload={"action": "edit_lan", "ipaddr": "192.168.20.1", "netmask": "255.255.255.0"},
            watched_files=[sr / "etc/config/network"],
            expected_domain="network_core",
            expected_hook="network",
            confirm_path="/api/network/tx/confirm",
            wait_past_deadline_on_confirm=True,
            expected_after_confirm_substr=(sr / "etc/config/network", "192.168.20.1"),
        )

        # 1b. network_core (wan/mode router -> bridge)
        self._exercise_lockout_domain(
            name="network_core:wan_mode",
            path="/api/wan/mode",
            invalid_payload={"mode": "invalid_mode"},
            valid_payload={"mode": "bridge", "bridge_port": "lan1", "bridge_vlan_mode": "passthrough"},
            watched_files=[sr / "etc/config/network"],
            expected_domain="network_core",
            expected_hook="network",
            expected_after_confirm_substr=(sr / "etc/config/network", "br-wan-bridge"),
        )

        # 2. wireless_core (primary SSID edit; pre-commit reject short WPA key <8 bytes)
        self._exercise_lockout_domain(
            name="wireless_core:ssids",
            path="/api/wireless/ssids",
            invalid_payload={
                "action": "save",
                "name": "default_radio1",
                "ssid": "Ferro-5G-Bad",
                "encryption": "sae-mixed",
                "key": "123",
            },
            valid_payload={
                "action": "save",
                "name": "default_radio1",
                "ssid": "Ferro-5G-Updated",
                "encryption": "sae-mixed",
                "key": "NewStrongPass99",
            },
            watched_files=[sr / "etc/config/wireless"],
            expected_domain="wireless_core",
            expected_hook="wireless",
            expected_after_confirm_substr=(sr / "etc/config/wireless", "Ferro-5G-Updated"),
        )

        # 3. firewall_core (wan zone edit; pre-commit reject invalid zone policy)
        self._exercise_lockout_domain(
            name="firewall_core:edit_zone",
            path="/api/security/firewall",
            invalid_payload={"action": "edit_zone", "zone": "wan", "input": "INVALID_POLICY"},
            valid_payload={"action": "edit_zone", "zone": "wan", "input": "DROP", "masq": True},
            watched_files=[sr / "etc/config/firewall"],
            expected_domain="firewall_core",
            expected_hook="firewall",
            expected_after_confirm_substr=(sr / "etc/config/firewall", "option input 'DROP'"),
        )

        # 4. pon_uplink (PON mode/LOID/SN; pre-commit reject multicast MAC)
        self._exercise_lockout_domain(
            name="pon_uplink",
            path="/api/wan/pon",
            invalid_payload={"macaddr": "01:11:22:33:44:55"},
            valid_payload={"mode": "10gepon_asym", "loid": "LOID9999", "serial_number": "ZTEG87654321"},
            watched_files=[sr / "etc/config/pon"],
            expected_domain="pon_uplink",
            expected_hook="pon",
            expected_after_confirm_substr=(sr / "etc/config/pon", "10gepon_asym"),
        )

        # 5. multiwan_routing (atomic JSON + /etc/config/network bundle; pre-commit reject invalid mode)
        self._exercise_lockout_domain(
            name="multiwan_routing",
            path="/api/wan/mwan-policy",
            invalid_payload={"action": "save", "enabled": True, "mode": "bogus_mode"},
            valid_payload={
                "action": "save",
                "enabled": True,
                "mode": "weighted_balance",
                "weights": {"wan": 8, "wan2": 2},
            },
            watched_files=[sr / "etc/ferro/mwan-isp.json", sr / "etc/config/network"],
            expected_domain="multiwan_routing",
            expected_hook="mwan",
            expected_after_confirm_substr=(sr / "etc/config/network", "option weight '8'"),
        )

        # 6. proxy (mihomo tproxy; pre-commit reject 409 when IPsec-GW enabled marker exists)
        ipsec_flag = sr / "etc/ipsec-gw/enabled"
        ipsec_flag.write_text("1\n", encoding="utf-8")
        try:
            # First verify 409 PROXY_IPSEC_CONFLICT pre-commit rejection with 0 writes
            st_c, _, body_c = self.client.request(
                "POST",
                "/api/system/app-config",
                {"app": "mihomo", "action": "start", "mode": "tproxy"},
            )
            self.assertEqual(st_c, 409, body_c)
            self.assertFalse((sr / "tmp/ferro-net-tx").exists())
        finally:
            ipsec_flag.unlink(missing_ok=True)

        self._exercise_lockout_domain(
            name="proxy:mihomo_tproxy",
            path="/api/system/app-config",
            invalid_payload={"app": "mihomo", "action": "save", "mode": "invalid_mode"},
            valid_payload={"app": "mihomo", "action": "start", "mode": "tproxy"},
            watched_files=[
                sr / "etc/mihomo/config.yaml",
                sr / "etc/ferro/proxy-mihomo.json",
                sr / "var/run/ferro-tproxy-owner",
            ],
            expected_domain="proxy",
            expected_hook="proxy:mihomo",
            expected_after_confirm_substr=(sr / "etc/ferro/proxy-mihomo.json", '"tproxy"'),
        )

        # 7. ipsec_gw (up/set_mode while enabled; pre-commit reject 409 IPSEC_TPROXY_CONFLICT & 400 bogus route_mode)
        tproxy_owner = sr / "var/run/ferro-tproxy-owner"
        tproxy_owner.write_text("mihomo\n", encoding="utf-8")
        try:
            st_ic, _, body_ic = self.client.request(
                "POST",
                "/api/security/ipsec-gw",
                {"action": "up"},
            )
            self.assertEqual(st_ic, 409, body_ic)
            self.assertEqual(body_ic.get("code"), "IPSEC_TPROXY_CONFLICT")
            self.assertFalse((sr / "tmp/ferro-net-tx").exists())
        finally:
            tproxy_owner.unlink(missing_ok=True)

        ipsec_flag.write_text("1\n", encoding="utf-8")
        try:
            self._exercise_lockout_domain(
                name="ipsec_gw:set_mode",
                path="/api/security/ipsec-gw",
                invalid_payload={"action": "set_mode", "route_mode": "bogus_mode"},
                valid_payload={"action": "set_mode", "route_mode": "global"},
                watched_files=[sr / "etc/config/ipsec_gw", sr / "etc/swanctl/conf.d/vps.conf"],
                expected_domain="ipsec_gw",
                expected_hook="ipsec_gw",
                expected_after_confirm_substr=(sr / "etc/config/ipsec_gw", "option route_mode 'global'"),
            )
        finally:
            ipsec_flag.unlink(missing_ok=True)

        # 8. system_access (SSH port change + post-deadline confirm persistence; pre-commit reject password_auth=false with 0 SSH keys!)
        self._exercise_lockout_domain(
            name="system_access:ssh",
            path="/api/security/access",
            invalid_payload={"action": "save_settings", "password_auth": False},
            valid_payload={"action": "save_settings", "port": 2222},
            watched_files=[sr / "etc/config/dropbear"],
            expected_domain="system_access",
            expected_hook="dropbear",
            confirm_path="/api/tx/confirm",
            wait_past_deadline_on_confirm=True,
            expected_after_confirm_substr=(sr / "etc/config/dropbear", "option Port '2222'"),
        )

    def test_02_expired_manifest_confirm_returns_409_net_tx_expired(self):
        """Explicitly verifies HTTP 409 NET_TX_EXPIRED when confirming an expired on-disk manifest."""
        self._clear_tx_artifacts()
        tx_dir = self.sysroot / "tmp/ferro-net-tx"
        tx_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(tx_dir, 0o700)
        expired_manifest = {
            "version": 2,
            "tx_id": "tx-expired-e2e-1",
            "tx_kind": "net_tx",
            "domains": ["network_core"],
            "redirect_url": None,
            "created_mono_ms": 1,
            "deadline_mono_ms": 2,
            "min_confirm_mono_ms": 0,
            "timeout_secs": 90,
            "files": [],
            "sysfs_baselines": [],
            "reload_hooks": ["network"],
            "watchdog_pid": 0,
            "watchdog_start_ticks": 0,
        }
        (tx_dir / "manifest.json").write_text(json.dumps(expired_manifest) + "\n", encoding="utf-8")

        st, _, body = self.client.request("POST", "/api/tx/confirm", {"tx_id": "tx-expired-e2e-1"})
        self.assertEqual(st, 409, body)
        self.assertEqual(body.get("code"), "NET_TX_EXPIRED")
        self._clear_tx_artifacts()

    def test_03_class_b_non_lockout_writes_persist_without_tx_banner(self):
        """Class B writes persist cleanly, NEVER create /tmp/ferro-net-tx, and keep /api/tx/status idle."""
        self._clear_tx_artifacts()
        tx_dir = self.sysroot / "tmp/ferro-net-tx"

        # 1. DDNS add (Class B)
        st1, _, b1 = self.client.request(
            "POST",
            "/api/services/ddns",
            {
                "action": "add",
                "name": "e2e_ddns",
                "service_name": "cloudflare.com-v4",
                "domain": "e2e.example.com",
                "enabled": True,
            },
        )
        self.assertEqual(st1, 200, b1)
        self.assertNotIn("tx_id", b1)
        self.assertFalse(tx_dir.exists())
        self.assertIn("e2e.example.com", (self.sysroot / "etc/config/ddns").read_text(encoding="utf-8"))

        # 2. DHCP static lease add (Class B)
        st2, _, b2 = self.client.request(
            "POST",
            "/api/services/dhcp",
            {"action": "add_static", "name": "e2e-nas", "mac": "aa:bb:cc:dd:ee:42", "ip": "192.168.10.42"},
        )
        self.assertEqual(st2, 200, b2)
        self.assertNotIn("tx_id", b2)
        self.assertFalse(tx_dir.exists())
        self.assertIn("192.168.10.42", (self.sysroot / "etc/config/dhcp").read_text(encoding="utf-8"))

        # 3. GET /api/tx/status remains idle
        st3, _, status = self.client.request("GET", "/api/tx/status")
        self.assertEqual(st3, 200, status)
        self.assertEqual(status.get("status"), "idle")
        self.assertFalse(status.get("pending"))


if __name__ == "__main__":
    unittest.main()
