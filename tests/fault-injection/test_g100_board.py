# SPDX-License-Identifier: GPL-2.0-only
"""Execute production layout, board selection and no-format paths without real MTD."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ZTE = Path(__file__).resolve().parents[2] / "target/linux/zte"
BASE = ZTE / "zx279133/base-files"
PLATFORM = (ZTE / "base-files/lib/upgrade/platform.sh").read_text()
IMAGE = (BASE / "lib/upgrade/zte-g100-image.sh").read_text()
BOARDS = ("zte,g100s-17n3", "zte,g100p-17n3-256m", "zte,g100p-17n6")


class BoardTests(unittest.TestCase):
    def test_layout_checks_and_refuses_unknown_g100(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            program = PLATFORM.replace("/sys/class/mtd/", "./") + "\n" + IMAGE.replace("/sys/class/mtd/", "./").replace("/proc/", "./proc/") + r"""
zte_board_name() { echo "$BOARD"; }
find_mtd_index() { case "$1" in kernel) echo 7;; ubi) echo 8;; esac; }
g100_layout && platform_ram_only_upgrade && echo "$(zte_g100s_device) $compat"
"""
            for i in (7, 8):
                (root / f"mtd{i}").mkdir()
                (root / f"mtd{i}/flags").write_text("0x400")
            cases = (
                # (koff_m, uoff_m, usize_m, peb, allowed_boards)
                (23, 39, 209, 524288, {"zte,g100s-17n3", "zte,zxen-g100s-17n3", "zte,g100p-17n3-256m"}),
                (23, 39, 209, 131072, set()),
                (23, 39, 209, 262144, set()),
                (23, 39, 213, 131072, {"zte,g100s-17n3", "zte,zxen-g100s-17n3", "zte,g100p-17n3-256m"}),
                (23, 39, 213, 65536, set()),
                (28, 44, 460, 524288, {"zte,g100s-17n3", "zte,zxen-g100s-17n3", "zte,g100p-17n6"}),
                (28, 44, 460, 262144, set()),
                (28, 44, 464, 262144, {"zte,g100s-17n3", "zte,zxen-g100s-17n3", "zte,g100p-17n6"}),
                (28, 44, 464, 65536, set()),
                (28, 44, 976, 262144, {"zte,g100s-17n3", "zte,zxen-g100s-17n3", "zte,g100p-17n6"}),
                (28, 44, 1996, 524288, {"zte,g100s-17n3", "zte,zxen-g100s-17n3", "zte,g100p-17n6"}),
                (28, 44, 2000, 524288, {"zte,g100s-17n3", "zte,zxen-g100s-17n3", "zte,g100p-17n6"}),
            )
            for koff, uoff, usize, peb, allowed in cases:
                for i, size, offset in ((7, 16, koff), (8, usize, uoff)):
                    (root / f"mtd{i}/size").write_text(str(size << 20))
                    (root / f"mtd{i}/offset").write_text(str(offset << 20))
                    (root / f"mtd{i}/erasesize").write_text(str(peb))
                    (root / f"mtd{i}/flags").write_text("0x400")
                for board in (*BOARDS, "zte,zxen-g100s-17n3", "zte,g100p-17n6-other", "generic"):
                    env = dict(os.environ, BOARD=board)
                    proc = subprocess.run(["sh", "-c", program], cwd=root, env=env, capture_output=True, text=True)
                    supported = board in (*BOARDS, "zte,zxen-g100s-17n3")
                    self.assertEqual(proc.returncode == 0, board in allowed, (board, usize, proc.stderr))
                    if not proc.returncode:
                        canonical = board.replace("zte,zxen-", "zte,").replace(",", "_")
                        expected_compat = "1.0" if board == "zte,g100p-17n3-256m" else "2.0"
                        self.assertEqual(proc.stdout.strip(), f"{canonical} {expected_compat}")
                    if not supported:
                        for cmd, status in (("zte_g100s_device", 1), ("platform_check_image x", 74),
                                            ("platform_do_upgrade x", 74)):
                            self.assertEqual(subprocess.run(["sh", "-c", program + cmd], cwd=root,
                                                            env=env, capture_output=True).returncode, status)
            # Sub-minimum 512 KiB PEB sizes (208.5 MiB / 459.5 MiB) and mismatched kernel/ubi PEBs must be rejected.
            for koff, uoff, usize_bytes, kpeb, upeb, board in (
                (23, 39, 0x0d080000, 524288, 524288, "zte,g100s-17n3"),
                (23, 39, 0x0d080000, 524288, 524288, "zte,g100p-17n3-256m"),
                (28, 44, 0x1cb80000, 524288, 524288, "zte,g100p-17n6"),
                (23, 39, 213 << 20, 262144, 131072, "zte,g100s-17n3"),
                (23, 39, 213 << 20, 131072, 262144, "zte,g100p-17n3-256m"),
                (28, 44, 464 << 20, 262144, 131072, "zte,g100p-17n6"),
            ):
                (root / "mtd7/size").write_text(str(16 << 20))
                (root / "mtd7/offset").write_text(str(koff << 20))
                (root / "mtd7/erasesize").write_text(str(kpeb))
                (root / "mtd7/flags").write_text("0x400")
                (root / "mtd8/size").write_text(str(usize_bytes))
                (root / "mtd8/offset").write_text(str(uoff << 20))
                (root / "mtd8/erasesize").write_text(str(upeb))
                (root / "mtd8/flags").write_text("0x400")
                bad = subprocess.run(["sh", "-c", program], cwd=root,
                                     env=dict(os.environ, BOARD=board), capture_output=True, text=True)
                self.assertNotEqual(bad.returncode, 0, (koff, uoff, usize_bytes, kpeb, upeb, board))
            # Unified 17N3 must also reject read-only MTD (e.g. HYF2GQ4UTACAE).
            (root / "mtd7/size").write_text(str(16 << 20))
            (root / "mtd7/offset").write_text(str(23 << 20))
            (root / "mtd7/erasesize").write_text("131072")
            (root / "mtd8/size").write_text(str(213 << 20))
            (root / "mtd8/offset").write_text(str(39 << 20))
            (root / "mtd8/erasesize").write_text("131072")
            (root / "mtd8/flags").write_text("0x800")
            ro = subprocess.run(["sh", "-c", program], cwd=root,
                                env=dict(os.environ, BOARD="zte,g100s-17n3"), capture_output=True, text=True)
            self.assertNotEqual(ro.returncode, 0)

    def test_zwrt_env_init_cfg_supports_128k_256k_512k_peb(self):
        script = (BASE / "usr/sbin/zwrt-env-init-cfg").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dev").mkdir()
            (root / "dev/mtd1").touch()
            patched = script.replace("/proc/mtd", str(root / "proc_mtd")).replace(
                "/dev/", str(root / "dev") + "/"
            ).replace("[ -c ", "[ -f ")
            for erasesz, expect in (
                ("00020000", "0x20000 1"),
                ("00040000", "0x40000 2"),
                ("00080000", "0x80000 1"),
            ):
                (root / "proc_mtd").write_text(f'mtd1: 00080000 {erasesz} "u-boot-env"\n')
                cfg = root / "fw_env.config"
                subprocess.run(["sh", "-c", patched, "zwrt-env-init-cfg", str(cfg)], check=True)
                self.assertEqual(cfg.read_text().strip().split()[-2:], expect.split())
            (root / "proc_mtd").write_text('mtd1: 00080000 00010000 "u-boot-env"\n')
            bad = subprocess.run(["sh", "-c", patched, "zwrt-env-init-cfg", str(root / "bad.cfg")],
                                 capture_output=True)
            self.assertNotEqual(bad.returncode, 0)

    def test_missing_shared_root_never_formats(self):
        src = (BASE / "lib/preinit/05_zte_ubi_overlay_prepare").read_text()
        src = src.replace("/proc/", "./proc/").replace("/tmp/", "./tmp/").replace(
            "/sys/", "./sys/").replace("/dev/", "./dev/")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("proc", "tmp/sysinfo", "sys/class/ubi/ubi0", "dev"):
                (root / sub).mkdir(parents=True)
            (root / "proc/mounts").write_text("/dev/root / squashfs ro 0 0\n")
            (root / "proc/mtd").write_text('mtd8: 1d000000 00040000 "ubi"\n')
            harness = """
boot_hook_add() { :; }
ubiattach() { exit 9; }
ubidetach() { exit 10; }
ubiformat() { exit 11; }
flash_erase() { exit 12; }
ubirmvol() { exit 13; }
"""
            for board in BOARDS:
                (root / "tmp/sysinfo/board_name").write_text(board)
                subprocess.run(["sh", "-c", harness + src + "\ndo_zte_ubi_overlay_prepare"], cwd=root, check=True)
                self.assertIn("refusing destructive recovery", (root / "dev/kmsg").read_text())
                (root / "dev/kmsg").unlink()

    def test_companion_is_not_bridged(self):
        code = (BASE / "etc/board.d/02_network").read_text()
        funcs = code[code.index("dt_node_enabled()"):code.index("\nboard_config_update")]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "label").write_bytes(b"eth0\0")
            (root / "zte,companion-lan").touch()
            for n, port in enumerate(("lan5", "lan2", "lan3", "lan4")):
                node = root / f"ge-ports/port@{n}"
                node.mkdir(parents=True)
                (node / "label").write_bytes(port.encode() + b"\0")
            result = subprocess.check_output(["sh", "-c", funcs + "\nNPPT_DT=.; discover_direct_ports"],
                                             cwd=root, text=True)
            self.assertEqual(result, "|lan1 lan2 lan3 lan4 lan5")


if __name__ == "__main__":
    unittest.main()
