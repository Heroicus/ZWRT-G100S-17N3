# SPDX-License-Identifier: GPL-2.0-only
"""Compare the documented first-boot addresses with the production ferro-migrate S03 engine."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'tools/g100s-17n3'

sys.path.insert(0, str(ROOT / 'tests'))
from ferro_test_bin import parse_uci_file, run_applet


class LanDefaults(unittest.TestCase):
    def run_defaults(self, board: str, saved: bool, custom_ip: str = "192.168.1.1"):
        with tempfile.TemporaryDirectory(prefix="lan-defaults-") as tmp:
            root = Path(tmp)
            for sub in ("etc/config", "tmp/sysinfo", "proc/device-tree"):
                (root / sub).mkdir(parents=True, exist_ok=True)
            (root / "tmp/sysinfo/board_name").write_text(board + "\n", encoding="utf-8")
            (root / "proc/device-tree/compatible").write_bytes(f"{board}\0zte,zx279133\0".encode())
            (root / "etc/config/ferroos").write_text(
                "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
                encoding="utf-8",
            )
            (root / "etc/config/system").write_text(
                "config system\n" + ("\toption zte_onu_net_init '1'\n" if saved else ""),
                encoding="utf-8",
            )
            (root / "etc/config/network").write_text(
                "config device\n"
                "\toption name 'br-lan'\n"
                "\toption type 'bridge'\n"
                "\n"
                "config interface 'lan'\n"
                "\toption device 'br-lan'\n"
                "\toption proto 'static'\n"
                f"\toption ipaddr '{custom_ip}'\n"
                "\toption netmask '255.255.255.0'\n",
                encoding="utf-8",
            )
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            return parse_uci_file(root / "etc/config/network")

    def test_install_and_upgrade(self):
        for board, ip, script in (
            ("zte,g100s-17n3", "192.168.100.1", "g100s-migrate-464m.sh"),
            ("zte,zxen-g100s-17n3", "192.168.100.1", "g100s-migrate-464m.sh"),
            ("zte,g100p-17n3-256m", "192.168.1.1", "g100p-migrate-256m.sh"),
            ("zte,g100p-17n6", "192.168.1.1", "g100p-17n6-migrate.sh"),
        ):
            with self.subTest(board=board):
                net_fresh = self.run_defaults(board, False)
                self.assertEqual(net_fresh["lan"]["ipaddr"], ip)
                self.assertEqual(net_fresh["@device[0]"]["vlan_filtering"], "0")
                self.assertIn("clean-install default: http://" + ip + "/", (TOOLS / script).read_text())

                # Upgrade / already initialized preserves existing custom LAN IP
                net_saved = self.run_defaults(board, True, custom_ip="192.168.10.1")
                self.assertEqual(net_saved["lan"]["ipaddr"], "192.168.10.1")
                # Even without sentinel, non-default IP is never clobbered
                net_custom = self.run_defaults(board, False, custom_ip="10.0.0.1")
                self.assertEqual(net_custom["lan"]["ipaddr"], "10.0.0.1")


if __name__ == "__main__":
    unittest.main()
