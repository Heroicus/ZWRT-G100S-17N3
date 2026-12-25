# SPDX-License-Identifier: GPL-2.0-only
"""Run ferro-migrate S01 PON MAC consolidation + thinned zte-pon-mac init & Rust zte-ponctl checks."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PON_TOOLS = ROOT / "package/zte/zte-pon-tools"
INIT = PON_TOOLS / "files/zte-pon-mac.init"
MAKEFILE = PON_TOOLS / "Makefile"
BASE = "00:11:22:33:44:55"
LABEL = "00:11:22:33:44:5d"
CLONE = "02:00:00:11:22:33"
BRIDGE = "02:00:00:11:22:44"

sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import parse_uci_file, run_applet


class Defaults(unittest.TestCase):
    def test_pon_mac_init_delegates_to_rust_and_drops_jq(self):
        proc = subprocess.run(["sh", "-n", str(INIT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        src = INIT.read_text(encoding="utf-8")
        self.assertIn("/usr/sbin/zte-ponctl apply-mac --sync-board", src)
        self.assertNotIn("jq", src)
        mk = MAKEFILE.read_text(encoding="utf-8")
        self.assertNotIn("+jq", mk, "zte-pon-tools Makefile must no longer depend on +jq")

        # Verify thin init script passes exact args, logs stdout, and tolerates failure without aborting boot
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            calls_log = d / "calls.log"
            logs = d / "logger.log"
            fake_ponctl = d / "ponctl"
            fake_ponctl.write_text(
                f'#!/bin/sh\necho "$*" >> "{calls_log}"\necho "base={BASE} br_lan_la={BASE}"\nexit "${{PONCTL_RC:-0}}"\n',
                encoding="utf-8",
            )
            fake_ponctl.chmod(0o755)
            harness = (
                src.replace("/usr/sbin/zte-ponctl", str(fake_ponctl))
                + f'\nlogger() {{ echo "$*" >> "{logs}"; }}\nboot\n'
            )
            for rc, expect_log in ((0, "Applied port addresses"), (1, "Unable to apply port addresses")):
                calls_log.write_text("", encoding="utf-8")
                logs.write_text("", encoding="utf-8")
                res = subprocess.run(
                    ["sh", "-c", harness],
                    cwd=d,
                    env=dict(os.environ, PONCTL_RC=str(rc)),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(calls_log.read_text(encoding="utf-8").strip(), "apply-mac --sync-board")
                self.assertIn(expect_log, logs.read_text(encoding="utf-8"))

    def test_boot_and_repeat(self):
        for cur, mirror, br, result in ((LABEL, LABEL, BASE, None), (BASE, BASE, BASE, None),
                                        (None, None, None, None), (CLONE, CLONE, BRIDGE, CLONE),
                                        (None, CLONE, BASE, CLONE), (None, LABEL, BRIDGE, None)):
            with self.subTest(cur=cur, mirror=mirror, br=br), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / "etc/config").mkdir(parents=True)
                (d / "tmp").mkdir(parents=True)
                # 1. Wave 1 ferro-migrate S01 consolidates PON MAC override and retires network.@device[pon].macaddr
                (d / "tmp/zte-pon-factory").write_text(f"factory_mac={BASE}\n")
                (d / "etc/config/ferroos").write_text(
                    "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n"
                )
                pon_lines = ["config pon 'main'"]
                if cur:
                    pon_lines.append(f"\toption macaddr '{cur}'")
                (d / "etc/config/pon").write_text("\n".join(pon_lines) + "\n")
                net_lines = ["config device 'br'", "\toption name 'br-lan'"]
                if br:
                    net_lines.append(f"\toption macaddr '{br}'")
                net_lines += ["", "config device 'opt'", "\toption name 'pon'"]
                if mirror:
                    net_lines.append(f"\toption macaddr '{mirror}'")
                (d / "etc/config/network").write_text("\n".join(net_lines) + "\n")

                run_applet("ferro-migrate", "run", "--phase", "early", "--root", str(d))
                net_after = parse_uci_file(d / "etc/config/network")
                pon_after = parse_uci_file(d / "etc/config/pon")
                self.assertNotIn("macaddr", net_after["opt"])
                self.assertEqual(pon_after["main"].get("macaddr"), result)

                # Idempotent repeat of ferro-migrate early leaves files untouched
                run_applet("ferro-migrate", "run", "--phase", "early", "--root", str(d))
                self.assertEqual(parse_uci_file(d / "etc/config/pon")["main"].get("macaddr"), result)

                # 2. Compiled Rust `zte-ponctl apply-mac --sync-board` exits 0 cleanly on non-PON
                #    sysroot without corrupting /etc/board.json or /etc/config/network
                (d / "etc/board.json").write_text('{"model":{"id":"test"}}\n', encoding="utf-8")
                res = run_applet(
                    "zte-ponctl",
                    "apply-mac",
                    "--sync-board",
                    env=dict(os.environ, ZTE_SYSROOT=str(d)),
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                board = json.loads((d / "etc/board.json").read_text(encoding="utf-8"))
                self.assertEqual(board["model"]["id"], "test")


if __name__ == "__main__":
    unittest.main()
