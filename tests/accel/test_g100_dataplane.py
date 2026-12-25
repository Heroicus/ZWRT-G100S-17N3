# SPDX-License-Identifier: GPL-2.0-only
"""Run production shell helpers against an isolated ruleset and memory budget."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "target/linux/zte/zx279133/base-files"
ZTE = ROOT / "package/zte"


import sys

sys.path.insert(0, str(ROOT / "tests"))
from ferro_test_bin import parse_uci_file, run_applet


class G100Dataplane(unittest.TestCase):
    def test_non_cma_memory_and_manual_override(self):
        # Wave 1 ferro-migrate S04 sizes ZRAM from non-CMA RAM and S07 writes unified
        # 32768/16384 conntrack sysctl while strictly preserving manual user overrides.
        for mem, cma, zram_mb in [(204800, 0, "192"), (900000, 100000, "256"), (1800000, 100000, "512")]:
            with self.subTest(mem=mem, cma=cma), TemporaryDirectory() as tmp:
                root = Path(tmp)
                for sub in ("etc/config", "etc/init.d", "etc/sysctl.d", "proc/device-tree"):
                    (root / sub).mkdir(parents=True, exist_ok=True)
                (root / "proc/device-tree/compatible").write_bytes(b"zte,g100s-17n3\0zte,zx279133\0")
                (root / "proc/meminfo").write_text(f"MemTotal: {mem} kB\nCmaTotal: {cma} kB\n")
                (root / "etc/config/ferroos").write_text(
                    "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n"
                )
                (root / "etc/config/system").write_text("config system\n")
                zram_init = root / "etc/init.d/zram"
                zram_init.write_text("#!/bin/sh\nexit 0\n")
                zram_init.chmod(0o755)
                (root / "etc/sysctl.d/95-g100s-opt.conf").write_text("net.netfilter.nf_conntrack_max=32768\n")
                run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
                sys_cfg = parse_uci_file(root / "etc/config/system")["@system[0]"]
                self.assertEqual(sys_cfg["zram_size_mb"], zram_mb)
                self.assertEqual(sys_cfg["zram_comp_algo"], "lz4")
                dst = root / "etc/sysctl.d/96-g100-conntrack.conf"
                self.assertIn("net.netfilter.nf_conntrack_max=32768\n", dst.read_text())
                self.assertIn("net.netfilter.nf_conntrack_buckets=16384\n", dst.read_text())

        # Manual user override in 96-g100-conntrack.conf is never overwritten by ferro-migrate
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("etc/config", "etc/sysctl.d", "proc/device-tree"):
                (root / sub).mkdir(parents=True, exist_ok=True)
            (root / "proc/device-tree/compatible").write_bytes(b"zte,g100s-17n3\0zte,zx279133\0")
            (root / "etc/config/ferroos").write_text(
                "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n"
            )
            dst = root / "etc/sysctl.d/96-g100-conntrack.conf"
            dst.write_text("net.netfilter.nf_conntrack_max=42000\n")
            run_applet("ferro-migrate", "run", "--phase", "main", "--root", str(root))
            self.assertEqual(dst.read_text(), "net.netfilter.nf_conntrack_max=42000\n")

    def test_iptv_fw4_rules_and_legacy_cleanup(self):
        # Exercise REAL compiled Rust `zte-iptv-ctl {msd,omc}-init prepare|stop` under isolated ZTE_SYSROOT
        cases = [
            ("msd", "msd-init", None, None),
            ("omcproxy", "omc-init", "br-lan", "none"),
            ("omcproxy", "omc-init", "lan1 lan2", "global"),
        ]
        for name, subcmd, downlinks, v6_scope in cases:
            with self.subTest(name=name, downlinks=downlinks, v6_scope=v6_scope), TemporaryDirectory() as tmp:
                root = Path(tmp)
                for sub in ("etc/config", "var/lock", "sys/class/net/iptv0",
                            "sys/class/net/br-lan", "sys/class/net/lan1", "sys/class/net/lan2"):
                    (root / sub).mkdir(parents=True, exist_ok=True)
                (root / "etc/config/network").write_text(
                    "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.100.1'\n"
                )
                if name == "msd":
                    (root / "etc/config/zte_msd").write_text(
                        "config msd 'main'\n\toption enabled '1'\n\toption bind_scope 'lan'\n"
                        "\toption mcast_iface 'iptv0'\n\toption enable_fcc '0'\n"
                    )
                    files = [("input", "21-zte-iptv-msd.nft")]
                    runtime_cfg = root / "var/run/zte-iptv-msd/runtime.cfg"
                else:
                    dl_lines = "\n".join(f"\tlist downlink '{d}'" for d in downlinks.split())
                    (root / "etc/config/zte_omcproxy").write_text(
                        "config omcproxy 'main'\n\toption enabled '1'\n\toption uplink 'iptv0'\n"
                        f"{dl_lines}\n\toption ipv6_scope '{v6_scope}'\n"
                    )
                    files = [(chain, "20-zte-iptv-omcproxy.nft") for chain in ("input", "forward")]
                    runtime_cfg = root / "var/run/zte-iptv-omcproxy/runtime.cfg"

                nft_root = root / "usr/share/nftables.d"
                for chain, filename in files:
                    old = nft_root / "chain-prepend" / chain / filename
                    old.parent.mkdir(parents=True, exist_ok=True)
                    old.write_text("stale")

                env = dict(os.environ, ZTE_SYSROOT=str(root))
                res = run_applet("zte-iptv-ctl", subcmd, "prepare", env=env)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertTrue(runtime_cfg.is_file(), f"Missing generated {runtime_cfg}")
                for chain, filename in files:
                    self.assertFalse((nft_root / "chain-prepend" / chain / filename).exists())
                    rules = (nft_root / "chain-pre" / chain / filename).read_text()
                    self.assertIn("meta nfproto ipv4", rules)
                    self.assertEqual("meta nfproto ipv6" in rules, v6_scope == "global")
                    if name == "omcproxy" and chain == "forward":
                        self.assertIn(
                            'oifname { "lan1", "lan2" }' if v6_scope == "global" else 'oifname "br-lan"',
                            rules,
                        )
                self.assertFalse(list(root.rglob("*.tmp.*")))

                # `stop` removes both nft hooks and runtime state cleanly
                stop_res = run_applet("zte-iptv-ctl", subcmd, "stop", env=env)
                self.assertEqual(stop_res.returncode, 0, stop_res.stderr)
                for chain, filename in files:
                    self.assertFalse((nft_root / "chain-pre" / chain / filename).exists())
                self.assertFalse(runtime_cfg.exists())


if __name__ == '__main__':
    unittest.main()
