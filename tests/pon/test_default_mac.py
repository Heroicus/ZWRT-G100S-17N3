# SPDX-License-Identifier: GPL-2.0-only
"""Run the installed boot migration with a disposable board and UCI store."""
from pathlib import Path
import json
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
INIT = ROOT / "package/zte/zte-pon-tools/files/zte-pon-mac.init"
BASE = "00:11:22:33:44:55"
LABEL = "00:11:22:33:44:5d"
CLONE = "02:00:00:11:22:33"
BRIDGE = "02:00:00:11:22:44"


@unittest.skipUnless(shutil.which("jq"), "requires jq")
class Defaults(unittest.TestCase):
    def boot(self, d):
        (d / "ponctl").write_text(f"""#!/bin/sh
echo "base={BASE} pon_default={LABEL} pon=$(cat pon.main.macaddr 2>/dev/null || echo {LABEL}) br_lan_la={BASE} br_lan_legacy=02:11:22:33:44:5d lan1=00:11:22:33:44:56"
""")
        (d / "ponctl").chmod(0o755)
        src = INIT.read_text().replace("/usr/sbin/zte-ponctl", "./ponctl").replace("/etc/", "./")
        program = src + """
has_pon_hardware() { return 0; }
logger() { :; }
uci() {
    shift
    case "$1" in
    show) echo network.br=device; echo network.opt=device ;;
    get) cat "$2" 2>/dev/null ;;
    delete) rm -f "$2" ;;
    set) echo "${2#*=}" > "${2%%=*}" ;;
    commit) echo "$2" >> commits ;;
    *) exit 2 ;;
    esac
}
start
"""
        subprocess.run(["sh", "-c", program], cwd=d, check=True)

    def test_boot_and_repeat(self):
        for cur, mirror, br, result in ((LABEL, LABEL, BASE, None), (BASE, BASE, BASE, None),
                                        (None, None, None, None), (CLONE, CLONE, BRIDGE, CLONE),
                                        (None, CLONE, BASE, CLONE), (None, LABEL, BRIDGE, None)):
            with self.subTest(cur=cur, mirror=mirror, br=br), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / "config").mkdir()
                for name in ["config/network", "config/pon", "commits"]:
                    (d / name).touch()
                (d / "board.json").write_text('{"model":{"id":"test"}}')
                for key, value in {"network.br.name": "br-lan", "network.opt.name": "pon",
                                   "network.br.macaddr": br, "network.opt.macaddr": mirror,
                                   "pon.main.macaddr": cur}.items():
                    if value:
                        (d / key).write_text(value)
                self.boot(d)
                board = json.loads((d / "board.json").read_text())
                self.assertEqual(board["network_device"]["br-lan"]["macaddr"], BASE)
                self.assertEqual(board["model"]["id"], "test")
                self.assertFalse((d / "network.opt.macaddr").exists())
                for key, want in [("network.br.macaddr", BRIDGE if br == BRIDGE else None),
                                  ("pon.main.macaddr", result)]:
                    f = d / key
                    self.assertEqual(f.read_text().strip() if f.exists() else None, want)
                commits = (d / "commits").read_text()
                self.boot(d)
                self.assertEqual((d / "commits").read_text(), commits)
                (d / "pon.main.macaddr").unlink(missing_ok=True)
                self.boot(d)
                self.assertFalse((d / "pon.main.macaddr").exists())


if __name__ == "__main__":
    unittest.main()
