# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the existing CPU service's configuration path against private policy files."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SERVICE = Path(__file__).resolve().parents[2] / "tools/g100s-17n3/cpufreq.init"


class CpuPolicy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.prefix = Path(tmp.name)
        self.policy = self.prefix / "policy0"
        self.policy.mkdir()
        for key, val in (("available_governors", "performance schedutil userspace"),
                         ("available_frequencies", "500000 688128 900000 1000000 1100000"),
                         ("governor", "schedutil"), ("max_freq", "1000000"),
                         ("min_freq", "500000"), ("setspeed", "500000")):
            (self.policy / ("scaling_" + key)).write_text(val + "\n")

    def invoke(self, governor="performance", maximum="900000", speed=""):
        code = SERVICE.read_text().replace("/sys/devices/system/cpu/cpufreq/", "./")
        code += """
config_load() { [ "$1" = cpufreq ]; }
config_foreach() { "$1" example; }
config_get() {
    case "$3" in
      governor) governor="$GOV";;
      maxfreq) maxfreq="$MAX";;
      speed) speed="$SPEED";;
      *) return 1;;
    esac
}
start
"""
        return subprocess.run(["sh", "-c", code], cwd=self.prefix,
                              env=dict(GOV=governor, MAX=maximum, SPEED=speed, PATH="/usr/bin:/bin"))

    def read(self, key):
        return (self.policy / ("scaling_" + key)).read_text().strip()

    def test_real_start_and_reload(self):
        self.assertEqual(self.invoke().returncode, 0)
        self.assertEqual((self.read("governor"), self.read("max_freq")), ("performance", "900000"))
        self.assertEqual(self.invoke("schedutil", "1000000").returncode, 0)
        self.assertEqual((self.read("governor"), self.read("max_freq")), ("schedutil", "1000000"))
        self.assertEqual(self.invoke("userspace", "", "688128").returncode, 0)
        self.assertEqual((self.read("governor"), self.read("setspeed")), ("userspace", "688128"))

    def test_invalid_values_do_not_apply(self):
        for gov, limit in (("absent", "900000"), ("performance", "1100000"),
                           ("performance", "400000"), ("performance", "780000"),
                           ("performance", "900000x"), ("bad governor", "500000")):
            self.assertNotEqual(self.invoke(gov, limit).returncode, 0)
            self.assertEqual((self.read("governor"), self.read("max_freq")), ("schedutil", "1000000"))
        self.assertNotEqual(self.invoke("userspace", "900000", "750000").returncode, 0)
        self.assertEqual(self.read("governor"), "schedutil")


if __name__ == "__main__":
    unittest.main()
