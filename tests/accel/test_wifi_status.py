# SPDX-License-Identifier: GPL-2.0-only
"""Offline regression tests for the home rpcd Wi-Fi radio state scan.

Builds the real rpc_wifi_scan_up() helpers from home_network.inc against a fake
sysfs net root and verifies MLO/MLD, legacy single-band VAP and generic
DEVTYPE=wlan discovery (no fixed phy0.* interface names).
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RPCD = ROOT / 'package/zte/zte-pon-tools/rpcd'

BAND_24 = 0x01
BAND_5 = 0x02
BAND_BOTH = BAND_24 | BAND_5


def _extract(text, start, end):
    return text[text.index(start):text.index(end)]


class WifiStatusScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        common = (RPCD / 'home_common.inc').read_text()
        net = (RPCD / 'home_network.inc').read_text()
        source = (
            '#define _GNU_SOURCE\n'
            '#include <ctype.h>\n'
            '#include <dirent.h>\n'
            '#include <errno.h>\n'
            '#include <fcntl.h>\n'
            '#include <stdbool.h>\n'
            '#include <stdint.h>\n'
            '#include <stdio.h>\n'
            '#include <stdlib.h>\n'
            '#include <string.h>\n'
            '#include <sys/stat.h>\n'
            '#include <unistd.h>\n'
            + _extract(common, 'static ssize_t rpc_read_file_raw', 'static uint64_t rpc_read_u64')
            + _extract(common, 'static int32_t rpc_read_i32', 'static uint32_t rpc_pct_u64')
            + _extract(net, '#define RPC_WIFI_BAND_24', 'static void rpc_read_wifi')
            + r"""
int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "up") == 0) {
        printf("%d\n", rpc_wifi_netdev_is_up(argv[2], argv[3]) ? 1 : 0);
        return 0;
    }
    if (argc != 2)
        return 2;
    printf("%u\n", rpc_wifi_scan_up(argv[1]));
    return 0;
}
"""
        )
        cls._tmp = tempfile.TemporaryDirectory()
        cls.exe = Path(cls._tmp.name) / 'wifi_scan'
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-',
                        '-o', str(cls.exe)], input=source, text=True, check=True)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _fixture(self, tmp):
        root = Path(tmp) / 'net'
        root.mkdir()

        def add(name, *, operstate=None, flags=None, carrier=None, uevent=None,
                phy80211=False, wireless=False):
            d = root / name
            d.mkdir(parents=True)
            if operstate is not None:
                (d / 'operstate').write_text(operstate + '\n')
            if flags is not None:
                (d / 'flags').write_text(flags + '\n')
            if carrier is not None:
                (d / 'carrier').write_text(str(carrier) + '\n')
            if uevent is not None:
                (d / 'uevent').write_text(uevent)
            if phy80211:
                phy = Path(tmp) / 'ieee80211' / 'phy0'
                phy.mkdir(parents=True, exist_ok=True)
                (d / 'phy80211').symlink_to(phy)
            if wireless:
                (d / 'wireless').mkdir()
            return d

        return root, add

    def _scan(self, root):
        return int(subprocess.check_output([str(self.exe), str(root)], text=True).strip())

    def _up(self, root, ifname):
        return int(subprocess.check_output(
            [str(self.exe), 'up', str(root), ifname], text=True).strip())

    def test_mlo_mld_device_reports_both_bands(self):
        # Mirrors the real Wi-Fi 7 device: only zte-mld0 exists (phy80211
        # symlink, DEVTYPE=wlan, operstate=up, flags=0x1303, no carrier file).
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('zte-mld0', operstate='up', flags='0x1303',
                uevent='DEVTYPE=wlan\nINTERFACE=zte-mld0\nIFINDEX=18\n',
                phy80211=True)
            add('br-lan', operstate='up', flags='0x1043')
            add('eth0', operstate='up', flags='0x1003')
            add('pon', operstate='up', flags='0x1003')
            add('pppoe-wan', operstate='up', flags='0x1043')
            self.assertEqual(self._scan(root), BAND_BOTH)

    def test_mld_down_or_notpresent_reports_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('zte-mld0', operstate='down', flags='0x1003',
                carrier=0, phy80211=True)
            self.assertEqual(self._scan(root), 0)
            (root / 'zte-mld0' / 'operstate').write_text('notpresent\n')
            (root / 'zte-mld0' / 'carrier').write_text('1\n')
            self.assertEqual(self._scan(root), 0)

    def test_mld_unknown_operstate_uses_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('zte-mld0', operstate='unknown', flags='0x1303',
                carrier=0, uevent='DEVTYPE=wlan\n')
            self.assertEqual(self._scan(root), BAND_BOTH)

    def test_legacy_single_band_vaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('phy0.0-ap0', operstate='up', flags='0x1003')
            add('phy0.1-ap0', operstate='up', flags='0x1003')
            self.assertEqual(self._scan(root), BAND_BOTH)

            (root / 'phy0.1-ap0' / 'operstate').write_text('down\n')
            self.assertEqual(self._scan(root), BAND_24)

            (root / 'phy0.0-ap0' / 'operstate').write_text('down\n')
            (root / 'phy0.1-ap0' / 'operstate').write_text('unknown\n')
            (root / 'phy0.1-ap0' / 'flags').write_text('0x1003\n')
            self.assertEqual(self._scan(root), BAND_5)

    def test_extra_bss_on_5ghz_counts_as_5ghz(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('phy0.1-ap1', operstate='up', flags='0x1003')
            self.assertEqual(self._scan(root), BAND_5)

    def test_only_wired_devices_reports_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            for name in ('lo', 'br-lan', 'eth0', 'lan1', 'lan2', 'pon', 'pon.41',
                         'pppoe-wan', 'tunl0', 'gre0', 'sit0'):
                add(name, operstate='up', flags='0x1043')
            self.assertEqual(self._scan(root), 0)

    def test_generic_devtype_wlan_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('ap-radio0', operstate='up', flags='0x1003',
                uevent='INTERFACE=ap-radio0\nDEVTYPE=wlan\n')
            self.assertEqual(self._scan(root), BAND_BOTH)
            # Non-wlan DEVTYPE must not be mistaken for wireless.
            with tempfile.TemporaryDirectory() as tmp2:
                root2, add2 = self._fixture(tmp2)
                add2('custom0', operstate='up', flags='0x1003',
                     uevent='DEVTYPE=foo\n')
                self.assertEqual(self._scan(root2), 0)

    def test_wireless_dir_unknown_band_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('wlan0', operstate='up', flags='0x1003', wireless=True)
            self.assertEqual(self._scan(root), BAND_BOTH)
            # A band-classified VAP must not have the other band invented.
            add('phy0.0-ap0', operstate='up', flags='0x1003')
            self.assertEqual(self._scan(root), BAND_24)

    def test_netdev_up_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('wlan0', operstate='unknown', flags='0x1003', carrier=0)
            self.assertEqual(self._up(root, 'wlan0'), 1)
            (root / 'wlan0' / 'flags').write_text('0x1002\n')
            self.assertEqual(self._up(root, 'wlan0'), 0)
            (root / 'wlan0' / 'operstate').write_text('dormant\n')
            (root / 'wlan0' / 'carrier').write_text('1\n')
            self.assertEqual(self._up(root, 'wlan0'), 1)
            (root / 'wlan0' / 'operstate').write_text('down\n')
            (root / 'wlan0' / 'flags').write_text('0x1003\n')
            self.assertEqual(self._up(root, 'wlan0'), 0)
            add('missing-stat', operstate=None, flags=None)
            self.assertEqual(self._up(root, 'missing-stat'), 0)

    def test_wired_scan_skips_metadata_free_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, add = self._fixture(tmp)
            add('lo', operstate='up', flags='0x1003')
            (root / 'lo' / 'uevent').write_text('DEVTYPE=loopback\n')
            self.assertEqual(self._scan(root), 0)

    def test_source_has_no_hardcoded_radio_netdev(self):
        net = (RPCD / 'home_network.inc').read_text()
        self.assertNotIn('/sys/class/net/phy0.', net)
        self.assertIn('bands = rpc_wifi_scan_up("/sys/class/net");', net)
        self.assertIn('wifi->ap5_up = (bands & RPC_WIFI_BAND_5) != 0U;', net)
        self.assertIn('wifi->ap24_up = (bands & RPC_WIFI_BAND_24) != 0U;', net)
        helpers = _extract(net, '#define RPC_WIFI_BAND_24', 'static void rpc_read_wifi')
        self.assertIn('opendir(net_root)', helpers)
        self.assertIn('readdir(dir)', helpers)
        self.assertIn('phy80211', helpers)
        self.assertIn('DEVTYPE=wlan', helpers)


if __name__ == '__main__':
    unittest.main()
