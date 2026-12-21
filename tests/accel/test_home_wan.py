# SPDX-License-Identifier: GPL-2.0-only
"""Offline tests for homepage WAN selection with multi-dial (mdial/pppoe-mdial).

Compiles the real home_common.inc + home_network.inc with overridden
/proc/net/dev, /proc/net/route and /sys/class/net paths, then feeds fake
multi-dial, single-dial and lower-layer fixtures to rpc_read_wan().
"""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / 'package/zte/zte-pon-tools'


class HomeWanSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.work = Path(cls._tmp.name)
        cls.dev = cls.work / 'dev'
        cls.route = cls.work / 'route'
        cls.net = cls.work / 'net'
        cls.net.mkdir()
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
            '#include <time.h>\n'
            '#include <unistd.h>\n'
            f'#define RPC_WAN_PROC_DEV "{cls.dev}"\n'
            f'#define RPC_WAN_PROC_ROUTE "{cls.route}"\n'
            f'#define RPC_WAN_SYS_NET "{cls.net}"\n'
            '#include "zte_pon_shm.h"\n'
            '#include "home_common.inc"\n'
            '#include "home_network.inc"\n'
            r"""
int main(void)
{
    struct zte_pon_shm snap;
    struct rpc_wan_info wan;

    memset(&snap, 0, sizeof(snap));
    rpc_read_wan(&snap, false, 10000ULL, &wan);
    printf("ifname=%s\nup=%d\nhas_default=%d\nrx_bytes=%llu\ntx_bytes=%llu\nhas_rtt=%d\n",
           wan.ifname, wan.up ? 1 : 0, wan.has_default ? 1 : 0,
           (unsigned long long)wan.rx_bytes,
           (unsigned long long)wan.tx_bytes,
           wan.has_rtt ? 1 : 0);
    return 0;
}
"""
        )
        cls.exe = cls.work / 'wan_scan'
        subprocess.run(
            ['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror',
             '-Wno-unused-function', '-Wno-unused-variable',
             '-I', PKG / 'rpcd', '-I', PKG / 'src',
             '-x', 'c', '-', '-o', str(cls.exe)],
            input=source, text=True, check=True)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        shutil.rmtree(self.net)
        self.net.mkdir()
        self._devs = []

    def add_netdev(self, name, up=True, *, operstate=None, flags=None, carrier=None):
        d = self.net / name
        d.mkdir()
        if operstate is None:
            operstate = 'up' if up else 'down'
        (d / 'operstate').write_text(operstate + '\n')
        if flags is None:
            flags = '0x1003' if up else '0x1002'
        (d / 'flags').write_text(flags + '\n')
        if carrier is not None:
            (d / 'carrier').write_text(str(carrier) + '\n')
        if up and carrier is None:
            (d / 'carrier').write_text('1\n')

    def set_dev(self, entries):
        # entries: [(name, rx_bytes, tx_bytes)] matching /proc/net/dev columns
        lines = [
            'Inter-|   Receive                                                |  Transmit',
            ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed',
        ]
        for name, rx, tx in entries:
            lines.append(f'  {name}: {rx} 0 0 0 0 0 0 0 {tx} 0 0 0 0 0 0 0 0')
        self.dev.write_text('\n'.join(lines) + '\n')

    def set_routes(self, entries):
        # entries: [(iface, destination, flags, metric, mask)]
        lines = ['Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT']
        for iface, dest, flags, metric, mask in entries:
            lines.append(f'{iface}\t{dest}\t00000000\t{flags}\t0\t0\t{metric}\t{mask}\t0\t0\t0')
        self.route.write_text('\n'.join(lines) + '\n')

    def run_wan(self):
        out = subprocess.check_output([str(self.exe)], text=True)
        return dict(line.split('=', 1) for line in out.strip().splitlines())

    def test_mdial_default_route_primary_beats_pon_lower_layer(self):
        self.add_netdev('pppoe-mdial1', True)
        self.add_netdev('pppoe-mdial2', True)
        self.add_netdev('pon.41', True)
        self.add_netdev('pon', True)
        self.add_netdev('eth0', True)
        self.set_dev([
            ('pppoe-mdial1', 1000, 100),
            ('pppoe-mdial2', 2000, 200),
            ('pon.41', 9000, 900),
            ('pon', 99999, 9999),
            ('eth0', 88888, 8888),
        ])
        self.set_routes([
            ('pppoe-mdial2', '00000000', '0003', 20, '00000000'),
            ('pppoe-mdial1', '00000000', '0003', 10, '00000000'),
        ])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-mdial1')
        self.assertEqual(wan['up'], '1')
        # Primary line counters only, never the summed/underlying pon counters.
        self.assertEqual(wan['rx_bytes'], '1000')
        self.assertEqual(wan['tx_bytes'], '100')

    def test_all_mdial_down_does_not_report_pon_as_online(self):
        for i in range(1, 5):
            self.add_netdev(f'pppoe-mdial{i}', False, operstate='down', carrier=0)
        self.add_netdev('pon.41', True)
        self.add_netdev('pon', True)
        self.add_netdev('eth0', True)
        self.set_dev([
            ('pppoe-mdial1', 0, 0),
            ('pppoe-mdial2', 0, 0),
            ('pppoe-mdial3', 0, 0),
            ('pppoe-mdial4', 0, 0),
            ('pon.41', 9000, 900),
            ('pon', 99999, 9999),
            ('eth0', 88888, 8888),
        ])
        # Even if a stale default route points at a down line, up must stay 0.
        self.set_routes([
            ('pon.41', '00000000', '0003', 0, '00000000'),
            ('pppoe-mdial1', '00000000', '0003', 10, '00000000'),
        ])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-mdial1')
        self.assertEqual(wan['up'], '0')
        self.assertEqual(wan['rx_bytes'], '0')
        self.assertEqual(wan['tx_bytes'], '0')

    def test_up_lines_preferred_and_default_route_breaks_tie(self):
        self.add_netdev('pppoe-mdial1', False, operstate='down', carrier=0)
        self.add_netdev('pppoe-mdial2', True)
        self.add_netdev('pppoe-mdial3', True)
        self.add_netdev('pon.41', True)
        self.set_dev([
            ('pppoe-mdial1', 10, 1),
            ('pppoe-mdial2', 2000, 200),
            ('pppoe-mdial3', 3000, 300),
            ('pon.41', 9000, 900),
        ])
        self.set_routes([
            ('pppoe-mdial1', '00000000', '0003', 5, '00000000'),
            ('pppoe-mdial3', '00000000', '0003', 30, '00000000'),
            ('pppoe-mdial2', '00000000', '0003', 20, '00000000'),
        ])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-mdial2')
        self.assertEqual(wan['up'], '1')
        self.assertEqual(wan['rx_bytes'], '2000')

    def test_equal_metric_default_routes_pick_lowest_dial_index(self):
        self.add_netdev('pppoe-mdial1', True)
        self.add_netdev('pppoe-mdial2', True)
        self.set_dev([('pppoe-mdial2', 2000, 200), ('pppoe-mdial1', 1000, 100)])
        self.set_routes([
            ('pppoe-mdial2', '00000000', '0003', 10, '00000000'),
            ('pppoe-mdial1', '00000000', '0003', 10, '00000000'),
        ])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-mdial1')
        self.assertEqual(wan['up'], '1')

    def test_down_flag_default_route_ignored(self):
        self.add_netdev('pppoe-mdial1', True)
        self.add_netdev('pppoe-mdial2', True)
        self.set_dev([('pppoe-mdial1', 1000, 100), ('pppoe-mdial2', 2000, 200)])
        # Flags 0002 (no RTF_UP) must not make mdial2 the preferred route.
        self.set_routes([('pppoe-mdial2', '00000000', '0002', 5, '00000000')])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-mdial1')

    def test_mdial_name_without_pppoe_prefix_supported(self):
        self.add_netdev('mdial2', True)
        self.add_netdev('pon.41', True)
        self.set_dev([('mdial2', 333, 444), ('pon.41', 9000, 900)])
        self.set_routes([])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'mdial2')
        self.assertEqual(wan['up'], '1')
        self.assertEqual(wan['rx_bytes'], '333')
        self.assertEqual(wan['tx_bytes'], '444')

    def test_pppoe_mdial_kind_preferred_over_plain_mdial(self):
        self.add_netdev('mdial1', True)
        self.add_netdev('pppoe-mdial2', True)
        self.set_dev([('mdial1', 100, 10), ('pppoe-mdial2', 200, 20)])
        self.set_routes([])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-mdial2')
        self.assertEqual(wan['up'], '1')

    def test_single_dial_pppoe_wan_unchanged(self):
        self.add_netdev('pppoe-wan', True)
        self.add_netdev('pon.41', True)
        self.add_netdev('pon', True)
        self.set_dev([('pppoe-wan', 5000, 500), ('pon.41', 9000, 900), ('pon', 99999, 9999)])
        self.set_routes([('pppoe-wan', '00000000', '0003', 0, '00000000')])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-wan')
        self.assertEqual(wan['up'], '1')
        self.assertEqual(wan['rx_bytes'], '5000')
        self.assertEqual(wan['tx_bytes'], '500')

    def test_single_dial_down_does_not_fall_back_to_pon(self):
        self.add_netdev('pppoe-wan', False, operstate='down', carrier=0)
        self.add_netdev('pon.41', True)
        self.add_netdev('pon', True)
        self.set_dev([('pppoe-wan', 0, 0), ('pon.41', 9000, 900), ('pon', 99999, 9999)])
        self.set_routes([('pon.41', '00000000', '0003', 0, '00000000')])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-wan')
        self.assertEqual(wan['up'], '0')

    def test_mdial_up_beats_down_legacy_pppoe_wan(self):
        self.add_netdev('pppoe-wan', False, operstate='down', carrier=0)
        self.add_netdev('pppoe-mdial1', True)
        self.set_dev([('pppoe-wan', 0, 0), ('pppoe-mdial1', 700, 70)])
        self.set_routes([('pppoe-mdial1', '00000000', '0003', 10, '00000000')])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pppoe-mdial1')
        self.assertEqual(wan['up'], '1')

    def test_lower_layer_fallback_ranking_without_logical_wan(self):
        self.add_netdev('pon.41', True)
        self.add_netdev('pon', True)
        self.add_netdev('eth0', True)
        self.set_dev([('pon.41', 9000, 900), ('pon', 99999, 9999), ('eth0', 88888, 8888)])
        self.set_routes([])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pon.41')
        self.assertEqual(wan['up'], '1')
        self.assertEqual(wan['rx_bytes'], '9000')

        shutil.rmtree(self.net)
        self.net.mkdir()
        self.add_netdev('pon.41', False, operstate='down', carrier=0)
        self.add_netdev('pon', True)
        self.add_netdev('eth0', True)
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'pon')
        self.assertEqual(wan['up'], '1')

        shutil.rmtree(self.net)
        self.net.mkdir()
        self.add_netdev('pon', False, operstate='down', carrier=0)
        self.add_netdev('eth0', True)
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'eth0')
        self.assertEqual(wan['up'], '1')

    def test_non_wan_names_are_ignored(self):
        self.add_netdev('br-lan', True)
        self.add_netdev('pppoe-mdialx', True)
        self.add_netdev('mdial', True)
        self.add_netdev('eth1', True)
        self.set_dev([
            ('br-lan', 10, 10),
            ('pppoe-mdialx', 20, 20),
            ('mdial', 30, 30),
            ('eth1', 40, 40),
        ])
        self.set_routes([])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], '')
        self.assertEqual(wan['up'], '0')

    def test_source_uses_overrideable_wan_paths(self):
        net = (PKG / 'rpcd/home_network.inc').read_text()
        self.assertIn('#define RPC_WAN_PROC_DEV "/proc/net/dev"', net)
        self.assertIn('#define RPC_WAN_PROC_ROUTE "/proc/net/route"', net)
        self.assertIn('#define RPC_WAN_SYS_NET "/sys/class/net"', net)


    def test_lower_layer_fallback_without_default_route_is_marked_unknown(self):
        # After ifdown of the logical WAN the candidate falls back to an
        # up lower-layer device (eth0) but there is no IPv4 default route.
        # internet.up must not believe this device is online.
        self.add_netdev('eth0', True)
        self.set_dev([('eth0', 10, 20)])
        self.set_routes([])
        wan = self.run_wan()
        self.assertEqual(wan['ifname'], 'eth0')
        self.assertEqual(wan['up'], '1')
        self.assertEqual(wan['has_default'], '0')

if __name__ == '__main__':
    unittest.main()
