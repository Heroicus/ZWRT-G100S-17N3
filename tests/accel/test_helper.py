"""Offline tests. All helper reads and writes use a temporary fixture tree."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PKG = Path(__file__).resolve().parents[2] / 'package/zte/luci-app-zte-sqm'
HELPER = PKG / 'root/usr/sbin/zte-npu-status'


class HelperTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        source = HELPER.read_text()
        for tree in ('/sys/', '/proc/', '/etc/'):
            source = source.replace(tree, str(self.root) + tree)
        self.write('helper', source, True)
        self.write('uci', '#!/bin/sh\nexit 0\n', True)
        self.write('sysctl', '#!/bin/sh\necho cubic\n', True)
        self.write('nft', '#!/bin/sh\nexit 1\n', True)
        self.write('etc/init.d/firewall', '#!/bin/sh\nexit 7\n', True)
        self.policy = 'sys/devices/system/cpu/cpufreq/policy0/'
        for key, value in [('available_governors', 'performance schedutil'),
                           ('available_frequencies', '500000 1000000 1200000'),
                           ('governor', 'schedutil'), ('min_freq', '500000'), ('max_freq', '1000000')]:
            self.write(self.policy + 'scaling_' + key, value + '\n')

    def write(self, name, data, executable=False):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        if executable:
            path.chmod(0o755)

    def invoke(self, *args):
        return subprocess.run([str(self.root / 'helper'), *args], capture_output=True,
                              text=True, env=dict(os.environ, PATH=f'{self.root}:/usr/bin:/bin'))

    def status(self):
        result = self.invoke('status')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('private_fixture', result.stdout)
        return json.loads(result.stdout)

    def test_unavailable(self):
        self.assertTrue(os.access(HELPER, os.X_OK))
        status = self.status()
        self.assertIsNone(status['offload']['ready'])
        self.write('uci', '#!/bin/sh\nexit 1\n', True)
        self.assertIsNone(self.status()['offload']['flow_offloading'])
        self.assertEqual(status['wifi'], dict(mode=None, woe_enabled=None,
                         bands=[dict(en=None, batches=None, hw_free=None)] * 2))

    def test_runtime_flow_sources(self):
        absent = self.status()['offload']
        for name in ('flowtable_hw', 'fullcone_active', 'conntrack_hw', 'conntrack_total'):
            self.assertIsNone(absent[name])
        self.write('nft', '#!/bin/sh\ncase "$2" in\n  chain) echo "masquerade fullcone";;\n  flowtable) echo "flags offload";;\n  *) exit 1;;\nesac\n', True)
        self.write('proc/net/nf_conntrack', 'x [OFFLOAD]\nx [HW_OFFLOAD]\nx [OFFLOAD] [HW_OFFLOAD]\nx\n')
        data = self.status()['offload']
        self.assertTrue(data['fullcone_active'])
        self.assertTrue(data['flowtable_hw'])
        self.assertEqual([data[k] for k in ('conntrack_total', 'conntrack_offload', 'conntrack_hw')], [4, 3, 2])
        self.write('nft', '#!/bin/sh\necho "ordinary masquerade"\n', True)
        data = self.status()['offload']
        self.assertIs(data['flowtable_hw'], False)
        self.assertIs(data['fullcone_active'], False)

    def test_bridge_spi_and_legacy(self):
        base = 'sys/bus/spi/devices/'
        legacy = 'sys/devices/platform/soc/19000000.ethernet/zx279201_status'
        self.write(base + 'spi0.0/of_node/compatible', 'zte,zx279201-other\0')
        self.write(base + 'spi0.0/ethernet_links', 'ready=1\n')
        self.assertIsNone(self.status()['offload']['zx279201_ready'])
        self.write(legacy, 'ready=1 chip_id=fixture xmac2_10g_link=0 xmac3_phy_link=1\n')
        old = self.status()['offload']
        self.assertEqual(old['zx279201_chip_id'], 'fixture')
        self.assertIs(old['zx279201_10g_link'], False)
        device = base + 'spi7.2/'
        self.write(device + 'of_node/compatible', 'vendor,other\0zte,zx279201\0')
        self.write('sys/class/net/lan1/speed', '2500\n')
        header = ('cpu_10g_pll_locked=1 cpu_10g_cdr_locked=1 rj45_2500basex_pll_locked=1\n'
                  'innerport_status=0x3 innerport_xmac0_link=1 rj45_xmac3_link=1\n')
        phy = 'rj45_link=1 rj45_speed_mbps=1000 rj45_duplex=full\n'
        self.write(device + 'ethernet_links', header + phy)
        data = self.status()
        info = data['offload']
        self.assertEqual(info['zx279201_chip_id'], '')
        for key in ('ready', '10g_link', '2500basex_link', 'phy_link'):
            self.assertIs(info['zx279201_' + key], True)
        self.assertEqual(info['zx279201_speed_mbps'], 1000)
        self.assertEqual(info['zx279201_duplex'], 'full')
        self.assertEqual(data['ports'][0]['speed'], 1000)
        self.write(device + 'ethernet_links', header.replace('cdr_locked=1', 'cdr_locked=0') + phy)
        info = self.status()['offload']
        self.assertIs(info['zx279201_ready'], True)
        self.assertIs(info['zx279201_10g_link'], False)
        self.assertIs(info['zx279201_phy_link'], True)
        for tail, link in [('rj45_phy_error=-5', None), ('rj45_link=0 rj45_speed_mbps=0', False)]:
            self.write(device + 'ethernet_links', header + tail + '\n')
            data = self.status()
            self.assertIs(data['offload']['zx279201_10g_link'], True)
            self.assertIs(data['offload']['zx279201_phy_link'], link)
            self.assertIsNone(data['offload']['zx279201_speed_mbps'])
            self.assertIs(data['ports'][0]['up'], link)
            self.assertEqual(data['ports'][0]['speed'], -1)

    def test_modes_and_counters(self):
        for mode, enabled in [('idm-direct-d15', 0), ('woe-hw-d16', 1), ('linux-sw-only', 0)]:
            self.write('sys/kernel/debug/zx279133_wifi',
                       f'soc=zx279133 mode={mode} woe_enabled={enabled}\nprivate_fixture\n')
            self.write('sys/kernel/debug/zx279133_woe',
                       f'woe1: en={enabled} batches=0\nwoe0: en={enabled} batches=27\n')
            self.write('sys/module/mt7996e/parameters/zte_qidx',
                       'woe0: tx_calls=48 hw_free=51\nwoe1: hw_free=invalid\n')
            self.assertEqual(self.status()['wifi'], dict(mode=mode, woe_enabled=bool(enabled),
                             bands=[dict(en=bool(enabled), batches=27, hw_free=51),
                                    dict(en=bool(enabled), batches=0, hw_free=None)]))

    def test_failed_reload_and_invalid_settings(self):
        for cmd in ('set-offload', 'set-fullcone'):
            self.assertEqual(self.invoke(cmd, '0').returncode, 7)
            self.assertNotEqual(self.invoke(cmd).returncode, 0)
        for freq in ('1200000', '800000', 'bad'):
            self.assertNotEqual(self.invoke('set-cpufreq', 'performance', freq).returncode, 0)
        self.assertEqual((self.root / self.policy / 'scaling_governor').read_text(), 'schedutil\n')
        self.assertEqual(json.loads(self.invoke('set-cpufreq', 'performance', '500000').stdout),
                         dict(ok=True, governor='performance', max_khz=500000))

    def test_acl(self):
        acl = json.loads(next((PKG / 'root/usr/share/rpcd/acl.d').glob('*.json')).read_text())['luci-app-zte-sqm']
        self.assertIn('/usr/sbin/zte-npu-status status', acl['read']['file'])
        self.assertNotIn('/usr/sbin/zte-npu-status *', acl['write']['file'])
        self.assertIn('/usr/sbin/sqm-npu-ctl apply', acl['write']['file'])
        self.assertIn('commit', acl['write']['ubus']['uci'])


if __name__ == '__main__':
    unittest.main()
