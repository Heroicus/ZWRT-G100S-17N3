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
        self.write('uci', '''#!/bin/sh
[ "$1" != -q ] || shift
case "$1" in
    changes) [ ! -e dirty ] || echo pending ;;
    get)
        case "$2" in
            cpufreq.global) exit 1 ;;
            "cpufreq.@cpufreq[0]"|"firewall.@defaults[0]") echo section ;;
            *) cat "$2" 2>/dev/null ;;
        esac ;;
    set) echo "${2#*=}" > "${2%%=*}" ;;
    commit|delete) exit 0 ;;
    *) exit 1 ;;
esac
''', True)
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
                              text=True, timeout=4, cwd=self.root, env=dict(os.environ, PATH=f'{self.root}:/usr/bin:/bin'))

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
        self.assertEqual(status['wifi'], dict(mode=None, woe_enabled=None, stas=None, zcam=None,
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

    def test_firewall_readback(self):
        self.write('firewall.@defaults[0].flow_offloading', 'yes\n')
        self.write('firewall.@defaults[0].flow_offloading_hw', 'on\n')
        self.write('nft', '#!/bin/sh\n[ "$2" = flowtables ] || exit 1\n', True)
        off = self.status()['offload']
        self.assertTrue(off['flow_offloading'])
        self.assertTrue(off['flow_offloading_hw'])
        self.assertIs(off['flowtable_hw'], False)
        self.write('firewall.@defaults[0].flow_offloading', 'malformed\n')
        self.write('nft', '#!/bin/sh\n[ "$2" = flowtables ] || exit 1\necho "flowtable ft {"\n', True)
        off = self.status()['offload']
        self.assertIsNone(off['flow_offloading'])
        self.assertIsNone(off['flowtable_hw'])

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
            self.assertEqual(self.status()['wifi'], dict(mode=mode, woe_enabled=bool(enabled), stas=None, zcam=None,
                             bands=[dict(en=bool(enabled), batches=27, hw_free=51),
                                    dict(en=bool(enabled), batches=0, hw_free=None)]))

    def radio_fixture(self, inventory, stations='', state='ENABLED', mld=False):
        self.write('sys/kernel/debug/zx279133_wifi',
                   'soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=' +
                   ('0(zcam=0,mul=0)' if mld else '7(zcam=7,mul=7)') + '\n')
        self.write('inventory', inventory)
        self.write('stations', stations)
        self.write('iw', '''#!/bin/sh
echo iw >> reads
if [ "$#" = 1 ] && [ "$1" = dev ]; then cat inventory; exit; fi
if [ "$1" = dev ] && [ "$3 $4" = "station dump" ]; then cat stations; exit; fi
exit 1
''', True)
        self.write('hostapd_cli', '''#!/bin/sh
echo hostapd >> reads
echo state=''' + state + '''
case "$2" in
    ap5) echo freq=5220; echo channel=44; echo "bss[0]=ap5" ;;
    ap2) echo freq=2437; echo channel=6; echo "bss[0]=ap2" ;;
    mld)
        [ "$3" = -l ] || exit 1
        echo link_id="$4"
        if [ "$4" = 0 ]; then echo freq=2412; echo channel=1; else echo freq=5220; echo channel=44; fi ;;
    *) exit 1 ;;
esac
echo "ssid[0]=private_fixture"
''', True)

    def test_authorized_maxima_and_dfs(self):
        inventory = 'Interface ap5\ntype AP\nchannel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz\n'
        self.radio_fixture(inventory, '''Station private_fixture (on ap5)
tx bitrate: 6.0 MBit/s
rx bitrate: 2401.9 MBit/s 160MHz HE-MCS 11
authorized: yes
Station private_fixture (on ap5)
authorized: yes
tx bitrate: 2593.5 MBit/s 160MHz EHT-MCS 12
rx bitrate: 72.2 MBit/s MCS 7
Station private_fixture (on ap5)
authorized: no
tx bitrate: 5000 MBit/s
''')
        data = self.status()['wifi']
        self.assertEqual((data['stas'], data['zcam']), (7, 7))
        band = data['bands'][1]
        self.assertEqual((band['channel'], band['width_mhz'], band['ap_state']), (44, 160, 'ENABLED'))
        self.assertEqual((band['authorized'], band['up_mbps'], band['down_mbps']), (2, 2401.9, 2593.5))
        self.assertIsNone(data['bands'][0].get('channel'))
        self.radio_fixture(inventory, state='DFS')
        band = self.status()['wifi']['bands'][1]
        self.assertEqual(band['ap_state'], 'DFS')
        self.assertIsNone(band['authorized'])
        self.assertEqual((self.root / 'reads').read_text().splitlines().count('iw'), 3)

    def test_radio_failure_and_timeout(self):
        inventory = 'Interface ap2\ntype AP\nchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n'
        self.radio_fixture(inventory)
        band = self.status()['wifi']['bands'][0]
        self.assertEqual(band['authorized'], 0)
        self.assertIsNone(band['up_mbps'])
        self.write('stations', 'Station private_fixture (on ap2)\ntx bitrate: 6.0 MBit/s\n')
        self.assertIsNone(self.status()['wifi']['bands'][0]['authorized'])
        self.write('hostapd_cli', '#!/bin/sh\necho state=ENABLED\necho freq=5220\necho channel=44\necho "bss[0]=ap2"\n', True)
        self.assertIsNone(self.status()['wifi']['bands'][0]['ap_state'])
        self.write('hostapd_cli', '#!/bin/sh\necho state=ENABLED\necho freq=2437\necho channel=6\necho "bss[0]=ap2"\nexec sleep 6\n', True)
        self.assertIsNone(self.status()['wifi']['bands'][0]['ap_state'])

    def test_mld_and_ambiguous_band(self):
        inventory = '''Interface mld
type AP
MLD with links:
- link ID  0 link addr private_fixture
channel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz
- link ID  1 link addr private_fixture
channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
'''
        self.radio_fixture(inventory, mld=True)
        wifi = self.status()['wifi']
        self.assertEqual((wifi['stas'], wifi['zcam']), (0, 0))
        self.assertEqual([b['channel'] for b in wifi['bands']], [1, 44])
        for band in wifi['bands']:
            self.assertTrue(band['mld'])
            self.assertEqual(band['ap_state'], 'ENABLED')
            self.assertIsNone(band['up_mbps'])
            self.assertIsNone(band['authorized'])
        self.assertEqual((self.root / 'reads').read_text().splitlines(), ['iw', 'hostapd', 'hostapd'])
        self.write('inventory', inventory + 'Interface ap5\ntype AP\nchannel 44 (5220 MHz), width: 80 MHz,\n')
        self.assertIsNone(self.status()['wifi']['bands'][1].get('channel'))

    def test_failed_reload_and_invalid_settings(self):
        for cmd in ('set-offload', 'set-fullcone'):
            self.assertEqual(self.invoke(cmd, '0').returncode, 7)
            self.assertNotEqual(self.invoke(cmd).returncode, 0)
        for freq in ('1200000', '800000', 'bad'):
            self.assertNotEqual(self.invoke('set-cpufreq', 'performance', freq).returncode, 0)
        self.assertEqual((self.root / self.policy / 'scaling_governor').read_text(), 'schedutil\n')
        self.assertEqual(json.loads(self.invoke('set-cpufreq', 'performance', '500000').stdout),
                         dict(ok=True, governor='performance', max_khz=500000))

    def test_native_cpu_persistence(self):
        self.write('cpufreq.@cpufreq[0].governor', 'performance\n')
        self.assertEqual(self.invoke('set-cpufreq', '-', '500000').returncode, 0)
        sys = self.status()['system']
        self.assertEqual(sys['cpu_gov'], 'schedutil')
        self.assertEqual(sys['cpu_saved_gov'], 'performance')
        self.assertEqual(sys['cpu_saved_max'], '500000')
        self.write('dirty', '')
        self.assertNotEqual(self.invoke('set-cpufreq', 'performance').returncode, 0)
        self.assertNotEqual(self.invoke('set-offload', '1').returncode, 0)
        self.assertFalse((self.root / 'firewall.@defaults[0].flow_offloading').exists())
        self.write('uci', '#!/bin/sh\nexit 1\n', True)
        self.assertNotEqual(self.invoke('set-cpufreq', 'performance').returncode, 0)
        self.assertFalse(self.status()['system']['cpu_configurable'])
        self.assertEqual((self.root / self.policy / 'scaling_governor').read_text(), 'schedutil\n')

    def test_tcp_persistence(self):
        self.write('sysctl', '''#!/bin/sh
case "$2" in
    net.ipv4.tcp_available_congestion_control) echo "reno cubic" ;;
    net.ipv4.tcp_congestion_control) cat tcp ;;
    net.ipv4.tcp_congestion_control=*) echo "${2#*=}" > tcp ;;
    *) exit 1 ;;
esac
''', True)
        self.write('tcp', 'cubic\n')
        self.assertNotEqual(self.invoke('set-tcp-cc', 'reno').returncode, 0)
        self.assertEqual((self.root / 'tcp').read_text(), 'cubic\n')
        self.write('etc/sysctl.d/95-g100s-opt.conf', '# unrelated\n')
        self.assertEqual(self.status()['offload']['tcp_available'], 'reno cubic')
        self.assertNotEqual(self.invoke('set-tcp-cc', 'bbr').returncode, 0)
        self.assertEqual(self.invoke('set-tcp-cc', 'reno').returncode, 0)
        cfg = (self.root / 'etc/sysctl.d/95-g100s-opt.conf').read_text()
        self.assertIn('# unrelated', cfg)
        self.assertIn('net.ipv4.tcp_congestion_control=reno', cfg)

    def test_acl(self):
        acl = json.loads(next((PKG / 'root/usr/share/rpcd/acl.d').glob('*.json')).read_text())['luci-app-zte-sqm']
        self.assertIn('/usr/sbin/zte-npu-status status', acl['read']['file'])
        self.assertNotIn('/usr/sbin/zte-npu-status *', acl['write']['file'])
        self.assertIn('/usr/sbin/sqm-npu-ctl apply', acl['write']['file'])
        self.assertIn('commit', acl['write']['ubus']['uci'])
        self.assertEqual(set(acl['write']['ubus']['file']), {'exec'})
        self.assertTrue(all(cmd.endswith(' status') for cmd in acl['read']['file']))
        self.assertNotIn('/etc/init.d/sqm-npu *', acl['write']['file'])


if __name__ == '__main__':
    unittest.main()
