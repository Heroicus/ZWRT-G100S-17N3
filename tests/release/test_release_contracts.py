# SPDX-License-Identifier: GPL-2.0-only
"""Source, build and release identity invariants. Does not read a developer's private keys."""
import base64
import importlib.util
import os
from pathlib import Path
import runpy
import struct
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'tools/g100s-17n3'
RUST = ROOT / 'package/zte/zte-rs'
VERIFY = runpy.run_path(str(TOOLS / 'verify-dual-images.py'))


class Contract(unittest.TestCase):
    def test_banner_follows_firmware_series(self):
        banner = (ROOT / 'package/base-files/files/etc/banner').read_text()
        series = '.'.join(VERIFY['VERSION'].split('.')[:2])
        self.assertIn(f'FerroOS {series} · 铁核 · ZFP V4.0', banner)
        self.assertIn('%D %V, %C', banner)

    def test_three_board_release_contract(self):
        expected_ota = {'zte,g100s-17n3': '2.0', 'zte,g100p-17n3-256m': '1.0', 'zte,g100p-17n6': '2.0'}
        expected_compiled = {'zte,g100s-17n3': '2.0', 'zte,g100p-17n6': '2.0'}
        ota = VERIFY['ota_signing']()
        self.assertEqual(ota['LAYOUTS'], expected_ota)
        self.assertEqual(ota['DEFAULT_RELEASE_VERSION'], '6.0.3')
        self.assertEqual(ota['asset_stem']('zte,g100s-17n3', '6.0.3'), 'FerroOS-G100-17N3-6.0.3')
        self.assertEqual(ota['asset_filename']('zte,g100s-17n3', '6.0.3'), 'FerroOS-G100-17N3-6.0.3.bin')
        self.assertEqual(ota['asset_stem']('zte,g100p-17n6', '5.0.0'), 'FerroOS-G100-17N6-5.0')
        self.assertEqual(ota['asset_filename']('zte,g100p-17n3-256m', '6.0.3'), 'FerroOS-G100-17N3-6.0.3-256M-ota-bridge.bin')
        self.assertEqual({k.replace('_', ','): v[0] for k, v in VERIFY['BOARDS'].items()}, expected_compiled)
        self.assertEqual(VERIFY['RELEASE_STEMS'], {
            'zte_g100s-17n3': 'FerroOS-G100-17N3-6.0.3',
            'zte_g100p-17n3-256m': 'FerroOS-G100-17N3-6.0.3-256M-ota-bridge',
            'zte_g100p-17n6': 'FerroOS-G100-17N6-6.0.3',
        })
        profiles = (ROOT / 'target/linux/zte/image/pon-onus.mk').read_text()
        stage = (TOOLS / 'stage-dual-release.sh').read_text()
        rescue = (TOOLS / 'build-rescue-itb.sh').read_text()
        for board, compat in expected_compiled.items():
            device = board.replace(',', '_')
            with self.subTest(board=board):
                self.assertIn(device, stage)
                self.assertIn(VERIFY['RELEASE_STEMS'][device], stage)
                self.assertIn('zx279133-' + board.replace(',', '-') + '-migrate.dtb', rescue)
                self.assertTrue((ROOT / 'configs' / (device[4:] + '-istoreos-25.12.defconfig')).is_file())
                for suffix in ('', '-migrate'):
                    profile = profiles.split('define Device/' + device + suffix + '\n')[1].split('endef')[0]
                    self.assertIn('DEVICE_COMPAT_VERSION := ' + compat, profile)
                    self.assertIn('KERNEL_SIZE := 15360k', profile)
                    self.assertIn('SUPPORTED_DEVICES += ' + board, profile)
                    for foreign in expected_ota.keys() - {board}:
                        self.assertNotIn(foreign, profile)
        for marker in ('G100_VARIANT=17n3', 'G100_VARIANT=17n6', 'SHA256SUMS-17n6.txt', 'g100p_17n6_migrate.py',
                       'g100p-17n6-migrate.sh" --check --dir'):
            self.assertIn(marker, stage)

    def test_public_key_is_mandatory_in_release_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / 'release-current.pub'
            for raw in (None, b'', b'not a key', b'untrusted comment: placeholder\n' +
                        base64.b64encode(b'Ed' + bytes(range(40))) + b'\n',
                        b'untrusted comment: invalid\n' + base64.b64encode(b'Ed' + bytes(40)) + b'\n'):
                if raw is not None:
                    pub.write_bytes(raw)
                with self.subTest(data=raw), self.assertRaises(ValueError):
                    VERIFY['source_public_key'](pub)

    def test_signed_revision_must_match_rom_and_fwtool(self):
        check = VERIFY['check_release_revision']
        build = 'cafe' * 10
        rev = 'r0-cafecafec'
        good = f"DISTRIB_REVISION='{rev}'\n".encode()
        stale = b"DISTRIB_REVISION='r0-012345678'\n"
        check({'etc/openwrt_release': good}.__getitem__, rev, build)
        for data, firmware in ((b'', rev), (stale, rev), (good + stale, rev),
                               (good, 'r0-012345678'), (stale, 'r0-012345678')):
            with self.subTest(data=data, firmware=firmware), self.assertRaises(ValueError):
                check({'etc/openwrt_release': data}.__getitem__, firmware, build)

    def test_ota_build_and_sequence(self):
        etc = ROOT / 'target/linux/zte/zx279133/base-files/etc'
        self.assertEqual((etc / 'zwrt_version').read_text().strip(), VERIFY['VERSION'])
        self.assertEqual((VERIFY['VERSION'], VERIFY['SEQUENCE']), ('6.0.3', 603))
        build = 'cafe' * 10
        rom = {'etc/zwrt_sequence': (etc / 'zwrt_sequence').read_bytes(), 'etc/zwrt_build': build.encode()}
        check = VERIFY['check_ota_payload']
        self.assertEqual(check(rom.__getitem__, None, build), build)
        for name, data in (('etc/zwrt_build', b'1' * 40), ('etc/zwrt_build', b'0' * 40),
                           ('etc/zwrt_sequence', b'221')):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check({**rom, name: data}.__getitem__, None, build)

    @unittest.skipUnless(os.environ.get('CI') or importlib.util.find_spec('nacl'),
                         'OTA key fixture requires PyNaCl')
    def test_ota_key_pin(self):
        from nacl.signing import SigningKey
        def key():
            return b'untrusted comment: generated in memory\n' + base64.b64encode(
                b'Ed' + bytes(range(8)) + bytes(SigningKey.generate().verify_key)) + b'\n'
        public, wrong = key(), key()
        build = 'cafe' * 10
        rom = {'etc/zwrt_sequence': b'603\n', 'etc/zwrt_build': build.encode(), VERIFY['OTA_KEY']: public}
        check = VERIFY['check_ota_payload']
        self.assertEqual(check(rom.__getitem__, public, build), build)
        with self.assertRaisesRegex(ValueError, 'Wrong OTA public key'):
            check({**rom, VERIFY['OTA_KEY']: wrong}.__getitem__, public, build)

    def test_production_graph_and_links(self):
        crates = {p.parent.name: tomllib.loads(p.read_text()) for p in (RUST / 'crates').glob('*/Cargo.toml')}
        lock = tomllib.loads((RUST / 'Cargo.lock').read_text())['package']
        self.assertEqual(len(lock), 24)
        self.assertEqual({p['name'] for p in lock}, set(crates))
        self.assertTrue(all('source' not in row for row in lock), 'External crates.io dependencies forbidden')
        version = tomllib.loads((RUST / 'Cargo.toml').read_text())['workspace']['package']['version']
        self.assertEqual(version, '3.3.1')
        for row in lock:
            crate = crates[row['name']]
            ver = crate['package']['version']
            self.assertEqual(row['version'], version if isinstance(ver, dict) else ver)
            self.assertEqual(set(row.get('dependencies', [])), set(crate.get('dependencies', {})))
        features = crates['zte-core-bin']['features']
        self.assertEqual(features['default'], ['production'])
        self.assertEqual(features['production'], [])
        seen = set()
        def visit(name, stack):
            self.assertNotIn(name, stack)
            if name in seen:
                return
            seen.add(name)
            for target, dep in crates[name].get('dependencies', {}).items():
                if not dep.get('optional'):
                    visit(target, stack + [name])
        visit('zte-core-bin', [])
        self.assertTrue({'zte-ota', 'zwrt-olt', 'zte-pon-core', 'zte-sqm-ctl'} <= seen)
        self.assertFalse(any((n.startswith('zwrt-') and n != 'zwrt-olt')
                             or n in ('zte-agentd', 'zte-mcp') for n in seen))
        self.assertNotIn('zte-sqm-ctl', crates['zte-pon-core']['dependencies'])
        applets = [l.split() for l in (RUST / 'crates/zte-core-bin/applets.list').read_text().splitlines()
                   if l and not l.startswith('#')]
        self.assertEqual(len(applets), len({a[1] for a in applets}))
        prod = {n for f, n, _, _ in applets if f == 'production'}
        self.assertEqual(len(prod), 30)
        self.assertTrue({'ferro-upgrade', 'ferro-migrate', 'ferro-pkg-restore', 'ferro-ipsec', 'ferro-ops'} <= prod)
        self.assertNotIn('init', prod)
        self.assertNotIn('sysupgrade', prod)
        self.assertNotIn('zwrt-sysupgrade', prod)
        api = {n for f, n, _, _ in applets if f == 'ferro-api'}
        self.assertEqual(api, {'ferro-apid'})
        self.assertIn('dep:ferro-apid', features['ferro-api'])
        self.assertTrue({Path(p).name for p in VERIFY['CORE_LINKS'] + VERIFY['CORE_REL_LINKS']} <= prod | api)
        for f, name, entry, link in applets:
            self.assertIn(f, features)
            if link != '-':
                self.assertIn(f, ('production', 'ferro-api'))
            if f == 'production':
                self.assertIn(entry.split('::')[0].replace('_', '-'), seen)
        make = (ROOT / 'package/zte/zte-core/Makefile').read_text()
        self.assertIn('core_links', make)
        self.assertIn('--no-default-features --features production,ferro-api', make)

    def test_thermal_maps_are_not_just_thresholds(self):
        def cells(*vals):
            return struct.pack('>' + 'I' * len(vals), *vals)
        zone = '/thermal-zones/soc-thermal'
        nodes = {zone: {'thermal-sensors': cells(5), 'polling-delay': cells(2000),
                        'polling-delay-passive': cells(1000)},
                 '/soc/temperature-sensor@10e70000': {'phandle': cells(5)},
                 '/cpus/cpu@0': {'#cooling-cells': cells(2), 'phandle': cells(7)},
                 '/cpus/cpu@1': {'#cooling-cells': cells(2)}}
        for i, (name, temp, hyst, low, high) in enumerate((
                ('warm', 75000, 5000, 1, 1), ('hot', 82000, 6000, 3, 3),
                ('very-hot', 88000, 8000, 4, 5), ('critical', 100000, 0, 0, 0))):
            nodes[zone + '/trips/' + name] = {'temperature': cells(temp), 'hysteresis': cells(hyst),
                'type': b'passive\0' if low else b'critical\0', 'phandle': cells(i + 10)}
            if low:
                nodes[zone + f'/cooling-maps/map{i}'] = {
                    'trip': cells(i + 10), 'cooling-device': cells(7, low, high)}
        check = VERIFY['check_thermal']
        check(nodes)
        for node, prop in (('/trips/critical', 'temperature'), ('/cooling-maps/map0', 'trip'),
                           ('/cooling-maps/map2', 'cooling-device'), ('/trips/hot', 'hysteresis')):
            with self.subTest(node=node), self.assertRaises(ValueError):
                check({**nodes, zone + node: {**nodes[zone + node], prop: cells(0)}})

    def test_build_workflow_parity(self):
        name = 'build-istoreos-g100s.yml'
        workflow = (ROOT / '.github/workflows' / name).read_bytes()
        self.assertEqual(workflow, (TOOLS / ('github-workflow-' + name)).read_bytes())
        self.assertIn(b'--check-source-key', workflow)
        self.assertIn(b'prepare-ksmbd.py', workflow)
        self.assertIn(b'prepare-luci-theme.sh', workflow)
        self.assertIn(b'prepare-ttyd.sh', workflow)
        self.assertIn(b'prepare-ddns.sh', workflow)
        self.assertIn(b'--require-ota-pubkey', (TOOLS / 'stage-dual-release.sh').read_bytes())
        for config in (ROOT / 'configs').glob('g100*-istoreos-25.12.defconfig'):
            text = config.read_text()
            self.assertIn('# CONFIG_PACKAGE_btrfs-progs is not set', text)
            self.assertIn('CONFIG_PACKAGE_kmod-fs-btrfs=m', text)
            for pkg in ('zte-core', 'ferro-web', 'ferro-base-defaults',
                        'ddns-scripts', 'ddns-scripts-alidns',
                        'ddns-scripts-cloudflare', 'ddns-scripts-dnspod',
                        'ddns-scripts-dnspod-v3', 'ddns-scripts-noip'):
                self.assertIn(f'CONFIG_PACKAGE_{pkg}=y', text)
            for forbidden_theme in ('luci-app-store', 'luci-theme-zwrt',
                                    'luci-theme-argon', 'luci-theme-bootstrap',
                                    'luci-theme-design', 'luci-app-argon-config',
                                    'luci-i18n-argon-zh-cn', 'luci-i18n-argon-config-zh-cn'):
                self.assertNotIn(f'CONFIG_PACKAGE_{forbidden_theme}=y', text)
            for compat in ('libxtables', 'libip4tc', 'libip6tc', 'libiptext', 'libiptext6',
                           'libiptext-nft', 'xtables-nft', 'iptables-nft', 'ip6tables-nft',
                           'iptables-mod-extra', 'iptables-mod-conntrack-extra',
                           'iptables-mod-ipopt', 'iptables-mod-filter'):
                self.assertIn(f'CONFIG_PACKAGE_{compat}=m', text)
                self.assertNotIn(f'CONFIG_PACKAGE_{compat}=y', text)
            self.assertIn('CONFIG_VERSION_CODE="FerroOS-6.0.3"', text)
        base_files_mk = (ROOT / 'target/linux/zte/zx279133/base-files.mk').read_text()
        self.assertIn('Package/base-files/postinst', base_files_mk)
        self.assertIn('/targets\\/zte\\/zx279133\\//d', base_files_mk)
        self.assertIn('etc/apk/repositories.d/distfeeds.list', base_files_mk)


if __name__ == '__main__':
    unittest.main()
