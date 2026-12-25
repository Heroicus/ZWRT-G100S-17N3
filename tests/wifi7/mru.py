"""Run the actual MRU helper against disposable sysfs and module config files."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import sys

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'package/zte/luci-app-zte-sqm/root/usr/sbin/zte-mru'
MRU_PREINIT = ROOT / 'target/linux/zte/zx279133/base-files/lib/preinit/91_zte_mru'

sys.path.insert(0, str(ROOT / 'tests'))
from ferro_test_bin import parse_uci_file, run_applet, zte_core_binary


class MruTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        self.node = root / "phy0/mt76/zte_mru"
        self.node.parent.mkdir(parents=True)
        self.node.write_text('2\n')
        self.config = root / 'mt7996e'
        self.config.write_text('# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 # keep\n')
        self.exe = root / 'zte-mru'
        source = HELPER.read_text().replace('/sys/kernel/debug/ieee80211', str(root)).replace('/etc/modules.d/mt7996e',str(self.config)).replace('/var/lock/zte-mru.lock',str(root/'lock')).replace('/etc/.zte-mru.',str(root/'temp.'))
        self.exe.write_text(source)
    def call(self,*args,ok=True):
        proc=subprocess.run(['sh',str(self.exe),*args],capture_output=True,text=True)
        data=json.loads(proc.stdout)
        self.assertEqual(proc.returncode==0,ok)
        self.assertEqual(data['ok'],ok)
        return data.get('mru',data)
    def test_two_directions_and_other_params(self):
        self.assertIsNone(self.call('status')['active'])
        for request in ('1','0','0','1'):
            d=self.call('set',request)
            self.assertEqual(d['active'],request=='1')
            self.assertFalse(d['pending'])
            self.assertEqual(self.config.read_text(), '# retain\nmt7996e zte_mru='+request+' zte_woe_en=1 zte_woe_poll_ms=10 # keep\n')
    def test_no_bss_and_missing_driver(self):
        self.node.write_text('3\n')
        self.assertFalse(self.call('status')['supported'])
        self.call('set','1',ok=False)
        self.node.unlink()
        self.assertFalse(self.call('status')['supported'])
        self.call('set','1',ok=False)
    def test_bad_config_and_input(self):
        self.call('set','-1',ok=False)
        self.call('set','1','0',ok=False)
        self.config.write_text('mt7996e zte_mru=1 zte_mru=0\n')
        self.assertFalse(self.call('status')['supported'])
        self.call('set','1',ok=False)
        self.assertEqual(self.node.read_text(),'2\n')
    def test_ack_mismatch(self):
        self.config.write_text('mt7996e zte_mru=1\n')
        self.node.write_text('0\n')
        d=self.call('status')
        self.assertTrue(d['pending'])
        self.assertTrue(d['configured'])
        self.assertFalse(d['active'])


class MruUpgradeMigrationTest(unittest.TestCase):
    """Verify one-time sysupgrade migration of /etc/modules.d/mt7996e via ferro-migrate (preinit-mru + S12)."""

    def _run_migrate(self, modconf_text, sys_opts=None, board='g100s-17n3', symlink=False,
                     restore=None):
        d = tempfile.TemporaryDirectory(prefix='mru-mig-')
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        for sub in ('etc/config', 'etc/modules.d', 'proc/device-tree', 'tmp', 'usr/sbin'):
            (root / sub).mkdir(parents=True, exist_ok=True)
        (root / 'proc/device-tree/compatible').write_bytes(
            f'zte,{board}\0zte,zx279133\0'.encode('utf-8')
        )

        modconf = root / 'etc/modules.d/mt7996e'
        if symlink:
            target = root / 'etc/modules.d/mt7996e.real'
            target.write_text(modconf_text, encoding='utf-8')
            modconf.symlink_to(target)
        elif modconf_text is not None:
            modconf.write_text(modconf_text, encoding='utf-8')

        sys_lines = ['config system']
        opts = dict(sys_opts or {})
        opts.setdefault('g100s_wifi_mesh_init', '1')
        opts.setdefault('g100s_wifi_lowlat_v213', '1')
        for k, v in opts.items():
            sys_lines.append(f"\toption {k} '{v}'")
        (root / 'etc/config/system').write_text('\n'.join(sys_lines) + '\n', encoding='utf-8')
        (root / 'etc/config/ferroos').write_text(
            "config migration 'migration'\n\toption schema_version '0'\n\toption last_firmware ''\n",
            encoding='utf-8',
        )

        core = zte_core_binary()
        wrapper = root / 'usr/sbin/ferro-migrate'
        wrapper.write_text(
            f'#!/bin/sh\nexec "{core}" ferro-migrate "$@" --root "{root}"\n',
            encoding='utf-8',
        )
        wrapper.chmod(0o755)

        if restore is not None:
            (root / 'tmp/zwrt-config-restored').write_text(restore + '\n', encoding='utf-8')
            before_sys = (root / 'etc/config/system').read_text(encoding='utf-8')
            before_ferroos = (root / 'etc/config/ferroos').read_text(encoding='utf-8')
            hook = MRU_PREINIT.read_text(encoding='utf-8')
            hook = hook.replace('/usr/sbin/ferro-migrate', str(wrapper))
            hook = hook.replace('/tmp/zwrt-config-restored', str(root / 'tmp/zwrt-config-restored'))
            hook = 'boot_hook_add() { [ "$1" = preinit_main ] && "$2"; }\n' + hook
            subprocess.run(['sh', '-c', hook], cwd=root, check=True, timeout=8)
            # Preinit hook must never mutate UCI config files
            self.assertEqual((root / 'etc/config/system').read_text(encoding='utf-8'), before_sys)
            self.assertEqual((root / 'etc/config/ferroos').read_text(encoding='utf-8'), before_ferroos)
            self.at_load = modconf.read_text(encoding='utf-8')

        def execute():
            run_applet('ferro-migrate', 'run', '--phase', 'main', '--root', str(root))
            ferroos = parse_uci_file(root / 'etc/config/ferroos').get('migration', {})
            content = modconf.read_text(encoding='utf-8') if modconf.exists() else None
            return content, ferroos

        first_content, first_state = execute()
        return first_content, first_state, execute, modconf

    def test_module_policy_is_ready_before_kmodloader(self):
        old = '# zte_mru=0\nmt7996e zte_woe_en=1 # zte_mru=0\n'
        migrated = old.replace('en=1 #', 'en=1 zte_mru=1 #')
        for board in ('g100s-17n3', 'g100p-17n3-256m'):
            for original, prior, expected in (
                (old, {}, migrated),
                (old, {'g100s_mt7996e_mru_init': '1'}, old),
                ('mt7996e zte_mru=0\n', {}, 'mt7996e zte_mru=0\n'),
                ('mt7996e zte_mru=1\n', {}, 'mt7996e zte_mru=1\n'),
            ):
                with self.subTest(board=board, config=original, prior=prior):
                    content, state, _, _ = self._run_migrate(original, prior, board, restore='ok')
                    self.assertEqual(self.at_load, expected)
                    self.assertEqual(content, expected)
                    self.assertEqual(state.get('schema_version'), '14')
        self._run_migrate(old, restore='failed')
        self.assertEqual(self.at_load, old)

    def test_sysupgrade_without_zte_mru_appends_mru_1_even_when_mesh_init_done(self):
        orig = 'mt7996e zte_woe_en=1 zte_mld5_direct=1 zte_mld5_all=1 zte_mld5_mlo=1 zte_mld2=1\n'
        content, state, execute, modconf = self._run_migrate(
            orig,
            sys_opts={'g100s_wifi_mesh_init': '1'},
        )
        self.assertEqual(
            content,
            'mt7996e zte_woe_en=1 zte_mld5_direct=1 zte_mld5_all=1 zte_mld5_mlo=1 zte_mld2=1 zte_mru=1\n',
        )
        self.assertEqual(state.get('schema_version'), '14')

        # Second run is strictly idempotent even if user later disables or removes zte_mru
        modconf.write_text('mt7996e zte_woe_en=1 zte_mru=0\n', encoding='utf-8')
        content2, state2 = execute()
        self.assertEqual(content2, 'mt7996e zte_woe_en=1 zte_mru=0\n')
        self.assertEqual(state2.get('schema_version'), '14')

        modconf.write_text('mt7996e zte_woe_en=1\n', encoding='utf-8')
        content3, _ = execute()
        self.assertEqual(content3, 'mt7996e zte_woe_en=1\n')

    def test_preserves_inline_comments_and_parses_cleanly_with_zte_mru(self):
        orig = '# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 # keep\n'
        content, state, _, _ = self._run_migrate(
            orig,
            sys_opts={'g100s_wifi_mesh_init': '1'},
        )
        self.assertEqual(
            content,
            '# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 zte_mru=1 # keep\n',
        )
        self.assertEqual(state.get('schema_version'), '14')

        # Confirm zte-mru parses the migrated file as policy=1 / configured=True
        with tempfile.TemporaryDirectory(prefix='mru-chk-') as tmp:
            root = Path(tmp)
            node = root / 'phy0/mt76/zte_mru'
            node.parent.mkdir(parents=True)
            node.write_text('1\n', encoding='utf-8')
            conf = root / 'mt7996e'
            conf.write_text(content, encoding='utf-8')
            exe = root / 'zte-mru'
            exe.write_text(
                HELPER.read_text(encoding='utf-8')
                .replace('/sys/kernel/debug/ieee80211', str(root))
                .replace('/etc/modules.d/mt7996e', str(conf))
                .replace('/var/lock/zte-mru.lock', str(root / 'lock'))
                .replace('/etc/.zte-mru.', str(root / 'temp.')),
                encoding='utf-8',
            )
            proc = subprocess.run(['sh', str(exe), 'status'], capture_output=True, text=True, check=True)
            data = json.loads(proc.stdout)['mru']
            self.assertTrue(data['supported'])
            self.assertTrue(data['configured'])
            self.assertEqual(data['policy'], '1')
            self.assertFalse(data['pending'])

    def test_existing_zte_mru_0_or_1_never_overwritten(self):
        for existing in (
            'mt7996e zte_woe_en=1 zte_mru=0\n',
            'mt7996e zte_mru=0 zte_woe_en=1\n',
            'mt7996e zte_woe_en=1 zte_mru=1\n',
        ):
            content, state, _, _ = self._run_migrate(
                existing,
                sys_opts={'g100s_wifi_mesh_init': '1'},
            )
            self.assertEqual(content, existing)
            self.assertEqual(state.get('schema_version'), '14')

    def test_bare_mt7996e_and_guard_non_g100_or_symlink(self):
        content, state, _, _ = self._run_migrate(
            'mt7996e\n',
            sys_opts={'g100s_wifi_mesh_init': '1'},
            board='g100p-17n3-256m',
        )
        self.assertEqual(content, 'mt7996e zte_mru=1\n')
        self.assertEqual(state.get('schema_version'), '14')

        # Non-G100 board leaves file untouched
        other_content, _, _, _ = self._run_migrate('mt7996e\n', board='other-board')
        self.assertEqual(other_content, 'mt7996e\n')

        # Symlink /etc/modules.d/mt7996e is never overwritten
        sym_content, _, _, _ = self._run_migrate(
            'mt7996e\n',
            sys_opts={'g100s_wifi_mesh_init': '1'},
            symlink=True,
        )
        self.assertEqual(sym_content, 'mt7996e\n')


if __name__ == '__main__':
    unittest.main()
