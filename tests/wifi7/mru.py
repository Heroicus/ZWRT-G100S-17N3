"""Run the actual MRU helper against disposable sysfs and module config files."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[2]/'package/zte/luci-app-zte-sqm/root/usr/sbin/zte-mru'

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

if __name__ == '__main__':
    unittest.main()
