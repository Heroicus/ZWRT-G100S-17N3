"""Exercise the production connection counter and RPC field guards offline."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'package/zte/zte-pon-tools'
APP = ROOT / 'package/zte/luci-app-zte-pon'


class OverviewTest(unittest.TestCase):
    def test_read_access(self):
        acl = json.loads((APP / 'root/usr/share/rpcd/acl.d/luci-app-zte-pon.json').read_text())
        read = acl['luci-app-zte-pon']['read']
        self.assertIn('exec', read['cgi-io'])
        self.assertEqual([cmd for cmd in read['file'] if 'zte-npu-status' in cmd],
                         ['/usr/sbin/zte-npu-status status'])
        self.assertEqual(read['file']['/usr/sbin/zte-npu-status status'], ['exec'])

    def test_conntrack(self):
        shm = (TOOLS / 'src/pon_shm.c').read_text()
        rpc = (TOOLS / 'rpcd/rpcd_zte_pon.c').read_text()
        self.assertNotIn('nft_fullcone/refcnt', shm)
        self.assertNotIn('"fullcone_active"', rpc)
        sample = shm[shm.index('static void shm_sample_conntrack('):
                     shm.index('static void shm_sample_npu_and_system(')]
        emit = rpc[rpc.index('if (snap.npu_conntrack_total'):rpc.index('blobmsg_add_u8(&g_rbuf, "qos_enabled"')]
        source = '''#include <stdio.h>
#include "zte_pon_shm.h"
#define blobmsg_add_u32(buf, name, value) printf("%s=%u ", name, (unsigned)value)
''' + sample + '''
int main(void) {
    struct zte_pon_shm snap = {0};
    shm_sample_conntrack(&snap, "fixture");
''' + emit + '''
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'counter'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-I', TOOLS / 'src',
                            '-x', 'c', '-', '-o', exe], input=source, text=True, check=True)

            def read(rows=None):
                if rows is not None:
                    (Path(tmp) / 'fixture').write_text(rows)
                return subprocess.check_output([exe], cwd=tmp, text=True).strip()

            self.assertEqual(read(), '')
            self.assertEqual(read(''), 'conntrack_total=0 conntrack_offload=0')
            self.assertEqual(read('x [OFFLOAD]\nx [HW_OFFLOAD]\nx [OFFLOAD] [HW_OFFLOAD]\nx\n'),
                             'conntrack_total=4 conntrack_offload=3')
            self.assertEqual(read('x [HW_OFFLOAD]\n' * 8192),
                             'conntrack_total=8192 conntrack_offload=8192')
            self.assertEqual(read('x [HW_OFFLOAD]\n' * 8193), '')
            self.assertEqual(read('x' * 1024 + ' [HW_OFFLOAD]\n'), '')
            self.assertEqual(read('truncated [OFFLOAD]'), '')


if __name__ == '__main__':
    unittest.main()
