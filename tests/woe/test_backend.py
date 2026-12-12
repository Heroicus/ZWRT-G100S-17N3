# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual patched G100 station state machine with in-memory hardware stubs."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PATCHES = HERE.parents[1] / 'target/linux/zte/patches-7.3'


def build_sources(work):
    for path in sorted(PATCHES.glob('*.patch')):
        for block in re.split(r'(?m)(?=^--- (?:a/|/dev/null))', path.read_text(errors='replace')):
            if not re.search(r'^\+\+\+ b/drivers/net/ethernet/zte/zx279133-(?:wifi\.[ch]|woe\.c)$',
                             block, re.M):
                continue
            result = subprocess.run(['patch', '-p5', '-f', '-F', '0'], cwd=work, input=block,
                                    text=True, capture_output=True)
            if result.returncode:
                raise AssertionError(f'{path.name}: {result.stdout} {result.stderr}')


def body(code, head, end='}'):
    start = code.index(head)
    return code[start:code.index('\n' + end, start) + 1 + len(end)] + '\n'


class BackendTests(unittest.TestCase):
    def test_station_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            build_sources(work)
            src = (work / 'zx279133-wifi.c').read_text()
            hdr = (work / 'zx279133-wifi.h').read_text()
            woe = (work / 'zx279133-woe.c').read_text()
            parts = [body(hdr, f'struct zx279133_wifi_{k}_entry {{', '};') for k in ('sta', 'ba')]
            parts += ['#include "hardware.h"\n']
            parts += [body(src, f'static bool zx279133_wifi_sta_{k}(')
                      for k in ('ready', 'pending', 'retry', 'retiring')]
            parts += [body(src, 'bool zx279133_wifi_woe_tables_empty('),
                      body(src, 'int zte_wltbl_sta_update('),
                      body(woe, 'bool zte_woe_any_enabled(')]
            (work / 'driver.h').write_text(''.join(parts))
            exe = work / 'test'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', work, '-I', HERE,
                            HERE / 'station.c', '-o', exe], check=True)
            subprocess.run([exe], check=True)
            worker = body(src, 'static void zx279133_wifi_sta_work_fn(')
            self.assertLess(worker.index('zx279133_wifi_sta_retiring('), worker.index('snap = eth->wifi_stas[i]'))
            for field in ('zblock', 'mul_zblock'):
                erase = worker.index('if (!zte_nppt_zcam_write(np, snap.' + field)
                release = worker.index('zte_nppt_zcam_release(np, snap.' + field)
                self.assertLess(erase, release)
            self.assertIn('w->ports[0].enabled && w->ports[1].enabled', woe)
            self.assertIn('!zx279133_wifi_woe_tables_empty()', woe)


if __name__ == '__main__':
    unittest.main()
