# SPDX-License-Identifier: GPL-2.0-only
"""Offline regression & C datapath tests for fttr0 fttr_client_isolate (native UNI56)."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
PATCHES = ROOT / 'target/linux/zte/patches-7.3'
PATCH_744 = PATCHES / '744-net-zx279133-companion-fttr-0702-datapath.patch'
PATCH_757 = PATCHES / '757-net-zx279133-fttr-uni56-hw-offload-fix.patch'
FTTR_FILES = (
    'drivers/net/ethernet/zte/zx279133.h',
    'drivers/net/ethernet/zte/zx279133-main.c',
    'drivers/net/ethernet/zte/zx279133-netdev.c',
    'drivers/net/ethernet/zte/zx279133-idm.c',
    'drivers/net/ethernet/zte/zx279133-fttr.c',
    'drivers/net/ethernet/zte/zx279133-np.c',
)


def extract_func(src, signature_prefix):
    idx = src.index(signature_prefix)
    start = src.rindex('\n', 0, idx) + 1 if '\n' in src[:idx] else 0
    end = src.index('\n}', idx) + 2
    return src[start:end] + '\n'


def extract_struct(src, struct_prefix):
    idx = src.index(struct_prefix)
    start = src.rindex('\n', 0, idx) + 1 if '\n' in src[:idx] else 0
    end = src.index('\n};', idx) + 3
    return src[start:end] + '\n'


def apply_fttr_series(root, verify_strict_from=744):
    wanted = {f.encode() for f in FTTR_FILES}
    (root / 'drivers/net/ethernet/zte').mkdir(parents=True, exist_ok=True)
    checked = []
    for patch in sorted(PATCHES.glob('*.patch')):
        chunks = []
        for diff in re.split(rb'(?m)(?=^--- (?:a/|/dev/null))', patch.read_bytes()):
            m = re.match(rb'--- [^\n]+\n\+\+\+ b/([^\s\t\r\n]+)', diff)
            if m and m.group(1) in wanted:
                chunks.append(diff)
        if not chunks:
            continue
        payload = b''.join(chunks)
        n = int(patch.name.split('-')[0])
        if n >= verify_strict_from:
            dry = subprocess.run(
                ['patch', '--dry-run', '-p1', '-f', '-F', '0', '--verbose'],
                input=payload, cwd=root, capture_output=True, timeout=30,
            )
            out = dry.stdout.decode(errors='replace')
            err = dry.stderr.decode(errors='replace')
            if dry.returncode or 'offset' in out.lower() or 'fuzz' in out.lower():
                raise AssertionError(f'{patch.name} dry-run failed:\n{out}\n{err}')
            checked.append(patch.name)
        res = subprocess.run(
            ['patch', '-p1', '-f', '-F', '0', '-s'],
            input=payload, cwd=root, capture_output=True, timeout=30,
        )
        if res.returncode:
            raise AssertionError(
                f'{patch.name} apply failed:\n'
                f'{res.stdout.decode(errors="replace")}\n'
                f'{res.stderr.decode(errors="replace")}'
            )
    return checked


class FttrClientIsolateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.checked = apply_fttr_series(cls.root)
        cls.hdr = (cls.root / FTTR_FILES[0]).read_text()
        cls.main_c = (cls.root / FTTR_FILES[1]).read_text()
        cls.netdev_c = (cls.root / FTTR_FILES[2]).read_text()
        cls.idm_c = (cls.root / FTTR_FILES[3]).read_text()
        cls.native = (cls.root / FTTR_FILES[4]).read_text()
        cls.np_c = (cls.root / FTTR_FILES[5]).read_text()

    def test_patch_series_dry_run_zero_fuzz_zero_offset(self):
        self.assertEqual([name[:3] for name in self.checked],
                         ['744', '745', '746', '748', '749', '750', '751', '757'])
        for patch_file in (PATCH_744, PATCH_757):
            for i, line in enumerate(patch_file.read_text().splitlines(), 1):
                if line.startswith('+') and not line.startswith('+++'):
                    self.assertEqual(line, line.rstrip(' \t'),
                                     f'{patch_file.name} trailing whitespace: {i}')

    def test_uni56_fttr_hw_offload_invariants(self):
        # 1. SDT 0x34 maps 0x0702 to UNI56 (0x8038: valid=1, omci=0, same=0, port=56)
        self.assertIn('tag_map[1] = 0x80398038U;', self.np_c)
        self.assertNotIn('tag_map[1] = 0x8039c045U;', self.np_c)
        # 2. PC 2214 hook preserves GEM from h3+46..47 -> h3+60..61 (metadata[0] >> 16)
        self.assertIn('u64 zfp_x2g5_orig_2212[4];', self.hdr)
        self.assertIn('#define ZX279133_PPU_PC2214_ORIG\t0x0400008000000799ULL', self.np_c)
        self.assertIn('#define ZFP_FTTR_RX_GEM_PC\t\t(ZFP_X2G5_IN_PC + 4U)', self.np_c)
        self.assertIn('0x04080000185c0799ULL', self.np_c)
        self.assertIn('zx279133_ppu_hash_write(eth, 2212, blk)', self.np_c)
        self.assertIn('eth->zfp_x2g5_orig_2212[2] == ZX279133_PPU_PC2214_ORIG', self.np_c)
        # 3. IDM RX extracts hardware-stripped GEM from desc->metadata[0] >> 16
        rx_block = self.idm_c[self.idm_c.index('ZX279133_ZX201_FTTR_UNI_PORT ||'):
                              self.idm_c.index('rx_ndev = fndev;')]
        self.assertIn('desc->metadata[0]', rx_block)
        self.assertIn('(meta0 >> 16) & 0x0fffU', rx_block)
        self.assertNotIn('desc->metadata[4]', rx_block)
        # 4. SDT 0x0c ZCAM response places gemport in r57[31:16] matching PC 11322 ST a=230
        zcam = extract_func(self.native, 'static int zx279133_fttr_zcam_program_one(')
        self.assertIn('r57 = ((u32)gemport) << 16;', zcam)
        self.assertNotIn('r57 = (u32)gemport;', zcam)

    def test_sysfs_and_hotpath_invariants(self):
        for name in ('fttr_client_isolate', 'fttr_isolate_tx_drops', 'fttr_isolate_rx_drops',
                     'fttr_isolate_lock', 'fttr_switchdev_nb', 'fttr_fdb_ht', 'fttr_gems'):
            self.assertIn(name, self.hdr)
        for attr in ('DEVICE_ATTR(fttr_gem_list, 0600', 'DEVICE_ATTR(fttr_client_isolate, 0644',
                     'DEVICE_ATTR_RO(fttr_isolate_stats)', 'DEVICE_ATTR(fttr_mac_table, 0400'):
            self.assertIn(attr, self.native)
        self.assertIn('enabled=%u tx_drops=%llu rx_drops=%llu total_drops=%llu', self.native)
        store = extract_func(self.native, 'static ssize_t fttr_client_isolate_store(')
        for clause in ('capable(CAP_NET_ADMIN)', 'synchronize_rcu()', 'mutex_lock(&eth->fttr_isolate_lock)',
                       'zx279133_fttr_scrub_local_macs(eth)', 'flush_work(&eth->fttr_zcam_work)'):
            self.assertIn(clause, store)
        self.assertLess(store.index('synchronize_rcu()'), store.index('zx279133_fttr_scrub_local_macs('))
        event = extract_func(self.native, 'static int zx279133_fttr_switchdev_event(')
        self.assertIn('SWITCHDEV_FDB_ADD_TO_DEVICE', event)
        self.assertIn('zx279133_fttr_is_fttr_dev(dev, fndev)', event)
        self.assertIn('zx279133_fttr_evict_mac_async(eth, info->addr, info->vid)', event)
        self.assertNotIn('synchronize_rcu()', event)
        self.assertNotIn('zx279133_flow_offload_flush(', extract_func(self.native, 'void zx279133_fttr_flush_onu('))
        rx = self.idm_c[self.idm_c.index('zx279133_fttr_rx_check('):]
        self.assertLess(rx.index('zx279133_fttr_gem_allowed('), rx.index('zx279133_fttr_learn_rx('))
        self.assertNotIn('eth_hdr(skb)', rx[:rx.index('rx_ndev = fndev;')])
        tx = extract_func(self.native, 'static netdev_tx_t zx279133_companion_fttr_xmit(')
        self.assertLess(tx.index('fttr_client_isolate'), tx.index('zx279133_fttr_lookup_gem('))

    def test_real_c_sysfs_controls_and_rx_tx_isolation_datapath(self):
        funcs = [
            'static void zx279133_fttr_learn_one(', 'void zx279133_fttr_learn_rx(',
            'u16 zx279133_fttr_lookup_gem(', 'u16 zx279133_fttr_lookup_sa_gem(',
            'static bool zx279133_fttr_fdb_has_mac_rcu(', 'static bool zx279133_fttr_fdb_has_mac(',
            'bool zx279133_fttr_rx_isolate_drop(', 'bool zx279133_fttr_gem_allowed(',
            'static ssize_t fttr_gem_list_store(', 'static ssize_t fttr_client_isolate_store(',
            'static ssize_t fttr_isolate_stats_show(', 'static netdev_tx_t zx279133_companion_fttr_xmit(',
        ]
        source = extract_struct(self.native, 'struct zx279133_fttr_fdb_entry {')
        source += extract_struct(self.hdr, 'struct zx279133_fttr_gems {')
        source += ''.join(extract_func(self.native, fn) for fn in funcs)
        source += extract_func(self.hdr, 'static inline bool zx279133_fttr_rx_check(')
        (self.root / 'fttr_native.inc').write_text(source)
        cc = os.environ.get('CC') or shutil.which('clang') or 'cc'
        out = self.root / 'fttr-test'
        subprocess.run([cc, '-std=gnu11', '-Wall', '-Werror', '-O2', '-I', str(self.root),
                        str(Path(__file__).parent / 'tools/fttr_native.c'), '-o', str(out)], check=True)
        subprocess.run([str(out)], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main()
