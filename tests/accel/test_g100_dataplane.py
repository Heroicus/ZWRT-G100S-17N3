# SPDX-License-Identifier: GPL-2.0-only
"""Run production shell helpers against an isolated ruleset and memory budget."""
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "target/linux/zte/zx279133/base-files"
ZTE = ROOT / "package/zte"


class G100Dataplane(unittest.TestCase):
    def test_non_cma_memory_and_manual_override(self):
        source = (BASE / 'etc/uci-defaults/95-g100s-17n3-defaults').read_text()
        body = source[source.index('g100_conntrack_defaults()'):source.index('# Configure 192 MiB')]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            body = body.replace('/etc/sysctl.d/', tmp + '/').replace('/proc/meminfo', tmp + '/meminfo')
            (root / '95-g100s-opt.conf').write_text('net.netfilter.nf_conntrack_max=32768\n')
            dst = root / '96-g100-conntrack.conf'
            for mem, cma, limit, buckets in [(409600, 0, 131072, 32768), (409600, 1, 81920, 32768),
                                             (303104, 98304, 81920, 32768), (204800, 1, 32768, 16384)]:
                (root / 'meminfo').write_text(f'MemTotal: {mem} kB\nCmaTotal: {cma} kB\n')
                subprocess.run(['sh', '-c', body], check=True)
                self.assertIn(f'nf_conntrack_max={limit}\n', dst.read_text())
                self.assertIn(f'nf_conntrack_buckets={buckets}\n', dst.read_text())
            dst.write_text('net.netfilter.nf_conntrack_max=42000\n')
            subprocess.run(['sh', '-c', body], check=True)
            self.assertEqual(dst.read_text(), 'net.netfilter.nf_conntrack_max=42000\n')

    def test_iptv_fw4_rules_and_legacy_cleanup(self):
        for name, command in [('msd', 'write_fw4_input_hook iptv0 "" 0 ""'),
                              ('omcproxy', 'write_fw4_nft_hooks iptv0 br-lan none'),
                              ('omcproxy', 'write_fw4_nft_hooks iptv0 "lan1 lan2" global')]:
            with self.subTest(command=command), TemporaryDirectory() as tmp:
                pkg = 'zte-iptv-' + name
                src = (ZTE / pkg / 'files' / (pkg + '.init')).read_text()
                constants = '\n'.join(x for x in src.splitlines() if x.startswith(('NFT_', 'LEGACY_NFT_')))
                body = constants + '\n' + src[src.index('cleanup_legacy_nft_hook'):src.index('service_triggers()')]
                body = body.replace('/usr/share/nftables.d', tmp).replace('/sbin/fw4', tmp + '/unused')
                root = Path(tmp)
                files = [('input', '21-zte-iptv-msd.nft')] if name == 'msd' else [
                    (chain, '20-zte-iptv-omcproxy.nft') for chain in ('input', 'forward')]
                for chain, filename in files:
                    old = root / 'chain-prepend' / chain / filename
                    old.parent.mkdir(parents=True, exist_ok=True)
                    old.write_text('stale')
                subprocess.run(['sh', '-ec', body + '\n' + command], check=True)
                for chain, filename in files:
                    self.assertFalse((root / 'chain-prepend' / chain / filename).exists())
                    rules = (root / 'chain-pre' / chain / filename).read_text()
                    self.assertIn('meta nfproto ipv4', rules)
                    self.assertEqual('meta nfproto ipv6' in rules, 'global' in command)
                    if name == 'omcproxy' and chain == 'forward':
                        self.assertIn('oifname { "lan1", "lan2" }' if 'global' in command else 'oifname "br-lan"', rules)
                self.assertFalse(list(root.rglob('*.tmp.*')))


if __name__ == '__main__':
    unittest.main()
