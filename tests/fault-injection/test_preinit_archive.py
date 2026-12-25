"""Regression tests: real ferro-upgrade preinit restore, unsynchronised clock and busy early console."""
import gzip
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
PREINIT = ROOT / 'package/base-files/files/lib/preinit/80_mount_root'
TAR_SH = ROOT / 'package/base-files/files/lib/upgrade/tar.sh'

sys.path.insert(0, str(ROOT / 'tests'))
from ferro_test_bin import zte_core_binary


class ArchiveRestore(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        for path in ('etc', 'overlay/.zwrt', 'tmp/sysinfo', 'proc', 'dev', 'usr/sbin'):
            (self.root / path).mkdir(parents=True, exist_ok=True)
        for name in ('passwd', 'group', 'shadow'):
            (self.root / 'etc' / name).write_text('root:x:0:\n')
        (self.root / 'proc/cmdline').touch()
        self.marker = self.root / 'tmp/zwrt-config-restored'
        self.persistent_marker = self.root / 'overlay/.zwrt/config-restored.json'
        # Wrap real host `zte-core ferro-upgrade` so 80_mount_root writes target & markers inside self.root.
        core = zte_core_binary()
        wrapper = self.root / 'usr/sbin/ferro-upgrade'
        wrapper.write_text(
            '#!/bin/sh\n'
            'if [ "$1" = "unpack" ]; then\n'
            '  shift\n'
            f'  exec "{core}" ferro-upgrade unpack \\\n'
            f'    --state-file "{self.marker}" \\\n'
            f'    --persistent-marker "{self.persistent_marker}" "$@"\n'
            'fi\n'
            f'exec "{core}" ferro-upgrade "$@"\n',
            encoding='utf-8',
        )
        wrapper.chmod(0o755)

        src = PREINIT.read_text()
        src = src.replace('/usr/sbin/ferro-upgrade', str(wrapper))
        src = src.replace('--target /', f'--target "{self.root}"')
        src = re.sub(r'/(?:etc|dev|proc|tmp|overlay)(?=/|\s)|/sysupgrade\.tgz',
                     lambda m: str(self.root) + m[0], src)
        # /dev/kmsg is an append-only character device, not a regular file.
        src = src.replace('>' + str(self.root / 'dev/kmsg'),
                          '>>' + str(self.root / 'dev/kmsg'))
        self.source = src
        self.future = int(time.time()) + 86400

    def archive(self, compressed=True):
        name = 'sysupgrade.tgz' if compressed else 'tmp/sysupgrade.tar'
        with tarfile.open(self.root / name, 'w:gz' if compressed else 'w') as out:
            for n in range(141):
                info = tarfile.TarInfo(f'etc/config/file-{n:03d}')
                info.mode, info.mtime = 0o600, self.future
                data = f'file {n}\n'.encode()
                info.size = len(data)
                out.addfile(info, io.BytesIO(data))
        return self.root / name

    def run_hook(self, board='zte,g100s-17n3', shim='', full=False, expected=0):
        (self.root / 'tmp/sysinfo/board_name').write_text(board + '\n')
        cmd = (f'INITRAMFS=1\nD="{self.root}"\nPATH="$D/usr/sbin:$PATH"\n' + self.source +
               '\nmount_root() { :; }\nboot_run_hook() { :; }\nsync() { :; }\n' +
               shim + '\ndo_mount_root\n')
        rd, wr = os.pipe()
        try:
            if full:
                os.set_blocking(wr, False)
                with self.assertRaises(BlockingIOError):
                    while True:
                        os.write(wr, b'x' * 4096)
            proc = subprocess.run(['sh', '-c', cmd], cwd=self.root, stdout=subprocess.PIPE,
                                  stderr=wr if full else subprocess.PIPE, timeout=15)
            self.assertEqual(proc.returncode, expected)
        finally:
            os.close(rd)
            os.close(wr)

    def test_future_times_full_stderr_keeps_contents_and_mtime(self):
        self.archive()
        self.run_hook(full=True)
        self.assertEqual(self.marker.read_text(), 'ok\n')
        pm = json.loads(self.persistent_marker.read_text())
        self.assertEqual(pm['status'], 'ok')
        for n in range(141):
            f = self.root / f'etc/config/file-{n:03d}'
            self.assertEqual(f.read_text(), f'file {n}\n')
            self.assertEqual(int(f.stat().st_mtime), self.future)
        self.assertFalse(list((self.root / 'tmp').glob('zwrt-restore-tar.*')))

    def test_uncompressed_archive(self):
        self.archive(False)
        self.run_hook(board='zte,g100p-17n3-256m', full=True)
        self.assertEqual(self.marker.read_text(), 'ok\n')
        self.assertEqual((self.root / 'etc/config/file-140').read_text(), 'file 140\n')

    def test_truncated_archive_never_confirms_even_if_some_files_restored(self):
        self.archive()
        p = self.archive(False)
        p.write_bytes(p.read_bytes()[:2100])
        self.run_hook(board='zte,g100p-17n6', full=True)
        self.assertEqual(self.marker.read_text(), 'failed\n')
        # First archive succeeded, second truncated archive failed -> overall status is failed
        self.assertTrue((self.root / 'etc/config/file-140').is_file())
        self.assertIn('sysupgrade.tar', (self.root / 'dev/kmsg').read_text())

    def test_payload_error_retains_private_diagnostic(self):
        self.archive(False)
        (self.root / 'usr/sbin/ferro-upgrade').write_text(
            '#!/bin/sh\necho "read failed" >&2\nexit 2\n', encoding='utf-8'
        )
        self.run_hook()
        self.assertEqual(self.marker.read_text(), 'failed\n')
        logs = list((self.root / 'tmp').glob('zwrt-restore-tar.*'))
        self.assertEqual(len(logs), 1)
        self.assertTrue(logs[0].stat().st_size)
        self.assertEqual(logs[0].stat().st_mode & 0o077, 0)
        self.assertIn('sysupgrade.tar', (self.root / 'dev/kmsg').read_text())

    def test_failed_gzip_is_not_cleared_by_later_success(self):
        (self.root / 'sysupgrade.tgz').write_bytes(b'not gzip')
        self.archive(False)
        self.run_hook(board='zte,zxen-g100s-17n3')
        self.assertEqual(self.marker.read_text(), 'failed\n')
        self.assertIn('sysupgrade.tgz', (self.root / 'dev/kmsg').read_text())

    def test_preinit_delegates_uniformly_without_shell_tar_fork(self):
        raw = PREINIT.read_text()
        self.assertIn('/usr/sbin/ferro-upgrade unpack --mode preinit', raw)
        self.assertNotIn('tar --version', raw)
        self.assertNotIn('missing_lines', raw)

    def test_missing_scratch_file_preserves_real_failure(self):
        self.archive()
        (self.root / 'usr/sbin/ferro-upgrade').write_text('#!/bin/sh\nexit 2\n', encoding='utf-8')
        self.run_hook(shim='mktemp() { return 1; }')
        self.assertEqual(self.marker.read_text(), 'failed\n')

    def test_gzip_crc_failure_is_not_ignored(self):
        p = self.archive()
        blob = bytearray(p.read_bytes())
        blob[-8] ^= 1
        p.write_bytes(blob)
        self.run_hook(full=True)
        self.assertEqual(self.marker.read_text(), 'failed\n')
        # Verify-before-write: zero files written on corrupt gzip CRC!
        self.assertFalse((self.root / 'etc/config/file-000').exists())

    def test_account_or_sync_failure_still_blocks_confirmation(self):
        self.archive()
        self.run_hook(shim='sync() { return 1; }')
        self.assertEqual(self.marker.read_text(), 'failed\n')

    def test_no_archive_no_confirmation(self):
        self.run_hook(expected=1)
        self.assertFalse(self.marker.exists())

    def _build_legacy_lone_zero_archive(self) -> Path:
        """Reproduce a FerroOS 4.6.3-5.0.3 sysupgrade.tgz with a lone zero block before etc/config/*."""
        buf1 = io.BytesIO()
        with tarfile.open(fileobj=buf1, mode='w') as tf:
            ti = tarfile.TarInfo('etc/backup/user_world_packages.txt')
            ti.size = 0
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(b''))
        hdr_plus_lone_zero = buf1.getvalue()[:512] + (b'\x00' * 512)

        buf2 = io.BytesIO()
        with tarfile.open(fileobj=buf2, mode='w') as tf:
            for name, payload in (
                ('etc/config/network', b"config interface 'lan'\n\toption ipaddr '192.168.10.1'\n"),
                ('etc/config/wireless', b"config wifi-device 'radio0'\n"),
            ):
                ti = tarfile.TarInfo(name)
                ti.size = len(payload)
                ti.mode = 0o600
                tf.addfile(ti, io.BytesIO(payload))
        archive = self.root / 'sysupgrade.tgz'
        archive.write_bytes(gzip.compress(hdr_plus_lone_zero + buf2.getvalue()))
        return archive

    def test_tar_sh_exact_block_sizes_never_emit_lone_zero_block(self):
        # Invoke real tar.sh compat stub with size=0, 512, 1024 followed by real tar members.
        stage = self.root / 'stage'
        (stage / 'etc/config').mkdir(parents=True)
        (stage / 'etc/config/network').write_text("config interface 'lan'\n")
        (stage / 'etc/config/system').write_text("config system\n")

        cmd = (
            f'. "{TAR_SH}"\n'
            '{\n'
            '  tar_print_member "/etc/backup/user_world_packages.txt" "" 1700000000 || exit 11\n'
            '  tar_print_member "/etc/backup/block512.txt" "$(printf "%512s" "" | tr " " "A")" 1700000000 || exit 12\n'
            '  tar_print_member "/etc/backup/block1024.txt" "$(printf "%1024s" "" | tr " " "B")" 1700000000 || exit 13\n'
            f'  tar cf - -C "{stage}" etc/config/network etc/config/system || exit 14\n'
            '} | gzip > "$OUT"\n'
        )
        out = self.root / 'sysupgrade.tgz'
        proc = subprocess.run(['bash', '-c', cmd], env={**os.environ, 'OUT': str(out)},
                              capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        raw = gzip.decompress(out.read_bytes())
        self.assertNotEqual(raw[512:1024], b'\x00' * 512, 'size=0 emitted lone zero block')
        self.assertNotEqual(raw[1536:2048], b'\x00' * 512, 'size=512 emitted lone zero block')
        self.assertNotEqual(raw[3072:3584], b'\x00' * 512, 'size=1024 emitted lone zero block')

        # Extract via real 80_mount_root + real ferro-upgrade
        self.run_hook()
        self.assertEqual(self.marker.read_text(), 'ok\n')
        self.assertEqual((self.root / 'etc/config/network').read_text(), "config interface 'lan'\n")
        self.assertEqual((self.root / 'etc/config/system').read_text(), "config system\n")
        self.assertEqual((self.root / 'etc/backup/user_world_packages.txt').read_bytes(), b'')
        self.assertEqual((self.root / 'etc/backup/block512.txt').read_bytes(), b'A' * 512)
        self.assertEqual((self.root / 'etc/backup/block1024.txt').read_bytes(), b'B' * 1024)

    def test_legacy_lone_zero_block_archive_rescued_natively_by_ferro_upgrade(self):
        # Pure-Rust ferro-upgrade rescues legacy v4.6.3-v5.0.3 lone-zero-block archives
        # without requiring GNU tar --ignore-zeros.
        self._build_legacy_lone_zero_archive()
        self.run_hook(full=True)
        self.assertEqual(self.marker.read_text(), 'ok\n')
        self.assertIn('192.168.10.1', (self.root / 'etc/config/network').read_text())
        self.assertIn('radio0', (self.root / 'etc/config/wireless').read_text())


if __name__ == '__main__':
    unittest.main()
