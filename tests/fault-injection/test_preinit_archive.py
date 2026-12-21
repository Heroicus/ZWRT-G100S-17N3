"""Regression tests: real tar, an unsynchronised clock and a busy early console."""
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
PREINIT = ROOT / 'package/base-files/files/lib/preinit/80_mount_root'
GNU_TAR = next((path for name in ('gtar', 'tar')
                if (path := shutil.which(name)) and b'GNU tar' in
                subprocess.run([path, '--version'], capture_output=True).stdout), None)


class ArchiveRestore(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        for path in ('etc', 'tmp/sysinfo', 'proc', 'dev'):
            (self.root / path).mkdir(parents=True)
        for name in ('passwd', 'group', 'shadow'):
            (self.root / 'etc' / name).write_text('root:x:0:\n')
        (self.root / 'proc/cmdline').touch()
        self.marker = self.root / 'tmp/zwrt-config-restored'
        self.source = re.sub(r'/(?:etc|dev|proc|tmp)(?=/|\s)|/sysupgrade\.tgz',
                             lambda m: str(self.root) + m[0], PREINIT.read_text())
        self.source = self.source.replace('cd /\n', 'cd "$D"\n')
        # /dev/kmsg is an append-only character device, not a regular file.
        self.source = self.source.replace('>' + str(self.root / 'dev/kmsg'),
                                          '>>' + str(self.root / 'dev/kmsg'))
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
        if GNU_TAR:
            os.symlink(GNU_TAR, self.root / 'tar')
        cmd = (f'INITRAMFS=1\nD="{self.root}"\nPATH="$D:$PATH"\n' + self.source +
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

    @unittest.skipUnless(GNU_TAR, 'GNU tar needed for future-time warning behaviour')
    def test_future_times_full_stderr_keeps_contents_and_mtime(self):
        self.archive()
        self.run_hook(full=True)
        self.assertEqual(self.marker.read_text(), 'ok\n')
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
        self.assertTrue((self.root / 'etc/config/file-140').is_file())
        self.assertIn('sysupgrade.tar', (self.root / 'dev/kmsg').read_text())

    def test_payload_error_retains_private_diagnostic(self):
        self.archive(False)
        self.run_hook(shim='tar() { echo "read failed" >&2; return 2; }')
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

    def test_non_gnu_tar_keeps_short_options(self):
        self.archive()
        self.run_hook(shim='''tar() {
            case "$1" in
                --version) return 1 ;;
                xzf) command tar "$@" ;;
                *) return 2 ;;
            esac
        }''')
        self.assertEqual(self.marker.read_text(), 'ok\n')
        self.assertTrue((self.root / 'etc/config/file-140').is_file())

    def test_missing_scratch_file_preserves_real_failure(self):
        self.archive()
        self.run_hook(shim='mktemp() { return 1; }\ntar() { return 2; }')
        self.assertEqual(self.marker.read_text(), 'failed\n')

    def test_gzip_crc_failure_is_not_ignored(self):
        p = self.archive()
        blob = bytearray(p.read_bytes())
        blob[-8] ^= 1
        p.write_bytes(blob)
        self.run_hook(full=True)
        self.assertEqual(self.marker.read_text(), 'failed\n')
        self.assertFalse((self.root / 'etc/config/file-000').exists())

    def test_account_or_sync_failure_still_blocks_confirmation(self):
        self.archive()
        self.run_hook(shim='sync() { return 1; }')
        self.assertEqual(self.marker.read_text(), 'failed\n')

    def test_no_archive_no_confirmation(self):
        self.run_hook(expected=1)
        self.assertFalse(self.marker.exists())


if __name__ == '__main__':
    unittest.main()
