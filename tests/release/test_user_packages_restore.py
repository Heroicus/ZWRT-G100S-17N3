#!/usr/bin/env python3
"""Contracts for preserving overlay-installed packages across sysupgrade."""
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "package/base-files/files"
SYSUPGRADE = (BASE / "sbin/sysupgrade").read_text()
RESTORE = (BASE / "usr/sbin/restore-user-packages").read_text()
INIT = (BASE / "etc/init.d/restore-user-packages").read_text()


class UserPackageRestoreContract(unittest.TestCase):
    def test_sysupgrade_always_saves_installed_packages(self):
        # The package list must be in the config backup even without -k.
        marker = 'tar_print_member "$INSTALLED_PACKAGES"'
        self.assertIn(marker, SYSUPGRADE)
        before = SYSUPGRADE.split(marker, 1)[0]
        self.assertNotIn('if [ "$SAVE_INSTALLED_PKGS" -eq 1 ]; then', before,
                         "installed package list must not be gated on -k")

    def test_restore_only_overlay_packages(self):
        self.assertIn('$2 == "overlay"', RESTORE)
        self.assertIn("/etc/backup/installed_packages.txt", RESTORE)
        self.assertIn("/etc/backup/restore-user-packages.done", RESTORE)
        self.assertIn("apk add", RESTORE)
        self.assertIn("apk update", RESTORE)

    def test_restore_is_executable_and_starts_first_boot_after_upgrade(self):
        self.assertTrue(os.access(BASE / "usr/sbin/restore-user-packages", os.X_OK))
        self.assertTrue(os.access(BASE / "etc/init.d/restore-user-packages", os.X_OK))
        self.assertIn("START=99", INIT)
        self.assertIn("/etc/backup/installed_packages.txt", INIT)
        self.assertIn("restore-user-packages.done", INIT)
        self.assertIn("procd_set_param command /usr/sbin/restore-user-packages", INIT)

    def test_failed_restore_does_not_mark_done_and_will_retry(self):
        # A first-boot failure (WAN not up, repo unreachable) must stay retryable
        # without causing procd crash-loop respawns on clean exit 0.
        self.assertIn("will retry, .done not written", RESTORE)
        self.assertIn("exit 2", RESTORE)
        self.assertIn('rm -f "$DONE"', RESTORE)
        self.assertIn("max_attempts=3", RESTORE)
        self.assertNotIn("procd_set_param respawn", INIT)
        self.assertIn("user_world_packages.txt", SYSUPGRADE)
        self.assertIn("restore-user-packages\\.done", SYSUPGRADE)


if __name__ == "__main__":
    unittest.main()
