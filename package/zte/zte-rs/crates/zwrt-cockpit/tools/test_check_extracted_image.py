# SPDX-License-Identifier: GPL-2.0-only
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import stage_static_cockpit as stage


def elf(payload: bytes, machine: int = 183) -> bytes:
    """A host fixture for exercising ELF inspection; never executed."""
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 3, machine, 1)
    struct.pack_into("<Q", header, 32, len(header))
    struct.pack_into("<HHH", header, 52, 64, 56, 1)
    phdr = struct.pack("<IIQQQQQQ", 1, 4, 120, 0, 0, len(payload), len(payload), 1)
    return bytes(header) + phdr + payload


class ExtractedImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = Path(stage.__file__)
        cls.repo = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
        cls.pin = stage.git(cls.repo, "rev-parse", "HEAD").decode().strip()
        cls.files = stage.build(cls.repo, cls.pin)
        manifest = cls.files["asset-manifest.json"]
        cls.marker = manifest.split(b'  "evidence_level": ', 1)[0]
        cls.etags = [row["etag"].encode() for row in json.loads(manifest)["assets"]]
        cls.payload = b"\0".join([cls.marker, *cls.etags, b""])

    def setUp(self):
        tmp = TemporaryDirectory(prefix="ferro-rootfs-fixture-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for name, raw in self.files.items():
            if name != "ferro-static-assets.h":
                self.create(f"usr/share/ferro-cockpit/{name}", raw)
        self.binary = self.create("usr/sbin/uhttpd", elf(self.payload), executable=True)
        self.init = self.create("etc/init.d/uhttpd", b"#!/bin/sh\n", executable=True)

    def create(self, name, contents, *, executable=False):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(contents)
        if executable:
            file.chmod(file.stat().st_mode | stat.S_IXUSR)
        return file

    def check(self):
        stage.check_extracted_image(self.root, self.files)

    def test_entry_point_reports_evidence_scope(self):
        cmd = [sys.executable, "-B", str(self.tool), "--repository", str(self.repo),
               "--source-commit", self.pin, "--check-extracted-image", str(self.root)]
        result = subprocess.run(cmd, check=True, capture_output=True, text=True)
        self.assertIn("startup, HTTPS and authentication not measured", result.stdout)

    def test_unmodified_legacy_binary_without_markers_is_rejected(self):
        self.binary.write_bytes(elf(b"old LuCI carrier\0"))
        with self.assertRaisesRegex(ValueError, "lacks the pinned Cockpit carrier markers"):
            self.check()

    def test_marker_outside_loadable_region_is_rejected(self):
        self.binary.write_bytes(elf(b"old LuCI carrier\0") + self.payload)
        with self.assertRaisesRegex(ValueError, "lacks the pinned Cockpit carrier markers"):
            self.check()

    def test_foreign_architecture_is_rejected(self):
        self.binary.write_bytes(elf(self.payload, machine=62))
        with self.assertRaisesRegex(ValueError, "not an AArch64 executable"):
            self.check()

    def test_old_carrier_with_current_prefix_but_stale_etag_is_rejected(self):
        self.binary.write_bytes(elf(b"\0".join([self.marker, *self.etags[:-1], b""])))
        with self.assertRaisesRegex(ValueError, "lacks the pinned Cockpit carrier markers"):
            self.check()

    def test_changed_static_bytes_are_rejected(self):
        name = next(k for k in self.files if k.endswith("/index.html"))
        asset = self.root / "usr/share/ferro-cockpit" / name
        original = asset.read_bytes()
        asset.write_bytes(b"X" + original[1:])
        with self.assertRaisesRegex(ValueError, "differs from pinned candidate"):
            self.check()

    def test_unshipped_or_inactive_init_artifact_is_rejected(self):
        self.init.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "invalid extracted image file: etc/init.d/uhttpd"):
            self.check()

    def test_binary_symlink_is_rejected(self):
        elsewhere = self.binary.with_name("elsewhere")
        self.binary.rename(elsewhere)
        self.binary.symlink_to(elsewhere.name)
        with self.assertRaisesRegex(ValueError, "invalid extracted image file: usr/sbin/uhttpd"):
            self.check()


if __name__ == "__main__":
    unittest.main()
