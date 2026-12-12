# SPDX-License-Identifier: GPL-2.0-only
"""Run with python3 -B -m unittest discover -s tests/release -v."""
import hashlib
import gzip
import lzma
import shutil
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[2] / "tools/g100s-17n3"
VERIFY = runpy.run_path(str(TOOLS / "verify-dual-images.py"))
S, P = VERIFY["BOARDS"]


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def prepare(self, config):
        source = self.directory / "source.config"
        source.write_text(config)
        return subprocess.run([TOOLS / "prepare-dual-profile.sh", self.directory / "seed", source],
                              capture_output=True, text=True)

    def test_seed(self):
        config = 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="/opt/custom-go"\n'
        result = self.prepare(config)
        self.assertEqual(result.returncode, 0, result.stderr)
        seed = self.directory / "seed"
        lines = seed.read_text().splitlines()
        self.assertEqual([s for s in lines if s.startswith("CONFIG_TARGET_DEVICE_")],
                         [f"CONFIG_TARGET_DEVICE_zte_zx279133_DEVICE_{b}=y" for b in (S, P)])
        self.assertFalse(any(s.startswith("CONFIG_TARGET_zte_zx279133_DEVICE_") for s in lines))
        for item in (config.strip(), "CONFIG_TARGET_MULTI_PROFILE=y", "CONFIG_SIGNED_PACKAGES=y",
                     "CONFIG_USE_APK=y", "# CONFIG_BUILDBOT is not set",
                     "CONFIG_PACKAGE_kmod-zte-zx279201=y"):
            self.assertEqual(lines.count(item), 1)
        for path in (TOOLS.parents[1] / "configs").glob("g100*.defconfig"):
            for item in path.read_text().splitlines():
                if item.startswith("CONFIG_") and not item.startswith("CONFIG_TARGET_zte_zx279133_DEVICE_"):
                    self.assertIn(item, lines)
        self.assertNotEqual(self.prepare(config).returncode, 0)
        self.assertEqual(seed.read_text().splitlines(), lines)

    def test_no_go_or_unsigned(self):
        for config in ("", 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="/go"\n# CONFIG_SIGNED_PACKAGES is not set'):
            self.assertNotEqual(self.prepare(config).returncode, 0)
            self.assertFalse((self.directory / "seed").exists())

    def test_checksums(self):
        name = "kernel-7.3.8~abc-r1.apk"
        (self.directory / name).write_bytes(b"abc")
        line = f"{hashlib.sha256(b'abc').hexdigest()}  {name}\n"
        sums = self.directory / "SHA256SUMS.txt"
        sums.write_text(line)
        VERIFY["checksums"](self.directory, {name})
        for bad in ("", line*2, line.replace(name, "../outside"), "0"*64+line[64:]):
            sums.write_text(bad)
            with self.assertRaises(ValueError):
                VERIFY["checksums"](self.directory, {name})

    def test_layout(self):
        for board, env, kernel, size in ((S, 0x300000, 0x1c00000, 0x1d000000),
                                        (P, 0x280000, 0x1700000, 0xd500000)):
            nodes = {"": {"compatible": board.replace("_", ",").encode()+b"\0"}}
            for label, reg in (("kernel", (kernel, 0x1000000)), ("u-boot-env", (env, 0x80000)),
                               ("ubi", (kernel+0x1000000, size))):
                nodes[label] = {"label": label.encode()+b"\0", "reg": struct.pack(">II", *reg)}
            VERIFY["check_layout"](nodes, board, True)
            nodes["ubi"]["compatible"] = b"linux,ubi\0"
            VERIFY["check_layout"](nodes, board, False)
            with self.assertRaises(ValueError):
                VERIFY["check_layout"](nodes, board, True)
            with self.assertRaises(ValueError):
                VERIFY["check_layout"](nodes, S if board == P else P, False)
            nodes["kernel"]["reg"] = b"wrong"
            with self.assertRaises(ValueError):
                VERIFY["check_layout"](nodes, board, False)

    def test_debug_npu(self):
        VERIFY["check_npu"](b"parmtype=woe_tx_desc_mode:int\0")
        for name in (b"woe_txd_len", b"woe_desc_mode", b"woe_ring_regs"):
            with self.assertRaises(ValueError):
                VERIFY["check_npu"](b"parmtype="+name+b":uint\0")

    def companion_fixture(self, suffix="", compress=bytes):
        pkg = "kmod-zte-zx279201"
        version = "7.3.8-r1"
        kernel = "7.3.8~" + "a"*32 + "-r1"
        files = {}
        for path in (VERIFY["AUTOLOAD"], VERIFY["BOOT"]):
            files[path] = b"spi-zx279133-ssp\nzx279201\n"
        for name in ("spi-zx279133-ssp", "zx279201"):
            module = b"\x7fELF\0name=" + name.replace("-", "_").encode() + b"\0vermagic=7.3.8 SMP\0"
            files[f"lib/modules/7.3.8/{name}.ko{suffix}"] = compress(module)
        record = f"P:{pkg}\nV:{version}\nD:kernel={kernel}\n"
        for path in files:
            directory, name = path.rsplit("/", 1)
            record += f"F:{directory}\nR:{name}\n"
        files[f"lib/apk/packages/{pkg}.list"] = "".join("/"+p+"\n" for p in files).encode()
        files["lib/apk/db/installed"] = b"P:other\n\n" + record.encode()
        return files, {pkg: version, "kernel": kernel}

    def test_lan1_modules(self):
        formats = [("", bytes), (".gz", gzip.compress), (".xz", lzma.compress)]
        if shutil.which("zstd"):
            formats.append((".zst", lambda data: subprocess.check_output(["zstd", "-qc"], input=data)))
        for suffix, compress in formats:
            with self.subTest(suffix=suffix):
                files, packages = self.companion_fixture(suffix, compress)
                VERIFY["check_companion"](files.__getitem__, packages)

    def test_lan1_missing_or_invalid(self):
        files, packages = self.companion_fixture()
        for name in files:
            partial = dict(files)
            del partial[name]
            with self.subTest(missing=name), self.assertRaises(KeyError):
                VERIFY["check_companion"](partial.__getitem__, packages)
        for path, old, new in (
            (VERIFY["BOOT"], b"spi-zx279133-ssp\nzx279201", b"zx279201\nspi-zx279133-ssp"),
            (VERIFY["AUTOLOAD"], b"spi-zx279133-ssp\n", b""),
            ("lib/apk/db/installed", b"R:zx279201.ko", b"R:other.ko"),
            ("lib/apk/db/installed", b"kernel=7.3.8", b"kernel=7.3.7"),
            ("lib/apk/packages/kmod-zte-zx279201.list", b"spi-zx279133-ssp", b"other"),
            ("lib/modules/7.3.8/spi-zx279133-ssp.ko", b"name=spi_", b"name=other_"),
        ):
            changed = dict(files)
            changed[path] = changed[path].replace(old, new)
            with self.subTest(path=path, old=old), self.assertRaises(ValueError):
                VERIFY["check_companion"](changed.__getitem__, packages)

    def test_lan1_manifest(self):
        _, packages = self.companion_fixture()
        for name in ("kmod-mt7996e", "kmod-zte-npu", "kmod-zte-npu-pon", "kmod-npu-tun",
                     "luci-app-zte-pon", "luci-app-zte-sqm", "zte-pon-tools"):
            packages[name] = "1-r1"
        path = self.directory / "mock.manifest"
        path.write_text("".join(f"{n} - {v}\n" for n, v in packages.items()))
        self.assertEqual(VERIFY["manifest"](path), packages)
        path.write_text("\n".join(path.read_text().splitlines()[1:]))
        with self.assertRaisesRegex(ValueError, "Missing package kmod-zte-zx279201"):
            VERIFY["manifest"](path)

    def test_feed_key_mismatch(self):
        (self.directory / "public-key.pem").write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "Feed key mismatch"):
            VERIFY["check_feed"](self.directory, "apk", b"expected", {})

    def test_bad_signature_fails_before_index_read(self):
        (self.directory / "public-key.pem").write_bytes(b"expected")
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "apk")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                VERIFY["check_feed"](self.directory, "apk", b"expected", {})
            self.assertEqual(run.call_args.args[0][:3], ["apk", "verify", "--keys-dir"])


if __name__ == "__main__":
    unittest.main()
