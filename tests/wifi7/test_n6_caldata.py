# SPDX-License-Identifier: GPL-2.0-only
"""Verify MT7993 per-board EEPROM requests, userspace extraction, and preinit staging."""
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOTPLUG = ROOT / "target/linux/zte/zx279133/base-files/etc/hotplug.d/firmware/11-mt76-caldata"
PREINIT = ROOT / "target/linux/zte/zx279133/base-files/lib/preinit/92_zte_mt76_caldata"
CALDATA = ROOT / "package/base-files/files/lib/functions/caldata.sh"
VERIFY = runpy.run_path(str(ROOT / "tools/g100s-17n3/verify-dual-images.py"))
THERMAL = runpy.run_path(str(ROOT / "tests/dataplane/test_thermal.py"))

REQ_17N3 = "mediatek/mt7996/g100s-17n3-eeprom.bin"
REQ_17N6 = "mediatek/mt7996/g100p-17n6-eeprom.bin"
BOARD_REQUESTS = {
    "zte,g100s-17n3": REQ_17N3,
    "zte,zxen-g100s-17n3": REQ_17N3,
    "zte,g100p-17n3-256m": REQ_17N3,
    "zte,g100p-17n6": REQ_17N6,
}


def make_paramtag(*tags: tuple[int, bytes]) -> bytes:
    body = bytearray(b"TAGH0201" + b"\x00" * 12)
    for tag, mac in tags:
        body += struct.pack("<HHH", tag, len(mac), len(mac)) + mac
    return bytes(body)


def patched_hotplug_source() -> str:
    lib = CALDATA.read_text()
    valid_and_patch = lib[lib.index("caldata_valid()"):lib.index("ath9k_patch_mac()")]
    code = re.sub(r"(?m)^\. /lib/.*$", "", HOTPLUG.read_text())
    code = re.sub(r"/(?:lib|tmp|sys|tagparam|proc)/", r".\g<0>", code)
    posix_helpers = r"""
data_2bin() {
    local hex="$1" byte oct
    while [ -n "$hex" ]; do
        byte="${hex%${hex#??}}"
        oct="$(printf '%03o' "0x$byte")"
        printf "\\$oct"
        hex="${hex#??}"
    done
}
"""
    return posix_helpers + valid_and_patch + "\n" + code


class Caldata(unittest.TestCase):
    def _run_hotplug(
        self,
        root: Path,
        board: str,
        firmware: str,
        *,
        extra_env: dict[str, str] | None = None,
        mount_shim: str | None = None,
    ) -> str:
        default_mount = """
mount() {
    echo "$*" >> ./mount.log
    if [ "$*" = "-t jffs2 -o ro wlan $mnt" ]; then
        [ -r ./caldata ] && cp ./caldata "$mnt/caldata"
        [ -r ./wlan_paramtag ] && cp ./wlan_paramtag "$mnt/paramtag"
        return 0
    fi
    if [ "$*" = "-t jffs2 -o ro parameter tags $mnt" ]; then
        [ -r ./ptag_paramtag ] && cp ./ptag_paramtag "$mnt/paramtag"
        return 0
    fi
    return 1
}
"""
        harness = f"""
board_name() {{ echo "$BOARD"; }}
find_mtd_part() {{ echo "$1"; }}
{mount_shim or default_mount}
umount() {{ :; }}
logger() {{ echo "$*"; }}
"""
        env = dict(
            os.environ,
            BOARD=board,
            FIRMWARE=firmware,
            DEVPATH="",
            ZTE_WLAN_CALDATA_BIN=str(root / "no-caldata-bin"),
            ZTE_CORE_BIN=str(root / "no-core-bin"),
        )
        if extra_env:
            env.update(extra_env)
        return subprocess.check_output(
            ["sh", "-c", harness + patched_hotplug_source()],
            cwd=root,
            env=env,
            text=True,
        )

    def test_readonly_file_prefix_magic_and_per_board_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for board, req in (
                ("zte,g100s-17n3", REQ_17N3),
                ("zte,zxen-g100s-17n3", REQ_17N3),
                ("zte,g100p-17n3-256m", REQ_17N3),
                ("zte,g100p-17n6", REQ_17N6),
                ("zte,g100p-17n6", REQ_17N3),
                ("zte,g100s-17n3", REQ_17N6),
                ("zte,unknown", REQ_17N3),
            ):
                dst = root / "lib/firmware" / req
                valid_pair = BOARD_REQUESTS.get(board) == req
                for prefix, size in ((b"\x93\x79", 8000), (b"\x93\x79", 7679), (b"\x00\x00", 7680)):
                    with self.subTest(board=board, req=req, size=size):
                        payload = prefix.ljust(size, b"X")
                        (root / "caldata").write_bytes(payload)
                        dst.unlink(missing_ok=True)
                        result = self._run_hotplug(root, board, req)
                        if not valid_pair:
                            self.assertEqual(result, "")
                            self.assertFalse(dst.exists())
                        elif size == 8000:
                            self.assertEqual(dst.read_bytes(), payload[:7680])
                            self.assertIn("loaded MT7993", result)
                        else:
                            self.assertFalse(dst.exists())
                            self.assertIn("falling back to ROM", result)

    def test_userspace_extractor_skips_wlan_jffs2_mount_and_patches_paramtag_macs(self):
        mac0 = bytes.fromhex("d8b2aa112233")
        mac1 = bytes.fromhex("d8b2aa112234")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = bytearray(b"\x93\x79" + b"\x55" * (7680 - 2))
            raw[0x04:0x0A] = bytes.fromhex("000c43000001")
            raw[0x0A:0x10] = bytes.fromhex("000c43000002")
            (root / "userspace.bin").write_bytes(raw)
            (root / "ptag_paramtag").write_bytes(make_paramtag((257, mac0), (258, mac1)))

            fake_core = root / "fake-zte-core"
            fake_core.write_text(
                "#!/bin/sh\n"
                '[ "$1" = "zte-wlan-caldata" ] && [ "$2" = "-e" ] || exit 1\n'
                'cp ./userspace.bin "$3"\n'
            )
            fake_core.chmod(0o755)

            result = self._run_hotplug(
                root,
                "zte,g100p-17n6",
                REQ_17N6,
                extra_env={"ZTE_CORE_BIN": str(fake_core)},
            )
            dst = root / "lib/firmware" / REQ_17N6
            data = dst.read_bytes()
            self.assertEqual(len(data), 7680)
            self.assertEqual(data[:2], b"\x93\x79")
            self.assertEqual(data[0x04:0x0A], mac0)
            self.assertEqual(data[0x0A:0x10], mac1)
            self.assertIn("userspace", result)

            mounts = (root / "mount.log").read_text().splitlines()
            self.assertFalse(any(" wlan " in m for m in mounts), f"Unexpected wlan mount: {mounts}")
            self.assertTrue(any("parameter tags" in m for m in mounts), mounts)

    def test_userspace_failure_falls_back_to_wlan_jffs2_mount(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = (b"\x93\x79" + b"Z" * 7998)
            (root / "caldata").write_bytes(payload)

            bad_core = root / "bad-zte-core"
            bad_core.write_text("#!/bin/sh\nexit 1\n")
            bad_core.chmod(0o755)

            result = self._run_hotplug(
                root,
                "zte,g100p-17n6",
                REQ_17N6,
                extra_env={"ZTE_CORE_BIN": str(bad_core)},
            )
            dst = root / "lib/firmware" / REQ_17N6
            self.assertEqual(dst.read_bytes(), payload[:7680])
            self.assertIn("loaded MT7993 factory caldata from mtd:wlan", result)
            self.assertNotIn("userspace", result)
            mounts = (root / "mount.log").read_text().splitlines()
            self.assertTrue(any(" wlan " in m for m in mounts), mounts)

    def test_alternate_5g_batch_and_primary_precedence(self):
        base, band0, primary, alt = (bytes([2, 1, 2, 3, 4, n]) for n in (0, 1, 2, 4))
        for tags, expected in (
            ([(260, alt)], alt),
            ([(260, alt), (258, primary)], primary),
            ([(258, primary), (260, alt)], primary),
            ([(260, b"\x01" * 6)], b"Z" * 6),
            ([(260, bytes.fromhex("000c43000001"))], b"Z" * 6),
        ):
            with self.subTest(tags=tags), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "caldata").write_bytes(b"\x93\x79" + b"Z" * 7678)
                (root / "wlan_paramtag").write_bytes(make_paramtag((256, base), (257, band0), *tags))
                self._run_hotplug(root, "zte,g100s-17n3", REQ_17N3)
                out = (root / "lib/firmware" / REQ_17N3).read_bytes()
                self.assertEqual(out[4:16], band0 + expected)

    def test_short_legacy_caldata_bin_falls_through_to_zte_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            short_4k = b"\x93\x79" + b"\x11" * (4096 - 2)
            full_7680 = b"\x93\x79" + b"\x22" * (7680 - 2)
            (root / "short.bin").write_bytes(short_4k)
            (root / "full.bin").write_bytes(full_7680)

            legacy_bin = root / "legacy-caldata"
            legacy_bin.write_text("#!/bin/sh\ncp ./short.bin \"$2\"\n")
            legacy_bin.chmod(0o755)

            fake_core = root / "fake-zte-core"
            fake_core.write_text(
                "#!/bin/sh\n"
                '[ "$1" = "zte-wlan-caldata" ] && [ "$2" = "-e" ] || exit 1\n'
                'cp ./full.bin "$3"\n'
            )
            fake_core.chmod(0o755)

            result = self._run_hotplug(
                root,
                "zte,g100p-17n6",
                REQ_17N6,
                extra_env={
                    "ZTE_WLAN_CALDATA_BIN": str(legacy_bin),
                    "ZTE_CORE_BIN": str(fake_core),
                },
                mount_shim="""
wc() { echo wc >> counts; command wc "$@"; }
hexdump() { echo hexdump >> counts; command hexdump "$@"; }
dirname() { echo dirname >> counts; command dirname "$@"; }
mount() { echo "$*" >> mount.log; return 1; }
""",
            )
            # One length check per extractor; only the full image needs magic + MAC reads.
            self.assertEqual((root / "counts").read_text().splitlines(), ["wc", "wc", "hexdump", "hexdump"])
            dst = root / "lib/firmware" / REQ_17N6
            self.assertEqual(dst.read_bytes(), full_7680)
            self.assertIn("userspace", result)
            mounts = (root / "mount.log").read_text().splitlines() if (root / "mount.log").exists() else []
            self.assertFalse(any(" wlan " in m for m in mounts), mounts)

    def test_valid_cache_fast_path_and_corrupt_cache_self_heal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dst = root / "lib/firmware" / REQ_17N6
            dst.parent.mkdir(parents=True)
            valid = b"\x93\x79" + b"A" * 7678
            dst.write_bytes(valid)

            # Valid cached file exits immediately without touching MTD or JFFS2.
            result = self._run_hotplug(root, "zte,g100p-17n6", REQ_17N6)
            self.assertEqual(result, "")
            self.assertFalse((root / "mount.log").exists())
            self.assertEqual(dst.read_bytes(), valid)

            # Truncated/corrupt cached file is repaired cleanly.
            dst.write_bytes(b"\x93\x79short")
            fresh = b"\x93\x79" + b"B" * 7998
            (root / "caldata").write_bytes(fresh)
            result = self._run_hotplug(root, "zte,g100p-17n6", REQ_17N6)
            self.assertIn("loaded MT7993", result)
            self.assertEqual(dst.read_bytes(), fresh[:7680])

    def test_preinit_stages_eeprom_and_respects_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tmp/sysinfo").mkdir(parents=True)
            (root / "etc/hotplug.d/firmware").mkdir(parents=True)
            (root / "lib/firmware/mediatek/mt7996").mkdir(parents=True)
            (root / "proc/device-tree/chosen").mkdir(parents=True)

            hotplug_stub = root / "etc/hotplug.d/firmware/11-mt76-caldata"
            hotplug_stub.write_text(
                '#!/bin/sh\n'
                'echo "$FIRMWARE|$DEVPATH" >> ./preinit_calls.log\n'
                'printf "\\223\\171" > "./lib/firmware/$FIRMWARE"\n'
                'dd if=/dev/zero bs=1 count=7678 >> "./lib/firmware/$FIRMWARE" 2>/dev/null\n'
            )

            preinit_code = PREINIT.read_text()
            preinit_code = re.sub(r"/(?:etc|lib|tmp|proc)/", r".\g<0>", preinit_code)
            runner = 'boot_hook_add() { [ "$1" = preinit_main ] && "$2"; }\n' + preinit_code

            for board, expected_fw in (
                ("zte,g100p-17n6", REQ_17N6),
                ("zte,g100s-17n3", REQ_17N3),
                ("zte,g100p-17n3-256m", REQ_17N3),
            ):
                with self.subTest(board=board):
                    log = root / "preinit_calls.log"
                    log.unlink(missing_ok=True)
                    dst = root / "lib/firmware" / expected_fw
                    dst.unlink(missing_ok=True)
                    (root / "tmp/sysinfo/board_name").write_text(board + "\n")

                    subprocess.run(["sh", "-c", runner], cwd=root, check=True)
                    self.assertEqual(log.read_text().splitlines(), [f"{expected_fw}|"])
                    self.assertEqual(dst.stat().st_size, 7680)

                    # Second run hits valid cached file and skips hotplug completely.
                    subprocess.run(["sh", "-c", runner], cwd=root, check=True)
                    self.assertEqual(log.read_text().splitlines(), [f"{expected_fw}|"])

            # Failsafe, initramfs, initrd-start, and unknown board must all skip.
            log = root / "preinit_calls.log"
            (root / "tmp/sysinfo/board_name").write_text("zte,g100p-17n6\n")
            (root / "lib/firmware" / REQ_17N6).unlink(missing_ok=True)

            for name, env_patch, touch_initrd in (
                ("failsafe", {"FAILSAFE": "true"}, False),
                ("initramfs", {"INITRAMFS": "1"}, False),
                ("initrd_dt", {}, True),
                ("unknown_board", {}, False),
            ):
                with self.subTest(guard=name):
                    log.unlink(missing_ok=True)
                    initrd = root / "proc/device-tree/chosen/linux,initrd-start"
                    initrd.unlink(missing_ok=True)
                    if touch_initrd:
                        initrd.write_bytes(b"\x00\x00\x00\x00")
                    if name == "unknown_board":
                        (root / "tmp/sysinfo/board_name").write_text("zte,other\n")
                    else:
                        (root / "tmp/sysinfo/board_name").write_text("zte,g100p-17n6\n")
                    env = dict(os.environ, **env_patch)
                    subprocess.run(["sh", "-c", runner], cwd=root, env=env, check=True)
                    self.assertFalse(log.exists())

    @unittest.skipUnless(shutil.which("clang") and shutil.which("dtc"), "Requires clang and dtc")
    def test_compiled_dtbs_request_board_specific_eeprom(self):
        with tempfile.TemporaryDirectory() as tmp:
            include = THERMAL["bindings"](Path(tmp))
            for board, expected in (
                ("zte_g100s-17n3", b"mediatek/mt7996/g100s-17n3-eeprom.bin\0"),
                ("zte_g100p-17n3-256m", b"mediatek/mt7996/g100s-17n3-eeprom.bin\0"),
                ("zte_g100p-17n6", b"mediatek/mt7996/g100p-17n6-eeprom.bin\0"),
            ):
                for transit in (False, True):
                    stem = "zx279133-" + board.replace("_", "-") + ("-migrate" if transit else "")
                    with self.subTest(profile=stem):
                        src = subprocess.check_output(
                            [
                                "clang", "-E", "-x", "assembler-with-cpp",
                                "-nostdinc", "-undef", "-P", "-D__DTS__",
                                "-I", include, THERMAL["DTS"] / (stem + ".dts"),
                            ]
                        )
                        dtb = subprocess.check_output(
                            ["dtc", "-q", "-I", "dts", "-O", "dtb", "-"], input=src
                        )
                        nodes = VERIFY["tree"](dtb)
                        if board in VERIFY["BOARDS"]:
                            VERIFY["check_dtb"](nodes, board, transit)
                        else:
                            VERIFY["check_datapath"](nodes)
                            VERIFY["check_cpufreq_dt"](nodes)
                            VERIFY["check_thermal"](nodes)
                        eeprom = [
                            v["mediatek,eeprom-file"]
                            for v in nodes.values()
                            if "mediatek,eeprom-file" in v
                        ]
                        self.assertEqual(eeprom, [expected])


if __name__ == "__main__":
    unittest.main()
