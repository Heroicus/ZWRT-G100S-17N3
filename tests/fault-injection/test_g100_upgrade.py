"""Execute the actual upgrade shell against files, never MTDs or host services."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

try:
    from nacl.signing import SigningKey
except ImportError:
    # Synthetic fixtures only. The real release signer still requires PyNaCl.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    SigningKey = None

ROOT = Path(__file__).resolve().parents[2]
ZTE = ROOT / "target/linux/zte"
UPGRADE = ZTE / "zx279133/base-files/lib/upgrade"
BASE = ROOT / "package/base-files/files"
BOOT = "31b52795-1927-4f33-9951-1785200d44dd"
TX = "bbf9d57c-fc81-4a00-9c11-059d80b4af3a"

# Replace unavailable target commands only; signature verification is real
# Ed25519 here. The separate release suite tests usign wire interoperability.
HELPERS = r'''
import json, sys
from pathlib import Path
def arg(flag):
    return Path(sys.argv[sys.argv.index(flag) + 1])
if sys.argv[0].endswith("usign"):
    key, sig = arg("-p").read_bytes(), arg("-x").read_bytes()
    if len(key) != 32:
        import base64
        key, sig = (base64.b64decode(v.splitlines()[1], validate=True) for v in (key, sig))
        if key[:2] != b"Ed" or key[:10] != sig[:10]:
            raise ValueError("invalid signature identity")
        key, sig = key[10:], sig[10:]
    msg = arg("-m").read_bytes()
    try:
        from nacl.signing import VerifyKey
    except ImportError:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(key).verify(sig, msg)
    else:
        VerifyKey(key).verify(msg, sig)
else:
    key = str(arg("-e"))[2:].split("[")[0]
    val = json.loads(arg("-i").read_text())[key]
    for v in val if isinstance(val, list) else [val]:
        print(json.dumps(v) if isinstance(v, bool) else v)
'''

EMU = r'''
v() { printf '%s\n' "$*" >&2; }
zte_board_name() { echo "$BOARD"; }
find_mtd_index() { case "$1" in kernel) echo 7;; ubi) echo 8;; esac; }
fwtool() { cp "$D/meta" "$3"; }
event() { echo "$1" >>"$D/events"; [ "$FAIL" != "$1" ]; }
sync() { :; }
zte_find_ubi() { [ "$FAIL" != attach ] && echo ubi0; }
zte_find_ubi_vol() { case "$2" in rootfs) echo ubi0_0;; rootfs_data) echo ubi0_1;; esac; }
ubiattach() { event attach; }
ubiblock() { event block; }
ubiformat() { event FORBIDDEN; return 1; }
ubirmvol() { event "remove-$3"; }
ubimkvol() { event "create-$3"; }
ubiupdatevol() {
    event root-write || return 1
    cp "$2" "$1"
    case "$FAIL" in root-short) printf x >"$1";; root-corrupt) printf broken-root >"$1";; esac
}
mount() {
    event mount || return 1
    if [ "$FAIL" = backup-read ] && [ "$3" = -o ]; then printf changed >"$work/data/sysupgrade.tgz"; fi
    return 0
}
umount() { event umount; }
flash_erase() { event erase; }
nandwrite() { event kernel-write && cp "$3" "$2"; }
nanddump() {
    cp "$7" "$6" || return 1
    [ "$FAIL" != kernel-corrupt ] || printf corrupted >"$6"
    event dump
}
g100_lan_ip() { echo 192.168.1.9; }
nft() { cat >"$D/rules"; event firewall; }
dropbear() { echo "$*" >"$D/dropbear"; event ssh; }
'''

class Upgrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        for path in ("tmp/zte-ota", "dev", "proc/sys/kernel/random", "etc/dropbear",
                     "bin", "rom/usr/share/zte-ota/keys"):
            (self.d / path).mkdir(parents=True)
        for name in ("mtd7", "mtd8", "ubi0", "ubi0_0", "ubi0_1"):
            (self.d / "dev" / name).touch()
        for name in ("jsonfilter", "usign"):
            p = self.d / "bin" / name
            p.write_text(f"#!{sys.executable}\n" + HELPERS)
            p.chmod(0o700)
        self.put("proc/sys/kernel/random/boot_id", BOOT)
        self.put("proc/mounts", "tmpfs / tmpfs rw 0 0\n")
        self.put("etc/zwrt-recovery-lan", "192.168.1.9 2222 0\n")
        self.put("etc/dropbear/authorized_keys", "fixture-key\n")
        self.put("etc/dropbear/dropbear_ed25519_host_key", "fixture-only\n")
        self.put("etc/shadow", "root::0:0:99999:7:::\n")
        self.put("events", "")
        self.key = SigningKey.generate() if SigningKey else Ed25519PrivateKey.generate()
        self.pub = self.d / "rom/usr/share/zte-ota/keys/release-current.pub"
        self.pub.write_bytes(bytes(self.key.verify_key) if SigningKey else self.key.public_key().public_bytes_raw())
        self.board = "zte,g100p-17n3-256m"
        self.image = self.d / "tmp/zte-ota/firmware.bin"
        self.marker = self.d / "tmp/zwrt-upgrade-recovery"
        files = [ZTE / "base-files/lib/upgrade/platform.sh",
                 UPGRADE / "zte-g100-image.sh", UPGRADE / "zte-g100-upgrade.sh"]
        shell = "\n".join(x.read_text() for x in files)
        # Redirect absolute paths before evaluating any code. Character devices
        # are represented by regular files. No hooks execute on the host.
        shell = re.sub(r"/(?:tmp|rom|proc|sys|etc|dev)/", lambda m: str(self.d) + m[0], shell)
        shell = shell.replace(str(self.d) + "/dev/null", "/dev/null")
        shell = shell.replace("/usr/bin/usign", str(self.d / "bin/usign"))
        shell = shell.replace("[ -c ", "[ -f ")
        self.shell = shell + "\n" + EMU
        self.layout()

    def put(self, name, value):
        p = self.d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(str(value))

    def layout(self):
        small = self.board == "zte,g100p-17n3-256m"
        self.compat = "1.0" if small else "2.0"
        for num, size, offset in ((7, 16777216, 0x1700000 if small else 0x1C00000),
                                  (8, 0xD500000 if small else 0x1D000000, 0x2700000 if small else 0x2C00000)):
            for field, val in {"flags": "0x400", "size": size, "offset": offset,
                               "erasesize": 131072 if small else 262144,
                               "writesize": 2048 if small else 4096, "bad_blocks": 0}.items():
                self.put(f"sys/class/mtd/mtd{num}/{field}", val)
        for k, val in {"ubi0/ro_mode": 0, "ubi0/eraseblock_size": 126976, "ubi0/avail_eraseblocks": 0,
                       "ubi0_0/reserved_ebs": 220, "ubi0_1/reserved_ebs": 1300}.items():
            self.put(f"sys/class/ubi/{k}", val)
        devices = "supported_devices" if small else "new_supported_devices"
        self.put("meta", json.dumps({"compat_version": self.compat, devices: [self.board]}))

    def make(self, signed=True, fault="", keep=False):
        prefix = "sysupgrade-" + self.board.replace(",", "_") + "/"
        kernel = b"\xd0\x0d\xfe\xedkernel"
        root = b"hsqsrootfs"
        desc = dict(schema="zwrt-release/v1", board=self.board, compat_version=self.compat,
                    version="2.0.1", build_id="a"*40, release_sequence=201,
                    kernel_size=len(kernel), kernel_sha256=hashlib.sha256(kernel).hexdigest(),
                    root_size=len(root), root_sha256=hashlib.sha256(root).hexdigest())
        if fault == "board":
            desc["board"] = "zte,g100s-17n3"
        raw = json.dumps(desc).encode()
        control = self.board.replace(",", "_") if fault != "control" else "zte_g100s-17n3"
        entries = {"kernel": kernel, "root": root, "CONTROL": f"BOARD={control}\n".encode()}
        if signed:
            entries["ZWRT.release"] = raw
            entries["ZWRT.release.sig"] = self.key.sign(raw).signature if SigningKey else self.key.sign(raw)
        if fault == "sig":
            entries["ZWRT.release.sig"] = b""
        elif fault == "bad-signature":
            entries["ZWRT.release.sig"] = bytes(64)
        elif fault == "missing":
            del entries["root"]
        elif fault == "tamper":
            entries["root"] += b"X"
        elif fault == "magic":
            entries["kernel"] = b"not-fit"
        elif fault == "oversize":
            entries["kernel"] = kernel.ljust(15728641, b"\0")
        with tarfile.open(self.image, "w") as out:
            for name, body in entries.items():
                info = tarfile.TarInfo(prefix + name)
                info.size = len(body)
                out.addfile(info, io.BytesIO(body))
                if fault == "duplicate" and name == "root":
                    out.addfile(info, io.BytesIO(body))
        if fault == "broken":
            self.image.write_bytes(self.image.read_bytes()[:600])
        shutil.copyfile(self.image, self.d / "tmp/local.bin")
        self.plan = dict(transaction_id=TX, boot_id_before=BOOT, target_version="2.0.1",
                         target_build_id="a"*40, release_sequence=201, keep_config=keep,
                         board=self.board, compat_version=self.compat,
                         image_sha256=hashlib.sha256(self.image.read_bytes()).hexdigest())
        self.put("tmp/zte-ota/handoff.json", json.dumps(self.plan))
        if keep:
            with tarfile.open(self.d / "tmp/sysupgrade.tgz", "w:gz") as out:
                out.addfile(tarfile.TarInfo("etc/config/network"))

    def invoke(self, cmd='platform_check_image "$IMG"', *, fault="", online=False,
               keep=False, force=False, expected=0):
        self.put("events", "")
        env = dict(os.environ, D=str(self.d), BOARD=self.board, FAIL=fault,
                   PATH=str(self.d / "bin") + os.pathsep + os.environ["PATH"],
                   UPGRADE_OPT_ZWRT_ALLOW_UNSIGNED=str(int(force)),
                   UPGRADE_BACKUP=str(self.d / "tmp/sysupgrade.tgz") if keep else "",
                   IMG=str(self.image if online else self.d / "tmp/local.bin"))
        proc = subprocess.run(["sh", "-c", self.shell + "\n" + cmd], env=env,
                              capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, expected, proc.stderr + proc.stdout)
        return (self.d / "events").read_text().splitlines()

    def test_unsigned_forceable_locally_only(self):
        self.make(False)
        self.invoke(expected=1)
        self.invoke(online=True, force=True, expected=74)
        self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', expected=1), [])
        self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', force=True, online=True, expected=74), [])
        self.assertIn("dump", self.invoke('platform_do_upgrade "$IMG"', force=True))

    def test_online_handoff_flag_never_uses_manual_override(self):
        self.make(False)
        opt = 'IMAGE="$IMG"; FORCE=1; json_add_boolean() { event "$1"; }; platform_upgrade_options'
        self.assertEqual(self.invoke(opt, online=True), ["zwrt_online"])
        self.assertEqual(self.invoke(opt, online=False), ["zwrt_allow_unsigned"])
        self.assertEqual(self.invoke('UPGRADE_OPT_ZWRT_ONLINE=1; platform_do_upgrade "$IMG"',
                                     force=True, expected=74), [])
        self.make()
        self.assertEqual(self.invoke('UPGRADE_OPT_ZWRT_ONLINE=1; platform_do_upgrade "$IMG"',
                                     force=True, expected=74), [])

    def test_hard_reject_including_forced(self):
        for fail in ("magic", "broken", "duplicate", "missing", "oversize", "sig", "bad-signature", "tamper", "board"):
            with self.subTest(fail=fail):
                self.make(fail not in {"magic", "broken", "duplicate", "missing", "oversize"}, fail)
                self.invoke(force=True, expected=74)

    @unittest.skipIf(SigningKey is None and not os.environ.get("CI"), "Release signer requires PyNaCl")
    def test_real_release_signer_to_all_platforms(self):
        fixtures = runpy.run_path(str(ROOT / "tests/ota/test_ota_signing.py"))
        secret = self.d / "ephemeral-seed"
        secret.write_bytes(bytes(self.key))
        self.pub.write_bytes(fixtures["wire"](b"Ed" + os.urandom(8) + bytes(self.key.verify_key)))
        for board in ("zte,g100p-17n3-256m", "zte,g100s-17n3", "zte,g100p-17n6"):
            self.board = board
            self.layout()
            unsigned = self.d / "unsigned.bin"
            unsigned.write_bytes(fixtures["image"](board))
            ota = fixtures["OTA"]
            asset = self.d / (ota["ASSET_STEMS"][board] + ".bin")
            ota["sign_image"](unsigned, asset, self.pub.read_bytes(), secret,
                              "pynacl", "2.3.0", "a" * 40, 230)
            asset.replace(self.image)  # The client always downloads to firmware.bin.
            self.invoke(online=True)
            self.image.write_bytes(self.image.read_bytes().replace(b"K" * 50, b"x" * 50, 1))
            self.invoke(online=True, force=True, expected=74)

    def test_readonly_256m_never_passes_preflight(self):
        for board in ("zte,g100p-17n3-256m", "zte,g100s-17n3"):
            with self.subTest(board=board):
                self.board = board
                self.layout()
                self.make()
                for n in (7, 8):
                    self.layout()
                    self.put(f"sys/class/mtd/mtd{n}/flags", "0x800")
                    self.invoke(online=True, force=True, expected=74)
                    self.invoke(expected=74)
                self.layout()
                self.invoke(online=True)

    @unittest.skipIf(SigningKey is None and not os.environ.get("CI"), "Release signer requires PyNaCl")
    def test_repack_256m_ota_bridge_roundtrip(self):
        fixtures = runpy.run_path(str(ROOT / "tests/ota/test_ota_signing.py"))
        ota = fixtures["OTA"]
        secret = self.d / "ephemeral-seed"
        secret.write_bytes(bytes(self.key))
        pub_bytes = fixtures["wire"](b"Ed" + os.urandom(8) + bytes(self.key.verify_key))
        self.pub.write_bytes(pub_bytes)
        raw_17n3 = self.d / "raw-17n3.bin"
        raw_17n3.write_bytes(fixtures["image"]("zte,g100s-17n3"))
        unified = self.d / "FerroOS-G100-17N3-5.0.10.bin"
        bridge = self.d / "FerroOS-G100-17N3-5.0.10-256M-ota-bridge.bin"
        ota["sign_image"](raw_17n3, unified, pub_bytes, secret, "pynacl", "5.0.10", "a" * 40, 510)
        u_desc = ota["verify_image"](unified, pub_bytes)
        b_desc = ota["repack_256m_ota_bridge"](
            unified, bridge, pub_bytes, secret, "pynacl", "5.0.10", "a" * 40, 510
        )
        self.assertEqual(b_desc["board"], "zte,g100p-17n3-256m")
        self.assertEqual(b_desc["compat_version"], "1.0")
        for field in ("kernel_size", "kernel_sha256", "root_size", "root_sha256"):
            self.assertEqual(b_desc[field], u_desc[field])
        # Legacy 256M device accepts the bridge via online signature check.
        self.board = "zte,g100p-17n3-256m"
        self.layout()
        shutil.copyfile(bridge, self.image)
        self.invoke(online=True)

    def test_layout_and_rom_key(self):
        self.make()
        self.invoke(online=True)
        self.put("sys/class/mtd/mtd8/offset", 0)
        self.invoke(expected=74)
        self.board = "zte,g100s-17n3"
        self.layout()
        self.make()
        self.invoke()
        self.pub.unlink()
        self.invoke(expected=74)

    def test_cross_board_never_forceable_even_with_same_layout(self):
        boards = ("zte,g100p-17n3-256m", "zte,g100s-17n3", "zte,g100p-17n6")
        for source in boards:
            self.board = source
            self.layout()
            self.make(signed=False)
            meta = (self.d / "meta").read_bytes()
            for target in boards:
                if target == source:
                    continue
                with self.subTest(source=source, target=target):
                    self.board = target
                    self.layout()
                    # Neither a relabelled fwtool header nor the original tar is acceptable.
                    for raw in ((self.d / "meta").read_bytes(), meta):
                        (self.d / "meta").write_bytes(raw)
                        self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', force=True, expected=74), [])
                    self.assertFalse(self.marker.exists())

    def test_n6_signed_metadata_bad_blocks_and_failure_hold(self):
        self.board = "zte,g100p-17n6"
        self.layout()
        self.make()
        self.invoke(online=True)
        self.put("meta", json.dumps({"compat_version": "2.0",
                 "new_supported_devices": [self.board, "zte,g100s-17n3"]}))
        self.invoke(expected=74)
        self.layout()
        for mismatch in ("board", "control"):
            self.make(fault=mismatch)
            self.invoke(force=True, expected=74)
        self.make()
        self.put("proc/device-tree/compatible", "zte,g100s-17n3\0zte,zx279133\0")
        self.invoke(force=True, expected=74)
        self.put("proc/device-tree/compatible", self.board + "\0zte,zx279133\0")
        cmd = 'platform_do_upgrade "$IMG"'
        for path, value, rc in (("mtd7/bad_blocks", "5", 1), ("mtd7/bad_blocks", "", 1),
                                ("mtd8/erasesize", "131072", 74), ("mtd7/writesize", "2048", 1)):
            self.layout()
            self.put("sys/class/mtd/" + path, value)
            self.assertEqual(self.invoke(cmd, online=True, expected=rc), [])
            self.assertFalse(self.marker.exists())
        self.layout()
        self.put("sys/class/mtd/mtd7/bad_blocks", 4)
        self.assertEqual(self.invoke(cmd, online=True)[-1], "dump")
        # Dynamic SPI-NAND geometries: 128K/2K (max_bad=8) and 512K/4K (max_bad=2)
        for peb, page, max_bad in ((131072, 2048, 8), (524288, 4096, 2)):
            self.layout()
            for num in (7, 8):
                self.put(f"sys/class/mtd/mtd{num}/erasesize", peb)
                self.put(f"sys/class/mtd/mtd{num}/writesize", page)
            self.put("sys/class/mtd/mtd7/bad_blocks", max_bad)
            self.assertEqual(self.invoke(cmd, online=True)[-1], "dump")
            self.put("sys/class/mtd/mtd7/bad_blocks", max_bad + 1)
            self.assertEqual(self.invoke(cmd, online=True, expected=1), [])
            self.assertFalse(self.marker.exists())
        self.layout()
        self.put("sys/class/mtd/mtd7/bad_blocks", 4)
        events = self.invoke(cmd, online=True, fault="kernel-corrupt", expected=1)
        self.assertEqual(events[-2:], ["firewall", "ssh"])
        self.assertEqual(self.marker.read_text(), "g100-writing-v1\n")

    def test_plan_mismatch_and_attach_fail_before_writes(self):
        cmd = 'platform_do_upgrade "$IMG"'
        for key, value in (("target_version", "2.0.2"),
                           ("board", "zte,g100s-17n3"),
                           ("compat_version", "2.0")):
            with self.subTest(key=key):
                self.make()
                tampered = dict(self.plan, **{key: value})
                self.put("tmp/zte-ota/handoff.json", json.dumps(tampered))
                self.assertEqual(self.invoke(cmd, online=True, expected=74), [])
        self.make()
        self.assertEqual(self.invoke(cmd, online=True, fault="attach", expected=1), ["attach"])
        self.assertFalse(self.marker.exists())

    def test_mounted_overlay_or_unpivoted_root_abort_before_removal(self):
        self.make(False)
        for mounts in ("root / overlay rw 0 0", "tmpfs / tmpfs rw 0 0\nubi0:rootfs_data /overlay ubifs rw 0 0"):
            self.put("proc/mounts", mounts + "\n")
            self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', force=True, expected=1), [])
            self.assertFalse(self.marker.exists())

    def test_success_with_receipt(self):
        keep_cmd = 'rm() { case "$*" in *zwrt-flash*) [ "$1" != -rf ] || return 0;; esac; command rm "$@"; }; platform_do_upgrade "$IMG"'
        for keep in (True, False):
            self.make(keep=keep)
            events = self.invoke(keep_cmd, online=True, keep=keep)
            self.assertNotIn("ssh", events)
            self.assertLess(events.index("root-write"), events.index("erase"))
            self.assertEqual(events[-1], "dump")
            self.assertFalse(self.marker.exists())
            receipts = [json.loads(p.read_text()) for p in self.d.glob("tmp/zwrt-flash.*/data/.zwrt/upgrade-receipt.json")]
            self.assertTrue(receipts)
            expected = dict(self.plan, backup_verified=keep)
            self.assertIn(expected, receipts)
        # Older handoff.json without board/compat_version still emits validated board/compat into receipt,
        # and zte,zxen-g100s-17n3 alias in handoff.json normalizes to zte,g100s-17n3.
        self.board = "zte,g100s-17n3"
        self.layout()
        self.make(keep=False)
        for plan_override in (
            {k: v for k, v in self.plan.items() if k not in ("board", "compat_version")},
            dict(self.plan, board="zte,zxen-g100s-17n3"),
        ):
            for old in self.d.glob("tmp/zwrt-flash.*"):
                shutil.rmtree(old)
            self.put("tmp/zte-ota/handoff.json", json.dumps(plan_override))
            self.invoke(keep_cmd, online=True, keep=False)
            receipts = [json.loads(p.read_text()) for p in self.d.glob("tmp/zwrt-flash.*/data/.zwrt/upgrade-receipt.json")]
            self.assertEqual(receipts, [dict(self.plan, backup_verified=False)])

    def test_irreversible_failure_stops_in_ram(self):
        self.make(keep=True)
        for fail in ("remove-rootfs", "create-rootfs", "root-write", "root-short", "root-corrupt",
                     "mount", "backup-read", "erase", "kernel-write", "dump", "kernel-corrupt"):
            with self.subTest(fail=fail):
                self.marker.unlink(missing_ok=True)
                events = self.invoke('platform_do_upgrade "$IMG"', online=True, keep=True, fault=fail, expected=1)
                self.assertEqual(self.marker.read_text(), "g100-writing-v1\n")
                self.assertEqual(events[-2:], ["firewall", "ssh"])
                self.assertNotIn("FORBIDDEN", events)
                if fail not in ("erase", "kernel-write", "dump", "kernel-corrupt"):
                    self.assertNotIn("erase", events)
                if fail == "backup-read":
                    self.assertEqual((self.d / "tmp/zwrt-config-restored").read_text(), "failed\n")
                args = (self.d / "dropbear").read_text()
                self.assertIn("-s", args)
                self.assertIn("-l br-lan -p 192.168.1.9:2222", args)
                self.assertIn('iifname != "br-lan"', (self.d / "rules").read_text())

    def test_ram_auth_stages_only_root_and_honors_password_policy(self):
        self.put("etc/passwd", "root:x:0:0:root:/root:/bin/ash\nguest:x:1:1::/:/bin/sh\n")
        self.put("etc/shadow", "root:$6$fixture$hash:0:0:99999:7:::\nguest:x:0:0:99999:7:::\n")
        script = """
RAM_ROOT="$D/tmp/root"
config_load() { :; }
config_foreach() { "$1" main; }
config_get() {
    case "$3" in
        device) lan=br-lan ;;
        Port) port=22 ;;
    esac
}
config_get_bool() {
    case "$3" in
        enable) enabled=1 ;;
        RootLogin) rootlogin=1 ;;
        PasswordAuth) password=0 ;;
        RootPasswordAuth) rootpass=1 ;;
    esac
}
g100_stage_auth
"""
        self.invoke(script)
        etc = self.d / "tmp/root/etc"
        self.assertEqual((etc / "zwrt-recovery-lan").read_text(), "192.168.1.9 22 0\n")
        self.assertNotIn("guest", (etc / "passwd").read_text())
        self.assertNotIn("guest", (etc / "shadow").read_text())
        self.assertEqual((etc / "shadow").stat().st_mode & 0o777, 0o600)
        self.invoke(script.replace("lan=br-lan", "lan=wan"), expected=1)
        self.assertFalse((etc / "zwrt-recovery-lan").exists())

    def test_recovery_fail_closed(self):
        self.marker.touch()
        self.assertNotIn("ssh", self.invoke("g100_recovery_ssh", fault="firewall", expected=1))
        (self.d / "etc/dropbear/authorized_keys").unlink()
        self.put("etc/zwrt-recovery-lan", "192.168.1.9 22 1\n")
        self.assertEqual(self.invoke("g100_recovery_ssh", expected=1), [])
        self.put("etc/zwrt-recovery-lan", "192.168.1.10 22 1\n")
        self.assertEqual(self.invoke("g100_recovery_ssh", expected=1), [])

    def test_stage2_skips_all_reboot_tails_on_guarded_failure(self):
        stage = (BASE / "lib/upgrade/do_stage2").read_text()
        stage = stage[stage.index('v "Performing'):stage.index('grep /overlay')]
        events = self.invoke('platform_do_upgrade() { UPGRADE_STOP_ON_ERROR=1; return 23; }\n' + stage + '\nevent reboot', expected=23)
        self.assertEqual(events, [])
        self.assertEqual(self.invoke('platform_do_upgrade() { return 23; }\n' + stage + '\nevent reboot'), ["reboot"])

    def test_preflight_rejects_geo_binaries_and_skip_report_without_config(self):
        self.make(keep=True)
        with tarfile.open(self.d / "tmp/sysupgrade.tgz", "w:gz") as out:
            for name in (
                "etc/mihomo/country.mmdb", "etc/mihomo/Country.mmdb", "etc/mihomo/geoip.metadb",
                "etc/mihomo/geoip.dat", "etc/mihomo/geosite.dat", "etc/mihomo/ASN.mmdb",
                "etc/sing-box/geoip.db", "etc/sing-box/geosite.db", "etc/xray/geoip.dat",
                "etc/xray/geosite.dat", "etc/backup/upgrade-preserved-skipped.txt",
                "etc/init.d/mihomo", "etc/rc.d/S99mihomo", "usr/sbin/lucky", "usr/bin/mihomo",
            ):
                ti = tarfile.TarInfo("./" + name)
                ti.size = 4
                out.addfile(ti, io.BytesIO(b"data"))
        self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', online=True, keep=True, expected=1), [])
        self.assertFalse(self.marker.exists())

    def test_preflight_rejects_lone_zero_block_and_metadata_only_backup(self):
        self.make(keep=True)
        # 1. Legacy lone-zero-block backup (user_world_packages.txt size=0 + 512B zero + etc/config/network)
        b1 = io.BytesIO()
        with tarfile.open(fileobj=b1, mode="w") as tf:
            ti = tarfile.TarInfo("etc/backup/user_world_packages.txt")
            ti.size = 0
            tf.addfile(ti, io.BytesIO(b""))
        b2 = io.BytesIO()
        with tarfile.open(fileobj=b2, mode="w") as tf:
            ti = tarfile.TarInfo("etc/config/network")
            data = b"config interface 'lan'\n"
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        (self.d / "tmp/sysupgrade.tgz").write_bytes(
            gzip.compress(b1.getvalue()[:512] + (b"\x00" * 512) + b2.getvalue())
        )
        self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', online=True, keep=True, expected=1), [])
        self.assertFalse(self.marker.exists())

        # 2. Metadata-only backup with zero real config files must be rejected before erasing UBI
        with tarfile.open(self.d / "tmp/sysupgrade.tgz", "w:gz") as out:
            for meta_name in (
                "etc/uci-defaults/10_disable_services",
                "etc/backup/installed_packages.txt",
                "etc/backup/user_world_packages.txt",
            ):
                ti = tarfile.TarInfo(meta_name)
                ti.size = 4
                out.addfile(ti, io.BytesIO(b"ok\n\n"))
        self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', online=True, keep=True, expected=1), [])
        self.assertFalse(self.marker.exists())

        # 3. GNU tar stderr warning "A lone zero block" must reject even if a config entry appears
        self.make(keep=True)
        shim = (
            'tar() { '
            'if [ "$1" = tzf ]; then echo "etc/config/network"; echo "tar: A lone zero block at 2" >&2; return 0; fi; '
            'command tar "$@"; '
            '}; platform_do_upgrade "$IMG"'
        )
        self.assertEqual(self.invoke(shim, online=True, keep=True, expected=1), [])
        self.assertFalse(self.marker.exists())

        # 4. Binary-only backup (e.g. usr/bin/mihomo + metadata, zero configs) must be rejected,
        #    while binary + real config (etc/config/network) MUST pass preflight and flash cleanly.
        with tarfile.open(self.d / "tmp/sysupgrade.tgz", "w:gz") as out:
            for name, body in (
                ("etc/backup/installed_packages.txt", b"base-files\trom\n"),
                ("usr/bin/mihomo", b"\x7fELFmihomo"),
            ):
                ti = tarfile.TarInfo(name)
                ti.size = len(body)
                out.addfile(ti, io.BytesIO(body))
        self.assertEqual(self.invoke('platform_do_upgrade "$IMG"', online=True, keep=True, expected=1), [])
        self.assertFalse(self.marker.exists())

        with tarfile.open(self.d / "tmp/sysupgrade.tgz", "w:gz") as out:
            for name, body in (
                ("etc/backup/installed_packages.txt", b"base-files\trom\n"),
                ("etc/config/network", b"config interface 'lan'\n"),
                ("etc/mihomo/config.yaml", b"mixed-port: 7890\n"),
                ("etc/mihomo/country.mmdb", b"data"),
                ("etc/init.d/mihomo", b"#!/bin/sh /etc/rc.common\n"),
                ("usr/bin/mihomo", b"\x7fELFmihomo"),
            ):
                ti = tarfile.TarInfo(name)
                ti.size = len(body)
                out.addfile(ti, io.BytesIO(body))
        events = self.invoke('platform_do_upgrade "$IMG"', online=True, keep=True, expected=0)
        self.assertEqual(events[-1], "dump")
        self.assertFalse(self.marker.exists())

if __name__ == "__main__":
    unittest.main()
