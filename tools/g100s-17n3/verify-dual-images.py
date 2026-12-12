#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline release checks. Requires unsquashfs and openssl. --kmods also needs apk v3."""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

PREFIX = "istoreos-zte-zx279133-"
LIMIT = 15 * 1024 * 1024
KEY = "etc/apk/keys/public-key.pem"
COMPANION = "kmod-zte-zx279201"
COMPANION_MODULES = ("spi-zx279133-ssp", "zx279201")
AUTOLOAD = "etc/modules.d/29-zte-zx279201"
BOOT = "etc/modules-boot.d/29-zte-zx279201"
HELPERS = ("usr/sbin/zte-npu-status", "usr/sbin/zte-wifi7", "usr/sbin/zte-mru",
           "usr/sbin/zte-pon-mgr", "usr/libexec/rpcd/luci.zte-pon", "etc/init.d/zte-pond",
           "etc/init.d/cpufreq")
CORE = "usr/sbin/zte-core"
CORE_LINKS = ("usr/sbin/sqm-npu-ctl", "usr/sbin/zte-ponctl")
# Device, fwtool compatibility, env offset, kernel offset, UBI size, transit suffix
BOARDS = {
    "zte_g100s-17n3": ("2.0", 0x300000, 0x1c00000, 0x1d000000, "transit-464m"),
    "zte_g100p-17n3-256m": ("1.0", 0x280000, 0x1700000, 0xd500000, "transit"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checksums(directory, required):
    seen = set()
    for line in (directory / "SHA256SUMS.txt").read_text().splitlines():
        m = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](?:\./)?([A-Za-z0-9_][A-Za-z0-9_.+~-]*)", line)
        require(m, "Invalid checksum entry")
        digest, name = m.groups()
        path = directory / name
        require(name not in seen and not path.is_symlink(), f"Duplicate or linked file: {name}")
        require(not name.endswith((".pem", ".key")) or name == "public-key.pem",
                f"Unexpected key file: {name}")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest.lower(), f"SHA256: {path}")
        seen.add(name)
    require(required <= seen, f"Missing checksums: {sorted(required - seen)}")


def tree(data):
    """Parse inline FIT/DTB nodes without extracting bytes to the filesystem."""
    magic, size, off, strings, _, _, _, _, nstrings, nstruct = struct.unpack_from(">10I", data)
    require(magic == 0xd00dfeed and max(off+nstruct, strings+nstrings) <= size <= len(data),
            "Bad FDT header")
    nodes, stack = {}, []
    end = off + nstruct
    while off + 4 <= end:
        token, = struct.unpack_from(">I", data, off)
        off += 4
        if token == 1:
            stop = data.index(b"\0", off, end)
            name = data[off:stop].decode("ascii")
            require("/" not in name and bool(stack) == bool(name), "Invalid FDT node")
            stack.append(name)
            path = "/".join(stack)
            require(path not in nodes, f"Duplicate FDT node {path}")
            nodes[path] = {}
            off = (stop + 4) & ~3
        elif token == 2:
            require(stack, "Unmatched FDT end node")
            stack.pop()
        elif token == 3:
            length, index = struct.unpack_from(">II", data, off)
            off += 8
            require(stack and index < nstrings and off + length <= end, "Bad FDT property")
            stop = data.index(b"\0", strings+index, strings+nstrings)
            name = data[strings+index:stop].decode("ascii")
            props = nodes["/".join(stack)]
            require(name not in props, "Duplicate FDT property")
            props[name] = data[off:off+length]
            off = (off+length+3) & ~3
        elif token == 9:
            require(not stack and "" in nodes, "Incomplete FDT")
            return nodes
        elif token != 4:
            raise ValueError("Unknown FDT token")
    raise ValueError("No FDT end token")


def check_layout(nodes, board, transit):
    _, env, kernel, size, _ = BOARDS[board]
    compat = board.replace("_", ",").encode()
    require(nodes[""]["compatible"].split(b"\0")[0] == compat, "DTB board mismatch")
    for label, reg in {"u-boot-env": (env, 0x80000), "kernel": (kernel, 0x1000000),
                       "ubi": (kernel + 0x1000000, size)}.items():
        matches = [v for v in nodes.values() if v.get("label") == label.encode()+b"\0"]
        require(len(matches) == 1 and matches[0]["reg"] == struct.pack(">II", *reg),
                f"{board} partition mismatch: {label}")
    attached = [v.get("label") for v in nodes.values()
                if b"linux,ubi" in v.get("compatible", b"").split(b"\0")]
    require(attached == ([] if transit else [b"ubi\0"]), "Unexpected UBI auto-attach")


def check_datapath(nodes):
    def enabled(compatible):
        matches = [(p, v) for p, v in nodes.items()
                   if compatible in v.get("compatible", b"").split(b"\0")]
        require(len(matches) == 1, f"Missing or duplicate {compatible!r}")
        p, v = matches[0]
        while p:
            require(nodes[p].get("status", b"okay\0") in (b"okay\0", b"ok\0"),
                    f"Disabled hardware node: {p}")
            p = p.rsplit("/", 1)[0]
        return v

    enabled(b"zte,zx279201")
    region = enabled(b"zte,zx279133-woe").get("memory-region", b"")
    require(len(region) == 4 and int.from_bytes(region, "big") not in (0, 0xffffffff),
            "Missing WOE memory reference")
    pools = [v for p, v in nodes.items()
             if p.startswith("/reserved-memory/") and v.get("phandle") == region]
    require(len(pools) == 1 and pools[0].get("no-map") == b"" and
            pools[0].get("reg") == struct.pack(">QQ", 0x93000000, 0x02000000),
            "Invalid WOE reserved memory")


def fit(data, board, transit):
    require(0 < len(data) <= LIMIT, "FIT exceeds 15 MiB or empty")
    nodes = tree(data)
    default = nodes["/configurations"]["default"].rstrip(b"\0").decode()
    cfg = nodes["/configurations/" + default]
    require(("ramdisk" in cfg) == transit, "Wrong FIT ramdisk mode")
    parts = {}
    for role in ("kernel", "fdt", "ramdisk") if transit else ("kernel", "fdt"):
        path = "/images/" + cfg[role].rstrip(b"\0").decode()
        node = nodes[path]
        require(node["type"] == (b"flat_dt" if role == "fdt" else role.encode()) + b"\0"
                and node["arch"] == b"arm64\0", "FIT image type/arch mismatch")
        payload = node["data"]
        hashes = [v for k, v in nodes.items() if k.startswith(path + "/hash")]
        require(hashes and payload, f"Missing {role} data/hash")
        for item in hashes:
            algo = item["algo"].rstrip(b"\0").decode()
            require(algo in ("crc32", "sha1", "sha256", "sha384", "sha512"), "Unknown FIT hash")
            digest = (struct.pack(">I", zlib.crc32(payload)) if algo == "crc32"
                      else hashlib.new(algo, payload).digest())
            require(item["value"] == digest, f"Bad FIT hash: {role}/{algo}")
        parts[role] = payload
    board_nodes = tree(parts["fdt"])
    check_layout(board_nodes, board, transit)
    check_datapath(board_nodes)
    require(parts["kernel"].startswith(b"\x1f\x8b"), "Expected gzip kernel")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    kernel = decoder.decompress(parts.pop("kernel"), 128 << 20)
    require(decoder.eof and not decoder.unused_data, "Truncated or oversized gzip kernel")
    parts["kernel_digest"] = hashlib.sha256(kernel).digest()
    return parts


def transit_info(data, board):
    parts = fit(data, board, True)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 << 20)
    cpio = decoder.decompress(parts["ramdisk"], max_length=128 << 20)
    require(decoder.eof and not decoder.unused_data, "Truncated or oversized XZ initrd")
    files = {}
    off = 0
    while True:
        require(cpio[off:off+6] == b"070701", "Expected newc initrd")
        size = int(cpio[off+54:off+62], 16)
        count = int(cpio[off+94:off+102], 16)
        off += 110
        require(count and cpio[off+count-1:off+count] == b"\0", "Invalid cpio name")
        name = cpio[off:off+count-1].decode().removeprefix("./")
        off = (off + count + 3) & ~3
        require(off + size <= len(cpio), "Invalid cpio payload")
        if name == "TRAILER!!!":
            break
        if size:
            files[name] = cpio[off:off+size]
        off = (off + size + 3) & ~3
    for name in ("init", "sbin/sysupgrade", "usr/sbin/nandwrite", KEY):
        require(name in files, f"Missing transit {name}")
    return files[KEY], files, parts["kernel_digest"]


def manifest(path):
    packages = {}
    for line in path.read_text().splitlines():
        name, sep, version = line.partition(" - ")
        require(sep and name and version and name not in packages, f"Bad manifest line: {line}")
        packages[name] = version
    for name in ("kernel", COMPANION, "kmod-mt7996e", "kmod-zte-npu", "kmod-zte-npu-pon",
                 "kmod-npu-tun", "luci-app-zte-pon", "luci-app-zte-sqm", "zte-pon-tools"):
        require(name in packages, f"Missing package {name}")
    require(re.fullmatch(r"[0-9.]+~[0-9a-f]{32}-r[0-9]+", packages["kernel"]),
            "Bad kernel ABI version in manifest")
    require("kmod-tun" not in packages, "kmod-tun conflicts with kmod-npu-tun")
    return packages


def check_ui_helpers(listing, read):
    """An intact script without the executable bit cannot serve LuCI."""
    for name in (*HELPERS, CORE):
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name)]
        require(len(rows) == 1 and rows[0][:2] == ["-rwxr-xr-x", "0/0"],
                f"Missing or unsafe LuCI executable: {name}")
    for name in CORE_LINKS:
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name + " -> zte-core")]
        require(len(rows) == 1 and rows[0][:2] == ["lrwxrwxrwx", "0/0"],
                f"Missing or incorrect zte-core symlink: {name}")
    require(read(CORE).startswith(b"\x7fELF"), "Invalid zte-core binary")
    for name in HELPERS:
        require(read(name).startswith(b"#!"), f"Bad interpreter: {name}")
    helper = read("usr/sbin/zte-wifi7")
    require(b"zte-wifi7-v2" in helper and b"original_aps_ready" in helper and
            b"-MLO" not in helper, "Legacy or incomplete MLO helper")
    require(read("etc/modules.d/mt7996e").split() == [b"mt7996e", b"zte_woe_en=1"],
            "Missing WOE module parameter or unexpected options")
    require(b"factory_eht160" in read("etc/uci-defaults/96-g100s-wifi-mesh"),
            "Missing initial 5 GHz channel width guard")
    require(b"scaling_max_freq" in read("etc/init.d/cpufreq"), "CPU limit ignored at boot")


def sysupgrade(path, board):
    data = path.read_bytes()
    magic, crc, kind, length = struct.unpack(">4I", data[-16:])
    require(magic == 0x46577830 and kind == 0x01000000 and 24 < length <= len(data)
            and zlib.crc32(data[:-16]) ^ 0xffffffff == crc, "Invalid fwtool trailer or CRC")
    meta = json.loads(data[-length+8:-16])
    version = meta["version"]
    require(version["target"] == "zte/zx279133" and version["board"] == board
            and meta["compat_version"] == BOARDS[board][0], "Wrong fwtool target/compatibility")
    supported = meta.get("new_supported_devices", meta["supported_devices"])
    require(board.replace("_", ",") in supported, "Wrong supported devices")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        base = "sysupgrade-" + board + "/"
        names = archive.getnames()
        for name in ("CONTROL", "kernel", "root"):
            require(names.count(base+name) == 1 and archive.getmember(base+name).isfile(),
                    f"Bad tar member: {name}")
        root = archive.getmember(base+"root")
        require(data[root.offset_data:root.offset_data+4] == b"hsqs" and
                root.offset_data + root.size <= len(data)-length, "Invalid squashfs")
        parts = fit(archive.extractfile(base+"kernel").read(), board, False)
    def read(name):
        return subprocess.check_output(["unsquashfs", "-processors", "1", "-offset",
                                        str(root.offset_data), "-cat", str(path), name])
    listing = subprocess.check_output(["unsquashfs", "-processors", "1", "-offset",
                                       str(root.offset_data), "-lln", str(path), *HELPERS,
                                       CORE, *CORE_LINKS], text=True)
    check_ui_helpers(listing, read)
    return version["revision"], read(KEY), read, parts["kernel_digest"]


def check_npu(module):
    for param in (b"woe_txd_len", b"woe_desc_mode", b"woe_ring_regs"):
        require(b"parmtype=" + param + b":" not in module, f"Debug npu.ko: {param.decode()}")


def module_data(path, data):
    if path.endswith(".xz"):
        data = lzma.decompress(data, memlimit=128 << 20)
    elif path.endswith(".gz"):
        data = gzip.decompress(data)
    elif path.endswith(".zst"):
        data = subprocess.check_output(["zstd", "-dqc"], input=data)
    require(data.startswith(b"\x7fELF"), f"Invalid module: {path}")
    return data


def module_path(paths, release, name):
    prefix = f"lib/modules/{release}/{name}.ko"
    matches = [prefix + suffix for suffix in ("", ".gz", ".xz", ".zst")
               if prefix + suffix in paths]
    require(len(matches) == 1, f"Expected one module record for {prefix}")
    return matches[0]


def check_companion(read, packages):
    """Check both APK ownership and the files consumed by early boot kmodloader."""
    installed = read("lib/apk/db/installed").decode().split("\n\n")
    matches = [entry.splitlines() for entry in installed
               if "P:" + COMPANION in entry.splitlines()]
    require(len(matches) == 1, f"Missing or duplicate installed {COMPANION}")
    record = matches[0]
    require("V:" + packages[COMPANION] in record, "Companion version differs from manifest")
    require(any("kernel=" + packages["kernel"] in line[2:].split()
                for line in record if line.startswith("D:")), "Companion kernel ABI mismatch")
    owned = set()
    directory = ""
    for line in record:
        if line.startswith("F:"):
            directory = line[2:]
        elif line.startswith("R:"):
            owned.add(directory + "/" + line[2:])
    listed = {line.lstrip("/") for line in
              read(f"lib/apk/packages/{COMPANION}.list").decode().splitlines()}
    require({AUTOLOAD, BOOT} <= (owned & listed), "Missing companion autoload package records")
    # unsquashfs -cat follows the modules-boot.d symlink within the squashfs.
    for path in (AUTOLOAD, BOOT):
        entries = [s.strip() for s in read(path).decode().splitlines() if s.strip()]
        require(entries == list(COMPANION_MODULES), f"Wrong modules or order in {path}")
    release = packages["kernel"].split("~")[0]
    for name in COMPANION_MODULES:
        path = module_path(owned, release, name)
        require(module_path(listed, release, name) == path, f"APK file list mismatch: {path}")
        module = module_data(path, read(path))
        # Kbuild converts '-' in the module basename to '_' in ELF .modinfo.
        require(b"name=" + name.replace("-", "_").encode() + b"\0" in module and
                b"vermagic=" + release.encode() + b" " in module,
                f"Wrong module identity or kernel release: {path}")


def check_rescue_lan1(files, read, release):
    require(files.get(BOOT) == b"../modules.d/29-zte-zx279201",
            "Recovery image is missing the LAN1 boot link")
    require(files.get(AUTOLOAD) == read(AUTOLOAD),
            "Recovery LAN1 autoload differs from sysupgrade")
    for name in COMPANION_MODULES:
        path = module_path(files, release, name)
        require(module_data(path, files[path]) == module_data(path, read(path)),
                f"Recovery LAN1 module differs from sysupgrade: {name}")


def check_board(directory, board):
    base = PREFIX + board
    sysfile = directory / (base + "-squashfs-sysupgrade.bin")
    packages = manifest(directory / (base + ".manifest"))
    revision, key, read, system_kernel = sysupgrade(sysfile, board)
    check_companion(read, packages)
    transit = directory / (base + "-" + BOARDS[board][-1] + "-initramfs.itb")
    transit_key, files, rescue_kernel = transit_info(transit.read_bytes(), board)
    require(system_kernel == rescue_kernel, "Transit kernel does not match sysupgrade")
    require(key == transit_key, "Transit key does not match sysupgrade")
    # The small wired-only recovery system intentionally omits wireless.
    # Validate the installed Wi-Fi stack in the normal squashfs.
    release = packages["kernel"].split("~")[0]
    check_rescue_lan1(files, read, release)
    for name, pkg in (("mt76", "mt76-core"), ("mt76-connac-lib", "mt76-connac"),
                      ("mt7996e", "mt7996e")):
        listed = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{pkg}.list").decode().splitlines()}
        driver = module_path(listed, release, name)
        data = module_data(driver, read(driver))
        require(b"name=" + name.replace("-", "_").encode() + b"\0" in data and
                b"vermagic=" + release.encode() + b" " in data, "Wrong Wi-Fi module: " + name)
        if name == "mt7996e":
            for diagnostic in (b"zte_woe_inject", b"zte_woe_dbg", b"zte_woe_rx_off", b"zte_prof"):
                require(diagnostic not in data, "Experimental RX or profiling control in driver")
            for marker in (b"zte_woe_en:", b"zte_mru:", b"zte,g100s-17n3", b"zte,g100p-17n3-256m",
                           b"WOE disabled after reset, using native TX"):
                require(marker in data, f"Missing G100 driver feature: {marker!r}")
    module = module_path(files, packages["kernel"].split("~")[0], "npu")
    npu = module_data(module, read(module))
    require(npu == module_data(module, files[module]), "Transit NPU mismatch")
    check_npu(npu)
    return revision, key, packages, system_kernel


def check_feed(directory, apk, key, packages):
    index = directory / "packages.adb"
    require(not (directory / "public-key.pem").is_symlink() and
            (directory / "public-key.pem").read_bytes() == key, "Feed key mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "public-key.pem").write_bytes(key)
        subprocess.run([apk, "verify", "--keys-dir", tmp, str(index)], check=True)
    entries = json.loads(subprocess.check_output([apk, "adbdump", "--format", "json", str(index)]))
    versions = {}
    files = {"public-key.pem", "packages.adb"}
    for row in entries["packages"]:
        name, ver = row["name"], row["version"]
        require(name not in versions and (name == "kernel" or name.startswith("kmod-"))
                and "/" not in name+ver and name != "kmod-tun", "Invalid kmod index entry")
        if name != "kernel":
            require("kernel=" + packages["kernel"] in row["depends"], f"ABI mismatch: {name}")
        versions[name] = ver
        filename = f"{name}-{ver}.apk"
        require((directory / filename).stat().st_size == row["file-size"], f"Bad size: {filename}")
        files.add(filename)
    for name, ver in packages.items():
        if name == "kernel" or name.startswith("kmod-"):
            require(versions.get(name) == ver, f"Feed vs manifest mismatch: {name}")
    checksums(directory, files)
    signed = sorted(str(directory / f) for f in files if f.endswith(".apk"))
    require(signed and set(signed) == {str(p) for p in directory.glob("*.apk")},
            "Unexpected APK outside the signed index")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "public-key.pem").write_bytes(key)
        subprocess.run([apk, "verify", "--keys-dir", tmp, *signed], check=True,
                       stdout=subprocess.DEVNULL)
    print(f"Verified {len(signed)} individual APK signatures")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("--kmods", type=Path, help="Signed kmod feed with SHA256SUMS.txt")
    parser.add_argument("--apk", default="apk", help="Host apk v3 executable")
    parser.add_argument("--key-sha256", help="Trusted SHA256 of the DER-encoded APK public key")
    args = parser.parse_args()
    required = {PREFIX + board + suffix for board, spec in BOARDS.items()
                for suffix in ("-squashfs-sysupgrade.bin", ".manifest", "-"+spec[-1]+"-initramfs.itb")}
    checksums(args.release, required)
    first = None
    for board in BOARDS:
        result = check_board(args.release, board)
        require(first is None or first == result, "Boards differ in kernel, revision, key or manifest")
        first = result
        print(f"{board}: sysupgrade, LAN1 modules and boot order, transit, manifest OK")
    _, key, packages, _ = first
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=key)
    digest = hashlib.sha256(der).hexdigest()
    require(not args.key_sha256 or args.key_sha256.lower() == digest, "Public key pin mismatch")
    print("APK public key DER SHA256:", digest)
    if args.kmods:
        check_feed(args.kmods, args.apk, key, packages)
        print("Signed APK index, kernel dependencies, sizes and checksums OK")
    else:
        print("Feed signature not checked (no --kmods)")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, struct.error, lzma.LZMAError,
            tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.exit(f"Verification failed: {error}")
