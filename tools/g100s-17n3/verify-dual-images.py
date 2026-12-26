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
import runpy
import time
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

LIMIT = 15 * 1024 * 1024
KEY = "etc/apk/keys/public-key.pem"
OTA_KEY = "usr/share/zte-ota/keys/release-current.pub"
SOURCE_KEY = Path(__file__).resolve().parents[2] / "package/zte/zte-core/files" / OTA_KEY
VERSION = "6.1.0"
WIRE_VERSION = "6.1.0"
SEQUENCE = 610
FEED_COMPAT_PACKAGES = frozenset({
    "libxtables12", "libip4tc2", "libip6tc2",
    "libiptext0", "libiptext6-0", "libiptext-nft0",
    "xtables-nft", "iptables-nft", "ip6tables-nft",
    "iptables-mod-extra", "iptables-mod-conntrack-extra",
    "iptables-mod-ipopt", "iptables-mod-filter",
})
FEED_OPTIONAL_PACKAGES = frozenset({
    "ddnsto", "prplmesh", "prplmesh-helper", "libstdcpp6",
})
ROM_EXCLUDED_OPTIONAL_PACKAGES = frozenset({
    "ddnsto", "prplmesh", "prplmesh-helper", "kmod-fs-btrfs", "btrfs-progs",
})
COMPANION = "kmod-zte-zx279201"
COMPANION_MODULES = ("spi-zx279133-ssp", "zx279201")
VERMAGIC_SUFFIX = "SMP preempt mod_unload aarch64"
ON_DEMAND_FS_MODULES = (("cifs", "fs-cifs"), ("netfs", "fs-netfs"), ("ntfs3", "fs-ntfs3"))
FORBIDDEN_AUTOLOAD_MODULES = frozenset({
    "ksmbd", "cifs", "smb3", "fs_cifs", "fs_smb3", "netfs", "ntfs3", "fs_ntfs3",
})
AUTOLOAD = "etc/modules.d/29-zte-zx279201"
BOOT = "etc/modules-boot.d/29-zte-zx279201"
HELPERS = ("usr/libexec/zwrt-ttyd-reload",
           "etc/init.d/ttyd", "etc/init.d/ferro-apid",
           "etc/init.d/zte-ota-confirm", "etc/init.d/zte-pond", "etc/init.d/cpufreq",
           "etc/init.d/g100s-lowlat", "etc/init.d/restore-user-packages",
           "usr/sbin/restore-user-packages",
           "etc/uci-defaults/13-ferro-migrate-early", "etc/uci-defaults/95-ferro-migrate",
           "sbin/cpuinfo", "sbin/mount.ntfs")
TTYD_BIN = "usr/bin/ttyd"
CORE = "usr/sbin/zte-core"
CORE_LINKS = (
    "usr/sbin/ferro-apid",
    "usr/sbin/ferro-upgrade", "usr/sbin/ferro-migrate", "usr/sbin/ferro-pkg-restore",
    "usr/sbin/ferro-ipsec", "usr/sbin/ferro-ops",
    "usr/sbin/sqm-npu-ctl", "usr/sbin/sqm-npu-autorate", "usr/sbin/npu-qos",
    "usr/sbin/cpupin", "usr/sbin/client-limits",
    "usr/sbin/zte-pond", "usr/sbin/zte-ponctl", "usr/sbin/zte-pon-calibrate",
    "usr/sbin/zte-npu-status", "usr/sbin/zte-mru", "usr/sbin/zte-wifi7",
    "usr/sbin/zte-pon-mgr", "usr/sbin/zte-iptv-ctl",
    "usr/sbin/zte-iptv-omcproxy", "usr/sbin/zte-iptv-msd",
    "usr/sbin/zte-ota", "usr/sbin/zwrt-olt",
    "usr/sbin/zte-lowlat", "usr/sbin/zte-diag",
)
CORE_REL_LINKS = (
    "usr/libexec/zx279133-wan-ports",
    "usr/bin/zte-pondctl",
    "usr/bin/pondctl",
    "usr/bin/zx-sec-ctl",
)
WORLD_DIRS = (
    "usr/share", "usr/share/hostap", "usr/share/acl.d",
    "etc/hotplug.d", "etc/hotplug.d/firmware", "etc/board.d", "etc/rc.d", "etc/sysctl.d",
    "etc/uci-defaults", "lib/preinit", "www", "www/ferro",
)
WORLD_FILES = (
    "etc/zwrt_version", "etc/zwrt_build", "etc/zwrt_sequence",
    "etc/hotplug.d/firmware/11-mt76-caldata", "lib/upgrade/platform.sh",
    "usr/sbin/zwrt-boot-main", "usr/sbin/zwrt-boot-rescue",
    "usr/sbin/zwrt-boot-stock", "usr/sbin/zwrt-env-init-cfg",
    "www/index.html",
    "www/ferro/index.html",
    "www/ferro/main.js",
    "www/ferro/styles/app.css",
)
WORLD_DIR_PREFIXES = ("usr/share/", "www/", "etc/hotplug.d/", "lib/preinit/")
# Compiled OpenWrt profiles (2 unified boards ONLY); 256M OTA bridge is zero-compile repacked from 17N3.
BOARDS = {
    "zte_g100s-17n3": ("2.0", 0x300000, 0x1c00000, 0x1d000000),
    "zte_g100p-17n6": ("2.0", 0x300000, 0x1c00000, 0x1d000000),
}
BRIDGE_BOARD = "zte_g100p-17n3-256m"
BRIDGE_COMPAT = "1.0"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ota_signing():
    return runpy.run_path(str(Path(__file__).with_name("ota_signing.py")))


# Build profiles and sysupgrade tar members keep the OpenWrt identifiers.
RELEASE_STEMS = {board.replace(",", "_"): stem
                 for board, stem in ota_signing()["ASSET_STEMS"].items()}


def source_public_key(path=SOURCE_KEY):
    require(path.is_file() and not path.is_symlink(), f"Missing or linked release-current.pub: {path}")
    data = path.read_bytes()
    ota_signing()["validate_public_key"](data)
    return data


def check_ota_payload(read, public, expected_build=None):
    build = read("etc/zwrt_build").strip().decode("ascii")
    require(re.fullmatch("[0-9a-f]{40}", build) and build != "0" * 40, "Invalid ROM build ID")
    require(not expected_build or build == expected_build, "Stale ROM build ID")
    require(read("etc/zwrt_sequence").strip() == str(SEQUENCE).encode(), "Invalid ROM release sequence")
    if public is not None:
        actual = read(OTA_KEY)
        validate = ota_signing()["validate_public_key"]
        require(validate(actual) == validate(public), "Wrong OTA public key in ROM")
    return build


def check_release_revision(read, revision, build):
    expected = "r0-" + build[:9]
    values = re.findall(rb"^DISTRIB_REVISION=(.*)$", read("etc/openwrt_release"), re.M)
    require(values == [f"'{expected}'".encode()], "ROM revision does not match build ID")
    require(revision == expected, "fwtool revision does not match build ID")


def check_signed_channel(path, directory, key, build):
    sig = path.with_name(path.name + ".sig")
    require(0 < path.stat().st_size <= 262144 and 0 < sig.stat().st_size <= 4096, "Bad OTA input length")
    data = path.read_bytes()
    signing = ota_signing()
    signing["verify_bytes"](data, sig.read_bytes(), key)
    manifest = json.loads(data, object_pairs_hook=signing["unique"])
    gen = runpy.run_path(str(Path(__file__).with_name("gen-ota-manifest.py")))
    gen["validate_manifest"](manifest, signed=True)
    require(manifest["schema"] == gen["SCHEMA_VERSION"], "Unexpected OTA manifest schema")
    stable = manifest["channels"]["stable"]
    require(stable and stable["expires_at"] > int(time.time()) and
            (stable["version"], stable["release_sequence"], stable["build_id"]) ==
            (WIRE_VERSION, SEQUENCE, build), "Stale OTA release")
    expected_boards = {b.replace("_", ",") for b in BOARDS} | {BRIDGE_BOARD.replace("_", ",")}
    require(set(stable["boards"]) == expected_boards, "Wrong OTA board set")
    for board, compat in [(b, BOARDS[b][0]) for b in BOARDS] + [(BRIDGE_BOARD, BRIDGE_COMPAT)]:
        name = RELEASE_STEMS[board] + ".bin"
        file = directory / name
        row = stable["boards"][board.replace("_", ",")]
        require((row["filename"], row["size"], row["sha256"], row["compat_version"]) ==
                (name, file.stat().st_size, hashlib.sha256(file.read_bytes()).hexdigest(), compat),
                f"OTA artifact mismatch: {board}")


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


def _partition_nodes(nodes, suffix):
    matches = [p for p in nodes if p.endswith("/flash@0/" + suffix)]
    require(len(matches) == 1, f"Expected exactly one /flash@0/{suffix} node, got {matches}")
    base = matches[0]
    props = nodes[base]
    require(b"fixed-partitions" in props.get("compatible", b"").split(b"\0"),
            f"{base} missing fixed-partitions compatible")
    require("zte,auto-expand-ubi" in props,
            f"{base} missing zte,auto-expand-ubi property")
    depth = base.count("/") + 1
    children = {
        v["label"].rstrip(b"\0").decode("ascii"): v
        for p, v in nodes.items()
        if p.startswith(base + "/") and p.count("/") == depth and "label" in v
    }
    return base, children


def check_layout(nodes, board, transit):
    _, env, kernel, size = BOARDS[board]
    compat = board.replace("_", ",").encode()
    require(nodes[""]["compatible"] == compat + b"\0zte,zx279133\0", "DTB board mismatch")
    secmon = nodes.get("/reserved-memory/buffer@9ff70000")
    require(secmon is not None and b"zte,zx279133-secmon" in secmon.get("compatible", b"").split(b"\0"),
            f"{board} missing zte,zx279133-secmon on /reserved-memory/buffer@9ff70000")

    base512, ch512 = _partition_nodes(nodes, "partitions")
    for label, reg in {"u-boot-env": (env, 0x80000), "kernel": (kernel, 0x1000000),
                       "ubi": (kernel + 0x1000000, size)}.items():
        node = ch512.get(label)
        require(node is not None and node.get("reg") == struct.pack(">II", *reg),
                f"{board} partitions mismatch: {label}")

    expected_attached = []
    if board == "zte_g100s-17n3":
        base256, ch256 = _partition_nodes(nodes, "partitions-256m")
        for label, reg in {"u-boot-env": (0x280000, 0x80000), "kernel": (0x1700000, 0x1000000),
                           "ubi": (0x2700000, 0xd500000)}.items():
            node = ch256.get(label)
            require(node is not None and node.get("reg") == struct.pack(">II", *reg),
                    f"{board} partitions-256m mismatch: {label}")
        if not transit:
            expected_attached = sorted([base512, base256])
    elif board == "zte_g100p-17n6":
        require(not any(p.endswith("/partitions-256m") for p in nodes),
                "Unexpected partitions-256m node on N6")
        if not transit:
            expected_attached = [base512]
        tail = [v for v in nodes.values() if v.get("label") == b"reserved\0"]
        if transit:
            require(len(tail) == 1 and tail[0].get("read-only") == b"" and
                    tail[0].get("reg") == struct.pack(">II", 0x1fc00000, 0x400000),
                    "N6 transit must expose the read-only NAND tail")
        else:
            require(not tail, "Unexpected N6 reserved NAND tail")

    attached = sorted(
        p.rsplit("/", 1)[0]
        for p, v in nodes.items()
        if b"linux,ubi" in v.get("compatible", b"").split(b"\0")
    )
    require(attached == expected_attached,
            f"Unexpected UBI auto-attach on {board} (transit={transit}): {attached} != {expected_attached}")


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
    for path in ("/soc/usb@15008000", "/soc/usb3@15010000"):
        node = nodes.get(path)
        require(node and "dma-coherent" not in node,
                f"USB controller must use noncoherent DMA on G100: {path}")
    require("dma-coherent" in nodes.get("/soc/pcie@15200000", {}),
            "Wi-Fi PCIe DMA coherency changed")
    woe = enabled(b"zte,zx279133-woe")
    board = nodes[""]["compatible"].split(b"\0")[0]
    expected = [(0x93000000, 0x2000000)]
    if board == b"zte,g100s-17n3":
        expected.append((0x95000000, 0x1200000))
        require(woe.get("zte,g100s-tcf") == b"", "G100S TCF not selected")
    else:
        require(board in (b"zte,g100p-17n3-256m", b"zte,g100p-17n6") and
                all("zte,g100s-tcf" not in v and "zte,tcf-queues" not in v for v in nodes.values()) and
                "/reserved-memory/buffer@95000000" not in nodes, "TCF outside G100S")
    region = woe.get("memory-region", b"")
    require(len(region) == 4*len(expected), "Wrong WOE pool count")
    seen = set()
    for i, span in enumerate(expected):
        ref = region[4*i:4*i+4]
        require(ref not in seen and int.from_bytes(ref, "big") not in (0, 0xffffffff),
                "Invalid WOE memory reference")
        seen.add(ref)
        pools = [(p,v) for p,v in nodes.items() if v.get("phandle")==ref]
        require(len(pools) == 1 and pools[0][0].startswith("/reserved-memory/") and
                pools[0][1].get("no-map") == b"" and "reusable" not in pools[0][1] and
                pools[0][1].get("reg") == struct.pack(">QQ", *span), "Invalid WOE pool")
        for other, prop in nodes.items():
            if other == pools[0][0] or not other.startswith("/reserved-memory/") or "reg" not in prop:
                continue
            require(len(prop["reg"]) % 16 == 0, "Malformed reserved memory")
            for start, length in struct.iter_unpack(">QQ", prop["reg"]):
                require(start+length <= span[0] or start >= sum(span), "WOE memory overlap")


def check_cpufreq_dt(nodes):
    """Verify fixed-rail 500..1200 MHz OPPs (1300/1400 disabled), no fake PWM DVFS, and optical I2C1 intact."""
    for hz in (500000000, 688128000, 900000000, 1000000000, 1100000000, 1200000000):
        opp = nodes.get(f"/opp-table-cpu/opp-{hz}")
        require(opp is not None, f"Missing CPU OPP node: opp-{hz}")
        require(opp.get("status", b"okay\0") in (b"okay\0", b"ok\0"),
                f"Disabled CPU OPP node: opp-{hz}")
    for hz in (1300000000, 1400000000):
        opp = nodes.get(f"/opp-table-cpu/opp-{hz}")
        require(opp is not None and opp.get("status") == b"disabled\0",
                f"Unsafe fixed-rail CPU OPP must be disabled: opp-{hz}")
    for cpu_path in ("/cpus/cpu@0", "/cpus/cpu@1"):
        cpu = nodes.get(cpu_path)
        require(cpu is not None and "operating-points-v2" in cpu,
                f"Missing operating-points-v2 on {cpu_path}")
        require("cpu-supply" not in cpu,
                f"Unexpected fake cpu-supply on fixed-rail {cpu_path}")
    for disabled_path in ("/soc/regulator-cpu", "/soc/pwm@14f10000"):
        node = nodes.get(disabled_path)
        require(node is not None and node.get("status") == b"disabled\0",
                f"Fixed-rail G100 board must disable {disabled_path}")
    i2c1 = nodes.get("/soc/i2c@14f04000")
    require(i2c1 is not None and i2c1.get("status", b"okay\0") in (b"okay\0", b"ok\0"),
            "Optical I2C1 controller must remain enabled")


def check_thermal(nodes):
    zone = "/thermal-zones/soc-thermal"
    def cell(node, prop):
        raw = nodes.get(node, {}).get(prop, b"")
        require(len(raw) == 4, f"Missing thermal cell: {node}/{prop}")
        return struct.unpack(">I", raw)[0]
    require(cell(zone, "thermal-sensors") == cell("/soc/temperature-sensor@10e70000", "phandle") and
            cell(zone, "polling-delay") == 2000 and
            cell(zone, "polling-delay-passive") == 1000, "Invalid SoC temperature sensor or polling")
    cpu = cell("/cpus/cpu@0", "phandle")
    for index in (0, 1):
        require(cell(f"/cpus/cpu@{index}", "#cooling-cells") == 2, "Missing CPU cooling cells")
    for i, (name, temp, hyst, low, high) in enumerate((
            ("warm", 75000, 5000, 1, 1), ("hot", 82000, 6000, 3, 3),
            ("very-hot", 88000, 8000, 4, 5), ("critical", 100000, 0, 0, 0))):
        trip = zone + "/trips/" + name
        require(cell(trip, "temperature") == temp and cell(trip, "hysteresis") == hyst and
                nodes[trip].get("type") == (b"passive\0" if low else b"critical\0"),
                f"Incorrect thermal threshold: {name}")
        if low:
            link = f"{zone}/cooling-maps/map{i}"
            require(cell(link, "trip") == cell(trip, "phandle") and
                    nodes[link].get("cooling-device") == struct.pack(">III", cpu, low, high),
                    f"Incorrect CPU cooling map: {name}")


def check_dtb(nodes, board, transit):
    check_layout(nodes, board, transit)
    check_datapath(nodes)
    check_cpufreq_dt(nodes)
    check_thermal(nodes)
    expected_eeprom = (
        b"mediatek/mt7996/g100p-17n6-eeprom.bin\0"
        if board == "zte_g100p-17n6"
        else b"mediatek/mt7996/g100s-17n3-eeprom.bin\0"
    )
    eeprom = [v["mediatek,eeprom-file"] for v in nodes.values() if "mediatek,eeprom-file" in v]
    require(eeprom == [expected_eeprom], f"Wrong MT7993 EEPROM request for {board}")
    if board != "zte_g100p-17n6":
        return
    pon = nodes.get("/soc/ethernet@19000000/pon", {})
    require(pon.get("zte,symmetric-10g-bosa") == b"" and
            pon.get("zte,supported-pon-modes") == b"xgpon\0xgspon\0" + b"10gepon_sym\0",
            "Incorrect N6 optical mode selection")
    require(nodes.get("/aliases", {}).get("i2c0") == b"/soc/i2c@14f03000\0" and
            nodes.get("/soc/i2c@14f03000", {}).get("status") == b"okay\0",
            "N6 optical I2C0 is not enabled")
    if transit:
        require(pon.get("status") == b"disabled\0" and "txp-gpios" not in pon and
                not any(p.endswith("/pon-power-hog") for p in nodes) and
                nodes.get("/gpio-leds", {}).get("status") == b"disabled\0",
                "N6 transit must leave optical power, TX and LED lines unclaimed")
    else:
        require(pon.get("status", b"okay\0") == b"okay\0", "Disabled N6 PON port")
        eth = nodes.get("/soc/ethernet@19000000", {})
        require(eth.get("zte,companion-fttr") == b"" and eth.get("zte,companion-miniolt") == b"",
                "N6 non-transit DTB missing zte,companion-fttr / zte,companion-miniolt")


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
    check_dtb(tree(parts["fdt"]), board, transit)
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
        mode = int(cpio[off+14:off+22], 16)
        size = int(cpio[off+54:off+62], 16)
        count = int(cpio[off+94:off+102], 16)
        off += 110
        require(count and cpio[off+count-1:off+count] == b"\0", "Invalid cpio name")
        name = cpio[off:off+count-1].decode().removeprefix("./")
        off = (off + count + 3) & ~3
        require(off + size <= len(cpio), "Invalid cpio payload")
        if name == "TRAILER!!!":
            break
        if name in ("init", "sbin/sysupgrade", "usr/sbin/nandwrite", "usr/bin/usign",
                    "usr/sbin/zwrt-env-init-cfg", "usr/sbin/zwrt-boot-main",
                    "usr/sbin/zwrt-boot-rescue", "usr/sbin/zwrt-boot-stock",
                    "etc/init.d/g100s-boot-confirm"):
            require((mode & 0o111) == 0o111, f"Transit file not executable: {name} ({oct(mode & 0o7777)})")
        if size:
            files[name] = cpio[off:off+size]
        off = (off + size + 3) & ~3
    for name in ("init", "sbin/sysupgrade", "usr/sbin/nandwrite", "usr/bin/usign", "rom/" + OTA_KEY, KEY):
        require(name in files, f"Missing transit {name}")
    return files[KEY], files, parts["kernel_digest"]


def manifest(path):
    packages = {}
    for line in path.read_text().splitlines():
        name, sep, version = line.partition(" - ")
        require(sep and name and version and name not in packages, f"Bad manifest line: {line}")
        packages[name] = version
    for name in ("kernel", COMPANION, "kmod-mt7996e", "kmod-zte-npu", "kmod-zte-npu-pon",
                 "kmod-cfg80211", "kmod-mac80211", "kmod-nf-flow", "kmod-nft-offload", "wpad-openssl",
                 "hostapd-common", "wifi-scripts",
                 "usteer", "zte-core", "ferro-web", "ferro-base-defaults", "zte-miniolt",
                 "netifd", "kmod-npu-tun", "rpcd", "uhttpd",
                 "zte-pon-core", "zte-pon-tools", "zte-pon-runtime",
                 "zte-sqm-runtime", "zte-wifi7-runtime", "zte-roam-runtime", "zte-iptv-runtime",
                 "zte-iptv-omcproxy", "zte-iptv-msd",
                 "zmeshd", "zmeshd-ir", "zmesh-ctl", "zmesh-agent",
                 "odhcpd-ipv6only",
                 "sqm-npu-policy", "ksmbd-server", "kmod-fs-ksmbd",
                 "ttyd", "libwebsockets-full", "openssl-util",
                 "usign", "curl", "ca-bundle"):
        require(name in packages, f"Missing package {name}")
    for opt_pkg in sorted(ROM_EXCLUDED_OPTIONAL_PACKAGES):
        require(opt_pkg not in packages, f"Optional feed-only package should not be baked into ROM: {opt_pkg}")
    require(any(p == "libustream-openssl" or p.startswith("libustream-openssl") for p in packages),
            "Missing package libustream-openssl*")
    require(re.fullmatch(r"[0-9.]+~[0-9a-f]{32}-r[0-9]+", packages["kernel"]),
            "Bad kernel ABI version in manifest")
    require("kmod-tun" not in packages, "kmod-tun conflicts with kmod-npu-tun")
    for pkg_name in packages:
        require(not pkg_name.startswith(("luci", "istoreos-", "liblua", "liblucihttp")),
                f"Forbidden legacy LuCI/iStoreOS/Lua package in pure FerroOS 6.1.0 manifest: {pkg_name}")
    for forbidden in ("quickstart", "taskd", "lua", "libuci-lua", "luabitop", "libubus-lua",
                      "cgi-io", "uhttpd-mod-ubus", "rpcd-mod-luci", "rpcd-mod-rrdns",
                      "rpcd-mod-file", "rpcd-mod-iwinfo", "rpcd-mod-ucode",
                      "ucode-mod-html", "ucode-mod-lua", "samba4-server", "unishare"):
        require(forbidden not in packages, f"Forbidden legacy package in manifest: {forbidden}")
    for feed_only in sorted(FEED_COMPAT_PACKAGES):
        require(feed_only not in packages, f"Feed-only compat package in ROM manifest: {feed_only}")
    # Kernel and in-tree Linux kmods share LINUX_RELEASE for this build;
    # out-of-tree kmod-mac80211 and kmod-mt7996e
    # carry their own package release counters.
    for name, minimum in (("kernel", 31), ("kmod-zte-npu", 31), ("kmod-zte-npu-pon", 31),
                          ("kmod-zte-zx279201", 31), ("kmod-nf-flow", 31),
                          ("kmod-nft-offload", 31), ("kmod-npu-tun", 31),
                          ("kmod-fs-ksmbd", 31),
                          ("kmod-fs-cifs", 31), ("kmod-fs-netfs", 31),
                          ("kmod-fs-ntfs3", 31),
                          ("kmod-mt7996e", 33), ("kmod-cfg80211", 16), ("kmod-mac80211", 16),
                          ("wpad-openssl", 21),
                          ("hostapd-common", 21), ("wifi-scripts", 8),
                          ("usteer", 5), ("zte-core", 1), ("ferro-web", 1), ("zte-miniolt", 6),
                          ("netifd", 3), ("firewall4", 7), ("zte-pon-core", 19), ("zte-pon-tools", 19),
                          ("zte-pon-runtime", 16), ("zte-sqm-runtime", 22),
                          ("zte-wifi7-runtime", 22), ("zte-roam-runtime", 5),
                          ("zte-iptv-runtime", 15), ("zte-iptv-omcproxy", 7),
                          ("sqm-npu-policy", 31), ("zte-iptv-msd", 6),
                          ("zmeshd", 17), ("zmeshd-ir", 17), ("zmesh-ctl", 17),
                          ("zmesh-agent", 8),
                          ("zte-fttrd", 23), ("ferro-ipsec-gw", 7), ("nftables-json", 4),
                          ("strongswan-mod-x509", 1), ("odhcpd-ipv6only", 3)):
        suffix = re.search(r"(?:^|-r)(\d+)$", packages[name])
        require(suffix and int(suffix[1]) >= minimum, f"Stale package {name}: {packages[name]}")
    require(packages["zte-core"].startswith(VERSION + "-r") and
            packages["ferro-web"].startswith(VERSION + "-r"),
            "zte-core and ferro-web are not from the FerroOS 6.1.0 release")
    return packages


def check_ui_helpers(listing, read):
    """An intact script without the executable bit cannot serve LuCI."""
    for name in (*HELPERS, CORE, TTYD_BIN):
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name)]
        require(len(rows) == 1 and rows[0][:2] == ["-rwxr-xr-x", "0/0"],
                f"Missing or unsafe LuCI executable: {name}")
    for name in CORE_LINKS:
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name + " -> zte-core")]
        require(len(rows) == 1 and rows[0][:2] == ["lrwxrwxrwx", "0/0"],
                f"Missing or incorrect zte-core symlink: {name}")
    for name in CORE_REL_LINKS:
        rows = [row.split() for row in listing.splitlines()
                if row.endswith(" squashfs-root/" + name + " -> ../sbin/zte-core")]
        require(len(rows) == 1 and rows[0][:2] == ["lrwxrwxrwx", "0/0"],
                f"Missing or incorrect zte-core relative symlink: {name}")
    core_bin = read(CORE)
    require(len(core_bin) >= 64 and core_bin[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<H", core_bin, 18)[0] == 183,
            "Invalid aarch64 ELF64 zte-core binary")
    require(b"ld-musl-aarch64.so.1" in core_bin, "zte-core must be dynamically linked against musl")
    require(b"migrate-lowlat.undo" in core_bin, "Missing transactional migrate-lowlat in zte-core")
    for marker in (b"ZTE_RS_ENGINE", b"alarm_loss", b"--if-active",
                   b"/var/run/sqm-npu-time-synced", b"oam_churning_cnt", b"cpupin",
                   b"zte-wifi7-v2", b"original_aps_ready", b"offload_summary", b"zcam_used", b"zte-home-stats.json",
                   b"ferro-upgrade", b"ferro-migrate", b"ferro-pkg-restore",
                   b"ferro-ipsec", b"ferro-ops",
                   b"ferro-manifest.json", b"pkg-restore-state.json"):
        require(marker in core_bin, f"Missing Rust/Wave 1 feature in zte-core: {marker!r}")
    # Rust packs non-NUL-terminated string literals back-to-back in .rodata, so
    # adjacent "mesh-" + "MLO" literals can appear as b"mesh-MLO" without any
    # legacy "-MLO" SSID suffix in source.
    require(not re.search(rb"(?<!mesh)-MLO", core_bin),
            "Legacy -MLO suffix marker found in zte-core")
    for name in HELPERS:
        require(read(name).startswith(b"#!"), f"Bad interpreter: {name}")
    mount_ntfs = read("sbin/mount.ntfs")
    require(re.match(rb"^#!/bin/sh(?:[ \t].*)?\r?\n", mount_ntfs),
            "Bad POSIX shebang in sbin/mount.ntfs")
    mount_ntfs_code = "\n".join(
        line.split("#", 1)[0]
        for line in mount_ntfs.decode("utf-8", errors="replace").splitlines()[1:]
    )
    require(
        re.search(
            r"(?:^|[;\n|&({]\s*)(?:/sbin/)?modprobe(?:\s+-[A-Za-z]+)*\s+ntfs3(?:\s|$|[;&|)])",
            mount_ntfs_code,
        ),
        "sbin/mount.ntfs must execute `modprobe ntfs3` on demand",
    )
    expected = [b"mt7996e", b"zte_woe_en=1", b"zte_mld5_direct=1",
                b"zte_mld5_all=1", b"zte_mld5_mlo=1", b"zte_mld2=1", b"zte_mru=1"]
    require(read("etc/modules.d/mt7996e").split() == expected,
            "Missing WOE module parameter or unexpected options")
    ferroos_cfg = read("etc/config/ferroos")
    require(b"config migration 'migration'" in ferroos_cfg and b"option schema_version '0'" in ferroos_cfg,
            "Missing FerroOS 6.0 schema_version baseline in etc/config/ferroos")
    mig_early = read("etc/uci-defaults/13-ferro-migrate-early")
    require(b"/usr/sbin/ferro-migrate run --phase early" in mig_early,
            "Missing ferro-migrate early hook in etc/uci-defaults/13-ferro-migrate-early")
    mig_main = read("etc/uci-defaults/95-ferro-migrate")
    require(b"/usr/sbin/ferro-migrate run --phase main" in mig_main,
            "Missing ferro-migrate main hook in etc/uci-defaults/95-ferro-migrate")
    pkg_iface = read("etc/hotplug.d/iface/98-ferro-pkg-restore")
    require(b"/usr/sbin/ferro-pkg-restore run --reason iface" in pkg_iface,
            "Missing ferro-pkg-restore iface hotplug trigger")
    pkg_ntp = read("etc/hotplug.d/ntp/98-ferro-pkg-restore")
    require(b"/usr/sbin/ferro-pkg-restore run --reason ntp" in pkg_ntp,
            "Missing ferro-pkg-restore ntp hotplug trigger")
    restore_bin = read("usr/sbin/restore-user-packages")
    require(b"/usr/sbin/ferro-pkg-restore run --reason boot" in restore_bin,
            "Missing ferro-pkg-restore delegation in usr/sbin/restore-user-packages")
    restore_init = read("etc/init.d/restore-user-packages")
    require(b"START=99" in restore_init and b"/usr/sbin/ferro-pkg-restore run --reason boot" in restore_init,
            "Missing ferro-pkg-restore procd boot service in etc/init.d/restore-user-packages")
    require(b"/usr/sbin/ferro-upgrade unpack --mode preinit" in read("lib/preinit/80_mount_root"),
            "Missing ferro-upgrade preinit unpack delegation in lib/preinit/80_mount_root")
    require(b"/usr/sbin/ferro-migrate preinit-mru" in read("lib/preinit/91_zte_mru"),
            "Missing ferro-migrate preinit-mru delegation in lib/preinit/91_zte_mru")
    for path, markers in (("usr/sbin/wpad", (b"mld_link_id", b"mld_sta", b"dtim_period",
                                            b"uapsd_advertisement_enabled")),
                          ("sbin/usteerd", (b"mld_band_steering", b"link_usable")),
                          ("etc/init.d/usteer", (b"mld_band_steering",))):
        content = read(path)
        require(all(s in content for s in markers), f"Missing per-link support in {path}")
    cpufreq_init = read("etc/init.d/cpufreq")
    require(b"/usr/sbin/ferro-ops cpufreq-apply" in cpufreq_init and b"1400000" not in cpufreq_init,
            "Missing ferro-ops cpufreq-apply delegation or unsafe cap in etc/init.d/cpufreq")
    boot_confirm = read("etc/init.d/g100s-boot-confirm")
    require(b"/usr/sbin/zte-ota boot-watchdog" in boot_confirm,
            "Missing unified zte-ota boot-watchdog delegation in etc/init.d/g100s-boot-confirm")
    ota_confirm = read("etc/init.d/zte-ota-confirm")
    require(b"/usr/sbin/zte-ota boot-watchdog" in ota_confirm and b"--ota-only" not in ota_confirm,
            "etc/init.d/zte-ota-confirm must invoke full zte-ota boot-watchdog (without --ota-only)")
    pon_mac_init = read("etc/init.d/zte-pon-mac")
    require(b"/usr/sbin/zte-ponctl apply-mac --sync-board" in pon_mac_init,
            "Missing zte-ponctl apply-mac --sync-board delegation in etc/init.d/zte-pon-mac")
    pond_init = read("etc/init.d/zte-pond")
    require(b"/usr/sbin/zte-pon-mgr prepare-start" in pond_init and
            b"/usr/sbin/zte-pon-mgr apply" in pond_init,
            "Missing zte-pon-mgr prepare-start/apply delegation in etc/init.d/zte-pond")
    require(b"exec /usr/sbin/ferro-ipsec" in read("usr/sbin/ipsec-gw-ctl"),
            "Missing ferro-ipsec delegation in usr/sbin/ipsec-gw-ctl")
    require(b"exec /usr/sbin/ferro-ipsec update" in read("usr/sbin/ipsec-gw-update"),
            "Missing ferro-ipsec update delegation in usr/sbin/ipsec-gw-update")
    require(b"/usr/sbin/ferro-ipsec watch" in read("etc/init.d/ferro-ipsec"),
            "Missing ferro-ipsec watch procd command in etc/init.d/ferro-ipsec")
    require(b"sqm-npu-time-synced" in read("etc/hotplug.d/ntp/30-sqm-npu-time-synced"),
            "Missing RTC-less NTP history hotplug script")
    sqm_cfg = read("etc/config/sqm-npu")
    require(b"114.114.114.114" in sqm_cfg and b"1.1.1.1" not in sqm_cfg,
            "Unexpected SQM default reflectors in etc/config/sqm-npu")
    lowlat_init = read("etc/init.d/g100s-lowlat")
    require(b"cpupin" in lowlat_init and b"aql_txq_limit" in lowlat_init and
            b"zx279133-pon" in lowlat_init,
            "Missing low-latency CPU0 pinning, PON IRQ, or AQL tuning in g100s-lowlat")
    fw4_hotplug = read("etc/hotplug.d/net/99-zte-wifi-fw4")
    require(b"!match(devname, /^zte-/)" in read("usr/share/ucode/fw4.uc"),
            "firewall4 fw4.uc must not exclude zte-mld* Wi-Fi 7 interfaces as zt* TUN devices")
    require(b"Automatically including" not in read("usr/share/ucode/fw4.uc"),
            "firewall4 fw4.uc must silence informational auto-include stderr notice")
    fttrd_init = read("etc/init.d/zte-fttrd")
    require(b'[ "$pid" = "$$" ] && return 1' in fttrd_init and b"/proc/$pid/exe" in fttrd_init,
            "zte-fttrd init script must exclude self PID and verify /proc/$pid/exe in fttr_pid_is_zte_fttrd")
    require(b"owner-lock check --stack zte-fttrd" in fttrd_init and
            b"owner-lock release --stack zte-fttrd" in fttrd_init,
            "zte-fttrd init script must delegate OLT owner mutex to zwrt-olt owner-lock")
    require(b"zte-mld[0-9]*" in fw4_hotplug and b"zx279133-pon" in fw4_hotplug and
            b"g100s-lowlat" in fw4_hotplug,
            "Missing zte-mld MLO, PON IRQ, or lowlat reload hook in 99-zte-wifi-fw4")
    for obsolete_defaults in (
        "etc/uci-defaults/09_istoreos",
        "etc/uci-defaults/41_upnp_force",
        "etc/uci-defaults/94-ferro-cpufreq-defaults",
        "etc/uci-defaults/95-ferro-mem-slim",
        "etc/uci-defaults/95-g100s-17n3-defaults",
        "etc/uci-defaults/96-ferro-apid",
        "etc/uci-defaults/96-g100s-wifi-mesh",
        "etc/uci-defaults/97-ferro-fw4-clean",
        "etc/uci-defaults/97-g100-zx201-conduit",
        "etc/uci-defaults/98-zte-ota-mirror-migrate",
        "etc/uci-defaults/99-zte-ota-cron",
        "etc/uci-defaults/99-zte-onu-network",
    ):
        require("squashfs-root/" + obsolete_defaults not in listing,
                f"Obsolete Wave 1 absorbed uci-defaults script still in ROM: {obsolete_defaults}")
    ttyd_bin = read(TTYD_BIN)
    require(len(ttyd_bin) >= 64 and ttyd_bin[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<H", ttyd_bin, 18)[0] == 183,
            "Invalid aarch64 ELF64 ttyd binary")
    require(b"ld-musl-aarch64.so.1" in ttyd_bin and b"libwebsockets.so" in ttyd_bin,
            "ttyd binary missing musl or libwebsockets runtime linkage")
    ttyd_rc = [row.split() for row in listing.splitlines()
               if row.endswith(" squashfs-root/etc/rc.d/S99ttyd -> ../init.d/ttyd")]
    require(len(ttyd_rc) == 1 and ttyd_rc[0][:2] == ["lrwxrwxrwx", "0/0"],
            "Missing or invalid /etc/rc.d/S99ttyd boot symlink")
    ttyd_init = read("etc/init.d/ttyd")
    require(b"USE_PROCD=1" in ttyd_init and b"procd_add_reload_trigger" in ttyd_init and
            b'[ -n "$interface" ] || return 1' in ttyd_init and
            b"/usr/libexec/zwrt-ttyd-reload check || exit 1" in ttyd_init,
            "Invalid or unguarded etc/init.d/ttyd procd trigger script")
    ttyd_cfg = read("etc/config/ttyd")
    require(b"config ttyd" in ttyd_cfg and b"@lan" in ttyd_cfg,
            "Missing default LAN binding in etc/config/ttyd")
    ttyd_reload = read("usr/libexec/zwrt-ttyd-reload")
    require(b"/etc/init.d/ttyd" in ttyd_reload and b"resolve_logical_device" in ttyd_reload,
            "Missing ttyd reload guard helper")
    require(b"zx279133_pvt" in read("sbin/cpuinfo"),
            "Missing zx279133_pvt sensor preference in sbin/cpuinfo")
    distfeeds = read("etc/apk/repositories.d/distfeeds.list")
    require(b"/base/packages.adb" in distfeeds and b"/targets/zte/zx279133/" not in distfeeds,
            "ROM distfeeds.list contains 404 targets/zte/zx279133 entry or lacks base feed")
    require(read("etc/zwrt_version").strip() == VERSION.encode(),
            "Missing or unexpected etc/zwrt_version (expected 6.1.0)")
    version_code = f"FerroOS-{VERSION}"
    openwrt_rel = read("etc/openwrt_release").decode("utf-8", errors="replace")
    require(re.search(rf"^DISTRIB_DESCRIPTION=.*{re.escape(version_code)}'?\s*$", openwrt_rel, re.M),
            f"Stale DISTRIB_DESCRIPTION in etc/openwrt_release (expected {version_code})")
    require(read("etc/openwrt_version").strip() == version_code.encode(),
            f"Stale etc/openwrt_version (expected {version_code})")
    os_release = read("usr/lib/os-release").decode("utf-8", errors="replace")
    require(re.search(rf'^OPENWRT_RELEASE="[^"]*{re.escape(version_code)}"\s*$', os_release, re.M),
            f"Stale OPENWRT_RELEASE in usr/lib/os-release (expected {version_code})")
    series = ".".join(VERSION.split(".")[:2])
    require(f"FerroOS {series} · 铁核 · ZFP V4.0".encode() in read("etc/banner"),
            "Stale FerroOS banner in base-files")
    dhcp_fp = read("etc/hotplug.d/dhcp/25-ferro-dhcp-fp")
    require(b"/usr/sbin/ferro-ops dhcp-fp" in dhcp_fp,
            "Missing or invalid etc/hotplug.d/dhcp/25-ferro-dhcp-fp")
    root_idx = read("www/index.html")
    require(b"/ferro/" in root_idx and b"location.replace" in root_idx,
            "Missing / -> /ferro/ instant redirect in www/index.html")
    ferro_idx = read("www/ferro/index.html")
    require(b"FerroOS 6.1.0" in ferro_idx and b"./main.js" in ferro_idx,
            "Missing FerroOS 6.1.0 cockpit www/ferro/index.html")
    require(any(row.endswith(" squashfs-root/usr/lib/rpcd/zte-pon.so") for row in listing.splitlines()),
            "Missing usr/lib/rpcd/zte-pon.so required by ferro-apid ubus zte.pon home")
    require(not any(x in listing for x in (
                    "squashfs-root/www/cgi-bin/luci", "squashfs-root/www/luci-static/",
                    "squashfs-root/usr/lib/lua/", "squashfs-root/usr/share/ucode/luci/",
                    "squashfs-root/usr/share/luci/", "squashfs-root/usr/share/quickstart/",
                    "squashfs-root/etc/init.d/quickstart", "squashfs-root/usr/libexec/rpcd/luci.")),
            "Forbidden legacy LuCI/iStoreOS runtime artifact present in pure FerroOS 6.1.0 ROM")
    for mod in sorted(FORBIDDEN_AUTOLOAD_MODULES):
        pattern = mod.replace("_", "[-_]")
        require(not re.search(rf"squashfs-root/etc/modules(?:-boot)?\.d/\S*{pattern}\b", listing),
                f"Unconditional {mod} autoload")
    for row in listing.splitlines():
        if " squashfs-root/" not in row:
            continue
        head, rel = row.split(" squashfs-root/", 1)
        if head.split()[0].startswith("d"):
            continue
        path = rel.split(" -> ", 1)[0]
        if path.startswith(("etc/modules.d/", "etc/modules-boot.d/")):
            raw = read(path).decode("utf-8", errors="replace")
            for line in raw.splitlines():
                code = line.split("#", 1)[0].strip()
                if not code:
                    continue
                mod = normalize_module_token(code.split()[0])
                require(mod not in FORBIDDEN_AUTOLOAD_MODULES,
                        f"Unconditional {mod} autoload in {path}")
    oaf_db = read("usr/share/sqm-npu/oaf.db")
    require(oaf_db.startswith(b"ZOAF") and len(oaf_db) >= 8000, "Missing or truncated ZOAF v2 oaf.db")


def check_rootfs_permissions(listing):
    """Non-root daemons (ubusd, jailed hostapd/wpa_supplicant) need traversable system dirs."""
    entries = {}
    for row in listing.splitlines():
        if " squashfs-root/" not in row:
            continue
        head, rel = row.split(" squashfs-root/", 1)
        parts = head.split()
        if len(parts) < 2:
            continue
        path = rel.split(" -> ", 1)[0]
        entries[path] = (parts[0], parts[1])
    for path in WORLD_DIRS:
        mode, owner = entries.get(path, ("", ""))
        require(owner == "0/0" and re.fullmatch(r"dr[w-]xr[w-]xr-x", mode),
                f"Unsafe rootfs directory mode: {path} ({mode} {owner})")
    for path in WORLD_FILES:
        mode, owner = entries.get(path, ("", ""))
        require(owner == "0/0" and re.fullmatch(r"-r[w-][x-]r[w-][x-]r-[x-]", mode),
                f"Unsafe rootfs file mode: {path} ({mode} {owner})")
    for path, (mode, owner) in entries.items():
        if mode.startswith("d") and path.startswith(WORLD_DIR_PREFIXES):
            require(owner == "0/0" and re.fullmatch(r"dr[w-]xr[w-]xr-x", mode),
                    f"Unsafe rootfs subdirectory mode: {path} ({mode} {owner})")
        elif mode.startswith("-") and path.startswith(("usr/share/luci/menu.d/", "usr/share/rpcd/acl.d/")) and path.endswith(".json"):
            require(owner == "0/0" and re.fullmatch(r"-r[w-][x-]r[w-][x-]r-[x-]", mode),
                    f"Unsafe LuCI/RPCD metadata mode: {path} ({mode} {owner})")


def check_metadata(meta, board):
    require(ota_signing()["image_board"](meta) == board.replace("_", ",") and
            meta.get("version", {}).get("board") == board and
            meta["compat_version"] == BOARDS[board][0], "Wrong fwtool target/compatibility")


def sysupgrade(path, board):
    data = path.read_bytes()
    # A newly appended native ucert trailer wraps the metadata. Its CRC is not a signature.
    while len(data) >= 24:
        magic, crc, kind, length = struct.unpack(">4I", data[-16:])
        if kind:
            break
        require(magic == 0x46577830 and 16 < length <= len(data) and
                zlib.crc32(data[:-16]) ^ 0xffffffff == crc, "Bad outer fwtool record")
        data = data[:-length]
    magic, crc, kind, length = struct.unpack(">4I", data[-16:])
    require(magic == 0x46577830 and kind == 0x01000000 and 24 < length <= len(data)
            and zlib.crc32(data[:-16]) ^ 0xffffffff == crc, "Invalid fwtool trailer or CRC")
    meta = json.loads(data[-length+8:-16], object_pairs_hook=ota_signing()["unique"])
    check_metadata(meta, board)
    version = meta["version"]
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        base = "sysupgrade-" + board + "/"
        names = archive.getnames()
        require(all(name == base[:-1] or name.startswith(base) for name in names),
                "Foreign board in sysupgrade tar")
        for name in ("CONTROL", "kernel", "root"):
            require(names.count(base+name) == 1 and archive.getmember(base+name).isfile(),
                    f"Bad tar member: {name}")
        require(archive.extractfile(base+"CONTROL").read().strip() == ("BOARD=" + board).encode(),
                "Wrong sysupgrade CONTROL board")
        root = archive.getmember(base+"root")
        require(data[root.offset_data:root.offset_data+4] == b"hsqs" and
                root.offset_data + root.size <= len(data)-length, "Invalid squashfs")
        parts = fit(archive.extractfile(base+"kernel").read(), board, False)
    def read(name):
        return subprocess.check_output(["unsquashfs", "-processors", "1", "-offset",
                                        str(root.offset_data), "-cat", str(path), name])
    listing = subprocess.check_output(["unsquashfs", "-processors", "1", "-offset",
                                       str(root.offset_data), "-lln", str(path)], text=True)
    check_ui_helpers(listing, read)
    check_rootfs_permissions(listing)
    return version["revision"], read(KEY), read, parts["kernel_digest"]


# The NPU and mt7996e must agree on the generation-fenced PS interface.
MLD_LEASE_SYMBOLS = (b"zte_wifi_mld_generation", b"zte_wifi_mld_ps_set_gen")


def check_npu(module):
    for export in (b"zte_wifi_mld5_add", b"zte_wifi_mld5_remove", b"zte_nppt_wifi_peer_port",
                   b"zte_wifi_mld_add", b"zte_wifi_mld_ps_set", *MLD_LEASE_SYMBOLS):
        require(export + b"\0" in module, f"Missing NPU export: {export!r}")
    for param in (b"woe_txd_len", b"woe_desc_mode", b"woe_ring_regs"):
        require(b"parmtype=" + param + b":" not in module, f"Debug npu.ko: {param.decode()}")


def normalize_module_token(token):
    name = token.rsplit("/", 1)[-1]
    for suffix in (".ko.xz", ".ko.gz", ".ko.zst", ".ko"):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            break
    return name.replace("-", "_")


def parse_elf64_ko(path, data):
    """Validate an uncompressed ELF64 LE ET_REL EM_AARCH64 kernel module without .BTF."""
    require(len(data) >= 64, f"Truncated ELF header: {path}")
    require(data[:4] == b"\x7fELF", f"Invalid ELF magic: {path}")
    require(data[4] == 2, f"Expected ELF64 module: {path}")
    require(data[5] == 1, f"Expected little-endian ELF module: {path}")
    require(data[6] == 1, f"Invalid ELF ident version: {path}")
    (e_type, e_machine, e_version, _e_entry, _e_phoff, e_shoff, _e_flags,
     e_ehsize, _e_phentsize, _e_phnum, e_shentsize, e_shnum, e_shstrndx) = (
        struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    )
    require(e_type == 1, f"Expected ET_REL module (got {e_type}): {path}")
    require(e_machine == 183, f"Expected EM_AARCH64 module (got {e_machine}): {path}")
    require(e_version == 1 and e_ehsize == 64 and e_shentsize == 64,
            f"Invalid ELF64 header geometry: {path}")
    require(64 <= e_shoff <= len(data), f"Invalid ELF section header offset: {path}")
    if e_shnum == 0:
        require(e_shoff + e_shentsize <= len(data), f"Truncated ELF section 0: {path}")
        e_shnum = struct.unpack_from("<Q", data, e_shoff + 32)[0]
        require(e_shnum > 0, f"Empty ELF section table: {path}")
    require(e_shnum <= (len(data) - e_shoff) // e_shentsize,
            f"ELF section header table out of bounds: {path}")
    if e_shstrndx == 0xFFFF:
        e_shstrndx = struct.unpack_from("<I", data, e_shoff + 40)[0]
    require(0 < e_shstrndx < e_shnum, f"Invalid ELF shstrndx ({e_shstrndx}): {path}")

    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + idx * e_shentsize)
        for idx in range(e_shnum)
    ]
    shstr = shdrs[e_shstrndx]
    require(shstr[1] == 3 and shstr[4] <= len(data) and shstr[5] <= len(data) - shstr[4],
            f"Invalid .shstrtab section: {path}")
    shstrtab = data[shstr[4]:shstr[4] + shstr[5]]

    sections = {}
    for idx, shdr in enumerate(shdrs):
        sh_name, sh_type, _flags, _addr, sh_offset, sh_size = shdr[:6]
        require(sh_name < len(shstrtab), f"Section name offset out of bounds: {path}")
        end = shstrtab.find(b"\0", sh_name)
        require(end != -1, f"Unterminated section name in .shstrtab: {path}")
        sec_name = shstrtab[sh_name:end]
        if idx > 0 and sh_type != 8:  # SHT_NOBITS
            require(sh_offset <= len(data) and sh_size <= len(data) - sh_offset,
                    f"Section {sec_name!r} out of bounds: {path}")
        sections.setdefault(sec_name, []).append((sh_type, sh_offset, sh_size))
    require(b".BTF" not in sections, f"Unexpected .BTF section in ROM module: {path}")
    return sections


def parse_modinfo(path, data, sections):
    entries = sections.get(b".modinfo", ())
    require(len(entries) == 1, f"Expected exactly one .modinfo section in {path}")
    sh_type, sh_offset, sh_size = entries[0]
    require(sh_type == 1 and sh_size > 0, f"Invalid .modinfo section in {path}")
    info = {}
    for item in data[sh_offset:sh_offset + sh_size].split(b"\0"):
        if not item:
            continue
        key, sep, value = item.partition(b"=")
        require(sep and key, f"Malformed .modinfo entry in {path}")
        info.setdefault(key, []).append(value)
    return info


def check_module_modinfo(path, data, name, release):
    sections = parse_elf64_ko(path, data)
    info = parse_modinfo(path, data, sections)
    expected_name = name.replace("-", "_").encode("ascii")
    expected_vermagic = f"{release} {VERMAGIC_SUFFIX}".encode("ascii")
    require(info.get(b"name") == [expected_name],
            f"Wrong .modinfo name in {path}: {info.get(b'name')!r} != {[expected_name]!r}")
    vermagics = info.get(b"vermagic")
    require(vermagics is not None and len(vermagics) == 1 and
            vermagics[0].rstrip(b" ") == expected_vermagic,
            f"Wrong .modinfo vermagic in {path}: {vermagics!r} != {[expected_vermagic]!r}")


def module_data(path, data):
    if path.endswith(".xz"):
        data = lzma.decompress(data, memlimit=128 << 20)
    elif path.endswith(".gz"):
        data = gzip.decompress(data)
    elif path.endswith(".zst"):
        data = subprocess.check_output(["zstd", "-dqc"], input=data)
    parse_elf64_ko(path, data)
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
        check_module_modinfo(path, module, name, release)


def check_rescue_lan1(files, read, release):
    require(files.get(BOOT) == b"../modules.d/29-zte-zx279201",
            "Recovery image is missing the LAN1 boot link")
    require(files.get(AUTOLOAD) == read(AUTOLOAD),
            "Recovery LAN1 autoload differs from sysupgrade")
    for name in COMPANION_MODULES:
        path = module_path(files, release, name)
        require(module_data(path, files[path]) == module_data(path, read(path)),
                f"Recovery LAN1 module differs from sysupgrade: {name}")


def check_board_gates(board, read, files):
    """The shared rootfs and each rescue image must dispatch this identity."""
    identity = board.replace("_", ",").encode()
    for path in ("lib/preinit/05_zte_ubi_overlay_prepare", "lib/upgrade/platform.sh",
                 "lib/upgrade/zte-g100-image.sh"):
        require(identity in read(path) and identity in files.get(path, b""),
                f"Missing {board} normal or rescue board gate: {path}")
    expected_fw = (
        b"mediatek/mt7996/g100p-17n6-eeprom.bin"
        if board == "zte_g100p-17n6"
        else b"mediatek/mt7996/g100s-17n3-eeprom.bin"
    )
    caldata = read("etc/hotplug.d/firmware/11-mt76-caldata")
    require(all(s in caldata for s in (identity, expected_fw, b"mount_jffs2_ro", b"/caldata", b"7680", b"9379")),
            f"Missing {board} factory EEPROM extraction")
    preinit_cal = read("lib/preinit/92_zte_mt76_caldata")
    require(all(s in preinit_cal for s in (identity, expected_fw, b"11-mt76-caldata")),
            f"Missing {board} preinit EEPROM staging")
    require(files.get("rom/" + OTA_KEY) == read(OTA_KEY) and
            files.get("usr/bin/usign", b"").startswith(b"\x7fELF"),
            f"{board} transit signature verification unavailable")


def check_board(directory, board, public=None, expected_build=None, signed=False,
                fs_module_digests=None):
    base = RELEASE_STEMS[board]
    sysfile = directory / (base + ".bin")
    packages = manifest(directory / (base + ".manifest"))
    revision, key, read, system_kernel = sysupgrade(sysfile, board)
    build = check_ota_payload(read, public, expected_build)
    if signed:
        check_release_revision(read, revision, build)
        desc = ota_signing()["verify_image"](sysfile, public)
        require((desc["board"], desc["version"], desc["build_id"], desc["release_sequence"]) ==
                (board.replace("_", ","), WIRE_VERSION, build, SEQUENCE), "Descriptor does not match ROM")
    check_companion(read, packages)
    transit = directory / (base + "-transit.itb")
    transit_key, files, rescue_kernel = transit_info(transit.read_bytes(), board)
    require(system_kernel == rescue_kernel, "Transit kernel does not match sysupgrade")
    require(key == transit_key, "Transit key does not match sysupgrade")
    check_board_gates(board, read, files)
    # The small wired-only recovery system intentionally omits wireless.
    # Validate the installed Wi-Fi stack in the normal squashfs.
    release = packages["kernel"].split("~")[0]
    check_rescue_lan1(files, read, release)
    for name, pkg in (("mt76", "mt76-core"), ("mt76-connac-lib", "mt76-connac"),
                      ("mt7996e", "mt7996e")):
        listed = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{pkg}.list").decode().splitlines()}
        driver = module_path(listed, release, name)
        data = module_data(driver, read(driver))
        check_module_modinfo(driver, data, name, release)
        if name == "mt7996e":
            require(b"g100_mld_woe=direct\0" in data and b"g100_mld_woe=trial\0" not in data,
                    "Mismatched MLD direct profile in mt7996e.ko and preserved-config defaults")
            for diagnostic in (b"zte_woe_inject", b"zte_woe_dbg", b"zte_woe_rx_off", b"zte_prof"):
                require(diagnostic not in data, "Experimental RX or profiling control in driver")
            for marker in (b"zte_woe_en:", b"zte_mru:", b"zte,g100s-17n3", b"zte,g100p-17n3-256m",
                           b"zte,g100p-17n6",
                           b"mld5_ptk_ready=%u woe_vport=%u", b"zte_mld5_mlo:",
                           b"zte_mld5_direct:", b"zte_mld5_all:", b"zte_mld2:",
                           b"ps_sync_sleep=%u ps_sync_wake=%u ps_active=%u",
                           b"mlo_fl=%u host_cross=%u host_fl_cross=%u hw_cross_band=%u",
                           b"data_txs=%u data_6m=%u data_eht=%u",
                           b"no_try=%u no_try_ps=%u",
                           b"ps_gate: rx=", b"ps_drain: capped=", b"ps_timing: queue_max_us=",
                           b"wake_suppressed=%u", *(symbol + b"\0" for symbol in MLD_LEASE_SYMBOLS),
                           b"ieee80211_sta_ps_backlog\0",
                           b"zte_wifi_mld_add\0",
                           b"WOE disabled after reset, using native TX",
                           b"zte_wifi_mld5_add\0", b"zte_wifi_mld5_remove\0"):
                require(marker in data, f"Missing G100 driver feature: {marker!r}")
    module = module_path(files, release, "npu")
    npu = module_data(module, read(module))
    require(npu == module_data(module, files[module]), "Transit NPU mismatch")
    check_module_modinfo(module, npu, "npu", release)
    check_npu(npu)
    require(b"ps_changes=" in npu, "No per-port WOE sleep gate counters")
    require(b"retire_stage=" in npu, "No MLD output retirement diagnostics")
    for file, name in (("mac80211", "mac80211"), ("mt76-core", "mt76")):
        paths = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{file}.list").decode().splitlines()}
        path = module_path(paths, release, name)
        data = module_data(path, read(path))
        check_module_modinfo(path, data, name, release)
        require(b"ieee80211_txq_aql_pending\0" in data,
                f"Missing PS airtime interface: {name}")
        if name == "mac80211":
            for symbol in (b"ieee80211_sta_ps_aql_limit\0", b"ieee80211_sta_ps_backlog\0"):
                require(symbol in data, f"Missing PS drain interface: {symbol!r}")
    for pkg, modname in (("nf-flow", "nf_flow_table"), ("nft-offload", "nft_flow_offload")):
        listed = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{pkg}.list").decode().splitlines()}
        path = module_path(listed, release, modname)
        mod_elf = module_data(path, read(path))
        check_module_modinfo(path, mod_elf, modname, release)
        require(b"BCM-NAT\0" in mod_elf, f"Missing 984 BCM-NAT flowtable coexistence in {modname}.ko")
    for name, pkg in ON_DEMAND_FS_MODULES:
        listed = {row.lstrip("/") for row in read(f"lib/apk/packages/kmod-{pkg}.list").decode().splitlines()}
        path = module_path(listed, release, name)
        mod_elf = module_data(path, read(path))
        check_module_modinfo(path, mod_elf, name, release)
        if fs_module_digests is not None:
            fs_module_digests[(name, pkg)] = hashlib.sha256(mod_elf).hexdigest()
    return revision, key, packages, system_kernel, build


def check_feed(directory, apk, key, packages, rom_fs_digests=None):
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
        is_kmod = name == "kernel" or name.startswith("kmod-")
        is_compat = name in FEED_COMPAT_PACKAGES
        is_optional = name in FEED_OPTIONAL_PACKAGES
        require(name not in versions and (is_kmod or is_compat or is_optional)
                and "/" not in name+ver and name != "kmod-tun", "Invalid kmod index entry")
        if name.startswith("kmod-"):
            require("kernel=" + packages["kernel"] in row["depends"], f"ABI mismatch: {name}")
        elif is_compat:
            require(row.get("arch") == "aarch64_cortex-a53" and
                    not any(d.startswith("kernel=") for d in row.get("depends", ())),
                    f"Unexpected compat package metadata: {name}")
        elif is_optional:
            require(row.get("arch") in ("aarch64_cortex-a53", "noarch") and
                    not any(d.startswith("kernel=") for d in row.get("depends", ())),
                    f"Unexpected optional package metadata: {name}")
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
    require(FEED_COMPAT_PACKAGES <= versions.keys(),
            f"Missing feed compat packages: {sorted(FEED_COMPAT_PACKAGES - versions.keys())}")
    require(FEED_OPTIONAL_PACKAGES <= versions.keys() and "kmod-fs-btrfs" in versions,
            f"Missing optional feed packages: {sorted((FEED_OPTIONAL_PACKAGES | {'kmod-fs-btrfs'}) - versions.keys())}")
    if rom_fs_digests is not None:
        release = packages["kernel"].split("~")[0]
        with tempfile.TemporaryDirectory() as tmp:
            key_dir = Path(tmp) / "keys"
            key_dir.mkdir()
            (key_dir / "public-key.pem").write_bytes(key)
            for name, pkg in ON_DEMAND_FS_MODULES:
                require((name, pkg) in rom_fs_digests, f"Missing ROM digest for {name}")
                apk_name = f"kmod-{pkg}"
                require(apk_name in versions, f"Missing feed APK for {apk_name}")
                apk_path = directory / f"{apk_name}-{versions[apk_name]}.apk"
                extract_dir = Path(tmp) / f"ex-{pkg}"
                extract_dir.mkdir()
                subprocess.run(
                    [apk, "extract", "--keys-dir", str(key_dir),
                     "--destination", str(extract_dir), str(apk_path)],
                    check=True, stdout=subprocess.DEVNULL,
                )
                extracted = {
                    p.relative_to(extract_dir).as_posix()
                    for p in extract_dir.rglob("*")
                    if p.is_file() and not p.is_symlink()
                }
                mod_rel = module_path(extracted, release, name)
                apk_mod_elf = module_data(mod_rel, (extract_dir / mod_rel).read_bytes())
                check_module_modinfo(mod_rel, apk_mod_elf, name, release)
                apk_digest = hashlib.sha256(apk_mod_elf).hexdigest()
                require(apk_digest == rom_fs_digests[(name, pkg)],
                        f"ROM vs feed APK SHA-256 mismatch for {name}: "
                        f"{rom_fs_digests[(name, pkg)]} != {apk_digest}")
    print(f"Verified {len(signed)} individual APK signatures")


def check_bridge_256m(directory, unified_desc, public):
    name = RELEASE_STEMS[BRIDGE_BOARD] + ".bin"
    bridge = directory / name
    require(bridge.is_file() and not bridge.is_symlink(), f"Missing 256M OTA bridge: {bridge}")
    bdesc = ota_signing()["verify_image"](bridge, public)
    require(
        (bdesc["board"], bdesc["compat_version"], bdesc["version"],
         bdesc["build_id"], bdesc["release_sequence"]) ==
        (BRIDGE_BOARD.replace("_", ","), BRIDGE_COMPAT, unified_desc["version"],
         unified_desc["build_id"], unified_desc["release_sequence"]),
        "256M OTA bridge metadata does not match unified 17N3 release",
    )
    for field in ("kernel_size", "kernel_sha256", "root_size", "root_sha256"):
        require(bdesc[field] == unified_desc[field],
                f"256M OTA bridge {field} differs from unified 17N3")
    return bdesc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path, nargs="?")
    parser.add_argument("--check-source-key", action="store_true", help="Validate the offline public key before building")
    parser.add_argument("--require-ota-pubkey", action="store_true", help="Require the pinned release key in all ROMs")
    parser.add_argument("--require-ota-signatures", action="store_true", help="Require signed sysupgrade images and pinned keys")
    parser.add_argument("--ota-manifest", type=Path, help="Verify final signed stable manifest, .sig and all signed artifacts")
    parser.add_argument("--expected-build-id", help="Require the exact source commit in all ROMs")
    parser.add_argument("--kmods", type=Path, help="Signed kmod feed with SHA256SUMS.txt")
    parser.add_argument("--apk", default="apk", help="Host apk v3 executable")
    parser.add_argument("--key-sha256", help="Trusted SHA256 of the DER-encoded APK public key")
    args = parser.parse_args()
    signed = bool(args.require_ota_signatures or args.ota_manifest)
    public = source_public_key() if args.require_ota_pubkey or args.check_source_key or signed else None
    if args.check_source_key:
        require(not args.release and not signed and not args.require_ota_pubkey,
                "--check-source-key is a separate preflight, not release verification")
        print("OTA source public key OK")
        return
    require(args.release is not None, "A release directory is required")
    required = {RELEASE_STEMS[board] + suffix for board in BOARDS
                for suffix in (".bin", ".manifest", "-transit.itb")}
    if signed:
        required.add(RELEASE_STEMS[BRIDGE_BOARD] + ".bin")
    checksums(args.release, required)
    first = None
    first_fs_digests = None
    for board in BOARDS:
        board_fs_digests = {}
        result = check_board(args.release, board, public, args.expected_build_id, signed,
                             fs_module_digests=board_fs_digests)
        require(first is None or first == result, "Boards differ in kernel, revision, key or manifest")
        require(first_fs_digests is None or first_fs_digests == board_fs_digests,
                "Boards differ in on-demand filesystem modules")
        first = result
        first_fs_digests = board_fs_digests
        print(f"{board}: sysupgrade, LAN1 modules and boot order, transit, manifest OK")
    _, key, packages, _, build = first
    if signed:
        unified_file = args.release / (RELEASE_STEMS["zte_g100s-17n3"] + ".bin")
        unified_desc = ota_signing()["verify_image"](unified_file, public)
        check_bridge_256m(args.release, unified_desc, public)
        print(f"{BRIDGE_BOARD}: zero-compile 256M OTA bridge signature & payload parity OK")
    if args.ota_manifest:
        check_signed_channel(args.ota_manifest, args.release, public, build)
        print("Signed OTA manifest, images and ROM identity OK")
    elif not signed:
        print("Pre-signing build only: OTA signatures NOT verified")
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=key)
    digest = hashlib.sha256(der).hexdigest()
    require(not args.key_sha256 or args.key_sha256.lower() == digest, "Public key pin mismatch")
    print("APK public key DER SHA256:", digest)
    if args.kmods:
        check_feed(args.kmods, args.apk, key, packages, rom_fs_digests=first_fs_digests)
        print("Signed APK index, kernel dependencies, sizes and checksums OK")
    else:
        print("Feed signature not checked (no --kmods)")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, struct.error, lzma.LZMAError,
            tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.exit(f"Verification failed: {error}")
