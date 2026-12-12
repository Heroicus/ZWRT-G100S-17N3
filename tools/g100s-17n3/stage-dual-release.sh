#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run after a single signed dual-profile build. This script never publishes.
# A different public fingerprint can be supplied only for a local test build.
set -euo pipefail
export LC_ALL=C
die() { echo "ERROR: $*" >&2; exit 1; }
(( $# == 1 || $# == 2 )) || die "Usage: $0 NEW_OUTPUT_ROOT [LOCAL_TEST_DER_SHA256]"
official=56b9ce0342b6c975d5223b160d7a9ec4b76953600908d3a165b1a2b680f12f2c
expected=$official
if (( $# == 2 )); then
    [[ -z "${GITHUB_ACTIONS:-}" && -z "${CI:-}" ]] || die "No key override in CI"
    expected=$2
    [[ $expected =~ ^[0-9a-f]{64}$ ]] || die "Invalid public key fingerprint"
    echo "LOCAL TEST BUILD: do not publish this feed or firmware." >&2
fi

out=$(realpath -m -- "$1")
tools=$(cd "$(dirname "$0")" && pwd)
cd "$tools/../.."
top=$PWD
target=$top/bin/targets/zte/zx279133
packages=$target/packages
arch='target-aarch64_cortex-a53_musl'
linux=7.3.8
ldir=$top/build_dir/$arch/linux-zte_zx279133/linux-$linux
apk=$top/staging_dir/host/bin/apk
secret=${BUILD_KEY_APK_SEC:-$top/private-key.pem}
[[ -s "$secret" && -s public-key.pem && ! -L public-key.pem ]] || die "Missing APK signing pair"
fingerprint=$(openssl pkey -pubin -in public-key.pem -outform DER | sha256sum | cut -d' ' -f1)
[[ $fingerprint == "$expected" ]] || die "Build public key fingerprint mismatch"
[[ -x $apk && -s $ldir/.vermagic ]] || die "Complete the 7.3.8 build first"
vermagic=$(tr -d '[:space:]' < "$ldir/.vermagic")
[[ $vermagic =~ ^[0-9a-f]{32}$ ]] || die "Invalid kernel ABI hash"
grep -qx 'CONFIG_RD_XZ=y' "$ldir/.config"
grep -qx 'CONFIG_BLK_DEV_INITRD=y' "$ldir/.config"
grep -qx 'CONFIG_INITRAMFS_SOURCE=""' "$ldir/.config"
for option in SIGNED_PACKAGES USE_APK SIGNATURE_CHECK TARGET_MULTI_PROFILE \
              PACKAGE_kmod-zte-zx279201 PACKAGE_kmod-npu-tun PACKAGE_kmod-mt7996e; do
    grep -Fxq "CONFIG_$option=y" .config || die "Missing CONFIG_$option"
done
if grep -Eq '^CONFIG_(BUILDBOT|ALL_KMODS|TARGET_PER_DEVICE_ROOTFS|PACKAGE_kmod-tun)=[ym]$' .config; then
    die "Incompatible build configuration"
fi

# Create a fresh output tree. Never reuse a prior build or sign an existing index.
mkdir -- "$out"
release=$out/release
feed=$out/kmods
mkdir "$release" "$feed"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
prefix=istoreos-zte-zx279133-
s=${prefix}zte_g100s-17n3
p=${prefix}zte_g100p-17n3-256m
for name in "$s" "$p"; do
    image=$name-squashfs-sysupgrade.bin
    install -m 0644 "$target/$image" "$release/"
    "$top/staging_dir/host/bin/fwtool" -i "$work/$name.json" "$release/$image"
done

# OpenWrt emits one shared manifest for this profile. Derive each board's
# manifest from its actual squashfs, then require a matching build manifest.
python3 -B - "$target" "$release" "$work" "$s" "$p" <<'PY'
import json
from pathlib import Path
import subprocess
import sys
import tarfile

target, dest, work = map(Path, sys.argv[1:4])
manifests = [sorted(p.read_text().splitlines()) for p in target.glob("istoreos-zte-zx279133*.manifest")]
for name, compat in zip(sys.argv[4:], ("2.0", "1.0")):
    board = name.split("zx279133-")[1]
    path = dest / (name + "-squashfs-sysupgrade.bin")
    meta = json.loads((work / (name + ".json")).read_text())
    if meta["compat_version"] != compat or meta["version"]["board"] != board:
        sys.exit(f"Bad metadata: {board}")
    with tarfile.open(path, "r:") as archive:
        offset = archive.getmember("sysupgrade-" + board + "/root").offset_data
    def read(filename):
        return subprocess.check_output(["unsquashfs", "-processors", "1", "-offset", str(offset),
                                        "-cat", path, filename]).decode()
    module = read("etc/modules.d/mt7996e").strip().split()
    if module != ["mt7996e", "zte_woe_en=1"]:
        sys.exit(f"Missing WOE autoload setting in {board}")
    for helper in ("zte-mru", "zte-wifi7", "zte-npu-status", "zte-pon-mgr"):
        if not read("usr/sbin/" + helper).startswith("#!"):
            sys.exit(f"Missing {helper} in {board}")
    db = read("lib/apk/db/installed")
    lines = []
    for entry in db.strip().split("\n\n"):
        fields = dict(row.split(":", 1) for row in entry.splitlines() if row.startswith(("P:", "V:")))
        lines.append(fields["P"] + " - " + fields["V"])
    if not lines or sorted(lines) not in manifests:
        sys.exit(f"No build manifest matches {board}")
    (dest / (name + ".manifest")).write_text("\n".join(sorted(lines)) + "\n")
    defaults = read("etc/uci-defaults/95-g100s-17n3-defaults")
    if "https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v1.3.0/packages.adb" not in defaults:
        sys.exit(f"Missing v1.3.0 feed in {board}")
PY
G100_VARIANT=464m "$tools/build-rescue-itb.sh" "$release/$s-transit-464m-initramfs.itb"
G100_VARIANT=256m "$tools/build-rescue-itb.sh" "$release/$p-transit-initramfs.itb"

export STAGING_DIR="$top/staging_dir"
ccs=("$STAGING_DIR"/toolchain-aarch64_*/bin/aarch64-openwrt-linux-musl-gcc)
[[ ${#ccs[@]} == 1 && -x ${ccs[0]} ]] || die "Expected one aarch64 cross compiler"
cc=${ccs[0]}
objdump=${cc%gcc}objdump
for helper in mtd_erase_strict mtd_write_strict; do
    "$cc" -O2 -static -s "$tools/$helper.c" -o "$release/$helper"
    file "$release/$helper" | grep -Eq 'aarch64.*statically linked'
done
install -m 0755 "$tools"/{g100s-migrate-464m.sh,g100p-migrate-256m.sh,g100s_mk_env.py,tftp_recv.py} "$release/"

# Pin base-files exactly. Old builds can leave multiple base-files APKs.
base_version=$(cat "$STAGING_DIR/$arch/base-files.version")
grep -Fxq "base-files - $base_version" "$release/$s.manifest"
mkdir -p "$work/bf" "$work/keys" "$work/simroot/etc/apk"
"$apk" extract --allow-untrusted --destination "$work/bf" "$packages/base-files-$base_version.apk" >/dev/null
cmp "$work/bf/etc/apk/keys/public-key.pem" public-key.pem
install -m 0644 "$work/bf/etc/apk/keys/public-key.pem" "$work/keys/"
install -m 0644 public-key.pem "$feed/"
"$apk" verify --keys-dir "$work/keys" "$STAGING_DIR/packages/zte/packages.adb"
cp "$packages"/kernel-*.apk "$packages"/kmod-*.apk "$feed/"
compgen -G "$feed/kmod-tun-*.apk" >/dev/null && die "Unexpected kmod-tun"
(
    cd "$feed"
    # The build system signs its index only. Sign our freshly staged
    # package copies and verify them before indexing their final sizes.
    # apk-tools 3.0.5 may sign only the first archive in a multi-file call.
    for file in kernel-*.apk kmod-*.apk; do
        "$apk" adbsign --allow-untrusted --keys-dir "$work/keys" \
            --sign-key "$secret" "$file"
    done
    "$apk" verify --keys-dir "$work/keys" kernel-*.apk kmod-*.apk > "$work/verified" ||
        { grep -v ': OK$' "$work/verified" >&2 || :; die "Untrusted kernel package"; }
    "$apk" mkndx --root "$top" --keys-dir "$work/keys" \
        --sign-key "$secret" --output packages.adb kernel-*.apk kmod-*.apk
    "$apk" verify --keys-dir "$work/keys" packages.adb
    "$apk" adbdump --format json packages.adb > "$work/packages.json"
    python3 "$top/scripts/make-index-json.py" -f apk -a aarch64_cortex-a53 - \
        < "$work/packages.json" > index.json
)
# The verifier additionally checks every package size and exact kernel dependency.
python3 -B - "$work/packages.json" "$feed" "$linux" "$vermagic" <<'PY'
import json
from pathlib import Path
import sys
index, feed, linux, abi = sys.argv[1:]
feed = Path(feed)
rows = json.loads(Path(index).read_text())["packages"]
versions = {r["name"]: r["version"] for r in rows}
if len(versions) != len(rows) or not versions["kernel"].startswith(f"{linux}~{abi}-"):
    sys.exit("Duplicate package or kernel ABI drift")
expected = {f"{n}-{v}.apk" for n, v in versions.items()}
if expected != {f.name for f in feed.glob("*.apk")}:
    sys.exit("Feed has stale or unindexed APKs")
(feed / "vermagic.txt").write_text(f"{linux} {abi} {versions['kernel']}\n")
PY
"$apk" --root "$work/simroot" --keys-dir "$work/keys" --arch aarch64_cortex-a53 \
    --repositories-file /dev/null --repository "file://$feed/packages.adb" \
    search -e kmod-zte-npu kmod-mt7996e kmod-npu-tun kmod-zte-zx279201 > "$work/search"
for pkg in kmod-zte-npu kmod-mt7996e kmod-npu-tun kmod-zte-zx279201; do
    grep -Eq "^$pkg-[0-9]" "$work/search" || die "APK search failed: $pkg"
done

# Check ELF vermagic inside the selected APKs, not intermediate build objects.
for pkg in zte-npu zte-npu-pon zte-fnoffload zte-zx279201 npu-tun cfg80211 mac80211 \
           mt76-core mt76-connac mt7996e; do
    files=("$feed/kmod-$pkg"-[0-9]*.apk)
    [[ ${#files[@]} == 1 && -f ${files[0]} ]] || die "Missing or duplicate kmod-$pkg"
    dest=$work/ex-$pkg
    mkdir "$dest"
    "$apk" extract --keys-dir "$work/keys" --destination "$dest" "${files[0]}" >/dev/null
    count=0
    for mod in "$dest/lib/modules/$linux/"*.ko{,.xz,.gz,.zst}; do
        [[ -f $mod ]] || continue
        case $mod in
            *.xz) xz -dc "$mod" > "${mod%.xz}"; mod=${mod%.xz} ;;
            *.gz) gzip -dc "$mod" > "${mod%.gz}"; mod=${mod%.gz} ;;
            *.zst) zstd -dqc "$mod" > "${mod%.zst}"; mod=${mod%.zst} ;;
        esac
        actual=$(modinfo -F vermagic "$mod" | sed 's/[[:space:]]*$//')
        [[ $actual == "$linux SMP preempt mod_unload aarch64" ]] || die "Bad vermagic: $mod"
        count=$((count+1))
    done
    (( count > 0 )) || die "Empty kernel package: $pkg"
done

# Compare the compiled cfg80211 load offset with offsetof() from this exact kernel.
cat > "$work/abi_probe.c" <<'C'
#include <linux/stddef.h>
#include <linux/netdevice.h>
void probe(void) {
    asm volatile("/* NETDEV_IEEE80211_PTR=%c0 */" :: "i"(offsetof(struct net_device, ieee80211_ptr)));
}
C
"$cc" -std=gnu11 -fms-extensions -Wno-address-of-packed-member -D__KERNEL__ \
    -nostdinc -isystem "$("$cc" -print-file-name=include)" \
    -I"$ldir/arch/arm64/include" -I"$ldir/arch/arm64/include/generated" \
    -I"$ldir/include" -I"$ldir/arch/arm64/include/uapi" -I"$ldir/arch/arm64/include/generated/uapi" \
    -I"$ldir/include/uapi" -I"$ldir/include/generated/uapi" \
    -include "$ldir/include/linux/compiler-version.h" -include "$ldir/include/linux/kconfig.h" \
    -S -O2 "$work/abi_probe.c" -o "$work/abi_probe.s"
offset=$(sed -n 's|.*/\* NETDEV_IEEE80211_PTR=\([0-9]*\) \*/.*|\1|p' "$work/abi_probe.s")
[[ $offset =~ ^[0-9]+$ ]] || die "Failed to recover kernel offset"
"$objdump" -d --disassemble=cfg80211_get_drvinfo \
    "$work/ex-cfg80211/lib/modules/$linux/cfg80211.ko" > "$work/cfg.asm"
offset_hex=$(printf "%x" "$offset")
grep -Eq "ldr[[:space:]]+x[0-9]+,[[:space:]]*\\[x0,[[:space:]]*#(${offset}|0x${offset_hex})\\]" "$work/cfg.asm" \
    || die "cfg80211 / kernel net_device layout mismatch"

(
    cd "$release"
    sha256sum "$s"* g100s-migrate-464m.sh > SHA256SUMS-464m.txt
    sha256sum "$p"* g100p-migrate-256m.sh > SHA256SUMS-256m.txt
    sha256sum mtd_{erase,write}_strict g100s_mk_env.py tftp_recv.py > SHA256SUMS.tools.txt
)
for dir in "$release" "$feed"; do
    (
        cd "$dir"
        sha256sum -- * > "$work/checksums"
        mv "$work/checksums" SHA256SUMS.txt
        sha256sum -c SHA256SUMS.txt >/dev/null
    )
done
# No private key material, symlinks or unrelated staging directories in artifacts.
if grep -rqa 'PRIVATE KEY' "$out"; then
    die "Private key marker detected in staged artifacts"
else
    [[ $? == 1 ]] || die "Artifact scan failed"
fi
[[ -z $(find "$release" "$feed" -mindepth 1 ! -type f -print -quit) ]] || die "Unexpected artifact type"
python3 -B "$tools/verify-dual-images.py" "$release" --kmods "$feed" --apk "$apk" --key-sha256 "$expected"
"$release/g100s-migrate-464m.sh" --check --dir "$release"
"$release/g100p-migrate-256m.sh" --check --dir "$release"
echo "Verified dual release: $out"
