#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Stock: sh g100p-17n6-migrate.sh --stock-proof > /tmp/n6.proof
# PC:    ./g100p-17n6-migrate.sh --help
# Boot FerroOS-G100-17N6-5.0.10-transit.itb externally in RAM; never install it in an OEM slot.
# G100P-17N6 clean-install default: http://192.168.1.1/
set -eu
umask 077

die() { echo "$*" >&2; exit 1; }

if [ "${1:-}" = --stock-proof ]; then
	[ "$#" = 1 ] || die "仅接受 --stock-proof"
	# The transit kernel forces its own cmdline. Collect only the two required
	# OEM fields before leaving stock; never export the full command line.
	vid=$(awk '{for (i=1;i<=NF;i++) if ($i ~ /^vid=/) print $i}' /proc/cmdline)
	[ "$vid" = vid=11 ] || die "原厂 VID 未确认或不是 11"
	root=$(awk '{for (i=1;i<=NF;i++) if ($i ~ /^root=/) print $i}' /proc/cmdline)
	case "$root" in
		root=/dev/mtdblock?*)
			idx=${root#root=/dev/mtdblock}
			case "$idx" in *[!0-9]*) die "原厂启动槽不明确" ;; esac
			;;
		*) die "原厂启动槽不明确" ;;
	esac
	[ -r "/sys/class/mtd/mtd$idx/name" ] || die "原厂启动槽不明确"
	case "$(cat "/sys/class/mtd/mtd$idx/name")" in
		rootfs1) slot=1; base=29360128 ;;
		rootfs2) slot=2; base=96468992 ;;
		*) die "原厂启动槽不明确" ;;
	esac
	off=$(cat "/sys/class/mtd/mtd$idx/offset")
	[ "$off" -gt "$base" ] && [ "$off" -lt "$((base + 67108864))" ] || die "根分区越界"
	grep -qx 'mtd0: 20000000 00040000 "whole flash"' /proc/mtd || die "非 512 MiB / 256 KiB NAND"
	find_part() {
		match=
		for d in /sys/class/mtd/mtd[0-9]*; do
			[ -r "$d/name" ] || continue
			n=${d##*/mtd}
			case "$n" in *[!0-9]*) continue ;; esac
			[ "$(cat "$d/name")" = "$1" ] || continue
			[ "$(cat "$d/offset")" = "$2" ] && [ "$(cat "$d/size")" = "$3" ] &&
				[ "$(cat "$d/erasesize")" = 262144 ] &&
				[ "$(cat "$d/writesize")" = 4096 ] || die "原厂 $1 (mtd$n) 布局不匹配"
			[ -z "$match" ] || die "原厂 $1 分区重复"
			match=$n
		done
		[ -n "$match" ] || die "原厂 $1 布局不匹配"
		printf '%s' "$match"
	}
	uboot_idx=$(find_part u-boot 0 3670016)
	tag_idx=$(find_part 'parameter tags' 6291456 4194304)
	find_part kernel1 29360128 67108864 >/dev/null
	find_part kernel2 96468992 67108864 >/dev/null
	find_part plugin_data 230686720 301989888 >/dev/null

	work=/tmp/n6-proof.$$
	mkdir "$work" || die "无法创建临时目录"
	trap 'rm -f "$work/data"; rmdir "$work"' EXIT
	trap 'exit 1' HUP INT TERM
	digest() {
		mtd_debug read "/dev/mtd$1" "$2" "$3" "$work/data" >/dev/null || return 1
		[ "$(wc -c < "$work/data")" -eq "$3" ] || return 1
		sum=$(sha256sum "$work/data") || return 1
		rm -f "$work/data"
		printf '%s' "${sum%% *}"
	}
	env_sha=$(digest "$uboot_idx" 3145728 131072)
	tag_sha=$(digest "$tag_idx" 0 4194304)
	printf 'N6 vid=11 slot=%s %s %s\n' "$slot" "$env_sha" "$tag_sha"
	exit 0
fi

export PYTHONDONTWRITEBYTECODE=1
exec python3 -B "$(dirname "$0")/g100p_17n6_migrate.py" "$@"
