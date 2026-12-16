#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Passive stock-firmware evidence only. ZWRT_ROOT is a local fixture prefix.
# No device nodes, SPI commands, module loading, mounts, or writes.
set -u
export LC_ALL=C
root=${ZWRT_ROOT:-/}
case $root in
	/*) root=${root%/} ;;
	*) echo "ZWRT_ROOT must be an absolute directory" >&2; exit 2 ;;
esac
if [ "$#" -ne 0 ]; then
	echo "usage: sh zwrt-fxs-probe.sh" >&2
	exit 2
fi

section() { printf '\n=== %s ===\n' "$1"; }
show() {
	printf '%s: ' "${1#"$root"}"
	if [ -r "$1" ]; then
		cat "$1" || printf 'read failed'
		printf '\n'
	else
		printf 'unavailable\n'
	fi
}
hex() {
	if command -v od >/dev/null 2>&1; then
		od -An -v -tx1 "$1"
	elif command -v hexdump >/dev/null 2>&1; then
		hexdump -v -e '1/1 "%02x "' "$1"
		printf '\n'
	elif command -v busybox >/dev/null 2>&1; then
		busybox od -An -v -tx1 "$1" || printf 'no hex reader\n'
	else
		printf 'no hex reader\n'
	fi
}

section 'Stock board and port capabilities'
cap=$root/proc/capability
for prop in boardtype portinfo slicinfo; do show "$cap/$prop"; done
mode=
if [ -r "$cap/slicinfo" ]; then
	mode=$(sed -n 's/^[^:]*:[[:space:]]*\([0-6]\)[[:space:]]*$/\1/p' "$cap/slicinfo")
fi
case $mode in
	1|3) hint='Silicon Labs branch; Si3226x is a candidate, not confirmed' ;;
	2|4) hint='Zarlink branch; Le9642 is a candidate, not confirmed' ;;
	0)   hint='fallback; family unknown' ;;
	5)   hint='DXS branch' ;;
	6)   hint='Saisi branch' ;;
	*)   hint='unavailable or ambiguous; family unknown' ;;
esac
printf 'Stock dispatch hint: %s\n' "$hint"

section 'Loaded voice modules (names only)'
if [ -r "$root/proc/modules" ]; then
	awk '$1 ~ /^(usrline[^[:space:]]*|tdm|bspdriver|dsp_dev|voip_codec|kudp)$/ {print $1; n++}
	     END {if (!n) print "no matching modules"}' "$root/proc/modules"
else
	printf '/proc/modules unavailable\n'
fi
for m in "$root"/sys/module/usrline*; do
	[ -d "$m" ] && printf 'sysfs: %s\n' "${m##*/}"
done

section 'SPI devices and interrupts'
seen=0
for d in "$root"/sys/bus/spi/devices/*; do
	[ -d "$d" ] || continue
	seen=1
	show "$d/modalias"
	if [ -L "$d/driver" ] && command -v readlink >/dev/null 2>&1; then
		printf 'driver: %s\n' "$(readlink "$d/driver")"
	fi
done
[ "$seen" -eq 1 ] || printf 'no visible SPI devices\n'
if [ -r "$root/proc/interrupts" ]; then
	grep -iE 'tdm|ssp|spi|slic|voip' "$root/proc/interrupts" || printf 'no matching IRQs\n'
else
	printf '/proc/interrupts unavailable\n'
fi

section 'Device tree: selected properties, bytes in DT order'
dt=$root/sys/firmware/devicetree/base
[ -d "$dt" ] || dt=$root/proc/device-tree
if [ -d "$dt" ]; then
	# Trailing /. traverses a procfs root symlink without following child links.
	find "$dt/." -type d -print | while IFS= read -r node; do
		path=${node#"$dt/."}
		case "$path" in
			''|/aliases|*ssp*|*spi*|*tdm*|*pcm*|*slic*|*fxs*|*voip*|*pinctrl*|*pinmux*|*zsi*|*isi1*|*14f06000*|*14f08000*) ;;
			*) continue ;;
		esac
		printf '[%s]\n' "${path:-/}"
		for p in "$node"/*; do
			[ -f "$p" ] && [ -r "$p" ] || continue
			key=${p##*/}
			case "$key" in
				model|compatible|reg|status|interrupt*|clock*|reset*|voip-mode-*|pinctrl-*|*pins|*pinmux|*function|groups|phandle|linux,phandle|spi*|ssp*|tdm*|cs-gpios|num-cs|zte,voip-*|zte,ssp*|zte,tdm*) ;;
				*) continue ;;
			esac
			printf '  %s: ' "$key"
			case "$key" in
				model|compatible|status|*-names|function|groups)
					tr '\000' ' ' < "$p"; printf '\n  raw: ' ;;
			esac
			hex "$p" | awk 'NF { $1=$1; print } END { if (!NR) print "(empty)" }'
		done
	done
else
	printf 'device tree unavailable\n'
fi

section 'SPI/SSP1 and voice pinmux (existing debugfs only)'
seen=0
for f in "$root"/sys/kernel/debug/pinctrl/*/pinmux-pins \
	 "$root"/sys/kernel/debug/pinctrl/*/pinmux-functions \
	 "$root"/sys/kernel/debug/pinctrl/*/pingroups \
	 "$root"/sys/kernel/debug/pinctrl/*/pinconf-pins; do
	[ -r "$f" ] || continue
	seen=1
	printf '[%s]\n' "${f#"$root"}"
	grep -iE 'spi|ssp|tdm|pcm|slic|voip|zsi|isi1|14f06000|p0[-_][134]([^0-9]|$)|pin (1|3|4|68) ' "$f" ||
		printf 'no matching lines\n'
done
[ "$seen" -eq 1 ] || printf 'pinmux debugfs unavailable; not mounted by this tool\n'
printf '\nNo active ID read. Confirm package markings, channel routing and physical inhibition separately.\n'
