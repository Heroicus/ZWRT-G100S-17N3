#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Install the G100 version of the existing service in the build checkout only.
# A changed feed needs review. Do not replace local work or a different version.
set -eu
cd "$(dirname "$0")/../.."
src=tools/g100s-17n3/cpufreq.init
target=feeds/jjm2473_apps/luci-app-cpufreq/root/etc/init.d/cpufreq
test -f "$target" && test ! -L "$target" || { echo 'Install jjm2473_apps first.' >&2; exit 1; }
sh -n "$src"
if cmp -s "$src" "$target"; then
	test -x "$target"
	exit
fi
printf '%s  %s\n' 2ff46c316b74d8f5acd8ec2c489e4b7ba7252aeadcf26208a2b6fd0b9442e21b "$target" |
	sha256sum -c - || { echo 'Unexpected upstream cpufreq service, refusing to overwrite it.' >&2; exit 1; }
tmp="$(mktemp "$target.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
install -m 0755 "$src" "$tmp"
mv -f "$tmp" "$target"
