#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Patch feeds/packages/net/ddns-scripts/files/usr/lib/ddns/dynamic_dns_functions.sh
# at build time so:
#   1. get_service_data() preserves pre-existing user update_url / update_script
#      when a provider JSON is missing instead of wiping them.
#   2. stop_section_processes() is defined (called by dynamic_dns_updater.sh:267)
#      with safe PID / /proc cmdline validation so stale PIDs never kill self or
#      unrelated daemons.
# Idempotent; refuses unexpected upstream layout.
set -eu
repo="$(cd "$(dirname "$0")/../.." && pwd)"
target="${1:-$repo/feeds/packages/net/ddns-scripts/files/usr/lib/ddns/dynamic_dns_functions.sh}"

test -f "$target" && test ! -L "$target" || {
	echo "Install packages feed first ($target missing or symlink)." >&2
	exit 1
}

ddns_check() {
	awk -v mode="$2" '
		function expect(line) {
			if ((getline) != 1 || $0 != line) exit 1
		}
		/^stop_section_processes\(\)/ { has_stop++ }
		$0 == "\t[ -f \"${dir}/${provider}.json\" ] || return 1" { has_preserve++ }
		$0 == "\t[ -f \"${dir}/${provider}.json\" ] || {" {
			expect("\t\teval \"$1=\\\"\\\"\"")
			expect("\t\teval \"$2=\\\"\\\"\"")
			expect("\t\teval \"$3=\\\"\\\"\"")
			expect("\t\treturn 1")
			expect("\t}")
			has_buggy_wipe++
		}
		END {
			if (mode == "patched") {
				exit !(has_stop == 1 && has_preserve == 1 && has_buggy_wipe == 0)
			}
			exit !(has_stop == 0 && has_preserve == 0 && has_buggy_wipe == 1)
		}
	' "$1"
}

if ddns_check "$target" patched; then
	exit 0
fi

if ! ddns_check "$target" stock; then
	echo "Unexpected upstream $target (get_service_data/stop_section_processes mismatch), refusing to patch." >&2
	exit 1
fi

tmpd="$(mktemp -d "${target%/*}/.ddns_functions.patch.XXXXXX")"
trap 'rm -rf "$tmpd"' EXIT
tmp="$tmpd/dynamic_dns_functions.sh"

awk '
	BEGIN { added_stop = 0; fixed_gsd = 0; fixed_empty = 0 }
	/^get_service_data\(\)/ && added_stop == 0 {
		print "# stop section process if still running"
		print "# $1 = section"
		print "stop_section_processes() {"
		print "\tlocal __PID=0"
		print "\tlocal __PIDFILE=\"$ddns_rundir/$1.pid\""
		print "\t[ $# -ne 1 ] && write_log 12 \"Error calling '\''stop_section_processes()'\'' - wrong number of parameters\""
		print ""
		print "\tif [ -r \"$__PIDFILE\" ]; then"
		print "\t\t__PID=$(cat \"$__PIDFILE\" 2>/dev/null)"
		print "\t\tcase \"$__PID\" in"
		print "\t\t\t'\'''\''|*[!0-9]*) __PID=0 ;;"
		print "\t\tesac"
		print "\t\tif [ \"$__PID\" -gt 0 ] && [ \"$__PID\" != \"$$\" ]; then"
		print "\t\t\tif [ -r \"/proc/$__PID/cmdline\" ]; then"
		print "\t\t\t\tif tr '\''\\0'\'' '\'' '\'' < \"/proc/$__PID/cmdline\" 2>/dev/null | grep -Fq \"dynamic_dns_updater\"; then"
		print "\t\t\t\t\tkill \"$__PID\" 2>/dev/null || __PID=0"
		print "\t\t\t\telse"
		print "\t\t\t\t\t__PID=0"
		print "\t\t\t\tfi"
		print "\t\t\telif kill -0 \"$__PID\" 2>/dev/null; then"
		print "\t\t\t\tkill \"$__PID\" 2>/dev/null || __PID=0"
		print "\t\t\telse"
		print "\t\t\t\t__PID=0"
		print "\t\t\tfi"
		print "\t\telse"
		print "\t\t\t__PID=0"
		print "\t\tfi"
		print "\tfi"
		print "\t[ \"$__PID\" -eq 0 ] # return 0 if no old process, 1 if SIGTERM sent"
		print "}"
		print ""
		added_stop = 1
	}
	$0 == "\t[ -f \"${dir}/${provider}.json\" ] || {" && fixed_gsd == 0 {
		if ((getline l1) == 1 && l1 == "\t\teval \"$1=\\\"\\\"\"" &&
		    (getline l2) == 1 && l2 == "\t\teval \"$2=\\\"\\\"\"" &&
		    (getline l3) == 1 && l3 == "\t\teval \"$3=\\\"\\\"\"" &&
		    (getline l4) == 1 && l4 == "\t\treturn 1" &&
		    (getline l5) == 1 && l5 == "\t}") {
			print "\t[ -f \"${dir}/${provider}.json\" ] || return 1"
			fixed_gsd = 1
			next
		}
		exit 1
	}
	$0 == "\t# check if URL or SCRIPT is given" && fixed_empty == 0 {
		print "\t[ -n \"$data\" ] || return 1"
		print ""
		print
		fixed_empty = 1
		next
	}
	{ print }
	END { if (added_stop != 1 || fixed_gsd != 1 || fixed_empty != 1) exit 1 }
' "$target" > "$tmp"

if ! sh -n "$tmp" || ! ddns_check "$tmp" patched; then
	echo "Failed post-patch verification of $target." >&2
	exit 1
fi

chmod 0644 "$tmp"
mv -f "$tmp" "$target"
