# SPDX-License-Identifier: GPL-2.0-or-later OR MIT
#
# DEPRECATED (FerroOS 6.0):
# Synthetic tar member emission in /sbin/sysupgrade has been superseded by
# /usr/sbin/ferro-upgrade (pure-Rust USTAR/PAX streaming engine).
# This minimal compatibility stub is retained solely for legacy external scripts
# or regression harnesses that still source /lib/upgrade/tar.sh.

__tar_print_padding() {
	dd if=/dev/zero bs=1 count=$1 2>/dev/null
}

tar_print_member() {
	local name="$1"
	local content="$2"
	local mtime="${3:-$(date +%s)}"
	local mode=644
	local uid=0
	local gid=0
	local size name_len
	local type=0
	local link=""
	local username="root"
	local groupname="root"

	# 100 byte of padding bytes, using 0x01 since the shell does not tolerate null bytes in strings
	local pad=$'\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1'

	# Use byte length (LC_ALL=C) so UTF-8 content/names never corrupt 512B tar framing
	size="$(LC_ALL=C printf '%s' "$content" | wc -c)"
	size=$((size))

	# validate name (strip leading slash if present)
	name=${name#/}

	# truncate string header values to their maximum byte length
	name="$(LC_ALL=C printf '%s' "$name" | head -c 100)"
	name_len="$(LC_ALL=C printf '%s' "$name" | wc -c)"
	name_len=$((name_len))
	link=${link:0:100}
	username=${username:0:32}
	groupname=${groupname:0:32}

	# construct header part before checksum field
	local header1="${name}${pad:0:$((100 - name_len))}"
	header1="${header1}$(printf '%07d\1' $mode)"
	header1="${header1}$(printf '%07o\1' $uid)"
	header1="${header1}$(printf '%07o\1' $gid)"
	header1="${header1}$(printf '%011o\1' $size)"
	header1="${header1}$(printf '%011o\1' $mtime)"

	# construct header part after checksum field
	local header2="$(printf '%d' $type)"
	header2="${header2}${link}${pad:0:$((100 - ${#link}))}"
	header2="${header2}ustar  ${pad:0:1}"
	header2="${header2}${username}${pad:0:$((32 - ${#username}))}"
	header2="${header2}${groupname}${pad:0:$((32 - ${#groupname}))}"

	# calculate checksum over header fields
	local checksum=0
	for byte in $(printf '%s%8s%s' "$header1" "" "$header2" | tr '\1' '\0' | hexdump -ve '1/1 "%u "'); do
		checksum=$((checksum + byte))
	done

	# print member header, padded to 512 byte
	printf '%s%06o\0 %s' "$header1" $checksum "$header2" | tr '\1' '\0'
	__tar_print_padding 183

	# print content data, padded to multiple of 512 byte (zero padding when already aligned)
	local pad_len=$(( (512 - (size % 512)) % 512 ))
	printf "%s" "$content"
	if [ "$pad_len" -gt 0 ]; then
		__tar_print_padding "$pad_len"
	fi
}

tar_print_trailer() {
	__tar_print_padding 1024
}
