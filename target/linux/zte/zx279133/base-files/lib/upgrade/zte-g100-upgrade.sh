# SPDX-License-Identifier: GPL-2.0-only
# One UBI, no rollback partition. Before arming, no volume is removed.
# After arming every failing path must return to PID 1, never reboot here.

g100_recovery_policy() {
	local enabled rootlogin password rootpass iface direct forced port
	[ -z "$recovery_port" ] || return 0
	config_get_bool enabled "$1" enable 1
	config_get_bool rootlogin "$1" RootLogin 1
	config_get iface "$1" Interface
	config_get direct "$1" DirectInterface
	config_get forced "$1" ForceCommand
	[ "$enabled:$rootlogin" = 1:1 ] && [ -z "$forced" ] || return 0
	[ -z "$direct" ] || [ "$direct" = br-lan ] || return 0
	[ -z "$iface" ] || [ "$iface" = lan ] || return 0
	config_get port "$1" Port 22
	case "$port" in ''|*[!0-9]*) return 0 ;; esac
	[ "$port" -gt 0 ] && [ "$port" -le 65535 ] || return 0
	config_get_bool password "$1" PasswordAuth 1
	config_get_bool rootpass "$1" RootPasswordAuth 1
	recovery_port="$port"
	[ "$password:$rootpass" != 1:1 ] || recovery_password=1
}

g100_lan_ip() {
	local addrs
	addrs="$(ip -4 -o addr show dev br-lan scope global)" || return 1
	printf '%s\n' "$addrs" | awk '$3 == "inet" {split($4,a,"/"); print a[1]; exit}'
}

g100_stage_auth() (
	local etc="$RAM_ROOT/etc" lan ip recovery_port recovery_password=0
	umask 077
	[ "$RAM_ROOT" = /tmp/root ] && [ ! -L "$RAM_ROOT" ] || return 1
	mkdir -p "$etc" "$RAM_ROOT/root" || return 1
	rm -f "$etc/zwrt-recovery-lan"
	config_load network || return 1
	config_get lan lan device
	[ "$lan" = br-lan ] || return 1
	ip="$(g100_lan_ip)" || return 1
	case "$ip" in ''|0.*|127.*|*[!0-9.]*) return 1 ;; esac
	config_load dropbear && config_foreach g100_recovery_policy dropbear
	[ -n "$recovery_port" ] || return 1

	# Stage only root, retaining the actual password hash and login shell.
	# OpenWrt permits empty root passwords by default: always use -s unless
	# a configured, non-locked hash AND the existing login policy allow it.
	awk -F: '$1 == "root" && $2 == "x" && $3 == 0 && ($7 == "/bin/ash" || $7 == "/bin/sh")' \
		/etc/passwd >"$etc/passwd" || return 1
	[ -s "$etc/passwd" ] || return 1
	awk -F: '$1 == "root"' /etc/shadow >"$etc/shadow" || return 1
	chmod 600 "$etc/shadow" || return 1
	grep -Eq '^root:\$[^:]+:' "$etc/shadow" || recovery_password=0
	[ "$recovery_password" = 1 ] || [ -s /etc/dropbear/authorized_keys ] || return 1
	printf '%s %s %s\n' "$ip" "$recovery_port" "$recovery_password" >"$etc/zwrt-recovery-lan"
)

g100_prepare_ramfs() {
	rm -f /tmp/zwrt-upgrade-recovery
	RAMFS_COPY_BIN="$RAMFS_COPY_BIN mktemp cmp head sha256sum fwtool jsonfilter usign
		nanddump ubinfo ip nft dropbear dmesg df free ps tr gunzip"
	if [ -x /rom/usr/sbin/zte-core ]; then
		if [ "$RAM_ROOT" = /tmp/root ] && [ ! -L "$RAM_ROOT" ]; then
			mkdir -p "$RAM_ROOT/usr/sbin" &&
				ln -sf /rom/usr/sbin/zte-core "$RAM_ROOT/usr/sbin/ferro-upgrade" &&
				ln -sf /rom/usr/sbin/zte-core "$RAM_ROOT/usr/sbin/zte-core" || :
		fi
		RAMFS_COPY_BIN="$RAMFS_COPY_BIN /rom/usr/sbin/zte-core"
	else
		[ -x /usr/sbin/zte-core ] && RAMFS_COPY_BIN="$RAMFS_COPY_BIN /usr/sbin/zte-core"
		[ -x /usr/sbin/ferro-upgrade ] && RAMFS_COPY_BIN="$RAMFS_COPY_BIN /usr/sbin/ferro-upgrade"
	fi
	RAMFS_COPY_DATA="$RAMFS_COPY_DATA /rom/usr/share/zte-ota/keys/release-current.pub
		/etc/group /etc/shells /etc/dropbear/authorized_keys /etc/dropbear/dropbear_*_host_key"
	g100_stage_auth || v "未找到可安全沿用的局域网登录配置，故障时仅保留本机控制台。"
}

g100_recovery_ssh() {
	local ip port password key
	[ -f /tmp/zwrt-upgrade-recovery ] && [ -s /etc/zwrt-recovery-lan ] || return 1
	read -r ip port password </etc/zwrt-recovery-lan || return 1
	[ -n "$ip" ] && [ "$ip" = "$(g100_lan_ip)" ] || return 1
	case "$ip:$port" in *[!0-9.:]*|*:|0.*|127.*) return 1 ;; esac
	set -- -j -k -l br-lan -p "$ip:$port" -P /tmp/zwrt-recovery.pid
	if [ "$password" != 1 ] || ! grep -Eq '^root:\$[^:]+:' /etc/shadow; then
		[ -s /etc/dropbear/authorized_keys ] || return 1
		set -- "$@" -s
	fi
	for key in /etc/dropbear/dropbear_*_host_key; do
		[ -s "$key" ] || continue
		# SO_BINDTODEVICE plus a fail-closed local input rule, even if the
		# previous firewall service has already been stopped by stage2.
		nft -f - <<EOF || return 1
table inet zwrt_recovery {
	chain local_only {
		type filter hook input priority -100; policy accept;
		iifname != "br-lan" ip daddr $ip tcp dport $port drop
	}
}
EOF
		dropbear "$@" -r "$key"
		return $?
	done
	return 1
}

g100_preflight() {
	local cmd backup_size=0 uncompressed_size=0 free leb vol count root name bad
	local kerase kwrite uerase uwrite max_bad ubi_avail_bytes rootfs_lebs
	# Never delete the current root or a still-mounted data volume.
	awk '
		$2 == "/" && $3 ~ /^(rootfs|tmpfs|ramfs)$/ { in_ram=1 }
		$2 ~ /^\/(overlay|ext_overlay|rom)$/ { mounted=1 }
		END { exit (!in_ram || mounted) }
	' /proc/mounts || return 1
	for cmd in ubiattach ubirmvol ubimkvol ubiblock ubiupdatevol flash_erase \
			nandwrite nanddump head sha256sum cmp mount umount sync; do
		command -v "$cmd" >/dev/null || return 1
	done
	[ -c "/dev/mtd$kmtd" ] && [ -c "/dev/mtd$umtd" ] &&
		zte_mtd_is_writeable "$kmtd" && zte_mtd_is_writeable "$umtd" || return 1
	# All G100 boards boot a fixed 15 MiB FIT ceiling inside the 16 MiB kernel MTD:
	# verify NAND geometry and bad block budget BEFORE removing any live UBI volume.
	kerase="$(cat "/sys/class/mtd/mtd$kmtd/erasesize")" &&
		kwrite="$(cat "/sys/class/mtd/mtd$kmtd/writesize")" &&
		uerase="$(cat "/sys/class/mtd/mtd$umtd/erasesize")" &&
		uwrite="$(cat "/sys/class/mtd/mtd$umtd/writesize")" || return 1
	[ "$kerase" = "$uerase" ] && [ "$kwrite" = "$uwrite" ] || return 1
	case "$kerase" in 131072|262144|524288) ;; *) return 1 ;; esac
	case "$kwrite" in 2048|4096) ;; *) return 1 ;; esac
	bad="$(cat "/sys/class/mtd/mtd$kmtd/bad_blocks")" || return 1
	case "$bad" in ''|*[!0-9]*) return 1 ;; esac
	max_bad=$(( (16777216 - 15728640) / kerase ))
	[ "$bad" -le "$max_bad" ] || return 1

	ubidev="$(zte_find_ubi "$umtd")"
	if [ -z "$ubidev" ]; then
		ubiattach -m "$umtd" || return 1
		ubidev="$(zte_find_ubi "$umtd")" || return 1
	fi
	[ -n "$ubidev" ] && [ -c "/dev/$ubidev" ] || return 1
	[ "$(cat "/sys/class/ubi/$ubidev/ro_mode")" = 0 ] || return 1
	leb="$(cat "/sys/class/ubi/$ubidev/eraseblock_size")" &&
		free="$(cat "/sys/class/ubi/$ubidev/avail_eraseblocks")" || return 1
	[ "$leb" -gt 0 ] && [ "$free" -ge 0 ] || return 1
	for name in rootfs rootfs_data; do
		vol="$(zte_find_ubi_vol "$ubidev" "$name")"
		[ -n "$vol" ] || continue
		count="$(cat "/sys/class/ubi/$vol/reserved_ebs")" || return 1
		[ "$count" -gt 0 ] || return 1
		free=$((free + count))
		[ "$name" != rootfs ] || root="$vol"
	done
	ubi_avail_bytes=$((free * leb))
	rootfs_lebs=$(( (rsz + leb - 1) / leb ))

	if [ -n "$UPGRADE_BACKUP" ]; then
		[ "$UPGRADE_BACKUP" = /tmp/sysupgrade.tgz ] && [ -s "$UPGRADE_BACKUP" ] || return 1
		if command -v ferro-upgrade >/dev/null 2>&1; then
			ferro-upgrade verify --mode upgrade \
				--ubi-avail-bytes "$ubi_avail_bytes" \
				--rootfs-bytes "$rsz" \
				--leb-bytes "$leb" \
				"$UPGRADE_BACKUP" || {
				v "配置备份校验失败或目标存储剩余空间不足（含解压后容量），已中止升级。"
				return 1
			}
		else
			gunzip -t "$UPGRADE_BACKUP" || return 1
			if ! tar tzf "$UPGRADE_BACKUP" >"$work/backup.list" 2>"$work/backup.err"; then
				rm -f "$work/backup.list" "$work/backup.err"
				return 1
			fi
			if grep -qi 'lone zero block' "$work/backup.err"; then
				v "配置备份归档检测到孤立零块（可能截断用户配置），已中止升级。"
				rm -f "$work/backup.list" "$work/backup.err"
				return 1
			fi
			if ! awk '
				{ gsub(/\/+/, "/"); sub(/^(\.\/|\/)+/, ""); gsub(/\/\.\//, "/") }
				$0 == "" || $0 ~ /\/$/ { next }
				$0 == "etc/uci-defaults/10_disable_services" { next }
				$0 == "etc/backup/installed_packages.txt" { next }
				$0 == "etc/backup/user_world_packages.txt" { next }
				$0 == "etc/backup/upgrade-preserved-skipped.txt" { next }
				$0 == "etc/backup/ferro-manifest.json" { next }
				$0 == "etc/backup/pkg-restore-manifest.json" { next }
				$0 ~ /^etc\/mihomo\/([cC]ountry\.mmdb|geoip\.metadb|geoip\.dat|geosite\.dat|ASN\.mmdb)$/ { next }
				$0 ~ /^etc\/sing-box\/(geoip|geosite)\.db$/ { next }
				$0 ~ /^etc\/xray\/(geoip|geosite)\.dat$/ { next }
				$0 ~ /^etc\/(init\.d\/|rc\.d\/[SK][0-9]*)(mihomo|lucky)$/ { next }
				$0 ~ /^usr\/s?bin\// { next }
				{ found = 1; exit 0 }
				END { exit !found }
			' "$work/backup.list"; then
				v "配置备份归档缺少有效配置文件（空归档或已被截断），已中止升级。"
				rm -f "$work/backup.list" "$work/backup.err"
				return 1
			fi
			rm -f "$work/backup.list" "$work/backup.err"
			backup_size="$(wc -c <"$UPGRADE_BACKUP")" || return 1
			uncompressed_size="$(gunzip -c "$UPGRADE_BACKUP" | wc -c)" || return 1
			backup_size=$((backup_size))
			uncompressed_size=$((uncompressed_size))
			[ "$ubi_avail_bytes" -ge "$((rootfs_lebs * leb + backup_size + uncompressed_size + 24 * leb))" ] || return 1
		fi
	else
		# Account for rounded-up rootfs LEBs and UBIFS overhead before erasing.
		[ "$ubi_avail_bytes" -ge "$((rootfs_lebs * leb + 24 * leb))" ] || return 1
	fi
	if [ -n "$root" ] && [ -e "/dev/ubiblock${root#ubi}" ]; then
		ubiblock -r "/dev/$root" || return 1
	fi
	mkdir "$work/data"
}

g100_readback() {
	local source="$1" len="$2" expected="$3" actual rc_file="$work/readback.rc"
	rm -f "$rc_file"
	actual="$(
		( head -c "$len" "$source"; printf '%s\n' "$?" >"$rc_file" ) | sha256sum
	)" || return 1
	if [ "$(cat "$rc_file" 2>/dev/null)" != 0 ]; then
		rm -f "$rc_file"
		return 1
	fi
	rm -f "$rc_file"
	actual="${actual%% *}"
	[ "${#actual}" = 64 ] && [ "$actual" = "$expected" ]
}

g100_persist() {
	local dev="$1" source="$2" dest="$work/data/$3" rc=0
	mount -t ubifs "$dev" "$work/data" || return 1
	mkdir -p "$work/data/.zwrt" && cp "$source" "$dest.tmp" &&
		mv "$dest.tmp" "$dest" && sync || rc=1
	umount "$work/data" || return 1
	[ "$rc" = 0 ] && mount -t ubifs -o ro "$dev" "$work/data" || return 1
	cmp "$source" "$dest" >/dev/null || rc=1
	umount "$work/data" || return 1
	return "$rc"
}

g100_write_volumes() {
	local vol root data name
	for name in rootfs_data rootfs; do
		vol="$(zte_find_ubi_vol "$ubidev" "$name")"
		[ -z "$vol" ] || ubirmvol "/dev/$ubidev" -N "$name" || return 1
	done
	ubimkvol "/dev/$ubidev" -N rootfs -s "$rsz" &&
		ubimkvol "/dev/$ubidev" -N rootfs_data -m || return 1
	root="$(zte_find_ubi_vol "$ubidev" rootfs)" &&
		data="$(zte_find_ubi_vol "$ubidev" rootfs_data)" || return 1
	[ -n "$root" ] && [ -n "$data" ] || return 1
	ubiupdatevol "/dev/$root" "$work/root" && sync || return 1
	rm -f "$work/root"
	g100_readback "/dev/$root" "$rsz" "$rsha" || {
		v "系统文件回读校验失败，未改写启动内核。"
		return 1
	}
	if [ -n "$UPGRADE_BACKUP" ] && ! g100_persist "/dev/$data" "$UPGRADE_BACKUP" sysupgrade.tgz; then
		printf 'failed\n' >/tmp/zwrt-config-restored
		v "配置备份写入或回读失败，已暂停升级。"
		return 1
	fi
	[ "$online" = 0 ] || g100_persist "/dev/$data" "$work/receipt" .zwrt/upgrade-receipt.json
}

g100_write_kernel() {
	local dev="/dev/mtd$kmtd" rc=0
	flash_erase "$dev" 0 0 && nandwrite -p "$dev" "$work/kernel" && sync || return 1
	# nanddump may pad to a page boundary. Check its own exit status first,
	# then require exactly the expected payload bytes, excluding padding.
	nanddump -q --bb=skipbad -l "$ksz" -f "$work/dump" "$dev" || return 1
	g100_readback "$work/dump" "$ksz" "$ksha" || rc=1
	rm -f "$work/dump"
	return "$rc"
}

g100_write_transaction() {
	local ubidev
	g100_preflight || { v "升级预检未通过，未擦除存储。"; return 1; }
	# Pre-arm so that a killed writer cannot accidentally enter reboot().
	(umask 077; printf 'g100-writing-v1\n' >"$work/armed") &&
		[ ! -e /tmp/zwrt-upgrade-recovery ] && [ ! -L /tmp/zwrt-upgrade-recovery ] &&
		mv "$work/armed" /tmp/zwrt-upgrade-recovery &&
		[ -f /tmp/zwrt-upgrade-recovery ] || return 1
	if g100_write_volumes && g100_write_kernel && sync && rm -f /tmp/zwrt-upgrade-recovery; then
		v "系统和启动内核已完成回读校验。"
		return 0
	fi
	v "写入未完成，已暂停重启。请勿断电，请通过原局域网地址或控制台恢复。"
	g100_recovery_ssh || v "局域网安全登录不可用，请保留供电并使用控制台恢复。"
	return 1
}
