#!/bin/sh
# Laser-safe supervisor for ZTE ZX279201 companion mini-OLT (Route A).
# Unconditionally re-asserts 1490nm tx_disable=1 and clears fttr0 active GEM
# list on ANY exit, signal, prerequisite failure, or child crash.

# Guard against 64-bit procd/libsetlbf.so LD_PRELOAD breaking sysfs writes or
# warning under the isolated 32-bit ARMhf loader.
unset LD_PRELOAD

OEM_DIR="${ZTE_MINIOLT_OEM_DIR:-/etc/zte-miniolt}"
OEM_BIN="$OEM_DIR/xpondrvARM32.bin"
OEM_LIBDIR="$OEM_DIR/lib"
OEM_LOADER="$OEM_LIBDIR/ld-linux-armhf.so.3"
SHIM_LIBDIR="${ZTE_MINIOLT_SHIM_LIBDIR:-/usr/libexec/zte-miniolt/lib}"
WORKDIR="${ZTE_MINIOLT_WORKDIR:-/var/run/zte-miniolt}"
STATE_JSON="$WORKDIR/state.json"
OSSTMP="${ZTE_MINIOLT_OSSTMP:-/var/osstmp}"
ETH_SYSFS="${ZTE_MINIOLT_ETH_SYSFS:-/sys/devices/platform/soc/19000000.ethernet}"
SPI_ROOT="${ZTE_MINIOLT_SPI_ROOT:-/sys/bus/spi/drivers/zx279201}"
NET_ROOT="${ZTE_MINIOLT_NET_ROOT:-/sys/class/net}"
OLT_OWNER_LOCK="${OLT_OWNER_LOCK:-/var/lock/ferro-olt-owner.lock}"
OLT_OWNER_FLOCK="${OLT_OWNER_FLOCK:-${OLT_OWNER_LOCK}.flock}"
ZWRT_OLT_BIN="${ZWRT_OLT_BIN:-/usr/sbin/zwrt-olt}"

CHILD_PID=""
SPI_DIR=""
CLEANED=0
LOCK_ACQUIRED=0

release_owner_lock() {
	[ "$LOCK_ACQUIRED" -eq 1 ] || return 0
	local my_pid="$$" cur_owner="" cur_pid="" line
	if [ -x "$ZWRT_OLT_BIN" ]; then
		"$ZWRT_OLT_BIN" owner-lock release --stack zte-miniolt --pid "$my_pid" --lock-path "$OLT_OWNER_LOCK" >/dev/null 2>&1 || true
		LOCK_ACQUIRED=0
		return 0
	fi
	if command -v flock >/dev/null 2>&1; then
		mkdir -p "$(dirname "$OLT_OWNER_FLOCK")" 2>/dev/null || true
		(
			flock 9 || exit 1
			if [ -f "$OLT_OWNER_LOCK" ]; then
				while IFS= read -r line || [ -n "$line" ]; do
					case "$line" in
						owner=*) cur_owner="${line#owner=}" ;;
						pid=*) cur_pid="${line#pid=}" ;;
					esac
				done < "$OLT_OWNER_LOCK"
				if [ "$cur_owner" = "zte-miniolt" ] && [ "$cur_pid" = "$my_pid" ]; then
					rm -f "$OLT_OWNER_LOCK" 2>/dev/null || true
				fi
			fi
		) 9>"$OLT_OWNER_FLOCK" 2>/dev/null || true
	elif [ -f "$OLT_OWNER_LOCK" ]; then
		while IFS= read -r line || [ -n "$line" ]; do
			case "$line" in
				owner=*) cur_owner="${line#owner=}" ;;
				pid=*) cur_pid="${line#pid=}" ;;
			esac
		done < "$OLT_OWNER_LOCK"
		if [ "$cur_owner" = "zte-miniolt" ] && [ "$cur_pid" = "$my_pid" ]; then
			rm -f "$OLT_OWNER_LOCK" 2>/dev/null || true
		fi
	fi
	LOCK_ACQUIRED=0
}

acquire_owner_lock() {
	local my_pid="$$" cur_owner="" cur_pid="" line rc=0
	if [ -x "$ZWRT_OLT_BIN" ]; then
		"$ZWRT_OLT_BIN" owner-lock acquire --stack zte-miniolt --pid "$my_pid" --lock-path "$OLT_OWNER_LOCK" >/dev/null 2>&1 || rc=$?
		if [ "$rc" -eq 0 ]; then
			LOCK_ACQUIRED=1
			return 0
		fi
		log_msg "OLT_OWNER_CONFLICT: failed acquiring $OLT_OWNER_LOCK via zwrt-olt owner-lock (rc=$rc)"
		return "$rc"
	fi
	mkdir -p "$(dirname "$OLT_OWNER_LOCK")" "$(dirname "$OLT_OWNER_FLOCK")" 2>/dev/null || true
	if ! command -v flock >/dev/null 2>&1; then
		log_msg "OLT_LOCK_IO_ERROR: flock unavailable; refusing unlocked lock acquisition on $OLT_OWNER_LOCK"
		return 1
	fi
	(
		flock 9 || exit 1
		if [ -f "$OLT_OWNER_LOCK" ]; then
			cur_owner=""
			cur_pid=""
			while IFS= read -r line || [ -n "$line" ]; do
				case "$line" in
					owner=*) cur_owner="${line#owner=}" ;;
					pid=*) cur_pid="${line#pid=}" ;;
				esac
			done < "$OLT_OWNER_LOCK"
			case "$cur_pid" in
				''|*[!0-9]*)
					log_msg "OLT_LOCK_IO_ERROR: corrupt $OLT_OWNER_LOCK; refusing start"
					exit 1
					;;
			esac
			if [ -z "$cur_owner" ]; then
				log_msg "OLT_LOCK_IO_ERROR: missing owner in $OLT_OWNER_LOCK; refusing start"
				exit 1
			fi
			if [ "$cur_pid" -gt 0 ] 2>/dev/null && kill -0 "$cur_pid" 2>/dev/null; then
				if [ "$cur_owner" != "zte-miniolt" ] || [ "$cur_pid" != "$my_pid" ]; then
					log_msg "OLT_OWNER_CONFLICT: optical port owned by $cur_owner (pid=$cur_pid); refusing start"
					exit 1
				fi
			fi
			rm -f "$OLT_OWNER_LOCK" 2>/dev/null || true
		fi
		if ! ( set -C; printf 'owner=zte-miniolt\npid=%s\nperipheral=/dev/peripheral\nacquired_at=%s\n' "$my_pid" "$(date +%s 2>/dev/null || echo 0)" > "$OLT_OWNER_LOCK" ) 2>/dev/null; then
			log_msg "OLT_OWNER_CONFLICT: failed to atomically acquire $OLT_OWNER_LOCK"
			exit 1
		fi
	) 9>"$OLT_OWNER_FLOCK" || rc=$?
	[ "$rc" -eq 0 ] || return "$rc"
	LOCK_ACQUIRED=1
	return 0
}

log_msg() {
	if command -v logger >/dev/null 2>&1; then
		logger -t zte-miniolt "$*"
	else
		echo "zte-miniolt: $*" >&2
	fi
}

find_miniolt_sysfs() {
	local d
	for d in "$SPI_ROOT"/*; do
		if [ -w "$d/fttr_ctrl" ] || [ -r "$d/miniolt_serdes" ]; then
			printf '%s' "$d"
			return 0
		fi
	done
	return 1
}

assert_laser_off() {
	local dir="${SPI_DIR:-$(find_miniolt_sysfs 2>/dev/null || true)}"
	if [ -n "$dir" ] && [ -w "$dir/fttr_ctrl" ]; then
		echo 'tx_disable=1' > "$dir/fttr_ctrl" 2>/dev/null || true
	fi
}

clear_fttr_runtime() {
	local p
	for p in "$NET_ROOT/fttr0/device/fttr_gem_list" "$NET_ROOT/fttr0/fttr_gem_list"; do
		if [ -w "$p" ]; then
			echo '' > "$p" 2>/dev/null || true
			break
		fi
	done
	if [ -w "$ETH_SYSFS/fttr_enable" ]; then
		echo '0' > "$ETH_SYSFS/fttr_enable" 2>/dev/null || true
	fi
	rm -f "$STATE_JSON" "$STATE_JSON.tmp" 2>/dev/null || true
}

cleanup() {
	[ "$CLEANED" -eq 1 ] && return
	CLEANED=1

	if [ "$LOCK_ACQUIRED" = "1" ]; then
		assert_laser_off
		clear_fttr_runtime
	fi

	if [ -n "$CHILD_PID" ] && kill -0 "$CHILD_PID" 2>/dev/null; then
		kill -TERM "$CHILD_PID" 2>/dev/null || true
		local i=0
		while [ "$i" -lt 20 ] && kill -0 "$CHILD_PID" 2>/dev/null; do
			sleep 1 2>/dev/null || break
			i=$((i + 1))
			[ "$i" -ge 3 ] && break
		done
		if kill -0 "$CHILD_PID" 2>/dev/null; then
			kill -KILL "$CHILD_PID" 2>/dev/null || true
		fi
		wait "$CHILD_PID" 2>/dev/null || true
	fi

	if [ "$LOCK_ACQUIRED" = "1" ]; then
		# Re-assert laser OFF after child exits so no in-flight register write can undo it.
		assert_laser_off
		clear_fttr_runtime
		release_owner_lock
	fi
}

trap cleanup EXIT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 129' HUP

acquire_owner_lock || exit 1

SPI_DIR="$(find_miniolt_sysfs)" || {
	log_msg "no zx279201 companion hardware found"
	exit 1
}

# Hard laser-off guard before touching any register or optics.
assert_laser_off

if [ ! -f "$OEM_BIN" ] || [ -L "$OEM_BIN" ] || [ ! -x "$OEM_BIN" ]; then
	log_msg "missing executable $OEM_BIN (run: zte-miniolt-ctl import-oem <oem_dir>)"
	exit 1
fi
if [ ! -f "$OEM_LOADER" ] || [ -L "$OEM_LOADER" ] || [ ! -x "$OEM_LOADER" ]; then
	log_msg "missing executable $OEM_LOADER (run: zte-miniolt-ctl import-oem <oem_dir>)"
	exit 1
fi
if [ ! -f "$SHIM_LIBDIR/libctsgw.so" ]; then
	log_msg "missing $SHIM_LIBDIR/libctsgw.so"
	exit 1
fi

# Runtime 0600 sysfs activation (no /etc/modules.d/ edits).
if [ -w "$SPI_DIR/fttr_ctrl" ]; then
	echo 'enable=1' > "$SPI_DIR/fttr_ctrl" || {
		log_msg "failed to enable zx279201 mini-OLT subsystem"
		exit 1
	}
fi
assert_laser_off

if [ -w "$ETH_SYSFS/companion_miniolt_enable" ]; then
	echo '1' > "$ETH_SYSFS/companion_miniolt_enable" || {
		log_msg "failed to enable companion mini-OLT netdevs"
		exit 1
	}
fi
if [ -w "$ETH_SYSFS/fttr_enable" ]; then
	echo '1' > "$ETH_SYSFS/fttr_enable" || {
		log_msg "failed to enable companion fttr0 datapath"
		exit 1
	}
fi

if [ ! -c /dev/peripheral ]; then
	log_msg "/dev/peripheral unavailable after fttr_ctrl enable=1"
	exit 1
fi
if [ ! -d "$NET_ROOT/mini-olt" ] || [ ! -d "$NET_ROOT/fttr0" ]; then
	log_msg "mini-olt or fttr0 netdev missing after companion_miniolt_enable"
	exit 1
fi

serdes_state="$(cat "$SPI_DIR/miniolt_serdes" 2>/dev/null || true)"
case "$serdes_state" in
	*enabled=1*pll_locked=1*) ;;
	*)
		log_msg "downstream PON SerDes not locked ($serdes_state)"
		exit 1
		;;
esac

# UX3326S downstream optical BOSA calibration gate (laser stays OFF).
auto_cal="$(uci -q get zte-miniolt.main.auto_calibrate 2>/dev/null || echo 1)"
is_calibrated() {
	zte-ponctl fttr-status 2>/dev/null | grep -q '"calibrated":true'
}

if ! is_calibrated; then
	if [ "$auto_cal" != "0" ]; then
		log_msg "UX3326S uncalibrated; running auto-calibration from mtd3 (laser OFF)"
		zte-ponctl fttr-calibrate --auto-mtd3 || {
			log_msg "UX3326S auto-calibration failed; refusing to enable 1490nm laser"
			exit 1
		}
	fi
	if ! is_calibrated; then
		log_msg "UX3326S still uncalibrated; refusing to enable 1490nm laser"
		exit 1
	fi
fi
assert_laser_off

# Bring up mini-olt and dynamically enslave fttr0 into br-lan (zero UCI network edit).
bridge="$(uci -q get zte-miniolt.main.bridge 2>/dev/null || echo br-lan)"
mkdir -p "$WORKDIR" "$OSSTMP"
chmod 0700 "$WORKDIR" 2>/dev/null || true
clear_fttr_runtime

ip link set dev mini-olt up || {
	log_msg "failed to bring mini-olt up"
	exit 1
}

if [ -n "$bridge" ] && [ -d "$NET_ROOT/$bridge" ]; then
	ip link set dev fttr0 master "$bridge" up || {
		log_msg "failed to bridge fttr0 into $bridge"
		exit 1
	}
else
	ip link set dev fttr0 up || {
		log_msg "failed to bring fttr0 up"
		exit 1
	}
fi

log_msg "starting mini-OLT control plane via isolated ARM32hf loader"
env -u LD_PRELOAD "$OEM_LOADER" --library-path "$SHIM_LIBDIR:$OEM_LIBDIR" "$OEM_BIN" &
CHILD_PID=$!

# Wait for libctsgw.so Event 7 initialization (state.json created) before enabling laser.
ready=0
ticks=0
while [ "$ticks" -lt 15 ]; do
	if ! kill -0 "$CHILD_PID" 2>/dev/null; then
		log_msg "xpondrvARM32.bin exited prematurely before OLT init; laser remains OFF"
		wait "$CHILD_PID"
		exit 1
	fi
	if [ -f "$STATE_JSON" ]; then
		ready=1
		break
	fi
	sleep 1
	ticks=$((ticks + 1))
done

if [ "$ready" -ne 1 ]; then
	log_msg "timed out waiting for mini-OLT control plane init; laser remains OFF"
	exit 1
fi

# Allow OLT MAC / OMCI socket init to settle before clearing tx_disable.
sleep 2
if ! kill -0 "$CHILD_PID" 2>/dev/null; then
	log_msg "xpondrvARM32.bin exited during OLT init settle; laser remains OFF"
	wait "$CHILD_PID"
	exit 1
fi

echo 'tx_disable=0' > "$SPI_DIR/fttr_ctrl" || {
	log_msg "failed to clear tx_disable=0"
	exit 1
}
log_msg "mini-OLT active (bridge=${bridge:-none}); 1490nm downstream laser enabled"

wait "$CHILD_PID"
rc=$?
log_msg "mini-OLT control plane exited with status $rc; laser disabled"
exit "$rc"
