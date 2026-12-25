// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven readiness gate (IPv4/IPv6 route, DNS resolution, clock/TLS, overlay space),
//! bounded 3-step backoff, and injectable `SystemOps` for offline host tests.

use std::fs;
use std::net::ToSocketAddrs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use crate::apk;
use crate::state::{now_unix_secs, resolve_sysroot};

pub const MIN_OVERLAY_FREE_BYTES: u64 = 12 * 1024 * 1024;
pub const MIN_OVERLAY_FREE_BYTES_PROXY: u64 = 24 * 1024 * 1024;

/// Bounded 3-step backoff schedule: 5s -> 15s -> 45s (±10% jitter, total strictly < 65s).
pub const BACKOFF_BASE_MS: [u64; 3] = [5_000, 15_000, 45_000];
pub const BACKOFF_MAX_TOTAL_MS: u64 = 64_900;

/// Minimum sane fallback epoch when neither `/var/state/ntp_last_sync` nor `openwrt_release` exists.
const FALLBACK_MIN_EPOCH: u64 = 1_700_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn err(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn success(&self) -> bool {
        self.exit_code == 0
    }

    pub fn combined(&self) -> String {
        if self.stdout.is_empty() {
            self.stderr.clone()
        } else if self.stderr.is_empty() {
            self.stdout.clone()
        } else {
            format!("{}\n{}", self.stdout, self.stderr)
        }
    }
}

/// Injectable OS abstraction so unit tests can mock routing, DNS, clock, overlay space,
/// sleeping, and command execution (`apk`, init scripts, `kmodloader`, `block`) offline.
pub trait SystemOps {
    fn has_default_route(&self, sysroot: &Path) -> bool;
    fn resolve_host(&self, host: &str) -> bool;
    fn now_unix_secs(&self) -> u64;
    fn overlay_avail_bytes(&self, sysroot: &Path) -> Option<u64>;
    fn sleep(&self, duration: Duration);
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String>;
}

/// Production implementation operating against real `/proc`, DNS, `statvfs`, and subprocesses.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystemOps;

impl SystemOps for RealSystemOps {
    fn has_default_route(&self, sysroot: &Path) -> bool {
        check_proc_default_route(sysroot)
    }

    fn resolve_host(&self, host: &str) -> bool {
        (host, 443)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
    }

    fn now_unix_secs(&self) -> u64 {
        now_unix_secs()
    }

    fn overlay_avail_bytes(&self, sysroot: &Path) -> Option<u64> {
        let overlay = resolve_sysroot(sysroot, "/overlay");
        if overlay.exists() {
            fs_avail_bytes(&overlay).or_else(|| fs_avail_bytes(sysroot))
        } else {
            fs_avail_bytes(sysroot)
        }
    }

    fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            thread::sleep(duration);
        }
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String> {
        let out = Command::new(program)
            .args(args)
            .env_remove("LD_PRELOAD")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn {program}: {e}"))?;
        Ok(CmdOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Zero-fork check of `<sysroot>/proc/net/route` (IPv4) OR `<sysroot>/proc/net/ipv6_route` (IPv6).
pub fn check_proc_default_route(sysroot: &Path) -> bool {
    if let Ok(v4) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/net/route")) {
        if has_ipv4_default_route(&v4) {
            return true;
        }
    }
    if let Ok(v6) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/net/ipv6_route")) {
        if has_ipv6_default_route(&v6) {
            return true;
        }
    }
    false
}

/// Parse Linux `/proc/net/route` for an active (`RTF_UP`) non-loopback IPv4 default route.
pub fn has_ipv4_default_route(proc_net_route: &str) -> bool {
    for line in proc_net_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let mask_ok = cols.get(7).is_none_or(|m| *m == "00000000");
        if iface != "lo" && dest == "00000000" && mask_ok && (flags & 0x1) != 0 {
            return true;
        }
    }
    false
}

/// Parse Linux `/proc/net/ipv6_route` for an active (`RTF_UP`, non-`RTF_REJECT`) non-loopback IPv6 default route.
pub fn has_ipv6_default_route(proc_net_ipv6_route: &str) -> bool {
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0020_0000;
    for line in proc_net_ipv6_route.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dest = cols[0];
        let prefix_len = cols[1];
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        let dev = cols[9];
        if dev != "lo"
            && dest == "00000000000000000000000000000000"
            && prefix_len == "00"
            && (flags & RTF_UP) != 0
            && (flags & RTF_REJECT) == 0
        {
            return true;
        }
    }
    false
}

/// Verify at least one active repository hostname resolves via DNS (`ToSocketAddrs`).
pub fn check_repo_dns_ready(sysroot: &Path, ops: &dyn SystemOps) -> bool {
    let mut hosts = apk::parse_repo_hosts(sysroot);
    if hosts.is_empty() {
        hosts.push("downloads.openwrt.org".to_string());
        hosts.push("heroicus.github.io".to_string());
    }
    hosts.iter().any(|h| ops.resolve_host(h))
}

/// Verify wall-clock validity before HTTPS `apk` calls:
/// `/var/state/ntp_last_sync` exists OR `now_secs >= mtime(/rom/etc/openwrt_release)`.
pub fn is_clock_valid(sysroot: &Path, now_secs: u64) -> bool {
    if resolve_sysroot(sysroot, "/var/state/ntp_last_sync").exists() {
        return true;
    }
    for rel in ["rom/etc/openwrt_release", "etc/openwrt_release"] {
        let p = resolve_sysroot(sysroot, rel);
        if let Ok(meta) = fs::metadata(&p) {
            if let Ok(mtime) = meta.modified() {
                if let Ok(dur) = mtime.duration_since(UNIX_EPOCH) {
                    return now_secs >= dur.as_secs();
                }
            }
        }
    }
    now_secs >= FALLBACK_MIN_EPOCH
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessStatus {
    Ready,
    WaitingWan(&'static str),
    WaitingNtp(&'static str),
    NoSpace { avail_bytes: u64, required_bytes: u64 },
}

pub fn required_overlay_bytes(pending_pkgs: &[String]) -> u64 {
    if pending_pkgs.iter().any(|p| apk::is_proxy_pkg(p)) {
        MIN_OVERLAY_FREE_BYTES_PROXY
    } else {
        MIN_OVERLAY_FREE_BYTES
    }
}

/// Evaluate all 4 readiness gates (Route -> DNS -> Clock/TLS -> Overlay Space).
pub fn evaluate_readiness(
    sysroot: &Path,
    pending_pkgs: &[String],
    ops: &dyn SystemOps,
) -> ReadinessStatus {
    if !ops.has_default_route(sysroot) {
        return ReadinessStatus::WaitingWan("no_default_route");
    }
    if !check_repo_dns_ready(sysroot, ops) {
        return ReadinessStatus::WaitingWan("dns_unresolved");
    }
    if !is_clock_valid(sysroot, ops.now_unix_secs()) {
        return ReadinessStatus::WaitingNtp("clock_behind_build_epoch");
    }
    let req = required_overlay_bytes(pending_pkgs);
    if let Some(avail) = ops.overlay_avail_bytes(sysroot) {
        if avail < req {
            return ReadinessStatus::NoSpace {
                avail_bytes: avail,
                required_bytes: req,
            };
        }
    }
    ReadinessStatus::Ready
}

/// Compute bounded ±10% jittered backoff for `step` (`0..3`), guaranteeing
/// each step lies within `[0.9 * base, 1.1 * base]` and cumulative total stays `< 65s`.
pub fn compute_backoff_duration(step: usize, seed: u64, elapsed_ms: u64) -> Duration {
    let base = *BACKOFF_BASE_MS.get(step).unwrap_or(&45_000);
    // Deterministic 64-bit mix (splitmix64 step) yielding offset in [-100, +100] permille.
    let mut z = seed
        .wrapping_add((step as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        .wrapping_add(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let pct_permille = (z % 201) as i64 - 100; // -100..=+100 (-10%..+10%)
    let min_ms = (base * 900) / 1000;
    let max_ms = (base * 1100) / 1000;
    let jittered = ((base as i64 * (1000 + pct_permille)) / 1000)
        .clamp(min_ms as i64, max_ms as i64) as u64;
    let remaining_budget = BACKOFF_MAX_TOTAL_MS.saturating_sub(elapsed_ms);
    let bounded = jittered.min(remaining_budget.max(min_ms));
    Duration::from_millis(bounded)
}

/// Query available bytes on the filesystem containing `path` via Linux `statvfs` (zero fork).
#[cfg(target_os = "linux")]
pub fn fs_avail_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};
    use std::os::unix::ffi::OsStrExt;

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
    if unsafe { statvfs(cpath.as_ptr(), &mut sv) } != 0 || sv.f_blocks == 0 {
        return None;
    }
    let bsize = if sv.f_frsize != 0 {
        sv.f_frsize as u64
    } else {
        sv.f_bsize as u64
    };
    Some(sv.f_bavail.saturating_mul(bsize))
}

#[cfg(not(target_os = "linux"))]
pub fn fs_avail_bytes(_path: &Path) -> Option<u64> {
    None
}
