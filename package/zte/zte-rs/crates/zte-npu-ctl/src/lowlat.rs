// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Unified Low-Latency Supervisor (`zte-lowlat`).
//!
//! Replaces fragile shell `sleep` hotplug/init subshells with a single procd-managed
//! Rust daemon that owns:
//! - Symmetric dual-core SMP thread & hardware IRQ affinity (`0x3` / `"0-1"`) with
//!   `dnsmasq` nice recovery (never pinning single-core or demoting `dnsmasq`);
//! - Dynamic Adaptive AQL (`auto` | `gaming` | `throughput`) with 2s enter / 20s exit
//!   hysteresis driven by kernel `NETLINK_NETFILTER` conntrack events + `inotify`
//!   config/lease watches (zero idle `/proc/net/nf_conntrack` polling).

use std::collections::{HashMap, HashSet};
use std::env;
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::os::raw::c_char;
use std::os::raw::{c_int, c_ulong, c_void};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{self, kill, pid_t, signal, SIGHUP, SIGINT, SIGTERM, SIGUSR1};
use zte_sys::sysfs;

use crate::cpupin::{
    is_numeric_name, parse_strict_int, read_proc_argv0_base, read_proc_comm, run_cpupin,
    LinuxProcessControl, ProcessControl,
};

pub const DEFAULT_STATE_PATH: &str = "/var/run/zte-lowlat.json";
pub const DEFAULT_PID_PATH: &str = "/var/run/zte-lowlat.pid";
pub const DEFAULT_STOPPED_PATH: &str = "/tmp/g100s-lowlat.stopped";
pub const DEFAULT_WIFI_FW4_PENDING: &str = "/var/run/ferro-wifi-fw4.pending";
pub const DEFAULT_AQL_ROOT: &str = "/sys/kernel/debug/ieee80211";
pub const DEFAULT_PROC_ROOT: &str = "/proc";
pub const DEFAULT_PCI_ROOT: &str = "/sys/bus/pci/devices";
pub const DEFAULT_SQM_UCI: &str = "/etc/config/sqm-npu";
pub const DEFAULT_FIREWALL_UCI: &str = "/etc/config/firewall";
pub const DEFAULT_WIRELESS_UCI: &str = "/etc/config/wireless";
pub const DEFAULT_DHCP_LEASES: &str = "/tmp/dhcp.leases";
pub const DEFAULT_WIFI7_BIN: &str = "/usr/sbin/zte-wifi7";

pub const CONTROL_PLANE_COMMS: &str =
    "uhttpd,rpcd,usteerd,sqm-npu-autorate,sqm-npu-autorat,zte-pond,zte-pon-mgr,zte-lowlat";
pub const WIFI_KTHREAD_COMMS: &str = "mt76-tx*";

pub const ENTER_HYSTERESIS_SEC: u32 = 2;
pub const EXIT_HYSTERESIS_SEC: u32 = 20;
pub const AQL_SCAN_INTERVAL_SEC: u32 = 4;
pub const MIN_GAME_FLOW_PKTS: u64 = 40;
pub const POLL_TIMEOUT_ACTIVE_MS: i32 = 1_000;
pub const POLL_TIMEOUT_CANDIDATE_MS: i32 = 2_000;
pub const POLL_TIMEOUT_IDLE_MLO_MS: i32 = 5_000;
pub const POLL_TIMEOUT_IDLE_NO_MLO_MS: i32 = 30_000;
pub const POLL_TIMEOUT_FALLBACK_MS: i32 = 4_000;
const CANDIDATE_VERIFY_INTERVAL_SEC: u32 = 2;
const CANDIDATE_MAX_PROBES: u8 = 4;
const ARP_PROCFS_REFRESH_SEC: u32 = 16;
const PIN_SWEEP_INTERVAL_SEC: u32 = 30;
const STATE_FLUSH_INTERVAL_SEC: u32 = 30;
const FW4_DEBOUNCE_SEC: u32 = 4;
const FW4_BRIDGE_RETRY_SEC: u32 = 2;
const FW4_BRIDGE_RETRY_MAX: u32 = 3;
const POST_FW4_REPIN_SEC: u32 = 6;
const COLD_BOOT_WIFI_FW4_DEBOUNCE_MS: u64 = 2_000;
const WIFI_BRIDGE_WAIT_MAX_MS: u64 = 2_500;
const WIFI_BRIDGE_WAIT_STEP_MS: u64 = 100;

const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

// Linux Netlink / Conntrack Netlink / RTNETLINK / Inotify UAPI constants (aarch64 & x86_64).
#[cfg(target_os = "linux")]
const NETLINK_ROUTE: c_int = 0;
#[cfg(target_os = "linux")]
const NETLINK_NETFILTER: c_int = 12;
#[cfg(target_os = "linux")]
const SO_RCVBUFFORCE: c_int = 33;
#[cfg(target_os = "linux")]
const CT_NETLINK_RCVBUF_BYTES: c_int = 256 * 1024;
#[cfg(target_os = "linux")]
const NEIGH_NETLINK_RCVBUF_BYTES: c_int = 64 * 1024;
#[cfg(target_os = "linux")]
const ENOBUFS: c_int = 105;

const NLMSG_OVERRUN: u16 = 4;
const NLA_TYPE_MASK: u16 = 0x3FFF;
const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;
const IPPROTO_UDP_U8: u8 = 17;

pub const NFNL_SUBSYS_CTNETLINK: u8 = 1;
pub const IPCTNL_MSG_CT_NEW: u8 = 0;
pub const IPCTNL_MSG_CT_DELETE: u8 = 2;
#[cfg(target_os = "linux")]
const NFNLGRP_CONNTRACK_MASK: u32 = 1 | 2 | 4; // NEW (1) | UPDATE (2) | DESTROY (4)

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_STATUS: u16 = 3;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_ID: u16 = 12;
const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

pub const IPS_SEEN_REPLY: u32 = 1 << 1;
pub const IPS_DYING: u32 = 1 << 9;

#[cfg(target_os = "linux")]
const RTMGRP_NEIGH: u32 = 4;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;

#[cfg(target_os = "linux")]
const IN_NONBLOCK: c_int = 0o4000;
#[cfg(target_os = "linux")]
const IN_CLOEXEC: c_int = 0o2000000;
const IN_MODIFY: u32 = 0x0000_0002;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const IN_MOVE_SELF: u32 = 0x0000_0800;
const IN_Q_OVERFLOW: u32 = 0x0000_4000;
const IN_IGNORED: u32 = 0x0000_8000;

#[cfg(target_os = "linux")]
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy, Default)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
}

#[cfg(target_os = "linux")]
extern "C" {
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
    fn inotify_rm_watch(fd: c_int, wd: c_int) -> c_int;
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
static WIFI_ADD_FLAG: AtomicBool = AtomicBool::new(false);
static SIGNAL_WAKE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

fn notify_signal_pipe() {
    let wfd = SIGNAL_WAKE_WRITE_FD.load(Ordering::Relaxed);
    if wfd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = libc_ffi::write(wfd, &byte as *const u8 as *const c_void, 1);
        }
    }
}

extern "C" fn on_stop_signal(_sig: c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

extern "C" fn on_reload_signal(_sig: c_int) {
    RELOAD_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

extern "C" fn on_wifi_add_signal(_sig: c_int) {
    WIFI_ADD_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

fn install_signal(sig: c_int, handler: extern "C" fn(c_int)) {
    unsafe {
        let _ = signal(sig, handler as usize);
    }
}

struct SignalWakePipe {
    rfd: c_int,
    wfd: c_int,
}

impl SignalWakePipe {
    fn open() -> Option<Self> {
        let mut fds = [-1 as c_int; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        for &fd in &fds {
            unsafe {
                let _ = libc_ffi::fcntl(fd, F_SETFD, FD_CLOEXEC);
                let fl = libc_ffi::fcntl(fd, libc_ffi::F_GETFL);
                if fl >= 0 {
                    let _ = libc_ffi::fcntl(fd, libc_ffi::F_SETFL, fl | libc_ffi::O_NONBLOCK);
                }
            }
        }
        SIGNAL_WAKE_WRITE_FD.store(fds[1], Ordering::SeqCst);
        Some(Self {
            rfd: fds[0],
            wfd: fds[1],
        })
    }

    fn raw_fd(&self) -> c_int {
        self.rfd
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe {
                libc_ffi::read(self.rfd, buf.as_mut_ptr() as *mut c_void, buf.len())
            };
            if n <= 0 {
                break;
            }
        }
    }
}

impl Drop for SignalWakePipe {
    fn drop(&mut self) {
        SIGNAL_WAKE_WRITE_FD.store(-1, Ordering::SeqCst);
        unsafe {
            let _ = libc_ffi::close(self.rfd);
            let _ = libc_ffi::close(self.wfd);
        }
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Configured AQL policy stored in `sqm-npu.wan.aql_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AqlMode {
    Auto,
    Gaming,
    Throughput,
}

impl AqlMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "gaming" | "lowlat" => Some(Self::Gaming),
            "throughput" | "default" => Some(Self::Throughput),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Gaming => "gaming",
            Self::Throughput => "throughput",
        }
    }
}

/// Effective AQL hardware profile programmed into `/sys/kernel/debug/ieee80211/phy*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AqlProfile {
    Gaming,
    Throughput,
}

impl AqlProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gaming => "gaming",
            Self::Throughput => "throughput",
        }
    }

    pub fn txq_limits(self) -> [(u8, u32, u32); 4] {
        match self {
            Self::Gaming => [
                (0, 3000, 8000),
                (1, 3000, 8000),
                (2, 4000, 9000),
                (3, 2500, 6000),
            ],
            Self::Throughput => [
                (0, 5000, 12000),
                (1, 5000, 12000),
                (2, 5000, 12000),
                (3, 5000, 12000),
            ],
        }
    }

    pub fn threshold(self) -> u32 {
        match self {
            Self::Gaming | Self::Throughput => 24000,
        }
    }
}

/// Deterministic hysteresis state machine for Adaptive AQL (`auto` mode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveAqlFsm {
    effective: AqlProfile,
    enter_accum: u32,
    exit_accum: u32,
}

impl AdaptiveAqlFsm {
    pub fn new(initial_mode: AqlMode) -> Self {
        let effective = match initial_mode {
            AqlMode::Gaming => AqlProfile::Gaming,
            AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
        };
        Self {
            effective,
            enter_accum: 0,
            exit_accum: 0,
        }
    }

    pub fn effective(&self) -> AqlProfile {
        self.effective
    }

    /// True when `auto` mode is actively accumulating enter (2s) or exit (20s) hysteresis.
    pub fn is_transitioning(&self, mode: AqlMode, active_game_flows: u32) -> bool {
        mode == AqlMode::Auto
            && matches!(
                (self.effective, active_game_flows > 0),
                (AqlProfile::Throughput, true) | (AqlProfile::Gaming, false)
            )
    }

    /// Advance the FSM by `dt_sec` seconds and return `(effective_profile, transitioned)`.
    pub fn step(&mut self, mode: AqlMode, active_game_flows: u32, dt_sec: u32) -> (AqlProfile, bool) {
        let prev = self.effective;
        match mode {
            AqlMode::Gaming => {
                self.effective = AqlProfile::Gaming;
                self.enter_accum = 0;
                self.exit_accum = 0;
            }
            AqlMode::Throughput => {
                self.effective = AqlProfile::Throughput;
                self.enter_accum = 0;
                self.exit_accum = 0;
            }
            AqlMode::Auto => {
                let dt = dt_sec;
                if dt == 0 {
                    return (self.effective, false);
                }
                match self.effective {
                    AqlProfile::Throughput => {
                        if active_game_flows > 0 {
                            self.enter_accum = self.enter_accum.saturating_add(dt);
                            self.exit_accum = 0;
                            if self.enter_accum >= ENTER_HYSTERESIS_SEC {
                                self.effective = AqlProfile::Gaming;
                                self.enter_accum = 0;
                            }
                        } else {
                            self.enter_accum = 0;
                        }
                    }
                    AqlProfile::Gaming => {
                        if active_game_flows == 0 {
                            self.exit_accum = self.exit_accum.saturating_add(dt);
                            self.enter_accum = 0;
                            if self.exit_accum >= EXIT_HYSTERESIS_SEC {
                                self.effective = AqlProfile::Throughput;
                                self.exit_accum = 0;
                            }
                        } else {
                            self.exit_accum = 0;
                        }
                    }
                }
            }
        }
        (self.effective, self.effective != prev)
    }
}

/// Snapshot persisted to `/var/run/zte-lowlat.json` and printed by `zte-lowlat status`.
#[derive(Clone, Debug)]
pub struct LowlatStatus {
    pub ok: bool,
    pub error: String,
    pub running: bool,
    pub aql_mode: AqlMode,
    pub aql_effective: AqlProfile,
    pub active_game_flows: u32,
    pub cpu_isolated: bool,
    pub irq_isolated: bool,
    pub mlo_heals: u32,
    pub updated_at: u64,
}

impl Default for LowlatStatus {
    fn default() -> Self {
        Self {
            ok: true,
            error: String::new(),
            running: false,
            aql_mode: AqlMode::Auto,
            aql_effective: AqlProfile::Throughput,
            active_game_flows: 0,
            cpu_isolated: false,
            irq_isolated: false,
            mlo_heals: 0,
            updated_at: 0,
        }
    }
}

pub fn render_status_json(st: &LowlatStatus) -> String {
    let mut w = JsonWriter::with_capacity(384);
    w.begin_obj();
    w.kv_bool("ok", st.ok);
    w.kv_str("error", &st.error);
    w.kv_bool("running", st.running);
    w.kv_str("aql_mode", st.aql_mode.as_str());
    w.kv_str("aql_effective", st.aql_effective.as_str());
    w.kv_u64("active_game_flows", st.active_game_flows as u64);
    w.kv_u64("hysteresis_enter_sec", ENTER_HYSTERESIS_SEC as u64);
    w.kv_u64("hysteresis_exit_sec", EXIT_HYSTERESIS_SEC as u64);
    w.kv_bool("cpu_isolated", st.cpu_isolated);
    w.kv_bool("irq_isolated", st.irq_isolated);
    w.kv_u64("mlo_heals", st.mlo_heals as u64);
    w.kv_u64("updated_at", st.updated_at);
    w.end_obj();
    w.into_string()
}

fn write_atomic_0644(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zte-lowlat");
    let tmp = path.with_file_name(format!(".{fname}.{}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
    drop(f);
    fs::rename(&tmp, path)
}

/// Resolve runtime paths honoring `ZTE_SYSROOT` and `LOWLAT_*` test environment overrides.
#[derive(Clone, Debug)]
pub struct LowlatPaths {
    pub proc_root: PathBuf,
    pub pci_root: PathBuf,
    pub aql_root: PathBuf,
    pub state_path: PathBuf,
    pub pid_path: PathBuf,
    pub stopped_path: PathBuf,
    pub sqm_uci_path: PathBuf,
    pub firewall_uci_path: PathBuf,
    pub wireless_uci_path: PathBuf,
    pub dhcp_leases_path: PathBuf,
}

impl LowlatPaths {
    pub fn from_env() -> Self {
        let env_or = |var: &str, default: &str| -> PathBuf {
            if let Ok(v) = env::var(var) {
                if !v.is_empty() {
                    return PathBuf::from(v);
                }
            }
            sysfs::resolve_path(default)
        };
        Self {
            proc_root: env_or("LOWLAT_PROC_ROOT", DEFAULT_PROC_ROOT),
            pci_root: env_or("LOWLAT_PCI_ROOT", DEFAULT_PCI_ROOT),
            aql_root: env_or("LOWLAT_AQL_ROOT", DEFAULT_AQL_ROOT),
            state_path: env_or("LOWLAT_STATE_PATH", DEFAULT_STATE_PATH),
            pid_path: env_or("LOWLAT_PID_PATH", DEFAULT_PID_PATH),
            stopped_path: env_or("LOWLAT_STOPPED", DEFAULT_STOPPED_PATH),
            sqm_uci_path: env_or("LOWLAT_SQM_UCI", DEFAULT_SQM_UCI),
            firewall_uci_path: env_or("LOWLAT_FIREWALL_UCI", DEFAULT_FIREWALL_UCI),
            wireless_uci_path: env_or("LOWLAT_WIRELESS_UCI", DEFAULT_WIRELESS_UCI),
            dhcp_leases_path: env_or("LOWLAT_DHCP_LEASES", DEFAULT_DHCP_LEASES),
        }
    }
}

fn unquote_uci(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Parse `sqm-npu.wan.aql_mode` directly from `/etc/config/sqm-npu` (zero fork).
pub fn parse_aql_mode_from_uci(text: &str) -> AqlMode {
    let mut in_wan = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            let mut toks = rest.split_ascii_whitespace();
            let stype = toks.next().map(unquote_uci).unwrap_or("");
            let sname = toks.next().map(unquote_uci).unwrap_or("");
            in_wan = stype == "wan" && (sname.is_empty() || sname == "wan");
            continue;
        }
        if in_wan {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if key == "aql_mode" {
                    if let Some(m) = AqlMode::parse(val) {
                        return m;
                    }
                }
            }
        }
    }
    AqlMode::Auto
}

/// Update `option aql_mode '...'` inside `config wan 'wan'` (used directly in offline tests
/// and as fallback when `uci` CLI is unavailable).
pub fn rewrite_aql_mode_in_uci(text: &str, mode: AqlMode) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let mut in_wan = false;
    let mut seen_wan = false;
    let mut replaced = false;

    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            if in_wan && !replaced {
                out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
                replaced = true;
            }
            let mut toks = rest.split_ascii_whitespace();
            let stype = toks.next().map(unquote_uci).unwrap_or("");
            let sname = toks.next().map(unquote_uci).unwrap_or("");
            in_wan = stype == "wan" && (sname.is_empty() || sname == "wan");
            if in_wan {
                seen_wan = true;
            }
            out.push_str(raw);
            out.push('\n');
            continue;
        }
        if in_wan {
            if let Some(rest) = line.strip_prefix("option ") {
                let key = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
                if key == "aql_mode" {
                    if !replaced {
                        out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
                        replaced = true;
                    }
                    continue;
                }
            }
        }
        out.push_str(raw);
        out.push('\n');
    }

    if in_wan && !replaced {
        out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
        replaced = true;
    }
    if !seen_wan && !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!(
            "config wan 'wan'\n\toption aql_mode '{}'\n",
            mode.as_str()
        ));
    }
    out
}

fn persist_aql_mode(paths: &LowlatPaths, mode: AqlMode) -> Result<(), String> {
    let using_custom_root = sysfs::sysroot().is_some()
        || env::var_os("LOWLAT_SQM_UCI").is_some()
        || paths.sqm_uci_path != Path::new(DEFAULT_SQM_UCI);
    if !using_custom_root {
        let set_arg = format!("sqm-npu.wan.aql_mode={}", mode.as_str());
        let ok_set = Command::new("uci")
            .args(["set", &set_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok_set {
            return Err("执行 uci set sqm-npu.wan.aql_mode 失败".to_string());
        }
        let ok_commit = Command::new("uci")
            .args(["commit", "sqm-npu"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok_commit {
            return Err("执行 uci commit sqm-npu 失败".to_string());
        }
        return Ok(());
    }

    // Offline test / sysroot fixture path only: NEVER overwrite on read failure.
    let existing = fs::read_to_string(&paths.sqm_uci_path)
        .map_err(|e| format!("无法读取 {}: {e}", paths.sqm_uci_path.display()))?;
    let updated = rewrite_aql_mode_in_uci(&existing, mode);
    write_atomic_0644(&paths.sqm_uci_path, &updated)
        .map_err(|e| format!("无法写入 sqm-npu.wan.aql_mode: {e}"))
}

fn hostname_matches(lease_host: &str, wanted: &str) -> bool {
    let lh = lease_host.trim();
    let w = wanted.trim();
    if lh.is_empty() || w.is_empty() || lh == "*" {
        return false;
    }
    if lh.eq_ignore_ascii_case(w) {
        return true;
    }
    if lh.len() > w.len() && lh[..w.len()].eq_ignore_ascii_case(w) {
        let sep = lh.as_bytes()[w.len()];
        return matches!(sep, b'-' | b'_' | b' ' | b'.');
    }
    false
}

/// Lightweight `mtime` + size file cache to avoid re-reading/re-parsing unchanged
/// `/tmp/dhcp.leases` and `/proc/net/arp` on every adaptive AQL scan tick.
/// For Linux procfs pseudo-files (`len == 0`), refreshes on a bounded wall-clock
/// cadence (`procfs_refresh_sec`) or explicit force invalidation.
#[derive(Clone, Debug, Default)]
struct MtimeCachedFile {
    stamp: Option<(u64, u32, u64)>,
    content: String,
    reads: u64,
    procfs_elapsed_sec: u32,
}

impl MtimeCachedFile {
    fn refresh(&mut self, path: &Path, dt_sec: u32, procfs_refresh_sec: u32, force: bool) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            let changed = !self.content.is_empty() || self.stamp.is_some();
            self.stamp = None;
            self.content.clear();
            self.procfs_elapsed_sec = 0;
            return changed;
        };
        let len = meta.len();
        if len == 0 {
            self.procfs_elapsed_sec = self.procfs_elapsed_sec.saturating_add(dt_sec);
            if !force && self.reads > 0 && self.procfs_elapsed_sec < procfs_refresh_sec {
                return false;
            }
            self.procfs_elapsed_sec = 0;
            let next = fs::read_to_string(path).unwrap_or_default();
            self.reads = self.reads.saturating_add(1);
            let changed = next != self.content;
            self.content = next;
            self.stamp = None;
            return changed;
        }

        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        let next_stamp = Some((mtime.0, mtime.1, len));
        if !force && self.stamp == next_stamp {
            return false;
        }
        self.content = fs::read_to_string(path).unwrap_or_default();
        self.stamp = next_stamp;
        self.reads = self.reads.saturating_add(1);
        self.procfs_elapsed_sec = 0;
        true
    }
}

fn sqm_has_mac_policy(sqm_uci: &str) -> bool {
    sqm_uci.lines().any(|raw| {
        raw.trim()
            .strip_prefix("config ")
            .and_then(|rest| rest.split_ascii_whitespace().next())
            .map(unquote_uci)
            == Some("mac_policy")
    })
}

#[derive(Clone, Debug, Default)]
struct VipIpCache {
    leases: MtimeCachedFile,
    arp: MtimeCachedFile,
    vip_ips: Vec<String>,
    initialized: bool,
}

impl VipIpCache {
    fn resolve(
        &mut self,
        sqm_uci: &str,
        dhcp_leases_path: &Path,
        arp_path: &Path,
        dt_sec: u32,
        sqm_dirty: bool,
    ) -> &[String] {
        if !sqm_has_mac_policy(sqm_uci) {
            if !self.vip_ips.is_empty() {
                self.vip_ips.clear();
            }
            self.initialized = true;
            return &self.vip_ips;
        }
        let force = !self.initialized || sqm_dirty;
        let leases_changed =
            self.leases.refresh(dhcp_leases_path, dt_sec, ARP_PROCFS_REFRESH_SEC, force);
        let arp_changed = self.arp.refresh(arp_path, dt_sec, ARP_PROCFS_REFRESH_SEC, force);
        if force || leases_changed || arp_changed {
            self.vip_ips = resolve_vip_ips(sqm_uci, &self.leases.content, &self.arp.content);
            self.initialized = true;
        }
        &self.vip_ips
    }
}

/// Resolve IPv4 addresses of enabled `sqm-npu` `mac_policy` VIP sections from
/// DHCP leases + ARP table (supporting both `hostname` auto-VIP and static `mac`).
pub fn resolve_vip_ips(sqm_uci: &str, dhcp_leases: &str, arp_text: &str) -> Vec<String> {
    struct LeaseRec {
        expiry: u64,
        mac: String,
        ip: String,
        host: String,
    }
    let mut leases: Vec<LeaseRec> = Vec::new();
    for line in dhcp_leases.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            let expiry = parts[0].parse::<u64>().unwrap_or(0);
            leases.push(LeaseRec {
                expiry,
                mac: parts[1].to_ascii_lowercase(),
                ip: parts[2].to_string(),
                host: parts[3].to_string(),
            });
        }
    }

    let mut arp_mac_to_ip: Vec<(String, String)> = Vec::new();
    for line in arp_text.lines().skip(1) {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            let mac = parts[3].to_ascii_lowercase();
            if mac != "00:00:00:00:00:00" {
                arp_mac_to_ip.push((mac, parts[0].to_string()));
            }
        }
    }

    let mut vip_macs: Vec<String> = Vec::new();
    let mut in_mp = false;
    let mut enabled = true;
    let mut is_vip = false;
    let mut sec_mac = String::new();
    let mut sec_host = String::new();

    let flush_sec = |in_mp: bool,
                     enabled: bool,
                     is_vip: bool,
                     sec_mac: &str,
                     sec_host: &str,
                     leases: &[LeaseRec],
                     vip_macs: &mut Vec<String>| {
        if !in_mp || !enabled || !is_vip {
            return;
        }
        if !sec_host.is_empty() {
            let mut best: Option<&LeaseRec> = None;
            for l in leases {
                if hostname_matches(&l.host, sec_host) {
                    let take = match best {
                        None => true,
                        Some(b) => {
                            let l_exact = l.host.eq_ignore_ascii_case(sec_host);
                            let b_exact = b.host.eq_ignore_ascii_case(sec_host);
                            (l_exact && !b_exact) || (l_exact == b_exact && l.expiry >= b.expiry)
                        }
                    };
                    if take {
                        best = Some(l);
                    }
                }
            }
            if let Some(b) = best {
                vip_macs.push(b.mac.clone());
                return;
            }
        }
        if !sec_mac.is_empty() {
            vip_macs.push(sec_mac.to_ascii_lowercase());
        }
    };

    for raw in sqm_uci.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            flush_sec(in_mp, enabled, is_vip, &sec_mac, &sec_host, &leases, &mut vip_macs);
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_mp = stype == "mac_policy";
            enabled = true;
            is_vip = false;
            sec_mac.clear();
            sec_host.clear();
            continue;
        }
        if in_mp {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                match key {
                    "enabled" => enabled = !matches!(val, "0" | "false" | "no" | "off"),
                    "mode" => {
                        is_vip = val.eq_ignore_ascii_case("vip")
                            || val.eq_ignore_ascii_case("priority");
                    }
                    "mac" => sec_mac = val.to_string(),
                    "hostname" => sec_host = val.to_string(),
                    _ => {}
                }
            }
        }
    }
    flush_sec(in_mp, enabled, is_vip, &sec_mac, &sec_host, &leases, &mut vip_macs);

    let mut ips = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for mac in &vip_macs {
        for l in &leases {
            if l.mac == *mac && seen.insert(l.ip.clone()) {
                ips.push(l.ip.clone());
            }
        }
        for (amac, aip) in &arp_mac_to_ip {
            if amac == mac && seen.insert(aip.clone()) {
                ips.push(aip.clone());
            }
        }
    }
    ips
}

fn is_background_udp_port(port: u16) -> bool {
    matches!(
        port,
        53 | 67
            | 68
            | 123
            | 137
            | 138
            | 443
            | 546
            | 547
            | 1900
            | 3478..=3481
            | 5349
            | 5353
            | 5355
            | 19302..=19309
    )
}

fn is_sqm_interactive_mark(mark: u32) -> bool {
    if (mark & 0xFFFF_FFF8) == 0x5300_4D00 {
        return (mark & 0x07) <= 1;
    }
    (mark & 0xFFFF_0000) == 0x5300_0000 && (mark & 0x80) != 0 && (mark & 0x07) <= 1
}

/// Canonical L3 address used for zero-allocation VIP matching and flow tuple keying.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl FlowIp {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some(Self::V4(v4.octets())),
            IpAddr::V6(v6) => Some(Self::V6(v6.octets())),
        }
    }
}

/// Original-direction UDP 4-tuple shared identically between `/proc/net/nf_conntrack`
/// snapshots and `NFNL_SUBSYS_CTNETLINK` `CTA_TUPLE_ORIG` TLV messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpFlowTuple {
    pub src_ip: FlowIp,
    pub dst_ip: FlowIp,
    pub sport: u16,
    pub dport: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FlowKey {
    Tuple(UdpFlowTuple),
    Id(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtEventKind {
    Upsert,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtUdpEvent {
    pub kind: CtEventKind,
    pub cta_id: Option<u32>,
    pub tuple: Option<UdpFlowTuple>,
    pub status: u32,
    pub mark: u32,
    pub counters: Option<(u64, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtDatagramResult {
    pub events: Vec<CtUdpEvent>,
    pub overrun: bool,
}

#[inline]
const fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

pub fn vip_ip_set(vip_ips: &[String]) -> HashSet<FlowIp> {
    vip_ips.iter().filter_map(|s| FlowIp::parse_str(s)).collect()
}

fn parse_proc_conntrack_udp_tuple_and_pkts(line: &str) -> Option<(UdpFlowTuple, u32, u64, u64)> {
    let mut toks = line.split_ascii_whitespace();
    let _l3 = toks.next();
    let _l3num = toks.next();
    if toks.next()? != "udp" {
        return None;
    }
    if line.contains("[UNREPLIED]") {
        return None;
    }
    let mut first_src: Option<&str> = None;
    let mut first_dst: Option<&str> = None;
    let mut first_sport: Option<u16> = None;
    let mut first_dport: Option<u16> = None;
    let mut orig_pkts: Option<u64> = None;
    let mut repl_pkts: Option<u64> = None;
    let mut mark_val: u32 = 0;

    for tok in toks {
        if first_src.is_none() {
            if let Some(ip) = tok.strip_prefix("src=") {
                first_src = Some(ip);
                continue;
            }
        }
        if first_dst.is_none() {
            if let Some(ip) = tok.strip_prefix("dst=") {
                first_dst = Some(ip);
                continue;
            }
        }
        if first_sport.is_none() {
            if let Some(p) = tok.strip_prefix("sport=") {
                first_sport = p.parse::<u16>().ok();
                continue;
            }
        }
        if first_dport.is_none() {
            if let Some(p) = tok.strip_prefix("dport=") {
                first_dport = p.parse::<u16>().ok();
                continue;
            }
        }
        if let Some(pkts) = tok.strip_prefix("packets=") {
            if let Ok(n) = pkts.parse::<u64>() {
                if orig_pkts.is_none() {
                    orig_pkts = Some(n);
                } else if repl_pkts.is_none() {
                    repl_pkts = Some(n);
                }
            }
            continue;
        }
        if let Some(m) = tok.strip_prefix("mark=") {
            mark_val = if let Some(hex) = m.strip_prefix("0x").or_else(|| m.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                m.parse::<u32>().unwrap_or(0)
            };
        }
    }

    let dport = first_dport?;
    let sport = first_sport.unwrap_or(0);
    if is_background_udp_port(dport) || is_background_udp_port(sport) {
        return None;
    }
    let src_ip = FlowIp::parse_str(first_src?)?;
    let dst_ip = first_dst.and_then(FlowIp::parse_str).unwrap_or(match src_ip {
        FlowIp::V4(_) => FlowIp::V4([0; 4]),
        FlowIp::V6(_) => FlowIp::V6([0; 16]),
    });
    Some((
        UdpFlowTuple {
            src_ip,
            dst_ip,
            sport,
            dport,
        },
        mark_val,
        orig_pkts.unwrap_or(0),
        repl_pkts.unwrap_or(0),
    ))
}

fn parse_proc_conntrack_udp_line(line: &str) -> Option<(UdpFlowTuple, u32)> {
    let (tuple, mark_val, orig_pkts, repl_pkts) = parse_proc_conntrack_udp_tuple_and_pkts(line)?;
    if orig_pkts < MIN_GAME_FLOW_PKTS || repl_pkts < MIN_GAME_FLOW_PKTS {
        return None;
    }
    Some((tuple, mark_val))
}

fn parse_cta_tuple_ip(attrs: &[u8]) -> (Option<FlowIp>, Option<FlowIp>) {
    let mut src: Option<FlowIp> = None;
    let mut dst: Option<FlowIp> = None;
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        match nla_type {
            CTA_IP_V4_SRC if val.len() == 4 => {
                src = Some(FlowIp::V4([val[0], val[1], val[2], val[3]]));
            }
            CTA_IP_V4_DST if val.len() == 4 => {
                dst = Some(FlowIp::V4([val[0], val[1], val[2], val[3]]));
            }
            CTA_IP_V6_SRC if val.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(val);
                src = Some(FlowIp::V6(b));
            }
            CTA_IP_V6_DST if val.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(val);
                dst = Some(FlowIp::V6(b));
            }
            _ => {}
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    (src, dst)
}

fn parse_cta_tuple_proto(attrs: &[u8]) -> (Option<u8>, Option<u16>, Option<u16>) {
    let mut proto: Option<u8> = None;
    let mut sport: Option<u16> = None;
    let mut dport: Option<u16> = None;
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        match nla_type {
            CTA_PROTO_NUM if !val.is_empty() => {
                proto = Some(val[0]);
            }
            CTA_PROTO_SRC_PORT if val.len() == 2 => {
                sport = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            CTA_PROTO_DST_PORT if val.len() == 2 => {
                dport = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            _ => {}
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    (proto, sport, dport)
}

fn parse_cta_tuple_orig(attrs: &[u8]) -> (Option<u8>, Option<UdpFlowTuple>) {
    let mut src: Option<FlowIp> = None;
    let mut dst: Option<FlowIp> = None;
    let mut proto: Option<u8> = None;
    let mut sport: Option<u16> = None;
    let mut dport: Option<u16> = None;

    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        match nla_type {
            CTA_TUPLE_IP => {
                let (s, d) = parse_cta_tuple_ip(val);
                if s.is_some() {
                    src = s;
                }
                if d.is_some() {
                    dst = d;
                }
            }
            CTA_TUPLE_PROTO => {
                let (p, sp, dp) = parse_cta_tuple_proto(val);
                if p.is_some() {
                    proto = p;
                }
                if sp.is_some() {
                    sport = sp;
                }
                if dp.is_some() {
                    dport = dp;
                }
            }
            _ => {}
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }

    let tuple = match (src, dport) {
        (Some(src_ip), Some(dp)) => {
            let dst_ip = dst.unwrap_or(match src_ip {
                FlowIp::V4(_) => FlowIp::V4([0; 4]),
                FlowIp::V6(_) => FlowIp::V6([0; 16]),
            });
            Some(UdpFlowTuple {
                src_ip,
                dst_ip,
                sport: sport.unwrap_or(0),
                dport: dp,
            })
        }
        _ => None,
    };
    (proto, tuple)
}

fn parse_cta_counters_packets(attrs: &[u8]) -> Option<u64> {
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        if nla_type == CTA_COUNTERS_PACKETS {
            if val.len() == 8 {
                let mut b = [0u8; 8];
                b.copy_from_slice(val);
                return Some(u64::from_be_bytes(b));
            } else if val.len() == 4 {
                return Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]) as u64);
            }
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    None
}

/// Decode one or more `NETLINK_NETFILTER` `NFNL_SUBSYS_CTNETLINK` messages in a raw
/// Netlink datagram into O(1)-filtered UDP conntrack events (zero heap allocation for
/// rejected TCP/non-UDP messages).
pub fn parse_ctnetlink_datagram(buf: &[u8]) -> CtDatagramResult {
    let mut res = CtDatagramResult::default();
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if nlmsg_len < 16 || off + nlmsg_len > buf.len() {
            break;
        }
        if nlmsg_type == NLMSG_OVERRUN {
            res.overrun = true;
        } else if nlmsg_len >= 20 {
            let subsys = (nlmsg_type >> 8) as u8;
            let msg_type = (nlmsg_type & 0xFF) as u8;
            let kind = if subsys == NFNL_SUBSYS_CTNETLINK {
                match msg_type {
                    IPCTNL_MSG_CT_NEW => Some(CtEventKind::Upsert),
                    IPCTNL_MSG_CT_DELETE => Some(CtEventKind::Delete),
                    _ => None,
                }
            } else {
                None
            };

            if let Some(kind) = kind {
                let family = buf[off + 16];
                if family == AF_INET_U8 || family == AF_INET6_U8 {
                    let attrs = &buf[off + 20..off + nlmsg_len];
                    let mut proto: Option<u8> = None;
                    let mut tuple: Option<UdpFlowTuple> = None;
                    let mut status: u32 = 0;
                    let mut mark: u32 = 0;
                    let mut cta_id: Option<u32> = None;
                    let mut orig_pkts: Option<u64> = None;
                    let mut repl_pkts: Option<u64> = None;
                    let mut non_udp = false;

                    let mut aoff = 0usize;
                    while aoff + 4 <= attrs.len() {
                        let nla_len =
                            u16::from_ne_bytes([attrs[aoff], attrs[aoff + 1]]) as usize;
                        let nla_type =
                            u16::from_ne_bytes([attrs[aoff + 2], attrs[aoff + 3]]) & NLA_TYPE_MASK;
                        if nla_len < 4 || aoff + nla_len > attrs.len() {
                            break;
                        }
                        let val = &attrs[aoff + 4..aoff + nla_len];
                        match nla_type {
                            CTA_TUPLE_ORIG => {
                                let (p, t) = parse_cta_tuple_orig(val);
                                proto = p;
                                tuple = t;
                                if proto.is_some_and(|pnum| pnum != IPPROTO_UDP_U8) {
                                    non_udp = true;
                                    break;
                                }
                            }
                            CTA_STATUS if val.len() == 4 => {
                                status = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                            }
                            CTA_MARK if val.len() == 4 => {
                                mark = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                            }
                            CTA_COUNTERS_ORIG => {
                                orig_pkts = parse_cta_counters_packets(val);
                            }
                            CTA_COUNTERS_REPLY => {
                                repl_pkts = parse_cta_counters_packets(val);
                            }
                            CTA_ID if val.len() == 4 => {
                                cta_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                            }
                            _ => {}
                        }
                        let step = nl_align(nla_len);
                        aoff = match aoff.checked_add(step) {
                            Some(next) if next > aoff => next,
                            _ => break,
                        };
                    }

                    if !non_udp {
                        let emit = match kind {
                            CtEventKind::Upsert => proto == Some(IPPROTO_UDP_U8) && tuple.is_some(),
                            CtEventKind::Delete => tuple.is_some() || cta_id.is_some(),
                        };
                        if emit {
                            let counters = match (orig_pkts, repl_pkts) {
                                (Some(o), Some(r)) => Some((o, r)),
                                _ => None,
                            };
                            res.events.push(CtUdpEvent {
                                kind,
                                cta_id,
                                tuple,
                                status,
                                mark,
                                counters,
                            });
                        }
                    }
                }
            }
        }
        let step = nl_align(nlmsg_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    res
}

/// Inspect a `NETLINK_ROUTE` datagram for `RTM_NEWNEIGH` / `RTM_DELNEIGH` / `NLMSG_OVERRUN`.
pub fn parse_rtnetlink_neigh_datagram(buf: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if nlmsg_len < 16 || off + nlmsg_len > buf.len() {
            break;
        }
        if matches!(nlmsg_type, RTM_NEWNEIGH | RTM_DELNEIGH | NLMSG_OVERRUN) {
            return true;
        }
        let step = nl_align(nlmsg_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    false
}

/// Decoded single Linux `struct inotify_event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InotifyRawEvent {
    pub wd: c_int,
    pub mask: u32,
    pub name: String,
}

/// Bounds-checked pure-Rust parser for a raw `read()` buffer from `inotify_init1`.
pub fn parse_inotify_buffer(buf: &[u8]) -> Vec<InotifyRawEvent> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let wd = i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let mask = u32::from_ne_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let name_len =
            u32::from_ne_bytes([buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15]])
                as usize;
        let Some(end) = off.checked_add(16).and_then(|s| s.checked_add(name_len)) else {
            break;
        };
        if end > buf.len() {
            break;
        }
        let name_slice = &buf[off + 16..end];
        let nul = name_slice.iter().position(|&b| b == 0).unwrap_or(name_slice.len());
        let name = String::from_utf8_lossy(&name_slice[..nul]).into_owned();
        out.push(InotifyRawEvent { wd, mask, name });
        off = end;
    }
    out
}

/// Event-driven active interactive/game UDP flow set.
///
/// Keyed by canonical original 4-tuple (`UdpFlowTuple`) so flows seeded from an initial
/// `/proc/net/nf_conntrack` snapshot match subsequent `IPCTNL_MSG_CT_NEW/DELETE` Netlink
/// messages 1:1 without leaking stale entries, while maintaining a bounded `cta_id` index
/// (`id_index.len() <= active.len()`) for `DELETE` messages carrying only `CTA_ID`.
#[derive(Clone, Debug, Default)]
pub struct GameFlowTracker {
    active: HashSet<FlowKey>,
    candidates: HashMap<UdpFlowTuple, u8>,
    id_index: HashMap<u32, FlowKey>,
}

impl GameFlowTracker {
    pub fn clear(&mut self) {
        self.active.clear();
        self.candidates.clear();
        self.id_index.clear();
    }

    pub fn active_count(&self) -> u32 {
        self.active.len() as u32
    }

    pub fn has_pending_candidates(&self) -> bool {
        !self.candidates.is_empty()
    }

    pub fn resync_from_proc_conntrack(&mut self, conntrack_text: &str, vip_ips: &HashSet<FlowIp>) {
        self.clear();
        for line in conntrack_text.lines() {
            let Some((tuple, mark_val)) = parse_proc_conntrack_udp_line(line) else {
                continue;
            };
            if is_sqm_interactive_mark(mark_val) || vip_ips.contains(&tuple.src_ip) {
                self.active.insert(FlowKey::Tuple(tuple));
            }
        }
    }

    /// Verify pending candidate flows (whose Netlink `NEW`/`UPDATE` events lacked packet counters
    /// or had `< MIN_GAME_FLOW_PKTS` packets) against `/proc/net/nf_conntrack`.
    /// Promotes sustained bidirectional flows (`orig_pkts >= 40 && repl_pkts >= 40`) into `active`
    /// and ages out short 1-2 packet probes so idle polling returns to zero.
    pub fn verify_candidates_from_proc_conntrack(
        &mut self,
        conntrack_text: &str,
        vip_ips: &HashSet<FlowIp>,
    ) -> bool {
        if self.candidates.is_empty() {
            return false;
        }
        let before = self.active.len();
        let mut observed: HashMap<UdpFlowTuple, (u32, u64, u64)> = HashMap::new();
        for line in conntrack_text.lines() {
            let Some((tuple, mark_val, orig_pkts, repl_pkts)) =
                parse_proc_conntrack_udp_tuple_and_pkts(line)
            else {
                continue;
            };
            if self.candidates.contains_key(&tuple) {
                observed.insert(tuple, (mark_val, orig_pkts, repl_pkts));
            }
        }

        let mut evicted_keys: Vec<FlowKey> = Vec::new();
        self.candidates.retain(|tuple, rem_probes| {
            let Some(&(mark_val, orig_pkts, repl_pkts)) = observed.get(tuple) else {
                evicted_keys.push(FlowKey::Tuple(*tuple));
                return false;
            };
            if !(is_sqm_interactive_mark(mark_val) || vip_ips.contains(&tuple.src_ip)) {
                evicted_keys.push(FlowKey::Tuple(*tuple));
                return false;
            }
            if orig_pkts >= MIN_GAME_FLOW_PKTS && repl_pkts >= MIN_GAME_FLOW_PKTS {
                self.active.insert(FlowKey::Tuple(*tuple));
                return false;
            }
            *rem_probes = rem_probes.saturating_sub(1);
            if *rem_probes == 0 {
                evicted_keys.push(FlowKey::Tuple(*tuple));
                false
            } else {
                true
            }
        });

        if !evicted_keys.is_empty() {
            self.id_index
                .retain(|_, k| self.active.contains(k) || !evicted_keys.contains(k));
        }
        self.active.len() != before
    }

    /// Apply a decoded `NETLINK_NETFILTER` UDP event and return `true` if `active_count` changed.
    pub fn apply_event(&mut self, ev: CtUdpEvent, vip_ips: &HashSet<FlowIp>) -> bool {
        let before = self.active.len();
        match ev.kind {
            CtEventKind::Delete => {
                if let Some(tuple) = ev.tuple {
                    let key = FlowKey::Tuple(tuple);
                    self.active.remove(&key);
                    self.candidates.remove(&tuple);
                    if let Some(id) = ev.cta_id {
                        self.id_index.remove(&id);
                    }
                } else if let Some(id) = ev.cta_id {
                    if let Some(key) = self.id_index.remove(&id) {
                        self.active.remove(&key);
                        if let FlowKey::Tuple(t) = key {
                            self.candidates.remove(&t);
                        }
                    }
                    self.active.remove(&FlowKey::Id(id));
                }
            }
            CtEventKind::Upsert => {
                let Some(tuple) = ev.tuple else {
                    return false;
                };
                let key = FlowKey::Tuple(tuple);
                let seen_reply = (ev.status & IPS_SEEN_REPLY) != 0;
                let dying = (ev.status & IPS_DYING) != 0;
                let qualifies = seen_reply
                    && !dying
                    && !is_background_udp_port(tuple.dport)
                    && !is_background_udp_port(tuple.sport)
                    && (is_sqm_interactive_mark(ev.mark) || vip_ips.contains(&tuple.src_ip));
                if qualifies {
                    match ev.counters {
                        Some((orig_pkts, repl_pkts))
                            if orig_pkts >= MIN_GAME_FLOW_PKTS
                                && repl_pkts >= MIN_GAME_FLOW_PKTS =>
                        {
                            self.candidates.remove(&tuple);
                            self.active.insert(key);
                            if let Some(id) = ev.cta_id {
                                self.id_index.insert(id, key);
                            }
                        }
                        Some(_) => {
                            self.active.remove(&key);
                            self.candidates.insert(tuple, CANDIDATE_MAX_PROBES);
                            if let Some(id) = ev.cta_id {
                                self.id_index.insert(id, key);
                            }
                        }
                        None => {
                            if !self.active.contains(&key) {
                                self.candidates.insert(tuple, CANDIDATE_MAX_PROBES);
                            }
                            if let Some(id) = ev.cta_id {
                                self.id_index.insert(id, key);
                            }
                        }
                    }
                } else {
                    self.active.remove(&key);
                    self.candidates.remove(&tuple);
                    if let Some(id) = ev.cta_id {
                        self.id_index.remove(&id);
                    }
                }
            }
        }
        self.active.len() != before
    }
}

/// Compute adaptive `poll()` timeout for the unified lowlat supervisor loop.
pub fn compute_poll_timeout_ms(
    fsm: &AdaptiveAqlFsm,
    mode: AqlMode,
    active_game_flows: u32,
    fw4_debounce_countdown: u32,
    post_fw4_repin_countdown: u32,
    mlo_configured: bool,
    ct_netlink_active: bool,
) -> i32 {
    if fsm.is_transitioning(mode, active_game_flows)
        || fw4_debounce_countdown > 0
        || post_fw4_repin_countdown > 0
    {
        return POLL_TIMEOUT_ACTIVE_MS;
    }
    if mode == AqlMode::Auto && !ct_netlink_active {
        return POLL_TIMEOUT_FALLBACK_MS;
    }
    if mlo_configured {
        POLL_TIMEOUT_IDLE_MLO_MS
    } else {
        POLL_TIMEOUT_IDLE_NO_MLO_MS
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InotifyChanges {
    pub sqm_changed: bool,
    pub leases_changed: bool,
    pub wireless_changed: bool,
    pub stopped_created: bool,
    pub rearm_leases: bool,
    pub leases_watch_ignored: bool,
}

pub struct InotifyRouteSpec<'a> {
    pub wd_leases_dir: c_int,
    pub wd_leases_file: c_int,
    pub wd_etc_dir: c_int,
    pub leases_name: &'a str,
    pub sqm_name: &'a str,
    pub wireless_name: &'a str,
    pub stopped_name: &'a str,
}

pub fn classify_inotify_events(
    events: &[InotifyRawEvent],
    spec: &InotifyRouteSpec<'_>,
) -> InotifyChanges {
    let mut changes = InotifyChanges::default();
    for ev in events {
        if (ev.mask & IN_Q_OVERFLOW) != 0 {
            changes.sqm_changed = true;
            changes.leases_changed = true;
            changes.wireless_changed = true;
            changes.rearm_leases = true;
            continue;
        }
        if ev.wd == spec.wd_leases_file && spec.wd_leases_file >= 0 {
            if (ev.mask & (IN_MODIFY | IN_CLOSE_WRITE)) != 0 {
                changes.leases_changed = true;
            }
            if (ev.mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) != 0 {
                if (ev.mask & IN_IGNORED) != 0 {
                    changes.leases_watch_ignored = true;
                }
                changes.leases_changed = true;
                changes.rearm_leases = true;
            }
        }
        if ev.wd == spec.wd_leases_dir && spec.wd_leases_dir >= 0 {
            if ev.name == spec.leases_name {
                changes.leases_changed = true;
                if (ev.mask & (IN_MOVED_TO | IN_CREATE | IN_DELETE)) != 0 {
                    changes.rearm_leases = true;
                }
            } else if ev.name == spec.stopped_name {
                changes.stopped_created = true;
            }
        }
        if ev.wd == spec.wd_etc_dir && spec.wd_etc_dir >= 0 {
            if ev.name == spec.sqm_name {
                changes.sqm_changed = true;
            } else if ev.name == spec.wireless_name {
                changes.wireless_changed = true;
            }
        }
    }
    changes
}

#[cfg(target_os = "linux")]
fn set_netlink_rcvbuf(fd: c_int, bytes: c_int) {
    let rc = unsafe {
        libc_ffi::setsockopt(
            fd,
            libc_ffi::SOL_SOCKET,
            SO_RCVBUFFORCE,
            &bytes as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as libc_ffi::socklen_t,
        )
    };
    if rc != 0 {
        unsafe {
            let _ = libc_ffi::setsockopt(
                fd,
                libc_ffi::SOL_SOCKET,
                libc_ffi::SO_RCVBUF,
                &bytes as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as libc_ffi::socklen_t,
            );
        }
    }
}

#[cfg(target_os = "linux")]
struct ConntrackNetlink {
    fd: libc_ffi::OwnedFd,
}

#[cfg(target_os = "linux")]
impl ConntrackNetlink {
    fn open() -> Option<Self> {
        let fd = unsafe {
            libc_ffi::socket(
                libc_ffi::AF_NETLINK,
                libc_ffi::SOCK_RAW | libc_ffi::SOCK_NONBLOCK | libc_ffi::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return None;
        }
        let owned = libc_ffi::OwnedFd(fd);
        set_netlink_rcvbuf(owned.raw(), CT_NETLINK_RCVBUF_BYTES);
        let addr = SockAddrNl {
            nl_family: libc_ffi::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: NFNLGRP_CONNTRACK_MASK,
        };
        let rc = unsafe {
            libc_ffi::bind(
                owned.raw(),
                &addr as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as libc_ffi::socklen_t,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(Self { fd: owned })
    }

    fn raw_fd(&self) -> c_int {
        self.fd.raw()
    }

    /// Drain all queued conntrack Netlink datagrams; returns `true` if `ENOBUFS` or
    /// `NLMSG_OVERRUN` requires a one-shot `/proc/net/nf_conntrack` resync.
    fn drain(&self, tracker: &mut GameFlowTracker, vip_ips: &HashSet<FlowIp>) -> bool {
        let mut buf = [0u8; 16384];
        let mut need_resync = false;
        let mut enobufs_count = 0u32;
        loop {
            let n = unsafe {
                libc_ffi::recvfrom(
                    self.fd.raw(),
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n > 0 {
                let parsed = parse_ctnetlink_datagram(&buf[..n as usize]);
                if parsed.overrun {
                    need_resync = true;
                }
                for ev in parsed.events {
                    tracker.apply_event(ev, vip_ips);
                }
                continue;
            }
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc_ffi::EINTR {
                    continue;
                }
                if err == ENOBUFS {
                    need_resync = true;
                    enobufs_count += 1;
                    if enobufs_count < 16 {
                        continue;
                    }
                    break;
                }
                if err == libc_ffi::EAGAIN || err == libc_ffi::EWOULDBLOCK {
                    break;
                }
            }
            break;
        }
        need_resync
    }
}

#[cfg(not(target_os = "linux"))]
struct ConntrackNetlink;

#[cfg(not(target_os = "linux"))]
impl ConntrackNetlink {
    fn open() -> Option<Self> {
        None
    }

    fn raw_fd(&self) -> c_int {
        -1
    }

    fn drain(&self, _tracker: &mut GameFlowTracker, _vip_ips: &HashSet<FlowIp>) -> bool {
        false
    }
}

#[cfg(target_os = "linux")]
struct NeighNetlink {
    fd: libc_ffi::OwnedFd,
}

#[cfg(target_os = "linux")]
impl NeighNetlink {
    fn open() -> Option<Self> {
        let fd = unsafe {
            libc_ffi::socket(
                libc_ffi::AF_NETLINK,
                libc_ffi::SOCK_RAW | libc_ffi::SOCK_NONBLOCK | libc_ffi::SOCK_CLOEXEC,
                NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return None;
        }
        let owned = libc_ffi::OwnedFd(fd);
        set_netlink_rcvbuf(owned.raw(), NEIGH_NETLINK_RCVBUF_BYTES);
        let addr = SockAddrNl {
            nl_family: libc_ffi::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: RTMGRP_NEIGH,
        };
        let rc = unsafe {
            libc_ffi::bind(
                owned.raw(),
                &addr as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as libc_ffi::socklen_t,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(Self { fd: owned })
    }

    fn raw_fd(&self) -> c_int {
        self.fd.raw()
    }

    fn drain(&self) -> bool {
        let mut buf = [0u8; 4096];
        let mut changed = false;
        let mut enobufs_count = 0u32;
        loop {
            let n = unsafe {
                libc_ffi::recvfrom(
                    self.fd.raw(),
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n > 0 {
                if parse_rtnetlink_neigh_datagram(&buf[..n as usize]) {
                    changed = true;
                }
                continue;
            }
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc_ffi::EINTR {
                    continue;
                }
                if err == ENOBUFS {
                    changed = true;
                    enobufs_count += 1;
                    if enobufs_count < 16 {
                        continue;
                    }
                    break;
                }
                if err == libc_ffi::EAGAIN || err == libc_ffi::EWOULDBLOCK {
                    break;
                }
            }
            break;
        }
        changed
    }
}

#[cfg(not(target_os = "linux"))]
struct NeighNetlink;

#[cfg(not(target_os = "linux"))]
impl NeighNetlink {
    fn open() -> Option<Self> {
        None
    }

    fn raw_fd(&self) -> c_int {
        -1
    }

    fn drain(&self) -> bool {
        false
    }
}

#[cfg(target_os = "linux")]
struct InotifyWatcher {
    fd: libc_ffi::OwnedFd,
    wd_leases_dir: c_int,
    wd_leases_file: c_int,
    wd_etc_dir: c_int,
    leases_path: PathBuf,
    leases_name: String,
    sqm_name: String,
    wireless_name: String,
    stopped_name: String,
}

#[cfg(target_os = "linux")]
impl InotifyWatcher {
    fn add_watch(fd: c_int, path: &Path, mask: u32) -> c_int {
        let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
            return -1;
        };
        unsafe { inotify_add_watch(fd, c.as_ptr(), mask) }
    }

    fn open(paths: &LowlatPaths) -> Option<Self> {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let owned = libc_ffi::OwnedFd(fd);
        let leases_dir = paths.dhcp_leases_path.parent().unwrap_or_else(|| Path::new("/tmp"));
        let etc_dir = paths.sqm_uci_path.parent().unwrap_or_else(|| Path::new("/etc/config"));

        let dir_mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE;
        let etc_mask = dir_mask | IN_MODIFY;
        let same_dir = leases_dir == etc_dir;

        let wd_leases_dir = Self::add_watch(owned.raw(), leases_dir, if same_dir { etc_mask } else { dir_mask });
        let wd_etc_dir = if same_dir {
            wd_leases_dir
        } else {
            Self::add_watch(owned.raw(), etc_dir, etc_mask)
        };
        let wd_leases_file = Self::add_watch(
            owned.raw(),
            &paths.dhcp_leases_path,
            IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE_SELF | IN_MOVE_SELF,
        );

        let fname = |p: &Path, fallback: &str| -> String {
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(fallback)
                .to_string()
        };

        Some(Self {
            fd: owned,
            wd_leases_dir,
            wd_leases_file,
            wd_etc_dir,
            leases_path: paths.dhcp_leases_path.clone(),
            leases_name: fname(&paths.dhcp_leases_path, "dhcp.leases"),
            sqm_name: fname(&paths.sqm_uci_path, "sqm-npu"),
            wireless_name: fname(&paths.wireless_uci_path, "wireless"),
            stopped_name: fname(&paths.stopped_path, "g100s-lowlat.stopped"),
        })
    }

    fn raw_fd(&self) -> c_int {
        self.fd.raw()
    }

    fn rearm_leases_file_watch(&mut self) {
        if self.wd_leases_file >= 0 {
            unsafe {
                let _ = inotify_rm_watch(self.fd.raw(), self.wd_leases_file);
            }
            self.wd_leases_file = -1;
        }
        self.wd_leases_file = Self::add_watch(
            self.fd.raw(),
            &self.leases_path,
            IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE_SELF | IN_MOVE_SELF,
        );
    }

    fn drain(&mut self) -> InotifyChanges {
        let mut buf = [0u8; 4096];
        let mut merged = InotifyChanges::default();
        loop {
            let n = unsafe {
                libc_ffi::read(self.fd.raw(), buf.as_mut_ptr() as *mut c_void, buf.len())
            };
            if n > 0 {
                let raw_events = parse_inotify_buffer(&buf[..n as usize]);
                let spec = InotifyRouteSpec {
                    wd_leases_dir: self.wd_leases_dir,
                    wd_leases_file: self.wd_leases_file,
                    wd_etc_dir: self.wd_etc_dir,
                    leases_name: &self.leases_name,
                    sqm_name: &self.sqm_name,
                    wireless_name: &self.wireless_name,
                    stopped_name: &self.stopped_name,
                };
                let batch = classify_inotify_events(&raw_events, &spec);
                merged.sqm_changed |= batch.sqm_changed;
                merged.leases_changed |= batch.leases_changed;
                merged.wireless_changed |= batch.wireless_changed;
                merged.stopped_created |= batch.stopped_created;
                merged.rearm_leases |= batch.rearm_leases;
                if batch.leases_watch_ignored {
                    self.wd_leases_file = -1;
                }
                continue;
            }
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc_ffi::EINTR {
                    continue;
                }
            }
            break;
        }
        if merged.rearm_leases {
            self.rearm_leases_file_watch();
        }
        merged
    }
}

#[cfg(not(target_os = "linux"))]
struct InotifyWatcher;

#[cfg(not(target_os = "linux"))]
impl InotifyWatcher {
    fn open(_paths: &LowlatPaths) -> Option<Self> {
        None
    }

    fn raw_fd(&self) -> c_int {
        -1
    }

    fn drain(&mut self) -> InotifyChanges {
        InotifyChanges::default()
    }
}

/// Count active bidirectional interactive/game/VIP UDP flows in `/proc/net/nf_conntrack`.
///
/// Matches UDP flows that are not `[UNREPLIED]` and are not standard background/QUIC
/// ports, when EITHER:
/// 1. Carrying a committed ZTE SQM interactive Q0/Q1 ctmark (`0x5300xxxx` with bit 7 set
///    and queue `(mark & 7) <= 1`, e.g. `0x530038d9` VIP Q1), OR
/// 2. Originating from one of `vip_ips` (active VIP host).
pub fn count_active_game_udp_flows(conntrack_text: &str, vip_ips: &[String]) -> u32 {
    let vip_set = vip_ip_set(vip_ips);
    let mut count = 0u32;
    for line in conntrack_text.lines() {
        let Some((tuple, mark_val)) = parse_proc_conntrack_udp_line(line) else {
            continue;
        };
        if is_sqm_interactive_mark(mark_val) || vip_set.contains(&tuple.src_ip) {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Apply MT7993 AQL limits and threshold across every `phy*` directory under `aql_root`.
pub fn apply_aql_profile(aql_root: &Path, profile: AqlProfile) -> u32 {
    let Ok(rd) = fs::read_dir(aql_root) else {
        return 0;
    };
    let mut applied = 0u32;
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("phy") && e.path().is_dir() {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    dirs.sort();

    for phy in dirs {
        let lim_path = phy.join("aql_txq_limit");
        let thr_path = phy.join("aql_threshold");
        let mut wrote_any = false;
        if lim_path.exists() {
            for (ac, lo, hi) in profile.txq_limits() {
                if fs::write(&lim_path, format!("{ac} {lo} {hi}\n")).is_ok() {
                    wrote_any = true;
                }
            }
        }
        if thr_path.exists() {
            if fs::write(&thr_path, format!("{}\n", profile.threshold())).is_ok() {
                wrote_any = true;
            }
        }
        if wrote_any {
            applied += 1;
        }
    }
    applied
}

/// Compute symmetric SMP IRQ affinity plan from `/proc/interrupts` text.
///
/// Restores balanced multi-core SMP affinity (`0x3` on dual-core G100S/G100P) across
/// PON, NPU/IDM (`zx279133-idm*`), WOE (`zx-woe*`), and MT7993 Wi-Fi (`mt7996e`) IRQs,
/// eliminating single-core TASKLET congestion and cross-CPU IPI storms.
pub fn plan_irq_affinities(interrupts_text: &str, ncpu: i32) -> Vec<(u32, u32)> {
    if ncpu < 2 {
        return Vec::new();
    }
    let sym_mask: u32 = if ncpu >= 32 {
        u32::MAX
    } else {
        ((1u64 << (ncpu as u32)) - 1) as u32
    };
    let mut plan = Vec::new();
    for line in interrupts_text.lines() {
        let Some((lhs, _)) = line.split_once(':') else {
            continue;
        };
        let Ok(irq) = lhs.trim().parse::<u32>() else {
            continue;
        };
        let matched = line.contains("zx279133-pon")
            || line.contains("zx279133-eth")
            || line.contains("zx279133-idm")
            || line.contains("idm-local")
            || line.contains("zx279133-rx")
            || line.contains("zx279133-tx")
            || line.contains("zx-idm")
            || line.contains("19000000.ethernet")
            || line.contains("zx-woe-tx")
            || line.contains("mt7996e")
            || line.contains("mt7915e")
            || line.contains("ath12k")
            || line.contains("zx-woe0")
            || line.contains("zx-woe1")
            || line.contains("zx-woe-rx");
        if matched {
            plan.push((irq, sym_mask));
        }
    }
    plan
}

/// Restore PCIe Wi-Fi vendor (`0x14c3` MediaTek / `0x17cb` Qualcomm) MSI & legacy IRQs
/// to symmetric SMP affinity (`0x3` on dual-core).
fn apply_pcie_wifi_irqs(proc_root: &Path, pci_root: &Path, ncpu: i32) -> u32 {
    if ncpu < 2 {
        return 0;
    }
    let sym_mask: u32 = if ncpu >= 32 {
        u32::MAX
    } else {
        ((1u64 << (ncpu as u32)) - 1) as u32
    };
    let mask_hex = format!("{sym_mask:x}");
    let Ok(rd) = fs::read_dir(pci_root) else {
        return 0;
    };
    let mut wrote = 0u32;
    for entry in rd.flatten() {
        let dev = entry.path();
        let Ok(vendor) = fs::read_to_string(dev.join("vendor")) else {
            continue;
        };
        let v = vendor.trim();
        if !v.eq_ignore_ascii_case("0x14c3") && !v.eq_ignore_ascii_case("0x17cb") {
            continue;
        }
        let mut has_msi = false;
        if let Ok(msi_rd) = fs::read_dir(dev.join("msi_irqs")) {
            for msi in msi_rd.flatten() {
                let name = msi.file_name();
                let s = name.to_string_lossy();
                if let Ok(irq) = s.parse::<u32>() {
                    has_msi = true;
                    let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
                    if aff.exists() && fs::write(&aff, &mask_hex).is_ok() {
                        wrote += 1;
                    }
                }
            }
        }
        if !has_msi {
            if let Ok(irq_s) = fs::read_to_string(dev.join("irq")) {
                if let Ok(irq) = irq_s.trim().parse::<u32>() {
                    if irq > 0 {
                        let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
                        if aff.exists() && fs::write(&aff, &mask_hex).is_ok() {
                            wrote += 1;
                        }
                    }
                }
            }
        }
    }
    wrote
}

/// Apply symmetric PON / NPU / PCIe Wi-Fi / WOE IRQ affinity masks under `proc_root`.
/// Returns `(wrote_count, irq_isolated)` where `irq_isolated` is always `false` under
/// symmetric dual-core balancing.
pub fn apply_irq_affinities(proc_root: &Path, pci_root: &Path, ncpu: i32) -> (u32, bool) {
    let mut wrote = apply_pcie_wifi_irqs(proc_root, pci_root, ncpu);
    let Ok(text) = fs::read_to_string(proc_root.join("interrupts")) else {
        return (wrote, false);
    };
    let plan = plan_irq_affinities(&text, ncpu);
    for (irq, mask) in &plan {
        let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
        if aff.exists() && fs::write(&aff, format!("{mask:x}")).is_ok() {
            wrote += 1;
        }
    }
    (wrote, false)
}

fn pin_threads_in_process(
    proc_root: &Path,
    cpu: &str,
    nice: Option<i32>,
    comm_list: &str,
    kthread_only: bool,
    ops: &dyn ProcessControl,
) -> bool {
    let mut args = vec![
        "cpupin".to_string(),
        "--proc-root".to_string(),
        proc_root.to_string_lossy().into_owned(),
        "--cpu".to_string(),
        cpu.to_string(),
        "--comm".to_string(),
        comm_list.to_string(),
    ];
    if let Some(n) = nice {
        args.push("--nice".to_string());
        args.push(n.to_string());
    }
    if kthread_only {
        args.push("--kthread-only".to_string());
    }
    let mut sink_out = io::sink();
    let mut sink_err = io::sink();
    run_cpupin(&args, ops, &mut sink_out, &mut sink_err) == 0
}

fn read_nice_from_proc_stat(stat_path: &Path) -> Option<i32> {
    let text = fs::read_to_string(stat_path).ok()?;
    let rparen = text.rfind(')')?;
    let after = text.get(rparen + 1..)?.trim_start();
    // Field 3 (state) is index 0 after ')'; field 19 (nice) is index 16.
    after.split_ascii_whitespace().nth(16)?.parse::<i32>().ok()
}

/// Ensure `dnsmasq` runs across all CPUs (`"all"`) and recover any positive `nice > 0`
/// back to `0` without demoting negative/zero nice values.
pub fn recover_dnsmasq_nice_and_affinity(proc_root: &Path, ops: &dyn ProcessControl) {
    let _ = pin_threads_in_process(proc_root, "all", None, "dnsmasq", false, ops);
    let Ok(rd) = fs::read_dir(proc_root) else {
        return;
    };
    for entry in rd.flatten() {
        let name_os = entry.file_name();
        let Some(pid_str) = name_os.to_str() else {
            continue;
        };
        if !is_numeric_name(pid_str) {
            continue;
        }
        let Some(pid_i) = parse_strict_int(pid_str, 1, i32::MAX as i64) else {
            continue;
        };
        let is_dnsmasq = read_proc_comm(proc_root, pid_str)
            .is_some_and(|c| c == "dnsmasq")
            || read_proc_argv0_base(proc_root, pid_str).is_some_and(|a| a == "dnsmasq");
        if !is_dnsmasq {
            continue;
        }
        let proc_dir = proc_root.join(pid_str);
        let proc_nice = read_nice_from_proc_stat(&proc_dir.join("stat"));
        let task_dir = proc_dir.join("task");
        if let Ok(trd) = fs::read_dir(&task_dir) {
            for tentry in trd.flatten() {
                let tname_os = tentry.file_name();
                let Some(tstr) = tname_os.to_str() else {
                    continue;
                };
                if !is_numeric_name(tstr) {
                    continue;
                }
                let Some(tid_i) = parse_strict_int(tstr, 1, i32::MAX as i64) else {
                    continue;
                };
                let tid_nice = read_nice_from_proc_stat(&tentry.path().join("stat")).or(proc_nice);
                if tid_nice.is_some_and(|n| n > 0) {
                    let _ = ops.set_priority(tid_i, 0);
                }
            }
        } else if proc_nice.is_some_and(|n| n > 0) {
            let _ = ops.set_priority(pid_i, 0);
        }
    }
}

/// Apply symmetric dual-core SMP affinity (`"all"` / `0x3`) and recover `dnsmasq` `nice > 0 -> 0`.
/// Always reports `(false, false)` (`cpu_isolated: false, irq_isolated: false`).
pub fn apply_isolation(paths: &LowlatPaths, ops: &dyn ProcessControl) -> (bool, bool) {
    let ncpu = ops.num_cpus_online();
    let _ = apply_irq_affinities(&paths.proc_root, &paths.pci_root, ncpu);
    recover_dnsmasq_nice_and_affinity(&paths.proc_root, ops);
    if ncpu >= 2 {
        let _ = pin_threads_in_process(
            &paths.proc_root,
            "all",
            None,
            WIFI_KTHREAD_COMMS,
            true,
            ops,
        );
        let _ = pin_threads_in_process(
            &paths.proc_root,
            "all",
            Some(0),
            CONTROL_PLANE_COMMS,
            false,
            ops,
        );
    }
    (false, false)
}

/// Restore default throughput AQL, symmetric IRQ affinity, and unpin threads to all CPUs (`nice 0`).
pub fn restore_defaults(paths: &LowlatPaths, ops: &dyn ProcessControl) {
    let _ = apply_aql_profile(&paths.aql_root, AqlProfile::Throughput);
    let _ = apply_irq_affinities(&paths.proc_root, &paths.pci_root, ops.num_cpus_online());
    recover_dnsmasq_nice_and_affinity(&paths.proc_root, ops);
    let _ = pin_threads_in_process(
        &paths.proc_root,
        "all",
        None,
        WIFI_KTHREAD_COMMS,
        true,
        ops,
    );
    let _ = pin_threads_in_process(
        &paths.proc_root,
        "all",
        Some(0),
        CONTROL_PLANE_COMMS,
        false,
        ops,
    );
}

fn is_mlo_configured_in_uci(text: &str) -> bool {
    let mut in_iface = false;
    let mut mlo_on = false;
    let mut disabled = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            if in_iface && mlo_on && !disabled {
                return true;
            }
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_iface = stype == "wifi-iface";
            mlo_on = false;
            disabled = false;
            continue;
        }
        if in_iface {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                match key {
                    "mlo" => mlo_on = matches!(val, "1" | "true" | "on" | "yes"),
                    "disabled" => disabled = matches!(val, "1" | "true" | "on" | "yes"),
                    _ => {}
                }
            }
        }
    }
    in_iface && mlo_on && !disabled
}

fn signal_supervisor(paths: &LowlatPaths, sig: c_int) -> bool {
    let Ok(pid_str) = fs::read_to_string(&paths.pid_path) else {
        return false;
    };
    let Ok(pid) = pid_str.trim().parse::<pid_t>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    // Verify PID still belongs to zte-lowlat / zte-core before signaling.
    let comm_path = paths.proc_root.join(pid.to_string()).join("comm");
    if let Ok(comm) = fs::read_to_string(&comm_path) {
        let c = comm.trim();
        if !c.starts_with("zte-") && c != "zwrt-core" {
            return false;
        }
    }
    unsafe { kill(pid, sig) == 0 }
}

fn supervisor_is_alive(paths: &LowlatPaths) -> bool {
    signal_supervisor(paths, 0)
}

fn firewall_flow_offloading_enabled(paths: &LowlatPaths) -> bool {
    let Ok(text) = fs::read_to_string(&paths.firewall_uci_path) else {
        return false;
    };
    let mut in_defaults = false;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_defaults = stype == "defaults";
            continue;
        }
        if in_defaults {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if key == "flow_offloading" {
                    return matches!(val, "1" | "true" | "yes" | "on");
                }
            }
        }
    }
    false
}

fn initial_fw4_debounce_sec(paths: &LowlatPaths) -> u32 {
    if firewall_flow_offloading_enabled(paths) {
        FW4_DEBOUNCE_SEC
    } else {
        0
    }
}

fn is_wifi_bridge_wait_candidate(name: &str) -> bool {
    name.starts_with("zte-mld")
}

fn wifi_netdevs_pending_bridge(net_root: &Path, target_iface: Option<&str>) -> bool {
    if let Some(iface) = target_iface.map(str::trim).filter(|s| !s.is_empty()) {
        // Unbridged client STA interfaces (`phy*-sta*`) do not join `br-lan`; never stall 2.5s on them.
        if !iface.contains("-sta") {
            let dev_dir = net_root.join(iface);
            if dev_dir.is_dir() && !dev_dir.join("master").exists() {
                return true;
            }
        }
    }
    let Ok(entries) = fs::read_dir(net_root) else {
        return false;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if is_wifi_bridge_wait_candidate(name)
            && entry.path().is_dir()
            && !entry.path().join("master").exists()
        {
            return true;
        }
    }
    false
}

fn wait_for_wifi_bridge_master(
    net_root: &Path,
    target_iface: Option<&str>,
    max_wait_ms: u64,
) -> bool {
    if !wifi_netdevs_pending_bridge(net_root, target_iface) {
        return true;
    }
    if max_wait_ms == 0 {
        return false;
    }
    let deadline = Instant::now() + Duration::from_millis(max_wait_ms);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(WIFI_BRIDGE_WAIT_STEP_MS));
        if !wifi_netdevs_pending_bridge(net_root, target_iface) {
            return true;
        }
    }
    !wifi_netdevs_pending_bridge(net_root, target_iface)
}

fn decide_fw4_debounce_expiry(net_root: &Path, retries_used: u32) -> (bool, u32, u32) {
    if wifi_netdevs_pending_bridge(net_root, None) && retries_used < FW4_BRIDGE_RETRY_MAX {
        (false, FW4_BRIDGE_RETRY_SEC, retries_used + 1)
    } else {
        (true, 0, 0)
    }
}

static FW4_RELOAD_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

fn fw4_reload_bins(paths: &LowlatPaths) -> Option<(PathBuf, PathBuf)> {
    if !firewall_flow_offloading_enabled(paths) {
        return None;
    }
    let fw_init = sysfs::resolve_path("/etc/init.d/firewall");
    let fw4 = sysfs::resolve_path("/sbin/fw4");
    (fw_init.exists() && fw4.exists()).then_some((fw_init, fw4))
}

fn run_fw4_reload(fw_init: &Path, fw4: &Path) {
    let enabled = Command::new(fw_init)
        .arg("enabled")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if enabled {
        let _ = Command::new(fw4)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn trigger_fw4_reload_if_offloading(paths: &LowlatPaths) {
    if let Some((fw_init, fw4)) = fw4_reload_bins(paths) {
        run_fw4_reload(&fw_init, &fw4);
    }
}

fn spawn_fw4_reload_if_offloading(paths: &LowlatPaths) {
    let Some((fw_init, fw4)) = fw4_reload_bins(paths) else {
        return;
    };
    if FW4_RELOAD_IN_FLIGHT.swap(true, Ordering::AcqRel) {
        return;
    }
    if std::thread::Builder::new()
        .name("fw4-reload".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            run_fw4_reload(&fw_init, &fw4);
            FW4_RELOAD_IN_FLIGHT.store(false, Ordering::Release);
        })
        .is_err()
    {
        FW4_RELOAD_IN_FLIGHT.store(false, Ordering::Release);
    }
}

fn cmd_supervise(paths: &LowlatPaths) -> i32 {
    STOP_FLAG.store(false, Ordering::SeqCst);
    RELOAD_FLAG.store(false, Ordering::SeqCst);
    WIFI_ADD_FLAG.store(false, Ordering::SeqCst);
    let sig_pipe = SignalWakePipe::open();
    install_signal(SIGTERM, on_stop_signal);
    install_signal(SIGINT, on_stop_signal);
    install_signal(SIGHUP, on_reload_signal);
    install_signal(SIGUSR1, on_wifi_add_signal);

    let _ = fs::remove_file(&paths.stopped_path);
    let my_pid = unsafe { libc_ffi::getpid() };
    let _ = write_atomic_0644(&paths.pid_path, &format!("{my_pid}\n"));

    let ops = LinuxProcessControl;
    let conntrack_path = paths.proc_root.join("net/nf_conntrack");
    let arp_path = paths.proc_root.join("net/arp");
    let allow_kernel_netlink = cfg!(target_os = "linux")
        && paths.proc_root == Path::new(DEFAULT_PROC_ROOT)
        && sysfs::sysroot().is_none();

    let mut sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mut has_mac_policy = sqm_has_mac_policy(&sqm_text);
    let mut mode = parse_aql_mode_from_uci(&sqm_text);
    let mut mlo_configured =
        is_mlo_configured_in_uci(&fs::read_to_string(&paths.wireless_uci_path).unwrap_or_default());
    let mut fsm = AdaptiveAqlFsm::new(mode);

    let (mut cpu_ok, mut irq_ok) = apply_isolation(paths, &ops);
    let _ = apply_aql_profile(&paths.aql_root, fsm.effective());

    let mut inotify = InotifyWatcher::open(paths);
    let mut neigh_sock = if has_mac_policy && allow_kernel_netlink {
        NeighNetlink::open()
    } else {
        None
    };

    let mut vip_cache = VipIpCache::default();
    let mut vip_set: HashSet<FlowIp> = if has_mac_policy {
        let ips = vip_cache.resolve(&sqm_text, &paths.dhcp_leases_path, &arp_path, 0, true);
        vip_ip_set(ips)
    } else {
        HashSet::new()
    };

    let mut tracker = GameFlowTracker::default();
    let mut ct_sock: Option<ConntrackNetlink> = if mode == AqlMode::Auto && allow_kernel_netlink {
        ConntrackNetlink::open()
    } else {
        None
    };
    if mode == AqlMode::Auto {
        let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
        tracker.resync_from_proc_conntrack(&ct_text, &vip_set);
        if let Some(ref sock) = ct_sock {
            if sock.drain(&mut tracker, &vip_set) {
                let ct_retry = fs::read_to_string(&conntrack_path).unwrap_or_default();
                tracker.resync_from_proc_conntrack(&ct_retry, &vip_set);
            }
        }
    }

    let mlo_heals = 0u32;
    // Cold-boot / restart safety net: `hostapd` creates `zte-mld0` before `netifd`
    // enslaves it into `br-lan` and before `g100s-lowlat` (START=99) starts. Arm one
    // debounced `fw4 reload` when flow offloading is enabled so `zte-mld0` enters `@ft`.
    let mut fw4_debounce_countdown = initial_fw4_debounce_sec(paths);
    let mut fw4_bridge_retries = 0u32;
    let mut post_fw4_repin_countdown = 0u32;
    let mut candidate_verify_tick = 0u32;
    let mut pin_tick = 0u32;
    let mut flush_tick = 0u32;
    let mut fallback_aql_tick = AQL_SCAN_INTERVAL_SEC;
    let mut fallback_sqm_dirty = false;
    let mut wall_ms_accum = 0u64;
    let mut fsm_ms_accum = 0u64;

    let mut status = LowlatStatus {
        ok: true,
        error: String::new(),
        running: true,
        aql_mode: mode,
        aql_effective: fsm.effective(),
        active_game_flows: if mode == AqlMode::Auto {
            tracker.active_count()
        } else {
            0
        },
        cpu_isolated: cpu_ok,
        irq_isolated: irq_ok,
        mlo_heals,
        updated_at: now_unix_sec(),
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&status)));

    let mut last_mono = Instant::now();
    while !STOP_FLAG.load(Ordering::Relaxed) && !paths.stopped_path.exists() {
        let mut timeout_ms = compute_poll_timeout_ms(
            &fsm,
            mode,
            status.active_game_flows,
            fw4_debounce_countdown,
            post_fw4_repin_countdown,
            mlo_configured,
            ct_sock.is_some(),
        );
        if mode == AqlMode::Auto && ct_sock.is_some() && tracker.has_pending_candidates() {
            timeout_ms = timeout_ms.min(POLL_TIMEOUT_CANDIDATE_MS);
        }

        let mut pfds = [libc_ffi::pollfd::default(); 4];
        let mut nfds: usize = 0;
        let mut sig_idx: Option<usize> = None;
        let mut ct_idx: Option<usize> = None;
        let mut ino_idx: Option<usize> = None;
        let mut neigh_idx: Option<usize> = None;

        if let Some(ref sp) = sig_pipe {
            sig_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: sp.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref sock) = ct_sock {
            ct_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: sock.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref ino) = inotify {
            ino_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: ino.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref ns) = neigh_sock {
            neigh_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: ns.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }

        let _rc = unsafe {
            let ptr = if nfds == 0 {
                std::ptr::null_mut()
            } else {
                pfds.as_mut_ptr()
            };
            libc_ffi::poll(ptr, nfds as c_ulong, timeout_ms)
        };

        if let (Some(ref sp), Some(idx)) = (&sig_pipe, sig_idx) {
            if (pfds[idx].revents & libc_ffi::POLLIN) != 0 {
                sp.drain();
            }
        }
        if STOP_FLAG.load(Ordering::Relaxed) || paths.stopped_path.exists() {
            break;
        }

        let now_mono = Instant::now();
        let raw_ms = now_mono.saturating_duration_since(last_mono).as_millis().min(60_000) as u64;
        last_mono = now_mono;
        wall_ms_accum = wall_ms_accum.saturating_add(raw_ms);
        let dt_sec = (wall_ms_accum / 1000) as u32;
        wall_ms_accum %= 1000;

        let mut state_dirty = false;
        let mut reloaded = RELOAD_FLAG.swap(false, Ordering::SeqCst);
        let wifi_added = WIFI_ADD_FLAG.swap(false, Ordering::SeqCst);

        // Step A: Integrate elapsed time over the state that was active during the poll sleep
        // BEFORE applying newly arrived Netlink events, preserving exact 2s enter / 20s exit.
        if mode == AqlMode::Auto && ct_sock.is_some() {
            if fsm.is_transitioning(mode, status.active_game_flows) {
                fsm_ms_accum = fsm_ms_accum.saturating_add(raw_ms);
                let fsm_dt = (fsm_ms_accum / 1000) as u32;
                fsm_ms_accum %= 1000;
                if fsm_dt > 0 {
                    let (next_eff, transitioned) =
                        fsm.step(mode, status.active_game_flows, fsm_dt);
                    if transitioned {
                        let _ = apply_aql_profile(&paths.aql_root, next_eff);
                        state_dirty = true;
                        fsm_ms_accum = 0;
                    }
                }
            } else {
                fsm_ms_accum = 0;
            }
        }

        if dt_sec > 0 {
            pin_tick = pin_tick.saturating_add(dt_sec);
            flush_tick = flush_tick.saturating_add(dt_sec);
            if tracker.has_pending_candidates() {
                candidate_verify_tick = candidate_verify_tick.saturating_add(dt_sec);
            } else {
                candidate_verify_tick = 0;
            }
        }

        if wifi_added {
            let (c_ok, i_ok) = apply_isolation(paths, &ops);
            cpu_ok = c_ok;
            irq_ok = i_ok;
            fw4_debounce_countdown = FW4_DEBOUNCE_SEC;
            fw4_bridge_retries = 0;
            state_dirty = true;
        } else if dt_sec > 0 && fw4_debounce_countdown > 0 {
            fw4_debounce_countdown = fw4_debounce_countdown.saturating_sub(dt_sec);
            if fw4_debounce_countdown == 0 {
                let net_root = sysfs::resolve_path("/sys/class/net");
                let (do_reload, next_cd, next_retries) =
                    decide_fw4_debounce_expiry(&net_root, fw4_bridge_retries);
                fw4_bridge_retries = next_retries;
                if do_reload {
                    spawn_fw4_reload_if_offloading(paths);
                    reloaded = true;
                    post_fw4_repin_countdown = POST_FW4_REPIN_SEC;
                } else {
                    fw4_debounce_countdown = next_cd;
                }
            }
        } else if dt_sec > 0 && post_fw4_repin_countdown > 0 {
            post_fw4_repin_countdown = post_fw4_repin_countdown.saturating_sub(dt_sec);
            if post_fw4_repin_countdown == 0 {
                reloaded = true;
            }
        }

        // Step B: Drain inotify events for /tmp (dhcp.leases, stopped) and /etc/config (sqm-npu, wireless).
        let mut ino_changes = InotifyChanges::default();
        if let (Some(ref mut ino), Some(idx)) = (&mut inotify, ino_idx) {
            if (pfds[idx].revents & libc_ffi::POLLIN) != 0 {
                ino_changes = ino.drain();
            }
        }
        if ino_changes.stopped_created && paths.stopped_path.exists() {
            break;
        }

        // Step C: Drain RTNETLINK neighbor events (only armed when sqm_has_mac_policy is true).
        let mut arp_changed = false;
        if let (Some(ref ns), Some(idx)) = (&neigh_sock, neigh_idx) {
            if (pfds[idx].revents & libc_ffi::POLLIN) != 0 {
                arp_changed = ns.drain();
            }
        }

        if ino_changes.wireless_changed || reloaded || (inotify.is_none() && pin_tick >= PIN_SWEEP_INTERVAL_SEC) {
            mlo_configured = is_mlo_configured_in_uci(
                &fs::read_to_string(&paths.wireless_uci_path).unwrap_or_default(),
            );
        }

        // Refresh sqm-npu config on inotify, SIGHUP, or periodic pin sweep when inotify is unavailable.
        let need_sqm_check =
            ino_changes.sqm_changed || reloaded || (inotify.is_none() && pin_tick >= PIN_SWEEP_INTERVAL_SEC);
        let mut vip_dirty = (ino_changes.leases_changed || arp_changed) && has_mac_policy;
        let mut ct_need_resync = false;

        if need_sqm_check {
            let next_sqm = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
            if next_sqm != sqm_text || reloaded {
                sqm_text = next_sqm;
                has_mac_policy = sqm_has_mac_policy(&sqm_text);
                fallback_sqm_dirty = true;
                vip_dirty = has_mac_policy;

                if has_mac_policy && allow_kernel_netlink && neigh_sock.is_none() {
                    neigh_sock = NeighNetlink::open();
                } else if !has_mac_policy && neigh_sock.is_some() {
                    neigh_sock = None;
                    if !vip_set.is_empty() {
                        vip_set.clear();
                        if mode == AqlMode::Auto {
                            ct_need_resync = true;
                        }
                    }
                }

                let new_mode = parse_aql_mode_from_uci(&sqm_text);
                if new_mode != mode {
                    mode = new_mode;
                    fallback_aql_tick = AQL_SCAN_INTERVAL_SEC;
                    fsm_ms_accum = 0;
                    state_dirty = true;
                    if mode == AqlMode::Auto {
                        if allow_kernel_netlink && ct_sock.is_none() {
                            ct_sock = ConntrackNetlink::open();
                        }
                        ct_need_resync = true;
                    } else {
                        // Leaving Auto: close NETLINK_NETFILTER immediately so kernel
                        // nf_conntrack_events=2 drops to zero event overhead.
                        ct_sock = None;
                        tracker.clear();
                        if status.active_game_flows != 0 {
                            status.active_game_flows = 0;
                        }
                    }
                } else if reloaded && mode == AqlMode::Auto {
                    if allow_kernel_netlink && ct_sock.is_none() {
                        ct_sock = ConntrackNetlink::open();
                    }
                    ct_need_resync = true;
                }
            }
        }

        // Step D: Recompute VIP IP set only when mac_policy exists AND leases/ARP/config changed.
        if has_mac_policy && vip_dirty {
            let ips = vip_cache.resolve(&sqm_text, &paths.dhcp_leases_path, &arp_path, 0, true);
            let next_vip_set = vip_ip_set(ips);
            if next_vip_set != vip_set {
                vip_set = next_vip_set;
                if mode == AqlMode::Auto {
                    ct_need_resync = true;
                }
            }
        } else if !has_mac_policy && !vip_set.is_empty() {
            vip_set.clear();
        }

        // Step E: Process Conntrack Netlink events (zero idle /proc/net/nf_conntrack reads!)
        // or controlled 4s fallback when NETLINK_NETFILTER is unavailable.
        let eff = if mode == AqlMode::Auto {
            if let Some(ref sock) = ct_sock {
                if ct_need_resync {
                    let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                    tracker.resync_from_proc_conntrack(&ct_text, &vip_set);
                }
                let ct_readable = ct_idx.is_some_and(|idx| (pfds[idx].revents & libc_ffi::POLLIN) != 0);
                if ct_readable || ct_need_resync {
                    let overrun = sock.drain(&mut tracker, &vip_set);
                    if overrun {
                        let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                        tracker.resync_from_proc_conntrack(&ct_text, &vip_set);
                        let _ = sock.drain(&mut tracker, &vip_set);
                    }
                }
                if tracker.has_pending_candidates()
                    && candidate_verify_tick >= CANDIDATE_VERIFY_INTERVAL_SEC
                {
                    candidate_verify_tick = 0;
                    let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                    tracker.verify_candidates_from_proc_conntrack(&ct_text, &vip_set);
                }
                let active_flows = tracker.active_count();
                if active_flows != status.active_game_flows {
                    let was_transitioning = fsm.is_transitioning(mode, status.active_game_flows);
                    status.active_game_flows = active_flows;
                    let now_transitioning = fsm.is_transitioning(mode, active_flows);
                    if !was_transitioning && now_transitioning {
                        fsm_ms_accum = 0;
                    }
                    state_dirty = true;
                }
                fsm.effective()
            } else {
                // Controlled fallback when NETLINK_NETFILTER is unavailable (non-Linux / sysroot).
                fallback_aql_tick = fallback_aql_tick.saturating_add(dt_sec);
                if ct_need_resync || fallback_aql_tick >= AQL_SCAN_INTERVAL_SEC {
                    let step_dt = if fallback_aql_tick > 0 {
                        fallback_aql_tick
                    } else {
                        dt_sec
                    };
                    fallback_aql_tick = 0;
                    let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                    let vip_ips = vip_cache.resolve(
                        &sqm_text,
                        &paths.dhcp_leases_path,
                        &arp_path,
                        step_dt,
                        fallback_sqm_dirty,
                    );
                    fallback_sqm_dirty = false;
                    let active_flows = count_active_game_udp_flows(&ct_text, vip_ips);
                    if active_flows != status.active_game_flows {
                        status.active_game_flows = active_flows;
                        state_dirty = true;
                    }
                    let (next_eff, transitioned) = fsm.step(mode, active_flows, step_dt);
                    if transitioned {
                        let _ = apply_aql_profile(&paths.aql_root, next_eff);
                        state_dirty = true;
                    }
                    next_eff
                } else {
                    fsm.effective()
                }
            }
        } else {
            fallback_aql_tick = AQL_SCAN_INTERVAL_SEC;
            fsm_ms_accum = 0;
            if status.active_game_flows != 0 {
                status.active_game_flows = 0;
                state_dirty = true;
            }
            let (next_eff, transitioned) = fsm.step(mode, 0, dt_sec);
            if transitioned {
                let _ = apply_aql_profile(&paths.aql_root, next_eff);
                state_dirty = true;
            }
            next_eff
        };

        // Step F: Periodic CPU/IRQ isolation sweep + SIGHUP immediate reapply.
        if reloaded || pin_tick >= PIN_SWEEP_INTERVAL_SEC {
            pin_tick = 0;
            let (c_ok, i_ok) = apply_isolation(paths, &ops);
            if c_ok != cpu_ok || i_ok != irq_ok {
                cpu_ok = c_ok;
                irq_ok = i_ok;
                state_dirty = true;
            }
            if reloaded {
                let (re_eff, _) = fsm.step(mode, status.active_game_flows, 0);
                let _ = apply_aql_profile(&paths.aql_root, re_eff);
                state_dirty = true;
            }
        }

        if state_dirty || flush_tick >= STATE_FLUSH_INTERVAL_SEC {
            flush_tick = 0;
            status.aql_mode = mode;
            status.aql_effective = eff;
            status.cpu_isolated = cpu_ok;
            status.irq_isolated = irq_ok;
            status.mlo_heals = mlo_heals;
            status.updated_at = now_unix_sec();
            let _ = write_atomic_0644(
                &paths.state_path,
                &format!("{}\n", render_status_json(&status)),
            );
        }
    }

    // Clean shutdown: restore defaults and mark stopped.
    let _ = fs::write(&paths.stopped_path, "");
    restore_defaults(paths, &ops);
    let _ = fs::remove_file(&paths.pid_path);
    status.running = false;
    status.aql_effective = AqlProfile::Throughput;
    status.cpu_isolated = false;
    status.irq_isolated = false;
    status.updated_at = now_unix_sec();
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&status)));
    0
}

/// Zero-fork, thread-safe status snapshot reader for arbitrary `LowlatPaths`
/// (reads `/var/run/zte-lowlat.json` + verifies supervisor PID liveness via `kill(pid, 0)`).
pub fn status_json_for(paths: &LowlatPaths) -> String {
    if let Ok(raw) = fs::read_to_string(&paths.state_path) {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            // If supervisor PID died unexpectedly while JSON still claims running:true, fix it.
            if trimmed.contains("\"running\":true") && !supervisor_is_alive(paths) {
                let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
                let mode = parse_aql_mode_from_uci(&sqm_text);
                let st = LowlatStatus {
                    ok: true,
                    error: String::new(),
                    running: false,
                    aql_mode: mode,
                    aql_effective: match mode {
                        AqlMode::Gaming => AqlProfile::Gaming,
                        AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
                    },
                    active_game_flows: 0,
                    cpu_isolated: false,
                    irq_isolated: false,
                    mlo_heals: 0,
                    updated_at: now_unix_sec(),
                };
                return render_status_json(&st);
            }
            return trimmed.to_string();
        }
    }
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: supervisor_is_alive(paths),
        aql_mode: mode,
        aql_effective: match mode {
            AqlMode::Gaming => AqlProfile::Gaming,
            AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
        },
        active_game_flows: 0,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    render_status_json(&st)
}

/// Zero-fork in-process status JSON API exported for `ferro-apid` and internal callers.
pub fn status_json() -> String {
    status_json_for(&LowlatPaths::from_env())
}

fn cmd_status(paths: &LowlatPaths) -> i32 {
    println!("{}", status_json_for(paths));
    0
}

fn cmd_set_aql(paths: &LowlatPaths, mode_str: &str) -> i32 {
    let Some(mode) = AqlMode::parse(mode_str) else {
        let st = LowlatStatus {
            ok: false,
            error: format!("不支持的 AQL 模式: {mode_str}（可选 auto / gaming / throughput）"),
            ..LowlatStatus::default()
        };
        println!("{}", render_status_json(&st));
        return 1;
    };

    if let Err(err) = persist_aql_mode(paths, mode) {
        let st = LowlatStatus {
            ok: false,
            error: err,
            ..LowlatStatus::default()
        };
        println!("{}", render_status_json(&st));
        return 1;
    }

    // Apply immediately so caller gets instant hardware transition + readback.
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let ct_text =
        fs::read_to_string(paths.proc_root.join("net/nf_conntrack")).unwrap_or_default();
    let leases_text = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
    let arp_text = fs::read_to_string(paths.proc_root.join("net/arp")).unwrap_or_default();
    let vip_ips = resolve_vip_ips(&sqm_text, &leases_text, &arp_text);
    let active_flows = count_active_game_udp_flows(&ct_text, &vip_ips);

    let effective = match mode {
        AqlMode::Gaming => AqlProfile::Gaming,
        AqlMode::Throughput => AqlProfile::Throughput,
        AqlMode::Auto => {
            if active_flows > 0 {
                AqlProfile::Gaming
            } else {
                AqlProfile::Throughput
            }
        }
    };
    let _ = apply_aql_profile(&paths.aql_root, effective);

    let running = signal_supervisor(paths, SIGHUP);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running,
        aql_mode: mode,
        aql_effective: effective,
        active_game_flows: active_flows,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    let rendered = render_status_json(&st);
    let _ = write_atomic_0644(&paths.state_path, &format!("{rendered}\n"));
    println!("{rendered}");
    0
}

fn cmd_apply_once(paths: &LowlatPaths) -> i32 {
    if paths.stopped_path.exists() {
        return 0;
    }
    let ops = LinuxProcessControl;
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let (cpu_ok, irq_ok) = apply_isolation(paths, &ops);
    let eff = match mode {
        AqlMode::Gaming => AqlProfile::Gaming,
        AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
    };
    let _ = apply_aql_profile(&paths.aql_root, eff);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: supervisor_is_alive(paths),
        aql_mode: mode,
        aql_effective: eff,
        active_game_flows: 0,
        cpu_isolated: cpu_ok,
        irq_isolated: irq_ok,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    0
}

fn cmd_reload(paths: &LowlatPaths) -> i32 {
    if paths.stopped_path.exists() {
        return 0;
    }
    if signal_supervisor(paths, SIGHUP) {
        return 0;
    }
    cmd_apply_once(paths)
}

fn cmd_restore(paths: &LowlatPaths) -> i32 {
    let _ = fs::write(&paths.stopped_path, "");
    let _ = signal_supervisor(paths, SIGTERM);
    let ops = LinuxProcessControl;
    restore_defaults(paths, &ops);
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: false,
        aql_mode: mode,
        aql_effective: AqlProfile::Throughput,
        active_game_flows: 0,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    0
}

#[allow(clippy::too_many_arguments)]
fn run_notify_wifi_add_coalesced<FSig, FFw4, FApply>(
    pending_path: &Path,
    lock_path: &Path,
    net_root: &Path,
    target_iface: Option<&str>,
    debounce_ms: u64,
    bridge_wait_max_ms: u64,
    fw4_only: bool,
    stopped: bool,
    offloading_enabled: bool,
    mut signal_fn: FSig,
    mut fw4_reload_fn: FFw4,
    mut apply_once_fn: FApply,
) -> i32
where
    FSig: FnMut() -> bool,
    FFw4: FnMut(),
    FApply: FnMut(),
{
    // When daemon is alive, wake it via SIGUSR1 and return immediately WITHOUT
    // running synchronous cmd_apply_once() in hotplug context (prevents concurrent
    // multi-VAP pinning & state-file churn; supervisor handles isolation + debounced fw4).
    if !fw4_only && signal_fn() {
        return 0;
    }

    let apply_lowlat = !fw4_only && !stopped;
    if !offloading_enabled && !apply_lowlat {
        return 0;
    }

    // Cold-boot / daemon-absent path: touch pending flag + non-blocking FileLock::try_lock
    // with 2s debounce, inside-lock pending check, and post-unlock pending re-check loop,
    // collapsing 4-6 cold-boot VAP add events into a single bounded /sbin/fw4 reload with
    // zero lost wakeups.
    if let Some(parent) = pending_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(pending_path, b"1\n");

    let mut lock_guard = match ferro_common::flock::FileLock::try_lock(lock_path) {
        Ok(Some(g)) => Some(g),
        Ok(None) => return 0,
        Err(_) => None,
    };

    loop {
        loop {
            let _ = fs::remove_file(pending_path);
            if debounce_ms > 0 && lock_guard.is_some() {
                std::thread::sleep(Duration::from_millis(debounce_ms));
            }
            let _ = fs::remove_file(pending_path);

            if offloading_enabled {
                if !wait_for_wifi_bridge_master(net_root, target_iface, bridge_wait_max_ms) {
                    eprintln!(
                        "zte-lowlat: timed out waiting for {} bridge master before fw4 reload",
                        target_iface.unwrap_or("zte-mld*")
                    );
                }
                fw4_reload_fn();
            }
            if apply_lowlat {
                apply_once_fn();
            }

            if lock_guard.is_none() || !pending_path.exists() {
                break;
            }
        }

        if lock_guard.is_none() {
            break;
        }
        drop(lock_guard.take());

        // Post-unlock re-check closes the window between `!pending_path.exists()` and unlock.
        if !pending_path.exists() {
            break;
        }
        match ferro_common::flock::FileLock::try_lock(lock_path) {
            Ok(Some(g)) => {
                lock_guard = Some(g);
                continue;
            }
            Ok(None) | Err(_) => break,
        }
    }
    0
}

fn is_live_lowlat_env() -> bool {
    const OVERRIDE_VARS: &[&str] = &[
        "ZTE_SYSROOT",
        "LOWLAT_PROC_ROOT",
        "LOWLAT_PCI_ROOT",
        "LOWLAT_AQL_ROOT",
        "LOWLAT_STATE_PATH",
        "LOWLAT_PID_PATH",
        "LOWLAT_STOPPED",
        "LOWLAT_SQM_UCI",
        "LOWLAT_FIREWALL_UCI",
        "LOWLAT_WIRELESS_UCI",
        "LOWLAT_DHCP_LEASES",
    ];
    !OVERRIDE_VARS
        .iter()
        .any(|k| env::var(k).ok().is_some_and(|v| !v.is_empty()))
}

fn spawn_notify_wifi_add_worker(fw4_only: bool) -> io::Result<()> {
    let exe = if Path::new("/usr/sbin/zte-lowlat").exists() {
        PathBuf::from("/usr/sbin/zte-lowlat")
    } else {
        env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/sbin/zte-lowlat"))
    };
    let base = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let mut cmd = Command::new(&exe);
    if base == "zte-core" || base == "zwrt-core" {
        cmd.arg("zte-lowlat");
    }
    cmd.arg("_notify-wifi-add-worker");
    if fw4_only {
        cmd.arg("--fw4-only");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        extern "C" {
            fn setsid() -> c_int;
        }
        unsafe {
            cmd.pre_exec(|| {
                let _ = setsid();
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn()?;
    let _ = std::thread::Builder::new()
        .name("reap".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

/// Non-blocking hotplug frontend: marks `pending_path`, returns immediately if a worker
/// already holds `lock_path`, otherwise spawns a detached background worker so `procd`'s
/// serial `hotplug-call net` queue is NEVER stalled across the 2s debounce window.
/// Returns `Ok(true)` if handled asynchronously, `Ok(false)` if caller should run inline.
fn try_dispatch_notify_wifi_add_bg<FSpawn>(
    pending_path: &Path,
    lock_path: &Path,
    mut spawn_fn: FSpawn,
) -> bool
where
    FSpawn: FnMut() -> io::Result<()>,
{
    if let Some(parent) = pending_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(pending_path, b"1\n");

    match ferro_common::flock::FileLock::try_lock(lock_path) {
        Ok(None) => true, // Active detached worker holds lock and will consume pending marker
        Ok(Some(probe_guard)) => {
            drop(probe_guard);
            spawn_fn().is_ok()
        }
        Err(_) => false,
    }
}

fn cmd_notify_wifi_add_impl(
    paths: &LowlatPaths,
    fw4_only: bool,
    background_allowed: bool,
) -> i32 {
    if !fw4_only && signal_supervisor(paths, SIGUSR1) {
        return 0;
    }

    let stopped = paths.stopped_path.exists();
    let apply_lowlat = !fw4_only && !stopped;
    let offloading_enabled = firewall_flow_offloading_enabled(paths);
    if !offloading_enabled && !apply_lowlat {
        return 0;
    }

    let pending_path = sysfs::resolve_path(DEFAULT_WIFI_FW4_PENDING);
    let lock_path = sysfs::resolve_path(ferro_common::locks::FERRO_WIFI_FW4_LOCK);

    if background_allowed
        && paths.state_path == Path::new(DEFAULT_STATE_PATH)
        && try_dispatch_notify_wifi_add_bg(&pending_path, &lock_path, || {
            spawn_notify_wifi_add_worker(fw4_only)
        })
    {
        return 0;
    }

    let net_root = sysfs::resolve_path("/sys/class/net");
    let target_iface = env::var("INTERFACE").ok();

    run_notify_wifi_add_coalesced(
        &pending_path,
        &lock_path,
        &net_root,
        target_iface.as_deref(),
        COLD_BOOT_WIFI_FW4_DEBOUNCE_MS,
        WIFI_BRIDGE_WAIT_MAX_MS,
        fw4_only,
        stopped,
        offloading_enabled,
        || false, // Already checked signal_supervisor above
        || trigger_fw4_reload_if_offloading(paths),
        || {
            let _ = cmd_apply_once(paths);
        },
    )
}

fn cmd_notify_wifi_add(paths: &LowlatPaths, fw4_only: bool) -> i32 {
    cmd_notify_wifi_add_impl(paths, fw4_only, false)
}

/// Entrypoint for `/usr/sbin/zte-lowlat` (C-style `args[0]` = applet name).
pub fn main_zte_lowlat(args: &[String]) -> i32 {
    let paths = LowlatPaths::from_env();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "daemon" | "supervise" => cmd_supervise(&paths),
        "status" => cmd_status(&paths),
        "apply-once" | "apply" => {
            let _ = fs::remove_file(&paths.stopped_path);
            cmd_apply_once(&paths)
        }
        "reload" | "signal-reload" => cmd_reload(&paths),
        "notify-wifi-add" => {
            let fw4_only = args.get(2).map(|s| s.as_str()) == Some("--fw4-only");
            cmd_notify_wifi_add_impl(&paths, fw4_only, is_live_lowlat_env())
        }
        "_notify-wifi-add-worker" => {
            let fw4_only = args.get(2).map(|s| s.as_str()) == Some("--fw4-only");
            cmd_notify_wifi_add(&paths, fw4_only)
        }
        "restore" | "stop" => cmd_restore(&paths),
        "set-aql" => {
            let mode = args.get(2).map(|s| s.as_str()).unwrap_or("");
            cmd_set_aql(&paths, mode)
        }
        "-h" | "--help" => {
            println!("Usage: zte-lowlat <daemon|status|apply-once|reload|notify-wifi-add|stop|set-aql <auto|gaming|throughput>>");
            0
        }
        other => {
            eprintln!("zte-lowlat: unknown subcommand: {other}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_aql_4s_scan_preserves_exact_20s_exit_hysteresis() {
        assert_eq!(AQL_SCAN_INTERVAL_SEC, 4);
        let mut fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        // Active traffic detected on a 4s scan enters Gaming immediately (4s >= 2s enter threshold).
        assert_eq!(
            fsm.step(AqlMode::Auto, 1, AQL_SCAN_INTERVAL_SEC),
            (AqlProfile::Gaming, true)
        );
        // 4 consecutive idle 4s scans (16s total) MUST stay in Gaming (< 20s exit hysteresis).
        for _ in 0..4 {
            assert_eq!(
                fsm.step(AqlMode::Auto, 0, AQL_SCAN_INTERVAL_SEC),
                (AqlProfile::Gaming, false)
            );
        }
        // 5th consecutive idle 4s scan reaches 20s -> cleanly exits back to Throughput.
        assert_eq!(
            fsm.step(AqlMode::Auto, 0, AQL_SCAN_INTERVAL_SEC),
            (AqlProfile::Throughput, true)
        );
    }

    #[test]
    fn vip_ip_cache_skips_reparse_when_mtime_unchanged_and_reloads_on_change() {
        let tmp = env::temp_dir().join(format!("zte-lowlat-cache-{}", unsafe { libc_ffi::getpid() }));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let leases = tmp.join("dhcp.leases");
        let arp = tmp.join("arp");
        fs::write(&leases, "1765891000 aa:bb:cc:dd:ee:01 192.168.10.50 iPhone *\n").unwrap();
        fs::write(
            &arp,
            "IP address HW type Flags HW address Mask Device\n\
             192.168.10.50 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n",
        )
        .unwrap();

        let sqm_no_vip = "config sqm 'wan'\n\toption aql_mode 'auto'\n";
        let sqm_with_vip =
            "config sqm 'wan'\n\toption aql_mode 'auto'\nconfig mac_policy 'p1'\n\toption mode 'vip'\n\toption hostname 'iPhone'\n";

        let mut cache = VipIpCache::default();
        // Fast-path: no mac_policy -> zero file reads.
        assert!(cache.resolve(sqm_no_vip, &leases, &arp, 4, true).is_empty());
        assert_eq!(cache.leases.reads, 0);
        assert_eq!(cache.arp.reads, 0);

        // First scan with VIP policy reads leases & arp once.
        let ips1 = cache.resolve(sqm_with_vip, &leases, &arp, 4, true).to_vec();
        assert_eq!(ips1, vec!["192.168.10.50"]);
        assert_eq!(cache.leases.reads, 1);
        assert_eq!(cache.arp.reads, 1);

        // Subsequent scans with unchanged files do ZERO additional file reads!
        let ips2 = cache.resolve(sqm_with_vip, &leases, &arp, 4, false).to_vec();
        assert_eq!(ips2, vec!["192.168.10.50"]);
        assert_eq!(cache.leases.reads, 1);
        assert_eq!(cache.arp.reads, 1);

        // Updating leases file (different size/mtime) invalidates cache and picks up new IP.
        fs::write(
            &leases,
            "1765891000 aa:bb:cc:dd:ee:01 192.168.10.50 iPhone *\n\
             1765892000 aa:bb:cc:dd:ee:02 192.168.10.60 iPhone *\n",
        )
        .unwrap();
        let ips3 = cache.resolve(sqm_with_vip, &leases, &arp, 4, false).to_vec();
        assert_eq!(ips3, vec!["192.168.10.60"]);
        assert_eq!(cache.leases.reads, 2);
        assert_eq!(cache.arp.reads, 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn adaptive_aql_hysteresis_2s_enter_20s_exit_no_flapping() {
        let mut fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        assert_eq!(fsm.effective(), AqlProfile::Throughput);

        // 1s blip must NOT trigger gaming mode.
        assert_eq!(fsm.step(AqlMode::Auto, 1, 1), (AqlProfile::Throughput, false));
        assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Throughput, false));

        // 2 consecutive seconds enters gaming mode cleanly.
        assert_eq!(fsm.step(AqlMode::Auto, 2, 1), (AqlProfile::Throughput, false));
        assert_eq!(fsm.step(AqlMode::Auto, 2, 1), (AqlProfile::Gaming, true));

        // 19s idle followed by 1s active packet resets exit hysteresis (zero flapping).
        for _ in 0..19 {
            assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Gaming, false));
        }
        assert_eq!(fsm.step(AqlMode::Auto, 1, 1), (AqlProfile::Gaming, false));

        // Full 20s idle returns cleanly to throughput mode.
        for _ in 0..19 {
            assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Gaming, false));
        }
        assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Throughput, true));

        // Explicit overrides take effect immediately.
        assert_eq!(fsm.step(AqlMode::Gaming, 0, 1), (AqlProfile::Gaming, true));
        assert_eq!(fsm.step(AqlMode::Throughput, 5, 1), (AqlProfile::Throughput, true));
    }

    #[test]
    fn conntrack_game_detector_matches_sqm_mark_and_vip_ignores_dns_quic() {
        let ct = "\
ipv4     2 udp      17 175 src=192.168.1.139 dst=119.29.29.29 sport=51000 dport=53 packets=2 bytes=140 src=119.29.29.29 dst=192.168.1.139 sport=53 dport=51000 packets=2 bytes=220 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.139 dst=14.215.177.38 sport=52000 dport=443 packets=20 bytes=8000 src=14.215.177.38 dst=192.168.1.139 sport=443 dport=52000 packets=20 bytes=9000 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.139 dst=101.32.10.20 sport=53000 dport=10012 packets=120 bytes=9600 src=101.32.10.20 dst=192.168.1.139 sport=10012 dport=53000 packets=120 bytes=14000 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 29 src=192.168.1.139 dst=101.32.10.21 sport=53001 dport=10013 packets=1 bytes=64 [UNREPLIED] src=101.32.10.21 dst=192.168.1.139 sport=10013 dport=53001 packets=0 bytes=0 mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.196 dst=113.96.10.5 sport=55555 dport=17500 packets=90 bytes=7200 src=113.96.10.5 dst=192.168.1.196 sport=17500 dport=55555 packets=90 bytes=8100 [ASSURED] mark=0 use=2\n\
ipv4     2 tcp      6 432000 ESTABLISHED src=192.168.1.139 dst=101.32.10.20 sport=50000 dport=443 packets=10 bytes=1000 mark=0x530038d9 use=2\n";

        let vip_ips = vec!["192.168.1.196".to_string()];
        // Matches 192.168.1.139:10012 (SQM Q1 mark) + 192.168.1.196:17500 (VIP IP).
        // Excludes DNS :53, QUIC :443, UNREPLIED :10013, and TCP.
        assert_eq!(count_active_game_udp_flows(ct, &vip_ips), 2);
    }

    #[test]
    fn sqm_interactive_mark_avoids_tailscale_0x00ff0000_mask() {
        const TAILSCALE_MASK: u32 = 0x00FF_0000;
        let interactive_marks = [
            0x5300_38d9,
            0x5300_28d1,
            0x5300_08d0,
            0x5300_4d00,
            0x5300_4d01,
        ];
        for m in interactive_marks {
            assert_eq!(
                m & TAILSCALE_MASK,
                0,
                "SQM interactive ct mark 0x{m:08x} must keep Tailscale 0x00ff0000 bits zero"
            );
            assert!(is_sqm_interactive_mark(m), "expected 0x{m:08x} to match");
        }
        // Non-interactive Q4, observing (bit 7 clear), and legacy colliding 0x5351 marks MUST NOT match.
        assert!(!is_sqm_interactive_mark(0x5300_4d04));
        assert!(!is_sqm_interactive_mark(0x5300_0001));
        assert!(!is_sqm_interactive_mark(0x5351_38d9));
        assert!(!is_sqm_interactive_mark(0x5351_4d00));
    }

    #[test]
    fn vip_ip_resolution_follows_apple_hostname_mac_rotation() {
        let uci = "\
config wan 'wan'\n\
\toption aql_mode 'auto'\n\
config mac_policy 'ipad_vip'\n\
\toption enabled '1'\n\
\toption mode 'vip'\n\
\toption hostname 'iPad'\n\
\toption mac 'aa:bb:cc:dd:ee:01'\n";
        let leases = "\
1765891000 aa:bb:cc:dd:ee:01 192.168.1.141 iPad *\n\
1765899999 aa:bb:cc:dd:ff:ae 192.168.1.139 iPad *\n";
        let ips = resolve_vip_ips(uci, leases, "");
        assert_eq!(ips, vec!["192.168.1.139".to_string()]);
    }

    #[test]
    fn irq_plan_and_aql_sysfs_apply_and_uci_rewrite() {
        let interrupts = "\
 37: 100 0 GICv3 69 Level zx279133-pon\n\
 38: 0 500 GICv3 70 Level mt7996e\n\
 41: 50 50 GICv3 73 Level zx279133-idm-local\n\
 44: 10 0 GICv3 76 Level zx-woe-tx\n\
 45: 0 900 GICv3 77 Level zx-woe-rx\n";
        assert_eq!(
            plan_irq_affinities(interrupts, 2),
            vec![(37, 3), (38, 3), (41, 3), (44, 3), (45, 3)]
        );
        assert_eq!(
            plan_irq_affinities(interrupts, 4),
            vec![(37, 15), (38, 15), (41, 15), (44, 15), (45, 15)]
        );

        let tmp = env::temp_dir().join(format!("zte_lowlat_test_{}", std::process::id()));
        let phy0 = tmp.join("phy0");
        fs::create_dir_all(&phy0).unwrap();
        let lim = phy0.join("aql_txq_limit");
        let thr = phy0.join("aql_threshold");
        fs::File::create(&lim).unwrap();
        fs::File::create(&thr).unwrap();

        assert_eq!(apply_aql_profile(&tmp, AqlProfile::Throughput), 1);
        assert_eq!(fs::read_to_string(&thr).unwrap().trim(), "24000");
        assert_eq!(fs::read_to_string(&lim).unwrap(), "3 5000 12000\n");

        // Gentle aggregation-preserving gaming profile keeps threshold=24000 and updates per-AC limits.
        assert_eq!(apply_aql_profile(&tmp, AqlProfile::Gaming), 1);
        assert_eq!(fs::read_to_string(&thr).unwrap().trim(), "24000");
        assert_eq!(fs::read_to_string(&lim).unwrap(), "3 2500 6000\n");

        let rewritten = rewrite_aql_mode_in_uci("config wan 'wan'\n\toption enabled '1'\n", AqlMode::Gaming);
        assert_eq!(parse_aql_mode_from_uci(&rewritten), AqlMode::Gaming);
        let rewritten2 = rewrite_aql_mode_in_uci(&rewritten, AqlMode::Auto);
        assert_eq!(parse_aql_mode_from_uci(&rewritten2), AqlMode::Auto);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stopped_guard_blocks_reload_and_fw4_only_never_clears_stopped() {
        let tmp = env::temp_dir().join(format!("zte_lowlat_stop_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let aql_root = tmp.join("aql");
        let phy0 = aql_root.join("phy0");
        let proc_root = tmp.join("proc");
        fs::create_dir_all(&phy0).unwrap();
        fs::create_dir_all(&proc_root).unwrap();
        fs::write(phy0.join("aql_txq_limit"), "3 2500 6000\n").unwrap();
        fs::write(phy0.join("aql_threshold"), "24000\n").unwrap();
        let sqm_uci = tmp.join("sqm-npu");
        fs::write(&sqm_uci, "config wan 'wan'\n\toption aql_mode 'gaming'\n").unwrap();
        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("g100s-lowlat.stopped"),
            aql_root: aql_root.clone(),
            proc_root,
            pci_root: tmp.join("pci"),
            sqm_uci_path: sqm_uci.clone(),
            firewall_uci_path: tmp.join("firewall"),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };

        // 1. stop sets stopped marker and restores throughput AQL.
        assert_eq!(cmd_restore(&paths), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 5000 12000\n");

        // 2. reload while stopped MUST NOT clear stopped marker or re-apply gaming AQL.
        assert_eq!(cmd_reload(&paths), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 5000 12000\n");

        // 3. notify-wifi-add --fw4-only MUST NOT clear stopped marker or re-apply gaming AQL.
        assert_eq!(cmd_notify_wifi_add(&paths, true), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 5000 12000\n");

        // 4. Clearing stopped marker + apply-once applies gaming AQL (threshold=24000, BK=2500/6000)
        //    with cpu_isolated=false and irq_isolated=false.
        let _ = fs::remove_file(&paths.stopped_path);
        assert_eq!(cmd_apply_once(&paths), 0);
        assert!(!paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_threshold")).unwrap().trim(), "24000");
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 2500 6000\n");
        let st_apply = fs::read_to_string(&paths.state_path).unwrap();
        assert!(st_apply.contains("\"cpu_isolated\":false"));
        assert!(st_apply.contains("\"irq_isolated\":false"));
        assert!(st_apply.contains("\"mlo_heals\":0"));

        // 5. set-aql auto persists UCI and updates state JSON atomically.
        assert_eq!(cmd_set_aql(&paths, "auto"), 0);
        let uci_after = fs::read_to_string(&sqm_uci).unwrap();
        assert_eq!(parse_aql_mode_from_uci(&uci_after), AqlMode::Auto);
        let st_json = fs::read_to_string(&paths.state_path).unwrap();
        assert!(st_json.contains("\"ok\":true"));
        assert!(st_json.contains("\"aql_mode\":\"auto\""));

        // 6. Invalid AQL mode returns rc=1 and error JSON.
        assert_eq!(cmd_set_aql(&paths, "turbo"), 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    // ---- Pure-Rust Netlink CTA_* / RTNETLINK / Inotify / Poll / status_json unit tests ----

    fn push_nlattr(dst: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
        let nla_len = (4 + payload.len()) as u16;
        dst.extend_from_slice(&nla_len.to_ne_bytes());
        dst.extend_from_slice(&nla_type.to_ne_bytes());
        dst.extend_from_slice(payload);
        let pad = nl_align(nla_len as usize) - (nla_len as usize);
        dst.extend(std::iter::repeat(0u8).take(pad));
    }

    fn build_nlmsg(nlmsg_type: u16, payload: &[u8]) -> Vec<u8> {
        let nlmsg_len = (16 + payload.len()) as u32;
        let mut out = Vec::with_capacity(nl_align(nlmsg_len as usize));
        out.extend_from_slice(&nlmsg_len.to_ne_bytes());
        out.extend_from_slice(&nlmsg_type.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes()); // nlmsg_flags
        out.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_seq
        out.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        out.extend_from_slice(payload);
        let pad = nl_align(nlmsg_len as usize) - (nlmsg_len as usize);
        out.extend(std::iter::repeat(0u8).take(pad));
        out
    }

    fn build_ctnetlink_msg_with_counters(
        msg_type: u8,
        family: u8,
        tuple: Option<(FlowIp, FlowIp, u8, u16, u16)>,
        status: Option<u32>,
        mark: Option<u32>,
        cta_id: Option<u32>,
        counters: Option<(u64, u64)>,
    ) -> Vec<u8> {
        const NLA_F_NESTED: u16 = 1 << 15;
        let mut payload = Vec::new();
        // struct nfgenmsg: family, version=0, res_id=0
        payload.extend_from_slice(&[family, 0, 0, 0]);

        if let Some((src, dst, proto, sport, dport)) = tuple {
            let mut ip_attrs = Vec::new();
            match (src, dst) {
                (FlowIp::V4(s), FlowIp::V4(d)) => {
                    push_nlattr(&mut ip_attrs, CTA_IP_V4_SRC, &s);
                    push_nlattr(&mut ip_attrs, CTA_IP_V4_DST, &d);
                }
                (FlowIp::V6(s), FlowIp::V6(d)) => {
                    push_nlattr(&mut ip_attrs, CTA_IP_V6_SRC, &s);
                    push_nlattr(&mut ip_attrs, CTA_IP_V6_DST, &d);
                }
                _ => panic!("mismatched L3 families in test tuple"),
            }
            let mut proto_attrs = Vec::new();
            push_nlattr(&mut proto_attrs, CTA_PROTO_NUM, &[proto]);
            push_nlattr(&mut proto_attrs, CTA_PROTO_SRC_PORT, &sport.to_be_bytes());
            push_nlattr(&mut proto_attrs, CTA_PROTO_DST_PORT, &dport.to_be_bytes());

            let mut orig_attrs = Vec::new();
            push_nlattr(&mut orig_attrs, CTA_TUPLE_IP | NLA_F_NESTED, &ip_attrs);
            push_nlattr(&mut orig_attrs, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto_attrs);
            push_nlattr(&mut payload, CTA_TUPLE_ORIG | NLA_F_NESTED, &orig_attrs);
        }

        if let Some(st) = status {
            push_nlattr(&mut payload, CTA_STATUS, &st.to_be_bytes());
        }
        if let Some(m) = mark {
            push_nlattr(&mut payload, CTA_MARK, &m.to_be_bytes());
        }
        if let Some((orig_pkts, repl_pkts)) = counters {
            let mut c_orig = Vec::new();
            push_nlattr(&mut c_orig, CTA_COUNTERS_PACKETS, &orig_pkts.to_be_bytes());
            push_nlattr(&mut payload, CTA_COUNTERS_ORIG | NLA_F_NESTED, &c_orig);
            let mut c_repl = Vec::new();
            push_nlattr(&mut c_repl, CTA_COUNTERS_PACKETS, &repl_pkts.to_be_bytes());
            push_nlattr(&mut payload, CTA_COUNTERS_REPLY | NLA_F_NESTED, &c_repl);
        }
        if let Some(id) = cta_id {
            push_nlattr(&mut payload, CTA_ID, &id.to_be_bytes());
        }

        let nlmsg_type = ((NFNL_SUBSYS_CTNETLINK as u16) << 8) | (msg_type as u16);
        build_nlmsg(nlmsg_type, &payload)
    }

    fn build_ctnetlink_msg(
        msg_type: u8,
        family: u8,
        tuple: Option<(FlowIp, FlowIp, u8, u16, u16)>,
        status: Option<u32>,
        mark: Option<u32>,
        cta_id: Option<u32>,
    ) -> Vec<u8> {
        let default_counters = (msg_type == IPCTNL_MSG_CT_NEW).then_some((64, 64));
        build_ctnetlink_msg_with_counters(
            msg_type,
            family,
            tuple,
            status,
            mark,
            cta_id,
            default_counters,
        )
    }

    #[test]
    fn ctnetlink_tlv_new_unreplied_then_update_seen_reply_and_delete() {
        let mut tracker = GameFlowTracker::default();
        let vip_ips = vip_ip_set(&["192.168.10.50".to_string()]);
        let src_v4 = FlowIp::V4([192, 168, 10, 88]);
        let dst_v4 = FlowIp::V4([101, 32, 10, 20]);

        // 1. Initial NEW without IPS_SEEN_REPLY MUST NOT be counted.
        let msg_new = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(0x08), // IPS_CONFIRMED only
            Some(0x5300_38d9),
            Some(1001),
        );
        let parsed_new = parse_ctnetlink_datagram(&msg_new);
        assert!(!parsed_new.overrun);
        assert_eq!(parsed_new.events.len(), 1);
        assert!(!tracker.apply_event(parsed_new.events[0], &vip_ips));
        assert_eq!(tracker.active_count(), 0);

        // 2. Reply arrives -> UPDATE sets IPS_SEEN_REPLY -> immediately counted.
        let msg_upd = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(IPS_SEEN_REPLY | 0x08),
            Some(0x5300_38d9),
            Some(1001),
        );
        let parsed_upd = parse_ctnetlink_datagram(&msg_upd);
        assert_eq!(parsed_upd.events.len(), 1);
        assert!(tracker.apply_event(parsed_upd.events[0], &vip_ips));
        assert_eq!(tracker.active_count(), 1);

        // 3. IPv6 game UDP flow with SQM Q0 mark also tracked, and deleted via CTA_ID-only DELETE.
        let src_v6 = FlowIp::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let dst_v6 = FlowIp::V6([0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let msg_v6 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET6_U8,
            Some((src_v6, dst_v6, IPPROTO_UDP_U8, 60000, 27015)),
            Some(IPS_SEEN_REPLY | 0x04),
            Some(0x5300_4d00), // SQM Q0
            Some(2002),
        );
        for ev in parse_ctnetlink_datagram(&msg_v6).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 2);

        // Delete v6 using CTA_ID only (no CTA_TUPLE_ORIG).
        let del_v6 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET6_U8,
            None,
            None,
            None,
            Some(2002),
        );
        for ev in parse_ctnetlink_datagram(&del_v6).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 1);

        // Delete v4 using full CTA_TUPLE_ORIG + CTA_ID.
        let del_v4 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            None,
            None,
            Some(1001),
        );
        for ev in parse_ctnetlink_datagram(&del_v4).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 0);
        assert!(tracker.id_index.is_empty());
    }

    #[test]
    fn ctnetlink_filters_tcp_background_ports_dying_and_mark_downgrade() {
        let mut tracker = GameFlowTracker::default();
        let vip_ips = vip_ip_set(&["192.168.10.50".to_string()]);
        let vip_src = FlowIp::V4([192, 168, 10, 50]);
        let normal_src = FlowIp::V4([192, 168, 10, 99]);
        let dst = FlowIp::V4([113, 96, 10, 5]);

        // Batched datagram: TCP (proto=6), DNS :53, QUIC :443, DYING game UDP, VIP UDP (mark omitted=0), SQM UDP.
        let mut batch = Vec::new();
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, 6, 50000, 10012)), // TCP -> rejected at parser
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(10),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50001, 53)), // DNS -> background port
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(11),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50002, 443)), // QUIC -> background port
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(12),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50003, 17500)), // DYING -> ignored
            Some(IPS_SEEN_REPLY | IPS_DYING),
            Some(0x5300_38d9),
            Some(13),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50004, 17500)), // VIP host with mark=0 omitted
            Some(IPS_SEEN_REPLY),
            None,
            Some(14),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((normal_src, dst, IPPROTO_UDP_U8, 50005, 18000)), // Non-VIP with SQM Q1 mark
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(15),
        ));

        let parsed = parse_ctnetlink_datagram(&batch);
        assert!(!parsed.overrun);
        // TCP message is fast-rejected in parser (5 UDP events remain).
        assert_eq!(parsed.events.len(), 5);
        for ev in parsed.events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 2);

        // UPDATE downgrades non-VIP flow mark to Q4 (0x5300_4d04) -> evicted from active set.
        let downgrade = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((normal_src, dst, IPPROTO_UDP_U8, 50005, 18000)),
            Some(IPS_SEEN_REPLY),
            Some(0x5300_4d04),
            Some(15),
        );
        for ev in parse_ctnetlink_datagram(&downgrade).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 1);
    }

    #[test]
    fn ctnetlink_proc_snapshot_matches_netlink_delete_and_enobufs_resync() {
        let ct_initial = "\
ipv4     2 udp      17 175 src=192.168.1.139 dst=101.32.10.20 sport=53000 dport=10012 packets=120 bytes=9600 src=101.32.10.20 dst=192.168.1.139 sport=10012 dport=53000 packets=120 bytes=14000 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.196 dst=113.96.10.5 sport=55555 dport=17500 packets=90 bytes=7200 src=113.96.10.5 dst=192.168.1.196 sport=17500 dport=55555 packets=90 bytes=8100 [ASSURED] mark=0 use=2\n";
        let vip_ips = vip_ip_set(&["192.168.1.196".to_string()]);

        let mut tracker = GameFlowTracker::default();
        tracker.resync_from_proc_conntrack(ct_initial, &vip_ips);
        assert_eq!(tracker.active_count(), 2);

        // Netlink DELETE for flow seeded from /proc/net/nf_conntrack matches by canonical tuple -> ZERO leak!
        let del_seeded = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET_U8,
            Some((
                FlowIp::V4([192, 168, 1, 139]),
                FlowIp::V4([101, 32, 10, 20]),
                IPPROTO_UDP_U8,
                53000,
                10012,
            )),
            None,
            None,
            Some(99999),
        );
        for ev in parse_ctnetlink_datagram(&del_seeded).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 1);

        // NLMSG_OVERRUN sets overrun flag -> caller resyncs cleanly from /proc/net/nf_conntrack.
        let overrun_msg = build_nlmsg(NLMSG_OVERRUN, &[]);
        let parsed = parse_ctnetlink_datagram(&overrun_msg);
        assert!(parsed.overrun);
        assert!(parsed.events.is_empty());

        tracker.resync_from_proc_conntrack("", &vip_ips);
        assert_eq!(tracker.active_count(), 0);
    }

    #[test]
    fn rtnetlink_neigh_and_inotify_event_classification() {
        // RTNETLINK: unrelated RTM_NEWLINK (16) -> false; RTM_NEWNEIGH (28) / RTM_DELNEIGH (29) -> true.
        let link_only = build_nlmsg(16, &[0u8; 16]);
        assert!(!parse_rtnetlink_neigh_datagram(&link_only));

        let mut neigh_batch = build_nlmsg(16, &[0u8; 16]);
        neigh_batch.extend(build_nlmsg(RTM_NEWNEIGH, &[0u8; 12]));
        assert!(parse_rtnetlink_neigh_datagram(&neigh_batch));
        assert!(parse_rtnetlink_neigh_datagram(&build_nlmsg(RTM_DELNEIGH, &[0u8; 12])));
        assert!(parse_rtnetlink_neigh_datagram(&build_nlmsg(NLMSG_OVERRUN, &[])));

        // Build raw inotify_event stream: atomic rename of dhcp.leases + sqm-npu close_write + trailing truncated bytes.
        let push_ino = |dst: &mut Vec<u8>, wd: i32, mask: u32, name: &[u8]| {
            let aligned_len = if name.is_empty() {
                0usize
            } else {
                nl_align(name.len() + 1)
            };
            dst.extend_from_slice(&wd.to_ne_bytes());
            dst.extend_from_slice(&mask.to_ne_bytes());
            dst.extend_from_slice(&0u32.to_ne_bytes()); // cookie
            dst.extend_from_slice(&(aligned_len as u32).to_ne_bytes());
            if aligned_len > 0 {
                dst.extend_from_slice(name);
                dst.extend(std::iter::repeat(0u8).take(aligned_len - name.len()));
            }
        };

        let mut ibuf = Vec::new();
        push_ino(&mut ibuf, 1, IN_MOVED_TO, b"dhcp.leases");
        push_ino(&mut ibuf, 2, IN_CLOSE_WRITE, b"sqm-npu");
        push_ino(&mut ibuf, 3, IN_MODIFY, b""); // direct file watch on dhcp.leases
        ibuf.extend_from_slice(&[0u8; 8]); // truncated trailing fragment must be safely ignored

        let parsed = parse_inotify_buffer(&ibuf);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "dhcp.leases");
        assert_eq!(parsed[1].name, "sqm-npu");
        assert_eq!(parsed[2].name, "");

        let spec = InotifyRouteSpec {
            wd_leases_dir: 1,
            wd_leases_file: 3,
            wd_etc_dir: 2,
            leases_name: "dhcp.leases",
            sqm_name: "sqm-npu",
            wireless_name: "wireless",
            stopped_name: "g100s-lowlat.stopped",
        };
        let changes = classify_inotify_events(&parsed, &spec);
        assert!(changes.leases_changed);
        assert!(changes.rearm_leases);
        assert!(changes.sqm_changed);
        assert!(!changes.wireless_changed);
        assert!(!changes.stopped_created);

        // Queue overflow refreshes all config/lease state and rearms direct watch.
        let mut qbuf = Vec::new();
        push_ino(&mut qbuf, -1, IN_Q_OVERFLOW, b"");
        let qchanges = classify_inotify_events(&parse_inotify_buffer(&qbuf), &spec);
        assert!(qchanges.sqm_changed && qchanges.leases_changed && qchanges.wireless_changed && qchanges.rearm_leases);
    }

    #[test]
    fn adaptive_poll_timeout_and_status_json_library_export() {
        let mut fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        // Steady-state idle Auto with Netlink active: 5000ms (MLO) / 30000ms (no MLO).
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, true, true),
            POLL_TIMEOUT_IDLE_MLO_MS
        );
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, false, true),
            POLL_TIMEOUT_IDLE_NO_MLO_MS
        );
        // Active enter hysteresis (Throughput + flows>0) -> 1000ms.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 1, 0, 0, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        // After entering Gaming with active flow -> steady state (30000ms no MLO).
        assert_eq!(fsm.step(AqlMode::Auto, 1, 2), (AqlProfile::Gaming, true));
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 1, 0, 0, false, true),
            POLL_TIMEOUT_IDLE_NO_MLO_MS
        );
        // Active exit hysteresis (Gaming + flows==0) -> 1000ms.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        // fw4 / repin countdowns -> 1000ms.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Throughput, 0, 3, 0, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Throughput, 0, 0, 2, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        // Fallback without Netlink in Auto: 4000ms in steady state, 1000ms while transitioning.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, false, false),
            POLL_TIMEOUT_ACTIVE_MS
        );
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 1, 0, 0, false, false),
            POLL_TIMEOUT_FALLBACK_MS
        );
        let idle_fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        assert_eq!(
            compute_poll_timeout_ms(&idle_fsm, AqlMode::Auto, 0, 0, 0, false, false),
            POLL_TIMEOUT_FALLBACK_MS
        );

        // Library API `status_json_for` (zero-fork): handles missing file, stale dead PID, and valid running=false JSON.
        let tmp = env::temp_dir().join(format!("zte_lowlat_status_api_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let sqm_uci = tmp.join("sqm-npu");
        fs::write(&sqm_uci, "config wan 'wan'\n\toption aql_mode 'gaming'\n").unwrap();
        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("g100s-lowlat.stopped"),
            aql_root: tmp.join("aql"),
            proc_root: tmp.join("proc"),
            pci_root: tmp.join("pci"),
            sqm_uci_path: sqm_uci,
            firewall_uci_path: tmp.join("firewall"),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };

        // 1. Missing state JSON synthesizes valid JSON from UCI.
        let s1 = status_json_for(&paths);
        assert!(s1.contains("\"ok\":true"));
        assert!(s1.contains("\"aql_mode\":\"gaming\""));
        assert!(s1.contains("\"aql_effective\":\"gaming\""));
        assert!(s1.contains("\"running\":false"));

        // 2. Stale state JSON claiming running:true with dead PID is auto-corrected to running:false.
        fs::write(&paths.pid_path, "9999999\n").unwrap();
        fs::write(
            &paths.state_path,
            "{\"ok\":true,\"running\":true,\"aql_mode\":\"auto\",\"aql_effective\":\"gaming\"}\n",
        )
        .unwrap();
        let s2 = status_json_for(&paths);
        assert!(s2.contains("\"running\":false"));
        assert!(s2.contains("\"aql_mode\":\"gaming\""));

        // 3. Valid running:false state JSON is returned verbatim.
        let verbatim = "{\"ok\":true,\"error\":\"\",\"running\":false,\"aql_mode\":\"auto\",\"aql_effective\":\"throughput\",\"active_game_flows\":0}";
        fs::write(&paths.state_path, format!("{verbatim}\n")).unwrap();
        assert_eq!(status_json_for(&paths), verbatim);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cold_boot_fw4_debounce_and_mld_bridge_master_wait() {
        let tmp = env::temp_dir().join(format!("zte_lowlat_mld_fw4_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let fw_uci = tmp.join("firewall");
        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("g100s-lowlat.stopped"),
            aql_root: tmp.join("aql"),
            proc_root: tmp.join("proc"),
            pci_root: tmp.join("pci"),
            sqm_uci_path: tmp.join("sqm-npu"),
            firewall_uci_path: fw_uci.clone(),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };

        // Flow offloading missing / disabled -> no spurious startup fw4 debounce.
        assert_eq!(initial_fw4_debounce_sec(&paths), 0);
        fs::write(&fw_uci, "config defaults\n\toption flow_offloading '0'\n").unwrap();
        assert_eq!(initial_fw4_debounce_sec(&paths), 0);

        // Flow offloading enabled -> startup arms one debounced fw4 reload to catch cold-boot MLD.
        fs::write(
            &fw_uci,
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
        )
        .unwrap();
        assert_eq!(initial_fw4_debounce_sec(&paths), FW4_DEBOUNCE_SEC);

        // Bridge readiness detection & supervisor retry cap for `zte-mld0` and `INTERFACE`.
        let net_root = tmp.join("sys_net");
        fs::create_dir_all(net_root.join("zte-mld0")).unwrap();
        assert!(wifi_netdevs_pending_bridge(&net_root, Some("zte-mld0")));
        assert!(wifi_netdevs_pending_bridge(&net_root, None));
        assert!(!wait_for_wifi_bridge_master(&net_root, Some("zte-mld0"), 0));
        // Supervisor defers up to FW4_BRIDGE_RETRY_MAX (3 x 2s), then reloads and resets counter.
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 0), (false, FW4_BRIDGE_RETRY_SEC, 1));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 1), (false, FW4_BRIDGE_RETRY_SEC, 2));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 2), (false, FW4_BRIDGE_RETRY_SEC, 3));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 3), (true, 0, 0));

        // Once enslaved into br-lan (`master` exists), wait & supervisor expiry fire immediately.
        fs::create_dir_all(net_root.join("zte-mld0/master")).unwrap();
        assert!(!wifi_netdevs_pending_bridge(&net_root, Some("zte-mld0")));
        assert!(wait_for_wifi_bridge_master(&net_root, Some("zte-mld0"), 0));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 0), (true, 0, 0));

        // Unbridged target `INTERFACE` (e.g. phy0.1-ap0) is also detected until bridged.
        fs::create_dir_all(net_root.join("phy0.1-ap0")).unwrap();
        assert!(wifi_netdevs_pending_bridge(&net_root, Some("phy0.1-ap0")));
        assert!(!wifi_netdevs_pending_bridge(&net_root, None));
        fs::create_dir_all(net_root.join("phy0.1-ap0/master")).unwrap();
        assert!(!wifi_netdevs_pending_bridge(&net_root, Some("phy0.1-ap0")));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn notify_wifi_add_daemon_alive_skips_apply_once_and_cold_boot_coalesces_storm() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering as AOrd},
            Arc, Barrier,
        };

        let tmp = env::temp_dir().join(format!("zte_lowlat_notify_coalesce_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("sys_net/zte-mld0/master")).unwrap();
        let pending = tmp.join("var/run/ferro-wifi-fw4.pending");
        let lock = tmp.join("var/lock/ferro-wifi-fw4.lock");
        let net_root = tmp.join("sys_net");

        // 1. Daemon alive: SIGUSR1 succeeds -> returns immediately with 0 apply_once & 0 fw4 reloads!
        let sig_hits = AtomicUsize::new(0);
        let fw4_hits = AtomicUsize::new(0);
        let apply_hits = AtomicUsize::new(0);
        let rc = run_notify_wifi_add_coalesced(
            &pending,
            &lock,
            &net_root,
            Some("zte-mld0"),
            50,
            50,
            false,
            false,
            true,
            || {
                sig_hits.fetch_add(1, AOrd::SeqCst);
                true
            },
            || {
                fw4_hits.fetch_add(1, AOrd::SeqCst);
            },
            || {
                apply_hits.fetch_add(1, AOrd::SeqCst);
            },
        );
        assert_eq!(rc, 0);
        assert_eq!(sig_hits.load(AOrd::SeqCst), 1);
        assert_eq!(fw4_hits.load(AOrd::SeqCst), 0);
        assert_eq!(apply_hits.load(AOrd::SeqCst), 0);

        // 2. Cold boot / daemon absent: 6 concurrent VAP add calls collapse into 1 fw4 reload + 1 apply!
        let barrier = Arc::new(Barrier::new(6));
        let cold_fw4 = Arc::new(AtomicUsize::new(0));
        let cold_apply = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let b = Arc::clone(&barrier);
            let p = pending.clone();
            let l = lock.clone();
            let nr = net_root.clone();
            let f = Arc::clone(&cold_fw4);
            let a = Arc::clone(&cold_apply);
            handles.push(std::thread::spawn(move || {
                b.wait();
                run_notify_wifi_add_coalesced(
                    &p,
                    &l,
                    &nr,
                    Some("zte-mld0"),
                    120,
                    50,
                    false,
                    false,
                    true,
                    || false,
                    || {
                        f.fetch_add(1, AOrd::SeqCst);
                    },
                    || {
                        a.fetch_add(1, AOrd::SeqCst);
                    },
                )
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), 0);
        }
        assert_eq!(
            cold_fw4.load(AOrd::SeqCst),
            1,
            "6 parallel cold-boot VAP adds must coalesce into exactly 1 fw4 reload"
        );
        assert_eq!(cold_apply.load(AOrd::SeqCst), 1);
        assert!(!pending.exists());

        // 3. Late VAP event touching pending DURING fw4 reload triggers one follow-up pass (zero lost wakeup!).
        let late_fw4 = AtomicUsize::new(0);
        let p_for_cb = pending.clone();
        let rc_late = run_notify_wifi_add_coalesced(
            &pending,
            &lock,
            &net_root,
            Some("zte-mld0"),
            20,
            50,
            true,
            false,
            true,
            || false,
            || {
                let n = late_fw4.fetch_add(1, AOrd::SeqCst);
                if n == 0 {
                    let _ = fs::write(&p_for_cb, b"1\n");
                }
            },
            || {},
        );
        assert_eq!(rc_late, 0);
        assert_eq!(late_fw4.load(AOrd::SeqCst), 2);
        assert!(!pending.exists());

        // 4. Detached hotplug frontend: spawns once when free, skips duplicate spawn while
        //    worker holds FERRO_WIFI_FW4_LOCK (so serial procd hotplug-call never stalls 2s*N!).
        let spawn_cnt = AtomicUsize::new(0);
        assert!(try_dispatch_notify_wifi_add_bg(&pending, &lock, || {
            spawn_cnt.fetch_add(1, AOrd::SeqCst);
            Ok(())
        }));
        assert_eq!(spawn_cnt.load(AOrd::SeqCst), 1);
        assert!(pending.exists());

        let active_worker_lock = ferro_common::flock::FileLock::lock(&lock).unwrap();
        let _ = fs::remove_file(&pending);
        for _ in 0..5 {
            assert!(try_dispatch_notify_wifi_add_bg(&pending, &lock, || {
                spawn_cnt.fetch_add(1, AOrd::SeqCst);
                Ok(())
            }));
        }
        assert_eq!(
            spawn_cnt.load(AOrd::SeqCst),
            1,
            "serial VAP arrivals while worker holds lock must touch pending and spawn 0 extra workers"
        );
        assert!(pending.exists());
        drop(active_worker_lock);

        // 5. Unbridged client STA (`phy0-sta0`) MUST NOT trigger a 2.5s bridge-master stall!
        fs::create_dir_all(net_root.join("phy0-sta0")).unwrap();
        assert!(!wifi_netdevs_pending_bridge(&net_root, Some("phy0-sta0")));
        assert!(wait_for_wifi_bridge_master(&net_root, Some("phy0-sta0"), 0));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stun_probes_never_enter_gaming_and_dnsmasq_nice_recovered_without_cpu_pinning() {
        use std::cell::RefCell;
        use zte_sys::libc_ffi::cpu_set_t;

        // 1. STUN / WebRTC probe ports (3478..=3481, 5349, 19302..=19309) and <40-pkt flows
        //    MUST NEVER count as active game flows even with Q0 mark or VIP source IP!
        let ct_probes_and_game = "\
ipv4     2 udp      17 175 src=192.168.10.50 dst=74.125.250.129 sport=51001 dport=3478 packets=200 bytes=9600 src=74.125.250.129 dst=192.168.10.50 sport=3478 dport=51001 packets=200 bytes=9600 [ASSURED] mark=0x53004d00 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=74.125.250.129 sport=51002 dport=5349 packets=200 bytes=9600 src=74.125.250.129 dst=192.168.10.50 sport=5349 dport=51002 packets=200 bytes=9600 [ASSURED] mark=0x53004d00 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=74.125.250.129 sport=51003 dport=19302 packets=200 bytes=9600 src=74.125.250.129 dst=192.168.10.50 sport=19302 dport=51003 packets=200 bytes=9600 [ASSURED] mark=0x53004d00 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=101.32.10.20 sport=53010 dport=10012 packets=2 bytes=96 src=101.32.10.20 dst=192.168.10.50 sport=10012 dport=53010 packets=2 bytes=96 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=101.32.10.20 sport=53011 dport=10012 packets=80 bytes=6400 src=101.32.10.20 dst=192.168.10.50 sport=10012 dport=53011 packets=12 bytes=960 [ASSURED] mark=0x530038d9 use=2\n";
        let vip_vec = vec!["192.168.10.50".to_string()];
        assert_eq!(count_active_game_udp_flows(ct_probes_and_game, &vip_vec), 0);

        // Counterless CTNETLINK UPDATE enters candidates (active=0), ages out on 2-pkt probe,
        // and promotes to active=1 only once /proc/net/nf_conntrack confirms >=40/40 packets.
        let mut tracker = GameFlowTracker::default();
        let vip_set = vip_ip_set(&vip_vec);
        let probe_msg = build_ctnetlink_msg_with_counters(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((
                FlowIp::V4([192, 168, 10, 50]),
                FlowIp::V4([101, 32, 10, 20]),
                IPPROTO_UDP_U8,
                53010,
                10012,
            )),
            Some(IPS_SEEN_REPLY | 0x08),
            Some(0x5300_38d9),
            Some(77),
            None,
        );
        for ev in parse_ctnetlink_datagram(&probe_msg).events {
            assert!(!tracker.apply_event(ev, &vip_set));
        }
        assert_eq!(tracker.active_count(), 0);
        assert!(tracker.has_pending_candidates());
        for _ in 0..CANDIDATE_MAX_PROBES {
            assert!(!tracker.verify_candidates_from_proc_conntrack(ct_probes_and_game, &vip_set));
            assert_eq!(tracker.active_count(), 0);
        }
        assert!(!tracker.has_pending_candidates());

        // Real sustained bidirectional game flow (>=40/40) promotes cleanly.
        for ev in parse_ctnetlink_datagram(&probe_msg).events {
            tracker.apply_event(ev, &vip_set);
        }
        let ct_sustained = "\
ipv4     2 udp      17 175 src=192.168.10.50 dst=101.32.10.20 sport=53010 dport=10012 packets=55 bytes=4400 src=101.32.10.20 dst=192.168.10.50 sport=10012 dport=53010 packets=48 bytes=3840 [ASSURED] mark=0x530038d9 use=2\n";
        assert!(tracker.verify_candidates_from_proc_conntrack(ct_sustained, &vip_set));
        assert_eq!(tracker.active_count(), 1);
        assert!(!tracker.has_pending_candidates());

        // 2. CONTROL_PLANE_COMMS excludes dnsmasq; apply_isolation recovers dnsmasq nice +5 -> 0
        //    (preserving negative/zero nice) and pins all threads/IRQs symmetrically (0x3).
        assert!(!CONTROL_PLANE_COMMS.split(',').any(|c| c == "dnsmasq"));

        #[derive(Default)]
        struct TestProcOps {
            aff: RefCell<Vec<(pid_t, cpu_set_t)>>,
            prio: RefCell<Vec<(pid_t, i32)>>,
        }
        impl ProcessControl for TestProcOps {
            fn num_cpus_online(&self) -> i32 {
                2
            }
            fn self_pid(&self) -> pid_t {
                99999
            }
            fn set_affinity(&self, tid: pid_t, mask: &cpu_set_t) -> Result<(), i32> {
                self.aff.borrow_mut().push((tid, *mask));
                Ok(())
            }
            fn set_priority(&self, tid: pid_t, nice: i32) -> Result<(), i32> {
                self.prio.borrow_mut().push((tid, nice));
                Ok(())
            }
        }

        let tmp = env::temp_dir().join(format!("zte_lowlat_sym_dns_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let proc_root = tmp.join("proc");
        let pci_root = tmp.join("pci");
        fs::create_dir_all(proc_root.join("400/task/400")).unwrap();
        fs::write(proc_root.join("400/comm"), "dnsmasq\n").unwrap();
        fs::write(proc_root.join("400/cmdline"), b"/usr/sbin/dnsmasq\0").unwrap();
        let stat_nice5 = "400 (dnsmasq) S 1 400 400 0 -1 4194304 10 0 0 0 1 1 0 0 25 5 1 0 100\n";
        fs::write(proc_root.join("400/stat"), stat_nice5).unwrap();
        fs::write(proc_root.join("400/task/400/stat"), stat_nice5).unwrap();

        fs::create_dir_all(proc_root.join("401/task/401")).unwrap();
        fs::write(proc_root.join("401/comm"), "dnsmasq\n").unwrap();
        fs::write(proc_root.join("401/cmdline"), b"/usr/sbin/dnsmasq\0").unwrap();
        let stat_nicem2 = "401 (dnsmasq) S 1 401 401 0 -1 4194304 10 0 0 0 1 1 0 0 18 -2 1 0 100\n";
        fs::write(proc_root.join("401/stat"), stat_nicem2).unwrap();
        fs::write(proc_root.join("401/task/401/stat"), stat_nicem2).unwrap();

        fs::create_dir_all(proc_root.join("irq/38")).unwrap();
        fs::write(proc_root.join("irq/38/smp_affinity"), "2\n").unwrap();
        fs::create_dir_all(pci_root.join("0000:01:00.0/msi_irqs")).unwrap();
        fs::write(pci_root.join("0000:01:00.0/vendor"), "0x14c3\n").unwrap();
        fs::write(pci_root.join("0000:01:00.0/msi_irqs/38"), "").unwrap();

        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("stopped"),
            aql_root: tmp.join("aql"),
            proc_root: proc_root.clone(),
            pci_root,
            sqm_uci_path: tmp.join("sqm-npu"),
            firewall_uci_path: tmp.join("firewall"),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };
        let ops = TestProcOps::default();
        assert_eq!(apply_isolation(&paths, &ops), (false, false));
        assert_eq!(fs::read_to_string(proc_root.join("irq/38/smp_affinity")).unwrap(), "3");
        // PID 400 (nice +5) recovered to 0; PID 401 (nice -2) NOT touched by set_priority!
        let prios = ops.prio.borrow();
        assert!(prios.contains(&(400, 0)), "expected (400, 0) in {prios:?}");
        assert!(!prios.iter().any(|&(tid, _)| tid == 401), "must not demote nice -2: {prios:?}");
        // Both dnsmasq PIDs unpinned to CPU 0+1.
        let affs = ops.aff.borrow();
        for tid in [400, 401] {
            let mask = affs.iter().find(|&&(t, _)| t == tid).map(|&(_, m)| m).unwrap();
            assert!(mask.is_set(0) && mask.is_set(1));
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
