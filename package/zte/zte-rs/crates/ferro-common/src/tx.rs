// SPDX-License-Identifier: GPL-2.0-only
//! Shared zero-dependency multi-domain configuration transaction manifest, monotonic
//! watchdog runtime, PID-reuse verification, and fail-closed rollback engine.
//!
//! Shared directly between `ferro-apid` (manual rollback / commit) and `ferro-ops tx-watchdog`
//! (detached auto-rollback process) so both paths execute 100% identical Rust code with zero
//! `/bin/sh -c` invocations.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::raw::{c_int, c_long};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::atomic_io;
use crate::flock::FileLock;
use crate::json::JsonValue;
use crate::locks::FERRO_NET_TX_LOCK;
use crate::sha256::{is_valid_sha256_hex, sha256_hex, sha256_hex_eq};
use crate::uci::UciPackage;

/// Canonical transaction directory under sysroot (`0700`, files `0600`).
pub const TX_DIR_REL: &str = "/tmp/ferro-net-tx";
pub const TX_MANIFEST_FILE: &str = "manifest.json";
pub const TX_LAST_OUTCOME_FILE: &str = "last_outcome.json";
pub const TX_BACKUPS_DIR: &str = "backups";
pub const TX_MANIFEST_VERSION: u64 = 2;
pub const DEFAULT_TX_TIMEOUT_SECS: u64 = 90;
pub const DEFAULT_MIN_CONFIRM_MS: u64 = 2_000;
pub const LAST_OUTCOME_TTL_MS: u64 = 60_000;
/// Shared monotonic generation counter watched by `ferro-apid`'s 1 Hz reconcile loop
/// (`mwan_isp`, `ikuai_ctrl`, `gateway_opt`, and `app_store`).
pub const RECONCILE_GEN_PATH: &str = "/run/ferro/reconcile-apps.gen";
pub const RECONCILE_GEN_LOCK_PATH: &str = "/run/ferro/.reconcile-apps.gen.lock";

const CLOCK_REALTIME: c_int = 0;
const CLOCK_MONOTONIC: c_int = if cfg!(target_os = "macos") { 6 } else { 1 };
const SIGINT_NUM: c_int = 2;
const SIGTERM_NUM: c_int = 15;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const O_NONBLOCK: c_int = if cfg!(target_os = "macos") { 4 } else { 0o4000 };

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}

extern "C" {
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn setsid() -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
}

/// Monotonic milliseconds (`CLOCK_MONOTONIC`) — completely immune to RTC-less NTP wall-clock steps.
pub fn monotonic_ms() -> u64 {
    let mut ts = Timespec::default();
    unsafe {
        let _ = clock_gettime(CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1_000)
        .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000)
}

/// Wall-clock Unix seconds (`CLOCK_REALTIME`) — ONLY for informational display fields,
/// NEVER for transaction expiry or `min_confirm` enforcement.
pub fn realtime_sec() -> u64 {
    let mut ts = Timespec::default();
    unsafe {
        let _ = clock_gettime(CLOCK_REALTIME, &mut ts);
    }
    ts.tv_sec.max(0) as u64
}

/// Resolve an absolute path under an optional alternate sysroot.
pub fn resolve_sysroot_path(sysroot: Option<&Path>, abs_path: &str) -> PathBuf {
    match sysroot {
        Some(root) if !root.as_os_str().is_empty() && root != Path::new("/") => {
            root.join(abs_path.trim_start_matches('/'))
        }
        _ => PathBuf::from(abs_path),
    }
}

/// Resolve a target path stored in a manifest (supports both logical `/etc/config/...` paths
/// and paths already rooted under `sysroot`).
pub fn resolve_target_path(sysroot: Option<&Path>, target_path: &str) -> PathBuf {
    let p = Path::new(target_path);
    match sysroot {
        Some(root) if !root.as_os_str().is_empty() && root != Path::new("/") => {
            if p.starts_with(root) {
                p.to_path_buf()
            } else {
                root.join(target_path.trim_start_matches('/'))
            }
        }
        _ => p.to_path_buf(),
    }
}

/// Canonical transaction directory `<sysroot>/tmp/ferro-net-tx`.
pub fn tx_dir_path(sysroot: Option<&Path>) -> PathBuf {
    resolve_sysroot_path(sysroot, TX_DIR_REL)
}

/// Canonical transaction lock path `<sysroot>/tmp/ferro-net-tx.lock`.
pub fn tx_lock_path(sysroot: Option<&Path>) -> PathBuf {
    resolve_sysroot_path(sysroot, FERRO_NET_TX_LOCK)
}

/// Ensure `tx_dir` exists and enforce Unix mode `0o700` even if pre-existing.
pub fn ensure_tx_dir_0700(tx_dir: &Path) -> Result<(), String> {
    atomic_io::ensure_dir(tx_dir, 0o700)
        .map_err(|e| format!("failed ensuring tx dir {} (0700): {e}", tx_dir.display()))
}

/// Resolve effective transaction timeout in milliseconds, honoring `FERRO_TX_TIMEOUT_MS` /
/// `FERRO_TX_TIMEOUT_SECS` strictly in sysroot or test environments.
pub fn resolve_tx_timeout_ms(sysroot: Option<&Path>, requested_secs: Option<u64>) -> u64 {
    if sysroot.is_some() || cfg!(test) {
        if let Ok(raw) = std::env::var("FERRO_TX_TIMEOUT_MS") {
            if let Ok(ms) = raw.trim().parse::<u64>() {
                if ms > 0 {
                    return ms;
                }
            }
        }
        if let Ok(raw) = std::env::var("FERRO_TX_TIMEOUT_SECS") {
            if let Ok(secs) = raw.trim().parse::<u64>() {
                if secs > 0 {
                    return secs.saturating_mul(1_000);
                }
            }
        }
    }
    requested_secs
        .unwrap_or(DEFAULT_TX_TIMEOUT_SECS)
        .max(1)
        .saturating_mul(1_000)
}

/// Resolve effective hook-log override path (explicit argument, or `FERRO_TX_HOOK_LOG`
/// in sysroot/test mode).
pub fn resolve_hook_log(sysroot: Option<&Path>, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if sysroot.is_some() || cfg!(test) {
        if let Ok(raw) = std::env::var("FERRO_TX_HOOK_LOG") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    None
}

/// True ONLY when executing on live OpenWrt router hardware (`sysroot.is_none()`, Linux,
/// `/etc/openwrt_release` present, not under unit tests).
pub fn is_live_openwrt_root(sysroot: Option<&Path>) -> bool {
    !cfg!(test)
        && cfg!(target_os = "linux")
        && sysroot.is_none()
        && Path::new("/etc/openwrt_release").exists()
        && Path::new("/etc/config").is_dir()
}

// ---------------------------------------------------------------------------
// Process identity & PID-reuse protection
// ---------------------------------------------------------------------------

/// Parse Linux `/proc/<pid>/stat` field 22 (`starttime` in clock ticks).
/// Handles process names (`comm`) containing spaces or nested parentheses by locating
/// the LAST `')'`.
pub fn parse_proc_stat_start_ticks(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?.trim_start();
    let mut fields = rest.split_ascii_whitespace();
    // Field 3 (state) is index 0 after ')'; field 22 (starttime) is index 19.
    let state = fields.next()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    let start_str = fields.nth(18)?;
    let ticks = start_str.parse::<u64>().ok()?;
    (ticks > 0).then_some(ticks)
}

/// Read process start ticks from a given `/proc` root (Linux live + host unit tests).
pub fn read_proc_start_ticks_in(proc_root: &Path, pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let stat = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    parse_proc_stat_start_ticks(&stat)
}

/// Read the OS-specific process start-time token for `pid` to defeat PID-reuse kills.
/// - Linux: `/proc/<pid>/stat` field 22 (`starttime` in jiffies, zero-fork O(1)).
/// - macOS (host tests): FNV-1a 64-bit hash over `ps -p <pid> -o state=,ppid=,lstart=,comm=`
///   (excluding zombies).
pub fn read_proc_start_ticks(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        read_proc_start_ticks_in(Path::new("/proc"), pid)
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "state=,ppid=,lstart=,comm="])
            .env_remove("LD_PRELOAD")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let line = String::from_utf8_lossy(&out.stdout);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(first) = trimmed.split_ascii_whitespace().next() {
            if first.starts_with('Z') || first.starts_with('X') {
                return None;
            }
        }
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in trimmed.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Some(h | 1)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Verify that `pid` is currently alive with the exact recorded `expected_start_ticks`,
/// and send `SIGTERM` ONLY if it matches. Returns `true` iff `SIGTERM` was delivered.
pub fn kill_verified_pid(pid: u32, expected_start_ticks: u64) -> bool {
    if pid <= 1 || pid == std::process::id() || expected_start_ticks == 0 {
        return false;
    }
    let Some(actual) = read_proc_start_ticks(pid) else {
        return false;
    };
    if actual != expected_start_ticks {
        return false;
    }
    unsafe { kill(pid as c_int, SIGTERM_NUM) == 0 }
}

// ---------------------------------------------------------------------------
// Strictly allowlisted reload hooks & manifest schema
// ---------------------------------------------------------------------------

/// Strictly allowlisted rollback/reload hooks (ZERO arbitrary shell command strings).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReloadHook {
    Network,
    Firewall,
    Wireless,
    Roaming,
    DhcpDns,
    Pon,
    Mwan,
    IpsecGw,
    Proxy(String),
    Dropbear,
    UhttpdHttps,
    Portal,
    Zmesh,
}

impl ReloadHook {
    /// Construct a validated `ReloadHook::Proxy(app)` (only `mihomo`, `sing-box`, `xray-core`).
    pub fn proxy(app: &str) -> Result<Self, String> {
        match app {
            "mihomo" | "sing-box" | "xray-core" => Ok(Self::Proxy(app.to_string())),
            other => Err(format!(
                "disallowed proxy reload hook app '{other}' (expected mihomo|sing-box|xray-core)"
            )),
        }
    }

    /// Parse a canonical wire token from `manifest.json`, rejecting any unknown/arbitrary hook.
    pub fn parse(token: &str) -> Result<Self, String> {
        match token.trim() {
            "network" => Ok(Self::Network),
            "firewall" => Ok(Self::Firewall),
            "wireless" => Ok(Self::Wireless),
            "roaming" => Ok(Self::Roaming),
            "dhcp_dns" => Ok(Self::DhcpDns),
            "pon" => Ok(Self::Pon),
            "mwan" => Ok(Self::Mwan),
            "ipsec_gw" => Ok(Self::IpsecGw),
            "dropbear" => Ok(Self::Dropbear),
            "uhttpd_https" => Ok(Self::UhttpdHttps),
            "portal" => Ok(Self::Portal),
            "zmesh" => Ok(Self::Zmesh),
            other => {
                if let Some(app) = other.strip_prefix("proxy:") {
                    Self::proxy(app)
                } else {
                    Err(format!("disallowed reload hook '{other}'"))
                }
            }
        }
    }

    /// Canonical wire/log token for this hook.
    pub fn as_token(&self) -> String {
        match self {
            Self::Network => "network".to_string(),
            Self::Firewall => "firewall".to_string(),
            Self::Wireless => "wireless".to_string(),
            Self::Roaming => "roaming".to_string(),
            Self::DhcpDns => "dhcp_dns".to_string(),
            Self::Pon => "pon".to_string(),
            Self::Mwan => "mwan".to_string(),
            Self::IpsecGw => "ipsec_gw".to_string(),
            Self::Proxy(app) => format!("proxy:{app}"),
            Self::Dropbear => "dropbear".to_string(),
            Self::UhttpdHttps => "uhttpd_https".to_string(),
            Self::Portal => "portal".to_string(),
            Self::Zmesh => "zmesh".to_string(),
        }
    }

    fn sort_key(&self) -> (u8, &str) {
        match self {
            Self::Network => (10, ""),
            Self::Pon => (15, ""),
            Self::Wireless => (20, ""),
            Self::Zmesh => (25, ""),
            Self::Roaming => (30, ""),
            Self::DhcpDns => (40, ""),
            Self::Firewall => (50, ""),
            Self::Mwan => (60, ""),
            Self::IpsecGw => (70, ""),
            Self::Proxy(app) => (80, app.as_str()),
            Self::Portal => (85, ""),
            Self::Dropbear => (90, ""),
            // UhttpdHttps executes last because it may reload `ferro-apid` itself.
            Self::UhttpdHttps => (95, ""),
        }
    }
}

/// Return hooks sorted in deterministic execution order with duplicates removed.
pub fn dedup_and_order_hooks(hooks: &[ReloadHook]) -> Vec<ReloadHook> {
    let mut out = hooks.to_vec();
    out.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    out.dedup();
    out
}

/// Single backed-up file entry recorded inside `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxBackupEntry {
    pub backup_name: String,
    pub target_path: String,
    pub existed: bool,
    pub mode: u32,
    pub sha256: String,
    pub uci_pkg: Option<String>,
}

impl TxBackupEntry {
    fn to_json(&self) -> JsonValue {
        let mut pairs = vec![
            (
                "backup_name".to_string(),
                JsonValue::Str(self.backup_name.clone()),
            ),
            (
                "target_path".to_string(),
                JsonValue::Str(self.target_path.clone()),
            ),
            ("existed".to_string(), JsonValue::Bool(self.existed)),
            ("mode".to_string(), JsonValue::Uint((self.mode & 0o777) as u64)),
            ("sha256".to_string(), JsonValue::Str(self.sha256.clone())),
        ];
        pairs.push((
            "uci_pkg".to_string(),
            match &self.uci_pkg {
                Some(pkg) => JsonValue::Str(pkg.clone()),
                None => JsonValue::Null,
            },
        ));
        JsonValue::Object(pairs)
    }

    fn from_json(v: &JsonValue) -> Result<Self, String> {
        let backup_name = v
            .get_str("backup_name")
            .ok_or_else(|| "file entry missing string 'backup_name'".to_string())?
            .to_string();
        let target_path = v
            .get_str("target_path")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "file entry missing non-empty 'target_path'".to_string())?
            .to_string();
        let existed = v
            .get_bool("existed")
            .ok_or_else(|| "file entry missing boolean 'existed'".to_string())?;
        let mode = v
            .get_u64("mode")
            .ok_or_else(|| "file entry missing integer 'mode'".to_string())?
            as u32
            & 0o777;
        let sha256 = v
            .get_str("sha256")
            .ok_or_else(|| "file entry missing string 'sha256'".to_string())?
            .to_string();
        let uci_pkg = match v.get("uci_pkg") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Str(s)) if !s.is_empty() => Some(s.clone()),
            Some(JsonValue::Str(_)) => None,
            Some(_) => return Err("file entry 'uci_pkg' must be string or null".to_string()),
        };

        if existed {
            if !is_safe_backup_name(&backup_name) {
                return Err(format!("unsafe backup_name '{backup_name}'"));
            }
            if !is_valid_sha256_hex(&sha256) {
                return Err(format!("invalid sha256 for '{target_path}'"));
            }
        }

        Ok(Self {
            backup_name,
            target_path,
            existed,
            mode: if mode == 0 && existed { 0o600 } else { mode },
            sha256,
            uci_pkg,
        })
    }
}

/// Sysfs parameter baseline recorded inside `manifest.json` (e.g., `l2br_*`, `sfp_combo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysfsBaseline {
    pub path: String,
    pub value: String,
}

impl SysfsBaseline {
    pub fn new(path: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            value: value.into(),
        }
    }

    fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("path".to_string(), JsonValue::Str(self.path.clone())),
            ("value".to_string(), JsonValue::Str(self.value.clone())),
        ])
    }

    fn from_json(v: &JsonValue) -> Result<Self, String> {
        let path = v
            .get_str("path")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "sysfs_baseline missing non-empty 'path'".to_string())?
            .to_string();
        let value = v
            .get_str("value")
            .ok_or_else(|| "sysfs_baseline missing string 'value'".to_string())?
            .to_string();
        Ok(Self { path, value })
    }
}

/// Version 2 transaction manifest stored atomically at `<tx_dir>/manifest.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxManifest {
    pub version: u64,
    pub tx_id: String,
    pub tx_kind: String,
    pub domains: Vec<String>,
    pub redirect_url: Option<String>,
    pub created_mono_ms: u64,
    pub deadline_mono_ms: u64,
    pub min_confirm_mono_ms: u64,
    pub timeout_secs: u64,
    pub files: Vec<TxBackupEntry>,
    pub sysfs_baselines: Vec<SysfsBaseline>,
    pub reload_hooks: Vec<ReloadHook>,
    pub watchdog_pid: u32,
    pub watchdog_start_ticks: u64,
}

impl TxManifest {
    pub fn to_json_value(&self) -> JsonValue {
        let domains = self
            .domains
            .iter()
            .map(|d| JsonValue::Str(d.clone()))
            .collect();
        let files = self.files.iter().map(TxBackupEntry::to_json).collect();
        let sysfs = self
            .sysfs_baselines
            .iter()
            .map(SysfsBaseline::to_json)
            .collect();
        let hooks = self
            .reload_hooks
            .iter()
            .map(|h| JsonValue::Str(h.as_token()))
            .collect();
        JsonValue::Object(vec![
            ("version".to_string(), JsonValue::Uint(self.version)),
            ("tx_id".to_string(), JsonValue::Str(self.tx_id.clone())),
            ("tx_kind".to_string(), JsonValue::Str(self.tx_kind.clone())),
            ("domains".to_string(), JsonValue::Array(domains)),
            (
                "redirect_url".to_string(),
                match &self.redirect_url {
                    Some(u) => JsonValue::Str(u.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "created_mono_ms".to_string(),
                JsonValue::Uint(self.created_mono_ms),
            ),
            (
                "deadline_mono_ms".to_string(),
                JsonValue::Uint(self.deadline_mono_ms),
            ),
            (
                "min_confirm_mono_ms".to_string(),
                JsonValue::Uint(self.min_confirm_mono_ms),
            ),
            (
                "timeout_secs".to_string(),
                JsonValue::Uint(self.timeout_secs),
            ),
            ("files".to_string(), JsonValue::Array(files)),
            ("sysfs_baselines".to_string(), JsonValue::Array(sysfs)),
            ("reload_hooks".to_string(), JsonValue::Array(hooks)),
            (
                "watchdog_pid".to_string(),
                JsonValue::Uint(self.watchdog_pid as u64),
            ),
            (
                "watchdog_start_ticks".to_string(),
                JsonValue::Uint(self.watchdog_start_ticks),
            ),
        ])
    }

    pub fn to_json_string(&self) -> String {
        let mut s = self.to_json_value().to_json_pretty();
        s.push('\n');
        s
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let v = JsonValue::parse(raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
        let version = v
            .get_u64("version")
            .ok_or_else(|| "manifest missing 'version'".to_string())?;
        if version != TX_MANIFEST_VERSION {
            return Err(format!("unsupported manifest version {version}"));
        }
        let tx_id = v
            .get_str("tx_id")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "manifest missing non-empty 'tx_id'".to_string())?
            .to_string();
        let tx_kind = v
            .get_str("tx_kind")
            .filter(|s| !s.is_empty())
            .unwrap_or("net_tx")
            .to_string();

        let domains = v
            .get_array("domains")
            .ok_or_else(|| "manifest missing array 'domains'".to_string())?
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| "manifest 'domains' entries must be non-empty strings".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;

        let redirect_url = match v.get("redirect_url") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Str(s)) if !s.is_empty() => Some(s.clone()),
            Some(JsonValue::Str(_)) => None,
            Some(_) => return Err("manifest 'redirect_url' must be string or null".to_string()),
        };

        let created_mono_ms = v
            .get_u64("created_mono_ms")
            .ok_or_else(|| "manifest missing 'created_mono_ms'".to_string())?;
        let deadline_mono_ms = v
            .get_u64("deadline_mono_ms")
            .ok_or_else(|| "manifest missing 'deadline_mono_ms'".to_string())?;
        let min_confirm_mono_ms = v.get_u64("min_confirm_mono_ms").unwrap_or(0);
        let timeout_secs = v.get_u64("timeout_secs").unwrap_or(DEFAULT_TX_TIMEOUT_SECS);

        let files = v
            .get_array("files")
            .ok_or_else(|| "manifest missing array 'files'".to_string())?
            .iter()
            .map(TxBackupEntry::from_json)
            .collect::<Result<Vec<_>, _>>()?;

        let sysfs_baselines = match v.get("sysfs_baselines") {
            None | Some(JsonValue::Null) => Vec::new(),
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(SysfsBaseline::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err("manifest 'sysfs_baselines' must be an array".to_string()),
        };

        let reload_hooks = v
            .get_array("reload_hooks")
            .ok_or_else(|| "manifest missing array 'reload_hooks'".to_string())?
            .iter()
            .map(|item| {
                let tok = item
                    .as_str()
                    .ok_or_else(|| "manifest 'reload_hooks' entries must be strings".to_string())?;
                ReloadHook::parse(tok)
            })
            .collect::<Result<Vec<_>, _>>()?;

        let watchdog_pid = v
            .get_u64("watchdog_pid")
            .ok_or_else(|| "manifest missing 'watchdog_pid'".to_string())?
            .min(u32::MAX as u64) as u32;
        let watchdog_start_ticks = v.get_u64("watchdog_start_ticks").unwrap_or(0);

        Ok(Self {
            version,
            tx_id,
            tx_kind,
            domains,
            redirect_url,
            created_mono_ms,
            deadline_mono_ms,
            min_confirm_mono_ms,
            timeout_secs,
            files,
            sysfs_baselines,
            reload_hooks,
            watchdog_pid,
            watchdog_start_ticks,
        })
    }
}

/// Terminal / error phase persisted in `last_outcome.json` (60s monotonic TTL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxOutcomePhase {
    Confirmed,
    RolledBack,
    RollbackFailed,
    ReloadFailed,
}

impl TxOutcomePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
            Self::ReloadFailed => "reload_failed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "confirmed" => Ok(Self::Confirmed),
            "rolled_back" => Ok(Self::RolledBack),
            "rollback_failed" => Ok(Self::RollbackFailed),
            "reload_failed" => Ok(Self::ReloadFailed),
            other => Err(format!("unknown tx outcome phase '{other}'")),
        }
    }
}

/// Short-lived transaction outcome record stored at `<tx_dir>/last_outcome.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxLastOutcome {
    pub tx_id: String,
    pub phase: TxOutcomePhase,
    pub detail: String,
    pub mono_ms: u64,
    pub domains: Vec<String>,
}

impl TxLastOutcome {
    pub fn to_json_string(&self) -> String {
        let domains = self
            .domains
            .iter()
            .map(|d| JsonValue::Str(d.clone()))
            .collect();
        let obj = JsonValue::Object(vec![
            ("tx_id".to_string(), JsonValue::Str(self.tx_id.clone())),
            (
                "phase".to_string(),
                JsonValue::Str(self.phase.as_str().to_string()),
            ),
            ("detail".to_string(), JsonValue::Str(self.detail.clone())),
            ("mono_ms".to_string(), JsonValue::Uint(self.mono_ms)),
            ("domains".to_string(), JsonValue::Array(domains)),
        ]);
        let mut s = obj.to_json_pretty();
        s.push('\n');
        s
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let v = JsonValue::parse(raw).map_err(|e| format!("invalid last_outcome JSON: {e}"))?;
        let tx_id = v
            .get_str("tx_id")
            .ok_or_else(|| "last_outcome missing 'tx_id'".to_string())?
            .to_string();
        let phase_str = v
            .get_str("phase")
            .ok_or_else(|| "last_outcome missing 'phase'".to_string())?;
        let phase = TxOutcomePhase::parse(phase_str)?;
        let detail = v.get_str("detail").unwrap_or("").to_string();
        let mono_ms = v
            .get_u64("mono_ms")
            .ok_or_else(|| "last_outcome missing 'mono_ms'".to_string())?;
        let domains = v
            .get_array("domains")
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            tx_id,
            phase,
            detail,
            mono_ms,
            domains,
        })
    }
}

/// Validate that a backup filename is strictly a flat filename inside `backups/`.
pub fn is_safe_backup_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Sanitize a file basename for safe use in `<tx_dir>/backups/<idx>.<name>`.
pub fn safe_backup_filename(index: usize, target_path: &Path) -> String {
    let base = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let mut cleaned = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }
    while cleaned.starts_with('.') {
        cleaned.remove(0);
    }
    if cleaned.is_empty() {
        cleaned.push_str("file");
    }
    if cleaned.len() > 80 {
        cleaned.truncate(80);
    }
    format!("{index:02}.{cleaned}")
}

/// Read `<tx_dir>/manifest.json` if present (`Ok(None)` on `NotFound`).
pub fn read_manifest(tx_dir: &Path) -> Result<Option<TxManifest>, String> {
    let path = tx_dir.join(TX_MANIFEST_FILE);
    match fs::read_to_string(&path) {
        Ok(raw) => TxManifest::from_json_str(&raw).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Atomically write `<tx_dir>/manifest.json` with `0700` dir and `0600` file mode.
pub fn write_manifest(tx_dir: &Path, manifest: &TxManifest) -> Result<(), String> {
    ensure_tx_dir_0700(tx_dir)?;
    let path = tx_dir.join(TX_MANIFEST_FILE);
    atomic_io::write_atomic_str(&path, &manifest.to_json_string(), 0o600)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Atomically write `<tx_dir>/last_outcome.json` with `0700` dir and `0600` file mode.
pub fn write_last_outcome(tx_dir: &Path, outcome: &TxLastOutcome) -> Result<(), String> {
    ensure_tx_dir_0700(tx_dir)?;
    let path = tx_dir.join(TX_LAST_OUTCOME_FILE);
    atomic_io::write_atomic_str(&path, &outcome.to_json_string(), 0o600)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Read `<tx_dir>/last_outcome.json` if present and within `ttl_ms` monotonic TTL.
pub fn read_recent_outcome(
    tx_dir: &Path,
    now_mono_ms: u64,
    ttl_ms: u64,
) -> Option<TxLastOutcome> {
    let path = tx_dir.join(TX_LAST_OUTCOME_FILE);
    let raw = fs::read_to_string(&path).ok()?;
    let outcome = TxLastOutcome::from_json_str(&raw).ok()?;
    if now_mono_ms >= outcome.mono_ms && now_mono_ms - outcome.mono_ms <= ttl_ms {
        Some(outcome)
    } else {
        None
    }
}

/// Remove `manifest.json` and `backups/` from `tx_dir` (preserving `last_outcome.json`).
pub fn cleanup_active_manifest_and_backups(tx_dir: &Path) {
    let _ = fs::remove_file(tx_dir.join(TX_MANIFEST_FILE));
    let _ = fs::remove_dir_all(tx_dir.join(TX_BACKUPS_DIR));
    let _ = atomic_io::sync_dir(tx_dir);
}

// ---------------------------------------------------------------------------
// Fail-closed bundle restore & deterministic allowlisted reload hooks
// ---------------------------------------------------------------------------

/// Result of [`restore_manifest_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreResult {
    /// Manifest was already cleared/confirmed or belonged to a different `tx_id`.
    Noop,
    /// Target files and sysfs baselines were restored and reload hooks executed.
    RolledBack {
        tx_id: String,
        domains: Vec<String>,
        hooks_run: Vec<String>,
        reload_error: Option<String>,
    },
}

/// Perform Steps 2–7 of [`restore_manifest_bundle`] while the caller holds `FERRO_NET_TX_LOCK`.
///
/// Returns `Ok(None)` when the manifest is absent or `tx_id` does not match `expected_tx_id`.
/// Returns `Ok(Some(manifest))` after every backup SHA-256 is verified, every file and sysfs
/// baseline is restored, stale UCI deltas are reverted (when live), `manifest.json` + `backups/`
/// are removed, and `last_outcome.json` (`rolled_back`) is written.
///
/// The caller MUST release `FERRO_NET_TX_LOCK` BEFORE calling [`execute_reload_hooks`]!
pub fn restore_files_locked(
    sysroot: Option<&Path>,
    tx_dir: &Path,
    expected_tx_id: Option<&str>,
) -> Result<Option<TxManifest>, String> {
    let Some(manifest) = read_manifest(tx_dir)? else {
        return Ok(None);
    };
    if let Some(want) = expected_tx_id.map(str::trim).filter(|s| !s.is_empty()) {
        if manifest.tx_id != want {
            return Ok(None);
        }
    }

    // Step 3: Fail-closed SHA-256 verification of EVERY existing backup BEFORE modifying any target!
    let backups_dir = tx_dir.join(TX_BACKUPS_DIR);
    let mut staged_restores: Vec<(PathBuf, Option<(Vec<u8>, u32)>)> =
        Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        let target = resolve_target_path(sysroot, &entry.target_path);
        if entry.existed {
            if !is_safe_backup_name(&entry.backup_name) {
                let detail = format!(
                    "rollback aborted: unsafe backup_name '{}' for '{}'",
                    entry.backup_name, entry.target_path
                );
                record_rollback_failed(tx_dir, &manifest, &detail);
                return Err(detail);
            }
            let backup_path = backups_dir.join(&entry.backup_name);
            let bytes = match fs::read(&backup_path) {
                Ok(b) => b,
                Err(e) => {
                    let detail = format!(
                        "rollback aborted: missing/unreadable backup '{}' for '{}': {e}",
                        entry.backup_name, entry.target_path
                    );
                    record_rollback_failed(tx_dir, &manifest, &detail);
                    return Err(detail);
                }
            };
            let actual_sha = sha256_hex(&bytes);
            if !sha256_hex_eq(&actual_sha, &entry.sha256) {
                let detail = format!(
                    "rollback aborted: backup SHA-256 mismatch for '{}' (expected {}, actual {})",
                    entry.target_path, entry.sha256, actual_sha
                );
                record_rollback_failed(tx_dir, &manifest, &detail);
                return Err(detail);
            }
            let mode = if entry.mode == 0 { 0o600 } else { entry.mode & 0o777 };
            staged_restores.push((target, Some((bytes, mode))));
        } else {
            staged_restores.push((target, None));
        }
    }

    // Step 4: Atomically restore every target file (preserving original Unix mode + fsync),
    // or remove files that did not exist before the transaction.
    for (target, restore_data) in staged_restores {
        match restore_data {
            Some((bytes, mode)) => {
                if let Err(e) = atomic_io::write_atomic(&target, &bytes, mode) {
                    let detail = format!(
                        "rollback write failed for '{}': {e}",
                        target.display()
                    );
                    record_rollback_failed(tx_dir, &manifest, &detail);
                    return Err(detail);
                }
            }
            None => match fs::remove_file(&target) {
                Ok(()) => {
                    if let Some(parent) = target.parent() {
                        let _ = atomic_io::sync_dir(parent);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    let detail = format!(
                        "rollback remove failed for '{}': {e}",
                        target.display()
                    );
                    record_rollback_failed(tx_dir, &manifest, &detail);
                    return Err(detail);
                }
            },
        }
    }

    // Step 5: Restore sysfs baselines (best-effort warn on missing sysfs in non-live test).
    for sb in &manifest.sysfs_baselines {
        let p = resolve_target_path(sysroot, &sb.path);
        if p.exists() {
            let payload = if sb.value.ends_with('\n') {
                sb.value.clone()
            } else {
                format!("{}\n", sb.value)
            };
            if let Err(e) = fs::write(&p, payload.as_bytes()) {
                eprintln!(
                    "ferro-tx: warning: failed restoring sysfs baseline {}: {e}",
                    p.display()
                );
            }
        }
    }

    // Step 6: Clear stale UCI deltas via `uci -q revert <pkg>` strictly on live router.
    if is_live_openwrt_root(sysroot) {
        let mut seen_pkgs = BTreeSet::new();
        for entry in &manifest.files {
            if let Some(ref pkg) = entry.uci_pkg {
                if !pkg.is_empty() && seen_pkgs.insert(pkg.as_str()) {
                    let _ = run_uci_revert_quiet(pkg);
                }
            }
        }
    }

    // Step 7: Remove manifest.json + backups/ and record `rolled_back` in last_outcome.json.
    cleanup_active_manifest_and_backups(tx_dir);
    let outcome = TxLastOutcome {
        tx_id: manifest.tx_id.clone(),
        phase: TxOutcomePhase::RolledBack,
        detail: "rolled back to pre-transaction baseline".to_string(),
        mono_ms: monotonic_ms(),
        domains: manifest.domains.clone(),
    };
    let _ = write_last_outcome(tx_dir, &outcome);

    Ok(Some(manifest))
}

fn record_rollback_failed(tx_dir: &Path, manifest: &TxManifest, detail: &str) {
    // Fail-closed: NEVER touch /etc/config/* and preserve backups/ for forensics,
    // but remove manifest.json so GET /api/tx/status surfaces rollback_failed cleanly
    // and no watchdog loops endlessly on corrupt backups.
    let _ = fs::remove_file(tx_dir.join(TX_MANIFEST_FILE));
    let outcome = TxLastOutcome {
        tx_id: manifest.tx_id.clone(),
        phase: TxOutcomePhase::RollbackFailed,
        detail: detail.to_string(),
        mono_ms: monotonic_ms(),
        domains: manifest.domains.clone(),
    };
    let _ = write_last_outcome(tx_dir, &outcome);
}

/// Full 9-step rollback algorithm shared by `ferro-ops tx-watchdog` and external callers:
/// acquires `FERRO_NET_TX_LOCK`, verifies SHA-256 fail-closed, restores all files & sysfs
/// baselines, writes `last_outcome.json`, **DROPS `FERRO_NET_TX_LOCK`**, and ONLY THEN
/// executes deduplicated allowlisted `reload_hooks`.
pub fn restore_manifest_bundle(
    sysroot: Option<&Path>,
    tx_dir: &Path,
    lock_path: &Path,
    expected_tx_id: Option<&str>,
    hook_log: Option<&Path>,
) -> Result<RestoreResult, String> {
    restore_manifest_bundle_with_hook_runner(
        sysroot,
        tx_dir,
        lock_path,
        expected_tx_id,
        hook_log,
        |s, td, m, hl| execute_reload_hooks(s, td, m, hl),
    )
}

/// Testable variant of [`restore_manifest_bundle`] allowing custom hook execution
/// strictly AFTER `FERRO_NET_TX_LOCK` has been released (verifies zero AB-BA deadlock).
pub fn restore_manifest_bundle_with_hook_runner<F>(
    sysroot: Option<&Path>,
    tx_dir: &Path,
    lock_path: &Path,
    expected_tx_id: Option<&str>,
    hook_log: Option<&Path>,
    hook_runner: F,
) -> Result<RestoreResult, String>
where
    F: FnOnce(Option<&Path>, &Path, &TxManifest, Option<&Path>) -> (Vec<String>, Option<String>),
{
    let lock_guard = FileLock::lock(lock_path)
        .map_err(|e| format!("failed acquiring tx lock {}: {e}", lock_path.display()))?;
    let restored = restore_files_locked(sysroot, tx_dir, expected_tx_id)?;
    // CRITICAL (Step 8): Release FERRO_NET_TX_LOCK BEFORE executing any reload hook!
    drop(lock_guard);

    let Some(manifest) = restored else {
        return Ok(RestoreResult::Noop);
    };

    // Step 9: Execute allowlisted reload hooks OUTSIDE FERRO_NET_TX_LOCK.
    let (hooks_run, reload_error) = hook_runner(sysroot, tx_dir, &manifest, hook_log);
    Ok(RestoreResult::RolledBack {
        tx_id: manifest.tx_id,
        domains: manifest.domains,
        hooks_run,
        reload_error,
    })
}

/// Execute deduplicated allowlisted reload hooks in deterministic order (ZERO `/bin/sh -c`,
/// `LD_PRELOAD` stripped, bounded timeouts).
///
/// Updates `last_outcome.json` to `reload_failed` if any live hook fails.
pub fn execute_reload_hooks(
    sysroot: Option<&Path>,
    tx_dir: &Path,
    manifest: &TxManifest,
    hook_log: Option<&Path>,
) -> (Vec<String>, Option<String>) {
    let (ran, err) = execute_reload_hooks_list(sysroot, &manifest.reload_hooks, hook_log);
    if let Some(ref detail) = err {
        let outcome = TxLastOutcome {
            tx_id: manifest.tx_id.clone(),
            phase: TxOutcomePhase::ReloadFailed,
            detail: detail.clone(),
            mono_ms: monotonic_ms(),
            domains: manifest.domains.clone(),
        };
        let _ = write_last_outcome(tx_dir, &outcome);
    }
    (ran, err)
}

/// Execute a deduplicated, deterministically ordered list of [`ReloadHook`]s.
///
/// When `hook_log` (or `FERRO_TX_HOOK_LOG` in sysroot/test mode) is set, appends each hook
/// token on its own line instead of executing `/etc/init.d/*`.
pub fn execute_reload_hooks_list(
    sysroot: Option<&Path>,
    hooks: &[ReloadHook],
    hook_log: Option<&Path>,
) -> (Vec<String>, Option<String>) {
    let ordered = dedup_and_order_hooks(hooks);
    let mut ran = Vec::with_capacity(ordered.len());
    let mut errors = Vec::new();

    if let Some(log_path) = resolve_hook_log(sysroot, hook_log) {
        if let Some(parent) = log_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let mut batch = String::new();
        for hook in &ordered {
            let tok = hook.as_token();
            batch.push_str(&tok);
            batch.push('\n');
        }
        match OpenOptions::new().create(true).append(true).open(&log_path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(batch.as_bytes()) {
                    errors.push(format!("hook_log write {}: {e}", log_path.display()));
                } else {
                    for hook in &ordered {
                        ran.push(hook.as_token());
                    }
                }
            }
            Err(e) => errors.push(format!("hook_log open {}: {e}", log_path.display())),
        }
        let err = (!errors.is_empty()).then(|| errors.join("; "));
        return (ran, err);
    }

    if !is_live_openwrt_root(sysroot) {
        // Non-live host/sysroot without hook_log: report ordered hooks without invoking host init.d
        for hook in &ordered {
            ran.push(hook.as_token());
        }
        return (ran, None);
    }

    for hook in &ordered {
        let tok = hook.as_token();
        if let Err(e) = run_live_reload_hook(hook) {
            errors.push(format!("{tok}: {e}"));
        }
        ran.push(tok);
    }
    let err = (!errors.is_empty()).then(|| errors.join("; "));
    (ran, err)
}

fn uci_bin() -> &'static str {
    if Path::new("/sbin/uci").exists() {
        "/sbin/uci"
    } else if Path::new("/usr/sbin/uci").exists() {
        "/usr/sbin/uci"
    } else {
        "uci"
    }
}

/// Clear stale `/tmp/.uci/<pkg>` deltas via `uci -q revert <pkg>` (bounded timeout, `LD_PRELOAD` stripped).
pub fn run_uci_revert_quiet(pkg: &str) -> Result<(), String> {
    run_cmd_bounded(uci_bin(), &["-q", "revert", pkg], 3_000)
}

fn run_if_exists(path: &str, args: &[&str], timeout_ms: u64) -> Result<(), String> {
    if !Path::new(path).exists() {
        return Ok(());
    }
    run_cmd_bounded(path, args, timeout_ms)
}

fn run_live_reload_hook(hook: &ReloadHook) -> Result<(), String> {
    match hook {
        ReloadHook::Network => run_if_exists("/etc/init.d/network", &["reload"], 15_000),
        ReloadHook::Firewall => run_if_exists("/etc/init.d/firewall", &["reload"], 15_000),
        ReloadHook::Wireless => {
            let wifi = if Path::new("/sbin/wifi").exists() {
                "/sbin/wifi"
            } else {
                "wifi"
            };
            run_cmd_bounded(wifi, &["down"], 15_000)?;
            thread::sleep(Duration::from_millis(800));
            run_cmd_bounded(wifi, &["up"], 20_000)
        }
        ReloadHook::Roaming => {
            let mut errs = Vec::new();
            for init in ["/etc/init.d/zmeshd", "/etc/init.d/zte-meshd", "/etc/init.d/usteer"] {
                if let Err(e) = run_if_exists(init, &["reload"], 10_000) {
                    errs.push(e);
                }
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(errs.join("; "))
            }
        }
        ReloadHook::Zmesh => {
            if Path::new("/etc/init.d/zmeshd").exists() {
                run_cmd_bounded("/etc/init.d/zmeshd", &["reload"], 10_000)
            } else {
                run_if_exists("/etc/init.d/zte-meshd", &["reload"], 10_000)
            }
        }
        ReloadHook::DhcpDns => {
            run_if_exists("/etc/init.d/dnsmasq", &["reload"], 10_000)?;
            run_if_exists("/etc/init.d/odhcpd", &["reload"], 10_000)
        }
        ReloadHook::Pon => {
            let _ = run_if_exists("/etc/init.d/zte-pon-mac", &["restart"], 10_000);
            if Path::new("/usr/sbin/zte-pon-mgr").exists() {
                run_cmd_bounded("/usr/sbin/zte-pon-mgr", &["apply"], 20_000)
            } else {
                run_if_exists("/etc/init.d/zte-pond", &["restart"], 15_000)
            }
        }
        ReloadHook::Mwan => {
            let enabled = read_mwan_enabled(None);
            if !enabled {
                let _ = run_cmd_bounded("nft", &["delete", "table", "inet", "ferro_mwan"], 5_000);
                for idx in 0..8u32 {
                    let prio = (10101 + idx).to_string();
                    let tbl = (201 + idx).to_string();
                    let _ = run_cmd_bounded("ip", &["-4", "rule", "del", "prio", &prio], 2_000);
                    let _ = run_cmd_bounded("ip", &["-4", "route", "flush", "table", &tbl], 2_000);
                }
            }
            let _ = run_if_exists("/etc/init.d/dnsmasq", &["reload"], 8_000);
            let net_res = run_if_exists("/etc/init.d/network", &["reload"], 15_000);
            let _ = bump_reconcile_gen(None);
            net_res
        }
        ReloadHook::IpsecGw => {
            let enabled = Path::new("/etc/ipsec-gw/enabled").exists();
            let subcmd = if enabled { "restart" } else { "down" };
            if Path::new("/usr/sbin/ferro-ipsec").exists() {
                run_cmd_bounded("/usr/sbin/ferro-ipsec", &[subcmd], 20_000)
            } else if Path::new("/usr/sbin/zte-core").exists() {
                run_cmd_bounded("/usr/sbin/zte-core", &["ferro-ipsec", subcmd], 20_000)
            } else {
                Ok(())
            }
        }
        ReloadHook::Proxy(app) => {
            let state = read_proxy_disk_state(None, app);
            let init_candidates: &[&str] = match app.as_str() {
                "sing-box" => &["/etc/init.d/sing-box"],
                "xray-core" => &["/etc/init.d/xray", "/etc/init.d/xray-core"],
                _ => &["/etc/init.d/mihomo"],
            };
            let init = init_candidates
                .iter()
                .copied()
                .find(|p| Path::new(p).exists());
            let pid_path = PathBuf::from(format!("/var/run/ferro-{app}.pid"));

            if !state.enabled || state.mode.as_deref() != Some("tproxy") {
                teardown_tproxy_dataplane_live();
            }

            if state.enabled {
                let res = if let Some(script) = init {
                    run_cmd_bounded(script, &["restart"], 15_000)
                } else {
                    // Detached engine without an init script: stop verified PID so
                    // `app_store::restore_on_boot` respawns cleanly with restored config.
                    let _ = stop_verified_proxy_pidfile_in(Path::new("/proc"), &pid_path, app);
                    Ok(())
                };
                let _ = bump_reconcile_gen(None);
                res
            } else {
                if let Some(script) = init {
                    let _ = run_cmd_bounded(script, &["stop"], 10_000);
                }
                let _ = stop_verified_proxy_pidfile_in(Path::new("/proc"), &pid_path, app);
                Ok(())
            }
        }
        ReloadHook::Dropbear => run_if_exists("/etc/init.d/dropbear", &["reload"], 10_000),
        ReloadHook::UhttpdHttps => run_uhttpd_https_handoff(),
        ReloadHook::Portal => {
            let enabled = fs::read_to_string("/etc/ferro/portal.json")
                .ok()
                .and_then(|s| JsonValue::parse(&s).ok())
                .and_then(|v| v.get_bool("enabled"))
                .unwrap_or(false);
            if !enabled {
                let _ = run_cmd_bounded("nft", &["delete", "table", "inet", "ferro_portal"], 5_000);
            } else {
                let _ = bump_reconcile_gen(None);
            }
            Ok(())
        }
    }
}

/// Atomically increment the monotonic `/run/ferro/reconcile-apps.gen` counter under the
/// shared flock (`/run/ferro/.reconcile-apps.gen.lock`) so `ferro-apid`'s 1 Hz reconcile
/// loop re-applies `mwan_isp`, `ikuai_ctrl`, `gateway_opt`, and `app_store` without self-kill.
pub fn bump_reconcile_gen(sysroot: Option<&Path>) -> Result<u64, String> {
    let lock_path = resolve_sysroot_path(sysroot, RECONCILE_GEN_LOCK_PATH);
    let _guard =
        FileLock::lock(&lock_path).map_err(|e| format!("lock {}: {e}", lock_path.display()))?;

    let gen_path = resolve_sysroot_path(sysroot, RECONCILE_GEN_PATH);
    let cur = fs::read_to_string(&gen_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let next = cur.saturating_add(1);
    atomic_io::write_atomic_str(&gen_path, &format!("{next}\n"), 0o644)
        .map_err(|e| format!("write {}: {e}", gen_path.display()))?;
    Ok(next)
}

/// Read persisted Multi-WAN `enabled` flag from `<sysroot>/etc/ferro/mwan-isp.json`.
pub fn read_mwan_enabled(sysroot: Option<&Path>) -> bool {
    let path = resolve_sysroot_path(sysroot, "/etc/ferro/mwan-isp.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| JsonValue::parse(&s).ok())
        .and_then(|v| v.get_bool("enabled"))
        .unwrap_or(false)
}

/// Persisted transparent proxy state read from `/etc/ferro/proxy-{app}.json` (with UCI fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyDiskState {
    pub enabled: bool,
    pub mode: Option<String>,
}

/// Read BOTH `enabled` and normalized lowercase `mode` from `<sysroot>/etc/ferro/proxy-{app}.json`,
/// falling back to `/etc/config/{uci_pkg}` for `enabled` when absent from JSON.
pub fn read_proxy_disk_state(sysroot: Option<&Path>, app: &str) -> ProxyDiskState {
    let json_path = resolve_sysroot_path(sysroot, &format!("/etc/ferro/proxy-{app}.json"));
    let mut enabled_opt: Option<bool> = None;
    let mut mode: Option<String> = None;

    if let Ok(raw) = fs::read_to_string(&json_path) {
        if let Ok(v) = JsonValue::parse(&raw) {
            enabled_opt = v.get_bool("enabled");
            mode = v
                .get_str("mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
        }
    }

    let enabled = match enabled_opt {
        Some(en) => en,
        None => {
            let root = sysroot.unwrap_or_else(|| Path::new("/"));
            let uci_pkg = match app {
                "xray-core" => "xray",
                other => other,
            };
            UciPackage::load(root, uci_pkg)
                .ok()
                .and_then(|pkg| {
                    pkg.sections().iter().find_map(|sec| {
                        sec.get("enabled")
                            .map(|val| matches!(val, "1" | "true" | "yes" | "on"))
                    })
                })
                .unwrap_or(false)
        }
    };

    ProxyDiskState { enabled, mode }
}

fn teardown_tproxy_dataplane_live() {
    let _ = run_cmd_bounded("nft", &["delete", "table", "inet", "ferro_tproxy"], 5_000);
    for mark_spec in ["0x1/0xff", "0x1"] {
        let _ = run_cmd_bounded(
            "ip",
            &["-4", "rule", "del", "fwmark", mark_spec, "lookup", "100"],
            5_000,
        );
        let _ = run_cmd_bounded(
            "ip",
            &["-6", "rule", "del", "fwmark", mark_spec, "lookup", "100"],
            5_000,
        );
    }
    let _ = fs::remove_file("/var/run/ferro-tproxy-owner");
}

fn proxy_binary_names(app: &str) -> &'static [&'static str] {
    match app {
        "mihomo" => &["mihomo", "clash"],
        "sing-box" => &["sing-box"],
        "xray-core" => &["xray-core", "xray"],
        _ => &[],
    }
}

/// Returns `true` iff NUL-delimited `/proc/<pid>/cmdline` bytes belong to `app`
/// or one of its known binary names.
pub fn cmdline_matches_proxy_app(cmdline: &[u8], app: &str) -> bool {
    if cmdline.is_empty() || app.is_empty() {
        return false;
    }
    let text = String::from_utf8_lossy(cmdline);
    for arg in text.split('\0') {
        if arg.is_empty() {
            continue;
        }
        let base = Path::new(arg)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(arg);
        if base == app || arg.contains(app) {
            return true;
        }
        for &bin in proxy_binary_names(app) {
            if base == bin || arg.contains(bin) {
                return true;
            }
        }
    }
    false
}

/// Stop a detached proxy process referenced by `pid_path` ONLY after verifying that
/// `<proc_root>/<pid>/cmdline` matches `app` (or its binary name), then unlink `pid_path`.
pub fn stop_verified_proxy_pidfile_in(proc_root: &Path, pid_path: &Path, app: &str) -> bool {
    let mut signaled = false;
    if let Ok(raw) = fs::read_to_string(pid_path) {
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if pid > 1 && pid != std::process::id() {
                let cmdline_path = proc_root.join(pid.to_string()).join("cmdline");
                if let Ok(cmdline) = fs::read(&cmdline_path) {
                    if cmdline_matches_proxy_app(&cmdline, app) {
                        signaled = unsafe { kill(pid as c_int, SIGTERM_NUM) == 0 };
                    }
                }
            }
        }
    }
    let _ = fs::remove_file(pid_path);
    signaled
}

/// Execute the `uhttpd` <-> `ferro-apid` HTTP/HTTPS port `:80`/`:443` handoff strictly
/// according to the persisted `uhttpd.main.redirect_https` UCI value (pure-Rust direct exec).
pub fn run_uhttpd_https_handoff() -> Result<(), String> {
    let redirect_https = read_uhttpd_redirect_https(None);
    if redirect_https {
        // Restoring HTTPS mode (`redirect_https=1`): reload `ferro-apid` first so it releases `:80`
        // and runs on UDS-only, then wait briefly before enabling/restarting `uhttpd` on `:80`/`:443`.
        let apid_res = run_if_exists("/etc/init.d/ferro-apid", &["reload"], 15_000);
        thread::sleep(Duration::from_millis(300));
        let _ = run_if_exists("/etc/init.d/uhttpd", &["enable"], 10_000);
        let uhttpd_res = run_if_exists("/etc/init.d/uhttpd", &["restart"], 15_000);
        match (apid_res, uhttpd_res) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(e1), Ok(())) => Err(e1),
            (Ok(()), Err(e2)) => Err(e2),
            (Err(e1), Err(e2)) => Err(format!("{e1}; {e2}")),
        }
    } else {
        // Restoring native HTTP mode (`redirect_https=0`): stop/disable `uhttpd` first so `:80`
        // is freed before `ferro-apid` restarts and binds `[::]:80`.
        let _ = run_if_exists("/etc/init.d/uhttpd", &["stop"], 10_000);
        let _ = run_if_exists("/etc/init.d/uhttpd", &["disable"], 10_000);
        thread::sleep(Duration::from_millis(200));
        run_if_exists("/etc/init.d/ferro-apid", &["reload"], 15_000)
    }
}

/// Spawn a detached `ferro-ops tx-watchdog --run-hook uhttpd-https --delay-ms <delay_ms>`
/// child (`setsid`, `LD_PRELOAD` stripped, `Stdio::null()`, pure-Rust direct exec) so `ferro-apid`
/// can flush HTTP 200 to the browser BEFORE the `:80`/`:443` handoff reloads `ferro-apid`.
pub fn spawn_detached_uhttpd_https_handoff(delay_ms: u64) -> Result<(u32, u64), String> {
    let (prog, prefix) = resolve_watchdog_command().ok_or_else(|| {
        "failed to locate ferro-ops / zte-core binary for uhttpd-https handoff".to_string()
    })?;
    let mut cmd = Command::new(&prog);
    cmd.args(&prefix)
        .arg("--run-hook")
        .arg("uhttpd-https")
        .arg("--delay-ms")
        .arg(delay_ms.to_string());
    spawn_detached_command(cmd)
}

/// Read `uhttpd.main.redirect_https` (or first `uhttpd` section) from `<sysroot>/etc/config/uhttpd`.
pub fn read_uhttpd_redirect_https(sysroot: Option<&Path>) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let Ok(pkg) = UciPackage::load(root, "uhttpd") else {
        return false;
    };
    let sec = pkg
        .section_by_name("main")
        .or_else(|| pkg.sections_of_type("uhttpd").into_iter().next());
    sec.and_then(|s| s.get("redirect_https"))
        .is_some_and(|v| matches!(v, "1" | "true" | "yes" | "on"))
}

/// Execute a direct binary command (ZERO `/bin/sh -c`) with `LD_PRELOAD` stripped and a hard
/// monotonic timeout, draining stderr non-blockingly to avoid pipe-buffer deadlocks.
pub fn run_cmd_bounded(prog: &str, args: &[&str], timeout_ms: u64) -> Result<(), String> {
    let mut child = Command::new(prog)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {prog} {args:?}: {e}"))?;

    let mut stderr_pipe = child.stderr.take();
    if let Some(ref pipe) = stderr_pipe {
        let fd = pipe.as_raw_fd();
        unsafe {
            let flags = fcntl(fd, F_GETFL);
            if flags >= 0 {
                let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        }
    }

    let mut stderr_buf = Vec::new();
    let mut tmp = [0u8; 512];
    let deadline = monotonic_ms().saturating_add(timeout_ms.max(100));

    let mut drain_stderr = |pipe_opt: &mut Option<std::process::ChildStderr>, dst: &mut Vec<u8>| {
        if let Some(ref mut p) = pipe_opt {
            loop {
                match p.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        if dst.len() < 4096 {
                            let take = n.min(4096 - dst.len());
                            dst.extend_from_slice(&tmp[..take]);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    };

    loop {
        drain_stderr(&mut stderr_pipe, &mut stderr_buf);
        match child.try_wait() {
            Ok(Some(status)) => {
                drain_stderr(&mut stderr_pipe, &mut stderr_buf);
                if status.success() {
                    return Ok(());
                }
                let err_txt = String::from_utf8_lossy(&stderr_buf).trim().to_string();
                return Err(if err_txt.is_empty() {
                    format!("{prog} {args:?} exited {status}")
                } else {
                    format!("{prog} {args:?} exited {status}: {err_txt}")
                });
            }
            Ok(None) => {
                if monotonic_ms() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{prog} {args:?} timed out after {timeout_ms}ms"));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait {prog}: {e}"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Detached pure-Rust watchdog runtime & spawner (`ferro-ops tx-watchdog`)
// ---------------------------------------------------------------------------

static WATCHDOG_SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn watchdog_signal_handler(_sig: c_int) {
    WATCHDOG_SIGNAL_STOP.store(true, Ordering::SeqCst);
}

/// Configuration for [`run_watchdog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchdogConfig {
    pub tx_dir: PathBuf,
    pub tx_id: String,
    pub lock_path: PathBuf,
    pub sysroot: Option<PathBuf>,
    pub timeout_ms: Option<u64>,
    pub deadline_mono_ms: Option<u64>,
    pub hook_log: Option<PathBuf>,
}

/// Outcome of a single watchdog execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogExit {
    /// Disarmed cleanly by `SIGTERM`/`SIGINT` before expiry (0 rollback).
    DisarmedBySignal,
    /// Manifest already confirmed or superseded by a newer `tx_id`.
    Noop,
    /// Deadline expired and rollback completed cleanly.
    RolledBack { hooks_run: Vec<String> },
}

/// Install `SIGTERM`/`SIGINT` handlers and run the monotonic watchdog loop.
pub fn run_watchdog(cfg: &WatchdogConfig) -> Result<WatchdogExit, String> {
    WATCHDOG_SIGNAL_STOP.store(false, Ordering::SeqCst);
    unsafe {
        signal(SIGTERM_NUM, watchdog_signal_handler as *const () as usize);
        signal(SIGINT_NUM, watchdog_signal_handler as *const () as usize);
    }
    run_watchdog_with_stop(cfg, &WATCHDOG_SIGNAL_STOP)
}

/// Testable watchdog loop driven by an explicit `stop_flag`.
pub fn run_watchdog_with_stop(
    cfg: &WatchdogConfig,
    stop_flag: &AtomicBool,
) -> Result<WatchdogExit, String> {
    let target_mono_ms = if let Some(ms) = cfg.timeout_ms {
        monotonic_ms().saturating_add(ms)
    } else if let Some(dl) = cfg.deadline_mono_ms {
        dl
    } else {
        // Read manifest deadline under lock so we never observe a torn write.
        let lock = FileLock::lock(&cfg.lock_path)
            .map_err(|e| format!("watchdog lock {}: {e}", cfg.lock_path.display()))?;
        let manifest_opt = read_manifest(&cfg.tx_dir)?;
        drop(lock);
        match manifest_opt {
            Some(m) if m.tx_id == cfg.tx_id => m.deadline_mono_ms,
            _ => return Ok(WatchdogExit::Noop),
        }
    };

    // Sleep in <=100ms chunks checking monotonic clock and SIGTERM/SIGINT stop flag.
    loop {
        if stop_flag.load(Ordering::Acquire) {
            return Ok(WatchdogExit::DisarmedBySignal);
        }
        let now = monotonic_ms();
        if now >= target_mono_ms {
            break;
        }
        let chunk = (target_mono_ms - now).min(100);
        thread::sleep(Duration::from_millis(chunk));
    }

    if stop_flag.load(Ordering::Acquire) {
        return Ok(WatchdogExit::DisarmedBySignal);
    }

    match restore_manifest_bundle(
        cfg.sysroot.as_deref(),
        &cfg.tx_dir,
        &cfg.lock_path,
        Some(&cfg.tx_id),
        cfg.hook_log.as_deref(),
    )? {
        RestoreResult::Noop => Ok(WatchdogExit::Noop),
        RestoreResult::RolledBack { hooks_run, .. } => Ok(WatchdogExit::RolledBack { hooks_run }),
    }
}

/// Resolve the watchdog executable and prefix args for `ferro-ops tx-watchdog`.
///
/// Resolution order:
/// 1. `FERRO_TX_WATCHDOG_BIN` env override (if set)
/// 2. Current executable when running as `zte-core` / `zwrt-core` / `ferro-ops`
/// 3. Sibling or parent-dir `ferro-ops` / `zte-core` (covers `cargo test` target dirs)
/// 4. `/usr/sbin/ferro-ops`, `/usr/sbin/zte-core`, `/sbin/zwrt-core`
pub fn resolve_watchdog_command() -> Option<(PathBuf, Vec<&'static str>)> {
    if let Ok(raw) = std::env::var("FERRO_TX_WATCHDOG_BIN") {
        let p = PathBuf::from(raw.trim());
        if !p.as_os_str().is_empty() && p.exists() {
            return Some(classify_watchdog_bin(p));
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        let base = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(base, "zte-core" | "zwrt-core") {
            return Some((exe, vec!["ferro-ops", "tx-watchdog"]));
        }
        if base == "ferro-ops" {
            return Some((exe, vec!["tx-watchdog"]));
        }
        if let Some(dir) = exe.parent() {
            for candidate_dir in [Some(dir), dir.parent()] {
                if let Some(d) = candidate_dir {
                    let ops = d.join("ferro-ops");
                    if ops.is_file() {
                        return Some((ops, vec!["tx-watchdog"]));
                    }
                    let core = d.join("zte-core");
                    if core.is_file() {
                        return Some((core, vec!["ferro-ops", "tx-watchdog"]));
                    }
                }
            }
        }
    }

    for (path, prefix) in [
        ("/usr/sbin/ferro-ops", vec!["tx-watchdog"]),
        ("/usr/sbin/zte-core", vec!["ferro-ops", "tx-watchdog"]),
        ("/sbin/zwrt-core", vec!["ferro-ops", "tx-watchdog"]),
    ] {
        let p = PathBuf::from(path);
        if p.exists() {
            return Some((p, prefix));
        }
    }
    None
}

fn classify_watchdog_bin(p: PathBuf) -> (PathBuf, Vec<&'static str>) {
    let base = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(base, "zte-core" | "zwrt-core") {
        (p, vec!["ferro-ops", "tx-watchdog"])
    } else {
        (p, vec!["tx-watchdog"])
    }
}

/// Spawn a detached `ferro-ops tx-watchdog` child process (`setsid()`, `LD_PRELOAD` stripped,
/// `Stdio::null()`), returning `(pid, start_ticks)` for verified PID-reuse-safe disarmament.
///
/// Spawns a tiny background reaper thread calling `child.wait()` so disarmed watchdogs never
/// accumulate as `<defunct>` zombies while `ferro-apid` runs, without signaling the child if
/// the parent shuts down or restarts.
pub fn spawn_detached_watchdog(
    sysroot: Option<&Path>,
    tx_dir: &Path,
    tx_id: &str,
    lock_path: &Path,
    deadline_mono_ms: Option<u64>,
    timeout_ms: Option<u64>,
    hook_log: Option<&Path>,
) -> Result<(u32, u64), String> {
    let (prog, prefix) = resolve_watchdog_command().ok_or_else(|| {
        "failed to locate ferro-ops / zte-core binary for tx-watchdog".to_string()
    })?;
    spawn_detached_watchdog_with_cmd(
        &prog,
        &prefix,
        sysroot,
        tx_dir,
        tx_id,
        lock_path,
        deadline_mono_ms,
        timeout_ms,
        hook_log,
    )
}

/// Spawn a detached watchdog using an explicit program + prefix argument slice.
#[allow(clippy::too_many_arguments)]
pub fn spawn_detached_watchdog_with_cmd(
    program: &Path,
    prefix_args: &[&str],
    sysroot: Option<&Path>,
    tx_dir: &Path,
    tx_id: &str,
    lock_path: &Path,
    deadline_mono_ms: Option<u64>,
    timeout_ms: Option<u64>,
    hook_log: Option<&Path>,
) -> Result<(u32, u64), String> {
    let mut cmd = Command::new(program);
    cmd.args(prefix_args)
        .arg("--tx-dir")
        .arg(tx_dir)
        .arg("--tx-id")
        .arg(tx_id)
        .arg("--lock")
        .arg(lock_path);
    if let Some(root) = sysroot {
        cmd.arg("--root").arg(root);
    }
    if let Some(ms) = timeout_ms {
        cmd.arg("--timeout-ms").arg(ms.to_string());
    } else if let Some(dl) = deadline_mono_ms {
        cmd.arg("--deadline-mono-ms").arg(dl.to_string());
    }
    if let Some(hl) = resolve_hook_log(sysroot, hook_log) {
        cmd.arg("--hook-log").arg(hl);
    }
    spawn_detached_command(cmd)
}

/// Spawn any pre-configured watchdog [`Command`] detached (`setsid`, `LD_PRELOAD` stripped,
/// `Stdio::null()`), capture `(pid, start_ticks)` before reaping, and attach a zero-CPU reaper.
pub fn spawn_detached_command(mut cmd: Command) -> Result<(u32, u64), String> {
    cmd.env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let _ = setsid();
                Ok(())
            });
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning detached tx-watchdog: {e}"))?;
    let pid = child.id();
    // Capture start_ticks BEFORE reaping so the PID cannot be recycled before inspection.
    let mut start_ticks = read_proc_start_ticks(pid);
    if start_ticks.is_none() {
        for _ in 0..5 {
            thread::sleep(Duration::from_millis(2));
            start_ticks = read_proc_start_ticks(pid);
            if start_ticks.is_some() {
                break;
            }
        }
    }
    let ticks = start_ticks.unwrap_or(0);
    let _ = thread::Builder::new()
        .name("ferro-tx-reap".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            let _ = child.wait();
        });
    Ok((pid, ticks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-common-tx-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    #[test]
    fn manifest_roundtrip_and_hook_allowlist() {
        let m = TxManifest {
            version: TX_MANIFEST_VERSION,
            tx_id: "tx-123".to_string(),
            tx_kind: "net_tx".to_string(),
            domains: vec!["network_core".to_string(), "firewall_core".to_string()],
            redirect_url: Some("https://192.168.10.1".to_string()),
            created_mono_ms: 10_000,
            deadline_mono_ms: 100_000,
            min_confirm_mono_ms: 12_000,
            timeout_secs: 90,
            files: vec![
                TxBackupEntry {
                    backup_name: "00.network".to_string(),
                    target_path: "/etc/config/network".to_string(),
                    existed: true,
                    mode: 0o600,
                    sha256: sha256_hex(b"hello"),
                    uci_pkg: Some("network".to_string()),
                },
                TxBackupEntry {
                    backup_name: String::new(),
                    target_path: "/etc/ipsec-gw/enabled".to_string(),
                    existed: false,
                    mode: 0,
                    sha256: String::new(),
                    uci_pkg: None,
                },
            ],
            sysfs_baselines: vec![SysfsBaseline::new(
                "/sys/module/npu_pon/parameters/l2br_epon_untagged",
                "N",
            )],
            reload_hooks: dedup_and_order_hooks(&[
                ReloadHook::UhttpdHttps,
                ReloadHook::Firewall,
                ReloadHook::Network,
                ReloadHook::Proxy("mihomo".to_string()),
                ReloadHook::Network,
            ]),
            watchdog_pid: 4242,
            watchdog_start_ticks: 987654,
        };
        assert_eq!(
            m.reload_hooks,
            vec![
                ReloadHook::Network,
                ReloadHook::Firewall,
                ReloadHook::Proxy("mihomo".to_string()),
                ReloadHook::UhttpdHttps,
            ]
        );
        let raw = m.to_json_string();
        let parsed = TxManifest::from_json_str(&raw).expect("roundtrip");
        assert_eq!(parsed, m);

        // Reject arbitrary shell command in reload_hooks
        let injected = raw.replace("\"network\"", "\"/bin/sh -c rm -rf /\"");
        assert!(TxManifest::from_json_str(&injected).is_err());

        // Reject disallowed proxy app
        assert!(ReloadHook::parse("proxy:evil").is_err());
        assert!(ReloadHook::parse("proxy:sing-box").is_ok());
        assert!(ReloadHook::parse("proxy:xray-core").is_ok());

        // Reject path traversal in backup_name
        let traversal = raw.replace("00.network", "../etc/shadow");
        assert!(TxManifest::from_json_str(&traversal).is_err());
    }

    #[test]
    fn proc_stat_start_ticks_handles_spaces_parens_and_zombies() {
        let normal = "1234 (ferro (ops) wd) S 1 1234 1234 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 555666 10000 500\n";
        assert_eq!(parse_proc_stat_start_ticks(normal), Some(555666));

        let zombie = "1234 (ferro-ops) Z 1 1234 1234 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555666 0 0\n";
        assert_eq!(parse_proc_stat_start_ticks(zombie), None);

        let root = temp_root("proc");
        let pdir = root.join("proc/4321");
        fs::create_dir_all(&pdir).unwrap();
        fs::write(pdir.join("stat"), normal).unwrap();
        assert_eq!(read_proc_start_ticks_in(&root.join("proc"), 4321), Some(555666));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_manifest_bundle_preserves_modes_deletes_new_files_restores_sysfs_and_drops_lock_before_hooks() {
        let root = temp_root("restore");
        let tx_dir = tx_dir_path(Some(&root));
        let lock_path = tx_lock_path(Some(&root));

        // Pre-create tx_dir with overly permissive 0755 to prove 0700 enforcement!
        fs::create_dir_all(&tx_dir).unwrap();
        fs::set_permissions(&tx_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let net_path = root.join("etc/config/network");
        let fw_path = root.join("etc/config/firewall");
        let new_file = root.join("etc/ipsec-gw/enabled");
        let sysfs_path = root.join("sys/module/npu_pon/parameters/l2br_epon_untagged");
        fs::create_dir_all(sysfs_path.parent().unwrap()).unwrap();
        fs::create_dir_all(new_file.parent().unwrap()).unwrap();

        let orig_net = b"config interface 'lan'\n\toption ipaddr '192.168.10.1'\n";
        let orig_fw = b"config zone\n\toption name 'lan'\n\toption input 'ACCEPT'\n";
        atomic_io::write_atomic(&net_path, orig_net, 0o600).unwrap();
        atomic_io::write_atomic(&fw_path, orig_fw, 0o644).unwrap();
        fs::write(&sysfs_path, "Y\n").unwrap(); // mutated state
        fs::write(&new_file, "1\n").unwrap(); // newly created file to delete on rollback

        ensure_tx_dir_0700(&tx_dir).unwrap();
        let backups = tx_dir.join(TX_BACKUPS_DIR);
        atomic_io::ensure_dir(&backups, 0o700).unwrap();
        atomic_io::write_atomic(&backups.join("00.network"), orig_net, 0o600).unwrap();
        atomic_io::write_atomic(&backups.join("01.firewall"), orig_fw, 0o600).unwrap();

        // Mutate targets on disk
        atomic_io::write_atomic(&net_path, b"mutated net", 0o644).unwrap();
        atomic_io::write_atomic(&fw_path, b"mutated fw", 0o600).unwrap();

        let manifest = TxManifest {
            version: TX_MANIFEST_VERSION,
            tx_id: "tx-restore-1".to_string(),
            tx_kind: "net_tx".to_string(),
            domains: vec!["network_core".to_string(), "firewall_core".to_string()],
            redirect_url: None,
            created_mono_ms: monotonic_ms(),
            deadline_mono_ms: monotonic_ms() + 10_000,
            min_confirm_mono_ms: 0,
            timeout_secs: 90,
            files: vec![
                TxBackupEntry {
                    backup_name: "00.network".to_string(),
                    target_path: "/etc/config/network".to_string(),
                    existed: true,
                    mode: 0o600,
                    sha256: sha256_hex(orig_net),
                    uci_pkg: Some("network".to_string()),
                },
                TxBackupEntry {
                    backup_name: "01.firewall".to_string(),
                    target_path: "/etc/config/firewall".to_string(),
                    existed: true,
                    mode: 0o644,
                    sha256: sha256_hex(orig_fw),
                    uci_pkg: Some("firewall".to_string()),
                },
                TxBackupEntry {
                    backup_name: String::new(),
                    target_path: "/etc/ipsec-gw/enabled".to_string(),
                    existed: false,
                    mode: 0,
                    sha256: String::new(),
                    uci_pkg: None,
                },
            ],
            sysfs_baselines: vec![SysfsBaseline::new(
                "/sys/module/npu_pon/parameters/l2br_epon_untagged",
                "N",
            )],
            reload_hooks: vec![ReloadHook::Firewall, ReloadHook::Network],
            watchdog_pid: 0,
            watchdog_start_ticks: 0,
        };
        write_manifest(&tx_dir, &manifest).unwrap();

        // Verify permissions 0700 on dir, 0600 on manifest & backups
        assert_eq!(atomic_io::file_mode(&tx_dir).unwrap() & 0o777, 0o700);
        assert_eq!(
            atomic_io::file_mode(&tx_dir.join(TX_MANIFEST_FILE)).unwrap() & 0o777,
            0o600
        );

        let hook_log = root.join("hooks.log");
        let lock_for_hook = lock_path.clone();
        let res = restore_manifest_bundle_with_hook_runner(
            Some(&root),
            &tx_dir,
            &lock_path,
            Some("tx-restore-1"),
            Some(&hook_log),
            |s, td, m, hl| {
                // T10(b): Lock MUST ALREADY BE RELEASED before reload hooks run!
                let acquired = FileLock::try_lock(&lock_for_hook)
                    .expect("try_lock inside hook")
                    .expect("FERRO_NET_TX_LOCK must be dropped before reload hooks!");
                drop(acquired);
                execute_reload_hooks(s, td, m, hl)
            },
        )
        .expect("restore ok");

        match res {
            RestoreResult::RolledBack {
                tx_id,
                hooks_run,
                reload_error,
                ..
            } => {
                assert_eq!(tx_id, "tx-restore-1");
                assert_eq!(hooks_run, vec!["network", "firewall"]);
                assert!(reload_error.is_none());
            }
            RestoreResult::Noop => panic!("expected RolledBack"),
        }

        // Verify byte-identical restore, preserved original modes, deleted new file, restored sysfs
        assert_eq!(fs::read(&net_path).unwrap(), orig_net);
        assert_eq!(atomic_io::file_mode(&net_path).unwrap() & 0o777, 0o600);
        assert_eq!(fs::read(&fw_path).unwrap(), orig_fw);
        assert_eq!(atomic_io::file_mode(&fw_path).unwrap() & 0o777, 0o644);
        assert!(!new_file.exists());
        assert_eq!(fs::read_to_string(&sysfs_path).unwrap().trim(), "N");
        assert_eq!(
            fs::read_to_string(&hook_log).unwrap(),
            "network\nfirewall\n"
        );
        assert!(!tx_dir.join(TX_MANIFEST_FILE).exists());
        assert!(!tx_dir.join(TX_BACKUPS_DIR).exists());

        let outcome = read_recent_outcome(&tx_dir, monotonic_ms(), LAST_OUTCOME_TTL_MS).unwrap();
        assert_eq!(outcome.phase, TxOutcomePhase::RolledBack);
        assert_eq!(
            atomic_io::file_mode(&tx_dir.join(TX_LAST_OUTCOME_FILE)).unwrap() & 0o777,
            0o600
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_backup_fails_closed_without_touching_targets() {
        let root = temp_root("corrupt");
        let tx_dir = tx_dir_path(Some(&root));
        let lock_path = tx_lock_path(Some(&root));
        let net_path = root.join("etc/config/network");
        let orig_net = b"original baseline\n";
        let current_net = b"currently active config\n";
        atomic_io::write_atomic(&net_path, current_net, 0o600).unwrap();

        ensure_tx_dir_0700(&tx_dir).unwrap();
        let backups = tx_dir.join(TX_BACKUPS_DIR);
        atomic_io::ensure_dir(&backups, 0o700).unwrap();
        // Tamper 1 byte in backup file after recording expected sha256!
        let mut tampered = orig_net.to_vec();
        tampered[0] ^= 0xff;
        atomic_io::write_atomic(&backups.join("00.network"), &tampered, 0o600).unwrap();

        let manifest = TxManifest {
            version: TX_MANIFEST_VERSION,
            tx_id: "tx-corrupt-1".to_string(),
            tx_kind: "net_tx".to_string(),
            domains: vec!["network_core".to_string()],
            redirect_url: None,
            created_mono_ms: monotonic_ms(),
            deadline_mono_ms: monotonic_ms() + 10_000,
            min_confirm_mono_ms: 0,
            timeout_secs: 90,
            files: vec![TxBackupEntry {
                backup_name: "00.network".to_string(),
                target_path: "/etc/config/network".to_string(),
                existed: true,
                mode: 0o600,
                sha256: sha256_hex(orig_net),
                uci_pkg: Some("network".to_string()),
            }],
            sysfs_baselines: vec![],
            reload_hooks: vec![ReloadHook::Network],
            watchdog_pid: 0,
            watchdog_start_ticks: 0,
        };
        write_manifest(&tx_dir, &manifest).unwrap();

        let err = restore_manifest_bundle(
            Some(&root),
            &tx_dir,
            &lock_path,
            Some("tx-corrupt-1"),
            None,
        )
        .unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        // Target file MUST remain completely untouched!
        assert_eq!(fs::read(&net_path).unwrap(), current_net);

        let outcome = read_recent_outcome(&tx_dir, monotonic_ms(), LAST_OUTCOME_TTL_MS).unwrap();
        assert_eq!(outcome.phase, TxOutcomePhase::RollbackFailed);
        assert!(outcome.detail.contains("SHA-256 mismatch"), "{}", outcome.detail);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pid_reuse_guard_never_kills_mismatched_start_ticks() {
        let mut dummy = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = dummy.id();
        let real_ticks = read_proc_start_ticks(pid).expect("read start ticks");
        let wrong_ticks = real_ticks ^ 0xdead_beef_u64;

        // Mismatched start_ticks MUST NOT signal the dummy process!
        assert!(!kill_verified_pid(pid, wrong_ticks));
        thread::sleep(Duration::from_millis(50));
        assert!(
            dummy.try_wait().unwrap().is_none(),
            "dummy process was killed despite mismatched start_ticks!"
        );

        // Matching start_ticks cleanly terminates the dummy process
        assert!(kill_verified_pid(pid, real_ticks));
        let _ = dummy.wait();
    }

    #[test]
    fn proxy_and_mwan_disk_state_reconcile_gen_and_pidfile_verification() {
        let root = temp_root("p0-2-hooks");
        fs::create_dir_all(root.join("etc/ferro")).unwrap();

        // 1. Proxy JSON parsing reads BOTH enabled and normalized mode
        fs::write(
            root.join("etc/ferro/proxy-mihomo.json"),
            r#"{"enabled":true,"mode":"TPROXY","tproxy_port":7893}"#,
        )
        .unwrap();
        let st_tproxy = read_proxy_disk_state(Some(&root), "mihomo");
        assert_eq!(
            st_tproxy,
            ProxyDiskState {
                enabled: true,
                mode: Some("tproxy".to_string()),
            }
        );

        fs::write(
            root.join("etc/ferro/proxy-mihomo.json"),
            r#"{"enabled":true,"mode":"mixed"}"#,
        )
        .unwrap();
        let st_mixed = read_proxy_disk_state(Some(&root), "mihomo");
        assert_eq!(
            st_mixed,
            ProxyDiskState {
                enabled: true,
                mode: Some("mixed".to_string()),
            }
        );

        fs::write(
            root.join("etc/ferro/proxy-sing-box.json"),
            r#"{"enabled":false,"mode":"tproxy"}"#,
        )
        .unwrap();
        let st_off = read_proxy_disk_state(Some(&root), "sing-box");
        assert!(!st_off.enabled);
        assert_eq!(st_off.mode.as_deref(), Some("tproxy"));

        // UCI fallback when JSON is absent
        fs::write(
            root.join("etc/config/xray"),
            "config xray 'main'\n\toption enabled '1'\n",
        )
        .unwrap();
        let st_uci = read_proxy_disk_state(Some(&root), "xray-core");
        assert!(st_uci.enabled);
        assert_eq!(st_uci.mode, None);

        // 2. Mwan enabled JSON parsing
        assert!(!read_mwan_enabled(Some(&root)));
        fs::write(
            root.join("etc/ferro/mwan-isp.json"),
            r#"{"enabled":true,"mode":"failover"}"#,
        )
        .unwrap();
        assert!(read_mwan_enabled(Some(&root)));

        // 3. Atomic reconcile-apps.gen monotonic bump
        assert_eq!(bump_reconcile_gen(Some(&root)).unwrap(), 1);
        assert_eq!(bump_reconcile_gen(Some(&root)).unwrap(), 2);
        assert_eq!(
            fs::read_to_string(root.join("run/ferro/reconcile-apps.gen"))
                .unwrap()
                .trim(),
            "2"
        );

        // 4. Cmdline verification for detached proxy pidfiles
        assert!(cmdline_matches_proxy_app(b"/usr/bin/mihomo\0-d\0/etc/mihomo\0", "mihomo"));
        assert!(cmdline_matches_proxy_app(b"/usr/bin/xray\0run\0-c\0/etc/xray/config.json\0", "xray-core"));
        assert!(cmdline_matches_proxy_app(b"/usr/bin/sing-box\0run\0", "sing-box"));
        assert!(!cmdline_matches_proxy_app(b"/bin/sleep\030\0", "mihomo"));

        // Mismatched /proc/<pid>/cmdline MUST NOT kill unrelated process, and MUST unlink pidfile
        let mut dummy = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy");
        let pid = dummy.id();
        let fake_proc = root.join("proc");
        fs::create_dir_all(fake_proc.join(pid.to_string())).unwrap();
        fs::write(
            fake_proc.join(pid.to_string()).join("cmdline"),
            b"/bin/sleep\030\0",
        )
        .unwrap();
        let pidfile = root.join("var/run/ferro-mihomo.pid");
        fs::create_dir_all(pidfile.parent().unwrap()).unwrap();
        fs::write(&pidfile, format!("{pid}\n")).unwrap();

        assert!(!stop_verified_proxy_pidfile_in(&fake_proc, &pidfile, "mihomo"));
        assert!(!pidfile.exists(), "stale pidfile should be unlinked");
        thread::sleep(Duration::from_millis(30));
        assert!(dummy.try_wait().unwrap().is_none(), "unrelated sleep must stay alive");

        // Matching /proc/<pid>/cmdline cleanly terminates the process and unlinks pidfile
        fs::write(
            fake_proc.join(pid.to_string()).join("cmdline"),
            b"/usr/bin/mihomo\0-d\0/etc/mihomo\0",
        )
        .unwrap();
        fs::write(&pidfile, format!("{pid}\n")).unwrap();
        assert!(stop_verified_proxy_pidfile_in(&fake_proc, &pidfile, "mihomo"));
        assert!(!pidfile.exists());
        let _ = dummy.wait();

        let _ = fs::remove_dir_all(&root);
    }
}
