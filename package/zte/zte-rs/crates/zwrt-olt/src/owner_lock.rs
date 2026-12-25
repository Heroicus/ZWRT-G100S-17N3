// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 Single OLT Owner Mutex Enforcement for `zwrt-olt` (P0-07).
//!
//! Wire-compatible with `zte-npu-ctl::fttr` (`/var/lock/ferro-olt-owner.lock`).
//! Prevents concurrent `/dev/peripheral` laser and ZX279201/UX3326S register writes
//! between `zwrt-olt`, `zte-fttrd`, and `zte-miniolt`, and enforces runtime DTB
//! `zte,companion-fttr` / `zte,companion-miniolt` presence before granting hardware ownership.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::locks::{FERRO_OLT_OWNER_FLOCK, FERRO_OLT_OWNER_LOCK};

/// Canonical shared lockfile arbitrating exclusive `/dev/peripheral` OLT laser/write ownership.
pub const OLT_OWNER_LOCK_PATH: &str = FERRO_OLT_OWNER_LOCK;
/// Canonical advisory `flock(2)` sidecar serializing all reads/writes/reclaims of `OLT_OWNER_LOCK_PATH`.
pub const OLT_OWNER_FLOCK_PATH: &str = FERRO_OLT_OWNER_FLOCK;
/// Downstream optical/companion peripheral device protected by the single-owner mutex.
pub const OLT_PERIPHERAL_DEV_PATH: &str = "/dev/peripheral";

const LEGACY_FTTRD_LOCK_DIR: &str = "/var/lock/zte-fttr.lock";
const LEGACY_ZWRT_OLT_LOCK_DIR: &str = "/var/lock/zwrt-olt.lock";

#[cfg(unix)]
const ESRCH: i32 = 3;

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Downstream OLT control stack competing for `/dev/peripheral` and ZX279201/UX3326S.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OltControllerStack {
    ZwrtOlt,
    ZteFttrd,
    ZteMiniolt,
}

impl OltControllerStack {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZwrtOlt => "zwrt-olt",
            Self::ZteFttrd => "zte-fttrd",
            Self::ZteMiniolt => "zte-miniolt",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "zwrt-olt" => Some(Self::ZwrtOlt),
            "zte-fttrd" => Some(Self::ZteFttrd),
            "zte-miniolt" => Some(Self::ZteMiniolt),
            _ => None,
        }
    }

    pub const fn all() -> [Self; 3] {
        [Self::ZwrtOlt, Self::ZteFttrd, Self::ZteMiniolt]
    }
}

/// Serialized lease record stored inside `OLT_OWNER_LOCK_PATH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OltOwnerRecord {
    pub owner: OltControllerStack,
    pub pid: u32,
    pub peripheral_device: String,
    pub acquired_at_sec: u64,
}

impl OltOwnerRecord {
    pub fn encode(&self) -> String {
        format!(
            "owner={}\npid={}\nperipheral={}\nacquired_at={}\n",
            self.owner.as_str(),
            self.pid,
            self.peripheral_device,
            self.acquired_at_sec
        )
    }

    pub fn decode(text: &str) -> Option<Self> {
        let mut owner = None;
        let mut pid = None;
        let mut peripheral = None;
        let mut acquired_at = 0u64;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "owner" => owner = OltControllerStack::parse(v),
                    "pid" => pid = v.trim().parse::<u32>().ok(),
                    "peripheral" => peripheral = Some(v.trim().to_string()),
                    "acquired_at" => acquired_at = v.trim().parse::<u64>().unwrap_or(0),
                    _ => {}
                }
            }
        }
        Some(Self {
            owner: owner?,
            pid: pid?,
            peripheral_device: peripheral.unwrap_or_else(|| OLT_PERIPHERAL_DEV_PATH.to_string()),
            acquired_at_sec: acquired_at,
        })
    }
}

/// Structured error returned when single-owner OLT mutex enforcement rejects startup/write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OltOwnershipError {
    BoardUnsupported {
        board_id: String,
        reason: String,
    },
    OwnerConflict {
        requested: OltControllerStack,
        current_owner: OltControllerStack,
        holder_pid: u32,
        peripheral_device: String,
    },
    CompetingStackEnabledInConfig {
        requested: OltControllerStack,
        competing: Vec<OltControllerStack>,
    },
    LegacyLockConflict {
        requested: OltControllerStack,
        competing: OltControllerStack,
        lock_path: String,
    },
    IoError(String),
}

impl OltOwnershipError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::BoardUnsupported { .. } => "FTTR_BOARD_UNSUPPORTED",
            Self::OwnerConflict { .. } => "OLT_OWNER_CONFLICT",
            Self::CompetingStackEnabledInConfig { .. } => "OLT_COMPETING_STACK_ENABLED",
            Self::LegacyLockConflict { .. } => "OLT_LEGACY_LOCK_CONFLICT",
            Self::IoError(_) => "OLT_LOCK_IO_ERROR",
        }
    }
}

impl fmt::Display for OltOwnershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BoardUnsupported { board_id, reason } => {
                write!(f, "当前板型 '{board_id}' 不支持下行 FTTR/OLT 控制: {reason}")
            }
            Self::OwnerConflict {
                requested,
                current_owner,
                holder_pid,
                peripheral_device,
            } => write!(
                f,
                "拒绝为 {} 授予 {} 所有权：已被 {} (pid={}) 独占持有 ({})",
                requested.as_str(),
                peripheral_device,
                current_owner.as_str(),
                holder_pid,
                OLT_OWNER_LOCK_PATH
            ),
            Self::CompetingStackEnabledInConfig {
                requested,
                competing,
            } => {
                let names: Vec<&str> = competing.iter().map(|c| c.as_str()).collect();
                write!(
                    f,
                    "拒绝启动 {}：检测到竞争 OLT 控制栈仍在 UCI 中启用 ({})",
                    requested.as_str(),
                    names.join(", ")
                )
            }
            Self::LegacyLockConflict {
                requested,
                competing,
                lock_path,
            } => write!(
                f,
                "拒绝为 {} 获取 OLT 独占锁：存在竞争栈 {} 的遗留锁目录 {}",
                requested.as_str(),
                competing.as_str(),
                lock_path
            ),
            Self::IoError(msg) => write!(f, "OLT 独占锁 I/O 失败: {msg}"),
        }
    }
}

impl std::error::Error for OltOwnershipError {}

/// RAII exclusive ownership guard for `/dev/peripheral` laser and OLT write control.
///
/// Automatically releases `OLT_OWNER_LOCK_PATH` under `FERRO_OLT_OWNER_FLOCK` on `Drop`
/// if and only if this guard still matches the recorded `(owner, pid)`.
#[derive(Debug)]
pub struct OltOwnerGuard {
    lock_path: PathBuf,
    flock_path: PathBuf,
    record: OltOwnerRecord,
}

impl OltOwnerGuard {
    pub fn record(&self) -> &OltOwnerRecord {
        &self.record
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for OltOwnerGuard {
    fn drop(&mut self) {
        let _flock = FileLock::lock(&self.flock_path).ok();
        if let Ok(text) = fs::read_to_string(&self.lock_path) {
            if let Some(cur) = OltOwnerRecord::decode(&text) {
                if cur.owner == self.record.owner && cur.pid == self.record.pid {
                    let _ = fs::remove_file(&self.lock_path);
                }
            }
        }
    }
}

/// Resolve optional sysroot override (`ZTE_SYSROOT` or `ZTE_CORE_MOCK_ROOT`).
pub fn env_sysroot() -> Option<PathBuf> {
    for key in ["ZTE_SYSROOT", "ZTE_CORE_MOCK_ROOT"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    None
}

fn resolve_root_path(root: Option<&Path>, abs_path: &str) -> PathBuf {
    match root {
        Some(prefix) => prefix.join(abs_path.trim_start_matches('/')),
        None => PathBuf::from(abs_path),
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn flock_path_for(lock_path: &Path) -> PathBuf {
    let mut os = lock_path.as_os_str().to_os_string();
    os.push(".flock");
    PathBuf::from(os)
}

fn proc_status_state(status_path: &Path) -> Option<char> {
    let text = fs::read_to_string(status_path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            return rest.trim_start().chars().next();
        }
    }
    None
}

#[cfg(unix)]
fn pid_is_alive_under(root: Option<&Path>, pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let status_path = resolve_root_path(root, &format!("/proc/{pid}/status"));
    if let Some(st) = proc_status_state(&status_path) {
        return !matches!(st, 'Z' | 'X');
    }
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    err != ESRCH
}

#[cfg(not(unix))]
fn pid_is_alive_under(root: Option<&Path>, pid: u32) -> bool {
    let status_path = resolve_root_path(root, &format!("/proc/{pid}/status"));
    if let Some(st) = proc_status_state(&status_path) {
        return !matches!(st, 'Z' | 'X');
    }
    pid != 0
}

fn pid_is_alive(pid: u32) -> bool {
    pid_is_alive_under(None, pid)
}

fn strip_uci_quotes(tok: &str) -> &str {
    let s = tok.trim();
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn uci_section_enabled(text: &str, section_name: &str) -> bool {
    let mut in_target = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("config") => {
                let _sec_type = parts.next();
                let sec_name = parts.next().map(strip_uci_quotes);
                in_target = sec_name == Some(section_name);
            }
            Some("option") if in_target => {
                let opt = parts.next().map(strip_uci_quotes);
                let val = parts.next().map(strip_uci_quotes);
                if opt == Some("enabled")
                    && matches!(val, Some("1" | "true" | "yes" | "on" | "enabled"))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn uci_stack_enabled(root: Option<&Path>, stack: OltControllerStack) -> bool {
    let (file, sec_name) = match stack {
        OltControllerStack::ZteFttrd => ("/etc/config/zte_fttr", "global"),
        OltControllerStack::ZwrtOlt => ("/etc/config/zwrt-olt", "main"),
        OltControllerStack::ZteMiniolt => ("/etc/config/zte-miniolt", "main"),
    };
    let path = resolve_root_path(root, file);
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    uci_section_enabled(&text, sec_name)
}

fn legacy_lock_present(root: Option<&Path>, stack: OltControllerStack) -> Option<String> {
    let rel = match stack {
        OltControllerStack::ZteFttrd => LEGACY_FTTRD_LOCK_DIR,
        OltControllerStack::ZwrtOlt => LEGACY_ZWRT_OLT_LOCK_DIR,
        OltControllerStack::ZteMiniolt => return None,
    };
    let path = resolve_root_path(root, rel);
    if !path.exists() {
        return None;
    }
    let pid_file = path.join("pid");
    if let Ok(raw) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if !pid_is_alive(pid) {
                return None;
            }
        }
    }
    Some(rel.to_string())
}

fn dt_has_companion_fttr(dt_base_dir: &Path) -> bool {
    let eth_dir = dt_base_dir.join("soc/ethernet@19000000");
    if eth_dir.join("zte,companion-fttr").exists() || eth_dir.join("zte,companion-miniolt").exists()
    {
        return true;
    }
    let soc_dir = dt_base_dir.join("soc");
    if let Ok(entries) = fs::read_dir(&soc_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && (p.join("zte,companion-fttr").exists()
                    || p.join("zte,companion-miniolt").exists())
            {
                return true;
            }
        }
    }
    false
}

/// Enforce runtime DTB board FTTR gate (`zte,companion-fttr` or `zte,companion-miniolt`).
pub fn check_board_supports_fttr(root: Option<&Path>) -> Result<(), OltOwnershipError> {
    let dt_roots = ["/proc/device-tree", "/sys/firmware/devicetree/base"];
    let mut compat_found: Option<(String, &str)> = None;
    for base in dt_roots {
        let p = resolve_root_path(root, &format!("{base}/compatible"));
        if let Ok(bytes) = fs::read(p) {
            let joined = bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(",");
            compat_found = Some((joined, base));
            break;
        }
    }

    let Some((compat, dt_base)) = compat_found else {
        return Ok(());
    };
    let dt_base_dir = resolve_root_path(root, dt_base);
    if dt_has_companion_fttr(&dt_base_dir) {
        return Ok(());
    }
    let lower = compat.to_ascii_lowercase();
    let board_id = if lower.contains("g100p-17n6") {
        "g100p-17n6"
    } else if lower.contains("g100p-17n3") {
        "g100p-17n3-256m"
    } else if lower.contains("g100s-17n3") {
        "g100s-17n3"
    } else {
        compat.split(',').next().unwrap_or("unknown")
    };
    Err(OltOwnershipError::BoardUnsupported {
        board_id: board_id.to_string(),
        reason: "当前运行 DTB 未启用 zte,companion-fttr 或 zte,companion-miniolt，下行 FTTR 不可用"
            .to_string(),
    })
}

/// Assert no competing live OLT owner holds `/var/lock/ferro-olt-owner.lock` or legacy locks.
/// Used by one-shot hardware write commands (such as `reg-poke`) before touching `/dev/peripheral`.
pub fn assert_no_competing_owner_with_root(
    root: Option<&Path>,
    requested: OltControllerStack,
) -> Result<(), OltOwnershipError> {
    check_board_supports_fttr(root)?;

    for other in OltControllerStack::all() {
        if other != requested {
            if let Some(lock_path) = legacy_lock_present(root, other) {
                return Err(OltOwnershipError::LegacyLockConflict {
                    requested,
                    competing: other,
                    lock_path,
                });
            }
        }
    }

    let lock_path = resolve_root_path(root, OLT_OWNER_LOCK_PATH);
    let flock_path = flock_path_for(&lock_path);
    let _flock = FileLock::lock(&flock_path)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
    if let Ok(text) = fs::read_to_string(&lock_path) {
        if let Some(cur) = OltOwnerRecord::decode(&text) {
            if cur.owner != requested && pid_is_alive_under(root, cur.pid) {
                return Err(OltOwnershipError::OwnerConflict {
                    requested,
                    current_owner: cur.owner,
                    holder_pid: cur.pid,
                    peripheral_device: cur.peripheral_device,
                });
            }
        } else {
            return Err(OltOwnershipError::IoError(format!(
                "现有 OLT 独占锁无法解析 ({})",
                lock_path.display()
            )));
        }
    }
    Ok(())
}

/// Atomically acquire `/var/lock/ferro-olt-owner.lock` for `requested` under `FERRO_OLT_OWNER_FLOCK`.
pub fn acquire_olt_ownership_with_root(
    root: Option<&Path>,
    requested: OltControllerStack,
    pid: u32,
    check_config_conflicts: bool,
) -> Result<OltOwnerGuard, OltOwnershipError> {
    let lock_path = resolve_root_path(root, OLT_OWNER_LOCK_PATH);
    acquire_olt_ownership_at(root, &lock_path, requested, pid, check_config_conflicts, true)
}

fn acquire_olt_ownership_at(
    root: Option<&Path>,
    lock_path: &Path,
    requested: OltControllerStack,
    pid: u32,
    check_config_conflicts: bool,
    check_legacy_locks: bool,
) -> Result<OltOwnerGuard, OltOwnershipError> {
    check_board_supports_fttr(root)?;

    if check_config_conflicts {
        let competing: Vec<OltControllerStack> = OltControllerStack::all()
            .into_iter()
            .filter(|&s| s != requested && uci_stack_enabled(root, s))
            .collect();
        if !competing.is_empty() {
            return Err(OltOwnershipError::CompetingStackEnabledInConfig {
                requested,
                competing,
            });
        }
    }

    if check_legacy_locks {
        for other in OltControllerStack::all() {
            if other != requested {
                if let Some(legacy_path) = legacy_lock_present(root, other) {
                    return Err(OltOwnershipError::LegacyLockConflict {
                        requested,
                        competing: other,
                        lock_path: legacy_path,
                    });
                }
            }
        }
    }

    let flock_path = flock_path_for(lock_path);
    let _flock = FileLock::lock(&flock_path)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;

    if lock_path.exists() {
        let text = fs::read_to_string(lock_path)
            .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
        let Some(cur) = OltOwnerRecord::decode(&text) else {
            return Err(OltOwnershipError::IoError(
                "现有 OLT 独占锁无法解析或清理，拒绝抢占 /dev/peripheral".to_string(),
            ));
        };
        if pid_is_alive_under(root, cur.pid) {
            if !(cur.owner == requested && cur.pid == pid) {
                return Err(OltOwnershipError::OwnerConflict {
                    requested,
                    current_owner: cur.owner,
                    holder_pid: cur.pid,
                    peripheral_device: cur.peripheral_device,
                });
            }
        } else {
            // Holder PID is dead or zombie: reclaim cleanly under `FERRO_OLT_OWNER_FLOCK`.
            let _ = fs::remove_file(lock_path);
        }
    }

    let rec = OltOwnerRecord {
        owner: requested,
        pid,
        peripheral_device: OLT_PERIPHERAL_DEV_PATH.to_string(),
        acquired_at_sec: current_unix_secs(),
    };
    let encoded = rec.encode();
    atomic_io::write_atomic_str(lock_path, &encoded, 0o644)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;

    Ok(OltOwnerGuard {
        lock_path: lock_path.to_path_buf(),
        flock_path,
        record: rec,
    })
}

/// Acquire `/var/lock/ferro-olt-owner.lock` for `zwrt-olt` under an explicit sysroot.
pub fn acquire_zwrt_olt_ownership_with_root(
    root: Option<&Path>,
    pid: u32,
    check_config_conflicts: bool,
) -> Result<OltOwnerGuard, OltOwnershipError> {
    acquire_olt_ownership_with_root(
        root,
        OltControllerStack::ZwrtOlt,
        pid,
        check_config_conflicts,
    )
}

/// Outcome of `owner-lock check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckStatus {
    Free,
    OwnedBySelf(u32),
    ReclaimedStale { prev_owner: OltControllerStack, prev_pid: u32 },
}

/// Check under `FERRO_OLT_OWNER_FLOCK` whether `requested` is allowed to proceed
/// (start OR stop/teardown hardware). Reclaims verified dead/zombie competitor locks;
/// fails closed on live competitors or corrupt lockfiles.
pub fn cli_check_owner_lock(
    root: Option<&Path>,
    lock_path_override: Option<&Path>,
    requested: OltControllerStack,
    check_config_conflicts: bool,
) -> Result<CheckStatus, OltOwnershipError> {
    if check_config_conflicts {
        let competing: Vec<OltControllerStack> = OltControllerStack::all()
            .into_iter()
            .filter(|&s| s != requested && uci_stack_enabled(root, s))
            .collect();
        if !competing.is_empty() {
            return Err(OltOwnershipError::CompetingStackEnabledInConfig {
                requested,
                competing,
            });
        }
    }

    let lock_path = match lock_path_override {
        Some(p) => p.to_path_buf(),
        None => resolve_root_path(root, OLT_OWNER_LOCK_PATH),
    };
    let flock_path = flock_path_for(&lock_path);
    let _flock = FileLock::lock(&flock_path)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;

    if !lock_path.exists() {
        return Ok(CheckStatus::Free);
    }
    let text = fs::read_to_string(&lock_path)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
    let Some(cur) = OltOwnerRecord::decode(&text) else {
        return Err(OltOwnershipError::IoError(format!(
            "现有 OLT 独占锁无法解析 ({})",
            lock_path.display()
        )));
    };
    if cur.owner == requested {
        return Ok(CheckStatus::OwnedBySelf(cur.pid));
    }
    if pid_is_alive_under(root, cur.pid) {
        return Err(OltOwnershipError::OwnerConflict {
            requested,
            current_owner: cur.owner,
            holder_pid: cur.pid,
            peripheral_device: cur.peripheral_device,
        });
    }
    let _ = fs::remove_file(&lock_path);
    Ok(CheckStatus::ReclaimedStale {
        prev_owner: cur.owner,
        prev_pid: cur.pid,
    })
}

/// Persistently acquire `OLT_OWNER_LOCK_PATH` for an external daemon PID (does NOT auto-remove on CLI exit).
pub fn cli_acquire_owner_lock(
    root: Option<&Path>,
    lock_path_override: Option<&Path>,
    requested: OltControllerStack,
    pid: u32,
    check_config_conflicts: bool,
) -> Result<OltOwnerRecord, OltOwnershipError> {
    let lock_path = match lock_path_override {
        Some(p) => p.to_path_buf(),
        None => resolve_root_path(root, OLT_OWNER_LOCK_PATH),
    };
    let guard = acquire_olt_ownership_at(
        root,
        &lock_path,
        requested,
        pid,
        check_config_conflicts,
        false,
    )?;
    let rec = guard.record.clone();
    std::mem::forget(guard);
    Ok(rec)
}

/// Safely release `OLT_OWNER_LOCK_PATH` under `FERRO_OLT_OWNER_FLOCK` if owned by `requested`
/// (and either matching `pid` or holder PID is no longer alive). Never removes a competitor's lock.
pub fn cli_release_owner_lock(
    root: Option<&Path>,
    lock_path_override: Option<&Path>,
    requested: OltControllerStack,
    pid: Option<u32>,
) -> Result<bool, OltOwnershipError> {
    let lock_path = match lock_path_override {
        Some(p) => p.to_path_buf(),
        None => resolve_root_path(root, OLT_OWNER_LOCK_PATH),
    };
    let flock_path = flock_path_for(&lock_path);
    let _flock = FileLock::lock(&flock_path)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;

    if !lock_path.exists() {
        return Ok(false);
    }
    let text = fs::read_to_string(&lock_path)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
    let Some(cur) = OltOwnerRecord::decode(&text) else {
        return Ok(false);
    };
    if cur.owner != requested {
        return Ok(false);
    }
    let may_release = match pid {
        Some(p) => cur.pid == p || !pid_is_alive_under(root, cur.pid),
        None => !pid_is_alive_under(root, cur.pid),
    };
    if !may_release {
        return Ok(false);
    }
    let _ = fs::remove_file(&lock_path);
    Ok(true)
}

/// Gate-checked hardware quiesce under `FERRO_OLT_OWNER_FLOCK`.
/// Refuses ALL hardware writes when a live competitor owns `/var/lock/ferro-olt-owner.lock`;
/// fast-exits without sysfs writes when `miniolt_power == 0` and no lock is held.
pub fn cli_quiesce_owner_lock(
    root: Option<&Path>,
    lock_path_override: Option<&Path>,
    requested: OltControllerStack,
    pid: Option<u32>,
) -> Result<bool, OltOwnershipError> {
    let lock_path = match lock_path_override {
        Some(p) => p.to_path_buf(),
        None => resolve_root_path(root, OLT_OWNER_LOCK_PATH),
    };
    let flock_path = flock_path_for(&lock_path);
    let _flock = FileLock::lock(&flock_path)
        .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;

    let mut own_lock_exists = false;
    if lock_path.exists() {
        let text = fs::read_to_string(&lock_path)
            .map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
        let Some(cur) = OltOwnerRecord::decode(&text) else {
            return Err(OltOwnershipError::IoError(format!(
                "现有 OLT 独占锁无法解析 ({})",
                lock_path.display()
            )));
        };
        if cur.owner != requested && pid_is_alive_under(root, cur.pid) {
            return Err(OltOwnershipError::OwnerConflict {
                requested,
                current_owner: cur.owner,
                holder_pid: cur.pid,
                peripheral_device: cur.peripheral_device,
            });
        }
        if cur.owner == requested {
            own_lock_exists = true;
        } else {
            let _ = fs::remove_file(&lock_path);
        }
    }

    // Fast-exit when hardware power is already 0 and no own lock needs cleanup.
    let spi_devices = resolve_root_path(root, "/sys/bus/spi/devices");
    let mut power_paths = Vec::new();
    let mut ctrl_paths = Vec::new();
    if let Ok(rd) = fs::read_dir(&spi_devices) {
        for entry in rd.flatten() {
            let d = entry.path();
            let pwr = d.join("miniolt_power");
            if pwr.exists() {
                power_paths.push(pwr);
            }
            let ctrl = d.join("fttr_ctrl");
            if ctrl.exists() {
                ctrl_paths.push(ctrl);
            }
        }
    }
    let spi_drv = resolve_root_path(root, "/sys/bus/spi/drivers/zx279201");
    if let Ok(rd) = fs::read_dir(&spi_drv) {
        for entry in rd.flatten() {
            let ctrl = entry.path().join("fttr_ctrl");
            if ctrl.exists() && !ctrl_paths.iter().any(|p| p == &ctrl) {
                ctrl_paths.push(ctrl);
            }
        }
    }

    let power_all_off = !power_paths.is_empty()
        && power_paths
            .iter()
            .all(|p| fs::read_to_string(p).ok().as_deref().map(str::trim) == Some("0"));
    if power_all_off && !own_lock_exists {
        return Ok(false);
    }

    for ctrl in &ctrl_paths {
        let _ = fs::write(ctrl, "tx_disable=1\n");
    }
    for rel in [
        "/sys/class/net/fttr0/device/fttr_gem_list",
        "/sys/class/net/fttr0/fttr_gem_list",
    ] {
        let p = resolve_root_path(root, rel);
        if p.exists() {
            let _ = fs::write(&p, "\n");
        }
    }
    for (rel, val) in [
        ("/sys/class/net/fttr0/device/fttr_enable", "0\n"),
        ("/sys/devices/platform/soc/19000000.ethernet/fttr_enable", "0\n"),
        ("/sys/class/net/fttr0/device/fttr_onu_mask", "0x00000000\n"),
        ("/sys/class/leds/green:fttr/brightness", "0\n"),
    ] {
        let p = resolve_root_path(root, rel);
        if p.exists() {
            let _ = fs::write(&p, val);
        }
    }
    for pwr in &power_paths {
        if fs::read_to_string(pwr).ok().as_deref().map(str::trim) != Some("0") {
            let _ = fs::write(pwr, "0\n");
        }
    }
    if own_lock_exists {
        let can_rm = if let Ok(text) = fs::read_to_string(&lock_path) {
            if let Some(cur) = OltOwnerRecord::decode(&text) {
                cur.owner == requested
                    && match pid {
                        Some(p) => cur.pid == p || !pid_is_alive_under(root, cur.pid),
                        None => !pid_is_alive_under(root, cur.pid),
                    }
            } else {
                false
            }
        } else {
            false
        };
        if can_rm {
            let _ = fs::remove_file(&lock_path);
        }
    }
    Ok(true)
}

/// CLI entrypoint for `zwrt-olt owner-lock <check|acquire|release|quiesce> --stack <...> [--pid <pid>] [--root <dir>]`.
pub fn run_owner_lock_cli(args: &[&str]) -> i32 {
    let Some(&action) = args.first() else {
        eprintln!(
            "用法: zwrt-olt owner-lock <check|acquire|release|quiesce> --stack <zwrt-olt|zte-fttrd|zte-miniolt> [--pid <pid>] [--root <dir>]"
        );
        return 2;
    };
    if matches!(action, "-h" | "--help" | "help") {
        println!(
            "用法: zwrt-olt owner-lock <check|acquire|release|quiesce> --stack <zwrt-olt|zte-fttrd|zte-miniolt> [--pid <pid>] [--root <dir>]"
        );
        return 0;
    }

    let mut stack: Option<OltControllerStack> = None;
    let mut pid: Option<u32> = None;
    let mut root: Option<PathBuf> = env_sysroot();
    let mut lock_override: Option<PathBuf> = None;
    let mut check_config = false;

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if let Some(v) = a.strip_prefix("--stack=") {
            stack = OltControllerStack::parse(v);
            i += 1;
        } else if let Some(v) = a.strip_prefix("--pid=") {
            pid = v.parse::<u32>().ok();
            i += 1;
        } else if let Some(v) = a.strip_prefix("--root=") {
            root = Some(PathBuf::from(v));
            i += 1;
        } else if let Some(v) = a.strip_prefix("--lock-path=") {
            lock_override = Some(PathBuf::from(v));
            i += 1;
        } else {
            match a {
                "--stack" => {
                    let Some(&v) = args.get(i + 1) else {
                        eprintln!("owner-lock: --stack 缺少控制栈名称");
                        return 2;
                    };
                    stack = OltControllerStack::parse(v);
                    i += 2;
                }
                "--pid" => {
                    let Some(&v) = args.get(i + 1) else {
                        eprintln!("owner-lock: --pid 缺少进程号");
                        return 2;
                    };
                    match v.parse::<u32>() {
                        Ok(p) if p > 0 => pid = Some(p),
                        _ => {
                            eprintln!("owner-lock: 无效 --pid '{v}'");
                            return 2;
                        }
                    }
                    i += 2;
                }
                "--root" => {
                    let Some(&v) = args.get(i + 1) else {
                        eprintln!("owner-lock: --root 缺少路径");
                        return 2;
                    };
                    root = Some(PathBuf::from(v));
                    i += 2;
                }
                "--lock-path" => {
                    let Some(&v) = args.get(i + 1) else {
                        eprintln!("owner-lock: --lock-path 缺少路径");
                        return 2;
                    };
                    lock_override = Some(PathBuf::from(v));
                    i += 2;
                }
                "--check-config" => {
                    check_config = true;
                    i += 1;
                }
                other => {
                    eprintln!("owner-lock: 未知参数 '{other}'");
                    return 2;
                }
            }
        }
    }

    let Some(requested) = stack else {
        eprintln!("owner-lock: 必须通过 --stack 指定 zwrt-olt|zte-fttrd|zte-miniolt");
        return 2;
    };

    if lock_override.is_none() && root.is_none() {
        if let Ok(env_lock) = std::env::var("OLT_OWNER_LOCK") {
            let trimmed = env_lock.trim();
            if !trimmed.is_empty() && trimmed != OLT_OWNER_LOCK_PATH {
                lock_override = Some(PathBuf::from(trimmed));
            }
        }
    }

    match action {
        "check" => match cli_check_owner_lock(
            root.as_deref(),
            lock_override.as_deref(),
            requested,
            check_config,
        ) {
            Ok(CheckStatus::Free) => {
                println!("{{\"ok\":true,\"action\":\"check\",\"stack\":\"{}\",\"status\":\"free\"}}", requested.as_str());
                0
            }
            Ok(CheckStatus::OwnedBySelf(p)) => {
                println!("{{\"ok\":true,\"action\":\"check\",\"stack\":\"{}\",\"status\":\"owned_by_self\",\"pid\":{p}}}", requested.as_str());
                0
            }
            Ok(CheckStatus::ReclaimedStale { prev_owner, prev_pid }) => {
                println!(
                    "{{\"ok\":true,\"action\":\"check\",\"stack\":\"{}\",\"status\":\"reclaimed_stale\",\"prev_owner\":\"{}\",\"prev_pid\":{prev_pid}}}",
                    requested.as_str(),
                    prev_owner.as_str()
                );
                0
            }
            Err(e) => {
                eprintln!("{}: {e}", e.error_code());
                1
            }
        },
        "acquire" => {
            let target_pid = pid.unwrap_or_else(std::process::id);
            match cli_acquire_owner_lock(
                root.as_deref(),
                lock_override.as_deref(),
                requested,
                target_pid,
                check_config,
            ) {
                Ok(rec) => {
                    println!(
                        "{{\"ok\":true,\"action\":\"acquire\",\"owner\":\"{}\",\"pid\":{}}}",
                        rec.owner.as_str(),
                        rec.pid
                    );
                    0
                }
                Err(e) => {
                    eprintln!("{}: {e}", e.error_code());
                    1
                }
            }
        }
        "release" => match cli_release_owner_lock(
            root.as_deref(),
            lock_override.as_deref(),
            requested,
            pid,
        ) {
            Ok(released) => {
                println!(
                    "{{\"ok\":true,\"action\":\"release\",\"stack\":\"{}\",\"released\":{released}}}",
                    requested.as_str()
                );
                0
            }
            Err(e) => {
                eprintln!("{}: {e}", e.error_code());
                1
            }
        },
        "quiesce" => match cli_quiesce_owner_lock(
            root.as_deref(),
            lock_override.as_deref(),
            requested,
            pid,
        ) {
            Ok(quiesced) => {
                println!(
                    "{{\"ok\":true,\"action\":\"quiesce\",\"stack\":\"{}\",\"quiesced\":{quiesced}}}",
                    requested.as_str()
                );
                0
            }
            Err(e) => {
                eprintln!("{}: {e}", e.error_code());
                1
            }
        },
        other => {
            eprintln!("owner-lock: 未知动作 '{other}' (期望 check|acquire|release|quiesce)");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "zwrt-olt-owner-lock-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn write(&self, rel: &str, data: &[u8]) {
            let full = self.0.join(rel.trim_start_matches('/'));
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, data).unwrap();
        }

        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.0.join(rel.trim_start_matches('/'))).unwrap();
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn p007_zwrt_olt_rejects_live_zte_fttrd_and_miniolt_owner_conflict() {
        let root = TempRoot::new("conflict");
        let live_pid = std::process::id();

        // 1. Live `zte-fttrd` owns `/var/lock/ferro-olt-owner.lock`
        root.write(
            OLT_OWNER_LOCK_PATH,
            format!(
                "owner=zte-fttrd\npid={live_pid}\nperipheral=/dev/peripheral\nacquired_at=100\n"
            )
            .as_bytes(),
        );
        let err = acquire_zwrt_olt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err.error_code(), "OLT_OWNER_CONFLICT");
        assert!(matches!(
            err,
            OltOwnershipError::OwnerConflict {
                requested: OltControllerStack::ZwrtOlt,
                current_owner: OltControllerStack::ZteFttrd,
                holder_pid,
                ..
            } if holder_pid == live_pid
        ));

        // 2. Live `zte-miniolt` owns `/var/lock/ferro-olt-owner.lock`
        root.write(
            OLT_OWNER_LOCK_PATH,
            format!(
                "owner=zte-miniolt\npid={live_pid}\nperipheral=/dev/peripheral\nacquired_at=101\n"
            )
            .as_bytes(),
        );
        let err2 = acquire_zwrt_olt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err2.error_code(), "OLT_OWNER_CONFLICT");
        assert!(matches!(
            err2,
            OltOwnershipError::OwnerConflict {
                current_owner: OltControllerStack::ZteMiniolt,
                ..
            }
        ));
    }

    #[test]
    fn p007_zwrt_olt_rejects_legacy_lock_and_competing_uci_enabled() {
        let root = TempRoot::new("legacy-uci");
        let live_pid = std::process::id();

        // Competing UCI enabled (`zte_fttr`)
        root.write(
            "/etc/config/zte_fttr",
            b"config fttr 'global'\n\toption enabled '1'\n",
        );
        let err_uci =
            acquire_zwrt_olt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err_uci.error_code(), "OLT_COMPETING_STACK_ENABLED");

        // Disable competing UCI, place legacy `/var/lock/zte-fttr.lock`
        root.write(
            "/etc/config/zte_fttr",
            b"config fttr 'global'\n\toption enabled '0'\n",
        );
        root.mkdir(LEGACY_FTTRD_LOCK_DIR);
        let err_legacy =
            acquire_zwrt_olt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err_legacy.error_code(), "OLT_LEGACY_LOCK_CONFLICT");
    }

    #[test]
    fn p007_zwrt_olt_recovers_stale_dead_pid_and_releases_on_drop() {
        let root = TempRoot::new("stale-release");
        let live_pid = std::process::id();

        // Write a stale lock from a guaranteed non-existent PID
        root.write(
            OLT_OWNER_LOCK_PATH,
            b"owner=zte-fttrd\npid=999999\nperipheral=/dev/peripheral\nacquired_at=1\n",
        );

        let lock_file = resolve_root_path(Some(&root.0), OLT_OWNER_LOCK_PATH);
        {
            let guard = acquire_zwrt_olt_ownership_with_root(Some(&root.0), live_pid, true)
                .expect("stale dead PID lock must be recovered");
            assert_eq!(guard.record().owner, OltControllerStack::ZwrtOlt);
            assert_eq!(guard.record().pid, live_pid);
            let raw = fs::read_to_string(&lock_file).unwrap();
            assert!(raw.contains("owner=zwrt-olt\n"));
            assert!(raw.contains("peripheral=/dev/peripheral\n"));

            // While held, `zte-fttrd` cannot steal ownership
            let conflict = acquire_olt_ownership_with_root(
                Some(&root.0),
                OltControllerStack::ZteFttrd,
                live_pid,
                false,
            )
            .unwrap_err();
            assert_eq!(conflict.error_code(), "OLT_OWNER_CONFLICT");
        }

        // After RAII Drop, lock file is cleanly removed and handoff succeeds
        assert!(!lock_file.exists());
        let handoff = acquire_olt_ownership_with_root(
            Some(&root.0),
            OltControllerStack::ZteFttrd,
            live_pid,
            false,
        )
        .expect("clean handoff after release must succeed");
        assert_eq!(handoff.record().owner, OltControllerStack::ZteFttrd);
    }

    #[test]
    fn p007_zwrt_olt_gates_by_runtime_dtb_companion_fttr_and_reg_poke_competing_owner() {
        let root = TempRoot::new("board-17n6-dtb");
        let live_pid = std::process::id();

        // 1. G100P-17N6 booted on older DTB WITHOUT zte,companion-fttr -> blocked
        root.write(
            "/proc/device-tree/compatible",
            b"zte,g100p-17n6\0zte,zx279133\0",
        );
        let err = acquire_zwrt_olt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err.error_code(), "FTTR_BOARD_UNSUPPORTED");

        // 2. G100P-17N6 booted on v4.2.2+ DTB WITH zte,companion-fttr -> allowed!
        root.write(
            "/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr",
            b"",
        );
        let guard_n6 = acquire_zwrt_olt_ownership_with_root(Some(&root.0), live_pid, true)
            .expect("g100p-17n6 with zte,companion-fttr DTB must acquire lock cleanly");
        assert_eq!(guard_n6.record().owner, OltControllerStack::ZwrtOlt);
        drop(guard_n6);

        // 2b. G100P-17N6 WITH zte,companion-miniolt only -> also allowed!
        let root_mini = TempRoot::new("board-17n6-miniolt");
        root_mini.write(
            "/proc/device-tree/compatible",
            b"zte,g100p-17n6\0zte,zx279133\0",
        );
        root_mini.write(
            "/proc/device-tree/soc/ethernet@19000000/zte,companion-miniolt",
            b"",
        );
        let guard_mini = acquire_zwrt_olt_ownership_with_root(Some(&root_mini.0), live_pid, true)
            .expect("g100p-17n6 with zte,companion-miniolt DTB must acquire lock cleanly");
        drop(guard_mini);

        // 3. Switch fixture to 17N3 with `zte,companion-fttr`, verify reg-poke guard catches competing owner
        let root_ok = TempRoot::new("reg-poke-guard");
        root_ok.write(
            "/proc/device-tree/compatible",
            b"zte,g100s-17n3\0zte,zx279133\0",
        );
        root_ok.write(
            "/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr",
            b"",
        );
        root_ok.write(
            OLT_OWNER_LOCK_PATH,
            format!(
                "owner=zte-fttrd\npid={live_pid}\nperipheral=/dev/peripheral\nacquired_at=200\n"
            )
            .as_bytes(),
        );
        let err_poke =
            assert_no_competing_owner_with_root(Some(&root_ok.0), OltControllerStack::ZwrtOlt)
                .unwrap_err();
        assert_eq!(err_poke.error_code(), "OLT_OWNER_CONFLICT");
    }

    #[test]
    fn wave2_live_fttrd_blocks_zwrt_olt_start_stop_and_quiesce_without_touching_laser() {
        let root = TempRoot::new("fttrd-blocks-zwrt");
        let live_pid = std::process::id();
        root.write(
            "/sys/bus/spi/devices/spi1.0/fttr_ctrl",
            b"tx_disable=0\n",
        );
        root.write("/sys/bus/spi/devices/spi1.0/miniolt_power", b"1\n");

        // `zte-fttrd` acquires owner lock via CLI
        let rec = cli_acquire_owner_lock(
            Some(&root.0),
            None,
            OltControllerStack::ZteFttrd,
            live_pid,
            false,
        )
        .unwrap();
        assert_eq!(rec.owner, OltControllerStack::ZteFttrd);

        // `zwrt-olt` check (used by BOTH start_service and stop_service) MUST reject!
        let chk_err =
            cli_check_owner_lock(Some(&root.0), None, OltControllerStack::ZwrtOlt, false)
                .unwrap_err();
        assert_eq!(chk_err.error_code(), "OLT_OWNER_CONFLICT");

        // `zwrt-olt` quiesce MUST refuse and leave laser/power untouched!
        let q_err = cli_quiesce_owner_lock(
            Some(&root.0),
            None,
            OltControllerStack::ZwrtOlt,
            None,
        )
        .unwrap_err();
        assert_eq!(q_err.error_code(), "OLT_OWNER_CONFLICT");
        assert_eq!(
            fs::read_to_string(root.0.join("sys/bus/spi/devices/spi1.0/fttr_ctrl")).unwrap(),
            "tx_disable=0\n"
        );
        assert_eq!(
            fs::read_to_string(root.0.join("sys/bus/spi/devices/spi1.0/miniolt_power")).unwrap(),
            "1\n"
        );

        // `zwrt-olt` release MUST NOT delete `zte-fttrd`'s lock!
        assert!(
            !cli_release_owner_lock(Some(&root.0), None, OltControllerStack::ZwrtOlt, None)
                .unwrap()
        );
        assert!(resolve_root_path(Some(&root.0), OLT_OWNER_LOCK_PATH).exists());

        // `zte-fttrd` releases its own lock -> `zwrt-olt` check now succeeds
        assert!(cli_release_owner_lock(
            Some(&root.0),
            None,
            OltControllerStack::ZteFttrd,
            Some(live_pid),
        )
        .unwrap());
        assert_eq!(
            cli_check_owner_lock(Some(&root.0), None, OltControllerStack::ZwrtOlt, false).unwrap(),
            CheckStatus::Free
        );
    }

    #[test]
    fn wave2_concurrent_three_stack_flock_race_yields_strictly_one_winner() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let root = TempRoot::new("3stack-race");
        let root_path = Arc::new(root.0.clone());
        let barrier = Arc::new(Barrier::new(3));
        let stacks = [
            (OltControllerStack::ZwrtOlt, 1001u32),
            (OltControllerStack::ZteFttrd, 1002u32),
            (OltControllerStack::ZteMiniolt, 1003u32),
        ];

        // Mark all 3 synthetic PIDs alive in `/proc/<pid>/status`
        for &(_, p) in &stacks {
            root.write(
                &format!("/proc/{p}/status"),
                b"Name:\toltd\nState:\tS (sleeping)\n",
            );
        }

        let mut handles = Vec::new();
        for (stack, pid) in stacks {
            let rp = Arc::clone(&root_path);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                cli_acquire_owner_lock(Some(&rp), None, stack, pid, false)
            }));
        }

        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        let conflicts: Vec<_> = results
            .iter()
            .filter(|r| matches!(r, Err(OltOwnershipError::OwnerConflict { .. })))
            .collect();
        assert_eq!(winners.len(), 1, "strictly 1 of 3 competing stacks may win");
        assert_eq!(conflicts.len(), 2, "other 2 stacks must get OLT_OWNER_CONFLICT");
        assert!(resolve_root_path(Some(&root.0), OLT_OWNER_FLOCK_PATH).exists());
    }

    #[test]
    fn wave2_zombie_pid_in_proc_status_is_cleanly_reclaimed() {
        let root = TempRoot::new("zombie-reclaim");
        let zombie_pid = std::process::id(); // live OS PID, overridden as zombie in sysroot `/proc/<pid>/status`!
        root.write(
            &format!("/proc/{zombie_pid}/status"),
            b"Name:\tzte-fttrd\nState:\tZ (zombie)\n",
        );
        root.write(
            OLT_OWNER_LOCK_PATH,
            format!(
                "owner=zte-fttrd\npid={zombie_pid}\nperipheral=/dev/peripheral\nacquired_at=500\n"
            )
            .as_bytes(),
        );

        // `check` reclaims zombie competitor cleanly
        let st =
            cli_check_owner_lock(Some(&root.0), None, OltControllerStack::ZwrtOlt, false).unwrap();
        assert_eq!(
            st,
            CheckStatus::ReclaimedStale {
                prev_owner: OltControllerStack::ZteFttrd,
                prev_pid: zombie_pid,
            }
        );
        assert!(!resolve_root_path(Some(&root.0), OLT_OWNER_LOCK_PATH).exists());

        // And `acquire` directly reclaims zombie too
        root.write(
            OLT_OWNER_LOCK_PATH,
            format!(
                "owner=zte-miniolt\npid={zombie_pid}\nperipheral=/dev/peripheral\nacquired_at=501\n"
            )
            .as_bytes(),
        );
        let rec = cli_acquire_owner_lock(
            Some(&root.0),
            None,
            OltControllerStack::ZwrtOlt,
            2020,
            false,
        )
        .unwrap();
        assert_eq!(rec.owner, OltControllerStack::ZwrtOlt);
        assert_eq!(rec.pid, 2020);
    }
}
