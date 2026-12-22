// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 Single OLT Owner Mutex Enforcement for `zte-miniolt` (P0-07).
//!
//! Wire-compatible with `zte-npu-ctl::fttr` and `zwrt-olt::owner_lock`
//! (`/var/lock/ferro-olt-owner.lock`). Prevents concurrent `/dev/peripheral`
//! laser and ZX279201/UX3326S control conflicts across `zte-miniolt`, `zwrt-olt`,
//! and `zte-fttrd`, and enforces runtime DTB `zte,companion-fttr` / `zte,companion-miniolt`
//! presence before granting hardware ownership.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zte_sys::libc_ffi::{kill, realtime_sec, ESRCH};
use zte_sys::uci::UciPackage;

/// Canonical shared lockfile arbitrating exclusive `/dev/peripheral` OLT laser/write ownership.
pub const OLT_OWNER_LOCK_PATH: &str = "/var/lock/ferro-olt-owner.lock";
/// Downstream optical/companion peripheral device protected by the single-owner mutex.
pub const OLT_PERIPHERAL_DEV_PATH: &str = "/dev/peripheral";

const LEGACY_FTTRD_LOCK_DIR: &str = "/var/lock/zte-fttr.lock";
const LEGACY_ZWRT_OLT_LOCK_DIR: &str = "/var/lock/zwrt-olt.lock";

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

/// Structured error returned when single-owner OLT mutex enforcement rejects startup/laser-enable.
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
                write!(f, "FTTR/OLT unsupported on board '{board_id}': {reason}")
            }
            Self::OwnerConflict {
                requested,
                current_owner,
                holder_pid,
                peripheral_device,
            } => write!(
                f,
                "cannot grant {} ownership of {}: exclusively held by {} (pid={}) at {}",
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
                    "cannot activate {}: competing OLT stack(s) enabled in UCI: {}",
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
                "cannot grant {} OLT lock: legacy lock for {} exists at {}",
                requested.as_str(),
                competing.as_str(),
                lock_path
            ),
            Self::IoError(msg) => write!(f, "OLT ownership lock I/O error: {msg}"),
        }
    }
}

impl std::error::Error for OltOwnershipError {}

/// RAII exclusive ownership guard for `/dev/peripheral` laser and OLT write control.
///
/// Automatically releases `OLT_OWNER_LOCK_PATH` on `Drop` if and only if this guard
/// still matches the recorded `(owner, pid)`.
#[derive(Debug)]
pub struct OltOwnerGuard {
    lock_path: PathBuf,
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

fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    err != ESRCH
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
    let pkg = UciPackage::parse(&text);
    pkg.sections.iter().any(|s| {
        s.name.as_deref() == Some(sec_name)
            && matches!(
                s.get("enabled"),
                Some("1" | "true" | "yes" | "on" | "enabled")
            )
    })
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
        reason: "running DTB does not advertise zte,companion-fttr or zte,companion-miniolt"
            .to_string(),
    })
}

fn check_preconditions(
    root: Option<&Path>,
    requested: OltControllerStack,
    check_config_conflicts: bool,
) -> Result<(), OltOwnershipError> {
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

    Ok(())
}

/// Atomically acquire `/var/lock/ferro-olt-owner.lock` for `zte-miniolt` daemon startup.
pub fn acquire_miniolt_ownership_with_root(
    root: Option<&Path>,
    pid: u32,
    check_config_conflicts: bool,
) -> Result<OltOwnerGuard, OltOwnershipError> {
    let requested = OltControllerStack::ZteMiniolt;
    check_preconditions(root, requested, check_config_conflicts)?;

    let lock_path = resolve_root_path(root, OLT_OWNER_LOCK_PATH);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
    }

    let rec = OltOwnerRecord {
        owner: requested,
        pid,
        peripheral_device: OLT_PERIPHERAL_DEV_PATH.to_string(),
        acquired_at_sec: realtime_sec(),
    };
    let encoded = rec.encode();

    for attempt in 0..2 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                if let Err(e) = file.write_all(encoded.as_bytes()).and_then(|_| file.sync_all()) {
                    let _ = fs::remove_file(&lock_path);
                    return Err(OltOwnershipError::IoError(e.to_string()));
                }
                return Ok(OltOwnerGuard {
                    lock_path,
                    record: rec,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let existing = fs::read_to_string(&lock_path)
                    .ok()
                    .and_then(|t| OltOwnerRecord::decode(&t));
                if let Some(cur) = existing {
                    if pid_is_alive(cur.pid) {
                        return Err(OltOwnershipError::OwnerConflict {
                            requested,
                            current_owner: cur.owner,
                            holder_pid: cur.pid,
                            peripheral_device: cur.peripheral_device,
                        });
                    }
                    if attempt == 0 {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                }
                return Err(OltOwnershipError::IoError(
                    "existing OLT owner lock could not be parsed or cleared".to_string(),
                ));
            }
            Err(e) => return Err(OltOwnershipError::IoError(e.to_string())),
        }
    }

    Err(OltOwnershipError::IoError(
        "failed to acquire OLT ownership lock after stale recovery".to_string(),
    ))
}

/// Verify or acquire single-owner lock for `zte-miniolt enable-laser`.
///
/// - Rejects unsupported DTBs (missing `zte,companion-fttr`/`zte,companion-miniolt`), competing UCI stacks, legacy locks,
///   and any live lock owned by `zte-fttrd` or `zwrt-olt`.
/// - If a live `zte-miniolt` supervisor already owns `/var/lock/ferro-olt-owner.lock`,
///   returns `Ok(None)` without disturbing or deleting the running supervisor's lock.
/// - Otherwise atomically acquires a scoped `OltOwnerGuard` (`Ok(Some(guard))`).
pub fn acquire_for_laser_enable_with_root(
    root: Option<&Path>,
    pid: u32,
    check_config_conflicts: bool,
) -> Result<Option<OltOwnerGuard>, OltOwnershipError> {
    match acquire_miniolt_ownership_with_root(root, pid, check_config_conflicts) {
        Ok(guard) => Ok(Some(guard)),
        Err(OltOwnershipError::OwnerConflict {
            current_owner: OltControllerStack::ZteMiniolt,
            ..
        }) => Ok(None),
        Err(other) => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "zte-miniolt-owner-lock-{tag}-{}-{id}",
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
    fn p007_miniolt_rejects_live_zte_fttrd_and_zwrt_olt_locks() {
        let root = TempRoot::new("conflict");
        let live_pid = std::process::id();

        root.write(
            OLT_OWNER_LOCK_PATH,
            format!(
                "owner=zte-fttrd\npid={live_pid}\nperipheral=/dev/peripheral\nacquired_at=10\n"
            )
            .as_bytes(),
        );
        let err = acquire_miniolt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err.error_code(), "OLT_OWNER_CONFLICT");
        assert!(matches!(
            err,
            OltOwnershipError::OwnerConflict {
                requested: OltControllerStack::ZteMiniolt,
                current_owner: OltControllerStack::ZteFttrd,
                ..
            }
        ));

        // Also blocked for enable-laser!
        let err_en = acquire_for_laser_enable_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err_en.error_code(), "OLT_OWNER_CONFLICT");

        // Live `zwrt-olt` also blocks `zte-miniolt`
        root.write(
            OLT_OWNER_LOCK_PATH,
            format!("owner=zwrt-olt\npid={live_pid}\nperipheral=/dev/peripheral\nacquired_at=11\n")
                .as_bytes(),
        );
        let err_zw =
            acquire_miniolt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err_zw.error_code(), "OLT_OWNER_CONFLICT");
        assert!(matches!(
            err_zw,
            OltOwnershipError::OwnerConflict {
                current_owner: OltControllerStack::ZwrtOlt,
                ..
            }
        ));
    }

    #[test]
    fn p007_miniolt_rejects_legacy_locks_competing_uci_and_missing_dtb_fttr() {
        let root = TempRoot::new("preconds");
        let live_pid = std::process::id();

        // 1. 17N6 board on older DTB WITHOUT zte,companion-fttr -> blocked
        root.write(
            "/proc/device-tree/compatible",
            b"zte,g100p-17n6\0zte,zx279133\0",
        );
        let err_b = acquire_miniolt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err_b.error_code(), "FTTR_BOARD_UNSUPPORTED");

        // 1b. 17N6 board on v4.2.2+ DTB WITH zte,companion-fttr -> allowed!
        root.write(
            "/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr",
            b"",
        );
        let guard_n6 = acquire_miniolt_ownership_with_root(Some(&root.0), live_pid, true)
            .expect("g100p-17n6 with zte,companion-fttr DTB must acquire lock cleanly");
        assert_eq!(guard_n6.record().owner, OltControllerStack::ZteMiniolt);
        drop(guard_n6);

        // 2. Valid 17N3 board, but competing UCI `zwrt-olt` enabled
        root.write(
            "/proc/device-tree/compatible",
            b"zte,g100s-17n3\0zte,zx279133\0",
        );
        root.write(
            "/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr",
            b"",
        );
        root.write(
            "/etc/config/zwrt-olt",
            b"config olt 'main'\n\toption enabled '1'\n",
        );
        let err_u = acquire_miniolt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err_u.error_code(), "OLT_COMPETING_STACK_ENABLED");

        // 3. Disable competing UCI, place legacy `/var/lock/zte-fttr.lock`
        root.write(
            "/etc/config/zwrt-olt",
            b"config olt 'main'\n\toption enabled '0'\n",
        );
        root.mkdir(LEGACY_FTTRD_LOCK_DIR);
        let err_l = acquire_miniolt_ownership_with_root(Some(&root.0), live_pid, true).unwrap_err();
        assert_eq!(err_l.error_code(), "OLT_LEGACY_LOCK_CONFLICT");
    }

    #[test]
    fn p007_miniolt_recovers_stale_lock_and_allows_same_stack_laser_enable() {
        let root = TempRoot::new("stale-same-stack");
        let live_pid = std::process::id();

        root.write(
            OLT_OWNER_LOCK_PATH,
            b"owner=zwrt-olt\npid=999999\nperipheral=/dev/peripheral\nacquired_at=1\n",
        );
        let lock_file = resolve_root_path(Some(&root.0), OLT_OWNER_LOCK_PATH);

        {
            let daemon_guard = acquire_miniolt_ownership_with_root(Some(&root.0), live_pid, true)
                .expect("stale dead lock must be recovered");
            assert_eq!(daemon_guard.record().owner, OltControllerStack::ZteMiniolt);

            // While `zte-miniolt` daemon owns the lock, same-stack `enable-laser` succeeds with Ok(None)
            // and MUST NOT delete the daemon's lock on exit.
            let sub = acquire_for_laser_enable_with_root(Some(&root.0), live_pid, true)
                .expect("same-stack laser enable must succeed while miniolt owns lock");
            assert!(sub.is_none());
            drop(sub);
            assert!(lock_file.exists(), "daemon lock must remain intact");
        }

        // Daemon exited -> lock removed cleanly
        assert!(!lock_file.exists());
    }
}
