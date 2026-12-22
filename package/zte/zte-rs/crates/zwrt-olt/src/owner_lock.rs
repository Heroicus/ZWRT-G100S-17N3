// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 Single OLT Owner Mutex Enforcement for `zwrt-olt` (P0-07).
//!
//! Wire-compatible with `zte-npu-ctl::fttr` (`/var/lock/ferro-olt-owner.lock`).
//! Prevents concurrent `/dev/peripheral` laser and ZX279201/UX3326S register writes
//! between `zwrt-olt`, `zte-fttrd`, and `zte-miniolt`, and enforces runtime DTB
//! `zte,companion-fttr` / `zte,companion-miniolt` presence before granting hardware ownership.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical shared lockfile arbitrating exclusive `/dev/peripheral` OLT laser/write ownership.
pub const OLT_OWNER_LOCK_PATH: &str = "/var/lock/ferro-olt-owner.lock";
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

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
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

#[cfg(not(unix))]
fn pid_is_alive(pid: u32) -> bool {
    pid != 0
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
    if let Ok(text) = fs::read_to_string(&lock_path) {
        if let Some(cur) = OltOwnerRecord::decode(&text) {
            if cur.owner != requested && pid_is_alive(cur.pid) {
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

/// Atomically acquire `/var/lock/ferro-olt-owner.lock` for `requested`.
pub fn acquire_olt_ownership_with_root(
    root: Option<&Path>,
    requested: OltControllerStack,
    pid: u32,
    check_config_conflicts: bool,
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
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
    }

    let rec = OltOwnerRecord {
        owner: requested,
        pid,
        peripheral_device: OLT_PERIPHERAL_DEV_PATH.to_string(),
        acquired_at_sec: current_unix_secs(),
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
                    "现有 OLT 独占锁无法解析或清理，拒绝抢占 /dev/peripheral".to_string(),
                ));
            }
            Err(e) => return Err(OltOwnershipError::IoError(e.to_string())),
        }
    }

    Err(OltOwnershipError::IoError(
        "清理失效 OLT 锁后仍未能原子获取 /var/lock/ferro-olt-owner.lock".to_string(),
    ))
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
}
