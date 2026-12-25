// SPDX-License-Identifier: GPL-2.0-only
//! Persistent & runtime restore state management, state locking, and atomic reconcile counter.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::manifest::{
    is_valid_pkg_name, PkgItemState, PkgItemStatus, PkgRestoreState, RestoreOverallState,
    TerminalReason, PKG_RESTORE_MANIFEST_REL_PATH, PKG_RESTORE_STATE_REL_PATH,
    PKG_RESTORE_STATUS_RUN_PATH,
};

pub const PKG_RESTORE_STATE_LOCK_REL_PATH: &str = "var/lock/ferro-pkg-state.lock";
pub const RECONCILE_GEN_PATH: &str = "/run/ferro/reconcile-apps.gen";
pub const RECONCILE_GEN_REL_PATH: &str = "run/ferro/reconcile-apps.gen";
pub const RECONCILE_GEN_LOCK_REL_PATH: &str = "run/ferro/.reconcile-apps.gen.lock";

pub const LEGACY_WORLD_REL_PATH: &str = "etc/backup/user_world_packages.txt";
pub const LEGACY_INSTALLED_REL_PATH: &str = "etc/backup/installed_packages.txt";
pub const LEGACY_DONE_REL_PATH: &str = "etc/backup/restore-user-packages.done";
pub const LEGACY_FAILED_REL_PATH: &str = "etc/backup/restore-user-packages.failed";
pub const LEGACY_SKIPPED_REL_PATH: &str = "etc/backup/upgrade-preserved-skipped.txt";
pub const LEGACY_DISABLED_SERVICES_REL_PATH: &str = "etc/backup/legacy-disabled-services.txt";

pub const PREINIT_USER_REMOVED_REASON: &str = "user_removed_preinit";

/// Join `sysroot` with an absolute or relative target path safely.
pub fn resolve_sysroot(sysroot: &Path, path: &str) -> PathBuf {
    let rel = path.trim_start_matches('/');
    if rel.is_empty() {
        sysroot.to_path_buf()
    } else {
        sysroot.join(rel)
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn persistent_state_path(sysroot: &Path) -> PathBuf {
    resolve_sysroot(sysroot, PKG_RESTORE_STATE_REL_PATH)
}

pub fn runtime_status_path(sysroot: &Path) -> PathBuf {
    resolve_sysroot(sysroot, PKG_RESTORE_STATUS_RUN_PATH)
}

pub fn state_lock_path(sysroot: &Path) -> PathBuf {
    resolve_sysroot(sysroot, PKG_RESTORE_STATE_LOCK_REL_PATH)
}

/// Returns `true` if a v1 manifest or active legacy package list exists under `sysroot`.
pub fn has_pending_manifest_or_legacy(sysroot: &Path) -> bool {
    if resolve_sysroot(sysroot, PKG_RESTORE_MANIFEST_REL_PATH).is_file() {
        return true;
    }
    if resolve_sysroot(sysroot, LEGACY_DONE_REL_PATH).is_file() {
        return false;
    }
    resolve_sysroot(sysroot, LEGACY_WORLD_REL_PATH).is_file()
        || resolve_sysroot(sysroot, LEGACY_INSTALLED_REL_PATH).is_file()
}

/// Returns `true` if the state has non-user-removal warnings (terminal errors or skipped/bad raw assets).
pub fn state_has_warnings(state: &PkgRestoreState) -> bool {
    let item_warn = state.items.iter().any(|item| {
        matches!(
            item.status,
            PkgItemStatus::FailedTerminal(reason) if reason != TerminalReason::RemovedByUser
        )
    });
    let bin_warn = state
        .raw_binaries
        .iter()
        .any(|b| b.status != "preserved" && b.status != "verified");
    let geo_warn = state
        .geo_assets
        .iter()
        .any(|g| g.status != "preserved" && g.status != "verified");
    item_warn || bin_warn || geo_warn
}

/// Compute `Completed` vs `CompletedWithWarnings` once zero `Pending`/`FailedTransient` items remain.
pub fn completed_state_for(state: &PkgRestoreState) -> RestoreOverallState {
    if state_has_warnings(state) {
        RestoreOverallState::CompletedWithWarnings
    } else {
        RestoreOverallState::Completed
    }
}

fn read_state_file(path: &Path) -> Option<PkgRestoreState> {
    let raw = fs::read_to_string(path).ok()?;
    PkgRestoreState::parse(&raw).ok()
}

/// Read the latest restore status from `<sysroot>/run/ferro/pkg-restore-status.json`
/// or `<sysroot>/etc/backup/pkg-restore-state.json`.
pub fn read_restore_status(sysroot: &Path) -> Option<PkgRestoreState> {
    let runtime = read_state_file(&runtime_status_path(sysroot));
    let persistent = read_state_file(&persistent_state_path(sysroot));
    match (runtime, persistent) {
        (Some(rt), Some(ps)) => {
            if ps.updated_at > rt.updated_at {
                Some(ps)
            } else {
                Some(rt)
            }
        }
        (Some(rt), None) => Some(rt),
        (None, Some(ps)) => Some(ps),
        (None, None) => None,
    }
}

/// Read persistent state file directly (`Ok(None)` if not yet created).
pub fn load_persistent_state(sysroot: &Path) -> Result<Option<PkgRestoreState>, String> {
    let path = persistent_state_path(sysroot);
    match fs::read_to_string(&path) {
        Ok(raw) => PkgRestoreState::parse(&raw).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Atomically persist state to `<sysroot>/etc/backup/pkg-restore-state.json` (0600)
/// and mirror it to `<sysroot>/run/ferro/pkg-restore-status.json` (0644).
/// Caller must hold `state_lock_path(sysroot)`.
pub fn persist_state_unlocked(sysroot: &Path, state: &PkgRestoreState) -> Result<(), String> {
    let mut json = state.to_json_pretty();
    json.push('\n');

    let p_path = persistent_state_path(sysroot);
    atomic_io::write_atomic_str(&p_path, &json, 0o600)
        .map_err(|e| format!("write {}: {e}", p_path.display()))?;

    let r_path = runtime_status_path(sysroot);
    let _ = atomic_io::write_atomic_str(&r_path, &json, 0o644);
    Ok(())
}

/// Acquire the leaf state lock and persist state atomically.
pub fn persist_state_locked(sysroot: &Path, state: &PkgRestoreState) -> Result<(), String> {
    let _guard = FileLock::lock(&state_lock_path(sysroot))
        .map_err(|e| format!("lock {}: {e}", state_lock_path(sysroot).display()))?;
    persist_state_unlocked(sysroot, state)
}

/// Merge any `RemovedByUser` decisions persisted concurrently on disk into `state`.
/// Returns the names of packages newly observed as removed by user.
pub fn merge_user_removals_from_disk(sysroot: &Path, state: &mut PkgRestoreState) -> Vec<String> {
    let _guard = match FileLock::lock(&state_lock_path(sysroot)) {
        Ok(g) => g,
        Err(_) => return Vec::new(),
    };
    let Ok(Some(disk)) = load_persistent_state(sysroot) else {
        return Vec::new();
    };
    let mut newly_removed = Vec::new();
    for disk_item in &disk.items {
        if disk_item.status == PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser) {
            if let Some(cur) = state.items.iter_mut().find(|i| i.name == disk_item.name) {
                if cur.status != PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser) {
                    cur.status = PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser);
                    cur.detail = disk_item
                        .detail
                        .clone()
                        .or_else(|| Some("removed by user".to_string()));
                    newly_removed.push(cur.name.clone());
                }
            }
        }
    }
    if disk.dismissed {
        state.dismissed = true;
    }
    newly_removed
}

/// Mark `pkg` as `FailedTerminal(RemovedByUser)` under the leaf state lock so
/// background restore never reinstalls a package the user explicitly removed.
///
/// Safe to invoke whether or not the caller already holds `FERRO_APK_LOCK_PATH`
/// (uses dedicated leaf lock `var/lock/ferro-pkg-state.lock` to prevent `flock` self-deadlock).
pub fn mark_package_removed_by_user(sysroot: &Path, pkg: &str) -> Result<(), String> {
    if !is_valid_pkg_name(pkg) {
        return Err(format!("invalid package name '{pkg}'"));
    }

    let _guard = FileLock::lock(&state_lock_path(sysroot))
        .map_err(|e| format!("lock {}: {e}", state_lock_path(sysroot).display()))?;

    let existing = load_persistent_state(sysroot)?;
    let mut state = match existing {
        Some(st) => st,
        None => {
            if !has_pending_manifest_or_legacy(sysroot) {
                return Ok(());
            }
            PkgRestoreState {
                schema: 1,
                state: RestoreOverallState::Pending,
                reason: Some(PREINIT_USER_REMOVED_REASON.to_string()),
                updated_at: now_unix_secs(),
                dismissed: false,
                npu_offload_rearmed: false,
                items: Vec::new(),
                raw_binaries: Vec::new(),
                geo_assets: Vec::new(),
            }
        }
    };

    let updated = if state.mark_removed_by_user(pkg) {
        true
    } else if !state.state.is_completed() {
        state.items.push(PkgItemState {
            name: pkg.to_string(),
            status: PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser),
            detail: Some("removed by user".to_string()),
            attempts: 0,
        });
        true
    } else {
        false
    };

    if !updated {
        return Ok(());
    }

    state.updated_at = now_unix_secs();
    let is_preinit = state.reason.as_deref() == Some(PREINIT_USER_REMOVED_REASON);
    if !is_preinit && state.state != RestoreOverallState::Running {
        let c = state.counts();
        if c.pending == 0 && c.failed_transient == 0 {
            state.state = completed_state_for(&state);
        }
    }

    persist_state_unlocked(sysroot, &state)
}

/// Acknowledge / dismiss restore warnings in persistent and runtime state.
/// Returns `Ok(true)` if warnings were newly dismissed, `Ok(false)` if no state
/// exists or warnings were already dismissed.
pub fn dismiss_restore_warnings(sysroot: &Path) -> Result<bool, String> {
    let _guard = FileLock::lock(&state_lock_path(sysroot))
        .map_err(|e| format!("lock {}: {e}", state_lock_path(sysroot).display()))?;

    let Some(mut state) = load_persistent_state(sysroot)? else {
        return Ok(false);
    };
    if state.dismissed {
        return Ok(false);
    }
    state.dismissed = true;
    state.updated_at = now_unix_secs();
    persist_state_unlocked(sysroot, &state)?;
    Ok(true)
}

/// Atomically increment the monotonic `/run/ferro/reconcile-apps.gen` counter
/// under a dedicated flock so concurrent triggers never lose a wakeup.
pub fn bump_reconcile_gen(sysroot: &Path) -> Result<u64, String> {
    let lock_path = resolve_sysroot(sysroot, RECONCILE_GEN_LOCK_REL_PATH);
    let _guard =
        FileLock::lock(&lock_path).map_err(|e| format!("lock {}: {e}", lock_path.display()))?;

    let gen_path = resolve_sysroot(sysroot, RECONCILE_GEN_REL_PATH);
    let cur = fs::read_to_string(&gen_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let next = cur.saturating_add(1);
    atomic_io::write_atomic_str(&gen_path, &format!("{next}\n"), 0o644)
        .map_err(|e| format!("write {}: {e}", gen_path.display()))?;
    Ok(next)
}

/// Read the current generation value from `/run/ferro/reconcile-apps.gen` (`0` if absent).
pub fn read_reconcile_gen(sysroot: &Path) -> u64 {
    let gen_path = resolve_sysroot(sysroot, RECONCILE_GEN_REL_PATH);
    fs::read_to_string(&gen_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}
