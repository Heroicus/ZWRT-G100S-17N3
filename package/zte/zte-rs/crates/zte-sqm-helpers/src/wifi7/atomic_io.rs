// SPDX-License-Identifier: GPL-2.0-only
//! Atomic file exchange, staged-UCI checks, snapshot quarantine, subprocess timeouts, and deferred zmesh sync.

use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zte_sys::libc_ffi::{flock, monotonic_ms, LOCK_EX, LOCK_NB};

use super::state::{
    now_unix_sec, FileId, BACKUP_DIR, CFG_PATH, CMD_TIMEOUT_MS, MIGRATION_SWAP, STATE_DIR,
    WIFI_TIMEOUT_MS, ZMESH_SYNC_PENDING_FILE, ZMESH_SYNC_SCRIPT,
};
use crate::common::{
    command_exists, create_temp_file, has_sysroot, is_executable_file, list_dir_prefixed,
    resolve_path,
};

static QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn quarantine_backup_dir() -> bool {
    let backup = resolve_path(BACKUP_DIR);
    if fs::symlink_metadata(&backup).is_err() { return true; }
    let Some(parent) = backup.parent() else { return false };
    let sec = now_unix_sec();
    for _ in 0..64 {
        let dst = parent.join(format!(".zte-wifi7-original.stale.{sec}.{}", QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed)));
        if fs::symlink_metadata(&dst).is_ok() { continue; }
        return fs::rename(&backup, &dst).is_ok();
    }
    false
}

pub(super) fn wait_child_timeout(child: &mut std::process::Child, timeout_ms: u64) -> i32 {
    let deadline = monotonic_ms().saturating_add(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) if monotonic_ms() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => { let _ = child.kill(); let _ = child.wait(); return 124; }
            Err(_) => { let _ = child.kill(); let _ = child.wait(); return 1; }
        }
    }
}

pub(super) fn run_cmd_status_timeout(prog: &str, args: &[&str], timeout_ms: u64) -> i32 {
    Command::new(prog).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().map_or(127, |mut c| wait_child_timeout(&mut c, timeout_ms))
}

/// Run a single deferred `/usr/libexec/zmesh/sync-local-wifi` pass after the lock is released.
pub fn run_pending_zmesh_sync_once() {
    let pending_path = resolve_path(STATE_DIR).join(ZMESH_SYNC_PENDING_FILE);
    let Ok(text) = fs::read_to_string(&pending_path) else {
        return;
    };
    let _ = fs::remove_file(&pending_path);
    let action = text.lines().next().unwrap_or("").trim();
    if !matches!(action, "sync" | "restore") {
        return;
    }
    let script = resolve_path(ZMESH_SYNC_SCRIPT);
    if !script.is_file() {
        return;
    }
    let mut cmd = if is_executable_file(&script) {
        Command::new(&script)
    } else if command_exists("ucode") {
        let mut c = Command::new("ucode");
        c.arg(&script);
        c
    } else {
        return;
    };
    if action == "restore" {
        cmd.arg("--restore");
    }
    if let Ok(mut child) = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let _ = wait_child_timeout(&mut child, WIFI_TIMEOUT_MS);
    }
}

pub fn has_staged_uci() -> bool {
    // 1. /tmp/.uci/*
    if dir_has_nonempty_file(&resolve_path("/tmp/.uci")) {
        return true;
    }
    // 2. /var/run/rpcd/uci-*/*
    for d in list_dir_prefixed("/var/run/rpcd", "uci-") {
        if dir_has_nonempty_file(&d) {
            return true;
        }
    }
    // 3. /var/run/rpcd/snapshot-files/*
    if dir_has_nonempty_file(&resolve_path("/var/run/rpcd/snapshot-files")) {
        return true;
    }
    // 4. /var/run/uci/wireless
    let uci_w = resolve_path("/var/run/uci/wireless");
    if let Ok(m) = fs::metadata(&uci_w) {
        if m.is_file() && m.len() > 0 {
            return true;
        }
    }
    false
}

fn dir_has_nonempty_file(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        if let Ok(meta) = fs::metadata(entry.path()) {
            if meta.is_file() && meta.len() > 0 {
                return true;
            }
        }
    }
    false
}

pub(super) fn sync_directory(dir: &Path) -> bool {
    fs::File::open(dir).and_then(|f| f.sync_all()).is_ok()
}

pub(super) fn install_cfg_atomic(new_bytes: &[u8], expected_current: &[u8]) -> bool {
    install_file_atomic(&resolve_path(CFG_PATH), new_bytes, expected_current, None).is_some()
}

// libuci locks the package inode but drops that lock *before* its rename.
// Exchange keeps the actual displaced inode available for post-commit checks.
pub(super) fn exchange_files(a: &Path, b: &Path) -> bool {
    use std::os::raw::c_char;
    let (Ok(a), Ok(b)) = (
        CString::new(a.as_os_str().as_bytes()),
        CString::new(b.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn renamex_np(from: *const c_char, to: *const c_char, flags: u32) -> i32;
        }
        const RENAME_SWAP: u32 = 0x0000_0002;
        unsafe { renamex_np(a.as_ptr(), b.as_ptr(), RENAME_SWAP) == 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        extern "C" {
            fn renameat2(afd: i32, a: *const c_char, bfd: i32, b: *const c_char, flags: u32) -> i32;
        }
        const AT_FDCWD: i32 = -100;
        const RENAME_EXCHANGE: u32 = 2;
        unsafe { renameat2(AT_FDCWD, a.as_ptr(), AT_FDCWD, b.as_ptr(), RENAME_EXCHANGE) == 0 }
    }
}

pub(super) fn matches_snapshot(path: &Path, id: FileId, expected: &[u8]) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == id)
        && fs::read(path).ok().as_deref() == Some(expected)
}

pub(super) fn matches_file(path: &Path, file: &fs::File, expected: &[u8]) -> bool {
    file.metadata().is_ok_and(|m| matches_snapshot(path, (m.dev(), m.ino()), expected))
}

pub(super) fn install_file_atomic(
    cfg: &Path, new_bytes: &[u8], expected_current: &[u8], snapshot: Option<FileId>,
) -> Option<FileId> {
    let old = fs::File::open(cfg).ok()?;
    if unsafe { flock(old.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0
        || snapshot.is_some_and(|id| !old.metadata().is_ok_and(|m| (m.dev(), m.ino()) == id))
    {
        return None;
    }
    let (tmp, mut f) = create_temp_file(cfg.parent()?, ".zte-wifi7.", 0o600).ok()?;
    if unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0
        || f.write_all(new_bytes).is_err()
        || f.sync_all().is_err()
        || !matches_file(cfg, &old, expected_current)
    {
        let _ = fs::remove_file(tmp);
        return None;
    }
    // The journalled wireless replacement must remain discoverable if killed
    // between the exchange and verification. Never replace an unresolved swap.
    let staged = if snapshot.is_some() {
        let swap = resolve_path(BACKUP_DIR).join(MIGRATION_SWAP);
        let linked = fs::hard_link(&tmp, &swap).is_ok();
        let _ = fs::remove_file(tmp);
        if !linked { return None; }
        swap
    } else {
        tmp
    };
    if !publish_checked(cfg, &old, expected_current, &staged, &f, new_bytes) {
        return None;
    }
    f.metadata().ok().map(|m| (m.dev(), m.ino()))
}

pub(super) fn publish_checked(
    cfg: &Path, old: &fs::File, expected: &[u8], staged: &Path, new: &fs::File, replacement: &[u8],
) -> bool {
    if !exchange_files(staged, cfg) {
        let _ = fs::remove_file(staged);
        return false;
    }
    if matches_file(staged, old, expected) {
        return fs::remove_file(staged).is_ok() && matches_file(cfg, new, replacement);
    }
    // A writer won the gap after our last check. Swap its file back only
    // while ours is still installed. Keep any subsequent competing edit.
    if matches_file(cfg, new, replacement)
        && exchange_files(staged, cfg)
        && matches_file(staged, new, replacement)
    {
        let _ = fs::remove_file(staged);
    }
    false
}

pub(super) fn poll_sleep_tick() {
    if let Ok(ms_str) = std::env::var("ZTE_WIFI7_POLL_MS") {
        if let Ok(ms) = ms_str.parse::<u64>() {
            if ms > 0 {
                std::thread::sleep(Duration::from_millis(ms));
            }
            return;
        }
    }
    if has_sysroot() && command_exists("sleep") {
        let _ = run_cmd_status_timeout("sleep", &["1"], CMD_TIMEOUT_MS);
        return;
    }
    std::thread::sleep(Duration::from_secs(1));
}
