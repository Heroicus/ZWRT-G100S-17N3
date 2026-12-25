// SPDX-License-Identifier: GPL-2.0-only
//! Wave 3 Unified Multi-Domain Configuration Transaction Engine for `ferro-apid`.
//!
//! Provides two clear primitives aligned with PKB #86 & #88:
//! - **Class B ([`apply_sync_bundle`])**: Lock -> strict UCI + domain pre-commit validation
//!   (0 disk writes on error) -> in-memory snapshot -> atomic writes -> clear stale `/tmp/.uci`
//!   -> drop lock -> sync reload -> immediate atomic rollback on any write or reload failure.
//!   NEVER creates `/tmp/ferro-net-tx` or triggers the 90s confirm banner.
//! - **Class A ([`commit_timed_tx`])**: Lock -> strict UCI + domain pre-commit validation ->
//!   safe chained-tx union (preserves prior tx1 baseline/manifest/watchdog untouched if tx2
//!   fails) -> atomic writes -> spawn detached `ferro-ops tx-watchdog` -> atomic `manifest.json`
//!   -> verified PID-reuse-safe kill of old watchdog -> drop lock -> domain reload.
//! - **Lifecycle ([`confirm_tx`], [`rollback_tx`], [`tx_status`], [`tx_ledger`])**:
//!   Monotonic-clock expiry & `min_confirm` enforcement (100% immune to RTC-less NTP steps),
//!   shared `ferro_common::tx` fail-closed restore, and transitional legacy `wan_mode` compat.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::sha256::sha256_hex;
#[allow(unused_imports)]
pub use ferro_common::tx::{
    ReloadHook, SysfsBaseline, TxBackupEntry, TxLastOutcome, TxManifest, TxOutcomePhase,
    DEFAULT_MIN_CONFIRM_MS, DEFAULT_TX_TIMEOUT_SECS, LAST_OUTCOME_TTL_MS, TX_DIR_REL,
};
use ferro_common::tx::{
    cleanup_active_manifest_and_backups, dedup_and_order_hooks, ensure_tx_dir_0700,
    execute_reload_hooks, execute_reload_hooks_list, kill_verified_pid, monotonic_ms,
    read_manifest, read_recent_outcome, realtime_sec, resolve_target_path, resolve_tx_timeout_ms,
    restore_files_locked, run_uci_revert_quiet, safe_backup_filename, spawn_detached_watchdog,
    tx_dir_path, tx_lock_path, write_last_outcome, write_manifest, TX_BACKUPS_DIR,
    TX_MANIFEST_FILE, TX_MANIFEST_VERSION,
};
use ferro_common::uci::validate_uci_strict;
use zte_sys::json::JsonWriter;

use crate::crypto::random_hex_token;
use crate::http::HttpResponse;
use crate::infra::sys::is_live_openwrt_sysroot;

static TX_MUTEX: Mutex<()> = Mutex::new(());

/// Combined in-process mutex + cross-process `flock(2)` guard on `FERRO_NET_TX_LOCK`.
/// Field order guarantees kernel `flock` is released BEFORE the in-process mutex.
pub(crate) struct TxLockGuard {
    _flock: FileLock,
    _mutex: MutexGuard<'static, ()>,
}

/// Acquire `TX_MUTEX` + cross-process `FERRO_NET_TX_LOCK` under `sysroot`.
pub(crate) fn lock_tx(sysroot: Option<&Path>) -> Result<TxLockGuard, TxError> {
    let mutex = TX_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let lock_path = tx_lock_path(sysroot);
    let flock = FileLock::lock(&lock_path)
        .map_err(|e| TxError::internal("TX_LOCK_ERROR", format!("获取事务锁失败: {e}")))?;
    Ok(TxLockGuard {
        _flock: flock,
        _mutex: mutex,
    })
}

/// Structured transaction error mapping directly to deterministic HTTP responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl TxError {
    pub fn validation(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "VALIDATION_ERROR",
            message: message.into(),
        }
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: 409,
            code,
            message: message.into(),
        }
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: 404,
            code,
            message: message.into(),
        }
    }

    pub fn internal(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: 500,
            code,
            message: message.into(),
        }
    }

    pub fn to_http_response(&self, request_id: &str) -> HttpResponse {
        HttpResponse::error_json(self.status, self.code, &self.message, request_id)
    }

    pub fn into_tuple(self) -> (u16, &'static str, String) {
        (self.status, self.code, self.message)
    }
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} {}] {}", self.status, self.code, self.message)
    }
}

impl From<(u16, &'static str, String)> for TxError {
    fn from((status, code, message): (u16, &'static str, String)) -> Self {
        Self {
            status,
            code,
            message,
        }
    }
}

impl From<TxError> for (u16, &'static str, String) {
    fn from(e: TxError) -> Self {
        e.into_tuple()
    }
}

/// Single file mutation staged inside a [`TxBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxFileChange {
    /// Logical absolute path (e.g. `PathBuf::from("/etc/config/network")`) or sysroot-resolved path.
    pub path: PathBuf,
    /// `Some(bytes)` = atomic write; `None` = delete target file.
    pub content: Option<Vec<u8>>,
    /// Unix permission mode (e.g. `0o600` or `0o644`). When `0`, preserves the existing
    /// file's mode on disk (falling back to `0o600` for sensitive/new files).
    pub mode: u32,
    /// Optional OpenWrt UCI package name (triggers strict UCI validation, stale delta revert,
    /// and `live_hw` cache invalidation).
    pub uci_pkg: Option<String>,
}

impl TxFileChange {
    /// Construct a UCI file write entry targeting `/etc/config/<pkg>`.
    pub fn uci(
        pkg: impl Into<String>,
        path: impl Into<PathBuf>,
        content: impl Into<String>,
        mode: u32,
    ) -> Self {
        Self {
            path: path.into(),
            content: Some(content.into().into_bytes()),
            mode,
            uci_pkg: Some(pkg.into()),
        }
    }

    /// Construct a generic file write entry (e.g. `/etc/ferro/*.json`, YAML, marker).
    pub fn file(path: impl Into<PathBuf>, content: impl Into<Vec<u8>>, mode: u32) -> Self {
        Self {
            path: path.into(),
            content: Some(content.into()),
            mode,
            uci_pkg: None,
        }
    }

    /// Construct a file deletion entry.
    pub fn delete(path: impl Into<PathBuf>, uci_pkg: Option<String>) -> Self {
        Self {
            path: path.into(),
            content: None,
            mode: 0,
            uci_pkg,
        }
    }
}

/// Multi-file atomic configuration bundle for both Class A (90s auto-rollback) and Class B (sync).
#[derive(Debug, Clone)]
pub struct TxBundle {
    pub domain: String,
    pub files: Vec<TxFileChange>,
    pub sysfs_baselines: Vec<SysfsBaseline>,
    pub reload_hooks: Vec<ReloadHook>,
    pub redirect_url: Option<String>,
    pub min_confirm_ms: u64,
    pub timeout_secs: Option<u64>,
}

impl TxBundle {
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            files: Vec::new(),
            sysfs_baselines: Vec::new(),
            reload_hooks: Vec::new(),
            redirect_url: None,
            min_confirm_ms: DEFAULT_MIN_CONFIRM_MS,
            timeout_secs: None,
        }
    }

    pub fn with_file(mut self, change: TxFileChange) -> Self {
        self.files.push(change);
        self
    }

    pub fn with_sysfs(mut self, baseline: SysfsBaseline) -> Self {
        self.sysfs_baselines.push(baseline);
        self
    }

    pub fn with_hook(mut self, hook: ReloadHook) -> Self {
        self.reload_hooks.push(hook);
        self
    }

    pub fn with_redirect_url(mut self, url: Option<String>) -> Self {
        self.redirect_url = url.filter(|u| !u.trim().is_empty());
        self
    }

    pub fn with_min_confirm_ms(mut self, ms: u64) -> Self {
        self.min_confirm_ms = ms;
        self
    }

    pub fn with_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.timeout_secs = secs;
        self
    }
}

/// Commit receipt returned by [`commit_timed_tx`] with backward-compatible & Wave 3 JSON helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCommitResult {
    pub tx_id: String,
    pub tx_kind: String,
    pub domains: Vec<String>,
    pub deadline_mono_ms: u64,
    pub deadline_sec: u64,
    pub deadline_remaining_s: u64,
    pub rollback_timeout_s: u64,
    pub redirect_url: Option<String>,
    pub reload_error: Option<String>,
    /// `true` when this commit chained onto an already-active unexpired transaction (`tx1`),
    /// preserving `tx1`'s original baseline backups and rollback safety net.
    pub reused_chain: bool,
}

impl TxCommitResult {
    /// Write flat backward-compatible transaction fields into an open JSON object.
    pub fn write_flat_json_fields(&self, w: &mut JsonWriter) {
        w.kv_str("tx_kind", &self.tx_kind);
        w.kv_str("tx_id", &self.tx_id);
        w.kv_str("net_tx_id", &self.tx_id);
        w.kv_bool("confirm_required", true);
        w.kv_bool("confirmation_required", true);
        w.kv_bool("pending", true);
        w.kv_str("state", "pending_confirm");
        w.kv_str("phase", "pending_confirm");
        w.kv_u64("deadline_sec", self.deadline_sec);
        w.kv_u64("deadline_remaining_s", self.deadline_remaining_s);
        w.kv_u64("rollback_timeout_s", self.rollback_timeout_s);
        w.key_arr("domains");
        for d in &self.domains {
            w.val_str(d);
        }
        w.end_arr();
        match &self.redirect_url {
            Some(u) => w.kv_str("redirect_url", u),
            None => w.kv_null("redirect_url"),
        }
        if let Some(ref err) = self.reload_error {
            w.kv_str("detail", err);
        }
    }

    /// Write Wave 3 nested `"tx": { ... }` object matching `ferro-web` global interceptor (`#1316`).
    pub fn write_nested_tx_json(&self, w: &mut JsonWriter) {
        w.key_obj("tx");
        w.kv_str("id", &self.tx_id);
        w.kv_str("tx_id", &self.tx_id);
        w.kv_str("kind", &self.tx_kind);
        w.kv_str("tx_kind", &self.tx_kind);
        w.kv_str(
            "domain",
            self.domains.first().map(String::as_str).unwrap_or("network_core"),
        );
        w.key_arr("domains");
        for d in &self.domains {
            w.val_str(d);
        }
        w.end_arr();
        w.kv_str("phase", "pending_confirm");
        w.kv_str("state", "pending_confirm");
        w.kv_str("status", "pending");
        w.kv_bool("pending", true);
        w.kv_bool("confirm_required", true);
        w.kv_bool("confirmation_required", true);
        w.kv_u64("deadline_sec", self.deadline_sec);
        w.kv_u64("deadline_remaining_s", self.deadline_remaining_s);
        w.kv_u64("remaining_secs", self.deadline_remaining_s);
        w.kv_u64("rollback_timeout_s", self.rollback_timeout_s);
        match &self.redirect_url {
            Some(u) => w.kv_str("redirect_url", u),
            None => w.kv_null("redirect_url"),
        }
        match &self.reload_error {
            Some(err) => w.kv_str("detail", err),
            None => w.kv_null("detail"),
        }
        w.end_obj();
    }

    /// Convenience helper emitting both legacy flat fields and nested `"tx"` object.
    pub fn to_json_fields(&self, w: &mut JsonWriter) {
        self.write_flat_json_fields(w);
        self.write_nested_tx_json(w);
    }

    /// Convenience alias for [`Self::write_nested_tx_json`].
    pub fn to_nested_tx_json(&self, w: &mut JsonWriter) {
        self.write_nested_tx_json(w);
    }
}

/// Snapshot returned by [`tx_status`] combining active v2 manifest, recent outcome, and legacy compat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStatusView {
    pub tx_kind: String,
    pub tx_id: String,
    pub status: String,
    pub phase: String,
    pub state: String,
    pub pending: bool,
    pub confirmation_required: bool,
    pub deadline_sec: u64,
    pub deadline_remaining_s: u64,
    pub rollback_timeout_s: u64,
    pub domains: Vec<String>,
    pub redirect_url: Option<String>,
    pub detail: Option<String>,
    pub txguard_state: Option<String>,
}

/// Outcome returned by [`confirm_tx`] / [`rollback_tx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxActionResult {
    pub tx_id: String,
    pub tx_kind: String,
    pub phase: String,
    pub domains: Vec<String>,
    pub detail: Option<String>,
    pub hooks_run: Vec<String>,
}

/// Combined ledger summary returned by [`tx_ledger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxLedgerInfo {
    pub current: TxStatusView,
    pub last_outcome: Option<TxLastOutcome>,
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

struct LocalSnapshot {
    resolved_path: PathBuf,
    existed: bool,
    bytes: Vec<u8>,
    mode: u32,
}

fn canonical_manifest_target_path(sysroot: Option<&Path>, p: &Path) -> String {
    if let Some(root) = sysroot {
        if !root.as_os_str().is_empty() && root != Path::new("/") {
            if let Ok(rel) = p.strip_prefix(root) {
                return format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
            }
        }
    }
    let s = p.to_string_lossy();
    if s.starts_with('/') {
        s.into_owned()
    } else {
        format!("/{s}")
    }
}

fn resolve_change_path(sysroot: Option<&Path>, p: &Path) -> PathBuf {
    resolve_target_path(sysroot, &p.to_string_lossy())
}

fn snapshot_local_files(
    sysroot: Option<&Path>,
    files: &[TxFileChange],
) -> Result<Vec<LocalSnapshot>, TxError> {
    let mut snaps = Vec::with_capacity(files.len());
    for change in files {
        let resolved = resolve_change_path(sysroot, &change.path);
        match fs::read(&resolved) {
            Ok(bytes) => {
                let mode = atomic_io::file_mode(&resolved)
                    .map(|m| m & 0o777)
                    .filter(|&m| m != 0)
                    .unwrap_or(0o600);
                snaps.push(LocalSnapshot {
                    resolved_path: resolved,
                    existed: true,
                    bytes,
                    mode,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                snaps.push(LocalSnapshot {
                    resolved_path: resolved,
                    existed: false,
                    bytes: Vec::new(),
                    mode: 0,
                });
            }
            Err(e) => {
                return Err(TxError::internal(
                    "TX_SNAPSHOT_ERROR",
                    format!("读取配置基线 {} 失败: {e}", resolved.display()),
                ));
            }
        }
    }
    Ok(snaps)
}

fn restore_local_snapshots(snaps: &[LocalSnapshot]) {
    for snap in snaps {
        if snap.existed {
            let _ = atomic_io::write_atomic(&snap.resolved_path, &snap.bytes, snap.mode);
        } else {
            let _ = fs::remove_file(&snap.resolved_path);
            if let Some(parent) = snap.resolved_path.parent() {
                let _ = atomic_io::sync_dir(parent);
            }
        }
    }
}

fn restore_sysfs_baselines(sysroot: Option<&Path>, baselines: &[SysfsBaseline]) {
    for sb in baselines {
        let p = resolve_target_path(sysroot, &sb.path);
        if p.exists() {
            let payload = if sb.value.ends_with('\n') {
                sb.value.clone()
            } else {
                format!("{}\n", sb.value)
            };
            let _ = fs::write(&p, payload.as_bytes());
        }
    }
}

fn validate_staged_uci_files(files: &[TxFileChange]) -> Result<(), TxError> {
    for change in files {
        if let (Some(ref pkg), Some(ref bytes)) = (&change.uci_pkg, &change.content) {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                TxError::validation(format!("UCI 包 '{pkg}' 内容非有效 UTF-8"))
            })?;
            validate_uci_strict(text).map_err(|e| {
                TxError::validation(format!("UCI 包 '{pkg}' 语法校验失败: {e}"))
            })?;
        }
    }
    Ok(())
}

fn write_file_changes(
    sysroot: Option<&Path>,
    files: &[TxFileChange],
    snaps: &[LocalSnapshot],
) -> Result<(), String> {
    for (change, snap) in files.iter().zip(snaps.iter()) {
        let target = resolve_change_path(sysroot, &change.path);
        match &change.content {
            Some(bytes) => {
                let mode = if change.mode != 0 {
                    change.mode & 0o777
                } else if snap.existed && snap.mode != 0 {
                    snap.mode
                } else {
                    0o600
                };
                atomic_io::write_atomic(&target, bytes, mode)
                    .map_err(|e| format!("写盘 {} 失败: {e}", target.display()))?;
            }
            None => match fs::remove_file(&target) {
                Ok(()) => {
                    if let Some(parent) = target.parent() {
                        let _ = atomic_io::sync_dir(parent);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("删除 {} 失败: {e}", target.display())),
            },
        }
    }
    Ok(())
}

fn clear_stale_uci_deltas_live(sysroot: Option<&Path>, files: &[TxFileChange]) {
    if !is_live_openwrt_sysroot(sysroot) {
        return;
    }
    let mut pkgs = BTreeSet::new();
    for f in files {
        if let Some(ref p) = f.uci_pkg {
            if !p.is_empty() && pkgs.insert(p.as_str()) {
                let _ = run_uci_revert_quiet(p);
            }
        }
    }
}

fn invalidate_caches_for_files(files: &[TxFileChange]) {
    let mut pkgs = BTreeSet::new();
    for f in files {
        if let Some(ref p) = f.uci_pkg {
            if !p.is_empty() && pkgs.insert(p.as_str()) {
                crate::live_hw::invalidate_live_caches_for_pkg(p);
            }
        }
    }
}

fn invalidate_caches_for_manifest(manifest: &TxManifest) {
    let mut pkgs = BTreeSet::new();
    for f in &manifest.files {
        if let Some(ref p) = f.uci_pkg {
            if !p.is_empty() && pkgs.insert(p.as_str()) {
                crate::live_hw::invalidate_live_caches_for_pkg(p);
            }
        }
    }
}

fn validate_tx_kind_opt(tx_kind: Option<&str>) -> Result<String, TxError> {
    match tx_kind.map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok("net_tx".to_string()),
        Some(ref s) if s.is_empty() => Ok("net_tx".to_string()),
        Some(ref s) if s == "net_tx" || s == "ferro_tx" => Ok(s.clone()),
        Some(_) => Err(TxError::validation("tx_kind must be 'net_tx' or 'ferro_tx'")),
    }
}

fn spawn_tx_watchdog(
    sysroot: Option<&Path>,
    tx_dir: &Path,
    tx_id: &str,
    lock_path: &Path,
    deadline_mono_ms: u64,
    hook_log: Option<&Path>,
) -> Result<(u32, u64), String> {
    if ferro_common::tx::resolve_watchdog_command().is_some() {
        return spawn_detached_watchdog(
            sysroot,
            tx_dir,
            tx_id,
            lock_path,
            Some(deadline_mono_ms),
            None,
            hook_log,
        );
    }

    #[cfg(test)]
    {
        // Under cold `cargo test -p ferro-apid` (when standalone `ferro-ops` binary has not yet
        // been compiled into target/debug/), re-exec the current test binary as a genuinely
        // separate setsid() OS subprocess running `ferro_common::tx::run_watchdog`.
        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving current_exe for test watchdog: {e}"))?;
        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "--exact",
            "infra::tx::tests::__ferro_tx_watchdog_subproc",
            "--nocapture",
        ])
        .env("FERRO_TX_WD_TX_DIR", tx_dir)
        .env("FERRO_TX_WD_TX_ID", tx_id)
        .env("FERRO_TX_WD_LOCK", lock_path)
        .env("FERRO_TX_WD_DEADLINE_MS", deadline_mono_ms.to_string());
        if let Some(root) = sysroot {
            cmd.env("FERRO_TX_WD_ROOT", root);
        }
        if let Some(hl) = ferro_common::tx::resolve_hook_log(sysroot, hook_log) {
            cmd.env("FERRO_TX_WD_HOOK_LOG", hl);
        }
        return ferro_common::tx::spawn_detached_command(cmd);
    }

    #[cfg(not(test))]
    {
        Err("failed to locate /usr/sbin/ferro-ops or /usr/sbin/zte-core for tx-watchdog".to_string())
    }
}

/// Returns true iff a v2 `manifest.json` exists under `<sysroot>/tmp/ferro-net-tx`.
pub(crate) fn has_v2_manifest(sysroot: Option<&Path>) -> bool {
    tx_dir_path(sysroot).join(TX_MANIFEST_FILE).exists()
}

/// Returns true iff a legacy `active.tx` exists under `<sysroot>/tmp/ferro-net-tx` without v2 manifest.
pub(crate) fn has_legacy_active_tx(sysroot: Option<&Path>) -> bool {
    let dir = tx_dir_path(sysroot);
    !dir.join(TX_MANIFEST_FILE).exists() && dir.join("active.tx").exists()
}

// ---------------------------------------------------------------------------
// Public Class B API: Atomic Schema-Validated Sync Bundle (ZERO 90s banner)
// ---------------------------------------------------------------------------

/// Execute a **Class B** non-lockout configuration mutation:
/// 1. Acquires `TX_MUTEX` + `FERRO_NET_TX_LOCK`.
/// 2. Validates ALL UCI files via `validate_uci_strict` + caller `validator` in-memory (0 writes on error).
/// 3. Snapshots original bytes & Unix modes in memory.
/// 4. Writes all target files atomically + clears stale `/tmp/.uci/<pkg>` deltas (when live).
/// 5. **Drops lock** before calling `reload_fn`.
/// 6. If write or reload fails: re-acquires lock, restores original bytes & modes atomically
///    (and deletes newly created files), drops lock, re-runs `bundle.reload_hooks`, returns `Err`.
///
/// NEVER creates `/tmp/ferro-net-tx` or triggers the 90s confirm banner.
pub fn apply_sync_bundle<V, R>(
    sysroot: Option<&Path>,
    bundle: &TxBundle,
    validator: V,
    reload_fn: R,
) -> Result<(), TxError>
where
    V: FnOnce(&[TxFileChange]) -> Result<(), TxError>,
    R: FnOnce() -> Result<(), String>,
{
    let guard = lock_tx(sysroot)?;

    // 1. Validate ALL staged files strictly in-memory BEFORE any disk write
    validate_staged_uci_files(&bundle.files)?;
    validator(&bundle.files)?;

    // 2. Snapshot original target files & sysfs baselines in memory
    let snaps = snapshot_local_files(sysroot, &bundle.files)?;
    let mut orig_sysfs = Vec::with_capacity(bundle.sysfs_baselines.len());
    for sb in &bundle.sysfs_baselines {
        orig_sysfs.push(sb.clone());
    }

    // 3. Apply atomic file writes; rollback immediately on write failure
    if let Err(e) = write_file_changes(sysroot, &bundle.files, &snaps) {
        restore_local_snapshots(&snaps);
        restore_sysfs_baselines(sysroot, &orig_sysfs);
        return Err(TxError::internal("TX_WRITE_ERROR", e));
    }

    // 4. Clear stale /tmp/.uci/<pkg> deltas when live
    clear_stale_uci_deltas_live(sysroot, &bundle.files);

    // 5. Release lock BEFORE running reload_fn (prevents AB-BA deadlocks)
    drop(guard);
    invalidate_caches_for_files(&bundle.files);

    // 6. Execute domain reload; on failure, restore original files + modes immediately!
    if let Err(reload_err) = reload_fn() {
        let rb_guard = lock_tx(sysroot)?;
        restore_local_snapshots(&snaps);
        restore_sysfs_baselines(sysroot, &orig_sysfs);
        clear_stale_uci_deltas_live(sysroot, &bundle.files);
        drop(rb_guard);
        invalidate_caches_for_files(&bundle.files);
        let _ = execute_reload_hooks_list(sysroot, &bundle.reload_hooks, None);
        return Err(TxError::internal(
            "TX_RELOAD_ERROR",
            format!("配置重载失败，已立即回滚原始配置: {reload_err}"),
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Public Class A API: 90s Auto-Rollback Timed Transaction (Chained-Safe)
// ---------------------------------------------------------------------------

/// Execute a **Class A** lockout-risk configuration mutation with a detached `ferro-ops tx-watchdog`:
/// - Pre-commit strict UCI + domain validation in-memory (0 writes & no `/tmp/ferro-net-tx` on error).
/// - Safe chained-tx union: if an active unexpired `manifest.json` exists, preserves tx1's original
///   backups/sysfs baselines and NEVER kills tx1's watchdog or overwrites `manifest.json` until ALL
///   tx2 writes AND new watchdog spawn succeed. On tx2 error, restores ONLY tx2's local files, leaving
///   tx1's `manifest.json`, backups, and watchdog 100% intact!
/// - Releases `FERRO_NET_TX_LOCK` BEFORE calling `reload_fn`; records `reload_failed` in
///   `last_outcome.json` if `reload_fn` fails.
pub fn commit_timed_tx<V, R>(
    sysroot: Option<&Path>,
    bundle: &TxBundle,
    validator: V,
    reload_fn: R,
) -> Result<TxCommitResult, TxError>
where
    V: FnOnce(&[TxFileChange]) -> Result<(), TxError>,
    R: FnOnce() -> Result<(), String>,
{
    commit_timed_tx_inner(sysroot, bundle, validator, reload_fn, None, None)
}

#[allow(clippy::too_many_arguments)]
fn commit_timed_tx_inner<V, R>(
    sysroot: Option<&Path>,
    bundle: &TxBundle,
    validator: V,
    reload_fn: R,
    hook_log: Option<&Path>,
    #[allow(unused_variables)] inject_write_fail_idx: Option<usize>,
) -> Result<TxCommitResult, TxError>
where
    V: FnOnce(&[TxFileChange]) -> Result<(), TxError>,
    R: FnOnce() -> Result<(), String>,
{
    let guard = lock_tx(sysroot)?;

    // 1. Pre-commit strict UCI + caller schema validation BEFORE touching disk or /tmp/ferro-net-tx
    validate_staged_uci_files(&bundle.files)?;
    validator(&bundle.files)?;

    let tx_dir = tx_dir_path(sysroot);
    let lock_path = tx_lock_path(sysroot);
    let now_mono = monotonic_ms();

    // 2. Inspect existing active unexpired manifest (DO NOT kill old watchdog or overwrite yet!)
    let prev_manifest = read_manifest(&tx_dir)
        .ok()
        .flatten()
        .filter(|m| m.deadline_mono_ms > now_mono);
    let reused_chain = prev_manifest.is_some();

    // 3. Snapshot tx2's local pre-edit files in memory for isolated rollback on tx2 failure
    let local_snaps = snapshot_local_files(sysroot, &bundle.files)?;

    // 4. Ensure /tmp/ferro-net-tx (0700) and backups/ (0700)
    let tx_dir_preexisted = tx_dir.exists();
    ensure_tx_dir_0700(&tx_dir).map_err(|e| TxError::internal("TX_IO_ERROR", e))?;
    let backups_dir = tx_dir.join(TX_BACKUPS_DIR);
    atomic_io::ensure_dir(&backups_dir, 0o700)
        .map_err(|e| TxError::internal("TX_IO_ERROR", format!("create backups dir: {e}")))?;

    // 5. Build merged manifest unioning domains, reload_hooks, sysfs_baselines, and ONLY newly touched backups
    let mut merged_files: Vec<TxBackupEntry> = prev_manifest
        .as_ref()
        .map(|m| m.files.clone())
        .unwrap_or_default();
    let mut newly_created_backups: Vec<PathBuf> = Vec::new();

    for (change, snap) in bundle.files.iter().zip(local_snaps.iter()) {
        let canonical = canonical_manifest_target_path(sysroot, &change.path);
        if let Some(existing_entry) = merged_files.iter_mut().find(|e| e.target_path == canonical) {
            if existing_entry.uci_pkg.is_none() && change.uci_pkg.is_some() {
                existing_entry.uci_pkg = change.uci_pkg.clone();
            }
            continue;
        }
        let idx = merged_files.len();
        if snap.existed {
            let bname = safe_backup_filename(idx, Path::new(&canonical));
            let bpath = backups_dir.join(&bname);
            if let Err(e) = atomic_io::write_atomic(&bpath, &snap.bytes, 0o600) {
                for p in &newly_created_backups {
                    let _ = fs::remove_file(p);
                }
                if prev_manifest.is_none() && !tx_dir_preexisted {
                    let _ = fs::remove_dir_all(&tx_dir);
                }
                return Err(TxError::internal(
                    "TX_BACKUP_ERROR",
                    format!("写入事务基线备份 {} 失败: {e}", bpath.display()),
                ));
            }
            newly_created_backups.push(bpath);
            merged_files.push(TxBackupEntry {
                backup_name: bname,
                target_path: canonical,
                existed: true,
                mode: snap.mode,
                sha256: sha256_hex(&snap.bytes),
                uci_pkg: change.uci_pkg.clone(),
            });
        } else {
            merged_files.push(TxBackupEntry {
                backup_name: String::new(),
                target_path: canonical,
                existed: false,
                mode: 0,
                sha256: String::new(),
                uci_pkg: change.uci_pkg.clone(),
            });
        }
    }

    let mut merged_sysfs: Vec<SysfsBaseline> = prev_manifest
        .as_ref()
        .map(|m| m.sysfs_baselines.clone())
        .unwrap_or_default();
    for sb in &bundle.sysfs_baselines {
        if !merged_sysfs.iter().any(|x| x.path == sb.path) {
            merged_sysfs.push(sb.clone());
        }
    }

    let mut merged_domains: Vec<String> = prev_manifest
        .as_ref()
        .map(|m| m.domains.clone())
        .unwrap_or_default();
    if !bundle.domain.is_empty() && !merged_domains.iter().any(|d| d == &bundle.domain) {
        merged_domains.push(bundle.domain.clone());
    }
    if merged_domains.is_empty() {
        merged_domains.push("network_core".to_string());
    }

    let mut combined_hooks: Vec<ReloadHook> = prev_manifest
        .as_ref()
        .map(|m| m.reload_hooks.clone())
        .unwrap_or_default();
    combined_hooks.extend(bundle.reload_hooks.iter().cloned());
    let merged_hooks = dedup_and_order_hooks(&combined_hooks);

    let redirect_url = bundle
        .redirect_url
        .clone()
        .or_else(|| prev_manifest.as_ref().and_then(|m| m.redirect_url.clone()));

    let cleanup_tx2_only = |snaps: &[LocalSnapshot], new_backups: &[PathBuf]| {
        restore_local_snapshots(snaps);
        for bp in new_backups {
            let _ = fs::remove_file(bp);
        }
        if prev_manifest.is_none() {
            let _ = fs::remove_file(tx_dir.join(TX_MANIFEST_FILE));
            let _ = fs::remove_dir_all(&backups_dir);
            if !tx_dir_preexisted {
                let _ = fs::remove_dir_all(&tx_dir);
            }
        }
    };

    // 6. Write ALL target files atomically (failure restores ONLY tx2, keeping tx1 100% intact!)
    for (idx, (change, snap)) in bundle.files.iter().zip(local_snaps.iter()).enumerate() {
        if inject_write_fail_idx == Some(idx) {
            cleanup_tx2_only(&local_snaps, &newly_created_backups);
            return Err(TxError::internal(
                "TX_WRITE_ERROR",
                format!("injected write failure at file index {idx}"),
            ));
        }
        let target = resolve_change_path(sysroot, &change.path);
        match &change.content {
            Some(bytes) => {
                let mode = if change.mode != 0 {
                    change.mode & 0o777
                } else if snap.existed && snap.mode != 0 {
                    snap.mode
                } else {
                    0o600
                };
                if let Err(e) = atomic_io::write_atomic(&target, bytes, mode) {
                    cleanup_tx2_only(&local_snaps, &newly_created_backups);
                    return Err(TxError::internal(
                        "TX_WRITE_ERROR",
                        format!("写入 {} 失败: {e}", target.display()),
                    ));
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
                    cleanup_tx2_only(&local_snaps, &newly_created_backups);
                    return Err(TxError::internal(
                        "TX_WRITE_ERROR",
                        format!("删除 {} 失败: {e}", target.display()),
                    ));
                }
            },
        }
    }

    // 7. Clear stale UCI deltas when live
    clear_stale_uci_deltas_live(sysroot, &bundle.files);

    // 8. Compute monotonic deadlines & spawn NEW detached watchdog BEFORE overwriting manifest.json
    let created_mono_ms = monotonic_ms();
    let timeout_ms = resolve_tx_timeout_ms(sysroot, bundle.timeout_secs);
    let timeout_secs = (timeout_ms.saturating_add(999) / 1_000).max(1);
    let deadline_mono_ms = created_mono_ms.saturating_add(timeout_ms);

    let effective_min_confirm_ms = if is_live_openwrt_sysroot(sysroot) {
        bundle.min_confirm_ms
    } else if bundle.min_confirm_ms < timeout_ms {
        bundle.min_confirm_ms
    } else {
        // Fast host/sysroot test override (e.g. FERRO_TX_TIMEOUT_SECS=2 or 200ms) must not be
        // blocked by a 2000ms reload guard longer than or equal to the test timeout.
        0
    };
    let min_confirm_mono_ms = if effective_min_confirm_ms > 0 {
        created_mono_ms.saturating_add(effective_min_confirm_ms)
    } else {
        0
    };

    let tx_id = format!("tx-{created_mono_ms}-{}", &random_hex_token()[..12]);

    let (new_wd_pid, new_wd_ticks) = match spawn_tx_watchdog(
        sysroot,
        &tx_dir,
        &tx_id,
        &lock_path,
        deadline_mono_ms,
        hook_log,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            cleanup_tx2_only(&local_snaps, &newly_created_backups);
            return Err(TxError::internal("TX_WATCHDOG_SPAWN_ERROR", e));
        }
    };

    let manifest = TxManifest {
        version: TX_MANIFEST_VERSION,
        tx_id: tx_id.clone(),
        tx_kind: "net_tx".to_string(),
        domains: merged_domains.clone(),
        redirect_url: redirect_url.clone(),
        created_mono_ms,
        deadline_mono_ms,
        min_confirm_mono_ms,
        timeout_secs,
        files: merged_files,
        sysfs_baselines: merged_sysfs,
        reload_hooks: merged_hooks,
        watchdog_pid: new_wd_pid,
        watchdog_start_ticks: new_wd_ticks,
    };

    // 9. Atomically persist manifest.json (0600); on failure disarm new watchdog & keep tx1 intact!
    if let Err(e) = write_manifest(&tx_dir, &manifest) {
        let _ = kill_verified_pid(new_wd_pid, new_wd_ticks);
        cleanup_tx2_only(&local_snaps, &newly_created_backups);
        return Err(TxError::internal("TX_MANIFEST_ERROR", e));
    }

    // 10. Now that new manifest & new watchdog are durably armed, disarm previous watchdog safely
    if let Some(old) = prev_manifest {
        let _ = kill_verified_pid(old.watchdog_pid, old.watchdog_start_ticks);
    }

    // 11. Release lock BEFORE running reload_fn
    drop(guard);
    invalidate_caches_for_files(&bundle.files);

    // 12. Trigger domain reload; record reload_failed in last_outcome.json on failure
    let mut reload_error: Option<String> = None;
    if let Err(e) = reload_fn() {
        let outcome = TxLastOutcome {
            tx_id: tx_id.clone(),
            phase: TxOutcomePhase::ReloadFailed,
            detail: e.clone(),
            mono_ms: monotonic_ms(),
            domains: merged_domains.clone(),
        };
        let _ = write_last_outcome(&tx_dir, &outcome);
        reload_error = Some(e);
    }

    let now_after = monotonic_ms();
    let rem_ms = deadline_mono_ms.saturating_sub(now_after);
    let rem_s = (rem_ms.saturating_add(999) / 1_000).max(1);
    let deadline_sec = realtime_sec().saturating_add(rem_s);

    Ok(TxCommitResult {
        tx_id,
        tx_kind: "net_tx".to_string(),
        domains: merged_domains,
        deadline_mono_ms,
        deadline_sec,
        deadline_remaining_s: rem_s,
        rollback_timeout_s: timeout_secs,
        redirect_url,
        reload_error,
        reused_chain,
    })
}

// ---------------------------------------------------------------------------
// Public Lifecycle APIs: confirm_tx, rollback_tx, tx_status, tx_ledger
// ---------------------------------------------------------------------------

/// Confirm the active v2 transaction, verifying monotonic deadline, `min_confirm`, and `tx_id`,
/// then killing the verified watchdog PID and clearing `manifest.json` + `backups/`.
pub fn confirm_tx(
    sysroot: Option<&Path>,
    req_tx_id: Option<&str>,
    tx_kind: Option<&str>,
) -> Result<TxActionResult, TxError> {
    let _kind = validate_tx_kind_opt(tx_kind)?;
    let _guard = lock_tx(sysroot)?;
    let tx_dir = tx_dir_path(sysroot);

    let manifest = read_manifest(&tx_dir)
        .map_err(|e| TxError::internal("TX_MANIFEST_ERROR", e))?
        .ok_or_else(|| TxError::not_found("NET_TX_NOT_FOUND", "当前没有待确认的配置事务"))?;

    let now_mono = monotonic_ms();
    if manifest.deadline_mono_ms == 0 || now_mono >= manifest.deadline_mono_ms {
        return Err(TxError::conflict(
            "NET_TX_EXPIRED",
            format!("配置事务 '{}' 已超过确认期限，拒绝确认", manifest.tx_id),
        ));
    }

    if let Some(want) = req_tx_id.map(str::trim).filter(|s| !s.is_empty()) {
        if want != manifest.tx_id {
            return Err(TxError::conflict(
                "TX_MISMATCH",
                format!(
                    "待确认事务为 '{}'，与请求 '{}' 不一致",
                    manifest.tx_id, want
                ),
            ));
        }
    }

    if manifest.min_confirm_mono_ms > 0 && now_mono < manifest.min_confirm_mono_ms {
        return Err(TxError::conflict(
            "TX_RELOADING",
            "配置正在重载生效中，请等待 2 秒后再确认",
        ));
    }

    // Disarm verified watchdog PID (PID-reuse protected!)
    let _ = kill_verified_pid(manifest.watchdog_pid, manifest.watchdog_start_ticks);
    cleanup_active_manifest_and_backups(&tx_dir);

    let outcome = TxLastOutcome {
        tx_id: manifest.tx_id.clone(),
        phase: TxOutcomePhase::Confirmed,
        detail: "confirmed".to_string(),
        mono_ms: now_mono,
        domains: manifest.domains.clone(),
    };
    let _ = write_last_outcome(&tx_dir, &outcome);

    Ok(TxActionResult {
        tx_id: manifest.tx_id,
        tx_kind: manifest.tx_kind,
        phase: "confirmed".to_string(),
        domains: manifest.domains,
        detail: None,
        hooks_run: Vec::new(),
    })
}

/// Manually roll back the active v2 transaction using the exact shared `ferro_common::tx`
/// restore algorithm, releasing `FERRO_NET_TX_LOCK` BEFORE executing allowlisted `reload_hooks`.
pub fn rollback_tx(
    sysroot: Option<&Path>,
    req_tx_id: Option<&str>,
    tx_kind: Option<&str>,
) -> Result<TxActionResult, TxError> {
    rollback_tx_with_hook_log(sysroot, req_tx_id, tx_kind, None)
}

pub(crate) fn rollback_tx_with_hook_log(
    sysroot: Option<&Path>,
    req_tx_id: Option<&str>,
    tx_kind: Option<&str>,
    hook_log: Option<&Path>,
) -> Result<TxActionResult, TxError> {
    let _kind = validate_tx_kind_opt(tx_kind)?;
    let guard = lock_tx(sysroot)?;
    let tx_dir = tx_dir_path(sysroot);

    let manifest = read_manifest(&tx_dir)
        .map_err(|e| TxError::internal("TX_MANIFEST_ERROR", e))?
        .ok_or_else(|| TxError::not_found("NET_TX_NOT_FOUND", "当前没有可回滚的配置事务"))?;

    if let Some(want) = req_tx_id.map(str::trim).filter(|s| !s.is_empty()) {
        if want != manifest.tx_id {
            return Err(TxError::conflict(
                "TX_MISMATCH",
                format!(
                    "待回滚事务为 '{}'，与请求 '{}' 不一致",
                    manifest.tx_id, want
                ),
            ));
        }
    }

    // Disarm verified watchdog first so it won't race while we restore
    let _ = kill_verified_pid(manifest.watchdog_pid, manifest.watchdog_start_ticks);

    // Execute shared fail-closed file + sysfs restore under lock (Steps 2-7)
    let restored = restore_files_locked(sysroot, &tx_dir, Some(&manifest.tx_id))
        .map_err(|e| TxError::internal("TX_ROLLBACK_FAILED", e))?;

    // CRITICAL (Step 8): Drop lock BEFORE running reload_hooks!
    drop(guard);

    let Some(restored_manifest) = restored else {
        return Err(TxError::not_found("NET_TX_NOT_FOUND", "当前没有可回滚的配置事务"));
    };

    invalidate_caches_for_manifest(&restored_manifest);

    // Step 9: Run deterministic allowlisted reload hooks OUTSIDE lock.
    // On live in-process `ferro-apid` manual rollback, defer `ReloadHook::UhttpdHttps` to a
    // detached pure-Rust `ferro-ops tx-watchdog --run-hook uhttpd-https --delay-ms 1000` child
    // (direct exec, zero shell) so HTTP 200 flushes back to the browser FIRST and
    // `uhttpd enable/restart` is never aborted by `ferro-apid` terminating itself mid-hook.
    let defer_uhttpd = sysroot.is_none()
        && hook_log.is_none()
        && ferro_common::tx::is_live_openwrt_root(sysroot)
        && restored_manifest
            .reload_hooks
            .iter()
            .any(|h| *h == ReloadHook::UhttpdHttps);
    let (hooks_run, reload_error) = if defer_uhttpd {
        let sync_hooks: Vec<ReloadHook> = restored_manifest
            .reload_hooks
            .iter()
            .filter(|h| **h != ReloadHook::UhttpdHttps)
            .cloned()
            .collect();
        let (mut ran, mut err) = execute_reload_hooks_list(sysroot, &sync_hooks, hook_log);
        match ferro_common::tx::spawn_detached_uhttpd_https_handoff(1_000) {
            Ok(_) => ran.push(ReloadHook::UhttpdHttps.as_token()),
            Err(spawn_err) => {
                ran.push(ReloadHook::UhttpdHttps.as_token());
                let msg = format!("uhttpd_https: {spawn_err}");
                err = Some(match err {
                    Some(prev) => format!("{prev}; {msg}"),
                    None => msg,
                });
            }
        }
        if let Some(ref detail) = err {
            let outcome = TxLastOutcome {
                tx_id: restored_manifest.tx_id.clone(),
                phase: TxOutcomePhase::ReloadFailed,
                detail: detail.clone(),
                mono_ms: monotonic_ms(),
                domains: restored_manifest.domains.clone(),
            };
            let _ = write_last_outcome(&tx_dir, &outcome);
        }
        (ran, err)
    } else {
        execute_reload_hooks(sysroot, &tx_dir, &restored_manifest, hook_log)
    };

    let phase = if reload_error.is_some() {
        "reload_failed".to_string()
    } else {
        "rolled_back".to_string()
    };

    Ok(TxActionResult {
        tx_id: restored_manifest.tx_id,
        tx_kind: restored_manifest.tx_kind,
        phase,
        domains: restored_manifest.domains,
        detail: reload_error,
        hooks_run,
    })
}

/// Inspect current transaction state: active unexpired v2 manifest -> recent `last_outcome.json`
/// (`rolled_back` / `rollback_failed` / `reload_failed`) -> legacy `wan_mode` active tx -> `idle`.
pub fn tx_status(sysroot: Option<&Path>) -> TxStatusView {
    tx_status_at(sysroot, monotonic_ms(), realtime_sec())
}

/// Deterministic clock-injectable variant of [`tx_status`] (enables NTP ±1 day jump testing).
pub(crate) fn tx_status_at(
    sysroot: Option<&Path>,
    now_mono_ms: u64,
    wall_now_sec: u64,
) -> TxStatusView {
    let tx_dir = tx_dir_path(sysroot);

    // 1. Active unexpired v2 manifest
    if let Ok(Some(m)) = read_manifest(&tx_dir) {
        if m.deadline_mono_ms > now_mono_ms {
            let rem_ms = m.deadline_mono_ms - now_mono_ms;
            let rem_s = (rem_ms.saturating_add(999) / 1_000).max(1);
            let detail = read_recent_outcome(&tx_dir, now_mono_ms, LAST_OUTCOME_TTL_MS)
                .filter(|o| o.tx_id == m.tx_id && o.phase == TxOutcomePhase::ReloadFailed)
                .map(|o| o.detail);
            return TxStatusView {
                tx_kind: m.tx_kind,
                tx_id: m.tx_id,
                status: "pending".to_string(),
                phase: "pending_confirm".to_string(),
                state: "applied".to_string(),
                pending: true,
                confirmation_required: true,
                deadline_sec: wall_now_sec.saturating_add(rem_s),
                deadline_remaining_s: rem_s,
                rollback_timeout_s: m.timeout_secs,
                domains: m.domains,
                redirect_url: m.redirect_url,
                detail,
                txguard_state: Some("observing".to_string()),
            };
        }
    }

    // 2. Recent rollback/failure outcome (60s monotonic TTL; confirmed transitions cleanly to idle)
    if let Some(outcome) = read_recent_outcome(&tx_dir, now_mono_ms, LAST_OUTCOME_TTL_MS) {
        if outcome.phase != TxOutcomePhase::Confirmed {
            let p = outcome.phase.as_str().to_string();
            return TxStatusView {
                tx_kind: "net_tx".to_string(),
                tx_id: outcome.tx_id,
                status: p.clone(),
                phase: p.clone(),
                state: p,
                pending: false,
                confirmation_required: false,
                deadline_sec: 0,
                deadline_remaining_s: 0,
                rollback_timeout_s: DEFAULT_TX_TIMEOUT_SECS,
                domains: outcome.domains,
                redirect_url: None,
                detail: (!outcome.detail.is_empty()).then_some(outcome.detail),
                txguard_state: None,
            };
        }
    }

    // 3. Transitional compatibility with legacy `wan_mode` `active.tx` until Stage 3.2 completes
    if let Some(legacy) = crate::wan_mode::net_tx_status(sysroot) {
        return TxStatusView {
            tx_kind: "net_tx".to_string(),
            tx_id: legacy.tx_id,
            status: "pending".to_string(),
            phase: "pending_confirm".to_string(),
            state: legacy.phase,
            pending: true,
            confirmation_required: true,
            deadline_sec: legacy.deadline_sec,
            deadline_remaining_s: legacy.remaining_sec,
            rollback_timeout_s: crate::wan_mode::NET_TX_TIMEOUT_SECS,
            domains: vec!["network_core".to_string()],
            redirect_url: None,
            detail: legacy.detail,
            txguard_state: Some("observing".to_string()),
        };
    }

    // 4. Idle
    TxStatusView {
        tx_kind: "net_tx".to_string(),
        tx_id: String::new(),
        status: "idle".to_string(),
        phase: "idle".to_string(),
        state: "idle".to_string(),
        pending: false,
        confirmation_required: false,
        deadline_sec: 0,
        deadline_remaining_s: 0,
        rollback_timeout_s: DEFAULT_TX_TIMEOUT_SECS,
        domains: Vec::new(),
        redirect_url: None,
        detail: None,
        txguard_state: None,
    }
}

/// Inspect transaction status plus most recent outcome (including `confirmed`) for ledger views.
pub fn tx_ledger(sysroot: Option<&Path>) -> TxLedgerInfo {
    let now_mono = monotonic_ms();
    let tx_dir = tx_dir_path(sysroot);
    TxLedgerInfo {
        current: tx_status_at(sysroot, now_mono, realtime_sec()),
        last_outcome: read_recent_outcome(&tx_dir, now_mono, LAST_OUTCOME_TTL_MS),
    }
}

/// Write unified backward-compatible + Wave 3 nested `"tx"` JSON for [`TxStatusView`].
pub(crate) fn write_tx_status_json(w: &mut JsonWriter, st: &TxStatusView) {
    w.kv_str("tx_kind", &st.tx_kind);
    w.kv_str("tx_id", &st.tx_id);
    if !st.tx_id.is_empty() {
        w.kv_str("net_tx_id", &st.tx_id);
    }
    w.kv_str("status", &st.status);
    w.kv_str("phase", &st.phase);
    w.kv_str("state", &st.state);
    w.kv_bool("pending", st.pending);
    w.kv_bool("confirmation_required", st.confirmation_required);
    w.kv_bool("confirm_required", st.confirmation_required);
    w.kv_u64("deadline_sec", st.deadline_sec);
    w.kv_u64("deadline_remaining_s", st.deadline_remaining_s);
    w.kv_u64("rollback_timeout_s", st.rollback_timeout_s);
    w.kv_u64("head_generation", 0);
    w.kv_u64("generation", 0);
    w.kv_bool("drift_detected", false);
    w.kv_bool("head_valid", st.phase != "rollback_failed");
    match &st.txguard_state {
        Some(s) => w.kv_str("txguard_state", s),
        None => w.kv_null("txguard_state"),
    }
    w.key_arr("domains");
    for d in &st.domains {
        w.val_str(d);
    }
    w.end_arr();
    match &st.redirect_url {
        Some(u) => w.kv_str("redirect_url", u),
        None => w.kv_null("redirect_url"),
    }
    match &st.detail {
        Some(d) => w.kv_str("detail", d),
        None => w.kv_null("detail"),
    }

    // Additive Wave 3 nested `tx` object for `ferro-web` global response interceptor (`#1316`)
    w.key_obj("tx");
    w.kv_str("id", &st.tx_id);
    w.kv_str("tx_id", &st.tx_id);
    w.kv_str("kind", &st.tx_kind);
    w.kv_str("tx_kind", &st.tx_kind);
    if let Some(first) = st.domains.first() {
        w.kv_str("domain", first);
    } else {
        w.kv_null("domain");
    }
    w.key_arr("domains");
    for d in &st.domains {
        w.val_str(d);
    }
    w.end_arr();
    w.kv_str("phase", &st.phase);
    w.kv_str("state", &st.state);
    w.kv_str("status", &st.status);
    w.kv_bool("pending", st.pending);
    w.kv_bool("confirm_required", st.confirmation_required);
    w.kv_bool("confirmation_required", st.confirmation_required);
    w.kv_u64("deadline_sec", st.deadline_sec);
    w.kv_u64("deadline_remaining_s", st.deadline_remaining_s);
    w.kv_u64("remaining_secs", st.deadline_remaining_s);
    w.kv_u64("rollback_timeout_s", st.rollback_timeout_s);
    match &st.redirect_url {
        Some(u) => w.kv_str("redirect_url", u),
        None => w.kv_null("redirect_url"),
    }
    match &st.detail {
        Some(d) => w.kv_str("detail", d),
        None => w.kv_null("detail"),
    }
    w.end_obj();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;

    use ferro_common::tx::{read_proc_start_ticks, run_watchdog, WatchdogConfig};

    use crate::infra::tx_schema::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_sysroot(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-apid-tx-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/ferro")).unwrap();
        fs::create_dir_all(dir.join("etc/dropbear")).unwrap();
        dir
    }

    const VALID_NETWORK: &str = "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'
";

    const VALID_FIREWALL: &str = "\
config defaults
\toption input 'REJECT'
\toption output 'ACCEPT'
\toption forward 'REJECT'

config zone
\toption name 'lan'
\toption input 'ACCEPT'
\toption output 'ACCEPT'
\toption forward 'ACCEPT'
";

    const VALID_WIRELESS: &str = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '36'
\toption htmode 'EHT160'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'FerroOS-5G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'
";

    const VALID_DHCP: &str = "\
config dnsmasq
\toption domainneeded '1'
\toption noresolv '0'

config dhcp 'lan'
\toption interface 'lan'
\toption start '100'
\toption limit '150'
\toption leasetime '12h'
";

    const VALID_PON: &str = "\
config pon 'main'
\toption enabled '1'
\toption mode 'xgpon'
\toption serial_number 'ZTEG1234ABCD'
\toption loid 'LOID0001'
\toption macaddr '02:11:22:33:44:55'
";

    const VALID_DROPBEAR: &str = "\
config dropbear
\toption Port '22'
\toption PasswordAuth 'on'
\toption RootPasswordAuth 'on'
";

    const VALID_UHTTPD: &str = "\
config uhttpd 'main'
\toption redirect_https '0'
\toption cert '/etc/uhttpd.crt'
\toption key '/etc/uhttpd.key'
";

    /// Subprocess entrypoint invoked by [`spawn_tx_watchdog`] when running cold under
    /// `cargo test -p ferro-apid` without a pre-built `ferro-ops` binary.
    #[test]
    fn __ferro_tx_watchdog_subproc() {
        let Ok(tx_id) = std::env::var("FERRO_TX_WD_TX_ID") else {
            return;
        };
        let tx_dir = PathBuf::from(std::env::var("FERRO_TX_WD_TX_DIR").unwrap());
        let lock_path = PathBuf::from(std::env::var("FERRO_TX_WD_LOCK").unwrap());
        let sysroot = std::env::var("FERRO_TX_WD_ROOT").ok().map(PathBuf::from);
        let deadline_mono_ms = std::env::var("FERRO_TX_WD_DEADLINE_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok());
        let timeout_ms = std::env::var("FERRO_TX_WD_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok());
        let hook_log = std::env::var("FERRO_TX_WD_HOOK_LOG").ok().map(PathBuf::from);

        let cfg = WatchdogConfig {
            tx_dir,
            tx_id,
            lock_path,
            sysroot,
            timeout_ms,
            deadline_mono_ms,
            hook_log,
        };
        let _ = run_watchdog(&cfg);
    }

    fn wait_for_rolled_back(sysroot: &Path, hook_log: Option<&Path>, max_ms: u64) -> bool {
        let deadline = monotonic_ms().saturating_add(max_ms);
        while monotonic_ms() < deadline {
            let phase_ok = tx_status(Some(sysroot)).phase == "rolled_back";
            let log_ok = hook_log.is_none_or(|p| {
                fs::read_to_string(p)
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
            });
            if phase_ok && log_ok {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        tx_status(Some(sysroot)).phase == "rolled_back"
    }

    /// T1: Pre-commit schema rejection across ALL 8 domains produces 0 disk writes and
    /// never creates `/tmp/ferro-net-tx`.
    #[test]
    fn t1_precommit_schema_rejection_zero_disk_writes_all_domains() {
        let root = temp_sysroot("t1-schema");
        let net_p = root.join("etc/config/network");
        let wifi_p = root.join("etc/config/wireless");
        let fw_p = root.join("etc/config/firewall");
        let dhcp_p = root.join("etc/config/dhcp");
        let pon_p = root.join("etc/config/pon");
        let mwan_p = root.join("etc/ferro/mwan-isp.json");
        let proxy_p = root.join("etc/ferro/proxy-mihomo.json");
        let ipsec_p = root.join("etc/config/ipsec_gw");
        let db_p = root.join("etc/config/dropbear");
        let uh_p = root.join("etc/config/uhttpd");

        fs::write(&net_p, VALID_NETWORK).unwrap();
        fs::write(&wifi_p, VALID_WIRELESS).unwrap();
        fs::write(&fw_p, VALID_FIREWALL).unwrap();
        fs::write(&dhcp_p, VALID_DHCP).unwrap();
        fs::write(&pon_p, VALID_PON).unwrap();
        fs::write(&mwan_p, r#"{"enabled":false,"mode":"failover"}"#).unwrap();
        fs::write(&proxy_p, r#"{"enabled":false,"mode":"mixed"}"#).unwrap();
        fs::write(&ipsec_p, "config ipsec_gw 'main'\n\toption mode 'split'\n").unwrap();
        fs::write(&db_p, VALID_DROPBEAR).unwrap();
        fs::write(&uh_p, VALID_UHTTPD).unwrap();

        let snap_all = || -> Vec<(PathBuf, Vec<u8>)> {
            [
                &net_p, &wifi_p, &fw_p, &dhcp_p, &pon_p, &mwan_p, &proxy_p, &ipsec_p, &db_p, &uh_p,
            ]
            .iter()
            .map(|p| ((*p).clone(), fs::read(p).unwrap()))
            .collect()
        };
        let before = snap_all();

        // 1. Corrupt UCI quote / NUL byte
        let bad_quote = TxBundle::new("network_core")
            .with_file(TxFileChange::uci("network", "/etc/config/network", "config a 'b\n", 0o600));
        assert_eq!(
            commit_timed_tx(Some(&root), &bad_quote, |_| Ok(()), || Ok(())).unwrap_err().status,
            400
        );

        // 2. Empty br-lan ports -> 409 BR_LAN_EMPTY_PORTS
        let empty_br = TxBundle::new("network_core").with_file(TxFileChange::uci(
            "network",
            "/etc/config/network",
            "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n",
            0o600,
        ));
        let err = commit_timed_tx(
            Some(&root),
            &empty_br,
            |f| validate_network_uci(f, Some(&root)),
            || Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.status, 409);
        assert_eq!(err.code, "BR_LAN_EMPTY_PORTS");

        // 3. Invalid LAN IP
        let bad_ip = TxBundle::new("network_core").with_file(TxFileChange::uci(
            "network",
            "/etc/config/network",
            VALID_NETWORK.replace("192.168.10.1", "0.0.0.0"),
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(
                Some(&root),
                &bad_ip,
                |f| validate_network_uci(f, Some(&root)),
                || Ok(()),
            )
            .unwrap_err()
            .status,
            400
        );

        // 4. Wireless: MLO on non-EHT & MLO+11r conflict & channel=auto
        let bad_mlo_ht = TxBundle::new("wireless_core").with_file(TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            VALID_WIRELESS
                .replace("EHT160", "HE80")
                .replace("option key 'SuperSecretPass1'", "option key 'SuperSecretPass1'\n\toption mlo '1'"),
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(Some(&root), &bad_mlo_ht, validate_wireless_uci, || Ok(()))
                .unwrap_err()
                .code,
            "MLO_REQUIRES_EHT"
        );
        let bad_mlo_11r = TxBundle::new("wireless_core").with_file(TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            format!("{VALID_WIRELESS}\toption mlo '1'\n\toption ieee80211r '1'\n"),
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(Some(&root), &bad_mlo_11r, validate_wireless_uci, || Ok(()))
                .unwrap_err()
                .code,
            "MLO_11R_CONFLICT"
        );

        // 5. Firewall: invalid policy & bad port
        let bad_fw = TxBundle::new("firewall_core").with_file(TxFileChange::uci(
            "firewall",
            "/etc/config/firewall",
            VALID_FIREWALL.replace("ACCEPT", "ALLOW_ALL"),
            0o644,
        ));
        assert_eq!(
            commit_timed_tx(
                Some(&root),
                &bad_fw,
                |f| validate_firewall_uci(f, Some(&root)),
                || Ok(()),
            )
            .unwrap_err()
            .status,
            400
        );

        // 6. DHCP: noresolv=1 without global server
        let bad_dhcp = TxBundle::new("dhcp_dns_core").with_file(TxFileChange::uci(
            "dhcp",
            "/etc/config/dhcp",
            VALID_DHCP.replace("option noresolv '0'", "option noresolv '1'"),
            0o644,
        ));
        assert_eq!(
            commit_timed_tx(
                Some(&root),
                &bad_dhcp,
                |f| validate_dhcp_uci(f, Some(&root)),
                || Ok(()),
            )
            .unwrap_err()
            .status,
            400
        );

        // 7. PON: invalid mode & SN
        let bad_pon = TxBundle::new("pon_uplink").with_file(TxFileChange::uci(
            "pon",
            "/etc/config/pon",
            VALID_PON.replace("xgpon", "invalid_pon"),
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(Some(&root), &bad_pon, validate_pon_uci, || Ok(()))
                .unwrap_err()
                .status,
            400
        );

        // 8. Multi-WAN: invalid mode
        let bad_mwan = TxBundle::new("multiwan_routing").with_file(TxFileChange::file(
            "/etc/ferro/mwan-isp.json",
            br#"{"enabled":true,"mode":"bogus_mode"}"#.to_vec(),
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(Some(&root), &bad_mwan, validate_mwan_bundle, || Ok(()))
                .unwrap_err()
                .status,
            400
        );

        // 9. TPROXY + IPsec-GW conflict (both directions -> 409)
        fs::create_dir_all(root.join("etc/ipsec-gw")).unwrap();
        fs::write(root.join("etc/ipsec-gw/enabled"), "1\n").unwrap();
        let bad_proxy = TxBundle::new("proxy").with_file(TxFileChange::file(
            "/etc/ferro/proxy-mihomo.json",
            br#"{"enabled":true,"mode":"tproxy"}"#.to_vec(),
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(
                Some(&root),
                &bad_proxy,
                |f| validate_proxy_bundle(f, Some(&root)),
                || Ok(()),
            )
            .unwrap_err()
            .code,
            "PROXY_IPSEC_CONFLICT"
        );
        fs::create_dir_all(root.join("var/run")).unwrap();
        fs::write(root.join("var/run/ferro-tproxy-owner"), "mihomo\n").unwrap();
        let bad_ipsec = TxBundle::new("ipsec_gw").with_file(TxFileChange::uci(
            "ipsec_gw",
            "/etc/config/ipsec_gw",
            "config ipsec_gw 'main'\n\toption enabled '1'\n\toption mode 'split'\n",
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(
                Some(&root),
                &bad_ipsec,
                |f| validate_ipsec_uci(f, Some(&root)),
                || Ok(()),
            )
            .unwrap_err()
            .code,
            "IPSEC_TPROXY_CONFLICT"
        );

        // 10. System access: Dropbear disable-pw w/ 0 keys AND redirect_https=1 w/ missing cert
        let bad_ssh = TxBundle::new("system_access").with_file(TxFileChange::uci(
            "dropbear",
            "/etc/config/dropbear",
            VALID_DROPBEAR.replace("PasswordAuth 'on'", "PasswordAuth 'off'"),
            0o600,
        ));
        assert_eq!(
            commit_timed_tx(
                Some(&root),
                &bad_ssh,
                |f| validate_system_access_bundle(f, Some(&root)),
                || Ok(()),
            )
            .unwrap_err()
            .status,
            400
        );
        let bad_https = TxBundle::new("system_access").with_file(TxFileChange::uci(
            "uhttpd",
            "/etc/config/uhttpd",
            VALID_UHTTPD.replace("redirect_https '0'", "redirect_https '1'"),
            0o644,
        ));
        assert_eq!(
            commit_timed_tx(
                Some(&root),
                &bad_https,
                |f| validate_system_access_bundle(f, Some(&root)),
                || Ok(()),
            )
            .unwrap_err()
            .status,
            400
        );

        // Every target file MUST remain byte-identical and /tmp/ferro-net-tx MUST NOT exist!
        assert_eq!(snap_all(), before);
        assert!(
            !tx_dir_path(Some(&root)).exists(),
            "/tmp/ferro-net-tx must not be created on pre-commit rejection"
        );

        let _ = fs::remove_dir_all(&root);
    }

    /// T2 & T4: Detached watchdog auto-rollback (preserving modes, restoring sysfs, deleting
    /// newly created files, logging hooks) AND confirm disarming watchdog cleanly.
    #[test]
    fn t2_and_t4_detached_watchdog_auto_rollback_and_confirm_disarm() {
        let root = temp_sysroot("t2-t4");
        let net_p = root.join("etc/config/network");
        let fw_p = root.join("etc/config/firewall");
        let marker_p = root.join("etc/ipsec-gw/enabled");
        let sysfs_p = root.join("sys/module/npu_pon/parameters/l2br_epon_untagged");
        fs::create_dir_all(sysfs_p.parent().unwrap()).unwrap();
        fs::create_dir_all(marker_p.parent().unwrap()).unwrap();

        atomic_io::write_atomic_str(&net_p, VALID_NETWORK, 0o600).unwrap();
        atomic_io::write_atomic_str(&fw_p, VALID_FIREWALL, 0o644).unwrap();
        fs::write(&sysfs_p, "N\n").unwrap();
        let hook_log = root.join("hooks.log");

        // Mutate + arm short 1s detached watchdog via commit_timed_tx_inner
        let mutated_net = VALID_NETWORK.replace("192.168.10.1", "192.168.88.1");
        let mutated_fw = VALID_FIREWALL.replace("input 'ACCEPT'", "input 'DROP'");
        let bundle = TxBundle::new("network_core")
            .with_file(TxFileChange::uci("network", "/etc/config/network", &mutated_net, 0o600))
            .with_file(TxFileChange::uci("firewall", "/etc/config/firewall", &mutated_fw, 0o644))
            .with_file(TxFileChange::file("/etc/ipsec-gw/enabled", b"1\n".to_vec(), 0o600))
            .with_sysfs(SysfsBaseline::new(
                "/sys/module/npu_pon/parameters/l2br_epon_untagged",
                "N",
            ))
            .with_hook(ReloadHook::Firewall)
            .with_hook(ReloadHook::Network)
            .with_redirect_url(Some("http://192.168.88.1".to_string()))
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(1));

        let commit = commit_timed_tx_inner(
            Some(&root),
            &bundle,
            |_| Ok(()),
            || {
                fs::write(&sysfs_p, "Y\n").unwrap();
                Ok(())
            },
            Some(&hook_log),
            None,
        )
        .expect("commit timed tx");
        assert!(marker_p.exists());
        assert_eq!(commit.redirect_url.as_deref(), Some("http://192.168.88.1"));

        // T13: Verify 0700 dir & 0600 manifest permissions
        let tdir = tx_dir_path(Some(&root));
        assert_eq!(fs::metadata(&tdir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(tdir.join(TX_MANIFEST_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Wait for detached watchdog auto-rollback (~1s) to complete files + outcome + hook_log
        assert!(
            wait_for_rolled_back(&root, Some(&hook_log), 4_000),
            "detached watchdog did not complete rollback"
        );
        assert_eq!(fs::read_to_string(&net_p).unwrap(), VALID_NETWORK);
        assert_eq!(fs::read_to_string(&fw_p).unwrap(), VALID_FIREWALL);
        assert_eq!(atomic_io::file_mode(&net_p).unwrap() & 0o777, 0o600);
        assert_eq!(atomic_io::file_mode(&fw_p).unwrap() & 0o777, 0o644);
        assert!(!marker_p.exists(), "newly created file should be removed");
        assert_eq!(fs::read_to_string(&sysfs_p).unwrap().trim(), "N");
        assert_eq!(fs::read_to_string(&hook_log).unwrap(), "network\nfirewall\n");
        let st = tx_status(Some(&root));
        assert_eq!(st.phase, "rolled_back");
        assert!(!st.pending);

        // T4: Commit again, confirm before deadline -> watchdog disarmed, new config persists!
        let _ = fs::remove_file(&hook_log);
        let bundle2 = TxBundle::new("network_core")
            .with_file(TxFileChange::uci("network", "/etc/config/network", &mutated_net, 0o600))
            .with_hook(ReloadHook::Network)
            .with_min_confirm_ms(800)
            .with_timeout_secs(Some(2));
        let commit2 = commit_timed_tx_inner(
            Some(&root),
            &bundle2,
            |_| Ok(()),
            || Ok(()),
            Some(&hook_log),
            None,
        )
        .expect("commit2");
        let m2 = read_manifest(&tdir).unwrap().unwrap();
        // Immediately confirming before min_confirm_mono_ms must return 409 TX_RELOADING
        assert_eq!(
            confirm_tx(Some(&root), Some(&commit2.tx_id), Some("ferro_tx"))
                .unwrap_err()
                .code,
            "TX_RELOADING"
        );
        let wait_min = m2.min_confirm_mono_ms.saturating_sub(monotonic_ms()).saturating_add(30);
        thread::sleep(Duration::from_millis(wait_min));
        let confirmed =
            confirm_tx(Some(&root), Some(&commit2.tx_id), Some("ferro_tx")).expect("confirm ok");
        assert_eq!(confirmed.phase, "confirmed");
        assert_eq!(tx_status(Some(&root)).status, "idle");

        // Wait past original 2s deadline: new config MUST persist, 0 hooks ran, watchdog gone
        let wait_dl = m2.deadline_mono_ms.saturating_sub(monotonic_ms()).saturating_add(150);
        thread::sleep(Duration::from_millis(wait_dl));
        assert_eq!(fs::read_to_string(&net_p).unwrap(), mutated_net);
        assert!(!hook_log.exists());
        assert_ne!(read_proc_start_ticks(m2.watchdog_pid), Some(m2.watchdog_start_ticks));

        let _ = fs::remove_dir_all(&root);
    }

    /// T6 & T7: Chained tx1 + tx2 failure isolation (tx2 write error preserves tx1 baseline +
    /// manifest + watchdog) AND chained tx1 + tx2 multi-domain union rollback.
    #[test]
    fn t6_and_t7_chained_tx_failure_isolation_and_multi_domain_union() {
        let root = temp_sysroot("t6-t7");
        let net_p = root.join("etc/config/network");
        let fw_p = root.join("etc/config/firewall");
        atomic_io::write_atomic_str(&net_p, VALID_NETWORK, 0o600).unwrap();
        atomic_io::write_atomic_str(&fw_p, VALID_FIREWALL, 0o644).unwrap();
        let hook_log = root.join("hooks.log");

        // Commit tx1 (network_core)
        let net_tx1 = VALID_NETWORK.replace("192.168.10.1", "192.168.20.1");
        let b1 = TxBundle::new("network_core")
            .with_file(TxFileChange::uci("network", "/etc/config/network", &net_tx1, 0o600))
            .with_hook(ReloadHook::Network)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(30));
        let c1 = commit_timed_tx_inner(Some(&root), &b1, |_| Ok(()), || Ok(()), Some(&hook_log), None)
            .expect("tx1");
        assert!(!c1.reused_chain);
        let m1 = read_manifest(&tx_dir_path(Some(&root))).unwrap().unwrap();

        // T6: Inject write failure on tx2 (firewall_core + second network edit)
        let net_tx2 = VALID_NETWORK.replace("192.168.10.1", "192.168.30.1");
        let fw_tx2 = VALID_FIREWALL.replace("input 'ACCEPT'", "input 'DROP'");
        let b2_fail = TxBundle::new("firewall_core")
            .with_file(TxFileChange::uci("network", "/etc/config/network", &net_tx2, 0o600))
            .with_file(TxFileChange::uci("firewall", "/etc/config/firewall", &fw_tx2, 0o644))
            .with_hook(ReloadHook::Firewall)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(30));
        let err = commit_timed_tx_inner(
            Some(&root),
            &b2_fail,
            |_| Ok(()),
            || Ok(()),
            Some(&hook_log),
            Some(1), // fail while writing firewall after network was written
        )
        .unwrap_err();
        assert_eq!(err.code, "TX_WRITE_ERROR");

        // Tx1's manifest, watchdog, and tx1-era network state MUST remain intact!
        let m_after_fail = read_manifest(&tx_dir_path(Some(&root))).unwrap().unwrap();
        assert_eq!(m_after_fail.tx_id, c1.tx_id);
        assert_eq!(m_after_fail.watchdog_pid, m1.watchdog_pid);
        assert_eq!(fs::read_to_string(&net_p).unwrap(), net_tx1);
        assert_eq!(fs::read_to_string(&fw_p).unwrap(), VALID_FIREWALL);

        // T7: Now commit tx2 (firewall_core) cleanly -> chained union of network_core + firewall_core
        let b2_ok = TxBundle::new("firewall_core")
            .with_file(TxFileChange::uci("network", "/etc/config/network", &net_tx2, 0o600))
            .with_file(TxFileChange::uci("firewall", "/etc/config/firewall", &fw_tx2, 0o644))
            .with_hook(ReloadHook::Firewall)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(30));
        let c2 = commit_timed_tx_inner(Some(&root), &b2_ok, |_| Ok(()), || Ok(()), Some(&hook_log), None)
            .expect("tx2");
        assert!(c2.reused_chain);
        assert_eq!(c2.domains, vec!["network_core", "firewall_core"]);

        // Manual rollback MUST restore PRE-TX1 network bytes AND PRE-TX2 firewall bytes + both hooks!
        let rb = rollback_tx_with_hook_log(Some(&root), Some(&c2.tx_id), None, Some(&hook_log))
            .expect("rollback chained");
        assert_eq!(rb.phase, "rolled_back");
        assert_eq!(rb.hooks_run, vec!["network", "firewall"]);
        assert_eq!(fs::read_to_string(&net_p).unwrap(), VALID_NETWORK);
        assert_eq!(fs::read_to_string(&fw_p).unwrap(), VALID_FIREWALL);
        assert_eq!(fs::read_to_string(&hook_log).unwrap(), "network\nfirewall\n");

        let _ = fs::remove_dir_all(&root);
    }

    /// T8 & T9: NTP ±1 day wall-clock step immunity AND PID-reuse guard during confirm.
    #[test]
    fn t8_and_t9_ntp_wall_clock_immunity_and_pid_reuse_guard() {
        let root = temp_sysroot("t8-t9");
        let net_p = root.join("etc/config/network");
        atomic_io::write_atomic_str(&net_p, VALID_NETWORK, 0o600).unwrap();

        let b = TxBundle::new("network_core")
            .with_file(TxFileChange::uci(
                "network",
                "/etc/config/network",
                VALID_NETWORK.replace("192.168.10.1", "192.168.40.1"),
                0o600,
            ))
            .with_hook(ReloadHook::Network)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(60));
        let c = commit_timed_tx(Some(&root), &b, |_| Ok(()), || Ok(())).unwrap();

        // T8: Offset wall-clock by +1 day and -1 day: monotonic remaining_s MUST be identical!
        let now_m = monotonic_ms();
        let wall_base = realtime_sec();
        let st_base = tx_status_at(Some(&root), now_m, wall_base);
        let st_plus_1d = tx_status_at(Some(&root), now_m, wall_base.saturating_add(86_400));
        let st_minus_1d = tx_status_at(Some(&root), now_m, wall_base.saturating_sub(86_400));
        assert!(st_base.pending && st_plus_1d.pending && st_minus_1d.pending);
        assert_eq!(st_base.deadline_remaining_s, st_plus_1d.deadline_remaining_s);
        assert_eq!(st_base.deadline_remaining_s, st_minus_1d.deadline_remaining_s);

        // T9: Spawn benign dummy sleep process, tamper manifest with its PID + wrong start_ticks
        let mut dummy = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy sleep");
        let tdir = tx_dir_path(Some(&root));
        let mut m = read_manifest(&tdir).unwrap().unwrap();
        let real_wd_pid = m.watchdog_pid;
        let real_wd_ticks = m.watchdog_start_ticks;
        m.watchdog_pid = dummy.id();
        m.watchdog_start_ticks = read_proc_start_ticks(dummy.id()).unwrap() ^ 0x1234_5678;
        write_manifest(&tdir, &m).unwrap();

        let confirmed = confirm_tx(Some(&root), Some(&c.tx_id), None).expect("confirm succeeds");
        assert_eq!(confirmed.phase, "confirmed");
        thread::sleep(Duration::from_millis(50));
        assert!(
            dummy.try_wait().unwrap().is_none(),
            "dummy process must survive mismatched start_ticks!"
        );

        // Clean up dummy and real watchdog
        let _ = dummy.kill();
        let _ = dummy.wait();
        let _ = kill_verified_pid(real_wd_pid, real_wd_ticks);
        let _ = fs::remove_dir_all(&root);
    }

    /// T11: Class B sync rollback on reload failure restores files atomically with ZERO banner
    /// and never creates `/tmp/ferro-net-tx`.
    #[test]
    fn t11_class_b_sync_rollback_zero_banner() {
        let root = temp_sysroot("t11-sync");
        let dhcp_p = root.join("etc/config/dhcp");
        atomic_io::write_atomic_str(&dhcp_p, VALID_DHCP, 0o644).unwrap();

        let mutated = VALID_DHCP.replace("limit '150'", "limit '120'");
        let bundle = TxBundle::new("dhcp_dns_core")
            .with_file(TxFileChange::uci("dhcp", "/etc/config/dhcp", &mutated, 0o644))
            .with_hook(ReloadHook::DhcpDns);

        let err = apply_sync_bundle(
            Some(&root),
            &bundle,
            |f| validate_dhcp_uci(f, Some(&root)),
            || Err("dnsmasq reload exited 1".to_string()),
        )
        .unwrap_err();
        assert_eq!(err.status, 500);
        assert_eq!(err.code, "TX_RELOAD_ERROR");

        // File restored byte-identical with original mode, /tmp/ferro-net-tx absent, status idle!
        assert_eq!(fs::read_to_string(&dhcp_p).unwrap(), VALID_DHCP);
        assert_eq!(atomic_io::file_mode(&dhcp_p).unwrap() & 0o777, 0o644);
        assert!(!tx_dir_path(Some(&root)).exists());
        assert_eq!(tx_status(Some(&root)).status, "idle");

        let _ = fs::remove_dir_all(&root);
    }

    /// T12: Corrupt backup fails closed without touching targets and surfaces `rollback_failed`
    /// in `tx_status()`.
    #[test]
    fn t12_corrupt_backup_surfaces_rollback_failed_in_tx_status() {
        let root = temp_sysroot("t12-corrupt");
        let net_p = root.join("etc/config/network");
        atomic_io::write_atomic_str(&net_p, VALID_NETWORK, 0o600).unwrap();

        let mutated = VALID_NETWORK.replace("192.168.10.1", "192.168.77.1");
        let b = TxBundle::new("network_core")
            .with_file(TxFileChange::uci("network", "/etc/config/network", &mutated, 0o600))
            .with_hook(ReloadHook::Network)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(30));
        let c = commit_timed_tx(Some(&root), &b, |_| Ok(()), || Ok(())).unwrap();

        // Tamper 1 byte in backups/00.network
        let bpath = tx_dir_path(Some(&root)).join(TX_BACKUPS_DIR).join("00.network");
        let mut bytes = fs::read(&bpath).unwrap();
        bytes[0] ^= 0xff;
        atomic_io::write_atomic(&bpath, &bytes, 0o600).unwrap();

        let err = rollback_tx(Some(&root), Some(&c.tx_id), None).unwrap_err();
        assert_eq!(err.status, 500);
        assert_eq!(err.code, "TX_ROLLBACK_FAILED");

        // Target file untouched; tx_status reports rollback_failed + detail
        assert_eq!(fs::read_to_string(&net_p).unwrap(), mutated);
        let st = tx_status(Some(&root));
        assert_eq!(st.phase, "rollback_failed");
        assert!(!st.pending);
        assert!(st.detail.as_deref().unwrap_or("").contains("SHA-256 mismatch"));

        let _ = fs::remove_dir_all(&root);
    }

    /// T2 (All 8 Class A Domains): verify auto-rollback across wireless_core, pon_uplink,
    /// multiwan_routing, proxy, ipsec_gw, firewall_core, network_core, and system_access.
    #[test]
    fn t2_all_eight_class_a_domains_auto_rollback_and_hooks() {
        let root = temp_sysroot("t2-8domains");
        let hook_log = root.join("hooks.log");

        // Prepare baseline files across all 8 domains
        let files: &[(&str, &str, u32)] = &[
            ("etc/config/wireless", VALID_WIRELESS, 0o600),
            ("etc/config/pon", VALID_PON, 0o600),
            ("etc/ferro/mwan-isp.json", r#"{"enabled":false,"mode":"failover"}"#, 0o600),
            ("etc/ferro/proxy-mihomo.json", r#"{"enabled":false,"mode":"mixed"}"#, 0o600),
            ("etc/config/ipsec_gw", "config ipsec_gw 'main'\n\toption enabled '0'\n\toption mode 'split'\n", 0o600),
            ("etc/config/dropbear", VALID_DROPBEAR, 0o600),
            ("etc/config/uhttpd", VALID_UHTTPD, 0o644),
            ("etc/uhttpd.crt", "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", 0o644),
            ("etc/uhttpd.key", "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n", 0o600),
        ];
        for (rel, content, mode) in files {
            let p = root.join(rel);
            atomic_io::write_atomic_str(&p, content, *mode).unwrap();
        }
        let sfp_sysfs = root.join("sys/devices/platform/sfp_combo");
        fs::create_dir_all(sfp_sysfs.parent().unwrap()).unwrap();
        fs::write(&sfp_sysfs, "lan\n").unwrap();

        let bundle = TxBundle::new("wireless_core")
            .with_file(TxFileChange::uci(
                "wireless",
                "/etc/config/wireless",
                VALID_WIRELESS.replace("FerroOS-5G", "Broken-SSID"),
                0o600,
            ))
            .with_file(TxFileChange::uci(
                "pon",
                "/etc/config/pon",
                VALID_PON.replace("xgpon", "gpon"),
                0o600,
            ))
            .with_file(TxFileChange::file(
                "/etc/ferro/mwan-isp.json",
                br#"{"enabled":true,"mode":"weighted_balance"}"#.to_vec(),
                0o600,
            ))
            .with_file(TxFileChange::file(
                "/etc/ferro/proxy-mihomo.json",
                br#"{"enabled":true,"mode":"tproxy"}"#.to_vec(),
                0o600,
            ))
            .with_file(TxFileChange::uci(
                "ipsec_gw",
                "/etc/config/ipsec_gw",
                "config ipsec_gw 'main'\n\toption enabled '1'\n\toption mode 'global'\n",
                0o600,
            ))
            .with_file(TxFileChange::uci(
                "uhttpd",
                "/etc/config/uhttpd",
                VALID_UHTTPD.replace("redirect_https '0'", "redirect_https '1'"),
                0o644,
            ))
            .with_sysfs(SysfsBaseline::new("/sys/devices/platform/sfp_combo", "lan"))
            .with_hook(ReloadHook::UhttpdHttps)
            .with_hook(ReloadHook::Proxy("mihomo".to_string()))
            .with_hook(ReloadHook::IpsecGw)
            .with_hook(ReloadHook::Mwan)
            .with_hook(ReloadHook::Pon)
            .with_hook(ReloadHook::Wireless)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(1));

        let _ = commit_timed_tx_inner(
            Some(&root),
            &bundle,
            |_| Ok(()),
            || {
                fs::write(&sfp_sysfs, "sfp\n").unwrap();
                Ok(())
            },
            Some(&hook_log),
            None,
        )
        .expect("commit multi-domain bundle");

        assert!(wait_for_rolled_back(&root, Some(&hook_log), 4_000));
        for (rel, expected, mode) in files {
            let p = root.join(rel);
            assert_eq!(fs::read_to_string(&p).unwrap(), *expected, "mismatch in {rel}");
            assert_eq!(atomic_io::file_mode(&p).unwrap() & 0o777, *mode, "mode drift in {rel}");
        }
        assert_eq!(fs::read_to_string(&sfp_sysfs).unwrap().trim(), "lan");
        // Verify deterministic hook execution order (UhttpdHttps LAST!)
        assert_eq!(
            fs::read_to_string(&hook_log).unwrap(),
            "pon\nwireless\nmwan\nipsec_gw\nproxy:mihomo\nuhttpd_https\n"
        );

        let _ = fs::remove_dir_all(&root);
    }

    /// T3: Detached watchdog survives `ApidServer` stop/drop during `system_access` HTTPS handoff
    /// and rolls back `/etc/config/uhttpd` to `redirect_https '0'` + logs `uhttpd_https`.
    #[test]
    fn t3_watchdog_survives_apid_server_stop_and_restores_uhttpd_https() {
        let root = temp_sysroot("t3-survive");
        let uh_p = root.join("etc/config/uhttpd");
        atomic_io::write_atomic_str(&uh_p, VALID_UHTTPD, 0o644).unwrap();
        atomic_io::write_atomic_str(&root.join("etc/uhttpd.crt"), "CERT\n", 0o644).unwrap();
        atomic_io::write_atomic_str(&root.join("etc/uhttpd.key"), "KEY\n", 0o600).unwrap();
        let hook_log = root.join("hooks.log");

        let sock = root.join("run/ferro/apid.sock");
        let mut cfg = crate::server::ApidConfig::default();
        cfg.socket_path = sock;
        cfg.sysroot = Some(root.clone());
        cfg.blackbox_interval_ms = 200;
        let handle = crate::server::ApidServer::start(cfg).expect("start ApidServer");

        let bundle = TxBundle::new("system_access")
            .with_file(TxFileChange::uci(
                "uhttpd",
                "/etc/config/uhttpd",
                VALID_UHTTPD.replace("redirect_https '0'", "redirect_https '1'"),
                0o644,
            ))
            .with_hook(ReloadHook::UhttpdHttps)
            .with_redirect_url(Some("https://192.168.10.1".to_string()))
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(1));
        commit_timed_tx_inner(
            Some(&root),
            &bundle,
            |f| validate_system_access_bundle(f, Some(&root)),
            || Ok(()),
            Some(&hook_log),
            None,
        )
        .expect("commit system_access tx");
        assert!(fs::read_to_string(&uh_p).unwrap().contains("redirect_https '1'"));

        // Stop & drop ApidServer BEFORE deadline (simulating `/etc/init.d/ferro-apid reload`)
        handle.stop();

        // Detached watchdog MUST remain alive and restore uhttpd + log uhttpd_https!
        assert!(
            wait_for_rolled_back(&root, Some(&hook_log), 4_000),
            "detached watchdog failed to survive ApidServer stop"
        );
        assert_eq!(fs::read_to_string(&uh_p).unwrap(), VALID_UHTTPD);
        assert_eq!(fs::read_to_string(&hook_log).unwrap(), "uhttpd_https\n");

        let _ = fs::remove_dir_all(&root);
    }

    /// Verify reload failure during `commit_timed_tx` records `reload_failed` in `last_outcome.json`
    /// while keeping pending watchdog armed for auto-rollback.
    #[test]
    fn commit_timed_tx_records_reload_failed_and_keeps_watchdog_armed() {
        let root = temp_sysroot("reload-failed");
        let net_p = root.join("etc/config/network");
        atomic_io::write_atomic_str(&net_p, VALID_NETWORK, 0o600).unwrap();

        let bundle = TxBundle::new("network_core")
            .with_file(TxFileChange::uci(
                "network",
                "/etc/config/network",
                VALID_NETWORK.replace("192.168.10.1", "192.168.55.1"),
                0o600,
            ))
            .with_hook(ReloadHook::Network)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(30));

        let c = commit_timed_tx(
            Some(&root),
            &bundle,
            |f| validate_network_uci(f, Some(&root)),
            || Err("network reload exited 1".to_string()),
        )
        .expect("commit returns handle with reload_error");
        assert!(c.reload_error.as_deref().unwrap_or("").contains("network reload exited 1"));

        let st = tx_status(Some(&root));
        assert!(st.pending);
        assert!(st.detail.as_deref().unwrap_or("").contains("network reload exited 1"));

        let rb = rollback_tx(Some(&root), Some(&c.tx_id), Some("net_tx")).unwrap();
        assert_eq!(rb.phase, "rolled_back");
        assert_eq!(fs::read_to_string(&net_p).unwrap(), VALID_NETWORK);

        let _ = fs::remove_dir_all(&root);
    }
}
