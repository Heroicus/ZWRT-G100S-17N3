// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven restore state machine orchestrator and CLI dispatcher (`run`, `status`, `plan`).

use std::fs;
use std::path::{Path, PathBuf};

use ferro_common::flock::FileLock;
use ferro_common::json::JsonValue;
use ferro_common::manifest::{
    PkgItemState, PkgItemStatus, PkgRestoreManifest, PkgRestoreState, RestoreOverallState,
    TerminalReason, FERRO_APK_LOCK_PATH, FERRO_PKG_RESTORE_LOCK_PATH,
};

use crate::apk::{self, ApkErrorClass, InstalledApkDb};
use crate::manifest::{load_or_synthesize_manifest, ManifestDiscovery};
use crate::raw_bin::verify_and_repair_raw_assets;
use crate::readiness::{
    compute_backoff_duration, evaluate_readiness, required_overlay_bytes, ReadinessStatus,
    RealSystemOps, SystemOps, BACKOFF_BASE_MS,
};
use crate::services::{activate_services_staged, neutralize_postinst_for_pkg};
use crate::state::{
    completed_state_for, load_persistent_state, merge_user_removals_from_disk,
    persist_state_locked, read_restore_status, resolve_sysroot, LEGACY_FAILED_REL_PATH,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunReason {
    Boot,
    Iface,
    Ntp,
    Manual,
}

impl RunReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::Iface => "iface",
            Self::Ntp => "ntp",
            Self::Manual => "manual",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "boot" => Ok(Self::Boot),
            "iface" => Ok(Self::Iface),
            "ntp" => Ok(Self::Ntp),
            "manual" => Ok(Self::Manual),
            other => Err(format!(
                "invalid --reason '{other}' (expected boot|iface|ntp|manual)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub reason: RunReason,
    pub sysroot: PathBuf,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            reason: RunReason::Boot,
            sysroot: PathBuf::from("/"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunResult {
    pub exit_code: i32,
    pub skipped_busy: bool,
    pub skipped_completed: bool,
    pub state: Option<PkgRestoreState>,
    pub reconcile_gen: Option<u64>,
    pub logs: Vec<String>,
}

fn apk_bin(sysroot: &Path) -> String {
    let candidate = resolve_sysroot(sysroot, "/usr/bin/apk");
    if candidate.is_file() {
        candidate.to_string_lossy().into_owned()
    } else {
        "apk".to_string()
    }
}

fn compact_err_detail(raw: &str) -> String {
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("apk error");
    if line.len() > 200 {
        format!("{}...", &line[..200])
    } else {
        line.to_string()
    }
}

fn build_initial_state(
    manifest: &PkgRestoreManifest,
    existing: Option<&PkgRestoreState>,
    reason: RunReason,
    now: u64,
) -> PkgRestoreState {
    let mut items = Vec::with_capacity(manifest.apk_world.len());
    for pkg in &manifest.apk_world {
        let prev = existing.and_then(|st| st.items.iter().find(|i| &i.name == pkg));
        let item = match prev {
            Some(p) if p.status == PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser) => {
                p.clone()
            }
            Some(p) if reason == RunReason::Manual => match p.status {
                PkgItemStatus::Installed | PkgItemStatus::SatisfiedInRom => p.clone(),
                PkgItemStatus::Pending
                | PkgItemStatus::FailedTransient
                | PkgItemStatus::FailedTerminal(_) => PkgItemState {
                    name: pkg.clone(),
                    status: PkgItemStatus::Pending,
                    detail: None,
                    attempts: p.attempts,
                },
            },
            Some(p) => p.clone(),
            None => PkgItemState {
                name: pkg.clone(),
                status: PkgItemStatus::Pending,
                detail: None,
                attempts: 0,
            },
        };
        items.push(item);
    }

    let (raw_binaries, geo_assets) = match existing {
        Some(st) if !st.raw_binaries.is_empty() && reason != RunReason::Manual => {
            (st.raw_binaries.clone(), st.geo_assets.clone())
        }
        _ => (manifest.raw_binaries.clone(), manifest.geo_assets.clone()),
    };

    PkgRestoreState {
        schema: 1,
        state: RestoreOverallState::Pending,
        reason: Some(reason.as_str().to_string()),
        updated_at: now,
        dismissed: if reason == RunReason::Manual {
            false
        } else {
            existing.is_some_and(|st| st.dismissed)
        },
        npu_offload_rearmed: existing.is_some_and(|st| st.npu_offload_rearmed),
        items,
        raw_binaries,
        geo_assets,
    }
}

fn mark_installed_db_satisfied(sysroot: &Path, state: &mut PkgRestoreState) -> usize {
    let db = InstalledApkDb::load(sysroot);
    let mut newly_satisfied = 0usize;
    for item in &mut state.items {
        if matches!(
            item.status,
            PkgItemStatus::Pending | PkgItemStatus::FailedTransient
        ) && db.is_transitively_satisfied(&item.name).is_ok()
        {
            if let Some(provider) = db.provider_of(&item.name) {
                item.status = PkgItemStatus::SatisfiedInRom;
                item.detail = if provider != item.name {
                    Some(format!("provided by {provider}"))
                } else {
                    None
                };
                newly_satisfied += 1;
            }
        }
    }
    newly_satisfied
}

fn mark_pkg_installed(
    sysroot: &Path,
    manifest: &PkgRestoreManifest,
    state: &mut PkgRestoreState,
    pkg: &str,
    newly_installed: &mut Vec<String>,
    ops: &dyn SystemOps,
    logs: &mut Vec<String>,
) {
    if let Some(item) = state.items.iter_mut().find(|i| i.name == pkg) {
        item.status = PkgItemStatus::Installed;
        item.attempts = item.attempts.saturating_add(1);
        item.detail = None;
    }
    newly_installed.push(pkg.to_string());
    neutralize_postinst_for_pkg(sysroot, manifest, pkg, ops, logs);
}

fn mark_pkg_missing_deps(
    state: &mut PkgRestoreState,
    pkg: &str,
    missing: &[String],
    fix_err: Option<&str>,
) {
    if let Some(item) = state.items.iter_mut().find(|i| i.name == pkg) {
        item.status = PkgItemStatus::FailedTransient;
        item.attempts = item.attempts.saturating_add(1);
        let deps_str = missing.join(", ");
        item.detail = Some(match fix_err {
            Some(err) if !err.is_empty() => {
                format!("missing transitive dependencies: {deps_str} (apk fix: {err})")
            }
            _ => format!("missing transitive dependencies: {deps_str}"),
        });
    }
}

fn mark_pending_aborted_nospace(state: &mut PkgRestoreState) {
    for item in &mut state.items {
        if matches!(
            item.status,
            PkgItemStatus::Pending | PkgItemStatus::FailedTransient
        ) {
            item.status = PkgItemStatus::FailedTerminal(TerminalReason::NoSpace);
            item.detail = Some("aborted after ENOSPC on overlay".to_string());
        }
    }
}

enum PartialFixFlow {
    /// Package recovered & marked `Installed`.
    Recovered,
    /// Package remains `FailedTransient` with missing transitive deps recorded.
    StillMissing,
    /// Aborted due to TLS clock error (`state` updated to `WaitingNtp`).
    AbortNtp,
    /// Aborted due to ENOSPC (`item` marked `NoSpace`).
    AbortNoSpace,
}

/// Recover a partial APK transaction where `pkg` was recorded in `/lib/apk/db/installed`
/// with missing transitive `D:` dependencies by invoking `apk fix --no-scripts` (with
/// network enabled so missing shared library packages can be fetched) and re-checking
/// `InstalledApkDb::is_transitively_satisfied`.
#[allow(clippy::too_many_arguments)]
fn recover_partial_pkg_in_db(
    sysroot: &Path,
    manifest: &PkgRestoreManifest,
    state: &mut PkgRestoreState,
    newly_installed: &mut Vec<String>,
    waiting_state: &mut Option<(RestoreOverallState, &'static str)>,
    apk_prog: &str,
    pkg: &str,
    initial_missing: &[String],
    run_fix: bool,
    fallback_err: Option<&str>,
    ops: &dyn SystemOps,
    logs: &mut Vec<String>,
) -> PartialFixFlow {
    let mut fix_err: Option<String> = None;
    if run_fix {
        logs.push(format!(
            "package '{pkg}' present in APK DB with missing transitive dependencies ({}); running apk fix --no-scripts",
            initial_missing.join(", ")
        ));
        match ops.run_cmd(apk_prog, &["fix", "--no-scripts"]) {
            Ok(out) if out.success() => {}
            Ok(out) => {
                let combined = out.combined();
                if apk::is_tls_clock_error(&combined) {
                    logs.push(
                        "apk fix --no-scripts hit TLS certificate time error; transitioning to waiting_ntp"
                            .to_string(),
                    );
                    *waiting_state =
                        Some((RestoreOverallState::WaitingNtp, "apk_tls_cert_time_error"));
                    state.state = RestoreOverallState::WaitingNtp;
                    state.reason = Some("apk_tls_cert_time_error".to_string());
                    return PartialFixFlow::AbortNtp;
                }
                let detail = compact_err_detail(&combined);
                if apk::classify_apk_error(&combined) == ApkErrorClass::NoSpace {
                    logs.push(format!("apk fix --no-scripts hit ENOSPC: {detail}"));
                    if let Some(item) = state.items.iter_mut().find(|i| i.name == pkg) {
                        item.status = PkgItemStatus::FailedTerminal(TerminalReason::NoSpace);
                        item.attempts = item.attempts.saturating_add(1);
                        item.detail = Some(detail);
                    }
                    return PartialFixFlow::AbortNoSpace;
                }
                logs.push(format!(
                    "apk fix --no-scripts exited rc={}: {detail}",
                    out.exit_code
                ));
                fix_err = Some(detail);
            }
            Err(e) => {
                logs.push(format!("apk fix --no-scripts exec error: {e}"));
                fix_err = Some(e);
            }
        }
    }

    match InstalledApkDb::load(sysroot).is_transitively_satisfied(pkg) {
        Ok(()) => {
            logs.push(format!(
                "package '{pkg}' transitive dependencies satisfied after apk fix"
            ));
            mark_pkg_installed(sysroot, manifest, state, pkg, newly_installed, ops, logs);
            PartialFixFlow::Recovered
        }
        Err(still_missing) => {
            logs.push(format!(
                "package '{pkg}' still missing transitive dependencies after apk fix: {}",
                still_missing.join(", ")
            ));
            mark_pkg_missing_deps(
                state,
                pkg,
                &still_missing,
                fix_err.as_deref().or(fallback_err),
            );
            PartialFixFlow::StillMissing
        }
    }
}

fn pending_pkg_names(state: &PkgRestoreState) -> Vec<String> {
    state
        .items
        .iter()
        .filter(|i| {
            matches!(
                i.status,
                PkgItemStatus::Pending | PkgItemStatus::FailedTransient
            )
        })
        .map(|i| i.name.clone())
        .collect()
}

fn mark_remaining_no_space(state: &mut PkgRestoreState, avail_bytes: u64, required_bytes: u64) {
    let detail = format!(
        "overlay free {} MiB < {} MiB required",
        avail_bytes / (1024 * 1024),
        required_bytes / (1024 * 1024)
    );
    for item in &mut state.items {
        if matches!(
            item.status,
            PkgItemStatus::Pending | PkgItemStatus::FailedTransient
        ) {
            item.status = PkgItemStatus::FailedTerminal(TerminalReason::NoSpace);
            item.detail = Some(detail.clone());
        }
    }
}

fn finalize_and_activate(
    sysroot: &Path,
    manifest: &PkgRestoreManifest,
    state: &mut PkgRestoreState,
    newly_installed: &[String],
    ops: &dyn SystemOps,
    logs: &mut Vec<String>,
) -> Result<u64, String> {
    let raw_outcome = verify_and_repair_raw_assets(sysroot, manifest, state, ops);
    logs.extend(raw_outcome.logs);

    let gen = activate_services_staged(
        sysroot,
        manifest,
        newly_installed,
        &raw_outcome.verified_enabled_ids,
        ops,
        logs,
    )?;

    let _ = merge_user_removals_from_disk(sysroot, state);
    state.updated_at = ops.now_unix_secs();
    persist_state_locked(sysroot, state)?;
    Ok(gen)
}

/// Core event-driven restore execution engine (injectable `SystemOps` for host unit tests).
pub fn run_restore(opts: &RunOptions, ops: &dyn SystemOps) -> RunResult {
    let sysroot = &opts.sysroot;
    let mut logs = Vec::new();

    // 1. Single-instance non-blocking guard (O(1) no-op if another instance is running)
    let inst_lock_path = resolve_sysroot(sysroot, FERRO_PKG_RESTORE_LOCK_PATH);
    let _instance_lock = match FileLock::try_lock(&inst_lock_path) {
        Ok(Some(guard)) => guard,
        Ok(None) => {
            logs.push("another ferro-pkg-restore instance is active; exiting cleanly".to_string());
            return RunResult {
                exit_code: 0,
                skipped_busy: true,
                skipped_completed: false,
                state: read_restore_status(sysroot),
                reconcile_gen: None,
                logs,
            };
        }
        Err(e) => {
            logs.push(format!("failed acquiring instance lock: {e}"));
            return RunResult {
                exit_code: 1,
                skipped_busy: false,
                skipped_completed: false,
                state: None,
                reconcile_gen: None,
                logs,
            };
        }
    };

    // 2. Load existing persistent state and check short-circuit terminal states
    let existing = match load_persistent_state(sysroot) {
        Ok(st) => st,
        Err(e) => {
            logs.push(format!("ignoring corrupt previous restore state: {e}"));
            None
        }
    };

    if let Some(ref st) = existing {
        if st.state.is_completed() && opts.reason != RunReason::Manual {
            logs.push(format!(
                "restore already in terminal state '{}'; skipping reboot/hotplug retry",
                st.state.as_str()
            ));
            return RunResult {
                exit_code: 0,
                skipped_busy: false,
                skipped_completed: true,
                state: Some(st.clone()),
                reconcile_gen: None,
                logs,
            };
        }
        if opts.reason == RunReason::Ntp
            && !matches!(
                st.state,
                RestoreOverallState::WaitingNtp | RestoreOverallState::Pending
            )
        {
            logs.push(format!(
                "ntp wakeup ignored because state is '{}'",
                st.state.as_str()
            ));
            return RunResult {
                exit_code: 0,
                skipped_busy: false,
                skipped_completed: false,
                state: Some(st.clone()),
                reconcile_gen: None,
                logs,
            };
        }
    }

    // 3. Load v1 manifest or synthesize from legacy files
    let loaded = match load_or_synthesize_manifest(sysroot) {
        Ok(ManifestDiscovery::Ready(m)) => m,
        Ok(ManifestDiscovery::LegacyDone) => {
            logs.push("legacy restore-user-packages.done present; nothing to do".to_string());
            return RunResult {
                exit_code: 0,
                skipped_busy: false,
                skipped_completed: true,
                state: existing,
                reconcile_gen: None,
                logs,
            };
        }
        Ok(ManifestDiscovery::None) => {
            logs.push("no restore manifest or legacy package list found".to_string());
            return RunResult {
                exit_code: 0,
                skipped_busy: false,
                skipped_completed: false,
                state: existing,
                reconcile_gen: None,
                logs,
            };
        }
        Err(e) => {
            logs.push(format!("manifest load error: {e}"));
            return RunResult {
                exit_code: 1,
                skipped_busy: false,
                skipped_completed: false,
                state: existing,
                reconcile_gen: None,
                logs,
            };
        }
    };

    for bad in &loaded.rejected_tokens {
        logs.push(format!("rejected invalid legacy package token: {bad:?}"));
    }

    let manifest = loaded.manifest;
    let mut state = build_initial_state(&manifest, existing.as_ref(), opts.reason, ops.now_unix_secs());
    if opts.reason == RunReason::Manual && existing.as_ref().is_some_and(|st| st.dismissed) {
        let _ = persist_state_locked(sysroot, &state);
    }

    // 4. Filter packages already installed or provided (`P:` / `p:`) in ROM / current DB
    let satisfied = mark_installed_db_satisfied(sysroot, &mut state);
    if satisfied > 0 {
        logs.push(format!(
            "{satisfied} package(s) already satisfied in ROM/APK DB"
        ));
    }

    // 5. Ensure `/rom/etc/apk/keys/*` are never shadowed by overlay
    match apk::ensure_rom_apk_keys_unshadowed(sysroot) {
        Ok(keys) if !keys.is_empty() => {
            logs.push(format!("restored shadowed ROM APK keys: {}", keys.join(", ")));
        }
        Ok(_) => {}
        Err(e) => logs.push(format!("ROM APK key hygiene warning: {e}")),
    }

    // 6. Classify `local-` build kmod-feed packages as terminal without blocking standard packages
    if apk::is_local_kmods_disabled(sysroot) {
        for item in &mut state.items {
            if matches!(
                item.status,
                PkgItemStatus::Pending | PkgItemStatus::FailedTransient
            ) && apk::is_kmod_feed_pkg(&item.name)
            {
                item.status = PkgItemStatus::FailedTerminal(TerminalReason::LocalKmodsDisabled);
                item.detail = Some("local build: g100s-kmods feed disabled".to_string());
                logs.push(format!(
                    "classified '{}' as failed_terminal(local_kmods_disabled)",
                    item.name
                ));
            }
        }
    }

    let mut newly_installed: Vec<String> = Vec::new();
    let mut waiting_state: Option<(RestoreOverallState, &'static str)> = None;

    // 7. Fast path: zero packages need network `apk add`
    if !pending_pkg_names(&state).is_empty() {
        // Pre-check overlay space before entering network backoff loop
        let pending_now = pending_pkg_names(&state);
        let req_bytes = required_overlay_bytes(&pending_now);
        if let Some(avail) = ops.overlay_avail_bytes(sysroot) {
            if avail < req_bytes {
                mark_remaining_no_space(&mut state, avail, req_bytes);
                logs.push(format!(
                    "aborted APK install: overlay free {} MiB < {} MiB required",
                    avail / (1024 * 1024),
                    req_bytes / (1024 * 1024)
                ));
            }
        }
    }

    // 8. Bounded 3-step readiness + APK install loop (5s -> 15s -> 45s ±10%, total < 65s)
    if !pending_pkg_names(&state).is_empty() {
        let seed = (std::process::id() as u64) ^ ops.now_unix_secs();
        let mut elapsed_ms: u64 = 0;
        let max_attempts = BACKOFF_BASE_MS.len() + 1;

        'backoff: for attempt in 0..max_attempts {
            let _ = merge_user_removals_from_disk(sysroot, &mut state);
            let pending = pending_pkg_names(&state);
            if pending.is_empty() {
                waiting_state = None;
                break 'backoff;
            }

            // Readiness Gate
            match evaluate_readiness(sysroot, &pending, ops) {
                ReadinessStatus::Ready => {
                    waiting_state = None;
                }
                ReadinessStatus::WaitingWan(reason_tag) => {
                    waiting_state = Some((RestoreOverallState::WaitingWan, reason_tag));
                    state.state = RestoreOverallState::WaitingWan;
                    state.reason = Some(reason_tag.to_string());
                    state.updated_at = ops.now_unix_secs();
                    let _ = persist_state_locked(sysroot, &state);
                    if opts.reason == RunReason::Boot && reason_tag == "no_default_route" {
                        logs.push(format!(
                            "readiness gate waiting_wan ({reason_tag}); exiting immediately for WAN ifup hotplug"
                        ));
                        break 'backoff;
                    }
                    logs.push(format!(
                        "readiness gate waiting_wan ({reason_tag}), attempt {}/{max_attempts}",
                        attempt + 1
                    ));
                    if attempt < BACKOFF_BASE_MS.len() {
                        let dur = compute_backoff_duration(attempt, seed, elapsed_ms);
                        elapsed_ms = elapsed_ms.saturating_add(dur.as_millis() as u64);
                        ops.sleep(dur);
                        continue 'backoff;
                    }
                    break 'backoff;
                }
                ReadinessStatus::WaitingNtp(reason_tag) => {
                    waiting_state = Some((RestoreOverallState::WaitingNtp, reason_tag));
                    state.state = RestoreOverallState::WaitingNtp;
                    state.reason = Some(reason_tag.to_string());
                    state.updated_at = ops.now_unix_secs();
                    let _ = persist_state_locked(sysroot, &state);
                    logs.push(format!(
                        "readiness gate waiting_ntp ({reason_tag}); exiting immediately for NTP hotplug"
                    ));
                    break 'backoff;
                }
                ReadinessStatus::NoSpace {
                    avail_bytes,
                    required_bytes,
                } => {
                    mark_remaining_no_space(&mut state, avail_bytes, required_bytes);
                    waiting_state = None;
                    logs.push("overlay space dropped below threshold before apk add".to_string());
                    break 'backoff;
                }
            }

            // Acquire cross-process APK DB lock shared with ferro-apid pkg_mgr.rs
            let apk_lock_path = resolve_sysroot(sysroot, FERRO_APK_LOCK_PATH);
            let apk_guard = match FileLock::lock(&apk_lock_path) {
                Ok(g) => g,
                Err(e) => {
                    logs.push(format!("failed locking {}: {e}", apk_lock_path.display()));
                    break 'backoff;
                }
            };

            // Re-read disk state under lock so user-uninstalled packages are NEVER reinstalled
            let removed = merge_user_removals_from_disk(sysroot, &mut state);
            for r in &removed {
                logs.push(format!("skipping '{r}' (removed by user concurrently)"));
            }
            let _ = mark_installed_db_satisfied(sysroot, &mut state);

            let batch_pkgs = pending_pkg_names(&state);
            if batch_pkgs.is_empty() {
                drop(apk_guard);
                waiting_state = None;
                break 'backoff;
            }

            state.state = RestoreOverallState::Running;
            state.reason = Some(opts.reason.as_str().to_string());
            state.updated_at = ops.now_unix_secs();
            let _ = persist_state_locked(sysroot, &state);

            let apk_prog = apk_bin(sysroot);
            let installed_pkg_count = InstalledApkDb::load(sysroot).packages.len();
            let kmods_park = apk::ScopedKmodsFeedPark::maybe_park(sysroot, &batch_pkgs);

            // Step A: `apk update`
            let mut update_transient_abort = false;
            let mut update_had_transient_error = false;
            match ops.run_cmd(&apk_prog, &["update"]) {
                Ok(out) if out.success() => {}
                Ok(out) => {
                    let combined = out.combined();
                    if apk::is_tls_clock_error(&combined) {
                        waiting_state =
                            Some((RestoreOverallState::WaitingNtp, "apk_tls_cert_time_error"));
                        state.state = RestoreOverallState::WaitingNtp;
                        state.reason = Some("apk_tls_cert_time_error".to_string());
                        state.updated_at = ops.now_unix_secs();
                        let _ = persist_state_locked(sysroot, &state);
                        logs.push(
                            "apk update hit TLS certificate time error; transitioning to waiting_ntp"
                                .to_string(),
                        );
                        drop(kmods_park);
                        drop(apk_guard);
                        break 'backoff;
                    }
                    if apk::classify_apk_error(&combined) == ApkErrorClass::NoSpace {
                        let detail = compact_err_detail(&combined);
                        for pkg in &batch_pkgs {
                            if let Some(item) = state.items.iter_mut().find(|i| &i.name == pkg) {
                                item.status =
                                    PkgItemStatus::FailedTerminal(TerminalReason::NoSpace);
                                item.attempts = item.attempts.saturating_add(1);
                                item.detail = Some(detail.clone());
                            }
                        }
                        logs.push(format!("apk update hit ENOSPC: {detail}"));
                        state.updated_at = ops.now_unix_secs();
                        let _ = persist_state_locked(sysroot, &state);
                        drop(kmods_park);
                        drop(apk_guard);
                        break 'backoff;
                    }
                    let usable =
                        apk::apk_update_has_usable_indexes(&combined, installed_pkg_count, sysroot);
                    let fetch_transient = apk::has_transient_fetch_error(&combined)
                        || apk::classify_apk_error(&combined) == ApkErrorClass::Transient;
                    if !usable {
                        update_transient_abort = true;
                        update_had_transient_error = true;
                        let detail = compact_err_detail(&combined);
                        for pkg in &batch_pkgs {
                            if let Some(item) = state.items.iter_mut().find(|i| &i.name == pkg) {
                                item.status = PkgItemStatus::FailedTransient;
                                item.attempts = item.attempts.saturating_add(1);
                                item.detail = Some(detail.clone());
                            }
                        }
                        logs.push(format!(
                            "apk update yielded no usable remote indexes (attempt {}/{max_attempts}): {detail}",
                            attempt + 1
                        ));
                    } else {
                        update_had_transient_error = fetch_transient;
                        logs.push(format!(
                            "apk update reported partial repo error (rc={}, transient_fetch={update_had_transient_error}); proceeding with available indexes",
                            out.exit_code
                        ));
                    }
                }
                Err(e) => {
                    update_transient_abort = true;
                    update_had_transient_error = true;
                    logs.push(format!("apk update exec error: {e}"));
                }
            }

            if !update_transient_abort {
                // Step B: Single batched `apk add -- <pkgs...>`
                let mut batch_args: Vec<&str> = Vec::with_capacity(batch_pkgs.len() + 2);
                batch_args.push("add");
                batch_args.push("--");
                for p in &batch_pkgs {
                    batch_args.push(p.as_str());
                }

                match ops.run_cmd(&apk_prog, &batch_args) {
                    Ok(out) if out.success() => {
                        let db_after_batch = InstalledApkDb::load(sysroot);
                        let mut fix_tried = false;
                        let mut hit_ntp = false;
                        let mut hit_nospace = false;
                        let mut ok_count = 0usize;
                        for pkg in &batch_pkgs {
                            let broken_missing = if db_after_batch.is_satisfied(pkg) {
                                db_after_batch.is_transitively_satisfied(pkg).err()
                            } else {
                                None
                            };

                            if let Some(missing) = broken_missing {
                                let current_check = if fix_tried {
                                    InstalledApkDb::load(sysroot).is_transitively_satisfied(pkg)
                                } else {
                                    Err(missing)
                                };
                                match current_check {
                                    Ok(()) => {
                                        mark_pkg_installed(
                                            sysroot,
                                            &manifest,
                                            &mut state,
                                            pkg,
                                            &mut newly_installed,
                                            ops,
                                            &mut logs,
                                        );
                                        ok_count += 1;
                                    }
                                    Err(cur_missing) => {
                                        let flow = recover_partial_pkg_in_db(
                                            sysroot,
                                            &manifest,
                                            &mut state,
                                            &mut newly_installed,
                                            &mut waiting_state,
                                            &apk_prog,
                                            pkg,
                                            &cur_missing,
                                            !fix_tried,
                                            None,
                                            ops,
                                            &mut logs,
                                        );
                                        fix_tried = true;
                                        match flow {
                                            PartialFixFlow::Recovered => ok_count += 1,
                                            PartialFixFlow::StillMissing => {}
                                            PartialFixFlow::AbortNtp => {
                                                hit_ntp = true;
                                                break;
                                            }
                                            PartialFixFlow::AbortNoSpace => {
                                                hit_nospace = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                            } else {
                                mark_pkg_installed(
                                    sysroot,
                                    &manifest,
                                    &mut state,
                                    pkg,
                                    &mut newly_installed,
                                    ops,
                                    &mut logs,
                                );
                                ok_count += 1;
                            }
                        }
                        if hit_nospace {
                            mark_pending_aborted_nospace(&mut state);
                        }
                        if hit_ntp {
                            state.updated_at = ops.now_unix_secs();
                            let _ = persist_state_locked(sysroot, &state);
                            drop(kmods_park);
                            drop(apk_guard);
                            break 'backoff;
                        }
                        if ok_count > 0 {
                            logs.push(format!(
                                "batched apk add succeeded for {ok_count}/{} package(s)",
                                batch_pkgs.len()
                            ));
                        }
                    }
                    Ok(batch_out) => {
                        let batch_combined = batch_out.combined();
                        if apk::is_tls_clock_error(&batch_combined) {
                            waiting_state =
                                Some((RestoreOverallState::WaitingNtp, "apk_tls_cert_time_error"));
                            state.state = RestoreOverallState::WaitingNtp;
                            state.reason = Some("apk_tls_cert_time_error".to_string());
                            state.updated_at = ops.now_unix_secs();
                            let _ = persist_state_locked(sysroot, &state);
                            logs.push(
                                "batched apk add hit TLS certificate time error; transitioning to waiting_ntp"
                                    .to_string(),
                            );
                            drop(kmods_park);
                            drop(apk_guard);
                            break 'backoff;
                        }

                        logs.push(format!(
                            "batched apk add failed (rc={}); falling back to per-package isolation",
                            batch_out.exit_code
                        ));

                        // Step C: Per-package isolation fallback
                        let mut hit_ntp = false;
                        let mut hit_nospace = false;
                        let mut fix_tried_since_last_add = false;
                        for pkg in &batch_pkgs {
                            let _ = merge_user_removals_from_disk(sysroot, &mut state);
                            if state.items.iter().any(|i| {
                                &i.name == pkg
                                    && i.status
                                        == PkgItemStatus::FailedTerminal(
                                            TerminalReason::RemovedByUser,
                                        )
                            }) {
                                logs.push(format!("skipping '{pkg}' (removed by user)"));
                                continue;
                            }

                            let db_now = InstalledApkDb::load(sysroot);
                            match db_now.is_transitively_satisfied(pkg) {
                                Ok(()) => {
                                    mark_pkg_installed(
                                        sysroot,
                                        &manifest,
                                        &mut state,
                                        pkg,
                                        &mut newly_installed,
                                        ops,
                                        &mut logs,
                                    );
                                    continue;
                                }
                                Err(missing) if db_now.is_satisfied(pkg) => {
                                    // Partial APK transaction: `pkg` was written to
                                    // `/lib/apk/db/installed` without one or more transitive
                                    // `D:` dependencies. Recover via `apk fix --no-scripts`.
                                    let flow = recover_partial_pkg_in_db(
                                        sysroot,
                                        &manifest,
                                        &mut state,
                                        &mut newly_installed,
                                        &mut waiting_state,
                                        &apk_prog,
                                        pkg,
                                        &missing,
                                        !fix_tried_since_last_add,
                                        None,
                                        ops,
                                        &mut logs,
                                    );
                                    fix_tried_since_last_add = true;
                                    match flow {
                                        PartialFixFlow::AbortNtp => {
                                            hit_ntp = true;
                                            break;
                                        }
                                        PartialFixFlow::AbortNoSpace => {
                                            hit_nospace = true;
                                            break;
                                        }
                                        PartialFixFlow::Recovered
                                        | PartialFixFlow::StillMissing => continue,
                                    }
                                }
                                Err(_) => {}
                            }

                            fix_tried_since_last_add = false;
                            match ops.run_cmd(&apk_prog, &["add", "--", pkg.as_str()]) {
                                Ok(out) if out.success() => {
                                    let db_after = InstalledApkDb::load(sysroot);
                                    if db_after.is_satisfied(pkg) {
                                        if let Err(missing) = db_after.is_transitively_satisfied(pkg)
                                        {
                                            let flow = recover_partial_pkg_in_db(
                                                sysroot,
                                                &manifest,
                                                &mut state,
                                                &mut newly_installed,
                                                &mut waiting_state,
                                                &apk_prog,
                                                pkg,
                                                &missing,
                                                true,
                                                None,
                                                ops,
                                                &mut logs,
                                            );
                                            fix_tried_since_last_add = true;
                                            match flow {
                                                PartialFixFlow::AbortNtp => {
                                                    hit_ntp = true;
                                                    break;
                                                }
                                                PartialFixFlow::AbortNoSpace => {
                                                    hit_nospace = true;
                                                    break;
                                                }
                                                PartialFixFlow::Recovered
                                                | PartialFixFlow::StillMissing => continue,
                                            }
                                        }
                                    }
                                    mark_pkg_installed(
                                        sysroot,
                                        &manifest,
                                        &mut state,
                                        pkg,
                                        &mut newly_installed,
                                        ops,
                                        &mut logs,
                                    );
                                }
                                Ok(out) => {
                                    let combined = out.combined();
                                    let detail = compact_err_detail(&combined);
                                    let err_class = apk::classify_apk_error(&combined);
                                    if !matches!(
                                        err_class,
                                        ApkErrorClass::TlsClockError | ApkErrorClass::NoSpace
                                    ) {
                                        let db_after = InstalledApkDb::load(sysroot);
                                        if db_after.is_satisfied(pkg) {
                                            if let Err(missing) =
                                                db_after.is_transitively_satisfied(pkg)
                                            {
                                                let flow = recover_partial_pkg_in_db(
                                                    sysroot,
                                                    &manifest,
                                                    &mut state,
                                                    &mut newly_installed,
                                                    &mut waiting_state,
                                                    &apk_prog,
                                                    pkg,
                                                    &missing,
                                                    true,
                                                    Some(detail.as_str()),
                                                    ops,
                                                    &mut logs,
                                                );
                                                fix_tried_since_last_add = true;
                                                match flow {
                                                    PartialFixFlow::AbortNtp => {
                                                        hit_ntp = true;
                                                        break;
                                                    }
                                                    PartialFixFlow::AbortNoSpace => {
                                                        hit_nospace = true;
                                                        break;
                                                    }
                                                    PartialFixFlow::Recovered
                                                    | PartialFixFlow::StillMissing => continue,
                                                }
                                            }
                                        }
                                    }

                                    match err_class {
                                        ApkErrorClass::TlsClockError => {
                                            waiting_state = Some((
                                                RestoreOverallState::WaitingNtp,
                                                "apk_tls_cert_time_error",
                                            ));
                                            state.state = RestoreOverallState::WaitingNtp;
                                            state.reason =
                                                Some("apk_tls_cert_time_error".to_string());
                                            hit_ntp = true;
                                            break;
                                        }
                                        ApkErrorClass::NoSpace => {
                                            if let Some(item) =
                                                state.items.iter_mut().find(|i| &i.name == pkg)
                                            {
                                                item.status = PkgItemStatus::FailedTerminal(
                                                    TerminalReason::NoSpace,
                                                );
                                                item.attempts = item.attempts.saturating_add(1);
                                                item.detail = Some(detail);
                                            }
                                            hit_nospace = true;
                                            break;
                                        }
                                        ApkErrorClass::NotFound => {
                                            if let Some(item) =
                                                state.items.iter_mut().find(|i| &i.name == pkg)
                                            {
                                                if update_had_transient_error {
                                                    // Never permanently mark NotFound while apk update
                                                    // reported a transient remote fetch failure.
                                                    item.status = PkgItemStatus::FailedTransient;
                                                    item.detail = Some(format!(
                                                        "{detail} (deferred: apk update had transient errors)"
                                                    ));
                                                } else {
                                                    item.status = PkgItemStatus::FailedTerminal(
                                                        TerminalReason::NotFound,
                                                    );
                                                    item.detail = Some(detail);
                                                }
                                                item.attempts = item.attempts.saturating_add(1);
                                            }
                                        }
                                        ApkErrorClass::AbiMismatch => {
                                            if let Some(item) =
                                                state.items.iter_mut().find(|i| &i.name == pkg)
                                            {
                                                item.status = PkgItemStatus::FailedTerminal(
                                                    TerminalReason::AbiMismatch,
                                                );
                                                item.attempts = item.attempts.saturating_add(1);
                                                item.detail = Some(detail);
                                            }
                                        }
                                        ApkErrorClass::Transient => {
                                            if let Some(item) =
                                                state.items.iter_mut().find(|i| &i.name == pkg)
                                            {
                                                item.status = PkgItemStatus::FailedTransient;
                                                item.attempts = item.attempts.saturating_add(1);
                                                item.detail = Some(detail);
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if let Some(item) =
                                        state.items.iter_mut().find(|i| &i.name == pkg)
                                    {
                                        item.status = PkgItemStatus::FailedTransient;
                                        item.attempts = item.attempts.saturating_add(1);
                                        item.detail = Some(e);
                                    }
                                }
                            }
                        }

                        if hit_nospace {
                            mark_pending_aborted_nospace(&mut state);
                        }
                        if hit_ntp {
                            state.updated_at = ops.now_unix_secs();
                            let _ = persist_state_locked(sysroot, &state);
                            drop(kmods_park);
                            drop(apk_guard);
                            break 'backoff;
                        }
                    }
                    Err(e) => {
                        for pkg in &batch_pkgs {
                            if let Some(item) = state.items.iter_mut().find(|i| &i.name == pkg) {
                                item.status = PkgItemStatus::FailedTransient;
                                item.attempts = item.attempts.saturating_add(1);
                                item.detail = Some(e.clone());
                            }
                        }
                    }
                }
            }

            state.updated_at = ops.now_unix_secs();
            let _ = persist_state_locked(sysroot, &state);
            drop(kmods_park);
            drop(apk_guard);

            if pending_pkg_names(&state).is_empty() {
                waiting_state = None;
                break 'backoff;
            }
            if attempt < BACKOFF_BASE_MS.len() {
                let dur = compute_backoff_duration(attempt, seed, elapsed_ms);
                elapsed_ms = elapsed_ms.saturating_add(dur.as_millis() as u64);
                ops.sleep(dur);
            }
        }
    }

    // 9. Verify raw binaries, run 4-stage topological activation & bump reconcile-apps.gen
    let _ = merge_user_removals_from_disk(sysroot, &mut state);
    let remaining = pending_pkg_names(&state);
    if remaining.is_empty() {
        state.state = completed_state_for(&state);
        state.reason = Some(opts.reason.as_str().to_string());
        let _ = fs::remove_file(resolve_sysroot(sysroot, LEGACY_FAILED_REL_PATH));
        let _ = apk::cleanup_apk_index_cache(sysroot);
    } else if let Some((ws, wreason)) = waiting_state {
        state.state = ws;
        state.reason = Some(wreason.to_string());
    } else {
        state.state = RestoreOverallState::Pending;
        state.reason = Some("transient_retry_exhausted".to_string());
    }

    let should_activate = remaining.is_empty()
        || !newly_installed.is_empty()
        || !manifest.raw_binaries.is_empty()
        || !manifest.geo_assets.is_empty();

    let reconcile_gen = if should_activate {
        match finalize_and_activate(sysroot, &manifest, &mut state, &newly_installed, ops, &mut logs)
        {
            Ok(gen) => {
                // Re-evaluate Completed vs CompletedWithWarnings after raw binary verification
                if pending_pkg_names(&state).is_empty() {
                    let recomputed = completed_state_for(&state);
                    if state.state != recomputed {
                        state.state = recomputed;
                        state.updated_at = ops.now_unix_secs();
                        let _ = persist_state_locked(sysroot, &state);
                    }
                }
                Some(gen)
            }
            Err(e) => {
                logs.push(format!("finalization error: {e}"));
                None
            }
        }
    } else {
        state.updated_at = ops.now_unix_secs();
        let _ = persist_state_locked(sysroot, &state);
        None
    };

    RunResult {
        exit_code: 0,
        skipped_busy: false,
        skipped_completed: false,
        state: Some(state),
        reconcile_gen,
        logs,
    }
}

/// Build a dry-run JSON plan without mutating state or invoking `apk`.
pub fn build_plan_json(sysroot: &Path) -> Result<String, String> {
    match load_or_synthesize_manifest(sysroot)? {
        ManifestDiscovery::None => Ok(JsonValue::Object(vec![
            ("status".to_string(), JsonValue::Str("idle".to_string())),
            ("packages".to_string(), JsonValue::Array(Vec::new())),
        ])
        .to_json_pretty()),
        ManifestDiscovery::LegacyDone => Ok(JsonValue::Object(vec![
            (
                "status".to_string(),
                JsonValue::Str("legacy_done".to_string()),
            ),
            ("packages".to_string(), JsonValue::Array(Vec::new())),
        ])
        .to_json_pretty()),
        ManifestDiscovery::Ready(loaded) => {
            let db = InstalledApkDb::load(sysroot);
            let local_kmods_off = apk::is_local_kmods_disabled(sysroot);
            let existing = load_persistent_state(sysroot).ok().flatten();
            let mut items = Vec::new();
            for pkg in &loaded.manifest.apk_world {
                let planned_action = if existing.as_ref().is_some_and(|st| {
                    st.items.iter().any(|i| {
                        &i.name == pkg
                            && i.status
                                == PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser)
                    })
                }) {
                    "skip_removed_by_user"
                } else if db.is_transitively_satisfied(pkg).is_ok() {
                    "satisfied_in_rom"
                } else if local_kmods_off && apk::is_kmod_feed_pkg(pkg) {
                    "skip_local_kmods_disabled"
                } else {
                    "install"
                };
                items.push(JsonValue::Object(vec![
                    ("name".to_string(), JsonValue::Str(pkg.clone())),
                    (
                        "action".to_string(),
                        JsonValue::Str(planned_action.to_string()),
                    ),
                ]));
            }
            let obj = JsonValue::Object(vec![
                (
                    "source".to_string(),
                    JsonValue::Str(loaded.manifest.source.as_str().to_string()),
                ),
                (
                    "local_kmods_disabled".to_string(),
                    JsonValue::Bool(local_kmods_off),
                ),
                ("packages".to_string(), JsonValue::Array(items)),
                (
                    "disabled_services".to_string(),
                    JsonValue::Array(
                        loaded
                            .manifest
                            .disabled_services
                            .iter()
                            .cloned()
                            .map(JsonValue::Str)
                            .collect(),
                    ),
                ),
                (
                    "rejected_tokens".to_string(),
                    JsonValue::Array(
                        loaded
                            .rejected_tokens
                            .iter()
                            .cloned()
                            .map(JsonValue::Str)
                            .collect(),
                    ),
                ),
                (
                    "raw_binaries".to_string(),
                    JsonValue::Array(
                        loaded
                            .manifest
                            .raw_binaries
                            .iter()
                            .map(|b| b.to_json())
                            .collect(),
                    ),
                ),
                (
                    "geo_assets".to_string(),
                    JsonValue::Array(
                        loaded
                            .manifest
                            .geo_assets
                            .iter()
                            .map(|g| g.to_json())
                            .collect(),
                    ),
                ),
            ]);
            Ok(obj.to_json_pretty())
        }
    }
}

/// Format status JSON for `ferro-pkg-restore status [--root <dir>]`.
pub fn format_status_json(sysroot: &Path) -> String {
    if let Some(st) = read_restore_status(sysroot) {
        return st.to_json_pretty();
    }
    PkgRestoreState {
        schema: 1,
        state: RestoreOverallState::Idle,
        reason: None,
        updated_at: 0,
        dismissed: false,
        npu_offload_rearmed: false,
        items: Vec::new(),
        raw_binaries: Vec::new(),
        geo_assets: Vec::new(),
    }
    .to_json_pretty()
}

fn usage() -> &'static str {
    "Usage: ferro-pkg-restore <subcommand> [options]\n\
\n\
Subcommands:\n\
  run [--reason boot|iface|ntp|manual] [--root <dir>]   Run event-driven package restore\n\
  status [--root <dir>]                                 Print restore status JSON\n\
  plan [--root <dir>]                                   Dry-run manifest inspection JSON\n"
}

fn parse_root_and_reason(args: &[String], allow_reason: bool) -> Result<(RunReason, PathBuf), String> {
    let mut reason = RunReason::Boot;
    let mut root = PathBuf::from("/");
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(val) = arg.strip_prefix("--root=") {
            root = PathBuf::from(val);
            i += 1;
        } else if allow_reason && arg.starts_with("--reason=") {
            let val = &arg["--reason=".len()..];
            reason = RunReason::from_str(val)?;
            i += 1;
        } else {
            match arg {
                "--root" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "--root requires a directory argument".to_string())?;
                    root = PathBuf::from(val);
                    i += 2;
                }
                "--reason" if allow_reason => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "--reason requires boot|iface|ntp|manual".to_string())?;
                    reason = RunReason::from_str(val)?;
                    i += 2;
                }
                other => {
                    return Err(format!("unknown argument '{other}'"));
                }
            }
        }
    }
    Ok((reason, root))
}

/// CLI entrypoint wired into `zte-core` multicall (`/usr/sbin/ferro-pkg-restore`).
pub fn run_cli(args: &[String]) -> i32 {
    let slice = match args.first().map(|s| s.as_str()) {
        Some(first)
            if first == "ferro-pkg-restore"
                || first.ends_with("/ferro-pkg-restore")
                || first == "restore-user-packages"
                || first.ends_with("/restore-user-packages") =>
        {
            &args[1..]
        }
        _ => args,
    };

    let Some(subcmd) = slice.first().map(String::as_str) else {
        eprint!("{}", usage());
        return 2;
    };

    match subcmd {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            0
        }
        "run" => match parse_root_and_reason(&slice[1..], true) {
            Ok((reason, sysroot)) => {
                let res = run_restore(&RunOptions { reason, sysroot }, &RealSystemOps);
                for line in &res.logs {
                    let lower = line.to_ascii_lowercase();
                    let is_err_line = res.exit_code != 0
                        || lower.contains(" error")
                        || lower.starts_with("failed ")
                        || lower.starts_with("aborted ")
                        || lower.contains("enospc");
                    if is_err_line {
                        eprintln!("{line}");
                    } else {
                        println!("{line}");
                    }
                }
                res.exit_code
            }
            Err(e) => {
                eprintln!("ferro-pkg-restore: {e}");
                2
            }
        },
        "status" => match parse_root_and_reason(&slice[1..], false) {
            Ok((_, sysroot)) => {
                println!("{}", format_status_json(&sysroot));
                0
            }
            Err(e) => {
                eprintln!("ferro-pkg-restore: {e}");
                2
            }
        },
        "plan" => match parse_root_and_reason(&slice[1..], false) {
            Ok((_, sysroot)) => match build_plan_json(&sysroot) {
                Ok(out) => {
                    println!("{out}");
                    0
                }
                Err(e) => {
                    eprintln!("ferro-pkg-restore: {e}");
                    1
                }
            },
            Err(e) => {
                eprintln!("ferro-pkg-restore: {e}");
                2
            }
        },
        other => {
            eprintln!("ferro-pkg-restore: unknown subcommand '{other}'\n{}", usage());
            2
        }
    }
}
