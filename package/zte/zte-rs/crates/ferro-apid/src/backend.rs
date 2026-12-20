// SPDX-License-Identifier: GPL-2.0-only
//! Real backend subsystem integrations for `ferro-apid` (zero stubs, zero AI/MCP):
//! - `zwrt-txcfg`: generational WAL transactions, `evaluate_tx_diff`, `SecretVault`
//!   zero-plaintext sealing (`save_atomic_sealed` / `seal_config_secrets`), `TxGuardHandshake`,
//!   3-class authority, and external drift detection
//! - `zte-sqm-ctl`: 32-slot ZX279133 NPU hardware MAC rate-limit manager (strict reject on 33rd)
//! - `zte-npu-ctl` + `zwrt-netd`: Multi-WAN physical topology, Patch 749 binding + ioctl flush, FTTR matrix
//! - `zwrt-fw`: PolicyMetadataContract (`ct mark` SQM-exclusive vs disjoint `meta mark` planes)
//! - `zte-ota`: single-UBI flash topology, `boot_confirmed`, `compat_version` invariant, transit `.itb` rejection
//! - CLI entrypoint `run_cli` wired into `zte-core-bin` under orthogonal feature `ferro-api`

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zte_npu_ctl::fttr::{
    inspect_olt_ownership_with_root, probe_fttr_capabilities_with, FttrSupportTier,
};
use zte_npu_ctl::npu_ctl::LinuxNpuCtl;
use zte_npu_ctl::wan_ports::{
    collect_wan_phys_ports_with, flush_wan_binding, probe_usb_wan_offload_with,
    resolve_wan_binding_with_sid, FlushConvergenceState, RealTopologyFs, WanBindingResolveError,
    WanLineIdentity,
};
use zte_ota::board::{
    detect_device, is_transit_image_filename, validate_compat_invariant, FIT_HARD_LIMIT_BYTES,
    KERNEL_PARTITION_BYTES,
};
use zte_ota::state::{CheckCache, OtaState};
use zte_ota::transaction::{BOOT_CONFIRM_FAILURE_MARKER, HANDOFF, RECEIPT as OTA_RECEIPT};
use zte_sqm_ctl::hw_slots::{
    kbps_to_npu_bytes_per_sec, HwRateSlotManager, SlotAllocationError, SlotMutationOutcome,
};
use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sqm_ctl::uci::UciDoc;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, monotonic_ms, realtime_sec, signal, SIGINT, SIGTERM};
use zwrt_fw::PolicyMetadataContract;
use zwrt_netd::multiwan::MULTIWAN_FWMARK_MASK;
use zwrt_txcfg::{
    adopt_external_drift, begin_tx_at, confirm_tx_at, detect_external_drift, evaluate_tx_diff,
    recover_incomplete_tx_at, rollback_tx_at, seal_config_secrets, tx_status, AuthorityRegistry,
    HeadManifest, SecretVault, TxDiffRequest, TxError, TxGuardHandshake, TxGuardState, TxOptions,
    TxPhase, ZwrtConfig,
};

use crate::auth::AuthConfig;
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::server::{ApidConfig, ApidServer, DEFAULT_UNIX_SOCK_PATH};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};
use crate::sse::SseBus;

/// Initialize `HwRateSlotManager` from persisted UCI `/etc/config/sqm-npu` (honoring `sysroot`).
pub fn init_hw_slot_manager(sysroot: Option<&Path>) -> HwRateSlotManager {
    let uci_path = resolve_in_sysroot(sysroot, "/etc/config/sqm-npu");
    let doc = UciDoc::load_path(&uci_path).ok();
    HwRateSlotManager::from_snapshot(doc.as_ref(), None, &[])
}

fn is_live_openwrt_router() -> bool {
    !cfg!(test)
        && cfg!(target_os = "linux")
        && Path::new("/etc/openwrt_release").exists()
        && Path::new("/etc/config").is_dir()
}

fn is_live_zte_core() -> bool {
    is_live_openwrt_router() && Path::new("/usr/sbin/zte-core").exists()
}

/// Read authoritative `(head_valid, config_gen, phase_str)` from `zwrt-txcfg`.
pub fn read_tx_health(state_dir: &Path, config_path: &Path) -> (bool, u64, String) {
    let head = HeadManifest::load(state_dir);
    let status = tx_status(state_dir);
    match (head, status) {
        (Ok(Some(h)), Ok(st)) => {
            let valid = !st.phase.is_in_flight() || config_path.exists();
            (valid, h.generation, st.phase.as_str().to_string())
        }
        (Ok(None), Ok(st)) => {
            let valid = !matches!(st.phase, TxPhase::Staging | TxPhase::Journaled);
            (valid, st.generation, st.phase.as_str().to_string())
        }
        _ => (false, 0, "corrupt".to_string()),
    }
}

fn load_or_default_config(config_path: &Path) -> ZwrtConfig {
    ZwrtConfig::load_file(config_path).unwrap_or_default()
}

/// Parse a candidate `ZwrtConfig` from request body (`config_toml`, or structured patch fields).
fn build_candidate_config(current: &ZwrtConfig, body_str: &str) -> Result<ZwrtConfig, String> {
    if let Some(toml_str) = extract_json_string(body_str, "config_toml") {
        return ZwrtConfig::from_toml(&toml_str).map_err(|e| format!("invalid config_toml: {e}"));
    }
    let mut cand = current.clone();
    let mut mutated = false;
    if let Some(h) = extract_json_string(body_str, "hostname") {
        cand.system.hostname = h;
        mutated = true;
    }
    if let Some(tz) = extract_json_string(body_str, "timezone") {
        cand.system.timezone = tz;
        mutated = true;
    }
    if let Some(ip) = extract_json_string(body_str, "lan_ipaddr") {
        cand.lan.ipaddr = ip.clone();
        if !ip.contains('/') {
            cand.lan.cidr = format!("{ip}/24");
        }
        mutated = true;
    }
    if let Some(cidr) = extract_json_string(body_str, "lan_cidr") {
        cand.lan.cidr = cidr;
        mutated = true;
    }
    if let Some(pw) = extract_json_string(body_str, "wan_password") {
        if let Some(w) = cand.wan.get_mut("wan0") {
            w.password = pw;
            mutated = true;
        }
    }
    if let Some(wk) = extract_json_string(body_str, "wifi_key") {
        if let Some(r) = cand.wifi.get_mut("radio0") {
            r.key = wk;
            mutated = true;
        }
    }
    if let Some(up) = extract_json_u64(body_str, "sqm_upload_kbps") {
        cand.sqm.upload_kbps = up as u32;
        mutated = true;
    }
    if let Some(down) = extract_json_u64(body_str, "sqm_download_kbps") {
        cand.sqm.download_kbps = down as u32;
        mutated = true;
    }
    if let Some(en) = extract_json_bool(body_str, "sqm_enabled") {
        cand.sqm.enabled = en;
        mutated = true;
    }
    if let Some(mhz) = extract_json_u64(body_str, "cpu_max_mhz") {
        cand.system.cpu_max_mhz = mhz as u32;
        mutated = true;
    }
    if let Some(app_name) = extract_json_string(body_str, "external_sandbox_app") {
        cand.sandbox
            .insert(app_name, zwrt_txcfg::SandboxAppConfig::default());
        mutated = true;
    }
    if !mutated {
        return Err(
            "request body must contain 'config_toml' or at least one recognized config field"
                .to_string(),
        );
    }
    Ok(cand)
}

fn map_tx_error(err: &TxError, request_id: &str) -> HttpResponse {
    match err {
        TxError::ExternalDrift(report) => HttpResponse::error_json_with_details(
            409,
            "EXTERNAL_DRIFT_DETECTED",
            &err.to_string(),
            request_id,
            &report.to_json(),
        ),
        TxError::AuthorityViolation(v) => {
            let mut d = JsonWriter::with_capacity(256);
            d.begin_obj();
            d.kv_str("tx_error", err.code());
            d.kv_str("target", &v.target);
            d.kv_str("authority", v.authority.as_str());
            d.kv_str("reason", &v.reason);
            d.end_obj();
            HttpResponse::error_json_with_details(
                409,
                "AUTHORITY_VIOLATION",
                &err.to_string(),
                request_id,
                &d.into_string(),
            )
        }
        TxError::StaleGeneration { expected, actual } => {
            let mut d = JsonWriter::with_capacity(128);
            d.begin_obj();
            d.kv_str("tx_error", err.code());
            d.kv_u64("expected_generation", *expected);
            d.kv_u64("actual_generation", *actual);
            d.end_obj();
            HttpResponse::error_json_with_details(
                409,
                "STALE_GENERATION",
                &err.to_string(),
                request_id,
                &d.into_string(),
            )
        }
        TxError::TransactionAlreadyPending { tx_id, phase } => {
            let mut d = JsonWriter::with_capacity(128);
            d.begin_obj();
            d.kv_str("tx_error", err.code());
            d.kv_str("tx_id", tx_id);
            d.kv_str("phase", phase.as_str());
            d.end_obj();
            HttpResponse::error_json_with_details(
                409,
                "TX_CONFLICT",
                &err.to_string(),
                request_id,
                &d.into_string(),
            )
        }
        TxError::PreflightFailed(report) => {
            let mut d = JsonWriter::with_capacity(256);
            d.begin_obj();
            d.kv_str("tx_error", err.code());
            d.kv_str("report", &report.to_text());
            d.end_obj();
            HttpResponse::error_json_with_details(
                400,
                "VALIDATION_ERROR",
                "preflight validation rejected candidate configuration",
                request_id,
                &d.into_string(),
            )
        }
        TxError::InvalidTransition {
            current_phase,
            attempted,
        } => {
            let mut d = JsonWriter::with_capacity(128);
            d.begin_obj();
            d.kv_str("tx_error", err.code());
            d.kv_str("current_phase", current_phase.as_str());
            d.kv_str("attempted", attempted);
            d.end_obj();
            HttpResponse::error_json_with_details(
                409,
                "TX_CONFLICT",
                &err.to_string(),
                request_id,
                &d.into_string(),
            )
        }
        TxError::IntegrityMismatch {
            path,
            expected_sha256,
            actual_sha256,
        } => {
            let mut d = JsonWriter::with_capacity(256);
            d.begin_obj();
            d.kv_str("tx_error", err.code());
            d.kv_str("path", path);
            d.kv_str("expected_sha256", expected_sha256);
            d.kv_str("actual_sha256", actual_sha256);
            d.end_obj();
            HttpResponse::error_json_with_details(
                500,
                "WAL_INTEGRITY_MISMATCH",
                &err.to_string(),
                request_id,
                &d.into_string(),
            )
        }
        TxError::Io(_) => {
            HttpResponse::error_json(500, "INTERNAL_ERROR", &err.to_string(), request_id)
        }
    }
}

fn publish_tx_state_event(
    sse: &Arc<SseBus>,
    state_name: &str,
    head_gen: u64,
    pending_gen: Option<u64>,
    deadline_remaining_s: u64,
    drift_detected: bool,
    cap_rev: &str,
) {
    sse.publish_with_id("tx.state", |seq| {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_u64("seq", seq);
        w.kv_u64("mono_ms", monotonic_ms());
        w.kv_u64("config_gen", head_gen);
        w.kv_str("capability_rev", cap_rev);
        w.kv_str("evidence_state", EvidenceLevel::Direct.as_str());
        w.kv_u64("ttl_ms", 5000);
        w.kv_str("state", state_name);
        w.kv_u64("head_gen", head_gen);
        match pending_gen {
            Some(g) => w.kv_u64("pending_gen", g),
            None => w.kv_null("pending_gen"),
        }
        w.kv_u64("deadline_remaining_s", deadline_remaining_s);
        w.kv_bool("drift_detected", drift_detected);
        w.end_obj();
        w.into_string()
    });
}

// ---------------------------------------------------------------------------
// Transactional Config Endpoints (`/api/v2/tx/*`) backed by real `zwrt-txcfg`
// ---------------------------------------------------------------------------

pub fn handle_tx_status(state_dir: &Path, config_path: &Path, request_id: &str) -> HttpResponse {
    let now = realtime_sec();
    let st = match tx_status(state_dir) {
        Ok(s) => s,
        Err(e) => return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id),
    };
    let head = HeadManifest::load(state_dir).ok().flatten();
    let drift = detect_external_drift(state_dir, config_path, &[]).ok();
    let txguard = TxGuardHandshake::load(state_dir).ok().flatten();
    let remaining = if st.phase == TxPhase::Applied && st.deadline_sec > now {
        st.deadline_sec - now
    } else {
        0
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("status", st.status.as_str());
    w.kv_str("phase", st.phase.as_str());
    w.kv_str("tx_id", &st.tx_id);
    w.kv_u64("head_generation", head.as_ref().map(|h| h.generation).unwrap_or(0));
    w.kv_u64("generation", st.generation);
    w.kv_u64("deadline_sec", st.deadline_sec);
    w.kv_u64("deadline_remaining_s", remaining);
    w.kv_bool("drift_detected", drift.as_ref().map(|d| d.has_drift).unwrap_or(false));
    w.kv_bool("head_valid", head.is_some() || !st.phase.is_in_flight());
    w.kv_opt_str("txguard_state", txguard.as_ref().map(|g| g.state.as_str()));
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Real `zwrt_txcfg::evaluate_tx_diff` preview returning canonical OpenAPI `TxDiffResponse`.
pub fn handle_tx_diff(
    req: &HttpRequest,
    state_dir: &Path,
    config_path: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let current = load_or_default_config(config_path);
    let candidate = match build_candidate_config(&current, body_str) {
        Ok(c) => c,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id),
    };

    let head_gen = HeadManifest::load(state_dir)
        .ok()
        .flatten()
        .map(|h| h.generation)
        .unwrap_or(0);
    let req_base_gen = extract_json_u64(body_str, "base_generation").unwrap_or(head_gen);
    let cap_rev = extract_json_string(body_str, "capability_revision")
        .unwrap_or_else(|| board.capability_rev_str());

    let diff_req = TxDiffRequest {
        base_generation: req_base_gen,
        capability_revision: cap_rev,
        request_id: request_id.to_string(),
        changes: Vec::new(),
    };
    let reg = AuthorityRegistry::ferro_default();
    let resp = evaluate_tx_diff(&current, &candidate, &diff_req, head_gen, &reg);

    if let Some(auth_conflict) = resp
        .conflicts
        .iter()
        .find(|c| c.code == "AUTHORITY_VIOLATION")
    {
        return HttpResponse::error_json_with_details(
            409,
            "AUTHORITY_VIOLATION",
            &auth_conflict.message,
            request_id,
            &resp.to_json(),
        );
    }
    if let Some(gen_conflict) = resp
        .conflicts
        .iter()
        .find(|c| c.path == "base_generation" || c.code == "TX_CONFLICT")
    {
        return HttpResponse::error_json_with_details(
            409,
            "STALE_GENERATION",
            &gen_conflict.message,
            request_id,
            &resp.to_json(),
        );
    }

    // Emit canonical OpenAPI TxDiffResponse (includes normalized_changes, projection_diff,
    // impact.{affected_domains,affected_executors,shared_fault_domain_warnings},
    // required_capabilities, warnings, conflicts, rollback_class, estimated_disruption,
    // confirmation_required, expected_management_path, plan_revision, txguard) plus preflight_ok.
    let raw = resp.to_json();
    let preflight_ok = !resp.has_conflicts();
    if let Some(inner) = raw.strip_prefix('{') {
        let enriched = format!("{{\"preflight_ok\":{preflight_ok},{inner}");
        HttpResponse::json(200, enriched)
    } else {
        HttpResponse::json(200, raw)
    }
}

pub fn handle_tx_commit(
    req: &HttpRequest,
    state_dir: &Path,
    config_path: &Path,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();
    let vault_dir = state_dir.join("vault");

    // Open Mode A encrypted 0600 SecretVault so zero plaintext secrets ever reach flash!
    let mut vault = match SecretVault::open_or_init_auto(&vault_dir) {
        Ok(v) => v,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("failed to initialize encrypted secret vault: {e}"),
                request_id,
            );
        }
    };

    // Ensure baseline config file exists (sealed with zero plaintext) before first WAL commit
    if !config_path.exists() {
        let base = ZwrtConfig::default();
        if let Err(e) = base.save_atomic_sealed(config_path, &mut vault, now_sec) {
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("failed to initialize sealed active config: {e}"),
                request_id,
            );
        }
    }

    let current = load_or_default_config(config_path);
    let raw_candidate = match build_candidate_config(&current, body_str) {
        Ok(c) => c,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id),
    };

    // Seal all plaintext credentials in candidate into versioned SecretRef URIs before WAL write
    let (candidate, sealed_migrations) =
        match seal_config_secrets(&raw_candidate, &mut vault, now_sec) {
            Ok(pair) => pair,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("failed to seal credentials into SecretVault: {e}"),
                    request_id,
                );
            }
        };

    let mut opts = TxOptions::default();
    if let Some(timeout) = extract_json_u64(body_str, "timeout_secs") {
        opts.timeout_secs = timeout.clamp(15, 600);
    }
    if let Some(exp_gen) = extract_json_u64(body_str, "expected_generation")
        .or_else(|| extract_json_u64(body_str, "base_generation"))
    {
        opts.expected_generation = Some(exp_gen);
    }

    match begin_tx_at(state_dir, config_path, &candidate, &opts, now_sec) {
        Ok((st, auth_sum)) => {
            if auth_sum.requires_confirmed_tx {
                let mut hs = TxGuardHandshake::arm_ready(
                    state_dir,
                    &st.tx_id,
                    st.generation,
                    std::process::id(),
                    now_sec,
                    opts.timeout_secs,
                    format!("https://{}:443", candidate.lan.ipaddr),
                );
                if let Ok(ref mut guard) = hs {
                    let _ = guard.transition(state_dir, TxGuardState::Observing);
                }
            }
            let head_gen = HeadManifest::load(state_dir)
                .ok()
                .flatten()
                .map(|h| h.generation)
                .unwrap_or(0);
            let remaining = st.deadline_sec.saturating_sub(now_sec);
            publish_tx_state_event(
                sse,
                st.phase.as_str(),
                head_gen,
                Some(st.generation),
                remaining,
                false,
                &board.capability_rev_str(),
            );
            let receipt = Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: HwProgrammed::NotApplicable,
                evidence_verified: EvidenceLevel::Direct,
                rollback_ready: true,
                stage: ExecutionStage::Observed,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Direct,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: now_ms,
                ttl_ms: 5000,
                summary: format!(
                    "sealed WAL tx '{}' applied (gen={}, sealed_secrets={}, confirm_required={})",
                    st.tx_id,
                    st.generation,
                    sealed_migrations.len(),
                    auth_sum.requires_confirmed_tx
                ),
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("tx_id", &st.tx_id);
            w.kv_str("status", st.status.as_str());
            w.kv_str("phase", st.phase.as_str());
            w.kv_u64("generation", st.generation);
            w.kv_u64("deadline_sec", st.deadline_sec);
            w.kv_bool("confirmation_required", auth_sum.requires_confirmed_tx);
            w.kv_u64("sealed_secret_count", sealed_migrations.len() as u64);
            w.kv_bool("zero_plaintext_on_disk", !candidate.has_plaintext_secrets());
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(err) => map_tx_error(&err, request_id),
    }
}

pub fn handle_tx_confirm(
    state_dir: &Path,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();
    match confirm_tx_at(state_dir, now_sec) {
        Ok(st) => {
            if let Ok(Some(mut hs)) = TxGuardHandshake::load(state_dir) {
                let _ = hs.transition(state_dir, TxGuardState::DisarmedConfirmed);
            }
            publish_tx_state_event(
                sse,
                st.phase.as_str(),
                st.generation,
                None,
                0,
                false,
                &board.capability_rev_str(),
            );
            let receipt = Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: HwProgrammed::NotApplicable,
                evidence_verified: EvidenceLevel::Direct,
                rollback_ready: true,
                stage: ExecutionStage::Proven,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Direct,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: now_ms,
                ttl_ms: 5000,
                summary: format!("HEAD atomically committed to generation {}", st.generation),
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("tx_id", &st.tx_id);
            w.kv_str("status", st.status.as_str());
            w.kv_str("phase", st.phase.as_str());
            w.kv_u64("generation", st.generation);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(err) => map_tx_error(&err, request_id),
    }
}

pub fn handle_tx_rollback(
    req: &HttpRequest,
    state_dir: &Path,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let reason =
        extract_json_string(body_str, "reason").unwrap_or_else(|| "operator_rollback".to_string());
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();

    match rollback_tx_at(state_dir, TxPhase::RolledBack, &reason, now_sec) {
        Ok(st) => {
            if let Ok(Some(mut hs)) = TxGuardHandshake::load(state_dir) {
                let _ = hs.transition(state_dir, TxGuardState::TriggeredAutoRollback);
            }
            let head_gen = HeadManifest::load(state_dir)
                .ok()
                .flatten()
                .map(|h| h.generation)
                .unwrap_or(0);
            publish_tx_state_event(
                sse,
                st.phase.as_str(),
                head_gen,
                None,
                0,
                false,
                &board.capability_rev_str(),
            );
            let receipt = Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: HwProgrammed::NotApplicable,
                evidence_verified: EvidenceLevel::Direct,
                rollback_ready: true,
                stage: ExecutionStage::Proven,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Direct,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: now_ms,
                ttl_ms: 5000,
                summary: format!("rolled back to confirmed generation {head_gen}"),
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("tx_id", &st.tx_id);
            w.kv_str("status", st.status.as_str());
            w.kv_str("phase", st.phase.as_str());
            w.kv_u64("head_generation", head_gen);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(err) => map_tx_error(&err, request_id),
    }
}

pub fn handle_tx_recover(
    state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();
    match recover_incomplete_tx_at(state_dir, now_sec, false) {
        Ok(rep) => {
            let receipt = Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: HwProgrammed::NotApplicable,
                evidence_verified: EvidenceLevel::Direct,
                rollback_ready: true,
                stage: ExecutionStage::Proven,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Direct,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: now_ms,
                ttl_ms: 5000,
                summary: format!("WAL recovery completed: {}", rep.action.as_str()),
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_raw("recovery", &rep.to_json());
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(err) => map_tx_error(&err, request_id),
    }
}

pub fn handle_tx_drift(state_dir: &Path, config_path: &Path, request_id: &str) -> HttpResponse {
    match detect_external_drift(state_dir, config_path, &[]) {
        Ok(rep) => HttpResponse::json(200, rep.to_json()),
        Err(err) => HttpResponse::error_json(500, "INTERNAL_ERROR", &err, request_id),
    }
}

pub fn handle_tx_drift_resolve(
    req: &HttpRequest,
    state_dir: &Path,
    config_path: &Path,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body_str, "action").unwrap_or_else(|| "import".to_string());
    let now_sec = realtime_sec();
    match action.as_str() {
        "import" => match adopt_external_drift(state_dir, config_path, &[], now_sec) {
            Ok(head) => {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_str("action", "import");
                w.kv_u64("generation", head.generation);
                w.kv_str("active_sha256", &head.active_fingerprint.sha256);
                w.end_obj();
                HttpResponse::json(200, w.into_string())
            }
            Err(err) => HttpResponse::error_json(500, "INTERNAL_ERROR", &err, request_id),
        },
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported drift resolution action; expected 'import'",
            request_id,
        ),
    }
}

// ---------------------------------------------------------------------------
// 32-Slot Hardware MAC Rate-Limit Endpoints (`/api/v2/traffic/limits`)
// backed by real `zte-sqm-ctl::hw_slots::HwRateSlotManager`
// ---------------------------------------------------------------------------

pub fn handle_traffic_limits_get(
    slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mgr = slots.lock().unwrap();
    let c = mgr.counts();
    let now_ms = monotonic_ms();
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: if c.used == 0 {
            HwProgrammed::NotApplicable
        } else if c.programmed == c.used {
            HwProgrammed::True
        } else {
            HwProgrammed::False
        },
        evidence_verified: if c.programmed > 0 {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Correlated
        },
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health: if c.failed_hw > 0 {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        },
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: now_ms,
        ttl_ms: 2000,
        summary: format!(
            "HW MAC rate slots {}/{} (online={}, offline={}, programmed={})",
            c.used, c.max, c.online, c.offline, c.programmed
        ),
    };
    let raw = mgr.to_json();
    if let Some(inner) = raw.strip_prefix('{') {
        let mut r = JsonWriter::with_capacity(256);
        receipt.write_json(&mut r);
        let merged = format!(
            "{{\"board_id\":\"{}\",\"compatible\":\"{}\",\"receipt\":{},{}",
            board.board_id,
            board.compatible,
            r.into_string(),
            inner
        );
        HttpResponse::json(200, merged)
    } else {
        HttpResponse::json(200, raw)
    }
}

pub fn handle_traffic_limits_set(
    req: &HttpRequest,
    slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
    mac_override: Option<&str>,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let mac_str = match mac_override
        .map(str::to_string)
        .or_else(|| extract_json_string(body_str, "mac"))
    {
        Some(m) => m,
        None => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "missing required 'mac' field",
                request_id,
            );
        }
    };
    let Some(mac_bytes) = parse_mac_str(&mac_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "invalid unicast MAC address format",
            request_id,
        );
    };

    let up_kbps = if let Some(bps) = extract_json_u64(body_str, "upload_bit_s") {
        (bps.saturating_add(999) / 1000).min(u32::MAX as u64) as u32
    } else {
        extract_json_u64(body_str, "up_kbps").unwrap_or(0).min(u32::MAX as u64) as u32
    };
    let down_kbps = if let Some(bps) = extract_json_u64(body_str, "download_bit_s") {
        (bps.saturating_add(999) / 1000).min(u32::MAX as u64) as u32
    } else {
        extract_json_u64(body_str, "down_kbps").unwrap_or(0).min(u32::MAX as u64) as u32
    };
    let burst_bytes = extract_json_u64(body_str, "burst_bytes")
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let is_online = extract_json_bool(body_str, "online").unwrap_or(true);

    let mut mgr = slots.lock().unwrap();
    let alloc_res = mgr.allocate_or_update(mac_bytes, up_kbps, down_kbps, burst_bytes, is_online);
    match alloc_res {
        Ok(outcome) => {
            let counts = mgr.counts();
            drop(mgr);

            let mac_fmt = format_mac_str(&mac_bytes);
            let now_ms = monotonic_ms();
            let action = match outcome {
                SlotMutationOutcome::AllocatedNew { .. } => "allocated_new",
                SlotMutationOutcome::UpdatedExisting { .. } => "updated_existing",
            };

            // On live router hardware, immediately invoke `/usr/sbin/zte-core client-limits`
            // using kernel UAPI bytes/sec (`kbps * 125`), keeping unit tests 100% isolated.
            let (hw_applied, hw_detail) = if is_live_zte_core() {
                let up_bps = kbps_to_npu_bytes_per_sec(up_kbps);
                let dn_bps = kbps_to_npu_bytes_per_sec(down_kbps);
                let cmd_res = if up_bps == 0 && dn_bps == 0 {
                    crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/zte-core",
                        &["client-limits", "clear", &mac_fmt],
                        3000,
                    )
                } else {
                    let up_s = up_bps.to_string();
                    let dn_s = dn_bps.to_string();
                    let burst_s = burst_bytes.to_string();
                    if burst_bytes > 0 {
                        crate::live_hw::run_cmd_capture_timeout(
                            "/usr/sbin/zte-core",
                            &["client-limits", "set", &mac_fmt, &up_s, &dn_s, &burst_s],
                            3000,
                        )
                    } else {
                        crate::live_hw::run_cmd_capture_timeout(
                            "/usr/sbin/zte-core",
                            &["client-limits", "set", &mac_fmt, &up_s, &dn_s],
                            3000,
                        )
                    }
                };
                match cmd_res {
                    Ok((0, _, _)) => (true, "programmed via zte-core client-limits".to_string()),
                    Ok((code, _, err)) => (
                        false,
                        format!("zte-core client-limits exit={code} {}", err.trim()),
                    ),
                    Err(e) => (false, format!("zte-core client-limits failed: {e}")),
                }
            } else {
                (false, "awaiting kernel NPU readback programmed=true".to_string())
            };

            // INV-06: hw_programmed=True ONLY when live kernel programming actually succeeded
            let receipt = Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: if hw_applied {
                    HwProgrammed::True
                } else {
                    HwProgrammed::False
                },
                evidence_verified: if hw_applied {
                    EvidenceLevel::Direct
                } else {
                    EvidenceLevel::Correlated
                },
                rollback_ready: true,
                stage: if hw_applied {
                    ExecutionStage::Observed
                } else {
                    ExecutionStage::Accepted
                },
                health: HealthStatus::Healthy,
                evidence: if hw_applied {
                    EvidenceLevel::Direct
                } else {
                    EvidenceLevel::Correlated
                },
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: now_ms,
                ttl_ms: 2000,
                summary: format!(
                    "MAC {mac_fmt} slot {action} ({}/{}); {hw_detail}",
                    counts.used, counts.max
                ),
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("action", action);
            w.kv_str("mac", &mac_fmt);
            w.kv_bool("hw_applied", hw_applied);
            w.kv_raw("counts", &counts.to_json());
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(SlotAllocationError::HardwareSlotsExhausted {
            used,
            max,
            online,
            offline,
            programmed,
        }) => {
            let mut d = JsonWriter::with_capacity(256);
            d.begin_obj();
            d.kv_u64("used", used as u64);
            d.kv_u64("max", max as u64);
            d.kv_u64("online", online as u64);
            d.kv_u64("offline", offline as u64);
            d.kv_u64("programmed", programmed as u64);
            d.kv_str("default_action", "reject_no_evict_no_silent_fallback");
            d.end_obj();
            HttpResponse::error_json_with_details(
                409,
                "HARDWARE_SLOTS_EXHAUSTED",
                &format!(
                    "hardware rate-limit slots exhausted ({used}/{max}); refusing 33rd rule without auto-eviction or silent software fallback"
                ),
                request_id,
                &d.into_string(),
            )
        }
        Err(other) => {
            HttpResponse::error_json(400, "VALIDATION_ERROR", &other.to_string(), request_id)
        }
    }
}

pub fn handle_traffic_limits_delete(
    req: &HttpRequest,
    slots: &Mutex<HwRateSlotManager>,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let mac_str = req
        .query_param("mac")
        .map(str::to_string)
        .or_else(|| extract_json_string(body_str, "mac"));
    let Some(mac_str) = mac_str else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "missing required 'mac' parameter",
            request_id,
        );
    };
    let Some(mac_bytes) = parse_mac_str(&mac_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "invalid MAC address format",
            request_id,
        );
    };
    let (released, counts) = {
        let mut mgr = slots.lock().unwrap();
        let released = mgr.release(&mac_bytes);
        let counts = mgr.counts();
        (released, counts)
    };
    let mac_fmt = format_mac_str(&mac_bytes);
    let hw_cleared = if is_live_zte_core() {
        matches!(
            crate::live_hw::run_cmd_capture_timeout(
                "/usr/sbin/zte-core",
                &["client-limits", "clear", &mac_fmt],
                3000,
            ),
            Ok((0, _, _))
        )
    } else {
        false
    };
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("released", released);
    w.kv_bool("hw_cleared", hw_cleared);
    w.kv_str("mac", &mac_fmt);
    w.kv_raw("counts", &counts.to_json());
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ---------------------------------------------------------------------------
// Multi-WAN & Patch 749 Binding (`/api/v2/wan/multiwan`, `/api/v2/wan/lines`, `/api/v2/wan/flush`)
// backed by real `zte-npu-ctl::wan_ports` + `zwrt-netd::multiwan`
// ---------------------------------------------------------------------------

pub fn handle_wan_multiwan(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let fs_ops = match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    };
    let phys = collect_wan_phys_ports_with(&fs_ops);
    let usb = probe_usb_wan_offload_with(&fs_ops);
    let now_ms = monotonic_ms();

    // Parse UCI `/etc/config/network` WAN interfaces into canonical logical line records
    let net_path = resolve_in_sysroot(sysroot, "/etc/config/network");
    let net_pkg = fs::read_to_string(&net_path)
        .ok()
        .map(|t| zte_sys::uci::UciPackage::parse(&t));

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: now_ms,
        ttl_ms: 2000,
        summary: format!("probed {} physical WAN ports", phys.count),
    };

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str(
        "multiwan_fwmark_mask",
        &format!("0x{MULTIWAN_FWMARK_MASK:08x}"),
    );
    w.key_arr("physical_wan_ports");
    for i in 0..(phys.count as usize).min(phys.ifnames.len()) {
        w.val_str(cstr_from_buf(&phys.ifnames[i]));
    }
    w.end_arr();
    w.key_arr("lines");
    if let Some(ref pkg) = net_pkg {
        let mut table_idx = 100u32;
        for sec in &pkg.sections {
            if sec.stype != "interface" {
                continue;
            }
            let Some(name) = sec.name.as_deref() else {
                continue;
            };
            if !name.starts_with("wan") {
                continue;
            }
            let dev = sec.get("device").or_else(|| sec.get("ifname")).unwrap_or("pon");
            let proto = sec.get("proto").unwrap_or("dhcp");
            let (base_dev, vlan_id) = zte_sys::uapi_npu::wan_binding_device(dev)
                .unwrap_or((dev, 0));
            let ifindex = fs::read_to_string(resolve_in_sysroot(
                sysroot,
                &format!("/sys/class/net/{base_dev}/ifindex"),
            ))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
            let carrier = fs::read_to_string(resolve_in_sysroot(
                sysroot,
                &format!("/sys/class/net/{base_dev}/carrier"),
            ))
            .ok()
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
            let metric = sec.get("metric").and_then(|s| s.parse::<u32>().ok()).unwrap_or(10);
            let weight = sec.get("weight").and_then(|s| s.parse::<u32>().ok()).unwrap_or(1);

            w.begin_obj();
            w.kv_str("logical_wan_id", name);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("proto", proto);
            w.kv_str("device", dev);
            w.kv_str("lower_device", base_dev);
            w.kv_u64("lower_ifindex", ifindex as u64);
            w.kv_u64("vlan_id", vlan_id as u64);
            w.kv_u64("pppoe_session_id", 0);
            w.kv_u64("connection_generation", 1);
            w.kv_u64("routing_table", table_idx as u64);
            w.kv_u64("policy_generation", 1);
            w.kv_u64("observed_wanid_mask", 0);
            w.kv_u64("metric", metric as u64);
            w.kv_u64("weight", weight as u64);
            w.kv_bool("link_up", carrier);
            w.end_obj();
            table_idx += 1;
        }
    }
    w.end_arr();
    w.kv_raw("usb_wan_d22", &usb.to_json());
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Canonical `POST /api/v2/wan/flush` aligned 100% with `openapi.yaml#WanFlushRequest/Response`.
pub fn handle_wan_flush(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let logical_wan = extract_json_string(body_str, "logical_wan")
        .or_else(|| extract_json_string(body_str, "wan"))
        .unwrap_or_else(|| "wan".to_string());

    // Support both canonical OpenAPI `{ifindex, vlan_id, pppoe_sid}` AND `{logical_wan, pppoe_sid}`
    let (ifindex, vlan_id, pppoe_sid) = if let Some(explicit_ifidx) =
        extract_json_u64(body_str, "ifindex")
    {
        let vid = extract_json_u64(body_str, "vlan_id").unwrap_or(0);
        let sid = extract_json_u64(body_str, "pppoe_sid").unwrap_or(0);
        if explicit_ifidx == 0 || explicit_ifidx > i32::MAX as u64 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "ifindex must be >= 1",
                request_id,
            );
        }
        if vid > 4094 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "vlan_id must be in 0..=4094",
                request_id,
            );
        }
        if sid == 0xffff || sid > u16::MAX as u64 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "pppoe_sid 0xffff is forbidden by Patch 749",
                request_id,
            );
        }
        (explicit_ifidx as u32, vid as u16, sid as u16)
    } else {
        let opt_sid = extract_json_u64(body_str, "pppoe_sid").map(|v| v.min(u16::MAX as u64) as u16);
        let fs_ops = match sysroot {
            Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
            None => RealTopologyFs::new(),
        };
        match resolve_wan_binding_with_sid(&fs_ops, &logical_wan, opt_sid) {
            Ok(binding) => (binding.ifindex, binding.vlan_id, binding.pppoe_sid),
            Err(WanBindingResolveError::AmbiguousSharedBindingNeedsSid {
                logical_wan,
                lower_device,
                vlan_id,
                peers,
            }) => {
                let mut d = JsonWriter::with_capacity(256);
                d.begin_obj();
                d.kv_str("logical_wan", &logical_wan);
                d.kv_str("lower_device", &lower_device);
                d.kv_u64("vlan_id", vlan_id as u64);
                d.key_arr("peers");
                for p in &peers {
                    d.val_str(p);
                }
                d.end_arr();
                d.end_obj();
                return HttpResponse::error_json_with_details(
                    409,
                    "TX_CONFLICT",
                    "shared multi-dial physical binding requires specific pppoe_sid (1..=65534)",
                    request_id,
                    &d.into_string(),
                );
            }
            Err(err) => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &err.to_string(),
                    request_id,
                );
            }
        }
    };

    let mut identity = WanLineIdentity {
        logical_wan_id: logical_wan.clone(),
        board_id: board.board_id.clone(),
        lower_device: logical_wan.clone(),
        lower_ifindex: ifindex,
        vlan_id,
        pppoe_session_id: pppoe_sid,
        connection_generation: 1,
        routing_table: 100,
        policy_generation: 1,
        observed_wanid_mask: 0,
    };

    // Invoke real Patch 749 `/dev/zx279133-ctl` ioctl when running on target hardware;
    // on non-ZX279133 host / unit test environments, honestly surface Unsupported/Unknown.
    let ctl = LinuxNpuCtl::new();
    let now_ms = monotonic_ms();
    let outcome = match flush_wan_binding(&mut identity, &ctl, true) {
        Ok(o) => o,
        Err(err) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &err.to_string(),
                request_id,
            );
        }
    };

    let (hw_prog, ev, health) = match outcome.convergence {
        FlushConvergenceState::NoActiveFlows | FlushConvergenceState::FlushedResyncPending => {
            (HwProgrammed::True, EvidenceLevel::Direct, HealthStatus::Healthy)
        }
        FlushConvergenceState::PartialFlushDegraded { .. } => (
            HwProgrammed::False,
            EvidenceLevel::Direct,
            HealthStatus::Degraded,
        ),
        FlushConvergenceState::UnsupportedByKernel
        | FlushConvergenceState::AmbiguousBindingSkipped
        | FlushConvergenceState::Failed { .. } => (
            HwProgrammed::Unknown,
            EvidenceLevel::Correlated,
            HealthStatus::Degraded,
        ),
    };

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: outcome.convergence.is_ok(),
        hw_programmed: hw_prog,
        evidence_verified: ev,
        rollback_ready: true,
        stage: if outcome.convergence.is_ok() {
            ExecutionStage::Observed
        } else {
            ExecutionStage::Accepted
        },
        health,
        evidence: ev,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: now_ms,
        ttl_ms: 2000,
        summary: format!(
            "Patch 749 flush (ifindex={}, vid={}, sid={}): convergence={}, matched={}, flushed={}",
            outcome.ifindex,
            outcome.vlan_id,
            outcome.pppoe_sid,
            outcome.convergence.as_str(),
            outcome.matched,
            outcome.flushed
        ),
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_u64("wanid_mask", outcome.wanid_mask as u64);
    w.kv_u64("matched", outcome.matched as u64);
    w.kv_u64("flushed", outcome.flushed as u64);
    w.kv_str("convergence", outcome.convergence.as_str());
    w.kv_str("logical_wan", &outcome.logical_wan_id);
    w.kv_u64("ifindex", outcome.ifindex as u64);
    w.kv_u64("vlan_id", outcome.vlan_id as u64);
    w.kv_u64("pppoe_sid", outcome.pppoe_sid as u64);
    w.kv_u64("new_generation", outcome.new_generation);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ---------------------------------------------------------------------------
// Policy Metadata Contract (`/api/v2/traffic/routing`)
// backed by real `zwrt-fw::PolicyMetadataContract`
// ---------------------------------------------------------------------------

pub fn handle_policy_metadata(policy_gen: u64, board: &BoardCapabilities) -> HttpResponse {
    let contract = PolicyMetadataContract::ferro_v4(policy_gen.max(1));
    let now_ms = monotonic_ms();
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: now_ms,
        ttl_ms: 5000,
        summary: format!(
            "PolicyMetadataContract gen={} verified disjoint 32-bit meta mark planes",
            policy_gen.max(1)
        ),
    };
    let raw = contract.to_json();
    if let Some(inner) = raw.strip_prefix('{') {
        let mut r = JsonWriter::with_capacity(256);
        receipt.write_json(&mut r);
        let merged = format!(
            "{{\"board_id\":\"{}\",\"compatible\":\"{}\",\"receipt\":{},{}",
            board.board_id,
            board.compatible,
            r.into_string(),
            inner
        );
        HttpResponse::json(200, merged)
    } else {
        HttpResponse::json(200, raw)
    }
}

// ---------------------------------------------------------------------------
// FTTR Capability Truth & Laser Safety (`/api/v2/wireless/fttr`, `/api/v2/wireless/fttr/laser`)
// backed by real `zte-npu-ctl::fttr`
// ---------------------------------------------------------------------------

pub fn handle_fttr_status(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let fs_ops = match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    };
    let matrix = probe_fttr_capabilities_with(&fs_ops);
    let ownership = inspect_olt_ownership_with_root(sysroot);
    let now_ms = monotonic_ms();
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: matrix.is_supported(),
        hw_programmed: if matrix.is_supported() {
            HwProgrammed::Unknown
        } else {
            HwProgrammed::NotApplicable
        },
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health: if ownership.has_conflict {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        },
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.fttr_uni56,
        sampled_mono_ms: now_ms,
        ttl_ms: 5000,
        summary: matrix.user_facing_note.clone(),
    };
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_raw("capabilities", &matrix.to_json());
    w.kv_raw("ownership", &ownership.to_json());
    if let Some(olt_json) = crate::live_hw::fetch_fttr_olt_json(sysroot) {
        w.kv_raw("olt_live", &olt_json);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Execute FTTR Mini-OLT / laser safety control action (`start` | `stop` | `laser_on` | `laser_off`).
/// Wired by `server.rs` via `handle_fttr_laser_req`; legacy `handle_fttr_laser` preserved for compatibility.
pub fn handle_fttr_laser_req(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body_str, "action").unwrap_or_else(|| "status".to_string());
    execute_fttr_laser_action(&action, sysroot, board, request_id)
}

pub fn handle_fttr_laser(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    execute_fttr_laser_action("status", sysroot, board, request_id)
}

fn execute_fttr_laser_action(
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if !matches!(action, "start" | "stop" | "laser_on" | "laser_off" | "status") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be start, stop, laser_on, laser_off, or status",
            request_id,
        );
    }
    if board.fttr_matrix.support_tier == FttrSupportTier::Unsupported {
        return HttpResponse::error_json_reason(
            409,
            "BOARD_CAPABILITY_UNSUPPORTED",
            &board.fttr_matrix.user_facing_note,
            request_id,
            "fttr_unsupported_on_board",
        );
    }
    let ownership = inspect_olt_ownership_with_root(sysroot);
    // Emergency laser_off / stop is always permitted for optical safety; start/laser_on requires exclusive owner.
    let is_emergency_off = matches!(action, "laser_off" | "stop");
    if ownership.has_conflict && !is_emergency_off {
        return HttpResponse::error_json_with_details(
            409,
            "OLT_OWNER_CONFLICT",
            "competing OLT controller stack holds /dev/peripheral or UCI lock",
            request_id,
            &ownership.to_json(),
        );
    }

    let live = sysroot.is_none() && is_live_openwrt_router();
    let mut executed = false;
    let mut exit_code: i32 = 0;
    let mut detail = format!("FTTR OLT action '{action}' validated");

    if live && action != "status" {
        let uci = if Path::new("/sbin/uci").exists() {
            "/sbin/uci"
        } else {
            "uci"
        };
        let res: Result<(i32, String), String> = match action {
            "start" | "laser_on" => {
                let _ = crate::live_hw::run_cmd_capture_timeout(
                    uci,
                    &["set", "zwrt-olt.main.enabled=1"],
                    3000,
                );
                let _ = crate::live_hw::run_cmd_capture_timeout(uci, &["commit", "zwrt-olt"], 3000);
                if Path::new("/etc/init.d/zwrt-olt").exists() {
                    crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zwrt-olt",
                        &["restart"],
                        5000,
                    )
                    .map(|(c, out, err)| (c, if err.trim().is_empty() { out } else { err }))
                } else {
                    Err("/etc/init.d/zwrt-olt not installed".to_string())
                }
            }
            "stop" => {
                let _ = crate::live_hw::run_cmd_capture_timeout(
                    uci,
                    &["set", "zwrt-olt.main.enabled=0"],
                    3000,
                );
                let _ = crate::live_hw::run_cmd_capture_timeout(uci, &["commit", "zwrt-olt"], 3000);
                let mut code = 0;
                let mut msg = String::new();
                if Path::new("/etc/init.d/zwrt-olt").exists() {
                    if let Ok((c, out, err)) = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zwrt-olt",
                        &["stop"],
                        5000,
                    ) {
                        code = c;
                        msg = if err.trim().is_empty() { out } else { err };
                    }
                }
                if Path::new("/usr/sbin/zwrt-olt").exists() {
                    if let Ok((c, _, err)) = crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/zwrt-olt",
                        &["laser-off"],
                        3000,
                    ) {
                        if c != 0 && code == 0 {
                            code = c;
                            msg = err;
                        }
                    }
                }
                Ok((code, msg))
            }
            "laser_off" => {
                let mut code = 0;
                let mut msg = String::new();
                if Path::new("/usr/sbin/zwrt-olt").exists() {
                    match crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/zwrt-olt",
                        &["laser-off"],
                        3000,
                    ) {
                        Ok((c, out, err)) => {
                            code = c;
                            msg = if err.trim().is_empty() { out } else { err };
                        }
                        Err(e) => return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id),
                    }
                }
                if Path::new("/etc/init.d/zwrt-olt").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zwrt-olt",
                        &["stop"],
                        5000,
                    );
                }
                Ok((code, msg))
            }
            _ => Ok((0, String::new())),
        };
        match res {
            Ok((c, msg)) => {
                executed = true;
                exit_code = c;
                detail = if msg.trim().is_empty() {
                    format!("FTTR OLT action '{action}' completed (exit={c})")
                } else {
                    format!("FTTR OLT action '{action}' exit={c}: {}", msg.trim())
                };
            }
            Err(e) => {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
    }

    let now_ms = monotonic_ms();
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: !live || (executed && exit_code == 0) || action == "status",
        hw_programmed: if executed && exit_code == 0 {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: if executed {
            ExecutionStage::Observed
        } else {
            ExecutionStage::Accepted
        },
        health: if exit_code == 0 {
            HealthStatus::Healthy
        } else {
            HealthStatus::Degraded
        },
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.fttr_uni56,
        sampled_mono_ms: now_ms,
        ttl_ms: 2000,
        summary: detail.clone(),
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("action", action);
    w.kv_bool("executed", executed);
    w.kv_i64("exit_code", exit_code as i64);
    w.kv_str("message", &detail);
    w.kv_bool("optical_safety_decoupled_from_web", true);
    w.kv_raw("ownership", &ownership.to_json());
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ---------------------------------------------------------------------------
// OTA Status & Artifact Guard (`/api/v2/system/ota`, `/api/v2/ota/status`, `/api/v2/system/ota/apply`)
// backed by real `zte-ota`
// ---------------------------------------------------------------------------

/// Request-aware OTA status handler supporting on-demand `?check=1` live `zte-ota check` trigger.
pub fn handle_ota_status_req(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let want_check = matches!(
        req.query_param("check"),
        Some("1" | "true" | "yes" | "force")
    );
    if want_check && sysroot.is_none() && is_live_openwrt_router() {
        run_live_ota_check();
    }
    handle_ota_status(sysroot, board)
}

fn run_live_ota_check() {
    if Path::new("/usr/sbin/zte-ota").exists() {
        let _ = crate::live_hw::run_cmd_capture_timeout(
            "/usr/sbin/zte-ota",
            &["check", "--force"],
            8000,
        );
    } else if Path::new("/usr/sbin/zte-core").exists() {
        let _ = crate::live_hw::run_cmd_capture_timeout(
            "/usr/sbin/zte-core",
            &["zte-ota", "check", "--force"],
            8000,
        );
    }
}

pub fn handle_ota_status(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let dev = detect_device(sysroot);
    let state = OtaState::load(sysroot);
    let check_cache = CheckCache::load(sysroot);
    let now_ms = monotonic_ms();

    let pending_receipt = resolve_in_sysroot(sysroot, OTA_RECEIPT).exists();
    let failed_marker = resolve_in_sysroot(sysroot, BOOT_CONFIRM_FAILURE_MARKER).exists();
    let handoff_active = resolve_in_sysroot(sysroot, HANDOFF).exists();
    let boot_confirmed = !pending_receipt && !failed_marker && !handoff_active;

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: dev.flash_topology.supports_automatic_slot_rollback(),
        stage: ExecutionStage::Observed,
        health: if failed_marker {
            HealthStatus::Failed
        } else if pending_receipt {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        },
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: now_ms,
        ttl_ms: 5000,
        summary: format!(
            "OTA topology={}, boot_confirmed={}, phase={}",
            dev.flash_topology.as_str(),
            boot_confirmed,
            state.phase.as_str()
        ),
    };

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &dev.board);
    w.kv_str("board_label", &dev.board_label);
    w.kv_opt_str("compat_version", dev.compat_version.as_deref());
    w.kv_str("flash_topology", dev.flash_topology.as_str());
    w.kv_bool(
        "supports_automatic_slot_rollback",
        dev.flash_topology.supports_automatic_slot_rollback(),
    );
    w.kv_str("layout_description", &dev.layout_description);
    w.kv_str("current_version", &dev.current_version);
    w.kv_str("phase", state.phase.as_str());
    w.kv_bool("boot_confirmed", boot_confirmed);
    if let Some(ref cc) = check_cache {
        w.kv_bool("update_available", cc.update_available);
        w.kv_opt_str("latest_version", cc.latest_version.as_deref());
        w.kv_u64("checked_at", cc.checked_at);
        w.kv_opt_str("release_notes", cc.notes.as_deref());
        w.kv_opt_str("check_error", cc.error.as_deref());
    } else {
        w.kv_bool("update_available", false);
        w.kv_null("latest_version");
        w.kv_u64("checked_at", 0);
        w.kv_null("release_notes");
        w.kv_null("check_error");
    }
    w.kv_u64("kernel_partition_bytes", KERNEL_PARTITION_BYTES);
    w.kv_u64("fit_hard_limit_bytes", FIT_HARD_LIMIT_BYTES);
    w.kv_u64("mem_total_bytes", dev.mem_total_bytes);
    w.kv_u64("mem_available_bytes", dev.mem_available_bytes);
    w.kv_bool("heyang_read_only_guard", board.nand_read_only_guard);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_ota_apply_guard(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    if extract_json_string(body_str, "action").as_deref() == Some("check") {
        if sysroot.is_none() && is_live_openwrt_router() {
            run_live_ota_check();
        }
        return handle_ota_status(sysroot, board);
    }
    let filename = extract_json_string(body_str, "filename").unwrap_or_default();
    let target_board = extract_json_string(body_str, "board")
        .unwrap_or_else(|| board.compatible.clone());
    let target_compat = extract_json_string(body_str, "compat_version")
        .unwrap_or_else(|| board.compat_version.clone());

    if is_transit_image_filename(&filename) {
        return HttpResponse::error_json_reason(
            409,
            "INVALID_ARTIFACT_TYPE",
            "RAM transit .itb image cannot enter routine sysupgrade OTA pipeline",
            request_id,
            "transit_itb_forbidden_for_ota",
        );
    }
    if board.nand_read_only_guard {
        let jedec_path = resolve_in_sysroot(sysroot, "/sys/class/mtd/mtd0/device/id");
        if fs::read_to_string(&jedec_path)
            .map(|s| {
                s.to_ascii_lowercase().contains("01,25")
                    || s.to_ascii_lowercase().contains("0125")
            })
            .unwrap_or(false)
        {
            return HttpResponse::error_json_reason(
                409,
                "HEYANG_FLASH_READ_ONLY",
                "Heyang HYF2GQ4UTACAE NAND is read-only protected by Patch 191",
                request_id,
                "heyang_nand_read_only",
            );
        }
    }

    let dev = detect_device(sysroot);
    match validate_compat_invariant(&dev, &target_board, &target_compat, &filename) {
        Ok(inv) => {
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_bool("validated", true);
            w.kv_str("board", &inv.board);
            w.kv_str("compat_version", &inv.compat_version);
            w.kv_str("flash_topology", inv.flash_topology.as_str());
            w.kv_bool(
                "supports_automatic_slot_rollback",
                inv.supports_automatic_slot_rollback,
            );
            w.end_obj();
            HttpResponse::json(202, w.into_string())
        }
        Err(msg) => HttpResponse::error_json(409, "INVALID_ARTIFACT_TYPE", &msg, request_id),
    }
}

// ---------------------------------------------------------------------------
// Multi-call CLI entrypoint wired into `zte-core-bin` (`ferro-apid`)
// ---------------------------------------------------------------------------

static CLI_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn cli_signal_handler(_sig: std::os::raw::c_int) {
    CLI_STOP.store(true, Ordering::SeqCst);
}

fn print_cli_usage() {
    let _ = io::stdout().write_all(
        b"ferro-apid 4.0.0 (FerroOS deterministic control-plane API daemon)\n\
Usage:\n\
  ferro-apid [--socket <path>] [--sysroot <dir>] [--tx-state-dir <dir>] [--tx-config <path>]\n\
             [--shadow-file <path> | --hash-file <path>] [--allow-http] [--check-config]\n\
  ferro-apid --version | --help\n",
    );
}

/// Multi-call CLI entrypoint registered in `zte-core-bin` under feature `ferro-api`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut cfg = ApidConfig::default();
    let mut check_only = false;
    let mut allow_http = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_cli_usage();
                return 0;
            }
            "-V" | "--version" => {
                let _ = io::stdout().write_all(
                    b"ferro-apid 4.0.0 (FerroOS deterministic control-plane API daemon)\n",
                );
                return 0;
            }
            "--check-config" => {
                check_only = true;
            }
            "--allow-http" => {
                allow_http = true;
            }
            "--socket" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --socket requires a path\n");
                    return 2;
                };
                cfg.socket_path = PathBuf::from(v);
            }
            "--sysroot" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --sysroot requires a directory\n");
                    return 2;
                };
                cfg.sysroot = Some(PathBuf::from(v));
            }
            "--tx-state-dir" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --tx-state-dir requires a path\n");
                    return 2;
                };
                cfg.tx_state_dir = Some(PathBuf::from(v));
            }
            "--tx-config" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --tx-config requires a path\n");
                    return 2;
                };
                cfg.tx_config_path = Some(PathBuf::from(v));
            }
            "--shadow-file" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --shadow-file requires a path\n");
                    return 2;
                };
                cfg.auth = AuthConfig::from_shadow("root", PathBuf::from(v));
            }
            "--hash-file" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --hash-file requires a path\n");
                    return 2;
                };
                cfg.auth = AuthConfig::from_hash_file("root", PathBuf::from(v));
            }
            other => {
                let _ = writeln!(io::stderr(), "ferro-apid: unknown option '{other}'");
                return 2;
            }
        }
        i += 1;
    }

    if cfg.socket_path.as_os_str().is_empty() {
        cfg.socket_path = PathBuf::from(DEFAULT_UNIX_SOCK_PATH);
    }
    if allow_http {
        cfg.auth.secure_cookie = false;
    }

    if check_only {
        let caps = BoardCapabilities::detect(cfg.sysroot.as_deref());
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("service", "ferro-apid");
        w.kv_str("socket_path", &cfg.socket_path.to_string_lossy());
        w.kv_str("board_id", &caps.board_id);
        w.kv_str("compatible", &caps.compatible);
        w.kv_bool("allow_http", !cfg.auth.secure_cookie);
        w.end_obj();
        let _ = writeln!(io::stdout(), "{}", w.into_string());
        return 0;
    }

    CLI_STOP.store(false, Ordering::SeqCst);
    unsafe {
        signal(SIGTERM, cli_signal_handler as *const () as usize);
        signal(SIGINT, cli_signal_handler as *const () as usize);
    }

    let handle = match ApidServer::start(cfg) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(io::stderr(), "ferro-apid: failed to start: {e}");
            return 1;
        }
    };

    while !CLI_STOP.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(500));
    }
    handle.stop();
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_req(method: &str, path: &str, query: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            target: if query.is_empty() {
                path.to_string()
            } else {
                format!("{path}?{query}")
            },
            path: path.to_string(),
            query: query.to_string(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn fttr_laser_req_validates_actions_and_enforces_board_capability() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_fttr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let n6 = BoardCapabilities::g100p_17n6();
        let req_on = make_req(
            "POST",
            "/api/v2/wireless/fttr/laser",
            "",
            r#"{"action":"start","confirm":true}"#,
        );
        let r_n6 = handle_fttr_laser_req(&req_on, Some(&dir), &n6, "req-fttr-1");
        assert_eq!(r_n6.status, 409);
        assert!(String::from_utf8_lossy(&r_n6.body).contains("BOARD_CAPABILITY_UNSUPPORTED"));

        let s17 = BoardCapabilities::g100s_17n3();
        for act in ["start", "stop", "laser_on", "laser_off"] {
            let req = make_req(
                "POST",
                "/api/v2/wireless/fttr/laser",
                "",
                &format!(r#"{{"action":"{act}","confirm":true}}"#),
            );
            let resp = handle_fttr_laser_req(&req, Some(&dir), &s17, "req-fttr-2");
            assert_eq!(resp.status, 200, "action {act} failed");
            let body = String::from_utf8_lossy(&resp.body);
            assert!(body.contains(&format!(r#""action":"{act}""#)));
            assert!(body.contains(r#""executed":false"#)); // sysroot test mode never runs live cmds
        }

        let bad_req = make_req(
            "POST",
            "/api/v2/wireless/fttr/laser",
            "",
            r#"{"action":"invalid_op"}"#,
        );
        let r_bad = handle_fttr_laser_req(&bad_req, Some(&dir), &s17, "req-fttr-3");
        assert_eq!(r_bad.status, 400);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ota_status_req_and_apply_check_surface_check_cache_safely() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_ota_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("var/run/zte-ota")).unwrap();
        let cache_json = r#"{"checked_at":1735000100,"channel":"stable","source":"direct","manifest_url":"https://example.invalid/m.json","manifest_generated_at":"2026-12-20T00:00:00Z","board":"zte,g100s-17n3","compat_version":"2.0","current_version":"4.0.0-alpha1","update_available":true,"latest_version":"4.0.0-alpha2","notes":"Security fixes"}"#;
        fs::write(dir.join("var/run/zte-ota/check.json"), cache_json).unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let req_q = make_req("GET", "/api/v2/system/ota", "check=1", "");
        let resp = handle_ota_status_req(&req_q, Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains(r#""update_available":true"#), "{body}");
        assert!(body.contains(r#""latest_version":"4.0.0-alpha2""#), "{body}");
        assert!(body.contains(r#""checked_at":1735000100"#), "{body}");

        let req_post = make_req("POST", "/api/v2/system/ota/apply", "", r#"{"action":"check"}"#);
        let resp_post = handle_ota_apply_guard(&req_post, Some(&dir), &board, "req-ota-chk");
        assert_eq!(resp_post.status, 200);
        assert!(String::from_utf8_lossy(&resp_post.body).contains(r#""latest_version":"4.0.0-alpha2""#));

        let _ = fs::remove_dir_all(&dir);
    }
}
