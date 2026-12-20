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
    inspect_olt_ownership_with_root, probe_fttr_capabilities_with,
    resolve_olt_conflict_with_root, FttrSupportTier, OltControllerStack,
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
// Transactional Config Endpoints (`/api/tx/*`) backed by real `zwrt-txcfg`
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
// 32-Slot Hardware MAC Rate-Limit Endpoints (`/api/traffic/limits`)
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
// Multi-WAN & Patch 749 Binding (`/api/wan/multiwan`, `/api/wan/lines`, `/api/wan/flush`)
// backed by real `zte-npu-ctl::wan_ports` + `zwrt-netd::multiwan`
// ---------------------------------------------------------------------------

pub fn handle_wan_multiwan(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let fs_ops = match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    };
    let phys = collect_wan_phys_ports_with(&fs_ops);
    let usb = probe_usb_wan_offload_with(&fs_ops);
    let ubus_map = crate::domains_net::fetch_live_ubus_interfaces(sysroot);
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
        summary: if !ubus_map.is_empty() {
            format!(
                "probed {} physical WAN ports (enriched with live ubus dial states)",
                phys.count
            )
        } else {
            format!("probed {} physical WAN ports", phys.count)
        },
    };

    let mut w = JsonWriter::with_capacity(2048);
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
            let ubus_st = ubus_map.get(name);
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
            let disabled = matches!(sec.get("disabled"), Some("1" | "true" | "yes"));
            let auto = !matches!(sec.get("auto"), Some("0" | "false" | "no"));
            // Real dial truth: prefer live netifd `ubus.up` over raw L1 carrier so an unauthenticated
            // PPPoE link over an up PON fiber is NEVER reported green!
            let is_up = ubus_st.map(|u| u.up).unwrap_or(carrier && !disabled);
            let pending = ubus_st.map(|u| u.pending).unwrap_or(false);
            let ip = ubus_st
                .and_then(|u| u.ipv4_addresses.first())
                .map(|a| a.split('/').next().unwrap_or(a).to_string())
                .or_else(|| sec.get("ipaddr").filter(|s| !s.is_empty()).map(|s| s.to_string()))
                .unwrap_or_default();
            let gateway = ubus_st
                .filter(|u| !u.gateway.is_empty())
                .map(|u| u.gateway.clone())
                .or_else(|| sec.get("gateway").filter(|s| !s.is_empty()).map(|s| s.to_string()))
                .unwrap_or_default();
            let uptime = ubus_st.and_then(|u| u.uptime);
            let username = sec.get("username").unwrap_or("");
            let has_password = sec.get("password").is_some_and(|p| !p.is_empty());
            let metric = sec
                .get("metric")
                .and_then(|s| s.parse::<u32>().ok())
                .or_else(|| ubus_st.and_then(|u| u.metric).map(|m| m as u32))
                .unwrap_or(10);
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
            w.kv_bool("link_up", is_up);
            w.kv_bool("up", is_up);
            w.kv_bool("carrier", carrier);
            w.kv_bool("pending", pending);
            w.kv_bool("disabled", disabled);
            w.kv_bool("auto", auto);
            w.kv_str("ip", &ip);
            w.kv_str("ipv4", &ip);
            w.kv_str("gateway", &gateway);
            match uptime {
                Some(up_s) => w.kv_u64("uptime", up_s),
                None => w.kv_null("uptime"),
            }
            w.kv_str("username", username);
            w.kv_bool("has_password", has_password);
            w.kv_str("keepalive", sec.get("keepalive").unwrap_or(""));
            w.kv_str("ipv6", sec.get("ipv6").unwrap_or(""));
            w.key_arr("errors");
            if let Some(u) = ubus_st {
                for err in &u.errors {
                    w.begin_obj();
                    w.kv_str("subsystem", &err.subsystem);
                    w.kv_str("code", &err.code);
                    w.end_obj();
                }
            }
            w.end_arr();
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

/// Real WAN redial endpoint (`POST /api/wan/multiwan/redial`):
/// executes `ubus down` -> release settle -> Patch 749 NPU flowtable flush -> `ubus up`.
pub fn handle_wan_multiwan_redial(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let logical_wan = extract_json_string(body_str, "logical_wan")
        .or_else(|| extract_json_string(body_str, "logical_wan_id"))
        .or_else(|| extract_json_string(body_str, "name"))
        .or_else(|| extract_json_string(body_str, "interface"))
        .or_else(|| extract_json_string(body_str, "wan"))
        .unwrap_or_else(|| "wan".to_string());
    let opt_sid = if let Some(sid_u64) = extract_json_u64(body_str, "pppoe_sid") {
        if sid_u64 == 0xffff || sid_u64 > u16::MAX as u64 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "pppoe_sid 0xffff is forbidden by Patch 749",
                request_id,
            );
        }
        Some(sid_u64 as u16)
    } else {
        None
    };
    crate::domains_net::execute_wan_redial(
        &logical_wan,
        opt_sid,
        sysroot,
        tx_state_dir,
        board,
        "redial",
        request_id,
    )
}

/// Canonical `POST /api/wan/flush` aligned 100% with `openapi.yaml#WanFlushRequest/Response`.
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
// Policy Metadata Contract (`/api/traffic/routing`)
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
// FTTR Capability Truth & Laser Safety (`/api/wireless/fttr`, `/api/wireless/fttr/laser`)
// backed by real `zte-npu-ctl::fttr` + `zte-fttrd` ubus live telemetry fusion
// ---------------------------------------------------------------------------

fn extract_json_f64_field(json: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(idx) = json[pos..].find(&needle) {
        let after = &json[pos + idx + needle.len()..];
        let after_ws = after.trim_start();
        if let Some(val_start) = after_ws.strip_prefix(':') {
            let v = val_start.trim_start();
            let bytes = v.as_bytes();
            let mut end = 0usize;
            while end < bytes.len()
                && (bytes[end].is_ascii_digit()
                    || matches!(bytes[end], b'-' | b'+' | b'.' | b'e' | b'E'))
            {
                end += 1;
            }
            if end > 0 {
                if let Ok(num) = v[..end].parse::<f64>() {
                    if num.is_finite() {
                        return Some(num);
                    }
                }
            }
        }
        pos += idx + needle.len();
    }
    None
}

/// Fuse raw `ubus call zte.fttr status` JSON into canonical `olt_live` object carrying
/// BOTH English telemetry fields (`hw_ready`, `laser_on`, `calibrated`, `olt_tx_dbm`,
/// `olt_bias_ma`, `olt_temp_c`, `olt_vcc_v`, `rogue_alarm`, `bip_errors`, `online_count`, `onus`)
/// AND the canonical Chinese UI keys consumed by `fttr.js` (`运行状态`, `下行激光已开启`, `光模块`, `从光猫列表`).
fn build_zte_fttrd_olt_live_json(raw_ubus: &str) -> Option<String> {
    let trimmed = raw_ubus.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    let hw_ready = extract_json_bool(trimmed, "hw_ready")?;
    let laser_on = extract_json_bool(trimmed, "laser_on").unwrap_or(false);
    let calibrated = extract_json_bool(trimmed, "calibrated").unwrap_or(false);
    let rogue_alarm = extract_json_bool(trimmed, "rogue_alarm").unwrap_or(false);
    let bip_errors = extract_json_u64(trimmed, "bip_errors").unwrap_or(0);
    let olt_tx_dbm = extract_json_f64_field(trimmed, "olt_tx_dbm");
    let olt_bias_ma = extract_json_f64_field(trimmed, "olt_bias_ma");
    let olt_temp_c = extract_json_f64_field(trimmed, "olt_temp_c");
    let olt_vcc_v = extract_json_f64_field(trimmed, "olt_vcc_v");

    struct ParsedFttrOnu {
        onu_id: u64,
        sn: String,
        alias: String,
        model: String,
        online: bool,
        blocked: bool,
        state: String,
        distance_m: Option<f64>,
        olt_rx_dbm: Option<f64>,
        onu_rx_dbm: Option<f64>,
        onu_tx_dbm: Option<f64>,
        data_gem: u64,
        uptime_s: u64,
        uni_count: usize,
        first_vlan: Option<u64>,
        raw_unis: Option<String>,
    }

    let mut onus: Vec<ParsedFttrOnu> = Vec::new();
    if let Some(arr_body) = crate::domains_net::find_json_array_body(trimmed, "onus") {
        for obj in crate::domains_net::split_json_array_objects(arr_body) {
            let onu_id = extract_json_u64(obj, "onu_id").unwrap_or(0);
            let sn = extract_json_string(obj, "sn").unwrap_or_default();
            let alias = extract_json_string(obj, "alias").unwrap_or_else(|| sn.clone());
            let model = extract_json_string(obj, "model").unwrap_or_default();
            let online = extract_json_bool(obj, "online").unwrap_or(false);
            let blocked = extract_json_bool(obj, "blocked").unwrap_or(false);
            let state = extract_json_string(obj, "state").unwrap_or_else(|| {
                if blocked {
                    "blocked".to_string()
                } else if online {
                    "online".to_string()
                } else {
                    "offline".to_string()
                }
            });
            let distance_m = extract_json_f64_field(obj, "distance_m");
            let olt_rx_dbm = extract_json_f64_field(obj, "olt_rx_dbm");
            let onu_rx_dbm = extract_json_f64_field(obj, "onu_rx_dbm");
            let onu_tx_dbm = extract_json_f64_field(obj, "onu_tx_dbm");
            let data_gem = extract_json_u64(obj, "data_gem").unwrap_or(0);
            let uptime_s = extract_json_u64(obj, "uptime_s").unwrap_or(0);
            let (uni_count, first_vlan, raw_unis) =
                if let Some(u_body) = crate::domains_net::find_json_array_body(obj, "unis") {
                    let u_objs = crate::domains_net::split_json_array_objects(u_body);
                    let fv = u_objs
                        .iter()
                        .find_map(|u| extract_json_u64(u, "vlan_id").filter(|&v| v > 0));
                    (u_objs.len(), fv, Some(format!("[{u_body}]")))
                } else {
                    (0, None, None)
                };
            onus.push(ParsedFttrOnu {
                onu_id,
                sn,
                alias,
                model,
                online,
                blocked,
                state,
                distance_m,
                olt_rx_dbm,
                onu_rx_dbm,
                onu_tx_dbm,
                data_gem,
                uptime_s,
                uni_count,
                first_vlan,
                raw_unis,
            });
        }
    }

    let online_count = extract_json_u64(trimmed, "online_count")
        .unwrap_or_else(|| onus.iter().filter(|o| o.online && !o.blocked).count() as u64);
    let bridged_count = onus
        .iter()
        .filter(|o| o.online && !o.blocked && (o.data_gem > 0 || o.uni_count > 0 || o.state == "online"))
        .count() as u64;
    let first_olt_rx = onus
        .iter()
        .find(|o| o.online)
        .and_then(|o| o.olt_rx_dbm)
        .filter(|&v| v < -0.5);

    let run_state = if hw_ready || laser_on {
        "running"
    } else {
        "stopped"
    };
    let optical_health = if rogue_alarm {
        "严重告警"
    } else if !laser_on {
        "激光关闭"
    } else if calibrated && hw_ready {
        "正常"
    } else {
        "待检测"
    };

    let write_onu_entry = |w: &mut JsonWriter, o: &ParsedFttrOnu| {
        let vendor = if !o.model.is_empty() {
            o.model.as_str()
        } else if o.sn.len() >= 4 {
            &o.sn[..4]
        } else {
            ""
        };
        let status_zh = if o.blocked {
            "已拦截"
        } else if o.online {
            "在线已桥接"
        } else {
            "离线"
        };
        let link_health = if o.blocked {
            "异常"
        } else if !o.online {
            "离线"
        } else {
            match o.onu_rx_dbm {
                Some(rx) if (-27.0..=-8.0).contains(&rx) => "良好",
                Some(rx) if rx < -27.0 => "偏低预警",
                Some(rx) if rx > -8.0 && rx < -0.1 => "偏高预警",
                _ => "正常",
            }
        };
        w.begin_obj();
        w.kv_u64("onu_id", o.onu_id);
        w.kv_u64("编号", o.onu_id);
        w.kv_str("sn", &o.sn);
        w.kv_str("序列号", &o.sn);
        w.kv_str("alias", &o.alias);
        w.kv_str("model", &o.model);
        w.kv_str("厂商识别码", vendor);
        w.kv_bool("online", o.online);
        w.kv_bool("blocked", o.blocked);
        w.kv_str("state", &o.state);
        w.kv_str("状态", status_zh);
        match o.distance_m {
            Some(v) => w.kv_f64("distance_m", v, 1),
            None => w.kv_null("distance_m"),
        }
        match o.olt_rx_dbm {
            Some(v) => w.kv_f64("olt_rx_dbm", v, 2),
            None => w.kv_null("olt_rx_dbm"),
        }
        match o.onu_rx_dbm {
            Some(v) => {
                w.kv_f64("onu_rx_dbm", v, 2);
                w.kv_f64("接收光功率dBm", v, 2);
            }
            None => {
                w.kv_null("onu_rx_dbm");
                w.kv_null("接收光功率dBm");
            }
        }
        match o.onu_tx_dbm {
            Some(v) => {
                w.kv_f64("onu_tx_dbm", v, 2);
                w.kv_f64("发射光功率dBm", v, 2);
            }
            None => {
                w.kv_null("onu_tx_dbm");
                w.kv_null("发射光功率dBm");
            }
        }
        w.kv_str("光链路健康", link_health);
        w.kv_u64("data_gem", o.data_gem);
        w.kv_u64("业务GEM通道", o.data_gem);
        w.kv_u64("已桥接网口数", o.uni_count as u64);
        if let Some(vid) = o.first_vlan {
            w.kv_u64("隔离VLAN", vid);
        }
        w.kv_u64("uptime_s", o.uptime_s);
        if let Some(ref ru) = o.raw_unis {
            w.kv_raw("unis", ru);
        }
        w.end_obj();
    };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_str("controller", "zte-fttrd");
    w.kv_str("制式编码", "gpon");
    w.kv_str("制式名称", "GPON 下行光口");
    w.kv_u64("光口号", 0);
    w.kv_bool("已初始化", hw_ready);
    w.kv_str("运行状态", run_state);
    w.kv_bool("故障状态", rogue_alarm);
    w.kv_bool("下行激光已开启", laser_on);
    w.kv_str("激光状态", if laser_on { "on" } else { "off" });
    w.kv_bool("激光状态已知", true);
    w.kv_str("业务模式", "FTTR 自动桥接");
    w.kv_bool("客户端横向隔离", false);
    w.kv_u64("已登记从光猫总数", onus.len() as u64);
    w.kv_u64("在线从光猫数", online_count);
    w.kv_u64("已完成桥接下发数", bridged_count);
    w.kv_u64("当前活跃告警数", if rogue_alarm { 1 } else { 0 });
    // Direct zte-fttrd English telemetry fields
    w.kv_bool("hw_ready", hw_ready);
    w.kv_bool("laser_on", laser_on);
    w.kv_bool("calibrated", calibrated);
    match olt_tx_dbm {
        Some(v) => w.kv_f64("olt_tx_dbm", v, 2),
        None => w.kv_null("olt_tx_dbm"),
    }
    match olt_bias_ma {
        Some(v) => w.kv_f64("olt_bias_ma", v, 2),
        None => w.kv_null("olt_bias_ma"),
    }
    match olt_temp_c {
        Some(v) => w.kv_f64("olt_temp_c", v, 2),
        None => w.kv_null("olt_temp_c"),
    }
    match olt_vcc_v {
        Some(v) => w.kv_f64("olt_vcc_v", v, 3),
        None => w.kv_null("olt_vcc_v"),
    }
    w.kv_bool("rogue_alarm", rogue_alarm);
    w.kv_u64("bip_errors", bip_errors);
    w.kv_u64("online_count", online_count);

    // Optical module sub-object expected by fttr.js
    w.key_obj("光模块");
    w.kv_str("光模块型号", "UX3326S");
    w.kv_bool("硬件就绪", hw_ready);
    w.kv_bool("激光已开启", laser_on);
    w.kv_bool("标定已加载", calibrated);
    w.kv_bool("初始化校验通过", hw_ready);
    match olt_tx_dbm {
        Some(v) => w.kv_f64("发射光功率dBm", v, 2),
        None => w.kv_null("发射光功率dBm"),
    }
    match first_olt_rx {
        Some(v) => w.kv_f64("接收光功率dBm", v, 2),
        None => w.kv_null("接收光功率dBm"),
    }
    match olt_bias_ma {
        Some(v) => w.kv_f64("偏置电流mA", v, 2),
        None => w.kv_null("偏置电流mA"),
    }
    match olt_temp_c {
        Some(v) => w.kv_f64("模块温度C", v, 1),
        None => w.kv_null("模块温度C"),
    }
    match olt_vcc_v {
        Some(v) => w.kv_f64("供电电压V", v, 3),
        None => w.kv_null("供电电压V"),
    }
    w.kv_str("光衰告警级别", optical_health);
    w.end_obj();

    // ONU lists (both `从光猫列表` and `onus`)
    w.key_arr("从光猫列表");
    for o in &onus {
        write_onu_entry(&mut w, o);
    }
    w.end_arr();
    w.key_arr("onus");
    for o in &onus {
        write_onu_entry(&mut w, o);
    }
    w.end_arr();
    w.end_obj();
    Some(w.into_string())
}

fn fetch_zte_fttrd_live_json(
    sysroot: Option<&Path>,
    ownership: &zte_npu_ctl::fttr::OltOwnershipSnapshot,
) -> Option<String> {
    if let Some(root) = sysroot {
        let raw = fs::read_to_string(root.join("tmp/zte_fttr_status.json")).ok()?;
        return build_zte_fttrd_olt_live_json(&raw);
    }
    let fttrd_likely = ownership.active_owner == Some(OltControllerStack::ZteFttrd)
        || ownership
            .enabled_in_uci
            .contains(&OltControllerStack::ZteFttrd)
        || (Path::new("/usr/sbin/zte-fttrd").exists()
            && ownership.active_owner != Some(OltControllerStack::ZwrtOlt));
    if !fttrd_likely {
        return None;
    }
    let (code, stdout, _) = crate::live_hw::run_cmd_capture_timeout(
        "ubus",
        &["call", "zte.fttr", "status"],
        2000,
    )
    .ok()?;
    if code != 0 || stdout.trim().is_empty() {
        return None;
    }
    build_zte_fttrd_olt_live_json(&stdout)
}

pub fn handle_fttr_status(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let fs_ops = match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    };
    let matrix = probe_fttr_capabilities_with(&fs_ops);
    let ownership = inspect_olt_ownership_with_root(sysroot);
    let olt_json = fetch_zte_fttrd_live_json(sysroot, &ownership)
        .or_else(|| crate::live_hw::fetch_fttr_olt_json(sysroot));
    let laser_on = olt_json
        .as_deref()
        .and_then(|j| {
            extract_json_bool(j, "laser_on")
                .or_else(|| extract_json_bool(j, "下行激光已开启"))
                .or_else(|| extract_json_bool(j, "tx_laser"))
        })
        .or_else(|| ownership.holder_alive.then_some(true));
    let running_from_olt = olt_json
        .as_deref()
        .and_then(|j| extract_json_string(j, "运行状态"))
        .is_some_and(|s| s == "running");
    let enabled = running_from_olt
        || laser_on == Some(true)
        || !ownership.enabled_in_uci.is_empty()
        || ownership.holder_alive;

    let now_ms = monotonic_ms();
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: matrix.is_supported(),
        hw_programmed: if matrix.is_supported() && laser_on == Some(true) {
            HwProgrammed::True
        } else if matrix.is_supported() {
            HwProgrammed::Unknown
        } else {
            HwProgrammed::NotApplicable
        },
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: if running_from_olt && laser_on == Some(true) {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Observed
        },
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
    let mut w = JsonWriter::with_capacity(3072);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("enabled", enabled);
    match laser_on {
        Some(v) => w.kv_bool("laser_on", v),
        None => w.kv_null("laser_on"),
    }
    w.kv_raw("capabilities", &matrix.to_json());
    w.kv_raw("ownership", &ownership.to_json());
    if let Some(ref j) = olt_json {
        w.kv_raw("olt_live", j);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Execute FTTR Mini-OLT / laser safety control action (`start` | `stop` | `laser_on` | `laser_off` | `{enabled: bool}`).
/// Wired by `server.rs` via `handle_fttr_laser_req`; legacy `handle_fttr_laser` preserved for compatibility.
pub fn handle_fttr_laser_req(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body_str, "action").unwrap_or_else(|| {
        match extract_json_bool(body_str, "enabled") {
            Some(true) => "start".to_string(),
            Some(false) => "stop".to_string(),
            None => "status".to_string(),
        }
    });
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
    if !matches!(
        action,
        "start" | "stop" | "laser_on" | "laser_off" | "status" | "resolve_conflict"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be start, stop, laser_on, laser_off, status, or resolve_conflict",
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
    let mut ownership = inspect_olt_ownership_with_root(sysroot);
    // Emergency laser_off / stop and explicit resolve_conflict are always permitted even during conflict.
    let bypass_conflict_gate = matches!(action, "laser_off" | "stop" | "resolve_conflict");
    if ownership.has_conflict && !bypass_conflict_gate {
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

    let mut resolution_json: Option<String> = None;

    if action == "resolve_conflict" {
        if live {
            for svc in ["/etc/init.d/zwrt-olt", "/etc/init.d/zte-miniolt"] {
                if Path::new(svc).exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(svc, &["stop"], 5000);
                }
            }
        }
        match resolve_olt_conflict_with_root(sysroot, OltControllerStack::ZteFttrd) {
            Ok(res) => {
                ownership = res.snapshot.clone();
                resolution_json = Some(res.to_json());
                executed = live;
                detail = if !ownership.has_conflict {
                    "FTTR OLT 控制器冲突已清理，保留 zte-fttrd 为唯一主控".to_string()
                } else {
                    "已清理可回收锁与竞争配置，但仍有存活竞争进程占用光口锁".to_string()
                };
            }
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "OLT_CONFLICT_RESOLVE_FAILED",
                    &format!("resolve_olt_conflict failed: {e}"),
                    request_id,
                );
            }
        }
    } else if live && action != "status" {
        let uci = if Path::new("/sbin/uci").exists() {
            "/sbin/uci"
        } else {
            "uci"
        };
        let has_fttrd = Path::new("/etc/init.d/zte-fttrd").exists();
        let has_zwrt_olt = Path::new("/etc/init.d/zwrt-olt").exists();
        let use_fttrd = has_fttrd
            && (!has_zwrt_olt || ownership.active_owner != Some(OltControllerStack::ZwrtOlt));

        let res: Result<(i32, String), String> = if use_fttrd {
            match action {
                "start" | "laser_on" => {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        uci,
                        &["set", "zte_fttr.global.enabled=1"],
                        3000,
                    );
                    let _ =
                        crate::live_hw::run_cmd_capture_timeout(uci, &["commit", "zte_fttr"], 3000);
                    crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zte-fttrd",
                        &["restart"],
                        8000,
                    )
                    .map(|(c, out, err)| (c, if err.trim().is_empty() { out } else { err }))
                }
                "stop" | "laser_off" => {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        uci,
                        &["set", "zte_fttr.global.enabled=0"],
                        3000,
                    );
                    let _ =
                        crate::live_hw::run_cmd_capture_timeout(uci, &["commit", "zte_fttr"], 3000);
                    crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zte-fttrd",
                        &["stop"],
                        8000,
                    )
                    .map(|(c, out, err)| (c, if err.trim().is_empty() { out } else { err }))
                }
                _ => Ok((0, String::new())),
            }
        } else {
            match action {
                "start" | "laser_on" => {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        uci,
                        &["set", "zwrt-olt.main.enabled=1"],
                        3000,
                    );
                    let _ =
                        crate::live_hw::run_cmd_capture_timeout(uci, &["commit", "zwrt-olt"], 3000);
                    if has_zwrt_olt {
                        crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zwrt-olt",
                            &["restart"],
                            5000,
                        )
                        .map(|(c, out, err)| (c, if err.trim().is_empty() { out } else { err }))
                    } else {
                        Err("neither /etc/init.d/zte-fttrd nor /etc/init.d/zwrt-olt installed"
                            .to_string())
                    }
                }
                "stop" => {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        uci,
                        &["set", "zwrt-olt.main.enabled=0"],
                        3000,
                    );
                    let _ =
                        crate::live_hw::run_cmd_capture_timeout(uci, &["commit", "zwrt-olt"], 3000);
                    let mut code = 0;
                    let mut msg = String::new();
                    if has_zwrt_olt {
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
                            Err(e) => {
                                return HttpResponse::error_json(
                                    500,
                                    "INTERNAL_ERROR",
                                    &e,
                                    request_id,
                                )
                            }
                        }
                    }
                    if has_zwrt_olt {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zwrt-olt",
                            &["stop"],
                            5000,
                        );
                    }
                    Ok((code, msg))
                }
                _ => Ok((0, String::new())),
            }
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
    w.kv_bool("ok", exit_code == 0);
    w.kv_str("action", action);
    if action == "resolve_conflict" {
        w.kv_bool("resolved", !ownership.has_conflict);
        if let Some(ref rj) = resolution_json {
            w.kv_raw("resolution", rj);
        }
    }
    if matches!(action, "start" | "laser_on" | "stop" | "laser_off") {
        w.kv_bool("enabled", matches!(action, "start" | "laser_on"));
    }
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
// OTA Status & Artifact Guard (`/api/system/ota`, `/api/ota/status`, `/api/system/ota/apply`)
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
        b"ferro-apid 4.0.2 (FerroOS deterministic control-plane API daemon)\n\
Usage:\n\
  ferro-apid [--socket <path>] [--listen-http <addr>] [--www-root <dir>]\n\
             [--sysroot <dir>] [--tx-state-dir <dir>] [--tx-config <path>]\n\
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
                    b"ferro-apid 4.0.2 (FerroOS deterministic control-plane API daemon)\n",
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
            "--listen-http" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --listen-http requires an address\n");
                    return 2;
                };
                if !v.trim().is_empty() {
                    cfg.listen_http = Some(v.trim().to_string());
                }
            }
            "--www-root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = io::stderr().write_all(b"ferro-apid: --www-root requires a directory\n");
                    return 2;
                };
                cfg.www_root = PathBuf::from(v);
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
        if let Some(ref lh) = cfg.listen_http {
            w.kv_str("listen_http", lh);
        } else {
            w.kv_null("listen_http");
        }
        w.kv_str("www_root", &cfg.www_root.to_string_lossy());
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
            "/api/wireless/fttr/laser",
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
                "/api/wireless/fttr/laser",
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
            "/api/wireless/fttr/laser",
            "",
            r#"{"action":"invalid_op"}"#,
        );
        let r_bad = handle_fttr_laser_req(&bad_req, Some(&dir), &s17, "req-fttr-3");
        assert_eq!(r_bad.status, 400);

        // Also accepts `{ "enabled": true|false }` for the PON/FTTR dual optical toggle
        let r_en = handle_fttr_laser_req(
            &make_req("POST", "/api/wireless/fttr/laser", "", r#"{"enabled":true}"#),
            Some(&dir),
            &s17,
            "req-fttr-4",
        );
        assert_eq!(r_en.status, 200);
        let b_en = String::from_utf8_lossy(&r_en.body);
        assert!(b_en.contains(r#""action":"start""#), "{b_en}");
        assert!(b_en.contains(r#""enabled":true"#), "{b_en}");

        let r_dis = handle_fttr_laser_req(
            &make_req("POST", "/api/wireless/fttr/laser", "", r#"{"enabled":false}"#),
            Some(&dir),
            &s17,
            "req-fttr-5",
        );
        assert_eq!(r_dis.status, 200);
        let b_dis = String::from_utf8_lossy(&r_dis.body);
        assert!(b_dis.contains(r#""action":"stop""#), "{b_dis}");
        assert!(b_dis.contains(r#""enabled":false"#), "{b_dis}");

        // zte-fttrd ubus JSON fusion into olt_live (both English telemetry & Chinese fttr.js keys)
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("var/lock/zte-fttr.lock")).unwrap();
        fs::write(
            dir.join("etc/config/zte_fttr"),
            "config fttr 'global'\n\toption enabled '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/zwrt-olt"),
            "config olt 'main'\n\toption enabled '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{"hw_ready":true,"bip_errors":0,"laser_on":true,"calibrated":true,"olt_tx_dbm":3.52,"olt_bias_ma":18.4,"olt_temp_c":44.5,"olt_vcc_v":3.31,"rogue_alarm":false,"online_count":1,"onus":[{"onu_id":1,"sn":"ZTEG11223344","alias":"客厅从光猫","model":"G7615","online":true,"blocked":false,"state":"online","distance_m":18.5,"olt_rx_dbm":-17.4,"onu_rx_dbm":-16.2,"onu_tx_dbm":2.1,"data_gem":257,"uptime_s":3600,"unis":[{"port":1,"link":true,"speed_mbps":2500,"max_speed_mbps":2500,"vlan_id":0}]}]}"#,
        )
        .unwrap();

        let st_resp = handle_fttr_status(Some(&dir), &s17);
        assert_eq!(st_resp.status, 200);
        let st_body = String::from_utf8_lossy(&st_resp.body);
        assert!(st_body.contains(r#""enabled":true"#), "{st_body}");
        assert!(st_body.contains(r#""laser_on":true"#), "{st_body}");
        assert!(st_body.contains(r#""运行状态":"running""#), "{st_body}");
        assert!(st_body.contains(r#""下行激光已开启":true"#), "{st_body}");
        assert!(st_body.contains(r#""olt_tx_dbm":3.52"#), "{st_body}");
        assert!(st_body.contains(r#""发射光功率dBm":3.52"#), "{st_body}");
        assert!(st_body.contains(r#""标定已加载":true"#), "{st_body}");
        assert!(st_body.contains(r#""online_count":1"#), "{st_body}");
        assert!(st_body.contains(r#""在线从光猫数":1"#), "{st_body}");
        assert!(st_body.contains(r#""ZTEG11223344""#), "{st_body}");

        // resolve_conflict cleans stale lock & competing zwrt-olt UCI so ownership conflict clears
        let rc_resp = handle_fttr_laser_req(
            &make_req(
                "POST",
                "/api/wireless/fttr/laser",
                "",
                r#"{"action":"resolve_conflict","confirm":true}"#,
            ),
            Some(&dir),
            &s17,
            "req-fttr-rc",
        );
        assert_eq!(rc_resp.status, 200);
        let rc_body = String::from_utf8_lossy(&rc_resp.body);
        assert!(rc_body.contains(r#""action":"resolve_conflict""#), "{rc_body}");
        assert!(rc_body.contains(r#""resolved":true"#), "{rc_body}");
        assert!(rc_body.contains(r#""has_conflict":false"#), "{rc_body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_multiwan_exposes_pppoe_account_carrier_and_real_redial_validates_safely() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_mwan_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/pon/device")).unwrap();
        fs::create_dir_all(sys.join("proc/device-tree/soc/ethernet@19000000/pon")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(sys.join("sys/class/net/pon/ifindex"), "2\n").unwrap();
        fs::write(sys.join("sys/class/net/pon/carrier"), "1\n").unwrap();
        fs::write(
            sys.join("etc/config/firewall"),
            "config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/network"),
            "config interface 'wan'\n\
             \toption proto 'pppoe'\n\
             \toption device 'pon.41'\n\
             \toption username 'isp_user_01'\n\
             \toption password 'SuperSecretPppoe!'\n\
             \toption keepalive '5 5'\n\
             \toption ipv6 'auto'\n\
             \toption metric '10'\n\
             \toption weight '2'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_wan_multiwan(Some(&sys), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains(r#""username":"isp_user_01""#), "{body}");
        assert!(body.contains(r#""has_password":true"#), "{body}");
        assert!(!body.contains("SuperSecretPppoe!"), "PPPoE password leaked!");
        assert!(body.contains(r#""carrier":true"#), "{body}");
        assert!(body.contains(r#""pending":false"#), "{body}");
        assert!(body.contains(r#""errors":[]"#), "{body}");

        // Real redial route offline sysroot resolves binding deterministically without live ubus
        let redial_req = make_req(
            "POST",
            "/api/wan/multiwan/redial",
            "",
            r#"{"logical_wan":"wan"}"#,
        );
        let redial_resp = handle_wan_multiwan_redial(&redial_req, Some(&sys), &tx, &board, "rd-1");
        assert_eq!(redial_resp.status, 200);
        let rbody = String::from_utf8_lossy(&redial_resp.body);
        assert!(rbody.contains(r#""ok":true"#), "{rbody}");
        assert!(rbody.contains(r#""redial_ok":true"#), "{rbody}");
        assert!(rbody.contains(r#""ifindex":2"#), "{rbody}");
        assert!(rbody.contains(r#""vlan_id":41"#), "{rbody}");

        // Forbidden pppoe_sid 0xffff rejected
        let bad_sid = make_req(
            "POST",
            "/api/wan/multiwan/redial",
            "",
            r#"{"logical_wan":"wan","pppoe_sid":65535}"#,
        );
        assert_eq!(
            handle_wan_multiwan_redial(&bad_sid, Some(&sys), &tx, &board, "rd-2").status,
            400
        );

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
        let req_q = make_req("GET", "/api/system/ota", "check=1", "");
        let resp = handle_ota_status_req(&req_q, Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains(r#""update_available":true"#), "{body}");
        assert!(body.contains(r#""latest_version":"4.0.0-alpha2""#), "{body}");
        assert!(body.contains(r#""checked_at":1735000100"#), "{body}");

        let req_post = make_req("POST", "/api/system/ota/apply", "", r#"{"action":"check"}"#);
        let resp_post = handle_ota_apply_guard(&req_post, Some(&dir), &board, "req-ota-chk");
        assert_eq!(resp_post.status, 200);
        assert!(String::from_utf8_lossy(&resp_post.body).contains(r#""latest_version":"4.0.0-alpha2""#));

        let _ = fs::remove_dir_all(&dir);
    }
}
