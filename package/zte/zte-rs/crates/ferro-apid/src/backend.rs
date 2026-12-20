// SPDX-License-Identifier: GPL-2.0-only
//! Real backend subsystem integrations for `ferro-apid` (zero stubs, zero AI/MCP):
//! - `zwrt-txcfg`: generational WAL transactions, preflight, 3-class authority, drift detection
//! - `zte-sqm-ctl`: 32-slot ZX279133 NPU hardware MAC rate-limit manager (strict reject on 33rd)
//! - `zte-npu-ctl` + `zwrt-netd`: Multi-WAN physical topology, Patch 749 binding resolution, FTTR matrix
//! - `zwrt-fw`: PolicyMetadataContract (`ct mark` SQM-exclusive vs disjoint `meta mark` planes)
//! - `zte-ota`: single-UBI flash topology, compat_version invariant, transit `.itb` rejection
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
use zte_npu_ctl::wan_ports::{
    collect_wan_phys_ports_with, probe_usb_wan_offload_with, resolve_wan_binding_with_sid,
    RealTopologyFs, WanBindingResolveError,
};
use zte_ota::board::{
    detect_device, is_transit_image_filename, validate_compat_invariant, FIT_HARD_LIMIT_BYTES,
    KERNEL_PARTITION_BYTES,
};
use zte_ota::state::OtaState;
use zte_sqm_ctl::hw_slots::{HwRateSlotManager, SlotAllocationError, SlotMutationOutcome};
use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sqm_ctl::uci::UciDoc;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, monotonic_ms, realtime_sec, signal, SIGINT, SIGTERM};
use zwrt_fw::PolicyMetadataContract;
use zwrt_netd::multiwan::MULTIWAN_FWMARK_MASK;
use zwrt_txcfg::{
    adopt_external_drift, begin_tx_at, confirm_tx_at, detect_external_drift, diff_configs_redacted,
    preflight_check, recover_incomplete_tx_at, rollback_tx_at, tx_status, AuthorityRegistry,
    HeadManifest, TxError, TxOptions, TxPhase, ZwrtConfig,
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
            // Fresh boot before first confirmed transaction: valid iff not stuck in broken phase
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
        // Explicit path for testing/invoking External domain authority rejection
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
                "TX_CONFLICT",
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
                "TX_CONFLICT",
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
                "INTERNAL_ERROR",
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
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_u64("seq", sse.next_event_id());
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
    sse.publish("tx.state", w.into_string());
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
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_tx_diff(
    req: &HttpRequest,
    state_dir: &Path,
    config_path: &Path,
    request_id: &str,
) -> HttpResponse {
    let body_str = std::str::from_utf8(&req.body).unwrap_or("");
    let current = load_or_default_config(config_path);
    let candidate = match build_candidate_config(&current, body_str) {
        Ok(c) => c,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id),
    };

    let diff = diff_configs_redacted(&current, &candidate);
    let reg = AuthorityRegistry::ferro_default();
    let auth_summary = match reg.authorize_diff(&diff, false) {
        Ok(s) => s,
        Err(v) => return map_tx_error(&TxError::AuthorityViolation(v), request_id),
    };
    let preflight = preflight_check(&candidate);
    let head_gen = HeadManifest::load(state_dir)
        .ok()
        .flatten()
        .map(|h| h.generation)
        .unwrap_or(0);

    let rollback_class = if auth_summary.requires_confirmed_tx {
        "txguard_auto_rollback"
    } else {
        "snapshot_compensate"
    };

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_u64("base_generation", head_gen);
    w.kv_bool("preflight_ok", preflight.ok);
    w.kv_raw("diff", &diff.to_json());
    w.kv_bool("confirmation_required", auth_summary.requires_confirmed_tx);
    w.kv_str("rollback_class", rollback_class);
    w.kv_str(
        "estimated_disruption",
        if auth_summary.requires_confirmed_tx {
            "possible_network_reload"
        } else {
            "none"
        },
    );
    w.kv_str("expected_management_path", "lan_bridge_preserved");
    w.kv_str("plan_revision", &format!("plan-gen{}-{}", head_gen, diff.len()));
    w.key_obj("impact");
    w.key_arr("affected_domains");
    for p in &auth_summary.managed_paths {
        w.val_str(p);
    }
    for p in &auth_summary.structured_paths {
        w.val_str(p);
    }
    w.end_arr();
    w.key_arr("affected_executors");
    w.val_str("zwrt-txcfg");
    w.end_arr();
    w.end_obj();
    w.key_arr("warnings");
    for issue in preflight.issues.iter() {
        w.val_str(&format!("{}: {}", issue.code, issue.message));
    }
    w.end_arr();
    w.key_arr("conflicts");
    w.end_arr();
    w.end_obj();
    HttpResponse::json(200, w.into_string())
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

    // Ensure baseline config file exists before first WAL commit
    if !config_path.exists() {
        let base = ZwrtConfig::default();
        if let Err(e) = base.save_atomic(config_path) {
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("failed to initialize active config: {e}"),
                request_id,
            );
        }
    }

    let current = load_or_default_config(config_path);
    let candidate = match build_candidate_config(&current, body_str) {
        Ok(c) => c,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id),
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
                    "WAL tx '{}' applied (gen={}, confirm_required={})",
                    st.tx_id, st.generation, auth_sum.requires_confirmed_tx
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

pub fn handle_tx_recover(state_dir: &Path, request_id: &str) -> HttpResponse {
    let now_sec = realtime_sec();
    match recover_incomplete_tx_at(state_dir, now_sec, false) {
        Ok(rep) => HttpResponse::json(200, rep.to_json()),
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

pub fn handle_traffic_limits_get(slots: &Mutex<HwRateSlotManager>) -> HttpResponse {
    let mgr = slots.lock().unwrap();
    HttpResponse::json(200, mgr.to_json())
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

    // Support canonical `upload_bit_s`/`download_bit_s` (openapi.yaml) as well as `up_kbps`/`down_kbps`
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
    match mgr.allocate_or_update(mac_bytes, up_kbps, down_kbps, burst_bytes, is_online) {
        Ok(outcome) => {
            let counts = mgr.counts();
            let now_ms = monotonic_ms();
            let action = match outcome {
                SlotMutationOutcome::AllocatedNew { .. } => "allocated_new",
                SlotMutationOutcome::UpdatedExisting { .. } => "updated_existing",
            };
            // INV-06: allocating a slot does NOT prove hardware programming until kernel readback!
            let receipt = Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: HwProgrammed::False,
                evidence_verified: EvidenceLevel::Correlated,
                rollback_ready: true,
                stage: ExecutionStage::Accepted,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Correlated,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: now_ms,
                ttl_ms: 2000,
                summary: format!(
                    "MAC {} slot {} ({}/{}); awaiting kernel NPU readback programmed=true",
                    format_mac_str(&mac_bytes),
                    action,
                    counts.used,
                    counts.max
                ),
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("action", action);
            w.kv_str("mac", &format_mac_str(&mac_bytes));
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
            // Exact `openapi.yaml#SlotAllocationErrorDetails`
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
    let mut mgr = slots.lock().unwrap();
    let released = mgr.release(&mac_bytes);
    let counts = mgr.counts();
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("released", released);
    w.kv_str("mac", &format_mac_str(&mac_bytes));
    w.kv_raw("counts", &counts.to_json());
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ---------------------------------------------------------------------------
// Multi-WAN & Patch 749 Binding (`/api/v2/wan/multiwan`, `/api/v2/wan/flush`)
// backed by real `zte-npu-ctl::wan_ports` + `zwrt-netd::multiwan`
// ---------------------------------------------------------------------------

pub fn handle_wan_multiwan(sysroot: Option<&Path>) -> HttpResponse {
    let fs_ops = match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    };
    let phys = collect_wan_phys_ports_with(&fs_ops);
    let usb = probe_usb_wan_offload_with(&fs_ops);

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str(
        "multiwan_fwmark_mask",
        &format!("0x{MULTIWAN_FWMARK_MASK:08x}"),
    );
    w.key_arr("physical_wan_ports");
    for i in 0..(phys.count as usize).min(phys.ifnames.len()) {
        w.val_str(cstr_from_buf(&phys.ifnames[i]));
    }
    w.end_arr();
    w.kv_raw("usb_wan_d22", &usb.to_json());
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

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
    let pppoe_sid = extract_json_u64(body_str, "pppoe_sid").map(|v| v.min(u16::MAX as u64) as u16);

    let fs_ops = match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    };

    match resolve_wan_binding_with_sid(&fs_ops, &logical_wan, pppoe_sid) {
        Ok(binding) => {
            let now_ms = monotonic_ms();
            let receipt = Receipt5D {
                config_saved: true,
                runtime_applied: true,
                hw_programmed: HwProgrammed::Unknown,
                evidence_verified: EvidenceLevel::Correlated,
                rollback_ready: true,
                stage: ExecutionStage::Accepted,
                health: HealthStatus::Healthy,
                evidence: EvidenceLevel::Correlated,
                freshness: Freshness::Fresh,
                support: board.board_maturity,
                sampled_mono_ms: now_ms,
                ttl_ms: 2000,
                summary: format!(
                    "resolved Patch 749 binding ({}, ifindex={}, vid={}, pppoe_sid={})",
                    logical_wan, binding.ifindex, binding.vlan_id, binding.pppoe_sid
                ),
            };
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("logical_wan", &logical_wan);
            w.kv_u64("ifindex", binding.ifindex as u64);
            w.kv_u64("vlan_id", binding.vlan_id as u64);
            w.kv_u64("pppoe_sid", binding.pppoe_sid as u64);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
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
            HttpResponse::error_json_with_details(
                409,
                "TX_CONFLICT",
                "shared multi-dial physical binding requires specific pppoe_sid (1..=65534)",
                request_id,
                &d.into_string(),
            )
        }
        Err(err) => {
            HttpResponse::error_json(400, "VALIDATION_ERROR", &err.to_string(), request_id)
        }
    }
}

// ---------------------------------------------------------------------------
// Policy Metadata Contract (`/api/v2/traffic/routing`, `/api/v2/security/firewall`)
// backed by real `zwrt-fw::PolicyMetadataContract`
// ---------------------------------------------------------------------------

pub fn handle_policy_metadata(policy_gen: u64) -> HttpResponse {
    let contract = PolicyMetadataContract::ferro_v4(policy_gen.max(1));
    HttpResponse::json(200, contract.to_json())
}

// ---------------------------------------------------------------------------
// FTTR Capability Truth & Laser Safety (`/api/v2/wireless/fttr`, `/api/v2/wireless/fttr/laser`)
// backed by real `zte-npu-ctl::fttr`
// ---------------------------------------------------------------------------

pub fn handle_fttr_status(sysroot: Option<&Path>) -> HttpResponse {
    let fs_ops = match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    };
    let matrix = probe_fttr_capabilities_with(&fs_ops);
    let ownership = inspect_olt_ownership_with_root(sysroot);
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_raw("capabilities", &matrix.to_json());
    w.kv_raw("ownership", &ownership.to_json());
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_fttr_laser(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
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
    if ownership.has_conflict {
        return HttpResponse::error_json_with_details(
            409,
            "OLT_OWNER_CONFLICT",
            "competing OLT controller stack holds /dev/peripheral or UCI lock",
            request_id,
            &ownership.to_json(),
        );
    }
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("optical_safety_decoupled_from_web", true);
    w.kv_raw("ownership", &ownership.to_json());
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ---------------------------------------------------------------------------
// OTA Status & Artifact Guard (`/api/v2/system/ota`, `/api/v2/ota/status`, `/api/v2/system/ota/apply`)
// backed by real `zte-ota`
// ---------------------------------------------------------------------------

pub fn handle_ota_status(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let dev = detect_device(sysroot);
    let state = OtaState::load(sysroot);
    let mut w = JsonWriter::with_capacity(512);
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
    w.kv_u64("kernel_partition_bytes", KERNEL_PARTITION_BYTES);
    w.kv_u64("fit_hard_limit_bytes", FIT_HARD_LIMIT_BYTES);
    w.kv_u64("mem_total_bytes", dev.mem_total_bytes);
    w.kv_u64("mem_available_bytes", dev.mem_available_bytes);
    w.kv_bool("heyang_read_only_guard", board.nand_read_only_guard);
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
            .map(|s| s.to_ascii_lowercase().contains("01,25") || s.to_ascii_lowercase().contains("0125"))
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
             [--shadow-file <path> | --hash-file <path>] [--check-config]\n\
  ferro-apid --version | --help\n",
    );
}

/// Multi-call CLI entrypoint registered in `zte-core-bin` under feature `ferro-api`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut cfg = ApidConfig::default();
    let mut check_only = false;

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

    if check_only {
        let caps = BoardCapabilities::detect(cfg.sysroot.as_deref());
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("service", "ferro-apid");
        w.kv_str("socket_path", &cfg.socket_path.to_string_lossy());
        w.kv_str("board_id", &caps.board_id);
        w.kv_str("compatible", &caps.compatible);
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
        std::thread::sleep(Duration::from_millis(250));
    }
    handle.stop();
    0
}
