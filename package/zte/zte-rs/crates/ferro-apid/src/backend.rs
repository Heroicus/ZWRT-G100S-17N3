// SPDX-License-Identifier: GPL-2.0-only
//! Real backend subsystem integrations for `ferro-apid` (zero stubs, zero AI/MCP):
//! - `ferro-net-tx` (`wan_mode`): native OpenWrt `/etc/config/network` transactional
//!   confirm/rollback guard with automatic watchdog recovery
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
    clear_stale_olt_owner_lock_with_root, disable_uci_stack_with_root,
    inspect_olt_ownership_with_root, probe_fttr_capabilities_with,
    resolve_olt_conflict_with_root, FttrSupportTier, OltControllerStack,
};
use zte_npu_ctl::npu_ctl::{LinuxNpuCtl, NpuCtl};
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
    kbps_to_bit_s, kbps_to_npu_bytes_per_sec, HwRateSlotManager, SlotAllocationError,
    SlotMutationOutcome,
};
use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sqm_ctl::uci::UciDoc;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, monotonic_ms, signal, SIGINT, SIGTERM};
use zwrt_fw::PolicyMetadataContract;
use zwrt_netd::multiwan::MULTIWAN_FWMARK_MASK;

use crate::auth::AuthConfig;
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::infra::sys::{is_live_openwrt_sysroot, write_file_atomic};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::server::{ApidConfig, ApidServer, DEFAULT_UNIX_SOCK_PATH};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};
use crate::sse::SseBus;

/// Initialize `HwRateSlotManager` from persisted UCI `/etc/config/sqm-npu` (honoring `sysroot`)
/// and live kernel `/dev/zx279133-ctl` `GET_CLIENTS` readback when running on a real router.
pub fn init_hw_slot_manager(sysroot: Option<&Path>) -> HwRateSlotManager {
    let uci_path = resolve_in_sysroot(sysroot, "/etc/config/sqm-npu");
    let doc = UciDoc::load_path(&uci_path).ok();
    let hw_resp = if is_live_openwrt_sysroot(sysroot) {
        let mut resp = Box::new(zte_sys::uapi_npu::zte_npu_clients_resp::default());
        resp.version = zte_sys::uapi_npu::ZTE_NPU_CTL_VERSION;
        LinuxNpuCtl::new().get_clients(&mut resp).ok().map(|()| resp)
    } else {
        None
    };
    HwRateSlotManager::from_snapshot(doc.as_ref(), hw_resp.as_deref(), &[])
}

static SQM_LIMITS_UCI_LOCK: Mutex<()> = Mutex::new(());

/// Atomically persist or remove a MAC hardware rate limit in UCI `/etc/config/sqm-npu`
/// (`config host_limit 'hl_<hex12>'`) so limits survive reboot AND `sqm-npu-ctl apply`.
pub(crate) fn upsert_sqm_npu_host_limit_atomic(
    uci_path: &Path,
    mac: &[u8; 6],
    up_kbps: u32,
    down_kbps: u32,
    burst_bytes: u32,
) -> Result<(), String> {
    let _guard = SQM_LIMITS_UCI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sec_id = format!(
        "hl_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    let mac_fmt = format_mac_str(mac);

    let existing = fs::read_to_string(uci_path).unwrap_or_default();
    let mut kept_blocks: Vec<String> = Vec::new();
    let mut preamble: Vec<String> = Vec::new();
    let mut cur_block: Vec<String> = Vec::new();
    let mut cur_is_limit = false;
    let mut cur_matches_mac = false;

    let flush_block = |block: &mut Vec<String>,
                       is_limit: bool,
                       matches_mac: bool,
                       dst: &mut Vec<String>| {
        if !block.is_empty() {
            if !(is_limit && matches_mac) {
                dst.push(block.join("\n"));
            }
            block.clear();
        }
    };

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("config ") {
            flush_block(&mut cur_block, cur_is_limit, cur_matches_mac, &mut kept_blocks);
            let toks: Vec<&str> = trimmed.split_ascii_whitespace().collect();
            let stype = toks.get(1).copied().unwrap_or("");
            let sname = toks
                .get(2)
                .map(|s| s.trim_matches('\'').trim_matches('"'))
                .unwrap_or("");
            cur_is_limit = matches!(stype, "host_limit" | "client_limit");
            cur_matches_mac = cur_is_limit && sname.eq_ignore_ascii_case(&sec_id);
            cur_block.push(line.to_string());
        } else if cur_block.is_empty() {
            preamble.push(line.to_string());
        } else {
            if cur_is_limit && trimmed.starts_with("option ") {
                let toks: Vec<&str> = trimmed.split_ascii_whitespace().collect();
                if toks.get(1) == Some(&"mac") {
                    if let Some(raw_m) = toks.get(2) {
                        let clean = raw_m.trim_matches('\'').trim_matches('"');
                        if parse_mac_str(clean).as_ref() == Some(mac) {
                            cur_matches_mac = true;
                        }
                    }
                }
            }
            cur_block.push(line.to_string());
        }
    }
    flush_block(&mut cur_block, cur_is_limit, cur_matches_mac, &mut kept_blocks);

    if up_kbps > 0 || down_kbps > 0 {
        let mut entry = format!(
            "config host_limit '{sec_id}'\n\toption mac '{mac_fmt}'\n\toption up_kbps '{up_kbps}'\n\toption down_kbps '{down_kbps}'"
        );
        if burst_bytes > 0 {
            entry.push_str(&format!("\n\toption burst_bytes '{burst_bytes}'"));
        }
        kept_blocks.push(entry);
    }

    let mut out = String::new();
    while preamble.last().is_some_and(|l| l.trim().is_empty()) {
        preamble.pop();
    }
    if !preamble.is_empty() {
        out.push_str(&preamble.join("\n"));
        out.push_str("\n\n");
    }
    for (idx, blk) in kept_blocks.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(blk.trim_end());
        out.push('\n');
    }
    if let Some(parent) = uci_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create uci dir failed: {e}"))?;
    }
    write_file_atomic(uci_path, &out)
        .map_err(|e| format!("atomic write {} failed: {e}", uci_path.display()))
}

fn persist_host_limit_live(mac: &[u8; 6], up_kbps: u32, down_kbps: u32, burst_bytes: u32) -> Result<(), String> {
    upsert_sqm_npu_host_limit_atomic(Path::new("/etc/config/sqm-npu"), mac, up_kbps, down_kbps, burst_bytes)?;
    let eff = Path::new("/var/run/sqm-npu-effective.uci");
    if eff.exists() {
        let _ = upsert_sqm_npu_host_limit_atomic(eff, mac, up_kbps, down_kbps, burst_bytes);
    }
    Ok(())
}

/// Execute live HW programming BEFORE persisting UCI so a failed `zte-core client-limits`
/// call never leaves stale rules in `/etc/config/sqm-npu` or `/var/run/sqm-npu-effective.uci`.
/// Returns `Ok((hw_applied, config_saved, hw_detail))` or `Err(persist_error)` (after HW rollback).
fn apply_and_persist_traffic_limit<F, R, P>(
    has_live_zte_core: bool,
    live_router: bool,
    hw_apply: F,
    hw_rollback: R,
    persist: P,
) -> Result<(bool, bool, String), String>
where
    F: FnOnce() -> (bool, String),
    R: FnOnce(),
    P: FnOnce() -> Result<(), String>,
{
    if has_live_zte_core {
        let (hw_applied, hw_detail) = hw_apply();
        if !hw_applied {
            return Ok((false, false, hw_detail));
        }
        if live_router {
            if let Err(e) = persist() {
                hw_rollback();
                return Err(e);
            }
        }
        Ok((true, true, hw_detail))
    } else {
        if live_router {
            persist()?;
        }
        Ok((
            false,
            true,
            "awaiting kernel NPU readback programmed=true".to_string(),
        ))
    }
}

/// Apply kernel `zte-core client-limits list` JSON readback onto `HwRateSlotManager` via `mark_hw_readback()`.
pub(crate) fn apply_client_limits_json_readback(mgr: &mut HwRateSlotManager, json: &str) -> usize {
    let Some(arr_body) = crate::domains_net::find_json_array_body(json, "clients")
        .or_else(|| crate::domains_net::find_json_array_body(json, "slots"))
    else {
        return 0;
    };
    let mut updated = 0usize;
    for obj in crate::domains_net::split_json_array_objects(arr_body) {
        let Some(mac_str) = extract_json_string(obj, "mac") else {
            continue;
        };
        let Some(mac_bytes) = parse_mac_str(&mac_str) else {
            continue;
        };
        let Some(slot_u64) = extract_json_u64(obj, "slot") else {
            continue;
        };
        let slot = slot_u64.min(u8::MAX as u64) as u8;
        let programmed = extract_json_bool(obj, "programmed").unwrap_or(false);
        let error = crate::domains_net::extract_json_i64_flex(obj, "error")
            .unwrap_or(0)
            .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        if mgr.mark_hw_readback(&mac_bytes, slot, programmed, error, programmed && error == 0) {
            updated += 1;
        }
    }
    updated
}

fn refresh_hw_readback_live(slots: &Mutex<HwRateSlotManager>) {
    if !is_live_openwrt_sysroot(None) {
        return;
    }
    let mut resp = Box::new(zte_sys::uapi_npu::zte_npu_clients_resp::default());
    resp.version = zte_sys::uapi_npu::ZTE_NPU_CTL_VERSION;
    if LinuxNpuCtl::new().get_clients(&mut resp).is_ok() {
        let cnt = (resp.count as usize).min(zte_sys::uapi_npu::ZTE_NPU_CTL_MAX_CLIENTS);
        let mut mgr = slots.lock().unwrap();
        for ce in &resp.entries[..cnt] {
            if ce.mac == [0u8; 6] || (ce.mac[0] & 0x01) != 0 {
                continue;
            }
            let programmed = ce.programmed != 0;
            mgr.mark_hw_readback(&ce.mac, ce.slot, programmed, ce.error, programmed && ce.error == 0);
        }
        return;
    }
    if is_live_zte_core() {
        if let Ok((0, stdout, _)) =
            crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-core", &["client-limits", "list"], 2500)
        {
            let mut mgr = slots.lock().unwrap();
            let _ = apply_client_limits_json_readback(&mut mgr, &stdout);
        }
    }
}

fn extract_json_f64_flex(json: &str, key: &str) -> Option<f64> {
    if let Some(s) = extract_json_string(json, key) {
        return s.trim().parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0);
    }
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(rel) = json[pos..].find(&needle) {
        let idx = pos + rel + needle.len();
        pos = idx;
        let rest = json[idx..].trim_start();
        let Some(after) = rest.strip_prefix(':') else {
            continue;
        };
        let val = after.trim_start();
        let end = val
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(val.len());
        if end > 0 {
            if let Ok(v) = val[..end].parse::<f64>() {
                if v.is_finite() && v >= 0.0 {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn write_hw_slot_entry_json(w: &mut JsonWriter, e: &zte_sqm_ctl::hw_slots::HwRateSlotEntry) {
    w.begin_obj();
    w.kv_str("mac", &format_mac_str(&e.mac));
    match e.slot {
        Some(s) => {
            w.kv_u64("slot", s as u64);
            w.kv_u64("slot_index", s as u64);
        }
        None => {
            w.kv_null("slot");
            w.kv_null("slot_index");
        }
    }
    w.kv_u64("up_kbps", e.up_kbps as u64);
    w.kv_u64("down_kbps", e.down_kbps as u64);
    w.kv_u64("upload_bit_s", kbps_to_bit_s(e.up_kbps));
    w.kv_u64("download_bit_s", kbps_to_bit_s(e.down_kbps));
    w.kv_u64("upload_bytes_per_sec", kbps_to_npu_bytes_per_sec(e.up_kbps));
    w.kv_u64("download_bytes_per_sec", kbps_to_npu_bytes_per_sec(e.down_kbps));
    w.kv_u64("burst_bytes", e.burst_bytes as u64);
    w.kv_bool("online", e.online);
    w.kv_bool("programmed", e.programmed);
    w.kv_i64("error", e.error as i64);
    w.kv_str("state", e.state().as_str());
    w.end_obj();
}

fn is_live_zte_core() -> bool {
    is_live_openwrt_sysroot(None) && Path::new("/usr/sbin/zte-core").exists()
}

/// Read authoritative `(head_valid, config_gen, phase_str)` from native OpenWrt UCI and `infra::tx`.
pub fn read_tx_health(sysroot: Option<&Path>) -> (bool, u64, String) {
    let cfg_dir = resolve_in_sysroot(sysroot, "/etc/config");
    let cfg_ok = if is_live_openwrt_sysroot(sysroot) {
        fs::read_dir(&cfg_dir).is_ok()
            && fs::metadata(cfg_dir.join("system")).is_ok()
            && fs::metadata(cfg_dir.join("network")).is_ok()
    } else if cfg_dir.exists() {
        fs::read_dir(&cfg_dir).is_ok()
    } else {
        true
    };
    if !cfg_ok {
        return (false, 0, "degraded".to_string());
    }
    let st = crate::infra::tx::tx_status(sysroot);
    if st.pending {
        (true, 0, "applied".to_string())
    } else if st.phase == "rollback_failed" {
        (false, 0, "degraded".to_string())
    } else {
        (true, 0, "idle".to_string())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_tx_state_event_full(
    sse: &Arc<SseBus>,
    tx_kind: &str,
    tx_id: &str,
    phase: &str,
    head_gen: u64,
    pending_gen: Option<u64>,
    deadline_remaining_s: u64,
    rollback_timeout_s: u64,
    drift_detected: bool,
    domains: &[String],
    redirect_url: Option<&str>,
    detail: Option<&str>,
    cap_rev: &str,
) {
    let is_pending =
        deadline_remaining_s > 0 || matches!(phase, "pending_confirm" | "applied" | "pending");
    let effective_domains: Vec<String> = if !domains.is_empty() {
        domains.to_vec()
    } else if is_pending {
        vec!["network_core".to_string()]
    } else {
        Vec::new()
    };
    let status_str = if is_pending { "pending" } else { phase };
    sse.publish_with_id("tx.state", |seq| {
        let mut w = JsonWriter::with_capacity(640);
        w.begin_obj();
        w.kv_u64("seq", seq);
        w.kv_u64("mono_ms", monotonic_ms());
        w.kv_u64("config_gen", head_gen);
        w.kv_str("capability_rev", cap_rev);
        w.kv_str("evidence_state", EvidenceLevel::Direct.as_str());
        w.kv_u64("ttl_ms", 5000);
        w.kv_str("tx_kind", tx_kind);
        w.kv_str("tx_id", tx_id);
        if !tx_id.is_empty() {
            w.kv_str("net_tx_id", tx_id);
        }
        w.kv_str("status", status_str);
        w.kv_str("phase", phase);
        w.kv_str("state", phase);
        w.kv_bool("pending", is_pending);
        w.kv_bool("confirmation_required", is_pending);
        w.kv_bool("confirm_required", is_pending);
        w.kv_u64("head_gen", head_gen);
        match pending_gen {
            Some(g) => w.kv_u64("pending_gen", g),
            None => w.kv_null("pending_gen"),
        }
        w.kv_u64("deadline_remaining_s", deadline_remaining_s);
        w.kv_u64("rollback_timeout_s", rollback_timeout_s);
        w.kv_bool("drift_detected", drift_detected);
        w.key_arr("domains");
        for d in &effective_domains {
            w.val_str(d);
        }
        w.end_arr();
        w.key_arr("affected_domains");
        for d in &effective_domains {
            w.val_str(d);
        }
        w.end_arr();
        match redirect_url {
            Some(u) => w.kv_str("redirect_url", u),
            None => w.kv_null("redirect_url"),
        }
        match detail {
            Some(d) => w.kv_str("detail", d),
            None => w.kv_null("detail"),
        }
        w.key_obj("tx");
        w.kv_str("id", tx_id);
        w.kv_str("tx_id", tx_id);
        w.kv_str("kind", tx_kind);
        w.kv_str("tx_kind", tx_kind);
        if let Some(first) = effective_domains.first() {
            w.kv_str("domain", first);
        } else {
            w.kv_null("domain");
        }
        w.key_arr("domains");
        for d in &effective_domains {
            w.val_str(d);
        }
        w.end_arr();
        w.kv_str("status", status_str);
        w.kv_str("phase", phase);
        w.kv_str("state", phase);
        w.kv_bool("pending", is_pending);
        w.kv_u64("deadline_remaining_s", deadline_remaining_s);
        w.kv_u64("remaining_secs", deadline_remaining_s);
        w.kv_u64("rollback_timeout_s", rollback_timeout_s);
        match redirect_url {
            Some(u) => w.kv_str("redirect_url", u),
            None => w.kv_null("redirect_url"),
        }
        match detail {
            Some(d) => w.kv_str("detail", d),
            None => w.kv_null("detail"),
        }
        w.end_obj();
        w.end_obj();
        w.into_string()
    });
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) fn publish_tx_state_event(
    sse: &Arc<SseBus>,
    tx_kind: &str,
    tx_id: &str,
    phase: &str,
    head_gen: u64,
    pending_gen: Option<u64>,
    deadline_remaining_s: u64,
    drift_detected: bool,
    cap_rev: &str,
) {
    publish_tx_state_event_full(
        sse,
        tx_kind,
        tx_id,
        phase,
        head_gen,
        pending_gen,
        deadline_remaining_s,
        crate::infra::tx::DEFAULT_TX_TIMEOUT_SECS,
        drift_detected,
        &[],
        None,
        None,
        cap_rev,
    );
}

// ---------------------------------------------------------------------------
// Unified Multi-Domain Transaction Endpoints (`/api/tx/*`, `/api/network/tx/*`)
// backed by `crate::infra::tx` (with transitional legacy `wan_mode` compat)
// ---------------------------------------------------------------------------

pub fn handle_tx_status(sysroot: Option<&Path>, request_id: &str) -> HttpResponse {
    let _ = request_id;
    let st = crate::infra::tx::tx_status(sysroot);
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    crate::infra::tx::write_tx_status_json(&mut w, &st);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn parse_tx_request(
    body: &str,
    request_id: &str,
) -> Result<(Option<String>, Option<String>), HttpResponse> {
    let tx_id = extract_json_string(body, "tx_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let kind = extract_json_string(body, "tx_kind")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(k) = kind.as_deref() {
        if !matches!(k, "net_tx" | "ferro_tx") {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "tx_kind must be 'net_tx' or 'ferro_tx'",
                request_id,
            ));
        }
    }
    Ok((tx_id, kind))
}

#[allow(clippy::too_many_arguments)]
fn tx_action_resp(
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    tx_kind: &str,
    tx_id: &str,
    phase: &str,
    flag: &str,
    domains: &[String],
    detail: Option<&str>,
) -> HttpResponse {
    publish_tx_state_event_full(
        sse,
        tx_kind,
        tx_id,
        phase,
        0,
        None,
        0,
        crate::infra::tx::DEFAULT_TX_TIMEOUT_SECS,
        false,
        domains,
        None,
        detail,
        &board.capability_rev_str(),
    );
    let is_rollback = phase == "rolled_back" || phase == "reload_failed";
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: !is_rollback,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: if is_rollback {
            EvidenceLevel::Correlated
        } else {
            EvidenceLevel::Direct
        },
        rollback_ready: false,
        stage: if is_rollback {
            ExecutionStage::Accepted
        } else {
            ExecutionStage::Observed
        },
        health: if phase == "reload_failed" {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        },
        evidence: if is_rollback {
            EvidenceLevel::Correlated
        } else {
            EvidenceLevel::Direct
        },
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 5000,
        summary: format!("native {tx_kind} '{tx_id}' {phase}"),
    };
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("tx_kind", tx_kind);
    w.kv_str("tx_id", tx_id);
    w.kv_str("net_tx_id", tx_id);
    w.kv_str("status", phase);
    w.kv_str("phase", phase);
    w.kv_str("state", phase);
    w.kv_bool("pending", false);
    w.kv_bool("confirmation_required", false);
    w.kv_bool("confirm_required", false);
    w.kv_bool(flag, true);
    w.kv_u64("head_generation", 0);
    w.kv_u64("generation", 0);
    w.key_arr("domains");
    for d in domains {
        w.val_str(d);
    }
    w.end_arr();
    match detail {
        Some(d) => w.kv_str("detail", d),
        None => w.kv_null("detail"),
    }
    w.key_obj("tx");
    w.kv_str("id", tx_id);
    w.kv_str("tx_id", tx_id);
    w.kv_str("kind", tx_kind);
    w.kv_str("tx_kind", tx_kind);
    if let Some(first) = domains.first() {
        w.kv_str("domain", first);
    } else {
        w.kv_null("domain");
    }
    w.key_arr("domains");
    for d in domains {
        w.val_str(d);
    }
    w.end_arr();
    w.kv_str("status", phase);
    w.kv_str("phase", phase);
    w.kv_str("state", phase);
    w.kv_bool("pending", false);
    w.kv_u64("deadline_remaining_s", 0);
    w.kv_u64("remaining_secs", 0);
    w.kv_u64("rollback_timeout_s", crate::infra::tx::DEFAULT_TX_TIMEOUT_SECS);
    match detail {
        Some(d) => w.kv_str("detail", d),
        None => w.kv_null("detail"),
    }
    w.end_obj();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_tx_confirm(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let (req_tx_id, req_tx_kind) = match parse_tx_request(
        std::str::from_utf8(&req.body).unwrap_or(""),
        request_id,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if crate::infra::tx::has_legacy_active_tx(sysroot) {
        let _guard = match crate::wan_mode::lock_network_write(sysroot) {
            Ok(g) => g,
            Err(e) => return HttpResponse::error_json(500, "IO_ERROR", &e, request_id),
        };
        return match crate::wan_mode::confirm_net_tx(sysroot, req_tx_id.as_deref()) {
            Ok(tx_id) => tx_action_resp(
                sse,
                board,
                "net_tx",
                &tx_id,
                "confirmed",
                "confirmed",
                &["network_core".to_string()],
                None,
            ),
            Err((status, code, msg)) => HttpResponse::error_json(status, code, &msg, request_id),
        };
    }

    match crate::infra::tx::confirm_tx(sysroot, req_tx_id.as_deref(), req_tx_kind.as_deref()) {
        Ok(res) => tx_action_resp(
            sse,
            board,
            &res.tx_kind,
            &res.tx_id,
            &res.phase,
            "confirmed",
            &res.domains,
            res.detail.as_deref(),
        ),
        Err(err) => err.to_http_response(request_id),
    }
}

pub fn handle_tx_rollback(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let (req_tx_id, req_tx_kind) = match parse_tx_request(
        std::str::from_utf8(&req.body).unwrap_or(""),
        request_id,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if crate::infra::tx::has_legacy_active_tx(sysroot) {
        let _guard = match crate::wan_mode::lock_network_write(sysroot) {
            Ok(g) => g,
            Err(e) => return HttpResponse::error_json(500, "IO_ERROR", &e, request_id),
        };
        return match crate::wan_mode::rollback_net_tx(
            sysroot,
            req_tx_id.as_deref(),
            is_live_openwrt_sysroot(sysroot),
        ) {
            Ok(tx_id) => tx_action_resp(
                sse,
                board,
                "net_tx",
                &tx_id,
                "rolled_back",
                "rolled_back",
                &["network_core".to_string()],
                None,
            ),
            Err((status, code, msg)) => HttpResponse::error_json(status, code, &msg, request_id),
        };
    }

    match crate::infra::tx::rollback_tx(sysroot, req_tx_id.as_deref(), req_tx_kind.as_deref()) {
        Ok(res) => tx_action_resp(
            sse,
            board,
            &res.tx_kind,
            &res.tx_id,
            &res.phase,
            "rolled_back",
            &res.domains,
            res.detail.as_deref(),
        ),
        Err(err) => err.to_http_response(request_id),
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
    refresh_hw_readback_live(slots);
    let mgr = slots.lock().unwrap();
    let c = mgr.counts();
    let entries = mgr.entries();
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
    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.kv_u64("used", c.used as u64);
    w.kv_u64("max", c.max as u64);
    w.kv_u64("remaining", c.remaining() as u64);
    w.kv_u64("online", c.online as u64);
    w.kv_u64("offline", c.offline as u64);
    w.kv_u64("programmed", c.programmed as u64);
    w.kv_u64("pending_hw", c.pending_hw as u64);
    w.kv_u64("failed_hw", c.failed_hw as u64);
    w.kv_str("overflow_policy", "reject_default");
    w.key_arr("slots");
    for e in &entries {
        write_hw_slot_entry_json(&mut w, e);
    }
    w.end_arr();
    w.key_arr("entries");
    for e in &entries {
        write_hw_slot_entry_json(&mut w, e);
    }
    w.end_arr();
    w.end_obj();
    HttpResponse::json(200, w.into_string())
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

    // Preserve sub-Mbps precision: support up_kbps/down_kbps, upload_bit_s/download_bit_s,
    // and fractional upload_mbps/download_mbps (never rounding <0.5 Mbps to 0!).
    let up_kbps = if let Some(k) = extract_json_u64(body_str, "up_kbps") {
        k.min(u32::MAX as u64) as u32
    } else if let Some(bps) = extract_json_u64(body_str, "upload_bit_s") {
        (bps.saturating_add(999) / 1000).min(u32::MAX as u64) as u32
    } else if let Some(mbps) = extract_json_f64_flex(body_str, "upload_mbps") {
        (mbps * 1000.0).round().clamp(0.0, u32::MAX as f64) as u32
    } else {
        0
    };
    let down_kbps = if let Some(k) = extract_json_u64(body_str, "down_kbps") {
        k.min(u32::MAX as u64) as u32
    } else if let Some(bps) = extract_json_u64(body_str, "download_bit_s") {
        (bps.saturating_add(999) / 1000).min(u32::MAX as u64) as u32
    } else if let Some(mbps) = extract_json_f64_flex(body_str, "download_mbps") {
        (mbps * 1000.0).round().clamp(0.0, u32::MAX as f64) as u32
    } else {
        0
    };
    let burst_bytes = extract_json_u64(body_str, "burst_bytes")
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let is_online = extract_json_bool(body_str, "online").unwrap_or(true);

    let mut mgr = slots.lock().unwrap();
    let prev_entry = mgr.get(&mac_bytes).cloned();
    let alloc_res = mgr.allocate_or_update(mac_bytes, up_kbps, down_kbps, burst_bytes, is_online);
    let rollback_slot = |slots: &Mutex<HwRateSlotManager>| {
        let mut g = slots.lock().unwrap();
        match &prev_entry {
            Some(prev) => {
                let _ = g.allocate_or_update(
                    mac_bytes,
                    prev.up_kbps,
                    prev.down_kbps,
                    prev.burst_bytes,
                    prev.online,
                );
                if let Some(slot) = prev.slot {
                    let _ = g.mark_hw_readback(
                        &mac_bytes,
                        slot,
                        prev.programmed,
                        prev.error,
                        prev.observed_metered,
                    );
                }
            }
            None => {
                let _ = g.release(&mac_bytes);
            }
        }
    };
    match alloc_res {
        Ok(outcome) => {
            drop(mgr);

            let mac_fmt = format_mac_str(&mac_bytes);
            let now_ms = monotonic_ms();
            let action = match outcome {
                SlotMutationOutcome::AllocatedNew { .. } => "allocated_new",
                SlotMutationOutcome::UpdatedExisting { .. } => "updated_existing",
            };

            let live_router = is_live_openwrt_sysroot(None);
            let live_zte_core = is_live_zte_core();

            // On live router hardware, invoke `/usr/sbin/zte-core client-limits` FIRST
            // using kernel UAPI bytes/sec (`kbps * 125`), and only persist to UCI after
            // hardware programming succeeds so failures never leave stale UCI state.
            let hw_apply = || {
                let up_bps = kbps_to_npu_bytes_per_sec(up_kbps);
                let dn_bps = kbps_to_npu_bytes_per_sec(down_kbps);
                let is_clear = up_bps == 0 && dn_bps == 0;
                let cmd_res = if is_clear {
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
                    Ok((0, stdout, stderr)) => {
                        if is_clear {
                            refresh_hw_readback_live(slots);
                            (true, "cleared via zte-core client-limits & persisted to UCI sqm-npu".to_string())
                        } else {
                            let explicit_err_str = extract_json_string(&stdout, "error")
                                .map(|s| !s.trim().is_empty())
                                .unwrap_or(false);
                            let explicit_err_num = extract_json_u64(&stdout, "error")
                                .map(|n| n != 0)
                                .unwrap_or(false)
                                || stdout.contains("\"error\":-")
                                || stdout.contains("\"error\": -");
                            let explicitly_failed =
                                extract_json_bool(&stdout, "programmed") == Some(false)
                                    || extract_json_bool(&stdout, "ok") == Some(false)
                                    || explicit_err_str
                                    || explicit_err_num;
                            if explicitly_failed {
                                let extra = if !stderr.trim().is_empty() {
                                    stderr.trim()
                                } else {
                                    stdout.trim()
                                };
                                let detail = if extra.is_empty() {
                                    "zte-core client-limits reported programming failure".to_string()
                                } else {
                                    format!("zte-core client-limits reported failure: {extra}")
                                };
                                (false, detail)
                            } else {
                                refresh_hw_readback_live(slots);
                                if let Some(s) = extract_json_u64(&stdout, "slot") {
                                    let mut g = slots.lock().unwrap();
                                    let _ = g.mark_hw_readback(
                                        &mac_bytes,
                                        s.min(u8::MAX as u64) as u8,
                                        true,
                                        0,
                                        true,
                                    );
                                }
                                (true, "programmed via zte-core client-limits & persisted to UCI sqm-npu".to_string())
                            }
                        }
                    }
                    Ok((code, _, err)) => (
                        false,
                        format!("zte-core client-limits exit={code} {}", err.trim()),
                    ),
                    Err(e) => (false, format!("zte-core client-limits failed: {e}")),
                }
            };
            let hw_rollback = || {
                if !live_zte_core {
                    return;
                }
                match &prev_entry {
                    Some(prev) if prev.up_kbps > 0 || prev.down_kbps > 0 => {
                        let up_s = kbps_to_npu_bytes_per_sec(prev.up_kbps).to_string();
                        let dn_s = kbps_to_npu_bytes_per_sec(prev.down_kbps).to_string();
                        if prev.burst_bytes > 0 {
                            let burst_s = prev.burst_bytes.to_string();
                            let _ = crate::live_hw::run_cmd_capture_timeout(
                                "/usr/sbin/zte-core",
                                &["client-limits", "set", &mac_fmt, &up_s, &dn_s, &burst_s],
                                3000,
                            );
                        } else {
                            let _ = crate::live_hw::run_cmd_capture_timeout(
                                "/usr/sbin/zte-core",
                                &["client-limits", "set", &mac_fmt, &up_s, &dn_s],
                                3000,
                            );
                        }
                    }
                    _ => {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/usr/sbin/zte-core",
                            &["client-limits", "clear", &mac_fmt],
                            3000,
                        );
                    }
                }
            };
            let (hw_applied, config_saved, hw_detail) = match apply_and_persist_traffic_limit(
                live_zte_core,
                live_router,
                hw_apply,
                hw_rollback,
                || persist_host_limit_live(&mac_bytes, up_kbps, down_kbps, burst_bytes),
            ) {
                Ok(res) => res,
                Err(e) => {
                    rollback_slot(slots);
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
            };
            if live_zte_core && !hw_applied {
                rollback_slot(slots);
            }

            let (counts, entry_slot, entry_programmed) = {
                let g = slots.lock().unwrap();
                let ent = g.get(&mac_bytes);
                (
                    g.counts(),
                    ent.and_then(|e| e.slot),
                    ent.map(|e| e.programmed).unwrap_or(false),
                )
            };

            // INV-06: hw_programmed=True ONLY when live kernel programming actually succeeded
            let receipt = Receipt5D {
                config_saved,
                runtime_applied: !live_router || hw_applied,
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
                health: if live_router && !hw_applied {
                    HealthStatus::Degraded
                } else {
                    HealthStatus::Healthy
                },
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
            w.kv_u64("up_kbps", up_kbps as u64);
            w.kv_u64("down_kbps", down_kbps as u64);
            w.kv_u64("upload_bit_s", kbps_to_bit_s(up_kbps));
            w.kv_u64("download_bit_s", kbps_to_bit_s(down_kbps));
            match entry_slot {
                Some(s) => {
                    w.kv_u64("slot", s as u64);
                    w.kv_u64("slot_index", s as u64);
                }
                None => {
                    w.kv_null("slot");
                    w.kv_null("slot_index");
                }
            }
            w.kv_bool("programmed", entry_programmed);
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
    if is_live_openwrt_sysroot(None) {
        let _ = persist_host_limit_live(&mac_bytes, 0, 0, 0);
    }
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
            let proto = sec.get("proto").unwrap_or("dhcp");
            // P0: exclude IPv6 companion interfaces (`wan6`, `*_6`, `dhcpv6`) and bridge (`wan_bridge`, `proto=none`)
            if name == "wan6"
                || name == "wan_bridge"
                || name.ends_with("_6")
                || (name.ends_with('6') && proto == "dhcpv6")
                || matches!(proto, "dhcpv6" | "none")
            {
                continue;
            }
            let ubus_st = ubus_map.get(name);
            let dev = sec.get("device").or_else(|| sec.get("ifname")).unwrap_or("pon");
            let (base_dev, vlan_id) = zte_sys::uapi_npu::wan_binding_device(dev)
                .unwrap_or((dev, 0));
            let pppoe_sid: u16 = if proto == "pppoe" {
                [
                    format!("/var/run/zwrt-pppoe/{name}.sid"),
                    format!("/run/pppoe/{name}.sid"),
                ]
                .iter()
                .find_map(|p| {
                    fs::read_to_string(resolve_in_sysroot(sysroot, p))
                        .ok()
                        .and_then(|s| {
                            let t = s.trim();
                            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                                u16::from_str_radix(hex, 16).ok()
                            } else {
                                t.parse::<u16>().ok()
                            }
                        })
                        .filter(|&v| v > 0 && v != 0xffff)
                })
                .or_else(|| {
                    fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/net/pppoe"))
                        .ok()
                        .and_then(|raw| {
                            raw.lines().skip(1).find_map(|line| {
                                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                                if toks.len() >= 3 && toks[2] == dev {
                                    u16::from_str_radix(toks[0], 16)
                                        .ok()
                                        .filter(|&v| v > 0 && v != 0xffff)
                                } else {
                                    None
                                }
                            })
                        })
                })
                .unwrap_or(0)
            } else {
                0
            };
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
            w.kv_u64("pppoe_session_id", pppoe_sid as u64);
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
            w.kv_str("netmask", sec.get("netmask").unwrap_or(""));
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
// FTTR Capability Truth, Sub-ONT Control & OMCI MIB Browser
// (`/api/wireless/fttr`, `/api/wireless/fttr/laser`,
//  `/api/wireless/fttr/onu`, `/api/wireless/fttr/mib`)
// backed by real `zte-npu-ctl::fttr` + `zte-fttrd` ubus live telemetry fusion
// ---------------------------------------------------------------------------

fn unescape_json_quoted(quoted: &str) -> Option<String> {
    let inner = quoted.strip_prefix('"')?.strip_suffix('"')?;
    let mut chars = inner.chars();
    let mut out = String::with_capacity(inner.len());
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(c) = char::from_u32(code) {
                            out.push(c);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                }
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn extract_top_json_string(obj: &str, key: &str) -> Option<String> {
    let raw = crate::infra::json::extract_json_value_raw(obj, key)?;
    unescape_json_quoted(raw)
}

fn extract_top_json_u64(obj: &str, key: &str) -> Option<u64> {
    let raw = crate::infra::json::extract_json_value_raw(obj, key)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

fn extract_top_json_u64_or_hex(obj: &str, key: &str) -> Option<u64> {
    if let Some(v) = extract_top_json_u64(obj, key) {
        return Some(v);
    }
    let s = extract_top_json_string(obj, key)?;
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        trimmed.parse::<u64>().ok()
    } else {
        None
    }
}

fn extract_top_json_bool(obj: &str, key: &str) -> Option<bool> {
    match crate::infra::json::extract_json_value_raw(obj, key)? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn extract_top_json_bool_flex(obj: &str, key: &str) -> Option<bool> {
    match crate::infra::json::extract_json_value_raw(obj, key)? {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn extract_top_json_f64(obj: &str, key: &str) -> Option<f64> {
    let raw = crate::infra::json::extract_json_value_raw(obj, key)?;
    if raw.is_empty()
        || raw.starts_with('"')
        || matches!(raw, "null" | "true" | "false")
        || raw.starts_with('{')
        || raw.starts_with('[')
    {
        return None;
    }
    raw.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn slice_balanced_val_at(s: &str, start: usize) -> Option<&str> {
    let bytes = s.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    match bytes[start] {
        b'"' => {
            let mut i = start + 1;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    return Some(&s[start..=i]);
                }
                i += 1;
            }
            None
        }
        b'{' | b'[' => {
            let close = if bytes[start] == b'{' { b'}' } else { b']' };
            let mut i = start;
            let mut d = 0usize;
            let mut in_str = false;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => d += 1,
                        b'}' | b']' => {
                            d = d.saturating_sub(1);
                            if d == 0 {
                                return (b == close).then_some(&s[start..=i]);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t')
            {
                i += 1;
            }
            (i > start).then_some(&s[start..i])
        }
    }
}

/// Extract all top-level `(key, raw_json_value)` pairs from a JSON `{ ... }` object slice.
fn iter_json_object_fields(obj: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let trimmed = obj.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return out;
    };
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            break;
        }
        let Some(key_quoted) = slice_balanced_val_at(inner, i) else {
            break;
        };
        i += key_quoted.len();
        let Some(key) = unescape_json_quoted(key_quoted) else {
            break;
        };
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(val) = slice_balanced_val_at(inner, i) else {
            break;
        };
        out.push((key, val));
        i += val.len();
    }
    out
}

/// Map an ITU-T G.988 OMCI Managed Entity class ID to a human-readable label.
fn omci_me_class_name(me_class: u64) -> &'static str {
    match me_class {
        2 => "ONU Data",
        5 => "Cardholder",
        6 => "Circuit Pack",
        7 => "Software Image",
        11 => "PPTP Ethernet UNI",
        24 => "Ethernet PMHD",
        45 => "MAC Bridge Service Profile",
        47 => "MAC Bridge Port Config",
        84 => "VLAN Tagging Filter",
        89 => "Ethernet PMHD 2",
        91 => "PPTP 802.11 UNI",
        92 => "802.11 站点管理 1",
        93 => "802.11 站点管理 2",
        94 => "802.11 通用配置",
        95 => "802.11 MAC/PHY 运维",
        131 => "OLT-G",
        134 => "IPv4 主机配置",
        171 => "Extended VLAN Tagging",
        247 => "ZTE 设备能力",
        253 => "UNI 扩展 / 环路检测",
        256 => "ONU-G",
        257 => "ONU2-G",
        262 => "T-CONT",
        263 => "ANI-G",
        264 => "UNI-G",
        266 => "GEM Interworking TP",
        268 => "GEM Port Network CTP",
        272 => "GAL Ethernet Profile",
        277 => "Priority Queue",
        278 => "流量调度器 (Traffic Scheduler)",
        280 => "Traffic Descriptor",
        281 => "Multicast GEM Interworking TP",
        296 => "Ethernet Frame Extended PM",
        309 => "Multicast Ops Profile",
        312 => "FEC PMHD",
        329 => "VEIP",
        332 => "增强安全控制 (OMCI Sec)",
        340 => "BBF TR-069 管理服务器",
        347 => "IPv6 主机配置",
        65307 => "ZTE 射频私有 ME",
        65314 => "ZTE Wi-Fi VAP 私有配置",
        65315 => "ZTE Wi-Fi VAP 私有策略",
        65320 => "ZTE PON/ANI 扩展 ME",
        65529 => "CTC 扩展能力 ME",
        65530 => "CTC LOID 认证 ME",
        65280..=65535 => "ZTE 私有 ME",
        _ => "OMCI ME",
    }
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
    let hw_ready = extract_top_json_bool_flex(trimmed, "hw_ready")?;
    let laser_on_opt = extract_top_json_bool_flex(trimmed, "laser_on");
    let laser_guard_bool = extract_top_json_bool_flex(trimmed, "laser_guard");
    let laser_guard_str = if laser_guard_bool.is_none() {
        extract_top_json_string(trimmed, "laser_guard")
    } else {
        None
    };
    let laser_forced_off = extract_top_json_bool_flex(trimmed, "laser_forced_off");
    let calibrated = extract_top_json_bool_flex(trimmed, "calibrated").unwrap_or(false);
    let rogue_alarm = extract_top_json_bool_flex(trimmed, "rogue_alarm").unwrap_or(false);
    let bip_errors = extract_top_json_u64(trimmed, "bip_errors").unwrap_or(0);
    let us_data_grant_bytes = extract_top_json_u64(trimmed, "us_data_grant_bytes");
    let us_data_grant_mbps = extract_top_json_f64(trimmed, "us_data_grant_mbps");
    let qw_period_s = extract_top_json_u64(trimmed, "qw_period_s");
    let olt_tx_dbm = extract_top_json_f64(trimmed, "olt_tx_dbm");
    let olt_bias_ma = extract_top_json_f64(trimmed, "olt_bias_ma");
    let olt_temp_c = extract_top_json_f64(trimmed, "olt_temp_c");
    let olt_vcc_v = extract_top_json_f64(trimmed, "olt_vcc_v");
    let top_olt_rx_supported = extract_top_json_bool_flex(trimmed, "olt_rx_supported");

    enum OmccVer {
        None,
        Num(u64),
        Str(String),
    }

    struct ParsedFttrAlarm {
        me_class: u64,
        me_inst: u64,
        bitmap_hex: String,
    }

    struct ParsedFttrUni {
        port: u64,
        me_inst: u64,
        link: bool,
        admin_locked: bool,
        speed_mbps: u64,
        max_speed_mbps: u64,
        duplex: String,
        speed_mode: String,
        vlan_id: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        rx_packets: u64,
        tx_packets: u64,
        crc_errors: u64,
        drop_events: u64,
    }

    struct ParsedFttrOnu {
        onu_id: u64,
        sn: String,
        alias: String,
        model: String,
        vendor_id: String,
        hw_ver: String,
        fw_ver_active: String,
        fw_ver_standby: String,
        fw_ver: String,
        omcc_ver: OmccVer,
        mib_me_count: u64,
        mib_vendor_me_count: u64,
        rate_limit_us_kbps: u64,
        rate_limit_ds_kbps: u64,
        online: bool,
        blocked: bool,
        state: String,
        distance_m: Option<f64>,
        olt_rx_dbm: Option<f64>,
        olt_rx_supported: bool,
        onu_rx_dbm: Option<f64>,
        onu_tx_dbm: Option<f64>,
        data_gem: u64,
        uptime_s: u64,
        first_vlan: Option<u64>,
        unis: Vec<ParsedFttrUni>,
        alarms: Vec<ParsedFttrAlarm>,
    }

    let mut onus: Vec<ParsedFttrOnu> = Vec::new();
    if let Some(arr_body) = crate::domains_net::find_json_array_body(trimmed, "onus") {
        for obj in crate::domains_net::split_json_array_objects(arr_body) {
            let onu_id = extract_top_json_u64(obj, "onu_id").unwrap_or(0);
            let sn = extract_top_json_string(obj, "sn").unwrap_or_default();
            let alias = extract_top_json_string(obj, "alias").unwrap_or_else(|| sn.clone());
            let model = extract_top_json_string(obj, "model").unwrap_or_default();
            let vendor_id = extract_top_json_string(obj, "vendor_id")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if sn.len() >= 4 {
                        sn[..4].to_string()
                    } else {
                        String::new()
                    }
                });
            let hw_ver = extract_top_json_string(obj, "hw_ver").unwrap_or_default();
            let fw_ver_active = extract_top_json_string(obj, "fw_ver_active").unwrap_or_default();
            let fw_ver_standby = extract_top_json_string(obj, "fw_ver_standby").unwrap_or_default();
            let fw_ver = extract_top_json_string(obj, "fw_ver")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| fw_ver_active.clone());
            let omcc_ver = if let Some(n) = extract_top_json_u64(obj, "omcc_ver") {
                OmccVer::Num(n)
            } else if let Some(s) = extract_top_json_string(obj, "omcc_ver") {
                OmccVer::Str(s)
            } else {
                OmccVer::None
            };
            let mib_me_count = extract_top_json_u64(obj, "mib_me_count").unwrap_or(0);
            let mib_vendor_me_count = extract_top_json_u64(obj, "mib_vendor_me_count").unwrap_or(0);
            let rate_limit_us_kbps = extract_top_json_u64(obj, "rate_limit_us_kbps").unwrap_or(0);
            let rate_limit_ds_kbps = extract_top_json_u64(obj, "rate_limit_ds_kbps").unwrap_or(0);
            let online = extract_top_json_bool_flex(obj, "online").unwrap_or(false);
            let blocked = extract_top_json_bool_flex(obj, "blocked").unwrap_or(false);
            let state = extract_top_json_string(obj, "state").unwrap_or_else(|| {
                if blocked {
                    "blocked".to_string()
                } else if online {
                    "online".to_string()
                } else {
                    "offline".to_string()
                }
            });
            let distance_m = extract_top_json_f64(obj, "distance_m");
            let raw_olt_rx_supported =
                extract_top_json_bool_flex(obj, "olt_rx_supported").or(top_olt_rx_supported);
            let raw_olt_rx = extract_top_json_f64(obj, "olt_rx_dbm");
            let (olt_rx_dbm, olt_rx_supported) = match (raw_olt_rx_supported, raw_olt_rx) {
                (Some(false), _) => (None, false),
                (_, Some(v)) if v <= -39.9 => (None, false),
                (Some(true), Some(v)) => (Some(v), true),
                (Some(true), None) => (None, true),
                (None, Some(v)) => (Some(v), true),
                (None, None) => (None, false),
            };
            let onu_rx_dbm = extract_top_json_f64(obj, "onu_rx_dbm");
            let onu_tx_dbm = extract_top_json_f64(obj, "onu_tx_dbm");
            let data_gem = extract_top_json_u64(obj, "data_gem").unwrap_or(0);
            let uptime_s = extract_top_json_u64(obj, "uptime_s").unwrap_or(0);

            let mut unis = Vec::new();
            if let Some(u_body) = crate::domains_net::find_json_array_body(obj, "unis") {
                for (idx, u) in crate::domains_net::split_json_array_objects(u_body)
                    .into_iter()
                    .enumerate()
                {
                    let port = extract_top_json_u64(u, "port").unwrap_or((idx + 1) as u64);
                    let me_inst = extract_top_json_u64_or_hex(u, "me_inst").unwrap_or(0);
                    let link = extract_top_json_bool_flex(u, "link")
                        .or_else(|| extract_top_json_bool_flex(u, "link_up"))
                        .unwrap_or(false);
                    let admin_locked =
                        extract_top_json_bool_flex(u, "admin_locked").unwrap_or(false);
                    let speed_mbps = extract_top_json_u64(u, "speed_mbps").unwrap_or(0);
                    let max_speed_mbps = extract_top_json_u64(u, "max_speed_mbps").unwrap_or(1000);
                    let duplex = extract_top_json_string(u, "duplex").unwrap_or_default();
                    let speed_mode = extract_top_json_string(u, "speed_mode").unwrap_or_default();
                    let vlan_id = extract_top_json_u64(u, "vlan_id").unwrap_or(0);
                    let rx_bytes = extract_top_json_u64(u, "rx_bytes").unwrap_or(0);
                    let tx_bytes = extract_top_json_u64(u, "tx_bytes").unwrap_or(0);
                    let rx_packets = extract_top_json_u64(u, "rx_packets").unwrap_or(0);
                    let tx_packets = extract_top_json_u64(u, "tx_packets").unwrap_or(0);
                    let crc_errors = extract_top_json_u64(u, "crc_errors").unwrap_or(0);
                    let drop_events = extract_top_json_u64(u, "drop_events").unwrap_or(0);
                    unis.push(ParsedFttrUni {
                        port,
                        me_inst,
                        link,
                        admin_locked,
                        speed_mbps,
                        max_speed_mbps,
                        duplex,
                        speed_mode,
                        vlan_id,
                        rx_bytes,
                        tx_bytes,
                        rx_packets,
                        tx_packets,
                        crc_errors,
                        drop_events,
                    });
                }
            }
            let first_vlan = unis.iter().find_map(|u| (u.vlan_id > 0).then_some(u.vlan_id));

            let mut alarms = Vec::new();
            if let Some(a_body) = crate::domains_net::find_json_array_body(obj, "alarms") {
                for a in crate::domains_net::split_json_array_objects(a_body) {
                    let me_class = extract_top_json_u64_or_hex(a, "me_class").unwrap_or(0);
                    let me_inst = extract_top_json_u64_or_hex(a, "me_inst").unwrap_or(0);
                    let bitmap_hex = extract_top_json_string(a, "bitmap_hex").unwrap_or_default();
                    alarms.push(ParsedFttrAlarm {
                        me_class,
                        me_inst,
                        bitmap_hex,
                    });
                }
            }

            onus.push(ParsedFttrOnu {
                onu_id,
                sn,
                alias,
                model,
                vendor_id,
                hw_ver,
                fw_ver_active,
                fw_ver_standby,
                fw_ver,
                omcc_ver,
                mib_me_count,
                mib_vendor_me_count,
                rate_limit_us_kbps,
                rate_limit_ds_kbps,
                online,
                blocked,
                state,
                distance_m,
                olt_rx_dbm,
                olt_rx_supported,
                onu_rx_dbm,
                onu_tx_dbm,
                data_gem,
                uptime_s,
                first_vlan,
                unis,
                alarms,
            });
        }
    }

    let online_count = extract_top_json_u64(trimmed, "online_count")
        .unwrap_or_else(|| onus.iter().filter(|o| o.online && !o.blocked).count() as u64);
    let bridged_count = onus
        .iter()
        .filter(|o| {
            o.online && !o.blocked && (o.data_gem > 0 || !o.unis.is_empty() || o.state == "online")
        })
        .count() as u64;
    let first_olt_rx = onus
        .iter()
        .filter(|o| o.online && o.olt_rx_supported)
        .find_map(|o| o.olt_rx_dbm.filter(|&v| v < -0.5 && v > -39.9));
    let any_olt_rx_supported = if onus.is_empty() {
        top_olt_rx_supported.unwrap_or(false)
    } else {
        onus.iter().any(|o| o.olt_rx_supported)
    };
    let total_onu_alarms: u64 = onus.iter().map(|o| o.alarms.len() as u64).sum();

    let run_state = if hw_ready || laser_on_opt == Some(true) {
        "running"
    } else {
        "stopped"
    };
    let optical_health = if rogue_alarm {
        "严重告警"
    } else if laser_on_opt == Some(false) {
        "激光关闭"
    } else if laser_on_opt.is_none() {
        "状态未知"
    } else if calibrated && hw_ready {
        "正常"
    } else {
        "待检测"
    };

    let write_onu_entry = |w: &mut JsonWriter, o: &ParsedFttrOnu| {
        let vendor = if !o.vendor_id.is_empty() {
            o.vendor_id.as_str()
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
        w.kv_str("vendor_id", &o.vendor_id);
        w.kv_str("厂商识别码", vendor);
        w.kv_str("hw_ver", &o.hw_ver);
        w.kv_str("fw_ver_active", &o.fw_ver_active);
        w.kv_str("fw_ver_standby", &o.fw_ver_standby);
        w.kv_str("fw_ver", &o.fw_ver);
        match &o.omcc_ver {
            OmccVer::Num(n) => w.kv_u64("omcc_ver", *n),
            OmccVer::Str(s) => w.kv_str("omcc_ver", s),
            OmccVer::None => w.kv_null("omcc_ver"),
        }
        w.kv_u64("mib_me_count", o.mib_me_count);
        w.kv_u64("mib_vendor_me_count", o.mib_vendor_me_count);
        w.kv_u64("rate_limit_us_kbps", o.rate_limit_us_kbps);
        w.kv_u64("rate_limit_ds_kbps", o.rate_limit_ds_kbps);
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
        w.kv_bool("olt_rx_supported", o.olt_rx_supported);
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
        w.kv_u64("已桥接网口数", o.unis.len() as u64);
        if let Some(vid) = o.first_vlan {
            w.kv_u64("隔离VLAN", vid);
        }
        w.kv_u64("uptime_s", o.uptime_s);
        w.key_arr("alarms");
        for a in &o.alarms {
            w.begin_obj();
            w.kv_u64("me_class", a.me_class);
            w.kv_u64("me_inst", a.me_inst);
            w.kv_str("bitmap_hex", &a.bitmap_hex);
            w.end_obj();
        }
        w.end_arr();
        w.key_arr("unis");
        for u in &o.unis {
            w.begin_obj();
            w.kv_u64("port", u.port);
            w.kv_u64("me_inst", u.me_inst);
            w.kv_bool("link", u.link);
            w.kv_bool("admin_locked", u.admin_locked);
            w.kv_u64("speed_mbps", u.speed_mbps);
            w.kv_u64("max_speed_mbps", u.max_speed_mbps);
            w.kv_str("duplex", &u.duplex);
            w.kv_str("speed_mode", &u.speed_mode);
            w.kv_u64("vlan_id", u.vlan_id);
            w.kv_u64("rx_bytes", u.rx_bytes);
            w.kv_u64("tx_bytes", u.tx_bytes);
            w.kv_u64("rx_packets", u.rx_packets);
            w.kv_u64("tx_packets", u.tx_packets);
            w.kv_u64("crc_errors", u.crc_errors);
            w.kv_u64("drop_events", u.drop_events);
            w.end_obj();
        }
        w.end_arr();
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
    match laser_on_opt {
        Some(v) => w.kv_bool("下行激光已开启", v),
        None => w.kv_null("下行激光已开启"),
    }
    w.kv_str(
        "激光状态",
        match laser_on_opt {
            Some(true) => "on",
            Some(false) => "off",
            None => "unknown",
        },
    );
    w.kv_bool("激光状态已知", laser_on_opt.is_some());
    w.kv_str("业务模式", "FTTR 自动桥接");
    w.kv_bool("客户端横向隔离", false);
    w.kv_u64("已登记从光猫总数", onus.len() as u64);
    w.kv_u64("在线从光猫数", online_count);
    w.kv_u64("已完成桥接下发数", bridged_count);
    w.kv_u64(
        "当前活跃告警数",
        (if rogue_alarm { 1 } else { 0 }) + total_onu_alarms,
    );
    // Direct zte-fttrd English telemetry fields
    w.kv_bool("hw_ready", hw_ready);
    match laser_on_opt {
        Some(v) => w.kv_bool("laser_on", v),
        None => w.kv_null("laser_on"),
    }
    if let Some(v) = laser_guard_bool {
        w.kv_bool("laser_guard", v);
    } else if let Some(ref s) = laser_guard_str {
        w.kv_str("laser_guard", s);
    }
    if let Some(v) = laser_forced_off {
        w.kv_bool("laser_forced_off", v);
    }
    w.kv_bool("calibrated", calibrated);
    match olt_tx_dbm {
        Some(v) => w.kv_f64("olt_tx_dbm", v, 2),
        None => w.kv_null("olt_tx_dbm"),
    }
    w.kv_bool("olt_rx_supported", any_olt_rx_supported);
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
    if let Some(v) = us_data_grant_bytes {
        w.kv_u64("us_data_grant_bytes", v);
    }
    if let Some(v) = us_data_grant_mbps {
        w.kv_f64("us_data_grant_mbps", v, 1);
    }
    if let Some(v) = qw_period_s {
        w.kv_u64("qw_period_s", v);
    }
    w.kv_u64("online_count", online_count);

    // Optical module sub-object expected by fttr.js
    w.key_obj("光模块");
    w.kv_str("光模块型号", "UX3326S");
    w.kv_bool("硬件就绪", hw_ready);
    match laser_on_opt {
        Some(v) => w.kv_bool("激光已开启", v),
        None => w.kv_null("激光已开启"),
    }
    w.kv_bool("标定已加载", calibrated);
    w.kv_bool("初始化校验通过", hw_ready);
    match olt_tx_dbm {
        Some(v) => w.kv_f64("发射光功率dBm", v, 2),
        None => w.kv_null("发射光功率dBm"),
    }
    match first_olt_rx {
        Some(v) => {
            w.kv_f64("接收光功率dBm", v, 2);
            w.kv_bool("接收光功率已采样", true);
        }
        None => {
            w.kv_null("接收光功率dBm");
            w.kv_bool("接收光功率已采样", false);
        }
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
    if ownership.active_owner == Some(OltControllerStack::ZwrtOlt) {
        return None;
    }
    if let Some(root) = sysroot {
        let raw = fs::read_to_string(root.join("tmp/zte_fttr_status.json")).ok()?;
        return build_zte_fttrd_olt_live_json(&raw);
    }
    let fttrd_likely = ownership.active_owner == Some(OltControllerStack::ZteFttrd)
        || ownership
            .enabled_in_uci
            .contains(&OltControllerStack::ZteFttrd)
        || Path::new("/usr/sbin/zte-fttrd").exists();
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
    let laser_on = olt_json.as_deref().and_then(|j| {
        extract_json_bool(j, "laser_on")
            .or_else(|| extract_json_bool(j, "下行激光已开启"))
            .or_else(|| extract_json_bool(j, "tx_laser"))
    });
    let running_from_olt = olt_json
        .as_deref()
        .and_then(|j| extract_json_string(j, "运行状态"))
        .is_some_and(|s| s == "running");
    let configured_enabled = !ownership.enabled_in_uci.is_empty();
    let service_running = ownership.holder_alive || running_from_olt;
    let enabled = configured_enabled || service_running || laser_on == Some(true);
    let state = if ownership.has_conflict {
        "conflict"
    } else if service_running && laser_on == Some(true) {
        "running_laser_on"
    } else if service_running && laser_on == Some(false) {
        "running_laser_off"
    } else if service_running {
        "running_laser_unknown"
    } else if configured_enabled {
        "configured_stopped"
    } else if laser_on == Some(true) {
        "laser_only"
    } else {
        "stopped"
    };
    let olt_controller = olt_json
        .as_deref()
        .and_then(|j| extract_json_string(j, "controller"));
    let supports_laser_only_off = match ownership.active_owner {
        Some(OltControllerStack::ZteFttrd) => true,
        Some(_) => false,
        None => match olt_controller.as_deref() {
            Some("zte-fttrd") => true,
            Some(_) => false,
            None => {
                if ownership.enabled_in_uci.contains(&OltControllerStack::ZteFttrd) {
                    true
                } else if ownership
                    .enabled_in_uci
                    .iter()
                    .any(|s| *s != OltControllerStack::ZteFttrd)
                {
                    false
                } else {
                    !resolve_in_sysroot(sysroot, "/etc/init.d/zwrt-olt").exists()
                        || resolve_in_sysroot(sysroot, "/etc/init.d/zte-fttrd").exists()
                }
            }
        },
    };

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
        stage: if service_running && laser_on == Some(true) {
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
    w.kv_bool("configured_enabled", configured_enabled);
    w.kv_bool("service_running", service_running);
    w.kv_str("state", state);
    w.kv_bool("supports_laser_only_off", supports_laser_only_off);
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
        "start" | "stop" | "laser_on" | "laser_off" | "rescan" | "status" | "resolve_conflict"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be start, stop, laser_on, laser_off, rescan, status, or resolve_conflict",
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

    let live = is_live_openwrt_sysroot(sysroot);
    let mut executed = false;
    let mut exit_code: i32 = 0;
    let mut detail = format!("FTTR OLT action '{action}' validated");

    let mut resolution_json: Option<String> = None;
    let mut observed_laser: Option<bool> = None;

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
            && (!has_zwrt_olt
                || (ownership.active_owner != Some(OltControllerStack::ZwrtOlt)
                    && (ownership.active_owner == Some(OltControllerStack::ZteFttrd)
                        || ownership
                            .enabled_in_uci
                            .contains(&OltControllerStack::ZteFttrd)
                        || !ownership
                            .enabled_in_uci
                            .contains(&OltControllerStack::ZwrtOlt))));

        let res: Result<(i32, String), String> = if use_fttrd {
            // Helper for real `ubus call zte.fttr action '{"cmd":"..."}'` hot-control
            let ubus_fttr_cmd = |cmd: &str| -> Result<(i32, String), String> {
                let payload = format!(r#"{{"cmd":"{cmd}"}}"#);
                let (c, out, err) = crate::live_hw::run_cmd_capture_timeout(
                    "ubus",
                    &["call", "zte.fttr", "action", &payload],
                    5000,
                )?;
                if c != 0 {
                    let msg = if err.trim().is_empty() { out } else { err };
                    return Ok((c, msg));
                }
                if extract_json_bool(&out, "ok") == Some(false) {
                    let err_code = extract_json_u64(&out, "code").unwrap_or(1) as i32;
                    return Ok((
                        if err_code == 0 { 1 } else { err_code },
                        format!("zte.fttr action '{cmd}' rejected: {}", out.trim()),
                    ));
                }
                Ok((0, out))
            };
            // Persist `zte_fttr` enabled flag reliably across named `global` and anonymous `@fttr[i]` sections.
            let set_zte_fttr_enabled = |want_enabled: bool| -> Result<(), String> {
                let val = if want_enabled { "1" } else { "0" };
                let has_global = crate::live_hw::run_cmd_capture_timeout(
                    uci,
                    &["-q", "get", "zte_fttr.global"],
                    3000,
                )
                .map(|(c, _, _)| c == 0)
                .unwrap_or(false);
                if want_enabled {
                    if !has_global {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            uci,
                            &["set", "zte_fttr.global=fttr"],
                            3000,
                        );
                    }
                    let (sc, sout, serr) = crate::live_hw::run_cmd_capture_timeout(
                        uci,
                        &["set", "zte_fttr.global.enabled=1"],
                        3000,
                    )?;
                    if sc != 0 {
                        let msg = if serr.trim().is_empty() { sout } else { serr };
                        return Err(format!(
                            "uci set zte_fttr.global.enabled=1 failed (exit={sc}): {}",
                            msg.trim()
                        ));
                    }
                    for idx in 0..8 {
                        let sec_ref = format!("zte_fttr.@fttr[{idx}]");
                        let exists = crate::live_hw::run_cmd_capture_timeout(
                            uci,
                            &["-q", "get", &sec_ref],
                            3000,
                        )
                        .map(|(c, _, _)| c == 0)
                        .unwrap_or(false);
                        if !exists {
                            break;
                        }
                        let opt_ref = format!("zte_fttr.@fttr[{idx}].enabled=1");
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            uci,
                            &["set", &opt_ref],
                            3000,
                        );
                    }
                } else {
                    let mut wrote_any = false;
                    if has_global {
                        let (sc, sout, serr) = crate::live_hw::run_cmd_capture_timeout(
                            uci,
                            &["set", &format!("zte_fttr.global.enabled={val}")],
                            3000,
                        )?;
                        if sc != 0 {
                            let msg = if serr.trim().is_empty() { sout } else { serr };
                            return Err(format!(
                                "uci set zte_fttr.global.enabled={val} failed (exit={sc}): {}",
                                msg.trim()
                            ));
                        }
                        wrote_any = true;
                    }
                    for idx in 0..8 {
                        let sec_ref = format!("zte_fttr.@fttr[{idx}]");
                        let exists = crate::live_hw::run_cmd_capture_timeout(
                            uci,
                            &["-q", "get", &sec_ref],
                            3000,
                        )
                        .map(|(c, _, _)| c == 0)
                        .unwrap_or(false);
                        if !exists {
                            break;
                        }
                        let opt_ref = format!("zte_fttr.@fttr[{idx}].enabled={val}");
                        let (sc, sout, serr) = crate::live_hw::run_cmd_capture_timeout(
                            uci,
                            &["set", &opt_ref],
                            3000,
                        )?;
                        if sc != 0 {
                            let msg = if serr.trim().is_empty() { sout } else { serr };
                            return Err(format!(
                                "uci set {opt_ref} failed (exit={sc}): {}",
                                msg.trim()
                            ));
                        }
                        wrote_any = true;
                    }
                    if !wrote_any {
                        let _ = disable_uci_stack_with_root(sysroot, OltControllerStack::ZteFttrd);
                        return Ok(());
                    }
                }
                let (cc, cout, cerr) =
                    crate::live_hw::run_cmd_capture_timeout(uci, &["commit", "zte_fttr"], 3000)?;
                if cc != 0 {
                    let msg = if cerr.trim().is_empty() { cout } else { cerr };
                    return Err(format!(
                        "uci commit zte_fttr failed (exit={cc}): {}",
                        msg.trim()
                    ));
                }
                if !want_enabled {
                    let _ = disable_uci_stack_with_root(sysroot, OltControllerStack::ZteFttrd);
                }
                Ok(())
            };
            // Best-effort scoped notification so zmeshd refreshes fttr0 without
            // triggering unrelated UCI package reloads.
            let notify_fttr_config_change = || {
                let _ = crate::live_hw::run_cmd_capture_timeout(
                    "ubus",
                    &[
                        "call",
                        "service",
                        "event",
                        r#"{"type":"config.change","data":{"package":"zte_fttr"}}"#,
                    ],
                    3000,
                );
            };
            match action {
                "laser_on" => {
                    // Prefer hot-control via ubus (zero service restart); fall back to starting
                    // zte-fttrd only if ubus object zte.fttr is not registered yet.
                    match ubus_fttr_cmd("laser_on") {
                        Ok((0, out)) => Ok((0, out)),
                        Ok((c, msg))
                            if c == 4 || msg.contains("Not found") || msg.contains("not found") =>
                        {
                            match set_zte_fttr_enabled(true) {
                                Err(e) => Err(e),
                                Ok(()) => {
                                    let _ = crate::live_hw::run_cmd_capture_timeout(
                                        "/etc/init.d/zte-fttrd",
                                        &["enable"],
                                        5000,
                                    );
                                    let res = crate::live_hw::run_cmd_capture_timeout(
                                        "/etc/init.d/zte-fttrd",
                                        &["restart"],
                                        10_000,
                                    )
                                    .map(|(rc, out, err)| {
                                        (rc, if err.trim().is_empty() { out } else { err })
                                    });
                                    notify_fttr_config_change();
                                    res
                                }
                            }
                        }
                        other => other,
                    }
                }
                "laser_off" => {
                    // Hot-control: disable laser via ubus WITHOUT writing enabled=0 or stopping
                    // zte-fttrd, preserving daemon monitoring & optical telemetry!
                    match ubus_fttr_cmd("laser_off") {
                        Ok((0, out)) => Ok((0, out)),
                        Ok((c, msg))
                            if c == 4 || msg.contains("Not found") || msg.contains("not found") =>
                        {
                            if Path::new("/usr/sbin/zwrt-olt").exists() {
                                crate::live_hw::run_cmd_capture_timeout(
                                    "/usr/sbin/zwrt-olt",
                                    &["laser-off"],
                                    3000,
                                )
                                .map(|(rc, out, err)| {
                                    (rc, if err.trim().is_empty() { out } else { err })
                                })
                            } else {
                                Err(format!(
                                    "zte.fttr ubus service unavailable for laser_off: {}",
                                    msg.trim()
                                ))
                            }
                        }
                        other => other,
                    }
                }
                "rescan" => ubus_fttr_cmd("rescan"),
                "start" => match set_zte_fttr_enabled(true) {
                    Err(e) => Err(e),
                    Ok(()) => {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zte-fttrd",
                            &["enable"],
                            5000,
                        );
                        let res = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zte-fttrd",
                            &["restart"],
                            10_000,
                        )
                        .map(|(c, out, err)| (c, if err.trim().is_empty() { out } else { err }));
                        notify_fttr_config_change();
                        res
                    }
                },
                "stop" => {
                    // Best-effort immediate laser shutoff before stopping the daemon.
                    let _ = ubus_fttr_cmd("laser_off");
                    match set_zte_fttr_enabled(false) {
                        Err(e) => Err(e),
                        Ok(()) => {
                            let res = crate::live_hw::run_cmd_capture_timeout(
                                "/etc/init.d/zte-fttrd",
                                &["stop"],
                                10_000,
                            )
                            .map(|(c, out, err)| {
                                (c, if err.trim().is_empty() { out } else { err })
                            });
                            let _ = crate::live_hw::run_cmd_capture_timeout(
                                "/etc/init.d/zte-fttrd",
                                &["disable"],
                                5000,
                            );
                            let _ = clear_stale_olt_owner_lock_with_root(
                                sysroot,
                                OltControllerStack::ZteFttrd,
                            );
                            notify_fttr_config_change();
                            res
                        }
                    }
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
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zwrt-olt",
                            &["enable"],
                            5000,
                        );
                        crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zwrt-olt",
                            &["restart"],
                            8000,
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
                    let _ = disable_uci_stack_with_root(sysroot, OltControllerStack::ZwrtOlt);
                    let mut code = 0;
                    let mut msg = String::new();
                    if has_zwrt_olt {
                        if let Ok((c, out, err)) = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zwrt-olt",
                            &["stop"],
                            8000,
                        ) {
                            code = c;
                            msg = if err.trim().is_empty() { out } else { err };
                        }
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zwrt-olt",
                            &["disable"],
                            5000,
                        );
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
                    let _ =
                        clear_stale_olt_owner_lock_with_root(sysroot, OltControllerStack::ZwrtOlt);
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
                            8000,
                        );
                    }
                    let _ =
                        clear_stale_olt_owner_lock_with_root(sysroot, OltControllerStack::ZwrtOlt);
                    Ok((code, msg))
                }
                "rescan" => {
                    if Path::new("/usr/sbin/zwrt-olt").exists() {
                        crate::live_hw::run_cmd_capture_timeout(
                            "/usr/sbin/zwrt-olt",
                            &["discover"],
                            5000,
                        )
                        .map(|(c, out, err)| (c, if err.trim().is_empty() { out } else { err }))
                    } else {
                        Err("/usr/sbin/zwrt-olt not installed".to_string())
                    }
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
                if c != 0 {
                    return HttpResponse::error_json(502, "FTTR_ACTION_FAILED", &detail, request_id);
                }
            }
            Err(e) => {
                return HttpResponse::error_json(502, "FTTR_ACTION_FAILED", &e, request_id);
            }
        }
        // Refresh ownership snapshot after live mutations so the response reflects real
        // post-action UCI config, daemon PID liveness, and OLT lock release.
        let target_stack = if use_fttrd {
            OltControllerStack::ZteFttrd
        } else {
            OltControllerStack::ZwrtOlt
        };
        ownership = inspect_olt_ownership_with_root(sysroot);
        if action == "stop" {
            for _ in 0..10 {
                if !ownership.holder_alive || ownership.active_owner != Some(target_stack) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
                ownership = inspect_olt_ownership_with_root(sysroot);
            }
            let _ = clear_stale_olt_owner_lock_with_root(sysroot, target_stack);
            ownership = inspect_olt_ownership_with_root(sysroot);
            if ownership.holder_alive && ownership.active_owner == Some(target_stack) {
                return HttpResponse::error_json(
                    502,
                    "FTTR_ACTION_FAILED",
                    &format!(
                        "FTTR OLT stop completed but {} (pid={:?}) is still alive",
                        target_stack.as_str(),
                        ownership.holder_pid
                    ),
                    request_id,
                );
            }
        } else if matches!(action, "start" | "laser_on") && !ownership.holder_alive {
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(100));
                ownership = inspect_olt_ownership_with_root(sysroot);
                if ownership.holder_alive {
                    break;
                }
            }
        }
        let post_olt_json = fetch_zte_fttrd_live_json(sysroot, &ownership)
            .or_else(|| crate::live_hw::fetch_fttr_olt_json(sysroot));
        observed_laser = post_olt_json.as_deref().and_then(|j| {
            extract_json_bool(j, "laser_on")
                .or_else(|| extract_json_bool(j, "下行激光已开启"))
                .or_else(|| extract_json_bool(j, "tx_laser"))
        });
    }

    let configured_enabled = !ownership.enabled_in_uci.is_empty();
    let service_running = ownership.holder_alive;
    let start_not_alive = live && matches!(action, "start" | "laser_on") && !service_running;
    let action_ok = exit_code == 0 && !start_not_alive;
    if start_not_alive {
        detail = format!(
            "FTTR OLT action '{action}' command exited 0, but controller daemon is not running"
        );
    }
    let hw_confirmed = live
        && executed
        && action_ok
        && match action {
            "start" | "laser_on" => service_running && observed_laser == Some(true),
            "stop" => !service_running && observed_laser != Some(true),
            "laser_off" => observed_laser == Some(false),
            _ => false,
        };

    let now_ms = monotonic_ms();
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: !live || (executed && action_ok) || action == "status",
        hw_programmed: if hw_confirmed {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: if executed && hw_confirmed {
            ExecutionStage::Proven
        } else if executed {
            ExecutionStage::Observed
        } else {
            ExecutionStage::Accepted
        },
        health: if action_ok {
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

    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("ok", action_ok);
    w.kv_str("action", action);
    if action == "resolve_conflict" {
        w.kv_bool("resolved", !ownership.has_conflict);
        if let Some(ref rj) = resolution_json {
            w.kv_raw("resolution", rj);
        }
    }
    if matches!(action, "start" | "laser_on" | "stop" | "laser_off") {
        let effective_enabled = match action {
            "start" => {
                if live {
                    configured_enabled || service_running
                } else {
                    true
                }
            }
            "stop" => {
                if live {
                    configured_enabled || service_running
                } else {
                    false
                }
            }
            "laser_on" => {
                if live {
                    configured_enabled || service_running || observed_laser == Some(true)
                } else {
                    true
                }
            }
            "laser_off" => configured_enabled || service_running,
            _ => configured_enabled || service_running,
        };
        let laser_after: Option<bool> = if !live {
            Some(matches!(action, "start" | "laser_on"))
        } else {
            match action {
                "start" | "laser_on" => {
                    if !service_running {
                        if observed_laser == Some(false) {
                            Some(false)
                        } else {
                            None
                        }
                    } else {
                        observed_laser
                    }
                }
                "stop" => {
                    if !service_running && observed_laser.is_none() {
                        Some(false)
                    } else {
                        observed_laser
                    }
                }
                "laser_off" => observed_laser,
                _ => observed_laser,
            }
        };
        w.kv_bool("enabled", effective_enabled);
        match laser_after {
            Some(v) => w.kv_bool("laser_on", v),
            None => w.kv_null("laser_on"),
        }
    }
    w.kv_bool("configured_enabled", configured_enabled);
    w.kv_bool("service_running", service_running);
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

/// Execute FTTR sub-ONT control actions (`POST /api/wireless/fttr/onu`) via `ubus call zte.fttr action`.
pub fn handle_fttr_onu_action(
    req: &HttpRequest,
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

    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "request body must be valid UTF-8 JSON",
            request_id,
        );
    };
    let body = body_str.trim();
    if !body.starts_with('{') || !body.ends_with('}') {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "request body must be a JSON object",
            request_id,
        );
    }

    let Some(onu_id) = extract_top_json_u64(body, "onu_id") else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "onu_id is required and must be an integer in 0..=63",
            request_id,
        );
    };
    if onu_id > 63 {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "onu_id must be in range 0..=63",
            request_id,
        );
    }

    let Some(action) = extract_top_json_string(body, "action") else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action is required and must be a string",
            request_id,
        );
    };
    let action_str = action.as_str();
    if !matches!(
        action_str,
        "omci_reboot"
            | "reboot_onu"
            | "mib_reset"
            | "mib_upload_ro"
            | "isolate_onu"
            | "unisolate_onu"
            | "uni_admin"
            | "uni_config"
            | "onu_rate_limit"
            | "refresh_alarms"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported FTTR ONU action",
            request_id,
        );
    }

    let requires_confirm = matches!(
        action_str,
        "omci_reboot" | "reboot_onu" | "mib_reset" | "isolate_onu"
    );
    if requires_confirm && extract_top_json_bool(body, "confirm") != Some(true) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("action '{action_str}' is disruptive and requires confirm: true"),
            request_id,
        );
    }

    let mut opt_port: Option<u64> = None;
    let mut opt_enable: Option<bool> = None;
    let mut opt_speed_mode: Option<String> = None;
    let mut opt_vlan_id: Option<u64> = None;
    let mut opt_rate_us_kbps: Option<u64> = None;
    let mut opt_rate_ds_kbps: Option<u64> = None;

    match action_str {
        "uni_admin" => {
            let Some(port) = extract_top_json_u64(body, "port") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "uni_admin requires integer port in 1..=8",
                    request_id,
                );
            };
            if !(1..=8).contains(&port) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "port must be in range 1..=8",
                    request_id,
                );
            }
            let Some(enable) = extract_top_json_bool(body, "enable") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "uni_admin requires boolean enable",
                    request_id,
                );
            };
            opt_port = Some(port);
            opt_enable = Some(enable);
        }
        "uni_config" => {
            let Some(port) = extract_top_json_u64(body, "port") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "uni_config requires integer port in 1..=8",
                    request_id,
                );
            };
            if !(1..=8).contains(&port) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "port must be in range 1..=8",
                    request_id,
                );
            }
            let raw_sm_opt = crate::infra::json::extract_json_value_raw(body, "speed_mode")
                .or_else(|| crate::infra::json::extract_json_value_raw(body, "speed_duplex"));
            if let Some(raw_sm) = raw_sm_opt {
                if raw_sm != "null" {
                    let Some(sm) = unescape_json_quoted(raw_sm) else {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "speed_mode must be a string",
                            request_id,
                        );
                    };
                    if !matches!(
                        sm.as_str(),
                        "auto" | "1000f" | "100f" | "100h" | "10f" | "10h"
                    ) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "speed_mode must be one of auto, 1000f, 100f, 100h, 10f, 10h",
                            request_id,
                        );
                    }
                    opt_speed_mode = Some(sm);
                }
            }
            if let Some(raw_vid) = crate::infra::json::extract_json_value_raw(body, "vlan_id") {
                if raw_vid != "null" {
                    let Some(vid) = extract_top_json_u64(body, "vlan_id") else {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "vlan_id must be an integer in 0..=4094",
                            request_id,
                        );
                    };
                    if vid > 4094 {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "vlan_id must be in range 0..=4094",
                            request_id,
                        );
                    }
                    opt_vlan_id = Some(vid);
                }
            }
            if opt_speed_mode.is_none() && opt_vlan_id.is_none() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "uni_config requires at least one of speed_mode or vlan_id",
                    request_id,
                );
            }
            opt_port = Some(port);
        }
        "onu_rate_limit" => {
            let Some(us) = extract_top_json_u64(body, "rate_us_kbps") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "onu_rate_limit requires integer rate_us_kbps in 0..=2500000",
                    request_id,
                );
            };
            let Some(ds) = extract_top_json_u64(body, "rate_ds_kbps") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "onu_rate_limit requires integer rate_ds_kbps in 0..=2500000",
                    request_id,
                );
            };
            if us > 2_500_000 || ds > 2_500_000 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "rate_us_kbps and rate_ds_kbps must be in range 0..=2500000",
                    request_id,
                );
            }
            opt_rate_us_kbps = Some(us);
            opt_rate_ds_kbps = Some(ds);
        }
        _ => {}
    }

    // Serialize ubus JSON payload strictly through JsonWriter (zero shell interpolation).
    let mut pw = JsonWriter::with_capacity(192);
    pw.begin_obj();
    pw.kv_str("cmd", action_str);
    pw.kv_u64("onu_id", onu_id);
    if let Some(p) = opt_port {
        pw.kv_u64("port", p);
    }
    if let Some(en) = opt_enable {
        pw.kv_bool("enable", en);
    }
    if let Some(ref sm) = opt_speed_mode {
        pw.kv_str("speed_mode", sm);
    }
    if let Some(vid) = opt_vlan_id {
        pw.kv_u64("vlan_id", vid);
    }
    if let Some(us) = opt_rate_us_kbps {
        pw.kv_u64("rate_us_kbps", us);
    }
    if let Some(ds) = opt_rate_ds_kbps {
        pw.kv_u64("rate_ds_kbps", ds);
    }
    pw.end_obj();
    let ubus_payload = pw.into_string();

    let live = is_live_openwrt_sysroot(sysroot);
    let ubus_result_json = if live {
        match crate::live_hw::run_cmd_capture_timeout(
            "ubus",
            &["call", "zte.fttr", "action", &ubus_payload],
            10_000,
        ) {
            Ok((code, stdout, stderr)) => {
                if code != 0 {
                    let msg = if stderr.trim().is_empty() {
                        stdout.trim()
                    } else {
                        stderr.trim()
                    };
                    return HttpResponse::error_json(
                        502,
                        "FTTR_ACTION_FAILED",
                        &format!(
                            "ubus call zte.fttr action '{action_str}' failed (exit={code}): {msg}"
                        ),
                        request_id,
                    );
                }
                let trimmed_out = stdout.trim();
                if trimmed_out.starts_with('{') && trimmed_out.ends_with('}') {
                    if extract_top_json_bool(trimmed_out, "ok") == Some(false) {
                        let err_msg = extract_top_json_string(trimmed_out, "error")
                            .unwrap_or_else(|| {
                                format!("zte.fttr action '{action_str}' rejected: {trimmed_out}")
                            });
                        return HttpResponse::error_json(
                            502,
                            "FTTR_ACTION_FAILED",
                            &err_msg,
                            request_id,
                        );
                    }
                    trimmed_out.to_string()
                } else {
                    let mut rw = JsonWriter::with_capacity(96);
                    rw.begin_obj();
                    rw.kv_bool("ok", true);
                    if !trimmed_out.is_empty() {
                        rw.kv_str("raw", trimmed_out);
                    }
                    rw.end_obj();
                    rw.into_string()
                }
            }
            Err(e) => {
                return HttpResponse::error_json(502, "FTTR_ACTION_FAILED", &e, request_id);
            }
        }
    } else {
        if let Some(root) = sysroot {
            let tmp_dir = root.join("tmp");
            let _ = fs::create_dir_all(&tmp_dir);
            let _ = write_file_atomic(
                &tmp_dir.join("zte_fttr_last_action.json"),
                &ubus_payload,
            );
            let mock_resp_path = tmp_dir.join("zte_fttr_action_resp.json");
            if let Ok(mock_raw) = fs::read_to_string(&mock_resp_path) {
                let m = mock_raw.trim();
                if m.starts_with('{') && m.ends_with('}') {
                    if extract_top_json_bool(m, "ok") == Some(false) {
                        let err_msg = extract_top_json_string(m, "error")
                            .unwrap_or_else(|| format!("zte.fttr action '{action_str}' rejected"));
                        return HttpResponse::error_json(
                            502,
                            "FTTR_ACTION_FAILED",
                            &err_msg,
                            request_id,
                        );
                    }
                    m.to_string()
                } else {
                    r#"{"ok":true,"code":0,"mock":true}"#.to_string()
                }
            } else {
                r#"{"ok":true,"code":0,"mock":true}"#.to_string()
            }
        } else {
            r#"{"ok":true,"code":0,"mock":true}"#.to_string()
        }
    };

    let read_only = matches!(action_str, "mib_upload_ro" | "refresh_alarms");
    let now_ms = monotonic_ms();
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: if read_only {
            HwProgrammed::NotApplicable
        } else if live {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: if live {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Accepted
        },
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.fttr_uni56,
        sampled_mono_ms: now_ms,
        ttl_ms: 2000,
        summary: format!("FTTR ONU #{onu_id} action '{action_str}' dispatched"),
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("ok", true);
    w.kv_u64("onu_id", onu_id);
    w.kv_str("action", action_str);
    w.kv_bool("executed", live);
    w.kv_raw("ubus_payload", &ubus_payload);
    w.kv_raw("ubus_result", &ubus_result_json);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Inspect cached or live OMCI MIB upload table for a FTTR sub-ONT (`GET /api/wireless/fttr/mib?onu_id=<N>`).
pub fn handle_fttr_mib_get(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let onu_id: u64 = match req.query_param("onu_id") {
        None => 0,
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "onu_id query param must be an integer in 0..=63",
                    request_id,
                );
            }
            match raw.parse::<u64>() {
                Ok(v) if v <= 63 => v,
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "onu_id query param must be in range 0..=63",
                        request_id,
                    );
                }
            }
        }
    };

    let live = is_live_openwrt_sysroot(sysroot);
    let mib_file_path = resolve_in_sysroot(sysroot, &format!("/tmp/fttr-mib-onu{onu_id}.json"));

    let mut raw_mib: Option<String> = None;
    let mut source = "none";

    if live {
        let mut arg_w = JsonWriter::with_capacity(32);
        arg_w.begin_obj();
        arg_w.kv_u64("onu_id", onu_id);
        arg_w.end_obj();
        let arg_json = arg_w.into_string();

        if let Ok((0, stdout, _)) = crate::live_hw::run_cmd_capture_timeout(
            "ubus",
            &["call", "zte.fttr", "mib_dump", &arg_json],
            5000,
        ) {
            let trimmed = stdout.trim();
            if trimmed.starts_with('{')
                && trimmed.ends_with('}')
                && extract_top_json_bool(trimmed, "ok") != Some(false)
                && (crate::domains_net::find_json_array_body(trimmed, "entries").is_some()
                    || crate::domains_net::find_json_array_body(trimmed, "mib").is_some())
            {
                raw_mib = Some(trimmed.to_string());
                source = "ubus";
            }
        }
    }

    if raw_mib.is_none() {
        if let Ok(file_raw) = fs::read_to_string(&mib_file_path) {
            let trimmed = file_raw.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                raw_mib = Some(trimmed.to_string());
                source = "file";
            }
        }
    }

    let sn = raw_mib
        .as_deref()
        .and_then(|r| extract_top_json_string(r, "sn"))
        .unwrap_or_default();
    let model = raw_mib
        .as_deref()
        .and_then(|r| extract_top_json_string(r, "model"))
        .unwrap_or_default();

    let mut total_entries: u64 = 0;
    let mut vendor_count: u64 = 0;
    let mut entries_w = JsonWriter::with_capacity(2048);
    entries_w.begin_arr();
    if let Some(ref raw) = raw_mib {
        let arr_body = crate::domains_net::find_json_array_body(raw, "entries")
            .or_else(|| crate::domains_net::find_json_array_body(raw, "mib"));
        if let Some(body) = arr_body {
            for entry_obj in crate::domains_net::split_json_array_objects(body) {
                let me_class = extract_top_json_u64_or_hex(entry_obj, "me_class")
                    .or_else(|| extract_top_json_u64_or_hex(entry_obj, "class"))
                    .unwrap_or(0);
                let me_inst = extract_top_json_u64_or_hex(entry_obj, "me_inst")
                    .or_else(|| extract_top_json_u64_or_hex(entry_obj, "inst"))
                    .unwrap_or(0);
                let me_name = omci_me_class_name(me_class);
                let vendor = me_class >= 65280;
                total_entries += 1;
                if vendor {
                    vendor_count += 1;
                }
                entries_w.begin_obj();
                entries_w.kv_u64("me_class", me_class);
                entries_w.kv_u64("me_inst", me_inst);
                entries_w.kv_str("me_name", me_name);
                entries_w.kv_bool("vendor", vendor);
                let mut has_instance_alias = false;
                for (k, v_raw) in iter_json_object_fields(entry_obj) {
                    if matches!(
                        k.as_str(),
                        "me_class" | "class" | "me_inst" | "inst" | "me_name" | "vendor"
                    ) {
                        continue;
                    }
                    if k == "instance" {
                        has_instance_alias = true;
                    }
                    entries_w.kv_raw(&k, v_raw);
                }
                if !has_instance_alias {
                    entries_w.kv_u64("instance", me_inst);
                }
                entries_w.end_obj();
            }
        }
    }
    entries_w.end_arr();
    let entries_json = entries_w.into_string();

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
        freshness: if raw_mib.is_some() {
            Freshness::Fresh
        } else {
            Freshness::Missing
        },
        support: board.fttr_uni56,
        sampled_mono_ms: now_ms,
        ttl_ms: 5000,
        summary: format!(
            "FTTR ONU #{onu_id} OMCI MIB ({total_entries} MEs, {vendor_count} vendor, source={source})"
        ),
    };

    let mut w = JsonWriter::with_capacity(entries_json.len() + 512);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_u64("onu_id", onu_id);
    w.kv_str("sn", &sn);
    w.kv_str("model", &model);
    w.kv_str("source", source);
    w.kv_u64("total_entries", total_entries);
    w.kv_u64("vendor_count", vendor_count);
    w.kv_raw("entries", &entries_json);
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
    let check_err = if want_check && is_live_openwrt_sysroot(sysroot) {
        run_live_ota_check().err()
    } else {
        None
    };
    handle_ota_status_with_check_error(sysroot, board, check_err.as_deref())
}

fn run_live_ota_cmd(args: &[&str], timeout_ms: u64) -> Result<(i32, String, String), String> {
    if Path::new("/usr/sbin/zte-ota").exists() {
        crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-ota", args, timeout_ms)
    } else if Path::new("/usr/sbin/zte-core").exists() {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push("zte-ota");
        full.extend_from_slice(args);
        crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-core", &full, timeout_ms)
    } else {
        Err("zte-ota binary not found on router".to_string())
    }
}

fn run_live_ota_check() -> Result<(), String> {
    match run_live_ota_cmd(&["check", "--force"], 45_000) {
        Ok((0, _, _)) => Ok(()),
        Ok((code, stdout, stderr)) => {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else if !stdout.trim().is_empty() {
                stdout.trim()
            } else {
                "OTA check failed"
            };
            Err(format!("zte-ota check exit={code}: {detail}"))
        }
        Err(e) => Err(format!("zte-ota check failed: {e}")),
    }
}

fn check_heyang_read_only_guard(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> Option<HttpResponse> {
    let blocked = crate::snapshot::probe_heyang_nand(sysroot).unwrap_or(board.nand_read_only_guard);
    if blocked {
        return Some(HttpResponse::error_json_reason(
            409,
            "HEYANG_FLASH_READ_ONLY",
            "Heyang HYF2GQ4UTACAE NAND is read-only protected by Patch 191",
            request_id,
            "heyang_nand_read_only",
        ));
    }
    None
}

pub fn handle_ota_status(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    handle_ota_status_with_check_error(sysroot, board, None)
}

fn handle_ota_status_with_check_error(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    check_err_override: Option<&str>,
) -> HttpResponse {
    let dev = detect_device(sysroot);
    let mut state = OtaState::load(sysroot);
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Status is strictly read-only: reconcile in memory without lockless `state.save()`
    // so read polls never overwrite live `zte-ota` writer state transitions.
    let _ = state.reconcile_liveness(sysroot, now_epoch);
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
        w.kv_opt_str(
            "check_error",
            check_err_override.or(cc.error.as_deref()),
        );
        w.kv_u64("download_size", cc.size);
        w.kv_opt_str("published_at", cc.published_at.as_deref());
        w.kv_bool("board_supported", cc.board_supported);
        w.kv_bool("compat_matched", cc.compat_matched);
        w.kv_bool("min_version_ok", cc.min_version_ok);
        w.kv_bool("enough_ram", cc.enough_ram);
        w.kv_str("ram_message", &cc.ram_message);
    } else {
        w.kv_bool("update_available", false);
        w.kv_null("latest_version");
        w.kv_u64("checked_at", 0);
        w.kv_null("release_notes");
        w.kv_opt_str("check_error", check_err_override);
        w.kv_u64("download_size", 0);
        w.kv_null("published_at");
        w.kv_bool("board_supported", true);
        w.kv_bool("compat_matched", true);
        w.kv_bool("min_version_ok", true);
        w.kv_bool("enough_ram", true);
        w.kv_str("ram_message", "");
    }
    w.kv_opt_str("state_version", state.version.as_deref());
    w.kv_u64("bytes_done", state.bytes_done);
    w.kv_u64("bytes_total", state.bytes_total);
    w.kv_u64("percent", state.percent as u64);
    w.kv_u64("speed_bps", state.speed_bps);
    match state.eta_sec {
        Some(sec) => w.kv_u64("eta_sec", sec),
        None => w.kv_null("eta_sec"),
    }
    w.kv_opt_str("active_source", state.active_source.as_deref());
    w.kv_bool("keep_config", state.keep_config);
    w.kv_bool("ready_to_flash", state.ready_to_flash);
    w.kv_bool("sysupgrade_tested", state.sysupgrade_tested);
    w.kv_opt_str("state_error", state.error.as_deref());
    w.kv_opt_str("state_message", state.message.as_deref());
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
    let action = extract_json_string(body_str, "action");
    match action.as_deref() {
        Some("check") => {
            let check_err = if is_live_openwrt_sysroot(sysroot) {
                run_live_ota_check().err()
            } else {
                None
            };
            return handle_ota_status_with_check_error(sysroot, board, check_err.as_deref());
        }
        Some("download") => {
            if let Some(resp) = check_heyang_read_only_guard(sysroot, board, request_id) {
                return resp;
            }
            let keep_config = extract_json_bool(body_str, "keep_config").unwrap_or(true);
            let source = extract_json_string(body_str, "source").and_then(|s| match s.as_str() {
                "auto" | "direct" | "proxy" | "custom" => Some(s),
                _ => None,
            });
            if is_live_openwrt_sysroot(sysroot) {
                let mut args: Vec<&str> = vec!["download", "--background"];
                args.push(if keep_config {
                    "--keep-config"
                } else {
                    "--no-keep-config"
                });
                if let Some(ref src) = source {
                    args.push("--source");
                    args.push(src.as_str());
                }
                match run_live_ota_cmd(&args, 15_000) {
                    Ok((code, stdout, stderr)) => {
                        let ok = code == 0 && !stdout.contains(r#""ok":false"#);
                        if !ok {
                            let err_msg = extract_json_string(&stdout, "error")
                                .or_else(|| {
                                    let s = stderr.trim();
                                    if s.is_empty() { None } else { Some(s.to_string()) }
                                })
                                .unwrap_or_else(|| format!("OTA download failed (exit {code})"));
                            return HttpResponse::error_json(
                                409,
                                "OTA_DOWNLOAD_FAILED",
                                &err_msg,
                                request_id,
                            );
                        }
                    }
                    Err(e) => {
                        return HttpResponse::error_json(500, "OTA_EXEC_FAILED", &e, request_id);
                    }
                }
            }
            let mut resp = handle_ota_status(sysroot, board);
            resp.status = 202;
            return resp;
        }
        Some("apply") => {
            if let Some(resp) = check_heyang_read_only_guard(sysroot, board, request_id) {
                return resp;
            }
            let keep_config = extract_json_bool(body_str, "keep_config").unwrap_or(true);
            if is_live_openwrt_sysroot(sysroot) {
                let flag = if keep_config {
                    "--keep-config"
                } else {
                    "--no-keep-config"
                };
                match run_live_ota_cmd(&["apply", flag], 30_000) {
                    Ok((code, stdout, stderr)) => {
                        let ok = code == 0 && !stdout.contains(r#""ok":false"#);
                        if !ok {
                            let err_msg = extract_json_string(&stdout, "error")
                                .or_else(|| {
                                    let s = stderr.trim();
                                    if s.is_empty() { None } else { Some(s.to_string()) }
                                })
                                .unwrap_or_else(|| format!("OTA apply failed (exit {code})"));
                            return HttpResponse::error_json(
                                409,
                                "OTA_APPLY_FAILED",
                                &err_msg,
                                request_id,
                            );
                        }
                        let trimmed = stdout.trim();
                        if trimmed.starts_with('{') && trimmed.ends_with('}') {
                            return HttpResponse::json(202, trimmed.to_string());
                        }
                    }
                    Err(e) => {
                        return HttpResponse::error_json(500, "OTA_EXEC_FAILED", &e, request_id);
                    }
                }
            }
            let mut w = JsonWriter::with_capacity(192);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("phase", "flashing");
            w.kv_bool("keep_config", keep_config);
            w.kv_str("message", "正在启动系统升级，请勿断电。");
            w.end_obj();
            return HttpResponse::json(202, w.into_string());
        }
        Some("cancel") => {
            if is_live_openwrt_sysroot(sysroot) {
                let _ = run_live_ota_cmd(&["cancel"], 6_000);
            }
            return handle_ota_status(sysroot, board);
        }
        _ => {}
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
    if let Some(resp) = check_heyang_read_only_guard(sysroot, board, request_id) {
        return resp;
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
        b"ferro-apid 4.2.0 (FerroOS deterministic control-plane API daemon)\n\
Usage:\n\
  ferro-apid [--socket <path>] [--listen-http <addr>] [--www-root <dir>]\n\
             [--sysroot <dir>] [--tx-state-dir <dir>]\n\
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
                    b"ferro-apid 4.2.0 (FerroOS deterministic control-plane API daemon)\n",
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
        std::thread::sleep(Duration::from_millis(25));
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

        let unsupported = BoardCapabilities::unknown_board();
        let req_on = make_req(
            "POST",
            "/api/wireless/fttr/laser",
            "",
            r#"{"action":"start","confirm":true}"#,
        );
        let r_unsup = handle_fttr_laser_req(&req_on, Some(&dir), &unsupported, "req-fttr-1");
        assert_eq!(r_unsup.status, 409);
        assert!(String::from_utf8_lossy(&r_unsup.body).contains("BOARD_CAPABILITY_UNSUPPORTED"));

        let s17 = BoardCapabilities::g100s_17n3();
        let n6 = BoardCapabilities::g100p_17n6();
        for board in [&n6, &s17] {
            for act in ["start", "stop", "laser_on", "laser_off"] {
                let req = make_req(
                    "POST",
                    "/api/wireless/fttr/laser",
                    "",
                    &format!(r#"{{"action":"{act}","confirm":true}}"#),
                );
                let resp = handle_fttr_laser_req(&req, Some(&dir), board, "req-fttr-2");
                assert_eq!(resp.status, 200, "board {} action {act} failed", board.board_id);
                let body = String::from_utf8_lossy(&resp.body);
                assert!(body.contains(&format!(r#""action":"{act}""#)));
                assert!(body.contains(r#""executed":false"#)); // sysroot test mode never runs live cmds
            }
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
    fn fttr_status_skips_zte_fttrd_and_reads_zwrt_olt_state_json_when_zwrt_olt_owns_lock() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_zwrt_olt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("var/lock")).unwrap();
        fs::create_dir_all(dir.join("var/run/zwrt-olt")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::write(dir.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(
            dir.join("var/lock/ferro-olt-owner.lock"),
            format!(
                "owner=zwrt-olt\npid={}\nperipheral=/dev/peripheral\nacquired_at=1735000000\n",
                std::process::id()
            ),
        )
        .unwrap();
        // Both zte-fttrd stub and zwrt-olt live state exist; active_owner=zwrt-olt MUST win.
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{"hw_ready":true,"laser_on":false,"online_count":9,"onus":[{"onu_id":9,"sn":"STALEFTTR99"}]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("var/run/zwrt-olt/state.json"),
            format!(
                r#"{{"running":true,"pid":{},"status":{{"运行状态":"running","下行激光已开启":true,"在线从光猫数":1}},"onus":{{"总数":1,"从光猫列表":[{{"编号":1,"序列号":"ZWRT0001"}}]}},"alarms":{{"总数":0}},"diag":{{"发射光功率dBm":3.4}},"policy":{{"mode":"bridge"}}}}"#,
                std::process::id()
            ),
        )
        .unwrap();

        let board = BoardCapabilities::detect(Some(&dir));
        let ownership = inspect_olt_ownership_with_root(Some(&dir));
        assert_eq!(ownership.active_owner, Some(OltControllerStack::ZwrtOlt));
        assert!(fetch_zte_fttrd_live_json(Some(&dir), &ownership).is_none());

        let resp = handle_fttr_status(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains(r#""enabled":true"#), "{body}");
        assert!(body.contains(r#""laser_on":true"#), "{body}");
        assert!(body.contains(r#""ZWRT0001""#), "{body}");
        assert!(body.contains(r#""diag":{"发射光功率dBm":3.4}"#), "{body}");
        assert!(!body.contains("STALEFTTR99"), "zte-fttrd must not preempt zwrt-olt: {body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fttr_status_and_laser_off_preserve_layered_config_service_laser_semantics() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_fttr_layers_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("var/lock")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::create_dir_all(dir.join("proc/1")).unwrap();
        fs::write(dir.join("proc/1/comm"), "procd\n").unwrap();
        fs::write(dir.join("proc/1/status"), "Name:\tprocd\nState:\tS (sleeping)\n").unwrap();

        let board = BoardCapabilities::g100p_17n6();

        // 1. Stopped state: UCI enabled=0 + stale dead lock -> enabled=false, configured_enabled=false, service_running=false
        fs::write(
            dir.join("etc/config/zte_fttr"),
            "config fttr 'global'\n\toption enabled '0'\n",
        )
        .unwrap();
        fs::write(
            dir.join("var/lock/ferro-olt-owner.lock"),
            "owner=zte-fttrd\npid=8070\nperipheral=/dev/peripheral\nacquired_at=1\n",
        )
        .unwrap();
        let st_stopped = handle_fttr_status(Some(&dir), &board);
        assert_eq!(st_stopped.status, 200);
        let b_stopped = String::from_utf8_lossy(&st_stopped.body);
        assert!(b_stopped.contains(r#""enabled":false"#), "{b_stopped}");
        assert!(b_stopped.contains(r#""configured_enabled":false"#), "{b_stopped}");
        assert!(b_stopped.contains(r#""service_running":false"#), "{b_stopped}");
        assert!(b_stopped.contains(r#""state":"stopped""#), "{b_stopped}");
        assert!(b_stopped.contains(r#""holder_alive":false"#), "{b_stopped}");
        assert!(b_stopped.contains(r#""enabled_in_uci":[]"#), "{b_stopped}");

        // 2. Service running with laser_off: UCI enabled=1 + live zte-fttrd + laser_on=false
        fs::write(
            dir.join("etc/config/zte_fttr"),
            "config fttr 'global'\n\toption enabled '1'\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("proc/8070")).unwrap();
        fs::write(dir.join("proc/8070/comm"), "zte-fttrd\n").unwrap();
        fs::write(dir.join("proc/8070/cmdline"), b"/usr/sbin/zte-fttrd\0").unwrap();
        fs::write(
            dir.join("proc/8070/status"),
            "Name:\tzte-fttrd\nState:\tS (sleeping)\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{"hw_ready":true,"laser_on":false,"calibrated":true,"olt_tx_dbm":-40.0,"online_count":0,"onus":[]}"#,
        )
        .unwrap();
        let st_loff = handle_fttr_status(Some(&dir), &board);
        assert_eq!(st_loff.status, 200);
        let b_loff = String::from_utf8_lossy(&st_loff.body);
        assert!(b_loff.contains(r#""enabled":true"#), "{b_loff}");
        assert!(b_loff.contains(r#""configured_enabled":true"#), "{b_loff}");
        assert!(b_loff.contains(r#""service_running":true"#), "{b_loff}");
        assert!(b_loff.contains(r#""laser_on":false"#), "{b_loff}");
        assert!(b_loff.contains(r#""state":"running_laser_off""#), "{b_loff}");

        // POST action=laser_off while service is running reports enabled=true + laser_on=false
        // consistently with GET /api/wireless/fttr (never falsely claims service disabled).
        let post_loff = handle_fttr_laser_req(
            &make_req(
                "POST",
                "/api/wireless/fttr/laser",
                "",
                r#"{"action":"laser_off","confirm":true}"#,
            ),
            Some(&dir),
            &board,
            "req-fttr-loff",
        );
        assert_eq!(post_loff.status, 200);
        let b_post_loff = String::from_utf8_lossy(&post_loff.body);
        assert!(b_post_loff.contains(r#""enabled":true"#), "{b_post_loff}");
        assert!(b_post_loff.contains(r#""laser_on":false"#), "{b_post_loff}");
        assert!(b_post_loff.contains(r#""configured_enabled":true"#), "{b_post_loff}");
        assert!(b_post_loff.contains(r#""service_running":true"#), "{b_post_loff}");

        // 3. Configured enabled in UCI but process stopped -> state="configured_stopped"
        let _ = fs::remove_dir_all(dir.join("proc/8070"));
        let _ = fs::remove_file(dir.join("tmp/zte_fttr_status.json"));
        let st_cfg_only = handle_fttr_status(Some(&dir), &board);
        assert_eq!(st_cfg_only.status, 200);
        let b_cfg_only = String::from_utf8_lossy(&st_cfg_only.body);
        assert!(b_cfg_only.contains(r#""enabled":true"#), "{b_cfg_only}");
        assert!(b_cfg_only.contains(r#""configured_enabled":true"#), "{b_cfg_only}");
        assert!(b_cfg_only.contains(r#""service_running":false"#), "{b_cfg_only}");
        assert!(b_cfg_only.contains(r#""state":"configured_stopped""#), "{b_cfg_only}");
        assert!(b_cfg_only.contains(r#""supports_laser_only_off":true"#), "{b_cfg_only}");

        // 4. Service running but ubus JSON omits laser_on -> running_laser_unknown (never fabricated false)
        fs::create_dir_all(dir.join("proc/8070")).unwrap();
        fs::write(dir.join("proc/8070/comm"), "zte-fttrd\n").unwrap();
        fs::write(dir.join("proc/8070/cmdline"), b"/usr/sbin/zte-fttrd\0").unwrap();
        fs::write(
            dir.join("proc/8070/status"),
            "Name:\tzte-fttrd\nState:\tS (sleeping)\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{"hw_ready":true,"calibrated":true,"online_count":0,"onus":[]}"#,
        )
        .unwrap();
        let st_unk = handle_fttr_status(Some(&dir), &board);
        assert_eq!(st_unk.status, 200);
        let b_unk = String::from_utf8_lossy(&st_unk.body);
        assert!(b_unk.contains(r#""state":"running_laser_unknown""#), "{b_unk}");
        assert!(b_unk.contains(r#""laser_on":null"#), "{b_unk}");
        assert!(b_unk.contains(r#""激光状态已知":false"#), "{b_unk}");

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

        fs::create_dir_all(dir.join("tmp/zte-ota")).unwrap();
        fs::write(dir.join("tmp/zte-ota/firmware.bin"), b"staged-fw-fixture").unwrap();
        let state_json = r#"{"phase":"ready","updated_at":1735000120,"version":"4.0.0-alpha2","bytes_done":40950426,"bytes_total":40950426,"percent":100,"speed_bps":8388608,"eta_sec":0,"active_source":"direct","keep_config":true,"ready_to_flash":true,"sysupgrade_tested":true,"message":"校验通过，准备刷写"}"#;
        fs::write(dir.join("var/run/zte-ota/state.json"), state_json).unwrap();
        let resp_st = handle_ota_status(Some(&dir), &board);
        let st_body = String::from_utf8_lossy(&resp_st.body);
        assert!(st_body.contains(r#""ready_to_flash":true"#), "{st_body}");
        assert!(st_body.contains(r#""percent":100"#), "{st_body}");
        assert!(st_body.contains(r#""bytes_done":40950426"#), "{st_body}");

        let req_dl = make_req("POST", "/api/system/ota/apply", "", r#"{"action":"download","keep_config":true}"#);
        assert_eq!(handle_ota_apply_guard(&req_dl, Some(&dir), &board, "req-ota-dl").status, 202);
        let req_ap = make_req("POST", "/api/system/ota/apply", "", r#"{"action":"apply","keep_config":true}"#);
        let resp_ap = handle_ota_apply_guard(&req_ap, Some(&dir), &board, "req-ota-ap");
        assert_eq!(resp_ap.status, 202);
        assert!(String::from_utf8_lossy(&resp_ap.body).contains(r#""phase":"flashing""#));

        // Heyang read-only NAND must block OTA download & apply
        let mut hy_board = BoardCapabilities::g100p_17n3_256m();
        hy_board.nand_read_only_guard = true;
        fs::create_dir_all(dir.join("sys/class/mtd/mtd0/device")).unwrap();
        fs::write(dir.join("sys/class/mtd/mtd0/device/id"), "01,25,01,25\n").unwrap();
        let resp_hy = handle_ota_apply_guard(&req_dl, Some(&dir), &hy_board, "req-ota-hy");
        assert_eq!(resp_hy.status, 409);
        assert!(String::from_utf8_lossy(&resp_hy.body).contains("HEYANG_FLASH_READ_ONLY"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fttr_status_preserves_real_model_vendor_oui_and_uni_max_speed_mbps() {
        let raw = r#"{"hw_ready":true,"laser_on":true,"calibrated":true,"us_data_grant_bytes":18000,"us_data_grant_mbps":1152.0,"qw_period_s":30,"online_count":1,"onus":[{"onu_id":1,"sn":"ZTEG12345678","alias":"客厅从光猫","model":"G1612-C","online":true,"blocked":false,"state":"online","distance_m":12.5,"olt_rx_dbm":-17.2,"onu_rx_dbm":-14.8,"onu_tx_dbm":2.1,"data_gem":256,"uptime_s":3600,"unis":[{"port":1,"link":true,"speed_mbps":1000,"max_speed_mbps":2500,"vlan_id":100},{"port":2,"link":false,"speed_mbps":0,"max_speed_mbps":1000}]}]}"#;
        let out = build_zte_fttrd_olt_live_json(raw).expect("fused olt_live json");
        assert!(out.contains(r#""model":"G1612-C""#), "{out}");
        assert!(out.contains(r#""厂商识别码":"ZTEG""#), "vendor OUI must not duplicate model: {out}");
        assert!(out.contains(r#""已桥接网口数":2"#), "{out}");
        assert!(out.contains(r#""隔离VLAN":100"#), "{out}");
        assert!(out.contains(r#""max_speed_mbps":2500"#), "{out}");
        assert!(out.contains(r#""max_speed_mbps":1000"#), "{out}");
        assert!(out.contains(r#""us_data_grant_bytes":18000"#), "{out}");
        assert!(out.contains(r#""us_data_grant_mbps":1152.0"#), "{out}");
        assert!(out.contains(r#""qw_period_s":30"#), "{out}");
    }

    #[test]
    fn v420_hw_rate_limits_uci_persistence_readback_entries_and_sub_mbps() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_v420_lim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let uci_path = dir.join("etc/config/sqm-npu");
        fs::create_dir_all(uci_path.parent().unwrap()).unwrap();
        fs::write(
            &uci_path,
            "config sqm 'main'\n\toption enabled '1'\n\toption profile 'smart'\n",
        )
        .unwrap();

        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        // Persist sub-Mbps limit (400 kbps up / 800 kbps down) atomically
        upsert_sqm_npu_host_limit_atomic(&uci_path, &mac, 400, 800, 0).unwrap();
        let written = fs::read_to_string(&uci_path).unwrap();
        assert!(written.contains("config sqm 'main'"), "{written}");
        assert!(written.contains("config host_limit 'hl_021122334455'"), "{written}");
        assert!(written.contains("option up_kbps '400'"), "{written}");
        assert!(written.contains("option down_kbps '800'"), "{written}");

        // Reload via init_hw_slot_manager(Some(&dir)) survives reboot
        let mut mgr = init_hw_slot_manager(Some(&dir));
        assert_eq!(mgr.entries().len(), 1);

        // Apply kernel JSON readback -> calls mark_hw_readback()
        let updated = apply_client_limits_json_readback(
            &mut mgr,
            r#"{"clients":[{"mac":"02:11:22:33:44:55","slot":3,"programmed":true,"error":0}]}"#,
        );
        assert_eq!(updated, 1);

        let slots = Mutex::new(mgr);
        let board = BoardCapabilities::g100s_17n3();
        let get_resp = handle_traffic_limits_get(&slots, &board);
        assert_eq!(get_resp.status, 200);
        let gb = String::from_utf8_lossy(&get_resp.body);
        assert!(gb.contains(r#""slots":["#), "{gb}");
        assert!(gb.contains(r#""entries":["#), "{gb}");
        assert!(gb.contains(r#""slot":3"#), "{gb}");
        assert!(gb.contains(r#""slot_index":3"#), "{gb}");
        assert!(gb.contains(r#""up_kbps":400"#), "{gb}");
        assert!(gb.contains(r#""down_kbps":800"#), "{gb}");
        assert!(gb.contains(r#""programmed":true"#), "{gb}");

        // SET with fractional sub-Mbps (0.4 Mbps = 400 kbps) must NOT round to 0!
        let set_req = make_req(
            "POST",
            "/api/traffic/limits",
            "",
            r#"{"mac":"02:aa:bb:cc:dd:ee","upload_mbps":0.4,"download_mbps":0.3}"#,
        );
        let set_resp = handle_traffic_limits_set(&set_req, &slots, &board, None, "lim-sub");
        assert_eq!(set_resp.status, 200, "{}", String::from_utf8_lossy(&set_resp.body));
        let sb = String::from_utf8_lossy(&set_resp.body);
        assert!(sb.contains(r#""up_kbps":400"#), "{sb}");
        assert!(sb.contains(r#""down_kbps":300"#), "{sb}");
        assert!(sb.contains(r#""upload_bit_s":400000"#), "{sb}");
        assert!(sb.contains(r#""download_bit_s":300000"#), "{sb}");

        // Deleting host_limit (0, 0) removes section while keeping `config sqm 'main'`
        upsert_sqm_npu_host_limit_atomic(&uci_path, &mac, 0, 0, 0).unwrap();
        let after_del = fs::read_to_string(&uci_path).unwrap();
        assert!(after_del.contains("config sqm 'main'"), "{after_del}");
        assert!(!after_del.contains("hl_021122334455"), "{after_del}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_multiwan_filters_wan6_wan_bridge_and_fttr_honest_laser() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_v420_mwan_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("var/run/zwrt-pppoe")).unwrap();
        fs::write(dir.join("var/run/zwrt-pppoe/wan.sid"), "0x1234\n").unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\toption netmask '255.255.255.255'\n\
             config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption device '@wan'\n\
             config interface 'wan_bridge'\n\toption proto 'none'\n\toption device 'br-wan'\n\
             config interface 'wan2'\n\toption proto 'dhcp'\n\toption device 'lan1'\n\
             config interface 'wan2_6'\n\toption proto 'dhcpv6'\n\toption device '@wan2'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_wan_multiwan(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains(r#""logical_wan_id":"wan""#), "{body}");
        assert!(body.contains(r#""logical_wan_id":"wan2""#), "{body}");
        assert!(body.contains(r#""pppoe_session_id":4660"#), "{body}");
        assert!(body.contains(r#""netmask":"255.255.255.255""#), "{body}");
        assert!(!body.contains(r#""logical_wan_id":"wan6""#), "wan6 must be filtered: {body}");
        assert!(!body.contains(r#""logical_wan_id":"wan_bridge""#), "wan_bridge must be filtered: {body}");
        assert!(!body.contains(r#""logical_wan_id":"wan2_6""#), "wan2_6 must be filtered: {body}");

        // FTTR honest laser_on: must NOT fabricate true when telemetry lacks laser_on, and rescan accepted on FTTR-capable board
        let fttr_board = BoardCapabilities::g100s_17n3();
        let fttr_st = handle_fttr_status(Some(&dir), &fttr_board);
        assert_eq!(fttr_st.status, 200);
        let fttr_b = String::from_utf8_lossy(&fttr_st.body);
        assert!(fttr_b.contains(r#""laser_on":null"#), "{fttr_b}");
        assert!(!fttr_b.contains(r#""laser_on":true"#), "{fttr_b}");
        let rescan_req = make_req("POST", "/api/fttr/laser", "", r#"{"action":"rescan"}"#);
        let rescan_resp = handle_fttr_laser_req(&rescan_req, Some(&dir), &fttr_board, "fttr-r");
        assert_eq!(rescan_resp.status, 200, "{}", String::from_utf8_lossy(&rescan_resp.body));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tx_endpoints_route_native_net_tx() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_tx_bind_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let net_path = dir.join("etc/config/network");
        fs::create_dir_all(net_path.parent().unwrap()).unwrap();
        let baseline = "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n";
        fs::write(&net_path, baseline).unwrap();
        let (sse, board) = (Arc::new(SseBus::new(4, 16)), BoardCapabilities::g100s_17n3());

        assert_eq!(read_tx_health(Some(&dir)), (true, 0, "idle".to_string()));
        let s0 = String::from_utf8_lossy(&handle_tx_status(Some(&dir), "s0").body).to_string();
        assert!(
            s0.contains(r#""tx_kind":"net_tx""#)
                && s0.contains(r#""status":"idle""#)
                && s0.contains(r#""pending":false"#)
                && s0.contains(r#""confirmation_required":false"#)
                && s0.contains(r#""head_generation":0"#)
                && s0.contains(r#""drift_detected":false"#),
            "{s0}"
        );

        let net_tx = crate::wan_mode::begin_net_tx(Some(&dir), &net_path, baseline, false).unwrap();
        fs::write(&net_path, baseline.replace("lan1", "lan2")).unwrap();

        assert_eq!(read_tx_health(Some(&dir)), (true, 0, "applied".to_string()));
        let sn = String::from_utf8_lossy(&handle_tx_status(Some(&dir), "s1").body).to_string();
        assert!(
            sn.contains(r#""tx_kind":"net_tx""#)
                && sn.contains(&net_tx.tx_id)
                && sn.contains(r#""pending":true"#)
                && sn.contains(r#""confirmation_required":true"#),
            "{sn}"
        );
        assert_eq!(
            handle_tx_rollback(
                &make_req("POST", "/api/tx/rollback", "", r#"{"tx_kind":"bad"}"#),
                Some(&dir),
                &sse,
                &board,
                "bk"
            )
            .status,
            400
        );
        assert_eq!(
            handle_tx_confirm(
                &make_req("POST", "/api/tx/confirm", "", r#"{"tx_kind":"net_tx","tx_id":"wrong-id"}"#),
                Some(&dir),
                &sse,
                &board,
                "bn"
            )
            .status,
            409
        );

        let sub = sse.subscribe("sess-tx".to_string(), None).unwrap();
        let r_rb = handle_tx_rollback(
            &make_req("POST", "/api/tx/rollback", "", "{}"),
            Some(&dir),
            &sse,
            &board,
            "rb",
        );
        assert_eq!(r_rb.status, 200);
        let rb_body = String::from_utf8_lossy(&r_rb.body);
        assert!(rb_body.contains(r#""tx_kind":"net_tx""#) && rb_body.contains(r#""rolled_back":true"#), "{rb_body}");
        assert_eq!(fs::read_to_string(&net_path).unwrap(), baseline);
        match sub.recv_timeout(std::time::Duration::from_millis(50)) {
            crate::sse::SseRecv::Event(ev) => assert!(
                ev.event == "tx.state"
                    && ev.data.contains(r#""tx_kind":"net_tx""#)
                    && ev.data.contains(&net_tx.tx_id)
            ),
            other => panic!("expected tx.state SSE event, got {other:?}"),
        }

        let net_tx2 = crate::wan_mode::begin_net_tx(Some(&dir), &net_path, baseline, false).unwrap();
        let r_cf = handle_tx_confirm(
            &make_req("POST", "/api/tx/confirm", "", &format!(r#"{{"tx_id":"{}"}}"#, net_tx2.tx_id)),
            Some(&dir),
            &sse,
            &board,
            "cf",
        );
        assert_eq!(r_cf.status, 200);
        let cf_body = String::from_utf8_lossy(&r_cf.body);
        assert!(cf_body.contains(r#""tx_kind":"net_tx""#) && cf_body.contains(r#""confirmed":true"#), "{cf_body}");
        assert_eq!(read_tx_health(Some(&dir)), (true, 0, "idle".to_string()));
        let s2 = String::from_utf8_lossy(&handle_tx_status(Some(&dir), "s2").body).to_string();
        assert!(s2.contains(r#""status":"idle""#) && s2.contains(r#""pending":false"#), "{s2}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn heyang_guard_blocks_space_separated_and_fails_safe_on_missing_or_malformed() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_heyang_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let id_path = dir.join("sys/class/mtd/mtd0/device/id");
        fs::create_dir_all(id_path.parent().unwrap()).unwrap();

        let mut guarded = BoardCapabilities::g100p_17n3_256m();
        guarded.nand_read_only_guard = true;
        let mut unguarded = BoardCapabilities::g100s_17n3();
        unguarded.nand_read_only_guard = false;

        // Space-separated "01 25" blocks even if board flag was false
        fs::write(&id_path, "01 25 00 00\n").unwrap();
        assert_eq!(check_heyang_read_only_guard(Some(&dir), &guarded, "h1").unwrap().status, 409);
        assert_eq!(check_heyang_read_only_guard(Some(&dir), &unguarded, "h2").unwrap().status, 409);

        // Valid non-Heyang JEDEC allows even if board flag was true
        fs::write(&id_path, "c8 d1\n").unwrap();
        assert!(check_heyang_read_only_guard(Some(&dir), &guarded, "h3").is_none());
        assert!(check_heyang_read_only_guard(Some(&dir), &unguarded, "h4").is_none());

        // Malformed or missing JEDEC falls back to board.nand_read_only_guard (fail-safe)
        fs::write(&id_path, "unknown\n").unwrap();
        assert_eq!(check_heyang_read_only_guard(Some(&dir), &guarded, "h5").unwrap().status, 409);
        assert!(check_heyang_read_only_guard(Some(&dir), &unguarded, "h6").is_none());
        let _ = fs::remove_file(&id_path);
        assert_eq!(check_heyang_read_only_guard(Some(&dir), &guarded, "h7").unwrap().status, 409);
        assert!(check_heyang_read_only_guard(Some(&dir), &unguarded, "h8").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn traffic_limit_hw_failure_does_not_persist_uci_and_persist_failure_rolls_back_hw() {
        // 1. HW failure -> persist MUST NOT run, config_saved=false, hw_applied=false
        let mut persist_called = false;
        let res_fail = apply_and_persist_traffic_limit(
            true,
            true,
            || (false, "zte-core exit=1".to_string()),
            || panic!("hw_rollback must not run when hw_apply failed"),
            || {
                persist_called = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(!persist_called);
        assert_eq!(res_fail.0, false);
        assert_eq!(res_fail.1, false);
        assert!(res_fail.2.contains("exit=1"));

        // 2. HW success -> persist runs strictly AFTER hw_apply
        let order: std::cell::RefCell<Vec<&str>> = std::cell::RefCell::new(Vec::new());
        let res_ok = apply_and_persist_traffic_limit(
            true,
            true,
            || {
                order.borrow_mut().push("hw");
                (true, "ok".to_string())
            },
            || panic!("hw_rollback must not run when persist succeeded"),
            || {
                order.borrow_mut().push("persist");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*order.borrow(), vec!["hw", "persist"]);
        assert_eq!(res_ok, (true, true, "ok".to_string()));

        // 3. HW success + persist failure -> hw_rollback runs and returns Err
        let mut rolled_back = false;
        let res_err = apply_and_persist_traffic_limit(
            true,
            true,
            || (true, "ok".to_string()),
            || {
                rolled_back = true;
            },
            || Err("disk full".to_string()),
        );
        assert!(rolled_back);
        assert_eq!(res_err.unwrap_err(), "disk full");
    }

    #[test]
    fn fttr_status_emits_extended_onu_uni_fields_and_sanitizes_fake_olt_rx_dbm() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_fttr_ext_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tmp")).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. Fake -40.0 stub (ux3326.c) -> sanitized to olt_rx_dbm: null, olt_rx_supported: false
        //    AND new ONU + UNI fields emitted accurately.
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{"hw_ready":true,"laser_on":true,"calibrated":true,"olt_tx_dbm":3.45,"olt_bias_ma":17.5,"olt_temp_c":42.1,"olt_vcc_v":3.30,"rogue_alarm":false,"online_count":1,"onus":[{"onu_id":2,"sn":"ZTEG99887766","alias":"书房从光猫","model":"G1612","vendor_id":"ZTEG","hw_ver":"V2.0","fw_ver_active":"V1.0.2P1N3","fw_ver_standby":"V1.0.1P1N1","fw_ver":"V1.0.2P1N3","omcc_ver":160,"mib_me_count":142,"mib_vendor_me_count":19,"rate_limit_us_kbps":500000,"rate_limit_ds_kbps":1000000,"online":true,"blocked":false,"state":"OMCI_SYNCED","distance_m":24.3,"olt_rx_dbm":-40.0,"onu_rx_dbm":-15.8,"onu_tx_dbm":2.3,"data_gem":258,"uptime_s":7200,"alarms":[{"me_class":11,"me_inst":257,"bitmap_hex":"80000000"}],"unis":[{"port":1,"me_inst":257,"link":true,"admin_locked":false,"speed_mbps":2500,"max_speed_mbps":2500,"duplex":"full","speed_mode":"auto","vlan_id":100,"rx_bytes":123456789,"tx_bytes":987654321,"rx_packets":100000,"tx_packets":200000,"crc_errors":2,"drop_events":1},{"port":2,"me_inst":258,"link":false,"admin_locked":true,"speed_mbps":0,"max_speed_mbps":1000,"duplex":"unknown","speed_mode":"1000f","vlan_id":0,"rx_bytes":0,"tx_bytes":0,"rx_packets":0,"tx_packets":0,"crc_errors":0,"drop_events":0}]}]}"#,
        )
        .unwrap();

        let resp_stub = handle_fttr_status(Some(&dir), &board);
        assert_eq!(resp_stub.status, 200);
        let b_stub = String::from_utf8_lossy(&resp_stub.body);
        assert!(b_stub.contains(r#""vendor_id":"ZTEG""#), "{b_stub}");
        assert!(b_stub.contains(r#""hw_ver":"V2.0""#), "{b_stub}");
        assert!(b_stub.contains(r#""fw_ver_active":"V1.0.2P1N3""#), "{b_stub}");
        assert!(b_stub.contains(r#""fw_ver_standby":"V1.0.1P1N1""#), "{b_stub}");
        assert!(b_stub.contains(r#""fw_ver":"V1.0.2P1N3""#), "{b_stub}");
        assert!(b_stub.contains(r#""omcc_ver":160"#), "{b_stub}");
        assert!(b_stub.contains(r#""mib_me_count":142"#), "{b_stub}");
        assert!(b_stub.contains(r#""mib_vendor_me_count":19"#), "{b_stub}");
        assert!(b_stub.contains(r#""rate_limit_us_kbps":500000"#), "{b_stub}");
        assert!(b_stub.contains(r#""rate_limit_ds_kbps":1000000"#), "{b_stub}");
        assert!(
            b_stub.contains(r#""alarms":[{"me_class":11,"me_inst":257,"bitmap_hex":"80000000"}]"#),
            "{b_stub}"
        );
        assert!(b_stub.contains(r#""当前活跃告警数":1"#), "{b_stub}");
        // Fake -40.0 sanitized on ONU and optical module
        assert!(b_stub.contains(r#""olt_rx_dbm":null,"olt_rx_supported":false"#), "{b_stub}");
        assert!(b_stub.contains(r#""接收光功率dBm":null,"接收光功率已采样":false"#), "{b_stub}");
        assert!(!b_stub.contains("-40.0"), "fake -40.0 must not leak: {b_stub}");
        // Extended UNI fields
        assert!(b_stub.contains(r#""me_inst":257"#), "{b_stub}");
        assert!(b_stub.contains(r#""admin_locked":false"#), "{b_stub}");
        assert!(b_stub.contains(r#""admin_locked":true"#), "{b_stub}");
        assert!(b_stub.contains(r#""duplex":"full""#), "{b_stub}");
        assert!(b_stub.contains(r#""speed_mode":"1000f""#), "{b_stub}");
        assert!(b_stub.contains(r#""rx_bytes":123456789"#), "{b_stub}");
        assert!(b_stub.contains(r#""tx_bytes":987654321"#), "{b_stub}");
        assert!(b_stub.contains(r#""rx_packets":100000"#), "{b_stub}");
        assert!(b_stub.contains(r#""tx_packets":200000"#), "{b_stub}");
        assert!(b_stub.contains(r#""crc_errors":2"#), "{b_stub}");
        assert!(b_stub.contains(r#""drop_events":1"#), "{b_stub}");

        // 2. Explicit olt_rx_supported: false suppresses even non-stub olt_rx_dbm
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{"hw_ready":true,"laser_on":true,"calibrated":true,"online_count":1,"onus":[{"onu_id":1,"sn":"ZTEG11223344","online":true,"olt_rx_supported":false,"olt_rx_dbm":-17.4,"onu_rx_dbm":-16.2,"onu_tx_dbm":2.1}]}"#,
        )
        .unwrap();
        let resp_unsup = handle_fttr_status(Some(&dir), &board);
        let b_unsup = String::from_utf8_lossy(&resp_unsup.body);
        assert!(b_unsup.contains(r#""olt_rx_dbm":null,"olt_rx_supported":false"#), "{b_unsup}");
        assert!(b_unsup.contains(r#""接收光功率dBm":null,"接收光功率已采样":false"#), "{b_unsup}");

        // 3. Real olt_rx_dbm (-17.4) is preserved with olt_rx_supported: true
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{"hw_ready":true,"laser_on":true,"calibrated":true,"online_count":1,"onus":[{"onu_id":1,"sn":"ZTEG11223344","online":true,"olt_rx_dbm":-17.4,"onu_rx_dbm":-16.2,"onu_tx_dbm":2.1}]}"#,
        )
        .unwrap();
        let resp_real = handle_fttr_status(Some(&dir), &board);
        let b_real = String::from_utf8_lossy(&resp_real.body);
        assert!(b_real.contains(r#""olt_rx_dbm":-17.40,"olt_rx_supported":true"#), "{b_real}");
        assert!(b_real.contains(r#""接收光功率dBm":-17.40,"接收光功率已采样":true"#), "{b_real}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fttr_onu_action_validates_inputs_and_records_safe_ubus_payloads() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_fttr_onu_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let unsupported = BoardCapabilities::unknown_board();
        let board = BoardCapabilities::g100s_17n3();

        // Unsupported board rejected with 409 BOARD_CAPABILITY_UNSUPPORTED
        let r_unsup = handle_fttr_onu_action(
            &make_req("POST", "/api/wireless/fttr/onu", "", r#"{"onu_id":1,"action":"mib_upload_ro"}"#),
            Some(&dir),
            &unsupported,
            "onu-unsup",
        );
        assert_eq!(r_unsup.status, 409);
        assert!(String::from_utf8_lossy(&r_unsup.body).contains("BOARD_CAPABILITY_UNSUPPORTED"));

        // Invalid inputs rejected with 400 VALIDATION_ERROR
        let bad_cases = [
            r#"{}"#,
            r#"{"onu_id":64,"action":"mib_upload_ro"}"#,
            r#"{"onu_id":-1,"action":"mib_upload_ro"}"#,
            r#"{"onu_id":1,"action":"drop_database"}"#,
            r#"{"onu_id":1,"action":"omci_reboot"}"#,
            r#"{"onu_id":1,"action":"omci_reboot","confirm":false}"#,
            r#"{"onu_id":1,"action":"reboot_onu"}"#,
            r#"{"onu_id":1,"action":"mib_reset"}"#,
            r#"{"onu_id":1,"action":"isolate_onu"}"#,
            r#"{"onu_id":1,"action":"uni_admin","port":0,"enable":true}"#,
            r#"{"onu_id":1,"action":"uni_admin","port":9,"enable":true}"#,
            r#"{"onu_id":1,"action":"uni_admin","port":1}"#,
            r#"{"onu_id":1,"action":"uni_config","port":0,"speed_mode":"auto"}"#,
            r#"{"onu_id":1,"action":"uni_config","port":1,"speed_mode":"2500f"}"#,
            r#"{"onu_id":1,"action":"uni_config","port":1,"vlan_id":4095}"#,
            r#"{"onu_id":1,"action":"uni_config","port":1,"vlan_id":-1}"#,
            r#"{"onu_id":1,"action":"uni_config","port":1}"#,
            r#"{"onu_id":1,"action":"onu_rate_limit","rate_us_kbps":2500001,"rate_ds_kbps":1000}"#,
            r#"{"onu_id":1,"action":"onu_rate_limit","rate_us_kbps":1000,"rate_ds_kbps":2500001}"#,
            r#"{"onu_id":1,"action":"onu_rate_limit","rate_us_kbps":1000}"#,
        ];
        for (idx, payload) in bad_cases.iter().enumerate() {
            let r = handle_fttr_onu_action(
                &make_req("POST", "/api/wireless/fttr/onu", "", payload),
                Some(&dir),
                &board,
                &format!("onu-bad-{idx}"),
            );
            assert_eq!(
                r.status, 400,
                "case #{idx} ({payload}) expected 400, got {}: {}",
                r.status,
                String::from_utf8_lossy(&r.body)
            );
            assert!(
                String::from_utf8_lossy(&r.body).contains("VALIDATION_ERROR"),
                "case #{idx}: {}",
                String::from_utf8_lossy(&r.body)
            );
        }

        // Valid calls + verify recorded exact ubus payload in sysroot
        let last_action_file = dir.join("tmp/zte_fttr_last_action.json");

        // 1. omci_reboot with confirm: true
        let r1 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":3,"action":"omci_reboot","confirm":true}"#,
            ),
            Some(&dir),
            &board,
            "onu-ok-1",
        );
        assert_eq!(r1.status, 200);
        let b1 = String::from_utf8_lossy(&r1.body);
        assert!(b1.contains(r#""ok":true"#), "{b1}");
        assert!(b1.contains(r#""onu_id":3"#), "{b1}");
        assert!(b1.contains(r#""action":"omci_reboot""#), "{b1}");
        assert!(b1.contains(r#""ubus_result":{"#), "{b1}");
        assert!(b1.contains(r#""receipt":{"#), "{b1}");
        assert_eq!(
            fs::read_to_string(&last_action_file).unwrap(),
            r#"{"cmd":"omci_reboot","onu_id":3}"#
        );

        // 2. uni_admin
        let r2 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"uni_admin","port":2,"enable":false}"#,
            ),
            Some(&dir),
            &board,
            "onu-ok-2",
        );
        assert_eq!(r2.status, 200);
        assert_eq!(
            fs::read_to_string(&last_action_file).unwrap(),
            r#"{"cmd":"uni_admin","onu_id":1,"port":2,"enable":false}"#
        );

        // 3. uni_config with both speed_mode and vlan_id (plus speed_duplex alias compatibility)
        let r3 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"uni_config","port":1,"speed_mode":"1000f","vlan_id":100}"#,
            ),
            Some(&dir),
            &board,
            "onu-ok-3",
        );
        assert_eq!(r3.status, 200);
        assert_eq!(
            fs::read_to_string(&last_action_file).unwrap(),
            r#"{"cmd":"uni_config","onu_id":1,"port":1,"speed_mode":"1000f","vlan_id":100}"#
        );

        let r3b = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"uni_config","port":2,"speed_duplex":"100f","vlan_id":0}"#,
            ),
            Some(&dir),
            &board,
            "onu-ok-3b",
        );
        assert_eq!(r3b.status, 200);
        assert_eq!(
            fs::read_to_string(&last_action_file).unwrap(),
            r#"{"cmd":"uni_config","onu_id":1,"port":2,"speed_mode":"100f","vlan_id":0}"#
        );

        // 4. onu_rate_limit
        let r4 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":0,"action":"onu_rate_limit","rate_us_kbps":500000,"rate_ds_kbps":2500000}"#,
            ),
            Some(&dir),
            &board,
            "onu-ok-4",
        );
        assert_eq!(r4.status, 200);
        assert_eq!(
            fs::read_to_string(&last_action_file).unwrap(),
            r#"{"cmd":"onu_rate_limit","onu_id":0,"rate_us_kbps":500000,"rate_ds_kbps":2500000}"#
        );

        // 5. mib_upload_ro (read-only, no confirm required)
        let r5 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":2,"action":"mib_upload_ro"}"#,
            ),
            Some(&dir),
            &board,
            "onu-ok-5",
        );
        assert_eq!(r5.status, 200);
        assert_eq!(
            fs::read_to_string(&last_action_file).unwrap(),
            r#"{"cmd":"mib_upload_ro","onu_id":2}"#
        );

        // 6. unisolate_onu & refresh_alarms (no confirm required) + isolate_onu/reboot_onu/mib_reset with confirm
        for (act, need_confirm) in [
            ("unisolate_onu", false),
            ("refresh_alarms", false),
            ("isolate_onu", true),
            ("reboot_onu", true),
            ("mib_reset", true),
        ] {
            let body = if need_confirm {
                format!(r#"{{"onu_id":0,"action":"{act}","confirm":true}}"#)
            } else {
                format!(r#"{{"onu_id":0,"action":"{act}"}}"#)
            };
            let r = handle_fttr_onu_action(
                &make_req("POST", "/api/wireless/fttr/onu", "", &body),
                Some(&dir),
                &board,
                "onu-ok-extra",
            );
            assert_eq!(r.status, 200, "action {act} failed");
            assert_eq!(
                fs::read_to_string(&last_action_file).unwrap(),
                format!(r#"{{"cmd":"{act}","onu_id":0}}"#)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fttr_mib_get_annotates_g988_names_flags_vendor_mes_and_validates_query() {
        let dir = PathBuf::from(format!("/tmp/fa4_be_fttr_mib_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tmp")).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // Invalid onu_id query values -> 400 VALIDATION_ERROR
        for bad_q in ["onu_id=64", "onu_id=-1", "onu_id=abc", "onu_id="] {
            let r = handle_fttr_mib_get(
                &make_req("GET", "/api/wireless/fttr/mib", bad_q, ""),
                Some(&dir),
                &board,
                "mib-bad",
            );
            assert_eq!(r.status, 400, "query {bad_q} should fail");
            assert!(String::from_utf8_lossy(&r.body).contains("VALIDATION_ERROR"));
        }

        // Missing MIB file -> 200 OK empty with Freshness::Missing
        let r_empty = handle_fttr_mib_get(
            &make_req("GET", "/api/wireless/fttr/mib", "", ""),
            Some(&dir),
            &board,
            "mib-empty",
        );
        assert_eq!(r_empty.status, 200);
        let b_empty = String::from_utf8_lossy(&r_empty.body);
        assert!(b_empty.contains(r#""ok":true"#), "{b_empty}");
        assert!(b_empty.contains(r#""onu_id":0"#), "{b_empty}");
        assert!(b_empty.contains(r#""total_entries":0"#), "{b_empty}");
        assert!(b_empty.contains(r#""vendor_count":0"#), "{b_empty}");
        assert!(b_empty.contains(r#""entries":[]"#), "{b_empty}");

        // Populated fixture for onu_id=1 covering standard, unknown, and ZTE vendor MEs
        fs::write(
            dir.join("tmp/fttr-mib-onu1.json"),
            r#"{"onu_id":1,"sn":"ZTEG11223344","model":"G7615","entries":[{"me_class":2,"me_inst":0,"attr_mask":"0x8000"},{"me_class":11,"me_inst":257,"attr_mask":"0xffff","data_hex":"010203"},{"me_class":256,"me_inst":0,"data_hex":"5a544547"},{"me_class":263,"me_inst":32769},{"me_class":329,"me_inst":1025},{"me_class":999,"me_inst":1},{"me_class":65280,"me_inst":1,"data_hex":"deadbeef"},{"me_class":65535,"me_inst":2}]}"#,
        )
        .unwrap();

        let r_mib = handle_fttr_mib_get(
            &make_req("GET", "/api/wireless/fttr/mib", "onu_id=1", ""),
            Some(&dir),
            &board,
            "mib-ok",
        );
        assert_eq!(r_mib.status, 200);
        let b_mib = String::from_utf8_lossy(&r_mib.body);
        assert!(b_mib.contains(r#""ok":true"#), "{b_mib}");
        assert!(b_mib.contains(r#""onu_id":1"#), "{b_mib}");
        assert!(b_mib.contains(r#""sn":"ZTEG11223344""#), "{b_mib}");
        assert!(b_mib.contains(r#""model":"G7615""#), "{b_mib}");
        assert!(b_mib.contains(r#""total_entries":8"#), "{b_mib}");
        assert!(b_mib.contains(r#""vendor_count":2"#), "{b_mib}");
        assert!(b_mib.contains(r#""me_class":2,"me_inst":0,"me_name":"ONU Data","vendor":false"#), "{b_mib}");
        assert!(
            b_mib.contains(r#""me_class":11,"me_inst":257,"me_name":"PPTP Ethernet UNI","vendor":false,"attr_mask":"0xffff","data_hex":"010203""#),
            "{b_mib}"
        );
        assert!(b_mib.contains(r#""me_class":256,"me_inst":0,"me_name":"ONU-G","vendor":false"#), "{b_mib}");
        assert!(b_mib.contains(r#""me_class":263,"me_inst":32769,"me_name":"ANI-G","vendor":false"#), "{b_mib}");
        assert!(b_mib.contains(r#""me_class":329,"me_inst":1025,"me_name":"VEIP","vendor":false"#), "{b_mib}");
        assert!(b_mib.contains(r#""me_class":999,"me_inst":1,"me_name":"OMCI ME","vendor":false"#), "{b_mib}");
        assert!(
            b_mib.contains(r#""me_class":65280,"me_inst":1,"me_name":"ZTE 私有 ME","vendor":true,"data_hex":"deadbeef""#),
            "{b_mib}"
        );
        assert!(
            b_mib.contains(r#""me_class":65535,"me_inst":2,"me_name":"ZTE 私有 ME","vendor":true"#),
            "{b_mib}"
        );
        assert!(b_mib.contains(r#""receipt":{"#), "{b_mib}");

        let _ = fs::remove_dir_all(&dir);
    }

    /// T5 & T13: Verify `/api/tx/*`, `/api/v2/tx/*`, and `/api/network/tx/*` route aliases,
    /// `tx_kind` (`net_tx`/`ferro_tx`/omitted/invalid `400`), full backward-compat + Wave 3
    /// nested `tx` JSON keys, and SSE `tx.state` propagation (`confirmed`, `rolled_back`,
    /// `rollback_failed`, `domains`).
    #[test]
    fn t5_and_t13_tx_aliases_compat_keys_and_sse_outcomes() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let dir = PathBuf::from(format!("/tmp/fa4_be_w3_aliases_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let net_path = dir.join("etc/config/network");
        fs::create_dir_all(net_path.parent().unwrap()).unwrap();
        let baseline = "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n";
        fs::write(&net_path, baseline).unwrap();

        let sock = dir.join("run/ferro/apid.sock");
        let mut cfg = ApidConfig::default();
        cfg.socket_path = sock.clone();
        cfg.sysroot = Some(dir.clone());
        cfg.auth.require_auth = false;
        cfg.blackbox_interval_ms = 200;
        let handle = ApidServer::start(cfg).expect("start server");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).expect("connect uds");
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            buf
        };

        // Commit a Wave 3 v2 transaction across `firewall_core` with redirect_url
        let mutated = baseline.replace("192.168.10.1", "192.168.99.1");
        let bundle = crate::infra::tx::TxBundle::new("network_core")
            .with_file(crate::infra::tx::TxFileChange::uci(
                "network",
                "/etc/config/network",
                &mutated,
                0o600,
            ))
            .with_hook(crate::infra::tx::ReloadHook::Network)
            .with_redirect_url(Some("http://192.168.99.1".to_string()))
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(60));
        let c1 = crate::infra::tx::commit_timed_tx(Some(&dir), &bundle, |_| Ok(()), || Ok(()))
            .expect("commit v2 tx");

        // All 3 GET status endpoints return identical compat + Wave 3 nested `tx` contract
        for ep in ["/api/tx/status", "/api/v2/tx/status", "/api/network/tx/status"] {
            let resp = send(&format!("GET {ep} HTTP/1.1\r\nHost: router\r\nConnection: close\r\n\r\n"));
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{ep}: {resp}");
            for key in [
                r#""tx_kind":"net_tx""#,
                &format!(r#""tx_id":"{}""#, c1.tx_id),
                &format!(r#""net_tx_id":"{}""#, c1.tx_id),
                r#""status":"pending""#,
                r#""phase":"pending_confirm""#,
                r#""pending":true"#,
                r#""confirmation_required":true"#,
                r#""confirm_required":true"#,
                r#""rollback_timeout_s":60"#,
                r#""domains":["network_core"]"#,
                r#""redirect_url":"http://192.168.99.1""#,
                r#""tx":{"id":""#,
            ] {
                assert!(resp.contains(key), "{ep} missing {key}: {resp}");
            }
        }

        // Reject invalid tx_kind with 400 on /api/network/tx/rollback
        let bad_kind_body = r#"{"tx_kind":"bogus"}"#;
        let bad_resp = send(&format!(
            "POST /api/network/tx/rollback HTTP/1.1\r\nHost: router\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_kind_body}",
            bad_kind_body.len()
        ));
        assert!(bad_resp.starts_with("HTTP/1.1 400 "), "{bad_resp}");

        // Manual rollback via `/api/network/tx/rollback` with `tx_kind: "ferro_tx"` succeeds
        let rb_body = format!(r#"{{"tx_kind":"ferro_tx","tx_id":"{}"}}"#, c1.tx_id);
        let rb_resp = send(&format!(
            "POST /api/network/tx/rollback HTTP/1.1\r\nHost: router\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rb_body}",
            rb_body.len()
        ));
        assert!(rb_resp.starts_with("HTTP/1.1 200 OK"), "{rb_resp}");
        assert!(rb_resp.contains(r#""rolled_back":true"#), "{rb_resp}");
        assert!(rb_resp.contains(r#""domains":["network_core"]"#), "{rb_resp}");
        assert_eq!(fs::read_to_string(&net_path).unwrap(), baseline);

        // GET /api/tx/status surfaces recent `rolled_back` outcome!
        let st_rb = send("GET /api/tx/status HTTP/1.1\r\nHost: router\r\nConnection: close\r\n\r\n");
        assert!(st_rb.contains(r#""phase":"rolled_back""#), "{st_rb}");
        assert!(st_rb.contains(r#""pending":false"#), "{st_rb}");

        // Commit second tx -> confirm via `/api/network/tx/confirm` with `tx_kind: "ferro_tx"`
        let c2 = crate::infra::tx::commit_timed_tx(Some(&dir), &bundle, |_| Ok(()), || Ok(()))
            .expect("commit v2 tx2");
        let cf_body = format!(r#"{{"tx_kind":"ferro_tx","tx_id":"{}"}}"#, c2.tx_id);
        let cf_resp = send(&format!(
            "POST /api/network/tx/confirm HTTP/1.1\r\nHost: router\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cf_body}",
            cf_body.len()
        ));
        assert!(cf_resp.starts_with("HTTP/1.1 200 OK"), "{cf_resp}");
        assert!(cf_resp.contains(r#""confirmed":true"#), "{cf_resp}");

        // Confirm transitions `/api/tx/status` cleanly back to idle
        let st_idle = send("GET /api/tx/status HTTP/1.1\r\nHost: router\r\nConnection: close\r\n\r\n");
        assert!(st_idle.contains(r#""status":"idle""#), "{st_idle}");
        assert!(st_idle.contains(r#""pending":false"#), "{st_idle}");

        // Verify direct SSE tx.state publisher emits rollback_failed + domains + detail
        let sse = Arc::new(SseBus::new(4, 16));
        let sub = sse.subscribe("s-w3".to_string(), None).unwrap();
        publish_tx_state_event_full(
            &sse,
            "net_tx",
            "tx-err-1",
            "rollback_failed",
            0,
            None,
            0,
            90,
            false,
            &["system_access".to_string()],
            None,
            Some("backup SHA-256 mismatch"),
            "rev-1",
        );
        match sub.recv_timeout(Duration::from_millis(100)) {
            crate::sse::SseRecv::Event(ev) => {
                assert_eq!(ev.event, "tx.state");
                assert!(ev.data.contains(r#""phase":"rollback_failed""#), "{}", ev.data);
                assert!(ev.data.contains(r#""domains":["system_access"]"#), "{}", ev.data);
                assert!(ev.data.contains("backup SHA-256 mismatch"), "{}", ev.data);
            }
            other => panic!("expected tx.state event, got {other:?}"),
        }

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
