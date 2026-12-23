// SPDX-License-Identifier: GPL-2.0-only
//! M8 Ferro Lab & Flight domain handlers (`/api/lab/*`, `/api/flight/*`).

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use zte_sqm_ctl::hw_slots::HwRateSlotManager;
use zte_sys::json::JsonWriter;
use zwrt_flight::BlackboxEngine;

use super::shared::{next_task_id, read_sys_str};
use crate::domains_net::{
    build_read_receipt, build_write_receipt, load_tsv_rows, save_tsv_rows, write_board_header,
};
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities, SharedSnapshotCache};

// ============================================================================
// M8 Ferro Lab & Flight (`/api/lab/*`, `/api/flight/*`)
// ============================================================================

pub fn handle_lab_ab_get(tx_state_dir: &Path, board: &BoardCapabilities) -> HttpResponse {
    let rows = load_tsv_rows(&tx_state_dir.join("lab_experiments.tsv"));
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "deterministic paired-block statistical A/B experiments (zero AI)",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("method", "paired_block_wilcoxon_non_ai");
    w.kv_u64("max_concurrent_experiments", 1);
    w.key_arr("experiments");
    for r in &rows {
        if r.len() >= 5 {
            w.begin_obj();
            w.kv_str("id", &r[0]);
            w.kv_str("name", &r[1]);
            w.kv_str("variant_a", &r[2]);
            w.kv_str("variant_b", &r[3]);
            w.kv_str("status", &r[4]);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_lab_ab_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let id = next_task_id("exp");
    let name = extract_json_string(body, "name").unwrap_or_else(|| "sqm_ab_trial".into());
    let va = extract_json_string(body, "variant_a").unwrap_or_else(|| "baseline".into());
    let vb = extract_json_string(body, "variant_b").unwrap_or_else(|| "candidate".into());
    let path = tx_state_dir.join("lab_experiments.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.push(vec![id.clone(), name.clone(), va.clone(), vb.clone(), "running".into()]);
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("statistical A/B experiment '{id}' started (zero AI)"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &id);
    w.kv_str("name", &name);
    w.kv_str("status", "running");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_lab_experiment_abort(
    id: &str,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let path = tx_state_dir.join("lab_experiments.tsv");
    let mut rows = load_tsv_rows(&path);
    let mut found = false;
    for r in &mut rows {
        if r.first().map(|s| s.as_str()) == Some(id) {
            if r.len() >= 5 {
                r[4] = "aborted".to_string();
            }
            found = true;
        }
    }
    if !found {
        return HttpResponse::error_json(404, "NOT_FOUND", "experiment id not found", request_id);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, format!("experiment '{id}' aborted"));
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", id);
    w.kv_str("status", "aborted");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_lab_hwdiag(
    sysroot: Option<&Path>,
    hw_slots: &Mutex<HwRateSlotManager>,
    snapshots: &SharedSnapshotCache,
    board: &BoardCapabilities,
) -> HttpResponse {
    let (snap, _hits) = snapshots.get_or_refresh();
    let slots_used = hw_slots.lock().unwrap().counts().used;
    let temp_mc = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/class/thermal/thermal_zone0/temp",
    ))
    .and_then(|v| v.parse::<i64>().ok());
    let sec_stats = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        "/sys/kernel/debug/zx279133-ipsec/stats",
    ))
    .ok();

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("cpu_opp_max_mhz", 1200);
    w.kv_u64("tcf_pool_mib", board.tcf_pool_mib as u64);
    match snap.zcam_ready {
        Some(v) => w.kv_bool("zcam_ready", v),
        None => w.kv_null("zcam_ready"),
    }
    match snap.zcam_used {
        Some(v) => w.kv_u64("zcam_used", v as u64),
        None => w.kv_null("zcam_used"),
    }
    w.kv_u64("zcam_capacity", snap.zcam_capacity as u64);
    w.kv_u64("conntrack_total", snap.conntrack.total as u64);
    w.kv_u64("conntrack_hw_offload", snap.conntrack.hw_offload as u64);
    w.kv_u64("conntrack_sw_offload", snap.conntrack.sw_offload as u64);
    w.kv_bool("conntrack_complete", snap.conntrack.complete);
    let l2_healthy = snap.l2br.present
        && snap.l2br.ppu_armed
        && snap.l2br.pon_active_count > 0
        && snap.l2br.reject_pon_omci_unmapped.is_empty();
    w.kv_bool(
        "hw_offload_zero_warning",
        !l2_healthy && snap.conntrack.complete && snap.conntrack.total > 0 && snap.conntrack.hw_offload == 0,
    );
    w.key_obj("l2br");
    w.kv_bool("present", snap.l2br.present);
    w.kv_bool("ppu_armed", snap.l2br.ppu_armed);
    w.kv_bool("d13u_armed", snap.l2br.d13u_armed);
    w.kv_u64("pon_bridges", snap.l2br.pon_active_count as u64);
    w.kv_u64("fdb_hw", snap.l2br.fdb_hw as u64);
    w.kv_u64(
        "unmapped_rejects",
        snap.l2br.reject_pon_omci_unmapped.len() as u64,
    );
    if let Some(dev) = snap.l2br.reject_pon_omci_unmapped.first() {
        w.kv_str("reject_reason", "pon_omci_unmapped");
        w.kv_str("reject_dev", dev);
    } else {
        w.kv_null("reject_reason");
        w.kv_null("reject_dev");
    }
    w.end_obj();
    w.kv_u64("hw_rate_slots_used", slots_used as u64);
    w.kv_u64("hw_rate_slots_max", board.hw_rate_slots_max as u64);
    match snap.mem_avail_kb {
        Some(v) => w.kv_u64("mem_available_kib", v),
        None => w.kv_null("mem_available_kib"),
    }
    w.kv_bool("sec_debugfs_present", sec_stats.is_some());
    match temp_mc {
        Some(t) => w.kv_i64("soc_temp_millic", t),
        None => w.kv_null("soc_temp_millic"),
    }
    w.key("receipt");
    snap.offload_receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_flight_events(
    blackbox: &Mutex<BlackboxEngine>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let bb = blackbox.lock().unwrap();
    let count = bb.ring().len();
    let nand = bb.nand_writes();
    drop(bb);
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "128B/frame RAM-only blackbox flight recorder status",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("buffered_frames", count as u64);
    w.kv_u64("nand_writes", nand);
    w.kv_bool("ram_only_invariant", nand == 0);
    w.key_arr("events");
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn lab_hwdiag_exposes_l2br_pon_omci_unmapped_reject() {
        let dir = PathBuf::from(format!("/tmp/ferro_lab_hwdiag_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/kernel/debug")).unwrap();
        fs::write(
            dir.join("sys/kernel/debug/zx279133-l2br"),
            "ppu_armed=1 d13u_armed=0 active_count=0 pon_active_count=0 fdb_hw=0\n\
             reject[0] dev=br-wan-bridge detail=0 reason=pon_omci_unmapped\n",
        )
        .unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let snapshots = SharedSnapshotCache::new(Some(dir.clone()), 1000, 1024);
        let hw_slots = Mutex::new(HwRateSlotManager::new());
        let resp = handle_lab_hwdiag(Some(&dir), &hw_slots, &snapshots, &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert!(body.contains(r#""l2br":{"#), "{body}");
        assert!(body.contains(r#""ppu_armed":true"#), "{body}");
        assert!(body.contains(r#""unmapped_rejects":1"#), "{body}");
        assert!(body.contains(r#""reject_reason":"pon_omci_unmapped""#), "{body}");
        assert!(body.contains(r#""reject_dev":"br-wan-bridge""#), "{body}");
        let _ = fs::remove_dir_all(&dir);
    }
}
