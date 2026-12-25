// SPDX-License-Identifier: GPL-2.0-only
//! M4 Traffic domain handlers (`/api/traffic/{qos,apps,apps/override,lowlat,routing}`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ferro_common::uci::UciPackage;
use zte_sqm_ctl::oaf::{ZoafDb, ZTE_OAF_DB_DEFAULT_PATH};
use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpRequest, HttpResponse};
use crate::infra::tx::{apply_sync_bundle, TxBundle, TxFileChange};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    build_read_receipt, build_write_receipt, clean_tsv_cell, extract_json_str_flex,
    extract_json_u64_flex, fnv1a_64_hex, is_live_openwrt_host, is_valid_uci_section,
    is_valid_uci_value, load_tsv_map, load_tsv_rows, parse_uci_file, read_sys_str, save_tsv_map,
    save_tsv_rows, spawn_detached, write_board_header, UciSection,
};

// ============================================================================
// M4 Traffic (`/api/traffic/{qos,apps,lowlat,routing}`)
// ============================================================================

const DEFAULT_QOS_WEIGHTS: [u64; 8] = [0, 64, 48, 32, 24, 16, 8, 4];
const MAX_QOS_RATE_BIT_S: u64 = 10_000_000_000;
const MAX_APP_LIMIT_BIT_S: u64 = 2_500_000_000;
const MIN_PCQ_RATE_KBPS: u64 = 64;
const MAX_PCQ_RATE_KBPS: u64 = 10_000_000;
const QOS_QUEUE_LABELS: [&str; 8] = [
    "Q0 Strict Control/VoIP",
    "Q1 Realtime/Gaming",
    "Q2 Interactive/DNS",
    "Q3 Video Conferencing",
    "Q4 Default Best-Effort",
    "Q5 Streaming Media",
    "Q6 Bulk Downloads",
    "Q7 Background/P2P",
];

fn parse_u8_strict_mask(raw: &str) -> Option<u8> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let parsed = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            None
        } else {
            u64::from_str_radix(hex, 16).ok()
        }
    } else if t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u64>().ok()
    } else {
        None
    };
    parsed.filter(|&v| v <= 255).map(|v| v as u8)
}

fn resolve_effective_strict_mask(
    global: Option<&UciSection>,
    persisted: &BTreeMap<String, String>,
    is_smart: bool,
) -> u8 {
    // Align with zte-sqm-ctl `resolve_strict_mask_uci`: legacy `balanced` mode disables
    // strict-priority queue scheduling so effective strict_mask is always 0.
    if !is_smart {
        return 0;
    }
    let uci_strict_q0 = global.map(|g| g.opt_bool("strict_q0", false)).unwrap_or(false);
    // Align with zte-sqm-ctl `resolve_strict_mask_uci`: default placeholder `strict_mask='0'`
    // falls back to legacy `strict_q0` bit 0 so fresh `sqm-npu.config` (`strict_q0=1, strict_mask=0`)
    // keeps Q0 strict priority active until explicitly cleared (`strict_q0=0, strict_mask=0`).
    let uci_mask = match global.and_then(|g| g.opt("strict_mask")).and_then(parse_u8_strict_mask) {
        Some(m) if m != 0 => m,
        _ => if uci_strict_q0 { 1 } else { 0 },
    };

    if let Some(m) = persisted.get("strict_mask").and_then(|v| parse_u8_strict_mask(v)) {
        if m != 0 {
            return m;
        }
        if let Some(v) = persisted.get("strict_q0") {
            let on = v == "true" || v == "1";
            return if on { 1 } else { 0 };
        }
        return 0;
    }
    if let Some(v) = persisted.get("strict_q0") {
        let on = v == "true" || v == "1";
        return if on { uci_mask | 1 } else { uci_mask & !1 };
    }
    uci_mask
}

pub fn handle_traffic_qos_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_sqm"));
    }
    let persisted = load_tsv_map(&tx_state_dir.join("qos_state.tsv"));
    let global = uci
        .iter()
        .find(|s| s.stype == "wan" || s.stype == "global" || s.stype == "sqm" || s.stype == "qos");

    let parse_uci_rate_bits = |opt_val: Option<&str>| -> Option<u64> {
        let v = opt_val?.parse::<u64>().ok()?;
        Some(if v < 20_000_000 { v.saturating_mul(1000) } else { v })
    };

    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| global.map(|g| g.opt_bool("enabled", true)).unwrap_or(true));
    let raw_profile = persisted
        .get("profile")
        .cloned()
        .or_else(|| global.and_then(|g| g.opt("profile").map(|s| s.to_string())))
        .unwrap_or_else(|| "smart".to_string());
    let is_smart = !raw_profile.eq_ignore_ascii_case("balanced");
    let profile = raw_profile;
    let raw_ecn = persisted
        .get("ecn")
        .cloned()
        .or_else(|| global.and_then(|g| g.opt("ecn_ce_mark").map(|s| s.to_string())))
        .unwrap_or_else(|| "auto".to_string());
    let ecn = match raw_ecn.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => "on",
        "0" | "false" | "no" | "off" => "off",
        _ => "auto",
    };
    let upload_bit_s = persisted
        .get("upload_bit_s")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| parse_uci_rate_bits(global.and_then(|g| g.opt("upload"))))
        .unwrap_or(50_000_000)
        .min(MAX_QOS_RATE_BIT_S);
    let download_bit_s = persisted
        .get("download_bit_s")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| parse_uci_rate_bits(global.and_then(|g| g.opt("download"))))
        .unwrap_or(500_000_000)
        .min(MAX_QOS_RATE_BIT_S);
    let autorate = persisted
        .get("autorate")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| global.map(|g| g.opt_bool("autorate", false)).unwrap_or(false));
    let raw_aql = persisted
        .get("aql_mode")
        .cloned()
        .or_else(|| global.and_then(|g| g.opt("aql_mode").map(|s| s.to_string())))
        .unwrap_or_else(|| "auto".to_string());
    let aql_mode = map_aql_mode_for_lowlat(&raw_aql)
        .unwrap_or("auto")
        .to_string();
    let tcp_cc = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_congestion_control",
    ))
    .or_else(|| persisted.get("tcp_cc").cloned())
    .unwrap_or_else(|| "bbr".to_string());
    let avail_cc_raw = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_available_congestion_control",
    ))
    .unwrap_or_else(|| "cubic bbr".to_string());

    let mut weights = DEFAULT_QOS_WEIGHTS;
    for (idx, slot) in weights.iter_mut().enumerate() {
        let key = format!("q{idx}_weight");
        if let Some(w) = persisted.get(&key).and_then(|v| v.parse::<u64>().ok()) {
            *slot = w;
        }
    }

    let direct = !uci.is_empty() || !persisted.is_empty();
    let receipt = build_read_receipt(
        board,
        direct,
        if enabled {
            HwProgrammed::True
        } else {
            HwProgrammed::False
        },
        "ZX279133 8-queue NPU QoS + TCP CC + AQL configuration",
    );

    let strict_mask = resolve_effective_strict_mask(global, &persisted, is_smart);
    let strict_q0 = (strict_mask & 1) != 0;
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("profile", &profile);
    w.kv_u64("upload_bit_s", upload_bit_s);
    w.kv_u64("download_bit_s", download_bit_s);
    w.kv_bool("strict_q0", strict_q0);
    w.kv_u64("strict_mask", strict_mask as u64);
    w.kv_bool("autorate", autorate);
    w.key_arr("autorate_reflectors");
    w.val_str("223.5.5.5");
    w.val_str("119.29.29.29");
    w.end_arr();
    w.kv_str("tcp_cc", &tcp_cc);
    w.key_arr("available_tcp_cc");
    for tok in avail_cc_raw.split_ascii_whitespace() {
        w.val_str(tok);
    }
    w.end_arr();
    w.kv_str("aql_mode", &aql_mode);
    w.kv_str("ecn", ecn);
    w.key_arr("wan_weights");
    for wt in &weights {
        w.val_u64(*wt);
    }
    w.end_arr();
    w.key_arr("queues");
    for (i, wt) in weights.iter().enumerate() {
        w.begin_obj();
        w.kv_u64("id", i as u64);
        w.kv_str("name", QOS_QUEUE_LABELS[i]);
        w.kv_str(
            "mode",
            if (strict_mask & (1u8 << i)) != 0 {
                "strict_priority"
            } else {
                "wrr"
            },
        );
        w.kv_u64("weight", *wt);
        w.end_obj();
    }
    w.end_arr();
    if let Some(sqm_json) = crate::live_hw::fetch_sqm_status_json(sysroot) {
        w.kv_raw("sqm_live", &sqm_json);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub(super) fn map_aql_mode_for_lowlat(mode: &str) -> Option<&'static str> {
    match mode {
        "auto" | "balanced" => Some("auto"),
        "gaming" | "lowlat" => Some("gaming"),
        "throughput" => Some("throughput"),
        _ => None,
    }
}

/// Normalize QoS profile: `"smart"` is the default smart 8-queue + OAF mode; legacy `"balanced"`
/// is safely normalized to `"smart"` so it NEVER kills OAF/8-queue QoS in `zte-sqm-ctl`!
/// Only explicit `"off"` / `"disabled"` disables smart SQM.
fn normalize_qos_profile_input(raw: &str) -> (String, Option<bool>) {
    let lc = raw.trim().to_ascii_lowercase();
    match lc.as_str() {
        "balanced" | "smart" => ("smart".to_string(), None),
        "gaming" => ("gaming".to_string(), None),
        "streaming" => ("streaming".to_string(), None),
        "throughput" | "download" => ("throughput".to_string(), None),
        "eco" => ("eco".to_string(), None),
        "off" | "disabled" => ("off".to_string(), Some(false)),
        _ => (lc, None),
    }
}

fn validate_tcp_cc(cc: &str, sysroot: Option<&Path>, is_live: bool) -> Result<(), String> {
    if !is_valid_uci_section(cc) {
        return Err("invalid tcp_cc".to_string());
    }
    let cc_path = if sysroot.is_some() {
        Some(resolve_in_sysroot(
            sysroot,
            "/proc/sys/net/ipv4/tcp_available_congestion_control",
        ))
    } else if is_live {
        Some(Path::new("/proc/sys/net/ipv4/tcp_available_congestion_control").to_path_buf())
    } else {
        None
    };
    if let Some(p) = cc_path {
        if let Some(avail) = read_sys_str(&p) {
            if !avail.split_ascii_whitespace().any(|tok| tok == cc) {
                return Err(format!("unsupported tcp_cc '{cc}'"));
            }
        }
    }
    Ok(())
}

fn app_limit_uci_sections(aid: u16) -> [String; 2] {
    [
        format!("sqm-npu.al_all_a{aid}"),
        format!("sqm-npu.al_any_a{aid}"),
    ]
}

pub fn handle_traffic_qos_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let path = tx_state_dir.join("qos_state.tsv");
    let mut map = load_tsv_map(&path);

    let mut enabled_opt = extract_json_bool(body, "enabled");
    let raw_profile_opt = extract_json_string(body, "profile");
    let up_bits_opt = extract_json_u64_flex(body, "upload_bit_s")
        .or_else(|| extract_json_u64_flex(body, "upload_kbps").map(|k| k.saturating_mul(1000)));
    let dn_bits_opt = extract_json_u64_flex(body, "download_bit_s")
        .or_else(|| extract_json_u64_flex(body, "download_kbps").map(|k| k.saturating_mul(1000)));
    if up_bits_opt.is_some_and(|v| v > MAX_QOS_RATE_BIT_S) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "upload_bit_s must be 0..=10000000000",
            request_id,
        );
    }
    if dn_bits_opt.is_some_and(|v| v > MAX_QOS_RATE_BIT_S) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "download_bit_s must be 0..=10000000000",
            request_id,
        );
    }
    let pcq_up_cir_opt = extract_json_u64_flex(body, "pcq_up_cir_kbps");
    let pcq_up_pir_opt = extract_json_u64_flex(body, "pcq_up_pir_kbps");
    let pcq_dn_cir_opt = extract_json_u64_flex(body, "pcq_down_cir_kbps");
    let pcq_dn_pir_opt = extract_json_u64_flex(body, "pcq_down_pir_kbps");
    for (name, val) in [
        ("pcq_up_cir_kbps", pcq_up_cir_opt),
        ("pcq_up_pir_kbps", pcq_up_pir_opt),
        ("pcq_down_cir_kbps", pcq_dn_cir_opt),
        ("pcq_down_pir_kbps", pcq_dn_pir_opt),
    ] {
        if val.is_some_and(|v| v != 0 && !(MIN_PCQ_RATE_KBPS..=MAX_PCQ_RATE_KBPS).contains(&v)) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!("{name} must be 0 or {MIN_PCQ_RATE_KBPS}..={MAX_PCQ_RATE_KBPS}"),
                request_id,
            );
        }
    }
    let autorate_opt = extract_json_bool(body, "autorate");
    let strict_q0_opt = extract_json_bool(body, "strict_q0");
    let strict_mask_opt = match extract_json_u64_flex(body, "strict_mask") {
        Some(m) if m <= 255 => Some(m as u8),
        Some(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "strict_mask must be 0..=255",
                request_id,
            );
        }
        None => None,
    };
    let tcp_cc_opt = extract_json_string(body, "tcp_cc");
    let aql_opt = extract_json_string(body, "aql_mode");
    let ecn_opt: Option<&'static str> = match extract_json_bool(body, "ecn") {
        Some(true) => Some("on"),
        Some(false) => Some("off"),
        None => match extract_json_string(body, "ecn") {
            Some(ref s) => match s.trim().to_ascii_lowercase().as_str() {
                "auto" => Some("auto"),
                "on" | "1" | "true" | "yes" => Some("on"),
                "off" | "0" | "false" | "no" => Some("off"),
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "ecn must be auto|on|off (or boolean)",
                        request_id,
                    );
                }
            },
            None => None,
        },
    };

    if let Some(ref p) = raw_profile_opt {
        if !is_valid_uci_section(p) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid qos profile", request_id);
        }
    }
    let profile_opt = raw_profile_opt.map(|p| {
        let (norm, force_en) = normalize_qos_profile_input(&p);
        if let Some(en_v) = force_en {
            enabled_opt = Some(en_v);
        }
        norm
    });
    let is_live = is_live_openwrt_host(tx_state_dir);
    if let Some(ref cc) = tcp_cc_opt {
        if let Err(e) = validate_tcp_cc(cc, None, is_live) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id);
        }
    }
    let canonical_aql_opt = match aql_opt {
        Some(ref aql) => match map_aql_mode_for_lowlat(aql) {
            Some(c) => Some(c.to_string()),
            None => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "aql_mode must be auto|balanced|lowlat|gaming|throughput",
                    request_id,
                );
            }
        },
        None => None,
    };

    let live_uci_opt = (is_live
        && (strict_mask_opt.is_some()
            || strict_q0_opt.is_some()
            || pcq_up_cir_opt.is_some()
            || pcq_up_pir_opt.is_some()
            || pcq_dn_cir_opt.is_some()
            || pcq_dn_pir_opt.is_some()))
    .then(|| parse_uci_file(Path::new("/etc/config/sqm-npu")));
    let live_global = live_uci_opt.as_deref().and_then(|secs| {
        secs.iter().find(|s| {
            s.name == "wan"
                || s.stype == "wan"
                || s.stype == "global"
                || s.stype == "sqm"
                || s.stype == "qos"
        })
    });
    for (dir, cir_opt, pir_opt, cir_key, pir_key) in [
        ("up", pcq_up_cir_opt, pcq_up_pir_opt, "pcq_up_cir_kbps", "pcq_up_pir_kbps"),
        ("down", pcq_dn_cir_opt, pcq_dn_pir_opt, "pcq_down_cir_kbps", "pcq_down_pir_kbps"),
    ] {
        if cir_opt.is_some() || pir_opt.is_some() {
            let eff_cir = cir_opt
                .or_else(|| {
                    if is_live {
                        live_global.and_then(|g| g.opt(cir_key)?.parse::<u64>().ok())
                    } else {
                        map.get(cir_key).and_then(|v| v.parse::<u64>().ok())
                    }
                })
                .unwrap_or(0);
            let eff_pir = pir_opt
                .or_else(|| {
                    if is_live {
                        live_global.and_then(|g| g.opt(pir_key)?.parse::<u64>().ok())
                    } else {
                        map.get(pir_key).and_then(|v| v.parse::<u64>().ok())
                    }
                })
                .unwrap_or(0);
            if eff_cir > 0 && eff_pir == 0 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("pcq_{dir}_pir_kbps must be > 0 when pcq_{dir}_cir_kbps > 0"),
                    request_id,
                );
            }
            if eff_pir > 0 && eff_cir > eff_pir {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("pcq_{dir}_cir_kbps must be <= pcq_{dir}_pir_kbps"),
                    request_id,
                );
            }
        }
    }
    if let Some(v) = enabled_opt {
        map.insert("enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(ref p) = profile_opt {
        map.insert("profile".to_string(), p.clone());
    }
    if let Some(up) = up_bits_opt {
        map.insert("upload_bit_s".to_string(), up.to_string());
    }
    if let Some(dn) = dn_bits_opt {
        map.insert("download_bit_s".to_string(), dn.to_string());
    }
    for (k, v_opt) in [
        ("pcq_up_cir_kbps", pcq_up_cir_opt),
        ("pcq_up_pir_kbps", pcq_up_pir_opt),
        ("pcq_down_cir_kbps", pcq_dn_cir_opt),
        ("pcq_down_pir_kbps", pcq_dn_pir_opt),
    ] {
        if let Some(v) = v_opt {
            map.insert(k.to_string(), v.to_string());
        }
    }
    if let Some(v) = autorate_opt {
        map.insert("autorate".to_string(), if v { "true" } else { "false" }.to_string());
    }
    let next_strict_mask_opt = if strict_mask_opt.is_some() || strict_q0_opt.is_some() {
        let base_mask = if let Some(m) = strict_mask_opt {
            m
        } else if is_live {
            // Live host treats UCI as authoritative; ignore any stale local TSV state.
            resolve_effective_strict_mask(live_global, &BTreeMap::new(), true)
        } else {
            // Preserve Q1..Q7 configured strict bits regardless of runtime profile (off/disabled/balanced).
            resolve_effective_strict_mask(live_global, &map, true)
        };
        let next_mask = match strict_q0_opt {
            Some(true) => base_mask | 1,
            Some(false) => base_mask & !1,
            None => base_mask,
        };
        map.remove("strict_q0");
        map.insert("strict_mask".to_string(), next_mask.to_string());
        Some(next_mask)
    } else {
        None
    };
    if let Some(ref cc) = tcp_cc_opt {
        map.insert("tcp_cc".to_string(), cc.clone());
    }
    if let Some(ref aql) = canonical_aql_opt {
        map.insert("aql_mode".to_string(), aql.clone());
    }
    if let Some(ecn) = ecn_opt {
        map.insert("ecn".to_string(), ecn.to_string());
    }

    let upload_kbps = up_bits_opt.map(|b| b / 1000);
    let download_kbps = dn_bits_opt.map(|b| b / 1000);
    let mut applied_live = false;

    if is_live {
        let mut sets: Vec<(&str, String)> = Vec::new();
        if let Some(v) = enabled_opt {
            sets.push(("sqm-npu.wan.enabled", if v { "1" } else { "0" }.to_string()));
        }
        if let Some(ref p) = profile_opt {
            if p != "off" {
                sets.push(("sqm-npu.wan.profile", p.clone()));
            }
        }
        if let Some(uk) = upload_kbps {
            sets.push(("sqm-npu.wan.upload", uk.to_string()));
        }
        if let Some(dk) = download_kbps {
            sets.push(("sqm-npu.wan.download", dk.to_string()));
        }
        if let Some(v) = autorate_opt {
            sets.push(("sqm-npu.wan.autorate", if v { "1" } else { "0" }.to_string()));
        }
        if let Some(v) = pcq_up_cir_opt {
            sets.push(("sqm-npu.wan.pcq_up_cir_kbps", v.to_string()));
        }
        if let Some(v) = pcq_up_pir_opt {
            sets.push(("sqm-npu.wan.pcq_up_pir_kbps", v.to_string()));
        }
        if let Some(v) = pcq_dn_cir_opt {
            sets.push(("sqm-npu.wan.pcq_down_cir_kbps", v.to_string()));
        }
        if let Some(v) = pcq_dn_pir_opt {
            sets.push(("sqm-npu.wan.pcq_down_pir_kbps", v.to_string()));
        }
        let live_has_strict_q0 = next_strict_mask_opt.is_some()
            && live_global.and_then(|s| s.opt("strict_q0")).is_some();
        if let Some(next_mask) = next_strict_mask_opt {
            sets.push(("sqm-npu.wan.strict_mask", next_mask.to_string()));
        }
        if let Some(ref aql) = canonical_aql_opt {
            sets.push(("sqm-npu.wan.aql_mode", aql.clone()));
        }
        if let Some(ecn) = ecn_opt {
            sets.push((
                "sqm-npu.wan.ecn_ce_mark",
                if ecn == "off" { "0" } else { "1" }.to_string(),
            ));
        }
        if !sets.is_empty() {
            let mut pkg = match UciPackage::load_or_empty(Path::new("/"), "sqm-npu") {
                Ok(p) => p,
                Err(e) => {
                    return HttpResponse::error_json(
                        500,
                        "UCI_READ_ERROR",
                        &format!("failed loading /etc/config/sqm-npu: {e}"),
                        request_id,
                    );
                }
            };
            pkg.ensure_named_section("wan", "wan");
            if live_has_strict_q0 {
                pkg.delete_option("wan", "strict_q0");
            }
            for (k, v) in &sets {
                if let Some(opt) = k.strip_prefix("sqm-npu.wan.") {
                    pkg.set("wan", opt, v);
                }
            }
            let new_raw = pkg.render();
            let bundle = TxBundle::new("qos").with_file(TxFileChange::uci(
                "sqm-npu",
                "/etc/config/sqm-npu",
                new_raw,
                0,
            ));
            let reload_arg = if enabled_opt == Some(false) { "stop" } else { "apply" };
            if let Err(err) = apply_sync_bundle(None, &bundle, |_| Ok(()), || {
                if Path::new("/usr/sbin/sqm-npu-ctl").exists() {
                    let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/sqm-npu-ctl",
                        &[reload_arg],
                        10_000,
                    )?;
                    if code != 0 {
                        let detail = stderr.trim();
                        return Err(if detail.is_empty() {
                            format!("sqm-npu-ctl {reload_arg} exited {code}")
                        } else {
                            format!("sqm-npu-ctl {reload_arg} exited {code}: {detail}")
                        });
                    }
                }
                crate::live_hw::invalidate_live_caches_for_pkg("sqm-npu");
                Ok(())
            }) {
                return err.to_http_response(request_id);
            }
        }
        if let Some(ref aql) = canonical_aql_opt {
            spawn_detached("/usr/sbin/zte-lowlat", &["set-aql", aql]);
        }
        if let Some(ref cc) = tcp_cc_opt {
            match crate::live_hw::run_cmd_capture_timeout(
                "/usr/sbin/zte-npu-status",
                &["set-tcp-cc", cc],
                5000,
            ) {
                Ok((0, _, _)) => {}
                Ok((rc, _, stderr)) => {
                    let detail = stderr.trim();
                    let msg = if detail.is_empty() {
                        format!("zte-npu-status set-tcp-cc {cc} exited {rc}")
                    } else {
                        format!("zte-npu-status set-tcp-cc {cc} exited {rc}: {detail}")
                    };
                    return HttpResponse::error_json(500, "SYSCTL_APPLY_ERROR", &msg, request_id);
                }
                Err(e) => {
                    return HttpResponse::error_json(500, "SYSCTL_APPLY_ERROR", &e, request_id);
                }
            }
        }
        // Only clear local staging TSV after live UCI commit succeeds (never write TSV beforehand).
        let _ = fs::remove_file(&path);
        applied_live = true;
    } else if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::True,
        if applied_live {
            "8-queue QoS profile committed to UCI sqm-npu and applied to NPU/lowlat/sysctl"
        } else {
            "8-queue QoS profile persisted for deterministic executor reconciliation"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    if let Some(ref p) = profile_opt {
        w.kv_str("profile", p);
    }
    if let Some(ref aql) = canonical_aql_opt {
        w.kv_str("aql_mode", aql);
    }
    if let Some(ecn) = ecn_opt {
        w.kv_str("ecn", ecn);
    }
    if let Some(uk) = upload_kbps {
        w.kv_u64("upload_kbps", uk);
    }
    if let Some(dk) = download_kbps {
        w.kv_u64("download_kbps", dk);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn app_override_uci_sec(app_id: &str) -> String {
    if !app_id.is_empty()
        && app_id.len() <= 24
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        format!("ferro_app_{app_id}")
    } else {
        format!("ferro_app_h{}", fnv1a_64_hex(app_id))
    }
}

fn normalize_qos_queue(q: &str, action: &str) -> String {
    let qt = q.trim().to_ascii_uppercase();
    if qt.len() == 2 && qt.starts_with('Q') && (b'0'..=b'7').contains(&qt.as_bytes()[1]) {
        return qt;
    }
    match action {
        "prioritize" | "priority" => "Q1".to_string(),
        "block" | "rate_limit" | "limit" => "Q7".to_string(),
        _ => "Q4".to_string(),
    }
}

#[derive(Clone, Debug)]
struct AppOverrideEntry {
    app_id: String,
    app_name: String,
    action: String,
    upload_bit_s: u64,
    download_bit_s: u64,
    reason: String,
    queue: String,
    source: &'static str,
}

fn collect_app_overrides(
    uci: &[UciSection],
    tx_state_dir: &Path,
) -> Vec<AppOverrideEntry> {
    let mut by_id: BTreeMap<String, AppOverrideEntry> = BTreeMap::new();

    // 1. Load persistent UCI `config app_limit` (native sqm-npu L7 rate limits)
    for sec in uci.iter().filter(|s| s.stype == "app_limit" && s.opt_bool("enabled", true)) {
        let Some(aid) = sec.opt("app_id").filter(|s| !s.is_empty() && *s != "0") else {
            continue;
        };
        let up_b = sec
            .opt("up_kbps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(1000);
        let dn_b = sec
            .opt("down_kbps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(1000);
        let app_name = sec
            .opt("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(aid)
            .to_string();
        by_id.insert(
            aid.to_string(),
            AppOverrideEntry {
                app_id: aid.to_string(),
                app_name,
                action: "rate_limit".to_string(),
                upload_bit_s: up_b,
                download_bit_s: dn_b,
                reason: sec.opt("name").unwrap_or("uci_app_limit").to_string(),
                queue: "Q7".to_string(),
                source: "uci",
            },
        );
    }

    // 2. Load persistent UCI `config app_rule` (FerroOS 4.0 Issue #25 overrides)
    for sec in uci.iter().filter(|s| s.stype == "app_rule" && s.opt_bool("enabled", true)) {
        let aid = sec.opt("app_id").unwrap_or(&sec.name);
        let act = sec.opt("action").unwrap_or("observe");
        if !matches!(
            act,
            "ignore" | "block" | "rate_limit" | "limit" | "prioritize" | "priority"
        ) {
            continue;
        }
        let up_b = sec
            .opt("upload_bit_s")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let dn_b = sec
            .opt("download_bit_s")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let app_name = sec
            .opt("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(aid)
            .to_string();
        by_id.insert(
            aid.to_string(),
            AppOverrideEntry {
                app_id: aid.to_string(),
                app_name,
                action: act.to_string(),
                upload_bit_s: up_b,
                download_bit_s: dn_b,
                reason: sec
                    .opt("reason")
                    .unwrap_or("operator_false_positive_override")
                    .to_string(),
                queue: sec.opt("queue").unwrap_or("").to_string(),
                source: "uci",
            },
        );
    }

    // 3. Merge runtime TSV overrides (used in synthetic sysroot tests & pending shadow state)
    for row in load_tsv_rows(&tx_state_dir.join("app_overrides.tsv")) {
        if row.len() >= 2 {
            let aid = row[0].clone();
            let app_name = row
                .get(6)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(&aid)
                .to_string();
            by_id.insert(
                aid.clone(),
                AppOverrideEntry {
                    app_id: aid,
                    app_name,
                    action: row[1].clone(),
                    upload_bit_s: row.get(2).and_then(|s| s.parse().ok()).unwrap_or(0),
                    download_bit_s: row.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
                    reason: row.get(4).cloned().unwrap_or_default(),
                    queue: row.get(5).cloned().unwrap_or_default(),
                    source: "runtime",
                },
            );
        }
    }

    by_id.into_values().collect()
}

pub fn handle_traffic_apps_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    let app_rules: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "app_rule" || s.stype == "app")
        .collect();
    let oaf_stats_path = resolve_in_sysroot(sysroot, "/tmp/sqm-oaf-stats.json");
    let oaf_raw = fs::read_to_string(&oaf_stats_path).ok();
    let overrides = collect_app_overrides(&uci, tx_state_dir);
    let override_by_key: BTreeMap<String, &AppOverrideEntry> = overrides
        .iter()
        .map(|o| (o.app_id.clone(), o))
        .collect();
    let ignored_apps: Vec<&str> = overrides
        .iter()
        .filter(|o| o.action == "ignore")
        .map(|o| o.app_id.as_str())
        .collect();

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || oaf_raw.is_some() || !overrides.is_empty(),
        HwProgrammed::NotApplicable,
        "DNS/SNI/narrow-port app classification & Issue #25 manual override table",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("classification_mode", "dns_nftset_sni_narrow_port");
    w.kv_bool("heavy_software_dpi_enabled", false);
    w.kv_str("signature_audit", "issue_25_wide_udp_removed");
    w.key_arr("apps");
    for r in &app_rules {
        let aid = r.opt("app_id").unwrap_or(&r.name);
        let nm = r.opt("name").unwrap_or(&r.name);
        let base_action = r.opt("action").unwrap_or("observe");
        let base_queue = r.opt("queue").unwrap_or("Q4");
        let ov = override_by_key
            .get(aid)
            .or_else(|| override_by_key.get(nm))
            .copied();
        let override_action = ov.map(|o| o.action.as_str()).unwrap_or("");
        let ignored = override_action == "ignore" || base_action == "ignore";
        let eff_action = if !override_action.is_empty() {
            override_action
        } else {
            base_action
        };
        let eff_queue = ov
            .filter(|o| !o.queue.is_empty())
            .map(|o| o.queue.as_str())
            .unwrap_or(base_queue);

        w.begin_obj();
        w.kv_str("app_id", aid);
        w.kv_str("name", nm);
        w.kv_str("category", r.opt("category").unwrap_or("custom"));
        w.kv_str("action", eff_action);
        w.kv_str("queue", eff_queue);
        w.kv_str("match_source", r.opt("match_source").unwrap_or("dns_nftset"));
        w.kv_bool("ignored", ignored);
        w.kv_str("override_action", override_action);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("overrides");
    for ov in &overrides {
        w.begin_obj();
        w.kv_str("app_id", &ov.app_id);
        w.kv_str("app_name", &ov.app_name);
        w.kv_str("action", &ov.action);
        w.kv_bool("ignored", ov.action == "ignore");
        w.kv_u64("upload_bit_s", ov.upload_bit_s);
        w.kv_u64("download_bit_s", ov.download_bit_s);
        w.kv_str("reason", &ov.reason);
        w.kv_str("queue", &ov.queue);
        w.kv_str("source", ov.source);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("ignored_apps");
    for id in &ignored_apps {
        w.val_str(id);
    }
    w.end_arr();
    let sqm_live = crate::live_hw::fetch_sqm_status_json(sysroot);
    w.kv_bool("oaf_runtime_stats_present", oaf_raw.is_some() || sqm_live.is_some());
    if let Some(ref sqm_json) = sqm_live {
        w.kv_raw("sqm_live", sqm_json);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Resolve a numeric OAF `app_id` directly (`"5018"` / `"oaf:5018"`) or by looking up
/// application name (e.g. `"抖音"`, `"影音流媒 · 抖音"`) in `oaf.db`.
fn resolve_oaf_app_id(sysroot: Option<&Path>, raw: &str) -> Option<(u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("oaf:")
        .or_else(|| trimmed.strip_prefix("app:"))
        .unwrap_or(trimmed);
    let db_path = resolve_in_sysroot(sysroot, ZTE_OAF_DB_DEFAULT_PATH);
    let db_bytes = fs::read(&db_path).ok();
    let db = db_bytes.as_deref().and_then(|b| ZoafDb::from_bytes(b).ok());

    if let Ok(aid) = stripped.parse::<u16>() {
        if aid > 0 {
            let name = db
                .as_ref()
                .and_then(|d| {
                    d.apps()
                        .iter()
                        .find(|m| m.app_id == aid)
                        .map(|m| d.str_at(m.name).to_string())
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| aid.to_string());
            return Some((aid, name));
        }
    }

    let db = db?;
    let short_needle = trimmed
        .rsplit_once('·')
        .map(|(_, r)| r.trim())
        .unwrap_or(trimmed);
    for meta in db.apps() {
        if meta.app_id == 0 {
            continue;
        }
        let name = db.str_at(meta.name).trim();
        if name.eq_ignore_ascii_case(trimmed) || name.eq_ignore_ascii_case(short_needle) {
            return Some((meta.app_id, name.to_string()));
        }
    }
    None
}

fn apply_live_traffic_app_override(
    app_id: &str,
    numeric_aid: Option<u16>,
    display_name: &str,
    action: &str,
    up_bit_s: u64,
    dn_bit_s: u64,
    reason: &str,
    queue: &str,
) -> Result<i32, String> {
    let sec = app_override_uci_sec(app_id);
    let up_kbps = (up_bit_s.saturating_add(999)) / 1000;
    let dn_kbps = (dn_bit_s.saturating_add(999)) / 1000;
    let label = if display_name.is_empty() { app_id } else { display_name };

    let mut pkg = UciPackage::load_or_empty(Path::new("/"), "sqm-npu")
        .map_err(|e| format!("load /etc/config/sqm-npu: {e}"))?;

    if action == "clear" {
        pkg.delete_section(&sec);
        if let Some(aid) = numeric_aid {
            for key in app_limit_uci_sections(aid) {
                if let Some(sname) = key.strip_prefix("sqm-npu.") {
                    pkg.delete_section(sname);
                }
            }
        }
        let new_raw = pkg.render();
        let bundle = TxBundle::new("qos").with_file(TxFileChange::uci(
            "sqm-npu",
            "/etc/config/sqm-npu",
            new_raw,
            0,
        ));
        let mut exit_code = 0i32;
        apply_sync_bundle(None, &bundle, |_| Ok(()), || {
            if let Some(aid) = numeric_aid {
                if Path::new("/usr/sbin/sqm-npu-ctl").exists() {
                    let target = format!("app:{aid}");
                    let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/sqm-npu-ctl",
                        &["app-limit", "del", &target, "any"],
                        3000,
                    )?;
                    exit_code = code;
                    if code != 0 {
                        return Err(format!(
                            "sqm-npu-ctl app-limit del {target} exited {code}: {}",
                            stderr.trim()
                        ));
                    }
                }
            }
            spawn_detached("/usr/sbin/sqm-npu-ctl", &["apply"]);
            Ok(())
        })
        .map_err(|e| e.message)?;
        return Ok(exit_code);
    }

    let eff_queue = normalize_qos_queue(queue, action);
    pkg.ensure_named_section("app_rule", &sec);
    pkg.set(&sec, "enabled", "1");
    pkg.set(&sec, "app_id", app_id);
    pkg.set(&sec, "name", label);
    pkg.set(&sec, "action", action);
    pkg.set(&sec, "queue", &eff_queue);
    pkg.set(&sec, "upload_bit_s", &up_bit_s.to_string());
    pkg.set(&sec, "download_bit_s", &dn_bit_s.to_string());
    pkg.set(&sec, "reason", reason);

    if let Some(aid) = numeric_aid {
        let [lsec_key, legacy_key] = app_limit_uci_sections(aid);
        let lsec = lsec_key.strip_prefix("sqm-npu.").unwrap_or(&lsec_key);
        let legacy = legacy_key.strip_prefix("sqm-npu.").unwrap_or(&legacy_key);
        if matches!(action, "rate_limit" | "limit") && (up_kbps > 0 || dn_kbps > 0) {
            pkg.delete_section(legacy);
            pkg.ensure_named_section("app_limit", lsec);
            pkg.set(lsec, "enabled", "1");
            pkg.set(lsec, "app_id", &aid.to_string());
            pkg.set(lsec, "cat_id", "0");
            pkg.set(lsec, "mac", "");
            pkg.set(lsec, "up_kbps", &up_kbps.to_string());
            pkg.set(lsec, "down_kbps", &dn_kbps.to_string());
            pkg.set(lsec, "name", label);
        } else {
            pkg.delete_section(lsec);
            pkg.delete_section(legacy);
        }
    }

    let new_raw = pkg.render();
    let bundle = TxBundle::new("qos").with_file(TxFileChange::uci(
        "sqm-npu",
        "/etc/config/sqm-npu",
        new_raw,
        0,
    ));
    let mut exit_code = 0i32;
    apply_sync_bundle(None, &bundle, |_| Ok(()), || {
        if let Some(aid) = numeric_aid {
            if Path::new("/usr/sbin/sqm-npu-ctl").exists() {
                let target = format!("app:{aid}");
                let (code, _, stderr) =
                    if matches!(action, "rate_limit" | "limit") && (up_kbps > 0 || dn_kbps > 0) {
                        let up_s = up_kbps.to_string();
                        let dn_s = dn_kbps.to_string();
                        crate::live_hw::run_cmd_capture_timeout(
                            "/usr/sbin/sqm-npu-ctl",
                            &["app-limit", "set", &target, "any", &up_s, &dn_s, label],
                            3000,
                        )?
                    } else {
                        crate::live_hw::run_cmd_capture_timeout(
                            "/usr/sbin/sqm-npu-ctl",
                            &["app-limit", "del", &target, "any"],
                            3000,
                        )?
                    };
                exit_code = code;
                if code != 0 {
                    return Err(format!(
                        "sqm-npu-ctl app-limit ({target}) exited {code}: {}",
                        stderr.trim()
                    ));
                }
            }
        }
        // Always re-apply SQM/nft rules (including when switching block -> ignore).
        spawn_detached("/usr/sbin/sqm-npu-ctl", &["apply"]);
        Ok(())
    })
    .map_err(|e| e.message)?;
    Ok(exit_code)
}

pub fn handle_traffic_apps_override(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    is_delete: bool,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let raw_app_id = req
        .query_param("app_id")
        .map(|s| s.to_string())
        .or_else(|| extract_json_str_flex(body, "app_id"))
        .or_else(|| extract_json_string(body, "app_name"))
        .unwrap_or_default();
    let raw_app_id = clean_tsv_cell(&raw_app_id);
    if raw_app_id.is_empty() || !is_valid_uci_value(&raw_app_id) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing or invalid app_id", request_id);
    }
    let resolved = resolve_oaf_app_id(None, &raw_app_id);
    let numeric_aid = resolved.as_ref().map(|(id, _)| *id);
    let app_id = numeric_aid
        .map(|id| id.to_string())
        .unwrap_or_else(|| raw_app_id.clone());
    let display_name = extract_json_string(body, "app_name")
        .map(|s| clean_tsv_cell(&s))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            resolved
                .as_ref()
                .map(|(_, n)| clean_tsv_cell(n))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| raw_app_id.clone());
    let action = if is_delete {
        "clear".to_string()
    } else {
        extract_json_string(body, "action").unwrap_or_else(|| "ignore".to_string())
    };
    if !matches!(
        action.as_str(),
        "ignore" | "block" | "rate_limit" | "limit" | "prioritize" | "priority" | "clear"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be one of ignore|block|rate_limit|prioritize|clear",
            request_id,
        );
    }
    let up = extract_json_u64_flex(body, "upload_bit_s")
        .or_else(|| extract_json_u64_flex(body, "up_kbps").map(|k| k.saturating_mul(1000)))
        .unwrap_or(0);
    let dn = extract_json_u64_flex(body, "download_bit_s")
        .or_else(|| extract_json_u64_flex(body, "down_kbps").map(|k| k.saturating_mul(1000)))
        .unwrap_or(0);
    if up > MAX_APP_LIMIT_BIT_S || dn > MAX_APP_LIMIT_BIT_S {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "app rate limit must be 0..=2500 Mbps (2500000 kbps)",
            request_id,
        );
    }
    let reason = clean_tsv_cell(
        &extract_json_string(body, "reason")
            .unwrap_or_else(|| "operator_false_positive_override".to_string()),
    );
    let queue = normalize_qos_queue(&extract_json_string(body, "queue").unwrap_or_default(), &action);
    if !is_valid_uci_value(&reason) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid reason", request_id);
    }

    let path = tx_state_dir.join("app_overrides.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        first != Some(app_id.as_str()) && first != Some(raw_app_id.as_str())
    });
    if action != "clear" {
        rows.push(vec![
            app_id.clone(),
            action.clone(),
            up.to_string(),
            dn.to_string(),
            reason.clone(),
            queue.clone(),
            display_name.clone(),
        ]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let mut applied_live = false;
    let mut exit_code = 0i32;
    if is_live_openwrt_host(tx_state_dir) {
        match apply_live_traffic_app_override(
            &app_id,
            numeric_aid,
            &display_name,
            &action,
            up,
            dn,
            &reason,
            &queue,
        ) {
            Ok(rc) => {
                exit_code = rc;
                let _ = fs::remove_file(&path);
                applied_live = true;
            }
            Err(e) => return HttpResponse::error_json(502, "SQM_APP_LIMIT_ERROR", &e, request_id),
        }
    }

    let receipt = build_write_receipt(
        board,
        if applied_live && action != "ignore" && numeric_aid.is_some() {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if applied_live {
            format!("app override {app_id} -> {action} committed to UCI sqm-npu and applied (exit={exit_code})")
        } else {
            format!("app override {app_id} -> {action} persisted (Issue #25 false-positive guard)")
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("app_id", &app_id);
    if let Some(aid) = numeric_aid {
        w.kv_u64("resolved_app_id", aid as u64);
    } else {
        w.kv_null("resolved_app_id");
    }
    w.kv_str("app_name", &display_name);
    w.kv_str("action", &action);
    w.kv_str("queue", &queue);
    w.kv_bool("ignored", action == "ignore");
    w.kv_bool("applied_live", applied_live);
    w.kv_i64("exit_code", exit_code as i64);
    w.kv_u64("override_count", rows.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_traffic_lowlat(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    let fw = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let wan = sqm_uci
        .iter()
        .find(|s| s.stype == "wan" || s.stype == "global" || s.stype == "sqm" || s.stype == "qos");
    let enabled = wan.map(|s| s.opt_bool("enabled", false)).unwrap_or(false);
    let profile = wan.and_then(|s| s.opt("profile")).unwrap_or("smart");
    let raw_aql = wan.and_then(|s| s.opt("aql_mode")).unwrap_or("auto");
    let aql_mode = map_aql_mode_for_lowlat(raw_aql).unwrap_or("auto");
    let fullcone = fw
        .iter()
        .find(|s| s.stype == "defaults")
        .map(|d| d.opt_bool("fullcone", false))
        .unwrap_or(false);
    let tcp_cc = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_congestion_control",
    ))
    .unwrap_or_else(|| "cubic".to_string());
    let lowlat_live = crate::live_hw::fetch_lowlat_status_json(sysroot);

    let receipt = build_read_receipt(
        board,
        !sqm_uci.is_empty() || !fw.is_empty() || lowlat_live.is_some(),
        HwProgrammed::NotApplicable,
        "low-latency TCP CC / FullCone / SQM AQL state",
    );
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("profile", profile);
    w.kv_str("aql_mode", aql_mode);
    w.kv_str("tcp_cc", &tcp_cc);
    w.kv_bool("fullcone_nat", fullcone);
    if let Some(ref lj) = lowlat_live {
        w.kv_raw("lowlat_live", lj);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_traffic_routing_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    let name = extract_json_string(body, "name").unwrap_or_else(|| "pbr_rule".to_string());
    let target_wan = extract_json_string(body, "target_wan")
        .or_else(|| extract_json_string(body, "wan"))
        .unwrap_or_else(|| "wan0".to_string());
    let match_expr = extract_json_string(body, "match")
        .or_else(|| extract_json_string(body, "domain"))
        .or_else(|| extract_json_string(body, "cidr"))
        .unwrap_or_else(|| "default".to_string());

    let path = tx_state_dir.join("policy_routing.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
    if action != "delete" {
        rows.push(vec![name.clone(), target_wan.clone(), match_expr.clone()]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        if action == "delete" {
            format!("PBR rule '{name}' removed from disjoint meta-mark plane")
        } else {
            format!("PBR rule '{name}' -> {target_wan} staged on disjoint meta-mark plane")
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", &action);
    w.kv_str("name", &name);
    w.kv_str("target_wan", &target_wan);
    w.kv_str("match", &match_expr);
    w.kv_str("mark_plane", "meta_mark_0x000000ff_disjoint_from_sqm_ct_mark");
    w.kv_u64("rule_count", rows.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::super::shared::test_support::{make_req, resp_body, temp_dir};
    use super::super::wireless::{handle_wireless_state_post, MESH_SYNC_UBUS_ARGS};
    use super::*;

    #[test]
    fn issue25_app_override_annotates_ignored_and_merges_uci_and_mesh_sync_all_args() {
        let dir = temp_dir("i25_apps_mesh");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config app_rule 'r_val'\n\
             \toption app_id '5018'\n\
             \toption name '无畏契约'\n\
             \toption category 'game'\n\
             \toption action 'observe'\n\
             \toption queue 'Q1'\n\
             config app_rule 'ferro_app_5002'\n\
             \toption enabled '1'\n\
             \toption app_id '5002'\n\
             \toption name '和平精英'\n\
             \toption action 'prioritize'\n\
             \toption queue 'Q0'\n\
             config app_limit 'al_all_a5515'\n\
             \toption enabled '1'\n\
             \toption app_id '5515'\n\
             \toption up_kbps '10000'\n\
             \toption down_kbps '50000'\n\
             \toption name '小米服务'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // Mark 5018 ignored via POST /api/traffic/apps/override
        let ov_ign = handle_traffic_apps_override(
            &make_req("{\"app_id\":\"5018\",\"action\":\"ignore\",\"reason\":\"iot_false_positive\"}"),
            &tx,
            &board,
            false,
            "ov-1",
        );
        assert_eq!(ov_ign.status, 200, "{}", resp_body(&ov_ign));
        assert!(resp_body(&ov_ign).contains("\"ignored\":true"));

        // GET /api/traffic/apps must annotate 5018 as ignored, surface ignored_apps, and merge UCI rules
        let apps = resp_body(&handle_traffic_apps_get(Some(&sys), &tx, &board));
        assert!(apps.contains("\"app_id\":\"5018\""), "{apps}");
        assert!(apps.contains("\"ignored\":true"), "{apps}");
        assert!(apps.contains("\"override_action\":\"ignore\""), "{apps}");
        assert!(apps.contains("\"ignored_apps\":[\"5018\"]"), "{apps}");
        assert!(
            apps.contains("\"app_id\":\"5002\",\"app_name\":\"和平精英\",\"action\":\"prioritize\""),
            "{apps}"
        );
        assert!(
            apps.contains("\"app_id\":\"5515\",\"app_name\":\"小米服务\",\"action\":\"rate_limit\""),
            "{apps}"
        );
        assert!(apps.contains("\"download_bit_s\":50000000"), "{apps}");

        // Chinese app_id gets deterministic safe UCI section name
        let zh_sec = app_override_uci_sec("抖音");
        assert!(is_valid_uci_section(&zh_sec), "invalid uci sec: {zh_sec}");
        assert_eq!(app_override_uci_sec("5018"), "ferro_app_5018");

        // Mesh sync_all ubus dispatch invariant (#847)
        assert_eq!(MESH_SYNC_UBUS_ARGS, &["call", "zte.mesh", "sync_all"]);
        let m_sync = handle_wireless_state_post(
            "mesh",
            &make_req("{\"action\":\"sync\"}"),
            &tx,
            &board,
            "ms-1",
        );
        assert_eq!(m_sync.status, 200, "{}", resp_body(&m_sync));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_qos_smart_profile_aql_roundtrip_and_apps_override_numeric_id() {
        let dir = temp_dir("v420_qos_apps");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // "balanced" MUST map to "smart" (never disabling SQM/OAF); "lowlat" normalizes to "gaming"
        let r_bal = handle_traffic_qos_set(
            &make_req(r#"{"profile":"balanced","aql_mode":"lowlat","upload_bit_s":100000000,"download_bit_s":1000000000}"#),
            &tx,
            &board,
            "q-bal",
        );
        assert_eq!(r_bal.status, 200, "{}", resp_body(&r_bal));
        let q_get = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(q_get.contains(r#""enabled":true"#), "{q_get}");
        assert!(q_get.contains(r#""profile":"smart""#), "{q_get}");
        assert!(q_get.contains(r#""aql_mode":"gaming""#), "{q_get}");

        // Explicit "off" disables SQM
        let r_off = handle_traffic_qos_set(
            &make_req(r#"{"profile":"off"}"#),
            &tx,
            &board,
            "q-off",
        );
        assert_eq!(r_off.status, 200, "{}", resp_body(&r_off));
        let q_off = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(q_off.contains(r#""enabled":false"#), "{q_off}");
        assert!(q_off.contains(r#""profile":"off""#), "{q_off}");

        // Numeric JSON app_id (unquoted integer) accepted in /api/traffic/apps/override
        let r_ov = handle_traffic_apps_override(
            &make_req(r#"{"app_id":5002,"action":"prioritize","queue":"Q0"}"#),
            &tx,
            &board,
            false,
            "ov-num",
        );
        assert_eq!(r_ov.status, 200, "{}", resp_body(&r_ov));
        assert!(resp_body(&r_ov).contains(r#""app_id":"5002""#), "{}", resp_body(&r_ov));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pr433_qos_validation_pcq_rate_clamp_and_strict_mask_only_write() {
        let dir = temp_dir("pr433_qos");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // Rate > 10 Gbps rejected with 400
        let r_over_up = handle_traffic_qos_set(
            &make_req(r#"{"upload_bit_s":10000000001}"#),
            &tx,
            &board,
            "r-up",
        );
        assert_eq!(r_over_up.status, 400, "{}", resp_body(&r_over_up));
        let r_over_dn = handle_traffic_qos_set(
            &make_req(r#"{"download_kbps":10000001}"#),
            &tx,
            &board,
            "r-dn",
        );
        assert_eq!(r_over_dn.status, 400, "{}", resp_body(&r_over_dn));

        // PCQ CIR>0 with PIR==0 and CIR>PIR rejected with 400
        assert_eq!(
            handle_traffic_qos_set(&make_req(r#"{"pcq_up_cir_kbps":1000,"pcq_up_pir_kbps":0}"#), &tx, &board, "p1").status,
            400
        );
        assert_eq!(
            handle_traffic_qos_set(&make_req(r#"{"pcq_up_cir_kbps":6000,"pcq_up_pir_kbps":5000}"#), &tx, &board, "p2").status,
            400
        );
        assert_eq!(
            handle_traffic_qos_set(&make_req(r#"{"pcq_down_cir_kbps":1000}"#), &tx, &board, "p3").status,
            400
        );
        assert_eq!(
            handle_traffic_qos_set(
                &make_req(r#"{"pcq_up_cir_kbps":1000,"pcq_up_pir_kbps":5000,"pcq_down_cir_kbps":2000,"pcq_down_pir_kbps":10000}"#),
                &tx,
                &board,
                "p4"
            ).status,
            200
        );

        // Partial update violating persisted PIR rejected with 400
        assert_eq!(
            handle_traffic_qos_set(&make_req(r#"{"pcq_down_cir_kbps":20000}"#), &tx, &board, "p5").status,
            400
        );

        // strict_q0 write persists strict_mask only (never writes strict_q0 back) and clears legacy strict_q0
        let tsv_path = tx.join("qos_state.tsv");
        let mut stale = load_tsv_map(&tsv_path);
        stale.insert("strict_q0".to_string(), "true".to_string());
        stale.insert("profile".to_string(), "off".to_string());
        save_tsv_map(&tsv_path, &stale).unwrap();
        let r_sq = handle_traffic_qos_set(&make_req(r#"{"strict_q0":false}"#), &tx, &board, "sq-1");
        assert_eq!(r_sq.status, 200, "{}", resp_body(&r_sq));
        let saved = load_tsv_map(&tsv_path);
        assert!(!saved.contains_key("strict_q0"), "{saved:?}");
        assert_eq!(saved.get("strict_mask").map(String::as_str), Some("0"));

        // GET clamps corrupted >10 Gbps values in UCI/TSV
        let mut big = load_tsv_map(&tsv_path);
        big.insert("upload_bit_s".to_string(), "25000000000".to_string());
        big.insert("download_bit_s".to_string(), "99000000000".to_string());
        save_tsv_map(&tsv_path, &big).unwrap();
        let got = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(got.contains(r#""upload_bit_s":10000000000"#), "{got}");
        assert!(got.contains(r#""download_bit_s":10000000000"#), "{got}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex3_area3_strict_mask_preserved_on_disable_and_pcq_floor() {
        let dir = temp_dir("codex3_a3_qos");
        let tx = dir.join("tx");
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let tsv_path = tx.join("qos_state.tsv");

        // Existing strict_mask=6 (Q1|Q2); submitting {"profile":"off","strict_q0":false}
        // must preserve bits 1..=7 (strict_mask=6).
        let mut init = BTreeMap::new();
        init.insert("profile".to_string(), "smart".to_string());
        init.insert("strict_mask".to_string(), "6".to_string());
        save_tsv_map(&tsv_path, &init).unwrap();
        let r1 = handle_traffic_qos_set(
            &make_req(r#"{"profile":"off","strict_q0":false}"#),
            &tx,
            &board,
            "sm-1",
        );
        assert_eq!(r1.status, 200, "{}", resp_body(&r1));
        assert_eq!(load_tsv_map(&tsv_path).get("strict_mask").map(String::as_str), Some("6"));

        // Toggling strict_q0=true while profile=disabled flips only bit 0 (6 -> 7).
        let r2 = handle_traffic_qos_set(
            &make_req(r#"{"profile":"disabled","strict_q0":true}"#),
            &tx,
            &board,
            "sm-2",
        );
        assert_eq!(r2.status, 200, "{}", resp_body(&r2));
        assert_eq!(load_tsv_map(&tsv_path).get("strict_mask").map(String::as_str), Some("7"));

        // Clearing strict_q0 while profile=balanced flips only bit 0 (7 -> 6).
        let r3 = handle_traffic_qos_set(
            &make_req(r#"{"profile":"balanced","strict_q0":false}"#),
            &tx,
            &board,
            "sm-3",
        );
        assert_eq!(r3.status, 200, "{}", resp_body(&r3));
        assert_eq!(load_tsv_map(&tsv_path).get("strict_mask").map(String::as_str), Some("6"));

        // PCQ floor enforces 0 or 64..=10_000_000 kbps.
        assert_eq!(
            handle_traffic_qos_set(
                &make_req(r#"{"pcq_up_cir_kbps":10,"pcq_up_pir_kbps":30}"#),
                &tx,
                &board,
                "pf-1",
            )
            .status,
            400
        );
        assert_eq!(
            handle_traffic_qos_set(
                &make_req(r#"{"pcq_down_cir_kbps":0,"pcq_down_pir_kbps":63}"#),
                &tx,
                &board,
                "pf-2",
            )
            .status,
            400
        );
        assert_eq!(
            handle_traffic_qos_set(
                &make_req(r#"{"pcq_up_cir_kbps":64,"pcq_up_pir_kbps":64}"#),
                &tx,
                &board,
                "pf-3",
            )
            .status,
            200
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn qos_balanced_not_masked_ecn_roundtrip_lowlat_and_app_limit_2500_cap() {
        let dir = temp_dir("qos_ecn_ll_cap");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\
             \toption enabled '1'\n\
             \toption profile 'balanced'\n\
             \toption aql_mode 'gaming'\n\
             \toption ecn_ce_mark '0'\n",
        )
        .unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // GET must expose real profile='balanced' (not masked as 'smart') and ecn='off'
        let got = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(got.contains(r#""profile":"balanced""#), "{got}");
        assert!(got.contains(r#""ecn":"off""#), "{got}");
        assert!(got.contains(r#""strict_q0":false"#), "{got}");

        // GET /api/traffic/lowlat reads /etc/config/sqm-npu instead of non-existent zte_lowlat
        let ll = resp_body(&handle_traffic_lowlat(Some(&sys), &board));
        assert!(ll.contains(r#""enabled":true"#), "{ll}");
        assert!(ll.contains(r#""profile":"balanced""#), "{ll}");
        assert!(ll.contains(r#""aql_mode":"gaming""#), "{ll}");

        // POST /api/traffic/qos wires ecn and rejects invalid ecn
        assert_eq!(
            handle_traffic_qos_set(&make_req(r#"{"ecn":"bogus"}"#), &tx, &board, "ecn-bad").status,
            400
        );
        assert_eq!(
            handle_traffic_qos_set(&make_req(r#"{"ecn":"on"}"#), &tx, &board, "ecn-on").status,
            200
        );
        assert!(resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board)).contains(r#""ecn":"on""#));

        // POST /api/traffic/apps/override enforces 0..=2500 Mbps and doesn't claim hw_programmed=true for unknown app
        let over = handle_traffic_apps_override(
            &make_req(r#"{"app_id":"5002","action":"rate_limit","download_bit_s":2500000001}"#),
            &tx,
            &board,
            false,
            "ov-over",
        );
        assert_eq!(over.status, 400, "{}", resp_body(&over));
        let ok_cap = handle_traffic_apps_override(
            &make_req(r#"{"app_id":"unknown_app_xyz","action":"rate_limit","download_bit_s":2500000000}"#),
            &tx,
            &board,
            false,
            "ov-ok",
        );
        assert_eq!(ok_cap.status, 200, "{}", resp_body(&ok_cap));
        assert!(!resp_body(&ok_cap).contains(r#""hw_programmed":"true""#), "{}", resp_body(&ok_cap));

        // Legacy al_any_a{aid} is deleted alongside al_all_a{aid}
        assert_eq!(
            app_limit_uci_sections(5002),
            [
                "sqm-npu.al_all_a5002".to_string(),
                "sqm-npu.al_any_a5002".to_string(),
            ]
        );

        // tcp_cc availability check uses sysroot when provided and skips host /proc in offline tests
        assert!(validate_tcp_cc("bbr", None, false).is_ok());
        fs::create_dir_all(sys.join("proc/sys/net/ipv4")).unwrap();
        fs::write(
            sys.join("proc/sys/net/ipv4/tcp_available_congestion_control"),
            "cubic reno\n",
        )
        .unwrap();
        assert!(validate_tcp_cc("bbr", Some(&sys), false).is_err());
        assert!(validate_tcp_cc("cubic", Some(&sys), false).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue43_traffic_apps_overrides_include_app_name_for_uci_and_runtime() {
        let dir = temp_dir("i43_apps_override_name");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config app_rule 'ferro_app_5002'\n\
             \toption enabled '1'\n\
             \toption app_id '5002'\n\
             \toption name '和平精英'\n\
             \toption action 'prioritize'\n\
             \toption queue 'Q1'\n\
             config app_rule 'ferro_app_5003'\n\
             \toption enabled '1'\n\
             \toption app_id '5003'\n\
             \toption action 'block'\n\
             \toption queue 'Q7'\n\
             config app_limit 'al_all_a5515'\n\
             \toption enabled '1'\n\
             \toption app_id '5515'\n\
             \toption up_kbps '5000'\n\
             \toption down_kbps '20000'\n\
             \toption name '小米服务'\n\
             config app_limit 'al_all_a5516'\n\
             \toption enabled '1'\n\
             \toption app_id '5516'\n\
             \toption up_kbps '1000'\n\
             \toption down_kbps '2000'\n",
        )
        .unwrap();

        // Seed a legacy 6-column runtime TSV row (without app_name) to verify backwards-compatible fallback.
        fs::write(
            tx.join("app_overrides.tsv"),
            "5099\tblock\t0\t0\tlegacy_row\tQ7\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // Persist a runtime override with explicit app_name (7th TSV column).
        let ov_rt = handle_traffic_apps_override(
            &make_req(
                r#"{"app_id":"5020","app_name":"抖音","action":"rate_limit","download_bit_s":10000000,"queue":"Q6"}"#,
            ),
            &tx,
            &board,
            false,
            "i43-rt",
        );
        assert_eq!(ov_rt.status, 200, "{}", resp_body(&ov_rt));

        let apps = resp_body(&handle_traffic_apps_get(Some(&sys), &tx, &board));
        // UCI app_rule with name and fallback without name
        assert!(
            apps.contains(r#"{"app_id":"5002","app_name":"和平精英","action":"prioritize""#),
            "{apps}"
        );
        assert!(
            apps.contains(r#"{"app_id":"5003","app_name":"5003","action":"block""#),
            "{apps}"
        );
        // UCI app_limit with name and fallback without name
        assert!(
            apps.contains(r#"{"app_id":"5515","app_name":"小米服务","action":"rate_limit""#),
            "{apps}"
        );
        assert!(
            apps.contains(r#"{"app_id":"5516","app_name":"5516","action":"rate_limit""#),
            "{apps}"
        );
        // Runtime override with 7th TSV column app_name and legacy 6-column fallback
        assert!(
            apps.contains(r#"{"app_id":"5020","app_name":"抖音","action":"rate_limit""#),
            "{apps}"
        );
        assert!(
            apps.contains(r#"{"app_id":"5099","app_name":"5099","action":"block""#),
            "{apps}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
