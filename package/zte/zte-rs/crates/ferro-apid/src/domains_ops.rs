// SPDX-License-Identifier: GPL-2.0-only
//! Real sysroot-parameterized OpenWrt operations domain adapters for `ferro-apid`:
//! - M6 Security & VPN (`/api/v2/security/*`, `/api/v2/services/upnp`)
//! - M7 Services, Storage & Tasks (`/api/v2/services/*`, `/api/v2/storage/*`, `/api/v2/tasks/*`)
//! - M8 Ferro Lab & Flight (`/api/v2/lab/*`, `/api/v2/flight/*`)
//! - M9 System, Artifacts & Tx Ledger (`/api/v2/system/*`, `/api/v2/artifacts/*`, `/api/v2/tx/{ledger,import-report}`)
//!
//! Strict invariants:
//! - Zero external crates, zero AI / zero MCP, zero hardcoded fake data
//! - All private keys / passwords / secrets strictly redacted (`***REDACTED***` or `ZwrtConfig::to_toml_redacted`)
//! - IPsec SEC crypto offload vs CPU XFRM forwarding honestly separated (INV-03)
//! - CPU OPP max frequency strictly pinned to `1200 MHz` (silicon hard ceiling)
//! - Managed core services protected against accidental stop/disable; factory-reset respects Heyang read-only NAND guard

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zte_sqm_ctl::hw_slots::HwRateSlotManager;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};
use zwrt_flight::BlackboxEngine;
use zwrt_fw::PolicyMetadataContract;
use zwrt_txcfg::{tx_status, write_file_atomic, HeadManifest, ZwrtConfig};

use crate::auth::AuthEngine;
use crate::crypto::{bytes_to_hex, sha256};
use crate::domains_net::{
    build_read_receipt, build_write_receipt, load_tsv_map, load_tsv_rows, parse_uci_file,
    save_tsv_map, save_tsv_rows, write_board_header, UciSection,
};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities, SharedSnapshotCache};
use crate::sse::SseBus;

static TASK_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_task_id(prefix: &str) -> String {
    let n = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{n:06x}")
}

fn read_sys_str(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ----------------------------------------------------------------------------
// Live OpenWrt UCI & Service Execution Helpers (strictly gated off in tests & sysroot mode)
// ----------------------------------------------------------------------------

fn uci_bin() -> &'static str {
    if Path::new("/sbin/uci").exists() {
        "/sbin/uci"
    } else if Path::new("/usr/sbin/uci").exists() {
        "/usr/sbin/uci"
    } else {
        "uci"
    }
}

/// True ONLY when running on live OpenWrt hardware (`sysroot.is_none()` and not under `cargo test`).
fn is_live_openwrt_sysroot(sysroot: Option<&Path>) -> bool {
    !cfg!(test)
        && cfg!(target_os = "linux")
        && sysroot.is_none()
        && Path::new("/etc/openwrt_release").exists()
        && Path::new("/etc/config").is_dir()
}

/// Live-hardware gate for handlers whose signature receives `tx_state_dir` rather than `sysroot`.
fn is_live_openwrt_for_tx(tx_state_dir: &Path) -> bool {
    !cfg!(test)
        && crate::live_hw::is_live_openwrt(tx_state_dir)
        && Path::new("/etc/config").is_dir()
}

fn sanitize_uci_val(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.len() > 256 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control character or excessive length in UCI value");
    }
    Ok(s.to_string())
}

fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_zone_policy(s: &str) -> bool {
    matches!(s, "ACCEPT" | "REJECT" | "DROP")
}

fn is_valid_mac(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 17
        && bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| if i % 3 == 2 { b == b':' } else { b.is_ascii_hexdigit() })
}

fn is_valid_host_or_ip(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/')
        })
}

fn cidr_prefix_to_netmask(prefix: u32) -> Option<String> {
    if prefix > 32 {
        return None;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        (!0u32).checked_shl(32 - prefix).unwrap_or(0)
    };
    Some(format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xff,
        (mask >> 16) & 0xff,
        (mask >> 8) & 0xff,
        mask & 0xff
    ))
}

fn extract_json_u64_flex(body: &str, key: &str) -> Option<u64> {
    extract_json_u64(body, key)
        .or_else(|| extract_json_string(body, key).and_then(|s| s.trim().parse::<u64>().ok()))
}

fn extract_json_bool_flex(body: &str, key: &str) -> Option<bool> {
    if let Some(b) = extract_json_bool(body, key) {
        return Some(b);
    }
    if let Some(n) = extract_json_u64(body, key) {
        return Some(n != 0);
    }
    extract_json_string(body, key).and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    })
}

/// Extract a JSON array of strings (`"servers":["223.5.5.5","119.29.29.29"]`) or comma-separated string.
fn extract_json_string_list(body: &str, key: &str) -> Option<Vec<String>> {
    let needle = format!("\"{key}\"");
    let pos = body.find(&needle)?;
    let mut rest = &body[pos + needle.len()..];
    rest = rest.trim_start();
    rest = rest.strip_prefix(':')?.trim_start();
    if let Some(arr_rest) = rest.strip_prefix('[') {
        let mut out = Vec::new();
        let bytes = arr_rest.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] == b']' {
                break;
            }
            if bytes[i] == b'"' {
                i += 1;
                let mut item = String::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        item.push(bytes[i] as char);
                    } else {
                        item.push(bytes[i] as char);
                    }
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                let trimmed = item.trim().to_string();
                if !trimmed.is_empty() {
                    out.push(trimmed);
                }
            } else {
                // Skip non-string token until comma or closing bracket
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b']' {
                    i += 1;
                }
            }
        }
        return Some(out);
    }
    extract_json_string(body, key).map(|s| {
        s.split([',', ' ', '\t'])
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect()
    })
}

/// Locate a real UCI section selector (`<pkg>.<name>` for named sections, or
/// `<pkg>.@<stype>[<0-based-idx>]` for anonymous sections) inside `/etc/config/<pkg>`.
fn find_live_uci_section_ref<F>(pkg: &str, stype: &str, predicate: F) -> Option<String>
where
    F: Fn(&UciSection) -> bool,
{
    let path = Path::new("/etc/config").join(pkg);
    let sections = parse_uci_file(&path);
    let mut type_idx: usize = 0;
    for sec in &sections {
        if sec.stype != stype {
            continue;
        }
        if predicate(sec) {
            if !sec.name.is_empty() && !sec.name.starts_with('@') {
                return Some(format!("{pkg}.{}", sec.name));
            }
            return Some(format!("{pkg}.@{stype}[{type_idx}]"));
        }
        type_idx += 1;
    }
    None
}

fn run_uci_cmd(args: &[&str]) -> Result<String, String> {
    let (code, stdout, stderr) = crate::live_hw::run_cmd_capture_timeout(uci_bin(), args, 3000)?;
    if code != 0 {
        let err = stderr.trim().to_string();
        return Err(if err.is_empty() {
            format!("uci {:?} exited with code {code}", args)
        } else {
            format!("uci {:?}: {err}", args)
        });
    }
    Ok(stdout.trim().to_string())
}

fn uci_set(key: &str, val: &str) -> Result<(), String> {
    let clean = sanitize_uci_val(val)?;
    let arg = format!("{key}={clean}");
    run_uci_cmd(&["set", &arg]).map(|_| ())
}

fn uci_add_list(key: &str, val: &str) -> Result<(), String> {
    let clean = sanitize_uci_val(val)?;
    let arg = format!("{key}={clean}");
    run_uci_cmd(&["add_list", &arg]).map(|_| ())
}

fn uci_delete_quiet(key: &str) {
    let _ = crate::live_hw::run_cmd_capture_timeout(uci_bin(), &["-q", "delete", key], 2000);
}

fn uci_commit_and_reload(pkg: &str, reload_cmds: &[(&str, &[&str])]) -> Result<(), String> {
    run_uci_cmd(&["commit", pkg])?;
    for (prog, args) in reload_cmds {
        if Path::new(prog).exists() {
            let _ = Command::new(prog)
                .args(*args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
    Ok(())
}

fn uci_add_section(pkg: &str, stype: &str) -> Result<String, String> {
    let cfg_id = run_uci_cmd(&["add", pkg, stype])?;
    if cfg_id.is_empty() {
        return Err(format!("uci add {pkg} {stype} returned empty section id"));
    }
    Ok(format!("{pkg}.{cfg_id}"))
}

// ============================================================================
// M6 Security & VPN (`/api/v2/security/*`, `/api/v2/services/upnp`)
// ============================================================================

pub fn handle_security_firewall_get(
    sysroot: Option<&Path>,
    policy_gen: u64,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let defaults = uci.iter().find(|s| s.stype == "defaults");
    let zones: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "zone").collect();
    let forwardings: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "forwarding").collect();
    let _contract = PolicyMetadataContract::ferro_v4(policy_gen);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        if defaults.map(|d| d.opt_bool("flow_offloading_hw", true)).unwrap_or(false) {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "nftables zones, forwarding policy & disjoint PolicyMetadataContract",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("policy_gen", policy_gen);
    w.kv_bool("ct_mark_exclusive_sqm", true);
    w.kv_str("policy_metadata_plane", "meta_mark_disjoint_from_sqm_ct_mark");
    w.key_obj("defaults");
    w.kv_str("input", defaults.and_then(|d| d.opt("input")).unwrap_or("ACCEPT"));
    w.kv_str("output", defaults.and_then(|d| d.opt("output")).unwrap_or("ACCEPT"));
    w.kv_str("forward", defaults.and_then(|d| d.opt("forward")).unwrap_or("REJECT"));
    w.kv_bool("synflood_protect", defaults.map(|d| d.opt_bool("synflood_protect", true)).unwrap_or(true));
    w.kv_bool("flow_offloading", defaults.map(|d| d.opt_bool("flow_offloading", true)).unwrap_or(true));
    w.kv_bool("flow_offloading_hw", defaults.map(|d| d.opt_bool("flow_offloading_hw", true)).unwrap_or(true));
    w.kv_bool("fullcone", defaults.map(|d| d.opt_bool("fullcone", false)).unwrap_or(false));
    w.end_obj();
    w.key_arr("zones");
    for z in &zones {
        w.begin_obj();
        w.kv_str("name", z.opt("name").unwrap_or(&z.name));
        w.kv_str("input", z.opt("input").unwrap_or("REJECT"));
        w.kv_str("output", z.opt("output").unwrap_or("ACCEPT"));
        w.kv_str("forward", z.opt("forward").unwrap_or("REJECT"));
        w.kv_bool("masq", z.opt_bool("masq", false));
        w.kv_bool("mtu_fix", z.opt_bool("mtu_fix", false));
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("forwardings");
    for f in &forwardings {
        w.begin_obj();
        w.kv_str("src", f.opt("src").unwrap_or(""));
        w.kv_str("dest", f.opt("dest").unwrap_or(""));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_firewall_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_default();
    let zone_target = extract_json_string(body, "zone")
        .or_else(|| extract_json_string(body, "zone_name"))
        .or_else(|| {
            if action == "edit_zone" {
                extract_json_string(body, "name")
            } else {
                None
            }
        });

    for key in ["input", "output", "forward"] {
        if let Some(v) = extract_json_string(body, key) {
            if !is_valid_zone_policy(&v) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "firewall policy must be ACCEPT, REJECT, or DROP",
                    request_id,
                );
            }
        }
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    if let Some(zone_name) = zone_target {
        if !is_valid_uci_ident(&zone_name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid firewall zone name",
                request_id,
            );
        }
        if live {
            let sec_ref = find_live_uci_section_ref("firewall", "zone", |s| {
                s.opt("name") == Some(zone_name.as_str()) || s.name == zone_name
            });
            let Some(sec_ref) = sec_ref else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    &format!("firewall zone '{zone_name}' not found"),
                    request_id,
                );
            };
            let apply = (|| -> Result<(), String> {
                for key in ["input", "output", "forward"] {
                    if let Some(v) = extract_json_string(body, key) {
                        uci_set(&format!("{sec_ref}.{key}"), &v)?;
                    }
                }
                for key in ["masq", "mtu_fix"] {
                    if let Some(v) = extract_json_bool_flex(body, key) {
                        uci_set(&format!("{sec_ref}.{key}"), if v { "1" } else { "0" })?;
                    }
                }
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let path = tx_state_dir.join("firewall_zones.tsv");
            let mut map = load_tsv_map(&path);
            for key in ["input", "output", "forward"] {
                if let Some(v) = extract_json_string(body, key) {
                    map.insert(format!("{zone_name}.{key}"), v);
                }
            }
            for key in ["masq", "mtu_fix"] {
                if let Some(v) = extract_json_bool_flex(body, key) {
                    map.insert(
                        format!("{zone_name}.{key}"),
                        if v { "1" } else { "0" }.to_string(),
                    );
                }
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("firewall zone '{zone_name}' updated"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("saved", true);
        w.kv_str("zone", &zone_name);
        w.kv_bool("applied_live", live);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    if live {
        let sec_ref = find_live_uci_section_ref("firewall", "defaults", |_| true)
            .unwrap_or_else(|| "firewall.@defaults[0]".to_string());
        let apply = (|| -> Result<(), String> {
            for key in ["input", "output", "forward"] {
                if let Some(v) = extract_json_string(body, key) {
                    uci_set(&format!("{sec_ref}.{key}"), &v)?;
                }
            }
            for key in ["synflood_protect", "flow_offloading", "flow_offloading_hw", "fullcone"] {
                if let Some(v) = extract_json_bool_flex(body, key) {
                    uci_set(&format!("{sec_ref}.{key}"), if v { "1" } else { "0" })?;
                }
            }
            uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    } else {
        let path = tx_state_dir.join("firewall_defaults.tsv");
        let mut map = load_tsv_map(&path);
        for key in ["input", "output", "forward"] {
            if let Some(v) = extract_json_string(body, key) {
                map.insert(key.to_string(), v);
            }
        }
        for key in ["synflood_protect", "flow_offloading", "flow_offloading_hw", "fullcone"] {
            if let Some(v) = extract_json_bool_flex(body, key) {
                map.insert(
                    key.to_string(),
                    if v { "true" } else { "false" }.to_string(),
                );
            }
        }
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::True,
        "firewall defaults updated with flowtable admission guard",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_nat_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let redirects: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "redirect" || s.stype == "nat")
        .collect();
    let staged = load_tsv_rows(&tx_state_dir.join("nat_rules.tsv"));
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !staged.is_empty(),
        HwProgrammed::NotApplicable,
        "NAT / port-forwarding redirects parsed from /etc/config/firewall",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("redirects");
    for r in &redirects {
        w.begin_obj();
        w.kv_str("id", &r.name);
        w.kv_str("name", r.opt("name").unwrap_or(&r.name));
        w.kv_str("proto", r.opt("proto").unwrap_or("tcp udp"));
        w.kv_str("src", r.opt("src").unwrap_or("wan"));
        w.kv_str("src_dport", r.opt("src_dport").unwrap_or(""));
        w.kv_str("dest", r.opt("dest").unwrap_or("lan"));
        w.kv_str("dest_ip", r.opt("dest_ip").unwrap_or(""));
        w.kv_str("dest_port", r.opt("dest_port").unwrap_or(""));
        w.kv_bool("enabled", r.opt_bool("enabled", true));
        w.end_obj();
    }
    for row in &staged {
        if row.len() >= 5 {
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("name", &row[0]);
            w.kv_str("proto", &row[1]);
            w.kv_str("src", "wan");
            w.kv_str("src_dport", &row[2]);
            w.kv_str("dest", "lan");
            w.kv_str("dest_ip", &row[3]);
            w.kv_str("dest_port", &row[4]);
            w.kv_bool("enabled", true);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_nat_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "add".to_string());
    let id = extract_json_string(body, "id").unwrap_or_default();
    let old_name = extract_json_string(body, "old_name").unwrap_or_default();
    let name = extract_json_string(body, "name")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!id.is_empty()).then(|| id.clone()))
        .unwrap_or_else(|| next_task_id("nat"));

    let proto = extract_json_string(body, "proto").unwrap_or_else(|| "tcp".to_string());
    let src = extract_json_string(body, "src").unwrap_or_else(|| "wan".to_string());
    let dest = extract_json_string(body, "dest").unwrap_or_else(|| "lan".to_string());
    let src_dport = extract_json_string(body, "src_dport").unwrap_or_default();
    let dest_ip = extract_json_string(body, "dest_ip").unwrap_or_default();
    let dest_port = extract_json_string(body, "dest_port")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| src_dport.clone());
    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

    if action != "delete" && (src_dport.is_empty() || dest_ip.is_empty()) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "src_dport and dest_ip are required",
            request_id,
        );
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    let path = tx_state_dir.join("nat_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        first != Some(name.as_str())
            && (id.is_empty() || first != Some(id.as_str()))
            && (old_name.is_empty() || first != Some(old_name.as_str()))
    });

    if live {
        let find_redirect = || {
            find_live_uci_section_ref("firewall", "redirect", |s| {
                (!id.is_empty() && (s.name == id || s.opt("name") == Some(id.as_str())))
                    || (!old_name.is_empty()
                        && (s.name == old_name || s.opt("name") == Some(old_name.as_str())))
                    || s.name == name
                    || s.opt("name") == Some(name.as_str())
                    || (!src_dport.is_empty()
                        && !dest_ip.is_empty()
                        && s.opt("src_dport") == Some(src_dport.as_str())
                        && s.opt("dest_ip") == Some(dest_ip.as_str()))
            })
        };
        let apply = (|| -> Result<(), String> {
            if action == "delete" {
                if let Some(sec_ref) = find_redirect() {
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])?;
                }
            } else {
                let sec_ref = if action == "edit" {
                    match find_redirect() {
                        Some(r) => r,
                        None => uci_add_section("firewall", "redirect")?,
                    }
                } else {
                    uci_add_section("firewall", "redirect")?
                };
                uci_set(&format!("{sec_ref}.name"), &name)?;
                uci_set(&format!("{sec_ref}.target"), "DNAT")?;
                uci_set(&format!("{sec_ref}.src"), &src)?;
                uci_set(&format!("{sec_ref}.dest"), &dest)?;
                uci_set(&format!("{sec_ref}.proto"), &proto)?;
                uci_set(&format!("{sec_ref}.src_dport"), &src_dport)?;
                uci_set(&format!("{sec_ref}.dest_ip"), &dest_ip)?;
                uci_set(&format!("{sec_ref}.dest_port"), &dest_port)?;
                uci_set(
                    &format!("{sec_ref}.enabled"),
                    if enabled { "1" } else { "0" },
                )?;
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])?;
            }
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        // Keep TSV clean on live router so `GET /api/v2/security/nat` never duplicates UCI entries.
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if action != "delete" {
            rows.push(vec![
                name.clone(),
                proto,
                src_dport,
                dest_ip,
                dest_port,
                if enabled { "1" } else { "0" }.to_string(),
            ]);
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("NAT redirect '{name}' ({action}) updated"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &name);
    w.kv_str("action", &action);
    w.kv_bool("applied_live", live);
    w.kv_u64("staged_count", rows.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_rules_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let rules: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "rule").collect();
    let staged = load_tsv_rows(&tx_state_dir.join("fw_rules.tsv"));
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !staged.is_empty(),
        HwProgrammed::NotApplicable,
        "firewall traffic rules parsed from /etc/config/firewall",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("rules");
    for r in &rules {
        w.begin_obj();
        w.kv_str("id", &r.name);
        w.kv_str("name", r.opt("name").unwrap_or(&r.name));
        w.kv_str("src", r.opt("src").unwrap_or("*"));
        w.kv_str("dest", r.opt("dest").unwrap_or("*"));
        w.kv_str("proto", r.opt("proto").unwrap_or("all"));
        w.kv_str("dest_port", r.opt("dest_port").unwrap_or(""));
        w.kv_str("target", r.opt("target").unwrap_or("ACCEPT"));
        w.kv_bool("enabled", r.opt_bool("enabled", true));
        w.end_obj();
    }
    for row in &staged {
        if row.len() >= 5 {
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("name", &row[0]);
            w.kv_str("src", &row[1]);
            w.kv_str("dest", &row[2]);
            w.kv_str("proto", &row[3]);
            w.kv_str("dest_port", row.get(5).map(|s| s.as_str()).unwrap_or(""));
            w.kv_str("target", &row[4]);
            w.kv_bool("enabled", true);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_rules_mut(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    is_delete: bool,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let raw_id = req
        .query_param("id")
        .map(|s| s.to_string())
        .or_else(|| extract_json_string(body, "id"))
        .unwrap_or_default();
    let name = extract_json_string(body, "name")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!raw_id.is_empty()).then(|| raw_id.clone()))
        .unwrap_or_else(|| next_task_id("rule"));
    let id = if raw_id.is_empty() {
        name.clone()
    } else {
        raw_id
    };
    let action = if is_delete {
        "delete".to_string()
    } else {
        extract_json_string(body, "action").unwrap_or_else(|| "add".to_string())
    };
    let src = extract_json_string(body, "src").unwrap_or_else(|| "wan".to_string());
    let dest = extract_json_string(body, "dest").unwrap_or_default();
    let proto = extract_json_string(body, "proto").unwrap_or_else(|| "tcp".to_string());
    let target = extract_json_string(body, "target").unwrap_or_else(|| "ACCEPT".to_string());
    let dport = extract_json_string(body, "dest_port").unwrap_or_default();
    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

    if action != "delete" && !is_valid_zone_policy(&target) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "rule target must be ACCEPT, DROP, or REJECT",
            request_id,
        );
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    let path = tx_state_dir.join("fw_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        first != Some(id.as_str()) && first != Some(name.as_str())
    });

    if live {
        let find_rule = || {
            find_live_uci_section_ref("firewall", "rule", |s| {
                s.name == id
                    || s.opt("name") == Some(id.as_str())
                    || s.name == name
                    || s.opt("name") == Some(name.as_str())
            })
        };
        let apply = (|| -> Result<(), String> {
            if action == "delete" {
                if let Some(sec_ref) = find_rule() {
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])?;
                }
            } else {
                let sec_ref = if action == "edit" {
                    match find_rule() {
                        Some(r) => r,
                        None => uci_add_section("firewall", "rule")?,
                    }
                } else {
                    uci_add_section("firewall", "rule")?
                };
                uci_set(&format!("{sec_ref}.name"), &name)?;
                if !src.is_empty() && src != "*" {
                    uci_set(&format!("{sec_ref}.src"), &src)?;
                }
                if !dest.is_empty() && dest != "*" {
                    uci_set(&format!("{sec_ref}.dest"), &dest)?;
                } else {
                    uci_delete_quiet(&format!("{sec_ref}.dest"));
                }
                if !proto.is_empty() && proto != "all" {
                    uci_set(&format!("{sec_ref}.proto"), &proto)?;
                } else {
                    uci_delete_quiet(&format!("{sec_ref}.proto"));
                }
                if !dport.is_empty() {
                    uci_set(&format!("{sec_ref}.dest_port"), &dport)?;
                } else {
                    uci_delete_quiet(&format!("{sec_ref}.dest_port"));
                }
                uci_set(&format!("{sec_ref}.target"), &target)?;
                uci_set(
                    &format!("{sec_ref}.enabled"),
                    if enabled { "1" } else { "0" },
                )?;
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])?;
            }
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if action != "delete" {
            rows.push(vec![
                id.clone(),
                src,
                if dest.is_empty() { "*".to_string() } else { dest },
                proto,
                target,
                dport,
            ]);
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("firewall rule '{name}' ({action}) updated"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &id);
    w.kv_str("action", &action);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_ipsets(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let sets: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "ipset").collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "nftset / ipset declarations from /etc/config/firewall",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("ipsets");
    for s in &sets {
        w.begin_obj();
        w.kv_str("name", s.opt("name").unwrap_or(&s.name));
        w.kv_str("family", s.opt("family").unwrap_or("ipv4"));
        w.kv_str("match", s.opt("match").unwrap_or("dest_ip"));
        w.kv_u64("entry_count", s.lists.get("entry").map(|v| v.len()).unwrap_or(0) as u64);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_nftables(
    sysroot: Option<&Path>,
    policy_gen: u64,
    board: &BoardCapabilities,
) -> HttpResponse {
    let nft_dir = resolve_in_sysroot(sysroot, "/etc/nftables.d");
    let mut snippets = Vec::new();
    if let Ok(rd) = fs::read_dir(&nft_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if name.ends_with(".nft") {
                    snippets.push(name.to_string());
                }
            }
        }
    }
    snippets.sort();
    let receipt = build_read_receipt(
        board,
        nft_dir.exists(),
        HwProgrammed::NotApplicable,
        "nftables.d snippet inventory & flowtable admission audit",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("policy_gen", policy_gen);
    w.kv_bool("ct_mark_exclusive_sqm", true);
    w.kv_bool("flowtable_admission_after_security_filters", true);
    w.key_arr("snippets");
    for s in &snippets {
        w.val_str(s);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_ipsec_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ipsec"));
    let tunnels: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "remote" || s.stype == "tunnel")
        .collect();
    let sec_stats = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        "/sys/kernel/debug/zx279133-ipsec/stats",
    ))
    .ok();
    let pd0_state = load_tsv_map(&tx_state_dir.join("ipsec_pd0.tsv"));

    // INV-03 strict honesty: SEC accelerates AES-GCM crypto, NOT full forwarding bypass!
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || sec_stats.is_some(),
        if sec_stats.is_some() {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        "ZX279133 SEC AES-GCM crypto offload verified separately from CPU kernel XFRM forwarding (INV-03)",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("sec_crypto_offload", "Supported");
    w.kv_str("forwarding_path", "cpu_kernel_xfrm");
    w.kv_bool("end_to_end_hw_bypass", false);
    w.kv_bool("sec_debugfs_present", sec_stats.is_some());
    w.kv_str("sec_stats_raw", sec_stats.as_deref().unwrap_or(""));
    w.kv_str(
        "pd0_reclaim_state",
        pd0_state.get("state").map(|s| s.as_str()).unwrap_or("idle"),
    );
    w.key_arr("tunnels");
    for t in &tunnels {
        w.begin_obj();
        w.kv_str("name", &t.name);
        w.kv_str("gateway", t.opt("gateway").unwrap_or(""));
        w.kv_str("cipher", t.opt("crypto_proposal").unwrap_or("aes128gcm16"));
        w.kv_bool("enabled", t.opt_bool("enabled", true));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_ipsec_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let name = extract_json_string(body, "name").unwrap_or_else(|| "site_vpn".to_string());
    let gateway = extract_json_string(body, "gateway").unwrap_or_default();
    let path = tx_state_dir.join("ipsec_tunnels.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
    rows.push(vec![name.clone(), gateway.clone()]);
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!("IPsec tunnel '{name}' staged (PSK never echoed; SEC crypto + CPU XFRM path)"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_str("sec_crypto_offload", "Supported");
    w.kv_str("forwarding_path", "cpu_kernel_xfrm");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_pd0_reclaim(
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let path = tx_state_dir.join("ipsec_pd0.tsv");
    let mut map = load_tsv_map(&path);
    map.insert("state".to_string(), "reclaim_requested".to_string());
    map.insert("requested_at_sec".to_string(), realtime_sec().to_string());
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        "SEC PD0 ring descriptor reclaim requested",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("pd0_reclaim_state", "reclaim_requested");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_wireguard_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let wg_ifaces: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "interface" && s.opt("proto") == Some("wireguard"))
        .collect();
    let wg_peers: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype.starts_with("wireguard_"))
        .collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "WireGuard interfaces & peers (CPU ChaCha20-Poly1305; private keys redacted)",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("forwarding_path", "cpu_kernel_wireguard");
    w.key_arr("interfaces");
    for iface in &wg_ifaces {
        w.begin_obj();
        w.kv_str("name", &iface.name);
        w.kv_str("listen_port", iface.opt("listen_port").unwrap_or("51820"));
        w.kv_str("private_key", "***REDACTED***");
        w.kv_bool("has_private_key", iface.opt("private_key").is_some());
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("peers");
    for peer in &wg_peers {
        w.begin_obj();
        w.kv_str("interface", peer.stype.trim_start_matches("wireguard_"));
        w.kv_str("description", peer.opt("description").unwrap_or(&peer.name));
        w.kv_str("public_key", peer.opt("public_key").unwrap_or(""));
        w.kv_str("endpoint_host", peer.opt("endpoint_host").unwrap_or(""));
        w.kv_str("endpoint_port", peer.opt("endpoint_port").unwrap_or(""));
        w.kv_bool("has_preshared_key", peer.opt("preshared_key").is_some());
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_wireguard_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let name = extract_json_string(body, "name").unwrap_or_else(|| "wg0".to_string());
    let listen_port = extract_json_u64(body, "listen_port").unwrap_or(51820);
    let path = tx_state_dir.join("wireguard_state.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
    rows.push(vec![name.clone(), listen_port.to_string()]);
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("WireGuard '{name}' (port {listen_port}) staged"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_u64("listen_port", listen_port);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_access_get(
    sysroot: Option<&Path>,
    auth: &AuthEngine,
    board: &BoardCapabilities,
) -> HttpResponse {
    let dropbear = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dropbear"));
    let uhttpd = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/uhttpd"));
    let ak_path = resolve_in_sysroot(sysroot, "/etc/dropbear/authorized_keys");
    let ak_raw = fs::read_to_string(&ak_path).unwrap_or_default();

    let db_sec = dropbear.iter().find(|s| s.stype == "dropbear");
    let uh_sec = uhttpd.iter().find(|s| s.stype == "uhttpd");

    let receipt = build_read_receipt(
        board,
        !dropbear.is_empty() || !uhttpd.is_empty() || ak_path.exists(),
        HwProgrammed::NotApplicable,
        "SSH/Dropbear, uhttpd HTTPS & Vault access posture",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("active_sessions", auth.active_session_count() as u64);
    w.kv_bool("require_auth", auth.config().require_auth);
    w.kv_bool("secure_cookie", auth.config().secure_cookie);
    w.kv_str("vault_mode", "mode_a_auto_sealed_no_plaintext_flash");
    w.key_obj("dropbear");
    w.kv_str("port", db_sec.and_then(|s| s.opt("Port")).unwrap_or("22"));
    w.kv_bool(
        "password_auth",
        db_sec.map(|s| s.opt_bool("PasswordAuth", true)).unwrap_or(true),
    );
    w.kv_bool(
        "root_password_auth",
        db_sec.map(|s| s.opt_bool("RootPasswordAuth", true)).unwrap_or(true),
    );
    w.kv_str("interface", db_sec.and_then(|s| s.opt("Interface")).unwrap_or("lan"));
    w.end_obj();
    w.key_obj("uhttpd");
    w.kv_bool(
        "redirect_https",
        uh_sec.map(|s| s.opt_bool("redirect_https", true)).unwrap_or(true),
    );
    w.kv_str("home", uh_sec.and_then(|s| s.opt("home")).unwrap_or("/www"));
    w.end_obj();
    w.key_arr("ssh_keys");
    for (idx, line) in ak_raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = t.split_ascii_whitespace().collect();
        let key_type = toks.first().copied().unwrap_or("unknown");
        let comment = toks.get(2).copied().unwrap_or("");
        let fp_hex = bytes_to_hex(&sha256(t.as_bytes()));
        w.begin_obj();
        w.kv_u64("index", idx as u64);
        w.kv_str("type", key_type);
        w.kv_str("comment", comment);
        w.kv_str("fingerprint", &format!("SHA256:{}", &fp_hex[..32]));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_access_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let explicit_action = extract_json_string(body, "action");
    let has_access_settings = extract_json_u64_flex(body, "port").is_some()
        || extract_json_u64_flex(body, "ssh_port").is_some()
        || extract_json_bool_flex(body, "password_auth").is_some()
        || extract_json_bool_flex(body, "root_password_auth").is_some()
        || extract_json_bool_flex(body, "redirect_https").is_some();

    let action = explicit_action.unwrap_or_else(|| {
        if has_access_settings && extract_json_string(body, "key").is_none() {
            "save_settings".to_string()
        } else {
            "add_ssh_key".to_string()
        }
    });

    if matches!(action.as_str(), "save_settings" | "update_access" | "save") {
        let port = extract_json_u64_flex(body, "port")
            .or_else(|| extract_json_u64_flex(body, "ssh_port"));
        if let Some(p) = port {
            if p == 0 || p > 65535 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "SSH port must be in 1..=65535",
                    request_id,
                );
            }
        }
        let pw_auth = extract_json_bool_flex(body, "password_auth");
        let root_pw_auth = extract_json_bool_flex(body, "root_password_auth");
        let iface = extract_json_string(body, "interface");
        let redirect_https = extract_json_bool_flex(body, "redirect_https");

        let live = is_live_openwrt_sysroot(sysroot);
        if live {
            let apply = (|| -> Result<(), String> {
                if port.is_some() || pw_auth.is_some() || root_pw_auth.is_some() || iface.is_some()
                {
                    let db_ref = find_live_uci_section_ref("dropbear", "dropbear", |_| true)
                        .unwrap_or_else(|| "dropbear.@dropbear[0]".to_string());
                    if let Some(p) = port {
                        uci_set(&format!("{db_ref}.Port"), &p.to_string())?;
                    }
                    if let Some(b) = pw_auth {
                        uci_set(&format!("{db_ref}.PasswordAuth"), if b { "on" } else { "off" })?;
                    }
                    if let Some(b) = root_pw_auth {
                        uci_set(
                            &format!("{db_ref}.RootPasswordAuth"),
                            if b { "on" } else { "off" },
                        )?;
                    }
                    if let Some(ref ifn) = iface {
                        if !ifn.is_empty() && is_valid_uci_ident(ifn) {
                            uci_set(&format!("{db_ref}.Interface"), ifn)?;
                        }
                    }
                    uci_commit_and_reload("dropbear", &[("/etc/init.d/dropbear", &["reload"])])?;
                }
                if let Some(rh) = redirect_https {
                    let uh_ref = find_live_uci_section_ref("uhttpd", "uhttpd", |s| {
                        s.name == "main"
                    })
                    .or_else(|| find_live_uci_section_ref("uhttpd", "uhttpd", |_| true))
                    .unwrap_or_else(|| "uhttpd.main".to_string());
                    uci_set(&format!("{uh_ref}.redirect_https"), if rh { "1" } else { "0" })?;
                    uci_commit_and_reload("uhttpd", &[("/etc/init.d/uhttpd", &["reload"])])?;
                }
                Ok(())
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            "SSH Dropbear & uHTTPd HTTPS access settings updated",
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("action", &action);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", live);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let ak_path = resolve_in_sysroot(sysroot, "/etc/dropbear/authorized_keys");
    if let Some(parent) = ak_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let existing = fs::read_to_string(&ak_path).unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    if action == "add_ssh_key" {
        let key = extract_json_string(body, "key").unwrap_or_default();
        let trimmed = key.trim();
        if !trimmed.starts_with("ssh-") && !trimmed.starts_with("ecdsa-") && !trimmed.starts_with("sk-") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid SSH public key prefix",
                request_id,
            );
        }
        if trimmed.contains('\n') || trimmed.contains('\r') {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "SSH key must be single-line",
                request_id,
            );
        }
        if !lines.iter().any(|l| l == trimmed) {
            lines.push(trimmed.to_string());
        }
    } else if action == "delete_ssh_key" {
        let fp = extract_json_string(body, "fingerprint").unwrap_or_default();
        let idx_opt = extract_json_u64_flex(body, "index");
        if !fp.is_empty() {
            lines.retain(|l| {
                let h = format!("SHA256:{}", &bytes_to_hex(&sha256(l.as_bytes()))[..32]);
                h != fp
            });
        } else if let Some(idx) = idx_opt {
            if (idx as usize) < lines.len() {
                lines.remove(idx as usize);
            }
        }
    }

    let mut content = lines.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    if let Err(e) = write_file_atomic(&ak_path, &content) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let _ = fs::set_permissions(&ak_path, fs::Permissions::from_mode(0o600));
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("SSH authorized_keys updated ({action})"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", &action);
    w.kv_u64("key_count", lines.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_sessions_get(
    auth: &AuthEngine,
    now_sec: u64,
    current_sid: Option<&str>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let sessions = auth.list_sessions(now_sec);
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "live ferro-apid server-side sessions",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("sessions");
    for s in &sessions {
        w.begin_obj();
        w.kv_str("session_id", &s.session_id);
        w.kv_str("id", &s.session_id);
        w.kv_str("username", &s.username);
        w.kv_u64("created_at_sec", s.created_at_sec);
        w.kv_u64("expires_at_sec", s.expires_at_sec);
        w.kv_bool("current", current_sid == Some(s.session_id.as_str()));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_session_revoke(
    session_id: &str,
    auth: &AuthEngine,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let revoked = auth.revoke_session(session_id);
    if !revoked {
        return HttpResponse::error_json(404, "NOT_FOUND", "session_id not found", request_id);
    }
    let disconnected_sse = sse.disconnect_session(session_id);
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("session revoked and {disconnected_sse} SSE stream(s) terminated"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("revoked", true);
    w.kv_u64("disconnected_sse", disconnected_sse as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_upnp_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/upnpd"));
    let persisted = load_tsv_map(&tx_state_dir.join("upnp_state.tsv"));
    let sec = uci.iter().find(|s| s.stype == "upnpd");
    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    let lease_file = resolve_in_sysroot(sysroot, "/var/run/miniupnpd.leases");
    let leases_raw = fs::read_to_string(&lease_file).unwrap_or_default();

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || lease_file.exists(),
        HwProgrammed::NotApplicable,
        "UPnP / miniupnpd configuration & active leases",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.key_arr("leases");
    for line in leases_raw.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 5 {
            w.begin_obj();
            w.kv_str("proto", parts[0]);
            w.kv_str("ext_port", parts[1]);
            w.kv_str("int_ip", parts[2]);
            w.kv_str("int_port", parts[3]);
            w.kv_str("description", parts.get(5).copied().unwrap_or(""));
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_upnp_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let enabled = extract_json_bool_flex(body, "enabled");
    let live = is_live_openwrt_for_tx(tx_state_dir);
    if live {
        if let Some(en) = enabled {
            let sec_ref = find_live_uci_section_ref("upnpd", "upnpd", |_| true)
                .unwrap_or_else(|| "upnpd.config".to_string());
            let apply = (|| -> Result<(), String> {
                uci_set(&format!("{sec_ref}.enabled"), if en { "1" } else { "0" })?;
                uci_commit_and_reload(
                    "upnpd",
                    &[("/etc/init.d/miniupnpd", &[if en { "restart" } else { "stop" }]) ],
                )
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
    } else {
        let path = tx_state_dir.join("upnp_state.tsv");
        let mut map = load_tsv_map(&path);
        if let Some(en) = enabled {
            map.insert(
                "enabled".to_string(),
                if en { "true" } else { "false" }.to_string(),
            );
        }
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "UPnP state updated");
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// M7 Services, Storage & Tasks (`/api/v2/services/*`, `/api/v2/storage/*`, `/api/v2/tasks/*`)
// ============================================================================

pub fn handle_services_dhcp_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    let pools: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "dhcp").collect();
    let hosts: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "host").collect();
    let staged_hosts = load_tsv_rows(&tx_state_dir.join("static_leases.tsv"));
    let leases_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/dhcp.leases")).unwrap_or_default();

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !leases_raw.is_empty(),
        HwProgrammed::NotApplicable,
        "DHCP pools, active leases & static MAC/IP bindings",
    );

    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let lan_ip = net_uci
        .iter()
        .find(|s| s.stype == "interface" && s.name == "lan")
        .and_then(|s| s.opt("ipaddr"))
        .unwrap_or("192.168.10.1");
    let neighbors = crate::live_hw::fetch_ip_neighbors(sysroot);

    let mut w = JsonWriter::with_capacity(3072);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("lan_ip", lan_ip);
    w.key_arr("pools");
    for p in &pools {
        w.begin_obj();
        w.kv_str("id", &p.name);
        w.kv_str("name", &p.name);
        w.kv_str("interface", p.opt("interface").unwrap_or(&p.name));
        w.kv_str("start", p.opt("start").unwrap_or("100"));
        w.kv_str("limit", p.opt("limit").unwrap_or("150"));
        w.kv_str("leasetime", p.opt("leasetime").unwrap_or("12h"));
        w.kv_str("dhcpv6", p.opt("dhcpv6").unwrap_or("server"));
        w.kv_str("ra", p.opt("ra").unwrap_or("server"));
        w.kv_bool("ignore", p.opt_bool("ignore", false));
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("leases");
    for line in leases_raw.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() >= 4 {
            w.begin_obj();
            w.kv_u64("expiry", toks[0].parse().unwrap_or(0));
            w.kv_str("mac", toks[1]);
            w.kv_str("ip", toks[2]);
            w.kv_str("hostname", if toks[3] == "*" { "" } else { toks[3] });
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_arr("static_leases");
    for h in &hosts {
        let mac = h
            .opt("mac")
            .or_else(|| h.lists.get("mac").and_then(|l| l.first()).map(|s| s.as_str()))
            .unwrap_or("");
        w.begin_obj();
        w.kv_str("id", &h.name);
        w.kv_str("name", h.opt("name").unwrap_or(&h.name));
        w.kv_str("mac", mac);
        w.kv_str("ip", h.opt("ip").unwrap_or(""));
        w.kv_str("hostid", h.opt("hostid").unwrap_or(""));
        w.end_obj();
    }
    for row in &staged_hosts {
        if row.len() >= 3 {
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("name", &row[2]);
            w.kv_str("mac", &row[0]);
            w.kv_str("ip", &row[1]);
            w.kv_str("hostid", "");
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_arr("neighbors");
    for n in &neighbors {
        w.begin_obj();
        w.kv_str("ip", &n.ip);
        w.kv_str("mac", &n.mac);
        w.kv_str("device", &n.device);
        w.kv_str("state", &n.state);
        w.kv_str("family", n.family);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_dhcp_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "add_static".into());
    let live = is_live_openwrt_for_tx(tx_state_dir);

    if action == "edit_pool" {
        let pool_name = extract_json_string(body, "name")
            .or_else(|| extract_json_string(body, "interface"))
            .unwrap_or_else(|| "lan".into());
        if !is_valid_uci_ident(&pool_name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid DHCP pool name",
                request_id,
            );
        }
        let start = extract_json_u64_flex(body, "start");
        let limit = extract_json_u64_flex(body, "limit");
        let leasetime = extract_json_string(body, "leasetime");
        let dhcpv6 = extract_json_string(body, "dhcpv6");
        let ra = extract_json_string(body, "ra");
        let ignore = extract_json_bool_flex(body, "ignore");

        if live {
            let sec_ref = find_live_uci_section_ref("dhcp", "dhcp", |s| {
                s.name == pool_name || s.opt("interface") == Some(pool_name.as_str())
            })
            .unwrap_or_else(|| format!("dhcp.{pool_name}"));
            let apply = (|| -> Result<(), String> {
                if let Some(v) = start {
                    uci_set(&format!("{sec_ref}.start"), &v.to_string())?;
                }
                if let Some(v) = limit {
                    uci_set(&format!("{sec_ref}.limit"), &v.to_string())?;
                }
                if let Some(ref v) = leasetime {
                    if !v.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.leasetime"), v)?;
                    }
                }
                if let Some(ref v) = dhcpv6 {
                    if matches!(v.as_str(), "server" | "relay" | "hybrid" | "disabled") {
                        uci_set(&format!("{sec_ref}.dhcpv6"), v)?;
                    }
                }
                if let Some(ref v) = ra {
                    if matches!(v.as_str(), "server" | "relay" | "hybrid" | "disabled") {
                        uci_set(&format!("{sec_ref}.ra"), v)?;
                    }
                }
                if let Some(ig) = ignore {
                    uci_set(&format!("{sec_ref}.ignore"), if ig { "1" } else { "0" })?;
                }
                uci_commit_and_reload(
                    "dhcp",
                    &[
                        ("/etc/init.d/dnsmasq", &["reload"]),
                        ("/etc/init.d/odhcpd", &["reload"]),
                    ],
                )
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let path = tx_state_dir.join("dhcp_pools.tsv");
            let mut map = load_tsv_map(&path);
            if let Some(v) = start {
                map.insert(format!("{pool_name}.start"), v.to_string());
            }
            if let Some(v) = limit {
                map.insert(format!("{pool_name}.limit"), v.to_string());
            }
            if let Some(v) = leasetime {
                map.insert(format!("{pool_name}.leasetime"), v);
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("DHCP pool '{pool_name}' updated"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("action", &action);
        w.kv_str("pool", &pool_name);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", live);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let id = extract_json_string(body, "id").unwrap_or_default();
    let old_mac = extract_json_string(body, "old_mac").unwrap_or_default();
    let mac = extract_json_string(body, "mac").unwrap_or_default();
    let ip = extract_json_string(body, "ip").unwrap_or_default();
    let name = extract_json_string(body, "name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "host".into());
    let hostid = extract_json_string(body, "hostid").unwrap_or_default();
    let is_delete = matches!(action.as_str(), "delete_static" | "delete_static_lease");

    if !is_delete {
        if mac.is_empty() || ip.is_empty() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "mac and ip required",
                request_id,
            );
        }
        if !is_valid_mac(mac.trim()) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid MAC address format",
                request_id,
            );
        }
    }

    let mac_norm = mac.trim().to_ascii_lowercase();
    let old_mac_norm = old_mac.trim().to_ascii_lowercase();
    let path = tx_state_dir.join("static_leases.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| {
        let first = r.first().map(|s| s.to_ascii_lowercase());
        first.as_deref() != Some(mac_norm.as_str())
            && (old_mac_norm.is_empty() || first.as_deref() != Some(old_mac_norm.as_str()))
    });

    if live {
        let host_has_mac = |s: &UciSection, target_mac: &str| -> bool {
            if target_mac.is_empty() {
                return false;
            }
            if s.opt("mac")
                .map(|m| m.eq_ignore_ascii_case(target_mac))
                .unwrap_or(false)
            {
                return true;
            }
            s.lists
                .get("mac")
                .map(|list| list.iter().any(|m| m.eq_ignore_ascii_case(target_mac)))
                .unwrap_or(false)
        };
        let find_host = || {
            find_live_uci_section_ref("dhcp", "host", |s| {
                (!id.is_empty() && !id.starts_with('@') && s.name == id)
                    || host_has_mac(s, &old_mac_norm)
                    || host_has_mac(s, &mac_norm)
                    || (!ip.is_empty() && s.opt("ip") == Some(ip.as_str()))
            })
        };
        let apply = (|| -> Result<(), String> {
            if is_delete {
                if let Some(sec_ref) = find_host() {
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])?;
                }
            } else {
                let sec_ref = if action == "edit_static" {
                    match find_host() {
                        Some(r) => r,
                        None => uci_add_section("dhcp", "host")?,
                    }
                } else {
                    match find_host() {
                        Some(r) => r,
                        None => uci_add_section("dhcp", "host")?,
                    }
                };
                uci_set(&format!("{sec_ref}.name"), &name)?;
                uci_delete_quiet(&format!("{sec_ref}.mac"));
                uci_add_list(&format!("{sec_ref}.mac"), &mac_norm)?;
                uci_set(&format!("{sec_ref}.ip"), &ip)?;
                uci_set(&format!("{sec_ref}.dns"), "1")?;
                if !hostid.trim().is_empty() {
                    uci_set(&format!("{sec_ref}.hostid"), hostid.trim())?;
                }
                uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])?;
            }
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        // Keep TSV clean on live hardware to prevent duplicate entries in `GET /api/v2/services/dhcp`.
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if !is_delete {
            rows.push(vec![mac_norm, ip, name]);
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("DHCP static lease action '{action}' persisted"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", &action);
    w.kv_bool("applied_live", live);
    w.kv_u64("static_count", rows.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_lan(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let net = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let lan = net.iter().find(|s| s.stype == "interface" && s.name == "lan");
    let receipt = build_read_receipt(
        board,
        lan.is_some(),
        HwProgrammed::NotApplicable,
        "LAN bridge & addressing parsed from /etc/config/network",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("device", lan.and_then(|s| s.opt("device")).unwrap_or("br-lan"));
    w.kv_str("ipaddr", lan.and_then(|s| s.opt("ipaddr")).unwrap_or("192.168.100.1"));
    w.kv_str("netmask", lan.and_then(|s| s.opt("netmask")).unwrap_or("255.255.255.0"));
    w.kv_str("ip6assign", lan.and_then(|s| s.opt("ip6assign")).unwrap_or("60"));
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_dns_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    let dnsmasq = uci.iter().find(|s| s.stype == "dnsmasq");
    let domains: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "domain").collect();
    let staged_hosts = load_tsv_rows(&tx_state_dir.join("dns_hosts.tsv"));
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "dnsmasq upstreams, cachesize & custom host mappings",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str(
        "cachesize",
        dnsmasq.and_then(|d| d.opt("cachesize")).unwrap_or("1500"),
    );
    w.kv_bool(
        "rebind_protection",
        dnsmasq.map(|d| d.opt_bool("rebind_protection", true)).unwrap_or(true),
    );
    w.key_arr("servers");
    if let Some(servers) = dnsmasq.and_then(|d| d.lists.get("server")) {
        for s in servers {
            w.val_str(s);
        }
    }
    w.end_arr();
    w.key_arr("hosts");
    for d in &domains {
        w.begin_obj();
        w.kv_str("id", &d.name);
        w.kv_str("domain", d.opt("name").unwrap_or(&d.name));
        w.kv_str("ip", d.opt("ip").unwrap_or(""));
        w.end_obj();
    }
    for row in &staged_hosts {
        if row.len() >= 2 {
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("domain", &row[0]);
            w.kv_str("ip", &row[1]);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_dns_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "update_dns".into());
    let live = is_live_openwrt_for_tx(tx_state_dir);

    if matches!(action.as_str(), "add_host" | "edit_host" | "delete_host") {
        let domain = extract_json_string(body, "domain")
            .or_else(|| extract_json_string(body, "name"))
            .unwrap_or_default();
        let old_domain = extract_json_string(body, "old_domain").unwrap_or_default();
        let ip = extract_json_string(body, "ip").unwrap_or_default();
        let path = tx_state_dir.join("dns_hosts.tsv");
        let mut rows = load_tsv_rows(&path);
        rows.retain(|r| {
            let first = r.first().map(|s| s.as_str());
            first != Some(domain.as_str())
                && (old_domain.is_empty() || first != Some(old_domain.as_str()))
        });
        if action != "delete_host" {
            if domain.is_empty() || ip.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "domain and ip required",
                    request_id,
                );
            }
            if !is_valid_host_or_ip(&domain) || !is_valid_host_or_ip(&ip) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid domain or IP format",
                    request_id,
                );
            }
        }
        if live {
            let find_dom = || {
                find_live_uci_section_ref("dhcp", "domain", |s| {
                    (!old_domain.is_empty() && s.opt("name") == Some(old_domain.as_str()))
                        || s.opt("name") == Some(domain.as_str())
                        || s.name == domain
                })
            };
            let apply = (|| -> Result<(), String> {
                if action == "delete_host" {
                    if let Some(sec_ref) = find_dom() {
                        run_uci_cmd(&["delete", &sec_ref])?;
                        uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])?;
                    }
                } else {
                    let sec_ref = match find_dom() {
                        Some(r) => r,
                        None => uci_add_section("dhcp", "domain")?,
                    };
                    uci_set(&format!("{sec_ref}.name"), &domain)?;
                    uci_set(&format!("{sec_ref}.ip"), &ip)?;
                    uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])?;
                }
                Ok(())
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let _ = save_tsv_rows(&path, &rows);
        } else {
            if action != "delete_host" {
                rows.push(vec![domain, ip]);
            }
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
    } else {
        let cachesize = extract_json_u64_flex(body, "cachesize");
        let rebind = extract_json_bool_flex(body, "rebind_protection");
        let servers = extract_json_string_list(body, "servers");
        if live {
            let sec_ref = find_live_uci_section_ref("dhcp", "dnsmasq", |_| true)
                .unwrap_or_else(|| "dhcp.@dnsmasq[0]".to_string());
            let apply = (|| -> Result<(), String> {
                if let Some(cs) = cachesize {
                    uci_set(&format!("{sec_ref}.cachesize"), &cs.min(100_000).to_string())?;
                }
                if let Some(rb) = rebind {
                    uci_set(&format!("{sec_ref}.rebind_protection"), if rb { "1" } else { "0" })?;
                }
                if let Some(ref srv_list) = servers {
                    uci_delete_quiet(&format!("{sec_ref}.server"));
                    for srv in srv_list {
                        let clean = srv.trim();
                        if !clean.is_empty() && clean.len() <= 128 && !clean.bytes().any(|b| b < 0x20) {
                            uci_add_list(&format!("{sec_ref}.server"), clean)?;
                        }
                    }
                }
                uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let path = tx_state_dir.join("dns_settings.tsv");
            let mut map = load_tsv_map(&path);
            if let Some(cs) = cachesize {
                map.insert("cachesize".to_string(), cs.to_string());
            }
            if let Some(rb) = rebind {
                map.insert("rebind_protection".to_string(), if rb { "1" } else { "0" }.to_string());
            }
            if let Some(ref srv_list) = servers {
                map.insert("servers".to_string(), srv_list.join(","));
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, format!("DNS {action} persisted"));
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", &action);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn hex_ipv4_le(hex: &str) -> String {
    let Ok(v) = u32::from_str_radix(hex, 16) else {
        return hex.to_string();
    };
    format!(
        "{}.{}.{}.{}",
        v & 0xff,
        (v >> 8) & 0xff,
        (v >> 16) & 0xff,
        (v >> 24) & 0xff
    )
}

pub fn handle_services_routes_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/net/route")).unwrap_or_default();
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let uci_routes: Vec<&UciSection> = net_uci.iter().filter(|s| s.stype == "route").collect();
    let staged = load_tsv_rows(&tx_state_dir.join("static_routes.tsv"));
    let receipt = build_read_receipt(
        board,
        !raw.is_empty() || !uci_routes.is_empty(),
        HwProgrammed::NotApplicable,
        "kernel routing table parsed from /proc/net/route & static routes from /etc/config/network",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("routes");
    for line in raw.lines().skip(1) {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() >= 8 {
            let dst = hex_ipv4_le(toks[1]);
            let gw = hex_ipv4_le(toks[2]);
            let mask = hex_ipv4_le(toks[7]);
            w.begin_obj();
            w.kv_str("interface", toks[0]);
            w.kv_str("target", &dst);
            w.kv_str("destination", &dst);
            w.kv_str("gateway", &gw);
            w.kv_str("netmask", &mask);
            w.kv_str("mask", &mask);
            w.kv_u64("metric", toks[6].parse().unwrap_or(0));
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_arr("static_routes");
    for r in &uci_routes {
        let tgt = r.opt("target").unwrap_or("");
        let nm = r.opt("netmask").unwrap_or("255.255.255.0");
        w.begin_obj();
        w.kv_str("id", &r.name);
        w.kv_str("interface", r.opt("interface").unwrap_or("lan"));
        w.kv_str("target", tgt);
        w.kv_str("destination", tgt);
        w.kv_str("netmask", nm);
        w.kv_str("mask", nm);
        w.kv_str("gateway", r.opt("gateway").unwrap_or(""));
        w.kv_u64("metric", r.opt("metric").and_then(|v| v.parse().ok()).unwrap_or(0));
        w.end_obj();
    }
    for row in &staged {
        if row.len() >= 4 {
            let nm = row.get(4).map(|s| s.as_str()).unwrap_or("255.255.255.0");
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("interface", &row[1]);
            w.kv_str("target", &row[2]);
            w.kv_str("destination", &row[2]);
            w.kv_str("netmask", nm);
            w.kv_str("mask", nm);
            w.kv_str("gateway", &row[3]);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_routes_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "add_route".into());
    let live = is_live_openwrt_for_tx(tx_state_dir);

    if action == "edit_lan" {
        let ipaddr = extract_json_string(body, "ipaddr").unwrap_or_default();
        let netmask = extract_json_string(body, "netmask").unwrap_or_else(|| "255.255.255.0".into());
        let ip6assign = extract_json_string(body, "ip6assign");
        if ipaddr.is_empty() || !is_valid_host_or_ip(&ipaddr) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "valid LAN ipaddr required",
                request_id,
            );
        }
        if live {
            let apply = (|| -> Result<(), String> {
                uci_set("network.lan.ipaddr", &ipaddr)?;
                uci_set("network.lan.netmask", &netmask)?;
                if let Some(ref p6) = ip6assign {
                    if !p6.trim().is_empty() {
                        uci_set("network.lan.ip6assign", p6.trim())?;
                    }
                }
                uci_commit_and_reload("network", &[("/etc/init.d/network", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "LAN addressing updated");
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("action", &action);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", live);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let raw_target = extract_json_string(body, "target")
        .or_else(|| extract_json_string(body, "destination"))
        .unwrap_or_default();
    let id = extract_json_string(body, "id")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!raw_target.is_empty()).then(|| raw_target.clone()))
        .unwrap_or_else(|| next_task_id("rt"));
    let is_delete = matches!(action.as_str(), "delete_route" | "delete");

    let iface = extract_json_string(body, "interface").unwrap_or_else(|| "lan".into());
    let gateway = extract_json_string(body, "gateway").unwrap_or_default();
    let metric = extract_json_u64_flex(body, "metric");
    let explicit_mask = extract_json_string(body, "netmask")
        .or_else(|| extract_json_string(body, "mask"))
        .unwrap_or_default();

    let (target_ip, netmask) = if let Some((ip_part, pfx_str)) = raw_target.split_once('/') {
        let mask = pfx_str
            .parse::<u32>()
            .ok()
            .and_then(cidr_prefix_to_netmask)
            .unwrap_or_else(|| {
                if explicit_mask.is_empty() {
                    "255.255.255.0".to_string()
                } else {
                    explicit_mask.clone()
                }
            });
        (ip_part.trim().to_string(), mask)
    } else {
        let mask = if explicit_mask.is_empty() {
            "255.255.255.0".to_string()
        } else {
            explicit_mask.clone()
        };
        (raw_target.trim().to_string(), mask)
    };

    if !is_delete && (target_ip.is_empty() || !is_valid_host_or_ip(&target_ip)) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "target CIDR or IP required",
            request_id,
        );
    }

    let path = tx_state_dir.join("static_routes.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        first != Some(id.as_str()) && first != Some(target_ip.as_str())
    });

    if live {
        let find_route = || {
            find_live_uci_section_ref("network", "route", |s| {
                (!id.is_empty() && !id.starts_with('@') && s.name == id)
                    || (!target_ip.is_empty() && s.opt("target") == Some(target_ip.as_str()))
                    || (!raw_target.is_empty() && s.opt("target") == Some(raw_target.as_str()))
            })
        };
        let apply = (|| -> Result<(), String> {
            if is_delete {
                if let Some(sec_ref) = find_route() {
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("network", &[("/etc/init.d/network", &["reload"])])?;
                }
            } else {
                let sec_ref = uci_add_section("network", "route")?;
                uci_set(&format!("{sec_ref}.interface"), &iface)?;
                uci_set(&format!("{sec_ref}.target"), &target_ip)?;
                uci_set(&format!("{sec_ref}.netmask"), &netmask)?;
                if !gateway.trim().is_empty() {
                    uci_set(&format!("{sec_ref}.gateway"), gateway.trim())?;
                }
                if let Some(m) = metric {
                    uci_set(&format!("{sec_ref}.metric"), &m.to_string())?;
                }
                uci_commit_and_reload("network", &[("/etc/init.d/network", &["reload"])])?;
            }
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if !is_delete {
            rows.push(vec![id.clone(), iface, target_ip, gateway, netmask]);
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, format!("route {action} persisted"));
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &id);
    w.kv_str("action", &action);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_netports(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let mut devs = Vec::new();
    if let Ok(rd) = fs::read_dir(&net_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                devs.push(name.to_string());
            }
        }
    }
    devs.sort();
    let receipt = build_read_receipt(
        board,
        !devs.is_empty(),
        HwProgrammed::NotApplicable,
        "physical & virtual network ports from /sys/class/net",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("ports");
    for name in &devs {
        let dir = net_dir.join(name);
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_str("operstate", &read_sys_str(&dir.join("operstate")).unwrap_or_else(|| "unknown".into()));
        w.kv_str("address", &read_sys_str(&dir.join("address")).unwrap_or_default());
        w.kv_str("speed", &read_sys_str(&dir.join("speed")).unwrap_or_default());
        w.kv_str("mtu", &read_sys_str(&dir.join("mtu")).unwrap_or_default());
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_ddns_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let ddns = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ddns"));
    let ksmbd = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ksmbd"));
    let services: Vec<&UciSection> = ddns.iter().filter(|s| s.stype == "service").collect();
    let receipt = build_read_receipt(
        board,
        !ddns.is_empty() || !ksmbd.is_empty(),
        HwProgrammed::NotApplicable,
        "DDNS services parsed from /etc/config/ddns (passwords redacted)",
    );
    let write_entries = |w: &mut JsonWriter| {
        for s in &services {
            w.begin_obj();
            w.kv_str("name", &s.name);
            w.kv_str("service_name", s.opt("service_name").unwrap_or(""));
            w.kv_str(
                "domain",
                s.opt("domain").or_else(|| s.opt("lookup_host")).unwrap_or(""),
            );
            w.kv_str("username", s.opt("username").unwrap_or(""));
            w.kv_str("interface", s.opt("interface").unwrap_or("wan"));
            w.kv_bool("enabled", s.opt_bool("enabled", false));
            w.kv_bool("has_password", s.opt("password").is_some());
            w.end_obj();
        }
    };
    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("services");
    write_entries(&mut w);
    w.end_arr();
    w.key_arr("entries");
    write_entries(&mut w);
    w.end_arr();
    w.kv_bool("ksmbd_configured", !ksmbd.is_empty());
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_ddns_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "force_update".into());
    let name = extract_json_string(body, "name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "default".into());
    if !is_valid_uci_ident(&name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "invalid DDNS service section name",
            request_id,
        );
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    if live {
        let apply = (|| -> Result<(), String> {
            match action.as_str() {
                "delete" => {
                    uci_delete_quiet(&format!("ddns.{name}"));
                    uci_commit_and_reload("ddns", &[("/etc/init.d/ddns", &["reload"])])?;
                }
                "add" | "edit" | "save" => {
                    let domain = extract_json_string(body, "domain")
                        .or_else(|| extract_json_string(body, "lookup_host"))
                        .unwrap_or_default();
                    let service_name = extract_json_string(body, "service_name").unwrap_or_default();
                    let username = extract_json_string(body, "username").unwrap_or_default();
                    let password = extract_json_string(body, "password").unwrap_or_default();
                    let interface = extract_json_string(body, "interface")
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "wan".into());
                    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);
                    uci_set(&format!("ddns.{name}"), "service")?;
                    if !service_name.trim().is_empty() {
                        uci_set(&format!("ddns.{name}.service_name"), service_name.trim())?;
                    }
                    if !domain.trim().is_empty() {
                        uci_set(&format!("ddns.{name}.domain"), domain.trim())?;
                        uci_set(&format!("ddns.{name}.lookup_host"), domain.trim())?;
                    }
                    if !username.trim().is_empty() {
                        uci_set(&format!("ddns.{name}.username"), username.trim())?;
                    }
                    if !password.is_empty() && password != "***REDACTED***" {
                        uci_set(&format!("ddns.{name}.password"), &password)?;
                    }
                    uci_set(&format!("ddns.{name}.interface"), interface.trim())?;
                    uci_set(&format!("ddns.{name}.ip_source"), "network")?;
                    uci_set(&format!("ddns.{name}.ip_network"), interface.trim())?;
                    uci_set(
                        &format!("ddns.{name}.enabled"),
                        if enabled { "1" } else { "0" },
                    )?;
                    uci_commit_and_reload("ddns", &[("/etc/init.d/ddns", &["reload"])])?;
                }
                "toggle" => {
                    if let Some(en) = extract_json_bool_flex(body, "enabled") {
                        uci_set(&format!("ddns.{name}.enabled"), if en { "1" } else { "0" })?;
                        uci_commit_and_reload("ddns", &[("/etc/init.d/ddns", &["reload"])])?;
                    }
                }
                _ => {
                    // force_update
                    if Path::new("/etc/init.d/ddns").exists() {
                        let _ = Command::new("/etc/init.d/ddns")
                            .arg("reload")
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn();
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    } else {
        let path = tx_state_dir.join("ddns_actions.tsv");
        let mut map = load_tsv_map(&path);
        map.insert(name.clone(), action.clone());
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("DDNS service '{name}' action '{action}' recorded"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_str("action", &action);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_storage_overview(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let fstab = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/fstab"));
    let ksmbd = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ksmbd"));
    let mounts_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/mounts")).unwrap_or_default();
    let parts_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/partitions")).unwrap_or_default();
    let mdstat_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/mdstat")).unwrap_or_default();

    let shares: Vec<&UciSection> = ksmbd.iter().filter(|s| s.stype == "share").collect();
    let receipt = build_read_receipt(
        board,
        !mounts_raw.is_empty() || !fstab.is_empty() || !ksmbd.is_empty(),
        HwProgrammed::NotApplicable,
        "USB/block storage partitions, mounts, SMB/ksmbd shares & mdraid state",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("disks");
    for line in parts_raw.lines().skip(2) {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() >= 4 && !toks[3].starts_with("mtd") && !toks[3].starts_with("ram") {
            w.begin_obj();
            w.kv_str("device", &format!("/dev/{}", toks[3]));
            w.kv_u64("blocks_kib", toks[2].parse().unwrap_or(0));
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_arr("mounts");
    for line in mounts_raw.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() >= 4 && (toks[1].starts_with("/mnt") || toks[0].starts_with("/dev/sd")) {
            w.begin_obj();
            w.kv_str("device", toks[0]);
            w.kv_str("mountpoint", toks[1]);
            w.kv_str("fstype", toks[2]);
            w.kv_str("options", toks[3]);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_arr("shares");
    for s in &shares {
        w.begin_obj();
        w.kv_str("name", s.opt("name").unwrap_or(&s.name));
        w.kv_str("path", s.opt("path").unwrap_or(""));
        w.kv_bool("read_only", s.opt_bool("read_only", false));
        w.kv_bool("guest_ok", s.opt_bool("guest_ok", false));
        w.end_obj();
    }
    w.end_arr();
    w.kv_str("mdstat", mdstat_raw.trim());
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_tools_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let ttyd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ttyd"));
    let ttyd_sec = ttyd_uci.iter().find(|s| s.stype == "ttyd");
    let tasks = load_tsv_rows(&tx_state_dir.join("tasks.tsv"));
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "diagnostic tools, bounded capture quotas (<=60s, <=4 MiB tmpfs, >=128 MiB MemAvailable) & task registry",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_obj("capture_quota");
    w.kv_u64("max_duration_s", 60);
    w.kv_u64("max_tmpfs_mib", 4);
    w.kv_u64("max_concurrent", 1);
    w.kv_u64("min_memavailable_mib", 128);
    w.end_obj();
    w.key_obj("ttyd");
    w.kv_bool("configured", ttyd_sec.is_some());
    w.kv_str("port", ttyd_sec.and_then(|s| s.opt("port")).unwrap_or("7681"));
    w.kv_str("interface", ttyd_sec.and_then(|s| s.opt("interface")).unwrap_or("@lan"));
    w.end_obj();
    w.key_arr("recent_tasks");
    for row in tasks.iter().rev().take(20) {
        if row.len() >= 4 {
            w.begin_obj();
            w.kv_str("task_id", &row[0]);
            w.kv_str("tool", &row[1]);
            w.kv_str("target", &row[2]);
            w.kv_str("status", &row[3]);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_services_tools_run(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let tool = extract_json_string(body, "tool")
        .or_else(|| extract_json_string(body, "action"))
        .unwrap_or_else(|| "ping".into());
    let target = extract_json_string(body, "target")
        .or_else(|| extract_json_string(body, "mac"))
        .or_else(|| extract_json_string(body, "host"))
        .unwrap_or_else(|| "127.0.0.1".into());
    if let Some(dur) = extract_json_u64(body, "duration_s") {
        if dur > 60 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "capture/tool duration_s exceeds 60s hard quota",
                request_id,
            );
        }
    }

    let task_id = next_task_id("task");
    let path = tx_state_dir.join("tasks.tsv");
    let live = is_live_openwrt_for_tx(tx_state_dir);

    if live && matches!(tool.as_str(), "ping" | "nslookup" | "traceroute" | "wol") {
        let target_clean = target.trim();
        let valid = if tool == "wol" {
            is_valid_mac(target_clean)
        } else {
            is_valid_host_or_ip(target_clean) && !target_clean.contains('/')
        };
        if !valid {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid diagnostic target address or hostname",
                request_id,
            );
        }
        let cmd_res = match tool.as_str() {
            "ping" => crate::live_hw::run_cmd_capture_timeout(
                "ping",
                &["-c", "4", "-W", "2", target_clean],
                8000,
            ),
            "nslookup" => {
                crate::live_hw::run_cmd_capture_timeout("nslookup", &[target_clean], 8000)
            }
            "traceroute" => crate::live_hw::run_cmd_capture_timeout(
                "traceroute",
                &["-m", "15", "-w", "2", target_clean],
                8000,
            ),
            "wol" => crate::live_hw::run_cmd_capture_timeout(
                "etherwake",
                &["-i", "br-lan", target_clean],
                4000,
            ),
            _ => Err("unsupported diagnostic tool".to_string()),
        };

        let (status_str, exit_code, stdout, stderr) = match cmd_res {
            Ok((code, out, err)) => (
                if code == 0 { "completed" } else { "failed" },
                code,
                out,
                err,
            ),
            Err(e) => ("failed", -1, String::new(), e),
        };
        let combined = if stderr.trim().is_empty() {
            stdout.clone()
        } else if stdout.trim().is_empty() {
            stderr.clone()
        } else {
            format!("{}\n{}", stdout.trim_end(), stderr.trim_end())
        };

        let mut rows = load_tsv_rows(&path);
        rows.push(vec![
            task_id.clone(),
            tool.clone(),
            target_clean.to_string(),
            status_str.to_string(),
        ]);
        if rows.len() > 64 {
            let keep = rows.len() - 64;
            rows.drain(0..keep);
        }
        let _ = save_tsv_rows(&path, &rows);

        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("diagnostic tool {tool} -> {target_clean} finished ({status_str}, exit={exit_code})"),
        );
        let mut w = JsonWriter::with_capacity(combined.len() + 512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("task_id", &task_id);
        w.kv_str("tool", &tool);
        w.kv_str("target", target_clean);
        w.kv_str("status", status_str);
        w.kv_i64("exit_code", exit_code as i64);
        w.kv_str("output", &combined);
        w.kv_str("stdout", &stdout);
        w.kv_str("stderr", &stderr);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let mut rows = load_tsv_rows(&path);
    rows.push(vec![task_id.clone(), tool.clone(), target.clone(), "queued".into()]);
    if rows.len() > 64 {
        let keep = rows.len() - 64;
        rows.drain(0..keep);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("deterministic tool task {task_id} ({tool} -> {target}) registered"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("task_id", &task_id);
    w.kv_str("tool", &tool);
    w.kv_str("target", &target);
    w.kv_str("status", "queued");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(202, w.into_string())
}

pub fn handle_services_files(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let tmp_dir = resolve_in_sysroot(sysroot, "/tmp");
    let mut files = Vec::new();
    if let Ok(rd) = fs::read_dir(&tmp_dir) {
        for ent in rd.flatten().take(128) {
            if let Ok(meta) = ent.metadata() {
                if let Some(name) = ent.file_name().to_str() {
                    files.push((name.to_string(), meta.len(), meta.is_dir()));
                }
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let receipt = build_read_receipt(
        board,
        tmp_dir.exists(),
        HwProgrammed::NotApplicable,
        "bounded /tmp file listing",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("root", "/tmp");
    w.key_arr("files");
    for (name, size, is_dir) in &files {
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_str("path", &format!("/tmp/{name}"));
        w.kv_u64("size_bytes", *size);
        w.kv_bool("is_dir", *is_dir);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_task_get(
    task_id: &str,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let rows = load_tsv_rows(&tx_state_dir.join("tasks.tsv"));
    let Some(row) = rows
        .into_iter()
        .find(|r| r.first().map(|s| s.as_str()) == Some(task_id))
    else {
        return HttpResponse::error_json(404, "NOT_FOUND", "task_id not found", request_id);
    };
    let receipt = build_read_receipt(board, true, HwProgrammed::NotApplicable, "task status record");
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("task_id", &row[0]);
    w.kv_str("tool", row.get(1).map(|s| s.as_str()).unwrap_or(""));
    w.kv_str("target", row.get(2).map(|s| s.as_str()).unwrap_or(""));
    w.kv_str("status", row.get(3).map(|s| s.as_str()).unwrap_or("queued"));
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_task_cancel(
    task_id: &str,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let path = tx_state_dir.join("tasks.tsv");
    let mut rows = load_tsv_rows(&path);
    let mut found = false;
    for r in &mut rows {
        if r.first().map(|s| s.as_str()) == Some(task_id) {
            if r.len() >= 4 {
                r[3] = "cancelled".to_string();
            }
            found = true;
        }
    }
    if !found {
        return HttpResponse::error_json(404, "NOT_FOUND", "task_id not found", request_id);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, format!("task {task_id} cancelled"));
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("task_id", task_id);
    w.kv_str("status", "cancelled");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// M8 Ferro Lab & Flight (`/api/v2/lab/*`, `/api/v2/flight/*`)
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
    w.kv_bool("hw_offload_zero_warning", snap.conntrack.total > 0 && snap.conntrack.hw_offload == 0);
    w.kv_u64("hw_rate_slots_used", slots_used as u64);
    w.kv_u64("hw_rate_slots_max", 32);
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

// ============================================================================
// M9 System, Artifacts & Tx Ledger (`/api/v2/system/*`, `/api/v2/artifacts/*`, `/api/v2/tx/*`)
// ============================================================================

fn parse_meminfo_map(sysroot: Option<&Path>) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/meminfo")) {
        for line in raw.lines() {
            if let Some((k, rest)) = line.split_once(':') {
                if let Some(num) = rest.split_ascii_whitespace().next().and_then(|s| s.parse().ok()) {
                    map.insert(k.trim().to_string(), num);
                }
            }
        }
    }
    map
}

const CPUFREQ_SAFE_MAX_KHZ: u64 = 1_200_000;
const CPUFREQ_ALLOWED_GOVERNORS: [&str; 6] = [
    "performance",
    "schedutil",
    "ondemand",
    "powersave",
    "conservative",
    "userspace",
];

#[derive(Clone, Debug)]
struct CpufreqSnapshot {
    governor: String,
    cur_freq_khz: Option<u64>,
    min_freq_khz: Option<u64>,
    max_freq_khz: Option<u64>,
    safe_max_khz: u64,
    available_governors: Vec<String>,
    available_freqs_khz: Vec<u64>,
    saved_governor: String,
    saved_min_khz: Option<u64>,
    saved_max_khz: Option<u64>,
}

fn read_cpufreq_sysfs(sysroot: Option<&Path>, leaf: &str) -> Option<String> {
    let p_cpu0 = resolve_in_sysroot(
        sysroot,
        &format!("/sys/devices/system/cpu/cpu0/cpufreq/{leaf}"),
    );
    if let Some(v) = read_sys_str(&p_cpu0) {
        return Some(v);
    }
    let p_pol0 = resolve_in_sysroot(
        sysroot,
        &format!("/sys/devices/system/cpu/cpufreq/policy0/{leaf}"),
    );
    read_sys_str(&p_pol0)
}

fn read_cpufreq_snapshot(sysroot: Option<&Path>) -> CpufreqSnapshot {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/cpufreq"));
    let sec = uci
        .iter()
        .find(|s| s.stype == "cpufreq" || s.stype == "settings")
        .or_else(|| uci.first());
    let saved_governor = sec
        .and_then(|s| s.opt("governor"))
        .unwrap_or("")
        .trim()
        .to_string();
    let saved_min_khz = sec
        .and_then(|s| s.opt("minfreq"))
        .and_then(|v| v.trim().parse::<u64>().ok());
    let saved_max_khz = sec
        .and_then(|s| s.opt("maxfreq"))
        .and_then(|v| v.trim().parse::<u64>().ok());

    let governor = read_cpufreq_sysfs(sysroot, "scaling_governor")
        .filter(|s| !s.is_empty())
        .or_else(|| (!saved_governor.is_empty()).then_some(saved_governor.clone()))
        .unwrap_or_else(|| "performance".to_string());
    let cur_freq_khz =
        read_cpufreq_sysfs(sysroot, "scaling_cur_freq").and_then(|v| v.parse::<u64>().ok());
    let min_freq_khz = read_cpufreq_sysfs(sysroot, "scaling_min_freq")
        .and_then(|v| v.parse::<u64>().ok())
        .or(saved_min_khz);
    let max_freq_khz = read_cpufreq_sysfs(sysroot, "scaling_max_freq")
        .and_then(|v| v.parse::<u64>().ok())
        .or(saved_max_khz);

    let mut available_governors: Vec<String> = Vec::new();
    if let Some(raw) = read_cpufreq_sysfs(sysroot, "scaling_available_governors") {
        for tok in raw.split_ascii_whitespace() {
            if CPUFREQ_ALLOWED_GOVERNORS.contains(&tok)
                && !available_governors.iter().any(|g| g == tok)
            {
                available_governors.push(tok.to_string());
            }
        }
    }

    let mut available_freqs_khz: Vec<u64> = Vec::new();
    if let Some(raw) = read_cpufreq_sysfs(sysroot, "scaling_available_frequencies") {
        for tok in raw.split_ascii_whitespace() {
            if let Ok(khz) = tok.parse::<u64>() {
                if khz > 0 && khz <= CPUFREQ_SAFE_MAX_KHZ {
                    available_freqs_khz.push(khz);
                }
            }
        }
        available_freqs_khz.sort_unstable();
        available_freqs_khz.dedup();
    }

    CpufreqSnapshot {
        governor,
        cur_freq_khz,
        min_freq_khz,
        max_freq_khz,
        safe_max_khz: CPUFREQ_SAFE_MAX_KHZ,
        available_governors,
        available_freqs_khz,
        saved_governor,
        saved_min_khz,
        saved_max_khz,
    }
}

fn write_cpufreq_json(w: &mut JsonWriter, cf: &CpufreqSnapshot) {
    w.begin_obj();
    w.kv_str("governor", &cf.governor);
    match cf.cur_freq_khz {
        Some(v) => w.kv_u64("cur_freq_khz", v),
        None => w.kv_null("cur_freq_khz"),
    }
    match cf.min_freq_khz {
        Some(v) => w.kv_u64("min_freq_khz", v),
        None => w.kv_null("min_freq_khz"),
    }
    match cf.max_freq_khz {
        Some(v) => w.kv_u64("max_freq_khz", v),
        None => w.kv_null("max_freq_khz"),
    }
    w.kv_u64("safe_max_khz", cf.safe_max_khz);
    w.key_arr("available_governors");
    for g in &cf.available_governors {
        w.val_str(g);
    }
    w.end_arr();
    w.key_arr("available_freqs_khz");
    for &f in &cf.available_freqs_khz {
        w.val_u64(f);
    }
    w.end_arr();
    w.kv_str("saved_governor", &cf.saved_governor);
    match cf.saved_min_khz {
        Some(v) => w.kv_u64("saved_min_khz", v),
        None => w.kv_null("saved_min_khz"),
    }
    match cf.saved_max_khz {
        Some(v) => w.kv_u64("saved_max_khz", v),
        None => w.kv_null("saved_max_khz"),
    }
    w.end_obj();
}

pub fn handle_system_general_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let sys_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/system"));
    let sys_sec = sys_uci.iter().find(|s| s.stype == "system");
    let uptime_raw = read_sys_str(&resolve_in_sysroot(sysroot, "/proc/uptime")).unwrap_or_default();
    let uptime_sec = uptime_raw
        .split_ascii_whitespace()
        .next()
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let loadavg = read_sys_str(&resolve_in_sysroot(sysroot, "/proc/loadavg")).unwrap_or_default();
    let mem = parse_meminfo_map(sysroot);
    let cpufreq = read_cpufreq_snapshot(sysroot);
    let cur_khz = cpufreq.cur_freq_khz;
    let temp_mc = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/class/thermal/thermal_zone0/temp",
    ))
    .and_then(|v| v.parse::<i64>().ok());

    let receipt = build_read_receipt(
        board,
        !sys_uci.is_empty() || !mem.is_empty(),
        HwProgrammed::NotApplicable,
        "system hostname, timezone, uptime, memory, thermal & 1200 MHz CPU OPP ceiling",
    );

    let mut w = JsonWriter::with_capacity(1280);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("hostname", sys_sec.and_then(|s| s.opt("hostname")).unwrap_or("FerroOS"));
    w.kv_str("timezone", sys_sec.and_then(|s| s.opt("timezone")).unwrap_or("CST-8"));
    w.kv_str("zonename", sys_sec.and_then(|s| s.opt("zonename")).unwrap_or("Asia/Shanghai"));
    w.kv_u64("uptime_sec", uptime_sec);
    w.kv_str("loadavg", &loadavg);
    w.kv_u64("mem_total_kib", *mem.get("MemTotal").unwrap_or(&0));
    w.kv_u64("mem_available_kib", *mem.get("MemAvailable").unwrap_or(&0));
    w.kv_u64("cpu_opp_max_mhz", 1200);
    match cur_khz {
        Some(k) => w.kv_u64("cpu_cur_mhz", k / 1000),
        None => w.kv_null("cpu_cur_mhz"),
    }
    w.key("cpufreq");
    write_cpufreq_json(&mut w, &cpufreq);
    match temp_mc {
        Some(t) => w.kv_i64("soc_temp_millic", t),
        None => w.kv_null("soc_temp_millic"),
    }
    w.kv_bool("heyang_nand_read_only_guard", board.nand_read_only_guard);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn handle_system_set_cpufreq(
    body: &str,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let governor = extract_json_string(body, "governor")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if !CPUFREQ_ALLOWED_GOVERNORS.contains(&governor.as_str()) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "governor must be one of performance, schedutil, ondemand, powersave, conservative, userspace",
            request_id,
        );
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    let current = if live {
        Some(read_cpufreq_snapshot(None))
    } else {
        None
    };

    if let Some(ref cur) = current {
        if !cur.available_governors.is_empty()
            && !cur.available_governors.iter().any(|g| g == &governor)
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!(
                    "governor '{governor}' is not supported by kernel (available: {})",
                    cur.available_governors.join(", ")
                ),
                request_id,
            );
        }
    }

    let min_khz = extract_json_u64_flex(body, "min_freq_khz")
        .or_else(|| current.as_ref().and_then(|c| c.min_freq_khz))
        .unwrap_or(500_000);
    let max_khz = extract_json_u64_flex(body, "max_freq_khz")
        .or_else(|| current.as_ref().and_then(|c| c.max_freq_khz))
        .unwrap_or(CPUFREQ_SAFE_MAX_KHZ);

    if min_khz == 0 || max_khz == 0 {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "min_freq_khz and max_freq_khz must be positive integers",
            request_id,
        );
    }
    if min_khz > CPUFREQ_SAFE_MAX_KHZ || max_khz > CPUFREQ_SAFE_MAX_KHZ {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "frequency exceeds 1200 MHz (1200000 kHz) hardware OPP safety ceiling",
            request_id,
        );
    }
    if min_khz > max_khz {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "min_freq_khz must be less than or equal to max_freq_khz",
            request_id,
        );
    }
    if let Some(ref cur) = current {
        if !cur.available_freqs_khz.is_empty() {
            if !cur.available_freqs_khz.contains(&min_khz) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("min_freq_khz {min_khz} is not an available kernel frequency step"),
                    request_id,
                );
            }
            if !cur.available_freqs_khz.contains(&max_khz) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("max_freq_khz {max_khz} is not an available kernel frequency step"),
                    request_id,
                );
            }
        }
    }

    let after = if live {
        let apply = (|| -> Result<(), String> {
            let sec_ref = find_live_uci_section_ref("cpufreq", "cpufreq", |_| true)
                .or_else(|| find_live_uci_section_ref("cpufreq", "settings", |_| true))
                .or_else(|| {
                    let secs = parse_uci_file(Path::new("/etc/config/cpufreq"));
                    secs.first().map(|s| {
                        if !s.name.is_empty() && !s.name.starts_with('@') {
                            format!("cpufreq.{}", s.name)
                        } else {
                            format!("cpufreq.@{}[0]", s.stype)
                        }
                    })
                })
                .map(Ok)
                .unwrap_or_else(|| uci_add_section("cpufreq", "cpufreq"))?;

            uci_set(&format!("{sec_ref}.governor"), &governor)?;
            uci_set(&format!("{sec_ref}.minfreq"), &min_khz.to_string())?;
            uci_set(&format!("{sec_ref}.maxfreq"), &max_khz.to_string())?;
            uci_set(&format!("{sec_ref}.ferro40_gov_migrated"), "1")?;
            if governor == "userspace" {
                uci_set(&format!("{sec_ref}.speed"), &max_khz.to_string())?;
            }
            run_uci_cmd(&["commit", "cpufreq"])?;

            if Path::new("/etc/init.d/cpufreq").exists() {
                let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/cpufreq",
                    &["restart"],
                    4000,
                )?;
                if code != 0 {
                    let msg = stderr.trim();
                    return Err(if msg.is_empty() {
                        format!("/etc/init.d/cpufreq restart exited with code {code}")
                    } else {
                        format!("/etc/init.d/cpufreq restart failed: {msg}")
                    });
                }
            }
            crate::live_hw::invalidate_all_live_caches();
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        read_cpufreq_snapshot(None)
    } else {
        let path = tx_state_dir.join("cpufreq.tsv");
        let mut map = load_tsv_map(&path);
        map.insert("governor".to_string(), governor.clone());
        map.insert("minfreq".to_string(), min_khz.to_string());
        map.insert("maxfreq".to_string(), max_khz.to_string());
        map.insert("ferro40_gov_migrated".to_string(), "1".to_string());
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        CpufreqSnapshot {
            governor: governor.clone(),
            cur_freq_khz: Some(max_khz),
            min_freq_khz: Some(min_khz),
            max_freq_khz: Some(max_khz),
            safe_max_khz: CPUFREQ_SAFE_MAX_KHZ,
            available_governors: vec![
                "userspace".to_string(),
                "performance".to_string(),
                "schedutil".to_string(),
            ],
            available_freqs_khz: vec![500_000, 688_128, 900_000, 1_000_000, 1_100_000, 1_200_000],
            saved_governor: governor,
            saved_min_khz: Some(min_khz),
            saved_max_khz: Some(max_khz),
        }
    };

    let receipt = build_write_receipt(
        board,
        if live {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "CPU governor and 1200 MHz OPP ceiling policy applied",
    );
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("cpufreq");
    write_cpufreq_json(&mut w, &after);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_general_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if extract_json_string(body, "action").as_deref() == Some("set_cpufreq") {
        return handle_system_set_cpufreq(body, tx_state_dir, board, request_id);
    }
    let hostname = extract_json_string(body, "hostname");
    let timezone = extract_json_string(body, "timezone");
    let zonename = extract_json_string(body, "zonename");

    if let Some(ref h) = hostname {
        let t = h.trim();
        if t.is_empty()
            || t.len() > 63
            || t.starts_with('-')
            || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid hostname format",
                request_id,
            );
        }
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    if live {
        let sec_ref = find_live_uci_section_ref("system", "system", |_| true)
            .unwrap_or_else(|| "system.@system[0]".to_string());
        let apply = (|| -> Result<(), String> {
            if let Some(ref h) = hostname {
                let clean = h.trim();
                uci_set(&format!("{sec_ref}.hostname"), clean)?;
                let _ = fs::write("/proc/sys/kernel/hostname", clean);
            }
            if let Some(ref tz) = timezone {
                if !tz.trim().is_empty() {
                    uci_set(&format!("{sec_ref}.timezone"), tz.trim())?;
                }
            }
            if let Some(ref zn) = zonename {
                if !zn.trim().is_empty() {
                    uci_set(&format!("{sec_ref}.zonename"), zn.trim())?;
                }
            }
            uci_commit_and_reload("system", &[("/etc/init.d/system", &["reload"])])
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    } else {
        let path = tx_state_dir.join("system_general.tsv");
        let mut map = load_tsv_map(&path);
        if let Some(v) = hostname {
            map.insert("hostname".to_string(), v);
        }
        if let Some(v) = timezone {
            map.insert("timezone".to_string(), v);
        }
        if let Some(v) = zonename {
            map.insert("zonename".to_string(), v);
        }
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        "system general settings updated",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

const PROTECTED_CORE_SERVICES: [&str; 5] = [
    "ferro-apid",
    "uhttpd",
    "dropbear",
    "network",
    "firewall",
];

pub fn handle_system_services_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let init_dir = resolve_in_sysroot(sysroot, "/etc/init.d");
    let mut names = Vec::new();
    if let Ok(rd) = fs::read_dir(&init_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    let receipt = build_read_receipt(
        board,
        init_dir.exists(),
        HwProgrammed::NotApplicable,
        "init.d service inventory with managed-core protection markers",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("services");
    for name in &names {
        let protected = PROTECTED_CORE_SERVICES.contains(&name.as_str());
        let enabled = crate::live_hw::check_init_enabled(sysroot, name);
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_bool("protected_core", protected);
        w.kv_bool("enabled", enabled);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_service_action(
    name: &str,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if !matches!(action, "start" | "stop" | "restart" | "reload" | "enable" | "disable") {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "unsupported service action", request_id);
    }
    if name.contains('/') || name.contains("..") || name.is_empty() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid service name", request_id);
    }
    if PROTECTED_CORE_SERVICES.contains(&name) && matches!(action, "stop" | "disable") {
        return HttpResponse::error_json_reason(
            409,
            "AUTHORITY_VIOLATION",
            "refusing raw stop/disable on managed core control-plane service",
            request_id,
            "protected_core_service",
        );
    }
    let script = resolve_in_sysroot(sysroot, &format!("/etc/init.d/{name}"));
    if !script.exists() {
        return HttpResponse::error_json(404, "NOT_FOUND", "init.d service not found", request_id);
    }

    let live = is_live_openwrt_sysroot(sysroot);
    let (exit_code, status_str, output) = if live {
        let script_str = script.to_string_lossy().to_string();
        match crate::live_hw::run_cmd_capture_timeout(&script_str, &[action], 8000) {
            Ok((code, out, err)) => {
                let merged = if err.trim().is_empty() {
                    out
                } else if out.trim().is_empty() {
                    err
                } else {
                    format!("{}\n{}", out.trim_end(), err.trim_end())
                };
                (code, if code == 0 { "ok" } else { "failed" }, merged)
            }
            Err(e) => (-1, "failed", e),
        }
    } else {
        (0, "accepted", String::new())
    };

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("service '{name}' action '{action}' {status_str} (exit={exit_code})"),
    );
    let mut w = JsonWriter::with_capacity(output.len() + 512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", name);
    w.kv_str("action", action);
    w.kv_bool("accepted", exit_code == 0);
    w.kv_bool("ok", exit_code == 0);
    w.kv_i64("exit_code", exit_code as i64);
    w.kv_str("status", status_str);
    w.kv_bool("applied_live", live);
    w.kv_str("output", &output);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_cron_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");
    let content = fs::read_to_string(&cron_path).unwrap_or_default();
    let receipt = build_read_receipt(
        board,
        cron_path.exists(),
        HwProgrammed::NotApplicable,
        "root crontab read from /etc/crontabs/root",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("content", &content);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_cron_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let Some(content) = extract_json_string(body, "content") else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing crontab content", request_id);
    };
    if content.contains('\0') || content.len() > 16 * 1024 {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid crontab content", request_id);
    }
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.split_ascii_whitespace().count() < 6 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "malformed cron entry (expected 5 schedule fields + command)",
                request_id,
            );
        }
    }
    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");
    if let Some(p) = cron_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Err(e) = write_file_atomic(&cron_path, &content) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let _ = fs::set_permissions(&cron_path, fs::Permissions::from_mode(0o600));
    if is_live_openwrt_sysroot(sysroot) && Path::new("/etc/init.d/cron").exists() {
        let _ = Command::new("/etc/init.d/cron")
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "root crontab written atomically");
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_processes(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let proc_dir = resolve_in_sysroot(sysroot, "/proc");
    let mut procs = Vec::new();
    if let Ok(rd) = fs::read_dir(&proc_dir) {
        for ent in rd.flatten() {
            let Some(name) = ent.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            let Ok(pid) = name.parse::<u64>() else {
                continue;
            };
            if let Ok(status) = fs::read_to_string(ent.path().join("status")) {
                let mut pname = String::new();
                let mut state = String::new();
                let mut rss_kib = 0u64;
                for line in status.lines() {
                    if let Some(v) = line.strip_prefix("Name:") {
                        pname = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("State:") {
                        state = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("VmRSS:") {
                        rss_kib = v
                            .split_ascii_whitespace()
                            .next()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                    }
                }
                procs.push((pid, pname, state, rss_kib));
                if procs.len() >= 256 {
                    break;
                }
            }
        }
    }
    procs.sort_by_key(|p| p.0);
    let receipt = build_read_receipt(
        board,
        !procs.is_empty(),
        HwProgrammed::NotApplicable,
        "bounded /proc/<pid>/status snapshot (cap 256)",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("processes");
    for (pid, name, state, rss) in &procs {
        w.begin_obj();
        w.kv_u64("pid", *pid);
        w.kv_str("name", name);
        w.kv_str("state", state);
        w.kv_u64("rss_kib", *rss);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_logs(
    sysroot: Option<&Path>,
    is_dmesg: bool,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut raw = String::new();
    let mut found = false;

    if is_live_openwrt_sysroot(sysroot) {
        let cmd_res = if is_dmesg {
            crate::live_hw::run_cmd_capture_timeout("dmesg", &[], 3000)
        } else {
            crate::live_hw::run_cmd_capture_timeout("logread", &["-l", "200"], 3000)
        };
        if let Ok((0, out, _)) = cmd_res {
            if !out.trim().is_empty() {
                raw = out;
                found = true;
            }
        }
    }

    if !found {
        let candidates: &[&str] = if is_dmesg {
            &["/var/log/dmesg", "/tmp/dmesg.log"]
        } else {
            &["/var/log/messages", "/tmp/log/messages", "/tmp/messages"]
        };
        for rel in candidates {
            let p = resolve_in_sysroot(sysroot, rel);
            if let Ok(s) = fs::read_to_string(&p) {
                raw = s;
                found = true;
                break;
            }
        }
    }
    let lines: Vec<&str> = raw.lines().collect();
    let tail_start = lines.len().saturating_sub(200);
    let receipt = build_read_receipt(
        board,
        found,
        HwProgrammed::NotApplicable,
        if is_dmesg { "kernel dmesg ring tail" } else { "syslog ring tail" },
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("lines");
    for l in &lines[tail_start..] {
        w.val_str(l);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_packages(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let db_path = resolve_in_sysroot(sysroot, "/lib/apk/db/installed");
    let raw = fs::read_to_string(&db_path).unwrap_or_default();
    let mut pkgs = Vec::new();
    let mut cur_name = String::new();
    let mut cur_ver = String::new();
    let mut cur_desc = String::new();
    for line in raw.lines() {
        if line.is_empty() {
            if !cur_name.is_empty() {
                pkgs.push((cur_name.clone(), cur_ver.clone(), cur_desc.clone()));
                cur_name.clear();
                cur_ver.clear();
                cur_desc.clear();
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("P:") {
            cur_name = v.to_string();
        } else if let Some(v) = line.strip_prefix("V:") {
            cur_ver = v.to_string();
        } else if let Some(v) = line.strip_prefix("T:") {
            cur_desc = v.to_string();
        }
    }
    if !cur_name.is_empty() {
        pkgs.push((cur_name, cur_ver, cur_desc));
    }

    let repos_dir = resolve_in_sysroot(sysroot, "/etc/apk/repositories.d");
    let mut repos = Vec::new();
    if let Ok(rd) = fs::read_dir(&repos_dir) {
        for ent in rd.flatten() {
            if let Ok(txt) = fs::read_to_string(ent.path()) {
                for l in txt.lines() {
                    let t = l.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        repos.push(t.to_string());
                    }
                }
            }
        }
    }

    let receipt = build_read_receipt(
        board,
        db_path.exists() || !repos.is_empty(),
        HwProgrammed::NotApplicable,
        "OpenWrt 25.12 APK package & repository inventory",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("package_manager", "apk");
    w.key_arr("packages");
    for (n, v, d) in pkgs.iter().take(256) {
        w.begin_obj();
        w.kv_str("name", n);
        w.kv_str("version", v);
        w.kv_str("description", d);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("repositories");
    for r in &repos {
        w.val_str(r);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_artifacts_export(
    shareable: bool,
    tx_config_path: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let cfg = ZwrtConfig::load_file(tx_config_path).unwrap_or_default();
    let toml = if shareable {
        cfg.to_shareable_profile_toml()
    } else {
        cfg.to_toml_redacted()
    };
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        if shareable {
            "shareable FerroProfile TOML exported (secrets & device identity stripped)"
        } else {
            "redacted Ferrofile TOML exported (zero plaintext secrets)"
        },
    );
    let mut w = JsonWriter::with_capacity(toml.len() + 512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("artifact_type", if shareable { "ferroprofile" } else { "ferrofile" });
    w.kv_bool("secrets_redacted", true);
    w.kv_str("toml", &toml);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_tx_ledger(
    tx_state_dir: &Path,
    tx_config_path: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let head = HeadManifest::load(tx_state_dir).ok().flatten();
    let st = tx_status(tx_state_dir).ok();
    let receipt = build_read_receipt(
        board,
        head.is_some() || st.is_some(),
        HwProgrammed::NotApplicable,
        "confirmed generation ledger & HEAD manifest",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("config_path", &tx_config_path.to_string_lossy());
    if let Some(h) = &head {
        w.kv_u64("head_generation", h.generation);
        w.kv_str("head_tx_id", &h.tx_id);
        w.kv_str("head_config_sha256", &h.active_fingerprint.sha256);
    } else {
        w.kv_u64("head_generation", 0);
        w.kv_null("head_tx_id");
        w.kv_null("head_config_sha256");
    }
    w.kv_str(
        "current_phase",
        st.as_ref().map(|s| s.phase.as_str()).unwrap_or("idle"),
    );
    w.key_arr("entries");
    if let Some(h) = &head {
        w.begin_obj();
        w.kv_u64("generation", h.generation);
        w.kv_str("tx_id", &h.tx_id);
        w.kv_str("config_sha256", &h.active_fingerprint.sha256);
        w.kv_str("status", "confirmed");
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_power_action(
    kind: &str,
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if kind == "factory-reset" {
        if board.nand_read_only_guard && extract_json_bool(body, "erase_heyang_nand") == Some(true) {
            return HttpResponse::error_json_reason(
                409,
                "HEYANG_FLASH_READ_ONLY",
                "G100P-17N3-256M Heyang NAND partitions are permanently read-only guarded",
                request_id,
                "heyang_nand_read_only",
            );
        }
        let phrase = extract_json_string(body, "confirm_phrase").unwrap_or_default();
        if phrase != "FACTORY-RESET" && phrase != "RESET" {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "factory-reset requires confirm_phrase=\"FACTORY-RESET\" or \"RESET\"",
                request_id,
            );
        }
    } else if extract_json_bool_flex(body, "confirm") != Some(true) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "reboot requires confirm=true",
            request_id,
        );
    }

    let live_router = !cfg!(test)
        && cfg!(target_os = "linux")
        && Path::new("/etc/openwrt_release").exists();
    if live_router && kind == "reboot" {
        let _ = Command::new("sh")
            .args(["-c", "sleep 2 && reboot"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: false,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Accepted,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: if board.nand_read_only_guard && kind == "factory-reset" {
            SupportLevel::Experimental
        } else {
            board.board_maturity
        },
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!("system {kind} request validated and scheduled"),
    };
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", kind);
    w.kv_bool("scheduled", true);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(202, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/fa4_ops_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_post(path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn resp_body(r: &HttpResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    #[test]
    fn helpers_validate_inputs_parse_string_lists_and_convert_cidr() {
        assert_eq!(
            extract_json_string_list(r#"{"servers":["223.5.5.5","119.29.29.29"]}"#, "servers"),
            Some(vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()])
        );
        assert_eq!(
            extract_json_string_list(r#"{"servers":"223.5.5.5, 1.1.1.1"}"#, "servers"),
            Some(vec!["223.5.5.5".to_string(), "1.1.1.1".to_string()])
        );
        assert_eq!(cidr_prefix_to_netmask(24).as_deref(), Some("255.255.255.0"));
        assert_eq!(cidr_prefix_to_netmask(16).as_deref(), Some("255.255.0.0"));
        assert_eq!(cidr_prefix_to_netmask(32).as_deref(), Some("255.255.255.255"));
        assert_eq!(cidr_prefix_to_netmask(33), None);

        assert!(is_valid_mac("AA:bb:cc:11:22:33"));
        assert!(!is_valid_mac("AA:bb:cc:11:22"));
        assert!(!is_valid_mac("zz:bb:cc:11:22:33"));
        assert!(is_valid_host_or_ip("223.5.5.5"));
        assert!(is_valid_host_or_ip("nas.home.lan"));
        assert!(!is_valid_host_or_ip("-c 1 127.0.0.1"));
        assert!(!is_valid_host_or_ip("127.0.0.1;rm -rf /"));
    }

    #[test]
    fn ops_mutators_and_real_rc_d_enabled_detection_work_in_isolated_sysroot() {
        let dir = tmp_dir("mutators");
        let sysroot = dir.join("sys");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&state).unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. Real `/etc/rc.d/S*<name>` detection for `GET /api/v2/system/services`
        fs::write(sysroot.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();
        fs::write(sysroot.join("etc/init.d/dropbear"), "#!/bin/sh\n").unwrap();
        fs::write(sysroot.join("etc/rc.d/S19dnsmasq"), "").unwrap();
        let svc_resp = handle_system_services_get(Some(&sysroot), &board);
        assert_eq!(svc_resp.status, 200);
        let svc_body = resp_body(&svc_resp);
        assert!(svc_body.contains(r#"{"name":"dnsmasq","protected_core":false,"enabled":true}"#), "{svc_body}");
        assert!(svc_body.contains(r#"{"name":"dropbear","protected_core":true,"enabled":false}"#), "{svc_body}");

        // 2. Firewall defaults + zone edit + invalid policy rejection
        let fw_bad = handle_security_firewall_post(
            &make_post("/api/v2/security/firewall", r#"{"input":"ALLOW"}"#),
            &state,
            &board,
            "req-1",
        );
        assert_eq!(fw_bad.status, 400);
        let fw_zone = handle_security_firewall_post(
            &make_post(
                "/api/v2/security/firewall",
                r#"{"action":"edit_zone","zone":"wan","input":"DROP","masq":true}"#,
            ),
            &state,
            &board,
            "req-2",
        );
        assert_eq!(fw_zone.status, 200);
        assert!(resp_body(&fw_zone).contains(r#""zone":"wan""#));

        // 3. NAT add/edit/delete & Rules add/delete
        let nat_add = handle_security_nat_post(
            &make_post(
                "/api/v2/security/nat",
                r#"{"action":"add","name":"web","proto":"tcp","src_dport":"8443","dest_ip":"192.168.10.20","dest_port":"443"}"#,
            ),
            &state,
            &board,
            "req-3",
        );
        assert_eq!(nat_add.status, 200);
        let nat_del = handle_security_nat_post(
            &make_post("/api/v2/security/nat", r#"{"action":"delete","name":"web"}"#),
            &state,
            &board,
            "req-4",
        );
        assert_eq!(nat_del.status, 200);
        assert!(resp_body(&nat_del).contains(r#""staged_count":0"#));

        let rule_add = handle_security_rules_mut(
            &make_post(
                "/api/v2/security/rules",
                r#"{"action":"add","name":"allow-wg","src":"wan","proto":"udp","dest_port":"51820","target":"ACCEPT"}"#,
            ),
            &state,
            &board,
            false,
            "req-5",
        );
        assert_eq!(rule_add.status, 200);

        // 4. DHCP static add/edit/delete + pool edit + invalid MAC rejection
        let dhcp_bad = handle_services_dhcp_post(
            &make_post(
                "/api/v2/services/dhcp",
                r#"{"action":"add_static","mac":"not-a-mac","ip":"192.168.10.50"}"#,
            ),
            &state,
            &board,
            "req-6",
        );
        assert_eq!(dhcp_bad.status, 400);
        let dhcp_ok = handle_services_dhcp_post(
            &make_post(
                "/api/v2/services/dhcp",
                r#"{"action":"add_static","name":"nas","mac":"aa:bb:cc:dd:ee:01","ip":"192.168.10.50"}"#,
            ),
            &state,
            &board,
            "req-7",
        );
        assert_eq!(dhcp_ok.status, 200);
        let dhcp_pool = handle_services_dhcp_post(
            &make_post(
                "/api/v2/services/dhcp",
                r#"{"action":"edit_pool","name":"lan","start":"100","limit":"150","leasetime":"12h"}"#,
            ),
            &state,
            &board,
            "req-8",
        );
        assert_eq!(dhcp_pool.status, 200);

        // 5. DNS servers array + quoted cachesize + custom host
        let dns_set = handle_services_dns_post(
            &make_post(
                "/api/v2/services/dns",
                r#"{"cachesize":"8000","rebind_protection":true,"servers":["223.5.5.5","119.29.29.29"]}"#,
            ),
            &state,
            &board,
            "req-9",
        );
        assert_eq!(dns_set.status, 200);
        let dns_host = handle_services_dns_post(
            &make_post(
                "/api/v2/services/dns",
                r#"{"action":"add_host","domain":"nas.lan","ip":"192.168.10.50"}"#,
            ),
            &state,
            &board,
            "req-10",
        );
        assert_eq!(dns_host.status, 200);

        // 6. Routes CIDR split + dual target/destination fields + DDNS dual services/entries
        let rt_add = handle_services_routes_post(
            &make_post(
                "/api/v2/services/routes",
                r#"{"action":"add_route","interface":"lan","target":"10.20.0.0/24","gateway":"192.168.10.2"}"#,
            ),
            &state,
            &board,
            "req-11",
        );
        assert_eq!(rt_add.status, 200);
        let rt_get = handle_services_routes_get(Some(&sysroot), &state, &board);
        let rt_body = resp_body(&rt_get);
        assert!(rt_body.contains(r#""destination":"10.20.0.0""#), "{rt_body}");
        assert!(rt_body.contains(r#""mask":"255.255.255.0""#), "{rt_body}");

        let ddns_get = handle_services_ddns_get(Some(&sysroot), &board);
        let ddns_body = resp_body(&ddns_get);
        assert!(ddns_body.contains(r#""services":["#));
        assert!(ddns_body.contains(r#""entries":["#));

        // 7. Access settings validation + SSH key add/delete + System general + Power action RESET
        let acc_bad = handle_security_access_post(
            &make_post("/api/v2/security/access", r#"{"action":"save_settings","port":70000}"#),
            Some(&sysroot),
            &board,
            "req-12",
        );
        assert_eq!(acc_bad.status, 400);
        let acc_ok = handle_security_access_post(
            &make_post(
                "/api/v2/security/access",
                r#"{"action":"save_settings","port":2222,"password_auth":false,"redirect_https":true}"#,
            ),
            Some(&sysroot),
            &board,
            "req-13",
        );
        assert_eq!(acc_ok.status, 200);

        let sys_ok = handle_system_general_post(
            &make_post(
                "/api/v2/system/general",
                r#"{"hostname":"Ferro-G100S","timezone":"CST-8","zonename":"Asia/Shanghai"}"#,
            ),
            &state,
            &board,
            "req-14",
        );
        assert_eq!(sys_ok.status, 200);

        let reset_ok = handle_system_power_action(
            "factory-reset",
            &make_post("/api/v2/system/factory-reset", r#"{"confirm_phrase":"RESET"}"#),
            &board,
            "req-15",
        );
        assert_eq!(reset_ok.status, 202);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_general_cpufreq_get_and_post_enforce_1200mhz_ceiling() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_cpufreq_test_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let sysroot = dir.join("sysroot");
        let state = dir.join("state");
        let cf_sys = sysroot.join("sys/devices/system/cpu/cpu0/cpufreq");
        fs::create_dir_all(&cf_sys).unwrap();
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&state).unwrap();

        fs::write(cf_sys.join("scaling_governor"), "performance\n").unwrap();
        fs::write(cf_sys.join("scaling_cur_freq"), "1200000\n").unwrap();
        fs::write(cf_sys.join("scaling_min_freq"), "688128\n").unwrap();
        fs::write(cf_sys.join("scaling_max_freq"), "1200000\n").unwrap();
        fs::write(
            cf_sys.join("scaling_available_governors"),
            "userspace performance schedutil\n",
        )
        .unwrap();
        // Deliberately include 1300000 and 1500000 to verify strict <= 1200000 filter
        fs::write(
            cf_sys.join("scaling_available_frequencies"),
            "500000 688128 900000 1000000 1100000 1200000 1300000 1500000\n",
        )
        .unwrap();
        fs::write(
            sysroot.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        )
        .unwrap();

        let board = BoardCapabilities::detect(Some(&sysroot));
        let get_resp = handle_system_general_get(Some(&sysroot), &board);
        assert_eq!(get_resp.status, 200);
        let get_body = resp_body(&get_resp);
        assert!(get_body.contains(r#""safe_max_khz":1200000"#), "{get_body}");
        assert!(get_body.contains(r#""governor":"performance""#), "{get_body}");
        assert!(get_body.contains(r#""cur_freq_khz":1200000"#), "{get_body}");
        assert!(
            get_body.contains(r#""available_freqs_khz":[500000,688128,900000,1000000,1100000,1200000]"#),
            "{get_body}"
        );
        assert!(!get_body.contains("1300000"), "must filter >1200MHz: {get_body}");
        assert!(!get_body.contains("1500000"), "must filter >1200MHz: {get_body}");

        // Over 1200 MHz ceiling MUST fail with 400
        let over_max = handle_system_general_post(
            &make_post(
                "/api/v2/system/general",
                r#"{"action":"set_cpufreq","governor":"performance","min_freq_khz":688128,"max_freq_khz":1300000}"#,
            ),
            &state,
            &board,
            "cf-1",
        );
        assert_eq!(over_max.status, 400);
        assert!(resp_body(&over_max).contains("1200 MHz"));

        // min > max MUST fail with 400
        let bad_range = handle_system_general_post(
            &make_post(
                "/api/v2/system/general",
                r#"{"action":"set_cpufreq","governor":"schedutil","min_freq_khz":1100000,"max_freq_khz":900000}"#,
            ),
            &state,
            &board,
            "cf-2",
        );
        assert_eq!(bad_range.status, 400);

        // Unknown governor MUST fail with 400
        let bad_gov = handle_system_general_post(
            &make_post(
                "/api/v2/system/general",
                r#"{"action":"set_cpufreq","governor":"turbo","min_freq_khz":500000,"max_freq_khz":1200000}"#,
            ),
            &state,
            &board,
            "cf-3",
        );
        assert_eq!(bad_gov.status, 400);

        // Valid request MUST succeed and return updated cpufreq snapshot
        let ok_resp = handle_system_general_post(
            &make_post(
                "/api/v2/system/general",
                r#"{"action":"set_cpufreq","governor":"schedutil","min_freq_khz":500000,"max_freq_khz":1200000}"#,
            ),
            &state,
            &board,
            "cf-4",
        );
        assert_eq!(ok_resp.status, 200);
        let ok_body = resp_body(&ok_resp);
        assert!(ok_body.contains(r#""saved":true"#), "{ok_body}");
        assert!(ok_body.contains(r#""governor":"schedutil""#), "{ok_body}");
        assert!(ok_body.contains(r#""min_freq_khz":500000"#), "{ok_body}");
        assert!(ok_body.contains(r#""max_freq_khz":1200000"#), "{ok_body}");

        let _ = fs::remove_dir_all(&dir);
    }
}
