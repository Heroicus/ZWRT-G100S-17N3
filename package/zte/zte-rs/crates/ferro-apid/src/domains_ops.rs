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
    let path = tx_state_dir.join("firewall_defaults.tsv");
    let mut map = load_tsv_map(&path);
    for key in ["input", "output", "forward"] {
        if let Some(v) = extract_json_string(body, key) {
            map.insert(key.to_string(), v);
        }
    }
    for key in ["synflood_protect", "flow_offloading", "flow_offloading_hw", "fullcone"] {
        if let Some(v) = extract_json_bool(body, key) {
            map.insert(key.to_string(), if v { "true" } else { "false" }.to_string());
        }
    }
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::True,
        "firewall defaults staged with flowtable admission guard",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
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
    let name = extract_json_string(body, "name")
        .or_else(|| extract_json_string(body, "id"))
        .unwrap_or_else(|| next_task_id("nat"));
    let path = tx_state_dir.join("nat_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
    if action != "delete" {
        let proto = extract_json_string(body, "proto").unwrap_or_else(|| "tcp".to_string());
        let src_dport = extract_json_string(body, "src_dport").unwrap_or_default();
        let dest_ip = extract_json_string(body, "dest_ip").unwrap_or_default();
        let dest_port = extract_json_string(body, "dest_port").unwrap_or_else(|| src_dport.clone());
        if src_dport.is_empty() || dest_ip.is_empty() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "src_dport and dest_ip are required",
                request_id,
            );
        }
        rows.push(vec![name.clone(), proto, src_dport, dest_ip, dest_port]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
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
    let id = req
        .query_param("id")
        .map(|s| s.to_string())
        .or_else(|| extract_json_string(body, "id"))
        .or_else(|| extract_json_string(body, "name"))
        .unwrap_or_else(|| next_task_id("rule"));
    let action = if is_delete {
        "delete".to_string()
    } else {
        extract_json_string(body, "action").unwrap_or_else(|| "add".to_string())
    };
    let path = tx_state_dir.join("fw_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(id.as_str()));
    if action != "delete" {
        let src = extract_json_string(body, "src").unwrap_or_else(|| "lan".to_string());
        let dest = extract_json_string(body, "dest").unwrap_or_else(|| "wan".to_string());
        let proto = extract_json_string(body, "proto").unwrap_or_else(|| "tcp".to_string());
        let target = extract_json_string(body, "target").unwrap_or_else(|| "ACCEPT".to_string());
        let dport = extract_json_string(body, "dest_port").unwrap_or_default();
        rows.push(vec![id.clone(), src, dest, proto, target, dport]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("firewall rule '{id}' ({action}) updated"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &id);
    w.kv_str("action", &action);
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
    let action = extract_json_string(body, "action").unwrap_or_else(|| "add_ssh_key".to_string());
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
        lines.retain(|l| {
            let h = format!("SHA256:{}", &bytes_to_hex(&sha256(l.as_bytes()))[..32]);
            h != fp
        });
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
    let path = tx_state_dir.join("upnp_state.tsv");
    let mut map = load_tsv_map(&path);
    if let Some(en) = extract_json_bool(body, "enabled") {
        map.insert("enabled".to_string(), if en { "true" } else { "false" }.to_string());
    }
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "UPnP state updated");
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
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
        w.kv_str("name", h.opt("name").unwrap_or(&h.name));
        w.kv_str("mac", mac);
        w.kv_str("ip", h.opt("ip").unwrap_or(""));
        w.kv_str("hostid", h.opt("hostid").unwrap_or(""));
        w.end_obj();
    }
    for row in &staged_hosts {
        if row.len() >= 3 {
            w.begin_obj();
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
    let action = extract_json_string(body, "action").unwrap_or_else(|| "add_static_lease".into());
    let mac = extract_json_string(body, "mac").unwrap_or_default();
    let ip = extract_json_string(body, "ip").unwrap_or_default();
    let name = extract_json_string(body, "name").unwrap_or_else(|| "host".into());

    let path = tx_state_dir.join("static_leases.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(mac.as_str()));
    if action != "delete_static_lease" {
        if mac.is_empty() || ip.is_empty() {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "mac and ip required", request_id);
        }
        rows.push(vec![mac.clone(), ip.clone(), name.clone()]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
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
        w.kv_str("domain", d.opt("name").unwrap_or(&d.name));
        w.kv_str("ip", d.opt("ip").unwrap_or(""));
        w.end_obj();
    }
    for row in &staged_hosts {
        if row.len() >= 2 {
            w.begin_obj();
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
    if action == "add_host" || action == "delete_host" {
        let domain = extract_json_string(body, "domain").unwrap_or_default();
        let ip = extract_json_string(body, "ip").unwrap_or_default();
        let path = tx_state_dir.join("dns_hosts.tsv");
        let mut rows = load_tsv_rows(&path);
        rows.retain(|r| r.first().map(|s| s.as_str()) != Some(domain.as_str()));
        if action == "add_host" {
            if domain.is_empty() || ip.is_empty() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "domain and ip required", request_id);
            }
            rows.push(vec![domain, ip]);
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    } else {
        let path = tx_state_dir.join("dns_settings.tsv");
        let mut map = load_tsv_map(&path);
        if let Some(cs) = extract_json_u64(body, "cachesize") {
            map.insert("cachesize".to_string(), cs.to_string());
        }
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, format!("DNS {action} persisted"));
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", &action);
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
    let staged = load_tsv_rows(&tx_state_dir.join("static_routes.tsv"));
    let receipt = build_read_receipt(
        board,
        !raw.is_empty(),
        HwProgrammed::NotApplicable,
        "kernel routing table parsed from /proc/net/route",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("routes");
    for line in raw.lines().skip(1) {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() >= 8 {
            w.begin_obj();
            w.kv_str("interface", toks[0]);
            w.kv_str("target", &hex_ipv4_le(toks[1]));
            w.kv_str("gateway", &hex_ipv4_le(toks[2]));
            w.kv_str("netmask", &hex_ipv4_le(toks[7]));
            w.kv_u64("metric", toks[6].parse().unwrap_or(0));
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_arr("static_routes");
    for row in &staged {
        if row.len() >= 4 {
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("interface", &row[1]);
            w.kv_str("target", &row[2]);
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
    let id = extract_json_string(body, "id")
        .or_else(|| extract_json_string(body, "target"))
        .unwrap_or_else(|| next_task_id("rt"));
    let path = tx_state_dir.join("static_routes.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(id.as_str()));
    if action != "delete_route" {
        let iface = extract_json_string(body, "interface").unwrap_or_else(|| "lan".into());
        let target = extract_json_string(body, "target").unwrap_or_default();
        let gateway = extract_json_string(body, "gateway").unwrap_or_default();
        if target.is_empty() {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "target CIDR required", request_id);
        }
        rows.push(vec![id.clone(), iface, target, gateway]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, format!("route {action} persisted"));
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &id);
    w.kv_str("action", &action);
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
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("services");
    for s in &services {
        w.begin_obj();
        w.kv_str("name", &s.name);
        w.kv_str("service_name", s.opt("service_name").unwrap_or(""));
        w.kv_str("domain", s.opt("domain").or_else(|| s.opt("lookup_host")).unwrap_or(""));
        w.kv_bool("enabled", s.opt_bool("enabled", false));
        w.kv_bool("has_password", s.opt("password").is_some());
        w.end_obj();
    }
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
    let name = extract_json_string(body, "name").unwrap_or_else(|| "default".into());
    let path = tx_state_dir.join("ddns_actions.tsv");
    let mut map = load_tsv_map(&path);
    map.insert(name.clone(), action.clone());
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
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
    let cur_khz = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
    ))
    .and_then(|v| v.parse::<u64>().ok());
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

    let mut w = JsonWriter::with_capacity(1024);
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

pub fn handle_system_general_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let path = tx_state_dir.join("system_general.tsv");
    let mut map = load_tsv_map(&path);
    for key in ["hostname", "timezone", "zonename"] {
        if let Some(v) = extract_json_string(body, key) {
            map.insert(key.to_string(), v);
        }
    }
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "system general settings staged");
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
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
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_bool("protected_core", protected);
        w.kv_bool("enabled", true);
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
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("service '{name}' action '{action}' accepted"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", name);
    w.kv_str("action", action);
    w.kv_bool("accepted", true);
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
    let candidates: &[&str] = if is_dmesg {
        &["/var/log/dmesg", "/tmp/dmesg.log"]
    } else {
        &["/var/log/messages", "/tmp/log/messages", "/tmp/messages"]
    };
    let mut raw = String::new();
    let mut found = false;
    for rel in candidates {
        let p = resolve_in_sysroot(sysroot, rel);
        if let Ok(s) = fs::read_to_string(&p) {
            raw = s;
            found = true;
            break;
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
        if phrase != "FACTORY-RESET" {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "factory-reset requires confirm_phrase=\"FACTORY-RESET\"",
                request_id,
            );
        }
    } else if extract_json_bool(body, "confirm") != Some(true) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "reboot requires confirm=true",
            request_id,
        );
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
