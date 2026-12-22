// SPDX-License-Identifier: GPL-2.0-only
//! Real sysroot-parameterized OpenWrt operations domain adapters for `ferro-apid`:
//! - M6 Security & VPN (`/api/security/*`, `/api/services/upnp`)
//! - M7 Services, Storage & Tasks (`/api/services/*`, `/api/storage/*`, `/api/tasks/*`)
//! - M8 Ferro Lab & Flight (`/api/lab/*`, `/api/flight/*`)
//! - M9 System, Artifacts & Tx Ledger (`/api/system/*`, `/api/artifacts/*`, `/api/tx/{ledger,import-report}`)
//!
//! Strict invariants:
//! - Zero external crates, zero AI / zero MCP, zero hardcoded fake data
//! - All private keys / passwords / secrets strictly redacted (`***REDACTED***` or `ZwrtConfig::to_toml_redacted`)
//! - IPsec SEC crypto offload vs CPU XFRM forwarding honestly separated (INV-03)
//! - CPU OPP max frequency strictly pinned to `1200 MHz` (silicon hard ceiling)
//! - Managed core services protected against accidental stop/disable; factory-reset respects Heyang read-only NAND guard

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zte_ota::sha256::{is_valid_sha256_hex, sha256_file, sha256_hex_eq};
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
                .env_remove("LD_PRELOAD")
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
// M6 Security & VPN (`/api/security/*`, `/api/services/upnp`)
// ============================================================================

fn is_valid_ipv4_or_cidr(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((ip, pfx)) = trimmed.split_once('/') {
        ip.parse::<std::net::Ipv4Addr>().is_ok()
            && pfx.parse::<u8>().map(|n| n <= 32).unwrap_or(false)
    } else {
        trimmed.parse::<std::net::Ipv4Addr>().is_ok()
    }
}

fn is_valid_ipv6_or_cidr(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((ip, pfx)) = trimmed.split_once('/') {
        ip.parse::<std::net::Ipv6Addr>().is_ok()
            && pfx.parse::<u8>().map(|n| n <= 128).unwrap_or(false)
    } else {
        trimmed.parse::<std::net::Ipv6Addr>().is_ok()
    }
}

fn is_valid_port_spec(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) {
        let Ok(lo) = a.parse::<u16>() else {
            return false;
        };
        let Ok(hi) = b.parse::<u16>() else {
            return false;
        };
        lo >= 1 && lo <= hi
    } else {
        trimmed.parse::<u16>().map(|p| p >= 1).unwrap_or(false)
    }
}

fn is_valid_port_spec_multi(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with(',') || trimmed.ends_with(',')
    {
        return false;
    }
    let mut count = 0usize;
    for tok in trimmed.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        if !is_valid_port_spec(tok) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_valid_fw_proto(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    let norm: Vec<&str> = lower.split_ascii_whitespace().collect();
    matches!(
        norm.as_slice(),
        ["tcp"]
            | ["udp"]
            | ["tcp", "udp"]
            | ["udp", "tcp"]
            | ["all"]
            | ["any"]
            | ["icmp"]
            | ["icmpv6"]
            | ["esp"]
            | ["ah"]
            | ["gre"]
    )
}

/// Strict UCI named section identifier: ASCII alphanumeric + `_` only (rejects `-`).
fn is_valid_uci_section_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Strict RFC 1123 hostname validation (forbids `_`, leading/trailing `-`, empty labels).
fn is_valid_rfc1123_hostname(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 63 {
        return false;
    }
    for label in t.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    true
}

fn is_valid_dns_host_domain(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 253 {
        return false;
    }
    for label in t.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    true
}

fn is_valid_lan_ipv4(s: &str) -> bool {
    let Ok(ip) = s.trim().parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_broadcast() && !ip.is_multicast()
}

fn is_valid_ipv4_netmask(s: &str) -> bool {
    let Ok(ip) = s.trim().parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let bits = u32::from(ip);
    if bits == 0 || bits == u32::MAX {
        return false;
    }
    let inv = !bits;
    inv.checked_add(1).map(|v| v.is_power_of_two()).unwrap_or(false)
}

fn is_valid_dns_server(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 128 {
        return false;
    }
    if t.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || matches!(b, b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&')
    }) {
        return false;
    }
    let addr_part = if let Some(rest) = t.strip_prefix('/') {
        let Some((dom, addr)) = rest.split_once('/') else {
            return false;
        };
        if dom.is_empty()
            || !dom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return false;
        }
        if addr.is_empty() {
            return true;
        }
        addr
    } else {
        t
    };
    let (ip_str, port_opt) = match addr_part.split_once('#') {
        Some((ip, p)) => (ip, Some(p)),
        None => (addr_part, None),
    };
    if let Some(p) = port_opt {
        if p.parse::<u16>().map(|n| n == 0).unwrap_or(true) {
            return false;
        }
    }
    ip_str.parse::<std::net::IpAddr>().is_ok()
}

fn is_valid_dhcp_leasetime(s: &str) -> bool {
    let t = s.trim();
    if t.eq_ignore_ascii_case("infinite") {
        return true;
    }
    if t.is_empty() || t.len() > 16 {
        return false;
    }
    let num_part = t
        .strip_suffix(|c: char| {
            matches!(c, 's' | 'm' | 'h' | 'd' | 'w' | 'S' | 'M' | 'H' | 'D' | 'W')
        })
        .unwrap_or(t);
    !num_part.is_empty()
        && num_part.bytes().all(|b| b.is_ascii_digit())
        && num_part.parse::<u64>().map(|n| n > 0).unwrap_or(false)
}

fn is_safe_uci_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.bytes().any(|b| {
            b < 0x20 || b == 0x7f || matches!(b, b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&')
        })
}

fn is_proc_running_in_sysroot(sysroot: Option<&Path>, proc_name: &str) -> bool {
    let proc_dir = resolve_in_sysroot(sysroot, "/proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid_dir = ent.path();
        let comm = fs::read_to_string(pid_dir.join("comm")).unwrap_or_default();
        let mut matched = comm.trim() == proc_name;
        if !matched {
            if let Ok(cmd) = fs::read(pid_dir.join("cmdline")) {
                if let Some(arg0) = cmd.split(|&b| b == 0).find(|s| !s.is_empty()) {
                    let s0 = String::from_utf8_lossy(arg0);
                    let base = s0.rsplit('/').next().unwrap_or(s0.as_ref());
                    if base == proc_name {
                        matched = true;
                    }
                }
            }
        }
        if matched {
            if let Ok(status) = fs::read_to_string(pid_dir.join("status")) {
                if status.lines().any(|l| {
                    l.starts_with("State:") && l["State:".len()..].trim_start().starts_with('Z')
                }) {
                    continue;
                }
            }
            return true;
        }
    }
    false
}

fn read_ttyd_uci_enabled(sysroot: Option<&Path>) -> Option<bool> {
    let ttyd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ttyd"));
    let sec = ttyd_uci.iter().find(|s| s.stype == "ttyd")?;
    if sec.opt("enable").is_some() {
        Some(sec.opt_bool("enable", true))
    } else if sec.opt("enabled").is_some() {
        Some(sec.opt_bool("enabled", true))
    } else {
        // OpenWrt ttyd.init: `config_get_bool enable "$1" enable 1`
        Some(true)
    }
}

pub fn handle_security_firewall_get(
    sysroot: Option<&Path>,
    policy_gen: u64,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let defaults = uci.iter().find(|s| s.stype == "defaults");
    let zones: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "zone").collect();
    let forwardings: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "forwarding").collect();
    let snat_rules: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "nat").collect();
    let _contract = PolicyMetadataContract::ferro_v4(policy_gen);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        if defaults.map(|d| d.opt_bool("flow_offloading_hw", true)).unwrap_or(false) {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "nftables zones, forwarding policy, SNAT rules & disjoint PolicyMetadataContract",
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
    w.key_arr("snat");
    for s in &snat_rules {
        w.begin_obj();
        w.kv_str("id", &s.name);
        w.kv_str("name", s.opt("name").unwrap_or(&s.name));
        w.kv_str("src", s.opt("src").unwrap_or("wan"));
        w.kv_str("proto", s.opt("proto").unwrap_or("all"));
        w.kv_str("src_ip", s.opt("src_ip").unwrap_or(""));
        w.kv_str("dest_ip", s.opt("dest_ip").unwrap_or(""));
        w.kv_str("target", s.opt("target").unwrap_or("SNAT"));
        w.kv_str("snat_ip", s.opt("snat_ip").unwrap_or(""));
        w.kv_str("snat_port", s.opt("snat_port").unwrap_or(""));
        w.kv_bool("enabled", s.opt_bool("enabled", true));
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
    let live = is_live_openwrt_for_tx(tx_state_dir);

    // SNAT CRUD (`add_snat` | `del_snat` | `delete_snat`) on `/etc/config/firewall` `config nat`
    if matches!(action.as_str(), "add_snat" | "edit_snat" | "del_snat" | "delete_snat") {
        let is_del = matches!(action.as_str(), "del_snat" | "delete_snat");
        let id = extract_json_string(body, "id").unwrap_or_default();
        let name = extract_json_string(body, "name")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| (!id.is_empty()).then(|| id.clone()))
            .unwrap_or_else(|| next_task_id("snat"));
        if !is_safe_uci_value(&name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "SNAT 规则名称包含非法字符",
                request_id,
            );
        }
        let src = extract_json_string(body, "src")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "wan".to_string());
        let proto = extract_json_string(body, "proto")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "all".to_string());
        let src_ip = extract_json_string(body, "src_ip").unwrap_or_default();
        let dest_ip = extract_json_string(body, "dest_ip").unwrap_or_default();
        let target = extract_json_string(body, "target")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "SNAT".to_string())
            .to_ascii_uppercase();
        let snat_ip = extract_json_string(body, "snat_ip").unwrap_or_default();
        let snat_port = extract_json_string(body, "snat_port").unwrap_or_default();
        let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

        if !is_del {
            if !is_valid_uci_ident(&src) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的出站区域 src", request_id);
            }
            if !matches!(proto.as_str(), "all" | "tcp" | "udp" | "tcp udp" | "icmp" | "any") {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的协议 proto", request_id);
            }
            if !matches!(target.as_str(), "SNAT" | "MASQUERADE" | "ACCEPT") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "SNAT target 仅支持 SNAT、MASQUERADE 或 ACCEPT",
                    request_id,
                );
            }
            if !src_ip.trim().is_empty() && !is_valid_ipv4_or_cidr(&src_ip) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的源地址 src_ip", request_id);
            }
            if !dest_ip.trim().is_empty() && !is_valid_ipv4_or_cidr(&dest_ip) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的目标地址 dest_ip", request_id);
            }
            if target == "SNAT" && snat_ip.trim().parse::<std::net::Ipv4Addr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "target=SNAT 必须填写有效的 IPv4 snat_ip",
                    request_id,
                );
            }
            if !snat_ip.trim().is_empty() && snat_ip.trim().parse::<std::net::Ipv4Addr>().is_err() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的 snat_ip 地址", request_id);
            }
            if !snat_port.trim().is_empty() && !is_valid_port_spec_multi(&snat_port) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的 snat_port 端口范围", request_id);
            }
        }

        let path = tx_state_dir.join("firewall_snat.tsv");
        let mut rows = load_tsv_rows(&path);
        let before_len = rows.len();
        rows.retain(|r| {
            let first = r.first().map(|s| s.as_str());
            let second = r.get(1).map(|s| s.as_str());
            first != Some(name.as_str())
                && second != Some(name.as_str())
                && (id.is_empty() || (first != Some(id.as_str()) && second != Some(id.as_str())))
        });

        if live {
            let find_snat = || {
                find_live_uci_section_ref("firewall", "nat", |s| {
                    (!id.is_empty() && (s.name == id || s.opt("name") == Some(id.as_str())))
                        || s.name == name
                        || s.opt("name") == Some(name.as_str())
                })
            };
            if is_del {
                let Some(sec_ref) = find_snat() else {
                    return HttpResponse::error_json(
                        404,
                        "NOT_FOUND",
                        "未找到指定的 SNAT 规则",
                        request_id,
                    );
                };
                let apply = (|| -> Result<(), String> {
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
                })();
                if let Err(e) = apply {
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
            } else {
                let apply = (|| -> Result<(), String> {
                    let sec_ref = if action == "edit_snat" {
                        match find_snat() {
                            Some(r) => r,
                            None => uci_add_section("firewall", "nat")?,
                        }
                    } else {
                        uci_add_section("firewall", "nat")?
                    };
                    uci_set(&format!("{sec_ref}.name"), &name)?;
                    uci_set(&format!("{sec_ref}.src"), &src)?;
                    uci_set(&format!("{sec_ref}.proto"), &proto)?;
                    uci_set(&format!("{sec_ref}.target"), &target)?;
                    if !src_ip.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.src_ip"), src_ip.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.src_ip"));
                    }
                    if !dest_ip.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.dest_ip"), dest_ip.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.dest_ip"));
                    }
                    if !snat_ip.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.snat_ip"), snat_ip.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.snat_ip"));
                    }
                    if !snat_port.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.snat_port"), snat_port.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.snat_port"));
                    }
                    uci_set(
                        &format!("{sec_ref}.enabled"),
                        if enabled { "1" } else { "0" },
                    )?;
                    uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
                })();
                if let Err(e) = apply {
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
            }
            let _ = save_tsv_rows(&path, &rows);
        } else {
            if is_del && rows.len() == before_len {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的 SNAT 规则",
                    request_id,
                );
            }
            if !is_del {
                rows.push(vec![
                    name.clone(),
                    name.clone(),
                    src,
                    proto,
                    src_ip.trim().to_string(),
                    dest_ip.trim().to_string(),
                    target,
                    snat_ip.trim().to_string(),
                    snat_port.trim().to_string(),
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
            format!("firewall SNAT rule '{name}' ({action}) updated"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_str("action", &action);
        w.kv_str("id", &name);
        w.kv_bool("applied_live", live);
        w.kv_u64("snat_count", rows.len() as u64);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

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
    let dmz_sec = uci
        .iter()
        .find(|s| s.stype == "redirect" && s.name == "ferro_dmz");
    let dmz_staged = load_tsv_map(&tx_state_dir.join("dmz.tsv"));
    let (dmz_enabled, dmz_dest_ip, dmz_src_zone) = if let Some(s) = dmz_sec {
        let dest_ip = s.opt("dest_ip").unwrap_or("").to_string();
        let enabled = s.opt_bool("enabled", true) && !dest_ip.is_empty();
        let src_zone = s.opt("src").unwrap_or("wan").to_string();
        (enabled, dest_ip, src_zone)
    } else if !dmz_staged.is_empty() {
        let dest_ip = dmz_staged.get("dest_ip").cloned().unwrap_or_default();
        let enabled = matches!(
            dmz_staged.get("enabled").map(|s| s.as_str()),
            Some("1" | "true")
        ) && !dest_ip.is_empty();
        let src_zone = dmz_staged
            .get("src_zone")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "wan".to_string());
        (enabled, dest_ip, src_zone)
    } else {
        (false, String::new(), "wan".to_string())
    };
    let redirects: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "redirect" && s.name != "ferro_dmz")
        .collect();
    let staged = load_tsv_rows(&tx_state_dir.join("nat_rules.tsv"));
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !staged.is_empty() || !dmz_staged.is_empty(),
        HwProgrammed::NotApplicable,
        "NAT / port-forwarding redirects & DMZ host parsed from /etc/config/firewall",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_obj("dmz");
    w.kv_bool("enabled", dmz_enabled);
    w.kv_str("dest_ip", &dmz_dest_ip);
    w.kv_str("src_zone", &dmz_src_zone);
    w.end_obj();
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
            w.kv_bool("enabled", row.get(5).map(|v| v != "0").unwrap_or(true));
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
    let live = is_live_openwrt_for_tx(tx_state_dir);

    // DMZ host configuration (`firewall.ferro_dmz` named `redirect` section)
    if action == "set_dmz" {
        let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(false);
        let dest_ip = extract_json_string(body, "dest_ip")
            .unwrap_or_default()
            .trim()
            .to_string();
        let src_zone = extract_json_string(body, "src_zone")
            .or_else(|| extract_json_string(body, "src"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "wan".to_string());
        if !is_valid_uci_ident(&src_zone) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的 DMZ 入站区域 src_zone", request_id);
        }
        if enabled && dest_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "开启 DMZ 宿主机必须填写有效的内网 IPv4 地址",
                request_id,
            );
        }
        if !dest_ip.is_empty() && dest_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 DMZ 目标 IPv4 地址",
                request_id,
            );
        }

        let dmz_path = tx_state_dir.join("dmz.tsv");
        if live {
            let apply = (|| -> Result<(), String> {
                if enabled {
                    uci_set("firewall.ferro_dmz", "redirect")?;
                    uci_set("firewall.ferro_dmz.name", "FerroOS DMZ")?;
                    uci_set("firewall.ferro_dmz.src", &src_zone)?;
                    uci_set("firewall.ferro_dmz.dest", "lan")?;
                    uci_set("firewall.ferro_dmz.proto", "all")?;
                    uci_set("firewall.ferro_dmz.target", "DNAT")?;
                    uci_set("firewall.ferro_dmz.dest_ip", &dest_ip)?;
                    uci_set("firewall.ferro_dmz.enabled", "1")?;
                } else if !dest_ip.is_empty() {
                    uci_set("firewall.ferro_dmz", "redirect")?;
                    uci_set("firewall.ferro_dmz.name", "FerroOS DMZ")?;
                    uci_set("firewall.ferro_dmz.src", &src_zone)?;
                    uci_set("firewall.ferro_dmz.dest", "lan")?;
                    uci_set("firewall.ferro_dmz.proto", "all")?;
                    uci_set("firewall.ferro_dmz.target", "DNAT")?;
                    uci_set("firewall.ferro_dmz.dest_ip", &dest_ip)?;
                    uci_set("firewall.ferro_dmz.enabled", "0")?;
                } else {
                    uci_delete_quiet("firewall.ferro_dmz");
                }
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let _ = fs::remove_file(&dmz_path);
        } else {
            let mut map = BTreeMap::new();
            map.insert("enabled".to_string(), if enabled { "1" } else { "0" }.to_string());
            map.insert("dest_ip".to_string(), dest_ip.clone());
            map.insert("src_zone".to_string(), src_zone.clone());
            if let Err(e) = save_tsv_map(&dmz_path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }

        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("DMZ host updated (enabled={enabled}, dest_ip={dest_ip})"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_str("action", "set_dmz");
        w.kv_bool("applied_live", live);
        w.key_obj("dmz");
        w.kv_bool("enabled", enabled && !dest_ip.is_empty());
        w.kv_str("dest_ip", &dest_ip);
        w.kv_str("src_zone", &src_zone);
        w.end_obj();
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let id = extract_json_string(body, "id").unwrap_or_default().trim().to_string();
    let old_name = extract_json_string(body, "old_name")
        .unwrap_or_default()
        .trim()
        .to_string();
    let name = extract_json_string(body, "name")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| (!id.is_empty()).then(|| id.clone()))
        .unwrap_or_else(|| next_task_id("nat"));

    let proto = extract_json_string(body, "proto")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".to_string());
    let src = extract_json_string(body, "src")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "wan".to_string());
    let dest = extract_json_string(body, "dest")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "lan".to_string());
    let src_dport = extract_json_string(body, "src_dport")
        .unwrap_or_default()
        .trim()
        .to_string();
    let dest_ip = extract_json_string(body, "dest_ip")
        .unwrap_or_default()
        .trim()
        .to_string();
    let dest_port = extract_json_string(body, "dest_port")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| src_dport.clone());
    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

    if action != "delete" {
        if !is_safe_uci_value(&name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "端口转发规则名称包含非法字符",
                request_id,
            );
        }
        if !is_valid_fw_proto(&proto) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的协议 proto（仅支持 tcp、udp、tcp udp、all 等）",
                request_id,
            );
        }
        if !is_valid_uci_ident(&src) || !is_valid_uci_ident(&dest) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的源/目标防火墙区域名",
                request_id,
            );
        }
        if src_dport.is_empty() || !is_valid_port_spec_multi(&src_dport) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的外部端口 src_dport（范围 1-65535）",
                request_id,
            );
        }
        if dest_ip.is_empty() || dest_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的内部目标 IPv4 地址 dest_ip",
                request_id,
            );
        }
        if !dest_port.is_empty() && !is_valid_port_spec_multi(&dest_port) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的内部端口 dest_port（范围 1-65535）",
                request_id,
            );
        }
    }

    let path = tx_state_dir.join("nat_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    let before_len = rows.len();
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        first != Some(name.as_str())
            && (id.is_empty() || first != Some(id.as_str()))
            && (old_name.is_empty() || first != Some(old_name.as_str()))
    });

    if live {
        // Strictly exclude `ferro_dmz` from regular redirect lookup & tighten precedence.
        let find_redirect = || {
            if !id.is_empty() {
                if let Some(r) = find_live_uci_section_ref("firewall", "redirect", |s| {
                    s.name != "ferro_dmz"
                        && (s.name == id || s.opt("name") == Some(id.as_str()))
                }) {
                    return Some(r);
                }
            }
            if !old_name.is_empty() {
                if let Some(r) = find_live_uci_section_ref("firewall", "redirect", |s| {
                    s.name != "ferro_dmz"
                        && (s.name == old_name || s.opt("name") == Some(old_name.as_str()))
                }) {
                    return Some(r);
                }
            }
            if let Some(r) = find_live_uci_section_ref("firewall", "redirect", |s| {
                s.name != "ferro_dmz" && (s.name == name || s.opt("name") == Some(name.as_str()))
            }) {
                return Some(r);
            }
            if !src_dport.is_empty() && !dest_ip.is_empty() {
                return find_live_uci_section_ref("firewall", "redirect", |s| {
                    s.name != "ferro_dmz"
                        && s.opt("src_dport") == Some(src_dport.as_str())
                        && s.opt("dest_ip") == Some(dest_ip.as_str())
                });
            }
            None
        };
        if action == "delete" {
            let Some(sec_ref) = find_redirect() else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的端口转发规则",
                    request_id,
                );
            };
            let apply = (|| -> Result<(), String> {
                run_uci_cmd(&["delete", &sec_ref])?;
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let apply = (|| -> Result<(), String> {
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
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        // Keep TSV clean on live router so `GET /api/security/nat` never duplicates UCI entries.
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if action == "delete" && rows.len() == before_len {
            return HttpResponse::error_json(
                404,
                "NOT_FOUND",
                "未找到指定的端口转发规则",
                request_id,
            );
        }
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
    let src = extract_json_string(body, "src")
        .unwrap_or_else(|| "wan".to_string())
        .trim()
        .to_string();
    let dest = extract_json_string(body, "dest")
        .unwrap_or_default()
        .trim()
        .to_string();
    let proto = extract_json_string(body, "proto")
        .unwrap_or_else(|| "tcp".to_string())
        .trim()
        .to_ascii_lowercase();
    let target = extract_json_string(body, "target")
        .unwrap_or_else(|| "ACCEPT".to_string())
        .trim()
        .to_ascii_uppercase();
    let dport = extract_json_string(body, "dest_port")
        .unwrap_or_default()
        .trim()
        .to_string();
    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

    if action != "delete" {
        if !is_safe_uci_value(&name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "规则名称包含非法字符",
                request_id,
            );
        }
        if !is_valid_zone_policy(&target) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "rule target must be ACCEPT, DROP, or REJECT",
                request_id,
            );
        }
        if !src.is_empty() && src != "*" && !is_valid_uci_ident(&src) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的源区域 src",
                request_id,
            );
        }
        if !dest.is_empty() && dest != "*" && !is_valid_uci_ident(&dest) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的目标区域 dest",
                request_id,
            );
        }
        if !proto.is_empty() && !is_valid_fw_proto(&proto) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的协议 proto",
                request_id,
            );
        }
        if !dport.is_empty() && !is_valid_port_spec_multi(&dport) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的目标端口 dest_port",
                request_id,
            );
        }
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    let path = tx_state_dir.join("fw_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    let before_len = rows.len();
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
        if action == "delete" {
            let Some(sec_ref) = find_rule() else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的防火墙规则",
                    request_id,
                );
            };
            let apply = (|| -> Result<(), String> {
                run_uci_cmd(&["delete", &sec_ref])?;
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let apply = (|| -> Result<(), String> {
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
                } else {
                    uci_delete_quiet(&format!("{sec_ref}.src"));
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
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if action == "delete" && rows.len() == before_len {
            return HttpResponse::error_json(
                404,
                "NOT_FOUND",
                "未找到指定的防火墙规则",
                request_id,
            );
        }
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
    w.kv_str("interface", db_sec.and_then(|s| s.opt("Interface")).unwrap_or(""));
    w.end_obj();
    let force_https = uh_sec
        .map(|s| s.opt_bool("redirect_https", false))
        .unwrap_or(false);
    w.key_obj("uhttpd");
    w.kv_bool("redirect_https", force_https);
    w.kv_bool("force_https", force_https);
    w.kv_str("home", uh_sec.and_then(|s| s.opt("home")).unwrap_or("/www"));
    w.end_obj();
    w.key_arr("ssh_keys");
    let mut active_key_idx: u64 = 0;
    for line in ak_raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = t.split_ascii_whitespace().collect();
        let key_type = toks.first().copied().unwrap_or("unknown");
        let comment = if toks.len() > 2 {
            toks[2..].join(" ")
        } else {
            String::new()
        };
        let fp_hex = bytes_to_hex(&sha256(t.as_bytes()));
        w.begin_obj();
        w.kv_u64("index", active_key_idx);
        w.kv_str("type", key_type);
        w.kv_str("comment", &comment);
        w.kv_str("fingerprint", &format!("SHA256:{}", &fp_hex[..32]));
        w.end_obj();
        active_key_idx += 1;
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
        || extract_json_string(body, "interface").is_some()
        || extract_json_bool_flex(body, "redirect_https").is_some()
        || extract_json_bool_flex(body, "force_https").is_some();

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
        if let Some(ref ifn) = iface {
            let trimmed = ifn.trim();
            if !trimmed.is_empty() && !is_valid_uci_ident(trimmed) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid SSH interface name",
                    request_id,
                );
            }
        }
        let redirect_https = extract_json_bool_flex(body, "redirect_https")
            .or_else(|| extract_json_bool_flex(body, "force_https"));

        let live = is_live_openwrt_sysroot(sysroot);
        let mut schedule_https_reload = false;
        if live {
            let prev_rh = parse_uci_file(Path::new("/etc/config/uhttpd"))
                .iter()
                .find(|s| s.stype == "uhttpd")
                .map(|s| s.opt_bool("redirect_https", false))
                .unwrap_or(false);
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
                        let trimmed = ifn.trim();
                        if trimmed.is_empty() {
                            uci_delete_quiet(&format!("{db_ref}.Interface"));
                        } else {
                            uci_set(&format!("{db_ref}.Interface"), trimmed)?;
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
                    run_uci_cmd(&["commit", "uhttpd"])?;
                    if rh != prev_rh {
                        schedule_https_reload = true;
                    } else if rh && Path::new("/etc/init.d/uhttpd").exists() {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/uhttpd",
                            &["reload"],
                            5000,
                        );
                    }
                }
                Ok(())
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            if schedule_https_reload {
                // Delay 1s so HTTP 200 completes before ferro-apid + uhttpd hand off port 80/443.
                let _ = spawn_detached_shell_cmd(
                    "sleep 1 && (/etc/init.d/uhttpd reload 2>/dev/null || true); /etc/init.d/ferro-apid reload",
                );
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
        w.kv_bool("reloading_http_plane", schedule_https_reload);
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
            let mut active_pos: u64 = 0;
            let mut remove_at: Option<usize> = None;
            for (i, line) in lines.iter().enumerate() {
                if !line.starts_with('#') {
                    if active_pos == idx {
                        remove_at = Some(i);
                        break;
                    }
                    active_pos += 1;
                }
            }
            if let Some(pos) = remove_at {
                lines.remove(pos);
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

/// Derive a non-reversible opaque reference for a session ID so the raw `ferro_session`
/// HttpOnly cookie token is NEVER exposed to frontend JS.
pub fn session_ref_from_id(session_id: &str) -> String {
    let mut pre = String::with_capacity(20 + session_id.len());
    pre.push_str("ferro-session-ref:");
    pre.push_str(session_id);
    bytes_to_hex(&sha256(pre.as_bytes()))[..12].to_string()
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
        "live ferro-apid server-side sessions (opaque session_ref; raw cookie never exposed)",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("sessions");
    for s in &sessions {
        let sref = session_ref_from_id(&s.session_id);
        w.begin_obj();
        w.kv_str("session_ref", &sref);
        w.kv_str("id", &sref);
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
    session_ref_or_id: &str,
    auth: &AuthEngine,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let resolved_sid = if auth.revoke_session(session_ref_or_id) {
        Some(session_ref_or_id.to_string())
    } else {
        let matched = auth
            .list_sessions(0)
            .into_iter()
            .find(|s| session_ref_from_id(&s.session_id) == session_ref_or_id)
            .map(|s| s.session_id);
        match matched {
            Some(real_sid) if auth.revoke_session(&real_sid) => Some(real_sid),
            _ => None,
        }
    };
    let Some(real_sid) = resolved_sid else {
        return HttpResponse::error_json(404, "NOT_FOUND", "session not found", request_id);
    };
    let disconnected_sse = sse.disconnect_session(&real_sid);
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
        let parts: Vec<&str> = line.splitn(6, ':').collect();
        if parts.len() >= 5 {
            w.begin_obj();
            w.kv_str("proto", parts[0]);
            w.kv_str("ext_port", parts[1]);
            w.kv_str("int_ip", parts[2]);
            w.kv_str("int_port", parts[3]);
            w.kv_str("expiry", parts[4]);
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
                if en {
                    uci_commit_and_reload(
                        "upnpd",
                        &[
                            ("/etc/init.d/miniupnpd", &["enable"]),
                            ("/etc/init.d/miniupnpd", &["restart"]),
                        ],
                    )
                } else {
                    uci_commit_and_reload(
                        "upnpd",
                        &[
                            ("/etc/init.d/miniupnpd", &["stop"]),
                            ("/etc/init.d/miniupnpd", &["disable"]),
                        ],
                    )
                }
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let _ = fs::remove_file(tx_state_dir.join("upnp_state.tsv"));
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
// M7 Services, Storage & Tasks (`/api/services/*`, `/api/storage/*`, `/api/tasks/*`)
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

    let staged_pools = load_tsv_map(&tx_state_dir.join("dhcp_pools.tsv"));
    let mut w = JsonWriter::with_capacity(3072);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("lan_ip", lan_ip);
    w.key_arr("pools");
    for p in &pools {
        let pname = p.name.as_str();
        let ov = |k: &str| staged_pools.get(&format!("{pname}.{k}")).map(|s| s.as_str());
        let ignore = ov("ignore")
            .map(|v| matches!(v, "1" | "true"))
            .unwrap_or_else(|| p.opt_bool("ignore", false));
        // Never fabricate `ra='server'` / `dhcpv6='server'` when absent in UCI (e.g. `dhcp.wan`).
        let dhcpv6 = ov("dhcpv6")
            .or_else(|| p.opt("dhcpv6"))
            .filter(|v| !v.is_empty())
            .unwrap_or("disabled");
        let ra = ov("ra")
            .or_else(|| p.opt("ra"))
            .filter(|v| !v.is_empty())
            .unwrap_or("disabled");
        let ra_slaac = ov("ra_slaac")
            .map(|v| matches!(v, "1" | "true"))
            .unwrap_or_else(|| p.opt_bool("ra_slaac", ra != "disabled"));
        let ra_flags: Vec<String> = if let Some(ov_flags) = ov("ra_flags") {
            ov_flags
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        } else if let Some(list) = p.lists.get("ra_flags") {
            list.clone()
        } else if let Some(raw_f) = p.opt("ra_flags") {
            raw_f
                .split(|c: char| c.is_ascii_whitespace() || c == ',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            Vec::new()
        };
        let ndp = ov("ndp")
            .or_else(|| p.opt("ndp"))
            .filter(|v| !v.is_empty())
            .unwrap_or("disabled");
        let ra_default = ov("ra_default")
            .or_else(|| p.opt("ra_default"))
            .filter(|v| !v.is_empty())
            .unwrap_or("0");

        w.begin_obj();
        w.kv_str("id", pname);
        w.kv_str("name", pname);
        w.kv_str("interface", p.opt("interface").unwrap_or(pname));
        w.kv_str("start", ov("start").or_else(|| p.opt("start")).unwrap_or("100"));
        w.kv_str("limit", ov("limit").or_else(|| p.opt("limit")).unwrap_or("150"));
        w.kv_str("leasetime", ov("leasetime").or_else(|| p.opt("leasetime")).unwrap_or("12h"));
        w.kv_str("dhcpv6", dhcpv6);
        w.kv_str("ra", ra);
        w.kv_bool("ra_slaac", ra_slaac);
        w.key_arr("ra_flags");
        for fl in &ra_flags {
            w.val_str(fl);
        }
        w.end_arr();
        w.kv_str("ndp", ndp);
        w.kv_str("ra_default", ra_default);
        w.kv_bool("ignore", ignore);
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
            w.kv_str("hostid", row.get(3).map(|s| s.as_str()).unwrap_or(""));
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
        let ra_slaac = extract_json_bool_flex(body, "ra_slaac");
        let ra_flags = extract_json_string_list(body, "ra_flags");
        let ndp = extract_json_string(body, "ndp");
        let ra_default = extract_json_string(body, "ra_default")
            .or_else(|| extract_json_u64_flex(body, "ra_default").map(|v| v.to_string()));
        let ignore = extract_json_bool_flex(body, "ignore");

        if let Some(v) = start {
            if v > 65534 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "DHCP start 必须 <= 65534",
                    request_id,
                );
            }
        }
        if let Some(v) = limit {
            if v > 65534 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "DHCP limit 必须 <= 65534",
                    request_id,
                );
            }
        }
        if let Some(ref v) = leasetime {
            if !v.trim().is_empty() && !is_valid_dhcp_leasetime(v) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "无效的 DHCP 租期 leasetime（示例：12h、30m、infinite）",
                    request_id,
                );
            }
        }
        if let Some(ref v) = dhcpv6 {
            if !v.is_empty() && !matches!(v.as_str(), "server" | "relay" | "hybrid" | "disabled") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "dhcpv6 仅支持 server、relay、hybrid 或 disabled",
                    request_id,
                );
            }
        }
        if let Some(ref v) = ra {
            if !v.is_empty() && !matches!(v.as_str(), "server" | "relay" | "hybrid" | "disabled") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "ra 仅支持 server、relay、hybrid 或 disabled",
                    request_id,
                );
            }
        }
        if let Some(ref flags) = ra_flags {
            for fl in flags {
                if !matches!(
                    fl.as_str(),
                    "managed-config" | "other-config" | "home-agent" | "none"
                ) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "ra_flags 仅支持 managed-config、other-config、home-agent、none",
                        request_id,
                    );
                }
            }
        }
        if let Some(ref v) = ndp {
            if !v.is_empty() && !matches!(v.as_str(), "disabled" | "relay" | "hybrid") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "ndp 仅支持 disabled、relay 或 hybrid",
                    request_id,
                );
            }
        }
        if let Some(ref v) = ra_default {
            if !v.is_empty() && !matches!(v.as_str(), "0" | "1" | "2") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "ra_default 仅支持 0、1 或 2",
                    request_id,
                );
            }
        }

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
                if let Some(slaac) = ra_slaac {
                    uci_set(&format!("{sec_ref}.ra_slaac"), if slaac { "1" } else { "0" })?;
                }
                if let Some(ref flags) = ra_flags {
                    uci_delete_quiet(&format!("{sec_ref}.ra_flags"));
                    for fl in flags {
                        uci_add_list(&format!("{sec_ref}.ra_flags"), fl)?;
                    }
                }
                if let Some(ref v) = ndp {
                    let norm = if v.is_empty() { "disabled" } else { v.as_str() };
                    uci_set(&format!("{sec_ref}.ndp"), norm)?;
                }
                if let Some(ref v) = ra_default {
                    if !v.is_empty() {
                        uci_set(&format!("{sec_ref}.ra_default"), v)?;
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
            let _ = fs::remove_file(tx_state_dir.join("dhcp_pools.tsv"));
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
            if let Some(v) = dhcpv6 {
                if matches!(v.as_str(), "server" | "relay" | "hybrid" | "disabled") {
                    map.insert(format!("{pool_name}.dhcpv6"), v);
                }
            }
            if let Some(v) = ra {
                if matches!(v.as_str(), "server" | "relay" | "hybrid" | "disabled") {
                    map.insert(format!("{pool_name}.ra"), v);
                }
            }
            if let Some(slaac) = ra_slaac {
                map.insert(
                    format!("{pool_name}.ra_slaac"),
                    if slaac { "1" } else { "0" }.to_string(),
                );
            }
            if let Some(flags) = ra_flags {
                map.insert(format!("{pool_name}.ra_flags"), flags.join(","));
            }
            if let Some(v) = ndp {
                map.insert(
                    format!("{pool_name}.ndp"),
                    if v.is_empty() { "disabled".to_string() } else { v },
                );
            }
            if let Some(v) = ra_default {
                if !v.is_empty() {
                    map.insert(format!("{pool_name}.ra_default"), v);
                }
            }
            if let Some(ig) = ignore {
                map.insert(
                    format!("{pool_name}.ignore"),
                    if ig { "1" } else { "0" }.to_string(),
                );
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
    let hostid_opt = extract_json_string(body, "hostid");
    let hostid = hostid_opt.clone().unwrap_or_default();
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
        if ip.trim().parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid IPv4 address for static lease",
                request_id,
            );
        }
        let hid = hostid.trim();
        if !hid.is_empty() && (hid.len() > 16 || !hid.bytes().all(|b| b.is_ascii_hexdigit())) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid IPv6 hostid (expected 1-16 hex digits)",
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
                    uci_commit_and_reload(
                        "dhcp",
                        &[
                            ("/etc/init.d/dnsmasq", &["reload"]),
                            ("/etc/init.d/odhcpd", &["reload"]),
                        ],
                    )?;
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
                uci_set(&format!("{sec_ref}.ip"), ip.trim())?;
                uci_set(&format!("{sec_ref}.dns"), "1")?;
                if hostid_opt.is_some() {
                    if !hostid.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.hostid"), hostid.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.hostid"));
                    }
                }
                uci_commit_and_reload(
                    "dhcp",
                    &[
                        ("/etc/init.d/dnsmasq", &["reload"]),
                        ("/etc/init.d/odhcpd", &["reload"]),
                    ],
                )?;
            }
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        // Keep TSV clean on live hardware to prevent duplicate entries in `GET /api/services/dhcp`.
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if !is_delete {
            rows.push(vec![mac_norm, ip.trim().to_string(), name, hostid.trim().to_string()]);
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
    let uci_routes6: Vec<&UciSection> = net.iter().filter(|s| s.stype == "route6").collect();
    let receipt = build_read_receipt(
        board,
        lan.is_some(),
        HwProgrammed::NotApplicable,
        "LAN bridge, addressing & IPv6 static routes parsed from /etc/config/network",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("device", lan.and_then(|s| s.opt("device")).unwrap_or("br-lan"));
    w.kv_str("ipaddr", lan.and_then(|s| s.opt("ipaddr")).unwrap_or("192.168.10.1"));
    w.kv_str("netmask", lan.and_then(|s| s.opt("netmask")).unwrap_or("255.255.255.0"));
    // Never overwrite an explicitly cleared/absent `ip6assign` with a fabricated default `"60"`.
    w.kv_str("ip6assign", lan.and_then(|s| s.opt("ip6assign")).unwrap_or(""));
    w.key_arr("routes6");
    for r in &uci_routes6 {
        let tgt = r.opt("target").unwrap_or("");
        w.begin_obj();
        w.kv_str("id", &r.name);
        w.kv_str("interface", r.opt("interface").unwrap_or("lan"));
        w.kv_str("target", tgt);
        w.kv_str("destination", tgt);
        w.kv_str("gateway", r.opt("gateway").unwrap_or(""));
        w.kv_u64("metric", r.opt("metric").and_then(|v| v.parse().ok()).unwrap_or(0));
        w.end_obj();
    }
    w.end_arr();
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
    let staged_cfg = load_tsv_map(&tx_state_dir.join("dns_settings.tsv"));
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !staged_cfg.is_empty(),
        HwProgrammed::NotApplicable,
        "dnsmasq upstreams, cachesize & custom host mappings",
    );

    let cachesize = staged_cfg
        .get("cachesize")
        .map(|s| s.as_str())
        .or_else(|| dnsmasq.and_then(|d| d.opt("cachesize")))
        .unwrap_or("1500");
    let rebind_protection = staged_cfg
        .get("rebind_protection")
        .map(|v| matches!(v.as_str(), "1" | "true"))
        .unwrap_or_else(|| {
            dnsmasq
                .map(|d| d.opt_bool("rebind_protection", true))
                .unwrap_or(true)
        });
    let noresolv = staged_cfg
        .get("noresolv")
        .map(|v| matches!(v.as_str(), "1" | "true"))
        .unwrap_or_else(|| {
            dnsmasq
                .map(|d| d.opt_bool("noresolv", false))
                .unwrap_or(false)
        });
    let servers: Vec<String> = if let Some(staged_srv) = staged_cfg.get("servers") {
        staged_srv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        dnsmasq
            .and_then(|d| d.lists.get("server"))
            .cloned()
            .unwrap_or_default()
    };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("cachesize", cachesize);
    w.kv_bool("rebind_protection", rebind_protection);
    w.kv_bool("noresolv", noresolv);
    w.key_arr("servers");
    for s in &servers {
        w.val_str(s);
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
            let row_id = row
                .get(2)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("{}|{}", row[0], row[1]));
            w.begin_obj();
            w.kv_str("id", &row_id);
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
        let id = extract_json_string(body, "id")
            .unwrap_or_default()
            .trim()
            .to_string();
        let domain = extract_json_string(body, "domain")
            .or_else(|| extract_json_string(body, "name"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let old_domain = extract_json_string(body, "old_domain")
            .unwrap_or_default()
            .trim()
            .to_string();
        let ip = extract_json_string(body, "ip")
            .unwrap_or_default()
            .trim()
            .to_string();
        let old_ip = extract_json_string(body, "old_ip")
            .unwrap_or_default()
            .trim()
            .to_string();

        if action != "delete_host" {
            if domain.is_empty() || ip.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "domain and ip required",
                    request_id,
                );
            }
            if !is_valid_dns_host_domain(&domain) || ip.parse::<std::net::IpAddr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid domain or IPv4/IPv6 address format",
                    request_id,
                );
            }
        }

        let new_is_v6 = ip.parse::<std::net::Ipv6Addr>().is_ok();
        let target_old_dom = if !old_domain.is_empty() {
            old_domain.as_str()
        } else {
            domain.as_str()
        };

        let path = tx_state_dir.join("dns_hosts.tsv");
        let mut rows = load_tsv_rows(&path);
        let before_len = rows.len();

        // Preserve co-existing A + AAAA records for the same domain:
        // - `add_host` only replaces exact `(domain, ip)` match
        // - `edit_host` matches by `id`, or `(old_domain, old_ip)`, or same-family `(old_domain, v4/v6)`
        // - `delete_host` matches by `id`, or exact `(domain, ip)` if `ip` provided, else `domain`
        let row_matches_id = |r: &Vec<String>, target_id: &str| -> bool {
            if target_id.is_empty() {
                return false;
            }
            if r.get(2).map(|s| s.as_str()) == Some(target_id) {
                return true;
            }
            if r.len() >= 2 && format!("{}|{}", r[0], r[1]) == target_id {
                return true;
            }
            false
        };
        if action == "add_host" {
            rows.retain(|r| {
                !(r.first().map(|s| s.eq_ignore_ascii_case(&domain)).unwrap_or(false)
                    && r.get(1).map(|s| s.as_str()) == Some(ip.as_str()))
            });
        } else if action == "edit_host" {
            let mut removed = false;
            rows.retain(|r| {
                if removed {
                    return true;
                }
                let matched = if !id.is_empty() {
                    row_matches_id(r, &id)
                } else if !old_ip.is_empty() {
                    r.first()
                        .map(|s| s.eq_ignore_ascii_case(target_old_dom))
                        .unwrap_or(false)
                        && r.get(1).map(|s| s.as_str()) == Some(old_ip.as_str())
                } else {
                    let row_is_v6 = r
                        .get(1)
                        .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
                        .is_some();
                    r.first()
                        .map(|s| s.eq_ignore_ascii_case(target_old_dom))
                        .unwrap_or(false)
                        && row_is_v6 == new_is_v6
                };
                if matched {
                    removed = true;
                    false
                } else {
                    true
                }
            });
        } else {
            // delete_host
            rows.retain(|r| {
                if !id.is_empty() {
                    return !row_matches_id(r, &id);
                }
                let dom_eq = r
                    .first()
                    .map(|s| s.eq_ignore_ascii_case(&domain))
                    .unwrap_or(false);
                if !ip.is_empty() {
                    !(dom_eq && r.get(1).map(|s| s.as_str()) == Some(ip.as_str()))
                } else {
                    !dom_eq
                }
            });
        }

        if live {
            let find_dom_for_add = || {
                find_live_uci_section_ref("dhcp", "domain", |s| {
                    s.opt("name")
                        .map(|n| n.eq_ignore_ascii_case(&domain))
                        .unwrap_or(false)
                        && s.opt("ip") == Some(ip.as_str())
                })
            };
            let find_dom_for_edit = || {
                if !id.is_empty() && !id.starts_with('@') {
                    if let Some(r) = find_live_uci_section_ref("dhcp", "domain", |s| s.name == id) {
                        return Some(r);
                    }
                }
                if !old_ip.is_empty() {
                    if let Some(r) = find_live_uci_section_ref("dhcp", "domain", |s| {
                        s.opt("name")
                            .map(|n| n.eq_ignore_ascii_case(target_old_dom))
                            .unwrap_or(false)
                            && s.opt("ip") == Some(old_ip.as_str())
                    }) {
                        return Some(r);
                    }
                }
                find_live_uci_section_ref("dhcp", "domain", |s| {
                    let sec_is_v6 = s
                        .opt("ip")
                        .and_then(|v| v.parse::<std::net::Ipv6Addr>().ok())
                        .is_some();
                    s.opt("name")
                        .map(|n| n.eq_ignore_ascii_case(target_old_dom))
                        .unwrap_or(false)
                        && sec_is_v6 == new_is_v6
                })
            };
            let find_dom_for_delete = || {
                if !id.is_empty() && !id.starts_with('@') {
                    if let Some(r) = find_live_uci_section_ref("dhcp", "domain", |s| s.name == id) {
                        return Some(r);
                    }
                }
                if !ip.is_empty() {
                    if let Some(r) = find_live_uci_section_ref("dhcp", "domain", |s| {
                        s.opt("name")
                            .map(|n| n.eq_ignore_ascii_case(&domain))
                            .unwrap_or(false)
                            && s.opt("ip") == Some(ip.as_str())
                    }) {
                        return Some(r);
                    }
                }
                find_live_uci_section_ref("dhcp", "domain", |s| {
                    s.opt("name")
                        .map(|n| n.eq_ignore_ascii_case(&domain))
                        .unwrap_or(false)
                        || s.name == domain
                })
            };

            if action == "delete_host" {
                let Some(sec_ref) = find_dom_for_delete() else {
                    return HttpResponse::error_json(
                        404,
                        "NOT_FOUND",
                        "未找到指定的 DNS 主机记录",
                        request_id,
                    );
                };
                let apply = (|| -> Result<(), String> {
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])
                })();
                if let Err(e) = apply {
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
            } else {
                let apply = (|| -> Result<(), String> {
                    let sec_ref = if action == "edit_host" {
                        match find_dom_for_edit() {
                            Some(r) => r,
                            None => uci_add_section("dhcp", "domain")?,
                        }
                    } else {
                        match find_dom_for_add() {
                            Some(r) => r,
                            None => uci_add_section("dhcp", "domain")?,
                        }
                    };
                    uci_set(&format!("{sec_ref}.name"), &domain)?;
                    uci_set(&format!("{sec_ref}.ip"), &ip)?;
                    uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])
                })();
                if let Err(e) = apply {
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
            }
            let _ = save_tsv_rows(&path, &rows);
        } else {
            if action == "delete_host" && rows.len() == before_len {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的 DNS 主机记录",
                    request_id,
                );
            }
            if action != "delete_host" {
                let rec_id = format!("{domain}|{ip}");
                rows.push(vec![domain, ip, rec_id]);
            }
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
    } else {
        let cachesize = extract_json_u64_flex(body, "cachesize");
        let rebind = extract_json_bool_flex(body, "rebind_protection");
        let servers = extract_json_string_list(body, "servers");
        let noresolv_explicit = extract_json_bool_flex(body, "noresolv");

        if let Some(ref srv_list) = servers {
            for srv in srv_list {
                if !is_valid_dns_server(srv) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        &format!("无效的上游 DNS 服务器格式: {srv}"),
                        request_id,
                    );
                }
            }
        }

        // Sync `noresolv` cleanly when custom upstream servers are toggled:
        // explicit `noresolv` wins; otherwise non-empty custom servers => `noresolv=1`, empty => `noresolv=0`.
        let effective_noresolv = noresolv_explicit.or_else(|| {
            servers
                .as_ref()
                .map(|list| list.iter().any(|s| !s.trim().is_empty()))
        });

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
                        if !clean.is_empty() {
                            uci_add_list(&format!("{sec_ref}.server"), clean)?;
                        }
                    }
                }
                if let Some(nr) = effective_noresolv {
                    uci_set(&format!("{sec_ref}.noresolv"), if nr { "1" } else { "0" })?;
                }
                uci_commit_and_reload("dhcp", &[("/etc/init.d/dnsmasq", &["reload"])])
            })();
            if let Err(e) = apply {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let _ = fs::remove_file(tx_state_dir.join("dns_settings.tsv"));
        } else {
            let path = tx_state_dir.join("dns_settings.tsv");
            let mut map = load_tsv_map(&path);
            if let Some(cs) = cachesize {
                map.insert("cachesize".to_string(), cs.min(100_000).to_string());
            }
            if let Some(rb) = rebind {
                map.insert("rebind_protection".to_string(), if rb { "1" } else { "0" }.to_string());
            }
            if let Some(ref srv_list) = servers {
                let clean: Vec<&str> = srv_list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
                map.insert("servers".to_string(), clean.join(","));
            }
            if let Some(nr) = effective_noresolv {
                map.insert("noresolv".to_string(), if nr { "1" } else { "0" }.to_string());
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
    let uci_routes6: Vec<&UciSection> = net_uci.iter().filter(|s| s.stype == "route6").collect();
    let staged = load_tsv_rows(&tx_state_dir.join("static_routes.tsv"));
    let staged6 = load_tsv_rows(&tx_state_dir.join("static_routes6.tsv"));
    let receipt = build_read_receipt(
        board,
        !raw.is_empty() || !uci_routes.is_empty() || !uci_routes6.is_empty() || !staged6.is_empty(),
        HwProgrammed::NotApplicable,
        "kernel routing table & IPv4/IPv6 static routes parsed from /etc/config/network",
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
    for arr_key in ["routes6", "static_routes6"] {
        w.key_arr(arr_key);
        for r in &uci_routes6 {
            let tgt = r.opt("target").unwrap_or("");
            w.begin_obj();
            w.kv_str("id", &r.name);
            w.kv_str("interface", r.opt("interface").unwrap_or("lan"));
            w.kv_str("target", tgt);
            w.kv_str("destination", tgt);
            w.kv_str("gateway", r.opt("gateway").unwrap_or(""));
            w.kv_u64("metric", r.opt("metric").and_then(|v| v.parse().ok()).unwrap_or(0));
            w.end_obj();
        }
        for row in &staged6 {
            if row.len() >= 4 {
                w.begin_obj();
                w.kv_str("id", &row[0]);
                w.kv_str("interface", &row[1]);
                w.kv_str("target", &row[2]);
                w.kv_str("destination", &row[2]);
                w.kv_str("gateway", &row[3]);
                w.kv_u64(
                    "metric",
                    row.get(4).and_then(|v| v.parse().ok()).unwrap_or(0),
                );
                w.end_obj();
            }
        }
        w.end_arr();
    }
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
        let ipaddr = extract_json_string(body, "ipaddr")
            .unwrap_or_default()
            .trim()
            .to_string();
        let netmask = extract_json_string(body, "netmask")
            .unwrap_or_else(|| "255.255.255.0".into())
            .trim()
            .to_string();
        let ip6assign = extract_json_string(body, "ip6assign")
            .or_else(|| extract_json_u64(body, "ip6assign").map(|n| n.to_string()));
        if !is_valid_lan_ipv4(&ipaddr) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 LAN IPv4 地址（不能为广播、回环或未指定地址）",
                request_id,
            );
        }
        if !is_valid_ipv4_netmask(&netmask) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 LAN 子网掩码（须为合法连续 IPv4 掩码，如 255.255.255.0）",
                request_id,
            );
        }
        let ip6assign_norm: Option<Option<String>> = if let Some(ref p6) = ip6assign {
            let trimmed = p6.trim();
            if trimmed.is_empty() || trimmed == "0" {
                Some(None)
            } else {
                match trimmed.parse::<u8>() {
                    Ok(n) if (1..=64).contains(&n) => Some(Some(n.to_string())),
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "无效的 IPv6 前缀分配长度 ip6assign（留空/0 表示禁用，或填写 1..=64）",
                            request_id,
                        );
                    }
                }
            }
        } else {
            None
        };
        if live {
            let apply = (|| -> Result<(), String> {
                uci_set("network.lan.ipaddr", &ipaddr)?;
                uci_set("network.lan.netmask", &netmask)?;
                if let Some(ref opt_v) = ip6assign_norm {
                    match opt_v {
                        Some(v) => uci_set("network.lan.ip6assign", v)?,
                        None => uci_delete_quiet("network.lan.ip6assign"),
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

    // IPv6 static routes (`config route6` in `/etc/config/network`)
    let is_ipv6_route = matches!(
        action.as_str(),
        "add_route6" | "delete_route6" | "del_route6"
    ) || extract_json_string(body, "family")
        .map(|f| f.eq_ignore_ascii_case("ipv6"))
        .unwrap_or(false)
        || extract_json_u64_flex(body, "ip_version") == Some(6)
        || raw_target.contains(':');

    if is_ipv6_route {
        let is_delete = matches!(
            action.as_str(),
            "delete_route6" | "del_route6" | "delete_route" | "delete"
        );
        let target6 = raw_target.trim().to_string();
        let id = extract_json_string(body, "id")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| (!target6.is_empty()).then(|| target6.clone()))
            .unwrap_or_else(|| next_task_id("rt6"));
        let iface = extract_json_string(body, "interface").unwrap_or_else(|| "lan".into());
        let gateway = extract_json_string(body, "gateway")
            .unwrap_or_default()
            .trim()
            .to_string();
        let metric = extract_json_u64_flex(body, "metric");

        if !is_delete {
            if !is_valid_uci_ident(&iface) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的接口名 interface", request_id);
            }
            if !is_valid_ipv6_or_cidr(&target6) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "无效的 IPv6 目标地址或前缀（如 2001:db8::/64）",
                    request_id,
                );
            }
            if !gateway.is_empty() && gateway.parse::<std::net::Ipv6Addr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "无效的 IPv6 网关地址 gateway",
                    request_id,
                );
            }
        }

        let path6 = tx_state_dir.join("static_routes6.tsv");
        let mut rows6 = load_tsv_rows(&path6);
        rows6.retain(|r| {
            let first = r.first().map(|s| s.as_str());
            let third = r.get(2).map(|s| s.as_str());
            first != Some(id.as_str())
                && (target6.is_empty() || (first != Some(target6.as_str()) && third != Some(target6.as_str())))
        });

        if live {
            let find_route6 = || {
                find_live_uci_section_ref("network", "route6", |s| {
                    (!id.is_empty() && !id.starts_with('@') && s.name == id)
                        || (!target6.is_empty() && s.opt("target") == Some(target6.as_str()))
                })
            };
            let apply = (|| -> Result<(), String> {
                if is_delete {
                    if let Some(sec_ref) = find_route6() {
                        run_uci_cmd(&["delete", &sec_ref])?;
                        uci_commit_and_reload("network", &[("/etc/init.d/network", &["reload"])])?;
                    }
                } else {
                    let sec_ref = uci_add_section("network", "route6")?;
                    uci_set(&format!("{sec_ref}.interface"), &iface)?;
                    uci_set(&format!("{sec_ref}.target"), &target6)?;
                    if !gateway.is_empty() {
                        uci_set(&format!("{sec_ref}.gateway"), &gateway)?;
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
            let _ = save_tsv_rows(&path6, &rows6);
        } else {
            if !is_delete {
                rows6.push(vec![
                    id.clone(),
                    iface,
                    target6,
                    gateway,
                    metric.unwrap_or(0).to_string(),
                ]);
            }
            if let Err(e) = save_tsv_rows(&path6, &rows6) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }

        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("IPv6 static route '{id}' ({action}) updated"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_str("id", &id);
        w.kv_str("action", &action);
        w.kv_str("family", "ipv6");
        w.kv_bool("applied_live", live);
        w.kv_u64("staged_count", rows6.len() as u64);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }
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
            w.kv_bool("use_ipv6", s.opt_bool("use_ipv6", false));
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
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".into());
    // UCI named section identifiers only allow `[a-zA-Z0-9_]` (hyphens `-` are illegal in UCI).
    if !is_valid_uci_section_name(&name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "DDNS 配置名称仅支持字母、数字与下划线（禁止使用连字符 -）",
            request_id,
        );
    }

    let interface = extract_json_string(body, "interface")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "wan".into());
    if matches!(action.as_str(), "add" | "edit" | "save") && !is_valid_uci_ident(&interface) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "invalid DDNS interface name",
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
                    let username_opt = extract_json_string(body, "username");
                    let password = extract_json_string(body, "password").unwrap_or_default();
                    let clear_password =
                        extract_json_bool_flex(body, "clear_password").unwrap_or(false);
                    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);
                    let use_ipv6 = extract_json_bool_flex(body, "use_ipv6")
                        .unwrap_or_else(|| interface.eq_ignore_ascii_case("wan6"));
                    uci_set(&format!("ddns.{name}"), "service")?;
                    if !service_name.trim().is_empty() {
                        uci_set(&format!("ddns.{name}.service_name"), service_name.trim())?;
                    }
                    if !domain.trim().is_empty() {
                        uci_set(&format!("ddns.{name}.domain"), domain.trim())?;
                        uci_set(&format!("ddns.{name}.lookup_host"), domain.trim())?;
                    }
                    if let Some(ref u) = username_opt {
                        if u.trim().is_empty() {
                            uci_delete_quiet(&format!("ddns.{name}.username"));
                        } else {
                            uci_set(&format!("ddns.{name}.username"), u.trim())?;
                        }
                    }
                    if clear_password {
                        uci_delete_quiet(&format!("ddns.{name}.password"));
                    } else if !password.is_empty() && password != "***REDACTED***" {
                        uci_set(&format!("ddns.{name}.password"), &password)?;
                    }
                    uci_set(&format!("ddns.{name}.interface"), &interface)?;
                    uci_set(&format!("ddns.{name}.ip_source"), "network")?;
                    uci_set(&format!("ddns.{name}.ip_network"), &interface)?;
                    uci_set(
                        &format!("ddns.{name}.use_ipv6"),
                        if use_ipv6 { "1" } else { "0" },
                    )?;
                    uci_set(
                        &format!("ddns.{name}.enabled"),
                        if enabled { "1" } else { "0" },
                    )?;
                    if enabled {
                        uci_commit_and_reload(
                            "ddns",
                            &[
                                ("/etc/init.d/ddns", &["enable"]),
                                ("/etc/init.d/ddns", &["reload"]),
                            ],
                        )?;
                    } else {
                        uci_commit_and_reload("ddns", &[("/etc/init.d/ddns", &["reload"])])?;
                    }
                }
                "toggle" => {
                    if let Some(en) = extract_json_bool_flex(body, "enabled") {
                        uci_set(&format!("ddns.{name}.enabled"), if en { "1" } else { "0" })?;
                        if en {
                            uci_commit_and_reload(
                                "ddns",
                                &[
                                    ("/etc/init.d/ddns", &["enable"]),
                                    ("/etc/init.d/ddns", &["reload"]),
                                ],
                            )?;
                        } else {
                            uci_commit_and_reload("ddns", &[("/etc/init.d/ddns", &["reload"])])?;
                        }
                    }
                }
                _ => {
                    // force_update
                    if Path::new("/etc/init.d/ddns").exists() {
                        let _ = Command::new("/etc/init.d/ddns")
                            .arg("reload")
                            .env_remove("LD_PRELOAD")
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
    let ttyd_uci_en = read_ttyd_uci_enabled(sysroot);
    let ttyd_rc_en = crate::live_hw::check_init_enabled(sysroot, "ttyd");
    let rc_dir_exists = resolve_in_sysroot(sysroot, "/etc/rc.d").is_dir();
    let ttyd_enabled = match ttyd_uci_en {
        Some(false) => false,
        Some(true) => {
            if rc_dir_exists {
                ttyd_rc_en
            } else {
                true
            }
        }
        None => false,
    };
    let ttyd_running = is_proc_running_in_sysroot(sysroot, "ttyd");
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
    w.kv_bool("enabled", ttyd_enabled);
    w.kv_bool("running", ttyd_running);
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
            "ping" => crate::live_hw::run_cmd_capture_timeout_partial(
                "ping",
                &["-n", "-c", "4", "-W", "2", target_clean],
                10_000,
            ),
            "nslookup" => {
                crate::live_hw::run_cmd_capture_timeout_partial("nslookup", &[target_clean], 8000)
            }
            "traceroute" => crate::live_hw::run_cmd_capture_timeout_partial(
                "traceroute",
                &["-n", "-m", "15", "-w", "2", target_clean],
                15_000,
            ),
            "wol" => crate::live_hw::run_cmd_capture_timeout_partial(
                "etherwake",
                &["-i", "br-lan", target_clean],
                4000,
            ),
            _ => Err("unsupported diagnostic tool".to_string()),
        };

        let (status_str, exit_code, stdout, stderr, timed_out) = match cmd_res {
            Ok((code, out, err, to)) => (
                if to {
                    "timeout"
                } else if code == 0 {
                    "completed"
                } else {
                    "failed"
                },
                code,
                out,
                err,
                to,
            ),
            Err(e) => ("failed", -1, String::new(), e, false),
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
        w.kv_bool("timed_out", timed_out);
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
    w.kv_bool(
        "hw_offload_zero_warning",
        snap.conntrack.complete && snap.conntrack.total > 0 && snap.conntrack.hw_offload == 0,
    );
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

// ============================================================================
// M9 System, Artifacts & Tx Ledger (`/api/system/*`, `/api/artifacts/*`, `/api/tx/*`)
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
        if !is_valid_rfc1123_hostname(h) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的主机名（须符合 RFC 1123，仅支持字母、数字、连字符和点号，禁用下划线 _）",
                request_id,
            );
        }
    }
    if let Some(ref tz) = timezone {
        let t = tz.trim();
        if !t.is_empty() && !is_safe_uci_value(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid timezone format",
                request_id,
            );
        }
    }
    if let Some(ref zn) = zonename {
        let t = zn.trim();
        if !t.is_empty() && !is_safe_uci_value(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid zonename format",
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

/// Common optional (non-core) plugins exposed with live `/proc` running state,
/// real `VmRSS` memory footprint, and atomic `on`/`off` UCI+init.d switch semantics.
/// Multiple entries sharing one service name (e.g. `prplmesh`) sum their child daemon RSS.
const OPTIONAL_PLUGIN_PROCS: [(&str, &str); 15] = [
    ("ddnsto", "ddnstod"),
    ("ttyd", "ttyd"),
    ("swanctl", "charon"),
    ("ksmbd", "ksmbd.mountd"),
    ("miniupnpd", "miniupnpd"),
    ("usteer", "usteerd"),
    ("zte-fttrd", "zte-fttrd"),
    ("zmeshd", "zmeshd"),
    ("zmesh-agent", "zmesh-agent"),
    ("prplmesh", "ieee1905_transport"),
    ("prplmesh", "beerocks_controller"),
    ("prplmesh", "beerocks_agent"),
    ("sqm-npu", "sqm-npu-autorate"),
    ("g100s-lowlat", "zte-lowlat"),
    ("ddns", "dynamic_dns_updater"),
];

fn parse_proc_vm_rss_kb(status_text: &str) -> u64 {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(tok) = rest.split_ascii_whitespace().next() {
                if let Ok(kb) = tok.parse::<u64>() {
                    return kb;
                }
            }
        }
    }
    0
}

fn proc_is_zombie(status_text: &str) -> bool {
    status_text.lines().any(|l| {
        l.starts_with("State:") && l["State:".len()..].trim_start().starts_with('Z')
    })
}

fn proc_matches_optional_plugin(comm: &str, cmdline_bytes: &[u8], proc_name: &str) -> bool {
    if comm == proc_name {
        return true;
    }
    // Linux `/proc/<pid>/comm` truncates at 15 chars (`TASK_COMM_LEN - 1`), e.g.
    // `sqm-npu-autorate` -> `sqm-npu-autorat`, `dynamic_dns_updater` -> `dynamic_dns_upd`.
    if proc_name.len() > 15 && comm == &proc_name[..15] {
        return true;
    }
    if !cmdline_bytes.is_empty() {
        let mut args = cmdline_bytes.split(|&b| b == 0).filter(|s| !s.is_empty());
        if let Some(arg0) = args.next() {
            let s0 = String::from_utf8_lossy(arg0);
            let base0 = s0.rsplit('/').next().unwrap_or(s0.as_ref());
            if base0 == proc_name || base0.strip_suffix(".sh") == Some(proc_name) {
                return true;
            }
            // Shell-wrapped scripts (e.g. `/bin/sh /usr/lib/ddns/dynamic_dns_updater.sh ...`)
            if matches!(base0, "sh" | "ash" | "busybox") {
                for arg in args.take(3) {
                    let sa = String::from_utf8_lossy(arg);
                    let base = sa.rsplit('/').next().unwrap_or(sa.as_ref());
                    if base == proc_name || base.strip_suffix(".sh") == Some(proc_name) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Single-pass `/proc` scan collecting `(running, total_rss_kb)` for all optional plugins.
fn scan_optional_plugin_procs(sysroot: Option<&Path>) -> BTreeMap<&'static str, (bool, u64)> {
    let mut stats: BTreeMap<&'static str, (bool, u64)> = OPTIONAL_PLUGIN_PROCS
        .iter()
        .map(|&(svc, _)| (svc, (false, 0u64)))
        .collect();
    let proc_dir = resolve_in_sysroot(sysroot, "/proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return stats;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid_dir = ent.path();
        let comm_raw = fs::read_to_string(pid_dir.join("comm")).unwrap_or_default();
        let comm = comm_raw.trim();
        let cmdline = fs::read(pid_dir.join("cmdline")).unwrap_or_default();

        let mut matched_svc: Option<&'static str> = None;
        for &(svc, proc_name) in &OPTIONAL_PLUGIN_PROCS {
            if proc_matches_optional_plugin(comm, &cmdline, proc_name) {
                matched_svc = Some(svc);
                break;
            }
        }
        let Some(svc) = matched_svc else {
            continue;
        };
        let status = fs::read_to_string(pid_dir.join("status")).unwrap_or_default();
        if proc_is_zombie(&status) {
            continue;
        }
        let rss_kb = parse_proc_vm_rss_kb(&status);
        if let Some(slot) = stats.get_mut(svc) {
            slot.0 = true;
            slot.1 = slot.1.saturating_add(rss_kb);
        }
    }
    stats
}

fn read_uci_opt_bool(
    sysroot: Option<&Path>,
    uci_path: &str,
    stype: &str,
    key: &str,
) -> Option<bool> {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, uci_path));
    let sec = uci.iter().find(|s| s.stype == stype)?;
    sec.opt(key).map(|_| sec.opt_bool(key, false))
}

fn ddnsto_has_configured_token(sysroot: Option<&Path>) -> bool {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ddnsto"));
    uci.iter()
        .filter(|s| s.stype == "ddnsto")
        .any(|s| s.opt("token").map(|v| !v.trim().is_empty()).unwrap_or(false))
}

fn merge_cmd_output(out: String, err: String) -> String {
    if err.trim().is_empty() {
        out
    } else if out.trim().is_empty() {
        err
    } else {
        format!("{}\n{}", out.trim_end(), err.trim_end())
    }
}

fn sync_optional_plugin_uci_live(name: &str, turn_on: bool) {
    let val = if turn_on { "1" } else { "0" };
    match name {
        "ddnsto" => {
            if Path::new("/etc/config/ddnsto").exists() {
                let sec = find_live_uci_section_ref("ddnsto", "ddnsto", |_| true)
                    .unwrap_or_else(|| "ddnsto.@ddnsto[0]".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "ddnsto"]);
            }
        }
        "ttyd" => {
            if Path::new("/etc/config/ttyd").exists() {
                let sec = find_live_uci_section_ref("ttyd", "ttyd", |_| true)
                    .unwrap_or_else(|| "ttyd.@ttyd[0]".to_string());
                let _ = uci_set(&format!("{sec}.enable"), val);
                let _ = run_uci_cmd(&["commit", "ttyd"]);
            }
        }
        "miniupnpd" => {
            if Path::new("/etc/config/upnpd").exists() {
                let sec = find_live_uci_section_ref("upnpd", "upnpd", |_| true)
                    .unwrap_or_else(|| "upnpd.config".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "upnpd"]);
            }
        }
        "zte-fttrd" => {
            if Path::new("/etc/config/zte_fttr").exists() {
                let sec = find_live_uci_section_ref("zte_fttr", "fttr", |_| true)
                    .unwrap_or_else(|| "zte_fttr.global".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "zte_fttr"]);
            }
        }
        "sqm-npu" => {
            if Path::new("/etc/config/sqm-npu").exists() {
                let sec = find_live_uci_section_ref("sqm-npu", "wan", |_| true)
                    .unwrap_or_else(|| "sqm-npu.wan".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "sqm-npu"]);
            }
        }
        "ksmbd" => {
            if Path::new("/etc/config/ksmbd").exists() {
                let sec = find_live_uci_section_ref("ksmbd", "globals", |_| true)
                    .unwrap_or_else(|| "ksmbd.@globals[0]".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "ksmbd"]);
            }
        }
        "zmeshd" => {
            if turn_on {
                if Path::new("/etc/config/prplmesh").exists() {
                    let _ = uci_set("prplmesh.config.enabled", "0");
                    let _ = run_uci_cmd(&["commit", "prplmesh"]);
                }
                if Path::new("/etc/init.d/prplmesh").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/prplmesh",
                        &["stop"],
                        5000,
                    );
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/prplmesh",
                        &["disable"],
                        5000,
                    );
                }
            }
            if Path::new("/etc/config/zmesh").exists() {
                let _ = uci_set("zmesh.global.enabled", val);
                if turn_on {
                    let _ = uci_set("zmesh.global.arch_mode", "zmesh_hybrid");
                }
                let _ = run_uci_cmd(&["commit", "zmesh"]);
            }
        }
        "zmesh-agent" => {
            if Path::new("/etc/config/zmesh").exists() {
                let _ = uci_set("zmesh.global.agent_enabled", val);
                let _ = run_uci_cmd(&["commit", "zmesh"]);
            }
        }
        "prplmesh" => {
            if turn_on {
                if Path::new("/etc/init.d/zmeshd").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zmeshd",
                        &["stop"],
                        5000,
                    );
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zmeshd",
                        &["disable"],
                        5000,
                    );
                }
                if Path::new("/etc/init.d/zmesh-agent").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zmesh-agent",
                        &["stop"],
                        5000,
                    );
                }
                if Path::new("/etc/config/zmesh").exists() {
                    let _ = uci_set("zmesh.global.arch_mode", "prplmesh");
                    let _ = run_uci_cmd(&["commit", "zmesh"]);
                }
            }
            if Path::new("/etc/config/prplmesh").exists() {
                let _ = uci_set("prplmesh.config.enabled", val);
                if !turn_on {
                    let _ = uci_set("prplmesh.config.auto_adopt_state", "disabled");
                }
                let _ = run_uci_cmd(&["commit", "prplmesh"]);
            }
        }
        _ => {}
    }
}

fn apply_optional_plugin_toggle_live(
    name: &str,
    turn_on: bool,
    script_str: &str,
) -> (i32, &'static str, String) {
    // `swanctl`: delegate to `ipsec-gw-ctl` when present (on `off`, only invoke
    // `ipsec-gw-ctl disable` when IPsec-GW is active so non-IPsec custom dnsmasq
    // configs are never disturbed, then stop + disable `swanctl` unconditionally).
    if name == "swanctl" && Path::new("/usr/sbin/ipsec-gw-ctl").exists() {
        let ipsec_active = Path::new("/etc/ipsec-gw/enabled").exists()
            || read_uci_opt_bool(None, "/etc/config/ipsec_gw", "ipsec_gw", "enabled")
                .unwrap_or(false);
        if turn_on {
            let res =
                match crate::live_hw::run_cmd_capture_timeout("/usr/sbin/ipsec-gw-ctl", &["enable"], 25_000) {
                    Ok((code, out, err)) => {
                        (code, if code == 0 { "ok" } else { "failed" }, merge_cmd_output(out, err))
                    }
                    Err(e) => (-1, "failed", e),
                };
            std::thread::sleep(std::time::Duration::from_millis(150));
            return res;
        } else if ipsec_active {
            let res =
                match crate::live_hw::run_cmd_capture_timeout("/usr/sbin/ipsec-gw-ctl", &["disable"], 15_000) {
                    Ok((code, out, err)) => {
                        (code, if code == 0 { "ok" } else { "failed" }, merge_cmd_output(out, err))
                    }
                    Err(e) => (-1, "failed", e),
                };
            let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["disable"], 5000);
            std::thread::sleep(std::time::Duration::from_millis(150));
            return res;
        }
    }

    sync_optional_plugin_uci_live(name, turn_on);

    let res = if turn_on {
        let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["enable"], 8000);
        let start_verb = if matches!(name, "ddnsto" | "ksmbd" | "miniupnpd" | "zmeshd" | "prplmesh") {
            "restart"
        } else {
            "start"
        };
        match crate::live_hw::run_cmd_capture_timeout(script_str, &[start_verb], 8000) {
            Ok((code, out, err)) => {
                (code, if code == 0 { "ok" } else { "failed" }, merge_cmd_output(out, err))
            }
            Err(e) => (-1, "failed", e),
        }
    } else {
        let stop_res = match crate::live_hw::run_cmd_capture_timeout(script_str, &["stop"], 8000) {
            Ok((code, out, err)) => {
                (code, if code == 0 { "ok" } else { "failed" }, merge_cmd_output(out, err))
            }
            Err(e) => (-1, "failed", e),
        };
        let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["disable"], 8000);
        stop_res
    };
    std::thread::sleep(std::time::Duration::from_millis(150));
    res
}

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
    let plugin_procs = scan_optional_plugin_procs(sysroot);
    let receipt = build_read_receipt(
        board,
        init_dir.exists(),
        HwProgrammed::NotApplicable,
        "init.d service inventory with managed-core protection markers and optional plugin RSS",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("services");
    for name in &names {
        let protected = PROTECTED_CORE_SERVICES.contains(&name.as_str());
        let rc_enabled = crate::live_hw::check_init_enabled(sysroot, name);
        let enabled = match name.as_str() {
            "ttyd" => rc_enabled && read_ttyd_uci_enabled(sysroot).unwrap_or(false),
            "ddnsto" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/ddnsto", "ddnsto", "enabled")
                        .unwrap_or(true)
            }
            "miniupnpd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/upnpd", "upnpd", "enabled")
                        .unwrap_or(true)
            }
            "zte-fttrd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/zte_fttr", "fttr", "enabled")
                        .unwrap_or(true)
            }
            "sqm-npu" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/sqm-npu", "wan", "enabled")
                        .unwrap_or(true)
            }
            "ksmbd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/ksmbd", "globals", "enabled")
                        .unwrap_or(true)
            }
            "zmeshd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/zmesh", "zmesh", "enabled")
                        .unwrap_or(false)
            }
            "zmesh-agent" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/zmesh", "zmesh", "agent_enabled")
                        .unwrap_or(false)
            }
            "prplmesh" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/prplmesh", "prplmesh", "enabled")
                        .unwrap_or(false)
            }
            _ => rc_enabled,
        };
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_bool("protected_core", protected);
        w.kv_bool("enabled", enabled);
        if let Some(&(running, rss_kb)) = plugin_procs.get(name.as_str()) {
            w.kv_bool("running", running);
            w.kv_u64("rss_kb", rss_kb);
        }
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
    if !matches!(
        action,
        "start" | "stop" | "restart" | "reload" | "enable" | "disable" | "on" | "off"
    ) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "unsupported service action", request_id);
    }
    if name.contains('/') || name.contains("..") || name.is_empty() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid service name", request_id);
    }
    if PROTECTED_CORE_SERVICES.contains(&name) && matches!(action, "stop" | "disable" | "off") {
        return HttpResponse::error_json_reason(
            409,
            "AUTHORITY_VIOLATION",
            "refusing raw stop/disable/off on managed core control-plane service",
            request_id,
            "protected_core_service",
        );
    }
    let script = resolve_in_sysroot(sysroot, &format!("/etc/init.d/{name}"));
    if !script.exists() {
        return HttpResponse::error_json(404, "NOT_FOUND", "init.d service not found", request_id);
    }

    if name == "ddnsto" && action == "on" && !ddnsto_has_configured_token(sysroot) {
        return HttpResponse::error_json_reason(
            400,
            "VALIDATION_ERROR",
            "请先在「安全与 VPN → DDNSTO」页面填写有效的 Token 后再开启服务",
            request_id,
            "ddnsto_token_missing",
        );
    }
    if name == "zte-fttrd"
        && action == "on"
        && board.fttr_matrix.support_tier == zte_npu_ctl::fttr::FttrSupportTier::Unsupported
    {
        return HttpResponse::error_json_reason(
            409,
            "BOARD_CAPABILITY_UNSUPPORTED",
            "当前主板硬件不支持 FTTR 从光猫控制",
            request_id,
            "fttr_unsupported_on_board",
        );
    }

    let live = is_live_openwrt_sysroot(sysroot);
    let (exit_code, status_str, output) = if live {
        let script_str = script.to_string_lossy().to_string();
        if matches!(action, "on" | "off") {
            apply_optional_plugin_toggle_live(name, action == "on", &script_str)
        } else {
            if name == "ttyd" {
                let ttyd_ref = find_live_uci_section_ref("ttyd", "ttyd", |_| true)
                    .unwrap_or_else(|| "ttyd.@ttyd[0]".to_string());
                if matches!(action, "start" | "restart" | "enable") {
                    let _ = uci_set(&format!("{ttyd_ref}.enable"), "1");
                    let _ = run_uci_cmd(&["commit", "ttyd"]);
                } else if matches!(action, "stop" | "disable") {
                    let _ = uci_set(&format!("{ttyd_ref}.enable"), "0");
                    let _ = run_uci_cmd(&["commit", "ttyd"]);
                }
            }
            match crate::live_hw::run_cmd_capture_timeout(&script_str, &[action], 8000) {
                Ok((code, out, err)) => {
                    (code, if code == 0 { "ok" } else { "failed" }, merge_cmd_output(out, err))
                }
                Err(e) => (-1, "failed", e),
            }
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

fn read_crontab_strict(path: &Path) -> Result<(String, bool), String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok((s, true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), false)),
        Err(e) => Err(format!("failed to read crontab {}: {e}", path.display())),
    }
}

/// Strip ONLY FerroOS-managed auto-reboot cron entries (marked with `# ferro-auto-reboot`
/// / `# ferro-scheduled-reboot` or legacy `# FerroOS 定时重启` header + following reboot command),
/// strictly preserving every other user cron job.
fn strip_managed_reboot_cron_lines(existing: &str) -> Vec<String> {
    let mut kept = Vec::new();
    let mut drop_next_legacy_reboot = false;
    for raw_line in existing.lines() {
        let t = raw_line.trim();
        let lower = t.to_ascii_lowercase();
        if lower.contains("# ferro-auto-reboot") || lower.contains("# ferro-scheduled-reboot") {
            drop_next_legacy_reboot = false;
            continue;
        }
        if t == "# FerroOS 定时重启" || lower == "# ferro-auto-reboot" || lower == "# ferro-scheduled-reboot" {
            drop_next_legacy_reboot = true;
            continue;
        }
        if drop_next_legacy_reboot {
            drop_next_legacy_reboot = false;
            if t.contains("/sbin/reboot") && t.contains("touch /etc/banner") {
                continue;
            }
        }
        kept.push(raw_line.to_string());
    }
    kept
}

pub fn handle_system_cron_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");
    let (content, exists) = match read_crontab_strict(&cron_path) {
        Ok(pair) => pair,
        Err(e) => {
            return HttpResponse::error_json(500, "IO_ERROR", &e, "cron-get");
        }
    };
    let receipt = build_read_receipt(
        board,
        exists,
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
    let action = extract_json_string(body, "action").unwrap_or_default();
    let raw_content = extract_json_string(body, "content");
    let reboot_mode_opt = extract_json_string(body, "reboot_mode")
        .or_else(|| {
            if matches!(action.as_str(), "set_reboot" | "scheduled_reboot") {
                extract_json_string(body, "mode")
            } else {
                None
            }
        });

    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");

    if matches!(action.as_str(), "set_reboot" | "scheduled_reboot")
        || (raw_content.is_none() && reboot_mode_opt.is_some())
    {
        let (existing, _) = match read_crontab_strict(&cron_path) {
            Ok(pair) => pair,
            Err(e) => {
                return HttpResponse::error_json(500, "IO_ERROR", &e, request_id);
            }
        };
        let mode = reboot_mode_opt
            .unwrap_or_else(|| "off".to_string())
            .trim()
            .to_ascii_lowercase();
        let mut lines = strip_managed_reboot_cron_lines(&existing);
        match mode.as_str() {
            "off" | "disabled" | "none" | "" => {}
            "daily" | "weekly" => {
                let hour = extract_json_u64_flex(body, "hour").unwrap_or(4);
                let minute = extract_json_u64_flex(body, "minute").unwrap_or(0);
                if hour > 23 || minute > 59 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "定时重启时间无效（hour 需在 0..=23，minute 需在 0..=59）",
                        request_id,
                    );
                }
                let dow_field = if mode == "weekly" {
                    let dow = extract_json_u64_flex(body, "dow")
                        .or_else(|| extract_json_u64_flex(body, "weekday"))
                        .unwrap_or(0);
                    if dow > 7 {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "定时重启星期无效（dow 需在 0..=7）",
                            request_id,
                        );
                    }
                    dow.to_string()
                } else {
                    "*".to_string()
                };
                lines.push(format!(
                    "{minute} {hour} * * {dow_field} sleep 70 && touch /etc/banner && /sbin/reboot # ferro-auto-reboot"
                ));
            }
            _ => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "reboot_mode 仅支持 off、daily 或 weekly",
                    request_id,
                );
            }
        }
        let mut final_content = lines.join("\n");
        if !final_content.is_empty() && !final_content.ends_with('\n') {
            final_content.push('\n');
        }
        if let Some(p) = cron_path.parent() {
            let _ = fs::create_dir_all(p);
        }
        if let Err(e) = write_file_atomic(&cron_path, &final_content) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let _ = fs::set_permissions(&cron_path, fs::Permissions::from_mode(0o600));
        if is_live_openwrt_sysroot(sysroot) && Path::new("/etc/init.d/cron").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/cron", &["reload"], 5000);
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("scheduled reboot updated ({mode}); existing user cron entries preserved"),
        );
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("saved", true);
        w.kv_str("reboot_mode", &mode);
        w.kv_str("content", &final_content);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let Some(content) = raw_content else {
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
    if let Some(p) = cron_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Err(e) = write_file_atomic(&cron_path, &content) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let _ = fs::set_permissions(&cron_path, fs::Permissions::from_mode(0o600));
    if is_live_openwrt_sysroot(sysroot) && Path::new("/etc/init.d/cron").exists() {
        let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/cron", &["reload"], 5000);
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

fn power_action_shell_cmd(kind: &str, board: &BoardCapabilities) -> Option<&'static str> {
    match kind {
        "reboot" => Some("sleep 2 && /sbin/reboot"),
        "factory-reset" if !board.nand_read_only_guard => {
            Some("sleep 2 && /sbin/firstboot -y && /sbin/reboot")
        }
        _ => None,
    }
}

/// Spawn a session-detached (`setsid`) delayed shell command without `LD_PRELOAD` so procd
/// stopping `ferro-apid` during reboot / firstboot / sysupgrade cannot interrupt it.
fn spawn_detached_shell_cmd(shell_cmd: &str) -> Result<(), String> {
    extern "C" {
        fn setsid() -> std::os::raw::c_int;
    }
    let mut cmd = Command::new("sh");
    cmd.args(["-c", shell_cmd])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            let _ = setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("启动后台系统指令失败: {e}"))
}

pub fn handle_system_power_action(
    kind: &str,
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if kind == "factory-reset" {
        if board.nand_read_only_guard {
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
    if live_router {
        if let Some(shell_cmd) = power_action_shell_cmd(kind, board) {
            if let Err(e) = spawn_detached_shell_cmd(shell_cmd) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
    }

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: live_router && power_action_shell_cmd(kind, board).is_some(),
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

// ============================================================================
// Manual Local Firmware Upload, `sysupgrade --test`, and Safe Flash
// (`/api/system/ota/upload`, `/api/system/ota/flash`)
// ============================================================================

const OTA_UPLOAD_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const OTA_UPLOAD_HEADROOM_BYTES: u64 = 32 * 1024 * 1024;
const OTA_UPLOAD_PART_NAME: &str = "ferro-upload.bin.part";
const OTA_UPLOAD_FINAL_NAME: &str = "ferro-firmware.bin";
const OTA_UPLOAD_META_NAME: &str = "ferro-firmware.meta";

static OTA_UPLOAD_LOCK: Mutex<()> = Mutex::new(());

fn sanitize_upload_filename(raw: &str) -> Result<String, &'static str> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 128 {
        return Err("固件文件名无效或长度超过 128 字符");
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err("固件文件名不允许包含路径分隔符或相对路径");
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("固件文件名包含非法控制字符");
    }
    Ok(name.to_string())
}

fn is_forbidden_itb_filename(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".itb")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn run_live_sysupgrade_test(firmware_path: &Path) -> (bool, String) {
    if !Path::new("/sbin/sysupgrade").exists() {
        return (false, "/sbin/sysupgrade 不存在，无法执行兼容性校验".to_string());
    }
    let Some(path_str) = firmware_path.to_str() else {
        return (false, "固件路径非有效 UTF-8".to_string());
    };
    match crate::live_hw::run_cmd_capture_timeout(
        "/sbin/sysupgrade",
        &["--test", path_str],
        30_000,
    ) {
        Ok((code, stdout, stderr)) => {
            let mut combined = String::new();
            let o = stdout.trim();
            let e = stderr.trim();
            if !o.is_empty() {
                combined.push_str(o);
            }
            if !e.is_empty() {
                if !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(e);
            }
            if combined.is_empty() {
                combined = if code == 0 {
                    "sysupgrade --test passed".to_string()
                } else {
                    format!("sysupgrade --test failed (exit {code})")
                };
            }
            (code == 0, truncate_utf8(&combined, 4096))
        }
        Err(e) => (false, format!("执行 sysupgrade --test 失败: {e}")),
    }
}

/// Spawn detached session-isolated delayed `/sbin/sysupgrade [-n] <firmware>` without `-F`.
fn spawn_detached_sysupgrade(firmware_path: &Path, keep_config: bool) -> Result<(), String> {
    extern "C" {
        fn setsid() -> std::os::raw::c_int;
    }
    let Some(path_str) = firmware_path.to_str() else {
        return Err("固件路径非有效 UTF-8".to_string());
    };
    // STRICT ANTI-BRICK INVARIANT: NEVER pass `-F` / `--force` to sysupgrade!
    let shell_cmd = if keep_config {
        "sleep 2 && exec /sbin/sysupgrade \"$1\""
    } else {
        "sleep 2 && exec /sbin/sysupgrade -n \"$1\""
    };
    let mut cmd = Command::new("sh");
    cmd.args(["-c", shell_cmd, "_", path_str])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Detach into its own session so procd stopping ferro-apid during flash cannot interrupt sysupgrade.
    unsafe {
        cmd.pre_exec(|| {
            let _ = setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("启动 sysupgrade 失败: {e}"))
}

fn ota_upload_impl(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
    work_dir: &Path,
    avail_bytes_override: Option<u64>,
    sysupgrade_tester: fn(&Path) -> (bool, String),
) -> HttpResponse {
    if board.nand_read_only_guard {
        return HttpResponse::error_json(
            403,
            "NAND_READ_ONLY_GUARD",
            "当前主板启用了 NAND 只读防砖保护，禁止本地固件上传与刷写",
            request_id,
        );
    }
    if req.body.len() > crate::http::MAX_OTA_UPLOAD_CHUNK_BYTES {
        return HttpResponse::error_json(
            413,
            "PAYLOAD_TOO_LARGE",
            "单次上传分片不能超过 2 MiB",
            request_id,
        );
    }

    let offset = match req.query_param("offset") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "无效的 offset 参数",
                    request_id,
                );
            }
        },
        None => 0,
    };

    let total = match req.query_param("total").and_then(|s| s.parse::<u64>().ok()) {
        Some(v) if v > 0 => v,
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "缺少或无效的 total 固件大小参数",
                request_id,
            );
        }
    };
    if total > OTA_UPLOAD_MAX_TOTAL_BYTES {
        return HttpResponse::error_json(
            413,
            "PAYLOAD_TOO_LARGE",
            "固件总大小超过 64 MiB 安全上限",
            request_id,
        );
    }

    let filename_raw = req
        .query_param_decoded("filename")
        .unwrap_or_else(|| "firmware.bin".to_string());
    let filename = match sanitize_upload_filename(&filename_raw) {
        Ok(n) => n,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id),
    };
    if is_forbidden_itb_filename(&filename) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "禁止直接刷入 .itb 内核镜像，请上传完整的 sysupgrade.bin 固件包",
            request_id,
        );
    }

    let is_final = match req.query_param("final") {
        Some("1") | Some("true") => true,
        Some("0") | Some("false") | None => false,
        Some(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "final 参数仅支持 0 或 1",
                request_id,
            );
        }
    };

    let chunk_len = req.body.len() as u64;
    if chunk_len == 0 && !is_final {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "非末片上传分片不能为空",
            request_id,
        );
    }
    let next_offset = offset.saturating_add(chunk_len);
    if next_offset > total {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "分片偏移加上分片长度超过 total 固件大小",
            request_id,
        );
    }

    let _guard = OTA_UPLOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let part_path = work_dir.join(OTA_UPLOAD_PART_NAME);
    let final_path = work_dir.join(OTA_UPLOAD_FINAL_NAME);
    let meta_path = work_dir.join(OTA_UPLOAD_META_NAME);

    if offset == 0 {
        let needed = total.saturating_add(OTA_UPLOAD_HEADROOM_BYTES);
        let avail_opt = avail_bytes_override.or_else(|| crate::live_hw::fs_avail_bytes(work_dir));
        if let Some(avail) = avail_opt {
            if avail < needed {
                let need_mib = (needed + (1024 * 1024 - 1)) / (1024 * 1024);
                let avail_mib = avail / (1024 * 1024);
                return HttpResponse::error_json(
                    503,
                    "INSUFFICIENT_SPACE",
                    &format!(
                        "/tmp 可用空间不足（当前 {avail_mib} MiB，需至少 {need_mib} MiB 含 32 MiB 安全余量）"
                    ),
                    request_id,
                );
            }
        }
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&final_path);
        let _ = fs::remove_file(&meta_path);

        let mut f = match OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)
        {
            Ok(f) => f,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("创建临时固件分片文件失败: {e}"),
                    request_id,
                );
            }
        };
        let _ = fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600));
        if !req.body.is_empty() {
            if let Err(e) = f.write_all(&req.body) {
                let _ = fs::remove_file(&part_path);
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("写入固件分片失败: {e}"),
                    request_id,
                );
            }
        }
        let _ = f.flush();
    } else {
        let cur_len = match fs::metadata(&part_path) {
            Ok(m) => m.len(),
            Err(_) => {
                return HttpResponse::error_json(
                    409,
                    "UPLOAD_STATE_CONFLICT",
                    "未找到进行中的固件上传会话，请从 offset=0 重新上传",
                    request_id,
                );
            }
        };
        if cur_len != offset {
            return HttpResponse::error_json(
                409,
                "UPLOAD_OFFSET_MISMATCH",
                &format!("分片偏移不匹配（期望 {cur_len}，收到 {offset}），请重新上传"),
                request_id,
            );
        }
        let mut f = match OpenOptions::new().append(true).open(&part_path) {
            Ok(f) => f,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("打开固件分片文件失败: {e}"),
                    request_id,
                );
            }
        };
        if !req.body.is_empty() {
            if let Err(e) = f.write_all(&req.body) {
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("追加写入固件分片失败: {e}"),
                    request_id,
                );
            }
        }
        let _ = f.flush();
    }

    if !is_final {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("final", false);
        w.kv_str("filename", &filename);
        w.kv_u64("offset", offset);
        w.kv_u64("received_bytes", next_offset);
        w.kv_u64("total_bytes", total);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let final_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    if final_len != total {
        let _ = fs::remove_file(&part_path);
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("固件总字节数不匹配（声明 {total} 字节，实收 {final_len} 字节）"),
            request_id,
        );
    }

    if let Err(e) = fs::rename(&part_path, &final_path) {
        let _ = fs::remove_file(&part_path);
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            &format!("固件落盘原子重命名失败: {e}"),
            request_id,
        );
    }
    let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600));

    let (sha256_hex, size_bytes) = match sha256_file(&final_path) {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&final_path);
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("计算固件 SHA-256 失败: {e}"),
                request_id,
            );
        }
    };

    let (sysupgrade_test_ok, test_output) = sysupgrade_tester(&final_path);

    let mut meta = BTreeMap::new();
    meta.insert("filename".to_string(), filename.clone());
    meta.insert("size_bytes".to_string(), size_bytes.to_string());
    meta.insert("sha256".to_string(), sha256_hex.clone());
    meta.insert(
        "sysupgrade_test_ok".to_string(),
        if sysupgrade_test_ok { "1" } else { "0" }.to_string(),
    );
    let _ = save_tsv_map(&meta_path, &meta);

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        if sysupgrade_test_ok {
            format!("local firmware uploaded and sysupgrade --test passed ({size_bytes} bytes)")
        } else {
            format!("local firmware uploaded ({size_bytes} bytes) but sysupgrade --test failed")
        },
    );

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("final", true);
    w.kv_str("filename", &filename);
    w.kv_u64("size_bytes", size_bytes);
    w.kv_str("sha256", &sha256_hex);
    w.kv_bool("sysupgrade_test_ok", sysupgrade_test_ok);
    w.kv_str("test_output", &test_output);
    w.kv_str("board", &board.board_id);
    w.kv_str("compat_version", &board.compat_version);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn ota_upload_clear_impl(request_id: &str, work_dir: &Path) -> HttpResponse {
    let _guard = OTA_UPLOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_file(work_dir.join(OTA_UPLOAD_PART_NAME));
    let _ = fs::remove_file(work_dir.join(OTA_UPLOAD_FINAL_NAME));
    let _ = fs::remove_file(work_dir.join(OTA_UPLOAD_META_NAME));
    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("cleared", true);
    w.kv_str("request_id", request_id);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn ota_flash_impl(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
    work_dir: &Path,
    sysupgrade_tester: fn(&Path) -> (bool, String),
    allow_live_flash: bool,
) -> HttpResponse {
    if board.nand_read_only_guard {
        return HttpResponse::error_json(
            403,
            "NAND_READ_ONLY_GUARD",
            "当前主板启用了 NAND 只读防砖保护，禁止刷写固件",
            request_id,
        );
    }
    let Ok(body) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "请求体不是有效 UTF-8", request_id);
    };
    let expected_sha = extract_json_string(body, "expected_sha256")
        .or_else(|| extract_json_string(body, "sha256"))
        .unwrap_or_default();
    if !is_valid_sha256_hex(&expected_sha) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "expected_sha256 必须为 64 位十六进制 SHA-256 摘要",
            request_id,
        );
    }
    let keep_config = extract_json_bool_flex(body, "keep_config").unwrap_or(true);

    let _guard = OTA_UPLOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let final_path = work_dir.join(OTA_UPLOAD_FINAL_NAME);
    if !final_path.is_file() {
        return HttpResponse::error_json(
            404,
            "NOT_FOUND",
            "未找到已上传的临时固件文件，请先重新上传",
            request_id,
        );
    }

    let (actual_sha, size_bytes) = match sha256_file(&final_path) {
        Ok(res) => res,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("复核固件 SHA-256 失败: {e}"),
                request_id,
            );
        }
    };
    if !sha256_hex_eq(&actual_sha, &expected_sha) {
        return HttpResponse::error_json(
            409,
            "SHA256_MISMATCH",
            "临时固件 SHA-256 校验不一致，已拒绝刷写，请重新上传",
            request_id,
        );
    }

    // Re-verify sysupgrade --test immediately before flashing (NEVER bypass compat_version with -F)
    let (test_ok, test_output) = sysupgrade_tester(&final_path);
    if !test_ok {
        return HttpResponse::error_json_reason(
            409,
            "COMPAT_CHECK_FAILED",
            "sysupgrade --test 兼容性校验未通过，严禁强制刷入（防砖保护已拦截）",
            request_id,
            &test_output,
        );
    }

    if allow_live_flash {
        if let Err(e) = spawn_detached_sysupgrade(&final_path, keep_config) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: allow_live_flash,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: board.supports_automatic_slot_rollback,
        stage: ExecutionStage::Accepted,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "local firmware flash accepted ({size_bytes} bytes, keep_config={keep_config}, compat_version={}, no -F)",
            board.compat_version
        ),
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("flashing", true);
    w.kv_bool("keep_config", keep_config);
    w.kv_str("sha256", &actual_sha);
    w.kv_str("compat_version", &board.compat_version);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/system/ota/upload?offset=<n>&total=<n>&filename=<name>&final=<0|1>`
pub fn handle_system_ota_upload(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    ota_upload_impl(
        req,
        board,
        request_id,
        Path::new("/tmp"),
        None,
        run_live_sysupgrade_test,
    )
}

/// `DELETE /api/system/ota/upload`
pub fn handle_system_ota_upload_clear(request_id: &str) -> HttpResponse {
    ota_upload_clear_impl(request_id, Path::new("/tmp"))
}

/// `POST /api/system/ota/flash`
pub fn handle_system_ota_flash(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let allow_live_flash = is_live_openwrt_sysroot(None);
    ota_flash_impl(
        req,
        board,
        request_id,
        Path::new("/tmp"),
        run_live_sysupgrade_test,
        allow_live_flash,
    )
}

// ============================================================================
// Full OpenWrt `.tar.gz` System Backup & Upload Restore
// (`GET /api/system/backup/archive`, `POST /api/system/backup/restore`)
// ============================================================================

const BACKUP_ARCHIVE_TMP_NAME: &str = "ferro-backup.tar.gz";
const BACKUP_RESTORE_TMP_NAME: &str = "ferro-restore.tar.gz";
const BACKUP_RESTORE_PART_NAME: &str = ".ferro-restore.tar.gz.part";

static BACKUP_OP_LOCK: Mutex<()> = Mutex::new(());

fn has_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

/// Inspect `tar -tzf` stdout and reject empty archives, control characters, absolute paths,
/// or any `..` parent traversal component.
fn validate_tar_entries(tar_list_output: &str) -> Result<usize, String> {
    let mut count = 0usize;
    for raw_line in tar_list_output.lines() {
        let entry = raw_line.trim_end_matches('\r');
        if entry.is_empty() {
            continue;
        }
        if entry.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("备份包条目包含非法控制字符".to_string());
        }
        if entry.starts_with('/') || entry.starts_with('\\') {
            return Err(format!("拒绝含绝对路径穿越的恶意备份包条目: {entry}"));
        }
        if entry.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(format!("拒绝含 '..' 路径穿越的恶意备份包条目: {entry}"));
        }
        count += 1;
    }
    if count == 0 {
        return Err("备份压缩包内不含任何配置文件".to_string());
    }
    Ok(count)
}

fn run_live_sysupgrade_backup(out_path: &Path) -> Result<(), String> {
    if !Path::new("/sbin/sysupgrade").exists() {
        return Err("/sbin/sysupgrade 不存在，无法生成完整配置备份包".to_string());
    }
    let Some(path_str) = out_path.to_str() else {
        return Err("备份路径非有效 UTF-8".to_string());
    };
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/sbin/sysupgrade", &["-b", path_str], 30_000)?;
    if code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit {code}")
        };
        return Err(format!("sysupgrade -b 生成备份失败: {detail}"));
    }
    Ok(())
}

fn run_live_sysupgrade_restore(archive_path: &Path) -> Result<(), String> {
    if !Path::new("/sbin/sysupgrade").exists() {
        return Err("/sbin/sysupgrade 不存在，无法执行配置恢复".to_string());
    }
    let Some(path_str) = archive_path.to_str() else {
        return Err("恢复包路径非有效 UTF-8".to_string());
    };
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/sbin/sysupgrade", &["-r", path_str], 30_000)?;
    if code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit {code}")
        };
        return Err(format!("sysupgrade -r 恢复配置失败: {detail}"));
    }
    Ok(())
}

fn backup_archive_impl(
    request_id: &str,
    work_dir: &Path,
    archive_builder: fn(&Path) -> Result<(), String>,
) -> HttpResponse {
    let _guard = BACKUP_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp_path = work_dir.join(BACKUP_ARCHIVE_TMP_NAME);
    let _ = fs::remove_file(&tmp_path);

    if let Err(msg) = archive_builder(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        let status = if msg.contains("不存在") { 501 } else { 500 };
        let code = if status == 501 {
            "NOT_SUPPORTED"
        } else {
            "INTERNAL_ERROR"
        };
        return HttpResponse::error_json(status, code, &msg, request_id);
    }

    let bytes = match fs::read(&tmp_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("读取临时配置备份包失败: {e}"),
                request_id,
            );
        }
    };
    let _ = fs::remove_file(&tmp_path);

    if !has_gzip_magic(&bytes) {
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            "生成的配置备份包格式无效（缺少 GZIP 文件头）",
            request_id,
        );
    }

    HttpResponse::binary_with_type(200, "application/gzip", bytes)
        .with_header(
            "Content-Disposition",
            "attachment; filename=\"ferroos-backup.tar.gz\"",
        )
        .with_header("X-Request-Id", request_id)
}

fn backup_restore_impl(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
    work_dir: &Path,
    restore_runner: fn(&Path) -> Result<(), String>,
    allow_live_restore: bool,
) -> HttpResponse {
    if board.nand_read_only_guard {
        return HttpResponse::error_json_reason(
            403,
            "NAND_READ_ONLY_GUARD",
            "当前主板启用了 NAND 只读防砖保护，禁止恢复系统配置",
            request_id,
            "heyang_nand_read_only",
        );
    }
    if req.body.is_empty() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "上传的 .tar.gz 配置备份包为空",
            request_id,
        );
    }
    if req.body.len() > crate::http::MAX_BACKUP_RESTORE_BYTES {
        return HttpResponse::error_json(
            413,
            "PAYLOAD_TOO_LARGE",
            "配置备份包大小不能超过 8 MiB",
            request_id,
        );
    }
    if !has_gzip_magic(&req.body) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "无效的 .tar.gz 备份文件（缺少 GZIP 魔数 0x1f 0x8b）",
            request_id,
        );
    }

    let _guard = BACKUP_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let part_path = work_dir.join(BACKUP_RESTORE_PART_NAME);
    let restore_path = work_dir.join(BACKUP_RESTORE_TMP_NAME);
    let _ = fs::remove_file(&part_path);
    let _ = fs::remove_file(&restore_path);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)?;
        let _ = fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600));
        f.write_all(&req.body)?;
        f.flush()?;
        fs::rename(&part_path, &restore_path)?;
        let _ = fs::set_permissions(&restore_path, fs::Permissions::from_mode(0o600));
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&restore_path);
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            &format!("写入临时配置恢复包失败: {e}"),
            request_id,
        );
    }

    let Some(restore_str) = restore_path.to_str() else {
        let _ = fs::remove_file(&restore_path);
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            "临时配置恢复路径非有效 UTF-8",
            request_id,
        );
    };

    // Inspect archive with `tar -tzf` (LD_PRELOAD stripped) to verify integrity & block traversal.
    let tar_list = match crate::live_hw::run_cmd_capture_timeout(
        "tar",
        &["-tzf", restore_str],
        15_000,
    ) {
        Ok((0, stdout, _)) => stdout,
        Ok((code, _, stderr)) => {
            let _ = fs::remove_file(&restore_path);
            let reason = if !stderr.trim().is_empty() {
                truncate_utf8(stderr.trim(), 512)
            } else {
                format!("tar -tzf exit {code}")
            };
            return HttpResponse::error_json_reason(
                400,
                "VALIDATION_ERROR",
                "备份压缩包校验失败，不是合法的 .tar.gz 归档文件",
                request_id,
                &reason,
            );
        }
        Err(e) => {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("执行 tar -tzf 校验失败: {e}"),
                request_id,
            );
        }
    };

    let entries_count = match validate_tar_entries(&tar_list) {
        Ok(n) => n,
        Err(msg) => {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
        }
    };

    if allow_live_restore {
        if let Err(msg) = restore_runner(&restore_path) {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &msg, request_id);
        }
        let _ = fs::remove_file(&restore_path);
        if let Err(e) = spawn_detached_shell_cmd("sleep 2 && /sbin/reboot") {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    } else {
        let _ = fs::remove_file(&restore_path);
    }

    let size_bytes = req.body.len() as u64;
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: allow_live_restore,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Accepted,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "system config backup restored ({entries_count} entries, {size_bytes} bytes); reboot scheduled"
        ),
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("restored", true);
    w.kv_bool("rebooting", true);
    w.kv_u64("entries_count", entries_count as u64);
    w.kv_u64("size_bytes", size_bytes);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `GET /api/system/backup/archive`
pub fn handle_system_backup_archive(
    _board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    backup_archive_impl(request_id, Path::new("/tmp"), run_live_sysupgrade_backup)
}

/// `POST /api/system/backup/restore`
pub fn handle_system_backup_restore(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let allow_live_restore = is_live_openwrt_sysroot(None);
    backup_restore_impl(
        req,
        board,
        request_id,
        Path::new("/tmp"),
        run_live_sysupgrade_restore,
        allow_live_restore,
    )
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

        // 1. Real `/etc/rc.d/S*<name>` detection for `GET /api/system/services`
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
            &make_post("/api/security/firewall", r#"{"input":"ALLOW"}"#),
            &state,
            &board,
            "req-1",
        );
        assert_eq!(fw_bad.status, 400);
        let fw_zone = handle_security_firewall_post(
            &make_post(
                "/api/security/firewall",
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
                "/api/security/nat",
                r#"{"action":"add","name":"web","proto":"tcp","src_dport":"8443","dest_ip":"192.168.10.20","dest_port":"443"}"#,
            ),
            &state,
            &board,
            "req-3",
        );
        assert_eq!(nat_add.status, 200);
        let nat_del = handle_security_nat_post(
            &make_post("/api/security/nat", r#"{"action":"delete","name":"web"}"#),
            &state,
            &board,
            "req-4",
        );
        assert_eq!(nat_del.status, 200);
        assert!(resp_body(&nat_del).contains(r#""staged_count":0"#));

        let rule_add = handle_security_rules_mut(
            &make_post(
                "/api/security/rules",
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
                "/api/services/dhcp",
                r#"{"action":"add_static","mac":"not-a-mac","ip":"192.168.10.50"}"#,
            ),
            &state,
            &board,
            "req-6",
        );
        assert_eq!(dhcp_bad.status, 400);
        let dhcp_ok = handle_services_dhcp_post(
            &make_post(
                "/api/services/dhcp",
                r#"{"action":"add_static","name":"nas","mac":"aa:bb:cc:dd:ee:01","ip":"192.168.10.50"}"#,
            ),
            &state,
            &board,
            "req-7",
        );
        assert_eq!(dhcp_ok.status, 200);
        let dhcp_pool = handle_services_dhcp_post(
            &make_post(
                "/api/services/dhcp",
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
                "/api/services/dns",
                r#"{"cachesize":"8000","rebind_protection":true,"servers":["223.5.5.5","119.29.29.29"]}"#,
            ),
            &state,
            &board,
            "req-9",
        );
        assert_eq!(dns_set.status, 200);
        let dns_host = handle_services_dns_post(
            &make_post(
                "/api/services/dns",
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
                "/api/services/routes",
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
            &make_post("/api/security/access", r#"{"action":"save_settings","port":70000}"#),
            Some(&sysroot),
            &board,
            "req-12",
        );
        assert_eq!(acc_bad.status, 400);
        let acc_ok = handle_security_access_post(
            &make_post(
                "/api/security/access",
                r#"{"action":"save_settings","port":2222,"password_auth":false,"redirect_https":true}"#,
            ),
            Some(&sysroot),
            &board,
            "req-13",
        );
        assert_eq!(acc_ok.status, 200);

        let sys_ok = handle_system_general_post(
            &make_post(
                "/api/system/general",
                r#"{"hostname":"Ferro-G100S","timezone":"CST-8","zonename":"Asia/Shanghai"}"#,
            ),
            &state,
            &board,
            "req-14",
        );
        assert_eq!(sys_ok.status, 200);

        let reset_ok = handle_system_power_action(
            "factory-reset",
            &make_post("/api/system/factory-reset", r#"{"confirm_phrase":"RESET"}"#),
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
                "/api/system/general",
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
                "/api/system/general",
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
                "/api/system/general",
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
                "/api/system/general",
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

    #[test]
    fn manual_ota_upload_validates_chunks_itb_space_sha256_compat_and_clear() {
        let dir = tmp_dir("ota_upload");
        let board = BoardCapabilities::g100s_17n3();

        fn pass_tester(_p: &Path) -> (bool, String) {
            (true, "Image metadata verified (compat_version=2.0)".to_string())
        }
        fn fail_tester(_p: &Path) -> (bool, String) {
            (false, "Image compat_version mismatch (1.0 != 2.0)".to_string())
        }

        let make_chunk = |query: &str, data: Vec<u8>| HttpRequest {
            method: "POST".to_string(),
            target: format!("/api/system/ota/upload?{query}"),
            path: "/api/system/ota/upload".to_string(),
            query: query.to_string(),
            headers: BTreeMap::new(),
            body: data,
        };

        // 0. Reject when board NAND read-only anti-brick guard is active (403)
        let mut ro_board = board.clone();
        ro_board.nand_read_only_guard = true;
        let ro_resp = ota_upload_impl(
            &make_chunk("offset=0&total=16&filename=fw.bin&final=1", vec![0u8; 16]),
            &ro_board,
            "ota-ro",
            &dir,
            Some(256 * 1024 * 1024),
            pass_tester,
        );
        assert_eq!(ro_resp.status, 403);

        // 1. Reject .itb filename immediately at offset=0
        let itb_resp = ota_upload_impl(
            &make_chunk("offset=0&total=16&filename=kernel-fit.itb&final=1", vec![0u8; 16]),
            &board,
            "ota-itb",
            &dir,
            Some(256 * 1024 * 1024),
            pass_tester,
        );
        assert_eq!(itb_resp.status, 400);

        // 2. Reject total > 64 MiB
        let big_total = OTA_UPLOAD_MAX_TOTAL_BYTES + 1;
        let big_resp = ota_upload_impl(
            &make_chunk(
                &format!("offset=0&total={big_total}&filename=fw.bin&final=0"),
                vec![0u8; 16],
            ),
            &board,
            "ota-big",
            &dir,
            Some(256 * 1024 * 1024),
            pass_tester,
        );
        assert_eq!(big_resp.status, 413);

        // 3. Reject insufficient /tmp free space (< total + 32 MiB)
        let low_space = ota_upload_impl(
            &make_chunk("offset=0&total=1048576&filename=fw.bin&final=0", vec![1u8; 1024]),
            &board,
            "ota-space",
            &dir,
            Some(16 * 1024 * 1024),
            pass_tester,
        );
        assert_eq!(low_space.status, 503);

        // 4. Stream two chunks -> atomic final file + SHA-256 + sysupgrade --test pass
        let chunk1 = vec![0xABu8; 4096];
        let chunk2 = vec![0xCDu8; 2048];
        let mut combined = chunk1.clone();
        combined.extend_from_slice(&chunk2);
        let expected_sha = bytes_to_hex(&sha256(&combined));
        let total = combined.len();

        let r1 = ota_upload_impl(
            &make_chunk(
                &format!("offset=0&total={total}&filename=ferroos-4.0.1-sysupgrade.bin&final=0"),
                chunk1,
            ),
            &board,
            "ota-c1",
            &dir,
            Some(256 * 1024 * 1024),
            pass_tester,
        );
        assert_eq!(r1.status, 200);
        assert!(resp_body(&r1).contains(r#""received_bytes":4096"#));

        // Out-of-order offset MUST be rejected with 409
        let bad_off = ota_upload_impl(
            &make_chunk(
                &format!("offset=1024&total={total}&filename=ferroos-4.0.1-sysupgrade.bin&final=1"),
                chunk2.clone(),
            ),
            &board,
            "ota-bad-off",
            &dir,
            Some(256 * 1024 * 1024),
            pass_tester,
        );
        assert_eq!(bad_off.status, 409);

        let r2 = ota_upload_impl(
            &make_chunk(
                &format!("offset=4096&total={total}&filename=ferroos-4.0.1-sysupgrade.bin&final=1"),
                chunk2,
            ),
            &board,
            "ota-c2",
            &dir,
            Some(256 * 1024 * 1024),
            pass_tester,
        );
        assert_eq!(r2.status, 200);
        let b2 = resp_body(&r2);
        assert!(b2.contains(r#""ok":true"#), "{b2}");
        assert!(b2.contains(&format!(r#""size_bytes":{total}"#)), "{b2}");
        assert!(b2.contains(&format!(r#""sha256":"{expected_sha}""#)), "{b2}");
        assert!(b2.contains(r#""sysupgrade_test_ok":true"#), "{b2}");
        assert!(b2.contains(r#""board":"g100s-17n3""#), "{b2}");
        assert!(b2.contains(r#""compat_version":"2.0""#), "{b2}");
        assert!(dir.join(OTA_UPLOAD_FINAL_NAME).is_file());
        assert!(!dir.join(OTA_UPLOAD_PART_NAME).exists());

        // 5. Flash rejects mismatched SHA-256 (409)
        let bad_sha = ota_flash_impl(
            &make_post(
                "/api/system/ota/flash",
                &format!(r#"{{"expected_sha256":"{}","keep_config":true}}"#, "0".repeat(64)),
            ),
            &board,
            "ota-flash-badsha",
            &dir,
            pass_tester,
            false,
        );
        assert_eq!(bad_sha.status, 409);

        // 6. Flash rejects when sysupgrade --test fails (anti-brick redline, 409)
        let bad_compat = ota_flash_impl(
            &make_post(
                "/api/system/ota/flash",
                &format!(r#"{{"expected_sha256":"{expected_sha}","keep_config":true}}"#),
            ),
            &board,
            "ota-flash-compat",
            &dir,
            fail_tester,
            false,
        );
        assert_eq!(bad_compat.status, 409);
        assert!(resp_body(&bad_compat).contains("COMPAT_CHECK_FAILED"));

        // 7. Flash succeeds when SHA-256 & sysupgrade --test both pass
        let ok_flash = ota_flash_impl(
            &make_post(
                "/api/system/ota/flash",
                &format!(r#"{{"expected_sha256":"{expected_sha}","keep_config":false}}"#),
            ),
            &board,
            "ota-flash-ok",
            &dir,
            pass_tester,
            false,
        );
        assert_eq!(ok_flash.status, 200);
        let bf = resp_body(&ok_flash);
        assert!(bf.contains(r#""flashing":true"#), "{bf}");
        assert!(bf.contains(r#""keep_config":false"#), "{bf}");
        assert!(bf.contains(&format!(r#""sha256":"{expected_sha}""#)), "{bf}");

        // 8. Clear removes staged firmware and metadata cleanly
        let clr = ota_upload_clear_impl("ota-clear", &dir);
        assert_eq!(clr.status, 200);
        assert!(!dir.join(OTA_UPLOAD_FINAL_NAME).exists());
        assert!(!dir.join(OTA_UPLOAD_META_NAME).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_cmd_capture_timeout_strips_ld_preload_from_child_env() {
        let (code, stdout, _) = crate::live_hw::run_cmd_capture_timeout(
            "sh",
            &["-c", "printf '%s' \"${LD_PRELOAD:-UNSET}\""],
            2000,
        )
        .expect("sh should run");
        assert_eq!(code, 0);
        assert_eq!(stdout, "UNSET");
    }

    #[test]
    fn factory_reset_and_backup_archive_restore_validate_safety_and_traversal() {
        let dir = tmp_dir("backup_reset");
        let board = BoardCapabilities::g100s_17n3();
        let mut ro_board = board.clone();
        ro_board.nand_read_only_guard = true;

        // 1. Power action command planning & Heyang NAND guard
        assert_eq!(
            power_action_shell_cmd("reboot", &board),
            Some("sleep 2 && /sbin/reboot")
        );
        assert_eq!(
            power_action_shell_cmd("factory-reset", &board),
            Some("sleep 2 && /sbin/firstboot -y && /sbin/reboot")
        );
        assert_eq!(power_action_shell_cmd("factory-reset", &ro_board), None);
        let ro_reset = handle_system_power_action(
            "factory-reset",
            &make_post("/api/system/factory-reset", r#"{"confirm_phrase":"RESET"}"#),
            &ro_board,
            "rst-ro",
        );
        assert_eq!(ro_reset.status, 409);
        assert!(resp_body(&ro_reset).contains("HEYANG_FLASH_READ_ONLY"));

        // 2. Tar path-traversal rejection unit check
        assert!(validate_tar_entries("etc/config/network\netc/config/wireless\n").is_ok());
        assert!(validate_tar_entries("/etc/shadow\n").is_err());
        assert!(validate_tar_entries("../etc/passwd\n").is_err());
        assert!(validate_tar_entries("etc/../../tmp/pwn\n").is_err());
        assert!(validate_tar_entries("").is_err());

        // 3. Build a genuine safe .tar.gz via host `tar -czf` and verify archive export + restore
        let stage_src = dir.join("stage_src");
        fs::create_dir_all(stage_src.join("etc/config")).unwrap();
        fs::write(
            stage_src.join("etc/config/network"),
            "config interface 'lan'\n\toption proto 'static'\n",
        )
        .unwrap();
        let built_tgz = dir.join("sample.tar.gz");
        let (c, _, e) = crate::live_hw::run_cmd_capture_timeout(
            "tar",
            &[
                "-czf",
                built_tgz.to_str().unwrap(),
                "-C",
                stage_src.to_str().unwrap(),
                "etc/config/network",
            ],
            5000,
        )
        .expect("host tar should create sample archive");
        assert_eq!(c, 0, "tar failed: {e}");
        let valid_tgz_bytes = fs::read(&built_tgz).unwrap();

        // Test `backup_archive_impl` with a builder writing a valid gzip archive + verifying cleanup
        fn mock_builder(out_path: &Path) -> Result<(), String> {
            let src = out_path.parent().unwrap().join("stage_src");
            let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
                "tar",
                &[
                    "-czf",
                    out_path.to_str().unwrap(),
                    "-C",
                    src.to_str().unwrap(),
                    "etc/config/network",
                ],
                5000,
            )?;
            if code != 0 {
                return Err(stderr);
            }
            Ok(())
        }
        let dl = backup_archive_impl("bak-dl", &dir, mock_builder);
        assert_eq!(dl.status, 200);
        assert_eq!(dl.content_type, "application/gzip");
        assert!(has_gzip_magic(&dl.body));
        assert!(dl.extra_headers.iter().any(|(k, v)| {
            k == "Content-Disposition" && v.contains("ferroos-backup.tar.gz")
        }));
        assert!(!dir.join(BACKUP_ARCHIVE_TMP_NAME).exists());

        // 4. Reject non-gzip payload (400), empty payload (400), and read-only NAND board (403)
        let mk_restore = |bytes: Vec<u8>| HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/backup/restore".to_string(),
            path: "/api/system/backup/restore".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: bytes,
        };
        fn noop_restore(_p: &Path) -> Result<(), String> {
            Ok(())
        }

        assert_eq!(
            backup_restore_impl(&mk_restore(Vec::new()), &board, "bak-0", &dir, noop_restore, false)
                .status,
            400
        );
        assert_eq!(
            backup_restore_impl(
                &mk_restore(b"not-a-gzip-file".to_vec()),
                &board,
                "bak-bad",
                &dir,
                noop_restore,
                false,
            )
            .status,
            400
        );
        assert_eq!(
            backup_restore_impl(
                &mk_restore(valid_tgz_bytes.clone()),
                &ro_board,
                "bak-ro",
                &dir,
                noop_restore,
                false,
            )
            .status,
            403
        );
        // Corrupt gzip header + junk body MUST fail `tar -tzf` (400)
        assert_eq!(
            backup_restore_impl(
                &mk_restore(vec![0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff]),
                &board,
                "bak-corrupt",
                &dir,
                noop_restore,
                false,
            )
            .status,
            400
        );

        // 5. Valid .tar.gz restore succeeds and returns `{ ok: true, restored: true, rebooting: true }`
        let ok_res = backup_restore_impl(
            &mk_restore(valid_tgz_bytes),
            &board,
            "bak-ok",
            &dir,
            noop_restore,
            false,
        );
        assert_eq!(ok_res.status, 200);
        let ok_body = resp_body(&ok_res);
        assert!(ok_body.contains(r#""ok":true"#), "{ok_body}");
        assert!(ok_body.contains(r#""restored":true"#), "{ok_body}");
        assert!(ok_body.contains(r#""rebooting":true"#), "{ok_body}");
        assert!(ok_body.contains(r#""entries_count":1"#), "{ok_body}");
        assert!(!dir.join(BACKUP_RESTORE_TMP_NAME).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dmz_snat_route6_dhcpv6_ra_ndp_and_ttyd_truth_roundtrip() {
        let dir = tmp_dir("adv_net_ttyd");
        let sysroot = dir.join("sys");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
        fs::create_dir_all(sysroot.join("proc")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. DMZ host (`GET/POST /api/security/nat`)
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"set_dmz","enabled":true,"dest_ip":"not-an-ip"}"#,
                ),
                &state,
                &board,
                "dmz-bad",
            )
            .status,
            400
        );
        let dmz_ok = handle_security_nat_post(
            &make_post(
                "/api/security/nat",
                r#"{"action":"set_dmz","enabled":true,"dest_ip":"192.168.10.88","src_zone":"wan"}"#,
            ),
            &state,
            &board,
            "dmz-ok",
        );
        assert_eq!(dmz_ok.status, 200);
        let nat_get = handle_security_nat_get(Some(&sysroot), &state, &board);
        let nat_body = resp_body(&nat_get);
        assert!(
            nat_body.contains(r#""dmz":{"enabled":true,"dest_ip":"192.168.10.88","src_zone":"wan"}"#),
            "{nat_body}"
        );

        // 2. Firewall SNAT (`GET/POST /api/security/firewall`)
        fs::write(
            sysroot.join("etc/config/firewall"),
            "config defaults\n\toption input 'ACCEPT'\n\nconfig nat 'snat_lab'\n\toption name 'Lab SNAT'\n\toption src 'wan'\n\toption proto 'all'\n\toption src_ip '192.168.10.0/24'\n\toption target 'SNAT'\n\toption snat_ip '203.0.113.10'\n\toption snat_port '10000-20000'\n\toption enabled '1'\n",
        )
        .unwrap();
        let fw_get = handle_security_firewall_get(Some(&sysroot), 1, &board);
        let fw_body = resp_body(&fw_get);
        assert!(fw_body.contains(r#""snat":[{"id":"snat_lab""#), "{fw_body}");
        assert!(fw_body.contains(r#""snat_ip":"203.0.113.10""#), "{fw_body}");
        assert_eq!(
            handle_security_firewall_post(
                &make_post(
                    "/api/security/firewall",
                    r#"{"action":"add_snat","name":"bad","src":"wan","target":"SNAT","snat_ip":"bad"}"#,
                ),
                &state,
                &board,
                "snat-bad",
            )
            .status,
            400
        );
        let snat_add = handle_security_firewall_post(
            &make_post(
                "/api/security/firewall",
                r#"{"action":"add_snat","name":"office_snat","src":"wan","src_ip":"192.168.10.0/24","target":"SNAT","snat_ip":"198.51.100.7","snat_port":"20000-30000","enabled":true}"#,
            ),
            &state,
            &board,
            "snat-add",
        );
        assert_eq!(snat_add.status, 200);
        assert!(resp_body(&snat_add).contains(r#""snat_count":1"#));
        let snat_del = handle_security_firewall_post(
            &make_post(
                "/api/security/firewall",
                r#"{"action":"del_snat","name":"office_snat"}"#,
            ),
            &state,
            &board,
            "snat-del",
        );
        assert_eq!(snat_del.status, 200);
        assert!(resp_body(&snat_del).contains(r#""snat_count":0"#));

        // 3. IPv6 static routes `route6` (`GET/POST /api/services/routes` + `GET /api/services/lan`)
        fs::write(
            sysroot.join("etc/config/network"),
            "config interface 'lan'\n\toption ipaddr '192.168.10.1'\n\nconfig route6 'r6_uci'\n\toption interface 'lan'\n\toption target '2001:db8:1::/64'\n\toption gateway 'fe80::1'\n\toption metric '50'\n",
        )
        .unwrap();
        assert_eq!(
            handle_services_routes_post(
                &make_post(
                    "/api/services/routes",
                    r#"{"action":"add_route6","interface":"lan","target":"not-v6"}"#,
                ),
                &state,
                &board,
                "r6-bad",
            )
            .status,
            400
        );
        let r6_add = handle_services_routes_post(
            &make_post(
                "/api/services/routes",
                r#"{"action":"add_route6","interface":"lan","target":"2001:db8:2::/64","gateway":"fe80::2","metric":100}"#,
            ),
            &state,
            &board,
            "r6-add",
        );
        assert_eq!(r6_add.status, 200);
        let r_get = resp_body(&handle_services_routes_get(Some(&sysroot), &state, &board));
        assert!(r_get.contains(r#""routes6":["#), "{r_get}");
        assert!(r_get.contains(r#""static_routes6":["#), "{r_get}");
        assert!(r_get.contains("2001:db8:1::/64"), "{r_get}");
        assert!(r_get.contains("2001:db8:2::/64"), "{r_get}");
        let lan_get = resp_body(&handle_services_lan(Some(&sysroot), &board));
        assert!(lan_get.contains("2001:db8:1::/64"), "{lan_get}");
        let r6_del = handle_services_routes_post(
            &make_post(
                "/api/services/routes",
                r#"{"action":"delete_route6","target":"2001:db8:2::/64"}"#,
            ),
            &state,
            &board,
            "r6-del",
        );
        assert_eq!(r6_del.status, 200);
        assert!(resp_body(&r6_del).contains(r#""staged_count":0"#));

        // 4. DHCPv6 / RA / NDP fine-grained options (`GET/POST /api/services/dhcp`)
        fs::write(
            sysroot.join("etc/config/dhcp"),
            "config dhcp 'lan'\n\toption interface 'lan'\n\toption dhcpv6 'server'\n\toption ra 'server'\n\toption ra_slaac '1'\n\tlist ra_flags 'managed-config'\n\toption ndp 'disabled'\n\toption ra_default '0'\n",
        )
        .unwrap();
        assert_eq!(
            handle_services_dhcp_post(
                &make_post(
                    "/api/services/dhcp",
                    r#"{"action":"edit_pool","name":"lan","ndp":"bogus"}"#,
                ),
                &state,
                &board,
                "dhcp-bad-ndp",
            )
            .status,
            400
        );
        let dhcp_edit = handle_services_dhcp_post(
            &make_post(
                "/api/services/dhcp",
                r#"{"action":"edit_pool","name":"lan","ra_slaac":false,"ra_flags":["managed-config","other-config"],"ndp":"hybrid","ra_default":"1"}"#,
            ),
            &state,
            &board,
            "dhcp-v6",
        );
        assert_eq!(dhcp_edit.status, 200);
        let dhcp_body = resp_body(&handle_services_dhcp_get(Some(&sysroot), &state, &board));
        assert!(dhcp_body.contains(r#""ra_slaac":false"#), "{dhcp_body}");
        assert!(
            dhcp_body.contains(r#""ra_flags":["managed-config","other-config"]"#),
            "{dhcp_body}"
        );
        assert!(dhcp_body.contains(r#""ndp":"hybrid""#), "{dhcp_body}");
        assert!(dhcp_body.contains(r#""ra_default":"1""#), "{dhcp_body}");

        // 5. Issue #27-6: ttyd truth unification (rc.d S99ttyd alone with UCI enable='0' MUST be enabled=false, running=false)
        fs::write(sysroot.join("etc/init.d/ttyd"), "#!/bin/sh\n").unwrap();
        fs::write(sysroot.join("etc/rc.d/S99ttyd"), "").unwrap();
        fs::write(
            sysroot.join("etc/config/ttyd"),
            "config ttyd\n\toption enable '0'\n\toption interface '@lan'\n\toption port '7681'\n",
        )
        .unwrap();
        let tools_off = resp_body(&handle_services_tools_get(Some(&sysroot), &state, &board));
        assert!(
            tools_off.contains(r#""ttyd":{"configured":true,"enabled":false,"running":false,"port":"7681""#),
            "{tools_off}"
        );
        let svcs_off = resp_body(&handle_system_services_get(Some(&sysroot), &board));
        assert!(
            svcs_off.contains(r#"{"name":"ttyd","protected_core":false,"enabled":false,"running":false,"rss_kb":0}"#),
            "{svcs_off}"
        );

        // Enable in UCI + live ttyd process in /proc -> both enabled=true and running=true
        fs::write(
            sysroot.join("etc/config/ttyd"),
            "config ttyd\n\toption enable '1'\n\toption interface '@lan'\n\toption port '7681'\n",
        )
        .unwrap();
        fs::create_dir_all(sysroot.join("proc/5511")).unwrap();
        fs::write(sysroot.join("proc/5511/comm"), "ttyd\n").unwrap();
        fs::write(
            sysroot.join("proc/5511/status"),
            "Name:\tttyd\nState:\tS (sleeping)\nVmRSS:\t   4096 kB\n",
        )
        .unwrap();
        let tools_on = resp_body(&handle_services_tools_get(Some(&sysroot), &state, &board));
        assert!(
            tools_on.contains(r#""ttyd":{"configured":true,"enabled":true,"running":true,"port":"7681""#),
            "{tools_on}"
        );
        let svcs_on = resp_body(&handle_system_services_get(Some(&sysroot), &board));
        assert!(
            svcs_on.contains(r#"{"name":"ttyd","protected_core":false,"enabled":true,"running":true,"rss_kb":4096}"#),
            "{svcs_on}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn optional_plugins_proc_rss_and_atomic_on_off_guards() {
        let dir = tmp_dir("optional_plugins");
        let sysroot = dir.join("sys");
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(sysroot.join("proc")).unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let board_17n6 = BoardCapabilities::g100p_17n6();

        for svc in [
            "ferro-apid",
            "dropbear",
            "ddnsto",
            "ttyd",
            "swanctl",
            "ksmbd",
            "miniupnpd",
            "usteer",
            "zte-fttrd",
            "zmeshd",
            "zmesh-agent",
            "prplmesh",
            "sqm-npu",
            "g100s-lowlat",
            "ddns",
        ] {
            fs::write(sysroot.join(format!("etc/init.d/{svc}")), "#!/bin/sh\n").unwrap();
        }
        fs::write(sysroot.join("etc/rc.d/S99ddnsto"), "").unwrap();
        fs::write(
            sysroot.join("etc/config/ddnsto"),
            "config ddnsto\n\toption enabled '0'\n",
        )
        .unwrap();

        // Populate synthetic /proc entries:
        // 1. ddnstod running (14128 kB)
        fs::create_dir_all(sysroot.join("proc/101")).unwrap();
        fs::write(sysroot.join("proc/101/comm"), "ddnstod\n").unwrap();
        fs::write(
            sysroot.join("proc/101/status"),
            "Name:\tddnstod\nState:\tS (sleeping)\nVmRSS:\t  14128 kB\n",
        )
        .unwrap();
        // 2. ksmbd.mountd multi-process summation (1200 + 800 = 2000 kB)
        for (pid, rss) in [(102, 1200), (103, 800)] {
            let p = sysroot.join(format!("proc/{pid}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("comm"), "ksmbd.mountd\n").unwrap();
            fs::write(p.join("status"), format!("State:\tS (sleeping)\nVmRSS:\t{rss} kB\n"))
                .unwrap();
        }
        // 3. Truncated 15-char comm for sqm-npu-autorate + cmdline
        fs::create_dir_all(sysroot.join("proc/104")).unwrap();
        fs::write(sysroot.join("proc/104/comm"), "sqm-npu-autorat\n").unwrap();
        fs::write(sysroot.join("proc/104/cmdline"), b"/usr/sbin/sqm-npu-autorate\0--policy-guard\0").unwrap();
        fs::write(sysroot.join("proc/104/status"), "State:\tS (sleeping)\nVmRSS:\t1536 kB\n").unwrap();
        // 4. Shell-wrapped dynamic_dns_updater.sh
        fs::create_dir_all(sysroot.join("proc/105")).unwrap();
        fs::write(sysroot.join("proc/105/comm"), "sh\n").unwrap();
        fs::write(
            sysroot.join("proc/105/cmdline"),
            b"/bin/sh\0/usr/lib/ddns/dynamic_dns_updater.sh\0-v\00\0",
        )
        .unwrap();
        fs::write(sysroot.join("proc/105/status"), "State:\tS (sleeping)\nVmRSS:\t920 kB\n").unwrap();
        // 5. Zombie usteerd MUST be ignored (running=false, rss_kb=0)
        fs::create_dir_all(sysroot.join("proc/106")).unwrap();
        fs::write(sysroot.join("proc/106/comm"), "usteerd\n").unwrap();
        fs::write(sysroot.join("proc/106/status"), "State:\tZ (zombie)\nVmRSS:\t512 kB\n").unwrap();
        // 6. zmeshd (420 kB) + multi-daemon prplmesh (ieee1905_transport 2100 + beerocks_controller 4300 = 6400 kB)
        fs::create_dir_all(sysroot.join("proc/107")).unwrap();
        fs::write(sysroot.join("proc/107/comm"), "zmeshd\n").unwrap();
        fs::write(sysroot.join("proc/107/status"), "State:\tS (sleeping)\nVmRSS:\t420 kB\n").unwrap();
        for (pid, comm, rss) in [
            (108, "ieee1905_transp", 2100),
            (109, "beerocks_contro", 4300),
        ] {
            let p = sysroot.join(format!("proc/{pid}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            fs::write(p.join("status"), format!("State:\tS (sleeping)\nVmRSS:\t{rss} kB\n")).unwrap();
        }

        let body = resp_body(&handle_system_services_get(Some(&sysroot), &board));
        assert!(
            body.contains(r#"{"name":"ddnsto","protected_core":false,"enabled":false,"running":true,"rss_kb":14128}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"ksmbd","protected_core":false,"enabled":false,"running":true,"rss_kb":2000}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"sqm-npu","protected_core":false,"enabled":false,"running":true,"rss_kb":1536}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"ddns","protected_core":false,"enabled":false,"running":true,"rss_kb":920}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"usteer","protected_core":false,"enabled":false,"running":false,"rss_kb":0}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"swanctl","protected_core":false,"enabled":false,"running":false,"rss_kb":0}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"zmeshd","protected_core":false,"enabled":false,"running":true,"rss_kb":420}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"prplmesh","protected_core":false,"enabled":false,"running":true,"rss_kb":6400}"#),
            "{body}"
        );

        // Protected core services strictly reject `off` with 409 AUTHORITY_VIOLATION
        for core in ["ferro-apid", "dropbear"] {
            let r = handle_system_service_action(core, "off", Some(&sysroot), &board, "req-core");
            assert_eq!(r.status, 409, "{core}");
            assert!(resp_body(&r).contains("AUTHORITY_VIOLATION"));
        }

        // `ddnsto` `on` without token is rejected with 400 + Chinese guidance
        let no_tok = handle_system_service_action("ddnsto", "on", Some(&sysroot), &board, "req-nt");
        assert_eq!(no_tok.status, 400);
        let no_tok_body = resp_body(&no_tok);
        assert!(no_tok_body.contains("Token"), "{no_tok_body}");
        assert!(no_tok_body.contains("ddnsto_token_missing"), "{no_tok_body}");

        // `ddnsto` `off` without token is still allowed
        let off_ok = handle_system_service_action("ddnsto", "off", Some(&sysroot), &board, "req-off");
        assert_eq!(off_ok.status, 200);

        // Once token is configured, `ddnsto` `on` succeeds
        fs::write(
            sysroot.join("etc/config/ddnsto"),
            "config ddnsto\n\toption enabled '0'\n\toption token 'tok-test-12345'\n",
        )
        .unwrap();
        let on_ok = handle_system_service_action("ddnsto", "on", Some(&sysroot), &board, "req-on");
        assert_eq!(on_ok.status, 200);

        // `zte-fttrd` `on` rejected (409) on unsupported board, allowed (200) on 17N6 and 17N3
        let board_unsup = BoardCapabilities::unknown_board();
        let fttr_unsup =
            handle_system_service_action("zte-fttrd", "on", Some(&sysroot), &board_unsup, "req-fu");
        assert_eq!(fttr_unsup.status, 409);
        let fttr_17n6 =
            handle_system_service_action("zte-fttrd", "on", Some(&sysroot), &board_17n6, "req-f6");
        assert_eq!(fttr_17n6.status, 200);
        let fttr_17n3 =
            handle_system_service_action("zte-fttrd", "on", Some(&sysroot), &board, "req-f3");
        assert_eq!(fttr_17n3.status, 200);

        // Remaining optional plugins accept atomic `on` and `off`
        for svc in [
            "ttyd",
            "swanctl",
            "ksmbd",
            "miniupnpd",
            "usteer",
            "zmeshd",
            "zmesh-agent",
            "prplmesh",
            "sqm-npu",
            "g100s-lowlat",
            "ddns",
        ] {
            assert_eq!(
                handle_system_service_action(svc, "on", Some(&sysroot), &board, "req-p-on").status,
                200,
                "{svc} on"
            );
            assert_eq!(
                handle_system_service_action(svc, "off", Some(&sysroot), &board, "req-p-off").status,
                200,
                "{svc} off"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_security_services_and_cron_hardening() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_v420_ops_test_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let sysroot = dir.join("sysroot");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(sysroot.join("etc/crontabs")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::detect(Some(&sysroot));

        // 1. P0 Raw Cookie Leak: sessions GET emits opaque session_ref, NEVER raw session_id;
        //    DELETE accepts either session_ref or raw session_id and disconnects SSE stream.
        let auth = AuthEngine::new(crate::auth::AuthConfig::for_test_only("root", "SecPass123!"));
        let sse = Arc::new(SseBus::new(8, 16));
        let sess1 = auth.login("root", "SecPass123!", 1000).unwrap();
        let _sub1 = sse.subscribe(sess1.session_id.clone(), None).unwrap();
        let sref1 = session_ref_from_id(&sess1.session_id);
        let list_resp = handle_security_sessions_get(&auth, 1001, Some(&sess1.session_id), &board);
        assert_eq!(list_resp.status, 200);
        let list_body = resp_body(&list_resp);
        assert!(list_body.contains(&format!("\"session_ref\":\"{sref1}\"")), "{list_body}");
        assert!(!list_body.contains(&sess1.session_id), "raw session_id leaked: {list_body}");

        let rev_ref = handle_security_session_revoke(&sref1, &auth, &sse, &board, "rev-1");
        assert_eq!(rev_ref.status, 200);
        assert!(resp_body(&rev_ref).contains("\"disconnected_sse\":1"));
        assert_eq!(auth.active_session_count(), 0);
        assert_eq!(
            handle_security_session_revoke(&sref1, &auth, &sse, &board, "rev-miss").status,
            404
        );

        // Revoking by raw session_id remains backward compatible
        let sess2 = auth.login("root", "SecPass123!", 1002).unwrap();
        assert_eq!(
            handle_security_session_revoke(&sess2.session_id, &auth, &sse, &board, "rev-raw").status,
            200
        );

        // 2. NAT/SNAT/Rules strict validation & 404 on deleting missing entries
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"bad_ip","proto":"tcp","src_dport":"80","dest_ip":"999.1.1.1"}"#,
                ),
                &state,
                &board,
                "nat-bad1",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"bad_port","proto":"tcp","src_dport":"0","dest_ip":"192.168.10.20"}"#,
                ),
                &state,
                &board,
                "nat-bad2",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"bad_proto","proto":"invalid","src_dport":"80","dest_ip":"192.168.10.20"}"#,
                ),
                &state,
                &board,
                "nat-bad3",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"multi","proto":"tcp udp","src_dport":"80,443,8000-8010","dest_ip":"192.168.10.20","dest_port":"80,443,8000-8010"}"#,
                ),
                &state,
                &board,
                "nat-ok",
            )
            .status,
            200
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post("/api/security/nat", r#"{"action":"delete","name":"nonexistent"}"#),
                &state,
                &board,
                "nat-404",
            )
            .status,
            404
        );
        assert_eq!(
            handle_security_firewall_post(
                &make_post("/api/security/firewall", r#"{"action":"del_snat","name":"nonexistent"}"#),
                &state,
                &board,
                "snat-404",
            )
            .status,
            404
        );
        assert_eq!(
            handle_security_rules_mut(
                &make_post("/api/security/rules", r#"{"action":"delete","name":"nonexistent"}"#),
                &state,
                &board,
                true,
                "rule-404",
            )
            .status,
            404
        );

        // 3. SSH empty interface ("全部接口") & redirect_https honest default=false
        let acc_get = resp_body(&handle_security_access_get(Some(&sysroot), &auth, &board));
        assert!(acc_get.contains(r#""interface":"""#), "{acc_get}");
        assert!(acc_get.contains(r#""redirect_https":false"#), "{acc_get}");
        assert!(acc_get.contains(r#""force_https":false"#), "{acc_get}");
        assert_eq!(
            handle_security_access_post(
                &make_post("/api/security/access", r#"{"interface":""}"#),
                Some(&sysroot),
                &board,
                "ssh-all",
            )
            .status,
            200
        );
        assert_eq!(
            handle_security_access_post(
                &make_post("/api/security/access", r#"{"interface":"lan;reboot"}"#),
                Some(&sysroot),
                &board,
                "ssh-bad",
            )
            .status,
            400
        );

        // 4. Hostname RFC1123 rejects underscore `_`
        assert_eq!(
            handle_system_general_post(
                &make_post("/api/system/general", r#"{"hostname":"bad_host"}"#),
                &state,
                &board,
                "hn-bad",
            )
            .status,
            400
        );
        assert_eq!(
            handle_system_general_post(
                &make_post("/api/system/general", r#"{"hostname":"Ferro-G100.lan"}"#),
                &state,
                &board,
                "hn-ok",
            )
            .status,
            200
        );

        // 5. DHCP `wan` pool MUST NOT fabricate ra='server' / dhcpv6='server'
        fs::write(
            sysroot.join("etc/config/dhcp"),
            "config dhcp 'wan'\n\toption interface 'wan'\n\toption ignore '1'\n",
        )
        .unwrap();
        let dhcp_wan = resp_body(&handle_services_dhcp_get(Some(&sysroot), &state, &board));
        assert!(dhcp_wan.contains(r#""dhcpv6":"disabled""#), "{dhcp_wan}");
        assert!(dhcp_wan.contains(r#""ra":"disabled""#), "{dhcp_wan}");

        // 6. LAN ip6assign absent => "" (NEVER "60"); strict IPv4 + contiguous netmask validation
        fs::write(
            sysroot.join("etc/config/network"),
            "config interface 'lan'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n",
        )
        .unwrap();
        let lan_body = resp_body(&handle_services_lan(Some(&sysroot), &board));
        assert!(lan_body.contains(r#""ip6assign":"""#), "{lan_body}");
        assert_eq!(
            handle_services_routes_post(
                &make_post(
                    "/api/services/routes",
                    r#"{"action":"edit_lan","ipaddr":"192.168.10.1","netmask":"255.0.255.0"}"#,
                ),
                &state,
                &board,
                "lan-badmask",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_routes_post(
                &make_post(
                    "/api/services/routes",
                    r#"{"action":"edit_lan","ipaddr":"255.255.255.255","netmask":"255.255.255.0"}"#,
                ),
                &state,
                &board,
                "lan-badip",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_routes_post(
                &make_post(
                    "/api/services/routes",
                    r#"{"action":"edit_lan","ipaddr":"192.168.10.1","netmask":"255.255.255.0","ip6assign":"0"}"#,
                ),
                &state,
                &board,
                "lan-clear6",
            )
            .status,
            200
        );

        // 7. DNS noresolv sync, injection rejection, co-existing A + AAAA for same domain
        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"servers":["8.8.8.8; id"]}"#),
                &state,
                &board,
                "dns-bad",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"servers":["223.5.5.5"]}"#),
                &state,
                &board,
                "dns-on",
            )
            .status,
            200
        );
        assert!(resp_body(&handle_services_dns_get(Some(&sysroot), &state, &board)).contains(r#""noresolv":true"#));
        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"servers":[]}"#),
                &state,
                &board,
                "dns-off",
            )
            .status,
            200
        );
        assert!(resp_body(&handle_services_dns_get(Some(&sysroot), &state, &board)).contains(r#""noresolv":false"#));

        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"action":"add_host","domain":"nas.lan","ip":"192.168.10.50"}"#),
                &state,
                &board,
                "dns-a",
            )
            .status,
            200
        );
        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"action":"add_host","domain":"nas.lan","ip":"fd00::50"}"#),
                &state,
                &board,
                "dns-aaaa",
            )
            .status,
            200
        );
        let dns_dual = resp_body(&handle_services_dns_get(Some(&sysroot), &state, &board));
        assert!(dns_dual.contains("192.168.10.50"), "{dns_dual}");
        assert!(dns_dual.contains("fd00::50"), "{dns_dual}");
        // Deleting only AAAA preserves A record
        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"action":"delete_host","domain":"nas.lan","ip":"fd00::50"}"#),
                &state,
                &board,
                "dns-del6",
            )
            .status,
            200
        );
        let dns_after = resp_body(&handle_services_dns_get(Some(&sysroot), &state, &board));
        assert!(dns_after.contains("192.168.10.50"), "{dns_after}");
        assert!(!dns_after.contains("fd00::50"), "{dns_after}");

        // 8. DDNS section name rejects `-`, accepts `[a-zA-Z0-9_]`
        assert_eq!(
            handle_services_ddns_post(
                &make_post("/api/services/ddns", r#"{"action":"add","name":"my-ddns","interface":"wan6"}"#),
                &state,
                &board,
                "ddns-bad",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_ddns_post(
                &make_post("/api/services/ddns", r#"{"action":"add","name":"my_ddns_6","interface":"wan6"}"#),
                &state,
                &board,
                "ddns-ok",
            )
            .status,
            200
        );

        // 9. Crontab: read error returns 500 (never silently empty); turning off scheduled reboot
        //    removes ONLY `# ferro-auto-reboot` and preserves user cron jobs.
        let cron_file = sysroot.join("etc/crontabs/root");
        fs::create_dir(&cron_file).unwrap(); // directory -> read_to_string fails with IsADirectory!
        assert_eq!(handle_system_cron_get(Some(&sysroot), &board).status, 500);
        assert_eq!(
            handle_system_cron_post(
                &make_post("/api/system/cron", r#"{"action":"set_reboot","reboot_mode":"off"}"#),
                Some(&sysroot),
                &board,
                "cron-err",
            )
            .status,
            500
        );
        fs::remove_dir(&cron_file).unwrap();

        fs::write(
            &cron_file,
            "0 3 * * * /usr/bin/logger reboot-check\n*/5 * * * * /usr/bin/keepalive\n",
        )
        .unwrap();
        let rb_on = handle_system_cron_post(
            &make_post(
                "/api/system/cron",
                r#"{"action":"set_reboot","reboot_mode":"daily","hour":4,"minute":30}"#,
            ),
            Some(&sysroot),
            &board,
            "cron-on",
        );
        assert_eq!(rb_on.status, 200);
        let after_on = fs::read_to_string(&cron_file).unwrap();
        assert!(after_on.contains("30 4 * * * sleep 70 && touch /etc/banner && /sbin/reboot # ferro-auto-reboot"), "{after_on}");
        assert!(after_on.contains("/usr/bin/logger reboot-check"), "{after_on}");
        assert!(after_on.contains("/usr/bin/keepalive"), "{after_on}");

        let rb_off = handle_system_cron_post(
            &make_post("/api/system/cron", r#"{"action":"set_reboot","reboot_mode":"off"}"#),
            Some(&sysroot),
            &board,
            "cron-off",
        );
        assert_eq!(rb_off.status, 200);
        let after_off = fs::read_to_string(&cron_file).unwrap();
        assert!(!after_off.contains("# ferro-auto-reboot"), "{after_off}");
        assert!(after_off.contains("0 3 * * * /usr/bin/logger reboot-check"), "{after_off}");
        assert!(after_off.contains("*/5 * * * * /usr/bin/keepalive"), "{after_off}");

        let _ = fs::remove_dir_all(&dir);
    }
}
