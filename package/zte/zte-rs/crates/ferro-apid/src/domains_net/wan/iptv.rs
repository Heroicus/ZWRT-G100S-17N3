// SPDX-License-Identifier: GPL-2.0-only
//! IPTV LAA MAC derivation, LAN port discovery, and GET/SET handlers.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse};
use crate::infra::json::extract_json_value_raw;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::devices::{device_section_ports, lock_net_write, read_brif_ports};
use super::super::shared::{
    build_read_receipt, build_write_receipt, extract_json_string_array, extract_json_u64_flex,
    is_live_openwrt_host, is_valid_netdev_name, is_valid_uci_value, load_tsv_map, parse_uci_file,
    read_sys_str, run_uci, run_uci_quiet, run_uci_set_kv, save_tsv_map, write_board_header,
    UciSection,
};

const SENDOPTS_TSV_SEP: char = '\x1f';

fn is_valid_auth_type(s: &str) -> bool {
    matches!(
        s,
        "none" | "ascii" | "hex" | "auth" | "pppoe" | "static_unauth"
    )
}

fn is_valid_auth_algo(s: &str) -> bool {
    matches!(
        s,
        "plain" | "md5_pass" | "md5_user_pass" | "tlv_plain" | "tlv_md5"
    )
}

fn is_valid_prio(s: &str) -> bool {
    s.is_empty() || matches!(s, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7")
}

fn is_valid_ipv4_netmask(s: &str) -> bool {
    let Ok(addr) = s.parse::<Ipv4Addr>() else {
        return false;
    };
    let m = u32::from(addr);
    let ones = m.leading_ones();
    if ones == 0 {
        return false;
    }
    let expected = u32::MAX.checked_shl(32 - ones).unwrap_or(0);
    m == expected
}

/// Mirror `zte-iptv::ctl::domain::normalize_hex_str` so `opt60_hex` validation matches verbatim.
fn normalize_hex_str(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    for prefix in [
        "0x3c:", "0X3c:", "0x3C:", "0X3C:", "0x3d:", "0X3d:", "0x3D:", "0X3D:",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    for prefix in ["3c:", "3C:", "3d:", "3D:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("60:") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("61:") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        s = rest;
    }

    let mut cleaned = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == ':' || ch == ' ' || ch == '-' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return None;
        }
        cleaned.push(ch.to_ascii_lowercase());
    }
    if cleaned.is_empty() || (cleaned.len() % 2) != 0 {
        return None;
    }
    Some(cleaned)
}

fn is_valid_opt60_hex_value(s: &str) -> bool {
    s.len() <= 540
        && !s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
        && normalize_hex_str(s).is_some()
}

fn parse_kv_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                return Some(v.trim_end_matches('\r').trim().to_string());
            }
        }
    }
    None
}

fn extract_json_str_or_u64(json: &str, key: &str) -> Option<String> {
    if let Some(s) = extract_json_string(json, key) {
        return Some(s);
    }
    extract_json_u64(json, key).map(|n| n.to_string())
}

fn read_str_field(
    persisted: &BTreeMap<String, String>,
    sec: Option<&UciSection>,
    key: &str,
    default: &str,
) -> String {
    match persisted.get(key) {
        Some(v) if v == "__CLEARED__" => default.to_string(),
        Some(v) if !v.is_empty() => v.clone(),
        Some(_) => default.to_string(),
        None => sec
            .and_then(|s| s.opt(key))
            .filter(|v| !v.is_empty())
            .unwrap_or(default)
            .to_string(),
    }
}

fn read_bool_field(
    persisted: &BTreeMap<String, String>,
    sec: Option<&UciSection>,
    key: &str,
) -> bool {
    persisted
        .get(key)
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| sec.map(|s| s.opt_bool(key, false)).unwrap_or(false))
}

fn read_sendopts_field(
    persisted: &BTreeMap<String, String>,
    sec: Option<&UciSection>,
) -> Vec<String> {
    match persisted.get("sendopts") {
        Some(v) if v == "__CLEARED__" => Vec::new(),
        Some(v) => v
            .split(SENDOPTS_TSV_SEP)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        None => {
            let mut list = Vec::new();
            if let Some(s) = sec {
                if let Some(ls) = s.lists.get("sendopts") {
                    for item in ls {
                        let t = item.trim();
                        if !t.is_empty() {
                            list.push(t.to_string());
                        }
                    }
                } else if let Some(val) = s.opt("sendopts") {
                    let t = val.trim();
                    if !t.is_empty() {
                        list.push(t.to_string());
                    }
                }
            }
            list
        }
    }
}

fn set_or_delete_uci_opt(pkg: &str, key: &str, val: Option<&str>) -> Result<(), String> {
    if let Some(raw) = val {
        let t = raw.trim();
        let spec = format!("{pkg}.main.{key}");
        if t.is_empty() {
            let _ = run_uci_quiet(&["delete", &spec]);
        } else {
            run_uci_set_kv(&spec, t)?;
        }
    }
    Ok(())
}

fn store_tsv_str(map: &mut BTreeMap<String, String>, key: &str, val: &str) {
    let t = val.trim();
    map.insert(
        key.to_string(),
        if t.is_empty() {
            "__CLEARED__".to_string()
        } else {
            t.to_string()
        },
    );
}

fn derive_iptv_laa_mac(sysroot: Option<&Path>, board: &BoardCapabilities, vlan_id: u64) -> String {
    let base_mac = read_sys_str(&resolve_in_sysroot(sysroot, "/sys/class/net/pon/address"))
        .or_else(|| read_sys_str(&resolve_in_sysroot(sysroot, "/sys/class/net/br-lan/address")))
        .and_then(|s| parse_mac_str(&s));
    let mut b = base_mac.unwrap_or_else(|| {
        let mut h: u64 = 0xcbf29ce484222325;
        for byte in board.board_id.as_bytes() {
            h ^= *byte as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        [
            0x02,
            ((h >> 8) & 0xff) as u8,
            ((h >> 16) & 0xff) as u8,
            ((h >> 24) & 0xff) as u8,
            ((h >> 32) & 0xff) as u8,
            ((h >> 40) & 0xff) as u8,
        ]
    });
    // Set locally administered unicast bits (bit 1 = 1, bit 0 = 0) and perturb tail so IPTV
    // never collides with WAN PPPoE MAC on the same PON port / BRAS.
    b[0] = (b[0] | 0x02) & 0xfe;
    b[4] ^= ((vlan_id >> 8) as u8).wrapping_add(0x19);
    b[5] ^= ((vlan_id & 0xff) as u8).wrapping_add(0x4d);
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

pub(super) fn resolve_non_pppoe_auth_type(existing_auth_type: Option<&str>) -> &'static str {
    match existing_auth_type
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("ascii") => "ascii",
        Some("hex") => "hex",
        Some("auth") => "auth",
        Some("static_unauth") => "static_unauth",
        _ => "none",
    }
}

pub(super) fn resolve_iptv_uci_mode(
    preset_opt: Option<&str>,
    existing_mode: Option<&str>,
) -> &'static str {
    let valid_mode = |m: &str| match m.trim() {
        "ipoe_bridge" => Some("ipoe_bridge"),
        "ipoe_route" => Some("ipoe_route"),
        "ipoe_wan_only" => Some("ipoe_wan_only"),
        _ => None,
    };
    if let Some(p) = preset_opt {
        if let Some(m) = valid_mode(p) {
            return m;
        }
    }
    if let Some(em) = existing_mode {
        if let Some(m) = valid_mode(em) {
            return m;
        }
    }
    "ipoe_wan_only"
}

pub(super) fn resolve_bridge_router_ipoe(
    preset_changed: bool,
    pppoe_en_opt: Option<bool>,
    effective_uci_mode: &str,
    existing_auth_type: Option<&str>,
    effective_pppoe: bool,
    existing_bridge_router_ipoe: Option<&str>,
) -> Option<&'static str> {
    let mode_left_bridge = preset_changed && effective_uci_mode != "ipoe_bridge";
    let was_pppoe = existing_auth_type.is_some_and(|a| a.trim().eq_ignore_ascii_case("pppoe"));
    let explicit_pppoe_off = pppoe_en_opt == Some(false) && was_pppoe;
    if effective_uci_mode == "ipoe_bridge" && effective_pppoe {
        Some("1")
    } else if mode_left_bridge || explicit_pppoe_off {
        Some("0")
    } else if existing_bridge_router_ipoe == Some("1") {
        None
    } else if effective_uci_mode != "ipoe_bridge" && (preset_changed || pppoe_en_opt.is_some()) {
        Some("0")
    } else {
        None
    }
}

pub(super) fn resolve_iptv_laa_mac(
    auto_laa_mac: bool,
    laa_mac_opt: Option<&str>,
    effective_pppoe: bool,
    existing_mac: Option<&str>,
    board: &BoardCapabilities,
    effective_vlan: u64,
) -> Result<Option<String>, &'static str> {
    if auto_laa_mac {
        Ok(Some(derive_iptv_laa_mac(None, board, effective_vlan)))
    } else if let Some(mac) = laa_mac_opt {
        let trimmed = mac.trim();
        if trimmed.is_empty() {
            if effective_pppoe {
                Ok(Some(derive_iptv_laa_mac(None, board, effective_vlan)))
            } else {
                Ok(Some(String::new()))
            }
        } else if let Some(bytes) = parse_mac_str(trimmed) {
            Ok(Some(format_mac_str(&bytes)))
        } else {
            Err("invalid laa_mac address")
        }
    } else if effective_pppoe
        && existing_mac
            .map(|v| v.trim().is_empty() || v == "__CLEARED__")
            .unwrap_or(true)
    {
        Ok(Some(derive_iptv_laa_mac(None, board, effective_vlan)))
    } else {
        Ok(None)
    }
}

pub(super) fn select_migrated_pppoe_pass<'a>(
    live_target_auth: &str,
    clear_pppoe_pass: bool,
    pppoe_pass_opt: Option<&'a str>,
    existing_pppoe_pass: Option<&'a str>,
    legacy_uci_pppoe_pass: Option<&'a str>,
    legacy_net_iptv_pass: Option<&'a str>,
) -> Option<&'a str> {
    if live_target_auth != "pppoe" || clear_pppoe_pass {
        return None;
    }
    if pppoe_pass_opt.is_some_and(|s| !s.is_empty()) {
        return None;
    }
    if existing_pppoe_pass.is_some_and(|s| !s.is_empty()) {
        return None;
    }
    legacy_uci_pppoe_pass
        .filter(|s| !s.is_empty())
        .or_else(|| legacy_net_iptv_pass.filter(|s| !s.is_empty()))
}

pub(super) fn rollback_iptv_cfg_checked(
    iptv_uci_path: &Path,
    orig_raw: Option<&str>,
    existed: bool,
    pkg: &str,
    tsv_path: &Path,
    run_revert: bool,
) {
    match orig_raw {
        Some(raw) => {
            let _ = crate::wan_mode::write_atomic_preserve_mode(iptv_uci_path, raw);
        }
        None if !existed => {
            let _ = fs::remove_file(iptv_uci_path);
        }
        None => {}
    }
    if run_revert {
        let _ = run_uci_quiet(&["revert", pkg]);
    }
    let _ = fs::remove_file(tsv_path);
}

#[cfg(test)]
pub(super) fn rollback_iptv_cfg(
    iptv_uci_path: &Path,
    orig_raw: Option<&str>,
    pkg: &str,
    tsv_path: &Path,
    run_revert: bool,
) {
    rollback_iptv_cfg_checked(iptv_uci_path, orig_raw, false, pkg, tsv_path, run_revert);
}

fn push_wired_lan_port(ports: &mut Vec<String>, raw: &str) {
    let base = raw.split(':').next().unwrap_or("").trim();
    let is_wired_lan = !base.is_empty()
        && base != "lo"
        && base != "pon"
        && !base.starts_with("pon.")
        && !base.starts_with("br-")
        && !base.starts_with("phy")
        && !base.starts_with("wl")
        && !base.starts_with("ra")
        && !base.starts_with("zte-mld")
        && !base.starts_with("fttr");
    if is_wired_lan && !ports.iter().any(|x| x == base) {
        ports.push(base.to_string());
    }
}

fn discover_iptv_lan_ports(
    sysroot: Option<&Path>,
    net_uci: &[UciSection],
    iptv_sec: Option<&UciSection>,
) -> Vec<String> {
    let mut ports = Vec::new();
    if let Some(br) = net_uci
        .iter()
        .find(|s| s.stype == "device" && s.opt("name") == Some("br-lan"))
    {
        for p in device_section_ports(br) {
            push_wired_lan_port(&mut ports, &p);
        }
    }
    if ports.is_empty() {
        for p in read_brif_ports(sysroot, "br-lan") {
            push_wired_lan_port(&mut ports, &p);
        }
    }
    if let Some(br_iptv) = net_uci
        .iter()
        .find(|s| s.stype == "device" && s.opt("name") == Some("br-iptv"))
    {
        for p in device_section_ports(br_iptv) {
            push_wired_lan_port(&mut ports, &p);
        }
    }
    for p in read_brif_ports(sysroot, "br-iptv") {
        push_wired_lan_port(&mut ports, &p);
    }
    if let Some(sec) = iptv_sec {
        for key in ["_pulled_ports", "lan_ports"] {
            if let Some(ls) = sec.lists.get(key) {
                for item in ls {
                    for tok in item.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        push_wired_lan_port(&mut ports, tok);
                    }
                }
            }
            if let Some(opt_p) = sec.opt(key) {
                for tok in opt_p.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                    push_wired_lan_port(&mut ports, tok);
                }
            }
        }
    }
    if ports.is_empty() {
        for p in ["lan1", "lan2", "lan3", "lan4"] {
            ports.push(p.to_string());
        }
    } else {
        ports.sort();
    }
    ports
}

pub fn handle_wan_iptv_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_iptv"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/iptv"));
    }
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let net_iptv = net_uci
        .iter()
        .find(|s| s.stype == "interface" && (s.name == "iptv_wan" || s.name == "iptv"));
    // Real UCI package names are `zte_msd` and `zte_omcproxy` (fallback to legacy hyphenated names if present)
    let mut msd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_msd"));
    if msd_uci.is_empty() {
        msd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-msd"));
    }
    let mut omc_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_omcproxy"));
    if omc_uci.is_empty() {
        omc_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-omcproxy"));
    }
    let persisted = load_tsv_map(&tx_state_dir.join("iptv_preset.tsv"));
    let sec = uci.iter().find(|s| s.name == "main").or_else(|| uci.first());

    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    let auth_type_uci = persisted
        .get("auth_type")
        .map(|s| s.to_ascii_lowercase())
        .or_else(|| {
            sec.and_then(|s| s.opt("auth_type"))
                .map(|s| s.to_ascii_lowercase())
        })
        .unwrap_or_default();
    let uci_mode = sec
        .and_then(|s| s.opt("mode").or_else(|| s.opt("preset")))
        .map(|v| v.to_string());
    let preset = persisted
        .get("preset")
        .cloned()
        .or(uci_mode)
        .or_else(|| (auth_type_uci == "pppoe").then(|| "pppoe_auth".to_string()))
        .unwrap_or_else(|| {
            if enabled {
                "ipoe_wan_only".to_string()
            } else {
                "ipoe_bridge".to_string()
            }
        });
    let vlan_id = persisted
        .get("vlan_id")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| sec.and_then(|s| s.opt("vlan_id").and_then(|v| v.parse().ok())))
        .unwrap_or(45);
    let mcast_vlan = persisted
        .get("mcast_vlan")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| sec.map(|s| s.opt("mcast_vlan").and_then(|v| v.parse().ok()).unwrap_or(0)))
        .unwrap_or(51);
    let igmp_snooping = persisted
        .get("igmp_snooping")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            sec.map(|s| {
                if s.opt("bridge_igmp_snooping").is_some() {
                    s.opt_bool("bridge_igmp_snooping", false)
                } else {
                    s.opt_bool("igmp_snooping", false)
                }
            })
            .unwrap_or(false)
        });
    let msd_enabled = persisted
        .get("msd_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            msd_uci
                .iter()
                .find(|s| s.name == "main")
                .or_else(|| msd_uci.first())
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("msd_enabled", false)))
                .unwrap_or(false)
        });
    let omcproxy_enabled = persisted
        .get("omcproxy_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            omc_uci
                .iter()
                .find(|s| s.name == "main")
                .or_else(|| omc_uci.first())
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("omcproxy_enabled", false)))
                .unwrap_or(false)
        });
    let lan_ports: Vec<String> = match persisted.get("lan_ports") {
        Some(v) if v == "__CLEARED__" => Vec::new(),
        Some(v) => v
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => {
            let mut list = Vec::new();
            if let Some(s) = sec {
                if let Some(ls) = s.lists.get("lan_ports") {
                    for p in ls {
                        for tok in p.split_ascii_whitespace() {
                            if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                                list.push(tok.to_string());
                            }
                        }
                    }
                }
                if let Some(opt_p) = s.opt("lan_ports") {
                    for tok in opt_p.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                            list.push(tok.to_string());
                        }
                    }
                }
            }
            list
        }
    };
    let available_lan_ports = discover_iptv_lan_ports(sysroot, &net_uci, sec);
    let out_auth_type: &'static str = if let Some(at) = persisted.get("auth_type") {
        let low = at.trim().to_ascii_lowercase();
        if low == "pppoe" {
            "pppoe"
        } else {
            resolve_non_pppoe_auth_type(Some(&low))
        }
    } else if let Some(pe) = persisted.get("pppoe_enabled") {
        if pe == "true" || pe == "1" {
            "pppoe"
        } else {
            resolve_non_pppoe_auth_type(sec.and_then(|s| s.opt("auth_type")))
        }
    } else if auth_type_uci == "pppoe" {
        "pppoe"
    } else if matches!(
        auth_type_uci.as_str(),
        "ipoe" | "none" | "ascii" | "hex" | "auth" | "static_unauth"
    ) {
        resolve_non_pppoe_auth_type(Some(&auth_type_uci))
    } else {
        let legacy_pppoe = sec
            .and_then(|s| s.opt("pppoe_enabled").map(|v| v == "1" || v == "true"))
            .unwrap_or_else(|| {
                preset == "pppoe_auth"
                    || net_iptv.is_some_and(|n| {
                        n.opt("proto") == Some("pppoe") && !n.opt_bool("disabled", false)
                    })
            });
        if legacy_pppoe {
            "pppoe"
        } else {
            resolve_non_pppoe_auth_type(sec.and_then(|s| s.opt("auth_type")))
        }
    };
    let pppoe_enabled = out_auth_type == "pppoe";
    let pppoe_username = match persisted.get("pppoe_username") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("pppoe_user").or_else(|| s.opt("pppoe_username")))
            .or_else(|| net_iptv.and_then(|n| n.opt("username")))
            .unwrap_or("")
            .to_string(),
    };
    let has_pppoe_password = match persisted.get("has_pppoe_password").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .and_then(|s| s.opt("pppoe_pass").or_else(|| s.opt("pppoe_password")))
            .or_else(|| net_iptv.and_then(|n| n.opt("password")))
            .is_some_and(|v| !v.is_empty()),
    };
    let bridge_router_ipoe = read_bool_field(&persisted, sec, "bridge_router_ipoe");
    let sync_opt121_main = read_bool_field(&persisted, sec, "sync_opt121_main");
    let vendorid = read_str_field(&persisted, sec, "vendorid", "");
    let opt60_hex = read_str_field(&persisted, sec, "opt60_hex", "");
    let auth_algo_raw = read_str_field(&persisted, sec, "auth_algo", "plain");
    let auth_algo = if is_valid_auth_algo(&auth_algo_raw) {
        auth_algo_raw
    } else {
        "plain".to_string()
    };
    let auth_vendor = read_str_field(&persisted, sec, "auth_vendor", "CTCIPTV");
    let auth_user = read_str_field(&persisted, sec, "auth_user", "");
    let has_auth_pass = match persisted.get("has_auth_pass").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .and_then(|s| s.opt("auth_pass"))
            .is_some_and(|v| !v.is_empty()),
    };
    let auth_template = read_str_field(&persisted, sec, "auth_template", "{vendor}|{user}|{pass}");
    let hostname = read_str_field(&persisted, sec, "hostname", "");
    let clientid = read_str_field(&persisted, sec, "clientid", "");
    let clientid_clone_mac = read_bool_field(&persisted, sec, "clientid_clone_mac");
    let reqopts = read_str_field(&persisted, sec, "reqopts", "");
    let strict_reqopts = read_bool_field(&persisted, sec, "strict_reqopts");
    let sendopts = read_sendopts_field(&persisted, sec);
    let static_ipaddr = read_str_field(&persisted, sec, "static_ipaddr", "10.254.253.2");
    let static_netmask = read_str_field(&persisted, sec, "static_netmask", "255.255.255.252");
    let static_gateway = read_str_field(&persisted, sec, "static_gateway", "");
    let pppoe_service = read_str_field(&persisted, sec, "pppoe_service", "");
    let pppoe_mtu = read_str_field(&persisted, sec, "pppoe_mtu", "");
    let pppoe_mcast_mode_raw = read_str_field(&persisted, sec, "pppoe_mcast_mode", "pppoe");
    let pppoe_mcast_mode = if pppoe_mcast_mode_raw == "vlan" {
        "vlan"
    } else {
        "pppoe"
    };
    let vlan_prio = read_str_field(&persisted, sec, "vlan_prio", "");
    let mcast_prio = read_str_field(&persisted, sec, "mcast_prio", "");

    let lease_txt = fs::read_to_string(resolve_in_sysroot(sysroot, "/var/run/zte-iptv/lease.env")).ok();
    let ipoe_ip = lease_txt
        .as_deref()
        .and_then(|t| parse_kv_value(t, "ip"))
        .unwrap_or_default();
    let ipoe_gw = lease_txt
        .as_deref()
        .and_then(|t| parse_kv_value(t, "router"))
        .and_then(|r| r.split_whitespace().next().map(String::from))
        .unwrap_or_default();
    let ipoe_proto = lease_txt
        .as_deref()
        .and_then(|t| parse_kv_value(t, "proto"))
        .unwrap_or_default();
    let ipoe_dev = lease_txt
        .as_deref()
        .and_then(|t| parse_kv_value(t, "l3_device"))
        .unwrap_or_default();
    let ipoe_up = !ipoe_ip.is_empty();
    let opt121_routes =
        fs::read_to_string(resolve_in_sysroot(sysroot, "/var/run/zte-iptv/opt121.routes"))
            .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count() as u64)
            .unwrap_or(0);

    let suggested_laa_mac = derive_iptv_laa_mac(sysroot, board, vlan_id);
    let laa_mac = match persisted.get("laa_mac") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("macaddr").or_else(|| s.opt("laa_mac")))
            .or_else(|| net_iptv.and_then(|n| n.opt("macaddr")))
            .unwrap_or("")
            .to_string(),
    };

    let br_mcast_snooping = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/class/net/br-lan/bridge/multicast_snooping",
    ))
    .map(|v| v == "1")
    .unwrap_or(false);
    let l2_mcast_offload = enabled && (igmp_snooping || br_mcast_snooping);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !persisted.is_empty() || !msd_uci.is_empty() || !omc_uci.is_empty(),
        if l2_mcast_offload {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "IPTV / L2 multicast hardware offload preset (zte_iptv + zte_msd + zte_omcproxy)",
    );

    let mut w = JsonWriter::with_capacity(2560);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("preset", &preset);
    w.kv_str("mode", &preset);
    w.kv_str("auth_type", out_auth_type);
    w.key_arr("available_presets");
    w.val_str("ipoe_bridge");
    w.val_str("ipoe_route");
    w.val_str("ipoe_wan_only");
    w.val_str("pppoe_auth");
    w.end_arr();
    w.key_arr("lan_ports");
    for p in &lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.key_arr("available_lan_ports");
    for p in &available_lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_u64("vlan_id", vlan_id);
    w.kv_u64("mcast_vlan", mcast_vlan);
    w.kv_bool("igmp_snooping", igmp_snooping);
    w.kv_bool("l2_mcast_offload", l2_mcast_offload);
    w.kv_bool("msd_enabled", msd_enabled);
    w.kv_bool("omcproxy_enabled", omcproxy_enabled);
    w.kv_bool("pppoe_enabled", pppoe_enabled);
    w.kv_str("pppoe_username", &pppoe_username);
    w.kv_bool("has_pppoe_password", has_pppoe_password);
    w.kv_str("laa_mac", &laa_mac);
    w.kv_str("suggested_laa_mac", &suggested_laa_mac);
    w.kv_bool("bridge_router_ipoe", bridge_router_ipoe);
    w.kv_bool("sync_opt121_main", sync_opt121_main);
    w.kv_str("vendorid", &vendorid);
    w.kv_str("opt60_hex", &opt60_hex);
    w.kv_str("auth_algo", &auth_algo);
    w.kv_str("auth_vendor", &auth_vendor);
    w.kv_str("auth_user", &auth_user);
    w.kv_bool("has_auth_pass", has_auth_pass);
    w.kv_str("auth_template", &auth_template);
    w.kv_str("hostname", &hostname);
    w.kv_str("clientid", &clientid);
    w.kv_bool("clientid_clone_mac", clientid_clone_mac);
    w.kv_str("reqopts", &reqopts);
    w.kv_bool("strict_reqopts", strict_reqopts);
    w.key_arr("sendopts");
    for s in &sendopts {
        w.val_str(s);
    }
    w.end_arr();
    w.kv_str("static_ipaddr", &static_ipaddr);
    w.kv_str("static_netmask", &static_netmask);
    w.kv_str("static_gateway", &static_gateway);
    w.kv_str("pppoe_service", &pppoe_service);
    w.kv_str("pppoe_mtu", &pppoe_mtu);
    w.kv_str("pppoe_mcast_mode", pppoe_mcast_mode);
    w.kv_str("vlan_prio", &vlan_prio);
    w.kv_str("mcast_prio", &mcast_prio);
    w.kv_bool("ipoe_up", ipoe_up);
    w.kv_str("ipoe_ip", &ipoe_ip);
    w.kv_str("ipoe_gw", &ipoe_gw);
    w.kv_str("ipoe_proto", &ipoe_proto);
    w.kv_str("ipoe_dev", &ipoe_dev);
    w.kv_u64("opt121_routes", opt121_routes);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_iptv_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if extract_json_string(body, "action").as_deref() == Some("renew") {
        if is_live_openwrt_host(tx_state_dir) {
            let _net_guard = match lock_net_write(None, request_id) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            match crate::live_hw::run_cmd_capture_timeout(
                "/usr/sbin/zte-iptv-ctl",
                &["renew"],
                15_000,
            ) {
                Ok((0, _, _)) => {
                    let mut w = JsonWriter::with_capacity(192);
                    w.begin_obj();
                    w.kv_bool("ok", true);
                    w.kv_str("action", "renew");
                    w.kv_bool("applied_live", true);
                    w.kv_str("message", "IPTV 专网已触发重新拨号");
                    w.end_obj();
                    return HttpResponse::json(200, w.into_string());
                }
                Ok((code, _, stderr)) => {
                    let err = stderr.trim();
                    return HttpResponse::error_json(
                        500,
                        "UCI_APPLY_ERROR",
                        &if err.is_empty() {
                            format!("/usr/sbin/zte-iptv-ctl renew exited {code}")
                        } else {
                            format!("/usr/sbin/zte-iptv-ctl renew failed (exit {code}): {err}")
                        },
                        request_id,
                    );
                }
                Err(e) => {
                    return HttpResponse::error_json(
                        500,
                        "UCI_APPLY_ERROR",
                        &format!("/usr/sbin/zte-iptv-ctl renew failed: {e}"),
                        request_id,
                    );
                }
            }
        }
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("action", "renew");
        w.kv_bool("applied_live", false);
        w.kv_str("message", "离线模式已模拟触发 IPTV 专网重新拨号");
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let path = tx_state_dir.join("iptv_preset.tsv");
    let live_host = is_live_openwrt_host(tx_state_dir);
    let mut map = if live_host {
        BTreeMap::new()
    } else {
        load_tsv_map(&path)
    };

    let preset_opt = extract_json_string(body, "preset")
        .or_else(|| extract_json_string(body, "mode"))
        .map(|p| if p == "pppoe" { "pppoe_auth".to_string() } else { p });
    let enabled_opt = extract_json_bool(body, "enabled");
    let vlan_opt = extract_json_u64_flex(body, "vlan_id");
    let mcast_opt = extract_json_u64_flex(body, "mcast_vlan");
    let igmp_opt = extract_json_bool(body, "igmp_snooping")
        .or_else(|| extract_json_bool(body, "bridge_igmp_snooping"));
    let msd_opt = extract_json_bool(body, "msd_enabled");
    let omc_opt = extract_json_bool(body, "omcproxy_enabled");
    let lan_ports_opt: Option<Vec<String>> = extract_json_string_array(body, "lan_ports")
        .or_else(|| {
            extract_json_string(body, "lan_port").map(|s| {
                s.split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
        });
    let auth_type_opt = extract_json_string(body, "auth_type")
        .map(|s| s.trim().to_ascii_lowercase());
    let pppoe_en_raw_opt = extract_json_bool(body, "pppoe_enabled");
    let pppoe_en_opt = pppoe_en_raw_opt.or_else(|| {
        preset_opt
            .as_deref()
            .map(|p| p == "pppoe_auth")
    });
    let bridge_router_ipoe_opt = extract_json_bool(body, "bridge_router_ipoe");
    let sync_opt121_main_opt = extract_json_bool(body, "sync_opt121_main");
    let vendorid_opt = extract_json_string(body, "vendorid");
    let opt60_hex_opt = extract_json_string(body, "opt60_hex");
    let auth_algo_opt = extract_json_string(body, "auth_algo")
        .map(|s| s.trim().to_ascii_lowercase());
    let auth_vendor_opt = extract_json_string(body, "auth_vendor");
    let auth_user_opt = extract_json_string(body, "auth_user");
    let auth_pass_opt = extract_json_string(body, "auth_pass");
    let clear_auth_pass = extract_json_bool(body, "clear_auth_pass").unwrap_or(false);
    let auth_template_opt = extract_json_string(body, "auth_template");
    let hostname_opt = extract_json_string(body, "hostname");
    let clientid_opt = extract_json_string(body, "clientid");
    let clientid_clone_mac_opt = extract_json_bool(body, "clientid_clone_mac");
    let reqopts_opt = extract_json_string(body, "reqopts");
    let strict_reqopts_opt = extract_json_bool(body, "strict_reqopts");
    let sendopts_raw_present = extract_json_value_raw(body, "sendopts").is_some();
    let sendopts_opt: Option<Vec<String>> = if sendopts_raw_present {
        match extract_json_string_array(body, "sendopts") {
            Some(list) => Some(list),
            None => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "sendopts must be an array of strings or comma/newline-separated string",
                    request_id,
                );
            }
        }
    } else {
        None
    };
    let static_ipaddr_opt = extract_json_string(body, "static_ipaddr");
    let static_netmask_opt = extract_json_string(body, "static_netmask");
    let static_gateway_opt = extract_json_string(body, "static_gateway");
    let pppoe_service_opt = extract_json_string(body, "pppoe_service");
    let pppoe_mtu_opt = extract_json_str_or_u64(body, "pppoe_mtu");
    let pppoe_mcast_mode_opt = extract_json_string(body, "pppoe_mcast_mode")
        .map(|s| s.trim().to_ascii_lowercase());
    let vlan_prio_opt = extract_json_str_or_u64(body, "vlan_prio");
    let mcast_prio_opt = extract_json_str_or_u64(body, "mcast_prio");
    let pppoe_user_opt = extract_json_string(body, "pppoe_username")
        .or_else(|| extract_json_string(body, "pppoe_user"));
    let pppoe_pass_opt = extract_json_string(body, "pppoe_password")
        .or_else(|| extract_json_string(body, "pppoe_pass"));
    let clear_pppoe_pass = extract_json_bool(body, "clear_pppoe_password").unwrap_or(false);
    let laa_mac_opt = extract_json_string(body, "laa_mac")
        .or_else(|| extract_json_string(body, "macaddr"));
    let auto_laa_mac = extract_json_bool(body, "auto_laa_mac").unwrap_or(false);

    if let Some(ref at) = auth_type_opt {
        if !is_valid_auth_type(at) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "auth_type must be none|ascii|hex|auth|pppoe|static_unauth",
                request_id,
            );
        }
    }
    if let Some(ref algo) = auth_algo_opt {
        if !is_valid_auth_algo(algo) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "auth_algo must be plain|md5_pass|md5_user_pass|tlv_plain|tlv_md5",
                request_id,
            );
        }
    }
    if let Some(ref v) = vendorid_opt {
        if !is_valid_uci_value(v) || v.len() > 255 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid vendorid (max 255 bytes, no control characters)",
                request_id,
            );
        }
    }
    if let Some(ref hex) = opt60_hex_opt {
        let t = hex.trim();
        if !t.is_empty() && !is_valid_opt60_hex_value(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid opt60_hex (expected even-length hex payload, e.g. 0x3c:435443...)",
                request_id,
            );
        }
    }
    for (field, val_opt) in [
        ("auth_vendor", &auth_vendor_opt),
        ("auth_user", &auth_user_opt),
        ("auth_pass", &auth_pass_opt),
        ("auth_template", &auth_template_opt),
        ("hostname", &hostname_opt),
        ("clientid", &clientid_opt),
        ("pppoe_service", &pppoe_service_opt),
    ] {
        if let Some(ref v) = val_opt {
            if !is_valid_uci_value(v) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("invalid control character or length in {field}"),
                    request_id,
                );
            }
        }
    }
    let normalized_reqopts_opt = if let Some(ref raw) = reqopts_opt {
        if !is_valid_uci_value(raw)
            || !raw
                .chars()
                .all(|c| c.is_ascii_digit() || c == ' ' || c == ',' || c == '\t')
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "reqopts must contain only option numbers separated by spaces or commas",
                request_id,
            );
        }
        let cleaned = raw
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        Some(cleaned)
    } else {
        None
    };
    if let Some(ref list) = sendopts_opt {
        for entry in list {
            if entry.is_empty() || !is_valid_uci_value(entry) || entry.contains(SENDOPTS_TSV_SEP) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid sendopts entry",
                    request_id,
                );
            }
        }
    }
    for (field, val_opt) in [
        ("static_ipaddr", &static_ipaddr_opt),
        ("static_gateway", &static_gateway_opt),
    ] {
        if let Some(ref v) = val_opt {
            let t = v.trim();
            if !t.is_empty() && t.parse::<Ipv4Addr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("{field} must be a valid IPv4 address"),
                    request_id,
                );
            }
        }
    }
    if let Some(ref v) = static_netmask_opt {
        let t = v.trim();
        if !t.is_empty() && !is_valid_ipv4_netmask(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "static_netmask must be a valid contiguous IPv4 subnet mask",
                request_id,
            );
        }
    }
    if let Some(ref mtu) = pppoe_mtu_opt {
        let t = mtu.trim();
        if !t.is_empty() {
            match t.parse::<u16>() {
                Ok(n) if (576..=1500).contains(&n) => {}
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "pppoe_mtu must be empty or an integer in 576..=1500",
                        request_id,
                    );
                }
            }
        }
    }
    if let Some(ref mm) = pppoe_mcast_mode_opt {
        if !matches!(mm.as_str(), "pppoe" | "vlan") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "pppoe_mcast_mode must be pppoe|vlan",
                request_id,
            );
        }
    }
    for (field, val_opt) in [
        ("vlan_prio", &vlan_prio_opt),
        ("mcast_prio", &mcast_prio_opt),
    ] {
        if let Some(ref p) = val_opt {
            if !is_valid_prio(p.trim()) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("{field} must be empty or 0..7"),
                    request_id,
                );
            }
        }
    }

    if let Some(ref ports) = lan_ports_opt {
        for p in ports {
            if !is_valid_netdev_name(p) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("invalid IPTV lan_ports entry: {p}"),
                    request_id,
                );
            }
        }
    }
    if let Some(ref preset) = preset_opt {
        if !matches!(
            preset.as_str(),
            "ipoe_bridge" | "ipoe_route" | "ipoe_wan_only" | "pppoe_auth"
        ) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "preset must be ipoe_bridge|ipoe_route|ipoe_wan_only|pppoe_auth",
                request_id,
            );
        }
        if !live_host {
            map.insert("preset".to_string(), preset.clone());
        }
    }
    if let Some(v) = vlan_opt {
        if v > 4094 {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "vlan_id out of 0..4094", request_id);
        }
    }
    if let Some(v) = mcast_opt {
        if v > 4094 {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "mcast_vlan out of 0..4094", request_id);
        }
    }
    if let Some(ref u) = pppoe_user_opt {
        if !is_valid_uci_value(u) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in pppoe_username",
                request_id,
            );
        }
    }
    if let Some(ref pw) = pppoe_pass_opt {
        if !is_valid_uci_value(pw) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in pppoe_password",
                request_id,
            );
        }
    }
    if let Some(ref mac) = laa_mac_opt {
        let trimmed = mac.trim();
        if !trimmed.is_empty() && parse_mac_str(trimmed).is_none() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid laa_mac address",
                request_id,
            );
        }
    }

    let auth_change_requested =
        auth_type_opt.is_some() || pppoe_en_raw_opt.is_some() || preset_opt.is_some();

    let mut applied_live = false;
    let out_preset: String;
    let out_auth_type: String;
    let out_enabled: bool;
    let out_bridge_ipoe: bool;
    let out_pppoe_enabled: bool;
    let out_has_pw: bool;
    let out_has_auth_pw: bool;
    let out_laa: String;
    let out_lan_ports: Vec<String>;

    if !live_host {
        let effective_enabled = enabled_opt
            .unwrap_or_else(|| map.get("enabled").is_some_and(|v| v == "true" || v == "1"));
        let effective_preset = preset_opt
            .as_deref()
            .or_else(|| map.get("preset").map(String::as_str))
            .unwrap_or("ipoe_bridge")
            .to_string();
        if effective_enabled
            && effective_preset == "ipoe_bridge"
            && lan_ports_opt.as_ref().is_some_and(|p| p.is_empty())
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "IPoE 桥接模式至少需要选择一个 IPTV 专口 (lan_ports)，否则 zte-iptv-ctl 将自动禁用",
                request_id,
            );
        }
        if let Some(en) = enabled_opt {
            map.insert("enabled".to_string(), if en { "true" } else { "false" }.to_string());
        }
        if let Some(v) = vlan_opt {
            map.insert("vlan_id".to_string(), v.to_string());
        }
        if let Some(v) = mcast_opt {
            map.insert("mcast_vlan".to_string(), v.to_string());
        }
        if let Some(v) = igmp_opt {
            map.insert("igmp_snooping".to_string(), if v { "true" } else { "false" }.to_string());
        }
        if let Some(v) = msd_opt {
            map.insert("msd_enabled".to_string(), if v { "true" } else { "false" }.to_string());
        }
        if let Some(v) = omc_opt {
            map.insert("omcproxy_enabled".to_string(), if v { "true" } else { "false" }.to_string());
        }
        if let Some(ref ports) = lan_ports_opt {
            map.insert(
                "lan_ports".to_string(),
                if ports.is_empty() {
                    "__CLEARED__".to_string()
                } else {
                    ports.join(" ")
                },
            );
        }
        let effective_vlan = vlan_opt
            .or_else(|| map.get("vlan_id").and_then(|v| v.parse::<u64>().ok()))
            .unwrap_or(45);
        let existing_tsv_auth = map.get("auth_type").map(String::as_str);
        let target_auth_offline: String = if let Some(ref at) = auth_type_opt {
            at.clone()
        } else if let Some(pe) = pppoe_en_raw_opt {
            if pe {
                "pppoe".to_string()
            } else {
                resolve_non_pppoe_auth_type(existing_tsv_auth).to_string()
            }
        } else if let Some(ref p) = preset_opt {
            if p == "pppoe_auth" {
                "pppoe".to_string()
            } else {
                resolve_non_pppoe_auth_type(existing_tsv_auth).to_string()
            }
        } else if let Some(ea) = existing_tsv_auth {
            let low = ea.trim().to_ascii_lowercase();
            if low == "pppoe" {
                "pppoe".to_string()
            } else {
                resolve_non_pppoe_auth_type(Some(&low)).to_string()
            }
        } else if map
            .get("pppoe_enabled")
            .is_some_and(|v| v == "true" || v == "1")
        {
            "pppoe".to_string()
        } else {
            "none".to_string()
        };
        let effective_pppoe = target_auth_offline == "pppoe";
        let effective_bridge_ipoe = if let Some(b) = bridge_router_ipoe_opt {
            b
        } else if effective_preset == "ipoe_bridge" && effective_pppoe {
            true
        } else {
            map.get("bridge_router_ipoe")
                .is_some_and(|v| v == "true" || v == "1")
        };

        if effective_enabled && (effective_preset != "ipoe_bridge" || effective_bridge_ipoe) {
            if target_auth_offline == "hex" {
                let eff_hex = opt60_hex_opt
                    .as_deref()
                    .map(str::trim)
                    .or_else(|| {
                        map.get("opt60_hex")
                            .filter(|v| v.as_str() != "__CLEARED__")
                            .map(String::as_str)
                    })
                    .unwrap_or("");
                if eff_hex.is_empty() {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "auth_type=hex requires a non-empty opt60_hex payload",
                        request_id,
                    );
                }
            } else if target_auth_offline == "auth" {
                let eff_user = auth_user_opt
                    .as_deref()
                    .map(str::trim)
                    .or_else(|| {
                        map.get("auth_user")
                            .filter(|v| v.as_str() != "__CLEARED__")
                            .map(String::as_str)
                    })
                    .unwrap_or("");
                if eff_user.is_empty() {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "auth_type=auth requires a non-empty auth_user",
                        request_id,
                    );
                }
            }
        }

        let resolved_laa_mac = match resolve_iptv_laa_mac(
            auto_laa_mac,
            laa_mac_opt.as_deref(),
            effective_pppoe,
            map.get("laa_mac").map(String::as_str),
            board,
            effective_vlan,
        ) {
            Ok(v) => v,
            Err(msg) => {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id);
            }
        };

        if auth_change_requested {
            map.insert("auth_type".to_string(), target_auth_offline.clone());
            map.insert(
                "pppoe_enabled".to_string(),
                if effective_pppoe { "true" } else { "false" }.to_string(),
            );
        }
        if let Some(b) = bridge_router_ipoe_opt {
            map.insert(
                "bridge_router_ipoe".to_string(),
                if b { "true" } else { "false" }.to_string(),
            );
        } else if effective_preset == "ipoe_bridge" && effective_pppoe {
            map.insert("bridge_router_ipoe".to_string(), "true".to_string());
        }
        if let Some(b) = sync_opt121_main_opt {
            map.insert(
                "sync_opt121_main".to_string(),
                if b { "true" } else { "false" }.to_string(),
            );
        }
        if let Some(ref v) = vendorid_opt {
            store_tsv_str(&mut map, "vendorid", v);
        }
        if let Some(ref v) = opt60_hex_opt {
            store_tsv_str(&mut map, "opt60_hex", v);
        }
        if let Some(ref v) = auth_algo_opt {
            map.insert("auth_algo".to_string(), v.clone());
        }
        if let Some(ref v) = auth_vendor_opt {
            store_tsv_str(&mut map, "auth_vendor", v);
        }
        if let Some(ref v) = auth_user_opt {
            store_tsv_str(&mut map, "auth_user", v);
        }
        // Secret hygiene: NEVER persist plaintext auth_pass to TSV!
        if clear_auth_pass {
            map.insert("has_auth_pass".to_string(), "0".to_string());
        } else if let Some(ref pw) = auth_pass_opt {
            if !pw.is_empty() {
                map.insert("has_auth_pass".to_string(), "1".to_string());
            }
        }
        if let Some(ref v) = auth_template_opt {
            store_tsv_str(&mut map, "auth_template", v);
        }
        if let Some(ref v) = hostname_opt {
            store_tsv_str(&mut map, "hostname", v);
        }
        if let Some(ref v) = clientid_opt {
            store_tsv_str(&mut map, "clientid", v);
        }
        if let Some(b) = clientid_clone_mac_opt {
            map.insert(
                "clientid_clone_mac".to_string(),
                if b { "true" } else { "false" }.to_string(),
            );
        }
        if let Some(ref v) = normalized_reqopts_opt {
            store_tsv_str(&mut map, "reqopts", v);
        }
        if let Some(b) = strict_reqopts_opt {
            map.insert(
                "strict_reqopts".to_string(),
                if b { "true" } else { "false" }.to_string(),
            );
        }
        if let Some(ref list) = sendopts_opt {
            map.insert(
                "sendopts".to_string(),
                if list.is_empty() {
                    "__CLEARED__".to_string()
                } else {
                    list.join(&SENDOPTS_TSV_SEP.to_string())
                },
            );
        }
        if let Some(ref v) = static_ipaddr_opt {
            store_tsv_str(&mut map, "static_ipaddr", v);
        }
        if let Some(ref v) = static_netmask_opt {
            store_tsv_str(&mut map, "static_netmask", v);
        }
        if let Some(ref v) = static_gateway_opt {
            store_tsv_str(&mut map, "static_gateway", v);
        }
        if let Some(ref v) = pppoe_service_opt {
            store_tsv_str(&mut map, "pppoe_service", v);
        }
        if let Some(ref v) = pppoe_mtu_opt {
            store_tsv_str(&mut map, "pppoe_mtu", v);
        }
        if let Some(ref v) = pppoe_mcast_mode_opt {
            map.insert("pppoe_mcast_mode".to_string(), v.clone());
        }
        if let Some(ref v) = vlan_prio_opt {
            store_tsv_str(&mut map, "vlan_prio", v);
        }
        if let Some(ref v) = mcast_prio_opt {
            store_tsv_str(&mut map, "mcast_prio", v);
        }
        if let Some(ref u) = pppoe_user_opt {
            let t = u.trim();
            map.insert(
                "pppoe_username".to_string(),
                if t.is_empty() {
                    "__CLEARED__".to_string()
                } else {
                    t.to_string()
                },
            );
        }
        // Secret hygiene: NEVER persist plaintext pppoe_password to TSV!
        if clear_pppoe_pass {
            map.insert("has_pppoe_password".to_string(), "0".to_string());
        } else if let Some(ref pw) = pppoe_pass_opt {
            if !pw.is_empty() {
                map.insert("has_pppoe_password".to_string(), "1".to_string());
            }
        }
        if let Some(ref m) = resolved_laa_mac {
            map.insert(
                "laa_mac".to_string(),
                if m.is_empty() {
                    "__CLEARED__".to_string()
                } else {
                    m.clone()
                },
            );
        }

        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }

        out_preset = map
            .get("preset")
            .cloned()
            .unwrap_or_else(|| "ipoe_bridge".to_string());
        out_auth_type = target_auth_offline;
        out_enabled = effective_enabled;
        out_bridge_ipoe = effective_bridge_ipoe;
        out_pppoe_enabled = effective_pppoe;
        out_has_pw = map
            .get("has_pppoe_password")
            .is_some_and(|v| v == "1" || v == "true");
        out_has_auth_pw = map
            .get("has_auth_pass")
            .is_some_and(|v| v == "1" || v == "true");
        out_laa = map
            .get("laa_mac")
            .filter(|v| v.as_str() != "__CLEARED__")
            .cloned()
            .unwrap_or_default();
        out_lan_ports = map
            .get("lan_ports")
            .filter(|v| v.as_str() != "__CLEARED__")
            .map(|v| {
                v.split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
    } else {
        // Hold the shared network write lock across the entire IPTV UCI write + legacy network.iptv
        // disable + msd/omcproxy commit + synchronous `zte-iptv-ctl apply`.
        // NEVER write iptv_preset.tsv on live host so a failed write can never poison GET.
        let _net_guard = match lock_net_write(None, request_id) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let pkg = "zte_iptv";
        let iptv_uci_path = Path::new("/etc/config/zte_iptv");
        let iptv_existed = iptv_uci_path.exists();
        let orig_iptv_raw = if iptv_existed {
            match fs::read_to_string(iptv_uci_path) {
                Ok(raw) => Some(raw),
                Err(e) => {
                    return HttpResponse::error_json(
                        500,
                        "UCI_READ_ERROR",
                        &format!("failed reading {}: {e}", iptv_uci_path.display()),
                        request_id,
                    );
                }
            }
        } else {
            None
        };
        let net_path = crate::wan_mode::network_uci_path(None);
        let (orig_raw, mut net_doc) = match crate::wan_mode::read_network_uci_strict(&net_path) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
        };
        let existing_iptv_uci = parse_uci_file(iptv_uci_path);
        let existing_iptv_sec = existing_iptv_uci
            .iter()
            .find(|s| s.name == "main")
            .or_else(|| existing_iptv_uci.first());
        let existing_auth_type = existing_iptv_sec.and_then(|s| s.opt("auth_type"));
        let existing_mode = existing_iptv_sec.and_then(|s| s.opt("mode"));
        let existing_bridge_router_ipoe = existing_iptv_sec.and_then(|s| s.opt("bridge_router_ipoe"));
        let existing_vlan_id =
            existing_iptv_sec.and_then(|s| s.opt("vlan_id").and_then(|v| v.parse::<u64>().ok()));
        let existing_macaddr = existing_iptv_sec
            .and_then(|s| s.opt("macaddr").or_else(|| s.opt("laa_mac")))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let existing_pppoe_pass = existing_iptv_sec
            .and_then(|s| s.opt("pppoe_pass"))
            .filter(|s| !s.is_empty());
        let legacy_uci_pppoe_pass = existing_iptv_sec
            .and_then(|s| s.opt("pppoe_password"))
            .filter(|s| !s.is_empty());
        let legacy_net_iptv_pass: Option<String> = net_doc
            .sections
            .iter()
            .find(|s| s.stype == "interface" && s.name.as_deref() == Some("iptv"))
            .and_then(|s| s.get_option("password"))
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let effective_vlan = vlan_opt.or(existing_vlan_id).unwrap_or(45);
        let effective_uci_mode = resolve_iptv_uci_mode(preset_opt.as_deref(), existing_mode);
        let live_effective_enabled =
            enabled_opt.unwrap_or_else(|| existing_iptv_sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
        if live_effective_enabled
            && effective_uci_mode == "ipoe_bridge"
            && lan_ports_opt.as_ref().is_some_and(|p| p.is_empty())
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "IPoE 桥接模式至少需要选择一个 IPTV 专口 (lan_ports)，否则 zte-iptv-ctl 将自动禁用",
                request_id,
            );
        }
        let live_target_auth: &str = if let Some(ref at) = auth_type_opt {
            at.as_str()
        } else if let Some(pe) = pppoe_en_raw_opt {
            if pe {
                "pppoe"
            } else {
                resolve_non_pppoe_auth_type(existing_auth_type)
            }
        } else if let Some(ref p) = preset_opt {
            if p == "pppoe_auth" {
                "pppoe"
            } else {
                resolve_non_pppoe_auth_type(existing_auth_type)
            }
        } else if existing_auth_type.is_some_and(|a| a.trim().eq_ignore_ascii_case("pppoe")) {
            "pppoe"
        } else {
            resolve_non_pppoe_auth_type(existing_auth_type)
        };
        let live_effective_pppoe = live_target_auth == "pppoe";
        let live_bridge_ipoe_val = bridge_router_ipoe_opt
            .map(|b| if b { "1" } else { "0" })
            .or_else(|| {
                if auth_change_requested {
                    resolve_bridge_router_ipoe(
                        preset_opt.is_some(),
                        pppoe_en_opt,
                        effective_uci_mode,
                        existing_auth_type,
                        live_effective_pppoe,
                        existing_bridge_router_ipoe,
                    )
                } else {
                    None
                }
            });
        let live_effective_bridge_ipoe = live_bridge_ipoe_val
            .map(|v| v == "1")
            .unwrap_or(existing_bridge_router_ipoe == Some("1"));
        if live_effective_enabled
            && (effective_uci_mode != "ipoe_bridge" || live_effective_bridge_ipoe)
        {
            if live_target_auth == "hex" {
                let eff_hex = opt60_hex_opt
                    .as_deref()
                    .map(str::trim)
                    .or_else(|| existing_iptv_sec.and_then(|s| s.opt("opt60_hex")))
                    .unwrap_or("");
                if eff_hex.is_empty() {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "auth_type=hex requires a non-empty opt60_hex payload",
                        request_id,
                    );
                }
            } else if live_target_auth == "auth" {
                let eff_user = auth_user_opt
                    .as_deref()
                    .map(str::trim)
                    .or_else(|| existing_iptv_sec.and_then(|s| s.opt("auth_user")))
                    .unwrap_or("");
                if eff_user.is_empty() {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "auth_type=auth requires a non-empty auth_user",
                        request_id,
                    );
                }
            }
        }
        let resolved_laa_mac = match resolve_iptv_laa_mac(
            auto_laa_mac,
            laa_mac_opt.as_deref(),
            live_effective_pppoe,
            existing_macaddr,
            board,
            effective_vlan,
        ) {
            Ok(v) => v,
            Err(msg) => {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id);
            }
        };
        let migrated_pppoe_pass = select_migrated_pppoe_pass(
            live_target_auth,
            clear_pppoe_pass,
            pppoe_pass_opt.as_deref(),
            existing_pppoe_pass,
            legacy_uci_pppoe_pass,
            legacy_net_iptv_pass.as_deref(),
        );
        let iptv_uci_res = (|| -> Result<(), String> {
            run_uci_set_kv(&format!("{pkg}.main"), "iptv")?;
            if let Some(en) = enabled_opt {
                run_uci_set_kv(&format!("{pkg}.main.enabled"), if en { "1" } else { "0" })?;
            }
            if preset_opt.is_some() {
                // zte-iptv-ctl accepts mode in {ipoe_wan_only, ipoe_route, ipoe_bridge};
                // preserve actual existing mode when auth_type='pppoe'.
                run_uci_set_kv(&format!("{pkg}.main.mode"), effective_uci_mode)?;
            }
            if let Some(v) = vlan_opt {
                run_uci_set_kv(&format!("{pkg}.main.vlan_id"), &v.to_string())?;
            }
            if let Some(v) = mcast_opt {
                if v == 0 {
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.mcast_vlan")]);
                } else {
                    run_uci_set_kv(&format!("{pkg}.main.mcast_vlan"), &v.to_string())?;
                }
            }
            if let Some(v) = igmp_opt {
                run_uci_set_kv(
                    &format!("{pkg}.main.bridge_igmp_snooping"),
                    if v { "1" } else { "0" },
                )?;
            }
            if let Some(ref ports) = lan_ports_opt {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.lan_ports")]);
                for p in ports {
                    run_uci(&["add_list", &format!("{pkg}.main.lan_ports={p}")])?;
                }
            }
            // Route authenticated IPTV IPoE/PPPoE through real `zte_iptv` options managed by
            // `zte-iptv-ctl` — NEVER write conflicting `network.iptv`!
            if auth_change_requested {
                run_uci_set_kv(&format!("{pkg}.main.auth_type"), live_target_auth)?;
            }
            if let Some(bri) = live_bridge_ipoe_val {
                run_uci_set_kv(&format!("{pkg}.main.bridge_router_ipoe"), bri)?;
            }
            if let Some(b) = sync_opt121_main_opt {
                run_uci_set_kv(
                    &format!("{pkg}.main.sync_opt121_main"),
                    if b { "1" } else { "0" },
                )?;
            }
            set_or_delete_uci_opt(pkg, "vendorid", vendorid_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "opt60_hex", opt60_hex_opt.as_deref())?;
            if let Some(ref algo) = auth_algo_opt {
                run_uci_set_kv(&format!("{pkg}.main.auth_algo"), algo)?;
            }
            set_or_delete_uci_opt(pkg, "auth_vendor", auth_vendor_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "auth_user", auth_user_opt.as_deref())?;
            if clear_auth_pass {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.auth_pass")]);
            } else if let Some(ref pw) = auth_pass_opt {
                if !pw.is_empty() {
                    run_uci_set_kv(&format!("{pkg}.main.auth_pass"), pw)?;
                }
            }
            set_or_delete_uci_opt(pkg, "auth_template", auth_template_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "hostname", hostname_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "clientid", clientid_opt.as_deref())?;
            if let Some(b) = clientid_clone_mac_opt {
                run_uci_set_kv(
                    &format!("{pkg}.main.clientid_clone_mac"),
                    if b { "1" } else { "0" },
                )?;
            }
            set_or_delete_uci_opt(pkg, "reqopts", normalized_reqopts_opt.as_deref())?;
            if let Some(b) = strict_reqopts_opt {
                run_uci_set_kv(
                    &format!("{pkg}.main.strict_reqopts"),
                    if b { "1" } else { "0" },
                )?;
            }
            if let Some(ref list) = sendopts_opt {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.sendopts")]);
                for entry in list {
                    run_uci(&["add_list", &format!("{pkg}.main.sendopts={entry}")])?;
                }
            }
            set_or_delete_uci_opt(pkg, "static_ipaddr", static_ipaddr_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "static_netmask", static_netmask_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "static_gateway", static_gateway_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "pppoe_service", pppoe_service_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "pppoe_mtu", pppoe_mtu_opt.as_deref())?;
            if let Some(ref mm) = pppoe_mcast_mode_opt {
                run_uci_set_kv(&format!("{pkg}.main.pppoe_mcast_mode"), mm)?;
            }
            set_or_delete_uci_opt(pkg, "vlan_prio", vlan_prio_opt.as_deref())?;
            set_or_delete_uci_opt(pkg, "mcast_prio", mcast_prio_opt.as_deref())?;
            if let Some(ref u) = pppoe_user_opt {
                let t = u.trim();
                if t.is_empty() {
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_user")]);
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_username")]);
                } else {
                    run_uci_set_kv(&format!("{pkg}.main.pppoe_user"), t)?;
                }
            }
            if clear_pppoe_pass {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_pass")]);
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_password")]);
            } else if let Some(pw) = pppoe_pass_opt.as_deref().filter(|s| !s.is_empty()) {
                run_uci_set_kv(&format!("{pkg}.main.pppoe_pass"), pw)?;
            } else if let Some(migrated) = migrated_pppoe_pass {
                run_uci_set_kv(&format!("{pkg}.main.pppoe_pass"), migrated)?;
            }
            if let Some(ref m) = resolved_laa_mac {
                if m.is_empty() {
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.macaddr")]);
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.laa_mac")]);
                    run_uci_set_kv(&format!("{pkg}.main.pppoe_auto_mac"), "0")?;
                } else {
                    run_uci_set_kv(&format!("{pkg}.main.macaddr"), m)?;
                    run_uci_set_kv(
                        &format!("{pkg}.main.pppoe_auto_mac"),
                        if auto_laa_mac { "1" } else { "0" },
                    )?;
                }
            }
            run_uci(&["commit", pkg])?;
            Ok(())
        })();
        if let Err(e) = iptv_uci_res {
            rollback_iptv_cfg_checked(
                iptv_uci_path,
                orig_iptv_raw.as_deref(),
                iptv_existed,
                pkg,
                &path,
                true,
            );
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }

        // Disable legacy conflicting `network.iptv` section under the same network write lock
        // so `zte-iptv-ctl` owns IPTV cleanly without racing device/WAN edits.
        if let Some(iptv_sec) = net_doc
            .sections
            .iter_mut()
            .find(|s| s.stype == "interface" && s.name.as_deref() == Some("iptv"))
        {
            iptv_sec.set_option("auto", "0");
            iptv_sec.set_option("disabled", "1");
            let new_raw = net_doc.render();
            if let Err(msg) = crate::wan_mode::validate_rendered_network_uci(&new_raw) {
                return HttpResponse::error_json(500, "UCI_VALIDATION_ERROR", &msg, request_id);
            }
            if let Err(e) = crate::wan_mode::write_atomic_0644(&net_path, &new_raw) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
            }
            if let Err(e) = crate::wan_mode::run_uci_commit_network() {
                let _ = crate::wan_mode::write_atomic_0644(&net_path, &orig_raw);
                return HttpResponse::error_json(
                    500,
                    "UCI_APPLY_ERROR",
                    &format!("failed disabling legacy network.iptv: {e}"),
                    request_id,
                );
            }
            crate::live_hw::invalidate_live_caches_for_pkg("network");
        }

        // Real UCI configs: `zte_msd` and `zte_omcproxy` (init scripts: `zte-iptv-msd`, `zte-iptv-omcproxy`)
        if let Some(msd) = msd_opt {
            let msd_pkg = if Path::new("/etc/config/zte_msd").exists()
                || !Path::new("/etc/config/zte-iptv-msd").exists()
            {
                "zte_msd"
            } else {
                "zte-iptv-msd"
            };
            let msd_res = (|| -> Result<(), String> {
                run_uci_set_kv(&format!("{msd_pkg}.main"), "msd")?;
                run_uci_set_kv(&format!("{msd_pkg}.main.enabled"), if msd { "1" } else { "0" })?;
                run_uci(&["commit", msd_pkg])?;
                Ok(())
            })();
            if let Err(e) = msd_res {
                let _ = run_uci(&["revert", msd_pkg]);
                return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
            }
            if Path::new("/etc/init.d/zte-iptv-msd").exists() {
                match crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/zte-iptv-msd",
                    &["reload"],
                    10_000,
                ) {
                    Ok((0, _, _)) => {}
                    Ok((code, _, stderr)) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!("zte-iptv-msd reload failed (exit {code}): {}", stderr.trim()),
                            request_id,
                        );
                    }
                    Err(e) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!("zte-iptv-msd reload failed: {e}"),
                            request_id,
                        );
                    }
                }
            }
        }
        if let Some(omc) = omc_opt {
            let omc_pkg = if Path::new("/etc/config/zte_omcproxy").exists()
                || !Path::new("/etc/config/zte-iptv-omcproxy").exists()
            {
                "zte_omcproxy"
            } else {
                "zte-iptv-omcproxy"
            };
            let omc_res = (|| -> Result<(), String> {
                run_uci_set_kv(&format!("{omc_pkg}.main"), "proxy")?;
                run_uci_set_kv(&format!("{omc_pkg}.main.enabled"), if omc { "1" } else { "0" })?;
                run_uci(&["commit", omc_pkg])?;
                Ok(())
            })();
            if let Err(e) = omc_res {
                let _ = run_uci(&["revert", omc_pkg]);
                return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
            }
            if Path::new("/etc/init.d/zte-iptv-omcproxy").exists() {
                match crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/zte-iptv-omcproxy",
                    &["reload"],
                    10_000,
                ) {
                    Ok((0, _, _)) => {}
                    Ok((code, _, stderr)) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!(
                                "zte-iptv-omcproxy reload failed (exit {code}): {}",
                                stderr.trim()
                            ),
                            request_id,
                        );
                    }
                    Err(e) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!("zte-iptv-omcproxy reload failed: {e}"),
                            request_id,
                        );
                    }
                }
            }
        }

        let (apply_bin, apply_arg) = if Path::new("/usr/sbin/zte-iptv-ctl").exists() {
            ("/usr/sbin/zte-iptv-ctl", "apply")
        } else {
            ("/etc/init.d/zte-iptv", "reload")
        };
        match crate::live_hw::run_cmd_capture_timeout(apply_bin, &[apply_arg], 15_000) {
            Ok((0, _, _)) => {}
            Ok((code, _, stderr)) => {
                rollback_iptv_cfg_checked(
                    iptv_uci_path,
                    orig_iptv_raw.as_deref(),
                    iptv_existed,
                    pkg,
                    &path,
                    true,
                );
                let err = stderr.trim();
                return HttpResponse::error_json(
                    500,
                    "UCI_APPLY_ERROR",
                    &if err.is_empty() {
                        format!("{apply_bin} {apply_arg} exited {code}")
                    } else {
                        format!("{apply_bin} {apply_arg} failed (exit {code}): {err}")
                    },
                    request_id,
                );
            }
            Err(e) => {
                rollback_iptv_cfg_checked(
                    iptv_uci_path,
                    orig_iptv_raw.as_deref(),
                    iptv_existed,
                    pkg,
                    &path,
                    true,
                );
                return HttpResponse::error_json(
                    500,
                    "UCI_APPLY_ERROR",
                    &format!("{apply_bin} {apply_arg} failed: {e}"),
                    request_id,
                );
            }
        }
        let _ = fs::remove_file(&path);
        applied_live = true;

        out_preset = effective_uci_mode.to_string();
        out_auth_type = live_target_auth.to_string();
        out_enabled = live_effective_enabled;
        out_bridge_ipoe = live_effective_bridge_ipoe;
        out_pppoe_enabled = live_effective_pppoe;
        out_has_pw = !clear_pppoe_pass
            && (pppoe_pass_opt.as_deref().is_some_and(|s| !s.is_empty())
                || existing_pppoe_pass.is_some()
                || migrated_pppoe_pass.is_some());
        out_has_auth_pw = !clear_auth_pass
            && (auth_pass_opt.as_deref().is_some_and(|s| !s.is_empty())
                || existing_iptv_sec
                    .and_then(|s| s.opt("auth_pass"))
                    .is_some_and(|s| !s.is_empty()));
        out_laa = resolved_laa_mac
            .unwrap_or_else(|| existing_macaddr.unwrap_or("").to_string());
        out_lan_ports = match lan_ports_opt {
            Some(ports) => ports,
            None => existing_iptv_sec
                .map(|s| {
                    let mut list = Vec::new();
                    if let Some(ls) = s.lists.get("lan_ports") {
                        for p in ls {
                            for tok in p.split_ascii_whitespace() {
                                if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                                    list.push(tok.to_string());
                                }
                            }
                        }
                    }
                    if let Some(opt_p) = s.opt("lan_ports") {
                        for tok in opt_p.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                            if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                                list.push(tok.to_string());
                            }
                        }
                    }
                    list
                })
                .unwrap_or_default(),
        };
    }

    let receipt = build_write_receipt(
        board,
        if out_enabled {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if applied_live {
            "IPTV multicast preset committed to UCI zte_iptv/zte_msd/zte_omcproxy and applied"
        } else {
            "IPTV multicast preset persisted"
        },
    );
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    w.kv_str("preset", &out_preset);
    w.kv_str("auth_type", &out_auth_type);
    w.kv_bool("bridge_router_ipoe", out_bridge_ipoe);
    w.key_arr("lan_ports");
    for p in &out_lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_bool("pppoe_enabled", out_pppoe_enabled);
    w.kv_bool("has_pppoe_password", out_has_pw);
    w.kv_bool("has_auth_pass", out_has_auth_pw);
    w.kv_str("laa_mac", &out_laa);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iptv_bridge_router_ipoe_and_rollback_preserve_existing_file() {
        assert_eq!(
            resolve_bridge_router_ipoe(true, None, "ipoe_bridge", Some("none"), false, Some("1")),
            None
        );
        assert_eq!(
            resolve_bridge_router_ipoe(false, Some(false), "ipoe_bridge", Some("none"), false, Some("1")),
            None
        );
        assert_eq!(
            resolve_bridge_router_ipoe(false, Some(false), "ipoe_bridge", Some("pppoe"), false, Some("1")),
            Some("0")
        );
        assert_eq!(
            resolve_bridge_router_ipoe(true, None, "ipoe_route", Some("none"), false, Some("1")),
            Some("0")
        );
        assert_eq!(
            resolve_bridge_router_ipoe(true, Some(true), "ipoe_bridge", Some("none"), true, Some("0")),
            Some("1")
        );

        let dir = std::path::PathBuf::from(format!("/tmp/ferro_iptv_rb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("zte_iptv");
        let tsv = dir.join("iptv_preset.tsv");
        fs::write(&cfg, "config iptv 'main'\n").unwrap();
        fs::write(&tsv, "enabled\ttrue\n").unwrap();
        rollback_iptv_cfg_checked(&cfg, None, true, "zte_iptv", &tsv, false);
        assert!(cfg.exists(), "must never delete existing file when read failed");
        assert!(!tsv.exists());
        rollback_iptv_cfg_checked(&cfg, None, false, "zte_iptv", &tsv, false);
        assert!(!cfg.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
