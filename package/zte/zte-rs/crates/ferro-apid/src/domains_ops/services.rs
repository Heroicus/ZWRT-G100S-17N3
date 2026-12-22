// SPDX-License-Identifier: GPL-2.0-only
//! M7 Services, Storage & Tasks domain adapters (`/api/services/*`, `/api/storage/*`, `/api/tasks/*`).

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use zte_sys::json::JsonWriter;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, load_tsv_map, load_tsv_rows, parse_uci_file,
    save_tsv_map, save_tsv_rows, write_board_header, UciSection,
};
use crate::http::{extract_json_string, extract_json_u64, HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    cidr_prefix_to_netmask, extract_json_bool_flex, extract_json_string_list,
    extract_json_u64_flex, find_live_uci_section_ref, is_live_openwrt_for_tx, is_valid_host_or_ip,
    is_valid_mac, is_valid_uci_ident, next_task_id, read_sys_str, read_ttyd_uci_enabled,
    run_uci_cmd, uci_add_list, uci_add_section, uci_commit_and_reload, uci_delete_quiet, uci_set,
};

// ============================================================================
// M7 Services, Storage & Tasks (`/api/services/*`, `/api/storage/*`, `/api/tasks/*`)
// ============================================================================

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

/// Strict UCI named section identifier: ASCII alphanumeric + `_` only (rejects `-`).
fn is_valid_uci_section_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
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
    let ttyd_running = crate::infra::sys::is_proc_running(sysroot, &["ttyd"]);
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

#[cfg(test)]
mod tests {
    use super::super::shared::{make_post, resp_body, tmp_dir};
    use super::*;
    use zte_sys::libc_ffi::monotonic_ms;

    #[test]
    fn services_mutators_work_in_isolated_sysroot() {
        let dir = tmp_dir("mutators_services");
        let sysroot = dir.join("sys");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&state).unwrap();

        let board = BoardCapabilities::g100s_17n3();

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

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn route6_dhcpv6_ra_ndp_and_ttyd_truth_roundtrip() {
        let dir = tmp_dir("adv_net_ttyd_services");
        let sysroot = dir.join("sys");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
        fs::create_dir_all(sysroot.join("proc")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::g100s_17n3();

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

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_services_hardening() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_v420_ops_services_test_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let sysroot = dir.join("sysroot");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::detect(Some(&sysroot));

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

        let _ = fs::remove_dir_all(&dir);
    }
}
