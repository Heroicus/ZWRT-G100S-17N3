// SPDX-License-Identifier: GPL-2.0-only
//! M7 Services, Storage & Tasks domain adapters (`/api/services/*`, `/api/storage/*`, `/api/tasks/*`).

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use zte_sys::json::JsonWriter;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, load_tsv_map, load_tsv_rows, parse_uci_file,
    save_tsv_map, save_tsv_rows, write_board_header, UciSection,
};
use crate::http::{extract_json_string, extract_json_u64, HttpRequest, HttpResponse};
use crate::infra::uci::canonical_uci_ref;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    cidr_prefix_to_netmask, extract_json_bool_flex, extract_json_string_list,
    extract_json_u64_flex, find_live_uci_section_ref, is_live_openwrt_for_tx, is_valid_host_or_ip,
    is_valid_mac, is_valid_uci_ident, next_task_id, read_sys_str, read_ttyd_uci_enabled,
    run_uci_cmd, uci_add_list, uci_add_section, uci_commit_and_reload, uci_delete_quiet, uci_set,
};

static TOOL_RUNNING: AtomicBool = AtomicBool::new(false);

struct ToolSlotGuard;
impl Drop for ToolSlotGuard {
    fn drop(&mut self) {
        TOOL_RUNNING.store(false, Ordering::Release);
    }
}

fn uci_revert(pkg: &str) {
    let _ = crate::infra::sys::run_uci_quiet(&["revert", pkg]);
}

fn read_memavailable_kib(path: &Path) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            return rest.split_ascii_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn is_rfc1123_hostname(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn is_valid_lan_host_v4(ip_s: &str, mask_s: &str) -> bool {
    if !is_valid_lan_ipv4(ip_s) || !is_valid_ipv4_netmask(mask_s) {
        return false;
    }
    let (Ok(ip), Ok(mask)) = (
        ip_s.trim().parse::<std::net::Ipv4Addr>(),
        mask_s.trim().parse::<std::net::Ipv4Addr>(),
    ) else {
        return false;
    };
    let mask_u = u32::from(mask);
    if mask_u.count_ones() >= 31 {
        return false;
    }
    let ip_u = u32::from(ip);
    let net_u = ip_u & mask_u;
    let bcast_u = net_u | !mask_u;
    ip_u != net_u && ip_u != bcast_u
}

fn is_valid_route_netmask(s: &str) -> bool {
    let Ok(ip) = s.trim().parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let bits = u32::from(ip);
    if bits == 0 {
        return true;
    }
    let inv = !bits;
    inv.checked_add(1).map(|v| v.is_power_of_two()).unwrap_or(false)
}

fn is_global_dns_server(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && !t.starts_with('/')
}

fn detect_dns_managed_by(sysroot: Option<&Path>, dnsmasq: Option<&UciSection>) -> Option<&'static str> {
    if resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists() {
        return Some("ipsec-gw");
    }
    if dnsmasq
        .and_then(|d| d.opt("confdir"))
        .is_some_and(|c| c.contains("ipsec-gw"))
    {
        return Some("ipsec-gw");
    }
    None
}

fn resolve_live_host_target(
    dhcp_secs: &[UciSection],
    action: &str,
    id: &str,
    old_mac_norm: &str,
    mac_norm: &str,
    ip_trim: &str,
) -> Result<Option<usize>, &'static str> {
    let is_delete = matches!(action, "delete_static" | "delete_static_lease");
    let is_edit = action == "edit_static";
    if !id.is_empty() && (is_delete || is_edit) {
        for (idx, s) in dhcp_secs.iter().enumerate() {
            if s.stype != "host" {
                continue;
            }
            let cref = canonical_uci_ref(dhcp_secs, idx);
            if s.name == id || cref == id {
                if id.starts_with('@') {
                    let macs = section_macs(s);
                    let expected_mac = if is_edit || !old_mac_norm.is_empty() {
                        old_mac_norm
                    } else {
                        mac_norm
                    };
                    if !expected_mac.is_empty() && !macs.iter().any(|m| m == expected_mac) {
                        return Err("静态租赁配置索引已变更，请刷新列表后重试");
                    }
                    if is_delete
                        && !ip_trim.is_empty()
                        && s.opt("ip").map(str::trim) != Some(ip_trim)
                    {
                        return Err("静态租赁配置索引已变更，请刷新列表后重试");
                    }
                }
                return Ok(Some(idx));
            }
        }
        if id.starts_with('@') {
            return Err("静态租赁配置索引已变更，请刷新列表后重试");
        }
    } else if !id.is_empty() {
        for (idx, s) in dhcp_secs.iter().enumerate() {
            if s.stype == "host" && (s.name == id || canonical_uci_ref(dhcp_secs, idx) == id) {
                return Ok(Some(idx));
            }
        }
    }
    Ok(dhcp_secs.iter().enumerate().find_map(|(idx, s)| {
        if s.stype != "host" {
            return None;
        }
        let macs = section_macs(s);
        let old_match = !old_mac_norm.is_empty() && macs.iter().any(|m| m == old_mac_norm);
        let mac_match = !mac_norm.is_empty() && macs.iter().any(|m| m == mac_norm);
        if (is_edit && old_match) || (is_delete && (old_match || mac_match)) {
            Some(idx)
        } else {
            None
        }
    }))
}

fn resolve_live_route6_ref(
    net_secs: &[UciSection],
    explicit_id: Option<&str>,
    target6: &str,
    iface_opt: Option<&str>,
    gateway_opt: Option<&str>,
) -> Result<Option<String>, &'static str> {
    if let Some(eid) = explicit_id {
        for (idx, s) in net_secs.iter().enumerate() {
            if s.stype != "route6" {
                continue;
            }
            let cref = canonical_uci_ref(net_secs, idx);
            if s.name == eid || cref == eid {
                if eid.starts_with('@') {
                    let tgt_mismatch = !target6.is_empty() && s.opt("target") != Some(target6);
                    let iface_mismatch =
                        iface_opt.is_some_and(|i| s.opt("interface").unwrap_or("lan") != i);
                    let gw_mismatch =
                        gateway_opt.is_some_and(|g| s.opt("gateway").unwrap_or("") != g);
                    if tgt_mismatch || iface_mismatch || gw_mismatch {
                        return Err("静态路由索引已变更，请刷新列表后重试");
                    }
                }
                return Ok(Some(format!("network.{cref}")));
            }
        }
        if eid.starts_with('@') {
            return Err("静态路由索引已变更，请刷新列表后重试");
        }
    }
    let matches: Vec<usize> = net_secs
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            if s.stype != "route6" || target6.is_empty() {
                return false;
            }
            let tgt_ok = s.opt("target") == Some(target6);
            let iface_ok = iface_opt.is_none_or(|i| s.opt("interface").unwrap_or("lan") == i);
            let gw_ok = gateway_opt.is_none_or(|g| s.opt("gateway").unwrap_or("") == g);
            tgt_ok && iface_ok && gw_ok
        })
        .map(|(idx, _)| idx)
        .collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(format!("network.{}", canonical_uci_ref(net_secs, matches[0])))),
        _ => Err("存在多条相同目标的 IPv6 静态路由，请传入完整 id/interface/gateway 精确删除"),
    }
}

fn resolve_live_route_ref(
    net_secs: &[UciSection],
    explicit_id: Option<&str>,
    raw_target: &str,
    target_ip: &str,
    netmask: &str,
    iface_opt: Option<&str>,
    gateway_opt: Option<&str>,
) -> Result<Option<String>, &'static str> {
    if let Some(eid) = explicit_id {
        for (idx, s) in net_secs.iter().enumerate() {
            if s.stype != "route" {
                continue;
            }
            let cref = canonical_uci_ref(net_secs, idx);
            if s.name == eid || cref == eid {
                if eid.starts_with('@') {
                    let tgt_mismatch = !target_ip.is_empty()
                        && s.opt("target") != Some(target_ip)
                        && (raw_target.trim().is_empty()
                            || s.opt("target") != Some(raw_target.trim()));
                    let nm_mismatch = !netmask.is_empty()
                        && s.opt("netmask").unwrap_or("255.255.255.255") != netmask;
                    let iface_mismatch =
                        iface_opt.is_some_and(|i| s.opt("interface").unwrap_or("lan") != i);
                    let gw_mismatch =
                        gateway_opt.is_some_and(|g| s.opt("gateway").unwrap_or("") != g);
                    if tgt_mismatch || nm_mismatch || iface_mismatch || gw_mismatch {
                        return Err("静态路由索引已变更，请刷新列表后重试");
                    }
                }
                return Ok(Some(format!("network.{cref}")));
            }
        }
        if eid.starts_with('@') {
            return Err("静态路由索引已变更，请刷新列表后重试");
        }
    }
    let matches: Vec<usize> = net_secs
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            if s.stype != "route" || target_ip.is_empty() {
                return false;
            }
            let tgt_ok = s.opt("target") == Some(target_ip)
                || (!raw_target.trim().is_empty() && s.opt("target") == Some(raw_target.trim()));
            let nm_ok = netmask.is_empty()
                || s.opt("netmask").unwrap_or("255.255.255.255") == netmask;
            let iface_ok = iface_opt.is_none_or(|i| s.opt("interface").unwrap_or("lan") == i);
            let gw_ok = gateway_opt.is_none_or(|g| s.opt("gateway").unwrap_or("") == g);
            tgt_ok && nm_ok && iface_ok && gw_ok
        })
        .map(|(idx, _)| idx)
        .collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(format!("network.{}", canonical_uci_ref(net_secs, matches[0])))),
        _ => Err("存在多条相同目标的 IPv4 静态路由，请传入完整 id/netmask/interface/gateway 精确删除"),
    }
}

fn section_macs(s: &UciSection) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(list) = s.lists.get("mac") {
        for m in list {
            for tok in m.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                let norm = tok.trim().to_ascii_lowercase();
                if !norm.is_empty() && !out.iter().any(|x| x == &norm) {
                    out.push(norm);
                }
            }
        }
    }
    if let Some(single) = s.opt("mac") {
        for tok in single.split(|c: char| c.is_ascii_whitespace() || c == ',') {
            let norm = tok.trim().to_ascii_lowercase();
            if !norm.is_empty() && !out.iter().any(|x| x == &norm) {
                out.push(norm);
            }
        }
    }
    out
}

fn parse_odhcpd_leases(raw: &str) -> Vec<(String, String, u64, String, String)> {
    // OpenWrt `/tmp/odhcpd.leases`: `# <iface> <duid> <iaid> <hostname> <ts> <id> <len> <ip6/prefix>...`
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix('#') else {
            continue;
        };
        let toks: Vec<&str> = rest.split_ascii_whitespace().collect();
        if toks.len() < 8 {
            continue;
        }
        let iface = toks[0].to_string();
        let duid = toks[1].to_string();
        let hostname = if toks[3] == "-" || toks[3] == "*" {
            String::new()
        } else {
            toks[3].to_string()
        };
        let expiry = toks[4].parse::<i64>().ok().filter(|&v| v > 0).unwrap_or(0) as u64;
        for addr_tok in &toks[7..] {
            let ip = addr_tok.split('/').next().unwrap_or("");
            if ip.parse::<std::net::Ipv6Addr>().is_ok() {
                out.push((iface.clone(), duid.clone(), expiry, hostname.clone(), ip.to_string()));
            }
        }
    }
    out
}

fn parse_hex_ipv6(hex: &str) -> Option<String> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut segs = [0u16; 8];
    for (i, seg) in segs.iter_mut().enumerate() {
        *seg = u16::from_str_radix(&hex[i * 4..i * 4 + 4], 16).ok()?;
    }
    Some(std::net::Ipv6Addr::from(segs).to_string())
}

fn parse_proc_net_ipv6_route(raw: &str) -> Vec<(String, String, u32, String, u32)> {
    // dst(32) dst_pfx(2) src(32) src_pfx(2) next_hop(32) metric(8) refcnt(8) use(8) flags(8) iface
    let mut out = Vec::new();
    for line in raw.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 10 {
            continue;
        }
        let flags = u32::from_str_radix(toks[8], 16).unwrap_or(0);
        if flags & 0x1 == 0 {
            continue;
        }
        let Some(dst_ip) = parse_hex_ipv6(toks[0]) else {
            continue;
        };
        let Ok(dst_pfx) = u8::from_str_radix(toks[1], 16) else {
            continue;
        };
        let gw_ip = parse_hex_ipv6(toks[4]).unwrap_or_else(|| "::".to_string());
        let gateway = if gw_ip == "::" { String::new() } else { gw_ip };
        let metric = u32::from_str_radix(toks[5], 16).unwrap_or(0);
        let iface = toks[9].to_string();
        let target = format!("{dst_ip}/{dst_pfx}");
        out.push((iface, target, metric, gateway, flags));
    }
    out
}

fn read_ddns_last_log(sysroot: Option<&Path>, name: &str) -> String {
    if !is_valid_uci_section_name(name) {
        return String::new();
    }
    let path = resolve_in_sysroot(sysroot, &format!("/var/log/ddns/{name}.log"));
    let Ok(raw) = fs::read_to_string(path) else {
        return String::new();
    };
    let last = raw
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let lower = last.to_ascii_lowercase();
    if lower.contains("password=") || lower.contains("token=") || lower.contains("secret=") {
        return "[log redacted]".to_string();
    }
    let mut cut = last.len().min(200);
    while cut > 0 && !last.is_char_boundary(cut) {
        cut -= 1;
    }
    last[..cut].to_string()
}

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
    let hosts: Vec<(usize, &UciSection)> = uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "host")
        .collect();
    let staged_hosts = load_tsv_rows(&tx_state_dir.join("static_leases.tsv"));
    let leases_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/dhcp.leases")).unwrap_or_default();
    let odhcpd_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/odhcpd.leases")).unwrap_or_default();
    let leases6 = parse_odhcpd_leases(&odhcpd_raw);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !leases_raw.is_empty() || !odhcpd_raw.is_empty(),
        HwProgrammed::NotApplicable,
        "DHCP pools, active leases (IPv4/IPv6) & static MAC/IP bindings",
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
    w.key_arr("leases6");
    for (iface, duid, expiry, hostname, ip) in &leases6 {
        w.begin_obj();
        w.kv_str("interface", iface);
        w.kv_str("duid", duid);
        w.kv_u64("expiry", *expiry);
        w.kv_str("hostname", hostname);
        w.kv_str("ip", ip);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("static_leases");
    for (sec_idx, h) in &hosts {
        let macs = section_macs(h);
        let mac = macs.first().map(|s| s.as_str()).unwrap_or("");
        let cid = canonical_uci_ref(&uci, *sec_idx);
        w.begin_obj();
        w.kv_str("id", &cid);
        w.kv_str("name", h.opt("name").unwrap_or(&h.name));
        w.kv_str("mac", mac);
        w.key_arr("macs");
        for m in &macs {
            w.val_str(m);
        }
        w.end_arr();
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
            w.key_arr("macs");
            w.val_str(&row[0]);
            w.end_arr();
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
                uci_revert("dhcp");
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
    let clear_hostid = extract_json_bool_flex(body, "clear_hostid").unwrap_or(false);
    let hostid = if clear_hostid {
        String::new()
    } else {
        hostid_opt.clone().unwrap_or_default()
    };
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
        if !is_rfc1123_hostname(name.trim()) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid static lease hostname (expected RFC1123 ASCII label, 1-63 chars)",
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
    let ip_trim = ip.trim();
    let path = tx_state_dir.join("static_leases.tsv");
    let mut rows = load_tsv_rows(&path);

    if !live && !is_delete {
        let edit_idx = if action == "edit_static" {
            rows.iter().position(|r| {
                let first = r.first().map(|s| s.to_ascii_lowercase());
                (!old_mac_norm.is_empty() && first.as_deref() == Some(old_mac_norm.as_str()))
                    || (!id.is_empty() && first.as_deref() == Some(id.to_ascii_lowercase().as_str()))
            })
        } else {
            None
        };
        for (idx, r) in rows.iter().enumerate() {
            if Some(idx) == edit_idx {
                continue;
            }
            if r.first().is_some_and(|m| m.eq_ignore_ascii_case(&mac_norm)) {
                return HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    "MAC 地址已绑定到其他主机",
                    request_id,
                );
            }
            if r.get(1).is_some_and(|v| v == ip_trim) {
                return HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    "IPv4 地址已被其他静态绑定占用",
                    request_id,
                );
            }
        }
        if let Some(idx) = edit_idx {
            rows.remove(idx);
        }
    } else {
        rows.retain(|r| {
            let first = r.first().map(|s| s.to_ascii_lowercase());
            first.as_deref() != Some(mac_norm.as_str())
                && (old_mac_norm.is_empty() || first.as_deref() != Some(old_mac_norm.as_str()))
        });
    }

    if live {
        let dhcp_secs = parse_uci_file(Path::new("/etc/config/dhcp"));
        let target_idx = match resolve_live_host_target(
            &dhcp_secs,
            &action,
            &id,
            &old_mac_norm,
            &mac_norm,
            ip_trim,
        ) {
            Ok(idx) => idx,
            Err(msg) => {
                return HttpResponse::error_json(409, "CONFLICT", msg, request_id);
            }
        };
        if !is_delete {
            for (idx, s) in dhcp_secs.iter().enumerate() {
                if s.stype != "host" || (action == "edit_static" && Some(idx) == target_idx) {
                    continue;
                }
                let macs = section_macs(s);
                if macs.iter().any(|m| m == &mac_norm) {
                    return HttpResponse::error_json(
                        409,
                        "CONFLICT",
                        "MAC 地址已绑定到其他主机",
                        request_id,
                    );
                }
                if s.opt("ip") == Some(ip_trim) {
                    return HttpResponse::error_json(
                        409,
                        "CONFLICT",
                        "IPv4 地址已被其他静态绑定占用",
                        request_id,
                    );
                }
            }
        }

        let apply = (|| -> Result<(), String> {
            if is_delete {
                let sec_ref = target_idx
                    .map(|idx| format!("dhcp.{}", canonical_uci_ref(&dhcp_secs, idx)))
                    .or_else(|| {
                        if !ip_trim.is_empty() {
                            find_live_uci_section_ref("dhcp", "host", |s| s.opt("ip") == Some(ip_trim))
                        } else {
                            None
                        }
                    });
                if let Some(sec_ref) = sec_ref {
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
                let (sec_ref, updated_macs) = if action == "edit_static" {
                    if let Some(idx) = target_idx {
                        let existing_macs = section_macs(&dhcp_secs[idx]);
                        let mut next_macs: Vec<String> = Vec::new();
                        let mut replaced = false;
                        for m in existing_macs {
                            let val = if !old_mac_norm.is_empty() && m == old_mac_norm {
                                replaced = true;
                                mac_norm.clone()
                            } else {
                                m
                            };
                            if !next_macs.iter().any(|x| x == &val) {
                                next_macs.push(val);
                            }
                        }
                        if !replaced && !next_macs.iter().any(|x| x == &mac_norm) {
                            next_macs.push(mac_norm.clone());
                        }
                        (format!("dhcp.{}", canonical_uci_ref(&dhcp_secs, idx)), next_macs)
                    } else {
                        (uci_add_section("dhcp", "host")?, vec![mac_norm.clone()])
                    }
                } else {
                    (uci_add_section("dhcp", "host")?, vec![mac_norm.clone()])
                };
                uci_set(&format!("{sec_ref}.name"), name.trim())?;
                uci_delete_quiet(&format!("{sec_ref}.mac"));
                for m in &updated_macs {
                    uci_add_list(&format!("{sec_ref}.mac"), m)?;
                }
                uci_set(&format!("{sec_ref}.ip"), ip_trim)?;
                uci_set(&format!("{sec_ref}.dns"), "1")?;
                if clear_hostid {
                    uci_delete_quiet(&format!("{sec_ref}.hostid"));
                } else if hostid_opt.is_some() {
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
            uci_revert("dhcp");
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        // Keep TSV clean on live hardware to prevent duplicate entries in `GET /api/services/dhcp`.
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if !is_delete {
            rows.push(vec![mac_norm, ip_trim.to_string(), name.trim().to_string(), hostid.trim().to_string()]);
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
    let uci_routes6: Vec<(usize, &UciSection)> = net
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "route6")
        .collect();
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
    // Do NOT fabricate `192.168.10.1/24` when LAN UCI cannot be read so UI edit-lock activates.
    w.kv_str("ipaddr", lan.and_then(|s| s.opt("ipaddr")).unwrap_or(""));
    w.kv_str("netmask", lan.and_then(|s| s.opt("netmask")).unwrap_or(""));
    // Never overwrite an explicitly cleared/absent `ip6assign` with a fabricated default `"60"`.
    w.kv_str("ip6assign", lan.and_then(|s| s.opt("ip6assign")).unwrap_or(""));
    w.key_arr("routes6");
    for (sec_idx, r) in &uci_routes6 {
        let tgt = r.opt("target").unwrap_or("");
        let cid = canonical_uci_ref(&net, *sec_idx);
        w.begin_obj();
        w.kv_str("id", &cid);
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
    let managed_by = detect_dns_managed_by(sysroot, dnsmasq);
    let domains: Vec<(usize, &UciSection)> = uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "domain")
        .collect();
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
    } else if let Some(d) = dnsmasq {
        let mut out = Vec::new();
        if let Some(list) = d.lists.get("server") {
            out.extend(list.iter().cloned());
        }
        if let Some(single) = d.opt("server") {
            for tok in single.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                let t = tok.trim();
                if !t.is_empty() && !out.iter().any(|x| x == t) {
                    out.push(t.to_string());
                }
            }
        }
        out
    } else {
        Vec::new()
    };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    if let Some(mgr) = managed_by {
        w.kv_str("managed_by", mgr);
    }
    w.kv_str("cachesize", cachesize);
    w.kv_bool("rebind_protection", rebind_protection);
    w.kv_bool("noresolv", noresolv);
    w.key_arr("servers");
    for s in &servers {
        w.val_str(s);
    }
    w.end_arr();
    w.key_arr("hosts");
    for (sec_idx, d) in &domains {
        let cid = canonical_uci_ref(&uci, *sec_idx);
        w.begin_obj();
        w.kv_str("id", &cid);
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
                    uci_revert("dhcp");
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
                    uci_revert("dhcp");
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
        let force_override = extract_json_bool_flex(body, "force_override")
            .or_else(|| extract_json_bool_flex(body, "override_managed"))
            .unwrap_or(false);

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

        // Only treat non-domain-scoped entries as global upstream resolvers; never set `noresolv=1`
        // when `servers` is empty or contains only `/domain/ip` split-DNS rules.
        let has_global_upstream = servers
            .as_ref()
            .map(|list| list.iter().any(|s| is_global_dns_server(s)));
        if noresolv_explicit == Some(true) && has_global_upstream == Some(false) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "仅配置按域名分流规则 (/domain/ip) 或上游为空时不能开启 noresolv=1，请至少添加一个全局上游 DNS",
                request_id,
            );
        }
        if noresolv_explicit == Some(true) && servers.is_none() {
            let existing_has_global = if live {
                let dhcp_secs = parse_uci_file(Path::new("/etc/config/dhcp"));
                dhcp_secs
                    .iter()
                    .find(|s| s.stype == "dnsmasq")
                    .map(|sec| {
                        let mut any = sec
                            .lists
                            .get("server")
                            .map(|l| l.iter().any(|s| is_global_dns_server(s)))
                            .unwrap_or(false);
                        if !any {
                            if let Some(opt) = sec.opt("server") {
                                any = opt.split_ascii_whitespace().any(is_global_dns_server);
                            }
                        }
                        any
                    })
                    .unwrap_or(false)
            } else {
                let map = load_tsv_map(&tx_state_dir.join("dns_settings.tsv"));
                map.get("servers")
                    .map(|s| s.split(',').any(is_global_dns_server))
                    .unwrap_or(false)
            };
            if !existing_has_global {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "当前未配置任何全局上游 DNS 服务器，不能开启 noresolv=1，请至少添加一个全局上游 DNS",
                    request_id,
                );
            }
        }
        let effective_noresolv = noresolv_explicit.or(has_global_upstream);

        if live {
            let dhcp_secs = parse_uci_file(Path::new("/etc/config/dhcp"));
            let dnsmasq_sec = dhcp_secs.iter().find(|s| s.stype == "dnsmasq");
            if let Some(mgr) = detect_dns_managed_by(None, dnsmasq_sec) {
                if !force_override && (servers.is_some() || noresolv_explicit.is_some()) {
                    return HttpResponse::error_json(
                        409,
                        "MANAGED_BY_SERVICE",
                        &format!("DNS 上游当前由 {mgr} 接管，如需强行覆盖请确认并传入 force_override: true"),
                        request_id,
                    );
                }
            }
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
                uci_revert("dhcp");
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
    let raw6 = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/net/ipv6_route")).unwrap_or_default();
    let kernel_routes6 = parse_proc_net_ipv6_route(&raw6);
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let uci_routes: Vec<(usize, &UciSection)> = net_uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "route")
        .collect();
    let uci_routes6: Vec<(usize, &UciSection)> = net_uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "route6")
        .collect();
    let staged = load_tsv_rows(&tx_state_dir.join("static_routes.tsv"));
    let staged6 = load_tsv_rows(&tx_state_dir.join("static_routes6.tsv"));
    let receipt = build_read_receipt(
        board,
        !raw.is_empty()
            || !raw6.is_empty()
            || !uci_routes.is_empty()
            || !uci_routes6.is_empty()
            || !staged6.is_empty(),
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
    w.key_arr("kernel_routes6");
    for (iface, target, metric, gateway, flags) in &kernel_routes6 {
        w.begin_obj();
        w.kv_str("interface", iface);
        w.kv_str("target", target);
        w.kv_str("destination", target);
        w.kv_str("gateway", gateway);
        w.kv_u64("metric", *metric as u64);
        w.kv_u64("flags", *flags as u64);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("static_routes");
    for (sec_idx, r) in &uci_routes {
        let tgt = r.opt("target").unwrap_or("");
        let nm = r.opt("netmask").unwrap_or("255.255.255.0");
        let cid = canonical_uci_ref(&net_uci, *sec_idx);
        w.begin_obj();
        w.kv_str("id", &cid);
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
        for (sec_idx, r) in &uci_routes6 {
            let tgt = r.opt("target").unwrap_or("");
            let cid = canonical_uci_ref(&net_uci, *sec_idx);
            w.begin_obj();
            w.kv_str("id", &cid);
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
        if !is_valid_lan_host_v4(&ipaddr, &netmask) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 LAN IPv4 地址或掩码（须为可用主机地址，拒绝网络/广播地址及 /31、/32 子网）",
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
        let mut tx_handle: Option<crate::wan_mode::NetTxHandle> = None;
        if live {
            let net_path = Path::new("/etc/config/network");
            let (orig_raw, mut doc) = match crate::wan_mode::read_network_uci_strict(net_path) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(500, "UCI_PARSE_ERROR", &e, request_id),
            };
            let Some(lan_sec) = doc
                .sections
                .iter_mut()
                .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
            else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到 network.lan 接口配置",
                    request_id,
                );
            };
            lan_sec.set_option("ipaddr", &ipaddr);
            lan_sec.set_option("netmask", &netmask);
            if let Some(ref opt_v) = ip6assign_norm {
                match opt_v {
                    Some(v) => lan_sec.set_option("ip6assign", v),
                    None => lan_sec.delete_option("ip6assign"),
                }
            }
            let new_raw = doc.render();
            if let Err(e) = crate::wan_mode::validate_rendered_network_uci(&new_raw) {
                return HttpResponse::error_json(500, "UCI_VALIDATION_ERROR", &e, request_id);
            }
            let tx = match crate::wan_mode::begin_net_tx(None, net_path, &orig_raw, true) {
                Ok(t) => t,
                Err(e) => return HttpResponse::error_json(500, "NET_TX_ERROR", &e, request_id),
            };
            if let Err(e) = crate::wan_mode::write_atomic_0644(net_path, &new_raw) {
                uci_revert("network");
                crate::wan_mode::abort_net_tx(None, &tx.tx_id);
                return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
            }
            if let Err(e) = crate::wan_mode::spawn_net_tx_watchdog(None, &tx, true) {
                let _ = crate::wan_mode::write_atomic_0644(net_path, &orig_raw);
                uci_revert("network");
                crate::wan_mode::abort_net_tx(None, &tx.tx_id);
                return HttpResponse::error_json(500, "NET_TX_ERROR", &e, request_id);
            }
            crate::wan_mode::schedule_live_network_reload(true);
            tx_handle = Some(tx);
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            if tx_handle.is_some() {
                "LAN addressing updated under 90s ferro-net-tx auto-rollback watchdog"
            } else {
                "LAN addressing updated"
            },
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("action", &action);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", live);
        if let Some(ref tx) = tx_handle {
            w.kv_str("tx_id", &tx.tx_id);
            w.kv_str("tx_kind", "net_tx");
            w.kv_bool("confirm_required", true);
            w.kv_u64("deadline_remaining_s", tx.remaining_sec);
            w.kv_u64("rollback_timeout_s", tx.remaining_sec);
        }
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
        let explicit_id = extract_json_string(body, "id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let id = explicit_id
            .clone()
            .or_else(|| (!target6.is_empty()).then(|| target6.clone()))
            .unwrap_or_else(|| next_task_id("rt6"));
        let iface_opt = extract_json_string(body, "interface")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let iface = iface_opt.clone().unwrap_or_else(|| "lan".into());
        let gateway_opt = extract_json_string(body, "gateway").map(|s| s.trim().to_string());
        let gateway = gateway_opt.clone().unwrap_or_default();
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
        if is_delete && !live {
            if let Some(ref eid) = explicit_id {
                rows6.retain(|r| r.first().map(|s| s.as_str()) != Some(eid.as_str()));
            } else {
                rows6.retain(|r| {
                    let iface_ok = iface_opt.as_deref().is_none_or(|i| r.get(1).map(|s| s.as_str()) == Some(i));
                    let tgt_ok = !target6.is_empty() && r.get(2).map(|s| s.as_str()) == Some(target6.as_str());
                    let gw_ok = gateway_opt.as_deref().is_none_or(|g| r.get(3).map(|s| s.as_str()).unwrap_or("") == g);
                    !(iface_ok && tgt_ok && gw_ok)
                });
            }
        } else if !live {
            rows6.retain(|r| r.first().map(|s| s.as_str()) != Some(id.as_str()));
        }

        if live {
            let net_secs = parse_uci_file(Path::new("/etc/config/network"));
            let apply = (|| -> Result<Option<&'static str>, String> {
                if is_delete {
                    let sec_ref = match resolve_live_route6_ref(
                        &net_secs,
                        explicit_id.as_deref(),
                        &target6,
                        iface_opt.as_deref(),
                        gateway_opt.as_deref(),
                    ) {
                        Ok(Some(r)) => r,
                        Ok(None) => return Ok(Some("NOT_FOUND")),
                        Err(msg) => return Ok(Some(msg)),
                    };
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("network", &[("/etc/init.d/network", &["reload"])])?;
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
                Ok(None)
            })();
            match apply {
                Ok(Some("NOT_FOUND")) => {
                    return HttpResponse::error_json(404, "NOT_FOUND", "未找到匹配的 IPv6 静态路由", request_id);
                }
                Ok(Some(msg)) => {
                    return HttpResponse::error_json(409, "CONFLICT", msg, request_id);
                }
                Err(e) => {
                    uci_revert("network");
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
                Ok(None) => {}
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
    let explicit_id = extract_json_string(body, "id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let id = explicit_id
        .clone()
        .or_else(|| (!raw_target.is_empty()).then(|| raw_target.clone()))
        .unwrap_or_else(|| next_task_id("rt"));
    let is_delete = matches!(action.as_str(), "delete_route" | "delete");

    let iface_opt = extract_json_string(body, "interface")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let iface = iface_opt.clone().unwrap_or_else(|| "lan".into());
    let gateway_opt = extract_json_string(body, "gateway").map(|s| s.trim().to_string());
    let gateway = gateway_opt.clone().unwrap_or_default();
    let metric = extract_json_u64_flex(body, "metric");
    let explicit_mask = extract_json_string(body, "netmask")
        .or_else(|| extract_json_string(body, "mask"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let (target_ip, netmask) = if let Some((ip_part, pfx_str)) = raw_target.trim().split_once('/') {
        let Some(mask) = pfx_str.parse::<u32>().ok().and_then(cidr_prefix_to_netmask) else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 IPv4 CIDR 前缀长度（应为 0..=32）",
                request_id,
            );
        };
        (ip_part.trim().to_string(), mask)
    } else {
        (raw_target.trim().to_string(), explicit_mask.clone())
    };

    if !is_delete {
        if !is_valid_uci_ident(&iface) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的接口名 interface",
                request_id,
            );
        }
        if target_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 IPv4 目标地址 target",
                request_id,
            );
        }
        if netmask.is_empty() || !is_valid_route_netmask(&netmask) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "必须提供合法连续的 IPv4 子网掩码或 CIDR 前缀（无默认回退）",
                request_id,
            );
        }
        if !gateway.is_empty() && gateway.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 IPv4 网关地址 gateway",
                request_id,
            );
        }
    }

    let path = tx_state_dir.join("static_routes.tsv");
    let mut rows = load_tsv_rows(&path);
    if is_delete && !live {
        if let Some(ref eid) = explicit_id {
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(eid.as_str()));
        } else {
            rows.retain(|r| {
                let iface_ok = iface_opt.as_deref().is_none_or(|i| r.get(1).map(|s| s.as_str()) == Some(i));
                let tgt_ok = !target_ip.is_empty() && r.get(2).map(|s| s.as_str()) == Some(target_ip.as_str());
                let gw_ok = gateway_opt.as_deref().is_none_or(|g| r.get(3).map(|s| s.as_str()).unwrap_or("") == g);
                let nm_ok = explicit_mask.is_empty() || r.get(4).map(|s| s.as_str()).unwrap_or("") == explicit_mask;
                !(iface_ok && tgt_ok && gw_ok && nm_ok)
            });
        }
    } else if !live {
        rows.retain(|r| r.first().map(|s| s.as_str()) != Some(id.as_str()));
    }

    if live {
        let net_secs = parse_uci_file(Path::new("/etc/config/network"));
        let apply = (|| -> Result<Option<&'static str>, String> {
            if is_delete {
                let sec_ref = match resolve_live_route_ref(
                    &net_secs,
                    explicit_id.as_deref(),
                    &raw_target,
                    &target_ip,
                    &netmask,
                    iface_opt.as_deref(),
                    gateway_opt.as_deref(),
                ) {
                    Ok(Some(r)) => r,
                    Ok(None) => return Ok(Some("NOT_FOUND")),
                    Err(msg) => return Ok(Some(msg)),
                };
                run_uci_cmd(&["delete", &sec_ref])?;
                uci_commit_and_reload("network", &[("/etc/init.d/network", &["reload"])])?;
            } else {
                let sec_ref = uci_add_section("network", "route")?;
                uci_set(&format!("{sec_ref}.interface"), &iface)?;
                uci_set(&format!("{sec_ref}.target"), &target_ip)?;
                uci_set(&format!("{sec_ref}.netmask"), &netmask)?;
                if !gateway.is_empty() {
                    uci_set(&format!("{sec_ref}.gateway"), &gateway)?;
                }
                if let Some(m) = metric {
                    uci_set(&format!("{sec_ref}.metric"), &m.to_string())?;
                }
                uci_commit_and_reload("network", &[("/etc/init.d/network", &["reload"])])?;
            }
            Ok(None)
        })();
        match apply {
            Ok(Some("NOT_FOUND")) => {
                return HttpResponse::error_json(404, "NOT_FOUND", "未找到匹配的 IPv4 静态路由", request_id);
            }
            Ok(Some(msg)) => {
                return HttpResponse::error_json(409, "CONFLICT", msg, request_id);
            }
            Err(e) => {
                uci_revert("network");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            Ok(None) => {}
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

fn sanitize_netport_speed(raw: Option<String>) -> String {
    match raw.as_deref().map(str::trim) {
        Some(s) => match s.parse::<i64>() {
            Ok(v) if v > 0 => v.to_string(),
            _ => String::new(),
        },
        None => String::new(),
    }
}

fn is_virtual_netport(name: &str, dev_dir: &Path) -> bool {
    let n = name.trim();
    if n == "lo"
        || n == "mini-olt"
        || n.starts_with("gre")
        || n.starts_with("ip6gre")
        || n.starts_with("ip6tnl")
        || n.starts_with("tunl")
        || n.starts_with("sit")
        || n.starts_with("erspan")
        || n.starts_with("xfrm")
        || n.starts_with("wg")
        || n.starts_with("docker")
        || n.starts_with("veth")
        || n.starts_with("ifb")
        || n.starts_with("teql")
        || n.starts_with("pppoe-")
        || n.starts_with("br-")
    {
        return true;
    }
    if dev_dir.join("device").exists() {
        return false;
    }
    !(n.starts_with("lan")
        || n.starts_with("eth")
        || n.starts_with("wan")
        || n.starts_with("pon")
        || n.starts_with("fttr")
        || n.starts_with("zte-mld"))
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
        w.kv_str("speed", &sanitize_netport_speed(read_sys_str(&dir.join("speed"))));
        w.kv_str("mtu", &read_sys_str(&dir.join("mtu")).unwrap_or_default());
        w.kv_bool("is_virtual", is_virtual_netport(name, &dir));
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
    let installed = resolve_in_sysroot(sysroot, "/etc/init.d/ddns").exists();
    let services: Vec<&UciSection> = ddns.iter().filter(|s| s.stype == "service").collect();
    let receipt = build_read_receipt(
        board,
        !ddns.is_empty() || !ksmbd.is_empty(),
        HwProgrammed::NotApplicable,
        "DDNS services parsed from /etc/config/ddns (passwords redacted)",
    );
    let write_entries = |w: &mut JsonWriter| {
        for s in &services {
            let domain = s.opt("domain").unwrap_or("");
            let lookup_host = s.opt("lookup_host").unwrap_or(domain);
            let last_log = read_ddns_last_log(sysroot, &s.name);
            w.begin_obj();
            w.kv_str("name", &s.name);
            w.kv_str("service_name", s.opt("service_name").unwrap_or(""));
            w.kv_str("domain", if domain.is_empty() { lookup_host } else { domain });
            w.kv_str("lookup_host", lookup_host);
            w.kv_str("username", s.opt("username").unwrap_or(""));
            w.kv_str("interface", s.opt("interface").unwrap_or(""));
            w.kv_str("ip_source", s.opt("ip_source").unwrap_or("network"));
            w.kv_str("ip_network", s.opt("ip_network").unwrap_or(""));
            w.kv_bool("use_ipv6", s.opt_bool("use_ipv6", false));
            w.kv_bool("use_https", s.opt_bool("use_https", false));
            w.kv_bool("enabled", s.opt_bool("enabled", false));
            w.kv_bool("has_password", s.opt("password").is_some());
            w.kv_str("last_log", &last_log);
            w.end_obj();
        }
    };
    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("installed", installed);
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
    handle_services_ddns_post_with_cfg(
        req,
        tx_state_dir,
        Path::new("/etc/config/ddns"),
        board,
        request_id,
    )
}

fn handle_services_ddns_post_with_cfg(
    req: &HttpRequest,
    tx_state_dir: &Path,
    ddns_cfg_path: &Path,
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

    let interface_opt = extract_json_string(body, "interface")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ip_source_opt = extract_json_string(body, "ip_source")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if matches!(action.as_str(), "add" | "edit" | "save") {
        if let Some(ref iface) = interface_opt {
            if !is_valid_uci_ident(iface) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid DDNS interface name",
                    request_id,
                );
            }
        }
        if let Some(ref src) = ip_source_opt {
            if !matches!(src.as_str(), "network" | "web" | "interface" | "script") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "ip_source 仅支持 network、web、interface 或 script",
                    request_id,
                );
            }
        }
    }

    if matches!(action.as_str(), "add" | "delete") && name.eq_ignore_ascii_case("global") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "禁止添加或删除保留的 DDNS global 全局配置段",
            request_id,
        );
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);

    let domain_raw_opt = extract_json_string(body, "domain");
    let domain_in = domain_raw_opt
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let service_name_in = extract_json_string(body, "service_name")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let mut effective_enabled_for_save = true;
    if matches!(action.as_str(), "add" | "edit" | "save" | "toggle") {
        if matches!(action.as_str(), "add" | "edit" | "save") {
            if let Some(ref raw_dom) = domain_raw_opt {
                if !raw_dom.is_empty()
                    && (crate::infra::sys::has_control_chars(raw_dom)
                        || domain_in.chars().any(char::is_whitespace))
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "域名 (domain) 不能包含空白或控制字符",
                        request_id,
                    );
                }
            }
        }

        let ddns_cfg_exists = ddns_cfg_path.exists();
        let existing_secs = if ddns_cfg_exists {
            parse_uci_file(ddns_cfg_path)
        } else {
            Vec::new()
        };
        let existing_sec = existing_secs
            .iter()
            .find(|s| s.stype == "service" && s.name == name);
        let existing_enabled = existing_sec
            .map(|s| s.opt_bool("enabled", false))
            .unwrap_or(false);
        let existing_service_name = existing_sec
            .and_then(|s| s.opt("service_name"))
            .map(str::trim)
            .unwrap_or("");
        let existing_domain = existing_sec
            .and_then(|s| s.opt("domain"))
            .map(str::trim)
            .unwrap_or("");

        let (eff_enabled, eff_service_name, eff_domain): (bool, &str, &str) =
            if action == "toggle" {
                (
                    extract_json_bool_flex(body, "enabled").unwrap_or(false),
                    existing_service_name,
                    existing_domain,
                )
            } else {
                let eff_en = extract_json_bool_flex(body, "enabled").unwrap_or_else(|| {
                    if action == "add" {
                        true
                    } else {
                        existing_enabled
                    }
                });
                effective_enabled_for_save = eff_en;
                let eff_svc = if !service_name_in.is_empty() {
                    service_name_in.as_str()
                } else {
                    existing_service_name
                };
                let eff_dom = if !domain_in.is_empty() {
                    domain_in.as_str()
                } else {
                    existing_domain
                };
                (eff_en, eff_svc, eff_dom)
            };

        let should_validate_enabled = eff_enabled
            && (matches!(action.as_str(), "add" | "edit" | "save") || ddns_cfg_exists || live);
        if should_validate_enabled {
            if eff_service_name.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "启用 DDNS 前必须填写服务商 (service_name)",
                    request_id,
                );
            }
            if eff_domain.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "启用 DDNS 前必须填写域名 (domain)",
                    request_id,
                );
            }
            if crate::infra::sys::has_control_chars(eff_domain)
                || eff_domain.chars().any(char::is_whitespace)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "域名 (domain) 不能包含空白或控制字符",
                    request_id,
                );
            }
        }
    }

    if live {
        let apply = (|| -> Result<(), String> {
            match action.as_str() {
                "delete" => {
                    uci_delete_quiet(&format!("ddns.{name}"));
                    uci_commit_and_reload("ddns", &[("/etc/init.d/ddns", &["reload"])])?;
                }
                "add" | "edit" | "save" => {
                    let domain = domain_in.as_str();
                    let lookup_host_in = extract_json_string(body, "lookup_host")
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    let lookup_host = if !lookup_host_in.is_empty() {
                        lookup_host_in
                    } else {
                        domain.to_string()
                    };
                    let service_name = service_name_in.as_str();
                    let username_opt = extract_json_string(body, "username");
                    let password = extract_json_string(body, "password").unwrap_or_default();
                    let clear_password =
                        extract_json_bool_flex(body, "clear_password").unwrap_or(false);
                    let enabled = effective_enabled_for_save;
                    let use_https = extract_json_bool_flex(body, "use_https");
                    let use_ipv6 = extract_json_bool_flex(body, "use_ipv6").or_else(|| {
                        interface_opt
                            .as_deref()
                            .map(|i| i.eq_ignore_ascii_case("wan6") || i.eq_ignore_ascii_case("wan_6"))
                    });
                    uci_set(&format!("ddns.{name}"), "service")?;
                    if !service_name.is_empty() {
                        uci_set(&format!("ddns.{name}.service_name"), service_name)?;
                    }
                    if !domain.is_empty() {
                        uci_set(&format!("ddns.{name}.domain"), domain)?;
                    }
                    if !lookup_host.is_empty() {
                        uci_set(&format!("ddns.{name}.lookup_host"), &lookup_host)?;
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
                    match ip_source_opt.as_deref() {
                        Some("web") => {
                            uci_set(&format!("ddns.{name}.ip_source"), "web")?;
                            uci_delete_quiet(&format!("ddns.{name}.ip_network"));
                            if let Some(ref iface) = interface_opt {
                                uci_set(&format!("ddns.{name}.interface"), iface)?;
                            }
                        }
                        Some(src) => {
                            uci_set(&format!("ddns.{name}.ip_source"), src)?;
                            if let Some(ref iface) = interface_opt {
                                uci_set(&format!("ddns.{name}.interface"), iface)?;
                                if src == "network" {
                                    uci_set(&format!("ddns.{name}.ip_network"), iface)?;
                                } else if src == "interface" {
                                    uci_set(&format!("ddns.{name}.ip_interface"), iface)?;
                                }
                            }
                        }
                        None => {
                            if let Some(ref iface) = interface_opt {
                                uci_set(&format!("ddns.{name}.interface"), iface)?;
                                uci_set(&format!("ddns.{name}.ip_source"), "network")?;
                                uci_set(&format!("ddns.{name}.ip_network"), iface)?;
                            } else if action == "add" {
                                uci_set(&format!("ddns.{name}.interface"), "wan")?;
                                uci_set(&format!("ddns.{name}.ip_source"), "network")?;
                                uci_set(&format!("ddns.{name}.ip_network"), "wan")?;
                            }
                        }
                    }
                    if let Some(v6) = use_ipv6 {
                        uci_set(&format!("ddns.{name}.use_ipv6"), if v6 { "1" } else { "0" })?;
                    }
                    if let Some(https) = use_https {
                        uci_set(&format!("ddns.{name}.use_https"), if https { "1" } else { "0" })?;
                        if https {
                            uci_set(&format!("ddns.{name}.cacert"), "/etc/ssl/certs")?;
                        } else {
                            uci_delete_quiet(&format!("ddns.{name}.cacert"));
                        }
                    }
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
                    // force_update: run dynamic_dns_updater.sh directly for the target section.
                    let updater = "/usr/lib/ddns/dynamic_dns_updater.sh";
                    if Path::new(updater).exists() {
                        crate::infra::sys::spawn_detached_quiet(updater, &["-S", &name, "start"]);
                    } else if Path::new("/etc/init.d/ddns").exists() {
                        crate::infra::sys::spawn_detached_quiet("/etc/init.d/ddns", &["reload"]);
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = apply {
            uci_revert("ddns");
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
    w.kv_bool("ssl", ttyd_sec.map(|s| s.opt_bool("ssl", false)).unwrap_or(false));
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
    if !matches!(tool.as_str(), "ping" | "nslookup" | "traceroute" | "wol") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported diagnostic tool (allowed: ping, nslookup, traceroute, wol)",
            request_id,
        );
    }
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

    if live {
        if let Some(avail_kib) = read_memavailable_kib(Path::new("/proc/meminfo")) {
            if avail_kib < 128 * 1024 {
                return HttpResponse::error_json(
                    503,
                    "RESOURCE_BUSY",
                    "可用内存低于 128 MiB，拒绝启动诊断任务",
                    request_id,
                );
            }
        }
        if TOOL_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return HttpResponse::error_json(
                429,
                "TOO_MANY_REQUESTS",
                "已有诊断任务正在执行中（max_concurrent=1），请等待完成",
                request_id,
            );
        }
        let _slot = ToolSlotGuard;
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
                &make_post(
                    "/api/services/ddns",
                    r#"{"action":"add","name":"my-ddns","service_name":"duckdns.org","domain":"demo.duckdns.org","interface":"wan6"}"#,
                ),
                &state,
                &board,
                "ddns-bad",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_ddns_post(
                &make_post(
                    "/api/services/ddns",
                    r#"{"action":"add","name":"my_ddns_6","service_name":"duckdns.org","domain":"demo.duckdns.org","interface":"wan6"}"#,
                ),
                &state,
                &board,
                "ddns-ok",
            )
            .status,
            200
        );

        // Additional hardening checks:
        // - LAN rejects network/broadcast//31//32 and does not forge 192.168.10.1 when missing
        assert_eq!(
            handle_services_routes_post(
                &make_post(
                    "/api/services/routes",
                    r#"{"action":"edit_lan","ipaddr":"192.168.10.0","netmask":"255.255.255.0"}"#,
                ),
                &state,
                &board,
                "lan-net",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_routes_post(
                &make_post(
                    "/api/services/routes",
                    r#"{"action":"edit_lan","ipaddr":"192.168.10.1","netmask":"255.255.255.254"}"#,
                ),
                &state,
                &board,
                "lan-31",
            )
            .status,
            400
        );
        let empty_sys = dir.join("empty_sys");
        fs::create_dir_all(&empty_sys).unwrap();
        let lan_missing = resp_body(&handle_services_lan(Some(&empty_sys), &board));
        assert!(lan_missing.contains(r#""ipaddr":"""#), "{lan_missing}");

        // - DHCP static hostname validation, duplicate 409, odhcpd.leases, and multi-MAC GET
        assert_eq!(
            handle_services_dhcp_post(
                &make_post(
                    "/api/services/dhcp",
                    r#"{"action":"add_static","name":"bad_name!","mac":"aa:bb:cc:dd:ee:10","ip":"192.168.10.60"}"#,
                ),
                &state,
                &board,
                "dhcp-badhost",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_dhcp_post(
                &make_post(
                    "/api/services/dhcp",
                    r#"{"action":"add_static","name":"box1","mac":"aa:bb:cc:dd:ee:11","ip":"192.168.10.61"}"#,
                ),
                &state,
                &board,
                "dhcp-dup1",
            )
            .status,
            200
        );
        assert_eq!(
            handle_services_dhcp_post(
                &make_post(
                    "/api/services/dhcp",
                    r#"{"action":"add_static","name":"box2","mac":"aa:bb:cc:dd:ee:12","ip":"192.168.10.61"}"#,
                ),
                &state,
                &board,
                "dhcp-dup-ip",
            )
            .status,
            409
        );
        fs::create_dir_all(sysroot.join("tmp")).unwrap();
        fs::write(
            sysroot.join("tmp/odhcpd.leases"),
            "# br-lan 00010001aabbccdd 1234 mypc 1790000000 1234 128 fd00::42/128\n",
        )
        .unwrap();
        let dhcp_v6_leases = resp_body(&handle_services_dhcp_get(Some(&sysroot), &state, &board));
        assert!(dhcp_v6_leases.contains(r#""leases6":["#), "{dhcp_v6_leases}");
        assert!(dhcp_v6_leases.contains("fd00::42"), "{dhcp_v6_leases}");

        // - DNS detects ipsec-gw, reads option server, and never sets noresolv=1 for domain-scoped rules only
        fs::write(
            sysroot.join("etc/config/dhcp"),
            "config dnsmasq\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n\toption server '223.6.6.6'\n",
        )
        .unwrap();
        let state_dns = dir.join("state_dns");
        fs::create_dir_all(&state_dns).unwrap();
        let dns_mgr = resp_body(&handle_services_dns_get(Some(&sysroot), &state_dns, &board));
        assert!(dns_mgr.contains(r#""managed_by":"ipsec-gw""#), "{dns_mgr}");
        assert!(dns_mgr.contains("223.6.6.6"), "{dns_mgr}");
        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"servers":["/cn/223.5.5.5"]}"#),
                &state_dns,
                &board,
                "dns-scoped",
            )
            .status,
            200
        );
        assert!(resp_body(&handle_services_dns_get(Some(&sysroot), &state_dns, &board)).contains(r#""noresolv":false"#));
        assert_eq!(
            handle_services_dns_post(
                &make_post("/api/services/dns", r#"{"servers":["/cn/223.5.5.5"],"noresolv":true}"#),
                &state_dns,
                &board,
                "dns-scoped-bad",
            )
            .status,
            400
        );

        // - IPv4 add_route rejects missing netmask / invalid CIDR prefix (no silent 255.255.255.0 fallback)
        assert_eq!(
            handle_services_routes_post(
                &make_post("/api/services/routes", r#"{"action":"add_route","interface":"lan","target":"10.30.0.0"}"#),
                &state,
                &board,
                "rt-nomask",
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_routes_post(
                &make_post("/api/services/routes", r#"{"action":"add_route","interface":"lan","target":"10.30.0.0/33"}"#),
                &state,
                &board,
                "rt-badpfx",
            )
            .status,
            400
        );
        // - kernel_routes6 parses /proc/net/ipv6_route
        fs::create_dir_all(sysroot.join("proc/net")).unwrap();
        fs::write(
            sysroot.join("proc/net/ipv6_route"),
            "20010db8000000000000000000000000 40 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 br-lan\n",
        )
        .unwrap();
        let rt6_k = resp_body(&handle_services_routes_get(Some(&sysroot), &state, &board));
        assert!(rt6_k.contains(r#""kernel_routes6":["#), "{rt6_k}");
        assert!(rt6_k.contains("2001:db8::/64"), "{rt6_k}");
        assert!(rt6_k.contains("fe80::1"), "{rt6_k}");

        // - DDNS GET exposes installed & last_log
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("var/log/ddns")).unwrap();
        fs::write(sysroot.join("etc/init.d/ddns"), "#!/bin/sh\n").unwrap();
        fs::write(
            sysroot.join("etc/config/ddns"),
            "config service 'myddns'\n\toption service_name 'duckdns.org'\n\toption domain 'demo'\n\toption lookup_host 'demo.duckdns.org'\n\toption use_https '1'\n",
        )
        .unwrap();
        fs::write(sysroot.join("var/log/ddns/myddns.log"), "120000 info : Update successful\n").unwrap();
        let ddns_info = resp_body(&handle_services_ddns_get(Some(&sysroot), &board));
        assert!(ddns_info.contains(r#""installed":true"#), "{ddns_info}");
        assert!(ddns_info.contains(r#""lookup_host":"demo.duckdns.org""#), "{ddns_info}");
        assert!(ddns_info.contains("Update successful"), "{ddns_info}");

        // - Tools rejects unknown tool with 400 and emits ttyd.ssl
        assert_eq!(
            handle_services_tools_run(
                &make_post("/api/services/tools/run", r#"{"tool":"tcpdump_evil","target":"eth0"}"#),
                &state,
                &board,
                "tool-bad",
            )
            .status,
            400
        );
        let tools_body = resp_body(&handle_services_tools_get(Some(&sysroot), &state, &board));
        assert!(tools_body.contains(r#""ssl":false"#), "{tools_body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_anonymous_positional_refs_return_conflict_instead_of_mutating_wrong_entry() {
        let dir = tmp_dir("stale_anon_refs");
        let dhcp_path = dir.join("dhcp");
        fs::write(
            &dhcp_path,
            "config host\n\toption name 'pc-a'\n\toption mac 'aa:bb:cc:dd:ee:01'\n\toption ip '192.168.10.10'\n\n\
             config host\n\toption name 'pc-b'\n\toption mac 'aa:bb:cc:dd:ee:02'\n\toption ip '192.168.10.20'\n",
        )
        .unwrap();
        let dhcp_secs = parse_uci_file(&dhcp_path);

        // Matching @host[0] succeeds
        assert_eq!(
            resolve_live_host_target(&dhcp_secs, "delete_static", "@host[0]", "", "aa:bb:cc:dd:ee:01", "192.168.10.10"),
            Ok(Some(0))
        );
        // Stale @host[0] with mismatched mac or ip returns Err (409 CONFLICT)
        assert!(resolve_live_host_target(&dhcp_secs, "delete_static", "@host[0]", "", "aa:bb:cc:dd:ee:02", "192.168.10.20").is_err());
        assert!(resolve_live_host_target(&dhcp_secs, "delete_static", "@host[0]", "", "", "192.168.10.20").is_err());
        assert!(resolve_live_host_target(&dhcp_secs, "edit_static", "@host[0]", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:99", "192.168.10.99").is_err());
        // Out-of-bounds stale @host[5] returns Err instead of matching another host
        assert!(resolve_live_host_target(&dhcp_secs, "delete_static", "@host[5]", "", "aa:bb:cc:dd:ee:02", "192.168.10.20").is_err());
        // Edit changing MAC with matching old_mac succeeds
        assert_eq!(
            resolve_live_host_target(&dhcp_secs, "edit_static", "@host[0]", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:99", "192.168.10.99"),
            Ok(Some(0))
        );
        // Backward compatibility: @host[0] with no identifying fields still resolves
        assert_eq!(
            resolve_live_host_target(&dhcp_secs, "delete_static", "@host[0]", "", "", ""),
            Ok(Some(0))
        );

        let net_path = dir.join("network");
        fs::write(
            &net_path,
            "config route\n\toption interface 'lan'\n\toption target '10.10.0.0'\n\toption netmask '255.255.0.0'\n\toption gateway '192.168.10.254'\n\n\
             config route\n\toption interface 'lan'\n\toption target '10.20.0.0'\n\toption netmask '255.255.0.0'\n\toption gateway '192.168.10.254'\n\n\
             config route6\n\toption interface 'lan'\n\toption target '2001:db8:1::/64'\n\toption gateway 'fe80::1'\n\n\
             config route6\n\toption interface 'lan'\n\toption target '2001:db8:2::/64'\n\toption gateway 'fe80::2'\n",
        )
        .unwrap();
        let net_secs = parse_uci_file(&net_path);

        // IPv4 @route[0] checks
        assert_eq!(
            resolve_live_route_ref(&net_secs, Some("@route[0]"), "10.10.0.0", "10.10.0.0", "255.255.0.0", Some("lan"), Some("192.168.10.254")),
            Ok(Some("network.@route[0]".to_string()))
        );
        assert!(resolve_live_route_ref(&net_secs, Some("@route[0]"), "10.20.0.0", "10.20.0.0", "255.255.0.0", Some("lan"), Some("192.168.10.254")).is_err());
        assert!(resolve_live_route_ref(&net_secs, Some("@route[0]"), "10.10.0.0", "10.10.0.0", "255.255.255.0", Some("lan"), None).is_err());
        assert!(resolve_live_route_ref(&net_secs, Some("@route[9]"), "10.20.0.0", "10.20.0.0", "255.255.0.0", Some("lan"), None).is_err());
        assert_eq!(
            resolve_live_route_ref(&net_secs, Some("@route[0]"), "", "", "", None, None),
            Ok(Some("network.@route[0]".to_string()))
        );

        // IPv6 @route6[0] checks
        assert_eq!(
            resolve_live_route6_ref(&net_secs, Some("@route6[0]"), "2001:db8:1::/64", Some("lan"), Some("fe80::1")),
            Ok(Some("network.@route6[0]".to_string()))
        );
        assert!(resolve_live_route6_ref(&net_secs, Some("@route6[0]"), "2001:db8:2::/64", Some("lan"), Some("fe80::2")).is_err());
        assert!(resolve_live_route6_ref(&net_secs, Some("@route6[0]"), "2001:db8:1::/64", Some("wan"), None).is_err());
        assert!(resolve_live_route6_ref(&net_secs, Some("@route6[9]"), "2001:db8:2::/64", Some("lan"), None).is_err());
        assert_eq!(
            resolve_live_route6_ref(&net_secs, Some("@route6[0]"), "", None, None),
            Ok(Some("network.@route6[0]".to_string()))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod ddns_validation_tests {
    use super::super::shared::{make_post, resp_body, tmp_dir};
    use super::*;

    #[test]
    fn ddns_add_edit_save_toggle_validate_required_fields_and_domain() {
        let dir = tmp_dir("ddns_validation");
        let state = dir.join("state");
        let missing_cfg = dir.join("no_such_ddns");
        let ddns_cfg = dir.join("ddns");
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. `add` (defaults to enabled=true) requires both service_name and domain.
        let r_missing_svc = handle_services_ddns_post_with_cfg(
            &make_post("/api/services/ddns", r#"{"action":"add","name":"home_v4"}"#),
            &state,
            &missing_cfg,
            &board,
            "ddns-1",
        );
        assert_eq!(r_missing_svc.status, 400);
        let b1 = resp_body(&r_missing_svc);
        assert!(b1.contains("VALIDATION_ERROR"), "{b1}");
        assert!(b1.contains("service_name"), "{b1}");

        let r_missing_dom = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"add","name":"home_v4","service_name":"duckdns.org"}"#,
            ),
            &state,
            &missing_cfg,
            &board,
            "ddns-2",
        );
        assert_eq!(r_missing_dom.status, 400);
        let b2 = resp_body(&r_missing_dom);
        assert!(b2.contains("VALIDATION_ERROR"), "{b2}");
        assert!(b2.contains("domain"), "{b2}");

        // 2. Whitespace or control characters in domain are rejected (whether enabled or disabled).
        let r_ws_dom = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"add","name":"home_v4","service_name":"duckdns.org","domain":"my host.duckdns.org"}"#,
            ),
            &state,
            &missing_cfg,
            &board,
            "ddns-3",
        );
        assert_eq!(r_ws_dom.status, 400);
        assert!(resp_body(&r_ws_dom).contains("VALIDATION_ERROR"));

        let r_ctrl_dom = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"add","name":"home_v4","enabled":false,"domain":"home.duckdns.org\n"}"#,
            ),
            &state,
            &missing_cfg,
            &board,
            "ddns-4",
        );
        assert_eq!(r_ctrl_dom.status, 400);
        assert!(resp_body(&r_ctrl_dom).contains("VALIDATION_ERROR"));

        // 3. `add` with enabled=false without service_name/domain is allowed; complete enabled `add` succeeds.
        let r_dis_add = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"add","name":"draft_v4","enabled":false}"#,
            ),
            &state,
            &missing_cfg,
            &board,
            "ddns-5",
        );
        assert_eq!(r_dis_add.status, 200);

        let r_ok_add = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"add","name":"home_v4","service_name":"duckdns.org","domain":"home.duckdns.org"}"#,
            ),
            &state,
            &missing_cfg,
            &board,
            "ddns-6",
        );
        assert_eq!(r_ok_add.status, 200);

        // 4. Synthetic non-sysroot `toggle` when `/etc/config/ddns` does not exist does not fail.
        let r_synth_toggle = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"toggle","name":"home_v4","enabled":true}"#,
            ),
            &state,
            &missing_cfg,
            &board,
            "ddns-7",
        );
        assert_eq!(r_synth_toggle.status, 200);

        // 5. With an existing `/etc/config/ddns`, validate `edit`, `save`, and `toggle` against UCI state.
        fs::write(
            &ddns_cfg,
            "\
config service 'incomplete_off'
\toption enabled '0'

config service 'no_domain_off'
\toption enabled '0'
\toption service_name 'duckdns.org'

config service 'complete_off'
\toption enabled '0'
\toption service_name 'duckdns.org'
\toption domain 'home.duckdns.org'

config service 'complete_on'
\toption enabled '1'
\toption service_name 'cloudflare.com-v4'
\toption domain 'router.example.com'
",
        )
        .unwrap();

        // Enabling incomplete entries via `edit` / `save` / `toggle` is rejected with 400.
        let r_edit_no_svc = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"edit","name":"incomplete_off","enabled":true}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-8",
        );
        assert_eq!(r_edit_no_svc.status, 400);
        assert!(resp_body(&r_edit_no_svc).contains("service_name"));

        let r_save_no_dom = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"save","name":"no_domain_off","enabled":true}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-9",
        );
        assert_eq!(r_save_no_dom.status, 400);
        assert!(resp_body(&r_save_no_dom).contains("domain"));

        let r_toggle_no_svc = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"toggle","name":"incomplete_off","enabled":true}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-10",
        );
        assert_eq!(r_toggle_no_svc.status, 400);
        assert!(resp_body(&r_toggle_no_svc).contains("service_name"));

        let r_toggle_no_dom = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"toggle","name":"no_domain_off","enabled":true}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-11",
        );
        assert_eq!(r_toggle_no_dom.status, 400);
        assert!(resp_body(&r_toggle_no_dom).contains("domain"));

        // Disabling or editing a disabled incomplete entry without enabling remains allowed.
        let r_edit_keep_off = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"edit","name":"incomplete_off","username":"alice"}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-12",
        );
        assert_eq!(r_edit_keep_off.status, 200);

        let r_toggle_off = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"toggle","name":"incomplete_off","enabled":false}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-13",
        );
        assert_eq!(r_toggle_off.status, 200);

        // Existing complete entries succeed on partial `edit`, enabling `save`, and `toggle` on.
        let r_edit_partial = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"edit","name":"complete_on","username":"bob"}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-14",
        );
        assert_eq!(r_edit_partial.status, 200);

        let r_save_en = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"save","name":"complete_off","enabled":true}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-15",
        );
        assert_eq!(r_save_en.status, 200);

        let r_toggle_on = handle_services_ddns_post_with_cfg(
            &make_post(
                "/api/services/ddns",
                r#"{"action":"toggle","name":"complete_off","enabled":true}"#,
            ),
            &state,
            &ddns_cfg,
            &board,
            "ddns-16",
        );
        assert_eq!(r_toggle_on.status, 200);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn netports_sanitizes_negative_speed_and_flags_virtual_interfaces() {
        let dir = tmp_dir("netports_sanitize");
        let net = dir.join("sys/class/net");
        let add_dev = |name: &str, state: &str, speed: Option<&str>, has_device: bool| {
            let d = net.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("operstate"), format!("{state}\n")).unwrap();
            fs::write(d.join("address"), "02:aa:bb:cc:dd:ee\n").unwrap();
            fs::write(d.join("mtu"), "1500\n").unwrap();
            if let Some(sp) = speed {
                fs::write(d.join("speed"), format!("{sp}\n")).unwrap();
            }
            if has_device {
                fs::create_dir_all(d.join("device")).unwrap();
            }
        };

        add_dev("lan1", "up", Some("2500"), false);
        add_dev("lan2", "down", Some("-1"), false);
        add_dev("pon", "up", Some("0"), false);
        add_dev("fttr0", "up", Some("invalid"), false);
        add_dev("zte-mld0", "up", None, false);
        add_dev("phy0-ap0", "up", Some("-1"), true);
        add_dev("lo", "unknown", Some("-1"), false);
        add_dev("br-lan", "up", Some("-1"), false);
        add_dev("gre0", "down", Some("-1"), false);
        add_dev("gretap0", "down", Some("-1"), false);
        add_dev("ip6gre0", "down", Some("-1"), false);
        add_dev("ip6tnl0", "down", Some("-1"), false);
        add_dev("tunl0", "down", Some("-1"), false);
        add_dev("sit0", "down", Some("-1"), false);
        add_dev("erspan0", "down", Some("-1"), false);
        add_dev("xfrm0", "up", Some("-1"), false);
        add_dev("wg0", "unknown", Some("-1"), false);
        add_dev("docker0", "down", Some("-1"), false);
        add_dev("veth1a2b", "up", Some("10000"), false);
        add_dev("ifb0", "up", Some("-1"), false);
        add_dev("teql0", "down", Some("-1"), false);
        add_dev("pppoe-wan", "up", Some("-1"), false);
        add_dev("mini-olt", "up", Some("-1"), false);
        add_dev("dummy0", "down", Some("-1"), false);

        let board = BoardCapabilities::g100p_17n6();
        let resp = handle_services_netports(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = resp_body(&resp);

        assert!(!body.contains(r#""speed":"-1""#), "raw -1 leaked: {body}");
        assert!(
            body.contains(r#"{"name":"lan1","operstate":"up","address":"02:aa:bb:cc:dd:ee","speed":"2500","mtu":"1500","is_virtual":false}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"lan2","operstate":"down","address":"02:aa:bb:cc:dd:ee","speed":"","mtu":"1500","is_virtual":false}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"pon","operstate":"up","address":"02:aa:bb:cc:dd:ee","speed":"","mtu":"1500","is_virtual":false}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"fttr0","operstate":"up","address":"02:aa:bb:cc:dd:ee","speed":"","mtu":"1500","is_virtual":false}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"zte-mld0","operstate":"up","address":"02:aa:bb:cc:dd:ee","speed":"","mtu":"1500","is_virtual":false}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"phy0-ap0","operstate":"up","address":"02:aa:bb:cc:dd:ee","speed":"","mtu":"1500","is_virtual":false}"#),
            "{body}"
        );
        for vname in [
            "lo", "br-lan", "gre0", "gretap0", "ip6gre0", "ip6tnl0", "tunl0", "sit0", "erspan0",
            "xfrm0", "wg0", "docker0", "veth1a2b", "ifb0", "teql0", "pppoe-wan", "mini-olt",
            "dummy0",
        ] {
            let needle = format!(r#""name":"{vname}""#);
            assert!(body.contains(&needle), "missing {vname} in {body}");
            assert!(
                is_virtual_netport(vname, &net.join(vname)),
                "{vname} must be virtual"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
