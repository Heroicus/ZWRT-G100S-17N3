// SPDX-License-Identifier: GPL-2.0-only
//! M3 Clients (`/api/clients{,/list,/policy,/groups,/{mac}/detail,/{mac}/woe,/{mac}/action}`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use zte_sqm_ctl::hw_slots::{kbps_to_bit_s, HwRateSlotManager};
use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str, parse_weekdays_mask};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::backend::handle_traffic_limits_set;
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::json::{extract_json_value_raw, parse_json_str_map_with};
use crate::infra::sys::write_file_atomic;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    build_read_receipt, build_write_receipt, canonical_uci_ref, clean_tsv_cell,
    extract_json_string_array, find_json_array_body, fnv1a_64_hex, is_live_openwrt_host,
    is_valid_uci_section, is_valid_uci_value, load_tsv_map, load_tsv_rows, parse_conntrack_rows,
    parse_uci_file, run_uci, run_uci_quiet, run_uci_set_kv, save_tsv_map, save_tsv_rows,
    spawn_detached, split_json_array_objects, write_board_header, UciSection,
};

// ============================================================================
// M3 Clients (`/api/clients*`)
// ============================================================================

fn mac_hex12(mac_bytes: &[u8; 6]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
    )
}

#[derive(Clone, Debug)]
pub(super) struct ClientEntry {
    pub(super) mac: String,
    ip: String,
    hostname: String,
    dhcp_hostname: String,
    note: String,
    groups: Vec<String>,
    pub(super) interface: String,
    pub(super) access_type: String,
    pub(super) band: String,
    pub(super) connection: String,
    pub(super) via_mesh: bool,
    pub(super) mesh_node: String,
    pub(super) is_mesh_node: bool,
    pub(super) mesh_node_model: String,
    pub(super) mesh_node_role: String,
    pub(super) ap_mac: String,
    pub(super) parent_mac: String,
    pub(super) port_label: String,
    pub(super) online: bool,
    lease_expiry: u64,
    active_conns: u64,
    hw_offload_conns: u64,
    upload_bit_s: u64,
    download_bit_s: u64,
    rx_bit_s: u64,
    tx_bit_s: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    hw_slot_index: Option<u8>,
    blocked: bool,
    static_bound: bool,
    static_ip: String,
    pub(super) signal_dbm: Option<i32>,
    noise_dbm: Option<i32>,
    snr: Option<i32>,
    rx_rate_mbps: Option<f64>,
    tx_rate_mbps: Option<f64>,
    pub(super) wifi_standard: String,
    mld_sta: bool,
    vendor: String,
    device_model: String,
    os_hint: String,
    device_category: String,
    name_source: String,
    randomized_mac: bool,
}

pub const CLIENT_META_REL_PATH: &str = "/etc/ferro/client-meta.json";
static CLIENT_META_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientGroupRecord {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
    pub note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientMetaStore {
    pub groups: Vec<ClientGroupRecord>,
    pub notes: BTreeMap<String, String>,
}

pub fn load_client_meta(sysroot: Option<&Path>) -> ClientMetaStore {
    let path = resolve_in_sysroot(sysroot, CLIENT_META_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return ClientMetaStore::default();
    };
    let mut store = ClientMetaStore::default();
    if let Some(arr_body) = find_json_array_body(&raw, "groups") {
        for obj in split_json_array_objects(arr_body) {
            let name = extract_json_string(obj, "name").unwrap_or_default();
            if name.trim().is_empty() {
                continue;
            }
            let id = extract_json_string(obj, "id")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name.trim())));
            let note = extract_json_string(obj, "note").unwrap_or_default();
            let mut members: Vec<String> = Vec::new();
            if let Some(raw_m) = extract_json_string_array(obj, "members") {
                for m in raw_m {
                    if let Some(mb) = parse_mac_str(&m) {
                        let norm = format_mac_str(&mb);
                        if !members.contains(&norm) {
                            members.push(norm);
                        }
                    }
                }
            }
            store.groups.push(ClientGroupRecord {
                id,
                name,
                members,
                note,
            });
        }
    }
    if let Some(notes_obj) = crate::zmesh::extract_json_object_raw(&raw, "notes")
        .or_else(|| crate::zmesh::extract_json_object_raw(&raw, "remarks"))
    {
        store.notes = parse_json_str_map_with(&notes_obj, |k| {
            parse_mac_str(k)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or_else(|| k.to_ascii_lowercase())
        });
    }
    store
}

pub fn save_client_meta(
    sysroot: Option<&Path>,
    store: &ClientMetaStore,
) -> Result<(), String> {
    let path = resolve_in_sysroot(sysroot, CLIENT_META_REL_PATH);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create client-meta dir failed: {e}"))?;
    }
    let mut w = JsonWriter::with_capacity(512 + store.groups.len() * 128 + store.notes.len() * 48);
    w.begin_obj();
    w.key_arr("groups");
    for g in &store.groups {
        w.begin_obj();
        w.kv_str("id", &g.id);
        w.kv_str("name", &g.name);
        w.key_arr("members");
        for m in &g.members {
            w.val_str(m);
        }
        w.end_arr();
        w.kv_str("note", &g.note);
        w.end_obj();
    }
    w.end_arr();
    w.key_obj("notes");
    for (mac, nick) in &store.notes {
        w.kv_str(mac, nick);
    }
    w.end_obj();
    w.end_obj();
    write_file_atomic(&path, &w.into_string())
        .map_err(|e| format!("atomic write client-meta.json failed: {e}"))
}

/// Extract all valid MAC addresses from BOTH `option mac` and `list mac` in a UCI section.
fn uci_section_macs(sec: &UciSection) -> Vec<[u8; 6]> {
    let mut out = Vec::new();
    let mut push_raw = |raw: &str| {
        for tok in raw.split_ascii_whitespace() {
            if let Some(mb) = parse_mac_str(tok) {
                if !out.contains(&mb) {
                    out.push(mb);
                }
            }
        }
    };
    if let Some(opt_m) = sec.opt("mac") {
        push_raw(opt_m);
    }
    if let Some(list_m) = sec.lists.get("mac") {
        for item in list_m {
            push_raw(item);
        }
    }
    out
}

/// RFC 1123 ASCII hostname check (safe for dnsmasq `dhcp-host` `option name`).
fn is_valid_rfc1123_hostname(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 63 {
        return false;
    }
    let b = t.as_bytes();
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn is_lan_neighbor_dev(dev: &str) -> bool {
    let d = dev.trim();
    if d.is_empty() {
        return true;
    }
    if d == "lo"
        || d.starts_with("pon")
        || d.starts_with("pppoe-")
        || d.starts_with("wan")
        || d.starts_with("sit")
        || d.starts_with("gre")
        || d.starts_with("xfrm")
        || d.starts_with("wg")
    {
        return false;
    }
    d == "br-lan"
        || d.starts_with("lan")
        || d.starts_with("eth")
        || d.starts_with("phy")
        || d.starts_with("wl")
        || d.starts_with("ra")
        || d.starts_with("zte-mld")
}

fn is_usable_lan_neighbor_ip(ip: &str) -> bool {
    let s = ip.trim();
    if s.is_empty() {
        return false;
    }
    if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        let segs = v6.segments();
        return !v6.is_loopback()
            && !v6.is_unspecified()
            && !v6.is_multicast()
            && (segs[0] & 0xffc0) != 0xfe80;
    }
    if let Ok(v4) = s.parse::<std::net::Ipv4Addr>() {
        return !v4.is_loopback()
            && !v4.is_unspecified()
            && !v4.is_multicast()
            && !v4.is_link_local();
    }
    false
}

/// Merge live IPv4/IPv6 neighbors into `by_mac`, filling IPs for existing entries and
/// discovering IPv6-only wired (or wireless) LAN clients whose MAC is not yet present.
fn merge_neighbors_into_clients(
    by_mac: &mut BTreeMap<String, ClientEntry>,
    neighbors: Vec<crate::live_hw::LiveNeighbor>,
) -> bool {
    let mut discovered = false;
    for nb in neighbors {
        let Some(mb) = parse_mac_str(&nb.mac) else {
            continue;
        };
        if mb == [0u8; 6] {
            continue;
        }
        let norm = format_mac_str(&mb);
        let online_state = matches!(nb.state.as_str(), "REACHABLE" | "DELAY" | "PROBE");
        let valid_state = online_state || nb.state == "STALE";
        let usable_ip = is_usable_lan_neighbor_ip(&nb.ip);
        if let Some(e) = by_mac.get_mut(&norm) {
            if e.ip.is_empty() && usable_ip {
                e.ip = nb.ip;
            }
            if online_state {
                e.online = true;
            }
        } else if valid_state && usable_ip && is_lan_neighbor_dev(&nb.device) {
            let iface = if nb.device.is_empty() {
                "br-lan".to_string()
            } else {
                nb.device
            };
            let access = if iface.starts_with("phy")
                || iface.starts_with("wl")
                || iface.starts_with("ra")
                || iface.starts_with("zte-mld")
            {
                "wifi"
            } else {
                "wired"
            };
            by_mac.insert(
                norm.clone(),
                new_client_entry(norm, nb.ip, String::new(), iface, access, online_state, 0),
            );
            discovered = true;
        }
    }
    discovered
}

fn infer_band_from_interface(iface: &str) -> &'static str {
    let lo = iface.trim().to_ascii_lowercase();
    if lo.is_empty() {
        return "";
    }
    if let Some(rest) = lo.strip_prefix("mesh-") {
        return match rest {
            "6g" => "6G",
            "5g" => "5G",
            "2g" | "2.4g" | "24g" => "2.4G",
            _ => "",
        };
    }
    if let Some(rest) = lo.strip_prefix("phy") {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let phy_idx = &rest[..digits_end];
        let after_num = &rest[digits_end..];
        if let Some(after_dot) = after_num.strip_prefix('.') {
            let band_tok = after_dot.split('-').next().unwrap_or("");
            return match band_tok {
                "0" => "2.4G",
                "1" => "5G",
                "2" => "6G",
                _ => "",
            };
        }
        return match phy_idx {
            "0" => "2.4G",
            "1" => "5G",
            "2" => "6G",
            _ => "",
        };
    }
    if lo.starts_with("radio2") || lo.starts_with("wlan2") {
        return "6G";
    }
    if lo.starts_with("radio1")
        || lo.starts_with("wlan1")
        || lo.starts_with("rax")
        || lo.starts_with("ra1")
    {
        return "5G";
    }
    if lo.starts_with("radio0") || lo.starts_with("wlan0") || lo.starts_with("ra0") {
        return "2.4G";
    }
    ""
}

fn canonical_mesh_wifi_spec(band_raw: &str) -> (&'static str, &'static str, &'static str) {
    match crate::zmesh::normalize_mesh_band(band_raw) {
        "2.4G" => ("mesh-2g", "2.4G", "mesh_2g"),
        "5G" => ("mesh-5g", "5G", "mesh_5g"),
        "6G" => ("mesh-6g", "6G", "mesh_6g"),
        _ => ("mesh-wifi", "", "mesh_wifi"),
    }
}

fn canonical_local_connection(is_wifi: bool, mld_sta: bool, band: &str) -> &'static str {
    if !is_wifi {
        return "wired";
    }
    if mld_sta {
        return "wifi_mlo";
    }
    match crate::zmesh::normalize_mesh_band(band) {
        "2.4G" => "wifi_2g",
        "5G" => "wifi_5g",
        "6G" => "wifi_6g",
        _ => "wifi",
    }
}

fn new_client_entry(mac: String, ip: String, hostname: String, interface: String, access_type: &str, online: bool, lease_expiry: u64) -> ClientEntry {
    ClientEntry {
        mac,
        ip,
        dhcp_hostname: hostname.clone(),
        hostname,
        note: String::new(),
        groups: Vec::new(),
        interface,
        access_type: access_type.to_string(),
        band: String::new(),
        connection: String::new(),
        via_mesh: false,
        mesh_node: String::new(),
        is_mesh_node: false,
        mesh_node_model: String::new(),
        mesh_node_role: String::new(),
        ap_mac: String::new(),
        parent_mac: String::new(),
        port_label: String::new(),
        online,
        lease_expiry,
        active_conns: 0,
        hw_offload_conns: 0,
        upload_bit_s: 0,
        download_bit_s: 0,
        rx_bit_s: 0,
        tx_bit_s: 0,
        rx_bytes: 0,
        tx_bytes: 0,
        hw_slot_index: None,
        blocked: false,
        static_bound: false,
        static_ip: String::new(),
        signal_dbm: None,
        noise_dbm: None,
        snr: None,
        rx_rate_mbps: None,
        tx_rate_mbps: None,
        wifi_standard: String::new(),
        mld_sta: false,
        vendor: String::new(),
        device_model: String::new(),
        os_hint: String::new(),
        device_category: String::new(),
        name_source: String::new(),
        randomized_mac: false,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ManagedMeshNodeInfo {
    model: String,
    role: String,
    backhaul_port: String,
    backhaul_type: String,
}

fn extract_top_json_string(obj: &str, key: &str) -> Option<String> {
    let raw = extract_json_value_raw(obj, key)?;
    let mut chars = raw.strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_top_json_bool(obj: &str, key: &str) -> Option<bool> {
    match extract_json_value_raw(obj, key)? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_managed_mesh_nodes_json(raw_nodes_result: &str) -> BTreeMap<String, ManagedMeshNodeInfo> {
    let mut out = BTreeMap::new();
    let Some(arr_body) = find_json_array_body(raw_nodes_result, "nodes") else {
        return out;
    };
    for obj in split_json_array_objects(arr_body) {
        let explicit_managed = extract_top_json_bool(obj, "managed");
        let is_managed = match explicit_managed {
            Some(b) => b,
            None => {
                extract_top_json_bool(obj, "enrolled").unwrap_or(false)
                    || extract_top_json_bool(obj, "wsc_m2_sent").unwrap_or(false)
                    || extract_top_json_bool(obj, "ssh_managed").unwrap_or(false)
                    || extract_top_json_bool(obj, "encrypted_ready").unwrap_or(false)
            }
        };
        if !is_managed {
            continue;
        }
        let mac_raw = extract_top_json_string(obj, "al_mac")
            .or_else(|| extract_top_json_string(obj, "mac"))
            .unwrap_or_default();
        let Some(mb) = parse_mac_str(&mac_raw) else {
            continue;
        };
        if mb == [0u8; 6] || mb == [0xff; 6] {
            continue;
        }
        let mac = format_mac_str(&mb);
        let model = extract_top_json_string(obj, "model")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let role = extract_top_json_string(obj, "role")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "agent".to_string());
        let backhaul_port = extract_top_json_string(obj, "backhaul_port")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let backhaul_type = extract_top_json_string(obj, "backhaul_type")
            .or_else(|| extract_top_json_string(obj, "backhaul"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        out.insert(
            mac,
            ManagedMeshNodeInfo {
                model,
                role,
                backhaul_port,
                backhaul_type,
            },
        );
    }
    out
}

fn fetch_managed_mesh_nodes(sysroot: Option<&Path>) -> BTreeMap<String, ManagedMeshNodeInfo> {
    if let Some(root) = sysroot {
        let raw = crate::zmesh::zmesh_rpc_call(Some(root), "zmesh.nodes.list", None, 400)
            .ok()
            .or_else(|| {
                let s = fs::read_to_string(root.join("tmp/zmesh_nodes.json")).ok()?;
                let t = s.trim();
                (t.starts_with('{') && t.ends_with('}')).then(|| t.to_string())
            });
        return raw
            .as_deref()
            .map(parse_managed_mesh_nodes_json)
            .unwrap_or_default();
    }
    static CACHE: OnceLock<Mutex<(u64, BTreeMap<String, ManagedMeshNodeInfo>)>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new((0, BTreeMap::new())));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != 0 && now.saturating_sub(g.0) < 3000 {
            return g.1.clone();
        }
    }
    let fresh = if Path::new(crate::zmesh::ZMESH_SOCK_PATH).exists() {
        crate::zmesh::zmesh_rpc_call(None, "zmesh.nodes.list", None, 400)
            .ok()
            .as_deref()
            .map(parse_managed_mesh_nodes_json)
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    g.0 = monotonic_ms().max(1);
    g.1 = fresh.clone();
    fresh
}

const MAX_CLIENT_CT_SCAN_LINES: usize = 4096;
const MAX_TRACKED_CLIENT_FLOWS: usize = 4096;
const MAX_TRACKED_CLIENT_MACS: usize = 256;
const MAX_SYSROOT_RATE_TRACKERS: usize = 16;
const MIN_CLIENT_RATE_WINDOW_MS: u64 = 500;
const MAX_CLIENT_RATE_WINDOW_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum ClientFlowAddr {
    V4(u32),
    V6(u128),
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct ClientFlowKey {
    proto: u8,
    src_ip: ClientFlowAddr,
    sport: u16,
    dst_ip: ClientFlowAddr,
    dport: u16,
}

#[derive(Default)]
struct ClientRateTracker {
    last_sample_ms: u64,
    ct_baselined: bool,
    prev_ft: HashMap<String, (u64, u64)>,
    prev_ct: HashMap<ClientFlowKey, (u64, u64)>,
    last_rates: HashMap<String, (u64, u64)>,
}

fn parse_client_ip_addr(raw: &str) -> Option<ClientFlowAddr> {
    let s = raw.trim();
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        Some(ClientFlowAddr::V4(u32::from(v4)))
    } else if let Ok(v6) = s.parse::<Ipv6Addr>() {
        Some(ClientFlowAddr::V6(u128::from(v6)))
    } else {
        None
    }
}

fn parse_client_flowtable_line(line: &str) -> Option<(String, u64, u64)> {
    let mut mac_opt: Option<String> = None;
    let mut tx_bytes = 0u64;
    let mut rx_bytes = 0u64;
    let mut has_totals = false;
    let mut record_kind: Option<&str> = None;
    for tok in line.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("client_mac=") {
            if let Some(mb) = parse_mac_str(v) {
                if mb != [0u8; 6] {
                    mac_opt = Some(format_mac_str(&mb));
                }
            }
        } else if let Some(v) = tok.strip_prefix("total_upload_bytes=") {
            tx_bytes = v.parse::<u64>().unwrap_or(0);
            has_totals = true;
        } else if let Some(v) = tok.strip_prefix("total_download_bytes=") {
            rx_bytes = v.parse::<u64>().unwrap_or(0);
            has_totals = true;
        } else if let Some(v) = tok.strip_prefix("record=") {
            record_kind = Some(v);
        }
    }
    if record_kind.is_some_and(|r| r != "mac") || !has_totals {
        return None;
    }
    Some((mac_opt?, rx_bytes, tx_bytes))
}

fn parse_client_conntrack_line(
    line: &str,
    skip_offloaded: bool,
) -> Option<(ClientFlowKey, Option<ClientFlowAddr>, Option<ClientFlowAddr>, u64, u64)> {
    if skip_offloaded && (line.contains("[OFFLOAD]") || line.contains("[HW_OFFLOAD]")) {
        return None;
    }
    let mut toks = line.split_ascii_whitespace();
    let family = toks.next()?;
    let is_v6 = match family {
        "ipv4" => false,
        "ipv6" => true,
        _ => return None,
    };
    let _fam_num = toks.next()?;
    let proto_name = toks.next()?;
    let proto = match proto_name {
        "tcp" => 6u8,
        "udp" => 17u8,
        "icmp" => 1u8,
        "icmpv6" => 58u8,
        _ => toks.next()?.parse::<u8>().unwrap_or(0),
    };

    let mut src_ip: Option<ClientFlowAddr> = None;
    let mut dst_ip: Option<ClientFlowAddr> = None;
    let mut reply_src_ip: Option<ClientFlowAddr> = None;
    let mut reply_dst_ip: Option<ClientFlowAddr> = None;
    let mut sport = 0u16;
    let mut dport = 0u16;
    let mut have_sport = false;
    let mut have_dport = false;
    let mut orig_bytes: Option<u64> = None;
    let mut reply_bytes = 0u64;
    let mut in_reply = false;

    let parse_addr = |v: &str| -> Option<ClientFlowAddr> {
        if is_v6 {
            v.parse::<Ipv6Addr>()
                .ok()
                .map(|ip| ClientFlowAddr::V6(u128::from(ip)))
        } else {
            v.parse::<Ipv4Addr>()
                .ok()
                .map(|ip| ClientFlowAddr::V4(u32::from(ip)))
        }
    };

    for tok in line.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("src=") {
            if src_ip.is_none() {
                src_ip = parse_addr(v);
            } else {
                in_reply = true;
                if reply_src_ip.is_none() {
                    reply_src_ip = parse_addr(v);
                }
            }
        } else if let Some(v) = tok.strip_prefix("dst=") {
            if !in_reply && dst_ip.is_none() {
                dst_ip = parse_addr(v);
            } else if in_reply && reply_dst_ip.is_none() {
                reply_dst_ip = parse_addr(v);
            }
        } else if let Some(v) = tok.strip_prefix("sport=") {
            if !in_reply && !have_sport {
                sport = v.parse::<u16>().unwrap_or(0);
                have_sport = true;
            }
        } else if let Some(v) = tok.strip_prefix("dport=") {
            if !in_reply && !have_dport {
                dport = v.parse::<u16>().unwrap_or(0);
                have_dport = true;
            }
        } else if let Some(v) = tok.strip_prefix("bytes=") {
            let b = v.parse::<u64>().unwrap_or(0);
            if !in_reply && orig_bytes.is_none() {
                orig_bytes = Some(b);
            } else if in_reply {
                reply_bytes = b;
            }
        }
    }

    Some((
        ClientFlowKey {
            proto,
            src_ip: src_ip?,
            sport,
            dst_ip: dst_ip?,
            dport,
        },
        reply_src_ip,
        reply_dst_ip,
        orig_bytes.unwrap_or(0),
        reply_bytes,
    ))
}

impl ClientRateTracker {
    fn sample_at(
        &mut self,
        sysroot: Option<&Path>,
        by_mac: &mut BTreeMap<String, ClientEntry>,
        now_ms: u64,
    ) {
        let mut ip_to_mac: HashMap<ClientFlowAddr, String> = HashMap::new();
        for (mac, entry) in by_mac.iter() {
            if let Some(addr) = parse_client_ip_addr(&entry.ip) {
                ip_to_mac.insert(addr, mac.clone());
            }
        }

        // 1. Read per-MAC offloaded byte totals from `/proc/net/nf_flowtable_clients` when available
        let ft_path = resolve_in_sysroot(sysroot, "/proc/net/nf_flowtable_clients");
        let mut cur_ft: HashMap<String, (u64, u64)> = HashMap::new();
        let ft_present = match fs::read_to_string(&ft_path) {
            Ok(raw) => {
                for line in raw.lines() {
                    if cur_ft.len() >= MAX_TRACKED_CLIENT_MACS {
                        break;
                    }
                    if let Some((mac, rx_b, tx_b)) = parse_client_flowtable_line(line) {
                        cur_ft.insert(mac, (rx_b, tx_b));
                    }
                }
                true
            }
            Err(_) => false,
        };

        // 2. Read bounded `/proc/net/nf_conntrack` byte counters (skipping offloaded flows when
        //    `nf_flowtable_clients` is present so offloaded bytes are never double-counted)
        let mut cur_ct: HashMap<ClientFlowKey, (u64, u64)> = HashMap::new();
        let mut ct_totals_by_mac: HashMap<String, (u64, u64)> = HashMap::new();
        let mut ct_flow_owners: Vec<(ClientFlowKey, String, bool, u64, u64)> = Vec::new();
        if !ip_to_mac.is_empty() {
            let ct_path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
            if let Ok(file) = fs::File::open(&ct_path) {
                let mut reader = BufReader::new(file);
                let mut line = String::new();
                let mut scanned = 0usize;
                loop {
                    line.clear();
                    let Ok(n) = reader.read_line(&mut line) else {
                        break;
                    };
                    if n == 0 || scanned >= MAX_CLIENT_CT_SCAN_LINES {
                        break;
                    }
                    scanned += 1;
                    if n > 4096 {
                        continue;
                    }
                    let Some((key, reply_src, reply_dst, orig_b, reply_b)) =
                        parse_client_conntrack_line(&line, ft_present)
                    else {
                        continue;
                    };
                    let src_m = ip_to_mac.get(&key.src_ip);
                    let dst_m = ip_to_mac.get(&key.dst_ip);
                    let (client_mac, client_is_orig) = match (src_m, dst_m) {
                        (Some(_), Some(_)) => continue, // intra-LAN client-to-client
                        (Some(m), None) => (m, true),
                        (None, Some(m)) => (m, false),
                        (None, None) => {
                            let rs = reply_src.and_then(|a| ip_to_mac.get(&a));
                            let rd = reply_dst.and_then(|a| ip_to_mac.get(&a));
                            match (rs, rd) {
                                (Some(_), Some(_)) => continue,
                                (Some(m), None) => (m, false),
                                (None, Some(m)) => (m, true),
                                (None, None) => continue,
                            }
                        }
                    };
                    let (rx_b, tx_b) = if client_is_orig {
                        (reply_b, orig_b)
                    } else {
                        (orig_b, reply_b)
                    };
                    let tot = ct_totals_by_mac.entry(client_mac.clone()).or_insert((0, 0));
                    tot.0 = tot.0.saturating_add(rx_b);
                    tot.1 = tot.1.saturating_add(tx_b);
                    if cur_ct.len() < MAX_TRACKED_CLIENT_FLOWS {
                        cur_ct.insert(key, (orig_b, reply_b));
                        ct_flow_owners.push((key, client_mac.clone(), client_is_orig, orig_b, reply_b));
                    }
                }
            }
        }

        // 3. Compute windowed live bit/s across polls (preserving cached rates if polled < 500ms apart)
        let elapsed_ms = now_ms.saturating_sub(self.last_sample_ms);
        if self.last_sample_ms == 0 || elapsed_ms >= MIN_CLIENT_RATE_WINDOW_MS {
            if self.last_sample_ms != 0 && elapsed_ms <= MAX_CLIENT_RATE_WINDOW_MS {
                let mut deltas: HashMap<String, (u64, u64)> = HashMap::new();
                for (mac, &(rx_b, tx_b)) in &cur_ft {
                    if let Some(&(prx, ptx)) = self.prev_ft.get(mac) {
                        let drx = if rx_b >= prx { rx_b - prx } else { rx_b };
                        let dtx = if tx_b >= ptx { tx_b - ptx } else { tx_b };
                        if drx > 0 || dtx > 0 {
                            let d = deltas.entry(mac.clone()).or_insert((0, 0));
                            d.0 = d.0.saturating_add(drx);
                            d.1 = d.1.saturating_add(dtx);
                        }
                    }
                }
                if self.ct_baselined {
                    for (key, mac, client_is_orig, orig_b, reply_b) in &ct_flow_owners {
                        let (d_orig, d_reply) = match self.prev_ct.get(key) {
                            Some(&(po, pr)) => (
                                if *orig_b >= po { *orig_b - po } else { *orig_b },
                                if *reply_b >= pr { *reply_b - pr } else { *reply_b },
                            ),
                            None => (*orig_b, *reply_b),
                        };
                        let (drx, dtx) = if *client_is_orig {
                            (d_reply, d_orig)
                        } else {
                            (d_orig, d_reply)
                        };
                        if drx > 0 || dtx > 0 {
                            let d = deltas.entry(mac.clone()).or_insert((0, 0));
                            d.0 = d.0.saturating_add(drx);
                            d.1 = d.1.saturating_add(dtx);
                        }
                    }
                }
                self.last_rates.clear();
                for (mac, (drx, dtx)) in deltas.into_iter().take(MAX_TRACKED_CLIENT_MACS) {
                    let rx_bps = drx.saturating_mul(8_000) / elapsed_ms;
                    let tx_bps = dtx.saturating_mul(8_000) / elapsed_ms;
                    self.last_rates.insert(mac, (rx_bps, tx_bps));
                }
            } else {
                self.last_rates.clear();
            }
            self.prev_ft = cur_ft.clone();
            self.prev_ct = cur_ct;
            self.ct_baselined = true;
            self.last_sample_ms = now_ms.max(1);
        }

        // 4. Populate observed byte totals & live bitrates onto each ClientEntry
        for (mac, entry) in by_mac.iter_mut() {
            let (ft_rx, ft_tx) = cur_ft.get(mac).copied().unwrap_or((0, 0));
            let (ct_rx, ct_tx) = ct_totals_by_mac.get(mac).copied().unwrap_or((0, 0));
            entry.rx_bytes = ft_rx.saturating_add(ct_rx);
            entry.tx_bytes = ft_tx.saturating_add(ct_tx);
            if let Some(&(rx_bps, tx_bps)) = self.last_rates.get(mac) {
                entry.rx_bit_s = rx_bps;
                entry.tx_bit_s = tx_bps;
            }
        }
    }
}

fn populate_client_live_throughput(
    sysroot: Option<&Path>,
    by_mac: &mut BTreeMap<String, ClientEntry>,
    now_ms: u64,
) {
    match sysroot {
        None => {
            static LIVE_TRACKER: OnceLock<Mutex<ClientRateTracker>> = OnceLock::new();
            let mtx = LIVE_TRACKER.get_or_init(|| Mutex::new(ClientRateTracker::default()));
            let mut tracker = mtx.lock().unwrap_or_else(|e| e.into_inner());
            tracker.sample_at(None, by_mac, now_ms);
        }
        Some(root) => {
            static SYSROOT_TRACKERS: OnceLock<Mutex<BTreeMap<PathBuf, ClientRateTracker>>> =
                OnceLock::new();
            let mtx = SYSROOT_TRACKERS.get_or_init(|| Mutex::new(BTreeMap::new()));
            let mut map = mtx.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_SYSROOT_RATE_TRACKERS && !map.contains_key(root) {
                map.clear();
            }
            let tracker = map.entry(root.to_path_buf()).or_default();
            tracker.sample_at(Some(root), by_mac, now_ms);
        }
    }
}

pub(super) fn collect_clients(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
) -> (Vec<ClientEntry>, bool) {
    let mut by_mac: BTreeMap<String, ClientEntry> = BTreeMap::new();
    let mut any_source = false;

    // 1. Parse /tmp/dhcp.leases: "<expiry> <mac> <ip> <hostname> <client_id>"
    let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
    if let Ok(raw) = fs::read_to_string(&leases_path) {
        any_source = true;
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[1]) else {
                continue;
            };
            let mac = format_mac_str(&mac_bytes);
            let expiry = toks[0].parse::<u64>().unwrap_or(0);
            let ip = toks[2].to_string();
            let hostname = if toks[3] == "*" || toks[3] == "-" {
                String::new()
            } else {
                toks[3].to_string()
            };
            by_mac.insert(
                mac.clone(),
                new_client_entry(mac, ip, hostname, "br-lan".to_string(), "wired", false, expiry),
            );
        }
    }

    // 1b. Fetch live IPv4/IPv6 neighbors upfront so `/proc/net/arp` flags=0x2 (which Linux sets
    //     for STALE entries too) does not falsely resurrect offline devices.
    let neighbors = crate::live_hw::fetch_ip_neighbors(sysroot);
    let mut active_nb_ips: BTreeSet<String> = BTreeSet::new();
    let mut stale_nb_ips: BTreeSet<String> = BTreeSet::new();
    for nb in &neighbors {
        if nb.family == "ipv4" && !nb.ip.is_empty() {
            if matches!(nb.state.as_str(), "REACHABLE" | "DELAY" | "PROBE") {
                active_nb_ips.insert(nb.ip.clone());
            } else if matches!(nb.state.as_str(), "STALE" | "FAILED" | "INCOMPLETE") {
                stale_nb_ips.insert(nb.ip.clone());
            }
        }
    }
    stale_nb_ips.retain(|ip| !active_nb_ips.contains(ip));

    // 2. Parse /proc/net/arp: "<ip> <hwtype> <flags> <mac> <mask> <device>"
    let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
    if let Ok(raw) = fs::read_to_string(&arp_path) {
        any_source = true;
        for line in raw.lines().skip(1) {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 6 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[3]) else {
                continue;
            };
            if mac_bytes == [0u8; 6] {
                continue;
            }
            let mac = format_mac_str(&mac_bytes);
            let iface = toks[5].to_string();
            if !is_lan_neighbor_dev(&iface) {
                continue;
            }
            let flags = u32::from_str_radix(toks[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let arp_complete = (flags & 0x2) != 0;
            let reachable = arp_complete && !stale_nb_ips.contains(toks[0]);
            if !arp_complete && !by_mac.contains_key(&mac) {
                continue;
            }
            let access = if iface.starts_with("phy")
                || iface.starts_with("wl")
                || iface.starts_with("ra")
                || iface.starts_with("zte-mld")
            {
                "wifi"
            } else {
                "wired"
            };
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| {
                new_client_entry(
                    mac,
                    toks[0].to_string(),
                    String::new(),
                    iface.clone(),
                    access,
                    reachable,
                    0,
                )
            });
            if entry.ip.is_empty() {
                entry.ip = toks[0].to_string();
            }
            if reachable {
                entry.interface = iface;
                entry.access_type = access.to_string();
                entry.online = true;
            }
        }
    }

    // 3. Join conntrack active / HW-offloaded flow counts by client IP
    let (conns, _, ct_present) = parse_conntrack_rows(sysroot, 1024);
    if ct_present {
        any_source = true;
        let mut ip_stats: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for c in &conns {
            if !c.src.is_empty() {
                let e = ip_stats.entry(c.src.clone()).or_insert((0, 0));
                e.0 += 1;
                if c.hw_offload {
                    e.1 += 1;
                }
            }
        }
        for c in by_mac.values_mut() {
            if let Some((tot, hw)) = ip_stats.get(&c.ip) {
                c.active_conns = *tot;
                c.hw_offload_conns = *hw;
                if *tot > 0 {
                    c.online = true;
                }
            }
        }
    }

    // 4. Join live 32-slot HW rate-limit manager (config overlay only — never fabricates online status)
    {
        let mgr = hw_slots.lock().unwrap();
        for slot in mgr.entries() {
            let mac = format_mac_str(&slot.mac);
            let has_limit = slot.up_kbps > 0 || slot.down_kbps > 0 || slot.slot.is_some();
            if let Some(entry) = by_mac.get_mut(&mac) {
                entry.upload_bit_s = kbps_to_bit_s(slot.up_kbps);
                entry.download_bit_s = kbps_to_bit_s(slot.down_kbps);
                entry.hw_slot_index = slot.slot;
            } else if has_limit {
                let mut entry = new_client_entry(
                    mac.clone(),
                    String::new(),
                    String::new(),
                    "br-lan".to_string(),
                    "wired",
                    false,
                    0,
                );
                entry.upload_bit_s = kbps_to_bit_s(slot.up_kbps);
                entry.download_bit_s = kbps_to_bit_s(slot.down_kbps);
                entry.hw_slot_index = slot.slot;
                by_mac.insert(mac, entry);
            }
        }
    }

    // 5. Join blocked MAC state (TSV + persistent `/etc/config/firewall` & `/etc/config/sqm-npu`),
    //    UCI `/etc/config/dhcp` static host bindings, and client renames
    let blocks = load_tsv_map(&tx_state_dir.join("client_blocks.tsv"));
    for (mac, flag) in &blocks {
        if flag == "blocked" {
            if let Some(e) = by_mac.get_mut(mac) {
                e.blocked = true;
            }
        }
    }

    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    for sec in fw_uci.iter().filter(|s| s.stype == "rule") {
        if !sec.opt_bool("enabled", true) {
            continue;
        }
        let target = sec.opt("target").unwrap_or("");
        if !target.eq_ignore_ascii_case("DROP") && !target.eq_ignore_ascii_case("REJECT") {
            continue;
        }
        let mut macs: Vec<&str> = Vec::new();
        if let Some(m) = sec.opt("src_mac") {
            macs.extend(m.split_ascii_whitespace());
        }
        if let Some(ml) = sec.lists.get("src_mac") {
            for item in ml {
                macs.extend(item.split_ascii_whitespace());
            }
        }
        for raw_m in macs {
            if let Some(mb) = parse_mac_str(raw_m) {
                let norm = format_mac_str(&mb);
                if let Some(e) = by_mac.get_mut(&norm) {
                    e.blocked = true;
                }
            }
        }
    }

    // 6. Join live Wi-Fi telemetry (local nl80211 / debugfs / WOE = true association;
    //    brforward FDB-only = forwarding hint only, never forces online or blocks Mesh roaming).
    let wifi_map = crate::live_hw::fetch_wifi_clients_map(sysroot);
    let mut local_wifi_macs: BTreeSet<String> = BTreeSet::new();
    if !wifi_map.is_empty() {
        any_source = true;
        for (mac, winfo) in wifi_map {
            let norm_mac = parse_mac_str(&mac)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or(mac);
            let default_if = if !winfo.ifname.is_empty() {
                winfo.ifname.clone()
            } else {
                "br-lan".to_string()
            };
            if winfo.is_wireless && !winfo.associated {
                // Bridge FDB-only hint: never synthesize phantom online stations or block remote Mesh telemetry.
                if let Some(e) = by_mac.get_mut(&norm_mac) {
                    if e.online && e.access_type == "wired" {
                        e.access_type = "wifi".to_string();
                        if !winfo.ifname.is_empty()
                            && (e.interface.is_empty() || e.interface == "br-lan")
                        {
                            e.interface = winfo.ifname;
                        }
                    }
                }
                continue;
            }
            let default_access = if winfo.is_wireless { "wifi" } else { "wired" };
            let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| {
                new_client_entry(
                    norm_mac.clone(),
                    String::new(),
                    String::new(),
                    default_if,
                    default_access,
                    winfo.associated,
                    0,
                )
            });
            if winfo.is_wireless && winfo.associated {
                local_wifi_macs.insert(norm_mac);
                e.access_type = "wifi".to_string();
                if !winfo.ifname.is_empty() {
                    e.interface = winfo.ifname;
                }
                e.online = true;
            }
            e.signal_dbm = winfo.signal_dbm;
            e.noise_dbm = winfo.noise_dbm;
            e.snr = winfo.snr;
            e.rx_rate_mbps = winfo.rx_rate_mbps;
            e.tx_rate_mbps = winfo.tx_rate_mbps;
            if !winfo.wifi_standard.is_empty() {
                e.wifi_standard = winfo.wifi_standard;
            }
            e.mld_sta = winfo.mld_sta;
        }
    }

    // 6a. Join remote Mesh / FTTR sub-node clients (Wi-Fi STAs and sub-node wired LAN clients)
    //     reported by `zmeshd` (`zmesh.nodes.list`) with canonical band/interface/node attribution.
    let mesh_client_map = crate::zmesh::fetch_mesh_remote_clients(sysroot);
    if !mesh_client_map.is_empty() {
        any_source = true;
        for (mac, rinfo) in mesh_client_map {
            let norm_mac = parse_mac_str(&mac)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or(mac);
            // Unmanaged discovered neighbor nodes never synthesize phantom entries
            // and never overwrite an existing local client's affiliation (`access_type`,
            // `interface`, `online`, or radio telemetry) to `mesh-*`.
            if !rinfo.managed_node {
                if let Some(e) = by_mac.get_mut(&norm_mac) {
                    if e.ip.is_empty() && !rinfo.ip.is_empty() {
                        e.ip = rinfo.ip.clone();
                    }
                    if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
                        e.hostname = rinfo.hostname.clone();
                    }
                }
                continue;
            }
            let node_ref = if !rinfo.node_al_mac.is_empty() {
                rinfo.node_al_mac.clone()
            } else {
                rinfo.node_id.clone()
            };
            let (mesh_if, norm_band, mesh_conn, access_str) = if rinfo.is_wireless {
                let (m_if, m_band, m_conn) = canonical_mesh_wifi_spec(&rinfo.band);
                (m_if, m_band, m_conn, "wifi")
            } else {
                ("mesh-eth", "", "mesh_eth", "wired")
            };
            let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| {
                new_client_entry(
                    norm_mac.clone(),
                    rinfo.ip.clone(),
                    rinfo.hostname.clone(),
                    mesh_if.to_string(),
                    access_str,
                    true,
                    0,
                )
            });
            if e.ip.is_empty() && !rinfo.ip.is_empty() {
                e.ip = rinfo.ip.clone();
            }
            if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
                e.hostname = rinfo.hostname.clone();
            }
            e.online = true;
            if !local_wifi_macs.contains(&norm_mac) {
                e.access_type = access_str.to_string();
                e.interface = mesh_if.to_string();
                e.band = norm_band.to_string();
                e.connection = mesh_conn.to_string();
                e.via_mesh = true;
                e.mesh_node = node_ref;
                e.parent_mac = rinfo.node_al_mac.clone();
                e.ap_mac = rinfo.bssid.clone();
                if !rinfo.port_label.is_empty() {
                    e.port_label = rinfo.port_label.clone();
                }
                if rinfo.is_wireless {
                    if rinfo.signal_dbm.is_some() {
                        e.signal_dbm = rinfo.signal_dbm;
                    }
                    if rinfo.rx_mbps.is_some() {
                        e.rx_rate_mbps = rinfo.rx_mbps;
                    }
                    if rinfo.tx_mbps.is_some() {
                        e.tx_rate_mbps = rinfo.tx_mbps;
                    }
                    if e.wifi_standard.is_empty() {
                        let pm = rinfo.phy_mode.to_ascii_lowercase();
                        e.wifi_standard = if pm.contains("eht") || pm.contains("11be") || pm.contains("wi-fi 7") {
                            "Wi-Fi 7".to_string()
                        } else if pm.contains("he") || pm.contains("11ax") || pm.contains("wi-fi 6") {
                            "Wi-Fi 6".to_string()
                        } else if pm.contains("vht") || pm.contains("11ac") || pm.contains("wi-fi 5") {
                            "Wi-Fi 5".to_string()
                        } else if pm.contains("ht") || pm.contains("11n") || pm.contains("wi-fi 4") {
                            "Wi-Fi 4".to_string()
                        } else if !rinfo.phy_mode.is_empty() {
                            rinfo.phy_mode.clone()
                        } else if norm_band == "6G" {
                            "Mesh 6G".to_string()
                        } else if norm_band == "5G" {
                            "Mesh 5G".to_string()
                        } else if norm_band == "2.4G" {
                            "Mesh 2.4G".to_string()
                        } else {
                            "Mesh Wi-Fi".to_string()
                        };
                    }
                }
            }
        }
    }

    // 6b. Merge live IPv4/IPv6 neighbors (fills IP for Wi-Fi/static clients and discovers IPv6-only LAN clients)
    if merge_neighbors_into_clients(&mut by_mac, neighbors) {
        any_source = true;
    }

    // 6c. Tag managed Mesh / FTTR sub-nodes whose MAC appears in the LAN client table
    let managed_nodes = fetch_managed_mesh_nodes(sysroot);
    for (mac, node) in &managed_nodes {
        if let Some(e) = by_mac.get_mut(mac) {
            e.is_mesh_node = true;
            e.mesh_node_model = node.model.clone();
            e.mesh_node_role = node.role.clone();
            e.access_type = "wired".to_string();
            let bh_port = node.backhaul_port.trim();
            if bh_port.len() >= 4 && bh_port[..4].eq_ignore_ascii_case("fttr") {
                e.interface = bh_port.to_string();
                if e.port_label.is_empty() {
                    e.port_label = "FTTR 光口".to_string();
                }
            } else if node.backhaul_type.eq_ignore_ascii_case("fttr") {
                e.interface = "fttr0".to_string();
                if e.port_label.is_empty() {
                    e.port_label = "FTTR 光口".to_string();
                }
            } else if e.port_label.is_empty() {
                e.port_label = "Mesh 节点".to_string();
            }
        }
    }

    // 6d. Verify br-lan non-Wi-Fi/non-Mesh clients against actual link-up wired bridge ports
    //     (`/sys/class/net/br-lan/brforward`) so disconnected Wi-Fi phones with lingering ARP
    //     caches (including long NPU reachable timers) never appear as online wired devices.
    if let Some(wired_ports) = crate::live_hw::fetch_bridge_wired_fdb(sysroot) {
        for (mac, e) in by_mac.iter_mut() {
            if local_wifi_macs.contains(mac) || e.via_mesh || e.is_mesh_node {
                continue;
            }
            let iface_lo = e.interface.to_ascii_lowercase();
            let iface_is_local_wifi = iface_lo.starts_with("phy")
                || iface_lo.starts_with("wl")
                || iface_lo.starts_with("ra")
                || iface_lo.starts_with("zte-mld");
            let check_br_lan =
                iface_lo.is_empty() || iface_lo == "br-lan" || iface_is_local_wifi;
            if !check_br_lan {
                continue;
            }
            if let Some(port_if) = wired_ports.get(mac) {
                e.interface = port_if.clone();
                e.access_type = "wired".to_string();
                e.online = true;
                if e.port_label.is_empty() {
                    e.port_label = crate::live_hw::format_wired_port_label(port_if);
                }
            } else {
                e.online = false;
            }
        }
    }

    let sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    for sec in sqm_uci.iter().filter(|s| s.stype == "mac_policy") {
        if !sec.opt_bool("enabled", true) {
            continue;
        }
        let is_block = sec.opt("mode") == Some("block")
            || sec.opt("action") == Some("block")
            || (sec.name.starts_with("ferro_blk_") && sec.opt("mode").is_none());
        if !is_block {
            continue;
        }
        if let Some(mb) = sec.opt("mac").and_then(parse_mac_str) {
            let norm = format_mac_str(&mb);
            if let Some(e) = by_mac.get_mut(&norm) {
                e.blocked = true;
            }
        }
    }

    // Read BOTH `option mac` AND `list mac` in `/etc/config/dhcp` so clients & services/dhcp align 100%
    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    for sec in dhcp_uci.iter().filter(|s| s.stype == "host") {
        for mac_bytes in uci_section_macs(sec) {
            let mac = format_mac_str(&mac_bytes);
            if let Some(e) = by_mac.get_mut(&mac) {
                if let Some(ip) = sec.opt("ip").filter(|s| !s.is_empty()) {
                    e.static_bound = true;
                    e.static_ip = ip.to_string();
                    if e.ip.is_empty() {
                        e.ip = ip.to_string();
                    }
                }
                if let Some(name) = sec.opt("name").filter(|s| !s.is_empty()) {
                    e.dhcp_hostname = name.to_string();
                    if e.hostname.is_empty() {
                        e.hostname = name.to_string();
                    }
                }
            }
        }
    }

    for row in load_tsv_rows(&tx_state_dir.join("static_leases.tsv")) {
        if row.len() >= 2 {
            if let Some(e) = by_mac.get_mut(&row[0]) {
                e.static_bound = true;
                e.static_ip = row[1].clone();
                if e.ip.is_empty() {
                    e.ip = row[1].clone();
                }
                if let Some(name) = row.get(2).filter(|s| !s.is_empty() && s.as_str() != "host") {
                    e.dhcp_hostname = name.clone();
                    e.hostname = name.clone();
                }
            }
        }
    }

    // Merge 5-tier LAN device identity (mDNS/SSDP/NetBIOS + DHCP Option 55/60 + OUI + keywords)
    // and server-backed groups & friendly UTF-8 nicknames from `<sysroot>/etc/ferro/client-meta.json`
    // WITHOUT polluting dnsmasq `dhcp-host` hostnames!
    let discovered_map = crate::device_id::snapshot_discovered_devices(sysroot);
    let dhcp_fp_map = crate::device_id::load_dhcp_fingerprints(sysroot);
    let client_meta = load_client_meta(sysroot);
    for (mac, e) in by_mac.iter_mut() {
        let id = crate::device_id::resolve_identity(
            mac,
            &e.dhcp_hostname,
            discovered_map.get(mac),
            dhcp_fp_map.get(mac),
        );
        e.vendor = id.vendor;
        e.device_model = if !e.mesh_node_model.is_empty() {
            e.mesh_node_model.clone()
        } else {
            id.model
        };
        e.os_hint = id.os_hint;
        e.device_category = if e.is_mesh_node {
            "router".to_string()
        } else {
            id.category
        };
        e.randomized_mac = id.randomized_mac;
        if !id.best_name.is_empty()
            && (e.hostname.is_empty()
                || id.name_source == "mdns"
                || id.name_source == "ssdp")
        {
            e.hostname = id.best_name;
            e.name_source = id.name_source;
        } else if !e.hostname.is_empty() && e.name_source.is_empty() {
            e.name_source = "dhcp".to_string();
        }

        // Normalize access_type strictly to "wifi" or "wired" and derive canonical band/connection
        let iface_lo = e.interface.to_ascii_lowercase();
        let iface_is_mesh_wifi = iface_lo.starts_with("mesh-") && iface_lo != "mesh-eth";
        let iface_is_local_wifi = iface_lo.starts_with("phy")
            || iface_lo.starts_with("wl")
            || iface_lo.starts_with("ra")
            || iface_lo.starts_with("zte-mld");
        let is_wifi = if iface_lo == "mesh-eth" {
            false
        } else {
            e.access_type == "wifi"
                || e.access_type == "wireless"
                || iface_is_mesh_wifi
                || iface_is_local_wifi
        };
        e.access_type = if is_wifi {
            "wifi".to_string()
        } else {
            "wired".to_string()
        };
        if is_wifi {
            if e.band.is_empty() {
                if e.mld_sta {
                    e.band = "MLO".to_string();
                } else {
                    let inferred = infer_band_from_interface(&e.interface);
                    if !inferred.is_empty() {
                        e.band = inferred.to_string();
                    }
                }
            }
        } else {
            e.band.clear();
        }
        if e.connection.is_empty() {
            if e.via_mesh {
                e.connection = if is_wifi {
                    canonical_mesh_wifi_spec(&e.band).2.to_string()
                } else {
                    "mesh_eth".to_string()
                };
            } else {
                e.connection = canonical_local_connection(is_wifi, e.mld_sta, &e.band).to_string();
            }
        }
        for g in &client_meta.groups {
            if g.members.iter().any(|m| m.eq_ignore_ascii_case(mac)) && !e.groups.contains(&g.name) {
                e.groups.push(g.name.clone());
            }
        }
        if let Some(nick) = client_meta.notes.get(mac).filter(|n| !n.trim().is_empty()) {
            e.note = nick.clone();
            e.hostname = nick.clone();
            e.name_source = "custom".to_string();
        }
    }

    let custom_names = load_tsv_map(&tx_state_dir.join("client_names.tsv"));
    for (mac, name) in &custom_names {
        if !name.is_empty() {
            if let Some(e) = by_mac.get_mut(mac) {
                e.note = name.clone();
                e.hostname = name.clone();
                e.name_source = "custom".to_string();
            }
        }
    }

    // 7. Compute live per-client throughput (`rx_bit_s` / `tx_bit_s`) & byte totals (`rx_bytes` / `tx_bytes`)
    //    without altering `upload_bit_s` / `download_bit_s` (configured 32-slot HW rate limits).
    populate_client_live_throughput(sysroot, &mut by_mac, monotonic_ms());

    (by_mac.into_values().collect(), any_source)
}

fn write_client_entry(w: &mut JsonWriter, c: &ClientEntry) {
    w.begin_obj();
    w.kv_str("mac", &c.mac);
    w.kv_str("ip", &c.ip);
    w.kv_str("hostname", &c.hostname);
    w.kv_str("dhcp_hostname", &c.dhcp_hostname);
    w.kv_str("note", &c.note);
    w.kv_str("nickname", &c.note);
    w.key_arr("groups");
    for g in &c.groups {
        w.val_str(g);
    }
    w.end_arr();
    w.kv_str("interface", &c.interface);
    w.kv_str("access_type", &c.access_type);
    w.kv_str("band", &c.band);
    w.kv_str("connection", &c.connection);
    w.kv_bool("via_mesh", c.via_mesh);
    w.kv_str("mesh_node", &c.mesh_node);
    w.kv_bool("is_mesh_node", c.is_mesh_node);
    w.kv_str("mesh_node_model", &c.mesh_node_model);
    w.kv_str("mesh_node_role", &c.mesh_node_role);
    w.kv_str("ap_mac", &c.ap_mac);
    w.kv_str("parent_mac", &c.parent_mac);
    w.kv_str("port_label", &c.port_label);
    w.kv_bool("online", c.online);
    w.kv_u64("lease_expiry", c.lease_expiry);
    w.kv_u64("active_conns", c.active_conns);
    w.kv_u64("hw_offload_conns", c.hw_offload_conns);
    w.kv_u64("upload_bit_s", c.upload_bit_s);
    w.kv_u64("download_bit_s", c.download_bit_s);
    w.kv_u64("rx_bit_s", c.rx_bit_s);
    w.kv_u64("tx_bit_s", c.tx_bit_s);
    w.kv_u64("rx_bytes", c.rx_bytes);
    w.kv_u64("tx_bytes", c.tx_bytes);
    match c.hw_slot_index {
        Some(idx) => {
            w.kv_u64("hw_slot_index", idx as u64);
            w.kv_str("hw_slot_state", "allocated");
        }
        None => {
            w.kv_null("hw_slot_index");
            w.kv_str("hw_slot_state", "unassigned");
        }
    }
    w.kv_bool("blocked", c.blocked);
    w.kv_bool("static_bound", c.static_bound);
    w.kv_str("static_ip", &c.static_ip);
    match c.signal_dbm {
        Some(v) => w.kv_i64("signal_dbm", v as i64),
        None => w.kv_null("signal_dbm"),
    }
    match c.noise_dbm {
        Some(v) => w.kv_i64("noise_dbm", v as i64),
        None => w.kv_null("noise_dbm"),
    }
    match c.snr {
        Some(v) => w.kv_i64("snr", v as i64),
        None => w.kv_null("snr"),
    }
    match c.rx_rate_mbps {
        Some(v) => w.kv_f64("rx_rate_mbps", v, 1),
        None => w.kv_null("rx_rate_mbps"),
    }
    match c.tx_rate_mbps {
        Some(v) => w.kv_f64("tx_rate_mbps", v, 1),
        None => w.kv_null("tx_rate_mbps"),
    }
    w.kv_str("wifi_standard", &c.wifi_standard);
    w.kv_bool("mld_sta", c.mld_sta);
    w.kv_str("vendor", &c.vendor);
    w.kv_str("device_model", &c.device_model);
    w.kv_str("os_hint", &c.os_hint);
    w.kv_str("device_category", &c.device_category);
    w.kv_str("name_source", &c.name_source);
    w.kv_bool("randomized_mac", c.randomized_mac);
    w.end_obj();
}

pub fn build_clients_list_json(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
) -> String {
    let (clients, present) = collect_clients(sysroot, tx_state_dir, hw_slots);
    let total = clients.len();
    let online = clients.iter().filter(|c| c.online).count();
    let offline = total.saturating_sub(online);
    let wireless = clients
        .iter()
        .filter(|c| c.online && c.access_type == "wifi")
        .count();
    let wired = online.saturating_sub(wireless);
    let wireless_total = clients.iter().filter(|c| c.access_type == "wifi").count();
    let wired_total = total.saturating_sub(wireless_total);
    let hw_limited = clients.iter().filter(|c| c.hw_slot_index.is_some()).count();
    let blocked = clients.iter().filter(|c| c.blocked).count();

    let receipt = build_read_receipt(
        board,
        present,
        if hw_limited > 0 {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if present {
            "clients joined from dhcp.leases + arp + conntrack + 32-slot NPU manager"
        } else {
            "no dhcp/arp sources present in sysroot"
        },
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_obj("counts");
    w.kv_u64("total", total as u64);
    w.kv_u64("online", online as u64);
    w.kv_u64("offline", offline as u64);
    w.kv_u64("wired", wired as u64);
    w.kv_u64("wireless", wireless as u64);
    w.kv_u64("wired_total", wired_total as u64);
    w.kv_u64("wireless_total", wireless_total as u64);
    w.kv_u64("hw_limited", hw_limited as u64);
    w.kv_u64("blocked", blocked as u64);
    w.end_obj();
    w.key_arr("clients");
    for c in &clients {
        write_client_entry(&mut w, c);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

pub fn handle_clients_list(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(
        200,
        build_clients_list_json(sysroot, tx_state_dir, hw_slots, board),
    )
}

pub fn handle_client_detail(
    mac_raw: &str,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(mac_bytes) = parse_mac_str(mac_raw) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid MAC address", request_id);
    };
    let norm = format_mac_str(&mac_bytes);
    let (clients, present) = collect_clients(sysroot, tx_state_dir, hw_slots);
    let found = clients.into_iter().find(|c| c.mac == norm);
    let Some(client) = found else {
        return HttpResponse::error_json(404, "NOT_FOUND", "client MAC not found", request_id);
    };
    let receipt = build_read_receipt(
        board,
        present,
        if client.hw_slot_index.is_some() {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "client detail snapshot",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key("client");
    write_client_entry(&mut w, &client);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_client_woe(
    mac_raw: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(mac_bytes) = parse_mac_str(mac_raw) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid MAC address", request_id);
    };
    let norm = format_mac_str(&mac_bytes);
    let wed_path = resolve_in_sysroot(sysroot, "/sys/kernel/debug/mt7993/wed_stats");
    let raw = fs::read_to_string(&wed_path).ok();
    let has_wed = raw.is_some();
    let receipt = build_read_receipt(
        board,
        has_wed,
        if has_wed {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        if has_wed {
            "MT7993 WOE/WED telemetry probed"
        } else {
            "MT7993 WOE/WED debugfs counter unavailable"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("mac", &norm);
    w.kv_bool("woe_debugfs_available", has_wed);
    w.kv_str("raw_excerpt", raw.as_deref().unwrap_or(""));
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_clients_policy(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    let policies: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "mac_policy" || s.stype == "host_limit" || s.stype == "client_limit")
        .collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "client policy rules loaded from /etc/config/sqm-npu",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("policies");
    for p in &policies {
        let up_kbps = p
            .opt("up_kbps")
            .or_else(|| p.opt("upload"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let down_kbps = p
            .opt("down_kbps")
            .or_else(|| p.opt("download"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let raw_mode = p
            .opt("mode")
            .or_else(|| p.opt("action"))
            .unwrap_or_else(|| {
                if p.stype == "mac_policy" {
                    "block"
                } else {
                    "rate_limit"
                }
            });
        let is_block = p.name.starts_with("ferro_blk_")
            || (p.stype == "mac_policy"
                && (raw_mode.eq_ignore_ascii_case("block")
                    || raw_mode.eq_ignore_ascii_case("drop")));
        let action_kind = if is_block { "block" } else { "rate_limit" };
        let up_str = up_kbps.to_string();
        let dn_str = down_kbps.to_string();

        w.begin_obj();
        w.kv_str("name", &p.name);
        w.kv_str("section_type", &p.stype);
        w.kv_str("mac", p.opt("mac").unwrap_or(""));
        w.kv_str("action_kind", action_kind);
        w.kv_str("action", action_kind);
        w.kv_str("mode", if is_block { "block" } else { raw_mode });
        w.kv_u64("up_kbps", up_kbps);
        w.kv_u64("down_kbps", down_kbps);
        w.kv_u64("upload_bit_s", up_kbps.saturating_mul(1000));
        w.kv_u64("download_bit_s", down_kbps.saturating_mul(1000));
        w.kv_str("upload", &up_str);
        w.kv_str("download", &dn_str);
        w.kv_bool("enabled", p.opt_bool("enabled", true));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn write_client_meta_groups_and_notes(
    w: &mut JsonWriter,
    groups: &[ClientGroupRecord],
    notes: &BTreeMap<String, String>,
) {
    w.key_arr("groups");
    for g in groups {
        w.begin_obj();
        w.kv_str("id", &g.id);
        w.kv_str("name", &g.name);
        w.kv_str("label", &g.name);
        w.kv_str("note", &g.note);
        w.key_arr("members");
        for m in &g.members {
            w.val_str(m);
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();
    w.key_obj("notes");
    for (mac, nick) in notes {
        w.kv_str(mac, nick);
    }
    w.end_obj();
}

pub fn handle_clients_groups(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let meta = load_client_meta(sysroot);
    let mut groups = meta.groups.clone();
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    for g in uci.iter().filter(|s| s.stype == "client_group") {
        let label = g.opt("label").unwrap_or(&g.name);
        if groups
            .iter()
            .any(|existing| existing.id == g.name || existing.name == label)
        {
            continue;
        }
        let mut members = Vec::new();
        if let Some(ms) = g.lists.get("mac") {
            for m in ms {
                if let Some(mb) = parse_mac_str(m) {
                    let norm = format_mac_str(&mb);
                    if !members.contains(&norm) {
                        members.push(norm);
                    }
                }
            }
        }
        groups.push(ClientGroupRecord {
            id: g.name.clone(),
            name: label.to_string(),
            members,
            note: String::new(),
        });
    }
    let receipt = build_read_receipt(
        board,
        !groups.is_empty() || !meta.notes.is_empty() || !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "client groups & notes loaded from /etc/ferro/client-meta.json",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    write_client_meta_groups_and_notes(&mut w, &groups, &meta.notes);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/clients/groups`: Server-backed atomic CRUD for custom client groups and
/// friendly UTF-8 client nicknames in `<sysroot>/etc/ferro/client-meta.json`.
pub fn handle_clients_groups_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let raw_action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    // Allow shorthand `{ "mac": "...", "note": "..." }` without explicit action
    let action = if raw_action == "save"
        && extract_json_string(body, "mac").is_some()
        && extract_json_string(body, "members").is_none()
        && find_json_array_body(body, "members").is_none()
        && find_json_array_body(body, "groups").is_none()
    {
        "set_note".to_string()
    } else {
        raw_action
    };

    let _guard = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut store = load_client_meta(sysroot);

    match action.as_str() {
        "set_note" | "rename_note" | "rename" | "note" => {
            let mac_raw = extract_json_string(body, "mac").unwrap_or_default();
            let Some(mac_bytes) = parse_mac_str(&mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "set_note requires a valid unicast MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let note_raw = extract_json_string(body, "note")
                .filter(|s| !s.trim().is_empty())
                .or_else(|| extract_json_string(body, "nickname").filter(|s| !s.trim().is_empty()))
                .or_else(|| extract_json_string(body, "remark").filter(|s| !s.trim().is_empty()))
                .or_else(|| extract_json_string(body, "name").filter(|s| !s.trim().is_empty()))
                .unwrap_or_default();
            let trimmed = note_raw.trim();
            if trimmed.chars().count() > 64 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "client nickname must be <= 64 chars without control characters",
                    request_id,
                );
            }
            if trimmed.is_empty() {
                store.notes.remove(&norm);
            } else {
                store.notes.insert(norm.clone(), trimmed.to_string());
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("client nickname for {norm} saved to client-meta.json"),
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "set_note");
            w.kv_str("mac", &norm);
            w.kv_str("note", trimmed);
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "delete" | "remove" | "delete_group" => {
            let id_opt = extract_json_string(body, "id").filter(|s| !s.trim().is_empty());
            let name_opt = extract_json_string(body, "name").filter(|s| !s.trim().is_empty());
            if id_opt.is_none() && name_opt.is_none() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "delete requires group 'id' or 'name'",
                    request_id,
                );
            }
            let before = store.groups.len();
            let mut deleted_groups: Vec<(String, String)> = Vec::new();
            store.groups.retain(|g| {
                let by_id = id_opt.as_deref().is_some_and(|id| g.id == id);
                let by_name = name_opt.as_deref().is_some_and(|nm| g.name == nm);
                if by_id || by_name {
                    deleted_groups.push((g.id.clone(), g.name.clone()));
                    false
                } else {
                    true
                }
            });
            if store.groups.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "client group not found",
                    request_id,
                );
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let _ = crate::ikuai_ctrl::remove_schedules_for_groups(sysroot, &deleted_groups);
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                "client group deleted from client-meta.json",
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("deleted", true);
            w.kv_str("action", "delete");
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "replace_all" => {
            let Some(arr_body) = find_json_array_body(body, "groups") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "replace_all requires 'groups' array",
                    request_id,
                );
            };
            let mut new_groups = Vec::new();
            for obj in split_json_array_objects(arr_body) {
                let name = extract_json_string(obj, "name")
                    .or_else(|| extract_json_string(obj, "label"))
                    .unwrap_or_default();
                let name_t = name.trim();
                if name_t.is_empty()
                    || name_t.chars().count() > 64
                    || name_t.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid group name in groups array",
                        request_id,
                    );
                }
                let id = extract_json_string(obj, "id")
                    .filter(|s| !s.trim().is_empty() && is_valid_uci_section(s.trim()))
                    .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name_t)));
                let note = extract_json_string(obj, "note").unwrap_or_default();
                let mut members = Vec::new();
                if let Some(raw_m) = extract_json_string_array(obj, "members") {
                    for m in raw_m {
                        let Some(mb) = parse_mac_str(&m) else {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                &format!("invalid member MAC address: {m}"),
                                request_id,
                            );
                        };
                        let norm = format_mac_str(&mb);
                        if !members.contains(&norm) {
                            members.push(norm);
                        }
                    }
                }
                new_groups.push(ClientGroupRecord {
                    id,
                    name: name_t.to_string(),
                    members,
                    note: note.trim().to_string(),
                });
            }
            store.groups = new_groups;
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                "client groups replaced in client-meta.json",
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "replace_all");
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save" | "upsert" | "create" | "update" | "save_group" => {
            let name_raw = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "label"))
                .unwrap_or_default();
            let name = name_raw.trim();
            if name.is_empty()
                || name.chars().count() > 64
                || name.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "group name is required (1..=64 chars, no control chars)",
                    request_id,
                );
            }
            let note_raw = extract_json_string(body, "note").unwrap_or_default();
            let note = note_raw.trim();
            if note.chars().count() > 128 || note.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "group note must be <= 128 chars without control characters",
                    request_id,
                );
            }
            let mut members = Vec::new();
            if let Some(raw_m) = extract_json_string_array(body, "members") {
                for m in raw_m {
                    let t = m.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let Some(mb) = parse_mac_str(t) else {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            &format!("invalid member MAC address: {t}"),
                            request_id,
                        );
                    };
                    let norm = format_mac_str(&mb);
                    if !members.contains(&norm) {
                        members.push(norm);
                    }
                }
            }
            let id = extract_json_string(body, "id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && is_valid_uci_section(s))
                .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name)));

            let rec = ClientGroupRecord {
                id: id.clone(),
                name: name.to_string(),
                members,
                note: note.to_string(),
            };
            if let Some(slot) = store
                .groups
                .iter_mut()
                .find(|g| g.id == id || g.name == name)
            {
                *slot = rec;
            } else {
                store.groups.push(rec);
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("client group '{name}' ({id}) saved to client-meta.json"),
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "save");
            w.kv_str("id", &id);
            w.kv_str("name", name);
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported clients/groups action (expected save|delete|set_note|replace_all)",
            request_id,
        ),
    }
}

/// Upsert a `config host` section in live `/etc/config/dhcp` matching `mac_bytes` (checking BOTH
/// `option mac` and `list mac` so `clients` and `services/dhcp` never create duplicate bindings),
/// commit `dhcp`, and reload `dnsmasq`.
fn apply_live_dhcp_host(
    mac_bytes: &[u8; 6],
    mac_lower: &str,
    ip_opt: Option<&str>,
    name_opt: Option<&str>,
) -> Result<(), String> {
    let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
    let existing_ref = dhcp_uci
        .iter()
        .enumerate()
        .find(|(_, s)| s.stype == "host" && uci_section_macs(s).contains(mac_bytes))
        .map(|(idx, _)| canonical_uci_ref(&dhcp_uci, idx));

    let sec_ref = match existing_ref {
        Some(r) => r,
        None => {
            let sec_name = format!("ferro_host_{}", mac_hex12(mac_bytes));
            run_uci_set_kv(&format!("dhcp.{sec_name}"), "host")?;
            run_uci(&["add_list", &format!("dhcp.{sec_name}.mac={mac_lower}")])?;
            sec_name
        }
    };
    if let Some(ip) = ip_opt.filter(|s| !s.is_empty()) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.ip"), ip)?;
    }
    if let Some(name) = name_opt.filter(|s| is_valid_rfc1123_hostname(s)) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.name"), name)?;
    }
    run_uci(&["commit", "dhcp"])?;
    spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    Ok(())
}

static DHCP_LEASE_SCRUB_LOCK: Mutex<()> = Mutex::new(());

/// Scrub polluted/stale DHCP hostnames (literal `"host"` or any deleted UCI static `name`)
/// for `mac_lower` in `/tmp/dhcp.leases` content (`<expiry> <mac> <ip> <hostname> <clientid...>`),
/// replacing column 4 with `*` while preserving the rest of every line verbatim.
/// Returns `Some(updated)` only when at least one line changed.
fn scrub_lease_content_for_mac(
    raw: &str,
    mac_lower: &str,
    stale_names: &[String],
) -> Option<String> {
    if mac_lower.is_empty() {
        return None;
    }
    let mut changed = false;
    let mut out = String::with_capacity(raw.len());

    for segment in raw.split_inclusive('\n') {
        let (line, ending) = if let Some(s) = segment.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = segment.strip_suffix('\n') {
            (s, "\n")
        } else {
            (segment, "")
        };

        let bytes = line.as_bytes();
        let mut spans: [(usize, usize); 4] = [(0, 0); 4];
        let mut count = 0usize;
        let mut i = 0usize;
        while i < bytes.len() && count < 4 {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            spans[count] = (start, i);
            count += 1;
        }

        if count == 4 {
            let mac_col = &line[spans[1].0..spans[1].1];
            let host_col = &line[spans[3].0..spans[3].1];
            let should_scrub = mac_col.eq_ignore_ascii_case(mac_lower)
                && !host_col.is_empty()
                && host_col != "*"
                && (host_col.eq_ignore_ascii_case("host")
                    || stale_names.iter().any(|s| {
                        let t = s.trim();
                        !t.is_empty() && host_col.eq_ignore_ascii_case(t)
                    }));
            if should_scrub {
                out.push_str(&line[..spans[3].0]);
                out.push('*');
                out.push_str(&line[spans[3].1..]);
                out.push_str(ending);
                changed = true;
                continue;
            }
        }

        out.push_str(segment);
    }

    changed.then_some(out)
}

/// Atomically scrub stale/polluted lease hostnames for `mac_lower` in `leases_path`.
/// Returns `Ok(true)` if the file was modified, `Ok(false)` if missing or already clean.
fn scrub_dhcp_lease_hostname(
    leases_path: &Path,
    mac_lower: &str,
    stale_names: &[String],
) -> Result<bool, String> {
    let raw = match fs::read_to_string(leases_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("read {} failed: {e}", leases_path.display())),
    };
    let Some(updated) = scrub_lease_content_for_mac(&raw, mac_lower, stale_names) else {
        return Ok(false);
    };
    write_file_atomic(leases_path, &updated)?;
    Ok(true)
}

fn wait_for_dnsmasq_stop() {
    for _ in 0..20 {
        if !crate::infra::sys::is_proc_running(None, &["dnsmasq"]) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn apply_live_dhcp_unbind(mac_bytes: &[u8; 6]) -> Result<bool, String> {
    let mac_lower = format_mac_str(mac_bytes);
    let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
    let mut removed = false;
    let mut stale_names: Vec<String> = Vec::new();
    // Collect configured `name` values and delete matching `config host` sections
    // in reverse order so anonymous indices stay valid.
    for idx in (0..dhcp_uci.len()).rev() {
        let s = &dhcp_uci[idx];
        if s.stype == "host" && uci_section_macs(s).contains(mac_bytes) {
            if let Some(name) = s.opt("name").map(str::trim).filter(|n| !n.is_empty()) {
                let lo = name.to_ascii_lowercase();
                if !stale_names.contains(&lo) {
                    stale_names.push(lo);
                }
            }
            let sec_ref = canonical_uci_ref(&dhcp_uci, idx);
            let _ = run_uci_quiet(&["delete", &format!("dhcp.{sec_ref}")]);
            removed = true;
        }
    }
    if removed {
        run_uci(&["commit", "dhcp"])?;
    }

    let leases_path = Path::new("/tmp/dhcp.leases");
    let _scrub_guard = DHCP_LEASE_SCRUB_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let needs_lease_scrub = fs::read_to_string(leases_path)
        .ok()
        .and_then(|raw| scrub_lease_content_for_mac(&raw, &mac_lower, &stale_names))
        .is_some();

    if needs_lease_scrub {
        let has_init = Path::new("/etc/init.d/dnsmasq").exists();
        if has_init {
            let _ = crate::live_hw::run_cmd_capture_timeout(
                "/etc/init.d/dnsmasq",
                &["stop"],
                5_000,
            );
            wait_for_dnsmasq_stop();
        }
        // Re-read after stop in case dnsmasq flushed its in-memory lease table on exit.
        let scrub_res = scrub_dhcp_lease_hostname(leases_path, &mac_lower, &stale_names);
        if has_init {
            let started = matches!(
                crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/dnsmasq",
                    &["start"],
                    5_000,
                ),
                Ok((0, _, _))
            );
            if !started {
                spawn_detached("/etc/init.d/dnsmasq", &["start"]);
            }
        }
        scrub_res?;
    } else if removed {
        spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    }
    Ok(removed || needs_lease_scrub)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FwUnblockOp {
    DeleteSection(String),
    DelList {
        sec_ref: String,
        raw_macs: Vec<String>,
    },
    SetScalar {
        sec_ref: String,
        remaining: String,
    },
}

fn sec_has_nonempty(sec: &UciSection, key: &str) -> bool {
    sec.opt(key).is_some_and(|v| !v.trim().is_empty())
        || sec
            .lists
            .get(key)
            .is_some_and(|ls| ls.iter().any(|v| !v.trim().is_empty()))
}

fn sec_is_nonzero_num(sec: &UciSection, key: &str) -> bool {
    sec.opt(key)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .is_some_and(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
}

fn is_always_on_full_fw_block(sec: &UciSection) -> bool {
    if sec.name.starts_with("ferro_blk_") {
        return true;
    }
    let proto_ok = |raw: &str| {
        raw.split_ascii_whitespace()
            .all(|t| t.eq_ignore_ascii_case("all") || t.eq_ignore_ascii_case("any"))
    };
    if sec.opt("proto").is_some_and(|p| !proto_ok(p))
        || sec
            .lists
            .get("proto")
            .is_some_and(|ls| ls.iter().any(|p| !proto_ok(p)))
    {
        return false;
    }
    if sec.opt("src").map(str::trim).is_some_and(|s| {
        !s.is_empty()
            && !s.eq_ignore_ascii_case("lan")
            && s != "*"
            && !s.eq_ignore_ascii_case("any")
    }) {
        return false;
    }
    let dest_ok = sec
        .opt("dest")
        .map(str::trim)
        .is_some_and(|d| {
            d.eq_ignore_ascii_case("wan") || d == "*" || d.eq_ignore_ascii_case("any")
        });
    if !dest_ok {
        return false;
    }
    if sec
        .opt("family")
        .map(str::trim)
        .is_some_and(|f| !f.is_empty() && !f.eq_ignore_ascii_case("any") && f != "*")
    {
        return false;
    }
    const RESTRICTIVE_KEYS: &[&str] = &[
        "dest_port",
        "src_port",
        "dest_ip",
        "src_ip",
        "ipset",
        "icmp_type",
        "start_time",
        "stop_time",
        "start_date",
        "stop_date",
        "weekdays",
        "monthdays",
        "limit",
        "limit_burst",
        "connlimit",
        "helper",
        "mark",
        "dscp",
        "utc_time",
        "extra",
        "cats",
        "cat_ids",
        "apps",
        "app_ids",
    ];
    if RESTRICTIVE_KEYS.iter().any(|k| sec_has_nonempty(sec, k)) {
        return false;
    }
    if sec_is_nonzero_num(sec, "quota_min")
        || sec_is_nonzero_num(sec, "quota_mb")
        || sec_is_nonzero_num(sec, "cat_mask")
        || sec.opt_bool("block_doh", false)
        || sec.opt_bool("quic_fallback", false)
    {
        return false;
    }
    true
}

/// Collect `ferro_blk_*` or exact always-on full-traffic firewall DROP/REJECT rules matching
/// `mac_bytes` in reverse order (preserving anonymous indices). Handles both `list src_mac`
/// and scalar space-separated `option src_mac 'MAC_A MAC_B'`.
fn matching_fw_block_refs(uci: &[UciSection], mac_bytes: &[u8; 6]) -> Vec<FwUnblockOp> {
    let mut out = Vec::new();
    for idx in (0..uci.len()).rev() {
        let s = &uci[idx];
        if s.stype != "rule" {
            continue;
        }
        let target = s.opt("target").unwrap_or("");
        if !target.eq_ignore_ascii_case("DROP") && !target.eq_ignore_ascii_case("REJECT") {
            continue;
        }
        if !is_always_on_full_fw_block(s) {
            continue;
        }

        let mut negated = false;
        let mut opt_matched = false;
        let mut opt_other = false;
        let mut remaining_opt: Vec<String> = Vec::new();
        if let Some(m) = s.opt("src_mac") {
            for tok in m.split_ascii_whitespace() {
                if tok.starts_with('!') {
                    negated = true;
                    break;
                }
                if parse_mac_str(tok).as_ref() == Some(mac_bytes) {
                    opt_matched = true;
                } else {
                    opt_other = true;
                    remaining_opt.push(tok.to_string());
                }
            }
        }
        let mut matched_list: Vec<String> = Vec::new();
        let mut list_other = false;
        if let Some(ml) = s.lists.get("src_mac") {
            for item in ml {
                for tok in item.split_ascii_whitespace() {
                    if tok.starts_with('!') {
                        negated = true;
                        break;
                    }
                    if parse_mac_str(tok).as_ref() == Some(mac_bytes) {
                        matched_list.push(tok.to_string());
                    } else {
                        list_other = true;
                    }
                }
                if negated {
                    break;
                }
            }
        }
        if negated || (!opt_matched && matched_list.is_empty()) {
            continue;
        }

        let sec_ref = canonical_uci_ref(uci, idx);
        if !opt_other && !list_other {
            out.push(FwUnblockOp::DeleteSection(sec_ref));
        } else {
            if !matched_list.is_empty() {
                out.push(FwUnblockOp::DelList {
                    sec_ref: sec_ref.clone(),
                    raw_macs: matched_list,
                });
            }
            if opt_matched && !remaining_opt.is_empty() {
                out.push(FwUnblockOp::SetScalar {
                    sec_ref,
                    remaining: remaining_opt.join(" "),
                });
            }
        }
    }
    out
}

fn is_sqm_mac_block_section(sec: &UciSection, mac_bytes: &[u8; 6], ferro_sec: &str) -> bool {
    if sec.stype != "mac_policy" {
        return false;
    }
    let mac_match =
        sec.name == ferro_sec || sec.opt("mac").and_then(parse_mac_str).as_ref() == Some(mac_bytes);
    if !mac_match {
        return false;
    }
    let is_block = sec
        .opt("mode")
        .is_some_and(|m| m.eq_ignore_ascii_case("block") || m.eq_ignore_ascii_case("drop"))
        || sec
            .opt("action")
            .is_some_and(|a| a.eq_ignore_ascii_case("block") || a.eq_ignore_ascii_case("drop"))
        || (sec.name == ferro_sec && sec.opt("mode").is_none())
        || (sec.name.starts_with("ferro_blk_") && sec.opt("mode").is_none());
    if !is_block {
        return false;
    }
    if sec.name == ferro_sec || sec.name.starts_with("ferro_blk_") {
        return true;
    }
    // Non-ferro_blk_* rules must be exact always-on full-traffic block rules.
    if sec
        .opt("mode")
        .is_some_and(|m| !m.eq_ignore_ascii_case("block") && !m.eq_ignore_ascii_case("drop"))
        || sec
            .opt("action")
            .is_some_and(|a| !a.eq_ignore_ascii_case("block") && !a.eq_ignore_ascii_case("drop"))
    {
        return false;
    }
    if ["hostname", "cats", "cat_ids", "apps", "app_ids"]
        .iter()
        .any(|k| sec_has_nonempty(sec, k))
    {
        return false;
    }
    if sec_is_nonzero_num(sec, "cat_mask")
        || sec_is_nonzero_num(sec, "quota_min")
        || sec_is_nonzero_num(sec, "quota_mb")
        || sec.opt_bool("block_doh", false)
        || sec.opt_bool("quic_fallback", false)
    {
        return false;
    }
    if sec
        .opt("start_time")
        .map(str::trim)
        .is_some_and(|v| !v.is_empty() && v != "00:00")
    {
        return false;
    }
    if sec
        .opt("end_time")
        .map(str::trim)
        .is_some_and(|v| !v.is_empty() && v != "24:00" && v != "23:59")
    {
        return false;
    }
    if sec
        .opt("weekdays")
        .map(str::trim)
        .is_some_and(|v| !v.is_empty() && parse_weekdays_mask(v) != 0x7f)
    {
        return false;
    }
    true
}

/// Collect all matching `sqm-npu` `mac_policy` block sections for `mac_bytes` in reverse order.
fn matching_sqm_block_refs(uci: &[UciSection], mac_bytes: &[u8; 6], ferro_sec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for idx in (0..uci.len()).rev() {
        if is_sqm_mac_block_section(&uci[idx], mac_bytes, ferro_sec) {
            out.push(canonical_uci_ref(uci, idx));
        }
    }
    out
}

/// Update `/var/run/sqm-npu-effective.uci` (if present) for `mac_policy` block changes so
/// `sqm-npu-ctl sync-mac-policy --force` honors the new block/unblock instead of rolling back
/// to stale runtime state.
fn sync_effective_uci_mac_policy(
    path: &Path,
    mac_bytes: &[u8; 6],
    sec_name: &str,
    block: bool,
) -> Result<(), String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let mut updated = String::with_capacity(raw.len() + 128);
    let mut lines = raw.split_inclusive('\n').peekable();
    while let Some(first) = lines.next() {
        let mut blk = first.to_owned();
        while let Some(line) = lines.next_if(|l| l.split_whitespace().next() != Some("config")) {
            blk.push_str(line);
        }
        let parsed = parse_uci_str(&blk);
        let remove = parsed
            .iter()
            .any(|s| is_sqm_mac_block_section(s, mac_bytes, sec_name));
        if !remove {
            updated.push_str(&blk);
        }
    }
    if block {
        let mac_upper = format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
        );
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&format!(
            "config mac_policy '{sec_name}'\n\toption mac '{mac_upper}'\n\toption mode 'block'\n\toption action 'block'\n\toption enabled '1'\n"
        ));
    }
    write_file_atomic(path, &updated)
}

fn parse_uci_str(raw: &str) -> Vec<UciSection> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = Path::new("/tmp").join(format!(
        "ferro_uci_blk_{}_{}_{}.uci",
        std::process::id(),
        seq,
        fnv1a_64_hex(raw)
    ));
    if fs::write(&tmp, raw).is_err() {
        return Vec::new();
    }
    let parsed = parse_uci_file(&tmp);
    let _ = fs::remove_file(&tmp);
    parsed
}

/// Apply or remove a real MAC block rule in live `/etc/config/firewall` + `/etc/config/sqm-npu`
/// so both CPU-routed and NPU-offloaded flows for the MAC are enforced immediately.
fn apply_live_client_block(mac_bytes: &[u8; 6], block: bool) -> Result<(), String> {
    let hex12 = mac_hex12(mac_bytes);
    let mac_upper = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
    );
    let sec = format!("ferro_blk_{hex12}");

    if block {
        run_uci_set_kv(&format!("firewall.{sec}"), "rule")?;
        run_uci_set_kv(&format!("firewall.{sec}.name"), &format!("ferro_block_{hex12}"))?;
        run_uci_set_kv(&format!("firewall.{sec}.src"), "lan")?;
        run_uci_set_kv(&format!("firewall.{sec}.dest"), "wan")?;
        run_uci_set_kv(&format!("firewall.{sec}.src_mac"), &mac_upper)?;
        run_uci_set_kv(&format!("firewall.{sec}.target"), "DROP")?;
        run_uci_set_kv(&format!("firewall.{sec}.enabled"), "1")?;
        run_uci(&["commit", "firewall"])?;
        spawn_detached("/etc/init.d/firewall", &["reload"]);

        if Path::new("/etc/config/sqm-npu").exists() {
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}"), "mac_policy");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.mac"), &mac_upper);
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.mode"), "block");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.action"), "block");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.enabled"), "1");
            let _ = run_uci(&["commit", "sqm-npu"]);
            let _ = sync_effective_uci_mac_policy(
                Path::new("/var/run/sqm-npu-effective.uci"),
                mac_bytes,
                &sec,
                true,
            );
            spawn_detached("/usr/sbin/sqm-npu-ctl", &["sync-mac-policy", "--force"]);
        }
    } else {
        let fw_uci = parse_uci_file(Path::new("/etc/config/firewall"));
        let fw_matches = matching_fw_block_refs(&fw_uci, mac_bytes);
        if fw_matches.is_empty() {
            let _ = run_uci_quiet(&["delete", &format!("firewall.{sec}")]);
        } else {
            for op in fw_matches {
                match op {
                    FwUnblockOp::DeleteSection(sec_ref) => {
                        let _ = run_uci_quiet(&["delete", &format!("firewall.{sec_ref}")]);
                    }
                    FwUnblockOp::DelList { sec_ref, raw_macs } => {
                        for rm in raw_macs {
                            let _ = run_uci_quiet(&[
                                "del_list",
                                &format!("firewall.{sec_ref}.src_mac={rm}"),
                            ]);
                        }
                    }
                    FwUnblockOp::SetScalar { sec_ref, remaining } => {
                        let _ = run_uci_set_kv(&format!("firewall.{sec_ref}.src_mac"), &remaining);
                    }
                }
            }
        }
        let _ = run_uci(&["commit", "firewall"]);
        spawn_detached("/etc/init.d/firewall", &["reload"]);

        if Path::new("/etc/config/sqm-npu").exists() {
            let sqm_uci = parse_uci_file(Path::new("/etc/config/sqm-npu"));
            let sqm_matches = matching_sqm_block_refs(&sqm_uci, mac_bytes, &sec);
            if sqm_matches.is_empty() {
                let _ = run_uci_quiet(&["delete", &format!("sqm-npu.{sec}")]);
            } else {
                for sec_ref in sqm_matches {
                    let _ = run_uci_quiet(&["delete", &format!("sqm-npu.{sec_ref}")]);
                }
            }
            let _ = run_uci(&["commit", "sqm-npu"]);
            let _ = sync_effective_uci_mac_policy(
                Path::new("/var/run/sqm-npu-effective.uci"),
                mac_bytes,
                &sec,
                false,
            );
            spawn_detached("/usr/sbin/sqm-npu-ctl", &["sync-mac-policy", "--force"]);
        }
    }
    Ok(())
}

pub fn handle_client_action(
    mac_raw: &str,
    req: &HttpRequest,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "rate_limit".to_string());
    let live = is_live_openwrt_host(tx_state_dir);

    match action.as_str() {
        "block" | "unblock" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let path = tx_state_dir.join("client_blocks.tsv");
            let mut map = load_tsv_map(&path);
            let is_block = action == "block";
            if is_block {
                map.insert(norm.clone(), "blocked".to_string());
            } else {
                map.remove(&norm);
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                if let Err(e) = apply_live_client_block(&mac_bytes, is_block) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                let _ = fs::remove_file(&path);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                if applied_live {
                    HwProgrammed::True
                } else {
                    HwProgrammed::NotApplicable
                },
                format!(
                    "client {norm} {action} {}",
                    if applied_live {
                        "committed to firewall/sqm-npu and applied"
                    } else {
                        "persisted"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("action", &action);
            w.kv_bool("blocked", is_block);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "static_bind" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let ip = extract_json_string(body, "ip").unwrap_or_default();
            let name = extract_json_string(body, "hostname")
                .filter(|s| !s.trim().is_empty())
                .or_else(|| extract_json_string(body, "name"))
                .unwrap_or_default();
            if ip.parse::<std::net::Ipv4Addr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid IPv4 address for static_bind",
                    request_id,
                );
            }
            let clean_name = clean_tsv_cell(name.trim());
            if !is_valid_uci_value(&clean_name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid hostname for static_bind",
                    request_id,
                );
            }
            let path = tx_state_dir.join("static_leases.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(norm.as_str()));
            rows.push(vec![norm.clone(), ip.clone(), clean_name.clone()]);
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            if !clean_name.is_empty() {
                let npath = tx_state_dir.join("client_names.tsv");
                let mut nmap = load_tsv_map(&npath);
                nmap.insert(norm.clone(), clean_name.clone());
                let _ = save_tsv_map(&npath, &nmap);
            }
            let mut applied_live = false;
            if live {
                let dns_safe_name = (!clean_name.is_empty()
                    && is_valid_rfc1123_hostname(&clean_name))
                    .then_some(clean_name.as_str());
                if let Err(e) = apply_live_dhcp_host(&mac_bytes, &norm, Some(&ip), dns_safe_name) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if !clean_name.is_empty() && dns_safe_name.is_none() {
                    let _g = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    let mut store = load_client_meta(None);
                    store.notes.insert(norm.clone(), clean_name.clone());
                    let _ = save_client_meta(None, &store);
                }
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(tx_state_dir.join("client_names.tsv"));
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "static DHCP binding {norm} -> {ip} {}",
                    if applied_live {
                        "committed to UCI dhcp and dnsmasq reloaded"
                    } else {
                        "saved"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("ip", &ip);
            w.kv_str("hostname", &clean_name);
            w.kv_str("action", "static_bind");
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "unbind_static" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let path = tx_state_dir.join("static_leases.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(norm.as_str()));
            let _ = save_tsv_rows(&path, &rows);
            let mut applied_live = false;
            if live {
                if let Err(e) = apply_live_dhcp_unbind(&mac_bytes) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("static DHCP binding for {norm} removed"),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("action", "unbind_static");
            w.kv_bool("static_bound", false);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "rename" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let raw_name = extract_json_string(body, "note")
                .or_else(|| extract_json_string(body, "nickname"))
                .or_else(|| extract_json_string(body, "remark"))
                .or_else(|| extract_json_string(body, "hostname"))
                .or_else(|| extract_json_string(body, "name"))
                .unwrap_or_default();
            let clean_name = clean_tsv_cell(&raw_name);
            if clean_name.is_empty()
                || clean_name.chars().count() > 64
                || !is_valid_uci_value(&clean_name)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid nickname/name for rename (1..=64 chars)",
                    request_id,
                );
            }
            let npath = tx_state_dir.join("client_names.tsv");
            let mut nmap = load_tsv_map(&npath);
            nmap.insert(norm.clone(), clean_name.clone());
            if let Err(e) = save_tsv_map(&npath, &nmap) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            // P0: Store friendly UTF-8 nickname in `/etc/ferro/client-meta.json` WITHOUT
            // locking dynamic IP into `/etc/config/dhcp` or polluting dnsmasq hostnames!
            let mut applied_live = false;
            if live {
                let _g = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let mut store = load_client_meta(None);
                store.notes.insert(norm.clone(), clean_name.clone());
                if let Err(e) = save_client_meta(None, &store) {
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
                let _ = fs::remove_file(&npath);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "client {norm} nickname set to '{clean_name}'{}",
                    if applied_live {
                        " (saved to /etc/ferro/client-meta.json)"
                    } else {
                        ""
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("hostname", &clean_name);
            w.kv_str("name", &clean_name);
            w.kv_str("note", &clean_name);
            w.kv_str("action", "rename");
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => handle_traffic_limits_set(req, hw_slots, board, Some(mac_raw), request_id),
    }
}

#[cfg(test)]
mod tests {
    use super::super::shared::test_support::{make_req, resp_body, temp_dir};
    use super::*;

    #[test]
    fn client_rename_static_bind_and_block_reflect_in_clients_list() {
        let dir = temp_dir("clients_act");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 02:aa:bb:cc:dd:ee 192.168.100.55 oldname *\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let hw = Mutex::new(HwRateSlotManager::new());

        let r_ren = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"rename\",\"hostname\":\"MacBook-Pro\",\"name\":\"MacBook-Pro\"}"),
            &tx,
            &hw,
            &board,
            "r1",
        );
        assert_eq!(r_ren.status, 200, "{}", resp_body(&r_ren));

        let r_bind = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"static_bind\",\"ip\":\"192.168.100.55\",\"hostname\":\"MacBook-Pro\"}"),
            &tx,
            &hw,
            &board,
            "r2",
        );
        assert_eq!(r_bind.status, 200, "{}", resp_body(&r_bind));

        let r_blk = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"block\"}"),
            &tx,
            &hw,
            &board,
            "r3",
        );
        assert_eq!(r_blk.status, 200, "{}", resp_body(&r_blk));

        let list = handle_clients_list(Some(&sys), &tx, &hw, &board);
        let body = resp_body(&list);
        assert!(body.contains("\"hostname\":\"MacBook-Pro\""), "{body}");
        assert!(body.contains("\"static_bound\":true"), "{body}");
        assert!(body.contains("\"static_ip\":\"192.168.100.55\""), "{body}");
        assert!(body.contains("\"blocked\":true"), "{body}");

        // Also verify persistent UCI firewall DROP rule marks client blocked even without TSV
        let _ = fs::remove_file(tx.join("client_blocks.tsv"));
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::write(
            sys.join("etc/config/firewall"),
            "config rule 'ferro_blk_02aabbccddee'\n\
             \toption src 'lan'\n\
             \toption dest 'wan'\n\
             \toption src_mac '02:AA:BB:CC:DD:EE'\n\
             \toption target 'DROP'\n\
             \toption enabled '1'\n",
        )
        .unwrap();
        let list_uci = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(list_uci.contains("\"blocked\":true"), "{list_uci}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_clients_groups_crud_notes_dhcp_list_mac_and_policy_block() {
        let dir = temp_dir("v420_clients");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 aa:bb:cc:dd:ee:01 192.168.100.11 iphone-16 *\n",
        )
        .unwrap();
        // DHCP config using `list mac` (OpenWrt 25.12 standard)
        fs::write(
            sys.join("etc/config/dhcp"),
            "config host 'h_phone'\n\tlist mac 'AA:BB:CC:DD:EE:01'\n\toption ip '192.168.100.11'\n\toption name 'iphone-16'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config mac_policy 'ferro_blk_aabbccddee01'\n\toption mac 'aa:bb:cc:dd:ee:01'\n\toption mode 'block'\n\toption enabled '1'\n\
             config host_limit 'hl_aabbccddee02'\n\toption mac 'aa:bb:cc:dd:ee:02'\n\toption up_kbps '500'\n\toption down_kbps '2500'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let hw = Mutex::new(HwRateSlotManager::new());

        // 1. POST /api/clients/groups: save_group + set_note (UTF-8 nickname)
        let g_save = handle_clients_groups_post(
            &make_req(r#"{"action":"save_group","name":"儿童设备","members":["AA:BB:CC:DD:EE:01"],"note":"晚上10点断网"}"#),
            Some(&sys),
            &board,
            "cg-1",
        );
        assert_eq!(g_save.status, 200, "{}", resp_body(&g_save));

        let n_save = handle_clients_groups_post(
            &make_req(r#"{"action":"set_note","mac":"aa:bb:cc:dd:ee:01","name":"小明的 iPhone","note":""}"#),
            Some(&sys),
            &board,
            "cg-2",
        );
        assert_eq!(n_save.status, 200, "{}", resp_body(&n_save));

        // GET /api/clients/groups echoes both groups & notes
        let g_get = resp_body(&handle_clients_groups(Some(&sys), &board));
        assert!(g_get.contains(r#""name":"儿童设备""#), "{g_get}");
        assert!(g_get.contains(r#""label":"儿童设备""#), "{g_get}");
        assert!(g_get.contains(r#""aa:bb:cc:dd:ee:01":"小明的 iPhone""#), "{g_get}");

        // GET /api/clients/list merges UTF-8 nickname, groups, DHCP list mac static_bound, and block
        let list_b = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(list_b.contains(r#""hostname":"小明的 iPhone""#), "{list_b}");
        assert!(list_b.contains(r#""dhcp_hostname":"iphone-16""#), "{list_b}");
        assert!(list_b.contains(r#""groups":["儿童设备"]"#), "{list_b}");
        assert!(list_b.contains(r#""static_bound":true"#), "{list_b}");
        assert!(list_b.contains(r#""blocked":true"#), "{list_b}");
        assert!(list_b.contains(r#""access_type":"wired""#), "{list_b}");
        // dnsmasq /etc/config/dhcp must NOT have been polluted with UTF-8 nickname
        let dhcp_raw = fs::read_to_string(sys.join("etc/config/dhcp")).unwrap();
        assert!(!dhcp_raw.contains("小明"), "dnsmasq dhcp config polluted!");

        // GET /api/clients/policy properly distinguishes block vs rate_limit with real up_kbps/down_kbps
        let pol_b = resp_body(&handle_clients_policy(Some(&sys), &board));
        assert!(pol_b.contains(r#""name":"ferro_blk_aabbccddee01""#), "{pol_b}");
        assert!(pol_b.contains(r#""action_kind":"block""#), "{pol_b}");
        assert!(pol_b.contains(r#""up_kbps":500"#), "{pol_b}");
        assert!(pol_b.contains(r#""down_kbps":2500"#), "{pol_b}");

        // delete_group removes group cleanly AND removes ghost schedules referencing its group_id
        // (matching strictly by group_id when non-empty; name-only legacy fallback tested in ikuai_ctrl).
        let saved_gid = load_client_meta(Some(&sys)).groups[0].id.clone();
        fs::create_dir_all(sys.join("etc/ferro")).unwrap();
        fs::write(
            sys.join("etc/ferro/ikuai-ctrl.json"),
            format!(
                r#"{{"custom_apps":[],"app_policies":[],"conn_limits":[],"schedules":[{{"id":"s_kid","name":"KidNight","target_mac":"","target_macs":["aa:bb:cc:dd:ee:01"],"group_id":"{saved_gid}","group_name":"儿童设备","days":[1,2,3,4,5],"start":"22:00","end":"07:00","action":"block","up_mbps":0,"down_mbps":0,"enabled":true}},{{"id":"s_keep","name":"Keep","target_mac":"aa:bb:cc:dd:ee:02","target_macs":[],"group_id":"","group_name":"","days":[1,2,3,4,5],"start":"22:00","end":"07:00","action":"block","up_mbps":0,"down_mbps":0,"enabled":true}}]}}"#
            ),
        )
        .unwrap();
        let g_del = handle_clients_groups_post(
            &make_req(r#"{"action":"delete_group","name":"儿童设备"}"#),
            Some(&sys),
            &board,
            "cg-3",
        );
        assert_eq!(g_del.status, 200, "{}", resp_body(&g_del));
        let g_after = resp_body(&handle_clients_groups(Some(&sys), &board));
        assert!(!g_after.contains("儿童设备"), "{g_after}");
        let ik_after = fs::read_to_string(sys.join("etc/ferro/ikuai-ctrl.json")).unwrap();
        assert!(!ik_after.contains("s_kid"), "ghost schedule not cleaned: {ik_after}");
        assert!(ik_after.contains("s_keep"), "unrelated schedule dropped: {ik_after}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_matching_effective_uci_sync_and_ipv6_neighbor_discovery() {
        let dir = temp_dir("blk_v6_clients");
        let eff = dir.join("sqm-npu-effective.uci");
        fs::write(
            &eff,
            "config wan 'wan'\n\toption enabled '1'\n\n\
             config mac_policy 'old_blk'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption enabled '1'\n\n\
             config mac_policy 'other_vip'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'vip'\n\toption enabled '1'\n",
        )
        .unwrap();
        let mac = parse_mac_str("aa:bb:cc:dd:ee:01").unwrap();
        // Blocking replaces old_blk with ferro_blk_* and preserves wan + vip
        sync_effective_uci_mac_policy(&eff, &mac, "ferro_blk_aabbccddee01", true).unwrap();
        let s_blk = fs::read_to_string(&eff).unwrap();
        assert!(!s_blk.contains("old_blk"), "{s_blk}");
        assert!(s_blk.contains("ferro_blk_aabbccddee01"), "{s_blk}");
        assert!(s_blk.contains("other_vip"), "{s_blk}");
        assert!(s_blk.contains("config wan 'wan'"), "{s_blk}");
        // Unblocking removes ferro_blk_* and preserves wan + vip
        sync_effective_uci_mac_policy(&eff, &mac, "ferro_blk_aabbccddee01", false).unwrap();
        let s_unblk = fs::read_to_string(&eff).unwrap();
        assert!(!s_unblk.contains("ferro_blk_aabbccddee01"), "{s_unblk}");
        assert!(s_unblk.contains("other_vip"), "{s_unblk}");

        // Matching fw & sqm block refs handle custom names, list src_mac, and scalar space-separated src_mac,
        // while preserving port/schedule/L7/quota rules.
        let fw_path = dir.join("firewall");
        fs::write(
            &fw_path,
            "config rule 'custom_drop'\n\toption dest 'wan'\n\toption target 'DROP'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n\
             config rule 'shared_reject'\n\toption src 'lan'\n\toption dest 'wan'\n\toption target 'REJECT'\n\tlist src_mac 'AA:BB:CC:DD:EE:01'\n\tlist src_mac 'AA:BB:CC:DD:EE:02'\n\
             config rule 'shared_scalar'\n\toption dest '*'\n\toption target 'DROP'\n\toption src_mac 'AA:BB:CC:DD:EE:01 AA:BB:CC:DD:EE:03'\n\
             config rule 'router_input_drop'\n\toption src 'lan'\n\toption target 'DROP'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n\
             config rule 'lan_dest_drop'\n\toption src 'lan'\n\toption dest 'lan'\n\toption target 'DROP'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n\
             config rule 'ferro_blk_aabbccddee01'\n\toption target 'DROP'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n\
             config rule 'port_block'\n\toption dest 'wan'\n\toption target 'DROP'\n\toption dest_port '443'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n\
             config rule 'sched_block'\n\toption dest 'wan'\n\toption target 'DROP'\n\toption start_time '22:00'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n\
             config rule 'l7_block'\n\toption dest 'wan'\n\toption target 'DROP'\n\toption cats '1 2'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n\
             config rule 'doh_block'\n\toption dest 'wan'\n\toption target 'DROP'\n\toption block_doh '1'\n\toption src_mac 'AA:BB:CC:DD:EE:01'\n",
        )
        .unwrap();
        let fw_matches = matching_fw_block_refs(&parse_uci_file(&fw_path), &mac);
        assert_eq!(fw_matches.len(), 4, "{fw_matches:?}");
        assert!(fw_matches.contains(&FwUnblockOp::DeleteSection("custom_drop".to_string())));
        assert!(fw_matches.contains(&FwUnblockOp::DeleteSection("ferro_blk_aabbccddee01".to_string())));
        assert!(fw_matches.contains(&FwUnblockOp::DelList {
            sec_ref: "shared_reject".to_string(),
            raw_macs: vec!["AA:BB:CC:DD:EE:01".to_string()],
        }));
        assert!(fw_matches.contains(&FwUnblockOp::SetScalar {
            sec_ref: "shared_scalar".to_string(),
            remaining: "AA:BB:CC:DD:EE:03".to_string(),
        }));

        // sqm-npu mac_policy narrowing preserves L7/quota/DoH/scheduled policies
        let sqm_path = dir.join("sqm_narrow");
        fs::write(
            &sqm_path,
            "config mac_policy 'old_blk'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption enabled '1'\n\
             config mac_policy 'l7_cats'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption cats '1 4'\n\
             config mac_policy 'l7_apps'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption apps '5018'\n\
             config mac_policy 'quota_pol'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption quota_min '60'\n\
             config mac_policy 'doh_pol'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption block_doh '1'\n\
             config mac_policy 'sched_pol'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption start_time '22:00'\n\toption end_time '07:00'\n\
             config mac_policy 'weekday_pol'\n\toption mac 'AA:BB:CC:DD:EE:01'\n\toption mode 'block'\n\toption weekdays 'mon-fri'\n",
        )
        .unwrap();
        let sqm_matches = matching_sqm_block_refs(&parse_uci_file(&sqm_path), &mac, "ferro_blk_aabbccddee01");
        assert_eq!(sqm_matches, vec!["old_blk".to_string()]);

        // IPv6-only wired neighbor discovery excludes fe80:: and WAN devices
        let mut by_mac = BTreeMap::new();
        let discovered = merge_neighbors_into_clients(
            &mut by_mac,
            vec![
                crate::live_hw::LiveNeighbor {
                    ip: "2001:db8:10::88".to_string(),
                    device: "br-lan".to_string(),
                    mac: "aa:bb:cc:dd:ee:88".to_string(),
                    state: "REACHABLE".to_string(),
                    family: "ipv6",
                },
                crate::live_hw::LiveNeighbor {
                    ip: "fe80::1".to_string(),
                    device: "br-lan".to_string(),
                    mac: "aa:bb:cc:dd:ee:89".to_string(),
                    state: "REACHABLE".to_string(),
                    family: "ipv6",
                },
                crate::live_hw::LiveNeighbor {
                    ip: "2001:db8:wan::1".to_string(),
                    device: "pon".to_string(),
                    mac: "aa:bb:cc:dd:ee:90".to_string(),
                    state: "REACHABLE".to_string(),
                    family: "ipv6",
                },
            ],
        );
        assert!(discovered);
        assert!(by_mac.contains_key("aa:bb:cc:dd:ee:88"));
        assert_eq!(by_mac["aa:bb:cc:dd:ee:88"].access_type, "wired");
        assert!(by_mac["aa:bb:cc:dd:ee:88"].online);
        assert!(!by_mac.contains_key("aa:bb:cc:dd:ee:89"));
        assert!(!by_mac.contains_key("aa:bb:cc:dd:ee:90"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clients_list_counts_and_mesh_interface_attribution_are_canonical() {
        let dir = temp_dir("clients_canonical_mesh");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("proc/net")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1798059986 02:11:32:00:00:01 192.168.5.172 offline-box *\n\
             1798059696 00:e0:4c:00:00:02 192.168.5.143 living-tv *\n",
        )
        .unwrap();
        fs::write(
            sys.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.143    0x1         0x2         00:e0:4c:00:00:02     *        br-lan\n\
             100.64.0.1       0x1         0x2         aa:bb:cc:00:00:99     *        pon\n",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zmesh_nodes.json"),
            r#"{"count":1,"nodes":[
              {"node_id":"sub-1","al_mac":"78:52:37:00:00:aa","online":true,"managed":true,
               "radios":[
                 {"ruid":"4d:41:50:32:34:47","bssid":"78:52:37:00:00:a1","band":"5G","channel":0,"ssid":"Home2G"},
                 {"ruid":"4d:41:50:35:47:4c","bssid":"78:52:37:00:00:a2","band":"5G","channel":36,"ssid":"Home5G"}
               ],
               "clients":[
                 {"mac":"44:23:7c:00:00:11","bssid":"78:52:37:00:00:a1","ip":"192.168.5.21","conn_type":"wifi","band":"","signal":-55},
                 {"mac":"44:23:7c:00:00:12","bssid":"78:52:37:00:00:a2","ip":"192.168.5.22","conn_type":"wifi","band":"5G","signal":-50},
                 {"mac":"0e:e2:ac:00:00:13","bssid":"e2:0d:5c:00:00:01","ip":"","conn_type":"wifi","band":"","signal":0},
                 {"mac":"6c:b1:58:00:00:14","bssid":"00:00:00:00:00:00","ip":"192.168.5.84","conn_type":"wired","port_label":"LAN1","tx_mbps":1000}
               ]}
            ]}"#,
        )
        .unwrap();

        let board = BoardCapabilities::g100p_17n6();
        let hw = Mutex::new(HwRateSlotManager::new());
        let (clients, _) = collect_clients(Some(&sys), &tx, &hw);

        // WAN ARP entry on `pon` must be excluded
        assert!(!clients.iter().any(|c| c.mac == "aa:bb:cc:00:00:99"));

        // Radio RUID MAP24G + BSSID match infers 2.4G -> mesh-2g
        let c_2g = clients.iter().find(|c| c.mac == "44:23:7c:00:00:11").unwrap();
        assert_eq!(c_2g.interface, "mesh-2g");
        assert_eq!(c_2g.band, "2.4G");
        assert_eq!(c_2g.connection, "mesh_2g");
        assert_eq!(c_2g.access_type, "wifi");
        assert!(c_2g.via_mesh);
        assert_eq!(c_2g.mesh_node, "78:52:37:00:00:aa");
        assert_eq!(c_2g.ap_mac, "78:52:37:00:00:a1");
        assert_eq!(c_2g.parent_mac, "78:52:37:00:00:aa");

        // Explicit 5G -> mesh-5g
        let c_5g = clients.iter().find(|c| c.mac == "44:23:7c:00:00:12").unwrap();
        assert_eq!(c_5g.interface, "mesh-5g");
        assert_eq!(c_5g.band, "5G");
        assert_eq!(c_5g.connection, "mesh_5g");

        // Unmatched foreign BSSID + empty band stays honest mesh-wifi (never fabricated)
        let c_unk = clients.iter().find(|c| c.mac == "0e:e2:ac:00:00:13").unwrap();
        assert_eq!(c_unk.interface, "mesh-wifi");
        assert_eq!(c_unk.band, "");
        assert_eq!(c_unk.connection, "mesh_wifi");
        assert_eq!(c_unk.access_type, "wifi");
        assert!(c_unk.via_mesh);
        assert_eq!(c_unk.mesh_node, "78:52:37:00:00:aa");

        // Wired behind Mesh sub-node -> mesh-eth + access_type=wired + port_label
        let c_eth = clients.iter().find(|c| c.mac == "6c:b1:58:00:00:14").unwrap();
        assert_eq!(c_eth.interface, "mesh-eth");
        assert_eq!(c_eth.band, "");
        assert_eq!(c_eth.connection, "mesh_eth");
        assert_eq!(c_eth.access_type, "wired");
        assert!(c_eth.via_mesh);
        assert_eq!(c_eth.port_label, "LAN1");

        // JSON counts expose online wired/wireless AND total records aligned with /api/overview
        let body = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(body.contains(r#""total":6"#), "{body}");
        assert!(body.contains(r#""online":5"#), "{body}");
        assert!(body.contains(r#""offline":1"#), "{body}");
        assert!(body.contains(r#""wired":2"#), "{body}");
        assert!(body.contains(r#""wireless":3"#), "{body}");
        assert!(body.contains(r#""wired_total":3"#), "{body}");
        assert!(body.contains(r#""wireless_total":3"#), "{body}");
        assert!(body.contains(r#""via_mesh":true"#), "{body}");
        assert!(body.contains(r#""mesh_node":"78:52:37:00:00:aa""#), "{body}");

        // BUG 16: hw_slots rate-limit config MUST NOT flip offline/absent MAC to online
        {
            let mut mgr = hw.lock().unwrap();
            let _ = mgr.allocate_or_update([0x02, 0x11, 0x32, 0x00, 0x00, 0x01], 5000, 10000, 0, true);
            let _ = mgr.allocate_or_update([0x02, 0x99, 0x88, 0x00, 0x00, 0x77], 2000, 4000, 0, true);
        }
        let body2 = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(body2.contains(r#""online":5"#), "{body2}");
        assert!(body2.contains(r#""offline":2"#), "{body2}");
        assert!(body2.contains(r#""total":7"#), "{body2}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn static_bind_without_name_omits_placeholder_host_and_preserves_lease_hostname() {
        let dir = temp_dir("static_bind_no_name");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 02:aa:bb:cc:dd:ee 192.168.100.55 MacBook-Air *\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let hw = Mutex::new(HwRateSlotManager::new());

        // 1. Omitted name/hostname must default to "" (never "host")
        let r_omit = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req(r#"{"action":"static_bind","ip":"192.168.100.55"}"#),
            &tx,
            &hw,
            &board,
            "sb-omit",
        );
        assert_eq!(r_omit.status, 200, "{}", resp_body(&r_omit));
        let b_omit = resp_body(&r_omit);
        assert!(b_omit.contains(r#""hostname":"""#), "{b_omit}");
        assert!(!b_omit.contains(r#""hostname":"host""#), "{b_omit}");

        let static_tsv = fs::read_to_string(tx.join("static_leases.tsv")).unwrap();
        assert!(static_tsv.contains("02:aa:bb:cc:dd:ee\t192.168.100.55"), "{static_tsv}");
        assert!(!static_tsv.contains("host"), "placeholder host polluted static_leases.tsv: {static_tsv}");
        assert!(!tx.join("client_names.tsv").exists(), "client_names.tsv must not be written when name is omitted");

        let list = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(list.contains(r#""static_bound":true"#), "{list}");
        assert!(list.contains(r#""static_ip":"192.168.100.55""#), "{list}");
        assert!(list.contains(r#""hostname":"MacBook-Air""#), "{list}");
        assert!(list.contains(r#""dhcp_hostname":"MacBook-Air""#), "{list}");

        // 2. Explicit empty / whitespace name must also store "" and never write "host"
        for (req_id, payload) in [
            ("sb-empty", r#"{"action":"static_bind","ip":"192.168.100.56","name":""}"#),
            ("sb-space", r#"{"action":"static_bind","ip":"192.168.100.57","hostname":"   ","name":"  "}"#),
        ] {
            let resp = handle_client_action(
                "02:aa:bb:cc:dd:ee",
                &make_req(payload),
                &tx,
                &hw,
                &board,
                req_id,
            );
            assert_eq!(resp.status, 200, "{}", resp_body(&resp));
            let body = resp_body(&resp);
            assert!(body.contains(r#""hostname":"""#), "{body}");
            let tsv = fs::read_to_string(tx.join("static_leases.tsv")).unwrap();
            assert!(!tsv.contains("host"), "{tsv}");
            assert!(!tx.join("client_names.tsv").exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrub_lease_content_for_mac_clears_host_and_stale_static_names_only() {
        let raw = concat!(
            "1735000000 02:aa:bb:cc:dd:ee 192.168.100.55 host 01:02:aa:bb:cc:dd:ee\n",
            "1735000001 02:11:22:33:44:55 192.168.100.66 host *\n",
            "1735000002 02:aa:bb:cc:dd:ee 192.168.100.56 My-Static-Box 01:02:aa:bb:cc:dd:ee\n",
            "1735000003 02:aa:bb:cc:dd:ee 192.168.100.57 iPhone-16 *\n",
            "1735000004 02:aa:bb:cc:dd:ee 192.168.100.58 * *\n",
            "duid 00:01:00:01:2a:3b:4c:5d\n",
        );
        let stale = vec!["my-static-box".to_string()];
        let scrubbed = scrub_lease_content_for_mac(raw, "02:aa:bb:cc:dd:ee", &stale)
            .expect("dirty lines for target MAC must be scrubbed");
        let expected = concat!(
            "1735000000 02:aa:bb:cc:dd:ee 192.168.100.55 * 01:02:aa:bb:cc:dd:ee\n",
            "1735000001 02:11:22:33:44:55 192.168.100.66 host *\n",
            "1735000002 02:aa:bb:cc:dd:ee 192.168.100.56 * 01:02:aa:bb:cc:dd:ee\n",
            "1735000003 02:aa:bb:cc:dd:ee 192.168.100.57 iPhone-16 *\n",
            "1735000004 02:aa:bb:cc:dd:ee 192.168.100.58 * *\n",
            "duid 00:01:00:01:2a:3b:4c:5d\n",
        );
        assert_eq!(scrubbed, expected);

        // Second pass is a no-op
        assert_eq!(
            scrub_lease_content_for_mac(&scrubbed, "02:aa:bb:cc:dd:ee", &stale),
            None
        );

        // Case-insensitive MAC & "HOST" without trailing newline
        assert_eq!(
            scrub_lease_content_for_mac(
                "1735000000 02:AA:BB:CC:DD:EE 192.168.100.55 HOST *",
                "02:aa:bb:cc:dd:ee",
                &[],
            ),
            Some("1735000000 02:AA:BB:CC:DD:EE 192.168.100.55 * *".to_string())
        );

        // Real device hostname with no matching stale_names stays untouched
        assert_eq!(
            scrub_lease_content_for_mac(
                "1735000000 02:aa:bb:cc:dd:ee 192.168.100.55 MacBook-Pro *\n",
                "02:aa:bb:cc:dd:ee",
                &[],
            ),
            None
        );

        // Atomic file helper updates dirty lease file, skips clean or missing files
        let dir = temp_dir("scrub_lease_file");
        let missing = dir.join("missing.leases");
        assert!(!scrub_dhcp_lease_hostname(&missing, "02:aa:bb:cc:dd:ee", &[]).unwrap());

        let leases = dir.join("dhcp.leases");
        fs::write(&leases, raw).unwrap();
        assert!(scrub_dhcp_lease_hostname(&leases, "02:aa:bb:cc:dd:ee", &stale).unwrap());
        assert_eq!(fs::read_to_string(&leases).unwrap(), expected);
        assert!(!scrub_dhcp_lease_hostname(&leases, "02:aa:bb:cc:dd:ee", &stale).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn managed_fttr_and_mesh_subnodes_are_tagged_preserving_wired_counts() {
        let dir = temp_dir("fttr_subnode_tag");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("proc/net")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1798059986 90:b9:42:a6:d8:8e 192.168.10.20 FTTRSub_G2760 *\n\
             1798059986 aa:bb:cc:dd:ee:22 192.168.10.21 MeshSub_AP *\n\
             1798059986 00:11:22:33:44:55 192.168.10.50 Mac *\n",
        )
        .unwrap();
        fs::write(
            sys.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.10.20    0x1         0x2         90:b9:42:a6:d8:8e     *        br-lan\n\
             192.168.10.21    0x1         0x2         aa:bb:cc:dd:ee:22     *        br-lan\n\
             192.168.10.50    0x1         0x2         00:11:22:33:44:55     *        br-lan\n",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zmesh_nodes.json"),
            r#"{"count":3,"nodes":[
              {"node_id":"fttr-g2760","al_mac":"90:b9:42:a6:d8:8e","model":"ZXEN G2760","proto_id":"zte_oem","backhaul_port":"fttr0","role":"agent","enrolled":true,"online":true,"clients":[{"mac":"ea:08:a1:c2:45:36","ip":"192.168.10.60","conn_type":"wifi","band":"5G","signal":-51}]},
              {"node_id":"eth-mesh","al_mac":"aa:bb:cc:dd:ee:22","model":"G1612-C","proto_id":"easymesh","backhaul_port":"lan2","role":"agent","managed":true,"online":true,"clients":[]},
              {"node_id":"unmanaged-peer","al_mac":"00:11:22:33:44:55","model":"ForeignAP","proto_id":"easymesh","backhaul_port":"lan1","role":"agent","managed":false,"online":true,"clients":[]}
            ]}"#,
        )
        .unwrap();

        let board = BoardCapabilities::g100p_17n6();
        let hw = Mutex::new(HwRateSlotManager::new());
        let (clients, _) = collect_clients(Some(&sys), &tx, &hw);

        let fttr = clients.iter().find(|c| c.mac == "90:b9:42:a6:d8:8e").unwrap();
        assert!(fttr.is_mesh_node);
        assert_eq!(fttr.mesh_node_model, "ZXEN G2760");
        assert_eq!(fttr.mesh_node_role, "agent");
        assert_eq!(fttr.interface, "fttr0");
        assert_eq!(fttr.port_label, "FTTR 光口");
        assert_eq!(fttr.access_type, "wired");

        let mesh_eth = clients.iter().find(|c| c.mac == "aa:bb:cc:dd:ee:22").unwrap();
        assert!(mesh_eth.is_mesh_node);
        assert_eq!(mesh_eth.mesh_node_model, "G1612-C");
        assert_eq!(mesh_eth.mesh_node_role, "agent");
        assert_eq!(mesh_eth.interface, "br-lan");
        assert_eq!(mesh_eth.port_label, "Mesh 节点");
        assert_eq!(mesh_eth.access_type, "wired");

        // Unmanaged neighbor must NOT be tagged as managed mesh node
        let mac = clients.iter().find(|c| c.mac == "00:11:22:33:44:55").unwrap();
        assert!(!mac.is_mesh_node);
        assert_eq!(mac.mesh_node_model, "");
        assert_eq!(mac.mesh_node_role, "");
        assert_eq!(mac.port_label, "");

        let body = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(body.contains(r#""wired":3"#), "{body}");
        assert!(body.contains(r#""wireless":1"#), "{body}");
        assert!(body.contains(r#""is_mesh_node":true"#), "{body}");
        assert!(body.contains(r#""mesh_node_model":"ZXEN G2760""#), "{body}");
        assert!(body.contains(r#""mesh_node_role":"agent""#), "{body}");
        assert!(body.contains(r#""port_label":"FTTR 光口""#), "{body}");
        assert!(body.contains(r#""port_label":"Mesh 节点""#), "{body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_client_throughput_computes_rx_tx_bitrate_without_altering_hw_rate_limits() {
        let dir = temp_dir("client_live_rate");
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("proc/net")).unwrap();

        let mac = "00:11:22:33:44:55".to_string();
        let mut by_mac = BTreeMap::new();
        by_mac.insert(
            mac.clone(),
            new_client_entry(
                mac.clone(),
                "192.168.10.50".to_string(),
                "Mac".to_string(),
                "br-lan".to_string(),
                "wired",
                true,
                0,
            ),
        );

        // Poll 1: conntrack baseline (non-offloaded)
        fs::write(
            sys.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.10.50 dst=1.1.1.1 sport=51000 dport=443 packets=10 bytes=10000 src=1.1.1.1 dst=203.0.113.1 sport=443 dport=51000 packets=50 bytes=100000 [ASSURED]\n",
        )
        .unwrap();
        let mut tracker = ClientRateTracker::default();
        tracker.sample_at(Some(&sys), &mut by_mac, 10_000);
        assert_eq!(by_mac[&mac].rx_bytes, 100_000);
        assert_eq!(by_mac[&mac].tx_bytes, 10_000);
        assert_eq!(by_mac[&mac].rx_bit_s, 0);
        assert_eq!(by_mac[&mac].tx_bit_s, 0);
        // Configured HW rate limits remain 0 (unthrottled)
        assert_eq!(by_mac[&mac].upload_bit_s, 0);
        assert_eq!(by_mac[&mac].download_bit_s, 0);

        // Poll 2 (+2000ms): +500_000 RX bytes -> 2_000_000 bit/s, +100_000 TX bytes -> 400_000 bit/s
        fs::write(
            sys.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.10.50 dst=1.1.1.1 sport=51000 dport=443 packets=20 bytes=110000 src=1.1.1.1 dst=203.0.113.1 sport=443 dport=51000 packets=500 bytes=600000 [ASSURED]\n",
        )
        .unwrap();
        tracker.sample_at(Some(&sys), &mut by_mac, 12_000);
        assert_eq!(by_mac[&mac].rx_bytes, 600_000);
        assert_eq!(by_mac[&mac].tx_bytes, 110_000);
        assert_eq!(by_mac[&mac].rx_bit_s, 2_000_000);
        assert_eq!(by_mac[&mac].tx_bit_s, 400_000);
        assert_eq!(by_mac[&mac].upload_bit_s, 0);
        assert_eq!(by_mac[&mac].download_bit_s, 0);

        // Poll 3 (+100ms, below MIN_CLIENT_RATE_WINDOW_MS): preserves previous computed rate
        tracker.sample_at(Some(&sys), &mut by_mac, 12_100);
        assert_eq!(by_mac[&mac].rx_bit_s, 2_000_000);
        assert_eq!(by_mac[&mac].tx_bit_s, 400_000);

        // Also test nf_flowtable_clients offloaded byte deltas (skips record=ip and HW_OFFLOAD conntrack double-count)
        let mut ft_tracker = ClientRateTracker::default();
        fs::write(
            sys.join("proc/net/nf_flowtable_clients"),
            "record=mac client_mac=00:11:22:33:44:55 total_upload_bytes=10000 total_download_bytes=200000\n\
             record=ip client_mac=00:11:22:33:44:55 total_upload_bytes=999999 total_download_bytes=999999\n",
        )
        .unwrap();
        fs::write(
            sys.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.10.50 dst=1.1.1.1 sport=51000 dport=443 packets=10 bytes=10000 src=1.1.1.1 dst=203.0.113.1 sport=443 dport=51000 packets=50 bytes=200000 [HW_OFFLOAD]\n",
        )
        .unwrap();
        ft_tracker.sample_at(Some(&sys), &mut by_mac, 20_000);
        assert_eq!(by_mac[&mac].rx_bytes, 200_000);
        assert_eq!(by_mac[&mac].tx_bytes, 10_000);

        fs::write(
            sys.join("proc/net/nf_flowtable_clients"),
            "record=mac client_mac=00:11:22:33:44:55 total_upload_bytes=60000 total_download_bytes=1200000\n",
        )
        .unwrap();
        ft_tracker.sample_at(Some(&sys), &mut by_mac, 21_000);
        assert_eq!(by_mac[&mac].rx_bytes, 1_200_000);
        assert_eq!(by_mac[&mac].tx_bytes, 60_000);
        assert_eq!(by_mac[&mac].rx_bit_s, 8_000_000);
        assert_eq!(by_mac[&mac].tx_bit_s, 400_000);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clients_list_demotes_ghost_arp_phone_when_brforward_has_no_wired_port() {
        let dir = temp_dir("clients_brfwd_gate");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("proc/net")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        for (port, pno, carrier) in [("lan1", "0x1", "0"), ("lan2", "0x2", "1"), ("zte-mld0", "0x3", "1")] {
            fs::create_dir_all(sys.join(format!("sys/class/net/br-lan/brif/{port}"))).unwrap();
            fs::write(sys.join(format!("sys/class/net/br-lan/brif/{port}/port_no")), format!("{pno}\n")).unwrap();
            fs::create_dir_all(sys.join(format!("sys/class/net/{port}"))).unwrap();
            fs::write(sys.join(format!("sys/class/net/{port}/carrier")), format!("{carrier}\n")).unwrap();
        }
        let make_fdb = |mac: [u8; 6], pno: u16, is_local: u8| -> [u8; 16] {
            let mut rec = [0u8; 16];
            rec[0..6].copy_from_slice(&mac);
            rec[6] = (pno & 0xff) as u8;
            rec[7] = is_local;
            rec[12] = ((pno >> 8) & 0xff) as u8;
            rec
        };
        let mut brfwd = Vec::new();
        brfwd.extend_from_slice(&make_fdb([0x00, 0xe0, 0x4c, 0x00, 0x00, 0x11], 2, 0));
        brfwd.extend_from_slice(&make_fdb([0x00, 0xe0, 0x4c, 0x00, 0x00, 0x12], 1, 0));
        fs::write(sys.join("sys/class/net/br-lan/brforward"), &brfwd).unwrap();

        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1798116234 a2:a7:08:a3:e0:29 192.168.10.149 iPhone *\n\
             1798116234 00:e0:4c:00:00:11 192.168.10.20 WiredNAS *\n\
             1798116234 00:e0:4c:00:00:12 192.168.10.21 UnpluggedPC *\n",
        )
        .unwrap();
        fs::write(
            sys.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.10.149   0x1         0x2         a2:a7:08:a3:e0:29     *        br-lan\n\
             192.168.10.20    0x1         0x2         00:e0:4c:00:00:11     *        br-lan\n\
             192.168.10.21    0x1         0x2         00:e0:4c:00:00:12     *        br-lan\n",
        )
        .unwrap();

        let hw = Mutex::new(HwRateSlotManager::new());
        let (list, _) = collect_clients(Some(&sys), &tx, &hw);
        let iphone = list.iter().find(|c| c.mac == "a2:a7:08:a3:e0:29").unwrap();
        assert!(!iphone.online, "departed iPhone with stale br-lan ARP must be offline");

        let unplugged = list.iter().find(|c| c.mac == "00:e0:4c:00:00:12").unwrap();
        assert!(!unplugged.online, "device on carrier=0 lan1 must be offline");

        let nas = list.iter().find(|c| c.mac == "00:e0:4c:00:00:11").unwrap();
        assert!(nas.online, "device on carrier=1 lan2 FDB must stay online");
        assert_eq!(nas.interface, "lan2");
        assert_eq!(nas.port_label, "LAN2");
        assert_eq!(nas.access_type, "wired");

        let _ = fs::remove_dir_all(&dir);
    }
}
