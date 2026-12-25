// SPDX-License-Identifier: GPL-2.0-only
//! Mesh node normalization/partitioning, room labels, remote STA parsing, protocol matrix, and GET handler.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::domains_net::{
    build_read_receipt, extract_json_i64_flex, find_json_array_body, parse_uci_file,
    split_json_array_objects, write_board_header, UciSection,
};
use crate::http::{extract_json_bool, extract_json_string, extract_json_u64, HttpResponse};
use crate::infra::json::extract_json_value_raw;
use crate::infra::sys::write_file_atomic;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::rpc::{
    extract_json_object_raw, fetch_legacy_mesh_status_json, fetch_zmesh_modules_json,
    fetch_zmesh_nodes_json, fetch_zmesh_status_json, is_proc_running, is_valid_mac_colon,
    parse_simple_json_string_map, protocol_display_label, read_fixture_json, zmesh_rpc_call,
    ZMESH_SOCK_PATH,
};

pub const MESH_ROOMS_REL_PATH: &str = "/etc/ferro/mesh-rooms.json";
pub(super) static MESH_ROOMS_LOCK: Mutex<()> = Mutex::new(());

pub fn load_mesh_rooms(sysroot: Option<&Path>) -> BTreeMap<String, String> {
    let path = resolve_in_sysroot(sysroot, MESH_ROOMS_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let obj = extract_json_object_raw(&raw, "rooms").unwrap_or(raw);
    parse_simple_json_string_map(&obj)
}

pub fn save_mesh_rooms(
    sysroot: Option<&Path>,
    rooms: &BTreeMap<String, String>,
) -> Result<(), String> {
    let path = resolve_in_sysroot(sysroot, MESH_ROOMS_REL_PATH);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create mesh-rooms dir failed: {e}"))?;
    }
    let mut w = JsonWriter::with_capacity(256 + rooms.len() * 48);
    w.begin_obj();
    w.key_obj("rooms");
    for (mac, label) in rooms {
        w.kv_str(mac, label);
    }
    w.end_obj();
    w.end_obj();
    write_file_atomic(&path, &w.into_string())
        .map_err(|e| format!("write mesh-rooms.json failed: {e}"))
}

/// Remote client (Wi-Fi STA or wired LAN client) associated with a Mesh / FTTR sub-node
/// reported by `zmeshd` (`zmesh.nodes.list`).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct MeshRemoteClient {
    pub ip: String,
    pub hostname: String,
    pub band: String,
    pub phy_mode: String,
    pub signal_dbm: Option<i32>,
    pub tx_mbps: Option<f64>,
    pub rx_mbps: Option<f64>,
    pub managed_node: bool,
    pub is_wireless: bool,
    pub node_al_mac: String,
    pub node_id: String,
    pub bssid: String,
    pub port_label: String,
}

const MAX_REMOTE_STA_AGE_MS: u64 = 120_000;

fn is_stale_remote_client(cobj: &str) -> bool {
    extract_top_json_bool_flex(cobj, "online") == Some(false)
        || extract_json_u64(cobj, "age_ms").is_some_and(|age| age > MAX_REMOTE_STA_AGE_MS)
}

fn normalize_mesh_mac(raw: &str) -> String {
    let mac = raw.trim().replace('-', ":").to_ascii_lowercase();
    if is_valid_mac_colon(&mac)
        && mac != "00:00:00:00:00:00"
        && mac != "ff:ff:ff:ff:ff:ff"
    {
        mac
    } else {
        String::new()
    }
}

/// Normalize a Wi-Fi band string into canonical `"2.4G"`, `"5G"`, `"6G"`, or `""`.
pub(crate) fn normalize_mesh_band(raw: &str) -> &'static str {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return "";
    }
    if s == "6" || s == "6g" || s == "6ghz" || s == "6 ghz" || s.starts_with("6g") {
        return "6G";
    }
    if s == "5"
        || s == "5g"
        || s == "5ghz"
        || s == "5 ghz"
        || s == "5gl"
        || s == "5gh"
        || s.starts_with("5g")
    {
        return "5G";
    }
    if s == "2"
        || s == "2g"
        || s == "2ghz"
        || s == "24g"
        || s == "2.4"
        || s == "2.4g"
        || s == "2.4ghz"
        || s == "2.4 ghz"
        || s.starts_with("2.4g")
        || s.starts_with("2g")
    {
        return "2.4G";
    }
    ""
}

fn infer_band_from_ruid(ruid: &str) -> &'static str {
    let lo = ruid.trim().replace('-', ":").to_ascii_lowercase();
    // ZTE FTTR ASCII RUID prefixes: "MAP24*" / "MAP2G*", "MAP5G*", "MAP6G*"
    if lo.starts_with("4d:41:50:32:34") || lo.starts_with("4d:41:50:32:47") {
        return "2.4G";
    }
    if lo.starts_with("4d:41:50:35:47") {
        return "5G";
    }
    if lo.starts_with("4d:41:50:36:47") {
        return "6G";
    }
    ""
}

fn has_band_suffix(lo: &str, suf: &str) -> bool {
    if let Some(prefix) = lo.strip_suffix(suf) {
        prefix.is_empty() || prefix.ends_with(|c: char| !c.is_ascii_alphanumeric())
    } else {
        false
    }
}

fn infer_band_from_ssid(ssid: &str) -> &'static str {
    let lo = ssid.trim().to_ascii_lowercase();
    if lo.is_empty() {
        return "";
    }
    if has_band_suffix(&lo, "6ghz") || has_band_suffix(&lo, "6g") {
        return "6G";
    }
    if has_band_suffix(&lo, "5ghz") || has_band_suffix(&lo, "5g") {
        return "5G";
    }
    if has_band_suffix(&lo, "2.4ghz")
        || has_band_suffix(&lo, "2.4g")
        || has_band_suffix(&lo, "2ghz")
        || has_band_suffix(&lo, "2g")
    {
        return "2.4G";
    }
    ""
}

fn infer_band_from_phy_mode(phy_mode: &str) -> &'static str {
    let lo = phy_mode.trim().to_ascii_lowercase();
    if lo.is_empty() {
        return "";
    }
    if lo.contains("11ac") || lo.contains("vht") || lo == "11a" || lo == "a" {
        return "5G";
    }
    if lo == "11b" || lo == "11g" || lo == "11bg" || lo == "b" || lo == "g" || lo == "bg" {
        return "2.4G";
    }
    ""
}

fn infer_radio_band(band_raw: &str, channel: u64, ruid: &str, ssid: &str) -> &'static str {
    let from_ruid = infer_band_from_ruid(ruid);
    if !from_ruid.is_empty() {
        return from_ruid;
    }
    let from_band = normalize_mesh_band(band_raw);
    if from_band == "6G" {
        return "6G";
    }
    if (1..=14).contains(&channel) {
        return "2.4G";
    }
    if (32..=177).contains(&channel) {
        return "5G";
    }
    if (180..=233).contains(&channel) {
        return "6G";
    }
    if !from_band.is_empty() {
        return from_band;
    }
    infer_band_from_ssid(ssid)
}

pub(crate) fn parse_mesh_remote_clients_json(
    raw_nodes_result: &str,
) -> BTreeMap<String, MeshRemoteClient> {
    struct NodeRadioHint {
        bssid: String,
        band: &'static str,
    }

    let mut out: BTreeMap<String, MeshRemoteClient> = BTreeMap::new();
    let Some(arr_body) = find_json_array_body(raw_nodes_result, "nodes") else {
        return out;
    };
    for obj in split_json_array_objects(arr_body) {
        if extract_top_json_bool_flex(obj, "online") == Some(false) {
            continue;
        }
        let managed_node = extract_top_json_bool_flex(obj, "managed").unwrap_or(true);
        let node_al_mac = extract_json_string(obj, "al_mac")
            .or_else(|| extract_json_string(obj, "mac"))
            .map(|s| normalize_mesh_mac(&s))
            .unwrap_or_default();
        let node_id = extract_json_string(obj, "node_id")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let mut radio_count = 0usize;
        let mut radio_hints: Vec<NodeRadioHint> = Vec::new();
        if let Some(rb) = find_json_array_body(obj, "radios") {
            for robj in split_json_array_objects(rb) {
                radio_count += 1;
                let r_bssid = extract_json_string(robj, "bssid")
                    .map(|s| normalize_mesh_mac(&s))
                    .unwrap_or_default();
                let r_ruid = extract_json_string(robj, "ruid").unwrap_or_default();
                let r_band_raw = extract_json_string(robj, "band").unwrap_or_default();
                let r_ch = extract_json_u64(robj, "channel").unwrap_or(0);
                let r_ssid = extract_json_string(robj, "ssid").unwrap_or_default();
                let inferred = infer_radio_band(&r_band_raw, r_ch, &r_ruid, &r_ssid);
                if !inferred.is_empty() {
                    radio_hints.push(NodeRadioHint {
                        bssid: r_bssid,
                        band: inferred,
                    });
                }
            }
        }

        let Some(cb) = find_json_array_body(obj, "clients") else {
            continue;
        };
        for cobj in split_json_array_objects(cb) {
            if is_stale_remote_client(cobj) {
                continue;
            }
            let Some(mac_raw) = extract_json_string(cobj, "mac") else {
                continue;
            };
            let mac = normalize_mesh_mac(&mac_raw);
            if mac.is_empty() {
                continue;
            }
            let conn_type = extract_json_string(cobj, "conn_type")
                .or_else(|| extract_json_string(cobj, "access_type"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let band_raw = extract_json_string(cobj, "band").unwrap_or_default();
            let phy_mode = extract_json_string(cobj, "phy_mode").unwrap_or_default();
            let bssid = extract_json_string(cobj, "bssid")
                .map(|s| normalize_mesh_mac(&s))
                .unwrap_or_default();
            let port_label = extract_json_string(cobj, "port_label")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let signal_dbm = extract_json_i64_flex(cobj, "signal")
                .or_else(|| extract_json_i64_flex(cobj, "signal_dbm"))
                .or_else(|| extract_json_i64_flex(cobj, "rssi"))
                .filter(|&v| (-120..0).contains(&v))
                .map(|v| v as i32);

            // A bridge label alone is not evidence of a physical port on the remote node.
            let port = port_label.to_ascii_lowercase();
            let physical_port = port == "mesh-eth"
                || ["lan", "eth"].iter().any(|prefix| {
                    port.strip_prefix(prefix).is_some_and(|n| n.trim().parse::<u8>().is_ok())
                });
            let is_wired_conn = conn_type.starts_with("wired")
                || matches!(conn_type.as_str(), "mesh_eth" | "mesh-eth")
                || conn_type.starts_with("lan")
                || conn_type.starts_with("eth")
                || (conn_type.is_empty()
                    && physical_port
                    && signal_dbm.is_none()
                    && band_raw.trim().is_empty()
                    && bssid.is_empty());
            let is_wifi_conn = !is_wired_conn
                && (conn_type.starts_with("wifi")
                    || conn_type.starts_with("wireless")
                    || signal_dbm.is_some()
                    || !band_raw.trim().is_empty()
                    || !bssid.is_empty());
            if !is_wired_conn && !is_wifi_conn {
                continue;
            }

            let norm_band = if is_wifi_conn {
                let mut b = normalize_mesh_band(&band_raw);
                if b.is_empty() && !bssid.is_empty() {
                    let mut matched: Option<&'static str> = None;
                    let mut ambiguous = false;
                    for rh in &radio_hints {
                        if !rh.bssid.is_empty() && rh.bssid == bssid {
                            match matched {
                                None => matched = Some(rh.band),
                                Some(prev) if prev != rh.band => {
                                    ambiguous = true;
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    if !ambiguous {
                        if let Some(mb) = matched {
                            b = mb;
                        }
                    }
                }
                if b.is_empty() && bssid.is_empty() && radio_count == 1 && radio_hints.len() == 1 {
                    b = radio_hints[0].band;
                }
                if b.is_empty() {
                    b = infer_band_from_phy_mode(&phy_mode);
                }
                b
            } else {
                ""
            };

            let tx_mbps = extract_json_u64(cobj, "tx_mbps")
                .or_else(|| extract_json_u64(cobj, "tx_rate_mbps"))
                .filter(|&v| v > 0)
                .map(|v| v as f64);
            let rx_mbps = extract_json_u64(cobj, "rx_mbps")
                .or_else(|| extract_json_u64(cobj, "rx_rate_mbps"))
                .filter(|&v| v > 0)
                .map(|v| v as f64);
            let ip = extract_json_string(cobj, "ip").unwrap_or_default();
            let hostname = extract_json_string(cobj, "hostname")
                .filter(|h| h != "*")
                .unwrap_or_default();

            let cand = MeshRemoteClient {
                ip,
                hostname,
                band: norm_band.to_string(),
                phy_mode: if is_wifi_conn {
                    phy_mode.trim().to_string()
                } else {
                    String::new()
                },
                signal_dbm: if is_wifi_conn { signal_dbm } else { None },
                tx_mbps,
                rx_mbps,
                managed_node,
                is_wireless: is_wifi_conn,
                node_al_mac: node_al_mac.clone(),
                node_id: node_id.clone(),
                bssid: if is_wifi_conn { bssid } else { String::new() },
                port_label,
            };
            match out.get_mut(&mac) {
                Some(prev) => {
                    if cand.managed_node && !prev.managed_node {
                        *prev = cand;
                    } else if !cand.managed_node && prev.managed_node {
                        // Preserve managed node affiliation over unmanaged discovered neighbor
                    } else {
                        let replace = if cand.is_wireless && !prev.is_wireless {
                            true
                        } else if !cand.is_wireless && prev.is_wireless {
                            false
                        } else {
                            match (prev.signal_dbm, cand.signal_dbm) {
                                (None, Some(_)) => true,
                                (Some(a), Some(b)) => b > a,
                                _ => false,
                            }
                        };
                        if replace {
                            *prev = cand;
                        } else {
                            if prev.ip.is_empty() && !cand.ip.is_empty() {
                                prev.ip = cand.ip;
                            }
                            if prev.hostname.is_empty() && !cand.hostname.is_empty() {
                                prev.hostname = cand.hostname;
                            }
                            if prev.band.is_empty() && !cand.band.is_empty() {
                                prev.band = cand.band;
                            }
                            if prev.phy_mode.is_empty() && !cand.phy_mode.is_empty() {
                                prev.phy_mode = cand.phy_mode;
                            }
                            if prev.tx_mbps.is_none() {
                                prev.tx_mbps = cand.tx_mbps;
                            }
                            if prev.rx_mbps.is_none() {
                                prev.rx_mbps = cand.rx_mbps;
                            }
                            if prev.node_al_mac.is_empty() && !cand.node_al_mac.is_empty() {
                                prev.node_al_mac = cand.node_al_mac;
                            }
                            if prev.node_id.is_empty() && !cand.node_id.is_empty() {
                                prev.node_id = cand.node_id;
                            }
                            if prev.bssid.is_empty() && !cand.bssid.is_empty() {
                                prev.bssid = cand.bssid;
                            }
                            if prev.port_label.is_empty() && !cand.port_label.is_empty() {
                                prev.port_label = cand.port_label;
                            }
                        }
                    }
                }
                None => {
                    out.insert(mac, cand);
                }
            }
        }
    }
    out
}

/// Fast TTL-cached lookup of remote Wi-Fi and wired clients associated with Mesh / FTTR sub-nodes
/// so Overview and Clients share identical node affiliation, band normalization, and online state.
pub(crate) fn fetch_mesh_remote_clients(
    sysroot: Option<&Path>,
) -> BTreeMap<String, MeshRemoteClient> {
    if sysroot.is_some() {
        let raw = zmesh_rpc_call(sysroot, "zmesh.nodes.list", None, 400)
            .ok()
            .or_else(|| read_fixture_json(sysroot, "tmp/zmesh_nodes.json"));
        return raw
            .as_deref()
            .map(parse_mesh_remote_clients_json)
            .unwrap_or_default();
    }
    static CACHE: OnceLock<Mutex<(u64, BTreeMap<String, MeshRemoteClient>)>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new((0, BTreeMap::new())));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != 0 && now.saturating_sub(g.0) < 3000 {
            return g.1.clone();
        }
    }
    let fresh = if Path::new(ZMESH_SOCK_PATH).exists() {
        zmesh_rpc_call(None, "zmesh.nodes.list", None, 400)
            .ok()
            .as_deref()
            .map(parse_mesh_remote_clients_json)
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    g.0 = monotonic_ms().max(1);
    g.1 = fresh.clone();
    fresh
}

const UBUS_SOCK_PATH: &str = "/var/run/ubus/ubus.sock";
pub(super) const FTTR_STATUS_MOCK_PATH: &str = "/tmp/zte-fttr-status.json";

fn is_valid_ipv4(raw: &str) -> bool {
    raw.trim().parse::<Ipv4Addr>().is_ok_and(|ip| {
        !ip.is_unspecified() && !ip.is_loopback() && !ip.is_broadcast() && !ip.is_multicast()
    })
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
            c => out.push(c),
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

fn extract_top_json_bool_flex(obj: &str, key: &str) -> Option<bool> {
    match extract_json_value_raw(obj, key)? {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_u64_dec_or_hex(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn extract_top_json_u64(obj: &str, key: &str) -> Option<u64> {
    let raw = extract_json_value_raw(obj, key)?;
    if raw == "null" {
        return None;
    }
    if raw.starts_with('"') {
        let s = extract_top_json_string(obj, key)?;
        return parse_u64_dec_or_hex(&s);
    }
    raw.parse::<u64>().ok()
}

fn extract_top_json_f64(obj: &str, key: &str) -> Option<f64> {
    let raw = extract_json_value_raw(obj, key)?;
    if raw == "null" {
        return None;
    }
    if raw.starts_with('"') {
        let s = extract_top_json_string(obj, key)?;
        return s.trim().parse::<f64>().ok().filter(|v| v.is_finite());
    }
    raw.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// Build a normalized lowercase `mac -> ipv4` map from `/tmp/dhcp.leases` and `/proc/net/arp`.
/// Precedence: reachable ARP (`flags & 0x2 != 0`) > DHCP lease > non-reachable ARP.
/// Zero/broadcast MACs and `0.0.0.0` (or invalid/non-unicast IPv4) entries are ignored.
pub(super) fn load_mac_ip_map(sysroot: Option<&Path>) -> BTreeMap<String, String> {
    let mut stale_arp: BTreeMap<String, String> = BTreeMap::new();
    let mut reachable_arp: BTreeMap<String, String> = BTreeMap::new();

    let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
    if let Ok(raw) = fs::read_to_string(&arp_path) {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let ip = toks[0].trim();
            if !is_valid_ipv4(ip) {
                continue;
            }
            let mac = normalize_mesh_mac(toks[3]);
            if mac.is_empty() {
                continue;
            }
            let flags = u32::from_str_radix(
                toks[2].trim_start_matches("0x").trim_start_matches("0X"),
                16,
            )
            .unwrap_or(0);
            if (flags & 0x2) != 0 {
                reachable_arp.insert(mac, ip.to_string());
            } else {
                stale_arp.entry(mac).or_insert_with(|| ip.to_string());
            }
        }
    }

    let mut out = stale_arp;
    let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
    if let Ok(raw) = fs::read_to_string(&leases_path) {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 3 {
                continue;
            }
            let mac = normalize_mesh_mac(toks[1]);
            let ip = toks[2].trim();
            if !mac.is_empty() && is_valid_ipv4(ip) {
                out.insert(mac, ip.to_string());
            }
        }
    }

    for (mac, ip) in reachable_arp {
        out.insert(mac, ip);
    }
    out
}

/// Build a normalized lowercase `mac -> hostname` map from `/tmp/dhcp.leases` + custom nicknames.
/// Ignores placeholder `*`, `-`, and empty hostnames.
fn load_dhcp_hostname_map(sysroot: Option<&Path>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
    if let Ok(raw) = fs::read_to_string(&leases_path) {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let mac = normalize_mesh_mac(toks[1]);
            let host = toks[3].trim();
            if !mac.is_empty() && !host.is_empty() && host != "*" && host != "-" {
                out.insert(mac, host.to_string());
            }
        }
    }
    let meta = crate::domains_net::load_client_meta(sysroot);
    for (mac_raw, nick) in meta.notes {
        let mac = normalize_mesh_mac(&mac_raw);
        let n = nick.trim();
        if !mac.is_empty() && !n.is_empty() {
            out.insert(mac, n.to_string());
        }
    }
    out
}

fn patch_empty_json_str_field(obj: &mut String, key: &str, new_val: &str) {
    let mut val_jw = JsonWriter::with_capacity(new_val.len() + 2);
    val_jw.val_str(new_val);
    let quoted_val = val_jw.into_string();

    for empty_pat in [
        format!("\"{key}\":\"\""),
        format!("\"{key}\": \"\""),
        format!("\"{key}\":\"0.0.0.0\""),
        format!("\"{key}\": \"0.0.0.0\""),
    ] {
        if let Some(pos) = obj.find(&empty_pat) {
            let replacement = format!("\"{key}\":{quoted_val}");
            obj.replace_range(pos..pos + empty_pat.len(), &replacement);
            return;
        }
    }
    if extract_top_json_string(obj, key).is_none() {
        if let Some(close_pos) = obj.rfind('}') {
            let sep = if obj[..close_pos].trim_end().ends_with('{') {
                ""
            } else {
                ","
            };
            obj.insert_str(close_pos, &format!("{sep}\"{key}\":{quoted_val}"));
        }
    }
}

fn enrich_client_json_obj(
    cobj: &str,
    mac_ip_map: &BTreeMap<String, String>,
    mac_hostname_map: &BTreeMap<String, String>,
    discovered_map: &std::collections::HashMap<String, crate::device_id::DiscoveredDevice>,
    dhcp_fp_map: &std::collections::HashMap<String, crate::device_id::DhcpFingerprintRecord>,
) -> String {
    let Some(mac_raw) = extract_top_json_string(cobj, "mac") else {
        return cobj.to_string();
    };
    let mac = normalize_mesh_mac(&mac_raw);
    if mac.is_empty() {
        return cobj.to_string();
    }
    let cur_ip = extract_top_json_string(cobj, "ip").unwrap_or_default();
    let need_ip = cur_ip.trim().is_empty() || cur_ip.trim() == "0.0.0.0";
    let new_ip = if need_ip {
        mac_ip_map.get(&mac).map(String::as_str)
    } else {
        None
    };
    let cur_host = extract_top_json_string(cobj, "hostname").unwrap_or_default();
    let dhcp_hint = mac_hostname_map.get(&mac).map(String::as_str).unwrap_or("");
    let id = crate::device_id::resolve_identity(
        &mac,
        if !cur_host.trim().is_empty() {
            cur_host.trim()
        } else {
            dhcp_hint
        },
        discovered_map.get(&mac),
        dhcp_fp_map.get(&mac),
    );
    let new_host = if cur_host.trim().is_empty() {
        if !dhcp_hint.is_empty() && id.name_source != "mdns" && id.name_source != "ssdp" {
            Some(dhcp_hint.to_string())
        } else if !id.best_name.is_empty() {
            Some(id.best_name.clone())
        } else {
            None
        }
    } else {
        None
    };

    let mut out = cobj.to_string();
    if let Some(ip) = new_ip {
        patch_empty_json_str_field(&mut out, "ip", ip);
    }
    if let Some(ref host) = new_host {
        patch_empty_json_str_field(&mut out, "hostname", host);
    }
    if !id.vendor.is_empty() {
        patch_empty_json_str_field(&mut out, "vendor", &id.vendor);
    }
    if !id.model.is_empty() {
        patch_empty_json_str_field(&mut out, "device_model", &id.model);
    }
    if !id.category.is_empty() {
        patch_empty_json_str_field(&mut out, "device_category", &id.category);
    }
    if !id.name_source.is_empty() {
        patch_empty_json_str_field(&mut out, "name_source", &id.name_source);
    }
    out
}

fn load_local_lan_ip(sysroot: Option<&Path>) -> Option<String> {
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let lan = net_uci
        .iter()
        .find(|s| s.stype == "interface" && s.name == "lan")?;
    let raw = lan
        .opt("ipaddr")
        .or_else(|| {
            lan.lists
                .get("ipaddr")
                .and_then(|v| v.first())
                .map(String::as_str)
        })?;
    let ip = raw.split('/').next()?.trim();
    is_valid_ipv4(ip).then(|| ip.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalEthPort {
    port: u64,
    name: String,
    up: bool,
    speed_mbps: u64,
}

fn load_local_lan_ports(sysroot: Option<&Path>) -> Vec<LocalEthPort> {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let Ok(rd) = fs::read_dir(&net_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(raw_name) = fname.to_str() else {
            continue;
        };
        let Some(num_str) = raw_name.strip_prefix("lan") else {
            continue;
        };
        if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(port) = num_str.parse::<u64>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let dir = ent.path();
        let up = match fs::read_to_string(dir.join("carrier")) {
            Ok(s) => s.trim() == "1",
            Err(_) => fs::read_to_string(dir.join("operstate"))
                .map(|s| s.trim().eq_ignore_ascii_case("up"))
                .unwrap_or(false),
        };
        let speed_mbps = if up {
            fs::read_to_string(dir.join("speed"))
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|&v| v > 0)
                .map(|v| v as u64)
                .unwrap_or(0)
        } else {
            0
        };
        found.push(LocalEthPort {
            port,
            name: format!("LAN{port}"),
            up,
            speed_mbps,
        });
    }
    found.sort_by_key(|p| p.port);
    found
}

fn format_local_lan_ports_json(ports: &[LocalEthPort]) -> (u64, u64, String) {
    let mut w = JsonWriter::with_capacity(ports.len() * 64 + 4);
    w.begin_arr();
    let mut up_count = 0u64;
    for p in ports {
        if p.up {
            up_count += 1;
        }
        w.begin_obj();
        w.kv_str("name", &p.name);
        w.kv_u64("port", p.port);
        w.kv_bool("up", p.up);
        w.kv_u64("speed_mbps", p.speed_mbps);
        w.end_obj();
    }
    w.end_arr();
    (ports.len() as u64, up_count, w.into_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FttrUniPort {
    pub(super) port: u64,
    pub(super) link: bool,
    pub(super) speed_mbps: u64,
    pub(super) max_speed_mbps: u64,
    pub(super) vlan_id: u64,
    pub(super) admin_locked: bool,
    pub(super) duplex: String,
    pub(super) speed_mode: String,
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
    pub(super) rx_packets: u64,
    pub(super) tx_packets: u64,
    pub(super) crc_errors: u64,
    pub(super) drop_events: u64,
    pub(super) me_inst: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct FttrOnuInfo {
    pub(super) onu_id: u64,
    pub(super) sn: String,
    pub(super) alias: String,
    pub(super) model: String,
    pub(super) online: bool,
    pub(super) blocked: bool,
    pub(super) state: String,
    pub(super) distance_m: Option<f64>,
    pub(super) onu_rx_dbm: Option<f64>,
    pub(super) onu_tx_dbm: Option<f64>,
    pub(super) olt_rx_dbm: Option<f64>,
    pub(super) hw_ver: String,
    pub(super) fw_ver_active: String,
    pub(super) fw_ver_standby: String,
    pub(super) fw_ver: String,
    pub(super) omcc_ver: String,
    pub(super) mib_me_count: u64,
    pub(super) mib_vendor_me_count: u64,
    pub(super) rate_limit_us_kbps: u64,
    pub(super) rate_limit_ds_kbps: u64,
    pub(super) alarms_raw_json: String,
    pub(super) unis: Vec<FttrUniPort>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NodeRadioOverride {
    pub(super) channel: Option<String>,
    pub(super) htmode: Option<String>,
    pub(super) txpower: Option<i64>,
    pub(super) power_level: Option<String>,
    pub(super) disabled: Option<bool>,
}

impl NodeRadioOverride {
    pub(super) fn is_empty(&self) -> bool {
        self.channel.is_none()
            && self.htmode.is_none()
            && self.txpower.is_none()
            && self.power_level.is_none()
            && self.disabled.is_none()
    }

    pub(super) fn write_json_obj(&self, w: &mut JsonWriter) {
        w.begin_obj();
        match self.channel.as_deref() {
            Some(ch) => w.kv_str("channel", ch),
            None => w.kv_null("channel"),
        }
        match self.htmode.as_deref() {
            Some(ht) => w.kv_str("htmode", ht),
            None => w.kv_null("htmode"),
        }
        match self.txpower {
            Some(txp) => w.kv_i64("txpower", txp),
            None => w.kv_null("txpower"),
        }
        match self.power_level.as_deref() {
            Some(pl) => w.kv_str("power_level", pl),
            None => w.kv_null("power_level"),
        }
        match self.disabled {
            Some(dis) => w.kv_bool("disabled", dis),
            None => w.kv_null("disabled"),
        }
        w.end_obj();
    }
}

pub(super) fn load_node_radio_overrides(
    zmesh_uci: &[UciSection],
) -> BTreeMap<String, BTreeMap<String, NodeRadioOverride>> {
    let mut out: BTreeMap<String, BTreeMap<String, NodeRadioOverride>> = BTreeMap::new();
    for sec in zmesh_uci {
        if sec.stype != "node" {
            continue;
        }
        let mac_raw = sec
            .opt("al_mac")
            .or_else(|| sec.opt("node_id"))
            .unwrap_or("");
        let mac = normalize_mesh_mac(mac_raw);
        if mac.is_empty() {
            continue;
        }
        let mut bands: BTreeMap<String, NodeRadioOverride> = BTreeMap::new();
        for b in ["2g", "5g", "5gh", "6g"] {
            let mut ov = NodeRadioOverride::default();
            if let Some(ch) = sec.opt(&format!("band_{b}_channel")).map(str::trim) {
                if !ch.is_empty() {
                    ov.channel = Some(if ch == "0" || ch.eq_ignore_ascii_case("auto") {
                        "auto".to_string()
                    } else {
                        ch.to_string()
                    });
                }
            }
            if let Some(ht) = sec.opt(&format!("band_{b}_htmode")).map(str::trim) {
                if !ht.is_empty() {
                    ov.htmode = Some(ht.to_string());
                }
            }
            if let Some(txp_raw) = sec.opt(&format!("band_{b}_txpower")).map(str::trim) {
                if let Ok(txp) = txp_raw.parse::<i64>() {
                    if (0..=30).contains(&txp) {
                        ov.txpower = Some(txp);
                    }
                }
            }
            if let Some(pl) = sec.opt(&format!("band_{b}_power_level")).map(str::trim) {
                let lo = pl.to_ascii_lowercase();
                if matches!(lo.as_str(), "high" | "middle" | "low") {
                    ov.power_level = Some(lo);
                }
            }
            if let Some(dis_raw) = sec.opt(&format!("band_{b}_disabled")).map(str::trim) {
                if matches!(dis_raw, "1" | "true" | "yes" | "on") {
                    ov.disabled = Some(true);
                } else if matches!(dis_raw, "0" | "false" | "no" | "off") {
                    ov.disabled = Some(false);
                }
            }
            if !ov.is_empty() {
                bands.insert(b.to_string(), ov);
            }
        }
        if !bands.is_empty() {
            out.insert(mac, bands);
        }
    }
    out
}

fn radio_subband_key(robj: &str) -> String {
    if let Some(sub) = extract_top_json_string(robj, "subband") {
        let lo = sub.trim().to_ascii_lowercase();
        if matches!(lo.as_str(), "2g" | "5g" | "5gh" | "6g") {
            return lo;
        }
    }
    match normalize_mesh_band(&extract_top_json_string(robj, "band").unwrap_or_default()) {
        "2.4G" => "2g".to_string(),
        "6G" => "6g".to_string(),
        _ => "5g".to_string(),
    }
}

fn enrich_radio_json_obj(robj: &str, al_mac_key: &str, ctx: &NodeEnrichCtx) -> String {
    let Some(close_pos) = robj.rfind('}') else {
        return robj.to_string();
    };
    let subband = radio_subband_key(robj);
    let mesh_off = (subband == "2g" && ctx.band_2g_disabled)
        || ((subband == "5g" || subband == "5gh") && ctx.band_5g_disabled);
    let ov = ctx
        .node_radio_overrides
        .get(al_mac_key)
        .and_then(|m| m.get(&subband));

    let mut extra = String::with_capacity(160);
    let need_comma = !robj[..close_pos].trim_end().ends_with('{');
    let push_comma = |s: &mut String, first: &mut bool| {
        if !*first || need_comma {
            s.push(',');
        }
        *first = false;
    };
    let mut first = true;

    if extract_json_value_raw(robj, "subband").is_none() {
        push_comma(&mut extra, &mut first);
        let mut jw = JsonWriter::with_capacity(24);
        jw.val_str(&subband);
        extra.push_str("\"subband\":");
        extra.push_str(&jw.into_string());
    }
    if extract_json_value_raw(robj, "mesh_off").is_none() {
        push_comma(&mut extra, &mut first);
        extra.push_str("\"mesh_off\":");
        extra.push_str(if mesh_off { "true" } else { "false" });
    }
    if extract_json_value_raw(robj, "requested").is_none() {
        push_comma(&mut extra, &mut first);
        extra.push_str("\"requested\":");
        let mut rw = JsonWriter::with_capacity(128);
        if let Some(req_ov) = ov {
            req_ov.write_json_obj(&mut rw);
        } else {
            NodeRadioOverride::default().write_json_obj(&mut rw);
        }
        extra.push_str(&rw.into_string());
    }

    if extra.is_empty() {
        return robj.to_string();
    }
    let mut out = String::with_capacity(robj.len() + extra.len());
    out.push_str(&robj[..close_pos]);
    out.push_str(&extra);
    out.push_str(&robj[close_pos..]);
    out
}

#[derive(Default)]
struct NodeEnrichCtx {
    mac_ip_map: BTreeMap<String, String>,
    mac_hostname_map: BTreeMap<String, String>,
    discovered_map: std::collections::HashMap<String, crate::device_id::DiscoveredDevice>,
    dhcp_fp_map: std::collections::HashMap<String, crate::device_id::DhcpFingerprintRecord>,
    fttr_onus: Vec<FttrOnuInfo>,
    local_lan_ip: Option<String>,
    local_ports: Vec<LocalEthPort>,
    band_2g_disabled: bool,
    band_5g_disabled: bool,
    node_radio_overrides: BTreeMap<String, BTreeMap<String, NodeRadioOverride>>,
}

pub(super) fn is_fttr_node(
    proto_id: &str,
    backhaul_type: &str,
    backhaul_port: &str,
    gpon_sn: &str,
) -> bool {
    proto_id.eq_ignore_ascii_case("zte_oem")
        || backhaul_type.eq_ignore_ascii_case("fttr")
        || backhaul_port.trim().to_ascii_lowercase().starts_with("fttr")
        || !gpon_sn.trim().is_empty()
}

fn has_any_fttr_node(raw_nodes_result: &str) -> bool {
    let Some(arr_body) = find_json_array_body(raw_nodes_result, "nodes") else {
        return false;
    };
    for obj in split_json_array_objects(arr_body) {
        let proto_id = extract_top_json_string(obj, "proto_id")
            .or_else(|| extract_top_json_string(obj, "protocol"))
            .unwrap_or_default();
        let backhaul_type = extract_top_json_string(obj, "backhaul_type")
            .or_else(|| extract_top_json_string(obj, "backhaul"))
            .unwrap_or_default();
        let backhaul_port = extract_top_json_string(obj, "backhaul_port").unwrap_or_default();
        let gpon_sn = extract_top_json_string(obj, "gpon_sn").unwrap_or_default();
        if is_fttr_node(&proto_id, &backhaul_type, &backhaul_port, &gpon_sn) {
            return true;
        }
    }
    false
}

fn parse_fttr_onu_info_json(raw: &str) -> Vec<FttrOnuInfo> {
    let mut out = Vec::new();
    let global_olt_rx_supported = extract_top_json_bool_flex(raw, "olt_rx_supported");
    let Some(arr_body) = find_json_array_body(raw, "onus") else {
        return out;
    };
    for obj in split_json_array_objects(arr_body) {
        let onu_id = extract_top_json_u64(obj, "onu_id").unwrap_or(0);
        let sn = extract_top_json_string(obj, "sn").unwrap_or_default();
        let alias = extract_top_json_string(obj, "alias").unwrap_or_default();
        let model = extract_top_json_string(obj, "model").unwrap_or_default();
        let online = extract_top_json_bool(obj, "online").unwrap_or(false);
        let blocked = extract_top_json_bool(obj, "blocked").unwrap_or(false);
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
        let onu_rx_dbm = extract_top_json_f64(obj, "onu_rx_dbm");
        let onu_tx_dbm = extract_top_json_f64(obj, "onu_tx_dbm");
        let olt_rx_supported = extract_top_json_bool_flex(obj, "olt_rx_supported")
            .or(global_olt_rx_supported)
            .unwrap_or(true);
        let olt_rx_dbm = if !olt_rx_supported {
            None
        } else {
            extract_top_json_f64(obj, "olt_rx_dbm").filter(|&v| v > -39.9)
        };
        let hw_ver = extract_top_json_string(obj, "hw_ver").unwrap_or_default();
        let fw_ver_active = extract_top_json_string(obj, "fw_ver_active").unwrap_or_default();
        let fw_ver_standby = extract_top_json_string(obj, "fw_ver_standby").unwrap_or_default();
        let fw_ver = extract_top_json_string(obj, "fw_ver")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| fw_ver_active.clone());
        let omcc_ver = extract_top_json_string(obj, "omcc_ver")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                extract_top_json_u64(obj, "omcc_ver")
                    .filter(|&v| v > 0)
                    .map(|v| format!("0x{v:02x}"))
            })
            .unwrap_or_default();
        let mib_me_count = extract_top_json_u64(obj, "mib_me_count").unwrap_or(0);
        let mib_vendor_me_count = extract_top_json_u64(obj, "mib_vendor_me_count").unwrap_or(0);
        let rate_limit_us_kbps = extract_top_json_u64(obj, "rate_limit_us_kbps").unwrap_or(0);
        let rate_limit_ds_kbps = extract_top_json_u64(obj, "rate_limit_ds_kbps").unwrap_or(0);
        let alarms_raw_json = find_json_array_body(obj, "alarms")
            .map(|ab| format!("[{ab}]"))
            .unwrap_or_else(|| "[]".to_string());

        let mut unis = Vec::new();
        if let Some(ub) = find_json_array_body(obj, "unis") {
            for (idx, uobj) in split_json_array_objects(ub).into_iter().enumerate() {
                let port = extract_top_json_u64(uobj, "port").unwrap_or((idx + 1) as u64);
                let link = extract_top_json_bool(uobj, "link")
                    .or_else(|| extract_top_json_bool(uobj, "up"))
                    .unwrap_or(false);
                let speed_mbps = extract_top_json_u64(uobj, "speed_mbps").unwrap_or(0);
                let max_speed_mbps = extract_top_json_u64(uobj, "max_speed_mbps").unwrap_or(0);
                let vlan_id = extract_top_json_u64(uobj, "vlan_id").unwrap_or(0);
                let admin_locked = extract_top_json_bool(uobj, "admin_locked")
                    .or_else(|| extract_top_json_bool(uobj, "locked"))
                    .unwrap_or(false);
                let duplex = extract_top_json_string(uobj, "duplex").unwrap_or_default();
                let speed_mode = extract_top_json_string(uobj, "speed_mode").unwrap_or_default();
                let rx_bytes = extract_top_json_u64(uobj, "rx_bytes").unwrap_or(0);
                let tx_bytes = extract_top_json_u64(uobj, "tx_bytes").unwrap_or(0);
                let rx_packets = extract_top_json_u64(uobj, "rx_packets").unwrap_or(0);
                let tx_packets = extract_top_json_u64(uobj, "tx_packets").unwrap_or(0);
                let crc_errors = extract_top_json_u64(uobj, "crc_errors").unwrap_or(0);
                let drop_events = extract_top_json_u64(uobj, "drop_events").unwrap_or(0);
                let me_inst = extract_top_json_u64(uobj, "me_inst").unwrap_or(0);
                unis.push(FttrUniPort {
                    port,
                    link,
                    speed_mbps,
                    max_speed_mbps,
                    vlan_id,
                    admin_locked,
                    duplex,
                    speed_mode,
                    rx_bytes,
                    tx_bytes,
                    rx_packets,
                    tx_packets,
                    crc_errors,
                    drop_events,
                    me_inst,
                });
            }
        }
        unis.sort_by_key(|u| u.port);
        out.push(FttrOnuInfo {
            onu_id,
            sn,
            alias,
            model,
            online,
            blocked,
            state,
            distance_m,
            onu_rx_dbm,
            onu_tx_dbm,
            olt_rx_dbm,
            hw_ver,
            fw_ver_active,
            fw_ver_standby,
            fw_ver,
            omcc_ver,
            mib_me_count,
            mib_vendor_me_count,
            rate_limit_us_kbps,
            rate_limit_ds_kbps,
            alarms_raw_json,
            unis,
        });
    }
    out
}

pub(super) fn load_fttr_onu_info(sysroot: Option<&Path>) -> Vec<FttrOnuInfo> {
    if sysroot.is_some() {
        let path = resolve_in_sysroot(sysroot, FTTR_STATUS_MOCK_PATH);
        return fs::read_to_string(&path)
            .ok()
            .map(|raw| parse_fttr_onu_info_json(&raw))
            .unwrap_or_default();
    }
    if !Path::new(UBUS_SOCK_PATH).exists() {
        return Vec::new();
    }
    match crate::live_hw::run_cmd_capture_timeout("ubus", &["call", "zte.fttr", "status"], 800) {
        Ok((0, stdout, _)) if !stdout.trim().is_empty() => parse_fttr_onu_info_json(&stdout),
        _ => Vec::new(),
    }
}

/// Decode a 16-hex-char GPON SN where the first 8 hex chars represent 4 ASCII bytes
/// and the last 8 hex chars remain hex (e.g. `"3930423942A6D88E"` -> `"90b942a6d88e"`).
fn decode_gpon_sn_hex16(sn: &str) -> Option<String> {
    let s = sn.trim();
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = String::with_capacity(12);
    for i in 0..4 {
        let byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        if !byte.is_ascii_alphanumeric() {
            return None;
        }
        out.push((byte as char).to_ascii_lowercase());
    }
    out.push_str(&s[8..16].to_ascii_lowercase());
    Some(out)
}

fn last8_hex(s: &str) -> Option<String> {
    let bytes = s.trim().as_bytes();
    if bytes.len() < 8 {
        return None;
    }
    let tail = &bytes[bytes.len() - 8..];
    if !tail.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(
        tail.iter()
            .map(|b| (*b as char).to_ascii_lowercase())
            .collect(),
    )
}

fn normalize_model_key(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    let s = s.strip_prefix("zte ").unwrap_or(&s).trim();
    let s = s.strip_prefix("zxen ").unwrap_or(s).trim();
    s.to_string()
}

fn models_match(a: &str, b: &str) -> bool {
    let na = normalize_model_key(a);
    let nb = normalize_model_key(b);
    !na.is_empty() && na == nb
}

#[allow(clippy::too_many_arguments)]
pub(super) fn match_fttr_onu_for_node<'a>(
    onus: &'a [FttrOnuInfo],
    al_mac_norm: &str,
    gpon_sn: &str,
    serial_number: &str,
    model: &str,
    proto_id: &str,
    backhaul_type: &str,
    backhaul_port: &str,
    online: bool,
    online_fttr_total: usize,
    online_fttr_same_model: usize,
) -> Option<&'a FttrOnuInfo> {
    if onus.is_empty() || !is_fttr_node(proto_id, backhaul_type, backhaul_port, gpon_sn) {
        return None;
    }
    let al_mac_hex = al_mac_norm.replace(':', "");
    let gpon_lo = gpon_sn.trim().to_ascii_lowercase();
    let serial_lo = serial_number.trim().to_ascii_lowercase();

    // (a) Exact match (case-insensitive) of onu.sn against node.gpon_sn or node.serial_number.
    if !gpon_lo.is_empty() || !serial_lo.is_empty() {
        if let Some(onu) = onus.iter().find(|o| {
            let osn = o.sn.trim().to_ascii_lowercase();
            !osn.is_empty() && (osn == gpon_lo || osn == serial_lo)
        }) {
            return Some(onu);
        }
    }

    // (b) Decode 16-hex-char GPON SN (4 ASCII bytes + 8 hex) and match against normalized
    //     al_mac (colon-stripped) or suffix of gpon_sn / serial_number.
    if !al_mac_hex.is_empty() || !gpon_lo.is_empty() || !serial_lo.is_empty() {
        let mut decoded_hits: Vec<&FttrOnuInfo> = Vec::new();
        for onu in onus {
            let decoded = decode_gpon_sn_hex16(&onu.sn).or_else(|| {
                let s = onu.sn.trim();
                (s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
                    .then(|| s.to_ascii_lowercase())
            });
            if let Some(dec) = decoded {
                let hit_mac = !al_mac_hex.is_empty() && dec == al_mac_hex;
                let hit_gpon = !gpon_lo.is_empty() && gpon_lo.ends_with(&dec);
                let hit_serial = !serial_lo.is_empty() && serial_lo.ends_with(&dec);
                if hit_mac || hit_gpon || hit_serial {
                    decoded_hits.push(onu);
                }
            }
        }
        if decoded_hits.len() == 1 {
            return Some(decoded_hits[0]);
        }
    }

    // (c) Unique match on last 8 hex chars of onu.sn against last 8 hex chars of al_mac or gpon_sn.
    let node_mac_tail = (al_mac_hex.len() == 12).then(|| al_mac_hex[4..12].to_string());
    let node_gpon_tail = last8_hex(&gpon_lo);
    let node_serial_tail = last8_hex(&serial_lo);
    if node_mac_tail.is_some() || node_gpon_tail.is_some() || node_serial_tail.is_some() {
        let mut tail_hits: Vec<&FttrOnuInfo> = Vec::new();
        for onu in onus {
            let Some(onu_tail) = last8_hex(&onu.sn) else {
                continue;
            };
            if node_mac_tail.as_deref() == Some(onu_tail.as_str())
                || node_gpon_tail.as_deref() == Some(onu_tail.as_str())
                || node_serial_tail.as_deref() == Some(onu_tail.as_str())
            {
                tail_hits.push(onu);
            }
        }
        if tail_hits.len() == 1 {
            return Some(tail_hits[0]);
        }
    }

    // (d) Unique fallback: exactly 1 online FTTR ONU and this node is an online FTTR node
    //     (backhaul_port starts with "fttr" or proto_id == "zte_oem") with matching model
    //     or being the only online FTTR node.
    let is_explicit_fttr = proto_id.eq_ignore_ascii_case("zte_oem")
        || backhaul_port.trim().to_ascii_lowercase().starts_with("fttr");
    if online && is_explicit_fttr {
        let online_onus: Vec<&FttrOnuInfo> = onus.iter().filter(|o| o.online).collect();
        if online_onus.len() == 1 {
            let onu = online_onus[0];
            let unique_model_match =
                models_match(&onu.model, model) && online_fttr_same_model == 1;
            if online_fttr_total == 1 || unique_model_match {
                return Some(onu);
            }
        }
    }

    None
}

/// Resolve an FTTR `onu_id` for a given `al_mac` using `zte.fttr status` and (when needed)
/// `zmesh.nodes.list` metadata via `match_fttr_onu_for_node`.
pub(super) fn resolve_fttr_onu_id_by_al_mac(
    sysroot: Option<&Path>,
    al_mac: &str,
) -> Option<u64> {
    let al_mac_norm = normalize_mesh_mac(al_mac);
    if al_mac_norm.is_empty() {
        return None;
    }
    let onus = load_fttr_onu_info(sysroot);
    if onus.is_empty() {
        return None;
    }
    // First try direct SN/MAC match (rules b & c, with online=false so fallback rule d cannot fire).
    if let Some(onu) = match_fttr_onu_for_node(
        &onus,
        &al_mac_norm,
        "",
        "",
        "",
        "zte_oem",
        "fttr",
        "fttr0",
        false,
        0,
        0,
    ) {
        return Some(onu.onu_id);
    }
    // Fall back to full node-context lookup from zmesh.nodes.list (rules a/b/c/d).
    let raw_nodes = fetch_zmesh_nodes_json(sysroot)?;
    let arr_body = find_json_array_body(&raw_nodes, "nodes")?;
    let node_objs = split_json_array_objects(arr_body);

    let mut online_fttr_total = 0usize;
    let mut online_fttr_by_model: BTreeMap<String, usize> = BTreeMap::new();
    for obj in &node_objs {
        if !extract_top_json_bool(obj, "online").unwrap_or(false) {
            continue;
        }
        let proto = extract_top_json_string(obj, "proto_id")
            .or_else(|| extract_top_json_string(obj, "protocol"))
            .unwrap_or_default();
        let bh_port = extract_top_json_string(obj, "backhaul_port").unwrap_or_default();
        if proto.eq_ignore_ascii_case("zte_oem")
            || bh_port.trim().to_ascii_lowercase().starts_with("fttr")
        {
            online_fttr_total += 1;
            let mk = normalize_model_key(&extract_top_json_string(obj, "model").unwrap_or_default());
            if !mk.is_empty() {
                *online_fttr_by_model.entry(mk).or_insert(0) += 1;
            }
        }
    }

    for obj in node_objs {
        let node_al = extract_top_json_string(obj, "al_mac")
            .or_else(|| extract_top_json_string(obj, "mac"))
            .map(|s| normalize_mesh_mac(&s))
            .unwrap_or_default();
        if node_al != al_mac_norm {
            continue;
        }
        let gpon_sn = extract_json_string(obj, "gpon_sn").unwrap_or_default();
        let serial_number = extract_json_string(obj, "serial_number").unwrap_or_default();
        let model = extract_json_string(obj, "model").unwrap_or_default();
        let proto_id = extract_json_string(obj, "proto_id")
            .or_else(|| extract_json_string(obj, "protocol"))
            .unwrap_or_else(|| "easymesh".to_string());
        let backhaul_type = extract_json_string(obj, "backhaul_type")
            .or_else(|| extract_json_string(obj, "backhaul"))
            .unwrap_or_else(|| "ethernet".to_string());
        let backhaul_port = extract_json_string(obj, "backhaul_port").unwrap_or_default();
        let online = extract_top_json_bool(obj, "online").unwrap_or(false);
        let mk = normalize_model_key(&model);
        let same_model = if mk.is_empty() {
            0
        } else {
            online_fttr_by_model.get(&mk).copied().unwrap_or(0)
        };
        return match_fttr_onu_for_node(
            &onus,
            &al_mac_norm,
            &gpon_sn,
            &serial_number,
            &model,
            &proto_id,
            &backhaul_type,
            &backhaul_port,
            online,
            online_fttr_total,
            same_model,
        )
        .map(|o| o.onu_id);
    }
    None
}

fn format_fttr_unis_as_ports_json(unis: &[FttrUniPort]) -> (u64, u64, String) {
    let mut w = JsonWriter::with_capacity(unis.len() * 192 + 4);
    w.begin_arr();
    let mut up_count = 0u64;
    for (idx, u) in unis.iter().enumerate() {
        let port_num = if u.port > 0 { u.port } else { (idx + 1) as u64 };
        let name = format!("LAN{port_num}");
        if u.link {
            up_count += 1;
        }
        w.begin_obj();
        w.kv_str("name", &name);
        w.kv_u64("port", port_num);
        w.kv_bool("up", u.link);
        w.kv_u64("speed_mbps", if u.link { u.speed_mbps } else { 0 });
        w.kv_u64("max_speed_mbps", u.max_speed_mbps);
        w.kv_u64("vlan_id", u.vlan_id);
        w.kv_bool("admin_locked", u.admin_locked);
        w.kv_str("duplex", &u.duplex);
        w.kv_str("speed_mode", &u.speed_mode);
        w.kv_u64("rx_bytes", u.rx_bytes);
        w.kv_u64("tx_bytes", u.tx_bytes);
        w.kv_u64("rx_packets", u.rx_packets);
        w.kv_u64("tx_packets", u.tx_packets);
        w.kv_u64("crc_errors", u.crc_errors);
        w.kv_u64("drop_events", u.drop_events);
        w.kv_u64("me_inst", u.me_inst);
        w.end_obj();
    }
    w.end_arr();
    (unis.len() as u64, up_count, w.into_string())
}

fn build_effective_capabilities_json(
    raw_caps: Option<&str>,
    elevate_fttr_or_zte: bool,
) -> Option<String> {
    if !elevate_fttr_or_zte {
        return raw_caps.map(str::to_string);
    }
    let led = raw_caps
        .and_then(|c| extract_top_json_bool(c, "led"))
        .unwrap_or(false);
    let locate = raw_caps
        .and_then(|c| extract_top_json_bool(c, "locate"))
        .unwrap_or(false);
    let upgrade = raw_caps
        .and_then(|c| extract_top_json_bool(c, "upgrade"))
        .unwrap_or(false);
    let firmware_upgrade = raw_caps
        .and_then(|c| extract_top_json_bool(c, "firmware_upgrade"))
        .unwrap_or(upgrade);

    let mut w = JsonWriter::with_capacity(224);
    w.begin_obj();
    w.kv_bool("led", led);
    w.kv_bool("locate", locate);
    w.kv_bool("reboot", true);
    w.kv_bool("radio_cfg", true);
    w.kv_bool("radio_override", true);
    w.kv_bool("upgrade", upgrade);
    w.kv_bool("firmware_upgrade", firmware_upgrade);
    w.kv_bool("ports", true);
    w.kv_bool("steer", true);
    w.kv_bool("kick", true);
    w.kv_bool("fttr_control", true);
    w.end_obj();
    Some(w.into_string())
}

pub(super) struct DiscoveredNodeTarget {
    pub(super) al_mac: String,
    pub(super) ip: String,
    pub(super) proto_id: String,
}

pub(super) struct PartitionedNodes {
    pub(super) managed_json: Vec<String>,
    pub(super) discovered_json: Vec<String>,
    pub(super) discovered_targets: Vec<DiscoveredNodeTarget>,
    pub(super) online_managed: u64,
}

pub(super) fn normalize_and_partition_nodes(
    raw_nodes_result: &str,
    rooms: &BTreeMap<String, String>,
    local_al_mac: Option<&str>,
) -> PartitionedNodes {
    normalize_and_partition_nodes_for_role(raw_nodes_result, rooms, local_al_mac, "controller")
}

pub(super) fn normalize_and_partition_nodes_for_role(
    raw_nodes_result: &str,
    rooms: &BTreeMap<String, String>,
    local_al_mac: Option<&str>,
    local_role: &str,
) -> PartitionedNodes {
    normalize_and_partition_nodes_with_ctx(
        raw_nodes_result,
        rooms,
        local_al_mac,
        local_role,
        &NodeEnrichCtx::default(),
    )
}

fn normalize_and_partition_nodes_with_ctx(
    raw_nodes_result: &str,
    rooms: &BTreeMap<String, String>,
    local_al_mac: Option<&str>,
    local_role: &str,
    ctx: &NodeEnrichCtx,
) -> PartitionedNodes {
    let mut managed_json = Vec::new();
    let mut discovered_json = Vec::new();
    let mut discovered_targets = Vec::new();
    let mut online_managed = 0u64;

    let local_al_norm = local_al_mac
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");
    let local_is_agent = local_role.eq_ignore_ascii_case("agent");

    let Some(arr_body) = find_json_array_body(raw_nodes_result, "nodes") else {
        return PartitionedNodes {
            managed_json,
            discovered_json,
            discovered_targets,
            online_managed,
        };
    };

    let node_objs = split_json_array_objects(arr_body);

    let mut online_fttr_total = 0usize;
    let mut online_fttr_by_model: BTreeMap<String, usize> = BTreeMap::new();
    for obj in &node_objs {
        let al = extract_top_json_string(obj, "al_mac")
            .or_else(|| extract_top_json_string(obj, "mac"))
            .unwrap_or_default();
        let al_norm = al.trim().to_ascii_lowercase();
        let is_local = local_al_norm
            .as_deref()
            .is_some_and(|loc| !al_norm.is_empty() && al_norm == loc);
        if is_local || !extract_top_json_bool(obj, "online").unwrap_or(false) {
            continue;
        }
        let proto = extract_top_json_string(obj, "proto_id")
            .or_else(|| extract_top_json_string(obj, "protocol"))
            .unwrap_or_default();
        let bh_port = extract_top_json_string(obj, "backhaul_port").unwrap_or_default();
        if proto.eq_ignore_ascii_case("zte_oem")
            || bh_port.trim().to_ascii_lowercase().starts_with("fttr")
        {
            online_fttr_total += 1;
            let mk = normalize_model_key(&extract_top_json_string(obj, "model").unwrap_or_default());
            if !mk.is_empty() {
                *online_fttr_by_model.entry(mk).or_insert(0) += 1;
            }
        }
    }

    for obj in node_objs {
        let node_id = extract_json_string(obj, "node_id").unwrap_or_default();
        let al_mac = extract_top_json_string(obj, "al_mac")
            .or_else(|| extract_top_json_string(obj, "mac"))
            .unwrap_or_default();
        let name = extract_json_string(obj, "name").unwrap_or_default();
        let vendor = extract_json_string(obj, "vendor").unwrap_or_default();
        let model = extract_json_string(obj, "model").unwrap_or_default();
        let serial_number = extract_json_string(obj, "serial_number").unwrap_or_default();
        let gpon_sn = extract_json_string(obj, "gpon_sn").unwrap_or_default();
        let proto_id = extract_json_string(obj, "proto_id")
            .or_else(|| extract_json_string(obj, "protocol"))
            .unwrap_or_else(|| "easymesh".to_string());
        let profile_id = extract_json_string(obj, "profile_id").unwrap_or_default();
        let mut ip = extract_top_json_string(obj, "ip")
            .unwrap_or_default()
            .trim()
            .to_string();
        if ip == "0.0.0.0" {
            ip.clear();
        }
        let mut fw_ver = extract_json_string(obj, "fw_ver").unwrap_or_default();
        let mut hw_ver = extract_json_string(obj, "hw_ver").unwrap_or_default();
        let eth_layout = extract_json_string(obj, "eth_layout").unwrap_or_default();
        let raw_role = extract_json_string(obj, "role").unwrap_or_else(|| "agent".to_string());
        let al_mac_norm = al_mac.trim().to_ascii_lowercase();
        let al_mac_key = normalize_mesh_mac(&al_mac);
        let is_local_node = local_al_norm
            .as_deref()
            .is_some_and(|loc| !al_mac_norm.is_empty() && al_mac_norm == loc);
        if ip.is_empty() && !al_mac_key.is_empty() {
            if let Some(found) = ctx.mac_ip_map.get(&al_mac_key) {
                ip = found.clone();
            }
        }
        if ip.is_empty() {
            if let Some(rb) = find_json_array_body(obj, "radios") {
                for robj in split_json_array_objects(rb) {
                    if let Some(bssid_raw) = extract_json_string(robj, "bssid") {
                        let bssid = normalize_mesh_mac(&bssid_raw);
                        if !bssid.is_empty() {
                            if let Some(found) = ctx.mac_ip_map.get(&bssid) {
                                ip = found.clone();
                                break;
                            }
                        }
                    }
                }
            }
        }
        if ip.is_empty() && is_local_node {
            if let Some(ref lip) = ctx.local_lan_ip {
                ip = lip.clone();
            }
        }
        // When local node is controller, any remote peer MUST NOT hijack role="controller".
        // When local node is agent, preserve the upstream controller's role="controller".
        let role = if raw_role.eq_ignore_ascii_case("controller") && !is_local_node && !local_is_agent {
            "agent".to_string()
        } else {
            raw_role
        };
        let backhaul_type = extract_json_string(obj, "backhaul_type")
            .or_else(|| extract_json_string(obj, "backhaul"))
            .unwrap_or_else(|| "ethernet".to_string());
        let mut parent_mac = extract_json_string(obj, "parent_mac").unwrap_or_default();
        let backhaul_port = extract_json_string(obj, "backhaul_port").unwrap_or_default();
        let hops = extract_json_u64(obj, "hops").unwrap_or(1);
        let link_rssi_dbm = extract_json_i64_flex(obj, "link_rssi_dbm").unwrap_or(0);
        let link_tx_mbps = extract_json_u64(obj, "link_tx_mbps").unwrap_or(0);
        let link_rx_mbps = extract_json_u64(obj, "link_rx_mbps").unwrap_or(0);
        let light_state_num = extract_json_i64_flex(obj, "light_state");
        let light_state_str = if light_state_num.is_none() {
            extract_json_string(obj, "light_state").unwrap_or_default()
        } else {
            String::new()
        };
        let encrypted_ready = extract_json_bool(obj, "encrypted_ready").unwrap_or(false);
        let need_re_pair = extract_json_bool(obj, "need_re_pair").unwrap_or(false);
        let tx_status = extract_json_string(obj, "tx_status").unwrap_or_default();
        let ssh_managed = extract_json_bool(obj, "ssh_managed").unwrap_or(false);
        let wsc_m2_sent = extract_json_bool(obj, "wsc_m2_sent").unwrap_or(false);
        let enrolled = extract_json_bool(obj, "enrolled").unwrap_or(false);
        let online = extract_top_json_bool(obj, "online").unwrap_or(false);
        let rx_packets = extract_json_u64(obj, "rx_packets").unwrap_or(0);
        let last_seen_ms = extract_json_u64(obj, "last_seen_ms").unwrap_or(0);

        let matched_fttr_onu = if !is_local_node && !ctx.fttr_onus.is_empty() {
            let model_key = normalize_model_key(&model);
            let same_model = if model_key.is_empty() {
                0
            } else {
                online_fttr_by_model.get(&model_key).copied().unwrap_or(0)
            };
            match_fttr_onu_for_node(
                &ctx.fttr_onus,
                &al_mac_key,
                &gpon_sn,
                &serial_number,
                &model,
                &proto_id,
                &backhaul_type,
                &backhaul_port,
                online,
                online_fttr_total,
                same_model,
            )
        } else {
            None
        };

        if let Some(onu) = matched_fttr_onu {
            if fw_ver.trim().is_empty() {
                if !onu.fw_ver.trim().is_empty() {
                    fw_ver = onu.fw_ver.clone();
                } else if !onu.fw_ver_active.trim().is_empty() {
                    fw_ver = onu.fw_ver_active.clone();
                }
            }
            if hw_ver.trim().is_empty() && !onu.hw_ver.trim().is_empty() {
                hw_ver = onu.hw_ver.clone();
            }
        }

        let (mut port_count, mut ports_up, mut raw_ports) =
            if let Some(pb) = find_json_array_body(obj, "ports") {
                let items = split_json_array_objects(pb);
                let up = items
                    .iter()
                    .filter(|p| extract_json_bool(p, "up").unwrap_or(false))
                    .count() as u64;
                (items.len() as u64, up, Some(format!("[{pb}]")))
            } else {
                (0, 0, None)
            };
        if let Some(onu) = matched_fttr_onu {
            if !onu.unis.is_empty() {
                let (cnt, up, json) = format_fttr_unis_as_ports_json(&onu.unis);
                port_count = cnt;
                ports_up = up;
                raw_ports = Some(json);
            }
        } else if port_count == 0 && is_local_node && !ctx.local_ports.is_empty() {
            let (cnt, up, json) = format_local_lan_ports_json(&ctx.local_ports);
            port_count = cnt;
            ports_up = up;
            raw_ports = Some(json);
        }
        let (radio_count, raw_radios) = if let Some(rb) = find_json_array_body(obj, "radios") {
            let enriched: Vec<String> = split_json_array_objects(rb)
                .into_iter()
                .map(|robj| enrich_radio_json_obj(robj, &al_mac_key, ctx))
                .collect();
            (enriched.len() as u64, Some(format!("[{}]", enriched.join(","))))
        } else {
            (0, None)
        };
        let (client_count, raw_clients) = if let Some(cb) = find_json_array_body(obj, "clients") {
            let fresh_items: Vec<String> = split_json_array_objects(cb)
                .into_iter()
                .filter(|cobj| !is_stale_remote_client(cobj))
                .map(|cobj| {
                    enrich_client_json_obj(
                        cobj,
                        &ctx.mac_ip_map,
                        &ctx.mac_hostname_map,
                        &ctx.discovered_map,
                        &ctx.dhcp_fp_map,
                    )
                })
                .collect();
            let count = fresh_items.len() as u64;
            let filtered = format!("[{}]", fresh_items.join(","));
            (count, Some(filtered))
        } else {
            (extract_json_u64(obj, "clients").unwrap_or(0), None)
        };
        let raw_caps_orig = extract_json_object_raw(obj, "capabilities");
        let elevate_caps = !is_local_node
            && (matched_fttr_onu.is_some() || proto_id.eq_ignore_ascii_case("zte_oem"));
        let raw_caps = build_effective_capabilities_json(raw_caps_orig.as_deref(), elevate_caps);

        let explicit_managed = extract_json_bool(obj, "managed");
        let is_managed = if explicit_managed == Some(false) {
            false
        } else {
            encrypted_ready
                || ssh_managed
                || wsc_m2_sent
                || enrolled
                || (is_local_node && role.eq_ignore_ascii_case("controller"))
        };

        // Fix missing parent_mac on hop-1 managed agents when local node is controller.
        if is_managed
            && !is_local_node
            && !role.eq_ignore_ascii_case("controller")
            && hops <= 1
            && local_role.eq_ignore_ascii_case("controller")
            && (parent_mac.trim().is_empty() || parent_mac.trim() == "00:00:00:00:00:00")
        {
            if let Some(ref loc) = local_al_norm {
                if is_valid_mac_colon(loc) {
                    parent_mac = loc.clone();
                }
            }
        }

        let room = rooms
            .get(&al_mac.to_ascii_lowercase())
            .map(String::as_str)
            .unwrap_or("");
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_str("node_id", &node_id);
        w.kv_str("al_mac", &al_mac);
        w.kv_str("mac", &al_mac);
        w.kv_str("name", &name);
        w.kv_str("room", room);
        w.kv_str("vendor", &vendor);
        w.kv_str("model", &model);
        w.kv_str("serial_number", &serial_number);
        w.kv_str("gpon_sn", &gpon_sn);
        w.kv_str("proto_id", &proto_id);
        w.kv_str("protocol", &proto_id);
        w.kv_str("protocol_label", protocol_display_label(&proto_id));
        w.kv_str("profile_id", &profile_id);
        w.kv_str("ip", &ip);
        w.kv_str("fw_ver", &fw_ver);
        w.kv_str("hw_ver", &hw_ver);
        w.kv_str("eth_layout", &eth_layout);
        w.kv_str("role", &role);
        w.kv_str("backhaul_type", &backhaul_type);
        w.kv_str("backhaul", &backhaul_type);
        w.kv_str("parent_mac", &parent_mac);
        w.kv_str("backhaul_port", &backhaul_port);
        w.kv_u64("hops", hops);
        w.kv_i64("link_rssi_dbm", link_rssi_dbm);
        w.kv_i64("rssi", link_rssi_dbm);
        w.kv_u64("link_tx_mbps", link_tx_mbps);
        w.kv_u64("tx_mbps", link_tx_mbps);
        w.kv_u64("link_rx_mbps", link_rx_mbps);
        w.kv_u64("rx_mbps", link_rx_mbps);
        match light_state_num {
            Some(v) => w.kv_i64("light_state", v),
            None => w.kv_str("light_state", &light_state_str),
        }
        w.kv_bool("encrypted_ready", encrypted_ready);
        w.kv_bool("wsc_m2_sent", wsc_m2_sent);
        w.kv_bool("enrolled", enrolled);
        w.kv_bool("need_re_pair", need_re_pair);
        w.kv_str("tx_status", &tx_status);
        w.kv_bool("ssh_managed", ssh_managed);
        w.kv_bool("managed", is_managed);
        w.kv_bool("online", online);
        w.kv_u64("rx_packets", rx_packets);
        w.kv_u64("last_seen_ms", last_seen_ms);
        w.kv_u64("port_count", port_count);
        w.kv_u64("ports_up", ports_up);
        w.kv_u64("radio_count", radio_count);
        w.kv_u64("client_count", client_count);
        if let Some(onu) = matched_fttr_onu {
            w.kv_bool("fttr_matched", true);
            w.kv_u64("onu_id", onu.onu_id);
            w.kv_str("fttr_alias", &onu.alias);
            w.kv_str("fttr_state", &onu.state);
            w.kv_bool("fttr_blocked", onu.blocked);
            match onu.distance_m {
                Some(v) => w.kv_f64("distance_m", v, 1),
                None => w.kv_null("distance_m"),
            }
            match onu.onu_rx_dbm {
                Some(v) => w.kv_f64("onu_rx_dbm", v, 2),
                None => w.kv_null("onu_rx_dbm"),
            }
            match onu.onu_tx_dbm {
                Some(v) => w.kv_f64("onu_tx_dbm", v, 2),
                None => w.kv_null("onu_tx_dbm"),
            }
            match onu.olt_rx_dbm {
                Some(v) => w.kv_f64("olt_rx_dbm", v, 2),
                None => w.kv_null("olt_rx_dbm"),
            }
            w.kv_str("fw_ver_active", &onu.fw_ver_active);
            w.kv_str("fw_ver_standby", &onu.fw_ver_standby);
            w.kv_str("omcc_ver", &onu.omcc_ver);
            w.kv_u64("mib_me_count", onu.mib_me_count);
            w.kv_u64("mib_vendor_me_count", onu.mib_vendor_me_count);
            w.kv_u64("rate_limit_us_kbps", onu.rate_limit_us_kbps);
            w.kv_u64("rate_limit_ds_kbps", onu.rate_limit_ds_kbps);
            w.kv_raw("alarms", &onu.alarms_raw_json);
        }
        if let Some(ref caps) = raw_caps {
            w.kv_raw("capabilities", caps);
        }
        if let Some(ref ports) = raw_ports {
            w.kv_raw("ports", ports);
        }
        if let Some(ref radios) = raw_radios {
            w.kv_raw("radios", radios);
        }
        if let Some(ref clients) = raw_clients {
            w.kv_raw("clients", clients);
        }
        w.end_obj();
        let entry = w.into_string();

        if is_managed {
            if online {
                online_managed += 1;
            }
            managed_json.push(entry);
        } else {
            if !al_mac.is_empty() || !ip.is_empty() {
                discovered_targets.push(DiscoveredNodeTarget {
                    al_mac: al_mac.clone(),
                    ip: ip.clone(),
                    proto_id: proto_id.clone(),
                });
            }
            discovered_json.push(entry);
        }
    }

    PartitionedNodes {
        managed_json,
        discovered_json,
        discovered_targets,
        online_managed,
    }
}

fn write_protocols_array(w: &mut JsonWriter, live_modules: Option<&str>, zmeshd_installed: bool) {
    w.key_arr("protocols");
    if let Some(mod_json) = live_modules {
        if let Some(arr_body) = find_json_array_body(mod_json, "modules") {
            let mut emitted = 0usize;
            for m in split_json_array_objects(arr_body) {
                let id = extract_json_string(m, "id").unwrap_or_default();
                if id.is_empty() {
                    continue;
                }
                let name = extract_json_string(m, "name").unwrap_or_else(|| id.clone());
                let vendor = extract_json_string(m, "vendor").unwrap_or_default();
                let enabled = extract_json_bool(m, "enabled").unwrap_or(true);
                let rx_matched = extract_json_u64(m, "rx_matched").unwrap_or(0);
                let tx_lowered = extract_json_u64(m, "tx_lowered").unwrap_or(0);
                w.begin_obj();
                w.kv_str("id", &id);
                w.kv_str("name", &name);
                w.kv_str("label", protocol_display_label(&id));
                w.kv_str("vendor", &vendor);
                w.kv_bool("enabled", enabled);
                w.kv_bool("loaded", true);
                w.kv_u64("rx_matched", rx_matched);
                w.kv_u64("tx_lowered", tx_lowered);
                w.end_obj();
                emitted += 1;
            }
            if emitted > 0 {
                w.end_arr();
                return;
            }
        }
    }
    if zmeshd_installed {
        const BUILTIN_PROTOS: [(&str, &str, &str); 5] = [
            ("zte_oem", "ZTE FTTR", "ZTE"),
            ("easymesh", "EasyMesh", "WFA"),
            ("owrt_ubus", "QWRT / OpenWrt", "OpenWrt"),
            ("aimesh", "ASUS AiMesh", "ASUS"),
            ("tplink_tpds", "TP-Link TPDS", "TP-Link"),
        ];
        for (id, label, vendor) in BUILTIN_PROTOS {
            w.begin_obj();
            w.kv_str("id", id);
            w.kv_str("name", label);
            w.kv_str("label", label);
            w.kv_str("vendor", vendor);
            w.kv_bool("enabled", true);
            w.kv_bool("loaded", false);
            w.kv_u64("rx_matched", 0);
            w.kv_u64("tx_lowered", 0);
            w.end_obj();
        }
    }
    w.end_arr();
}

/// Shared per-field RSSI threshold resolver used by BOTH `/api/wireless/mesh` and `/api/wireless/roaming`.
/// `roam_rssi_5g` precedence: `zte_roam.global` -> `zmesh.global` -> legacy `zte_mesh` -> `-72`.
/// `roam_rssi_2g` is strictly `zmesh.global`'s weak-signal floor (fallback `-78`);
/// `zte_roam.global.roam_rssi_2g` holds `usteer`'s 2.4G→5G upgrade ceiling (`-55/-60/-58`).
pub(crate) fn resolve_unified_roam_rssi(
    rsec: Option<&UciSection>,
    zsec: Option<&UciSection>,
    lsec: Option<&UciSection>,
) -> (i64, i64) {
    let r5 = rsec
        .and_then(|rs| rs.opt("roam_rssi_5g").or_else(|| rs.opt("roam_rssi_threshold")))
        .or_else(|| {
            zsec.and_then(|s| s.opt("roam_rssi_5g").or_else(|| s.opt("roam_rssi_threshold")))
        })
        .or_else(|| lsec.and_then(|s| s.opt("rssi_steer_threshold")))
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(-72);
    let r2 = zsec
        .and_then(|s| s.opt("roam_rssi_2g"))
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(-78);
    (r5, r2)
}

/// `GET /api/wireless/mesh`: Full ZMesh + prplMesh live topology, discovery, protocol matrix & UCI state.
pub fn handle_wireless_mesh_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let zmesh_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
    let roam_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_roam"));
    let legacy_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_mesh"));
    let prpl_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/prplmesh"));

    let zsec = zmesh_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| zmesh_uci.first());
    let rsec = roam_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| roam_uci.first());
    let lsec = legacy_uci.first();
    let psec = prpl_uci
        .iter()
        .find(|s| s.name == "config")
        .or_else(|| prpl_uci.first());

    let zmeshd_installed = resolve_in_sysroot(sysroot, "/usr/sbin/zmeshd").exists()
        || resolve_in_sysroot(sysroot, "/etc/init.d/zmeshd").exists()
        || !zmesh_uci.is_empty();
    let prplmesh_installed = resolve_in_sysroot(sysroot, "/etc/init.d/prplmesh").exists()
        || resolve_in_sysroot(sysroot, "/usr/sbin/prplmesh-ctl").exists()
        || !prpl_uci.is_empty();

    let live_zstatus = fetch_zmesh_status_json(sysroot);
    let live_znodes = if live_zstatus.is_some() {
        fetch_zmesh_nodes_json(sysroot)
    } else {
        read_fixture_json(sysroot, "tmp/zmesh_nodes.json")
    };
    let live_zmods = if live_zstatus.is_some() {
        fetch_zmesh_modules_json(sysroot)
    } else {
        read_fixture_json(sysroot, "tmp/zmesh_modules.json")
    };

    let use_legacy =
        zmesh_uci.is_empty() && live_zstatus.is_none() && (!legacy_uci.is_empty() || !zmeshd_installed);
    let legacy_live = if use_legacy {
        fetch_legacy_mesh_status_json(sysroot)
    } else {
        None
    };

    let zmeshd_running = live_zstatus.is_some() || is_proc_running(sysroot, &["zmeshd"]);
    let zmesh_agent_running = is_proc_running(sysroot, &["zmesh-agent"]);
    let prplmesh_running = is_proc_running(
        sysroot,
        &[
            "ieee1905_transport",
            "beerocks_controller",
            "beerocks_agent",
        ],
    );
    let prplmesh_enabled = psec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false);

    let arch_mode = zsec
        .and_then(|s| s.opt("arch_mode"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if prplmesh_enabled || prplmesh_running {
                "prplmesh".to_string()
            } else {
                "zmesh_hybrid".to_string()
            }
        });

    let enabled = if let Some(sec) = zsec {
        sec.opt_bool("enabled", false) || prplmesh_enabled
    } else if let Some(ref lm) = legacy_live {
        extract_json_bool(lm, "enabled")
            .unwrap_or_else(|| lsec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false))
    } else {
        lsec.map(|s| s.opt_bool("enabled", false))
            .unwrap_or(prplmesh_enabled)
    };

    let running = zmeshd_running || prplmesh_running || legacy_live.is_some();

    let role = live_zstatus
        .as_deref()
        .and_then(|j| extract_json_string(j, "role"))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            legacy_live
                .as_deref()
                .and_then(|j| extract_json_string(j, "role"))
                .filter(|s| !s.is_empty())
        })
        .or_else(|| zsec.and_then(|s| s.opt("role")).map(|s| s.to_string()))
        .or_else(|| lsec.and_then(|s| s.opt("role")).map(|s| s.to_string()))
        .unwrap_or_else(|| "controller".to_string());

    let backhaul_mode = zsec
        .and_then(|s| s.opt("backhaul_mode").or_else(|| s.opt("backhaul")))
        .or_else(|| lsec.and_then(|s| s.opt("backhaul_mode").or_else(|| s.opt("backhaul"))))
        .unwrap_or("auto");
    let backhaul_policy = zsec
        .and_then(|s| s.opt("backhaul_policy"))
        .filter(|v| matches!(*v, "wired" | "auto" | "wireless"))
        .unwrap_or("wired");
    let band_2g_disabled = zsec
        .map(|s| s.opt_bool("band_2g_disabled", false))
        .unwrap_or(false);
    let band_5g_disabled = zsec
        .map(|s| s.opt_bool("band_5g_disabled", false))
        .unwrap_or(false);
    let node_radio_overrides = load_node_radio_overrides(&zmesh_uci);

    let blind_plug_wan = zsec.map(|s| s.opt_bool("blind_plug_wan", true)).unwrap_or(true);
    let oem_direct_pair = zsec
        .map(|s| s.opt_bool("oem_direct_pair", true))
        .unwrap_or(true);
    let wps_gate_1905 = zsec.map(|s| s.opt_bool("wps_gate_1905", true)).unwrap_or(true);
    let fttr_auto_enroll = zsec
        .map(|s| s.opt_bool("fttr_auto_enroll", true))
        .unwrap_or(true);
    let fttr_cascade = zsec.map(|s| s.opt_bool("fttr_cascade", false)).unwrap_or(false);
    let smart_connect = zsec.map(|s| s.opt_bool("smart_connect", true)).unwrap_or(true);
    let roam_11k = zsec
        .map(|s| s.opt_bool("roam_11k", true))
        .or_else(|| lsec.map(|s| s.opt_bool("ieee80211k", true)))
        .unwrap_or(true);
    let roam_11v = zsec
        .map(|s| s.opt_bool("roam_11v", true))
        .or_else(|| lsec.map(|s| s.opt_bool("ieee80211v", true)))
        .unwrap_or(true);
    let roam_11r_mode = zsec
        .and_then(|s| s.opt("roam_11r"))
        .or_else(|| lsec.and_then(|s| s.opt("ieee80211r")))
        .unwrap_or("auto");
    let roam_11r = zsec
        .map(|s| s.opt_bool("roam_11r", false))
        .or_else(|| lsec.map(|s| s.opt_bool("ieee80211r", false)))
        .unwrap_or(false);
    let (roam_rssi_5g, roam_rssi_2g) = resolve_unified_roam_rssi(rsec, zsec, lsec);
    let roam_rssi_threshold = roam_rssi_5g;

    let ssid = live_zstatus
        .as_deref()
        .and_then(|j| extract_json_string(j, "ssid"))
        .filter(|s| !s.is_empty())
        .or_else(|| zsec.and_then(|s| s.opt("ssid")).map(|s| s.to_string()))
        .unwrap_or_default();
    let encryption = zsec.and_then(|s| s.opt("encryption")).unwrap_or("sae-mixed");
    let has_passphrase = zsec
        .and_then(|s| s.opt("passphrase").or_else(|| s.opt("key")))
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let ssid_5g = zsec.and_then(|s| s.opt("ssid_5g")).unwrap_or("");
    let encryption_5g = zsec.and_then(|s| s.opt("encryption_5g")).unwrap_or("");
    let has_passphrase_5g = zsec
        .and_then(|s| s.opt("passphrase_5g").or_else(|| s.opt("key_5g")))
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let ubus_user = zsec.and_then(|s| s.opt("ubus_user")).unwrap_or("root");
    let has_ubus_pass = zsec
        .and_then(|s| s.opt("ubus_pass"))
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    // ZTE OEM ACD + Multi-BSS + Advanced Mesh Config from /etc/config/zmesh
    let zte_acd = zsec.map(|s| s.opt_bool("zte_acd", false)).unwrap_or(false);
    let guest_enabled = zsec
        .map(|s| s.opt_bool("guest_enabled", false))
        .unwrap_or(false);
    let guest_ssid = zsec.and_then(|s| s.opt("guest_ssid")).unwrap_or("");
    let has_guest_key = zsec
        .and_then(|s| s.opt("guest_key").or_else(|| s.opt("guest_passphrase")))
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let iot_enabled = zsec
        .map(|s| s.opt_bool("iot_enabled", false))
        .unwrap_or(false);
    let iot_ssid = zsec.and_then(|s| s.opt("iot_ssid")).unwrap_or("");
    let has_iot_key = zsec
        .and_then(|s| s.opt("iot_key").or_else(|| s.opt("iot_passphrase")))
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let hidden = zsec.map(|s| s.opt_bool("hidden", false)).unwrap_or(false);
    let acl_mode = zsec
        .and_then(|s| s.opt("acl_mode"))
        .filter(|m| matches!(*m, "disabled" | "allow" | "deny"))
        .unwrap_or("disabled");
    let mut acl_macs: Vec<String> = Vec::new();
    if let Some(sec) = zsec {
        let mut push_mac = |raw: &str| {
            let norm = normalize_mesh_mac(raw);
            if !norm.is_empty() && !acl_macs.contains(&norm) {
                acl_macs.push(norm);
            }
        };
        if let Some(list) = sec.lists.get("acl_mac") {
            for item in list {
                push_mac(item);
            }
        }
        if let Some(list) = sec.lists.get("acl_macs") {
            for item in list {
                push_mac(item);
            }
        }
        for key in ["acl_mac", "acl_macs"] {
            if let Some(val) = sec.opt(key) {
                for tok in val.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                    push_mac(tok);
                }
            }
        }
    }
    let beacon_interval = zsec
        .and_then(|s| s.opt("beacon_interval"))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| (20..=1000).contains(&v))
        .unwrap_or(100);
    let max_hop = zsec
        .and_then(|s| s.opt("max_hop"))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| (1..=8).contains(&v))
        .unwrap_or(4);
    let txpower_2g = zsec
        .and_then(|s| s.opt("txpower_2g"))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v <= 100)
        .unwrap_or(0);
    let txpower_5g = zsec
        .and_then(|s| s.opt("txpower_5g"))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v <= 100)
        .unwrap_or(0);

    let pair_mode = live_zstatus
        .as_deref()
        .and_then(|j| extract_json_string(j, "pair_mode"))
        .or_else(|| {
            legacy_live
                .as_deref()
                .and_then(|j| extract_json_string(j, "pair_mode"))
        })
        .unwrap_or_else(|| "idle".to_string());
    let pair_remaining = live_zstatus
        .as_deref()
        .and_then(|j| extract_json_u64(j, "pair_remaining"))
        .or_else(|| {
            legacy_live
                .as_deref()
                .and_then(|j| extract_json_u64(j, "pair_remaining"))
        })
        .unwrap_or(0);

    let local_al_mac = live_zstatus
        .as_deref()
        .and_then(|j| extract_json_string(j, "al_mac"))
        .filter(|s| !s.is_empty());

    let node_rooms = load_mesh_rooms(sysroot);
    let local_lan_ip = load_local_lan_ip(sysroot);
    let local_ports = load_local_lan_ports(sysroot);
    let enrich_ctx = if let Some(raw_nodes) = live_znodes.as_deref() {
        let mac_ip_map = load_mac_ip_map(sysroot);
        let mac_hostname_map = load_dhcp_hostname_map(sysroot);
        let discovered_map = crate::device_id::snapshot_discovered_devices(sysroot);
        let dhcp_fp_map = crate::device_id::load_dhcp_fingerprints(sysroot);
        let fttr_onus = if has_any_fttr_node(raw_nodes) {
            load_fttr_onu_info(sysroot)
        } else {
            Vec::new()
        };
        NodeEnrichCtx {
            mac_ip_map,
            mac_hostname_map,
            discovered_map,
            dhcp_fp_map,
            fttr_onus,
            local_lan_ip: local_lan_ip.clone(),
            local_ports: local_ports.clone(),
            band_2g_disabled,
            band_5g_disabled,
            node_radio_overrides: node_radio_overrides.clone(),
        }
    } else {
        NodeEnrichCtx::default()
    };
    let partitioned = live_znodes.as_deref().map(|raw| {
        normalize_and_partition_nodes_with_ctx(
            raw,
            &node_rooms,
            local_al_mac.as_deref(),
            &role,
            &enrich_ctx,
        )
    });
    let legacy_nodes_info = if partitioned.is_none() {
        legacy_live
            .as_deref()
            .and_then(|j| find_json_array_body(j, "nodes"))
            .map(|body| {
                let items = split_json_array_objects(body);
                let total = items.len() as u64;
                let online = items
                    .iter()
                    .filter(|it| extract_json_bool(it, "online").unwrap_or(true))
                    .count() as u64;
                (format!("[{body}]"), total, online)
            })
    } else {
        None
    };
    let legacy_nodes_arr = legacy_nodes_info.as_ref().map(|(raw, _, _)| raw.clone());

    // Always compute counts atomically from the emitted arrays (never mix live_zstatus snapshot)
    let (nodes_total, nodes_online, discovered_count) = if let Some(ref p) = partitioned {
        (
            p.managed_json.len() as u64,
            p.online_managed,
            p.discovered_json.len() as u64,
        )
    } else if let Some((_, total, online)) = legacy_nodes_info {
        (total, online, 0)
    } else {
        (0, 0, 0)
    };

    let engine = if arch_mode == "prplmesh" {
        "prplmesh"
    } else if use_legacy {
        "zte_mesh"
    } else {
        "zmesh"
    };

    let receipt = build_read_receipt(
        board,
        !zmesh_uci.is_empty() || !legacy_uci.is_empty() || live_zstatus.is_some() || legacy_live.is_some(),
        HwProgrammed::NotApplicable,
        if live_zstatus.is_some() {
            "ZMesh live multi-protocol topology from zmeshd JSON-RPC"
        } else if prplmesh_running {
            "prplMesh EasyMesh live runtime state"
        } else if legacy_live.is_some() {
            "EasyMesh / Wi-Fi Mesh live topology from ubus zte.mesh status"
        } else {
            "ZMesh / EasyMesh configuration state (idle on-demand)"
        },
    );

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_bool("running", running);
    w.kv_str("engine", engine);
    w.kv_str("arch_mode", &arch_mode);
    w.kv_bool("zmeshd_installed", zmeshd_installed);
    w.kv_bool("zmeshd_running", zmeshd_running);
    w.kv_bool("zmesh_agent_running", zmesh_agent_running);
    w.kv_bool("prplmesh_installed", prplmesh_installed);
    w.kv_bool("prplmesh_enabled", prplmesh_enabled);
    w.kv_bool("prplmesh_running", prplmesh_running);
    w.kv_str("role", &role);
    w.kv_str("backhaul", backhaul_mode);
    w.kv_str("backhaul_mode", backhaul_mode);
    w.kv_str("backhaul_policy", backhaul_policy);
    w.kv_bool("band_2g_disabled", band_2g_disabled);
    w.kv_bool("band_5g_disabled", band_5g_disabled);
    w.kv_bool("blind_plug_wan", blind_plug_wan);
    w.kv_bool("oem_direct_pair", oem_direct_pair);
    w.kv_bool("wps_gate_1905", wps_gate_1905);
    w.kv_bool("fttr_auto_enroll", fttr_auto_enroll);
    w.kv_bool("fttr_cascade", fttr_cascade);
    w.kv_bool("smart_connect", smart_connect);
    w.kv_bool("roam_11k", roam_11k);
    w.kv_bool("roam_11v", roam_11v);
    w.kv_bool("roam_11r", roam_11r);
    w.kv_str("roam_11r_mode", roam_11r_mode);
    w.kv_i64("roam_rssi_threshold", roam_rssi_threshold);
    w.kv_i64("roam_rssi_5g", roam_rssi_5g);
    w.kv_i64("roam_rssi_2g", roam_rssi_2g);
    w.kv_str("ssid", &ssid);
    w.kv_str("encryption", encryption);
    w.kv_bool("has_passphrase", has_passphrase);
    let ssid_5g_suffix = zsec
        .and_then(|s| s.opt("essid_suffix").or_else(|| s.opt("ssid_5g_suffix")))
        .unwrap_or("-5G");
    w.kv_str("ssid_5g", ssid_5g);
    w.kv_str("ssid_5g_suffix", ssid_5g_suffix);
    w.kv_str("encryption_5g", encryption_5g);
    w.kv_bool("has_passphrase_5g", has_passphrase_5g);
    w.kv_str("ubus_user", ubus_user);
    w.kv_bool("has_ubus_pass", has_ubus_pass);
    w.kv_bool("zte_acd", zte_acd);
    w.kv_bool("guest_enabled", guest_enabled);
    w.kv_str("guest_ssid", guest_ssid);
    w.kv_bool("has_guest_key", has_guest_key);
    w.kv_bool("iot_enabled", iot_enabled);
    w.kv_str("iot_ssid", iot_ssid);
    w.kv_bool("has_iot_key", has_iot_key);
    w.kv_bool("hidden", hidden);
    w.kv_str("acl_mode", acl_mode);
    w.key_arr("acl_macs");
    for mac in &acl_macs {
        w.val_str(mac);
    }
    w.end_arr();
    w.kv_u64("beacon_interval", beacon_interval);
    w.kv_u64("max_hop", max_hop);
    w.kv_u64("txpower_2g", txpower_2g);
    w.kv_u64("txpower_5g", txpower_5g);
    w.kv_str("pair_mode", &pair_mode);
    w.kv_u64("pair_remaining", pair_remaining);
    w.kv_u64("nodes_total", nodes_total);
    w.kv_u64("nodes_online", nodes_online);
    w.kv_u64("discovered_count", discovered_count);

    let mut controller_ip_out: Option<String> = None;
    if let Some(ref zs) = live_zstatus {
        if let Some(ver) = extract_json_string(zs, "version") {
            w.kv_str("version", &ver);
        }
        if let Some(al) = extract_json_string(zs, "al_mac") {
            w.kv_str("al_mac", &al);
        }
        if let Some(up) = extract_json_u64(zs, "uptime_ms") {
            w.kv_u64("uptime_ms", up);
        }
        if let Some(l2) = extract_json_bool(zs, "l2_active") {
            w.kv_bool("l2_active", l2);
        }
        if let Some(udp) = extract_json_bool(zs, "udp_active") {
            w.kv_bool("udp_active", udp);
        }
        if let Some(wsc) = extract_json_u64(zs, "wsc_handshakes") {
            w.kv_u64("wsc_handshakes", wsc);
        }
        if let Some(re) = extract_json_u64(zs, "roam_events") {
            w.kv_u64("roam_events", re);
        }
        if let Some(cip) = extract_json_string(zs, "controller_ip").filter(|s| !s.is_empty()) {
            controller_ip_out = Some(cip);
        }
    }
    if let Some(ref lm) = legacy_live {
        if let Some(cip) = extract_json_string(lm, "controller_ip").filter(|s| !s.is_empty()) {
            controller_ip_out = Some(cip);
        }
        if let Some(nid) = extract_json_string(lm, "local_node_id") {
            w.kv_str("local_node_id", &nid);
        }
        if let Some(lc) = extract_json_u64(lm, "lldp_count") {
            w.kv_u64("lldp_count", lc);
        }
    }
    if let Some(ref lip) = local_lan_ip {
        w.kv_str("local_ip", lip);
        if controller_ip_out.is_none() && !role.eq_ignore_ascii_case("agent") {
            controller_ip_out = Some(lip.clone());
        }
    }
    if let Some(ref cip) = controller_ip_out {
        w.kv_str("controller_ip", cip);
    }
    if !local_ports.is_empty() {
        let (lp_count, lp_up, lp_json) = format_local_lan_ports_json(&local_ports);
        w.kv_u64("local_port_count", lp_count);
        w.kv_u64("local_ports_up", lp_up);
        w.kv_raw("local_ports", &lp_json);
    }

    write_protocols_array(&mut w, live_zmods.as_deref(), zmeshd_installed);

    if let Some(ref p) = partitioned {
        w.key_arr("nodes");
        for item in &p.managed_json {
            w.val_raw(item);
        }
        w.end_arr();
        w.key_arr("discovered");
        for item in &p.discovered_json {
            w.val_raw(item);
        }
        w.end_arr();
    } else {
        if let Some(ref nodes_json) = legacy_nodes_arr {
            w.kv_raw("nodes", nodes_json);
        } else {
            w.key_arr("nodes");
            w.end_arr();
        }
        w.key_arr("discovered");
        w.end_arr();
    }

    w.key_obj("node_radio_overrides");
    for (mac, bands) in &node_radio_overrides {
        w.key_obj(mac);
        for (subband, ov) in bands {
            w.key(subband);
            ov.write_json_obj(&mut w);
        }
        w.end_obj();
    }
    w.end_obj();

    let node_rooms = load_mesh_rooms(sysroot);
    w.key_obj("node_rooms");
    for (mac, room) in &node_rooms {
        w.kv_str(mac, room);
    }
    w.end_obj();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
