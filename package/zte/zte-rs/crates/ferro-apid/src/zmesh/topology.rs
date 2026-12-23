// SPDX-License-Identifier: GPL-2.0-only
//! Mesh node normalization/partitioning, room labels, remote STA parsing, protocol matrix, and GET handler.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::domains_net::{
    build_read_receipt, extract_json_i64_flex, find_json_array_body, parse_uci_file,
    split_json_array_objects, write_board_header, UciSection,
};
use crate::http::{extract_json_bool, extract_json_string, extract_json_u64, HttpResponse};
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
    extract_json_u64(cobj, "age_ms").is_some_and(|age| age > MAX_REMOTE_STA_AGE_MS)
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
        if extract_json_bool(obj, "online") == Some(false) {
            continue;
        }
        let managed_node = extract_json_bool(obj, "managed").unwrap_or(true);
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

            let is_wired_conn = conn_type.starts_with("wired")
                || conn_type.starts_with("lan")
                || conn_type.starts_with("eth")
                || (conn_type.is_empty()
                    && !port_label.is_empty()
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

    for obj in split_json_array_objects(arr_body) {
        let node_id = extract_json_string(obj, "node_id").unwrap_or_default();
        let al_mac = extract_json_string(obj, "al_mac")
            .or_else(|| extract_json_string(obj, "mac"))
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
        let ip = extract_json_string(obj, "ip").unwrap_or_default();
        let fw_ver = extract_json_string(obj, "fw_ver").unwrap_or_default();
        let hw_ver = extract_json_string(obj, "hw_ver").unwrap_or_default();
        let eth_layout = extract_json_string(obj, "eth_layout").unwrap_or_default();
        let raw_role = extract_json_string(obj, "role").unwrap_or_else(|| "agent".to_string());
        let al_mac_norm = al_mac.trim().to_ascii_lowercase();
        let is_local_node = local_al_norm
            .as_deref()
            .is_some_and(|loc| !al_mac_norm.is_empty() && al_mac_norm == loc);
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
        let parent_mac = extract_json_string(obj, "parent_mac").unwrap_or_default();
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
        let online = extract_json_bool(obj, "online").unwrap_or(false);
        let rx_packets = extract_json_u64(obj, "rx_packets").unwrap_or(0);
        let last_seen_ms = extract_json_u64(obj, "last_seen_ms").unwrap_or(0);

        let (port_count, ports_up, raw_ports) = if let Some(pb) = find_json_array_body(obj, "ports")
        {
            let items = split_json_array_objects(pb);
            let up = items
                .iter()
                .filter(|p| extract_json_bool(p, "up").unwrap_or(false))
                .count() as u64;
            (items.len() as u64, up, Some(format!("[{pb}]")))
        } else {
            (0, 0, None)
        };
        let (radio_count, raw_radios) = if let Some(rb) = find_json_array_body(obj, "radios") {
            let items = split_json_array_objects(rb);
            (items.len() as u64, Some(format!("[{rb}]")))
        } else {
            (0, None)
        };
        let (client_count, raw_clients) = if let Some(cb) = find_json_array_body(obj, "clients") {
            let fresh_items: Vec<&str> = split_json_array_objects(cb)
                .into_iter()
                .filter(|cobj| !is_stale_remote_client(cobj))
                .collect();
            let count = fresh_items.len() as u64;
            let filtered = format!("[{}]", fresh_items.join(","));
            (count, Some(filtered))
        } else {
            (extract_json_u64(obj, "clients").unwrap_or(0), None)
        };
        let raw_caps = extract_json_object_raw(obj, "capabilities");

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

        let room = rooms
            .get(&al_mac.to_ascii_lowercase())
            .map(String::as_str)
            .unwrap_or("");
        let mut w = JsonWriter::with_capacity(512);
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
    let partitioned = live_znodes
        .as_deref()
        .map(|raw| normalize_and_partition_nodes_for_role(raw, &node_rooms, local_al_mac.as_deref(), &role));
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
    w.kv_str("pair_mode", &pair_mode);
    w.kv_u64("pair_remaining", pair_remaining);
    w.kv_u64("nodes_total", nodes_total);
    w.kv_u64("nodes_online", nodes_online);
    w.kv_u64("discovered_count", discovered_count);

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
    }
    if let Some(ref lm) = legacy_live {
        if let Some(cip) = extract_json_string(lm, "controller_ip") {
            w.kv_str("controller_ip", &cip);
        }
        if let Some(nid) = extract_json_string(lm, "local_node_id") {
            w.kv_str("local_node_id", &nid);
        }
        if let Some(lc) = extract_json_u64(lm, "lldp_count") {
            w.kv_u64("lldp_count", lc);
        }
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
