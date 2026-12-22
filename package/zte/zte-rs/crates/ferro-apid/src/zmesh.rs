// SPDX-License-Identifier: GPL-2.0-only
//! ZMesh multi-protocol mesh controller + prplMesh EasyMesh integration for `ferro-apid`.
//!
//! Talks directly to `/var/run/zmesh/zmeshd.sock` via single-line JSON-RPC 2.0 over
//! Unix Domain Sockets (`std::os::unix::net::UnixStream`) so credentials (`passphrase`,
//! `password`, `ubus_pass`) NEVER cross `/proc/<pid>/cmdline` argv boundaries.
//!
//! Supports:
//! - `/etc/config/zmesh` (primary) + `/etc/config/prplmesh` (EasyMesh engine) + legacy `/etc/config/zte_mesh` fallback
//! - On-demand start/stop & strict mutual exclusion between `zmeshd`/`zmesh-agent` and `prplmesh`
//! - Full node normalization & partitioning into managed `nodes[]` vs pending `discovered[]`
//! - Protocol capability matrix (`zte_oem` / `easymesh` / `owrt_ubus` / `aimesh` / `tplink_tpds` / `zml2` / `zmesh_ext`)
//! - Strict secret redaction: never echoes `passphrase`, `key`, `ubus_pass`, or `key_passphrase`

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use zte_sys::json::JsonWriter;
use zwrt_txcfg::write_file_atomic;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, extract_json_i64_flex, extract_json_u64_flex,
    find_json_array_body, is_live_openwrt_host, is_valid_uci_value, load_tsv_map, parse_uci_file,
    run_uci, run_uci_quiet, run_uci_set_kv, save_tsv_map, spawn_detached, split_json_array_objects,
    write_board_header,
};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const ZMESH_SOCK_PATH: &str = "/var/run/zmesh/zmeshd.sock";
pub const MESH_ROOMS_REL_PATH: &str = "/etc/ferro/mesh-rooms.json";
const ZMESH_RPC_MAX_BYTES: usize = 512 * 1024;
static MESH_ROOMS_LOCK: Mutex<()> = Mutex::new(());

fn parse_simple_json_string_map(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let parse_str = |pos: &mut usize| -> Option<String> {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos >= bytes.len() || bytes[*pos] != b'"' {
            return None;
        }
        *pos += 1;
        let mut s = String::new();
        while *pos < bytes.len() {
            let b = bytes[*pos];
            *pos += 1;
            if b == b'\\' && *pos < bytes.len() {
                let esc = bytes[*pos];
                *pos += 1;
                match esc {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'/' => s.push('/'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    other => s.push(other as char),
                }
            } else if b == b'"' {
                return Some(s);
            } else {
                // Collect raw UTF-8 bytes cleanly
                let start = *pos - 1;
                while *pos < bytes.len() && bytes[*pos] != b'"' && bytes[*pos] != b'\\' {
                    *pos += 1;
                }
                s.push_str(&String::from_utf8_lossy(&bytes[start..*pos]));
            }
        }
        None
    };
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    if i >= bytes.len() {
        return out;
    }
    i += 1;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'}' {
            break;
        }
        let Some(k) = parse_str(&mut i) else {
            break;
        };
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            break;
        }
        i += 1;
        let Some(v) = parse_str(&mut i) else {
            break;
        };
        if !k.is_empty() {
            out.insert(k.to_ascii_lowercase(), v);
        }
    }
    out
}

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

pub(crate) fn is_zmeshd_active_engine() -> bool {
    current_mesh_arch_mode(None) != "prplmesh"
}

fn current_mesh_arch_mode(sysroot: Option<&Path>) -> String {
    let zmesh_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
    let zsec = zmesh_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| zmesh_uci.first());
    if let Some(am) = zsec.and_then(|s| s.opt("arch_mode")).filter(|s| !s.is_empty()) {
        return am.to_string();
    }
    let prpl_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/prplmesh"));
    let prpl_en = prpl_uci
        .iter()
        .find(|s| s.name == "config")
        .or_else(|| prpl_uci.first())
        .map(|s| s.opt_bool("enabled", false))
        .unwrap_or(false);
    if prpl_en
        || is_proc_running(
            sysroot,
            &[
                "ieee1905_transport",
                "beerocks_controller",
                "beerocks_agent",
            ],
        )
    {
        "prplmesh".to_string()
    } else {
        "zmesh_hybrid".to_string()
    }
}

/// Read the main router's active Wi-Fi key (>= 8 bytes) from `/etc/config/wireless` so blank-password
/// Mesh sync/save NEVER downgrades encrypted Wi-Fi to open (`none`).
fn read_primary_wifi_passphrase(sysroot: Option<&Path>) -> Option<String> {
    let w_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    // 1. Prefer enabled MLO primary AP (`zte_wifi7_mlo` or `mlo='1'`)
    if let Some(sec) = w_uci.iter().find(|s| {
        s.stype == "wifi-iface"
            && !s.opt_bool("disabled", false)
            && (s.name == "zte_wifi7_mlo" || s.opt_bool("mlo", false))
            && s.opt("key").is_some_and(|k| k.len() >= 8)
    }) {
        return sec.opt("key").map(|k| k.to_string());
    }
    // 2. Fallback: first enabled LAN AP with a valid passphrase
    w_uci
        .iter()
        .find(|s| {
            s.stype == "wifi-iface"
                && !s.opt_bool("disabled", false)
                && s.opt("mode").unwrap_or("ap") == "ap"
                && s.opt("network").unwrap_or("lan") == "lan"
                && s.opt("key").is_some_and(|k| k.len() >= 8)
        })
        .and_then(|s| s.opt("key").map(|k| k.to_string()))
}

/// Extract a balanced JSON object `{ ... }` value for a top-level or nested key.
pub(crate) fn extract_json_object_raw(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let bytes = json.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = json[pos..].find(&needle) {
        let idx = pos + rel + needle.len();
        pos = idx;
        let rest = json[idx..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            continue;
        };
        let val = after_colon.trim_start();
        if !val.starts_with('{') {
            continue;
        }
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        for (i, &b) in val.as_bytes().iter().enumerate() {
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(val[..=i].to_string());
                    }
                }
                _ => {}
            }
        }
        let _ = bytes;
        return None;
    }
    None
}

/// Extract a JSON value that may be either a string or raw number/bool (helper for flexible inputs).
fn extract_json_str_flex(json: &str, key: &str) -> Option<String> {
    if let Some(s) = extract_json_string(json, key) {
        return Some(s);
    }
    if let Some(n) = extract_json_i64_flex(json, key) {
        return Some(n.to_string());
    }
    extract_json_bool(json, key).map(|b| if b { "true" } else { "false" }.to_string())
}

/// Send one JSON-RPC 2.0 request line over `/var/run/zmesh/zmeshd.sock` and return the `"result"` JSON object.
pub fn zmesh_rpc_call(
    sysroot: Option<&Path>,
    method: &str,
    params_obj_raw: Option<&str>,
    timeout_ms: u64,
) -> Result<String, String> {
    let sock_path = resolve_in_sysroot(sysroot, ZMESH_SOCK_PATH);
    let mut stream = UnixStream::connect(&sock_path)
        .map_err(|e| format!("zmeshd socket unavailable ({}): {e}", sock_path.display()))?;
    let dur = Duration::from_millis(timeout_ms.clamp(250, 15_000));
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_str("jsonrpc", "2.0");
    w.kv_u64("id", 1);
    w.kv_str("method", method);
    if let Some(params) = params_obj_raw {
        w.kv_raw("params", params);
    }
    w.end_obj();
    let mut payload = w.into_string();
    payload.push('\n');

    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("zmeshd socket write failed: {e}"))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut total = 0usize;
    loop {
        let mut chunk = Vec::new();
        let n = reader
            .read_until(b'\n', &mut chunk)
            .map_err(|e| format!("zmeshd socket read failed: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > ZMESH_RPC_MAX_BYTES {
            return Err("zmeshd RPC response exceeded 512 KiB safety cap".to_string());
        }
        line.push_str(&String::from_utf8_lossy(&chunk));
        if chunk.ends_with(b"\n") {
            break;
        }
    }
    let trimmed = line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("invalid JSON-RPC response from zmeshd".to_string());
    }
    if let Some(err_obj) = extract_json_object_raw(trimmed, "error") {
        let msg = extract_json_string(&err_obj, "message")
            .unwrap_or_else(|| "zmeshd returned RPC error".to_string());
        return Err(msg);
    }
    extract_json_object_raw(trimmed, "result")
        .ok_or_else(|| "zmeshd RPC response missing result object".to_string())
}

fn is_proc_running(sysroot: Option<&Path>, proc_names: &[&str]) -> bool {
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
        let comm_raw = fs::read_to_string(pid_dir.join("comm")).unwrap_or_default();
        let comm = comm_raw.trim();
        let cmdline = fs::read(pid_dir.join("cmdline")).unwrap_or_default();
        let matched = proc_names.iter().any(|&pname| {
            if comm == pname || (pname.len() > 15 && comm == &pname[..15]) {
                return true;
            }
            if !cmdline.is_empty() {
                if let Some(arg0) = cmdline.split(|&b| b == 0).find(|s| !s.is_empty()) {
                    let s0 = String::from_utf8_lossy(arg0);
                    let base0 = s0.rsplit('/').next().unwrap_or(s0.as_ref());
                    if base0 == pname {
                        return true;
                    }
                }
            }
            false
        });
        if !matched {
            continue;
        }
        let status = fs::read_to_string(pid_dir.join("status")).unwrap_or_default();
        let zombie = status.lines().any(|l| {
            l.starts_with("State:") && l["State:".len()..].trim_start().starts_with('Z')
        });
        if !zombie {
            return true;
        }
    }
    false
}

pub fn protocol_display_label(proto_id: &str) -> &'static str {
    match proto_id {
        "zte_oem" => "ZTE FTTR",
        "easymesh" => "EasyMesh",
        "owrt_ubus" => "QWRT / OpenWrt",
        "aimesh" => "ASUS AiMesh",
        "tplink_tpds" => "TP-Link TPDS",
        "zml2" => "ZMesh L2",
        "zmesh_ext" => "ZMesh Ext",
        _ => "Mesh",
    }
}

fn is_valid_mac_colon(mac: &str) -> bool {
    let b = mac.as_bytes();
    if b.len() != 17 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if (i + 1) % 3 == 0 {
            if ch != b':' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_valid_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.len() > 128 {
        return false;
    }
    h.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

fn is_valid_proto_id(p: &str) -> bool {
    matches!(
        p,
        "" | "easymesh"
            | "zte_oem"
            | "tplink_tpds"
            | "owrt_ubus"
            | "aimesh"
            | "zml2"
            | "zmesh_ext"
    )
}

fn is_valid_node_action(act: &str) -> bool {
    matches!(
        act,
        "unbind"
            | "query"
            | "led_on"
            | "led_off"
            | "reboot"
            | "locate"
            | "wireless_sync"
            | "kick"
            | "block"
            | "unblock"
            | "steer"
    )
}

fn read_fixture_json(sysroot: Option<&Path>, rel: &str) -> Option<String> {
    let root = sysroot?;
    let raw = fs::read_to_string(root.join(rel)).ok()?;
    let t = raw.trim();
    (t.starts_with('{') && t.ends_with('}')).then(|| t.to_string())
}

fn fetch_zmesh_status_json(sysroot: Option<&Path>) -> Option<String> {
    if let Ok(res) = zmesh_rpc_call(sysroot, "zmesh.status", None, 2000) {
        return Some(res);
    }
    read_fixture_json(sysroot, "tmp/zmesh_status.json")
}

fn fetch_zmesh_nodes_json(sysroot: Option<&Path>) -> Option<String> {
    if let Ok(res) = zmesh_rpc_call(sysroot, "zmesh.nodes.list", None, 2500) {
        return Some(res);
    }
    read_fixture_json(sysroot, "tmp/zmesh_nodes.json")
}

fn fetch_zmesh_modules_json(sysroot: Option<&Path>) -> Option<String> {
    if let Ok(res) = zmesh_rpc_call(sysroot, "zmesh.modules.list", None, 2000) {
        return Some(res);
    }
    read_fixture_json(sysroot, "tmp/zmesh_modules.json")
}

fn fetch_legacy_mesh_status_json(sysroot: Option<&Path>) -> Option<String> {
    if let Some(raw) = read_fixture_json(sysroot, "tmp/zte_mesh_status.json") {
        return Some(raw);
    }
    if sysroot.is_some() {
        return None;
    }
    let (code, stdout, _) = crate::live_hw::run_cmd_capture_timeout(
        "ubus",
        &["call", "zte.mesh", "status"],
        2000,
    )
    .ok()?;
    if code != 0 {
        return None;
    }
    let t = stdout.trim();
    (t.starts_with('{') && t.ends_with('}')).then(|| t.to_string())
}

struct DiscoveredNodeTarget {
    al_mac: String,
    ip: String,
    proto_id: String,
}

struct PartitionedNodes {
    managed_json: Vec<String>,
    discovered_json: Vec<String>,
    discovered_targets: Vec<DiscoveredNodeTarget>,
    online_managed: u64,
}

fn normalize_and_partition_nodes(
    raw_nodes_result: &str,
    rooms: &BTreeMap<String, String>,
    local_al_mac: Option<&str>,
) -> PartitionedNodes {
    let mut managed_json = Vec::new();
    let mut discovered_json = Vec::new();
    let mut discovered_targets = Vec::new();
    let mut online_managed = 0u64;

    let local_al_norm = local_al_mac
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "00:00:00:00:00:00");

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
        // Any remote peer (node_al_mac != local_al_mac) MUST NEVER be emitted as role="controller"
        let role = if raw_role.eq_ignore_ascii_case("controller") && !is_local_node {
            "agent".to_string()
        } else {
            raw_role
        };
        let backhaul_type = extract_json_string(obj, "backhaul_type")
            .or_else(|| extract_json_string(obj, "backhaul"))
            .unwrap_or_else(|| "ethernet".to_string());
        let hops = extract_json_u64(obj, "hops").unwrap_or(1);
        let link_rssi_dbm = extract_json_i64_flex(obj, "link_rssi_dbm").unwrap_or(0);
        let link_tx_mbps = extract_json_u64(obj, "link_tx_mbps").unwrap_or(0);
        let link_rx_mbps = extract_json_u64(obj, "link_rx_mbps").unwrap_or(0);
        let light_state = extract_json_string(obj, "light_state").unwrap_or_default();
        let encrypted_ready = extract_json_bool(obj, "encrypted_ready").unwrap_or(false);
        let need_re_pair = extract_json_bool(obj, "need_re_pair").unwrap_or(false);
        let tx_status = extract_json_string(obj, "tx_status").unwrap_or_default();
        let ssh_managed = extract_json_bool(obj, "ssh_managed").unwrap_or(false);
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
            let items = split_json_array_objects(cb);
            (items.len() as u64, Some(format!("[{cb}]")))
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
        w.kv_u64("hops", hops);
        w.kv_i64("link_rssi_dbm", link_rssi_dbm);
        w.kv_i64("rssi", link_rssi_dbm);
        w.kv_u64("link_tx_mbps", link_tx_mbps);
        w.kv_u64("tx_mbps", link_tx_mbps);
        w.kv_u64("link_rx_mbps", link_rx_mbps);
        w.kv_u64("rx_mbps", link_rx_mbps);
        w.kv_str("light_state", &light_state);
        w.kv_bool("encrypted_ready", encrypted_ready);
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
    // Unify RSSI thresholds with `/api/wireless/roaming` (`zte_roam.global` is authoritative
    // when present, falling back to `zmesh.global` / legacy `zte_mesh`, then `-72` / `-78`).
    let (roam_rssi_5g, roam_rssi_2g) = if let Some(rs) = rsec {
        let r5 = rs
            .opt("roam_rssi_5g")
            .or_else(|| rs.opt("roam_rssi_threshold"))
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(-72);
        let r2 = rs
            .opt("roam_rssi_2g")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(-78);
        (r5, r2)
    } else {
        let r5 = zsec
            .and_then(|s| s.opt("roam_rssi_5g").or_else(|| s.opt("roam_rssi_threshold")))
            .or_else(|| lsec.and_then(|s| s.opt("rssi_steer_threshold")))
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(-72);
        let r2 = zsec
            .and_then(|s| s.opt("roam_rssi_2g"))
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(-78);
        (r5, r2)
    };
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
        .map(|raw| normalize_and_partition_nodes(raw, &node_rooms, local_al_mac.as_deref()));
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
    w.kv_str("ssid_5g", ssid_5g);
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

fn chmod_0600_quiet(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

struct SavedMeshSettings {
    enabled: Option<bool>,
    arch_mode: String,
    role: String,
    role_changed: bool,
}

fn apply_zmesh_uci_settings_live(body: &str) -> Result<SavedMeshSettings, String> {
    let existing = parse_uci_file(Path::new("/etc/config/zmesh"));
    let existing_sec = existing
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| existing.first());

    let _ = run_uci_set_kv("zmesh.global", "zmesh");

    let enabled_opt = extract_json_bool(body, "enabled");
    if let Some(en) = enabled_opt {
        let _ = run_uci_set_kv("zmesh.global.enabled", if en { "1" } else { "0" });
    }

    let arch_mode = if let Some(am) = extract_json_string(body, "arch_mode") {
        if matches!(am.as_str(), "zmesh_hybrid" | "prplmesh") {
            let _ = run_uci_set_kv("zmesh.global.arch_mode", &am);
            am
        } else {
            return Err(format!("invalid arch_mode: {am}"));
        }
    } else {
        existing_sec
            .and_then(|s| s.opt("arch_mode"))
            .unwrap_or("zmesh_hybrid")
            .to_string()
    };

    let prev_role = existing_sec
        .and_then(|s| s.opt("role"))
        .unwrap_or("controller")
        .to_string();
    let role = if let Some(r_raw) = extract_json_string(body, "role") {
        let norm = match r_raw.as_str() {
            "controller" | "auto" => "controller",
            "agent" => "agent",
            _ => return Err(format!("invalid role: {r_raw}")),
        };
        let _ = run_uci_set_kv("zmesh.global.role", norm);
        norm.to_string()
    } else {
        prev_role.clone()
    };
    let role_changed = prev_role != role;

    if let Some(bh_raw) = extract_json_string(body, "backhaul_mode")
        .or_else(|| extract_json_string(body, "backhaul"))
    {
        let norm = match bh_raw.as_str() {
            "auto" => "auto",
            "wired" | "ethernet" => "wired",
            "wireless" => "wireless",
            _ => return Err(format!("invalid backhaul_mode: {bh_raw}")),
        };
        let _ = run_uci_set_kv("zmesh.global.backhaul_mode", norm);
    }

    for (json_k, uci_k) in [
        ("blind_plug_wan", "zmesh.global.blind_plug_wan"),
        ("oem_direct_pair", "zmesh.global.oem_direct_pair"),
        ("wps_gate_1905", "zmesh.global.wps_gate_1905"),
        ("fttr_auto_enroll", "zmesh.global.fttr_auto_enroll"),
        ("fttr_cascade", "zmesh.global.fttr_cascade"),
        ("smart_connect", "zmesh.global.smart_connect"),
        ("roam_11k", "zmesh.global.roam_11k"),
        ("roam_11v", "zmesh.global.roam_11v"),
        ("roam_11r", "zmesh.global.roam_11r"),
    ] {
        if let Some(v) = extract_json_bool(body, json_k) {
            let _ = run_uci_set_kv(uci_k, if v { "1" } else { "0" });
        }
    }
    if let Some(m11r) = extract_json_string(body, "roam_11r_mode")
        .or_else(|| extract_json_string(body, "roam_11r"))
    {
        if matches!(m11r.as_str(), "auto" | "1" | "0") {
            let _ = run_uci_set_kv("zmesh.global.roam_11r", &m11r);
        }
    }

    let rssi_5g_opt = extract_json_i64_flex(body, "roam_rssi_5g")
        .or_else(|| extract_json_i64_flex(body, "roam_rssi_threshold"));
    let rssi_2g_opt = extract_json_i64_flex(body, "roam_rssi_2g");
    if let Some(rssi) = rssi_5g_opt {
        let clamped = rssi.clamp(-95, -40);
        let val = clamped.to_string();
        let _ = run_uci_set_kv("zmesh.global.roam_rssi_threshold", &val);
        let _ = run_uci_set_kv("zmesh.global.roam_rssi_5g", &val);
    }
    if let Some(rssi2) = rssi_2g_opt {
        let clamped = rssi2.clamp(-95, -40);
        let _ = run_uci_set_kv("zmesh.global.roam_rssi_2g", &clamped.to_string());
    }

    if let Some(ssid) = extract_json_string(body, "ssid") {
        let trimmed = ssid.trim();
        if trimmed.is_empty() {
            let _ = run_uci_quiet(&["delete", "zmesh.global.ssid"]);
        } else if trimmed.len() <= 32 && is_valid_uci_value(trimmed) {
            let _ = run_uci_set_kv("zmesh.global.ssid", trimmed);
        }
    }
    if let Some(enc) = extract_json_string(body, "encryption") {
        if matches!(enc.as_str(), "sae-mixed" | "psk2" | "sae") {
            let _ = run_uci_set_kv("zmesh.global.encryption", &enc);
        }
    }
    let existing_psk = existing_sec
        .and_then(|s| s.opt("passphrase").or_else(|| s.opt("key")))
        .filter(|k| k.len() >= 8)
        .map(|k| k.to_string());
    if extract_json_bool(body, "clear_passphrase") == Some(true) {
        // NEVER clear passphrase into empty string (sync-local-wifi.uc downgrades empty passphrase
        // to open/none encryption!). Inherit primary router key instead, or reject safely.
        if let Some(main_key) = read_primary_wifi_passphrase(None) {
            let _ = run_uci_set_kv("zmesh.global.passphrase", &main_key);
        } else {
            return Err("无法清空 Mesh 同步密码：主路由未配置有效加密口令，避免降级为开放 Wi-Fi".to_string());
        }
    } else if let Some(psk) = extract_json_string(body, "passphrase") {
        if !psk.is_empty() {
            if psk.len() < 8 || psk.len() > 63 || !is_valid_uci_value(&psk) {
                return Err("Mesh 同步密码长度必须为 8 至 63 字节".to_string());
            }
            let _ = run_uci_set_kv("zmesh.global.passphrase", &psk);
        } else if existing_psk.is_none() {
            // Blank passphrase submitted with no existing Mesh key -> inherit primary router key
            if let Some(main_key) = read_primary_wifi_passphrase(None) {
                let _ = run_uci_set_kv("zmesh.global.passphrase", &main_key);
            }
        }
    } else if existing_psk.is_none() {
        // Omitted passphrase with no existing Mesh key -> inherit primary router key
        if let Some(main_key) = read_primary_wifi_passphrase(None) {
            let _ = run_uci_set_kv("zmesh.global.passphrase", &main_key);
        }
    }

    if let Some(ssid5) = extract_json_string(body, "ssid_5g") {
        let trimmed = ssid5.trim();
        if trimmed.is_empty() {
            let _ = run_uci_quiet(&["delete", "zmesh.global.ssid_5g"]);
        } else if trimmed.len() <= 32 && is_valid_uci_value(trimmed) {
            let _ = run_uci_set_kv("zmesh.global.ssid_5g", trimmed);
        }
    }
    let enc5_opt = extract_json_string(body, "encryption_5g");
    if let Some(ref enc5) = enc5_opt {
        if enc5.is_empty() {
            let _ = run_uci_quiet(&["delete", "zmesh.global.encryption_5g"]);
        } else if matches!(enc5.as_str(), "none" | "sae-mixed" | "psk2" | "sae") {
            let _ = run_uci_set_kv("zmesh.global.encryption_5g", enc5);
            if enc5 == "none" {
                let _ = run_uci_quiet(&["delete", "zmesh.global.passphrase_5g"]);
                let _ = run_uci_quiet(&["delete", "zmesh.global.key_5g"]);
            }
        }
    }
    if enc5_opt.as_deref() != Some("none") {
        if extract_json_bool(body, "clear_passphrase_5g") == Some(true) {
            let _ = run_uci_quiet(&["delete", "zmesh.global.passphrase_5g"]);
            let _ = run_uci_quiet(&["delete", "zmesh.global.key_5g"]);
        } else if let Some(psk5) = extract_json_string(body, "passphrase_5g") {
            if !psk5.is_empty() {
                if psk5.len() < 8 || psk5.len() > 63 || !is_valid_uci_value(&psk5) {
                    return Err("5G 独立 Mesh 同步密码长度必须为 8 至 63 字节".to_string());
                }
                let _ = run_uci_set_kv("zmesh.global.passphrase_5g", &psk5);
                let _ = run_uci_quiet(&["delete", "zmesh.global.key_5g"]);
            }
            // Blank passphrase_5g preserves existing zmesh.global.passphrase_5g (or falls back to 2.4G key)
        }
    }

    if let Some(u) = extract_json_string(body, "ubus_user") {
        if !u.is_empty() && u.len() <= 32 && is_valid_uci_value(&u) {
            let _ = run_uci_set_kv("zmesh.global.ubus_user", &u);
        }
    }
    if extract_json_bool(body, "clear_ubus_pass") == Some(true) {
        let _ = run_uci_set_kv("zmesh.global.ubus_pass", "");
    } else if let Some(p) = extract_json_string(body, "ubus_pass") {
        if !p.is_empty() && p.len() <= 64 && is_valid_uci_value(&p) {
            let _ = run_uci_set_kv("zmesh.global.ubus_pass", &p);
        }
    }

    run_uci(&["commit", "zmesh"])?;
    chmod_0600_quiet(Path::new("/etc/config/zmesh"));

    // Mirror 802.11k/v/r and RSSI settings to zte_roam when present so Roaming & Mesh stay 100% consistent
    let r11r_mode_opt = extract_json_string(body, "roam_11r_mode")
        .or_else(|| extract_json_string(body, "roam_11r"));
    if Path::new("/etc/config/zte_roam").exists()
        && (extract_json_bool(body, "roam_11k").is_some()
            || extract_json_bool(body, "roam_11v").is_some()
            || extract_json_bool(body, "roam_11r").is_some()
            || r11r_mode_opt.is_some()
            || rssi_5g_opt.is_some()
            || rssi_2g_opt.is_some())
    {
        let _ = run_uci_set_kv("zte_roam.global", "roam");
        if let Some(v) = extract_json_bool(body, "roam_11k") {
            let _ = run_uci_set_kv("zte_roam.global.ieee80211k", if v { "1" } else { "0" });
        }
        if let Some(v) = extract_json_bool(body, "roam_11v") {
            let _ = run_uci_set_kv("zte_roam.global.bss_transition", if v { "1" } else { "0" });
            let _ = run_uci_quiet(&["delete", "zte_roam.global.ieee80211v"]);
        }
        if let Some(v) = extract_json_bool(body, "roam_11r") {
            let _ = run_uci_set_kv("zte_roam.global.ieee80211r", if v { "1" } else { "0" });
        } else if let Some(ref m) = r11r_mode_opt {
            if matches!(m.as_str(), "1" | "0") {
                let _ = run_uci_set_kv("zte_roam.global.ieee80211r", m);
            }
        }
        if let Some(rssi) = rssi_5g_opt {
            let clamped = rssi.clamp(-95, -40);
            let val = clamped.to_string();
            let _ = run_uci_set_kv("zte_roam.global.roam_rssi_threshold", &val);
            let _ = run_uci_set_kv("zte_roam.global.roam_rssi_5g", &val);
        }
        if let Some(rssi2) = rssi_2g_opt {
            let clamped = rssi2.clamp(-95, -40);
            let _ = run_uci_set_kv("zte_roam.global.roam_rssi_2g", &clamped.to_string());
        }
        let _ = run_uci(&["commit", "zte_roam"]);
    }

    Ok(SavedMeshSettings {
        enabled: enabled_opt,
        arch_mode,
        role,
        role_changed,
    })
}

fn sync_zmesh_services_live(saved: &SavedMeshSettings) {
    let eff_enabled = saved.enabled.unwrap_or_else(|| {
        let uci = parse_uci_file(Path::new("/etc/config/zmesh"));
        uci.iter()
            .find(|s| s.name == "global")
            .map(|s| s.opt_bool("enabled", false))
            .unwrap_or(false)
    });

    if !eff_enabled {
        if Path::new("/etc/config/prplmesh").exists() {
            let _ = run_uci_set_kv("prplmesh.config.enabled", "0");
            let _ = run_uci_set_kv("prplmesh.config.auto_adopt_state", "disabled");
            let _ = run_uci(&["commit", "prplmesh"]);
        }
        if Path::new("/etc/init.d/prplmesh").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["disable"], 5000);
        }
        if Path::new("/etc/init.d/zmeshd").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["disable"], 5000);
        }
        if Path::new("/etc/init.d/zmesh-agent").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["disable"], 5000);
        }
        return;
    }

    if saved.arch_mode == "prplmesh" {
        if Path::new("/etc/init.d/zmeshd").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["disable"], 5000);
        }
        if Path::new("/etc/init.d/zmesh-agent").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["disable"], 5000);
        }
        if Path::new("/etc/config/prplmesh").exists() {
            let z_uci = parse_uci_file(Path::new("/etc/config/zmesh"));
            let z_sec = z_uci
                .iter()
                .find(|s| s.name == "global")
                .or_else(|| z_uci.first());
            let ssid = z_sec.and_then(|s| s.opt("ssid")).unwrap_or("");
            let psk = z_sec
                .and_then(|s| s.opt("passphrase").or_else(|| s.opt("key")))
                .unwrap_or("");
            let enc = z_sec.and_then(|s| s.opt("encryption")).unwrap_or("sae-mixed");

            let _ = run_uci_set_kv("prplmesh.config.enabled", "1");
            if saved.role == "agent" {
                let _ = run_uci_set_kv("prplmesh.config.management_mode", "Multi-AP-Agent");
                let _ = run_uci_set_kv("prplmesh.config.master", "0");
            } else {
                let _ = run_uci_set_kv(
                    "prplmesh.config.management_mode",
                    "Multi-AP-Controller-and-Agent",
                );
                let _ = run_uci_set_kv("prplmesh.config.master", "1");
                if !ssid.is_empty() && psk.len() >= 8 {
                    let _ = run_uci_set_kv("prplmesh.config.ssid", ssid);
                    let _ = run_uci_set_kv("prplmesh.config.key_passphrase", psk);
                    let _ = run_uci_set_kv("prplmesh.main_24_5", "bss_profile");
                    let _ = run_uci_set_kv("prplmesh.main_24_5.ssid", ssid);
                    let _ = run_uci_set_kv("prplmesh.main_24_5.key", psk);
                    let _ = run_uci_set_kv("prplmesh.main_24_5.encryption", enc);
                    let _ = run_uci_set_kv("prplmesh.main_24_5.backhaul", "1");
                }
            }
            let _ = run_uci(&["commit", "prplmesh"]);
            chmod_0600_quiet(Path::new("/etc/config/prplmesh"));
        }
        if Path::new("/etc/init.d/prplmesh").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["enable"], 5000);
            spawn_detached("/etc/init.d/prplmesh", &["restart"]);
        }
    } else {
        // zmesh_hybrid: stop prplmesh first so zmeshd.init mutual-exclusion guard passes
        if Path::new("/etc/config/prplmesh").exists() {
            let _ = run_uci_set_kv("prplmesh.config.enabled", "0");
            let _ = run_uci(&["commit", "prplmesh"]);
        }
        if Path::new("/etc/init.d/prplmesh").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["disable"], 5000);
        }
        if Path::new("/etc/init.d/zmeshd").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["enable"], 5000);
            // Prefer SIGHUP reload (zmeshd r7 reload_service: regenerates 0600 zmeshd.json + SIGHUP)
            // when role is unchanged and socket is live so online Mesh nodes stay connected.
            let subcmd = if !saved.role_changed && Path::new(ZMESH_SOCK_PATH).exists() {
                "reload"
            } else {
                "restart"
            };
            spawn_detached("/etc/init.d/zmeshd", &[subcmd]);
        }
        if Path::new("/etc/init.d/zmesh-agent").exists() {
            if saved.role == "agent" {
                let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["enable"], 5000);
                spawn_detached("/etc/init.d/zmesh-agent", &["restart"]);
            } else {
                let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["stop"], 5000);
            }
        }
    }
}

fn ensure_zmeshd_socket_ready_live(_body: &str) -> Result<(), String> {
    // P0 guard: NEVER kill or overwrite prplMesh when user has selected prplmesh engine!
    if current_mesh_arch_mode(None) == "prplmesh" {
        return Err(
            "PRPLMESH_PROTECTED: 当前 Mesh 引擎为 prplMesh，拒绝在操作中自动切换回 zmesh_hybrid"
                .to_string(),
        );
    }
    if zmesh_rpc_call(None, "zmesh.status", None, 1000).is_ok() {
        return Ok(());
    }
    if Path::new("/etc/init.d/zmeshd").exists() {
        // Only start zmeshd on demand when already configured in zmesh_hybrid mode.
        let _ = run_uci_set_kv("zmesh.global", "zmesh");
        let _ = run_uci_set_kv("zmesh.global.enabled", "1");
        let _ = run_uci(&["commit", "zmesh"]);
        chmod_0600_quiet(Path::new("/etc/config/zmesh"));
        let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["enable"], 5000);
        let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["restart"], 6000);
        for _ in 0..12 {
            thread::sleep(Duration::from_millis(250));
            if zmesh_rpc_call(None, "zmesh.status", None, 800).is_ok() {
                return Ok(());
            }
        }
        return Err(
            "zmeshd started but /var/run/zmesh/zmeshd.sock did not become ready within 3s"
                .to_string(),
        );
    }
    Err("zmeshd is not installed on this device".to_string())
}

/// Ensure `/etc/config/zmesh` holds a valid >= 8-byte passphrase (inheriting main router Wi-Fi key
/// when blank) before invoking `sync-local-wifi`, so blank-password sync NEVER sets open/none Wi-Fi.
fn ensure_zmesh_sync_passphrase_safe_live() -> bool {
    let z_uci = parse_uci_file(Path::new("/etc/config/zmesh"));
    let zsec = z_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| z_uci.first());
    let has_valid_psk = zsec
        .and_then(|s| s.opt("passphrase").or_else(|| s.opt("key")))
        .is_some_and(|k| k.len() >= 8);
    if has_valid_psk {
        return true;
    }
    if let Some(main_key) = read_primary_wifi_passphrase(None) {
        let _ = run_uci_set_kv("zmesh.global", "zmesh");
        if run_uci_set_kv("zmesh.global.passphrase", &main_key).is_ok()
            && run_uci(&["commit", "zmesh"]).is_ok()
        {
            chmod_0600_quiet(Path::new("/etc/config/zmesh"));
            return true;
        }
    }
    false
}

fn dispatch_zmesh_rpc_action(
    sysroot: Option<&Path>,
    action: &str,
    body: &str,
    live_host: bool,
) -> Result<String, String> {
    let active_arch = current_mesh_arch_mode(sysroot);
    if active_arch == "prplmesh" {
        match action {
            "open_pair_window" | "scan" => {
                if live_host && Path::new("/usr/sbin/prplmesh-ctl").exists() {
                    let (code, _out, err) = crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/prplmesh-ctl",
                        &["wps"],
                        8000,
                    )?;
                    if code != 0 {
                        return Err(format!("prplmesh-ctl wps failed ({code}): {}", err.trim()));
                    }
                }
                return Ok(r#"{"ok":true,"pair_mode":"wps","pair_remaining":120}"#.to_string());
            }
            _ => {
                return Err(format!(
                    "PRPLMESH_PROTECTED: 当前处于 prplMesh EasyMesh 引擎，不支持 ZMesh 动作 '{action}'（已拒绝隐式切换引擎）"
                ));
            }
        }
    }

    match action {
        "open_pair_window" | "scan" => {
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let pair_act = match extract_json_string(body, "pair_action").as_deref() {
                Some("stop") => "stop",
                _ => "start",
            };
            let mut pw = JsonWriter::with_capacity(48);
            pw.begin_obj();
            pw.kv_str("action", pair_act);
            pw.end_obj();
            zmesh_rpc_call(sysroot, "zmesh.pair", Some(&pw.into_string()), 4000)
        }
        "stop_pair" | "close_pair_window" => {
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            zmesh_rpc_call(sysroot, "zmesh.pair", Some(r#"{"action":"stop"}"#), 3000)
        }
        "sync" | "sync_all" => {
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let ssid_opt = extract_json_string(body, "ssid")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let enc_opt = extract_json_string(body, "encryption").filter(|s| !s.is_empty());
            let sc_opt = extract_json_bool(body, "smart_connect");
            let ssid5_opt = extract_json_string(body, "ssid_5g")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let enc5 = extract_json_string(body, "encryption_5g").filter(|s| !s.is_empty());
            let explicit_psk = extract_json_string(body, "passphrase").filter(|s| !s.is_empty());
            if let Some(ref psk) = explicit_psk {
                if psk.len() < 8 || psk.len() > 63 || !is_valid_uci_value(psk) {
                    return Err("Mesh 同步密码长度必须为 8 至 63 字节".to_string());
                }
            }
            let explicit_psk5 = if enc5.as_deref() == Some("none") {
                None
            } else {
                extract_json_string(body, "passphrase_5g").filter(|s| !s.is_empty())
            };
            if let Some(ref psk5) = explicit_psk5 {
                if psk5.len() < 8 || psk5.len() > 63 || !is_valid_uci_value(psk5) {
                    return Err("5G 独立 Mesh 同步密码长度必须为 8 至 63 字节".to_string());
                }
            }
            if live_host
                && (ssid_opt.is_some()
                    || enc_opt.is_some()
                    || explicit_psk.is_some()
                    || sc_opt.is_some()
                    || ssid5_opt.is_some()
                    || enc5.is_some()
                    || explicit_psk5.is_some())
            {
                let _ = run_uci_set_kv("zmesh.global", "zmesh");
                if let Some(ref ssid) = ssid_opt {
                    if ssid.len() <= 32 && is_valid_uci_value(ssid) {
                        let _ = run_uci_set_kv("zmesh.global.ssid", ssid);
                    }
                }
                if let Some(ref enc) = enc_opt {
                    if matches!(enc.as_str(), "sae-mixed" | "psk2" | "sae") {
                        let _ = run_uci_set_kv("zmesh.global.encryption", enc);
                    }
                }
                if let Some(ref psk) = explicit_psk {
                    let _ = run_uci_set_kv("zmesh.global.passphrase", psk);
                }
                if let Some(sc) = sc_opt {
                    let _ = run_uci_set_kv("zmesh.global.smart_connect", if sc { "1" } else { "0" });
                }
                if let Some(ref ssid5) = ssid5_opt {
                    if ssid5.len() <= 32 && is_valid_uci_value(ssid5) {
                        let _ = run_uci_set_kv("zmesh.global.ssid_5g", ssid5);
                    }
                }
                if let Some(ref e5) = enc5 {
                    if matches!(e5.as_str(), "none" | "sae-mixed" | "psk2" | "sae") {
                        let _ = run_uci_set_kv("zmesh.global.encryption_5g", e5);
                        if e5 == "none" {
                            let _ = run_uci_quiet(&["delete", "zmesh.global.passphrase_5g"]);
                            let _ = run_uci_quiet(&["delete", "zmesh.global.key_5g"]);
                        }
                    }
                }
                if let Some(ref psk5) = explicit_psk5 {
                    let _ = run_uci_set_kv("zmesh.global.passphrase_5g", psk5);
                    let _ = run_uci_quiet(&["delete", "zmesh.global.key_5g"]);
                }
                let _ = run_uci(&["commit", "zmesh"]);
                chmod_0600_quiet(Path::new("/etc/config/zmesh"));
            }
            let mut pw = JsonWriter::with_capacity(192);
            pw.begin_obj();
            if let Some(ref ssid) = ssid_opt {
                pw.kv_str("ssid", ssid);
            }
            // IMPORTANT: Only send passphrase when explicitly non-empty so zmeshd preserves
            // its 0600 zmeshd.json passphrase (or main router inherited key) when caller omits it.
            if let Some(ref psk) = explicit_psk {
                pw.kv_str("passphrase", psk);
            }
            if let Some(ref enc) = enc_opt {
                pw.kv_str("encryption", enc);
            }
            if let Some(sc) = sc_opt {
                pw.kv_bool("smart_connect", sc);
            }
            if let Some(ref ssid5) = ssid5_opt {
                pw.kv_str("ssid_5g", ssid5);
            }
            if let Some(ref e5) = enc5 {
                pw.kv_str("encryption_5g", e5);
                if e5 == "none" {
                    // Explicit open 5G band: clear 5G passphrase so 2.4G key is never inherited/leaked
                    pw.kv_str("passphrase_5g", "");
                }
            }
            if let Some(ref psk5) = explicit_psk5 {
                pw.kv_str("passphrase_5g", psk5);
            }
            pw.end_obj();
            let res = zmesh_rpc_call(sysroot, "zmesh.sync", Some(&pw.into_string()), 6000)?;
            if live_host
                && extract_json_bool(body, "sync_local") != Some(false)
                && Path::new("/usr/libexec/zmesh/sync-local-wifi").exists()
            {
                // P0 guard: NEVER invoke sync-local-wifi unless zmesh has a valid >=8-char passphrase
                // (inheriting current main router key if blank), preventing downgrade to open Wi-Fi!
                if ensure_zmesh_sync_passphrase_safe_live() {
                    spawn_detached("/usr/libexec/zmesh/sync-local-wifi", &[]);
                }
            }
            Ok(res)
        }
        "adopt_all_discovered" | "adopt_all" => {
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let raw_nodes = fetch_zmesh_nodes_json(sysroot)
                .ok_or_else(|| "无法读取待纳管节点列表 (zmesh.nodes.list)".to_string())?;
            let rooms = load_mesh_rooms(sysroot);
            let partitioned = normalize_and_partition_nodes(&raw_nodes, &rooms, None);
            let username = extract_json_string(body, "username")
                .or_else(|| extract_json_string(body, "user"))
                .unwrap_or_default();
            let password = extract_json_string(body, "password")
                .or_else(|| extract_json_string(body, "pass"))
                .unwrap_or_default();
            let proto_override = extract_json_string(body, "proto")
                .or_else(|| extract_json_string(body, "proto_id"))
                .unwrap_or_default();
            if !is_valid_proto_id(&proto_override) {
                return Err(format!("unsupported mesh protocol: {proto_override}"));
            }

            let mut attempted = 0u64;
            let mut adopted = 0u64;
            let mut failed = 0u64;
            let mut res_items: Vec<String> = Vec::new();

            for target in &partitioned.discovered_targets {
                if target.al_mac.is_empty() && target.ip.is_empty() {
                    continue;
                }
                attempted += 1;
                let eff_proto = if !proto_override.is_empty() {
                    proto_override.as_str()
                } else if is_valid_proto_id(&target.proto_id) {
                    target.proto_id.as_str()
                } else {
                    ""
                };
                let mut pw = JsonWriter::with_capacity(256);
                pw.begin_obj();
                pw.kv_str("host", &target.ip);
                pw.kv_str("profile", "");
                pw.kv_str("proto", eff_proto);
                pw.kv_str("username", &username);
                pw.kv_str("password", &password);
                pw.kv_str("al_mac", &target.al_mac);
                pw.kv_u64("port", 0);
                pw.end_obj();

                let mut item = JsonWriter::with_capacity(192);
                item.begin_obj();
                item.kv_str("al_mac", &target.al_mac);
                item.kv_str("ip", &target.ip);
                item.kv_str("proto", eff_proto);
                match zmesh_rpc_call(sysroot, "zmesh.nodes.adopt", Some(&pw.into_string()), 8000) {
                    Ok(rpc_res) => {
                        let ok = extract_json_bool(&rpc_res, "ok").unwrap_or(true);
                        if ok {
                            adopted += 1;
                            item.kv_bool("ok", true);
                            item.kv_str("error", "");
                        } else {
                            failed += 1;
                            let err_msg = extract_json_string(&rpc_res, "error")
                                .unwrap_or_else(|| "node adopt rejected".to_string());
                            item.kv_bool("ok", false);
                            item.kv_str("error", &err_msg);
                        }
                    }
                    Err(e) => {
                        failed += 1;
                        item.kv_bool("ok", false);
                        item.kv_str("error", &e);
                    }
                }
                item.end_obj();
                res_items.push(item.into_string());
            }

            let mut out = JsonWriter::with_capacity(256 + res_items.len() * 128);
            out.begin_obj();
            out.kv_bool("ok", failed == 0);
            out.kv_u64("attempted", attempted);
            out.kv_u64("adopted", adopted);
            out.kv_u64("failed", failed);
            out.key_arr("results");
            for it in &res_items {
                out.val_raw(it);
            }
            out.end_arr();
            out.end_obj();
            Ok(out.into_string())
        }
        "adopt" | "onboard" => {
            let host = extract_json_string(body, "host")
                .or_else(|| extract_json_string(body, "ip"))
                .unwrap_or_default();
            let proto = extract_json_string(body, "proto")
                .or_else(|| extract_json_string(body, "proto_id"))
                .unwrap_or_default();
            let al_mac = extract_json_string(body, "al_mac")
                .or_else(|| extract_json_string(body, "mac"))
                .unwrap_or_default();
            let username = extract_json_string(body, "username")
                .or_else(|| extract_json_string(body, "user"))
                .unwrap_or_default();
            let password = extract_json_string(body, "password")
                .or_else(|| extract_json_string(body, "pass"))
                .unwrap_or_default();
            let profile = extract_json_string(body, "profile").unwrap_or_default();
            let port = extract_json_u64_flex(body, "port").unwrap_or(0);

            if !host.is_empty() && !is_valid_host(&host) {
                return Err("invalid host address for adopt".to_string());
            }
            if host.is_empty() && al_mac.is_empty() {
                return Err("adopt requires host/ip or al_mac".to_string());
            }
            if !al_mac.is_empty() && !is_valid_mac_colon(&al_mac) {
                return Err(format!("invalid al_mac format: {al_mac}"));
            }
            if !is_valid_proto_id(&proto) {
                return Err(format!("unsupported mesh protocol: {proto}"));
            }
            if port > 65535 {
                return Err("invalid port (must be 1..=65535)".to_string());
            }
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let mut pw = JsonWriter::with_capacity(256);
            pw.begin_obj();
            pw.kv_str("host", &host);
            pw.kv_str("profile", &profile);
            pw.kv_str("proto", &proto);
            pw.kv_str("username", &username);
            pw.kv_str("password", &password);
            pw.kv_str("al_mac", &al_mac);
            pw.kv_u64("port", port);
            pw.end_obj();
            zmesh_rpc_call(sysroot, "zmesh.nodes.adopt", Some(&pw.into_string()), 8000)
        }
        "unpair" | "forget" | "unbind" => {
            let al_mac = extract_json_string(body, "al_mac")
                .or_else(|| extract_json_string(body, "mac"))
                .unwrap_or_default();
            if !is_valid_mac_colon(&al_mac) {
                return Err("unpair/unbind requires valid al_mac (xx:xx:xx:xx:xx:xx)".to_string());
            }
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let mut pw = JsonWriter::with_capacity(96);
            pw.begin_obj();
            pw.kv_str("al_mac", &al_mac);
            pw.kv_str("action", "unbind");
            pw.end_obj();
            zmesh_rpc_call(sysroot, "zmesh.node.action", Some(&pw.into_string()), 5000)
        }
        "node_action" => {
            let al_mac = extract_json_string(body, "al_mac")
                .or_else(|| extract_json_string(body, "mac"))
                .unwrap_or_default();
            let sub_act = extract_json_string(body, "node_action").unwrap_or_default();
            if !is_valid_mac_colon(&al_mac) {
                return Err("node_action requires valid al_mac".to_string());
            }
            if !is_valid_node_action(&sub_act) {
                return Err(format!("unsupported node_action: {sub_act}"));
            }
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let mut pw = JsonWriter::with_capacity(128);
            pw.begin_obj();
            pw.kv_str("al_mac", &al_mac);
            pw.kv_str("action", &sub_act);
            pw.end_obj();
            zmesh_rpc_call(sysroot, "zmesh.node.action", Some(&pw.into_string()), 5000)
        }
        _ => Err(format!("unsupported mesh action: {action}")),
    }
}

/// `POST /api/wireless/mesh`: Save ZMesh/prplMesh settings or invoke live Unix-socket JSON-RPC actions.
pub fn handle_wireless_mesh_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());

    if !matches!(
        action.as_str(),
        "save"
            | "open_pair_window"
            | "scan"
            | "stop_pair"
            | "close_pair_window"
            | "sync"
            | "sync_all"
            | "adopt"
            | "onboard"
            | "adopt_all_discovered"
            | "adopt_all"
            | "set_node_room"
            | "unpair"
            | "forget"
            | "unbind"
            | "node_action"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported mesh action",
            request_id,
        );
    }

    if action == "set_node_room" {
        let al_mac = extract_json_string(body, "al_mac")
            .or_else(|| extract_json_string(body, "mac"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if !is_valid_mac_colon(&al_mac) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "set_node_room requires valid al_mac/mac (xx:xx:xx:xx:xx:xx)",
                request_id,
            );
        }
        let room_raw = extract_json_string(body, "room")
            .or_else(|| extract_json_string(body, "zone"))
            .or_else(|| extract_json_string(body, "label"))
            .unwrap_or_default();
        let room = room_raw.trim();
        if room.chars().count() > 64 || room.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "room label must be <= 64 chars with no control characters",
                request_id,
            );
        }
        let _guard = MESH_ROOMS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut rooms = load_mesh_rooms(sysroot);
        if room.is_empty() {
            rooms.remove(&al_mac);
        } else {
            rooms.insert(al_mac.clone(), room.to_string());
        }
        if let Err(e) = save_mesh_rooms(sysroot, &rooms) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("mesh node {al_mac} room label saved"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("domain", "mesh");
        w.kv_str("action", "set_node_room");
        w.kv_str("al_mac", &al_mac);
        w.kv_str("mac", &al_mac);
        w.kv_str("room", room);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", true);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // Validate parameters upfront (works in both offline test sysroot and live OpenWrt host)
    if let Some(am) = extract_json_string(body, "arch_mode") {
        if !matches!(am.as_str(), "zmesh_hybrid" | "prplmesh") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "arch_mode must be zmesh_hybrid or prplmesh",
                request_id,
            );
        }
    }
    if let Some(role) = extract_json_string(body, "role") {
        if !matches!(role.as_str(), "auto" | "controller" | "agent") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "role must be controller, agent, or auto",
                request_id,
            );
        }
    }
    if let Some(bh) = extract_json_string(body, "backhaul_mode")
        .or_else(|| extract_json_string(body, "backhaul"))
    {
        if !matches!(bh.as_str(), "auto" | "wired" | "ethernet" | "wireless") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "backhaul_mode must be auto, wired, or wireless",
                request_id,
            );
        }
    }
    if matches!(action.as_str(), "save" | "sync" | "sync_all") {
        if let Some(ssid) = extract_json_string(body, "ssid") {
            let trimmed = ssid.trim();
            if !trimmed.is_empty() && (trimmed.len() > 32 || !is_valid_uci_value(trimmed)) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "ssid must be <= 32 bytes with no control characters",
                    request_id,
                );
            }
        }
        if let Some(enc) = extract_json_string(body, "encryption") {
            if !enc.is_empty() && !matches!(enc.as_str(), "sae-mixed" | "psk2" | "sae") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "encryption must be sae-mixed, psk2, or sae",
                    request_id,
                );
            }
        }
        if let Some(psk) = extract_json_string(body, "passphrase") {
            if !psk.is_empty() && (psk.len() < 8 || psk.len() > 63 || !is_valid_uci_value(&psk)) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "Mesh 同步密码长度必须为 8 至 63 字节",
                    request_id,
                );
            }
        }
        if let Some(ssid5) = extract_json_string(body, "ssid_5g") {
            let trimmed = ssid5.trim();
            if !trimmed.is_empty() && (trimmed.len() > 32 || !is_valid_uci_value(trimmed)) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "ssid_5g must be <= 32 bytes with no control characters",
                    request_id,
                );
            }
        }
        let enc5_val = extract_json_string(body, "encryption_5g");
        if let Some(ref enc5) = enc5_val {
            if !enc5.is_empty() && !matches!(enc5.as_str(), "none" | "sae-mixed" | "psk2" | "sae") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "encryption_5g must be none, sae-mixed, psk2, or sae",
                    request_id,
                );
            }
        }
        if enc5_val.as_deref() != Some("none") {
            if let Some(psk5) = extract_json_string(body, "passphrase_5g") {
                if !psk5.is_empty()
                    && (psk5.len() < 8 || psk5.len() > 63 || !is_valid_uci_value(&psk5))
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "5G 独立 Mesh 同步密码长度必须为 8 至 63 字节",
                        request_id,
                    );
                }
            }
        }
    }
    if matches!(action.as_str(), "adopt" | "onboard") {
        let host = extract_json_string(body, "host")
            .or_else(|| extract_json_string(body, "ip"))
            .unwrap_or_default();
        let al_mac = extract_json_string(body, "al_mac")
            .or_else(|| extract_json_string(body, "mac"))
            .unwrap_or_default();
        let proto = extract_json_string(body, "proto")
            .or_else(|| extract_json_string(body, "proto_id"))
            .unwrap_or_default();
        if host.is_empty() && al_mac.is_empty() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "adopt requires host/ip or al_mac",
                request_id,
            );
        }
        if !host.is_empty() && !is_valid_host(&host) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid host address",
                request_id,
            );
        }
        if !al_mac.is_empty() && !is_valid_mac_colon(&al_mac) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid al_mac format",
                request_id,
            );
        }
        if !is_valid_proto_id(&proto) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "unsupported mesh protocol",
                request_id,
            );
        }
    }
    if matches!(action.as_str(), "unpair" | "forget" | "unbind" | "node_action") {
        let al_mac = extract_json_string(body, "al_mac")
            .or_else(|| extract_json_string(body, "mac"))
            .unwrap_or_default();
        if !is_valid_mac_colon(&al_mac) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "valid al_mac (xx:xx:xx:xx:xx:xx) is required",
                request_id,
            );
        }
        if action == "node_action" {
            let sub = extract_json_string(body, "node_action").unwrap_or_default();
            if !is_valid_node_action(&sub) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "unsupported node_action",
                    request_id,
                );
            }
        }
    }

    // Record non-secret staging state in tx_state_dir (NEVER persist passphrase/password/ubus_pass)
    let path = tx_state_dir.join("wireless_mesh.tsv");
    let mut map = load_tsv_map(&path);
    for key in [
        "arch_mode",
        "role",
        "backhaul",
        "backhaul_mode",
        "ssid",
        "encryption",
        "ssid_5g",
        "encryption_5g",
        "roam_11r_mode",
        "ubus_user",
        "roam_rssi_threshold",
        "roam_rssi_5g",
        "roam_rssi_2g",
        "action",
    ] {
        if let Some(v) = extract_json_str_flex(body, key) {
            if is_valid_uci_value(&v) {
                map.insert(key.to_string(), v);
            }
        }
    }
    if let Some(rssi5) = extract_json_i64_flex(body, "roam_rssi_5g")
        .or_else(|| extract_json_i64_flex(body, "roam_rssi_threshold"))
    {
        let clamped = rssi5.clamp(-95, -40).to_string();
        map.insert("roam_rssi_5g".to_string(), clamped.clone());
        map.insert("roam_rssi_threshold".to_string(), clamped);
    }
    if let Some(rssi2) = extract_json_i64_flex(body, "roam_rssi_2g") {
        map.insert("roam_rssi_2g".to_string(), rssi2.clamp(-95, -40).to_string());
    }
    for key in [
        "enabled",
        "blind_plug_wan",
        "oem_direct_pair",
        "wps_gate_1905",
        "fttr_auto_enroll",
        "fttr_cascade",
        "smart_connect",
        "roam_11k",
        "roam_11v",
        "roam_11r",
    ] {
        if let Some(v) = extract_json_bool(body, key) {
            map.insert(
                key.to_string(),
                if v { "true" } else { "false" }.to_string(),
            );
        }
    }
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let live_host = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
    let has_test_sock = sysroot
        .map(|r| r.join(ZMESH_SOCK_PATH.trim_start_matches('/')).exists())
        .unwrap_or(false);

    let mut applied_live = false;
    let mut rpc_result: Option<String> = None;

    if action == "save" {
        if live_host {
            match apply_zmesh_uci_settings_live(body) {
                Ok(saved) => {
                    sync_zmesh_services_live(&saved);
                    applied_live = true;
                    crate::live_hw::invalidate_live_caches_for_pkg("zmesh");
                }
                Err(e) => return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id),
            }
        }
    } else if current_mesh_arch_mode(sysroot) == "prplmesh"
        && !matches!(action.as_str(), "open_pair_window" | "scan")
    {
        return HttpResponse::error_json(
            409,
            "ENGINE_ACTION_UNSUPPORTED",
            &format!(
                "当前处于 prplMesh EasyMesh 引擎，不支持 ZMesh 动作 '{action}'（已拒绝隐式切换或停止 prplMesh）"
            ),
            request_id,
        );
    } else if live_host || has_test_sock {
        match dispatch_zmesh_rpc_action(sysroot, &action, body, live_host) {
            Ok(res_json) => {
                applied_live = true;
                rpc_result = Some(res_json);
                crate::live_hw::invalidate_live_caches_for_pkg("zmesh");
            }
            Err(e) => {
                if let Some(msg) = e.strip_prefix("PRPLMESH_PROTECTED:") {
                    return HttpResponse::error_json(
                        409,
                        "ENGINE_ACTION_UNSUPPORTED",
                        msg.trim(),
                        request_id,
                    );
                }
                return HttpResponse::error_json(500, "ZMESH_RPC_ERROR", &e, request_id);
            }
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        if applied_live {
            format!("zmesh ({action}) executed cleanly")
        } else {
            format!("zmesh ({action}) staged (offline sysroot)")
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("domain", "mesh");
    w.kv_str("action", &action);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    if let Some(ref res) = rpc_result {
        w.kv_raw("rpc_result", res);
        if let Some(pm) = extract_json_string(res, "pair_mode") {
            w.kv_str("pair_mode", &pm);
        }
        if let Some(pr) = extract_json_u64(res, "pair_remaining") {
            w.kv_u64("pair_remaining", pr);
        }
        if let Some(tx_id) = extract_json_u64(res, "tx_id") {
            w.kv_u64("tx_id", tx_id);
        }
        if let Some(disp) = extract_json_u64(res, "dispatched") {
            w.kv_u64("dispatched", disp);
        }
        if let Some(mac) = extract_json_string(res, "al_mac") {
            w.kv_str("al_mac", &mac);
        }
        if let Some(att) = extract_json_u64(res, "attempted") {
            w.kv_u64("attempted", att);
        }
        if let Some(ad) = extract_json_u64(res, "adopted") {
            w.kv_u64("adopted", ad);
        }
        if let Some(fl) = extract_json_u64(res, "failed") {
            w.kv_u64("failed", fl);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!(
            "/tmp/ferro40_zmesh_{tag}_{}_{}",
            std::process::id(),
            zte_sys::libc_ffi::monotonic_ns()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/wireless/mesh".to_string(),
            path: "/api/wireless/mesh".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn zmesh_unix_rpc_roundtrip_node_partition_secret_redaction_and_actions() {
        let dir = tmp_dir("rpc");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("etc/init.d")).unwrap();
        fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\
             \toption enabled '1'\n\
             \toption role 'controller'\n\
             \toption arch_mode 'zmesh_hybrid'\n\
             \toption backhaul_mode 'wired'\n\
             \toption blind_plug_wan '1'\n\
             \toption oem_direct_pair '1'\n\
             \toption wps_gate_1905 '1'\n\
             \toption ssid 'FerroHome'\n\
             \toption passphrase 'UltraSecretWifiKey99!'\n\
             \toption encryption 'sae-mixed'\n\
             \toption roam_11k '1'\n\
             \toption roam_11v '1'\n\
             \toption roam_11r '0'\n\
             \toption roam_rssi_threshold '-74'\n\
             \toption ubus_user 'admin'\n\
             \toption ubus_pass 'SuperSecretUbusPass!'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/prplmesh"),
            "config prplmesh 'config'\n\toption enabled '0'\n",
        )
        .unwrap();
        fs::write(sys.join("etc/init.d/zmeshd"), "#!/bin/sh\n").unwrap();
        fs::write(sys.join("etc/init.d/prplmesh"), "#!/bin/sh\n").unwrap();

        let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);

        let srv = thread::spawn(move || {
            // Serve 7 requests: status, nodes.list, modules.list, pair, sync, adopt, unbind
            for _ in 0..7 {
                let Ok((mut conn, _)) = listener.accept() else {
                    break;
                };
                let mut rdr = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                let _ = rdr.read_line(&mut line);
                cap_clone.lock().unwrap().push(line.clone());

                let resp = if line.contains("zmesh.status") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"version":"1.1.0","role":"controller","al_mac":"aa:bb:cc:dd:ee:01","l2_active":true,"udp_active":false,"uptime_ms":42000,"nodes_total":2,"nodes_online":1,"pair_mode":"idle","pair_remaining":0,"ssid":"FerroHome","wsc_handshakes":3,"roam_events":1}}"#
                } else if line.contains("zmesh.nodes.list") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"count":2,"nodes":[{"node_id":"fttr-1","al_mac":"11:22:33:44:55:66","name":"客厅光猫","vendor":"ZTE","model":"G1612-C","proto_id":"zte_oem","ip":"192.168.10.20","role":"agent","backhaul_type":"ethernet","hops":1,"link_rssi_dbm":0,"link_tx_mbps":1000,"link_rx_mbps":1000,"encrypted_ready":true,"need_re_pair":false,"tx_status":"","ssh_managed":false,"online":true,"ports":[{"slot":1,"up":true,"speed_mbps":1000}],"radios":[{"band":"5g","channel":36}],"clients":[{"mac":"de:ad:be:ef:00:01"}]},{"node_id":"qwrt-new","al_mac":"aa:11:22:33:44:55","name":"QWRT-AP","vendor":"OpenWrt","model":"AX6000","proto_id":"owrt_ubus","ip":"192.168.10.88","role":"agent","backhaul_type":"ethernet","hops":1,"link_rssi_dbm":0,"link_tx_mbps":2500,"link_rx_mbps":2500,"encrypted_ready":false,"need_re_pair":false,"tx_status":"","ssh_managed":false,"online":true,"ports":[],"radios":[],"clients":[]}]}}"#
                } else if line.contains("zmesh.modules.list") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"abi_version":1,"modules":[{"id":"zte_oem","name":"ZTE OEM FTTR","vendor":"ZTE","enabled":true,"rx_matched":12,"tx_lowered":4},{"id":"owrt_ubus","name":"OpenWrt ubus","vendor":"OpenWrt","enabled":true,"rx_matched":5,"tx_lowered":1}]}}"#
                } else if line.contains("zmesh.pair") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"pair_mode":"wps","pair_remaining":120}}"#
                } else if line.contains("zmesh.sync") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"tx_id":7,"dispatched":1}}"#
                } else if line.contains("zmesh.nodes.adopt") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"status":"adopting","al_mac":"aa:11:22:33:44:55","host":"192.168.10.88","proto_id":"owrt_ubus"}}"#
                } else if line.contains("zmesh.node.action") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"al_mac":"11:22:33:44:55:66","action":"unbind","error":""}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#
                };
                let _ = writeln!(conn, "{resp}");
                let _ = conn.flush();
            }
        });

        let board = BoardCapabilities::g100s_17n3();
        let get_resp = handle_wireless_mesh_get(Some(&sys), &board);
        assert_eq!(get_resp.status, 200);
        let body = String::from_utf8_lossy(&get_resp.body);
        assert!(body.contains(r#""enabled":true"#), "{body}");
        assert!(body.contains(r#""running":true"#), "{body}");
        assert!(body.contains(r#""arch_mode":"zmesh_hybrid""#), "{body}");
        assert!(body.contains(r#""backhaul_mode":"wired""#), "{body}");
        assert!(body.contains(r#""ubus_user":"admin""#), "{body}");
        assert!(body.contains(r#""has_passphrase":true"#), "{body}");
        assert!(body.contains(r#""has_ubus_pass":true"#), "{body}");
        assert!(!body.contains("UltraSecretWifiKey99!"), "Wi-Fi passphrase leaked!");
        assert!(!body.contains("SuperSecretUbusPass!"), "ubus_pass leaked!");
        assert!(body.contains(r#""nodes_total":1"#), "{body}");
        assert!(body.contains(r#""nodes_online":1"#), "{body}");
        assert!(body.contains(r#""discovered_count":1"#), "{body}");
        assert!(body.contains(r#""model":"G1612-C""#), "{body}");
        assert!(body.contains(r#""protocol_label":"ZTE FTTR""#), "{body}");
        assert!(body.contains(r#""model":"AX6000""#), "{body}");
        assert!(body.contains(r#""protocol_label":"QWRT / OpenWrt""#), "{body}");

        // Action 1: open_pair_window
        let r_pair = handle_wireless_mesh_post(
            &make_req(r#"{"action":"open_pair_window"}"#),
            Some(&sys),
            &tx,
            &board,
            "zm-pair",
        );
        assert_eq!(r_pair.status, 200, "{}", String::from_utf8_lossy(&r_pair.body));
        assert!(String::from_utf8_lossy(&r_pair.body).contains(r#""pair_remaining":120"#));

        // Action 2: sync_all (must NOT send empty passphrase so zmeshd preserves its loaded secret)
        let r_sync = handle_wireless_mesh_post(
            &make_req(r#"{"action":"sync_all","ssid":"FerroHome"}"#),
            Some(&sys),
            &tx,
            &board,
            "zm-sync",
        );
        assert_eq!(r_sync.status, 200, "{}", String::from_utf8_lossy(&r_sync.body));
        assert!(String::from_utf8_lossy(&r_sync.body).contains(r#""dispatched":1"#));

        // Action 3: adopt over Unix socket (secret never persisted to wireless_mesh.tsv)
        let r_adopt = handle_wireless_mesh_post(
            &make_req(
                r#"{"action":"adopt","host":"192.168.10.88","proto":"owrt_ubus","username":"root","password":"NodeAdoptSecret!","al_mac":"aa:11:22:33:44:55"}"#,
            ),
            Some(&sys),
            &tx,
            &board,
            "zm-adopt",
        );
        assert_eq!(r_adopt.status, 200, "{}", String::from_utf8_lossy(&r_adopt.body));
        assert!(String::from_utf8_lossy(&r_adopt.body).contains(r#""al_mac":"aa:11:22:33:44:55""#));

        // Action 4: unpair -> zmesh.node.action unbind
        let r_unbind = handle_wireless_mesh_post(
            &make_req(r#"{"action":"unpair","al_mac":"11:22:33:44:55:66"}"#),
            Some(&sys),
            &tx,
            &board,
            "zm-unbind",
        );
        assert_eq!(r_unbind.status, 200, "{}", String::from_utf8_lossy(&r_unbind.body));

        // Validation guards
        assert_eq!(
            handle_wireless_mesh_post(
                &make_req(r#"{"action":"adopt","host":"bad host;rm"}"#),
                Some(&sys),
                &tx,
                &board,
                "zm-bad1"
            )
            .status,
            400
        );
        assert_eq!(
            handle_wireless_mesh_post(
                &make_req(r#"{"action":"unpair","al_mac":"not-a-mac"}"#),
                Some(&sys),
                &tx,
                &board,
                "zm-bad2"
            )
            .status,
            400
        );

        // Verify staging TSV never captured plaintext secrets
        let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap_or_default();
        assert!(!tsv.contains("NodeAdoptSecret!"), "adopt password leaked to TSV!");
        assert!(!tsv.contains("UltraSecretWifiKey99!"), "passphrase leaked to TSV!");

        srv.join().unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 7);
        assert!(
            !reqs[4].contains("passphrase"),
            "sync_all must omit passphrase when caller didn't pass one: {}",
            reqs[4]
        );
        assert!(reqs[5].contains(r#""method":"zmesh.nodes.adopt""#));
        assert!(reqs[6].contains(r#""action":"unbind""#));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_prplmesh_protection_node_rooms_and_adopt_all_discovered() {
        let dir = tmp_dir("v420_mesh");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        // 1. prplMesh engine protection: NEVER switch arch_mode or run zmesh-only RPCs
        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'prplmesh'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-iface 'default_radio1'\n\toption mode 'ap'\n\toption ssid 'MainRouter'\n\toption key 'MainWifiSecret88'\n",
        )
        .unwrap();
        assert_eq!(
            read_primary_wifi_passphrase(Some(&sys)).as_deref(),
            Some("MainWifiSecret88")
        );

        let board = BoardCapabilities::g100p_17n6();
        for forbidden in [
            r#"{"action":"sync_all"}"#,
            r#"{"action":"adopt","host":"192.168.10.2"}"#,
            r#"{"action":"adopt_all_discovered"}"#,
            r#"{"action":"unpair","al_mac":"11:22:33:44:55:66"}"#,
        ] {
            let r = handle_wireless_mesh_post(&make_req(forbidden), Some(&sys), &tx, &board, "prpl-guard");
            assert_eq!(r.status, 409, "{forbidden} -> {}", String::from_utf8_lossy(&r.body));
            assert!(String::from_utf8_lossy(&r.body).contains("ENGINE_ACTION_UNSUPPORTED"));
        }
        // set_node_room still works cleanly under prplMesh
        let r_room = handle_wireless_mesh_post(
            &make_req(r#"{"action":"set_node_room","al_mac":"11:22:33:44:55:66","room":"主卧"}"#),
            Some(&sys),
            &tx,
            &board,
            "room-1",
        );
        assert_eq!(r_room.status, 200, "{}", String::from_utf8_lossy(&r_room.body));
        assert!(String::from_utf8_lossy(&r_room.body).contains(r#""room":"主卧""#));

        // 2. Switch fixture to zmesh_hybrid + mock Unix socket to test room merge & adopt_all_discovered
        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n\toption ssid 'FerroHome'\n",
        )
        .unwrap();
        let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let cap_srv = Arc::clone(&captured);
        let srv = std::thread::spawn(move || {
            let mut count = 0usize;
            while count < 6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                cap_srv.lock().unwrap().push(line.clone());
                let reply = if line.contains("zmesh.status") {
                    r#"{"id":1,"ok":true,"result":{"arch_mode":"zmesh_hybrid","role":"controller","nodes_total":1,"nodes_online":1}}"#
                } else if line.contains("zmesh.nodes.list") {
                    r#"{"jsonrpc":"2.0","id":2,"result":{"count":3,"nodes":[{"node_id":"fttr-1","al_mac":"11:22:33:44:55:66","ip":"192.168.10.2","model":"G1612-C","role":"agent","online":true,"encrypted_ready":true,"ssh_managed":false,"proto_id":"zte_oem"},{"node_id":"disc-1","al_mac":"aa:bb:cc:dd:ee:01","ip":"192.168.10.31","model":"AX6000","role":"agent","online":true,"encrypted_ready":false,"ssh_managed":false,"proto_id":"owrt_ubus"},{"node_id":"disc-2","al_mac":"aa:bb:cc:dd:ee:02","ip":"192.168.10.32","model":"AX3000","role":"agent","online":true,"encrypted_ready":false,"ssh_managed":false,"proto_id":"owrt_ubus"}]}}"#
                } else if line.contains("zmesh.modules.list") {
                    r#"{"id":3,"ok":true,"result":{"modules":[]}}"#
                } else if line.contains("zmesh.nodes.adopt") {
                    r#"{"id":4,"ok":true,"result":{"adopted":true}}"#
                } else {
                    r#"{"id":9,"ok":true,"result":{}}"#
                };
                stream.write_all(reply.as_bytes()).unwrap();
                stream.write_all(b"\n").unwrap();
                stream.flush().unwrap();
                count += 1;
            }
        });

        let get_resp = handle_wireless_mesh_get(Some(&sys), &board);
        assert_eq!(get_resp.status, 200);
        let gb = String::from_utf8_lossy(&get_resp.body);
        assert!(gb.contains(r#""room":"主卧""#), "{gb}");
        assert!(gb.contains(r#""node_rooms":{"11:22:33:44:55:66":"主卧"}"#), "{gb}");

        let batch = handle_wireless_mesh_post(
            &make_req(r#"{"action":"adopt_all_discovered"}"#),
            Some(&sys),
            &tx,
            &board,
            "batch-1",
        );
        assert_eq!(batch.status, 200, "{}", String::from_utf8_lossy(&batch.body));
        let bb = String::from_utf8_lossy(&batch.body);
        assert!(bb.contains(r#""attempted":2"#), "{bb}");
        assert!(bb.contains(r#""adopted":2"#), "{bb}");
        assert!(bb.contains(r#""failed":0"#), "{bb}");

        srv.join().unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 6);
        assert!(reqs[4].contains(r#""method":"zmesh.nodes.adopt""#));
        assert!(reqs[5].contains(r#""method":"zmesh.nodes.adopt""#));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zmesh_r7_split_band_smart_connect_and_roam_11r_auto_compat() {
        let dir = tmp_dir("r7_compat");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\
             \toption enabled '1'\n\
             \toption role 'controller'\n\
             \toption arch_mode 'zmesh_hybrid'\n\
             \toption smart_connect '0'\n\
             \toption fttr_auto_enroll '1'\n\
             \toption fttr_cascade '0'\n\
             \toption roam_11r 'auto'\n\
             \toption ssid 'FerroHome-2G'\n\
             \toption passphrase 'Secret2GPassword!'\n\
             \toption ssid_5g 'FerroHome-5G'\n\
             \toption encryption_5g 'sae-mixed'\n\
             \toption passphrase_5g 'Secret5GPassword!'\n",
        )
        .unwrap();

        let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let cap_srv = Arc::clone(&captured);
        let srv = thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut conn, _)) = listener.accept() else {
                    break;
                };
                let mut rdr = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                let _ = rdr.read_line(&mut line);
                cap_srv.lock().unwrap().push(line.clone());
                let resp = if line.contains("zmesh.status") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"version":"1.1.0","role":"controller","nodes_total":0,"nodes_online":0}}"#
                } else if line.contains("zmesh.nodes.list") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"count":0,"nodes":[]}}"#
                } else if line.contains("zmesh.modules.list") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"modules":[]}}"#
                } else if line.contains("zmesh.sync") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"tx_id":9,"dispatched":1}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"result":{}}"#
                };
                let _ = writeln!(conn, "{resp}");
                let _ = conn.flush();
            }
        });

        let board = BoardCapabilities::g100s_17n3();
        let get_resp = handle_wireless_mesh_get(Some(&sys), &board);
        assert_eq!(get_resp.status, 200);
        let gb = String::from_utf8_lossy(&get_resp.body);
        assert!(gb.contains(r#""smart_connect":false"#), "{gb}");
        assert!(gb.contains(r#""roam_11r_mode":"auto""#), "{gb}");
        assert!(gb.contains(r#""ssid_5g":"FerroHome-5G""#), "{gb}");
        assert!(gb.contains(r#""has_passphrase_5g":true"#), "{gb}");
        assert!(!gb.contains("Secret5GPassword!"), "5G passphrase leaked!");

        // Open 5G split-band sync must send empty passphrase_5g and never leak 2G key or persist secrets
        let r_sync = handle_wireless_mesh_post(
            &make_req(
                r#"{"action":"sync_all","smart_connect":false,"ssid":"FerroHome-2G","ssid_5g":"FerroHome-5G-Open","encryption_5g":"none","passphrase_5g":"IgnoredBecauseOpen"}"#,
            ),
            Some(&sys),
            &tx,
            &board,
            "r7-sync",
        );
        assert_eq!(r_sync.status, 200, "{}", String::from_utf8_lossy(&r_sync.body));

        let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap_or_default();
        assert!(!tsv.contains("IgnoredBecauseOpen"), "passphrase_5g leaked to TSV!");

        srv.join().unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 4);
        assert!(reqs[3].contains(r#""smart_connect":false"#), "{}", reqs[3]);
        assert!(reqs[3].contains(r#""encryption_5g":"none""#), "{}", reqs[3]);
        assert!(reqs[3].contains(r#""passphrase_5g":"""#), "{}", reqs[3]);
        assert!(!reqs[3].contains("IgnoredBecauseOpen"), "{}", reqs[3]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue36_foreign_easymesh_controller_never_hijacks_managed_nodes_and_counts_stay_atomic() {
        let dir = tmp_dir("issue36_foreign_ctrl");
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption arch_mode 'zmesh_hybrid'\n",
        )
        .unwrap();

        // 1. Live fixture simulating G100P-17N6 real-device flap:
        //    - Local controller AL-MAC is aa:bb:cc:dd:ee:01
        //    - Foreign unmanaged EasyMesh-R1 (de:ad:be:ef:00:11) transiently claims role="controller"
        //    - Explicit managed=false peer and empty-ip/empty-mac unmanaged peer must also stay discovered
        fs::write(
            sys.join("tmp/zmesh_status.json"),
            r#"{"version":"1.1.0","role":"controller","al_mac":"aa:bb:cc:dd:ee:01","nodes_total":4,"nodes_online":4,"pair_mode":"idle","pair_remaining":0}"#,
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zmesh_nodes.json"),
            r#"{"count":4,"nodes":[
                {"node_id":"em-r1","al_mac":"de:ad:be:ef:00:11","model":"EasyMesh-R1","proto_id":"easymesh","ip":"","role":"controller","encrypted_ready":false,"ssh_managed":false,"online":true},
                {"node_id":"em-r2","al_mac":"de:ad:be:ef:00:22","model":"EasyMesh-R1","proto_id":"easymesh","ip":"192.168.10.50","role":"agent","encrypted_ready":true,"ssh_managed":false,"managed":false,"online":true},
                {"node_id":"em-r3","al_mac":"","model":"EasyMesh-R1","proto_id":"easymesh","ip":"","role":"agent","encrypted_ready":false,"ssh_managed":false,"online":true},
                {"node_id":"em-r4","al_mac":"de:ad:be:ef:00:44","model":"AX6000","proto_id":"owrt_ubus","ip":"192.168.10.54","role":"agent","encrypted_ready":false,"ssh_managed":false,"online":true}
            ]}"#,
        )
        .unwrap();

        let board = BoardCapabilities::g100p_17n6();
        let resp = handle_wireless_mesh_get(Some(&sys), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains(r#""nodes_total":0"#), "{body}");
        assert!(body.contains(r#""nodes_online":0"#), "{body}");
        assert!(body.contains(r#""discovered_count":4"#), "{body}");
        assert!(body.contains(r#""nodes":[]"#), "{body}");
        // Foreign peer must be normalized from controller -> agent so it never hijacks [主路由]
        let disc_body = find_json_array_body(&body, "discovered").expect("discovered array");
        assert!(disc_body.contains(r#""al_mac":"de:ad:be:ef:00:11""#), "{disc_body}");
        assert!(
            !disc_body.contains(r#""role":"controller""#),
            "foreign EasyMesh peer must not emit role=controller: {disc_body}"
        );

        // 2. When local controller itself appears with al_mac == local_al_mac, keep role="controller" & managed=true
        let rooms = BTreeMap::new();
        let part = normalize_and_partition_nodes(
            r#"{"nodes":[
                {"node_id":"local","al_mac":"AA:BB:CC:DD:EE:01","model":"G100P-17N6","proto_id":"easymesh","role":"controller","encrypted_ready":false,"ssh_managed":false,"online":true},
                {"node_id":"foreign","al_mac":"11:22:33:44:55:66","model":"EasyMesh-R1","proto_id":"easymesh","role":"controller","encrypted_ready":false,"ssh_managed":false,"online":true}
            ]}"#,
            &rooms,
            Some("aa:bb:cc:dd:ee:01"),
        );
        assert_eq!(part.managed_json.len(), 1);
        assert_eq!(part.online_managed, 1);
        assert_eq!(part.discovered_json.len(), 1);
        assert!(part.managed_json[0].contains(r#""role":"controller""#));
        assert!(part.discovered_json[0].contains(r#""role":"agent""#));
        assert!(part.discovered_json[0].contains(r#""managed":false"#));

        // 3. Atomic count guard: if zmesh_nodes.json is absent while zmesh_status.json reports nodes_total=4,
        //    GET /api/wireless/mesh MUST emit nodes_total=0 matching its empty nodes[] array.
        let _ = fs::remove_file(sys.join("tmp/zmesh_nodes.json"));
        let resp2 = handle_wireless_mesh_get(Some(&sys), &board);
        assert_eq!(resp2.status, 200);
        let body2 = String::from_utf8_lossy(&resp2.body);
        assert!(body2.contains(r#""nodes_total":0"#), "{body2}");
        assert!(body2.contains(r#""nodes_online":0"#), "{body2}");
        assert!(body2.contains(r#""discovered_count":0"#), "{body2}");
        assert!(body2.contains(r#""nodes":[]"#), "{body2}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue36_roam_rssi_unified_with_zte_roam_and_split_band_blank_psk_preservation() {
        let dir = tmp_dir("issue36_rssi_split");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        let board = BoardCapabilities::g100p_17n6();

        // 1. Factory zte_roam (no explicit roam_rssi_5g/2g) + legacy zmesh (-74) -> MUST unify to -72 / -78
        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\
             \toption enabled '1'\n\
             \toption arch_mode 'zmesh_hybrid'\n\
             \toption roam_rssi_threshold '-74'\n\
             \toption roam_rssi_5g '-74'\n\
             \toption roam_rssi_2g '-78'\n\
             \toption smart_connect '0'\n\
             \toption fttr_auto_enroll '1'\n\
             \toption fttr_cascade '1'\n\
             \toption ssid 'Ferro-2G'\n\
             \toption passphrase 'Main2GSecret88'\n\
             \toption ssid_5g 'Ferro-5G'\n\
             \toption encryption_5g 'sae-mixed'\n\
             \toption passphrase_5g 'Main5GSecret99'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '0'\n\toption profile 'balanced'\n",
        )
        .unwrap();

        let resp1 = handle_wireless_mesh_get(Some(&sys), &board);
        assert_eq!(resp1.status, 200);
        let b1 = String::from_utf8_lossy(&resp1.body);
        assert!(b1.contains(r#""roam_rssi_5g":-72"#), "{b1}");
        assert!(b1.contains(r#""roam_rssi_2g":-78"#), "{b1}");
        assert!(b1.contains(r#""roam_rssi_threshold":-72"#), "{b1}");
        assert!(b1.contains(r#""smart_connect":false"#), "{b1}");
        assert!(b1.contains(r#""fttr_auto_enroll":true"#), "{b1}");
        assert!(b1.contains(r#""fttr_cascade":true"#), "{b1}");
        assert!(b1.contains(r#""ssid_5g":"Ferro-5G""#), "{b1}");
        assert!(b1.contains(r#""encryption_5g":"sae-mixed""#), "{b1}");
        assert!(b1.contains(r#""has_passphrase_5g":true"#), "{b1}");
        assert!(!b1.contains("Main5GSecret99"), "5G passphrase leaked!");

        // 2. Explicit zte_roam.global values override zmesh.global seamlessly
        fs::write(
            sys.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-69'\n\toption roam_rssi_2g '-75'\n",
        )
        .unwrap();
        let resp2 = handle_wireless_mesh_get(Some(&sys), &board);
        assert_eq!(resp2.status, 200);
        let b2 = String::from_utf8_lossy(&resp2.body);
        assert!(b2.contains(r#""roam_rssi_5g":-69"#), "{b2}");
        assert!(b2.contains(r#""roam_rssi_2g":-75"#), "{b2}");
        assert!(b2.contains(r#""roam_rssi_threshold":-69"#), "{b2}");

        // 3. POST save with roam_rssi_5g/2g + split-band blank passphrase_5g preserves secret & stages unified values
        let post_ok = handle_wireless_mesh_post(
            &make_req(
                r#"{"action":"save","smart_connect":false,"ssid":"Ferro-2G","encryption":"sae-mixed","passphrase":"","ssid_5g":"Ferro-5G-Split","encryption_5g":"sae-mixed","passphrase_5g":"","fttr_auto_enroll":true,"fttr_cascade":true,"roam_rssi_5g":-70,"roam_rssi_2g":-76}"#,
            ),
            Some(&sys),
            &tx,
            &board,
            "i36-save",
        );
        assert_eq!(post_ok.status, 200, "{}", String::from_utf8_lossy(&post_ok.body));
        let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap_or_default();
        assert!(tsv.contains("smart_connect\tfalse"), "{tsv}");
        assert!(tsv.contains("ssid_5g\tFerro-5G-Split"), "{tsv}");
        assert!(tsv.contains("encryption_5g\tsae-mixed"), "{tsv}");
        assert!(tsv.contains("fttr_auto_enroll\ttrue"), "{tsv}");
        assert!(tsv.contains("fttr_cascade\ttrue"), "{tsv}");
        assert!(tsv.contains("roam_rssi_5g\t-70"), "{tsv}");
        assert!(tsv.contains("roam_rssi_threshold\t-70"), "{tsv}");
        assert!(tsv.contains("roam_rssi_2g\t-76"), "{tsv}");

        // 4. Short non-empty passphrase_5g with encrypted 5G is rejected with 400
        let post_bad = handle_wireless_mesh_post(
            &make_req(
                r#"{"action":"save","smart_connect":false,"ssid_5g":"Ferro-5G","encryption_5g":"sae-mixed","passphrase_5g":"1234"}"#,
            ),
            Some(&sys),
            &tx,
            &board,
            "i36-bad-psk5",
        );
        assert_eq!(post_bad.status, 400, "{}", String::from_utf8_lossy(&post_bad.body));

        // 5. sync_all with blank passphrase_5g and encrypted 5G MUST omit passphrase_5g in zmesh.sync RPC
        let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let cap_srv = Arc::clone(&captured);
        let srv = thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut rdr = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                let _ = rdr.read_line(&mut line);
                cap_srv.lock().unwrap().push(line);
                let _ = writeln!(
                    conn,
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true,"tx_id":11,"dispatched":1}}}}"#
                );
                let _ = conn.flush();
            }
        });
        let sync_keep = handle_wireless_mesh_post(
            &make_req(
                r#"{"action":"sync_all","smart_connect":false,"ssid":"Ferro-2G","passphrase":"","ssid_5g":"Ferro-5G","encryption_5g":"sae-mixed","passphrase_5g":""}"#,
            ),
            Some(&sys),
            &tx,
            &board,
            "i36-sync-keep",
        );
        assert_eq!(sync_keep.status, 200, "{}", String::from_utf8_lossy(&sync_keep.body));
        srv.join().unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].contains(r#""smart_connect":false"#), "{}", reqs[0]);
        assert!(reqs[0].contains(r#""ssid_5g":"Ferro-5G""#), "{}", reqs[0]);
        assert!(reqs[0].contains(r#""encryption_5g":"sae-mixed""#), "{}", reqs[0]);
        assert!(
            !reqs[0].contains("passphrase_5g"),
            "blank passphrase_5g must be omitted so zmeshd keeps stored 5G key: {}",
            reqs[0]
        );
        assert!(
            !reqs[0].contains(r#""passphrase""#),
            "blank passphrase must be omitted so zmeshd keeps stored 2.4G key: {}",
            reqs[0]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
