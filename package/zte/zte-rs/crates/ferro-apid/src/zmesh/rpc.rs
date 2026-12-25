// SPDX-License-Identifier: GPL-2.0-only
//! UDS JSON-RPC client, JSON parsing primitives, input validators, and process/fixture probes.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string};
use crate::infra::json::{
    extract_json_i64_flex, extract_json_string_array, extract_json_value_raw, find_json_object_raw,
};
pub(super) use crate::infra::json::parse_json_str_map as parse_simple_json_string_map;
pub(super) use crate::infra::sys::{chmod_0600_quiet, is_proc_running, is_valid_mac_colon};
use crate::snapshot::resolve_in_sysroot;

pub const ZMESH_SOCK_PATH: &str = "/var/run/zmesh/zmeshd.sock";
const ZMESH_RPC_MAX_BYTES: usize = 512 * 1024;

/// Extract a top-level balanced JSON object `{ ... }` value for `key` as an owned `String`.
pub(crate) fn extract_json_object_raw(json: &str, key: &str) -> Option<String> {
    find_json_object_raw(json, key).map(str::to_string)
}

/// Extract a JSON value that may be either a string or raw number/bool (helper for flexible inputs).
pub(super) fn extract_json_str_flex(json: &str, key: &str) -> Option<String> {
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

pub(super) fn is_valid_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.len() > 128 {
        return false;
    }
    h.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

pub(super) fn is_valid_proto_id(p: &str) -> bool {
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

pub(super) fn is_valid_node_action(act: &str) -> bool {
    matches!(
        act,
        "unbind"
            | "query"
            | "led"
            | "led_on"
            | "led_off"
            | "reboot"
            | "re_register"
            | "isolate"
            | "unisolate"
            | "mib_reset"
            | "mib_upload_ro"
            | "refresh_alarms"
            | "uni_admin"
            | "uni_config"
            | "onu_rate_limit"
            | "set_radio"
            | "channel_pref_query"
            | "map_policy"
            | "assoc_ctrl"
            | "locate"
            | "wireless_sync"
            | "kick"
            | "block"
            | "unblock"
            | "steer"
            | "radio_cfg"
            | "txpower"
    )
}

pub(super) fn is_valid_unicast_mac(raw: &str) -> bool {
    let norm = raw.trim().replace('-', ":").to_ascii_lowercase();
    is_valid_mac_colon(&norm) && norm != "00:00:00:00:00:00" && norm != "ff:ff:ff:ff:ff:ff"
}

pub(super) fn normalize_unicast_mac(raw: &str) -> Option<String> {
    let norm = raw.trim().replace('-', ":").to_ascii_lowercase();
    if is_valid_mac_colon(&norm) && norm != "00:00:00:00:00:00" && norm != "ff:ff:ff:ff:ff:ff" {
        Some(norm)
    } else {
        None
    }
}

pub(super) fn normalize_band_arg(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "2g" | "2.4g" | "24g" | "2.4ghz" | "2ghz" | "0" => Some("2g"),
        "5g" | "5ghz" | "5gl" | "5gh" | "1" => Some("5g"),
        "6g" | "6ghz" | "2" => Some("6g"),
        _ => None,
    }
}

/// Normalize a radio band/subband selector (`2g`, `5g`, `5gh`, `6g`) preserving `5gh` for dual-5G radios.
pub(super) fn normalize_subband_arg(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "2g" | "2.4g" | "24g" | "2.4ghz" | "2ghz" | "0" => Some("2g"),
        "5g" | "5ghz" | "5gl" | "1" => Some("5g"),
        "5gh" => Some("5gh"),
        "6g" | "6ghz" | "2" => Some("6g"),
        _ => None,
    }
}

/// Parse an HT/VHT/HE/EHT mode string into `(canonical_uppercase_htmode, width_mhz)`.
/// `"auto"` returns `Some(("auto", 0))`.
pub(super) fn parse_and_validate_htmode_for_band(
    band: &str,
    raw: &str,
) -> Option<(String, u16)> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("auto") {
        return Some(("auto".to_string(), 0));
    }
    let up = t.to_ascii_uppercase();
    let (gen, rest) = if let Some(r) = up.strip_prefix("EHT") {
        ("EHT", r)
    } else if let Some(r) = up.strip_prefix("VHT") {
        ("VHT", r)
    } else if let Some(r) = up.strip_prefix("HE") {
        ("HE", r)
    } else if let Some(r) = up.strip_prefix("HT") {
        ("HT", r)
    } else {
        return None;
    };
    let width: u16 = rest.parse().ok()?;
    let ok = match band {
        "2g" => matches!(width, 20 | 40) && gen != "VHT",
        "5g" | "5gh" => matches!(width, 20 | 40 | 80 | 160),
        "6g" => matches!(width, 20 | 40 | 80 | 160 | 320),
        _ => false,
    };
    if !ok {
        return None;
    }
    Some((format!("{gen}{width}"), width))
}

/// Validate an IEEE 802.11 channel for `band` (`0` means auto).
/// Matches `zmesh_chan_bit()` in `zmesh_ir.h`.
pub(super) fn is_valid_channel_for_band(band: &str, ch: u16) -> bool {
    if ch == 0 {
        return true;
    }
    match band {
        "2g" => (1..=14).contains(&ch),
        "5g" | "5gh" => matches!(
            ch,
            36 | 40
                | 44
                | 48
                | 52
                | 56
                | 60
                | 64
                | 100
                | 104
                | 108
                | 112
                | 116
                | 120
                | 124
                | 128
                | 132
                | 136
                | 140
                | 144
                | 149
                | 153
                | 157
                | 161
                | 165
                | 169
                | 173
                | 177
        ),
        "6g" => (1..=233).contains(&ch) && (ch - 1) % 4 == 0,
        _ => false,
    }
}

/// Reject impossible channel + width pairings (e.g. 2.4G channel 14 cannot use 40 MHz).
pub(super) fn is_valid_chan_width_combo(band: &str, ch: u16, width: u16) -> bool {
    if ch == 0 || width == 0 {
        return true;
    }
    if band == "2g" && ch == 14 && width > 20 {
        return false;
    }
    true
}

pub(super) fn normalize_power_level(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "high" => Some("high"),
        "middle" => Some("middle"),
        "low" => Some("low"),
        _ => None,
    }
}

/// True only when a satellite backhaul is verified wired or optical fiber (safe to disable Wi-Fi radios).
/// Non-wired / wireless / unknown backhauls return `false` to prevent permanent satellite disconnect.
pub(super) fn is_wired_or_fiber_backhaul(bh: &str) -> bool {
    matches!(
        bh.trim().to_ascii_lowercase().as_str(),
        "ethernet" | "wired" | "fttr" | "gpon" | "pon"
    )
}

pub(super) fn extract_opt_i64_in_range(
    body: &str,
    key: &str,
    min: i64,
    max: i64,
) -> Result<Option<i64>, String> {
    let Some(raw) = extract_json_value_raw(body, key) else {
        return Ok(None);
    };
    if raw == "null" {
        return Ok(None);
    }
    let Some(v) = extract_json_i64_flex(body, key) else {
        return Err(format!("{key} must be an integer in {min}..={max}"));
    };
    if !(min..=max).contains(&v) {
        return Err(format!("{key} must be in {min}..={max}"));
    }
    Ok(Some(v))
}

pub(super) fn extract_opt_bool_strict(body: &str, key: &str) -> Result<Option<bool>, String> {
    let Some(raw) = extract_json_value_raw(body, key) else {
        return Ok(None);
    };
    if raw == "null" {
        return Ok(None);
    }
    match raw {
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        _ => Err(format!("{key} must be a boolean")),
    }
}

/// Parse and strictly validate `acl_macs` from a JSON body (array of strings or comma/whitespace string).
/// Returns `Ok(None)` when key is absent, `Ok(Some(vec))` with deduplicated lowercase colon MACs when valid.
pub(super) fn parse_and_validate_acl_macs(body: &str) -> Result<Option<Vec<String>>, String> {
    if extract_json_value_raw(body, "acl_macs").is_none() {
        return Ok(None);
    }
    let Some(items) = extract_json_string_array(body, "acl_macs") else {
        return Err("acl_macs must be an array of MAC addresses".to_string());
    };
    if items.len() > 128 {
        return Err("acl_macs exceeds maximum 128 entries".to_string());
    }
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let Some(norm) = normalize_unicast_mac(&raw) else {
            return Err(format!("invalid MAC address in acl_macs: {raw}"));
        };
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(Some(out))
}

pub(super) fn read_fixture_json(sysroot: Option<&Path>, rel: &str) -> Option<String> {
    let root = sysroot?;
    let raw = fs::read_to_string(root.join(rel)).ok()?;
    let t = raw.trim();
    (t.starts_with('{') && t.ends_with('}')).then(|| t.to_string())
}

pub(super) fn fetch_zmesh_status_json(sysroot: Option<&Path>) -> Option<String> {
    if let Ok(res) = zmesh_rpc_call(sysroot, "zmesh.status", None, 2000) {
        return Some(res);
    }
    read_fixture_json(sysroot, "tmp/zmesh_status.json")
}

pub(super) fn fetch_zmesh_nodes_json(sysroot: Option<&Path>) -> Option<String> {
    if let Ok(res) = zmesh_rpc_call(sysroot, "zmesh.nodes.list", None, 2500) {
        return Some(res);
    }
    read_fixture_json(sysroot, "tmp/zmesh_nodes.json")
}

pub(super) fn fetch_zmesh_modules_json(sysroot: Option<&Path>) -> Option<String> {
    if let Ok(res) = zmesh_rpc_call(sysroot, "zmesh.modules.list", None, 2000) {
        return Some(res);
    }
    read_fixture_json(sysroot, "tmp/zmesh_modules.json")
}

pub(super) fn fetch_legacy_mesh_status_json(sysroot: Option<&Path>) -> Option<String> {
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

pub(super) fn with_wifi_lock_best_effort(label: &str, f: impl FnOnce()) {
    match crate::domains_net::try_lock_wifi_write(
        Path::new(crate::domains_net::WIFI7_LOCK_PATH),
        2000,
    ) {
        Ok(_wifi_lock) => f(),
        Err(e) => eprintln!("ferro-apid: skipped {label} (wifi lock busy: {e})"),
    }
}
