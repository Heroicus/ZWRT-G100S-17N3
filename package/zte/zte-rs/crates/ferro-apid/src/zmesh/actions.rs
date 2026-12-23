// SPDX-License-Identifier: GPL-2.0-only
//! ZMesh JSON-RPC action dispatch and `POST /api/wireless/mesh` HTTP handler.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::domains_net::{
    build_write_receipt, extract_json_i64_flex, extract_json_u64_flex, find_json_array_body,
    is_live_openwrt_host, is_valid_uci_value, load_tsv_map, parse_uci_file, run_uci,
    run_uci_set_kv, save_tsv_map, spawn_detached, split_json_array_objects, write_board_header,
};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::infra::json::extract_json_value_raw;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::creds::{
    cleanup_placeholder_ssid5_uci_with, decide_coherent_mesh_cred_update,
    is_placeholder_mesh_ssid, read_primary_wifi_credentials, uci_delete_optional,
    write_primary_creds_to_zmesh_uci, CoherentCredDecision, PrimaryWifiCreds,
};
use super::rpc::{
    chmod_0600_quiet, extract_json_str_flex, extract_opt_bool_strict, extract_opt_i64_in_range,
    fetch_zmesh_nodes_json, is_valid_host, is_valid_mac_colon, is_valid_node_action,
    is_valid_proto_id, is_valid_unicast_mac, normalize_band_arg, normalize_unicast_mac,
    parse_and_validate_acl_macs, zmesh_rpc_call, ZMESH_SOCK_PATH,
};
use super::service::{
    apply_zmesh_uci_settings_live, current_mesh_arch_mode, ensure_zmeshd_socket_ready_live,
    sync_from_primary_router_to_zmesh_live, sync_zmesh_services_live, wants_enable_roam_11r,
    SkipLocalSyncGuard,
};
use super::topology::{
    load_mesh_rooms, normalize_and_partition_nodes, resolve_fttr_onu_id_by_al_mac, save_mesh_rooms,
    FTTR_STATUS_MOCK_PATH, MESH_ROOMS_LOCK,
};

fn normalize_uni_speed_mode(raw: &str, duplex_hint: Option<&str>) -> Option<&'static str> {
    let lo = raw.trim().to_ascii_lowercase();
    let half = duplex_hint.is_some_and(|d| d.trim().eq_ignore_ascii_case("half"));
    match lo.as_str() {
        "auto" => Some("auto"),
        "1000f" | "1000m" | "1000m_full" => Some("1000f"),
        "100f" | "100m_full" => Some("100f"),
        "100h" | "100m_half" => Some("100h"),
        "100m" => Some(if half { "100h" } else { "100f" }),
        "10f" | "10m_full" => Some("10f"),
        "10h" | "10m_half" => Some("10h"),
        "10m" => Some(if half { "10h" } else { "10f" }),
        _ => None,
    }
}

fn fttr_cmd_for_pure_fttr_action(sub_act: &str) -> Option<&'static str> {
    match sub_act {
        "re_register" => Some("reboot_onu"),
        "isolate" => Some("isolate_onu"),
        "unisolate" => Some("unisolate_onu"),
        "mib_reset" => Some("mib_reset"),
        "mib_upload_ro" => Some("mib_upload_ro"),
        "refresh_alarms" => Some("refresh_alarms"),
        "uni_admin" => Some("uni_admin"),
        "uni_config" => Some("uni_config"),
        "onu_rate_limit" => Some("onu_rate_limit"),
        _ => None,
    }
}

fn validate_node_action_params(sub_act: &str, body: &str) -> Result<(), String> {
    match sub_act {
        "set_radio" => {
            let band_raw = extract_json_string(body, "band").unwrap_or_default();
            let Some(band) = normalize_band_arg(&band_raw) else {
                return Err("set_radio requires valid band (2g, 5g, or 6g)".to_string());
            };
            if let Some(ch) = extract_opt_i64_in_range(body, "channel", 0, 233)? {
                if ch != 0 {
                    let valid = match band {
                        "2g" => (1..=14).contains(&ch),
                        "5g" => (32..=177).contains(&ch),
                        "6g" => (1..=233).contains(&ch),
                        _ => false,
                    };
                    if !valid {
                        return Err(format!("invalid channel {ch} for band {band}"));
                    }
                }
            }
            if let Some(bw) = extract_opt_i64_in_range(body, "bw_mhz", 0, 320)? {
                let valid_bw = if band == "2g" {
                    matches!(bw, 0 | 20 | 40)
                } else {
                    matches!(bw, 0 | 20 | 40 | 80 | 160 | 320)
                };
                if !valid_bw {
                    return Err(format!("invalid bw_mhz {bw} for band {band}"));
                }
            }
            let _ = extract_opt_i64_in_range(body, "txpower", 0, 100)?;
            let _ = extract_opt_bool_strict(body, "disabled")?;
            if let Some(ht) = extract_json_string(body, "htmode") {
                if !ht.is_empty() && (ht.len() > 16 || !is_valid_uci_value(&ht)) {
                    return Err("invalid htmode".to_string());
                }
            }
            if let Some(ruid) = extract_json_string(body, "ruid") {
                if !ruid.trim().is_empty() && !is_valid_mac_colon(ruid.trim()) {
                    return Err("invalid ruid".to_string());
                }
            }
        }
        "channel_pref_query" => {
            if let Some(band_raw) = extract_json_string(body, "band") {
                if !band_raw.trim().is_empty() && normalize_band_arg(&band_raw).is_none() {
                    return Err("channel_pref_query band must be 2g, 5g, or 6g".to_string());
                }
            }
        }
        "map_policy" => {
            let _ = extract_opt_i64_in_range(body, "rssi_2g", -100, -20)?;
            let _ = extract_opt_i64_in_range(body, "rssi_5g", -100, -20)?;
            let _ = extract_opt_i64_in_range(body, "report_interval_s", 0, 255)?;
            let _ = extract_opt_i64_in_range(body, "chan_util_thresh", 0, 255)?;
            let _ = extract_opt_i64_in_range(body, "util_threshold_pct", 0, 100)?;
            let _ = extract_opt_i64_in_range(body, "hysteresis", 0, 30)?;
            let _ = extract_opt_i64_in_range(body, "steer_policy", 0, 2)?;
        }
        "assoc_ctrl" => {
            let sta = extract_json_string(body, "sta_mac").unwrap_or_default();
            if !is_valid_unicast_mac(&sta) {
                return Err("assoc_ctrl requires valid sta_mac".to_string());
            }
            if let Some(bssid) = extract_json_string(body, "bssid") {
                if !bssid.trim().is_empty() && !is_valid_unicast_mac(&bssid) {
                    return Err("assoc_ctrl invalid bssid".to_string());
                }
            }
            if extract_opt_bool_strict(body, "block")?.is_none() {
                return Err("assoc_ctrl requires boolean block".to_string());
            }
            let _ = extract_opt_i64_in_range(body, "validity_sec", 0, 65535)?;
            let _ = extract_opt_i64_in_range(body, "validity_s", 0, 65535)?;
        }
        "steer" => {
            let sta = extract_json_string(body, "sta_mac").unwrap_or_default();
            if !is_valid_unicast_mac(&sta) {
                return Err("steer requires valid sta_mac".to_string());
            }
            let dst = extract_json_string(body, "dst_bssid")
                .or_else(|| extract_json_string(body, "target_bssid"))
                .unwrap_or_default();
            if !is_valid_unicast_mac(&dst) {
                return Err("steer requires valid dst_bssid".to_string());
            }
            if let Some(src) = extract_json_string(body, "src_bssid") {
                if !src.trim().is_empty() && !is_valid_unicast_mac(&src) {
                    return Err("steer invalid src_bssid".to_string());
                }
            }
            let _ = extract_opt_bool_strict(body, "disassoc_imminent")?;
            let _ = extract_opt_i64_in_range(body, "disassoc_timer", 0, 65535)?;
            let _ = extract_opt_i64_in_range(body, "channel", 0, 233)?;
        }
        "kick" | "block" | "unblock" => {
            let sta = extract_json_string(body, "sta_mac").unwrap_or_default();
            if !is_valid_unicast_mac(&sta) {
                return Err(format!("{sub_act} requires valid sta_mac"));
            }
            for k in ["bssid", "src_bssid"] {
                if let Some(m) = extract_json_string(body, k) {
                    if !m.trim().is_empty() && !is_valid_unicast_mac(&m) {
                        return Err(format!("{sub_act} invalid {k}"));
                    }
                }
            }
        }
        "uni_admin" => {
            let _ = extract_opt_i64_in_range(body, "onu_id", 0, 255)?;
            if extract_opt_i64_in_range(body, "port", 1, 16)?.is_none() {
                return Err("uni_admin requires port in 1..=16".to_string());
            }
            let has_state = extract_opt_bool_strict(body, "enable")?.is_some()
                || extract_opt_bool_strict(body, "enabled")?.is_some()
                || extract_opt_bool_strict(body, "admin_locked")?.is_some()
                || extract_opt_bool_strict(body, "locked")?.is_some()
                || extract_opt_bool_strict(body, "lock")?.is_some();
            if !has_state {
                return Err(
                    "uni_admin requires boolean enable, enabled, admin_locked, locked, or lock"
                        .to_string(),
                );
            }
            let _ = extract_opt_i64_in_range(body, "me_inst", 0, 65535)?;
        }
        "uni_config" => {
            let _ = extract_opt_i64_in_range(body, "onu_id", 0, 255)?;
            if extract_opt_i64_in_range(body, "port", 1, 16)?.is_none() {
                return Err("uni_config requires port in 1..=16".to_string());
            }
            let mut any_cfg = false;
            let dup_opt = extract_json_string(body, "duplex");
            if let Some(ref dup) = dup_opt {
                if !dup.trim().is_empty()
                    && !matches!(dup.trim().to_ascii_lowercase().as_str(), "auto" | "full" | "half")
                {
                    return Err("uni_config duplex must be auto, full, or half".to_string());
                }
            }
            if let Some(sm) = extract_json_string(body, "speed_mode") {
                if !sm.trim().is_empty() {
                    if normalize_uni_speed_mode(&sm, dup_opt.as_deref()).is_none() {
                        return Err(format!("invalid uni_config speed_mode: {sm}"));
                    }
                    any_cfg = true;
                }
            }
            if extract_opt_i64_in_range(body, "vlan_id", 0, 4094)?.is_some() {
                any_cfg = true;
            }
            if !any_cfg {
                return Err(
                    "uni_config requires at least one of speed_mode or vlan_id".to_string(),
                );
            }
        }
        "onu_rate_limit" => {
            let _ = extract_opt_i64_in_range(body, "onu_id", 0, 255)?;
            let us = extract_opt_i64_in_range(body, "rate_us_kbps", 0, 10_000_000)?
                .or(extract_opt_i64_in_range(body, "us_kbps", 0, 10_000_000)?)
                .or(extract_opt_i64_in_range(body, "rate_limit_us_kbps", 0, 10_000_000)?);
            let ds = extract_opt_i64_in_range(body, "rate_ds_kbps", 0, 10_000_000)?
                .or(extract_opt_i64_in_range(body, "ds_kbps", 0, 10_000_000)?)
                .or(extract_opt_i64_in_range(body, "rate_limit_ds_kbps", 0, 10_000_000)?);
            if us.is_none() && ds.is_none() {
                return Err(
                    "onu_rate_limit requires rate_us_kbps/us_kbps or rate_ds_kbps/ds_kbps"
                        .to_string(),
                );
            }
        }
        "reboot" | "re_register" | "isolate" | "unisolate" | "mib_reset" | "mib_upload_ro"
        | "refresh_alarms" => {
            let _ = extract_opt_i64_in_range(body, "onu_id", 0, 255)?;
        }
        "led" => {
            let _ = extract_opt_bool_strict(body, "enabled")?;
            let _ = extract_opt_bool_strict(body, "on")?;
            let _ = extract_opt_bool_strict(body, "led")?;
            let _ = extract_opt_bool_strict(body, "disabled")?;
        }
        _ => {}
    }
    Ok(())
}

fn build_fttr_action_payload(fttr_cmd: &str, onu_id: u64, body: &str) -> Result<String, String> {
    let mut pw = JsonWriter::with_capacity(256);
    pw.begin_obj();
    pw.kv_str("cmd", fttr_cmd);
    pw.kv_u64("onu_id", onu_id);
    match fttr_cmd {
        "uni_admin" => {
            let port = extract_opt_i64_in_range(body, "port", 1, 16)?
                .ok_or_else(|| "VALIDATION_ERROR:uni_admin requires port in 1..=16".to_string())?
                as u64;
            let enable = extract_opt_bool_strict(body, "enable")?
                .or(extract_opt_bool_strict(body, "enabled")?)
                .or_else(|| {
                    extract_opt_bool_strict(body, "admin_locked")
                        .ok()
                        .flatten()
                        .or_else(|| extract_opt_bool_strict(body, "locked").ok().flatten())
                        .or_else(|| extract_opt_bool_strict(body, "lock").ok().flatten())
                        .map(|locked| !locked)
                })
                .ok_or_else(|| {
                    "VALIDATION_ERROR:uni_admin requires boolean enable/enabled/admin_locked"
                        .to_string()
                })?;
            pw.kv_u64("port", port);
            pw.kv_bool("enable", enable);
        }
        "uni_config" => {
            let port = extract_opt_i64_in_range(body, "port", 1, 16)?
                .ok_or_else(|| "VALIDATION_ERROR:uni_config requires port in 1..=16".to_string())?
                as u64;
            pw.kv_u64("port", port);
            let dup_opt = extract_json_string(body, "duplex");
            if let Some(sm) = extract_json_string(body, "speed_mode") {
                if let Some(norm) = normalize_uni_speed_mode(&sm, dup_opt.as_deref()) {
                    pw.kv_str("speed_mode", norm);
                }
            }
            if let Some(vlan) = extract_opt_i64_in_range(body, "vlan_id", 0, 4094)? {
                pw.kv_u64("vlan_id", vlan as u64);
            }
        }
        "onu_rate_limit" => {
            if let Some(us) = extract_opt_i64_in_range(body, "rate_us_kbps", 0, 10_000_000)?
                .or(extract_opt_i64_in_range(body, "us_kbps", 0, 10_000_000)?)
                .or(extract_opt_i64_in_range(body, "rate_limit_us_kbps", 0, 10_000_000)?)
            {
                pw.kv_u64("rate_us_kbps", us as u64);
            }
            if let Some(ds) = extract_opt_i64_in_range(body, "rate_ds_kbps", 0, 10_000_000)?
                .or(extract_opt_i64_in_range(body, "ds_kbps", 0, 10_000_000)?)
                .or(extract_opt_i64_in_range(body, "rate_limit_ds_kbps", 0, 10_000_000)?)
            {
                pw.kv_u64("rate_ds_kbps", ds as u64);
            }
        }
        _ => {}
    }
    pw.end_obj();
    Ok(pw.into_string())
}

fn execute_fttr_ubus_action(
    sysroot: Option<&Path>,
    cmd: &str,
    onu_id: u64,
    payload: &str,
) -> Result<String, String> {
    if let Some(root) = sysroot {
        let log_path = resolve_in_sysroot(Some(root), "/tmp/zte-fttr-actions.log");
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(f, "{payload}");
        }
        let mut w = JsonWriter::with_capacity(payload.len() + 96);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("via", "zte.fttr");
        w.kv_str("cmd", cmd);
        w.kv_u64("onu_id", onu_id);
        w.kv_raw("payload", payload);
        w.end_obj();
        return Ok(w.into_string());
    }
    let (code, stdout, stderr) = crate::live_hw::run_cmd_capture_timeout(
        "ubus",
        &["call", "zte.fttr", "action", payload],
        5000,
    )?;
    if code != 0 {
        let msg = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(format!(
            "ubus call zte.fttr action '{cmd}' failed (exit={code}): {msg}"
        ));
    }
    let trimmed = stdout.trim();
    if extract_json_bool(trimmed, "ok") == Some(false) {
        let err_msg = extract_json_string(trimmed, "error")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| trimmed.to_string());
        return Err(format!("zte.fttr action '{cmd}' rejected: {err_msg}"));
    }
    let mut w = JsonWriter::with_capacity(trimmed.len() + 128);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("via", "zte.fttr");
    w.kv_str("cmd", cmd);
    w.kv_u64("onu_id", onu_id);
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        w.kv_raw("ubus_result", trimmed);
    }
    w.end_obj();
    Ok(w.into_string())
}

fn ensure_live_zmesh_creds_before_onboard() {
    let z_uci = parse_uci_file(Path::new("/etc/config/zmesh"));
    let zsec = z_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| z_uci.first());
    let uci_ssid = zsec.and_then(|s| s.opt("ssid")).unwrap_or("").trim();
    let uci_psk = zsec
        .and_then(|s| s.opt("passphrase").or_else(|| s.opt("key")))
        .unwrap_or("");
    let runtime_json = std::fs::read_to_string("/var/run/zmesh/zmeshd.json").unwrap_or_default();
    let rt_ssid = extract_json_string(&runtime_json, "ssid").unwrap_or_default();
    let rt_psk = extract_json_string(&runtime_json, "passphrase").unwrap_or_default();

    let uci_stale = is_placeholder_mesh_ssid(uci_ssid) || uci_psk.len() < 8;
    let runtime_stale = is_placeholder_mesh_ssid(&rt_ssid)
        || rt_psk.len() < 8
        || (!uci_ssid.is_empty() && rt_ssid != uci_ssid);

    if uci_stale {
        let _ = sync_from_primary_router_to_zmesh_live();
    } else if runtime_stale && Path::new("/etc/init.d/zmeshd").exists() {
        if let Ok(_guard) = SkipLocalSyncGuard::acquire() {
            let _ = crate::live_hw::run_cmd_capture_timeout(
                "/etc/init.d/zmeshd",
                &["reload"],
                5000,
            );
        }
    }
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
                ensure_live_zmesh_creds_before_onboard();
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
            let req_ssid_raw = extract_json_string(body, "ssid");
            let ssid_opt = req_ssid_raw
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let enc_opt = extract_json_string(body, "encryption").filter(|s| !s.is_empty());
            let sc_opt = extract_json_bool(body, "smart_connect");
            let ssid5_opt = extract_json_string(body, "ssid_5g")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref s5) = ssid5_opt {
                if s5.len() > 32 || !is_valid_uci_value(s5) {
                    return Err("ssid_5g must be <= 32 bytes with no control characters".to_string());
                }
                if is_placeholder_mesh_ssid(s5) {
                    return Err(
                        "不能使用占位 5G SSID（ZMesh/ZWRT）保存或下发 Wi-Fi 凭据，请填写实际 SSID 或留空以自动继承"
                            .to_string(),
                    );
                }
            }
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
            let has_explicit_cred_change = ssid_opt.is_some()
                || enc_opt.is_some()
                || explicit_psk.is_some()
                || sc_opt.is_some()
                || ssid5_opt.is_some()
                || enc5.is_some()
                || explicit_psk5.is_some();
            // P0-B: Pure "sync main router Wi-Fi to nodes" (`action: 'sync_all'` with no new creds)
            // MUST resolve live main-router Wi-Fi FIRST (before starting zmeshd) and run in explicit
            // remote-only mode so zmeshd.init / zmeshd startup reconcile / rpc_handle_sync NEVER
            // reverse-overwrite the local main router.
            let should_sync_local =
                extract_json_bool(body, "sync_local").unwrap_or(has_explicit_cred_change);
            let remote_only = !should_sync_local;

            let mut resolved_live_creds: Option<PrimaryWifiCreds> = None;
            let mut cleaned_placeholder_5g = false;
            if live_host {
                if !has_explicit_cred_change {
                    resolved_live_creds = Some(sync_from_primary_router_to_zmesh_live()?);
                } else {
                    // Acquire shared Wi-Fi lock strictly around read -> plan -> commit, then drop
                    // before restarting zmeshd or calling RPC so child sync never self-blocks.
                    let _wifi_lock = crate::domains_net::try_lock_wifi_write(
                        Path::new(crate::domains_net::WIFI7_LOCK_PATH),
                        250,
                    )
                    .map_err(|e| format!("WIFI_BUSY:{e}"))?;
                    let z_uci = parse_uci_file(Path::new("/etc/config/zmesh"));
                    let zsec = z_uci
                        .iter()
                        .find(|s| s.name == "global")
                        .or_else(|| z_uci.first());
                    let existing_ssid = zsec.and_then(|s| s.opt("ssid")).unwrap_or("").trim();
                    let existing_ssid5 = zsec.and_then(|s| s.opt("ssid_5g"));
                    let eff_smart_connect = sc_opt.unwrap_or_else(|| {
                        zsec.map(|s| s.opt_bool("smart_connect", true))
                            .unwrap_or(true)
                    });
                    let existing_psk = zsec
                        .and_then(|s| s.opt("passphrase").or_else(|| s.opt("key")))
                        .filter(|k| k.len() >= 8);
                    let primary_creds = read_primary_wifi_credentials(None);
                    let decision = decide_coherent_mesh_cred_update(
                        existing_ssid,
                        existing_psk,
                        req_ssid_raw.as_deref(),
                        enc_opt.as_deref(),
                        explicit_psk.as_deref(),
                        false,
                        primary_creds.as_ref(),
                    )?;
                    let uci_res = (|| -> Result<(), String> {
                        run_uci_set_kv("zmesh.global", "zmesh")?;
                        let replaced_from_primary =
                            matches!(decision, CoherentCredDecision::ReplaceAllFromPrimary(_));
                        let clear_orphaned_5g = !eff_smart_connect
                            && ssid5_opt.is_none()
                            && existing_ssid5
                                .is_some_and(|s| !s.trim().is_empty() && is_placeholder_mesh_ssid(s));
                        match decision {
                            CoherentCredDecision::ReplaceAllFromPrimary(ref creds) => {
                                write_primary_creds_to_zmesh_uci(creds)?;
                                resolved_live_creds = Some(creds.clone());
                            }
                            CoherentCredDecision::DropOrphanedSecretOnPlaceholder => {
                                return Err(
                                    "无法在占位 SSID（ZMesh/ZWRT）下执行同步，请先配置主路由 Wi-Fi 或填写实际 SSID 与密码"
                                        .to_string(),
                                );
                            }
                            CoherentCredDecision::KeepExistingAndApply {
                                ref ssid,
                                ref encryption,
                                ref passphrase,
                            } => {
                                let eff_s = ssid
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(existing_ssid);
                                if is_placeholder_mesh_ssid(eff_s) {
                                    return Err(
                                        "无法在占位 SSID（ZMesh/ZWRT）下执行同步，请先配置主路由 Wi-Fi 或填写实际 SSID 与密码"
                                            .to_string(),
                                    );
                                }
                                if let Some(s) = ssid {
                                    if !s.is_empty() {
                                        run_uci_set_kv("zmesh.global.ssid", s)?;
                                    }
                                }
                                if let Some(e) = encryption {
                                    run_uci_set_kv("zmesh.global.encryption", e)?;
                                }
                                if let Some(p) = passphrase {
                                    run_uci_set_kv("zmesh.global.passphrase", p)?;
                                    uci_delete_optional("zmesh.global.key")?;
                                }
                                let eff_e = encryption.as_deref().unwrap_or_else(|| {
                                    zsec.and_then(|s| s.opt("encryption"))
                                        .unwrap_or("sae-mixed")
                                });
                                let eff_k = passphrase
                                    .as_deref()
                                    .or(existing_psk)
                                    .unwrap_or("");
                                resolved_live_creds = Some(PrimaryWifiCreds {
                                    ssid: eff_s.to_string(),
                                    encryption: eff_e.to_string(),
                                    key: eff_k.to_string(),
                                    ssid_5g: ssid5_opt.clone().or_else(|| {
                                        existing_ssid5
                                            .filter(|s| !is_placeholder_mesh_ssid(s))
                                            .map(|s| s.trim().to_string())
                                    }),
                                    encryption_5g: enc5.clone().or_else(|| {
                                        if clear_orphaned_5g {
                                            None
                                        } else {
                                            zsec.and_then(|s| s.opt("encryption_5g"))
                                                .filter(|s| !s.trim().is_empty())
                                                .map(|s| s.to_string())
                                        }
                                    }),
                                    key_5g: if enc5.as_deref() == Some("none") {
                                        None
                                    } else {
                                        explicit_psk5.clone().or_else(|| {
                                            if clear_orphaned_5g {
                                                None
                                            } else {
                                                zsec.and_then(|s| {
                                                    s.opt("passphrase_5g")
                                                        .or_else(|| s.opt("key_5g"))
                                                })
                                                .filter(|k| k.len() >= 8)
                                                .map(|k| k.to_string())
                                            }
                                        })
                                    },
                                    smart_connect: eff_smart_connect,
                                });
                            }
                        }
                        if !replaced_from_primary {
                            cleaned_placeholder_5g = cleanup_placeholder_ssid5_uci_with(
                                eff_smart_connect,
                                existing_ssid5,
                                ssid5_opt.as_deref(),
                                enc5.as_deref(),
                                explicit_psk5.as_deref(),
                                uci_delete_optional,
                            )?;
                        }
                        if let Some(sc) = sc_opt {
                            run_uci_set_kv("zmesh.global.smart_connect", if sc { "1" } else { "0" })?;
                        }
                        if let Some(ref ssid5) = ssid5_opt {
                            if ssid5.len() <= 32 && is_valid_uci_value(ssid5) {
                                run_uci_set_kv("zmesh.global.ssid_5g", ssid5)?;
                            }
                        }
                        if let Some(ref e5) = enc5 {
                            if matches!(e5.as_str(), "none" | "sae-mixed" | "psk2" | "sae" | "sae-compat") {
                                run_uci_set_kv("zmesh.global.encryption_5g", e5)?;
                                if e5 == "none" {
                                    uci_delete_optional("zmesh.global.passphrase_5g")?;
                                    uci_delete_optional("zmesh.global.key_5g")?;
                                }
                            }
                        }
                        if let Some(ref psk5) = explicit_psk5 {
                            run_uci_set_kv("zmesh.global.passphrase_5g", psk5)?;
                            uci_delete_optional("zmesh.global.key_5g")?;
                        }
                        run_uci(&["commit", "zmesh"])?;
                        Ok(())
                    })();
                    if let Err(e) = uci_res {
                        let _ = run_uci(&["revert", "zmesh"]);
                        return Err(e);
                    }
                    chmod_0600_quiet(Path::new("/etc/config/zmesh"));
                }
            }

            let _skip_guard = if live_host && remote_only {
                Some(SkipLocalSyncGuard::acquire()?)
            } else {
                None
            };
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }

            let mut pw = JsonWriter::with_capacity(320);
            pw.begin_obj();
            if remote_only {
                pw.kv_bool("remote_only", true);
                pw.kv_bool("sync_local", false);
            }
            if let Some(ref ssid) = ssid_opt {
                pw.kv_str("ssid", ssid);
            } else if let Some(ref c) = resolved_live_creds {
                pw.kv_str("ssid", &c.ssid);
            }
            // IMPORTANT: Only send passphrase when explicitly non-empty or resolved from live primary AP.
            if let Some(ref psk) = explicit_psk {
                pw.kv_str("passphrase", psk);
            } else if let Some(ref c) = resolved_live_creds {
                if c.key.len() >= 8 {
                    pw.kv_str("passphrase", &c.key);
                }
            }
            if let Some(ref enc) = enc_opt {
                pw.kv_str("encryption", enc);
            } else if let Some(ref c) = resolved_live_creds {
                pw.kv_str("encryption", &c.encryption);
            }
            if let Some(sc) = sc_opt {
                pw.kv_bool("smart_connect", sc);
            } else if let Some(ref c) = resolved_live_creds {
                pw.kv_bool("smart_connect", c.smart_connect);
            }
            if let Some(ref ssid5) = ssid5_opt {
                pw.kv_str("ssid_5g", ssid5);
            } else if let Some(ref c) = resolved_live_creds {
                if let Some(ref s5) = c.ssid_5g {
                    pw.kv_str("ssid_5g", s5);
                } else if c.smart_connect || cleaned_placeholder_5g {
                    pw.kv_str("ssid_5g", "");
                }
            }
            if let Some(ref e5) = enc5 {
                pw.kv_str("encryption_5g", e5);
                if e5 == "none" {
                    // Explicit open 5G band: clear 5G passphrase so 2.4G key is never inherited/leaked
                    pw.kv_str("passphrase_5g", "");
                }
            } else if let Some(ref c) = resolved_live_creds {
                if let Some(ref e5) = c.encryption_5g {
                    pw.kv_str("encryption_5g", e5);
                    if e5 == "none" {
                        pw.kv_str("passphrase_5g", "");
                    }
                } else if c.smart_connect || cleaned_placeholder_5g {
                    pw.kv_str("encryption_5g", "");
                }
            }
            if let Some(ref psk5) = explicit_psk5 {
                pw.kv_str("passphrase_5g", psk5);
            } else if let Some(ref c) = resolved_live_creds {
                if let Some(ref k5) = c.key_5g {
                    pw.kv_str("passphrase_5g", k5);
                }
            }
            pw.end_obj();
            let res = zmesh_rpc_call(sysroot, "zmesh.sync", Some(&pw.into_string()), 6000)?;
            drop(_skip_guard);
            if live_host
                && should_sync_local
                && resolved_live_creds.is_some()
                && Path::new("/usr/libexec/zmesh/sync-local-wifi").exists()
            {
                spawn_detached("/usr/libexec/zmesh/sync-local-wifi", &[]);
            }
            Ok(res)
        }
        "adopt_all_discovered" | "adopt_all" => {
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
                ensure_live_zmesh_creds_before_onboard();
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
                        let status_str = extract_json_string(&rpc_res, "status").unwrap_or_default();
                        let ok = extract_json_bool(&rpc_res, "ok")
                            .or_else(|| extract_json_bool(&rpc_res, "adopted"))
                            .unwrap_or_else(|| !status_str.eq_ignore_ascii_case("wip"));
                        if ok {
                            adopted += 1;
                            item.kv_bool("ok", true);
                            item.kv_str("error", "");
                        } else {
                            failed += 1;
                            let err_msg = extract_json_string(&rpc_res, "error")
                                .or_else(|| extract_json_string(&rpc_res, "message"))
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
                ensure_live_zmesh_creds_before_onboard();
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
        "frames_dump" => {
            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let al_mac = extract_json_string(body, "al_mac")
                .or_else(|| extract_json_string(body, "mac"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let mut pw = JsonWriter::with_capacity(96);
            pw.begin_obj();
            if !al_mac.is_empty() {
                pw.kv_str("al_mac", &al_mac);
            }
            if let Some(lim) = extract_json_u64_flex(body, "limit") {
                if lim > 0 && lim <= 1024 {
                    pw.kv_u64("limit", lim);
                }
            }
            pw.end_obj();
            zmesh_rpc_call(sysroot, "zmesh.debug.frames", Some(&pw.into_string()), 4000)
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

            let explicit_onu_id = extract_opt_i64_in_range(body, "onu_id", 0, 255)?
                .map(|v| v as u64);

            // Pure FTTR actions always dispatch via `ubus call zte.fttr action`.
            if let Some(fttr_cmd) = fttr_cmd_for_pure_fttr_action(&sub_act) {
                let onu_id = explicit_onu_id
                    .or_else(|| resolve_fttr_onu_id_by_al_mac(sysroot, &al_mac))
                    .ok_or_else(|| {
                        format!(
                            "FTTR_NOT_FOUND:未找到与节点 {al_mac} 匹配的 FTTR 从光猫 ONU（请确认 FTTR 在线或指定 onu_id）"
                        )
                    })?;
                let payload = build_fttr_action_payload(fttr_cmd, onu_id, body)?;
                return execute_fttr_ubus_action(sysroot, fttr_cmd, onu_id, &payload);
            }

            // `reboot` routes to OMCI reboot (`omci_reboot`) on matched FTTR nodes, and falls back
            // to `zmesh.node.action` JSON-RPC on non-FTTR nodes.
            if sub_act == "reboot" {
                if let Some(onu_id) =
                    explicit_onu_id.or_else(|| resolve_fttr_onu_id_by_al_mac(sysroot, &al_mac))
                {
                    let payload = build_fttr_action_payload("omci_reboot", onu_id, body)?;
                    return execute_fttr_ubus_action(sysroot, "omci_reboot", onu_id, &payload);
                }
            }

            if live_host {
                ensure_zmeshd_socket_ready_live(body)?;
            }
            let effective_rpc_act = if sub_act == "led" {
                let want_on = extract_json_bool(body, "enabled")
                    .or_else(|| extract_json_bool(body, "on"))
                    .or_else(|| extract_json_bool(body, "led"))
                    .or_else(|| extract_json_bool(body, "disabled").map(|d| !d))
                    .unwrap_or(true);
                if want_on {
                    "led_on"
                } else {
                    "led_off"
                }
            } else {
                sub_act.as_str()
            };

            let mut pw = JsonWriter::with_capacity(384);
            pw.begin_obj();
            pw.kv_str("al_mac", &al_mac);
            pw.kv_str("action", effective_rpc_act);

            match sub_act.as_str() {
                "set_radio" => {
                    if let Some(band_raw) = extract_json_string(body, "band") {
                        if let Some(band) = normalize_band_arg(&band_raw) {
                            pw.kv_str("band", band);
                        }
                    }
                    if let Some(ch) = extract_opt_i64_in_range(body, "channel", 0, 233)? {
                        pw.kv_u64("channel", ch as u64);
                    }
                    if let Some(bw) = extract_opt_i64_in_range(body, "bw_mhz", 0, 320)? {
                        pw.kv_u64("bw_mhz", bw as u64);
                    }
                    if let Some(txp) = extract_opt_i64_in_range(body, "txpower", 0, 100)? {
                        pw.kv_i64("txpower", txp);
                    }
                    if let Some(ht) = extract_json_string(body, "htmode") {
                        if !ht.is_empty() && is_valid_uci_value(&ht) {
                            pw.kv_str("htmode", &ht);
                        }
                    }
                    if let Some(ruid) = extract_json_string(body, "ruid") {
                        if is_valid_mac_colon(ruid.trim()) {
                            pw.kv_str("ruid", &ruid.trim().to_ascii_lowercase());
                        }
                    }
                    if let Some(dis) = extract_json_bool(body, "disabled") {
                        pw.kv_bool("disabled", dis);
                    }
                }
                "channel_pref_query" => {
                    if let Some(band_raw) = extract_json_string(body, "band") {
                        if let Some(band) = normalize_band_arg(&band_raw) {
                            pw.kv_str("band", band);
                        }
                    }
                }
                "map_policy" => {
                    if let Some(r2) = extract_opt_i64_in_range(body, "rssi_2g", -100, -20)? {
                        pw.kv_i64("rssi_2g", r2);
                    }
                    if let Some(r5) = extract_opt_i64_in_range(body, "rssi_5g", -100, -20)? {
                        pw.kv_i64("rssi_5g", r5);
                    }
                    if let Some(ri) = extract_opt_i64_in_range(body, "report_interval_s", 0, 255)? {
                        pw.kv_u64("report_interval_s", ri as u64);
                    }
                    if let Some(cu) = extract_opt_i64_in_range(body, "chan_util_thresh", 0, 255)?
                        .or(extract_opt_i64_in_range(body, "util_threshold_pct", 0, 100)?)
                    {
                        pw.kv_u64("chan_util_thresh", cu as u64);
                    }
                    if let Some(hy) = extract_opt_i64_in_range(body, "hysteresis", 0, 30)? {
                        pw.kv_u64("hysteresis", hy as u64);
                    }
                    if let Some(sp) = extract_opt_i64_in_range(body, "steer_policy", 0, 2)? {
                        pw.kv_u64("steer_policy", sp as u64);
                    }
                }
                "assoc_ctrl" => {
                    if let Some(sta) = extract_json_string(body, "sta_mac")
                        .and_then(|s| normalize_unicast_mac(&s))
                    {
                        pw.kv_str("sta_mac", &sta);
                    }
                    if let Some(bssid) = extract_json_string(body, "bssid")
                        .and_then(|s| normalize_unicast_mac(&s))
                    {
                        pw.kv_str("bssid", &bssid);
                    }
                    if let Some(blk) = extract_opt_bool_strict(body, "block")? {
                        pw.kv_bool("block", blk);
                    }
                    if let Some(vs) = extract_opt_i64_in_range(body, "validity_sec", 0, 65535)?
                        .or(extract_opt_i64_in_range(body, "validity_s", 0, 65535)?)
                    {
                        pw.kv_u64("validity_sec", vs as u64);
                    }
                }
                "steer" => {
                    if let Some(sta) = extract_json_string(body, "sta_mac")
                        .and_then(|s| normalize_unicast_mac(&s))
                    {
                        pw.kv_str("sta_mac", &sta);
                    }
                    if let Some(src) = extract_json_string(body, "src_bssid")
                        .and_then(|s| normalize_unicast_mac(&s))
                    {
                        pw.kv_str("src_bssid", &src);
                    }
                    if let Some(dst) = extract_json_string(body, "dst_bssid")
                        .or_else(|| extract_json_string(body, "target_bssid"))
                        .and_then(|s| normalize_unicast_mac(&s))
                    {
                        pw.kv_str("dst_bssid", &dst);
                        pw.kv_str("target_bssid", &dst);
                    }
                    if let Some(imm) = extract_opt_bool_strict(body, "disassoc_imminent")? {
                        pw.kv_bool("disassoc_imminent", imm);
                    }
                    if let Some(dt) = extract_opt_i64_in_range(body, "disassoc_timer", 0, 65535)? {
                        pw.kv_u64("disassoc_timer", dt as u64);
                    }
                    if let Some(ch) = extract_opt_i64_in_range(body, "channel", 0, 233)? {
                        pw.kv_u64("channel", ch as u64);
                    }
                }
                _ => {
                    for key in ["sta_mac", "bssid", "src_bssid", "target_bssid", "dst_bssid"] {
                        if let Some(m) = extract_json_string(body, key) {
                            if is_valid_mac_colon(&m) {
                                pw.kv_str(key, &m);
                            }
                        }
                    }
                    if let Some(band) = extract_json_string(body, "band") {
                        if !band.is_empty() && is_valid_uci_value(&band) {
                            pw.kv_str("band", &band);
                        }
                    }
                    if let Some(ch) = extract_json_u64_flex(body, "channel") {
                        if ch <= 255 {
                            pw.kv_u64("channel", ch);
                        }
                    }
                    if let Some(ht) = extract_json_string(body, "htmode") {
                        if !ht.is_empty() && is_valid_uci_value(&ht) {
                            pw.kv_str("htmode", &ht);
                        }
                    }
                    if let Some(txp) = extract_json_i64_flex(body, "txpower") {
                        if (-128..=127).contains(&txp) {
                            pw.kv_i64("txpower", txp);
                        }
                    }
                    if let Some(dis) = extract_json_bool(body, "disabled") {
                        pw.kv_bool("disabled", dis);
                    }
                }
            }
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
            | "frames_dump"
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
            if !trimmed.is_empty() && is_placeholder_mesh_ssid(trimmed) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "不能使用占位 SSID（ZMesh/ZWRT）保存或下发 Wi-Fi 凭据，请填写实际 SSID 或留空以从主路由完整继承",
                    request_id,
                );
            }
        }
        if let Some(enc) = extract_json_string(body, "encryption") {
            if !enc.is_empty() && !matches!(enc.as_str(), "sae-mixed" | "psk2" | "sae" | "sae-compat") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "encryption must be sae-mixed, psk2, sae, or sae-compat",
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
            if !trimmed.is_empty() && is_placeholder_mesh_ssid(trimmed) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "不能使用占位 5G SSID（ZMesh/ZWRT）保存或下发 Wi-Fi 凭据，请填写实际 SSID 或留空以自动继承",
                    request_id,
                );
            }
        }
        let enc5_val = extract_json_string(body, "encryption_5g");
        if let Some(ref enc5) = enc5_val {
            if !enc5.is_empty() && !matches!(enc5.as_str(), "none" | "sae-mixed" | "psk2" | "sae" | "sae-compat") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "encryption_5g must be none, sae-mixed, psk2, sae, or sae-compat",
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
        if let Err((status, code, msg)) =
            crate::domains_net::reject_11r_if_mlo_active(sysroot, wants_enable_roam_11r(body))
        {
            return HttpResponse::error_json(status, code, &msg, request_id);
        }
        // Validate ZTE OEM ACD + Multi-BSS + Advanced Mesh config fields
        if let Some(gs) = extract_json_string(body, "guest_ssid") {
            let trimmed = gs.trim();
            if !trimmed.is_empty() && (trimmed.len() > 32 || !is_valid_uci_value(trimmed)) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "guest_ssid must be <= 32 bytes with no control characters",
                    request_id,
                );
            }
        }
        if let Some(gk) = extract_json_string(body, "guest_key")
            .or_else(|| extract_json_string(body, "guest_passphrase"))
        {
            if !gk.is_empty() && (gk.len() < 8 || gk.len() > 63 || !is_valid_uci_value(&gk)) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "访客 Wi-Fi 密码长度必须为 8 至 63 字节",
                    request_id,
                );
            }
        }
        if let Some(is) = extract_json_string(body, "iot_ssid") {
            let trimmed = is.trim();
            if !trimmed.is_empty() && (trimmed.len() > 32 || !is_valid_uci_value(trimmed)) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "iot_ssid must be <= 32 bytes with no control characters",
                    request_id,
                );
            }
        }
        if let Some(ik) = extract_json_string(body, "iot_key")
            .or_else(|| extract_json_string(body, "iot_passphrase"))
        {
            if !ik.is_empty() && (ik.len() < 8 || ik.len() > 63 || !is_valid_uci_value(&ik)) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "IoT Wi-Fi 密码长度必须为 8 至 63 字节",
                    request_id,
                );
            }
        }
        if let Some(am) = extract_json_string(body, "acl_mode") {
            if !matches!(am.as_str(), "disabled" | "allow" | "deny") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "acl_mode must be disabled, allow, or deny",
                    request_id,
                );
            }
        }
        if let Err(msg) = parse_and_validate_acl_macs(body) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
        }
        for (k, min, max) in [
            ("beacon_interval", 20i64, 1000i64),
            ("max_hop", 1i64, 8i64),
            ("txpower_2g", 0i64, 100i64),
            ("txpower_5g", 0i64, 100i64),
        ] {
            if let Err(msg) = extract_opt_i64_in_range(body, k, min, max) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
            }
        }
    }
    if action == "frames_dump" {
        if let Some(al_mac) = extract_json_string(body, "al_mac")
            .or_else(|| extract_json_string(body, "mac"))
        {
            let trimmed = al_mac.trim();
            if !trimmed.is_empty() && !is_valid_mac_colon(trimmed) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid al_mac format for frames_dump",
                    request_id,
                );
            }
        }
        if let Err(msg) = extract_opt_i64_in_range(body, "limit", 1, 1024) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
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
            if let Err(msg) = validate_node_action_params(&sub, body) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
            }
        }
    }

    // Record non-secret staging state in tx_state_dir (NEVER persist passphrase/password/ubus_pass/guest_key/iot_key)
    if action != "frames_dump" {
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
            "guest_ssid",
            "iot_ssid",
            "acl_mode",
            "beacon_interval",
            "max_hop",
            "txpower_2g",
            "txpower_5g",
            "action",
        ] {
            if let Some(v) = extract_json_str_flex(body, key) {
                if is_valid_uci_value(&v) {
                    map.insert(key.to_string(), v);
                }
            }
        }
        if let Ok(Some(macs)) = parse_and_validate_acl_macs(body) {
            map.insert("acl_macs".to_string(), macs.join(","));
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
            "zte_acd",
            "guest_enabled",
            "iot_enabled",
            "hidden",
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
    }

    let live_host = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
    let has_test_sock = sysroot
        .map(|r| r.join(ZMESH_SOCK_PATH.trim_start_matches('/')).exists())
        .unwrap_or(false);
    let has_fttr_mock = sysroot
        .map(|r| r.join(FTTR_STATUS_MOCK_PATH.trim_start_matches('/')).exists())
        .unwrap_or(false);
    let sub_act_for_dispatch = if action == "node_action" {
        extract_json_string(body, "node_action").unwrap_or_default()
    } else {
        String::new()
    };
    let is_fttr_routable_sub = fttr_cmd_for_pure_fttr_action(&sub_act_for_dispatch).is_some()
        || sub_act_for_dispatch == "reboot";
    let can_dispatch_fttr_test = action == "node_action"
        && is_fttr_routable_sub
        && (has_fttr_mock || extract_json_value_raw(body, "onu_id").is_some());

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
                Err(e) => {
                    if let Some(msg) = e.strip_prefix("WIFI_BUSY:") {
                        return HttpResponse::error_json(409, "WIFI_BUSY", msg, request_id);
                    }
                    if let Some(msg) = e.strip_prefix("MLO_CONFLICT:") {
                        return HttpResponse::error_json(409, "MLO_CONFLICT", msg, request_id);
                    }
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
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
    } else if live_host || has_test_sock || can_dispatch_fttr_test {
        match dispatch_zmesh_rpc_action(sysroot, &action, body, live_host) {
            Ok(res_json) => {
                applied_live = true;
                rpc_result = Some(res_json);
                crate::live_hw::invalidate_live_caches_for_pkg("zmesh");
            }
            Err(e) => {
                if let Some(msg) = e.strip_prefix("WIFI_BUSY:") {
                    return HttpResponse::error_json(409, "WIFI_BUSY", msg.trim(), request_id);
                }
                if let Some(msg) = e.strip_prefix("PRPLMESH_PROTECTED:") {
                    return HttpResponse::error_json(
                        409,
                        "ENGINE_ACTION_UNSUPPORTED",
                        msg.trim(),
                        request_id,
                    );
                }
                if let Some(msg) = e.strip_prefix("FTTR_NOT_FOUND:") {
                    return HttpResponse::error_json(
                        404,
                        "FTTR_ONU_NOT_FOUND",
                        msg.trim(),
                        request_id,
                    );
                }
                if let Some(msg) = e.strip_prefix("VALIDATION_ERROR:") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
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
    w.kv_bool("saved", action != "frames_dump");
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
        if action == "node_action" {
            if let Some(via) = extract_json_string(res, "via") {
                w.kv_str("via", &via);
            }
            if let Some(cmd) = extract_json_string(res, "cmd") {
                w.kv_str("cmd", &cmd);
            }
            if let Some(oid) = extract_json_u64(res, "onu_id") {
                w.kv_u64("onu_id", oid);
            }
            if let Some(ok) = extract_json_bool(res, "ok") {
                w.kv_bool("ok", ok);
            }
        }
        if action == "frames_dump" {
            if let Some(fb) = find_json_array_body(res, "frames") {
                let count = extract_json_u64(res, "count")
                    .unwrap_or_else(|| split_json_array_objects(fb).len() as u64);
                w.kv_u64("count", count);
                w.kv_raw("frames", &format!("[{fb}]"));
            }
        }
    } else if action == "frames_dump" {
        w.kv_u64("count", 0);
        w.key_arr("frames");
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
