// SPDX-License-Identifier: GPL-2.0-only
//! ZMesh JSON-RPC action dispatch and `POST /api/wireless/mesh` HTTP handler.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use ferro_common::uci::UciPackage;
use zte_sys::json::JsonWriter;

use crate::domains_net::{
    build_write_receipt, extract_json_i64_flex, extract_json_u64_flex, find_json_array_body,
    is_live_openwrt_host, is_valid_uci_value, load_tsv_map, parse_uci_file, save_tsv_map,
    spawn_detached, split_json_array_objects, write_board_header,
};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::infra::json::extract_json_value_raw;
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxError,
    TxFileChange, DEFAULT_MIN_CONFIRM_MS,
};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::creds::{
    cleanup_placeholder_ssid5_uci_with, decide_coherent_mesh_cred_update,
    is_placeholder_mesh_ssid, read_primary_wifi_credentials,
    read_primary_wifi_credentials_checked, write_primary_creds_to_zmesh_uci_with,
    CoherentCredDecision, PrimaryWifiCreds,
};
use super::rpc::{
    extract_json_object_raw, extract_json_str_flex, extract_opt_bool_strict,
    extract_opt_i64_in_range, fetch_zmesh_nodes_json, fetch_zmesh_status_json,
    is_valid_chan_width_combo, is_valid_channel_for_band, is_valid_host, is_valid_mac_colon,
    is_valid_node_action, is_valid_proto_id, is_valid_unicast_mac, is_wired_or_fiber_backhaul,
    normalize_band_arg, normalize_power_level, normalize_subband_arg, normalize_unicast_mac,
    parse_and_validate_acl_macs, parse_and_validate_htmode_for_band, zmesh_rpc_call,
    ZMESH_SOCK_PATH,
};
use super::service::{
    apply_zmesh_uci_settings_live, compute_user_disabled_update, current_mesh_arch_mode,
    ensure_zmeshd_socket_ready_live, sync_from_primary_router_to_zmesh_live,
    sync_zmesh_services_live, wants_enable_roam_11r, SavedMeshSettings, SkipLocalSyncGuard,
};
use super::topology::{
    load_mesh_rooms, normalize_and_partition_nodes, resolve_fttr_onu_id_by_al_mac,
    FTTR_STATUS_MOCK_PATH, MESH_ROOMS_LOCK, MESH_ROOMS_REL_PATH,
};

fn zmesh_pkg_set_kv(pkg: &mut UciPackage, key: &str, val: &str) -> Result<(), String> {
    let rest = key.strip_prefix("zmesh.").unwrap_or(key);
    if let Some((sec, opt)) = rest.split_once('.') {
        pkg.set(sec, opt, val);
    } else {
        pkg.ensure_named_section(val, rest);
    }
    Ok(())
}

fn zmesh_pkg_del_opt(pkg: &mut UciPackage, key: &str) -> Result<(), String> {
    let rest = key.strip_prefix("zmesh.").unwrap_or(key);
    if let Some((sec, opt)) = rest.split_once('.') {
        pkg.delete_option(sec, opt);
    }
    Ok(())
}

fn validate_zmesh_bundle(files: &[TxFileChange]) -> Result<(), TxError> {
    let Some(zm) = files
        .iter()
        .find(|f| f.path.to_string_lossy().ends_with("/etc/config/zmesh"))
    else {
        return Err(TxError::validation("zmesh bundle missing /etc/config/zmesh"));
    };
    let raw = zm
        .content
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(|| TxError::validation("zmesh UCI 内容非有效 UTF-8"))?;
    let pkg = UciPackage::parse(raw);
    let Some(sec) = pkg.section_by_name("global").or_else(|| pkg.sections().first()) else {
        return Err(TxError::validation("zmesh UCI 缺少 global 配置节"));
    };
    if let Some(am) = sec.get("arch_mode").filter(|s| !s.is_empty()) {
        if !matches!(am, "zmesh_hybrid" | "prplmesh") {
            return Err(TxError::validation(format!("不支持的 arch_mode '{am}'")));
        }
    }
    if let Some(role) = sec.get("role").filter(|s| !s.is_empty()) {
        if !matches!(role, "controller" | "agent" | "auto") {
            return Err(TxError::validation(format!("不支持的 Mesh role '{role}'")));
        }
    }
    if let Some(ssid) = sec.get("ssid").filter(|s| !s.is_empty()) {
        if ssid.len() > 32 || is_placeholder_mesh_ssid(ssid) {
            return Err(TxError::validation("无效或占位 zmesh SSID"));
        }
    }
    if let Some(psk) = sec.get("passphrase").filter(|s| !s.is_empty()) {
        if !(8..=63).contains(&psk.len()) {
            return Err(TxError::validation("zmesh 同步密码长度必须为 8 至 63 字节"));
        }
    }
    if let Some(ssid5) = sec.get("ssid_5g").filter(|s| !s.is_empty()) {
        if ssid5.len() > 32 || is_placeholder_mesh_ssid(ssid5) {
            return Err(TxError::validation("无效或占位 zmesh 5G SSID"));
        }
    }
    if let Some(psk5) = sec.get("passphrase_5g").filter(|s| !s.is_empty()) {
        if !(8..=63).contains(&psk5.len()) {
            return Err(TxError::validation("zmesh 5G 同步密码长度必须为 8 至 63 字节"));
        }
    }
    if let Some(acl) = sec.get("acl_mode").filter(|s| !s.is_empty()) {
        if !matches!(acl, "disabled" | "allow" | "deny") {
            return Err(TxError::validation(format!("不支持的 acl_mode '{acl}'")));
        }
    }
    if let Some(bp) = sec.get("backhaul_policy").filter(|s| !s.is_empty()) {
        if !matches!(bp, "wired" | "auto" | "wireless") {
            return Err(TxError::validation(format!(
                "不支持的 backhaul_policy '{bp}'"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_zmesh_and_wireless_bundle(files: &[TxFileChange]) -> Result<(), TxError> {
    validate_zmesh_bundle(files)?;
    if files
        .iter()
        .any(|f| f.path.to_string_lossy().ends_with("/etc/config/wireless"))
    {
        crate::infra::tx_schema::validate_wireless_uci(files)?;
    }
    Ok(())
}

const SYNC_LOCAL_WIFI_PATH: &str = "/usr/libexec/zmesh/sync-local-wifi";
pub(super) const LOCAL_WIFI_ORIG_JSON_PATH: &str = "/etc/zmesh/local_wifi_orig.json";

/// Returns `true` when live controller auto-sync (`sync-local-wifi`) is active and must remain
/// the sole writer of local `wifi-device` overrides + `/etc/zmesh/local_wifi_orig.json`
/// (matching `zmeshd.init:should_auto_sync_local_wifi`).
pub(super) fn should_defer_local_wifi_to_sync(
    live_host: bool,
    eff_enabled: bool,
    eff_role: &str,
    eff_ssid: &str,
) -> bool {
    should_defer_local_wifi_to_sync_at(
        live_host,
        Path::new(SYNC_LOCAL_WIFI_PATH),
        eff_enabled,
        eff_role,
        eff_ssid,
    )
}

pub(super) fn should_defer_local_wifi_to_sync_at(
    live_host: bool,
    sync_script: &Path,
    eff_enabled: bool,
    eff_role: &str,
    eff_ssid: &str,
) -> bool {
    live_host
        && sync_script.exists()
        && eff_enabled
        && eff_role != "agent"
        && !is_placeholder_mesh_ssid(eff_ssid)
}

fn zpkg_auto_sync_params(zpkg: &UciPackage) -> (bool, &str, &str) {
    let sec = zpkg
        .section_by_name("global")
        .or_else(|| zpkg.sections().first());
    let enabled = sec.is_some_and(|s| s.get("enabled") == Some("1"));
    let arch_is_zmesh =
        sec.and_then(|s| s.get("arch_mode")).unwrap_or("zmesh_hybrid") != "prplmesh";
    let fttr_slave = sec.is_some_and(|s| s.get("fttr_slave") == Some("1"));
    let ssid_5g_ok = sec
        .and_then(|s| s.get("ssid_5g"))
        .filter(|s| !s.is_empty())
        .is_none_or(|s| !is_placeholder_mesh_ssid(s));
    let eff_role = sec.and_then(|s| s.get("role")).unwrap_or("controller");
    let eff_ssid = sec.and_then(|s| s.get("ssid")).unwrap_or("");
    (
        enabled && arch_is_zmesh && !fttr_slave && ssid_5g_ok,
        eff_role,
        eff_ssid,
    )
}

fn should_defer_local_wifi_for_pkg(live_host: bool, zpkg: &UciPackage) -> bool {
    let (eff_enabled, eff_role, eff_ssid) = zpkg_auto_sync_params(zpkg);
    should_defer_local_wifi_to_sync(live_host, eff_enabled, eff_role, eff_ssid)
}

fn snapshot_local_wifi_orig_json(sysroot: Option<&Path>, mut bundle: TxBundle) -> TxBundle {
    let orig_path = resolve_in_sysroot(sysroot, LOCAL_WIFI_ORIG_JSON_PATH);
    if let Ok(orig_bytes) = std::fs::read(&orig_path) {
        bundle = bundle.with_file(TxFileChange::file(
            LOCAL_WIFI_ORIG_JSON_PATH,
            orig_bytes,
            0,
        ));
    }
    bundle
}

/// Snapshot `/etc/config/wireless` unchanged and `/etc/zmesh/local_wifi_orig.json`
/// (preserving existing bytes, or recording `existed: false` so 90s rollback deletes a
/// newly-created snapshot) into a Class A `TxBundle` when deferring local radio writes
/// to `sync-local-wifi`.
pub(super) fn snapshot_deferred_local_wifi_files(
    sysroot: Option<&Path>,
    mut bundle: TxBundle,
) -> TxBundle {
    let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
    if wireless_path.exists() {
        if let Ok(wireless_raw) = std::fs::read_to_string(&wireless_path) {
            bundle = bundle.with_file(TxFileChange::uci(
                "wireless",
                "/etc/config/wireless",
                wireless_raw,
                0,
            ));
        }
    }
    let orig_path = resolve_in_sysroot(sysroot, LOCAL_WIFI_ORIG_JSON_PATH);
    if let Ok(orig_bytes) = std::fs::read(&orig_path) {
        bundle = bundle.with_file(TxFileChange::file(
            LOCAL_WIFI_ORIG_JSON_PATH,
            orig_bytes,
            0,
        ));
    } else {
        bundle = bundle.with_file(TxFileChange::delete(LOCAL_WIFI_ORIG_JSON_PATH, None));
    }
    bundle
}

fn active_mlo_state(
    w_uci: &[crate::domains_net::UciSection],
) -> (bool, std::collections::BTreeSet<String>) {
    let mut mlo_active = false;
    let mut mlo_radios = std::collections::BTreeSet::new();
    for sec in w_uci.iter().filter(|s| s.stype == "wifi-iface") {
        let is_mlo = !sec.opt_bool("disabled", false)
            && (is_managed_mlo_iface_sec(sec)
                || sec.opt_bool("mlo", false)
                || sec.name == "zte_wifi7_mlo");
        if !is_mlo {
            continue;
        }
        mlo_active = true;
        if let Some(d) = sec.opt("device") {
            for tok in d.split_ascii_whitespace() {
                mlo_radios.insert(tok.to_string());
            }
        }
        if let Some(list) = sec.lists.get("device") {
            for d in list {
                for tok in d.split_ascii_whitespace() {
                    mlo_radios.insert(tok.to_string());
                }
            }
        }
    }
    (mlo_active, mlo_radios)
}

fn is_managed_mlo_iface_sec(sec: &crate::domains_net::UciSection) -> bool {
    sec.stype == "wifi-iface"
        && sec.name == "zte_wifi7_mlo"
        && sec.opt("zte_owner") == Some("zte-wifi7-v2")
        && sec.opt("ifname") == Some("zte-mld0")
        && sec.opt("mode") == Some("ap")
        && sec.opt("mlo") == Some("1")
}

fn wifi_device_band_key(sec: &crate::domains_net::UciSection) -> &'static str {
    if let Some(b) = sec.opt("band") {
        let lo = b.trim().to_ascii_lowercase();
        if lo == "2g" || lo == "2.4g" {
            return "2g";
        }
        if lo == "6g" {
            return "6g";
        }
        if lo == "5g" || lo == "5gh" || lo == "5gl" {
            return "5g";
        }
    }
    if let Some(hw) = sec.opt("hwmode") {
        let lo = hw.trim().to_ascii_lowercase();
        if lo == "11g" || lo == "11b" {
            return "2g";
        }
        if lo == "11a" {
            return "5g";
        }
    }
    if let Some(ch) = sec.opt("channel").and_then(|c| c.parse::<u16>().ok()) {
        if (1..=14).contains(&ch) {
            return "2g";
        }
        if (32..=177).contains(&ch) {
            return "5g";
        }
        if ch > 177 {
            return "6g";
        }
    }
    if sec.name.to_ascii_lowercase().contains("0") {
        "2g"
    } else {
        "5g"
    }
}

fn matching_local_wifi_devices(
    w_uci: &[crate::domains_net::UciSection],
    subband: &str,
) -> Vec<String> {
    let devs: Vec<&crate::domains_net::UciSection> = w_uci
        .iter()
        .filter(|s| s.stype == "wifi-device")
        .collect();
    if subband == "5gh" {
        let five_g: Vec<String> = devs
            .iter()
            .filter(|s| wifi_device_band_key(s) == "5g")
            .map(|s| s.name.clone())
            .collect();
        if five_g.len() >= 2 {
            return vec![five_g[1].clone()];
        }
        return five_g;
    }
    let target_band = if subband == "2g" {
        "2g"
    } else if subband == "6g" {
        "6g"
    } else {
        "5g"
    };
    let mut matches: Vec<String> = devs
        .iter()
        .filter(|s| wifi_device_band_key(s) == target_band)
        .map(|s| s.name.clone())
        .collect();
    // For single 5g selector when dual-5g radios exist, mutate the primary (first) 5g device.
    if subband == "5g" && matches.len() > 1 {
        matches.truncate(1);
    }
    matches
}

fn check_mlo_band_radio_conflicts(
    w_uci: &[crate::domains_net::UciSection],
    subband: &str,
    htmode: Option<&str>,
    disabled: Option<bool>,
) -> Result<(), (u16, &'static str, String)> {
    let mlo_active = w_uci
        .iter()
        .any(|s| is_managed_mlo_iface_sec(s) && !s.opt_bool("disabled", false));
    if !mlo_active {
        return Ok(());
    }
    let mut mlo_radios: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for sec in w_uci.iter().filter(|s| is_managed_mlo_iface_sec(s)) {
        if let Some(d) = sec.opt("device") {
            for tok in d.split_ascii_whitespace() {
                mlo_radios.insert(tok.to_string());
            }
        }
        if let Some(list) = sec.lists.get("device") {
            for d in list {
                for tok in d.split_ascii_whitespace() {
                    mlo_radios.insert(tok.to_string());
                }
            }
        }
    }
    for dev in matching_local_wifi_devices(w_uci, subband) {
        if !mlo_radios.contains(&dev) {
            continue;
        }
        if disabled == Some(true) {
            return Err((
                409,
                "MLO_CONFLICT",
                format!(
                    "当前已开启 Wi-Fi 7 MLO，禁止关闭关联频段 {subband}（射频 '{dev}'）；请先关闭 MLO 后再切换"
                ),
            ));
        }
        if let Some(ht) = htmode {
            if !ht.is_empty()
                && !ht.eq_ignore_ascii_case("auto")
                && !ht.to_ascii_uppercase().starts_with("EHT")
            {
                return Err((
                    409,
                    "MLO_CONFLICT",
                    format!(
                        "当前已开启 Wi-Fi 7 MLO，射频 '{dev}' 必须保持 EHT 模式，禁止修改为 '{ht}'"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_no_5g_off_with_wireless_backhaul(
    eff_enabled: bool,
    eff_bh_policy: &str,
    eff_5g_off: bool,
) -> Result<(), (u16, &'static str, String)> {
    if eff_enabled && eff_5g_off && matches!(eff_bh_policy, "auto" | "wireless") {
        return Err((
            400,
            "VALIDATION_ERROR",
            "无线回程开启时不允许全网关闭 5G 频段，否则将导致无线子节点永久失联".to_string(),
        ));
    }
    Ok(())
}

/// Class A when `save` mutates primary AP credentials, mesh-wide band switches, enable/disable, engine switch, or role.
fn is_zmesh_save_class_a(body: &str) -> bool {
    extract_json_bool(body, "enabled").is_some()
        || extract_json_bool(body, "band_2g_disabled").is_some()
        || extract_json_bool(body, "band_5g_disabled").is_some()
        || extract_json_string(body, "arch_mode").is_some()
        || extract_json_string(body, "role").is_some()
        || extract_json_string(body, "ssid").is_some()
        || extract_json_string(body, "encryption").is_some()
        || extract_json_string(body, "passphrase").is_some()
        || extract_json_bool(body, "clear_passphrase") == Some(true)
        || extract_json_string(body, "ssid_5g").is_some()
        || extract_json_string(body, "encryption_5g").is_some()
        || extract_json_string(body, "passphrase_5g").is_some()
        || extract_json_bool(body, "clear_passphrase_5g") == Some(true)
        || extract_json_bool(body, "smart_connect").is_some()
}

fn apply_zmesh_save_tx(
    body: &str,
    sysroot: Option<&Path>,
    live_host: bool,
) -> Result<(SavedMeshSettings, Option<TxCommitResult>), (u16, &'static str, String)> {
    // Keep service.rs helper referenced for parallel-compile compatibility (service.rs is read-only here).
    let _: fn(&str) -> Result<SavedMeshSettings, String> = apply_zmesh_uci_settings_live;

    let lock_path = resolve_in_sysroot(sysroot, crate::domains_net::WIFI7_LOCK_PATH);
    let mut wifi_lock = Some(
        crate::domains_net::try_lock_wifi_write(&lock_path, 250)
            .map_err(|e| (409, "WIFI_BUSY", e))?,
    );
    crate::domains_net::reject_11r_if_mlo_active(sysroot, wants_enable_roam_11r(body))?;

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let existing = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
    let existing_sec = existing
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| existing.first());

    let enabled_opt = extract_json_bool(body, "enabled");
    let req_user_disabled = extract_json_bool(body, "user_disabled");
    let prev_enabled = existing_sec
        .map(|s| s.opt_bool("enabled", false))
        .unwrap_or(false);
    let eff_enabled = enabled_opt.unwrap_or(prev_enabled);
    let prev_arch_mode = current_mesh_arch_mode(sysroot);
    let prev_user_disabled = existing_sec
        .and_then(|s| s.opt("user_disabled"))
        .map(|v| matches!(v, "1" | "true" | "yes" | "on"))
        .unwrap_or_else(|| {
            let zte = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_mesh"));
            zte.iter()
                .find(|s| s.name == "global")
                .map(|s| s.opt_bool("user_disabled", false))
                .unwrap_or(false)
        });
    let arch_mode = if let Some(am) = extract_json_string(body, "arch_mode") {
        if matches!(am.as_str(), "zmesh_hybrid" | "prplmesh") {
            am
        } else {
            return Err((400, "VALIDATION_ERROR", format!("invalid arch_mode: {am}")));
        }
    } else {
        existing_sec
            .and_then(|s| s.opt("arch_mode"))
            .unwrap_or("zmesh_hybrid")
            .to_string()
    };
    if arch_mode == "prplmesh"
        && (eff_enabled || prev_arch_mode != "prplmesh")
        && crate::domains_net::reject_11r_if_mlo_active(sysroot, true).is_err()
    {
        return Err((
            409,
            "MLO_CONFLICT",
            "当前已开启 Wi-Fi 7 MLO (zte_wifi7_mlo)，与 prplMesh EasyMesh 不兼容，请先关闭 MLO 后再切换引擎"
                .to_string(),
        ));
    }

    let prev_role = existing_sec
        .and_then(|s| s.opt("role"))
        .unwrap_or("controller")
        .to_string();
    let role = if let Some(r_raw) = extract_json_string(body, "role") {
        match r_raw.as_str() {
            "controller" | "auto" => "controller".to_string(),
            "agent" => "agent".to_string(),
            _ => return Err((400, "VALIDATION_ERROR", format!("invalid role: {r_raw}"))),
        }
    } else {
        prev_role.clone()
    };
    let role_changed = prev_role != role;

    let backhaul_norm = if let Some(bh_raw) = extract_json_string(body, "backhaul_mode")
        .or_else(|| extract_json_string(body, "backhaul"))
    {
        Some(match bh_raw.as_str() {
            "auto" => "auto",
            "wired" | "ethernet" => "wired",
            "wireless" => "wireless",
            _ => {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("invalid backhaul_mode: {bh_raw}"),
                ))
            }
        })
    } else {
        None
    };
    let backhaul_policy_opt = if let Some(bp_raw) = extract_json_string(body, "backhaul_policy") {
        Some(match bp_raw.as_str() {
            "auto" => "auto",
            "wired" | "ethernet" => "wired",
            "wireless" => "wireless",
            _ => {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("invalid backhaul_policy: {bp_raw}"),
                ))
            }
        })
    } else {
        None
    };
    let band_2g_disabled_opt = extract_json_bool(body, "band_2g_disabled");
    let band_5g_disabled_opt = extract_json_bool(body, "band_5g_disabled");
    let eff_bh_policy = backhaul_policy_opt.unwrap_or_else(|| {
        existing_sec
            .and_then(|s| s.opt("backhaul_policy"))
            .unwrap_or("wired")
    });
    let eff_5g_disabled = band_5g_disabled_opt.unwrap_or_else(|| {
        existing_sec
            .map(|s| s.opt_bool("band_5g_disabled", false))
            .unwrap_or(false)
    });
    validate_no_5g_off_with_wireless_backhaul(eff_enabled, eff_bh_policy, eff_5g_disabled)?;
    if band_2g_disabled_opt == Some(true) || band_5g_disabled_opt == Some(true) {
        let w_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
        if band_2g_disabled_opt == Some(true) {
            check_mlo_band_radio_conflicts(&w_uci, "2g", None, Some(true))?;
        }
        if band_5g_disabled_opt == Some(true) {
            check_mlo_band_radio_conflicts(&w_uci, "5g", None, Some(true))?;
        }
    }

    let existing_ssid = existing_sec
        .and_then(|s| s.opt("ssid"))
        .unwrap_or("")
        .trim()
        .to_string();
    let existing_psk = existing_sec
        .and_then(|s| s.opt("passphrase").or_else(|| s.opt("key")))
        .filter(|k| k.len() >= 8)
        .map(|k| k.to_string());
    let req_ssid = extract_json_string(body, "ssid");
    let req_enc = extract_json_string(body, "encryption");
    let req_psk = extract_json_string(body, "passphrase");
    let clear_psk = extract_json_bool(body, "clear_passphrase") == Some(true);
    let primary_creds = read_primary_wifi_credentials_checked(sysroot)
        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
    let cred_decision = decide_coherent_mesh_cred_update(
        &existing_ssid,
        existing_psk.as_deref(),
        req_ssid.as_deref(),
        req_enc.as_deref(),
        req_psk.as_deref(),
        clear_psk,
        primary_creds.as_ref(),
    )
    .map_err(|e| (400, "VALIDATION_ERROR", e))?;

    let enc5_opt = extract_json_string(body, "encryption_5g");
    let req_psk5 = if enc5_opt.as_deref() != Some("none") {
        extract_json_string(body, "passphrase_5g")
    } else {
        None
    };

    let (write_user_disabled, eff_user_disabled) = compute_user_disabled_update(
        prev_enabled,
        prev_user_disabled,
        enabled_opt,
        req_user_disabled,
        &role,
        role_changed,
    );

    let rssi_5g_opt = extract_json_i64_flex(body, "roam_rssi_5g")
        .or_else(|| extract_json_i64_flex(body, "roam_rssi_threshold"));
    let rssi_2g_opt = extract_json_i64_flex(body, "roam_rssi_2g");
    let guest_ssid_opt = extract_json_string(body, "guest_ssid");
    let guest_key_opt = extract_json_string(body, "guest_key")
        .or_else(|| extract_json_string(body, "guest_passphrase"));
    let iot_ssid_opt = extract_json_string(body, "iot_ssid");
    let iot_key_opt = extract_json_string(body, "iot_key")
        .or_else(|| extract_json_string(body, "iot_passphrase"));
    let acl_mode_opt = extract_json_string(body, "acl_mode");
    let acl_macs_opt =
        parse_and_validate_acl_macs(body).map_err(|e| (400, "VALIDATION_ERROR", e))?;
    let beacon_interval_opt = extract_opt_i64_in_range(body, "beacon_interval", 20, 1000)
        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
    let max_hop_opt = extract_opt_i64_in_range(body, "max_hop", 1, 8)
        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
    let txpower_2g_opt = extract_opt_i64_in_range(body, "txpower_2g", 0, 100)
        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
    let txpower_5g_opt = extract_opt_i64_in_range(body, "txpower_5g", 0, 100)
        .map_err(|e| (400, "VALIDATION_ERROR", e))?;

    let mut zpkg = UciPackage::load_or_empty(root, "zmesh")
        .map_err(|e| (500, "UCI_READ_ERROR", format!("读取 /etc/config/zmesh 失败: {e}")))?;
    zpkg.ensure_named_section("zmesh", "global");
    if let Some(en) = enabled_opt {
        zpkg.set("global", "enabled", if en { "1" } else { "0" });
    }
    if extract_json_string(body, "arch_mode").is_some() {
        zpkg.set("global", "arch_mode", &arch_mode);
    }
    if extract_json_string(body, "role").is_some() {
        zpkg.set("global", "role", &role);
    }
    if let Some(ud) = write_user_disabled {
        zpkg.set("global", "user_disabled", if ud { "1" } else { "0" });
    }
    if let Some(norm) = backhaul_norm {
        zpkg.set("global", "backhaul_mode", norm);
    }
    if let Some(bp) = backhaul_policy_opt {
        zpkg.set("global", "backhaul_policy", bp);
    }
    if let Some(b2) = band_2g_disabled_opt {
        zpkg.set("global", "band_2g_disabled", if b2 { "1" } else { "0" });
    }
    if let Some(b5) = band_5g_disabled_opt {
        zpkg.set("global", "band_5g_disabled", if b5 { "1" } else { "0" });
    }
    for (json_k, opt_k) in [
        ("blind_plug_wan", "blind_plug_wan"),
        ("oem_direct_pair", "oem_direct_pair"),
        ("wps_gate_1905", "wps_gate_1905"),
        ("fttr_auto_enroll", "fttr_auto_enroll"),
        ("fttr_cascade", "fttr_cascade"),
        ("smart_connect", "smart_connect"),
        ("roam_11k", "roam_11k"),
        ("roam_11v", "roam_11v"),
        ("roam_11r", "roam_11r"),
        ("zte_acd", "zte_acd"),
        ("guest_enabled", "guest_enabled"),
        ("iot_enabled", "iot_enabled"),
        ("hidden", "hidden"),
    ] {
        if let Some(v) = extract_json_bool(body, json_k) {
            zpkg.set("global", opt_k, if v { "1" } else { "0" });
        }
    }
    if let Some(ref gs) = guest_ssid_opt {
        zpkg.set("global", "guest_ssid", gs.trim());
    }
    if extract_json_bool(body, "clear_guest_key") == Some(true) {
        zpkg.delete_option("global", "guest_key");
        zpkg.delete_option("global", "guest_passphrase");
    } else if let Some(ref gk) = guest_key_opt {
        if !gk.is_empty() {
            zpkg.set("global", "guest_key", gk);
            zpkg.delete_option("global", "guest_passphrase");
        }
    }
    if let Some(ref is) = iot_ssid_opt {
        zpkg.set("global", "iot_ssid", is.trim());
    }
    if extract_json_bool(body, "clear_iot_key") == Some(true) {
        zpkg.delete_option("global", "iot_key");
        zpkg.delete_option("global", "iot_passphrase");
    } else if let Some(ref ik) = iot_key_opt {
        if !ik.is_empty() {
            zpkg.set("global", "iot_key", ik);
            zpkg.delete_option("global", "iot_passphrase");
        }
    }
    if let Some(ref am) = acl_mode_opt {
        zpkg.set("global", "acl_mode", am);
    }
    if let Some(ref macs) = acl_macs_opt {
        zpkg.delete_option("global", "acl_mac");
        zpkg.delete_option("global", "acl_macs");
        if !macs.is_empty() {
            let refs: Vec<&str> = macs.iter().map(String::as_str).collect();
            zpkg.set_list("global", "acl_mac", &refs);
        }
    }
    if let Some(bi) = beacon_interval_opt {
        zpkg.set("global", "beacon_interval", &bi.to_string());
    }
    if let Some(mh) = max_hop_opt {
        zpkg.set("global", "max_hop", &mh.to_string());
    }
    if let Some(tp2) = txpower_2g_opt {
        zpkg.set("global", "txpower_2g", &tp2.to_string());
    }
    if let Some(tp5) = txpower_5g_opt {
        zpkg.set("global", "txpower_5g", &tp5.to_string());
    }
    if let Some(m11r) = extract_json_string(body, "roam_11r_mode")
        .or_else(|| extract_json_string(body, "roam_11r"))
    {
        if matches!(m11r.as_str(), "auto" | "1" | "0") {
            zpkg.set("global", "roam_11r", &m11r);
        }
    }
    if let Some(rssi) = rssi_5g_opt {
        let val = rssi.clamp(-95, -40).to_string();
        zpkg.set("global", "roam_rssi_threshold", &val);
        zpkg.set("global", "roam_rssi_5g", &val);
    }
    if let Some(rssi2) = rssi_2g_opt {
        zpkg.set("global", "roam_rssi_2g", &rssi2.clamp(-95, -40).to_string());
    }

    let replaced_from_primary =
        matches!(cred_decision, CoherentCredDecision::ReplaceAllFromPrimary(_));
    match cred_decision {
        CoherentCredDecision::ReplaceAllFromPrimary(ref creds) => {
            let zptr = &mut zpkg as *mut UciPackage;
            write_primary_creds_to_zmesh_uci_with(
                creds,
                |k, v| zmesh_pkg_set_kv(unsafe { &mut *zptr }, k, v),
                |k| zmesh_pkg_del_opt(unsafe { &mut *zptr }, k),
                || Ok(()),
            )
            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
        }
        CoherentCredDecision::DropOrphanedSecretOnPlaceholder => {
            zpkg.delete_option("global", "passphrase");
            zpkg.delete_option("global", "key");
        }
        CoherentCredDecision::KeepExistingAndApply {
            ref ssid,
            ref encryption,
            ref passphrase,
        } => {
            if let Some(s) = ssid {
                if !s.is_empty() {
                    zpkg.set("global", "ssid", s);
                }
            }
            if let Some(e) = encryption {
                zpkg.set("global", "encryption", e);
            }
            if let Some(p) = passphrase {
                zpkg.set("global", "passphrase", p);
                zpkg.delete_option("global", "key");
            }
        }
    }

    if !replaced_from_primary {
        let eff_smart_connect = extract_json_bool(body, "smart_connect").unwrap_or_else(|| {
            existing_sec
                .and_then(|s| s.opt("smart_connect"))
                .is_some_and(|v| v == "1")
        });
        let req_ssid5_opt = extract_json_string(body, "ssid_5g");
        let existing_ssid5 = existing_sec.and_then(|s| s.opt("ssid_5g"));
        if req_ssid5_opt.is_none() {
            cleanup_placeholder_ssid5_uci_with(
                eff_smart_connect,
                existing_ssid5,
                None,
                enc5_opt.as_deref(),
                req_psk5.as_deref(),
                |k| zmesh_pkg_del_opt(&mut zpkg, k),
            )
            .map_err(|e| (500, "UCI_APPLY_ERROR", e))?;
        }
        if let Some(ssid5) = req_ssid5_opt {
            let trimmed = ssid5.trim();
            if trimmed.is_empty() {
                zpkg.delete_option("global", "ssid_5g");
            } else if trimmed.len() <= 32 && is_valid_uci_value(trimmed) {
                zpkg.set("global", "ssid_5g", trimmed);
            }
        }
        if let Some(ref enc5) = enc5_opt {
            if enc5.is_empty() {
                zpkg.delete_option("global", "encryption_5g");
            } else if matches!(enc5.as_str(), "none" | "sae-mixed" | "psk2" | "sae" | "sae-compat") {
                zpkg.set("global", "encryption_5g", enc5);
                if enc5 == "none" {
                    zpkg.delete_option("global", "passphrase_5g");
                    zpkg.delete_option("global", "key_5g");
                }
            }
        }
        if enc5_opt.as_deref() != Some("none") {
            if extract_json_bool(body, "clear_passphrase_5g") == Some(true) {
                zpkg.delete_option("global", "passphrase_5g");
                zpkg.delete_option("global", "key_5g");
            } else if let Some(ref psk5) = req_psk5 {
                if !psk5.is_empty() {
                    zpkg.set("global", "passphrase_5g", psk5);
                    zpkg.delete_option("global", "key_5g");
                }
            }
        }
    }

    if let Some(u) = extract_json_string(body, "ubus_user") {
        if !u.is_empty() && u.len() <= 32 && is_valid_uci_value(&u) {
            zpkg.set("global", "ubus_user", &u);
        }
    }
    if extract_json_bool(body, "clear_ubus_pass") == Some(true) {
        zpkg.set("global", "ubus_pass", "");
    } else if let Some(p) = extract_json_string(body, "ubus_pass") {
        if !p.is_empty() && p.len() <= 64 && is_valid_uci_value(&p) {
            zpkg.set("global", "ubus_pass", &p);
        }
    }

    let mut bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci(
            "zmesh",
            "/etc/config/zmesh",
            zpkg.render(),
            0o600,
        ))
        .with_hook(ReloadHook::Zmesh)
        .with_min_confirm_ms(if live_host { DEFAULT_MIN_CONFIRM_MS } else { 0 });

    if write_user_disabled == Some(false)
        && resolve_in_sysroot(sysroot, "/etc/config/zte_mesh").exists()
    {
        if let Ok(mut tmpkg) = UciPackage::load(root, "zte_mesh") {
            tmpkg.ensure_named_section("zte_mesh", "global");
            tmpkg.set("global", "user_disabled", "0");
            bundle = bundle.with_file(TxFileChange::uci(
                "zte_mesh",
                "/etc/config/zte_mesh",
                tmpkg.render(),
                0,
            ));
        }
    }

    let r11r_mode_opt = extract_json_string(body, "roam_11r_mode")
        .or_else(|| extract_json_string(body, "roam_11r"));
    let mut roam_mirrored = false;
    if resolve_in_sysroot(sysroot, "/etc/config/zte_roam").exists()
        && (extract_json_bool(body, "roam_11k").is_some()
            || extract_json_bool(body, "roam_11v").is_some()
            || extract_json_bool(body, "roam_11r").is_some()
            || r11r_mode_opt.is_some()
            || rssi_5g_opt.is_some())
    {
        if let Ok(mut rpkg) = UciPackage::load_or_empty(root, "zte_roam") {
            rpkg.ensure_named_section("roam", "global");
            if let Some(v) = extract_json_bool(body, "roam_11k") {
                rpkg.set("global", "ieee80211k", if v { "1" } else { "0" });
            }
            if let Some(v) = extract_json_bool(body, "roam_11v") {
                rpkg.set("global", "bss_transition", if v { "1" } else { "0" });
                rpkg.delete_option("global", "ieee80211v");
            }
            if let Some(v) = extract_json_bool(body, "roam_11r") {
                rpkg.set("global", "ieee80211r", if v { "1" } else { "0" });
            } else if let Some(ref m) = r11r_mode_opt {
                if matches!(m.as_str(), "1" | "0") {
                    rpkg.set("global", "ieee80211r", m);
                } else if m == "auto" {
                    rpkg.delete_option("global", "ieee80211r");
                }
            }
            if let Some(rssi) = rssi_5g_opt {
                let val = rssi.clamp(-95, -40).to_string();
                rpkg.set("global", "roam_rssi_threshold", &val);
                rpkg.set("global", "roam_rssi_5g", &val);
            }
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "zte_roam",
                    "/etc/config/zte_roam",
                    rpkg.render(),
                    0,
                ))
                .with_hook(ReloadHook::Roaming);
            roam_mirrored = true;
        }
    }

    let defer_local_wifi = should_defer_local_wifi_for_pkg(live_host, &zpkg);
    let mut mutated_wireless_directly = false;
    let class_a = is_zmesh_save_class_a(body);
    if class_a {
        // Snapshot `/etc/config/wireless` (and `/etc/zmesh/local_wifi_orig.json`) into the Class A
        // bundle so 90s rollback atomically restores pre-tx files. When live controller auto-sync
        // is active, do NOT pre-mutate `wpkg` here so `sync-local-wifi` preserves `orig_state` v2.
        let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
        if !defer_local_wifi
            && wireless_path.exists()
            && (band_2g_disabled_opt.is_some() || band_5g_disabled_opt.is_some())
        {
            let w_uci = parse_uci_file(&wireless_path);
            if let Ok(mut wpkg) = UciPackage::load(root, "wireless") {
                if let Some(b2) = band_2g_disabled_opt {
                    for dev in matching_local_wifi_devices(&w_uci, "2g") {
                        wpkg.set(&dev, "disabled", if b2 { "1" } else { "0" });
                    }
                }
                if let Some(b5) = band_5g_disabled_opt {
                    for dev in w_uci
                        .iter()
                        .filter(|s| s.stype == "wifi-device" && wifi_device_band_key(s) == "5g")
                        .map(|s| s.name.clone())
                    {
                        wpkg.set(&dev, "disabled", if b5 { "1" } else { "0" });
                    }
                }
                bundle = bundle.with_file(TxFileChange::uci(
                    "wireless",
                    "/etc/config/wireless",
                    wpkg.render(),
                    0,
                ));
                mutated_wireless_directly = true;
            }
            bundle = snapshot_local_wifi_orig_json(sysroot, bundle);
        } else {
            bundle = snapshot_deferred_local_wifi_files(sysroot, bundle);
        }
        bundle = bundle.with_hook(ReloadHook::Wireless);
    }

    let saved = SavedMeshSettings {
        enabled: enabled_opt,
        prev_enabled,
        user_disabled: eff_user_disabled,
        arch_mode,
        role,
        role_changed,
    };

    let reload_fn = || -> Result<(), String> {
        // Release WIFI7_LOCK_PATH BEFORE invoking sync_zmesh_services_live (which uses
        // with_wifi_lock_best_effort) so daemon reload never self-blocks!
        drop(wifi_lock.take());
        if live_host {
            sync_zmesh_services_live(&saved);
            if defer_local_wifi && !Path::new("/etc/init.d/zmeshd").exists() {
                let _ = crate::live_hw::run_cmd_capture_timeout(SYNC_LOCAL_WIFI_PATH, &[], 8000);
            } else if mutated_wireless_directly {
                spawn_detached("/sbin/wifi", &["reload"]);
            }
            if roam_mirrored && Path::new("/etc/init.d/usteer").exists() {
                spawn_detached("/etc/init.d/usteer", &["reload"]);
            }
            crate::live_hw::invalidate_live_caches_for_pkg("zmesh");
            if class_a {
                crate::live_hw::invalidate_live_caches_for_pkg("wireless");
            }
        }
        Ok(())
    };

    if class_a {
        let tx_res = commit_timed_tx(
            sysroot,
            &bundle,
            validate_zmesh_and_wireless_bundle,
            reload_fn,
        )
        .map_err(|e| e.into_tuple())?;
        Ok((saved, Some(tx_res)))
    } else {
        apply_sync_bundle(sysroot, &bundle, validate_zmesh_bundle, reload_fn)
            .map_err(|e| e.into_tuple())?;
        Ok((saved, None))
    }
}

#[derive(Default)]
struct ParsedRadioReq {
    band: &'static str,
    channel: Option<u16>,
    htmode: Option<String>,
    txpower: Option<i64>,
    power_level: Option<&'static str>,
    disabled: Option<bool>,
    replace: bool,
}

fn parse_and_validate_radio_req(body: &str) -> Result<ParsedRadioReq, String> {
    let band_raw = extract_json_string(body, "band").unwrap_or_default();
    let Some(band) = normalize_subband_arg(&band_raw) else {
        return Err("band must be 2g, 5g, 5gh, or 6g".to_string());
    };
    let replace = extract_opt_bool_strict(body, "replace")?.unwrap_or(false);

    let channel = if let Some(raw_ch) = extract_json_value_raw(body, "channel") {
        if raw_ch == "null" {
            None
        } else if let Some(s) = extract_json_string(body, "channel") {
            let t = s.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("auto") {
                Some(0u16)
            } else {
                let n: u16 = t
                    .parse()
                    .map_err(|_| format!("invalid channel '{t}' for band {band}"))?;
                if !is_valid_channel_for_band(band, n) {
                    return Err(format!("invalid channel {n} for band {band}"));
                }
                Some(n)
            }
        } else if let Some(n) = extract_json_i64_flex(body, "channel") {
            if !(0..=233).contains(&n) || !is_valid_channel_for_band(band, n as u16) {
                return Err(format!("invalid channel {n} for band {band}"));
            }
            Some(n as u16)
        } else {
            return Err(format!("invalid channel for band {band}"));
        }
    } else {
        None
    };

    let mut width_mhz = 0u16;
    let htmode = if let Some(ht_raw) = extract_json_string(body, "htmode") {
        let t = ht_raw.trim();
        if t.is_empty() {
            None
        } else {
            let Some((canon, w)) = parse_and_validate_htmode_for_band(band, t) else {
                return Err(format!("invalid htmode '{t}' for band {band}"));
            };
            width_mhz = w;
            Some(canon)
        }
    } else {
        None
    };

    if let Some(ch) = channel {
        if !is_valid_chan_width_combo(band, ch, width_mhz) {
            return Err(format!(
                "channel {ch} is incompatible with {width_mhz} MHz width on band {band}"
            ));
        }
    }

    let txpower = extract_opt_i64_in_range(body, "txpower", 0, 30)?;
    let power_level = if let Some(pl_raw) = extract_json_string(body, "power_level") {
        let t = pl_raw.trim();
        if t.is_empty() {
            None
        } else {
            Some(
                normalize_power_level(t)
                    .ok_or_else(|| format!("invalid power_level '{t}' (must be high, middle, or low)"))?,
            )
        }
    } else {
        None
    };
    let disabled = extract_opt_bool_strict(body, "disabled")?;

    Ok(ParsedRadioReq {
        band,
        channel,
        htmode,
        txpower,
        power_level,
        disabled,
        replace,
    })
}

fn find_or_create_node_section(zpkg: &mut UciPackage, al_mac_norm: &str) -> String {
    if let Some(sec) = zpkg.sections().iter().find(|s| {
        s.stype == "node"
            && (s
                .get("al_mac")
                .is_some_and(|m| m.trim().eq_ignore_ascii_case(al_mac_norm))
                || s.get("node_id")
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case(al_mac_norm)))
    }) {
        if let Some(name) = sec.name.clone() {
            return name;
        }
    }
    let hex12: String = al_mac_norm
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    let sec_name = format!("node_{hex12}");
    zpkg.ensure_named_section("node", &sec_name);
    zpkg.set(&sec_name, "al_mac", al_mac_norm);
    sec_name
}

fn apply_node_radio_override_to_zmesh_pkg(
    zpkg: &mut UciPackage,
    al_mac_norm: &str,
    req: &ParsedRadioReq,
) {
    let sec = find_or_create_node_section(zpkg, al_mac_norm);
    let b = req.band;
    let k_ch = format!("band_{b}_channel");
    let k_ht = format!("band_{b}_htmode");
    let k_txp = format!("band_{b}_txpower");
    let k_pl = format!("band_{b}_power_level");
    let k_dis = format!("band_{b}_disabled");

    if req.replace {
        for k in [&k_ch, &k_ht, &k_txp, &k_pl, &k_dis] {
            zpkg.delete_option(&sec, k);
        }
    }
    if let Some(ch) = req.channel {
        if ch == 0 {
            zpkg.delete_option(&sec, &k_ch);
        } else {
            zpkg.set(&sec, &k_ch, &ch.to_string());
        }
    }
    if let Some(ref ht) = req.htmode {
        if ht.eq_ignore_ascii_case("auto") {
            zpkg.delete_option(&sec, &k_ht);
        } else {
            zpkg.set(&sec, &k_ht, ht);
        }
    }
    if let Some(txp) = req.txpower {
        zpkg.delete_option(&sec, &k_pl);
        if txp == 0 {
            zpkg.delete_option(&sec, &k_txp);
        } else {
            zpkg.set(&sec, &k_txp, &txp.to_string());
        }
    }
    if let Some(pl) = req.power_level {
        zpkg.delete_option(&sec, &k_txp);
        zpkg.set(&sec, &k_pl, pl);
    }
    if let Some(dis) = req.disabled {
        if dis {
            zpkg.set(&sec, &k_dis, "1");
        } else {
            zpkg.delete_option(&sec, &k_dis);
        }
    }
}

struct NodeMetaLookup {
    proto_id: String,
    backhaul_type: String,
    online: bool,
    name: String,
}

fn lookup_node_meta(sysroot: Option<&Path>, al_mac_norm: &str) -> Option<NodeMetaLookup> {
    let raw = fetch_zmesh_nodes_json(sysroot)?;
    let arr = find_json_array_body(&raw, "nodes")?;
    for obj in split_json_array_objects(arr) {
        let mac = extract_json_string(obj, "al_mac")
            .or_else(|| extract_json_string(obj, "mac"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if mac == al_mac_norm {
            return Some(NodeMetaLookup {
                proto_id: extract_json_string(obj, "proto_id")
                    .or_else(|| extract_json_string(obj, "protocol"))
                    .unwrap_or_default(),
                backhaul_type: extract_json_string(obj, "backhaul_type")
                    .or_else(|| extract_json_string(obj, "backhaul"))
                    .unwrap_or_default(),
                online: extract_json_bool(obj, "online").unwrap_or(false),
                name: extract_json_string(obj, "name").unwrap_or_default(),
            });
        }
    }
    None
}

fn handle_switch_bands_action(
    body: &str,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    live_host: bool,
    has_test_sock: bool,
    request_id: &str,
) -> HttpResponse {
    if current_mesh_arch_mode(sysroot) == "prplmesh" {
        return HttpResponse::error_json(
            409,
            "ENGINE_ACTION_UNSUPPORTED",
            "当前处于 prplMesh EasyMesh 引擎，不支持 ZMesh 全网频段开关",
            request_id,
        );
    }

    let mut req_2g = match extract_opt_bool_strict(body, "band_2g_disabled") {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
    };
    let mut req_5g = match extract_opt_bool_strict(body, "band_5g_disabled") {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
    };
    if let Some(band_raw) = extract_json_string(body, "band") {
        let dis = match extract_opt_bool_strict(body, "disabled") {
            Ok(Some(v)) => v,
            Ok(None) => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "switch_bands with band requires boolean disabled",
                    request_id,
                )
            }
            Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
        };
        match normalize_band_arg(&band_raw) {
            Some("2g") => req_2g = Some(dis),
            Some("5g") => req_5g = Some(dis),
            _ => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "switch_bands band must be 2g or 5g",
                    request_id,
                )
            }
        }
    }
    if req_2g.is_none() && req_5g.is_none() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "switch_bands requires band_2g_disabled, band_5g_disabled, or band + disabled",
            request_id,
        );
    }

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let lock_path = resolve_in_sysroot(sysroot, crate::domains_net::WIFI7_LOCK_PATH);
    let mut wifi_lock = match crate::domains_net::try_lock_wifi_write(&lock_path, 250) {
        Ok(g) => Some(g),
        Err(e) => return HttpResponse::error_json(409, "WIFI_BUSY", &e, request_id),
    };

    let existing = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
    let existing_sec = existing
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| existing.first());
    let eff_enabled = existing_sec
        .map(|s| s.opt_bool("enabled", false))
        .unwrap_or(false);
    let eff_bh_policy = existing_sec
        .and_then(|s| s.opt("backhaul_policy"))
        .unwrap_or("wired");
    let eff_2g_off = req_2g.unwrap_or_else(|| {
        existing_sec
            .map(|s| s.opt_bool("band_2g_disabled", false))
            .unwrap_or(false)
    });
    let eff_5g_off = req_5g.unwrap_or_else(|| {
        existing_sec
            .map(|s| s.opt_bool("band_5g_disabled", false))
            .unwrap_or(false)
    });
    if let Err((st, code, msg)) =
        validate_no_5g_off_with_wireless_backhaul(eff_enabled, eff_bh_policy, eff_5g_off)
    {
        return HttpResponse::error_json(st, code, &msg, request_id);
    }

    let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
    let w_uci = parse_uci_file(&wireless_path);
    if req_2g == Some(true) {
        if let Err((st, code, msg)) =
            check_mlo_band_radio_conflicts(&w_uci, "2g", None, Some(true))
        {
            return HttpResponse::error_json(st, code, &msg, request_id);
        }
    }
    if req_5g == Some(true) {
        if let Err((st, code, msg)) =
            check_mlo_band_radio_conflicts(&w_uci, "5g", None, Some(true))
        {
            return HttpResponse::error_json(st, code, &msg, request_id);
        }
    }

    let mut zpkg = match UciPackage::load_or_empty(root, "zmesh") {
        Ok(p) => p,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("读取 /etc/config/zmesh 失败: {e}"),
                request_id,
            )
        }
    };
    zpkg.ensure_named_section("zmesh", "global");
    if let Some(b2) = req_2g {
        zpkg.set("global", "band_2g_disabled", if b2 { "1" } else { "0" });
    }
    if let Some(b5) = req_5g {
        zpkg.set("global", "band_5g_disabled", if b5 { "1" } else { "0" });
    }

    let defer_local_wifi = should_defer_local_wifi_for_pkg(live_host, &zpkg);
    let mut bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci(
            "zmesh",
            "/etc/config/zmesh",
            zpkg.render(),
            0o600,
        ))
        .with_hook(ReloadHook::Zmesh)
        .with_hook(ReloadHook::Wireless)
        .with_min_confirm_ms(if live_host { DEFAULT_MIN_CONFIRM_MS } else { 0 });

    if defer_local_wifi {
        bundle = snapshot_deferred_local_wifi_files(sysroot, bundle);
    } else {
        if wireless_path.exists() {
            if let Ok(mut wpkg) = UciPackage::load(root, "wireless") {
                if let Some(b2) = req_2g {
                    for dev in matching_local_wifi_devices(&w_uci, "2g") {
                        wpkg.set(&dev, "disabled", if b2 { "1" } else { "0" });
                    }
                }
                if let Some(b5) = req_5g {
                    for dev in w_uci
                        .iter()
                        .filter(|s| s.stype == "wifi-device" && wifi_device_band_key(s) == "5g")
                        .map(|s| s.name.clone())
                    {
                        wpkg.set(&dev, "disabled", if b5 { "1" } else { "0" });
                    }
                }
                bundle = bundle.with_file(TxFileChange::uci(
                    "wireless",
                    "/etc/config/wireless",
                    wpkg.render(),
                    0,
                ));
            }
        }
        bundle = snapshot_local_wifi_orig_json(sysroot, bundle);
    }

    let reload_fn = || -> Result<(), String> {
        // Strict Wave 3 lock discipline: release WIFI7_LOCK_PATH before daemon/wifi reloads.
        drop(wifi_lock.take());
        if live_host {
            let mut zmeshd_reloaded = false;
            if Path::new("/etc/init.d/zmeshd").exists() && Path::new(ZMESH_SOCK_PATH).exists() {
                if let Ok((0, _, _)) = crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/zmeshd",
                    &["reload"],
                    5000,
                ) {
                    zmeshd_reloaded = true;
                }
            }
            if defer_local_wifi {
                if !zmeshd_reloaded {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        SYNC_LOCAL_WIFI_PATH,
                        &[],
                        8000,
                    );
                }
            } else {
                spawn_detached("/sbin/wifi", &["reload"]);
            }
            crate::live_hw::invalidate_live_caches_for_pkg("zmesh");
            crate::live_hw::invalidate_live_caches_for_pkg("wireless");
        }
        Ok(())
    };

    let tx_res = match commit_timed_tx(
        sysroot,
        &bundle,
        validate_zmesh_and_wireless_bundle,
        reload_fn,
    ) {
        Ok(res) => res,
        Err(e) => return e.to_http_response(request_id),
    };

    let mut bands_switched: Vec<&'static str> = Vec::new();
    let mut band_ops: Vec<(&'static str, bool)> = Vec::new();
    if let Some(b2) = req_2g {
        bands_switched.push("2g");
        band_ops.push(("2g", b2));
    }
    if let Some(b5) = req_5g {
        bands_switched.push("5g");
        band_ops.push(("5g", b5));
    }

    let mut remote_dispatched = 0u64;
    let mut warnings: Vec<String> = Vec::new();
    if live_host || has_test_sock {
        if let Some(raw_nodes) = fetch_zmesh_nodes_json(sysroot) {
            if let Some(arr) = find_json_array_body(&raw_nodes, "nodes") {
                for obj in split_json_array_objects(arr) {
                    if !extract_json_bool(obj, "online").unwrap_or(false) {
                        continue;
                    }
                    let proto = extract_json_string(obj, "proto_id")
                        .or_else(|| extract_json_string(obj, "protocol"))
                        .unwrap_or_default();
                    if proto == "zmesh_ext" || proto == "zte_oem" {
                        continue;
                    }
                    let radio_cfg_cap = extract_json_object_raw(obj, "capabilities")
                        .and_then(|c| extract_json_bool(&c, "radio_cfg"))
                        .unwrap_or(false);
                    if !radio_cfg_cap {
                        continue;
                    }
                    let al_mac = extract_json_string(obj, "al_mac")
                        .or_else(|| extract_json_string(obj, "mac"))
                        .unwrap_or_default();
                    if !is_valid_mac_colon(&al_mac) {
                        continue;
                    }
                    let name = extract_json_string(obj, "name")
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| al_mac.clone());
                    let bh = extract_json_string(obj, "backhaul_type")
                        .or_else(|| extract_json_string(obj, "backhaul"))
                        .unwrap_or_default();
                    for &(band, dis) in &band_ops {
                        if dis && !is_wired_or_fiber_backhaul(&bh) {
                            warnings.push(format!(
                                "已跳过非有线回程节点 {name} ({al_mac}) 的 {band} 关闭操作，避免子节点永久失联"
                            ));
                            continue;
                        }
                        let mut pw = JsonWriter::with_capacity(128);
                        pw.begin_obj();
                        pw.kv_str("al_mac", &al_mac);
                        pw.kv_str("action", "radio_cfg");
                        pw.kv_str("band", band);
                        pw.kv_bool("disabled", dis);
                        pw.end_obj();
                        match zmesh_rpc_call(sysroot, "zmesh.node.action", Some(&pw.into_string()), 4000) {
                            Ok(res) if extract_json_bool(&res, "ok").unwrap_or(false) => {
                                remote_dispatched += 1;
                            }
                            Ok(res) => {
                                let err = extract_json_string(&res, "error")
                                    .unwrap_or_else(|| "remote radio_cfg rejected".to_string());
                                warnings.push(format!("节点 {name} ({al_mac}) {band} 切换失败: {err}"));
                            }
                            Err(e) => {
                                warnings.push(format!("节点 {name} ({al_mac}) {band} 切换通信失败: {e}"));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!("zmesh ({action}) committed under 90s auto-rollback transaction"),
    );
    receipt.runtime_applied = false;
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("domain", "mesh");
    w.kv_str("action", action);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", false);
    tx_res.to_json_fields(&mut w);
    w.kv_bool("band_2g_disabled", eff_2g_off);
    w.kv_bool("band_5g_disabled", eff_5g_off);
    w.key_arr("bands_switched");
    for b in &bands_switched {
        w.val_str(b);
    }
    w.end_arr();
    w.kv_u64("remote_dispatched", remote_dispatched);
    w.key_arr("warnings");
    for warn in &warnings {
        w.val_str(warn);
    }
    w.end_arr();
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

fn handle_set_node_radio_action(
    body: &str,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    live_host: bool,
    has_test_sock: bool,
    request_id: &str,
) -> HttpResponse {
    if current_mesh_arch_mode(sysroot) == "prplmesh" {
        return HttpResponse::error_json(
            409,
            "ENGINE_ACTION_UNSUPPORTED",
            "当前处于 prplMesh EasyMesh 引擎，不支持 ZMesh 节点射频设置",
            request_id,
        );
    }

    let al_mac_raw = extract_json_string(body, "al_mac")
        .or_else(|| extract_json_string(body, "mac"))
        .unwrap_or_default();
    let Some(al_mac_norm) = normalize_unicast_mac(&al_mac_raw) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "set_node_radio requires valid al_mac (xx:xx:xx:xx:xx:xx)",
            request_id,
        );
    };
    let parsed = match parse_and_validate_radio_req(body) {
        Ok(p) => p,
        Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
    };
    if !parsed.replace
        && parsed.channel.is_none()
        && parsed.htmode.is_none()
        && parsed.txpower.is_none()
        && parsed.power_level.is_none()
        && parsed.disabled.is_none()
    {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "set_node_radio requires at least one of channel, htmode, txpower, power_level, disabled, or replace=true",
            request_id,
        );
    }

    let local_al_mac = fetch_zmesh_status_json(sysroot)
        .and_then(|s| extract_json_string(&s, "al_mac"))
        .and_then(|m| normalize_unicast_mac(&m));
    let is_local_target = extract_json_bool(body, "is_local") == Some(true)
        || local_al_mac.as_deref() == Some(al_mac_norm.as_str());

    let root = sysroot.unwrap_or_else(|| Path::new("/"));

    if is_local_target {
        let lock_path = resolve_in_sysroot(sysroot, crate::domains_net::WIFI7_LOCK_PATH);
        let mut wifi_lock = match crate::domains_net::try_lock_wifi_write(&lock_path, 250) {
            Ok(g) => Some(g),
            Err(e) => return HttpResponse::error_json(409, "WIFI_BUSY", &e, request_id),
        };
        let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
        let w_uci = parse_uci_file(&wireless_path);
        if let Err((st, code, msg)) = check_mlo_band_radio_conflicts(
            &w_uci,
            parsed.band,
            parsed.htmode.as_deref(),
            parsed.disabled,
        ) {
            return HttpResponse::error_json(st, code, &msg, request_id);
        }

        let mut zpkg = match UciPackage::load_or_empty(root, "zmesh") {
            Ok(p) => p,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "UCI_READ_ERROR",
                    &format!("读取 /etc/config/zmesh 失败: {e}"),
                    request_id,
                )
            }
        };
        zpkg.ensure_named_section("zmesh", "global");
        apply_node_radio_override_to_zmesh_pkg(&mut zpkg, &al_mac_norm, &parsed);

        let defer_local_wifi = should_defer_local_wifi_for_pkg(live_host, &zpkg);
        let mut bundle = TxBundle::new("wireless_core")
            .with_file(TxFileChange::uci(
                "zmesh",
                "/etc/config/zmesh",
                zpkg.render(),
                0o600,
            ))
            .with_hook(ReloadHook::Zmesh)
            .with_hook(ReloadHook::Wireless)
            .with_min_confirm_ms(if live_host { DEFAULT_MIN_CONFIRM_MS } else { 0 });

        if defer_local_wifi {
            bundle = snapshot_deferred_local_wifi_files(sysroot, bundle);
        } else {
            if wireless_path.exists() {
                if let Ok(mut wpkg) = UciPackage::load(root, "wireless") {
                    let (mlo_active, mlo_radios) = active_mlo_state(&w_uci);
                    let base_band = if parsed.band == "5gh" {
                        "5g"
                    } else {
                        parsed.band
                    };
                    let global_band_disabled = zpkg
                        .section_by_name("global")
                        .or_else(|| zpkg.sections().first())
                        .is_some_and(|s| {
                            crate::infra::uci::is_uci_truthy(
                                s.get(&format!("band_{base_band}_disabled")),
                            )
                        });
                    for dev in matching_local_wifi_devices(&w_uci, parsed.band) {
                        if parsed.replace {
                            if parsed.channel.is_none() && !mlo_active {
                                wpkg.set(&dev, "channel", "auto");
                            }
                            if parsed.htmode.is_none() && !mlo_radios.contains(&dev) {
                                wpkg.delete_option(&dev, "htmode");
                            }
                            if parsed.txpower.is_none() {
                                wpkg.delete_option(&dev, "txpower");
                            }
                            if parsed.disabled.is_none() && !global_band_disabled {
                                wpkg.set(&dev, "disabled", "0");
                            }
                        }
                        if let Some(ch) = parsed.channel {
                            wpkg.set(
                                &dev,
                                "channel",
                                &if ch == 0 {
                                    "auto".to_string()
                                } else {
                                    ch.to_string()
                                },
                            );
                        }
                        if let Some(ref ht) = parsed.htmode {
                            if ht.eq_ignore_ascii_case("auto") {
                                if !mlo_radios.contains(&dev) {
                                    wpkg.delete_option(&dev, "htmode");
                                }
                            } else {
                                wpkg.set(&dev, "htmode", ht);
                            }
                        }
                        if let Some(txp) = parsed.txpower {
                            if txp == 0 {
                                wpkg.delete_option(&dev, "txpower");
                            } else {
                                wpkg.set(&dev, "txpower", &txp.to_string());
                            }
                        }
                        if let Some(dis) = parsed.disabled {
                            wpkg.set(&dev, "disabled", if dis { "1" } else { "0" });
                        }
                    }
                    bundle = bundle.with_file(TxFileChange::uci(
                        "wireless",
                        "/etc/config/wireless",
                        wpkg.render(),
                        0,
                    ));
                }
            }
            bundle = snapshot_local_wifi_orig_json(sysroot, bundle);
        }

        let reload_fn = || -> Result<(), String> {
            drop(wifi_lock.take());
            if live_host {
                let mut zmeshd_reloaded = false;
                if Path::new("/etc/init.d/zmeshd").exists() && Path::new(ZMESH_SOCK_PATH).exists() {
                    if let Ok((0, _, _)) = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zmeshd",
                        &["reload"],
                        5000,
                    ) {
                        zmeshd_reloaded = true;
                    }
                }
                if defer_local_wifi {
                    if !zmeshd_reloaded {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            SYNC_LOCAL_WIFI_PATH,
                            &[],
                            8000,
                        );
                    }
                } else {
                    spawn_detached("/sbin/wifi", &["reload"]);
                }
                crate::live_hw::invalidate_live_caches_for_pkg("zmesh");
                crate::live_hw::invalidate_live_caches_for_pkg("wireless");
            }
            Ok(())
        };

        let tx_res = match commit_timed_tx(
            sysroot,
            &bundle,
            validate_zmesh_and_wireless_bundle,
            reload_fn,
        ) {
            Ok(res) => res,
            Err(e) => return e.to_http_response(request_id),
        };

        let mut receipt = build_write_receipt(
            board,
            HwProgrammed::Unknown,
            format!("local controller radio ({}) committed under 90s auto-rollback transaction", parsed.band),
        );
        receipt.runtime_applied = false;
        let mut w = JsonWriter::with_capacity(640);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("domain", "mesh");
        w.kv_str("action", action);
        w.kv_str("al_mac", &al_mac_norm);
        w.kv_str("band", parsed.band);
        w.kv_bool("is_local", true);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", false);
        w.kv_bool("queued", false);
        w.kv_bool("online", true);
        w.kv_bool("remote_dispatched", false);
        tx_res.to_json_fields(&mut w);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // Remote satellite node: non-lockout Class B apply_sync_bundle + RPC dispatch + rollback on RPC error.
    let node_meta = lookup_node_meta(sysroot, &al_mac_norm);
    if parsed.disabled == Some(true) {
        if let Some(ref nm) = node_meta {
            if !is_wired_or_fiber_backhaul(&nm.backhaul_type) {
                let label = if nm.name.trim().is_empty() {
                    al_mac_norm.as_str()
                } else {
                    nm.name.as_str()
                };
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!(
                        "非有线回程子节点 {label} ({al_mac_norm}) 不允许禁用射频，否则将导致子节点永久失联"
                    ),
                    request_id,
                );
            }
        }
    }

    let zmesh_path = resolve_in_sysroot(sysroot, "/etc/config/zmesh");
    let prev_zmesh_bytes = std::fs::read(&zmesh_path).ok();
    let mut zpkg = match UciPackage::load_or_empty(root, "zmesh") {
        Ok(p) => p,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("读取 /etc/config/zmesh 失败: {e}"),
                request_id,
            )
        }
    };
    zpkg.ensure_named_section("zmesh", "global");
    apply_node_radio_override_to_zmesh_pkg(&mut zpkg, &al_mac_norm, &parsed);

    let bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci(
            "zmesh",
            "/etc/config/zmesh",
            zpkg.render(),
            0o600,
        ))
        .with_hook(ReloadHook::Zmesh);
    if let Err(err) = apply_sync_bundle(sysroot, &bundle, validate_zmesh_bundle, || Ok(())) {
        return err.to_http_response(request_id);
    }

    let rollback_zmesh_uci = || {
        let rb = if let Some(ref prev) = prev_zmesh_bytes {
            TxBundle::new("wireless_core").with_file(TxFileChange::file(
                "/etc/config/zmesh",
                prev.clone(),
                0o600,
            ))
        } else {
            TxBundle::new("wireless_core").with_file(TxFileChange::delete(
                "/etc/config/zmesh",
                Some("zmesh".to_string()),
            ))
        };
        let _ = apply_sync_bundle(sysroot, &rb, |_| Ok(()), || Ok(()));
    };

    let proto_id = node_meta
        .as_ref()
        .map(|m| m.proto_id.as_str())
        .unwrap_or("");
    let mut queued = false;
    let mut online = node_meta.as_ref().map(|m| m.online).unwrap_or(false);
    let mut remote_dispatched = false;
    let mut rpc_result: Option<String> = None;

    if live_host || has_test_sock {
        if live_host {
            if let Err(e) = ensure_zmeshd_socket_ready_live(body) {
                rollback_zmesh_uci();
                return HttpResponse::error_json(500, "ZMESH_RPC_ERROR", &e, request_id);
            }
        }
        let only_power = parsed.channel.is_none()
            && parsed.htmode.is_none()
            && parsed.disabled.is_none()
            && !parsed.replace
            && (parsed.txpower.is_some() || parsed.power_level.is_some());
        let rpc_act = if only_power && proto_id != "zmesh_ext" {
            "txpower"
        } else {
            "radio_cfg"
        };
        let send_replace = parsed.replace || proto_id == "zmesh_ext";

        let mut pw = JsonWriter::with_capacity(256);
        pw.begin_obj();
        pw.kv_str("al_mac", &al_mac_norm);
        pw.kv_str("action", rpc_act);
        pw.kv_str("band", parsed.band);
        if send_replace {
            pw.kv_bool("replace", true);
        }
        if let Some(ch) = parsed.channel {
            if ch == 0 {
                pw.kv_str("channel", "auto");
            } else {
                pw.kv_u64("channel", ch as u64);
            }
        }
        if let Some(ref ht) = parsed.htmode {
            pw.kv_str("htmode", ht);
        }
        if let Some(txp) = parsed.txpower {
            pw.kv_i64("txpower", txp);
        }
        if let Some(pl) = parsed.power_level {
            pw.kv_str("power_level", pl);
        }
        if let Some(dis) = parsed.disabled {
            pw.kv_bool("disabled", dis);
        }
        pw.end_obj();

        match zmesh_rpc_call(sysroot, "zmesh.node.action", Some(&pw.into_string()), 5000) {
            Ok(res) => {
                let ok = extract_json_bool(&res, "ok").unwrap_or(false);
                if !ok {
                    rollback_zmesh_uci();
                    let err_msg = extract_json_string(&res, "error")
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "node radio_cfg rejected".to_string());
                    return HttpResponse::error_json(400, "ZMESH_RADIO_REJECTED", &err_msg, request_id);
                }
                queued = extract_json_bool(&res, "queued").unwrap_or(false);
                if let Some(on) = extract_json_bool(&res, "online") {
                    online = on;
                }
                remote_dispatched = true;
                rpc_result = Some(res);
                if live_host {
                    if proto_id == "zmesh_ext"
                        && Path::new("/etc/init.d/zmeshd").exists()
                        && Path::new(ZMESH_SOCK_PATH).exists()
                    {
                        if let Ok(_guard) = SkipLocalSyncGuard::acquire() {
                            let _ = crate::live_hw::run_cmd_capture_timeout(
                                "/etc/init.d/zmeshd",
                                &["reload"],
                                5000,
                            );
                        }
                    }
                    crate::live_hw::invalidate_live_caches_for_pkg("zmesh");
                }
            }
            Err(e) => {
                rollback_zmesh_uci();
                return HttpResponse::error_json(500, "ZMESH_RPC_ERROR", &e, request_id);
            }
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!("remote node {al_mac_norm} radio ({}) updated via Class B sync", parsed.band),
    );
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("domain", "mesh");
    w.kv_str("action", action);
    w.kv_str("al_mac", &al_mac_norm);
    w.kv_str("band", parsed.band);
    w.kv_bool("is_local", false);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", remote_dispatched);
    w.kv_bool("queued", queued);
    w.kv_bool("online", online);
    w.kv_bool("remote_dispatched", remote_dispatched);
    if let Some(ref res) = rpc_result {
        w.kv_raw("rpc_result", res);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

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
        "radio_cfg" | "txpower" => {
            let _ = parse_and_validate_radio_req(body)?;
        }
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
            let target_al_mac = extract_json_string(body, "al_mac")
                .or_else(|| extract_json_string(body, "mac"))
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if let Some(ref mac) = target_al_mac {
                if !is_valid_mac_colon(mac) {
                    return Err("VALIDATION_ERROR:invalid al_mac for sync".to_string());
                }
            }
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
                    let mut zpkg = UciPackage::load_or_empty(Path::new("/"), "zmesh")
                        .map_err(|e| format!("读取 /etc/config/zmesh 失败: {e}"))?;
                    zpkg.ensure_named_section("zmesh", "global");
                    let replaced_from_primary =
                        matches!(decision, CoherentCredDecision::ReplaceAllFromPrimary(_));
                    let clear_orphaned_5g = !eff_smart_connect
                        && ssid5_opt.is_none()
                        && existing_ssid5
                            .is_some_and(|s| !s.trim().is_empty() && is_placeholder_mesh_ssid(s));
                    match decision {
                        CoherentCredDecision::ReplaceAllFromPrimary(ref creds) => {
                            let zptr = &mut zpkg as *mut UciPackage;
                            write_primary_creds_to_zmesh_uci_with(
                                creds,
                                |k, v| zmesh_pkg_set_kv(unsafe { &mut *zptr }, k, v),
                                |k| zmesh_pkg_del_opt(unsafe { &mut *zptr }, k),
                                || Ok(()),
                            )?;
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
                                    zpkg.set("global", "ssid", s);
                                }
                            }
                            if let Some(e) = encryption {
                                zpkg.set("global", "encryption", e);
                            }
                            if let Some(p) = passphrase {
                                zpkg.set("global", "passphrase", p);
                                zpkg.delete_option("global", "key");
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
                            |k| zmesh_pkg_del_opt(&mut zpkg, k),
                        )?;
                    }
                    if let Some(sc) = sc_opt {
                        zpkg.set("global", "smart_connect", if sc { "1" } else { "0" });
                    }
                    if let Some(ref ssid5) = ssid5_opt {
                        if ssid5.len() <= 32 && is_valid_uci_value(ssid5) {
                            zpkg.set("global", "ssid_5g", ssid5);
                        }
                    }
                    if let Some(ref e5) = enc5 {
                        if matches!(e5.as_str(), "none" | "sae-mixed" | "psk2" | "sae" | "sae-compat") {
                            zpkg.set("global", "encryption_5g", e5);
                            if e5 == "none" {
                                zpkg.delete_option("global", "passphrase_5g");
                                zpkg.delete_option("global", "key_5g");
                            }
                        }
                    }
                    if let Some(ref psk5) = explicit_psk5 {
                        zpkg.set("global", "passphrase_5g", psk5);
                        zpkg.delete_option("global", "key_5g");
                    }
                    let bundle = TxBundle::new("wireless_core")
                        .with_file(TxFileChange::uci(
                            "zmesh",
                            "/etc/config/zmesh",
                            zpkg.render(),
                            0o600,
                        ))
                        .with_hook(ReloadHook::Zmesh);
                    apply_sync_bundle(None, &bundle, validate_zmesh_bundle, || Ok(()))
                        .map_err(|e| e.message)?;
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
            if let Some(ref mac) = target_al_mac {
                pw.kv_str("al_mac", mac);
            }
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
                "radio_cfg" | "txpower" => {
                    let parsed = parse_and_validate_radio_req(body)
                        .map_err(|e| format!("VALIDATION_ERROR:{e}"))?;
                    pw.kv_str("band", parsed.band);
                    if parsed.replace {
                        pw.kv_bool("replace", true);
                    }
                    if let Some(ch) = parsed.channel {
                        if ch == 0 {
                            pw.kv_str("channel", "auto");
                        } else {
                            pw.kv_u64("channel", ch as u64);
                        }
                    }
                    if let Some(ref ht) = parsed.htmode {
                        pw.kv_str("htmode", ht);
                    }
                    if let Some(txp) = parsed.txpower {
                        pw.kv_i64("txpower", txp);
                    }
                    if let Some(pl) = parsed.power_level {
                        pw.kv_str("power_level", pl);
                    }
                    if let Some(dis) = parsed.disabled {
                        pw.kv_bool("disabled", dis);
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
            | "switch_bands"
            | "band_switch"
            | "set_node_radio"
            | "save_node_radio"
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

    if matches!(action.as_str(), "switch_bands" | "band_switch") {
        let live_host = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
        let has_test_sock = sysroot
            .map(|r| r.join(ZMESH_SOCK_PATH.trim_start_matches('/')).exists())
            .unwrap_or(false);
        return handle_switch_bands_action(
            body,
            &action,
            sysroot,
            board,
            live_host,
            has_test_sock,
            request_id,
        );
    }

    if matches!(action.as_str(), "set_node_radio" | "save_node_radio") {
        let live_host = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
        let has_test_sock = sysroot
            .map(|r| r.join(ZMESH_SOCK_PATH.trim_start_matches('/')).exists())
            .unwrap_or(false);
        return handle_set_node_radio_action(
            body,
            &action,
            sysroot,
            board,
            live_host,
            has_test_sock,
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
        let mut rw = JsonWriter::with_capacity(256 + rooms.len() * 48);
        rw.begin_obj();
        rw.key_obj("rooms");
        for (mac, label) in &rooms {
            rw.kv_str(mac, label);
        }
        rw.end_obj();
        rw.end_obj();
        let rooms_bundle = TxBundle::new("wireless_core").with_file(TxFileChange::file(
            MESH_ROOMS_REL_PATH,
            rw.into_string().into_bytes(),
            0o644,
        ));
        if let Err(err) = apply_sync_bundle(sysroot, &rooms_bundle, |_| Ok(()), || Ok(())) {
            return err.to_http_response(request_id);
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

    let live_host = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
    let has_sysroot_zmesh = sysroot.is_some_and(|r| r.join("etc/config/zmesh").exists());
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
    let mut tx_commit: Option<TxCommitResult> = None;
    let mut rpc_result: Option<String> = None;

    if action == "save" && (live_host || has_sysroot_zmesh) {
        match apply_zmesh_save_tx(body, sysroot, live_host) {
            Ok((_saved, tx_res)) => {
                applied_live = live_host && tx_res.is_none();
                tx_commit = tx_res;
            }
            Err((status, code, msg)) => {
                return HttpResponse::error_json(status, code, &msg, request_id);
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

    if action == "save" {
        // Already committed above via `apply_zmesh_save_tx` when `live_host || has_sysroot_zmesh`.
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

    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        if tx_commit.is_some() {
            format!("zmesh ({action}) committed under 90s auto-rollback transaction")
        } else if applied_live {
            format!("zmesh ({action}) executed cleanly")
        } else {
            format!("zmesh ({action}) staged (offline sysroot)")
        },
    );
    if tx_commit.is_some() {
        receipt.runtime_applied = false;
    }
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("domain", "mesh");
    w.kv_str("action", &action);
    w.kv_bool("saved", action != "frames_dump");
    w.kv_bool("applied_live", applied_live);
    if let Some(ref tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }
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
        if let Some(q_cnt) = extract_json_u64(res, "queued") {
            w.kv_u64("queued", q_cnt);
        } else if let Some(q_bool) = extract_json_bool(res, "queued") {
            w.kv_bool("queued", q_bool);
        }
        if let Some(na) = extract_json_u64(res, "not_admitted") {
            w.kv_u64("not_admitted", na);
        }
        if let Some(on) = extract_json_bool(res, "online") {
            w.kv_bool("online", on);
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

#[cfg(test)]
mod wave3_tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn mk_tmp(tag: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ferro_w3_zmesh_{tag}_{}_{}",
            std::process::id(),
            ns
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("tx_state")).unwrap();
        dir
    }

    fn mk_post(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/wireless/mesh".to_string(),
            path: "/api/wireless/mesh".to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn wave3_zmesh_class_a_primary_creds_vs_class_b_rssi_and_node_room() {
        let sr = mk_tmp("tx");
        let tx_dir = sr.join("tx_state");
        let board = BoardCapabilities::detect(Some(&sr));

        let orig_zmesh = concat!(
            "config zmesh 'global'\n",
            "\toption enabled '1'\n",
            "\toption arch_mode 'zmesh_hybrid'\n",
            "\toption role 'controller'\n",
            "\toption ssid 'HomeMesh'\n",
            "\toption encryption 'sae-mixed'\n",
            "\toption passphrase 'MeshPassword123'\n",
            "\toption roam_rssi_5g '-72'\n",
        );
        let orig_wireless = concat!(
            "config wifi-device 'radio0'\n",
            "\toption band '2g'\n",
            "\toption channel '6'\n",
            "\toption htmode 'EHT40'\n\n",
            "config wifi-iface 'default_radio0'\n",
            "\toption device 'radio0'\n",
            "\toption mode 'ap'\n",
            "\toption network 'lan'\n",
            "\toption ssid 'HomeMesh'\n",
            "\toption encryption 'sae-mixed'\n",
            "\toption key 'MeshPassword123'\n",
        );
        fs::write(sr.join("etc/config/zmesh"), orig_zmesh).unwrap();
        fs::write(sr.join("etc/config/wireless"), orig_wireless).unwrap();

        // 1. Pre-commit rejection on placeholder SSID: 0 disk writes
        let bad = handle_wireless_mesh_post(
            &mk_post(r#"{"action":"save","ssid":"ZMesh","passphrase":"MeshPassword999"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "zm-bad",
        );
        assert_eq!(bad.status, 400);
        assert_eq!(fs::read_to_string(sr.join("etc/config/zmesh")).unwrap(), orig_zmesh);
        assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());

        // 2. RSSI-only save -> Class B apply_sync_bundle (zero 90s tx manifest)
        let rssi_resp = handle_wireless_mesh_post(
            &mk_post(r#"{"action":"save","roam_rssi_5g":-75,"roam_rssi_2g":-80}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "zm-rssi",
        );
        assert_eq!(rssi_resp.status, 200, "{}", String::from_utf8_lossy(&rssi_resp.body));
        let rssi_body = String::from_utf8_lossy(&rssi_resp.body);
        assert!(!rssi_body.contains("\"tx_id\""), "RSSI-only must be Class B: {rssi_body}");
        assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
        let after_rssi = fs::read_to_string(sr.join("etc/config/zmesh")).unwrap();
        assert!(after_rssi.contains("'-75'"));

        // 3. set_node_room -> Class B apply_sync_bundle (zero 90s tx manifest)
        let room_resp = handle_wireless_mesh_post(
            &mk_post(r#"{"action":"set_node_room","al_mac":"aa:bb:cc:dd:ee:01","room":"LivingRoom"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "zm-room",
        );
        assert_eq!(room_resp.status, 200, "{}", String::from_utf8_lossy(&room_resp.body));
        assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
        assert_eq!(load_mesh_rooms(Some(&sr)).get("aa:bb:cc:dd:ee:01").map(String::as_str), Some("LivingRoom"));

        // 4. Primary AP creds / enable change -> Class A commit_timed_tx bundling zmesh + wireless;
        //    rollback restores BOTH zmesh and wireless atomically!
        let pri_resp = handle_wireless_mesh_post(
            &mk_post(r#"{"action":"save","enabled":true,"ssid":"HomeMesh-New","passphrase":"NewMeshPass888"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "zm-pri",
        );
        assert_eq!(pri_resp.status, 200, "{}", String::from_utf8_lossy(&pri_resp.body));
        let pri_body = String::from_utf8_lossy(&pri_resp.body);
        assert!(pri_body.contains("\"tx_id\":\"tx-"), "primary save must be Class A: {pri_body}");
        assert!(pri_body.contains("\"tx\":{\"id\":\"tx-"), "nested tx required: {pri_body}");
        assert!(fs::read_to_string(sr.join("etc/config/zmesh")).unwrap().contains("HomeMesh-New"));

        // Simulate zmeshd mutating /etc/config/wireless during reload, then rollback -> restores BOTH!
        fs::write(sr.join("etc/config/wireless"), format!("{orig_wireless}# mutated-by-zmeshd\n")).unwrap();
        let tx_id = extract_json_string(&pri_body, "tx_id").unwrap();
        crate::infra::tx::rollback_tx(Some(&sr), Some(&tx_id), None).unwrap();
        assert_eq!(fs::read_to_string(sr.join("etc/config/zmesh")).unwrap(), after_rssi);
        assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), orig_wireless);

        let _ = fs::remove_dir_all(&sr);
    }
}
