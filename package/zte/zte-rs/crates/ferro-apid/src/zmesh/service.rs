// SPDX-License-Identifier: GPL-2.0-only
//! ZMesh/prplMesh engine selection, local-sync guard, UCI writer, and service lifecycle.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use crate::domains_net::{
    extract_json_i64_flex, is_valid_uci_value, parse_uci_file, run_uci, run_uci_quiet,
    run_uci_set_kv, spawn_detached,
};
use crate::http::{extract_json_bool, extract_json_string};
use crate::snapshot::resolve_in_sysroot;

use super::creds::{
    cleanup_placeholder_ssid5_uci_with, decide_coherent_mesh_cred_update,
    is_placeholder_mesh_ssid, read_primary_wifi_credentials,
    read_primary_wifi_credentials_checked, uci_delete_optional,
    write_primary_creds_to_zmesh_uci, CoherentCredDecision, PrimaryWifiCreds,
};
use super::rpc::{
    chmod_0600_quiet, extract_opt_i64_in_range, is_proc_running, parse_and_validate_acl_macs,
    with_wifi_lock_best_effort, zmesh_rpc_call, ZMESH_SOCK_PATH,
};

pub(crate) fn is_zmeshd_active_engine() -> bool {
    current_mesh_arch_mode(None) != "prplmesh"
}

pub(super) fn current_mesh_arch_mode(sysroot: Option<&Path>) -> String {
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

pub(super) const ZMESH_SKIP_LOCAL_SYNC_PATH: &str = "/var/run/zmesh/skip_local_sync";
pub(super) static ZMESH_SKIP_SYNC_LOCK: Mutex<()> = Mutex::new(());

pub(super) struct SkipLocalSyncGuard<'a> {
    _lock: std::sync::MutexGuard<'a, ()>,
    path: PathBuf,
}

impl<'a> SkipLocalSyncGuard<'a> {
    pub(super) fn acquire() -> Result<Self, String> {
        Self::acquire_at(Path::new(ZMESH_SKIP_LOCAL_SYNC_PATH))
    }

    pub(super) fn acquire_at(path: &Path) -> Result<Self, String> {
        let lock = ZMESH_SKIP_SYNC_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "create skip_local_sync dir failed ({}): {e}",
                        parent.display()
                    )
                })?;
            }
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(path)
            .map_err(|e| format!("open skip_local_sync marker failed ({}): {e}", path.display()))?;
        if let Err(e) = file
            .write_all(b"1\n")
            .and_then(|_| file.flush())
            .and_then(|_| file.sync_all())
        {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(format!(
                "write skip_local_sync marker failed ({}): {e}",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(path);
                return Err(format!(
                    "chmod skip_local_sync marker failed ({}): {e}",
                    path.display()
                ));
            }
        }
        Ok(Self {
            _lock: lock,
            path: path.to_path_buf(),
        })
    }
}

impl Drop for SkipLocalSyncGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) struct SavedMeshSettings {
    pub(super) enabled: Option<bool>,
    pub(super) prev_enabled: bool,
    pub(super) user_disabled: bool,
    pub(super) arch_mode: String,
    pub(super) role: String,
    pub(super) role_changed: bool,
}

pub(super) fn compute_user_disabled_update(
    prev_enabled: bool,
    prev_user_disabled: bool,
    enabled_opt: Option<bool>,
    req_user_disabled: Option<bool>,
    role: &str,
    role_changed: bool,
) -> (Option<bool>, bool) {
    if req_user_disabled == Some(true) {
        (Some(true), true)
    } else if enabled_opt == Some(true) || (role_changed && role == "agent") {
        (Some(false), false)
    } else if prev_enabled && enabled_opt == Some(false) && role == "agent" {
        (Some(true), true)
    } else {
        (None, prev_user_disabled)
    }
}

pub(super) fn should_stop_zmesh_agent_when_disabled(saved: &SavedMeshSettings) -> bool {
    if saved.role != "agent" {
        return true;
    }
    saved.user_disabled || (saved.prev_enabled && saved.enabled == Some(false))
}

pub(super) fn wants_enable_roam_11r(body: &str) -> bool {
    if extract_json_bool(body, "roam_11r") == Some(true) {
        return true;
    }
    extract_json_string(body, "roam_11r_mode")
        .or_else(|| extract_json_string(body, "roam_11r"))
        .is_some_and(|m| {
            matches!(
                m.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

thread_local! {
    static SKIP_NEXT_SYNC_IN_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn is_active_prplmesh_agent_in_uci_path(path: &Path) -> bool {
    let prpl_uci = parse_uci_file(path);
    prpl_uci
        .iter()
        .find(|s| s.name == "config")
        .or_else(|| prpl_uci.first())
        .is_some_and(|s| {
            s.opt_bool("enabled", false) && s.opt("management_mode") == Some("Multi-AP-Agent")
        })
}

fn should_restore_lan_dhcp_from_prev_state(
    prev_enabled: bool,
    prev_arch_mode: &str,
    prev_role: &str,
    prpl_path: &Path,
) -> bool {
    (prev_enabled && prev_arch_mode == "prplmesh" && prev_role == "agent")
        || is_active_prplmesh_agent_in_uci_path(prpl_path)
}

fn is_prplmesh_agent_in_uci() -> bool {
    is_active_prplmesh_agent_in_uci_path(Path::new("/etc/config/prplmesh"))
}

fn restore_lan_dhcp_after_prpl_agent() {
    if !Path::new("/etc/config/dhcp").exists() {
        return;
    }
    let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
    let lan_ignored = dhcp_uci
        .iter()
        .find(|s| s.stype == "dhcp" && s.name == "lan")
        .is_some_and(|s| s.opt_bool("ignore", false));
    if !lan_ignored {
        return;
    }
    let _ = run_uci_set_kv("dhcp.lan.ignore", "0");
    if run_uci(&["commit", "dhcp"]).is_ok() && Path::new("/etc/init.d/dnsmasq").exists() {
        spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    }
}

pub(super) fn apply_zmesh_uci_settings_live(body: &str) -> Result<SavedMeshSettings, String> {
    SKIP_NEXT_SYNC_IN_THREAD.with(|f| f.set(false));
    let (saved, prev_was_prpl_agent) = {
        // Hold shared cross-process Wi-Fi lock across the full read -> plan -> commit cycle;
        // dropped automatically before `sync_zmesh_services_live_checked` invokes init scripts.
        let _wifi_lock = crate::domains_net::try_lock_wifi_write(
            Path::new(crate::domains_net::WIFI7_LOCK_PATH),
            250,
        )
        .map_err(|e| format!("WIFI_BUSY:{e}"))?;
        crate::domains_net::reject_11r_if_mlo_active(None, wants_enable_roam_11r(body))
            .map_err(|(_, code, msg)| format!("{code}:{msg}"))?;

        let existing = parse_uci_file(Path::new("/etc/config/zmesh"));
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
        let prev_arch_mode = current_mesh_arch_mode(None);
        let prev_user_disabled = existing_sec
            .and_then(|s| s.opt("user_disabled"))
            .map(|v| matches!(v, "1" | "true" | "yes" | "on"))
            .unwrap_or_else(|| {
                let zte = parse_uci_file(Path::new("/etc/config/zte_mesh"));
                zte.iter()
                    .find(|s| s.name == "global")
                    .map(|s| s.opt_bool("user_disabled", false))
                    .unwrap_or(false)
            });
        let arch_mode = if let Some(am) = extract_json_string(body, "arch_mode") {
            if matches!(am.as_str(), "zmesh_hybrid" | "prplmesh") {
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
        // Reject switching into or enabling prplMesh while managed Wi-Fi 7 MLO (zte_wifi7_mlo) is active.
        if arch_mode == "prplmesh"
            && (eff_enabled || prev_arch_mode != "prplmesh")
            && crate::domains_net::reject_11r_if_mlo_active(None, true).is_err()
        {
            return Err(
                "MLO_CONFLICT:当前已开启 Wi-Fi 7 MLO (zte_wifi7_mlo)，与 prplMesh EasyMesh 不兼容，请先关闭 MLO 后再切换引擎"
                    .to_string(),
            );
        }

        let prev_role = existing_sec
            .and_then(|s| s.opt("role"))
            .unwrap_or("controller")
            .to_string();
        let prev_was_prpl_agent = should_restore_lan_dhcp_from_prev_state(
            prev_enabled,
            &prev_arch_mode,
            &prev_role,
            Path::new("/etc/config/prplmesh"),
        );
    let role = if let Some(r_raw) = extract_json_string(body, "role") {
        match r_raw.as_str() {
            "controller" | "auto" => "controller".to_string(),
            "agent" => "agent".to_string(),
            _ => return Err(format!("invalid role: {r_raw}")),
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
            _ => return Err(format!("invalid backhaul_mode: {bh_raw}")),
        })
    } else {
        None
    };
    let backhaul_policy_opt = if let Some(bp_raw) = extract_json_string(body, "backhaul_policy") {
        Some(match bp_raw.as_str() {
            "auto" => "auto",
            "wired" | "ethernet" => "wired",
            "wireless" => "wireless",
            _ => return Err(format!("invalid backhaul_policy: {bp_raw}")),
        })
    } else {
        None
    };
    let band_2g_disabled_opt = extract_json_bool(body, "band_2g_disabled");
    let band_5g_disabled_opt = extract_json_bool(body, "band_5g_disabled");
    let eff_bh_policy = backhaul_policy_opt
        .unwrap_or_else(|| existing_sec.and_then(|s| s.opt("backhaul_policy")).unwrap_or("wired"));
    let eff_5g_disabled = band_5g_disabled_opt
        .unwrap_or_else(|| existing_sec.map(|s| s.opt_bool("band_5g_disabled", false)).unwrap_or(false));
    if eff_enabled && eff_5g_disabled && matches!(eff_bh_policy, "auto" | "wireless") {
        return Err(
            "无线回程开启时不允许全网关闭 5G 频段，否则将导致无线子节点永久失联".to_string(),
        );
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
    let primary_creds = read_primary_wifi_credentials_checked(None)?;
    let cred_decision = decide_coherent_mesh_cred_update(
        &existing_ssid,
        existing_psk.as_deref(),
        req_ssid.as_deref(),
        req_enc.as_deref(),
        req_psk.as_deref(),
        clear_psk,
        primary_creds.as_ref(),
    )?;

    if let Some(ssid5) = extract_json_string(body, "ssid_5g") {
        let trimmed = ssid5.trim();
        if !trimmed.is_empty() && (trimmed.len() > 32 || !is_valid_uci_value(trimmed)) {
            return Err("ssid_5g must be <= 32 bytes with no control characters".to_string());
        }
        if !trimmed.is_empty() && is_placeholder_mesh_ssid(trimmed) {
            return Err(
                "不能使用占位 5G SSID（ZMesh/ZWRT）保存或下发 Wi-Fi 凭据，请填写实际 SSID 或留空以自动继承"
                    .to_string(),
            );
        }
    }

    let enc5_opt = extract_json_string(body, "encryption_5g");
    let req_psk5 = if enc5_opt.as_deref() != Some("none") {
        extract_json_string(body, "passphrase_5g")
    } else {
        None
    };
    if let Some(ref psk5) = req_psk5 {
        if !psk5.is_empty() && (psk5.len() < 8 || psk5.len() > 63 || !is_valid_uci_value(psk5)) {
            return Err("5G 独立 Mesh 同步密码长度必须为 8 至 63 字节".to_string());
        }
    }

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
    if let Some(ref gs) = guest_ssid_opt {
        let t = gs.trim();
        if !t.is_empty() && (t.len() > 32 || !is_valid_uci_value(t)) {
            return Err("guest_ssid must be <= 32 bytes with no control characters".to_string());
        }
    }
    let guest_key_opt = extract_json_string(body, "guest_key")
        .or_else(|| extract_json_string(body, "guest_passphrase"));
    if let Some(ref gk) = guest_key_opt {
        if !gk.is_empty() && (gk.len() < 8 || gk.len() > 63 || !is_valid_uci_value(gk)) {
            return Err("访客 Wi-Fi 密码长度必须为 8 至 63 字节".to_string());
        }
    }
    let iot_ssid_opt = extract_json_string(body, "iot_ssid");
    if let Some(ref is) = iot_ssid_opt {
        let t = is.trim();
        if !t.is_empty() && (t.len() > 32 || !is_valid_uci_value(t)) {
            return Err("iot_ssid must be <= 32 bytes with no control characters".to_string());
        }
    }
    let iot_key_opt = extract_json_string(body, "iot_key")
        .or_else(|| extract_json_string(body, "iot_passphrase"));
    if let Some(ref ik) = iot_key_opt {
        if !ik.is_empty() && (ik.len() < 8 || ik.len() > 63 || !is_valid_uci_value(ik)) {
            return Err("IoT Wi-Fi 密码长度必须为 8 至 63 字节".to_string());
        }
    }
    let acl_mode_opt = extract_json_string(body, "acl_mode");
    if let Some(ref am) = acl_mode_opt {
        if !matches!(am.as_str(), "disabled" | "allow" | "deny") {
            return Err(format!("invalid acl_mode: {am}"));
        }
    }
    let acl_macs_opt = parse_and_validate_acl_macs(body)?;
    let beacon_interval_opt = extract_opt_i64_in_range(body, "beacon_interval", 20, 1000)?;
    let max_hop_opt = extract_opt_i64_in_range(body, "max_hop", 1, 8)?;
    let txpower_2g_opt = extract_opt_i64_in_range(body, "txpower_2g", 0, 100)?;
    let txpower_5g_opt = extract_opt_i64_in_range(body, "txpower_5g", 0, 100)?;

    let uci_res = (|| -> Result<(), String> {
        run_uci_set_kv("zmesh.global", "zmesh")?;
        if let Some(en) = enabled_opt {
            run_uci_set_kv("zmesh.global.enabled", if en { "1" } else { "0" })?;
        }
        if extract_json_string(body, "arch_mode").is_some() {
            run_uci_set_kv("zmesh.global.arch_mode", &arch_mode)?;
        }
        if extract_json_string(body, "role").is_some() {
            run_uci_set_kv("zmesh.global.role", &role)?;
        }
        // P1-F: Only update user_disabled on explicit disable/enable or role transition to agent;
        // preserve user_disabled=0 when already disabled standby agent saves unrelated parameters.
        if let Some(ud) = write_user_disabled {
            run_uci_set_kv("zmesh.global.user_disabled", if ud { "1" } else { "0" })?;
        }
        if let Some(norm) = backhaul_norm {
            run_uci_set_kv("zmesh.global.backhaul_mode", norm)?;
        }
        if let Some(bp) = backhaul_policy_opt {
            run_uci_set_kv("zmesh.global.backhaul_policy", bp)?;
        }
        if let Some(b2) = band_2g_disabled_opt {
            run_uci_set_kv("zmesh.global.band_2g_disabled", if b2 { "1" } else { "0" })?;
        }
        if let Some(b5) = band_5g_disabled_opt {
            run_uci_set_kv("zmesh.global.band_5g_disabled", if b5 { "1" } else { "0" })?;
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
            ("zte_acd", "zmesh.global.zte_acd"),
            ("guest_enabled", "zmesh.global.guest_enabled"),
            ("iot_enabled", "zmesh.global.iot_enabled"),
            ("hidden", "zmesh.global.hidden"),
        ] {
            if let Some(v) = extract_json_bool(body, json_k) {
                run_uci_set_kv(uci_k, if v { "1" } else { "0" })?;
            }
        }
        if let Some(ref gs) = guest_ssid_opt {
            run_uci_set_kv("zmesh.global.guest_ssid", gs.trim())?;
        }
        if extract_json_bool(body, "clear_guest_key") == Some(true) {
            uci_delete_optional("zmesh.global.guest_key")?;
            uci_delete_optional("zmesh.global.guest_passphrase")?;
        } else if let Some(ref gk) = guest_key_opt {
            if !gk.is_empty() {
                run_uci_set_kv("zmesh.global.guest_key", gk)?;
                uci_delete_optional("zmesh.global.guest_passphrase")?;
            }
        }
        if let Some(ref is) = iot_ssid_opt {
            run_uci_set_kv("zmesh.global.iot_ssid", is.trim())?;
        }
        if extract_json_bool(body, "clear_iot_key") == Some(true) {
            uci_delete_optional("zmesh.global.iot_key")?;
            uci_delete_optional("zmesh.global.iot_passphrase")?;
        } else if let Some(ref ik) = iot_key_opt {
            if !ik.is_empty() {
                run_uci_set_kv("zmesh.global.iot_key", ik)?;
                uci_delete_optional("zmesh.global.iot_passphrase")?;
            }
        }
        if let Some(ref am) = acl_mode_opt {
            run_uci_set_kv("zmesh.global.acl_mode", am)?;
        }
        if let Some(ref macs) = acl_macs_opt {
            uci_delete_optional("zmesh.global.acl_mac")?;
            uci_delete_optional("zmesh.global.acl_macs")?;
            for mac in macs {
                let arg = format!("zmesh.global.acl_mac={mac}");
                run_uci(&["add_list", &arg])?;
            }
        }
        if let Some(bi) = beacon_interval_opt {
            run_uci_set_kv("zmesh.global.beacon_interval", &bi.to_string())?;
        }
        if let Some(mh) = max_hop_opt {
            run_uci_set_kv("zmesh.global.max_hop", &mh.to_string())?;
        }
        if let Some(tp2) = txpower_2g_opt {
            run_uci_set_kv("zmesh.global.txpower_2g", &tp2.to_string())?;
        }
        if let Some(tp5) = txpower_5g_opt {
            run_uci_set_kv("zmesh.global.txpower_5g", &tp5.to_string())?;
        }
        if let Some(m11r) = extract_json_string(body, "roam_11r_mode")
            .or_else(|| extract_json_string(body, "roam_11r"))
        {
            if matches!(m11r.as_str(), "auto" | "1" | "0") {
                run_uci_set_kv("zmesh.global.roam_11r", &m11r)?;
            }
        }

        if let Some(rssi) = rssi_5g_opt {
            let clamped = rssi.clamp(-95, -40);
            let val = clamped.to_string();
            run_uci_set_kv("zmesh.global.roam_rssi_threshold", &val)?;
            run_uci_set_kv("zmesh.global.roam_rssi_5g", &val)?;
        }
        if let Some(rssi2) = rssi_2g_opt {
            let clamped = rssi2.clamp(-95, -40);
            run_uci_set_kv("zmesh.global.roam_rssi_2g", &clamped.to_string())?;
        }

        let replaced_from_primary =
            matches!(cred_decision, CoherentCredDecision::ReplaceAllFromPrimary(_));
        match cred_decision {
            CoherentCredDecision::ReplaceAllFromPrimary(ref creds) => {
                write_primary_creds_to_zmesh_uci(creds)?;
            }
            CoherentCredDecision::DropOrphanedSecretOnPlaceholder => {
                uci_delete_optional("zmesh.global.passphrase")?;
                uci_delete_optional("zmesh.global.key")?;
            }
            CoherentCredDecision::KeepExistingAndApply {
                ref ssid,
                ref encryption,
                ref passphrase,
            } => {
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
                    uci_delete_optional,
                )?;
            }
            if let Some(ssid5) = req_ssid5_opt {
                let trimmed = ssid5.trim();
                if trimmed.is_empty() {
                    uci_delete_optional("zmesh.global.ssid_5g")?;
                } else if trimmed.len() <= 32 && is_valid_uci_value(trimmed) {
                    run_uci_set_kv("zmesh.global.ssid_5g", trimmed)?;
                }
            }
            if let Some(ref enc5) = enc5_opt {
                if enc5.is_empty() {
                    uci_delete_optional("zmesh.global.encryption_5g")?;
                } else if matches!(enc5.as_str(), "none" | "sae-mixed" | "psk2" | "sae" | "sae-compat") {
                    run_uci_set_kv("zmesh.global.encryption_5g", enc5)?;
                    if enc5 == "none" {
                        uci_delete_optional("zmesh.global.passphrase_5g")?;
                        uci_delete_optional("zmesh.global.key_5g")?;
                    }
                }
            }
            if enc5_opt.as_deref() != Some("none") {
                if extract_json_bool(body, "clear_passphrase_5g") == Some(true) {
                    uci_delete_optional("zmesh.global.passphrase_5g")?;
                    uci_delete_optional("zmesh.global.key_5g")?;
                } else if let Some(ref psk5) = req_psk5 {
                    if !psk5.is_empty() {
                        run_uci_set_kv("zmesh.global.passphrase_5g", psk5)?;
                        uci_delete_optional("zmesh.global.key_5g")?;
                    }
                }
            }
        }

        if let Some(u) = extract_json_string(body, "ubus_user") {
            if !u.is_empty() && u.len() <= 32 && is_valid_uci_value(&u) {
                run_uci_set_kv("zmesh.global.ubus_user", &u)?;
            }
        }
        if extract_json_bool(body, "clear_ubus_pass") == Some(true) {
            run_uci_set_kv("zmesh.global.ubus_pass", "")?;
        } else if let Some(p) = extract_json_string(body, "ubus_pass") {
            if !p.is_empty() && p.len() <= 64 && is_valid_uci_value(&p) {
                run_uci_set_kv("zmesh.global.ubus_pass", &p)?;
            }
        }

        run_uci(&["commit", "zmesh"])?;
        Ok(())
    })();
    if let Err(e) = uci_res {
        let _ = run_uci(&["revert", "zmesh"]);
        return Err(e);
    }
    chmod_0600_quiet(Path::new("/etc/config/zmesh"));

    if write_user_disabled == Some(false) && Path::new("/etc/config/zte_mesh").exists() {
        let _ = run_uci_set_kv("zte_mesh.global.user_disabled", "0");
        let _ = run_uci(&["commit", "zte_mesh"]);
    }

    // Mirror 802.11k/v/r and 5G RSSI settings to zte_roam when present so Roaming & Mesh stay consistent.
    // Keep zte_roam.global.roam_rssi_2g untouched (usteer uses it as 2.4G→5G upgrade ceiling, not floor).
    let r11r_mode_opt = extract_json_string(body, "roam_11r_mode")
        .or_else(|| extract_json_string(body, "roam_11r"));
    if Path::new("/etc/config/zte_roam").exists()
        && (extract_json_bool(body, "roam_11k").is_some()
            || extract_json_bool(body, "roam_11v").is_some()
            || extract_json_bool(body, "roam_11r").is_some()
            || r11r_mode_opt.is_some()
            || rssi_5g_opt.is_some())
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
            } else if m == "auto" {
                let _ = run_uci_quiet(&["delete", "zte_roam.global.ieee80211r"]);
            }
        }
        if let Some(rssi) = rssi_5g_opt {
            let clamped = rssi.clamp(-95, -40);
            let val = clamped.to_string();
            let _ = run_uci_set_kv("zte_roam.global.roam_rssi_threshold", &val);
            let _ = run_uci_set_kv("zte_roam.global.roam_rssi_5g", &val);
        }
        let _ = run_uci(&["commit", "zte_roam"]);
        if Path::new("/etc/init.d/usteer").exists() {
            spawn_detached("/etc/init.d/usteer", &["reload"]);
        }
    }

        let saved = SavedMeshSettings {
            enabled: enabled_opt,
            prev_enabled,
            user_disabled: eff_user_disabled,
            arch_mode,
            role,
            role_changed,
        };
        (saved, prev_was_prpl_agent)
    };

    // Execute service reconciliation after dropping WIFI7_LOCK_PATH so prplmesh-ctl errors
    // propagate directly through `actions.rs` without changing `SavedMeshSettings`.
    sync_zmesh_services_live_checked(&saved, prev_was_prpl_agent)?;
    SKIP_NEXT_SYNC_IN_THREAD.with(|f| f.set(true));
    Ok(saved)
}

pub(super) fn sync_zmesh_services_live(saved: &SavedMeshSettings) {
    if SKIP_NEXT_SYNC_IN_THREAD.with(|f| f.replace(false)) {
        return;
    }
    let prev_was_prpl_agent = is_prplmesh_agent_in_uci();
    if let Err(e) = sync_zmesh_services_live_checked(saved, prev_was_prpl_agent) {
        eprintln!("ferro-apid: {e}");
    }
}

fn sync_zmesh_services_live_checked(
    saved: &SavedMeshSettings,
    prev_was_prpl_agent: bool,
) -> Result<(), String> {
    let eff_enabled = saved.enabled.unwrap_or(saved.prev_enabled);

    if !eff_enabled {
        if prev_was_prpl_agent {
            restore_lan_dhcp_after_prpl_agent();
        }
        if Path::new("/etc/config/prplmesh").exists() {
            with_wifi_lock_best_effort("prplmesh disable UCI commit", || {
                let _ = run_uci_set_kv("prplmesh.config.enabled", "0");
                let _ = run_uci_set_kv("prplmesh.config.auto_adopt_state", "disabled");
                let _ = run_uci(&["commit", "prplmesh"]);
            });
        }
        if Path::new("/etc/init.d/prplmesh").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["disable"], 5000);
        }
        if Path::new("/etc/init.d/zmeshd").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmeshd", &["disable"], 5000);
        }
        if should_stop_zmesh_agent_when_disabled(saved)
            && Path::new("/etc/init.d/zmesh-agent").exists()
        {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zmesh-agent", &["disable"], 5000);
        }
        return Ok(());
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
        let mut prpl_ctl_args: Option<Vec<String>> = None;
        if Path::new("/etc/config/prplmesh").exists() {
            with_wifi_lock_best_effort("prplmesh enable UCI commit", || {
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
                // Map sae-compat -> sae-mixed so WPA2 clients are not dropped on prplMesh.
                let prpl_enc = match enc {
                    "sae-compat" => "sae-mixed",
                    "sae" | "sae-mixed" | "psk2" => enc,
                    _ => "sae-mixed",
                };
                let bh_mode = z_sec
                    .and_then(|s| s.opt("backhaul_mode").or_else(|| s.opt("backhaul")))
                    .unwrap_or("wired");

                let _ = run_uci_set_kv("prplmesh.config.enabled", "1");
                if saved.role == "agent" {
                    let _ = run_uci_set_kv("prplmesh.config.management_mode", "Multi-AP-Agent");
                    let _ = run_uci_set_kv("prplmesh.config.master", "0");
                    let bh_arg = if bh_mode == "wireless" { "wireless" } else { "wired" };
                    prpl_ctl_args = Some(vec!["agent".to_string(), bh_arg.to_string()]);
                } else {
                    let _ = run_uci_set_kv(
                        "prplmesh.config.management_mode",
                        "Multi-AP-Controller-and-Agent",
                    );
                    let _ = run_uci_set_kv("prplmesh.config.master", "1");
                    if !is_placeholder_mesh_ssid(ssid) && psk.len() >= 8 {
                        let _ = run_uci_set_kv("prplmesh.config.ssid", ssid);
                        let _ = run_uci_set_kv("prplmesh.config.key_passphrase", psk);
                        let _ = run_uci_set_kv("prplmesh.main_24_5", "bss_profile");
                        let _ = run_uci_set_kv("prplmesh.main_24_5.ssid", ssid);
                        let _ = run_uci_set_kv("prplmesh.main_24_5.key", psk);
                        let _ = run_uci_set_kv("prplmesh.main_24_5.encryption", prpl_enc);
                        let _ = run_uci_set_kv("prplmesh.main_24_5.backhaul", "1");
                        prpl_ctl_args = Some(vec![
                            "controller".to_string(),
                            ssid.to_string(),
                            psk.to_string(),
                            prpl_enc.to_string(),
                        ]);
                    }
                }
                let _ = run_uci(&["commit", "prplmesh"]);
                chmod_0600_quiet(Path::new("/etc/config/prplmesh"));
            });
        }
        if prev_was_prpl_agent && saved.role != "agent" {
            restore_lan_dhcp_after_prpl_agent();
        }
        let mut applied_via_ctl = false;
        if let Some(args) = prpl_ctl_args {
            if Path::new("/usr/sbin/prplmesh-ctl").exists() {
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                match crate::live_hw::run_cmd_capture_timeout(
                    "/usr/sbin/prplmesh-ctl",
                    &arg_refs,
                    15_000,
                ) {
                    Ok((0, _, _)) => {
                        applied_via_ctl = true;
                    }
                    Ok((code, out, err)) => {
                        let detail = if !err.trim().is_empty() {
                            err.trim()
                        } else {
                            out.trim()
                        };
                        return Err(if detail.is_empty() {
                            format!("prplmesh-ctl failed with exit code {code}")
                        } else {
                            format!("prplmesh-ctl failed (exit {code}): {detail}")
                        });
                    }
                    Err(e) => {
                        return Err(format!("prplmesh-ctl execution failed: {e}"));
                    }
                }
            }
        }
        if !applied_via_ctl && Path::new("/etc/init.d/prplmesh").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["enable"], 5000);
            spawn_detached("/etc/init.d/prplmesh", &["restart"]);
        }
    } else {
        // zmesh_hybrid: stop prplmesh first so zmeshd.init mutual-exclusion guard passes
        if Path::new("/etc/config/prplmesh").exists() {
            with_wifi_lock_best_effort("prplmesh hybrid-disable UCI commit", || {
                let _ = run_uci_set_kv("prplmesh.config.enabled", "0");
                let _ = run_uci(&["commit", "prplmesh"]);
            });
        }
        if Path::new("/etc/init.d/prplmesh").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["stop"], 5000);
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/prplmesh", &["disable"], 5000);
        }
        if prev_was_prpl_agent && saved.role != "agent" {
            restore_lan_dhcp_after_prpl_agent();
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
    Ok(())
}

pub(super) fn ensure_zmeshd_socket_ready_live(_body: &str) -> Result<(), String> {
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
        // Hold shared Wi-Fi lock only around the UCI commit and release before restarting zmeshd.
        {
            let _wifi_lock = crate::domains_net::try_lock_wifi_write(
                Path::new(crate::domains_net::WIFI7_LOCK_PATH),
                250,
            )
            .map_err(|e| format!("WIFI_BUSY:{e}"))?;
            let _ = run_uci_set_kv("zmesh.global", "zmesh");
            let _ = run_uci_set_kv("zmesh.global.enabled", "1");
            let _ = run_uci(&["commit", "zmesh"]);
            chmod_0600_quiet(Path::new("/etc/config/zmesh"));
        }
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

/// Always read the main router's CURRENT active Wi-Fi credentials from `/etc/config/wireless`
/// and commit them atomically to `/etc/config/zmesh` so pure `sync_all` pushes live main-router
/// Wi-Fi rather than stale `zmesh.global` values or placeholder `ZMesh`/`ZWRT` defaults.
pub(super) fn sync_from_primary_router_to_zmesh_live() -> Result<PrimaryWifiCreds, String> {
    let creds = {
        let _wifi_lock = crate::domains_net::try_lock_wifi_write(
            Path::new(crate::domains_net::WIFI7_LOCK_PATH),
            250,
        )
        .map_err(|e| format!("WIFI_BUSY:{e}"))?;
        let creds = read_primary_wifi_credentials(None).ok_or_else(|| {
            "无法读取主路由当前有效加密 Wi-Fi 凭据，已取消纯同步以避免推送占位或过期配置"
                .to_string()
        })?;
        write_primary_creds_to_zmesh_uci(&creds)?;
        if let Err(e) = run_uci(&["commit", "zmesh"]) {
            let _ = run_uci(&["revert", "zmesh"]);
            return Err(e);
        }
        chmod_0600_quiet(Path::new("/etc/config/zmesh"));
        creds
    };
    if Path::new("/etc/init.d/zmeshd").exists() && Path::new(ZMESH_SOCK_PATH).exists() {
        if let Ok(_guard) = SkipLocalSyncGuard::acquire() {
            let _ = crate::live_hw::run_cmd_capture_timeout(
                "/etc/init.d/zmeshd",
                &["reload"],
                5000,
            );
        }
    }
    Ok(creds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn disabled_prplmesh_agent_does_not_trigger_lan_dhcp_restore() {
        let dir = PathBuf::from(format!(
            "/tmp/ferro40_zmesh_svc_{}_{}",
            std::process::id(),
            zte_sys::libc_ffi::monotonic_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        let prpl_path = dir.join("prplmesh");

        fs::write(
            &prpl_path,
            "config prplmesh 'config'\n\toption enabled '0'\n\toption management_mode 'Multi-AP-Agent'\n",
        )
        .unwrap();
        assert!(!is_active_prplmesh_agent_in_uci_path(&prpl_path));
        assert!(!should_restore_lan_dhcp_from_prev_state(
            false,
            "prplmesh",
            "agent",
            &prpl_path,
        ));
        assert!(!should_restore_lan_dhcp_from_prev_state(
            false,
            "zmesh_hybrid",
            "controller",
            &prpl_path,
        ));
        // Previously active zmesh prplmesh agent still triggers restore even if config already flipped.
        assert!(should_restore_lan_dhcp_from_prev_state(
            true,
            "prplmesh",
            "agent",
            &prpl_path,
        ));

        fs::write(
            &prpl_path,
            "config prplmesh 'config'\n\toption management_mode 'Multi-AP-Agent'\n",
        )
        .unwrap();
        assert!(!is_active_prplmesh_agent_in_uci_path(&prpl_path));

        fs::write(
            &prpl_path,
            "config prplmesh 'config'\n\toption enabled '1'\n\toption management_mode 'Multi-AP-Controller-and-Agent'\n",
        )
        .unwrap();
        assert!(!is_active_prplmesh_agent_in_uci_path(&prpl_path));

        fs::write(
            &prpl_path,
            "config prplmesh 'config'\n\toption enabled '1'\n\toption management_mode 'Multi-AP-Agent'\n",
        )
        .unwrap();
        assert!(is_active_prplmesh_agent_in_uci_path(&prpl_path));
        assert!(should_restore_lan_dhcp_from_prev_state(
            false,
            "zmesh_hybrid",
            "controller",
            &prpl_path,
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
