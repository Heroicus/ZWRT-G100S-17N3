// SPDX-License-Identifier: GPL-2.0-only
//! Roaming conflict guard, unified UCI mutation planner, live apply, and
//! `GET /api/wireless/{mesh,roaming}` handlers.

use std::path::Path;

use ferro_common::uci::UciPackage;
use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxFileChange,
    DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_wireless_uci;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::shared::{
    build_read_receipt, canonical_uci_ref, extract_json_i64_flex, parse_uci_file, spawn_detached,
    write_board_header, UciSection,
};
use super::lock::{spawn_full_wifi_restart, try_lock_wifi_write, WIFI7_LOCK_PATH};
use super::mlo::{
    append_disable_11r_cleanup_ops, collect_active_11r_wifi_sections,
    is_managed_mlo_active_in_uci, is_managed_mlo_iface, is_mlo_active_in_uci,
    section_is_mlo_iface, WirelessUciOp,
};

fn is_any_mlo_active_for_11r(w_uci: &[UciSection]) -> bool {
    is_mlo_active_in_uci(w_uci) || is_managed_mlo_active_in_uci(w_uci)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::domains_net) struct RoamingApplyPlan {
    pub(in crate::domains_net) ops: Vec<WirelessUciOp>,
    pub(super) wireless_changed: bool,
    pub(super) zmesh_changed: bool,
    pub(super) zte_mesh_changed: bool,
}

pub(super) fn check_roaming_mlo_conflict(
    body: &str,
    w_uci: &[UciSection],
) -> Result<(), (u16, &'static str, String)> {
    if extract_json_bool(body, "ieee80211r") == Some(true) && is_any_mlo_active_for_11r(w_uci) {
        return Err((
            409,
            "MLO_CONFLICT",
            "当前已开启 Wi-Fi 7 MLO，802.11r 快速漫游与其互斥，不可开启".to_string(),
        ));
    }
    Ok(())
}

/// Build the exact unified UCI mutation plan for `POST /api/wireless/roaming`:
/// - Persists `zte_roam.global` (`roam_rssi_5g`, `roam_rssi_threshold` = `roam_rssi_5g`, 11k/v/r,
///   keeping `zte_roam.global.roam_rssi_2g` on `usteer`'s 2.4G→5G upgrade ceiling scale `-55/-60/-58`)
/// - Mirrors to `zmesh.global` (`roam_11r`, `roam_11k`, `roam_11v`, `roam_rssi_threshold`, `roam_rssi_2g` floor)
/// - Mirrors to `zte_mesh.global` (`ieee80211r`, `ieee80211k`, `bss_transition`, `rssi_steer_threshold`)
/// - Updates eligible `wifi-iface` sections in `/etc/config/wireless` (skipping open/owe/guest on 11r enable)
///   BEFORE any daemon reload so Roaming, Mesh, and Wi-Fi 7 MLO never disagree.
#[cfg(test)]
pub(in crate::domains_net) fn plan_wireless_roaming_uci_ops(
    body: &str,
    w_uci: &[UciSection],
    has_zmesh: bool,
    has_zte_mesh: bool,
) -> RoamingApplyPlan {
    plan_wireless_roaming_uci_ops_with_zmesh(body, w_uci, has_zmesh, None, has_zte_mesh)
}

fn plan_wireless_roaming_uci_ops_with_zmesh(
    body: &str,
    w_uci: &[UciSection],
    has_zmesh: bool,
    zmesh_sec: Option<&UciSection>,
    has_zte_mesh: bool,
) -> RoamingApplyPlan {
    let mlo_active = is_any_mlo_active_for_11r(w_uci);
    let r11r_mode_req = extract_json_string(body, "roam_11r_mode")
        .or_else(|| extract_json_string(body, "roam_11r"));
    let keep_zmesh_auto = !mlo_active
        && (r11r_mode_req.as_deref() == Some("auto")
            || (extract_json_bool(body, "ieee80211r").is_none()
                && zmesh_sec.and_then(|s| s.opt("roam_11r")) == Some("auto")));

    let en_opt = extract_json_bool(body, "enabled");
    let r_opt = if mlo_active {
        Some(false)
    } else if r11r_mode_req.as_deref() == Some("auto") {
        None
    } else {
        extract_json_bool(body, "ieee80211r")
    };
    let k_opt = extract_json_bool(body, "ieee80211k");
    let bss_opt = extract_json_bool(body, "bss_transition")
        .or_else(|| extract_json_bool(body, "ieee80211v"));
    let rssi_5g_opt = extract_json_i64_flex(body, "roam_rssi_5g")
        .or_else(|| extract_json_i64_flex(body, "roam_rssi_threshold"));
    let rssi_2g_floor_opt = extract_json_i64_flex(body, "roam_rssi_2g");
    let steer_2g_opt = extract_json_i64_flex(body, "band_steer_2g_rssi")
        .or_else(|| extract_json_i64_flex(body, "roam_rssi_2g_upgrade"));
    let prof_opt = extract_json_string(body, "profile");

    let mut plan = RoamingApplyPlan::default();
    plan.ops.push(WirelessUciOp::Set(
        "zte_roam.global".to_string(),
        "roam".to_string(),
    ));
    if let Some(v) = en_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.enabled".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    }
    if let Some(v) = r_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.ieee80211r".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    } else if r11r_mode_req.as_deref() == Some("auto") {
        plan.ops.push(WirelessUciOp::DeleteQuiet(
            "zte_roam.global.ieee80211r".to_string(),
        ));
    }
    if let Some(v) = k_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.ieee80211k".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    }
    if let Some(v) = bss_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.bss_transition".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    }
    // Always clean up any legacy illegal `ieee80211v` key in `zte_roam`
    plan.ops
        .push(WirelessUciOp::DeleteQuiet("zte_roam.global.ieee80211v".to_string()));
    if let Some(rssi) = rssi_5g_opt {
        let clamped = rssi.clamp(-95, -40).to_string();
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.roam_rssi_5g".to_string(),
            clamped.clone(),
        ));
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.roam_rssi_threshold".to_string(),
            clamped,
        ));
    }
    // usteer treats zte_roam.global.roam_rssi_2g as the 2.4G→5G upgrade ceiling (-55/-60/-58),
    // NEVER zmeshd's weak-signal floor (-82/-78/-72).
    if let Some(steer2) = steer_2g_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.roam_rssi_2g".to_string(),
            steer2.clamp(-75, -35).to_string(),
        ));
    } else if let Some(ref p) = prof_opt {
        if let Some(mapped_2g) = match p.as_str() {
            "conservative" => Some("-55"),
            "balanced" => Some("-60"),
            "aggressive" => Some("-58"),
            _ => None,
        } {
            plan.ops.push(WirelessUciOp::Set(
                "zte_roam.global.roam_rssi_2g".to_string(),
                mapped_2g.to_string(),
            ));
        }
    }
    if let Some(ref p) = prof_opt {
        if matches!(p.as_str(), "aggressive" | "balanced" | "conservative") {
            plan.ops.push(WirelessUciOp::Set(
                "zte_roam.global.profile".to_string(),
                p.clone(),
            ));
        }
    }
    plan.ops.push(WirelessUciOp::Commit("zte_roam"));

    if has_zmesh {
        let mut zmesh_dirty = false;
        let mut push_zmesh = |key: &str, val: &str| {
            let opt = key.rsplit('.').next().unwrap_or("");
            if zmesh_sec.and_then(|s| s.opt(opt)) != Some(val) {
                plan.ops
                    .push(WirelessUciOp::Set(key.to_string(), val.to_string()));
                zmesh_dirty = true;
            }
        };
        if let Some(v) = r_opt {
            if !keep_zmesh_auto {
                push_zmesh("zmesh.global.roam_11r", if v { "1" } else { "0" });
            }
        } else if r11r_mode_req.as_deref() == Some("auto") {
            push_zmesh("zmesh.global.roam_11r", "auto");
        }
        if let Some(v) = k_opt {
            push_zmesh("zmesh.global.roam_11k", if v { "1" } else { "0" });
        }
        if let Some(v) = bss_opt {
            push_zmesh("zmesh.global.roam_11v", if v { "1" } else { "0" });
        }
        if let Some(rssi) = rssi_5g_opt {
            let clamped = rssi.clamp(-95, -40).to_string();
            push_zmesh("zmesh.global.roam_rssi_threshold", &clamped);
            push_zmesh("zmesh.global.roam_rssi_5g", &clamped);
        }
        if let Some(rssi2) = rssi_2g_floor_opt {
            let clamped = rssi2.clamp(-95, -40).to_string();
            push_zmesh("zmesh.global.roam_rssi_2g", &clamped);
        }
        if zmesh_dirty {
            plan.ops.push(WirelessUciOp::Commit("zmesh"));
            plan.zmesh_changed = true;
        }
    }

    if has_zte_mesh {
        if let Some(v) = r_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.ieee80211r".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(v) = k_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.ieee80211k".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(v) = bss_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.bss_transition".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(rssi) = rssi_5g_opt {
            let clamped = rssi.clamp(-95, -40).to_string();
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.rssi_steer_threshold".to_string(),
                clamped,
            ));
        }
        plan.ops.push(WirelessUciOp::Commit("zte_mesh"));
        plan.zte_mesh_changed = true;
    }

    // Write valid OpenWrt hostapd options (`bss_transition`, NEVER illegal `ieee80211v`),
    // purge stale `ieee80211v`, and scrub `ieee80211r` + FT-only fields across ALL `wifi-iface` sections
    // (including `default_radio*`, `zmesh_ap_*`, `zmesh_ext*`, and any non-AP iface with 11r).
    for (idx, sec) in w_uci.iter().enumerate() {
        if sec.stype != "wifi-iface" {
            continue;
        }
        // Skip third-party MLD sections completely; roaming must never mutate unmanaged MLD topologies.
        if section_is_mlo_iface(sec) && !is_managed_mlo_iface(sec) {
            continue;
        }
        let is_ap = sec.opt("mode").unwrap_or("ap") == "ap";
        let uref = canonical_uci_ref(w_uci, idx);
        if is_ap {
            if sec.opt("ieee80211v").is_some() {
                plan.ops.push(WirelessUciOp::DeleteQuiet(format!(
                    "wireless.{uref}.ieee80211v"
                )));
                plan.wireless_changed = true;
            }
            if let Some(v) = r_opt {
                if v {
                    let enc = sec.opt("encryption").unwrap_or("sae-mixed");
                    let enc_base = enc
                        .split('+')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    let is_open = matches!(enc_base.as_str(), "none" | "owe");
                    let is_guest = sec.opt("network") == Some("guest")
                        || sec.opt_bool("guest", false)
                        || sec.opt_bool("isolate", false)
                        || sec.name.to_ascii_lowercase().contains("_guest");
                    if !is_open && !is_guest {
                        let is_pure_wpa2_psk =
                            matches!(enc_base.as_str(), "psk" | "psk2" | "psk-mixed");
                        plan.ops.push(WirelessUciOp::Set(
                            format!("wireless.{uref}.ieee80211r"),
                            "1".to_string(),
                        ));
                        plan.ops.push(WirelessUciOp::Set(
                            format!("wireless.{uref}.ft_over_ds"),
                            "0".to_string(),
                        ));
                        plan.ops.push(WirelessUciOp::Set(
                            format!("wireless.{uref}.ft_psk_generate_local"),
                            if is_pure_wpa2_psk { "1" } else { "0" }.to_string(),
                        ));
                        plan.wireless_changed = true;
                    }
                } else if append_disable_11r_cleanup_ops(&mut plan.ops, &uref, sec) {
                    plan.wireless_changed = true;
                }
            }
            if let Some(v) = k_opt {
                plan.ops.push(WirelessUciOp::Set(
                    format!("wireless.{uref}.ieee80211k"),
                    if v { "1" } else { "0" }.to_string(),
                ));
                plan.wireless_changed = true;
            }
            if let Some(v) = bss_opt {
                plan.ops.push(WirelessUciOp::Set(
                    format!("wireless.{uref}.bss_transition"),
                    if v { "1" } else { "0" }.to_string(),
                ));
                plan.wireless_changed = true;
            }
        } else if r_opt == Some(false) && sec.opt("ieee80211r").is_some() {
            if append_disable_11r_cleanup_ops(&mut plan.ops, &uref, sec) {
                plan.wireless_changed = true;
            }
        }
    }
    if plan.wireless_changed {
        plan.ops.push(WirelessUciOp::Commit("wireless"));
    }

    plan
}

fn apply_op_to_pkg(pkg: &mut UciPackage, expected_pkg: &str, op: &WirelessUciOp) {
    match op {
        WirelessUciOp::Set(k, v) => {
            let Some(rest) = k.strip_prefix(expected_pkg).and_then(|s| s.strip_prefix('.')) else {
                return;
            };
            if let Some((sec, opt)) = rest.split_once('.') {
                pkg.set(sec, opt, v);
            } else {
                pkg.ensure_named_section(v, rest);
            }
        }
        WirelessUciOp::DeleteQuiet(k) => {
            let Some(rest) = k.strip_prefix(expected_pkg).and_then(|s| s.strip_prefix('.')) else {
                return;
            };
            if let Some((sec, opt)) = rest.split_once('.') {
                pkg.delete_option(sec, opt);
            }
        }
        WirelessUciOp::Commit(_) => {}
    }
}

pub(super) fn apply_wireless_roaming_tx(
    body: &str,
    sysroot: Option<&Path>,
    live: bool,
) -> Result<(bool, Option<TxCommitResult>), (u16, &'static str, String)> {
    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock =
        try_lock_wifi_write(&lock_path, 250).map_err(|e| (409, "WIFI_BUSY", e))?;
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let w_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    // Reject explicit ieee80211r=true while managed MLO is active/configured BEFORE touching any UCI!
    check_roaming_mlo_conflict(body, &w_uci)?;
    let has_zmesh = resolve_in_sysroot(sysroot, "/etc/config/zmesh").exists();
    let zmesh_uci = if has_zmesh {
        parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"))
    } else {
        Vec::new()
    };
    let zmesh_sec = zmesh_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| zmesh_uci.first());
    let has_zte_mesh = resolve_in_sysroot(sysroot, "/etc/config/zte_mesh").exists();
    let plan = plan_wireless_roaming_uci_ops_with_zmesh(
        body,
        &w_uci,
        has_zmesh,
        zmesh_sec,
        has_zte_mesh,
    );

    let mut roam_pkg = UciPackage::load_or_empty(root, "zte_roam")
        .map_err(|e| (500, "UCI_READ_ERROR", format!("读取 /etc/config/zte_roam 失败: {e}")))?;
    let mut zmesh_pkg = if plan.zmesh_changed {
        Some(
            UciPackage::load_or_empty(root, "zmesh")
                .map_err(|e| (500, "UCI_READ_ERROR", format!("读取 /etc/config/zmesh 失败: {e}")))?,
        )
    } else {
        None
    };
    let mut zte_mesh_pkg = if plan.zte_mesh_changed {
        Some(
            UciPackage::load_or_empty(root, "zte_mesh").map_err(|e| {
                (500, "UCI_READ_ERROR", format!("读取 /etc/config/zte_mesh 失败: {e}"))
            })?,
        )
    } else {
        None
    };
    let mut wireless_pkg = if plan.wireless_changed {
        Some(
            UciPackage::load(root, "wireless").map_err(|e| {
                (500, "UCI_READ_ERROR", format!("读取 /etc/config/wireless 失败: {e}"))
            })?,
        )
    } else {
        None
    };

    for op in &plan.ops {
        apply_op_to_pkg(&mut roam_pkg, "zte_roam", op);
        if let Some(ref mut zp) = zmesh_pkg {
            apply_op_to_pkg(zp, "zmesh", op);
        }
        if let Some(ref mut tmp) = zte_mesh_pkg {
            apply_op_to_pkg(tmp, "zte_mesh", op);
        }
        if let Some(ref mut wp) = wireless_pkg {
            apply_op_to_pkg(wp, "wireless", op);
        }
    }

    let mut bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci(
            "zte_roam",
            "/etc/config/zte_roam",
            roam_pkg.render(),
            0,
        ))
        .with_hook(ReloadHook::Roaming)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });
    if let Some(zp) = zmesh_pkg {
        bundle = bundle.with_file(TxFileChange::uci("zmesh", "/etc/config/zmesh", zp.render(), 0));
    }
    if let Some(tmp) = zte_mesh_pkg {
        bundle = bundle.with_file(TxFileChange::uci(
            "zte_mesh",
            "/etc/config/zte_mesh",
            tmp.render(),
            0,
        ));
    }
    if let Some(wp) = wireless_pkg {
        bundle = bundle
            .with_file(TxFileChange::uci(
                "wireless",
                "/etc/config/wireless",
                wp.render(),
                0,
            ))
            .with_hook(ReloadHook::Wireless);
    }

    let reload_fn = || -> Result<(), String> {
        if live {
            crate::live_hw::invalidate_live_caches_for_pkg("wireless");
            if plan.zmesh_changed
                && Path::new("/etc/init.d/zmeshd").exists()
                && crate::zmesh::is_zmeshd_active_engine()
            {
                spawn_detached("/etc/init.d/zmeshd", &["reload"]);
            }
            if plan.zte_mesh_changed && Path::new("/etc/init.d/zte-meshd").exists() {
                spawn_detached("/etc/init.d/zte-meshd", &["reload"]);
            }
            if plan.wireless_changed {
                spawn_full_wifi_restart();
            }
            if Path::new("/etc/init.d/usteer").exists() {
                spawn_detached("/etc/init.d/usteer", &["reload"]);
            }
        }
        Ok(())
    };

    if plan.wireless_changed {
        let tx_res = commit_timed_tx(sysroot, &bundle, validate_wireless_uci, reload_fn)
            .map_err(|e| e.into_tuple())?;
        Ok((false, Some(tx_res)))
    } else {
        apply_sync_bundle(sysroot, &bundle, |_| Ok(()), reload_fn)
            .map_err(|e| e.into_tuple())?;
        Ok((live, None))
    }
}

#[cfg(test)]
pub(in crate::domains_net) const MESH_SYNC_UBUS_ARGS: &[&str] = &["call", "zte.mesh", "sync_all"];
#[cfg(test)]
pub(super) const MESH_PAIR_UBUS_METHOD: &str = "open_pair_window";

pub fn handle_wireless_mesh_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    crate::zmesh::handle_wireless_mesh_get(sysroot, board)
}

/// Canonical roaming RSSI resolver shared between `/api/wireless/roaming` and `/api/wireless/mesh`.
/// `usteer` is never consulted for RSSI thresholds because `/api/wireless/mesh` and both POST
/// endpoints persist/read strictly `zte_roam` -> `zmesh` -> `zte_mesh` -> `-72`/`-78`.
fn resolve_canonical_roam_rssi(
    zte_roam_sec: Option<&UciSection>,
    zmesh_sec: Option<&UciSection>,
    legacy_sec: Option<&UciSection>,
) -> (i64, i64) {
    crate::zmesh::resolve_unified_roam_rssi(zte_roam_sec, zmesh_sec, legacy_sec)
}

pub fn handle_wireless_roaming_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let w_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let mlo_active = is_any_mlo_active_for_11r(&w_uci);
    let effective_11r_sections = collect_active_11r_wifi_sections(&w_uci);

    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_roam"));
    let from_zte_roam = !uci.is_empty();
    let mut from_zmesh = false;
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/usteer"));
    }
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
        from_zmesh = !uci.is_empty();
    }
    let zmesh_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
    let legacy_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_mesh"));
    let zmesh_sec = zmesh_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| zmesh_uci.first());
    let legacy_sec = legacy_uci.first();

    let sec = uci.iter().find(|s| s.name == "global").or_else(|| uci.first());
    let enabled = sec.map(|s| s.opt_bool("enabled", !from_zmesh)).unwrap_or(false);
    // Issue #36-3: Report `ieee80211r: true` if EITHER `zte_roam.global.ieee80211r == 1`
    // OR any enabled AP `wifi-iface` (e.g. `zmesh_ap_radio0/1`) still has `ieee80211r == 1`
    // so Roaming and Wi-Fi 7 MLO never contradict each other!
    let roam_cfg_11r = sec
        .map(|s| {
            if from_zmesh {
                s.opt_bool("roam_11r", false)
            } else {
                s.opt_bool("ieee80211r", false)
            }
        })
        .unwrap_or(false);
    let ieee80211r = roam_cfg_11r || !effective_11r_sections.is_empty();
    let ieee80211k = sec
        .map(|s| {
            if from_zmesh {
                s.opt_bool("roam_11k", true)
            } else {
                s.opt_bool("ieee80211k", true)
            }
        })
        .unwrap_or(true);
    let bss_transition = sec
        .map(|s| {
            if from_zmesh {
                s.opt_bool("roam_11v", true)
            } else if s.opt("bss_transition").is_some() {
                s.opt_bool("bss_transition", true)
            } else {
                s.opt_bool("ieee80211v", true)
            }
        })
        .unwrap_or(true);
    let profile = sec
        .and_then(|s| s.opt("profile"))
        .filter(|p| !p.is_empty())
        .unwrap_or("balanced");
    let zte_roam_sec = if from_zte_roam { sec } else { None };
    let (r5_num, r2_num) = resolve_canonical_roam_rssi(zte_roam_sec, zmesh_sec, legacy_sec);
    let roam_rssi_5g = r5_num.to_string();
    let roam_rssi_2g = r2_num.to_string();

    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "802.11k/v/r roaming & steering configuration (zte_roam / usteer)",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("profile", profile);
    let roam_11r_mode = zmesh_sec
        .and_then(|s| s.opt("roam_11r"))
        .unwrap_or("");
    w.kv_bool("ieee80211r", ieee80211r);
    if !roam_11r_mode.is_empty() {
        w.kv_str("roam_11r_mode", roam_11r_mode);
    }
    w.key_arr("effective_11r_sections");
    for s in &effective_11r_sections {
        w.val_str(s);
    }
    w.end_arr();
    w.kv_bool("ieee80211k", ieee80211k);
    w.kv_bool("bss_transition", bss_transition);
    w.kv_bool("ieee80211v", bss_transition);
    w.kv_str("roam_rssi_threshold", &roam_rssi_5g);
    w.kv_str("roam_rssi_5g", &roam_rssi_5g);
    w.kv_str("roam_rssi_2g", &roam_rssi_2g);
    w.kv_bool("mlo_active", mlo_active);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
