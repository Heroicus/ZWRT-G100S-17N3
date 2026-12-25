// SPDX-License-Identifier: GPL-2.0-only
//! M5 Wireless domain (`/api/wireless/{radios,wifi7,ssids,mesh,roam,roaming,spectrum}`),
//! cross-process Wi-Fi 7 mutation lock, coalesced dual-band restart, and nl80211 survey.

mod lock;
mod mlo;
mod radios;
mod roaming;
mod spectrum;
mod ssids;
#[cfg(test)]
mod tests;

use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpRequest, HttpResponse};
use crate::infra::tx::TxCommitResult;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    build_write_receipt, extract_json_i64_flex, extract_json_str_flex, is_live_openwrt_host,
    is_valid_uci_value, load_tsv_map, load_tsv_rows, parse_uci_file, save_tsv_map, save_tsv_rows,
    write_board_header,
};

use self::mlo::{handle_live_set_mlo_response, handle_sysroot_set_mlo_tx, parse_set_mlo_params};
use self::radios::{
    apply_wireless_mru_sync, apply_wireless_radios_tx, check_mlo_radio_patch_conflicts,
    parse_and_validate_radio_patches, validate_mlo_unified_constraints, ParsedRadioPatch,
};
use self::roaming::apply_wireless_roaming_tx;
use self::ssids::apply_wireless_ssids_tx;

// ---- Public route/probe exports ----
pub use radios::{handle_wireless_radios_get, probe_hostapd_ap_enabled};
pub use roaming::{handle_wireless_mesh_get, handle_wireless_roaming_get};
pub use spectrum::handle_wireless_spectrum;
pub use ssids::handle_wireless_ssids_get;

// ---- Crate-internal exports ----
pub(crate) use lock::{try_lock_wifi_write, WIFI7_LOCK_PATH};
pub(crate) use mlo::{
    classify_set_mlo_reply, is_uci_11r_enabled, select_primary_ap_for_radio,
    select_primary_mlo_section, SetMloReplyOutcome,
};
pub(crate) use mlo::{reject_11r_if_mlo_active, resolve_primary_wifi_targets};

// ---- Sibling (`domains_net`) exports for unit tests ----
#[cfg(test)]
pub(in crate::domains_net) use lock::FULL_WIFI_RESTART_SEQUENCE;
#[cfg(test)]
pub(in crate::domains_net) use mlo::{
    is_managed_mlo_iface, render_set_mlo_accepted_response, WirelessUciOp,
};
#[cfg(test)]
pub(in crate::domains_net) use roaming::{plan_wireless_roaming_uci_ops, MESH_SYNC_UBUS_ARGS};

pub fn handle_wireless_state_post(
    domain: &str,
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    handle_wireless_state_post_with_sysroot(domain, req, None, tx_state_dir, board, request_id)
}

pub(crate) fn handle_wireless_state_post_with_sysroot(
    domain: &str,
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if domain == "mesh" {
        return crate::zmesh::handle_wireless_mesh_post(req, sysroot, tx_state_dir, board, request_id);
    }
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
    let has_sysroot_wireless =
        sysroot.is_some_and(|sr| sr.join("etc/config/wireless").exists());
    let has_sysroot_roam = sysroot.is_some_and(|sr| {
        sr.join("etc/config/zte_roam").exists() || sr.join("etc/config/wireless").exists()
    });

    // Unified synchronous `set_mlo` entry: strict validation, zero UCI pre-mutation, delegates to `zte-wifi7` under Class A tx.
    if matches!(domain, "radios" | "ssids") && action == "set_mlo" {
        let (en, stdin_json) = match parse_set_mlo_params(body) {
            Ok(v) => v,
            Err(msg) => {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
            }
        };
        if live {
            return handle_live_set_mlo_response(domain, en, &stdin_json, board, request_id);
        }
        if let Some(sr) = sysroot {
            if sr.join("etc/config/wireless").exists() {
                return handle_sysroot_set_mlo_tx(domain, en, body, sr, board, request_id);
            }
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::Unknown,
            format!("MLO set_mlo({}) staged (offline test mode)", if en { 1 } else { 0 }),
        );
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_str("domain", domain);
        w.kv_str("action", "set_mlo");
        w.kv_bool("enabled", en);
        w.kv_bool("pending", false);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", false);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // Strict validation per wireless domain — `set_mru` uses Class B sync bundle (zero 90s banner).
    if matches!(domain, "radios" | "ssids") && action == "set_mru" {
        let Some(en) = extract_json_bool(body, "enabled")
            .or_else(|| extract_json_bool(body, "mru"))
        else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "missing boolean enabled/mru for set_mru",
                request_id,
            );
        };
        let mut applied_live = false;
        let mut mru_live_json: Option<String> = None;
        if live || sysroot.is_some_and(|sr| sr.join("etc/modules.d/mt7996e").exists()) {
            match apply_wireless_mru_sync(en, sysroot, live) {
                Ok((applied, mru_json)) => {
                    applied_live = applied;
                    mru_live_json = mru_json;
                }
                Err((status, code, e)) => {
                    return HttpResponse::error_json(status, code, &e, request_id);
                }
            }
        }
        let path = tx_state_dir.join(format!("wireless_{domain}.tsv"));
        let mut map = load_tsv_map(&path);
        map.insert("action".to_string(), "set_mru".to_string());
        map.insert("mru".to_string(), if en { "true" } else { "false" }.to_string());
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let receipt = build_write_receipt(
            board,
            if applied_live {
                HwProgrammed::True
            } else {
                HwProgrammed::Unknown
            },
            if applied_live {
                format!("Wi-Fi 7 MRU set to {} via zte-mru", if en { "1" } else { "0" })
            } else {
                format!("Wi-Fi 7 MRU set ({}) staged", if en { "1" } else { "0" })
            },
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("domain", domain);
        w.kv_str("action", "set_mru");
        w.kv_bool("enabled", en);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", applied_live);
        if let Some(ref mj) = mru_live_json {
            w.kv_raw("mru_live", mj);
        }
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // Validate radio channels & atomic MLO unified payloads BEFORE staging TSV/UCI
    let mut validated_radio_patches: Vec<ParsedRadioPatch> = Vec::new();
    if domain == "radios" && !matches!(action.as_str(), "set_mlo" | "reload") {
        let existing_uci = (live || has_sysroot_wireless)
            .then(|| parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless")));
        match parse_and_validate_radio_patches(body, existing_uci.as_deref()) {
            Ok(patches) => validated_radio_patches = patches,
            Err((status, code, msg)) => {
                return HttpResponse::error_json(status, code, &msg, request_id);
            }
        }
        if let Some(ref w_uci) = existing_uci {
            if let Err((status, code, msg)) =
                check_mlo_radio_patch_conflicts(w_uci, &validated_radio_patches)
            {
                return HttpResponse::error_json(status, code, &msg, request_id);
            }
        }
        if matches!(action.as_str(), "save_mlo_unified" | "save_all") {
            if let Err(msg) = validate_mlo_unified_constraints(
                body,
                &validated_radio_patches,
                existing_uci.as_deref(),
            ) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
            }
        }
    }

    if domain == "ssids" {
        if !matches!(
            action.as_str(),
            "save" | "create" | "delete" | "set_mlo" | "set_mru"
        ) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "ssids action must be save|create|delete|set_mlo|set_mru",
                request_id,
            );
        }
        if action == "create" {
            let ssid = extract_json_string(body, "ssid").unwrap_or_default();
            if ssid.trim().is_empty() || !is_valid_uci_value(&ssid) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid ssid for create",
                    request_id,
                );
            }
        }
        if matches!(action.as_str(), "create" | "save") {
            let enc_opt = extract_json_string(body, "encryption");
            let key_opt = extract_json_string(body, "key");
            let mlo_flag = extract_json_bool(body, "mlo").unwrap_or(false);
            if mlo_flag {
                if let Some(ref enc) = enc_opt {
                    if matches!(enc.as_str(), "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp") {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "Wi-Fi 7 MLO 网络必须使用 WPA3-SAE (sae) 加密，禁止写入 sae-mixed/WPA2",
                            request_id,
                        );
                    }
                }
            }
            let has_existing_key = extract_json_bool(body, "has_existing_key")
                .or_else(|| extract_json_bool(body, "has_key"))
                .unwrap_or(action != "create");
            if let Some(ref enc) = enc_opt {
                if !matches!(enc.as_str(), "none" | "owe") {
                    let key_empty = key_opt.as_deref().map(str::is_empty).unwrap_or(true);
                    if !has_existing_key && key_empty {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "当前无线网络尚未设置密码，开启加密前请填写至少 8 位 Wi-Fi 密码",
                            request_id,
                        );
                    }
                }
            }
            if let Some(ref k) = key_opt {
                if !k.is_empty() && (k.len() < 8 || !is_valid_uci_value(k)) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "Wi-Fi 密码长度至少为 8 位且不能包含控制字符",
                        request_id,
                    );
                }
            }
        }
        if action == "delete" {
            let target_opt = extract_json_string(body, "uci_section")
                .or_else(|| extract_json_string(body, "section"))
                .or_else(|| extract_json_string(body, "name"))
                .or_else(|| extract_json_string(body, "ssid"))
                .filter(|s| !s.is_empty());
            let Some(target) = target_opt else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing target name/section/ssid for delete",
                    request_id,
                );
            };
            if target == "zte_wifi7_mlo" || target == "zte_mld0" {
                return HttpResponse::error_json(
                    409,
                    "PROTECTED_MLO_IFACE",
                    "受管或第三方 MLD 接口禁止直接删除，请通过 MLO 开关关闭",
                    request_id,
                );
            }
        }
    }

    // Execute atomic UCI / infra::tx mutation BEFORE persisting any TSV ledger so pre-commit
    // schema/conflict rejections leave 0 files modified on disk.
    let mut applied_live = false;
    let mut tx_commit: Option<TxCommitResult> = None;
    let run_tx = match domain {
        "radios" | "ssids" => live || has_sysroot_wireless,
        "roaming" => live || has_sysroot_roam,
        _ => false,
    };
    if run_tx {
        let res = match domain {
            "radios" => apply_wireless_radios_tx(body, sysroot, live),
            "ssids" => apply_wireless_ssids_tx(body, &action, sysroot, live),
            "roaming" => apply_wireless_roaming_tx(body, sysroot, live),
            _ => Ok((false, None)),
        };
        match res {
            Ok((applied, tx_res)) => {
                applied_live = applied;
                tx_commit = tx_res;
            }
            Err((status, code, e)) => return HttpResponse::error_json(status, code, &e, request_id),
        }
    }

    if domain == "ssids" {
        // Maintain structured non-secret SSID ledger in tx_state_dir for deterministic tests
        let ssid_rows_path = tx_state_dir.join("wireless_ssids_crud.tsv");
        let mut rows = load_tsv_rows(&ssid_rows_path);
        let key_name = extract_json_string(body, "name")
            .or_else(|| extract_json_string(body, "section"))
            .or_else(|| extract_json_string(body, "ssid"))
            .unwrap_or_else(|| "default_ap".to_string());
        if action == "delete" {
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(key_name.as_str()));
        } else if action != "set_mlo" {
            let ssid_val = extract_json_string(body, "ssid").unwrap_or_default();
            let enc_val = extract_json_string(body, "encryption").unwrap_or_else(|| "sae-mixed".into());
            let dev_val = extract_json_string(body, "device").unwrap_or_else(|| "radio1".into());
            let mlo_val = extract_json_bool(body, "mlo").unwrap_or(false);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(key_name.as_str()));
            rows.push(vec![
                key_name,
                ssid_val,
                enc_val,
                dev_val,
                if mlo_val { "1" } else { "0" }.to_string(),
            ]);
        }
        if let Err(e) = save_tsv_rows(&ssid_rows_path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let path = tx_state_dir.join(format!("wireless_{domain}.tsv"));
    let mut map = load_tsv_map(&path);
    for key in [
        "name",
        "device",
        "band",
        "htmode",
        "txpower",
        "country",
        "ssid",
        "encryption",
        "mode",
        "network",
        "role",
        "backhaul",
        "profile",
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
    // Store resolved non-"auto" channels for radios
    for p in &validated_radio_patches {
        if let Some(ref ch) = p.channel {
            map.insert(format!("channel_{}", p.name), ch.clone());
            if validated_radio_patches.len() == 1 {
                map.insert("channel".to_string(), ch.clone());
            }
        }
        if let Some(ref ht) = p.htmode {
            map.insert(format!("htmode_{}", p.name), ht.clone());
        }
        if let Some(ref pwr) = p.txpower {
            map.insert(format!("txpower_{}", p.name), pwr.clone());
        }
    }
    for key in [
        "disabled",
        "enabled",
        "mlo",
        "mru",
        "hidden",
        "isolate",
        "guest",
        "ieee80211r",
        "ieee80211k",
        "bss_transition",
    ] {
        if let Some(v) = extract_json_bool(body, key) {
            map.insert(
                key.to_string(),
                if v { "true" } else { "false" }.to_string(),
            );
        }
    }
    if let Some(v) = extract_json_bool(body, "ieee80211v") {
        map.entry("bss_transition".to_string())
            .or_insert_with(|| if v { "true" } else { "false" }.to_string());
    }
    if domain == "roaming" {
        if let Some(rssi5) = extract_json_i64_flex(body, "roam_rssi_5g")
            .or_else(|| extract_json_i64_flex(body, "roam_rssi_threshold"))
        {
            let clamped = rssi5.clamp(-95, -40).to_string();
            map.insert("roam_rssi_5g".to_string(), clamped.clone());
            map.insert("roam_rssi_threshold".to_string(), clamped);
        }
        if let Some(rssi2) = extract_json_i64_flex(body, "roam_rssi_2g") {
            let clamped = rssi2.clamp(-95, -40).to_string();
            map.insert("roam_rssi_2g".to_string(), clamped);
        }
    }

    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        if tx_commit.is_some() {
            format!("wireless {domain} ({action}) committed under 90s auto-rollback transaction")
        } else if applied_live {
            format!("wireless {domain} ({action}) committed to UCI and reload triggered")
        } else {
            format!("wireless {domain} change staged; verify hostapd AP-ENABLED after apply")
        },
    );
    if tx_commit.is_some() {
        receipt.runtime_applied = false;
    }
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("domain", domain);
    w.kv_str("action", &action);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    if let Some(ref tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }
    if !validated_radio_patches.is_empty() {
        if let Some(first_ch) = validated_radio_patches[0].channel.as_deref() {
            w.kv_str("resolved_channel", first_ch);
        }
        w.key_obj("resolved_channels");
        for p in &validated_radio_patches {
            if let Some(ref ch) = p.channel {
                w.kv_str(&p.name, ch);
            }
        }
        w.end_obj();
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
