// SPDX-License-Identifier: GPL-2.0-only
//! MLO identity detection, primary AP selection, 802.11r cleanup,
//! `set_mlo` protocol codec/dispatch, and cross-domain MLO guards.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ferro_common::uci::{validate_uci_strict, UciPackage};
use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpResponse};
use crate::infra::tx::{
    commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxError, TxFileChange,
    DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_wireless_uci;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::shared::{
    build_write_receipt, canonical_uci_ref, find_json_object_body, is_valid_uci_value,
    parse_uci_file, write_board_header, UciSection,
};

pub(super) fn is_mlo_active_in_uci(uci: &[UciSection]) -> bool {
    uci.iter().any(|s| {
        s.stype == "wifi-iface"
            && !s.opt_bool("disabled", false)
            && (s.opt_bool("mlo", false)
                || s.opt("mld").is_some_and(|m| !m.is_empty())
                || s.lists.get("device").is_some_and(|l| l.len() > 1))
    })
}

/// Canonical managed Wi-Fi 7 MLD identity matching `zte-sqm-helpers/src/wifi7/engine.rs:409-431`.
pub(crate) fn is_managed_mlo_iface(sec: &UciSection) -> bool {
    sec.stype == "wifi-iface"
        && sec.name == "zte_wifi7_mlo"
        && sec.opt("zte_owner") == Some("zte-wifi7-v2")
        && sec.opt("ifname") == Some("zte-mld0")
        && sec.opt("mode") == Some("ap")
        && sec.opt("mlo") == Some("1")
}

pub(crate) fn section_is_mlo_iface(sec: &UciSection) -> bool {
    sec.name == "zte_wifi7_mlo"
        || sec.opt("ifname") == Some("zte-mld0")
        || sec.opt_bool("mlo", false)
        || sec.opt("mld").is_some_and(|m| !m.is_empty())
        || sec.lists.get("device").is_some_and(|l| l.len() > 1)
}

pub(super) fn is_excluded_primary_ap_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.starts_with("zmesh_ext") {
        return true;
    }
    lower.split(|c| c == '_' || c == '-').any(|tok| {
        matches!(tok, "guest" | "iot" | "extra" | "ext" | "backhaul" | "bh")
    })
}

/// Shared primary AP priority matching `zte-sqm-helpers/src/wifi7/engine.rs:2388-2427`.
pub(crate) fn primary_ap_priority(sec: &UciSection, radio_name: &str) -> Option<u8> {
    if sec.stype != "wifi-iface" || sec.opt_bool("disabled", false) || sec.opt("mode") != Some("ap") {
        return None;
    }
    if sec.opt_bool("zmesh_suspended", false) || sec.opt_bool("isolate", false) || sec.opt_bool("guest", false) {
        return None;
    }
    if sec.opt("network") != Some("lan") {
        return None;
    }
    if is_managed_mlo_iface(sec) || section_is_mlo_iface(sec) {
        return None;
    }
    if is_excluded_primary_ap_name(&sec.name) || sec.opt_bool("backhaul", false) || sec.opt("multi_ap") == Some("1") {
        return None;
    }
    let role = sec
        .opt("zte_role")
        .or_else(|| sec.opt("zmesh_role"))
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(role.as_str(), "guest" | "iot" | "extra" | "backhaul") {
        return None;
    }
    let explicit = sec.opt_bool("zte_primary", false)
        || sec.opt_bool("zmesh_primary", false)
        || role == "primary";
    if explicit {
        return Some(4);
    }
    if sec.name == format!("zmesh_ap_{radio_name}") || sec.name.starts_with("zmesh_ap_") {
        return Some(3);
    }
    if sec.name == format!("default_{radio_name}") {
        return Some(2);
    }
    Some(1)
}

/// Select the strictly managed MLO primary AP section (`zte_wifi7_mlo` + `zte_owner='zte-wifi7-v2'`).
pub(crate) fn select_primary_mlo_section(w_uci: &[UciSection]) -> Option<usize> {
    w_uci
        .iter()
        .enumerate()
        .find(|(_, s)| {
            s.stype == "wifi-iface"
                && !s.opt_bool("disabled", false)
                && s.opt("mode").unwrap_or("ap") == "ap"
                && is_managed_mlo_iface(s)
        })
        .map(|(idx, _)| idx)
}

/// Select the unique primary AP index on `radio_name` matching `zte-wifi7` tie rejection.
pub(crate) fn select_primary_ap_for_radio(
    w_uci: &[UciSection],
    radio_name: &str,
) -> Result<Option<usize>, String> {
    let mut best_prio = 0u8;
    let mut best_idx: Option<usize> = None;
    let mut tied = false;
    for (idx, sec) in w_uci.iter().enumerate() {
        if sec.stype != "wifi-iface" {
            continue;
        }
        let dev = sec
            .opt("device")
            .map(str::to_string)
            .or_else(|| sec.lists.get("device").map(|l| l.join(" ")))
            .unwrap_or_default();
        if dev != radio_name {
            continue;
        }
        let Some(prio) = primary_ap_priority(sec, radio_name) else {
            continue;
        };
        if prio > best_prio {
            best_prio = prio;
            best_idx = Some(idx);
            tied = false;
        } else if prio == best_prio {
            tied = true;
        }
    }
    if tied {
        return Err(format!("{radio_name} 有多个同级候选主热点，无法唯一判定"));
    }
    Ok(best_idx)
}

/// Deterministic role classifier for `wifi-iface` sections (`mlo|third_party_mlo|primary|guest|iot|extra|backhaul`).
pub(super) fn classify_wifi_iface_roles(w_uci: &[UciSection]) -> Vec<(&'static str, bool)> {
    let mut out = vec![("extra", false); w_uci.len()];
    let mut has_active_managed_mlo = false;
    let mut radios: BTreeSet<String> = BTreeSet::new();

    for (idx, s) in w_uci.iter().enumerate() {
        if s.stype != "wifi-iface" {
            continue;
        }
        let disabled = s.opt_bool("disabled", false);
        let mode = s.opt("mode").unwrap_or("ap");
        let net = s.opt("network").unwrap_or("lan");
        if mode != "ap"
            || s.name.starts_with("zmesh_bh_")
            || s.name.contains("_bh")
            || s.opt_bool("backhaul", false)
            || s.opt("multi_ap") == Some("1")
        {
            out[idx] = ("backhaul", false);
            continue;
        }
        if s.name.starts_with("zmesh_guest_")
            || s.name.contains("_guest")
            || net == "guest"
            || (s.opt_bool("isolate", false) && net != "lan")
        {
            out[idx] = ("guest", false);
            continue;
        }
        if s.name.starts_with("zmesh_iot_") || s.name.contains("_iot") || net == "iot" {
            out[idx] = ("iot", false);
            continue;
        }
        if is_managed_mlo_iface(s) {
            let is_pri = !disabled;
            if is_pri {
                has_active_managed_mlo = true;
            }
            out[idx] = ("mlo", is_pri);
            continue;
        }
        if section_is_mlo_iface(s) {
            out[idx] = ("third_party_mlo", false);
            continue;
        }
        if s.name.starts_with("zmesh_extra_") || s.name.starts_with("zmesh_ext") {
            out[idx] = ("extra", false);
            continue;
        }
        let radio = s
            .opt("device")
            .map(str::to_string)
            .or_else(|| s.lists.get("device").and_then(|l| l.first().cloned()))
            .unwrap_or_default();
        if !radio.is_empty() {
            radios.insert(radio);
        }
    }

    if !has_active_managed_mlo {
        for radio in radios {
            if let Ok(Some(idx)) = select_primary_ap_for_radio(w_uci, &radio) {
                out[idx] = ("primary", true);
            }
        }
    }
    out
}

/// Canonical 802.11r truth check aligned with `zte-sqm-helpers/src/wifi7/engine.rs`:
/// anything other than unset / empty / `0` / `off` / `no` / `false` (case-insensitive)
/// counts as 802.11r enabled on a `wifi-iface`.
pub(crate) fn is_uci_11r_enabled(val: Option<&str>) -> bool {
    !matches!(
        val.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        None | Some("") | Some("0") | Some("off") | Some("no") | Some("false")
    )
}

fn is_wifi_iface_radio_disabled(w_uci: &[UciSection], iface: &UciSection) -> bool {
    let mut devs: Vec<&str> = Vec::new();
    if let Some(d) = iface.opt("device").filter(|s| !s.trim().is_empty()) {
        devs.push(d.trim());
    }
    if let Some(list) = iface.lists.get("device") {
        for d in list {
            if !d.trim().is_empty() {
                devs.push(d.trim());
            }
        }
    }
    if devs.is_empty() {
        return false;
    }
    let mut matched_any = false;
    for dev in devs {
        if let Some(radio) = w_uci
            .iter()
            .find(|s| s.stype == "wifi-device" && s.name == dev)
        {
            matched_any = true;
            if !radio.opt_bool("disabled", false) {
                return false;
            }
        }
    }
    matched_any
}

/// Collect canonical UCI section refs for all enabled AP `wifi-iface` sections
/// (whose radio is not disabled) that still have `ieee80211r` active.
pub(crate) fn collect_active_11r_wifi_sections(w_uci: &[UciSection]) -> Vec<String> {
    w_uci
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.stype == "wifi-iface"
                && !s.opt_bool("disabled", false)
                && s.opt("mode").unwrap_or("ap") == "ap"
                && !is_wifi_iface_radio_disabled(w_uci, s)
                && is_uci_11r_enabled(s.opt("ieee80211r"))
        })
        .map(|(idx, _)| canonical_uci_ref(w_uci, idx))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::domains_net) enum WirelessUciOp {
    Set(String, String),
    DeleteQuiet(String),
    Commit(&'static str),
}

/// Unified 802.11r/FT cleanup for any `wifi-iface` section limited strictly to explicit
/// FT-only hostapd options so `zmesh_orig_*` restoration metadata is NEVER wiped.
pub(super) fn append_disable_11r_cleanup_ops(
    ops: &mut Vec<WirelessUciOp>,
    uref: &str,
    sec: &UciSection,
) -> bool {
    ops.push(WirelessUciOp::Set(
        format!("wireless.{uref}.ieee80211r"),
        "0".to_string(),
    ));
    for ft_opt in [
        "mobility_domain",
        "ft_over_ds",
        "ft_psk_generate_local",
        "r0kh",
        "r1kh",
        "pmk_r1_push",
        "nasid",
        "r1_key_holder",
        "r0_key_lifetime",
        "reassociation_deadline",
        "ft_iface",
    ] {
        if sec.opt(ft_opt).is_some() || sec.lists.contains_key(ft_opt) {
            ops.push(WirelessUciOp::DeleteQuiet(format!(
                "wireless.{uref}.{ft_opt}"
            )));
        }
    }
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetMloReplyOutcome {
    AcceptedPending { mlo_json: String, raw_json: String },
    AlreadyTarget { mlo_json: String, raw_json: String },
    Rejected { error: String, mlo_json: String, raw_json: String },
}

pub(super) fn parse_set_mlo_params(body: &str) -> Result<(bool, String), String> {
    let en_opt = extract_json_bool(body, "enabled");
    let mlo_opt = extract_json_bool(body, "mlo");
    let en = match (en_opt, mlo_opt) {
        (Some(a), Some(b)) if a != b => {
            return Err("enabled 与 mlo 参数冲突，请仅传递一致的布尔值".to_string());
        }
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => {
            return Err("缺少必需的布尔参数 enabled 或 mlo".to_string());
        }
    };
    let disable_80211r = extract_json_bool(body, "disable_80211r")
        .or_else(|| extract_json_bool(body, "force_disable_80211r"))
        .unwrap_or(false);
    let source_band = extract_json_string(body, "source_band")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(source_band.as_str(), "" | "2g" | "5g") {
        return Err("source_band 必须是 2g、5g 或空字符串".to_string());
    }
    let upgrade_wpa3 = extract_json_bool(body, "upgrade_wpa3").unwrap_or(false);
    let keep_current_creds = extract_json_bool(body, "keep_current_creds").unwrap_or(true);
    let encryption = extract_json_string(body, "encryption")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(encryption.as_str(), "" | "sae" | "sae-compat") {
        return Err(
            "MLO 加密模式仅支持 sae (WPA3-SAE) 或 sae-compat (WPA2/WPA3 兼容模式)".to_string(),
        );
    }

    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("disable_80211r", disable_80211r);
    w.kv_str("source_band", &source_band);
    w.kv_bool("upgrade_wpa3", upgrade_wpa3);
    w.kv_bool("keep_current_creds", keep_current_creds);
    if !encryption.is_empty() {
        w.kv_str("encryption", &encryption);
    }
    w.end_obj();
    Ok((en, w.into_string()))
}

pub(crate) fn classify_set_mlo_reply(stdout: &str) -> Result<SetMloReplyOutcome, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("zte-wifi7 returned empty response".to_string());
    }
    let val = zte_ota::json::parse_json(trimmed)
        .map_err(|e| format!("zte-wifi7 returned invalid JSON: {e}"))?;
    let ok = val
        .get_bool("ok")
        .ok_or_else(|| "zte-wifi7 JSON missing boolean 'ok'".to_string())?;
    let mlo_obj = val
        .get("mlo")
        .filter(|v| v.as_object().is_some())
        .ok_or_else(|| "zte-wifi7 JSON missing object 'mlo'".to_string())?;
    let err = val.get_str("error").unwrap_or("").to_string();
    let mlo_raw = find_json_object_body(trimmed, "mlo")
        .map(|b| format!("{{{b}}}"))
        .unwrap_or_else(|| "{}".to_string());
    if !ok {
        return Ok(SetMloReplyOutcome::Rejected {
            error: if err.is_empty() {
                "MLO 控制器拒绝执行该操作".to_string()
            } else {
                err
            },
            mlo_json: mlo_raw,
            raw_json: trimmed.to_string(),
        });
    }
    let pending = mlo_obj
        .get_bool("pending")
        .ok_or_else(|| "zte-wifi7 JSON missing boolean 'mlo.pending'".to_string())?;
    if pending {
        let op_id = mlo_obj
            .get_str("operation_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "zte-wifi7 pending response missing non-empty 'mlo.operation_id'".to_string()
            })?;
        let op_target = mlo_obj
            .get_str("op_target")
            .map(str::trim)
            .filter(|s| matches!(*s, "enable" | "disable"))
            .ok_or_else(|| {
                "zte-wifi7 pending response missing valid 'mlo.op_target' (enable|disable)"
                    .to_string()
            })?;
        let _ = (op_id, op_target);
        Ok(SetMloReplyOutcome::AcceptedPending {
            mlo_json: mlo_raw,
            raw_json: trimmed.to_string(),
        })
    } else {
        Ok(SetMloReplyOutcome::AlreadyTarget {
            mlo_json: mlo_raw,
            raw_json: trimmed.to_string(),
        })
    }
}

#[cfg(test)]
pub(in crate::domains_net) fn render_set_mlo_accepted_response(
    domain: &str,
    en: bool,
    mlo_json: &str,
    raw_json: &str,
    board: &BoardCapabilities,
) -> HttpResponse {
    render_set_mlo_accepted_response_with_tx(domain, en, mlo_json, raw_json, board, None)
}

fn render_set_mlo_accepted_response_with_tx(
    domain: &str,
    en: bool,
    mlo_json: &str,
    raw_json: &str,
    board: &BoardCapabilities,
    tx_commit: Option<&TxCommitResult>,
) -> HttpResponse {
    let parsed_mlo = zte_ota::json::parse_json(mlo_json).ok();
    let op_id = parsed_mlo
        .as_ref()
        .and_then(|v| v.get_str("operation_id"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let op_target = parsed_mlo
        .as_ref()
        .and_then(|v| v.get_str("op_target"))
        .map(str::trim)
        .filter(|s| matches!(*s, "enable" | "disable"))
        .map(str::to_string);
    let (Some(op_id), Some(op_target)) = (op_id, op_target) else {
        return HttpResponse::error_json(
            502,
            "MLO_BAD_RESPONSE",
            "zte-wifi7 pending response missing non-empty operation_id or valid op_target",
            "mlo-accepted",
        );
    };
    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!("MLO 切换已受理（目标={}），后台执行中", if en { "开启" } else { "关闭" }),
    );
    if tx_commit.is_some() {
        receipt.runtime_applied = false;
    }
    let mut w = JsonWriter::with_capacity(768 + raw_json.len());
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_str("domain", domain);
    w.kv_str("action", "set_mlo");
    w.kv_bool("enabled", en);
    w.kv_bool("accepted", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", false);
    w.kv_str("operation_id", &op_id);
    w.kv_str("op_target", &op_target);
    if let Some(deadline) = parsed_mlo
        .as_ref()
        .and_then(|v| v.get("op_deadline_sec"))
        .and_then(|v| v.as_u64())
    {
        w.kv_u64("op_deadline_sec", deadline);
    }
    if let Some(t) = tx_commit {
        t.to_json_fields(&mut w);
    } else {
        w.kv_bool("pending", true);
    }
    w.kv_raw("mlo", mlo_json);
    w.kv_raw("wifi7_live", raw_json);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(202, w.into_string())
}

/// Validate pre-helper baseline UCI bundle using strict syntax validation ONLY so
/// `/usr/sbin/zte-wifi7 set-mlo 1` is permitted to upgrade legacy `channel='auto'` /
/// `htmode='HT40+'` configs into EHT fixed-channel MLO configs.
fn validate_pre_mlo_uci_bundle(files: &[TxFileChange]) -> Result<(), TxError> {
    for change in files {
        if let (Some(ref pkg), Some(ref bytes)) = (&change.uci_pkg, &change.content) {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                TxError::validation(format!("UCI 包 '{pkg}' 内容非有效 UTF-8"))
            })?;
            validate_uci_strict(text).map_err(|e| {
                TxError::validation(format!("UCI 包 '{pkg}' 语法校验失败: {e}"))
            })?;
        }
    }
    Ok(())
}

/// Dispatch `set_mlo` under Class A (`commit_timed_tx`), snapshotting `/etc/config/wireless`
/// (+ `zte_roam`/`zmesh`/`zte_mesh` if present) BEFORE invoking `/usr/sbin/zte-wifi7 set-mlo <0|1>`,
/// so the detached `ferro-ops tx-watchdog` auto-restores all pre-MLO configs on disconnect.
pub(super) fn handle_live_set_mlo_response(
    domain: &str,
    en: bool,
    stdin_json: &str,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let bin = "/usr/sbin/zte-wifi7";
    if !Path::new(bin).exists() {
        return HttpResponse::error_json(
            503,
            "MLO_HELPER_MISSING",
            "未检测到 MLO 控制器 /usr/sbin/zte-wifi7",
            request_id,
        );
    }

    handle_live_set_mlo_with_runner(None, domain, en, board, request_id, |arg| {
        crate::live_hw::run_cmd_capture_timeout_with_stdin(
            bin,
            &["set-mlo", arg],
            Some(stdin_json.as_bytes()),
            8000,
        )
    })
}

fn handle_live_set_mlo_with_runner<F>(
    sysroot: Option<&Path>,
    domain: &str,
    en: bool,
    board: &BoardCapabilities,
    request_id: &str,
    helper_runner: F,
) -> HttpResponse
where
    F: FnOnce(&str) -> Result<(i32, String, String), String>,
{
    let wireless_raw = match fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/wireless"))
    {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("读取 /etc/config/wireless 失败: {e}"),
                request_id,
            );
        }
    };
    let mut bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            wireless_raw,
            0,
        ))
        .with_hook(ReloadHook::Wireless)
        .with_min_confirm_ms(if sysroot.is_none() {
            DEFAULT_MIN_CONFIRM_MS
        } else {
            0
        });
    if let Ok(roam_raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/zte_roam")) {
        if !roam_raw.trim().is_empty() {
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "zte_roam",
                    "/etc/config/zte_roam",
                    roam_raw,
                    0,
                ))
                .with_hook(ReloadHook::Roaming);
        }
    }
    if let Ok(zmesh_raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/zmesh")) {
        if !zmesh_raw.trim().is_empty() {
            bundle = bundle
                .with_file(TxFileChange::uci("zmesh", "/etc/config/zmesh", zmesh_raw, 0))
                .with_hook(ReloadHook::Zmesh);
        }
    }
    if let Ok(zte_mesh_raw) =
        fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/zte_mesh"))
    {
        if !zte_mesh_raw.trim().is_empty() {
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "zte_mesh",
                    "/etc/config/zte_mesh",
                    zte_mesh_raw,
                    0,
                ))
                .with_hook(ReloadHook::Zmesh);
        }
    }

    let arg = if en { "1" } else { "0" };
    let mut helper_res: Option<Result<(i32, String, String), String>> = None;
    let tx_commit = match commit_timed_tx(sysroot, &bundle, validate_pre_mlo_uci_bundle, || {
        helper_res = Some(helper_runner(arg));
        Ok(())
    }) {
        Ok(res) => res,
        Err(err) => return err.to_http_response(request_id),
    };

    let (_, stdout, stderr) =
        match helper_res.unwrap_or_else(|| Err("helper did not run".to_string())) {
            Ok(res) => res,
            Err(e) if e.contains("timed out") => {
                if sysroot.is_none() {
                    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
                }
                return HttpResponse::error_json(
                    503,
                    "MLO_TIMEOUT",
                    "等待 MLO 控制器响应超时，请稍后查询状态，切勿重复提交",
                    request_id,
                );
            }
            Err(e) => {
                if !tx_commit.reused_chain {
                    crate::wan_mode::abort_net_tx(sysroot, &tx_commit.tx_id);
                }
                return HttpResponse::error_json(
                    503,
                    "MLO_HELPER_UNAVAILABLE",
                    &format!("无法执行 MLO 控制器: {e}"),
                    request_id,
                );
            }
        };
    if sysroot.is_none() {
        crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    }

    let outcome = match classify_set_mlo_reply(&stdout) {
        Ok(o) => o,
        Err(e) => {
            if !tx_commit.reused_chain {
                crate::wan_mode::abort_net_tx(sysroot, &tx_commit.tx_id);
            }
            let extra = stderr.trim();
            let msg = if extra.is_empty() {
                e
            } else {
                format!("{e} ({extra})")
            };
            return HttpResponse::error_json(502, "MLO_BAD_RESPONSE", &msg, request_id);
        }
    };

    match outcome {
        SetMloReplyOutcome::Rejected {
            error,
            mlo_json,
            raw_json,
        } => {
            if !tx_commit.reused_chain {
                crate::wan_mode::abort_net_tx(sysroot, &tx_commit.tx_id);
            }
            let mut w = JsonWriter::with_capacity(512 + raw_json.len());
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("code", "MLO_CONFLICT");
            w.kv_str("error", &error);
            w.kv_str("message", &error);
            w.kv_str("request_id", request_id);
            w.kv_raw("details", &mlo_json);
            w.kv_raw("mlo", &mlo_json);
            w.kv_raw("wifi7_live", &raw_json);
            w.end_obj();
            HttpResponse::json(409, w.into_string()).with_header("X-Request-Id", request_id)
        }
        SetMloReplyOutcome::AcceptedPending { mlo_json, raw_json } => {
            render_set_mlo_accepted_response_with_tx(
                domain,
                en,
                &mlo_json,
                &raw_json,
                board,
                Some(&tx_commit),
            )
        }
        SetMloReplyOutcome::AlreadyTarget { mlo_json, raw_json } => {
            if !tx_commit.reused_chain {
                crate::wan_mode::abort_net_tx(sysroot, &tx_commit.tx_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::Unknown,
                format!("MLO 已处于目标状态（{}）", if en { "开启" } else { "关闭" }),
            );
            let mut w = JsonWriter::with_capacity(512 + raw_json.len());
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_str("domain", domain);
            w.kv_str("action", "set_mlo");
            w.kv_bool("enabled", en);
            w.kv_bool("pending", false);
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", true);
            w.kv_raw("mlo", &mlo_json);
            w.kv_raw("wifi7_live", &raw_json);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
    }
}

/// Sysroot / offline-test Class A `set_mlo` transaction exercising full `UciPackage` staging,
/// `validate_wireless_uci` (EHT + 802.11r mutual exclusion), and `commit_timed_tx`.
pub(super) fn handle_sysroot_set_mlo_tx(
    domain: &str,
    en: bool,
    body: &str,
    sysroot: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let mut pkg = match UciPackage::load(sysroot, "wireless") {
        Ok(p) => p,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("读取 /etc/config/wireless 失败: {e}"),
                request_id,
            );
        }
    };
    let disable_11r = extract_json_bool(body, "disable_80211r")
        .or_else(|| extract_json_bool(body, "force_disable_80211r"))
        .unwrap_or(false);
    let enc = extract_json_string(body, "encryption")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "sae".to_string());

    let mut roam_raw_opt: Option<String> = None;
    let mut zmesh_raw_opt: Option<String> = None;

    if en {
        if disable_11r {
            let iface_refs: Vec<String> = pkg
                .sections_of_type("wifi-iface")
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    s.name()
                        .filter(|n| !n.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("@wifi-iface[{i}]"))
                })
                .collect();
            for sref in iface_refs {
                pkg.set(&sref, "ieee80211r", "0");
            }
            if sysroot.join("etc/config/zte_roam").exists() {
                if let Ok(mut rp) = UciPackage::load(sysroot, "zte_roam") {
                    rp.ensure_named_section("roam", "global");
                    rp.set("global", "ieee80211r", "0");
                    roam_raw_opt = Some(rp.render());
                }
            }
            if sysroot.join("etc/config/zmesh").exists() {
                if let Ok(mut zp) = UciPackage::load(sysroot, "zmesh") {
                    zp.ensure_named_section("zmesh", "global");
                    zp.set("global", "roam_11r", "0");
                    zmesh_raw_opt = Some(zp.render());
                }
            }
        }
        let radios: Vec<String> = pkg
            .sections_of_type("wifi-device")
            .iter()
            .filter_map(|s| s.name().map(str::to_string))
            .collect();
        let (fallback_ssid, fallback_key) = pkg
            .sections_of_type("wifi-iface")
            .iter()
            .find(|s| s.get("mode").unwrap_or("ap") == "ap" && s.get("ssid").is_some())
            .map(|s| {
                (
                    s.get("ssid").unwrap_or("FerroWiFi7").to_string(),
                    s.get("key").unwrap_or("FerroMlo1234").to_string(),
                )
            })
            .unwrap_or_else(|| ("FerroWiFi7".to_string(), "FerroMlo1234".to_string()));
        pkg.ensure_named_section("wifi-iface", "zte_wifi7_mlo");
        pkg.set("zte_wifi7_mlo", "zte_owner", "zte-wifi7-v2");
        pkg.set("zte_wifi7_mlo", "ifname", "zte-mld0");
        pkg.set("zte_wifi7_mlo", "mode", "ap");
        pkg.set("zte_wifi7_mlo", "network", "lan");
        pkg.set("zte_wifi7_mlo", "mlo", "1");
        pkg.set("zte_wifi7_mlo", "disabled", "0");
        if !radios.is_empty() {
            let refs: Vec<&str> = radios.iter().map(String::as_str).collect();
            pkg.set_list("zte_wifi7_mlo", "device", &refs);
        }
        pkg.set("zte_wifi7_mlo", "ssid", &fallback_ssid);
        pkg.set("zte_wifi7_mlo", "encryption", &enc);
        pkg.set("zte_wifi7_mlo", "key", &fallback_key);
    } else if pkg.section_by_name("zte_wifi7_mlo").is_some() {
        pkg.set("zte_wifi7_mlo", "disabled", "1");
        pkg.set("zte_wifi7_mlo", "mlo", "0");
    }

    let mut bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            pkg.render(),
            0,
        ))
        .with_hook(ReloadHook::Wireless)
        .with_min_confirm_ms(0);
    if let Some(raw) = roam_raw_opt {
        bundle = bundle
            .with_file(TxFileChange::uci("zte_roam", "/etc/config/zte_roam", raw, 0))
            .with_hook(ReloadHook::Roaming);
    }
    if let Some(raw) = zmesh_raw_opt {
        bundle = bundle.with_file(TxFileChange::uci("zmesh", "/etc/config/zmesh", raw, 0));
    }

    let tx_commit = match commit_timed_tx(Some(sysroot), &bundle, validate_wireless_uci, || Ok(())) {
        Ok(res) => res,
        Err(err) => return err.to_http_response(request_id),
    };

    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!("MLO set_mlo({}) committed under 90s auto-rollback transaction", if en { 1 } else { 0 }),
    );
    receipt.runtime_applied = false;
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_str("domain", domain);
    w.kv_str("action", "set_mlo");
    w.kv_bool("enabled", en);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", false);
    tx_commit.to_json_fields(&mut w);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub(super) fn is_valid_eht_htmode(ht: &str) -> bool {
    matches!(
        ht.trim().to_ascii_uppercase().as_str(),
        "EHT20" | "EHT40" | "EHT80" | "EHT160" | "EHT320"
    )
}

pub(super) fn is_valid_mlo_ssid(s: &str) -> bool {
    let t = s.trim();
    (1..=32).contains(&t.len())
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
        && is_valid_uci_value(t)
}

pub(super) fn is_valid_mlo_key(k: &str) -> bool {
    (8..=63).contains(&k.len())
        && !k.bytes().any(|b| b < 0x20 || b == 0x7f)
        && is_valid_uci_value(k)
}

/// 纯 UCI 判定：是否存在受管 Wi-Fi 7 MLO 拓扑（`zte_wifi7_mlo` + `zte_owner='zte-wifi7-v2'` + `zte-mld0` + `ap` + `mlo=1`）。
/// 与现有 `has_managed_mlo_in_uci` (`wireless.rs:2166`) 保持同语义：只要受管 MLO 节存在且未显式移除（含 configured 状态）即视为互斥保护态，
/// 避免在关闭/暂挂瞬态写入 `ieee80211r=1` 造成重启后冲突（P1-S03）。
/// 若调用方仅需“未 disabled 的主 MLO AP 索引”，继续使用 `select_primary_mlo_section(w_uci)`。
pub(crate) fn is_managed_mlo_active_in_uci(w_uci: &[UciSection]) -> bool {
    w_uci
        .iter()
        .any(|s| s.stype == "wifi-iface" && is_managed_mlo_iface(s))
}

/// 纯 UCI 护栏：若 `enable_11r == true` 且受管 MLO 活跃，返回 `Err((409, "MLO_CONFLICT", ...))`。
/// 供已持有 `WIFI7_LOCK_PATH` 且已解析 `w_uci` 的调用方（如 `roaming.rs`）避免二次读盘。
pub(crate) fn reject_11r_if_mlo_active_in_uci(
    w_uci: &[UciSection],
    enable_11r: bool,
) -> Result<(), (u16, &'static str, String)> {
    if enable_11r && is_managed_mlo_active_in_uci(w_uci) {
        return Err((
            409,
            "MLO_CONFLICT",
            "当前已开启 Wi-Fi 7 MLO，802.11r 快速漫游与其互斥，不可开启".to_string(),
        ));
    }
    Ok(())
}

/// 跨领域护栏：供 `zmesh/actions.rs` 等未预解析 wireless UCI 的调用方直接使用。
/// `enable_11r == false` 时立即返回 `Ok(())`（零磁盘 I/O）。
pub(crate) fn reject_11r_if_mlo_active(
    sysroot: Option<&Path>,
    enable_11r: bool,
) -> Result<(), (u16, &'static str, String)> {
    if !enable_11r {
        return Ok(());
    }
    let w_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    reject_11r_if_mlo_active_in_uci(&w_uci, true)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrimaryWifiTargets {
    /// true 表示命中受管 MLO 主接口（`zte_wifi7_mlo`），false 表示普通双频/单频主 AP。
    pub is_mlo: bool,
    /// 目标 UCI section ref 与当前 encryption，如 `("wireless.zte_wifi7_mlo", "sae")`。
    pub ap_refs: Vec<(String, String)>,
    /// 受影响的射频 section 名列表：MLO 模式下取 `wifi-iface.device`（单值或 list）并集；
    /// 非 MLO 模式下取 `[r5_name, r2_name]` 去重非空列表。
    pub radio_names: Vec<String>,
    /// 当目标 AP 未设置 encryption 或为 `"none"` 且用户设置密码时允许的默认加密：
    /// MLO 模式下固定为 `"sae"`（对齐 `wireless.rs:1686, 2620`），非 MLO 模式下为 `"sae-mixed"`。
    pub default_encryption: &'static str,
}

fn push_unique_radio(out: &mut Vec<String>, raw: &str) {
    let name = raw.trim();
    if !name.is_empty() && !out.iter().any(|x| x == name) {
        out.push(name.to_string());
    }
}

/// 统一主热点与关联射频定位入口（供 `setup_wizard/optimize.rs`、`setup_wizard/model.rs` 与 `zmesh/creds.rs` 复用）。
/// - 优先调用 `select_primary_mlo_section(w_uci)`；若受管 MLO 存在但暂时 `disabled='1'`（暂停广播），仍识别该受管 MLD（绝不退回普通附加 LAN 热点），返回其绑定的全部射频（绝不硬编码退回 `radio0`/`radio1`），`default_encryption = "sae"`。
/// - 非 MLO 模式委托 `select_primary_ap_for_radio(w_uci, r5_name/r2_name)`，保持同级多候选 tie-rejection 报错语义，
///   仅当 2.4G 与 5G SSID 相同（或 5G 为空）时合并返回双频主 AP（对齐 `setup_wizard/model.rs:572–599`）。
pub(crate) fn resolve_primary_wifi_targets(
    w_uci: &[UciSection],
    r5_name: &str,
    r2_name: &str,
) -> Result<PrimaryWifiTargets, String> {
    // 1. Strictly prefer managed MLO primary AP (canonical 5-field identity), including
    //    temporarily paused (`disabled='1'`) managed MLD so callers never fall back to an
    //    ordinary additional LAN AP.
    if let Some(idx) = select_primary_mlo_section(w_uci)
        .or_else(|| w_uci.iter().position(is_managed_mlo_iface))
    {
        let sec = &w_uci[idx];
        let uref = canonical_uci_ref(w_uci, idx);
        let mut radio_names = Vec::new();
        if let Some(d) = sec.opt("device") {
            for tok in d.split_ascii_whitespace() {
                push_unique_radio(&mut radio_names, tok);
            }
        }
        if let Some(list) = sec.lists.get("device") {
            for d in list {
                push_unique_radio(&mut radio_names, d);
            }
        }
        return Ok(PrimaryWifiTargets {
            is_mlo: true,
            ap_refs: vec![(
                format!("wireless.{uref}"),
                sec.opt("encryption").unwrap_or("").to_string(),
            )],
            radio_names,
            default_encryption: "sae",
        });
    }

    // 2. Non-MLO: delegate per-band selection to shared priority/tie-rejection helper
    //    without swallowing tie ambiguities.
    let pick_band = |radio: &str| -> Result<Option<(usize, &UciSection)>, String> {
        if radio.is_empty() {
            return Ok(None);
        }
        Ok(select_primary_ap_for_radio(w_uci, radio)?.map(|i| (i, &w_uci[i])))
    };

    let p5 = pick_band(r5_name)?;
    let p2 = if r2_name != r5_name {
        pick_band(r2_name)?
    } else {
        None
    };

    let mut ap_refs = Vec::new();
    match (p5, p2) {
        (Some((i5, s5)), Some((i2, s2))) => {
            ap_refs.push((
                format!("wireless.{}", canonical_uci_ref(w_uci, i5)),
                s5.opt("encryption").unwrap_or("").to_string(),
            ));
            let ssid5 = s5.opt("ssid").unwrap_or("").trim();
            let ssid2 = s2.opt("ssid").unwrap_or("").trim();
            if ssid5.is_empty() || ssid2 == ssid5 {
                ap_refs.push((
                    format!("wireless.{}", canonical_uci_ref(w_uci, i2)),
                    s2.opt("encryption").unwrap_or("").to_string(),
                ));
            }
        }
        (Some((i5, s5)), None) => {
            ap_refs.push((
                format!("wireless.{}", canonical_uci_ref(w_uci, i5)),
                s5.opt("encryption").unwrap_or("").to_string(),
            ));
        }
        (None, Some((i2, s2))) => {
            ap_refs.push((
                format!("wireless.{}", canonical_uci_ref(w_uci, i2)),
                s2.opt("encryption").unwrap_or("").to_string(),
            ));
        }
        (None, None) => {}
    }

    let mut radio_names = Vec::new();
    push_unique_radio(&mut radio_names, r5_name);
    push_unique_radio(&mut radio_names, r2_name);

    Ok(PrimaryWifiTargets {
        is_mlo: false,
        ap_refs,
        radio_names,
        default_encryption: "sae-mixed",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ferro_common::tx::{read_manifest, tx_dir_path};

    use crate::infra::tx::{confirm_tx, rollback_tx, tx_status};

    static MLO_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_mlo_sysroot(tag: &str) -> PathBuf {
        let id = MLO_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-mlo-p1-2-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    const LEGACY_WIRELESS: &str = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel 'auto'
\toption htmode 'HT40+'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'LegacyAP'
\toption encryption 'psk2'
\toption key 'SuperSecretPass1'
";

    const SAMPLE_NET: &str = "\
config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
";

    #[test]
    fn p1_2_chained_tx1_stays_intact_on_already_target_and_conflict409_and_bundles_zte_mesh() {
        let root = temp_mlo_sysroot("chain");
        let board = BoardCapabilities::g100s_17n3();
        fs::write(root.join("etc/config/network"), SAMPLE_NET).unwrap();
        fs::write(root.join("etc/config/wireless"), LEGACY_WIRELESS).unwrap();
        fs::write(
            root.join("etc/config/zte_mesh"),
            "config zte_mesh 'global'\n\toption roam_11r '1'\n",
        )
        .unwrap();

        // 1. Arm an active tx1 modifying /etc/config/network
        let mutated_net = SAMPLE_NET.replace("192.168.10.1", "192.168.77.1");
        let tx1_bundle = TxBundle::new("network_core")
            .with_file(TxFileChange::uci(
                "network",
                "/etc/config/network",
                &mutated_net,
                0o600,
            ))
            .with_hook(ReloadHook::Network)
            .with_min_confirm_ms(0)
            .with_timeout_secs(Some(30));
        let tx1 = commit_timed_tx(Some(&root), &tx1_bundle, |_| Ok(()), || Ok(())).unwrap();
        assert!(!tx1.reused_chain);

        // 2. Chained set_mlo returning AlreadyTarget MUST NOT abort tx1!
        let already_json = r#"{"ok":true,"mlo":{"pending":false,"enabled":true}}"#;
        let resp_already = handle_live_set_mlo_with_runner(
            Some(&root),
            "wireless",
            true,
            &board,
            "req-already",
            |_| Ok((0, already_json.to_string(), String::new())),
        );
        assert_eq!(resp_already.status, 200);
        let st_after_already = tx_status(Some(&root));
        assert!(
            st_after_already.pending,
            "tx1 must stay pending after chained AlreadyTarget: {st_after_already:?}"
        );
        // Verify `/etc/config/zte_mesh` was snapshotted into the manifest
        let m = read_manifest(&tx_dir_path(Some(&root))).unwrap().unwrap();
        assert!(
            m.files.iter().any(|f| f.target_path == "/etc/config/zte_mesh"),
            "zte_mesh must be snapshotted in manifest: {:?}",
            m.files
        );

        // 3. Chained set_mlo returning Conflict409 (Rejected) MUST NOT abort tx1!
        let conflict_json =
            r#"{"ok":false,"error":"MLO_11R_CONFLICT","mlo":{"pending":false,"enabled":false}}"#;
        let resp_409 = handle_live_set_mlo_with_runner(
            Some(&root),
            "wireless",
            true,
            &board,
            "req-409",
            |_| Ok((0, conflict_json.to_string(), String::new())),
        );
        assert_eq!(resp_409.status, 409);
        let st_after_409 = tx_status(Some(&root));
        assert!(
            st_after_409.pending,
            "tx1 must stay pending after chained Conflict409: {st_after_409:?}"
        );

        // 4. Rolling back the preserved chained transaction restores original pre-tx1 network!
        let rb = rollback_tx(Some(&root), Some(&st_after_409.tx_id), None).unwrap();
        assert_eq!(rb.phase, "rolled_back");
        assert_eq!(
            fs::read_to_string(root.join("etc/config/network")).unwrap(),
            SAMPLE_NET
        );

        // 5. Without an active tx1, legacy channel='auto'/HT40+ pre-MLO config is accepted,
        //    and AlreadyTarget cleanly aborts the standalone transaction back to idle!
        let resp_solo = handle_live_set_mlo_with_runner(
            Some(&root),
            "wireless",
            true,
            &board,
            "req-solo",
            |_| Ok((0, already_json.to_string(), String::new())),
        );
        assert_eq!(resp_solo.status, 200);
        assert!(!tx_status(Some(&root)).pending);

        // 6. AcceptedPending on legacy channel='auto'/HT40+ arms tx cleanly (202)
        let pending_json = r#"{"ok":true,"mlo":{"pending":true,"operation_id":"op-1","op_target":"enable","op_deadline_sec":60}}"#;
        let resp_acc = handle_live_set_mlo_with_runner(
            Some(&root),
            "wireless",
            true,
            &board,
            "req-acc",
            |_| Ok((0, pending_json.to_string(), String::new())),
        );
        assert_eq!(resp_acc.status, 202);
        let st_acc = tx_status(Some(&root));
        assert!(st_acc.pending);
        let _ = confirm_tx(Some(&root), Some(&st_acc.tx_id), None);

        let _ = fs::remove_dir_all(&root);
    }
}
