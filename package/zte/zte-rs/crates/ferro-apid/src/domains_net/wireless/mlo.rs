// SPDX-License-Identifier: GPL-2.0-only
//! MLO identity detection, primary AP selection, 802.11r cleanup,
//! `set_mlo` protocol codec/dispatch, and cross-domain MLO guards.

use std::collections::BTreeSet;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpResponse};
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

pub(in crate::domains_net) fn render_set_mlo_accepted_response(
    domain: &str,
    en: bool,
    mlo_json: &str,
    raw_json: &str,
    board: &BoardCapabilities,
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
    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!("MLO 切换已受理（目标={}），后台执行中", if en { "开启" } else { "关闭" }),
    );
    let mut w = JsonWriter::with_capacity(512 + raw_json.len());
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_str("domain", domain);
    w.kv_str("action", "set_mlo");
    w.kv_bool("enabled", en);
    w.kv_bool("accepted", true);
    w.kv_bool("pending", true);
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
    w.kv_raw("mlo", mlo_json);
    w.kv_raw("wifi7_live", raw_json);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(202, w.into_string())
}

/// Dispatch `set_mlo` strictly to `/usr/sbin/zte-wifi7 set-mlo <0|1>` with zero UCI pre-mutation.
/// Normalization parameters travel over piped stdin (closed EOF), never argv.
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
    let arg = if en { "1" } else { "0" };
    let (_, stdout, stderr) = match crate::live_hw::run_cmd_capture_timeout_with_stdin(
        bin,
        &["set-mlo", arg],
        Some(stdin_json.as_bytes()),
        8000,
    ) {
        Ok(res) => res,
        Err(e) if e.contains("timed out") => {
            crate::live_hw::invalidate_live_caches_for_pkg("wireless");
            return HttpResponse::error_json(
                503,
                "MLO_TIMEOUT",
                "等待 MLO 控制器响应超时，请稍后查询状态，切勿重复提交",
                request_id,
            );
        }
        Err(e) => {
            return HttpResponse::error_json(
                503,
                "MLO_HELPER_UNAVAILABLE",
                &format!("无法执行 MLO 控制器: {e}"),
                request_id,
            );
        }
    };
    crate::live_hw::invalidate_live_caches_for_pkg("wireless");

    let outcome = match classify_set_mlo_reply(&stdout) {
        Ok(o) => o,
        Err(e) => {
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
            render_set_mlo_accepted_response(domain, en, &mlo_json, &raw_json, board)
        }
        SetMloReplyOutcome::AlreadyTarget { mlo_json, raw_json } => {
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
