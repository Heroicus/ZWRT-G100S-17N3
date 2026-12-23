// SPDX-License-Identifier: GPL-2.0-only
//! One-click setup optimization orchestration (Steps 0-5 + selective reloads) and `POST` handler.

use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::domains_net::{
    build_write_receipt, parse_uci_file, resolve_primary_wifi_targets, write_board_header,
    UciSection,
};
use crate::http::{extract_json_string, extract_json_u64, HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::BoardCapabilities;

use super::audit::evaluate_audit;
use super::collect::{collect_audit_current, has_active_proxy_core};
use super::live_exec::{
    is_live_execution, is_setup_completed, mark_setup_completed, run_reload_sync,
    select_wifi_reload_plan, spawn_delayed_reload, spawn_delayed_wifi_full_restart,
    uci_add_list_live, uci_commit_live, uci_delete_quiet_live, uci_set_live, WifiReloadPlan,
};
use super::model::{
    effective_mlo_topology_on, extract_bool_flex, find_uci_section_ref, has_negative_json_number,
    is_high_power_country, resolve_safe_fixed_channel, validate_safe_input, DnsPreset,
    OptimizeProfile, OptimizeStep, WanAction, CN_FAST_DNS,
    DEFAULT_DOWN_MBPS, DEFAULT_UP_MBPS, MAX_MBPS, MIN_DOWN_MBPS, MIN_UP_MBPS,
    RECOMMENDED_DNS_CACHESIZE, SAFE_CPU_MAX_KHZ, SAFE_CPU_MIN_KHZ,
};

/// Planned UCI mutations and resolved metadata for Step 4 Wi-Fi optimization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WifiOptimizePlan {
    pub(super) uci_sets: Vec<(String, String, bool)>,
    pub(super) uci_dirty: bool,
    pub(super) radio_uci_dirty: bool,
    pub(super) pinned_5g_ch: Option<&'static str>,
    pub(super) pinned_2g_ch: Option<&'static str>,
}

fn is_valid_eht_htmode(ht: &str) -> bool {
    matches!(
        ht.trim().to_ascii_uppercase().as_str(),
        "EHT20" | "EHT40" | "EHT80" | "EHT160" | "EHT320"
    )
}

/// Build Step 4 `wifi-device` + primary AP UCI edits using `resolve_primary_wifi_targets`.
///
/// - Always plans `wifi-device` radio optimizations (5G `EHT160`, safe fixed channels, country,
///   `disabled=0`, and keeping MLO-bound radios in EHT mode) even when `toggle_mlo_target` is
///   `Some(_)`, so `zte-wifi7 set-mlo` sees the updated radio config after lock release.
/// - Refuses simultaneous SSID/key edits during an MLO topology toggle without mutating UCI.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_wifi_optimize_ops(
    wifi_uci: &[UciSection],
    r5_name: &str,
    r2_name: &str,
    before_5g_htmode: &str,
    before_5g_disabled: bool,
    before_2g_disabled: bool,
    preserve_country: bool,
    target_country: &str,
    init_pinned_5g_ch: Option<&'static str>,
    init_pinned_2g_ch: Option<&'static str>,
    wifi_ssid: &str,
    wifi_password: &str,
    toggle_mlo_target: Option<bool>,
) -> Result<WifiOptimizePlan, String> {
    let editing_creds = !wifi_ssid.is_empty() || !wifi_password.is_empty();
    if toggle_mlo_target.is_some() && editing_creds {
        return Err(
            "切换 Wi-Fi 7 MLO 拓扑期间无法同时修改 Wi-Fi 名称或密码，请先完成 MLO 切换后再单独修改"
                .to_string(),
        );
    }

    let targets = if editing_creds {
        let t = resolve_primary_wifi_targets(wifi_uci, r5_name, r2_name)?;
        if t.ap_refs.is_empty() {
            return Err(
                "未找到可安全修改的主 Wi-Fi AP 接口（已保护访客/IoT 等独立热点不被覆盖）"
                    .to_string(),
            );
        }
        Some(t)
    } else {
        // Pure radio optimization must not abort over non-MLO primary AP tie ambiguity.
        resolve_primary_wifi_targets(wifi_uci, r5_name, r2_name).ok()
    };
    let is_mlo_target = targets.as_ref().is_some_and(|t| t.is_mlo);
    let ensure_mlo_eht = is_mlo_target || toggle_mlo_target == Some(true);

    let r5_sec = wifi_uci
        .iter()
        .find(|s| s.stype == "wifi-device" && s.name == r5_name);
    let r2_sec = wifi_uci
        .iter()
        .find(|s| s.stype == "wifi-device" && s.name == r2_name);
    let pinned_5g_ch = match r5_sec {
        Some(sec) => resolve_safe_fixed_channel("5g", "EHT160", sec.opt("channel").unwrap_or("")),
        None => init_pinned_5g_ch,
    };
    let pinned_2g_ch = match r2_sec {
        Some(sec) => {
            let ht = sec.opt("htmode").unwrap_or("EHT40");
            let eff_ht = if ensure_mlo_eht && !is_valid_eht_htmode(ht) {
                "EHT40"
            } else {
                ht
            };
            resolve_safe_fixed_channel("2g", eff_ht, sec.opt("channel").unwrap_or(""))
        }
        None => init_pinned_2g_ch,
    };

    let mut uci_sets: Vec<(String, String, bool)> = Vec::new();
    let mut radio_uci_dirty = false;

    if r5_sec.is_some() || wifi_uci.is_empty() {
        uci_sets.push((format!("wireless.{r5_name}.htmode"), "EHT160".to_string(), false));
        if let Some(safe_ch5) = pinned_5g_ch {
            uci_sets.push((
                format!("wireless.{r5_name}.channel"),
                safe_ch5.to_string(),
                false,
            ));
            radio_uci_dirty = true;
        }
        if !preserve_country {
            uci_sets.push((
                format!("wireless.{r5_name}.country"),
                target_country.to_string(),
                false,
            ));
            radio_uci_dirty = true;
        }
        uci_sets.push((format!("wireless.{r5_name}.disabled"), "0".to_string(), false));
        let r5_ht = r5_sec.and_then(|s| s.opt("htmode")).unwrap_or("");
        let r5_dis = r5_sec.is_some_and(|s| s.opt_bool("disabled", false));
        if !r5_ht.eq_ignore_ascii_case("EHT160")
            || !before_5g_htmode.eq_ignore_ascii_case("EHT160")
            || r5_dis
            || before_5g_disabled
        {
            radio_uci_dirty = true;
        }
    }

    if r2_sec.is_some() && r2_name != r5_name {
        let r2_ht = r2_sec.and_then(|s| s.opt("htmode")).unwrap_or("");
        if ensure_mlo_eht && !is_valid_eht_htmode(r2_ht) {
            uci_sets.push((format!("wireless.{r2_name}.htmode"), "EHT40".to_string(), false));
            radio_uci_dirty = true;
        }
        if let Some(safe_ch2) = pinned_2g_ch {
            uci_sets.push((
                format!("wireless.{r2_name}.channel"),
                safe_ch2.to_string(),
                false,
            ));
            radio_uci_dirty = true;
        }
        if !preserve_country {
            uci_sets.push((
                format!("wireless.{r2_name}.country"),
                target_country.to_string(),
                false,
            ));
            radio_uci_dirty = true;
        }
        uci_sets.push((format!("wireless.{r2_name}.disabled"), "0".to_string(), false));
        let r2_dis = r2_sec.is_some_and(|s| s.opt_bool("disabled", false));
        if r2_dis || before_2g_disabled {
            radio_uci_dirty = true;
        }
    }

    // Ensure any additional radio bound to the managed MLD stays in EHT mode.
    if is_mlo_target {
        if let Some(ref t) = targets {
            for rname in &t.radio_names {
                if rname == r5_name || rname == r2_name {
                    continue;
                }
                if let Some(sec) = wifi_uci
                    .iter()
                    .find(|s| s.stype == "wifi-device" && s.name == *rname)
                {
                    let ht = sec.opt("htmode").unwrap_or("");
                    if !is_valid_eht_htmode(ht) {
                        let target_ht = if sec.opt("band").unwrap_or("").eq_ignore_ascii_case("2g")
                        {
                            "EHT40"
                        } else {
                            "EHT160"
                        };
                        uci_sets.push((
                            format!("wireless.{rname}.htmode"),
                            target_ht.to_string(),
                            false,
                        ));
                        radio_uci_dirty = true;
                    }
                }
            }
        }
    }

    let mut uci_dirty = radio_uci_dirty;
    if editing_creds {
        if let Some(ref t) = targets {
            for (ap_ref, enc) in &t.ap_refs {
                if !wifi_ssid.is_empty() {
                    uci_sets.push((format!("{ap_ref}.ssid"), wifi_ssid.to_string(), false));
                    uci_dirty = true;
                }
                if !wifi_password.is_empty() {
                    if enc.is_empty() || enc == "none" {
                        uci_sets.push((
                            format!("{ap_ref}.encryption"),
                            t.default_encryption.to_string(),
                            false,
                        ));
                    }
                    uci_sets.push((format!("{ap_ref}.key"), wifi_password.to_string(), true));
                    uci_dirty = true;
                }
            }
        }
    }

    Ok(WifiOptimizePlan {
        uci_sets,
        uci_dirty,
        radio_uci_dirty,
        pinned_5g_ch,
        pinned_2g_ch,
    })
}

/// `POST /api/system/setup/optimize`
///
/// Applies validated optimal configuration across WAN, hardware NAT offload & multi-core RPS,
/// SQM QoS / BBR / AQL, Wi-Fi 7 (160MHz + CN + MLO), and DNS cache/upstreams.
pub fn handle_setup_optimize(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let Ok(body) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "请求体不是有效 UTF-8", req_id);
    };

    // 0. Lightweight dismiss action (`{"action":"dismiss"}`): mark completed without touching UCI
    if let Some(action_raw) = extract_json_string(body, "action") {
        let action = action_raw.trim();
        if !action.is_empty() {
            if let Err(e) = validate_safe_input(action, 32, false) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
            }
            if action == "dismiss" {
                let written = match mark_setup_completed(sysroot, tx_state_dir, "dismiss") {
                    Ok(w) => w,
                    Err(e) => {
                        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, req_id);
                    }
                };
                let setup_completed = written || is_setup_completed(sysroot);
                let receipt = build_write_receipt(
                    board,
                    HwProgrammed::NotApplicable,
                    "setup wizard dismissed and persisted to /etc/ferro-setup.done",
                );
                let mut w = JsonWriter::with_capacity(512);
                w.begin_obj();
                write_board_header(&mut w, board);
                w.kv_bool("ok", true);
                w.kv_str("action", "dismiss");
                w.kv_bool("setup_completed", setup_completed);
                w.kv_str("note", "已标记新手配置完成，后续不再在顶栏提示");
                w.key("receipt");
                receipt.write_json(&mut w);
                w.end_obj();
                return HttpResponse::json(200, w.into_string());
            }
            if !matches!(action, "optimize" | "apply") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "action 仅支持 optimize、apply 或 dismiss",
                    req_id,
                );
            }
        }
    }

    // 1. Parse & strictly validate all inputs BEFORE touching any config
    let profile_str = extract_json_string(body, "profile").unwrap_or_else(|| "max_speed".to_string());
    if let Err(e) = validate_safe_input(&profile_str, 32, false) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
    }
    let Some(profile) = OptimizeProfile::parse(&profile_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "profile 仅支持 max_speed、gaming 或 balanced",
            req_id,
        );
    };

    let wan_action_str =
        extract_json_string(body, "wan_action").unwrap_or_else(|| "keep".to_string());
    if let Err(e) = validate_safe_input(&wan_action_str, 16, false) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
    }
    let Some(wan_action) = WanAction::parse(&wan_action_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "wan_action 仅支持 keep、pppoe 或 dhcp",
            req_id,
        );
    };

    let dns_preset_str =
        extract_json_string(body, "dns_preset").unwrap_or_else(|| "keep".to_string());
    if let Err(e) = validate_safe_input(&dns_preset_str, 16, false) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
    }
    let Some(dns_preset) = DnsPreset::parse(&dns_preset_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "dns_preset 仅支持 keep、cn_fast 或 isp",
            req_id,
        );
    };

    if has_negative_json_number(body, "down_mbps") || has_negative_json_number(body, "up_mbps") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "宽带上下行带宽不能为负数",
            req_id,
        );
    }
    let down_req = extract_json_u64(body, "down_mbps");
    let up_req = extract_json_u64(body, "up_mbps");
    if let Some(d) = down_req {
        if d > 0 && !(MIN_DOWN_MBPS..=MAX_MBPS).contains(&d) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "down_mbps 须在 10 ~ 10000 Mbps 之间",
                req_id,
            );
        }
    }
    if let Some(u) = up_req {
        if u > 0 && !(MIN_UP_MBPS..=MAX_MBPS).contains(&u) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "up_mbps 须在 5 ~ 10000 Mbps 之间",
                req_id,
            );
        }
    }

    let pppoe_user = extract_json_string(body, "pppoe_user").unwrap_or_default();
    let pppoe_pass = extract_json_string(body, "pppoe_pass").unwrap_or_default();
    let wifi_ssid = extract_json_string(body, "wifi_ssid").unwrap_or_default();
    let wifi_password = extract_json_string(body, "wifi_password").unwrap_or_default();

    // Unconditionally validate any supplied string fields to reject injection attempts early.
    if !pppoe_user.is_empty() && validate_safe_input(&pppoe_user, 128, false).is_err() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "PPPoE 宽带账号包含非法字符或超出长度限制",
            req_id,
        );
    }
    if !pppoe_pass.is_empty() && validate_safe_input(&pppoe_pass, 128, false).is_err() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "PPPoE 密码包含非法字符或超出长度限制",
            req_id,
        );
    }
    if !wifi_ssid.is_empty() && validate_safe_input(&wifi_ssid, 32, true).is_err() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "Wi-Fi 名称须在 32 字节以内且不含禁止字符",
            req_id,
        );
    }
    if !wifi_password.is_empty() {
        if wifi_password.len() < 8 || wifi_password.len() > 63 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "Wi-Fi 密码长度须在 8 ~ 63 个字符之间",
                req_id,
            );
        }
        if validate_safe_input(&wifi_password, 63, true).is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "Wi-Fi 密码包含非法字符",
                req_id,
            );
        }
    }

    let hw_offload_optimize = extract_bool_flex(body, "hw_offload_optimize").unwrap_or(true);
    let qos_optimize = extract_bool_flex(body, "qos_optimize").unwrap_or(true);
    let wifi_optimize = extract_bool_flex(body, "wifi_optimize").unwrap_or(true);
    let wifi_mlo = extract_bool_flex(body, "wifi_mlo").unwrap_or(true);
    let dns_optimize = extract_bool_flex(body, "dns_optimize").unwrap_or(true);
    let dns_override = extract_bool_flex(body, "dns_override").unwrap_or(false);

    // 2. Capture pre-optimization audit state
    let before_cur = collect_audit_current(sysroot);
    let before_report = evaluate_audit(&before_cur);

    if wan_action == WanAction::Pppoe
        && pppoe_user.is_empty()
        && before_cur.wan_username.is_empty()
    {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "切换为 PPPoE 拨号时必须填写宽带账号",
            req_id,
        );
    }

    let eff_down_mbps = match down_req {
        Some(v) if v > 0 => v,
        _ => {
            if before_cur.down_mbps >= 300 {
                before_cur.down_mbps
            } else {
                DEFAULT_DOWN_MBPS
            }
        }
    };
    let eff_up_mbps = match up_req {
        Some(v) if v > 0 => v,
        _ => {
            if before_cur.up_mbps >= 20 {
                before_cur.up_mbps
            } else {
                DEFAULT_UP_MBPS
            }
        }
    };

    let live = is_live_execution(sysroot, tx_state_dir);
    let mut projected = before_cur.clone();
    let mut steps: Vec<OptimizeStep> = Vec::with_capacity(5);
    let mut need_network_reload = false;
    let mut need_firewall_reload = false;
    let mut wifi_reload_plan = WifiReloadPlan::None;
    let mut wifi_radio_uci_dirty = false;
    let mut wifi_radio_detail = String::new();

    // ------------------------------------------------------------------------
    // Step 1: WAN configuration (default keep -> never interrupts broadband)
    // ------------------------------------------------------------------------
    match wan_action {
        WanAction::Keep => {
            steps.push(OptimizeStep {
                id: "wan",
                title: "宽带上网设置",
                status: "skipped",
                detail: "保持当前宽带拨号设置不变，避免误断网".to_string(),
            });
        }
        WanAction::Pppoe => {
            let mut ok = true;
            let mut err_msg = String::new();
            if live {
                let res = (|| -> Result<(), String> {
                    let _net_guard = crate::wan_mode::lock_network_write(None)?;
                    uci_set_live("network.wan", "interface", false)?;
                    uci_set_live("network.wan.proto", "pppoe", false)?;
                    uci_delete_quiet_live("network.wan.disabled");
                    uci_delete_quiet_live("network.wan.auto");
                    if !pppoe_user.is_empty() {
                        uci_set_live("network.wan.username", &pppoe_user, false)?;
                    }
                    if !pppoe_pass.is_empty() {
                        uci_set_live("network.wan.password", &pppoe_pass, true)?;
                    }
                    uci_commit_live("network")
                })();
                if let Err(e) = res {
                    ok = false;
                    err_msg = e;
                } else {
                    need_network_reload = true;
                }
            }
            if ok {
                projected.has_network_uci = true;
                projected.wan_proto = "pppoe".to_string();
                if !pppoe_user.is_empty() {
                    projected.wan_username = pppoe_user.clone();
                }
                let detail = if !pppoe_pass.is_empty() {
                    "已配置 PPPoE 宽带拨号并更新账号与密码（密码已脱敏不回显）".to_string()
                } else if !pppoe_user.is_empty() {
                    "已配置 PPPoE 宽带拨号并更新宽带账号（保持原密码）".to_string()
                } else {
                    "已切换为 PPPoE 宽带拨号（沿用既有账号配置）".to_string()
                };
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "applied",
                    detail,
                });
            } else {
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "failed",
                    detail: err_msg,
                });
            }
        }
        WanAction::Dhcp => {
            let mut ok = true;
            let mut err_msg = String::new();
            if live {
                let res = (|| -> Result<(), String> {
                    let _net_guard = crate::wan_mode::lock_network_write(None)?;
                    uci_set_live("network.wan", "interface", false)?;
                    uci_set_live("network.wan.proto", "dhcp", false)?;
                    uci_delete_quiet_live("network.wan.disabled");
                    uci_delete_quiet_live("network.wan.auto");
                    uci_delete_quiet_live("network.wan.username");
                    uci_delete_quiet_live("network.wan.password");
                    uci_commit_live("network")
                })();
                if let Err(e) = res {
                    ok = false;
                    err_msg = e;
                } else {
                    need_network_reload = true;
                }
            }
            if ok {
                projected.has_network_uci = true;
                projected.wan_proto = "dhcp".to_string();
                projected.wan_username.clear();
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "applied",
                    detail: "已切换为自动获取 IP (DHCP) 模式".to_string(),
                });
            } else {
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "failed",
                    detail: err_msg,
                });
            }
        }
    }

    // ------------------------------------------------------------------------
    // Step 2: Hardware NAT Offload + Dual-Core Hardware IRQ Isolation + CPU Freq
    // ------------------------------------------------------------------------
    if !hw_offload_optimize {
        steps.push(OptimizeStep {
            id: "hw_offload",
            title: "NPU 硬件卸载与双核中断隔离",
            status: "skipped",
            detail: "未勾选硬件 NAT 卸载与双核硬件中断隔离优化".to_string(),
        });
    } else {
        let mut ok = true;
        let mut err_msg = String::new();
        if live {
            let fw_uci = parse_uci_file(Path::new("/etc/config/firewall"));
            let fw_ref = find_uci_section_ref(&fw_uci, "firewall", "defaults", |_| true)
                .unwrap_or_else(|| "firewall.@defaults[0]".to_string());
            let fw_dirty = !before_cur.has_firewall_uci
                || !before_cur.flow_offloading
                || !before_cur.flow_offloading_hw
                || !before_cur.synflood_protect;
            let net_dirty = !before_cur.has_network_uci || before_cur.packet_steering != 0;

            let res = (|| -> Result<(), String> {
                let _net_guard = crate::wan_mode::lock_network_write(None)?;
                let net_uci = parse_uci_file(Path::new("/etc/config/network"));
                let net_gref = find_uci_section_ref(&net_uci, "network", "globals", |_| true);
                uci_set_live(&format!("{fw_ref}.flow_offloading"), "1", false)?;
                uci_set_live(&format!("{fw_ref}.flow_offloading_hw"), "1", false)?;
                uci_set_live(&format!("{fw_ref}.synflood_protect"), "1", false)?;
                uci_commit_live("firewall")?;
                if fw_dirty {
                    need_firewall_reload = true;
                }

                // Keep/restore `packet_steering=0` for ZX279133 dual-core hardware IRQ isolation
                // (CPU0: wired/PON/WOE/IPsec; CPU1: Wi-Fi 7 mt7996e). Never force software RPS=1.
                let gref = match net_gref {
                    Some(r) => r,
                    None => {
                        uci_set_live("network.globals", "globals", false)?;
                        "network.globals".to_string()
                    }
                };
                uci_set_live(&format!("{gref}.packet_steering"), "0", false)?;
                uci_delete_quiet_live(&format!("{gref}.steering_flows"));
                if before_cur.bridge_upstream_bare_pon || !before_cur.l2br_pon_omci_unmapped.is_empty()
                {
                    let explicit_disabled = net_uci
                        .iter()
                        .find(|s| s.stype == "interface" && s.name == "wan_bridge")
                        .and_then(|s| s.opt("l2br_untagged"))
                        .map(|v| v.trim() == "0")
                        .unwrap_or(false);
                    if !explicit_disabled {
                        let (epon_ok, gpon_ok) = crate::live_hw::enable_l2br_untagged_params(None);
                        if !epon_ok && !gpon_ok {
                            return Err("启用 NPU L2 桥 untagged 直通参数失败（l2br_epon_untagged / l2br_gpon_untagged）".to_string());
                        }
                        if net_uci
                            .iter()
                            .any(|s| s.stype == "interface" && s.name == "wan_bridge")
                        {
                            uci_set_live("network.wan_bridge.l2br_untagged", "1", false)?;
                        }
                    }
                }
                uci_commit_live("network")?;
                if net_dirty {
                    need_network_reload = true;
                }

                // Ensure `g100s-lowlat` IRQ isolation daemon is enabled/started if installed
                if Path::new("/etc/init.d/g100s-lowlat").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/g100s-lowlat",
                        &["enable"],
                        3000,
                    );
                    if before_cur.lowlat_stopped {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/g100s-lowlat",
                            &["start"],
                            5000,
                        );
                    }
                }

                // Keep/restore `cpufreq` `performance @ 1200 MHz` (respects strict 1200 MHz OPP ceiling)
                if Path::new("/etc/init.d/cpufreq").exists()
                    && (before_cur.cpu_governor != "performance"
                        || before_cur.cpu_max_khz != Some(SAFE_CPU_MAX_KHZ))
                {
                    let cf_uci = parse_uci_file(Path::new("/etc/config/cpufreq"));
                    let cf_ref = find_uci_section_ref(&cf_uci, "cpufreq", "cpufreq", |_| true)
                        .or_else(|| find_uci_section_ref(&cf_uci, "cpufreq", "settings", |_| true))
                        .unwrap_or_else(|| "cpufreq.@cpufreq[0]".to_string());
                    let _ = uci_set_live(&format!("{cf_ref}.governor"), "performance", false);
                    let _ = uci_set_live(
                        &format!("{cf_ref}.minfreq"),
                        &SAFE_CPU_MIN_KHZ.to_string(),
                        false,
                    );
                    let _ = uci_set_live(
                        &format!("{cf_ref}.maxfreq"),
                        &SAFE_CPU_MAX_KHZ.to_string(),
                        false,
                    );
                    if uci_commit_live("cpufreq").is_ok() {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/cpufreq",
                            &["restart"],
                            4000,
                        );
                    }
                }
                Ok(())
            })();
            if let Err(e) = res {
                ok = false;
                err_msg = e;
            }
        }

        if ok {
            projected.has_firewall_uci = true;
            projected.has_network_uci = true;
            projected.flow_offloading = true;
            projected.flow_offloading_hw = true;
            projected.synflood_protect = true;
            projected.packet_steering = 0;
            projected.steering_flows = 0;
            projected.cpu_governor = "performance".to_string();
            projected.cpu_max_khz = Some(SAFE_CPU_MAX_KHZ);
            projected.lowlat_stopped = false;
            steps.push(OptimizeStep {
                id: "hw_offload",
                title: "NPU 硬件卸载与双核中断隔离",
                status: "applied",
                detail: "已开启软件+NPU 硬件 NAT 卸载与 SYN 防护，保持双核硬件 IRQ 隔离 (packet_steering=0)、g100s-lowlat 与 CPU 满速 (performance @ 1200 MHz)".to_string(),
            });
        } else {
            steps.push(OptimizeStep {
                id: "hw_offload",
                title: "NPU 硬件卸载与双核中断隔离",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Step 3: Smart QoS (sqm-npu) + TCP BBR + Lowlat AQL
    // ------------------------------------------------------------------------
    if !qos_optimize {
        steps.push(OptimizeStep {
            id: "qos",
            title: "智能流控 QoS 与拥塞控制",
            status: "skipped",
            detail: "未勾选智能流控与拥塞控制优化".to_string(),
        });
    } else if before_cur.wan_mode_bridge && !before_cur.sqm_enabled {
        steps.push(OptimizeStep {
            id: "qos",
            title: "智能流控 QoS 与拥塞控制",
            status: "skipped",
            detail: "检测到光猫桥接模式，L2 透传流量不经过本机 L3 流控，已跳过默认启用 SQM".to_string(),
        });
    } else {
        let (target_down_kbps, target_up_kbps, target_autorate, sqm_profile, target_aql) =
            match profile {
                OptimizeProfile::MaxSpeed => (
                    eff_down_mbps.saturating_mul(1000),
                    eff_up_mbps.saturating_mul(1000),
                    false,
                    "throughput",
                    "auto",
                ),
                OptimizeProfile::Gaming => (
                    eff_down_mbps.saturating_mul(950),
                    eff_up_mbps.saturating_mul(950),
                    true,
                    "gaming",
                    "gaming",
                ),
                OptimizeProfile::Balanced => (
                    eff_down_mbps.saturating_mul(1000),
                    eff_up_mbps.saturating_mul(1000),
                    true,
                    "smart",
                    "auto",
                ),
            };
        let target_cc = "bbr";

        let mut ok = true;
        let mut err_msg = String::new();
        if live {
            let res = (|| -> Result<(), String> {
                uci_set_live("sqm-npu.wan", "wan", false)?;
                uci_set_live("sqm-npu.wan.enabled", "1", false)?;
                uci_set_live("sqm-npu.wan.download", &target_down_kbps.to_string(), false)?;
                uci_set_live("sqm-npu.wan.upload", &target_up_kbps.to_string(), false)?;
                uci_set_live(
                    "sqm-npu.wan.autorate",
                    if target_autorate { "1" } else { "0" },
                    false,
                )?;
                uci_set_live("sqm-npu.wan.profile", sqm_profile, false)?;
                uci_set_live("sqm-npu.wan.aql_mode", target_aql, false)?;
                uci_commit_live("sqm-npu")?;

                // Apply TCP congestion control (BBR)
                if Path::new("/usr/sbin/zte-npu-status").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/zte-npu-status",
                        &["set-tcp-cc", target_cc],
                        3000,
                    );
                }
                if let Ok(avail) =
                    fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
                {
                    if avail.split_ascii_whitespace().any(|tok| tok == target_cc) {
                        let _ = fs::write(
                            "/proc/sys/net/ipv4/tcp_congestion_control",
                            format!("{target_cc}\n"),
                        );
                    }
                }

                // Apply AQL via zte-lowlat
                if Path::new("/usr/sbin/zte-lowlat").exists() {
                    run_reload_sync("/usr/sbin/zte-lowlat", &["set-aql", target_aql], 5000)?;
                }

                // Reload sqm-npu service (fallback to sqm-npu-ctl apply)
                if Path::new("/etc/init.d/sqm-npu").exists() {
                    run_reload_sync("/etc/init.d/sqm-npu", &["reload"], 8000)?;
                } else if Path::new("/usr/sbin/sqm-npu-ctl").exists() {
                    run_reload_sync("/usr/sbin/sqm-npu-ctl", &["apply"], 8000)?;
                }
                Ok(())
            })();
            if let Err(e) = res {
                ok = false;
                err_msg = e;
            }
        }

        if ok {
            projected.has_sqm_uci = true;
            projected.sqm_enabled = true;
            projected.down_mbps = (target_down_kbps / 1000).max(1);
            projected.up_mbps = (target_up_kbps / 1000).max(1);
            projected.sqm_autorate = target_autorate;
            projected.aql_mode = target_aql.to_string();
            projected.tcp_cc = target_cc.to_string();

            let headroom_note = if profile == OptimizeProfile::Gaming {
                "（含 95% 防缓冲膨胀余量）"
            } else {
                ""
            };
            steps.push(OptimizeStep {
                id: "qos",
                title: "智能流控 QoS 与拥塞控制",
                status: "applied",
                detail: format!(
                    "已按{}配置流控：下行 {} Mbps / 上行 {} Mbps{}，autorate={}，TCP CC=bbr，AQL={}",
                    profile.label(),
                    projected.down_mbps,
                    projected.up_mbps,
                    headroom_note,
                    if target_autorate { "开启" } else { "关闭" },
                    target_aql
                ),
            });
        } else {
            steps.push(OptimizeStep {
                id: "qos",
                title: "智能流控 QoS 与拥塞控制",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Step 4: Wi-Fi 7 Full-Speed (5G EHT160 + CN + MLO + optional SSID/key)
    // ------------------------------------------------------------------------
    if !wifi_optimize {
        steps.push(OptimizeStep {
            id: "wifi",
            title: "Wi-Fi 7 无线满速配置",
            status: "skipped",
            detail: "未勾选无线满速优化，保持当前无线配置不变".to_string(),
        });
    } else {
        let mut ok = true;
        let mut err_msg = String::new();
        let r5_name = if before_cur.wifi_5g_radio.is_empty() {
            "radio1".to_string()
        } else {
            before_cur.wifi_5g_radio.clone()
        };
        let r2_name = if before_cur.wifi_2g_radio.is_empty() {
            "radio0".to_string()
        } else {
            before_cur.wifi_2g_radio.clone()
        };

        let preserve_country = is_high_power_country(&before_cur.wifi_country);
        let target_country = if preserve_country {
            before_cur.wifi_country.to_ascii_uppercase()
        } else {
            "CN".to_string()
        };
        let mut pinned_5g_ch: Option<&'static str> = resolve_safe_fixed_channel(
            "5g",
            "EHT160",
            if !before_cur.wifi_5g_configured_channel.is_empty() {
                &before_cur.wifi_5g_configured_channel
            } else {
                &before_cur.wifi_5g_channel
            },
        );
        let mut pinned_2g_ch: Option<&'static str> =
            resolve_safe_fixed_channel("2g", "EHT40", &before_cur.wifi_2g_channel);

        if live {
            let mlo_topo_on = effective_mlo_topology_on(&before_cur);
            let mlo_unsupported =
                wifi_mlo && !mlo_topo_on && before_cur.wifi_mlo_supported == Some(false);
            let has_wifi7_bin = Path::new("/usr/sbin/zte-wifi7").exists();
            let effective_want_mlo = if mlo_unsupported || !has_wifi7_bin {
                mlo_topo_on
            } else {
                wifi_mlo
            };
            let toggle_mlo_target = (has_wifi7_bin && mlo_topo_on != effective_want_mlo)
                .then_some(effective_want_mlo);

            if toggle_mlo_target.is_some() && (!wifi_ssid.is_empty() || !wifi_password.is_empty()) {
                ok = false;
                err_msg = "切换 Wi-Fi 7 MLO 拓扑期间无法同时修改 Wi-Fi 名称或密码，请先完成 MLO 切换后再单独修改".to_string();
            } else {
                // Commit wifi-device edits (EHT160 / safe channels / country / disabled=0) under
                // WIFI7_LOCK_PATH and drop the lock before invoking `zte-wifi7 set-mlo`.
                let res = (|| -> Result<WifiOptimizePlan, String> {
                    let _wifi_lock = crate::domains_net::try_lock_wifi_write(
                        Path::new(crate::domains_net::WIFI7_LOCK_PATH),
                        250,
                    )?;
                    let wifi_uci = parse_uci_file(Path::new("/etc/config/wireless"));
                    let plan = plan_wifi_optimize_ops(
                        &wifi_uci,
                        &r5_name,
                        &r2_name,
                        &before_cur.wifi_5g_htmode,
                        before_cur.wifi_5g_disabled,
                        before_cur.wifi_2g_disabled,
                        preserve_country,
                        &target_country,
                        pinned_5g_ch,
                        pinned_2g_ch,
                        &wifi_ssid,
                        &wifi_password,
                        toggle_mlo_target,
                    )?;
                    for (key, val, sensitive) in &plan.uci_sets {
                        uci_set_live(key, val, *sensitive)?;
                    }
                    if !plan.uci_sets.is_empty() {
                        uci_commit_live("wireless")?;
                    }
                    Ok(plan)
                })();
                match res {
                    Ok(plan) => {
                        pinned_5g_ch = plan.pinned_5g_ch;
                        pinned_2g_ch = plan.pinned_2g_ch;
                        wifi_radio_uci_dirty = plan.radio_uci_dirty;
                        wifi_reload_plan = select_wifi_reload_plan(
                            has_wifi7_bin,
                            mlo_topo_on,
                            before_cur.wifi_mlo_active,
                            effective_want_mlo,
                            plan.uci_dirty,
                        );
                    }
                    Err(e) => {
                        ok = false;
                        err_msg = e;
                    }
                }
            }
        }

        if ok {
            let mlo_unsupported = wifi_mlo && before_cur.wifi_mlo_supported == Some(false);
            let mlo_helper_missing = live && !Path::new("/usr/sbin/zte-wifi7").exists();
            projected.has_wireless_uci = true;
            projected.wifi_5g_htmode = "EHT160".to_string();
            if let Some(safe_ch5) = pinned_5g_ch {
                projected.wifi_5g_channel = safe_ch5.to_string();
                projected.wifi_5g_configured_channel = safe_ch5.to_string();
            }
            if let Some(safe_ch2) = pinned_2g_ch {
                projected.wifi_2g_channel = safe_ch2.to_string();
            }
            projected.wifi_country = target_country.clone();
            projected.wifi_5g_disabled = false;
            projected.wifi_2g_disabled = false;
            projected.wifi_mlo = if mlo_unsupported || mlo_helper_missing {
                before_cur.wifi_mlo
            } else {
                wifi_mlo
            };
            if !wifi_ssid.is_empty() {
                projected.wifi_ssid = wifi_ssid.clone();
            }

            let mut radio_parts = vec![
                if preserve_country {
                    format!("5GHz 已设为 EHT160 (160MHz)，保留高功率地区码 {target_country}")
                } else {
                    format!("5GHz 已设为 EHT160 (160MHz) + 地区码 {target_country} 满功率")
                },
                if preserve_country {
                    format!("2.4GHz 已启用并保留地区码 {target_country}")
                } else {
                    format!("2.4GHz 已启用并设为 {target_country}")
                },
            ];
            if let Some(safe_ch5) = pinned_5g_ch {
                radio_parts.push(format!("5GHz 信道已固定为安全非 DFS 信道 {safe_ch5}"));
            }
            if let Some(safe_ch2) = pinned_2g_ch {
                radio_parts.push(format!("2.4GHz 信道已固定为安全信道 {safe_ch2}"));
            }
            wifi_radio_detail = radio_parts.join("；");

            let mut parts = vec![
                radio_parts[0].clone(),
                radio_parts[1].clone(),
                if mlo_helper_missing && before_cur.wifi_mlo != wifi_mlo {
                    "未检测到 zte-wifi7 控制器，保持原 MLO 配置不变".to_string()
                } else if mlo_unsupported {
                    format!(
                        "Wi-Fi 7 MLO 暂未开启（{}）",
                        if before_cur.wifi_mlo_reason.is_empty() {
                            "存在 802.11r 等配置冲突"
                        } else {
                            before_cur.wifi_mlo_reason.as_str()
                        }
                    )
                } else if wifi_mlo {
                    "Wi-Fi 7 MLO 已受理开启".to_string()
                } else {
                    "Wi-Fi 7 MLO 已按需关闭".to_string()
                },
            ];
            for item in radio_parts.into_iter().skip(2) {
                parts.push(item);
            }
            if !wifi_ssid.is_empty() {
                parts.push(format!("主 SSID 已更新为「{wifi_ssid}」"));
            }
            if !wifi_password.is_empty() {
                parts.push("Wi-Fi 密码已安全更新（已脱敏不回显）".to_string());
            } else if wifi_ssid.is_empty() {
                parts.push("保持现有 Wi-Fi 名称与密码不变".to_string());
            }
            steps.push(OptimizeStep {
                id: "wifi",
                title: "Wi-Fi 7 无线满速配置",
                status: "applied",
                detail: parts.join("；"),
            });
        } else {
            steps.push(OptimizeStep {
                id: "wifi",
                title: "Wi-Fi 7 无线满速配置",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Step 5: DNS Cache (2000 memory-slim) & Upstream Preset (protects ipsec-gw split DNS)
    // ------------------------------------------------------------------------
    if !dns_optimize {
        steps.push(OptimizeStep {
            id: "dns",
            title: "DNS 上游与精简解析缓存",
            status: "skipped",
            detail: "未勾选 DNS 优化，保持当前解析配置不变".to_string(),
        });
    } else {
        let mut ok = true;
        let mut err_msg = String::new();
        let proxy_dns_active = has_active_proxy_core(sysroot);
        let protect_ipsec_dns = before_cur.ipsec_gw_dns_active;
        let preserve_custom_dns =
            !before_cur.dns_servers.is_empty() && !dns_override && dns_preset != DnsPreset::Keep;
        let skip_upstream_override =
            protect_ipsec_dns || (proxy_dns_active && !dns_override) || preserve_custom_dns;
        if live {
            let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
            let dns_ref = find_uci_section_ref(&dhcp_uci, "dhcp", "dnsmasq", |_| true)
                .unwrap_or_else(|| "dhcp.@dnsmasq[0]".to_string());

            let res = (|| -> Result<(), String> {
                uci_set_live(
                    &format!("{dns_ref}.cachesize"),
                    &RECOMMENDED_DNS_CACHESIZE.to_string(),
                    false,
                )?;
                uci_set_live(&format!("{dns_ref}.rebind_protection"), "1", false)?;
                // Protect ipsec-gw split DNS, active proxy cores, and custom upstreams unless explicitly overridden.
                if !skip_upstream_override {
                    match dns_preset {
                        DnsPreset::Keep => {}
                        DnsPreset::CnFast => {
                            uci_delete_quiet_live(&format!("{dns_ref}.server"));
                            for srv in CN_FAST_DNS {
                                uci_add_list_live(&format!("{dns_ref}.server"), srv)?;
                            }
                        }
                        DnsPreset::Isp => {
                            uci_delete_quiet_live(&format!("{dns_ref}.server"));
                            uci_set_live(&format!("{dns_ref}.noresolv"), "0", false)?;
                        }
                    }
                }
                uci_commit_live("dhcp")?;
                if Path::new("/etc/init.d/dnsmasq").exists() {
                    run_reload_sync("/etc/init.d/dnsmasq", &["reload"], 5000)?;
                }
                Ok(())
            })();
            if let Err(e) = res {
                ok = false;
                err_msg = e;
            }
        }

        if ok {
            projected.has_dhcp_uci = true;
            projected.dns_cachesize = RECOMMENDED_DNS_CACHESIZE;
            projected.rebind_protection = true;
            let preset_desc = if protect_ipsec_dns {
                "检测到已启用 ipsec-gw 分流 DNS，已保留原分流上游不覆盖"
            } else if proxy_dns_active && !dns_override {
                "检测到代理核心 (mihomo/sing-box/xray-core) 运行或启用中，已保留原上游 DNS 不覆盖"
            } else if preserve_custom_dns {
                "检测到已配置自定义上游 DNS，未强制覆盖（如需覆盖请显式确认）"
            } else {
                match dns_preset {
                    DnsPreset::Keep => "保持当前上游 DNS 列表不变",
                    DnsPreset::CnFast => {
                        projected.dns_servers =
                            CN_FAST_DNS.iter().map(|s| (*s).to_string()).collect();
                        "上游已切换为国内极速公共 DNS (223.5.5.5, 119.29.29.29)"
                    }
                    DnsPreset::Isp => {
                        projected.dns_servers.clear();
                        "已清除静态上游覆盖，使用运营商原生 DNS"
                    }
                }
            };
            steps.push(OptimizeStep {
                id: "dns",
                title: "DNS 上游与精简解析缓存",
                status: "applied",
                detail: format!(
                    "已设置省内存 DNS 缓存 {RECOMMENDED_DNS_CACHESIZE} 条并开启防重绑定保护；{preset_desc}"
                ),
            });
        } else {
            steps.push(OptimizeStep {
                id: "dns",
                title: "DNS 上游与精简解析缓存",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Selective Live Service Reloads (only reload services actually modified)
    // ------------------------------------------------------------------------
    let mut mlo_operation_id = String::new();
    let mut mlo_op_target = String::new();
    let mut mlo_wifi7_live_json: Option<String> = None;
    if live {
        // Clear any legacy shadow TSV files so GET handlers read freshly committed UCI truth.
        if hw_offload_optimize {
            let _ = fs::remove_file(tx_state_dir.join("firewall_defaults.tsv"));
            let _ = fs::remove_file(tx_state_dir.join("wan_globals.tsv"));
        }
        if qos_optimize {
            let _ = fs::remove_file(tx_state_dir.join("qos_state.tsv"));
        }
        if dns_optimize {
            let _ = fs::remove_file(tx_state_dir.join("dns_settings.tsv"));
        }
        if need_firewall_reload && Path::new("/etc/init.d/firewall").exists() {
            if let Err(e) = run_reload_sync("/etc/init.d/firewall", &["reload"], 8000) {
                if let Some(step) = steps.iter_mut().find(|s| s.id == "hw_offload") {
                    step.status = "failed";
                    step.detail = format!("防火墙重载失败: {e}");
                }
            }
        }
        if need_network_reload && Path::new("/etc/init.d/network").exists() {
            spawn_delayed_reload("/etc/init.d/network", vec!["reload".to_string()]);
        }
        match wifi_reload_plan {
            WifiReloadPlan::ToggleMlo(mlo_en) => {
                let label = if mlo_en { "开启" } else { "关闭" };
                let radio_prefix = if wifi_radio_detail.is_empty() {
                    String::new()
                } else {
                    format!("{wifi_radio_detail}；")
                };
                let fail_prefix = if wifi_radio_detail.is_empty() {
                    String::new()
                } else {
                    format!("已先提交射频参数（{wifi_radio_detail}）；")
                };
                let (status, detail) = match crate::live_hw::run_cmd_capture_timeout_with_stdin(
                    "/usr/sbin/zte-wifi7",
                    &["set-mlo", if mlo_en { "1" } else { "0" }],
                    Some(br#"{"disable_80211r":false,"source_band":"","upgrade_wpa3":false,"keep_current_creds":true}"#),
                    8000,
                ) {
                    Ok((_, stdout, _)) => match crate::domains_net::classify_set_mlo_reply(&stdout) {
                        Ok(outcome) => {
                            let (st, msg, mlo_json, raw_json) = match outcome {
                                crate::domains_net::SetMloReplyOutcome::AcceptedPending { mlo_json, raw_json } => (
                                    "pending",
                                    format!("{radio_prefix}Wi-Fi 7 MLO {label}任务已受理并在后台执行中"),
                                    mlo_json,
                                    raw_json,
                                ),
                                crate::domains_net::SetMloReplyOutcome::AlreadyTarget { mlo_json, raw_json } => {
                                    if wifi_radio_uci_dirty {
                                        spawn_delayed_wifi_full_restart();
                                    }
                                    (
                                        "applied",
                                        format!("{radio_prefix}Wi-Fi 7 MLO 已处于目标状态（{label}）"),
                                        mlo_json,
                                        raw_json,
                                    )
                                }
                                crate::domains_net::SetMloReplyOutcome::Rejected { error, mlo_json, raw_json } => {
                                    projected.wifi_mlo = before_cur.wifi_mlo;
                                    (
                                        "failed",
                                        format!("{fail_prefix}Wi-Fi 7 MLO 切换被拒绝: {error}"),
                                        mlo_json,
                                        raw_json,
                                    )
                                }
                            };
                            if let Some(id) = extract_json_string(&mlo_json, "operation_id") {
                                mlo_operation_id = id;
                            }
                            if let Some(tgt) = extract_json_string(&mlo_json, "op_target") {
                                mlo_op_target = tgt;
                            }
                            mlo_wifi7_live_json = Some(raw_json);
                            (st, msg)
                        }
                        Err(e) => {
                            projected.wifi_mlo = before_cur.wifi_mlo;
                            ("failed", format!("{fail_prefix}MLO 控制器返回非法响应: {e}"))
                        }
                    },
                    Err(e) => {
                        projected.wifi_mlo = before_cur.wifi_mlo;
                        ("failed", format!("{fail_prefix}调用 MLO 控制器失败: {e}"))
                    }
                };
                if let Some(step) = steps.iter_mut().find(|s| s.id == "wifi") {
                    step.status = status;
                    step.detail = detail;
                }
            }
            WifiReloadPlan::FullDualBandRestart => {
                // Full `/sbin/wifi down` -> 1s -> `/sbin/wifi up` keeps MLO 2.4G link0 + 5G link1 paired.
                spawn_delayed_wifi_full_restart();
            }
            WifiReloadPlan::None => {}
        }
        crate::live_hw::invalidate_all_live_caches();
    }

    // ------------------------------------------------------------------------
    // Compute post-optimization score & build response receipt
    // ------------------------------------------------------------------------
    let applied_count = steps.iter().filter(|s| s.status == "applied").count() as u64;
    let pending_count = steps.iter().filter(|s| s.status == "pending").count() as u64;
    let skipped_count = steps.iter().filter(|s| s.status == "skipped").count() as u64;
    let failed_count = steps.iter().filter(|s| s.status == "failed").count() as u64;
    let ok = failed_count == 0;

    let mut setup_completed = is_setup_completed(sysroot);
    if ok && failed_count == 0 && pending_count == 0 {
        if let Ok(written) = mark_setup_completed(sysroot, tx_state_dir, profile.as_str()) {
            if written {
                setup_completed = true;
            }
        }
    }

    let after_report = if live {
        let refreshed = collect_audit_current(None);
        evaluate_audit(&refreshed)
    } else {
        evaluate_audit(&projected)
    };

    let note = if !ok {
        format!(
            "部分优化项执行失败（成功 {applied_count}，跳过 {skipped_count}，失败 {failed_count}），请查看明细并重试"
        )
    } else if pending_count > 0 {
        format!(
            "已按{}提交 {applied_count} 项配置，另有 {pending_count} 项异步切换（MLO）正在后台执行，完成后请重新体检确认",
            profile.label()
        )
    } else if live && (wifi_reload_plan != WifiReloadPlan::None || need_network_reload) {
        format!(
            "已按{}完成 {applied_count} 项最优配置；无线/网络正在后台平滑重载，预计 5~10 秒内恢复并生效",
            profile.label()
        )
    } else if live {
        format!(
            "已按{}完成 {applied_count} 项最优配置并实时生效，未触发无线或宽带断网",
            profile.label()
        )
    } else {
        format!(
            "已完成{}配置校验与方案演练（{applied_count} 项已规划，{skipped_count} 项跳过；评分 {} -> {}）",
            profile.label(),
            before_report.score,
            after_report.score
        )
    };

    let receipt = build_write_receipt(
        board,
        if hw_offload_optimize && ok {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        format!(
            "setup wizard optimize ({}) applied={applied_count} skipped={skipped_count} failed={failed_count} live={live}",
            profile.as_str()
        ),
    );

    let reload_pending =
        live && (wifi_reload_plan != WifiReloadPlan::None || need_network_reload || pending_count > 0);
    let reload_eta_sec: u64 = if reload_pending { 8 } else { 0 };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", ok);
    w.kv_bool("setup_completed", setup_completed);
    w.kv_str("profile", profile.as_str());
    w.kv_bool("applied_live", live);
    w.kv_bool("pending", pending_count > 0);
    w.kv_u64("pending_count", pending_count);
    w.kv_str("operation_id", &mlo_operation_id);
    w.kv_str("op_target", &mlo_op_target);
    if let Some(ref w7) = mlo_wifi7_live_json {
        w.kv_raw("wifi7_live", w7);
    }
    w.kv_bool("reload_pending", reload_pending);
    w.kv_u64("reload_eta_sec", reload_eta_sec);
    w.kv_u64("applied_count", applied_count);
    w.kv_u64("skipped_count", skipped_count);
    w.kv_u64("failed_count", failed_count);
    w.kv_u64("before_score", before_report.score);
    w.kv_u64("after_score", after_report.score);
    w.key_arr("steps");
    for st in &steps {
        w.begin_obj();
        w.kv_str("id", st.id);
        w.kv_str("title", st.title);
        w.kv_str("status", st.status);
        w.kv_str("detail", &st.detail);
        w.end_obj();
    }
    w.end_arr();
    w.kv_str("note", &note);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    // Always return 200 with structured `{ ok, failed_count, steps }` so the UI can render
    // exact per-step execution receipts even when a single live step reports failure.
    HttpResponse::json(200, w.into_string())
}
