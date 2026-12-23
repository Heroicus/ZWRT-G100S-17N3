// SPDX-License-Identifier: GPL-2.0-only
//! Logical WAN interface mutations, redial/start/stop dispatch, globals, SFP combo, and zone escalation guards.

use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::BoardCapabilities;

use super::super::devices::{
    apply_network_doc_atomic, commit_mgmt_network_tx, handle_create_device, handle_delete_device,
    handle_net_tx_action, handle_save_device, is_system_managed_iface, lock_net_write,
    reload_network_sync, validate_mgmt_bridge_candidate,
};
use super::super::shared::{
    build_write_receipt, canonical_uci_ref, extract_json_str_flex, extract_json_string_array,
    extract_json_u64_flex, is_live_openwrt_host, is_valid_mac_or_empty, is_valid_netdev_name,
    is_valid_uci_section, is_valid_uci_value, json_key_is_explicit_clear, load_tsv_map,
    load_tsv_rows, parse_uci_file, run_uci, run_uci_set_kv, save_tsv_map, save_tsv_rows,
    write_board_header,
};
use super::dial::{
    apply_live_firewall_zone_binding, execute_wan_redial, is_valid_ip_token, is_valid_keepalive,
    is_valid_pppd_options,
};
use super::ubus::{fetch_live_ubus_interface_status, parse_firewall_zone_map};

fn read_network_doc_lenient(sysroot: Option<&Path>, live: bool) -> crate::wan_mode::UciDocument {
    if live || sysroot.is_some() {
        let raw = std::fs::read_to_string(crate::wan_mode::network_uci_path(sysroot))
            .unwrap_or_default();
        crate::wan_mode::UciDocument::parse(&raw)
    } else {
        crate::wan_mode::UciDocument::default()
    }
}

pub fn handle_wan_interfaces_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    handle_wan_interfaces_set_with_sysroot(req, None, tx_state_dir, board, request_id)
}

pub fn handle_wan_interfaces_set_with_sysroot(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);

    match action.as_str() {
        "confirm_tx" | "rollback_tx" => {
            handle_net_tx_action(&action, body, sysroot, board, live, request_id)
        }
        "restart" | "redial" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "logical_wan"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            if !is_valid_uci_section(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid interface name",
                    request_id,
                );
            }
            let net_doc = read_network_doc_lenient(sysroot, live);
            if matches!(name.as_str(), "lan" | "loopback" | "wan_bridge" | "zx201_conduit")
                || name.starts_with("zte_pon_")
                || is_system_managed_iface(&net_doc, sysroot, &name, Some(&name))
            {
                return HttpResponse::error_json(
                    409,
                    "PROTECTED_MGMT_IFACE",
                    &format!("受管或核心接口 '{name}' 禁止一键重启/重拨"),
                    request_id,
                );
            }
            let opt_sid = extract_json_u64_flex(body, "pppoe_sid")
                .map(|v| v.min(u16::MAX as u64) as u16);
            execute_wan_redial(&name, opt_sid, sysroot, tx_state_dir, board, &action, request_id)
        }
        "stop" | "start" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "logical_wan"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            if !is_valid_uci_section(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid interface name",
                    request_id,
                );
            }
            let net_doc = read_network_doc_lenient(sysroot, live);
            if is_system_managed_iface(&net_doc, sysroot, &name, Some(&name)) {
                return HttpResponse::error_json(
                    409,
                    "PROTECTED_MGMT_IFACE",
                    &format!("受管系统接口 '{name}' 禁止修改或创建"),
                    request_id,
                );
            }
            if action == "stop" {
                if matches!(name.as_str(), "lan" | "loopback") {
                    return HttpResponse::error_json(
                        409,
                        "PROTECTED_MGMT_IFACE",
                        "禁止无保护停止核心管理接口 (lan/loopback)",
                        request_id,
                    );
                }
                let net_doc = read_network_doc_lenient(sysroot, live);
                if is_system_managed_iface(&net_doc, sysroot, &name, Some(&name)) {
                    return HttpResponse::error_json(
                        409,
                        "PROTECTED_MGMT_IFACE",
                        &format!("受管系统接口 '{name}' 禁止停止"),
                        request_id,
                    );
                }
            }
            let mut applied_live = false;
            if live {
                let ubus_method = if action == "stop" { "down" } else { "up" };
                let obj = format!("network.interface.{name}");
                match crate::live_hw::run_cmd_capture_timeout(
                    "ubus",
                    &["call", &obj, ubus_method],
                    5000,
                ) {
                    Ok((0, _, _)) => {
                        crate::live_hw::invalidate_live_caches_for_pkg("network");
                        applied_live = true;
                    }
                    Ok((code, _, stderr)) => {
                        let err = stderr.trim();
                        return HttpResponse::error_json(
                            502,
                            "UBUS_APPLY_ERROR",
                            &if err.is_empty() {
                                format!("ubus call {obj} {ubus_method} exited {code}")
                            } else {
                                format!("ubus call {obj} {ubus_method} failed (exit {code}): {err}")
                            },
                            request_id,
                        );
                    }
                    Err(e) => {
                        return HttpResponse::error_json(
                            502,
                            "UBUS_APPLY_ERROR",
                            &format!("ubus {ubus_method} failed: {e}"),
                            request_id,
                        );
                    }
                }
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "interface '{name}' {action} {}",
                    if applied_live { "executed via ubus" } else { "staged" }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_str("name", &name);
            w.kv_str("action", &action);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "delete" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            if !is_valid_uci_section(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid interface name",
                    request_id,
                );
            }
            let net_doc = read_network_doc_lenient(sysroot, live);
            if is_system_managed_iface(&net_doc, sysroot, &name, Some(&name)) {
                return HttpResponse::error_json(
                    409,
                    "PROTECTED_MGMT_IFACE",
                    &format!("受管系统接口 '{name}' 禁止修改或创建"),
                    request_id,
                );
            }
            if matches!(name.as_str(), "loopback" | "lan") {
                return HttpResponse::error_json(
                    409,
                    "AUTHORITY_VIOLATION",
                    "cannot delete protected management interface (lan/loopback)",
                    request_id,
                );
            }
            let net_doc = read_network_doc_lenient(sysroot, live);
            if is_system_managed_iface(&net_doc, sysroot, &name, Some(&name)) {
                return HttpResponse::error_json(
                    409,
                    "PROTECTED_MGMT_IFACE",
                    &format!("受管系统接口 '{name}' 禁止删除"),
                    request_id,
                );
            }
            let _net_guard = match lock_net_write(sysroot, request_id) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            let path = tx_state_dir.join("wan_interfaces.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                let net_uci = parse_uci_file(Path::new("/etc/config/network"));
                let has_sec = net_uci
                    .iter()
                    .any(|s| s.stype == "interface" && s.name == name);
                let del_res = (|| -> Result<(), String> {
                    if has_sec {
                        run_uci(&["delete", &format!("network.{name}")])?;
                        run_uci(&["commit", "network"])?;
                    }
                    Ok(())
                })();
                if let Err(e) = del_res {
                    let _ = run_uci(&["revert", "network"]);
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if let Err(e) = apply_live_firewall_zone_binding(&name, None) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if let Err(e) = reload_network_sync() {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "interface '{name}' deleted{}",
                    if applied_live { " and network reloaded" } else { "" }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("name", &name);
            w.kv_str("action", "delete");
            w.kv_bool("deleted", true);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "set_sfp_combo" => {
            let mode = extract_json_string(body, "mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !crate::live_hw::is_valid_sfp_combo_mode(&mode) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "mode must be one of auto|eth|sfp|sfp1g|hsgmii|hsgmii_an|sgmii1g|sgmii1g_an|1000x_an|2500x_an|usxgmii|usxgmii_noan",
                    request_id,
                );
            }
            let _net_guard = match lock_net_write(sysroot, request_id) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            let path = tx_state_dir.join("wan_globals.tsv");
            let mut map = load_tsv_map(&path);
            map.insert("sfp_combo".to_string(), mode.clone());
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            let mut live_state = None;
            if live {
                match crate::live_hw::write_sfp_combo_mode(None, &mode) {
                    Ok(st) => {
                        live_state = Some(st);
                        applied_live = true;
                    }
                    Err(e) => {
                        let code = if e.contains("mode=none") || e.contains("not present") {
                            409
                        } else {
                            502
                        };
                        return HttpResponse::error_json(code, "SFP_COMBO_ERROR", &e, request_id);
                    }
                }
                let net_uci = parse_uci_file(Path::new("/etc/config/network"));
                let existing_gref = net_uci
                    .iter()
                    .enumerate()
                    .find(|(_, s)| s.stype == "globals")
                    .map(|(i, _)| canonical_uci_ref(&net_uci, i));
                let uci_res = (|| -> Result<(), String> {
                    let gref = match existing_gref {
                        Some(r) => r,
                        None => {
                            run_uci_set_kv("network.globals", "globals")?;
                            "globals".to_string()
                        }
                    };
                    run_uci_set_kv(&format!("network.{gref}.sfp_combo"), &mode)?;
                    run_uci(&["commit", "network"])?;
                    Ok(())
                })();
                if let Err(e) = uci_res {
                    let _ = run_uci(&["revert", "network"]);
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
            }
            let receipt = build_write_receipt(
                board,
                if applied_live {
                    HwProgrammed::True
                } else {
                    HwProgrammed::NotApplicable
                },
                if applied_live {
                    "SFP/LAN1 2.5G combo mode applied live and persisted to UCI network.globals.sfp_combo"
                } else {
                    "SFP/LAN1 2.5G combo mode staged"
                },
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("action", "set_sfp_combo");
            w.kv_str("mode", &mode);
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", applied_live);
            if let Some(ref st) = live_state {
                w.key_obj("sfp_combo");
                w.kv_bool("supported", st.supported);
                w.kv_str("mode", &st.mode);
                w.kv_str("saved_mode", &mode);
                w.kv_str("active", &st.active);
                w.kv_bool("sfp_active", st.sfp_active);
                w.kv_bool("present", st.present);
                w.kv_bool("link", st.link);
                w.kv_u64("speed_mbps", st.speed_mbps);
                w.end_obj();
            }
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save_globals" => {
            let ula_opt = extract_json_string(body, "ula_prefix");
            let steer_opt = extract_json_str_flex(body, "packet_steering");
            let flows_opt = extract_json_str_flex(body, "steering_flows");
            let duid_opt = extract_json_string(body, "dhcp_default_duid");
            for v in [&ula_opt, &steer_opt, &flows_opt, &duid_opt].into_iter().flatten() {
                if !is_valid_uci_value(v) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid global network option value",
                        request_id,
                    );
                }
            }
            let _net_guard = match lock_net_write(sysroot, request_id) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            let path = tx_state_dir.join("wan_globals.tsv");
            let mut map = load_tsv_map(&path);
            if let Some(ref v) = ula_opt {
                map.insert("ula_prefix".to_string(), v.clone());
            }
            if let Some(ref v) = steer_opt {
                map.insert("packet_steering".to_string(), v.clone());
            }
            if let Some(ref v) = flows_opt {
                map.insert("steering_flows".to_string(), v.clone());
            }
            if let Some(ref v) = duid_opt {
                map.insert("dhcp_default_duid".to_string(), v.clone());
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                let net_uci = parse_uci_file(Path::new("/etc/config/network"));
                let g_idx = net_uci.iter().position(|s| s.stype == "globals");
                let uci_res = (|| -> Result<(), String> {
                    let gref = match g_idx {
                        Some(i) => canonical_uci_ref(&net_uci, i),
                        None => {
                            run_uci_set_kv("network.globals", "globals")?;
                            "globals".to_string()
                        }
                    };
                    let has_opt = |opt: &str| {
                        g_idx.is_some_and(|i| net_uci[i].opt(opt).is_some())
                    };
                    if let Some(ref v) = ula_opt {
                        if v.trim().is_empty() {
                            if has_opt("ula_prefix") {
                                run_uci(&["delete", &format!("network.{gref}.ula_prefix")])?;
                            }
                        } else {
                            run_uci_set_kv(&format!("network.{gref}.ula_prefix"), v.trim())?;
                        }
                    }
                    if let Some(ref v) = steer_opt {
                        run_uci_set_kv(&format!("network.{gref}.packet_steering"), v.trim())?;
                    }
                    if let Some(ref v) = flows_opt {
                        if v.trim().is_empty() {
                            if has_opt("steering_flows") {
                                run_uci(&["delete", &format!("network.{gref}.steering_flows")])?;
                            }
                        } else {
                            run_uci_set_kv(&format!("network.{gref}.steering_flows"), v.trim())?;
                        }
                    }
                    if let Some(ref v) = duid_opt {
                        if v.trim().is_empty() {
                            if has_opt("dhcp_default_duid") {
                                run_uci(&["delete", &format!("network.{gref}.dhcp_default_duid")])?;
                            }
                        } else {
                            run_uci_set_kv(&format!("network.{gref}.dhcp_default_duid"), v.trim())?;
                        }
                    }
                    run_uci(&["commit", "network"])?;
                    Ok(())
                })();
                if let Err(e) = uci_res {
                    let _ = run_uci(&["revert", "network"]);
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if let Err(e) = reload_network_sync() {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                if applied_live {
                    "global network options committed to UCI network and reloaded"
                } else {
                    "global network options staged"
                },
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("action", "save_globals");
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "create_device" => {
            handle_create_device(body, sysroot, tx_state_dir, board, live, request_id)
        }
        "save_device" => {
            handle_save_device(body, sysroot, tx_state_dir, board, live, request_id)
        }
        "delete_device" => {
            handle_delete_device(body, sysroot, tx_state_dir, board, live, request_id)
        }
        "save" | "create" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            if !is_valid_uci_section(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid interface name",
                    request_id,
                );
            }
            let net_doc = read_network_doc_lenient(sysroot, live);
            if is_system_managed_iface(&net_doc, sysroot, &name, Some(&name)) {
                return HttpResponse::error_json(
                    409,
                    "PROTECTED_MGMT_IFACE",
                    &format!("受管系统接口 '{name}' 禁止修改或创建"),
                    request_id,
                );
            }
            let proto_opt = extract_json_string(body, "proto");
            let proto_explicit = proto_opt.is_some();
            let proto = proto_opt.unwrap_or_else(|| "dhcp".to_string());
            if !matches!(
                proto.as_str(),
                "dhcp"
                    | "dhcpv6"
                    | "static"
                    | "pppoe"
                    | "none"
                    | "wireguard"
                    | "l2tp"
                    | "pptp"
                    | "gre"
                    | "grev6"
                    | "vxlan"
                    | "6in4"
                    | "4in6"
                    | "6to4"
                    | "dslite"
                    | "map"
            ) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "unsupported interface proto",
                    request_id,
                );
            }
            let device_opt = extract_json_string(body, "device");
            if let Some(ref dev) = device_opt {
                if !dev.is_empty() && !is_valid_netdev_name(dev) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid device name",
                        request_id,
                    );
                }
            }
            let ipaddr_opt = extract_json_string(body, "ipaddr");
            let netmask_opt = extract_json_string(body, "netmask");
            let gateway_opt = extract_json_string(body, "gateway");
            let username_opt = extract_json_string(body, "username");
            let password_opt = extract_json_string(body, "password");
            let mac_opt = extract_json_string(body, "macaddr");
            let mtu_clear = json_key_is_explicit_clear(body, "mtu");
            let mtu_opt = extract_json_u64_flex(body, "mtu");
            let mru_clear = json_key_is_explicit_clear(body, "mru");
            let mru_opt = extract_json_u64_flex(body, "mru");
            let metric_clear = json_key_is_explicit_clear(body, "metric");
            let metric_opt = extract_json_u64_flex(body, "metric");
            let weight_clear = json_key_is_explicit_clear(body, "weight");
            let weight_opt = extract_json_u64_flex(body, "weight");
            let vlan_id_opt = extract_json_u64_flex(body, "vlan_id");
            let auto_opt = extract_json_bool(body, "auto");
            let disabled_opt = extract_json_bool(body, "disabled");
            let peerdns_opt = extract_json_bool(body, "peerdns");
            let defaultroute_opt = extract_json_bool(body, "defaultroute");
            let dns_opt = extract_json_string_array(body, "dns")
                .or_else(|| extract_json_string_array(body, "dns_servers"));
            let zone_opt = extract_json_string(body, "zone")
                .or_else(|| extract_json_string(body, "firewall_zone"));
            let zone_clear = json_key_is_explicit_clear(body, "zone")
                || json_key_is_explicit_clear(body, "firewall_zone");
            let ip6assign_opt = extract_json_str_flex(body, "ip6assign");
            let reqprefix_opt = extract_json_string(body, "reqprefix");
            let reqaddress_opt = extract_json_string(body, "reqaddress");
            let hostname_opt = extract_json_string(body, "hostname");
            let service_opt = extract_json_string(body, "service");
            let ipv6_opt = extract_json_str_flex(body, "ipv6").or_else(|| {
                json_key_is_explicit_clear(body, "ipv6").then(String::new)
            });
            let keepalive_opt = extract_json_string(body, "keepalive").or_else(|| {
                json_key_is_explicit_clear(body, "keepalive").then(String::new)
            });
            let ac_opt = extract_json_string(body, "ac").or_else(|| {
                json_key_is_explicit_clear(body, "ac").then(String::new)
            });
            let pppd_options_opt = extract_json_string(body, "pppd_options").or_else(|| {
                json_key_is_explicit_clear(body, "pppd_options").then(String::new)
            });

            if let Some(m) = mtu_opt {
                if !(576..=9000).contains(&m) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mtu must be within 576..=9000",
                        request_id,
                    );
                }
            }
            if let Some(m) = mru_opt {
                if !(576..=9000).contains(&m) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mru must be within 576..=9000",
                        request_id,
                    );
                }
            }
            if let Some(ref v6) = ipv6_opt {
                let t = v6.trim();
                if !t.is_empty() && !matches!(t, "0" | "1" | "auto") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "ipv6 must be empty, 0, 1, or auto",
                        request_id,
                    );
                }
            }
            if let Some(ref ka) = keepalive_opt {
                if !is_valid_keepalive(ka) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "keepalive must be empty or 1-2 unsigned integers (e.g. '5 5')",
                        request_id,
                    );
                }
            }
            if let Some(ref po) = pppd_options_opt {
                if !is_valid_pppd_options(po) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "pppd_options contains forbidden shell metacharacters",
                        request_id,
                    );
                }
            }
            if let Some(ref mac) = mac_opt {
                if !is_valid_mac_or_empty(mac.trim()) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid macaddr",
                        request_id,
                    );
                }
            }
            if proto == "pppoe" {
                let empty_user = match username_opt.as_deref() {
                    Some(u) => u.trim().is_empty(),
                    None => action == "create",
                };
                if empty_user {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "PPPoE 拨号用户名不能为空",
                        request_id,
                    );
                }
            }
            let confirm_zone_change = extract_json_bool(body, "confirm_zone_change").unwrap_or(false);
            let custom_dns_flag = extract_json_bool(body, "custom_dns").unwrap_or(false);
            if name == "lan"
                && (zone_clear || zone_opt.as_deref().is_some_and(|z| z.trim() != "lan"))
            {
                return HttpResponse::error_json(
                    409,
                    "PROTECTED_MGMT_IFACE",
                    "管理接口 lan 必须保持在 lan 防火墙区域，禁止切至其他区域或解绑防失联",
                    request_id,
                );
            }
            if let Some(ref z) = zone_opt {
                if !z.is_empty() && !is_valid_uci_section(z) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid firewall zone name",
                        request_id,
                    );
                }
                let current_zone = if live {
                    let (zmap, _) = parse_firewall_zone_map(None);
                    zmap.get(&name).cloned()
                } else {
                    None
                };
                if let Err(msg) = validate_interface_zone_transition(
                    &name,
                    current_zone.as_deref(),
                    (!z.trim().is_empty()).then_some(z.as_str()),
                    confirm_zone_change,
                ) {
                    return HttpResponse::error_json(409, "ZONE_ESCALATION_BLOCKED", &msg, request_id);
                }
            }
            if let Some(ref dns_list) = dns_opt {
                for d in dns_list {
                    if !is_valid_ip_token(d) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid DNS server address",
                            request_id,
                        );
                    }
                }
            }
            for opt_str in [
                &ipaddr_opt,
                &netmask_opt,
                &gateway_opt,
                &username_opt,
                &password_opt,
                &ip6assign_opt,
                &reqprefix_opt,
                &reqaddress_opt,
                &hostname_opt,
                &service_opt,
                &ac_opt,
            ]
            .into_iter()
            .flatten()
            {
                if !is_valid_uci_value(opt_str) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid control character in interface parameter",
                        request_id,
                    );
                }
            }

            let _net_guard = match lock_net_write(sysroot, request_id) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            let device = device_opt.clone().unwrap_or_default();
            let path = tx_state_dir.join("wan_interfaces.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
            rows.push(vec![
                name.clone(),
                proto.clone(),
                device.clone(),
                metric_opt.map(|v| v.to_string()).unwrap_or_default(),
                weight_opt.map(|v| v.to_string()).unwrap_or_default(),
                vlan_id_opt.map(|v| v.to_string()).unwrap_or_default(),
                zone_opt.clone().unwrap_or_default(),
                ipv6_opt.clone().unwrap_or_default(),
                keepalive_opt.clone().unwrap_or_default(),
                ac_opt.clone().unwrap_or_default(),
                pppd_options_opt.clone().unwrap_or_default(),
                mru_opt.map(|v| v.to_string()).unwrap_or_default(),
                dns_opt
                    .as_ref()
                    .map(|l| l.join(" "))
                    .unwrap_or_default(),
            ]);
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }

            let mut applied_live = false;
            let mut iface_state = if live { "reloaded" } else { "staged" };
            let mut tx_handle: Option<crate::wan_mode::NetTxHandle> = None;
            if live {
                let net_path = crate::wan_mode::network_uci_path(None);
                let (orig_raw, mut doc) = match crate::wan_mode::read_network_uci_strict(&net_path) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
                };
                let existing_idx = doc
                    .sections
                    .iter()
                    .position(|s| s.stype == "interface" && s.name.as_deref() == Some(name.as_str()));
                if action == "create" && existing_idx.is_some() {
                    return HttpResponse::error_json(
                        409,
                        "SECTION_EXISTS",
                        &format!("逻辑接口 '{name}' 已存在，请使用 save 修改"),
                        request_id,
                    );
                }
                if name == "lan" {
                    if disabled_opt == Some(true) || auto_opt == Some(false) {
                        return HttpResponse::error_json(
                            409,
                            "AUTHORITY_VIOLATION",
                            "禁止禁用管理接口 lan",
                            request_id,
                        );
                    }
                    if device_opt.as_deref().is_some_and(|s| s.trim().is_empty()) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "管理接口 lan 的 device 不能为空",
                            request_id,
                        );
                    }
                    if proto == "static" {
                        if let Some(ref ip) = ipaddr_opt {
                            let t = ip.trim();
                            if t.is_empty() || t.parse::<std::net::Ipv4Addr>().is_err() {
                                return HttpResponse::error_json(
                                    400,
                                    "VALIDATION_ERROR",
                                    "管理接口 lan 的静态 IPv4 地址无效",
                                    request_id,
                                );
                            }
                        }
                    }
                }
                let mut skip_runtime_dns_freeze = false;
                if let Some(ref dns_list) = dns_opt {
                    if matches!(proto.as_str(), "dhcp" | "dhcpv6" | "pppoe")
                        && peerdns_opt != Some(false)
                        && !custom_dns_flag
                        && !dns_list.is_empty()
                    {
                        let has_existing_uci_dns = existing_idx
                            .is_some_and(|i| !doc.sections[i].get_list("dns").is_empty());
                        if !has_existing_uci_dns {
                            if let Some(ubus_st) = fetch_live_ubus_interface_status(&name) {
                                if !ubus_st.dns_servers.is_empty()
                                    && dns_list == &ubus_st.dns_servers
                                {
                                    skip_runtime_dns_freeze = true;
                                }
                            }
                        }
                    }
                }
                let lan_mgmt_changed = name == "lan"
                    && (device_opt.is_some()
                        || ipaddr_opt.is_some()
                        || netmask_opt.is_some()
                        || gateway_opt.is_some()
                        || disabled_opt.is_some()
                        || auto_opt.is_some()
                        || (proto_explicit
                            && existing_idx
                                .and_then(|i| doc.sections[i].get_option("proto"))
                                .is_some_and(|p| p != proto)));

                let target_idx = if let Some(i) = existing_idx {
                    i
                } else {
                    let mut tmp =
                        crate::wan_mode::UciDocument::parse(&format!("config interface '{name}'\n"));
                    let Some(new_sec) = tmp.sections.pop() else {
                        return HttpResponse::error_json(
                            500,
                            "INTERNAL_ERROR",
                            "failed to construct interface UCI section",
                            request_id,
                        );
                    };
                    doc.sections.push(new_sec);
                    doc.sections.len() - 1
                };
                {
                    let sec = &mut doc.sections[target_idx];
                    if proto_explicit || existing_idx.is_none() {
                        if proto_explicit {
                            clear_stale_static_opts(sec, &proto);
                        }
                        sec.set_option("proto", &proto);
                    }
                    let mut set_or_del = |opt_name: &str, val: &Option<String>| {
                        if let Some(ref v) = val {
                            let t = v.trim();
                            if t.is_empty() {
                                sec.delete_option(opt_name);
                            } else {
                                sec.set_option(opt_name, t);
                            }
                        }
                    };
                    set_or_del("device", &device_opt);
                    set_or_del("ipaddr", &ipaddr_opt);
                    set_or_del("netmask", &netmask_opt);
                    set_or_del("gateway", &gateway_opt);
                    set_or_del("username", &username_opt);
                    set_or_del("macaddr", &mac_opt);
                    set_or_del("ip6assign", &ip6assign_opt);
                    set_or_del("reqprefix", &reqprefix_opt);
                    set_or_del("reqaddress", &reqaddress_opt);
                    set_or_del("hostname", &hostname_opt);
                    set_or_del("service", &service_opt);
                    set_or_del("ipv6", &ipv6_opt);
                    set_or_del("keepalive", &keepalive_opt);
                    set_or_del("ac", &ac_opt);
                    set_or_del("pppd_options", &pppd_options_opt);
                    if let Some(ref pw) = password_opt {
                        if !pw.is_empty() {
                            sec.set_option("password", pw);
                        }
                    }

                    if let Some(m) = mtu_opt {
                        sec.set_option("mtu", &m.to_string());
                    } else if mtu_clear {
                        sec.delete_option("mtu");
                    }
                    if let Some(m) = mru_opt {
                        sec.set_option("mru", &m.to_string());
                    } else if mru_clear {
                        sec.delete_option("mru");
                    }
                    if let Some(m) = metric_opt {
                        sec.set_option("metric", &m.to_string());
                    } else if metric_clear {
                        sec.delete_option("metric");
                    }
                    if let Some(wt) = weight_opt {
                        sec.set_option("weight", &wt.to_string());
                    } else if weight_clear {
                        sec.delete_option("weight");
                    }
                    if let Some(v) = auto_opt {
                        sec.set_option("auto", if v { "1" } else { "0" });
                    }
                    if let Some(v) = disabled_opt {
                        sec.set_option("disabled", if v { "1" } else { "0" });
                    }
                    if let Some(v) = peerdns_opt {
                        if !(skip_runtime_dns_freeze && !v) {
                            sec.set_option("peerdns", if v { "1" } else { "0" });
                        }
                    }
                    if let Some(v) = defaultroute_opt {
                        sec.set_option("defaultroute", if v { "1" } else { "0" });
                    }
                    if let Some(ref dns_list) = dns_opt {
                        if !skip_runtime_dns_freeze {
                            if dns_list.is_empty() {
                                sec.delete_option("dns");
                            } else {
                                sec.set_list("dns", dns_list);
                            }
                        }
                    }
                }
                if lan_mgmt_changed {
                    if let Err((status, code, msg)) = validate_mgmt_bridge_candidate(&doc, None) {
                        return HttpResponse::error_json(status, code, &msg, request_id);
                    }
                }
                let new_raw = doc.render();
                if lan_mgmt_changed {
                    let tx = match commit_mgmt_network_tx(
                        sysroot, &net_path, &orig_raw, &new_raw, true, request_id,
                    ) {
                        Ok(t) => t,
                        Err(resp) => return resp,
                    };
                    iface_state = "pending_confirm";
                    applied_live = false;
                    tx_handle = Some(tx);
                } else {
                    match apply_network_doc_atomic(sysroot, &net_path, &orig_raw, &new_raw, true, None) {
                        Ok(reloaded) => {
                            iface_state = if reloaded { "reloaded" } else { "staged" };
                            applied_live = reloaded;
                        }
                        Err(e) => return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id),
                    }
                }
                if let Some(ref z) = zone_opt {
                    let z_target = (!z.is_empty()).then_some(z.as_str());
                    if let Err(e) = apply_live_firewall_zone_binding(&name, z_target) {
                        return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                    }
                }
            }

            let mut receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "interface '{name}' ({proto}) state={iface_state}"
                ),
            );
            if tx_handle.is_some() {
                receipt.runtime_applied = false;
            }
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("name", &name);
            w.kv_str("proto", &proto);
            w.kv_str("action", &action);
            w.kv_str("state", iface_state);
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", applied_live);
            if let Some(ref t) = tx_handle {
                w.kv_str("tx_id", &t.tx_id);
                w.kv_bool("confirm_required", true);
                w.kv_u64("rollback_timeout_s", t.remaining_sec);
            }
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be restart|redial|stop|start|save|create|delete|save_globals|create_device|save_device|delete_device|set_sfp_combo",
            request_id,
        ),
    }
}

pub(super) fn clear_stale_static_opts(sec: &mut crate::wan_mode::UciSection, proto: &str) {
    if sec.get_option("proto") == Some("static") && matches!(proto, "dhcp" | "pppoe") {
        sec.delete_option("ipaddr");
        sec.delete_option("netmask");
        sec.delete_option("gateway");
    }
}

/// Prevent implicitly escalating a non-LAN / guest / WAN / IoT / DMZ interface into the trusted `lan`
/// firewall zone when the user is only editing parameters like MTU.
pub(super) fn validate_interface_zone_transition(
    iface_name: &str,
    current_zone: Option<&str>,
    requested_zone: Option<&str>,
    confirm_zone_change: bool,
) -> Result<(), String> {
    if iface_name == "lan" && requested_zone != Some("lan") {
        return Err("管理接口 lan 必须保持在 lan 防火墙区域，禁止切至其他区域或解绑防失联".to_string());
    }
    if requested_zone != Some("lan") || iface_name == "lan" || confirm_zone_change {
        return Ok(());
    }
    if let Some(cz) = current_zone {
        if cz != "lan" {
            return Err(format!(
                "拒绝隐式将接口 '{iface_name}' 从防火墙区域 '{cz}' 提升到受信任区域 'lan'（如需修改请显式传 confirm_zone_change=true）"
            ));
        }
        return Ok(());
    }
    let lc = iface_name.to_ascii_lowercase();
    let is_untrusted_name = lc.starts_with("wan")
        || lc.starts_with("guest")
        || lc.starts_with("iot")
        || lc.starts_with("dmz")
        || lc.starts_with("iptv")
        || lc.starts_with("modem")
        || lc.starts_with("vpn")
        || lc.starts_with("wg")
        || lc.starts_with("wwan")
        || lc.contains("guest")
        || lc.contains("iot")
        || lc.contains("dmz");
    if is_untrusted_name {
        return Err(format!(
            "拒绝将非内网接口 '{iface_name}' 隐式划入受信任区域 'lan'（如需修改请显式传 confirm_zone_change=true）"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::clear_stale_static_opts;

    #[test]
    fn clear_stale_static_opts_only_clears_when_previous_proto_was_static() {
        let mut dhcp_doc = crate::wan_mode::UciDocument::parse(
            "config interface 'wan'\n\toption proto 'dhcp'\n\toption ipaddr '192.168.1.50'\n",
        );
        clear_stale_static_opts(&mut dhcp_doc.sections[0], "dhcp");
        assert_eq!(dhcp_doc.sections[0].get_option("ipaddr"), Some("192.168.1.50"));

        let mut static_doc = crate::wan_mode::UciDocument::parse(
            "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n\toption gateway '192.168.10.254'\n",
        );
        clear_stale_static_opts(&mut static_doc.sections[0], "static");
        assert_eq!(static_doc.sections[0].get_option("ipaddr"), Some("192.168.10.1"));
        clear_stale_static_opts(&mut static_doc.sections[0], "pppoe");
        assert!(static_doc.sections[0].get_option("ipaddr").is_none());
        assert!(static_doc.sections[0].get_option("netmask").is_none());
        assert!(static_doc.sections[0].get_option("gateway").is_none());
    }
}
