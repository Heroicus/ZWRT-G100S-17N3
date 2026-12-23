// SPDX-License-Identifier: GPL-2.0-only
//! M6 Security & VPN domain handlers (`/api/security/*`, `/api/services/upnp`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;
use zwrt_fw::PolicyMetadataContract;

use crate::auth::AuthEngine;
use crate::crypto::{bytes_to_hex, sha256};
use crate::domains_net::{
    build_read_receipt, build_write_receipt, load_tsv_map, load_tsv_rows, parse_uci_file,
    save_tsv_map, save_tsv_rows, write_board_header, UciSection,
};
use crate::http::{extract_json_string, extract_json_u64, HttpRequest, HttpResponse};
use crate::infra::sys::write_file_atomic;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};
use crate::sse::SseBus;

use super::shared::{
    extract_json_bool_flex, extract_json_u64_flex, find_live_uci_section_ref,
    is_live_openwrt_for_tx, is_live_openwrt_sysroot, is_safe_uci_value, is_valid_uci_ident,
    is_valid_zone_policy, next_task_id, run_uci_cmd, spawn_detached_shell_cmd, uci_add_section,
    uci_commit_and_reload, uci_delete_quiet, uci_revert_quiet, uci_set,
};

// Excluded router safety ports matching zwrt-fw (TCP 22, 80, 443) plus DHCPv4 client (UDP 68).
const DMZ_SECTIONS: &[(&str, &str, &str)] = &[
    ("ferro_dmz", "tcp", "1-21"),
    ("ferro_dmz_tcp_2", "tcp", "23-79"),
    ("ferro_dmz_tcp_3", "tcp", "81-442"),
    ("ferro_dmz_tcp_4", "tcp", "444-65535"),
    ("ferro_dmz_udp_1", "udp", "1-67"),
    ("ferro_dmz_udp_2", "udp", "69-65535"),
];

fn is_dmz_section_name(name: &str) -> bool {
    name == "ferro_dmz" || name.starts_with("ferro_dmz_")
}

fn delete_dmz_sections() {
    let existing: Vec<String> = parse_uci_file(Path::new("/etc/config/firewall"))
        .into_iter()
        .filter(|s| s.stype == "redirect" && is_dmz_section_name(&s.name))
        .map(|s| s.name)
        .collect();
    for name in existing {
        uci_delete_quiet(&format!("firewall.{name}"));
    }
    for (name, _, _) in DMZ_SECTIONS {
        uci_delete_quiet(&format!("firewall.{name}"));
    }
}

fn ensure_dmz_sections_last() -> Result<(), String> {
    let sections = parse_uci_file(Path::new("/etc/config/firewall"));
    let total = sections.len();
    let dmz_names: Vec<String> = sections
        .iter()
        .filter(|s| s.stype == "redirect" && is_dmz_section_name(&s.name))
        .map(|s| s.name.clone())
        .collect();
    if dmz_names.is_empty() {
        return Ok(());
    }
    let last_pos = total.saturating_sub(1);
    for name in dmz_names {
        run_uci_cmd(&["reorder", &format!("firewall.{name}={last_pos}")])?;
    }
    Ok(())
}

fn parse_fullcone_enabled(sec: &UciSection) -> bool {
    matches!(sec.opt("fullcone"), Some("1" | "2" | "true" | "yes" | "on"))
}

fn read_uci_proto(sec: &UciSection, default: &str) -> String {
    if let Some(list) = sec.lists.get("proto") {
        let joined = list
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if !joined.is_empty() {
            return joined;
        }
    }
    sec.opt("proto")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
        .to_string()
}

fn is_valid_ip_or_cidr(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((ip, pfx)) = trimmed.split_once('/') {
        if ip.parse::<std::net::Ipv4Addr>().is_ok() {
            pfx.parse::<u8>().map(|n| n <= 32).unwrap_or(false)
        } else if ip.parse::<std::net::Ipv6Addr>().is_ok() {
            pfx.parse::<u8>().map(|n| n <= 128).unwrap_or(false)
        } else {
            false
        }
    } else {
        trimmed.parse::<std::net::IpAddr>().is_ok()
    }
}

fn is_valid_fw_family(s: &str) -> bool {
    matches!(s, "" | "ipv4" | "ipv6" | "any")
}

fn count_active_ssh_keys(ak_path: &Path) -> usize {
    fs::read_to_string(ak_path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count()
}

fn is_rc_enabled(sysroot: Option<&Path>, service: &str) -> bool {
    let rc_dir = resolve_in_sysroot(sysroot, "/etc/rc.d");
    let Ok(rd) = fs::read_dir(&rc_dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(rest) = s.strip_prefix('S') {
            if let Some(prefix) = rest.strip_suffix(service) {
                if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
            }
        }
    }
    false
}

fn https_transition_shell_cmd(enable_https: bool) -> &'static str {
    if enable_https {
        // 0 -> 1: stop/reload ferro-apid first so :80 is released before uhttpd restarts and binds both :80 and :443.
        "sleep 1 && /etc/init.d/ferro-apid reload && (/etc/init.d/uhttpd enable 2>/dev/null || true) && /etc/init.d/uhttpd restart"
    } else {
        // 1 -> 0: stop/disable uhttpd first so :80 is released before ferro-apid rebinds :80.
        "sleep 1 && (/etc/init.d/uhttpd stop 2>/dev/null || true) && (/etc/init.d/uhttpd disable 2>/dev/null || true) && /etc/init.d/ferro-apid reload"
    }
}

fn is_valid_port_spec(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) {
        let Ok(lo) = a.parse::<u16>() else {
            return false;
        };
        let Ok(hi) = b.parse::<u16>() else {
            return false;
        };
        lo >= 1 && lo <= hi
    } else {
        trimmed.parse::<u16>().map(|p| p >= 1).unwrap_or(false)
    }
}

fn is_valid_port_spec_multi(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with(',') || trimmed.ends_with(',')
    {
        return false;
    }
    let mut count = 0usize;
    for tok in trimmed.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        if !is_valid_port_spec(tok) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn normalize_multi_port_spec(s: &str) -> String {
    s.split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|tok| !tok.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_valid_fw_proto(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    let norm: Vec<&str> = lower.split_ascii_whitespace().collect();
    matches!(
        norm.as_slice(),
        ["tcp"]
            | ["udp"]
            | ["tcp", "udp"]
            | ["udp", "tcp"]
            | ["all"]
            | ["any"]
            | ["icmp"]
            | ["icmpv6"]
            | ["igmp"]
            | ["esp"]
            | ["ah"]
            | ["gre"]
    )
}

pub fn handle_security_firewall_get(
    sysroot: Option<&Path>,
    policy_gen: u64,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let defaults = uci.iter().find(|s| s.stype == "defaults");
    let zones: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "zone").collect();
    let forwardings: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "forwarding").collect();
    let snat_rules: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "nat").collect();
    let _contract = PolicyMetadataContract::ferro_v4(policy_gen);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        if defaults.map(|d| d.opt_bool("flow_offloading_hw", false)).unwrap_or(false) {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "nftables zones, forwarding policy, SNAT rules & disjoint PolicyMetadataContract",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("policy_gen", policy_gen);
    w.kv_bool("ct_mark_exclusive_sqm", true);
    w.kv_str("policy_metadata_plane", "meta_mark_disjoint_from_sqm_ct_mark");
    w.key_obj("defaults");
    w.kv_str("input", defaults.and_then(|d| d.opt("input")).unwrap_or("ACCEPT"));
    w.kv_str("output", defaults.and_then(|d| d.opt("output")).unwrap_or("ACCEPT"));
    w.kv_str("forward", defaults.and_then(|d| d.opt("forward")).unwrap_or("REJECT"));
    w.kv_bool("synflood_protect", defaults.map(|d| d.opt_bool("synflood_protect", true)).unwrap_or(true));
    w.kv_bool("flow_offloading", defaults.map(|d| d.opt_bool("flow_offloading", false)).unwrap_or(false));
    w.kv_bool("flow_offloading_hw", defaults.map(|d| d.opt_bool("flow_offloading_hw", false)).unwrap_or(false));
    w.kv_bool("fullcone", defaults.map(parse_fullcone_enabled).unwrap_or(false));
    w.end_obj();
    w.key_arr("zones");
    for z in &zones {
        w.begin_obj();
        w.kv_str("name", z.opt("name").unwrap_or(&z.name));
        w.kv_str("input", z.opt("input").unwrap_or("REJECT"));
        w.kv_str("output", z.opt("output").unwrap_or("ACCEPT"));
        w.kv_str("forward", z.opt("forward").unwrap_or("REJECT"));
        w.kv_bool("masq", z.opt_bool("masq", false));
        w.kv_bool("mtu_fix", z.opt_bool("mtu_fix", false));
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("forwardings");
    for f in &forwardings {
        w.begin_obj();
        w.kv_str("src", f.opt("src").unwrap_or(""));
        w.kv_str("dest", f.opt("dest").unwrap_or(""));
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("snat");
    for s in &snat_rules {
        w.begin_obj();
        w.kv_str("id", &s.name);
        w.kv_str("name", s.opt("name").unwrap_or(&s.name));
        w.kv_str("src", s.opt("src").unwrap_or("wan"));
        w.kv_str("proto", &read_uci_proto(s, "all"));
        w.kv_str("family", s.opt("family").unwrap_or(""));
        w.kv_str("src_ip", s.opt("src_ip").unwrap_or(""));
        w.kv_str("dest_ip", s.opt("dest_ip").unwrap_or(""));
        w.kv_str("target", s.opt("target").unwrap_or("SNAT"));
        w.kv_str("snat_ip", s.opt("snat_ip").unwrap_or(""));
        w.kv_str("snat_port", s.opt("snat_port").unwrap_or(""));
        w.kv_bool("enabled", s.opt_bool("enabled", true));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_firewall_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_default();
    let live = is_live_openwrt_for_tx(tx_state_dir);

    // SNAT CRUD (`add_snat` | `del_snat` | `delete_snat`) on `/etc/config/firewall` `config nat`
    if matches!(action.as_str(), "add_snat" | "edit_snat" | "del_snat" | "delete_snat") {
        let is_del = matches!(action.as_str(), "del_snat" | "delete_snat");
        let id = extract_json_string(body, "id").unwrap_or_default();
        let name = extract_json_string(body, "name")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| (!id.is_empty()).then(|| id.clone()))
            .unwrap_or_else(|| next_task_id("snat"));
        if !is_safe_uci_value(&name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "SNAT 规则名称包含非法字符",
                request_id,
            );
        }
        let src = extract_json_string(body, "src")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "wan".to_string());
        let proto = extract_json_string(body, "proto")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "all".to_string());
        let family = extract_json_string(body, "family").map(|s| s.trim().to_ascii_lowercase());
        let src_ip = extract_json_string(body, "src_ip").unwrap_or_default();
        let dest_ip = extract_json_string(body, "dest_ip").unwrap_or_default();
        let target = extract_json_string(body, "target")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "SNAT".to_string())
            .to_ascii_uppercase();
        let snat_ip = extract_json_string(body, "snat_ip").unwrap_or_default();
        let snat_port = extract_json_string(body, "snat_port").unwrap_or_default();
        let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

        if !is_del {
            if !is_valid_uci_ident(&src) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的出站区域 src", request_id);
            }
            if !is_valid_fw_proto(&proto) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的协议 proto", request_id);
            }
            if let Some(ref fam) = family {
                if !is_valid_fw_family(fam) {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的地址族 family", request_id);
                }
            }
            if !matches!(target.as_str(), "SNAT" | "MASQUERADE" | "ACCEPT") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "SNAT target 仅支持 SNAT、MASQUERADE 或 ACCEPT",
                    request_id,
                );
            }
            if !src_ip.trim().is_empty() && !is_valid_ip_or_cidr(&src_ip) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的源地址 src_ip", request_id);
            }
            if !dest_ip.trim().is_empty() && !is_valid_ip_or_cidr(&dest_ip) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的目标地址 dest_ip", request_id);
            }
            if target == "SNAT" && snat_ip.trim().parse::<std::net::IpAddr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "target=SNAT 必须填写有效的 IP snat_ip",
                    request_id,
                );
            }
            if !snat_ip.trim().is_empty() && snat_ip.trim().parse::<std::net::IpAddr>().is_err() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的 snat_ip 地址", request_id);
            }
            if !snat_port.trim().is_empty() && !is_valid_port_spec(&snat_port) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的 snat_port 端口范围（fw4 仅支持单端口或范围，范围 1-65535）", request_id);
            }
        }

        let path = tx_state_dir.join("firewall_snat.tsv");
        let mut rows = load_tsv_rows(&path);
        let before_len = rows.len();
        rows.retain(|r| {
            let first = r.first().map(|s| s.as_str());
            let second = r.get(1).map(|s| s.as_str());
            if !id.is_empty() {
                first != Some(id.as_str()) && second != Some(id.as_str())
            } else {
                first != Some(name.as_str()) && second != Some(name.as_str())
            }
        });
        let matched_existing = rows.len() < before_len;

        if live {
            let find_snat = || {
                if !id.is_empty() {
                    if let Some(r) = find_live_uci_section_ref("firewall", "nat", |s| s.name == id) {
                        return Some(r);
                    }
                    return find_live_uci_section_ref("firewall", "nat", |s| {
                        s.opt("name") == Some(id.as_str())
                    });
                }
                if let Some(r) = find_live_uci_section_ref("firewall", "nat", |s| s.name == name) {
                    return Some(r);
                }
                find_live_uci_section_ref("firewall", "nat", |s| {
                    s.opt("name") == Some(name.as_str())
                })
            };
            if is_del {
                let Some(sec_ref) = find_snat() else {
                    return HttpResponse::error_json(
                        404,
                        "NOT_FOUND",
                        "未找到指定的 SNAT 规则",
                        request_id,
                    );
                };
                let apply = (|| -> Result<(), String> {
                    run_uci_cmd(&["delete", &sec_ref])?;
                    uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
                })();
                if let Err(e) = apply {
                    uci_revert_quiet("firewall");
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
            } else {
                let sec_ref = if action == "edit_snat" {
                    let Some(r) = find_snat() else {
                        return HttpResponse::error_json(
                            404,
                            "NOT_FOUND",
                            "未找到指定的 SNAT 规则",
                            request_id,
                        );
                    };
                    r
                } else {
                    match uci_add_section("firewall", "nat") {
                        Ok(r) => r,
                        Err(e) => {
                            uci_revert_quiet("firewall");
                            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                        }
                    }
                };
                let apply = (|| -> Result<(), String> {
                    uci_set(&format!("{sec_ref}.name"), &name)?;
                    uci_set(&format!("{sec_ref}.src"), &src)?;
                    uci_delete_quiet(&format!("{sec_ref}.proto"));
                    uci_set(&format!("{sec_ref}.proto"), &proto)?;
                    if let Some(ref fam) = family {
                        if !fam.is_empty() && fam != "any" {
                            uci_set(&format!("{sec_ref}.family"), fam)?;
                        } else {
                            uci_delete_quiet(&format!("{sec_ref}.family"));
                        }
                    }
                    uci_set(&format!("{sec_ref}.target"), &target)?;
                    if !src_ip.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.src_ip"), src_ip.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.src_ip"));
                    }
                    if !dest_ip.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.dest_ip"), dest_ip.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.dest_ip"));
                    }
                    if !snat_ip.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.snat_ip"), snat_ip.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.snat_ip"));
                    }
                    if !snat_port.trim().is_empty() {
                        uci_set(&format!("{sec_ref}.snat_port"), snat_port.trim())?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.snat_port"));
                    }
                    uci_set(
                        &format!("{sec_ref}.enabled"),
                        if enabled { "1" } else { "0" },
                    )?;
                    uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
                })();
                if let Err(e) = apply {
                    uci_revert_quiet("firewall");
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
            }
            let _ = save_tsv_rows(&path, &rows);
        } else {
            if (is_del || action == "edit_snat") && !matched_existing {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的 SNAT 规则",
                    request_id,
                );
            }
            if !is_del {
                rows.push(vec![
                    name.clone(),
                    name.clone(),
                    src,
                    proto,
                    src_ip.trim().to_string(),
                    dest_ip.trim().to_string(),
                    target,
                    snat_ip.trim().to_string(),
                    snat_port.trim().to_string(),
                    if enabled { "1" } else { "0" }.to_string(),
                ]);
            }
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }

        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("firewall SNAT rule '{name}' ({action}) updated"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_str("action", &action);
        w.kv_str("id", &name);
        w.kv_bool("applied_live", live);
        w.kv_u64("snat_count", rows.len() as u64);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let zone_target = extract_json_string(body, "zone")
        .or_else(|| extract_json_string(body, "zone_name"))
        .or_else(|| {
            if action == "edit_zone" {
                extract_json_string(body, "name")
            } else {
                None
            }
        });

    let confirm_risky = extract_json_bool_flex(body, "confirm_risky")
        .or_else(|| extract_json_bool_flex(body, "confirm"))
        .unwrap_or(false);
    let mut normalized_policies: [Option<String>; 3] = [None, None, None];
    for (idx, key) in ["input", "output", "forward"].iter().enumerate() {
        if let Some(v) = extract_json_string(body, key) {
            let upper = v.trim().to_ascii_uppercase();
            if !is_valid_zone_policy(&upper) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "firewall policy must be ACCEPT, REJECT, or DROP",
                    request_id,
                );
            }
            normalized_policies[idx] = Some(upper);
        }
    }

    if let Some(zone_name) = zone_target {
        if !is_valid_uci_ident(&zone_name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid firewall zone name",
                request_id,
            );
        }
        if !confirm_risky {
            if zone_name.eq_ignore_ascii_case("lan") {
                if matches!(normalized_policies[0].as_deref(), Some("DROP" | "REJECT"))
                    || matches!(normalized_policies[1].as_deref(), Some("DROP" | "REJECT"))
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "拒绝或丢弃 LAN 区域入站/出站流量可能锁死管理通道，请确认后再提交 (confirm_risky=true)",
                        request_id,
                    );
                }
            } else if zone_name.eq_ignore_ascii_case("wan")
                && normalized_policies[0].as_deref() == Some("ACCEPT")
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "将 WAN 区域入站策略设为 ACCEPT 会暴露路由器管理端口，请确认后再提交 (confirm_risky=true)",
                    request_id,
                );
            }
        }
        if live {
            let sec_ref = find_live_uci_section_ref("firewall", "zone", |s| {
                s.opt("name") == Some(zone_name.as_str()) || s.name == zone_name
            });
            let Some(sec_ref) = sec_ref else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    &format!("firewall zone '{zone_name}' not found"),
                    request_id,
                );
            };
            let apply = (|| -> Result<(), String> {
                for (idx, key) in ["input", "output", "forward"].iter().enumerate() {
                    if let Some(ref v) = normalized_policies[idx] {
                        uci_set(&format!("{sec_ref}.{key}"), v)?;
                    }
                }
                for key in ["masq", "mtu_fix"] {
                    if let Some(v) = extract_json_bool_flex(body, key) {
                        uci_set(&format!("{sec_ref}.{key}"), if v { "1" } else { "0" })?;
                    }
                }
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                uci_revert_quiet("firewall");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let path = tx_state_dir.join("firewall_zones.tsv");
            let mut map = load_tsv_map(&path);
            for (idx, key) in ["input", "output", "forward"].iter().enumerate() {
                if let Some(ref v) = normalized_policies[idx] {
                    map.insert(format!("{zone_name}.{key}"), v.clone());
                }
            }
            for key in ["masq", "mtu_fix"] {
                if let Some(v) = extract_json_bool_flex(body, key) {
                    map.insert(
                        format!("{zone_name}.{key}"),
                        if v { "1" } else { "0" }.to_string(),
                    );
                }
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("firewall zone '{zone_name}' updated"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("saved", true);
        w.kv_str("zone", &zone_name);
        w.kv_bool("applied_live", live);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    if live {
        let sec_ref = find_live_uci_section_ref("firewall", "defaults", |_| true)
            .unwrap_or_else(|| "firewall.@defaults[0]".to_string());
        let apply = (|| -> Result<(), String> {
            for (idx, key) in ["input", "output", "forward"].iter().enumerate() {
                if let Some(ref v) = normalized_policies[idx] {
                    uci_set(&format!("{sec_ref}.{key}"), v)?;
                }
            }
            for key in ["synflood_protect", "flow_offloading", "flow_offloading_hw"] {
                if let Some(v) = extract_json_bool_flex(body, key) {
                    uci_set(&format!("{sec_ref}.{key}"), if v { "1" } else { "0" })?;
                }
            }
            if let Some(v) = extract_json_bool_flex(body, "fullcone") {
                uci_set(&format!("{sec_ref}.fullcone"), if v { "2" } else { "0" })?;
            }
            uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
        })();
        if let Err(e) = apply {
            uci_revert_quiet("firewall");
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    } else {
        let path = tx_state_dir.join("firewall_defaults.tsv");
        let mut map = load_tsv_map(&path);
        for (idx, key) in ["input", "output", "forward"].iter().enumerate() {
            if let Some(ref v) = normalized_policies[idx] {
                map.insert(key.to_string(), v.clone());
            }
        }
        for key in ["synflood_protect", "flow_offloading", "flow_offloading_hw"] {
            if let Some(v) = extract_json_bool_flex(body, key) {
                map.insert(
                    key.to_string(),
                    if v { "true" } else { "false" }.to_string(),
                );
            }
        }
        if let Some(v) = extract_json_bool_flex(body, "fullcone") {
            map.insert(
                "fullcone".to_string(),
                if v { "2" } else { "0" }.to_string(),
            );
        }
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::True,
        "firewall defaults updated with flowtable admission guard",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_nat_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let dmz_sec = uci
        .iter()
        .find(|s| s.stype == "redirect" && s.name == "ferro_dmz");
    let dmz_staged = load_tsv_map(&tx_state_dir.join("dmz.tsv"));
    let (dmz_enabled, dmz_dest_ip, dmz_src_zone) = if let Some(s) = dmz_sec {
        let dest_ip = s.opt("dest_ip").unwrap_or("").to_string();
        let enabled = s.opt_bool("enabled", true) && !dest_ip.is_empty();
        let src_zone = s.opt("src").unwrap_or("wan").to_string();
        (enabled, dest_ip, src_zone)
    } else if !dmz_staged.is_empty() {
        let dest_ip = dmz_staged.get("dest_ip").cloned().unwrap_or_default();
        let enabled = matches!(
            dmz_staged.get("enabled").map(|s| s.as_str()),
            Some("1" | "true")
        ) && !dest_ip.is_empty();
        let src_zone = dmz_staged
            .get("src_zone")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "wan".to_string());
        (enabled, dest_ip, src_zone)
    } else {
        (false, String::new(), "wan".to_string())
    };
    let redirects: Vec<&UciSection> = uci
        .iter()
        .filter(|s| {
            s.stype == "redirect"
                && !is_dmz_section_name(&s.name)
                && !s
                    .opt("target")
                    .map(|t| t.eq_ignore_ascii_case("SNAT"))
                    .unwrap_or(false)
        })
        .collect();
    let staged = load_tsv_rows(&tx_state_dir.join("nat_rules.tsv"));
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !staged.is_empty() || !dmz_staged.is_empty(),
        HwProgrammed::NotApplicable,
        "NAT / port-forwarding redirects & DMZ host parsed from /etc/config/firewall",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_obj("dmz");
    w.kv_bool("enabled", dmz_enabled);
    w.kv_str("dest_ip", &dmz_dest_ip);
    w.kv_str("src_zone", &dmz_src_zone);
    w.end_obj();
    w.key_arr("redirects");
    for r in &redirects {
        w.begin_obj();
        w.kv_str("id", &r.name);
        w.kv_str("name", r.opt("name").unwrap_or(&r.name));
        w.kv_str("proto", &read_uci_proto(r, "tcp udp"));
        w.kv_str("src", r.opt("src").unwrap_or("wan"));
        w.kv_str("src_dport", r.opt("src_dport").unwrap_or(""));
        w.kv_str("dest", r.opt("dest").unwrap_or("lan"));
        w.kv_str("dest_ip", r.opt("dest_ip").unwrap_or(""));
        w.kv_str("dest_port", r.opt("dest_port").unwrap_or(""));
        w.kv_bool("enabled", r.opt_bool("enabled", true));
        w.end_obj();
    }
    for row in &staged {
        if row.len() >= 5 {
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("name", &row[0]);
            w.kv_str("proto", &row[1]);
            w.kv_str("src", "wan");
            w.kv_str("src_dport", &row[2]);
            w.kv_str("dest", "lan");
            w.kv_str("dest_ip", &row[3]);
            w.kv_str("dest_port", &row[4]);
            w.kv_bool("enabled", row.get(5).map(|v| v != "0").unwrap_or(true));
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_nat_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "add".to_string());
    let live = is_live_openwrt_for_tx(tx_state_dir);

    // DMZ host configuration (`firewall.ferro_dmz` named `redirect` section)
    if action == "set_dmz" {
        let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(false);
        let dest_ip = extract_json_string(body, "dest_ip")
            .unwrap_or_default()
            .trim()
            .to_string();
        let src_zone = extract_json_string(body, "src_zone")
            .or_else(|| extract_json_string(body, "src"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "wan".to_string());
        if !is_valid_uci_ident(&src_zone) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "无效的 DMZ 入站区域 src_zone", request_id);
        }
        if enabled && dest_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "开启 DMZ 宿主机必须填写有效的内网 IPv4 地址",
                request_id,
            );
        }
        if !dest_ip.is_empty() && dest_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的 DMZ 目标 IPv4 地址",
                request_id,
            );
        }

        let dmz_path = tx_state_dir.join("dmz.tsv");
        if live {
            let apply = (|| -> Result<(), String> {
                // Delete first so enabled DMZ sections are always appended after user redirects.
                delete_dmz_sections();
                if enabled {
                    for (sec_name, proto, src_dport) in DMZ_SECTIONS {
                        let sec_ref = format!("firewall.{sec_name}");
                        uci_set(&sec_ref, "redirect")?;
                        uci_set(&format!("{sec_ref}.name"), "FerroOS DMZ")?;
                        uci_set(&format!("{sec_ref}.src"), &src_zone)?;
                        uci_set(&format!("{sec_ref}.dest"), "lan")?;
                        uci_set(&format!("{sec_ref}.family"), "ipv4")?;
                        uci_set(&format!("{sec_ref}.proto"), proto)?;
                        uci_set(&format!("{sec_ref}.src_dport"), src_dport)?;
                        uci_set(&format!("{sec_ref}.target"), "DNAT")?;
                        uci_set(&format!("{sec_ref}.dest_ip"), &dest_ip)?;
                        uci_set(&format!("{sec_ref}.reflection"), "0")?;
                        uci_set(&format!("{sec_ref}.enabled"), "1")?;
                    }
                }
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                uci_revert_quiet("firewall");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let _ = fs::remove_file(&dmz_path);
        } else {
            let mut map = BTreeMap::new();
            map.insert("enabled".to_string(), if enabled { "1" } else { "0" }.to_string());
            map.insert("dest_ip".to_string(), dest_ip.clone());
            map.insert("src_zone".to_string(), src_zone.clone());
            if let Err(e) = save_tsv_map(&dmz_path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }

        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("DMZ host updated (enabled={enabled}, dest_ip={dest_ip})"),
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_str("action", "set_dmz");
        w.kv_bool("applied_live", live);
        w.key_obj("dmz");
        w.kv_bool("enabled", enabled && !dest_ip.is_empty());
        w.kv_str("dest_ip", &dest_ip);
        w.kv_str("src_zone", &src_zone);
        w.end_obj();
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let id = extract_json_string(body, "id").unwrap_or_default().trim().to_string();
    let old_name = extract_json_string(body, "old_name")
        .unwrap_or_default()
        .trim()
        .to_string();
    let name = extract_json_string(body, "name")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| (!id.is_empty()).then(|| id.clone()))
        .unwrap_or_else(|| next_task_id("nat"));

    let proto = extract_json_string(body, "proto")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".to_string());
    let src = extract_json_string(body, "src")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "wan".to_string());
    let dest = extract_json_string(body, "dest")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "lan".to_string());
    let src_dport = extract_json_string(body, "src_dport")
        .unwrap_or_default()
        .trim()
        .to_string();
    let dest_ip = extract_json_string(body, "dest_ip")
        .unwrap_or_default()
        .trim()
        .to_string();
    let dest_port = extract_json_string(body, "dest_port")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| src_dport.clone());
    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

    if action != "delete" {
        if !is_safe_uci_value(&name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "端口转发规则名称包含非法字符",
                request_id,
            );
        }
        if !is_valid_fw_proto(&proto) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的协议 proto（仅支持 tcp、udp、tcp udp、all 等）",
                request_id,
            );
        }
        if !src_dport.is_empty() && matches!(proto.as_str(), "all" | "any") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "指定外部端口 src_dport 时协议 proto 不能为 all 或 any，请选择 tcp、udp 或 tcp udp",
                request_id,
            );
        }
        if !is_valid_uci_ident(&src) || !is_valid_uci_ident(&dest) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的源/目标防火墙区域名",
                request_id,
            );
        }
        if src_dport.is_empty() || !is_valid_port_spec(&src_dport) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的外部端口 src_dport（fw4 仅支持单端口或范围，范围 1-65535）",
                request_id,
            );
        }
        if dest_ip.is_empty() || dest_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的内部目标 IPv4 地址 dest_ip",
                request_id,
            );
        }
        if !dest_port.is_empty() && !is_valid_port_spec(&dest_port) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的内部端口 dest_port（fw4 仅支持单端口或范围，范围 1-65535）",
                request_id,
            );
        }
    }

    let path = tx_state_dir.join("nat_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    let before_len = rows.len();
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        if !id.is_empty() {
            first != Some(id.as_str())
        } else if !old_name.is_empty() {
            first != Some(old_name.as_str())
        } else {
            first != Some(name.as_str())
        }
    });
    let matched_existing = rows.len() < before_len;

    if live {
        // Strictly exclude DMZ sections and SNAT redirects; match exact id before falling back to name.
        let is_dnat_redirect = |s: &UciSection| {
            !is_dmz_section_name(&s.name)
                && !s
                    .opt("target")
                    .map(|t| t.eq_ignore_ascii_case("SNAT"))
                    .unwrap_or(false)
        };
        let find_redirect = || {
            if !id.is_empty() {
                if let Some(r) = find_live_uci_section_ref("firewall", "redirect", |s| {
                    is_dnat_redirect(s) && s.name == id
                }) {
                    return Some(r);
                }
                return find_live_uci_section_ref("firewall", "redirect", |s| {
                    is_dnat_redirect(s) && s.opt("name") == Some(id.as_str())
                });
            }
            if !old_name.is_empty() {
                if let Some(r) = find_live_uci_section_ref("firewall", "redirect", |s| {
                    is_dnat_redirect(s) && s.name == old_name
                }) {
                    return Some(r);
                }
                return find_live_uci_section_ref("firewall", "redirect", |s| {
                    is_dnat_redirect(s) && s.opt("name") == Some(old_name.as_str())
                });
            }
            if let Some(r) = find_live_uci_section_ref("firewall", "redirect", |s| {
                is_dnat_redirect(s) && s.name == name
            }) {
                return Some(r);
            }
            find_live_uci_section_ref("firewall", "redirect", |s| {
                is_dnat_redirect(s) && s.opt("name") == Some(name.as_str())
            })
        };
        if action == "delete" {
            let Some(sec_ref) = find_redirect() else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的端口转发规则",
                    request_id,
                );
            };
            let apply = (|| -> Result<(), String> {
                run_uci_cmd(&["delete", &sec_ref])?;
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                uci_revert_quiet("firewall");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let sec_ref = if action == "edit" {
                let Some(r) = find_redirect() else {
                    return HttpResponse::error_json(
                        404,
                        "NOT_FOUND",
                        "未找到指定的端口转发规则",
                        request_id,
                    );
                };
                r
            } else {
                match uci_add_section("firewall", "redirect") {
                    Ok(r) => r,
                    Err(e) => {
                        uci_revert_quiet("firewall");
                        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                    }
                }
            };
            let apply = (|| -> Result<(), String> {
                uci_set(&format!("{sec_ref}.name"), &name)?;
                uci_set(&format!("{sec_ref}.target"), "DNAT")?;
                uci_set(&format!("{sec_ref}.src"), &src)?;
                uci_set(&format!("{sec_ref}.dest"), &dest)?;
                uci_delete_quiet(&format!("{sec_ref}.proto"));
                uci_set(&format!("{sec_ref}.proto"), &proto)?;
                uci_set(&format!("{sec_ref}.src_dport"), &src_dport)?;
                uci_set(&format!("{sec_ref}.dest_ip"), &dest_ip)?;
                uci_set(&format!("{sec_ref}.dest_port"), &dest_port)?;
                uci_set(
                    &format!("{sec_ref}.enabled"),
                    if enabled { "1" } else { "0" },
                )?;
                run_uci_cmd(&["commit", "firewall"])?;
                if action != "edit" {
                    ensure_dmz_sections_last()?;
                }
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                uci_revert_quiet("firewall");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        // Keep TSV clean on live router so `GET /api/security/nat` never duplicates UCI entries.
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if (action == "delete" || action == "edit") && !matched_existing {
            return HttpResponse::error_json(
                404,
                "NOT_FOUND",
                "未找到指定的端口转发规则",
                request_id,
            );
        }
        if action != "delete" {
            rows.push(vec![
                name.clone(),
                proto,
                src_dport,
                dest_ip,
                dest_port,
                if enabled { "1" } else { "0" }.to_string(),
            ]);
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("NAT redirect '{name}' ({action}) updated"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &name);
    w.kv_str("action", &action);
    w.kv_bool("applied_live", live);
    w.kv_u64("staged_count", rows.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_rules_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let rules: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "rule").collect();
    let staged = load_tsv_rows(&tx_state_dir.join("fw_rules.tsv"));
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !staged.is_empty(),
        HwProgrammed::NotApplicable,
        "firewall traffic rules parsed from /etc/config/firewall",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("rules");
    for r in &rules {
        w.begin_obj();
        w.kv_str("id", &r.name);
        w.kv_str("name", r.opt("name").unwrap_or(&r.name));
        // Preserve absent option as "" (router INPUT/OUTPUT) vs explicit "*" (FORWARD any zone).
        w.kv_str("src", r.opt("src").unwrap_or(""));
        w.kv_str("dest", r.opt("dest").unwrap_or(""));
        w.kv_str("proto", &read_uci_proto(r, "all"));
        w.kv_str("family", r.opt("family").unwrap_or(""));
        w.kv_str("dest_port", r.opt("dest_port").unwrap_or(""));
        w.kv_str("target", r.opt("target").unwrap_or("ACCEPT"));
        w.kv_bool("enabled", r.opt_bool("enabled", true));
        w.end_obj();
    }
    for row in &staged {
        if row.len() >= 5 {
            w.begin_obj();
            w.kv_str("id", &row[0]);
            w.kv_str("name", &row[0]);
            w.kv_str("src", &row[1]);
            w.kv_str("dest", &row[2]);
            w.kv_str("proto", &row[3]);
            w.kv_str("family", row.get(7).map(|s| s.as_str()).unwrap_or(""));
            w.kv_str("dest_port", row.get(5).map(|s| s.as_str()).unwrap_or(""));
            w.kv_str("target", &row[4]);
            w.kv_bool("enabled", row.get(6).map(|s| s != "0").unwrap_or(true));
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_rules_mut(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    is_delete: bool,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let raw_id = req
        .query_param("id")
        .map(|s| s.to_string())
        .or_else(|| extract_json_string(body, "id"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let name = extract_json_string(body, "name")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!raw_id.is_empty()).then(|| raw_id.clone()))
        .unwrap_or_else(|| next_task_id("rule"));
    let id = if raw_id.is_empty() {
        name.clone()
    } else {
        raw_id.clone()
    };
    let action = if is_delete {
        "delete".to_string()
    } else {
        extract_json_string(body, "action").unwrap_or_else(|| "add".to_string())
    };
    let src = extract_json_string(body, "src")
        .unwrap_or_else(|| "wan".to_string())
        .trim()
        .to_string();
    let dest = extract_json_string(body, "dest")
        .unwrap_or_default()
        .trim()
        .to_string();
    let proto = extract_json_string(body, "proto")
        .unwrap_or_else(|| "tcp".to_string())
        .trim()
        .to_ascii_lowercase();
    let family = extract_json_string(body, "family").map(|s| s.trim().to_ascii_lowercase());
    let target = extract_json_string(body, "target")
        .unwrap_or_else(|| "ACCEPT".to_string())
        .trim()
        .to_ascii_uppercase();
    let dport = extract_json_string(body, "dest_port")
        .map(|s| normalize_multi_port_spec(s.trim()))
        .unwrap_or_default();
    let enabled = extract_json_bool_flex(body, "enabled").unwrap_or(true);

    if action != "delete" {
        if !is_safe_uci_value(&name) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "规则名称包含非法字符",
                request_id,
            );
        }
        if !is_valid_zone_policy(&target) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "rule target must be ACCEPT, DROP, or REJECT",
                request_id,
            );
        }
        if !src.is_empty() && src != "*" && !is_valid_uci_ident(&src) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的源区域 src",
                request_id,
            );
        }
        if !dest.is_empty() && dest != "*" && !is_valid_uci_ident(&dest) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的目标区域 dest",
                request_id,
            );
        }
        if !proto.is_empty() && !is_valid_fw_proto(&proto) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的协议 proto",
                request_id,
            );
        }
        if let Some(ref fam) = family {
            if !is_valid_fw_family(fam) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "无效的地址族 family",
                    request_id,
                );
            }
        }
        if !dport.is_empty() && !is_valid_port_spec_multi(&dport) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的目标端口 dest_port",
                request_id,
            );
        }
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    let path = tx_state_dir.join("fw_rules.tsv");
    let mut rows = load_tsv_rows(&path);
    let before_len = rows.len();
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        if !raw_id.is_empty() {
            first != Some(raw_id.as_str())
        } else {
            first != Some(name.as_str())
        }
    });
    let matched_existing = rows.len() < before_len;

    if live {
        let find_rule = || {
            if !raw_id.is_empty() {
                if let Some(r) = find_live_uci_section_ref("firewall", "rule", |s| s.name == raw_id)
                {
                    return Some(r);
                }
                return find_live_uci_section_ref("firewall", "rule", |s| {
                    s.opt("name") == Some(raw_id.as_str())
                });
            }
            if let Some(r) = find_live_uci_section_ref("firewall", "rule", |s| s.name == name) {
                return Some(r);
            }
            find_live_uci_section_ref("firewall", "rule", |s| {
                s.opt("name") == Some(name.as_str())
            })
        };
        if action == "delete" {
            let Some(sec_ref) = find_rule() else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的防火墙规则",
                    request_id,
                );
            };
            let apply = (|| -> Result<(), String> {
                run_uci_cmd(&["delete", &sec_ref])?;
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                uci_revert_quiet("firewall");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        } else {
            let sec_ref = if action == "edit" {
                let Some(r) = find_rule() else {
                    return HttpResponse::error_json(
                        404,
                        "NOT_FOUND",
                        "未找到指定的防火墙规则",
                        request_id,
                    );
                };
                r
            } else {
                match uci_add_section("firewall", "rule") {
                    Ok(r) => r,
                    Err(e) => {
                        uci_revert_quiet("firewall");
                        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                    }
                }
            };
            let apply = (|| -> Result<(), String> {
                uci_set(&format!("{sec_ref}.name"), &name)?;
                // Preserve distinction: "" deletes option (router INPUT/OUTPUT), "*" sets wildcard (FORWARD any).
                if !src.is_empty() {
                    uci_set(&format!("{sec_ref}.src"), &src)?;
                } else {
                    uci_delete_quiet(&format!("{sec_ref}.src"));
                }
                if !dest.is_empty() {
                    uci_set(&format!("{sec_ref}.dest"), &dest)?;
                } else {
                    uci_delete_quiet(&format!("{sec_ref}.dest"));
                }
                uci_delete_quiet(&format!("{sec_ref}.proto"));
                if proto.is_empty() || matches!(proto.as_str(), "all" | "any") {
                    // Explicit `proto 'all'`: fw4 defaults an omitted proto option to `tcpudp`.
                    uci_set(&format!("{sec_ref}.proto"), "all")?;
                } else {
                    uci_set(&format!("{sec_ref}.proto"), &proto)?;
                }
                if let Some(ref fam) = family {
                    if !fam.is_empty() && fam != "any" {
                        uci_set(&format!("{sec_ref}.family"), fam)?;
                    } else {
                        uci_delete_quiet(&format!("{sec_ref}.family"));
                    }
                }
                if !dport.is_empty() {
                    uci_set(&format!("{sec_ref}.dest_port"), &dport)?;
                } else {
                    uci_delete_quiet(&format!("{sec_ref}.dest_port"));
                }
                uci_set(&format!("{sec_ref}.target"), &target)?;
                uci_set(
                    &format!("{sec_ref}.enabled"),
                    if enabled { "1" } else { "0" },
                )?;
                uci_commit_and_reload("firewall", &[("/etc/init.d/firewall", &["reload"])])
            })();
            if let Err(e) = apply {
                uci_revert_quiet("firewall");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let _ = save_tsv_rows(&path, &rows);
    } else {
        if (action == "delete" || action == "edit") && !matched_existing {
            return HttpResponse::error_json(
                404,
                "NOT_FOUND",
                "未找到指定的防火墙规则",
                request_id,
            );
        }
        if action != "delete" {
            rows.push(vec![
                id.clone(),
                src,
                dest,
                proto,
                target,
                dport,
                if enabled { "1" } else { "0" }.to_string(),
                family.unwrap_or_default(),
            ]);
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("firewall rule '{name}' ({action}) updated"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("id", &id);
    w.kv_str("action", &action);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_ipsets(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let sets: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "ipset").collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "nftset / ipset declarations from /etc/config/firewall",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("ipsets");
    for s in &sets {
        w.begin_obj();
        w.kv_str("name", s.opt("name").unwrap_or(&s.name));
        w.kv_str("family", s.opt("family").unwrap_or("ipv4"));
        w.kv_str("match", s.opt("match").unwrap_or("dest_ip"));
        w.kv_u64("entry_count", s.lists.get("entry").map(|v| v.len()).unwrap_or(0) as u64);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_nftables(
    sysroot: Option<&Path>,
    policy_gen: u64,
    board: &BoardCapabilities,
) -> HttpResponse {
    let nft_dir = resolve_in_sysroot(sysroot, "/etc/nftables.d");
    let mut snippets = Vec::new();
    if let Ok(rd) = fs::read_dir(&nft_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if name.ends_with(".nft") {
                    snippets.push(name.to_string());
                }
            }
        }
    }
    snippets.sort();
    let receipt = build_read_receipt(
        board,
        nft_dir.exists(),
        HwProgrammed::NotApplicable,
        "nftables.d snippet inventory & flowtable admission audit",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("policy_gen", policy_gen);
    w.kv_bool("ct_mark_exclusive_sqm", true);
    w.kv_bool("flowtable_admission_after_security_filters", true);
    w.key_arr("snippets");
    for s in &snippets {
        w.val_str(s);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_ipsec_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ipsec"));
    let tunnels: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "remote" || s.stype == "tunnel")
        .collect();
    let sec_stats = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        "/sys/kernel/debug/zx279133-ipsec/stats",
    ))
    .ok();
    let pd0_state = load_tsv_map(&tx_state_dir.join("ipsec_pd0.tsv"));

    // INV-03 strict honesty: SEC accelerates AES-GCM crypto, NOT full forwarding bypass!
    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || sec_stats.is_some(),
        if sec_stats.is_some() {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        "ZX279133 SEC AES-GCM crypto offload verified separately from CPU kernel XFRM forwarding (INV-03)",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("sec_crypto_offload", "Supported");
    w.kv_str("forwarding_path", "cpu_kernel_xfrm");
    w.kv_bool("end_to_end_hw_bypass", false);
    w.kv_bool("sec_debugfs_present", sec_stats.is_some());
    w.kv_str("sec_stats_raw", sec_stats.as_deref().unwrap_or(""));
    w.kv_str(
        "pd0_reclaim_state",
        pd0_state.get("state").map(|s| s.as_str()).unwrap_or("idle"),
    );
    w.key_arr("tunnels");
    for t in &tunnels {
        w.begin_obj();
        w.kv_str("name", &t.name);
        w.kv_str("gateway", t.opt("gateway").unwrap_or(""));
        w.kv_str("cipher", t.opt("crypto_proposal").unwrap_or("aes128gcm16"));
        w.kv_bool("enabled", t.opt_bool("enabled", true));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_ipsec_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let name = extract_json_string(body, "name").unwrap_or_else(|| "site_vpn".to_string());
    let gateway = extract_json_string(body, "gateway").unwrap_or_default();
    let path = tx_state_dir.join("ipsec_tunnels.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
    rows.push(vec![name.clone(), gateway.clone()]);
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!("IPsec tunnel '{name}' staged (PSK never echoed; SEC crypto + CPU XFRM path)"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_str("sec_crypto_offload", "Supported");
    w.kv_str("forwarding_path", "cpu_kernel_xfrm");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_pd0_reclaim(
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let path = tx_state_dir.join("ipsec_pd0.tsv");
    let mut map = load_tsv_map(&path);
    map.insert("state".to_string(), "reclaim_requested".to_string());
    map.insert("requested_at_sec".to_string(), realtime_sec().to_string());
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        "SEC PD0 ring descriptor reclaim requested",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("pd0_reclaim_state", "reclaim_requested");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_wireguard_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let wg_ifaces: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "interface" && s.opt("proto") == Some("wireguard"))
        .collect();
    let wg_peers: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype.starts_with("wireguard_"))
        .collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "WireGuard interfaces & peers (CPU ChaCha20-Poly1305; private keys redacted)",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("forwarding_path", "cpu_kernel_wireguard");
    w.key_arr("interfaces");
    for iface in &wg_ifaces {
        w.begin_obj();
        w.kv_str("name", &iface.name);
        w.kv_str("listen_port", iface.opt("listen_port").unwrap_or("51820"));
        w.kv_str("private_key", "***REDACTED***");
        w.kv_bool("has_private_key", iface.opt("private_key").is_some());
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("peers");
    for peer in &wg_peers {
        w.begin_obj();
        w.kv_str("interface", peer.stype.trim_start_matches("wireguard_"));
        w.kv_str("description", peer.opt("description").unwrap_or(&peer.name));
        w.kv_str("public_key", peer.opt("public_key").unwrap_or(""));
        w.kv_str("endpoint_host", peer.opt("endpoint_host").unwrap_or(""));
        w.kv_str("endpoint_port", peer.opt("endpoint_port").unwrap_or(""));
        w.kv_bool("has_preshared_key", peer.opt("preshared_key").is_some());
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_wireguard_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let name = extract_json_string(body, "name").unwrap_or_else(|| "wg0".to_string());
    let listen_port = extract_json_u64(body, "listen_port").unwrap_or(51820);
    let path = tx_state_dir.join("wireguard_state.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
    rows.push(vec![name.clone(), listen_port.to_string()]);
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("WireGuard '{name}' (port {listen_port}) staged"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_u64("listen_port", listen_port);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_access_get(
    sysroot: Option<&Path>,
    auth: &AuthEngine,
    board: &BoardCapabilities,
) -> HttpResponse {
    let dropbear = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dropbear"));
    let uhttpd = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/uhttpd"));
    let ak_path = resolve_in_sysroot(sysroot, "/etc/dropbear/authorized_keys");
    let ak_raw = fs::read_to_string(&ak_path).unwrap_or_default();

    let db_sec = dropbear.iter().find(|s| s.stype == "dropbear");
    let uh_sec = uhttpd.iter().find(|s| s.stype == "uhttpd");

    let receipt = build_read_receipt(
        board,
        !dropbear.is_empty() || !uhttpd.is_empty() || ak_path.exists(),
        HwProgrammed::NotApplicable,
        "SSH/Dropbear, uhttpd HTTPS & Vault access posture",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("active_sessions", auth.active_session_count() as u64);
    w.kv_bool("require_auth", auth.config().require_auth);
    w.kv_bool("secure_cookie", auth.config().secure_cookie);
    w.kv_str("vault_mode", "mode_a_auto_sealed_no_plaintext_flash");
    w.key_obj("dropbear");
    w.kv_str("port", db_sec.and_then(|s| s.opt("Port")).unwrap_or("22"));
    w.kv_bool(
        "password_auth",
        db_sec.map(|s| s.opt_bool("PasswordAuth", true)).unwrap_or(true),
    );
    w.kv_bool(
        "root_password_auth",
        db_sec.map(|s| s.opt_bool("RootPasswordAuth", true)).unwrap_or(true),
    );
    w.kv_str("interface", db_sec.and_then(|s| s.opt("Interface")).unwrap_or(""));
    w.end_obj();
    let force_https = uh_sec
        .map(|s| s.opt_bool("redirect_https", false))
        .unwrap_or(false);
    w.key_obj("uhttpd");
    w.kv_bool("redirect_https", force_https);
    w.kv_bool("force_https", force_https);
    w.kv_str("home", uh_sec.and_then(|s| s.opt("home")).unwrap_or("/www"));
    w.end_obj();
    w.key_arr("ssh_keys");
    let mut active_key_idx: u64 = 0;
    for line in ak_raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = t.split_ascii_whitespace().collect();
        let key_type = toks.first().copied().unwrap_or("unknown");
        let comment = if toks.len() > 2 {
            toks[2..].join(" ")
        } else {
            String::new()
        };
        let fp_hex = bytes_to_hex(&sha256(t.as_bytes()));
        w.begin_obj();
        w.kv_u64("index", active_key_idx);
        w.kv_str("type", key_type);
        w.kv_str("comment", &comment);
        w.kv_str("fingerprint", &format!("SHA256:{}", &fp_hex[..32]));
        w.end_obj();
        active_key_idx += 1;
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_access_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let explicit_action = extract_json_string(body, "action");
    let has_access_settings = extract_json_u64_flex(body, "port").is_some()
        || extract_json_u64_flex(body, "ssh_port").is_some()
        || extract_json_bool_flex(body, "password_auth").is_some()
        || extract_json_bool_flex(body, "root_password_auth").is_some()
        || extract_json_string(body, "interface").is_some()
        || extract_json_bool_flex(body, "redirect_https").is_some()
        || extract_json_bool_flex(body, "force_https").is_some();

    let action = explicit_action.unwrap_or_else(|| {
        if has_access_settings && extract_json_string(body, "key").is_none() {
            "save_settings".to_string()
        } else {
            "add_ssh_key".to_string()
        }
    });

    if matches!(action.as_str(), "save_settings" | "update_access" | "save") {
        let port = extract_json_u64_flex(body, "port")
            .or_else(|| extract_json_u64_flex(body, "ssh_port"));
        if let Some(p) = port {
            if p == 0 || p > 65535 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "SSH port must be in 1..=65535",
                    request_id,
                );
            }
        }
        let pw_auth = extract_json_bool_flex(body, "password_auth");
        let root_pw_auth = extract_json_bool_flex(body, "root_password_auth");
        let iface = extract_json_string(body, "interface");
        if let Some(ref ifn) = iface {
            let trimmed = ifn.trim();
            if !trimmed.is_empty() && !is_valid_uci_ident(trimmed) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid SSH interface name",
                    request_id,
                );
            }
        }
        let redirect_https = extract_json_bool_flex(body, "redirect_https")
            .or_else(|| extract_json_bool_flex(body, "force_https"));

        let ak_path = resolve_in_sysroot(sysroot, "/etc/dropbear/authorized_keys");
        if (pw_auth == Some(false) || root_pw_auth == Some(false))
            && count_active_ssh_keys(&ak_path) == 0
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "未配置任何 SSH 公钥，禁止关闭密码认证或 root 密码登录以免锁死管理通道",
                request_id,
            );
        }

        let live = is_live_openwrt_sysroot(sysroot);
        let mut schedule_https_reload = false;
        if live {
            let uh_secs = parse_uci_file(Path::new("/etc/config/uhttpd"));
            let prev_rh = uh_secs
                .iter()
                .find(|s| s.stype == "uhttpd" && s.name == "main")
                .or_else(|| uh_secs.iter().find(|s| s.stype == "uhttpd"))
                .map(|s| s.opt_bool("redirect_https", false))
                .unwrap_or(false);
            let apply = (|| -> Result<(), String> {
                if port.is_some() || pw_auth.is_some() || root_pw_auth.is_some() || iface.is_some()
                {
                    let db_ref = find_live_uci_section_ref("dropbear", "dropbear", |_| true)
                        .unwrap_or_else(|| "dropbear.@dropbear[0]".to_string());
                    if let Some(p) = port {
                        uci_set(&format!("{db_ref}.Port"), &p.to_string())?;
                    }
                    if let Some(b) = pw_auth {
                        uci_set(&format!("{db_ref}.PasswordAuth"), if b { "on" } else { "off" })?;
                    }
                    if let Some(b) = root_pw_auth {
                        uci_set(
                            &format!("{db_ref}.RootPasswordAuth"),
                            if b { "on" } else { "off" },
                        )?;
                    }
                    if let Some(ref ifn) = iface {
                        let trimmed = ifn.trim();
                        if trimmed.is_empty() {
                            uci_delete_quiet(&format!("{db_ref}.Interface"));
                        } else {
                            uci_set(&format!("{db_ref}.Interface"), trimmed)?;
                        }
                    }
                    uci_commit_and_reload("dropbear", &[("/etc/init.d/dropbear", &["reload"])])?;
                }
                if let Some(rh) = redirect_https {
                    let uh_ref = find_live_uci_section_ref("uhttpd", "uhttpd", |s| {
                        s.name == "main"
                    })
                    .or_else(|| find_live_uci_section_ref("uhttpd", "uhttpd", |_| true))
                    .unwrap_or_else(|| "uhttpd.main".to_string());
                    uci_set(&format!("{uh_ref}.redirect_https"), if rh { "1" } else { "0" })?;
                    run_uci_cmd(&["commit", "uhttpd"])?;
                    if rh != prev_rh {
                        schedule_https_reload = true;
                    } else if rh && Path::new("/etc/init.d/uhttpd").exists() {
                        let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/uhttpd",
                            &["reload"],
                            10_000,
                        )?;
                        if code != 0 {
                            return Err(format!("uhttpd reload exited {code}: {}", stderr.trim()));
                        }
                    }
                }
                Ok(())
            })();
            if let Err(e) = apply {
                uci_revert_quiet("dropbear");
                uci_revert_quiet("uhttpd");
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            if schedule_https_reload {
                // Delay 1s so HTTP 200 completes before ferro-apid + uhttpd hand off port 80/443.
                let cmd = https_transition_shell_cmd(redirect_https.unwrap_or(false));
                let _ = spawn_detached_shell_cmd(cmd);
            }
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            "SSH Dropbear & uHTTPd HTTPS access settings updated",
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("action", &action);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", live);
        w.kv_bool("reloading_http_plane", schedule_https_reload);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        let mut resp = HttpResponse::json(200, w.into_string());
        if schedule_https_reload && redirect_https == Some(false) {
            resp = resp.with_header(
                "Set-Cookie",
                AuthEngine::format_clear_secure_cookie_downgrade(),
            );
        }
        return resp;
    }

    let ak_path = resolve_in_sysroot(sysroot, "/etc/dropbear/authorized_keys");
    if let Some(parent) = ak_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let existing = fs::read_to_string(&ak_path).unwrap_or_default();
    let mut lines: Vec<String> = existing
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    if action == "add_ssh_key" {
        let key = extract_json_string(body, "key").unwrap_or_default();
        let trimmed = key.trim();
        if !trimmed.starts_with("ssh-") && !trimmed.starts_with("ecdsa-") && !trimmed.starts_with("sk-") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid SSH public key prefix",
                request_id,
            );
        }
        if trimmed.contains('\n') || trimmed.contains('\r') {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "SSH key must be single-line",
                request_id,
            );
        }
        if !lines.iter().any(|l| l == trimmed) {
            lines.push(trimmed.to_string());
        }
    } else if action == "delete_ssh_key" {
        let fp = extract_json_string(body, "fingerprint").unwrap_or_default();
        let idx_opt = extract_json_u64_flex(body, "index");
        if !fp.is_empty() {
            lines.retain(|l| {
                let h = format!("SHA256:{}", &bytes_to_hex(&sha256(l.as_bytes()))[..32]);
                h != fp
            });
        } else if let Some(idx) = idx_opt {
            let mut active_pos: u64 = 0;
            let mut remove_at: Option<usize> = None;
            for (i, line) in lines.iter().enumerate() {
                if !line.starts_with('#') {
                    if active_pos == idx {
                        remove_at = Some(i);
                        break;
                    }
                    active_pos += 1;
                }
            }
            if let Some(pos) = remove_at {
                lines.remove(pos);
            }
        }
        let remaining_active = lines.iter().filter(|l| !l.starts_with('#')).count();
        if remaining_active == 0 {
            let db_secs = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dropbear"));
            let db_sec = db_secs.iter().find(|s| s.stype == "dropbear");
            let pw_disabled = db_sec
                .map(|s| !s.opt_bool("PasswordAuth", true) || !s.opt_bool("RootPasswordAuth", true))
                .unwrap_or(false);
            if pw_disabled {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "当前 SSH 已禁用密码认证或 root 密码登录，禁止删除最后一把 SSH 公钥以免锁死管理通道",
                    request_id,
                );
            }
        }
    }

    let mut content = lines.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    if let Err(e) = write_file_atomic(&ak_path, &content) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let _ = fs::set_permissions(&ak_path, fs::Permissions::from_mode(0o600));
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("SSH authorized_keys updated ({action})"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", &action);
    w.kv_u64("key_count", lines.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Derive a non-reversible opaque reference for a session ID so the raw `ferro_session`
/// HttpOnly cookie token is NEVER exposed to frontend JS.
pub fn session_ref_from_id(session_id: &str) -> String {
    let mut pre = String::with_capacity(20 + session_id.len());
    pre.push_str("ferro-session-ref:");
    pre.push_str(session_id);
    bytes_to_hex(&sha256(pre.as_bytes()))[..12].to_string()
}

pub fn handle_security_sessions_get(
    auth: &AuthEngine,
    now_sec: u64,
    current_sid: Option<&str>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let sessions = auth.list_sessions(now_sec);
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "live ferro-apid server-side sessions (opaque session_ref; raw cookie never exposed)",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("sessions");
    for s in &sessions {
        let sref = session_ref_from_id(&s.session_id);
        w.begin_obj();
        w.kv_str("session_ref", &sref);
        w.kv_str("id", &sref);
        w.kv_str("username", &s.username);
        w.kv_u64("created_at_sec", s.created_at_sec);
        w.kv_u64("expires_at_sec", s.expires_at_sec);
        w.kv_bool("current", current_sid == Some(s.session_id.as_str()));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_security_session_revoke(
    session_ref_or_id: &str,
    auth: &AuthEngine,
    sse: &Arc<SseBus>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let resolved_sid = if auth.revoke_session(session_ref_or_id) {
        Some(session_ref_or_id.to_string())
    } else {
        let matched = auth
            .list_sessions(0)
            .into_iter()
            .find(|s| session_ref_from_id(&s.session_id) == session_ref_or_id)
            .map(|s| s.session_id);
        match matched {
            Some(real_sid) if auth.revoke_session(&real_sid) => Some(real_sid),
            _ => None,
        }
    };
    let Some(real_sid) = resolved_sid else {
        return HttpResponse::error_json(404, "NOT_FOUND", "session not found", request_id);
    };
    let disconnected_sse = sse.disconnect_session(&real_sid);
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("session revoked and {disconnected_sse} SSE stream(s) terminated"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("revoked", true);
    w.kv_u64("disconnected_sse", disconnected_sse as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_upnp_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/upnpd"));
    let persisted = load_tsv_map(&tx_state_dir.join("upnp_state.tsv"));
    let sec = uci.iter().find(|s| s.stype == "upnpd");
    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    let installed = resolve_in_sysroot(sysroot, "/usr/sbin/miniupnpd").exists();
    let running = crate::infra::sys::is_proc_running(sysroot, &["miniupnpd"]);
    let rc_enabled = is_rc_enabled(sysroot, "miniupnpd");
    let lease_file = resolve_in_sysroot(sysroot, "/var/run/miniupnpd.leases");
    let leases_raw = fs::read_to_string(&lease_file).unwrap_or_default();

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || lease_file.exists(),
        HwProgrammed::NotApplicable,
        "UPnP / miniupnpd configuration & active leases",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("installed", installed);
    w.kv_bool("running", running);
    w.kv_bool("rc_enabled", rc_enabled);
    w.kv_bool("enabled", enabled);
    w.key_arr("leases");
    for line in leases_raw.lines() {
        let parts: Vec<&str> = line.splitn(6, ':').collect();
        if parts.len() >= 5 {
            w.begin_obj();
            w.kv_str("proto", parts[0]);
            w.kv_str("ext_port", parts[1]);
            w.kv_str("int_ip", parts[2]);
            w.kv_str("int_port", parts[3]);
            w.kv_str("expiry", parts[4]);
            w.kv_str("description", parts.get(5).copied().unwrap_or(""));
            w.end_obj();
        }
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_upnp_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let Some(en) = extract_json_bool_flex(body, "enabled") else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "enabled field must be a boolean",
            request_id,
        );
    };
    let live = is_live_openwrt_for_tx(tx_state_dir);
    if live {
        let sec_ref = find_live_uci_section_ref("upnpd", "upnpd", |_| true)
            .unwrap_or_else(|| "upnpd.config".to_string());
        let apply = (|| -> Result<(), String> {
            uci_set(&format!("{sec_ref}.enabled"), if en { "1" } else { "0" })?;
            if en {
                uci_commit_and_reload(
                    "upnpd",
                    &[
                        ("/etc/init.d/miniupnpd", &["enable"]),
                        ("/etc/init.d/miniupnpd", &["restart"]),
                    ],
                )
            } else {
                uci_commit_and_reload(
                    "upnpd",
                    &[
                        ("/etc/init.d/miniupnpd", &["stop"]),
                        ("/etc/init.d/miniupnpd", &["disable"]),
                    ],
                )
            }
        })();
        if let Err(e) = apply {
            uci_revert_quiet("upnpd");
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let _ = fs::remove_file(tx_state_dir.join("upnp_state.tsv"));
    } else {
        let path = tx_state_dir.join("upnp_state.tsv");
        let mut map = load_tsv_map(&path);
        map.insert(
            "enabled".to_string(),
            if en { "true" } else { "false" }.to_string(),
        );
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "UPnP state updated");
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("enabled", en);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::shared::{make_post, resp_body, tmp_dir};
    use zte_sys::libc_ffi::monotonic_ms;

    #[test]
    fn security_mutators_work_in_isolated_sysroot() {
        let dir = tmp_dir("security_mutators");
        let sysroot = dir.join("sys");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&state).unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 2. Firewall defaults + zone edit + invalid policy rejection
        let fw_bad = handle_security_firewall_post(
            &make_post("/api/security/firewall", r#"{"input":"ALLOW"}"#),
            &state,
            &board,
            "req-1",
        );
        assert_eq!(fw_bad.status, 400);
        let fw_zone = handle_security_firewall_post(
            &make_post(
                "/api/security/firewall",
                r#"{"action":"edit_zone","zone":"wan","input":"DROP","masq":true}"#,
            ),
            &state,
            &board,
            "req-2",
        );
        assert_eq!(fw_zone.status, 200);
        assert!(resp_body(&fw_zone).contains(r#""zone":"wan""#));

        // 3. NAT add/edit/delete & Rules add/delete
        let nat_add = handle_security_nat_post(
            &make_post(
                "/api/security/nat",
                r#"{"action":"add","name":"web","proto":"tcp","src_dport":"8443","dest_ip":"192.168.10.20","dest_port":"443"}"#,
            ),
            &state,
            &board,
            "req-3",
        );
        assert_eq!(nat_add.status, 200);
        let nat_del = handle_security_nat_post(
            &make_post("/api/security/nat", r#"{"action":"delete","name":"web"}"#),
            &state,
            &board,
            "req-4",
        );
        assert_eq!(nat_del.status, 200);
        assert!(resp_body(&nat_del).contains(r#""staged_count":0"#));

        let rule_add = handle_security_rules_mut(
            &make_post(
                "/api/security/rules",
                r#"{"action":"add","name":"allow-wg","src":"wan","proto":"udp","dest_port":"51820","target":"ACCEPT"}"#,
            ),
            &state,
            &board,
            false,
            "req-5",
        );
        assert_eq!(rule_add.status, 200);


        // 7. Access settings validation + SSH lockout guard + SSH key add
        let acc_bad = handle_security_access_post(
            &make_post("/api/security/access", r#"{"action":"save_settings","port":70000}"#),
            Some(&sysroot),
            &board,
            "req-12",
        );
        assert_eq!(acc_bad.status, 400);
        // Without authorized_keys, disabling password_auth OR root_password_auth is blocked
        let acc_lock1 = handle_security_access_post(
            &make_post(
                "/api/security/access",
                r#"{"action":"save_settings","port":2222,"password_auth":false}"#,
            ),
            Some(&sysroot),
            &board,
            "req-12b",
        );
        assert_eq!(acc_lock1.status, 400);
        let acc_lock2 = handle_security_access_post(
            &make_post(
                "/api/security/access",
                r#"{"action":"save_settings","port":2222,"root_password_auth":false}"#,
            ),
            Some(&sysroot),
            &board,
            "req-12c",
        );
        assert_eq!(acc_lock2.status, 400);
        let key_add = handle_security_access_post(
            &make_post(
                "/api/security/access",
                r#"{"action":"add_ssh_key","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData test@host"}"#,
            ),
            Some(&sysroot),
            &board,
            "req-12d",
        );
        assert_eq!(key_add.status, 200);
        let acc_ok = handle_security_access_post(
            &make_post(
                "/api/security/access",
                r#"{"action":"save_settings","port":2222,"password_auth":false,"root_password_auth":false,"redirect_https":true}"#,
            ),
            Some(&sysroot),
            &board,
            "req-13",
        );
        assert_eq!(acc_ok.status, 200);


        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dmz_and_snat_roundtrip() {
        let dir = tmp_dir("security_dmz_snat");
        let sysroot = dir.join("sys");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. DMZ host (`GET/POST /api/security/nat`)
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"set_dmz","enabled":true,"dest_ip":"not-an-ip"}"#,
                ),
                &state,
                &board,
                "dmz-bad",
            )
            .status,
            400
        );
        let dmz_ok = handle_security_nat_post(
            &make_post(
                "/api/security/nat",
                r#"{"action":"set_dmz","enabled":true,"dest_ip":"192.168.10.88","src_zone":"wan"}"#,
            ),
            &state,
            &board,
            "dmz-ok",
        );
        assert_eq!(dmz_ok.status, 200);
        let nat_get = handle_security_nat_get(Some(&sysroot), &state, &board);
        let nat_body = resp_body(&nat_get);
        assert!(
            nat_body.contains(r#""dmz":{"enabled":true,"dest_ip":"192.168.10.88","src_zone":"wan"}"#),
            "{nat_body}"
        );

        // 2. Firewall SNAT (`GET/POST /api/security/firewall`)
        fs::write(
            sysroot.join("etc/config/firewall"),
            "config defaults\n\toption input 'ACCEPT'\n\nconfig nat 'snat_lab'\n\toption name 'Lab SNAT'\n\toption src 'wan'\n\toption proto 'all'\n\toption src_ip '192.168.10.0/24'\n\toption target 'SNAT'\n\toption snat_ip '203.0.113.10'\n\toption snat_port '10000-20000'\n\toption enabled '1'\n",
        )
        .unwrap();
        let fw_get = handle_security_firewall_get(Some(&sysroot), 1, &board);
        let fw_body = resp_body(&fw_get);
        assert!(fw_body.contains(r#""snat":[{"id":"snat_lab""#), "{fw_body}");
        assert!(fw_body.contains(r#""snat_ip":"203.0.113.10""#), "{fw_body}");
        assert_eq!(
            handle_security_firewall_post(
                &make_post(
                    "/api/security/firewall",
                    r#"{"action":"add_snat","name":"bad","src":"wan","target":"SNAT","snat_ip":"bad"}"#,
                ),
                &state,
                &board,
                "snat-bad",
            )
            .status,
            400
        );
        let snat_add = handle_security_firewall_post(
            &make_post(
                "/api/security/firewall",
                r#"{"action":"add_snat","name":"office_snat","src":"wan","src_ip":"192.168.10.0/24","target":"SNAT","snat_ip":"198.51.100.7","snat_port":"20000-30000","enabled":true}"#,
            ),
            &state,
            &board,
            "snat-add",
        );
        assert_eq!(snat_add.status, 200);
        assert!(resp_body(&snat_add).contains(r#""snat_count":1"#));
        let snat_del = handle_security_firewall_post(
            &make_post(
                "/api/security/firewall",
                r#"{"action":"del_snat","name":"office_snat"}"#,
            ),
            &state,
            &board,
            "snat-del",
        );
        assert_eq!(snat_del.status, 200);
        assert!(resp_body(&snat_del).contains(r#""snat_count":0"#));


        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_security_hardening() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_v420_security_ops_test_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let sysroot = dir.join("sysroot");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::detect(Some(&sysroot));

        // 1. P0 Raw Cookie Leak: sessions GET emits opaque session_ref, NEVER raw session_id;
        //    DELETE accepts either session_ref or raw session_id and disconnects SSE stream.
        let auth = AuthEngine::new(crate::auth::AuthConfig::for_test_only("root", "SecPass123!"));
        let sse = Arc::new(SseBus::new(8, 16));
        let sess1 = auth.login("root", "SecPass123!", 1000).unwrap();
        let _sub1 = sse.subscribe(sess1.session_id.clone(), None).unwrap();
        let sref1 = session_ref_from_id(&sess1.session_id);
        let list_resp = handle_security_sessions_get(&auth, 1001, Some(&sess1.session_id), &board);
        assert_eq!(list_resp.status, 200);
        let list_body = resp_body(&list_resp);
        assert!(list_body.contains(&format!("\"session_ref\":\"{sref1}\"")), "{list_body}");
        assert!(!list_body.contains(&sess1.session_id), "raw session_id leaked: {list_body}");

        let rev_ref = handle_security_session_revoke(&sref1, &auth, &sse, &board, "rev-1");
        assert_eq!(rev_ref.status, 200);
        assert!(resp_body(&rev_ref).contains("\"disconnected_sse\":1"));
        assert_eq!(auth.active_session_count(), 0);
        assert_eq!(
            handle_security_session_revoke(&sref1, &auth, &sse, &board, "rev-miss").status,
            404
        );

        // Revoking by raw session_id remains backward compatible
        let sess2 = auth.login("root", "SecPass123!", 1002).unwrap();
        assert_eq!(
            handle_security_session_revoke(&sess2.session_id, &auth, &sse, &board, "rev-raw").status,
            200
        );

        // 2. NAT/SNAT/Rules strict validation & 404 on deleting missing entries
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"bad_ip","proto":"tcp","src_dport":"80","dest_ip":"999.1.1.1"}"#,
                ),
                &state,
                &board,
                "nat-bad1",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"bad_port","proto":"tcp","src_dport":"0","dest_ip":"192.168.10.20"}"#,
                ),
                &state,
                &board,
                "nat-bad2",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"bad_proto","proto":"invalid","src_dport":"80","dest_ip":"192.168.10.20"}"#,
                ),
                &state,
                &board,
                "nat-bad3",
            )
            .status,
            400
        );
        // Comma-separated multi-ports are rejected for NAT redirects (matching fw4).
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"multi","proto":"tcp udp","src_dport":"80,443,8000-8010","dest_ip":"192.168.10.20","dest_port":"80,443,8000-8010"}"#,
                ),
                &state,
                &board,
                "nat-multi-bad",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post(
                    "/api/security/nat",
                    r#"{"action":"add","name":"range_ok","proto":"tcp udp","src_dport":"8000-8010","dest_ip":"192.168.10.20","dest_port":"8000-8010"}"#,
                ),
                &state,
                &board,
                "nat-ok",
            )
            .status,
            200
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post("/api/security/nat", r#"{"action":"delete","name":"nonexistent"}"#),
                &state,
                &board,
                "nat-404",
            )
            .status,
            404
        );
        assert_eq!(
            handle_security_firewall_post(
                &make_post("/api/security/firewall", r#"{"action":"del_snat","name":"nonexistent"}"#),
                &state,
                &board,
                "snat-404",
            )
            .status,
            404
        );
        assert_eq!(
            handle_security_rules_mut(
                &make_post("/api/security/rules", r#"{"action":"delete","name":"nonexistent"}"#),
                &state,
                &board,
                true,
                "rule-404",
            )
            .status,
            404
        );

        // 3. SSH empty interface ("全部接口") & redirect_https honest default=false
        let acc_get = resp_body(&handle_security_access_get(Some(&sysroot), &auth, &board));
        assert!(acc_get.contains(r#""interface":"""#), "{acc_get}");
        assert!(acc_get.contains(r#""redirect_https":false"#), "{acc_get}");
        assert!(acc_get.contains(r#""force_https":false"#), "{acc_get}");
        assert_eq!(
            handle_security_access_post(
                &make_post("/api/security/access", r#"{"interface":""}"#),
                Some(&sysroot),
                &board,
                "ssh-all",
            )
            .status,
            200
        );
        assert_eq!(
            handle_security_access_post(
                &make_post("/api/security/access", r#"{"interface":"lan;reboot"}"#),
                Some(&sysroot),
                &board,
                "ssh-bad",
            )
            .status,
            400
        );


        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_audit_fixes_regression() {
        let dir = tmp_dir("security_audit_fixes");
        let sysroot = dir.join("sys");
        let state = dir.join("state");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
        fs::create_dir_all(sysroot.join("usr/sbin")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. FullCone '2' reads as true; missing flow_offloading/flow_offloading_hw default to false;
        //    list proto joins cleanly; rules preserve absent "" vs explicit "*"; NAT filters SNAT & ferro_dmz_*.
        fs::write(
            sysroot.join("etc/config/firewall"),
            "\
config defaults
\toption input 'ACCEPT'
\toption fullcone '2'

config nat 'snat_v6'
\toption name 'SNAT-V6'
\toption src 'wan'
\tlist proto 'tcp'
\tlist proto 'udp'
\toption family 'ipv6'
\toption src_ip 'fd00::/64'
\toption target 'SNAT'
\toption snat_ip '2001:db8::1'

config rule 'r_input'
\toption name 'Router-SSH'
\toption src 'wan'
\toption proto 'tcp'
\toption dest_port '22'
\toption target 'ACCEPT'

config rule 'r_fwd_any'
\toption name 'Forward-Any'
\toption src 'lan'
\toption dest '*'
\toption family 'ipv6'
\tlist proto 'icmpv6'
\toption target 'ACCEPT'

config redirect 'rd_tcp'
\toption name 'Web'
\toption src 'wan'
\toption dest 'lan'
\tlist proto 'tcp'
\toption src_dport '8443'
\toption dest_ip '192.168.10.20'
\toption dest_port '443'

config redirect 'rd_snat'
\toption name 'Ignore-SNAT'
\toption target 'SNAT'
\toption src_dport '9000'

config redirect 'ferro_dmz'
\toption name 'FerroOS DMZ'
\toption src 'wan'
\toption dest_ip '192.168.10.99'
\toption enabled '1'

config redirect 'ferro_dmz_tcp_2'
\toption name 'FerroOS DMZ'
\toption src 'wan'
\toption dest_ip '192.168.10.99'
\toption enabled '1'
",
        )
        .unwrap();

        let fw_body = resp_body(&handle_security_firewall_get(Some(&sysroot), 1, &board));
        assert!(fw_body.contains(r#""fullcone":true"#), "{fw_body}");
        assert!(fw_body.contains(r#""flow_offloading":false"#), "{fw_body}");
        assert!(fw_body.contains(r#""flow_offloading_hw":false"#), "{fw_body}");
        assert!(fw_body.contains(r#""proto":"tcp udp""#), "{fw_body}");
        assert!(fw_body.contains(r#""family":"ipv6""#), "{fw_body}");

        let rules_body = resp_body(&handle_security_rules_get(Some(&sysroot), &state, &board));
        assert!(rules_body.contains(r#""id":"r_input","name":"Router-SSH","src":"wan","dest":""#), "{rules_body}");
        assert!(rules_body.contains(r#""id":"r_fwd_any","name":"Forward-Any","src":"lan","dest":"*","proto":"icmpv6","family":"ipv6""#), "{rules_body}");

        let nat_body = resp_body(&handle_security_nat_get(Some(&sysroot), &state, &board));
        assert!(nat_body.contains(r#""proto":"tcp""#), "{nat_body}");
        assert!(!nat_body.contains("Ignore-SNAT"), "{nat_body}");
        assert!(!nat_body.contains("ferro_dmz_tcp_2"), "{nat_body}");
        assert!(nat_body.contains(r#""dmz":{"enabled":true,"dest_ip":"192.168.10.99","src_zone":"wan"}"#), "{nat_body}");

        // 2. fullcone writes '2'/'0'; risky zone policies blocked unless confirm_risky=true; case-insensitive policy.
        assert_eq!(
            handle_security_firewall_post(
                &make_post("/api/security/firewall", r#"{"fullcone":true}"#),
                &state,
                &board,
                "fc-on",
            )
            .status,
            200
        );
        assert!(
            fs::read_to_string(state.join("firewall_defaults.tsv"))
                .unwrap()
                .contains("fullcone\t2")
        );
        assert_eq!(
            handle_security_firewall_post(
                &make_post("/api/security/firewall", r#"{"action":"edit_zone","zone":"lan","input":"drop"}"#),
                &state,
                &board,
                "lan-lock",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_firewall_post(
                &make_post("/api/security/firewall", r#"{"action":"edit_zone","zone":"wan","input":"accept"}"#),
                &state,
                &board,
                "wan-open",
            )
            .status,
            400
        );
        assert_eq!(
            handle_security_firewall_post(
                &make_post("/api/security/firewall", r#"{"action":"edit_zone","zone":"wan","input":"accept","confirm_risky":true}"#),
                &state,
                &board,
                "wan-open-ok",
            )
            .status,
            200
        );

        // 3. IPv6 CIDR + igmp accepted on SNAT; edit/edit_snat return 404 when missing.
        assert_eq!(
            handle_security_firewall_post(
                &make_post(
                    "/api/security/firewall",
                    r#"{"action":"add_snat","name":"v6_snat","src":"wan","proto":"igmp","family":"ipv6","src_ip":"fd00::/64","dest_ip":"2001:db8::/32","target":"SNAT","snat_ip":"2001:db8::9"}"#,
                ),
                &state,
                &board,
                "snat-v6",
            )
            .status,
            200
        );
        assert_eq!(
            handle_security_firewall_post(
                &make_post("/api/security/firewall", r#"{"action":"edit_snat","id":"missing","name":"missing","src":"wan","target":"MASQUERADE"}"#),
                &state,
                &board,
                "snat-edit-404",
            )
            .status,
            404
        );
        assert_eq!(
            handle_security_nat_post(
                &make_post("/api/security/nat", r#"{"action":"edit","id":"missing","name":"missing","proto":"tcp","src_dport":"80","dest_ip":"192.168.10.20"}"#),
                &state,
                &board,
                "nat-edit-404",
            )
            .status,
            404
        );
        assert_eq!(
            handle_security_rules_mut(
                &make_post("/api/security/rules", r#"{"action":"edit","id":"missing","name":"missing","src":"wan","dest":"*","proto":"igmp","target":"accept"}"#),
                &state,
                &board,
                false,
                "rule-edit-404",
            )
            .status,
            404
        );

        // Non-live rule roundtrip preserves dest='*' and family='ipv6'.
        assert_eq!(
            handle_security_rules_mut(
                &make_post("/api/security/rules", r#"{"action":"add","name":"keep_star","src":"lan","dest":"*","proto":"icmpv6","family":"ipv6","target":"accept"}"#),
                &state,
                &board,
                false,
                "rule-star",
            )
            .status,
            200
        );
        let staged_rules = resp_body(&handle_security_rules_get(Some(&sysroot), &state, &board));
        assert!(staged_rules.contains(r#""id":"keep_star","name":"keep_star","src":"lan","dest":"*","proto":"icmpv6","family":"ipv6""#), "{staged_rules}");

        // 4. DMZ port exclusion coverage: TCP excludes 22, 80, 443; UDP excludes 68.
        let mut tcp_seen = vec![0u8; 65536];
        let mut udp_seen = vec![0u8; 65536];
        for (sec_name, proto, spec) in DMZ_SECTIONS {
            assert!(is_dmz_section_name(sec_name));
            let (lo, hi) = spec.split_once('-').unwrap();
            let lo: usize = lo.parse().unwrap();
            let hi: usize = hi.parse().unwrap();
            let arr = if *proto == "tcp" { &mut tcp_seen } else { &mut udp_seen };
            for p in lo..=hi {
                arr[p] += 1;
            }
        }
        for p in 1..=65535usize {
            let exp_tcp = if matches!(p, 22 | 80 | 443) { 0 } else { 1 };
            let exp_udp = if p == 68 { 0 } else { 1 };
            assert_eq!(tcp_seen[p], exp_tcp, "tcp port {p}");
            assert_eq!(udp_seen[p], exp_udp, "udp port {p}");
        }

        // 5. HTTPS transition command ordering.
        let on_cmd = https_transition_shell_cmd(true);
        assert!(on_cmd.find("ferro-apid reload").unwrap() < on_cmd.find("uhttpd restart").unwrap(), "{on_cmd}");
        let off_cmd = https_transition_shell_cmd(false);
        assert!(off_cmd.find("uhttpd stop").unwrap() < off_cmd.find("ferro-apid reload").unwrap(), "{off_cmd}");

        // 6. UPnP GET emits installed/running/rc_enabled; POST validates enabled field.
        fs::write(sysroot.join("usr/sbin/miniupnpd"), b"stub").unwrap();
        fs::write(sysroot.join("etc/rc.d/S94miniupnpd"), b"stub").unwrap();
        let upnp_get = resp_body(&handle_upnp_get(Some(&sysroot), &state, &board));
        assert!(upnp_get.contains(r#""installed":true"#), "{upnp_get}");
        assert!(upnp_get.contains(r#""running":false"#), "{upnp_get}");
        assert!(upnp_get.contains(r#""rc_enabled":true"#), "{upnp_get}");
        assert_eq!(
            handle_upnp_post(&make_post("/api/services/upnp", r#"{}"#), &state, &board, "upnp-missing").status,
            400
        );
        assert_eq!(
            handle_upnp_post(&make_post("/api/services/upnp", r#"{"enabled":"maybe"}"#), &state, &board, "upnp-bad").status,
            400
        );
        assert_eq!(
            handle_upnp_post(&make_post("/api/services/upnp", r#"{"enabled":true}"#), &state, &board, "upnp-ok").status,
            200
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
