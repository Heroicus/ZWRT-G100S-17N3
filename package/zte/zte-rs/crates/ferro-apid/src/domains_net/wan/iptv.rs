// SPDX-License-Identifier: GPL-2.0-only
//! IPTV LAA MAC derivation, LAN port discovery, and GET/SET handlers.

use std::fs;
use std::path::Path;

use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::devices::{device_section_ports, lock_net_write, read_brif_ports};
use super::super::shared::{
    build_read_receipt, build_write_receipt, extract_json_string_array, extract_json_u64_flex,
    is_live_openwrt_host, is_valid_netdev_name, is_valid_uci_value, load_tsv_map, parse_uci_file,
    read_sys_str, run_uci, run_uci_quiet, run_uci_set_kv, save_tsv_map, write_board_header,
    UciSection,
};

fn derive_iptv_laa_mac(sysroot: Option<&Path>, board: &BoardCapabilities, vlan_id: u64) -> String {
    let base_mac = read_sys_str(&resolve_in_sysroot(sysroot, "/sys/class/net/pon/address"))
        .or_else(|| read_sys_str(&resolve_in_sysroot(sysroot, "/sys/class/net/br-lan/address")))
        .and_then(|s| parse_mac_str(&s));
    let mut b = base_mac.unwrap_or_else(|| {
        let mut h: u64 = 0xcbf29ce484222325;
        for byte in board.board_id.as_bytes() {
            h ^= *byte as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        [
            0x02,
            ((h >> 8) & 0xff) as u8,
            ((h >> 16) & 0xff) as u8,
            ((h >> 24) & 0xff) as u8,
            ((h >> 32) & 0xff) as u8,
            ((h >> 40) & 0xff) as u8,
        ]
    });
    // Set locally administered unicast bits (bit 1 = 1, bit 0 = 0) and perturb tail so IPTV
    // never collides with WAN PPPoE MAC on the same PON port / BRAS.
    b[0] = (b[0] | 0x02) & 0xfe;
    b[4] ^= ((vlan_id >> 8) as u8).wrapping_add(0x19);
    b[5] ^= ((vlan_id & 0xff) as u8).wrapping_add(0x4d);
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn discover_iptv_lan_ports(sysroot: Option<&Path>, net_uci: &[UciSection]) -> Vec<String> {
    let mut ports = Vec::new();
    let is_wired_lan = |p: &str| {
        !p.is_empty()
            && !p.starts_with("phy")
            && !p.starts_with("wl")
            && !p.starts_with("ra")
            && !p.starts_with("zte-mld")
            && !p.starts_with("fttr")
    };
    if let Some(br) = net_uci
        .iter()
        .find(|s| s.stype == "device" && s.opt("name") == Some("br-lan"))
    {
        for p in device_section_ports(br) {
            if is_wired_lan(&p) && !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if ports.is_empty() {
        for p in read_brif_ports(sysroot, "br-lan") {
            if is_wired_lan(&p) && !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if ports.is_empty() {
        for p in ["lan1", "lan2", "lan3", "lan4"] {
            ports.push(p.to_string());
        }
    }
    ports
}

pub fn handle_wan_iptv_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_iptv"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/iptv"));
    }
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let net_iptv = net_uci
        .iter()
        .find(|s| s.stype == "interface" && (s.name == "iptv_wan" || s.name == "iptv"));
    // Real UCI package names are `zte_msd` and `zte_omcproxy` (fallback to legacy hyphenated names if present)
    let mut msd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_msd"));
    if msd_uci.is_empty() {
        msd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-msd"));
    }
    let mut omc_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_omcproxy"));
    if omc_uci.is_empty() {
        omc_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-omcproxy"));
    }
    let persisted = load_tsv_map(&tx_state_dir.join("iptv_preset.tsv"));
    let sec = uci.iter().find(|s| s.name == "main").or_else(|| uci.first());

    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    let auth_type_uci = sec
        .and_then(|s| s.opt("auth_type"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let preset = persisted
        .get("preset")
        .cloned()
        .or_else(|| {
            if auth_type_uci == "pppoe" {
                Some("pppoe_auth".to_string())
            } else {
                sec.and_then(|s| s.opt("mode").or_else(|| s.opt("preset")).map(|v| v.to_string()))
            }
        })
        .unwrap_or_else(|| "ipoe_bridge".to_string());
    let vlan_id = persisted
        .get("vlan_id")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| sec.and_then(|s| s.opt("vlan_id").and_then(|v| v.parse().ok())))
        .unwrap_or(45);
    let mcast_vlan = persisted
        .get("mcast_vlan")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| sec.and_then(|s| s.opt("mcast_vlan").and_then(|v| v.parse().ok())))
        .unwrap_or(51);
    let igmp_snooping = persisted
        .get("igmp_snooping")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            sec.map(|s| {
                if s.opt("bridge_igmp_snooping").is_some() {
                    s.opt_bool("bridge_igmp_snooping", false)
                } else {
                    s.opt_bool("igmp_snooping", false)
                }
            })
            .unwrap_or(false)
        });
    let msd_enabled = persisted
        .get("msd_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            msd_uci
                .iter()
                .find(|s| s.name == "main")
                .or_else(|| msd_uci.first())
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("msd_enabled", false)))
                .unwrap_or(false)
        });
    let omcproxy_enabled = persisted
        .get("omcproxy_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            omc_uci
                .iter()
                .find(|s| s.name == "main")
                .or_else(|| omc_uci.first())
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("omcproxy_enabled", false)))
                .unwrap_or(false)
        });
    let lan_ports: Vec<String> = match persisted.get("lan_ports") {
        Some(v) if v == "__CLEARED__" => Vec::new(),
        Some(v) => v
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => {
            let mut list = Vec::new();
            if let Some(s) = sec {
                if let Some(ls) = s.lists.get("lan_ports") {
                    for p in ls {
                        for tok in p.split_ascii_whitespace() {
                            if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                                list.push(tok.to_string());
                            }
                        }
                    }
                }
                if let Some(opt_p) = s.opt("lan_ports") {
                    for tok in opt_p.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                            list.push(tok.to_string());
                        }
                    }
                }
            }
            list
        }
    };
    let available_lan_ports = discover_iptv_lan_ports(sysroot, &net_uci);
    let pppoe_enabled = persisted
        .get("pppoe_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            if auth_type_uci == "pppoe" {
                true
            } else if auth_type_uci == "ipoe" {
                false
            } else {
                sec.and_then(|s| s.opt("pppoe_enabled").map(|v| v == "1" || v == "true"))
                    .unwrap_or_else(|| {
                        preset == "pppoe_auth"
                            || net_iptv.is_some_and(|n| {
                                n.opt("proto") == Some("pppoe") && !n.opt_bool("disabled", false)
                            })
                    })
            }
        });
    let pppoe_username = match persisted.get("pppoe_username") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("pppoe_user").or_else(|| s.opt("pppoe_username")))
            .or_else(|| net_iptv.and_then(|n| n.opt("username")))
            .unwrap_or("")
            .to_string(),
    };
    let has_pppoe_password = match persisted.get("has_pppoe_password").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .and_then(|s| s.opt("pppoe_pass").or_else(|| s.opt("pppoe_password")))
            .or_else(|| net_iptv.and_then(|n| n.opt("password")))
            .is_some_and(|v| !v.is_empty()),
    };
    let suggested_laa_mac = derive_iptv_laa_mac(sysroot, board, vlan_id);
    let laa_mac = match persisted.get("laa_mac") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("macaddr").or_else(|| s.opt("laa_mac")))
            .or_else(|| net_iptv.and_then(|n| n.opt("macaddr")))
            .unwrap_or("")
            .to_string(),
    };

    let br_mcast_snooping = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/class/net/br-lan/bridge/multicast_snooping",
    ))
    .map(|v| v == "1")
    .unwrap_or(false);
    let l2_mcast_offload = enabled && (igmp_snooping || br_mcast_snooping);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !persisted.is_empty() || !msd_uci.is_empty() || !omc_uci.is_empty(),
        if l2_mcast_offload {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "IPTV / L2 multicast hardware offload preset (zte_iptv + zte_msd + zte_omcproxy)",
    );

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("preset", &preset);
    w.kv_str("mode", &preset);
    w.kv_str("auth_type", if pppoe_enabled { "pppoe" } else { "ipoe" });
    w.key_arr("available_presets");
    w.val_str("ipoe_bridge");
    w.val_str("ipoe_route");
    w.val_str("ipoe_wan_only");
    w.val_str("pppoe_auth");
    w.end_arr();
    w.key_arr("lan_ports");
    for p in &lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.key_arr("available_lan_ports");
    for p in &available_lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_u64("vlan_id", vlan_id);
    w.kv_u64("mcast_vlan", mcast_vlan);
    w.kv_bool("igmp_snooping", igmp_snooping);
    w.kv_bool("l2_mcast_offload", l2_mcast_offload);
    w.kv_bool("msd_enabled", msd_enabled);
    w.kv_bool("omcproxy_enabled", omcproxy_enabled);
    w.kv_bool("pppoe_enabled", pppoe_enabled);
    w.kv_str("pppoe_username", &pppoe_username);
    w.kv_bool("has_pppoe_password", has_pppoe_password);
    w.kv_str("laa_mac", &laa_mac);
    w.kv_str("suggested_laa_mac", &suggested_laa_mac);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_iptv_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let path = tx_state_dir.join("iptv_preset.tsv");
    let mut map = load_tsv_map(&path);

    let preset_opt = extract_json_string(body, "preset")
        .or_else(|| extract_json_string(body, "mode"))
        .map(|p| if p == "pppoe" { "pppoe_auth".to_string() } else { p });
    let enabled_opt = extract_json_bool(body, "enabled");
    let vlan_opt = extract_json_u64_flex(body, "vlan_id");
    let mcast_opt = extract_json_u64_flex(body, "mcast_vlan");
    let igmp_opt = extract_json_bool(body, "igmp_snooping")
        .or_else(|| extract_json_bool(body, "bridge_igmp_snooping"));
    let msd_opt = extract_json_bool(body, "msd_enabled");
    let omc_opt = extract_json_bool(body, "omcproxy_enabled");
    let lan_ports_opt: Option<Vec<String>> = extract_json_string_array(body, "lan_ports")
        .or_else(|| {
            extract_json_string(body, "lan_port").map(|s| {
                s.split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
        });
    let pppoe_en_opt = extract_json_bool(body, "pppoe_enabled").or_else(|| {
        preset_opt
            .as_deref()
            .map(|p| p == "pppoe_auth")
    });
    let pppoe_user_opt = extract_json_string(body, "pppoe_username")
        .or_else(|| extract_json_string(body, "pppoe_user"));
    let pppoe_pass_opt = extract_json_string(body, "pppoe_password")
        .or_else(|| extract_json_string(body, "pppoe_pass"));
    let clear_pppoe_pass = extract_json_bool(body, "clear_pppoe_password").unwrap_or(false);
    let laa_mac_opt = extract_json_string(body, "laa_mac")
        .or_else(|| extract_json_string(body, "macaddr"));
    let auto_laa_mac = extract_json_bool(body, "auto_laa_mac").unwrap_or(false);

    if let Some(ref ports) = lan_ports_opt {
        for p in ports {
            if !is_valid_netdev_name(p) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("invalid IPTV lan_ports entry: {p}"),
                    request_id,
                );
            }
        }
    }
    if let Some(ref preset) = preset_opt {
        if !matches!(
            preset.as_str(),
            "ipoe_bridge" | "ipoe_route" | "ipoe_wan_only" | "pppoe_auth"
        ) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "preset must be ipoe_bridge|ipoe_route|ipoe_wan_only|pppoe_auth",
                request_id,
            );
        }
        map.insert("preset".to_string(), preset.clone());
    }
    let effective_enabled = enabled_opt
        .unwrap_or_else(|| map.get("enabled").is_some_and(|v| v == "true" || v == "1"));
    let effective_preset = preset_opt
        .as_deref()
        .or_else(|| map.get("preset").map(String::as_str))
        .unwrap_or("ipoe_bridge");
    if effective_enabled
        && effective_preset == "ipoe_bridge"
        && lan_ports_opt.as_ref().is_some_and(|p| p.is_empty())
    {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "IPoE 桥接模式至少需要选择一个 IPTV 专口 (lan_ports)，否则 zte-iptv-ctl 将自动禁用",
            request_id,
        );
    }
    if let Some(en) = enabled_opt {
        map.insert("enabled".to_string(), if en { "true" } else { "false" }.to_string());
    }
    if let Some(v) = vlan_opt {
        if v > 4094 {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "vlan_id out of 0..4094", request_id);
        }
        map.insert("vlan_id".to_string(), v.to_string());
    }
    if let Some(v) = mcast_opt {
        if v > 4094 {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "mcast_vlan out of 0..4094", request_id);
        }
        map.insert("mcast_vlan".to_string(), v.to_string());
    }
    if let Some(v) = igmp_opt {
        map.insert("igmp_snooping".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(v) = msd_opt {
        map.insert("msd_enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(v) = omc_opt {
        map.insert("omcproxy_enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(ref ports) = lan_ports_opt {
        map.insert(
            "lan_ports".to_string(),
            if ports.is_empty() {
                "__CLEARED__".to_string()
            } else {
                ports.join(" ")
            },
        );
    }
    if let Some(ref u) = pppoe_user_opt {
        if !is_valid_uci_value(u) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in pppoe_username",
                request_id,
            );
        }
    }
    if let Some(ref pw) = pppoe_pass_opt {
        if !is_valid_uci_value(pw) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in pppoe_password",
                request_id,
            );
        }
    }
    let effective_vlan = vlan_opt
        .or_else(|| map.get("vlan_id").and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(45);
    let effective_pppoe = pppoe_en_opt
        .unwrap_or_else(|| map.get("pppoe_enabled").is_some_and(|v| v == "true" || v == "1"));

    let resolved_laa_mac: Option<String> = if auto_laa_mac {
        Some(derive_iptv_laa_mac(None, board, effective_vlan))
    } else if let Some(ref mac) = laa_mac_opt {
        let trimmed = mac.trim();
        if trimmed.is_empty() {
            if effective_pppoe {
                Some(derive_iptv_laa_mac(None, board, effective_vlan))
            } else {
                Some(String::new())
            }
        } else if let Some(bytes) = parse_mac_str(trimmed) {
            Some(format_mac_str(&bytes))
        } else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid laa_mac address",
                request_id,
            );
        }
    } else if effective_pppoe
        && map
            .get("laa_mac")
            .map(|v| v.is_empty() || v == "__CLEARED__")
            .unwrap_or(true)
    {
        Some(derive_iptv_laa_mac(None, board, effective_vlan))
    } else {
        None
    };

    if let Some(v) = pppoe_en_opt {
        map.insert("pppoe_enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(ref u) = pppoe_user_opt {
        let t = u.trim();
        map.insert(
            "pppoe_username".to_string(),
            if t.is_empty() { "__CLEARED__".to_string() } else { t.to_string() },
        );
    }
    // Secret hygiene: NEVER persist plaintext pppoe_password to TSV!
    if clear_pppoe_pass {
        map.insert("has_pppoe_password".to_string(), "0".to_string());
    } else if let Some(ref pw) = pppoe_pass_opt {
        if !pw.is_empty() {
            map.insert("has_pppoe_password".to_string(), "1".to_string());
        }
    }
    if let Some(ref m) = resolved_laa_mac {
        map.insert(
            "laa_mac".to_string(),
            if m.is_empty() { "__CLEARED__".to_string() } else { m.clone() },
        );
    }

    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let mut applied_live = false;
    if is_live_openwrt_host(tx_state_dir) {
        // Hold the shared network write lock across the entire IPTV UCI write + legacy network.iptv
        // disable + msd/omcproxy commit + synchronous `zte-iptv-ctl apply`.
        let _net_guard = match lock_net_write(None, request_id) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let pkg = if Path::new("/etc/config/zte_iptv").exists() || !Path::new("/etc/config/iptv").exists() {
            "zte_iptv"
        } else {
            "iptv"
        };
        let iptv_uci_res = (|| -> Result<(), String> {
            run_uci_set_kv(&format!("{pkg}.main"), "iptv")?;
            if let Some(en) = enabled_opt {
                run_uci_set_kv(&format!("{pkg}.main.enabled"), if en { "1" } else { "0" })?;
            }
            if let Some(ref preset) = preset_opt {
                // zte-iptv-ctl ONLY accepts mode in {ipoe_wan_only, ipoe_route, ipoe_bridge};
                // authenticated IPTV PPPoE uses auth_type='pppoe' on zte_iptv.main instead of conflicting network.iptv!
                let uci_mode = if preset == "pppoe_auth" {
                    "ipoe_wan_only"
                } else {
                    preset.as_str()
                };
                run_uci_set_kv(&format!("{pkg}.main.mode"), uci_mode)?;
            }
            if let Some(v) = vlan_opt {
                run_uci_set_kv(&format!("{pkg}.main.vlan_id"), &v.to_string())?;
            }
            if let Some(v) = mcast_opt {
                if v == 0 {
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.mcast_vlan")]);
                } else {
                    run_uci_set_kv(&format!("{pkg}.main.mcast_vlan"), &v.to_string())?;
                }
            }
            if let Some(v) = igmp_opt {
                run_uci_set_kv(
                    &format!("{pkg}.main.bridge_igmp_snooping"),
                    if v { "1" } else { "0" },
                )?;
            }
            if let Some(ref ports) = lan_ports_opt {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.lan_ports")]);
                for p in ports {
                    run_uci(&["add_list", &format!("{pkg}.main.lan_ports={p}")])?;
                }
            }
            // Route authenticated IPTV PPPoE through real `zte_iptv` options (`auth_type`, `pppoe_user`,
            // `pppoe_pass`, `macaddr`, `pppoe_auto_mac`) managed by `zte-iptv-ctl` — NEVER write conflicting `network.iptv`!
            if pppoe_en_opt.is_some() || preset_opt.is_some() {
                run_uci_set_kv(
                    &format!("{pkg}.main.auth_type"),
                    if effective_pppoe { "pppoe" } else { "ipoe" },
                )?;
            }
            if let Some(ref u) = pppoe_user_opt {
                let t = u.trim();
                if t.is_empty() {
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_user")]);
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_username")]);
                } else {
                    run_uci_set_kv(&format!("{pkg}.main.pppoe_user"), t)?;
                }
            }
            if clear_pppoe_pass {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_pass")]);
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_password")]);
            } else if let Some(ref pw) = pppoe_pass_opt {
                if !pw.is_empty() {
                    run_uci_set_kv(&format!("{pkg}.main.pppoe_pass"), pw)?;
                }
            }
            if let Some(ref m) = resolved_laa_mac {
                if m.is_empty() {
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.macaddr")]);
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.laa_mac")]);
                    run_uci_set_kv(&format!("{pkg}.main.pppoe_auto_mac"), "0")?;
                } else {
                    run_uci_set_kv(&format!("{pkg}.main.macaddr"), m)?;
                    run_uci_set_kv(
                        &format!("{pkg}.main.pppoe_auto_mac"),
                        if auto_laa_mac { "1" } else { "0" },
                    )?;
                }
            }
            run_uci(&["commit", pkg])?;
            Ok(())
        })();
        if let Err(e) = iptv_uci_res {
            let _ = run_uci(&["revert", pkg]);
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }

        // Disable legacy conflicting `network.iptv` section under the same network write lock
        // so `zte-iptv-ctl` owns IPTV cleanly without racing device/WAN edits.
        let net_path = crate::wan_mode::network_uci_path(None);
        let (orig_raw, mut net_doc) = match crate::wan_mode::read_network_uci_strict(&net_path) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
        };
        if let Some(iptv_sec) = net_doc
            .sections
            .iter_mut()
            .find(|s| s.stype == "interface" && s.name.as_deref() == Some("iptv"))
        {
            iptv_sec.set_option("auto", "0");
            iptv_sec.set_option("disabled", "1");
            let new_raw = net_doc.render();
            if let Err(msg) = crate::wan_mode::validate_rendered_network_uci(&new_raw) {
                return HttpResponse::error_json(500, "UCI_VALIDATION_ERROR", &msg, request_id);
            }
            if let Err(e) = crate::wan_mode::write_atomic_0644(&net_path, &new_raw) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
            }
            if let Err(e) = crate::wan_mode::run_uci_commit_network() {
                let _ = crate::wan_mode::write_atomic_0644(&net_path, &orig_raw);
                return HttpResponse::error_json(
                    500,
                    "UCI_APPLY_ERROR",
                    &format!("failed disabling legacy network.iptv: {e}"),
                    request_id,
                );
            }
            crate::live_hw::invalidate_live_caches_for_pkg("network");
        }

        // Real UCI configs: `zte_msd` and `zte_omcproxy` (init scripts: `zte-iptv-msd`, `zte-iptv-omcproxy`)
        if let Some(msd) = msd_opt {
            let msd_pkg = if Path::new("/etc/config/zte_msd").exists()
                || !Path::new("/etc/config/zte-iptv-msd").exists()
            {
                "zte_msd"
            } else {
                "zte-iptv-msd"
            };
            let msd_res = (|| -> Result<(), String> {
                run_uci_set_kv(&format!("{msd_pkg}.main"), "msd")?;
                run_uci_set_kv(&format!("{msd_pkg}.main.enabled"), if msd { "1" } else { "0" })?;
                run_uci(&["commit", msd_pkg])?;
                Ok(())
            })();
            if let Err(e) = msd_res {
                let _ = run_uci(&["revert", msd_pkg]);
                return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
            }
            if Path::new("/etc/init.d/zte-iptv-msd").exists() {
                match crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/zte-iptv-msd",
                    &["reload"],
                    10_000,
                ) {
                    Ok((0, _, _)) => {}
                    Ok((code, _, stderr)) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!("zte-iptv-msd reload failed (exit {code}): {}", stderr.trim()),
                            request_id,
                        );
                    }
                    Err(e) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!("zte-iptv-msd reload failed: {e}"),
                            request_id,
                        );
                    }
                }
            }
        }
        if let Some(omc) = omc_opt {
            let omc_pkg = if Path::new("/etc/config/zte_omcproxy").exists()
                || !Path::new("/etc/config/zte-iptv-omcproxy").exists()
            {
                "zte_omcproxy"
            } else {
                "zte-iptv-omcproxy"
            };
            let omc_res = (|| -> Result<(), String> {
                run_uci_set_kv(&format!("{omc_pkg}.main"), "proxy")?;
                run_uci_set_kv(&format!("{omc_pkg}.main.enabled"), if omc { "1" } else { "0" })?;
                run_uci(&["commit", omc_pkg])?;
                Ok(())
            })();
            if let Err(e) = omc_res {
                let _ = run_uci(&["revert", omc_pkg]);
                return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
            }
            if Path::new("/etc/init.d/zte-iptv-omcproxy").exists() {
                match crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/zte-iptv-omcproxy",
                    &["reload"],
                    10_000,
                ) {
                    Ok((0, _, _)) => {}
                    Ok((code, _, stderr)) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!(
                                "zte-iptv-omcproxy reload failed (exit {code}): {}",
                                stderr.trim()
                            ),
                            request_id,
                        );
                    }
                    Err(e) => {
                        return HttpResponse::error_json(
                            500,
                            "UCI_APPLY_ERROR",
                            &format!("zte-iptv-omcproxy reload failed: {e}"),
                            request_id,
                        );
                    }
                }
            }
        }

        let (apply_bin, apply_arg) = if Path::new("/usr/sbin/zte-iptv-ctl").exists() {
            ("/usr/sbin/zte-iptv-ctl", "apply")
        } else {
            ("/etc/init.d/zte-iptv", "reload")
        };
        match crate::live_hw::run_cmd_capture_timeout(apply_bin, &[apply_arg], 15_000) {
            Ok((0, _, _)) => {}
            Ok((code, _, stderr)) => {
                let err = stderr.trim();
                return HttpResponse::error_json(
                    500,
                    "UCI_APPLY_ERROR",
                    &if err.is_empty() {
                        format!("{apply_bin} {apply_arg} exited {code}")
                    } else {
                        format!("{apply_bin} {apply_arg} failed (exit {code}): {err}")
                    },
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "UCI_APPLY_ERROR",
                    &format!("{apply_bin} {apply_arg} failed: {e}"),
                    request_id,
                );
            }
        }
        let _ = fs::remove_file(&path);
        applied_live = true;
    }

    let out_laa = map
        .get("laa_mac")
        .filter(|v| v.as_str() != "__CLEARED__")
        .map(String::as_str)
        .unwrap_or("");
    let out_has_pw = map
        .get("has_pppoe_password")
        .is_some_and(|v| v == "1" || v == "true");
    let out_lan_ports: Vec<&str> = map
        .get("lan_ports")
        .filter(|v| v.as_str() != "__CLEARED__")
        .map(|v| {
            v.split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let receipt = build_write_receipt(
        board,
        if enabled_opt == Some(true) || map.get("enabled").map(|v| v == "true").unwrap_or(false) {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if applied_live {
            "IPTV multicast preset committed to UCI zte_iptv/zte_msd/zte_omcproxy and applied"
        } else {
            "IPTV multicast preset persisted"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    w.kv_str("preset", map.get("preset").map(|s| s.as_str()).unwrap_or("ipoe_bridge"));
    w.key_arr("lan_ports");
    for p in &out_lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_bool("pppoe_enabled", effective_pppoe);
    w.kv_bool("has_pppoe_password", out_has_pw);
    w.kv_str("laa_mac", out_laa);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
