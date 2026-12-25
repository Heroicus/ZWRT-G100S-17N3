// SPDX-License-Identifier: GPL-2.0-only
//! IPTV topology application, reversible br-lan port teardown/restoration,
//! `#129` nomaster port unbinding, pure L2 passthrough defaults, zero-fork atomic
//! `ferro_common::uci::UciPackage` commits, and companion daemon orchestration
//! (`zte-iptv-omcproxy`, `zte-iptv-msd`).

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use ferro_common::uci::UciPackage;
use zte_sys::sysfs::resolve_path;

use crate::ctl::domain::{
    derive_iptv_pppoe_mac_from, extract_base_port, format_dns_csv, ipcalc_v4, merge_port_specs,
    parse_kv_value, parse_msd_port, parse_table_id, plan_lan_port_partition, resolve_clientid_hex,
    sanitize_reqopts, update_dhcp_option_6, validate_unicast_mac, validate_vlan_id,
    PortPlanOutcome,
};
use crate::ctl::sys_ops::{
    build_current_opt60_hex, cleanup_runtime_routes, cleanup_runtime_routes_with,
    delete_prefixed_sections_in_pkg, detect_dsa_reserved_vids, ensure_pkg_section_and_set,
    find_br_lan_section_in_pkg, get_full_lan_pool, get_iface_mac_upper,
    get_section_ports_raw_from_pkg, get_tracked_pulled_ports, is_daemon_running, is_executable,
    is_offline_sysroot, load_uci_pkg, log_err, log_info, omcproxy_manages_briptv,
    reconcile_iptv_sysctls, resolve_wan_dev, run_quiet, seed_runtime_table_guard_with,
    set_bridge_ports_in_pkg, uci_get, uci_get_or, RouteBackend, SysctlReconcileOpts,
    SystemRouteBackend, MSD_NFT_IN, MSD_STATE_DIR, OMC_NFT_FWD, OMC_NFT_IN, OMC_STATE_DIR,
    STATE_DIR,
};

pub(crate) fn iptv_vlan_dev_uci_kvs(
    sec: &str,
    wan_dev: &str,
    vid: u16,
    subif: &str,
) -> [String; 8] {
    [
        format!("network.{sec}=device"),
        format!("network.{sec}.type=8021q"),
        format!("network.{sec}.ifname={wan_dev}"),
        format!("network.{sec}.vid={vid}"),
        format!("network.{sec}.name={subif}"),
        // Explicitly pin 802.1Q parent MTU to 1500 so PPPoE over pon.<vid> does not stall (Ref #293).
        format!("network.{sec}.mtu=1500"),
        format!("network.{sec}.rpfilter=0"),
        format!("network.{sec}.ipv6=0"),
    ]
}

fn configure_8021q_dev(net: &mut UciPackage, sec: &str, wan_dev: &str, vid: u16, subif: &str) {
    net.ensure_named_section("device", sec);
    for kv in iptv_vlan_dev_uci_kvs(sec, wan_dev, vid, subif) {
        if let Some((lhs, val)) = kv.split_once('=') {
            let parts: Vec<&str> = lhs.split('.').collect();
            if parts.len() == 3 {
                net.set(parts[1], parts[2], val);
            }
        }
    }
}

fn configure_8021q_pcp(net: &mut UciPackage, sec: &str, prio: &str) {
    if matches!(prio, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7") {
        let mappings: Vec<String> = (0..=7).map(|idx| format!("{idx}:{prio}")).collect();
        let refs: Vec<&str> = mappings.iter().map(String::as_str).collect();
        net.set_list(sec, "egress_qos_mapping", &refs);
    }
}

fn pkg_get_or<'a>(pkg: &'a UciPackage, sec: &str, key: &str, default: &'a str) -> &'a str {
    pkg.get(sec, key).filter(|s| !s.is_empty()).unwrap_or(default)
}

fn pkg_get_words(pkg: &UciPackage, sec: &str, key: &str) -> Vec<String> {
    let list = pkg.get_list(sec, key);
    if !list.is_empty() {
        return list
            .into_iter()
            .flat_map(|s| s.split_whitespace())
            .map(String::from)
            .collect();
    }
    pkg.get(sec, key)
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

fn pkg_get_list_strings(pkg: &UciPackage, sec: &str, key: &str) -> Vec<String> {
    let list = pkg.get_list(sec, key);
    if !list.is_empty() {
        return list.into_iter().map(String::from).collect();
    }
    pkg.get(sec, key)
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.to_string()])
        .unwrap_or_default()
}

fn populate_ipoe_dhcp_options(
    iptv: &UciPackage,
    net: &mut UciPackage,
    net_sec: &str,
    wan_dev: &str,
    macaddr: &str,
) {
    let auth_type = pkg_get_or(iptv, "main", "auth_type", "none");
    let mut sendopts: Vec<String> = Vec::new();
    match auth_type {
        "ascii" => {
            if let Some(vid) = iptv.get("main", "vendorid").filter(|s| !s.is_empty()) {
                net.set(net_sec, "vendorid", vid);
            }
        }
        "hex" | "auth" => {
            if let Ok(Some(payload)) = build_current_opt60_hex() {
                if !payload.is_empty() {
                    sendopts.push(format!("0x3c:{payload}"));
                }
            }
        }
        _ => {}
    }

    if let Some(hostname) = iptv.get("main", "hostname").filter(|s| !s.is_empty()) {
        net.set(net_sec, "hostname", hostname);
    }

    let clientid = iptv.get("main", "clientid").unwrap_or("");
    let clone_cid = pkg_get_or(iptv, "main", "clientid_clone_mac", "0") == "1";
    let eff_m = if !macaddr.is_empty() {
        macaddr.to_string()
    } else {
        get_iface_mac_upper(wan_dev)
    };
    if let Some(cid_hex) = resolve_clientid_hex(clientid, clone_cid, &eff_m) {
        net.set(net_sec, "clientid", &cid_hex);
    }

    if let Some(reqopts_raw) = iptv.get("main", "reqopts").filter(|s| !s.is_empty()) {
        let clean = sanitize_reqopts(reqopts_raw);
        if !clean.is_empty() {
            net.set(net_sec, "reqopts", &clean);
        }
    }
    if pkg_get_or(iptv, "main", "strict_reqopts", "0") == "1" {
        net.set(net_sec, "defaultreqopts", "0");
    }

    for sopt in pkg_get_list_strings(iptv, "main", "sendopts") {
        if !sopt.is_empty() {
            sendopts.push(sopt);
        }
    }
    if !sendopts.is_empty() {
        let refs: Vec<&str> = sendopts.iter().map(String::as_str).collect();
        net.set_list(net_sec, "sendopts", &refs);
    }
}

fn configure_iptv_wan_proto(
    iptv: &UciPackage,
    net: &mut UciPackage,
    sec: &str,
    wan_dev: &str,
    eff_mac: &str,
    auth_type: &str,
) {
    if auth_type == "static_unauth" {
        let st_ip = pkg_get_or(iptv, "main", "static_ipaddr", "10.254.253.2");
        let st_mask = pkg_get_or(iptv, "main", "static_netmask", "255.255.255.252");
        let st_gw = iptv.get("main", "static_gateway").unwrap_or("");
        net.set(sec, "proto", "static");
        net.set(sec, "ipaddr", st_ip);
        net.set(sec, "netmask", st_mask);
        if !st_gw.is_empty() {
            net.set(sec, "gateway", st_gw);
        }
    } else if auth_type == "pppoe" {
        let p_user = iptv.get("main", "pppoe_user").unwrap_or("");
        let p_pass = iptv.get("main", "pppoe_pass").unwrap_or("");
        let p_svc = iptv.get("main", "pppoe_service").unwrap_or("");
        let p_mtu = iptv.get("main", "pppoe_mtu").unwrap_or("");
        net.set(sec, "proto", "pppoe");
        net.set(sec, "username", p_user);
        net.set(sec, "password", p_pass);
        net.set(sec, "keepalive", "5 5");
        if !p_svc.is_empty() {
            net.set(sec, "service", p_svc);
        }
        if !p_mtu.is_empty() {
            net.set(sec, "mtu", p_mtu);
        }
    } else {
        net.set(sec, "proto", "dhcp");
        net.set(sec, "classlessroute", "1");
        populate_ipoe_dhcp_options(iptv, net, sec, wan_dev, eff_mac);
    }
}

fn configure_iptv_wan_firewall(fw: &mut UciPackage, mcast_subif: &str, sync_main: bool) {
    fw.ensure_named_section("zone", "zte_iptv_wan");
    fw.set("zte_iptv_wan", "name", "zte_iptv_wan");
    fw.set("zte_iptv_wan", "input", "REJECT");
    fw.set("zte_iptv_wan", "output", "ACCEPT");
    fw.set("zte_iptv_wan", "forward", "REJECT");
    fw.set("zte_iptv_wan", "masq", "1");
    fw.set("zte_iptv_wan", "mtu_fix", "1");
    if !mcast_subif.is_empty() {
        fw.set_list("zte_iptv_wan", "network", &["zte_iptv_wan", "zte_iptv_mcast"]);
    } else {
        fw.set_list("zte_iptv_wan", "network", &["zte_iptv_wan"]);
    }

    fw.ensure_named_section("rule", "zte_iptv_igmp");
    fw.set("zte_iptv_igmp", "name", "ZTE-IPTV-Allow-IGMP");
    fw.set("zte_iptv_igmp", "src", "zte_iptv_wan");
    fw.set("zte_iptv_igmp", "proto", "igmp");
    fw.set("zte_iptv_igmp", "family", "ipv4");
    fw.set("zte_iptv_igmp", "target", "ACCEPT");

    fw.ensure_named_section("rule", "zte_iptv_mcast_in");
    fw.set("zte_iptv_mcast_in", "name", "ZTE-IPTV-Allow-Mcast-Local");
    fw.set("zte_iptv_mcast_in", "src", "zte_iptv_wan");
    fw.set("zte_iptv_mcast_in", "proto", "udp");
    fw.set("zte_iptv_mcast_in", "dest_ip", "224.0.0.0/4");
    fw.set("zte_iptv_mcast_in", "family", "ipv4");
    fw.set("zte_iptv_mcast_in", "target", "ACCEPT");

    if sync_main {
        fw.ensure_named_section("forwarding", "zte_iptv_fwd_lan");
        fw.set("zte_iptv_fwd_lan", "src", "lan");
        fw.set("zte_iptv_fwd_lan", "dest", "zte_iptv_wan");
    }
}

/// Reconcile companion daemons (`omcproxy`, `msd`) once on interactive apply/disable.
/// Skips redundant restarts/stops when a daemon is already disabled and clean.
pub fn reload_companion_daemons() {
    if is_offline_sysroot() {
        return;
    }
    if is_executable("/etc/init.d/zte-iptv-omcproxy") {
        if uci_get_or("zte_omcproxy.main.enabled", "0") == "1" {
            let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["enable"]);
            let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["restart"]);
        } else if is_daemon_running("zte-iptv-omcproxy")
            || resolve_path(OMC_NFT_IN).exists()
            || resolve_path(OMC_NFT_FWD).exists()
            || resolve_path(OMC_STATE_DIR).exists()
        {
            let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["stop"]);
            let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["disable"]);
        }
    }
    if is_executable("/etc/init.d/zte-iptv-msd") {
        if uci_get_or("zte_msd.main.enabled", "0") == "1" {
            let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["enable"]);
            let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["restart"]);
        } else if is_daemon_running("zte-iptv-msd")
            || resolve_path(MSD_NFT_IN).exists()
            || resolve_path(MSD_STATE_DIR).exists()
        {
            let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["stop"]);
            let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["disable"]);
        }
    }
}

pub fn reload_system_services(boot_mode: bool) {
    if is_offline_sysroot() {
        return;
    }
    if boot_mode {
        if !run_quiet("ubus", &["call", "network", "reload"]) {
            let _ = run_quiet("/etc/init.d/network", &["reload"]);
        }
    } else if !run_quiet("/etc/init.d/network", &["reload"]) {
        let _ = run_quiet("ubus", &["call", "network", "reload"]);
    }
    if is_executable("/etc/init.d/firewall") {
        let _ = run_quiet("/etc/init.d/firewall", &["reload"]);
    }
    if is_executable("/etc/init.d/dnsmasq") {
        let _ = run_quiet("/etc/init.d/dnsmasq", &["reload"]);
    }
    // During boot (S96), S98 (zte-iptv-omcproxy) and S99 (zte-iptv-msd) run immediately next;
    // avoid double/triple daemon startup storms on boot!
    if !boot_mode {
        reload_companion_daemons();
    }
}

pub fn refresh_dynamic_opt60_if_needed() {
    let Ok(iptv) = load_uci_pkg("zte_iptv") else {
        return;
    };
    if pkg_get_or(&iptv, "main", "auth_type", "none") != "auth" {
        return;
    }
    let tpl = iptv.get("main", "auth_template").unwrap_or("");
    if !tpl.contains("{ts}") {
        return;
    }
    let Ok(mut net) = load_uci_pkg("network") else {
        return;
    };
    if net.section_by_name("zte_iptv_wan").is_none() {
        return;
    }
    let Ok(Some(payload)) = build_current_opt60_hex() else {
        return;
    };
    if payload.is_empty() {
        return;
    }
    let mut sendopts = vec![format!("0x3c:{payload}")];
    for sopt in pkg_get_list_strings(&iptv, "main", "sendopts") {
        if !sopt.is_empty() {
            sendopts.push(sopt);
        }
    }
    let refs: Vec<&str> = sendopts.iter().map(String::as_str).collect();
    net.set_list("zte_iptv_wan", "sendopts", &refs);
    if matches!(net.save_if_dirty(), Ok(true)) && !is_offline_sysroot() {
        if !run_quiet("ubus", &["call", "network", "reload"]) {
            let _ = run_quiet("/etc/init.d/network", &["reload"]);
        }
    }
}

pub fn teardown_and_restore() -> Vec<String> {
    let mut iptv = match load_uci_pkg("zte_iptv") {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let mut net = match load_uci_pkg("network") {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let mut dhcp = match load_uci_pkg("dhcp") {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let mut fw = match load_uci_pkg("firewall") {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };

    let br_sec = find_br_lan_section_in_pkg(&net);
    let mut restored = get_tracked_pulled_ports();
    let saved_specs = pkg_get_words(&iptv, "main", "_pulled_port_specs");
    let old_tbl = net
        .get("zte_iptv_wan", "ip4table")
        .or_else(|| iptv.get("main", "ip4table"))
        .map(|s| parse_table_id(Some(s)))
        .unwrap_or(108);
    let need_restore = !restored.is_empty();
    let mut ports_restored = false;

    if let Some(ref sec) = br_sec {
        let full_pool = get_full_lan_pool(Some(sec));
        if !full_pool.is_empty() && set_bridge_ports_in_pkg(&mut net, sec, &full_pool, &saved_specs)
        {
            ports_restored = true;
        }
    }

    delete_prefixed_sections_in_pkg(&mut net, "zte_iptv");
    delete_prefixed_sections_in_pkg(&mut dhcp, "zte_iptv");
    delete_prefixed_sections_in_pkg(&mut fw, "zte_iptv");

    let net_ok = net.save_if_dirty().is_ok();
    let _ = dhcp.save_if_dirty();
    let _ = fw.save_if_dirty();

    if !need_restore || (ports_restored && net_ok) {
        iptv.delete_option("main", "_pulled_ports");
        iptv.delete_option("main", "_pulled_port_specs");
    } else {
        log_err(&format!(
            "Failed to restore pulled ports ({}) to br-lan (br_sec={}, net_ok={}); preserving tracking state",
            restored.join(" "),
            br_sec.as_deref().unwrap_or("missing"),
            if net_ok { 1 } else { 0 }
        ));
        restored.clear();
    }
    let _ = iptv.save_if_dirty();

    // #129: Unbind restored LAN ports from br-iptv before removing bridge & reloading network
    for tok in &restored {
        if resolve_path(&format!("/sys/class/net/br-iptv/brif/{tok}")).exists() {
            let _ = run_quiet("ip", &["link", "set", "dev", tok, "nomaster"]);
        }
    }
    cleanup_runtime_routes(old_tbl);
    let _ = run_quiet("ip", &["link", "del", "br-iptv"]);
    reload_system_services(false);
    log_info(&format!(
        "Disabled IPTV channel and restored ports ({}) to br-lan",
        if restored.is_empty() {
            "none".to_string()
        } else {
            restored.join(" ")
        }
    ));
    restored
}

pub struct ApplyResult {
    pub action: String,
    pub restored_ports: Vec<String>,
}

pub fn apply_config(boot_mode: bool) -> Result<ApplyResult, String> {
    let mut backend = SystemRouteBackend;
    apply_config_with(boot_mode, &mut backend)
}

pub fn apply_config_with<B: RouteBackend>(
    boot_mode: bool,
    backend: &mut B,
) -> Result<ApplyResult, String> {
    let mut iptv = load_uci_pkg("zte_iptv")?;
    let had_section = iptv.section_by_name("main").is_some();
    if !had_section {
        iptv.ensure_named_section("iptv", "main");
    }

    let enabled = pkg_get_or(&iptv, "main", "enabled", "0");
    if enabled != "1" {
        let net_check = load_uci_pkg("network")?;
        if !get_tracked_pulled_ports().is_empty()
            || net_check.section_by_name("zte_iptv_br").is_some()
            || net_check.section_by_name("zte_iptv_wan").is_some()
        {
            let _ = teardown_and_restore();
        } else {
            if !boot_mode || !had_section {
                let _ = iptv.save_if_dirty();
            }
            if !boot_mode {
                reload_companion_daemons();
            }
        }
        return Ok(ApplyResult {
            action: "applied".to_string(),
            restored_ports: Vec::new(),
        });
    }

    let mut mode = pkg_get_or(&iptv, "main", "mode", "ipoe_wan_only").to_string();
    if !matches!(mode.as_str(), "ipoe_wan_only" | "ipoe_route" | "ipoe_bridge") {
        return Err(format!("不支持的专网模式: {mode}"));
    }

    let mut net = load_uci_pkg("network")?;
    let mut dhcp = load_uci_pkg("dhcp")?;
    let mut fw = load_uci_pkg("firewall")?;

    let br_sec = find_br_lan_section_in_pkg(&net).ok_or_else(|| {
        "未找到 br-lan 网桥设备段 (network.@device[*])，拒绝修改以防断网".to_string()
    })?;

    let full_pool = get_full_lan_pool(Some(&br_sec));
    let cur_br_raw = get_section_ports_raw_from_pkg(&net, &br_sec);
    let saved_specs = pkg_get_words(&iptv, "main", "_pulled_port_specs");
    let merged_specs = merge_port_specs(&cur_br_raw, &saved_specs);

    let wan_dev = resolve_wan_dev();
    if wan_dev.is_empty() {
        return Err("无法定位上游光口/WAN 父接口 (pon / eth)".to_string());
    }

    let reserved_vids = detect_dsa_reserved_vids();
    let vlan_raw = iptv.get("main", "vlan_id").unwrap_or("");
    let vlan_id = validate_vlan_id(vlan_raw, &reserved_vids, false)?;

    let mcast_vlan_raw = iptv.get("main", "mcast_vlan").unwrap_or("");
    let mcast_vlan: Option<u16> = if mcast_vlan_raw.is_empty() {
        None
    } else {
        let mv = validate_vlan_id(mcast_vlan_raw, &reserved_vids, true)?;
        if mv == vlan_id {
            None
        } else {
            Some(mv)
        }
    };

    let old_pulled = get_tracked_pulled_ports();
    let bridge_ipoe = pkg_get_or(&iptv, "main", "bridge_router_ipoe", "0") == "1";
    let raw_sel = pkg_get_words(&iptv, "main", "lan_ports");

    let mut apply_action = "applied".to_string();
    let mut apply_restored: Vec<String> = Vec::new();

    let (sel_ports, remain_ports) =
        match plan_lan_port_partition(&mode, bridge_ipoe, &wan_dev, &full_pool, &raw_sel)? {
            PortPlanOutcome::DisableNoPorts => {
                iptv.set("main", "enabled", "0");
                let _ = iptv.save_if_dirty();
                let restored = teardown_and_restore();
                return Ok(ApplyResult {
                    action: "disabled_no_ports".to_string(),
                    restored_ports: restored,
                });
            }
            PortPlanOutcome::Proceed {
                effective_mode,
                sel_ports,
                remain_ports,
                downgraded_wan_only,
            } => {
                mode = effective_mode;
                if downgraded_wan_only {
                    iptv.set("main", "mode", "ipoe_wan_only");
                    apply_restored = old_pulled.clone();
                    apply_action = "downgraded_wan_only".to_string();
                }
                (sel_ports, remain_ports)
            }
        };

    let vlan_prio = iptv.get("main", "vlan_prio").unwrap_or("").to_string();
    let mcast_prio = iptv.get("main", "mcast_prio").unwrap_or("").to_string();
    let macaddr = iptv.get("main", "macaddr").unwrap_or("").to_string();
    if !macaddr.is_empty() && !validate_unicast_mac(&macaddr) {
        return Err(format!("克隆 MAC 地址格式无效或非单播 MAC: {macaddr}"));
    }

    // Pure L2 passthrough defaults: bridge_igmp_snooping defaults to 0!
    let bridge_snoop = if pkg_get_or(&iptv, "main", "bridge_igmp_snooping", "0") == "1" {
        "1"
    } else {
        "0"
    };
    let auth_type = pkg_get_or(&iptv, "main", "auth_type", "none").to_string();
    if !matches!(
        auth_type.as_str(),
        "none" | "ascii" | "hex" | "auth" | "static_unauth" | "pppoe"
    ) {
        return Err(format!("不支持的专网认证/拨号方式: {auth_type}"));
    }
    let pppoe_auto_mac = pkg_get_or(&iptv, "main", "pppoe_auto_mac", "1") != "0";
    let pppoe_mcast_mode = match pkg_get_or(&iptv, "main", "pppoe_mcast_mode", "pppoe") {
        "vlan" => "vlan",
        _ => "pppoe",
    };

    let mut eff_mac = String::new();
    if mode != "ipoe_bridge" || bridge_ipoe {
        if auth_type == "hex" {
            match build_current_opt60_hex() {
                Ok(Some(p)) if !p.is_empty() => {}
                _ => {
                    return Err(
                        "十六进制 Option 60 格式无效（请输入偶数位十六进制字节，如 0x3c:435443...）"
                            .to_string(),
                    )
                }
            }
        } else if auth_type == "pppoe" {
            if !resolve_path("/lib/netifd/proto/ppp.sh").is_file() {
                return Err(
                    "当前固件未安装 ppp-mod-pppoe（缺少 /lib/netifd/proto/ppp.sh），无法启用 PPPoE 拨号"
                        .to_string(),
                );
            }
            let pppoe_user = iptv.get("main", "pppoe_user").unwrap_or("");
            if pppoe_user.is_empty() {
                return Err("PPPoE 拨号模式必须填写 IPTV 专网账号".to_string());
            }
            let pppoe_mtu = iptv.get("main", "pppoe_mtu").unwrap_or("");
            if !pppoe_mtu.is_empty() {
                let mtu_val = pppoe_mtu
                    .parse::<u16>()
                    .map_err(|_| "PPPoE MTU 必须为 576-1500 之间的数字".to_string())?;
                if !(576..=1500).contains(&mtu_val) {
                    return Err("PPPoE MTU 必须在 576 到 1500 之间".to_string());
                }
            }
        }
        if !macaddr.is_empty() {
            eff_mac = macaddr.clone();
        } else if auth_type == "pppoe" && pppoe_auto_mac {
            let parent_mac = get_iface_mac_upper(&wan_dev);
            let orig = if parent_mac.is_empty() {
                None
            } else {
                Some(parent_mac.as_str())
            };
            eff_mac = derive_iptv_pppoe_mac_from(orig, vlan_id);
        }
    }

    let mut lan_ip = String::new();
    let mut lan_mask = String::new();
    let mut lan_cidr = String::new();
    if mode == "ipoe_route" {
        lan_ip = pkg_get_or(&iptv, "main", "lan_ipaddr", "192.168.88.1").to_string();
        lan_mask = pkg_get_or(&iptv, "main", "lan_netmask", "255.255.255.0").to_string();
        let Some((net_addr, pfx)) = ipcalc_v4(&lan_ip, &lan_mask) else {
            return Err(format!("br-iptv 子网 IP 或掩码无效: {lan_ip} / {lan_mask}"));
        };
        lan_cidr = format!("{net_addr}/{pfx}");

        if let Some(main_lan_ip) = net.get("lan", "ipaddr").filter(|s| !s.is_empty()) {
            let main_ip_only = main_lan_ip.split('/').next().unwrap_or(main_lan_ip);
            let main_lan_mask = pkg_get_or(&net, "lan", "netmask", "255.255.255.0");
            if let Some((mnet, mpfx)) = ipcalc_v4(main_ip_only, main_lan_mask) {
                let main_cidr = format!("{mnet}/{mpfx}");
                if main_cidr == lan_cidr {
                    return Err(format!(
                        "br-iptv 网段 ({lan_cidr}) 不能与主路由 br-lan 网段相同，请修改 IPTV 网段（如 192.168.88.1）"
                    ));
                }
            }
        }
    }

    let table_id = parse_table_id(iptv.get("main", "ip4table"));
    let prev_table_id = net
        .get("zte_iptv_wan", "ip4table")
        .map(|s| parse_table_id(Some(s)));
    let sync_main = pkg_get_or(&iptv, "main", "sync_opt121_main", "0") == "1";
    let msd_port = parse_msd_port(uci_get("zte_msd.main.port").as_deref());

    // Preserve any existing non-Option-6 STB DHCP options (e.g. Option 43/121/125) on dhcp.zte_iptv_lan.
    let existing_dhcp_opts: Vec<String> = pkg_get_list_strings(&dhcp, "zte_iptv_lan", "dhcp_option");

    // Step 1: Clean all previous zte_iptv_* sections in memory before atomic rebuild
    delete_prefixed_sections_in_pkg(&mut net, "zte_iptv");
    delete_prefixed_sections_in_pkg(&mut dhcp, "zte_iptv");
    delete_prefixed_sections_in_pkg(&mut fw, "zte_iptv");

    // Flush stale routing table if ip4table changed!
    if let Some(old_t) = prev_table_id {
        if old_t != table_id {
            cleanup_runtime_routes_with(old_t, backend);
        }
    }

    // Step 2: Reconcile br-lan ports & lossless _pulled_ports / _pulled_port_specs
    if !remain_ports.is_empty() {
        let _ = set_bridge_ports_in_pkg(&mut net, &br_sec, &remain_ports, &merged_specs);
    }
    if sel_ports.is_empty() {
        iptv.delete_option("main", "_pulled_ports");
        iptv.delete_option("main", "_pulled_port_specs");
    } else {
        let pulled_refs: Vec<&str> = sel_ports.iter().map(String::as_str).collect();
        iptv.set_list("main", "_pulled_ports", &pulled_refs);
        let spec_vals: Vec<String> = sel_ports
            .iter()
            .filter_map(|tok| {
                merged_specs
                    .iter()
                    .find(|s| extract_base_port(s) == tok)
                    .cloned()
            })
            .collect();
        if spec_vals.is_empty() {
            iptv.delete_option("main", "_pulled_port_specs");
        } else {
            let spec_refs: Vec<&str> = spec_vals.iter().map(String::as_str).collect();
            iptv.set_list("main", "_pulled_port_specs", &spec_refs);
        }
    }

    // #129 LAN port unbind/nomaster ordering BEFORE reload_system_services
    for tok in &old_pulled {
        if !sel_ports.iter().any(|s| s == tok)
            && resolve_path(&format!("/sys/class/net/br-iptv/brif/{tok}")).exists()
        {
            let _ = run_quiet("ip", &["link", "set", "dev", tok, "nomaster"]);
        }
    }
    if mode == "ipoe_wan_only" {
        let _ = run_quiet("ip", &["link", "del", "br-iptv"]);
    }

    // Step 3: Upstream 802.1q subinterface(s)
    let wan_subif = format!("{wan_dev}.{vlan_id}");
    configure_8021q_dev(&mut net, "zte_iptv_wan_dev", &wan_dev, vlan_id, &wan_subif);
    if mode != "ipoe_bridge" && !eff_mac.is_empty() {
        net.set("zte_iptv_wan_dev", "macaddr", &eff_mac);
    }
    configure_8021q_pcp(&mut net, "zte_iptv_wan_dev", &vlan_prio);

    let mcast_subif = if let Some(mv) = mcast_vlan {
        let msub = format!("{wan_dev}.{mv}");
        configure_8021q_dev(&mut net, "zte_iptv_mcast_dev", &wan_dev, mv, &msub);
        configure_8021q_pcp(&mut net, "zte_iptv_mcast_dev", &mcast_prio);
        msub
    } else {
        String::new()
    };

    let tbl_s = table_id.to_string();
    let omc_on_briptv = omcproxy_manages_briptv();

    if mode == "ipoe_bridge" {
        // Topology 3: L2 Transparent VLAN + Optional Dual-VLAN Multicast Bridge
        // Default pure L2 passthrough: igmp_snooping=0, multicast_querier=0!
        net.ensure_named_section("device", "zte_iptv_br");
        net.set("zte_iptv_br", "name", "br-iptv");
        net.set("zte_iptv_br", "type", "bridge");
        net.set("zte_iptv_br", "igmp_snooping", bridge_snoop);
        net.set("zte_iptv_br", "multicast_querier", "0");
        net.set("zte_iptv_br", "bridge_empty", "1");
        net.set("zte_iptv_br", "ipv6", "0");
        if bridge_snoop == "1" {
            net.set("zte_iptv_wan_dev", "multicast_router", "2");
            if !mcast_subif.is_empty() {
                net.set("zte_iptv_mcast_dev", "multicast_router", "2");
            }
        }
        if bridge_ipoe && !eff_mac.is_empty() {
            net.set("zte_iptv_br", "macaddr", &eff_mac);
        }
        let mut br_ports: Vec<String> = vec![wan_subif.clone()];
        if !mcast_subif.is_empty() {
            br_ports.push(mcast_subif.clone());
            net.set("zte_iptv_wan_dev", "isolate", "1");
            net.set("zte_iptv_mcast_dev", "isolate", "1");
            net.set("zte_iptv_mcast_dev", "learning", "0");
            net.set("zte_iptv_mcast_dev", "unicast_flood", "0");
        }
        for tok in &sel_ports {
            br_ports.push(tok.clone());
        }
        let br_port_refs: Vec<&str> = br_ports.iter().map(String::as_str).collect();
        net.set_list("zte_iptv_br", "ports", &br_port_refs);

        if bridge_ipoe {
            net.ensure_named_section("interface", "zte_iptv_wan");
            net.set("zte_iptv_wan", "device", "br-iptv");
            net.set("zte_iptv_wan", "ip4table", &tbl_s);
            net.set("zte_iptv_wan", "defaultroute", "0");
            net.set("zte_iptv_wan", "peerdns", "0");
            net.set("zte_iptv_wan", "ipv6", "0");
            net.set("zte_iptv_wan", "metric", "108");
            configure_iptv_wan_proto(&iptv, &mut net, "zte_iptv_wan", &wan_dev, &eff_mac, &auth_type);
            configure_iptv_wan_firewall(&mut fw, "", sync_main);
        } else {
            net.ensure_named_section("interface", "zte_iptv_lan");
            net.set("zte_iptv_lan", "proto", "none");
            net.set("zte_iptv_lan", "device", "br-iptv");
            net.set("zte_iptv_lan", "auto", "1");
            cleanup_runtime_routes_with(table_id, backend);
        }
    } else {
        // Topology 1 (ipoe_wan_only) & Topology 2 (ipoe_route)
        net.ensure_named_section("interface", "zte_iptv_wan");
        net.set("zte_iptv_wan", "device", &wan_subif);
        net.set("zte_iptv_wan", "ip4table", &tbl_s);
        net.set("zte_iptv_wan", "defaultroute", "0");
        net.set("zte_iptv_wan", "peerdns", "0");
        net.set("zte_iptv_wan", "ipv6", "0");
        net.set("zte_iptv_wan", "metric", "108");

        configure_iptv_wan_proto(&iptv, &mut net, "zte_iptv_wan", &wan_dev, &eff_mac, &auth_type);

        let mcast_iface_dev: &str = if !mcast_subif.is_empty() {
            &mcast_subif
        } else if auth_type == "pppoe" && pppoe_mcast_mode == "vlan" {
            &wan_subif
        } else {
            ""
        };
        if !mcast_iface_dev.is_empty() {
            let mcast_ip = pkg_get_or(&iptv, "main", "mcast_ipaddr", "10.254.254.2");
            let mcast_mask = pkg_get_or(&iptv, "main", "mcast_netmask", "255.255.255.252");
            net.ensure_named_section("interface", "zte_iptv_mcast");
            net.set("zte_iptv_mcast", "proto", "static");
            net.set("zte_iptv_mcast", "device", mcast_iface_dev);
            net.set("zte_iptv_mcast", "ipaddr", mcast_ip);
            net.set("zte_iptv_mcast", "netmask", mcast_mask);
            net.set("zte_iptv_mcast", "ip4table", &tbl_s);
            net.set("zte_iptv_mcast", "defaultroute", "0");
            net.set("zte_iptv_mcast", "ipv6", "0");
        }

        configure_iptv_wan_firewall(&mut fw, mcast_iface_dev, sync_main);

        if mode == "ipoe_route" {
            net.ensure_named_section("device", "zte_iptv_br");
            net.set("zte_iptv_br", "name", "br-iptv");
            net.set("zte_iptv_br", "type", "bridge");
            net.set("zte_iptv_br", "igmp_snooping", "1");
            // Do NOT fight omcproxy's real IGMP querier on br-iptv!
            net.set(
                "zte_iptv_br",
                "multicast_querier",
                if omc_on_briptv { "0" } else { "1" },
            );
            net.set("zte_iptv_br", "bridge_empty", "1");
            net.set("zte_iptv_br", "rpfilter", "0");
            net.set("zte_iptv_br", "ipv6", "0");
            if !sel_ports.is_empty() {
                let refs: Vec<&str> = sel_ports.iter().map(String::as_str).collect();
                net.set_list("zte_iptv_br", "ports", &refs);
            }

            net.ensure_named_section("interface", "zte_iptv_lan");
            net.set("zte_iptv_lan", "proto", "static");
            net.set("zte_iptv_lan", "device", "br-iptv");
            net.set("zte_iptv_lan", "ipaddr", &lan_ip);
            net.set("zte_iptv_lan", "netmask", &lan_mask);
            net.set("zte_iptv_lan", "ipv6", "0");

            net.ensure_named_section("rule", "zte_iptv_rule_local");
            net.set("zte_iptv_rule_local", "priority", "106");
            net.set("zte_iptv_rule_local", "in", "zte_iptv_lan");
            net.set("zte_iptv_rule_local", "lookup", "main");
            net.set("zte_iptv_rule_local", "suppress_prefixlength", "0");

            net.ensure_named_section("rule", "zte_iptv_rule_iif");
            net.set("zte_iptv_rule_iif", "priority", "108");
            net.set("zte_iptv_rule_iif", "in", "zte_iptv_lan");
            net.set("zte_iptv_rule_iif", "lookup", &tbl_s);

            let dhcp_en = pkg_get_or(&iptv, "main", "dhcp_enable", "1");
            let dhcp_start = pkg_get_or(&iptv, "main", "dhcp_start", "100");
            let dhcp_limit = pkg_get_or(&iptv, "main", "dhcp_limit", "100");
            let dhcp_lease = pkg_get_or(&iptv, "main", "dhcp_leasetime", "12h");
            let custom_dns = iptv.get("main", "custom_dns").unwrap_or("");

            dhcp.ensure_named_section("dhcp", "zte_iptv_lan");
            dhcp.set("zte_iptv_lan", "interface", "zte_iptv_lan");
            if dhcp_en == "1" {
                dhcp.set("zte_iptv_lan", "start", dhcp_start);
                dhcp.set("zte_iptv_lan", "limit", dhcp_limit);
                dhcp.set("zte_iptv_lan", "leasetime", dhcp_lease);
                dhcp.set("zte_iptv_lan", "force", "1");
                dhcp.set("zte_iptv_lan", "dhcpv6", "disabled");
                dhcp.set("zte_iptv_lan", "ra", "disabled");

                let want_opt6 = if !custom_dns.is_empty() {
                    let csv = format_dns_csv(custom_dns);
                    if !csv.is_empty() {
                        Some(format!("6,{csv}"))
                    } else {
                        None
                    }
                } else if pkg_get_or(&iptv, "main", "pass_iptv_dns", "1") == "1" {
                    let lease_path = resolve_path(&format!("{STATE_DIR}/lease.env"));
                    fs::read_to_string(lease_path)
                        .ok()
                        .and_then(|txt| parse_kv_value(&txt, "dns"))
                        .map(|raw| format_dns_csv(&raw))
                        .filter(|csv| !csv.is_empty())
                        .map(|csv| format!("6,{csv}"))
                } else {
                    None
                };

                let final_opts = update_dhcp_option_6(&existing_dhcp_opts, want_opt6.as_deref())
                    .unwrap_or(existing_dhcp_opts);
                if !final_opts.is_empty() {
                    let refs: Vec<&str> = final_opts.iter().map(String::as_str).collect();
                    dhcp.set_list("zte_iptv_lan", "dhcp_option", &refs);
                }
            } else {
                dhcp.set("zte_iptv_lan", "ignore", "1");
            }

            fw.ensure_named_section("zone", "zte_iptv_lan");
            fw.set("zte_iptv_lan", "name", "zte_iptv_lan");
            fw.set("zte_iptv_lan", "input", "REJECT");
            fw.set("zte_iptv_lan", "output", "ACCEPT");
            fw.set("zte_iptv_lan", "forward", "REJECT");
            fw.set_list("zte_iptv_lan", "network", &["zte_iptv_lan"]);

            fw.ensure_named_section("rule", "zte_iptv_lan_dhcp");
            fw.set("zte_iptv_lan_dhcp", "name", "ZTE-IPTV-LAN-Allow-DHCP");
            fw.set("zte_iptv_lan_dhcp", "src", "zte_iptv_lan");
            fw.set("zte_iptv_lan_dhcp", "proto", "udp");
            fw.set("zte_iptv_lan_dhcp", "dest_port", "67");
            fw.set("zte_iptv_lan_dhcp", "family", "ipv4");
            fw.set("zte_iptv_lan_dhcp", "target", "ACCEPT");

            fw.ensure_named_section("rule", "zte_iptv_lan_dns");
            fw.set("zte_iptv_lan_dns", "name", "ZTE-IPTV-LAN-Allow-DNS");
            fw.set("zte_iptv_lan_dns", "src", "zte_iptv_lan");
            fw.set("zte_iptv_lan_dns", "proto", "tcp udp");
            fw.set("zte_iptv_lan_dns", "dest_port", "53");
            fw.set("zte_iptv_lan_dns", "family", "ipv4");
            fw.set("zte_iptv_lan_dns", "target", "ACCEPT");

            fw.ensure_named_section("rule", "zte_iptv_lan_igmp");
            fw.set("zte_iptv_lan_igmp", "name", "ZTE-IPTV-LAN-Allow-IGMP");
            fw.set("zte_iptv_lan_igmp", "src", "zte_iptv_lan");
            fw.set("zte_iptv_lan_igmp", "proto", "igmp");
            fw.set("zte_iptv_lan_igmp", "family", "ipv4");
            fw.set("zte_iptv_lan_igmp", "target", "ACCEPT");

            fw.ensure_named_section("rule", "zte_iptv_lan_msd");
            fw.set("zte_iptv_lan_msd", "name", "ZTE-IPTV-LAN-Allow-MSD");
            fw.set("zte_iptv_lan_msd", "src", "zte_iptv_lan");
            fw.set("zte_iptv_lan_msd", "proto", "tcp");
            fw.set("zte_iptv_lan_msd", "dest_port", &msd_port.to_string());
            fw.set("zte_iptv_lan_msd", "family", "ipv4");
            fw.set("zte_iptv_lan_msd", "target", "ACCEPT");

            fw.ensure_named_section("forwarding", "zte_iptv_fwd");
            fw.set("zte_iptv_fwd", "src", "zte_iptv_lan");
            fw.set("zte_iptv_fwd", "dest", "zte_iptv_wan");

            fw.ensure_named_section("rule", "zte_iptv_mcast_fwd");
            fw.set("zte_iptv_mcast_fwd", "name", "ZTE-IPTV-Allow-Mcast-Fwd");
            fw.set("zte_iptv_mcast_fwd", "src", "zte_iptv_wan");
            fw.set("zte_iptv_mcast_fwd", "dest", "zte_iptv_lan");
            fw.set("zte_iptv_mcast_fwd", "proto", "udp");
            fw.set("zte_iptv_mcast_fwd", "dest_ip", "224.0.0.0/4");
            fw.set("zte_iptv_mcast_fwd", "family", "ipv4");
            fw.set("zte_iptv_mcast_fwd", "target", "ACCEPT");
        }
    }

    if auth_type == "pppoe" || auth_type == "static_unauth" {
        let _ = fs::remove_file(resolve_path(&format!("{STATE_DIR}/opt121.routes")));
        let _ = fs::remove_file(resolve_path(&format!("{STATE_DIR}/lease.env")));
    }

    // Single atomic commit per package (zero `uci` CLI forks!)
    iptv.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/zte_iptv: {e}"))?;
    net.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/network: {e}"))?;
    dhcp.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/dhcp: {e}"))?;
    fw.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/firewall: {e}"))?;

    let wan_l3_dev = if mode == "ipoe_bridge" && bridge_ipoe {
        "br-iptv"
    } else {
        wan_subif.as_str()
    };

    if mode != "ipoe_bridge" || bridge_ipoe {
        seed_runtime_table_guard_with(
            table_id,
            &mode,
            bridge_ipoe,
            &lan_cidr,
            &lan_ip,
            wan_l3_dev,
            &auth_type,
            backend,
        );
    }

    reload_system_services(boot_mode);

    // Bounded best-effort bridge wait (capped at 2s total; late brif arrivals are handled by hook-net!)
    if mode == "ipoe_bridge" && !is_offline_sysroot() {
        let deadline = Instant::now() + Duration::from_secs(2);
        let need_brif = bridge_snoop == "1" || !mcast_subif.is_empty();
        while Instant::now() < deadline {
            let br_ok = resolve_path("/sys/class/net/br-iptv/bridge").is_dir();
            let mcast_ok = mcast_subif.is_empty()
                || resolve_path(&format!("/sys/class/net/br-iptv/brif/{mcast_subif}")).is_dir();
            let wan_ok = bridge_snoop != "1"
                || resolve_path(&format!("/sys/class/net/br-iptv/brif/{wan_subif}")).is_dir();
            if br_ok && (!need_brif || (mcast_ok && wan_ok)) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    if mode != "ipoe_bridge" || bridge_ipoe {
        seed_runtime_table_guard_with(
            table_id,
            &mode,
            bridge_ipoe,
            &lan_cidr,
            &lan_ip,
            wan_l3_dev,
            &auth_type,
            backend,
        );
    }

    reconcile_iptv_sysctls(&SysctlReconcileOpts {
        extra_rp_devs: &[wan_subif.as_str(), mcast_subif.as_str(), "br-iptv"],
        igmp_devs: &[],
        omc_down_bridges: &[],
        omc_snooping_guard: false,
        apply_bridge_flags: true,
    });

    log_info(&format!(
        "Applied IPTV mode={mode} wan={wan_subif} ports=({}) br-lan=({})",
        sel_ports.join(" "),
        remain_ports.join(" ")
    ));
    Ok(ApplyResult {
        action: apply_action,
        restored_ports: apply_restored,
    })
}

pub fn apply_omc_service() -> Result<(), String> {
    ensure_pkg_section_and_set("zte_omcproxy", "main", "omcproxy", None, None);

    if uci_get_or("zte_omcproxy.main.enabled", "0") == "1" {
        if !is_executable("/etc/init.d/zte-iptv-omcproxy") {
            return Err("未找到 /etc/init.d/zte-iptv-omcproxy 服务脚本".to_string());
        }
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["enable"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["restart"]);
    } else if is_executable("/etc/init.d/zte-iptv-omcproxy") {
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["disable"]);
    }
    Ok(())
}

pub fn stop_omc_service() {
    ensure_pkg_section_and_set("zte_omcproxy", "main", "omcproxy", Some("enabled"), Some("0"));
    if is_executable("/etc/init.d/zte-iptv-omcproxy") {
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["disable"]);
    }
}

pub fn apply_msd_service() -> Result<(), String> {
    ensure_pkg_section_and_set("zte_msd", "main", "msd", None, None);

    let msd_port = parse_msd_port(uci_get("zte_msd.main.port").as_deref()).to_string();
    if let Ok(mut fw) = load_uci_pkg("firewall") {
        if fw.section_by_name("zte_iptv_lan_msd").is_some()
            && fw.get("zte_iptv_lan_msd", "dest_port") != Some(msd_port.as_str())
        {
            fw.set("zte_iptv_lan_msd", "dest_port", &msd_port);
            if matches!(fw.save_if_dirty(), Ok(true))
                && !is_offline_sysroot()
                && is_executable("/etc/init.d/firewall")
            {
                let _ = run_quiet("/etc/init.d/firewall", &["reload"]);
            }
        }
    }

    if uci_get_or("zte_msd.main.enabled", "0") == "1" {
        if !is_executable("/etc/init.d/zte-iptv-msd") {
            return Err("未找到 /etc/init.d/zte-iptv-msd 服务脚本".to_string());
        }
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["enable"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["restart"]);
    } else if is_executable("/etc/init.d/zte-iptv-msd") {
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["disable"]);
    }
    Ok(())
}

pub fn stop_msd_service() {
    ensure_pkg_section_and_set("zte_msd", "main", "msd", Some("enabled"), Some("0"));
    if is_executable("/etc/init.d/zte-iptv-msd") {
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["disable"]);
    }
}

pub fn renew_ipoe_wan() {
    if uci_get_or("zte_iptv.main.enabled", "0") == "1" {
        if let Ok(net) = load_uci_pkg("network") {
            if net.section_by_name("zte_iptv_wan").is_some() {
                if net.get("zte_iptv_wan", "proto") == Some("pppoe") {
                    if !run_quiet("ubus", &["call", "network.interface.zte_iptv_wan", "down"]) {
                        let _ = run_quiet("ifdown", &["zte_iptv_wan"]);
                    }
                    if !is_offline_sysroot() {
                        thread::sleep(Duration::from_secs(1));
                    }
                    if !run_quiet("ubus", &["call", "network.interface.zte_iptv_wan", "up"]) {
                        let _ = run_quiet("ifup", &["zte_iptv_wan"]);
                    }
                } else {
                    refresh_dynamic_opt60_if_needed();
                    if !run_quiet("ubus", &["call", "network.interface.zte_iptv_wan", "renew"]) {
                        let _ = run_quiet("ifup", &["zte_iptv_wan"]);
                    }
                }
            }
        }
    }
}
