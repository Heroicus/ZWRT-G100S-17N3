// SPDX-License-Identifier: GPL-2.0-only
//! Read-only WAN interfaces, IPv6, and tunnel aggregation handlers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::HttpResponse;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::devices::{
    detect_kernel_device_type, device_section_ports, is_system_managed_iface, read_brif_ports,
    resolve_mgmt_bridge_info, write_device_json,
};
use super::super::shared::{
    build_read_receipt, canonical_uci_ref, parse_uci_file, parse_uci_str, read_sys_str,
    write_board_header, UciSection,
};
use super::ubus::{fetch_live_ubus_interfaces, parse_firewall_zone_map};

pub fn handle_wan_interfaces_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let ubus_map = fetch_live_ubus_interfaces(sysroot);
    render_wan_interfaces_get(sysroot, board, &ubus_map)
}

#[allow(clippy::too_many_arguments)]
fn write_iface_entry(
    w: &mut JsonWriter,
    sysroot: Option<&Path>,
    net_doc: &crate::wan_mode::UciDocument,
    device_ports_map: &BTreeMap<String, Vec<String>>,
    live_addrs: &BTreeMap<String, crate::live_hw::LiveIfaceAddr>,
    iface_to_zone: &BTreeMap<String, String>,
    name: &str,
    sec: Option<&UciSection>,
    ubus_st: Option<&super::ubus::UbusIfaceStatus>,
) {
    let proto = sec
        .and_then(|s| s.opt("proto"))
        .or_else(|| ubus_st.filter(|u| !u.proto.is_empty()).map(|u| u.proto.as_str()))
        .unwrap_or("none");
    let cfg_dev = sec
        .and_then(|s| s.opt("device").or_else(|| s.opt("ifname")))
        .or_else(|| ubus_st.filter(|u| !u.device.is_empty()).map(|u| u.device.as_str()))
        .or_else(|| ubus_st.filter(|u| !u.l3_device.is_empty()).map(|u| u.l3_device.as_str()))
        .unwrap_or(name);
    let live_dev = if let Some(u) = ubus_st.filter(|u| !u.l3_device.is_empty()) {
        u.l3_device.clone()
    } else if proto == "pppoe" {
        let ppp_name = format!("pppoe-{name}");
        if resolve_in_sysroot(sysroot, &format!("/sys/class/net/{ppp_name}")).exists() {
            ppp_name
        } else {
            cfg_dev.to_string()
        }
    } else if cfg_dev == "@wan" {
        if resolve_in_sysroot(sysroot, "/sys/class/net/pppoe-wan").exists() {
            "pppoe-wan".to_string()
        } else {
            cfg_dev.to_string()
        }
    } else if let Some(u) = ubus_st.filter(|u| !u.device.is_empty()) {
        u.device.clone()
    } else {
        cfg_dev.to_string()
    };

    let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{live_dev}"));
    let mut operstate =
        read_sys_str(&net_dir.join("operstate")).unwrap_or_else(|| "unknown".into());
    let carrier = read_sys_str(&net_dir.join("carrier")).map(|v| v == "1");
    let mtu = sec
        .and_then(|s| s.opt("mtu").and_then(|v| v.parse::<u64>().ok()))
        .or_else(|| read_sys_str(&net_dir.join("mtu")).and_then(|v| v.parse::<u64>().ok()));
    let mac = read_sys_str(&net_dir.join("address"))
        .or_else(|| {
            read_sys_str(&resolve_in_sysroot(
                sysroot,
                &format!("/sys/class/net/{cfg_dev}/address"),
            ))
        })
        .unwrap_or_default();
    let cfg_macaddr = sec.and_then(|s| s.opt("macaddr")).unwrap_or("");
    let rx_bytes =
        read_sys_str(&net_dir.join("statistics/rx_bytes")).and_then(|v| v.parse::<u64>().ok());
    let tx_bytes =
        read_sys_str(&net_dir.join("statistics/tx_bytes")).and_then(|v| v.parse::<u64>().ok());
    let rx_packets = read_sys_str(&net_dir.join("statistics/rx_packets"))
        .and_then(|v| v.parse::<u64>().ok());
    let tx_packets = read_sys_str(&net_dir.join("statistics/tx_packets"))
        .and_then(|v| v.parse::<u64>().ok());

    let live_addr = live_addrs.get(&live_dev);
    let is_static = proto == "static";
    let cfg_ip = sec
        .and_then(|s| s.opt("ipaddr"))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let ubus_ip = ubus_st
        .and_then(|u| u.ipv4_addresses.first())
        .map(|a| a.split('/').next().unwrap_or(a).to_string());
    let ipaddr = if is_static {
        cfg_ip.or(ubus_ip)
    } else {
        ubus_ip
            .or_else(|| live_addr.map(|a| a.ipv4.clone()))
            .or(cfg_ip)
    }
    .or_else(|| live_addr.map(|a| a.ipv4.clone()))
    .unwrap_or_default();
    let ipv6addr = ubus_st
        .and_then(|u| u.ipv6_addresses.first().cloned())
        .or_else(|| {
            sec.and_then(|s| s.opt("ip6addr"))
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
        })
        .or_else(|| live_addr.map(|a| a.ipv6.clone()))
        .unwrap_or_default();
    let ipv6_prefixes: Vec<String> = ubus_st.map(|u| u.ipv6_pd.clone()).unwrap_or_default();
    let ipv6_pd = ipv6_prefixes.join(", ");
    let cfg_gw = sec
        .and_then(|s| s.opt("gateway"))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let ubus_gw = ubus_st
        .filter(|u| !u.gateway.is_empty())
        .map(|u| u.gateway.clone());
    let gateway = if is_static {
        cfg_gw.or(ubus_gw)
    } else {
        ubus_gw
            .or_else(|| live_addr.map(|a| a.gateway.clone()))
            .or(cfg_gw)
    }
    .or_else(|| live_addr.map(|a| a.gateway.clone()))
    .unwrap_or_default();

    let is_up = ubus_st.map(|u| u.up).unwrap_or_else(|| {
        operstate == "up"
            || (operstate == "unknown"
                && (!ipaddr.is_empty() || !ipv6addr.is_empty() || carrier == Some(true)))
    });
    if is_up && operstate == "unknown" {
        operstate = "up".to_string();
    } else if !is_up && ubus_st.is_some() && operstate == "unknown" {
        operstate = "down".to_string();
    }

    let bridge_ports = device_ports_map
        .get(cfg_dev)
        .or_else(|| device_ports_map.get(&live_dev))
        .cloned()
        .unwrap_or_else(|| {
            let sec_ports = sec.map(device_section_ports).unwrap_or_default();
            if !sec_ports.is_empty() {
                sec_ports
            } else {
                read_brif_ports(sysroot, &live_dev)
            }
        });
    let zone = iface_to_zone
        .get(name)
        .or_else(|| {
            sec.is_none()
                .then(|| name.strip_suffix("_6"))
                .flatten()
                .and_then(|parent| iface_to_zone.get(parent))
        })
        .map(|s| s.as_str())
        .unwrap_or("");
    let metric = sec
        .and_then(|s| s.opt("metric").and_then(|v| v.parse::<u64>().ok()))
        .or_else(|| ubus_st.and_then(|u| u.metric));
    let weight = sec.and_then(|s| s.opt("weight").and_then(|v| v.parse::<u64>().ok()));
    let mut config_dns: Vec<String> = Vec::new();
    if let Some(s) = sec {
        if let Some(dl) = s.lists.get("dns") {
            for item in dl {
                for tok in item.split_ascii_whitespace() {
                    if !tok.is_empty() && !config_dns.iter().any(|d| d == tok) {
                        config_dns.push(tok.to_string());
                    }
                }
            }
        }
        if let Some(dopt) = s.opt("dns") {
            for tok in dopt.split_ascii_whitespace() {
                if !tok.is_empty() && !config_dns.iter().any(|d| d == tok) {
                    config_dns.push(tok.to_string());
                }
            }
        }
    }
    let runtime_dns: Vec<String> = ubus_st.map(|u| u.dns_servers.clone()).unwrap_or_default();
    let dns_servers: Vec<String> = if !config_dns.is_empty() {
        config_dns.clone()
    } else {
        runtime_dns.clone()
    };
    let dns_joined = config_dns.join(" ");
    let is_dynamic = sec.is_none();

    w.begin_obj();
    w.kv_str("name", name);
    w.kv_str("proto", proto);
    w.kv_str("device", &live_dev);
    w.kv_str("config_device", cfg_dev);
    w.kv_str("ipaddr", &ipaddr);
    w.kv_str("ipv6addr", &ipv6addr);
    w.kv_str("ipv6_pd", &ipv6_pd);
    w.key_arr("ipv6_prefixes");
    for pfx in &ipv6_prefixes {
        w.val_str(pfx);
    }
    w.end_arr();
    w.kv_str("netmask", sec.and_then(|s| s.opt("netmask")).unwrap_or(""));
    w.kv_str("gateway", &gateway);
    w.kv_str("operstate", &operstate);
    w.kv_bool("up", is_up);
    w.kv_bool("pending", ubus_st.map(|u| u.pending).unwrap_or(false));
    w.key_arr("errors");
    if let Some(u) = ubus_st {
        for err in &u.errors {
            w.begin_obj();
            w.kv_str("subsystem", &err.subsystem);
            w.kv_str("code", &err.code);
            w.end_obj();
        }
    }
    w.end_arr();
    match ubus_st.and_then(|u| u.uptime) {
        Some(up_s) => w.kv_u64("uptime", up_s),
        None => w.kv_null("uptime"),
    }
    match carrier {
        Some(c) => w.kv_bool("carrier", c),
        None => w.kv_null("carrier"),
    }
    match mtu {
        Some(m) => w.kv_u64("mtu", m),
        None => w.kv_null("mtu"),
    }
    w.kv_str("mac", &mac);
    w.kv_str("macaddr", cfg_macaddr);
    match rx_bytes {
        Some(v) => w.kv_u64("rx_bytes", v),
        None => w.kv_null("rx_bytes"),
    }
    match tx_bytes {
        Some(v) => w.kv_u64("tx_bytes", v),
        None => w.kv_null("tx_bytes"),
    }
    match rx_packets {
        Some(v) => w.kv_u64("rx_packets", v),
        None => w.kv_null("rx_packets"),
    }
    match tx_packets {
        Some(v) => w.kv_u64("tx_packets", v),
        None => w.kv_null("tx_packets"),
    }
    w.key_arr("bridge_ports");
    for p in &bridge_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_str("zone", zone);
    match metric {
        Some(m) => w.kv_u64("metric", m),
        None => w.kv_null("metric"),
    }
    match weight {
        Some(wt) => w.kv_u64("weight", wt),
        None => w.kv_null("weight"),
    }
    w.kv_bool("auto", sec.is_none_or(|s| s.opt_bool("auto", true)));
    w.kv_bool("disabled", sec.is_some_and(|s| s.opt_bool("disabled", false)));
    w.kv_str("dns", &dns_joined);
    w.key_arr("config_dns");
    for d in &config_dns {
        w.val_str(d);
    }
    w.end_arr();
    w.key_arr("runtime_dns");
    for d in &runtime_dns {
        w.val_str(d);
    }
    w.end_arr();
    w.key_arr("dns_servers");
    for d in &dns_servers {
        w.val_str(d);
    }
    w.end_arr();
    w.kv_str("username", sec.and_then(|s| s.opt("username")).unwrap_or(""));
    w.kv_bool(
        "has_password",
        sec.and_then(|s| s.opt("password"))
            .map(|p| !p.is_empty())
            .unwrap_or(false),
    );
    w.kv_bool("peerdns", sec.is_none_or(|s| s.opt_bool("peerdns", true)));
    w.kv_bool("defaultroute", sec.is_none_or(|s| s.opt_bool("defaultroute", true)));
    w.kv_str("ip6assign", sec.and_then(|s| s.opt("ip6assign")).unwrap_or(""));
    w.kv_str("reqprefix", sec.and_then(|s| s.opt("reqprefix")).unwrap_or(""));
    w.kv_str("reqaddress", sec.and_then(|s| s.opt("reqaddress")).unwrap_or(""));
    w.kv_str("hostname", sec.and_then(|s| s.opt("hostname")).unwrap_or(""));
    w.kv_str("service", sec.and_then(|s| s.opt("service")).unwrap_or(""));
    w.kv_str("ipv6", sec.and_then(|s| s.opt("ipv6")).unwrap_or(""));
    w.kv_str("keepalive", sec.and_then(|s| s.opt("keepalive")).unwrap_or(""));
    w.kv_str("ac", sec.and_then(|s| s.opt("ac")).unwrap_or(""));
    w.kv_str("pppd_options", sec.and_then(|s| s.opt("pppd_options")).unwrap_or(""));
    match sec.and_then(|s| s.opt("mru").and_then(|v| v.parse::<u64>().ok())) {
        Some(v) => w.kv_u64("mru", v),
        None => w.kv_null("mru"),
    }
    let iface_managed = is_dynamic || is_system_managed_iface(net_doc, sysroot, name, Some(name));
    let iface_protected = iface_managed || matches!(name, "lan" | "loopback");
    w.kv_bool("managed", iface_managed);
    w.kv_bool("protected", iface_protected);
    w.kv_bool("dynamic", is_dynamic);
    w.end_obj();
}

pub(super) fn render_wan_interfaces_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    ubus_map: &BTreeMap<String, super::ubus::UbusIfaceStatus>,
) -> HttpResponse {
    let net_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/network"))
        .unwrap_or_default();
    let uci = parse_uci_str(&net_raw);
    let net_doc = crate::wan_mode::UciDocument::parse(&net_raw);
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "interface").collect();
    let dev_secs: Vec<(usize, &UciSection)> = uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "device")
        .collect();
    let globals_sec = uci.iter().find(|s| s.stype == "globals");

    let live_addrs = crate::live_hw::fetch_live_iface_addrs(sysroot);
    let (iface_to_zone, all_zones) = parse_firewall_zone_map(sysroot);

    let mut device_ports_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (_, dsec) in &dev_secs {
        let dname = dsec.opt("name").unwrap_or(&dsec.name).to_string();
        let ports = device_section_ports(dsec);
        if !ports.is_empty() {
            device_ports_map.insert(dname, ports);
        }
    }

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !ubus_map.is_empty(),
        HwProgrammed::NotApplicable,
        if !ubus_map.is_empty() {
            "network interfaces enriched from ubus + /etc/config/{network,firewall} + /sys/class/net"
        } else {
            "network interfaces parsed from /etc/config/{network,firewall} + /sys/class/net"
        },
    );

    let mut w = JsonWriter::with_capacity(6144);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("interfaces");
    let mut seen_ifaces: BTreeSet<String> = BTreeSet::new();
    for sec in &ifaces {
        seen_ifaces.insert(sec.name.clone());
        write_iface_entry(
            &mut w,
            sysroot,
            &net_doc,
            &device_ports_map,
            &live_addrs,
            &iface_to_zone,
            &sec.name,
            Some(sec),
            ubus_map.get(&sec.name),
        );
    }
    for (uname, ubus_st) in ubus_map {
        if seen_ifaces.contains(uname) || uname == "loopback" {
            continue;
        }
        write_iface_entry(
            &mut w,
            sysroot,
            &net_doc,
            &device_ports_map,
            &live_addrs,
            &iface_to_zone,
            uname,
            None,
            Some(ubus_st),
        );
    }
    w.end_arr();

    // Top-level `devices` array: all UCI `config device` sections + physical kernel netdevs
    let (mgmt_br, _) = resolve_mgmt_bridge_info(&net_doc);
    let mut seen_devs: BTreeSet<String> = BTreeSet::new();
    w.key_arr("devices");
    for (idx, dsec) in &dev_secs {
        let dname = dsec.opt("name").unwrap_or(&dsec.name).to_string();
        seen_devs.insert(dname.clone());
        let doc_matches: Vec<usize> = net_doc
            .sections
            .iter()
            .enumerate()
            .filter(|(_, s)| s.stype == "device" && s.get_option("name") == Some(dname.as_str()))
            .map(|(i, _)| i)
            .collect();
        let doc_idx = (doc_matches.len() == 1).then(|| doc_matches[0]);
        let dtype = dsec.opt("type").unwrap_or("device");
        let ifname = dsec.opt("ifname").unwrap_or("");
        let vid = dsec.opt("vid").and_then(|v| v.parse::<u64>().ok()).or_else(|| {
            dname
                .rsplit_once('.')
                .and_then(|(_, s)| s.parse::<u64>().ok())
                .filter(|v| (1..=4094).contains(v))
        });
        write_device_json(
            &mut w,
            sysroot,
            &net_doc,
            &mgmt_br,
            &canonical_uci_ref(&uci, *idx),
            &dname,
            dtype,
            ifname,
            vid,
            Some(dsec),
            doc_idx,
            doc_matches.len(),
        );
    }

    let sys_net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
    if let Ok(rd) = fs::read_dir(&sys_net_root) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        for dname in names {
            if seen_devs.contains(&dname)
                || matches!(dname.as_str(), "lo" | "sit0" | "gre0" | "gretap0" | "ip6tnl0")
            {
                continue;
            }
            let (dtype, ifname, vid) = detect_kernel_device_type(sysroot, &dname);
            write_device_json(
                &mut w,
                sysroot,
                &net_doc,
                &mgmt_br,
                "",
                &dname,
                dtype,
                &ifname,
                vid,
                None,
                None,
                0,
            );
        }
    }
    w.end_arr();

    // Top-level `globals` object from `config globals`
    w.key_obj("globals");
    w.kv_str(
        "ula_prefix",
        globals_sec.and_then(|g| g.opt("ula_prefix")).unwrap_or(""),
    );
    w.kv_str(
        "packet_steering",
        globals_sec
            .and_then(|g| g.opt("packet_steering"))
            .unwrap_or("0"),
    );
    w.kv_str(
        "steering_flows",
        globals_sec
            .and_then(|g| g.opt("steering_flows"))
            .unwrap_or("128"),
    );
    w.kv_str(
        "dhcp_default_duid",
        globals_sec
            .and_then(|g| g.opt("dhcp_default_duid"))
            .unwrap_or(""),
    );
    let saved_sfp_mode = globals_sec
        .and_then(|g| g.opt("sfp_combo"))
        .filter(|m| crate::live_hw::is_valid_sfp_combo_mode(m))
        .unwrap_or("eth");
    w.kv_str("sfp_combo", saved_sfp_mode);
    w.end_obj();

    // Top-level `sfp_combo` 2.5G SFP/RJ45 hardware mux state (shared with LAN1)
    let sfp_state = crate::live_hw::read_sfp_combo_state(sysroot);
    w.key_obj("sfp_combo");
    if let Some(ref st) = sfp_state {
        w.kv_bool("supported", st.supported);
        w.kv_str("mode", &st.mode);
        w.kv_str("saved_mode", saved_sfp_mode);
        w.kv_str("active", &st.active);
        w.kv_bool("sfp_active", st.sfp_active);
        w.kv_bool("present", st.present);
        w.kv_bool("link", st.link);
        w.kv_u64("speed_mbps", st.speed_mbps);
    } else {
        w.kv_bool("supported", false);
        w.kv_str("mode", "none");
        w.kv_str("saved_mode", saved_sfp_mode);
        w.kv_str("active", "eth");
        w.kv_bool("sfp_active", false);
        w.kv_bool("present", false);
        w.kv_bool("link", false);
        w.kv_u64("speed_mbps", 0);
    }
    w.end_obj();

    // Top-level `zones` list from `/etc/config/firewall`
    w.key_arr("zones");
    for z in &all_zones {
        w.val_str(z);
    }
    w.end_arr();

    if let Some(st) = crate::wan_mode::net_tx_status(sysroot) {
        w.key_obj("pending_tx");
        w.kv_str("tx_id", &st.tx_id);
        w.kv_u64("deadline_sec", st.deadline_sec);
        w.kv_u64("rollback_timeout_s", st.remaining_sec);
        w.end_obj();
    }

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_ipv6(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let ubus_map = fetch_live_ubus_interfaces(sysroot);
    render_wan_ipv6(sysroot, board, &ubus_map)
}

pub(super) fn render_wan_ipv6(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    ubus_map: &BTreeMap<String, super::ubus::UbusIfaceStatus>,
) -> HttpResponse {
    let net_raw = fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/network"))
        .unwrap_or_default();
    let net_uci = parse_uci_str(&net_raw);
    let net_doc = crate::wan_mode::UciDocument::parse(&net_raw);
    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    let v6_ifaces: Vec<&UciSection> = net_uci
        .iter()
        .filter(|s| {
            s.stype == "interface"
                && (s.opt("proto") == Some("dhcpv6")
                    || s.name.contains('6')
                    || s.opt("ip6assign").is_some())
        })
        .collect();
    let lan_dhcp = dhcp_uci
        .iter()
        .find(|s| s.stype == "dhcp" && s.name == "lan");
    let receipt = build_read_receipt(
        board,
        !net_uci.is_empty() || !ubus_map.is_empty(),
        HwProgrammed::NotApplicable,
        "IPv6 prefix delegation & RA/DHCPv6 configuration",
    );

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("ra_mode", lan_dhcp.and_then(|s| s.opt("ra")).unwrap_or("disabled"));
    w.kv_str(
        "dhcpv6_mode",
        lan_dhcp.and_then(|s| s.opt("dhcpv6")).unwrap_or("disabled"),
    );
    w.kv_str("ndp_mode", lan_dhcp.and_then(|s| s.opt("ndp")).unwrap_or("disabled"));
    w.key_arr("interfaces");
    let mut seen_v6: BTreeSet<String> = BTreeSet::new();
    for sec in &v6_ifaces {
        seen_v6.insert(sec.name.clone());
        let iface_managed = is_system_managed_iface(&net_doc, sysroot, &sec.name, Some(&sec.name));
        let ubus_st = ubus_map.get(&sec.name);
        let ipv6addr = ubus_st
            .and_then(|u| u.ipv6_addresses.first().map(String::as_str))
            .unwrap_or("");
        let prefixes: &[String] = ubus_st.map(|u| u.ipv6_pd.as_slice()).unwrap_or(&[]);
        w.begin_obj();
        w.kv_str("name", &sec.name);
        w.kv_str("proto", sec.opt("proto").unwrap_or("dhcpv6"));
        w.kv_str("reqprefix", sec.opt("reqprefix").unwrap_or("auto"));
        w.kv_str("ip6assign", sec.opt("ip6assign").unwrap_or("60"));
        w.kv_bool("managed", iface_managed);
        w.kv_bool("dynamic", false);
        w.kv_str("ipv6addr", ipv6addr);
        w.kv_str("ipv6_pd", &prefixes.join(", "));
        w.key_arr("ipv6_prefixes");
        for pfx in prefixes {
            w.val_str(pfx);
        }
        w.end_arr();
        w.end_obj();
    }
    for (uname, ubus_st) in ubus_map {
        if seen_v6.contains(uname) || uname == "loopback" {
            continue;
        }
        let is_v6 = ubus_st.proto == "dhcpv6"
            || !ubus_st.ipv6_addresses.is_empty()
            || !ubus_st.ipv6_pd.is_empty()
            || uname.ends_with("_6")
            || uname.contains('6');
        if !is_v6 {
            continue;
        }
        let proto = if !ubus_st.proto.is_empty() {
            ubus_st.proto.as_str()
        } else {
            "dhcpv6"
        };
        let ipv6addr = ubus_st
            .ipv6_addresses
            .first()
            .map(String::as_str)
            .unwrap_or("");
        w.begin_obj();
        w.kv_str("name", uname);
        w.kv_str("proto", proto);
        w.kv_str("reqprefix", "auto");
        w.kv_str("ip6assign", "");
        w.kv_bool("managed", true);
        w.kv_bool("dynamic", true);
        w.kv_str("ipv6addr", ipv6addr);
        w.kv_str("ipv6_pd", &ubus_st.ipv6_pd.join(", "));
        w.key_arr("ipv6_prefixes");
        for pfx in &ubus_st.ipv6_pd {
            w.val_str(pfx);
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_tunnels(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let tunnels: Vec<&UciSection> = uci
        .iter()
        .filter(|s| {
            s.stype == "interface"
                && matches!(
                    s.opt("proto"),
                    Some("4in6" | "6in4" | "6to4" | "dslite" | "map" | "gre" | "grev6" | "vxlan" | "l2tp" | "pptp" | "wireguard")
                )
        })
        .collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "WAN tunnel interfaces parsed from /etc/config/network",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("tunnels");
    for t in &tunnels {
        w.begin_obj();
        w.kv_str("name", &t.name);
        w.kv_str("proto", t.opt("proto").unwrap_or(""));
        w.kv_str("peeraddr", t.opt("peeraddr").unwrap_or(""));
        w.kv_str("tunlink", t.opt("tunlink").unwrap_or(""));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
