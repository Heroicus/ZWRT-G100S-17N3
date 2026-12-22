// SPDX-License-Identifier: GPL-2.0-only
//! Firewall zone mapping and `ubus network.interface` parsing and live queries.

use std::collections::BTreeMap;
use std::path::Path;

use crate::http::{extract_json_bool, extract_json_string, extract_json_u64};
use crate::snapshot::resolve_in_sysroot;

use super::super::shared::{
    extract_json_string_array, find_json_array_body, is_valid_uci_section, parse_uci_file,
    split_json_array_objects,
};

/// Collect firewall `interface -> zone` mapping and ordered zone list from `/etc/config/firewall`.
pub(super) fn parse_firewall_zone_map(sysroot: Option<&Path>) -> (BTreeMap<String, String>, Vec<String>) {
    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let mut map = BTreeMap::new();
    let mut zones = Vec::new();
    for sec in fw_uci.iter().filter(|s| s.stype == "zone") {
        let zname = sec.opt("name").unwrap_or(&sec.name).to_string();
        if !zname.is_empty() && !zones.contains(&zname) {
            zones.push(zname.clone());
        }
        if let Some(nets) = sec.lists.get("network") {
            for n in nets {
                for tok in n.split_ascii_whitespace() {
                    map.entry(tok.to_string()).or_insert_with(|| zname.clone());
                }
            }
        }
        if let Some(net_opt) = sec.opt("network") {
            for tok in net_opt.split_ascii_whitespace() {
                map.entry(tok.to_string()).or_insert_with(|| zname.clone());
            }
        }
    }
    (map, zones)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UbusIfaceError {
    pub subsystem: String,
    pub code: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct UbusIfaceStatus {
    pub up: bool,
    pub pending: bool,
    pub uptime: Option<u64>,
    pub proto: String,
    pub device: String,
    pub l3_device: String,
    pub metric: Option<u64>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub ipv6_pd: Vec<String>,
    pub gateway: String,
    pub dns_servers: Vec<String>,
    pub errors: Vec<UbusIfaceError>,
}

fn parse_ubus_addr_list(obj: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(arr) = find_json_array_body(obj, key) else {
        return out;
    };
    for item in split_json_array_objects(arr) {
        if let Some(addr) = extract_json_string(item, "address") {
            if addr.is_empty() {
                continue;
            }
            if let Some(mask) = extract_json_u64(item, "mask") {
                out.push(format!("{addr}/{mask}"));
            } else {
                out.push(addr);
            }
        }
    }
    out
}

fn parse_ubus_errors_list(obj: &str) -> Vec<UbusIfaceError> {
    let mut out = Vec::new();
    let Some(arr) = find_json_array_body(obj, "errors") else {
        return out;
    };
    for item in split_json_array_objects(arr) {
        let subsystem = extract_json_string(item, "subsystem").unwrap_or_default();
        let code = extract_json_string(item, "code").unwrap_or_default();
        if !subsystem.is_empty() || !code.is_empty() {
            out.push(UbusIfaceError { subsystem, code });
        }
    }
    out
}

pub(crate) fn parse_ubus_single_status(obj: &str) -> UbusIfaceStatus {
    let up = extract_json_bool(obj, "up").unwrap_or(false);
    let pending = extract_json_bool(obj, "pending").unwrap_or(false);
    let uptime = extract_json_u64(obj, "uptime");
    let proto = extract_json_string(obj, "proto").unwrap_or_default();
    let device = extract_json_string(obj, "device").unwrap_or_default();
    let l3_device = extract_json_string(obj, "l3_device").unwrap_or_default();
    let metric = extract_json_u64(obj, "metric");
    let ipv4_addresses = parse_ubus_addr_list(obj, "ipv4-address");
    let ipv6_addresses = parse_ubus_addr_list(obj, "ipv6-address");
    let mut ipv6_pd = parse_ubus_addr_list(obj, "ipv6-prefix");
    if ipv6_pd.is_empty() {
        ipv6_pd = parse_ubus_addr_list(obj, "ipv6-prefix-assignment");
    }
    let mut gateway = String::new();
    if let Some(routes_body) = find_json_array_body(obj, "route") {
        for r in split_json_array_objects(routes_body) {
            let target = extract_json_string(r, "target").unwrap_or_default();
            let mask = extract_json_u64(r, "mask").unwrap_or(99);
            if target == "0.0.0.0" && mask == 0 {
                if let Some(nh) = extract_json_string(r, "nexthop") {
                    if !nh.is_empty() && nh != "0.0.0.0" {
                        gateway = nh;
                        break;
                    }
                }
            }
        }
    }
    let dns_servers = extract_json_string_array(obj, "dns-server").unwrap_or_default();
    let errors = parse_ubus_errors_list(obj);
    UbusIfaceStatus {
        up,
        pending,
        uptime,
        proto,
        device,
        l3_device,
        metric,
        ipv4_addresses,
        ipv6_addresses,
        ipv6_pd,
        gateway,
        dns_servers,
        errors,
    }
}

pub(crate) fn parse_ubus_interface_dump(raw: &str) -> BTreeMap<String, UbusIfaceStatus> {
    let mut map = BTreeMap::new();
    let Some(arr_body) = find_json_array_body(raw, "interface") else {
        return map;
    };
    for obj in split_json_array_objects(arr_body) {
        let Some(name) = extract_json_string(obj, "interface") else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        map.insert(name, parse_ubus_single_status(obj));
    }
    map
}

pub(crate) fn fetch_live_ubus_interfaces(
    sysroot: Option<&Path>,
) -> BTreeMap<String, UbusIfaceStatus> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    let Ok((code, stdout, _)) = crate::live_hw::run_cmd_capture_timeout(
        "ubus",
        &["call", "network.interface", "dump"],
        3000,
    ) else {
        return BTreeMap::new();
    };
    if code != 0 || stdout.trim().is_empty() {
        return BTreeMap::new();
    }
    parse_ubus_interface_dump(&stdout)
}

pub(crate) fn fetch_live_ubus_interface_status(name: &str) -> Option<UbusIfaceStatus> {
    if !is_valid_uci_section(name) {
        return None;
    }
    let obj_name = format!("network.interface.{name}");
    let (code, stdout, _) =
        crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj_name, "status"], 2000)
            .ok()?;
    if code != 0 || stdout.trim().is_empty() {
        return None;
    }
    Some(parse_ubus_single_status(&stdout))
}
