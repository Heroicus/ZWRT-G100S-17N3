// SPDX-License-Identifier: GPL-2.0-only
//! Network device CRUD, topology safety guards, and 90s management-bridge
//! transaction entrypoints extracted from `domains_net.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use zte_sys::json::JsonWriter;

use crate::http::{extract_json_string, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, confirm_tx, rollback_tx, ReloadHook, TxBundle,
    TxCommitResult, TxError, TxFileChange, DEFAULT_MIN_CONFIRM_MS, DEFAULT_TX_TIMEOUT_SECS,
};
use crate::infra::tx_schema::validate_network_uci;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    build_write_receipt, is_valid_mac_or_empty, is_valid_uci_section, load_tsv_rows,
    parse_uci_file, read_sys_str, save_tsv_rows, write_board_header, UciSection,
};

fn is_valid_uci_ref(s: &str) -> bool {
    if is_valid_uci_section(s) {
        return true;
    }
    if let Some(rest) = s.strip_prefix('@') {
        if let Some((stype, idx_part)) = rest.split_once('[') {
            if let Some(idx_str) = idx_part.strip_suffix(']') {
                return !stype.is_empty()
                    && stype.len() <= 32
                    && stype
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && !idx_str.is_empty()
                    && idx_str.bytes().all(|b| b.is_ascii_digit() || b == b'-');
            }
        }
    }
    false
}

pub(super) fn read_brif_ports(sysroot: Option<&Path>, dev: &str) -> Vec<String> {
    let brif = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{dev}/brif"));
    let Ok(rd) = fs::read_dir(&brif) else {
        return Vec::new();
    };
    let mut ports: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    ports.sort();
    ports
}

pub(super) fn device_section_ports(sec: &UciSection) -> Vec<String> {
    if let Some(list) = sec.lists.get("ports") {
        let mut out = Vec::new();
        for item in list {
            for tok in item.split_ascii_whitespace() {
                if !tok.is_empty() && !out.iter().any(|p| p == tok) {
                    out.push(tok.to_string());
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(opt) = sec.opt("ports") {
        return opt
            .split_ascii_whitespace()
            .map(|s| s.to_string())
            .collect();
    }
    Vec::new()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write_device_json(
    w: &mut JsonWriter,
    sysroot: Option<&Path>,
    net_doc: &crate::wan_mode::UciDocument,
    mgmt_br: &str,
    section: &str,
    dname: &str,
    dtype: &str,
    ifname: &str,
    vid: Option<u64>,
    dsec: Option<&UciSection>,
    doc_idx: Option<usize>,
    doc_matches_len: usize,
) {
    let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{dname}"));
    let read_u64 = |rel: &str| read_sys_str(&net_dir.join(rel)).and_then(|v| v.parse::<u64>().ok());
    let opt_u64 = |opt: &str, rel: Option<&str>| {
        dsec.and_then(|s| s.opt(opt).and_then(|v| v.parse::<u64>().ok()))
            .or_else(|| rel.and_then(read_u64))
    };
    let configured_ports = dsec.map(device_section_ports).unwrap_or_default();
    let runtime_ports = read_brif_ports(sysroot, dname);
    let ports = if !configured_ports.is_empty() {
        &configured_ports
    } else {
        &runtime_ports
    };
    let configured = dsec.is_some();
    let is_physical = !matches!(dtype, "bridge" | "8021q" | "8021ad" | "macvlan");
    let sec_name_opt = doc_idx.and_then(|i| net_doc.sections[i].name.as_deref());
    let is_managed = is_system_managed_iface(net_doc, sysroot, dname, sec_name_opt);
    let prot_reason = protected_device_reason(dname, sec_name_opt, net_doc, sysroot, true);
    let references = collect_device_references(net_doc, dname, doc_idx);
    let is_protected = is_managed || dname == mgmt_br || dname == "br-lan" || is_physical;
    let can_edit = !is_managed && (!configured || doc_matches_len <= 1);
    let can_delete =
        configured && !is_managed && !is_protected && references.is_empty() && doc_matches_len == 1;
    let can_be_parent =
        !is_managed && !is_wireless_netdev(sysroot, dname) && !is_pppoe_netdev(dname) && dname != "lo";
    let can_be_macvlan_parent = is_allowed_macvlan_parent(net_doc, sysroot, dname, sec_name_opt);
    let can_be_bridge_port = !is_managed
        && !matches!(dtype, "bridge" | "macvlan")
        && dname != "lo"
        && !is_virtual_port_name(dname)
        && !is_wireless_netdev(sysroot, dname)
        && !is_pppoe_netdev(dname)
        && !is_pon_or_fttr(dname, sec_name_opt.unwrap_or(""));
    let blocked_reason = if doc_matches_len > 1 {
        format!("存在重复的 UCI device 定义: '{dname}'")
    } else if let Some(r) = prot_reason {
        r
    } else if !references.is_empty() {
        format!("设备仍被引用: {}", references.join(", "))
    } else if !configured {
        "非自定义 UCI 设备，不能删除".to_string()
    } else if is_physical {
        "物理网卡本体不可删除".to_string()
    } else {
        String::new()
    };
    let kv_opt_u64 = |w: &mut JsonWriter, k: &str, v: Option<u64>| match v {
        Some(n) => w.kv_u64(k, n),
        None => w.kv_null(k),
    };
    let kv_arr = |w: &mut JsonWriter, k: &str, items: &[String]| {
        w.key_arr(k);
        for item in items {
            w.val_str(item);
        }
        w.end_arr();
    };

    w.begin_obj();
    w.kv_str("section", section);
    w.kv_str("name", dname);
    w.kv_str("type", dtype);
    w.kv_str("ifname", ifname);
    kv_opt_u64(w, "vid", vid);
    w.kv_str("mode", dsec.and_then(|s| s.opt("mode")).unwrap_or(""));
    kv_arr(w, "ports", ports);
    kv_arr(w, "configured_ports", &configured_ports);
    kv_arr(w, "runtime_ports", &runtime_ports);
    kv_opt_u64(w, "mtu", opt_u64("mtu", Some("mtu")));
    kv_opt_u64(w, "mtu6", opt_u64("mtu6", None));
    kv_opt_u64(w, "txqueuelen", opt_u64("txqueuelen", Some("tx_queue_len")));
    w.kv_str("mac", &read_sys_str(&net_dir.join("address")).unwrap_or_default());
    w.kv_str("macaddr", dsec.and_then(|s| s.opt("macaddr")).unwrap_or(""));
    w.kv_str("operstate", &read_sys_str(&net_dir.join("operstate")).unwrap_or_else(|| "unknown".into()));
    match read_sys_str(&net_dir.join("carrier")).map(|v| v == "1") {
        Some(c) => w.kv_bool("carrier", c),
        None => w.kv_null("carrier"),
    }
    kv_opt_u64(
        w,
        "speed_mbps",
        read_sys_str(&net_dir.join("speed"))
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u64),
    );
    kv_opt_u64(w, "rx_bytes", read_u64("statistics/rx_bytes"));
    kv_opt_u64(w, "tx_bytes", read_u64("statistics/tx_bytes"));
    kv_opt_u64(w, "rx_packets", read_u64("statistics/rx_packets"));
    kv_opt_u64(w, "tx_packets", read_u64("statistics/tx_packets"));
    for flag in ["stp", "igmp_snooping", "multicast_querier", "bridge_empty", "vlan_filtering"] {
        w.kv_bool(flag, dsec.is_some_and(|s| s.opt_bool(flag, false)));
    }
    w.kv_bool("ipv6", dsec.is_none_or(|s| s.opt_bool("ipv6", true)));
    w.kv_bool("configured", configured);
    w.kv_bool("managed", is_managed);
    w.kv_bool("protected", is_protected);
    w.kv_bool("can_edit", can_edit);
    w.kv_bool("can_be_parent", can_be_parent);
    w.kv_bool("can_be_bridge_port", can_be_bridge_port);
    kv_arr(w, "references", &references);
    w.kv_bool("can_delete", can_delete);
    w.kv_str("blocked_reason", &blocked_reason);
    w.kv_bool("can_be_macvlan_parent", can_be_macvlan_parent);
    w.end_obj();
}

fn is_valid_device_name_strict(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !matches!(s, "." | ".." | "all" | "default" | "lo" | "any")
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn scan_dt_for_rtl8372n(dir: &Path, depth: usize) -> bool {
    if depth >= 1 {
        if let Ok(bytes) = fs::read(dir.join("compatible")) {
            if bytes
                .windows(b"zte,zx279133-rtl8372n".len())
                .any(|w| w == b"zte,zx279133-rtl8372n")
            {
                return true;
            }
        }
    }
    if depth >= 3 {
        return false;
    }
    fs::read_dir(dir).ok().is_some_and(|rd| {
        rd.flatten()
            .map(|e| e.path())
            .any(|p| p.is_dir() && scan_dt_for_rtl8372n(&p, depth + 1))
    })
}

fn detect_dsa_reserved_vids_in_sysroot(sysroot: Option<&Path>) -> Vec<u16> {
    let mdio_dir = resolve_in_sysroot(sysroot, "/sys/bus/mdio_bus/drivers/rtl8372n");
    if let Ok(rd) = fs::read_dir(&mdio_dir) {
        if rd
            .flatten()
            .any(|e| e.file_name().to_str().is_some_and(|n| n.contains(':')) && e.path().exists())
        {
            return vec![59, 60, 61, 62];
        }
    }
    for base in ["/proc/device-tree", "/sys/firmware/devicetree/base"] {
        if scan_dt_for_rtl8372n(&resolve_in_sysroot(sysroot, base), 0) {
            return vec![59, 60, 61, 62];
        }
    }
    Vec::new()
}

fn split_valid_vlan_suffix(name: &str) -> Option<(&str, u16)> {
    let (base, suffix) = name.rsplit_once('.')?;
    if base.is_empty() || suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let vid = suffix.parse::<u16>().ok()?;
    (1..=4094).contains(&vid).then_some((base, vid))
}

pub(super) fn detect_kernel_device_type(sysroot: Option<&Path>, dname: &str) -> (&'static str, String, Option<u64>) {
    if resolve_in_sysroot(sysroot, &format!("/sys/class/net/{dname}/brif")).is_dir() {
        return ("bridge", String::new(), None);
    }
    if let Some((parent, vid)) = split_valid_vlan_suffix(dname) {
        let is_ad = read_sys_str(&resolve_in_sysroot(sysroot, "/proc/net/vlan/config"))
            .is_some_and(|cfg| {
                cfg.lines()
                    .any(|l| l.trim().starts_with(dname) && l.contains("802.1AD"))
            });
        return (if is_ad { "8021ad" } else { "8021q" }, parent.to_string(), Some(vid as u64));
    }
    ("netdev", String::new(), None)
}

pub(super) fn resolve_mgmt_bridge_info(doc: &crate::wan_mode::UciDocument) -> (String, Option<String>) {
    let raw = doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
        .and_then(|s| {
            s.get_option("device")
                .filter(|v| !v.trim().is_empty())
                .or_else(|| s.get_option("ifname").filter(|v| !v.trim().is_empty()))
        })
        .unwrap_or("br-lan");
    let first = raw.split_ascii_whitespace().next().unwrap_or("br-lan");
    match split_valid_vlan_suffix(first) {
        Some((base, vid)) => (base.to_string(), Some(vid.to_string())),
        None => (first.to_string(), None),
    }
}

fn has_num_prefix(s: &str, pfx: &str) -> bool {
    s.strip_prefix(pfx)
        .is_some_and(|r| r.as_bytes().first().is_some_and(|b| b.is_ascii_digit()))
}

fn is_wireless_netdev(sysroot: Option<&Path>, name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    ["phy", "wlan", "zte-mld", "mld", "apcli", "rai", "rax"]
        .iter()
        .any(|p| lc.starts_with(p))
        || has_num_prefix(&lc, "ra")
        || has_num_prefix(&lc, "wl")
        || resolve_in_sysroot(sysroot, &format!("/sys/class/net/{name}/wireless")).exists()
}

fn is_pppoe_netdev(name: &str) -> bool {
    name.starts_with("ppp")
}

fn is_pon_parent_for_macvlan(name: &str) -> bool {
    name == "pon" || split_valid_vlan_suffix(name).is_some_and(|(base, _)| base == "pon")
}

fn is_enslaved_in_wan_bridge(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    name: &str,
) -> bool {
    if read_brif_ports(sysroot, "br-wan-bridge")
        .iter()
        .any(|p| port_base(p) == name)
    {
        return true;
    }
    let wb_disabled = doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some("wan_bridge"))
        .is_some_and(|s| {
            matches!(s.get_option("disabled"), Some("1" | "true" | "yes" | "on"))
                || s.get_option("auto") == Some("0")
        });
    if wb_disabled {
        return false;
    }
    doc.sections.iter().any(|sec| {
        ((sec.stype == "device" && sec.get_option("name") == Some("br-wan-bridge"))
            || (sec.stype == "bridge-vlan" && sec.get_option("device") == Some("br-wan-bridge")))
            && sec.get_list("ports").iter().any(|p| port_base(p) == name)
    })
}

fn is_allowed_macvlan_parent(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    name: &str,
    sec_name: Option<&str>,
) -> bool {
    let sname = sec_name.unwrap_or("");
    if name == "lo"
        || name == "br-iptv"
        || name == "br-wan-bridge"
        || matches!(name, "wan_bridge_dev" | "wan_bridge")
        || matches!(sname, "wan_bridge_dev" | "wan_bridge")
        || name.starts_with("zte_iptv_")
        || sname.starts_with("zte_iptv_")
        || name == "zx201_conduit"
        || sname == "zx201_conduit"
        || (name == "eth0" && has_zx201_conduit(doc, sysroot))
        || is_wireless_netdev(sysroot, name)
        || is_pppoe_netdev(name)
        || is_iptv_owned_port(doc, sysroot, name)
    {
        return false;
    }
    if is_pon_parent_for_macvlan(name) {
        return !is_enslaved_in_wan_bridge(doc, sysroot, name);
    }
    if is_pon_or_fttr(name, sname) {
        return false;
    }
    if is_active_eth_wan_port(doc, name) {
        return true;
    }
    !is_system_managed_iface(doc, sysroot, name, sec_name)
}

fn is_pon_or_fttr(name: &str, sec_name: &str) -> bool {
    name == "pon"
        || name.starts_with("pon.")
        || has_num_prefix(name, "pon")
        || name == "fttr"
        || has_num_prefix(name, "fttr")
        || name.starts_with("fttr.")
        || name.starts_with("fttr-")
        || name.starts_with("br-fttr")
        || name.starts_with("br-pon-")
        || name.starts_with("mini-olt")
        || name.starts_with("zte_pon_")
        || name.starts_with("zte_fttr")
        || sec_name.starts_with("zte_pon_")
        || sec_name.starts_with("zte_fttr")
}

fn is_virtual_port_name(name: &str) -> bool {
    [
        "br-", "tun", "tap", "wg", "veth", "docker", "ifb", "gre", "sit", "dummy", "vxlan",
        "macvlan",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || has_num_prefix(name, "wan")
}

fn has_zx201_conduit(doc: &crate::wan_mode::UciDocument, sysroot: Option<&Path>) -> bool {
    doc.sections.iter().any(|s| {
        s.name.as_deref() == Some("zx201_conduit")
            || s.get_option("name") == Some("zx201_conduit")
    }) || resolve_in_sysroot(sysroot, "/sys/class/net/zx201_conduit").exists()
}

fn port_base(tok: &str) -> &str {
    tok.split(':').next().unwrap_or("").trim()
}

fn is_iptv_owned_port(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    port: &str,
) -> bool {
    if doc.sections.iter().any(|sec| {
        ((sec.stype == "device" && sec.get_option("name") == Some("br-iptv"))
            || (sec.stype == "bridge-vlan" && sec.get_option("device") == Some("br-iptv")))
            && sec.get_list("ports").iter().any(|p| port_base(p) == port)
    }) {
        return true;
    }
    parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_iptv"))
        .iter()
        .filter(|s| s.name == "main")
        .any(|sec| {
            sec.lists
                .get("_pulled_ports")
                .is_some_and(|l| l.iter().any(|p| port_base(p) == port))
                || sec
                    .opt("_pulled_ports")
                    .is_some_and(|o| o.split_ascii_whitespace().any(|p| port_base(p) == port))
        })
}

pub(super) fn is_active_eth_wan_port(doc: &crate::wan_mode::UciDocument, port: &str) -> bool {
    doc.sections.iter().any(|sec| {
        if sec.stype != "interface" {
            return false;
        }
        let Some(name) = sec.name.as_deref() else {
            return false;
        };
        if matches!(name, "lan" | "loopback" | "wan6" | "wan_bridge") || name.ends_with("_6") {
            return false;
        }
        let proto = sec.get_option("proto").unwrap_or("dhcp");
        if (name.ends_with('6') && proto == "dhcpv6") || matches!(proto, "dhcpv6" | "none") {
            return false;
        }
        if !name.starts_with("wan") && proto != "pppoe" {
            return false;
        }
        if matches!(sec.get_option("auto"), Some("0" | "false" | "no" | "off"))
            || matches!(sec.get_option("disabled"), Some("1" | "true" | "yes" | "on"))
        {
            return false;
        }
        let devs = sec.get_list("device");
        let list = if devs.is_empty() { sec.get_list("ifname") } else { devs };
        list.iter().any(|dev| {
            let d = dev.trim();
            let base = d.split('.').next().unwrap_or("");
            !base.is_empty()
                && base != "pon"
                && !base.starts_with("br-")
                && !base.starts_with("ppp")
                && (base == port || d == port)
        })
    })
}

fn protected_device_reason(
    name: &str,
    sec_name: Option<&str>,
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    for_delete: bool,
) -> Option<String> {
    let sname = sec_name.unwrap_or("");
    if name == "lo" {
        return Some("系统回环设备 lo 受保护".to_string());
    }
    if for_delete && (name == "br-lan" || name == resolve_mgmt_bridge_info(doc).0) {
        return Some(format!("管理网桥 '{name}' 本体禁止删除"));
    }
    if is_pon_or_fttr(name, sname) {
        return Some("PON/FTTR 受管设备禁止修改或删除".to_string());
    }
    if matches!(name, "wan_bridge_dev" | "wan_bridge" | "br-wan-bridge")
        || matches!(sname, "wan_bridge_dev" | "wan_bridge")
    {
        return Some("光猫桥接受管设备禁止修改或删除".to_string());
    }
    if name == "br-iptv" || name.starts_with("zte_iptv_") || sname.starts_with("zte_iptv_") {
        return Some("IPTV 受管设备禁止修改或删除".to_string());
    }
    if is_wireless_netdev(sysroot, name) || is_pppoe_netdev(name) {
        return Some("动态无线/PPPoE 接口由子系统托管".to_string());
    }
    if name == "zx201_conduit"
        || sname == "zx201_conduit"
        || (name == "eth0" && has_zx201_conduit(doc, sysroot))
    {
        return Some("ZX279201 内部传输接口受保护，禁止修改或删除".to_string());
    }
    if is_iptv_owned_port(doc, sysroot, name) {
        return Some(format!("端口 '{name}' 已被 IPTV 业务占用"));
    }
    if is_active_eth_wan_port(doc, name) {
        return Some(format!("端口 '{name}' 正被活动 WAN 占用"));
    }
    None
}

/// Unified check for system-managed devices and logical interfaces.
pub(crate) fn is_system_managed_iface(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    name: &str,
    sec_name: Option<&str>,
) -> bool {
    protected_device_reason(name, sec_name, doc, sysroot, false).is_some()
}

/// Collect physical ports occupied by bridges (`device[type=bridge]` and `bridge-vlan`)
/// excluding `excluded_bridges`. Maps `port_base -> owning_bridge_name`.
pub(crate) fn ports_occupied_by_other_bridges(
    doc: &crate::wan_mode::UciDocument,
    excluded_bridges: &[&str],
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (idx, sec) in doc.sections.iter().enumerate() {
        let bname = match sec.stype.as_str() {
            "device" if sec.get_option("type") == Some("bridge") => sec
                .get_option("name")
                .map(str::to_string)
                .unwrap_or_else(|| doc.canonical_ref(idx)),
            "bridge-vlan" => sec
                .get_option("device")
                .map(str::to_string)
                .unwrap_or_else(|| doc.canonical_ref(idx)),
            _ => continue,
        };
        if excluded_bridges.contains(&bname.as_str()) {
            continue;
        }
        for p in sec.get_list("ports") {
            let base = port_base(&p);
            if !base.is_empty() {
                map.entry(base.to_string()).or_insert_with(|| bname.clone());
            }
        }
    }
    map
}

/// Shared guard checking whether `port` can safely be moved into `br-wan-bridge`.
pub(crate) fn is_port_available_for_wan_bridge(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    port: &str,
) -> Result<(), (u16, &'static str, String)> {
    let base = port_base(port);
    let port_sec_name = doc
        .sections
        .iter()
        .find(|s| s.stype == "device" && s.get_option("name") == Some(base))
        .and_then(|s| s.name.as_deref());
    if is_system_managed_iface(doc, sysroot, base, port_sec_name) {
        let reason = protected_device_reason(base, port_sec_name, doc, sysroot, false)
            .unwrap_or_else(|| format!("受管端口 '{base}' 禁止划入光猫桥接"));
        return Err((409, "PROTECTED_PORT", reason));
    }
    // `wan_mode.rs` detaches/restores candidate ports strictly from `br-lan`.
    let occupied = ports_occupied_by_other_bridges(doc, &["br-lan", "br-wan-bridge"]);
    if let Some(owner) = occupied.get(base) {
        return Err((
            409,
            "PORT_IN_USE",
            format!("端口 '{base}' 已被网桥 '{owner}' 占用，禁止切为 WAN 桥接端口"),
        ));
    }
    Ok(())
}

fn is_implicit_vlan_of(tok: &str, parent: &str) -> bool {
    tok.strip_prefix(parent)
        .and_then(|r| r.strip_prefix('.'))
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

fn collect_device_references(
    doc: &crate::wan_mode::UciDocument,
    target_name: &str,
    skip_idx: Option<usize>,
) -> Vec<String> {
    let mut refs = Vec::new();
    let push_uniq = |out: &mut Vec<String>, r: String| {
        if !out.contains(&r) {
            out.push(r);
        }
    };
    let check_tok = |out: &mut Vec<String>, sref: &str, key: &str, tok: &str| {
        let base = port_base(tok);
        if base == target_name {
            push_uniq(out, format!("network.{sref}.{key}"));
        } else if is_implicit_vlan_of(base, target_name) {
            push_uniq(out, format!("network.{sref}.{key}({base})"));
        }
    };
    for (idx, sec) in doc.sections.iter().enumerate() {
        if skip_idx == Some(idx) {
            continue;
        }
        let sref = doc.canonical_ref(idx);
        match sec.stype.as_str() {
            "interface" => {
                for key in ["device", "ifname"] {
                    for tok in sec.get_list(key) {
                        check_tok(&mut refs, &sref, key, &tok);
                    }
                }
            }
            "device" => {
                if let Some(ifn) = sec.get_option("ifname") {
                    check_tok(&mut refs, &sref, "ifname", ifn);
                }
                for p in sec.get_list("ports") {
                    check_tok(&mut refs, &sref, "ports", &p);
                }
                if let Some(nm) = sec.get_option("name") {
                    if is_implicit_vlan_of(nm, target_name) {
                        push_uniq(&mut refs, format!("network.{sref}.name({nm})"));
                    }
                }
            }
            "bridge-vlan" => {
                if sec.get_option("device") == Some(target_name) {
                    push_uniq(&mut refs, format!("network.{sref}.device"));
                }
                for p in sec.get_list("ports") {
                    check_tok(&mut refs, &sref, "ports", &p);
                }
            }
            _ => {}
        }
    }
    refs
}

fn find_device_section_unique(
    doc: &crate::wan_mode::UciDocument,
    name: &str,
    request_id: &str,
) -> Result<Option<usize>, HttpResponse> {
    let matches: Vec<usize> = doc
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "device" && s.get_option("name") == Some(name))
        .map(|(i, _)| i)
        .collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0])),
        _ => Err(HttpResponse::error_json(
            409,
            "DUPLICATE_DEVICE",
            &format!("检测到重复的 UCI device 定义 '{name}'，请先清理重复节"),
            request_id,
        )),
    }
}

fn collect_mgmt_path_devices(
    doc: &crate::wan_mode::UciDocument,
    mgmt_br: &str,
    lan_raw_dev: &str,
) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    let mut stack = vec![mgmt_br.to_string(), lan_raw_dev.to_string()];
    while let Some(cur) = stack.pop() {
        if cur.is_empty() || !deps.insert(cur.clone()) {
            continue;
        }
        if let Some((parent, _)) = split_valid_vlan_suffix(&cur) {
            stack.push(parent.to_string());
        }
        for sec in &doc.sections {
            let matches_dev = sec.stype == "device" && sec.get_option("name") == Some(cur.as_str());
            let matches_bv =
                sec.stype == "bridge-vlan" && sec.get_option("device") == Some(cur.as_str());
            if matches_dev {
                if let Some(ifn) = sec.get_option("ifname").filter(|s| !s.is_empty()) {
                    stack.push(ifn.to_string());
                }
            }
            if matches_dev || matches_bv {
                for p in sec.get_list("ports") {
                    stack.push(port_base(&p).to_string());
                }
            }
        }
    }
    deps
}

pub(super) fn is_wired_lan_port(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    mgmt_br: &str,
    port: &str,
    check_sysfs: bool,
) -> bool {
    let base = port_base(port);
    if base.is_empty() || base.contains('.') || matches!(base, "lo" | "pon" | "wan" | "zx201_conduit") {
        return false;
    }
    if is_pon_or_fttr(base, "") || is_wireless_netdev(sysroot, base) || is_pppoe_netdev(base)
        || is_virtual_port_name(base) || (base == "eth0" && has_zx201_conduit(doc, sysroot))
        || is_iptv_owned_port(doc, sysroot, base) || is_active_eth_wan_port(doc, base)
        || find_bridge_owning_port_except(doc, base, Some(mgmt_br)).is_some()
    {
        return false;
    }
    if doc.sections.iter().any(|s| s.stype == "device" && s.get_option("name") == Some(base)
        && matches!(s.get_option("type"), Some("bridge" | "8021q" | "8021ad" | "macvlan")))
    {
        return false;
    }
    if !check_sysfs { return true; }
    let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{base}"));
    net_dir.exists() && !net_dir.join("wireless").exists() && !net_dir.join("bridge").exists()
        && !resolve_in_sysroot(sysroot, &format!("/sys/devices/virtual/net/{base}")).exists()
}

/// Shared management-path validator used by device CRUD and `wan_mode.rs`.
pub(crate) fn validate_mgmt_bridge_candidate(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
) -> Result<(String, Option<String>), (u16, &'static str, String)> {
    let (mgmt_br, mgmt_vid) = resolve_mgmt_bridge_info(doc);
    let Some(br_sec) = doc
        .sections
        .iter()
        .find(|s| s.stype == "device" && s.get_option("name") == Some(mgmt_br.as_str()))
    else {
        return Err((409, "BR_LAN_MISSING", format!("候选配置缺少管理网桥 '{mgmt_br}'")));
    };
    let br_ports: BTreeSet<String> = br_sec
        .get_list("ports")
        .iter()
        .map(|p| port_base(p).to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if br_ports.is_empty() {
        return Err((
            409,
            "BR_LAN_EMPTY_PORTS",
            format!("拒绝将管理网桥 '{mgmt_br}' 端口清空"),
        ));
    }
    let check_sysfs = sysroot.is_none() || resolve_in_sysroot(sysroot, "/sys/class/net").is_dir();
    let bvs: Vec<&crate::wan_mode::UciSection> = doc
        .sections
        .iter()
        .filter(|s| s.stype == "bridge-vlan" && s.get_option("device") == Some(mgmt_br.as_str()))
        .collect();
    let vf_on = matches!(br_sec.get_option("vlan_filtering"), Some("1" | "true" | "yes" | "on"));
    let allowed: BTreeSet<String> = if let Some(ref vid) = mgmt_vid {
        let vid_bvs: Vec<_> = bvs
            .iter()
            .filter(|s| s.get_option("vlan") == Some(vid.as_str()))
            .collect();
        if vid_bvs.is_empty() {
            return Err((
                409,
                "BR_LAN_NO_WIRED_PORT",
                format!("管理接口使用 VLAN {vid}，但网桥 '{mgmt_br}' 缺失对应 bridge-vlan 表项"),
            ));
        }
        let vp: BTreeSet<String> = vid_bvs
            .into_iter()
            .flat_map(|s| s.get_list("ports"))
            .map(|p| port_base(&p).to_string())
            .collect();
        br_ports.intersection(&vp).cloned().collect()
    } else if vf_on && !bvs.is_empty() {
        let vp: BTreeSet<String> = bvs
            .into_iter()
            .flat_map(|s| s.get_list("ports"))
            .map(|p| port_base(&p).to_string())
            .collect();
        br_ports.intersection(&vp).cloned().collect()
    } else {
        br_ports
    };
    if !allowed
        .iter()
        .any(|p| is_wired_lan_port(doc, sysroot, &mgmt_br, p, check_sysfs))
    {
        return Err((
            409,
            "BR_LAN_NO_WIRED_PORT",
            format!("管理网桥 '{mgmt_br}' 至少需要保留一个有效有线 LAN 口"),
        ));
    }
    Ok((mgmt_br, mgmt_vid))
}

fn device_exists_in_env(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    name: &str,
    check_sysfs: bool,
) -> bool {
    doc.sections
        .iter()
        .any(|s| s.stype == "device" && s.get_option("name") == Some(name))
        || (check_sysfs && resolve_in_sysroot(sysroot, &format!("/sys/class/net/{name}")).exists())
}

fn has_device_cycle(
    doc: &crate::wan_mode::UciDocument,
    candidate_name: &str,
    candidate_deps: &[String],
) -> bool {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sec in &doc.sections {
        if sec.stype != "device" {
            continue;
        }
        let Some(nm) = sec.get_option("name").filter(|s| !s.is_empty() && *s != candidate_name) else {
            continue;
        };
        let mut deps: Vec<String> = sec
            .get_list("ports")
            .into_iter()
            .map(|p| port_base(&p).to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(ifn) = sec.get_option("ifname").filter(|s| !s.is_empty()) {
            deps.push(ifn.to_string());
        }
        adj.insert(nm.to_string(), deps);
    }
    let mut stack = candidate_deps.to_vec();
    let mut visited = BTreeSet::new();
    while let Some(cur) = stack.pop() {
        if cur == candidate_name {
            return true;
        }
        if visited.insert(cur.clone()) {
            if let Some(nexts) = adj.get(&cur) {
                stack.extend(nexts.iter().cloned());
            }
        }
    }
    false
}

fn find_bridge_owning_port_except(
    doc: &crate::wan_mode::UciDocument,
    port: &str,
    skip_bridge_name: Option<&str>,
) -> Option<String> {
    let excluded: [&str; 1];
    let excl_slice: &[&str] = match skip_bridge_name {
        Some(s) => {
            excluded = [s];
            &excluded
        }
        None => &[],
    };
    ports_occupied_by_other_bridges(doc, excl_slice).remove(port)
}

fn find_bridge_owning_port(
    doc: &crate::wan_mode::UciDocument,
    port: &str,
    skip_idx: Option<usize>,
) -> Option<String> {
    let skip_name = skip_idx.and_then(|i| {
        let s = &doc.sections[i];
        (s.stype == "device" && s.get_option("type") == Some("bridge"))
            .then(|| s.get_option("name"))
            .flatten()
    });
    find_bridge_owning_port_except(doc, port, skip_name)
}

/// Compatibility lock wrapper preserved for sibling modules (e.g. `wan/iptv.rs`).
#[allow(dead_code)]
pub(super) fn lock_net_write(
    sysroot: Option<&Path>,
    request_id: &str,
) -> Result<crate::wan_mode::NetworkWriteGuard, HttpResponse> {
    crate::wan_mode::lock_network_write(sysroot)
        .map_err(|e| HttpResponse::error_json(409, "NET_TX_ERROR", &e, request_id))
}

static NET_OP_SERIAL_LOCK: Mutex<()> = Mutex::new(());

/// Serialize intra-process network UCI read-modify-write sequences strictly ABOVE `infra::tx::lock_tx`
/// (`NET_OP_SERIAL_LOCK -> TX_MUTEX -> FERRO_NET_TX_LOCK`) so callers never deadlock on re-entrant
/// `FERRO_NET_TX_LOCK` acquisition.
pub(super) fn lock_net_op() -> MutexGuard<'static, ()> {
    NET_OP_SERIAL_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn collect_wan_bound_devices(
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
) -> BTreeSet<String> {
    let (fw_zones, _) = super::wan::parse_firewall_zone_map(sysroot);
    let mut stack = Vec::new();
    for sec in &doc.sections {
        if sec.stype != "interface" {
            continue;
        }
        let Some(name) = sec.name.as_deref() else {
            continue;
        };
        if matches!(name, "lan" | "loopback") {
            continue;
        }
        if matches!(sec.get_option("auto"), Some("0" | "false" | "no" | "off"))
            || matches!(sec.get_option("disabled"), Some("1" | "true" | "yes" | "on"))
        {
            continue;
        }
        let proto = sec.get_option("proto").unwrap_or("dhcp");
        if proto == "none" {
            continue;
        }
        let is_wan = name.starts_with("wan")
            || proto == "pppoe"
            || fw_zones.get(name).is_some_and(|z| z == "wan");
        if !is_wan {
            continue;
        }
        for key in ["device", "ifname"] {
            for tok in sec.get_list(key) {
                let d = port_base(&tok);
                if !d.is_empty() && !d.starts_with('@') {
                    stack.push(d.to_string());
                }
            }
        }
    }
    let mut deps = BTreeSet::new();
    while let Some(cur) = stack.pop() {
        if cur.is_empty() || !deps.insert(cur.clone()) {
            continue;
        }
        if let Some((parent, _)) = split_valid_vlan_suffix(&cur) {
            stack.push(parent.to_string());
        }
        for sec in &doc.sections {
            let matches_dev = sec.stype == "device" && sec.get_option("name") == Some(cur.as_str());
            let matches_bv =
                sec.stype == "bridge-vlan" && sec.get_option("device") == Some(cur.as_str());
            if matches_dev {
                if let Some(ifn) = sec.get_option("ifname").filter(|s| !s.is_empty()) {
                    stack.push(ifn.to_string());
                }
            }
            if matches_dev || matches_bv {
                for p in sec.get_list("ports") {
                    stack.push(port_base(&p).to_string());
                }
            }
        }
    }
    deps
}

pub(super) fn reload_network_sync() -> Result<(), String> {
    match crate::live_hw::run_cmd_capture_timeout("/etc/init.d/network", &["reload"], 10_000) {
        Ok((0, _, _)) => {
            crate::live_hw::invalidate_live_caches_for_pkg("network");
            Ok(())
        }
        Ok((code, _, stderr)) => Err(format!("network reload failed (exit {code}): {}", stderr.trim())),
        Err(e) => Err(format!("network reload failed: {e}")),
    }
}

/// Class B atomic schema-validated sync bundle for non-lockout `/etc/config/network` writes
/// (zero 90s confirm banner, zero `/tmp/ferro-net-tx`, immediate atomic rollback on reload failure).
pub(super) fn apply_network_doc_sync(
    sysroot: Option<&Path>,
    net_path: &Path,
    new_raw: &str,
    live: bool,
    should_reload: bool,
) -> Result<bool, TxError> {
    let bundle = TxBundle::new("network_core")
        .with_file(TxFileChange::uci("network", net_path, new_raw, 0))
        .with_hook(ReloadHook::Network);
    let mut reloaded = false;
    apply_sync_bundle(
        sysroot,
        &bundle,
        |files| validate_network_uci(files, sysroot),
        || {
            if live && should_reload {
                reload_network_sync()?;
                reloaded = true;
            }
            Ok(())
        },
    )?;
    Ok(reloaded)
}

#[cfg(test)]
pub(in crate::domains_net) fn apply_network_doc_atomic(
    sysroot: Option<&Path>,
    net_path: &Path,
    _orig_raw: &str,
    new_raw: &str,
    live: bool,
    _tx_id: Option<&str>,
) -> Result<bool, String> {
    apply_network_doc_sync(sysroot, net_path, new_raw, live, live).map_err(|e| e.message)
}

/// Class A 90s auto-rollback transaction via `crate::infra::tx::commit_timed_tx`.
pub(super) fn commit_mgmt_network_tx(
    sysroot: Option<&Path>,
    net_path: &Path,
    _orig_raw: &str,
    new_raw: &str,
    live: bool,
    request_id: &str,
) -> Result<TxCommitResult, HttpResponse> {
    let bundle = TxBundle::new("network_core")
        .with_file(TxFileChange::uci("network", net_path, new_raw, 0))
        .with_hook(ReloadHook::Network)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });
    commit_timed_tx(
        sysroot,
        &bundle,
        |files| validate_network_uci(files, sysroot),
        || {
            crate::wan_mode::schedule_live_network_reload(live);
            Ok(())
        },
    )
    .map_err(|err| err.to_http_response(request_id))
}

fn apply_device_fields(sec: &mut crate::wan_mode::UciSection, dev_type: &str, f: &StrictDeviceFields) {
    let set_bool = |s: &mut crate::wan_mode::UciSection, k: &str, v: Option<bool>| {
        if let Some(b) = v {
            s.set_option(k, if b { "1" } else { "0" });
        }
    };
    let set_u64 = |s: &mut crate::wan_mode::UciSection, k: &str, v: Option<u64>, clear: bool| {
        if let Some(n) = v {
            s.set_option(k, &n.to_string());
        } else if clear {
            s.delete_option(k);
        }
    };
    if dev_type == "bridge" {
        if let Some(ref ports) = f.ports {
            if ports.is_empty() {
                sec.delete_option("ports");
            } else {
                sec.set_list("ports", ports);
            }
        }
        set_bool(sec, "stp", f.stp);
        set_bool(sec, "igmp_snooping", f.igmp_snooping);
        set_bool(sec, "multicast_querier", f.multicast_querier);
        set_bool(sec, "bridge_empty", f.bridge_empty);
        set_bool(sec, "vlan_filtering", f.vlan_filtering);
    } else if matches!(dev_type, "8021q" | "8021ad") {
        if let Some(ref ifn) = f.ifname {
            sec.set_option("ifname", ifn);
        }
        if let Some(vid) = f.vid {
            sec.set_option("vid", &vid.to_string());
        }
    } else if dev_type == "macvlan" {
        if let Some(ref ifn) = f.ifname {
            sec.set_option("ifname", ifn);
        }
        if let Some(ref mode) = f.mode {
            sec.set_option("mode", mode);
        }
    }
    set_u64(sec, "mtu", f.mtu, f.mtu_clear);
    set_u64(sec, "mtu6", f.mtu6, f.mtu6_clear);
    set_u64(sec, "txqueuelen", f.txqueuelen, f.txqueuelen_clear);
    if let Some(ref mac) = f.macaddr {
        sec.set_option("macaddr", mac);
    } else if f.macaddr_clear {
        sec.delete_option("macaddr");
    }
    set_bool(sec, "ipv6", f.ipv6);
}

#[derive(Default)]
struct StrictDeviceFields {
    mtu: Option<u64>,
    mtu_clear: bool,
    mtu6: Option<u64>,
    mtu6_clear: bool,
    txqueuelen: Option<u64>,
    txqueuelen_clear: bool,
    macaddr: Option<String>,
    macaddr_clear: bool,
    ipv6: Option<bool>,
    ports: Option<Vec<String>>,
    stp: Option<bool>,
    igmp_snooping: Option<bool>,
    multicast_querier: Option<bool>,
    bridge_empty: Option<bool>,
    vlan_filtering: Option<bool>,
    ifname: Option<String>,
    vid: Option<u64>,
    mode: Option<String>,
}

fn parse_strict_opt_u64(
    obj: &BTreeMap<String, zte_ota::json::JsonValue>,
    key: &str,
) -> Result<(Option<u64>, bool), String> {
    let Some(v) = obj.get(key) else {
        return Ok((None, false));
    };
    if v.is_null() {
        return Ok((None, true));
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if t.is_empty() {
            return Ok((None, true));
        }
        if !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{key} must be an unsigned integer"));
        }
        return t
            .parse::<u64>()
            .map(|n| (Some(n), false))
            .map_err(|_| format!("{key} is out of range"));
    }
    match v.as_u64() {
        Some(n) => Ok((Some(n), false)),
        None => Err(format!("{key} must be an unsigned integer")),
    }
}

fn parse_strict_opt_bool(
    obj: &BTreeMap<String, zte_ota::json::JsonValue>,
    key: &str,
) -> Result<Option<bool>, String> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    v.as_bool()
        .map(Some)
        .ok_or_else(|| format!("{key} must be a boolean"))
}

fn parse_strict_device_fields(
    body: &str,
    dev_type: &str,
    request_id: &str,
) -> Result<StrictDeviceFields, HttpResponse> {
    let bad = |msg: String| HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
    let parsed = zte_ota::json::parse_json(body).map_err(|e| bad(format!("invalid JSON: {e}")))?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| bad("request body must be a JSON object".into()))?;
    let (is_bridge, is_vlan, is_macvlan) = (
        dev_type == "bridge",
        matches!(dev_type, "8021q" | "8021ad"),
        dev_type == "macvlan",
    );
    for k in ["ports", "stp", "igmp_snooping", "multicast_querier", "bridge_empty", "vlan_filtering"] {
        if obj.contains_key(k) && !is_bridge {
            return Err(bad(format!("field '{k}' is only allowed for bridge devices")));
        }
    }
    if obj.contains_key("ifname") && !is_vlan && !is_macvlan {
        return Err(bad("field 'ifname' is only allowed for 8021q/8021ad/macvlan devices".into()));
    }
    if obj.contains_key("vid") && !is_vlan {
        return Err(bad("field 'vid' is only allowed for 8021q/8021ad devices".into()));
    }
    if obj.contains_key("mode") && !is_macvlan {
        return Err(bad("field 'mode' is only allowed for macvlan devices".into()));
    }
    let parse_range = |k: &str, min: u64, max: u64| -> Result<(Option<u64>, bool), HttpResponse> {
        let (v, clr) = parse_strict_opt_u64(obj, k).map_err(bad)?;
        if v.is_some_and(|n| !(min..=max).contains(&n)) {
            return Err(bad(format!("{k} must be within {min}..={max}")));
        }
        Ok((v, clr))
    };
    let (mtu, mtu_clear) = parse_range("mtu", 576, 9000)?;
    let (mtu6, mtu6_clear) = parse_range("mtu6", 1280, 9000)?;
    let (txqueuelen, txqueuelen_clear) = parse_range("txqueuelen", 0, 65_536)?;
    let mut f = StrictDeviceFields { mtu, mtu_clear, mtu6, mtu6_clear, txqueuelen, txqueuelen_clear, ..Default::default() };
    if let Some(v) = obj.get("macaddr") {
        let mac = if v.is_null() {
            ""
        } else {
            v.as_str().ok_or_else(|| bad("macaddr must be a string".into()))?.trim()
        };
        if mac.is_empty() {
            f.macaddr_clear = true;
        } else if !is_valid_mac_or_empty(mac) {
            return Err(bad("invalid device macaddr".into()));
        } else {
            f.macaddr = Some(mac.to_string());
        }
    }
    f.ipv6 = parse_strict_opt_bool(obj, "ipv6").map_err(bad)?;
    if is_bridge {
        if let Some(pv) = obj.get("ports") {
            f.ports = Some(if let Some(arr) = pv.as_array() {
                arr.iter()
                    .map(|item| item.as_str().map(str::to_string).ok_or_else(|| bad("ports elements must be strings".into())))
                    .collect::<Result<Vec<_>, _>>()?
            } else if let Some(s) = pv.as_str() {
                s.split_ascii_whitespace().map(str::to_string).collect()
            } else {
                return Err(bad("ports must be an array of strings or whitespace-separated string".into()));
            });
        }
        f.stp = parse_strict_opt_bool(obj, "stp").map_err(bad)?;
        f.igmp_snooping = parse_strict_opt_bool(obj, "igmp_snooping").map_err(bad)?;
        f.multicast_querier = parse_strict_opt_bool(obj, "multicast_querier").map_err(bad)?;
        f.bridge_empty = parse_strict_opt_bool(obj, "bridge_empty").map_err(bad)?;
        f.vlan_filtering = parse_strict_opt_bool(obj, "vlan_filtering").map_err(bad)?;
    }
    if is_vlan || is_macvlan {
        if let Some(v) = obj.get("ifname") {
            f.ifname = Some(v.as_str().ok_or_else(|| bad("ifname must be a string".into()))?.to_string());
        }
    }
    if is_vlan {
        let (vid, clr) = parse_strict_opt_u64(obj, "vid").map_err(bad)?;
        if clr {
            return Err(bad("vid must be within 1..=4094".into()));
        }
        f.vid = vid;
    }
    if is_macvlan {
        if let Some(v) = obj.get("mode") {
            f.mode = Some(v.as_str().ok_or_else(|| bad("mode must be a string".into()))?.to_string());
        }
    }
    Ok(f)
}

fn validate_bridge_ports_for_device(
    name: &str,
    ports: &[String],
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    skip_idx: Option<usize>,
    existing_ports: &[String],
    check_sysfs: bool,
    request_id: &str,
) -> Result<(), HttpResponse> {
    let (mgmt_br, _) = resolve_mgmt_bridge_info(doc);
    if name == mgmt_br && ports.is_empty() {
        return Err(HttpResponse::error_json(
            409,
            "BR_LAN_EMPTY_PORTS",
            "拒绝将管理网桥端口清空（空 ports 会导致全部 LAN 管理口失联）",
            request_id,
        ));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for p in ports {
        if !is_valid_device_name_strict(p) {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!("invalid bridge port name '{p}'"),
                request_id,
            ));
        }
        if p == name {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "bridge cannot include itself as a port",
                request_id,
            ));
        }
        if !seen.insert(p.as_str()) {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!("duplicate bridge port '{p}'"),
                request_id,
            ));
        }
        let already_in_this = existing_ports.iter().any(|e| e == p);
        if is_wireless_netdev(sysroot, p) {
            return Err(HttpResponse::error_json(
                409,
                "PROTECTED_PORT",
                &format!("动态无线接口 '{p}' 禁止写入有线网桥 ports"),
                request_id,
            ));
        }
        if let Some(owner) = find_bridge_owning_port(doc, p, skip_idx) {
            return Err(HttpResponse::error_json(
                409,
                "PORT_IN_USE",
                &format!("端口 '{p}' 已被网桥 '{owner}' 占用，禁止跨桥抢口"),
                request_id,
            ));
        }
        if !already_in_this {
            let port_sec_name = doc
                .sections
                .iter()
                .find(|s| s.stype == "device" && s.get_option("name") == Some(p.as_str()))
                .and_then(|s| s.name.as_deref());
            if is_system_managed_iface(doc, sysroot, p, port_sec_name) {
                return Err(HttpResponse::error_json(
                    409,
                    "PROTECTED_PORT",
                    &format!("受管端口 '{p}' 禁止加入网桥 '{name}'"),
                    request_id,
                ));
            }
        }
        if check_sysfs && !device_exists_in_env(doc, sysroot, p, true) {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!("bridge member port '{p}' does not exist"),
                request_id,
            ));
        }
    }
    for ep in existing_ports {
        let ep_base = port_base(ep);
        if ports.iter().any(|p| port_base(p) == ep_base) {
            continue;
        }
        let ep_sec_name = doc
            .sections
            .iter()
            .find(|s| s.stype == "device" && s.get_option("name") == Some(ep_base))
            .and_then(|s| s.name.as_deref());
        if is_system_managed_iface(doc, sysroot, ep_base, ep_sec_name) {
            return Err(HttpResponse::error_json(
                409,
                "PROTECTED_PORT",
                &format!("受管端口 '{ep_base}' 禁止从网桥 '{name}' 移除"),
                request_id,
            ));
        }
    }
    if has_device_cycle(doc, name, ports) {
        return Err(HttpResponse::error_json(
            409,
            "DEVICE_CYCLE",
            "设备拓扑存在循环依赖",
            request_id,
        ));
    }
    Ok(())
}

fn validate_vlan_or_macvlan_parent(
    name: &str,
    dev_type: &str,
    ifname: &str,
    vid_opt: Option<u64>,
    mode_opt: Option<&str>,
    doc: &crate::wan_mode::UciDocument,
    sysroot: Option<&Path>,
    skip_idx: Option<usize>,
    check_sysfs: bool,
    request_id: &str,
) -> Result<(), HttpResponse> {
    if !is_valid_device_name_strict(ifname) {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "missing or invalid parent device ifname",
            request_id,
        ));
    }
    if ifname == name {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "parent device ifname cannot reference itself",
            request_id,
        ));
    }
    if !device_exists_in_env(doc, sysroot, ifname, check_sysfs) {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("parent device '{ifname}' does not exist"),
            request_id,
        ));
    }
    let parent_sec_name = doc
        .sections
        .iter()
        .find(|s| s.stype == "device" && s.get_option("name") == Some(ifname))
        .and_then(|s| s.name.as_deref());
    let parent_allowed = if dev_type == "macvlan" {
        is_allowed_macvlan_parent(doc, sysroot, ifname, parent_sec_name)
    } else {
        !is_system_managed_iface(doc, sysroot, ifname, parent_sec_name)
    };
    if !parent_allowed {
        return Err(HttpResponse::error_json(
            409,
            "PROTECTED_DEVICE",
            &format!("受管父设备 '{ifname}' 禁止作为虚拟设备父接口"),
            request_id,
        ));
    }
    if has_device_cycle(doc, name, &[ifname.to_string()]) {
        return Err(HttpResponse::error_json(
            409,
            "DEVICE_CYCLE",
            "设备拓扑存在循环依赖",
            request_id,
        ));
    }
    if matches!(dev_type, "8021q" | "8021ad") {
        let Some(vid) = vid_opt else {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "8021q/8021ad requires vid within 1..=4094",
                request_id,
            ));
        };
        if !(1..=4094).contains(&vid) {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "vid must be within 1..=4094",
                request_id,
            ));
        }
        let reserved = detect_dsa_reserved_vids_in_sysroot(sysroot);
        if reserved.contains(&(vid as u16)) {
            return Err(HttpResponse::error_json(
                409,
                "DSA_RESERVED_VID",
                &format!("VLAN ID {vid} 为硬件 DSA 保留 VID ({reserved:?})，禁止使用"),
                request_id,
            ));
        }
        for (idx, sec) in doc.sections.iter().enumerate() {
            if skip_idx == Some(idx) || sec.stype != "device" {
                continue;
            }
            if sec.get_option("ifname") == Some(ifname)
                && sec.get_option("type") == Some(dev_type)
                && sec.get_option("vid").and_then(|v| v.parse::<u64>().ok()) == Some(vid)
            {
                return Err(HttpResponse::error_json(
                    409,
                    "DEVICE_DUPLICATE",
                    &format!("已存在相同的 ({ifname}, {dev_type}, {vid}) 设备"),
                    request_id,
                ));
            }
        }
    } else if dev_type == "macvlan" {
        let mode = mode_opt.unwrap_or("");
        if !matches!(mode, "private" | "vepa" | "bridge" | "passthru") {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "macvlan mode must be private|vepa|bridge|passthru",
                request_id,
            ));
        }
        if mode == "passthru"
            && (is_pon_parent_for_macvlan(ifname) || is_active_eth_wan_port(doc, ifname))
        {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!(
                    "macvlan mode 'passthru' 禁止绑定到 PON 或活跃 WAN 父接口 '{ifname}'（会独占 RX），请改用 bridge/vepa/private"
                ),
                request_id,
            ));
        }
    }
    Ok(())
}

pub(super) fn handle_net_tx_action(
    action: &str,
    body: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    _live: bool,
    request_id: &str,
) -> HttpResponse {
    let req_tx = extract_json_string(body, "tx_id");
    let req_kind = extract_json_string(body, "tx_kind");
    let res = if action == "confirm_tx" {
        confirm_tx(sysroot, req_tx.as_deref(), req_kind.as_deref())
    } else {
        rollback_tx(sysroot, req_tx.as_deref(), req_kind.as_deref())
    };
    match res {
        Ok(act) => {
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                if action == "confirm_tx" {
                    format!("network tx '{}' confirmed", act.tx_id)
                } else {
                    format!("network tx '{}' rolled back", act.tx_id)
                },
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_str("action", action);
            w.kv_str("tx_kind", &act.tx_kind);
            w.kv_str("tx_id", &act.tx_id);
            w.kv_str("net_tx_id", &act.tx_id);
            w.kv_str("status", &act.phase);
            w.kv_str("phase", &act.phase);
            w.kv_str("state", &act.phase);
            w.kv_bool("pending", false);
            w.kv_bool("confirm_required", false);
            w.kv_bool("confirmation_required", false);
            w.kv_bool("confirmed", action == "confirm_tx");
            w.kv_bool("rolled_back", action == "rollback_tx");
            w.key_arr("domains");
            for d in &act.domains {
                w.val_str(d);
            }
            w.end_arr();
            if let Some(ref detail) = act.detail {
                w.kv_str("detail", detail);
            }
            w.key_obj("tx");
            w.kv_str("id", &act.tx_id);
            w.kv_str("tx_id", &act.tx_id);
            w.kv_str("kind", &act.tx_kind);
            w.kv_str("tx_kind", &act.tx_kind);
            if let Some(first) = act.domains.first() {
                w.kv_str("domain", first);
            } else {
                w.kv_null("domain");
            }
            w.key_arr("domains");
            for d in &act.domains {
                w.val_str(d);
            }
            w.end_arr();
            w.kv_str("status", &act.phase);
            w.kv_str("phase", &act.phase);
            w.kv_str("state", &act.phase);
            w.kv_bool("pending", false);
            w.kv_u64("deadline_remaining_s", 0);
            w.kv_u64("remaining_secs", 0);
            w.kv_u64("rollback_timeout_s", DEFAULT_TX_TIMEOUT_SECS);
            w.end_obj();
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(err) => err.to_http_response(request_id),
    }
}

pub(super) fn handle_create_device(
    body: &str,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    live: bool,
    request_id: &str,
) -> HttpResponse {
    let name = extract_json_string(body, "name").unwrap_or_default();
    if !is_valid_device_name_strict(&name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "invalid device name (max 15 bytes, no @/path/whitespace/reserved names)",
            request_id,
        );
    }
    let Some(dev_type) = extract_json_string(body, "type").filter(|s| !s.is_empty()) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "create_device requires explicit type: bridge|8021q|8021ad|macvlan",
            request_id,
        );
    };
    if !matches!(dev_type.as_str(), "bridge" | "8021q" | "8021ad" | "macvlan") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "create_device type must be bridge|8021q|8021ad|macvlan",
            request_id,
        );
    }
    let f = match parse_strict_device_fields(body, &dev_type, request_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let _op_guard = lock_net_op();
    let use_uci = live || sysroot.is_some();
    let net_path = crate::wan_mode::network_uci_path(sysroot);
    let (_orig_raw, mut doc) = if use_uci {
        match crate::wan_mode::read_network_uci_strict(&net_path) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
        }
    } else {
        (String::new(), crate::wan_mode::UciDocument::default())
    };
    if use_uci {
        if let Err(resp) = find_device_section_unique(&doc, &name, request_id) {
            return resp;
        }
        if let Some(r) = protected_device_reason(&name, None, &doc, sysroot, true) {
            return HttpResponse::error_json(409, "PROTECTED_DEVICE", &r, request_id);
        }
        if device_exists_in_env(&doc, sysroot, &name, true) {
            return HttpResponse::error_json(
                409,
                "DEVICE_EXISTS",
                &format!("设备 '{name}' 已存在"),
                request_id,
            );
        }
    }
    if dev_type == "bridge" {
        let ports = f.ports.clone().unwrap_or_default();
        if ports.is_empty() && !f.bridge_empty.unwrap_or(false) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "bridge requires ports or bridge_empty=true",
                request_id,
            );
        }
        if let Err(resp) = validate_bridge_ports_for_device(
            &name,
            &ports,
            &doc,
            sysroot,
            None,
            &[],
            use_uci,
            request_id,
        ) {
            return resp;
        }
    } else if let Err(resp) = validate_vlan_or_macvlan_parent(
        &name,
        &dev_type,
        f.ifname.as_deref().unwrap_or(""),
        f.vid,
        f.mode.as_deref(),
        &doc,
        sysroot,
        None,
        use_uci,
        request_id,
    ) {
        return resp;
    }

    let mut applied_live = false;
    let mut dev_state = "configured_idle";
    if use_uci {
        let mut sec = crate::wan_mode::UciSection::new_anon("device");
        sec.set_option("name", &name);
        sec.set_option("type", &dev_type);
        apply_device_fields(&mut sec, &dev_type, &f);
        let bound_refs = collect_device_references(&doc, &name, None);
        doc.sections.push(sec);
        let new_raw = doc.render();
        match apply_network_doc_sync(sysroot, &net_path, &new_raw, live, !bound_refs.is_empty()) {
            Ok(reloaded) => {
                if !bound_refs.is_empty() {
                    dev_state = if reloaded { "reloaded" } else { "staged" };
                    applied_live = reloaded;
                }
            }
            Err(err) => return err.to_http_response(request_id),
        }
    } else {
        let path = tx_state_dir.join("wan_devices.tsv");
        let mut rows = load_tsv_rows(&path);
        if rows.iter().any(|r| r.first().map(String::as_str) == Some(name.as_str())) {
            return HttpResponse::error_json(
                409,
                "DEVICE_EXISTS",
                &format!("设备 '{name}' 已存在"),
                request_id,
            );
        }
        rows.push(vec![
            name.clone(),
            dev_type.clone(),
            f.ports.as_ref().map(|p| p.join(" ")).unwrap_or_default(),
            f.mtu.map(|m| m.to_string()).unwrap_or_default(),
        ]);
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("device '{name}' ({dev_type}) state={dev_state}"),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_str("type", &dev_type);
    w.kv_str("action", "create_device");
    w.kv_str("state", dev_state);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub(super) fn handle_save_device(
    body: &str,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    live: bool,
    request_id: &str,
) -> HttpResponse {
    let name = extract_json_string(body, "name").unwrap_or_default();
    if !is_valid_device_name_strict(&name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "missing or invalid device name",
            request_id,
        );
    }
    let req_type = extract_json_string(body, "type").filter(|s| !s.is_empty());
    if let Some(ref t) = req_type {
        if !matches!(t.as_str(), "bridge" | "8021q" | "8021ad" | "macvlan" | "device" | "netdev") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid device type",
                request_id,
            );
        }
    }
    let req_sec = extract_json_string(body, "section").filter(|s| !s.trim().is_empty());
    if let Some(ref s) = req_sec {
        if !is_valid_uci_ref(s) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid device section reference",
                request_id,
            );
        }
    }

    let _op_guard = lock_net_op();
    let use_uci = live || sysroot.is_some();
    let net_path = crate::wan_mode::network_uci_path(sysroot);
    let (orig_raw, mut doc) = if use_uci {
        match crate::wan_mode::read_network_uci_strict(&net_path) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
        }
    } else {
        (String::new(), crate::wan_mode::UciDocument::default())
    };
    let existing_idx = match find_device_section_unique(&doc, &name, request_id) {
        Ok(i) => i,
        Err(resp) => return resp,
    };

    if use_uci {
        // Verify client-supplied `section` strictly against server-resolved target (never trust blindly!)
        if let Some(ref client_sec) = req_sec {
            let Some(idx) = existing_idx else {
                return HttpResponse::error_json(
                    409,
                    "SECTION_MISMATCH",
                    "指定设备不存在 UCI section，禁止按客户端 section 盲写",
                    request_id,
                );
            };
            let real_ref = doc.canonical_ref(idx);
            if client_sec != &real_ref {
                return HttpResponse::error_json(
                    409,
                    "SECTION_MISMATCH",
                    &format!(
                        "设备 '{name}' 的实际 section 为 '{real_ref}'，与请求 '{client_sec}' 不一致"
                    ),
                    request_id,
                );
            }
        }
        let sec_name_opt = existing_idx.and_then(|i| doc.sections[i].name.as_deref());
        if let Some(r) = protected_device_reason(&name, sec_name_opt, &doc, sysroot, false) {
            return HttpResponse::error_json(409, "PROTECTED_DEVICE", &r, request_id);
        }
    }

    let mut implicit_vlan: Option<(String, u64)> = None;
    let existing_type = existing_idx
        .and_then(|i| doc.sections[i].get_option("type"))
        .map(|s| s.to_string());
    let effective_type = if let Some(ref et) = existing_type {
        if let Some(ref rt) = req_type {
            if rt != et {
                return HttpResponse::error_json(
                    409,
                    "DEVICE_TYPE_IMMUTABLE",
                    &format!("禁止通过编辑改变设备类型 ({et} -> {rt})"),
                    request_id,
                );
            }
        }
        et.clone()
    } else if existing_idx.is_some() {
        if let Some(ref rt) = req_type {
            if !matches!(rt.as_str(), "device" | "netdev") {
                return HttpResponse::error_json(
                    409,
                    "DEVICE_TYPE_IMMUTABLE",
                    &format!("禁止通过编辑改变物理设备类型为 '{rt}'"),
                    request_id,
                );
            }
        }
        "device".to_string()
    } else if use_uci {
        if !resolve_in_sysroot(sysroot, &format!("/sys/class/net/{name}")).exists() {
            return HttpResponse::error_json(
                404,
                "DEVICE_NOT_FOUND",
                "设备不存在，新建虚拟设备请使用 create_device 并显式指定 type",
                request_id,
            );
        }
        let (kernel_type, kernel_parent, kernel_vid) = detect_kernel_device_type(sysroot, &name);
        let is_implicit_vlan = matches!(kernel_type, "8021q" | "8021ad")
            && matches!(req_type.as_deref(), Some("8021q" | "8021ad") | None);
        if is_implicit_vlan {
            implicit_vlan = kernel_vid.map(|vid| (kernel_parent, vid));
            req_type.unwrap_or_else(|| kernel_type.to_string())
        } else {
            if let Some(ref rt) = req_type {
                if !matches!(rt.as_str(), "device" | "netdev") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "新建虚拟设备请使用 create_device",
                        request_id,
                    );
                }
            }
            "device".to_string()
        }
    } else {
        req_type.unwrap_or_else(|| "device".to_string())
    };

    let f = match parse_strict_device_fields(body, &effective_type, request_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let (mgmt_br, _) = resolve_mgmt_bridge_info(&doc);
    if let Some(vf) = f.vlan_filtering {
        if vf && name == mgmt_br {
            let cur_vf = existing_idx
                .and_then(|i| doc.sections[i].get_option("vlan_filtering"))
                .is_some_and(|v| matches!(v, "1" | "true" | "yes" | "on"));
            if !cur_vf {
                return HttpResponse::error_json(
                    409,
                    "VLAN_FILTERING_BLOCKED",
                    "未实现完整 bridge-vlan 表编辑与管理 VLAN 校验前，禁止直接开启管理桥 vlan_filtering",
                    request_id,
                );
            }
        }
    }

    let existing_ports = existing_idx
        .map(|i| doc.sections[i].get_list("ports"))
        .unwrap_or_default();
    if let Some(ref ports) = f.ports {
        if let Err(resp) = validate_bridge_ports_for_device(
            &name,
            ports,
            &doc,
            sysroot,
            existing_idx,
            &existing_ports,
            use_uci,
            request_id,
        ) {
            return resp;
        }
    }

    if matches!(effective_type.as_str(), "8021q" | "8021ad" | "macvlan")
        && (implicit_vlan.is_some() || f.ifname.is_some() || f.vid.is_some() || f.mode.is_some())
    {
        let eff_ifn = f
            .ifname
            .as_deref()
            .or_else(|| existing_idx.and_then(|i| doc.sections[i].get_option("ifname")))
            .or_else(|| implicit_vlan.as_ref().map(|(p, _)| p.as_str()))
            .unwrap_or("");
        let eff_vid = f
            .vid
            .or_else(|| {
                existing_idx
                    .and_then(|i| doc.sections[i].get_option("vid"))
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .or_else(|| implicit_vlan.as_ref().map(|(_, v)| *v));
        let eff_mode = f
            .mode
            .as_deref()
            .or_else(|| existing_idx.and_then(|i| doc.sections[i].get_option("mode")));
        if let Err(resp) = validate_vlan_or_macvlan_parent(
            &name,
            &effective_type,
            eff_ifn,
            eff_vid,
            eff_mode,
            &doc,
            sysroot,
            existing_idx,
            use_uci,
            request_id,
        ) {
            return resp;
        }
    }

    let lan_raw_dev = doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
        .and_then(|s| {
            s.get_option("device")
                .filter(|v| !v.trim().is_empty())
                .or_else(|| s.get_option("ifname").filter(|v| !v.trim().is_empty()))
        })
        .and_then(|raw| raw.split_ascii_whitespace().next())
        .unwrap_or("br-lan")
        .to_string();
    let mgmt_deps = collect_mgmt_path_devices(&doc, &mgmt_br, &lan_raw_dev);
    let wan_deps = collect_wan_bound_devices(&doc, sysroot);
    let touches_mgmt_path = use_uci && mgmt_deps.contains(&name);
    let touches_wan_device = use_uci && wan_deps.contains(&name);
    let requires_timed_tx = touches_mgmt_path || touches_wan_device;
    let mut applied_live = false;
    let mut dev_state = "configured_idle";
    let mut tx_commit: Option<TxCommitResult> = None;

    if use_uci {
        let target_idx = if let Some(i) = existing_idx {
            i
        } else {
            let mut sec = crate::wan_mode::UciSection::new_anon("device");
            sec.set_option("name", &name);
            if let Some((ref parent, vid)) = implicit_vlan {
                sec.set_option("type", &effective_type);
                sec.set_option("ifname", parent);
                sec.set_option("vid", &vid.to_string());
            }
            doc.sections.push(sec);
            doc.sections.len() - 1
        };
        apply_device_fields(&mut doc.sections[target_idx], &effective_type, &f);

        if touches_mgmt_path {
            if let Err((status, code, msg)) = validate_mgmt_bridge_candidate(&doc, sysroot) {
                return HttpResponse::error_json(status, code, &msg, request_id);
            }
        }

        let bound_refs = collect_device_references(&doc, &name, Some(target_idx));
        let new_raw = doc.render();
        if requires_timed_tx {
            let tx = match commit_mgmt_network_tx(
                sysroot, &net_path, &orig_raw, &new_raw, live, request_id,
            ) {
                Ok(t) => t,
                Err(resp) => return resp,
            };
            dev_state = "pending_confirm";
            tx_commit = Some(tx);
        } else {
            match apply_network_doc_sync(sysroot, &net_path, &new_raw, live, !bound_refs.is_empty()) {
                Ok(reloaded) => {
                    if !bound_refs.is_empty() {
                        dev_state = if reloaded { "reloaded" } else { "staged" };
                        applied_live = reloaded;
                    }
                }
                Err(err) => return err.to_http_response(request_id),
            }
        }
    } else {
        let path = tx_state_dir.join("wan_devices.tsv");
        let mut rows = load_tsv_rows(&path);
        rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
        let ports_joined = f.ports.as_ref().map(|p| p.join(" ")).unwrap_or_default();
        rows.push(vec![
            name.clone(),
            effective_type.clone(),
            ports_joined,
            f.mtu.map(|m| m.to_string()).unwrap_or_default(),
        ]);
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("device '{name}' state={dev_state}"),
    );
    if tx_commit.is_some() {
        receipt.runtime_applied = false;
    }
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_str("type", &effective_type);
    w.kv_str("action", "save_device");
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    if let Some(ref t) = tx_commit {
        t.to_json_fields(&mut w);
    } else {
        w.kv_str("state", dev_state);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub(super) fn handle_delete_device(
    body: &str,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    live: bool,
    request_id: &str,
) -> HttpResponse {
    let name = extract_json_string(body, "name").unwrap_or_default();
    if !is_valid_device_name_strict(&name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "missing or invalid device name",
            request_id,
        );
    }
    let req_sec = extract_json_string(body, "section").filter(|s| !s.trim().is_empty());
    if let Some(ref s) = req_sec {
        if !is_valid_uci_ref(s) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid device section reference",
                request_id,
            );
        }
    }
    let _op_guard = lock_net_op();
    let use_uci = live || sysroot.is_some();
    let mut applied_live = false;
    if use_uci {
        let net_path = crate::wan_mode::network_uci_path(sysroot);
        let (_orig_raw, mut doc) = match crate::wan_mode::read_network_uci_strict(&net_path) {
            Ok(v) => v,
            Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
        };
        let Some(idx) = (match find_device_section_unique(&doc, &name, request_id) {
            Ok(i) => i,
            Err(resp) => return resp,
        }) else {
            if let Some(r) = protected_device_reason(&name, None, &doc, sysroot, true) {
                return HttpResponse::error_json(409, "PROTECTED_DEVICE", &r, request_id);
            }
            return HttpResponse::error_json(
                404,
                "DEVICE_NOT_FOUND",
                &format!("未找到自定义 UCI 设备 '{name}'"),
                request_id,
            );
        };
        let real_ref = doc.canonical_ref(idx);
        if let Some(ref client_sec) = req_sec {
            if client_sec != &real_ref {
                return HttpResponse::error_json(
                    409,
                    "SECTION_MISMATCH",
                    &format!(
                        "设备 '{name}' 的实际 section 为 '{real_ref}'，与请求 '{client_sec}' 不一致"
                    ),
                    request_id,
                );
            }
        }
        let sec_name_opt = doc.sections[idx].name.as_deref();
        if let Some(r) = protected_device_reason(&name, sec_name_opt, &doc, sysroot, true) {
            return HttpResponse::error_json(409, "PROTECTED_DEVICE", &r, request_id);
        }
        let refs = collect_device_references(&doc, &name, Some(idx));
        if !refs.is_empty() {
            let mut dw = JsonWriter::with_capacity(256);
            dw.begin_obj();
            dw.key_arr("references");
            for r in &refs {
                dw.val_str(r);
            }
            dw.end_arr();
            dw.end_obj();
            return HttpResponse::error_json_with_details(
                409,
                "DEVICE_IN_USE",
                "设备仍被逻辑接口或其他设备引用",
                request_id,
                &dw.into_string(),
            );
        }
        // Delete ONLY the UCI `config device` section (never run `ip link del`).
        doc.remove_section_at(idx);
        let new_raw = doc.render();
        match apply_network_doc_sync(sysroot, &net_path, &new_raw, live, live) {
            Ok(al) => applied_live = al,
            Err(err) => return err.to_http_response(request_id),
        }
    } else {
        let path = tx_state_dir.join("wan_devices.tsv");
        let mut rows = load_tsv_rows(&path);
        let before = rows.len();
        rows.retain(|r| r.first().map(String::as_str) != Some(name.as_str()));
        if rows.len() == before {
            return HttpResponse::error_json(
                404,
                "DEVICE_NOT_FOUND",
                &format!("未找到设备 '{name}'"),
                request_id,
            );
        }
        if let Err(e) = save_tsv_rows(&path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!(
            "device '{name}' deleted from UCI network{}",
            if applied_live { " and reloaded" } else { "" }
        ),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", &name);
    w.kv_str("action", "delete_device");
    w.kv_bool("deleted", true);
    w.kv_bool("applied_live", applied_live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::super::shared::test_support::{make_req, resp_body, temp_dir};
    use super::super::wan::{handle_wan_interfaces_get, handle_wan_interfaces_set_with_sysroot};
    use super::super::wireless::{
        classify_set_mlo_reply, handle_wireless_ssids_get, is_managed_mlo_iface,
        plan_wireless_roaming_uci_ops, render_set_mlo_accepted_response,
        select_primary_ap_for_radio, try_lock_wifi_write, WirelessUciOp,
    };
    use super::*;

    #[test]
    fn device_crud_topology_guards_and_ssid_roles() {
        let dir = temp_dir("dev_crud_roles");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/lan1")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/lan4")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/lan3")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/eth0")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/br-lan.100")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/br-lan/brif/lan1")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/br-lan/brif/phy0.0-ap0")).unwrap();
        fs::create_dir_all(sys.join("sys/bus/mdio_bus/drivers/rtl8372n/mdio:00")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        let net_cfg = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'
\tlist ports 'fttr0'
\toption vlan_filtering '0'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'zx201_conduit'
\toption device 'eth0'
\toption proto 'none'
";
        let net_path = sys.join("etc/config/network");
        fs::write(&net_path, net_cfg).unwrap();

        // 1. GET classifies br-lan.100 as 8021q (NOT bridge), separates configured_ports & runtime_ports
        let get_b = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
        assert!(get_b.contains(r#""name":"br-lan.100","type":"8021q","ifname":"br-lan","vid":100"#), "{get_b}");
        assert!(get_b.contains(r#""configured_ports":["lan1","lan2","fttr0"]"#), "{get_b}");
        assert!(get_b.contains(r#""runtime_ports":["lan1","phy0.0-ap0"]"#), "{get_b}");
        assert!(get_b.contains(r#""name":"br-lan""#) && get_b.contains(r#""can_delete":false"#), "{get_b}");

        // 2. Reject invalid names, missing type, protected devices, and DSA reserved VIDs (59..=62)
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"br-too-long-name-16","type":"bridge","bridge_empty":true}"#), Some(&sys), &tx, &board, "d1").status, 400);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"bad@dev","type":"bridge","bridge_empty":true}"#), Some(&sys), &tx, &board, "d2").status, 400);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"br-iot"}"#), Some(&sys), &tx, &board, "d3").status, 400);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"save_device","name":"eth0","mtu":1500}"#), Some(&sys), &tx, &board, "d4").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"delete_device","name":"br-lan"}"#), Some(&sys), &tx, &board, "d5").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"save_device","name":"br-lan","vlan_filtering":true}"#), Some(&sys), &tx, &board, "d6").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"lan4.60","type":"8021q","ifname":"lan4","vid":60}"#), Some(&sys), &tx, &board, "d7").status, 409);
        // Cross-bridge port steal blocked
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"br-iot","type":"bridge","ports":["lan1"]}"#), Some(&sys), &tx, &board, "d8").status, 409);

        // 3. Create bridge, 8021q, 8021ad, macvlan cleanly + duplicate 409 + section mismatch 409 + type change 409
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"br-iot","type":"bridge","ports":["lan4"],"stp":true,"igmp_snooping":true,"multicast_querier":true}"#), Some(&sys), &tx, &board, "c1").status, 200);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"br-iot","type":"bridge","bridge_empty":true}"#), Some(&sys), &tx, &board, "c1-dup").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"lan3.100","type":"8021q","ifname":"lan3","vid":100}"#), Some(&sys), &tx, &board, "c2").status, 200);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"lan3.200","type":"8021ad","ifname":"lan3","vid":200}"#), Some(&sys), &tx, &board, "c3").status, 200);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"lan3.101","type":"8021q","ifname":"lan3","vid":100}"#), Some(&sys), &tx, &board, "c2-dup").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"mvlan0","type":"macvlan","ifname":"lan3","mode":"bridge"}"#), Some(&sys), &tx, &board, "c4").status, 200);
        // Save with wrong section or changed type rejected; valid partial save preserves stp
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"save_device","name":"br-iot","section":"@device[99]","mtu":1400}"#), Some(&sys), &tx, &board, "s-bad-sec").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"save_device","name":"br-iot","type":"macvlan"}"#), Some(&sys), &tx, &board, "s-bad-type").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"save_device","name":"br-iot","section":"@device[1]","mtu":1400}"#), Some(&sys), &tx, &board, "s-ok").status, 200);
        let saved_net = fs::read_to_string(&net_path).unwrap();
        assert!(saved_net.contains("option name 'br-iot'") && saved_net.contains("option stp '1'") && saved_net.contains("option mtu '1400'"), "{saved_net}");
        assert!(saved_net.contains("option type '8021ad'") && saved_net.contains("option mode 'bridge'"), "{saved_net}");

        // 4. Delete in-use device (lan3 referenced by lan3.100/200/mvlan0, or iot iface referencing br-iot) returns 409 DEVICE_IN_USE
        fs::write(&net_path, format!("{saved_net}\nconfig interface 'iot'\n\toption device 'br-iot'\n\toption proto 'static'\n")).unwrap();
        let in_use = handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"delete_device","name":"br-iot"}"#), Some(&sys), &tx, &board, "del-use");
        assert_eq!(in_use.status, 409);
        let in_use_b = resp_body(&in_use);
        assert!(in_use_b.contains(r#""code":"DEVICE_IN_USE""#) && in_use_b.contains("network.iot.device"), "{in_use_b}");

        // Delete unreferenced virtual devices cleanly
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"delete_device","name":"mvlan0"}"#), Some(&sys), &tx, &board, "del-mv").status, 200);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"delete_device","name":"lan3.200"}"#), Some(&sys), &tx, &board, "del-ad").status, 200);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"delete_device","name":"lan3.100"}"#), Some(&sys), &tx, &board, "del-q").status, 200);

        // 5. GET /api/wireless/ssids emits explicit `role` & `is_primary` (skips zmesh_iot_radio0, identifies managed MLO)
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '5g'\n\n\
             config wifi-device 'radio1'\n\toption band '2g'\n\n\
             config wifi-iface 'zmesh_iot_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'IoT'\n\n\
             config wifi-iface 'zmesh_guest_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'guest'\n\toption ssid 'Guest'\n\n\
             config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ifname 'zte-mld0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mlo '1'\n\toption ssid 'MainMLO'\n\n\
             config wifi-iface 'sta_bh'\n\toption device 'radio0'\n\toption mode 'sta'\n\toption ssid 'Uplink'\n",
        ).unwrap();
        let ssids_b = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
        assert!(ssids_b.contains(r#""name":"zmesh_iot_radio0""#) && ssids_b.contains(r#""role":"iot","is_primary":false"#), "{ssids_b}");
        assert!(ssids_b.contains(r#""name":"zmesh_guest_radio1""#) && ssids_b.contains(r#""role":"guest","is_primary":false"#), "{ssids_b}");
        assert!(ssids_b.contains(r#""name":"zte_wifi7_mlo""#) && ssids_b.contains(r#""role":"mlo","is_primary":true,"readonly":true"#), "{ssids_b}");
        assert!(ssids_b.contains(r#""name":"sta_bh""#) && ssids_b.contains(r#""role":"backhaul","is_primary":false"#), "{ssids_b}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit2_device_semantics_strict_validation_tx_watchdog_and_wifi_guards() {
        let dir = temp_dir("audit2_guards");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        for p in ["lan1", "lan2", "lan3", "lan4", "eth0", "eth1", "fttr0"] {
            fs::create_dir_all(sys.join(format!("sys/class/net/{p}"))).unwrap();
        }
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let net_path = sys.join("etc/config/network");

        // 1. Missing /etc/config/network MUST return 500 UCI_READ_ERROR (never overwrite with empty doc)
        for payload in [
            r#"{"action":"create_device","name":"br-new","type":"bridge","bridge_empty":true}"#,
            r#"{"action":"save_device","name":"lan3","mtu":1400}"#,
            r#"{"action":"delete_device","name":"br-new"}"#,
        ] {
            let r = handle_wan_interfaces_set_with_sysroot(&make_req(payload), Some(&sys), &tx, &board, "miss");
            assert_eq!(r.status, 500, "{payload}: {}", resp_body(&r));
            assert!(resp_body(&r).contains("UCI_READ_ERROR"), "{}", resp_body(&r));
            assert!(!net_path.exists(), "must not create/overwrite missing network file");
        }

        // Write topology with br-lan (mgmt VID 10), IPTV _pulled_ports lan2, active eth WAN eth1, zx201_conduit eth0
        fs::write(
            sys.join("etc/config/zte_iptv"),
            "config iptv 'main'\n\tlist _pulled_ports 'lan2'\n",
        )
        .unwrap();
        let base_net = "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'fttr0'
\toption vlan_filtering '1'

config bridge-vlan
\toption device 'br-lan'
\toption vlan '10'
\tlist ports 'lan1:u*'

config interface 'lan'
\toption device 'br-lan.10'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'eth1'
\toption proto 'dhcp'

config interface 'zx201_conduit'
\toption device 'eth0'
\toption proto 'none'
";
        fs::write(&net_path, base_net).unwrap();

        // 2. P0-02: created custom device has configured=true, managed=false, protected=false, can_edit=true, can_delete=true, can_be_parent=true
        let cr = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"create_device","name":"br-iot","type":"bridge","ports":["lan4"],"txqueuelen":0}"#),
            Some(&sys),
            &tx,
            &board,
            "cr-iot",
        );
        assert_eq!(cr.status, 200, "{}", resp_body(&cr));
        assert!(resp_body(&cr).contains(r#""state":"configured_idle""#), "{}", resp_body(&cr));
        assert!(resp_body(&cr).contains(r#""applied_live":false"#), "{}", resp_body(&cr));

        let g = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
        assert!(
            g.contains(r#""name":"br-iot""#)
                && g.contains(r#""configured":true,"managed":false,"protected":false,"can_edit":true,"can_be_parent":true,"can_be_bridge_port":false,"references":[],"can_delete":true"#),
            "{g}"
        );
        // br-lan: configured=true, managed=false, protected=true, can_edit=true, can_delete=false
        assert!(
            g.contains(r#""name":"br-lan""#)
                && g.contains(r#""configured":true,"managed":false,"protected":true,"can_edit":true,"can_be_parent":true"#),
            "{g}"
        );
        // IPTV _pulled_ports (lan2), active eth WAN (eth1), zx201 eth0, fttr0 -> managed=true, can_edit=false
        for sys_dev in ["lan2", "eth1", "eth0", "fttr0"] {
            let needle = format!(r#""name":"{sys_dev}""#);
            let idx = g.find(&needle).expect(&needle);
            let slice = &g[idx..g.len().min(idx + 520)];
            assert!(slice.contains(r#""managed":true"#) && slice.contains(r#""can_edit":false"#), "{sys_dev}: {slice}");
        }

        // 3. P1-12: strict field whitelist & strict number/bool parsing & txqueuelen range 0..=65536
        for bad in [
            r#"{"action":"save_device","name":"br-iot","vid":100}"#,
            r#"{"action":"save_device","name":"br-iot","ifname":"lan3"}"#,
            r#"{"action":"save_device","name":"br-iot","mode":"bridge"}"#,
            r#"{"action":"save_device","name":"br-iot","mtu":"abc"}"#,
            r#"{"action":"save_device","name":"br-iot","stp":"yes"}"#,
            r#"{"action":"save_device","name":"br-iot","txqueuelen":65537}"#,
            r#"{"action":"create_device","name":"br-ghost","type":"bridge","ports":["ghost9"]}"#,
        ] {
            let r = handle_wan_interfaces_set_with_sysroot(&make_req(bad), Some(&sys), &tx, &board, "bad");
            assert_eq!(r.status, 400, "{bad}: {}", resp_body(&r));
        }
        // IPTV _pulled_ports & active eth WAN cannot be added to bridges or edited directly
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"br-bad1","type":"bridge","ports":["lan2"]}"#), Some(&sys), &tx, &board, "iptv-p").status, 409);
        assert_eq!(handle_wan_interfaces_set_with_sysroot(&make_req(r#"{"action":"create_device","name":"br-bad2","type":"bridge","ports":["eth1"]}"#), Some(&sys), &tx, &board, "wan-p").status, 409);

        // 4. P0-04 / P1-11: editing br-lan excludes its OWN bridge-vlan section & creates pending net_tx
        let br_save = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","lan3","fttr0"],"mtu":1492}"#),
            Some(&sys),
            &tx,
            &board,
            "br-ok",
        );
        assert_eq!(br_save.status, 200, "own bridge-vlan must not self-conflict: {}", resp_body(&br_save));
        let br_b = resp_body(&br_save);
        assert!(br_b.contains(r#""confirm_required":true"#) && br_b.contains(r#""rollback_timeout_s":90"#) && br_b.contains(r#""state":"pending_confirm""#), "{br_b}");
        let tx_id = extract_json_string(&br_b, "tx_id").unwrap();
        let rb = handle_wan_interfaces_set_with_sysroot(
            &make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{tx_id}"}}"#)),
            Some(&sys),
            &tx,
            &board,
            "br-rb",
        );
        assert_eq!(rb.status, 200);
        assert!(fs::read_to_string(&net_path).unwrap().contains("option name 'br-iot'"));
        assert!(!fs::read_to_string(&net_path).unwrap().contains("option mtu '1492'"));

        // Reject removing lan1 from br-lan (leaves only fttr0, failing mgmt_vid 10 wired path check)
        assert_eq!(
            handle_wan_interfaces_set_with_sysroot(
                &make_req(r#"{"action":"save_device","name":"br-lan","ports":["fttr0"]}"#),
                Some(&sys),
                &tx,
                &board,
                "br-fttr-only"
            )
            .status,
            409
        );

        // Implicit VLAN parent inside bridge ports/bridge-vlan counts as reference
        let mut doc_ref = crate::wan_mode::UciDocument::parse(
            "config device\n\toption name 'br-x'\n\toption type 'bridge'\n\tlist ports 'lan3.200'\n",
        );
        assert!(collect_device_references(&doc_ref, "lan3", None).iter().any(|r| r.contains("lan3.200")));
        // Duplicate device section rejected with 409 DUPLICATE_DEVICE
        doc_ref.sections.push(crate::wan_mode::UciSection::new_anon("device"));
        let dup_raw = "config device\n\toption name 'br-dup'\n\toption type 'bridge'\n\toption bridge_empty '1'\nconfig device\n\toption name 'br-dup'\n\toption type 'bridge'\n\toption bridge_empty '1'\n";
        fs::write(&net_path, dup_raw).unwrap();
        let dup_r = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"delete_device","name":"br-dup"}"#),
            Some(&sys),
            &tx,
            &board,
            "dup",
        );
        assert_eq!(dup_r.status, 409);
        assert!(resp_body(&dup_r).contains("DUPLICATE_DEVICE"), "{}", resp_body(&dup_r));

        // 5. P0-07: third-party MLD exposed as role=third_party_mlo, readonly=true, is_primary=false
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\
             config wifi-iface 'custom_mld'\n\toption device 'radio0'\n\toption ifname 'zte-mld0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mlo '1'\n\toption ssid 'ExtMLO'\n\
             config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ifname 'zte-mld0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mlo '1'\n\toption ssid 'MainMLO'\n",
        )
        .unwrap();
        let sb = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
        assert!(sb.contains(r#""name":"custom_mld""#) && sb.contains(r#""role":"third_party_mlo","is_primary":false,"readonly":true"#), "{sb}");
        assert!(sb.contains(r#""name":"zte_wifi7_mlo""#) && sb.contains(r#""role":"mlo","is_primary":true,"readonly":true"#), "{sb}");

        // 6. P0-06: shared Wi-Fi flock contention returns Err (mapped to 409 WIFI_BUSY at HTTP boundary)
        let lock_path = dir.join("wifi7.lock");
        let g1 = try_lock_wifi_write(&lock_path, 0).expect("acquire first lock");
        let g2 = try_lock_wifi_write(&lock_path, 30);
        assert!(g2.is_err(), "second lock must fail while first holds flock");
        drop(g1);
        assert!(try_lock_wifi_write(&lock_path, 0).is_ok(), "lock must succeed after drop");

        // 7. P1-10: tie at equal primary AP priority is rejected cleanly
        let tie_uci = parse_uci_file(&{
            let tp = dir.join("tie_wireless");
            fs::write(
                &tp,
                "config wifi-iface 'a'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'A'\n\
                 config wifi-iface 'b'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'B'\n",
            ).unwrap();
            tp
        });
        assert!(select_primary_ap_for_radio(&tie_uci, "radio1").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_reaudit2_closures_p0_p1() {
        let dir = temp_dir("wave3_closures");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        for p in ["lan1", "lan2", "lan3", "lan4", "eth0", "eth1", "fttr0", "fttr1", "mini-olt"] {
            fs::create_dir_all(sys.join(format!("sys/class/net/{p}"))).unwrap();
        }
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let net_path = sys.join("etc/config/network");

        // 1. P1-N02: anonymous `config device` without `option name` must never panic.
        fs::write(
            &net_path,
            "\
config device
\toption type 'bridge'
\toption bridge_empty '1'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan3'
\toption vlan_filtering '1'

config bridge-vlan
\toption device 'br-lan'
\toption vlan '10'
\tlist ports 'lan1:u*'

config interface 'lan'
\toption device 'br-lan.10'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'eth1'
\toption proto 'dhcp'

config interface 'zx201_conduit'
\toption device 'eth0'
\toption proto 'none'
",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/zte_iptv"),
            "config iptv 'main'\n\tlist _pulled_ports 'lan2'\n",
        )
        .unwrap();
        let get_resp = handle_wan_interfaces_get(Some(&sys), &board);
        assert_eq!(get_resp.status, 200);
        let get_body = resp_body(&get_resp);

        // 2. P1-N03: physical ports (lan3/lan4) have protected=true AND can_be_bridge_port=true;
        //    br-lan, managed lan2/eth1/eth0/fttr0/fttr1/mini-olt have can_be_bridge_port=false.
        let dev_slice = |body: &str, name: &str| -> String {
            let needle = format!(r#""name":"{name}""#);
            let idx = body.find(&needle).unwrap_or_else(|| panic!("missing {name}: {body}"));
            let end = body[idx..].find('}').map(|o| idx + o + 1).unwrap_or(body.len());
            body[idx..end].to_string()
        };
        for port in ["lan3", "lan4"] {
            let slice = dev_slice(&get_body, port);
            assert!(
                slice.contains(r#""protected":true"#) && slice.contains(r#""can_be_bridge_port":true"#),
                "{port} should be protected yet eligible as bridge port: {slice}"
            );
        }
        for blocked in ["br-lan", "lan2", "eth1", "eth0", "fttr0", "fttr1", "mini-olt"] {
            let slice = dev_slice(&get_body, blocked);
            assert!(
                slice.contains(r#""can_be_bridge_port":false"#),
                "{blocked} must not be eligible as bridge port: {slice}"
            );
        }
        for fttr in ["fttr1", "mini-olt"] {
            let slice = dev_slice(&get_body, fttr);
            assert!(slice.contains(r#""managed":true"#), "{fttr} must be managed: {slice}");
        }

        // 3. P0-04: Codex counterexample — br-lan.10, br-lan.ports=['lan3'], VLAN 10=['lan1:u*']
        //    has empty intersection B ∩ V and MUST be rejected with 409 BR_LAN_NO_WIRED_PORT.
        let disjoint = crate::wan_mode::UciDocument::parse(
            "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan3'
\toption vlan_filtering '1'

config bridge-vlan
\toption device 'br-lan'
\toption vlan '10'
\tlist ports 'lan1:u*'

config interface 'lan'
\toption device 'br-lan.10'
\toption proto 'static'
",
        );
        let err = validate_mgmt_bridge_candidate(&disjoint, Some(&sys)).unwrap_err();
        assert_eq!(err.0, 409);
        assert_eq!(err.1, "BR_LAN_NO_WIRED_PORT", "{err:?}");

        let disjoint_http = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan3"]}"#),
            Some(&sys),
            &tx,
            &board,
            "p0-04-disjoint",
        );
        assert_eq!(disjoint_http.status, 409, "{}", resp_body(&disjoint_http));
        assert!(resp_body(&disjoint_http).contains("BR_LAN_NO_WIRED_PORT"));

        // 4. P0-N01 & P0-07: managed MLD vs third-party MLD vs normal AP `managed`/`readonly` flags,
        //    plus strict 5-field identity check and roaming skipping third-party MLD.
        fs::write(
            sys.join("etc/config/wireless"),
            "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'zte_wifi7_mlo'
\tlist device 'radio0'
\tlist device 'radio1'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'MainMLO'

config wifi-iface 'partial_mlo'
\tlist device 'radio0'
\tlist device 'radio1'
\toption zte_owner 'zte-wifi7-v2'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'NotManagedMLO'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Normal2G'
",
        )
        .unwrap();
        let ssids_body = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
        assert!(
            ssids_body.contains(r#""name":"zte_wifi7_mlo""#)
                && ssids_body.contains(r#""role":"mlo","is_primary":true,"readonly":true,"managed":true"#),
            "{ssids_body}"
        );
        assert!(
            ssids_body.contains(r#""name":"partial_mlo""#)
                && ssids_body.contains(r#""role":"third_party_mlo","is_primary":false,"readonly":true,"managed":false"#),
            "{ssids_body}"
        );
        assert!(
            ssids_body.contains(r#""name":"default_radio0""#)
                && ssids_body.contains(r#""readonly":false,"managed":false"#),
            "{ssids_body}"
        );
        let w_parsed = parse_uci_file(&sys.join("etc/config/wireless"));
        let partial = w_parsed.iter().find(|s| s.name == "partial_mlo").unwrap();
        assert!(!is_managed_mlo_iface(partial));
        let roam_plan = plan_wireless_roaming_uci_ops(
            r#"{"ieee80211r":false,"ieee80211k":true}"#,
            &w_parsed,
            false,
            false,
        );
        assert!(
            !roam_plan.ops.iter().any(|op| match op {
                WirelessUciOp::Set(k, _) | WirelessUciOp::DeleteQuiet(k) => k.contains("partial_mlo"),
                WirelessUciOp::Commit(_) => false,
            }),
            "roaming must skip third-party MLD: {:?}",
            roam_plan.ops
        );

        // 5. P1-N05: classify_set_mlo_reply requires explicit mlo.pending, and 202 response emits
        //    accepted=true, pending=true, applied_live=false, and top-level operation_id.
        assert!(classify_set_mlo_reply(r#"{"ok":true,"error":"","mlo":{"active":true}}"#).is_err());
        let accepted = render_set_mlo_accepted_response(
            "radios",
            true,
            r#"{"pending":true,"operation_id":"op-99","op_target":"enable","op_deadline_sec":1800000090}"#,
            r#"{"ok":true,"mlo":{"pending":true,"operation_id":"op-99","op_target":"enable","op_deadline_sec":1800000090}}"#,
            &board,
        );
        assert_eq!(accepted.status, 202);
        let ab = resp_body(&accepted);
        assert!(
            ab.contains(r#""accepted":true"#)
                && ab.contains(r#""pending":true"#)
                && ab.contains(r#""applied_live":false"#)
                && ab.contains(r#""operation_id":"op-99""#)
                && ab.contains(r#""op_target":"enable""#)
                && ab.contains(r#""op_deadline_sec":1800000090"#),
            "{ab}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_2a_device_and_bridge_port_guards() {
        let dir = temp_dir("codex_2a_dev");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        for p in ["lan1", "lan2", "lan3", "lan4", "fttr0", "br-lan.10"] {
            fs::create_dir_all(sys.join(format!("sys/class/net/{p}"))).unwrap();
        }
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let net_path = sys.join("etc/config/network");
        fs::write(
            &net_path,
            "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'
\tlist ports 'fttr0'

config device
\toption name 'br-alt'
\toption type 'bridge'
\tlist ports 'lan3'

config device
\toption name 'br-iot'
\toption type 'bridge'
\tlist ports 'lan4'

config interface 'lan'
\toption device 'br-alt'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
",
        )
        .unwrap();

        // 2A #3: removing managed fttr0 from br-lan is rejected with 409 PROTECTED_PORT
        let rm_fttr = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","lan2"]}"#),
            Some(&sys),
            &tx,
            &board,
            "rm-fttr",
        );
        assert_eq!(rm_fttr.status, 409, "{}", resp_body(&rm_fttr));
        assert!(resp_body(&rm_fttr).contains("PROTECTED_PORT"), "{}", resp_body(&rm_fttr));

        // 2A #4: br-lan remains protected & non-deletable even after lan rebinds to br-alt
        let get_b = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
        let br_lan_idx = get_b.find(r#""name":"br-lan""#).unwrap();
        let br_lan_slice = &get_b[br_lan_idx..get_b[br_lan_idx..].find('}').map(|o| br_lan_idx + o + 1).unwrap()];
        assert!(br_lan_slice.contains(r#""protected":true"#), "{br_lan_slice}");
        assert!(br_lan_slice.contains(r#""can_delete":false"#), "{br_lan_slice}");
        let del_br_lan = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"delete_device","name":"br-lan"}"#),
            Some(&sys),
            &tx,
            &board,
            "del-br-lan",
        );
        assert_eq!(del_br_lan.status, 409, "{}", resp_body(&del_br_lan));
        assert!(resp_body(&del_br_lan).contains("PROTECTED_DEVICE"), "{}", resp_body(&del_br_lan));

        // 2A #5 helpers: br-iot occupancy blocks WAN bridge port selection
        let doc = crate::wan_mode::UciDocument::parse(&fs::read_to_string(&net_path).unwrap());
        let occ = ports_occupied_by_other_bridges(&doc, &["br-alt", "br-wan-bridge"]);
        assert_eq!(occ.get("lan4").map(String::as_str), Some("br-iot"));
        assert_eq!(
            is_port_available_for_wan_bridge(&doc, Some(&sys), "lan4").unwrap_err().1,
            "PORT_IN_USE"
        );
        assert_eq!(
            is_port_available_for_wan_bridge(&doc, Some(&sys), "fttr0").unwrap_err().1,
            "PROTECTED_PORT"
        );
        assert!(is_port_available_for_wan_bridge(&doc, Some(&sys), "lan1").is_ok());

        // 2A #8: saving kernel implicit VLAN br-lan.10 materializes UCI config device section
        let vlan_save = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"save_device","name":"br-lan.10","type":"8021q","mtu":1480}"#),
            Some(&sys),
            &tx,
            &board,
            "vlan-save",
        );
        assert_eq!(vlan_save.status, 200, "{}", resp_body(&vlan_save));
        let updated = fs::read_to_string(&net_path).unwrap();
        assert!(
            updated.contains("option name 'br-lan.10'")
                && updated.contains("option type '8021q'")
                && updated.contains("option ifname 'br-lan'")
                && updated.contains("option vid '10'")
                && updated.contains("option mtu '1480'"),
            "{updated}"
        );

        // Polish-1 P1-05: dotted bridge name `br.iot` is not split as VLAN `iot`
        let dotted_doc = crate::wan_mode::UciDocument::parse(
            "config device\n\toption name 'br.iot'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\
             config interface 'lan'\n\toption device 'br.iot'\n\toption proto 'static'\n",
        );
        assert_eq!(resolve_mgmt_bridge_info(&dotted_doc), ("br.iot".to_string(), None));
        assert!(validate_mgmt_bridge_candidate(&dotted_doc, Some(&sys)).is_ok());
        assert!(!collect_mgmt_path_devices(&dotted_doc, "br.iot", "br.iot").contains("br"));
        let vlan_doc = crate::wan_mode::UciDocument::parse(
            "config interface 'lan'\n\toption device 'br.iot.10'\n\toption proto 'static'\n",
        );
        assert_eq!(resolve_mgmt_bridge_info(&vlan_doc), ("br.iot".to_string(), Some("10".to_string())));

        // Polish-1 P1-08: async mgmt tx receipt reports runtime_applied:false honestly
        let mgmt_save = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"save_device","name":"br-alt","mtu":1492}"#),
            Some(&sys),
            &tx,
            &board,
            "mgmt-save",
        );
        assert_eq!(mgmt_save.status, 200, "{}", resp_body(&mgmt_save));
        let mb = resp_body(&mgmt_save);
        assert!(mb.contains(r#""state":"pending_confirm""#), "{mb}");
        assert!(mb.contains(r#""applied_live":false"#), "{mb}");
        assert!(mb.contains(r#""runtime_applied":false"#), "{mb}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn macvlan_parent_whitelist_for_pon_and_active_wan_plus_tx_preserve() {
        let dir = temp_dir("macvlan_pon_tx");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        for p in [
            "pon", "pon.3206", "pon.0", "eth0", "eth1", "eth1.41", "lan2", "lan3", "fttr0",
            "br-iptv", "br-wan-bridge", "pppoe-wan", "phy0-ap0",
        ] {
            fs::create_dir_all(sys.join(format!("sys/class/net/{p}"))).unwrap();
        }
        fs::create_dir_all(sys.join("sys/class/net/phy0-ap0/wireless")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let net_path = sys.join("etc/config/network");
        fs::write(
            sys.join("etc/config/zte_iptv"),
            "config iptv 'main'\n\tlist _pulled_ports 'lan2'\n",
        )
        .unwrap();
        let base_net = "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan3'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'eth1.41'
\toption proto 'dhcp'

config interface 'zx201_conduit'
\toption device 'eth0'
\toption proto 'none'
";
        fs::write(&net_path, base_net).unwrap();

        let get_b = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
        let dev_slice = |name: &str| -> String {
            let needle = format!(r#""name":"{name}""#);
            let idx = get_b.find(&needle).unwrap_or_else(|| panic!("missing {name}: {get_b}"));
            let end = get_b[idx..].find('}').map(|o| idx + o + 1).unwrap_or(get_b.len());
            get_b[idx..end].to_string()
        };
        for ok_mv in ["pon", "pon.3206", "eth1", "eth1.41"] {
            let s = dev_slice(ok_mv);
            assert!(s.contains(r#""can_be_macvlan_parent":true"#), "{ok_mv}: {s}");
            assert!(s.contains(r#""can_be_parent":false"#), "{ok_mv}: {s}");
            assert!(s.contains(r#""can_be_bridge_port":false"#), "{ok_mv}: {s}");
        }
        for bad_mv in ["pon.0", "eth0", "lan2", "fttr0", "br-iptv", "br-wan-bridge", "pppoe-wan", "phy0-ap0"] {
            let s = dev_slice(bad_mv);
            assert!(s.contains(r#""can_be_macvlan_parent":false"#), "{bad_mv}: {s}");
        }

        // Create macvlan on pon, pon.3206, eth1, eth1.41 succeeds
        for (mv, parent) in [
            ("mv_pon", "pon"),
            ("mv_3206", "pon.3206"),
            ("mv_e1", "eth1"),
            ("mv_e41", "eth1.41"),
        ] {
            let r = handle_wan_interfaces_set_with_sysroot(
                &make_req(&format!(r#"{{"action":"create_device","name":"{mv}","type":"macvlan","ifname":"{parent}","mode":"vepa"}}"#)),
                Some(&sys),
                &tx,
                &board,
                "mv-ok",
            );
            assert_eq!(r.status, 200, "{mv} on {parent}: {}", resp_body(&r));
        }

        // Blocked macvlan parents rejected with 409
        for bad in ["pon.0", "eth0", "lan2", "fttr0", "br-iptv", "br-wan-bridge", "pppoe-wan", "phy0-ap0"] {
            let r = handle_wan_interfaces_set_with_sysroot(
                &make_req(&format!(r#"{{"action":"create_device","name":"mv_bad","type":"macvlan","ifname":"{bad}","mode":"vepa"}}"#)),
                Some(&sys),
                &tx,
                &board,
                "mv-bad",
            );
            assert_eq!(r.status, 409, "{bad}: {}", resp_body(&r));
        }

        // pon.3206 still protected against save_device, delete_device, and joining a normal bridge
        assert_eq!(
            handle_wan_interfaces_set_with_sysroot(
                &make_req(r#"{"action":"save_device","name":"pon.3206","mtu":1492}"#),
                Some(&sys),
                &tx,
                &board,
                "save-pon3206",
            )
            .status,
            409
        );
        assert_eq!(
            handle_wan_interfaces_set_with_sysroot(
                &make_req(r#"{"action":"delete_device","name":"pon.3206"}"#),
                Some(&sys),
                &tx,
                &board,
                "del-pon3206",
            )
            .status,
            409
        );
        assert_eq!(
            handle_wan_interfaces_set_with_sysroot(
                &make_req(r#"{"action":"create_device","name":"br-bad","type":"bridge","ports":["pon.3206"]}"#),
                Some(&sys),
                &tx,
                &board,
                "br-pon3206",
            )
            .status,
            409
        );

        // pon/pon.<VID> enslaved in br-wan-bridge is rejected while non-enslaved sibling remains allowed
        let br_net = format!(
            "{base_net}\nconfig device 'wan_bridge_dev'\n\toption name 'br-wan-bridge'\n\toption type 'bridge'\n\tlist ports 'pon.3206'\n\tlist ports 'lan2'\n\nconfig interface 'wan_bridge'\n\toption proto 'none'\n\toption device 'br-wan-bridge'\n\toption auto '1'\n"
        );
        fs::write(&net_path, &br_net).unwrap();
        let br_doc = crate::wan_mode::UciDocument::parse(&br_net);
        assert!(!is_allowed_macvlan_parent(&br_doc, Some(&sys), "pon.3206", None));
        assert!(is_allowed_macvlan_parent(&br_doc, Some(&sys), "pon", None));
        assert_eq!(
            handle_wan_interfaces_set_with_sysroot(
                &make_req(r#"{"action":"create_device","name":"mv_blk","type":"macvlan","ifname":"pon.3206","mode":"vepa"}"#),
                Some(&sys),
                &tx,
                &board,
                "mv-blk",
            )
            .status,
            409
        );
        fs::create_dir_all(sys.join("sys/class/net/br-wan-bridge/brif/pon")).unwrap();
        let clean_doc = crate::wan_mode::UciDocument::parse(base_net);
        assert!(!is_allowed_macvlan_parent(&clean_doc, Some(&sys), "pon", None));
        assert!(is_allowed_macvlan_parent(&clean_doc, Some(&sys), "pon.3206", None));
        let _ = fs::remove_dir_all(sys.join("sys/class/net/br-wan-bridge/brif"));
        fs::write(&net_path, base_net).unwrap();

        // commit_mgmt_network_tx failure on tx2 must preserve tx1 v2 manifest & pre-tx1 backup
        let tx1 = crate::wan_mode::begin_net_tx(Some(&sys), &net_path, base_net, false).unwrap();
        let tx_dir = resolve_in_sysroot(Some(&sys), crate::wan_mode::NET_TX_DIR);
        let dir_target = dir.join("not_a_file");
        fs::create_dir_all(&dir_target).unwrap();
        let tx2_err = commit_mgmt_network_tx(Some(&sys), &dir_target, base_net, base_net, false, "tx2-fail");
        assert!(tx2_err.is_err());
        let manifest = ferro_common::tx::read_manifest(&tx_dir).unwrap().expect("v2 manifest intact");
        assert_eq!(manifest.tx_id, tx1.tx_id);
        let backup_raw = fs::read_to_string(tx_dir.join("backups").join(&manifest.files[0].backup_name)).unwrap();
        assert_eq!(backup_raw, base_net);
        assert_eq!(crate::wan_mode::net_tx_status(Some(&sys)).unwrap().tx_id, tx1.tx_id);
        crate::wan_mode::abort_net_tx(Some(&sys), &tx1.tx_id);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn macvlan_passthru_rejected_on_pon_and_active_wan_parents() {
        let dir = temp_dir("mv_passthru");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        let net_path = sys.join("etc/config/network");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        for n in ["pon", "pon.3206", "eth1", "eth1.41", "lan3"] {
            fs::create_dir_all(sys.join(format!("sys/class/net/{n}"))).unwrap();
        }
        fs::write(
            &net_path,
            "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan3'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'eth1.41'
\toption proto 'dhcp'
",
        )
        .unwrap();
        let board = BoardCapabilities::g100s_17n3();

        for parent in ["pon", "pon.3206", "eth1", "eth1.41"] {
            let bad = handle_wan_interfaces_set_with_sysroot(
                &make_req(&format!(
                    r#"{{"action":"create_device","name":"mv_pt","type":"macvlan","ifname":"{parent}","mode":"passthru"}}"#
                )),
                Some(&sys),
                &tx,
                &board,
                "mv-pt-bad",
            );
            assert_eq!(bad.status, 400, "{parent}: {}", resp_body(&bad));
            assert!(resp_body(&bad).contains("VALIDATION_ERROR"));
        }

        for (name, parent, mode) in [
            ("mv_pon_br", "pon", "bridge"),
            ("mv_3206_vepa", "pon.3206", "vepa"),
            ("mv_eth1_br", "eth1", "bridge"),
            ("mv_eth41_priv", "eth1.41", "private"),
        ] {
            let ok = handle_wan_interfaces_set_with_sysroot(
                &make_req(&format!(
                    r#"{{"action":"create_device","name":"{name}","type":"macvlan","ifname":"{parent}","mode":"{mode}"}}"#
                )),
                Some(&sys),
                &tx,
                &board,
                "mv-non-pt-ok",
            );
            assert_eq!(ok.status, 200, "{name}/{parent}/{mode}: {}", resp_body(&ok));
        }

        // Updating an existing shared macvlan to passthru on pon.3206 must also be rejected.
        let edit_bad = handle_wan_interfaces_set_with_sysroot(
            &make_req(
                r#"{"action":"save_device","name":"mv_3206_vepa","type":"macvlan","ifname":"pon.3206","mode":"passthru"}"#,
            ),
            Some(&sys),
            &tx,
            &board,
            "mv-pt-edit-bad",
        );
        assert_eq!(edit_bad.status, 400, "{}", resp_body(&edit_bad));
        assert!(resp_body(&edit_bad).contains("VALIDATION_ERROR"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_devices_class_a_wan_bound_class_b_unreferenced_and_schema_reject() {
        let dir = temp_dir("w3_devices_tx");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        let net_path = sys.join("etc/config/network");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        for n in ["lan1", "lan3", "lan4", "lan5"] {
            fs::create_dir_all(sys.join(format!("sys/class/net/{n}"))).unwrap();
        }
        fs::write(
            sys.join("etc/config/firewall"),
            "config zone\n\toption name 'wan'\n\tlist network 'uplink_backup'\n",
        )
        .unwrap();
        let base_net = "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'

config device
\toption name 'wan_mv0'
\toption type 'macvlan'
\toption ifname 'lan5'
\toption mode 'bridge'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'

config interface 'uplink_backup'
\toption device 'wan_mv0'
\toption proto 'dhcp'
";
        fs::write(&net_path, base_net).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. Class B create_device + unreferenced save_device + delete_device -> ZERO /tmp/ferro-net-tx!
        let cr = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"create_device","name":"br-guest","type":"bridge","ports":["lan4"]}"#),
            Some(&sys),
            &tx,
            &board,
            "w3-b-cr",
        );
        assert_eq!(cr.status, 200, "{}", resp_body(&cr));
        assert!(!resp_body(&cr).contains(r#""confirm_required":true"#));
        assert!(!ferro_common::tx::tx_dir_path(Some(&sys)).exists());

        let sv = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"save_device","name":"br-guest","mtu":1400}"#),
            Some(&sys),
            &tx,
            &board,
            "w3-b-sv",
        );
        assert_eq!(sv.status, 200, "{}", resp_body(&sv));
        assert!(!resp_body(&sv).contains(r#""confirm_required":true"#));
        assert!(!ferro_common::tx::tx_dir_path(Some(&sys)).exists());

        let dl = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"delete_device","name":"br-guest"}"#),
            Some(&sys),
            &tx,
            &board,
            "w3-b-dl",
        );
        assert_eq!(dl.status, 200, "{}", resp_body(&dl));
        assert!(!ferro_common::tx::tx_dir_path(Some(&sys)).exists());

        // 2. Class A save_device on WAN-bound device (`wan_mv0`) -> 90s tx with `tx_id` & nested `tx`!
        let wan_sv = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"save_device","name":"wan_mv0","mtu":1492}"#),
            Some(&sys),
            &tx,
            &board,
            "w3-a-wan",
        );
        assert_eq!(wan_sv.status, 200, "{}", resp_body(&wan_sv));
        let wb = resp_body(&wan_sv);
        assert!(wb.contains(r#""confirm_required":true"#), "{wb}");
        assert!(wb.contains(r#""tx":{"id":""#), "{wb}");
        assert!(wb.contains(r#""domains":["network_core"]"#), "{wb}");
        let tx_id = extract_json_string(&wb, "tx_id").expect("tx_id");
        let rb = handle_wan_interfaces_set_with_sysroot(
            &make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{tx_id}"}}"#)),
            Some(&sys),
            &tx,
            &board,
            "w3-a-rb",
        );
        assert_eq!(rb.status, 200, "{}", resp_body(&rb));
        assert!(!fs::read_to_string(&net_path).unwrap().contains("option mtu '1492'"));

        // 3. Pre-commit schema rejection (invalid LAN IP in network UCI) -> 400 & 0 disk writes!
        let bad_dir = temp_dir("w3_devices_bad_schema");
        let bad_sys = bad_dir.join("sys");
        fs::create_dir_all(bad_sys.join("etc/config")).unwrap();
        fs::create_dir_all(bad_sys.join("sys/class/net/lan1")).unwrap();
        fs::create_dir_all(bad_sys.join("sys/class/net/lan4")).unwrap();
        let bad_net = bad_sys.join("etc/config/network");
        let broken_content = base_net.replace("192.168.10.1", "0.0.0.0");
        fs::write(&bad_net, &broken_content).unwrap();
        let rej = handle_wan_interfaces_set_with_sysroot(
            &make_req(r#"{"action":"create_device","name":"br-guest","type":"bridge","ports":["lan4"]}"#),
            Some(&bad_sys),
            &tx,
            &board,
            "w3-bad-schema",
        );
        assert_eq!(rej.status, 400, "{}", resp_body(&rej));
        assert_eq!(fs::read_to_string(&bad_net).unwrap(), broken_content);
        assert!(!ferro_common::tx::tx_dir_path(Some(&bad_sys)).exists());

        let _ = fs::remove_dir_all(&bad_dir);
        let _ = fs::remove_dir_all(&dir);
    }
}
