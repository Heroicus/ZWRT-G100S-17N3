// SPDX-License-Identifier: GPL-2.0-only
//! M3 Clients (`/api/clients{,/list,/policy,/groups,/{mac}/detail,/{mac}/woe,/{mac}/action}`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use zte_sqm_ctl::hw_slots::{kbps_to_bit_s, HwRateSlotManager};
use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::json::JsonWriter;
use zwrt_txcfg::write_file_atomic;

use crate::backend::handle_traffic_limits_set;
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::json::parse_json_str_map_with;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    build_read_receipt, build_write_receipt, canonical_uci_ref, clean_tsv_cell,
    extract_json_string_array, find_json_array_body, fnv1a_64_hex, is_live_openwrt_host,
    is_valid_uci_section, is_valid_uci_value, load_tsv_map, load_tsv_rows, parse_conntrack_rows,
    parse_uci_file, run_uci, run_uci_quiet, run_uci_set_kv, save_tsv_map, save_tsv_rows,
    spawn_detached, split_json_array_objects, write_board_header, UciSection,
};

// ============================================================================
// M3 Clients (`/api/clients*`)
// ============================================================================

fn mac_hex12(mac_bytes: &[u8; 6]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
    )
}

#[derive(Clone, Debug)]
pub(super) struct ClientEntry {
    pub(super) mac: String,
    ip: String,
    hostname: String,
    dhcp_hostname: String,
    note: String,
    groups: Vec<String>,
    pub(super) interface: String,
    pub(super) access_type: String,
    online: bool,
    lease_expiry: u64,
    active_conns: u64,
    hw_offload_conns: u64,
    upload_bit_s: u64,
    download_bit_s: u64,
    hw_slot_index: Option<u8>,
    blocked: bool,
    static_bound: bool,
    static_ip: String,
    pub(super) signal_dbm: Option<i32>,
    noise_dbm: Option<i32>,
    snr: Option<i32>,
    rx_rate_mbps: Option<f64>,
    tx_rate_mbps: Option<f64>,
    pub(super) wifi_standard: String,
    mld_sta: bool,
}

pub const CLIENT_META_REL_PATH: &str = "/etc/ferro/client-meta.json";
static CLIENT_META_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientGroupRecord {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
    pub note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientMetaStore {
    pub groups: Vec<ClientGroupRecord>,
    pub notes: BTreeMap<String, String>,
}

pub fn load_client_meta(sysroot: Option<&Path>) -> ClientMetaStore {
    let path = resolve_in_sysroot(sysroot, CLIENT_META_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return ClientMetaStore::default();
    };
    let mut store = ClientMetaStore::default();
    if let Some(arr_body) = find_json_array_body(&raw, "groups") {
        for obj in split_json_array_objects(arr_body) {
            let name = extract_json_string(obj, "name").unwrap_or_default();
            if name.trim().is_empty() {
                continue;
            }
            let id = extract_json_string(obj, "id")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name.trim())));
            let note = extract_json_string(obj, "note").unwrap_or_default();
            let mut members: Vec<String> = Vec::new();
            if let Some(raw_m) = extract_json_string_array(obj, "members") {
                for m in raw_m {
                    if let Some(mb) = parse_mac_str(&m) {
                        let norm = format_mac_str(&mb);
                        if !members.contains(&norm) {
                            members.push(norm);
                        }
                    }
                }
            }
            store.groups.push(ClientGroupRecord {
                id,
                name,
                members,
                note,
            });
        }
    }
    if let Some(notes_obj) = crate::zmesh::extract_json_object_raw(&raw, "notes")
        .or_else(|| crate::zmesh::extract_json_object_raw(&raw, "remarks"))
    {
        store.notes = parse_json_str_map_with(&notes_obj, |k| {
            parse_mac_str(k)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or_else(|| k.to_ascii_lowercase())
        });
    }
    store
}

pub fn save_client_meta(
    sysroot: Option<&Path>,
    store: &ClientMetaStore,
) -> Result<(), String> {
    let path = resolve_in_sysroot(sysroot, CLIENT_META_REL_PATH);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create client-meta dir failed: {e}"))?;
    }
    let mut w = JsonWriter::with_capacity(512 + store.groups.len() * 128 + store.notes.len() * 48);
    w.begin_obj();
    w.key_arr("groups");
    for g in &store.groups {
        w.begin_obj();
        w.kv_str("id", &g.id);
        w.kv_str("name", &g.name);
        w.key_arr("members");
        for m in &g.members {
            w.val_str(m);
        }
        w.end_arr();
        w.kv_str("note", &g.note);
        w.end_obj();
    }
    w.end_arr();
    w.key_obj("notes");
    for (mac, nick) in &store.notes {
        w.kv_str(mac, nick);
    }
    w.end_obj();
    w.end_obj();
    write_file_atomic(&path, &w.into_string())
        .map_err(|e| format!("atomic write client-meta.json failed: {e}"))
}

/// Extract all valid MAC addresses from BOTH `option mac` and `list mac` in a UCI section.
fn uci_section_macs(sec: &UciSection) -> Vec<[u8; 6]> {
    let mut out = Vec::new();
    let mut push_raw = |raw: &str| {
        for tok in raw.split_ascii_whitespace() {
            if let Some(mb) = parse_mac_str(tok) {
                if !out.contains(&mb) {
                    out.push(mb);
                }
            }
        }
    };
    if let Some(opt_m) = sec.opt("mac") {
        push_raw(opt_m);
    }
    if let Some(list_m) = sec.lists.get("mac") {
        for item in list_m {
            push_raw(item);
        }
    }
    out
}

/// RFC 1123 ASCII hostname check (safe for dnsmasq `dhcp-host` `option name`).
fn is_valid_rfc1123_hostname(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 63 {
        return false;
    }
    let b = t.as_bytes();
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn new_client_entry(mac: String, ip: String, hostname: String, interface: String, access_type: &str, online: bool, lease_expiry: u64) -> ClientEntry {
    ClientEntry {
        mac,
        ip,
        dhcp_hostname: hostname.clone(),
        hostname,
        note: String::new(),
        groups: Vec::new(),
        interface,
        access_type: access_type.to_string(),
        online,
        lease_expiry,
        active_conns: 0,
        hw_offload_conns: 0,
        upload_bit_s: 0,
        download_bit_s: 0,
        hw_slot_index: None,
        blocked: false,
        static_bound: false,
        static_ip: String::new(),
        signal_dbm: None,
        noise_dbm: None,
        snr: None,
        rx_rate_mbps: None,
        tx_rate_mbps: None,
        wifi_standard: String::new(),
        mld_sta: false,
    }
}

pub(super) fn collect_clients(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
) -> (Vec<ClientEntry>, bool) {
    let mut by_mac: BTreeMap<String, ClientEntry> = BTreeMap::new();
    let mut any_source = false;

    // 1. Parse /tmp/dhcp.leases: "<expiry> <mac> <ip> <hostname> <client_id>"
    let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
    if let Ok(raw) = fs::read_to_string(&leases_path) {
        any_source = true;
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[1]) else {
                continue;
            };
            let mac = format_mac_str(&mac_bytes);
            let expiry = toks[0].parse::<u64>().unwrap_or(0);
            let ip = toks[2].to_string();
            let hostname = if toks[3] == "*" {
                String::new()
            } else {
                toks[3].to_string()
            };
            by_mac.insert(
                mac.clone(),
                new_client_entry(mac, ip, hostname, "br-lan".to_string(), "wired", false, expiry),
            );
        }
    }

    // 2. Parse /proc/net/arp: "<ip> <hwtype> <flags> <mac> <mask> <device>"
    let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
    if let Ok(raw) = fs::read_to_string(&arp_path) {
        any_source = true;
        for line in raw.lines().skip(1) {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 6 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[3]) else {
                continue;
            };
            if mac_bytes == [0u8; 6] {
                continue;
            }
            let mac = format_mac_str(&mac_bytes);
            let flags = u32::from_str_radix(toks[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let reachable = (flags & 0x2) != 0;
            let iface = toks[5].to_string();
            let access = if iface.starts_with("phy") || iface.starts_with("wl") || iface.starts_with("ra") {
                "wifi"
            } else {
                "wired"
            };
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| {
                new_client_entry(
                    mac,
                    toks[0].to_string(),
                    String::new(),
                    iface.clone(),
                    access,
                    reachable,
                    0,
                )
            });
            if entry.ip.is_empty() {
                entry.ip = toks[0].to_string();
            }
            entry.interface = iface;
            entry.access_type = access.to_string();
            entry.online = entry.online || reachable;
        }
    }

    // 3. Join conntrack active / HW-offloaded flow counts by client IP
    let (conns, _, ct_present) = parse_conntrack_rows(sysroot, 1024);
    if ct_present {
        any_source = true;
        let mut ip_stats: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for c in &conns {
            if !c.src.is_empty() {
                let e = ip_stats.entry(c.src.clone()).or_insert((0, 0));
                e.0 += 1;
                if c.hw_offload {
                    e.1 += 1;
                }
            }
        }
        for c in by_mac.values_mut() {
            if let Some((tot, hw)) = ip_stats.get(&c.ip) {
                c.active_conns = *tot;
                c.hw_offload_conns = *hw;
                if *tot > 0 {
                    c.online = true;
                }
            }
        }
    }

    // 4. Join live 32-slot HW rate-limit manager
    {
        let mgr = hw_slots.lock().unwrap();
        for slot in mgr.entries() {
            let mac = format_mac_str(&slot.mac);
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| {
                new_client_entry(
                    mac,
                    String::new(),
                    String::new(),
                    "br-lan".to_string(),
                    "wired",
                    slot.online,
                    0,
                )
            });
            entry.upload_bit_s = kbps_to_bit_s(slot.up_kbps);
            entry.download_bit_s = kbps_to_bit_s(slot.down_kbps);
            entry.hw_slot_index = slot.slot;
            entry.online = entry.online || slot.online;
        }
    }

    // 5. Join blocked MAC state (TSV + persistent `/etc/config/firewall` & `/etc/config/sqm-npu`),
    //    UCI `/etc/config/dhcp` static host bindings, and client renames
    let blocks = load_tsv_map(&tx_state_dir.join("client_blocks.tsv"));
    for (mac, flag) in &blocks {
        if flag == "blocked" {
            if let Some(e) = by_mac.get_mut(mac) {
                e.blocked = true;
            }
        }
    }

    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    for sec in fw_uci.iter().filter(|s| s.stype == "rule") {
        if !sec.opt_bool("enabled", true) {
            continue;
        }
        let target = sec.opt("target").unwrap_or("");
        if !target.eq_ignore_ascii_case("DROP") && !target.eq_ignore_ascii_case("REJECT") {
            continue;
        }
        let mut macs: Vec<&str> = Vec::new();
        if let Some(m) = sec.opt("src_mac") {
            macs.extend(m.split_ascii_whitespace());
        }
        if let Some(ml) = sec.lists.get("src_mac") {
            for item in ml {
                macs.extend(item.split_ascii_whitespace());
            }
        }
        for raw_m in macs {
            if let Some(mb) = parse_mac_str(raw_m) {
                let norm = format_mac_str(&mb);
                if let Some(e) = by_mac.get_mut(&norm) {
                    e.blocked = true;
                }
            }
        }
    }

    // 6. Join live Wi-Fi telemetry (local nl80211 / debugfs / WOE = true association;
    //    brforward FDB-only = forwarding hint only, never forces online or blocks Mesh roaming).
    let wifi_map = crate::live_hw::fetch_wifi_clients_map(sysroot);
    let mut local_wifi_macs: BTreeSet<String> = BTreeSet::new();
    if !wifi_map.is_empty() {
        any_source = true;
        for (mac, winfo) in wifi_map {
            let norm_mac = parse_mac_str(&mac)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or(mac);
            let default_if = if !winfo.ifname.is_empty() {
                winfo.ifname.clone()
            } else {
                "br-lan".to_string()
            };
            if winfo.is_wireless && !winfo.associated {
                // Bridge FDB-only hint: never synthesize phantom online stations or block remote Mesh telemetry.
                if let Some(e) = by_mac.get_mut(&norm_mac) {
                    if e.online && e.access_type == "wired" {
                        e.access_type = "wifi".to_string();
                        if !winfo.ifname.is_empty()
                            && (e.interface.is_empty() || e.interface == "br-lan")
                        {
                            e.interface = winfo.ifname;
                        }
                    }
                }
                continue;
            }
            let default_access = if winfo.is_wireless { "wifi" } else { "wired" };
            let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| {
                new_client_entry(
                    norm_mac.clone(),
                    String::new(),
                    String::new(),
                    default_if,
                    default_access,
                    winfo.associated,
                    0,
                )
            });
            if winfo.is_wireless && winfo.associated {
                local_wifi_macs.insert(norm_mac);
                e.access_type = "wifi".to_string();
                if !winfo.ifname.is_empty() {
                    e.interface = winfo.ifname;
                }
                e.online = true;
            }
            e.signal_dbm = winfo.signal_dbm;
            e.noise_dbm = winfo.noise_dbm;
            e.snr = winfo.snr;
            e.rx_rate_mbps = winfo.rx_rate_mbps;
            e.tx_rate_mbps = winfo.tx_rate_mbps;
            if !winfo.wifi_standard.is_empty() {
                e.wifi_standard = winfo.wifi_standard;
            }
            e.mld_sta = winfo.mld_sta;
        }
    }

    // 6a. Join remote Mesh / FTTR sub-node Wi-Fi stations reported by `zmeshd` (`zmesh.nodes.list`)
    //     so wireless clients behind Mesh sub-routers / FTTR ONUs are classified as `wifi`, NEVER `wired`.
    let mesh_wifi_map = crate::zmesh::fetch_mesh_remote_wifi_clients(sysroot);
    if !mesh_wifi_map.is_empty() {
        any_source = true;
        for (mac, rinfo) in mesh_wifi_map {
            let norm_mac = parse_mac_str(&mac)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or(mac);
            // P1-5 / P1-C: Unmanaged discovered neighbor nodes never synthesize phantom entries
            // and never overwrite an existing local client's affiliation (`access_type`, `interface`,
            // `online`, or radio telemetry) to `mesh-*`.
            if !rinfo.managed_node {
                if let Some(e) = by_mac.get_mut(&norm_mac) {
                    if e.ip.is_empty() && !rinfo.ip.is_empty() {
                        e.ip = rinfo.ip.clone();
                    }
                    if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
                        e.hostname = rinfo.hostname.clone();
                    }
                }
                continue;
            }
            let mesh_if = if !rinfo.band.is_empty() {
                format!("mesh-{}", rinfo.band.to_ascii_lowercase())
            } else {
                "mesh-wifi".to_string()
            };
            let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| {
                new_client_entry(
                    norm_mac.clone(),
                    rinfo.ip.clone(),
                    rinfo.hostname.clone(),
                    mesh_if.clone(),
                    "wifi",
                    true,
                    0,
                )
            });
            if e.ip.is_empty() && !rinfo.ip.is_empty() {
                e.ip = rinfo.ip.clone();
            }
            if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
                e.hostname = rinfo.hostname.clone();
            }
            e.access_type = "wifi".to_string();
            e.online = true;
            if !local_wifi_macs.contains(&norm_mac) {
                e.interface = mesh_if;
                if rinfo.signal_dbm.is_some() {
                    e.signal_dbm = rinfo.signal_dbm;
                }
                if rinfo.rx_mbps.is_some() {
                    e.rx_rate_mbps = rinfo.rx_mbps;
                }
                if rinfo.tx_mbps.is_some() {
                    e.tx_rate_mbps = rinfo.tx_mbps;
                }
                if e.wifi_standard.is_empty() {
                    let pm = rinfo.phy_mode.to_ascii_lowercase();
                    let bl = rinfo.band.to_ascii_lowercase();
                    e.wifi_standard = if pm.contains("eht") || pm.contains("11be") || pm.contains("wi-fi 7") {
                        "Wi-Fi 7".to_string()
                    } else if pm.contains("he") || pm.contains("11ax") || pm.contains("wi-fi 6") {
                        "Wi-Fi 6".to_string()
                    } else if pm.contains("vht") || pm.contains("11ac") || pm.contains("wi-fi 5") {
                        "Wi-Fi 5".to_string()
                    } else if pm.contains("ht") || pm.contains("11n") || pm.contains("wi-fi 4") {
                        "Wi-Fi 4".to_string()
                    } else if !rinfo.phy_mode.is_empty() {
                        rinfo.phy_mode.clone()
                    } else if bl.contains('6') {
                        "Mesh 6G".to_string()
                    } else if bl.contains('5') {
                        "Mesh 5G".to_string()
                    } else if bl.contains('2') {
                        "Mesh 2.4G".to_string()
                    } else {
                        "Mesh Wi-Fi".to_string()
                    };
                }
            }
        }
    }

    // 6b. Merge live IPv4/IPv6 neighbors (fills IP for pure Wi-Fi / static-IP stations)
    let neighbors = crate::live_hw::fetch_ip_neighbors(sysroot);
    for nb in neighbors {
        let Some(mb) = parse_mac_str(&nb.mac) else {
            continue;
        };
        let norm = format_mac_str(&mb);
        if let Some(e) = by_mac.get_mut(&norm) {
            if e.ip.is_empty() && !nb.ip.is_empty() && !nb.ip.starts_with("fe80:") {
                e.ip = nb.ip;
            }
            if matches!(nb.state.as_str(), "REACHABLE" | "DELAY" | "PROBE") {
                e.online = true;
            }
        }
    }

    let sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    for sec in sqm_uci.iter().filter(|s| s.stype == "mac_policy") {
        if !sec.opt_bool("enabled", true) {
            continue;
        }
        let is_block = sec.opt("mode") == Some("block")
            || sec.opt("action") == Some("block")
            || (sec.name.starts_with("ferro_blk_") && sec.opt("mode").is_none());
        if !is_block {
            continue;
        }
        if let Some(mb) = sec.opt("mac").and_then(parse_mac_str) {
            let norm = format_mac_str(&mb);
            if let Some(e) = by_mac.get_mut(&norm) {
                e.blocked = true;
            }
        }
    }

    // Read BOTH `option mac` AND `list mac` in `/etc/config/dhcp` so clients & services/dhcp align 100%
    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    for sec in dhcp_uci.iter().filter(|s| s.stype == "host") {
        for mac_bytes in uci_section_macs(sec) {
            let mac = format_mac_str(&mac_bytes);
            if let Some(e) = by_mac.get_mut(&mac) {
                if let Some(ip) = sec.opt("ip").filter(|s| !s.is_empty()) {
                    e.static_bound = true;
                    e.static_ip = ip.to_string();
                    if e.ip.is_empty() {
                        e.ip = ip.to_string();
                    }
                }
                if let Some(name) = sec.opt("name").filter(|s| !s.is_empty()) {
                    e.dhcp_hostname = name.to_string();
                    if e.hostname.is_empty() {
                        e.hostname = name.to_string();
                    }
                }
            }
        }
    }

    for row in load_tsv_rows(&tx_state_dir.join("static_leases.tsv")) {
        if row.len() >= 2 {
            if let Some(e) = by_mac.get_mut(&row[0]) {
                e.static_bound = true;
                e.static_ip = row[1].clone();
                if e.ip.is_empty() {
                    e.ip = row[1].clone();
                }
                if let Some(name) = row.get(2).filter(|s| !s.is_empty() && s.as_str() != "host") {
                    e.dhcp_hostname = name.clone();
                    e.hostname = name.clone();
                }
            }
        }
    }

    // Merge server-backed groups & friendly UTF-8 nicknames from `<sysroot>/etc/ferro/client-meta.json`
    // WITHOUT polluting dnsmasq `dhcp-host` hostnames!
    let client_meta = load_client_meta(sysroot);
    for (mac, e) in by_mac.iter_mut() {
        // Normalize access_type strictly to "wifi" or "wired"
        e.access_type = if e.access_type == "wifi"
            || e.access_type == "wireless"
            || e.interface.starts_with("phy")
            || e.interface.starts_with("wl")
            || e.interface.starts_with("ra")
            || e.interface.starts_with("zte-mld")
        {
            "wifi".to_string()
        } else {
            "wired".to_string()
        };
        for g in &client_meta.groups {
            if g.members.iter().any(|m| m.eq_ignore_ascii_case(mac)) && !e.groups.contains(&g.name) {
                e.groups.push(g.name.clone());
            }
        }
        if let Some(nick) = client_meta.notes.get(mac).filter(|n| !n.trim().is_empty()) {
            e.note = nick.clone();
            e.hostname = nick.clone();
        }
    }

    let custom_names = load_tsv_map(&tx_state_dir.join("client_names.tsv"));
    for (mac, name) in &custom_names {
        if !name.is_empty() {
            if let Some(e) = by_mac.get_mut(mac) {
                e.note = name.clone();
                e.hostname = name.clone();
            }
        }
    }

    (by_mac.into_values().collect(), any_source)
}

fn write_client_entry(w: &mut JsonWriter, c: &ClientEntry) {
    w.begin_obj();
    w.kv_str("mac", &c.mac);
    w.kv_str("ip", &c.ip);
    w.kv_str("hostname", &c.hostname);
    w.kv_str("dhcp_hostname", &c.dhcp_hostname);
    w.kv_str("note", &c.note);
    w.kv_str("nickname", &c.note);
    w.key_arr("groups");
    for g in &c.groups {
        w.val_str(g);
    }
    w.end_arr();
    w.kv_str("interface", &c.interface);
    w.kv_str("access_type", &c.access_type);
    w.kv_bool("online", c.online);
    w.kv_u64("lease_expiry", c.lease_expiry);
    w.kv_u64("active_conns", c.active_conns);
    w.kv_u64("hw_offload_conns", c.hw_offload_conns);
    w.kv_u64("upload_bit_s", c.upload_bit_s);
    w.kv_u64("download_bit_s", c.download_bit_s);
    match c.hw_slot_index {
        Some(idx) => {
            w.kv_u64("hw_slot_index", idx as u64);
            w.kv_str("hw_slot_state", "allocated");
        }
        None => {
            w.kv_null("hw_slot_index");
            w.kv_str("hw_slot_state", "unassigned");
        }
    }
    w.kv_bool("blocked", c.blocked);
    w.kv_bool("static_bound", c.static_bound);
    w.kv_str("static_ip", &c.static_ip);
    match c.signal_dbm {
        Some(v) => w.kv_i64("signal_dbm", v as i64),
        None => w.kv_null("signal_dbm"),
    }
    match c.noise_dbm {
        Some(v) => w.kv_i64("noise_dbm", v as i64),
        None => w.kv_null("noise_dbm"),
    }
    match c.snr {
        Some(v) => w.kv_i64("snr", v as i64),
        None => w.kv_null("snr"),
    }
    match c.rx_rate_mbps {
        Some(v) => w.kv_f64("rx_rate_mbps", v, 1),
        None => w.kv_null("rx_rate_mbps"),
    }
    match c.tx_rate_mbps {
        Some(v) => w.kv_f64("tx_rate_mbps", v, 1),
        None => w.kv_null("tx_rate_mbps"),
    }
    w.kv_str("wifi_standard", &c.wifi_standard);
    w.kv_bool("mld_sta", c.mld_sta);
    w.end_obj();
}

pub fn build_clients_list_json(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
) -> String {
    let (clients, present) = collect_clients(sysroot, tx_state_dir, hw_slots);
    let online = clients.iter().filter(|c| c.online).count();
    let hw_limited = clients.iter().filter(|c| c.hw_slot_index.is_some()).count();
    let blocked = clients.iter().filter(|c| c.blocked).count();

    let receipt = build_read_receipt(
        board,
        present,
        if hw_limited > 0 {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if present {
            "clients joined from dhcp.leases + arp + conntrack + 32-slot NPU manager"
        } else {
            "no dhcp/arp sources present in sysroot"
        },
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_obj("counts");
    w.kv_u64("total", clients.len() as u64);
    w.kv_u64("online", online as u64);
    w.kv_u64("offline", clients.len().saturating_sub(online) as u64);
    w.kv_u64("hw_limited", hw_limited as u64);
    w.kv_u64("blocked", blocked as u64);
    w.end_obj();
    w.key_arr("clients");
    for c in &clients {
        write_client_entry(&mut w, c);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

pub fn handle_clients_list(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(
        200,
        build_clients_list_json(sysroot, tx_state_dir, hw_slots, board),
    )
}

pub fn handle_client_detail(
    mac_raw: &str,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(mac_bytes) = parse_mac_str(mac_raw) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid MAC address", request_id);
    };
    let norm = format_mac_str(&mac_bytes);
    let (clients, present) = collect_clients(sysroot, tx_state_dir, hw_slots);
    let found = clients.into_iter().find(|c| c.mac == norm);
    let Some(client) = found else {
        return HttpResponse::error_json(404, "NOT_FOUND", "client MAC not found", request_id);
    };
    let receipt = build_read_receipt(
        board,
        present,
        if client.hw_slot_index.is_some() {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "client detail snapshot",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key("client");
    write_client_entry(&mut w, &client);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_client_woe(
    mac_raw: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(mac_bytes) = parse_mac_str(mac_raw) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid MAC address", request_id);
    };
    let norm = format_mac_str(&mac_bytes);
    let wed_path = resolve_in_sysroot(sysroot, "/sys/kernel/debug/mt7993/wed_stats");
    let raw = fs::read_to_string(&wed_path).ok();
    let has_wed = raw.is_some();
    let receipt = build_read_receipt(
        board,
        has_wed,
        if has_wed {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        if has_wed {
            "MT7993 WOE/WED telemetry probed"
        } else {
            "MT7993 WOE/WED debugfs counter unavailable"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("mac", &norm);
    w.kv_bool("woe_debugfs_available", has_wed);
    w.kv_str("raw_excerpt", raw.as_deref().unwrap_or(""));
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_clients_policy(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    let policies: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "mac_policy" || s.stype == "host_limit" || s.stype == "client_limit")
        .collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "client policy rules loaded from /etc/config/sqm-npu",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("policies");
    for p in &policies {
        let up_kbps = p
            .opt("up_kbps")
            .or_else(|| p.opt("upload"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let down_kbps = p
            .opt("down_kbps")
            .or_else(|| p.opt("download"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let raw_mode = p
            .opt("mode")
            .or_else(|| p.opt("action"))
            .unwrap_or_else(|| {
                if p.stype == "mac_policy" {
                    "block"
                } else {
                    "rate_limit"
                }
            });
        let is_block = p.name.starts_with("ferro_blk_")
            || (p.stype == "mac_policy"
                && (raw_mode.eq_ignore_ascii_case("block")
                    || raw_mode.eq_ignore_ascii_case("drop")));
        let action_kind = if is_block { "block" } else { "rate_limit" };
        let up_str = up_kbps.to_string();
        let dn_str = down_kbps.to_string();

        w.begin_obj();
        w.kv_str("name", &p.name);
        w.kv_str("section_type", &p.stype);
        w.kv_str("mac", p.opt("mac").unwrap_or(""));
        w.kv_str("action_kind", action_kind);
        w.kv_str("action", action_kind);
        w.kv_str("mode", if is_block { "block" } else { raw_mode });
        w.kv_u64("up_kbps", up_kbps);
        w.kv_u64("down_kbps", down_kbps);
        w.kv_u64("upload_bit_s", up_kbps.saturating_mul(1000));
        w.kv_u64("download_bit_s", down_kbps.saturating_mul(1000));
        w.kv_str("upload", &up_str);
        w.kv_str("download", &dn_str);
        w.kv_bool("enabled", p.opt_bool("enabled", true));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn write_client_meta_groups_and_notes(
    w: &mut JsonWriter,
    groups: &[ClientGroupRecord],
    notes: &BTreeMap<String, String>,
) {
    w.key_arr("groups");
    for g in groups {
        w.begin_obj();
        w.kv_str("id", &g.id);
        w.kv_str("name", &g.name);
        w.kv_str("label", &g.name);
        w.kv_str("note", &g.note);
        w.key_arr("members");
        for m in &g.members {
            w.val_str(m);
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();
    w.key_obj("notes");
    for (mac, nick) in notes {
        w.kv_str(mac, nick);
    }
    w.end_obj();
}

pub fn handle_clients_groups(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let meta = load_client_meta(sysroot);
    let mut groups = meta.groups.clone();
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    for g in uci.iter().filter(|s| s.stype == "client_group") {
        let label = g.opt("label").unwrap_or(&g.name);
        if groups
            .iter()
            .any(|existing| existing.id == g.name || existing.name == label)
        {
            continue;
        }
        let mut members = Vec::new();
        if let Some(ms) = g.lists.get("mac") {
            for m in ms {
                if let Some(mb) = parse_mac_str(m) {
                    let norm = format_mac_str(&mb);
                    if !members.contains(&norm) {
                        members.push(norm);
                    }
                }
            }
        }
        groups.push(ClientGroupRecord {
            id: g.name.clone(),
            name: label.to_string(),
            members,
            note: String::new(),
        });
    }
    let receipt = build_read_receipt(
        board,
        !groups.is_empty() || !meta.notes.is_empty() || !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "client groups & notes loaded from /etc/ferro/client-meta.json",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    write_client_meta_groups_and_notes(&mut w, &groups, &meta.notes);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/clients/groups`: Server-backed atomic CRUD for custom client groups and
/// friendly UTF-8 client nicknames in `<sysroot>/etc/ferro/client-meta.json`.
pub fn handle_clients_groups_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let raw_action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    // Allow shorthand `{ "mac": "...", "note": "..." }` without explicit action
    let action = if raw_action == "save"
        && extract_json_string(body, "mac").is_some()
        && extract_json_string(body, "members").is_none()
        && find_json_array_body(body, "members").is_none()
        && find_json_array_body(body, "groups").is_none()
    {
        "set_note".to_string()
    } else {
        raw_action
    };

    let _guard = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut store = load_client_meta(sysroot);

    match action.as_str() {
        "set_note" | "rename_note" | "rename" | "note" => {
            let mac_raw = extract_json_string(body, "mac").unwrap_or_default();
            let Some(mac_bytes) = parse_mac_str(&mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "set_note requires a valid unicast MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let note_raw = extract_json_string(body, "note")
                .filter(|s| !s.trim().is_empty())
                .or_else(|| extract_json_string(body, "nickname").filter(|s| !s.trim().is_empty()))
                .or_else(|| extract_json_string(body, "remark").filter(|s| !s.trim().is_empty()))
                .or_else(|| extract_json_string(body, "name").filter(|s| !s.trim().is_empty()))
                .unwrap_or_default();
            let trimmed = note_raw.trim();
            if trimmed.chars().count() > 64 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "client nickname must be <= 64 chars without control characters",
                    request_id,
                );
            }
            if trimmed.is_empty() {
                store.notes.remove(&norm);
            } else {
                store.notes.insert(norm.clone(), trimmed.to_string());
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("client nickname for {norm} saved to client-meta.json"),
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "set_note");
            w.kv_str("mac", &norm);
            w.kv_str("note", trimmed);
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "delete" | "remove" | "delete_group" => {
            let id_opt = extract_json_string(body, "id").filter(|s| !s.trim().is_empty());
            let name_opt = extract_json_string(body, "name").filter(|s| !s.trim().is_empty());
            if id_opt.is_none() && name_opt.is_none() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "delete requires group 'id' or 'name'",
                    request_id,
                );
            }
            let before = store.groups.len();
            store.groups.retain(|g| {
                let by_id = id_opt.as_deref().is_some_and(|id| g.id == id);
                let by_name = name_opt.as_deref().is_some_and(|nm| g.name == nm);
                !(by_id || by_name)
            });
            if store.groups.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "client group not found",
                    request_id,
                );
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                "client group deleted from client-meta.json",
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("deleted", true);
            w.kv_str("action", "delete");
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "replace_all" => {
            let Some(arr_body) = find_json_array_body(body, "groups") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "replace_all requires 'groups' array",
                    request_id,
                );
            };
            let mut new_groups = Vec::new();
            for obj in split_json_array_objects(arr_body) {
                let name = extract_json_string(obj, "name")
                    .or_else(|| extract_json_string(obj, "label"))
                    .unwrap_or_default();
                let name_t = name.trim();
                if name_t.is_empty()
                    || name_t.chars().count() > 64
                    || name_t.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid group name in groups array",
                        request_id,
                    );
                }
                let id = extract_json_string(obj, "id")
                    .filter(|s| !s.trim().is_empty() && is_valid_uci_section(s.trim()))
                    .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name_t)));
                let note = extract_json_string(obj, "note").unwrap_or_default();
                let mut members = Vec::new();
                if let Some(raw_m) = extract_json_string_array(obj, "members") {
                    for m in raw_m {
                        let Some(mb) = parse_mac_str(&m) else {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                &format!("invalid member MAC address: {m}"),
                                request_id,
                            );
                        };
                        let norm = format_mac_str(&mb);
                        if !members.contains(&norm) {
                            members.push(norm);
                        }
                    }
                }
                new_groups.push(ClientGroupRecord {
                    id,
                    name: name_t.to_string(),
                    members,
                    note: note.trim().to_string(),
                });
            }
            store.groups = new_groups;
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                "client groups replaced in client-meta.json",
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "replace_all");
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save" | "upsert" | "create" | "update" | "save_group" => {
            let name_raw = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "label"))
                .unwrap_or_default();
            let name = name_raw.trim();
            if name.is_empty()
                || name.chars().count() > 64
                || name.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "group name is required (1..=64 chars, no control chars)",
                    request_id,
                );
            }
            let note_raw = extract_json_string(body, "note").unwrap_or_default();
            let note = note_raw.trim();
            if note.chars().count() > 128 || note.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "group note must be <= 128 chars without control characters",
                    request_id,
                );
            }
            let mut members = Vec::new();
            if let Some(raw_m) = extract_json_string_array(body, "members") {
                for m in raw_m {
                    let t = m.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let Some(mb) = parse_mac_str(t) else {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            &format!("invalid member MAC address: {t}"),
                            request_id,
                        );
                    };
                    let norm = format_mac_str(&mb);
                    if !members.contains(&norm) {
                        members.push(norm);
                    }
                }
            }
            let id = extract_json_string(body, "id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && is_valid_uci_section(s))
                .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name)));

            let rec = ClientGroupRecord {
                id: id.clone(),
                name: name.to_string(),
                members,
                note: note.to_string(),
            };
            if let Some(slot) = store
                .groups
                .iter_mut()
                .find(|g| g.id == id || g.name == name)
            {
                *slot = rec;
            } else {
                store.groups.push(rec);
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("client group '{name}' ({id}) saved to client-meta.json"),
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "save");
            w.kv_str("id", &id);
            w.kv_str("name", name);
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported clients/groups action (expected save|delete|set_note|replace_all)",
            request_id,
        ),
    }
}

/// Upsert a `config host` section in live `/etc/config/dhcp` matching `mac_bytes` (checking BOTH
/// `option mac` and `list mac` so `clients` and `services/dhcp` never create duplicate bindings),
/// commit `dhcp`, and reload `dnsmasq`.
fn apply_live_dhcp_host(
    mac_bytes: &[u8; 6],
    mac_lower: &str,
    ip_opt: Option<&str>,
    name_opt: Option<&str>,
) -> Result<(), String> {
    let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
    let existing_ref = dhcp_uci
        .iter()
        .enumerate()
        .find(|(_, s)| s.stype == "host" && uci_section_macs(s).contains(mac_bytes))
        .map(|(idx, _)| canonical_uci_ref(&dhcp_uci, idx));

    let sec_ref = match existing_ref {
        Some(r) => r,
        None => {
            let sec_name = format!("ferro_host_{}", mac_hex12(mac_bytes));
            run_uci_set_kv(&format!("dhcp.{sec_name}"), "host")?;
            run_uci(&["add_list", &format!("dhcp.{sec_name}.mac={mac_lower}")])?;
            sec_name
        }
    };
    if let Some(ip) = ip_opt.filter(|s| !s.is_empty()) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.ip"), ip)?;
    }
    if let Some(name) = name_opt.filter(|s| is_valid_rfc1123_hostname(s)) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.name"), name)?;
    }
    run_uci(&["commit", "dhcp"])?;
    spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    Ok(())
}

fn apply_live_dhcp_unbind(mac_bytes: &[u8; 6]) -> Result<bool, String> {
    let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
    let mut removed = false;
    // Delete in reverse order so anonymous indices stay valid
    for idx in (0..dhcp_uci.len()).rev() {
        let s = &dhcp_uci[idx];
        if s.stype == "host" && uci_section_macs(s).contains(mac_bytes) {
            let sec_ref = canonical_uci_ref(&dhcp_uci, idx);
            let _ = run_uci_quiet(&["delete", &format!("dhcp.{sec_ref}")]);
            removed = true;
        }
    }
    if removed {
        run_uci(&["commit", "dhcp"])?;
        spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    }
    Ok(removed)
}

/// Apply or remove a real MAC block rule in live `/etc/config/firewall` + `/etc/config/sqm-npu`
/// so both CPU-routed and NPU-offloaded flows for the MAC are enforced immediately.
fn apply_live_client_block(mac_bytes: &[u8; 6], block: bool) -> Result<(), String> {
    let hex12 = mac_hex12(mac_bytes);
    let mac_upper = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
    );
    let sec = format!("ferro_blk_{hex12}");

    if block {
        run_uci_set_kv(&format!("firewall.{sec}"), "rule")?;
        run_uci_set_kv(&format!("firewall.{sec}.name"), &format!("ferro_block_{hex12}"))?;
        run_uci_set_kv(&format!("firewall.{sec}.src"), "lan")?;
        run_uci_set_kv(&format!("firewall.{sec}.dest"), "wan")?;
        run_uci_set_kv(&format!("firewall.{sec}.src_mac"), &mac_upper)?;
        run_uci_set_kv(&format!("firewall.{sec}.target"), "DROP")?;
        run_uci_set_kv(&format!("firewall.{sec}.enabled"), "1")?;
        run_uci(&["commit", "firewall"])?;
        spawn_detached("/etc/init.d/firewall", &["reload"]);

        if Path::new("/etc/config/sqm-npu").exists() {
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}"), "mac_policy");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.mac"), &mac_upper);
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.mode"), "block");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.action"), "block");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.enabled"), "1");
            let _ = run_uci(&["commit", "sqm-npu"]);
            spawn_detached("/usr/sbin/sqm-npu-ctl", &["sync-mac-policy", "--force"]);
        }
    } else {
        let _ = run_uci_quiet(&["delete", &format!("firewall.{sec}")]);
        let _ = run_uci(&["commit", "firewall"]);
        spawn_detached("/etc/init.d/firewall", &["reload"]);

        if Path::new("/etc/config/sqm-npu").exists() {
            let _ = run_uci_quiet(&["delete", &format!("sqm-npu.{sec}")]);
            let _ = run_uci(&["commit", "sqm-npu"]);
            spawn_detached("/usr/sbin/sqm-npu-ctl", &["sync-mac-policy", "--force"]);
        }
    }
    Ok(())
}

pub fn handle_client_action(
    mac_raw: &str,
    req: &HttpRequest,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "rate_limit".to_string());
    let live = is_live_openwrt_host(tx_state_dir);

    match action.as_str() {
        "block" | "unblock" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let path = tx_state_dir.join("client_blocks.tsv");
            let mut map = load_tsv_map(&path);
            let is_block = action == "block";
            if is_block {
                map.insert(norm.clone(), "blocked".to_string());
            } else {
                map.remove(&norm);
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                if let Err(e) = apply_live_client_block(&mac_bytes, is_block) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                let _ = fs::remove_file(&path);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                if applied_live {
                    HwProgrammed::True
                } else {
                    HwProgrammed::NotApplicable
                },
                format!(
                    "client {norm} {action} {}",
                    if applied_live {
                        "committed to firewall/sqm-npu and applied"
                    } else {
                        "persisted"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("action", &action);
            w.kv_bool("blocked", is_block);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "static_bind" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let ip = extract_json_string(body, "ip").unwrap_or_default();
            let name = extract_json_string(body, "hostname")
                .or_else(|| extract_json_string(body, "name"))
                .unwrap_or_else(|| "host".to_string());
            if ip.parse::<std::net::Ipv4Addr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid IPv4 address for static_bind",
                    request_id,
                );
            }
            let clean_name = clean_tsv_cell(&name);
            if !is_valid_uci_value(&clean_name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid hostname for static_bind",
                    request_id,
                );
            }
            let path = tx_state_dir.join("static_leases.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(norm.as_str()));
            rows.push(vec![norm.clone(), ip.clone(), clean_name.clone()]);
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            if !clean_name.is_empty() && clean_name != "host" {
                let npath = tx_state_dir.join("client_names.tsv");
                let mut nmap = load_tsv_map(&npath);
                nmap.insert(norm.clone(), clean_name.clone());
                let _ = save_tsv_map(&npath, &nmap);
            }
            let mut applied_live = false;
            if live {
                let dns_safe_name = is_valid_rfc1123_hostname(&clean_name)
                    .then_some(clean_name.as_str());
                if let Err(e) = apply_live_dhcp_host(&mac_bytes, &norm, Some(&ip), dns_safe_name) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if !clean_name.is_empty()
                    && clean_name != "host"
                    && dns_safe_name.is_none()
                {
                    let _g = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    let mut store = load_client_meta(None);
                    store.notes.insert(norm.clone(), clean_name.clone());
                    let _ = save_client_meta(None, &store);
                }
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(tx_state_dir.join("client_names.tsv"));
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "static DHCP binding {norm} -> {ip} {}",
                    if applied_live {
                        "committed to UCI dhcp and dnsmasq reloaded"
                    } else {
                        "saved"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("ip", &ip);
            w.kv_str("hostname", &clean_name);
            w.kv_str("action", "static_bind");
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "unbind_static" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let path = tx_state_dir.join("static_leases.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(norm.as_str()));
            let _ = save_tsv_rows(&path, &rows);
            let mut applied_live = false;
            if live {
                if let Err(e) = apply_live_dhcp_unbind(&mac_bytes) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("static DHCP binding for {norm} removed"),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("action", "unbind_static");
            w.kv_bool("static_bound", false);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "rename" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let raw_name = extract_json_string(body, "note")
                .or_else(|| extract_json_string(body, "nickname"))
                .or_else(|| extract_json_string(body, "remark"))
                .or_else(|| extract_json_string(body, "hostname"))
                .or_else(|| extract_json_string(body, "name"))
                .unwrap_or_default();
            let clean_name = clean_tsv_cell(&raw_name);
            if clean_name.is_empty()
                || clean_name.chars().count() > 64
                || !is_valid_uci_value(&clean_name)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid nickname/name for rename (1..=64 chars)",
                    request_id,
                );
            }
            let npath = tx_state_dir.join("client_names.tsv");
            let mut nmap = load_tsv_map(&npath);
            nmap.insert(norm.clone(), clean_name.clone());
            if let Err(e) = save_tsv_map(&npath, &nmap) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            // P0: Store friendly UTF-8 nickname in `/etc/ferro/client-meta.json` WITHOUT
            // locking dynamic IP into `/etc/config/dhcp` or polluting dnsmasq hostnames!
            let mut applied_live = false;
            if live {
                let _g = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let mut store = load_client_meta(None);
                store.notes.insert(norm.clone(), clean_name.clone());
                if let Err(e) = save_client_meta(None, &store) {
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
                let _ = fs::remove_file(&npath);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "client {norm} nickname set to '{clean_name}'{}",
                    if applied_live {
                        " (saved to /etc/ferro/client-meta.json)"
                    } else {
                        ""
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("hostname", &clean_name);
            w.kv_str("name", &clean_name);
            w.kv_str("note", &clean_name);
            w.kv_str("action", "rename");
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => handle_traffic_limits_set(req, hw_slots, board, Some(mac_raw), request_id),
    }
}

#[cfg(test)]
mod tests {
    use super::super::shared::test_support::{make_req, resp_body, temp_dir};
    use super::*;

    #[test]
    fn client_rename_static_bind_and_block_reflect_in_clients_list() {
        let dir = temp_dir("clients_act");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 02:aa:bb:cc:dd:ee 192.168.100.55 oldname *\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let hw = Mutex::new(HwRateSlotManager::new());

        let r_ren = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"rename\",\"hostname\":\"MacBook-Pro\",\"name\":\"MacBook-Pro\"}"),
            &tx,
            &hw,
            &board,
            "r1",
        );
        assert_eq!(r_ren.status, 200, "{}", resp_body(&r_ren));

        let r_bind = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"static_bind\",\"ip\":\"192.168.100.55\",\"hostname\":\"MacBook-Pro\"}"),
            &tx,
            &hw,
            &board,
            "r2",
        );
        assert_eq!(r_bind.status, 200, "{}", resp_body(&r_bind));

        let r_blk = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"block\"}"),
            &tx,
            &hw,
            &board,
            "r3",
        );
        assert_eq!(r_blk.status, 200, "{}", resp_body(&r_blk));

        let list = handle_clients_list(Some(&sys), &tx, &hw, &board);
        let body = resp_body(&list);
        assert!(body.contains("\"hostname\":\"MacBook-Pro\""), "{body}");
        assert!(body.contains("\"static_bound\":true"), "{body}");
        assert!(body.contains("\"static_ip\":\"192.168.100.55\""), "{body}");
        assert!(body.contains("\"blocked\":true"), "{body}");

        // Also verify persistent UCI firewall DROP rule marks client blocked even without TSV
        let _ = fs::remove_file(tx.join("client_blocks.tsv"));
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::write(
            sys.join("etc/config/firewall"),
            "config rule 'ferro_blk_02aabbccddee'\n\
             \toption src 'lan'\n\
             \toption dest 'wan'\n\
             \toption src_mac '02:AA:BB:CC:DD:EE'\n\
             \toption target 'DROP'\n\
             \toption enabled '1'\n",
        )
        .unwrap();
        let list_uci = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(list_uci.contains("\"blocked\":true"), "{list_uci}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_clients_groups_crud_notes_dhcp_list_mac_and_policy_block() {
        let dir = temp_dir("v420_clients");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 aa:bb:cc:dd:ee:01 192.168.100.11 iphone-16 *\n",
        )
        .unwrap();
        // DHCP config using `list mac` (OpenWrt 25.12 standard)
        fs::write(
            sys.join("etc/config/dhcp"),
            "config host 'h_phone'\n\tlist mac 'AA:BB:CC:DD:EE:01'\n\toption ip '192.168.100.11'\n\toption name 'iphone-16'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config mac_policy 'ferro_blk_aabbccddee01'\n\toption mac 'aa:bb:cc:dd:ee:01'\n\toption mode 'block'\n\toption enabled '1'\n\
             config host_limit 'hl_aabbccddee02'\n\toption mac 'aa:bb:cc:dd:ee:02'\n\toption up_kbps '500'\n\toption down_kbps '2500'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let hw = Mutex::new(HwRateSlotManager::new());

        // 1. POST /api/clients/groups: save_group + set_note (UTF-8 nickname)
        let g_save = handle_clients_groups_post(
            &make_req(r#"{"action":"save_group","name":"儿童设备","members":["AA:BB:CC:DD:EE:01"],"note":"晚上10点断网"}"#),
            Some(&sys),
            &board,
            "cg-1",
        );
        assert_eq!(g_save.status, 200, "{}", resp_body(&g_save));

        let n_save = handle_clients_groups_post(
            &make_req(r#"{"action":"set_note","mac":"aa:bb:cc:dd:ee:01","name":"小明的 iPhone","note":""}"#),
            Some(&sys),
            &board,
            "cg-2",
        );
        assert_eq!(n_save.status, 200, "{}", resp_body(&n_save));

        // GET /api/clients/groups echoes both groups & notes
        let g_get = resp_body(&handle_clients_groups(Some(&sys), &board));
        assert!(g_get.contains(r#""name":"儿童设备""#), "{g_get}");
        assert!(g_get.contains(r#""label":"儿童设备""#), "{g_get}");
        assert!(g_get.contains(r#""aa:bb:cc:dd:ee:01":"小明的 iPhone""#), "{g_get}");

        // GET /api/clients/list merges UTF-8 nickname, groups, DHCP list mac static_bound, and block
        let list_b = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(list_b.contains(r#""hostname":"小明的 iPhone""#), "{list_b}");
        assert!(list_b.contains(r#""dhcp_hostname":"iphone-16""#), "{list_b}");
        assert!(list_b.contains(r#""groups":["儿童设备"]"#), "{list_b}");
        assert!(list_b.contains(r#""static_bound":true"#), "{list_b}");
        assert!(list_b.contains(r#""blocked":true"#), "{list_b}");
        assert!(list_b.contains(r#""access_type":"wired""#), "{list_b}");
        // dnsmasq /etc/config/dhcp must NOT have been polluted with UTF-8 nickname
        let dhcp_raw = fs::read_to_string(sys.join("etc/config/dhcp")).unwrap();
        assert!(!dhcp_raw.contains("小明"), "dnsmasq dhcp config polluted!");

        // GET /api/clients/policy properly distinguishes block vs rate_limit with real up_kbps/down_kbps
        let pol_b = resp_body(&handle_clients_policy(Some(&sys), &board));
        assert!(pol_b.contains(r#""name":"ferro_blk_aabbccddee01""#), "{pol_b}");
        assert!(pol_b.contains(r#""action_kind":"block""#), "{pol_b}");
        assert!(pol_b.contains(r#""up_kbps":500"#), "{pol_b}");
        assert!(pol_b.contains(r#""down_kbps":2500"#), "{pol_b}");

        // delete_group removes group cleanly
        let g_del = handle_clients_groups_post(
            &make_req(r#"{"action":"delete_group","name":"儿童设备"}"#),
            Some(&sys),
            &board,
            "cg-3",
        );
        assert_eq!(g_del.status, 200, "{}", resp_body(&g_del));
        let g_after = resp_body(&handle_clients_groups(Some(&sys), &board));
        assert!(!g_after.contains("儿童设备"), "{g_after}");

        let _ = fs::remove_dir_all(&dir);
    }
}
