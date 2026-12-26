// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust 5-Tier LAN & Mesh Device Identity Engine (`ferro-apid`).
//!
//! Zero external crates, zero flash wear, bounded memory (<= 512 records):
//! 1. Active/passive mDNS / DNS-SD (`224.0.0.251:5353`): `.local` hostnames, service instance
//!    friendly names (`_airplay`, `_raop`, `_hap`, `_device-info`, `_smb`, `_miio`, `_googlecast`),
//!    and TXT `model=` / `md=` / `fn=` records.
//! 2. SSDP / UPnP (`239.255.255.250:1900`) + NetBIOS NBSTAT (`UDP/137`): fetches `<friendlyName>`,
//!    `<modelName>`, `<manufacturer>` strictly from private RFC1918 LAN IPs present in our ARP table.
//! 3. DHCP Option 60 (`DNSMASQ_VENDOR_CLASS`) & Option 55 (`DNSMASQ_REQUESTED_OPTIONS`) fingerprints
//!    recorded by `/etc/hotplug.d/dhcp/25-ferro-dhcp-fp` into RAM `/tmp/ferro-dhcp-fp.tsv` — identifies
//!    iOS / macOS / Android / Windows / Linux / consoles even when randomized privacy MACs are enabled.
//! 4. Embedded compact OUI brand table (top real-world consumer / smart-home / router / NAS vendors),
//!    explicitly detecting IEEE locally-administered randomized MACs (`mac[0] & 0x02 != 0`) so
//!    randomized MACs are never misattributed to a fake OUI vendor.
//! 5. Hostname & model keyword inference + deterministic priority merge shared across main-router
//!    `/api/clients/list`, `/api/overview`, and `/api/wireless/mesh` sub-node client lists.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::libc_ffi::monotonic_ms;

use crate::snapshot::resolve_in_sysroot;

pub const DHCP_FP_REL_PATH: &str = "/tmp/ferro-dhcp-fp.tsv";
const MAX_CACHED_DEVICES: usize = 512;
const DISCOVERY_INTERVAL_SECS: u64 = 120;
const INITIAL_DISCOVERY_DELAY_SECS: u64 = 8;

/// Discovered network identity metadata (from mDNS / SSDP / NetBIOS) stored per MAC in RAM.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub friendly_name: String,
    pub mdns_host: String,
    pub netbios_name: String,
    pub model: String,
    pub vendor: String,
    pub category: String,
    pub source: String, // "mdns" | "ssdp" | "netbios"
    pub updated_ms: u64,
}

/// DHCP Option 60 / 55 / 12 record captured by `/etc/hotplug.d/dhcp/25-ferro-dhcp-fp`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhcpFingerprintRecord {
    pub vendor_class: String,
    pub req_opts: String,
    pub supplied_host: String,
}

/// Final resolved identity for any LAN or Mesh client.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub best_name: String,
    pub vendor: String,
    pub model: String,
    pub os_hint: String,
    pub category: String,
    pub name_source: String, // "mdns"|"ssdp"|"netbios"|"dhcp"|"dhcp_fp"|"oui"|""
    pub randomized_mac: bool,
}

#[derive(Default)]
struct DiscoveryCache {
    by_mac: HashMap<String, DiscoveredDevice>,
}

static DISCOVERY_CACHE: OnceLock<Mutex<DiscoveryCache>> = OnceLock::new();

fn cache_lock() -> &'static Mutex<DiscoveryCache> {
    DISCOVERY_CACHE.get_or_init(|| Mutex::new(DiscoveryCache::default()))
}

/// Snapshot current live discovered map (empty when `sysroot.is_some()` so unit tests stay isolated).
pub fn snapshot_discovered_devices(sysroot: Option<&Path>) -> HashMap<String, DiscoveredDevice> {
    if sysroot.is_some() {
        return HashMap::new();
    }
    cache_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .by_mac
        .clone()
}

/// Upsert one discovered record into the RAM cache, preserving higher-priority fields.
fn upsert_discovered(mac: &str, incoming: DiscoveredDevice) {
    let Some(mb) = parse_mac_str(mac) else {
        return;
    };
    if mb == [0u8; 6] || mb == [0xff; 6] || (mb[0] & 0x01) != 0 {
        return;
    }
    let norm = format_mac_str(&mb);
    let mut guard = cache_lock().lock().unwrap_or_else(|e| e.into_inner());
    if !guard.by_mac.contains_key(&norm) && guard.by_mac.len() >= MAX_CACHED_DEVICES {
        // Evict oldest entry
        if let Some(oldest_k) = guard
            .by_mac
            .iter()
            .min_by_key(|(_, v)| v.updated_ms)
            .map(|(k, _)| k.clone())
        {
            guard.by_mac.remove(&oldest_k);
        }
    }
    let cur = guard.by_mac.entry(norm).or_default();
    if !incoming.friendly_name.is_empty()
        && (cur.friendly_name.is_empty()
            || incoming.source == "mdns"
            || (incoming.source == "ssdp" && cur.source != "mdns"))
    {
        cur.friendly_name = incoming.friendly_name;
        cur.source = incoming.source.clone();
    }
    if !incoming.mdns_host.is_empty() {
        cur.mdns_host = incoming.mdns_host;
        if cur.source.is_empty() {
            cur.source = "mdns".to_string();
        }
    }
    if !incoming.netbios_name.is_empty() {
        cur.netbios_name = incoming.netbios_name;
        if cur.source.is_empty() {
            cur.source = "netbios".to_string();
        }
    }
    if !incoming.model.is_empty() && cur.model.is_empty() {
        cur.model = incoming.model;
    }
    if !incoming.vendor.is_empty() && cur.vendor.is_empty() {
        cur.vendor = incoming.vendor;
    }
    if !incoming.category.is_empty() && cur.category.is_empty() {
        cur.category = incoming.category;
    }
    cur.updated_ms = incoming.updated_ms.max(1);
}

/// True if the IEEE locally-administered bit (bit 1 of octet 0) is set (randomized privacy MAC).
pub fn is_randomized_mac(mac_bytes: &[u8; 6]) -> bool {
    (mac_bytes[0] & 0x02) != 0
}

// ============================================================================
// Pure `.rodata` Value-Typed OUI Vendor Table (0 pointers, 0 `.data.rel.ro` relocations)
// Covers high-frequency consumer phones, PCs, routers, NAS & Chinese IoT brands.
// ============================================================================
const V_APPLE: u8 = 0;
const V_QNAP: u8 = 1;
const V_VMWARE: u8 = 2;
const V_SYNOLOGY: u8 = 3;
const V_HYPERV: u8 = 4;
const V_ZTE: u8 = 5;
const V_INTEL: u8 = 6;
const V_REALTEK: u8 = 7;
const V_HUAWEI: u8 = 8;
const V_XIAOMI: u8 = 9;
const V_VBOX: u8 = 10;
const V_ASUS: u8 = 11;
const V_GIGABYTE: u8 = 12;
const V_BROADLINK: u8 = 13;
const V_ESPRESSIF: u8 = 14;
const V_RPI: u8 = 15;
const V_GOOGLE: u8 = 16;
const V_AQARA: u8 = 17;
const V_MICROSOFT: u8 = 18;
const V_SONOS: u8 = 19;
const V_TPLINK: u8 = 20;
const V_ROBOROCK: u8 = 21;
const V_HIKVISION: u8 = 22;
const V_TENDA: u8 = 23;
const V_TUYA: u8 = 24;

const C_LAPTOP: u8 = 0;
const C_NAS: u8 = 1;
const C_ROUTER: u8 = 2;
const C_DESKTOP: u8 = 3;
const C_PHONE: u8 = 4;
const C_IOT: u8 = 5;
const C_SPEAKER: u8 = 6;
const C_GAME: u8 = 7;
const C_CAMERA: u8 = 8;

const fn oui_vendor_str(id: u8) -> &'static str {
    match id {
        V_APPLE => "Apple",
        V_QNAP => "威联通 QNAP",
        V_VMWARE => "VMware",
        V_SYNOLOGY => "群晖 Synology",
        V_HYPERV => "Microsoft Hyper-V",
        V_ZTE => "中兴 ZTE",
        V_INTEL => "Intel",
        V_REALTEK => "Realtek",
        V_HUAWEI => "华为 Huawei",
        V_XIAOMI => "小米 Xiaomi",
        V_VBOX => "VirtualBox",
        V_ASUS => "华硕 ASUS",
        V_GIGABYTE => "技嘉 Gigabyte",
        V_BROADLINK => "博联 BroadLink",
        V_ESPRESSIF => "乐鑫 Espressif",
        V_RPI => "树莓派 Raspberry Pi",
        V_GOOGLE => "Google",
        V_AQARA => "绿米 Aqara",
        V_MICROSOFT => "Microsoft",
        V_SONOS => "Sonos",
        V_TPLINK => "TP-Link",
        V_ROBOROCK => "Roborock 石头",
        V_HIKVISION => "海康威视 Hikvision",
        V_TENDA => "腾达 Tenda",
        V_TUYA => "涂鸦 Tuya",
        _ => "",
    }
}

const fn oui_category_str(id: u8) -> &'static str {
    match id {
        C_LAPTOP => "laptop",
        C_NAS => "nas",
        C_ROUTER => "router",
        C_DESKTOP => "desktop",
        C_PHONE => "phone",
        C_IOT => "iot",
        C_SPEAKER => "speaker",
        C_GAME => "game",
        C_CAMERA => "camera",
        _ => "",
    }
}

static OUI_TABLE: [([u8; 3], u8, u8); 191] = [
    ([0x00, 0x03, 0x93], V_APPLE, C_LAPTOP),
    ([0x00, 0x05, 0x02], V_APPLE, C_LAPTOP),
    ([0x00, 0x08, 0x9b], V_QNAP, C_NAS),
    ([0x00, 0x0a, 0x27], V_APPLE, C_LAPTOP),
    ([0x00, 0x0a, 0x95], V_APPLE, C_LAPTOP),
    ([0x00, 0x0c, 0x29], V_VMWARE, C_NAS),
    ([0x00, 0x0d, 0x93], V_APPLE, C_LAPTOP),
    ([0x00, 0x11, 0x24], V_APPLE, C_LAPTOP),
    ([0x00, 0x11, 0x32], V_SYNOLOGY, C_NAS),
    ([0x00, 0x14, 0x51], V_APPLE, C_LAPTOP),
    ([0x00, 0x15, 0x5d], V_HYPERV, C_NAS),
    ([0x00, 0x16, 0xcb], V_APPLE, C_LAPTOP),
    ([0x00, 0x17, 0xf2], V_APPLE, C_LAPTOP),
    ([0x00, 0x19, 0xc6], V_ZTE, C_ROUTER),
    ([0x00, 0x19, 0xe3], V_APPLE, C_LAPTOP),
    ([0x00, 0x1b, 0x21], V_INTEL, C_DESKTOP),
    ([0x00, 0x1b, 0x63], V_APPLE, C_LAPTOP),
    ([0x00, 0x1c, 0xb3], V_APPLE, C_LAPTOP),
    ([0x00, 0x1d, 0x4f], V_APPLE, C_LAPTOP),
    ([0x00, 0x1e, 0x52], V_APPLE, C_LAPTOP),
    ([0x00, 0x1e, 0x73], V_ZTE, C_ROUTER),
    ([0x00, 0x1e, 0xc2], V_APPLE, C_LAPTOP),
    ([0x00, 0x1f, 0x5b], V_APPLE, C_LAPTOP),
    ([0x00, 0x1f, 0xf3], V_APPLE, C_LAPTOP),
    ([0x00, 0x21, 0xe9], V_APPLE, C_PHONE),
    ([0x00, 0x22, 0x41], V_APPLE, C_PHONE),
    ([0x00, 0x23, 0x12], V_APPLE, C_LAPTOP),
    ([0x00, 0x23, 0x32], V_APPLE, C_LAPTOP),
    ([0x00, 0x23, 0x6c], V_APPLE, C_PHONE),
    ([0x00, 0x23, 0xdf], V_APPLE, C_LAPTOP),
    ([0x00, 0x24, 0x36], V_APPLE, C_LAPTOP),
    ([0x00, 0x25, 0x00], V_APPLE, C_LAPTOP),
    ([0x00, 0x25, 0x4b], V_APPLE, C_LAPTOP),
    ([0x00, 0x25, 0xbc], V_APPLE, C_PHONE),
    ([0x00, 0x26, 0x08], V_APPLE, C_PHONE),
    ([0x00, 0x26, 0x4a], V_APPLE, C_LAPTOP),
    ([0x00, 0x26, 0xb0], V_APPLE, C_PHONE),
    ([0x00, 0x26, 0xbb], V_APPLE, C_LAPTOP),
    ([0x00, 0x50, 0x56], V_VMWARE, C_NAS),
    ([0x00, 0x6b, 0x6f], V_ZTE, C_ROUTER),
    ([0x00, 0xe0, 0x4c], V_REALTEK, C_DESKTOP),
    ([0x00, 0xe0, 0xfc], V_HUAWEI, C_ROUTER),
    // Xiaomi / Mi / Aqara / IoT / Phones / Routers
    ([0x04, 0xcf, 0x8c], V_XIAOMI, C_IOT),
    ([0x04, 0xf9, 0x38], V_HUAWEI, C_PHONE),
    ([0x08, 0x00, 0x27], V_VBOX, C_NAS),
    ([0x08, 0x62, 0x66], V_ASUS, C_ROUTER),
    ([0x0c, 0x1d, 0xaf], V_XIAOMI, C_PHONE),
    ([0x0c, 0x98, 0x38], V_XIAOMI, C_PHONE),
    ([0x10, 0x2a, 0xb3], V_XIAOMI, C_PHONE),
    ([0x10, 0x47, 0x80], V_HUAWEI, C_PHONE),
    ([0x14, 0x10, 0x9f], V_APPLE, C_LAPTOP),
    ([0x14, 0xf6, 0x5a], V_XIAOMI, C_PHONE),
    ([0x18, 0x59, 0x36], V_XIAOMI, C_IOT),
    ([0x18, 0xf0, 0xe4], V_XIAOMI, C_IOT),
    ([0x1c, 0x1b, 0x0d], V_GIGABYTE, C_DESKTOP),
    ([0x20, 0x32, 0x33], V_BROADLINK, C_IOT),
    ([0x20, 0x47, 0xda], V_XIAOMI, C_PHONE),
    ([0x20, 0x82, 0xc0], V_XIAOMI, C_PHONE),
    ([0x20, 0xf3, 0xa3], V_HUAWEI, C_PHONE),
    ([0x24, 0x0a, 0xc4], V_ESPRESSIF, C_IOT),
    ([0x24, 0x5e, 0xbe], V_QNAP, C_NAS),
    ([0x24, 0x6f, 0x28], V_ESPRESSIF, C_IOT),
    ([0x28, 0x31, 0x52], V_HUAWEI, C_PHONE),
    ([0x28, 0x6c, 0x07], V_XIAOMI, C_IOT),
    ([0x28, 0xcf, 0xe9], V_APPLE, C_LAPTOP),
    ([0x28, 0xd1, 0x27], V_XIAOMI, C_IOT),
    ([0x28, 0xe3, 0x1f], V_XIAOMI, C_PHONE),
    ([0x2c, 0x95, 0x7f], V_ZTE, C_ROUTER),
    ([0x2c, 0xcf, 0x67], V_RPI, C_NAS),
    ([0x30, 0xae, 0xa4], V_ESPRESSIF, C_IOT),
    ([0x34, 0x4b, 0x50], V_ZTE, C_ROUTER),
    ([0x34, 0x6b, 0xd3], V_HUAWEI, C_PHONE),
    ([0x34, 0x80, 0xb3], V_XIAOMI, C_PHONE),
    ([0x34, 0xce, 0x00], V_XIAOMI, C_IOT),
    ([0x38, 0xa4, 0xed], V_XIAOMI, C_PHONE),
    ([0x3c, 0x07, 0x54], V_APPLE, C_LAPTOP),
    ([0x3c, 0x28, 0x6d], V_GOOGLE, C_SPEAKER),
    ([0x3c, 0x71, 0xbf], V_ESPRESSIF, C_IOT),
    ([0x3c, 0xbd, 0x3e], V_XIAOMI, C_PHONE),
    ([0x40, 0x31, 0x3c], V_XIAOMI, C_IOT),
    ([0x40, 0x33, 0x1a], V_APPLE, C_PHONE),
    ([0x40, 0xf5, 0x20], V_ESPRESSIF, C_IOT),
    ([0x44, 0x23, 0x7c], V_XIAOMI, C_IOT),
    ([0x48, 0x46, 0xfb], V_HUAWEI, C_PHONE),
    ([0x4c, 0x49, 0xe3], V_XIAOMI, C_PHONE),
    ([0x4c, 0x63, 0x71], V_XIAOMI, C_IOT),
    ([0x4c, 0xac, 0x0a], V_ZTE, C_ROUTER),
    ([0x50, 0x64, 0x2b], V_XIAOMI, C_IOT),
    ([0x50, 0x8f, 0x4c], V_XIAOMI, C_PHONE),
    ([0x50, 0x92, 0x6a], V_XIAOMI, C_IOT),
    ([0x50, 0xec, 0x50], V_XIAOMI, C_IOT),
    ([0x54, 0x48, 0xe6], V_AQARA, C_IOT),
    ([0x54, 0xef, 0x44], V_AQARA, C_IOT),
    ([0x58, 0x44, 0x98], V_XIAOMI, C_PHONE),
    ([0x58, 0x82, 0xa8], V_MICROSOFT, C_GAME),
    ([0x5c, 0xaa, 0xfd], V_SONOS, C_SPEAKER),
    ([0x5c, 0xb3, 0x95], V_HUAWEI, C_PHONE),
    ([0x5c, 0xcf, 0x7f], V_ESPRESSIF, C_IOT),
    ([0x5c, 0xf9, 0x38], V_APPLE, C_LAPTOP),
    ([0x60, 0x01, 0x94], V_ESPRESSIF, C_IOT),
    ([0x60, 0x7e, 0xa4], V_XIAOMI, C_IOT),
    ([0x64, 0x09, 0x80], V_XIAOMI, C_IOT),
    ([0x64, 0x90, 0xc1], V_XIAOMI, C_IOT),
    ([0x64, 0xb4, 0x73], V_XIAOMI, C_PHONE),
    ([0x64, 0xcc, 0x2e], V_XIAOMI, C_PHONE),
    ([0x68, 0x1a, 0xb2], V_ZTE, C_ROUTER),
    ([0x68, 0xa8, 0x6d], V_APPLE, C_LAPTOP),
    ([0x68, 0xc6, 0x3a], V_ESPRESSIF, C_IOT),
    ([0x6c, 0x40, 0x08], V_APPLE, C_LAPTOP),
    ([0x6c, 0x5a, 0xb0], V_TPLINK, C_ROUTER),
    ([0x6c, 0xb1, 0x58], V_TPLINK, C_ROUTER),
    ([0x70, 0x56, 0x81], V_APPLE, C_PHONE),
    ([0x70, 0x72, 0x3c], V_HUAWEI, C_PHONE),
    ([0x74, 0x23, 0x44], V_XIAOMI, C_PHONE),
    ([0x74, 0x51, 0xba], V_XIAOMI, C_PHONE),
    ([0x78, 0x02, 0xf8], V_XIAOMI, C_PHONE),
    ([0x78, 0x11, 0xdc], V_XIAOMI, C_IOT),
    ([0x78, 0x28, 0xca], V_SONOS, C_SPEAKER),
    ([0x78, 0x52, 0x37], V_ZTE, C_ROUTER),
    ([0x78, 0xca, 0x39], V_APPLE, C_LAPTOP),
    ([0x7c, 0x1d, 0xd9], V_XIAOMI, C_PHONE),
    ([0x7c, 0x49, 0xeb], V_XIAOMI, C_IOT),
    ([0x7c, 0x9e, 0xbd], V_ESPRESSIF, C_IOT),
    ([0x80, 0x35, 0xc1], V_XIAOMI, C_PHONE),
    ([0x80, 0xad, 0x16], V_XIAOMI, C_PHONE),
    ([0x84, 0x74, 0x2a], V_ZTE, C_ROUTER),
    ([0x84, 0xcc, 0xa8], V_ESPRESSIF, C_IOT),
    ([0x84, 0xf3, 0xeb], V_ESPRESSIF, C_IOT),
    ([0x88, 0x66, 0xa5], V_APPLE, C_LAPTOP),
    ([0x88, 0xcf, 0x98], V_HUAWEI, C_PHONE),
    ([0x8c, 0xbe, 0xbe], V_XIAOMI, C_PHONE),
    ([0x8c, 0xd0, 0xb2], V_XIAOMI, C_IOT),
    ([0x90, 0x09, 0xd0], V_SYNOLOGY, C_NAS),
    ([0x90, 0xb9, 0x42], V_ZTE, C_ROUTER),
    ([0x94, 0xb9, 0x7e], V_ESPRESSIF, C_IOT),
    ([0x98, 0x01, 0xa7], V_APPLE, C_LAPTOP),
    ([0x98, 0xfa, 0xe3], V_XIAOMI, C_PHONE),
    ([0x9c, 0x2e, 0xa1], V_XIAOMI, C_PHONE),
    ([0x9c, 0x99, 0xa0], V_XIAOMI, C_PHONE),
    ([0x9c, 0xd2, 0x4b], V_ZTE, C_ROUTER),
    ([0xa0, 0x86, 0xc6], V_XIAOMI, C_PHONE),
    ([0xa4, 0x5e, 0x60], V_APPLE, C_LAPTOP),
    ([0xa4, 0x77, 0x33], V_GOOGLE, C_SPEAKER),
    ([0xa4, 0xbe, 0x2b], V_HUAWEI, C_PHONE),
    ([0xa4, 0xcf, 0x12], V_ESPRESSIF, C_IOT),
    ([0xa8, 0x9c, 0xed], V_XIAOMI, C_PHONE),
    ([0xac, 0xbc, 0x32], V_APPLE, C_LAPTOP),
    ([0xac, 0xc1, 0xee], V_XIAOMI, C_PHONE),
    ([0xb0, 0x4a, 0x39], V_ROBOROCK, C_IOT),
    ([0xb0, 0xe2, 0x35], V_XIAOMI, C_PHONE),
    ([0xb4, 0xb3, 0x62], V_ZTE, C_ROUTER),
    ([0xb4, 0xe6, 0x2d], V_ESPRESSIF, C_IOT),
    ([0xb8, 0x27, 0xeb], V_RPI, C_NAS),
    ([0xb8, 0xe8, 0x56], V_APPLE, C_LAPTOP),
    ([0xbc, 0x32, 0x5f], V_HIKVISION, C_CAMERA),
    ([0xbc, 0x92, 0x6b], V_APPLE, C_PHONE),
    ([0xc0, 0x51, 0x7e], V_HIKVISION, C_CAMERA),
    ([0xc4, 0x0b, 0xcb], V_XIAOMI, C_PHONE),
    ([0xc4, 0x4f, 0x33], V_ESPRESSIF, C_IOT),
    ([0xc8, 0x2a, 0x14], V_APPLE, C_LAPTOP),
    ([0xc8, 0x3a, 0x35], V_TENDA, C_ROUTER),
    ([0xc8, 0xd1, 0x5e], V_HUAWEI, C_PHONE),
    ([0xcc, 0x1a, 0xfa], V_ZTE, C_ROUTER),
    ([0xcc, 0x50, 0xe3], V_ESPRESSIF, C_IOT),
    ([0xd0, 0x25, 0x98], V_APPLE, C_PHONE),
    ([0xd4, 0x6a, 0xa8], V_HUAWEI, C_PHONE),
    ([0xd4, 0x97, 0x0b], V_XIAOMI, C_PHONE),
    ([0xd8, 0x3a, 0xdd], V_RPI, C_NAS),
    ([0xd8, 0xf1, 0x5b], V_TUYA, C_IOT),
    ([0xdc, 0x2b, 0x2a], V_APPLE, C_PHONE),
    ([0xdc, 0x4f, 0x22], V_ESPRESSIF, C_IOT),
    ([0xdc, 0xa6, 0x32], V_RPI, C_NAS),
    ([0xe0, 0x24, 0x7f], V_HUAWEI, C_ROUTER),
    ([0xe0, 0xac, 0xcb], V_APPLE, C_PHONE),
    ([0xe4, 0x5f, 0x01], V_RPI, C_NAS),
    ([0xe4, 0x77, 0x23], V_ZTE, C_ROUTER),
    ([0xe4, 0xaa, 0xec], V_XIAOMI, C_IOT),
    ([0xe8, 0x9f, 0x80], V_ASUS, C_ROUTER),
    ([0xec, 0x41, 0x18], V_XIAOMI, C_IOT),
    ([0xec, 0xfa, 0xbc], V_ESPRESSIF, C_IOT),
    ([0xf0, 0x18, 0x98], V_APPLE, C_LAPTOP),
    ([0xf0, 0xb4, 0x29], V_XIAOMI, C_IOT),
    ([0xf4, 0x5c, 0x89], V_APPLE, C_LAPTOP),
    ([0xf4, 0x6d, 0xe2], V_ZTE, C_ROUTER),
    ([0xf4, 0x8b, 0x32], V_XIAOMI, C_PHONE),
    ([0xf4, 0xcf, 0xa2], V_ESPRESSIF, C_IOT),
    ([0xf4, 0xe3, 0xfb], V_HUAWEI, C_PHONE),
    ([0xf8, 0x32, 0xe4], V_ASUS, C_ROUTER),
    ([0xf8, 0xa4, 0x5f], V_XIAOMI, C_PHONE),
    ([0xfc, 0x25, 0x3f], V_APPLE, C_PHONE),
    ([0xfc, 0x64, 0xba], V_XIAOMI, C_PHONE),
];

pub fn lookup_oui(mac_bytes: &[u8; 6]) -> Option<(&'static str, &'static str)> {
    if is_randomized_mac(mac_bytes) {
        return None;
    }
    let key = [mac_bytes[0], mac_bytes[1], mac_bytes[2]];
    OUI_TABLE
        .binary_search_by_key(&key, |entry| entry.0)
        .ok()
        .map(|idx| {
            let (_, v_id, c_id) = OUI_TABLE[idx];
            (oui_vendor_str(v_id), oui_category_str(c_id))
        })
}

/// Load recorded DHCP Option 60 / 55 / 12 fingerprints from `<sysroot>/tmp/ferro-dhcp-fp.tsv`.
pub fn load_dhcp_fingerprints(sysroot: Option<&Path>) -> HashMap<String, DhcpFingerprintRecord> {
    let mut out = HashMap::new();
    let path = resolve_in_sysroot(sysroot, DHCP_FP_REL_PATH);
    let Ok(bytes) = fs::read(&path) else {
        return out;
    };
    let raw = String::from_utf8_lossy(&bytes);
    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            continue;
        }
        let Some(mb) = parse_mac_str(cols[0]) else {
            continue;
        };
        let mac = format_mac_str(&mb);
        out.insert(
            mac,
            DhcpFingerprintRecord {
                vendor_class: cols[1].trim().to_string(),
                req_opts: cols[2].trim().to_string(),
                supplied_host: cols[3].trim().to_string(),
            },
        );
    }
    out
}

/// Match DHCP Option 60 (Vendor Class) and Option 55 (Parameter Request List) to `(os_hint, vendor, category)`.
pub fn match_dhcp_fingerprint(
    vendor_class: &str,
    req_opts: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let vc = vendor_class.trim().to_ascii_lowercase();
    if !vc.is_empty() {
        if vc.starts_with("msft 5.0") || vc.starts_with("msft 98") {
            return Some(("Windows", "Microsoft", "desktop"));
        }
        if vc.contains("xbox") {
            return Some(("Xbox", "Microsoft", "game"));
        }
        if vc.starts_with("android-dhcp") || vc.contains("android") {
            return Some(("Android", "", "phone"));
        }
        if vc.contains("playstation") || vc.starts_with("ps4") || vc.starts_with("ps5") {
            return Some(("PlayStation", "Sony", "game"));
        }
        if vc.contains("nintendo") {
            return Some(("Nintendo Switch", "Nintendo", "game"));
        }
        if vc.contains("huawei") || vc.contains("hisi") {
            return Some(("HarmonyOS / Android", "华为 Huawei", "phone"));
        }
        if vc.contains("xiaomi") || vc.contains("miui") || vc.contains("hyperos") {
            return Some(("HyperOS / Android", "小米 Xiaomi", "phone"));
        }
        if vc.contains("synology") {
            return Some(("DSM", "群晖 Synology", "nas"));
        }
        if vc.contains("qnap") {
            return Some(("QTS", "威联通 QNAP", "nas"));
        }
        if vc.contains("apple") || vc.contains("macos") || vc.contains("darwin") {
            return Some(("Apple OS", "Apple", "laptop"));
        }
        if vc.starts_with("udhcp") {
            return Some(("Linux / IoT", "", "iot"));
        }
        if vc.starts_with("dhcpcd") {
            return Some(("Linux", "", "desktop"));
        }
    }

    let opts = req_opts.trim();
    if !opts.is_empty() {
        // Apple iOS / iPadOS / macOS signatures (always start with 1,121,3,6,15,... and end with 252)
        if opts.starts_with("1,121,3,6,15,") && (opts.contains(",119,") || opts.contains(",114,") || opts.ends_with(",252")) {
            let is_ios = opts.contains(",108,") || opts.contains(",114,");
            return Some((
                if is_ios { "iOS / macOS" } else { "macOS / iOS" },
                "Apple",
                if is_ios { "phone" } else { "laptop" },
            ));
        }
        // Windows 10/11 (always includes NetBIOS 44,46,47 + MS Classless Static Routes 249)
        if opts.contains(",44,46,47,") && opts.contains(",249") {
            return Some(("Windows", "Microsoft", "desktop"));
        }
        // Android (classic 1,3,6,15,26,28,51,58,59,43...)
        if opts.starts_with("1,3,6,15,26,28,51,58,59") {
            return Some(("Android", "", "phone"));
        }
        // Nintendo Switch / PlayStation
        if opts == "1,3,6,15,28,51,58,59" || opts == "1,3,6,15,28,51,58,59,43" {
            return Some(("Game Console", "", "game"));
        }
        // Embedded Linux / IoT udhcpc (1,3,6,12,15,28,42)
        if opts == "1,3,6,12,15,28,42" || opts == "1,3,6,15,28" || opts == "1,3,6,12,15,28" {
            return Some(("Linux / IoT", "", "iot"));
        }
    }
    None
}

fn is_generic_hostname(h: &str) -> bool {
    let lo = h.trim().to_ascii_lowercase();
    lo.is_empty()
        || lo == "*"
        || lo == "-"
        || lo == "localhost"
        || lo == "unknown"
        || lo == "host"
        || lo == "android"
        || lo == "dhcp"
}

/// Infer `(vendor, category, os_hint)` from a hostname or model string.
pub fn infer_from_name_or_model(text: &str) -> (&'static str, &'static str, &'static str) {
    let lo = text.trim().to_ascii_lowercase();
    if lo.is_empty() {
        return ("", "", "");
    }
    if lo.contains("iphone") {
        return ("Apple", "phone", "iOS");
    }
    if lo.contains("ipad") {
        return ("Apple", "tablet", "iPadOS");
    }
    if lo.contains("macbook") || lo.contains("imac") || lo.starts_with("mac") || lo.contains("mac-") || lo.contains("macmini") || lo.contains("macstudio") {
        return ("Apple", "laptop", "macOS");
    }
    if lo.contains("homepod") || lo.contains("audioaccessory") {
        return ("Apple", "speaker", "audioOS");
    }
    if lo.contains("appletv") || lo.contains("apple-tv") {
        return ("Apple", "tv", "tvOS");
    }
    if lo.contains("aircondition") || lo.contains("mibt") || lo.contains("空调") || lo.contains("ac-") {
        let v = if lo.contains("xiaomi") || lo.contains("mibt") || lo.contains("mijia") {
            "小米 Xiaomi"
        } else if lo.contains("midea") || lo.contains("美的") {
            "美的 Midea"
        } else if lo.contains("gree") || lo.contains("格力") {
            "格力 Gree"
        } else {
            ""
        };
        return (v, "iot", "IoT");
    }
    if lo.contains("pad") || lo.contains("tablet") || lo.contains("平板") {
        let v = if lo.contains("xiaomi") || lo.contains("redmi") {
            "小米 Xiaomi"
        } else if lo.contains("huawei") || lo.contains("matepad") {
            "华为 Huawei"
        } else {
            ""
        };
        return (v, "tablet", "Android");
    }
    if lo.contains("xiaomi") || lo.contains("redmi") || lo.contains("poco") || lo.contains("mijia") || lo.contains("lumi") || lo.contains("aqara") {
        let cat = if lo.contains("tv") || lo.contains("电视") || lo.contains("box") {
            "tv"
        } else if lo.contains("speaker") || lo.contains("xiaoai") || lo.contains("音箱") {
            "speaker"
        } else if lo.contains("cam") || lo.contains("ipc") || lo.contains("摄像") {
            "camera"
        } else if lo.contains("lumi") || lo.contains("aqara") || lo.contains("mijia") || lo.contains("lamp") || lo.contains("plug") || lo.contains("vacuum") || lo.contains("washer") {
            "iot"
        } else {
            "phone"
        };
        return ("小米 Xiaomi", cat, if cat == "phone" { "HyperOS / Android" } else { "" });
    }
    if lo.contains("huawei") || lo.contains("honor") || lo.contains("mate60") || lo.contains("mate70") || lo.contains("pura") {
        return ("华为 Huawei", "phone", "HarmonyOS");
    }
    if lo.contains("oppo") || lo.contains("oneplus") || lo.contains("realme") {
        return ("OPPO / OnePlus", "phone", "Android");
    }
    if lo.contains("vivo") || lo.contains("iqoo") {
        return ("vivo", "phone", "Android");
    }
    if lo.contains("galaxy") || lo.contains("samsung") {
        return ("三星 Samsung", "phone", "Android");
    }
    if lo.contains("synology") || lo.contains("diskstation") || lo.starts_with("ds") && lo.len() <= 8 && lo.as_bytes().get(2).is_some_and(|b| b.is_ascii_digit()) {
        return ("群晖 Synology", "nas", "DSM");
    }
    if lo.contains("qnap") {
        return ("威联通 QNAP", "nas", "QTS");
    }
    if lo.contains("ugreen") || lo.contains("dxp") || lo.contains("绿联") {
        return ("绿联 UGREEN", "nas", "UGOS");
    }
    if lo.contains("nas") || lo.contains("pve") || lo.contains("proxmox") || lo.contains("unraid") || lo.contains("truenas") || lo.contains("esxi") || lo.contains("openwrt") || lo.contains("ubuntu") || lo.contains("debian") {
        return ("", "nas", "Linux");
    }
    if lo.contains("desktop-") || lo.contains("win10") || lo.contains("win11") || lo.contains("windows") {
        return ("Microsoft", "desktop", "Windows");
    }
    if lo.contains("laptop-") || lo.contains("thinkpad") || lo.contains("matebook") || lo.contains("surface") {
        return ("", "laptop", "Windows");
    }
    if lo.contains("ps5") || lo.contains("ps4") || lo.contains("playstation") {
        return ("Sony", "game", "PlayStation");
    }
    if lo.contains("switch") || lo.contains("nintendo") {
        return ("Nintendo", "game", "Nintendo");
    }
    if lo.contains("xbox") {
        return ("Microsoft", "game", "Xbox");
    }
    if lo.contains("tv") || lo.contains("电视") || lo.contains("bravia") || lo.contains("hisense") || lo.contains("tcl") || lo.contains("chromecast") {
        return ("", "tv", "");
    }
    if lo.contains("sonos") || lo.contains("speaker") || lo.contains("音箱") {
        return ("", "speaker", "");
    }
    if lo.contains("printer") || lo.contains("hp-") || lo.contains("epson") || lo.contains("canon") || lo.contains("brother") || lo.contains("打印") {
        return ("", "printer", "");
    }
    if lo.contains("cam") || lo.contains("hikvision") || lo.contains("ezviz") || lo.contains("dahua") || lo.contains("ipc") || lo.contains("监控") {
        return ("", "camera", "");
    }
    if lo.contains("zxen") || lo.contains("g2760") || lo.contains("g100") || lo.contains("fttr") || lo.contains("router") {
        return ("中兴 ZTE", "router", "");
    }
    if lo.contains("esp_") || lo.contains("espressif") || lo.contains("tuya") || lo.contains("tasmota") || lo.contains("shelly") {
        return ("", "iot", "IoT");
    }
    ("", "", "")
}

/// Resolve the best human-readable name, vendor, model, OS hint and category for one MAC.
pub fn resolve_identity(
    mac: &str,
    dhcp_hostname: &str,
    discovered: Option<&DiscoveredDevice>,
    dhcp_fp: Option<&DhcpFingerprintRecord>,
) -> ResolvedIdentity {
    let mut res = ResolvedIdentity::default();
    let mac_bytes = parse_mac_str(mac);
    if let Some(ref mb) = mac_bytes {
        res.randomized_mac = is_randomized_mac(mb);
    }

    // 1. OUI vendor baseline (skipped for randomized privacy MACs)
    if let Some(ref mb) = mac_bytes {
        if let Some((v, cat)) = lookup_oui(mb) {
            res.vendor = v.to_string();
            res.category = cat.to_string();
        }
    }

    // 2. DHCP Option 60 / 55 fingerprint (works even on randomized MACs!)
    if let Some(fp) = dhcp_fp {
        if let Some((os, v, cat)) = match_dhcp_fingerprint(&fp.vendor_class, &fp.req_opts) {
            if !os.is_empty() {
                res.os_hint = os.to_string();
            }
            if res.vendor.is_empty() && !v.is_empty() {
                res.vendor = v.to_string();
            }
            if res.category.is_empty() && !cat.is_empty() {
                res.category = cat.to_string();
            }
        }
    }

    // 3. Discovered mDNS / SSDP / NetBIOS metadata
    if let Some(d) = discovered {
        if !d.model.is_empty() {
            res.model = d.model.clone();
        }
        if !d.vendor.is_empty() {
            res.vendor = d.vendor.clone();
        }
        if !d.category.is_empty() {
            res.category = d.category.clone();
        }
    }

    // 4. Refine from model / friendly_name / DHCP hostname keywords
    let probe_texts: [&str; 4] = [
        discovered.map(|d| d.model.as_str()).unwrap_or(""),
        discovered.map(|d| d.friendly_name.as_str()).unwrap_or(""),
        dhcp_hostname,
        discovered.map(|d| d.mdns_host.as_str()).unwrap_or(""),
    ];
    for txt in probe_texts {
        let (v, cat, os) = infer_from_name_or_model(txt);
        if res.vendor.is_empty() && !v.is_empty() {
            res.vendor = v.to_string();
        }
        if !cat.is_empty() && (res.category.is_empty() || res.category == "iot") {
            res.category = cat.to_string();
        }
        if res.os_hint.is_empty() && !os.is_empty() {
            res.os_hint = os.to_string();
        }
    }

    // 5. Select highest-priority display name (user nickname is applied externally at highest priority)
    let clean_dhcp = dhcp_hostname.trim();
    let fp_host = dhcp_fp
        .map(|f| f.supplied_host.trim())
        .unwrap_or("");
    let eff_dhcp = if !is_generic_hostname(clean_dhcp) {
        clean_dhcp
    } else if !is_generic_hostname(fp_host) {
        fp_host
    } else {
        ""
    };

    if let Some(d) = discovered {
        if !d.friendly_name.is_empty() {
            res.best_name = d.friendly_name.clone();
            res.name_source = if d.source.is_empty() {
                "mdns".to_string()
            } else {
                d.source.clone()
            };
            return res;
        }
    }
    if !eff_dhcp.is_empty() {
        res.best_name = eff_dhcp.to_string();
        res.name_source = "dhcp".to_string();
        return res;
    }
    if let Some(d) = discovered {
        if !d.mdns_host.is_empty() {
            res.best_name = d.mdns_host.clone();
            res.name_source = "mdns".to_string();
            return res;
        }
        if !d.netbios_name.is_empty() {
            res.best_name = d.netbios_name.clone();
            res.name_source = "netbios".to_string();
            return res;
        }
    }

    // 6. Synthesize clean fallback name from model / vendor / DHCP OS fingerprint
    if !res.vendor.is_empty() && !res.model.is_empty() {
        res.best_name = format!("{} {}", short_brand(&res.vendor), res.model);
        res.name_source = if discovered.is_some() { "mdns" } else { "oui" }.to_string();
    } else if !res.vendor.is_empty() {
        res.best_name = format!("{} {}", short_brand(&res.vendor), category_noun_zh(&res.category));
        res.name_source = if dhcp_fp.is_some() && res.randomized_mac {
            "dhcp_fp".to_string()
        } else {
            "oui".to_string()
        };
    } else if !res.os_hint.is_empty() {
        res.best_name = format!("{} {}", res.os_hint, category_noun_zh(&res.category));
        res.name_source = "dhcp_fp".to_string();
    }
    res
}

fn short_brand(vendor: &str) -> &str {
    // Turn "小米 Xiaomi" -> "小米", "Apple" -> "Apple", "群晖 Synology" -> "群晖"
    vendor.split_ascii_whitespace().next().unwrap_or(vendor)
}

fn category_noun_zh(cat: &str) -> &'static str {
    match cat {
        "phone" => "手机",
        "tablet" => "平板",
        "laptop" => "笔记本",
        "desktop" => "电脑",
        "tv" => "电视",
        "speaker" => "音箱",
        "nas" => "NAS",
        "router" => "路由",
        "camera" => "摄像机",
        "printer" => "打印机",
        "game" => "游戏机",
        "iot" => "智能设备",
        _ => "设备",
    }
}

// ============================================================================
// Pure-Rust Wire Parsers: mDNS/DNS-SD, SSDP/UPnP XML, NetBIOS NBSTAT
// ============================================================================

fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut next_pos = start;
    let mut jumped = false;
    let mut hops = 0usize;

    while pos < pkt.len() && hops < 16 {
        let len = pkt[pos] as usize;
        if len == 0 {
            if !jumped {
                next_pos = pos + 1;
            }
            return Some((labels.join("."), next_pos));
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            if !jumped {
                next_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        if (len & 0xc0) != 0 || pos + 1 + len > pkt.len() {
            return None;
        }
        let raw = &pkt[pos + 1..pos + 1 + len];
        labels.push(String::from_utf8_lossy(raw).to_string());
        pos += 1 + len;
    }
    None
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct ParsedMdnsPacket {
    pub host_to_ip: HashMap<String, Ipv4Addr>,
    pub instance_to_host: HashMap<String, String>,
    pub instance_to_service: HashMap<String, String>,
    pub txt_by_name: HashMap<String, HashMap<String, String>>,
}

/// Safely parse a raw mDNS / DNS-SD UDP packet (bounded, zero panics).
pub fn parse_mdns_packet(pkt: &[u8]) -> Option<ParsedMdnsPacket> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;
    let total_rr = ancount.saturating_add(nscount).saturating_add(arcount).min(128);

    let mut pos = 12usize;
    for _ in 0..qdcount.min(64) {
        let (_, np) = read_dns_name(pkt, pos)?;
        if np + 4 > pkt.len() {
            return None;
        }
        pos = np + 4;
    }

    let mut out = ParsedMdnsPacket::default();
    for _ in 0..total_rr {
        if pos >= pkt.len() {
            break;
        }
        let Some((name, np)) = read_dns_name(pkt, pos) else {
            break;
        };
        if np + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[np], pkt[np + 1]]);
        let rdlen = u16::from_be_bytes([pkt[np + 8], pkt[np + 9]]) as usize;
        let rdata_start = np + 10;
        let rdata_end = rdata_start.saturating_add(rdlen);
        if rdata_end > pkt.len() {
            break;
        }
        let name_lo = name.trim_end_matches('.').to_ascii_lowercase();

        match rtype {
            1 if rdlen == 4 => {
                // A record
                let ip = Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                );
                if ip.is_private() {
                    out.host_to_ip.insert(name_lo, ip);
                }
            }
            12 => {
                // PTR record: service -> instance
                if let Some((target, _)) = read_dns_name(pkt, rdata_start) {
                    let t_clean = target.trim_end_matches('.').to_string();
                    if !t_clean.is_empty() && !name_lo.starts_with("_services.") {
                        out.instance_to_service.insert(t_clean, name_lo);
                    }
                }
            }
            33 if rdlen >= 7 => {
                // SRV record: instance -> target host
                if let Some((target, _)) = read_dns_name(pkt, rdata_start + 6) {
                    let host_lo = target.trim_end_matches('.').to_ascii_lowercase();
                    if !host_lo.is_empty() {
                        out.instance_to_host
                            .insert(name.trim_end_matches('.').to_string(), host_lo);
                    }
                }
            }
            16 => {
                // TXT record: length-prefixed key=value strings
                let mut tpos = rdata_start;
                let entry = out.txt_by_name.entry(name_lo).or_default();
                while tpos < rdata_end {
                    let tlen = pkt[tpos] as usize;
                    tpos += 1;
                    if tlen == 0 || tpos + tlen > rdata_end {
                        break;
                    }
                    let s = String::from_utf8_lossy(&pkt[tpos..tpos + tlen]);
                    if let Some((k, v)) = s.split_once('=') {
                        let k_lo = k.trim().to_ascii_lowercase();
                        let v_tr = v.trim();
                        if !k_lo.is_empty() && !v_tr.is_empty() && entry.len() < 24 {
                            entry.insert(k_lo, v_tr.to_string());
                        }
                    }
                    tpos += tlen;
                }
            }
            _ => {}
        }
        pos = rdata_end;
    }
    Some(out)
}

fn clean_mdns_instance_name(instance: &str, service: &str) -> String {
    let mut s = instance.trim_end_matches('.');
    if let Some(pos) = s.to_ascii_lowercase().find(&format!(".{service}")) {
        s = &s[..pos];
    } else if let Some((head, _)) = s.split_once("._") {
        s = head;
    }
    // Strip RAOP "<12-hex-MAC>@" prefix (e.g. "AABBCCDDEEFF@客厅 HomePod")
    if let Some((prefix, rest)) = s.split_once('@') {
        if prefix.len() == 12 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) && !rest.is_empty() {
            s = rest;
        }
    }
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.len() <= 64 {
        trimmed.to_string()
    } else {
        String::new()
    }
}

fn category_from_mdns_service(svc: &str) -> &'static str {
    if svc.contains("_airplay") || svc.contains("_raop") || svc.contains("_googlecast") {
        "speaker"
    } else if svc.contains("_printer") || svc.contains("_ipp") {
        "printer"
    } else if svc.contains("_smb") || svc.contains("_afpovertcp") {
        "nas"
    } else if svc.contains("_hap") || svc.contains("_miio") || svc.contains("_esphomelib") {
        "iot"
    } else {
        ""
    }
}

fn build_dns_ptr_query(service: &str) -> Vec<u8> {
    let mut pkt = vec![
        0x00, 0x00, // ID=0 (RFC 6762)
        0x00, 0x00, // Flags=standard query
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in service.split('.') {
        let b = label.as_bytes();
        if !b.is_empty() && b.len() <= 63 {
            pkt.push(b.len() as u8);
            pkt.extend_from_slice(b);
        }
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&12u16.to_be_bytes()); // QTYPE=PTR
    pkt.extend_from_slice(&1u16.to_be_bytes());  // QCLASS=IN (unicast reply from ephemeral port)
    pkt
}

/// Extract simple XML tag content `<tag>value</tag>` (case-insensitive tag match).
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let lo = xml.to_ascii_lowercase();
    let open = format!("<{}>", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let start = lo.find(&open)? + open.len();
    let end = lo[start..].find(&close)? + start;
    let raw = xml[start..end].trim();
    if raw.is_empty() || raw.len() > 96 {
        return None;
    }
    Some(
        raw.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'"),
    )
}

/// Parse NetBIOS NBSTAT (`UDP/137`) response payload and return the machine name (suffix `0x00`/`0x20`).
pub fn parse_netbios_nbstat(pkt: &[u8]) -> Option<String> {
    // Header(12) + Name(34) + Type(2) + Class(2) + TTL(4) + RdLen(2) + NumNames(1) = 57 bytes min
    if pkt.len() < 57 {
        return None;
    }
    let mut pos = 12usize;
    let (_, np) = read_dns_name(pkt, pos)?;
    pos = np;
    if pos + 11 > pkt.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
    let num_names = pkt[pos + 10] as usize;
    let table_start = pos + 11;
    let table_end = table_start.saturating_add(rdlen.saturating_sub(1)).min(pkt.len());
    for i in 0..num_names.min(32) {
        let off = table_start + i * 18;
        if off + 18 > table_end {
            break;
        }
        let suffix = pkt[off + 15];
        let flags = u16::from_be_bytes([pkt[off + 16], pkt[off + 17]]);
        let is_group = (flags & 0x8000) != 0;
        if !is_group && (suffix == 0x00 || suffix == 0x20) {
            let name = String::from_utf8_lossy(&pkt[off..off + 15])
                .trim()
                .to_string();
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() || b == b' ')
            {
                return Some(name);
            }
        }
    }
    None
}

fn load_live_ip_to_mac() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    if let Ok(raw) = fs::read_to_string("/proc/net/arp") {
        for line in raw.lines().skip(1) {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 6 {
                continue;
            }
            if let (Ok(ip), Some(mb)) = (toks[0].parse::<Ipv4Addr>(), parse_mac_str(toks[3])) {
                if ip.is_private() && mb != [0u8; 6] {
                    map.insert(ip, format_mac_str(&mb));
                }
            }
        }
    }
    if let Ok(raw) = fs::read_to_string("/tmp/dhcp.leases") {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            if let (Ok(ip), Some(mb)) = (toks[2].parse::<Ipv4Addr>(), parse_mac_str(toks[1])) {
                if ip.is_private() && mb != [0u8; 6] {
                    map.entry(ip).or_insert_with(|| format_mac_str(&mb));
                }
            }
        }
    }
    map
}

fn apply_parsed_mdns(
    parsed: &ParsedMdnsPacket,
    src_ip: Option<Ipv4Addr>,
    ip_to_mac: &HashMap<Ipv4Addr, String>,
    now_ms: u64,
) {
    // 1. Direct A records: `<host>.local` -> IP
    for (host_lo, ip) in &parsed.host_to_ip {
        let Some(mac) = ip_to_mac.get(ip) else {
            continue;
        };
        let short_host = host_lo.trim_end_matches(".local").trim();
        if !short_host.is_empty() && !short_host.contains('.') {
            upsert_discovered(
                mac,
                DiscoveredDevice {
                    mdns_host: short_host.to_string(),
                    source: "mdns".to_string(),
                    updated_ms: now_ms,
                    ..Default::default()
                },
            );
        }
    }

    // 2. Service instances (PTR + SRV + TXT)
    let mut seen_instances: BTreeMap<String, String> = BTreeMap::new();
    for (inst, svc) in &parsed.instance_to_service {
        seen_instances.insert(inst.clone(), svc.clone());
    }
    for inst in parsed.instance_to_host.keys() {
        seen_instances.entry(inst.clone()).or_default();
    }
    for (inst, svc) in seen_instances {
        let host_lo = parsed.instance_to_host.get(&inst);
        let ip = host_lo
            .and_then(|h| parsed.host_to_ip.get(h).copied())
            .or(src_ip);
        let Some(ip) = ip else {
            continue;
        };
        let Some(mac) = ip_to_mac.get(&ip) else {
            continue;
        };
        let inst_lo = inst.to_ascii_lowercase();
        let txt = parsed.txt_by_name.get(&inst_lo);
        let fn_txt = txt
            .and_then(|t| t.get("fn").or_else(|| t.get("ty")))
            .cloned()
            .unwrap_or_default();
        let model = txt
            .and_then(|t| t.get("model").or_else(|| t.get("md")).or_else(|| t.get("am")))
            .cloned()
            .unwrap_or_default();
        let vendor = txt
            .and_then(|t| t.get("manufacturer"))
            .cloned()
            .unwrap_or_default();
        let friendly = if !fn_txt.is_empty() {
            fn_txt
        } else {
            clean_mdns_instance_name(&inst, &svc)
        };
        let mdns_host = host_lo
            .map(|h| h.trim_end_matches(".local").to_string())
            .unwrap_or_default();
        let cat = category_from_mdns_service(&svc).to_string();
        if !friendly.is_empty() || !model.is_empty() || !mdns_host.is_empty() {
            upsert_discovered(
                mac,
                DiscoveredDevice {
                    friendly_name: friendly,
                    mdns_host,
                    model,
                    vendor,
                    category: cat,
                    source: "mdns".to_string(),
                    updated_ms: now_ms,
                    ..Default::default()
                },
            );
        }
    }
}

fn run_mdns_probe_once(ip_to_mac: &HashMap<Ipv4Addr, String>) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(350)));
    let dst = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
    for svc in [
        "_device-info._tcp.local",
        "_airplay._tcp.local",
        "_raop._tcp.local",
        "_hap._tcp.local",
        "_smb._tcp.local",
        "_googlecast._tcp.local",
        "_miio._udp.local",
        "_printer._tcp.local",
        "_http._tcp.local",
    ] {
        let q = build_dns_ptr_query(svc);
        let _ = sock.send_to(&q, dst);
    }
    let mut buf = [0u8; 2048];
    let deadline = monotonic_ms().saturating_add(1600);
    while monotonic_ms() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, addr)) if n >= 12 => {
                let src_ip = match addr {
                    SocketAddr::V4(v4) => Some(*v4.ip()),
                    _ => None,
                };
                if let Some(parsed) = parse_mdns_packet(&buf[..n]) {
                    apply_parsed_mdns(&parsed, src_ip, ip_to_mac, monotonic_ms());
                }
            }
            _ => break,
        }
    }
}

fn fetch_ssdp_xml_info(url: &str, expected_ip: Ipv4Addr) -> Option<(String, String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (host_port, 80u16),
    };
    // Strict SSRF guard: host MUST match the exact private LAN IP from our ARP table
    let parsed_ip: Ipv4Addr = host.parse().ok()?;
    if parsed_ip != expected_ip || !parsed_ip.is_private() {
        return None;
    }
    let addr = SocketAddr::V4(SocketAddrV4::new(parsed_ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(700)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(700)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {host_port}\r\nUser-Agent: FerroOS/5.0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    while buf.len() < 8192 {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let friendly = extract_xml_tag(&text, "friendlyName").unwrap_or_default();
    let model = extract_xml_tag(&text, "modelName").unwrap_or_default();
    let vendor = extract_xml_tag(&text, "manufacturer").unwrap_or_default();
    if friendly.is_empty() && model.is_empty() && vendor.is_empty() {
        return None;
    }
    Some((friendly, model, vendor))
}

fn run_ssdp_probe_once(ip_to_mac: &HashMap<Ipv4Addr, String>) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));
    let dst = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
    let req = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n";
    let _ = sock.send_to(req, dst);

    let mut locations: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut buf = [0u8; 1500];
    let deadline = monotonic_ms().saturating_add(1300);
    while monotonic_ms() < deadline && locations.len() < 32 {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(v4))) => {
                let ip = *v4.ip();
                if !ip_to_mac.contains_key(&ip) || locations.contains_key(&ip) {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("location") {
                            let url = v.trim().to_string();
                            if url.starts_with("http://") {
                                locations.insert(ip, url);
                                break;
                            }
                        }
                    }
                }
            }
            _ => break,
        }
    }

    for (ip, url) in locations.into_iter().take(16) {
        let Some(mac) = ip_to_mac.get(&ip) else {
            continue;
        };
        if let Some((friendly, model, vendor)) = fetch_ssdp_xml_info(&url, ip) {
            upsert_discovered(
                mac,
                DiscoveredDevice {
                    friendly_name: friendly,
                    model,
                    vendor,
                    source: "ssdp".to_string(),
                    updated_ms: monotonic_ms(),
                    ..Default::default()
                },
            );
        }
    }
}

fn run_netbios_probe_once(ip_to_mac: &HashMap<Ipv4Addr, String>) {
    // Only probe active LAN IPs that still lack a discovered name (cap 24 IPs/cycle)
    let known = snapshot_discovered_devices(None);
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
    // Standard 50-byte NBSTAT wildcard query
    let mut query = [0u8; 50];
    query[0] = 0xfa;
    query[1] = 0x51;
    query[5] = 0x01; // QDCOUNT=1
    query[12] = 0x20; // 32-byte encoded NetBIOS name
    query[13] = b'C';
    query[14] = b'K';
    for b in &mut query[15..45] {
        *b = b'A';
    }
    query[45] = 0x00;
    query[46] = 0x00;
    query[47] = 0x21; // NBSTAT
    query[48] = 0x00;
    query[49] = 0x01; // IN

    let mut probed = 0usize;
    let mut buf = [0u8; 512];
    for (ip, mac) in ip_to_mac {
        if probed >= 24 {
            break;
        }
        if known
            .get(mac)
            .is_some_and(|d| !d.friendly_name.is_empty() || !d.netbios_name.is_empty())
        {
            continue;
        }
        probed += 1;
        let _ = sock.send_to(&query, SocketAddrV4::new(*ip, 137));
        if let Ok((n, SocketAddr::V4(from))) = sock.recv_from(&mut buf) {
            if *from.ip() == *ip {
                if let Some(nb_name) = parse_netbios_nbstat(&buf[..n]) {
                    upsert_discovered(
                        mac,
                        DiscoveredDevice {
                            netbios_name: nb_name,
                            source: "netbios".to_string(),
                            updated_ms: monotonic_ms(),
                            ..Default::default()
                        },
                    );
                }
            }
        }
    }
}

/// Run one bounded discovery sweep (mDNS + SSDP + NetBIOS) against current live LAN ARP/DHCP IPs.
pub fn run_device_discovery_cycle(stop: &AtomicBool) {
    let ip_to_mac = load_live_ip_to_mac();
    if ip_to_mac.is_empty() || stop.load(Ordering::Relaxed) {
        return;
    }
    run_mdns_probe_once(&ip_to_mac);
    if stop.load(Ordering::Relaxed) {
        return;
    }
    run_ssdp_probe_once(&ip_to_mac);
    if stop.load(Ordering::Relaxed) {
        return;
    }
    run_netbios_probe_once(&ip_to_mac);
}

pub const DEVICE_DISCOVERY_INITIAL_DELAY_SECS: u64 = INITIAL_DISCOVERY_DELAY_SECS;
pub const DEVICE_DISCOVERY_INTERVAL_SECS: u64 = DISCOVERY_INTERVAL_SECS;

/// Condvar-paced low-priority background discovery loop (live OpenWrt only; zero busy-waiting).
pub fn run_device_discovery_loop(
    stop: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
) {
    let wait_or_stop = |secs: u64| -> bool {
        let (mtx, cv) = &*stop_signal;
        let g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        if *g || stop.load(Ordering::Relaxed) {
            return true;
        }
        let (g2, _) = cv
            .wait_timeout(g, Duration::from_secs(secs))
            .unwrap_or_else(|e| e.into_inner());
        *g2 || stop.load(Ordering::Relaxed)
    };

    if wait_or_stop(INITIAL_DISCOVERY_DELAY_SECS) {
        return;
    }
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        run_device_discovery_cycle(&stop);
        if wait_or_stop(DISCOVERY_INTERVAL_SECS) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oui_table_is_strictly_sorted_and_handles_random_macs() {
        // Pure 5-byte value entries guarantee 0 fat pointers and 0 `.data.rel.ro` relocations.
        assert_eq!(std::mem::size_of::<([u8; 3], u8, u8)>(), 5);
        assert_eq!(std::mem::size_of_val(&OUI_TABLE), OUI_TABLE.len() * 5);
        for &(_, v_id, c_id) in &OUI_TABLE {
            assert!(!oui_vendor_str(v_id).is_empty());
            assert!(!oui_category_str(c_id).is_empty());
        }
        for win in OUI_TABLE.windows(2) {
            assert!(
                win[0].0 < win[1].0,
                "OUI_TABLE not strictly sorted at {:02x?}",
                win[0].0
            );
        }
        assert_eq!(
            lookup_oui(&[0xd0, 0x25, 0x98, 0x01, 0x02, 0x03]),
            Some(("Apple", "phone"))
        );
        // 50:92:6a -> Xiaomi (real IEEE OUI)
        let xiaomi = parse_mac_str("50:92:6a:45:f2:d4").unwrap();
        assert!(!is_randomized_mac(&xiaomi));
        assert_eq!(lookup_oui(&xiaomi), Some(("小米 Xiaomi", "iot")));

        // ea:08:a1 -> bit 1 of 0xea is 1 -> locally administered randomized MAC!
        let rand_mac = parse_mac_str("ea:08:a1:c2:45:36").unwrap();
        assert!(is_randomized_mac(&rand_mac));
        assert_eq!(lookup_oui(&rand_mac), None);
    }

    #[test]
    fn dhcp_option55_and_60_identify_randomized_mac_clients() {
        let apple = match_dhcp_fingerprint("", "1,121,3,6,15,108,114,119,252").unwrap();
        assert_eq!(apple.1, "Apple");
        assert_eq!(apple.2, "phone");

        let win = match_dhcp_fingerprint("MSFT 5.0", "1,3,6,15,31,33,43,44,46,47,119,121,249,252").unwrap();
        assert_eq!(win.0, "Windows");
        assert_eq!(win.2, "desktop");

        let android = match_dhcp_fingerprint("android-dhcp-15", "1,3,6,15,26,28,51,58,59,43").unwrap();
        assert_eq!(android.0, "Android");
        assert_eq!(android.2, "phone");

        // Randomized MAC with empty DHCP hostname resolves cleanly via DHCP Option 55!
        let fp = DhcpFingerprintRecord {
            vendor_class: String::new(),
            req_opts: "1,121,3,6,15,108,114,119,252".to_string(),
            supplied_host: String::new(),
        };
        let id = resolve_identity("a2:a7:08:a3:e0:29", "", None, Some(&fp));
        assert!(id.randomized_mac);
        assert_eq!(id.vendor, "Apple");
        assert_eq!(id.best_name, "Apple 手机");
        assert_eq!(id.name_source, "dhcp_fp");
    }

    #[test]
    fn mdns_packet_parser_extracts_friendly_name_model_and_ipv4() {
        let mut pkt = vec![
            0x00, 0x00, 0x84, 0x00, // QR=1 AA=1
            0x00, 0x00, // QD=0
            0x00, 0x04, // AN=4 (PTR, SRV, TXT, A)
            0x00, 0x00, 0x00, 0x00,
        ];
        let push_name = |buf: &mut Vec<u8>, name: &str| {
            for label in name.split('.') {
                buf.push(label.len() as u8);
                buf.extend_from_slice(label.as_bytes());
            }
            buf.push(0);
        };
        // 1. PTR _airplay._tcp.local -> "AABBCCDDEEFF@LivingRoom._airplay._tcp.local"
        push_name(&mut pkt, "_airplay._tcp.local");
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut rdata = Vec::new();
        push_name(&mut rdata, "AABBCCDDEEFF@LivingRoom._airplay._tcp.local");
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        // 2. SRV -> HomePod.local
        push_name(&mut pkt, "AABBCCDDEEFF@LivingRoom._airplay._tcp.local");
        pkt.extend_from_slice(&33u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut srv = vec![0, 0, 0, 0, 0x1b, 0x58];
        push_name(&mut srv, "HomePod.local");
        pkt.extend_from_slice(&(srv.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&srv);

        // 3. TXT model=AudioAccessory5,1
        push_name(&mut pkt, "AABBCCDDEEFF@LivingRoom._airplay._tcp.local");
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let kv = b"model=AudioAccessory5,1";
        pkt.extend_from_slice(&((kv.len() + 1) as u16).to_be_bytes());
        pkt.push(kv.len() as u8);
        pkt.extend_from_slice(kv);

        // 4. A HomePod.local -> 192.168.10.88
        push_name(&mut pkt, "HomePod.local");
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 168, 10, 88]);

        let parsed = parse_mdns_packet(&pkt).unwrap();
        assert_eq!(
            parsed.host_to_ip.get("homepod.local"),
            Some(&Ipv4Addr::new(192, 168, 10, 88))
        );
        let friendly = clean_mdns_instance_name(
            "AABBCCDDEEFF@LivingRoom._airplay._tcp.local",
            "_airplay._tcp.local",
        );
        assert_eq!(friendly, "LivingRoom");
        assert_eq!(
            parsed
                .txt_by_name
                .get("aabbccddeeff@livingroom._airplay._tcp.local")
                .and_then(|m| m.get("model"))
                .map(String::as_str),
            Some("AudioAccessory5,1")
        );
    }

    #[test]
    fn xml_and_netbios_parsers_and_priority_merge_work() {
        let xml = "<root><device><friendlyName>客厅小米电视</friendlyName><manufacturer>Xiaomi</manufacturer><modelName>MiTV-AXSO0</modelName></device></root>";
        assert_eq!(extract_xml_tag(xml, "friendlyName").as_deref(), Some("客厅小米电视"));
        assert_eq!(extract_xml_tag(xml, "modelName").as_deref(), Some("MiTV-AXSO0"));

        // Synthetic NBSTAT response
        let mut nb = vec![0u8; 12];
        nb.push(32);
        nb.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        nb.push(0);
        nb.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0, 19, 1]);
        nb.extend_from_slice(b"STUDIO-WIN11   ");
        nb.push(0x00);
        nb.extend_from_slice(&[0x04, 0x00]); // unique workstation name
        assert_eq!(parse_netbios_nbstat(&nb).as_deref(), Some("STUDIO-WIN11"));

        // Nameless Xiaomi OUI 50:92:6a:45:f2:d4 resolves to "小米 智能设备" instead of bare MAC
        let id = resolve_identity("50:92:6a:45:f2:d4", "*", None, None);
        assert_eq!(id.vendor, "小米 Xiaomi");
        assert_eq!(id.best_name, "小米 智能设备");
        assert_eq!(id.name_source, "oui");
    }

    #[test]
    fn load_dhcp_fingerprints_survives_invalid_utf8_bytes() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/ferro_dhcp_fp_utf8_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tmp")).unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"aa:bb:cc:dd:ee:01\tMSFT 5.0\t1,3,6\tWin11-PC\n");
        // Single device with invalid UTF-8 / Latin-1 bytes in hostname & vendor class
        raw.extend_from_slice(b"aa:bb:cc:dd:ee:02\tandroid-dhcp-\xff\xfe\t1,3,6,15\tCaf\xe9-Phone\n");
        raw.extend_from_slice(b"aa:bb:cc:dd:ee:03\tudhcp 1.36.1\t1,3,6\tIoT-Plug\n");
        fs::write(dir.join("tmp/ferro-dhcp-fp.tsv"), &raw).unwrap();

        let fps = load_dhcp_fingerprints(Some(&dir));
        assert_eq!(fps.len(), 3, "malformed UTF-8 byte must never wipe valid fingerprints");
        assert_eq!(fps.get("aa:bb:cc:dd:ee:01").unwrap().vendor_class, "MSFT 5.0");
        assert_eq!(fps.get("aa:bb:cc:dd:ee:01").unwrap().supplied_host, "Win11-PC");
        assert!(fps
            .get("aa:bb:cc:dd:ee:02")
            .unwrap()
            .vendor_class
            .starts_with("android-dhcp-"));
        assert!(fps
            .get("aa:bb:cc:dd:ee:02")
            .unwrap()
            .supplied_host
            .contains('\u{FFFD}'));
        assert_eq!(fps.get("aa:bb:cc:dd:ee:03").unwrap().supplied_host, "IoT-Plug");
        let _ = fs::remove_dir_all(&dir);
    }
}
