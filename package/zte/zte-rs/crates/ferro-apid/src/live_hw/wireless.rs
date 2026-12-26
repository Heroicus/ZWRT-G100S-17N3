// SPDX-License-Identifier: GPL-2.0-only
//! Wi-Fi 7/MRU generation guard, radio bands/MLD/AP bridge ports, and `nl80211` station telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use zte_sys::libc_ffi::monotonic_ms;
use zwrt_netd::netlink::format_mac as format_mac_bytes;
#[cfg(any(target_os = "linux", test))]
use zwrt_netd::netlink::{NlAttrIter, NlMsgIter, NLMSG_DONE, NLMSG_ERROR};

#[cfg(target_os = "linux")]
use super::cache::read_u64_file;
use super::cache::{
    cached_probe, cached_string, extract_u64_field, is_valid_json_obj, parse_mac_hex, read_line_trimmed,
    TtlCache, CACHE_MRU_STATUS, CACHE_WIFI7_GEN, CACHE_WIFI7_STATUS, TTL_WIFI7_STATUS_MS,
};
use super::network::fetch_npu_status_json;

fn wifi_name_is_mld(ifname: &str) -> bool {
    let b = ifname.as_bytes();
    for tag in [b"mld", b"mlo"] {
        for i in 0..b.len().saturating_sub(tag.len()) {
            let prev_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
            if prev_ok && &b[i..i + tag.len()] == tag && b[i + tag.len()].is_ascii_digit() {
                return true;
            }
        }
    }
    false
}

pub(super) fn wifi_ifname_bands(ifname: &str) -> u8 {
    if wifi_name_is_mld(ifname) {
        return 0x03;
    }
    if let Some(rest) = ifname.strip_prefix("phy") {
        let after_num = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if let Some(after_dot) = after_num.strip_prefix('.') {
            if let Some((band_s, _)) = after_dot.split_once('-') {
                return match band_s {
                    "0" => 0x01,
                    "1" => 0x02,
                    _ => 0,
                };
            }
        }
    }
    0
}

pub(super) fn netdev_is_wireless(ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    let base = Path::new("/sys/class/net").join(ifname);
    if base.join("phy80211").exists() || base.join("wireless").exists() {
        return true;
    }
    if wifi_name_is_mld(ifname)
        || ifname.starts_with("wlan")
        || ifname.starts_with("wl")
        || ifname.starts_with("phy")
        || ifname.starts_with("rax")
        || ifname.starts_with("ra")
        || ifname.starts_with("ath")
    {
        return true;
    }
    if let Ok(uev) = fs::read_to_string(base.join("uevent")) {
        if uev.lines().any(|l| l.trim() == "DEVTYPE=wlan") {
            return true;
        }
    }
    false
}

fn port_is_pure_local_ap_in(sysroot: Option<&Path>, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lo = name.to_ascii_lowercase();
    if lo.contains("wds")
        || lo.contains(".sta")
        || lo.contains("-sta")
        || lo.starts_with("apcli")
        || lo.starts_with("mesh")
        || lo.starts_with("fttr")
        || lo.contains("_bh")
        || lo.contains("-bh")
    {
        return false;
    }
    let base = crate::snapshot::resolve_in_sysroot(sysroot, &format!("/sys/class/net/{name}"));
    if base.join("phy80211").exists() || base.join("wireless").exists() {
        return true;
    }
    if wifi_name_is_mld(name)
        || name.starts_with("wlan")
        || name.starts_with("wl")
        || name.starts_with("phy")
        || name.starts_with("rax")
        || name.starts_with("ra")
        || name.starts_with("ath")
    {
        return true;
    }
    if let Ok(uev) = fs::read_to_string(base.join("uevent")) {
        if uev.lines().any(|l| l.trim() == "DEVTYPE=wlan") {
            return true;
        }
    }
    false
}

fn brport_has_link_up(sysroot: Option<&Path>, name: &str) -> bool {
    let carrier_p =
        crate::snapshot::resolve_in_sysroot(sysroot, &format!("/sys/class/net/{name}/carrier"));
    if let Ok(raw) = fs::read_to_string(&carrier_p) {
        return raw.trim() == "1";
    }
    let oper_p =
        crate::snapshot::resolve_in_sysroot(sysroot, &format!("/sys/class/net/{name}/operstate"));
    if let Ok(raw) = fs::read_to_string(&oper_p) {
        let st = raw.trim();
        return st.eq_ignore_ascii_case("up") || st.eq_ignore_ascii_case("unknown");
    }
    false
}

/// Format a physical bridge slave interface name into a clean UI port label.
pub fn format_wired_port_label(ifname: &str) -> String {
    let t = ifname.trim();
    if t.is_empty() || t == "br-lan" {
        return String::new();
    }
    let lo = t.to_ascii_lowercase();
    if lo.starts_with("fttr") {
        return "FTTR 光口".to_string();
    }
    if lo.starts_with("lan") || lo.starts_with("eth") {
        return t.to_ascii_uppercase();
    }
    t.to_string()
}

/// Inspect `/sys/class/net/br-lan/{brif,brforward}` and return a map of non-local learned
/// MAC addresses currently present on link-up non-AP bridge ports (e.g. `lan1`..`lan5`, `fttr0`).
///
/// Returns `None` when `br-lan` bridge sysfs is absent (e.g. legacy mock sysroot tests),
/// allowing callers to fall back gracefully without breaking synthetic fixtures.
pub fn fetch_bridge_wired_fdb(sysroot: Option<&Path>) -> Option<BTreeMap<String, String>> {
    let brif_dir = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/net/br-lan/brif");
    let brfwd_path =
        crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/net/br-lan/brforward");
    let rd = fs::read_dir(&brif_dir).ok()?;
    let raw = fs::read(&brfwd_path).ok()?;

    let mut wired_ports: BTreeMap<u16, String> = BTreeMap::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || port_is_pure_local_ap_in(sysroot, &name) {
            continue;
        }
        if !brport_has_link_up(sysroot, &name) {
            continue;
        }
        let pno_path = brif_dir.join(&name).join("port_no");
        let Ok(pno_raw) = fs::read_to_string(&pno_path) else {
            continue;
        };
        let pno_s = pno_raw.trim();
        let pno = u32::from_str_radix(pno_s.trim_start_matches("0x"), 16)
            .or_else(|_| pno_s.parse::<u32>())
            .unwrap_or(0);
        if pno > 0 && pno <= 0xffff {
            wired_ports.insert(pno as u16, name);
        }
    }

    let mut out = BTreeMap::new();
    if wired_ports.is_empty() {
        return Some(out);
    }
    for chunk in raw.chunks_exact(16).take(4096) {
        if chunk[7] != 0 {
            // is_local (bridge's own interface MAC)
            continue;
        }
        let pno = ((chunk[12] as u16) << 8) | (chunk[6] as u16);
        if let Some(ifn) = wired_ports.get(&pno) {
            let mut m = [0u8; 6];
            m.copy_from_slice(&chunk[0..6]);
            if m == [0; 6] || m == [0xff; 6] || (m[0] & 0x01) != 0 {
                continue;
            }
            out.entry(format_mac_bytes(&m)).or_insert_with(|| ifn.clone());
        }
    }
    Some(out)
}

fn is_pure_local_ap_brport(name: &str) -> bool {
    if name.is_empty() || !netdev_is_wireless(name) {
        return false;
    }
    let lo = name.to_ascii_lowercase();
    if lo.contains("wds")
        || lo.contains(".sta")
        || lo.contains("-sta")
        || lo.starts_with("apcli")
        || lo.starts_with("mesh")
        || lo.starts_with("fttr")
        || lo.contains("_bh")
        || lo.contains("-bh")
    {
        return false;
    }
    true
}

/// Collect local wireless MACs with `(ifname, associated)`.
/// `associated == true` comes strictly from live mac80211 debugfs `stations/` or `mt76/woe_tx`;
/// `associated == false` comes from bridge FDB (`brforward`) on pure local AP ports (hint only,
/// never treated as proof of active association or forced online).
fn collect_home_wifi_macs_with_ifnames() -> BTreeMap<[u8; 6], (String, bool)> {
    let mut macs: BTreeMap<[u8; 6], (String, bool)> = BTreeMap::new();
    let mut add_mac = |m: [u8; 6], ifname: &str, associated: bool| {
        if m == [0; 6] || m == [0xff; 6] {
            return;
        }
        if let Some((cur_ifn, cur_assoc)) = macs.get_mut(&m) {
            if associated && !*cur_assoc {
                *cur_assoc = true;
                if !ifname.is_empty() {
                    *cur_ifn = ifname.to_string();
                }
            } else if cur_ifn.is_empty() && !ifname.is_empty() {
                *cur_ifn = ifname.to_string();
            }
        } else if macs.len() < 512 {
            macs.insert(m, (ifname.to_string(), associated));
        }
    };

    // 1. Live mac80211 / MT7996 WOE debugfs stations (true association evidence)
    if let Ok(phys) = fs::read_dir("/sys/kernel/debug/ieee80211") {
        for phy in phys.flatten().take(8) {
            let pname = phy.file_name().to_string_lossy().to_string();
            if !pname.starts_with("phy") {
                continue;
            }
            if let Ok(nd_rd) = fs::read_dir(phy.path()) {
                for nd in nd_rd.flatten() {
                    let nd_name = nd.file_name().to_string_lossy().to_string();
                    let Some(ifn) = nd_name.strip_prefix("netdev:") else {
                        continue;
                    };
                    if !is_pure_local_ap_brport(ifn) {
                        continue;
                    }
                    if let Ok(st_rd) = fs::read_dir(nd.path().join("stations")) {
                        for st in st_rd.flatten() {
                            if let Some(m) = parse_mac_hex(&st.file_name().to_string_lossy()) {
                                add_mac(m, ifn, true);
                            }
                        }
                    }
                }
            }
            if let Ok(woe) = fs::read_to_string(phy.path().join("mt76/woe_tx")) {
                for line in woe.lines() {
                    if let Some(m) = parse_mac_hex(line.trim_start()) {
                        add_mac(m, "", true);
                    }
                }
            }
        }
    }

    // 2. Bridge FDB binary records (/sys/class/net/br-lan/brforward) on pure local AP ports only
    //    (excludes WDS/4addr/mesh/fttr backhaul ports; marked associated=false as forwarding hint only)
    let mut wifi_ports: BTreeMap<u16, String> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net/br-lan/brif") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !is_pure_local_ap_brport(&name) {
                continue;
            }
            if let Some(pno_s) =
                read_line_trimmed(&format!("/sys/class/net/br-lan/brif/{name}/port_no"))
            {
                let pno = u32::from_str_radix(pno_s.trim_start_matches("0x"), 16)
                    .or_else(|_| pno_s.parse::<u32>())
                    .unwrap_or(0);
                if pno > 0 && pno <= 0xffff {
                    wifi_ports.insert(pno as u16, name);
                }
            }
        }
    }
    if !wifi_ports.is_empty() {
        if let Ok(raw) = fs::read("/sys/class/net/br-lan/brforward") {
            for chunk in raw.chunks_exact(16).take(4096) {
                if chunk[7] != 0 {
                    // is_local
                    continue;
                }
                let pno = ((chunk[12] as u16) << 8) | (chunk[6] as u16);
                if let Some(ifn) = wifi_ports.get(&pno) {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&chunk[0..6]);
                    add_mac(m, ifn, false);
                }
            }
        }
    }
    macs
}

fn should_bypass_wifi7_cache(
    cached: Option<&str>,
    fetched_ms: u64,
    now_ms: u64,
    ttl_ms: u64,
) -> bool {
    let Some(raw) = cached else {
        return true;
    };
    if now_ms.saturating_sub(fetched_ms) >= ttl_ms {
        return true;
    }
    match zte_ota::json::parse_json(raw) {
        Ok(val) => val
            .get("mlo")
            .and_then(|m| m.get_bool("pending"))
            .unwrap_or(false),
        Err(_) => true,
    }
}

fn apply_versioned_wifi7_cache_write(
    slot: &mut TtlCache<String>,
    req_gen: u64,
    fresh: Option<String>,
    now_ms: u64,
    ttl_ms: u64,
) -> Option<String> {
    if req_gen < slot.generation {
        return slot.value.clone();
    }
    if fresh.is_some() {
        slot.generation = req_gen;
        slot.fetched_ms = now_ms;
        slot.value = fresh.clone();
        return fresh;
    }
    if slot.value.is_some() && now_ms.saturating_sub(slot.fetched_ms) < ttl_ms.saturating_mul(3) {
        return slot.value.clone();
    }
    slot.generation = req_gen;
    slot.value = None;
    None
}

/// Zero-fork in-process `zte-wifi7 status` JSON (MLO capabilities/state/operation_id/ssid).
/// Immediately bypasses the 15s cache whenever the previous snapshot reported `pending=true`,
/// and guards writes with a monotonic generation so slow earlier queries cannot overwrite newer state.
pub fn fetch_wifi7_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    let mtx = CACHE_WIFI7_STATUS.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        if !should_bypass_wifi7_cache(g.value.as_deref(), g.fetched_ms, now, TTL_WIFI7_STATUS_MS) {
            return g.value.clone();
        }
    }
    for attempt in 0..2 {
        let req_gen = CACHE_WIFI7_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
        let s = zte_sqm_helpers::wifi7::status_json();
        let fresh = is_valid_json_obj(&s).then_some(s);
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        let now2 = monotonic_ms();
        let invalidated_in_flight = req_gen < g.generation && g.value.is_none();
        if let Some(val) =
            apply_versioned_wifi7_cache_write(&mut g, req_gen, fresh, now2, TTL_WIFI7_STATUS_MS)
        {
            return Some(val);
        }
        if !invalidated_in_flight || attempt == 1 {
            return None;
        }
    }
    None
}

/// Zero-fork in-process `zte-mru status` JSON (Wi-Fi 7 MRU puncturing/capability state).
pub fn fetch_mru_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_MRU_STATUS, TTL_WIFI7_STATUS_MS, || {
        let s = zte_sqm_helpers::mru::status_json();
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Live Wi-Fi radio band summary parsed from `zte-npu-status` (`wifi.bands`).
#[derive(Clone, Debug, Default)]
pub struct LiveWifiBand {
    pub enabled: bool,
    pub channel: u64,
    pub width_mhz: u64,
    pub ap_state: String,
    pub mld: bool,
    pub hw_free: u64,
    pub batches: u64,
}

pub fn fetch_live_wifi_bands(sysroot: Option<&Path>) -> Vec<LiveWifiBand> {
    let Some(raw) = fetch_npu_status_json(sysroot) else {
        return Vec::new();
    };
    let Some(b_idx) = raw.find("\"bands\":[") else {
        return Vec::new();
    };
    let rest = &raw[b_idx + 9..];
    let Some(end_idx) = rest.find(']') else {
        return Vec::new();
    };
    let arr = &rest[..end_idx];
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(s) = arr[pos..].find('{') {
        let start = pos + s;
        let Some(e) = arr[start..].find('}') else {
            break;
        };
        let obj = &arr[start..=start + e];
        let enabled = obj.contains("\"en\":true");
        let channel = extract_u64_field(obj, "channel").unwrap_or(0);
        let width_mhz = extract_u64_field(obj, "width_mhz").unwrap_or(0);
        let hw_free = extract_u64_field(obj, "hw_free").unwrap_or(0);
        let batches = extract_u64_field(obj, "batches").unwrap_or(0);
        let mld = obj.contains("\"mld\":true");
        let ap_state = crate::http::extract_json_string(obj, "ap_state").unwrap_or_default();
        out.push(LiveWifiBand {
            enabled,
            channel,
            width_mhz,
            ap_state,
            mld,
            hw_free,
            batches,
        });
        pos = start + e + 1;
    }
    out
}

/// Linux Generic Netlink + `nl80211` UAPI constants (verified against `uapi/linux/nl80211.h`).
#[cfg(target_os = "linux")]
const NETLINK_GENERIC: i32 = 16;
#[cfg(any(target_os = "linux", test))]
const GENL_ID_CTRL: u16 = 0x10;
#[cfg(target_os = "linux")]
const CTRL_CMD_GETFAMILY: u8 = 3;
#[cfg(any(target_os = "linux", test))]
const CTRL_ATTR_FAMILY_ID: u16 = 1;
#[cfg(target_os = "linux")]
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

#[cfg(target_os = "linux")]
const NL80211_CMD_GET_INTERFACE: u8 = 5;
#[cfg(any(target_os = "linux", test))]
const NL80211_CMD_NEW_INTERFACE: u8 = 7;
#[cfg(target_os = "linux")]
const NL80211_CMD_GET_STATION: u8 = 17;
#[cfg(any(target_os = "linux", test))]
const NL80211_CMD_NEW_STATION: u8 = 19;
#[cfg(target_os = "linux")]
const NL80211_CMD_GET_SURVEY: u8 = 50;
#[cfg(any(target_os = "linux", test))]
const NL80211_CMD_NEW_SURVEY_RESULTS: u8 = 51;

#[cfg(target_os = "linux")]
const NL80211_ATTR_IFINDEX: u16 = 3;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_IFTYPE: u16 = 5;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_MAC: u16 = 6;
#[cfg(any(target_os = "linux", test))]
const NL80211_IFTYPE_AP: u32 = 3;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_STA_INFO: u16 = 21;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_SURVEY_INFO: u16 = 84;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_MLO_LINKS: u16 = 312;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_MLD_ADDR: u16 = 314;

#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_SIGNAL: u16 = 7;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_SIGNAL_AVG: u16 = 13;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_RX_BITRATE: u16 = 14;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_ACK_SIGNAL: u16 = 34;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_ACK_SIGNAL_AVG: u16 = 35;

#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_BITRATE: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_MCS: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_BITRATE32: u16 = 5;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_VHT_MCS: u16 = 6;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_HE_MCS: u16 = 13;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_EHT_MCS: u16 = 19;

#[cfg(any(target_os = "linux", test))]
const NL80211_SURVEY_INFO_NOISE: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const NL80211_SURVEY_INFO_IN_USE: u16 = 3;

#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GenlMsgHdr {
    cmd: u8,
    version: u8,
    reserved: u16,
}

#[cfg(any(target_os = "linux", test))]
const NLM_F_DUMP_INTR: u16 = 0x10;

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NlDumpStep {
    Continue,
    Done,
    Interrupted,
    Error(i32),
}

/// Kernel station telemetry enriched with associated BSS frequencies from hostapd.
#[derive(Clone, Debug, Default)]
pub struct WifiClientInfo {
    pub is_wireless: bool,
    /// True only when backed by live `nl80211` STA / mac80211 debugfs / WOE association
    /// (false for bridge FDB-only forwarding hints).
    pub associated: bool,
    pub ifname: String,
    pub signal_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub snr: Option<i32>,
    pub rx_rate_mbps: Option<f64>,
    pub tx_rate_mbps: Option<f64>,
    pub wifi_standard: String,
    pub mld_sta: bool,
    /// Association bands from BSS frequencies or an unambiguous single-band AP.
    pub bands: Vec<&'static str>,
    pub ap_conflict: bool,
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_family_id(buf: &[u8]) -> Option<u16> {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_ERROR || hdr.nlmsg_type == NLMSG_DONE {
            continue;
        }
        if payload.len() < 4 {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty == CTRL_ATTR_FAMILY_ID && val.len() >= 2 {
                return Some(u16::from_ne_bytes([val[0], val[1]]));
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_rate_info(data: &[u8]) -> (Option<f64>, Option<&'static str>) {
    let mut rate16: Option<f64> = None;
    let mut rate32: Option<f64> = None;
    let mut std_rank = 0u8;
    let mut std_str: Option<&'static str> = None;

    for (ty, val) in NlAttrIter::new(data) {
        match ty {
            NL80211_RATE_INFO_BITRATE32 if val.len() >= 4 => {
                let raw = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                if raw > 0 {
                    rate32 = Some(raw as f64 / 10.0);
                }
            }
            NL80211_RATE_INFO_BITRATE if val.len() >= 2 => {
                let raw = u16::from_ne_bytes([val[0], val[1]]);
                if raw > 0 {
                    rate16 = Some(raw as f64 / 10.0);
                }
            }
            NL80211_RATE_INFO_EHT_MCS if std_rank < 4 => {
                std_rank = 4;
                std_str = Some("Wi-Fi 7");
            }
            NL80211_RATE_INFO_HE_MCS if std_rank < 3 => {
                std_rank = 3;
                std_str = Some("Wi-Fi 6");
            }
            NL80211_RATE_INFO_VHT_MCS if std_rank < 2 => {
                std_rank = 2;
                std_str = Some("Wi-Fi 5");
            }
            NL80211_RATE_INFO_MCS if std_rank < 1 => {
                std_rank = 1;
                std_str = Some("Wi-Fi 4");
            }
            _ => {}
        }
    }
    (rate32.or(rate16), std_str)
}

#[cfg(any(target_os = "linux", test))]
fn wifi_std_rank(s: &str) -> u8 {
    let up = s.to_ascii_uppercase();
    if s.contains("Wi-Fi 7") || up.contains("EHT") || up.contains("11BE") {
        4
    } else if s.contains("Wi-Fi 6") || up.contains("11AX") {
        3
    } else if s.contains("Wi-Fi 5") || up.contains("11AC") {
        2
    } else if s.contains("Wi-Fi 4") || up.contains("11N") {
        1
    } else {
        0
    }
}

/// Merge station telemetry across multiple AP interfaces so MLO clients retain
/// stronger signal, max TX/RX rates, and highest Wi-Fi standard instead of being overwritten.
#[cfg(any(target_os = "linux", test))]
fn merge_wifi_client_info(
    map: &mut BTreeMap<String, WifiClientInfo>,
    mac: String,
    incoming: WifiClientInfo,
) {
    let Some(existing) = map.get_mut(&mac) else {
        map.insert(mac, incoming);
        return;
    };
    let prev_sig = existing.signal_dbm;
    let inc_sig = incoming.signal_dbm;
    let inc_better_sig = match (prev_sig, inc_sig) {
        (None, Some(_)) => true,
        (Some(p), Some(i)) => i > p,
        _ => false,
    };
    let inc_mlo_upgrade = incoming.mld_sta && !existing.mld_sta;

    existing.is_wireless |= incoming.is_wireless;
    if incoming.associated {
        // RSSI can choose the displayed telemetry, not a band during an AP handoff.
        existing.ap_conflict |= existing.associated
            && !existing.ifname.is_empty()
            && !incoming.ifname.is_empty()
            && existing.ifname != incoming.ifname;
        if !existing.associated || inc_mlo_upgrade || (inc_better_sig && existing.mld_sta == incoming.mld_sta) {
            if !incoming.ifname.is_empty() {
                existing.ifname = incoming.ifname;
            }
        }
        existing.associated = true;
    } else if existing.ifname.is_empty() && !incoming.ifname.is_empty() {
        existing.ifname = incoming.ifname;
    }

    if inc_better_sig {
        existing.signal_dbm = inc_sig;
        if incoming.noise_dbm.is_some() {
            existing.noise_dbm = incoming.noise_dbm;
        }
    } else if existing.noise_dbm.is_none() && incoming.noise_dbm.is_some() {
        existing.noise_dbm = incoming.noise_dbm;
    }
    if let (Some(sig), Some(noise)) = (existing.signal_dbm, existing.noise_dbm) {
        existing.snr = Some(sig - noise);
    } else if existing.snr.is_none() {
        existing.snr = incoming.snr;
    }

    if let Some(r) = incoming.rx_rate_mbps {
        if existing.rx_rate_mbps.map_or(true, |cur| r > cur) {
            existing.rx_rate_mbps = Some(r);
        }
    }
    if let Some(r) = incoming.tx_rate_mbps {
        if existing.tx_rate_mbps.map_or(true, |cur| r > cur) {
            existing.tx_rate_mbps = Some(r);
        }
    }

    existing.mld_sta |= incoming.mld_sta;
    let inc_rank = wifi_std_rank(&incoming.wifi_standard);
    let cur_rank = wifi_std_rank(&existing.wifi_standard);
    if inc_rank > cur_rank
        || (existing.wifi_standard.is_empty() && !incoming.wifi_standard.is_empty())
        || (inc_rank == cur_rank
            && incoming.wifi_standard.contains("MLO")
            && !existing.wifi_standard.contains("MLO"))
    {
        existing.wifi_standard = incoming.wifi_standard;
    }
    if existing.mld_sta && !existing.wifi_standard.is_empty() && !existing.wifi_standard.contains("MLO") {
        existing.wifi_standard = format!("{} MLO", existing.wifi_standard);
    }
}

#[cfg(any(target_os = "linux", test))]
fn apply_sta_info_attrs(sta_info: &[u8], entry: &mut WifiClientInfo) {
    let mut sig_last: Option<i32> = None;
    let mut sig_avg: Option<i32> = None;
    let mut ack_sig_last: Option<i32> = None;
    let mut ack_sig_avg: Option<i32> = None;

    for (ty, val) in NlAttrIter::new(sta_info) {
        match ty {
            NL80211_STA_INFO_SIGNAL if !val.is_empty() => {
                let dbm = (val[0] as i8) as i32;
                if (-127..0).contains(&dbm) {
                    sig_last = Some(dbm);
                }
            }
            NL80211_STA_INFO_SIGNAL_AVG if !val.is_empty() => {
                let dbm = (val[0] as i8) as i32;
                if (-127..0).contains(&dbm) {
                    sig_avg = Some(dbm);
                }
            }
            NL80211_STA_INFO_ACK_SIGNAL if !val.is_empty() => {
                let dbm = (val[0] as i8) as i32;
                if (-127..0).contains(&dbm) {
                    ack_sig_last = Some(dbm);
                }
            }
            NL80211_STA_INFO_ACK_SIGNAL_AVG if !val.is_empty() => {
                let dbm = (val[0] as i8) as i32;
                if (-127..0).contains(&dbm) {
                    ack_sig_avg = Some(dbm);
                }
            }
            NL80211_STA_INFO_RX_BITRATE => {
                let (rate, std) = parse_nl80211_rate_info(val);
                if let Some(r) = rate {
                    if entry.rx_rate_mbps.map_or(true, |cur| r > cur) {
                        entry.rx_rate_mbps = Some(r);
                    }
                }
                if let Some(s) = std {
                    if wifi_std_rank(s) > wifi_std_rank(&entry.wifi_standard) {
                        entry.wifi_standard = s.to_string();
                    }
                }
            }
            NL80211_STA_INFO_TX_BITRATE => {
                let (rate, std) = parse_nl80211_rate_info(val);
                if let Some(r) = rate {
                    if entry.tx_rate_mbps.map_or(true, |cur| r > cur) {
                        entry.tx_rate_mbps = Some(r);
                    }
                }
                if let Some(s) = std {
                    if wifi_std_rank(s) > wifi_std_rank(&entry.wifi_standard) {
                        entry.wifi_standard = s.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    // Wi-Fi 7 MLO stations on mac80211/mt7996e often report 0 dBm for top-level
    // RX SIGNAL/SIGNAL_AVG while providing live firmware ACK RSSI via
    // ACK_SIGNAL_AVG / ACK_SIGNAL. Prefer RX signal when valid, then fall back.
    if let Some(sig) = sig_avg.or(sig_last).or(ack_sig_avg).or(ack_sig_last) {
        if entry.signal_dbm.map_or(true, |cur| sig > cur) {
            entry.signal_dbm = Some(sig);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_iftype(buf: &[u8], expected_seq: u32) -> Option<Result<u32, i32>> {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            let err = if payload.len() >= 4 {
                i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                -5
            };
            if err == 0 {
                continue;
            }
            return Some(Err(err));
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err < 0 {
                    return Some(Err(err));
                }
            }
            return Some(Err(-2));
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_INTERFACE {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty == NL80211_ATTR_IFTYPE && val.len() >= 4 {
                return Some(Ok(u32::from_ne_bytes([val[0], val[1], val[2], val[3]])));
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_survey_noise(
    buf: &[u8],
    expected_seq: u32,
    in_use_noise: &mut Option<i32>,
    any_noise: &mut Option<i32>,
) -> NlDumpStep {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if (hdr.nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
            return NlDumpStep::Interrupted;
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err < 0 {
                    return NlDumpStep::Error(err);
                }
            }
            return NlDumpStep::Done;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            let err = if payload.len() >= 4 {
                i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                -5
            };
            if err == 0 {
                continue;
            }
            return NlDumpStep::Error(err);
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_SURVEY_RESULTS {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty != NL80211_ATTR_SURVEY_INFO {
                continue;
            }
            let mut in_use = false;
            let mut noise: Option<i32> = None;
            for (sty, sval) in NlAttrIter::new(val) {
                if sty == NL80211_SURVEY_INFO_IN_USE {
                    in_use = true;
                } else if sty == NL80211_SURVEY_INFO_NOISE && !sval.is_empty() {
                    let n = (sval[0] as i8) as i32;
                    if (-120..=-30).contains(&n) {
                        noise = Some(n);
                    }
                }
            }
            if let Some(n) = noise {
                if in_use {
                    *in_use_noise = Some(n);
                } else if any_noise.is_none() {
                    *any_noise = Some(n);
                }
            }
        }
    }
    NlDumpStep::Continue
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_stations(
    buf: &[u8],
    expected_seq: u32,
    ifname: &str,
    noise_dbm: Option<i32>,
    map: &mut BTreeMap<String, WifiClientInfo>,
) -> NlDumpStep {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if (hdr.nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
            return NlDumpStep::Interrupted;
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err < 0 {
                    return NlDumpStep::Error(err);
                }
            }
            return NlDumpStep::Done;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            let err = if payload.len() >= 4 {
                i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                -5
            };
            if err == 0 {
                continue;
            }
            return NlDumpStep::Error(err);
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_STATION {
            continue;
        }
        let mut mac_opt: Option<[u8; 6]> = None;
        let mut mld_addr_opt: Option<[u8; 6]> = None;
        let mut sta_info_top: Option<&[u8]> = None;
        let mut mlo_links_raw: Option<&[u8]> = None;

        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            match ty {
                NL80211_ATTR_MAC if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    mac_opt = Some(m);
                }
                NL80211_ATTR_MLD_ADDR if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    mld_addr_opt = Some(m);
                }
                NL80211_ATTR_STA_INFO => sta_info_top = Some(val),
                NL80211_ATTR_MLO_LINKS => mlo_links_raw = Some(val),
                _ => {}
            }
        }
        let Some(mac_bytes) = mld_addr_opt.or(mac_opt) else {
            continue;
        };
        let key = format_mac_bytes(&mac_bytes);
        let entry = map.entry(key).or_default();
        entry.is_wireless = true;
        entry.associated = true;
        entry.ifname = ifname.to_string();

        if let Some(si) = sta_info_top {
            apply_sta_info_attrs(si, entry);
        }
        let mut link_count = 0usize;
        if let Some(links) = mlo_links_raw {
            for (_idx, link_payload) in NlAttrIter::new(links) {
                link_count += 1;
                for (lty, lval) in NlAttrIter::new(link_payload) {
                    if lty == NL80211_ATTR_STA_INFO {
                        apply_sta_info_attrs(lval, entry);
                    }
                }
            }
        }
        if mld_addr_opt.is_some() || link_count >= 2 {
            entry.mld_sta = true;
        }
        if entry.mld_sta {
            if entry.wifi_standard.is_empty() {
                entry.wifi_standard = "Wi-Fi 7 MLO".to_string();
            } else if !entry.wifi_standard.contains("MLO") {
                entry.wifi_standard = format!("{} MLO", entry.wifi_standard);
            }
        }
        if let Some(n) = noise_dbm {
            entry.noise_dbm = Some(n);
            if let Some(sig) = entry.signal_dbm {
                entry.snr = Some(sig - n);
            }
        }
    }
    NlDumpStep::Continue
}

#[cfg(target_os = "linux")]
mod nl80211_linux {
    use super::*;
    use std::os::raw::{c_int, c_void};
    use zte_sys::libc_ffi::{
        bind, close, ifname_to_index, recvfrom, sendto, setsockopt, socket, socklen_t, timeval,
        AF_NETLINK, EINTR, SOCK_CLOEXEC, SOCK_RAW, SOL_SOCKET, SO_RCVBUF, SO_RCVTIMEO,
    };
    use zwrt_netd::netlink::{NlMsgBuilder, SockAddrNl, NLM_F_DUMP, NLM_F_REQUEST};

    struct GenlSock {
        fd: c_int,
        seq: u32,
    }

    impl GenlSock {
        fn open() -> Option<Self> {
            let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC) };
            if fd < 0 {
                return None;
            }
            let rcvbuf: c_int = 256 * 1024;
            let tv = timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    &rcvbuf as *const c_int as *const c_void,
                    std::mem::size_of::<c_int>() as socklen_t,
                );
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    &tv as *const timeval as *const c_void,
                    std::mem::size_of::<timeval>() as socklen_t,
                );
            }
            let sa = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let rc = unsafe {
                bind(
                    fd,
                    &sa as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                )
            };
            if rc < 0 {
                unsafe { close(fd) };
                return None;
            }
            Some(Self { fd, seq: 1 })
        }

        fn next_seq(&mut self) -> u32 {
            let s = self.seq;
            self.seq = self.seq.wrapping_add(1).max(1);
            s
        }

        fn send(&self, msg: &[u8]) -> bool {
            let dst = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let n = unsafe {
                sendto(
                    self.fd,
                    msg.as_ptr() as *const c_void,
                    msg.len(),
                    0,
                    &dst as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                )
            };
            n >= 0
        }

        fn recv(&self, buf: &mut [u8]) -> Option<usize> {
            loop {
                let n = unsafe {
                    recvfrom(
                        self.fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    return None;
                }
                return Some(n as usize);
            }
        }

        fn resolve_nl80211_family(&mut self) -> Option<u16> {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(GENL_ID_CTRL, NLM_F_REQUEST, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: CTRL_CMD_GETFAMILY,
                version: 1,
                reserved: 0,
            });
            b.put_attr_str(CTRL_ATTR_FAMILY_NAME, "nl80211");
            if !self.send(&b.finish()) {
                return None;
            }
            let mut buf = [0u8; 8192];
            let n = self.recv(&mut buf)?;
            parse_nl80211_family_id(&buf[..n])
        }

        fn query_iftype(&mut self, fam_id: u16, ifindex: u32) -> Option<u32> {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_INTERFACE,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return None;
            }
            let mut buf = [0u8; 8192];
            for _ in 0..16 {
                let n = self.recv(&mut buf)?;
                if n == 0 {
                    return None;
                }
                if let Some(res) = parse_nl80211_iftype(&buf[..n], seq) {
                    return res.ok();
                }
            }
            None
        }

        fn query_noise_dbm(&mut self, fam_id: u16, ifindex: u32) -> (Option<i32>, NlDumpStep) {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_SURVEY,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return (None, NlDumpStep::Error(-5));
            }
            let mut buf = vec![0u8; 32768];
            let mut in_use_noise = None;
            let mut any_noise = None;
            for _ in 0..256 {
                let Some(n) = self.recv(&mut buf) else {
                    return (None, NlDumpStep::Continue);
                };
                if n == 0 {
                    return (None, NlDumpStep::Continue);
                }
                match parse_nl80211_survey_noise(&buf[..n], seq, &mut in_use_noise, &mut any_noise)
                {
                    NlDumpStep::Continue => {}
                    NlDumpStep::Done => return (in_use_noise.or(any_noise), NlDumpStep::Done),
                    other => return (None, other),
                }
            }
            (None, NlDumpStep::Continue)
        }

        fn dump_stations(
            &mut self,
            fam_id: u16,
            ifindex: u32,
            ifname: &str,
            noise_dbm: Option<i32>,
            staged: &mut BTreeMap<String, WifiClientInfo>,
        ) -> NlDumpStep {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_STATION,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return NlDumpStep::Error(-5);
            }
            let mut buf = vec![0u8; 32768];
            for _ in 0..512 {
                let Some(n) = self.recv(&mut buf) else {
                    return NlDumpStep::Continue;
                };
                if n == 0 {
                    return NlDumpStep::Continue;
                }
                match parse_nl80211_stations(&buf[..n], seq, ifname, noise_dbm, staged) {
                    NlDumpStep::Continue => {}
                    done_or_err => return done_or_err,
                }
            }
            NlDumpStep::Continue
        }
    }

    impl Drop for GenlSock {
        fn drop(&mut self) {
            if self.fd >= 0 {
                unsafe { close(self.fd) };
            }
        }
    }

    pub(super) fn collect_into(ifaces: &[String], map: &mut BTreeMap<String, WifiClientInfo>) {
        let Some(mut sock) = GenlSock::open() else {
            return;
        };
        let Some(fam_id) = sock.resolve_nl80211_family() else {
            return;
        };
        for ifn in ifaces {
            if !is_pure_local_ap_brport(ifn) {
                continue;
            }
            let ifindex = read_u64_file(&format!("/sys/class/net/{ifn}/ifindex"), 0) as u32;
            let ifindex = if ifindex != 0 {
                ifindex
            } else {
                ifname_to_index(ifn)
            };
            if ifindex == 0 {
                continue;
            }
            if sock.query_iftype(fam_id, ifindex) != Some(NL80211_IFTYPE_AP) {
                continue;
            }
            // Retry interrupted or timed-out dumps atomically (never merge partial dumps).
            let mut noise = None;
            for _attempt in 0..3 {
                let (n_opt, step) = sock.query_noise_dbm(fam_id, ifindex);
                match step {
                    NlDumpStep::Done => {
                        noise = n_opt;
                        break;
                    }
                    NlDumpStep::Error(_) => break,
                    NlDumpStep::Interrupted | NlDumpStep::Continue => {
                        if let Some(fresh) = GenlSock::open() {
                            sock = fresh;
                        } else {
                            break;
                        }
                    }
                }
            }
            for _attempt in 0..3 {
                let mut staged: BTreeMap<String, WifiClientInfo> = BTreeMap::new();
                let step = sock.dump_stations(fam_id, ifindex, ifn, noise, &mut staged);
                match step {
                    NlDumpStep::Done => {
                        for (k, v) in staged {
                            merge_wifi_client_info(map, k, v);
                        }
                        break;
                    }
                    NlDumpStep::Error(_) => break,
                    NlDumpStep::Interrupted | NlDumpStep::Continue => {
                        if let Some(fresh) = GenlSock::open() {
                            sock = fresh;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Join only the current kernel STA on this AP. A hostapd row alone must not
/// create a device, revive an FDB hint or supply a "primary" link.
fn merge_hostapd_clients(map: &mut BTreeMap<String, WifiClientInfo>, ifname: &str, raw: &str) -> bool {
    let Ok(ap) = zte_ota::json::parse_json(raw) else {
        return false;
    };
    let band = match ap.get_u64("freq") {
        Some(2400..=2500) => "2.4G",
        Some(5000..=5900) => "5G",
        Some(5925..=7125) => "6G",
        _ => return false,
    };
    let Some(clients) = ap.get_obj("clients") else {
        return false;
    };
    for (mac, sta) in clients {
        let Some(info) = map.get_mut(&mac.to_ascii_lowercase()) else {
            continue;
        };
        if !info.associated
            || info.ap_conflict
            || info.ifname != ifname
            || sta.get_bool("assoc") != Some(true)
        {
            continue;
        }
        if !info.bands.contains(&band) {
            info.bands.push(band);
            info.bands.sort_unstable();
        }
        info.mld_sta |= sta.get_bool("mld_sta") == Some(true);
        if info.mld_sta {
            info.wifi_standard = "Wi-Fi 7 MLO".into();
        } else if info.wifi_standard.is_empty() {
            for (flag, label) in [("he", "Wi-Fi 6"), ("vht", "Wi-Fi 5"), ("ht", "Wi-Fi 4")] {
                if sta.get_bool(flag) == Some(true) {
                    info.wifi_standard = label.into();
                    break;
                }
            }
        }
    }
    true
}

fn enrich_station_bands(
    map: &mut BTreeMap<String, WifiClientInfo>,
    mut ubus: impl FnMut(&[&str], u64) -> Option<String>,
) {
    if !map.values().any(|s| s.associated && !s.ifname.is_empty()) {
        return;
    }
    // hostapd registers <iface> and <iface>.linkN. Discover actual BSS objects;
    // link IDs identify objects, never frequencies. Bound the entire cold refresh.
    let deadline = monotonic_ms() + 400;
    let objects = ubus(&["list", "hostapd.*"], 150).unwrap_or_default();
    let mut no_fallback = BTreeSet::new();
    for obj in objects.lines() {
        let Some(name) = obj.strip_prefix("hostapd.") else {
            continue;
        };
        let ifname = match name.rsplit_once(".link") {
            Some((base, id)) if id.parse::<u8>().is_ok() => {
                no_fallback.insert(base); // A link object is not a single-band AP.
                base
            }
            _ => name,
        };
        if !map.values().any(|s| s.associated && s.ifname == ifname) {
            continue;
        }
        let remaining = deadline.saturating_sub(monotonic_ms());
        if remaining < 100 {
            continue; // Still discover any .linkN siblings after the deadline.
        }
        if let Some(raw) = ubus(&["-S", "call", obj, "get_clients"], remaining.min(180)) {
            if merge_hostapd_clients(map, ifname, &raw) {
                no_fallback.insert(ifname); // Respect a successful negative association too.
            }
        }
    }

    // Timeout, failed discovery or missing BSS: only an associated STA on an
    // explicit single-band AP qualifies. Never infer a frequency from a link ID.
    for sta in map.values_mut() {
        if sta.associated
            && !sta.ap_conflict
            && !sta.mld_sta
            && sta.bands.is_empty()
            && !no_fallback.contains(sta.ifname.as_str())
        {
            match wifi_ifname_bands(&sta.ifname) {
                1 => sta.bands.push("2.4G"),
                2 => sta.bands.push("5G"),
                _ => {}
            }
        }
    }
}

fn collect_kernel_stations() -> BTreeMap<String, WifiClientInfo> {
    let mut map: BTreeMap<String, WifiClientInfo> = BTreeMap::new();

    // 1. Seed local wireless MACs from mac80211/WOE debugfs (associated=true) and pure-AP
    //    bridge FDB hints (associated=false, never forced online or blocking Mesh roaming).
    for (mac_bytes, (ifname, associated)) in collect_home_wifi_macs_with_ifnames() {
        let key = format_mac_bytes(&mac_bytes);
        map.entry(key).or_insert_with(|| WifiClientInfo {
            is_wireless: true,
            associated,
            ifname,
            ..Default::default()
        });
    }

    // 2. Discover active wireless netdevs from sysfs and query directly via `nl80211` Generic Netlink
    let mut ifaces: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if !name.starts_with('.') && is_pure_local_ap_brport(&name) {
                ifaces.push(name);
            }
        }
    }
    ifaces.sort();
    #[cfg(target_os = "linux")]
    nl80211_linux::collect_into(&ifaces, &mut map);
    map
}

type WifiClients = Arc<BTreeMap<String, WifiClientInfo>>;
pub(super) static CACHE_WIFI_CLIENTS: OnceLock<Mutex<TtlCache<WifiClients>>> = OnceLock::new();

pub fn fetch_wifi_clients_map(sysroot: Option<&Path>) -> WifiClients {
    if sysroot.is_some() {
        return Arc::default();
    }
    cached_probe(&CACHE_WIFI_CLIENTS, 3_000, || {
        let mut map = collect_kernel_stations();
        enrich_station_bands(&mut map, |args, timeout| {
            let (code, raw, _) = super::cache::run_cmd_capture_timeout("ubus", args, timeout).ok()?;
            (code == 0).then_some(raw)
        });
        Some(Arc::new(map))
    })
    .unwrap_or_else(|| {
        // A concurrent first load has no prior sample: retain current kernel
        // associations without starting a second ubus probe or waiting for it.
        let mut map = collect_kernel_stations();
        enrich_station_bands(&mut map, |_, _| None);
        Arc::new(map)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zwrt_netd::netlink::NlMsgBuilder;

    #[test]
    fn associated_sta_falls_back_to_single_band_ap_when_ubus_fails() {
        use crate::live_hw::client_access::ClientAccess;
        let sta = |name: &str| WifiClientInfo {
            associated: true,
            is_wireless: true,
            ifname: name.into(),
            ..Default::default()
        };
        let mut input = BTreeMap::from([
            ("two".into(), sta("phy0.0-ap0")),
            ("five".into(), sta("phy0.1-ap0")),
            ("mld".into(), sta("zte-mld0")),
            ("plain".into(), sta("phy0-ap0")),
            ("fdb".into(), WifiClientInfo { associated: false, ..sta("phy0.1-ap0") }),
            ("roam".into(), WifiClientInfo { ap_conflict: true, ..sta("phy0.0-ap0") }),
            ("multi".into(), WifiClientInfo { mld_sta: true, ..sta("phy0.1-ap0") }),
        ]);
        for list in [None, Some("hostapd.phy0.0-ap0\nhostapd.phy0.1-ap0")] {
            let mut map = input.clone();
            enrich_station_bands(&mut map, |args, _| match args {
                ["list", _] => list.map(str::to_owned),
                _ => None, // get_clients timed out
            });
            assert_eq!(ClientAccess::station(&map["two"]).band, "2.4G");
            assert_eq!(ClientAccess::station(&map["five"]).band, "5G");
            assert_eq!(map["five"].ifname, "phy0.1-ap0");
            for name in ["mld", "plain", "fdb", "roam", "multi"] {
                assert!(map[name].bands.is_empty(), "{name}");
            }
        }
        enrich_station_bands(&mut input, |args, _| match args {
            ["list", _] => Some("hostapd.phy0.0-ap0\nhostapd.phy0.1-ap0.link0".into()),
            ["-S", "call", "hostapd.phy0.0-ap0", _] => Some(r#"{"freq":2437,"clients":{}}"#.into()),
            _ => None,
        });
        assert!(input["two"].bands.is_empty()); // successful empty BSS
        assert!(input["five"].bands.is_empty()); // explicit multi-link object
    }

    #[test]
    fn hostapd_two_bss_join_seven_stations_without_guessing_a_primary_link() {
        use crate::live_hw::client_access::ClientAccess;
        let mut map = BTreeMap::new();
        for id in 1..=7 {
            map.insert(format!("02:aa:00:00:00:0{id}"), WifiClientInfo {
                associated: true,
                is_wireless: true,
                ifname: "zte-mld0".into(),
                ..Default::default()
            });
        }
        // Link 1 comes first, so neither order nor link ID determines the band.
        let mut calls = 0;
        enrich_station_bands(&mut map, |args, _| {
            calls += 1;
            Some(match args {
                ["list", "hostapd.*"] =>
                    "hostapd.zte-mld0.link1\nhostapd.phy0-ap3\nhostapd.zte-mld0",
                ["-S", "call", "hostapd.zte-mld0.link1", "get_clients"] => r#"{"freq":5745,"clients":{
                    "02:aa:00:00:00:01":{"assoc":true,"mld_sta":true,"mld_assoc_link_id":1},
                    "02:aa:00:00:00:02":{"assoc":true,"mld_sta":true},
                    "02:aa:00:00:00:03":{"assoc":true,"mld_sta":true},
                    "02:aa:00:00:00:04":{"assoc":true,"mld_sta":false,"vht":true,"ht":true},
                    "02:aa:00:00:00:05":{"assoc":true,"mld_sta":false,"he":true}
                }}"#,
                ["-S", "call", "hostapd.zte-mld0", "get_clients"] => r#"{"freq":2462,"clients":{
                    "02:AA:00:00:00:01":{"assoc":true,"mld_sta":true},
                    "02:aa:00:00:00:02":{"assoc":true,"mld_sta":true},
                    "02:aa:00:00:00:03":{"assoc":true,"mld_sta":true},
                    "02:aa:00:00:00:06":{"assoc":true,"mld_sta":false,"he":true},
                    "02:aa:00:00:00:07":{"assoc":true,"mld_sta":false,"ht":true}
                }}"#,
                _ => panic!("unexpected probe: {args:?}"),
            }.into())
        });
        assert_eq!((calls, map.len()), (3, 7));
        let access = |id| ClientAccess::station(&map[&format!("02:aa:00:00:00:0{id}")]);
        for id in 1..=3 {
            assert_eq!(access(id).band, "MLO");
            assert_eq!(access(id).mld_bands, "2.4G+5G");
            assert_eq!(access(id).wifi_standard, "Wi-Fi 7 MLO");
        }
        let mut w = zte_sys::json::JsonWriter::default();
        w.begin_obj();
        access(1).write_json(&mut w, true, false);
        w.end_obj();
        assert!(w.as_str().contains(r#""mld_bands":"2.4G+5G""#));
        assert!(!w.as_str().contains("primary_band"));
        assert_eq!(access(4).connection(true, false), "wifi_5g");
        assert_eq!(access(4).wifi_standard, "Wi-Fi 5");
        assert_eq!(access(5).band, "5G");
        assert_eq!(access(6).connection(true, false), "wifi_2g");
        assert_eq!(access(6).wifi_standard, "Wi-Fi 6");
        assert_eq!(access(7).band, "2.4G");
        assert_eq!(access(7).wifi_standard, "Wi-Fi 4");
    }

    #[test]
    fn hostapd_requires_current_same_ap_association_and_unambiguous_bands() {
        use crate::live_hw::client_access::ClientAccess;
        let mac = "02:bb:00:00:00:01";
        let ap = "phy0.0-ap0";
        let mut map = BTreeMap::from([(mac.to_string(), WifiClientInfo {
            ifname: ap.into(),
            wifi_standard: "Wi-Fi 7".into(),
            ..Default::default()
        })]);
        let five = r#"{"freq":5745,"clients":{"02:bb:00:00:00:01":{"assoc":true,"he":true}}}"#;
        merge_hostapd_clients(&mut map, ap, five); // FDB only
        assert!(map[mac].bands.is_empty());
        map.get_mut(mac).unwrap().associated = true;
        merge_hostapd_clients(&mut map, "other", five);
        merge_hostapd_clients(&mut map, ap, "{bad");
        merge_hostapd_clients(&mut map, ap, &five.replace("5745", "0"));
        merge_hostapd_clients(&mut map, ap, &five.replace("true", "false"));
        merge_hostapd_clients(&mut map, ap, &five.replace("assoc", "authorized"));
        assert!(ClientAccess::from_interface(ap).band.is_empty());
        assert!(ClientAccess::station(&map[mac]).band.is_empty());
        merge_hostapd_clients(&mut map, ap, five);
        merge_hostapd_clients(&mut map, ap, five);
        assert_eq!(ClientAccess::station(&map[mac]).band, "5G");
        assert_eq!(map[mac].wifi_standard, "Wi-Fi 7");
        let mut one_link = map.clone();
        merge_hostapd_clients(&mut one_link, ap, &five.replace("he", "mld_sta"));
        let mlo = ClientAccess::station(&one_link[mac]);
        assert_eq!(mlo.band, "MLO");
        assert_eq!(mlo.mld_bands, "5G");
        merge_hostapd_clients(&mut map, ap, &five.replace("5745", "2462"));
        assert!(ClientAccess::station(&map[mac]).band.is_empty());
        assert!(!map[mac].mld_sta);
    }

    #[test]
    fn merge_wifi_client_info_preserves_stronger_mlo_telemetry() {
        let mut map = BTreeMap::new();
        let mac = "aa:bb:cc:dd:ee:01".to_string();
        merge_wifi_client_info(
            &mut map,
            mac.clone(),
            WifiClientInfo {
                is_wireless: true,
                associated: true,
                ifname: "phy0-ap0".to_string(),
                signal_dbm: Some(-42),
                noise_dbm: Some(-92),
                snr: Some(50),
                rx_rate_mbps: Some(2882.4),
                tx_rate_mbps: Some(4323.5),
                wifi_standard: "Wi-Fi 7 MLO".to_string(),
                mld_sta: true,
                ..Default::default()
            },
        );
        // Second AP interface reports weaker legacy/non-MLO view -> must NOT downgrade!
        merge_wifi_client_info(
            &mut map,
            mac.clone(),
            WifiClientInfo {
                is_wireless: true,
                associated: true,
                ifname: "phy1-ap0".to_string(),
                signal_dbm: Some(-65),
                noise_dbm: Some(-90),
                snr: Some(25),
                rx_rate_mbps: Some(1200.0),
                tx_rate_mbps: Some(5100.0),
                wifi_standard: "Wi-Fi 6".to_string(),
                mld_sta: false,
                ..Default::default()
            },
        );
        let merged = map.get(&mac).unwrap();
        assert_eq!(merged.ifname, "phy0-ap0");
        assert_eq!(merged.signal_dbm, Some(-42));
        assert_eq!(merged.noise_dbm, Some(-92));
        assert_eq!(merged.snr, Some(50));
        assert_eq!(merged.rx_rate_mbps, Some(2882.4));
        assert_eq!(merged.tx_rate_mbps, Some(5100.0));
        assert_eq!(merged.wifi_standard, "Wi-Fi 7 MLO");
        assert!(merged.mld_sta);
        assert!(merged.ap_conflict);
        merge_hostapd_clients(
            &mut map,
            "phy0-ap0",
            r#"{"freq":2462,"clients":{"aa:bb:cc:dd:ee:01":{"assoc":true,"mld_sta":true}}}"#,
        );
        assert!(map[&mac].bands.is_empty());
    }

    #[test]
    fn wifi7_cache_bypass_and_generation_guard() {
        // Bypass triggers immediately on pending=true, missing/invalid JSON, or TTL expiry
        let pending_json = r#"{"ok":true,"mlo":{"pending":true,"operation_id":"op-1"}}"#;
        let idle_json = r#"{"ok":true,"mlo":{"pending":false,"operation_id":"op-1"}}"#;
        let newer_json = r#"{"ok":true,"mlo":{"pending":false,"operation_id":"op-2"}}"#;
        assert!(should_bypass_wifi7_cache(Some(pending_json), 1000, 1100, 15_000));
        assert!(!should_bypass_wifi7_cache(Some(idle_json), 1000, 1100, 15_000));
        assert!(should_bypass_wifi7_cache(Some(idle_json), 1000, 16_000, 15_000));
        assert!(should_bypass_wifi7_cache(None, 0, 100, 15_000));
        assert!(should_bypass_wifi7_cache(Some("{broken"), 1000, 1100, 15_000));

        // Out-of-order slow fetch (gen 1) must never overwrite newer cached state (gen 2)
        let mut slot = TtlCache::new();
        assert_eq!(
            apply_versioned_wifi7_cache_write(&mut slot, 2, Some(newer_json.into()), 2000, 15_000)
                .as_deref(),
            Some(newer_json)
        );
        assert_eq!(
            apply_versioned_wifi7_cache_write(&mut slot, 1, Some(idle_json.into()), 2500, 15_000)
                .as_deref(),
            Some(newer_json)
        );
        assert_eq!(slot.generation, 2);
        assert_eq!(slot.fetched_ms, 2000);
        assert_eq!(slot.value.as_deref(), Some(newer_json));

        // Cache invalidation bumps generation so an in-flight older fetch cannot repopulate
        // or leak its pre-invalidation snapshot back to the caller.
        slot.generation = 3;
        slot.value = None;
        slot.fetched_ms = 0;
        let stale_res =
            apply_versioned_wifi7_cache_write(&mut slot, 2, Some(idle_json.into()), 3000, 15_000);
        assert_eq!(stale_res, None);
        assert!(slot.value.is_none());
    }

    #[test]
    fn nl80211_station_and_survey_tlv_parser_decodes_wifi7_mlo_and_rates() {
        // Build synthetic CTRL_CMD_GETFAMILY reply
        let mut fam_msg = NlMsgBuilder::new(GENL_ID_CTRL, 0, 1);
        fam_msg.push_struct(&GenlMsgHdr {
            cmd: 1,
            version: 2,
            reserved: 0,
        });
        fam_msg.put_attr_u16(CTRL_ATTR_FAMILY_ID, 29);
        assert_eq!(parse_nl80211_family_id(&fam_msg.finish()), Some(29));

        // Build synthetic NL80211_CMD_NEW_SURVEY_RESULTS with IN_USE + NOISE (-96 dBm)
        let mut surv = NlMsgBuilder::new(29, 0, 2);
        surv.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_SURVEY_RESULTS,
            version: 1,
            reserved: 0,
        });
        let s_nest = surv.begin_nested(NL80211_ATTR_SURVEY_INFO);
        surv.put_attr(NL80211_SURVEY_INFO_IN_USE, &[]);
        surv.put_attr(NL80211_SURVEY_INFO_NOISE, &[(-96i8) as u8]);
        surv.end_nested(s_nest);
        let mut in_use_n = None;
        let mut any_n = None;
        parse_nl80211_survey_noise(&surv.finish(), 2, &mut in_use_n, &mut any_n);
        assert_eq!(in_use_n, Some(-96));

        // Build synthetic NL80211_CMD_NEW_STATION for Wi-Fi 7 MLO STA (EHT-MCS 13, 2882.4 Mbps)
        let mut sta = NlMsgBuilder::new(29, 0, 3);
        sta.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        sta.put_attr(NL80211_ATTR_MAC, &[0x32, 0x5a, 0x17, 0x4a, 0xa1, 0x6a]);
        sta.put_attr(NL80211_ATTR_MLD_ADDR, &[0x32, 0x5a, 0x17, 0x4a, 0xa1, 0x6a]);
        let si = sta.begin_nested(NL80211_ATTR_STA_INFO);
        sta.put_attr(NL80211_STA_INFO_SIGNAL_AVG, &[(-43i8) as u8]);
        let rx = sta.begin_nested(NL80211_STA_INFO_RX_BITRATE);
        sta.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 28824); // 2882.4 Mbps
        sta.put_attr(NL80211_RATE_INFO_EHT_MCS, &[13]);
        sta.end_nested(rx);
        let tx = sta.begin_nested(NL80211_STA_INFO_TX_BITRATE);
        sta.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 24020); // 2402.0 Mbps
        sta.put_attr(NL80211_RATE_INFO_EHT_MCS, &[11]);
        sta.end_nested(tx);
        sta.end_nested(si);
        let links = sta.begin_nested(NL80211_ATTR_MLO_LINKS);
        let l0 = sta.begin_nested(0);
        sta.put_attr(313, &[0]); // link_id 0
        sta.end_nested(l0);
        let l1 = sta.begin_nested(1);
        sta.put_attr(313, &[1]); // link_id 1
        sta.end_nested(l1);
        sta.end_nested(links);

        let mut map = BTreeMap::new();
        parse_nl80211_stations(&sta.finish(), 3, "zte-mld0", in_use_n, &mut map);
        let info = map.get("32:5a:17:4a:a1:6a").expect("parsed Wi-Fi 7 MLO STA");
        assert!(info.is_wireless);
        assert!(info.mld_sta);
        assert_eq!(info.ifname, "zte-mld0");
        assert_eq!(info.signal_dbm, Some(-43));
        assert_eq!(info.noise_dbm, Some(-96));
        assert_eq!(info.snr, Some(53));
        assert!((info.rx_rate_mbps.unwrap() - 2882.4).abs() < 0.05);
        assert!((info.tx_rate_mbps.unwrap() - 2402.0).abs() < 0.05);
        assert_eq!(info.wifi_standard, "Wi-Fi 7 MLO");

        // Verify stale NLMSG_DONE from a previous nlmsg_seq is ignored and does not drop non-MLO STAs!
        let mut mixed = NlMsgBuilder::new(NLMSG_DONE, 0, 2).finish();
        let mut non_mlo = NlMsgBuilder::new(29, 0, 4);
        non_mlo.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        non_mlo.put_attr(NL80211_ATTR_MAC, &[0xaa, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let si2 = non_mlo.begin_nested(NL80211_ATTR_STA_INFO);
        non_mlo.put_attr(NL80211_STA_INFO_SIGNAL, &[(-52i8) as u8]);
        let tx2 = non_mlo.begin_nested(NL80211_STA_INFO_TX_BITRATE);
        non_mlo.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 12010);
        non_mlo.put_attr(NL80211_RATE_INFO_HE_MCS, &[11]);
        non_mlo.end_nested(tx2);
        non_mlo.end_nested(si2);
        mixed.extend_from_slice(&non_mlo.finish());
        mixed.extend_from_slice(&NlMsgBuilder::new(NLMSG_DONE, 0, 4).finish());

        let mut map2 = BTreeMap::new();
        let step2 = parse_nl80211_stations(&mixed, 4, "phy0.1-ap1", Some(-94), &mut map2);
        assert_eq!(step2, NlDumpStep::Done);
        let sta2 = map2.get("aa:11:22:33:44:55").expect("non-MLO STA must survive stale seq DONE");
        assert!(sta2.is_wireless);
        assert!(sta2.associated);
        assert!(!sta2.mld_sta);
        assert_eq!(sta2.ifname, "phy0.1-ap1");
        assert_eq!(sta2.signal_dbm, Some(-52));
        assert_eq!(sta2.wifi_standard, "Wi-Fi 6");

        // Wi-Fi 7 MLO STA with zeroed top-level SIGNAL/SIGNAL_AVG must fall back to
        // ACK_SIGNAL_AVG (35) and ACK_SIGNAL (34), while valid RX SIGNAL_AVG keeps priority.
        let mut mlo_ack = NlMsgBuilder::new(29, 0, 6);
        mlo_ack.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        mlo_ack.put_attr(NL80211_ATTR_MAC, &[0xde, 0xf6, 0x27, 0x0c, 0xcb, 0x26]);
        mlo_ack.put_attr(NL80211_ATTR_MLD_ADDR, &[0xde, 0xf6, 0x27, 0x0c, 0xcb, 0x26]);
        let si_ack = mlo_ack.begin_nested(NL80211_ATTR_STA_INFO);
        mlo_ack.put_attr(NL80211_STA_INFO_SIGNAL, &[0u8]);
        mlo_ack.put_attr(NL80211_STA_INFO_SIGNAL_AVG, &[0u8]);
        mlo_ack.put_attr(NL80211_STA_INFO_ACK_SIGNAL, &[(-53i8) as u8]);
        mlo_ack.put_attr(NL80211_STA_INFO_ACK_SIGNAL_AVG, &[(-54i8) as u8]);
        let tx_ack = mlo_ack.begin_nested(NL80211_STA_INFO_TX_BITRATE);
        mlo_ack.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 4323);
        mlo_ack.put_attr(NL80211_RATE_INFO_EHT_MCS, &[4]);
        mlo_ack.end_nested(tx_ack);
        mlo_ack.end_nested(si_ack);

        let mut map_ack = BTreeMap::new();
        parse_nl80211_stations(&mlo_ack.finish(), 6, "zte-mld0", Some(-92), &mut map_ack);
        let sta_ack = map_ack
            .get("de:f6:27:0c:cb:26")
            .expect("MLO STA with ACK_SIGNAL fallback");
        assert!(sta_ack.mld_sta);
        assert_eq!(sta_ack.signal_dbm, Some(-54));
        assert_eq!(sta_ack.snr, Some(38));
        assert_eq!(sta_ack.wifi_standard, "Wi-Fi 7 MLO");

        // When only ACK_SIGNAL is present (no ACK_SIGNAL_AVG) and -128 sentinel is ignored.
        let mut si_only = NlMsgBuilder::new(29, 0, 7);
        si_only.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        si_only.put_attr(NL80211_ATTR_MAC, &[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
        let n_only = si_only.begin_nested(NL80211_ATTR_STA_INFO);
        si_only.put_attr(NL80211_STA_INFO_SIGNAL, &[(-128i8) as u8]);
        si_only.put_attr(NL80211_STA_INFO_ACK_SIGNAL, &[(-61i8) as u8]);
        si_only.end_nested(n_only);
        let mut map_only = BTreeMap::new();
        parse_nl80211_stations(&si_only.finish(), 7, "zte-mld0", Some(-92), &mut map_only);
        assert_eq!(map_only.get("12:34:56:78:9a:bc").unwrap().signal_dbm, Some(-61));

        // Primary RX SIGNAL_AVG still takes precedence over stronger ACK_SIGNAL_AVG.
        let mut rx_pref = NlMsgBuilder::new(29, 0, 8);
        rx_pref.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        rx_pref.put_attr(NL80211_ATTR_MAC, &[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbd]);
        let n_pref = rx_pref.begin_nested(NL80211_ATTR_STA_INFO);
        rx_pref.put_attr(NL80211_STA_INFO_SIGNAL_AVG, &[(-57i8) as u8]);
        rx_pref.put_attr(NL80211_STA_INFO_ACK_SIGNAL_AVG, &[(-48i8) as u8]);
        rx_pref.end_nested(n_pref);
        let mut map_pref = BTreeMap::new();
        parse_nl80211_stations(&rx_pref.finish(), 8, "zte-mld0", Some(-92), &mut map_pref);
        assert_eq!(map_pref.get("12:34:56:78:9a:bd").unwrap().signal_dbm, Some(-57));

        // P1-6: nlmsg_seq == 0 must be ignored when expected_seq != 0, NLM_F_DUMP_INTR returns
        // Interrupted, and NLMSG_ERROR with negative errno returns Error(err).
        let seq0_done = NlMsgBuilder::new(NLMSG_DONE, 0, 0).finish();
        assert_eq!(
            parse_nl80211_stations(&seq0_done, 5, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Continue
        );
        let intr_msg = NlMsgBuilder::new(NLMSG_DONE, NLM_F_DUMP_INTR, 5).finish();
        assert_eq!(
            parse_nl80211_stations(&intr_msg, 5, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Interrupted
        );
        let mut err_b = NlMsgBuilder::new(NLMSG_ERROR, 0, 5);
        err_b.push_struct(&(-16i32));
        assert_eq!(
            parse_nl80211_stations(&err_b.finish(), 5, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Error(-16)
        );
        // P1-C: NLMSG_DONE with negative errno payload MUST return Error(err), never Done;
        // NLMSG_ERROR(0) ACK MUST return Continue (never terminate NLM_F_DUMP).
        let mut done_err = NlMsgBuilder::new(NLMSG_DONE, 0, 6);
        done_err.push_struct(&(-16i32));
        let done_err_buf = done_err.finish();
        assert_eq!(
            parse_nl80211_stations(&done_err_buf, 6, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Error(-16)
        );
        let mut s_in = None;
        let mut s_any = None;
        assert_eq!(
            parse_nl80211_survey_noise(&done_err_buf, 6, &mut s_in, &mut s_any),
            NlDumpStep::Error(-16)
        );
        let mut ack_b = NlMsgBuilder::new(NLMSG_ERROR, 0, 7);
        ack_b.push_struct(&(0i32));
        let ack_buf = ack_b.finish();
        assert_eq!(
            parse_nl80211_stations(&ack_buf, 7, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Continue
        );
        assert_eq!(
            parse_nl80211_survey_noise(&ack_buf, 7, &mut s_in, &mut s_any),
            NlDumpStep::Continue
        );
        // P1-C: nl80211 iftype parsing filters strictly for NL80211_IFTYPE_AP (3).
        let mut ift_ap = NlMsgBuilder::new(29, 0, 8);
        ift_ap.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_INTERFACE,
            version: 1,
            reserved: 0,
        });
        ift_ap.put_attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_AP);
        assert_eq!(parse_nl80211_iftype(&ift_ap.finish(), 8), Some(Ok(NL80211_IFTYPE_AP)));
        assert!(is_pure_local_ap_brport("phy0.1-ap1"));
        assert!(is_pure_local_ap_brport("zte-mld0"));
        assert!(!is_pure_local_ap_brport("phy0.1-ap0.sta1"));
        assert!(!is_pure_local_ap_brport("phy0.1-sta0"));
        assert!(!is_pure_local_ap_brport("wlan1-wds0"));
    }
}
