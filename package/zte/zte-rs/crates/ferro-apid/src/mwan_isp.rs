// SPDX-License-Identifier: GPL-2.0-only
//! Multi-WAN ISP routing library and sticky weighted load balancing
//! (`GET/POST /api/wan/mwan-policy`).
//!
//! Architecture & security invariants:
//! - Zero external crates (pure `std` + `zte_sys`, `zwrt_fw` + internal helpers).
//! - Deterministic WAN mark (`0x11..=0x18`, masked within `META_MASK_MULTIWAN = 0x0000_00ff`)
//!   and routing table (`201..=208`) allocation strictly disjoint from:
//!   - Patch 317 SQM exclusive 32-bit `ct mark` (`0x5300_xxxx` — NEVER touched by Multi-WAN!),
//!   - `zwrt-fw` `ProxyBypass` `[15:8]`, `VpnExemption` `[19:16]`, `FlowtableGate` `[23:20]`,
//!     and `PolicyGeneration` `[31:24]` (all preserved via masked RMW),
//!   - `ferro-ipsec-gw` (`0x42/0xff`, table `42`), `ferro_tproxy` (`0x01`/`0xff`, table `100`),
//!     and `zte-iptv` (table `108`).
//! - Embeds verified, canonical, mutually non-overlapping Chinese ISP IPv4 supernet tables
//!   (`ISP_CT_CIDRS`, `ISP_CU_CIDRS`, `ISP_CM_CIDRS`, `ISP_CERNET_CIDRS`).
//! - Writes dnsmasq nftset config into always-mounted `/etc/dnsmasq.d/91-ferro-mwan.conf`
//!   (ensuring `conf-dir=/etc/dnsmasq.d` in `/etc/dnsmasq.conf`), independent of IPsec-GW.
//! - Persists atomically to `<sysroot>/etc/ferro/mwan-isp.json` ONLY after live `nft` apply succeeds.
//! - Strips `LD_PRELOAD` before spawning any external command (`nft`, `ip`, `dnsmasq`, `uci`) and
//!   strictly validates all user inputs (CIDR, src_cidr, domain, interface name, ID).
//! - When `enabled == false`, cleanly removes `inet ferro_mwan` and cleans up `ip rule` prio
//!   10101..10108 (unless still required by active `ikuai_ctrl` `route_wan` rules).
//! - Full `sysroot` isolation for deterministic offline unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use zte_sys::json::JsonWriter;
#[cfg(any(target_os = "linux", test))]
use zte_sys::libc_ffi::AF_INET;
use zte_sys::libc_ffi::{kill, monotonic_ms, SIGHUP};
use zwrt_fw::META_MASK_MULTIWAN;
#[cfg(any(target_os = "linux", test))]
use zwrt_netd::netlink::{NlAttrIter, NlMsgBuilder, NLA_F_NESTED, NLM_F_DUMP, NLM_F_REQUEST};

use crate::crypto::random_hex_token;
use crate::domains_net::{
    find_json_array_body, parse_firewall_zone_map, parse_uci_file, split_json_array_objects,
};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::infra::json::find_json_object_raw;
use crate::infra::sys::write_file_atomic;
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxError,
    TxFileChange, DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::{validate_mwan_bundle, validate_network_uci};
use crate::live_hw::run_cmd_capture_timeout;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const MWAN_ISP_REL_PATH: &str = "/etc/ferro/mwan-isp.json";
pub const FERRO_DNSMASQ_DIR_REL: &str = "/etc/dnsmasq.d";
pub const MWAN_DNSMASQ_REL_PATH: &str = "/etc/dnsmasq.d/91-ferro-mwan.conf";
const LEGACY_MWAN_DNSMASQ_REL_PATH: &str = "/etc/ipsec-gw/dnsmasq.d/91-ferro-mwan.conf";
pub const MWAN_MARK_MASK: u32 = META_MASK_MULTIWAN;
pub const MWAN_MARK_CLEAR_MASK: u32 = !MWAN_MARK_MASK;
pub const MWAN_MARK_BASE: u32 = 0x11;
pub const MWAN_TABLE_BASE: u32 = 201;
pub const MWAN_RULE_PRIO_BASE: u32 = 10_101;
pub const MWAN_MAX_WANS: usize = 8;
pub const MWAN_PROBE_INTERVAL_MIN_MS: u64 = 1_000;
pub const MWAN_PROBE_INTERVAL_DEFAULT_MS: u64 = 2_000;
pub const MWAN_PROBE_INTERVAL_MAX_MS: u64 = 3_000;
#[cfg(any(target_os = "linux", test))]
const MWAN_PROBE_FAIL_THRESHOLD: u8 = 2;
#[cfg(any(target_os = "linux", test))]
const MWAN_PROBE_RECOVER_THRESHOLD: u8 = 2;
const WAN_SYNC_INTERVAL_MS: u64 = 30_000;

// Netfilter ctnetlink UAPI constants (linux/netfilter/nfnetlink*.h)
pub const NETLINK_NETFILTER: i32 = 12;
pub const NFNL_SUBSYS_CTNETLINK: u16 = 1;
pub const IPCTNL_MSG_CT_NEW: u16 = 0;
pub const IPCTNL_MSG_CT_GET: u16 = 1;
pub const IPCTNL_MSG_CT_DELETE: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const CTA_TUPLE_ORIG: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const CTA_TUPLE_REPLY: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const CTA_TUPLE_IP: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const CTA_IP_V4_SRC: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const CTA_IP_V4_DST: u16 = 2;

static MWAN_LOCK: Mutex<()> = Mutex::new(());
static LAST_WAN_SYNC_MS: AtomicU64 = AtomicU64::new(0);
static LAST_WAN_STATE_FP: AtomicU64 = AtomicU64::new(u64::MAX);
#[cfg(target_os = "linux")]
static MWAN_WAKE_TX_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static WAN_PROBE_TRACKER: Mutex<Option<WanProbeTracker>> = Mutex::new(None);
static LAST_WAN_SNAPSHOT: Mutex<Option<BTreeMap<String, (bool, String)>>> = Mutex::new(None);

/// China Telecom (中国电信 AS4134/AS4809) canonical non-overlapping IPv4 supernets.
pub const ISP_CT_CIDRS: &[&str] = &[
    "1.192.0.0/13",
    "14.16.0.0/12",
    "14.112.0.0/12",
    "14.144.0.0/12",
    "14.208.0.0/12",
    "27.16.0.0/12",
    "27.144.0.0/12",
    "27.184.0.0/13",
    "36.32.0.0/12",
    "36.96.0.0/11",
    "36.144.0.0/12",
    "42.48.0.0/13",
    "42.224.0.0/12",
    "49.64.0.0/11",
    "58.32.0.0/11",
    "58.208.0.0/12",
    "59.32.0.0/12",
    "59.48.0.0/12",
    "59.172.0.0/14",
    "60.160.0.0/11",
    "61.128.0.0/14",
    "61.132.0.0/15",
    "61.136.0.0/13",
    "61.144.0.0/14",
    "61.152.0.0/13",
    "61.160.0.0/13",
    "61.170.0.0/15",
    "61.172.0.0/14",
    "61.176.0.0/13",
    "61.184.0.0/13",
    "101.64.0.0/11",
    "101.224.0.0/12",
    "106.112.0.0/12",
    "110.80.0.0/12",
    "111.172.0.0/14",
    "112.80.0.0/12",
    "113.64.0.0/10",
    "114.96.0.0/11",
    "115.192.0.0/11",
    "116.16.0.0/12",
    "117.24.0.0/13",
    "117.64.0.0/11",
    "118.112.0.0/12",
    "119.120.0.0/13",
    "121.224.0.0/12",
    "122.224.0.0/12",
    "124.224.0.0/11",
    "125.64.0.0/11",
    "125.112.0.0/12",
    "171.80.0.0/12",
    "175.0.0.0/12",
    "180.96.0.0/11",
    "182.80.0.0/12",
    "183.128.0.0/11",
    "202.96.0.0/12",
    "218.0.0.0/11",
    "218.64.0.0/11",
    "219.128.0.0/12",
    "220.160.0.0/11",
    "221.224.0.0/12",
    "222.64.0.0/11",
    "222.176.0.0/12",
    "222.208.0.0/12",
];

/// China Unicom (中国联通 AS4837/AS9929) canonical non-overlapping IPv4 supernets.
pub const ISP_CU_CIDRS: &[&str] = &[
    "1.24.0.0/13",
    "1.56.0.0/13",
    "1.188.0.0/14",
    "14.128.0.0/14",
    "27.8.0.0/13",
    "27.36.0.0/14",
    "27.128.0.0/14",
    "27.192.0.0/11",
    "36.0.0.0/12",
    "36.48.0.0/13",
    "42.80.0.0/12",
    "42.176.0.0/13",
    "42.200.0.0/13",
    "58.16.0.0/13",
    "58.240.0.0/12",
    "60.0.0.0/11",
    "61.48.0.0/13",
    "61.135.0.0/16",
    "61.148.0.0/15",
    "106.36.0.0/14",
    "110.16.0.0/12",
    "110.184.0.0/13",
    "111.160.0.0/13",
    "112.64.0.0/12",
    "112.96.0.0/12",
    "112.224.0.0/11",
    "113.0.0.0/12",
    "113.128.0.0/12",
    "114.240.0.0/12",
    "115.48.0.0/12",
    "116.248.0.0/13",
    "118.248.0.0/13",
    "119.0.0.0/12",
    "119.160.0.0/11",
    "120.0.0.0/12",
    "121.0.0.0/12",
    "122.64.0.0/11",
    "123.0.0.0/11",
    "123.112.0.0/12",
    "123.160.0.0/11",
    "124.64.0.0/11",
    "124.128.0.0/11",
    "125.32.0.0/11",
    "140.206.0.0/15",
    "153.32.0.0/12",
    "171.12.0.0/14",
    "175.16.0.0/12",
    "182.112.0.0/12",
    "210.21.0.0/16",
    "218.56.0.0/13",
    "219.146.0.0/15",
    "220.194.0.0/15",
    "221.0.0.0/11",
    "221.192.0.0/11",
    "222.128.0.0/12",
];

/// China Mobile (中国移动 AS9808/AS56040..56048) canonical non-overlapping IPv4 supernets.
pub const ISP_CM_CIDRS: &[&str] = &[
    "36.128.0.0/12",
    "36.160.0.0/12",
    "36.176.0.0/12",
    "39.128.0.0/12",
    "39.144.0.0/12",
    "39.160.0.0/11",
    "111.0.0.0/12",
    "111.16.0.0/12",
    "111.32.0.0/12",
    "111.48.0.0/12",
    "111.64.0.0/12",
    "111.112.0.0/12",
    "111.128.0.0/12",
    "111.144.0.0/12",
    "112.0.0.0/12",
    "112.16.0.0/12",
    "112.32.0.0/12",
    "112.48.0.0/12",
    "117.128.0.0/12",
    "117.144.0.0/12",
    "117.160.0.0/11",
    "120.192.0.0/12",
    "120.208.0.0/12",
    "120.224.0.0/12",
    "120.240.0.0/12",
    "183.192.0.0/12",
    "183.208.0.0/12",
    "183.224.0.0/12",
    "183.240.0.0/12",
    "211.136.0.0/14",
    "211.140.0.0/14",
    "218.200.0.0/14",
    "218.204.0.0/14",
    "221.130.0.0/15",
    "221.176.0.0/14",
    "221.180.0.0/14",
    "223.64.0.0/12",
    "223.80.0.0/12",
    "223.96.0.0/12",
    "223.112.0.0/12",
];

/// CERNET (中国教育网 AS4538) canonical non-overlapping IPv4 supernets.
pub const ISP_CERNET_CIDRS: &[&str] = &[
    "58.154.0.0/15",
    "58.192.0.0/12",
    "59.64.0.0/12",
    "101.4.0.0/14",
    "114.212.0.0/14",
    "115.24.0.0/13",
    "115.154.0.0/15",
    "115.156.0.0/14",
    "118.228.0.0/14",
    "121.48.0.0/15",
    "121.192.0.0/14",
    "121.248.0.0/13",
    "162.105.0.0/16",
    "166.111.0.0/16",
    "202.4.128.0/19",
    "202.38.64.0/18",
    "202.112.0.0/13",
    "202.120.0.0/15",
    "202.192.0.0/13",
    "202.200.0.0/13",
    "210.25.0.0/16",
    "210.26.0.0/15",
    "210.28.0.0/14",
    "210.32.0.0/13",
    "210.40.0.0/13",
    "211.64.0.0/13",
    "211.72.0.0/13",
    "211.80.0.0/13",
    "218.192.0.0/13",
    "219.216.0.0/13",
    "219.224.0.0/13",
    "219.242.0.0/15",
    "219.244.0.0/14",
    "222.16.0.0/13",
    "222.24.0.0/13",
    "222.192.0.0/13",
    "222.200.0.0/14",
    "222.204.0.0/15",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanSlot {
    pub iface: String,
    pub device: String,
    pub proto: String,
    pub up: bool,
    pub reachable: bool,
    pub ip: String,
    pub gateway: String,
    pub mark: u32,
    pub table: u32,
    pub metric: u32,
    pub uci_weight: Option<u32>,
}

impl WanSlot {
    /// True iff both L2/L3 interface state (`up`) and active L3 reachability probe (`reachable`) are healthy.
    #[inline]
    pub fn effective_up(&self) -> bool {
        self.up && self.reachable
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomMwanRoute {
    pub id: String,
    pub name: String,
    pub match_type: String, // "cidr" | "domain" | "src_cidr"
    pub src_cidr: String,   // optional source IPv4/CIDR selector
    pub value: String,      // destination CIDR(s), domain(s), or source CIDR(s)
    pub wan_iface: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MwanPolicyConfig {
    pub enabled: bool,
    pub mode: String, // "failover" | "weighted_balance" | "isp_routing"
    pub sticky_hash: bool,
    pub probe_interval_ms: u64,
    pub slot_map: BTreeMap<String, u8>,
    pub weights: BTreeMap<String, u32>,
    pub isp_routes: BTreeMap<String, String>, // keys: ct, cu, cm, cernet
    pub custom_routes: Vec<CustomMwanRoute>,
}

impl Default for MwanPolicyConfig {
    fn default() -> Self {
        let mut isp_routes = BTreeMap::new();
        isp_routes.insert("ct".to_string(), String::new());
        isp_routes.insert("cu".to_string(), String::new());
        isp_routes.insert("cm".to_string(), String::new());
        isp_routes.insert("cernet".to_string(), String::new());
        Self {
            enabled: false,
            mode: "isp_routing".to_string(),
            sticky_hash: true,
            probe_interval_ms: MWAN_PROBE_INTERVAL_DEFAULT_MS,
            slot_map: BTreeMap::new(),
            weights: BTreeMap::new(),
            isp_routes,
            custom_routes: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WanProbeEntry {
    pub reachable: bool,
    pub consecutive_fails: u8,
    pub consecutive_oks: u8,
}

/// Hysteresis tracker for active L3 WAN health probing.
#[derive(Clone, Debug, Default)]
pub(crate) struct WanProbeTracker {
    entries: BTreeMap<String, WanProbeEntry>,
}

impl WanProbeTracker {
    #[cfg(test)]
    pub(crate) fn is_reachable(&self, iface: &str) -> bool {
        self.entries.get(iface).map(|e| e.reachable).unwrap_or(true)
    }

    pub(crate) fn snapshot_reachability(&self) -> BTreeMap<String, bool> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), v.reachable))
            .collect()
    }

    /// Record one L3 probe sample for `iface`. Returns `true` iff `reachable` transitioned.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn record_sample(&mut self, iface: &str, link_up: bool, probe_ok: bool) -> bool {
        let entry = self
            .entries
            .entry(iface.to_string())
            .or_insert_with(|| WanProbeEntry {
                reachable: link_up,
                consecutive_fails: 0,
                consecutive_oks: 0,
            });
        let prev = entry.reachable;
        if !link_up {
            entry.reachable = false;
            entry.consecutive_fails = 0;
            entry.consecutive_oks = 0;
        } else if probe_ok {
            entry.consecutive_fails = 0;
            entry.consecutive_oks = entry.consecutive_oks.saturating_add(1);
            if !entry.reachable && entry.consecutive_oks >= MWAN_PROBE_RECOVER_THRESHOLD {
                entry.reachable = true;
            }
        } else {
            entry.consecutive_oks = 0;
            entry.consecutive_fails = entry.consecutive_fails.saturating_add(1);
            if entry.reachable && entry.consecutive_fails >= MWAN_PROBE_FAIL_THRESHOLD {
                entry.reachable = false;
            }
        }
        entry.reachable != prev
    }

    pub(crate) fn mark_link_down(&mut self, iface: &str) {
        if let Some(e) = self.entries.get_mut(iface) {
            e.reachable = false;
            e.consecutive_fails = 0;
            e.consecutive_oks = 0;
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Strictly bound L3 target prober: NEVER falls back to an unbound socket if `SO_BINDTODEVICE` fails!
#[cfg(any(target_os = "linux", test))]
pub(crate) fn probe_target_with_binder<B, C>(
    bind_dev: &str,
    target_ip: Ipv4Addr,
    target_port: u16,
    bind_fn: B,
    connect_fn: C,
) -> bool
where
    B: FnOnce(&str) -> Result<(), i32>,
    C: FnOnce(Ipv4Addr, u16) -> bool,
{
    let dev = bind_dev.trim();
    if dev.is_empty() || dev.len() > 15 || dev.bytes().any(|b| b == 0) {
        return false;
    }
    if bind_fn(dev).is_err() {
        return false;
    }
    connect_fn(target_ip, target_port)
}

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
struct NfGenMsg {
    nfgen_family: u8,
    version: u8,
    res_id: u16,
}

/// Build an `AF_NETLINK` `NFNL_SUBSYS_CTNETLINK` `IPCTNL_MSG_CT_GET` IPv4 dump request.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_ctnetlink_dump_v4(seq: u32) -> Vec<u8> {
    let msg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
    let mut b = NlMsgBuilder::new(msg_type, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&NfGenMsg {
        nfgen_family: AF_INET as u8,
        version: 0,
        res_id: 0,
    });
    b.finish()
}

#[cfg(any(target_os = "linux", test))]
fn find_ipv4_in_tuple(tuple_bytes: &[u8], addr_attr: u16) -> Option<Ipv4Addr> {
    for (ty, val) in NlAttrIter::new(tuple_bytes) {
        if ty == CTA_TUPLE_IP {
            for (ip_ty, ip_val) in NlAttrIter::new(val) {
                if ip_ty == addr_attr && ip_val.len() == 4 {
                    return Some(Ipv4Addr::new(ip_val[0], ip_val[1], ip_val[2], ip_val[3]));
                }
            }
        }
    }
    None
}

/// Inspect a `ctnetlink` `IPCTNL_MSG_CT_NEW` payload (after the 16-byte `NlMsgHdr`):
/// if the flow's reply-dst (SNAT WAN IP) or orig-src matches `target_ip`, return the raw
/// `CTA_TUPLE_ORIG` attribute payload so we can issue an exact `IPCTNL_MSG_CT_DELETE`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn extract_matching_orig_tuple_v4(
    payload: &[u8],
    target_ip: Ipv4Addr,
) -> Option<Vec<u8>> {
    if payload.len() < 4 || payload[0] != AF_INET as u8 {
        return None;
    }
    let mut orig_tuple: Option<&[u8]> = None;
    let mut matched = false;
    for (ty, val) in NlAttrIter::new(&payload[4..]) {
        if ty == CTA_TUPLE_ORIG {
            orig_tuple = Some(val);
            if find_ipv4_in_tuple(val, CTA_IP_V4_SRC) == Some(target_ip) {
                matched = true;
            }
        } else if ty == CTA_TUPLE_REPLY {
            if find_ipv4_in_tuple(val, CTA_IP_V4_DST) == Some(target_ip) {
                matched = true;
            }
        }
    }
    if matched {
        orig_tuple.map(|t| t.to_vec())
    } else {
        None
    }
}

/// Build an `AF_NETLINK` `NFNL_SUBSYS_CTNETLINK` `IPCTNL_MSG_CT_DELETE` message for a specific
/// IPv4 `CTA_TUPLE_ORIG` payload extracted from a conntrack dump.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_ctnetlink_delete_v4(seq: u32, orig_tuple_payload: &[u8]) -> Vec<u8> {
    let msg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;
    let mut b = NlMsgBuilder::new(msg_type, NLM_F_REQUEST, seq);
    b.push_struct(&NfGenMsg {
        nfgen_family: AF_INET as u8,
        version: 0,
        res_id: 0,
    });
    b.put_attr(CTA_TUPLE_ORIG | NLA_F_NESTED, orig_tuple_payload);
    b.finish()
}

/// Detect which WAN interfaces require stale-flow drain (Patch 749 NPU flush + ctnetlink delete):
/// - Any WAN transitioning `effective_up: true -> false` (link down or active L3 failover)
/// - Any online WAN whose IPv4 address changed (PPPoE / DHCP redial)
pub(crate) fn detect_stale_flow_drains(
    prev: &BTreeMap<String, (bool, String)>,
    curr: &[WanSlot],
) -> Vec<(String, String)> {
    let mut drains = Vec::new();
    let curr_map: BTreeMap<&str, &WanSlot> = curr.iter().map(|s| (s.iface.as_str(), s)).collect();
    for (iface, (was_up, old_ip)) in prev {
        match curr_map.get(iface.as_str()) {
            Some(slot) => {
                let now_up = slot.effective_up();
                if *was_up && !now_up {
                    drains.push((iface.clone(), old_ip.clone()));
                } else if *was_up && now_up && !old_ip.is_empty() && old_ip != &slot.ip {
                    drains.push((iface.clone(), old_ip.clone()));
                }
            }
            None if *was_up => {
                drains.push((iface.clone(), old_ip.clone()));
            }
            None => {}
        }
    }
    drains
}

/// Snapshot current `(iface -> (effective_up, ip))` state for transition detection.
fn snapshot_wan_state(slots: &[WanSlot]) -> BTreeMap<String, (bool, String)> {
    slots
        .iter()
        .map(|s| (s.iface.clone(), (s.effective_up(), s.ip.clone())))
        .collect()
}

#[cfg(target_os = "linux")]
mod live_net {
    use super::*;
    use std::io;
    use std::os::raw::{c_int, c_void};
    use zte_sys::libc_ffi::{
        bind, close, connect, fcntl, getsockopt, poll, pollfd, recvfrom, sendto, setsockopt,
        socket, socklen_t, sockaddr_in, timeval, AF_NETLINK, EINPROGRESS, EINTR, F_GETFL, F_SETFL,
        O_NONBLOCK, OwnedFd, POLLIN, POLLOUT, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM,
        SOL_SOCKET, SO_BINDTODEVICE, SO_RCVTIMEO,
    };
    use zwrt_netd::netlink::{
        NlMsgIter, SockAddrNl, NETLINK_ROUTE, NLMSG_DONE, NLMSG_ERROR, RTM_DELADDR, RTM_DELLINK,
        RTM_DELROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE,
    };

    const SO_ERROR_LINUX: c_int = 4;
    const SO_MARK_LINUX: c_int = 36;
    const F_GETFD: c_int = 1;
    const F_SETFD: c_int = 2;
    const FD_CLOEXEC: c_int = 1;
    const RTMGRP_LINK: u32 = 0x01;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    const MWAN_PROBE_TIMEOUT_MS: c_int = 800;
    const DEFAULT_PROBE_TARGETS: &[([u8; 4], u16)] = &[([223, 5, 5, 5], 53), ([119, 29, 29, 29], 53)];
    const MAX_CT_DELETE_PER_FAILOVER: usize = 4096;

    extern "C" {
        fn pipe(fds: *mut c_int) -> c_int;
    }

    pub(super) fn probe_tcp_bound(
        bind_dev: &str,
        mark: u32,
        target_ip: Ipv4Addr,
        target_port: u16,
    ) -> bool {
        let fd = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return false;
        }
        let owned = OwnedFd(fd);

        probe_target_with_binder(
            bind_dev,
            target_ip,
            target_port,
            |dev| {
                let mut ifbuf = [0u8; 16];
                let bytes = dev.as_bytes();
                ifbuf[..bytes.len()].copy_from_slice(bytes);
                let rc = unsafe {
                    setsockopt(
                        owned.raw(),
                        SOL_SOCKET,
                        SO_BINDTODEVICE,
                        ifbuf.as_ptr() as *const c_void,
                        (bytes.len() + 1) as socklen_t,
                    )
                };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1))
                }
            },
            |ip, port| {
                // Best-effort SO_MARK so lookup also hits per-WAN table 201..208 if needed.
                let m: u32 = mark & MWAN_MARK_MASK;
                unsafe {
                    let _ = setsockopt(
                        owned.raw(),
                        SOL_SOCKET,
                        SO_MARK_LINUX,
                        &m as *const u32 as *const c_void,
                        std::mem::size_of::<u32>() as socklen_t,
                    );
                }

                let mut sa = sockaddr_in::default();
                sa.sin_family = AF_INET as u16;
                sa.sin_port = port.to_be();
                sa.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());

                let rc = unsafe {
                    connect(
                        owned.raw(),
                        &sa as *const sockaddr_in as *const c_void,
                        std::mem::size_of::<sockaddr_in>() as socklen_t,
                    )
                };
                if rc == 0 {
                    return true;
                }
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno != EINPROGRESS {
                    return false;
                }
                let mut pfd = pollfd {
                    fd: owned.raw(),
                    events: POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { poll(&mut pfd as *mut pollfd, 1, MWAN_PROBE_TIMEOUT_MS) };
                if prc <= 0 {
                    return false;
                }
                let mut so_err: c_int = -1;
                let mut len = std::mem::size_of::<c_int>() as socklen_t;
                let g = unsafe {
                    getsockopt(
                        owned.raw(),
                        SOL_SOCKET,
                        SO_ERROR_LINUX,
                        &mut so_err as *mut c_int as *mut c_void,
                        &mut len,
                    )
                };
                g == 0 && so_err == 0
            },
        )
    }

    pub(super) fn probe_wan_l3_live(slot: &WanSlot) -> bool {
        if !slot.up || slot.device.is_empty() {
            return false;
        }
        for &(octets, port) in DEFAULT_PROBE_TARGETS {
            if probe_tcp_bound(&slot.device, slot.mark, Ipv4Addr::from(octets), port) {
                return true;
            }
        }
        false
    }

    /// Best-effort raw AF_NETLINK `NFNL_SUBSYS_CTNETLINK` `IPCTNL_MSG_CT_DELETE` for all
    /// IPv4 conntrack entries using `old_ip` (returns Ok(0) gracefully if `nf_conntrack_netlink`
    /// is not loaded; zero `conntrack` CLI spawn!).
    pub(super) fn flush_conntrack_for_ipv4_netlink(old_ip: Ipv4Addr) -> io::Result<usize> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd(fd);

        let tv = timeval {
            tv_sec: 0,
            tv_usec: 300_000,
        };
        unsafe {
            let _ = setsockopt(
                owned.raw(),
                SOL_SOCKET,
                SO_RCVTIMEO,
                &tv as *const timeval as *const c_void,
                std::mem::size_of::<timeval>() as socklen_t,
            );
        }

        let local = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        if unsafe {
            bind(
                owned.raw(),
                &local as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }

        let kernel = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let dump_req = build_ctnetlink_dump_v4(1);
        let sent = unsafe {
            sendto(
                owned.raw(),
                dump_req.as_ptr() as *const c_void,
                dump_req.len(),
                0,
                &kernel as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut matching_tuples: Vec<Vec<u8>> = Vec::new();
        let mut buf = vec![0u8; 32 * 1024];
        let ct_new_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW;
        'dump: loop {
            let n = unsafe {
                recvfrom(
                    owned.raw(),
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n <= 0 {
                break;
            }
            for (hdr, payload) in NlMsgIter::new(&buf[..n as usize]) {
                if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
                    break 'dump;
                }
                if hdr.nlmsg_type == ct_new_type {
                    if let Some(orig) = extract_matching_orig_tuple_v4(payload, old_ip) {
                        matching_tuples.push(orig);
                        if matching_tuples.len() >= MAX_CT_DELETE_PER_FAILOVER {
                            break 'dump;
                        }
                    }
                }
            }
        }

        let mut deleted = 0usize;
        for (idx, orig) in matching_tuples.iter().enumerate() {
            let del_req = build_ctnetlink_delete_v4(2 + idx as u32, orig);
            let rc = unsafe {
                sendto(
                    owned.raw(),
                    del_req.as_ptr() as *const c_void,
                    del_req.len(),
                    0,
                    &kernel as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                )
            };
            if rc > 0 {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    fn set_nonblock_cloexec(fd: c_int) {
        unsafe {
            let fl = fcntl(fd, F_GETFL);
            if fl >= 0 {
                let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            }
            let fdfl = fcntl(fd, F_GETFD);
            if fdfl >= 0 {
                let _ = fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
            }
        }
    }

    fn drain_pipe(fd: c_int) {
        let mut tmp = [0u8; 64];
        loop {
            let n = unsafe { zte_sys::libc_ffi::read(fd, tmp.as_mut_ptr() as *mut c_void, tmp.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    fn drain_rtnetlink_relevant(nl_fd: c_int) -> bool {
        let mut buf = [0u8; 16 * 1024];
        let mut relevant = false;
        loop {
            let n = unsafe {
                recvfrom(
                    nl_fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n <= 0 {
                break;
            }
            for (hdr, _payload) in NlMsgIter::new(&buf[..n as usize]) {
                if matches!(
                    hdr.nlmsg_type,
                    RTM_NEWLINK
                        | RTM_DELLINK
                        | RTM_NEWADDR
                        | RTM_DELADDR
                        | RTM_NEWROUTE
                        | RTM_DELROUTE
                ) {
                    relevant = true;
                }
            }
        }
        relevant
    }

    pub(super) fn run_watcher_loop(is_stopped: impl Fn() -> bool) {
        let mut fds = [-1 as c_int; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            return;
        }
        let wake_rx = OwnedFd(fds[0]);
        let wake_tx = OwnedFd(fds[1]);
        set_nonblock_cloexec(wake_rx.raw());
        set_nonblock_cloexec(wake_tx.raw());
        MWAN_WAKE_TX_FD.store(wake_tx.raw(), Ordering::Release);

        let nl_fd = unsafe {
            socket(
                AF_NETLINK,
                SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                NETLINK_ROUTE,
            )
        };
        let nl_owned = if nl_fd >= 0 {
            let addr = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE,
            };
            if unsafe {
                bind(
                    nl_fd,
                    &addr as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                )
            } == 0
            {
                Some(OwnedFd(nl_fd))
            } else {
                unsafe { close(nl_fd) };
                None
            }
        } else {
            None
        };

        let mut last_probe_ms = 0u64;
        while !is_stopped() {
            let (probe_active, interval_ms) = {
                let cfg = load_config(None);
                let interval = cfg
                    .probe_interval_ms
                    .clamp(MWAN_PROBE_INTERVAL_MIN_MS, MWAN_PROBE_INTERVAL_MAX_MS);
                let active = cfg.enabled && count_configured_wans(None) >= 2;
                (active, interval)
            };

            let timeout_ms: c_int = if probe_active {
                let now = monotonic_ms();
                let elapsed = now.saturating_sub(last_probe_ms);
                if last_probe_ms == 0 || elapsed >= interval_ms {
                    0
                } else {
                    (interval_ms - elapsed).min(MWAN_PROBE_INTERVAL_MAX_MS) as c_int
                }
            } else {
                // Zero busy-polling when disabled or single-WAN: block until RTNETLINK event,
                // config change, or daemon shutdown!
                -1
            };

            let mut pfds = [
                pollfd {
                    fd: wake_rx.raw(),
                    events: POLLIN,
                    revents: 0,
                },
                pollfd {
                    fd: nl_owned.as_ref().map(|f| f.raw()).unwrap_or(-1),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let nfds: u64 = if nl_owned.is_some() { 2 } else { 1 };
            let rc = unsafe { poll(pfds.as_mut_ptr(), nfds as _, timeout_ms) };
            if rc < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                    continue;
                }
                break;
            }
            if is_stopped() {
                break;
            }

            if (pfds[0].revents & POLLIN) != 0 {
                drain_pipe(wake_rx.raw());
            }

            let mut nl_triggered = false;
            if let Some(ref nl) = nl_owned {
                if (pfds[1].revents & POLLIN) != 0 {
                    if drain_rtnetlink_relevant(nl.raw()) {
                        // Brief 150ms coalesce window for bursts of LINK+ADDR+ROUTE notifications
                        let mut burst = pollfd {
                            fd: nl.raw(),
                            events: POLLIN,
                            revents: 0,
                        };
                        if unsafe { poll(&mut burst as *mut pollfd, 1, 150) } > 0
                            && (burst.revents & POLLIN) != 0
                        {
                            let _ = drain_rtnetlink_relevant(nl.raw());
                        }
                        nl_triggered = true;
                    }
                }
            }

            if is_stopped() {
                break;
            }

            if nl_triggered {
                reconcile_wan_state_now(None);
            }

            if probe_active {
                let now = monotonic_ms();
                if last_probe_ms == 0 || now.saturating_sub(last_probe_ms) >= interval_ms {
                    last_probe_ms = now.max(1);
                    run_active_l3_probe_cycle();
                }
            }
        }

        MWAN_WAKE_TX_FD.store(-1, Ordering::Release);
    }

    pub(super) fn wake() {
        let fd = MWAN_WAKE_TX_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let b: u8 = 1;
            let _ = unsafe { zte_sys::libc_ffi::write(fd, &b as *const u8 as *const c_void, 1) };
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod live_net {
    use super::*;
    use std::io;

    pub(super) fn flush_conntrack_for_ipv4_netlink(_old_ip: Ipv4Addr) -> io::Result<usize> {
        Ok(0)
    }

    pub(super) fn run_watcher_loop(_is_stopped: impl Fn() -> bool) {}

    pub(super) fn wake() {}
}

/// Wake the live Multi-WAN RTNETLINK/prober thread immediately (e.g., on config change or shutdown).
pub(crate) fn wake_mwan_watcher() {
    live_net::wake();
}

/// Entrypoint for the dedicated `ferro-mwan-mon` thread started by `server.rs` on live routers.
pub(crate) fn run_mwan_watcher_loop(is_stopped: impl Fn() -> bool) {
    live_net::run_watcher_loop(is_stopped);
}

fn drain_stale_flows_live(drains: &[(String, String)]) {
    for (iface, old_ip) in drains {
        // 1. Patch 749 NPU hardware flow flush for this WAN interface
        let _ = zte_npu_ctl::flush_wan_binding_for_iface(iface);
        // 2. Best-effort raw AF_NETLINK CTNETLINK delete for the failed WAN's old IPv4
        if let Ok(ip) = old_ip.trim().parse::<Ipv4Addr>() {
            if !ip.is_unspecified() {
                let _ = live_net::flush_conntrack_for_ipv4_netlink(ip);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn run_active_l3_probe_cycle() {
    // Discover current WANs WITHOUT holding MWAN_LOCK across socket probes.
    let cfg = load_config(None);
    if !cfg.enabled {
        return;
    }
    let slots = discover_wan_slots_with_health(None, &cfg.slot_map, &BTreeMap::new());
    if slots.len() < 2 {
        return;
    }
    let mut results = Vec::with_capacity(slots.len());
    for s in &slots {
        let ok = if s.up {
            live_net::probe_wan_l3_live(s)
        } else {
            false
        };
        results.push((s.iface.clone(), s.up, ok));
    }

    let mut transitioned = false;
    {
        let mut guard = WAN_PROBE_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
        let tracker = guard.get_or_insert_with(WanProbeTracker::default);
        for (iface, up, ok) in results {
            if tracker.record_sample(&iface, up, ok) {
                transitioned = true;
            }
        }
    }
    if transitioned {
        reconcile_wan_state_now(None);
    }
}

#[cfg(target_os = "linux")]
fn count_configured_wans(sysroot: Option<&Path>) -> usize {
    collect_configured_wan_entries(sysroot).len()
}

fn current_probe_health() -> BTreeMap<String, bool> {
    let guard = WAN_PROBE_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .as_ref()
        .map(WanProbeTracker::snapshot_reachability)
        .unwrap_or_default()
}

/// Immediately reconcile Multi-WAN rules, policy tables, and stale flows on live hardware
/// (called by RTNETLINK event watcher, active L3 probe transition, or fallback periodic tick).
pub(crate) fn reconcile_wan_state_now(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let _g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(None);
    let need_ikuai_tables = !cfg.enabled && crate::ikuai_ctrl::has_active_route_wan(None);
    if !cfg.enabled && !need_ikuai_tables {
        return;
    }

    // Clear probe reachability for any WAN whose ubus/L3 link dropped so recovery starts clean.
    let probe_health = current_probe_health();
    let slots = discover_wan_slots_with_health(None, &cfg.slot_map, &probe_health);
    {
        let mut tguard = WAN_PROBE_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tracker) = tguard.as_mut() {
            for s in &slots {
                if !s.up {
                    tracker.mark_link_down(&s.iface);
                }
            }
        }
    }

    let fp = compute_wan_slots_fingerprint(&slots);
    if fp == LAST_WAN_STATE_FP.load(Ordering::Relaxed) {
        return;
    }

    let drains = {
        let mut sguard = LAST_WAN_SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
        let prev = sguard.get_or_insert_with(BTreeMap::new);
        let d = detect_stale_flow_drains(prev, &slots);
        *prev = snapshot_wan_state(&slots);
        d
    };

    let ok = if cfg.enabled {
        apply_mwan(None, &cfg, &slots).is_ok()
    } else if need_ikuai_tables {
        install_wan_tables_live(&slots).is_ok()
    } else {
        false
    };
    if ok {
        LAST_WAN_STATE_FP.store(fp, Ordering::Relaxed);
        if !drains.is_empty() {
            drain_stale_flows_live(&drains);
        }
    }
}

/// Emit masked read-modify-write nftables `meta mark` expression for a Multi-WAN slot mark,
/// strictly preserving bits `[31:8]` (`ProxyBypass`, `VpnExemption`, `FlowtableGate`, `PolicyGeneration`)
/// and NEVER touching Patch 317 SQM `ct mark`.
pub(crate) fn format_mwan_mark_set_expr(mark: u32) -> String {
    format!(
        "meta mark set meta mark & 0x{:08x} | 0x{:08x}",
        MWAN_MARK_CLEAR_MASK,
        mark & MWAN_MARK_MASK
    )
}

/// Ensure `/etc/dnsmasq.d` exists so `dnsmasq.init` mounts and loads FerroOS nftset drop-ins
/// inside `procd-ujail`. Returns `Ok(true)` if `/etc/dnsmasq.d` was newly created (caller should
/// restart dnsmasq so procd refreshes jail mounts).
pub(crate) fn ensure_dnsmasq_conf_dir(sysroot: Option<&Path>) -> Result<bool, String> {
    let dir = resolve_in_sysroot(sysroot, FERRO_DNSMASQ_DIR_REL);
    let existed = dir.is_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    Ok(!existed)
}

/// Restart dnsmasq on live hardware so new `conf-dir` drop-in files are actually loaded
/// (SIGHUP alone does not re-scan `conf-dir` files).
pub(crate) fn restart_dnsmasq_live() {
    if Path::new("/etc/init.d/dnsmasq").exists() {
        if let Ok((0, _, _)) = run_cmd_capture_timeout("/etc/init.d/dnsmasq", &["restart"], 5000) {
            return;
        }
        if let Ok((0, _, _)) = run_cmd_capture_timeout("/etc/init.d/dnsmasq", &["reload"], 4000) {
            return;
        }
    }
    let Ok(rd) = fs::read_dir("/proc") else {
        return;
    };
    for ent in rd.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if let Ok(comm) = fs::read_to_string(ent.path().join("comm")) {
            if comm.trim() == "dnsmasq" && pid > 1 {
                unsafe {
                    kill(pid, SIGHUP);
                }
            }
        }
    }
}

/// Resolve deterministic fwmark (`0x11..=0x18`) for a logical WAN interface (`wan`, `wan2`, ...)
/// or L3 device (`pppoe-wan`, ...). Reusable by `ikuai_ctrl` `route_wan` rules.
pub fn wan_mark_for_iface(sysroot: Option<&Path>, iface: &str) -> Option<u32> {
    let target = iface.trim();
    if target.is_empty() {
        return None;
    }
    let slots = discover_wan_slots(sysroot);
    for slot in &slots {
        if slot.iface == target || slot.device == target {
            return Some(slot.mark);
        }
    }
    None
}

/// Ensure policy routing rules (`prio 10101..10108`, `fwmark 0x11..0x18/0xff`) and
/// per-WAN routing tables (`201..=208`) are installed on live hardware.
/// Reusable by `ikuai_ctrl` so `route_wan` rules work even when `mwan_isp` global balancing is off.
pub fn ensure_wan_tables(sysroot: Option<&Path>) -> Result<(), String> {
    if sysroot.is_some() {
        return Ok(());
    }
    let _g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let slots = discover_wan_slots(None);
    install_wan_tables_live(&slots)?;
    LAST_WAN_STATE_FP.store(compute_wan_slots_fingerprint(&slots), Ordering::Relaxed);
    Ok(())
}

/// Periodic fallback sync (rate-limited to every 30s on live hardware; primary failover is
/// driven immediately by the RTNETLINK event watcher + active L3 prober thread).
pub fn sync_if_wan_changed(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let now_ms = monotonic_ms();
    let prev = LAST_WAN_SYNC_MS.load(Ordering::Relaxed);
    if prev != 0 && now_ms.saturating_sub(prev) < WAN_SYNC_INTERVAL_MS {
        return;
    }
    if LAST_WAN_SYNC_MS
        .compare_exchange(prev, now_ms.max(1), Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    reconcile_wan_state_now(None);
}

/// One-shot boot restore: re-apply persisted Multi-WAN ISP/weighted policy when enabled.
/// Always resets `LAST_WAN_STATE_FP` to `0` so policy-only rollbacks (same physical WAN
/// slots, changed `/etc/ferro/mwan-isp.json`) unconditionally rebuild `table inet ferro_mwan`.
pub fn restore_on_boot(sysroot: Option<&Path>) {
    let prev_fp = LAST_WAN_STATE_FP.swap(0, Ordering::AcqRel);
    if sysroot.is_some() {
        return;
    }
    let _g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    LAST_WAN_STATE_FP.store(0, Ordering::Release);
    let cfg = load_config(None);
    if !cfg.enabled {
        if prev_fp != 0 {
            let _ =
                run_cmd_capture_timeout("nft", &["delete", "table", "inet", "ferro_mwan"], 4000);
            if !crate::ikuai_ctrl::has_active_route_wan(None) {
                for idx in 0..MWAN_MAX_WANS {
                    let prio = (MWAN_RULE_PRIO_BASE + idx as u32).to_string();
                    let tbl = (MWAN_TABLE_BASE + idx as u32).to_string();
                    let _ =
                        run_cmd_capture_timeout("ip", &["-4", "rule", "del", "prio", &prio], 2000);
                    let _ = run_cmd_capture_timeout(
                        "ip",
                        &["-4", "route", "flush", "table", &tbl],
                        2000,
                    );
                }
            }
            let mut tguard = WAN_PROBE_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tracker) = tguard.as_mut() {
                tracker.clear();
            }
            wake_mwan_watcher();
        }
        return;
    }
    let slots = discover_wan_slots(None);
    if apply_mwan(None, &cfg, &slots).is_ok() {
        LAST_WAN_STATE_FP.store(compute_wan_slots_fingerprint(&slots), Ordering::Relaxed);
        let mut sguard = LAST_WAN_SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
        *sguard = Some(snapshot_wan_state(&slots));
    }
    wake_mwan_watcher();
}

/// `GET /api/wan/mwan-policy`
pub fn handle_mwan_policy_get(
    sysroot: Option<&Path>,
    _board: &BoardCapabilities,
) -> HttpResponse {
    let _g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(sysroot);
    let slots = discover_wan_slots(sysroot);
    let (nft_active, isp_hits) = probe_live_nft_status(sysroot);
    let json = render_response_json(&cfg, &slots, nft_active, &isp_hits, None, None);
    HttpResponse::json(200, json)
}

/// `POST /api/wan/mwan-policy`
pub fn handle_mwan_policy_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    _board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_else(|| "save".to_string())
        .trim()
        .to_ascii_lowercase();

    let g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_config(sysroot);
    let probe_health = if sysroot.is_none() {
        current_probe_health()
    } else {
        BTreeMap::new()
    };
    let slots = discover_wan_slots_with_health(sysroot, &cfg.slot_map, &probe_health);

    let mut weights_updated = false;
    let msg = match action.as_str() {
        "save" | "apply" | "" => {
            if let Some(en) = extract_json_bool(&body, "enabled") {
                cfg.enabled = en;
            }
            if let Some(mode) = extract_json_string(&body, "mode") {
                let m = mode.trim().to_ascii_lowercase();
                if !matches!(m.as_str(), "failover" | "weighted_balance" | "isp_routing") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mode must be failover, weighted_balance, or isp_routing",
                        req_id,
                    );
                }
                cfg.mode = m;
            }
            if let Some(sh) = extract_json_bool(&body, "sticky_hash") {
                cfg.sticky_hash = sh;
            }
            if let Some(ms) = extract_json_u64(&body, "probe_interval_ms") {
                cfg.probe_interval_ms =
                    ms.clamp(MWAN_PROBE_INTERVAL_MIN_MS, MWAN_PROBE_INTERVAL_MAX_MS);
            }
            if let Some(w_obj) = find_json_object_raw(&body, "weights") {
                let mut next_w = BTreeMap::new();
                for (k, v) in parse_flat_u32_map(w_obj) {
                    if !is_valid_iface_name(&k) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid interface name in weights",
                            req_id,
                        );
                    }
                    let clamped = v.clamp(1, 100);
                    next_w.insert(k, clamped);
                }
                cfg.weights = next_w;
                weights_updated = true;
            }
            if let Some(isp_obj) = find_json_object_raw(&body, "isp_routes") {
                for key in ["ct", "cu", "cm", "cernet"] {
                    if let Some(val) = extract_json_string(isp_obj, key) {
                        let v = val.trim().to_string();
                        if !v.is_empty() && !is_valid_iface_name(&v) {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "invalid WAN interface in isp_routes",
                                req_id,
                            );
                        }
                        cfg.isp_routes.insert(key.to_string(), v);
                    }
                }
            }
            if let Some(arr_body) = find_json_array_body(&body, "custom_routes") {
                let mut parsed = Vec::new();
                for obj in split_json_array_objects(arr_body) {
                    match parse_and_validate_custom_route(obj) {
                        Ok(r) => parsed.push(r),
                        Err(e) => {
                            return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id)
                        }
                    }
                }
                if parsed.len() > 128 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "too many custom_routes (max 128)",
                        req_id,
                    );
                }
                cfg.custom_routes = parsed;
            }
            if cfg.enabled {
                "多线分流与运营商策略已保存并生效"
            } else {
                "多线分流策略已关闭并清理运行规则"
            }
        }
        "save_custom_route" => {
            let route = match parse_and_validate_custom_route(&body) {
                Ok(r) => r,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            if let Some(pos) = cfg.custom_routes.iter().position(|r| r.id == route.id) {
                cfg.custom_routes[pos] = route;
            } else {
                if cfg.custom_routes.len() >= 128 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "too many custom_routes (max 128)",
                        req_id,
                    );
                }
                cfg.custom_routes.push(route);
            }
            "自定义分流规则已保存"
        }
        "delete_custom_route" => {
            let id = extract_json_string(&body, "id").unwrap_or_default();
            if id.is_empty() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing id", req_id);
            }
            cfg.custom_routes.retain(|r| r.id != id);
            "自定义分流规则已删除"
        }
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be save, apply, save_custom_route, or delete_custom_route",
                req_id,
            );
        }
    };

    // Persist stable slot mapping for all discovered WANs so marks/tables never drift on metric edits.
    for slot in &slots {
        let idx = slot.table.saturating_sub(MWAN_TABLE_BASE) as u8;
        if (idx as usize) < MWAN_MAX_WANS {
            cfg.slot_map.insert(slot.iface.clone(), idx);
        }
    }

    let (nft_script, dnsmasq_conf) = build_mwan_artifacts(&cfg, &slots);
    let dns_path = resolve_in_sysroot(sysroot, MWAN_DNSMASQ_REL_PATH);
    let prev_dns_existed = dns_path.exists();
    let prev_dns = fs::read_to_string(&dns_path).unwrap_or_default();
    let dns_changed = prev_dns != dnsmasq_conf;

    // Atomically bundle `/etc/ferro/mwan-isp.json` + `/etc/config/network` (when weights updated)
    // + `/etc/dnsmasq.d/91-ferro-mwan.conf` so JSON, UCI weights, and dnsmasq nftset never split-brain.
    let mut bundle = TxBundle::new("multiwan_routing")
        .with_file(TxFileChange::file(
            MWAN_ISP_REL_PATH,
            serialize_config_json(&cfg).into_bytes(),
            0o644,
        ))
        .with_hook(ReloadHook::Mwan)
        .with_min_confirm_ms(if sysroot.is_none() {
            DEFAULT_MIN_CONFIRM_MS
        } else {
            0
        });

    let mut network_bundled = false;
    if weights_updated && resolve_in_sysroot(sysroot, "/etc/config/network").exists() {
        let root = sysroot.unwrap_or_else(|| Path::new("/"));
        let mut pkg = match ferro_common::uci::UciPackage::load(root, "network") {
            Ok(p) => p,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "UCI_READ_ERROR",
                    &format!("load network UCI: {e}"),
                    req_id,
                );
            }
        };
        for slot in &slots {
            if let Some(&w) = cfg.weights.get(&slot.iface) {
                if is_valid_iface_name(&slot.iface) {
                    pkg.set(&slot.iface, "weight", &w.clamp(1, 100).to_string());
                }
            }
        }
        bundle = bundle
            .with_file(TxFileChange::uci(
                "network",
                "/etc/config/network",
                pkg.render(),
                0,
            ))
            .with_hook(ReloadHook::Network);
        network_bundled = true;
    }

    if dns_changed {
        if dnsmasq_conf.is_empty() {
            if prev_dns_existed {
                bundle = bundle.with_file(TxFileChange::delete(MWAN_DNSMASQ_REL_PATH, None));
            }
        } else {
            bundle = bundle.with_file(TxFileChange::file(
                MWAN_DNSMASQ_REL_PATH,
                dnsmasq_conf.clone().into_bytes(),
                0o644,
            ));
        }
    }

    let validator = |files: &[TxFileChange]| -> Result<(), TxError> {
        validate_mwan_bundle(files)?;
        if files
            .iter()
            .any(|f| f.path.to_string_lossy().ends_with("/etc/config/network"))
        {
            validate_network_uci(files, sysroot)?;
        }
        Ok(())
    };

    // Lock order: `MWAN_LOCK -> TX_MUTEX -> FERRO_NET_TX_LOCK`; `infra::tx` drops `FERRO_NET_TX_LOCK`
    // BEFORE invoking `reload_fn`.
    let mut applied = false;
    let reload_fn = || -> Result<(), String> {
        if sysroot.is_none() {
            apply_mwan_runtime_live(
                &cfg,
                &slots,
                &nft_script,
                dns_changed,
                !dnsmasq_conf.is_empty(),
                network_bundled,
            )?;
            applied = true;
        }
        Ok(())
    };

    let tx_commit: Option<TxCommitResult> = if cfg.enabled {
        // Class A: enabling or mutating while active (`enabled == true`) uses 90s auto-rollback tx.
        match commit_timed_tx(sysroot, &bundle, validator, reload_fn) {
            Ok(res) => Some(res),
            Err(err) => return err.to_http_response(req_id),
        }
    } else {
        // Class B: disabling (`true -> false`) or editing while disabled commits synchronously (zero 90s banner).
        if let Err(err) = apply_sync_bundle(sysroot, &bundle, validator, reload_fn) {
            return err.to_http_response(req_id);
        }
        None
    };

    let (nft_active, isp_hits) = if sysroot.is_none() {
        probe_live_nft_status(sysroot)
    } else {
        (cfg.enabled, BTreeMap::new())
    };
    let json = render_response_json_with_tx(
        &cfg,
        &slots,
        nft_active,
        &isp_hits,
        Some(applied),
        Some(msg),
        tx_commit.as_ref(),
    );
    drop(g);

    if sysroot.is_none() {
        wake_mwan_watcher();
    }

    HttpResponse::json(200, json)
}

fn apply_mwan_runtime_live(
    cfg: &MwanPolicyConfig,
    slots: &[WanSlot],
    nft_script: &str,
    dns_changed: bool,
    has_dns_conf: bool,
    network_bundled: bool,
) -> Result<(), String> {
    let legacy_dns_path = resolve_in_sysroot(None, LEGACY_MWAN_DNSMASQ_REL_PATH);
    let legacy_removed = legacy_dns_path.exists() && fs::remove_file(&legacy_dns_path).is_ok();
    let confdir_added = if has_dns_conf {
        ensure_dnsmasq_conf_dir(None)?
    } else {
        false
    };

    // 1. Apply or remove nftables table `inet ferro_mwan`.
    run_nft_stdin(nft_script)?;

    // 2. Refresh policy routing rules (prio 10101..10108) and tables (201..=208).
    if cfg.enabled {
        install_wan_tables_live(slots)?;
    } else if !crate::ikuai_ctrl::has_active_route_wan(None) {
        for idx in 0..MWAN_MAX_WANS {
            let prio = (MWAN_RULE_PRIO_BASE + idx as u32).to_string();
            let tbl = (MWAN_TABLE_BASE + idx as u32).to_string();
            let _ = run_cmd_capture_timeout("ip", &["-4", "rule", "del", "prio", &prio], 2000);
            let _ = run_cmd_capture_timeout("ip", &["-4", "route", "flush", "table", &tbl], 2000);
        }
    }

    // 3. Restart dnsmasq ONLY when domain list or conf-dir actually changed.
    if dns_changed || confdir_added || legacy_removed {
        restart_dnsmasq_live();
    }
    if network_bundled {
        crate::live_hw::invalidate_live_caches_for_pkg("network");
    }

    LAST_WAN_STATE_FP.store(compute_wan_slots_fingerprint(slots), Ordering::Relaxed);
    let mut sguard = LAST_WAN_SNAPSHOT.lock().unwrap_or_else(|e| e.into_inner());
    *sguard = Some(snapshot_wan_state(slots));
    if !cfg.enabled {
        let mut tguard = WAN_PROBE_TRACKER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tracker) = tguard.as_mut() {
            tracker.clear();
        }
    }
    Ok(())
}

fn effective_slot_weight(cfg: &MwanPolicyConfig, slot: &WanSlot) -> u32 {
    cfg.weights
        .get(&slot.iface)
        .copied()
        .or(slot.uci_weight)
        .unwrap_or(1)
        .clamp(1, 100)
}

/// Persist Multi-WAN weights into `/etc/config/network` atomically using `ferro_common::uci::UciPackage`
/// while holding `FERRO_NET_TX_LOCK` (via `wan_mode::lock_network_write`) so weight edits NEVER race
/// `wan_mode`, `interfaces_set`, or `zte-pon-mgr`.
#[allow(dead_code)]
pub(crate) fn sync_weights_to_uci(
    sysroot: Option<&Path>,
    weights: &BTreeMap<String, u32>,
    slots: &[WanSlot],
) -> Result<bool, String> {
    let _net_guard = crate::wan_mode::lock_network_write(sysroot)?;
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let mut pkg = ferro_common::uci::UciPackage::load(root, "network")
        .map_err(|e| format!("load network UCI: {e}"))?;
    for slot in slots {
        if let Some(&w) = weights.get(&slot.iface) {
            if is_valid_iface_name(&slot.iface) {
                pkg.set(&slot.iface, "weight", &w.clamp(1, 100).to_string());
            }
        }
    }
    let saved = pkg
        .save_if_dirty()
        .map_err(|e| format!("save network UCI: {e}"))?;
    if saved && sysroot.is_none() {
        crate::live_hw::invalidate_live_caches_for_pkg("network");
    }
    Ok(saved)
}

fn compute_wan_slots_fingerprint(slots: &[WanSlot]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *h ^= 0xFF;
        *h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for s in slots {
        mix(&mut h, s.iface.as_bytes());
        mix(&mut h, s.device.as_bytes());
        mix(&mut h, &[if s.up { 1 } else { 0 }, if s.reachable { 1 } else { 0 }]);
        mix(&mut h, s.ip.as_bytes());
        mix(&mut h, s.gateway.as_bytes());
        mix(&mut h, &s.mark.to_le_bytes());
        mix(&mut h, &s.table.to_le_bytes());
        mix(&mut h, &s.metric.to_le_bytes());
        mix(&mut h, &s.uci_weight.unwrap_or(0).to_le_bytes());
    }
    h
}

fn canonical_wan_slot_idx(iface: &str) -> Option<u8> {
    if iface == "wan" {
        return Some(0);
    }
    if let Some(rest) = iface.strip_prefix("wan") {
        if let Ok(n) = rest.parse::<u8>() {
            if (2..=(MWAN_MAX_WANS as u8)).contains(&n) {
                return Some(n - 1);
            }
        }
    }
    None
}

/// Assign deterministic, persistent slot indices (`0..MWAN_MAX_WANS`) strictly independent of
/// UCI `metric` sorting so `ikuai_ctrl` `route_wan` marks (`0x11..0x18`) & tables (`201..208`)
/// NEVER drift when WAN metrics are edited.
fn assign_stable_slot_indices(
    iface_names: &[String],
    persisted: &BTreeMap<String, u8>,
) -> BTreeMap<String, u8> {
    let mut sorted_names: Vec<String> = iface_names.to_vec();
    sorted_names.sort();
    sorted_names.dedup();

    let mut used = [false; MWAN_MAX_WANS];
    let mut assigned = BTreeMap::new();

    // Pass 1: honor persisted slot assignments from `mwan-isp.json`
    for name in &sorted_names {
        if let Some(&idx) = persisted.get(name) {
            if (idx as usize) < MWAN_MAX_WANS && !used[idx as usize] {
                used[idx as usize] = true;
                assigned.insert(name.clone(), idx);
            }
        }
    }
    // Pass 2: assign canonical slots for `wan` -> 0, `wan2` -> 1, ..., `wan8` -> 7
    for name in &sorted_names {
        if assigned.contains_key(name) {
            continue;
        }
        if let Some(c) = canonical_wan_slot_idx(name) {
            if !used[c as usize] {
                used[c as usize] = true;
                assigned.insert(name.clone(), c);
            }
        }
    }
    // Pass 3: deterministically assign lowest free slot in alphabetical order for non-`wanN` WANs
    for name in &sorted_names {
        if assigned.contains_key(name) {
            continue;
        }
        if let Some(free_idx) = used.iter().position(|&u| !u) {
            used[free_idx] = true;
            assigned.insert(name.clone(), free_idx as u8);
        }
    }
    assigned
}

fn discover_wan_slots(sysroot: Option<&Path>) -> Vec<WanSlot> {
    let cfg = load_config(sysroot);
    let health = if sysroot.is_none() {
        current_probe_health()
    } else {
        BTreeMap::new()
    };
    discover_wan_slots_with_health(sysroot, &cfg.slot_map, &health)
}

type RawWanEntry = (String, String, String, String, String, u32, Option<u32>);

/// Parse configured IPv4 WAN entries from `/etc/config/network` + firewall zone `wan`
/// with ZERO subprocess / `ubus` forks.
fn collect_configured_wan_entries(sysroot: Option<&Path>) -> Vec<RawWanEntry> {
    let net_path = resolve_in_sysroot(sysroot, "/etc/config/network");
    let sections = parse_uci_file(&net_path);
    let (fw_zone_map, _) = parse_firewall_zone_map(sysroot);
    let wan_zone_ifaces: BTreeSet<&str> = fw_zone_map
        .iter()
        .filter_map(|(iface, zone)| (zone == "wan").then_some(iface.as_str()))
        .collect();

    let mut raw_wans: Vec<RawWanEntry> = Vec::new();
    for sec in &sections {
        if sec.stype != "interface" {
            continue;
        }
        let name = sec.name.as_str();
        // Discover ALL IPv4 interfaces in firewall zone `wan` (including `wwan*`, `usb*`, `modem*`),
        // plus standard `wan*` interfaces when firewall config is absent.
        if !name.starts_with("wan") && !wan_zone_ifaces.contains(name) {
            continue;
        }
        if name == "lan"
            || name == "loopback"
            || name.starts_with("zte_iptv")
            || name.starts_with("iptv")
            || name.starts_with("wg")
            || name.starts_with("xfrm")
        {
            continue;
        }
        // Strictly exclude IPv6 companion interfaces (`wan6`, `*_6`, `*_v6`, `dhcpv6`)
        // and bridge/virtual/non-IPv4 interfaces (`wan_bridge`, `proto=none`, alias `@wan`).
        let proto = sec.opt("proto").unwrap_or("dhcp");
        if name == "wan6"
            || name == "wan_bridge"
            || name.ends_with("_6")
            || name.ends_with("_v6")
            || name.ends_with("_bridge")
            || name.contains("bridge")
            || matches!(
                proto,
                "dhcpv6" | "none" | "6in4" | "6to4" | "6rd" | "dslite" | "map" | "wireguard" | "xfrm"
            )
        {
            continue;
        }
        if matches!(sec.opt("disabled"), Some("1" | "true" | "yes")) {
            continue;
        }
        if !is_valid_iface_name(name) {
            continue;
        }
        let cfg_dev = sec
            .opt("device")
            .or_else(|| sec.opt("ifname"))
            .unwrap_or("pon")
            .to_string();
        if cfg_dev.starts_with('@') {
            continue;
        }
        let cfg_ip = sec.opt("ipaddr").unwrap_or("").to_string();
        let cfg_gw = sec.opt("gateway").unwrap_or("").to_string();
        let metric = sec
            .opt("metric")
            .and_then(|m| m.trim().parse::<u32>().ok())
            .unwrap_or(10);
        let uci_weight = sec
            .opt("weight")
            .and_then(|w| w.trim().parse::<u32>().ok())
            .filter(|&w| w > 0)
            .map(|w| w.clamp(1, 100));
        raw_wans.push((
            name.to_string(),
            cfg_dev,
            proto.to_string(),
            cfg_ip,
            cfg_gw,
            metric,
            uci_weight,
        ));
    }
    raw_wans
}

fn discover_wan_slots_with_health(
    sysroot: Option<&Path>,
    persisted_slots: &BTreeMap<String, u8>,
    probe_health: &BTreeMap<String, bool>,
) -> Vec<WanSlot> {
    let mut raw_wans = collect_configured_wan_entries(sysroot);
    let ubus_map = crate::domains_net::fetch_live_ubus_interfaces(sysroot);
    let route_gws = read_default_routes_by_dev(sysroot);

    let names: Vec<String> = raw_wans.iter().map(|w| w.0.clone()).collect();
    let slot_indices = assign_stable_slot_indices(&names, persisted_slots);

    // Order returned slots by UCI `metric` ascending then interface name for failover priority,
    // while keeping each WAN's mark/table pinned strictly to its stable slot index!
    raw_wans.sort_by(|a, b| a.5.cmp(&b.5).then_with(|| a.0.cmp(&b.0)));

    let mut slots = Vec::with_capacity(raw_wans.len().min(MWAN_MAX_WANS));
    for (iface, cfg_dev, proto, cfg_ip, cfg_gw, metric, uci_weight) in raw_wans {
        let Some(&slot_idx) = slot_indices.get(&iface) else {
            continue;
        };
        let ubus_st = ubus_map.get(&iface);
        let l3_dev = if let Some(u) = ubus_st.filter(|u| !u.l3_device.is_empty()) {
            u.l3_device.clone()
        } else if proto == "pppoe" {
            format!("pppoe-{iface}")
        } else {
            cfg_dev.clone()
        };

        let l3_carrier: Option<bool> = fs::read_to_string(resolve_in_sysroot(
            sysroot,
            &format!("/sys/class/net/{l3_dev}/carrier"),
        ))
        .ok()
        .map(|s| s.trim() == "1");

        // NEVER fall back to physical `pon`/base carrier when `ubus` times out on PPPoE!
        let base_carrier: Option<bool> = if proto == "pppoe" {
            None
        } else {
            let base = cfg_dev.split('.').next().unwrap_or(&cfg_dev);
            fs::read_to_string(resolve_in_sysroot(
                sysroot,
                &format!("/sys/class/net/{base}/carrier"),
            ))
            .ok()
            .map(|s| s.trim() == "1")
        };

        let up = if let Some(u) = ubus_st {
            u.up
        } else if proto == "pppoe" {
            l3_carrier.unwrap_or(false)
        } else {
            l3_carrier.or(base_carrier).unwrap_or(false)
        };
        let reachable = if !up {
            false
        } else {
            probe_health.get(&iface).copied().unwrap_or(true)
        };

        let ip = ubus_st
            .and_then(|u| u.ipv4_addresses.first())
            .map(|a| a.split('/').next().unwrap_or(a).to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(cfg_ip);

        let gateway = ubus_st
            .filter(|u| !u.gateway.is_empty())
            .map(|u| u.gateway.clone())
            .or_else(|| route_gws.get(&l3_dev).cloned())
            .or_else(|| {
                if !cfg_gw.is_empty() {
                    Some(cfg_gw)
                } else {
                    None
                }
            })
            .unwrap_or_default();

        slots.push(WanSlot {
            iface,
            device: l3_dev,
            proto,
            up,
            reachable,
            ip,
            gateway,
            mark: MWAN_MARK_BASE + slot_idx as u32,
            table: MWAN_TABLE_BASE + slot_idx as u32,
            metric,
            uci_weight,
        });
    }
    slots
}

fn read_default_routes_by_dev(sysroot: Option<&Path>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    // Parse /proc/net/route first (works in both sysroot and live Linux!)
    let proc_rt = resolve_in_sysroot(sysroot, "/proc/net/route");
    if let Ok(raw) = fs::read_to_string(&proc_rt) {
        for line in raw.lines().skip(1) {
            let cols: Vec<&str> = line.split_ascii_whitespace().collect();
            if cols.len() < 3 {
                continue;
            }
            if cols[1] == "00000000" {
                if let Ok(gw_le) = u32::from_str_radix(cols[2], 16) {
                    if gw_le != 0 {
                        let ip = Ipv4Addr::from(gw_le.to_le_bytes());
                        map.entry(cols[0].to_string()).or_insert_with(|| ip.to_string());
                    }
                }
            }
        }
    }
    if sysroot.is_none() {
        if let Ok((0, out, _)) = run_cmd_capture_timeout("ip", &["-4", "route", "show"], 2000) {
            for line in out.lines() {
                if !line.starts_with("default ") {
                    continue;
                }
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                let mut dev = "";
                let mut via = "";
                let mut i = 0;
                while i + 1 < toks.len() {
                    if toks[i] == "dev" {
                        dev = toks[i + 1];
                    } else if toks[i] == "via" {
                        via = toks[i + 1];
                    }
                    i += 1;
                }
                if !dev.is_empty() && !via.is_empty() && via.parse::<Ipv4Addr>().is_ok() {
                    map.entry(dev.to_string()).or_insert_with(|| via.to_string());
                }
            }
        }
    }
    map
}

/// Pure deterministic command planner for per-WAN policy routing rules (`prio 10101..10108`)
/// and tables (`201..=208`):
/// - Deletes all stale `prio 10101..10108` rules first
/// - Flushes every inactive/down table `201..=208` (`ip -4 route flush table <T>`) and omits its `ip rule`
/// - Installs `ip rule` + `ip route replace default` strictly for `slot.effective_up()` WANs
pub(crate) fn plan_wan_table_ops(slots: &[WanSlot]) -> Vec<(bool, Vec<String>)> {
    let mut ops: Vec<(bool, Vec<String>)> = Vec::new();
    for idx in 0..MWAN_MAX_WANS {
        let prio = (MWAN_RULE_PRIO_BASE + idx as u32).to_string();
        ops.push((
            false,
            vec!["-4".into(), "rule".into(), "del".into(), "prio".into(), prio],
        ));
    }

    let active_tables: BTreeSet<u32> = slots
        .iter()
        .filter(|s| s.effective_up())
        .map(|s| s.table)
        .collect();
    for offset in 0..MWAN_MAX_WANS as u32 {
        let tbl = MWAN_TABLE_BASE + offset;
        if !active_tables.contains(&tbl) {
            ops.push((
                false,
                vec![
                    "-4".into(),
                    "route".into(),
                    "flush".into(),
                    "table".into(),
                    tbl.to_string(),
                ],
            ));
        }
    }

    for slot in slots {
        if !slot.effective_up() {
            continue;
        }
        let idx = slot.table.saturating_sub(MWAN_TABLE_BASE);
        let prio = (MWAN_RULE_PRIO_BASE + idx).to_string();
        let fwmark = format!("0x{:x}/0x{:x}", slot.mark & MWAN_MARK_MASK, MWAN_MARK_MASK);
        let tbl = slot.table.to_string();
        ops.push((
            true,
            vec![
                "-4".into(),
                "rule".into(),
                "add".into(),
                "prio".into(),
                prio,
                "fwmark".into(),
                fwmark,
                "lookup".into(),
                tbl.clone(),
            ],
        ));
        if !slot.gateway.is_empty() && slot.gateway.parse::<Ipv4Addr>().is_ok() {
            ops.push((
                false,
                vec![
                    "-4".into(),
                    "route".into(),
                    "replace".into(),
                    "default".into(),
                    "via".into(),
                    slot.gateway.clone(),
                    "dev".into(),
                    slot.device.clone(),
                    "table".into(),
                    tbl,
                ],
            ));
        } else if !slot.device.is_empty() && is_valid_iface_name(&slot.device) {
            ops.push((
                false,
                vec![
                    "-4".into(),
                    "route".into(),
                    "replace".into(),
                    "default".into(),
                    "dev".into(),
                    slot.device.clone(),
                    "table".into(),
                    tbl,
                ],
            ));
        }
    }
    ops
}

fn install_wan_tables_live(slots: &[WanSlot]) -> Result<(), String> {
    for (strict, argv) in plan_wan_table_ops(slots) {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        match run_cmd_capture_timeout("ip", &refs, 2000) {
            Ok((0, _, _)) => {}
            Ok((code, _, err)) if strict => {
                return Err(format!(
                    "ip {} failed (exit {code}): {}",
                    refs.join(" "),
                    err.trim()
                ));
            }
            Err(e) if strict => {
                return Err(format!("ip {} failed: {e}", refs.join(" ")));
            }
            _ => {}
        }
    }
    Ok(())
}

fn apply_mwan(
    sysroot: Option<&Path>,
    cfg: &MwanPolicyConfig,
    slots: &[WanSlot],
) -> Result<bool, String> {
    let (nft_script, dnsmasq_conf) = build_mwan_artifacts(cfg, slots);

    // Clean up legacy `/etc/ipsec-gw/dnsmasq.d/91-ferro-mwan.conf` if present to prevent duplicates.
    let legacy_dns_path = resolve_in_sysroot(sysroot, LEGACY_MWAN_DNSMASQ_REL_PATH);
    let legacy_removed = legacy_dns_path.exists() && fs::remove_file(&legacy_dns_path).is_ok();

    let confdir_added = if !dnsmasq_conf.is_empty() {
        ensure_dnsmasq_conf_dir(sysroot)?
    } else {
        false
    };

    // Update always-mounted `/etc/dnsmasq.d/91-ferro-mwan.conf` only when content changes.
    let dns_path = resolve_in_sysroot(sysroot, MWAN_DNSMASQ_REL_PATH);
    let prev_dns_existed = dns_path.exists();
    let prev_dns = fs::read_to_string(&dns_path).unwrap_or_default();
    let dns_changed = prev_dns != dnsmasq_conf;
    if dns_changed {
        if dnsmasq_conf.is_empty() {
            if prev_dns_existed {
                let _ = fs::remove_file(&dns_path);
            }
        } else {
            write_file_atomic(&dns_path, &dnsmasq_conf)?;
        }
    }

    if sysroot.is_some() {
        return Ok(false);
    }

    // 1. Apply or remove nftables table `inet ferro_mwan`; roll back dnsmasq file on failure.
    if let Err(e) = run_nft_stdin(&nft_script) {
        if dns_changed {
            if prev_dns_existed {
                let _ = write_file_atomic(&dns_path, &prev_dns);
            } else {
                let _ = fs::remove_file(&dns_path);
            }
        }
        return Err(e);
    }

    // 2. Refresh policy routing rules (prio 10101..10108) and tables (201..=208).
    if cfg.enabled {
        install_wan_tables_live(slots)?;
    } else if !crate::ikuai_ctrl::has_active_route_wan(None) {
        for idx in 0..MWAN_MAX_WANS {
            let prio = (MWAN_RULE_PRIO_BASE + idx as u32).to_string();
            let tbl = (MWAN_TABLE_BASE + idx as u32).to_string();
            let _ = run_cmd_capture_timeout("ip", &["-4", "rule", "del", "prio", &prio], 2000);
            let _ = run_cmd_capture_timeout("ip", &["-4", "route", "flush", "table", &tbl], 2000);
        }
    }

    // 3. Restart dnsmasq ONLY when domain list or conf-dir actually changed.
    if dns_changed || confdir_added || legacy_removed {
        restart_dnsmasq_live();
    }
    Ok(true)
}

/// Pure deterministic builder for `inet ferro_mwan` nftables ruleset and dnsmasq nftset config.
/// Strictly obeys FerroOS P0-04 PolicyMetadataContract:
/// - Writes ONLY masked `meta mark` bits `[7:0]` (`0x11..=0x18`, preserving `[31:8]`).
/// - NEVER writes or reads `ct mark` (100% exclusive to Patch 317 SQM `0x5300_xxxx`).
/// - Places `comment "mwan:..."` strictly AFTER `accept`.
pub fn build_mwan_artifacts(cfg: &MwanPolicyConfig, slots: &[WanSlot]) -> (String, String) {
    if !cfg.enabled {
        return (
            "table inet ferro_mwan\ndelete table inet ferro_mwan\n".to_string(),
            String::new(),
        );
    }

    // All configured WANs (keeps custom domain sets/dnsmasq config stable across brief flaps)
    let known_ifaces: BTreeSet<&str> = slots.iter().map(|s| s.iface.as_str()).collect();
    // Strictly ONLINE & L3-REACHABLE WANs for active prerouting mark rules (zero blackhole on down WAN!)
    let active_mark_by_iface: BTreeMap<&str, u32> = slots
        .iter()
        .filter(|s| s.effective_up())
        .map(|s| (s.iface.as_str(), s.mark))
        .collect();

    let mut nft = String::with_capacity(16 * 1024);
    nft.push_str("table inet ferro_mwan\ndelete table inet ferro_mwan\n");
    nft.push_str("table inet ferro_mwan {\n");

    // Emit 4 ISP IPv4 interval sets only in `isp_routing` mode.
    if cfg.mode == "isp_routing" {
        for (set_name, cidrs) in [
            ("isp_ct", ISP_CT_CIDRS),
            ("isp_cu", ISP_CU_CIDRS),
            ("isp_cm", ISP_CM_CIDRS),
            ("isp_cernet", ISP_CERNET_CIDRS),
        ] {
            nft.push_str(&format!(
                "    set {set_name} {{\n        type ipv4_addr\n        flags interval\n        elements = {{ {} }}\n    }}\n",
                cidrs.join(", ")
            ));
        }
    }

    // Emit custom domain sets + dnsmasq nftset entries
    let mut dns_lines: Vec<String> = Vec::new();
    let mut emitted_sets: BTreeSet<String> = BTreeSet::new();
    for route in &cfg.custom_routes {
        if !route.enabled || route.match_type != "domain" {
            continue;
        }
        if !known_ifaces.contains(route.wan_iface.as_str()) {
            continue;
        }
        let set_name = format!("custom_dom_{}", sanitize_nft_ident(&route.id));
        if emitted_sets.insert(set_name.clone()) {
            nft.push_str(&format!(
                "    set {set_name} {{\n        type ipv4_addr\n        flags interval\n    }}\n"
            ));
        }
        for dom in route.value.split(',') {
            let clean = dom.trim().trim_start_matches("*.").trim_start_matches('.');
            if is_valid_domain(clean) {
                dns_lines.push(format!("nftset=/{clean}/4#inet#ferro_mwan#{set_name}"));
            }
        }
    }

    // Pre-compute weighted balance active slots and emit helper verdict chains BEFORE prerouting
    // so `vmap` can `goto` each slot chain and perform masked RMW without clobbering `meta mark [31:8]`.
    let use_weighted_fallback = matches!(cfg.mode.as_str(), "weighted_balance" | "isp_routing");
    let mut wb_active: Vec<(u32, u32)> = Vec::new();
    if use_weighted_fallback {
        for s in slots {
            if !s.effective_up() {
                continue;
            }
            wb_active.push((s.mark, effective_slot_weight(cfg, s)));
        }
        if wb_active.len() >= 2 {
            for (slot_idx, &(mark, _)) in wb_active.iter().enumerate() {
                let mark_expr = format_mwan_mark_set_expr(mark);
                nft.push_str(&format!(
                    "    chain wb_slot_{slot_idx} {{\n        {mark_expr} counter accept comment \"mwan:wb\"\n    }}\n"
                ));
            }
        }
    }

    nft.push_str("    chain prerouting {\n");
    // Deterministic priority: ferro_ikuai (mangle - 5) < ferro_tproxy / ipsec_gw (mangle) < ferro_mwan (mangle + 5)
    nft.push_str("        type filter hook prerouting priority mangle + 5; policy accept;\n");
    // Limit to outbound/originating IPv4 packets from LAN (never re-mark WAN ingress/reply traffic)
    nft.push_str("        meta nfproto != ipv4 return\n");
    nft.push_str("        ct direction reply return\n");
    nft.push_str("        iifname \"lo\" return\n");
    let wan_devs: BTreeSet<&str> = slots
        .iter()
        .map(|s| s.device.as_str())
        .filter(|d| !d.is_empty() && is_valid_iface_name(d))
        .collect();
    if !wan_devs.is_empty() {
        let dev_list: Vec<String> = wan_devs.iter().map(|d| format!("\"{d}\"")).collect();
        nft.push_str(&format!(
            "        iifname {{ {} }} return\n",
            dev_list.join(", ")
        ));
    }
    // Skip RFC1918 / CGNAT / loopback / multicast destinations
    nft.push_str("        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 224.0.0.0/4 } return\n");
    // Preserve reserved TPROXY (0x01 / 0xff) and IPsec-GW (0x42) marks
    nft.push_str("        meta mark & 0x000000ff == 0x00000001 return\n");
    nft.push_str("        meta mark & 0x000000ff == 0x00000042 return\n");
    nft.push_str("        meta mark & 0x000000ff == 0x000000ff return\n");
    // Preserve Multi-WAN marks already assigned by `ferro_ikuai` (`0x11..=0x18`, nibble 0x10)
    nft.push_str("        meta mark & 0x000000f0 == 0x00000010 accept\n");

    // 1. Custom Source-CIDR / Destination-CIDR / Domain pinning routes (skip DOWN WANs so traffic falls back cleanly!)
    for route in &cfg.custom_routes {
        if !route.enabled {
            continue;
        }
        let Some(&mark) = active_mark_by_iface.get(route.wan_iface.as_str()) else {
            continue;
        };
        let safe_id = sanitize_nft_ident(&route.id);
        let mark_expr = format_mwan_mark_set_expr(mark);
        let src_cidrs: Vec<&str> = route
            .src_cidr
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && is_valid_ipv4_or_cidr(s))
            .collect();

        if route.match_type == "src_cidr" {
            let srcs: Vec<&str> = if !src_cidrs.is_empty() {
                src_cidrs
            } else {
                route
                    .value
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty() && is_valid_ipv4_or_cidr(s))
                    .collect()
            };
            for sc in srcs {
                nft.push_str(&format!(
                    "        ip saddr {sc} {mark_expr} counter accept comment \"mwan:custom:{safe_id}\"\n"
                ));
            }
        } else if route.match_type == "cidr" {
            let dst_cidrs: Vec<&str> = route
                .value
                .split(',')
                .map(|c| c.trim())
                .filter(|c| !c.is_empty() && *c != "0.0.0.0/0" && is_valid_ipv4_or_cidr(c))
                .collect();
            if dst_cidrs.is_empty() {
                for sc in &src_cidrs {
                    nft.push_str(&format!(
                        "        ip saddr {sc} {mark_expr} counter accept comment \"mwan:custom:{safe_id}\"\n"
                    ));
                }
            } else if src_cidrs.is_empty() {
                for c in &dst_cidrs {
                    nft.push_str(&format!(
                        "        ip daddr {c} {mark_expr} counter accept comment \"mwan:custom:{safe_id}\"\n"
                    ));
                }
            } else {
                for sc in &src_cidrs {
                    for c in &dst_cidrs {
                        nft.push_str(&format!(
                            "        ip saddr {sc} ip daddr {c} {mark_expr} counter accept comment \"mwan:custom:{safe_id}\"\n"
                        ));
                    }
                }
            }
        } else if route.match_type == "domain" {
            let set_name = format!("custom_dom_{safe_id}");
            if emitted_sets.contains(&set_name) {
                if src_cidrs.is_empty() {
                    nft.push_str(&format!(
                        "        ip daddr @{set_name} {mark_expr} counter accept comment \"mwan:custom:{safe_id}\"\n"
                    ));
                } else {
                    for sc in &src_cidrs {
                        nft.push_str(&format!(
                            "        ip saddr {sc} ip daddr @{set_name} {mark_expr} counter accept comment \"mwan:custom:{safe_id}\"\n"
                        ));
                    }
                }
            }
        }
    }

    // 2. ISP routing rules (active only when `cfg.mode == "isp_routing"`; skip DOWN WANs so traffic falls back cleanly!).
    if cfg.mode == "isp_routing" {
        for (isp_key, set_name) in [
            ("ct", "isp_ct"),
            ("cu", "isp_cu"),
            ("cm", "isp_cm"),
            ("cernet", "isp_cernet"),
        ] {
            if let Some(wan_iface) = cfg.isp_routes.get(isp_key) {
                if !wan_iface.is_empty() {
                    if let Some(&mark) = active_mark_by_iface.get(wan_iface.as_str()) {
                        let mark_expr = format_mwan_mark_set_expr(mark);
                        nft.push_str(&format!(
                            "        ip daddr @{set_name} {mark_expr} counter accept comment \"mwan:isp:{isp_key}\"\n"
                        ));
                    }
                }
            }
        }
    }

    // 3. Weighted load balancing / ISP fallback (stateless sticky `jhash` -> `vmap`, ZERO `ct mark` writes!)
    if use_weighted_fallback {
        if wb_active.len() == 1 {
            let mark_expr = format_mwan_mark_set_expr(wb_active[0].0);
            nft.push_str(&format!(
                "        {mark_expr} counter accept comment \"mwan:wb\"\n"
            ));
        } else if wb_active.len() >= 2 {
            let indexed: Vec<(u32, u32)> = wb_active
                .iter()
                .enumerate()
                .map(|(i, &(_, w))| (i as u32, w))
                .collect();
            let scaled = normalize_weights(&indexed, 100);
            let sum: u32 = scaled.iter().map(|(_, w)| *w).sum();
            let mut entries = Vec::with_capacity(sum as usize);
            let mut bucket = 0u32;
            for (slot_idx, w) in scaled {
                for _ in 0..w {
                    entries.push(format!("{bucket} : goto wb_slot_{slot_idx}"));
                    bucket += 1;
                }
            }
            let selector = if cfg.sticky_hash {
                format!("jhash ip saddr mod {sum}")
            } else {
                // Per src+dst flow pair: balances connections across WANs while keeping
                // every packet of an established TCP/UDP flow on the same WAN without `ct mark`.
                format!("jhash ip saddr . ip daddr mod {sum}")
            };
            nft.push_str(&format!(
                "        {selector} vmap {{ {} }}\n",
                entries.join(", ")
            ));
        }
    } else if cfg.mode == "failover" {
        // Primary/backup failover: steer unmatched traffic to highest-priority online & L3-reachable WAN.
        if let Some(slot) = slots.iter().find(|s| s.effective_up()) {
            let mark_expr = format_mwan_mark_set_expr(slot.mark);
            nft.push_str(&format!(
                "        {mark_expr} counter accept comment \"mwan:failover\"\n"
            ));
        }
    }

    nft.push_str("    }\n}\n");

    let dns_conf = if dns_lines.is_empty() {
        String::new()
    } else {
        dns_lines.sort();
        dns_lines.dedup();
        format!(
            "# Managed by FerroOS mwan_isp (do not edit manually)\n{}\n",
            dns_lines.join("\n")
        )
    };
    (nft, dns_conf)
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

fn normalize_weights(items: &[(u32, u32)], max_sum: u32) -> Vec<(u32, u32)> {
    let mut g = 0u32;
    for &(_, w) in items {
        g = if g == 0 { w } else { gcd_u32(g, w) };
    }
    let g = g.max(1);
    let mut reduced: Vec<(u32, u32)> = items.iter().map(|&(m, w)| (m, (w / g).max(1))).collect();
    let total: u32 = reduced.iter().map(|(_, w)| *w).sum();
    if total <= max_sum {
        return reduced;
    }
    for (_, w) in &mut reduced {
        let scaled = ((*w as u64) * (max_sum as u64) / (total as u64)).max(1) as u32;
        *w = scaled;
    }
    reduced
}

fn run_nft_stdin(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("write nft script: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait nft: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("nft apply failed: {err}"))
    }
}

fn probe_live_nft_status(sysroot: Option<&Path>) -> (bool, BTreeMap<String, (u64, u64)>) {
    let mut hits = BTreeMap::new();
    if sysroot.is_some() {
        return (false, hits);
    }
    let Ok((0, out, _)) =
        run_cmd_capture_timeout("nft", &["list", "table", "inet", "ferro_mwan"], 2000)
    else {
        return (false, hits);
    };
    if !out.contains("chain prerouting") {
        return (false, hits);
    }
    for line in out.lines() {
        for isp in ["ct", "cu", "cm", "cernet"] {
            let needle = format!("\"mwan:isp:{isp}\"");
            if line.contains(&needle) {
                let (pkts, bytes) = parse_nft_counter_line(line);
                hits.insert(isp.to_string(), (pkts, bytes));
            }
        }
    }
    (true, hits)
}

fn parse_nft_counter_line(line: &str) -> (u64, u64) {
    let toks: Vec<&str> = line.split_ascii_whitespace().collect();
    let mut pkts = 0u64;
    let mut bytes = 0u64;
    let mut i = 0;
    while i + 1 < toks.len() {
        if toks[i] == "packets" {
            pkts = toks[i + 1].parse().unwrap_or(0);
        } else if toks[i] == "bytes" {
            bytes = toks[i + 1].parse().unwrap_or(0);
        }
        i += 1;
    }
    (pkts, bytes)
}

fn load_config(sysroot: Option<&Path>) -> MwanPolicyConfig {
    let path = resolve_in_sysroot(sysroot, MWAN_ISP_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return MwanPolicyConfig::default();
    };
    parse_config_json(&raw)
}

fn serialize_config_json(cfg: &MwanPolicyConfig) -> String {
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("enabled", cfg.enabled);
    w.kv_str("mode", &cfg.mode);
    w.kv_bool("sticky_hash", cfg.sticky_hash);
    w.kv_u64(
        "probe_interval_ms",
        cfg.probe_interval_ms
            .clamp(MWAN_PROBE_INTERVAL_MIN_MS, MWAN_PROBE_INTERVAL_MAX_MS),
    );
    w.key_obj("slot_map");
    for (k, v) in &cfg.slot_map {
        w.kv_u64(k, *v as u64);
    }
    w.end_obj();
    w.key_obj("weights");
    for (k, v) in &cfg.weights {
        w.kv_u64(k, *v as u64);
    }
    w.end_obj();
    w.key_obj("isp_routes");
    for key in ["ct", "cu", "cm", "cernet"] {
        w.kv_str(key, cfg.isp_routes.get(key).map(|s| s.as_str()).unwrap_or(""));
    }
    w.end_obj();
    w.key_arr("custom_routes");
    for r in &cfg.custom_routes {
        w.begin_obj();
        w.kv_str("id", &r.id);
        w.kv_str("name", &r.name);
        w.kv_str("match_type", &r.match_type);
        w.kv_str("src_cidr", &r.src_cidr);
        w.kv_str("value", &r.value);
        w.kv_str("wan_iface", &r.wan_iface);
        w.kv_bool("enabled", r.enabled);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

fn parse_config_json(raw: &str) -> MwanPolicyConfig {
    let mut cfg = MwanPolicyConfig::default();
    if let Some(en) = extract_json_bool(raw, "enabled") {
        cfg.enabled = en;
    }
    if let Some(m) = extract_json_string(raw, "mode") {
        if matches!(m.as_str(), "failover" | "weighted_balance" | "isp_routing") {
            cfg.mode = m;
        }
    }
    if let Some(sh) = extract_json_bool(raw, "sticky_hash") {
        cfg.sticky_hash = sh;
    }
    if let Some(ms) = extract_json_u64(raw, "probe_interval_ms") {
        cfg.probe_interval_ms = ms.clamp(MWAN_PROBE_INTERVAL_MIN_MS, MWAN_PROBE_INTERVAL_MAX_MS);
    }
    if let Some(sm_obj) = find_json_object_raw(raw, "slot_map") {
        for (k, v) in parse_flat_u32_map(sm_obj) {
            if is_valid_iface_name(&k) && (v as usize) < MWAN_MAX_WANS {
                cfg.slot_map.insert(k, v as u8);
            }
        }
    }
    if let Some(w_obj) = find_json_object_raw(raw, "weights") {
        for (k, v) in parse_flat_u32_map(w_obj) {
            if is_valid_iface_name(&k) {
                cfg.weights.insert(k, v.clamp(1, 100));
            }
        }
    }
    if let Some(isp_obj) = find_json_object_raw(raw, "isp_routes") {
        for key in ["ct", "cu", "cm", "cernet"] {
            if let Some(val) = extract_json_string(isp_obj, key) {
                if val.is_empty() || is_valid_iface_name(&val) {
                    cfg.isp_routes.insert(key.to_string(), val);
                }
            }
        }
    }
    if let Some(arr) = find_json_array_body(raw, "custom_routes") {
        for obj in split_json_array_objects(arr) {
            if let Ok(r) = parse_and_validate_custom_route(obj) {
                cfg.custom_routes.push(r);
            }
        }
    }
    cfg
}

fn render_response_json(
    cfg: &MwanPolicyConfig,
    slots: &[WanSlot],
    nft_active: bool,
    isp_hits: &BTreeMap<String, (u64, u64)>,
    applied: Option<bool>,
    message: Option<&str>,
) -> String {
    render_response_json_with_tx(cfg, slots, nft_active, isp_hits, applied, message, None)
}

fn render_response_json_with_tx(
    cfg: &MwanPolicyConfig,
    slots: &[WanSlot],
    nft_active: bool,
    isp_hits: &BTreeMap<String, (u64, u64)>,
    applied: Option<bool>,
    message: Option<&str>,
    tx_commit: Option<&TxCommitResult>,
) -> String {
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("enabled", cfg.enabled);
    w.kv_str("mode", &cfg.mode);
    w.kv_bool("sticky_hash", cfg.sticky_hash);
    w.kv_u64("probe_interval_ms", cfg.probe_interval_ms);
    w.kv_bool("nft_active", nft_active);
    if let Some(a) = applied {
        w.kv_bool("applied", a);
    }
    if let Some(m) = message {
        w.kv_str("message", m);
    }
    if let Some(tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }

    w.key_arr("available_wans");
    for s in slots {
        let weight = effective_slot_weight(cfg, s);
        w.begin_obj();
        w.kv_str("iface", &s.iface);
        w.kv_str("device", &s.device);
        w.kv_str("proto", &s.proto);
        w.kv_bool("up", s.up);
        w.kv_bool("reachable", s.reachable);
        w.kv_bool("effective_up", s.effective_up());
        w.kv_str("ip", &s.ip);
        w.kv_str("gateway", &s.gateway);
        w.kv_str("mark", &format!("0x{:x}", s.mark));
        w.kv_u64("table", s.table as u64);
        w.kv_u64("metric", s.metric as u64);
        w.kv_u64("weight", weight as u64);
        w.end_obj();
    }
    w.end_arr();

    w.key_obj("weights");
    for s in slots {
        let weight = effective_slot_weight(cfg, s);
        w.kv_u64(&s.iface, weight as u64);
    }
    for (k, v) in &cfg.weights {
        if !slots.iter().any(|s| &s.iface == k) {
            w.kv_u64(k, *v as u64);
        }
    }
    w.end_obj();

    w.key_obj("isp_routes");
    for key in ["ct", "cu", "cm", "cernet"] {
        w.kv_str(key, cfg.isp_routes.get(key).map(|s| s.as_str()).unwrap_or(""));
    }
    w.end_obj();

    w.key_arr("isps");
    for (id, name, list) in [
        ("ct", "中国电信", ISP_CT_CIDRS),
        ("cu", "中国联通", ISP_CU_CIDRS),
        ("cm", "中国移动", ISP_CM_CIDRS),
        ("cernet", "中国教育网", ISP_CERNET_CIDRS),
    ] {
        let wan_iface = cfg.isp_routes.get(id).map(|s| s.as_str()).unwrap_or("");
        let (packets, bytes) = isp_hits.get(id).copied().unwrap_or((0, 0));
        w.begin_obj();
        w.kv_str("id", id);
        w.kv_str("name", name);
        w.kv_u64("cidr_count", list.len() as u64);
        w.kv_str("wan_iface", wan_iface);
        w.kv_u64("packets", packets);
        w.kv_u64("bytes", bytes);
        w.end_obj();
    }
    w.end_arr();

    w.key_arr("custom_routes");
    for r in &cfg.custom_routes {
        w.begin_obj();
        w.kv_str("id", &r.id);
        w.kv_str("name", &r.name);
        w.kv_str("match_type", &r.match_type);
        w.kv_str("src_cidr", &r.src_cidr);
        w.kv_str("value", &r.value);
        w.kv_str("wan_iface", &r.wan_iface);
        w.kv_bool("enabled", r.enabled);
        w.end_obj();
    }
    w.end_arr();

    w.end_obj();
    w.into_string()
}

fn parse_and_validate_custom_route(obj: &str) -> Result<CustomMwanRoute, String> {
    let raw_id = extract_json_string(obj, "id").unwrap_or_default();
    let id = if raw_id.trim().is_empty() {
        format!("r_{}", &random_hex_token()[..8])
    } else {
        let t = raw_id.trim();
        if !is_valid_id(t) {
            return Err("invalid custom route id".to_string());
        }
        t.to_string()
    };
    let name = sanitize_label(&extract_json_string(obj, "name").unwrap_or_default(), 64);
    let mut src_cidr = extract_json_string(obj, "src_cidr")
        .or_else(|| extract_json_string(obj, "src"))
        .unwrap_or_default()
        .trim()
        .to_string();
    if src_cidr.len() > 256 {
        return Err("src_cidr too long".to_string());
    }
    if !src_cidr.is_empty() {
        for tok in src_cidr.split(',') {
            let t = tok.trim();
            if !is_valid_ipv4_or_cidr(t) {
                return Err(format!("invalid source IPv4/CIDR '{t}'"));
            }
        }
    }

    let mut value = extract_json_string(obj, "value")
        .or_else(|| extract_json_string(obj, "dst"))
        .unwrap_or_default()
        .trim()
        .to_string();
    if value.len() > 512 {
        return Err("custom route value too long".to_string());
    }

    let match_type = extract_json_string(obj, "match_type")
        .unwrap_or_else(|| {
            if value.is_empty() && !src_cidr.is_empty() {
                "src_cidr".to_string()
            } else {
                "cidr".to_string()
            }
        })
        .trim()
        .to_ascii_lowercase();
    if !matches!(match_type.as_str(), "cidr" | "domain" | "src_cidr") {
        return Err("match_type must be cidr, domain, or src_cidr".to_string());
    }

    match match_type.as_str() {
        "src_cidr" => {
            if src_cidr.is_empty() {
                if value.is_empty() {
                    return Err("src_cidr or value must be non-empty".to_string());
                }
                for tok in value.split(',') {
                    let t = tok.trim();
                    if !is_valid_ipv4_or_cidr(t) {
                        return Err(format!("invalid source IPv4/CIDR '{t}'"));
                    }
                }
                src_cidr = value.clone();
            } else if value.is_empty() {
                value = src_cidr.clone();
            } else {
                for tok in value.split(',') {
                    let t = tok.trim();
                    if !is_valid_ipv4_or_cidr(t) {
                        return Err(format!("invalid source IPv4/CIDR '{t}'"));
                    }
                }
            }
        }
        "cidr" => {
            if value.is_empty() && src_cidr.is_empty() {
                return Err("custom route value or src_cidr must be non-empty".to_string());
            }
            if !value.is_empty() {
                for tok in value.split(',') {
                    let t = tok.trim();
                    if !is_valid_ipv4_or_cidr(t) {
                        return Err(format!("invalid IPv4/CIDR '{t}'"));
                    }
                }
            }
        }
        "domain" => {
            if value.is_empty() {
                return Err("custom route domain value must be non-empty".to_string());
            }
            for tok in value.split(',') {
                let t = tok.trim().trim_start_matches("*.").trim_start_matches('.');
                if !is_valid_domain(t) {
                    return Err(format!("invalid domain '{t}'"));
                }
            }
        }
        _ => unreachable!(),
    }

    let wan_iface = extract_json_string(obj, "wan_iface")
        .or_else(|| extract_json_string(obj, "wan_line"))
        .unwrap_or_default()
        .trim()
        .to_string();
    if !is_valid_iface_name(&wan_iface) {
        return Err("invalid wan_iface for custom route".to_string());
    }
    let enabled = extract_json_bool(obj, "enabled").unwrap_or(true);
    let fallback_name = if !value.is_empty() {
        value.clone()
    } else {
        src_cidr.clone()
    };
    Ok(CustomMwanRoute {
        id,
        name: if name.is_empty() { fallback_name } else { name },
        match_type,
        src_cidr,
        value,
        wan_iface,
        enabled,
    })
}

fn parse_flat_u32_map(obj: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let trimmed = obj.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            break;
        }
        i += 1;
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'"' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = &inner[k_start..i];
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let quoted = i < bytes.len() && bytes[i] == b'"';
        if quoted {
            i += 1;
        }
        let v_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i > v_start {
            if let Ok(v) = inner[v_start..i].parse::<u32>() {
                out.push((key.to_string(), v));
            }
        }
        if quoted && i < bytes.len() && bytes[i] == b'"' {
            i += 1;
        }
        while i < bytes.len() && bytes[i] != b',' {
            i += 1;
        }
    }
    out
}

pub(crate) fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(crate) fn sanitize_nft_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(24));
    for b in s.bytes() {
        if out.len() >= 24 {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            out.push((b as char).to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "x".to_string()
    } else {
        out
    }
}

pub(crate) fn is_valid_iface_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn is_valid_ipv4_or_cidr(s: &str) -> bool {
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        let Ok(_) = ip_s.parse::<Ipv4Addr>() else {
            return false;
        };
        matches!(pfx_s.parse::<u8>(), Ok(p) if p <= 32)
    } else {
        s.parse::<Ipv4Addr>().is_ok()
    }
}

pub(crate) fn is_valid_domain(s: &str) -> bool {
    if s.len() < 3 || s.len() > 128 || !s.contains('.') || s.contains("..") {
        return false;
    }
    for label in s.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

fn sanitize_label(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    out
}

/// Parse canonical IPv4 CIDR into inclusive `(start, end)` u32 range.
#[cfg(test)]
fn parse_canonical_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let pfx: u32 = pfx_s.parse().ok()?;
    if !(8..=32).contains(&pfx) {
        return None;
    }
    let ip_u = u32::from(ip);
    let mask = if pfx == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - pfx)
    };
    if (ip_u & mask) != ip_u {
        return None;
    }
    let end = ip_u | !mask;
    Some((ip_u, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mk_sysroot(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/ferro_mwan_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("etc/config")).unwrap();
        fs::create_dir_all(p.join("etc/ferro")).unwrap();
        fs::create_dir_all(p.join("etc/dnsmasq.d")).unwrap();
        fs::create_dir_all(p.join("sys/class/net/lan1")).unwrap();
        fs::create_dir_all(p.join("sys/class/net/pppoe-wan")).unwrap();
        fs::create_dir_all(p.join("sys/class/net/pppoe-wan2")).unwrap();
        fs::create_dir_all(p.join("proc/net")).unwrap();
        fs::write(p.join("sys/class/net/pppoe-wan/carrier"), "1\n").unwrap();
        fs::write(p.join("sys/class/net/pppoe-wan2/carrier"), "1\n").unwrap();
        fs::write(
            p.join("etc/config/network"),
            "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\n\
             config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n\n\
             config interface 'wan'\n\toption device 'pon'\n\toption proto 'pppoe'\n\toption weight '3'\n\n\
             config interface 'wan6'\n\toption device 'pon'\n\toption proto 'dhcpv6'\n\n\
             config interface 'wan_bridge'\n\toption device 'br-wan-bridge'\n\toption proto 'none'\n\n\
             config interface 'wan2'\n\toption device 'lan5'\n\toption proto 'pppoe'\n",
        )
        .unwrap();
        p
    }

    fn mk_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/wan/mwan-policy".to_string(),
            path: "/api/wan/mwan-policy".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn isp_cidr_tables_are_canonical_non_overlapping_and_sized() {
        let mut all_ranges: Vec<(u32, u32, &str, &str)> = Vec::new();
        for (isp_name, list) in [
            ("ct", ISP_CT_CIDRS),
            ("cu", ISP_CU_CIDRS),
            ("cm", ISP_CM_CIDRS),
            ("cernet", ISP_CERNET_CIDRS),
        ] {
            assert!(
                (35..=65).contains(&list.len()),
                "ISP {isp_name} CIDR count {} out of target 35..=65",
                list.len()
            );
            for &cidr in list {
                let (s, e) = parse_canonical_cidr(cidr)
                    .unwrap_or_else(|| panic!("invalid/non-canonical CIDR {cidr} in {isp_name}"));
                // Must never include RFC1918 or loopback
                let first_octet = (s >> 24) as u8;
                assert_ne!(first_octet, 10, "RFC1918 10/8 in {isp_name}: {cidr}");
                assert_ne!(first_octet, 127, "loopback in {isp_name}: {cidr}");
                all_ranges.push((s, e, isp_name, cidr));
            }
        }
        all_ranges.sort_by_key(|r| (r.0, r.1));
        for win in all_ranges.windows(2) {
            let (a, b) = (win[0], win[1]);
            assert!(
                a.1 < b.0,
                "overlapping ISP CIDRs: {} ({}) overlaps {} ({})",
                a.3,
                a.2,
                b.3,
                b.2
            );
        }
    }

    #[test]
    fn wan_discovery_and_mark_allocation_are_deterministic() {
        let dir = mk_sysroot("disc");
        let slots = discover_wan_slots(Some(&dir));
        // wan6 and wan_bridge MUST be filtered out!
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].iface, "wan");
        assert_eq!(slots[0].mark, 0x11);
        assert_eq!(slots[0].table, 201);
        assert_eq!(slots[0].uci_weight, Some(3));
        assert_eq!(slots[1].iface, "wan2");
        assert_eq!(slots[1].mark, 0x12);
        assert_eq!(slots[1].table, 202);
        assert_eq!(slots[1].uci_weight, None);

        // Verify strict compliance with zwrt-fw PolicyMetadataContract
        let contract = zwrt_fw::PolicyMetadataContract::ferro_v4(1);
        for slot in &slots {
            assert!(
                contract
                    .validate_meta_value(&zwrt_fw::MetadataOwner::MultiWanRouting, slot.mark)
                    .is_ok(),
                "slot mark 0x{:08x} escapes META_MASK_MULTIWAN",
                slot.mark
            );
            // Zero overlap with TPROXY (0x01 / 0xff), IPsec-GW (0x42), ProxyBypass [15:8], IPTV table 108
            assert_ne!(slot.mark, 0x01);
            assert_ne!(slot.mark, 0x42);
            assert_ne!(slot.mark, 0xff);
            assert_eq!(slot.mark & zwrt_fw::META_MASK_PROXY_BYPASS, 0);
            assert_ne!(slot.table, 108);
        }

        assert_eq!(wan_mark_for_iface(Some(&dir), "wan"), Some(0x11));
        assert_eq!(wan_mark_for_iface(Some(&dir), "pppoe-wan2"), Some(0x12));
        assert_eq!(wan_mark_for_iface(Some(&dir), "wan6"), None);
        assert_eq!(wan_mark_for_iface(Some(&dir), "wan_bridge"), None);
        assert_eq!(wan_mark_for_iface(Some(&dir), "wan9"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nft_builder_emits_isp_sticky_weighted_src_cidr_and_zero_ct_mark() {
        let dir = mk_sysroot("nft");
        let slots = discover_wan_slots(Some(&dir));

        let mut cfg = MwanPolicyConfig::default();
        cfg.enabled = true;
        cfg.mode = "isp_routing".to_string();
        cfg.sticky_hash = true;
        cfg.weights.insert("wan".to_string(), 2);
        cfg.weights.insert("wan2".to_string(), 1);
        cfg.isp_routes.insert("ct".to_string(), "wan".to_string());
        cfg.isp_routes.insert("cu".to_string(), "wan2".to_string());
        cfg.custom_routes.push(CustomMwanRoute {
            id: "corp1".to_string(),
            name: "Corp".to_string(),
            match_type: "domain".to_string(),
            src_cidr: "192.168.10.50".to_string(),
            value: "corp.example.com".to_string(),
            wan_iface: "wan2".to_string(),
            enabled: true,
        });
        cfg.custom_routes.push(CustomMwanRoute {
            id: "nas1".to_string(),
            name: "NAS Pin".to_string(),
            match_type: "src_cidr".to_string(),
            src_cidr: "192.168.10.200/32".to_string(),
            value: "192.168.10.200/32".to_string(),
            wan_iface: "wan2".to_string(),
            enabled: true,
        });

        let (nft_isp, dns) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft_isp.contains("table inet ferro_mwan {"));
        // ZERO ct mark writes/reads anywhere (Patch 317 SQM exclusive!)
        assert!(!nft_isp.contains("ct mark"), "mwan MUST NEVER touch ct mark!\n{nft_isp}");
        assert!(
            zwrt_fw::audit_ruleset_metadata_isolation(&nft_isp).is_ok(),
            "generated mwan ruleset must pass P0-04 metadata isolation audit"
        );
        // Masked RMW preserves upper 24 bits [31:8]
        assert!(nft_isp.contains("ip daddr @isp_ct meta mark set meta mark & 0xffffff00 | 0x00000011 counter accept comment \"mwan:isp:ct\""));
        assert!(nft_isp.contains("ip daddr @isp_cu meta mark set meta mark & 0xffffff00 | 0x00000012 counter accept comment \"mwan:isp:cu\""));
        // Unmatched traffic in isp_routing falls back to sticky weighted balance chains
        assert!(nft_isp.contains("chain wb_slot_0 {"));
        assert!(nft_isp.contains("chain wb_slot_1 {"));
        assert!(nft_isp.contains("jhash ip saddr mod 3 vmap { 0 : goto wb_slot_0, 1 : goto wb_slot_0, 2 : goto wb_slot_1 }"));
        cfg.sticky_hash = false;
        let (nft_isp_flow, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft_isp_flow.contains("jhash ip saddr . ip daddr mod 3 vmap { 0 : goto wb_slot_0, 1 : goto wb_slot_0, 2 : goto wb_slot_1 }"));
        cfg.sticky_hash = true;
        // src_cidr + domain pinning AND src_cidr-only pinning with comment AFTER accept
        assert!(nft_isp.contains("ip saddr 192.168.10.50 ip daddr @custom_dom_corp1 meta mark set meta mark & 0xffffff00 | 0x00000012 counter accept comment \"mwan:custom:corp1\""));
        assert!(nft_isp.contains("ip saddr 192.168.10.200/32 meta mark set meta mark & 0xffffff00 | 0x00000012 counter accept comment \"mwan:custom:nas1\""));
        assert!(nft_isp.contains("set custom_dom_corp1"));
        assert!(dns.contains("nftset=/corp.example.com/4#inet#ferro_mwan#custom_dom_corp1"));

        // Sticky weighted balance uses vmap -> helper chains and must NOT emit hidden isp_* rules.
        cfg.mode = "weighted_balance".to_string();
        let (nft, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(!nft.contains("ct mark"), "mwan MUST NEVER touch ct mark!\n{nft}");
        assert!(!nft.contains("mwan:isp:"), "weighted_balance must not emit isp_* rules!\n{nft}");
        assert!(!nft.contains("set isp_ct"), "weighted_balance must not emit unused isp_* sets!\n{nft}");
        assert!(nft.contains("chain wb_slot_0 {"));
        assert!(nft.contains("jhash ip saddr mod 3 vmap { 0 : goto wb_slot_0, 1 : goto wb_slot_0, 2 : goto wb_slot_1 }"));

        // Non-sticky switches to per-flow src+dst jhash (still zero ct mark!)
        cfg.sticky_hash = false;
        let (nft_flow, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft_flow.contains("jhash ip saddr . ip daddr mod 3 vmap"));
        assert!(!nft_flow.contains("ct mark"));
        assert!(!nft_flow.contains("mwan:isp:"));

        // Failover mode selects primary active WAN and must NOT emit hidden isp_* rules.
        cfg.mode = "failover".to_string();
        let (nft_fo, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft_fo.contains("meta mark set meta mark & 0xffffff00 | 0x00000011 counter accept comment \"mwan:failover\""));
        assert!(!nft_fo.contains("mwan:isp:"), "failover must not emit isp_* rules!\n{nft_fo}");

        // Disabled removes table completely (zero overhead)
        cfg.enabled = false;
        let (nft_off, dns_off) = build_mwan_artifacts(&cfg, &slots);
        assert_eq!(nft_off, "table inet ferro_mwan\ndelete table inet ferro_mwan\n");
        assert!(dns_off.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_post_persists_always_mounted_dnsmasq_src_cidr_and_rejects_injections() {
        let dir = mk_sysroot("http");
        let board = BoardCapabilities::g100s_17n3();

        // Reject shell/nft injection in custom route
        let bad = handle_mwan_policy_post(
            &mk_req(
                r#"{"action":"save_custom_route","name":"bad","match_type":"domain","value":"a.com; drop table","wan_iface":"wan","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-1",
        );
        assert_eq!(bad.status, 400);

        // Reject injection in src_cidr
        let bad_src = handle_mwan_policy_post(
            &mk_req(
                r#"{"action":"save_custom_route","name":"badsrc","match_type":"src_cidr","src_cidr":"192.168.10.1; drop","wan_iface":"wan","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-1b",
        );
        assert_eq!(bad_src.status, 400);

        // Valid full save (enabled=true -> Class A commit_timed_tx bundling mwan-isp.json + network weights)
        let ok = handle_mwan_policy_post(
            &mk_req(
                r#"{"action":"save","enabled":true,"mode":"isp_routing","sticky_hash":true,"weights":{"wan":3,"wan2":2},"isp_routes":{"ct":"wan","cu":"wan2","cm":"","cernet":""}}"#,
            ),
            Some(&dir),
            &board,
            "req-2",
        );
        assert_eq!(ok.status, 200);
        let body = String::from_utf8(ok.body).unwrap();
        assert!(body.contains("\"enabled\":true"));
        assert!(body.contains("\"mode\":\"isp_routing\""));
        assert!(body.contains("\"ct\":\"wan\""));
        assert!(body.contains("\"tx_id\":\"tx-"), "enabled save must return Class A tx_id: {body}");
        assert!(body.contains("\"tx\":{\"id\":\"tx-"), "enabled save must include nested tx: {body}");
        let tx2 = extract_json_string(&body, "tx_id").unwrap();
        crate::infra::tx::confirm_tx(Some(&dir), Some(&tx2), None).unwrap();

        // Add custom route with src_cidr + domain -> verify /etc/dnsmasq.d/91-ferro-mwan.conf without mutating /etc/dnsmasq.conf
        let add = handle_mwan_policy_post(
            &mk_req(
                r#"{"action":"save_custom_route","id":"r_office","name":"Office","match_type":"domain","src_cidr":"192.168.10.0/24","value":"office.example.com","wan_iface":"wan2","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-3",
        );
        assert_eq!(add.status, 200);
        let add_body = String::from_utf8(add.body).unwrap();
        let tx3 = extract_json_string(&add_body, "tx_id").unwrap();
        crate::infra::tx::confirm_tx(Some(&dir), Some(&tx3), None).unwrap();
        let dns_file = fs::read_to_string(dir.join("etc/dnsmasq.d/91-ferro-mwan.conf"))
            .expect("91-ferro-mwan.conf created in /etc/dnsmasq.d");
        assert!(dns_file.contains("nftset=/office.example.com/4#inet#ferro_mwan#custom_dom_r_office"));
        assert!(!dir.join("etc/dnsmasq.conf").exists());
        assert!(!ensure_dnsmasq_conf_dir(Some(&dir)).unwrap());
        let fresh_dir = mk_sysroot("dnsdir_new");
        let _ = fs::remove_dir_all(fresh_dir.join("etc/dnsmasq.d"));
        assert!(ensure_dnsmasq_conf_dir(Some(&fresh_dir)).unwrap());
        assert!(!ensure_dnsmasq_conf_dir(Some(&fresh_dir)).unwrap());
        let _ = fs::remove_dir_all(&fresh_dir);

        let got = handle_mwan_policy_get(Some(&dir), &board);
        assert_eq!(got.status, 200);
        let got_s = String::from_utf8(got.body).unwrap();
        assert!(got_s.contains("\"r_office\""));
        assert!(got_s.contains("\"src_cidr\":\"192.168.10.0/24\""));
        assert!(got_s.contains("\"office.example.com\""));

        // Delete custom route (still enabled -> Class A tx)
        let del = handle_mwan_policy_post(
            &mk_req(r#"{"action":"delete_custom_route","id":"r_office"}"#),
            Some(&dir),
            &board,
            "req-4",
        );
        assert_eq!(del.status, 200);
        let del_body = String::from_utf8(del.body).unwrap();
        assert!(!del_body.contains("r_office"));
        assert!(del_body.contains("\"tx_id\":\"tx-"));
        let tx4 = extract_json_string(&del_body, "tx_id").unwrap();
        crate::infra::tx::confirm_tx(Some(&dir), Some(&tx4), None).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_metric_orders_slots_and_preserves_stable_marks_for_failover() {
        let dir = mk_sysroot("metric");
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\n\
             config interface 'wan'\n\toption device 'pon'\n\toption proto 'pppoe'\n\toption metric '20'\n\n\
             config interface 'wan2'\n\toption device 'lan5'\n\toption proto 'pppoe'\n\toption metric '5'\n",
        )
        .unwrap();
        let slots = discover_wan_slots(Some(&dir));
        assert_eq!(slots.len(), 2);
        // Priority order follows metric ascending (`wan2` metric 5 before `wan` metric 20)
        assert_eq!(slots[0].iface, "wan2");
        assert_eq!(slots[0].metric, 5);
        // Stable slot marks & tables NEVER shift on metric edit (`wan2` stays 0x12/202, `wan` stays 0x11/201)!
        assert_eq!(slots[0].mark, 0x12);
        assert_eq!(slots[0].table, 202);
        assert_eq!(slots[1].iface, "wan");
        assert_eq!(slots[1].metric, 20);
        assert_eq!(slots[1].mark, 0x11);
        assert_eq!(slots[1].table, 201);

        let mut cfg = MwanPolicyConfig::default();
        cfg.enabled = true;
        cfg.mode = "failover".to_string();
        let (nft, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft.contains("priority mangle + 5;"), "{nft}");
        assert!(
            nft.contains("0x00000012 counter accept comment \"mwan:failover\""),
            "{nft}"
        );
        let body = render_response_json(&cfg, &slots, false, &BTreeMap::new(), None, None);
        assert!(body.contains(r#""metric":5"#), "{body}");
        assert!(body.contains(r#""metric":20"#), "{body}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave2_mwan_so_bindtodevice_fail_down_wan_exclusion_zone_discovery_ctnetlink_and_uci_lock() {
        // 1. SO_BINDTODEVICE failure MUST return reachable=false and NEVER call connect()!
        let mut connect_called = false;
        let ok = probe_target_with_binder(
            "pppoe-wan",
            Ipv4Addr::new(223, 5, 5, 5),
            53,
            |_dev| Err(19), // ENODEV
            |_, _| {
                connect_called = true;
                true
            },
        );
        assert!(!ok, "SO_BINDTODEVICE failure must yield reachable=false");
        assert!(!connect_called, "must NEVER fall back to unbound default route!");

        // Hysteresis tracker: 2 fails -> unreachable, 2 oks -> recovered, link down -> immediate false
        let mut tracker = WanProbeTracker::default();
        assert!(!tracker.record_sample("wan", true, false)); // 1st fail
        assert!(tracker.is_reachable("wan"));
        assert!(tracker.record_sample("wan", true, false)); // 2nd fail -> transition
        assert!(!tracker.is_reachable("wan"));
        assert!(!tracker.record_sample("wan", true, true)); // 1st ok
        assert!(tracker.record_sample("wan", true, true)); // 2nd ok -> recovered
        assert!(tracker.is_reachable("wan"));
        assert!(tracker.record_sample("wan", false, true)); // link down -> immediate drop
        assert!(!tracker.is_reachable("wan"));

        // 2. Firewall zone `wan` discovers non-`wan*` WANs (`wwan0`, `usb_wan`), and PPPoE NEVER
        //    falls back to physical `pon/carrier == 1` when `pppoe-wan` is absent!
        let dir = mk_sysroot("w2_zone");
        let _ = fs::remove_dir_all(dir.join("sys/class/net/pppoe-wan"));
        fs::create_dir_all(dir.join("sys/class/net/pon")).unwrap();
        fs::write(dir.join("sys/class/net/pon/carrier"), "1\n").unwrap();
        fs::create_dir_all(dir.join("sys/class/net/wwan0")).unwrap();
        fs::write(dir.join("sys/class/net/wwan0/carrier"), "1\n").unwrap();
        fs::create_dir_all(dir.join("sys/class/net/usb0")).unwrap();
        fs::write(dir.join("sys/class/net/usb0/carrier"), "1\n").unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'wan2'\n\tlist network 'wwan0'\n\tlist network 'usb_wan'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\n\
             config interface 'wan'\n\toption device 'pon.41'\n\toption proto 'pppoe'\n\toption metric '10'\n\n\
             config interface 'wan2'\n\toption device 'lan5'\n\toption proto 'pppoe'\n\toption metric '20'\n\n\
             config interface 'wwan0'\n\toption device 'wwan0'\n\toption proto 'dhcp'\n\toption metric '30'\n\n\
             config interface 'usb_wan'\n\toption device 'usb0'\n\toption proto 'dhcp'\n\toption metric '15'\n",
        )
        .unwrap();

        let slots = discover_wan_slots(Some(&dir));
        assert_eq!(slots.len(), 4);
        let wan_slot = slots.iter().find(|s| s.iface == "wan").unwrap();
        assert!(!wan_slot.up, "dead PPPoE must NEVER fall back to pon/carrier == 1");
        assert!(!wan_slot.effective_up());
        assert_eq!(wan_slot.mark, 0x11);
        assert_eq!(wan_slot.table, 201);

        let usb_slot = slots.iter().find(|s| s.iface == "usb_wan").unwrap();
        let wwan_slot = slots.iter().find(|s| s.iface == "wwan0").unwrap();
        assert!(usb_slot.effective_up());
        assert!(wwan_slot.effective_up());
        let usb_mark_before = usb_slot.mark;
        let wwan_mark_before = wwan_slot.mark;

        // Flip metrics: stable marks & tables MUST NOT drift!
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\n\
             config interface 'wan'\n\toption device 'pon.41'\n\toption proto 'pppoe'\n\toption metric '99'\n\n\
             config interface 'wan2'\n\toption device 'lan5'\n\toption proto 'pppoe'\n\toption metric '1'\n\n\
             config interface 'wwan0'\n\toption device 'wwan0'\n\toption proto 'dhcp'\n\toption metric '2'\n\n\
             config interface 'usb_wan'\n\toption device 'usb0'\n\toption proto 'dhcp'\n\toption metric '50'\n",
        )
        .unwrap();
        let slots2 = discover_wan_slots(Some(&dir));
        assert_eq!(slots2.iter().find(|s| s.iface == "wan").unwrap().mark, 0x11);
        assert_eq!(slots2.iter().find(|s| s.iface == "wan2").unwrap().mark, 0x12);
        assert_eq!(slots2.iter().find(|s| s.iface == "usb_wan").unwrap().mark, usb_mark_before);
        assert_eq!(slots2.iter().find(|s| s.iface == "wwan0").unwrap().mark, wwan_mark_before);

        // 3. Down-WAN exclusion from isp_routes & custom_routes + mangle + 5 priority + table flush plan
        let mut cfg = MwanPolicyConfig::default();
        cfg.enabled = true;
        cfg.mode = "isp_routing".to_string();
        cfg.isp_routes.insert("ct".to_string(), "wan".to_string()); // DOWN!
        cfg.isp_routes.insert("cu".to_string(), "wan2".to_string()); // UP!
        cfg.custom_routes.push(CustomMwanRoute {
            id: "down_pin".to_string(),
            name: "Down Pin".to_string(),
            match_type: "cidr".to_string(),
            src_cidr: String::new(),
            value: "1.1.1.1/32".to_string(),
            wan_iface: "wan".to_string(), // DOWN!
            enabled: true,
        });
        cfg.custom_routes.push(CustomMwanRoute {
            id: "up_pin".to_string(),
            name: "Up Pin".to_string(),
            match_type: "cidr".to_string(),
            src_cidr: String::new(),
            value: "8.8.8.8/32".to_string(),
            wan_iface: "wan2".to_string(), // UP!
            enabled: true,
        });
        let (nft, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft.contains("priority mangle + 5;"), "{nft}");
        assert!(!nft.contains("mwan:isp:ct"), "down WAN must be excluded from isp_routes:\n{nft}");
        assert!(nft.contains("mwan:isp:cu"), "healthy WAN must remain in isp_routes:\n{nft}");
        assert!(!nft.contains("mwan:custom:down_pin"), "down WAN must be excluded from custom_routes:\n{nft}");
        assert!(nft.contains("mwan:custom:up_pin"), "healthy WAN must remain in custom_routes:\n{nft}");

        // Routing table plan flushes table 201 (down `wan`) and omits its `ip rule`, while adding table 202 (`wan2`)
        let ops = plan_wan_table_ops(&slots);
        let cmd_strs: Vec<String> = ops.iter().map(|(_, a)| a.join(" ")).collect();
        assert!(cmd_strs.iter().any(|c| c == "-4 route flush table 201"), "{cmd_strs:?}");
        assert!(!cmd_strs.iter().any(|c| c.contains("rule add") && c.contains("lookup 201")), "{cmd_strs:?}");
        assert!(cmd_strs.iter().any(|c| c == "-4 rule add prio 10102 fwmark 0x12/0xff lookup 202"), "{cmd_strs:?}");

        // 4. Stale-flow drain transition detection + ctnetlink dump/extract/delete packet encoding
        let prev = BTreeMap::from([
            ("wan".to_string(), (true, "198.51.100.10".to_string())),
            ("wan2".to_string(), (true, "203.0.113.20".to_string())),
        ]);
        let mut curr = slots.clone();
        if let Some(w2) = curr.iter_mut().find(|s| s.iface == "wan2") {
            w2.ip = "203.0.113.99".to_string(); // redial new IP!
        }
        let drains = detect_stale_flow_drains(&prev, &curr);
        assert!(drains.contains(&("wan".to_string(), "198.51.100.10".to_string())));
        assert!(drains.contains(&("wan2".to_string(), "203.0.113.20".to_string())));

        let dump = build_ctnetlink_dump_v4(1);
        assert_eq!(dump.len(), 20);
        // Synthetic IPCTNL_MSG_CT_NEW payload matching reply-dst 198.51.100.10
        let mut ct_msg = NlMsgBuilder::new((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW, 0, 1);
        ct_msg.push_struct(&NfGenMsg {
            nfgen_family: AF_INET as u8,
            version: 0,
            res_id: 0,
        });
        let orig = ct_msg.begin_nested(CTA_TUPLE_ORIG);
        let orig_ip = ct_msg.begin_nested(CTA_TUPLE_IP);
        ct_msg.put_attr(CTA_IP_V4_SRC, &[192, 168, 10, 50]);
        ct_msg.put_attr(CTA_IP_V4_DST, &[8, 8, 8, 8]);
        ct_msg.end_nested(orig_ip);
        ct_msg.end_nested(orig);
        let repl = ct_msg.begin_nested(CTA_TUPLE_REPLY);
        let repl_ip = ct_msg.begin_nested(CTA_TUPLE_IP);
        ct_msg.put_attr(CTA_IP_V4_SRC, &[8, 8, 8, 8]);
        ct_msg.put_attr(CTA_IP_V4_DST, &[198, 51, 100, 10]);
        ct_msg.end_nested(repl_ip);
        ct_msg.end_nested(repl);
        let raw_ct = ct_msg.finish();
        let extracted = extract_matching_orig_tuple_v4(&raw_ct[16..], Ipv4Addr::new(198, 51, 100, 10))
            .expect("should match SNAT reply dst");
        assert!(extract_matching_orig_tuple_v4(&raw_ct[16..], Ipv4Addr::new(203, 0, 113, 1)).is_none());
        let del = build_ctnetlink_delete_v4(2, &extracted);
        let (del_hdr, del_payload) = zwrt_netd::netlink::NlMsgIter::new(&del).next().unwrap();
        assert_eq!(del_hdr.nlmsg_type, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE);
        assert_eq!(del_payload[0], AF_INET as u8);

        // 5. sync_weights_to_uci acquires FERRO_NET_TX_LOCK and updates `/etc/config/network` atomically
        let mut wmap = BTreeMap::new();
        wmap.insert("wan".to_string(), 7);
        wmap.insert("wan2".to_string(), 3);
        let saved = sync_weights_to_uci(Some(&dir), &wmap, &slots2).unwrap();
        assert!(saved);
        assert!(dir.join("tmp/ferro-net-tx.lock").exists());
        let net_after = fs::read_to_string(dir.join("etc/config/network")).unwrap();
        assert!(net_after.contains("option weight '7'"), "{net_after}");
        assert!(net_after.contains("option weight '3'"), "{net_after}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_mwan_class_a_atomic_json_network_bundle_rollback_class_b_disable_and_schema_reject() {
        let dir = mk_sysroot("w3_mwan");
        let board = BoardCapabilities::g100s_17n3();

        let orig_network = fs::read_to_string(dir.join("etc/config/network")).unwrap();

        // 1. Editing while disabled -> Class B (zero 90s tx manifest!)
        let dis_save = handle_mwan_policy_post(
            &mk_req(r#"{"action":"save","enabled":false,"mode":"weighted_balance","weights":{"wan":4,"wan2":2}}"#),
            Some(&dir),
            &board,
            "w3-dis",
        );
        assert_eq!(dis_save.status, 200, "{}", String::from_utf8_lossy(&dis_save.body));
        let dis_body = String::from_utf8(dis_save.body).unwrap();
        assert!(!dis_body.contains("\"tx_id\""), "disabled edit must be Class B: {dis_body}");
        assert!(!dir.join("tmp/ferro-net-tx/manifest.json").exists());
        assert!(fs::read_to_string(dir.join("etc/config/network")).unwrap().contains("option weight '4'"));
        assert!(fs::read_to_string(dir.join("etc/config/network")).unwrap().contains("option weight '2'"));
        let before_json = fs::read_to_string(dir.join("etc/ferro/mwan-isp.json")).unwrap();
        let before_net = fs::read_to_string(dir.join("etc/config/network")).unwrap();

        // 2. Enabling with new weights -> Class A commit_timed_tx atomically bundling JSON + /etc/config/network!
        let en_save = handle_mwan_policy_post(
            &mk_req(r#"{"action":"save","enabled":true,"mode":"weighted_balance","weights":{"wan":9,"wan2":1}}"#),
            Some(&dir),
            &board,
            "w3-en",
        );
        assert_eq!(en_save.status, 200, "{}", String::from_utf8_lossy(&en_save.body));
        let en_body = String::from_utf8(en_save.body).unwrap();
        assert!(en_body.contains("\"tx_id\":\"tx-"), "enabled save must be Class A: {en_body}");
        assert!(en_body.contains("\"tx\":{\"id\":\"tx-"), "nested tx required: {en_body}");
        assert!(en_body.contains("\"domain\":\"multiwan_routing\""), "{en_body}");
        assert!(fs::read_to_string(dir.join("etc/ferro/mwan-isp.json")).unwrap().contains("\"enabled\":true"));
        assert!(fs::read_to_string(dir.join("etc/config/network")).unwrap().contains("option weight '9'"));

        // Rollback atomically restores BOTH mwan-isp.json AND /etc/config/network byte-for-byte!
        let tx_id = extract_json_string(&en_body, "tx_id").unwrap();
        crate::infra::tx::rollback_tx(Some(&dir), Some(&tx_id), None).unwrap();
        assert_eq!(fs::read_to_string(dir.join("etc/ferro/mwan-isp.json")).unwrap(), before_json);
        assert_eq!(fs::read_to_string(dir.join("etc/config/network")).unwrap(), before_net);

        // 3. Re-enable & confirm, then disable (enabled: true -> false) -> Class B (zero 90s tx)!
        let re_en = handle_mwan_policy_post(
            &mk_req(r#"{"action":"save","enabled":true,"mode":"failover"}"#),
            Some(&dir),
            &board,
            "w3-reen",
        );
        assert_eq!(re_en.status, 200);
        let re_tx = extract_json_string(&String::from_utf8(re_en.body).unwrap(), "tx_id").unwrap();
        crate::infra::tx::confirm_tx(Some(&dir), Some(&re_tx), None).unwrap();

        let turn_off = handle_mwan_policy_post(
            &mk_req(r#"{"action":"save","enabled":false}"#),
            Some(&dir),
            &board,
            "w3-off",
        );
        assert_eq!(turn_off.status, 200);
        let off_body = String::from_utf8(turn_off.body).unwrap();
        assert!(!off_body.contains("\"tx_id\""), "disabling must be Class B: {off_body}");
        assert!(!dir.join("tmp/ferro-net-tx/manifest.json").exists());

        // 4. Pre-commit schema rejection on invalid /etc/config/network (missing lan ipaddr) -> 0 disk writes!
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\n\
             config interface 'wan'\n\toption device 'pon'\n\toption proto 'pppoe'\n",
        )
        .unwrap();
        let bad_net_before = fs::read_to_string(dir.join("etc/config/network")).unwrap();
        let json_before_reject = fs::read_to_string(dir.join("etc/ferro/mwan-isp.json")).unwrap();
        let rej = handle_mwan_policy_post(
            &mk_req(r#"{"action":"save","enabled":true,"weights":{"wan":5}}"#),
            Some(&dir),
            &board,
            "w3-rej",
        );
        assert_eq!(rej.status, 400, "invalid network UCI must reject pre-commit: {}", String::from_utf8_lossy(&rej.body));
        assert_eq!(fs::read_to_string(dir.join("etc/config/network")).unwrap(), bad_net_before);
        assert_eq!(fs::read_to_string(dir.join("etc/ferro/mwan-isp.json")).unwrap(), json_before_reject);
        assert!(!dir.join("tmp/ferro-net-tx/manifest.json").exists());

        let _ = orig_network;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_2_restore_on_boot_resets_last_wan_state_fingerprint() {
        let dir = mk_sysroot("p0_2_fp_reset");
        LAST_WAN_STATE_FP.store(0x1234_5678_9abc_def0, Ordering::Release);
        assert_ne!(LAST_WAN_STATE_FP.load(Ordering::Acquire), 0);
        restore_on_boot(Some(&dir));
        assert_eq!(
            LAST_WAN_STATE_FP.load(Ordering::Acquire),
            0,
            "restore_on_boot must reset LAST_WAN_STATE_FP so ferro_mwan rebuilds unconditionally"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
