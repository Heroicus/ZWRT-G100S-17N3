// SPDX-License-Identifier: GPL-2.0-only
//! Multi-WAN ISP routing library and sticky weighted load balancing
//! (`GET/POST /api/wan/mwan-policy`).
//!
//! Architecture & security invariants:
//! - Zero external crates (pure `std` + `zte_sys`, `zwrt_fw`, `zwrt_txcfg` + internal helpers).
//! - Deterministic WAN mark (`0x11..=0x18`, masked within `META_MASK_MULTIWAN = 0x0000_00ff`)
//!   and routing table (`201..=208`) allocation strictly disjoint from:
//!   - Patch 317 SQM exclusive 32-bit `ct mark` (`0x5351_xxxx` — NEVER touched by Multi-WAN!),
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
use zte_sys::libc_ffi::{kill, monotonic_ms, SIGHUP};
use zwrt_fw::META_MASK_MULTIWAN;
use zwrt_txcfg::write_file_atomic;

use crate::crypto::random_hex_token;
use crate::domains_net::{find_json_array_body, parse_uci_file, split_json_array_objects};
use crate::http::{extract_json_bool, extract_json_string, HttpRequest, HttpResponse};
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
const WAN_SYNC_INTERVAL_MS: u64 = 30_000;

static MWAN_LOCK: Mutex<()> = Mutex::new(());
static LAST_WAN_SYNC_MS: AtomicU64 = AtomicU64::new(0);
static LAST_WAN_STATE_FP: AtomicU64 = AtomicU64::new(u64::MAX);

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
    pub ip: String,
    pub gateway: String,
    pub mark: u32,
    pub table: u32,
    pub uci_weight: Option<u32>,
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
            weights: BTreeMap::new(),
            isp_routes,
            custom_routes: Vec::new(),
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

/// Ensure `/etc/dnsmasq.d` exists and `/etc/dnsmasq.conf` idempotently includes
/// `conf-dir=/etc/dnsmasq.d`, so dnsmasq always loads FerroOS nftset drop-ins
/// regardless of whether IPsec-GW is enabled or disabled.
/// Returns `Ok(true)` if `/etc/dnsmasq.conf` was updated.
pub(crate) fn ensure_dnsmasq_conf_dir(sysroot: Option<&Path>) -> Result<bool, String> {
    let dir = resolve_in_sysroot(sysroot, FERRO_DNSMASQ_DIR_REL);
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;

    let conf_path = resolve_in_sysroot(sysroot, "/etc/dnsmasq.conf");
    let existing = fs::read_to_string(&conf_path).unwrap_or_default();
    let already_configured = existing.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#')
            && (t == "conf-dir=/etc/dnsmasq.d" || t.starts_with("conf-dir=/etc/dnsmasq.d,"))
    });
    if already_configured {
        return Ok(false);
    }

    let mut next = existing;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str("# Managed by FerroOS (always-mounted dnsmasq drop-in)\n");
    next.push_str("conf-dir=/etc/dnsmasq.d\n");
    write_file_atomic(&conf_path, &next)?;
    Ok(true)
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
            if comm.trim() == "dnsmasq" {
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

/// Periodic hotplug/link-state sync (rate-limited to every 30s on live hardware).
/// Automatically refreshes `table 201..=208` routes and `inet ferro_mwan` active weights/failover
/// after PPPoE redials, WAN link drops/recoveries, or UCI weight edits.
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

    let _g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(None);
    let need_ikuai_tables = !cfg.enabled && crate::ikuai_ctrl::has_active_route_wan(None);
    if !cfg.enabled && !need_ikuai_tables {
        return;
    }
    let slots = discover_wan_slots(None);
    let fp = compute_wan_slots_fingerprint(&slots);
    if fp == LAST_WAN_STATE_FP.load(Ordering::Relaxed) {
        return;
    }
    if cfg.enabled {
        if apply_mwan(None, &cfg, &slots).is_ok() {
            LAST_WAN_STATE_FP.store(fp, Ordering::Relaxed);
        }
    } else if need_ikuai_tables && install_wan_tables_live(&slots).is_ok() {
        LAST_WAN_STATE_FP.store(fp, Ordering::Relaxed);
    }
}

/// One-shot boot restore: re-apply persisted Multi-WAN ISP/weighted policy when enabled.
pub fn restore_on_boot(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let _g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(None);
    if !cfg.enabled {
        return;
    }
    let slots = discover_wan_slots(None);
    if apply_mwan(None, &cfg, &slots).is_ok() {
        LAST_WAN_STATE_FP.store(compute_wan_slots_fingerprint(&slots), Ordering::Relaxed);
    }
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

    let _g = MWAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_config(sysroot);
    let slots = discover_wan_slots(sysroot);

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
            if let Some(w_obj) = find_json_object_body(&body, "weights") {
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
            if let Some(isp_obj) = find_json_object_body(&body, "isp_routes") {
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

    // Apply to kernel/nftables FIRST so a broken ruleset NEVER gets persisted as active config.
    let applied = match apply_mwan(sysroot, &cfg, &slots) {
        Ok(live) => {
            if live {
                LAST_WAN_STATE_FP.store(compute_wan_slots_fingerprint(&slots), Ordering::Relaxed);
            }
            live
        }
        Err(e) => {
            return HttpResponse::error_json(500, "APPLY_ERROR", &e, req_id);
        }
    };

    if let Err(e) = save_config(sysroot, &cfg) {
        return HttpResponse::error_json(500, "PERSIST_ERROR", &e, req_id);
    }

    if weights_updated && sysroot.is_none() {
        sync_weights_to_uci_live(&cfg.weights, &slots);
    }

    let (nft_active, isp_hits) = if sysroot.is_none() {
        probe_live_nft_status(sysroot)
    } else {
        (cfg.enabled, BTreeMap::new())
    };
    let json = render_response_json(&cfg, &slots, nft_active, &isp_hits, Some(applied), Some(msg));
    HttpResponse::json(200, json)
}

fn effective_slot_weight(cfg: &MwanPolicyConfig, slot: &WanSlot) -> u32 {
    cfg.weights
        .get(&slot.iface)
        .copied()
        .or(slot.uci_weight)
        .unwrap_or(1)
        .clamp(1, 100)
}

fn sync_weights_to_uci_live(weights: &BTreeMap<String, u32>, slots: &[WanSlot]) {
    let mut changed = false;
    for slot in slots {
        if let Some(&w) = weights.get(&slot.iface) {
            if is_valid_iface_name(&slot.iface) {
                let kv = format!("network.{}.weight={}", slot.iface, w.clamp(1, 100));
                if matches!(run_cmd_capture_timeout("uci", &["set", &kv], 2000), Ok((0, _, _))) {
                    changed = true;
                }
            }
        }
    }
    if changed {
        let _ = run_cmd_capture_timeout("uci", &["commit", "network"], 2000);
    }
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
        mix(&mut h, &[if s.up { 1 } else { 0 }]);
        mix(&mut h, s.ip.as_bytes());
        mix(&mut h, s.gateway.as_bytes());
        mix(&mut h, &s.uci_weight.unwrap_or(0).to_le_bytes());
    }
    h
}

fn discover_wan_slots(sysroot: Option<&Path>) -> Vec<WanSlot> {
    let net_path = resolve_in_sysroot(sysroot, "/etc/config/network");
    let sections = parse_uci_file(&net_path);
    let ubus_map = crate::domains_net::fetch_live_ubus_interfaces(sysroot);
    let route_gws = read_default_routes_by_dev(sysroot);

    let mut raw_wans: Vec<(String, String, String, String, String, Option<u32>)> = Vec::new();
    for sec in &sections {
        if sec.stype != "interface" {
            continue;
        }
        let name = sec.name.as_str();
        if !name.starts_with("wan") {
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
                "dhcpv6" | "none" | "6in4" | "6to4" | "6rd" | "dslite" | "map" | "wireguard"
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
            uci_weight,
        ));
    }

    // Deterministic order: "wan" first, then numeric/lexicographic ("wan2", "wan3", ...)
    raw_wans.sort_by(|a, b| {
        let rank_a = if a.0 == "wan" { 0 } else { 1 };
        let rank_b = if b.0 == "wan" { 0 } else { 1 };
        rank_a.cmp(&rank_b).then_with(|| a.0.cmp(&b.0))
    });
    raw_wans.truncate(MWAN_MAX_WANS);

    let mut slots = Vec::with_capacity(raw_wans.len());
    for (idx, (iface, cfg_dev, proto, cfg_ip, cfg_gw, uci_weight)) in raw_wans.into_iter().enumerate() {
        let ubus_st = ubus_map.get(&iface);
        let l3_dev = if let Some(u) = ubus_st.filter(|u| !u.l3_device.is_empty()) {
            u.l3_device.clone()
        } else if proto == "pppoe" {
            format!("pppoe-{iface}")
        } else {
            cfg_dev.clone()
        };

        let sys_carrier: Option<bool> = fs::read_to_string(resolve_in_sysroot(
            sysroot,
            &format!("/sys/class/net/{l3_dev}/carrier"),
        ))
        .ok()
        .map(|s| s.trim() == "1")
        .or_else(|| {
            let base = cfg_dev.split('.').next().unwrap_or(&cfg_dev);
            fs::read_to_string(resolve_in_sysroot(
                sysroot,
                &format!("/sys/class/net/{base}/carrier"),
            ))
            .ok()
            .map(|s| s.trim() == "1")
        });

        let dev_exists = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{l3_dev}")).exists();
        let up = ubus_st
            .map(|u| u.up)
            .or(sys_carrier)
            .unwrap_or(proto == "pppoe" && dev_exists);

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
            ip,
            gateway,
            mark: MWAN_MARK_BASE + idx as u32,
            table: MWAN_TABLE_BASE + idx as u32,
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

fn install_wan_tables_live(slots: &[WanSlot]) -> Result<(), String> {
    for idx in 0..MWAN_MAX_WANS {
        let prio = (MWAN_RULE_PRIO_BASE + idx as u32).to_string();
        let _ = run_cmd_capture_timeout("ip", &["-4", "rule", "del", "prio", &prio], 2000);
    }
    for slot in slots {
        let idx = slot.table.saturating_sub(MWAN_TABLE_BASE);
        let prio = (MWAN_RULE_PRIO_BASE + idx).to_string();
        let fwmark = format!("0x{:x}/0x{:x}", slot.mark & MWAN_MARK_MASK, MWAN_MARK_MASK);
        let tbl = slot.table.to_string();
        match run_cmd_capture_timeout(
            "ip",
            &[
                "-4", "rule", "add", "prio", &prio, "fwmark", &fwmark, "lookup", &tbl,
            ],
            2000,
        ) {
            Ok((0, _, _)) => {}
            Ok((code, _, err)) => {
                return Err(format!(
                    "ip rule add for {} (mark {fwmark} table {tbl}) failed (exit {code}): {}",
                    slot.iface,
                    err.trim()
                ));
            }
            Err(e) => {
                return Err(format!("ip rule add for {} failed: {e}", slot.iface));
            }
        }
        if !slot.gateway.is_empty() && slot.gateway.parse::<Ipv4Addr>().is_ok() {
            let _ = run_cmd_capture_timeout(
                "ip",
                &[
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "via",
                    &slot.gateway,
                    "dev",
                    &slot.device,
                    "table",
                    &tbl,
                ],
                2000,
            );
        } else if !slot.device.is_empty() && is_valid_iface_name(&slot.device) {
            let _ = run_cmd_capture_timeout(
                "ip",
                &[
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "dev",
                    &slot.device,
                    "table",
                    &tbl,
                ],
                2000,
            );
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
            let _ = run_cmd_capture_timeout("ip", &["-4", "rule", "del", "prio", &prio], 2000);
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
/// - NEVER writes or reads `ct mark` (100% exclusive to Patch 317 SQM `0x5351_xxxx`).
/// - Places `comment "mwan:..."` strictly AFTER `accept`.
pub fn build_mwan_artifacts(cfg: &MwanPolicyConfig, slots: &[WanSlot]) -> (String, String) {
    if !cfg.enabled {
        return (
            "table inet ferro_mwan\ndelete table inet ferro_mwan\n".to_string(),
            String::new(),
        );
    }

    let mark_by_iface: BTreeMap<&str, u32> = slots
        .iter()
        .map(|s| (s.iface.as_str(), s.mark))
        .collect();

    let mut nft = String::with_capacity(16 * 1024);
    nft.push_str("table inet ferro_mwan\ndelete table inet ferro_mwan\n");
    nft.push_str("table inet ferro_mwan {\n");

    // Emit 4 ISP IPv4 interval sets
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

    // Emit custom domain sets + dnsmasq nftset entries
    let mut dns_lines: Vec<String> = Vec::new();
    let mut emitted_sets: BTreeSet<String> = BTreeSet::new();
    for route in &cfg.custom_routes {
        if !route.enabled || route.match_type != "domain" {
            continue;
        }
        if !mark_by_iface.contains_key(route.wan_iface.as_str()) {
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
    let mut wb_active: Vec<(u32, u32)> = Vec::new();
    if cfg.mode == "weighted_balance" {
        for s in slots {
            if !s.up {
                continue;
            }
            wb_active.push((s.mark, effective_slot_weight(cfg, s)));
        }
        if wb_active.is_empty() {
            for s in slots {
                wb_active.push((s.mark, effective_slot_weight(cfg, s)));
            }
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
    nft.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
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

    // 1. Custom Source-CIDR / Destination-CIDR / Domain pinning routes (highest priority)
    for route in &cfg.custom_routes {
        if !route.enabled {
            continue;
        }
        let Some(&mark) = mark_by_iface.get(route.wan_iface.as_str()) else {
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

    // 2. ISP routing rules (active in `isp_routing` mode or whenever any ISP is bound to a WAN)
    for (isp_key, set_name) in [
        ("ct", "isp_ct"),
        ("cu", "isp_cu"),
        ("cm", "isp_cm"),
        ("cernet", "isp_cernet"),
    ] {
        if let Some(wan_iface) = cfg.isp_routes.get(isp_key) {
            if !wan_iface.is_empty() {
                if let Some(&mark) = mark_by_iface.get(wan_iface.as_str()) {
                    let mark_expr = format_mwan_mark_set_expr(mark);
                    nft.push_str(&format!(
                        "        ip daddr @{set_name} {mark_expr} counter accept comment \"mwan:isp:{isp_key}\"\n"
                    ));
                }
            }
        }
    }

    // 3. Weighted load balancing (stateless sticky `jhash` -> `vmap`, ZERO `ct mark` writes!)
    if cfg.mode == "weighted_balance" {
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
        // Primary/backup failover: steer unmatched traffic to highest-priority online WAN.
        let primary = slots.iter().find(|s| s.up).or_else(|| slots.first());
        if let Some(slot) = primary {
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

fn save_config(sysroot: Option<&Path>, cfg: &MwanPolicyConfig) -> Result<(), String> {
    let path = resolve_in_sysroot(sysroot, MWAN_ISP_REL_PATH);
    let json = serialize_config_json(cfg);
    write_file_atomic(&path, &json)
}

fn serialize_config_json(cfg: &MwanPolicyConfig) -> String {
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("enabled", cfg.enabled);
    w.kv_str("mode", &cfg.mode);
    w.kv_bool("sticky_hash", cfg.sticky_hash);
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
    if let Some(w_obj) = find_json_object_body(raw, "weights") {
        for (k, v) in parse_flat_u32_map(w_obj) {
            if is_valid_iface_name(&k) {
                cfg.weights.insert(k, v.clamp(1, 100));
            }
        }
    }
    if let Some(isp_obj) = find_json_object_body(raw, "isp_routes") {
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
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("enabled", cfg.enabled);
    w.kv_str("mode", &cfg.mode);
    w.kv_bool("sticky_hash", cfg.sticky_hash);
    w.kv_bool("nft_active", nft_active);
    if let Some(a) = applied {
        w.kv_bool("applied", a);
    }
    if let Some(m) = message {
        w.kv_str("message", m);
    }

    w.key_arr("available_wans");
    for s in slots {
        let weight = effective_slot_weight(cfg, s);
        w.begin_obj();
        w.kv_str("iface", &s.iface);
        w.kv_str("device", &s.device);
        w.kv_str("proto", &s.proto);
        w.kv_bool("up", s.up);
        w.kv_str("ip", &s.ip);
        w.kv_str("gateway", &s.gateway);
        w.kv_str("mark", &format!("0x{:x}", s.mark));
        w.kv_u64("table", s.table as u64);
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

fn find_json_object_body<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let bytes = json.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            if depth == 1 && json[i..].starts_with(&needle) {
                let after = json[i + needle.len()..].trim_start();
                if let Some(after_colon) = after.strip_prefix(':') {
                    let v = after_colon.trim_start();
                    if v.starts_with('{') {
                        let start = (v.as_ptr() as usize) - (json.as_ptr() as usize);
                        let mut odepth = 0i32;
                        let mut o_in_str = false;
                        let mut o_esc = false;
                        let mut j = start;
                        while j < bytes.len() {
                            let c = bytes[j];
                            if o_in_str {
                                if o_esc {
                                    o_esc = false;
                                } else if c == b'\\' {
                                    o_esc = true;
                                } else if c == b'"' {
                                    o_in_str = false;
                                }
                            } else {
                                match c {
                                    b'"' => o_in_str = true,
                                    b'{' => odepth += 1,
                                    b'}' => {
                                        odepth -= 1;
                                        if odepth == 0 {
                                            return Some(&json[start..=j]);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            j += 1;
                        }
                    }
                }
            }
            in_str = true;
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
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
        fs::create_dir_all(p.join("sys/class/net/pppoe-wan")).unwrap();
        fs::create_dir_all(p.join("sys/class/net/pppoe-wan2")).unwrap();
        fs::create_dir_all(p.join("proc/net")).unwrap();
        fs::write(p.join("sys/class/net/pppoe-wan/carrier"), "1\n").unwrap();
        fs::write(p.join("sys/class/net/pppoe-wan2/carrier"), "1\n").unwrap();
        fs::write(
            p.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\n\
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
        cfg.mode = "weighted_balance".to_string();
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

        let (nft, dns) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft.contains("table inet ferro_mwan {"));
        // ZERO ct mark writes/reads anywhere (Patch 317 SQM exclusive!)
        assert!(!nft.contains("ct mark"), "mwan MUST NEVER touch ct mark!\n{nft}");
        assert!(
            zwrt_fw::audit_ruleset_metadata_isolation(&nft).is_ok(),
            "generated mwan ruleset must pass P0-04 metadata isolation audit"
        );
        // Masked RMW preserves upper 24 bits [31:8]
        assert!(nft.contains("ip daddr @isp_ct meta mark set meta mark & 0xffffff00 | 0x00000011 counter accept comment \"mwan:isp:ct\""));
        assert!(nft.contains("ip daddr @isp_cu meta mark set meta mark & 0xffffff00 | 0x00000012 counter accept comment \"mwan:isp:cu\""));
        // src_cidr + domain pinning AND src_cidr-only pinning with comment AFTER accept
        assert!(nft.contains("ip saddr 192.168.10.50 ip daddr @custom_dom_corp1 meta mark set meta mark & 0xffffff00 | 0x00000012 counter accept comment \"mwan:custom:corp1\""));
        assert!(nft.contains("ip saddr 192.168.10.200/32 meta mark set meta mark & 0xffffff00 | 0x00000012 counter accept comment \"mwan:custom:nas1\""));
        // Sticky weighted balance uses vmap -> helper chains with masked RMW
        assert!(nft.contains("chain wb_slot_0 {"));
        assert!(nft.contains("jhash ip saddr mod 3 vmap { 0 : goto wb_slot_0, 1 : goto wb_slot_0, 2 : goto wb_slot_1 }"));
        assert!(nft.contains("set custom_dom_corp1"));
        assert!(dns.contains("nftset=/corp.example.com/4#inet#ferro_mwan#custom_dom_corp1"));

        // Non-sticky switches to per-flow src+dst jhash (still zero ct mark!)
        cfg.sticky_hash = false;
        let (nft_flow, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft_flow.contains("jhash ip saddr . ip daddr mod 3 vmap"));
        assert!(!nft_flow.contains("ct mark"));

        // Failover mode selects primary active WAN
        cfg.mode = "failover".to_string();
        let (nft_fo, _) = build_mwan_artifacts(&cfg, &slots);
        assert!(nft_fo.contains("meta mark set meta mark & 0xffffff00 | 0x00000011 counter accept comment \"mwan:failover\""));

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

        // Valid full save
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

        // Add custom route with src_cidr + domain -> verify /etc/dnsmasq.d/91-ferro-mwan.conf AND /etc/dnsmasq.conf!
        let add = handle_mwan_policy_post(
            &mk_req(
                r#"{"action":"save_custom_route","id":"r_office","name":"Office","match_type":"domain","src_cidr":"192.168.10.0/24","value":"office.example.com","wan_iface":"wan2","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-3",
        );
        assert_eq!(add.status, 200);
        let dns_file = fs::read_to_string(dir.join("etc/dnsmasq.d/91-ferro-mwan.conf"))
            .expect("91-ferro-mwan.conf created in /etc/dnsmasq.d");
        assert!(dns_file.contains("nftset=/office.example.com/4#inet#ferro_mwan#custom_dom_r_office"));
        let dns_main = fs::read_to_string(dir.join("etc/dnsmasq.conf"))
            .expect("/etc/dnsmasq.conf updated");
        assert!(dns_main.contains("conf-dir=/etc/dnsmasq.d"));
        // Verify idempotency: second call does not duplicate conf-dir=/etc/dnsmasq.d
        assert!(!ensure_dnsmasq_conf_dir(Some(&dir)).unwrap());
        assert_eq!(
            fs::read_to_string(dir.join("etc/dnsmasq.conf"))
                .unwrap()
                .matches("conf-dir=/etc/dnsmasq.d")
                .count(),
            1
        );

        let got = handle_mwan_policy_get(Some(&dir), &board);
        assert_eq!(got.status, 200);
        let got_s = String::from_utf8(got.body).unwrap();
        assert!(got_s.contains("\"r_office\""));
        assert!(got_s.contains("\"src_cidr\":\"192.168.10.0/24\""));
        assert!(got_s.contains("\"office.example.com\""));

        // Delete custom route
        let del = handle_mwan_policy_post(
            &mk_req(r#"{"action":"delete_custom_route","id":"r_office"}"#),
            Some(&dir),
            &board,
            "req-4",
        );
        assert_eq!(del.status, 200);
        assert!(!String::from_utf8(del.body).unwrap().contains("r_office"));

        let _ = fs::remove_dir_all(&dir);
    }
}
