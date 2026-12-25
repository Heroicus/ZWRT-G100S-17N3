// SPDX-License-Identifier: GPL-2.0-only
//! L7 application policies, custom protocol signatures, per-client max-connection
//! limits, and scheduled time-window controls (`GET/POST /api/traffic/ikuai`).
//!
//! Architecture & security invariants:
//! - Zero external crates (pure `std` + `zte_sys`, `zte_sqm_ctl` + internal helpers).
//! - Persisted atomically in `<sysroot>/etc/ferro/ikuai-ctrl.json` ONLY after live `nft` apply succeeds.
//! - Builds nftables table `inet ferro_ikuai` atomically via `nft -f -` (deleting cleanly when idle).
//! - Writes dnsmasq nftset config into always-mounted `/etc/dnsmasq.d/90-ferro-ikuai-apps.conf`
//!   (ensuring `conf-dir=/etc/dnsmasq.d` in `/etc/dnsmasq.conf`), independent of IPsec-GW.
//! - Probes `/sys/module/nft_connlimit` (retrying `modprobe nft_connlimit` rate-limited to once per
//!   30s whenever absent and `conn_limits` is non-empty, or immediately on explicit apply/save);
//!   degrades gracefully (`connlimit_kmod_ready: false`) without failing the rest of `inet ferro_ikuai`.
//! - Group schedules expand ALL members from `<sysroot>/etc/ferro/client-meta.json` (or `target_macs`)
//!   and NEVER silently fall back to `target_mac = "all"` when a group is empty or missing.
//! - `route_wan` uses masked `meta mark` RMW inside `META_MASK_MULTIWAN` (`0x11..=0x18`) and invokes
//!   `mwan_isp::ensure_wan_tables(sysroot)` so routing works even when global multi-WAN balancing is off.
//! - `schedule_tick` is rate-limited to 60s on live hardware and re-applies whenever active schedules,
//!   group memberships, or client IPv4/IPv6 addresses change (zero idle CPU waste).
//! - Strips `LD_PRELOAD` before spawning any child process and strictly validates all inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use zte_sqm_ctl::oaf::{oaf_cat_name, ZoafDb, ZTE_OAF_DB_DEFAULT_PATH};
use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::crypto::random_hex_token;
use crate::domains_net::{find_json_array_body, parse_uci_file, split_json_array_objects};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::infra::sys::write_file_atomic;
use crate::live_hw::{fetch_ip_neighbors, run_cmd_capture_timeout};
use crate::mwan_isp::{
    ensure_dnsmasq_conf_dir, ensure_wan_tables, format_mwan_mark_set_expr, is_valid_domain,
    is_valid_id, is_valid_iface_name, is_valid_ipv4_or_cidr, restart_dnsmasq_live,
    sanitize_nft_ident, sync_if_wan_changed, wan_mark_for_iface,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};
use crate::traffic_stats::{read_tz_offset_sec, LocalDateTime};

pub const IKUAI_CTRL_REL_PATH: &str = "/etc/ferro/ikuai-ctrl.json";
pub const IKUAI_DNSMASQ_REL_PATH: &str = "/etc/dnsmasq.d/90-ferro-ikuai-apps.conf";
const LEGACY_IKUAI_DNSMASQ_REL_PATH: &str = "/etc/ipsec-gw/dnsmasq.d/90-ferro-ikuai-apps.conf";
const CLIENT_META_REL_PATH: &str = "/etc/ferro/client-meta.json";
const SCHEDULE_TICK_INTERVAL_MS: u64 = 60_000;
const MODPROBE_RETRY_INTERVAL_MS: u64 = 30_000;
/// `META_FT_DENY_OFFLOAD` checked by fw4 patch 006 so software rate-limit rules are never offloaded.
const META_FT_DENY_OFFLOAD: u32 = 0x0010_0000;
const MAX_APP_POLICIES: usize = 256;
const MAX_BATCH_APP_IDS: usize = 64;

static IKUAI_LOCK: Mutex<()> = Mutex::new(());
static LAST_MODPROBE_ATTEMPT_MS: AtomicU64 = AtomicU64::new(0);
static LAST_SCHED_TICK_MS: AtomicU64 = AtomicU64::new(0);
static LAST_ACTIVE_SCHED_FP: AtomicU64 = AtomicU64::new(u64::MAX);
static LAST_ACTIVE_BLOCK_FP: AtomicU64 = AtomicU64::new(0);
static KERNEL_DPI_PREV_SYNCED: AtomicBool = AtomicBool::new(false);
static LAST_APPLIED_NFT_SCRIPT: Mutex<Option<(String, String)>> = Mutex::new(None);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomApp {
    pub id: String,
    pub name: String,
    pub category: String,
    pub ports: String,
    pub domains: String,
    pub cidrs: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPolicy {
    pub id: String,
    pub app_id: String,
    pub app_name: String,
    pub target_mac: String, // "all" or lowercase "aa:bb:cc:dd:ee:ff"
    pub action: String,     // "block" | "limit" | "route_wan"
    pub rate_mbps: u32,
    pub wan_iface: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnLimit {
    pub id: String,
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub max_conns: u32,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeSchedule {
    pub id: String,
    pub name: String,
    pub target_mac: String,       // "all", single MAC, or "" when group/target_macs used
    pub target_macs: Vec<String>, // optional explicit list of member MACs
    pub group_id: String,         // optional stable group ID in client-meta.json
    pub group_name: String,       // group display/lookup name
    pub days: Vec<u8>,            // 1=Mon..7=Sun
    pub start: String,            // "HH:MM"
    pub end: String,              // "HH:MM"
    pub action: String,           // "block" | "limit"
    pub up_mbps: u32,
    pub down_mbps: u32,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IkuaiCtrlConfig {
    pub custom_apps: Vec<CustomApp>,
    pub app_policies: Vec<AppPolicy>,
    pub conn_limits: Vec<ConnLimit>,
    pub schedules: Vec<TimeSchedule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BuiltinAppInfo {
    id: String,
    name: String,
    category: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PortSpec {
    proto: PortProto,
    sp_lo: u16,
    sp_hi: u16,
    lo: u16,
    hi: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortProto {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LanClientAddrs {
    ipv4: Vec<String>,
    ipv6: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScheduleTargets {
    All,
    Macs(Vec<String>),
}

#[derive(Clone, Debug, Default)]
struct OafAppIndex {
    builtin_apps: Vec<BuiltinAppInfo>,
    domains_by_app: BTreeMap<String, Vec<String>>,
    ports_by_app: BTreeMap<String, Vec<PortSpec>>,
}

/// Check whether any persisted enabled `app_policy` currently uses `route_wan`.
/// Used by `mwan_isp` so disabling global Multi-WAN balancing does not tear down
/// WAN routing tables still required by active L7 `route_wan` rules.
pub(crate) fn has_active_route_wan(sysroot: Option<&Path>) -> bool {
    let cfg = load_config(sysroot);
    cfg.app_policies
        .iter()
        .any(|p| p.enabled && p.action == "route_wan" && !p.wan_iface.is_empty())
}

/// Remove schedules referencing a deleted client group (`group_id` or `group_name`)
/// so no ghost schedules remain in `<sysroot>/etc/ferro/ikuai-ctrl.json`.
pub(crate) fn remove_schedules_for_groups(
    sysroot: Option<&Path>,
    groups: &[(String, String)],
) -> Result<usize, String> {
    if groups.is_empty() {
        return Ok(0);
    }
    let _g = IKUAI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_config(sysroot);
    let before = cfg.schedules.len();
    cfg.schedules.retain(|sc| {
        let sc_gid = sc.group_id.trim();
        let sc_gname = sc.group_name.trim();
        if sc_gid.is_empty() && sc_gname.is_empty() {
            return true;
        }
        !groups.iter().any(|(gid, gname)| {
            let gid_t = gid.trim();
            let gname_t = gname.trim();
            if !sc_gid.is_empty() {
                !gid_t.is_empty() && sc_gid == gid_t
            } else {
                !gname_t.is_empty() && sc_gname == gname_t
            }
        })
    });
    let removed = before.saturating_sub(cfg.schedules.len());
    if removed == 0 {
        return Ok(0);
    }
    save_config(sysroot, &cfg)?;
    if sysroot.is_none() {
        let dt = LocalDateTime::from_unix(realtime_sec(), read_tz_offset_sec(None));
        let oaf = load_oaf_index(None);
        let has_cl = cfg.conn_limits.iter().any(|c| c.enabled);
        let connlimit_ready = check_connlimit_kmod(None, has_cl, false);
        let mac_addrs = read_lan_mac_addrs(None);
        if apply_rules_locked(None, &cfg, &oaf, connlimit_ready, dt, &mac_addrs, false).is_ok() {
            let fp = compute_active_schedule_fingerprint(
                None,
                &cfg.schedules,
                &cfg.app_policies,
                dt,
                &mac_addrs,
                connlimit_ready,
            );
            LAST_ACTIVE_SCHED_FP.store(fp, Ordering::Relaxed);
        }
    }
    Ok(removed)
}

/// One-shot boot restore: re-apply persisted L7 policies, connlimits, and schedules once when enabled.
pub fn restore_on_boot(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let _g = IKUAI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(None);
    let has_any = cfg.app_policies.iter().any(|p| p.enabled)
        || cfg.conn_limits.iter().any(|c| c.enabled)
        || cfg.schedules.iter().any(|s| s.enabled);
    if !has_any {
        return;
    }
    let dt = LocalDateTime::from_unix(realtime_sec(), read_tz_offset_sec(None));
    let oaf = load_oaf_index(None);
    let has_cl = cfg.conn_limits.iter().any(|c| c.enabled);
    let connlimit_ready = check_connlimit_kmod(None, has_cl, false);
    let mac_addrs = read_lan_mac_addrs(None);
    if apply_rules_locked(None, &cfg, &oaf, connlimit_ready, dt, &mac_addrs, false).is_ok() {
        let has_global_block = !active_global_oaf_blocks(&cfg).is_empty();
        let _ = sync_kernel_dpi_live(None, &cfg, false, has_global_block);
        let fp = compute_active_schedule_fingerprint(
            None,
            &cfg.schedules,
            &cfg.app_policies,
            dt,
            &mac_addrs,
            connlimit_ready,
        );
        LAST_ACTIVE_SCHED_FP.store(fp, Ordering::Relaxed);
    }
}

/// Periodically called from `server.rs` blackbox loop (1 Hz).
/// Rate-limited to every 60s on live hardware and only re-applies nftables when active schedules,
/// per-MAC app policies, group memberships, client IPv4/IPv6 addresses, or connlimit module readiness change.
/// Also piggybacks rate-limited Multi-WAN link/PPPoE state sync (every 30s).
pub fn schedule_tick(sysroot: Option<&Path>) {
    sync_if_wan_changed(sysroot);

    let now_ms = monotonic_ms();
    if sysroot.is_none() {
        let prev = LAST_SCHED_TICK_MS.load(Ordering::Relaxed);
        if prev != 0 && now_ms.saturating_sub(prev) < SCHEDULE_TICK_INTERVAL_MS {
            return;
        }
        if LAST_SCHED_TICK_MS
            .compare_exchange(prev, now_ms.max(1), Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
    }

    let _g = IKUAI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(sysroot);
    let has_cl = cfg.conn_limits.iter().any(|c| c.enabled);
    let has_per_mac_app = cfg
        .app_policies
        .iter()
        .any(|p| p.enabled && !p.target_mac.is_empty() && p.target_mac != "all");
    if cfg.schedules.is_empty() && !has_cl && !has_per_mac_app {
        return;
    }
    let now_sec = realtime_sec();
    let tz = read_tz_offset_sec(sysroot);
    let dt = LocalDateTime::from_unix(now_sec, tz);
    let connlimit_ready = check_connlimit_kmod(sysroot, has_cl, false);
    let mac_addrs = read_lan_mac_addrs(sysroot);
    let fp = compute_active_schedule_fingerprint(
        sysroot,
        &cfg.schedules,
        &cfg.app_policies,
        dt,
        &mac_addrs,
        connlimit_ready,
    );
    let prev_fp = LAST_ACTIVE_SCHED_FP.load(Ordering::Relaxed);
    if sysroot.is_none() && fp == prev_fp {
        return;
    }
    if sysroot.is_none() {
        let oaf = load_oaf_index(sysroot);
        if apply_rules_locked(sysroot, &cfg, &oaf, connlimit_ready, dt, &mac_addrs, false).is_ok() {
            LAST_ACTIVE_SCHED_FP.store(fp, Ordering::Relaxed);
        }
    }
}

/// `GET /api/traffic/ikuai`
pub fn handle_ikuai_get(sysroot: Option<&Path>, _board: &BoardCapabilities) -> HttpResponse {
    let _g = IKUAI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(sysroot);
    let oaf = load_oaf_index(sysroot);
    let has_cl = cfg.conn_limits.iter().any(|c| c.enabled);
    let connlimit_ready = check_connlimit_kmod(sysroot, has_cl, false);
    let nft_active = check_nft_active(sysroot);
    let kernel_dpi_synced = sysroot.is_none()
        && is_sqm_smart_dpi_enabled(sysroot)
        && Path::new("/usr/sbin/sqm-npu-ctl").exists();
    let dt = LocalDateTime::from_unix(realtime_sec(), read_tz_offset_sec(sysroot));
    let json = render_ikuai_json(
        &cfg,
        &oaf,
        connlimit_ready,
        nft_active,
        kernel_dpi_synced,
        dt,
        None,
        None,
        None,
    );
    HttpResponse::json(200, json)
}

/// `POST /api/traffic/ikuai`
/// Actions: `save_custom_app`, `delete_custom_app`, `save_app_policy`, `save_app_policies`,
/// `delete_app_policy`, `delete_app_policies`, `save_conn_limit`, `delete_conn_limit`,
/// `save_schedule`, `delete_schedule`, `apply`.
pub fn handle_ikuai_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    _board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let _g = IKUAI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_config(sysroot);
    let prev_global_oaf_blocks = active_global_oaf_blocks(&cfg);
    let oaf = load_oaf_index(sysroot);
    let mut saved_count: Option<usize> = None;

    let msg = match action.as_str() {
        "save_custom_app" => {
            let item = match parse_custom_app_input(&body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            if let Some(pos) = cfg.custom_apps.iter().position(|x| x.id == item.id) {
                cfg.custom_apps[pos] = item;
            } else {
                if cfg.custom_apps.len() >= 128 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "custom_apps limit reached (max 128)",
                        req_id,
                    );
                }
                cfg.custom_apps.push(item);
            }
            "自定义应用特征已保存"
        }
        "delete_custom_app" => {
            let id = extract_json_string(&body, "id").unwrap_or_default();
            if id.is_empty() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing id", req_id);
            }
            cfg.custom_apps.retain(|x| x.id != id);
            "自定义应用特征已删除"
        }
        "save_app_policies" => {
            let count = match upsert_batch_app_policies(&body, &mut cfg, &oaf) {
                Ok(n) => n,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            saved_count = Some(count);
            "应用管控策略已批量保存"
        }
        "save_app_policy" => {
            if find_json_array_body(&body, "app_ids").is_some() {
                let count = match upsert_batch_app_policies(&body, &mut cfg, &oaf) {
                    Ok(n) => n,
                    Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
                };
                saved_count = Some(count);
                "应用管控策略已批量保存"
            } else {
                let has_explicit_id = !extract_json_string(&body, "id")
                    .unwrap_or_default()
                    .trim()
                    .is_empty();
                let mut item = match parse_app_policy_input(&body) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
                };
                if item.app_id == "custom" && !cfg.custom_apps.iter().any(|c| c.id == "custom") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "请先新增自定义应用特征或选择有效的内置应用",
                        req_id,
                    );
                }
                if item.app_name.is_empty() {
                    item.app_name = resolve_app_display_name(&item.app_id, &cfg.custom_apps, &oaf);
                }
                if let Some(pos) = cfg.app_policies.iter().position(|x| x.id == item.id) {
                    cfg.app_policies[pos] = item;
                } else if let Some(pos) = (!has_explicit_id).then(|| {
                    cfg.app_policies
                        .iter()
                        .position(|x| x.target_mac == item.target_mac && x.app_id == item.app_id)
                }).flatten() {
                    item.id = cfg.app_policies[pos].id.clone();
                    cfg.app_policies[pos] = item;
                } else {
                    if cfg.app_policies.len() >= MAX_APP_POLICIES {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "app_policies limit reached (max 256)",
                            req_id,
                        );
                    }
                    cfg.app_policies.push(item);
                }
                saved_count = Some(1);
                "应用管控策略已保存"
            }
        }
        "delete_app_policy" => {
            let id = extract_json_string(&body, "id").unwrap_or_default();
            if id.is_empty() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing id", req_id);
            }
            cfg.app_policies.retain(|x| x.id != id);
            "应用管控策略已删除"
        }
        "delete_app_policies" => {
            let ids = match parse_ids_array(&body, "ids") {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            cfg.app_policies.retain(|x| !ids.iter().any(|id| id == &x.id));
            "应用管控策略已批量删除"
        }
        "save_conn_limit" => {
            let item = match parse_conn_limit_input(&body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            if let Some(pos) = cfg.conn_limits.iter().position(|x| x.id == item.id) {
                cfg.conn_limits[pos] = item;
            } else {
                if cfg.conn_limits.len() >= 128 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "conn_limits limit reached (max 128)",
                        req_id,
                    );
                }
                cfg.conn_limits.push(item);
            }
            "单机连接数限制已保存"
        }
        "delete_conn_limit" => {
            let id = extract_json_string(&body, "id").unwrap_or_default();
            if id.is_empty() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing id", req_id);
            }
            cfg.conn_limits.retain(|x| x.id != id);
            "单机连接数限制已删除"
        }
        "save_schedule" => {
            let item = match parse_schedule_input(&body, sysroot, true) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            if let Some(pos) = cfg.schedules.iter().position(|x| x.id == item.id) {
                cfg.schedules[pos] = item;
            } else {
                if cfg.schedules.len() >= 128 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "schedules limit reached (max 128)",
                        req_id,
                    );
                }
                cfg.schedules.push(item);
            }
            "分时段管控计划已保存"
        }
        "delete_schedule" => {
            let id = extract_json_string(&body, "id").unwrap_or_default();
            if id.is_empty() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing id", req_id);
            }
            cfg.schedules.retain(|x| x.id != id);
            "分时段管控计划已删除"
        }
        "apply" => "流控与时段规则已重新应用",
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "unsupported action for /api/traffic/ikuai",
                req_id,
            );
        }
    };

    let has_cl = cfg.conn_limits.iter().any(|c| c.enabled);
    let force_modprobe = matches!(action.as_str(), "apply" | "save_conn_limit");
    let connlimit_ready = check_connlimit_kmod(sysroot, has_cl, force_modprobe);
    let dt = LocalDateTime::from_unix(realtime_sec(), read_tz_offset_sec(sysroot));
    let mac_addrs = read_lan_mac_addrs(sysroot);

    // Apply nftables rules BEFORE saving config on live so failed apply never persists broken state.
    let force_nft = action == "apply";
    let (applied, generated_active) =
        match apply_rules_locked(sysroot, &cfg, &oaf, connlimit_ready, dt, &mac_addrs, force_nft) {
            Ok((live, active)) => {
                if live {
                    let fp = compute_active_schedule_fingerprint(
                        sysroot,
                        &cfg.schedules,
                        &cfg.app_policies,
                        dt,
                        &mac_addrs,
                        connlimit_ready,
                    );
                    LAST_ACTIVE_SCHED_FP.store(fp, Ordering::Relaxed);
                }
                (live, active)
            }
            Err(e) => return HttpResponse::error_json(500, "APPLY_ERROR", &e, req_id),
        };

    if action != "apply" {
        if let Err(e) = save_config(sysroot, &cfg) {
            return HttpResponse::error_json(500, "PERSIST_ERROR", &e, req_id);
        }
    }

    // Sync kernel DPI L7 policies AFTER persisting `/etc/ferro/ikuai-ctrl.json` so
    // `sqm-npu-ctl` reads the newly saved `app_policies`, and re-flush NPU HW offloaded flows
    // if any L7 block/limit rule is active. Global `"all"` `oaf:*` blocks require full
    // `sqm-npu-ctl apply` to rebuild/flush `inet zte_sqm` (`zte_app_block4/6` + `blocked_ports`)
    // and `zte-sqm-sets.conf`.
    let cur_global_oaf_blocks = active_global_oaf_blocks(&cfg);
    let global_oaf_block_rebuild = cur_global_oaf_blocks != prev_global_oaf_blocks
        || (action == "apply" && !cur_global_oaf_blocks.is_empty());
    let kernel_dpi_synced = sync_kernel_dpi_live(
        sysroot,
        &cfg,
        matches!(
            action.as_str(),
            "apply"
                | "save_app_policy"
                | "save_app_policies"
                | "delete_app_policy"
                | "delete_app_policies"
        ),
        global_oaf_block_rebuild,
    );
    if kernel_dpi_synced
        && cfg
            .app_policies
            .iter()
            .any(|p| p.enabled && matches!(p.action.as_str(), "block" | "limit"))
    {
        flush_npu_offload_only();
    }

    let nft_active = if sysroot.is_none() {
        check_nft_active(sysroot)
    } else {
        generated_active
    };
    let json = render_ikuai_json(
        &cfg,
        &oaf,
        connlimit_ready,
        nft_active,
        kernel_dpi_synced,
        dt,
        Some(applied),
        Some(msg),
        saved_count,
    );
    HttpResponse::json(200, json)
}

fn apply_rules_locked(
    sysroot: Option<&Path>,
    cfg: &IkuaiCtrlConfig,
    oaf: &OafAppIndex,
    connlimit_ready: bool,
    dt: LocalDateTime,
    mac_addrs: &BTreeMap<String, LanClientAddrs>,
    force_nft: bool,
) -> Result<(bool, bool), String> {
    let (nft_script, dnsmasq_conf, has_route_wan) =
        build_ikuai_artifacts_inner(sysroot, cfg, oaf, connlimit_ready, dt, mac_addrs);
    let has_active_table = nft_script.contains("table inet ferro_ikuai {");

    // Clean up legacy `/etc/ipsec-gw/dnsmasq.d/90-ferro-ikuai-apps.conf` to avoid duplicates.
    let legacy_dns_path = resolve_in_sysroot(sysroot, LEGACY_IKUAI_DNSMASQ_REL_PATH);
    let legacy_removed = legacy_dns_path.exists() && fs::remove_file(&legacy_dns_path).is_ok();

    let confdir_added = if !dnsmasq_conf.is_empty() {
        ensure_dnsmasq_conf_dir(sysroot)?
    } else {
        false
    };

    let dns_path = resolve_in_sysroot(sysroot, IKUAI_DNSMASQ_REL_PATH);
    let prev_dns_existed = dns_path.exists();
    let prev_dns = fs::read_to_string(&dns_path).unwrap_or_default();
    let dns_changed = prev_dns != dnsmasq_conf;
    let dns_newly_created = !prev_dns_existed && !dnsmasq_conf.is_empty();
    if dns_changed {
        if dnsmasq_conf.is_empty() {
            if prev_dns_existed {
                let _ = fs::remove_file(&dns_path);
            }
        } else {
            if let Some(parent) = dns_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
            write_file_atomic(&dns_path, &dnsmasq_conf)?;
        }
    }

    if sysroot.is_some() {
        return Ok((false, has_active_table));
    }

    // Ensure per-WAN policy routing tables (`201..=208` + `ip rule fwmark 0x11..0x18/0xff`)
    // exist whenever any `route_wan` L7 policy is active, even if global Multi-WAN is off.
    if has_route_wan {
        ensure_wan_tables(None)?;
    }

    // Avoid gratuitous `delete table inet ferro_ikuai` when both the rendered nft script
    // and dnsmasq nftset mappings are identical (preserving counters and nftsets);
    // force re-apply when domain mappings change so stale `app_dom_*` entries are flushed.
    let table_active = check_nft_active(None);
    let should_apply_nft = {
        let prev = LAST_APPLIED_NFT_SCRIPT.lock().unwrap_or_else(|e| e.into_inner());
        should_reapply_nft(
            prev.as_ref(),
            &nft_script,
            &dnsmasq_conf,
            has_active_table,
            table_active,
            force_nft,
        )
    };

    if should_apply_nft {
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
        *LAST_APPLIED_NFT_SCRIPT.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((nft_script.clone(), dnsmasq_conf.clone()));
    }

    // Tear down existing HW-offloaded / conntrack sessions when block rules become active.
    let (block_fp, blocked_ips, has_any_block) =
        collect_active_block_targets(sysroot, cfg, oaf, dt, mac_addrs);
    let prev_block_fp = LAST_ACTIVE_BLOCK_FP.load(Ordering::Relaxed);
    if has_any_block {
        if block_fp != prev_block_fp || force_nft {
            flush_flows_for_block(&blocked_ips);
            LAST_ACTIVE_BLOCK_FP.store(block_fp, Ordering::Relaxed);
        }
    } else if prev_block_fp != 0 {
        LAST_ACTIVE_BLOCK_FP.store(0, Ordering::Relaxed);
    }

    if dns_newly_created || dns_changed || confdir_added || legacy_removed {
        restart_dnsmasq_live();
    }
    Ok((true, has_active_table))
}

fn should_reapply_nft(
    prev: Option<&(String, String)>,
    nft_script: &str,
    dnsmasq_conf: &str,
    has_active_table: bool,
    table_active: bool,
    force_nft: bool,
) -> bool {
    if force_nft || (!has_active_table && table_active) {
        return true;
    }
    let unchanged = prev.is_some_and(|(s, d)| s == nft_script && d == dnsmasq_conf)
        && (!has_active_table || table_active);
    !unchanged
}

fn collect_active_block_targets(
    sysroot: Option<&Path>,
    cfg: &IkuaiCtrlConfig,
    oaf: &OafAppIndex,
    dt: LocalDateTime,
    mac_addrs: &BTreeMap<String, LanClientAddrs>,
) -> (u64, Vec<String>, bool) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *h ^= 0xFF;
        *h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    let mut has_any = false;
    let mut ips: BTreeSet<String> = BTreeSet::new();

    for sc in &cfg.schedules {
        if sc.action != "block" || !is_schedule_active(sc, dt) {
            continue;
        }
        match resolve_schedule_targets(sysroot, sc) {
            ScheduleTargets::All => {
                has_any = true;
                mix(&mut h, sc.id.as_bytes());
                mix(&mut h, b"ALL");
            }
            ScheduleTargets::Macs(macs) if !macs.is_empty() => {
                has_any = true;
                mix(&mut h, sc.id.as_bytes());
                for mac in macs {
                    mix(&mut h, mac.as_bytes());
                    if let Some(addrs) = mac_addrs.get(&mac) {
                        for ip in addrs.ipv4.iter().chain(addrs.ipv6.iter()) {
                            mix(&mut h, ip.as_bytes());
                            if ips.len() < 32 {
                                ips.insert(ip.clone());
                            }
                        }
                    }
                }
            }
            ScheduleTargets::Macs(_) => {}
        }
    }

    for pol in &cfg.app_policies {
        if !pol.enabled || !matches!(pol.action.as_str(), "block" | "limit") {
            continue;
        }
        let (domains, cidrs, ports) = resolve_app_matchers(&pol.app_id, &cfg.custom_apps, oaf);
        if domains.is_empty()
            && cidrs.is_empty()
            && ports.is_empty()
            && !pol.app_id.starts_with("oaf:")
        {
            continue;
        }
        has_any = true;
        mix(&mut h, pol.id.as_bytes());
        mix(&mut h, pol.app_id.as_bytes());
        mix(&mut h, pol.target_mac.as_bytes());
        mix(&mut h, pol.action.as_bytes());
        mix(&mut h, &pol.rate_mbps.to_le_bytes());
        // Do NOT add per-app block/limit client IPs to IP-wide `conntrack -D -s/-d <ip>` flush list,
        // so unrelated sessions on that client stay alive.
    }

    (if has_any { h } else { 0 }, ips.into_iter().collect(), has_any)
}

fn flush_npu_offload_only() {
    let flush_path = Path::new("/sys/kernel/debug/zx279133-np/flush_wanid");
    if flush_path.exists() {
        let _ = fs::write(flush_path, "all\n");
    }
}

fn flush_flows_for_block(blocked_ips: &[String]) {
    flush_npu_offload_only();
    for ip in blocked_ips.iter().take(32) {
        let _ = run_cmd_capture_timeout("conntrack", &["-D", "-s", ip], 1500);
        let _ = run_cmd_capture_timeout("conntrack", &["-D", "-d", ip], 1500);
    }
}

fn is_sqm_smart_dpi_enabled(sysroot: Option<&Path>) -> bool {
    let sqm_path = resolve_in_sysroot(sysroot, "/etc/config/sqm-npu");
    if !sqm_path.exists() {
        return false;
    }
    let secs = parse_uci_file(&sqm_path);
    let wan = secs
        .iter()
        .find(|s| s.stype == "wan" && s.name == "wan")
        .or_else(|| secs.iter().find(|s| s.stype == "wan"));
    let Some(w) = wan else {
        return false;
    };
    w.opt_bool("enabled", false)
        && !w
            .opt("profile")
            .unwrap_or("smart")
            .eq_ignore_ascii_case("balanced")
}

fn active_global_oaf_blocks(cfg: &IkuaiCtrlConfig) -> BTreeSet<String> {
    cfg.app_policies
        .iter()
        .filter(|p| {
            p.enabled
                && p.target_mac == "all"
                && p.action == "block"
                && p.app_id.starts_with("oaf:")
        })
        .map(|p| p.app_id.clone())
        .collect()
}

/// Sync `/etc/ferro/ikuai-ctrl.json` `oaf:<id>` policies into kernel DPI (`nf_sqm`) on live hardware.
/// Never fails the caller POST if `sqm-npu` is disabled; returns accurate `kernel_dpi_synced`.
fn sync_kernel_dpi_live(
    sysroot: Option<&Path>,
    cfg: &IkuaiCtrlConfig,
    force: bool,
    rebuild_global_blocks: bool,
) -> bool {
    if sysroot.is_some() {
        return false;
    }
    let ctl_path = Path::new("/usr/sbin/sqm-npu-ctl");
    if !ctl_path.exists() {
        KERNEL_DPI_PREV_SYNCED.store(false, Ordering::Relaxed);
        return false;
    }
    let smart_enabled = is_sqm_smart_dpi_enabled(None);
    let has_oaf_pols = !cfg.app_policies.is_empty();
    let prev_synced = KERNEL_DPI_PREV_SYNCED.load(Ordering::Relaxed);
    if !has_oaf_pols && !prev_synced && !force && !rebuild_global_blocks {
        return smart_enabled;
    }
    let cmd_ok = if smart_enabled && rebuild_global_blocks {
        matches!(
            run_cmd_capture_timeout("/usr/sbin/sqm-npu-ctl", &["apply"], 6000),
            Ok((0, _, _))
        )
    } else {
        matches!(
            run_cmd_capture_timeout(
                "/usr/sbin/sqm-npu-ctl",
                &["sync-mac-policy", "--force"],
                4000,
            ),
            Ok((0, _, _))
        )
    };
    KERNEL_DPI_PREV_SYNCED.store(has_oaf_pols && cmd_ok, Ordering::Relaxed);
    smart_enabled && cmd_ok
}

/// Resolve member MACs for a client group from `<sysroot>/etc/ferro/client-meta.json`
/// (with fallback to `<sysroot>/etc/config/sqm-npu` `config client_group`).
/// Returns `Some(macs)` when the group exists (possibly empty!) or `None` when not found.
fn resolve_client_group_macs(
    sysroot: Option<&Path>,
    group_id: &str,
    group_name: &str,
) -> Option<Vec<String>> {
    let gid = group_id.trim();
    let gname = group_name.trim();
    if gid.is_empty() && gname.is_empty() {
        return None;
    }

    let meta_path = resolve_in_sysroot(sysroot, CLIENT_META_REL_PATH);
    if let Ok(raw) = fs::read_to_string(&meta_path) {
        if let Some(arr_body) = find_json_array_body(&raw, "groups") {
            for obj in split_json_array_objects(arr_body) {
                let id = extract_json_string(obj, "id").unwrap_or_default();
                let name = extract_json_string(obj, "name").unwrap_or_default();
                let matched = (!gid.is_empty() && id.trim() == gid)
                    || (!gname.is_empty() && (name.trim() == gname || id.trim() == gname));
                if matched {
                    let mut macs = BTreeSet::new();
                    if let Some(m_body) = find_json_array_body(obj, "members") {
                        for tok in m_body.split(',') {
                            let t = tok.trim().trim_matches('"');
                            if let Some(mb) = parse_mac_str(t) {
                                if mb != [0u8; 6] {
                                    macs.insert(format_mac_str(&mb));
                                }
                            }
                        }
                    }
                    return Some(macs.into_iter().collect());
                }
            }
        }
    }

    // Legacy fallback: /etc/config/sqm-npu `config client_group`
    let sqm_path = resolve_in_sysroot(sysroot, "/etc/config/sqm-npu");
    if sqm_path.exists() {
        for sec in parse_uci_file(&sqm_path) {
            if sec.stype != "client_group" {
                continue;
            }
            let lbl = sec.opt("label").unwrap_or("");
            let matched = (!gid.is_empty() && sec.name == gid)
                || (!gname.is_empty() && (sec.name == gname || lbl == gname));
            if matched {
                let mut macs = BTreeSet::new();
                if let Some(list) = sec.lists.get("mac") {
                    for m in list {
                        if let Some(mb) = parse_mac_str(m) {
                            if mb != [0u8; 6] {
                                macs.insert(format_mac_str(&mb));
                            }
                        }
                    }
                }
                return Some(macs.into_iter().collect());
            }
        }
    }

    None
}

/// Resolve effective target MACs for a `TimeSchedule` at compile time.
/// Defense-in-depth: NEVER falls back to `ScheduleTargets::All` when a group is set, empty, or missing!
fn resolve_schedule_targets(sysroot: Option<&Path>, sc: &TimeSchedule) -> ScheduleTargets {
    let has_group = !sc.group_id.trim().is_empty() || !sc.group_name.trim().is_empty();
    if has_group {
        if let Some(members) = resolve_client_group_macs(sysroot, &sc.group_id, &sc.group_name) {
            return ScheduleTargets::Macs(members);
        }
        if !sc.target_macs.is_empty() {
            return ScheduleTargets::Macs(sc.target_macs.clone());
        }
        if !sc.target_mac.is_empty() && sc.target_mac != "all" {
            return ScheduleTargets::Macs(vec![sc.target_mac.clone()]);
        }
        // Empty or missing group -> emit ZERO rules rather than causing a full-house outage!
        return ScheduleTargets::Macs(Vec::new());
    }
    if !sc.target_macs.is_empty() {
        return ScheduleTargets::Macs(sc.target_macs.clone());
    }
    if sc.target_mac == "all" {
        return ScheduleTargets::All;
    }
    if !sc.target_mac.is_empty() {
        return ScheduleTargets::Macs(vec![sc.target_mac.clone()]);
    }
    ScheduleTargets::Macs(Vec::new())
}

fn format_port_range(lo: u16, hi: u16) -> String {
    if lo == hi {
        format!("{lo}")
    } else {
        format!("{lo}-{hi}")
    }
}

fn emit_port_rules(
    dst_chain: &mut Vec<String>,
    prefix: &str,
    ps: PortSpec,
    reverse: bool,
    action_expr: &str,
) {
    let protos: &[&str] = match ps.proto {
        PortProto::Tcp => &["tcp"],
        PortProto::Udp => &["udp"],
        PortProto::Both => &["tcp", "udp"],
    };
    let has_sp = ps.sp_lo >= 1 && ps.sp_hi >= ps.sp_lo;
    let dp_str = format_port_range(ps.lo, ps.hi);
    let sp_str = if has_sp {
        format_port_range(ps.sp_lo, ps.sp_hi)
    } else {
        String::new()
    };
    for &p in protos {
        if reverse {
            if has_sp {
                dst_chain.push(format!(
                    "{prefix}{p} sport {dp_str} {p} dport {sp_str} {action_expr}"
                ));
            } else {
                dst_chain.push(format!("{prefix}{p} sport {dp_str} {action_expr}"));
            }
        } else if has_sp {
            dst_chain.push(format!(
                "{prefix}{p} sport {sp_str} {p} dport {dp_str} {action_expr}"
            ));
        } else {
            dst_chain.push(format!("{prefix}{p} dport {dp_str} {action_expr}"));
        }
    }
}

#[cfg(test)]
fn build_ikuai_artifacts(
    sysroot: Option<&Path>,
    cfg: &IkuaiCtrlConfig,
    oaf: &OafAppIndex,
    connlimit_ready: bool,
    dt: LocalDateTime,
    mac_addrs: &BTreeMap<String, LanClientAddrs>,
) -> (String, String) {
    let (nft, dns, _) =
        build_ikuai_artifacts_inner(sysroot, cfg, oaf, connlimit_ready, dt, mac_addrs);
    (nft, dns)
}

/// Pure deterministic generator for `inet ferro_ikuai` nftables script & dnsmasq nftset config.
fn build_ikuai_artifacts_inner(
    sysroot: Option<&Path>,
    cfg: &IkuaiCtrlConfig,
    oaf: &OafAppIndex,
    connlimit_ready: bool,
    dt: LocalDateTime,
    mac_addrs: &BTreeMap<String, LanClientAddrs>,
) -> (String, String, bool) {
    let mut set_defs: Vec<String> = Vec::new();
    let mut dns_lines: Vec<String> = Vec::new();
    let mut prerouting_rules: Vec<String> = Vec::new();
    let mut forward_rules: Vec<String> = Vec::new();
    let mut declared_sets: BTreeSet<String> = BTreeSet::new();
    let mut has_route_wan = false;

    // 1. Per-client max connection limits (only when nft_connlimit kernel module is ready)
    if connlimit_ready {
        for cl in &cfg.conn_limits {
            if !cl.enabled || cl.max_conns == 0 {
                continue;
            }
            if !cl.mac.is_empty() {
                forward_rules.push(format!(
                    "ether saddr {} ct state new ct count over {} drop",
                    cl.mac, cl.max_conns
                ));
            } else if !cl.ip.is_empty() {
                forward_rules.push(format!(
                    "ip saddr {} ct state new ct count over {} drop",
                    cl.ip, cl.max_conns
                ));
            }
        }
    }

    // 2. Active scheduled time-window controls (block / limit) with safe group expansion & IPv6
    for sc in &cfg.schedules {
        if !is_schedule_active(sc, dt) {
            continue;
        }
        let targets = resolve_schedule_targets(sysroot, sc);
        if sc.action == "block" {
            match targets {
                ScheduleTargets::All => {
                    forward_rules.push("drop".to_string());
                }
                ScheduleTargets::Macs(macs) => {
                    for mac in macs {
                        // Block both upload & L2/L3 download across IPv4 and IPv6
                        forward_rules.push(format!("ether saddr {mac} drop"));
                        forward_rules.push(format!("ether daddr {mac} drop"));
                        if let Some(addrs) = mac_addrs.get(&mac) {
                            for ip4 in &addrs.ipv4 {
                                forward_rules.push(format!("ip daddr {ip4} drop"));
                            }
                            for ip6 in &addrs.ipv6 {
                                forward_rules.push(format!("ip6 daddr {ip6} drop"));
                            }
                        }
                    }
                }
            }
        } else if sc.action == "limit" {
            let deny_offload = sc.up_mbps > 0 || sc.down_mbps > 0;
            if sc.up_mbps > 0 {
                let act = format_nft_limit_action(sc.up_mbps);
                match &targets {
                    ScheduleTargets::All => {
                        forward_rules.push(format!("iifname \"br-lan\" {act}"));
                    }
                    ScheduleTargets::Macs(macs) => {
                        for mac in macs {
                            forward_rules.push(format!("ether saddr {mac} {act}"));
                        }
                    }
                }
            } else if deny_offload {
                // Mark opposite direction to prevent bidirectional flow_offload_add bypass
                // without applying rate-limiting to the unlimited direction.
                let mark_only = format_nft_deny_offload_action();
                match &targets {
                    ScheduleTargets::All => {
                        forward_rules.push(format!("iifname \"br-lan\" {mark_only}"));
                    }
                    ScheduleTargets::Macs(macs) => {
                        for mac in macs {
                            forward_rules.push(format!("ether saddr {mac} {mark_only}"));
                        }
                    }
                }
            }
            if sc.down_mbps > 0 {
                let act = format_nft_limit_action(sc.down_mbps);
                match &targets {
                    ScheduleTargets::All => {
                        forward_rules.push(format!("oifname \"br-lan\" {act}"));
                    }
                    ScheduleTargets::Macs(macs) => {
                        for mac in macs {
                            // Download rate limit: match IPv4/IPv6 destination addresses when known.
                            // NEVER fall back to `ether saddr` limit (which would throttle upload!).
                            if let Some(addrs) = mac_addrs.get(mac) {
                                for ip4 in &addrs.ipv4 {
                                    forward_rules.push(format!("ip daddr {ip4} {act}"));
                                }
                                for ip6 in &addrs.ipv6 {
                                    forward_rules.push(format!("ip6 daddr {ip6} {act}"));
                                }
                            }
                        }
                    }
                }
            } else if deny_offload {
                // Mark opposite direction to prevent bidirectional flow_offload_add bypass
                // without applying rate-limiting to the unlimited direction.
                let mark_only = format_nft_deny_offload_action();
                match &targets {
                    ScheduleTargets::All => {
                        forward_rules.push(format!("oifname \"br-lan\" {mark_only}"));
                    }
                    ScheduleTargets::Macs(macs) => {
                        for mac in macs {
                            forward_rules.push(format!("ether daddr {mac} {mark_only}"));
                            if let Some(addrs) = mac_addrs.get(mac) {
                                for ip4 in &addrs.ipv4 {
                                    forward_rules.push(format!("ip daddr {ip4} {mark_only}"));
                                }
                                for ip6 in &addrs.ipv6 {
                                    forward_rules.push(format!("ip6 daddr {ip6} {mark_only}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. L7 App Policies (matching custom_apps + built-in ZOAF v2 oaf.db apps)
    for pol in &cfg.app_policies {
        if !pol.enabled {
            continue;
        }
        let route_wan_mark = if pol.action == "route_wan" {
            match wan_mark_for_iface(sysroot, &pol.wan_iface) {
                Some(m) => Some(m),
                None => continue,
            }
        } else if matches!(pol.action.as_str(), "block" | "limit") {
            None
        } else {
            continue;
        };

        let (domains, cidrs, ports) = resolve_app_matchers(&pol.app_id, &cfg.custom_apps, oaf);
        if domains.is_empty() && cidrs.is_empty() && ports.is_empty() {
            continue;
        }
        let safe_app = sanitize_nft_ident(&pol.app_id);
        let set4_name = format!("app_dom_{safe_app}");
        let set6_name = format!("app_dom6_{safe_app}");

        let has_domains = !domains.is_empty();
        if has_domains && declared_sets.insert(set4_name.clone()) {
            set_defs.push(format!(
                "    set {set4_name} {{\n        type ipv4_addr\n        flags interval\n    }}\n"
            ));
            set_defs.push(format!(
                "    set {set6_name} {{\n        type ipv6_addr\n        flags interval\n    }}\n"
            ));
            for dom in &domains {
                dns_lines.push(format!(
                    "nftset=/{dom}/4#inet#ferro_ikuai#{set4_name},6#inet#ferro_ikuai#{set6_name}"
                ));
            }
        }

        let target_is_all = pol.target_mac == "all";
        let target_prefix = if target_is_all {
            String::new()
        } else {
            format!("ether saddr {} ", pol.target_mac)
        };

        match pol.action.as_str() {
            "block" => {
                // Upload direction (client -> app)
                if has_domains {
                    forward_rules.push(format!("{target_prefix}ip daddr @{set4_name} drop"));
                    forward_rules.push(format!("{target_prefix}ip6 daddr @{set6_name} drop"));
                }
                for cidr in &cidrs {
                    forward_rules.push(format!("{target_prefix}ip daddr {cidr} drop"));
                }
                for &ps in &ports {
                    emit_port_rules(&mut forward_rules, &target_prefix, ps, false, "drop");
                }
                // Return / Download direction (app -> client)
                if target_is_all {
                    if has_domains {
                        forward_rules.push(format!("ip saddr @{set4_name} drop"));
                        forward_rules.push(format!("ip6 saddr @{set6_name} drop"));
                    }
                    for cidr in &cidrs {
                        forward_rules.push(format!("ip saddr {cidr} drop"));
                    }
                    for &ps in &ports {
                        emit_port_rules(&mut forward_rules, "", ps, true, "drop");
                    }
                } else {
                    let addrs = mac_addrs.get(&pol.target_mac);
                    let has_v4 = addrs.is_some_and(|a| !a.ipv4.is_empty());
                    let has_v6 = addrs.is_some_and(|a| !a.ipv6.is_empty());
                    let pfx_dl = format!("ether daddr {} ", pol.target_mac);

                    if let Some(a) = addrs {
                        for ip4 in &a.ipv4 {
                            if has_domains {
                                forward_rules
                                    .push(format!("ip saddr @{set4_name} ip daddr {ip4} drop"));
                            }
                            for cidr in &cidrs {
                                forward_rules.push(format!("ip saddr {cidr} ip daddr {ip4} drop"));
                            }
                            let pfx4 = format!("ip daddr {ip4} ");
                            for &ps in &ports {
                                emit_port_rules(&mut forward_rules, &pfx4, ps, true, "drop");
                            }
                        }
                        for ip6 in &a.ipv6 {
                            if has_domains {
                                forward_rules
                                    .push(format!("ip6 saddr @{set6_name} ip6 daddr {ip6} drop"));
                            }
                            let pfx6 = format!("ip6 daddr {ip6} ");
                            for &ps in &ports {
                                emit_port_rules(&mut forward_rules, &pfx6, ps, true, "drop");
                            }
                        }
                    }

                    if !has_v4 {
                        if has_domains {
                            forward_rules.push(format!("{pfx_dl}ip saddr @{set4_name} drop"));
                        }
                        for cidr in &cidrs {
                            forward_rules.push(format!("{pfx_dl}ip saddr {cidr} drop"));
                        }
                    }
                    if !has_v6 && has_domains {
                        forward_rules.push(format!("{pfx_dl}ip6 saddr @{set6_name} drop"));
                    }
                    if !has_v4 && !has_v6 {
                        for &ps in &ports {
                            emit_port_rules(&mut forward_rules, &pfx_dl, ps, true, "drop");
                        }
                    }
                }
            }
            "limit" => {
                let act = format_nft_limit_action(pol.rate_mbps.max(1));
                // Upload direction (client -> app)
                if has_domains {
                    forward_rules.push(format!("{target_prefix}ip daddr @{set4_name} {act}"));
                    forward_rules.push(format!("{target_prefix}ip6 daddr @{set6_name} {act}"));
                }
                for cidr in &cidrs {
                    forward_rules.push(format!("{target_prefix}ip daddr {cidr} {act}"));
                }
                for &ps in &ports {
                    emit_port_rules(&mut forward_rules, &target_prefix, ps, false, &act);
                }
                // Download direction (app -> client) — NEVER fall back to `ether saddr`!
                if target_is_all {
                    if has_domains {
                        forward_rules.push(format!("ip saddr @{set4_name} {act}"));
                        forward_rules.push(format!("ip6 saddr @{set6_name} {act}"));
                    }
                    for cidr in &cidrs {
                        forward_rules.push(format!("ip saddr {cidr} {act}"));
                    }
                    for &ps in &ports {
                        emit_port_rules(&mut forward_rules, "", ps, true, &act);
                    }
                } else if let Some(addrs) = mac_addrs.get(&pol.target_mac) {
                    for ip4 in &addrs.ipv4 {
                        let pfx4 = format!("ip daddr {ip4} ");
                        if has_domains {
                            forward_rules.push(format!("{pfx4}ip saddr @{set4_name} {act}"));
                        }
                        for cidr in &cidrs {
                            forward_rules.push(format!("{pfx4}ip saddr {cidr} {act}"));
                        }
                        for &ps in &ports {
                            emit_port_rules(&mut forward_rules, &pfx4, ps, true, &act);
                        }
                    }
                    for ip6 in &addrs.ipv6 {
                        let pfx6 = format!("ip6 daddr {ip6} ");
                        if has_domains {
                            forward_rules.push(format!("{pfx6}ip6 saddr @{set6_name} {act}"));
                        }
                        for &ps in &ports {
                            emit_port_rules(&mut forward_rules, &pfx6, ps, true, &act);
                        }
                    }
                } else {
                    let mark_only = format_nft_deny_offload_action();
                    let pfx_dl = format!("ether daddr {} ", pol.target_mac);
                    if has_domains {
                        forward_rules.push(format!("{pfx_dl}ip saddr @{set4_name} {mark_only}"));
                        forward_rules.push(format!("{pfx_dl}ip6 saddr @{set6_name} {mark_only}"));
                    }
                    for cidr in &cidrs {
                        forward_rules.push(format!("{pfx_dl}ip saddr {cidr} {mark_only}"));
                    }
                    for &ps in &ports {
                        emit_port_rules(&mut forward_rules, &pfx_dl, ps, true, &mark_only);
                    }
                }
            }
            "route_wan" => {
                let mark = route_wan_mark.expect("validated route_wan mark");
                has_route_wan = true;
                let action_expr = format_mwan_mark_set_expr(mark);
                if has_domains {
                    prerouting_rules
                        .push(format!("{target_prefix}ip daddr @{set4_name} {action_expr}"));
                }
                for cidr in &cidrs {
                    prerouting_rules.push(format!("{target_prefix}ip daddr {cidr} {action_expr}"));
                }
                for &ps in &ports {
                    emit_port_rules(&mut prerouting_rules, &target_prefix, ps, false, &action_expr);
                }
            }
            _ => continue,
        }
    }

    let dns_conf = if dns_lines.is_empty() {
        String::new()
    } else {
        dns_lines.sort();
        dns_lines.dedup();
        format!(
            "# Managed by FerroOS ikuai_ctrl (do not edit manually)\n{}\n",
            dns_lines.join("\n")
        )
    };

    if set_defs.is_empty() && prerouting_rules.is_empty() && forward_rules.is_empty() {
        return (
            "table inet ferro_ikuai\ndelete table inet ferro_ikuai\n".to_string(),
            dns_conf,
            has_route_wan,
        );
    }

    let mut nft = String::with_capacity(4096);
    nft.push_str("table inet ferro_ikuai\ndelete table inet ferro_ikuai\n");
    nft.push_str("table inet ferro_ikuai {\n");
    for sd in &set_defs {
        nft.push_str(sd);
    }
    if !prerouting_rules.is_empty() {
        nft.push_str("    chain prerouting {\n");
        nft.push_str("        type filter hook prerouting priority mangle - 5; policy accept;\n");
        nft.push_str("        meta nfproto != ipv4 return\n");
        nft.push_str("        ct direction reply return\n");
        for r in &prerouting_rules {
            nft.push_str("        ");
            nft.push_str(r);
            nft.push('\n');
        }
        nft.push_str("    }\n");
    }
    if !forward_rules.is_empty() {
        nft.push_str("    chain forward {\n");
        nft.push_str("        type filter hook forward priority filter - 10; policy accept;\n");
        for r in &forward_rules {
            nft.push_str("        ");
            nft.push_str(r);
            nft.push('\n');
        }
        nft.push_str("    }\n");
    }
    nft.push_str("}\n");

    (nft, dns_conf, has_route_wan)
}

/// Convert Mbps to exact nftables byte-rate string (`1 Mbps = 125 kbytes/second`, `8 Mbps = 1 mbytes/second`).
fn format_nft_rate_mbps(mbps: u32) -> String {
    let m = mbps.max(1);
    if m % 8 == 0 {
        format!("{} mbytes/second", m / 8)
    } else {
        format!("{} kbytes/second", (m as u64).saturating_mul(125))
    }
}

/// Set `META_FT_DENY_OFFLOAD` (`0x00100000`) without rate-limiting so opposite-direction
/// packets cannot enter bidirectional `flow_offload_add`.
fn format_nft_deny_offload_action() -> String {
    format!("meta mark set meta mark | 0x{META_FT_DENY_OFFLOAD:08x}")
}

/// Set `META_FT_DENY_OFFLOAD` (`0x00100000`) before applying rate limit + TCP-friendly burst.
fn format_nft_limit_action(mbps: u32) -> String {
    let m = mbps.max(1);
    let rate = format_nft_rate_mbps(m);
    let rate_kb = (m as u64).saturating_mul(125);
    let burst_kb = (rate_kb / 4).max(16);
    format!(
        "{} limit rate over {rate} burst {burst_kb} kbytes drop",
        format_nft_deny_offload_action()
    )
}

fn resolve_app_display_name(
    app_id: &str,
    custom_apps: &[CustomApp],
    oaf: &OafAppIndex,
) -> String {
    if let Some(ca) = custom_apps.iter().find(|c| c.id == app_id) {
        return ca.name.clone();
    }
    if let Some(ba) = oaf.builtin_apps.iter().find(|b| b.id == app_id) {
        return ba.name.clone();
    }
    app_id.to_string()
}

fn resolve_app_matchers(
    app_id: &str,
    custom_apps: &[CustomApp],
    oaf: &OafAppIndex,
) -> (Vec<String>, Vec<String>, Vec<PortSpec>) {
    if let Some(ca) = custom_apps.iter().find(|c| c.id == app_id && c.enabled) {
        let domains = ca
            .domains
            .split(',')
            .map(|d| d.trim().trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| is_valid_domain(d))
            .collect();
        let cidrs = ca
            .cidrs
            .split(',')
            .map(|c| c.trim().to_string())
            .filter(|c| is_valid_ipv4_or_cidr(c))
            .collect();
        let ports = parse_port_spec_list(&ca.ports).unwrap_or_default();
        return (domains, cidrs, ports);
    }

    let domains = oaf.domains_by_app.get(app_id).cloned().unwrap_or_default();
    let ports = oaf.ports_by_app.get(app_id).cloned().unwrap_or_default();
    (domains, Vec::new(), ports)
}

fn load_oaf_index(sysroot: Option<&Path>) -> OafAppIndex {
    let mut index = OafAppIndex::default();
    let db_path = resolve_in_sysroot(sysroot, ZTE_OAF_DB_DEFAULT_PATH);
    let Ok(bytes) = fs::read(&db_path) else {
        return index;
    };
    let Ok(db) = ZoafDb::from_bytes(&bytes) else {
        return index;
    };

    for meta in db.apps() {
        let id = format!("oaf:{}", meta.app_id);
        let name = db.str_at(meta.name).to_string();
        let category = oaf_cat_name(meta.cat_id).to_string();
        index.builtin_apps.push(BuiltinAppInfo { id, name, category });
    }
    index
        .builtin_apps
        .sort_by(|a, b| a.category.cmp(&b.category).then_with(|| a.name.cmp(&b.name)));

    for dom in db.domains() {
        if dom.app_id == 0 {
            continue;
        }
        let raw = db.str_at(dom.pattern);
        let clean = raw
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if !clean.contains('*') && is_valid_domain(&clean) {
            let key = format!("oaf:{}", dom.app_id);
            let list = index.domains_by_app.entry(key).or_default();
            if list.len() < 64 && !list.contains(&clean) {
                list.push(clean);
            }
        }
    }

    for sig in db.sigs() {
        if sig.app_id == 0 {
            continue;
        }
        let key = format!("oaf:{}", sig.app_id);
        let host_raw = db.str_at(sig.host);
        if !host_raw.is_empty() {
            let clean = host_raw
                .trim()
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if !clean.contains('*') && is_valid_domain(&clean) {
                let list = index.domains_by_app.entry(key.clone()).or_default();
                if list.len() < 64 && !list.contains(&clean) {
                    list.push(clean);
                }
            }
        }
        let dict_raw = db.str_at(sig.dict);
        let req_raw = db.str_at(sig.req);
        // Only compile pure L4 port signatures into nftables port rules!
        // Signatures with host/URI/payload predicates MUST NOT degrade to bare port 80/443 blocks.
        let is_pure_l4 =
            host_raw.is_empty() && dict_raw.is_empty() && req_raw.is_empty() && sig.pred_count == 0;
        let has_sp = sig.sp_lo >= 1 && sig.sp_hi >= sig.sp_lo;
        if is_pure_l4 && sig.dp_lo >= 1 && sig.dp_hi >= sig.dp_lo {
            // Reject overly broad catch-all destination port ranges when no source port constrains them.
            if !has_sp && (sig.dp_hi - sig.dp_lo) >= 10_000 {
                continue;
            }
            let proto = match sig.proto {
                6 => PortProto::Tcp,
                17 => PortProto::Udp,
                _ => PortProto::Both,
            };
            let ps = PortSpec {
                proto,
                sp_lo: if has_sp { sig.sp_lo } else { 0 },
                sp_hi: if has_sp { sig.sp_hi } else { 0 },
                lo: sig.dp_lo,
                hi: sig.dp_hi,
            };
            let plist = index.ports_by_app.entry(key).or_default();
            if plist.len() < 32 && !plist.contains(&ps) {
                plist.push(ps);
            }
        }
    }

    index
}

fn check_connlimit_kmod(
    sysroot: Option<&Path>,
    has_conn_limits: bool,
    force_immediate: bool,
) -> bool {
    let mod_dir = resolve_in_sysroot(sysroot, "/sys/module/nft_connlimit");
    if mod_dir.exists() {
        return true;
    }
    if sysroot.is_some() {
        return false;
    }
    if !has_conn_limits && !force_immediate {
        return false;
    }
    let now_ms = monotonic_ms();
    let prev = LAST_MODPROBE_ATTEMPT_MS.load(Ordering::Relaxed);
    if !force_immediate && prev != 0 && now_ms.saturating_sub(prev) < MODPROBE_RETRY_INTERVAL_MS {
        return false;
    }
    LAST_MODPROBE_ATTEMPT_MS.store(now_ms.max(1), Ordering::Relaxed);
    let _ = run_cmd_capture_timeout("modprobe", &["nft_connlimit"], 2000);
    mod_dir.exists()
}

fn check_nft_active(sysroot: Option<&Path>) -> bool {
    if sysroot.is_some() {
        return false;
    }
    matches!(
        run_cmd_capture_timeout("nft", &["list", "table", "inet", "ferro_ikuai"], 2000),
        Ok((0, ref out, _)) if out.contains("table inet ferro_ikuai")
    )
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

fn is_usable_client_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && (segs[0] & 0xffc0) != 0xfe80 // exclude fe80::/10 link-local
}

fn push_unique(list: &mut Vec<String>, val: String) {
    if !list.iter().any(|x| x == &val) && list.len() < 8 {
        list.push(val);
    }
}

fn read_lan_mac_addrs(sysroot: Option<&Path>) -> BTreeMap<String, LanClientAddrs> {
    let mut map: BTreeMap<String, LanClientAddrs> = BTreeMap::new();
    let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
    if let Ok(raw) = fs::read_to_string(&leases_path) {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() >= 3 {
                if let (Some(mb), Ok(_)) = (parse_mac_str(toks[1]), toks[2].parse::<Ipv4Addr>()) {
                    if mb != [0u8; 6] {
                        let entry = map.entry(format_mac_str(&mb)).or_default();
                        push_unique(&mut entry.ipv4, toks[2].to_string());
                    }
                }
            }
        }
    }
    let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
    if let Ok(raw) = fs::read_to_string(&arp_path) {
        for line in raw.lines().skip(1) {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() >= 4 {
                if let (Some(mb), Ok(_)) = (parse_mac_str(toks[3]), toks[0].parse::<Ipv4Addr>()) {
                    if mb != [0u8; 6] {
                        let entry = map.entry(format_mac_str(&mb)).or_default();
                        push_unique(&mut entry.ipv4, toks[0].to_string());
                    }
                }
            }
        }
    }
    // Live IPv4 + IPv6 neighbor discovery via rtnetlink
    for nb in fetch_ip_neighbors(sysroot) {
        if matches!(nb.state.as_str(), "FAILED" | "INCOMPLETE") {
            continue;
        }
        let Some(mb) = parse_mac_str(&nb.mac) else {
            continue;
        };
        if mb == [0u8; 6] {
            continue;
        }
        let mac = format_mac_str(&mb);
        if nb.family == "ipv6" {
            if let Ok(v6) = nb.ip.parse::<Ipv6Addr>() {
                if is_usable_client_ipv6(v6) {
                    let entry = map.entry(mac).or_default();
                    push_unique(&mut entry.ipv6, v6.to_string());
                }
            }
        } else if nb.ip.parse::<Ipv4Addr>().is_ok() {
            let entry = map.entry(mac).or_default();
            push_unique(&mut entry.ipv4, nb.ip);
        }
    }
    // Optional sysroot IPv6 neighbor fixture (`/tmp/ip6.neigh`: `<ipv6> dev <dev> lladdr <mac> <state>`)
    if sysroot.is_some() {
        let ip6_neigh_path = resolve_in_sysroot(sysroot, "/tmp/ip6.neigh");
        if let Ok(raw) = fs::read_to_string(&ip6_neigh_path) {
            for line in raw.lines() {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() >= 5 {
                    if let (Ok(v6), Some(pos)) = (
                        toks[0].parse::<Ipv6Addr>(),
                        toks.iter().position(|&t| t == "lladdr"),
                    ) {
                        if is_usable_client_ipv6(v6) {
                            if let Some(mb) = toks.get(pos + 1).and_then(|m| parse_mac_str(m)) {
                                if mb != [0u8; 6] {
                                    let entry = map.entry(format_mac_str(&mb)).or_default();
                                    push_unique(&mut entry.ipv6, v6.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    map
}

/// Evaluate whether a `TimeSchedule` is currently active at local date-time `dt`.
/// Handles both same-day windows (`08:00..18:00`) and overnight windows (`23:00..07:00`).
pub(crate) fn is_schedule_active(sc: &TimeSchedule, dt: LocalDateTime) -> bool {
    if !sc.enabled || sc.days.is_empty() {
        return false;
    }
    let Some(start_min) = parse_hhmm_minutes(&sc.start, false) else {
        return false;
    };
    let Some(end_min) = parse_hhmm_minutes(&sc.end, true) else {
        return false;
    };
    let cur_min = (dt.hour as u16) * 60 + (dt.minute as u16);
    let today = dt.weekday;
    let yesterday = if today == 1 { 7 } else { today - 1 };

    if start_min == end_min {
        sc.days.contains(&today)
    } else if start_min < end_min {
        sc.days.contains(&today) && cur_min >= start_min && cur_min < end_min
    } else {
        // Overnight window (e.g. 23:00 -> 07:00)
        (sc.days.contains(&today) && cur_min >= start_min)
            || (sc.days.contains(&yesterday) && cur_min < end_min)
    }
}

fn compute_active_schedule_fingerprint(
    sysroot: Option<&Path>,
    schedules: &[TimeSchedule],
    app_policies: &[AppPolicy],
    dt: LocalDateTime,
    mac_addrs: &BTreeMap<String, LanClientAddrs>,
    connlimit_ready: bool,
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= b as u64;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *h ^= 0xFF;
        *h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    mix(&mut h, &[if connlimit_ready { 1 } else { 0 }]);
    for sc in schedules {
        if is_schedule_active(sc, dt) {
            mix(&mut h, sc.id.as_bytes());
            match resolve_schedule_targets(sysroot, sc) {
                ScheduleTargets::All => mix(&mut h, b"ALL"),
                ScheduleTargets::Macs(macs) => {
                    for mac in macs {
                        mix(&mut h, mac.as_bytes());
                        if let Some(addrs) = mac_addrs.get(&mac) {
                            for ip4 in &addrs.ipv4 {
                                mix(&mut h, ip4.as_bytes());
                            }
                            for ip6 in &addrs.ipv6 {
                                mix(&mut h, ip6.as_bytes());
                            }
                        }
                    }
                }
            }
        }
    }
    for pol in app_policies {
        if pol.enabled && !pol.target_mac.is_empty() && pol.target_mac != "all" {
            mix(&mut h, pol.id.as_bytes());
            mix(&mut h, pol.target_mac.as_bytes());
            if let Some(addrs) = mac_addrs.get(&pol.target_mac) {
                for ip4 in &addrs.ipv4 {
                    mix(&mut h, ip4.as_bytes());
                }
                for ip6 in &addrs.ipv6 {
                    mix(&mut h, ip6.as_bytes());
                }
            }
        }
    }
    h
}

fn parse_hhmm_minutes(s: &str, allow_2400: bool) -> Option<u16> {
    let t = s.trim();
    let (h_s, m_s) = t.split_once(':')?;
    if h_s.len() != 2 || m_s.len() != 2 {
        return None;
    }
    let h: u16 = h_s.parse().ok()?;
    let m: u16 = m_s.parse().ok()?;
    if allow_2400 && h == 24 && m == 0 {
        return Some(1440);
    }
    if h <= 23 && m <= 59 {
        Some(h * 60 + m)
    } else {
        None
    }
}

fn parse_port_spec_list(raw: &str) -> Result<Vec<PortSpec>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for tok in trimmed.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let (proto, port_part) = if let Some((p, rest)) = t.split_once(':') {
            let pr = match p.trim().to_ascii_lowercase().as_str() {
                "tcp" => PortProto::Tcp,
                "udp" => PortProto::Udp,
                "both" | "tcp/udp" | "tcp_udp" | "any" => PortProto::Both,
                _ => return Err(format!("invalid port protocol '{p}'")),
            };
            (pr, rest.trim())
        } else {
            (PortProto::Both, t)
        };
        let (lo, hi) = if let Some((a, b)) = port_part.split_once('-') {
            let lo = a
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{t}'"))?;
            let hi = b
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{t}'"))?;
            (lo, hi)
        } else {
            let p = port_part
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{t}'"))?;
            (p, p)
        };
        if lo == 0 || hi < lo {
            return Err(format!("invalid port range '{t}'"));
        }
        out.push(PortSpec {
            proto,
            sp_lo: 0,
            sp_hi: 0,
            lo,
            hi,
        });
        if out.len() > 32 {
            return Err("too many port entries (max 32)".to_string());
        }
    }
    Ok(out)
}

fn normalize_mac_or_all(raw: &str, allow_all: bool) -> Result<String, String> {
    let t = raw.trim();
    if allow_all && (t.is_empty() || t.eq_ignore_ascii_case("all")) {
        return Ok("all".to_string());
    }
    let Some(mb) = parse_mac_str(t) else {
        return Err(format!("invalid MAC address '{t}'"));
    };
    if mb == [0u8; 6] {
        return Err("zero MAC address is not allowed".to_string());
    }
    Ok(format_mac_str(&mb))
}

fn parse_days_field(json: &str) -> Vec<u8> {
    let mut set = BTreeSet::new();
    if let Some(arr_body) = find_json_array_body(json, "days") {
        for tok in arr_body.split(',') {
            let t = tok.trim().trim_matches('"');
            if let Ok(d) = t.parse::<u8>() {
                if (1..=7).contains(&d) {
                    set.insert(d);
                }
            }
        }
    } else if let Some(s) = extract_json_string(json, "days") {
        for tok in s.split(',') {
            if let Ok(d) = tok.trim().parse::<u8>() {
                if (1..=7).contains(&d) {
                    set.insert(d);
                }
            }
        }
    }
    set.into_iter().collect()
}

fn parse_custom_app_input(json: &str) -> Result<CustomApp, String> {
    let raw_id = extract_json_string(json, "id").unwrap_or_default();
    let id = if raw_id.trim().is_empty() {
        format!("c_{}", &random_hex_token()[..8])
    } else {
        let t = raw_id.trim();
        if !is_valid_id(t) {
            return Err("invalid custom app id".to_string());
        }
        t.to_string()
    };
    let name = sanitize_label(&extract_json_string(json, "name").unwrap_or_default(), 64);
    if name.is_empty() {
        return Err("custom app name is required".to_string());
    }
    let category = {
        let c = sanitize_label(
            &extract_json_string(json, "category").unwrap_or_default(),
            32,
        );
        if c.is_empty() {
            "自定义应用".to_string()
        } else {
            c
        }
    };
    let ports = extract_json_string(json, "ports")
        .unwrap_or_default()
        .trim()
        .to_string();
    let domains = extract_json_string(json, "domains")
        .unwrap_or_default()
        .trim()
        .to_string();
    let cidrs = extract_json_string(json, "cidrs")
        .unwrap_or_default()
        .trim()
        .to_string();

    if ports.is_empty() && domains.is_empty() && cidrs.is_empty() {
        return Err("at least one of ports, domains, or cidrs is required".to_string());
    }
    if ports.len() > 512 || domains.len() > 1024 || cidrs.len() > 1024 {
        return Err("feature signature string too long".to_string());
    }
    let _ = parse_port_spec_list(&ports)?;
    if !domains.is_empty() {
        for d in domains.split(',') {
            let clean = d.trim().trim_start_matches("*.").trim_start_matches('.');
            if !is_valid_domain(clean) {
                return Err(format!("invalid domain '{clean}'"));
            }
        }
    }
    if !cidrs.is_empty() {
        for c in cidrs.split(',') {
            let t = c.trim();
            if !is_valid_ipv4_or_cidr(t) {
                return Err(format!("invalid CIDR '{t}'"));
            }
        }
    }
    let enabled = extract_json_bool(json, "enabled").unwrap_or(true);
    Ok(CustomApp {
        id,
        name,
        category,
        ports,
        domains,
        cidrs,
        enabled,
    })
}

fn is_valid_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 40
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
}

fn parse_app_policy_common_fields(
    json: &str,
) -> Result<(String, String, u32, String, bool), String> {
    let target_mac = normalize_mac_or_all(
        &extract_json_string(json, "target_mac").unwrap_or_else(|| "all".to_string()),
        true,
    )?;

    let raw_act = extract_json_string(json, "policy_action")
        .or_else(|| extract_json_string(json, "rule_action"))
        .or_else(|| {
            extract_json_string(json, "action")
                .filter(|a| !matches!(a.as_str(), "save_app_policy" | "save_app_policies"))
        })
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !matches!(raw_act.as_str(), "block" | "limit" | "route_wan") {
        return Err("policy_action must be block, limit, or route_wan".to_string());
    }

    let mut rate_mbps = extract_json_u64(json, "rate_mbps").unwrap_or(0) as u32;
    if raw_act == "limit" && rate_mbps == 0 {
        if let Some(kbps) = extract_json_u64(json, "rate_kbps").filter(|&k| k > 0) {
            rate_mbps = ((kbps + 999) / 1000).clamp(1, 10_000) as u32;
        }
    }
    if raw_act == "limit" && (rate_mbps == 0 || rate_mbps > 10_000) {
        return Err("rate_mbps must be 1..=10000 for limit policy".to_string());
    }
    let wan_iface = extract_json_string(json, "wan_iface")
        .unwrap_or_default()
        .trim()
        .to_string();
    if raw_act == "route_wan" && !is_valid_iface_name(&wan_iface) {
        return Err("valid wan_iface is required for route_wan policy".to_string());
    }
    if !wan_iface.is_empty() && !is_valid_iface_name(&wan_iface) {
        return Err("invalid wan_iface".to_string());
    }
    let enabled = extract_json_bool(json, "enabled").unwrap_or(true);
    Ok((
        target_mac,
        raw_act,
        rate_mbps.min(10_000),
        wan_iface,
        enabled,
    ))
}

fn parse_app_ids_array(json: &str) -> Result<Vec<String>, String> {
    let Some(arr_body) = find_json_array_body(json, "app_ids") else {
        return Err("app_ids array is required".to_string());
    };
    let mut out = Vec::new();
    for tok in arr_body.split(',') {
        let t = tok.trim().trim_matches('"').trim();
        if t.is_empty() {
            continue;
        }
        if !is_valid_app_id(t) {
            return Err(format!("invalid app_id '{t}'"));
        }
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
            if out.len() > MAX_BATCH_APP_IDS {
                return Err(format!(
                    "app_ids count exceeds batch limit (max {MAX_BATCH_APP_IDS})"
                ));
            }
        }
    }
    if out.is_empty() {
        return Err("app_ids must contain at least one valid app_id".to_string());
    }
    Ok(out)
}

fn parse_ids_array(json: &str, field: &str) -> Result<Vec<String>, String> {
    let Some(arr_body) = find_json_array_body(json, field) else {
        return Err(format!("{field} array is required"));
    };
    let mut out = Vec::new();
    for tok in arr_body.split(',') {
        let t = tok.trim().trim_matches('"').trim();
        if t.is_empty() {
            continue;
        }
        if !is_valid_id(t) {
            return Err(format!("invalid id '{t}'"));
        }
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
            if out.len() > MAX_APP_POLICIES {
                return Err(format!("too many ids (max {MAX_APP_POLICIES})"));
            }
        }
    }
    if out.is_empty() {
        return Err(format!("{field} must contain at least one id"));
    }
    Ok(out)
}

fn next_unique_policy_id(existing: &[AppPolicy]) -> String {
    for attempt in 0..16u32 {
        let cand = if attempt == 0 {
            format!("p_{}", &random_hex_token()[..8])
        } else {
            format!("p_{}_{attempt}", &random_hex_token()[..8])
        };
        if !existing.iter().any(|x| x.id == cand) {
            return cand;
        }
    }
    format!("p_{}", random_hex_token())
}

fn upsert_batch_app_policies(
    json: &str,
    cfg: &mut IkuaiCtrlConfig,
    oaf: &OafAppIndex,
) -> Result<usize, String> {
    let app_ids = parse_app_ids_array(json)?;
    let (target_mac, act, rate_mbps, wan_iface, enabled) = parse_app_policy_common_fields(json)?;
    let has_custom_placeholder = cfg.custom_apps.iter().any(|c| c.id == "custom");
    let mut needed_new = 0usize;
    for aid in &app_ids {
        if aid == "custom" && !has_custom_placeholder {
            return Err("请先新增自定义应用特征或选择有效的内置应用".to_string());
        }
        if !cfg
            .app_policies
            .iter()
            .any(|x| x.target_mac == target_mac && &x.app_id == aid)
        {
            needed_new += 1;
        }
    }
    if cfg.app_policies.len() + needed_new > MAX_APP_POLICIES {
        return Err(format!(
            "app_policies limit reached (max {MAX_APP_POLICIES})"
        ));
    }

    for aid in &app_ids {
        let app_name = resolve_app_display_name(aid, &cfg.custom_apps, oaf);
        if let Some(pos) = cfg
            .app_policies
            .iter()
            .position(|x| x.target_mac == target_mac && &x.app_id == aid)
        {
            cfg.app_policies[pos].app_name = app_name;
            cfg.app_policies[pos].action = act.clone();
            cfg.app_policies[pos].rate_mbps = rate_mbps;
            cfg.app_policies[pos].wan_iface = wan_iface.clone();
            cfg.app_policies[pos].enabled = enabled;
        } else {
            let id = next_unique_policy_id(&cfg.app_policies);
            cfg.app_policies.push(AppPolicy {
                id,
                app_id: aid.clone(),
                app_name,
                target_mac: target_mac.clone(),
                action: act.clone(),
                rate_mbps,
                wan_iface: wan_iface.clone(),
                enabled,
            });
        }
    }
    Ok(app_ids.len())
}

fn parse_app_policy_input(json: &str) -> Result<AppPolicy, String> {
    let raw_id = extract_json_string(json, "id").unwrap_or_default();
    let id = if raw_id.trim().is_empty() {
        format!("p_{}", &random_hex_token()[..8])
    } else {
        let t = raw_id.trim();
        if !is_valid_id(t) {
            return Err("invalid app policy id".to_string());
        }
        t.to_string()
    };
    let app_id = extract_json_string(json, "app_id")
        .unwrap_or_default()
        .trim()
        .to_string();
    if !is_valid_app_id(&app_id) {
        return Err("invalid app_id".to_string());
    }
    let app_name = sanitize_label(
        &extract_json_string(json, "app_name").unwrap_or_default(),
        64,
    );
    let (target_mac, raw_act, rate_mbps, wan_iface, enabled) =
        parse_app_policy_common_fields(json)?;
    Ok(AppPolicy {
        id,
        app_id,
        app_name,
        target_mac,
        action: raw_act,
        rate_mbps,
        wan_iface,
        enabled,
    })
}

fn parse_conn_limit_input(json: &str) -> Result<ConnLimit, String> {
    let raw_id = extract_json_string(json, "id").unwrap_or_default();
    let id = if raw_id.trim().is_empty() {
        format!("cl_{}", &random_hex_token()[..8])
    } else {
        let t = raw_id.trim();
        if !is_valid_id(t) {
            return Err("invalid conn_limit id".to_string());
        }
        t.to_string()
    };
    let mac_raw = extract_json_string(json, "mac").unwrap_or_default();
    let mac = if mac_raw.trim().is_empty() {
        String::new()
    } else {
        normalize_mac_or_all(&mac_raw, false)?
    };
    let ip_raw = extract_json_string(json, "ip").unwrap_or_default();
    let ip = ip_raw.trim().to_string();
    if !ip.is_empty() && ip.parse::<Ipv4Addr>().is_err() {
        return Err(format!("invalid IPv4 address '{ip}'"));
    }
    if mac.is_empty() && ip.is_empty() {
        return Err("either mac or ip must be provided for conn_limit".to_string());
    }
    let hostname = sanitize_label(
        &extract_json_string(json, "hostname").unwrap_or_default(),
        64,
    );
    let max_conns = extract_json_u64(json, "max_conns").unwrap_or(0) as u32;
    if max_conns == 0 || max_conns > 65_535 {
        return Err("max_conns must be between 1 and 65535".to_string());
    }
    let enabled = extract_json_bool(json, "enabled").unwrap_or(true);
    Ok(ConnLimit {
        id,
        mac,
        ip,
        hostname,
        max_conns,
        enabled,
    })
}

fn parse_target_macs_field(json: &str) -> Result<Vec<String>, String> {
    let mut set = BTreeSet::new();
    if let Some(arr_body) = find_json_array_body(json, "target_macs") {
        for tok in arr_body.split(',') {
            let t = tok.trim().trim_matches('"').trim();
            if t.is_empty() {
                continue;
            }
            if t.eq_ignore_ascii_case("all") {
                return Err("target_macs cannot contain 'all'".to_string());
            }
            let mac = normalize_mac_or_all(t, false)?;
            set.insert(mac);
            if set.len() > 128 {
                return Err("too many target_macs (max 128)".to_string());
            }
        }
    }
    Ok(set.into_iter().collect())
}

fn parse_schedule_input(
    json: &str,
    sysroot: Option<&Path>,
    strict_group_check: bool,
) -> Result<TimeSchedule, String> {
    let raw_id = extract_json_string(json, "id").unwrap_or_default();
    let id = if raw_id.trim().is_empty() {
        format!("s_{}", &random_hex_token()[..8])
    } else {
        let t = raw_id.trim();
        if !is_valid_id(t) {
            return Err("invalid schedule id".to_string());
        }
        t.to_string()
    };
    let name = sanitize_label(&extract_json_string(json, "name").unwrap_or_default(), 64);
    if name.is_empty() {
        return Err("schedule name is required".to_string());
    }
    let group_id = sanitize_label(
        &extract_json_string(json, "group_id").unwrap_or_default(),
        64,
    );
    let group_name = sanitize_label(
        &extract_json_string(json, "group_name").unwrap_or_default(),
        64,
    );
    let mut target_macs = parse_target_macs_field(json)?;
    let raw_target_mac = extract_json_string(json, "target_mac")
        .unwrap_or_default()
        .trim()
        .to_string();

    let enabled = extract_json_bool(json, "enabled").unwrap_or(true);
    let has_group = !group_id.is_empty() || !group_name.is_empty();
    let target_mac = if has_group {
        // Group schedule safety: NEVER silently fall back to "all"!
        let resolved_group = resolve_client_group_macs(sysroot, &group_id, &group_name);
        if let Some(members) = resolved_group {
            if strict_group_check && enabled && members.is_empty() && target_macs.is_empty() {
                return Err("分组为空，无法创建分时段管控规则，请先向分组添加终端".to_string());
            }
            if target_macs.is_empty() {
                target_macs = members;
            }
            String::new()
        } else if !target_macs.is_empty() {
            String::new()
        } else if !raw_target_mac.is_empty() && !raw_target_mac.eq_ignore_ascii_case("all") {
            // Backward-compatible single concrete MAC with group_name display tag
            normalize_mac_or_all(&raw_target_mac, false)?
        } else if strict_group_check && enabled {
            return Err(
                "找不到指定的终端分组或分组无有效成员，拒绝回退为全部终端".to_string(),
            );
        } else {
            // Legacy persisted file or disabled schedule with missing group -> keep empty so 0 rules emitted
            String::new()
        }
    } else if !target_macs.is_empty() {
        String::new()
    } else if raw_target_mac.eq_ignore_ascii_case("all") {
        // ONLY allow "all" when explicitly selected and group_name/group_id are empty!
        "all".to_string()
    } else if raw_target_mac.is_empty() {
        return Err("必须指定目标终端 MAC、终端列表或有效分组，禁止隐式回退为全部终端".to_string());
    } else {
        normalize_mac_or_all(&raw_target_mac, false)?
    };

    let days = parse_days_field(json);
    if days.is_empty() {
        return Err("days must contain at least one weekday (1..7)".to_string());
    }
    let start = extract_json_string(json, "start")
        .unwrap_or_default()
        .trim()
        .to_string();
    let end = extract_json_string(json, "end")
        .unwrap_or_default()
        .trim()
        .to_string();
    if parse_hhmm_minutes(&start, false).is_none() || parse_hhmm_minutes(&end, true).is_none() {
        return Err("start and end must use HH:MM format".to_string());
    }

    let raw_act = extract_json_string(json, "rule_action")
        .or_else(|| extract_json_string(json, "policy_action"))
        .or_else(|| extract_json_string(json, "schedule_action"))
        .or_else(|| {
            extract_json_string(json, "action").filter(|a| a != "save_schedule")
        })
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !matches!(raw_act.as_str(), "block" | "limit") {
        return Err("rule_action must be block or limit".to_string());
    }
    let up_mbps = extract_json_u64(json, "up_mbps").unwrap_or(0).min(10_000) as u32;
    let down_mbps = extract_json_u64(json, "down_mbps").unwrap_or(0).min(10_000) as u32;
    if raw_act == "limit" && up_mbps == 0 && down_mbps == 0 {
        return Err(
            "at least one of up_mbps or down_mbps must be >= 1 for limit schedule".to_string(),
        );
    }
    Ok(TimeSchedule {
        id,
        name,
        target_mac,
        target_macs,
        group_id,
        group_name,
        days,
        start,
        end,
        action: raw_act,
        up_mbps,
        down_mbps,
        enabled,
    })
}

fn load_config(sysroot: Option<&Path>) -> IkuaiCtrlConfig {
    let path = resolve_in_sysroot(sysroot, IKUAI_CTRL_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return IkuaiCtrlConfig::default();
    };
    parse_config_json(&raw, sysroot)
}

fn save_config(sysroot: Option<&Path>, cfg: &IkuaiCtrlConfig) -> Result<(), String> {
    let path = resolve_in_sysroot(sysroot, IKUAI_CTRL_REL_PATH);
    let json = serialize_config_json(cfg);
    write_file_atomic(&path, &json)
}

fn serialize_config_json(cfg: &IkuaiCtrlConfig) -> String {
    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    write_custom_apps(&mut w, &cfg.custom_apps);
    write_app_policies(&mut w, &cfg.app_policies);
    write_conn_limits(&mut w, &cfg.conn_limits);
    write_schedules(&mut w, &cfg.schedules, None);
    w.end_obj();
    w.into_string()
}

fn parse_config_json(raw: &str, sysroot: Option<&Path>) -> IkuaiCtrlConfig {
    let mut cfg = IkuaiCtrlConfig::default();
    if let Some(body) = find_json_array_body(raw, "custom_apps") {
        for obj in split_json_array_objects(body) {
            if let Ok(item) = parse_custom_app_input(obj) {
                cfg.custom_apps.push(item);
            }
        }
    }
    if let Some(body) = find_json_array_body(raw, "app_policies") {
        for obj in split_json_array_objects(body) {
            if let Ok(item) = parse_app_policy_input(obj) {
                cfg.app_policies.push(item);
            }
        }
    }
    if let Some(body) = find_json_array_body(raw, "conn_limits") {
        for obj in split_json_array_objects(body) {
            if let Ok(item) = parse_conn_limit_input(obj) {
                cfg.conn_limits.push(item);
            }
        }
    }
    if let Some(body) = find_json_array_body(raw, "schedules") {
        for obj in split_json_array_objects(body) {
            if let Ok(item) = parse_schedule_input(obj, sysroot, false) {
                cfg.schedules.push(item);
            }
        }
    }
    cfg
}

fn write_custom_apps(w: &mut JsonWriter, items: &[CustomApp]) {
    w.key_arr("custom_apps");
    for x in items {
        w.begin_obj();
        w.kv_str("id", &x.id);
        w.kv_str("name", &x.name);
        w.kv_str("category", &x.category);
        w.kv_str("ports", &x.ports);
        w.kv_str("domains", &x.domains);
        w.kv_str("cidrs", &x.cidrs);
        w.kv_bool("enabled", x.enabled);
        w.end_obj();
    }
    w.end_arr();
}

fn write_app_policies(w: &mut JsonWriter, items: &[AppPolicy]) {
    w.key_arr("app_policies");
    for x in items {
        w.begin_obj();
        w.kv_str("id", &x.id);
        w.kv_str("app_id", &x.app_id);
        w.kv_str("app_name", &x.app_name);
        w.kv_str("target_mac", &x.target_mac);
        w.kv_str("action", &x.action);
        w.kv_u64("rate_mbps", x.rate_mbps as u64);
        w.kv_str("wan_iface", &x.wan_iface);
        w.kv_bool("enabled", x.enabled);
        w.end_obj();
    }
    w.end_arr();
}

fn write_conn_limits(w: &mut JsonWriter, items: &[ConnLimit]) {
    w.key_arr("conn_limits");
    for x in items {
        w.begin_obj();
        w.kv_str("id", &x.id);
        w.kv_str("mac", &x.mac);
        w.kv_str("ip", &x.ip);
        w.kv_str("hostname", &x.hostname);
        w.kv_u64("max_conns", x.max_conns as u64);
        w.kv_bool("enabled", x.enabled);
        w.end_obj();
    }
    w.end_arr();
}

fn write_schedules(w: &mut JsonWriter, items: &[TimeSchedule], dt: Option<LocalDateTime>) {
    w.key_arr("schedules");
    for x in items {
        w.begin_obj();
        w.kv_str("id", &x.id);
        w.kv_str("name", &x.name);
        w.kv_str("target_mac", &x.target_mac);
        w.key_arr("target_macs");
        for m in &x.target_macs {
            w.val_str(m);
        }
        w.end_arr();
        w.kv_str("group_id", &x.group_id);
        w.kv_str("group_name", &x.group_name);
        w.key_arr("days");
        for &d in &x.days {
            w.val_u64(d as u64);
        }
        w.end_arr();
        w.kv_str("start", &x.start);
        w.kv_str("end", &x.end);
        w.kv_str("action", &x.action);
        w.kv_u64("up_mbps", x.up_mbps as u64);
        w.kv_u64("down_mbps", x.down_mbps as u64);
        w.kv_bool("enabled", x.enabled);
        if let Some(now_dt) = dt {
            w.kv_bool("active_now", is_schedule_active(x, now_dt));
        }
        w.end_obj();
    }
    w.end_arr();
}

#[allow(clippy::too_many_arguments)]
fn render_ikuai_json(
    cfg: &IkuaiCtrlConfig,
    oaf: &OafAppIndex,
    connlimit_ready: bool,
    nft_active: bool,
    kernel_dpi_synced: bool,
    dt: LocalDateTime,
    applied: Option<bool>,
    message: Option<&str>,
    saved_count: Option<usize>,
) -> String {
    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("connlimit_kmod_ready", connlimit_ready);
    w.kv_bool("nft_active", nft_active);
    w.kv_bool("kernel_dpi_synced", kernel_dpi_synced);
    if let Some(a) = applied {
        w.kv_bool("applied", a);
    }
    if let Some(sc) = saved_count {
        w.kv_u64("saved_count", sc as u64);
    }
    if let Some(m) = message {
        w.kv_str("message", m);
    }

    w.key_arr("builtin_apps");
    for b in &oaf.builtin_apps {
        w.begin_obj();
        w.kv_str("id", &b.id);
        w.kv_str("name", &b.name);
        w.kv_str("category", &b.category);
        w.end_obj();
    }
    w.end_arr();

    write_custom_apps(&mut w, &cfg.custom_apps);
    write_app_policies(&mut w, &cfg.app_policies);
    write_conn_limits(&mut w, &cfg.conn_limits);
    write_schedules(&mut w, &cfg.schedules, Some(dt));
    w.end_obj();
    w.into_string()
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mk_sysroot(tag: &str, with_connlimit: bool) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/ferro_ikuai_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("etc/ferro")).unwrap();
        fs::create_dir_all(p.join("etc/config")).unwrap();
        fs::create_dir_all(p.join("etc/dnsmasq.d")).unwrap();
        fs::create_dir_all(p.join("proc/net")).unwrap();
        fs::create_dir_all(p.join("tmp")).unwrap();
        fs::create_dir_all(p.join("sys/class/net/pppoe-wan")).unwrap();
        fs::create_dir_all(p.join("sys/class/net/pppoe-wan2")).unwrap();
        fs::write(p.join("etc/TZ"), "CST-8\n").unwrap();
        fs::write(
            p.join("etc/config/network"),
            "config interface 'wan'\n\toption device 'pon'\n\toption proto 'pppoe'\n\n\
             config interface 'wan2'\n\toption device 'lan5'\n\toption proto 'pppoe'\n",
        )
        .unwrap();
        fs::write(
            p.join("tmp/dhcp.leases"),
            "1800000000 aa:bb:cc:dd:ee:01 192.168.10.25 KidPad *\n",
        )
        .unwrap();
        fs::write(
            p.join("tmp/ip6.neigh"),
            "2001:db8:10::25 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE\n",
        )
        .unwrap();
        if with_connlimit {
            fs::create_dir_all(p.join("sys/module/nft_connlimit")).unwrap();
        }
        p
    }

    fn mk_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/traffic/ikuai".to_string(),
            path: "/api/traffic/ikuai".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn schedule_window_handles_daytime_and_overnight_spans() {
        let sc_day = TimeSchedule {
            id: "s1".to_string(),
            name: "Work".to_string(),
            target_mac: "all".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5],
            start: "09:00".to_string(),
            end: "18:00".to_string(),
            action: "limit".to_string(),
            up_mbps: 10,
            down_mbps: 20,
            enabled: true,
        };
        let mon_10 = LocalDateTime {
            year: 2026,
            month: 3,
            day: 2,
            hour: 10,
            minute: 0,
            weekday: 1,
        };
        let sat_10 = LocalDateTime {
            year: 2026,
            month: 3,
            day: 7,
            hour: 10,
            minute: 0,
            weekday: 6,
        };
        assert!(is_schedule_active(&sc_day, mon_10));
        assert!(!is_schedule_active(&sc_day, sat_10));

        // Overnight bedtime rule on Mon-Fri 23:00..07:00 => active Saturday 02:00 (started Friday 23:00!)
        let sc_night = TimeSchedule {
            id: "s2".to_string(),
            name: "Bedtime".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5],
            start: "23:00".to_string(),
            end: "07:00".to_string(),
            action: "block".to_string(),
            up_mbps: 0,
            down_mbps: 0,
            enabled: true,
        };
        let sat_02 = LocalDateTime {
            year: 2026,
            month: 3,
            day: 7,
            hour: 2,
            minute: 0,
            weekday: 6,
        };
        let sat_23 = LocalDateTime {
            year: 2026,
            month: 3,
            day: 7,
            hour: 23,
            minute: 30,
            weekday: 6,
        };
        assert!(is_schedule_active(&sc_night, sat_02));
        assert!(!is_schedule_active(&sc_night, sat_23));
    }

    #[test]
    fn nft_builder_emits_policies_connlimit_graceful_degradation_and_schedules() {
        let dir = mk_sysroot("nft", true);
        let mut cfg = IkuaiCtrlConfig::default();
        cfg.custom_apps.push(CustomApp {
            id: "myapp".to_string(),
            name: "GameSrv".to_string(),
            category: "游戏对战".to_string(),
            ports: "tcp:8080,udp:3478-3479".to_string(),
            domains: "game.example.com".to_string(),
            cidrs: "198.51.100.0/24".to_string(),
            enabled: true,
        });
        cfg.app_policies.push(AppPolicy {
            id: "p1".to_string(),
            app_id: "myapp".to_string(),
            app_name: "GameSrv".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            action: "route_wan".to_string(),
            rate_mbps: 0,
            wan_iface: "wan2".to_string(),
            enabled: true,
        });
        cfg.app_policies.push(AppPolicy {
            id: "p2".to_string(),
            app_id: "myapp".to_string(),
            app_name: "GameSrv".to_string(),
            target_mac: "all".to_string(),
            action: "limit".to_string(),
            rate_mbps: 16,
            wan_iface: String::new(),
            enabled: true,
        });
        cfg.conn_limits.push(ConnLimit {
            id: "cl1".to_string(),
            mac: "aa:bb:cc:dd:ee:01".to_string(),
            ip: "192.168.10.25".to_string(),
            hostname: "KidPad".to_string(),
            max_conns: 250,
            enabled: true,
        });
        cfg.schedules.push(TimeSchedule {
            id: "s1".to_string(),
            name: "BlockNow".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5, 6, 7],
            start: "00:00".to_string(),
            end: "24:00".to_string(),
            action: "block".to_string(),
            up_mbps: 0,
            down_mbps: 0,
            enabled: true,
        });
        cfg.schedules.push(TimeSchedule {
            id: "s_lim".to_string(),
            name: "LimitKid".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5, 6, 7],
            start: "00:00".to_string(),
            end: "24:00".to_string(),
            action: "limit".to_string(),
            up_mbps: 8,
            down_mbps: 16,
            enabled: true,
        });
        // Unknown-IP MAC with download-only limit MUST NEVER fall back to ether saddr!
        cfg.schedules.push(TimeSchedule {
            id: "s_noip".to_string(),
            name: "OfflineDownOnly".to_string(),
            target_mac: "aa:bb:cc:dd:ee:99".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5, 6, 7],
            start: "00:00".to_string(),
            end: "24:00".to_string(),
            action: "limit".to_string(),
            up_mbps: 0,
            down_mbps: 16,
            enabled: true,
        });

        let dt = LocalDateTime {
            year: 2026,
            month: 3,
            day: 2,
            hour: 12,
            minute: 0,
            weekday: 1,
        };
        let mac_addrs = read_lan_mac_addrs(Some(&dir));
        let oaf = OafAppIndex::default();

        // With nft_connlimit ready -> emits ct count over 250 drop
        let (nft, dns) = build_ikuai_artifacts(Some(&dir), &cfg, &oaf, true, dt, &mac_addrs);
        assert!(nft.contains("table inet ferro_ikuai {"));
        assert!(nft.contains("set app_dom_myapp"));
        assert!(nft.contains("set app_dom6_myapp"));
        // route_wan uses masked meta mark RMW (`0x12` for wan2) — zero upper-bit clobber, zero ct mark!
        assert!(nft.contains("meta mark set meta mark & 0xffffff00 | 0x00000012"));
        assert!(!nft.contains("ct mark"));
        // Bidirectional app limit: both daddr/dport (upload) AND saddr/sport (download),
        // with META_FT_DENY_OFFLOAD (0x00100000) and TCP-friendly burst.
        assert!(nft.contains("ip daddr @app_dom_myapp meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        assert!(nft.contains("ip saddr @app_dom_myapp meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        assert!(nft.contains("ip6 daddr @app_dom6_myapp meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        assert!(nft.contains("ip6 saddr @app_dom6_myapp meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        assert!(nft.contains("tcp dport 8080 meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        assert!(nft.contains("tcp sport 8080 meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 ct state new ct count over 250 drop"));
        // Block schedule emits ether saddr + ether daddr + IPv4 daddr + IPv6 daddr
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 drop"));
        assert!(nft.contains("ether daddr aa:bb:cc:dd:ee:01 drop"));
        assert!(nft.contains("ip daddr 192.168.10.25 drop"));
        assert!(nft.contains("ip6 daddr 2001:db8:10::25 drop"));
        // Limit schedule emits upload (ether saddr) + IPv4 & IPv6 download (ip/ip6 daddr)
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 meta mark set meta mark | 0x00100000 limit rate over 1 mbytes/second burst 250 kbytes drop"));
        assert!(nft.contains("ip daddr 192.168.10.25 meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        assert!(nft.contains("ip6 daddr 2001:db8:10::25 meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));
        // Unknown-IP download-only schedule MUST NEVER rate-limit ether saddr,
        // while still marking META_FT_DENY_OFFLOAD on ether saddr to block HW offload bypass.
        assert!(!nft.contains("ether saddr aa:bb:cc:dd:ee:99 meta mark set meta mark | 0x00100000 limit rate"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:99 meta mark set meta mark | 0x00100000"));
        assert!(dns.contains(
            "nftset=/game.example.com/4#inet#ferro_ikuai#app_dom_myapp,6#inet#ferro_ikuai#app_dom6_myapp"
        ));

        // Without nft_connlimit -> skips ct count over cleanly while preserving all other rules!
        let (nft_no_cl, _) = build_ikuai_artifacts(Some(&dir), &cfg, &oaf, false, dt, &mac_addrs);
        assert!(!nft_no_cl.contains("ct count over"));
        assert!(nft_no_cl.contains("meta mark set meta mark & 0xffffff00 | 0x00000012"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_schedule_expands_all_members_and_never_falls_back_to_all() {
        let dir = mk_sysroot("grp_safety", true);
        let board = BoardCapabilities::g100s_17n3();
        fs::write(
            dir.join("etc/ferro/client-meta.json"),
            r#"{"groups":[{"id":"g_kids","name":"Kids","members":["aa:bb:cc:dd:ee:01","aa:bb:cc:dd:ee:02"]},{"id":"g_empty","name":"EmptyGrp","members":[]}]}"#,
        )
        .unwrap();

        // 1. Enabled empty group MUST return 400 VALIDATION_ERROR even if caller passes target_mac="all"!
        let empty_resp = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_schedule","name":"BadEmpty","group_name":"EmptyGrp","target_mac":"all","days":[1,2,3,4,5],"start":"22:00","end":"07:00","rule_action":"block","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-e1",
        );
        assert_eq!(empty_resp.status, 400);

        // 1b. Disabling (`enabled: false`) a schedule whose group is empty MUST succeed!
        let empty_dis = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_schedule","id":"s_empty_dis","name":"DisableEmpty","group_name":"EmptyGrp","days":[1,2,3,4,5],"start":"22:00","end":"07:00","rule_action":"block","enabled":false}"#,
            ),
            Some(&dir),
            &board,
            "req-e1b",
        );
        assert_eq!(empty_dis.status, 200);

        // 1c. Per-MAC app_policy IP changes MUST change the schedule_tick fingerprint!
        let app_pols = vec![AppPolicy {
            id: "pa1".to_string(),
            app_id: "oaf:1001".to_string(),
            app_name: "Demo".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            action: "limit".to_string(),
            rate_mbps: 5,
            wan_iface: String::new(),
            enabled: true,
        }];
        let dt_fp = LocalDateTime {
            year: 2026,
            month: 3,
            day: 2,
            hour: 12,
            minute: 0,
            weekday: 1,
        };
        let mut ma1 = BTreeMap::new();
        ma1.insert(
            "aa:bb:cc:dd:ee:01".to_string(),
            LanClientAddrs {
                ipv4: vec!["192.168.10.25".to_string()],
                ipv6: Vec::new(),
            },
        );
        let mut ma2 = BTreeMap::new();
        ma2.insert(
            "aa:bb:cc:dd:ee:01".to_string(),
            LanClientAddrs {
                ipv4: vec!["192.168.10.99".to_string()],
                ipv6: vec!["2001:db8:10::99".to_string()],
            },
        );
        assert_ne!(
            compute_active_schedule_fingerprint(Some(&dir), &[], &app_pols, dt_fp, &ma1, false),
            compute_active_schedule_fingerprint(Some(&dir), &[], &app_pols, dt_fp, &ma2, false),
        );

        // 2. Missing group with target_mac="all" MUST return 400 VALIDATION_ERROR!
        let missing_resp = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_schedule","name":"BadMissing","group_name":"NoSuchGroup","target_mac":"all","days":[1,2,3,4,5],"start":"22:00","end":"07:00","rule_action":"block","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-e2",
        );
        assert_eq!(missing_resp.status, 400);

        // 3. Valid 2-member group expands ALL member MACs and NEVER emits bare `drop`!
        let ok_resp = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_schedule","id":"s_kids","name":"KidsNight","group_name":"Kids","days":[1,2,3,4,5,6,7],"start":"00:00","end":"24:00","rule_action":"block","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-ok",
        );
        assert_eq!(ok_resp.status, 200);
        let cfg = load_config(Some(&dir));
        let dt = LocalDateTime {
            year: 2026,
            month: 3,
            day: 2,
            hour: 12,
            minute: 0,
            weekday: 1,
        };
        let (nft, _) = build_ikuai_artifacts(
            Some(&dir),
            &cfg,
            &OafAppIndex::default(),
            true,
            dt,
            &read_lan_mac_addrs(Some(&dir)),
        );
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 drop"));
        assert!(nft.contains("ether daddr aa:bb:cc:dd:ee:01 drop"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:02 drop"));
        assert!(nft.contains("ether daddr aa:bb:cc:dd:ee:02 drop"));
        assert!(
            !nft.lines().any(|l| l.trim() == "drop"),
            "group schedule must NEVER emit wildcard drop!"
        );

        // 4. If the group is later emptied in client-meta.json, build emits ZERO rules (never wildcard drop!)
        fs::write(
            dir.join("etc/ferro/client-meta.json"),
            r#"{"groups":[{"id":"g_kids","name":"Kids","members":[]}]}"#,
        )
        .unwrap();
        let (nft_after, _) = build_ikuai_artifacts(
            Some(&dir),
            &cfg,
            &OafAppIndex::default(),
            true,
            dt,
            &BTreeMap::new(),
        );
        assert!(!nft_after.lines().any(|l| l.trim() == "drop"));
        assert!(!nft_after.contains("aa:bb:cc:dd:ee:01"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_crud_persists_validates_and_blocks_injections() {
        let dir = mk_sysroot("crud", false);
        let board = BoardCapabilities::g100s_17n3();

        // 1. Reject injection in custom_app domains/ports
        let bad = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_custom_app","name":"Evil","category":"其他","ports":"tcp:80; drop","domains":"","cidrs":"","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-1",
        );
        assert_eq!(bad.status, 400);

        // 2. Save valid custom app
        let r1 = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_custom_app","id":"c_test","name":"DemoApp","category":"办公协作","ports":"tcp:8443","domains":"app.demo.test","cidrs":"","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-2",
        );
        assert_eq!(r1.status, 200);
        assert!(String::from_utf8(r1.body).unwrap().contains("\"c_test\""));

        // 3. Save app policy with policy_action (no collision with top-level action!)
        let r2 = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_app_policy","id":"p_test","app_id":"c_test","target_mac":"AA:BB:CC:DD:EE:01","policy_action":"block","rate_mbps":0,"wan_iface":"","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-3",
        );
        assert_eq!(r2.status, 200);
        let r2_body = String::from_utf8(r2.body).unwrap();
        assert!(r2_body.contains("\"app_name\":\"DemoApp\""));
        assert!(r2_body.contains("\"target_mac\":\"aa:bb:cc:dd:ee:01\""));

        // 4. Save conn limit + verify connlimit_kmod_ready transitions false -> true when module appears (never permanently locked!)
        let r3 = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_conn_limit","id":"cl_1","mac":"aa:bb:cc:dd:ee:01","ip":"192.168.10.25","hostname":"KidPad","max_conns":300,"enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-4",
        );
        assert_eq!(r3.status, 200);
        let r3_body = String::from_utf8(r3.body).unwrap();
        assert!(r3_body.contains("\"connlimit_kmod_ready\":false"));
        assert!(r3_body.contains("\"max_conns\":300"));
        fs::create_dir_all(dir.join("sys/module/nft_connlimit")).unwrap();
        let r3_after = handle_ikuai_post(&mk_req(r#"{"action":"apply"}"#), Some(&dir), &board, "req-4b");
        assert_eq!(r3_after.status, 200);
        assert!(String::from_utf8(r3_after.body)
            .unwrap()
            .contains("\"connlimit_kmod_ready\":true"));

        // 5. Save schedule with rule_action
        let r4 = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_schedule","id":"s_1","name":"Night","target_mac":"aa:bb:cc:dd:ee:01","group_name":"Kids","days":[1,2,3,4,5],"start":"23:00","end":"07:00","rule_action":"block","up_mbps":0,"down_mbps":0,"enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-5",
        );
        assert_eq!(r4.status, 200);
        assert!(String::from_utf8(r4.body).unwrap().contains("\"active_now\":"));

        // 6. Verify dnsmasq nftset file was generated in always-mounted /etc/dnsmasq.d without mutating /etc/dnsmasq.conf
        let dns_conf = fs::read_to_string(dir.join("etc/dnsmasq.d/90-ferro-ikuai-apps.conf"))
            .expect("dnsmasq conf created in /etc/dnsmasq.d");
        assert!(dns_conf.contains(
            "nftset=/app.demo.test/4#inet#ferro_ikuai#app_dom_c_test,6#inet#ferro_ikuai#app_dom6_c_test"
        ));
        assert!(
            !dir.join("etc/dnsmasq.conf").exists(),
            "ensure_dnsmasq_conf_dir must not mutate /etc/dnsmasq.conf"
        );

        // 7. Delete policy and verify persistence
        let r5 = handle_ikuai_post(
            &mk_req(r#"{"action":"delete_app_policy","id":"p_test"}"#),
            Some(&dir),
            &board,
            "req-6",
        );
        assert_eq!(r5.status, 200);
        let got = handle_ikuai_get(Some(&dir), &board);
        assert_eq!(got.status, 200);
        let got_s = String::from_utf8(got.body).unwrap();
        assert!(!got_s.contains("\"p_test\""));
        assert!(got_s.contains("\"s_1\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zoaf_v2_builtin_oaf_db_apps_compile_into_nft_and_dnsmasq() {
        let dir = mk_sysroot("zoaf", true);
        let mut db = ZoafDb::new();
        db.upsert_app(1001, 4, false, "测试影音");
        db.add_domain("video.example.cn", 4, 4, 1001, false);
        db.add_sig("b1001_0", 17, 0, 0, 1935, 1936, "", "", "", 4, 4, 1001, false);
        // Source-port constrained UDP signature MUST preserve sport 3074 (never wide dport 1024-65535 alone!)
        db.add_sig("b1001_sp", 17, 3074, 3074, 1024, 65535, "", "", "", 4, 4, 1001, false);
        // Host-constrained HTTPS signature MUST only extract domain, NEVER bare tcp dport 443!
        db.add_sig("b1001_tls", 6, 0, 0, 443, 443, "", "", "stream.example.cn", 4, 4, 1001, false);
        let oaf_path = dir.join("usr/share/sqm-npu/oaf.db");
        fs::create_dir_all(oaf_path.parent().unwrap()).unwrap();
        fs::write(&oaf_path, db.encode_v2()).unwrap();

        let oaf = load_oaf_index(Some(&dir));
        assert_eq!(oaf.builtin_apps.len(), 1);
        assert_eq!(oaf.builtin_apps[0].id, "oaf:1001");
        assert_eq!(oaf.builtin_apps[0].name, "测试影音");
        assert_eq!(oaf.builtin_apps[0].category, "影音流媒");

        let mut cfg = IkuaiCtrlConfig::default();
        cfg.app_policies.push(AppPolicy {
            id: "p_oaf".to_string(),
            app_id: "oaf:1001".to_string(),
            app_name: "测试影音".to_string(),
            target_mac: "all".to_string(),
            action: "block".to_string(),
            rate_mbps: 0,
            wan_iface: String::new(),
            enabled: true,
        });

        let dt = LocalDateTime {
            year: 2026,
            month: 3,
            day: 2,
            hour: 12,
            minute: 0,
            weekday: 1,
        };
        let (nft, dns) = build_ikuai_artifacts(Some(&dir), &cfg, &oaf, true, dt, &BTreeMap::new());
        assert!(nft.contains("set app_dom_oaf_1001"));
        assert!(nft.contains("set app_dom6_oaf_1001"));
        assert!(nft.contains("ip daddr @app_dom_oaf_1001 drop"));
        assert!(nft.contains("ip6 daddr @app_dom6_oaf_1001 drop"));
        assert!(nft.contains("udp dport 1935-1936 drop"));
        assert!(nft.contains("udp sport 3074 udp dport 1024-65535 drop"));
        assert!(!nft.contains("tcp dport 443 drop"), "must NOT degrade host-scoped HTTPS sig to bare port 443 drop!");
        assert!(dns.contains(
            "nftset=/video.example.cn/4#inet#ferro_ikuai#app_dom_oaf_1001,6#inet#ferro_ikuai#app_dom6_oaf_1001"
        ));
        assert!(dns.contains(
            "nftset=/stream.example.cn/4#inet#ferro_ikuai#app_dom_oaf_1001,6#inet#ferro_ikuai#app_dom6_oaf_1001"
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn domain2_p1_fixes_group_id_match_offload_mark_dns_invalidation_and_app_flush() {
        let dir = mk_sysroot("d2_p1", true);

        // 1. remove_schedules_for_groups matches strictly by group_id when sc.group_id is non-empty,
        //    and only falls back to group_name when sc.group_id is empty.
        let mut cfg = IkuaiCtrlConfig::default();
        cfg.schedules.push(TimeSchedule {
            id: "s_renamed".to_string(),
            name: "RenamedGroupSched".to_string(),
            target_mac: String::new(),
            target_macs: vec!["aa:bb:cc:dd:ee:01".to_string()],
            group_id: "g_real_new".to_string(),
            group_name: "Kids".to_string(),
            days: vec![1, 2, 3, 4, 5],
            start: "22:00".to_string(),
            end: "07:00".to_string(),
            action: "block".to_string(),
            up_mbps: 0,
            down_mbps: 0,
            enabled: true,
        });
        cfg.schedules.push(TimeSchedule {
            id: "s_legacy_name".to_string(),
            name: "LegacyNameOnly".to_string(),
            target_mac: String::new(),
            target_macs: vec!["aa:bb:cc:dd:ee:02".to_string()],
            group_id: String::new(),
            group_name: "Kids".to_string(),
            days: vec![1, 2, 3, 4, 5],
            start: "22:00".to_string(),
            end: "07:00".to_string(),
            action: "block".to_string(),
            up_mbps: 0,
            down_mbps: 0,
            enabled: true,
        });
        cfg.schedules.push(TimeSchedule {
            id: "s_exact_id".to_string(),
            name: "ExactId".to_string(),
            target_mac: String::new(),
            target_macs: vec!["aa:bb:cc:dd:ee:03".to_string()],
            group_id: "g_old".to_string(),
            group_name: "OtherName".to_string(),
            days: vec![1, 2, 3, 4, 5],
            start: "22:00".to_string(),
            end: "07:00".to_string(),
            action: "block".to_string(),
            up_mbps: 0,
            down_mbps: 0,
            enabled: true,
        });
        save_config(Some(&dir), &cfg).unwrap();
        let removed =
            remove_schedules_for_groups(Some(&dir), &[("g_old".to_string(), "Kids".to_string())])
                .unwrap();
        assert_eq!(removed, 2);
        let after = load_config(Some(&dir));
        assert_eq!(after.schedules.len(), 1);
        assert_eq!(after.schedules[0].id, "s_renamed");

        // 2. One-way upload-only schedule emits META_FT_DENY_OFFLOAD on BOTH directions without
        //    rate-limiting download; all-target download-only does the same on iifname "br-lan".
        let mut lim_cfg = IkuaiCtrlConfig::default();
        lim_cfg.schedules.push(TimeSchedule {
            id: "s_up_only".to_string(),
            name: "UpOnly".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5, 6, 7],
            start: "00:00".to_string(),
            end: "24:00".to_string(),
            action: "limit".to_string(),
            up_mbps: 8,
            down_mbps: 0,
            enabled: true,
        });
        lim_cfg.schedules.push(TimeSchedule {
            id: "s_all_dn".to_string(),
            name: "AllDnOnly".to_string(),
            target_mac: "all".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5, 6, 7],
            start: "00:00".to_string(),
            end: "24:00".to_string(),
            action: "limit".to_string(),
            up_mbps: 0,
            down_mbps: 16,
            enabled: true,
        });
        let dt = LocalDateTime {
            year: 2026,
            month: 3,
            day: 2,
            hour: 12,
            minute: 0,
            weekday: 1,
        };
        let mac_addrs = read_lan_mac_addrs(Some(&dir));
        let (nft, _) =
            build_ikuai_artifacts(Some(&dir), &lim_cfg, &OafAppIndex::default(), true, dt, &mac_addrs);
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 meta mark set meta mark | 0x00100000 limit rate over 1 mbytes/second burst 250 kbytes drop"));
        assert!(nft.contains("ether daddr aa:bb:cc:dd:ee:01 meta mark set meta mark | 0x00100000\n"));
        assert!(nft.contains("ip daddr 192.168.10.25 meta mark set meta mark | 0x00100000\n"));
        assert!(nft.contains("ip6 daddr 2001:db8:10::25 meta mark set meta mark | 0x00100000\n"));
        assert!(nft.contains("iifname \"br-lan\" meta mark set meta mark | 0x00100000\n"));
        assert!(nft.contains("oifname \"br-lan\" meta mark set meta mark | 0x00100000 limit rate over 2 mbytes/second burst 500 kbytes drop"));

        // 3. Changing custom app domain mappings invalidates cached nft apply even with identical nft_script.
        let prev = ("table inet ferro_ikuai {}".to_string(), "nftset=/old.example/...\n".to_string());
        assert!(!should_reapply_nft(
            Some(&prev),
            "table inet ferro_ikuai {}",
            "nftset=/old.example/...\n",
            true,
            true,
            false
        ));
        assert!(should_reapply_nft(
            Some(&prev),
            "table inet ferro_ikuai {}",
            "nftset=/new.example/...\n",
            true,
            true,
            false
        ));

        // 4. App block policy does NOT add client IP to IP-wide conntrack flush list;
        //    full-device schedule block DOES.
        let mut blk_cfg = IkuaiCtrlConfig::default();
        blk_cfg.custom_apps.push(CustomApp {
            id: "c1".to_string(),
            name: "Video".to_string(),
            category: "影音流媒".to_string(),
            ports: String::new(),
            domains: "video.test".to_string(),
            cidrs: String::new(),
            enabled: true,
        });
        blk_cfg.app_policies.push(AppPolicy {
            id: "pa1".to_string(),
            app_id: "c1".to_string(),
            app_name: "Video".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            action: "block".to_string(),
            rate_mbps: 0,
            wan_iface: String::new(),
            enabled: true,
        });
        let (_, app_ips, app_has) =
            collect_active_block_targets(Some(&dir), &blk_cfg, &OafAppIndex::default(), dt, &mac_addrs);
        assert!(app_has);
        assert!(app_ips.is_empty(), "app block must NOT flush unrelated client conntrack: {app_ips:?}");

        blk_cfg.schedules.push(TimeSchedule {
            id: "s_full".to_string(),
            name: "FullBlock".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            target_macs: Vec::new(),
            group_id: String::new(),
            group_name: String::new(),
            days: vec![1, 2, 3, 4, 5, 6, 7],
            start: "00:00".to_string(),
            end: "24:00".to_string(),
            action: "block".to_string(),
            up_mbps: 0,
            down_mbps: 0,
            enabled: true,
        });
        let (_, sched_ips, sched_has) =
            collect_active_block_targets(Some(&dir), &blk_cfg, &OafAppIndex::default(), dt, &mac_addrs);
        assert!(sched_has);
        assert!(sched_ips.contains(&"192.168.10.25".to_string()));
        assert!(sched_ips.contains(&"2001:db8:10::25".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_app_batch_save_upsert_delete_bidirectional_block_and_limit_eviction() {
        let dir = mk_sysroot("multi_app_p4", true);
        let board = BoardCapabilities::g100s_17n3();

        let mut db = ZoafDb::new();
        db.upsert_app(5201, 4, false, "抖音");
        db.add_domain("douyin.com", 4, 4, 5201, false);
        db.upsert_app(5101, 5, false, "微信");
        db.add_domain("weixin.qq.com", 2, 5, 5101, false);
        db.upsert_app(5021, 1, false, "Steam游戏");
        db.add_domain("steampowered.com", 8, 1, 5021, false);
        db.add_sig("b5021_0", 17, 0, 0, 4379, 4380, "", "", "", 8, 1, 5021, false);
        let oaf_path = dir.join("usr/share/sqm-npu/oaf.db");
        fs::create_dir_all(oaf_path.parent().unwrap()).unwrap();
        fs::write(&oaf_path, db.encode_v2()).unwrap();

        // 1. Batch save_app_policies deduplicates app_ids, resolves display names, and returns saved_count + kernel_dpi_synced
        let r_batch = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_app_policies","target_mac":"AA:BB:CC:DD:EE:01","app_ids":["oaf:5201","oaf:5101","oaf:5201","oaf:5021"],"policy_action":"block","rate_mbps":0,"wan_iface":"","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-b1",
        );
        assert_eq!(r_batch.status, 200);
        let body_b1 = String::from_utf8(r_batch.body).unwrap();
        assert!(body_b1.contains("\"saved_count\":3"), "{body_b1}");
        assert!(body_b1.contains("\"kernel_dpi_synced\":false"), "{body_b1}");
        assert!(body_b1.contains("\"app_name\":\"抖音\""), "{body_b1}");
        assert!(body_b1.contains("\"app_name\":\"微信\""), "{body_b1}");
        assert!(body_b1.contains("\"app_name\":\"Steam游戏\""), "{body_b1}");

        let cfg1 = load_config(Some(&dir));
        assert_eq!(cfg1.app_policies.len(), 3);
        let orig_dy_id = cfg1
            .app_policies
            .iter()
            .find(|p| p.app_id == "oaf:5201")
            .unwrap()
            .id
            .clone();

        // 2. Re-saving overlapping multi-select updates (target_mac, app_id) IN PLACE (zero duplicate rows!)
        //    and save_app_policy also accepts app_ids: [...]
        let r_upsert = handle_ikuai_post(
            &mk_req(
                r#"{"action":"save_app_policy","target_mac":"aa:bb:cc:dd:ee:01","app_ids":["oaf:5201","oaf:5101"],"policy_action":"limit","rate_kbps":5000,"wan_iface":"","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "req-b2",
        );
        assert_eq!(r_upsert.status, 200);
        let cfg2 = load_config(Some(&dir));
        assert_eq!(cfg2.app_policies.len(), 3, "upsert must never duplicate rows");
        let dy_after = cfg2
            .app_policies
            .iter()
            .find(|p| p.app_id == "oaf:5201")
            .unwrap();
        assert_eq!(dy_after.id, orig_dy_id, "existing rule id preserved on upsert");
        assert_eq!(dy_after.action, "limit");
        assert_eq!(dy_after.rate_mbps, 5);

        // 3. Bidirectional block nftables rules: known IPv4/IPv6 client + unknown-IP fallback + global "all"
        let mut blk_cfg = IkuaiCtrlConfig::default();
        blk_cfg.app_policies.push(AppPolicy {
            id: "p_known".to_string(),
            app_id: "oaf:5021".to_string(),
            app_name: "Steam游戏".to_string(),
            target_mac: "aa:bb:cc:dd:ee:01".to_string(),
            action: "block".to_string(),
            rate_mbps: 0,
            wan_iface: String::new(),
            enabled: true,
        });
        blk_cfg.app_policies.push(AppPolicy {
            id: "p_unknown".to_string(),
            app_id: "oaf:5201".to_string(),
            app_name: "抖音".to_string(),
            target_mac: "aa:bb:cc:dd:ee:77".to_string(),
            action: "block".to_string(),
            rate_mbps: 0,
            wan_iface: String::new(),
            enabled: true,
        });
        blk_cfg.app_policies.push(AppPolicy {
            id: "p_all".to_string(),
            app_id: "oaf:5101".to_string(),
            app_name: "微信".to_string(),
            target_mac: "all".to_string(),
            action: "block".to_string(),
            rate_mbps: 0,
            wan_iface: String::new(),
            enabled: true,
        });
        let dt = LocalDateTime {
            year: 2026,
            month: 3,
            day: 2,
            hour: 12,
            minute: 0,
            weekday: 1,
        };
        let oaf = load_oaf_index(Some(&dir));
        let mac_addrs = read_lan_mac_addrs(Some(&dir));
        let (nft, _) = build_ikuai_artifacts(Some(&dir), &blk_cfg, &oaf, true, dt, &mac_addrs);
        // Known client aa:bb:cc:dd:ee:01 (192.168.10.25 / 2001:db8:10::25): upload + return IPv4/IPv6 + reverse ports
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 ip daddr @app_dom_oaf_5021 drop"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 ip6 daddr @app_dom6_oaf_5021 drop"));
        assert!(nft.contains("ip saddr @app_dom_oaf_5021 ip daddr 192.168.10.25 drop"));
        assert!(nft.contains("ip6 saddr @app_dom6_oaf_5021 ip6 daddr 2001:db8:10::25 drop"));
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:01 udp dport 4379-4380 drop"));
        assert!(nft.contains("ip daddr 192.168.10.25 udp sport 4379-4380 drop"));
        assert!(nft.contains("ip6 daddr 2001:db8:10::25 udp sport 4379-4380 drop"));
        // Unknown-IP client aa:bb:cc:dd:ee:77: upload + ether daddr return fallback
        assert!(nft.contains("ether saddr aa:bb:cc:dd:ee:77 ip daddr @app_dom_oaf_5201 drop"));
        assert!(nft.contains("ether daddr aa:bb:cc:dd:ee:77 ip saddr @app_dom_oaf_5201 drop"));
        assert!(nft.contains("ether daddr aa:bb:cc:dd:ee:77 ip6 saddr @app_dom6_oaf_5201 drop"));
        // Global "all": upload + download drop
        assert!(nft.contains("ip daddr @app_dom_oaf_5101 drop"));
        assert!(nft.contains("ip saddr @app_dom_oaf_5101 drop"));
        assert!(nft.contains("ip6 daddr @app_dom6_oaf_5101 drop"));
        assert!(nft.contains("ip6 saddr @app_dom6_oaf_5101 drop"));

        // 4. Active flow eviction fingerprint tracks BOTH block and limit app_policies (including rate_mbps changes)
        let (fp_lim5, lim_ips, lim_has) =
            collect_active_block_targets(Some(&dir), &cfg2, &oaf, dt, &mac_addrs);
        assert!(lim_has);
        assert!(lim_ips.is_empty());
        let mut cfg2_rate10 = cfg2.clone();
        cfg2_rate10.app_policies[0].rate_mbps = 10;
        let (fp_lim10, _, _) =
            collect_active_block_targets(Some(&dir), &cfg2_rate10, &oaf, dt, &mac_addrs);
        assert_ne!(fp_lim5, fp_lim10);

        // 5. Batch delete_app_policies removes multiple IDs atomically
        let wx_id = cfg2
            .app_policies
            .iter()
            .find(|p| p.app_id == "oaf:5101")
            .unwrap()
            .id
            .clone();
        let del_body = format!(
            r#"{{"action":"delete_app_policies","ids":["{orig_dy_id}","{wx_id}"]}}"#
        );
        let r_del = handle_ikuai_post(&mk_req(&del_body), Some(&dir), &board, "req-b3");
        assert_eq!(r_del.status, 200);
        let cfg3 = load_config(Some(&dir));
        assert_eq!(cfg3.app_policies.len(), 1);
        assert_eq!(cfg3.app_policies[0].app_id, "oaf:5021");

        let _ = fs::remove_dir_all(&dir);
    }
}
