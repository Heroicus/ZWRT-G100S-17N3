// SPDX-License-Identifier: GPL-2.0-only
//! System init.d services inventory, optional plugin `/proc` RSS accounting,
//! and protected core/plugin start-stop-toggle guards.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use super::super::shared::{
    find_live_uci_section_ref, is_live_openwrt_sysroot, read_ttyd_uci_enabled, run_uci_cmd,
    spawn_detached_shell_cmd, uci_set,
};
use crate::domains_net::{
    build_read_receipt, build_write_receipt, parse_uci_file, write_board_header,
};
use crate::http::HttpResponse;
use crate::infra::json::{
    extract_json_bool_flex, find_json_object_body, split_json_object_entries,
};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

const PROTECTED_CORE_SERVICES: [&str; 5] = [
    "ferro-apid",
    "uhttpd",
    "dropbear",
    "network",
    "firewall",
];

/// Common optional (non-core) plugins exposed with live `/proc` running state,
/// real `VmRSS` memory footprint, and atomic `on`/`off` UCI+init.d switch semantics.
/// Multiple entries sharing one service name (e.g. `prplmesh`) sum their child daemon RSS.
const OPTIONAL_PLUGIN_PROCS: [(&str, &str); 15] = [
    ("ddnsto", "ddnstod"),
    ("ttyd", "ttyd"),
    ("swanctl", "charon"),
    ("ksmbd", "ksmbd.mountd"),
    ("miniupnpd", "miniupnpd"),
    ("usteer", "usteerd"),
    ("zte-fttrd", "zte-fttrd"),
    ("zmeshd", "zmeshd"),
    ("zmesh-agent", "zmesh-agent"),
    ("prplmesh", "ieee1905_transport"),
    ("prplmesh", "beerocks_controller"),
    ("prplmesh", "beerocks_agent"),
    ("sqm-npu", "sqm-npu-autorate"),
    ("g100s-lowlat", "zte-lowlat"),
    ("ddns", "dynamic_dns_updater"),
];

fn parse_proc_vm_rss_kb(status_text: &str) -> u64 {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(tok) = rest.split_ascii_whitespace().next() {
                if let Ok(kb) = tok.parse::<u64>() {
                    return kb;
                }
            }
        }
    }
    0
}

fn proc_is_zombie(status_text: &str) -> bool {
    status_text.lines().any(|l| {
        l.starts_with("State:") && l["State:".len()..].trim_start().starts_with('Z')
    })
}

fn proc_matches_optional_plugin(comm: &str, cmdline_bytes: &[u8], proc_name: &str) -> bool {
    if comm == proc_name {
        return true;
    }
    // Linux `/proc/<pid>/comm` truncates at 15 chars (`TASK_COMM_LEN - 1`), e.g.
    // `sqm-npu-autorate` -> `sqm-npu-autorat`, `dynamic_dns_updater` -> `dynamic_dns_upd`.
    if proc_name.len() > 15 && comm == &proc_name[..15] {
        return true;
    }
    if !cmdline_bytes.is_empty() {
        let mut args = cmdline_bytes.split(|&b| b == 0).filter(|s| !s.is_empty());
        if let Some(arg0) = args.next() {
            let s0 = String::from_utf8_lossy(arg0);
            let base0 = s0.rsplit('/').next().unwrap_or(s0.as_ref());
            if base0 == proc_name || base0.strip_suffix(".sh") == Some(proc_name) {
                return true;
            }
            // Shell-wrapped scripts (e.g. `/bin/sh /usr/lib/ddns/dynamic_dns_updater.sh ...`)
            if matches!(base0, "sh" | "ash" | "busybox") {
                for arg in args.take(3) {
                    let sa = String::from_utf8_lossy(arg);
                    let base = sa.rsplit('/').next().unwrap_or(sa.as_ref());
                    if base == proc_name || base.strip_suffix(".sh") == Some(proc_name) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Known OpenWrt init.d script name -> daemon process name aliases for `/proc` fallback
/// when a service is not managed by `procd` or `ubus call service list` is unavailable.
const SERVICE_PROC_ALIASES: [(&str, &str); 10] = [
    ("cron", "crond"),
    ("log", "logd"),
    ("network", "netifd"),
    ("sysntpd", "ntpd"),
    ("dbus", "dbus-daemon"),
    ("wpad", "hostapd"),
    ("wpad", "wpa_supplicant"),
    ("uhttpd", "uhttpd"),
    ("dropbear", "dropbear"),
    ("dnsmasq", "dnsmasq"),
];

const UBUS_SOCK_PATH: &str = "/var/run/ubus/ubus.sock";
const TTL_SYSTEM_SERVICES_MS: u64 = 3_000;

struct ServicesTtlCache {
    fetched_ms: u64,
    value: Option<String>,
}

impl ServicesTtlCache {
    const fn new() -> Self {
        Self {
            fetched_ms: 0,
            value: None,
        }
    }
}

static CACHE_SYSTEM_SERVICES: OnceLock<Mutex<ServicesTtlCache>> = OnceLock::new();

pub(crate) fn invalidate_system_services_cache() {
    if let Some(mtx) = CACHE_SYSTEM_SERVICES.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.fetched_ms = 0;
        g.value = None;
    }
}

fn cached_live_services_json(ttl_ms: u64, fetcher: impl FnOnce() -> String) -> String {
    let mtx = CACHE_SYSTEM_SERVICES.get_or_init(|| Mutex::new(ServicesTtlCache::new()));
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    let now = monotonic_ms();
    if let Some(ref cached) = g.value {
        if now.saturating_sub(g.fetched_ms) < ttl_ms {
            return cached.clone();
        }
    }
    let fresh = fetcher();
    g.fetched_ms = monotonic_ms();
    g.value = Some(fresh.clone());
    fresh
}

/// Parse the JSON output of `ubus call service list` into `service_name -> running`.
/// A service is marked running when at least one entry in its `"instances"` object has
/// `"running": true`.
fn parse_ubus_service_list_json(raw: &str) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return out;
    };
    for (svc_name, svc_obj) in split_json_object_entries(inner) {
        let mut any_running = false;
        if let Some(inst_body) = find_json_object_body(svc_obj, "instances") {
            for (_inst_name, inst_obj) in split_json_object_entries(inst_body) {
                if extract_json_bool_flex(inst_obj, "running") == Some(true) {
                    any_running = true;
                    break;
                }
            }
        }
        out.insert(svc_name, any_running);
    }
    out
}

/// Query live `procd` running state via a single `ubus call service list` call.
/// Never invokes `ubus` when `sysroot.is_some()` (reads optional `<sysroot>/tmp/ubus_service_list.json` fixture).
fn fetch_ubus_service_running(sysroot: Option<&Path>) -> Option<BTreeMap<String, bool>> {
    if let Some(root) = sysroot {
        let raw = fs::read_to_string(root.join("tmp/ubus_service_list.json")).ok()?;
        let t = raw.trim();
        if t.starts_with('{') && t.ends_with('}') {
            return Some(parse_ubus_service_list_json(t));
        }
        return None;
    }
    if !Path::new(UBUS_SOCK_PATH).exists() {
        return None;
    }
    let (code, stdout, _) =
        crate::live_hw::run_cmd_capture_timeout("ubus", &["call", "service", "list"], 1500).ok()?;
    if code != 0 {
        return None;
    }
    let t = stdout.trim();
    if t.starts_with('{') && t.ends_with('}') {
        Some(parse_ubus_service_list_json(t))
    } else {
        None
    }
}

/// Single-pass `/proc` scan collecting `(running, total_rss_kb)` for optional plugins AND
/// live `/proc` fallback running state for all `/etc/init.d/*` services.
/// Returns `(optional_plugin_stats, running_init_services, proc_dir_present)`.
fn scan_service_procs(
    sysroot: Option<&Path>,
    init_names: &[String],
) -> (BTreeMap<&'static str, (bool, u64)>, BTreeSet<String>, bool) {
    let mut stats: BTreeMap<&'static str, (bool, u64)> = OPTIONAL_PLUGIN_PROCS
        .iter()
        .map(|&(svc, _)| (svc, (false, 0u64)))
        .collect();
    let mut running_services: BTreeSet<String> = BTreeSet::new();
    let proc_dir = resolve_in_sysroot(sysroot, "/proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return (stats, running_services, false);
    };
    let init_set: BTreeSet<&str> = init_names.iter().map(String::as_str).collect();
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid_dir = ent.path();
        let comm_raw = fs::read_to_string(pid_dir.join("comm")).unwrap_or_default();
        let comm = comm_raw.trim();
        let cmdline = fs::read(pid_dir.join("cmdline")).unwrap_or_default();

        let mut matched_opt: Option<&'static str> = None;
        for &(svc, proc_name) in &OPTIONAL_PLUGIN_PROCS {
            if proc_matches_optional_plugin(comm, &cmdline, proc_name) {
                matched_opt = Some(svc);
                break;
            }
        }
        let mut matched_inits: Vec<&str> = Vec::new();
        for &(svc, proc_name) in &SERVICE_PROC_ALIASES {
            if init_set.contains(svc) && proc_matches_optional_plugin(comm, &cmdline, proc_name) {
                matched_inits.push(svc);
            }
        }
        for svc in init_names {
            if !stats.contains_key(svc.as_str())
                && !matched_inits.contains(&svc.as_str())
                && proc_matches_optional_plugin(comm, &cmdline, svc)
            {
                matched_inits.push(svc.as_str());
            }
        }
        if matched_opt.is_none() && matched_inits.is_empty() {
            continue;
        }
        let status = fs::read_to_string(pid_dir.join("status")).unwrap_or_default();
        if proc_is_zombie(&status) {
            continue;
        }
        if let Some(svc) = matched_opt {
            let rss_kb = parse_proc_vm_rss_kb(&status);
            if let Some(slot) = stats.get_mut(svc) {
                slot.0 = true;
                slot.1 = slot.1.saturating_add(rss_kb);
            }
        }
        for svc in matched_inits {
            running_services.insert(svc.to_string());
        }
    }
    (stats, running_services, true)
}

fn read_uci_opt_bool(
    sysroot: Option<&Path>,
    uci_path: &str,
    stype: &str,
    key: &str,
) -> Option<bool> {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, uci_path));
    let sec = uci.iter().find(|s| s.stype == stype)?;
    sec.opt(key).map(|_| sec.opt_bool(key, false))
}

fn ddnsto_has_configured_token(sysroot: Option<&Path>) -> bool {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ddnsto"));
    uci.iter()
        .filter(|s| s.stype == "ddnsto")
        .any(|s| s.opt("token").map(|v| !v.trim().is_empty()).unwrap_or(false))
}

fn merge_cmd_output(out: String, err: String) -> String {
    if err.trim().is_empty() {
        out
    } else if out.trim().is_empty() {
        err
    } else {
        format!("{}\n{}", out.trim_end(), err.trim_end())
    }
}

fn sync_optional_plugin_uci_live(name: &str, turn_on: bool) {
    let val = if turn_on { "1" } else { "0" };
    match name {
        "ddnsto" => {
            if Path::new("/etc/config/ddnsto").exists() {
                let sec = find_live_uci_section_ref("ddnsto", "ddnsto", |_| true)
                    .unwrap_or_else(|| "ddnsto.@ddnsto[0]".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "ddnsto"]);
            }
        }
        "ttyd" => {
            if Path::new("/etc/config/ttyd").exists() {
                let sec = find_live_uci_section_ref("ttyd", "ttyd", |_| true)
                    .unwrap_or_else(|| "ttyd.@ttyd[0]".to_string());
                let _ = uci_set(&format!("{sec}.enable"), val);
                let _ = run_uci_cmd(&["commit", "ttyd"]);
            }
        }
        "miniupnpd" => {
            if Path::new("/etc/config/upnpd").exists() {
                let sec = find_live_uci_section_ref("upnpd", "upnpd", |_| true)
                    .unwrap_or_else(|| "upnpd.config".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "upnpd"]);
            }
        }
        "zte-fttrd" => {
            if Path::new("/etc/config/zte_fttr").exists() {
                let sec = find_live_uci_section_ref("zte_fttr", "fttr", |_| true)
                    .unwrap_or_else(|| "zte_fttr.global".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "zte_fttr"]);
            }
        }
        "sqm-npu" => {
            if Path::new("/etc/config/sqm-npu").exists() {
                let sec = find_live_uci_section_ref("sqm-npu", "wan", |_| true)
                    .unwrap_or_else(|| "sqm-npu.wan".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "sqm-npu"]);
            }
        }
        "ksmbd" => {
            if Path::new("/etc/config/ksmbd").exists() {
                let sec = find_live_uci_section_ref("ksmbd", "globals", |_| true)
                    .unwrap_or_else(|| "ksmbd.@globals[0]".to_string());
                let _ = uci_set(&format!("{sec}.enabled"), val);
                let _ = run_uci_cmd(&["commit", "ksmbd"]);
            }
        }
        "zmeshd" => {
            if turn_on {
                if Path::new("/etc/config/prplmesh").exists() {
                    let _ = uci_set("prplmesh.config.enabled", "0");
                    let _ = run_uci_cmd(&["commit", "prplmesh"]);
                }
                if Path::new("/etc/init.d/prplmesh").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/prplmesh",
                        &["stop"],
                        5000,
                    );
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/prplmesh",
                        &["disable"],
                        5000,
                    );
                }
            }
            if Path::new("/etc/config/zmesh").exists() {
                let _ = uci_set("zmesh.global.enabled", val);
                if turn_on {
                    let _ = uci_set("zmesh.global.arch_mode", "zmesh_hybrid");
                }
                let _ = run_uci_cmd(&["commit", "zmesh"]);
            }
        }
        "zmesh-agent" => {
            if Path::new("/etc/config/zmesh").exists() {
                let _ = uci_set("zmesh.global.agent_enabled", val);
                let _ = run_uci_cmd(&["commit", "zmesh"]);
            }
        }
        "prplmesh" => {
            if turn_on {
                if Path::new("/etc/init.d/zmeshd").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zmeshd",
                        &["stop"],
                        5000,
                    );
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zmeshd",
                        &["disable"],
                        5000,
                    );
                }
                if Path::new("/etc/init.d/zmesh-agent").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zmesh-agent",
                        &["stop"],
                        5000,
                    );
                }
                if Path::new("/etc/config/zmesh").exists() {
                    let _ = uci_set("zmesh.global.arch_mode", "prplmesh");
                    let _ = run_uci_cmd(&["commit", "zmesh"]);
                }
            }
            if Path::new("/etc/config/prplmesh").exists() {
                let _ = uci_set("prplmesh.config.enabled", val);
                if !turn_on {
                    let _ = uci_set("prplmesh.config.auto_adopt_state", "disabled");
                }
                let _ = run_uci_cmd(&["commit", "prplmesh"]);
            }
        }
        _ => {}
    }
}

fn notify_fttr_config_change_live() {
    let _ = crate::live_hw::run_cmd_capture_timeout(
        "ubus",
        &[
            "call",
            "service",
            "event",
            r#"{"type":"config.change","data":{"package":"zte_fttr"}}"#,
        ],
        3000,
    );
}

pub(super) fn optional_plugin_prereq_service(name: &str) -> Option<(&'static str, &'static str)> {
    match name {
        "avahi-daemon" => Some(("/etc/init.d/dbus", "/var/run/dbus/system_bus_socket")),
        _ => None,
    }
}

trait SwanctlIpsecOps {
    fn disarm_proxy_npu(&mut self) -> Result<(), String>;
    fn reconcile_proxy_npu(&mut self) -> Result<(), String>;
    fn apply_sec_tuning(&mut self);
    fn cmd_up(&mut self, root: &Path) -> Result<String, String>;
    fn cmd_down(&mut self, root: &Path) -> Result<String, String>;
    fn cmd_restart(&mut self, root: &Path) -> Result<String, String>;
    fn stop_swanctl_init(&mut self, script_str: &str, disable: bool);
}

struct LiveSwanctlIpsecOps;

impl SwanctlIpsecOps for LiveSwanctlIpsecOps {
    fn disarm_proxy_npu(&mut self) -> Result<(), String> {
        crate::app_store::disarm_active_proxy_npu_locked()
    }
    fn reconcile_proxy_npu(&mut self) -> Result<(), String> {
        crate::app_store::reconcile_proxy_npu_offload_locked()
    }
    fn apply_sec_tuning(&mut self) {
        crate::app_store::apply_sec_tuning(None, false);
    }
    fn cmd_up(&mut self, root: &Path) -> Result<String, String> {
        ferro_ipsec::cmd_up_locked(root)
    }
    fn cmd_down(&mut self, root: &Path) -> Result<String, String> {
        ferro_ipsec::cmd_down_locked(root)
    }
    fn cmd_restart(&mut self, root: &Path) -> Result<String, String> {
        ferro_ipsec::cmd_restart_locked(root)
    }
    fn stop_swanctl_init(&mut self, script_str: &str, disable: bool) {
        let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["stop"], 10_000);
        if disable {
            let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["disable"], 8000);
        }
    }
}

/// Execute `swanctl` action directly via `ferro_ipsec` while caller holds
/// `FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`.
/// Returns `Some((code, status, output))` when handled by IPsec-GW, or `None` to fall through
/// to standard `swanctl` init script control (e.g. `off`/`stop` when IPsec-GW is inactive).
fn apply_swanctl_ipsec_action_locked(
    root: &Path,
    action: &str,
    script_str: &str,
    ipsec_active: bool,
    ops: &mut dyn SwanctlIpsecOps,
) -> Option<(i32, &'static str, String)> {
    match action {
        "restart" => {
            if let Err(e) = ops.disarm_proxy_npu() {
                return Some((-1, "failed", format!("NPU TUN disarm failed: {e}")));
            }
            match ops.cmd_restart(root) {
                Ok(out) => {
                    ops.apply_sec_tuning();
                    Some((0, "ok", out))
                }
                Err(e) => {
                    let note = ops
                        .reconcile_proxy_npu()
                        .err()
                        .map(|re| format!(" (NPU reconcile failed: {re})"))
                        .unwrap_or_default();
                    Some((-1, "failed", format!("{e}{note}")))
                }
            }
        }
        "on" | "start" => {
            if let Err(e) = ops.disarm_proxy_npu() {
                return Some((-1, "failed", format!("NPU TUN disarm failed: {e}")));
            }
            match ops.cmd_up(root) {
                Ok(out) => {
                    ops.apply_sec_tuning();
                    Some((0, "ok", out))
                }
                Err(e) => {
                    let note = ops
                        .reconcile_proxy_npu()
                        .err()
                        .map(|re| format!(" (NPU reconcile failed: {re})"))
                        .unwrap_or_default();
                    Some((-1, "failed", format!("{e}{note}")))
                }
            }
        }
        "off" | "stop" if ipsec_active => {
            let res = match ops.cmd_down(root) {
                Ok(out) => (0, "ok", out),
                Err(e) => (-1, "failed", e),
            };
            let _ = ops.reconcile_proxy_npu();
            ops.stop_swanctl_init(script_str, action == "off");
            Some(res)
        }
        _ => None,
    }
}

fn apply_optional_plugin_action_live(
    name: &str,
    action: &str,
    script_str: &str,
) -> (i32, &'static str, String) {
    let turn_on = matches!(action, "on" | "start" | "restart");
    let exec_inner = || -> (i32, &'static str, String) {
        // `swanctl`: delegate directly to `ferro_ipsec` when IPsec-GW is installed
        // (`restart` -> true `cmd_restart`, `on`/`start` -> disarm NPU + `cmd_up` + `apply_sec_tuning`,
        // `off`/`stop` -> `cmd_down` + `reconcile_proxy_npu_offload_locked`).
        if name == "swanctl"
            && (Path::new("/usr/sbin/ferro-ipsec").exists()
                || Path::new("/usr/sbin/ipsec-gw-ctl").exists())
        {
            let ipsec_active = Path::new("/etc/ipsec-gw/enabled").exists()
                || read_uci_opt_bool(None, "/etc/config/ipsec_gw", "ipsec_gw", "enabled")
                    .unwrap_or(false);
            let mut ops = LiveSwanctlIpsecOps;
            if let Some(res) = apply_swanctl_ipsec_action_locked(
                Path::new("/"),
                action,
                script_str,
                ipsec_active,
                &mut ops,
            ) {
                std::thread::sleep(std::time::Duration::from_millis(150));
                return res;
            }
        }

        sync_optional_plugin_uci_live(name, turn_on);

        if turn_on {
            if let Some((prereq_init, prereq_sock)) = optional_plugin_prereq_service(name) {
                if Path::new(prereq_init).exists() {
                    if action == "on" {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            prereq_init,
                            &["enable"],
                            8000,
                        );
                    }
                    if !Path::new(prereq_sock).exists() {
                        let start_res = crate::live_hw::run_cmd_capture_timeout(
                            prereq_init,
                            &["start"],
                            8000,
                        );
                        if start_res.is_ok() {
                            for _ in 0..10 {
                                if Path::new(prereq_sock).exists() {
                                    break;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(100));
                            }
                        }
                        if !Path::new(prereq_sock).exists() {
                            match start_res {
                                Ok((code, out, err)) if code != 0 => {
                                    let detail = merge_cmd_output(out, err);
                                    let msg = if detail.trim().is_empty() {
                                        format!(
                                            "prerequisite {prereq_init} failed to start (exit={code}); {prereq_sock} not ready"
                                        )
                                    } else {
                                        format!(
                                            "prerequisite {prereq_init} failed to start (exit={code}): {}",
                                            detail.trim()
                                        )
                                    };
                                    return (code, "failed", msg);
                                }
                                Err(e) => {
                                    return (
                                        -1,
                                        "failed",
                                        format!("prerequisite {prereq_init} failed to start: {e}"),
                                    );
                                }
                                Ok(_) => {}
                            }
                        }
                    }
                }
            }
        }

        let cmd_timeout = if name == "swanctl" { 40_000 } else { 8000 };
        let res = if matches!(action, "on" | "off") {
            if turn_on {
                let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["enable"], 8000);
                let start_verb = if matches!(
                    name,
                    "ddnsto" | "ksmbd" | "miniupnpd" | "zmeshd" | "prplmesh"
                ) {
                    "restart"
                } else {
                    "start"
                };
                match crate::live_hw::run_cmd_capture_timeout(script_str, &[start_verb], cmd_timeout)
                {
                    Ok((code, out, err)) => (
                        code,
                        if code == 0 { "ok" } else { "failed" },
                        merge_cmd_output(out, err),
                    ),
                    Err(e) => (-1, "failed", e),
                }
            } else {
                let stop_res =
                    match crate::live_hw::run_cmd_capture_timeout(script_str, &["stop"], cmd_timeout)
                    {
                        Ok((code, out, err)) => (
                            code,
                            if code == 0 { "ok" } else { "failed" },
                            merge_cmd_output(out, err),
                        ),
                        Err(e) => (-1, "failed", e),
                    };
                let _ = crate::live_hw::run_cmd_capture_timeout(script_str, &["disable"], 8000);
                stop_res
            }
        } else {
            let verb = if action == "restart" && name == "zte-fttrd" {
                "restart"
            } else {
                action
            };
            match crate::live_hw::run_cmd_capture_timeout(script_str, &[verb], cmd_timeout) {
                Ok((code, out, err)) => (
                    code,
                    if code == 0 { "ok" } else { "failed" },
                    merge_cmd_output(out, err),
                ),
                Err(e) => (-1, "failed", e),
            }
        };
        if name == "zte-fttrd" {
            notify_fttr_config_change_live();
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
        res
    };

    if name == "swanctl" {
        // Strict lock order: IPSEC_GW_LOCK -> PROXY_CTL_LOCK.
        crate::ipsec_gw::with_ipsec_gw_lock(|| crate::app_store::with_proxy_ctl_lock(exec_inner))
    } else {
        exec_inner()
    }
}

fn build_system_services_json(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> String {
    let init_dir = resolve_in_sysroot(sysroot, "/etc/init.d");
    let mut names = Vec::new();
    if let Ok(rd) = fs::read_dir(&init_dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    let ubus_running = fetch_ubus_service_running(sysroot);
    let (plugin_procs, proc_running, proc_present) = scan_service_procs(sysroot, &names);
    let has_runtime_probe = sysroot.is_none() || proc_present || ubus_running.is_some();
    let receipt = build_read_receipt(
        board,
        init_dir.exists(),
        HwProgrammed::NotApplicable,
        "init.d service inventory with procd/proc running state, managed-core markers, and optional plugin RSS",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("services");
    for name in &names {
        let protected = PROTECTED_CORE_SERVICES.contains(&name.as_str());
        let rc_enabled = crate::live_hw::check_init_enabled(sysroot, name);
        let enabled = match name.as_str() {
            "ttyd" => rc_enabled && read_ttyd_uci_enabled(sysroot).unwrap_or(false),
            "ddnsto" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/ddnsto", "ddnsto", "enabled")
                        .unwrap_or(true)
            }
            "miniupnpd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/upnpd", "upnpd", "enabled")
                        .unwrap_or(true)
            }
            "zte-fttrd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/zte_fttr", "fttr", "enabled")
                        .unwrap_or(true)
            }
            "sqm-npu" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/sqm-npu", "wan", "enabled")
                        .unwrap_or(true)
            }
            "ksmbd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/ksmbd", "globals", "enabled")
                        .unwrap_or(true)
            }
            "zmeshd" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/zmesh", "zmesh", "enabled")
                        .unwrap_or(false)
            }
            "zmesh-agent" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/zmesh", "zmesh", "agent_enabled")
                        .unwrap_or(false)
            }
            "prplmesh" => {
                rc_enabled
                    && read_uci_opt_bool(sysroot, "/etc/config/prplmesh", "prplmesh", "enabled")
                        .unwrap_or(false)
            }
            _ => rc_enabled,
        };
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_bool("protected_core", protected);
        w.kv_bool("enabled", enabled);
        if let Some(&(running_proc, rss_kb)) = plugin_procs.get(name.as_str()) {
            let running = running_proc
                || ubus_running
                    .as_ref()
                    .and_then(|m| m.get(name.as_str()).copied())
                    .unwrap_or(false);
            w.kv_bool("running", running);
            w.kv_u64("rss_kb", rss_kb);
        } else if has_runtime_probe {
            let running = ubus_running
                .as_ref()
                .and_then(|m| m.get(name.as_str()).copied())
                .unwrap_or(false)
                || proc_running.contains(name.as_str());
            w.kv_bool("running", running);
        }
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

pub fn handle_system_services_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let body = if sysroot.is_none() {
        cached_live_services_json(TTL_SYSTEM_SERVICES_MS, || {
            build_system_services_json(None, board)
        })
    } else {
        build_system_services_json(sysroot, board)
    };
    HttpResponse::json(200, body)
}

pub fn handle_system_service_action(
    name: &str,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if !matches!(
        action,
        "start" | "stop" | "restart" | "reload" | "enable" | "disable" | "on" | "off"
    ) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "unsupported service action", request_id);
    }
    if name.contains('/') || name.contains("..") || name.is_empty() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid service name", request_id);
    }
    if PROTECTED_CORE_SERVICES.contains(&name) && matches!(action, "stop" | "disable" | "off") {
        return HttpResponse::error_json_reason(
            409,
            "AUTHORITY_VIOLATION",
            "refusing raw stop/disable/off on managed core control-plane service",
            request_id,
            "protected_core_service",
        );
    }
    let script = resolve_in_sysroot(sysroot, &format!("/etc/init.d/{name}"));
    if !script.exists() {
        return HttpResponse::error_json(404, "NOT_FOUND", "init.d service not found", request_id);
    }

    if name == "ddnsto"
        && matches!(action, "on" | "start" | "restart")
        && !ddnsto_has_configured_token(sysroot)
    {
        return HttpResponse::error_json_reason(
            400,
            "VALIDATION_ERROR",
            "请先在「安全与 VPN → DDNSTO」页面填写有效的 Token 后再开启服务",
            request_id,
            "ddnsto_token_missing",
        );
    }
    if name == "zte-fttrd"
        && matches!(action, "on" | "start" | "restart")
        && board.fttr_matrix.support_tier == zte_npu_ctl::fttr::FttrSupportTier::Unsupported
    {
        return HttpResponse::error_json_reason(
            409,
            "BOARD_CAPABILITY_UNSUPPORTED",
            "当前主板硬件不支持 FTTR 从光猫控制",
            request_id,
            "fttr_unsupported_on_board",
        );
    }

    let is_managed_plugin = matches!(
        name,
        "swanctl"
            | "ddnsto"
            | "zte-fttrd"
            | "zmeshd"
            | "zmesh-agent"
            | "prplmesh"
            | "ksmbd"
            | "miniupnpd"
    );
    let live = is_live_openwrt_sysroot(sysroot);
    let (exit_code, status_str, output) = if live {
        let script_str = script.to_string_lossy().to_string();
        if name == "ferro-apid" && matches!(action, "restart" | "reload") {
            let cmd = format!("sleep 1 && exec /etc/init.d/ferro-apid {action}");
            match spawn_detached_shell_cmd(&cmd) {
                Ok(()) => (0, "accepted", "scheduled detached self-restart".to_string()),
                Err(e) => (-1, "failed", e),
            }
        } else if matches!(action, "on" | "off")
            || ((is_managed_plugin || optional_plugin_prereq_service(name).is_some())
                && matches!(action, "start" | "stop" | "restart"))
        {
            apply_optional_plugin_action_live(name, action, &script_str)
        } else {
            if name == "ttyd" {
                let ttyd_ref = find_live_uci_section_ref("ttyd", "ttyd", |_| true)
                    .unwrap_or_else(|| "ttyd.@ttyd[0]".to_string());
                if matches!(action, "start" | "restart" | "enable") {
                    let _ = uci_set(&format!("{ttyd_ref}.enable"), "1");
                    let _ = run_uci_cmd(&["commit", "ttyd"]);
                } else if matches!(action, "stop" | "disable") {
                    let _ = uci_set(&format!("{ttyd_ref}.enable"), "0");
                    let _ = run_uci_cmd(&["commit", "ttyd"]);
                }
            }
            match crate::live_hw::run_cmd_capture_timeout(&script_str, &[action], 8000) {
                Ok((code, out, err)) => {
                    (code, if code == 0 { "ok" } else { "failed" }, merge_cmd_output(out, err))
                }
                Err(e) => (-1, "failed", e),
            }
        }
    } else {
        (0, "accepted", String::new())
    };
    invalidate_system_services_cache();

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("service '{name}' action '{action}' {status_str} (exit={exit_code})"),
    );
    let mut w = JsonWriter::with_capacity(output.len() + 512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("name", name);
    w.kv_str("action", action);
    w.kv_bool("accepted", exit_code == 0);
    w.kv_bool("ok", exit_code == 0);
    w.kv_i64("exit_code", exit_code as i64);
    w.kv_str("status", status_str);
    w.kv_bool("applied_live", live);
    w.kv_str("output", &output);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod running_state_tests {
    use super::super::super::shared::{resp_body, tmp_dir};
    use super::*;

    #[test]
    fn parse_ubus_service_list_handles_multi_instance_running_and_stopped() {
        let raw = r#"{
            "dnsmasq": {
                "instances": {
                    "cfg01411c": { "running": true, "pid": 2100 }
                }
            },
            "dropbear": {
                "instances": {
                    "inst1": { "running": false },
                    "inst2": { "running": true, "pid": 1820 }
                }
            },
            "firewall": {
                "instances": {}
            },
            "stopped_svc": {
                "instances": {
                    "main": { "running": false }
                }
            }
        }"#;
        let map = parse_ubus_service_list_json(raw);
        assert_eq!(map.get("dnsmasq"), Some(&true));
        assert_eq!(map.get("dropbear"), Some(&true));
        assert_eq!(map.get("firewall"), Some(&false));
        assert_eq!(map.get("stopped_svc"), Some(&false));
        assert!(parse_ubus_service_list_json("not json").is_empty());
    }

    #[test]
    fn system_services_get_emits_running_state_for_all_services_via_ubus_and_proc_fallback() {
        let dir = tmp_dir("sys_svc_running");
        let sysroot = dir.join("sys");
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/rc.d")).unwrap();
        fs::create_dir_all(sysroot.join("tmp")).unwrap();
        fs::create_dir_all(sysroot.join("proc/201")).unwrap();
        fs::create_dir_all(sysroot.join("proc/202")).unwrap();
        fs::create_dir_all(sysroot.join("proc/203")).unwrap();

        for svc in [
            "ferro-apid",
            "uhttpd",
            "dropbear",
            "dnsmasq",
            "cron",
            "network",
            "stopped-daemon",
        ] {
            fs::write(sysroot.join(format!("etc/init.d/{svc}")), "#!/bin/sh\n").unwrap();
        }
        fs::write(sysroot.join("etc/rc.d/S50ferro-apid"), "").unwrap();

        // procd ubus fixture marks uhttpd & dnsmasq running, dropbear stopped
        fs::write(
            sysroot.join("tmp/ubus_service_list.json"),
            r#"{
                "uhttpd": {"instances": {"main": {"running": true, "pid": 1001}}},
                "dnsmasq": {"instances": {"cfg01": {"running": true, "pid": 1002}}},
                "dropbear": {"instances": {"instance1": {"running": false}}}
            }"#,
        )
        .unwrap();

        // `/proc` fallback marks ferro-apid & cron (via crond alias) running; zombie network ignored
        fs::write(sysroot.join("proc/201/comm"), "ferro-apid\n").unwrap();
        fs::write(sysroot.join("proc/201/status"), "State:\tS (sleeping)\nVmRSS:\t2048 kB\n")
            .unwrap();
        fs::write(sysroot.join("proc/202/comm"), "crond\n").unwrap();
        fs::write(sysroot.join("proc/202/status"), "State:\tS (sleeping)\nVmRSS:\t512 kB\n")
            .unwrap();
        fs::write(sysroot.join("proc/203/comm"), "netifd\n").unwrap();
        fs::write(sysroot.join("proc/203/status"), "State:\tZ (zombie)\nVmRSS:\t128 kB\n")
            .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let body = resp_body(&handle_system_services_get(Some(&sysroot), &board));

        assert!(
            body.contains(r#"{"name":"ferro-apid","protected_core":true,"enabled":true,"running":true}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"uhttpd","protected_core":true,"enabled":false,"running":true}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"dnsmasq","protected_core":false,"enabled":false,"running":true}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"cron","protected_core":false,"enabled":false,"running":true}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"dropbear","protected_core":true,"enabled":false,"running":false}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"network","protected_core":true,"enabled":false,"running":false}"#),
            "{body}"
        );
        assert!(
            body.contains(r#"{"name":"stopped-daemon","protected_core":false,"enabled":false,"running":false}"#),
            "{body}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[derive(Default)]
    struct MockSwanctlOps {
        events: Vec<String>,
        fail_cmd: bool,
    }

    impl SwanctlIpsecOps for MockSwanctlOps {
        fn disarm_proxy_npu(&mut self) -> Result<(), String> {
            self.events.push("disarm_npu".to_string());
            Ok(())
        }
        fn reconcile_proxy_npu(&mut self) -> Result<(), String> {
            self.events.push("reconcile_npu".to_string());
            Ok(())
        }
        fn apply_sec_tuning(&mut self) {
            self.events.push("apply_sec_tuning".to_string());
        }
        fn cmd_up(&mut self, _root: &Path) -> Result<String, String> {
            self.events.push("cmd_up".to_string());
            if self.fail_cmd {
                Err("CONFLICT: ferro_tproxy active".to_string())
            } else {
                Ok("up ok".to_string())
            }
        }
        fn cmd_down(&mut self, _root: &Path) -> Result<String, String> {
            self.events.push("cmd_down".to_string());
            Ok("down ok".to_string())
        }
        fn cmd_restart(&mut self, _root: &Path) -> Result<String, String> {
            self.events.push("cmd_restart".to_string());
            Ok("restart ok".to_string())
        }
        fn stop_swanctl_init(&mut self, _script_str: &str, disable: bool) {
            self.events.push(format!("stop_init(disable={disable})"));
        }
    }

    #[test]
    fn swanctl_service_actions_run_true_restart_and_sync_npu_offload() {
        let root = Path::new("/tmp/nonexistent-swanctl-test");

        // 1. `restart` runs true `cmd_restart` (NOT `cmd_up`), with NPU disarm + apply_sec_tuning
        let mut ops = MockSwanctlOps::default();
        let res = apply_swanctl_ipsec_action_locked(root, "restart", "/etc/init.d/swanctl", true, &mut ops);
        assert_eq!(res, Some((0, "ok", "restart ok".to_string())));
        assert_eq!(ops.events, vec!["disarm_npu", "cmd_restart", "apply_sec_tuning"]);

        // 2. `on` / `start` calls disarm_npu -> cmd_up -> apply_sec_tuning
        let mut ops_on = MockSwanctlOps::default();
        let res_on = apply_swanctl_ipsec_action_locked(root, "start", "/etc/init.d/swanctl", false, &mut ops_on);
        assert_eq!(res_on, Some((0, "ok", "up ok".to_string())));
        assert_eq!(ops_on.events, vec!["disarm_npu", "cmd_up", "apply_sec_tuning"]);

        // 3. `on` failure reconciles proxy NPU offload back
        let mut ops_fail = MockSwanctlOps { fail_cmd: true, ..Default::default() };
        let res_fail = apply_swanctl_ipsec_action_locked(root, "on", "/etc/init.d/swanctl", false, &mut ops_fail);
        assert_eq!(res_fail.as_ref().map(|r| (r.0, r.1)), Some((-1, "failed")));
        assert_eq!(ops_fail.events, vec!["disarm_npu", "cmd_up", "reconcile_npu"]);

        // 4. `off` / `stop` when ipsec_active calls cmd_down -> reconcile_npu -> stop_init
        let mut ops_off = MockSwanctlOps::default();
        let res_off = apply_swanctl_ipsec_action_locked(root, "off", "/etc/init.d/swanctl", true, &mut ops_off);
        assert_eq!(res_off, Some((0, "ok", "down ok".to_string())));
        assert_eq!(ops_off.events, vec!["cmd_down", "reconcile_npu", "stop_init(disable=true)"]);

        // 5. `off` when ipsec_active == false returns None so standard swanctl init handles it untouched
        let mut ops_idle = MockSwanctlOps::default();
        assert_eq!(
            apply_swanctl_ipsec_action_locked(root, "off", "/etc/init.d/swanctl", false, &mut ops_idle),
            None
        );
        assert!(ops_idle.events.is_empty());
    }

    #[test]
    fn services_ttl_cache_hits_within_3s_and_invalidates_on_action() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        invalidate_system_services_cache();
        let calls = AtomicUsize::new(0);
        let first = cached_live_services_json(TTL_SYSTEM_SERVICES_MS, || {
            calls.fetch_add(1, Ordering::SeqCst);
            "{\"services\":[{\"name\":\"a\"}]}".to_string()
        });
        let second = cached_live_services_json(TTL_SYSTEM_SERVICES_MS, || {
            calls.fetch_add(1, Ordering::SeqCst);
            "{\"services\":[{\"name\":\"b\"}]}".to_string()
        });
        assert_eq!(first, "{\"services\":[{\"name\":\"a\"}]}");
        assert_eq!(second, first);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let dir = tmp_dir("sys_svc_cache_inv");
        let sysroot = dir.join("sys");
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::write(sysroot.join("etc/init.d/cron"), "#!/bin/sh\n").unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let act = handle_system_service_action("cron", "restart", Some(&sysroot), &board, "req-1");
        assert_eq!(act.status, 200);

        let third = cached_live_services_json(TTL_SYSTEM_SERVICES_MS, || {
            calls.fetch_add(1, Ordering::SeqCst);
            "{\"services\":[{\"name\":\"b\"}]}".to_string()
        });
        assert_eq!(third, "{\"services\":[{\"name\":\"b\"}]}");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        invalidate_system_services_cache();
        let _ = fs::remove_dir_all(&dir);
    }
}
