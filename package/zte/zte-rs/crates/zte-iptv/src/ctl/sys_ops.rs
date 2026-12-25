// SPDX-License-Identifier: GPL-2.0-only
//! Low-level Linux UCI (`ferro_common::uci::UciPackage`), sysfs, procfs,
//! flock (`ferro_common::locks::FERRO_IPTV_LOCK`), and ip-route adapters for `zte-iptv-ctl`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::locks::{self, FERRO_IPTV_LOCK};
use ferro_common::uci::UciPackage;
use zte_sys::libc_ffi;
use zte_sys::sysfs::{read_text, read_trimmed, resolve_path, sysroot, write_text};

use crate::ctl::domain::{
    add_unique_word, ascii_to_hex, build_option60_payload_hex, extract_base_port, ipcalc_v4,
    is_candidate_lan_port, is_safe_sysfs_dev_name, is_valid_netdev_name, normalize_hex_str,
    order_lan_ports, parse_kv_value, resolve_bridge_port_specs, resolve_force_igmp_version,
    Opt60Config,
};
use crate::net_ffi::{syslog_close, syslog_msg, syslog_open, LOG_ERR, LOG_INFO, LOG_WARNING};

pub const LOCK_FILE: &str = FERRO_IPTV_LOCK;
pub const STATE_DIR: &str = "/var/run/zte-iptv";
pub const OMC_STATE_DIR: &str = "/var/run/zte-iptv-omcproxy";
pub const MSD_STATE_DIR: &str = "/var/run/zte-iptv-msd";
pub const OMC_STATUS_FILE: &str = "/var/run/zte-iptv-omcproxy/status.json";
pub const MSD_STATUS_FILE: &str = "/var/run/zte-iptv-msd/status.json";
pub const OMC_RUNTIME_CFG: &str = "/var/run/zte-iptv-omcproxy/runtime.cfg";
pub const MSD_RUNTIME_CFG: &str = "/var/run/zte-iptv-msd/runtime.cfg";
pub const OMC_NFT_IN: &str = "/usr/share/nftables.d/chain-pre/input/20-zte-iptv-omcproxy.nft";
pub const OMC_NFT_FWD: &str = "/usr/share/nftables.d/chain-pre/forward/20-zte-iptv-omcproxy.nft";
pub const OMC_LEGACY_NFT_IN: &str =
    "/usr/share/nftables.d/chain-prepend/input/20-zte-iptv-omcproxy.nft";
pub const OMC_LEGACY_NFT_FWD: &str =
    "/usr/share/nftables.d/chain-prepend/forward/20-zte-iptv-omcproxy.nft";
pub const MSD_NFT_IN: &str = "/usr/share/nftables.d/chain-pre/input/21-zte-iptv-msd.nft";
pub const MSD_LEGACY_NFT_IN: &str =
    "/usr/share/nftables.d/chain-prepend/input/21-zte-iptv-msd.nft";

pub fn sysroot_path() -> PathBuf {
    sysroot()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn is_offline_sysroot() -> bool {
    sysroot().is_some()
}

/// RAII flock guard backed by `ferro_common::locks::FERRO_IPTV_LOCK` (`FD_CLOEXEC`).
pub struct FlockGuard {
    _lock: FileLock,
}

impl FlockGuard {
    pub fn acquire() -> Result<Self, String> {
        Self::acquire_bounded(Duration::from_secs(10))
    }

    pub fn acquire_bounded(timeout: Duration) -> Result<Self, String> {
        let root = sysroot_path();
        let deadline = Instant::now() + timeout;
        loop {
            match locks::try_acquire_under(&root, LOCK_FILE) {
                Ok(Some(lock)) => return Ok(Self { _lock: lock }),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err("另一个 zte-iptv-ctl 任务正在执行，请稍后重试".to_string());
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    return Err("另一个 zte-iptv-ctl 任务正在执行，请稍后重试".to_string());
                }
            }
        }
    }
}

pub fn log_info(msg: &str) {
    if is_offline_sysroot() {
        return;
    }
    syslog_open("zte-iptv");
    syslog_msg(LOG_INFO, msg);
    syslog_close();
}

pub fn log_warn_tag(tag: &str, msg: &str) {
    if is_offline_sysroot() {
        return;
    }
    syslog_open(tag);
    syslog_msg(LOG_WARNING, msg);
    syslog_close();
}

pub fn log_err(msg: &str) {
    if is_offline_sysroot() {
        return;
    }
    syslog_open("zte-iptv");
    syslog_msg(LOG_ERR, msg);
    syslog_close();
}

pub fn is_executable(abs_path: &str) -> bool {
    let p = resolve_path(abs_path);
    fs::metadata(&p)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn has_staged_uci_delta(pkg: &str) -> bool {
    if std::env::var_os("ZTE_UCI_USE_CLI").is_some() {
        return true;
    }
    let delta = resolve_path(&format!("/tmp/.uci/{pkg}"));
    fs::metadata(delta).map(|m| m.len() > 0).unwrap_or(false)
}

/// Load a UCI package via zero-fork `ferro_common::uci::UciPackage`.
/// On live hosts, flushes any externally staged `/tmp/.uci/<pkg>` delta first so changes are not lost.
pub fn load_uci_pkg(pkg: &str) -> Result<UciPackage, String> {
    if !is_offline_sysroot() && has_staged_uci_delta(pkg) {
        let _ = run_quiet("uci", &["-q", "commit", pkg]);
    }
    UciPackage::load_or_empty(&sysroot_path(), pkg)
        .map_err(|e| format!("failed to load UCI package {pkg}: {e}"))
}

/// Load a read-only snapshot of a UCI package without modifying `/tmp/.uci`.
pub fn load_uci_pkg_ro(pkg: &str) -> Option<UciPackage> {
    UciPackage::load_or_empty(&sysroot_path(), pkg).ok()
}

/// Fast zero-fork UCI option/list read, deferring to `uci -q get` only when staged deltas exist.
pub fn uci_get(spec: &str) -> Option<String> {
    let pkg = spec.split('.').next()?;
    if !is_offline_sysroot() && has_staged_uci_delta(pkg) {
        let out = Command::new("uci").args(["-q", "get", spec]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let mut parts = spec.splitn(3, '.');
    let pkg_name = parts.next()?;
    let sec_spec = parts.next()?;
    let opt = parts.next();
    let p = UciPackage::load(&sysroot_path(), pkg_name).ok()?;
    let sec_idx = p.resolve_section(sec_spec)?;
    let sec = &p.sections()[sec_idx];
    match opt {
        None => Some(sec.stype().to_string()),
        Some(o) => {
            if let Some(v) = sec.get(o) {
                Some(v.to_string())
            } else {
                let list = sec.get_list(o);
                if list.is_empty() {
                    None
                } else {
                    Some(list.join(" "))
                }
            }
        }
    }
}

pub fn uci_get_list(spec: &str) -> Vec<String> {
    let Some(pkg) = spec.split('.').next() else {
        return Vec::new();
    };
    if !is_offline_sysroot() && has_staged_uci_delta(pkg) {
        if let Ok(out) = Command::new("uci")
            .args(["-q", "-d", "\n", "get", spec])
            .output()
        {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
            }
        }
        return Vec::new();
    }
    let mut parts = spec.splitn(3, '.');
    let (Some(pkg_name), Some(sec_spec), Some(opt)) = (parts.next(), parts.next(), parts.next())
    else {
        return Vec::new();
    };
    let Ok(p) = UciPackage::load(&sysroot_path(), pkg_name) else {
        return Vec::new();
    };
    let Some(sec_idx) = p.resolve_section(sec_spec) else {
        return Vec::new();
    };
    let sec = &p.sections()[sec_idx];
    let list = sec.get_list(opt);
    if !list.is_empty() {
        return list.into_iter().map(String::from).collect();
    }
    if let Some(v) = sec.get(opt) {
        if !v.is_empty() {
            return vec![v.to_string()];
        }
    }
    Vec::new()
}

pub fn uci_get_words(spec: &str) -> Vec<String> {
    uci_get(spec)
        .unwrap_or_default()
        .split_whitespace()
        .map(|s| s.to_string())
        .collect()
}

pub fn uci_get_or(spec: &str, default: &str) -> String {
    uci_get(spec)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub fn uci_exists(spec: &str) -> bool {
    uci_get(spec).is_some()
}

/// Delete all named sections starting with `prefix` in an in-memory [`UciPackage`].
pub fn delete_prefixed_sections_in_pkg(pkg: &mut UciPackage, prefix: &str) -> bool {
    let names: Vec<String> = pkg
        .sections()
        .iter()
        .filter_map(|s| s.name().filter(|n| n.starts_with(prefix)).map(String::from))
        .collect();
    let mut changed = false;
    for name in names {
        if pkg.delete_section(&name) {
            changed = true;
        }
    }
    changed
}

/// Update `list ports` on a bridge device section inside an in-memory `network` [`UciPackage`].
pub fn set_bridge_ports_in_pkg(
    net_pkg: &mut UciPackage,
    sec: &str,
    ports_list: &[String],
    spec_pool: &[String],
) -> bool {
    let cur_raw = get_section_ports_raw_from_pkg(net_pkg, sec);
    let new_list = resolve_bridge_port_specs(ports_list, &cur_raw, spec_pool);
    net_pkg.delete_option(sec, "ifname");
    let refs: Vec<&str> = new_list.iter().map(String::as_str).collect();
    net_pkg.set_list(sec, "ports", &refs);
    net_pkg.resolve_section(sec).is_some()
}

pub fn get_section_ports_raw_from_pkg(net_pkg: &UciPackage, sec: &str) -> Vec<String> {
    if sec.is_empty() {
        return Vec::new();
    }
    let list_ports = net_pkg.get_list(sec, "ports");
    if !list_ports.is_empty() {
        return list_ports
            .into_iter()
            .flat_map(|s| s.split_whitespace())
            .map(String::from)
            .collect();
    }
    if let Some(opt_ports) = net_pkg.get(sec, "ports") {
        let words: Vec<String> = opt_ports.split_whitespace().map(String::from).collect();
        if !words.is_empty() {
            return words;
        }
    }
    let list_if = net_pkg.get_list(sec, "ifname");
    if !list_if.is_empty() {
        return list_if
            .into_iter()
            .flat_map(|s| s.split_whitespace())
            .map(String::from)
            .collect();
    }
    net_pkg
        .get(sec, "ifname")
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

pub fn ensure_pkg_section_and_set(
    pkg_name: &str,
    section: &str,
    stype: &str,
    key: Option<&str>,
    val: Option<&str>,
) -> bool {
    let Ok(mut pkg) = load_uci_pkg(pkg_name) else {
        return false;
    };
    pkg.ensure_named_section(stype, section);
    if let (Some(k), Some(v)) = (key, val) {
        pkg.set(section, k, v);
    }
    pkg.save_if_dirty().is_ok()
}

/// Detect DSA switch internal S-VLAN transport VIDs (59..62) via driver/DT (zero board-name hardcoding).
pub fn detect_dsa_reserved_vids() -> Vec<u16> {
    if let Ok(env_val) = std::env::var("ZTE_IPTV_RESERVED_VIDS") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return trimmed
                .split_whitespace()
                .filter_map(|t| t.parse::<u16>().ok())
                .collect();
        }
    }

    let mdio_dir = resolve_path("/sys/bus/mdio_bus/drivers/rtl8372n");
    if let Ok(entries) = fs::read_dir(&mdio_dir) {
        for ent in entries.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if name.contains(':') {
                    return vec![59, 60, 61, 62];
                }
            }
        }
    }

    let dt_root = resolve_path("/proc/device-tree");
    if dt_root.is_dir() && dt_contains_compat(&dt_root, "zte,zx279133-rtl8372n", 3) {
        return vec![59, 60, 61, 62];
    }
    Vec::new()
}

fn dt_contains_compat(dir: &Path, needle: &str, max_depth: usize) -> bool {
    if max_depth == 0 {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        if path.is_dir() {
            let compat = path.join("compatible");
            if let Ok(bytes) = fs::read(&compat) {
                if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                    return true;
                }
            }
            if max_depth > 1 && dt_contains_compat(&path, needle, max_depth - 1) {
                return true;
            }
        }
    }
    false
}

/// Locate anonymous or named `network.@device[*]` section for `br-lan` inside a loaded `UciPackage`.
pub fn find_br_lan_section_in_pkg(net_pkg: &UciPackage) -> Option<String> {
    let target_br = net_pkg
        .get("lan", "device")
        .filter(|s| !s.is_empty())
        .unwrap_or("br-lan");

    for (idx, sec) in net_pkg.sections_of_type("device").into_iter().enumerate() {
        if sec.get("name") == Some(target_br) {
            return Some(
                sec.name()
                    .map(String::from)
                    .unwrap_or_else(|| format!("@device[{idx}]")),
            );
        }
    }
    None
}

/// Locate anonymous or named `network.@device[*]` section for `br-lan` (zero hardcoding).
pub fn find_br_lan_section() -> Option<String> {
    let pkg = UciPackage::load(&sysroot_path(), "network").ok()?;
    find_br_lan_section_in_pkg(&pkg)
}

pub fn get_section_ports_raw(sec: &str) -> Vec<String> {
    if sec.is_empty() {
        return Vec::new();
    }
    let ports = uci_get_words(&format!("network.{sec}.ports"));
    if !ports.is_empty() {
        return ports;
    }
    uci_get_words(&format!("network.{sec}.ifname"))
}

pub fn get_section_ports(sec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in get_section_ports_raw(sec) {
        add_unique_word(&mut out, extract_base_port(&tok));
    }
    out
}

pub fn get_tracked_pulled_ports() -> Vec<String> {
    let mut out = Vec::new();
    for tok in uci_get_words("zte_iptv.main._pulled_ports") {
        let base = extract_base_port(&tok);
        if is_candidate_lan_port(base) {
            add_unique_word(&mut out, base);
        }
    }
    for tok in uci_get_words("network.zte_iptv_br.ports") {
        let base = extract_base_port(&tok);
        if is_candidate_lan_port(base) {
            add_unique_word(&mut out, base);
        }
    }
    order_lan_ports(&out)
}

pub fn get_full_lan_pool(br_sec: Option<&str>) -> Vec<String> {
    let cur = br_sec.map(get_section_ports).unwrap_or_default();
    let pulled = get_tracked_pulled_ports();
    let mut out = Vec::new();
    for tok in cur.iter().chain(pulled.iter()) {
        let base = extract_base_port(tok);
        if is_candidate_lan_port(base) {
            add_unique_word(&mut out, base);
        }
    }
    order_lan_ports(&out)
}

pub fn find_pon_netdev() -> Option<String> {
    let drv_dir = resolve_path("/sys/bus/platform/drivers/zx279133-pon");
    if let Ok(entries) = fs::read_dir(&drv_dir) {
        let mut dev_dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        dev_dirs.sort();
        for d in dev_dirs {
            let net_dir = d.join("net");
            if let Ok(nets) = fs::read_dir(&net_dir) {
                let mut names: Vec<String> = nets
                    .flatten()
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                    .collect();
                names.sort();
                if let Some(first) = names.into_iter().next() {
                    return Some(first);
                }
            }
        }
    }
    if let Some(dev) = uci_get("pon.main.device").filter(|s| !s.is_empty()) {
        if resolve_path(&format!("/sys/class/net/{dev}")).is_dir() {
            return Some(dev);
        }
    }
    if resolve_path("/sys/class/net/pon").is_dir() {
        return Some("pon".to_string());
    }
    None
}

pub fn discover_wan_candidates() -> Vec<String> {
    let mut list = Vec::new();
    if let Some(pon_dev) = find_pon_netdev() {
        add_unique_word(&mut list, &pon_dev);
    }
    let wan_u = uci_get("network.wan.device")
        .filter(|s| !s.is_empty())
        .or_else(|| uci_get("network.wan.ifname").filter(|s| !s.is_empty()));
    if let Some(w) = wan_u {
        let base = w.split('.').next().unwrap_or("");
        if !base.is_empty() && !base.starts_with("br-") && !base.starts_with('@') {
            add_unique_word(&mut list, base);
        }
    }
    for p in ["pon", "wan", "eth0", "eth1"] {
        if resolve_path(&format!("/sys/class/net/{p}")).is_dir() {
            add_unique_word(&mut list, p);
        }
    }
    list
}

pub fn resolve_wan_dev() -> String {
    if let Some(cfg_dev) = uci_get("zte_iptv.main.wan_dev").filter(|s| !s.is_empty() && s != "auto")
    {
        let base = cfg_dev.split('.').next().unwrap_or(&cfg_dev);
        if !base.is_empty() {
            return base.to_string();
        }
    }
    if let Some(pon_dev) = find_pon_netdev() {
        return pon_dev;
    }
    let wan_u = uci_get("network.wan.device")
        .filter(|s| !s.is_empty())
        .or_else(|| uci_get("network.wan.ifname").filter(|s| !s.is_empty()));
    if let Some(w) = wan_u {
        let base = w.split('.').next().unwrap_or("");
        if !base.is_empty() && !base.starts_with("br-") && !base.starts_with('@') {
            return base.to_string();
        }
    }
    "pon".to_string()
}

pub fn get_iface_mac_upper(dev: &str) -> String {
    if dev.is_empty() || !is_safe_sysfs_dev_name(dev) {
        return String::new();
    }
    read_trimmed(&format!("/sys/class/net/{dev}/address"))
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default()
}

pub fn build_current_opt60_hex() -> Result<Option<String>, ()> {
    let mac_cfg = uci_get("zte_iptv.main.macaddr").unwrap_or_default();
    let wan_dev = resolve_wan_dev();
    let eff_mac = if !mac_cfg.is_empty() {
        mac_cfg.to_ascii_uppercase()
    } else {
        get_iface_mac_upper(&wan_dev)
    };
    let cfg = Opt60Config {
        auth_type: uci_get_or("zte_iptv.main.auth_type", "none"),
        vendorid: uci_get("zte_iptv.main.vendorid").unwrap_or_default(),
        opt60_hex: uci_get("zte_iptv.main.opt60_hex").unwrap_or_default(),
        auth_algo: uci_get_or("zte_iptv.main.auth_algo", "plain"),
        auth_user: uci_get("zte_iptv.main.auth_user").unwrap_or_default(),
        auth_pass: uci_get("zte_iptv.main.auth_pass").unwrap_or_default(),
        auth_vendor: uci_get_or("zte_iptv.main.auth_vendor", "CTCIPTV"),
        auth_template: uci_get_or("zte_iptv.main.auth_template", "{vendor}|{user}|{pass}"),
        eff_mac_upper: eff_mac,
        timestamp_sec: libc_ffi::realtime_sec(),
    };
    build_option60_payload_hex(&cfg)
}

pub fn get_active_opt60_hex() -> String {
    let auth_type = uci_get_or("zte_iptv.main.auth_type", "none");
    if auth_type == "ascii" {
        if let Some(vid) = uci_get("network.zte_iptv_wan.vendorid").filter(|s| !s.is_empty()) {
            return ascii_to_hex(&vid);
        }
        return String::new();
    }
    for sopt in uci_get_list("network.zte_iptv_wan.sendopts") {
        let lower = sopt.to_ascii_lowercase();
        if lower.starts_with("0x3c:") || lower.starts_with("3c:") || lower.starts_with("60:") {
            if let Some(hex) = normalize_hex_str(&sopt) {
                return hex;
            }
        }
    }
    String::new()
}

/// Zero-fork `/proc/<pid>/cmdline` check for whether a daemon (`zte-iptv-omcproxy` / `zte-iptv-msd`) is running.
pub fn is_daemon_running(daemon_name: &str) -> bool {
    let my_pid = unsafe { libc_ffi::getpid() } as u32;
    let proc_dir = resolve_path("/proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let Some(fname) = ent.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let Ok(bytes) = fs::read(ent.path().join("cmdline")) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let argv: Vec<&str> = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| std::str::from_utf8(s).ok())
            .collect();
        if let Some(a0) = argv.first() {
            let base0 = a0.rsplit('/').next().unwrap_or(a0);
            if base0 == daemon_name {
                return true;
            }
            if base0 == "zte-core" && argv.get(1).copied() == Some(daemon_name) {
                return true;
            }
        }
    }
    false
}

pub fn run_quiet(prog: &str, args: &[&str]) -> bool {
    if is_offline_sysroot() {
        return true;
    }
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run_stdout(prog: &str, args: &[&str]) -> Option<String> {
    if is_offline_sysroot() {
        return None;
    }
    let out = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn write_sysfs_quiet(abs_path: &str, val: &str) {
    let p = resolve_path(abs_path);
    if p.exists() {
        let _ = write_text(abs_path, val);
    }
}

/// Content-diffed atomic write: skips writing and returns `Ok(false)` if file bytes already match.
pub fn write_file_if_changed(abs_path: &str, content: &str, mode: u32) -> Result<bool, String> {
    let p = resolve_path(abs_path);
    if let Ok(existing) = fs::read(&p) {
        if existing == content.as_bytes() {
            return Ok(false);
        }
    }
    atomic_io::write_atomic_str(&p, content, mode)
        .map_err(|e| format!("failed to write {}: {e}", p.display()))?;
    Ok(true)
}

/// Write an atomic file under sysroot unconditionally.
pub fn write_atomic_under_root(abs_path: &str, content: &str, mode: u32) -> Result<(), String> {
    let p = resolve_path(abs_path);
    atomic_io::write_atomic_str(&p, content, mode)
        .map_err(|e| format!("failed to write {}: {e}", p.display()))
}

/// Return `true` when `zte-iptv-omcproxy` is enabled and configured to serve `br-iptv` (`zte_iptv_lan`)
/// as one of its downlinks (meaning `omcproxy` sends real IGMP queries, so kernel bridge querier must be `0`).
pub fn omcproxy_manages_briptv() -> bool {
    let Some(omc) = load_uci_pkg_ro("zte_omcproxy") else {
        return false;
    };
    if omc.get("main", "enabled") != Some("1") {
        return false;
    }
    let mut downlinks: Vec<String> = omc
        .get_list("main", "downlink")
        .into_iter()
        .flat_map(|s| s.split_whitespace())
        .map(String::from)
        .collect();
    if downlinks.is_empty() {
        if let Some(opt) = omc.get("main", "downlink") {
            downlinks = opt.split_whitespace().map(String::from).collect();
        }
    }
    downlinks
        .iter()
        .any(|d| d == "zte_iptv_lan" || d == "br-iptv")
}

/// Options controlling unified kernel sysctl & bridge flag reconciliation.
#[derive(Default)]
pub struct SysctlReconcileOpts<'a> {
    /// Additional active devices needing `rp_filter=0` (e.g. daemon uplink/downlink/igmp/ucast).
    pub extra_rp_devs: &'a [&'a str],
    /// Devices that should receive the resolved `force_igmp_version` value.
    pub igmp_devs: &'a [&'a str],
    /// Downstream bridge devices managed by `zte-iptv-omcproxy`.
    pub omc_down_bridges: &'a [&'a str],
    /// Whether `zte_omcproxy.main.snooping_guard` is active.
    pub omc_snooping_guard: bool,
    /// Whether to reconcile `br-iptv` and `brif/*` flags according to `zte_iptv` mode.
    pub apply_bridge_flags: bool,
}

/// Unified single-source-of-truth kernel sysctl and bridge flag reconciliation shared across
/// `apply.rs`, `hooks.rs`, and `daemon_init.rs`.
///
/// Guarantees:
/// - **NEVER** writes `/proc/sys/net/ipv4/conf/default/rp_filter`.
/// - Checks `/proc/sys/net/ipv4/conf/all/rp_filter` (effective RPF is `max(all, dev)`), clearing it to `0`
///   when active IPTV interfaces require RPF disabled.
/// - Includes `wan_subif`, `mcast_subif`, `br-iptv`, PPPoE device (`pppoe-zte_iptv_wan` / `pppoe-zte_iptv_`
///   / `lease.env` `l3_device`), plus any daemon devices.
/// - Applies a single deterministic `force_igmp_version` precedence across `omcproxy` and `msd`.
/// - Prevents `multicast_querier` UCI/sysfs fighting and `ipoe_bridge` `multicast_snooping=0` clobbering.
pub fn reconcile_iptv_sysctls(opts: &SysctlReconcileOpts<'_>) {
    let iptv_enabled = uci_get_or("zte_iptv.main.enabled", "0") == "1";
    let mode = uci_get_or("zte_iptv.main.mode", "ipoe_wan_only");
    let auth_type = uci_get_or("zte_iptv.main.auth_type", "none");
    let bridge_snoop = uci_get_or("zte_iptv.main.bridge_igmp_snooping", "0") == "1";
    let vlan_id = uci_get("zte_iptv.main.vlan_id").unwrap_or_default();
    let mcast_vlan = uci_get("zte_iptv.main.mcast_vlan").unwrap_or_default();
    let wan_dev = resolve_wan_dev();

    let wan_subif = uci_get("network.zte_iptv_wan_dev.name")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !wan_dev.is_empty() && !vlan_id.is_empty() {
                format!("{wan_dev}.{vlan_id}")
            } else {
                String::new()
            }
        });
    let mcast_subif = uci_get("network.zte_iptv_mcast_dev.name")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !wan_dev.is_empty() && !mcast_vlan.is_empty() && mcast_vlan != vlan_id {
                format!("{wan_dev}.{mcast_vlan}")
            } else {
                String::new()
            }
        });

    let omc_enabled = uci_get_or("zte_omcproxy.main.enabled", "0") == "1";
    let omc_ver = uci_get_or("zte_omcproxy.main.igmp_version", "2");
    let msd_enabled = uci_get_or("zte_msd.main.enabled", "0") == "1";
    let msd_ver = uci_get_or("zte_msd.main.igmp_version", "0");

    // 1. Collect all active IPTV devices for targeted rp_filter=0 (NEVER default/rp_filter!)
    let mut rp_devs: Vec<String> = Vec::new();
    if iptv_enabled {
        add_unique_word(&mut rp_devs, &wan_subif);
        add_unique_word(&mut rp_devs, &mcast_subif);
        add_unique_word(&mut rp_devs, "br-iptv");
        if auth_type == "pppoe" {
            add_unique_word(&mut rp_devs, "pppoe-zte_iptv_wan");
            add_unique_word(&mut rp_devs, "pppoe-zte_iptv_");
        }
        if let Some(lease_txt) = read_text(&format!("{STATE_DIR}/lease.env")) {
            if let Some(l3) = parse_kv_value(&lease_txt, "l3_device") {
                add_unique_word(&mut rp_devs, &l3);
            }
        }
    }
    for &d in opts.extra_rp_devs {
        add_unique_word(&mut rp_devs, d);
    }

    let mut wrote_any_rp = false;
    for d in &rp_devs {
        if !is_safe_sysfs_dev_name(d) {
            continue;
        }
        let path = format!("/proc/sys/net/ipv4/conf/{d}/rp_filter");
        if resolve_path(&path).exists() {
            let _ = write_text(&path, "0");
            wrote_any_rp = true;
        }
    }
    if wrote_any_rp || !rp_devs.is_empty() {
        let all_path = "/proc/sys/net/ipv4/conf/all/rp_filter";
        if let Some(cur) = read_trimmed(all_path) {
            if cur != "0" {
                let _ = write_text(all_path, "0");
            }
        }
    }

    // 2. Single deterministic force_igmp_version reconciliation
    let mut igmp_targets: Vec<String> = Vec::new();
    for &d in opts.igmp_devs {
        add_unique_word(&mut igmp_targets, d);
    }
    if opts.apply_bridge_flags && iptv_enabled && (omc_enabled || msd_enabled) {
        add_unique_word(&mut igmp_targets, &wan_subif);
        add_unique_word(&mut igmp_targets, &mcast_subif);
        add_unique_word(&mut igmp_targets, "br-iptv");
        if auth_type == "pppoe" {
            add_unique_word(&mut igmp_targets, "pppoe-zte_iptv_wan");
            add_unique_word(&mut igmp_targets, "pppoe-zte_iptv_");
        }
    }
    if !igmp_targets.is_empty() {
        let eff_igmp = resolve_force_igmp_version(omc_enabled, &omc_ver, msd_enabled, &msd_ver);
        let val = eff_igmp.to_string();
        for d in &igmp_targets {
            if !is_safe_sysfs_dev_name(d) {
                continue;
            }
            write_sysfs_quiet(&format!("/proc/sys/net/ipv4/conf/{d}/force_igmp_version"), &val);
        }
    }

    // 3. Bridge multicast_snooping, multicast_querier, and brif port flags
    let iptv_bridge_pure_l2 = iptv_enabled && mode == "ipoe_bridge" && !bridge_snoop;
    let omc_on_briptv = omcproxy_manages_briptv();

    if opts.apply_bridge_flags && iptv_enabled && resolve_path("/sys/class/net/br-iptv/bridge").is_dir() {
        if mode == "ipoe_bridge" {
            write_sysfs_quiet(
                "/sys/class/net/br-iptv/bridge/multicast_snooping",
                if bridge_snoop { "1" } else { "0" },
            );
            write_sysfs_quiet("/sys/class/net/br-iptv/bridge/multicast_querier", "0");
            if bridge_snoop {
                for up in [wan_subif.as_str(), mcast_subif.as_str()] {
                    if !up.is_empty() && is_safe_sysfs_dev_name(up) {
                        write_sysfs_quiet(
                            &format!("/sys/class/net/br-iptv/brif/{up}/multicast_router"),
                            "2",
                        );
                    }
                }
            }
            if !mcast_subif.is_empty()
                && is_safe_sysfs_dev_name(&mcast_subif)
                && resolve_path(&format!("/sys/class/net/br-iptv/brif/{mcast_subif}")).is_dir()
            {
                write_sysfs_quiet(
                    &format!("/sys/class/net/br-iptv/brif/{mcast_subif}/unicast_flood"),
                    "0",
                );
                write_sysfs_quiet(
                    &format!("/sys/class/net/br-iptv/brif/{mcast_subif}/learning"),
                    "0",
                );
                let _ = run_quiet(
                    "bridge",
                    &["link", "set", "dev", &mcast_subif, "learning", "off", "flood", "off"],
                );
            }
        } else if mode == "ipoe_route" {
            write_sysfs_quiet("/sys/class/net/br-iptv/bridge/multicast_snooping", "1");
            write_sysfs_quiet(
                "/sys/class/net/br-iptv/bridge/multicast_querier",
                if omc_on_briptv { "0" } else { "1" },
            );
        }
    }

    for &dl_dev in opts.omc_down_bridges {
        if !is_valid_netdev_name(dl_dev) {
            continue;
        }
        if !resolve_path(&format!("/sys/class/net/{dl_dev}/bridge")).is_dir() {
            continue;
        }
        if opts.omc_snooping_guard && !(dl_dev == "br-iptv" && iptv_bridge_pure_l2) {
            write_sysfs_quiet(
                &format!("/sys/class/net/{dl_dev}/bridge/multicast_snooping"),
                "1",
            );
        }
        write_sysfs_quiet(
            &format!("/sys/class/net/{dl_dev}/bridge/multicast_igmp_version"),
            if omc_ver == "2" { "2" } else { "3" },
        );
        // Disable in-kernel dummy querier while omcproxy sends real IGMP queries.
        write_sysfs_quiet(
            &format!("/sys/class/net/{dl_dev}/bridge/multicast_querier"),
            "0",
        );
    }
}

/// Abstract IPv4 routing backend enabling deterministic host unit testing of Table 108 leak-guard order.
pub trait RouteBackend {
    fn ip4_route(&mut self, args: &[&str]) -> bool;
}

pub struct SystemRouteBackend;

impl RouteBackend for SystemRouteBackend {
    fn ip4_route(&mut self, args: &[&str]) -> bool {
        let mut full = Vec::with_capacity(args.len() + 2);
        full.push("-4");
        full.push("route");
        full.extend_from_slice(args);
        run_quiet("ip", &full)
    }
}

pub fn cleanup_runtime_routes(tbl: u16) {
    let mut backend = SystemRouteBackend;
    cleanup_runtime_routes_with(tbl, &mut backend);
}

pub fn cleanup_runtime_routes_with<B: RouteBackend>(tbl: u16, backend: &mut B) {
    clean_main_opt121_routes_with(backend);
    let tbl_s = tbl.to_string();
    let _ = backend.ip4_route(&["flush", "table", &tbl_s]);
    let _ = fs::remove_dir_all(resolve_path(STATE_DIR));
}

pub fn clean_main_opt121_routes_with<B: RouteBackend>(backend: &mut B) {
    let main_opt121 = resolve_path(&format!("{STATE_DIR}/main_opt121.routes"));
    if let Ok(text) = fs::read_to_string(&main_opt121) {
        let mut host_routes: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            let mut toks = line.split_whitespace();
            let (Some(dst), gw, dev) = (toks.next(), toks.next(), toks.next()) else {
                continue;
            };
            if let (Some(g), Some(d)) = (gw, dev) {
                if !g.is_empty() && g != "0.0.0.0" {
                    let _ = backend.ip4_route(&["del", dst, "via", g, "dev", d, "metric", "208"]);
                } else if !d.is_empty() {
                    host_routes.push((dst.to_string(), d.to_string()));
                }
            }
        }
        // Delete /32 gateway host routes after via-routes so kernel never complains.
        for (dst, d) in host_routes {
            let _ = backend.ip4_route(&["del", &dst, "dev", &d, "metric", "208"]);
        }
    }
    let _ = fs::remove_file(&main_opt121);
}

#[allow(clippy::too_many_arguments)]
pub fn seed_runtime_table_guard(
    tbl: u16,
    mode: &str,
    bridge_ipoe: bool,
    lan_cidr: &str,
    lan_ip: &str,
    wan_l3_dev: &str,
    auth_type: &str,
) {
    let mut backend = SystemRouteBackend;
    seed_runtime_table_guard_with(
        tbl,
        mode,
        bridge_ipoe,
        lan_cidr,
        lan_ip,
        wan_l3_dev,
        auth_type,
        &mut backend,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn seed_runtime_table_guard_with<B: RouteBackend>(
    tbl: u16,
    mode: &str,
    bridge_ipoe: bool,
    lan_cidr: &str,
    lan_ip: &str,
    wan_l3_dev: &str,
    auth_type: &str,
    backend: &mut B,
) {
    let tbl_s = tbl.to_string();
    let _ = backend.ip4_route(&[
        "replace",
        "unreachable",
        "default",
        "metric",
        "65535",
        "table",
        &tbl_s,
    ]);

    if mode == "ipoe_route"
        && !lan_cidr.is_empty()
        && !lan_ip.is_empty()
        && resolve_path("/sys/class/net/br-iptv").is_dir()
    {
        let _ = backend.ip4_route(&[
            "replace",
            lan_cidr,
            "dev",
            "br-iptv",
            "scope",
            "link",
            "src",
            lan_ip,
            "table",
            &tbl_s,
        ]);
    }

    if (mode != "ipoe_bridge" || bridge_ipoe)
        && auth_type == "static_unauth"
        && !wan_l3_dev.is_empty()
        && is_safe_sysfs_dev_name(wan_l3_dev)
        && resolve_path(&format!("/sys/class/net/{wan_l3_dev}")).is_dir()
    {
        let st_ip = uci_get_or("zte_iptv.main.static_ipaddr", "10.254.253.2");
        let st_mask = uci_get_or("zte_iptv.main.static_netmask", "255.255.255.252");
        let st_gw = uci_get("zte_iptv.main.static_gateway").unwrap_or_default();
        if let Some((net, pfx)) = ipcalc_v4(&st_ip, &st_mask) {
            let cidr = format!("{net}/{pfx}");
            let _ = backend.ip4_route(&[
                "replace",
                &cidr,
                "dev",
                wan_l3_dev,
                "scope",
                "link",
                "src",
                &st_ip,
                "table",
                &tbl_s,
            ]);
        }
        if !st_gw.is_empty() && st_gw.parse::<std::net::Ipv4Addr>().is_ok() {
            let gw32 = format!("{st_gw}/32");
            let _ = backend.ip4_route(&[
                "replace",
                &gw32,
                "dev",
                wan_l3_dev,
                "scope",
                "link",
                "src",
                &st_ip,
                "table",
                &tbl_s,
            ]);
            let _ = backend.ip4_route(&[
                "replace",
                "default",
                "via",
                &st_gw,
                "dev",
                wan_l3_dev,
                "src",
                &st_ip,
                "table",
                &tbl_s,
            ]);
        }
    }
}
