// SPDX-License-Identifier: GPL-2.0-only
//! Universal runtime discovery and generic control-plane management for any installed
//! non-core OpenWrt 25.12 APK package (`GET/POST /api/system/app-config?app=<pkg>`).
//!
//! Security & anti-brick invariants:
//! - Hard-blocks protected core packages (`is_protected_core_package`) with `409 AUTHORITY_VIOLATION`.
//! - Hard-blocks protected core init services (`PROTECTED_CORE_SERVICES`).
//! - Restricts config reads/writes to the APK-owned + well-known allowlist for that package.
//! - Rejects `..`, control chars, NUL bytes, >256 KiB payloads, sensitive filenames/extensions,
//!   and symlinks (including every parent directory component inside sysroot or `/`).
//! - Never holds `APP_STORE_LOCK` across blocking `/etc/init.d/<svc>` invocations.
//! - Full `sysroot` isolation for deterministic offline unit tests.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use zte_sys::json::JsonWriter;

use crate::http::HttpResponse;
use crate::infra::sys::{has_control_chars, write_atomic_mode};
use crate::pkg_mgr::{
    is_protected_core_package, is_valid_pkg_name, load_installed_pkgs, pkg_zh_meta, InstalledPkg,
};
use crate::snapshot::BoardCapabilities;

use super::shared::{collect_app_logs, lock_store, resolve_path, JVal, UciDoc};

const MAX_GENERIC_CONFIG_BYTES: usize = 256 * 1024;
const MAX_GENERIC_CONFIG_FILES: usize = 8;

pub const PROTECTED_CORE_SERVICES: &[&str] = &[
    "network",
    "firewall",
    "dnsmasq",
    "uhttpd",
    "dropbear",
    "ferro-apid",
    "rpcd",
    "procd",
    "boot",
    "done",
    "system",
    "sysfixtime",
    "fstab",
    "blockmount",
    "sysctl",
    "log",
    "cron",
    "wpad",
    "odhcpd",
    "zmeshd",
    "zte-pond",
    "zwrt-olt",
    "zte-fttrd",
    "zte-miniolt",
    "sqm-npu",
    "g100s-boot-confirm",
    "g100s-lowlat",
    "zte-ota-confirm",
    "restore-user-packages",
];

const EXCLUDED_CONFIG_DIRS: &[&str] = &[
    "etc/init.d",
    "etc/rc.d",
    "etc/hotplug.d",
    "etc/uci-defaults",
    "etc/apk",
    "etc/crontabs",
    "etc/dropbear",
    "etc/ssl",
    "etc/sysctl.d",
    "etc/modules.d",
    "etc/profile.d",
    "etc/sudoers.d",
    "etc/wireguard",
    "etc/swanctl/private",
    "etc/ppp",
];

const IGNORED_PROC_NAMES: &[&str] = &[
    "busybox",
    "sh",
    "ash",
    "bash",
    "ferro-apid",
    "init",
    "procd",
];

const SKIP_WEBUI_PORTS: &[u16] = &[22, 53, 67, 68, 80, 123, 443, 445, 5353, 5355];

const COMMON_WEBUI_PORTS: &[u16] = &[
    3000, 5244, 8080, 8888, 9090, 9091, 7681, 6080, 8081, 8443, 16601, 3001, 5000, 8000,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenericRuntimeProbe {
    pub init_service: String,
    pub config_files: Vec<String>,
    pub bin_paths: Vec<String>,
    pub running: bool,
    pub enabled: bool,
    pub pid: u32,
    pub webui_port: u16,
    pub webui_path: String,
}

#[derive(Clone, Debug)]
struct ProcEntry {
    pid: u32,
    comm_lower: String,
    argv0_base_lower: String,
}

#[derive(Clone, Copy, Debug)]
struct TcpListener {
    port: u16,
    non_loopback: bool,
}

/// One-shot snapshot of `/proc`, `/etc/rc.d`, and `/proc/net/tcp{,6}` so inventory endpoints
/// (`GET /api/system/packages`) can probe dozens of packages without redundant directory scans.
pub struct RuntimeSnapshot {
    procs: Vec<ProcEntry>,
    enabled_services: HashSet<String>,
    tcp_listeners: HashMap<u64, Vec<TcpListener>>,
}

impl RuntimeSnapshot {
    pub fn capture(sysroot: Option<&Path>) -> Self {
        let proc_root = resolve_path(sysroot, "/proc");
        let procs = collect_proc_entries(&proc_root, sysroot.is_none());
        let enabled_services = collect_enabled_services(sysroot);
        let tcp_listeners = collect_tcp_listeners(&proc_root);
        Self {
            procs,
            enabled_services,
            tcp_listeners,
        }
    }

    pub fn probe(&self, sysroot: Option<&Path>, pkg: &InstalledPkg) -> GenericRuntimeProbe {
        let init_service = pkg
            .init_services
            .iter()
            .find(|s| is_valid_service_name(s) && !PROTECTED_CORE_SERVICES.contains(&s.as_str()))
            .cloned()
            .unwrap_or_default();

        let mut config_files: Vec<String> = Vec::new();
        for p in &pkg.config_files {
            if is_safe_config_abs_path(p) && !config_files.iter().any(|x| x == p) {
                config_files.push(p.clone());
            }
        }
        for wk in well_known_runtime_configs(pkg) {
            if !config_files.iter().any(|x| x == wk)
                && is_regular_non_symlink_in_root(sysroot, wk).is_some()
            {
                config_files.push(wk.to_string());
            }
        }
        config_files.truncate(MAX_GENERIC_CONFIG_FILES);

        let bin_paths = pkg.bin_paths.clone();
        let enabled = !init_service.is_empty() && self.enabled_services.contains(&init_service);

        let matched_pids = self.match_pids(pkg, &init_service);
        let mut pid = matched_pids.first().copied().unwrap_or(0);
        let mut webui_port = 0u16;

        if !matched_pids.is_empty() {
            let proc_root = resolve_path(sysroot, "/proc");
            if let Some((sock_pid, port)) =
                self.find_best_listening_port(&proc_root, &matched_pids)
            {
                pid = sock_pid;
                webui_port = port;
            } else {
                webui_port = fallback_webui_port(sysroot, pkg);
            }
        }

        let webui_path = if webui_port > 0 {
            "/".to_string()
        } else {
            String::new()
        };

        GenericRuntimeProbe {
            init_service,
            config_files,
            bin_paths,
            running: pid > 0,
            enabled,
            pid,
            webui_port,
            webui_path,
        }
    }

    fn match_pids(&self, pkg: &InstalledPkg, init_service: &str) -> Vec<u32> {
        let mut candidates: Vec<String> = Vec::new();
        let mut push_cand = |raw: &str| {
            let lower = raw.trim().to_ascii_lowercase();
            if lower.is_empty() || IGNORED_PROC_NAMES.contains(&lower.as_str()) {
                return;
            }
            if !candidates.iter().any(|c| c == &lower) {
                candidates.push(lower);
            }
        };

        for bp in &pkg.bin_paths {
            if let Some(base) = bp.rsplit('/').next() {
                push_cand(base);
            }
        }
        if !init_service.is_empty() {
            push_cand(init_service);
        }
        push_cand(&pkg.name);

        if candidates.is_empty() {
            return Vec::new();
        }

        let mut pids = Vec::new();
        for entry in &self.procs {
            let matched = candidates.iter().any(|cand| {
                entry.argv0_base_lower == *cand
                    || entry.comm_lower == *cand
                    || (cand.len() > 15 && entry.comm_lower == cand[..15])
            });
            if matched {
                pids.push(entry.pid);
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    fn find_best_listening_port(&self, proc_root: &Path, pids: &[u32]) -> Option<(u32, u16)> {
        if self.tcp_listeners.is_empty() {
            return None;
        }
        let mut best: Option<((bool, bool, bool, std::cmp::Reverse<u16>), u32, u16)> = None;
        for &pid in pids {
            let fd_dir = proc_root.join(pid.to_string()).join("fd");
            let Ok(rd) = fs::read_dir(&fd_dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let Ok(target) = fs::read_link(ent.path()) else {
                    continue;
                };
                let Some(s) = target.to_str() else { continue };
                let Some(inner) = s
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                else {
                    continue;
                };
                let Ok(inode) = inner.parse::<u64>() else {
                    continue;
                };
                let Some(listeners) = self.tcp_listeners.get(&inode) else {
                    continue;
                };
                for l in listeners {
                    if l.port == 0 || SKIP_WEBUI_PORTS.contains(&l.port) {
                        continue;
                    }
                    let common = COMMON_WEBUI_PORTS.contains(&l.port);
                    let registered = (1024..49152).contains(&l.port);
                    let score = (l.non_loopback, common, registered, std::cmp::Reverse(l.port));
                    if best.map(|(bs, _, _)| score > bs).unwrap_or(true) {
                        best = Some((score, pid, l.port));
                    }
                }
            }
        }
        best.map(|(_, pid, port)| (pid, port))
    }
}

pub fn probe_pkg_runtime(sysroot: Option<&Path>, pkg: &InstalledPkg) -> GenericRuntimeProbe {
    let snap = RuntimeSnapshot::capture(sysroot);
    snap.probe(sysroot, pkg)
}

pub(crate) fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_sensitive_config_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "shadow"
            | "shadow-"
            | "passwd"
            | "passwd-"
            | "gshadow"
            | "gshadow-"
            | "group"
            | "group-"
            | "authorized_keys"
            | "uhttpd.key"
            | "ipsec.secrets"
            | "chap-secrets"
            | "pap-secrets"
    ) || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".sec")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".secrets")
}

/// Validates an APK `F:<rel_dir>` + `R:<filename>` pair as a safe editable config path.
pub(crate) fn is_safe_apk_config_entry(rel_dir: &str, filename: &str) -> bool {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || has_control_chars(filename)
        || is_sensitive_config_filename(filename)
    {
        return false;
    }
    if rel_dir.is_empty()
        || rel_dir.contains('\\')
        || has_control_chars(rel_dir)
        || rel_dir.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    if rel_dir != "etc/config" && !rel_dir.starts_with("etc/") {
        return false;
    }
    if EXCLUDED_CONFIG_DIRS
        .iter()
        .any(|ex| rel_dir == *ex || rel_dir.starts_with(&format!("{ex}/")))
    {
        return false;
    }
    true
}

const WELL_KNOWN_RUNTIME_CONFIGS: &[&str] = &[
    "/etc/adguardhome.yaml",
    "/etc/adguardhome/AdGuardHome.yaml",
    "/opt/AdGuardHome/AdGuardHome.yaml",
    "/etc/smartdns/custom.conf",
    "/etc/alist/config.json",
    "/etc/mosdns/config.yaml",
];

fn well_known_runtime_configs(pkg: &InstalledPkg) -> Vec<&'static str> {
    let mut out = Vec::new();
    let matches = |target: &str| {
        pkg.name.eq_ignore_ascii_case(target)
            || pkg.provides.iter().any(|p| p.eq_ignore_ascii_case(target))
    };
    if matches("adguardhome") {
        out.extend_from_slice(&[
            "/etc/adguardhome.yaml",
            "/etc/adguardhome/AdGuardHome.yaml",
            "/opt/AdGuardHome/AdGuardHome.yaml",
        ]);
    }
    if matches("smartdns") {
        out.push("/etc/smartdns/custom.conf");
    }
    if matches("alist") {
        out.push("/etc/alist/config.json");
    }
    if matches("mosdns") {
        out.push("/etc/mosdns/config.yaml");
    }
    out
}

fn is_safe_config_abs_path(abs_path: &str) -> bool {
    if has_control_chars(abs_path) || abs_path.contains('\\') || abs_path.contains("..") {
        return false;
    }
    if WELL_KNOWN_RUNTIME_CONFIGS.contains(&abs_path) {
        return true;
    }
    let Some(stripped) = abs_path.strip_prefix('/') else {
        return false;
    };
    let Some((rel_dir, filename)) = stripped.rsplit_once('/') else {
        return false;
    };
    is_safe_apk_config_entry(rel_dir, filename)
}

/// Checks that `abs_path` resolves to an existing regular non-symlink file inside `sysroot`.
/// Every relative path component inside `sysroot` (or `/` when `sysroot` is `None`) is verified
/// not to be a symlink, preventing directory-symlink escapes across all paths (including `/opt/...`).
fn is_regular_non_symlink_in_root(sysroot: Option<&Path>, abs_path: &str) -> Option<fs::Metadata> {
    if !abs_path.starts_with('/') || abs_path.contains("..") || has_control_chars(abs_path) {
        return None;
    }
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let rel = Path::new(abs_path.trim_start_matches('/'));
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return None;
    }
    let mut cur = root.to_path_buf();
    let mut last_meta = None;
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        let is_leaf = idx + 1 == comps.len();
        if !is_leaf && !meta.file_type().is_dir() {
            return None;
        }
        last_meta = Some(meta);
    }
    let meta = last_meta?;
    if meta.file_type().is_file() {
        Some(meta)
    } else {
        None
    }
}

/// Ensures no existing component along `abs_path` inside `sysroot` (or `/`) is a symlink
/// (even if the leaf does not yet exist), and verifies the parent directory already exists.
fn check_safe_write_target(sysroot: Option<&Path>, abs_path: &str) -> Result<(PathBuf, Option<fs::Metadata>), String> {
    if !is_safe_config_abs_path(abs_path) {
        return Err("不允许修改此配置文件路径".to_string());
    }
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let rel = Path::new(abs_path.trim_start_matches('/'));
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    if comps.len() < 2 {
        return Err("非法配置文件路径".to_string());
    }
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return Err("非法配置文件路径".to_string());
        };
        cur.push(seg);
        let is_leaf = idx + 1 == comps.len();
        if is_leaf {
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err("拒绝写入符号链接文件".to_string());
                    }
                    if !meta.file_type().is_file() {
                        return Err("目标路径不是普通文件".to_string());
                    }
                    return Ok((cur, Some(meta)));
                }
                Err(_) => {
                    // Creating a brand-new file is only allowed under an existing `/etc/config`.
                    let parent = cur.parent().ok_or_else(|| "非法配置文件路径".to_string())?;
                    if !abs_path.starts_with("/etc/config/") || !parent.is_dir() {
                        return Err("目标配置文件目录不存在".to_string());
                    }
                    return Ok((cur, None));
                }
            }
        } else {
            let meta = fs::symlink_metadata(&cur)
                .map_err(|_| "目标配置文件目录不存在".to_string())?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("拒绝写入符号链接目录".to_string());
            }
        }
    }
    Err("非法配置文件路径".to_string())
}

fn proc_entry_is_zombie(pdir: &Path) -> bool {
    if let Ok(stat) = fs::read_to_string(pdir.join("stat")) {
        if let Some(close_paren) = stat.rfind(')') {
            let rest = stat[close_paren + 1..].trim_start();
            if matches!(rest.as_bytes().first(), Some(b'Z' | b'X' | b'x')) {
                return true;
            }
        }
    }
    if let Ok(status) = fs::read_to_string(pdir.join("status")) {
        if status.lines().any(|l| {
            l.strip_prefix("State:").is_some_and(|rest| {
                matches!(rest.trim_start().as_bytes().first(), Some(b'Z' | b'X' | b'x'))
            })
        }) {
            return true;
        }
    }
    false
}

fn collect_proc_entries(proc_root: &Path, skip_self: bool) -> Vec<ProcEntry> {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let my_pid = std::process::id();
    let mut entries = Vec::new();
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else { continue };
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = s.parse::<u32>() else { continue };
        if skip_self && pid == my_pid {
            continue;
        }
        let pdir = entry.path();
        if proc_entry_is_zombie(&pdir) {
            continue;
        }
        let comm_lower = fs::read_to_string(pdir.join("comm"))
            .map(|c| c.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let argv0_base_lower = fs::read(pdir.join("cmdline"))
            .ok()
            .and_then(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .find(|part| !part.is_empty())
                    .map(|first| {
                        let argv0 = String::from_utf8_lossy(first);
                        argv0.rsplit('/').next().unwrap_or(&argv0).to_ascii_lowercase()
                    })
            })
            .unwrap_or_default();
        if !comm_lower.is_empty() || !argv0_base_lower.is_empty() {
            entries.push(ProcEntry {
                pid,
                comm_lower,
                argv0_base_lower,
            });
        }
    }
    entries
}

fn collect_enabled_services(sysroot: Option<&Path>) -> HashSet<String> {
    let mut out = HashSet::new();
    let rc_dir = resolve_path(sysroot, "/etc/rc.d");
    let Ok(rd) = fs::read_dir(&rc_dir) else {
        return out;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(rest) = s.strip_prefix('S') else {
            continue;
        };
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            continue;
        }
        let svc = &rest[digits_len..];
        if !svc.is_empty() && is_valid_service_name(svc) {
            out.insert(svc.to_string());
        }
    }
    out
}

fn is_loopback_hex_ip(ip_hex: &str) -> bool {
    let h = ip_hex.trim();
    if h.len() == 8 {
        let Ok(v) = u32::from_str_radix(h, 16) else {
            return false;
        };
        if cfg!(target_endian = "little") {
            v.to_le_bytes()[0] == 127
        } else {
            v.to_be_bytes()[0] == 127
        }
    } else if h.len() == 32 {
        h.eq_ignore_ascii_case("00000000000000000000000001000000")
            || h.eq_ignore_ascii_case("00000000000000000000000000000001")
            || (h[..24].eq_ignore_ascii_case("0000000000000000FFFF0000")
                && is_loopback_hex_ip(&h[24..]))
    } else {
        false
    }
}

fn parse_proc_net_tcp(raw: &str, out: &mut HashMap<u64, Vec<TcpListener>>) {
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_ascii_whitespace().collect();
        if cols.len() < 10 || cols[3] != "0A" {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let non_loopback = !is_loopback_hex_ip(ip_hex);
        out.entry(inode).or_default().push(TcpListener {
            port,
            non_loopback,
        });
    }
}

fn collect_tcp_listeners(proc_root: &Path) -> HashMap<u64, Vec<TcpListener>> {
    let mut map = HashMap::new();
    for file in ["net/tcp", "net/tcp6"] {
        if let Ok(raw) = fs::read_to_string(proc_root.join(file)) {
            parse_proc_net_tcp(&raw, &mut map);
        }
    }
    map
}

fn parse_adguardhome_http_port(raw: &str) -> Option<u16> {
    let mut in_http = false;
    let mut fallback_port: Option<u16> = None;
    for line in raw.lines() {
        let trimmed_end = line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();
        if indent == 0 {
            in_http = trimmed.starts_with("http:");
            if let Some(rest) = trimmed.strip_prefix("bind_port:") {
                if let Ok(p) = rest
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches(['"', '\''])
                    .parse::<u16>()
                {
                    if p > 0 {
                        fallback_port = Some(p);
                    }
                }
            }
            continue;
        }
        if in_http {
            if let Some(rest) = trimmed.strip_prefix("address:") {
                let val = rest
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches(['"', '\'']);
                if let Some((_, port_s)) = val.rsplit_once(':') {
                    if let Ok(p) = port_s.trim().parse::<u16>() {
                        if p > 0 {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    fallback_port
}

fn fallback_webui_port(sysroot: Option<&Path>, pkg: &InstalledPkg) -> u16 {
    let matches = |target: &str| {
        pkg.name.eq_ignore_ascii_case(target)
            || pkg.provides.iter().any(|p| p.eq_ignore_ascii_case(target))
    };
    if matches("adguardhome") {
        for p in [
            "/etc/adguardhome.yaml",
            "/etc/adguardhome/AdGuardHome.yaml",
            "/opt/AdGuardHome/AdGuardHome.yaml",
        ] {
            if is_regular_non_symlink_in_root(sysroot, p).is_some() {
                if let Ok(raw) = fs::read_to_string(resolve_path(sysroot, p)) {
                    if let Some(port) = parse_adguardhome_http_port(&raw) {
                        return port;
                    }
                }
            }
        }
        return 3000;
    }
    if matches("ttyd") {
        if is_regular_non_symlink_in_root(sysroot, "/etc/config/ttyd").is_some() {
            if let Ok(raw) = fs::read_to_string(resolve_path(sysroot, "/etc/config/ttyd")) {
                let doc = UciDoc::parse(&raw);
                for sec in doc.sections.iter().filter(|s| s.stype == "ttyd") {
                    if let Some(port_s) = sec.get_option("port") {
                        if let Ok(port) = port_s.trim().parse::<u16>() {
                            if port > 0 {
                                return port;
                            }
                        }
                    }
                }
            }
        }
        return 7681;
    }
    if matches("alist") {
        return 5244;
    }
    if matches("transmission-daemon") || matches("transmission") {
        return 9091;
    }
    if matches("qbittorrent") || matches("qbittorrent-nox") {
        return 8080;
    }
    0
}

fn find_installed_pkg(sysroot: Option<&Path>, app: &str) -> Option<InstalledPkg> {
    let pkgs = load_installed_pkgs(sysroot);
    pkgs.iter()
        .find(|p| p.name == app)
        .or_else(|| pkgs.iter().find(|p| p.provides.iter().any(|x| x == app)))
        .cloned()
}

fn generic_summary(probe: &GenericRuntimeProbe) -> String {
    if probe.running && probe.webui_port > 0 {
        format!("运行中 · WebUI :{}", probe.webui_port)
    } else if probe.running {
        "运行中".to_string()
    } else if !probe.init_service.is_empty() && probe.enabled {
        "已启用自启 · 未运行".to_string()
    } else if !probe.init_service.is_empty() {
        "已安装未运行".to_string()
    } else if !probe.bin_paths.is_empty() {
        "命令行工具 · 已安装".to_string()
    } else {
        "已安装".to_string()
    }
}

fn collect_generic_logs(sysroot: Option<&Path>, pkg: &InstalledPkg, probe: &GenericRuntimeProbe) -> Vec<String> {
    let mut kw_owned: Vec<String> = vec![pkg.name.to_ascii_lowercase()];
    if !probe.init_service.is_empty() {
        let s = probe.init_service.to_ascii_lowercase();
        if !kw_owned.contains(&s) {
            kw_owned.push(s);
        }
    }
    let kw_refs: Vec<&str> = kw_owned.iter().map(|s| s.as_str()).collect();
    collect_app_logs(sysroot, &pkg.name, &kw_refs, &[])
}

fn render_generic_detail_json(
    pkg: &InstalledPkg,
    probe: &GenericRuntimeProbe,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    let (zh_name, _, _) = pkg_zh_meta(&pkg.name, &pkg.description);
    let logs = collect_generic_logs(sysroot, pkg, probe);
    let summary = generic_summary(probe);

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("app", &pkg.name);
    w.kv_bool("generic", true);
    w.kv_str("zh_name", &zh_name);
    w.kv_bool("installed", true);
    w.kv_bool("running", probe.running);
    w.kv_bool("enabled", probe.enabled);
    w.kv_u64("pid", probe.pid as u64);
    w.kv_str("init_service", &probe.init_service);
    w.kv_u64("webui_port", probe.webui_port as u64);
    w.kv_str("webui_path", &probe.webui_path);
    w.kv_str("summary", &summary);

    w.key_arr("bin_paths");
    for bp in &probe.bin_paths {
        w.val_str(bp);
    }
    w.end_arr();

    w.key_arr("config_files");
    for cf in &probe.config_files {
        if let Some(meta) = is_regular_non_symlink_in_root(sysroot, cf) {
            if meta.len() > MAX_GENERIC_CONFIG_BYTES as u64 {
                w.begin_obj();
                w.kv_str("path", cf);
                w.kv_str("content", "");
                w.kv_bool("writable", false);
                w.end_obj();
            } else if let Ok(content) = fs::read_to_string(resolve_path(sysroot, cf)) {
                w.begin_obj();
                w.kv_str("path", cf);
                w.kv_str("content", &content);
                w.kv_bool("writable", true);
                w.end_obj();
            } else {
                w.begin_obj();
                w.kv_str("path", cf);
                w.kv_str("content", "");
                w.kv_bool("writable", false);
                w.end_obj();
            }
        } else if cf.starts_with("/etc/config/") {
            let full = resolve_path(sysroot, cf);
            // If a symlink or non-regular file sits at `cf`, do NOT mark writable.
            let exists_non_regular = fs::symlink_metadata(&full).is_ok();
            let parent_ok = full
                .parent()
                .and_then(|p| fs::symlink_metadata(p).ok())
                .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir());
            w.begin_obj();
            w.kv_str("path", cf);
            w.kv_str("content", "");
            w.kv_bool("writable", !exists_non_regular && parent_ok);
            w.end_obj();
        }
    }
    w.end_arr();

    w.key_arr("logs");
    for l in &logs {
        w.val_str(l);
    }
    w.end_arr();

    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    w.end_obj();
    w.into_string()
}

fn validate_generic_target(
    app: &str,
    sysroot: Option<&Path>,
    req_id: &str,
) -> Result<InstalledPkg, HttpResponse> {
    if !is_valid_pkg_name(app) {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "invalid app id",
            req_id,
        ));
    }
    let Some(pkg) = find_installed_pkg(sysroot, app) else {
        return Err(HttpResponse::error_json(
            404,
            "NOT_FOUND",
            "未安装该软件包",
            req_id,
        ));
    };
    if is_protected_core_package(&pkg.name) {
        return Err(HttpResponse::error_json(
            409,
            "AUTHORITY_VIOLATION",
            "核心系统软件包受保护，禁止通过通用面板修改",
            req_id,
        ));
    }
    Ok(pkg)
}

fn run_init_service_action(svc: &str, action: &str, sysroot: Option<&Path>) -> Result<bool, String> {
    if svc.is_empty()
        || !is_valid_service_name(svc)
        || PROTECTED_CORE_SERVICES.contains(&svc)
    {
        return Err("该软件包没有可管理的 init.d 后台服务".to_string());
    }
    if sysroot.is_some() {
        return Ok(false);
    }
    let init_path = format!("/etc/init.d/{svc}");
    let meta = fs::symlink_metadata(&init_path)
        .map_err(|_| format!("未找到启动脚本 {init_path}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("启动脚本 {init_path} 不是安全的普通文件"));
    }
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout(&init_path, &[action], 30_000)
            .map_err(|e| format!("执行 {init_path} {action} 失败: {e}"))?;
    if code != 0 {
        let snippet = if !stderr.trim().is_empty() {
            stderr.trim()
        } else if !stdout.trim().is_empty() {
            stdout.trim()
        } else {
            ""
        };
        let brief: String = snippet.chars().take(240).collect();
        return Err(if brief.is_empty() {
            format!("服务操作失败（退出码 {code}）")
        } else {
            format!("服务操作失败：{brief}")
        });
    }
    Ok(true)
}

pub fn handle_generic_app_get(
    app: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let pkg = match validate_generic_target(app, sysroot, req_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let probe = probe_pkg_runtime(sysroot, &pkg);
    HttpResponse::json(
        200,
        render_generic_detail_json(&pkg, &probe, sysroot, board, None, None, None),
    )
}

pub(super) fn handle_generic_app_post(
    app: &str,
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let pkg = match validate_generic_target(app, sysroot, req_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let probe = probe_pkg_runtime(sysroot, &pkg);

    match action {
        "logs" => {
            let logs = collect_generic_logs(sysroot, &pkg, &probe);
            let joined = logs.join("\n");
            let mut w = JsonWriter::with_capacity(joined.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("app", &pkg.name);
            w.kv_str("action", "logs");
            w.kv_u64("count", logs.len() as u64);
            w.key_arr("logs");
            for l in &logs {
                w.val_str(l);
            }
            w.end_arr();
            w.kv_str("log", &joined);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "start" | "stop" | "restart" | "enable" | "disable" => {
            if probe.init_service.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "该软件包没有可管理的 init.d 后台服务",
                    req_id,
                );
            }
            let applied_live = match run_init_service_action(&probe.init_service, action, sysroot) {
                Ok(live) => live,
                Err(msg) => {
                    return HttpResponse::error_json(500, "SERVICE_ERROR", &msg, req_id);
                }
            };
            let refreshed = probe_pkg_runtime(sysroot, &pkg);
            let msg = if applied_live {
                format!("已执行 {} {}", probe.init_service, action)
            } else {
                format!("离线模拟：已执行 {} {}", probe.init_service, action)
            };
            HttpResponse::json(
                200,
                render_generic_detail_json(
                    &pkg,
                    &refreshed,
                    sysroot,
                    board,
                    Some(action),
                    Some(applied_live),
                    Some(&msg),
                ),
            )
        }
        "save" => {
            let mut applied_live = false;
            let mut wrote_config = false;

            let has_config_content = root.get("config_content").is_some();
            let cfg_path_opt = root
                .get("config_path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let enabled_opt = root.get("enabled").and_then(|v| v.as_bool_flex());
            let restart_req = root
                .get("restart")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);

            if has_config_content && cfg_path_opt.is_none() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "保存配置时必须指定 config_path",
                    req_id,
                );
            }
            if cfg_path_opt.is_none() && enabled_opt.is_none() && !restart_req {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "save 操作未包含任何配置或服务变更",
                    req_id,
                );
            }

            if let Some(cfg_path) = cfg_path_opt {
                if !probe.config_files.iter().any(|p| p == cfg_path)
                    || !is_safe_config_abs_path(cfg_path)
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "不允许修改此配置文件路径",
                        req_id,
                    );
                }
                let Some(content) = root.get("config_content").and_then(|v| v.as_str()) else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "缺少 config_content 字段",
                        req_id,
                    );
                };
                if content.len() > MAX_GENERIC_CONFIG_BYTES {
                    return HttpResponse::error_json(
                        413,
                        "PAYLOAD_TOO_LARGE",
                        "配置文件超过 256 KiB 限制",
                        req_id,
                    );
                }
                if content.as_bytes().contains(&0) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "配置文件不能包含 NUL 字节",
                        req_id,
                    );
                }
                // Hold store lock ONLY around the local atomic file write.
                let write_res = {
                    let _guard = lock_store();
                    check_safe_write_target(sysroot, cfg_path).and_then(|(target, meta_opt)| {
                        let mode = meta_opt
                            .map(|m| m.permissions().mode() & 0o777)
                            .unwrap_or(0o600);
                        write_atomic_mode(&target, content.as_bytes(), mode)
                    })
                };
                if let Err(err) = write_res {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", &err, req_id);
                }
                wrote_config = true;
            }

            if let Some(enabled) = enabled_opt {
                if !probe.init_service.is_empty() {
                    let svc_act = if enabled { "enable" } else { "disable" };
                    match run_init_service_action(&probe.init_service, svc_act, sysroot) {
                        Ok(live) => applied_live |= live,
                        Err(msg) => {
                            let full_msg = if wrote_config {
                                format!("配置已保存至磁盘，但服务执行失败：{msg}")
                            } else {
                                msg
                            };
                            return HttpResponse::error_json(500, "SERVICE_ERROR", &full_msg, req_id);
                        }
                    }
                }
            }

            if restart_req && !probe.init_service.is_empty() {
                match run_init_service_action(&probe.init_service, "restart", sysroot) {
                    Ok(live) => applied_live |= live,
                    Err(msg) => {
                        let full_msg = if wrote_config {
                            format!("配置已保存至磁盘，但服务执行失败：{msg}")
                        } else {
                            msg
                        };
                        return HttpResponse::error_json(500, "SERVICE_ERROR", &full_msg, req_id);
                    }
                }
            }

            let refreshed = probe_pkg_runtime(sysroot, &pkg);
            let msg = if wrote_config && applied_live {
                "配置已保存并应用"
            } else if wrote_config {
                "配置已保存"
            } else if applied_live {
                "服务状态已更新"
            } else {
                "操作已完成"
            };
            HttpResponse::json(
                200,
                render_generic_detail_json(
                    &pkg,
                    &refreshed,
                    sysroot,
                    board,
                    Some("save"),
                    Some(applied_live),
                    Some(msg),
                ),
            )
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be save, start, stop, restart, enable, disable, or logs",
            req_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    use super::super::catalog::{handle_app_config_get, handle_app_config_post};
    use super::super::shared::{make_get, make_post, make_sysroot};

    #[test]
    fn tcp_socket_port_discovery_skips_dns_ssh_and_prefers_webui_ports() {
        let dir = make_sysroot("generic_tcp");
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/init.d")).unwrap();
        fs::create_dir_all(dir.join("etc/rc.d")).unwrap();
        fs::create_dir_all(dir.join("proc/4100/fd")).unwrap();
        fs::create_dir_all(dir.join("proc/4200/fd")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();

        fs::write(
            dir.join("lib/apk/db/installed"),
            "P:adguardhome\nV:0.107.55-r1\nT:AdGuard Home DNS\nF:etc/init.d\nR:adguardhome\nF:usr/bin\nR:AdGuardHome\n\n\
             P:alist\nV:3.40.0-r1\nT:AList file server\nF:etc/init.d\nR:alist\nF:usr/bin\nR:alist\n\n",
        )
        .unwrap();
        fs::write(dir.join("etc/adguardhome.yaml"), "http:\n  address: 0.0.0.0:3000\n").unwrap();
        fs::create_dir_all(dir.join("etc/alist")).unwrap();
        fs::write(dir.join("etc/alist/config.json"), r#"{"scheme":{"http_port":5244}}"#).unwrap();
        fs::write(dir.join("etc/rc.d/S90adguardhome"), "").unwrap();

        // Case-insensitive match for `AdGuardHome` binary, plus SSH/DNS sockets alongside 3000.
        fs::write(dir.join("proc/4100/comm"), "adguardhome\n").unwrap();
        fs::write(dir.join("proc/4100/stat"), "4100 (AdGuardHome) S 1 1 1 0 -1\n").unwrap();
        symlink("socket:[1001]", dir.join("proc/4100/fd/3")).unwrap();
        symlink("socket:[1002]", dir.join("proc/4100/fd/4")).unwrap();
        symlink("socket:[1003]", dir.join("proc/4100/fd/5")).unwrap();

        // alist listens on loopback 8080 and non-loopback 5244 -> must pick 5244!
        fs::write(dir.join("proc/4200/cmdline"), b"/usr/bin/alist\0server\0").unwrap();
        fs::write(dir.join("proc/4200/stat"), "4200 (alist) S 1 1 1 0 -1\n").unwrap();
        symlink("socket:[2001]", dir.join("proc/4200/fd/3")).unwrap();
        symlink("socket:[2002]", dir.join("proc/4200/fd/4")).unwrap();

        // 0016=22, 0035=53, 0BB8=3000, 1F90=8080, 147C=5244
        fs::write(
            dir.join("proc/net/tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 0 0\n\
               1: 00000000:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0 0 0\n\
               2: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003 1 0 0 0\n\
               3: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0 0 0\n\
               4: 00000000:147C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0 0 0\n",
        )
        .unwrap();

        let pkgs = load_installed_pkgs(Some(&dir));
        let agh = pkgs.iter().find(|p| p.name == "adguardhome").unwrap();
        let agh_probe = probe_pkg_runtime(Some(&dir), agh);
        assert!(agh_probe.running);
        assert!(agh_probe.enabled);
        assert_eq!(agh_probe.pid, 4100);
        assert_eq!(agh_probe.webui_port, 3000);
        assert_eq!(agh_probe.webui_path, "/");
        assert!(agh_probe.config_files.contains(&"/etc/adguardhome.yaml".to_string()));

        let alist = pkgs.iter().find(|p| p.name == "alist").unwrap();
        let alist_probe = probe_pkg_runtime(Some(&dir), alist);
        assert!(alist_probe.running);
        assert!(!alist_probe.enabled);
        assert_eq!(alist_probe.pid, 4200);
        assert_eq!(alist_probe.webui_port, 5244);
        assert!(alist_probe.config_files.contains(&"/etc/alist/config.json".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generic_get_post_save_actions_logs_and_security_guards() {
        let dir = make_sysroot("generic_crud");
        let board = BoardCapabilities::g100s_17n3();
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/smartdns")).unwrap();
        fs::create_dir_all(dir.join("etc/rc.d")).unwrap();
        fs::create_dir_all(dir.join("proc/5000")).unwrap();

        fs::write(
            dir.join("lib/apk/db/installed"),
            "P:ttyd\nV:1.7.7-r1\nT:Web terminal\nF:etc/init.d\nR:ttyd\nF:etc/config\nR:ttyd\nF:usr/bin\nR:ttyd\n\n\
             P:dropbear\nV:2024.86-r1\nT:SSH server\nF:etc/init.d\nR:dropbear\nF:etc/config\nR:dropbear\n\n\
             P:uhttpd\nV:2025.01-r1\nT:HTTP server\nF:etc/init.d\nR:uhttpd\nF:etc/config\nR:uhttpd\n\n\
             P:smartdns\nV:46.1-r1\nT:Smart DNS\nF:etc/init.d\nR:smartdns\nF:etc/config\nR:smartdns\nF:etc/smartdns\nR:address.conf\n\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/ttyd"),
            "config ttyd\n\toption port '7682'\n\toption interface '@lan'\n",
        )
        .unwrap();
        fs::write(dir.join("etc/config/smartdns"), "config smartdns\n\toption enabled '1'\n").unwrap();
        fs::write(dir.join("etc/smartdns/custom.conf"), "# custom\n").unwrap();
        fs::write(dir.join("etc/shadow"), "root:HASH:::\n").unwrap();
        // Symlinked config must NOT be readable or writable!
        symlink(dir.join("etc/shadow"), dir.join("etc/smartdns/address.conf")).unwrap();
        fs::write(dir.join("proc/5000/comm"), "ttyd\n").unwrap();
        fs::write(dir.join("proc/5000/stat"), "5000 (ttyd) S 1 1 1 0 -1\n").unwrap();
        fs::write(dir.join("var/log/ttyd.log"), "daemon.info ttyd: started on 7682\n").unwrap();

        // 1. GET generic ttyd -> fallback port 7682 parsed from UCI, reads config & logs.
        let g = handle_app_config_get(&make_get("app=ttyd"), Some(&dir), &board);
        assert_eq!(g.status, 200);
        let gs = String::from_utf8_lossy(&g.body);
        assert!(gs.contains("\"generic\":true"), "{gs}");
        assert!(gs.contains("\"init_service\":\"ttyd\""), "{gs}");
        assert!(gs.contains("\"webui_port\":7682"), "{gs}");
        assert!(gs.contains("started on 7682"), "{gs}");

        // 2. POST save valid config & offline start/enable/disable/logs.
        let sv = handle_app_config_post(
            &make_post(
                r#"{"app":"ttyd","action":"save","config_path":"/etc/config/ttyd","config_content":"config ttyd\n\toption port '7699'\n","enabled":true,"restart":true}"#,
            ),
            Some(&dir),
            &board,
            "g1",
        );
        assert_eq!(sv.status, 200);
        assert!(String::from_utf8_lossy(&sv.body).contains("\"webui_port\":7699"));
        assert!(fs::read_to_string(dir.join("etc/config/ttyd"))
            .unwrap()
            .contains("7699"));

        for act in ["start", "stop", "restart", "enable", "disable", "logs"] {
            let r = handle_app_config_post(
                &make_post(&format!(r#"{{"app":"ttyd","action":"{act}"}}"#)),
                Some(&dir),
                &board,
                "g-act",
            );
            assert_eq!(r.status, 200, "action {act} failed");
        }

        // 3. Security guards:
        //    - Protected core packages blocked with 409.
        for core in ["dropbear", "uhttpd"] {
            assert_eq!(
                handle_app_config_get(&make_get(&format!("app={core}")), Some(&dir), &board).status,
                409
            );
            assert_eq!(
                handle_app_config_post(
                    &make_post(&format!(r#"{{"app":"{core}","action":"stop"}}"#)),
                    Some(&dir),
                    &board,
                    "g-core"
                )
                .status,
                409
            );
        }
        //    - Unlisted sensitive path `/etc/shadow` blocked with 400.
        assert_eq!(
            handle_app_config_post(
                &make_post(
                    r#"{"app":"ttyd","action":"save","config_path":"/etc/shadow","config_content":"pwn"}"#,
                ),
                Some(&dir),
                &board,
                "g-sec1"
            )
            .status,
            400
        );
        //    - Symlinked config `/etc/smartdns/address.conf` not writable & never leaks shadow!
        let sm_g = handle_app_config_get(&make_get("app=smartdns"), Some(&dir), &board);
        assert_eq!(sm_g.status, 200);
        let sm_gs = String::from_utf8_lossy(&sm_g.body);
        assert!(!sm_gs.contains("HASH"), "symlinked shadow leaked: {sm_gs}");
        assert!(sm_gs.contains("/etc/smartdns/custom.conf"), "{sm_gs}");
        assert_eq!(
            handle_app_config_post(
                &make_post(
                    r#"{"app":"smartdns","action":"save","config_path":"/etc/smartdns/address.conf","config_content":"x"}"#,
                ),
                Some(&dir),
                &board,
                "g-sym"
            )
            .status,
            400
        );
        //    - NUL byte rejected with 400.
        assert_eq!(
            handle_app_config_post(
                &make_post(
                    r#"{"app":"ttyd","action":"save","config_path":"/etc/config/ttyd","config_content":"abc\u0000def"}"#,
                ),
                Some(&dir),
                &board,
                "g-nul"
            )
            .status,
            400
        );
        //    - >256 KiB payload rejected with 413.
        let big = format!(
            r#"{{"app":"ttyd","action":"save","config_path":"/etc/config/ttyd","config_content":"{}"}}"#,
            "a".repeat(MAX_GENERIC_CONFIG_BYTES + 1)
        );
        assert_eq!(
            handle_app_config_post(&make_post(&big), Some(&dir), &board, "g-big").status,
            413
        );
        //    - Unknown uninstalled package returns 404; invalid id returns 400.
        assert_eq!(
            handle_app_config_get(&make_get("app=nonexistent-pkg"), Some(&dir), &board).status,
            404
        );
        assert_eq!(
            handle_app_config_get(&make_get("app=../etc"), Some(&dir), &board).status,
            400
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_hex_ip_avoids_lan_127_false_positive() {
        if cfg!(target_endian = "little") {
            assert!(is_loopback_hex_ip("0100007F"));
            assert!(!is_loopback_hex_ip("7F64A8C0")); // 192.168.100.127
        }
        assert!(is_loopback_hex_ip("00000000000000000000000001000000"));
        assert!(!is_loopback_hex_ip("00000000000000000000000000000000"));
        assert!(!is_loopback_hex_ip("00000000"));
    }

    #[test]
    fn adguardhome_yaml_port_parser_handles_http_and_legacy() {
        assert_eq!(
            parse_adguardhome_http_port("http:\n  address: 0.0.0.0:3001\ndns:\n  port: 53\n"),
            Some(3001)
        );
        assert_eq!(
            parse_adguardhome_http_port("http:\n  address: '[::]:3080'\n"),
            Some(3080)
        );
        assert_eq!(parse_adguardhome_http_port("bind_port: 8088\n"), Some(8088));
        assert_eq!(parse_adguardhome_http_port("dns:\n  port: 53\n"), None);
    }

    #[test]
    fn opt_parent_symlink_rejected_for_read_and_write() {
        let dir = make_sysroot("generic_opt_symlink");
        fs::create_dir_all(dir.join("opt")).unwrap();
        fs::create_dir_all(dir.join("real_agh")).unwrap();
        fs::write(
            dir.join("real_agh/AdGuardHome.yaml"),
            "http:\n  address: 0.0.0.0:3000\n",
        )
        .unwrap();
        symlink(dir.join("real_agh"), dir.join("opt/AdGuardHome")).unwrap();

        let target = "/opt/AdGuardHome/AdGuardHome.yaml";
        assert!(is_regular_non_symlink_in_root(Some(&dir), target).is_none());
        let err = check_safe_write_target(Some(&dir), target).unwrap_err();
        assert!(err.contains("符号链接"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensitive_vpn_ppp_dirs_and_secret_filenames_excluded() {
        assert!(!is_safe_apk_config_entry("etc/wireguard", "wg0.conf"));
        assert!(!is_safe_apk_config_entry("etc/wireguard/keys", "priv.conf"));
        assert!(!is_safe_apk_config_entry("etc/swanctl/private", "site.conf"));
        assert!(!is_safe_apk_config_entry("etc/ppp", "options"));
        assert!(!is_safe_apk_config_entry("etc/config", "ipsec.secrets"));
        assert!(!is_safe_apk_config_entry("etc/config", "chap-secrets"));
        assert!(!is_safe_apk_config_entry("etc/config", "pap-secrets"));
        assert!(!is_safe_apk_config_entry("etc/myapp", "client.p12"));
        assert!(!is_safe_apk_config_entry("etc/myapp", "server.pfx"));
        assert!(!is_safe_apk_config_entry("etc/myapp", "ike.secrets"));
        assert!(!is_safe_config_abs_path("/etc/wireguard/wg0.conf"));
        assert!(!is_safe_config_abs_path("/etc/ppp/chap-secrets"));
        assert!(is_safe_apk_config_entry("etc/myapp", "config.yaml"));
    }

    #[test]
    fn save_rejects_content_without_config_path_and_noop_payloads() {
        let dir = make_sysroot("generic_save_validation");
        let board = BoardCapabilities::g100s_17n3();
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("lib/apk/db/installed"),
            "P:ttyd\nV:1.7.7-r1\nF:etc/init.d\nR:ttyd\nF:etc/config\nR:ttyd\n\n",
        )
        .unwrap();
        fs::write(dir.join("etc/config/ttyd"), "config ttyd\n").unwrap();

        let missing_path = handle_app_config_post(
            &make_post(r#"{"app":"ttyd","action":"save","config_content":"foo"}"#),
            Some(&dir),
            &board,
            "s-miss",
        );
        assert_eq!(missing_path.status, 400);
        assert!(String::from_utf8_lossy(&missing_path.body).contains("保存配置时必须指定 config_path"));

        let empty_path = handle_app_config_post(
            &make_post(r#"{"app":"ttyd","action":"save","config_path":"","config_content":"foo"}"#),
            Some(&dir),
            &board,
            "s-empty",
        );
        assert_eq!(empty_path.status, 400);
        assert!(String::from_utf8_lossy(&empty_path.body).contains("保存配置时必须指定 config_path"));

        let noop = handle_app_config_post(
            &make_post(r#"{"app":"ttyd","action":"save"}"#),
            Some(&dir),
            &board,
            "s-noop",
        );
        assert_eq!(noop.status, 400);
        assert!(String::from_utf8_lossy(&noop.body).contains("save 操作未包含任何配置或服务变更"));

        let noop_restart_false = handle_app_config_post(
            &make_post(r#"{"app":"ttyd","action":"save","restart":false}"#),
            Some(&dir),
            &board,
            "s-noop2",
        );
        assert_eq!(noop_restart_false.status, 400);
        assert!(
            String::from_utf8_lossy(&noop_restart_false.body)
                .contains("save 操作未包含任何配置或服务变更")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
