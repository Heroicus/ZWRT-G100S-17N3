// SPDX-License-Identifier: GPL-2.0-only
//! Root-scoped environment, board/DT/MTD/meminfo detection, factory MAC lookup,
//! and zero-fork OpenWrt service enablement helpers for `ferro-migrate`.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ferro_common::json::{self, JsonValue};
use ferro_common::uci::UciPackage;
use zte_pon_core::uci_cfg::{load_factory_info, parse_factory_cache_str, parse_mac_str, parse_paramtag_file};

pub const G100_BOARDS: &[&str] = &[
    "zte,g100s-17n3",
    "zte,zxen-g100s-17n3",
    "zte,g100p-17n3-256m",
    "zte,g100p-17n6",
];

pub const SR1010_BOARDS: &[&str] = &["zte,zx279133-sr1010", "zte,zx279133-sr1010-max"];

/// Root-scoped execution context (`/` on device, `<tempdir>` in host tests).
#[derive(Debug, Clone)]
pub struct Env {
    pub root: PathBuf,
    pub is_live: bool,
}

impl Env {
    pub fn new(root: &Path) -> Self {
        let is_live = root == Path::new("/");
        Self {
            root: root.to_path_buf(),
            is_live,
        }
    }

    /// Resolve an absolute device path (`/etc/...`, `/proc/...`) beneath `self.root`.
    pub fn path(&self, abs: &str) -> PathBuf {
        let rel = abs.trim_start_matches('/');
        if rel.is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        }
    }

    pub fn read_to_string(&self, abs: &str) -> Option<String> {
        fs::read_to_string(self.path(abs)).ok()
    }

    pub fn read_trimmed(&self, abs: &str) -> Option<String> {
        Some(self.read_to_string(abs)?.trim().to_string())
    }

    pub fn exists(&self, abs: &str) -> bool {
        self.path(abs).exists()
    }

    pub fn is_regular_file(&self, abs: &str) -> bool {
        fs::symlink_metadata(self.path(abs))
            .map(|m| m.is_file())
            .unwrap_or(false)
    }

    pub fn is_executable(&self, abs: &str) -> bool {
        fs::metadata(self.path(abs))
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }

    pub fn files_identical(&self, a: &str, b: &str) -> bool {
        match (fs::read(self.path(a)), fs::read(self.path(b))) {
            (Ok(ba), Ok(bb)) => ba == bb,
            _ => false,
        }
    }

    /// Return all NUL/newline-separated compatible strings from `/proc/device-tree/compatible`.
    pub fn dt_compatibles(&self) -> Vec<String> {
        let Ok(bytes) = fs::read(self.path("/proc/device-tree/compatible")) else {
            return Vec::new();
        };
        bytes
            .split(|&b| b == 0 || b == b'\n' || b == b'\r')
            .filter_map(|s| std::str::from_utf8(s).ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Return `/tmp/sysinfo/board_name` if present, otherwise first DT compatible.
    pub fn board_name(&self) -> String {
        if let Some(name) = self.read_trimmed("/tmp/sysinfo/board_name") {
            if !name.is_empty() {
                return name;
            }
        }
        self.dt_compatibles().into_iter().next().unwrap_or_default()
    }

    pub fn is_g100_board(&self) -> bool {
        let board = self.board_name();
        if G100_BOARDS.contains(&board.as_str()) {
            return true;
        }
        self.dt_compatibles()
            .iter()
            .any(|c| G100_BOARDS.contains(&c.as_str()))
    }

    pub fn is_g100s_lan_100(&self) -> bool {
        let board = self.board_name();
        if matches!(board.as_str(), "zte,g100s-17n3" | "zte,zxen-g100s-17n3") {
            return true;
        }
        self.dt_compatibles()
            .iter()
            .any(|c| matches!(c.as_str(), "zte,g100s-17n3" | "zte,zxen-g100s-17n3"))
    }

    pub fn is_g100p_256m(&self) -> bool {
        if self.board_name() == "zte,g100p-17n3-256m" {
            return true;
        }
        self.dt_compatibles()
            .iter()
            .any(|c| c == "zte,g100p-17n3-256m")
    }

    pub fn is_sr1010(&self) -> bool {
        let board = self.board_name();
        SR1010_BOARDS.contains(&board.as_str())
    }

    pub fn has_pon_hardware(&self) -> bool {
        self.path("/sys/firmware/devicetree/base/soc/ethernet@19000000/pon")
            .is_dir()
            || self
                .path("/sys/firmware/devicetree/base/soc/nppt@19000000/pon")
                .is_dir()
            || self
                .path("/proc/device-tree/soc/ethernet@19000000/pon")
                .is_dir()
            || self.path("/proc/device-tree/soc/nppt@19000000/pon").is_dir()
            || self.exists("/dev/zte-pon")
            || self.find_pon_netdev().is_some()
    }

    pub fn find_pon_netdev(&self) -> Option<String> {
        let drv = self.path("/sys/bus/platform/drivers/zx279133-pon");
        if let Ok(entries) = fs::read_dir(drv) {
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            dirs.sort();
            for d in dirs {
                let net_dir = d.join("net");
                if let Ok(nets) = fs::read_dir(net_dir) {
                    let mut names: Vec<String> = nets
                        .flatten()
                        .filter(|e| e.path().is_dir())
                        .filter_map(|e| e.file_name().to_str().map(str::to_string))
                        .collect();
                    names.sort();
                    if let Some(n) = names.into_iter().next() {
                        return Some(n);
                    }
                }
            }
        }
        if self.path("/sys/class/net/pon").is_dir() {
            return Some("pon".to_string());
        }
        None
    }

    pub fn has_ieee80211_phy(&self) -> bool {
        let dir = self.path("/sys/class/ieee80211");
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        entries.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("phy"))
        })
    }

    /// Current firmware release version from `/etc/zwrt_version` (e.g. `"6.0.0"`).
    pub fn current_firmware_version(&self) -> String {
        self.read_trimmed("/etc/zwrt_version").unwrap_or_default()
    }

    /// Non-CMA RAM in KiB from `/proc/meminfo` (`MemTotal - CmaTotal`).
    pub fn non_cma_ram_kib(&self) -> Option<u64> {
        let text = self.read_to_string("/proc/meminfo")?;
        let mut total: u64 = 0;
        let mut cma: u64 = 0;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                if let Some(n) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    total = n;
                }
            } else if let Some(rest) = line.strip_prefix("CmaTotal:") {
                if let Some(n) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    cma = n;
                }
            }
        }
        if total > cma {
            Some(total - cma)
        } else {
            None
        }
    }

    /// Parse `/etc/board.json` via strict zero-dep JSON parser.
    pub fn read_board_json(&self) -> Option<JsonValue> {
        let text = self.read_to_string("/etc/board.json")?;
        json::parse(&text).ok()
    }

    /// Read real factory base MAC via `zte-pon-core::uci_cfg::load_factory_info()` on live
    /// devices, or root-scoped mock `/tmp/zte-pon-factory` / `/tagparam/paramtag` under `--root`.
    pub fn read_factory_mac(&self) -> Option<[u8; 6]> {
        if self.is_live {
            if let Ok(info) = load_factory_info(false) {
                if let Some(mac) = parse_mac_str(&info.mac) {
                    return Some(mac);
                }
            }
        }
        if let Some(text) = self.read_to_string("/tmp/zte-pon-factory") {
            if let Some(info) = parse_factory_cache_str(&text) {
                if let Some(mac) = parse_mac_str(&info.mac) {
                    return Some(mac);
                }
            }
        }
        let paramtag = self.path("/tagparam/paramtag");
        if paramtag.is_file() {
            if let Some(pstr) = paramtag.to_str() {
                if let Ok(info) = parse_paramtag_file(pstr) {
                    if let Some(mac) = parse_mac_str(&info.mac) {
                        return Some(mac);
                    }
                }
            }
        }
        None
    }

    /// Discover a stable, non-ephemeral hardware MAC for RFC 8415 DUID-LL:
    /// 1. Factory partition MAC (`load_factory_info` / mock cache / `paramtag`)
    /// 2. `/etc/board.json` (`network.wan.macaddr`, `network.lan.macaddr`, `network_device.br-lan.macaddr`)
    /// 3. Non-locally-administered (`(mac[0] & 0x02) == 0`) Ethernet netdev in `/sys/class/net/*`
    ///
    /// Never accepts kernel `eth_hw_addr_random()` locally-administered netdev MACs!
    pub fn discover_duid_mac(&self) -> Option<[u8; 6]> {
        if let Some(mac) = self.read_factory_mac() {
            return Some(mac);
        }

        if let Some(board) = self.read_board_json() {
            let candidates = [
                board
                    .get("network")
                    .and_then(|n| n.get("wan"))
                    .and_then(|w| w.get_str("macaddr")),
                board
                    .get("network")
                    .and_then(|n| n.get("lan"))
                    .and_then(|l| l.get_str("macaddr")),
                board
                    .get("network_device")
                    .and_then(|n| n.get("br-lan"))
                    .and_then(|b| b.get_str("macaddr")),
            ];
            // Prefer globally administered (non-LA) board.json MAC first
            for cand in candidates.into_iter().flatten() {
                if let Some(mac) = parse_mac_str(cand) {
                    if !is_locally_administered(&mac) {
                        return Some(mac);
                    }
                }
            }
            for cand in candidates.into_iter().flatten() {
                if let Some(mac) = parse_mac_str(cand) {
                    return Some(mac);
                }
            }
        }

        for dev in ["wan", "pon", "eth0", "lan1", "lan2", "lan3", "lan4"] {
            if let Some(mac) = self.read_non_la_netdev_mac(dev) {
                return Some(mac);
            }
        }

        let net_dir = self.path("/sys/class/net");
        if let Ok(entries) = fs::read_dir(&net_dir) {
            let mut names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .collect();
            names.sort();
            for dev in &names {
                if dev == "lo" || !net_dir.join(dev).join("device").exists() {
                    continue;
                }
                if let Some(mac) = self.read_non_la_netdev_mac(dev) {
                    return Some(mac);
                }
            }
            for dev in &names {
                if dev == "lo" {
                    continue;
                }
                if let Some(mac) = self.read_non_la_netdev_mac(dev) {
                    return Some(mac);
                }
            }
        }

        None
    }

    pub fn read_non_la_netdev_mac(&self, dev: &str) -> Option<[u8; 6]> {
        let typ = self.read_trimmed(&format!("/sys/class/net/{dev}/type"))?;
        if typ != "1" {
            return None;
        }
        let addr = self.read_trimmed(&format!("/sys/class/net/{dev}/address"))?;
        let mac = parse_mac_str(&addr)?;
        if is_locally_administered(&mac) {
            return None;
        }
        Some(mac)
    }

    /// Parse `/etc/uci-defaults/10_disable_services` (if still present) to know services
    /// explicitly disabled by the user before sysupgrade. Supports both legacy unquoted
    /// `/etc/init.d/<svc> disable` and v6.0 single-quoted `'/etc/init.d/<svc>' disable`.
    pub fn user_disabled_services(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        let Some(text) = self.read_to_string("/etc/uci-defaults/10_disable_services") else {
            return set;
        };
        for line in text.lines() {
            if let Some(svc) = parse_disable_service_line(line) {
                set.insert(svc);
            }
        }
        set
    }

    /// Parse `START=` and `STOP=` priorities from `/etc/init.d/<name>`.
    fn parse_init_priorities(&self, name: &str) -> (Option<String>, Option<String>) {
        let Some(text) = self.read_to_string(&format!("/etc/init.d/{name}")) else {
            return (None, None);
        };
        let mut start = None;
        let mut stop = None;
        for line in text.lines() {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("START=") {
                let clean = v.trim().trim_matches(['\'', '"']);
                if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit()) {
                    start = Some(clean.to_string());
                }
            } else if let Some(v) = t.strip_prefix("STOP=") {
                let clean = v.trim().trim_matches(['\'', '"']);
                if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit()) {
                    stop = Some(clean.to_string());
                }
            }
        }
        (start, stop)
    }

    /// Zero-fork equivalent of `/etc/init.d/<name> enabled` (also respects `10_disable_services`).
    pub fn service_is_enabled(&self, name: &str) -> bool {
        if self.user_disabled_services().contains(name) {
            return false;
        }
        let init_path = self.path(&format!("/etc/init.d/{name}"));
        if !init_path.exists() {
            return false;
        }
        let (start, stop) = self.parse_init_priorities(name);
        let rc_dir = self.path("/etc/rc.d");
        if start.is_some() || stop.is_some() {
            let start_ok = start
                .as_deref()
                .map(|s| fs::symlink_metadata(rc_dir.join(format!("S{s}{name}"))).is_ok())
                .unwrap_or(true);
            let stop_ok = stop
                .as_deref()
                .map(|s| fs::symlink_metadata(rc_dir.join(format!("K{s}{name}"))).is_ok())
                .unwrap_or(true);
            return start_ok && stop_ok;
        }
        // Fallback: check any S??<name> link
        if let Ok(entries) = fs::read_dir(&rc_dir) {
            for ent in entries.flatten() {
                if let Some(fname) = ent.file_name().to_str() {
                    if matches_rc_link(fname, 'S', name) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Zero-fork equivalent of `/etc/init.d/<name> disable` (plus optional live `stop`).
    pub fn service_disable(&self, name: &str, also_stop_if_live: bool) -> bool {
        let mut changed = false;
        let rc_dir = self.path("/etc/rc.d");
        if let Ok(entries) = fs::read_dir(&rc_dir) {
            for ent in entries.flatten() {
                if let Some(fname) = ent.file_name().to_str() {
                    if matches_rc_link(fname, 'S', name) || matches_rc_link(fname, 'K', name) {
                        if fs::remove_file(ent.path()).is_ok() {
                            changed = true;
                        }
                    }
                }
            }
        }
        if also_stop_if_live && self.is_live && self.is_executable(&format!("/etc/init.d/{name}")) {
            let _ = run_quiet(&format!("/etc/init.d/{name}"), &["stop"]);
        }
        changed
    }

    /// Enable an OpenWrt init script (`S<START><name>` / `K<STOP><name>`) while strictly
    /// honoring `/etc/uci-defaults/10_disable_services`.
    pub fn service_enable(&self, name: &str) -> bool {
        if self.user_disabled_services().contains(name) {
            return false;
        }
        if !self.is_executable(&format!("/etc/init.d/{name}")) {
            return false;
        }
        let (start, stop) = self.parse_init_priorities(name);
        if start.is_none() && stop.is_none() {
            if self.is_live {
                return run_quiet(&format!("/etc/init.d/{name}"), &["enable"]);
            }
            return false;
        }
        let rc_dir = self.path("/etc/rc.d");
        if fs::create_dir_all(&rc_dir).is_err() {
            return false;
        }
        let target = format!("../init.d/{name}");
        let mut changed = false;
        if let Some(s) = start {
            let link = rc_dir.join(format!("S{s}{name}"));
            if fs::symlink_metadata(&link).is_err() {
                let _ = std::os::unix::fs::symlink(&target, &link);
                changed = true;
            }
        }
        if let Some(k) = stop {
            let link = rc_dir.join(format!("K{k}{name}"));
            if fs::symlink_metadata(&link).is_err() {
                let _ = std::os::unix::fs::symlink(&target, &link);
                changed = true;
            }
        }
        changed
    }

    /// Probe whether the running kernel/nftables supports IPv4 masquerade fullcone.
    pub fn probe_nft_fullcone(&self) -> bool {
        if !self.is_live {
            if let Some(mock) = self.read_trimmed("/tmp/ferro-test-nft-fullcone") {
                return mock == "1" || mock.eq_ignore_ascii_case("true");
            }
            return true;
        }
        run_quiet(
            "nft",
            &[
                "-c",
                "add table inet fw4_fc_probe; add chain inet fw4_fc_probe srcnat { type nat hook postrouting priority srcnat; policy accept; meta nfproto ipv4 masquerade fullcone; }",
            ],
        )
    }

    pub fn load_uci(&self, pkg: &str) -> io::Result<UciPackage> {
        UciPackage::load(&self.root, pkg)
    }

    pub fn load_uci_or_empty(&self, pkg: &str) -> io::Result<UciPackage> {
        UciPackage::load_or_empty(&self.root, pkg)
    }
}

pub fn is_locally_administered(mac: &[u8; 6]) -> bool {
    (mac[0] & 0x02) != 0
}

pub fn format_mac_colon(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn format_mac_hex(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn is_truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "true" | "yes" | "on"))
}

pub fn run_quiet(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn matches_rc_link(fname: &str, prefix: char, svc: &str) -> bool {
    let bytes = fname.as_bytes();
    bytes.len() == 3 + svc.len()
        && bytes[0] == prefix as u8
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
        && &fname[3..] == svc
}

fn parse_disable_service_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let raw_cmd = parts.next()?;
    let act = parts.next()?.trim_matches(['\'', '"']);
    if act != "disable" {
        return None;
    }
    let unquoted = unquote_shell_token(raw_cmd);
    let svc = unquoted.strip_prefix("/etc/init.d/")?;
    if svc.is_empty() || svc.contains('/') {
        return None;
    }
    Some(svc.to_string())
}

fn unquote_shell_token(tok: &str) -> String {
    let bytes = tok.as_bytes();
    let mut out = String::with_capacity(tok.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    let ch = tok[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if i < bytes.len() && bytes[i] == b'\'' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                    }
                    let ch = tok[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                }
            }
            b'\\' if i + 1 < bytes.len() => {
                i += 1;
                let ch = tok[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            _ => {
                let ch = tok[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}
