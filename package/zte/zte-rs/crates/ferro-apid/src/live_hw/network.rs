// SPDX-License-Identifier: GPL-2.0-only
//! Network, SFP Combo, NPU status/offload, WAN selection/throughput ring,
//! pure-Rust RTNETLINK neighbor/addressing, and latency radar collectors.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use zte_sys::libc_ffi::{cstr_from_buf, monotonic_ms, realtime_sec};
use zte_sys::uapi_shm::{zte_pon_shm, ZTE_PON_SHM_MAX_PORTS};
#[cfg(any(target_os = "linux", test))]
use zwrt_netd::netlink::{
    format_mac as format_mac_bytes, AddrInfo, IpAddrKind, LinkInfo, NeighborInfo, RouteInfo,
    NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP, NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE,
    NUD_STALE, RT_TABLE_MAIN,
};

use super::cache::{
    cached_string, extract_u64_field, invalidate_live_caches_for_pkg, is_valid_json_obj,
    read_i32_file, read_line_trimmed, run_cmd_capture_timeout, TtlCache, CACHE_NPU_STATUS,
    TTL_NPU_STATUS_MS,
};

const SFP_COMBO_SYSFS_PATHS: &[&str] = &[
    "/sys/devices/platform/soc/14f05000.spi/spi_master/spi1/spi1.0/sfp_combo",
    "/sys/bus/spi/devices/spi1.0/sfp_combo",
    "/sys/bus/spi/devices/spi0.0/sfp_combo",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfpComboState {
    pub supported: bool,
    pub mode: String,
    pub active: String,
    pub sfp_active: bool,
    pub present: bool,
    pub link: bool,
    pub speed_mbps: u64,
    pub sysfs_path: Option<PathBuf>,
}

pub fn is_valid_sfp_combo_mode(mode: &str) -> bool {
    matches!(
        mode,
        "auto"
            | "eth"
            | "sfp"
            | "sfp1g"
            | "hsgmii"
            | "hsgmii_an"
            | "sgmii1g"
            | "sgmii1g_an"
            | "1000x_an"
            | "2500x_an"
            | "usxgmii"
            | "usxgmii_noan"
    )
}

pub fn parse_sfp_combo_text(text: &str, sysfs_path: Option<PathBuf>) -> SfpComboState {
    let mut mode = "none".to_string();
    let mut active = "eth".to_string();
    let mut present = false;
    let mut link = false;
    let mut speed_mbps = 0u64;
    for tok in text.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("mode=") {
            mode = v.to_string();
        } else if let Some(v) = tok.strip_prefix("active=") {
            active = v.to_string();
        } else if let Some(v) = tok.strip_prefix("present=") {
            present = v == "1";
        } else if let Some(v) = tok.strip_prefix("link=") {
            link = v == "1";
        } else if let Some(v) = tok.strip_prefix("speed=") {
            speed_mbps = v.parse::<u64>().unwrap_or(0);
        }
    }
    let supported = mode != "none" && !mode.is_empty();
    let sfp_active = supported && active == "sfp";
    SfpComboState {
        supported,
        mode,
        active,
        sfp_active,
        present: supported && present,
        link: supported && link,
        speed_mbps: if supported { speed_mbps } else { 0 },
        sysfs_path,
    }
}

pub fn read_sfp_combo_state(sysroot: Option<&Path>) -> Option<SfpComboState> {
    for rel in SFP_COMBO_SYSFS_PATHS {
        let p = match sysroot {
            Some(root) => root.join(rel.trim_start_matches('/')),
            None => PathBuf::from(rel),
        };
        if let Ok(sbuf) = fs::read_to_string(&p) {
            return Some(parse_sfp_combo_text(&sbuf, Some(p)));
        }
    }
    None
}

pub fn write_sfp_combo_mode(sysroot: Option<&Path>, mode: &str) -> Result<SfpComboState, String> {
    if !is_valid_sfp_combo_mode(mode) {
        return Err(format!("unsupported sfp_combo mode '{mode}'"));
    }
    let st = read_sfp_combo_state(sysroot)
        .ok_or_else(|| "sfp_combo sysfs attribute not present on this device".to_string())?;
    if !st.supported {
        return Err("SFP combo mux is not enabled on this board (mode=none)".to_string());
    }
    let path = st
        .sysfs_path
        .as_ref()
        .ok_or_else(|| "sfp_combo sysfs path unavailable".to_string())?;
    fs::write(path, format!("{mode}\n"))
        .map_err(|e| format!("failed to write '{}' to {}: {e}", mode, path.display()))?;
    invalidate_live_caches_for_pkg("network");
    Ok(read_sfp_combo_state(sysroot).unwrap_or(SfpComboState {
        mode: mode.to_string(),
        ..st
    }))
}

pub(super) fn netdev_is_up(ifname: &str, require_running: bool) -> bool {
    if let Some(op) = read_line_trimmed(&format!("/sys/class/net/{ifname}/operstate")) {
        if op == "up" {
            return true;
        }
        if matches!(op.as_str(), "down" | "lowerlayerdown" | "notpresent") {
            return false;
        }
    }
    if read_i32_file(&format!("/sys/class/net/{ifname}/carrier"), -1) == 1 {
        return true;
    }
    if let Some(fl_s) = read_line_trimmed(&format!("/sys/class/net/{ifname}/flags")) {
        let fl = u64::from_str_radix(fl_s.trim_start_matches("0x"), 16).unwrap_or(0);
        let mask = if require_running { 0x41 } else { 0x01 };
        return (fl & mask) == mask;
    }
    false
}

fn read_autorate_rtt() -> Option<f64> {
    use std::os::unix::fs::MetadataExt;
    let p = "/var/run/sqm-npu-autorate.state";
    let meta = fs::metadata(p).ok()?;
    let now_wall = realtime_sec();
    let mtime = meta.mtime().max(0) as u64;
    if now_wall > mtime.saturating_add(30) || mtime > now_wall.saturating_add(5) {
        return None;
    }
    let text = fs::read_to_string(p).ok()?;
    let mut running = true;
    let mut rtt = None;
    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if k == "running" {
                running = v != "0";
            } else if k == "rtt_ms" {
                if let Ok(ms) = v.parse::<f64>() {
                    if ms > 0.0 && ms < 60_000.0 {
                        rtt = Some(((ms * 10.0 + 0.5) as u64) as f64 / 10.0);
                    }
                }
            }
        }
    }
    if running {
        rtt
    } else {
        None
    }
}

#[derive(Clone, Debug, Default)]
struct WanCand {
    name: String,
    rx_bytes: u64,
    tx_bytes: u64,
    route_metric: u32,
    dial_idx: u32,
    kind: u8,
    legacy_rank: u8,
    up: bool,
    has_default: bool,
}

fn wan_cand_better(a: &WanCand, b: &WanCand) -> bool {
    if a.kind == 0 && b.kind == 0 {
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.legacy_rank != b.legacy_rank {
            return a.legacy_rank > b.legacy_rank;
        }
        return a.name < b.name;
    }
    if a.kind != 0 && b.kind != 0 {
        if a.up != b.up {
            return a.up;
        }
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.kind != b.kind {
            return a.kind > b.kind;
        }
        if a.dial_idx != b.dial_idx {
            return a.dial_idx < b.dial_idx;
        }
    } else {
        if a.up != b.up {
            return a.up;
        }
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.kind != b.kind {
            return a.kind > b.kind;
        }
    }
    a.name < b.name
}

#[derive(Default)]
struct HomeWanRateState {
    ifname: String,
    hist: VecDeque<(u64, u64, u64)>, // (ts_ms, rx_bytes, tx_bytes)
    w_rx: VecDeque<u64>,
    w_tx: VecDeque<u64>,
    w_last_ms: u64,
    rx_bps: u64,
    tx_bps: u64,
}

impl HomeWanRateState {
    fn reset(&mut self, ifname: &str, rx: u64, tx: u64, now_ms: u64, seed_rx: u64, seed_tx: u64) {
        self.ifname = ifname.to_string();
        self.hist.clear();
        self.hist.push_back((now_ms, rx, tx));
        self.w_rx.clear();
        self.w_tx.clear();
        self.w_last_ms = 0;
        self.rx_bps = seed_rx;
        self.tx_bps = seed_tx;
    }

    fn sample(
        &mut self,
        ifname: &str,
        rx: u64,
        tx: u64,
        now_ms: u64,
        seed_rx: u64,
        seed_tx: u64,
    ) -> (u64, u64) {
        const WIN_MS: u64 = 6_000;
        const MIN_DT_MS: u64 = 1_000;
        const MED_STEP_MS: u64 = 1_500;
        const STALE_MS: u64 = 30_000;
        const PRUNE_MS: u64 = 20_000;

        if self.hist.is_empty() || self.ifname != ifname {
            self.reset(ifname, rx, tx, now_ms, seed_rx, seed_tx);
            return (self.rx_bps, self.tx_bps);
        }
        let &(last_ts, last_rx, last_tx) = self.hist.back().unwrap();
        if now_ms < last_ts
            || now_ms.saturating_sub(last_ts) > STALE_MS
            || rx < last_rx
            || tx < last_tx
        {
            self.reset(ifname, rx, tx, now_ms, 0, 0);
            return (0, 0);
        }
        if now_ms.saturating_sub(last_ts) < MIN_DT_MS {
            return (self.rx_bps, self.tx_bps);
        }
        if self.hist.len() >= 16 {
            self.hist.pop_front();
        }
        self.hist.push_back((now_ms, rx, tx));
        while self.hist.len() > 2
            && now_ms.saturating_sub(self.hist[1].0) >= WIN_MS
            && now_ms.saturating_sub(self.hist[0].0) > PRUNE_MS
        {
            self.hist.pop_front();
        }

        let to_bps = |bytes: u64, dt_ms: u64| -> u64 {
            if dt_ms == 0 || bytes == 0 {
                0
            } else {
                ((bytes as u128 * 8000 + (dt_ms / 2) as u128) / dt_ms as u128) as u64
            }
        };
        let target = now_ms.saturating_sub(WIN_MS);
        let (full_win, w_rx, w_tx) = if self.hist[0].0 >= target {
            let dt = now_ms.saturating_sub(self.hist[0].0);
            (
                false,
                to_bps(rx.saturating_sub(self.hist[0].1), dt),
                to_bps(tx.saturating_sub(self.hist[0].2), dt),
            )
        } else {
            let mut wr = 0u64;
            let mut wt = 0u64;
            for j in (1..self.hist.len()).rev() {
                let s0 = self.hist[j - 1];
                let s1 = self.hist[j];
                if s0.0 <= target {
                    let span = s1.0.saturating_sub(s0.0).max(1);
                    let off = target.saturating_sub(s0.0);
                    let interp = |v0: u64, v1: u64| -> u64 {
                        if v1 <= v0 || off == 0 {
                            v0
                        } else if off >= span {
                            v1
                        } else {
                            v0 + (((v1 - v0) as u128 * off as u128 + (span / 2) as u128)
                                / span as u128) as u64
                        }
                    };
                    let rx_a = interp(s0.1, s1.1);
                    let tx_a = interp(s0.2, s1.2);
                    wr = to_bps(rx.saturating_sub(rx_a), WIN_MS);
                    wt = to_bps(tx.saturating_sub(tx_a), WIN_MS);
                    break;
                }
            }
            (true, wr, wt)
        };

        if self.w_rx.is_empty() || now_ms.saturating_sub(self.w_last_ms) >= MED_STEP_MS {
            if self.w_rx.len() >= 3 {
                self.w_rx.pop_front();
                self.w_tx.pop_front();
            }
            self.w_rx.push_back(w_rx);
            self.w_tx.push_back(w_tx);
            self.w_last_ms = now_ms;
        } else {
            if let Some(last) = self.w_rx.back_mut() {
                *last = w_rx;
            }
            if let Some(last) = self.w_tx.back_mut() {
                *last = w_tx;
            }
        }
        let med = |q: &VecDeque<u64>, cur: u64| -> u64 {
            if full_win && cur == 0 {
                return 0;
            }
            match q.len() {
                0 => 0,
                1 => q[0],
                2 => q[0] / 2 + q[1] / 2,
                _ => {
                    let mut v = [q[0], q[1], q[2]];
                    v.sort_unstable();
                    v[1]
                }
            }
        };
        self.rx_bps = med(&self.w_rx, w_rx);
        self.tx_bps = med(&self.w_tx, w_tx);
        (self.rx_bps, self.tx_bps)
    }
}

fn is_excluded_non_wan_dev(name: &str) -> bool {
    name.is_empty()
        || name == "lo"
        || name == "eth0"
        || name == "br-lan"
        || name.starts_with("br-")
        || name.starts_with("xfrm")
        || name.starts_with("wg")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("docker")
        || name.starts_with("veth")
        || name.starts_with("fttr")
        || name.starts_with("zte-mld")
        || name.starts_with("wlan")
        || name.starts_with("phy")
        || name.starts_with("ra")
        || name.starts_with("apcli")
}

fn unquote_uci_tok(tok: &str) -> &str {
    let t = tok.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Parse configured WAN devices (`option`/`list` `device` or `ifname`) from `/etc/config/network`
/// across `config interface 'wan'` (and numbered/suffixed WAN sections such as `wan6`, `wan1`).
fn parse_uci_wan_devices(network_uci: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_wan = false;
    let mut sec_disabled = false;
    let mut sec_devs: Vec<String> = Vec::new();

    let flush = |in_wan: bool, sec_disabled: bool, sec_devs: &mut Vec<String>, out: &mut Vec<String>| {
        if in_wan && !sec_disabled {
            for d in sec_devs.drain(..) {
                if !out.iter().any(|e| e == &d) {
                    out.push(d);
                }
            }
        } else {
            sec_devs.clear();
        }
    };

    for raw_line in network_uci.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(kw) = parts.next() else {
            continue;
        };
        if kw == "config" {
            flush(in_wan, sec_disabled, &mut sec_devs, &mut out);
            in_wan = false;
            sec_disabled = false;
            let stype = parts.next().map(unquote_uci_tok).unwrap_or("");
            let sname = parts.next().map(unquote_uci_tok).unwrap_or("");
            if stype == "interface"
                && (sname == "wan"
                    || sname.starts_with("wan_")
                    || (sname.starts_with("wan")
                        && sname[3..].chars().all(|c| c.is_ascii_digit())))
            {
                in_wan = true;
            }
            continue;
        }
        if !in_wan || (kw != "option" && kw != "list") {
            continue;
        }
        let Some(key_raw) = parts.next() else {
            continue;
        };
        let key = unquote_uci_tok(key_raw);
        let rest_start = line
            .find(key_raw)
            .map(|p| p + key_raw.len())
            .unwrap_or(line.len());
        let val_raw = line[rest_start..].trim();
        let val = unquote_uci_tok(val_raw);
        if key == "disabled" && matches!(val, "1" | "true" | "yes" | "on") {
            sec_disabled = true;
        } else if key == "device" || key == "ifname" {
            for tok in val.split_ascii_whitespace() {
                let dev = unquote_uci_tok(tok);
                if !dev.is_empty() && !dev.starts_with('@') && !is_excluded_non_wan_dev(dev) {
                    sec_devs.push(dev.to_string());
                }
            }
        }
    }
    flush(in_wan, sec_disabled, &mut sec_devs, &mut out);
    out
}

/// Scan `/proc/net/route` and return `(iface -> best_metric)` for all active IPv4 default routes.
fn parse_default_route_devs(rt_text: &str) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    for line in rt_text.lines().skip(1) {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 8 {
            continue;
        }
        let dest = u64::from_str_radix(toks[1], 16).unwrap_or(1);
        let flags = u64::from_str_radix(toks[3], 16).unwrap_or(0);
        let metric = toks[6].parse::<u32>().unwrap_or(u32::MAX);
        let mask = u64::from_str_radix(toks[7], 16).unwrap_or(1);
        if dest != 0 || mask != 0 || (flags & 0x1) == 0 {
            continue;
        }
        let dev = toks[0];
        if dev.is_empty() {
            continue;
        }
        out.entry(dev.to_string())
            .and_modify(|m| {
                if metric < *m {
                    *m = metric;
                }
            })
            .or_insert(metric);
    }
    out
}

/// Scan `/proc/net/ipv6_route` for active IPv6 default routes (`::/0`, excluding `lo` and `RTF_REJECT`).
fn parse_default_route_devs_v6(rt6_text: &str) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    for line in rt6_text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 10 {
            continue;
        }
        if toks[0] != "00000000000000000000000000000000" || toks[1] != "00" {
            continue;
        }
        let flags = u64::from_str_radix(toks[8], 16).unwrap_or(0);
        if (flags & 0x1) == 0 || (flags & 0x200) != 0 {
            continue;
        }
        let dev = toks[9];
        if dev.is_empty() || dev == "lo" {
            continue;
        }
        let metric = u32::from_str_radix(toks[5], 16).unwrap_or(u32::MAX);
        out.entry(dev.to_string())
            .and_modify(|m| {
                if metric < *m {
                    *m = metric;
                }
            })
            .or_insert(metric);
    }
    out
}

pub(super) fn is_optical_bridge_active(network_uci: &str, br_wan_bridge_up: bool) -> bool {
    if br_wan_bridge_up {
        return true;
    }
    let mut in_wb = false;
    let mut found = false;
    let mut disabled = false;
    for raw_line in network_uci.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(kw) = parts.next() else { continue };
        if kw == "config" {
            if in_wb && !disabled {
                return true;
            }
            let stype = parts.next().map(unquote_uci_tok).unwrap_or("");
            let sname = parts.next().map(unquote_uci_tok).unwrap_or("");
            in_wb = stype == "interface" && sname == "wan_bridge";
            if in_wb {
                found = true;
                disabled = false;
            }
            continue;
        }
        if !in_wb || kw != "option" {
            continue;
        }
        let key = parts.next().map(unquote_uci_tok).unwrap_or("");
        let val = parts.next().map(unquote_uci_tok).unwrap_or("");
        if (key == "disabled" && matches!(val, "1" | "true" | "yes" | "on"))
            || (key == "auto" && val == "0")
        {
            disabled = true;
        }
    }
    found && in_wb && !disabled
}

/// Identify a real physical / configured non-PON WAN interface (e.g. 2.5G `lan1`, `lan1.100`,
/// `wan`, `usb0`, `eth1`) while excluding internal DSA conduit `eth0` and non-WAN bridges/tunnels.
fn is_physical_wan(
    name: &str,
    uci_wan_devs: &[String],
    default_routes: &BTreeMap<String, u32>,
) -> bool {
    if is_excluded_non_wan_dev(name)
        || name == "pon"
        || name.starts_with("pon.")
        || name == "pppoe-wan"
        || name.starts_with("pppoe-mdial")
        || name.starts_with("mdial")
    {
        return false;
    }
    uci_wan_devs.iter().any(|d| d == name) || default_routes.contains_key(name)
}

fn select_home_wan_cand(
    dev_text: &str,
    route_text: &str,
    route6_text: &str,
    network_uci: &str,
    is_up_fn: impl Fn(&str) -> bool,
) -> Option<WanCand> {
    let uci_wan_devs = parse_uci_wan_devices(network_uci);
    let mut default_routes = parse_default_route_devs(route_text);
    for (dev, metric) in parse_default_route_devs_v6(route6_text) {
        default_routes
            .entry(dev)
            .and_modify(|m| {
                if metric < *m {
                    *m = metric;
                }
            })
            .or_insert(metric);
    }
    let mut cands: Vec<WanCand> = Vec::new();

    for line in dev_text.lines() {
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        let name = left.trim();
        if name.is_empty() || cands.len() >= 24 {
            continue;
        }
        let phys_wan = is_physical_wan(name, &uci_wan_devs, &default_routes);
        let (kind, dial_idx) = if name == "pppoe-wan" {
            (1u8, 0u32)
        } else if let Some(d) = name.strip_prefix("pppoe-wan") {
            match d.parse::<u32>() {
                Ok(idx) => (1u8, idx),
                Err(_) => (1u8, u32::MAX),
            }
        } else if let Some(d) = name.strip_prefix("pppoe-mdial") {
            match d.parse::<u32>() {
                Ok(idx) => (3u8, idx),
                Err(_) => continue,
            }
        } else if let Some(d) = name.strip_prefix("mdial") {
            match d.parse::<u32>() {
                Ok(idx) => (2u8, idx),
                Err(_) => continue,
            }
        } else if phys_wan || name.starts_with("pon.") || name == "pon" || name == "eth0" {
            (0u8, 0u32)
        } else {
            continue;
        };

        let nums: Vec<u64> = right
            .split_ascii_whitespace()
            .filter_map(|t| t.parse::<u64>().ok())
            .collect();
        if nums.len() < 9 {
            continue;
        }
        let up = is_up_fn(name);
        let (has_default, route_metric) = match default_routes.get(name) {
            Some(&m) => (true, m),
            None => (false, u32::MAX),
        };
        let legacy_rank = if kind == 0 {
            if phys_wan {
                if up { 8 } else { 5 }
            } else if name.starts_with("pon.") {
                if up { 7 } else { 2 }
            } else if name == "pon" {
                if up { 6 } else { 1 }
            } else if up {
                4
            } else {
                0
            }
        } else {
            0
        };
        cands.push(WanCand {
            name: name.to_string(),
            rx_bytes: nums[0],
            tx_bytes: nums[8],
            route_metric,
            dial_idx,
            kind,
            legacy_rank,
            up,
            has_default,
        });
    }

    let mut best: Option<WanCand> = None;
    for c in cands {
        if best.as_ref().map_or(true, |b| wan_cand_better(&c, b)) {
            best = Some(c);
        }
    }
    best
}

pub(super) fn read_home_wan(snap: Option<&zte_pon_shm>, now_ms: u64) -> (String, bool, bool, u64, u64, u64, u64, Option<f64>) {
    let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let rt6_text = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let network_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();

    let Some(b) = select_home_wan_cand(&dev_text, &rt_text, &rt6_text, &network_uci, |n| netdev_is_up(n, true))
    else {
        return (String::new(), false, false, 0, 0, 0, 0, read_autorate_rtt());
    };
    let (seed_rx, seed_tx) = snap
        .and_then(|s| {
            let count = (s.port_count as usize).min(ZTE_PON_SHM_MAX_PORTS).max(1);
            s.ports[..count]
                .iter()
                .find(|p| p.present != 0 && cstr_from_buf(&p.name) == b.name)
                .map(|p| (p.rx_bps, p.tx_bps))
        })
        .unwrap_or((0, 0));

    static RATE: OnceLock<Mutex<HomeWanRateState>> = OnceLock::new();
    let (rx_bps, tx_bps) = RATE
        .get_or_init(|| Mutex::new(HomeWanRateState::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sample(&b.name, b.rx_bytes, b.tx_bytes, now_ms, seed_rx, seed_tx);

    (
        b.name,
        b.up,
        b.has_default,
        b.rx_bytes,
        b.tx_bytes,
        rx_bps,
        tx_bps,
        read_autorate_rtt(),
    )
}

/// Zero-fork in-process `zte-npu-status` JSON (WOE bands/channels/ap_state/hw_free, NPU offload/zcam/10G).
pub fn fetch_npu_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_NPU_STATUS, TTL_NPU_STATUS_MS, || {
        let s = zte_sqm_helpers::npu_status::status_json();
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Extract `(ready, zcam_used, zcam_capacity)` from live `zte-npu-status` JSON.
pub fn fetch_npu_offload_summary(sysroot: Option<&Path>) -> Option<(Option<bool>, Option<u32>, u32)> {
    let raw = fetch_npu_status_json(sysroot)?;
    let offload_idx = raw.find("\"offload\"")?;
    let slice = &raw[offload_idx..];
    let ready = if slice.contains("\"ready\":true") {
        Some(true)
    } else if slice.contains("\"ready\":false") {
        Some(false)
    } else {
        None
    };
    let zcam_used = extract_u64_field(slice, "zcam_used").map(|v| v as u32);
    let zcam_cap = extract_u64_field(slice, "zcam_capacity")
        .filter(|&v| v > 0)
        .map(|v| v as u32)
        .unwrap_or(5120);
    Some((ready, zcam_used, zcam_cap))
}

// ============================================================================
// Pure-Rust RTNETLINK Neighbor & Interface Addressing Collectors (Zero `ip` Fork)
// ============================================================================

/// Live ARP/NDP neighbor entry collected directly from RTNETLINK (`RTM_GETNEIGH`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveNeighbor {
    pub ip: String,
    pub device: String,
    pub mac: String,
    pub state: String,
    pub family: &'static str,
}

#[cfg(any(target_os = "linux", test))]
fn nud_state_str(state: u16) -> &'static str {
    if (state & NUD_PERMANENT) != 0 {
        "PERMANENT"
    } else if (state & NUD_REACHABLE) != 0 {
        "REACHABLE"
    } else if (state & NUD_STALE) != 0 {
        "STALE"
    } else if (state & NUD_DELAY) != 0 {
        "DELAY"
    } else if (state & NUD_PROBE) != 0 {
        "PROBE"
    } else if (state & NUD_INCOMPLETE) != 0 {
        "INCOMPLETE"
    } else if (state & NUD_NOARP) != 0 {
        "NOARP"
    } else if (state & NUD_FAILED) != 0 {
        "FAILED"
    } else {
        "NONE"
    }
}

#[cfg(any(target_os = "linux", test))]
fn neighbors_from_rtnetlink(links: &[LinkInfo], neighs: &[NeighborInfo]) -> Vec<LiveNeighbor> {
    let mut ifmap: BTreeMap<i32, &str> = BTreeMap::new();
    for l in links {
        ifmap.insert(l.ifindex, l.name.as_str());
    }
    let mut rows = Vec::new();
    for n in neighs {
        if (n.state & NUD_FAILED) != 0 {
            continue;
        }
        let (Some(ref dst), Some(mac)) = (&n.dst, n.lladdr) else {
            continue;
        };
        if mac == [0; 6] {
            continue;
        }
        let ip = dst.to_string_repr();
        let family = match dst {
            IpAddrKind::V6(_) => "ipv6",
            IpAddrKind::V4(_) => "ipv4",
        };
        let device = ifmap.get(&n.ifindex).copied().unwrap_or("").to_string();
        rows.push(LiveNeighbor {
            ip,
            device,
            mac: format_mac_bytes(&mac),
            state: nud_state_str(n.state).to_string(),
            family,
        });
    }
    rows
}

pub fn fetch_ip_neighbors(sysroot: Option<&Path>) -> Vec<LiveNeighbor> {
    if sysroot.is_some() {
        return Vec::new();
    }
    static CACHE: OnceLock<Mutex<TtlCache<Vec<LiveNeighbor>>>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if let Some(ref val) = g.value {
            if now.saturating_sub(g.fetched_ms) < 3000 {
                return val.clone();
            }
        }
    }
    let rows = {
        #[cfg(target_os = "linux")]
        {
            match zwrt_netd::netlink::RtNetlinkSocket::open() {
                Ok(mut sock) => {
                    let links = sock.dump_links().unwrap_or_default();
                    let neighs = sock
                        .dump_neighbors(zwrt_netd::netlink::AF_UNSPEC)
                        .unwrap_or_default();
                    neighbors_from_rtnetlink(&links, &neighs)
                }
                Err(_) => Vec::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    };
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(rows.clone());
    rows
}

/// Live interface addressing & gateway map keyed by kernel netdev name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveIfaceAddr {
    pub ipv4: String,
    pub ipv6: String,
    pub gateway: String,
}

#[cfg(any(target_os = "linux", test))]
fn iface_addrs_from_rtnetlink(
    links: &[LinkInfo],
    addrs: &[AddrInfo],
    routes: &[RouteInfo],
) -> BTreeMap<String, LiveIfaceAddr> {
    let mut ifmap: BTreeMap<u32, String> = BTreeMap::new();
    for l in links {
        if l.ifindex > 0 {
            let clean = l.name.split('@').next().unwrap_or(&l.name).to_string();
            ifmap.insert(l.ifindex as u32, clean);
        }
    }

    let mut map: BTreeMap<String, LiveIfaceAddr> = BTreeMap::new();
    for a in addrs {
        let Some(dev) = ifmap
            .get(&a.ifindex)
            .cloned()
            .or_else(|| a.label.clone())
        else {
            continue;
        };
        let entry = map.entry(dev).or_default();
        match &a.addr {
            IpAddrKind::V4(v4) if entry.ipv4.is_empty() => {
                entry.ipv4 = format!("{v4}/{}", a.prefix_len);
            }
            IpAddrKind::V6(v6) if entry.ipv6.is_empty() => {
                let s = v6.to_string();
                if !s.starts_with("fe80:") {
                    entry.ipv6 = format!("{s}/{}", a.prefix_len);
                }
            }
            _ => {}
        }
    }

    // Populate default IPv4 gateway per oif from main routing table (lowest priority/metric wins).
    let mut best_prio: BTreeMap<String, u32> = BTreeMap::new();
    for r in routes {
        if r.dst_len != 0 || (r.table != RT_TABLE_MAIN && r.table != 0) {
            continue;
        }
        let (Some(oif), Some(ref gw)) = (r.oif, &r.gateway) else {
            continue;
        };
        let Some(dev) = ifmap.get(&oif) else {
            continue;
        };
        let prio = r.priority.unwrap_or(0);
        if best_prio.get(dev).map_or(true, |&cur| prio < cur) {
            best_prio.insert(dev.clone(), prio);
            map.entry(dev.clone()).or_default().gateway = gw.to_string_repr();
        }
    }

    map
}

#[cfg(target_os = "linux")]
fn ioctl_get_peer_ipv4(ifname: &str) -> Option<String> {
    use std::os::raw::{c_ulong, c_void};
    use zte_sys::libc_ffi::{close, copy_str_to_buf, ioctl, socket, AF_INET, SOCK_CLOEXEC, SOCK_DGRAM};

    const SIOCGIFDSTADDR: c_ulong = 0x8917;
    #[allow(dead_code)]
    #[repr(C)]
    struct IfReqPeer {
        ifr_name: [u8; 16],
        sa_family: u16,
        sa_data: [u8; 14],
        _pad: [u8; 8],
    }
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut req = IfReqPeer {
        ifr_name: [0; 16],
        sa_family: 0,
        sa_data: [0; 14],
        _pad: [0; 8],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFDSTADDR, &mut req as *mut _ as *mut c_void) };
    unsafe { close(fd) };
    if rc < 0 || req.sa_family != AF_INET as u16 {
        return None;
    }
    let ip = std::net::Ipv4Addr::new(req.sa_data[2], req.sa_data[3], req.sa_data[4], req.sa_data[5]);
    if ip.is_unspecified() {
        None
    } else {
        Some(ip.to_string())
    }
}

pub fn fetch_live_iface_addrs(sysroot: Option<&Path>) -> BTreeMap<String, LiveIfaceAddr> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    static CACHE: OnceLock<Mutex<TtlCache<BTreeMap<String, LiveIfaceAddr>>>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if let Some(ref val) = g.value {
            if now.saturating_sub(g.fetched_ms) < 2000 {
                return val.clone();
            }
        }
    }
    let map = {
        #[cfg(target_os = "linux")]
        {
            match zwrt_netd::netlink::RtNetlinkSocket::open() {
                Ok(mut sock) => {
                    let links = sock.dump_links().unwrap_or_default();
                    let addrs = sock
                        .dump_addrs(zwrt_netd::netlink::AF_UNSPEC)
                        .unwrap_or_default();
                    let routes = sock
                        .dump_routes(zte_sys::libc_ffi::AF_INET as u8)
                        .unwrap_or_default();
                    let mut m = iface_addrs_from_rtnetlink(&links, &addrs, &routes);
                    for l in &links {
                        if (l.flags & zwrt_netd::netlink::IFF_POINTOPOINT) != 0 {
                            let dev = l.name.split('@').next().unwrap_or(&l.name);
                            if let Some(entry) = m.get_mut(dev) {
                                if entry.gateway.is_empty() {
                                    if let Some(peer) = ioctl_get_peer_ipv4(dev) {
                                        entry.gateway = peer;
                                    }
                                }
                            }
                        }
                    }
                    m
                }
                Err(_) => BTreeMap::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            BTreeMap::new()
        }
    };
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(map.clone());
    map
}

/// Pure sysfs 1 Hz WAN throughput ring buffer (90 seconds, zero forks, zero NAND writes).
struct WanHistoryRing {
    last_dev: String,
    last_ms: u64,
    last_rx: u64,
    last_tx: u64,
    samples: VecDeque<(u64, u64, u64)>, // (ts_sec, rx_bps, tx_bps)
}

fn read_netdev_bytes(dev: &str) -> Option<(u64, u64)> {
    let rx = fs::read_to_string(format!("/sys/class/net/{dev}/statistics/rx_bytes"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let tx = fs::read_to_string(format!("/sys/class/net/{dev}/statistics/tx_bytes"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some((rx, tx))
}

fn wan_ring() -> &'static Mutex<WanHistoryRing> {
    static RING: OnceLock<Mutex<WanHistoryRing>> = OnceLock::new();
    RING.get_or_init(|| {
        Mutex::new(WanHistoryRing {
            last_dev: String::new(),
            last_ms: 0,
            last_rx: 0,
            last_tx: 0,
            samples: VecDeque::with_capacity(96),
        })
    })
}

/// Sample one 1 Hz WAN throughput point directly from the active primary WAN interface
/// (unified with `select_home_wan_cand` so DHCP / static / multi-WAN / PPPoE all agree).
pub fn sample_wan_throughput_tick(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let rt6_text = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let net_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();
    let (dev, rx, tx): (String, u64, u64) = if let Some(cand) =
        select_home_wan_cand(&dev_text, &rt_text, &rt6_text, &net_uci, |n| netdev_is_up(n, true))
    {
        (cand.name, cand.rx_bytes, cand.tx_bytes)
    } else if netdev_is_up("pppoe-wan", true) {
        let Some((r, t)) = read_netdev_bytes("pppoe-wan") else {
            return;
        };
        ("pppoe-wan".to_string(), r, t)
    } else if let Some((r, t)) = read_netdev_bytes("pon") {
        ("pon".to_string(), r, t)
    } else {
        return;
    };
    let now_ms = monotonic_ms();
    let ts = realtime_sec();
    let mut g = wan_ring().lock().unwrap();
    if g.last_dev == dev && g.last_ms > 0 && now_ms > g.last_ms {
        let dt_ms = now_ms - g.last_ms;
        if dt_ms >= 250 {
            // Store bits per second (bytes * 8000 / dt_ms) to match home wan.rx_bps/tx_bps!
            let rx_bps = rx.saturating_sub(g.last_rx).saturating_mul(8000) / dt_ms;
            let tx_bps = tx.saturating_sub(g.last_tx).saturating_mul(8000) / dt_ms;
            if g.samples.len() >= 90 {
                g.samples.pop_front();
            }
            g.samples.push_back((ts, rx_bps, tx_bps));
        }
    } else if g.last_dev != dev {
        g.samples.clear();
    }
    g.last_dev = dev;
    g.last_ms = now_ms;
    g.last_rx = rx;
    g.last_tx = tx;
}

/// Return the latest 1 Hz WAN throughput sample in kbps (O(1) in-memory read, zero I/O).
pub fn latest_wan_rate_kbps() -> Option<(u32, u32)> {
    let g = wan_ring().lock().ok()?;
    let &(_, rx_bps, tx_bps) = g.samples.back()?;
    let rx_kbps = (rx_bps / 1000).min(u32::MAX as u64) as u32;
    let tx_kbps = (tx_bps / 1000).min(u32::MAX as u64) as u32;
    Some((rx_kbps, tx_kbps))
}

/// Export the rolling 90s WAN throughput history as a compact JSON array.
pub fn export_wan_history_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    let g = wan_ring().lock().unwrap();
    if g.samples.is_empty() {
        return None;
    }
    let mut s = String::with_capacity(g.samples.len() * 44 + 8);
    s.push('[');
    for (idx, (ts, rx, tx)) in g.samples.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"ts\":{ts},\"rx_bps\":{rx},\"tx_bps\":{tx}}}"));
    }
    s.push(']');
    Some(s)
}

fn ping_once_ms(target: &str) -> Option<f64> {
    let (code, text, _) =
        run_cmd_capture_timeout("ping", &["-c", "1", "-W", "1", target], 1800).ok()?;
    if code != 0 {
        return None;
    }
    let idx = text.find("time=")?;
    let rest = &text[idx + 5..];
    let tok = rest.split_ascii_whitespace().next()?;
    tok.trim_end_matches("ms").parse::<f64>().ok()
}

/// Parallel 4-target latency radar (cached 12s, on-demand endpoint only).
pub fn fetch_latency_radar_json(sysroot: Option<&Path>) -> String {
    if sysroot.is_some() {
        return "{\"targets\":[]}".to_string();
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 12_000, || {
        let addrs = fetch_live_iface_addrs(None);
        let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let rt6_text = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        let net_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();
        let primary_wan = select_home_wan_cand(&dev_text, &rt_text, &rt6_text, &net_uci, |n| {
            netdev_is_up(n, true)
        })
        .map(|c| c.name);
        let wan_gw = primary_wan
            .as_deref()
            .and_then(|ifn| addrs.get(ifn))
            .map(|a| a.gateway.clone())
            .filter(|g| !g.is_empty())
            .or_else(|| {
                addrs
                    .get("pppoe-wan")
                    .map(|a| a.gateway.clone())
                    .filter(|g| !g.is_empty())
            })
            .or_else(|| {
                addrs
                    .iter()
                    .find(|(k, a)| {
                        !a.gateway.is_empty()
                            && *k != "br-lan"
                            && *k != "lo"
                            && !k.starts_with("wg")
                            && !k.starts_with("xfrm")
                    })
                    .map(|(_, a)| a.gateway.clone())
            })
            .or_else(|| {
                // Fallback: decode default route gateway directly from `/proc/net/route`
                for line in rt_text.lines().skip(1) {
                    let cols: Vec<&str> = line.split_ascii_whitespace().collect();
                    if cols.len() >= 3 && cols[1] == "00000000" && cols[2] != "00000000" {
                        if let Ok(v) = u32::from_str_radix(cols[2], 16) {
                            let ip = std::net::Ipv4Addr::new(
                                (v & 0xff) as u8,
                                ((v >> 8) & 0xff) as u8,
                                ((v >> 16) & 0xff) as u8,
                                ((v >> 24) & 0xff) as u8,
                            );
                            if !ip.is_unspecified() {
                                return Some(ip.to_string());
                            }
                        }
                    }
                }
                None
            });
        let has_xfrm = Path::new("/sys/class/net/xfrm0").exists();
        let mut specs: Vec<(&'static str, String)> = Vec::new();
        if let Some(gw) = wan_gw {
            specs.push(("宽带网关", gw));
        }
        specs.push(("阿里 DNS", "223.5.5.5".to_string()));
        specs.push(("腾讯 DNS", "119.29.29.29".to_string()));
        if has_xfrm {
            specs.push(("IPsec 隧道", "10.250.0.1".to_string()));
        } else {
            specs.push(("Cloudflare", "1.1.1.1".to_string()));
        }

        let handles: Vec<_> = specs
            .into_iter()
            .map(|(label, ip)| {
                std::thread::spawn(move || {
                    let rtt = ping_once_ms(&ip);
                    (label, ip, rtt)
                })
            })
            .collect();

        let mut out = String::from("{\"targets\":[");
        for (i, h) in handles.into_iter().enumerate() {
            if let Ok((label, ip, rtt)) = h.join() {
                if i > 0 {
                    out.push(',');
                }
                match rtt {
                    Some(ms) => out.push_str(&format!(
                        "{{\"label\":\"{label}\",\"host\":\"{ip}\",\"ok\":true,\"rtt_ms\":{ms:.2}}}"
                    )),
                    None => out.push_str(&format!(
                        "{{\"label\":\"{label}\",\"host\":\"{ip}\",\"ok\":false,\"rtt_ms\":null}}"
                    )),
                }
            }
        }
        out.push_str("]}");
        Some(out)
    })
    .unwrap_or_else(|| "{\"targets\":[]}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn rtnetlink_neighbors_and_iface_addrs_join_zero_fork() {
        let links = vec![
            LinkInfo {
                ifindex: 4,
                name: "br-lan".into(),
                mtu: 1500,
                flags: 0x1043,
                up: true,
                running: true,
                lower_up: true,
                mac: None,
                master_ifindex: None,
                operstate: 6,
                kind: Some("bridge".into()),
            },
            LinkInfo {
                ifindex: 14,
                name: "pppoe-wan@pon".into(),
                mtu: 1492,
                flags: 0x10d1,
                up: true,
                running: true,
                lower_up: true,
                mac: None,
                master_ifindex: None,
                operstate: 6,
                kind: None,
            },
        ];
        let neighs = vec![
            NeighborInfo {
                ifindex: 4,
                family: 2,
                state: NUD_REACHABLE,
                dst: Some(IpAddrKind::V4(Ipv4Addr::new(192, 168, 10, 50))),
                lladdr: Some([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]),
                vlan: None,
                master: None,
            },
            NeighborInfo {
                ifindex: 4,
                family: 2,
                state: NUD_FAILED,
                dst: Some(IpAddrKind::V4(Ipv4Addr::new(192, 168, 10, 99))),
                lladdr: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
                vlan: None,
                master: None,
            },
        ];
        let rows = neighbors_from_rtnetlink(&links, &neighs);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, "192.168.10.50");
        assert_eq!(rows[0].device, "br-lan");
        assert_eq!(rows[0].mac, "aa:bb:cc:11:22:33");
        assert_eq!(rows[0].state, "REACHABLE");
        assert_eq!(rows[0].family, "ipv4");

        let addrs = vec![
            AddrInfo {
                ifindex: 14,
                family: 2,
                prefix_len: 32,
                addr: IpAddrKind::V4(Ipv4Addr::new(100, 110, 136, 108)),
                label: None,
            },
            AddrInfo {
                ifindex: 14,
                family: 10,
                prefix_len: 64,
                addr: IpAddrKind::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
                label: None,
            },
            AddrInfo {
                ifindex: 14,
                family: 10,
                prefix_len: 64,
                addr: IpAddrKind::V6("240e:3b0::1".parse::<Ipv6Addr>().unwrap()),
                label: None,
            },
        ];
        let routes = vec![RouteInfo {
            family: 2,
            table: RT_TABLE_MAIN,
            dst_len: 0,
            protocol: 3,
            dst: None,
            gateway: Some(IpAddrKind::V4(Ipv4Addr::new(100, 110, 0, 1))),
            oif: Some(14),
            priority: Some(10),
        }];
        let map = iface_addrs_from_rtnetlink(&links, &addrs, &routes);
        let wan = map.get("pppoe-wan").expect("pppoe-wan addr");
        assert_eq!(wan.ipv4, "100.110.136.108/32");
        assert_eq!(wan.ipv6, "240e:3b0::1/64");
        assert_eq!(wan.gateway, "100.110.0.1");
    }


    #[test]
    fn physical_wan_lan1_beats_eth0_while_pppoe_and_mdial_remain_highest_priority() {
        let uci_lan1 = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'

config interface 'wan'
\toption device 'lan1'
\toption proto 'dhcp'

config interface 'wan6'
\toption device '@wan'
\toption proto 'dhcpv6'
";
        assert_eq!(parse_uci_wan_devices(uci_lan1), vec!["lan1".to_string()]);

        // Case 1: Built-in PON disabled, 2.5G `lan1` DHCP WAN online with default route, `eth0` conduit also up
        let dev_lan1 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 50000 500 0 0 0 0 0 0 40000 400 0 0 0 0 0 0
  lan1: 987654 1200 0 0 0 0 0 0 654321 900 0 0 0 0 0 0
br-lan: 12345 100 0 0 0 0 0 0 12345 100 0 0 0 0 0 0
";
        let rt_lan1 = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
lan1\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        let c1 = select_home_wan_cand(dev_lan1, rt_lan1, "", uci_lan1, |n| {
            matches!(n, "eth0" | "lan1" | "br-lan")
        })
        .expect("select lan1");
        assert_eq!(c1.name, "lan1");
        assert!(c1.up);
        assert!(c1.has_default);
        assert_eq!(c1.rx_bytes, 987654);
        assert_eq!(c1.tx_bytes, 654321);

        // Case 2: `lan1` configured as WAN, cable unplugged (`lan1` down) -> must select `lan1` (down), NOT fake `eth0` (up)
        let c2 = select_home_wan_cand(dev_lan1, "", "", uci_lan1, |n| matches!(n, "eth0" | "br-lan"))
            .expect("select down lan1 over eth0");
        assert_eq!(c2.name, "lan1");
        assert!(!c2.up);
        assert!(!c2.has_default);

        // Case 3: PON PPPoE dial router (`pppoe-wan` + `pon` + `eth0` + `lan1`) -> `pppoe-wan` remains top priority!
        let dev_pon_pppoe = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 50000 500 0 0 0 0 0 0 40000 400 0 0 0 0 0 0
   pon: 80000 800 0 0 0 0 0 0 70000 700 0 0 0 0 0 0
  lan1: 10000 100 0 0 0 0 0 0 10000 100 0 0 0 0 0 0
pppoe-wan: 777777 700 0 0 0 0 0 0 333333 300 0 0 0 0 0 0
";
        let rt_pppoe = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t01006464\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
        let c3 = select_home_wan_cand(dev_pon_pppoe, rt_pppoe, "", uci_lan1, |_| true)
            .expect("select pppoe-wan");
        assert_eq!(c3.name, "pppoe-wan");
        assert!(c3.up);
        assert!(c3.has_default);

        // Case 4: `xfrm0` / `br-lan` default routes are never misclassified as physical WAN
        let rt_tunnel = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
xfrm0\t00000000\t00000000\t0001\t0\t0\t10\t00000000\t0\t0\t0
br-lan\t00000000\t010AA8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0
";
        let default_map = parse_default_route_devs(rt_tunnel);
        assert!(!is_physical_wan("xfrm0", &[], &default_map));
        assert!(!is_physical_wan("br-lan", &[], &default_map));
        assert!(!is_physical_wan("eth0", &[], &default_map));

        // Case 5: IPv6-only default route marks WAN online with default_route=true
        let rt6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 pppoe-wan\n";
        let c5 = select_home_wan_cand(dev_pon_pppoe, "", rt6, "", |n| n == "pppoe-wan").expect("ipv6 wan");
        assert_eq!(c5.name, "pppoe-wan");
        assert!(c5.up);
        assert!(c5.has_default);

        // Case 6: Primary `pppoe-wan` down does NOT discard active secondary `usb0` or `pppoe-wan2`
        let dev_dual = "\
pppoe-wan: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
pppoe-wan2: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0
usb0: 900 9 0 0 0 0 0 0 900 9 0 0 0 0 0 0
";
        let rt_usb = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nusb0\t00000000\t0101A8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0\n";
        let c6 = select_home_wan_cand(dev_dual, rt_usb, "", "", |n| n == "usb0").expect("usb failover");
        assert_eq!(c6.name, "usb0");
        assert!(c6.has_default);

        // Case 7: Lower-metric physical primary WAN `usb0` beats higher-metric `pppoe-wan2`
        let rt_metric = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                         usb0\t00000000\t0101A8C0\t0003\t0\t0\t10\t00000000\t0\t0\t0\n\
                         pppoe-wan2\t00000000\t01006464\t0003\t0\t0\t20\t00000000\t0\t0\t0\n";
        let c7 = select_home_wan_cand(dev_dual, rt_metric, "", "", |n| matches!(n, "usb0" | "pppoe-wan2"))
            .expect("lower metric usb0");
        assert_eq!(c7.name, "usb0");
        assert_eq!(c7.route_metric, 10);

        assert!(is_optical_bridge_active("config interface 'wan_bridge'\n\toption proto 'none'\n\toption auto '1'\n", false));
        assert!(!is_optical_bridge_active("config interface 'wan_bridge'\n\toption disabled '1'\n", false));
        assert!(is_optical_bridge_active("", true));
    }

}
