// SPDX-License-Identifier: GPL-2.0-only
//! Persistent hourly/daily/monthly traffic reports and per-client rankings
//! (`GET/POST /api/traffic/history`, `GET /api/traffic/history/export`).
//!
//! Architecture & low-wear invariants:
//! - Zero external crates (pure `std` + `zte_sys`, `zte_sqm_ctl` + internal helpers).
//! - `sample_tick` is designed to be called from the 1 Hz blackbox loop: on live hardware
//!   (`sysroot.is_none()`), a lock-free `AtomicU64` timestamp guard rate-limits actual `/proc`
//!   sampling to every 10 seconds so intermediate 1 Hz calls are O(1) free.
//! - Aggregates primary WAN RX/TX deltas into 3 rolling rings (24 hourly, 31 daily, 12 monthly)
//!   plus per-interface totals/rates and top-64 client rankings via bounded `nf_conntrack` +
//!   `arp` + `dhcp.leases` scans.
//! - Low-wear atomic persistence to `<sysroot>/etc/ferro/traffic-stats.json` every
//!   `flush_interval_sec` (default 900s, configurable 300..=86400s).
//! - Full `sysroot` isolation so unit tests never touch real `/etc`, `/proc`, or `/tmp`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::domains_net::{find_json_array_body, parse_uci_file, split_json_array_objects};
use crate::http::{extract_json_string, extract_json_u64, HttpRequest, HttpResponse};
use crate::infra::sys::write_file_atomic;
use crate::live_hw::fetch_ip_neighbors;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const TRAFFIC_STATS_REL_PATH: &str = "/etc/ferro/traffic-stats.json";
pub const DEFAULT_FLUSH_INTERVAL_SEC: u64 = 900;
pub const MIN_FLUSH_INTERVAL_SEC: u64 = 300;
pub const MAX_FLUSH_INTERVAL_SEC: u64 = 86_400;
const SAMPLE_INTERVAL_MS: u64 = 10_000;
const MAX_CONNTRACK_SCAN: usize = 16_384;
const HOURLY_RING_CAP: usize = 24;
const DAILY_RING_CAP: usize = 31;
const MONTHLY_RING_CAP: usize = 12;
const MAX_CLIENTS_RETURNED: usize = 64;
const MAX_CLIENTS_TRACKED: usize = 128;

static LAST_LIVE_SAMPLE_MS: AtomicU64 = AtomicU64::new(0);
static LIVE_ENGINE: OnceLock<Mutex<TrafficEngine>> = OnceLock::new();
static SYSROOT_ENGINES: OnceLock<Mutex<BTreeMap<PathBuf, TrafficEngine>>> = OnceLock::new();

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TimeBucket {
    label: String,
    ts: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    peak_rx_bps: u64,
    peak_tx_bps: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct IfaceStat {
    iface: String,
    label: String,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_bps: u64,
    tx_bps: u64,
    prev_raw_rx: Option<u64>,
    prev_raw_tx: Option<u64>,
    prev_mono_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ClientStat {
    mac: String,
    ip: String,
    hostname: String,
    rx_bytes: u64,
    tx_bytes: u64,
    last_seen: u64,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum FlowAddr {
    V4(u32),
    V6(u128),
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct FlowKey {
    proto: u8,
    src_ip: FlowAddr,
    sport: u16,
    dst_ip: FlowAddr,
    dport: u16,
}

#[derive(Debug)]
struct TrafficEngine {
    loaded: bool,
    dirty: bool,
    flows_baselined: bool,
    ft_clients_baselined: bool,
    flush_interval_sec: u64,
    last_flush_ts: u64,
    last_flush_mono_ms: u64,
    peak_rx_bps: u64,
    peak_tx_bps: u64,
    hourly: Vec<TimeBucket>,
    daily: Vec<TimeBucket>,
    monthly: Vec<TimeBucket>,
    interfaces: BTreeMap<String, IfaceStat>,
    clients: BTreeMap<String, ClientStat>,
    prev_flows: HashMap<FlowKey, (u64, u64)>,
    scratch_flows: HashMap<FlowKey, (u64, u64)>,
    prev_ft_clients: HashMap<String, (u64, u64)>,
    scratch_ft_clients: HashMap<String, (u64, u64)>,
    scratch_ip_to_client: HashMap<FlowAddr, (String, String, String)>,
    scratch_mac_to_meta: HashMap<String, (String, String)>,
}

impl Default for TrafficEngine {
    fn default() -> Self {
        Self {
            loaded: false,
            dirty: false,
            flows_baselined: false,
            ft_clients_baselined: false,
            flush_interval_sec: DEFAULT_FLUSH_INTERVAL_SEC,
            last_flush_ts: 0,
            last_flush_mono_ms: 0,
            peak_rx_bps: 0,
            peak_tx_bps: 0,
            hourly: Vec::new(),
            daily: Vec::new(),
            monthly: Vec::new(),
            interfaces: BTreeMap::new(),
            clients: BTreeMap::new(),
            prev_flows: HashMap::new(),
            scratch_flows: HashMap::new(),
            prev_ft_clients: HashMap::new(),
            scratch_ft_clients: HashMap::new(),
            scratch_ip_to_client: HashMap::new(),
            scratch_mac_to_meta: HashMap::new(),
        }
    }
}

fn with_engine<R>(sysroot: Option<&Path>, f: impl FnOnce(&mut TrafficEngine) -> R) -> R {
    match sysroot {
        None => {
            let mtx = LIVE_ENGINE.get_or_init(|| Mutex::new(TrafficEngine::default()));
            let mut eng = mtx.lock().unwrap_or_else(|e| e.into_inner());
            eng.ensure_loaded(None);
            f(&mut eng)
        }
        Some(root) => {
            let mtx = SYSROOT_ENGINES.get_or_init(|| Mutex::new(BTreeMap::new()));
            let mut map = mtx.lock().unwrap_or_else(|e| e.into_inner());
            // Keep bounded test map memory if many unique temp sysroots are created.
            if map.len() > 64 && !map.contains_key(root) {
                map.clear();
            }
            let eng = map.entry(root.to_path_buf()).or_default();
            eng.ensure_loaded(Some(root));
            f(eng)
        }
    }
}

/// Periodically called from `server.rs` blackbox loop (1 Hz).
/// Internally rate-limits live hardware sampling to every 10s so intermediate calls are O(1) free.
pub fn sample_tick(sysroot: Option<&Path>) {
    let now_ms = monotonic_ms();
    if sysroot.is_none() {
        let prev = LAST_LIVE_SAMPLE_MS.load(Ordering::Relaxed);
        if prev != 0 && now_ms.saturating_sub(prev) < SAMPLE_INTERVAL_MS {
            return;
        }
        if LAST_LIVE_SAMPLE_MS
            .compare_exchange(prev, now_ms.max(1), Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
    }
    let now_sec = realtime_sec();
    with_engine(sysroot, |eng| {
        eng.sample_at(sysroot, now_sec, now_ms);
    });
}

/// Persist any dirty in-memory traffic counters on graceful daemon shutdown.
pub fn flush_on_shutdown(sysroot: Option<&Path>) {
    let now_sec = realtime_sec();
    let now_mono = monotonic_ms();
    with_engine(sysroot, |eng| {
        if eng.dirty {
            let _ = eng.persist_now_at(sysroot, now_sec, now_mono);
        }
    });
}

/// `GET /api/traffic/history?range=24h|7d|30d|all`
pub fn handle_traffic_history_get(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    _board: &BoardCapabilities,
) -> HttpResponse {
    let range = normalize_range(req.query_param("range"));
    let now_sec = realtime_sec();
    let tz_offset = read_tz_offset_sec(sysroot);
    let body = with_engine(sysroot, |eng| {
        eng.render_history_json(range, now_sec, tz_offset, None, None)
    });
    HttpResponse::json(200, body)
}

/// `POST /api/traffic/history` — actions: `flush`, `clear`, `set_config`.
pub fn handle_traffic_history_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    _board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body_str = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body_str, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let body_range = extract_json_string(&body_str, "range");
    let eff_range = normalize_range(req.query_param("range").or(body_range.as_deref()));
    let now_sec = realtime_sec();
    let tz_offset = read_tz_offset_sec(sysroot);

    match action.as_str() {
        "flush" => {
            let res = with_engine(sysroot, |eng| -> Result<String, String> {
                eng.persist_now(sysroot, now_sec)?;
                Ok(eng.render_history_json(
                    eff_range,
                    now_sec,
                    tz_offset,
                    Some("flush"),
                    Some("流量统计已立即落盘持久化"),
                ))
            });
            match res {
                Ok(json) => HttpResponse::json(200, json),
                Err(e) => HttpResponse::error_json(500, "PERSIST_ERROR", &e, req_id),
            }
        }
        "clear" => {
            let res = with_engine(sysroot, |eng| -> Result<String, String> {
                eng.clear_all();
                eng.persist_now(sysroot, now_sec)?;
                Ok(eng.render_history_json(
                    eff_range,
                    now_sec,
                    tz_offset,
                    Some("clear"),
                    Some("历史流量与排行榜统计已清空"),
                ))
            });
            match res {
                Ok(json) => HttpResponse::json(200, json),
                Err(e) => HttpResponse::error_json(500, "PERSIST_ERROR", &e, req_id),
            }
        }
        "set_config" => {
            let Some(interval) = extract_json_u64(&body_str, "flush_interval_sec") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid flush_interval_sec",
                    req_id,
                );
            };
            if !(MIN_FLUSH_INTERVAL_SEC..=MAX_FLUSH_INTERVAL_SEC).contains(&interval) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "flush_interval_sec must be between 300 and 86400 seconds",
                    req_id,
                );
            }
            let res = with_engine(sysroot, |eng| -> Result<String, String> {
                eng.flush_interval_sec = interval;
                eng.persist_now(sysroot, now_sec)?;
                Ok(eng.render_history_json(
                    eff_range,
                    now_sec,
                    tz_offset,
                    Some("set_config"),
                    Some("持久化间隔配置已保存"),
                ))
            });
            match res {
                Ok(json) => HttpResponse::json(200, json),
                Err(e) => HttpResponse::error_json(500, "PERSIST_ERROR", &e, req_id),
            }
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be flush, clear, or set_config",
            req_id,
        ),
    }
}

/// `GET /api/traffic/history/export?format=csv|json`
pub fn handle_traffic_history_export(req: &HttpRequest, sysroot: Option<&Path>) -> HttpResponse {
    let fmt = req
        .query_param("format")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "csv".to_string());
    let now_sec = realtime_sec();
    let tz_offset = read_tz_offset_sec(sysroot);

    if fmt == "json" {
        let json = with_engine(sysroot, |eng| eng.render_export_json(now_sec, tz_offset));
        return HttpResponse::binary_with_type(
            200,
            "application/json; charset=utf-8",
            json.into_bytes(),
        )
        .with_header(
            "Content-Disposition",
            "attachment; filename=\"ferro-traffic-stats.json\"",
        );
    }

    let csv = with_engine(sysroot, |eng| eng.render_export_csv());
    HttpResponse::binary_with_type(200, "text/csv; charset=utf-8", csv.into_bytes()).with_header(
        "Content-Disposition",
        "attachment; filename=\"ferro-traffic-stats.csv\"",
    )
}

fn normalize_range(raw: Option<&str>) -> &'static str {
    match raw.map(|s| s.trim()) {
        Some("7d") => "7d",
        Some("30d") => "30d",
        Some("all") => "all",
        _ => "24h",
    }
}

impl TrafficEngine {
    fn ensure_loaded(&mut self, sysroot: Option<&Path>) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let path = resolve_in_sysroot(sysroot, TRAFFIC_STATS_REL_PATH);
        if let Ok(raw) = fs::read_to_string(&path) {
            self.load_from_json(&raw);
        }
    }

    fn clear_all(&mut self) {
        self.peak_rx_bps = 0;
        self.peak_tx_bps = 0;
        self.hourly.clear();
        self.daily.clear();
        self.monthly.clear();
        for st in self.interfaces.values_mut() {
            st.rx_bytes = 0;
            st.tx_bytes = 0;
            st.rx_bps = 0;
            st.tx_bps = 0;
        }
        self.clients.clear();
        self.prev_flows.clear();
        self.scratch_flows.clear();
        self.flows_baselined = false;
        self.prev_ft_clients.clear();
        self.scratch_ft_clients.clear();
        self.ft_clients_baselined = false;
        self.dirty = true;
    }

    fn sample_at(&mut self, sysroot: Option<&Path>, now_sec: u64, now_mono_ms: u64) {
        let tz_offset = read_tz_offset_sec(sysroot);

        // 1. Sample /proc/net/dev per-interface counters
        let dev_path = resolve_in_sysroot(sysroot, "/proc/net/dev");
        let mut iface_deltas: Vec<(String, u64, u64, u64, u64)> = Vec::new();
        if let Ok(raw_dev) = fs::read_to_string(&dev_path) {
            for (iface, raw_rx, raw_tx) in parse_proc_net_dev(&raw_dev) {
                if !is_tracked_iface(&iface) {
                    continue;
                }
                let entry = self
                    .interfaces
                    .entry(iface.clone())
                    .or_insert_with(|| IfaceStat {
                        label: iface_display_label(&iface),
                        iface: iface.clone(),
                        ..IfaceStat::default()
                    });
                let (drx, dtx, rx_bps, tx_bps) = match (entry.prev_raw_rx, entry.prev_raw_tx) {
                    (Some(prx), Some(ptx)) => {
                        let dr = if raw_rx >= prx {
                            raw_rx - prx
                        } else {
                            raw_rx
                        };
                        let dt = if raw_tx >= ptx {
                            raw_tx - ptx
                        } else {
                            raw_tx
                        };
                        let elapsed_ms = now_mono_ms.saturating_sub(entry.prev_mono_ms);
                        let dt_ms = if elapsed_ms >= 200 {
                            elapsed_ms
                        } else {
                            SAMPLE_INTERVAL_MS
                        };
                        let rb = dr.saturating_mul(8_000) / dt_ms;
                        let tb = dt.saturating_mul(8_000) / dt_ms;
                        (dr, dt, rb, tb)
                    }
                    _ => (0, 0, 0, 0),
                };
                entry.prev_raw_rx = Some(raw_rx);
                entry.prev_raw_tx = Some(raw_tx);
                entry.prev_mono_ms = now_mono_ms;
                if drx > 0 || dtx > 0 {
                    entry.rx_bytes = entry.rx_bytes.saturating_add(drx);
                    entry.tx_bytes = entry.tx_bytes.saturating_add(dtx);
                    self.dirty = true;
                }
                entry.rx_bps = rx_bps;
                entry.tx_bps = tx_bps;
                iface_deltas.push((iface, drx, dtx, rx_bps, tx_bps));
            }
        }

        // Select primary WAN deltas (avoid double-counting pon + pppoe-wan + br-lan)
        let (wan_drx, wan_dtx, wan_rx_bps, wan_tx_bps) = select_primary_wan_delta(&iface_deltas);
        if wan_rx_bps > self.peak_rx_bps {
            self.peak_rx_bps = wan_rx_bps;
            self.dirty = true;
        }
        if wan_tx_bps > self.peak_tx_bps {
            self.peak_tx_bps = wan_tx_bps;
            self.dirty = true;
        }
        if wan_drx > 0 || wan_dtx > 0 || wan_rx_bps > 0 || wan_tx_bps > 0 {
            self.add_to_rings(now_sec, tz_offset, wan_drx, wan_dtx, wan_rx_bps, wan_tx_bps);
            self.dirty = true;
        }

        // 2. Sample per-client traffic from dhcp.leases + arp + bounded nf_conntrack
        self.sample_clients(sysroot, now_sec);

        // 3. Low-wear periodic persistence gated by monotonic uptime (immune to RTC/NTP jumps)
        if self.dirty
            && (self.last_flush_mono_ms == 0
                || now_mono_ms.saturating_sub(self.last_flush_mono_ms)
                    >= self.flush_interval_sec.saturating_mul(1000))
        {
            let _ = self.persist_now_at(sysroot, now_sec, now_mono_ms);
        }
    }

    fn sample_clients(&mut self, sysroot: Option<&Path>, now_sec: u64) {
        let mut ip_to_client = std::mem::take(&mut self.scratch_ip_to_client);
        ip_to_client.clear();
        let mut mac_to_meta = std::mem::take(&mut self.scratch_mac_to_meta);
        mac_to_meta.clear();

        // /tmp/dhcp.leases: "<expiry> <mac> <ip> <hostname> <client_id>"
        let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
        if let Ok(raw) = fs::read_to_string(&leases_path) {
            for line in raw.lines() {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() < 4 {
                    continue;
                }
                let Some(mac_b) = parse_mac_str(toks[1]) else {
                    continue;
                };
                if mac_b == [0u8; 6] {
                    continue;
                }
                let Ok(ip_v4) = toks[2].parse::<Ipv4Addr>() else {
                    continue;
                };
                let mac = format_mac_str(&mac_b);
                let host = if toks[3] == "*" {
                    String::new()
                } else {
                    sanitize_text(toks[3], 64)
                };
                mac_to_meta.insert(mac.clone(), (toks[2].to_string(), host.clone()));
                ip_to_client.insert(
                    FlowAddr::V4(u32::from(ip_v4)),
                    (mac, toks[2].to_string(), host),
                );
            }
        }

        // /proc/net/arp: "<ip> <hwtype> <flags> <mac> <mask> <device>"
        let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
        if let Ok(raw) = fs::read_to_string(&arp_path) {
            for line in raw.lines().skip(1) {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() < 6 {
                    continue;
                }
                let Some(mac_b) = parse_mac_str(toks[3]) else {
                    continue;
                };
                if mac_b == [0u8; 6] {
                    continue;
                }
                let Ok(ip_v4) = toks[0].parse::<Ipv4Addr>() else {
                    continue;
                };
                let mac = format_mac_str(&mac_b);
                let known_host = mac_to_meta
                    .get(&mac)
                    .map(|(_, h)| h.clone())
                    .unwrap_or_default();
                mac_to_meta
                    .entry(mac.clone())
                    .or_insert_with(|| (toks[0].to_string(), known_host.clone()));
                ip_to_client
                    .entry(FlowAddr::V4(u32::from(ip_v4)))
                    .and_modify(|e| {
                        if e.0.is_empty() {
                            e.0 = mac.clone();
                        }
                    })
                    .or_insert_with(|| (mac, toks[0].to_string(), known_host));
            }
        }

        // IPv6 neighbors from rtnetlink (live) + optional sysroot `/tmp/ip6.neigh`
        for nb in fetch_ip_neighbors(sysroot) {
            if nb.family != "ipv6" || matches!(nb.state.as_str(), "FAILED" | "INCOMPLETE") {
                continue;
            }
            let Some(mb) = parse_mac_str(&nb.mac) else {
                continue;
            };
            if mb == [0u8; 6] {
                continue;
            }
            let Ok(v6) = nb.ip.parse::<Ipv6Addr>() else {
                continue;
            };
            if is_non_wan_ipv6(v6) {
                continue;
            }
            let mac = format_mac_str(&mb);
            let (pref_ip, host) = mac_to_meta
                .get(&mac)
                .cloned()
                .unwrap_or_else(|| (v6.to_string(), String::new()));
            ip_to_client.insert(FlowAddr::V6(u128::from(v6)), (mac, pref_ip, host));
        }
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
                            if !is_non_wan_ipv6(v6) {
                                if let Some(mb) = toks.get(pos + 1).and_then(|m| parse_mac_str(m)) {
                                    if mb != [0u8; 6] {
                                        let mac = format_mac_str(&mb);
                                        let (pref_ip, host) = mac_to_meta
                                            .get(&mac)
                                            .cloned()
                                            .unwrap_or_else(|| (v6.to_string(), String::new()));
                                        ip_to_client.insert(
                                            FlowAddr::V6(u128::from(v6)),
                                            (mac, pref_ip, host),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2a. Merge per-client offloaded rx/tx byte deltas from `/proc/net/nf_flowtable_clients`
        //     (strictly `record=mac` lines so `record=ip` sub-records are never double-counted).
        //     When present & readable, skip `[OFFLOAD]` / `[HW_OFFLOAD]` conntrack lines below.
        let ft_clients_present = self.sample_flowtable_clients(sysroot, &mac_to_meta, now_sec);
        mac_to_meta.clear();
        self.scratch_mac_to_meta = mac_to_meta;

        if ip_to_client.is_empty() {
            self.scratch_ip_to_client = ip_to_client;
            return;
        }

        let lan_v4_subnets = read_lan_ipv4_subnets(sysroot, &ip_to_client);

        let ct_path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
        let Ok(file) = fs::File::open(&ct_path) else {
            ip_to_client.clear();
            self.scratch_ip_to_client = ip_to_client;
            return;
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut scanned = 0usize;
        let mut cur_flows = std::mem::take(&mut self.scratch_flows);
        cur_flows.clear();
        let is_baseline_pass = !self.flows_baselined;

        loop {
            line.clear();
            let n = match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            if n > 4096 {
                continue;
            }
            scanned += 1;
            if scanned > MAX_CONNTRACK_SCAN {
                break;
            }
            let Some((key, reply_src_ip, reply_dst_ip, orig_bytes, reply_bytes)) =
                parse_conntrack_flow_bytes(&line, ft_clients_present)
            else {
                continue;
            };
            // Determine whether src or dst (or reply tuple for IPv4 DNAT/DMZ) is a LAN client,
            // and strictly EXCLUDE LAN-to-LAN flows!
            let src_client = ip_to_client.get(&key.src_ip);
            let dst_client = ip_to_client.get(&key.dst_ip);
            let (client_info, peer_addr, client_is_orig) = match (src_client, dst_client) {
                (Some(_), Some(_)) => continue, // intra-LAN client-to-client
                (Some(info), None) => (info, key.dst_ip, true),
                (None, Some(info)) => (info, key.src_ip, false),
                (None, None) => {
                    let r_src = reply_src_ip.and_then(|a| ip_to_client.get(&a));
                    let r_dst = reply_dst_ip.and_then(|a| ip_to_client.get(&a));
                    match (r_src, r_dst) {
                        (Some(_), Some(_)) => continue,
                        // DNAT/DMZ inbound: orig was WAN -> public IP, reply is LAN -> WAN
                        (Some(info), None) => (info, reply_dst_ip.unwrap_or(key.src_ip), false),
                        (None, Some(info)) => (info, reply_src_ip.unwrap_or(key.dst_ip), true),
                        (None, None) => continue,
                    }
                }
            };
            if is_lan_or_local_peer(peer_addr, &lan_v4_subnets) {
                continue;
            }

            let (d_orig, d_reply) = if is_baseline_pass {
                // Baseline existing flows on first pass after boot/reload/clear to prevent
                // double-counting pre-existing long-lived connections!
                (0, 0)
            } else {
                match self.prev_flows.get(&key) {
                    Some(&(po, pr)) => (
                        if orig_bytes >= po {
                            orig_bytes - po
                        } else {
                            orig_bytes
                        },
                        if reply_bytes >= pr {
                            reply_bytes - pr
                        } else {
                            reply_bytes
                        },
                    ),
                    // Brand-new flow created after baseline -> count full bytes
                    None => (orig_bytes, reply_bytes),
                }
            };
            cur_flows.insert(key, (orig_bytes, reply_bytes));

            let (drx, dtx) = if client_is_orig {
                (d_reply, d_orig)
            } else {
                (d_orig, d_reply)
            };

            if drx > 0 || dtx > 0 {
                let entry = self
                    .clients
                    .entry(client_info.0.clone())
                    .or_insert_with(|| ClientStat {
                        mac: client_info.0.clone(),
                        ip: client_info.1.clone(),
                        hostname: client_info.2.clone(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        last_seen: now_sec,
                    });
                if !client_info.1.is_empty() {
                    entry.ip = client_info.1.clone();
                }
                if !client_info.2.is_empty() {
                    entry.hostname = client_info.2.clone();
                }
                entry.last_seen = now_sec;
                entry.rx_bytes = entry.rx_bytes.saturating_add(drx);
                entry.tx_bytes = entry.tx_bytes.saturating_add(dtx);
                self.dirty = true;
            }
        }

        ip_to_client.clear();
        self.scratch_ip_to_client = ip_to_client;

        // Swap + clear preserves allocated HashMap bucket table across 10s ticks (0 mmap/munmap churn).
        let mut old_flows = std::mem::replace(&mut self.prev_flows, cur_flows);
        old_flows.clear();
        self.scratch_flows = old_flows;
        self.flows_baselined = true;
        self.prune_clients();
    }

    fn sample_flowtable_clients(
        &mut self,
        sysroot: Option<&Path>,
        mac_to_meta: &HashMap<String, (String, String)>,
        now_sec: u64,
    ) -> bool {
        let ft_path = resolve_in_sysroot(sysroot, "/proc/net/nf_flowtable_clients");
        let Ok(raw) = fs::read_to_string(&ft_path) else {
            return false;
        };
        let is_baseline = !self.ft_clients_baselined;
        let mut cur = std::mem::take(&mut self.scratch_ft_clients);
        cur.clear();
        for line in raw.lines() {
            let Some((mac, total_up, total_dn)) = parse_flowtable_client_line(line) else {
                continue;
            };
            let (dtx, drx) = if is_baseline {
                (0, 0)
            } else {
                match self.prev_ft_clients.get(&mac) {
                    Some(&(pup, pdn)) => (
                        if total_up >= pup { total_up - pup } else { total_up },
                        if total_dn >= pdn { total_dn - pdn } else { total_dn },
                    ),
                    None => (total_up, total_dn),
                }
            };
            cur.insert(mac.clone(), (total_up, total_dn));
            if drx > 0 || dtx > 0 {
                let (ip, host) = mac_to_meta.get(&mac).cloned().unwrap_or_default();
                let entry = self.clients.entry(mac.clone()).or_insert_with(|| ClientStat {
                    mac,
                    ip: ip.clone(),
                    hostname: host.clone(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    last_seen: now_sec,
                });
                if entry.ip.is_empty() && !ip.is_empty() {
                    entry.ip = ip;
                }
                if entry.hostname.is_empty() && !host.is_empty() {
                    entry.hostname = host;
                }
                entry.last_seen = now_sec;
                entry.rx_bytes = entry.rx_bytes.saturating_add(drx);
                entry.tx_bytes = entry.tx_bytes.saturating_add(dtx);
                self.dirty = true;
            }
        }
        let mut old_ft = std::mem::replace(&mut self.prev_ft_clients, cur);
        old_ft.clear();
        self.scratch_ft_clients = old_ft;
        self.ft_clients_baselined = true;
        self.prune_clients();
        true
    }

    fn prune_clients(&mut self) {
        if self.clients.len() <= MAX_CLIENTS_TRACKED {
            return;
        }
        let mut ranked: Vec<(String, u64)> = self
            .clients
            .iter()
            .map(|(k, v)| (k.clone(), v.rx_bytes.saturating_add(v.tx_bytes)))
            .collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (mac, _) in ranked.into_iter().skip(MAX_CLIENTS_TRACKED) {
            self.clients.remove(&mac);
        }
    }

    fn add_to_rings(
        &mut self,
        now_sec: u64,
        tz_offset: i64,
        drx: u64,
        dtx: u64,
        rx_bps: u64,
        tx_bps: u64,
    ) {
        let dt = LocalDateTime::from_unix(now_sec, tz_offset);
        let hour_ts = dt.hour_start_unix(tz_offset);
        let hour_label = format!("{:02}:00", dt.hour);
        upsert_ring_bucket(
            &mut self.hourly,
            HOURLY_RING_CAP,
            hour_ts,
            &hour_label,
            drx,
            dtx,
            rx_bps,
            tx_bps,
        );

        let day_ts = dt.day_start_unix(tz_offset);
        let day_label = format!("{:02}-{:02}", dt.month, dt.day);
        upsert_ring_bucket(
            &mut self.daily,
            DAILY_RING_CAP,
            day_ts,
            &day_label,
            drx,
            dtx,
            rx_bps,
            tx_bps,
        );

        let month_ts = dt.month_start_unix(tz_offset);
        let month_label = format!("{:04}-{:02}", dt.year, dt.month);
        upsert_ring_bucket(
            &mut self.monthly,
            MONTHLY_RING_CAP,
            month_ts,
            &month_label,
            drx,
            dtx,
            rx_bps,
            tx_bps,
        );
    }

    fn persist_now(&mut self, sysroot: Option<&Path>, now_sec: u64) -> Result<(), String> {
        self.persist_now_at(sysroot, now_sec, monotonic_ms())
    }

    fn persist_now_at(
        &mut self,
        sysroot: Option<&Path>,
        now_sec: u64,
        now_mono_ms: u64,
    ) -> Result<(), String> {
        let path = resolve_in_sysroot(sysroot, TRAFFIC_STATS_REL_PATH);
        let json = self.serialize_persist_json(now_sec);
        write_file_atomic(&path, &json)?;
        // Only update last_flush_ts / last_flush_mono_ms / dirty AFTER atomic write succeeds!
        self.last_flush_ts = now_sec;
        self.last_flush_mono_ms = now_mono_ms.max(1);
        self.dirty = false;
        Ok(())
    }

    fn serialize_persist_json(&self, flush_ts: u64) -> String {
        let mut w = JsonWriter::with_capacity(4096);
        w.begin_obj();
        w.kv_u64("version", 1);
        w.kv_u64("flush_interval_sec", self.flush_interval_sec);
        w.kv_u64("last_flush_ts", flush_ts);
        w.kv_u64("peak_rx_bps", self.peak_rx_bps);
        w.kv_u64("peak_tx_bps", self.peak_tx_bps);
        write_buckets_arr(&mut w, "hourly", &self.hourly);
        write_buckets_arr(&mut w, "daily", &self.daily);
        write_buckets_arr(&mut w, "monthly", &self.monthly);
        w.key_arr("interfaces");
        for st in self.interfaces.values() {
            w.begin_obj();
            w.kv_str("iface", &st.iface);
            w.kv_str("label", &st.label);
            w.kv_u64("rx_bytes", st.rx_bytes);
            w.kv_u64("tx_bytes", st.tx_bytes);
            w.end_obj();
        }
        w.end_arr();
        w.key_arr("clients");
        for c in self.ranked_clients() {
            w.begin_obj();
            w.kv_str("mac", &c.mac);
            w.kv_str("ip", &c.ip);
            w.kv_str("hostname", &c.hostname);
            w.kv_u64("rx_bytes", c.rx_bytes);
            w.kv_u64("tx_bytes", c.tx_bytes);
            w.kv_u64("last_seen", c.last_seen);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    fn load_from_json(&mut self, raw: &str) {
        if let Some(iv) = extract_json_u64(raw, "flush_interval_sec") {
            if (MIN_FLUSH_INTERVAL_SEC..=MAX_FLUSH_INTERVAL_SEC).contains(&iv) {
                self.flush_interval_sec = iv;
            }
        }
        if let Some(ts) = extract_json_u64(raw, "last_flush_ts") {
            self.last_flush_ts = ts;
        }
        if let Some(p) = extract_json_u64(raw, "peak_rx_bps") {
            self.peak_rx_bps = p;
        }
        if let Some(p) = extract_json_u64(raw, "peak_tx_bps") {
            self.peak_tx_bps = p;
        }
        self.hourly = parse_buckets_arr(raw, "hourly", HOURLY_RING_CAP);
        self.daily = parse_buckets_arr(raw, "daily", DAILY_RING_CAP);
        self.monthly = parse_buckets_arr(raw, "monthly", MONTHLY_RING_CAP);

        if let Some(body) = find_json_array_body(raw, "interfaces") {
            for obj in split_json_array_objects(body) {
                let Some(iface) = extract_json_string(obj, "iface") else {
                    continue;
                };
                if !is_tracked_iface(&iface) {
                    continue;
                }
                let label = extract_json_string(obj, "label")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| iface_display_label(&iface));
                let rx_bytes = extract_json_u64(obj, "rx_bytes").unwrap_or(0);
                let tx_bytes = extract_json_u64(obj, "tx_bytes").unwrap_or(0);
                self.interfaces.insert(
                    iface.clone(),
                    IfaceStat {
                        iface,
                        label,
                        rx_bytes,
                        tx_bytes,
                        rx_bps: 0,
                        tx_bps: 0,
                        prev_raw_rx: None,
                        prev_raw_tx: None,
                        prev_mono_ms: 0,
                    },
                );
            }
        }

        if let Some(body) = find_json_array_body(raw, "clients") {
            for obj in split_json_array_objects(body) {
                let Some(mac_raw) = extract_json_string(obj, "mac") else {
                    continue;
                };
                let Some(mac_b) = parse_mac_str(&mac_raw) else {
                    continue;
                };
                let mac = format_mac_str(&mac_b);
                let ip = extract_json_string(obj, "ip").unwrap_or_default();
                let hostname = extract_json_string(obj, "hostname").unwrap_or_default();
                let rx_bytes = extract_json_u64(obj, "rx_bytes").unwrap_or(0);
                let tx_bytes = extract_json_u64(obj, "tx_bytes").unwrap_or(0);
                let last_seen = extract_json_u64(obj, "last_seen").unwrap_or(0);
                self.clients.insert(
                    mac.clone(),
                    ClientStat {
                        mac,
                        ip,
                        hostname,
                        rx_bytes,
                        tx_bytes,
                        last_seen,
                    },
                );
            }
        }
        self.prune_clients();
        self.flows_baselined = false;
        self.ft_clients_baselined = false;
        self.dirty = false;
    }

    fn ranked_clients(&self) -> Vec<&ClientStat> {
        let mut list: Vec<&ClientStat> = self.clients.values().collect();
        list.sort_by(|a, b| {
            b.rx_bytes
                .saturating_add(b.tx_bytes)
                .cmp(&a.rx_bytes.saturating_add(a.tx_bytes))
                .then_with(|| a.mac.cmp(&b.mac))
        });
        list.truncate(MAX_CLIENTS_RETURNED);
        list
    }

    fn build_series(&self, range: &str, now_sec: u64, tz_offset: i64) -> Vec<TimeBucket> {
        match range {
            "24h" => build_padded_hourly(&self.hourly, now_sec, tz_offset, 24),
            "7d" => build_padded_daily(&self.daily, now_sec, tz_offset, 7),
            "30d" => build_padded_daily(&self.daily, now_sec, tz_offset, 30),
            "all" => build_padded_monthly(&self.monthly, now_sec, tz_offset, 12),
            _ => build_padded_hourly(&self.hourly, now_sec, tz_offset, 24),
        }
    }

    fn render_history_json(
        &self,
        range: &str,
        now_sec: u64,
        tz_offset: i64,
        action: Option<&str>,
        message: Option<&str>,
    ) -> String {
        let series = self.build_series(range, now_sec, tz_offset);
        let clients = self.ranked_clients();

        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut range_peak_rx: u64 = 0;
        let mut range_peak_tx: u64 = 0;
        for b in &series {
            total_rx = total_rx.saturating_add(b.rx_bytes);
            total_tx = total_tx.saturating_add(b.tx_bytes);
            range_peak_rx = range_peak_rx.max(b.peak_rx_bps);
            range_peak_tx = range_peak_tx.max(b.peak_tx_bps);
        }
        // Backward-compatible fallback for pre-v4.2 persisted JSON buckets without per-bucket peaks
        if range == "all" && range_peak_rx == 0 && total_rx > 0 {
            range_peak_rx = self.peak_rx_bps;
        }
        if range == "all" && range_peak_tx == 0 && total_tx > 0 {
            range_peak_tx = self.peak_tx_bps;
        }

        let mut w = JsonWriter::with_capacity(4096);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("range", range);
        w.kv_str("persist_path", TRAFFIC_STATS_REL_PATH);
        w.kv_u64("flush_interval_sec", self.flush_interval_sec);
        w.kv_u64("last_flush_ts", self.last_flush_ts);
        if let Some(a) = action {
            w.kv_str("action", a);
        }
        if let Some(m) = message {
            w.kv_str("message", m);
        }

        w.key_obj("summary");
        w.kv_u64("total_rx_bytes", total_rx);
        w.kv_u64("total_tx_bytes", total_tx);
        w.kv_u64("peak_rx_bps", range_peak_rx);
        w.kv_u64("peak_tx_bps", range_peak_tx);
        w.kv_u64("client_count", clients.len() as u64);
        w.end_obj();

        write_buckets_arr(&mut w, "series", &series);

        w.key_arr("interfaces");
        for st in self.interfaces.values() {
            w.begin_obj();
            w.kv_str("iface", &st.iface);
            w.kv_str("label", &st.label);
            w.kv_u64("rx_bytes", st.rx_bytes);
            w.kv_u64("tx_bytes", st.tx_bytes);
            w.kv_u64("rx_bps", st.rx_bps);
            w.kv_u64("tx_bps", st.tx_bps);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("clients");
        for c in clients {
            w.begin_obj();
            w.kv_str("mac", &c.mac);
            w.kv_str("ip", &c.ip);
            w.kv_str("hostname", &c.hostname);
            w.kv_u64("rx_bytes", c.rx_bytes);
            w.kv_u64("tx_bytes", c.tx_bytes);
            w.kv_u64("last_seen", c.last_seen);
            w.end_obj();
        }
        w.end_arr();

        w.end_obj();
        w.into_string()
    }

    fn render_export_json(&self, now_sec: u64, tz_offset: i64) -> String {
        let mut w = JsonWriter::with_capacity(4096);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_u64("exported_at", now_sec);
        w.kv_str("persist_path", TRAFFIC_STATS_REL_PATH);
        w.kv_u64("flush_interval_sec", self.flush_interval_sec);
        w.kv_u64("last_flush_ts", self.last_flush_ts);
        w.kv_u64("peak_rx_bps", self.peak_rx_bps);
        w.kv_u64("peak_tx_bps", self.peak_tx_bps);
        write_buckets_arr(
            &mut w,
            "hourly",
            &build_padded_hourly(&self.hourly, now_sec, tz_offset, 24),
        );
        write_buckets_arr(
            &mut w,
            "daily",
            &build_padded_daily(&self.daily, now_sec, tz_offset, 31),
        );
        write_buckets_arr(
            &mut w,
            "monthly",
            &build_padded_monthly(&self.monthly, now_sec, tz_offset, 12),
        );
        w.key_arr("interfaces");
        for st in self.interfaces.values() {
            w.begin_obj();
            w.kv_str("iface", &st.iface);
            w.kv_str("label", &st.label);
            w.kv_u64("rx_bytes", st.rx_bytes);
            w.kv_u64("tx_bytes", st.tx_bytes);
            w.kv_u64("rx_bps", st.rx_bps);
            w.kv_u64("tx_bps", st.tx_bps);
            w.end_obj();
        }
        w.end_arr();
        w.key_arr("clients");
        for c in self.ranked_clients() {
            w.begin_obj();
            w.kv_str("mac", &c.mac);
            w.kv_str("ip", &c.ip);
            w.kv_str("hostname", &c.hostname);
            w.kv_u64("rx_bytes", c.rx_bytes);
            w.kv_u64("tx_bytes", c.tx_bytes);
            w.kv_u64("last_seen", c.last_seen);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    fn render_export_csv(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push('\u{FEFF}');
        out.push_str("type,id,name,ip,rx_bytes,tx_bytes,total_bytes\n");
        for st in self.interfaces.values() {
            let total = st.rx_bytes.saturating_add(st.tx_bytes);
            out.push_str(&format!(
                "interface,{},{},,{},{},{}\n",
                csv_escape(&st.iface),
                csv_escape(&st.label),
                st.rx_bytes,
                st.tx_bytes,
                total
            ));
        }
        for c in self.ranked_clients() {
            let total = c.rx_bytes.saturating_add(c.tx_bytes);
            out.push_str(&format!(
                "client,{},{},{},{},{},{}\n",
                csv_escape(&c.mac),
                csv_escape(&c.hostname),
                csv_escape(&c.ip),
                c.rx_bytes,
                c.tx_bytes,
                total
            ));
        }
        out
    }
}

fn csv_escape(s: &str) -> String {
    // Neutralize CSV formula prefixes (=, +, -, @) to prevent spreadsheet injection
    let safe = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(safe.len() + 2);
        out.push('"');
        for ch in safe.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else if ch != '\r' && ch != '\n' {
                out.push(ch);
            }
        }
        out.push('"');
        out
    } else {
        safe
    }
}

fn write_buckets_arr(w: &mut JsonWriter, key: &str, list: &[TimeBucket]) {
    w.key_arr(key);
    for b in list {
        w.begin_obj();
        w.kv_str("label", &b.label);
        w.kv_u64("ts", b.ts);
        w.kv_u64("rx_bytes", b.rx_bytes);
        w.kv_u64("tx_bytes", b.tx_bytes);
        w.kv_u64("peak_rx_bps", b.peak_rx_bps);
        w.kv_u64("peak_tx_bps", b.peak_tx_bps);
        w.end_obj();
    }
    w.end_arr();
}

fn parse_buckets_arr(raw: &str, key: &str, cap: usize) -> Vec<TimeBucket> {
    let mut by_ts: BTreeMap<u64, TimeBucket> = BTreeMap::new();
    let Some(body) = find_json_array_body(raw, key) else {
        return Vec::new();
    };
    for obj in split_json_array_objects(body) {
        let Some(label) = extract_json_string(obj, "label") else {
            continue;
        };
        let ts = extract_json_u64(obj, "ts").unwrap_or(0);
        let rx_bytes = extract_json_u64(obj, "rx_bytes").unwrap_or(0);
        let tx_bytes = extract_json_u64(obj, "tx_bytes").unwrap_or(0);
        let peak_rx_bps = extract_json_u64(obj, "peak_rx_bps").unwrap_or(0);
        let peak_tx_bps = extract_json_u64(obj, "peak_tx_bps").unwrap_or(0);
        by_ts
            .entry(ts)
            .and_modify(|e| {
                e.rx_bytes = e.rx_bytes.saturating_add(rx_bytes);
                e.tx_bytes = e.tx_bytes.saturating_add(tx_bytes);
                e.peak_rx_bps = e.peak_rx_bps.max(peak_rx_bps);
                e.peak_tx_bps = e.peak_tx_bps.max(peak_tx_bps);
            })
            .or_insert(TimeBucket {
                label,
                ts,
                rx_bytes,
                tx_bytes,
                peak_rx_bps,
                peak_tx_bps,
            });
    }
    let mut out: Vec<TimeBucket> = by_ts.into_values().collect();
    if out.len() > cap {
        let drain = out.len() - cap;
        out.drain(0..drain);
    }
    out
}

fn upsert_ring_bucket(
    ring: &mut Vec<TimeBucket>,
    cap: usize,
    ts: u64,
    label: &str,
    drx: u64,
    dtx: u64,
    rx_bps: u64,
    tx_bps: u64,
) {
    // Match strictly by exact floored unix timestamp `ts` (NEVER by `"HH:00"` or `"MM-DD"` label!).
    if let Some(existing) = ring.iter_mut().find(|b| b.ts == ts) {
        existing.label = label.to_string();
        existing.rx_bytes = existing.rx_bytes.saturating_add(drx);
        existing.tx_bytes = existing.tx_bytes.saturating_add(dtx);
        existing.peak_rx_bps = existing.peak_rx_bps.max(rx_bps);
        existing.peak_tx_bps = existing.peak_tx_bps.max(tx_bps);
        return;
    }
    ring.push(TimeBucket {
        label: label.to_string(),
        ts,
        rx_bytes: drx,
        tx_bytes: dtx,
        peak_rx_bps: rx_bps,
        peak_tx_bps: tx_bps,
    });
    ring.sort_by_key(|b| b.ts);
    if ring.len() > cap {
        let drain = ring.len() - cap;
        ring.drain(0..drain);
    }
}

fn build_padded_hourly(
    ring: &[TimeBucket],
    now_sec: u64,
    tz_offset: i64,
    count: usize,
) -> Vec<TimeBucket> {
    let dt = LocalDateTime::from_unix(now_sec, tz_offset);
    let cur_hour_ts = dt.hour_start_unix(tz_offset);
    let by_ts: HashMap<u64, &TimeBucket> = ring.iter().map(|b| (b.ts, b)).collect();
    let mut out = Vec::with_capacity(count);
    for idx in (0..count).rev() {
        let ts = cur_hour_ts.saturating_sub((idx as u64) * 3600);
        let bdt = LocalDateTime::from_unix(ts, tz_offset);
        let label = format!("{:02}:00", bdt.hour);
        if let Some(existing) = by_ts.get(&ts) {
            out.push((*existing).clone());
        } else {
            out.push(TimeBucket {
                label,
                ts,
                rx_bytes: 0,
                tx_bytes: 0,
                peak_rx_bps: 0,
                peak_tx_bps: 0,
            });
        }
    }
    out
}

fn build_padded_daily(
    ring: &[TimeBucket],
    now_sec: u64,
    tz_offset: i64,
    count: usize,
) -> Vec<TimeBucket> {
    let dt = LocalDateTime::from_unix(now_sec, tz_offset);
    let cur_day_ts = dt.day_start_unix(tz_offset);
    let by_ts: HashMap<u64, &TimeBucket> = ring.iter().map(|b| (b.ts, b)).collect();
    let mut out = Vec::with_capacity(count);
    for idx in (0..count).rev() {
        let ts = cur_day_ts.saturating_sub((idx as u64) * 86_400);
        let bdt = LocalDateTime::from_unix(ts, tz_offset);
        let label = format!("{:02}-{:02}", bdt.month, bdt.day);
        if let Some(existing) = by_ts.get(&ts) {
            out.push((*existing).clone());
        } else {
            out.push(TimeBucket {
                label,
                ts,
                rx_bytes: 0,
                tx_bytes: 0,
                peak_rx_bps: 0,
                peak_tx_bps: 0,
            });
        }
    }
    out
}

fn build_padded_monthly(
    ring: &[TimeBucket],
    now_sec: u64,
    tz_offset: i64,
    count: usize,
) -> Vec<TimeBucket> {
    let dt = LocalDateTime::from_unix(now_sec, tz_offset);
    let by_ts: HashMap<u64, &TimeBucket> = ring.iter().map(|b| (b.ts, b)).collect();
    let mut out = Vec::with_capacity(count);
    let mut y = dt.year;
    let mut m = dt.month as i32;
    let mut slots: Vec<(i32, u8)> = Vec::with_capacity(count);
    for _ in 0..count {
        slots.push((y, m as u8));
        m -= 1;
        if m == 0 {
            m = 12;
            y -= 1;
        }
    }
    slots.reverse();
    for (sy, sm) in slots {
        let label = format!("{:04}-{:02}", sy, sm);
        let ts = civil_to_unix_midnight(sy, sm, 1, tz_offset);
        if let Some(existing) = by_ts.get(&ts) {
            out.push((*existing).clone());
        } else {
            out.push(TimeBucket {
                label,
                ts,
                rx_bytes: 0,
                tx_bytes: 0,
                peak_rx_bps: 0,
                peak_tx_bps: 0,
            });
        }
    }
    out
}

fn parse_proc_net_dev(text: &str) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in text.lines().skip(2) {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface.is_empty() {
            continue;
        }
        let cols: Vec<&str> = rest.split_ascii_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let rx = cols[0].parse::<u64>().unwrap_or(0);
        let tx = cols[8].parse::<u64>().unwrap_or(0);
        out.push((iface.to_string(), rx, tx));
    }
    out
}

fn is_tracked_iface(iface: &str) -> bool {
    if iface.is_empty()
        || iface == "lo"
        || iface.starts_with("ifb")
        || iface.starts_with("sit")
        || iface.starts_with("gre")
        || iface.starts_with("ip6")
        || iface.starts_with("dummy")
        || iface.starts_with("teql")
        || iface.starts_with("erspan")
    {
        return false;
    }
    iface == "br-lan"
        || iface == "pon"
        || iface.starts_with("pon.")
        || iface.starts_with("pppoe-")
        || iface.starts_with("wan")
        || iface.starts_with("lan")
        || iface.starts_with("eth")
        || iface.starts_with("xfrm")
        || iface.starts_with("wg")
        || iface.starts_with("usb")
        || iface.starts_with("phy")
        || iface.starts_with("wl")
}

fn iface_display_label(iface: &str) -> String {
    if iface == "pppoe-wan" {
        "主宽带拨号 (PPPoE)".to_string()
    } else if iface.starts_with("pppoe-") {
        format!("宽带拨号 ({iface})")
    } else if iface == "pon" || iface.starts_with("pon.") {
        format!("光纤上行 ({iface})")
    } else if iface == "br-lan" {
        "局域网网桥 (br-lan)".to_string()
    } else if iface.starts_with("lan") {
        format!("有线端口 ({})", iface.to_ascii_uppercase())
    } else if iface.starts_with("wan") {
        format!("WAN 接口 ({iface})")
    } else if iface.starts_with("xfrm") {
        format!("IPsec 隧道 ({iface})")
    } else if iface.starts_with("wg") {
        format!("WireGuard ({iface})")
    } else if iface.starts_with("usb") {
        format!("USB 网卡 ({iface})")
    } else if iface.starts_with("phy") || iface.starts_with("wl") {
        format!("无线接口 ({iface})")
    } else {
        iface.to_string()
    }
}

fn select_primary_wan_delta(deltas: &[(String, u64, u64, u64, u64)]) -> (u64, u64, u64, u64) {
    let has_pon_vlan = deltas.iter().any(|(s, _, _, _, _)| s.starts_with("pon."));
    let wan_vlan_bases: Vec<&str> = deltas
        .iter()
        .filter_map(|(s, _, _, _, _)| {
            if s.starts_with("wan") {
                s.split_once('.').map(|(base, _)| base)
            } else {
                None
            }
        })
        .collect();
    let pppoe_bases: Vec<&str> = deltas
        .iter()
        .filter_map(|(s, _, _, _, _)| s.strip_prefix("pppoe-"))
        .collect();

    // Multi-WAN aware: sum all active PPPoE links + any non-PPPoE wan*/wan*.* links,
    // NEVER summing a parent interface (`pon`, `wan`) together with its VLAN child (`pon.*`, `wan.*`).
    let mut found_wan = false;
    let mut rx = 0u64;
    let mut tx = 0u64;
    let mut rbps = 0u64;
    let mut tbps = 0u64;
    for (iface, dr, dt, rb, tb) in deltas {
        let include = if iface.starts_with("pppoe-") {
            true
        } else if iface.starts_with("wan") {
            let base = iface.split_once('.').map(|(b, _)| b).unwrap_or(iface.as_str());
            let covered_by_pppoe = pppoe_bases.iter().any(|&pb| pb == base);
            let is_parent_with_vlan = !iface.contains('.') && wan_vlan_bases.iter().any(|&b| b == iface.as_str());
            !covered_by_pppoe && !is_parent_with_vlan
        } else {
            false
        };
        if include {
            found_wan = true;
            rx = rx.saturating_add(*dr);
            tx = tx.saturating_add(*dt);
            rbps = rbps.saturating_add(*rb);
            tbps = tbps.saturating_add(*tb);
        }
    }
    if found_wan {
        return (rx, tx, rbps, tbps);
    }

    let sum_group = |pred: &dyn Fn(&str) -> bool, swap: bool| -> Option<(u64, u64, u64, u64)> {
        let mut found = false;
        let mut rx = 0u64;
        let mut tx = 0u64;
        let mut rbps = 0u64;
        let mut tbps = 0u64;
        for (iface, dr, dt, rb, tb) in deltas {
            if pred(iface) {
                found = true;
                if swap {
                    rx = rx.saturating_add(*dt);
                    tx = tx.saturating_add(*dr);
                    rbps = rbps.saturating_add(*tb);
                    tbps = tbps.saturating_add(*rb);
                } else {
                    rx = rx.saturating_add(*dr);
                    tx = tx.saturating_add(*dt);
                    rbps = rbps.saturating_add(*rb);
                    tbps = tbps.saturating_add(*tb);
                }
            }
        }
        found.then_some((rx, tx, rbps, tbps))
    };

    if let Some(res) = sum_group(
        &|s| if has_pon_vlan { s.starts_with("pon.") } else { s == "pon" },
        false,
    ) {
        return res;
    }
    if let Some(res) = sum_group(&|s| s == "br-lan", true) {
        return res;
    }
    sum_group(&|_| true, false).unwrap_or((0, 0, 0, 0))
}

fn parse_flowtable_client_line(line: &str) -> Option<(String, u64, u64)> {
    let mut mac_opt: Option<String> = None;
    let mut up_bytes: u64 = 0;
    let mut dn_bytes: u64 = 0;
    let mut has_totals = false;
    let mut record_kind: Option<&str> = None;

    for tok in line.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("client_mac=") {
            if let Some(mb) = parse_mac_str(v) {
                if mb != [0u8; 6] {
                    mac_opt = Some(format_mac_str(&mb));
                }
            }
        } else if let Some(v) = tok.strip_prefix("total_upload_bytes=") {
            up_bytes = v.parse::<u64>().unwrap_or(0);
            has_totals = true;
        } else if let Some(v) = tok.strip_prefix("total_download_bytes=") {
            dn_bytes = v.parse::<u64>().unwrap_or(0);
            has_totals = true;
        } else if let Some(v) = tok.strip_prefix("record=") {
            record_kind = Some(v);
        }
    }
    // Skip per-IP sub-records to avoid double counting with the aggregate `record=mac` entry.
    if record_kind.is_some_and(|r| r != "mac") || !has_totals {
        return None;
    }
    Some((mac_opt?, up_bytes, dn_bytes))
}

fn is_non_wan_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA (local LAN)
}

fn read_lan_ipv4_subnets(
    sysroot: Option<&Path>,
    ip_to_client: &HashMap<FlowAddr, (String, String, String)>,
) -> Vec<(u32, u32)> {
    let mut subnets: Vec<(u32, u32)> = Vec::new();
    let net_path = resolve_in_sysroot(sysroot, "/etc/config/network");
    for sec in parse_uci_file(&net_path) {
        if sec.stype != "interface" {
            continue;
        }
        if sec.name == "lan" || sec.name.starts_with("lan_") || sec.name.starts_with("guest") {
            if let Some(ip_s) = sec.opt("ipaddr") {
                if let Ok(ip) = ip_s.trim().parse::<Ipv4Addr>() {
                    let mask = sec
                        .opt("netmask")
                        .and_then(|m| m.trim().parse::<Ipv4Addr>().ok())
                        .map(u32::from)
                        .unwrap_or(0xFFFF_FF00);
                    let net = u32::from(ip) & mask;
                    if !subnets.contains(&(net, mask)) {
                        subnets.push((net, mask));
                    }
                }
            }
        }
    }
    // Fallback when /etc/config/network has no lan stanza (e.g. minimal sysroot):
    // infer /24 subnet(s) from known LAN clients so intra-subnet peer traffic is excluded.
    if subnets.is_empty() {
        for addr in ip_to_client.keys() {
            if let FlowAddr::V4(v4) = *addr {
                let mask = 0xFFFF_FF00;
                let net = v4 & mask;
                if !subnets.contains(&(net, mask)) && subnets.len() < 8 {
                    subnets.push((net, mask));
                }
            }
        }
    }
    subnets
}

fn is_lan_or_local_peer(addr: FlowAddr, lan_v4_subnets: &[(u32, u32)]) -> bool {
    match addr {
        FlowAddr::V4(v4) => {
            let ip = Ipv4Addr::from(v4);
            if ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_unspecified()
            {
                return true;
            }
            lan_v4_subnets.iter().any(|&(net, mask)| (v4 & mask) == net)
        }
        FlowAddr::V6(v6) => is_non_wan_ipv6(Ipv6Addr::from(v6)),
    }
}

fn parse_conntrack_flow_bytes(
    line: &str,
    skip_offloaded: bool,
) -> Option<(FlowKey, Option<FlowAddr>, Option<FlowAddr>, u64, u64)> {
    if skip_offloaded && (line.contains("[OFFLOAD]") || line.contains("[HW_OFFLOAD]")) {
        return None;
    }
    let mut toks = line.split_ascii_whitespace();
    let family = toks.next()?;
    let is_v6 = match family {
        "ipv4" => false,
        "ipv6" => true,
        _ => return None,
    };
    let _fam_num = toks.next()?;
    let proto_name = toks.next()?;
    let proto = match proto_name {
        "tcp" => 6u8,
        "udp" => 17u8,
        "icmp" => 1u8,
        "icmpv6" => 58u8,
        _ => toks.next()?.parse::<u8>().unwrap_or(0),
    };

    let mut src_ip: Option<FlowAddr> = None;
    let mut dst_ip: Option<FlowAddr> = None;
    let mut reply_src_ip: Option<FlowAddr> = None;
    let mut reply_dst_ip: Option<FlowAddr> = None;
    let mut sport: u16 = 0;
    let mut dport: u16 = 0;
    let mut have_sport = false;
    let mut have_dport = false;
    let mut orig_bytes: Option<u64> = None;
    let mut reply_bytes: u64 = 0;
    let mut in_reply = false;

    let parse_addr = |v: &str| -> Option<FlowAddr> {
        if is_v6 {
            v.parse::<Ipv6Addr>().ok().map(|ip| FlowAddr::V6(u128::from(ip)))
        } else {
            v.parse::<Ipv4Addr>().ok().map(|ip| FlowAddr::V4(u32::from(ip)))
        }
    };

    for tok in line.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("src=") {
            if src_ip.is_none() {
                src_ip = parse_addr(v);
            } else {
                in_reply = true;
                if reply_src_ip.is_none() {
                    reply_src_ip = parse_addr(v);
                }
            }
        } else if let Some(v) = tok.strip_prefix("dst=") {
            if !in_reply && dst_ip.is_none() {
                dst_ip = parse_addr(v);
            } else if in_reply && reply_dst_ip.is_none() {
                reply_dst_ip = parse_addr(v);
            }
        } else if let Some(v) = tok.strip_prefix("sport=") {
            if !in_reply && !have_sport {
                sport = v.parse::<u16>().unwrap_or(0);
                have_sport = true;
            }
        } else if let Some(v) = tok.strip_prefix("dport=") {
            if !in_reply && !have_dport {
                dport = v.parse::<u16>().unwrap_or(0);
                have_dport = true;
            }
        } else if let Some(v) = tok.strip_prefix("bytes=") {
            let b = v.parse::<u64>().unwrap_or(0);
            if !in_reply && orig_bytes.is_none() {
                orig_bytes = Some(b);
            } else if in_reply {
                reply_bytes = b;
            }
        }
    }

    Some((
        FlowKey {
            proto,
            src_ip: src_ip?,
            sport,
            dst_ip: dst_ip?,
            dport,
        },
        reply_src_ip,
        reply_dst_ip,
        orig_bytes.unwrap_or(0),
        reply_bytes,
    ))
}

fn sanitize_text(raw: &str, max_len: usize) -> String {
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

/// Read POSIX TZ offset in seconds (e.g. OpenWrt `/etc/TZ` = `CST-8` -> `+28800`).
/// Falls back to UTC+8 (`28800`) when unset.
pub(crate) fn read_tz_offset_sec(sysroot: Option<&Path>) -> i64 {
    let tz_path = resolve_in_sysroot(sysroot, "/etc/TZ");
    if let Ok(raw) = fs::read_to_string(&tz_path) {
        if let Some(off) = parse_posix_tz_offset(raw.trim()) {
            return off;
        }
    }
    if sysroot.is_none() {
        if let Ok(env_tz) = std::env::var("TZ") {
            if let Some(off) = parse_posix_tz_offset(env_tz.trim()) {
                return off;
            }
        }
    }
    8 * 3600
}

/// Parse POSIX TZ strings like `CST-8`, `UTC0`, `EST5EDT`, `IST-5:30`.
/// In POSIX TZ syntax, the sign is inverted relative to UTC (`CST-8` = UTC+8).
pub(crate) fn parse_posix_tz_offset(tz: &str) -> Option<i64> {
    let s = tz.trim();
    if s.is_empty() {
        return None;
    }
    // Skip leading alphabetic/bracketed zone name
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if bytes[0] == b'<' {
        while i < bytes.len() && bytes[i] != b'>' {
            i += 1;
        }
        if i < bytes.len() {
            i += 1;
        }
    } else {
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
    }
    if i >= bytes.len() {
        return Some(0);
    }
    // POSIX sign: '-' means east of UTC (positive offset), '+' or omitted means west (negative)
    let mut posix_west = true;
    if bytes[i] == b'-' {
        posix_west = false;
        i += 1;
    } else if bytes[i] == b'+' {
        posix_west = true;
        i += 1;
    }
    let start_h = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start_h {
        return None;
    }
    let hours: i64 = s[start_h..i].parse().ok()?;
    let mut mins: i64 = 0;
    if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let start_m = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i > start_m {
            mins = s[start_m..i].parse().ok()?;
        }
    }
    if hours > 14 || mins >= 60 {
        return None;
    }
    let mag = hours * 3600 + mins * 60;
    Some(if posix_west { -mag } else { mag })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    /// ISO weekday: 1 = Monday .. 7 = Sunday
    pub weekday: u8,
}

impl LocalDateTime {
    pub(crate) fn from_unix(unix_sec: u64, tz_offset_sec: i64) -> Self {
        let local = (unix_sec as i64).saturating_add(tz_offset_sec);
        let days = local.div_euclid(86_400);
        let sod = local.rem_euclid(86_400);
        let hour = (sod / 3600) as u8;
        let minute = ((sod % 3600) / 60) as u8;
        // 1970-01-01 was Thursday (ISO weekday 4)
        let weekday = (((days + 3).rem_euclid(7)) + 1) as u8;
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour,
            minute,
            weekday,
        }
    }

    fn hour_start_unix(&self, tz_offset_sec: i64) -> u64 {
        let day_utc = civil_to_unix_midnight(self.year, self.month, self.day, tz_offset_sec);
        day_utc.saturating_add((self.hour as u64) * 3600)
    }

    fn day_start_unix(&self, tz_offset_sec: i64) -> u64 {
        civil_to_unix_midnight(self.year, self.month, self.day, tz_offset_sec)
    }

    fn month_start_unix(&self, tz_offset_sec: i64) -> u64 {
        civil_to_unix_midnight(self.year, self.month, 1, tz_offset_sec)
    }
}

/// Howard Hinnant's exact civil-from-days conversion (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u8, d as u8)
}

fn days_from_civil(y: i32, m: u8, d: u8) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_to_unix_midnight(year: i32, month: u8, day: u8, tz_offset_sec: i64) -> u64 {
    let local_midnight = days_from_civil(year, month, day) * 86_400;
    local_midnight.saturating_sub(tz_offset_sec).max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_temp_sysroot(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/ferro_ts_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("proc/net")).unwrap();
        fs::create_dir_all(p.join("tmp")).unwrap();
        fs::create_dir_all(p.join("etc/ferro")).unwrap();
        fs::write(p.join("etc/TZ"), "CST-8\n").unwrap();
        p
    }

    fn mk_req(path: &str, query: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: if body.is_empty() {
                "GET".to_string()
            } else {
                "POST".to_string()
            },
            target: if query.is_empty() {
                path.to_string()
            } else {
                format!("{path}?{query}")
            },
            path: path.to_string(),
            query: query.to_string(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn civil_calendar_and_posix_tz_parse_are_exact() {
        assert_eq!(parse_posix_tz_offset("CST-8"), Some(8 * 3600));
        assert_eq!(parse_posix_tz_offset("UTC0"), Some(0));
        assert_eq!(parse_posix_tz_offset("EST5EDT"), Some(-5 * 3600));
        assert_eq!(parse_posix_tz_offset("IST-5:30"), Some(5 * 3600 + 1800));

        // 2024-02-29 23:30 UTC => 2024-03-01 07:30 CST+8 (Friday = 5)
        let unix = days_from_civil(2024, 2, 29) as u64 * 86_400 + 23 * 3600 + 30 * 60;
        let dt = LocalDateTime::from_unix(unix, 8 * 3600);
        assert_eq!(dt.year, 2024);
        assert_eq!(dt.month, 3);
        assert_eq!(dt.day, 1);
        assert_eq!(dt.hour, 7);
        assert_eq!(dt.minute, 30);
        assert_eq!(dt.weekday, 5);
    }

    #[test]
    fn sample_aggregates_rings_clients_persists_and_reloads() {
        let dir = mk_temp_sysroot("agg");
        let dev1 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0
pppoe-wan: 100000   100    0    0    0     0          0         0    50000      50    0    0    0     0       0          0
br-lan:   50000     50    0    0    0     0          0         0   100000     100    0    0    0     0       0          0
";
        let dev2 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   2000      20    0    0    0     0          0         0     2000      20    0    0    0     0       0          0
pppoe-wan: 1100000  900    0    0    0     0          0         0   300000     250    0    0    0     0       0          0
br-lan:  300000    250    0    0    0     0          0         0  1100000     900    0    0    0     0       0          0
";
        fs::write(
            dir.join("tmp/dhcp.leases"),
            "1800000000 aa:bb:cc:dd:ee:01 192.168.10.20 Workstation *\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/arp"),
            "IP address HW type Flags HW address Mask Device\n\
             192.168.10.20 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n",
        )
        .unwrap();
        let ct1 = "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.20 dst=1.1.1.1 sport=51000 dport=443 packets=5 bytes=2000 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51000 packets=20 bytes=80000 [ASSURED]\n";
        let ct2 = "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.20 dst=1.1.1.1 sport=51000 dport=443 packets=8 bytes=5000 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51000 packets=50 bytes=200000 [ASSURED]\n";

        fs::write(dir.join("proc/net/dev"), dev1).unwrap();
        fs::write(dir.join("proc/net/nf_conntrack"), ct1).unwrap();

        let mut eng = TrafficEngine::default();
        eng.ensure_loaded(Some(&dir));
        let base_ts = 1_710_000_000u64;
        eng.sample_at(Some(&dir), base_ts, 10_000);

        fs::write(dir.join("proc/net/dev"), dev2).unwrap();
        fs::write(dir.join("proc/net/nf_conntrack"), ct2).unwrap();
        eng.sample_at(Some(&dir), base_ts + 10, 20_000);

        // Delta on pppoe-wan: rx = 1_000_000 B, tx = 250_000 B over 10s => 800_000 bps / 200_000 bps
        assert_eq!(eng.hourly.len(), 1);
        assert_eq!(eng.hourly[0].rx_bytes, 1_000_000);
        assert_eq!(eng.hourly[0].tx_bytes, 250_000);
        assert_eq!(eng.hourly[0].peak_rx_bps, 800_000);
        assert_eq!(eng.hourly[0].peak_tx_bps, 200_000);
        assert_eq!(eng.peak_rx_bps, 800_000);
        assert_eq!(eng.peak_tx_bps, 200_000);
        // Tick 1 baselined the pre-existing 80_000/2_000 flow (0 delta), Tick 2 counted exact delta:
        // rx = 200_000 - 80_000 = 120_000, tx = 5_000 - 2_000 = 3_000!
        let cli = eng.clients.get("aa:bb:cc:dd:ee:01").expect("client tracked");
        assert_eq!(cli.rx_bytes, 120_000);
        assert_eq!(cli.tx_bytes, 3_000);
        assert_eq!(cli.hostname, "Workstation");

        // Persist and reload into a brand-new engine, then re-sample identical ct2:
        // MUST NOT double-count pre-existing 200_000/5_000 flow!
        eng.persist_now(Some(&dir), base_ts + 20).unwrap();
        let mut eng2 = TrafficEngine::default();
        eng2.ensure_loaded(Some(&dir));
        assert_eq!(eng2.hourly.len(), 1);
        assert_eq!(eng2.hourly[0].rx_bytes, 1_000_000);
        assert_eq!(eng2.clients.get("aa:bb:cc:dd:ee:01").unwrap().rx_bytes, 120_000);
        eng2.sample_at(Some(&dir), base_ts + 30, 30_000);
        assert_eq!(
            eng2.clients.get("aa:bb:cc:dd:ee:01").unwrap().rx_bytes,
            120_000,
            "first sample after restart must baseline existing flows without double-counting!"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_handlers_get_post_config_clear_and_csv_export() {
        let dir = mk_temp_sysroot("http");
        fs::write(
            dir.join("proc/net/dev"),
            "Inter-|\n face |\npppoe-wan: 100 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/dhcp.leases"),
            "1800000000 12:22:33:44:55:66 192.168.10.50 =EvilHost *\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 udp 17 29 src=192.168.10.50 dst=8.8.8.8 sport=12345 dport=53 packets=1 bytes=512 src=8.8.8.8 dst=203.0.113.1 sport=53 dport=12345 packets=1 bytes=1024\n",
        )
        .unwrap();

        sample_tick(Some(&dir));
        fs::write(
            dir.join("proc/net/dev"),
            "Inter-|\n face |\npppoe-wan: 5100 10 0 0 0 0 0 0 1050 10 0 0 0 0 0 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 udp 17 29 src=192.168.10.50 dst=8.8.8.8 sport=12345 dport=53 packets=2 bytes=1512 src=8.8.8.8 dst=203.0.113.1 sport=53 dport=12345 packets=2 bytes=3024\n",
        )
        .unwrap();
        sample_tick(Some(&dir));

        let board = BoardCapabilities::g100s_17n3();
        let get_resp =
            handle_traffic_history_get(&mk_req("/api/traffic/history", "range=7d", ""), Some(&dir), &board);
        assert_eq!(get_resp.status, 200);
        let body = String::from_utf8(get_resp.body).unwrap();
        assert!(body.contains("\"ok\":true"));
        assert!(body.contains("\"range\":\"7d\""));
        assert!(body.contains("\"total_rx_bytes\":5000"));
        assert!(body.contains("\"total_tx_bytes\":1000"));
        assert!(body.contains("12:22:33:44:55:66"));

        // Invalid flush_interval_sec rejected with 400
        let bad_cfg = handle_traffic_history_post(
            &mk_req(
                "/api/traffic/history",
                "",
                r#"{"action":"set_config","flush_interval_sec":10}"#,
            ),
            Some(&dir),
            &board,
            "req-1",
        );
        assert_eq!(bad_cfg.status, 400);

        // Valid set_config persisted
        let ok_cfg = handle_traffic_history_post(
            &mk_req(
                "/api/traffic/history",
                "",
                r#"{"action":"set_config","flush_interval_sec":1800}"#,
            ),
            Some(&dir),
            &board,
            "req-2",
        );
        assert_eq!(ok_cfg.status, 200);
        assert!(String::from_utf8(ok_cfg.body)
            .unwrap()
            .contains("\"flush_interval_sec\":1800"));

        // CSV export has UTF-8 BOM, header, Content-Disposition, and neutralizes formula injection
        let csv_resp =
            handle_traffic_history_export(&mk_req("/api/traffic/history/export", "format=csv", ""), Some(&dir));
        assert_eq!(csv_resp.status, 200);
        assert!(csv_resp.body.starts_with(&[0xEF, 0xBB, 0xBF]));
        let csv_str = String::from_utf8(csv_resp.body).unwrap();
        assert!(csv_str.contains("type,id,name,ip,rx_bytes,tx_bytes,total_bytes\n"));
        assert!(csv_str.contains("'=EvilHost"));
        assert!(csv_resp
            .extra_headers
            .iter()
            .any(|(k, v)| k == "Content-Disposition" && v.contains("ferro-traffic-stats.csv")));

        // JSON export includes hourly/daily/monthly arrays and Attachment header
        let json_resp =
            handle_traffic_history_export(&mk_req("/api/traffic/history/export", "format=json", ""), Some(&dir));
        assert_eq!(json_resp.status, 200);
        let j_str = String::from_utf8(json_resp.body).unwrap();
        assert!(j_str.contains("\"hourly\":["));
        assert!(j_str.contains("\"daily\":["));
        assert!(j_str.contains("\"monthly\":["));
        assert!(json_resp
            .extra_headers
            .iter()
            .any(|(k, v)| k == "Content-Disposition" && v.contains("ferro-traffic-stats.json")));

        // Clear resets counters AND subsequent sample of unchanged conntrack must NOT resurrect old bytes!
        let clr = handle_traffic_history_post(
            &mk_req("/api/traffic/history", "", r#"{"action":"clear"}"#),
            Some(&dir),
            &board,
            "req-3",
        );
        assert_eq!(clr.status, 200);
        let clr_body = String::from_utf8(clr.body).unwrap();
        assert!(clr_body.contains("\"total_rx_bytes\":0"));
        assert!(clr_body.contains("\"client_count\":0"));

        sample_tick(Some(&dir));
        let after_clr =
            handle_traffic_history_get(&mk_req("/api/traffic/history", "range=24h", ""), Some(&dir), &board);
        let after_clr_s = String::from_utf8(after_clr.body).unwrap();
        assert!(
            after_clr_s.contains("\"client_count\":0"),
            "unchanged pre-clear flow must NOT rebound into cleared leaderboard: {after_clr_s}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn range_summaries_cross_day_buckets_lan_exclusion_and_ipv6_conntrack() {
        let dir = mk_temp_sysroot("p1_fixes");
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/dhcp.leases"),
            "1800000000 aa:bb:cc:dd:ee:01 192.168.10.20 PC *\n\
             1800000000 aa:bb:cc:dd:ee:02 192.168.10.30 NAS *\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/ip6.neigh"),
            "2001:db8:10::20 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE\n",
        )
        .unwrap();

        let mut eng = TrafficEngine::default();
        eng.ensure_loaded(Some(&dir));
        let tz = 8 * 3600;

        // 1. Cross-day bucket collision check: Day 1 14:00 vs Day 3 14:00 share label "14:00"
        //    but have distinct `ts`, so Day 3 MUST NOT merge into Day 1!
        let day1_14 = civil_to_unix_midnight(2026, 3, 1, tz) + 14 * 3600;
        let day3_14 = civil_to_unix_midnight(2026, 3, 3, tz) + 14 * 3600;
        let day15_14 = civil_to_unix_midnight(2026, 3, 15, tz) + 14 * 3600;
        eng.add_to_rings(day1_14, tz, 500_000, 100_000, 9_000_000, 3_000_000);
        eng.add_to_rings(day3_14, tz, 200_000, 50_000, 2_000_000, 500_000);
        eng.add_to_rings(day15_14, tz, 100_000, 20_000, 1_000_000, 250_000);
        assert_eq!(eng.hourly.len(), 3, "same HH:00 on different days must NOT collide!");
        assert_eq!(eng.hourly[0].rx_bytes, 500_000);
        assert_eq!(eng.hourly[1].rx_bytes, 200_000);
        assert_eq!(eng.hourly[2].rx_bytes, 100_000);

        // 2. Range-accurate summary totals & peaks! Query at day15_14 + 60:
        //    - 24h sees ONLY day15_14 (100k RX, peak 1M bps)
        //    - 7d sees ONLY day15_14 (day3 is 12 days earlier)
        //    - 30d sees all 3 days (800k RX, peak 9M bps)
        let j24 = eng.render_history_json("24h", day15_14 + 60, tz, None, None);
        assert!(j24.contains("\"total_rx_bytes\":100000"), "24h total: {j24}");
        assert!(j24.contains("\"peak_rx_bps\":1000000"), "24h peak: {j24}");
        let j30 = eng.render_history_json("30d", day15_14 + 60, tz, None, None);
        assert!(j30.contains("\"total_rx_bytes\":800000"), "30d total: {j30}");
        assert!(j30.contains("\"peak_rx_bps\":9000000"), "30d peak: {j30}");

        // 3. Conntrack: exclude LAN-to-LAN (PC<->NAS & PC<->router), count IPv4 WAN + IPv6 WAN!
        // First pass baselines existing flows
        fs::write(dir.join("proc/net/nf_conntrack"), "").unwrap();
        eng.sample_clients(Some(&dir), day15_14 + 60);

        // Second pass introduces 4 new flows:
        // - PC -> NAS (LAN-to-LAN, 192.168.10.20 -> 192.168.10.30): MUST be excluded!
        // - PC -> Router (LAN-to-router, 192.168.10.20 -> 192.168.10.1): MUST be excluded!
        // - PC -> 1.1.1.1 (IPv4 WAN): +10_000 RX, +1_000 TX
        // - PC IPv6 -> 2606:4700:4700::1111 (IPv6 WAN): +40_000 RX, +4_000 TX
        let ct = "\
ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.20 dst=192.168.10.30 sport=50000 dport=445 packets=100 bytes=999999 src=192.168.10.30 dst=192.168.10.20 sport=445 dport=50000 packets=100 bytes=999999 [ASSURED]\n\
ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.20 dst=192.168.10.1 sport=50001 dport=80 packets=10 bytes=88888 src=192.168.10.1 dst=192.168.10.20 sport=80 dport=50001 packets=10 bytes=88888 [ASSURED]\n\
ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.20 dst=1.1.1.1 sport=51000 dport=443 packets=5 bytes=1000 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51000 packets=20 bytes=10000 [ASSURED]\n\
ipv6 10 tcp 6 59 ESTABLISHED src=2001:db8:10::20 dst=2606:4700:4700::1111 sport=52000 dport=443 packets=5 bytes=4000 src=2606:4700:4700::1111 dst=2001:db8:10::20 sport=443 dport=52000 packets=20 bytes=40000 [ASSURED]\n";
        fs::write(dir.join("proc/net/nf_conntrack"), ct).unwrap();
        eng.sample_clients(Some(&dir), day15_14 + 70);

        let pc = eng.clients.get("aa:bb:cc:dd:ee:01").expect("PC tracked");
        assert_eq!(pc.rx_bytes, 50_000, "IPv4 + IPv6 WAN RX combined, LAN excluded");
        assert_eq!(pc.tx_bytes, 5_000, "IPv4 + IPv6 WAN TX combined, LAN excluded");
        assert!(
            eng.clients.get("aa:bb:cc:dd:ee:02").is_none(),
            "NAS with only LAN-to-LAN traffic must NOT appear in WAN leaderboard"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_caps_hold_24_hourly_31_daily_12_monthly_and_top_64_clients() {
        let mut eng = TrafficEngine::default();
        let tz = 8 * 3600;
        let base = 1_700_000_000u64;
        for h in 0..40u64 {
            eng.add_to_rings(base + h * 3600, tz, 100, 50, 1000, 500);
        }
        assert_eq!(eng.hourly.len(), HOURLY_RING_CAP);
        for d in 0..45u64 {
            eng.add_to_rings(base + d * 86_400, tz, 200, 100, 2000, 1000);
        }
        assert_eq!(eng.daily.len(), DAILY_RING_CAP);
        for m in 0..18u64 {
            eng.add_to_rings(base + m * 32 * 86_400, tz, 300, 150, 3000, 1500);
        }
        assert_eq!(eng.monthly.len(), MONTHLY_RING_CAP);

        for i in 0..80u8 {
            let mac = format!("02:00:00:00:00:{i:02x}");
            eng.clients.insert(
                mac.clone(),
                ClientStat {
                    mac,
                    ip: format!("192.168.10.{}", i + 10),
                    hostname: format!("host-{i}"),
                    rx_bytes: (i as u64) * 1000,
                    tx_bytes: 100,
                    last_seen: base,
                },
            );
        }
        let top = eng.ranked_clients();
        assert_eq!(top.len(), MAX_CLIENTS_RETURNED);
        assert_eq!(top[0].hostname, "host-79");
    }

    #[test]
    fn flowtable_offload_deltas_wan_vlan_dedup_dnat_reply_and_monotonic_flush() {
        let dir = mk_temp_sysroot("ft_wan_dnat");
        fs::write(
            dir.join("tmp/dhcp.leases"),
            "1800000000 aa:bb:cc:dd:ee:01 192.168.10.50 Server *\n",
        )
        .unwrap();

        // 1. select_primary_wan_delta: never double-count parent+VLAN, sum multi-WAN
        assert_eq!(
            select_primary_wan_delta(&[
                ("pon".to_string(), 1000, 500, 8000, 4000),
                ("pon.41".to_string(), 1000, 500, 8000, 4000),
            ]),
            (1000, 500, 8000, 4000)
        );
        assert_eq!(
            select_primary_wan_delta(&[
                ("wan".to_string(), 1000, 500, 8000, 4000),
                ("wan.10".to_string(), 1000, 500, 8000, 4000),
            ]),
            (1000, 500, 8000, 4000)
        );
        assert_eq!(
            select_primary_wan_delta(&[
                ("pppoe-wan".to_string(), 1000, 400, 8000, 3200),
                ("wan".to_string(), 1000, 400, 8000, 3200),
                ("wan2".to_string(), 500, 200, 4000, 1600),
                ("pon.41".to_string(), 1000, 400, 8000, 3200),
            ]),
            (1500, 600, 12000, 4800)
        );

        // 2. /proc/net/nf_flowtable_clients ignores record=ip, baselines record=mac, counts deltas
        fs::write(
            dir.join("proc/net/nf_flowtable_clients"),
            "version=2 source=flowtable\n\
             client_ifindex=3 client_ip=192.168.10.50 client_mac=aa:bb:cc:dd:ee:01 upload_bytes_per_sec=0 download_bytes_per_sec=0 total_upload_bytes=1000 total_download_bytes=5000 connections=1 hw_connections=1 sw_connections=0 hw_full_connections=1 hw_partial_connections=0 record=ip\n\
             client_mac=aa:bb:cc:dd:ee:01 upload_bytes_per_sec=0 download_bytes_per_sec=0 total_upload_bytes=1000 total_download_bytes=5000 connections=1 hw_connections=1 sw_connections=0 hw_full_connections=1 hw_partial_connections=0 record=mac\n",
        )
        .unwrap();
        // Also test IPv4 DNAT/DMZ inbound conntrack attribution via reply tuple
        fs::write(dir.join("proc/net/nf_conntrack"), "").unwrap();

        let mut eng = TrafficEngine::default();
        eng.ensure_loaded(Some(&dir));
        eng.sample_at(Some(&dir), 1_700_000_000, 10_000);
        // First pass baselines -> 0 bytes attributed
        assert!(eng.clients.is_empty());

        fs::write(
            dir.join("proc/net/nf_flowtable_clients"),
            "version=2 source=flowtable\n\
             client_ifindex=3 client_ip=192.168.10.50 client_mac=aa:bb:cc:dd:ee:01 upload_bytes_per_sec=0 download_bytes_per_sec=0 total_upload_bytes=4000 total_download_bytes=25000 connections=1 hw_connections=1 sw_connections=0 hw_full_connections=1 hw_partial_connections=0 record=ip\n\
             client_mac=aa:bb:cc:dd:ee:01 upload_bytes_per_sec=0 download_bytes_per_sec=0 total_upload_bytes=4000 total_download_bytes=25000 connections=1 hw_connections=1 sw_connections=0 hw_full_connections=1 hw_partial_connections=0 record=mac\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=1.2.3.4 dst=203.0.113.2 sport=45000 dport=8080 packets=5 bytes=10000 src=192.168.10.50 dst=1.2.3.4 sport=8080 dport=45000 packets=20 bytes=2000 [ASSURED]\n",
        )
        .unwrap();

        // Simulate backward NTP wall-clock jump (1_700_000_000 -> 1_600_000_000) with monotonic advance!
        eng.flush_interval_sec = 300;
        eng.last_flush_ts = 1_700_000_000;
        eng.last_flush_mono_ms = 10_000;
        eng.sample_at(Some(&dir), 1_600_000_000, 320_000);

        let srv = eng.clients.get("aa:bb:cc:dd:ee:01").expect("client tracked");
        // flowtable: rx += 20_000, tx += 3_000; DNAT inbound: rx += 10_000 (orig), tx += 2_000 (reply)
        assert_eq!(srv.rx_bytes, 30_000);
        assert_eq!(srv.tx_bytes, 5_000);
        // Auto-flush must still have triggered based on monotonic clock despite NTP jump backward!
        assert!(dir.join("etc/ferro/traffic-stats.json").exists());
        assert!(!eng.dirty);
        assert_eq!(eng.last_flush_mono_ms, 320_000);

        // flush_on_shutdown persists dirty state
        let _ = fs::remove_file(dir.join("etc/ferro/traffic-stats.json"));
        with_engine(Some(&dir), |e| {
            e.dirty = true;
            e.clients.insert(
                "aa:bb:cc:dd:ee:01".to_string(),
                ClientStat {
                    mac: "aa:bb:cc:dd:ee:01".to_string(),
                    ip: "192.168.10.50".to_string(),
                    hostname: "Server".to_string(),
                    rx_bytes: 30_000,
                    tx_bytes: 5_000,
                    last_seen: 1_600_000_000,
                },
            );
        });
        flush_on_shutdown(Some(&dir));
        assert!(dir.join("etc/ferro/traffic-stats.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flowtable_clients_present_skips_offloaded_conntrack_no_double_count() {
        let dir = mk_temp_sysroot("ft_dedup");
        fs::write(
            dir.join("tmp/dhcp.leases"),
            "1800000000 aa:bb:cc:dd:ee:01 192.168.10.50 PC *\n",
        )
        .unwrap();

        // Case A: nf_flowtable_clients IS present -> skip [OFFLOAD] / [HW_OFFLOAD] conntrack lines,
        // keep non-offloaded conntrack lines AND nf_flowtable_clients deltas (zero double-counting).
        fs::write(
            dir.join("proc/net/nf_flowtable_clients"),
            "version=2 source=flowtable\n\
             client_mac=aa:bb:cc:dd:ee:01 total_upload_bytes=100 total_download_bytes=500 record=mac\n",
        )
        .unwrap();
        fs::write(dir.join("proc/net/nf_conntrack"), "").unwrap();

        let mut eng = TrafficEngine::default();
        eng.ensure_loaded(Some(&dir));
        eng.sample_clients(Some(&dir), 1_700_000_000);

        fs::write(
            dir.join("proc/net/nf_flowtable_clients"),
            "version=2 source=flowtable\n\
             client_mac=aa:bb:cc:dd:ee:01 total_upload_bytes=1100 total_download_bytes=5500 record=mac\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.50 dst=1.1.1.1 sport=51000 dport=443 packets=5 bytes=1000 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51000 packets=20 bytes=5000 [ASSURED] [HW_OFFLOAD]\n\
             ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.50 dst=1.1.1.2 sport=51001 dport=443 packets=5 bytes=900 src=1.1.1.2 dst=203.0.113.2 sport=443 dport=51001 packets=20 bytes=4000 [ASSURED] [OFFLOAD]\n\
             ipv4 2 udp 17 29 src=192.168.10.50 dst=8.8.8.8 sport=52000 dport=53 packets=1 bytes=200 src=8.8.8.8 dst=203.0.113.2 sport=53 dport=52000 packets=1 bytes=300\n",
        )
        .unwrap();
        eng.sample_clients(Some(&dir), 1_700_000_010);

        let pc = eng.clients.get("aa:bb:cc:dd:ee:01").expect("PC tracked");
        assert_eq!(pc.tx_bytes, 1200, "1000 ft + 200 non-offloaded ct");
        assert_eq!(pc.rx_bytes, 5300, "5000 ft + 300 non-offloaded ct");

        // Case B: nf_flowtable_clients absent -> [OFFLOAD] / [HW_OFFLOAD] conntrack lines ARE counted.
        let dir2 = mk_temp_sysroot("ft_absent");
        fs::write(
            dir2.join("tmp/dhcp.leases"),
            "1800000000 aa:bb:cc:dd:ee:01 192.168.10.50 PC *\n",
        )
        .unwrap();
        fs::write(dir2.join("proc/net/nf_conntrack"), "").unwrap();
        let mut eng2 = TrafficEngine::default();
        eng2.ensure_loaded(Some(&dir2));
        eng2.sample_clients(Some(&dir2), 1_700_000_000);
        fs::write(
            dir2.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.50 dst=1.1.1.1 sport=51000 dport=443 packets=5 bytes=1000 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51000 packets=20 bytes=5000 [ASSURED] [HW_OFFLOAD]\n",
        )
        .unwrap();
        eng2.sample_clients(Some(&dir2), 1_700_000_010);
        let pc2 = eng2.clients.get("aa:bb:cc:dd:ee:01").expect("PC tracked");
        assert_eq!(pc2.tx_bytes, 1000);
        assert_eq!(pc2.rx_bytes, 5000);
        // Dual HashMap swap+clear preserves allocated capacity across ticks (0 mmap/munmap churn).
        assert!(eng2.prev_flows.capacity() > 0);
        assert!(eng2.scratch_ip_to_client.capacity() > 0);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }
}
