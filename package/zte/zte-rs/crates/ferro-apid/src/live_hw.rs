// SPDX-License-Identifier: GPL-2.0-only
//! Real-hardware live telemetry collectors for `ferro-apid` (zero external crates).
//!
//! All collectors are strictly gated on `sysroot.is_none()` so isolated unit tests
//! using synthetic sysroots remain 100% deterministic, while real ZX279133 hardware
//! reads ground-truth telemetry from `ubus call zte.pon home`, `zte-ponctl`,
//! `zte-npu-status`, `zte-wifi7`, `zwrt-olt`, `zte-lowlat`, `iwinfo`, `hostapd`,
//! and `ip neigh` / `ip addr` with short TTL caching.

use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

struct TtlCache<T> {
    fetched_ms: u64,
    value: Option<T>,
}

impl<T> TtlCache<T> {
    fn new() -> Self {
        Self {
            fetched_ms: 0,
            value: None,
        }
    }
}

/// Execute an external command with a hard wall-clock deadline (`timeout_ms`), killing the
/// child process if it hangs so API worker threads can never be wedged by stuck `ubus`/`iwinfo`.
pub fn run_cmd_capture_timeout(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<(i32, String, String), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {program}: {e}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(4096);
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.take(512 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(1024);
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.take(128 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = monotonic_ms().saturating_add(timeout_ms.max(100));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if monotonic_ms() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(12));
            }
            Err(e) => return Err(format!("wait {program}: {e}")),
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    if timed_out {
        return Err(format!("{program} timed out after {timeout_ms}ms"));
    }
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    Ok((code, stdout, stderr))
}

fn run_cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let (code, stdout, _) = run_cmd_capture_timeout(program, args, 3000).ok()?;
    if code != 0 {
        return None;
    }
    let s = stdout.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// True ONLY when running on a real OpenWrt router (`sysroot.is_none()` and not a temp test dir).
pub fn is_live_openwrt(tx_state_dir: &Path) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    if !Path::new("/etc/openwrt_release").exists() {
        return false;
    }
    let s = tx_state_dir.to_string_lossy();
    !s.starts_with("/tmp/") && !s.contains("test")
}

/// Check real OpenWrt boot-autostart status by inspecting `/etc/rc.d/S*<name>` symlinks.
pub fn check_init_enabled(sysroot: Option<&Path>, name: &str) -> bool {
    let rc_dir = match sysroot {
        Some(r) => r.join("etc/rc.d"),
        None => std::path::PathBuf::from("/etc/rc.d"),
    };
    let Ok(entries) = std::fs::read_dir(&rc_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.starts_with('S') && fname.len() > 3 && &fname[3..] == name {
            return true;
        }
    }
    false
}

fn cached_string(
    cell: &'static OnceLock<Mutex<TtlCache<String>>>,
    ttl_ms: u64,
    fetcher: fn() -> Option<String>,
) -> Option<String> {
    let mtx = cell.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if g.value.is_some() && now.saturating_sub(g.fetched_ms) < ttl_ms {
            return g.value.clone();
        }
    }
    let fresh = fetcher();
    let mut g = mtx.lock().unwrap();
    let now2 = monotonic_ms();
    if fresh.is_some() {
        g.fetched_ms = now2;
        g.value = fresh.clone();
        return fresh;
    }
    // Never mark a failed fetch as fresh: serve stale cache only inside 3x TTL grace window.
    if g.value.is_some() && now2.saturating_sub(g.fetched_ms) < ttl_ms.saturating_mul(3) {
        return g.value.clone();
    }
    g.value = None;
    None
}

fn is_valid_json_obj(s: &str) -> bool {
    let t = s.trim();
    t.starts_with('{') && t.ends_with('}')
}

/// Fast (~5 ms) native `ubus call zte.pon home` JSON snapshot (CPU, mem, 4-ch thermal,
/// PON O5+DDM, WAN bps/rtt, NPU, WOE, 6 physical ports, wired/wireless clients).
pub fn fetch_pon_home_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 2000, || {
        let s = run_cmd_stdout("ubus", &["call", "zte.pon", "home"])?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Live `zte-npu-status` JSON (WOE bands/channels/ap_state/hw_free, NPU offload/zcam/10G, system).
pub fn fetch_npu_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 3000, || {
        let s = run_cmd_stdout("/usr/sbin/zte-npu-status", &[])?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Live `zte-wifi7 status` JSON (MLO supported/configured/active/links/ssid).
pub fn fetch_wifi7_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 4000, || {
        let s = run_cmd_stdout("/usr/sbin/zte-wifi7", &["status"])?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Live `zte-lowlat status` JSON (AQL effective mode, active game flows, CPU/IRQ isolation).
pub fn fetch_lowlat_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 3000, || {
        let s = run_cmd_stdout("/usr/sbin/zte-lowlat", &["status"])?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Live `zwrt-olt status` JSON (FTTR OLT UX3326S optical DDM & ONU registry).
pub fn fetch_fttr_olt_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 3000, || {
        let s = run_cmd_stdout("/usr/sbin/zwrt-olt", &["status"])?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Parsed ground-truth PON status from `/usr/sbin/zte-ponctl status`.
#[derive(Clone, Debug, Default)]
pub struct LivePonDetail {
    pub mode: String,
    pub o_state: String,
    pub o_state_label: String,
    pub tx_laser: Option<bool>,
    pub los: Option<bool>,
    pub pll_lock: Option<bool>,
    pub cdr_lock: Option<bool>,
    pub sync_lock: Option<bool>,
    pub onu_id: Option<u64>,
    pub eqd: Option<u64>,
    pub active_sn: String,
    pub active_loid: String,
    pub auth_status: String,
    pub bosa_model: String,
    pub rx_dbm: Option<f64>,
    pub tx_dbm: Option<f64>,
    pub bias_ma: Option<f64>,
    pub temp_c: Option<f64>,
    pub voltage_v: Option<f64>,
    pub pon_mac: String,
    pub pon_rx_pkts: Option<u64>,
    pub pon_tx_pkts: Option<u64>,
    pub daemon_status_json: Option<String>,
    pub daemon_datapath_json: Option<String>,
}

fn parse_after_token_f64(line: &str, key: &str) -> Option<f64> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let tok = rest.split_ascii_whitespace().next()?;
    tok.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .parse::<f64>()
        .ok()
}

fn parse_after_token_u64(line: &str, key: &str) -> Option<u64> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let tok = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    tok.parse::<u64>().ok()
}

pub fn parse_ponctl_output(raw: &str) -> LivePonDetail {
    let mut out = LivePonDetail::default();
    for line in raw.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("PON Mode / State") {
            if let Some((_, val)) = rest.split_once(':') {
                let v = val.trim();
                if let Some((m, st)) = v.split_once("->") {
                    out.mode = m.trim().to_string();
                    let st_clean = st.trim();
                    let label = st_clean
                        .split(" (init=")
                        .next()
                        .unwrap_or(st_clean)
                        .trim();
                    out.o_state_label = label.to_string();
                    out.o_state = label
                        .split_ascii_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string();
                }
                if let Some(tl) = parse_after_token_u64(v, "tx_laser=") {
                    out.tx_laser = Some(tl != 0);
                }
            }
        } else if let Some(rest) = l.strip_prefix("Signal / SerDes") {
            if let Some(v) = parse_after_token_u64(rest, "LOS=") {
                out.los = Some(v != 0);
            }
            if let Some(v) = parse_after_token_u64(rest, "PLL=") {
                out.pll_lock = Some(v != 0);
            }
            if let Some(v) = parse_after_token_u64(rest, "CDR=") {
                out.cdr_lock = Some(v != 0);
            }
            if let Some(v) = parse_after_token_u64(rest, "SYNC=") {
                out.sync_lock = Some(v != 0);
            }
        } else if let Some(rest) = l.strip_prefix("ONU-ID / EqD") {
            if let Some((_, val)) = rest.split_once(':') {
                let mut parts = val.split('/');
                if let Some(p0) = parts.next() {
                    out.onu_id = p0
                        .trim()
                        .split_ascii_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok());
                }
                if let Some(p1) = parts.next() {
                    out.eqd = p1
                        .trim()
                        .split_ascii_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok());
                }
            }
        } else if let Some(rest) = l.strip_prefix("Active SN / LOID") {
            if let Some((_, val)) = rest.split_once(':') {
                let mut parts = val.split('/');
                if let Some(p0) = parts.next() {
                    out.active_sn = p0.trim().to_string();
                }
                if let Some(p1) = parts.next() {
                    let p1 = p1.trim();
                    out.active_loid = p1
                        .split_ascii_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if let Some(idx) = p1.find("auth=") {
                        let a = &p1[idx + 5..];
                        out.auth_status = a
                            .trim_end_matches(')')
                            .split(|c: char| c == ')' || c.is_ascii_whitespace())
                            .next()
                            .unwrap_or("")
                            .to_string();
                    }
                }
            }
        } else if l.starts_with("Optical ") {
            if let Some((head, val)) = l.split_once(':') {
                out.bosa_model = head
                    .trim_start_matches("Optical")
                    .trim()
                    .to_string();
                out.rx_dbm = parse_after_token_f64(val, "RX=");
                out.tx_dbm = parse_after_token_f64(val, "TX=");
                out.bias_ma = parse_after_token_f64(val, "Bias=");
                out.temp_c = parse_after_token_f64(val, "Temp=");
                out.voltage_v = parse_after_token_f64(val, "Vcc=");
            }
        } else if let Some(rest) = l.strip_prefix("Datapath / Netdevs") {
            if let Some(idx) = rest.find("mac=") {
                let m = &rest[idx + 4..];
                out.pon_mac = m
                    .split(|c: char| c == ',' || c == ')' || c.is_ascii_whitespace())
                    .next()
                    .unwrap_or("")
                    .to_string();
            }
            out.pon_rx_pkts = parse_after_token_u64(rest, "rx=");
            out.pon_tx_pkts = parse_after_token_u64(rest, "tx=");
        } else if let Some(rest) = l.strip_prefix("Daemon Status") {
            if let Some((_, val)) = rest.split_once(':') {
                let j = val.trim();
                if is_valid_json_obj(j) {
                    out.daemon_status_json = Some(j.to_string());
                }
            }
        } else if let Some(rest) = l.strip_prefix("Daemon Datapath") {
            if let Some((_, val)) = rest.split_once(':') {
                let j = val.trim();
                if is_valid_json_obj(j) {
                    out.daemon_datapath_json = Some(j.to_string());
                }
            }
        }
    }
    out
}

pub fn fetch_pon_detail(sysroot: Option<&Path>) -> Option<LivePonDetail> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<LivePonDetail>>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if g.value.is_some() && now.saturating_sub(g.fetched_ms) < 2000 {
            return g.value.clone();
        }
    }
    let raw = run_cmd_stdout("/usr/sbin/zte-ponctl", &["status"])?;
    let parsed = parse_ponctl_output(&raw);
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(parsed.clone());
    Some(parsed)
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

fn extract_u64_field(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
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

/// Live per-client Wi-Fi telemetry merged from `iwinfo assoclist`, `hostapd get_clients`,
/// and `ubus call zte.pon home` clients list.
#[derive(Clone, Debug, Default)]
pub struct WifiClientInfo {
    pub is_wireless: bool,
    pub ifname: String,
    pub signal_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub snr: Option<i32>,
    pub rx_rate_mbps: Option<f64>,
    pub tx_rate_mbps: Option<f64>,
    pub wifi_standard: String,
    pub mld_sta: bool,
}

fn parse_iwinfo_rate(line: &str) -> (Option<f64>, Option<&'static str>) {
    // e.g. "RX: 1200.9 MBit/s, HE-MCS 11, 80MHz, HE-NSS 2"
    let rate = line
        .split_once(':')
        .and_then(|(_, r)| r.trim().split_ascii_whitespace().next())
        .and_then(|n| n.parse::<f64>().ok());
    let std = if line.contains("EHT-") {
        Some("Wi-Fi 7")
    } else if line.contains("HE-") {
        Some("Wi-Fi 6")
    } else if line.contains("VHT-") {
        Some("Wi-Fi 5")
    } else if line.contains("MCS ") {
        Some("Wi-Fi 4")
    } else {
        None
    };
    (rate, std)
}

fn collect_wifi_clients_uncached() -> BTreeMap<String, WifiClientInfo> {
    let mut map: BTreeMap<String, WifiClientInfo> = BTreeMap::new();

    // 1. Seed wireless MACs from cached `ubus call zte.pon home` (avoid redundant subprocess fork)
    if let Some(home) = fetch_pon_home_json(None) {
        if let Some(c_idx) = home.find("\"clients\"") {
            let slice = &home[c_idx..];
            let mut pos = 0usize;
            while let Some(m_idx) = slice[pos..].find("\"mac\"") {
                let start = pos + m_idx;
                let end = slice[start..].find('}').map(|e| start + e + 1).unwrap_or(slice.len());
                let obj = &slice[start..end];
                if let Some(mac) = crate::http::extract_json_string(obj, "mac") {
                    let kind = crate::http::extract_json_string(obj, "kind").unwrap_or_default();
                    if kind == "wireless" {
                        let key = mac.to_ascii_lowercase();
                        map.entry(key).or_insert_with(|| WifiClientInfo {
                            is_wireless: true,
                            ifname: "zte-mld0".to_string(),
                            ..Default::default()
                        });
                    }
                }
                pos = end;
            }
        }
    }

    // 2. Query active wireless AP interfaces via `iwinfo` (RSSI, SNR, RX/TX Mbps, EHT/HE/VHT)
    let mut ifaces: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let wireless_dir = ent.path().join("wireless");
            let phy80211_dir = ent.path().join("phy80211");
            if wireless_dir.exists() || phy80211_dir.exists() || name.starts_with("zte-mld") {
                ifaces.push(name);
            }
        }
    }
    if ifaces.is_empty() {
        ifaces.push("zte-mld0".to_string());
    }

    for ifn in &ifaces {
        let Some(raw) = run_cmd_stdout("iwinfo", &[ifn, "assoclist"]) else {
            continue;
        };
        let mut cur_mac: Option<String> = None;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                cur_mac = None;
                continue;
            }
            if !line.starts_with('\t') && !line.starts_with(' ') {
                let toks: Vec<&str> = trimmed.split_ascii_whitespace().collect();
                if let Some(mac_tok) = toks.first() {
                    if mac_tok.len() == 17 && mac_tok.matches(':').count() == 5 {
                        let key = mac_tok.to_ascii_lowercase();
                        let entry = map.entry(key.clone()).or_default();
                        entry.is_wireless = true;
                        entry.ifname = ifn.clone();
                        // e.g. "32:5A:17:4A:A1:6A  -43 dBm / -100 dBm (SNR 57)"
                        if let Some(sig) = toks.get(1).and_then(|s| s.parse::<i32>().ok()) {
                            entry.signal_dbm = Some(sig);
                        }
                        if let Some(slash) = toks.iter().position(|&t| t == "/") {
                            if let Some(noise) = toks.get(slash + 1).and_then(|s| s.parse::<i32>().ok()) {
                                entry.noise_dbm = Some(noise);
                            }
                        }
                        if let Some(snr_idx) = trimmed.find("(SNR ") {
                            let s = &trimmed[snr_idx + 5..];
                            entry.snr = s
                                .split(|c: char| !c.is_ascii_digit() && c != '-')
                                .next()
                                .and_then(|v| v.parse::<i32>().ok());
                        }
                        cur_mac = Some(key);
                    }
                }
            } else if let Some(ref key) = cur_mac {
                if let Some(entry) = map.get_mut(key) {
                    if trimmed.starts_with("RX:") {
                        let (rate, std) = parse_iwinfo_rate(trimmed);
                        if rate.is_some() {
                            entry.rx_rate_mbps = rate;
                        }
                        if let Some(s) = std {
                            entry.wifi_standard = s.to_string();
                        }
                    } else if trimmed.starts_with("TX:") {
                        let (rate, std) = parse_iwinfo_rate(trimmed);
                        if rate.is_some() {
                            entry.tx_rate_mbps = rate;
                        }
                        if entry.wifi_standard.is_empty() {
                            if let Some(s) = std {
                                entry.wifi_standard = s.to_string();
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Query `ubus call hostapd.<ifname> get_clients` for MLD STA flag & link presence
    if let Some(list_raw) = run_cmd_stdout("ubus", &["list"]) {
        for obj in list_raw.lines().map(|l| l.trim()).filter(|l| l.starts_with("hostapd.")) {
            let Some(json) = run_cmd_stdout("ubus", &["call", obj, "get_clients"]) else {
                continue;
            };
            let Some(c_idx) = json.find("\"clients\"") else {
                continue;
            };
            let slice = &json[c_idx..];
            // Scan MAC keys `"xx:xx:xx:xx:xx:xx": { ... }`
            let bytes = slice.as_bytes();
            let mut i = 0usize;
            while i + 20 < bytes.len() {
                if bytes[i] == b'"' && bytes[i + 18] == b'"' {
                    let cand = &slice[i + 1..i + 18];
                    if cand.matches(':').count() == 5
                        && cand.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
                    {
                        let key = cand.to_ascii_lowercase();
                        let block_end = (i + 700).min(slice.len());
                        let block = &slice[i..block_end];
                        let next_mac_rel = block[20..].find("\": {");
                        let sub = match next_mac_rel {
                            Some(rel) => &block[..20 + rel],
                            None => block,
                        };
                        let entry = map.entry(key).or_default();
                        entry.is_wireless = true;
                        if entry.ifname.is_empty() {
                            entry.ifname = obj.trim_start_matches("hostapd.").to_string();
                        }
                        if sub.contains("\"mld_sta\": true") || sub.contains("\"mld_sta\":true") {
                            entry.mld_sta = true;
                            if entry.wifi_standard.is_empty() {
                                entry.wifi_standard = "Wi-Fi 7 MLO".to_string();
                            } else if !entry.wifi_standard.contains("MLO") {
                                entry.wifi_standard = format!("{} MLO", entry.wifi_standard);
                            }
                        } else if entry.wifi_standard.is_empty() {
                            if sub.contains("\"he\": true") || sub.contains("\"he\":true") {
                                entry.wifi_standard = "Wi-Fi 6".to_string();
                            } else if sub.contains("\"vht\": true") || sub.contains("\"vht\":true") {
                                entry.wifi_standard = "Wi-Fi 5".to_string();
                            } else if sub.contains("\"ht\": true") || sub.contains("\"ht\":true") {
                                entry.wifi_standard = "Wi-Fi 4".to_string();
                            }
                        }
                        i += 19;
                        continue;
                    }
                }
                i += 1;
            }
        }
    }

    map
}

pub fn fetch_wifi_clients_map(sysroot: Option<&Path>) -> BTreeMap<String, WifiClientInfo> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    static CACHE: OnceLock<Mutex<TtlCache<BTreeMap<String, WifiClientInfo>>>> = OnceLock::new();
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
    let fresh = collect_wifi_clients_uncached();
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(fresh.clone());
    fresh
}

/// Live ARP/NDP neighbor entry from `ip neigh show`.
#[derive(Clone, Debug)]
pub struct LiveNeighbor {
    pub ip: String,
    pub device: String,
    pub mac: String,
    pub state: String,
    pub family: &'static str,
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
    let mut rows = Vec::new();
    if let Some(raw) = run_cmd_stdout("ip", &["neigh", "show"]) {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let ip = toks[0].to_string();
            let mut dev = String::new();
            let mut mac = String::new();
            let mut i = 1usize;
            while i < toks.len() {
                if toks[i] == "dev" && i + 1 < toks.len() {
                    dev = toks[i + 1].to_string();
                    i += 2;
                    continue;
                }
                if toks[i] == "lladdr" && i + 1 < toks.len() {
                    mac = toks[i + 1].to_ascii_lowercase();
                    i += 2;
                    continue;
                }
                i += 1;
            }
            let state = toks.last().copied().unwrap_or("").to_string();
            if mac.is_empty() || state == "FAILED" {
                continue;
            }
            let family = if ip.contains(':') { "ipv6" } else { "ipv4" };
            rows.push(LiveNeighbor {
                ip,
                device: dev,
                mac,
                state,
                family,
            });
        }
    }
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(rows.clone());
    rows
}

/// Live interface addressing & gateway map keyed by kernel netdev name.
#[derive(Clone, Debug, Default)]
pub struct LiveIfaceAddr {
    pub ipv4: String,
    pub ipv6: String,
    pub gateway: String,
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
    let mut map: BTreeMap<String, LiveIfaceAddr> = BTreeMap::new();
    if let Some(raw) = run_cmd_stdout("ip", &["-o", "addr", "show"]) {
        for line in raw.lines() {
            // "14: pppoe-wan    inet 100.110.136.108 peer 100.110.0.1/32 scope global pppoe-wan"
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let dev = toks[1].split('@').next().unwrap_or(toks[1]).to_string();
            let fam = toks[2];
            let addr = toks[3].to_string();
            let entry = map.entry(dev).or_default();
            if fam == "inet" && entry.ipv4.is_empty() {
                entry.ipv4 = addr;
                if let Some(p_idx) = toks.iter().position(|&t| t == "peer") {
                    if let Some(gw) = toks.get(p_idx + 1) {
                        entry.gateway = gw.split('/').next().unwrap_or(gw).to_string();
                    }
                }
            } else if fam == "inet6" && !addr.starts_with("fe80:") && entry.ipv6.is_empty() {
                entry.ipv6 = addr;
            }
        }
    }
    if let Some(raw) = run_cmd_stdout("ip", &["route", "show", "default"]) {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            let gw = toks.iter().position(|&t| t == "via").and_then(|i| toks.get(i + 1));
            let dev = toks.iter().position(|&t| t == "dev").and_then(|i| toks.get(i + 1));
            if let (Some(g), Some(d)) = (gw, dev) {
                let entry = map.entry((*d).to_string()).or_default();
                if entry.gateway.is_empty() {
                    entry.gateway = (*g).to_string();
                }
            }
        }
    }
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(map.clone());
    map
}

/// Live `sqm-npu-ctl status` JSON (42+ real SNI/DPI app hits, 8-queue byte/pkt counters,
/// effective UL/DL bandwidth, autorate RTT/load).
pub fn fetch_sqm_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 2500, || {
        let s = run_cmd_stdout("/usr/sbin/sqm-npu-ctl", &["status"])?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Pure sysfs 1 Hz WAN throughput ring buffer (90 seconds, zero forks, zero NAND writes).
struct WanHistoryRing {
    last_dev: String,
    last_ms: u64,
    last_rx: u64,
    last_tx: u64,
    samples: VecDeque<(u64, u64, u64)>, // (ts_sec, rx_bytes_per_sec, tx_bytes_per_sec)
}

fn read_netdev_bytes(dev: &str) -> Option<(u64, u64)> {
    let rx = std::fs::read_to_string(format!("/sys/class/net/{dev}/statistics/rx_bytes"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let tx = std::fs::read_to_string(format!("/sys/class/net/{dev}/statistics/tx_bytes"))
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

/// Sample one 1 Hz WAN throughput point directly from `/sys/class/net/{pppoe-wan,pon}/statistics`.
pub fn sample_wan_throughput_tick(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let (dev, rx, tx) = if let Some((r, t)) = read_netdev_bytes("pppoe-wan") {
        ("pppoe-wan", r, t)
    } else if let Some((r, t)) = read_netdev_bytes("pon") {
        ("pon", r, t)
    } else {
        return;
    };
    let now_ms = monotonic_ms();
    let ts = realtime_sec();
    let mut g = wan_ring().lock().unwrap();
    if g.last_dev == dev && g.last_ms > 0 && now_ms > g.last_ms {
        let dt_ms = now_ms - g.last_ms;
        if dt_ms >= 250 {
            // Store bits per second (bytes * 8000 / dt_ms) to match ubus zte.pon home wan.rx_bps/tx_bps!
            let rx_bps = rx.saturating_sub(g.last_rx).saturating_mul(8000) / dt_ms;
            let tx_bps = tx.saturating_sub(g.last_tx).saturating_mul(8000) / dt_ms;
            if g.samples.len() >= 90 {
                g.samples.pop_front();
            }
            g.samples.push_back((ts, rx_bps, tx_bps));
        }
    }
    g.last_dev = dev.to_string();
    g.last_ms = now_ms;
    g.last_rx = rx;
    g.last_tx = tx;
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
    let (code, text, _) = run_cmd_capture_timeout("ping", &["-c", "1", "-W", "1", target], 1800).ok()?;
    if code != 0 {
        return None;
    }
    let idx = text.find("time=")?;
    let rest = &text[idx + 5..];
    let tok = rest.split_ascii_whitespace().next()?;
    tok.trim_end_matches("ms").parse::<f64>().ok()
}

/// Parallel 4-target latency radar (cached 12s, completes in < 300ms when healthy).
pub fn fetch_latency_radar_json(sysroot: Option<&Path>) -> String {
    if sysroot.is_some() {
        return "{\"targets\":[]}".to_string();
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 12_000, || {
        let addrs = fetch_live_iface_addrs(None);
        let wan_gw = addrs
            .get("pppoe-wan")
            .map(|a| a.gateway.clone())
            .filter(|g| !g.is_empty());
        let has_xfrm = std::path::Path::new("/sys/class/net/xfrm0").exists();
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

/// Apply real OpenWrt UCI commands (`uci set ...`, `uci commit <pkg>`) and optional reload
/// strictly when running on real hardware (`sysroot.is_none()`).
pub fn apply_uci_live(
    sysroot: Option<&Path>,
    pkg: &str,
    sets: &[(&str, String)],
    reload_args: Option<(&str, &[&str])>,
) -> Result<(), String> {
    if sysroot.is_some() {
        return Ok(());
    }
    for (key, val) in sets {
        let arg = format!("{key}={val}");
        let status = Command::new("uci")
            .args(["set", &arg])
            .status()
            .map_err(|e| format!("uci set {key}: {e}"))?;
        if !status.success() {
            return Err(format!("uci set {key} exited non-zero"));
        }
    }
    let commit = Command::new("uci")
        .args(["commit", pkg])
        .status()
        .map_err(|e| format!("uci commit {pkg}: {e}"))?;
    if !commit.success() {
        return Err(format!("uci commit {pkg} failed"));
    }
    if let Some((prog, args)) = reload_args {
        let _ = Command::new(prog).args(args).spawn();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_real_ponctl_output_extracts_o5_ddm_and_omci() {
        let sample = r#"=== ZTE ZX279133 Native PON Status (ABI v2) ===
Model / Factory SN : ZTE ZXEN G100S-17N3 (V3.0) / 3E862006B6FA5724
PON Mode / State   : xgpon -> O5 (Operation) (init=1, tx_laser=1)
Signal / SerDes    : LOS=0 OPSD=N/A PLL=1 CDR=1 SYNC=1 (oem-xgpon)
ONU-ID / EqD       : 5 (0x5) / 598372
Active SN / LOID   : ZTEGDB87E423 / 1000026081676784 (auth=authenticated)
Optical GN28L95    : RX=-9.02 dBm TX=2.04 dBm Bias=9.95 mA Temp=45.67 C Vcc=3.320 V (already_calibrated)
Datapath / Netdevs : service_ready=1 flows=5 | pon(up, mac=00:6b:6f:a5:72:54, carrier=1, rx=437981, tx=273190)
Daemon Status      : {"olt_vendor_id":"HWTC","vlan_ids":[41,45,43,46,1]}
Daemon Datapath    : {"service_ready":true,"count":5,"candidates":[]}
"#;
        let p = parse_ponctl_output(sample);
        assert_eq!(p.mode, "xgpon");
        assert_eq!(p.o_state, "O5");
        assert_eq!(p.o_state_label, "O5 (Operation)");
        assert_eq!(p.onu_id, Some(5));
        assert_eq!(p.eqd, Some(598372));
        assert_eq!(p.los, Some(false));
        assert_eq!(p.tx_laser, Some(true));
        assert_eq!(p.bosa_model, "GN28L95");
        assert!((p.rx_dbm.unwrap() - (-9.02)).abs() < 0.001);
        assert!((p.tx_dbm.unwrap() - 2.04).abs() < 0.001);
        assert!((p.bias_ma.unwrap() - 9.95).abs() < 0.001);
        assert!((p.temp_c.unwrap() - 45.67).abs() < 0.001);
        assert!((p.voltage_v.unwrap() - 3.320).abs() < 0.001);
        assert_eq!(p.pon_mac, "00:6b:6f:a5:72:54");
        assert!(p.daemon_status_json.unwrap().contains("HWTC"));
        assert!(p.daemon_datapath_json.unwrap().contains("\"count\":5"));
    }
}
