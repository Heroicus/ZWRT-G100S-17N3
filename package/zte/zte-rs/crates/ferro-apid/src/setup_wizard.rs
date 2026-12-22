// SPDX-License-Identifier: GPL-2.0-only
//! Guided setup audit and one-click optimal performance configurator for FerroOS 4.0.
//!
//! Exposes two public HTTP handlers for `server.rs` integration:
//! - `handle_setup_audit`    (`GET  /api/system/setup/audit`)
//! - `handle_setup_optimize` (`POST /api/system/setup/optimize`)
//!
//! Invariants:
//! - Zero external crates (pure `std`, `zte_sys::json::JsonWriter`, and `crate::*`)
//! - Strict anti-fake-green scoring: uncollected telemetry or missing UCI never scores full marks
//! - Secrets (`pppoe_pass`, `wifi_password`) are strictly validated and NEVER echoed in responses
//! - Live UCI writes and service reloads are strictly gated by
//!   `!cfg!(test) && sysroot.is_none() && crate::live_hw::is_live_openwrt(tx_state_dir)`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;
use zwrt_txcfg::write_file_atomic;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, parse_uci_file, write_board_header, UciSection,
};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const SETUP_DONE_MARKER_PATH: &str = "/etc/ferro-setup.done";
const MAX_MBPS: u64 = 10_000;
const MIN_DOWN_MBPS: u64 = 10;
const MIN_UP_MBPS: u64 = 5;
const DEFAULT_DOWN_MBPS: u64 = 1000;
const DEFAULT_UP_MBPS: u64 = 50;
const OPTIMAL_MIN_DNS_CACHESIZE: u64 = 1500;
const RECOMMENDED_DNS_CACHESIZE: u64 = 2000;
const SAFE_CPU_MAX_KHZ: u64 = 1_200_000;
const SAFE_CPU_MIN_KHZ: u64 = 688_128;
const MIN_HEALTHY_CPU_KHZ: u64 = 1_000_000;
const CN_FAST_DNS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];

// ============================================================================
// Data Models
// ============================================================================

#[derive(Clone, Debug, Default)]
struct AuditCurrent {
    // UCI presence flags for honest anti-fake-green checks
    has_network_uci: bool,
    has_firewall_uci: bool,
    has_wireless_uci: bool,
    has_sqm_uci: bool,
    has_dhcp_uci: bool,

    // WAN & PON
    wan_proto: String,
    wan_device: String,
    wan_username: String,
    wan_ipv4: String,
    pon_disabled: bool,
    pon_o_state: String,
    pon_mode: String,
    pon_auth_status: String,
    pon_service_ready: Option<bool>,
    pon_rx_dbm: Option<f64>,
    ipv6_ready: bool,

    // SQM QoS & Lowlat
    down_mbps: u64,
    up_mbps: u64,
    sqm_enabled: bool,
    sqm_autorate: bool,
    aql_mode: String,
    tcp_cc: String,

    // Hardware Offload, Dual-Core IRQ Isolation & CPU Freq
    flow_offloading: bool,
    flow_offloading_hw: bool,
    synflood_protect: bool,
    npu_ready: Option<bool>,
    woe_active: Option<bool>,
    wan_mode_bridge: bool,
    bridge_upstream_bare_pon: bool,
    l2br_pon_active: u32,
    l2br_fdb_hw: u32,
    l2br_pon_omci_unmapped: Vec<String>,
    packet_steering: u64,
    steering_flows: u64,
    cpu_governor: String,
    cpu_max_khz: Option<u64>,
    cpu_cur_khz: Option<u64>,
    lowlat_stopped: bool,

    // Wi-Fi 7
    wifi_ssid: String,
    wifi_5g_radio: String,
    wifi_2g_radio: String,
    wifi_5g_htmode: String,
    wifi_5g_channel: String,
    wifi_5g_configured_channel: String,
    wifi_2g_channel: String,
    wifi_5g_disabled: bool,
    wifi_2g_disabled: bool,
    wifi_country: String,
    wifi_mlo: bool,
    wifi_mlo_active: Option<bool>,
    wifi_mlo_supported: Option<bool>,
    wifi_mlo_reason: String,

    // DNS
    dns_servers: Vec<String>,
    dns_cachesize: u64,
    rebind_protection: bool,
    ipsec_gw_dns_active: bool,
}

#[derive(Clone, Debug)]
struct AuditCheck {
    id: &'static str,
    category: &'static str,
    title: &'static str,
    status: &'static str, // "optimal" | "warn" | "critical"
    current: String,
    recommended: String,
    impact: String,
    auto_fixable: bool,
    points: u64,
}

#[derive(Clone, Debug)]
struct AuditReport {
    score: u64,
    optimal_count: u64,
    issue_count: u64,
    current: AuditCurrent,
    checks: Vec<AuditCheck>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptimizeProfile {
    MaxSpeed,
    Gaming,
    Balanced,
}

impl OptimizeProfile {
    fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "max_speed" => Some(Self::MaxSpeed),
            "gaming" => Some(Self::Gaming),
            "balanced" => Some(Self::Balanced),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::MaxSpeed => "max_speed",
            Self::Gaming => "gaming",
            Self::Balanced => "balanced",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::MaxSpeed => "极速满血模式",
            Self::Gaming => "电竞低延迟模式",
            Self::Balanced => "均衡省心模式",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WanAction {
    Keep,
    Pppoe,
    Dhcp,
}

impl WanAction {
    fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "keep" => Some(Self::Keep),
            "pppoe" => Some(Self::Pppoe),
            "dhcp" => Some(Self::Dhcp),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DnsPreset {
    Keep,
    CnFast,
    Isp,
}

impl DnsPreset {
    fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "keep" => Some(Self::Keep),
            "cn_fast" => Some(Self::CnFast),
            "isp" => Some(Self::Isp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct OptimizeStep {
    id: &'static str,
    title: &'static str,
    status: &'static str, // "applied" | "skipped" | "failed"
    detail: String,
}

// ============================================================================
// Pure-Std JSON & UCI Helpers
// ============================================================================

fn read_trimmed_file(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn opt_bool_strict(sec: &UciSection, key: &str) -> Option<bool> {
    match sec.opt(key)?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_uci_rate_mbps(raw: Option<&str>) -> u64 {
    let Some(s) = raw else {
        return 0;
    };
    let Ok(v) = s.trim().parse::<u64>() else {
        return 0;
    };
    if v == 0 {
        0
    } else if v >= 20_000_000 {
        // Value stored in bit/s
        (v / 1_000_000).max(1)
    } else if v < 1000 {
        // Sub-1 Mbps non-zero kbps rate
        1
    } else {
        v / 1000
    }
}

/// Extract a nested JSON object slice `"{...}"` for `"key": { ... }` using string-aware brace depth.
fn extract_json_object_slice<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut offset = 0usize;
    while let Some(rel) = json[offset..].find(&needle) {
        let pos = offset + rel;
        let after_key = &json[pos + needle.len()..];
        let trimmed = after_key.trim_start();
        let Some(after_colon) = trimmed.strip_prefix(':') else {
            offset = pos + needle.len();
            continue;
        };
        let val_start_trimmed = after_colon.trim_start();
        if !val_start_trimmed.starts_with('{') {
            offset = pos + needle.len();
            continue;
        }
        let start_idx = json.len() - val_start_trimmed.len();
        let bytes = json.as_bytes();
        let mut depth = 0i32;
        let mut in_str = false;
        let mut escaped = false;
        let mut i = start_idx;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(&json[start_idx..=i]);
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        return None;
    }
    None
}

/// Extract a flat finite floating-point number `"key": -9.12` from a JSON object slice.
fn extract_json_f64(json: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\"");
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        let Some(after_colon) = after_key.strip_prefix(':') else {
            rest = &rest[pos + needle.len()..];
            continue;
        };
        let v = after_colon.trim_start();
        if v.starts_with("null") {
            return None;
        }
        let end = v
            .bytes()
            .take_while(|&b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
            .count();
        if end == 0 {
            return None;
        }
        let parsed = v[..end].parse::<f64>().ok()?;
        return parsed.is_finite().then_some(parsed);
    }
    None
}

fn extract_bool_flex(body: &str, key: &str) -> Option<bool> {
    if let Some(b) = extract_json_bool(body, key) {
        return Some(b);
    }
    if let Some(n) = extract_json_u64(body, key) {
        return Some(n != 0);
    }
    extract_json_string(body, key).and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    })
}

/// Detect whether a numeric JSON field was explicitly given a negative value (e.g. `"down_mbps": -10`).
fn has_negative_json_number(body: &str, key: &str) -> bool {
    let needle = format!("\"{key}\"");
    let mut rest = body;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        let Some(after_colon) = after_key.strip_prefix(':') else {
            rest = &rest[pos + needle.len()..];
            continue;
        };
        let v = after_colon.trim_start();
        if v.starts_with('-') || v.starts_with("\"-") {
            return true;
        }
        rest = after_colon;
    }
    false
}

/// Strict anti-injection input validator: rejects ASCII control characters, quotes,
/// backticks, shell metacharacters, and excessive lengths.
fn validate_safe_input(val: &str, max_len: usize, allow_spaces: bool) -> Result<(), &'static str> {
    if val.len() > max_len {
        return Err("输入长度超出允许上限");
    }
    for b in val.bytes() {
        if b < 0x20 || b == 0x7f {
            return Err("输入包含非法控制字符");
        }
        if !allow_spaces && b == b' ' {
            return Err("输入不允许包含空格");
        }
        if matches!(
            b,
            b'\'' | b'"' | b'`' | b';' | b'$' | b'\\' | b'|' | b'&' | b'<' | b'>'
        ) {
            return Err("输入包含禁止的特殊字符");
        }
    }
    Ok(())
}

/// Compute OpenWrt canonical UCI reference (`pkg.name` for named sections,
/// `pkg.@stype[0-based-idx]` for anonymous sections parsed by `parse_uci_file`).
fn canonical_uci_ref(sections: &[UciSection], pkg: &str, idx: usize) -> String {
    let target = &sections[idx];
    if !target.name.is_empty() && !target.name.starts_with('@') {
        return format!("{pkg}.{}", target.name);
    }
    let type_idx = sections[..idx]
        .iter()
        .filter(|s| s.stype == target.stype)
        .count();
    format!("{pkg}.@{}[{type_idx}]", target.stype)
}

fn find_uci_section_ref<F>(sections: &[UciSection], pkg: &str, stype: &str, pred: F) -> Option<String>
where
    F: Fn(&UciSection) -> bool,
{
    sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.stype == stype && pred(s))
        .map(|(i, _)| canonical_uci_ref(sections, pkg, i))
}

fn detect_radios(wireless_uci: &[UciSection]) -> (Option<&UciSection>, Option<&UciSection>) {
    let radios: Vec<&UciSection> = wireless_uci
        .iter()
        .filter(|s| s.stype == "wifi-device")
        .collect();

    let is_5g = |r: &&UciSection| -> bool {
        if r.opt("band")
            .map(|b| b.eq_ignore_ascii_case("5g"))
            .unwrap_or(false)
        {
            return true;
        }
        if r.opt("hwmode")
            .map(|m| m.eq_ignore_ascii_case("11a"))
            .unwrap_or(false)
        {
            return true;
        }
        if let Some(ch) = r.opt("channel").and_then(|c| c.parse::<u32>().ok()) {
            if ch >= 36 {
                return true;
            }
        }
        false
    };

    let is_2g = |r: &&UciSection| -> bool {
        if r.opt("band")
            .map(|b| b.eq_ignore_ascii_case("2g"))
            .unwrap_or(false)
        {
            return true;
        }
        if r.opt("hwmode")
            .map(|m| m.eq_ignore_ascii_case("11g") || m.eq_ignore_ascii_case("11b"))
            .unwrap_or(false)
        {
            return true;
        }
        if let Some(ch) = r.opt("channel").and_then(|c| c.parse::<u32>().ok()) {
            if (1..=14).contains(&ch) {
                return true;
            }
        }
        false
    };

    let r5 = radios
        .iter()
        .copied()
        .find(|r| is_5g(r))
        .or_else(|| radios.iter().copied().find(|r| r.name == "radio1"))
        .or_else(|| radios.get(1).copied());

    let r2 = radios
        .iter()
        .copied()
        .find(|r| is_2g(r))
        .or_else(|| radios.iter().copied().find(|r| r.name == "radio0"))
        .or_else(|| radios.first().copied().filter(|r| Some(r.name.as_str()) != r5.map(|x| x.name.as_str())));

    (r5, r2)
}

fn parse_offload_summary_ready(sysroot: Option<&Path>) -> Option<bool> {
    let raw = read_trimmed_file(&resolve_in_sysroot(
        sysroot,
        "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
    ))
    .or_else(|| {
        read_trimmed_file(&resolve_in_sysroot(
            sysroot,
            "/sys/devices/platform/19000000.ethernet/offload_summary",
        ))
    })?;
    if raw.contains("ready=1") {
        Some(true)
    } else if raw.contains("ready=0") {
        Some(false)
    } else {
        None
    }
}

fn is_auto_or_zero_channel(ch: &str) -> bool {
    let t = ch.trim();
    t.eq_ignore_ascii_case("auto") || t == "0"
}

/// Resolve unsafe/auto/empty channels to safe non-DFS fixed channels for MT7993 single-wiphy
/// (prevents concurrent ACS `-EBUSY` dropping the 5 GHz radio):
/// - 2.4 GHz: `"auto"` / `"0"` / `""` -> `"6"`
/// - 5 GHz `EHT160` / `HE160`: `"auto"` / `"0"` / `""` or `>= 149` -> `"36"` (UNII-1 160 MHz)
/// - 5 GHz `EHT80` / `HE80` / `VHT80`: `"auto"` / `"0"` / `""` -> `"149"` (UNII-3 non-DFS 80 MHz)
fn resolve_safe_fixed_channel(
    band: &str,
    htmode: &str,
    current_channel: &str,
) -> Option<&'static str> {
    let ch = current_channel.trim();
    let is_auto = ch.is_empty() || is_auto_or_zero_channel(ch);
    if band.eq_ignore_ascii_case("2g") {
        if is_auto {
            return Some("6");
        }
        return match ch.parse::<u32>() {
            Ok(n) if (1..=13).contains(&n) => None,
            _ => Some("6"),
        };
    }
    let is_160 = htmode.trim().to_ascii_uppercase().ends_with("160");
    let safe_5g = if is_160 { "36" } else { "149" };
    if is_auto {
        return Some(safe_5g);
    }
    match ch.parse::<u32>() {
        Ok(n) if is_160 && n >= 149 => Some("36"),
        Ok(n) if n < 36 => Some(safe_5g),
        Ok(_) => None,
        Err(_) => Some(safe_5g),
    }
}

fn is_mlo_wifi_iface(sec: &UciSection) -> bool {
    sec.name == "zte_wifi7_mlo"
        || sec.name == "zte_mld0"
        || sec.opt("mld").map(|v| !v.trim().is_empty()).unwrap_or(false)
        || sec.opt_bool("mlo", false)
        || sec.lists.get("device").map(|l| l.len() >= 2).unwrap_or(false)
}

fn is_primary_wifi_ap_candidate(sec: &UciSection) -> bool {
    if sec.stype != "wifi-iface" || sec.opt_bool("disabled", false) {
        return false;
    }
    let is_ap = sec.opt("mode").unwrap_or("ap").eq_ignore_ascii_case("ap");
    let is_lan = sec.opt("network").unwrap_or("lan").eq_ignore_ascii_case("lan");
    let is_isolated = sec.opt_bool("isolate", false) || sec.opt_bool("guest", false);
    if !is_ap || !is_lan || is_isolated {
        return false;
    }
    if is_mlo_wifi_iface(sec) {
        return true;
    }
    let lname = sec.name.to_ascii_lowercase();
    !lname.contains("guest") && !lname.contains("iot") && !lname.contains("backhaul")
}

fn iface_uses_radio(sec: &UciSection, radio: &str) -> bool {
    if radio.is_empty() {
        return false;
    }
    sec.opt("device") == Some(radio)
        || sec
            .lists
            .get("device")
            .map(|l| l.iter().any(|d| d == radio))
            .unwrap_or(false)
}

/// Select ONLY the primary AP / MLO `wifi-iface` target(s) for main Wi-Fi edits.
/// NEVER batch-overwrites unrelated guest, IoT, office, or secondary LAN SSIDs, and NEVER
/// blindly falls back to an arbitrary first `wifi-iface`.
fn select_primary_wifi_ap_refs(
    wifi_uci: &[UciSection],
    r5_name: &str,
    r2_name: &str,
) -> Vec<(String, String)> {
    // 1. If an active MLO AP exists, it owns the unified primary SSID across both bands.
    let mlo_candidates: Vec<(usize, &UciSection)> = wifi_uci
        .iter()
        .enumerate()
        .filter(|(_, s)| is_primary_wifi_ap_candidate(s) && is_mlo_wifi_iface(s))
        .collect();
    if !mlo_candidates.is_empty() {
        let best = mlo_candidates
            .iter()
            .copied()
            .find(|(_, s)| {
                s.opt("zte_owner").is_some()
                    || s.name == "zte_wifi7_mlo"
                    || s.name == "zte_mld0"
            })
            .unwrap_or(mlo_candidates[0]);
        return vec![(
            canonical_uci_ref(wifi_uci, "wireless", best.0),
            best.1.opt("encryption").unwrap_or("").to_string(),
        )];
    }

    // 2. Non-MLO: pick the single primary AP per band (`default_<radio>` preferred, else first eligible).
    let pick_band = |radio: &str| -> Option<(usize, &UciSection)> {
        if radio.is_empty() {
            return None;
        }
        let default_name = format!("default_{radio}");
        let band_cands: Vec<(usize, &UciSection)> = wifi_uci
            .iter()
            .enumerate()
            .filter(|(_, s)| is_primary_wifi_ap_candidate(s) && iface_uses_radio(s, radio))
            .collect();
        band_cands
            .iter()
            .copied()
            .find(|(_, s)| s.name == default_name)
            .or_else(|| band_cands.first().copied())
    };

    let p5 = pick_band(r5_name);
    let p2 = if r2_name != r5_name {
        pick_band(r2_name)
    } else {
        None
    };

    let mut targets = Vec::new();
    match (p5, p2) {
        (Some((i5, s5)), Some((i2, s2))) => {
            targets.push((
                canonical_uci_ref(wifi_uci, "wireless", i5),
                s5.opt("encryption").unwrap_or("").to_string(),
            ));
            let ssid5 = s5.opt("ssid").unwrap_or("").trim();
            let ssid2 = s2.opt("ssid").unwrap_or("").trim();
            // Only co-update 2.4G primary AP when it shares the same primary SSID as 5G
            // (so a dedicated 2.4G IoT SSID like "Home-IoT" is NEVER overwritten!).
            if ssid5.is_empty() || ssid2 == ssid5 {
                targets.push((
                    canonical_uci_ref(wifi_uci, "wireless", i2),
                    s2.opt("encryption").unwrap_or("").to_string(),
                ));
            }
        }
        (Some((i5, s5)), None) => {
            targets.push((
                canonical_uci_ref(wifi_uci, "wireless", i5),
                s5.opt("encryption").unwrap_or("").to_string(),
            ));
        }
        (None, Some((i2, s2))) => {
            targets.push((
                canonical_uci_ref(wifi_uci, "wireless", i2),
                s2.opt("encryption").unwrap_or("").to_string(),
            ));
        }
        (None, None) => {}
    }
    targets
}

fn normalize_o_state(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    t.split_ascii_whitespace()
        .next()
        .unwrap_or(t)
        .to_string()
}

/// High-power Wi-Fi regulatory country codes that unlock full TX power & 160MHz channels.
fn is_high_power_country(code: &str) -> bool {
    matches!(
        code.trim().to_ascii_uppercase().as_str(),
        "CN" | "HK" | "US" | "AU" | "SG" | "TW"
    )
}

fn read_cpufreq_sysfs(sysroot: Option<&Path>, leaf: &str) -> Option<String> {
    read_trimmed_file(&resolve_in_sysroot(
        sysroot,
        &format!("/sys/devices/system/cpu/cpu0/cpufreq/{leaf}"),
    ))
    .or_else(|| {
        read_trimmed_file(&resolve_in_sysroot(
            sysroot,
            &format!("/sys/devices/system/cpu/cpufreq/policy0/{leaf}"),
        ))
    })
}

fn is_cpu_throttled(cur: &AuditCurrent) -> bool {
    if cur.cpu_governor.eq_ignore_ascii_case("powersave") {
        return true;
    }
    if let Some(max_khz) = cur.cpu_max_khz {
        if max_khz > 0 && max_khz < MIN_HEALTHY_CPU_KHZ {
            return true;
        }
    }
    false
}

/// Truthful PON online detection covering both GPON/XGS-PON (`O5`) and EPON/10G-EPON
/// (`EPON_LINK_UP`, `LINK_UP`, `auth_status == "authenticated"`, `service_ready == true`).
fn is_pon_online(cur: &AuditCurrent) -> bool {
    let st = cur.pon_o_state.trim();
    if st.starts_with("O5")
        || st.eq_ignore_ascii_case("EPON_LINK_UP")
        || st.eq_ignore_ascii_case("LINK_UP")
        || st.eq_ignore_ascii_case("ONLINE")
        || st.eq_ignore_ascii_case("REGISTERED")
    {
        return true;
    }
    if cur.pon_auth_status.eq_ignore_ascii_case("authenticated") {
        return true;
    }
    if cur.pon_service_ready == Some(true) {
        return true;
    }
    false
}

// ============================================================================
// Audit Collection & Honest Scoring
// ============================================================================

fn collect_audit_current(sysroot: Option<&Path>) -> AuditCurrent {
    let mut cur = AuditCurrent::default();

    // 1. Parse all relevant UCI files under sysroot (or live `/etc/config`)
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let wifi_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let mut sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    if sqm_uci.is_empty() {
        sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_sqm"));
    }
    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    let pon_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/pon"));
    let cpufreq_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/cpufreq"));
    if let Some(pon_sec) = pon_uci
        .iter()
        .find(|s| s.name == "main" || s.stype == "pon")
        .or_else(|| pon_uci.first())
    {
        if let Some(m) = pon_sec.opt("mode").filter(|m| !m.trim().is_empty()) {
            cur.pon_mode = m.trim().to_string();
        }
        if opt_bool_strict(pon_sec, "enabled") == Some(false) {
            cur.pon_disabled = true;
        }
    }
    let mut lowlat_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/lowlat"));
    if lowlat_uci.is_empty() {
        lowlat_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_lowlat"));
    }
    cur.lowlat_stopped = resolve_in_sysroot(sysroot, "/tmp/g100s-lowlat.stopped").exists();

    // CPU frequency governor & ceiling (sysfs live -> fallback /etc/config/cpufreq)
    let cf_sec = cpufreq_uci
        .iter()
        .find(|s| s.stype == "cpufreq" || s.stype == "settings")
        .or_else(|| cpufreq_uci.first());
    cur.cpu_governor = read_cpufreq_sysfs(sysroot, "scaling_governor")
        .or_else(|| {
            cf_sec
                .and_then(|s| s.opt("governor"))
                .filter(|v| !v.trim().is_empty())
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_default();
    cur.cpu_max_khz = read_cpufreq_sysfs(sysroot, "scaling_max_freq")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| {
            cf_sec
                .and_then(|s| s.opt("maxfreq"))
                .and_then(|v| v.trim().parse::<u64>().ok())
        });
    cur.cpu_cur_khz =
        read_cpufreq_sysfs(sysroot, "scaling_cur_freq").and_then(|v| v.parse::<u64>().ok());

    cur.has_network_uci = !net_uci.is_empty();
    cur.has_firewall_uci = !fw_uci.is_empty();
    cur.has_wireless_uci = !wifi_uci.is_empty();
    cur.has_sqm_uci = !sqm_uci.is_empty();
    cur.has_dhcp_uci = !dhcp_uci.is_empty();

    // 2. Network: WAN, WAN6, Globals (packet_steering)
    if let Some(wan) = net_uci
        .iter()
        .find(|s| s.stype == "interface" && s.name == "wan")
    {
        cur.wan_proto = wan.opt("proto").unwrap_or("").to_string();
        cur.wan_device = wan
            .opt("device")
            .or_else(|| wan.opt("ifname"))
            .unwrap_or("")
            .trim()
            .to_string();
        cur.wan_username = wan.opt("username").unwrap_or("").to_string();
        if cur.wan_proto == "static" {
            cur.wan_ipv4 = wan.opt("ipaddr").unwrap_or("").to_string();
        }
    }

    let wan6_configured = net_uci.iter().any(|s| {
        s.stype == "interface"
            && (s.name == "wan6" || s.opt("proto") == Some("dhcpv6"))
            && !s.opt_bool("disabled", false)
    });
    let lan_ip6 = net_uci
        .iter()
        .find(|s| s.stype == "interface" && s.name == "lan")
        .and_then(|s| s.opt("ip6assign"))
        .map(|v| !v.trim().is_empty() && v.trim() != "0")
        .unwrap_or(false);
    cur.ipv6_ready = wan6_configured && lan_ip6;

    if let Some(globals) = net_uci
        .iter()
        .find(|s| s.stype == "globals" || s.name == "globals")
    {
        cur.packet_steering = match globals.opt("packet_steering").map(|s| s.trim()) {
            Some("2") => 2,
            Some("1" | "true" | "yes" | "on") => 1,
            Some(v) => v.parse::<u64>().unwrap_or(0),
            None => 0,
        };
        cur.steering_flows = globals
            .opt("steering_flows")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
    }

    // 3. Firewall defaults (flow_offloading, flow_offloading_hw, synflood_protect)
    if let Some(defs) = fw_uci.iter().find(|s| s.stype == "defaults") {
        cur.flow_offloading = opt_bool_strict(defs, "flow_offloading").unwrap_or(false);
        cur.flow_offloading_hw = opt_bool_strict(defs, "flow_offloading_hw").unwrap_or(false);
        cur.synflood_protect = opt_bool_strict(defs, "synflood_protect").unwrap_or(false);
    }

    // 3b. Optical bridge mode + NPU L2BR debugfs status (detects `pon_omci_unmapped` soft-bridge fallback)
    let wan_bridge_iface = net_uci.iter().find(|s| {
        s.stype == "interface" && s.name == "wan_bridge" && !s.opt_bool("disabled", false)
    });
    let wan_bridge_dev = net_uci.iter().find(|s| {
        s.stype == "device"
            && (s.name == "wan_bridge_dev" || s.opt("name") == Some("br-wan-bridge"))
    });
    let has_bare_pon_port = |s: &UciSection| -> bool {
        s.lists
            .get("ports")
            .map(|v| v.iter().any(|p| p.trim() == "pon"))
            .unwrap_or(false)
            || s.opt("ports")
                .map(|v| v.split_ascii_whitespace().any(|p| p == "pon"))
                .unwrap_or(false)
    };
    let any_bare_pon_bridge = net_uci.iter().any(|s| {
        s.stype == "device" && s.opt("type") == Some("bridge") && has_bare_pon_port(s)
    });
    cur.wan_mode_bridge = wan_bridge_iface.is_some()
        || wan_bridge_dev.is_some()
        || any_bare_pon_bridge;
    cur.bridge_upstream_bare_pon = any_bare_pon_bridge
        || wan_bridge_dev.map(has_bare_pon_port).unwrap_or(false);
    let l2br = crate::live_hw::read_l2br_debugfs_state(sysroot);
    if l2br.present {
        cur.l2br_pon_active = l2br.pon_active_count;
        cur.l2br_fdb_hw = l2br.fdb_hw;
        cur.l2br_pon_omci_unmapped = l2br.reject_pon_omci_unmapped;
    }

    // 4. Wireless (5G/2.4G radios, SSID, MLO)
    let (r5_opt, r2_opt) = detect_radios(&wifi_uci);
    if let Some(r5) = r5_opt {
        cur.wifi_5g_radio = r5.name.clone();
        cur.wifi_5g_htmode = r5.opt("htmode").unwrap_or("").to_string();
        cur.wifi_5g_channel = r5.opt("channel").unwrap_or("").to_string();
        cur.wifi_5g_configured_channel = cur.wifi_5g_channel.clone();
        cur.wifi_5g_disabled = r5.opt_bool("disabled", false);
        cur.wifi_country = r5.opt("country").unwrap_or("").to_ascii_uppercase();
    }
    if let Some(r2) = r2_opt {
        cur.wifi_2g_radio = r2.name.clone();
        cur.wifi_2g_channel = r2.opt("channel").unwrap_or("").to_string();
        cur.wifi_2g_disabled = r2.opt_bool("disabled", false);
        if cur.wifi_country.is_empty() {
            cur.wifi_country = r2.opt("country").unwrap_or("").to_ascii_uppercase();
        }
    }

    let wifi_ifaces: Vec<&UciSection> = wifi_uci
        .iter()
        .filter(|s| s.stype == "wifi-iface")
        .collect();
    let mut mlo_configured = false;
    let mut active_2g_aps = 0usize;
    let mut active_5g_aps = 0usize;
    let mut any_ft_80211r = false;
    for iface in &wifi_ifaces {
        if iface.opt_bool("disabled", false) {
            continue;
        }
        let has_mld = iface
            .opt("mld")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_mlo_flag = iface.opt_bool("mlo", false);
        let multi_dev = iface
            .lists
            .get("device")
            .map(|l| l.len() >= 2)
            .unwrap_or(false);
        if has_mld || has_mlo_flag || multi_dev {
            mlo_configured = true;
        }
        if iface.opt("mode").unwrap_or("ap") != "ap" {
            continue;
        }
        let dev = iface.opt("device").unwrap_or("");
        let on_disabled_radio = !dev.is_empty()
            && ((dev == cur.wifi_2g_radio && cur.wifi_2g_disabled)
                || (dev == cur.wifi_5g_radio && cur.wifi_5g_disabled));
        if on_disabled_radio {
            continue;
        }
        if !cur.wifi_2g_radio.is_empty() && dev == cur.wifi_2g_radio {
            active_2g_aps += 1;
        } else if !cur.wifi_5g_radio.is_empty() && dev == cur.wifi_5g_radio {
            active_5g_aps += 1;
        }
        if crate::domains_net::is_uci_11r_enabled(iface.opt("ieee80211r")) {
            any_ft_80211r = true;
        }
    }
    cur.wifi_mlo = mlo_configured;
    if !mlo_configured {
        if active_2g_aps > 1 {
            cur.wifi_mlo_supported = Some(false);
            cur.wifi_mlo_reason = "2.4 GHz 有多个运行热点，无法安全合并".to_string();
        } else if active_5g_aps > 1 {
            cur.wifi_mlo_supported = Some(false);
            cur.wifi_mlo_reason = "5 GHz 有多个运行热点，无法安全合并".to_string();
        } else if any_ft_80211r {
            cur.wifi_mlo_supported = Some(false);
            cur.wifi_mlo_reason = "原热点启用了 802.11r，当前 MLO 无法保留快速漫游".to_string();
        }
    }

    // Pick primary SSID using strict primary AP selection (prefer active MLO -> primary 5G -> primary 2.4G).
    let primary_refs = select_primary_wifi_ap_refs(&wifi_uci, &cur.wifi_5g_radio, &cur.wifi_2g_radio);
    cur.wifi_ssid = primary_refs
        .iter()
        .find_map(|(pref, _)| {
            wifi_uci
                .iter()
                .enumerate()
                .find(|(idx, _)| canonical_uci_ref(&wifi_uci, "wireless", *idx) == *pref)
                .and_then(|(_, s)| s.opt("ssid").filter(|v| !v.is_empty()).map(|v| v.to_string()))
        })
        .or_else(|| {
            wifi_ifaces
                .iter()
                .copied()
                .find(|s| !s.opt_bool("disabled", false) && s.opt("ssid").map(|v| !v.is_empty()).unwrap_or(false))
                .and_then(|s| s.opt("ssid").map(|v| v.to_string()))
        })
        .unwrap_or_default();

    // 5. SQM QoS & Lowlat / TCP CC
    if let Some(wan_sqm) = sqm_uci
        .iter()
        .find(|s| s.stype == "wan" || s.name == "wan")
        .or_else(|| {
            sqm_uci
                .iter()
                .find(|s| matches!(s.stype.as_str(), "global" | "sqm" | "qos"))
        })
    {
        cur.sqm_enabled = wan_sqm.opt_bool("enabled", false);
        cur.down_mbps = parse_uci_rate_mbps(wan_sqm.opt("download"));
        cur.up_mbps = parse_uci_rate_mbps(wan_sqm.opt("upload"));
        cur.sqm_autorate = wan_sqm.opt_bool("autorate", false);
        cur.aql_mode = wan_sqm.opt("aql_mode").unwrap_or("").to_string();
        if let Some(cc) = wan_sqm.opt("tcp_cc") {
            if !cc.is_empty() {
                cur.tcp_cc = cc.to_string();
            }
        }
    }
    if cur.aql_mode.is_empty() {
        if let Some(ll) = lowlat_uci.first() {
            cur.aql_mode = ll
                .opt("aql_mode")
                .or_else(|| ll.opt("mode"))
                .or_else(|| ll.opt("profile"))
                .unwrap_or("")
                .to_string();
        }
    }
    if let Some(proc_cc) = read_trimmed_file(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_congestion_control",
    )) {
        cur.tcp_cc = proc_cc;
    }

    // 6. DNS (dhcp.@dnsmasq[0]) & ipsec-gw split-DNS detection
    let mut confdir_has_ipsec_gw = false;
    if let Some(dnsmasq) = dhcp_uci.iter().find(|s| s.stype == "dnsmasq") {
        if let Some(list) = dnsmasq.lists.get("server") {
            cur.dns_servers = list.clone();
        } else if let Some(single) = dnsmasq.opt("server") {
            if !single.trim().is_empty() {
                cur.dns_servers = single
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
            }
        }
        if dnsmasq
            .opt("confdir")
            .map(|c| c.contains("ipsec-gw"))
            .unwrap_or(false)
            || dnsmasq
                .lists
                .get("confdir")
                .map(|l| l.iter().any(|c| c.contains("ipsec-gw")))
                .unwrap_or(false)
        {
            confdir_has_ipsec_gw = true;
        }
        // Standard dnsmasq default cachesize is 150 when unset in UCI.
        cur.dns_cachesize = dnsmasq
            .opt("cachesize")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(150);
        cur.rebind_protection = dnsmasq.opt_bool("rebind_protection", true);
    }
    cur.ipsec_gw_dns_active =
        confdir_has_ipsec_gw || resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists();

    // 7. Hardware / sysfs probe (works in both sysroot and live mode)
    cur.npu_ready = parse_offload_summary_ready(sysroot);

    // 8. Live hardware telemetry (strictly no-op when `sysroot.is_some()`)
    if sysroot.is_none() {
        let pon_home = crate::live_hw::fetch_pon_home_json(None);
        let npu_json = crate::live_hw::fetch_npu_status_json(None);
        let wifi7_json = crate::live_hw::fetch_wifi7_status_json(None);
        let sqm_json = crate::live_hw::fetch_sqm_status_json(None);
        let lowlat_json = crate::live_hw::fetch_lowlat_status_json(None);
        let pon_detail = crate::live_hw::fetch_pon_detail(None);
        let live_addrs = crate::live_hw::fetch_live_iface_addrs(None);
        let live_bands = crate::live_hw::fetch_live_wifi_bands(None);

        // PON detail (`zte-ponctl status`) + `ubus call zte.pon home`
        if let Some(ref pd) = pon_detail {
            if !pd.o_state.is_empty() {
                cur.pon_o_state = normalize_o_state(&pd.o_state);
            }
            if pd.rx_dbm.is_some() {
                cur.pon_rx_dbm = pd.rx_dbm;
            }
        }
        let mut live_wan_ifname = String::new();
        if let Some(ref home) = pon_home {
            if let Some(pon_obj) = extract_json_object_slice(home, "pon") {
                if cur.pon_o_state.is_empty() {
                    if let Some(st) = extract_json_string(pon_obj, "state") {
                        cur.pon_o_state = normalize_o_state(&st);
                    }
                }
                if let Some(m) = extract_json_string(pon_obj, "mode") {
                    if !m.trim().is_empty() {
                        cur.pon_mode = m.trim().to_string();
                    }
                }
                if let Some(auth) = extract_json_string(pon_obj, "auth_status") {
                    if !auth.trim().is_empty() {
                        cur.pon_auth_status = auth.trim().to_string();
                    }
                }
                if let Some(sr) = extract_bool_flex(pon_obj, "service_ready") {
                    cur.pon_service_ready = Some(sr);
                }
                if cur.pon_rx_dbm.is_none() {
                    cur.pon_rx_dbm = extract_json_f64(pon_obj, "rx_dbm");
                }
            }
            if let Some(wifi_obj) = extract_json_object_slice(home, "wifi") {
                if let Some(woe) = extract_bool_flex(wifi_obj, "woe_enabled") {
                    cur.woe_active = Some(woe);
                }
            }
            if let Some(wan_obj) = extract_json_object_slice(home, "wan") {
                if let Some(ifn) = extract_json_string(wan_obj, "ifname")
                    .or_else(|| extract_json_string(wan_obj, "device"))
                {
                    live_wan_ifname = ifn;
                }
                if cur.wan_ipv4.is_empty() {
                    if let Some(ip4) = extract_json_string(wan_obj, "ipv4")
                        .or_else(|| extract_json_string(wan_obj, "ip"))
                    {
                        if !ip4.trim().is_empty() {
                            cur.wan_ipv4 = ip4.split('/').next().unwrap_or(&ip4).trim().to_string();
                        }
                    }
                }
            }
        }

        // Live WAN IPv4 & IPv6 from `ip addr` (including physical WAN device e.g. `lan1` when PON is disabled)
        let wan_base_dev = cur
            .wan_device
            .split('.')
            .next()
            .unwrap_or(cur.wan_device.as_str());
        let wan_candidates = [
            live_wan_ifname.as_str(),
            "pppoe-wan",
            cur.wan_device.as_str(),
            wan_base_dev,
            "wan",
            "pon",
            "eth0",
        ];
        for cand in wan_candidates {
            if cand.is_empty() {
                continue;
            }
            if let Some(info) = live_addrs.get(cand) {
                if cur.wan_ipv4.is_empty() && !info.ipv4.is_empty() {
                    cur.wan_ipv4 = info
                        .ipv4
                        .split('/')
                        .next()
                        .unwrap_or(&info.ipv4)
                        .to_string();
                }
                if !info.ipv6.is_empty() {
                    cur.ipv6_ready = true;
                }
            }
        }
        if !cur.ipv6_ready {
            if let Some(lan_info) = live_addrs.get("br-lan") {
                if !lan_info.ipv6.is_empty() {
                    cur.ipv6_ready = true;
                }
            }
        }

        // Live NPU & WOE from `zte-npu-status`
        if let Some(ref npu) = npu_json {
            if let Some(offload_obj) = extract_json_object_slice(npu, "offload") {
                if let Some(r) = extract_json_bool(offload_obj, "ready") {
                    cur.npu_ready = Some(r);
                }
                if cur.tcp_cc.is_empty() {
                    if let Some(cc) = extract_json_string(offload_obj, "tcp_cc") {
                        cur.tcp_cc = cc;
                    }
                }
            }
            if let Some(wifi_obj) = extract_json_object_slice(npu, "wifi") {
                if let Some(woe) = extract_json_bool(wifi_obj, "woe_enabled") {
                    cur.woe_active = Some(woe);
                }
            }
        }

        // Active 5G channel / MLD from live bands — NEVER overwrite configured `"auto"`!
        if let Some(band5) = live_bands.iter().find(|b| b.channel >= 36) {
            if cur.wifi_5g_channel.is_empty() {
                cur.wifi_5g_channel = band5.channel.to_string();
            }
            if cur.woe_active.is_none() && (band5.hw_free > 0 || band5.batches > 0) {
                cur.woe_active = Some(true);
            }
        }

        // Live Wi-Fi 7 MLO from `zte-wifi7 status`
        if let Some(ref w7) = wifi7_json {
            let scope = extract_json_object_slice(w7, "mlo").unwrap_or(w7.as_str());
            if let Some(sup) = extract_json_bool(scope, "supported") {
                cur.wifi_mlo_supported = Some(sup);
                if sup {
                    cur.wifi_mlo_reason.clear();
                }
            }
            if let Some(reason) = extract_json_string(scope, "reason") {
                if !reason.trim().is_empty() {
                    cur.wifi_mlo_reason = reason;
                }
            }
            if let Some(cfg) = extract_json_bool(scope, "configured") {
                cur.wifi_mlo = cur.wifi_mlo || cfg;
            }
            if let Some(act) = extract_json_bool(scope, "active") {
                cur.wifi_mlo_active = Some(act);
            }
            if cur.wifi_ssid.is_empty() {
                if let Some(ssid) = extract_json_string(scope, "ssid") {
                    if !ssid.is_empty() {
                        cur.wifi_ssid = ssid;
                    }
                }
            }
        } else if !live_bands.is_empty() {
            // Genuine MLO requires BOTH 2.4G + 5G MLD links ENABLED (never report active on 1 link).
            let active_mld_links = live_bands
                .iter()
                .filter(|b| b.mld && b.ap_state == "ENABLED")
                .count();
            if active_mld_links >= 2 {
                cur.wifi_mlo_active = Some(true);
            } else if live_bands.iter().any(|b| b.mld) {
                cur.wifi_mlo_active = Some(false);
            }
        }

        // Live SQM effective limits from `sqm-npu-ctl status`
        if let Some(ref sqm) = sqm_json {
            if let Some(en) = extract_bool_flex(sqm, "enabled") {
                if !cur.has_sqm_uci {
                    cur.sqm_enabled = en;
                }
            }
            if let Some(cfg_obj) = extract_json_object_slice(sqm, "config") {
                if cur.down_mbps == 0 {
                    if let Some(eff_dn) = extract_json_u64(cfg_obj, "effective_download") {
                        if eff_dn > 0 {
                            cur.down_mbps = (eff_dn / 1000).max(1);
                        }
                    }
                }
                if cur.up_mbps == 0 {
                    if let Some(eff_up) = extract_json_u64(cfg_obj, "effective_upload") {
                        if eff_up > 0 {
                            cur.up_mbps = (eff_up / 1000).max(1);
                        }
                    }
                }
            }
        }

        // Live Lowlat AQL mode from `zte-lowlat status`
        if let Some(ref ll) = lowlat_json {
            if cur.aql_mode.is_empty() {
                if let Some(m) = extract_json_string(ll, "aql_mode")
                    .or_else(|| extract_json_string(ll, "aql_effective"))
                {
                    cur.aql_mode = m;
                }
            }
        }
    }

    cur
}

/// Evaluate all 7 diagnostic checks (total 100 points) with strict anti-fake-green scoring.
fn evaluate_audit(cur: &AuditCurrent) -> AuditReport {
    let mut checks: Vec<AuditCheck> = Vec::with_capacity(7);

    // 1. Hardware NAT / Optical L2 Bridge Offload + NPU Ready (25 pts)
    {
        let (status, pts, cur_desc) = if !cur.l2br_pon_omci_unmapped.is_empty() {
            (
                "critical",
                10,
                format!(
                    "光猫桥接 {} 被 NPU 硬件 L2 桥拒绝 (pon_omci_unmapped)，当前走 CPU 软桥接；开启 l2br_epon_untagged / l2br_gpon_untagged 即可启用硬件直通",
                    cur.l2br_pon_omci_unmapped.join(",")
                ),
            )
        } else if cur.wan_mode_bridge && cur.l2br_pon_active > 0 {
            (
                "optimal",
                25,
                format!(
                    "光猫桥接 NPU L2 硬件转发已激活（pon_bridges={}，fdb_hw={}）",
                    cur.l2br_pon_active, cur.l2br_fdb_hw
                ),
            )
        } else if !cur.has_firewall_uci {
            ("critical", 0, "未读取到防火墙配置 (/etc/config/firewall)".to_string())
        } else if cur.npu_ready == Some(false) {
            ("critical", 0, "NPU 硬件引擎未就绪 (ready=false)".to_string())
        } else if !cur.flow_offloading || !cur.flow_offloading_hw {
            if cur.flow_offloading {
                ("critical", 8, "仅开启软件流卸载，NPU 硬件卸载未启用".to_string())
            } else {
                ("critical", 0, "软件与 NPU 硬件流卸载均未开启".to_string())
            }
        } else if cur.npu_ready == Some(true) {
            if cur.synflood_protect {
                ("optimal", 25, "软件+NPU 硬件 NAT 卸载已开启，SYN 防护已开启，NPU 就绪".to_string())
            } else {
                ("warn", 20, "NPU 硬件 NAT 卸载已就绪，但未开启 SYN 洪水防护".to_string())
            }
        } else {
            // Config is optimal, but live NPU telemetry is uncollected -> anti-fake-green
            (
                "warn",
                17,
                "UCI 已配置 NPU 硬件 NAT 卸载，但实机 NPU 就绪态未采集".to_string(),
            )
        };
        checks.push(AuditCheck {
            id: "hw_nat",
            category: "硬件加速",
            title: "NPU 硬件 NAT 卸载",
            status,
            current: cur_desc,
            recommended: "开启软件+硬件流卸载 (flow_offloading=1, flow_offloading_hw=1, synflood_protect=1) 且 NPU 就绪".to_string(),
            impact: "未开启硬件 NAT 卸载时，所有转发流量走双核 CPU 软路由，千兆/2.5G 宽带常被卡在 300~500 Mbps".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 2. Dual-Core Hardware IRQ Isolation & CPU Scheduling (15 pts)
    // On ZX279133: `packet_steering=0` with NPU HW offload + `zte-lowlat` pins wired/PON/WOE/IPsec
    // to CPU0 and Wi-Fi 7 `mt7996e` exclusively to CPU1, eliminating cross-core RPS cache jitter.
    {
        let cpu_throttled = is_cpu_throttled(cur);
        let cpu_note = match (cur.cpu_governor.as_str(), cur.cpu_max_khz) {
            (g, Some(khz)) if !g.is_empty() && khz > 0 => {
                format!("，CPU {g} @ {} MHz", khz / 1000)
            }
            (g, _) if !g.is_empty() => format!("，CPU 策略 {g}"),
            (_, Some(khz)) if khz > 0 => format!("，CPU 上限 {} MHz", khz / 1000),
            _ => String::new(),
        };
        let (status, pts, cur_desc) = if !cur.has_network_uci {
            ("critical", 0, "未读取到网络配置 (/etc/config/network)".to_string())
        } else if cpu_throttled {
            let max_mhz = cur.cpu_max_khz.map(|k| k / 1000).unwrap_or(0);
            (
                "warn",
                8,
                format!(
                    "处理器处于低频限制态（策略={}，上限 {} MHz），可能限制 PPPoE 与无线调度",
                    if cur.cpu_governor.is_empty() {
                        "未知"
                    } else {
                        cur.cpu_governor.as_str()
                    },
                    max_mhz
                ),
            )
        } else if cur.packet_steering == 0 {
            if !cur.flow_offloading_hw && cur.npu_ready != Some(true) {
                (
                    "warn",
                    9,
                    format!(
                        "packet_steering=0 已关闭软件 RPS，但 NPU 硬件卸载尚未开启，请同步启用硬件 NAT 卸载{cpu_note}"
                    ),
                )
            } else {
                (
                    "optimal",
                    15,
                    format!(
                        "双核硬件 IRQ 隔离已生效（packet_steering=0，CPU0 管有线/PON/WOE，CPU1 独占 Wi-Fi 7{cpu_note}）"
                    ),
                )
            }
        } else {
            (
                "warn",
                11,
                format!(
                    "已手动开启软件 RPS (packet_steering={})；NPU 硬件卸载场景建议保持 0，走双核硬件 IRQ 隔离降低延迟抖动{cpu_note}",
                    cur.packet_steering
                ),
            )
        };
        checks.push(AuditCheck {
            id: "packet_steering",
            category: "双核调度",
            title: "双核硬件中断隔离与 CPU 调度",
            status,
            current: cur_desc,
            recommended: "保持 packet_steering=0（CPU0 管有线/PON/WOE，CPU1 独占 Wi-Fi 7 硬件中断隔离），配合 g100s-lowlat 与 CPU 满速 (performance @ 1200 MHz)".to_string(),
            impact: "在 ZX279133 硬件卸载架构下，关闭软件 RPS 走硬件双核 IRQ 隔离可避免跨核抖动与锁竞争，降低延迟并稳住满速".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 3. Wi-Fi 7 5GHz 160MHz Bandwidth & High-Power Country Code (15 pts)
    {
        let ht_upper = cur.wifi_5g_htmode.to_ascii_uppercase();
        let is_160 = ht_upper == "EHT160" || ht_upper == "HE160";
        let is_80 = ht_upper == "EHT80" || ht_upper == "HE80" || ht_upper == "VHT80";
        let is_high_pwr = is_high_power_country(&cur.wifi_country);
        let has_auto_ch = is_auto_or_zero_channel(&cur.wifi_5g_configured_channel)
            || is_auto_or_zero_channel(&cur.wifi_5g_channel)
            || is_auto_or_zero_channel(&cur.wifi_2g_channel);

        let (status, pts, cur_desc) = if !cur.has_wireless_uci {
            ("critical", 0, "未读取到无线配置 (/etc/config/wireless)".to_string())
        } else if cur.wifi_5g_disabled {
            ("critical", 0, "5GHz 射频已禁用，终端只能连接 2.4GHz 慢速频段".to_string())
        } else if has_auto_ch {
            (
                "warn",
                10,
                format!(
                    "检测到无线信道设为 auto（单 wiphy 硬件并发 ACS 易触发 5G 掉线），建议固定为非 DFS 安全信道（2.4G: 6，5G: {}）",
                    if is_160 { "36" } else { "149" }
                ),
            )
        } else if is_160 && is_high_pwr {
            (
                "optimal",
                15,
                format!(
                    "5GHz 已启用 {} 满血频宽，高功率地区码 {}{}",
                    cur.wifi_5g_htmode,
                    cur.wifi_country,
                    if cur.wifi_ssid.is_empty() {
                        String::new()
                    } else {
                        format!("，主 SSID「{}」", cur.wifi_ssid)
                    }
                ),
            )
        } else if is_160 && !is_high_pwr {
            (
                "warn",
                10,
                format!(
                    "5GHz 频宽 {}，但地区码为「{}」（默认/低功率地区码可能导致发射功率与 160MHz 信道受限）",
                    cur.wifi_5g_htmode,
                    if cur.wifi_country.is_empty() {
                        "未设置"
                    } else {
                        cur.wifi_country.as_str()
                    }
                ),
            )
        } else if is_80 {
            (
                "warn",
                7,
                format!(
                    "5GHz 当前仅 {} (80MHz)，地区码 {}",
                    cur.wifi_5g_htmode,
                    if cur.wifi_country.is_empty() {
                        "未设置"
                    } else {
                        cur.wifi_country.as_str()
                    }
                ),
            )
        } else {
            (
                "critical",
                2,
                format!(
                    "5GHz 频宽过窄 ({})，地区码 {}",
                    if cur.wifi_5g_htmode.is_empty() {
                        "未配置"
                    } else {
                        cur.wifi_5g_htmode.as_str()
                    },
                    if cur.wifi_country.is_empty() {
                        "未设置"
                    } else {
                        cur.wifi_country.as_str()
                    }
                ),
            )
        };
        checks.push(AuditCheck {
            id: "wifi_5g_bw",
            category: "无线满速",
            title: "5GHz 160MHz 频宽与高功率地区码",
            status,
            current: cur_desc,
            recommended: "5GHz 设为 EHT160 (160MHz)，保持合规高功率地区码 (CN / HK / US / AU / SG / TW)".to_string(),
            impact: "5GHz 停留在 80MHz 或使用未设置/00 低功率地区码时，手机/笔记本无线协商速率减半，千兆宽带难以无线跑满".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 4. Wi-Fi 7 MLO & WOE Hardware Offload (10 pts)
    {
        let mlo_blocked = cur.wifi_mlo_supported == Some(false) && !cur.wifi_mlo;
        let mlo_reason = if !cur.wifi_mlo_reason.is_empty() {
            cur.wifi_mlo_reason.clone()
        } else {
            "当前无线配置暂不支持自动启用 MLO（请先在无缝漫游页关闭 802.11r 等冲突项）".to_string()
        };
        let (status, pts, cur_desc, recommended, auto_fixable) = if !cur.has_wireless_uci {
            (
                "critical",
                0,
                "无线配置缺失，无法启用 MLO/WOE".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else if cur.woe_active == Some(false) {
            (
                "critical",
                0,
                "WOE 无线硬件卸载未开启，Wi-Fi 吞吐回退 CPU 处理".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                !mlo_blocked,
            )
        } else if mlo_blocked {
            let woe_txt = match cur.woe_active {
                Some(true) => "（WOE 无线硬件卸载已活跃）",
                _ => "",
            };
            let pts_val = if cur.woe_active == Some(true) { 7 } else { 5 };
            let rec_txt = if mlo_reason.contains("多个运行热点") {
                "当前频段存在多个运行热点，如需自动合并为 Wi-Fi 7 MLO 请先精简至 2.4G/5G 各一个主热点后再开启"
            } else {
                "如需开启 Wi-Fi 7 MLO，请先在「无线网络 → 无缝漫游」关闭 802.11r 等冲突配置后再手动开启"
            };
            (
                "warn",
                pts_val,
                format!("MLO 暂不可自动开启：{mlo_reason}{woe_txt}"),
                rec_txt.to_string(),
                false,
            )
        } else if cur.wifi_mlo
            && cur.wifi_mlo_active == Some(true)
            && cur.woe_active == Some(true)
        {
            (
                "optimal",
                10,
                "Wi-Fi 7 MLO 双频聚合运行中，WOE 无线硬件卸载活跃".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else if cur.wifi_mlo {
            let mlo_txt = match cur.wifi_mlo_active {
                Some(true) => "MLO 已活跃",
                Some(false) => "MLO 已配置但暂未激活",
                None => "MLO 实机态未采集",
            };
            let woe_txt = match cur.woe_active {
                Some(true) => "WOE 硬件卸载活跃",
                Some(false) => "WOE 未启用",
                None => "WOE 实机态未采集",
            };
            (
                "warn",
                6,
                format!("MLO 配置已开启（{mlo_txt}，{woe_txt}）"),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else if cur.woe_active == Some(true) {
            (
                "warn",
                5,
                "WOE 无线卸载已开启，但 Wi-Fi 7 MLO 双频聚合未启用".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        } else {
            (
                "warn",
                3,
                "Wi-Fi 7 MLO 未启用，WOE 无线卸载状态未采集".to_string(),
                "开启 Wi-Fi 7 MLO 双频聚合且保持 WOE 无线硬件卸载活跃".to_string(),
                true,
            )
        };
        checks.push(AuditCheck {
            id: "wifi_mlo_woe",
            category: "Wi-Fi 7 特性",
            title: "Wi-Fi 7 MLO 双频聚合与 WOE 卸载",
            status,
            current: cur_desc,
            recommended,
            impact: "开启 MLO 与 WOE 卸载可大幅提升 Wi-Fi 7 终端峰值速率并降低无线高负载下的 CPU 占用".to_string(),
            auto_fixable,
            points: pts,
        });
    }

    // 5. Smart QoS Bandwidth Matching + TCP CC + AQL (15 pts)
    {
        let cc_bbr = cur.tcp_cc.eq_ignore_ascii_case("bbr");
        let aql_label = if cur.aql_mode.is_empty() {
            "未配置"
        } else {
            cur.aql_mode.as_str()
        };
        let cc_label = if cur.tcp_cc.is_empty() {
            "未采集"
        } else {
            cur.tcp_cc.as_str()
        };

        let (status, pts, cur_desc) = if !cur.has_sqm_uci && cur.tcp_cc.is_empty() {
            ("critical", 0, "未读取到流控配置 (/etc/config/sqm-npu) 与拥塞控制状态".to_string())
        } else if cur.sqm_enabled && cur.down_mbps > 0 && cur.down_mbps < 300 {
            (
                "critical",
                2,
                format!(
                    "智能流控已开启但下行带宽仅 {} Mbps（< 300 Mbps），可能人为限速！上行 {} Mbps，TCP CC={}，AQL={}",
                    cur.down_mbps, cur.up_mbps, cc_label, aql_label
                ),
            )
        } else if cur.sqm_enabled && (cur.down_mbps == 0 || cur.up_mbps == 0) {
            (
                "critical",
                3,
                format!(
                    "智能流控已开启但带宽未填写完整（下行 {} / 上行 {} Mbps）",
                    cur.down_mbps, cur.up_mbps
                ),
            )
        } else if cur.sqm_enabled && cur.up_mbps < 20 {
            (
                "warn",
                8,
                format!(
                    "智能流控下行 {} Mbps，但上行仅 {} Mbps（过低易拖慢 TCP ACK 回传），TCP CC={}",
                    cur.down_mbps, cur.up_mbps, cc_label
                ),
            )
        } else if cur.sqm_enabled && cur.down_mbps >= 300 && cc_bbr && !cur.aql_mode.is_empty() {
            (
                "optimal",
                15,
                format!(
                    "智能流控匹配 {}M / {}M，autorate={}，TCP CC=bbr，AQL={}",
                    cur.down_mbps,
                    cur.up_mbps,
                    if cur.sqm_autorate { "开" } else { "关" },
                    aql_label
                ),
            )
        } else if cur.sqm_enabled && cur.down_mbps >= 300 {
            (
                "warn",
                10,
                format!(
                    "智能流控带宽 {}M / {}M，但 TCP 拥塞控制 ({}) 或 AQL ({}) 未达最优",
                    cur.down_mbps, cur.up_mbps, cc_label, aql_label
                ),
            )
        } else if cc_bbr {
            (
                "warn",
                10,
                format!(
                    "智能流控未启用（不限速，TCP CC=bbr，AQL={}），建议按实际签约带宽匹配防缓冲膨胀",
                    aql_label
                ),
            )
        } else {
            (
                "warn",
                6,
                format!(
                    "智能流控未启用且 TCP 拥塞控制为 {}（推荐 bbr）",
                    cc_label
                ),
            )
        };
        checks.push(AuditCheck {
            id: "sqm_qos",
            category: "智能流控",
            title: "智能流控 QoS 带宽与拥塞控制",
            status,
            current: cur_desc,
            recommended: "按真实签约带宽匹配上下行 Mbps（千兆建议 >=1000M），启用 BBR 拥塞控制与自适应 AQL".to_string(),
            impact: "若流控下行填小（如默认或误填 <300 Mbps），硬件限速器会直接把千兆宽带压成百兆".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    // 6. Broadband WAN & PON Optical State (or Pure-Router Physical WAN) + IPv6 (10 pts)
    {
        let proto_ok = matches!(cur.wan_proto.as_str(), "pppoe" | "dhcp" | "static");
        if cur.pon_disabled {
            // Pure-router mode: internal PON intentionally disabled (`pon.main.enabled == '0'`),
            // using physical Ethernet WAN (e.g. 2.5G `lan1`). Never flag missing PON registration!
            let dev_label = if cur.wan_device.is_empty() {
                "物理 WAN"
            } else {
                cur.wan_device.as_str()
            };
            let proto_label = if cur.wan_proto.is_empty() {
                "未配置"
            } else {
                cur.wan_proto.as_str()
            };
            let (status, pts, cur_desc) = if !cur.wan_ipv4.is_empty() {
                (
                    "optimal",
                    10,
                    format!(
                        "纯路由模式：物理 WAN 已联网（{} / {}，IP {}{}）",
                        dev_label,
                        proto_label,
                        cur.wan_ipv4,
                        if cur.ipv6_ready { "，IPv6 就绪" } else { "" }
                    ),
                )
            } else if !proto_ok {
                (
                    "critical",
                    0,
                    "纯路由模式（内置光猫已关闭），未配置有效 WAN 上网协议且未获取到 IPv4 地址".to_string(),
                )
            } else {
                (
                    "warn",
                    6,
                    format!(
                        "纯路由模式（内置光猫已关闭）：物理 WAN ({dev_label}) 协议已设为 {proto_label}{}，在线 IP 实机状态未采集",
                        if cur.ipv6_ready { "，IPv6 配置就绪" } else { "" }
                    ),
                )
            };
            checks.push(AuditCheck {
                id: "wan_pon",
                category: "宽带与接入",
                title: "纯路由物理 WAN 与 IPv6 状态",
                status,
                current: cur_desc,
                recommended: "纯路由模式下物理 WAN 口（如 2.5G LAN1）正常联网获取 IP 且 IPv6 就绪".to_string(),
                impact: "物理 WAN 口未获取到 IP 或拨号异常会导致无法联网".to_string(),
                auto_fixable: false,
                points: pts,
            });
        } else {
            let pon_online = is_pon_online(cur);
            let pon_has_live = !cur.pon_o_state.is_empty()
                || !cur.pon_auth_status.is_empty()
                || cur.pon_service_ready.is_some();
            let pon_state_label = if !cur.pon_o_state.is_empty() {
                cur.pon_o_state.as_str()
            } else if cur.pon_auth_status.eq_ignore_ascii_case("authenticated") {
                "EPON 已认证"
            } else if cur.pon_service_ready == Some(true) {
                "已就绪"
            } else {
                "未知"
            };
            let rx_ok = cur
                .pon_rx_dbm
                .map(|r| (-27.0..=-7.0).contains(&r))
                .unwrap_or(false);
            let rx_bad = cur
                .pon_rx_dbm
                .map(|r| !(-28.0..=-6.0).contains(&r))
                .unwrap_or(false);

            let (status, pts, cur_desc) = if pon_has_live && !pon_online {
                (
                    "critical",
                    0,
                    format!("光口未注册成功（当前状态 {pon_state_label}，非 O5 / EPON_LINK_UP）"),
                )
            } else if rx_bad {
                (
                    "critical",
                    2,
                    format!(
                        "光功率异常（收光 {:.2} dBm，建议 -27 ~ -8 dBm）",
                        cur.pon_rx_dbm.unwrap_or(0.0)
                    ),
                )
            } else if !proto_ok && cur.wan_ipv4.is_empty() {
                ("critical", 0, "未配置有效的 WAN 上网协议且未获取到 IPv4 地址".to_string())
            } else if pon_online && !cur.wan_ipv4.is_empty() && rx_ok && cur.ipv6_ready {
                (
                    "optimal",
                    10,
                    format!(
                        "PON {pon_state_label} 正常（收光 {:.2} dBm），{} 已获 IP {}，IPv6 就绪",
                        cur.pon_rx_dbm.unwrap_or(0.0),
                        cur.wan_proto,
                        cur.wan_ipv4
                    ),
                )
            } else if pon_online && !cur.wan_ipv4.is_empty() {
                (
                    "warn",
                    7,
                    format!(
                        "PON {pon_state_label} 在线，{} 已获 IP {}，{}",
                        cur.wan_proto,
                        cur.wan_ipv4,
                        if cur.ipv6_ready {
                            "光功率待复核"
                        } else {
                            "IPv6 未就绪"
                        }
                    ),
                )
            } else {
                // Config present, live PON/IPv4 uncollected -> honest warn, not 10/10
                (
                    "warn",
                    5,
                    format!(
                        "WAN 协议已设为 {}{}，光口注册/在线 IP 实机状态未采集",
                        if cur.wan_proto.is_empty() {
                            "未配置"
                        } else {
                            cur.wan_proto.as_str()
                        },
                        if cur.ipv6_ready { "，IPv6 配置就绪" } else { "" }
                    ),
                )
            };
            checks.push(AuditCheck {
                id: "wan_pon",
                category: "宽带与光路",
                title: "宽带拨号、光口注册与 IPv6",
                status,
                current: cur_desc,
                recommended: "光口处于 O5 / EPON_LINK_UP 注册态、收光在 -27~-8 dBm，WAN 已获 IP 且 IPv6 就绪".to_string(),
                impact: "光衰过大、PON 未注册上线或拨号异常会直接导致丢包、限速或无法联网".to_string(),
                auto_fixable: false,
                points: pts,
            });
        }
    }

    // 7. DNS Upstreams & Memory-Slim Cache (10 pts; aligns with v4.0.2 2000-entry budget & ipsec-gw split DNS)
    {
        let srv_label = if cur.dns_servers.is_empty() {
            "运营商原生 DNS".to_string()
        } else {
            cur.dns_servers.join(", ")
        };

        let (status, pts, cur_desc) = if !cur.has_dhcp_uci {
            ("critical", 0, "未读取到 DNS/DHCP 配置 (/etc/config/dhcp)".to_string())
        } else if cur.dns_cachesize == 0 {
            (
                "critical",
                2,
                format!("DNS 本地缓存已禁用 (cachesize=0)，上游：{srv_label}"),
            )
        } else if cur.ipsec_gw_dns_active && cur.dns_cachesize >= OPTIMAL_MIN_DNS_CACHESIZE {
            (
                "optimal",
                10,
                format!(
                    "已启用分流 DNS + 精简省内存缓存（{} 条{}）",
                    cur.dns_cachesize,
                    if cur.rebind_protection {
                        "，重绑定保护已开启"
                    } else {
                        ""
                    }
                ),
            )
        } else if cur.dns_cachesize >= OPTIMAL_MIN_DNS_CACHESIZE && cur.rebind_protection {
            (
                "optimal",
                10,
                format!(
                    "DNS 精简省内存缓存 {} 条，重绑定保护已开启，上游：{srv_label}",
                    cur.dns_cachesize
                ),
            )
        } else {
            (
                "warn",
                5,
                format!(
                    "DNS 缓存 {} 条（推荐 {RECOMMENDED_DNS_CACHESIZE} 条省内存配置），重绑定保护{}，上游：{srv_label}",
                    cur.dns_cachesize,
                    if cur.rebind_protection { "开启" } else { "关闭" }
                ),
            )
        };
        checks.push(AuditCheck {
            id: "dns_cache",
            category: "DNS 解析",
            title: "DNS 上游与精简解析缓存",
            status,
            current: cur_desc,
            recommended: "配置 2000 条省内存本地解析缓存 + 开启重绑定保护；启用 ipsec-gw 分流时自动保护分流 DNS".to_string(),
            impact: "DNS 缓存过小或上游响应慢会导致网页首屏卡顿；过大缓存则会额外占用路由器内存".to_string(),
            auto_fixable: true,
            points: pts,
        });
    }

    let score: u64 = checks.iter().map(|c| c.points).sum::<u64>().min(100);
    let optimal_count = checks.iter().filter(|c| c.status == "optimal").count() as u64;
    let issue_count = (checks.len() as u64).saturating_sub(optimal_count);

    AuditReport {
        score,
        optimal_count,
        issue_count,
        current: cur.clone(),
        checks,
    }
}

// ============================================================================
// Live OpenWrt Execution Helpers (strictly gated off in tests & sysroot mode)
// ============================================================================

fn is_live_execution(sysroot: Option<&Path>, tx_state_dir: &Path) -> bool {
    !cfg!(test) && sysroot.is_none() && crate::live_hw::is_live_openwrt(tx_state_dir)
}

fn setup_done_path(sysroot: Option<&Path>) -> PathBuf {
    resolve_in_sysroot(sysroot, SETUP_DONE_MARKER_PATH)
}

fn is_setup_completed(sysroot: Option<&Path>) -> bool {
    setup_done_path(sysroot).is_file()
}

/// Atomically persist `/etc/ferro-setup.done` (under `sysroot` during isolated tests, or
/// on real OpenWrt hardware when `is_live_execution` is true).
fn mark_setup_completed(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    reason: &str,
) -> Result<bool, String> {
    if sysroot.is_none() && !is_live_execution(sysroot, tx_state_dir) {
        return Ok(false);
    }
    let path = setup_done_path(sysroot);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建完成标记目录: {e}"))?;
    }
    let content = format!(
        "completed=1\nreason={reason}\ntimestamp={}\n",
        realtime_sec()
    );
    write_file_atomic(&path, &content)?;
    Ok(true)
}

fn uci_set_live(key: &str, val: &str, sensitive: bool) -> Result<(), String> {
    let arg = format!("{key}={val}");
    let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout("uci", &["set", &arg], 3000)?;
    if code != 0 {
        if sensitive {
            return Err(format!("uci set {key} 失败 (exit {code})"));
        }
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("uci set {key} 失败 (exit {code})")
        } else {
            format!("uci set {key} 失败: {msg}")
        });
    }
    Ok(())
}

fn uci_delete_quiet_live(key: &str) {
    let _ = crate::live_hw::run_cmd_capture_timeout("uci", &["-q", "delete", key], 3000);
}

fn uci_add_list_live(key: &str, val: &str) -> Result<(), String> {
    let arg = format!("{key}={val}");
    let (code, _, stderr) =
        crate::live_hw::run_cmd_capture_timeout("uci", &["add_list", &arg], 3000)?;
    if code != 0 {
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("uci add_list {key} 失败 (exit {code})")
        } else {
            format!("uci add_list {key} 失败: {msg}")
        });
    }
    Ok(())
}

fn uci_commit_live(pkg: &str) -> Result<(), String> {
    let (code, _, stderr) =
        crate::live_hw::run_cmd_capture_timeout("uci", &["commit", pkg], 3000)?;
    if code != 0 {
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("uci commit {pkg} 失败 (exit {code})")
        } else {
            format!("uci commit {pkg} 失败: {msg}")
        });
    }
    Ok(())
}

fn run_reload_sync(program: &str, args: &[&str], timeout_ms: u64) -> Result<(), String> {
    let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(program, args, timeout_ms)?;
    if code != 0 {
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("{program} 执行失败 (exit {code})")
        } else {
            format!("{program} 执行失败: {msg}")
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WifiReloadPlan {
    None,
    /// Full dual-band `/sbin/wifi down` -> 1s -> `/sbin/wifi up` so OpenWrt 25.12 + mt7996e
    /// MLO (`zte-mld0`) never loses 2.4G `link0` after a single-radio UCI change.
    FullDualBandRestart,
    /// Invoke `/usr/sbin/zte-wifi7 set-mlo <0|1>` to atomically merge/split MLO config.
    ToggleMlo(bool),
}

/// Decide the safest non-destructive wireless reload strategy without partial `wifi reload`.
fn select_wifi_reload_plan(
    has_wifi7_bin: bool,
    before_mlo: bool,
    before_mlo_active: Option<bool>,
    want_mlo: bool,
    uci_dirty: bool,
) -> WifiReloadPlan {
    if has_wifi7_bin && before_mlo != want_mlo {
        return WifiReloadPlan::ToggleMlo(want_mlo);
    }
    if uci_dirty || (want_mlo && before_mlo && before_mlo_active != Some(true)) {
        return WifiReloadPlan::FullDualBandRestart;
    }
    WifiReloadPlan::None
}

/// Dispatch connectivity-sensitive reloads (`network reload`, `zte-wifi7 set-mlo`)
/// on a short 150ms delay so the HTTP 200 JSON receipt finishes reaching the browser first.
fn spawn_delayed_reload(program: &'static str, args: Vec<String>) {
    let _ = thread::Builder::new()
        .name("ferro-setup-reload".to_string())
        .spawn(move || {
            thread::sleep(Duration::from_millis(150));
            let _ = Command::new(program)
                .args(&args)
                .env_remove("LD_PRELOAD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        });
}

/// Full dual-band wireless restart (`/sbin/wifi down` -> 1s -> `/sbin/wifi up`) on a background
/// thread after a 300ms HTTP-flush grace delay.
///
/// Prevents OpenWrt 25.12 + `mt7996e` partial `wifi reload` from dropping 2.4G `link0` on shared
/// MLO interface `zte-mld0` whenever only a single radio's UCI options change.
fn spawn_delayed_wifi_full_restart() {
    let _ = thread::Builder::new()
        .name("ferro-setup-wifi-restart".to_string())
        .spawn(move || {
            thread::sleep(Duration::from_millis(300));
            let wifi_bin = if Path::new("/sbin/wifi").exists() {
                "/sbin/wifi"
            } else {
                "wifi"
            };
            let _ = Command::new(wifi_bin)
                .arg("down")
                .env_remove("LD_PRELOAD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            thread::sleep(Duration::from_secs(1));
            let _ = Command::new(wifi_bin)
                .arg("up")
                .env_remove("LD_PRELOAD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        });
}

// ============================================================================
// Public HTTP Handlers
// ============================================================================

/// `GET /api/system/setup/audit`
///
/// Inspects real UCI configurations (`/etc/config/{network,firewall,wireless,sqm-npu,dhcp,lowlat}`)
/// and live ZX279133 hardware telemetry (`pon home`, `npu-status`, `wifi7`, `sqm`, `ponctl`)
/// to diagnose throughput bottlenecks and compute an honest 0..100 score.
pub fn handle_setup_audit(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cur = collect_audit_current(sysroot);
    let report = evaluate_audit(&cur);
    let setup_completed = is_setup_completed(sysroot);

    let has_any_source = cur.has_network_uci
        || cur.has_firewall_uci
        || cur.has_wireless_uci
        || cur.has_sqm_uci
        || cur.has_dhcp_uci
        || cur.npu_ready.is_some();
    let hw_prog = match cur.npu_ready {
        Some(true) if cur.flow_offloading && cur.flow_offloading_hw => HwProgrammed::True,
        Some(false) => HwProgrammed::False,
        _ => HwProgrammed::NotApplicable,
    };
    let receipt = build_read_receipt(
        board,
        has_any_source,
        hw_prog,
        format!(
            "guided setup audit completed: score={}/100 ({} optimal, {} issues)",
            report.score, report.optimal_count, report.issue_count
        ),
    );

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("setup_completed", setup_completed);
    w.kv_u64("score", report.score);
    w.kv_u64("optimal_count", report.optimal_count);
    w.kv_u64("issue_count", report.issue_count);

    w.key_obj("current");
    w.kv_str("wan_proto", &report.current.wan_proto);
    w.kv_str("wan_device", &report.current.wan_device);
    w.kv_str("wan_username", &report.current.wan_username);
    w.kv_str("wan_ipv4", &report.current.wan_ipv4);
    w.kv_bool("pon_disabled", report.current.pon_disabled);
    w.kv_str("pon_o_state", &report.current.pon_o_state);
    w.kv_str("pon_mode", &report.current.pon_mode);
    w.kv_bool(
        "pon_online",
        if report.current.pon_disabled {
            !report.current.wan_ipv4.is_empty()
        } else {
            is_pon_online(&report.current)
        },
    );
    match report.current.pon_rx_dbm {
        Some(v) => w.kv_f64("pon_rx_dbm", v, 2),
        None => w.kv_null("pon_rx_dbm"),
    }
    w.kv_u64("down_mbps", report.current.down_mbps);
    w.kv_u64("up_mbps", report.current.up_mbps);
    w.kv_bool("sqm_enabled", report.current.sqm_enabled);
    w.kv_bool("sqm_autorate", report.current.sqm_autorate);
    w.kv_str("aql_mode", &report.current.aql_mode);
    w.kv_str("tcp_cc", &report.current.tcp_cc);
    w.kv_bool("flow_offloading", report.current.flow_offloading);
    w.kv_bool("flow_offloading_hw", report.current.flow_offloading_hw);
    w.kv_bool("synflood_protect", report.current.synflood_protect);
    match report.current.npu_ready {
        Some(b) => w.kv_bool("npu_ready", b),
        None => w.kv_null("npu_ready"),
    }
    match report.current.woe_active {
        Some(b) => w.kv_bool("woe_active", b),
        None => w.kv_null("woe_active"),
    }
    w.kv_u64("packet_steering", report.current.packet_steering);
    w.kv_u64("steering_flows", report.current.steering_flows);
    w.kv_str("cpu_governor", &report.current.cpu_governor);
    match report.current.cpu_max_khz {
        Some(k) if k > 0 => w.kv_u64("cpu_max_mhz", k / 1000),
        _ => w.kv_null("cpu_max_mhz"),
    }
    match report.current.cpu_cur_khz {
        Some(k) if k > 0 => w.kv_u64("cpu_cur_mhz", k / 1000),
        _ => w.kv_null("cpu_cur_mhz"),
    }
    w.kv_str("wifi_ssid", &report.current.wifi_ssid);
    w.kv_str("wifi_5g_htmode", &report.current.wifi_5g_htmode);
    w.kv_str("wifi_5g_channel", &report.current.wifi_5g_channel);
    w.kv_str("wifi_5g_configured_channel", &report.current.wifi_5g_configured_channel);
    w.kv_str("wifi_2g_channel", &report.current.wifi_2g_channel);
    w.kv_str("wifi_country", &report.current.wifi_country);
    w.kv_bool("wifi_mlo", report.current.wifi_mlo);
    match report.current.wifi_mlo_active {
        Some(b) => w.kv_bool("wifi_mlo_active", b),
        None => w.kv_null("wifi_mlo_active"),
    }
    match report.current.wifi_mlo_supported {
        Some(b) => w.kv_bool("wifi_mlo_supported", b),
        None => w.kv_null("wifi_mlo_supported"),
    }
    w.kv_str("wifi_mlo_reason", &report.current.wifi_mlo_reason);
    w.key_arr("dns_servers");
    for srv in &report.current.dns_servers {
        w.val_str(srv);
    }
    w.end_arr();
    w.kv_u64("dns_cachesize", report.current.dns_cachesize);
    w.kv_bool("rebind_protection", report.current.rebind_protection);
    w.kv_bool("ipsec_gw_dns_active", report.current.ipsec_gw_dns_active);
    w.kv_bool("ipv6_ready", report.current.ipv6_ready);
    w.end_obj();

    w.key_arr("checks");
    for chk in &report.checks {
        w.begin_obj();
        w.kv_str("id", chk.id);
        w.kv_str("category", chk.category);
        w.kv_str("title", chk.title);
        w.kv_str("status", chk.status);
        w.kv_str("current", &chk.current);
        w.kv_str("recommended", &chk.recommended);
        w.kv_str("impact", &chk.impact);
        w.kv_bool("auto_fixable", chk.auto_fixable);
        w.end_obj();
    }
    w.end_arr();

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/system/setup/optimize`
///
/// Applies validated optimal configuration across WAN, hardware NAT offload & multi-core RPS,
/// SQM QoS / BBR / AQL, Wi-Fi 7 (160MHz + CN + MLO), and DNS cache/upstreams.
pub fn handle_setup_optimize(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let Ok(body) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "请求体不是有效 UTF-8", req_id);
    };

    // 0. Lightweight dismiss action (`{"action":"dismiss"}`): mark completed without touching UCI
    if let Some(action_raw) = extract_json_string(body, "action") {
        let action = action_raw.trim();
        if !action.is_empty() {
            if let Err(e) = validate_safe_input(action, 32, false) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
            }
            if action == "dismiss" {
                let written = match mark_setup_completed(sysroot, tx_state_dir, "dismiss") {
                    Ok(w) => w,
                    Err(e) => {
                        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, req_id);
                    }
                };
                let setup_completed = written || is_setup_completed(sysroot);
                let receipt = build_write_receipt(
                    board,
                    HwProgrammed::NotApplicable,
                    "setup wizard dismissed and persisted to /etc/ferro-setup.done",
                );
                let mut w = JsonWriter::with_capacity(512);
                w.begin_obj();
                write_board_header(&mut w, board);
                w.kv_bool("ok", true);
                w.kv_str("action", "dismiss");
                w.kv_bool("setup_completed", setup_completed);
                w.kv_str("note", "已标记新手配置完成，后续不再在顶栏提示");
                w.key("receipt");
                receipt.write_json(&mut w);
                w.end_obj();
                return HttpResponse::json(200, w.into_string());
            }
            if !matches!(action, "optimize" | "apply") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "action 仅支持 optimize、apply 或 dismiss",
                    req_id,
                );
            }
        }
    }

    // 1. Parse & strictly validate all inputs BEFORE touching any config
    let profile_str = extract_json_string(body, "profile").unwrap_or_else(|| "max_speed".to_string());
    if let Err(e) = validate_safe_input(&profile_str, 32, false) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
    }
    let Some(profile) = OptimizeProfile::parse(&profile_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "profile 仅支持 max_speed、gaming 或 balanced",
            req_id,
        );
    };

    let wan_action_str =
        extract_json_string(body, "wan_action").unwrap_or_else(|| "keep".to_string());
    if let Err(e) = validate_safe_input(&wan_action_str, 16, false) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
    }
    let Some(wan_action) = WanAction::parse(&wan_action_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "wan_action 仅支持 keep、pppoe 或 dhcp",
            req_id,
        );
    };

    let dns_preset_str =
        extract_json_string(body, "dns_preset").unwrap_or_else(|| "keep".to_string());
    if let Err(e) = validate_safe_input(&dns_preset_str, 16, false) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", e, req_id);
    }
    let Some(dns_preset) = DnsPreset::parse(&dns_preset_str) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "dns_preset 仅支持 keep、cn_fast 或 isp",
            req_id,
        );
    };

    if has_negative_json_number(body, "down_mbps") || has_negative_json_number(body, "up_mbps") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "宽带上下行带宽不能为负数",
            req_id,
        );
    }
    let down_req = extract_json_u64(body, "down_mbps");
    let up_req = extract_json_u64(body, "up_mbps");
    if let Some(d) = down_req {
        if d > 0 && !(MIN_DOWN_MBPS..=MAX_MBPS).contains(&d) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "down_mbps 须在 10 ~ 10000 Mbps 之间",
                req_id,
            );
        }
    }
    if let Some(u) = up_req {
        if u > 0 && !(MIN_UP_MBPS..=MAX_MBPS).contains(&u) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "up_mbps 须在 5 ~ 10000 Mbps 之间",
                req_id,
            );
        }
    }

    let pppoe_user = extract_json_string(body, "pppoe_user").unwrap_or_default();
    let pppoe_pass = extract_json_string(body, "pppoe_pass").unwrap_or_default();
    let wifi_ssid = extract_json_string(body, "wifi_ssid").unwrap_or_default();
    let wifi_password = extract_json_string(body, "wifi_password").unwrap_or_default();

    // Unconditionally validate any supplied string fields to reject injection attempts early.
    if !pppoe_user.is_empty() && validate_safe_input(&pppoe_user, 128, false).is_err() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "PPPoE 宽带账号包含非法字符或超出长度限制",
            req_id,
        );
    }
    if !pppoe_pass.is_empty() && validate_safe_input(&pppoe_pass, 128, false).is_err() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "PPPoE 密码包含非法字符或超出长度限制",
            req_id,
        );
    }
    if !wifi_ssid.is_empty() && validate_safe_input(&wifi_ssid, 32, true).is_err() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "Wi-Fi 名称须在 32 字节以内且不含禁止字符",
            req_id,
        );
    }
    if !wifi_password.is_empty() {
        if wifi_password.len() < 8 || wifi_password.len() > 63 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "Wi-Fi 密码长度须在 8 ~ 63 个字符之间",
                req_id,
            );
        }
        if validate_safe_input(&wifi_password, 63, true).is_err() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "Wi-Fi 密码包含非法字符",
                req_id,
            );
        }
    }

    let hw_offload_optimize = extract_bool_flex(body, "hw_offload_optimize").unwrap_or(true);
    let qos_optimize = extract_bool_flex(body, "qos_optimize").unwrap_or(true);
    let wifi_optimize = extract_bool_flex(body, "wifi_optimize").unwrap_or(true);
    let wifi_mlo = extract_bool_flex(body, "wifi_mlo").unwrap_or(true);
    let dns_optimize = extract_bool_flex(body, "dns_optimize").unwrap_or(true);

    // 2. Capture pre-optimization audit state
    let before_cur = collect_audit_current(sysroot);
    let before_report = evaluate_audit(&before_cur);

    if wan_action == WanAction::Pppoe
        && pppoe_user.is_empty()
        && before_cur.wan_username.is_empty()
    {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "切换为 PPPoE 拨号时必须填写宽带账号",
            req_id,
        );
    }

    let eff_down_mbps = match down_req {
        Some(v) if v > 0 => v,
        _ => {
            if before_cur.down_mbps >= 300 {
                before_cur.down_mbps
            } else {
                DEFAULT_DOWN_MBPS
            }
        }
    };
    let eff_up_mbps = match up_req {
        Some(v) if v > 0 => v,
        _ => {
            if before_cur.up_mbps >= 20 {
                before_cur.up_mbps
            } else {
                DEFAULT_UP_MBPS
            }
        }
    };

    let live = is_live_execution(sysroot, tx_state_dir);
    let mut projected = before_cur.clone();
    let mut steps: Vec<OptimizeStep> = Vec::with_capacity(5);
    let mut need_network_reload = false;
    let mut need_firewall_reload = false;
    let mut wifi_reload_plan = WifiReloadPlan::None;

    // ------------------------------------------------------------------------
    // Step 1: WAN configuration (default keep -> never interrupts broadband)
    // ------------------------------------------------------------------------
    match wan_action {
        WanAction::Keep => {
            steps.push(OptimizeStep {
                id: "wan",
                title: "宽带上网设置",
                status: "skipped",
                detail: "保持当前宽带拨号设置不变，避免误断网".to_string(),
            });
        }
        WanAction::Pppoe => {
            let mut ok = true;
            let mut err_msg = String::new();
            if live {
                let res = (|| -> Result<(), String> {
                    uci_set_live("network.wan", "interface", false)?;
                    uci_set_live("network.wan.proto", "pppoe", false)?;
                    if !pppoe_user.is_empty() {
                        uci_set_live("network.wan.username", &pppoe_user, false)?;
                    }
                    if !pppoe_pass.is_empty() {
                        uci_set_live("network.wan.password", &pppoe_pass, true)?;
                    }
                    uci_commit_live("network")
                })();
                if let Err(e) = res {
                    ok = false;
                    err_msg = e;
                } else {
                    need_network_reload = true;
                }
            }
            if ok {
                projected.has_network_uci = true;
                projected.wan_proto = "pppoe".to_string();
                if !pppoe_user.is_empty() {
                    projected.wan_username = pppoe_user.clone();
                }
                let detail = if !pppoe_pass.is_empty() {
                    "已配置 PPPoE 宽带拨号并更新账号与密码（密码已脱敏不回显）".to_string()
                } else if !pppoe_user.is_empty() {
                    "已配置 PPPoE 宽带拨号并更新宽带账号（保持原密码）".to_string()
                } else {
                    "已切换为 PPPoE 宽带拨号（沿用既有账号配置）".to_string()
                };
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "applied",
                    detail,
                });
            } else {
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "failed",
                    detail: err_msg,
                });
            }
        }
        WanAction::Dhcp => {
            let mut ok = true;
            let mut err_msg = String::new();
            if live {
                let res = (|| -> Result<(), String> {
                    uci_set_live("network.wan", "interface", false)?;
                    uci_set_live("network.wan.proto", "dhcp", false)?;
                    uci_delete_quiet_live("network.wan.username");
                    uci_delete_quiet_live("network.wan.password");
                    uci_commit_live("network")
                })();
                if let Err(e) = res {
                    ok = false;
                    err_msg = e;
                } else {
                    need_network_reload = true;
                }
            }
            if ok {
                projected.has_network_uci = true;
                projected.wan_proto = "dhcp".to_string();
                projected.wan_username.clear();
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "applied",
                    detail: "已切换为自动获取 IP (DHCP) 模式".to_string(),
                });
            } else {
                steps.push(OptimizeStep {
                    id: "wan",
                    title: "宽带上网设置",
                    status: "failed",
                    detail: err_msg,
                });
            }
        }
    }

    // ------------------------------------------------------------------------
    // Step 2: Hardware NAT Offload + Dual-Core Hardware IRQ Isolation + CPU Freq
    // ------------------------------------------------------------------------
    if !hw_offload_optimize {
        steps.push(OptimizeStep {
            id: "hw_offload",
            title: "NPU 硬件卸载与双核中断隔离",
            status: "skipped",
            detail: "未勾选硬件 NAT 卸载与双核硬件中断隔离优化".to_string(),
        });
    } else {
        let mut ok = true;
        let mut err_msg = String::new();
        if live {
            let fw_uci = parse_uci_file(Path::new("/etc/config/firewall"));
            let fw_ref = find_uci_section_ref(&fw_uci, "firewall", "defaults", |_| true)
                .unwrap_or_else(|| "firewall.@defaults[0]".to_string());
            let net_uci = parse_uci_file(Path::new("/etc/config/network"));
            let net_gref = find_uci_section_ref(&net_uci, "network", "globals", |_| true);

            let fw_dirty = !before_cur.has_firewall_uci
                || !before_cur.flow_offloading
                || !before_cur.flow_offloading_hw
                || !before_cur.synflood_protect;
            let net_dirty = !before_cur.has_network_uci || before_cur.packet_steering != 0;

            let res = (|| -> Result<(), String> {
                uci_set_live(&format!("{fw_ref}.flow_offloading"), "1", false)?;
                uci_set_live(&format!("{fw_ref}.flow_offloading_hw"), "1", false)?;
                uci_set_live(&format!("{fw_ref}.synflood_protect"), "1", false)?;
                uci_commit_live("firewall")?;
                if fw_dirty {
                    need_firewall_reload = true;
                }

                // Keep/restore `packet_steering=0` for ZX279133 dual-core hardware IRQ isolation
                // (CPU0: wired/PON/WOE/IPsec; CPU1: Wi-Fi 7 mt7996e). Never force software RPS=1.
                let gref = match net_gref {
                    Some(r) => r,
                    None => {
                        uci_set_live("network.globals", "globals", false)?;
                        "network.globals".to_string()
                    }
                };
                uci_set_live(&format!("{gref}.packet_steering"), "0", false)?;
                uci_delete_quiet_live(&format!("{gref}.steering_flows"));
                if before_cur.bridge_upstream_bare_pon || !before_cur.l2br_pon_omci_unmapped.is_empty()
                {
                    let _ = crate::live_hw::enable_l2br_untagged_params(None);
                    if net_uci
                        .iter()
                        .any(|s| s.stype == "interface" && s.name == "wan_bridge")
                    {
                        let _ = uci_set_live("network.wan_bridge.l2br_untagged", "1", false);
                    }
                }
                uci_commit_live("network")?;
                if net_dirty {
                    need_network_reload = true;
                }

                // Ensure `g100s-lowlat` IRQ isolation daemon is enabled/started if installed
                if Path::new("/etc/init.d/g100s-lowlat").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/g100s-lowlat",
                        &["enable"],
                        3000,
                    );
                    if before_cur.lowlat_stopped {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/g100s-lowlat",
                            &["start"],
                            5000,
                        );
                    }
                }

                // Keep/restore `cpufreq` `performance @ 1200 MHz` (respects strict 1200 MHz OPP ceiling)
                if Path::new("/etc/init.d/cpufreq").exists()
                    && (before_cur.cpu_governor != "performance"
                        || before_cur.cpu_max_khz != Some(SAFE_CPU_MAX_KHZ))
                {
                    let cf_uci = parse_uci_file(Path::new("/etc/config/cpufreq"));
                    let cf_ref = find_uci_section_ref(&cf_uci, "cpufreq", "cpufreq", |_| true)
                        .or_else(|| find_uci_section_ref(&cf_uci, "cpufreq", "settings", |_| true))
                        .unwrap_or_else(|| "cpufreq.@cpufreq[0]".to_string());
                    let _ = uci_set_live(&format!("{cf_ref}.governor"), "performance", false);
                    let _ = uci_set_live(
                        &format!("{cf_ref}.minfreq"),
                        &SAFE_CPU_MIN_KHZ.to_string(),
                        false,
                    );
                    let _ = uci_set_live(
                        &format!("{cf_ref}.maxfreq"),
                        &SAFE_CPU_MAX_KHZ.to_string(),
                        false,
                    );
                    if uci_commit_live("cpufreq").is_ok() {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/cpufreq",
                            &["restart"],
                            4000,
                        );
                    }
                }
                Ok(())
            })();
            if let Err(e) = res {
                ok = false;
                err_msg = e;
            }
        }

        if ok {
            projected.has_firewall_uci = true;
            projected.has_network_uci = true;
            projected.flow_offloading = true;
            projected.flow_offloading_hw = true;
            projected.synflood_protect = true;
            projected.packet_steering = 0;
            projected.steering_flows = 0;
            projected.cpu_governor = "performance".to_string();
            projected.cpu_max_khz = Some(SAFE_CPU_MAX_KHZ);
            projected.lowlat_stopped = false;
            steps.push(OptimizeStep {
                id: "hw_offload",
                title: "NPU 硬件卸载与双核中断隔离",
                status: "applied",
                detail: "已开启软件+NPU 硬件 NAT 卸载与 SYN 防护，保持双核硬件 IRQ 隔离 (packet_steering=0)、g100s-lowlat 与 CPU 满速 (performance @ 1200 MHz)".to_string(),
            });
        } else {
            steps.push(OptimizeStep {
                id: "hw_offload",
                title: "NPU 硬件卸载与双核中断隔离",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Step 3: Smart QoS (sqm-npu) + TCP BBR + Lowlat AQL
    // ------------------------------------------------------------------------
    if !qos_optimize {
        steps.push(OptimizeStep {
            id: "qos",
            title: "智能流控 QoS 与拥塞控制",
            status: "skipped",
            detail: "未勾选智能流控与拥塞控制优化".to_string(),
        });
    } else {
        let (target_down_kbps, target_up_kbps, target_autorate, sqm_profile, target_aql) =
            match profile {
                OptimizeProfile::MaxSpeed => (
                    eff_down_mbps.saturating_mul(1000),
                    eff_up_mbps.saturating_mul(1000),
                    false,
                    "throughput",
                    "auto",
                ),
                OptimizeProfile::Gaming => (
                    eff_down_mbps.saturating_mul(950),
                    eff_up_mbps.saturating_mul(950),
                    true,
                    "gaming",
                    "gaming",
                ),
                OptimizeProfile::Balanced => (
                    eff_down_mbps.saturating_mul(1000),
                    eff_up_mbps.saturating_mul(1000),
                    true,
                    "smart",
                    "auto",
                ),
            };
        let target_cc = "bbr";

        let mut ok = true;
        let mut err_msg = String::new();
        if live {
            let res = (|| -> Result<(), String> {
                uci_set_live("sqm-npu.wan", "wan", false)?;
                uci_set_live("sqm-npu.wan.enabled", "1", false)?;
                uci_set_live("sqm-npu.wan.download", &target_down_kbps.to_string(), false)?;
                uci_set_live("sqm-npu.wan.upload", &target_up_kbps.to_string(), false)?;
                uci_set_live(
                    "sqm-npu.wan.autorate",
                    if target_autorate { "1" } else { "0" },
                    false,
                )?;
                uci_set_live("sqm-npu.wan.profile", sqm_profile, false)?;
                uci_set_live("sqm-npu.wan.aql_mode", target_aql, false)?;
                uci_commit_live("sqm-npu")?;

                // Apply TCP congestion control (BBR)
                if Path::new("/usr/sbin/zte-npu-status").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/zte-npu-status",
                        &["set-tcp-cc", target_cc],
                        3000,
                    );
                }
                if let Ok(avail) =
                    fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
                {
                    if avail.split_ascii_whitespace().any(|tok| tok == target_cc) {
                        let _ = fs::write(
                            "/proc/sys/net/ipv4/tcp_congestion_control",
                            format!("{target_cc}\n"),
                        );
                    }
                }

                // Apply AQL via zte-lowlat
                if Path::new("/usr/sbin/zte-lowlat").exists() {
                    run_reload_sync("/usr/sbin/zte-lowlat", &["set-aql", target_aql], 5000)?;
                }

                // Reload sqm-npu service (fallback to sqm-npu-ctl apply)
                if Path::new("/etc/init.d/sqm-npu").exists() {
                    run_reload_sync("/etc/init.d/sqm-npu", &["reload"], 8000)?;
                } else if Path::new("/usr/sbin/sqm-npu-ctl").exists() {
                    run_reload_sync("/usr/sbin/sqm-npu-ctl", &["apply"], 8000)?;
                }
                Ok(())
            })();
            if let Err(e) = res {
                ok = false;
                err_msg = e;
            }
        }

        if ok {
            projected.has_sqm_uci = true;
            projected.sqm_enabled = true;
            projected.down_mbps = (target_down_kbps / 1000).max(1);
            projected.up_mbps = (target_up_kbps / 1000).max(1);
            projected.sqm_autorate = target_autorate;
            projected.aql_mode = target_aql.to_string();
            projected.tcp_cc = target_cc.to_string();

            let headroom_note = if profile == OptimizeProfile::Gaming {
                "（含 95% 防缓冲膨胀余量）"
            } else {
                ""
            };
            steps.push(OptimizeStep {
                id: "qos",
                title: "智能流控 QoS 与拥塞控制",
                status: "applied",
                detail: format!(
                    "已按{}配置流控：下行 {} Mbps / 上行 {} Mbps{}，autorate={}，TCP CC=bbr，AQL={}",
                    profile.label(),
                    projected.down_mbps,
                    projected.up_mbps,
                    headroom_note,
                    if target_autorate { "开启" } else { "关闭" },
                    target_aql
                ),
            });
        } else {
            steps.push(OptimizeStep {
                id: "qos",
                title: "智能流控 QoS 与拥塞控制",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Step 4: Wi-Fi 7 Full-Speed (5G EHT160 + CN + MLO + optional SSID/key)
    // ------------------------------------------------------------------------
    if !wifi_optimize {
        steps.push(OptimizeStep {
            id: "wifi",
            title: "Wi-Fi 7 无线满速配置",
            status: "skipped",
            detail: "未勾选无线满速优化，保持当前无线配置不变".to_string(),
        });
    } else {
        let mut ok = true;
        let mut err_msg = String::new();
        let r5_name = if before_cur.wifi_5g_radio.is_empty() {
            "radio1".to_string()
        } else {
            before_cur.wifi_5g_radio.clone()
        };
        let r2_name = if before_cur.wifi_2g_radio.is_empty() {
            "radio0".to_string()
        } else {
            before_cur.wifi_2g_radio.clone()
        };

        let preserve_country = is_high_power_country(&before_cur.wifi_country);
        let target_country = if preserve_country {
            before_cur.wifi_country.to_ascii_uppercase()
        } else {
            "CN".to_string()
        };
        let mut pinned_5g_ch: Option<&'static str> = resolve_safe_fixed_channel(
            "5g",
            "EHT160",
            if !before_cur.wifi_5g_configured_channel.is_empty() {
                &before_cur.wifi_5g_configured_channel
            } else {
                &before_cur.wifi_5g_channel
            },
        );
        let mut pinned_2g_ch: Option<&'static str> =
            resolve_safe_fixed_channel("2g", "EHT40", &before_cur.wifi_2g_channel);

        if live {
            let wifi_uci = parse_uci_file(Path::new("/etc/config/wireless"));
            let r5_sec = wifi_uci
                .iter()
                .find(|s| s.stype == "wifi-device" && s.name == r5_name);
            let r2_sec = wifi_uci
                .iter()
                .find(|s| s.stype == "wifi-device" && s.name == r2_name);
            let has_r5 = r5_sec.is_some();
            let has_r2 = r2_sec.is_some();

            if let Some(sec) = r5_sec {
                let raw_ch5 = sec.opt("channel").unwrap_or("");
                pinned_5g_ch = resolve_safe_fixed_channel("5g", "EHT160", raw_ch5);
            }
            if let Some(sec) = r2_sec {
                let raw_ch2 = sec.opt("channel").unwrap_or("");
                let r2_ht = sec.opt("htmode").unwrap_or("EHT40");
                pinned_2g_ch = resolve_safe_fixed_channel("2g", r2_ht, raw_ch2);
            }

            let res = (|| -> Result<(), String> {
                let mut uci_dirty = false;
                if has_r5 || wifi_uci.is_empty() {
                    uci_set_live(&format!("wireless.{r5_name}.htmode"), "EHT160", false)?;
                    // NEVER leave channel="auto"/"0"/empty or >=149 on MT7993 single-wiphy EHT160!
                    if let Some(safe_ch5) = pinned_5g_ch {
                        uci_set_live(&format!("wireless.{r5_name}.channel"), safe_ch5, false)?;
                        uci_dirty = true;
                    }
                    // Respect existing high-power country codes (CN/HK/US/AU/SG/TW); only fill CN if empty/00/low-power.
                    if !preserve_country {
                        uci_set_live(&format!("wireless.{r5_name}.country"), &target_country, false)?;
                        uci_dirty = true;
                    }
                    uci_set_live(&format!("wireless.{r5_name}.disabled"), "0", false)?;
                    if !before_cur.wifi_5g_htmode.eq_ignore_ascii_case("EHT160")
                        || before_cur.wifi_5g_disabled
                    {
                        uci_dirty = true;
                    }
                }
                if has_r2 && r2_name != r5_name {
                    // NEVER leave 2.4G channel="auto"/"0"/empty on MT7993 single-wiphy!
                    if let Some(safe_ch2) = pinned_2g_ch {
                        uci_set_live(&format!("wireless.{r2_name}.channel"), safe_ch2, false)?;
                        uci_dirty = true;
                    }
                    if !preserve_country {
                        uci_set_live(&format!("wireless.{r2_name}.country"), &target_country, false)?;
                        uci_dirty = true;
                    }
                    uci_set_live(&format!("wireless.{r2_name}.disabled"), "0", false)?;
                    if before_cur.wifi_2g_disabled {
                        uci_dirty = true;
                    }
                }

                // Update ONLY the primary AP / MLO wifi-iface when SSID / key explicitly provided
                // (NEVER batch-overwrite unrelated guest/IoT/office SSIDs!).
                if !wifi_ssid.is_empty() || !wifi_password.is_empty() {
                    let target_ap_refs = select_primary_wifi_ap_refs(&wifi_uci, &r5_name, &r2_name);
                    if target_ap_refs.is_empty() {
                        return Err("未找到可安全修改的主 Wi-Fi AP 接口（已保护访客/IoT 等独立热点不被覆盖）".to_string());
                    }
                    for (ap_ref, enc) in &target_ap_refs {
                        if !wifi_ssid.is_empty() {
                            uci_set_live(&format!("{ap_ref}.ssid"), &wifi_ssid, false)?;
                            uci_dirty = true;
                        }
                        if !wifi_password.is_empty() {
                            if enc.is_empty() || enc == "none" {
                                uci_set_live(
                                    &format!("{ap_ref}.encryption"),
                                    "sae-mixed",
                                    false,
                                )?;
                            }
                            uci_set_live(&format!("{ap_ref}.key"), &wifi_password, true)?;
                            uci_dirty = true;
                        }
                    }
                }

                // Never force MLO on when live status explicitly reports unsupported (e.g. 802.11r conflict)
                let mlo_unsupported = wifi_mlo && before_cur.wifi_mlo_supported == Some(false);
                let effective_want_mlo = if mlo_unsupported {
                    before_cur.wifi_mlo
                } else {
                    wifi_mlo
                };

                // Fallback UCI mlo flag when zte-wifi7 helper is absent
                let has_wifi7_bin = Path::new("/usr/sbin/zte-wifi7").exists();
                if !has_wifi7_bin && !mlo_unsupported {
                    let primary_refs = select_primary_wifi_ap_refs(&wifi_uci, &r5_name, &r2_name);
                    if let Some((ap_ref, _)) = primary_refs.first() {
                        uci_set_live(
                            &format!("{ap_ref}.mlo"),
                            if effective_want_mlo { "1" } else { "0" },
                            false,
                        )?;
                        if before_cur.wifi_mlo != effective_want_mlo {
                            uci_dirty = true;
                        }
                    }
                }

                uci_commit_live("wireless")?;
                wifi_reload_plan = select_wifi_reload_plan(
                    has_wifi7_bin,
                    before_cur.wifi_mlo,
                    before_cur.wifi_mlo_active,
                    effective_want_mlo,
                    uci_dirty,
                );
                Ok(())
            })();
            if let Err(e) = res {
                ok = false;
                err_msg = e;
            }
        }

        if ok {
            let mlo_unsupported = wifi_mlo && before_cur.wifi_mlo_supported == Some(false);
            projected.has_wireless_uci = true;
            projected.wifi_5g_htmode = "EHT160".to_string();
            if let Some(safe_ch5) = pinned_5g_ch {
                projected.wifi_5g_channel = safe_ch5.to_string();
                projected.wifi_5g_configured_channel = safe_ch5.to_string();
            }
            if let Some(safe_ch2) = pinned_2g_ch {
                projected.wifi_2g_channel = safe_ch2.to_string();
            }
            projected.wifi_country = target_country.clone();
            projected.wifi_5g_disabled = false;
            projected.wifi_2g_disabled = false;
            projected.wifi_mlo = if mlo_unsupported {
                before_cur.wifi_mlo
            } else {
                wifi_mlo
            };
            if !wifi_ssid.is_empty() {
                projected.wifi_ssid = wifi_ssid.clone();
            }

            let mut parts = vec![
                if preserve_country {
                    format!("5GHz 已设为 EHT160 (160MHz)，保留高功率地区码 {target_country}")
                } else {
                    format!("5GHz 已设为 EHT160 (160MHz) + 地区码 {target_country} 满功率")
                },
                if preserve_country {
                    format!("2.4GHz 已启用并保留地区码 {target_country}")
                } else {
                    format!("2.4GHz 已启用并设为 {target_country}")
                },
                if mlo_unsupported {
                    format!(
                        "Wi-Fi 7 MLO 暂未开启（{}）",
                        if before_cur.wifi_mlo_reason.is_empty() {
                            "存在 802.11r 等配置冲突"
                        } else {
                            before_cur.wifi_mlo_reason.as_str()
                        }
                    )
                } else if wifi_mlo {
                    "Wi-Fi 7 MLO 已开启".to_string()
                } else {
                    "Wi-Fi 7 MLO 已按需关闭".to_string()
                },
            ];
            if let Some(safe_ch5) = pinned_5g_ch {
                parts.push(format!("5GHz 信道已固定为安全非 DFS 信道 {safe_ch5}"));
            }
            if let Some(safe_ch2) = pinned_2g_ch {
                parts.push(format!("2.4GHz 信道已固定为安全信道 {safe_ch2}"));
            }
            if !wifi_ssid.is_empty() {
                parts.push(format!("主 SSID 已更新为「{wifi_ssid}」"));
            }
            if !wifi_password.is_empty() {
                parts.push("Wi-Fi 密码已安全更新（已脱敏不回显）".to_string());
            } else if wifi_ssid.is_empty() {
                parts.push("保持现有 Wi-Fi 名称与密码不变".to_string());
            }
            steps.push(OptimizeStep {
                id: "wifi",
                title: "Wi-Fi 7 无线满速配置",
                status: "applied",
                detail: parts.join("；"),
            });
        } else {
            steps.push(OptimizeStep {
                id: "wifi",
                title: "Wi-Fi 7 无线满速配置",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Step 5: DNS Cache (2000 memory-slim) & Upstream Preset (protects ipsec-gw split DNS)
    // ------------------------------------------------------------------------
    if !dns_optimize {
        steps.push(OptimizeStep {
            id: "dns",
            title: "DNS 上游与精简解析缓存",
            status: "skipped",
            detail: "未勾选 DNS 优化，保持当前解析配置不变".to_string(),
        });
    } else {
        let mut ok = true;
        let mut err_msg = String::new();
        let protect_ipsec_dns = before_cur.ipsec_gw_dns_active;
        if live {
            let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
            let dns_ref = find_uci_section_ref(&dhcp_uci, "dhcp", "dnsmasq", |_| true)
                .unwrap_or_else(|| "dhcp.@dnsmasq[0]".to_string());

            let res = (|| -> Result<(), String> {
                uci_set_live(
                    &format!("{dns_ref}.cachesize"),
                    &RECOMMENDED_DNS_CACHESIZE.to_string(),
                    false,
                )?;
                uci_set_live(&format!("{dns_ref}.rebind_protection"), "1", false)?;
                // When ipsec-gw split DNS is active, skip overwriting upstream servers to protect routing!
                if !protect_ipsec_dns {
                    match dns_preset {
                        DnsPreset::Keep => {}
                        DnsPreset::CnFast => {
                            uci_delete_quiet_live(&format!("{dns_ref}.server"));
                            for srv in CN_FAST_DNS {
                                uci_add_list_live(&format!("{dns_ref}.server"), srv)?;
                            }
                        }
                        DnsPreset::Isp => {
                            uci_delete_quiet_live(&format!("{dns_ref}.server"));
                        }
                    }
                }
                uci_commit_live("dhcp")?;
                if Path::new("/etc/init.d/dnsmasq").exists() {
                    run_reload_sync("/etc/init.d/dnsmasq", &["reload"], 5000)?;
                }
                Ok(())
            })();
            if let Err(e) = res {
                ok = false;
                err_msg = e;
            }
        }

        if ok {
            projected.has_dhcp_uci = true;
            projected.dns_cachesize = RECOMMENDED_DNS_CACHESIZE;
            projected.rebind_protection = true;
            let preset_desc = if protect_ipsec_dns {
                "检测到已启用 ipsec-gw 分流 DNS，已保留原分流上游不覆盖"
            } else {
                match dns_preset {
                    DnsPreset::Keep => "保持当前上游 DNS 列表不变",
                    DnsPreset::CnFast => {
                        projected.dns_servers =
                            CN_FAST_DNS.iter().map(|s| (*s).to_string()).collect();
                        "上游已切换为国内极速公共 DNS (223.5.5.5, 119.29.29.29)"
                    }
                    DnsPreset::Isp => {
                        projected.dns_servers.clear();
                        "已清除静态上游覆盖，使用运营商原生 DNS"
                    }
                }
            };
            steps.push(OptimizeStep {
                id: "dns",
                title: "DNS 上游与精简解析缓存",
                status: "applied",
                detail: format!(
                    "已设置省内存 DNS 缓存 {RECOMMENDED_DNS_CACHESIZE} 条并开启防重绑定保护；{preset_desc}"
                ),
            });
        } else {
            steps.push(OptimizeStep {
                id: "dns",
                title: "DNS 上游与精简解析缓存",
                status: "failed",
                detail: err_msg,
            });
        }
    }

    // ------------------------------------------------------------------------
    // Selective Live Service Reloads (only reload services actually modified)
    // ------------------------------------------------------------------------
    if live {
        // Clear any legacy shadow TSV files so GET handlers read freshly committed UCI truth.
        if hw_offload_optimize {
            let _ = fs::remove_file(tx_state_dir.join("firewall_defaults.tsv"));
            let _ = fs::remove_file(tx_state_dir.join("wan_globals.tsv"));
        }
        if qos_optimize {
            let _ = fs::remove_file(tx_state_dir.join("qos_state.tsv"));
        }
        if dns_optimize {
            let _ = fs::remove_file(tx_state_dir.join("dns_settings.tsv"));
        }
        if need_firewall_reload && Path::new("/etc/init.d/firewall").exists() {
            if let Err(e) = run_reload_sync("/etc/init.d/firewall", &["reload"], 8000) {
                if let Some(step) = steps.iter_mut().find(|s| s.id == "hw_offload") {
                    step.status = "failed";
                    step.detail = format!("防火墙重载失败: {e}");
                }
            }
        }
        if need_network_reload && Path::new("/etc/init.d/network").exists() {
            spawn_delayed_reload("/etc/init.d/network", vec!["reload".to_string()]);
        }
        match wifi_reload_plan {
            WifiReloadPlan::ToggleMlo(mlo_en) => {
                // `zte-wifi7 set-mlo` atomically merges/splits MLO config and reloads both links.
                spawn_delayed_reload(
                    "/usr/sbin/zte-wifi7",
                    vec![
                        "set-mlo".to_string(),
                        if mlo_en { "1" } else { "0" }.to_string(),
                    ],
                );
            }
            WifiReloadPlan::FullDualBandRestart => {
                // Full `/sbin/wifi down` -> 1s -> `/sbin/wifi up` keeps MLO 2.4G link0 + 5G link1 paired.
                spawn_delayed_wifi_full_restart();
            }
            WifiReloadPlan::None => {}
        }
        crate::live_hw::invalidate_all_live_caches();
    }

    // ------------------------------------------------------------------------
    // Compute post-optimization score & build response receipt
    // ------------------------------------------------------------------------
    let applied_count = steps.iter().filter(|s| s.status == "applied").count() as u64;
    let skipped_count = steps.iter().filter(|s| s.status == "skipped").count() as u64;
    let failed_count = steps.iter().filter(|s| s.status == "failed").count() as u64;
    let ok = failed_count == 0;

    let mut setup_completed = is_setup_completed(sysroot);
    if ok && failed_count == 0 {
        if let Ok(written) = mark_setup_completed(sysroot, tx_state_dir, profile.as_str()) {
            if written {
                setup_completed = true;
            }
        }
    }

    let after_report = if live {
        let refreshed = collect_audit_current(None);
        evaluate_audit(&refreshed)
    } else {
        evaluate_audit(&projected)
    };

    let note = if !ok {
        format!(
            "部分优化项执行失败（成功 {applied_count}，跳过 {skipped_count}，失败 {failed_count}），请查看明细并重试"
        )
    } else if live && (wifi_reload_plan != WifiReloadPlan::None || need_network_reload) {
        format!(
            "已按{}完成 {applied_count} 项最优配置；无线/网络正在后台平滑重载，预计 5~10 秒内恢复并生效",
            profile.label()
        )
    } else if live {
        format!(
            "已按{}完成 {applied_count} 项最优配置并实时生效，未触发无线或宽带断网",
            profile.label()
        )
    } else {
        format!(
            "已完成{}配置校验与方案演练（{applied_count} 项已规划，{skipped_count} 项跳过；评分 {} -> {}）",
            profile.label(),
            before_report.score,
            after_report.score
        )
    };

    let receipt = build_write_receipt(
        board,
        if hw_offload_optimize && ok {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        format!(
            "setup wizard optimize ({}) applied={applied_count} skipped={skipped_count} failed={failed_count} live={live}",
            profile.as_str()
        ),
    );

    let reload_pending = live && (wifi_reload_plan != WifiReloadPlan::None || need_network_reload);
    let reload_eta_sec: u64 = if reload_pending { 8 } else { 0 };

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", ok);
    w.kv_bool("setup_completed", setup_completed);
    w.kv_str("profile", profile.as_str());
    w.kv_bool("applied_live", live);
    w.kv_bool("reload_pending", reload_pending);
    w.kv_u64("reload_eta_sec", reload_eta_sec);
    w.kv_u64("applied_count", applied_count);
    w.kv_u64("skipped_count", skipped_count);
    w.kv_u64("failed_count", failed_count);
    w.kv_u64("before_score", before_report.score);
    w.kv_u64("after_score", after_report.score);
    w.key_arr("steps");
    for st in &steps {
        w.begin_obj();
        w.kv_str("id", st.id);
        w.kv_str("title", st.title);
        w.kv_str("status", st.status);
        w.kv_str("detail", &st.detail);
        w.end_obj();
    }
    w.end_arr();
    w.kv_str("note", &note);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    // Always return 200 with structured `{ ok, failed_count, steps }` so the UI can render
    // exact per-step execution receipts even when a single live step reports failure.
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/fa4_setup_wizard_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn write_file(root: &Path, rel: &str, content: &str) {
        let full = root.join(rel.trim_start_matches('/'));
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn post_req(json_body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/setup/optimize".to_string(),
            path: "/api/system/setup/optimize".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: json_body.as_bytes().to_vec(),
        }
    }

    fn setup_bottlenecked_sysroot(root: &Path) {
        write_file(
            root,
            "/etc/config/network",
            "config globals 'globals'\n\toption packet_steering '1'\n\n\
             config interface 'lan'\n\toption ipaddr '192.168.100.1'\n\toption ip6assign '60'\n\n\
             config interface 'wan'\n\toption proto 'pppoe'\n\toption username '13800138000@isp'\n",
        );
        write_file(
            root,
            "/etc/config/firewall",
            "config defaults\n\toption synflood_protect '1'\n\toption flow_offloading '0'\n\toption flow_offloading_hw '0'\n",
        );
        write_file(
            root,
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption htmode 'EHT40'\n\toption country '00'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '149'\n\toption htmode 'EHT80'\n\toption country '00'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home5G'\n",
        );
        write_file(
            root,
            "/etc/config/sqm-npu",
            "config wan 'wan'\n\toption enabled '1'\n\toption download '150000'\n\toption upload '30000'\n\toption autorate '0'\n\toption aql_mode 'auto'\n",
        );
        write_file(
            root,
            "/etc/config/dhcp",
            "config dnsmasq\n\toption cachesize '150'\n\toption rebind_protection '0'\n",
        );
        write_file(
            root,
            "/etc/config/cpufreq",
            "config cpufreq\n\toption governor 'powersave'\n\toption minfreq '500000'\n\toption maxfreq '688128'\n",
        );
        write_file(
            root,
            "/proc/sys/net/ipv4/tcp_congestion_control",
            "cubic\n",
        );
        write_file(
            root,
            "/sys/devices/platform/19000000.ethernet/offload_summary",
            "version=1 generation=4 ready=1 zcam_used=12 zcam_capacity=5120 error=0\n",
        );
    }

    fn setup_optimal_uci_sysroot(root: &Path) {
        write_file(
            root,
            "/etc/config/network",
            "config globals 'globals'\n\toption packet_steering '0'\n\n\
             config interface 'lan'\n\toption ipaddr '192.168.100.1'\n\toption ip6assign '60'\n\n\
             config interface 'wan'\n\toption proto 'pppoe'\n\toption username 'ftth_user@isp'\n\n\
             config interface 'wan6'\n\toption proto 'dhcpv6'\n",
        );
        write_file(
            root,
            "/etc/config/firewall",
            "config defaults\n\toption synflood_protect '1'\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
        );
        write_file(
            root,
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-iface 'zte_mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mld 'zte-mld0'\n\toption ssid 'FerroWiFi7'\n",
        );
        write_file(
            root,
            "/etc/config/sqm-npu",
            "config wan 'wan'\n\toption enabled '1'\n\toption download '1000000'\n\toption upload '100000'\n\toption autorate '1'\n\toption aql_mode 'auto'\n",
        );
        write_file(
            root,
            "/etc/config/dhcp",
            "config dnsmasq\n\toption cachesize '2000'\n\toption rebind_protection '1'\n\tlist server '223.5.5.5'\n\tlist server '119.29.29.29'\n",
        );
        write_file(
            root,
            "/etc/config/cpufreq",
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        );
        write_file(
            root,
            "/proc/sys/net/ipv4/tcp_congestion_control",
            "bbr\n",
        );
        write_file(
            root,
            "/sys/devices/platform/19000000.ethernet/offload_summary",
            "version=1 generation=4 ready=1 zcam_used=42 zcam_capacity=5120 error=0\n",
        );
    }

    #[test]
    fn audit_empty_sysroot_has_zero_score_and_no_fake_green() {
        let dir = make_temp_dir("empty");
        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_setup_audit(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert_eq!(extract_json_u64(&body, "score"), Some(0), "{body}");
        assert_eq!(extract_json_u64(&body, "optimal_count"), Some(0), "{body}");
        assert_eq!(extract_json_u64(&body, "issue_count"), Some(7), "{body}");
        assert!(body.contains("\"npu_ready\":null"), "{body}");
        assert!(body.contains("\"woe_active\":null"), "{body}");
        assert!(body.contains("\"pon_rx_dbm\":null"), "{body}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_detects_bottlenecks_and_low_sqm_cap() {
        let dir = make_temp_dir("bottlenecks");
        setup_bottlenecked_sysroot(&dir);
        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_setup_audit(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();

        let score = extract_json_u64(&body, "score").unwrap();
        assert!(score < 40, "bottlenecked config should score low, got {score}: {body}");
        assert_eq!(extract_json_u64(&body, "down_mbps"), Some(150), "{body}");
        assert_eq!(extract_json_u64(&body, "up_mbps"), Some(30), "{body}");
        assert_eq!(extract_json_u64(&body, "packet_steering"), Some(1), "{body}");
        assert!(body.contains("可能人为限速"), "must flag <300Mbps SQM cap: {body}");
        assert!(body.contains("\"id\":\"hw_nat\""), "{body}");
        assert!(body.contains("\"id\":\"packet_steering\""), "{body}");
        assert!(body.contains("\"id\":\"wifi_5g_bw\""), "{body}");
        assert!(body.contains("\"id\":\"sqm_qos\""), "{body}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_optimal_uci_offline_honestly_withholds_uncollected_live_points() {
        let dir = make_temp_dir("optimal_offline");
        setup_optimal_uci_sysroot(&dir);
        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_setup_audit(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();

        let score = extract_json_u64(&body, "score").unwrap();
        // Offline sysroot lacks live PON O5 / IPv4 / WOE / MLO-active telemetry -> never fake 100
        assert!(
            (85..=95).contains(&score),
            "expected honest offline score in 85..=95, got {score}: {body}"
        );
        assert_eq!(extract_json_u64(&body, "optimal_count"), Some(5), "{body}");
        assert_eq!(extract_json_u64(&body, "issue_count"), Some(2), "{body}");
        assert_eq!(extract_json_string(&body, "wifi_5g_htmode").as_deref(), Some("EHT160"));
        assert_eq!(extract_json_string(&body, "wifi_country").as_deref(), Some("CN"));
        assert_eq!(extract_json_bool(&body, "wifi_mlo"), Some(true));
        assert_eq!(extract_json_bool(&body, "ipv6_ready"), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluate_audit_reaches_100_only_when_live_telemetry_is_fully_optimal() {
        let cur = AuditCurrent {
            has_network_uci: true,
            has_firewall_uci: true,
            has_wireless_uci: true,
            has_sqm_uci: true,
            has_dhcp_uci: true,
            wan_proto: "pppoe".to_string(),
            wan_username: "user@isp".to_string(),
            wan_ipv4: "100.64.1.2".to_string(),
            pon_o_state: "O5".to_string(),
            pon_rx_dbm: Some(-11.2),
            ipv6_ready: true,
            down_mbps: 1000,
            up_mbps: 100,
            sqm_enabled: true,
            sqm_autorate: false,
            aql_mode: "auto".to_string(),
            tcp_cc: "bbr".to_string(),
            flow_offloading: true,
            flow_offloading_hw: true,
            synflood_protect: true,
            npu_ready: Some(true),
            woe_active: Some(true),
            packet_steering: 0,
            steering_flows: 0,
            cpu_governor: "performance".to_string(),
            cpu_max_khz: Some(1_200_000),
            wifi_ssid: "Ferro7".to_string(),
            wifi_5g_radio: "radio1".to_string(),
            wifi_2g_radio: "radio0".to_string(),
            wifi_5g_htmode: "EHT160".to_string(),
            wifi_5g_channel: "36".to_string(),
            wifi_5g_disabled: false,
            wifi_2g_disabled: false,
            wifi_country: "CN".to_string(),
            wifi_mlo: true,
            wifi_mlo_active: Some(true),
            dns_servers: vec!["223.5.5.5".to_string()],
            dns_cachesize: 2000,
            rebind_protection: true,
            ..Default::default()
        };
        let rep = evaluate_audit(&cur);
        assert_eq!(rep.score, 100);
        assert_eq!(rep.optimal_count, 7);
        assert_eq!(rep.issue_count, 0);
    }

    #[test]
    fn optimize_three_profiles_compute_expected_params_and_raise_score() {
        let dir = make_temp_dir("profiles");
        setup_bottlenecked_sysroot(&dir);
        let tx = dir.join("tx");
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. max_speed: 100% bandwidth, autorate=off, AQL=auto, keep WAN
        let r_max = handle_setup_optimize(
            &post_req(
                r#"{"profile":"max_speed","down_mbps":1000,"up_mbps":50,"wan_action":"keep","dns_preset":"cn_fast"}"#,
            ),
            Some(&dir),
            &tx,
            &board,
            "req-max",
        );
        assert_eq!(r_max.status, 200);
        let b_max = String::from_utf8(r_max.body).unwrap();
        assert_eq!(extract_json_bool(&b_max, "ok"), Some(true), "{b_max}");
        assert_eq!(extract_json_string(&b_max, "profile").as_deref(), Some("max_speed"));
        assert_eq!(extract_json_u64(&b_max, "applied_count"), Some(4), "{b_max}");
        assert_eq!(extract_json_u64(&b_max, "skipped_count"), Some(1), "{b_max}");
        assert!(b_max.contains("下行 1000 Mbps / 上行 50 Mbps"), "{b_max}");
        assert!(b_max.contains("autorate=关闭"), "{b_max}");
        assert!(b_max.contains("AQL=auto"), "{b_max}");
        assert!(b_max.contains("223.5.5.5"), "{b_max}");
        let before = extract_json_u64(&b_max, "before_score").unwrap();
        let after = extract_json_u64(&b_max, "after_score").unwrap();
        assert!(after > before + 50, "expected huge score jump {before}->{after}: {b_max}");

        // 2. gaming: 95% headroom (950/95), autorate=on, AQL=gaming
        let r_game = handle_setup_optimize(
            &post_req(
                r#"{"profile":"gaming","down_mbps":1000,"up_mbps":100,"wan_action":"keep","dns_preset":"isp"}"#,
            ),
            Some(&dir),
            &tx,
            &board,
            "req-game",
        );
        assert_eq!(r_game.status, 200);
        let b_game = String::from_utf8(r_game.body).unwrap();
        assert_eq!(extract_json_string(&b_game, "profile").as_deref(), Some("gaming"));
        assert!(b_game.contains("下行 950 Mbps / 上行 95 Mbps"), "{b_game}");
        assert!(b_game.contains("autorate=开启"), "{b_game}");
        assert!(b_game.contains("AQL=gaming"), "{b_game}");
        assert!(b_game.contains("运营商原生 DNS"), "{b_game}");

        // 3. balanced: 100% bandwidth, autorate=on, AQL=auto
        let r_bal = handle_setup_optimize(
            &post_req(
                r#"{"profile":"balanced","down_mbps":500,"up_mbps":50,"wan_action":"dhcp","wifi_mlo":false}"#,
            ),
            Some(&dir),
            &tx,
            &board,
            "req-bal",
        );
        assert_eq!(r_bal.status, 200);
        let b_bal = String::from_utf8(r_bal.body).unwrap();
        assert_eq!(extract_json_string(&b_bal, "profile").as_deref(), Some("balanced"));
        assert_eq!(extract_json_u64(&b_bal, "applied_count"), Some(5), "{b_bal}");
        assert_eq!(extract_json_u64(&b_bal, "skipped_count"), Some(0), "{b_bal}");
        assert!(b_bal.contains("下行 500 Mbps / 上行 50 Mbps"), "{b_bal}");
        assert!(b_bal.contains("autorate=开启"), "{b_bal}");
        assert!(b_bal.contains("AQL=auto"), "{b_bal}");
        assert!(b_bal.contains("DHCP"), "{b_bal}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn optimize_never_echoes_passwords_and_rejects_malicious_inputs() {
        let dir = make_temp_dir("sec");
        setup_bottlenecked_sysroot(&dir);
        let tx = dir.join("tx");
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        let secret_pppoe = "SuperSecretPppoe99!";
        let secret_wifi = "MyUltraSecretWifi2026";
        let payload = format!(
            r#"{{"profile":"max_speed","wan_action":"pppoe","pppoe_user":"13900001111@gd","pppoe_pass":"{secret_pppoe}","wifi_ssid":"FerroHome7","wifi_password":"{secret_wifi}"}}"#
        );
        let ok_resp = handle_setup_optimize(&post_req(&payload), Some(&dir), &tx, &board, "req-sec");
        assert_eq!(ok_resp.status, 200);
        let ok_body = String::from_utf8(ok_resp.body).unwrap();
        assert!(!ok_body.contains(secret_pppoe), "pppoe_pass leaked: {ok_body}");
        assert!(!ok_body.contains(secret_wifi), "wifi_password leaked: {ok_body}");
        assert!(ok_body.contains("FerroHome7"), "{ok_body}");

        // Reject short wifi_password (<8) without echoing it
        let short_pw = handle_setup_optimize(
            &post_req(r#"{"wifi_password":"1234567"}"#),
            Some(&dir),
            &tx,
            &board,
            "req-short",
        );
        assert_eq!(short_pw.status, 400);
        let short_body = String::from_utf8(short_pw.body).unwrap();
        assert!(!short_body.contains("1234567"), "short password echoed: {short_body}");

        // Reject shell / quote / semicolon / backtick / newline injection payloads
        let bad_payloads = [
            r#"{"wifi_ssid":"Home;rm -rf /"}"#,
            r#"{"wifi_ssid":"Home`id`"}"#,
            r#"{"wifi_ssid":"Home'test"}"#,
            r#"{"wifi_password":"validpass;reboot"}"#,
            r#"{"wan_action":"pppoe","pppoe_user":"user\nfake","pppoe_pass":"pass1234"}"#,
            r#"{"wan_action":"pppoe","pppoe_user":"user","pppoe_pass":"bad$pass"}"#,
            r#"{"profile":"unknown_mode"}"#,
            r#"{"wan_action":"bridge"}"#,
            r#"{"dns_preset":"custom;evil"}"#,
            r#"{"down_mbps":-500}"#,
            r#"{"down_mbps":5}"#,
        ];
        for bad in bad_payloads {
            let r = handle_setup_optimize(&post_req(bad), Some(&dir), &tx, &board, "req-inj");
            assert_eq!(r.status, 400, "expected 400 for payload: {bad}");
            let b = String::from_utf8(r.body).unwrap();
            assert!(!b.contains("validpass;reboot"), "bad password echoed: {b}");
            assert!(!b.contains("bad$pass"), "bad password echoed: {b}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn optimize_empty_body_defaults_safely_and_helpers_parse_nested_json_and_uci_refs() {
        // 1. Empty JSON body uses safe lazy defaults (keeps WAN, optimizes offload/QoS/WiFi/DNS)
        let dir = make_temp_dir("defaults");
        setup_bottlenecked_sysroot(&dir);
        let tx = dir.join("tx");
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_setup_optimize(&post_req("{}"), Some(&dir), &tx, &board, "req-def");
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert_eq!(extract_json_bool(&body, "ok"), Some(true), "{body}");
        assert_eq!(extract_json_string(&body, "profile").as_deref(), Some("max_speed"));
        assert_eq!(extract_json_u64(&body, "applied_count"), Some(4), "{body}");
        assert_eq!(extract_json_u64(&body, "skipped_count"), Some(1), "{body}");
        // Existing down=150 (<300) is raised to 1000; existing valid up=30 (>=20) is preserved.
        assert!(body.contains("下行 1000 Mbps / 上行 30 Mbps"), "{body}");

        // On an empty sysroot, omitted bandwidth falls back to 1000 / 50 Mbps.
        let empty_dir = make_temp_dir("defaults_empty");
        let empty_resp =
            handle_setup_optimize(&post_req("{}"), Some(&empty_dir), &tx, &board, "req-def2");
        assert_eq!(empty_resp.status, 200);
        let empty_body = String::from_utf8(empty_resp.body).unwrap();
        assert!(empty_body.contains("下行 1000 Mbps / 上行 50 Mbps"), "{empty_body}");
        let _ = fs::remove_dir_all(&empty_dir);

        // 2. Nested JSON sub-object extraction isolates sibling keys accurately
        let sample = r#"{"wifi":{"woe_enabled":true,"ready":false},"offload":{"ready":true,"tcp_cc":"bbr"},"pon":{"state":"O5 (Operation)","rx_dbm":-9.12}}"#;
        let offload = extract_json_object_slice(sample, "offload").unwrap();
        assert_eq!(extract_json_bool(offload, "ready"), Some(true));
        let wifi = extract_json_object_slice(sample, "wifi").unwrap();
        assert_eq!(extract_json_bool(wifi, "woe_enabled"), Some(true));
        let pon = extract_json_object_slice(sample, "pon").unwrap();
        assert_eq!(normalize_o_state(&extract_json_string(pon, "state").unwrap()), "O5");
        assert!((extract_json_f64(pon, "rx_dbm").unwrap() - (-9.12)).abs() < 0.001);

        // 3. Canonical UCI section refs compute 0-based anonymous indices per stype
        let fw_path = dir.join("etc/config/fw_multi");
        fs::create_dir_all(fw_path.parent().unwrap()).unwrap();
        fs::write(
            &fw_path,
            "config rule\n\toption name 'r0'\nconfig defaults\n\toption flow_offloading '1'\nconfig zone 'wan'\n\toption name 'wan'\n",
        )
        .unwrap();
        let secs = parse_uci_file(&fw_path);
        assert_eq!(
            find_uci_section_ref(&secs, "firewall", "defaults", |_| true).as_deref(),
            Some("firewall.@defaults[0]")
        );
        assert_eq!(
            find_uci_section_ref(&secs, "firewall", "zone", |s| s.name == "wan").as_deref(),
            Some("firewall.wan")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_completed_marker_tracks_optimize_and_dismiss() {
        let board = BoardCapabilities::g100s_17n3();

        // 1. Dismiss flow: starts false -> dismiss writes /etc/ferro-setup.done -> audit flips true
        let dir_dismiss = make_temp_dir("dismiss_flow");
        setup_bottlenecked_sysroot(&dir_dismiss);
        let tx_dismiss = dir_dismiss.join("tx");
        fs::create_dir_all(&tx_dismiss).unwrap();

        let audit_before = handle_setup_audit(Some(&dir_dismiss), &board);
        let body_before = String::from_utf8(audit_before.body).unwrap();
        assert_eq!(extract_json_bool(&body_before, "setup_completed"), Some(false), "{body_before}");
        assert!(!dir_dismiss.join("etc/ferro-setup.done").exists());

        let dismiss_resp = handle_setup_optimize(
            &post_req(r#"{"action":"dismiss"}"#),
            Some(&dir_dismiss),
            &tx_dismiss,
            &board,
            "req-dismiss",
        );
        assert_eq!(dismiss_resp.status, 200);
        let dismiss_body = String::from_utf8(dismiss_resp.body).unwrap();
        assert_eq!(extract_json_bool(&dismiss_body, "ok"), Some(true), "{dismiss_body}");
        assert_eq!(extract_json_bool(&dismiss_body, "setup_completed"), Some(true), "{dismiss_body}");
        assert!(dir_dismiss.join("etc/ferro-setup.done").is_file());

        let audit_after_dismiss = handle_setup_audit(Some(&dir_dismiss), &board);
        let body_after_dismiss = String::from_utf8(audit_after_dismiss.body).unwrap();
        assert_eq!(
            extract_json_bool(&body_after_dismiss, "setup_completed"),
            Some(true),
            "{body_after_dismiss}"
        );
        let _ = fs::remove_dir_all(&dir_dismiss);

        // 2. Full optimize flow: starts false -> successful optimize persists marker -> audit flips true
        let dir_opt = make_temp_dir("opt_done_flow");
        setup_bottlenecked_sysroot(&dir_opt);
        let tx_opt = dir_opt.join("tx");
        fs::create_dir_all(&tx_opt).unwrap();

        let audit_pre = handle_setup_audit(Some(&dir_opt), &board);
        let body_pre = String::from_utf8(audit_pre.body).unwrap();
        assert_eq!(extract_json_bool(&body_pre, "setup_completed"), Some(false), "{body_pre}");

        let opt_resp = handle_setup_optimize(
            &post_req(r#"{"profile":"max_speed","down_mbps":1000,"up_mbps":50}"#),
            Some(&dir_opt),
            &tx_opt,
            &board,
            "req-opt-done",
        );
        assert_eq!(opt_resp.status, 200);
        let opt_body = String::from_utf8(opt_resp.body).unwrap();
        assert_eq!(extract_json_bool(&opt_body, "ok"), Some(true), "{opt_body}");
        assert_eq!(extract_json_bool(&opt_body, "setup_completed"), Some(true), "{opt_body}");
        assert!(dir_opt.join("etc/ferro-setup.done").is_file());

        let audit_post = handle_setup_audit(Some(&dir_opt), &board);
        let body_post = String::from_utf8(audit_post.body).unwrap();
        assert_eq!(extract_json_bool(&body_post, "setup_completed"), Some(true), "{body_post}");

        // 3. Unknown / injected action must be rejected without writing marker
        let dir_bad = make_temp_dir("bad_action");
        let bad_resp = handle_setup_optimize(
            &post_req(r#"{"action":"dismiss;rm -rf /"}"#),
            Some(&dir_bad),
            &tx_opt,
            &board,
            "req-bad-act",
        );
        assert_eq!(bad_resp.status, 400);
        assert!(!dir_bad.join("etc/ferro-setup.done").exists());

        let _ = fs::remove_dir_all(&dir_opt);
        let _ = fs::remove_dir_all(&dir_bad);
    }

    #[test]
    fn wifi_reload_plan_uses_full_dual_band_restart_never_partial_reload() {
        // Single-radio UCI change with MLO already enabled -> full dual-band down/up (protects 2.4G link0)
        assert_eq!(
            select_wifi_reload_plan(true, true, Some(true), true, true),
            WifiReloadPlan::FullDualBandRestart
        );
        // Degraded MLO (configured but inactive) -> full dual-band restart heals both links
        assert_eq!(
            select_wifi_reload_plan(true, true, Some(false), true, false),
            WifiReloadPlan::FullDualBandRestart
        );
        // Toggling MLO on/off with zte-wifi7 present -> delegate atomic merge/split to zte-wifi7
        assert_eq!(
            select_wifi_reload_plan(true, false, None, true, true),
            WifiReloadPlan::ToggleMlo(true)
        );
        assert_eq!(
            select_wifi_reload_plan(true, true, Some(true), false, false),
            WifiReloadPlan::ToggleMlo(false)
        );
        // Fallback without zte-wifi7 binary -> full dual-band restart when UCI changed
        assert_eq!(
            select_wifi_reload_plan(false, false, None, true, true),
            WifiReloadPlan::FullDualBandRestart
        );
        // Healthy MLO + zero UCI change -> no unnecessary wireless bounce
        assert_eq!(
            select_wifi_reload_plan(true, true, Some(true), true, false),
            WifiReloadPlan::None
        );
    }

    #[test]
    fn issue27_epon_online_and_mlo_80211r_conflict_are_honestly_diagnosed() {
        // 1. 10G-EPON symmetric with EPON_LINK_UP MUST score optimal (NOT critical non-O5!)
        let mut cur = AuditCurrent {
            has_network_uci: true,
            has_firewall_uci: true,
            has_wireless_uci: true,
            has_sqm_uci: true,
            has_dhcp_uci: true,
            wan_proto: "pppoe".to_string(),
            wan_ipv4: "100.64.1.2".to_string(),
            pon_mode: "10gepon_sym".to_string(),
            pon_o_state: "EPON_LINK_UP".to_string(),
            pon_auth_status: "authenticated".to_string(),
            pon_service_ready: Some(true),
            pon_rx_dbm: Some(-18.5),
            ipv6_ready: true,
            down_mbps: 1000,
            up_mbps: 100,
            sqm_enabled: true,
            aql_mode: "auto".to_string(),
            tcp_cc: "bbr".to_string(),
            flow_offloading: true,
            flow_offloading_hw: true,
            synflood_protect: true,
            npu_ready: Some(true),
            woe_active: Some(true),
            packet_steering: 0,
            steering_flows: 0,
            cpu_governor: "performance".to_string(),
            cpu_max_khz: Some(1_200_000),
            wifi_ssid: "Ferro-7".to_string(),
            wifi_5g_radio: "radio1".to_string(),
            wifi_2g_radio: "radio0".to_string(),
            wifi_5g_htmode: "EHT160".to_string(),
            wifi_5g_channel: "36".to_string(),
            wifi_country: "CN".to_string(),
            wifi_mlo: false,
            wifi_mlo_active: Some(false),
            wifi_mlo_supported: Some(false),
            wifi_mlo_reason: "原热点启用了 802.11r，当前 MLO 无法保留快速漫游".to_string(),
            dns_servers: vec!["223.5.5.5".to_string()],
            dns_cachesize: 2000,
            rebind_protection: true,
            ..Default::default()
        };
        let report = evaluate_audit(&cur);
        let wan_chk = report.checks.iter().find(|c| c.id == "wan_pon").unwrap();
        assert_eq!(wan_chk.status, "optimal", "EPON_LINK_UP must be optimal: {wan_chk:?}");
        assert!(wan_chk.current.contains("EPON_LINK_UP"));

        // 2. MLO unsupported (802.11r conflict) MUST propagate reason verbatim and set auto_fixable=false!
        let mlo_chk = report.checks.iter().find(|c| c.id == "wifi_mlo_woe").unwrap();
        assert_eq!(mlo_chk.status, "warn");
        assert!(!mlo_chk.auto_fixable, "unsupported MLO must NOT be auto_fixable");
        assert!(
            mlo_chk.current.contains("802.11r"),
            "mlo reason must be surfaced verbatim: {}",
            mlo_chk.current
        );

        // 3. EPON online solely via auth_status="authenticated" or service_ready=true also passes
        cur.pon_o_state.clear();
        assert!(is_pon_online(&cur));
        cur.pon_auth_status.clear();
        assert!(is_pon_online(&cur));
        cur.pon_service_ready = Some(false);
        assert!(!is_pon_online(&cur));
    }

    #[test]
    fn v405_four_hardware_alignment_fixes_audit_and_optimize() {
        let board = BoardCapabilities::g100s_17n3();

        // --- Fix ①: Dual-core HW IRQ isolation (`packet_steering=0`) is optimal (15 pts),
        //            manual software RPS (`packet_steering>=1`) is warn (11 pts), never critical!
        let base_opt = AuditCurrent {
            has_network_uci: true,
            has_firewall_uci: true,
            has_wireless_uci: true,
            has_sqm_uci: true,
            has_dhcp_uci: true,
            wan_proto: "pppoe".to_string(),
            wan_ipv4: "100.64.1.2".to_string(),
            pon_o_state: "O5".to_string(),
            pon_rx_dbm: Some(-12.0),
            ipv6_ready: true,
            down_mbps: 1000,
            up_mbps: 100,
            sqm_enabled: true,
            aql_mode: "auto".to_string(),
            tcp_cc: "bbr".to_string(),
            flow_offloading: true,
            flow_offloading_hw: true,
            synflood_protect: true,
            npu_ready: Some(true),
            woe_active: Some(true),
            packet_steering: 0,
            cpu_governor: "performance".to_string(),
            cpu_max_khz: Some(1_200_000),
            wifi_ssid: "Ferro7".to_string(),
            wifi_5g_htmode: "EHT160".to_string(),
            wifi_country: "HK".to_string(),
            wifi_mlo: true,
            wifi_mlo_active: Some(true),
            dns_cachesize: 2000,
            rebind_protection: true,
            ..Default::default()
        };
        let rep0 = evaluate_audit(&base_opt);
        assert_eq!(rep0.score, 100, "all 4 fixes optimal must reach 100: {rep0:?}");
        let ps0 = rep0.checks.iter().find(|c| c.id == "packet_steering").unwrap();
        assert_eq!(ps0.status, "optimal");
        assert_eq!(ps0.points, 15);
        assert_eq!(ps0.title, "双核硬件中断隔离与 CPU 调度");
        assert!(ps0.current.contains("packet_steering=0"));

        let mut rps_on = base_opt.clone();
        rps_on.packet_steering = 1;
        let rep_rps = evaluate_audit(&rps_on);
        let ps1 = rep_rps.checks.iter().find(|c| c.id == "packet_steering").unwrap();
        assert_eq!(ps1.status, "warn");
        assert_eq!(ps1.points, 11);

        let mut cpu_slow = base_opt.clone();
        cpu_slow.cpu_governor = "powersave".to_string();
        cpu_slow.cpu_max_khz = Some(688_128);
        let rep_slow = evaluate_audit(&cpu_slow);
        let ps_slow = rep_slow.checks.iter().find(|c| c.id == "packet_steering").unwrap();
        assert_eq!(ps_slow.status, "warn");
        assert_eq!(ps_slow.points, 8);

        // --- Fix ②: DNS cache >= 1500 (2000) + ipsec-gw split DNS is optimal (10 pts),
        //            and optimize uses 2000 & protects ipsec-gw split DNS from being overwritten!
        let dir = make_temp_dir("v405_ipsec_hk");
        setup_optimal_uci_sysroot(&dir);
        write_file(
            &dir,
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption country 'HK'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'HK'\n\toption disabled '0'\n\n\
             config wifi-iface 'zte_mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mld 'zte-mld0'\n\toption ssid 'FerroHK'\n",
        );
        write_file(
            &dir,
            "/etc/config/dhcp",
            "config dnsmasq\n\toption cachesize '2000'\n\toption rebind_protection '0'\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n",
        );
        write_file(&dir, "/etc/ipsec-gw/enabled", "1\n");
        let tx = dir.join("tx");
        fs::create_dir_all(&tx).unwrap();

        let audit_resp = handle_setup_audit(Some(&dir), &board);
        let audit_body = String::from_utf8(audit_resp.body).unwrap();
        assert_eq!(extract_json_bool(&audit_body, "ipsec_gw_dns_active"), Some(true), "{audit_body}");
        assert!(audit_body.contains("已启用分流 DNS + 精简省内存缓存"), "{audit_body}");
        assert!(audit_body.contains("高功率地区码 HK"), "{audit_body}");

        // Optimize with `dns_preset: "cn_fast"` must NOT overwrite ipsec-gw DNS and must preserve HK & packet_steering=0
        let opt_resp = handle_setup_optimize(
            &post_req(r#"{"profile":"max_speed","dns_preset":"cn_fast"}"#),
            Some(&dir),
            &tx,
            &board,
            "req-v405",
        );
        assert_eq!(opt_resp.status, 200);
        let opt_body = String::from_utf8(opt_resp.body).unwrap();
        assert!(opt_body.contains("packet_steering=0"), "must never revert to RPS=1: {opt_body}");
        assert!(!opt_body.contains("packet_steering=1"), "must never mention RPS=1: {opt_body}");
        assert!(opt_body.contains("2000 条"), "must set 2000 cachesize: {opt_body}");
        assert!(!opt_body.contains("8000"), "must not regress to 8000 cachesize: {opt_body}");
        assert!(opt_body.contains("保留原分流上游不覆盖"), "must protect ipsec-gw DNS: {opt_body}");
        assert!(opt_body.contains("保留高功率地区码 HK"), "must preserve HK country code: {opt_body}");

        // --- Fix ③: All high-power country codes (CN/HK/US/AU/SG/TW) score optimal; 00/empty scores warn
        for cc in ["CN", "HK", "US", "AU", "SG", "TW"] {
            let mut c = base_opt.clone();
            c.wifi_country = cc.to_string();
            let w_chk = evaluate_audit(&c)
                .checks
                .into_iter()
                .find(|x| x.id == "wifi_5g_bw")
                .unwrap();
            assert_eq!(w_chk.status, "optimal", "{cc} must be optimal");
            assert_eq!(w_chk.points, 15, "{cc} must get 15 pts");
        }
        let mut cc_00 = base_opt.clone();
        cc_00.wifi_country = "00".to_string();
        let w_00 = evaluate_audit(&cc_00)
            .checks
            .into_iter()
            .find(|x| x.id == "wifi_5g_bw")
            .unwrap();
        assert_eq!(w_00.status, "warn");
        assert_eq!(w_00.points, 10);

        // --- Fix ④: Pure-router mode (`pon.main.enabled='0'` + physical WAN `lan1`) scores optimal!
        let mut pure_router = base_opt.clone();
        pure_router.pon_disabled = true;
        pure_router.pon_o_state = "O1".to_string(); // even stale/unregistered PON state must be ignored
        pure_router.pon_rx_dbm = None;
        pure_router.wan_proto = "dhcp".to_string();
        pure_router.wan_device = "lan1".to_string();
        pure_router.wan_ipv4 = "192.168.1.50".to_string();
        let rep_pr = evaluate_audit(&pure_router);
        assert_eq!(rep_pr.score, 100, "pure-router mode with live WAN IPv4 must score 100: {rep_pr:?}");
        let wan_pr = rep_pr.checks.iter().find(|c| c.id == "wan_pon").unwrap();
        assert_eq!(wan_pr.status, "optimal");
        assert_eq!(wan_pr.points, 10);
        assert!(wan_pr.current.contains("纯路由模式：物理 WAN 已联网"), "{}", wan_pr.current);
        assert!(wan_pr.current.contains("lan1"), "{}", wan_pr.current);

        // Sysroot parse check for `pon.main.enabled='0'` + `network.wan.device='lan1'`
        write_file(&dir, "/etc/config/pon", "config pon 'main'\n\toption enabled '0'\n");
        write_file(
            &dir,
            "/etc/config/network",
            "config globals 'globals'\n\toption packet_steering '0'\n\n\
             config interface 'lan'\n\toption ipaddr '192.168.10.1'\n\toption ip6assign '60'\n\n\
             config interface 'wan'\n\toption proto 'static'\n\toption device 'lan1'\n\toption ipaddr '192.168.1.50'\n",
        );
        let pr_resp = handle_setup_audit(Some(&dir), &board);
        let pr_body = String::from_utf8(pr_resp.body).unwrap();
        assert_eq!(extract_json_bool(&pr_body, "pon_disabled"), Some(true), "{pr_body}");
        assert_eq!(extract_json_string(&pr_body, "wan_device").as_deref(), Some("lan1"), "{pr_body}");
        assert!(pr_body.contains("纯路由模式：物理 WAN 已联网"), "{pr_body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_p0_auto_channel_primary_wifi_scope_and_soc_offload_dual_path() {
        let board = BoardCapabilities::g100s_17n3();

        // 1. MT7993 channel="auto" resolution: NEVER skip auto/0/empty!
        assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", "auto"), Some("6"));
        assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", "0"), Some("6"));
        assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", ""), Some("6"));
        assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", "11"), None);
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "auto"), Some("36"));
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "0"), Some("36"));
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", ""), Some("36"));
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "149"), Some("36"));
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "36"), None);
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT80", "auto"), Some("149"));
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT80", "0"), Some("149"));
        assert_eq!(resolve_safe_fixed_channel("5g", "EHT80", "149"), None);

        // Audit warns on `channel='auto'` and optimize resolves it to safe fixed channels.
        let dir = make_temp_dir("v420_p0");
        setup_optimal_uci_sysroot(&dir);
        write_file(
            &dir,
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel 'auto'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel 'auto'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-iface 'zte_wifi7_mlo'\n\toption zte_owner 'wifi7'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mlo '1'\n\toption ssid 'MainWiFi'\n\toption encryption 'sae'\n\n\
             config wifi-iface 'iot_2g'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-IoT'\n\toption encryption 'psk2'\n\n\
             config wifi-iface 'office_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-Office'\n\toption encryption 'psk2'\n\n\
             config wifi-iface 'guest_ap'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption isolate '1'\n\toption ssid 'Home-Guest'\n",
        );
        let audit_auto = handle_setup_audit(Some(&dir), &board);
        let auto_body = String::from_utf8(audit_auto.body).unwrap();
        assert!(auto_body.contains("channel") || auto_body.contains("auto"), "{auto_body}");
        assert!(auto_body.contains("建议固定为非 DFS 安全信道"), "{auto_body}");

        let tx = dir.join("tx");
        fs::create_dir_all(&tx).unwrap();
        let opt_auto = handle_setup_optimize(
            &post_req(r#"{"profile":"max_speed","wifi_optimize":true}"#),
            Some(&dir),
            &tx,
            &board,
            "req-auto",
        );
        assert_eq!(opt_auto.status, 200);
        let opt_body = String::from_utf8(opt_auto.body).unwrap();
        assert!(opt_body.contains("5GHz 信道已固定为安全非 DFS 信道 36"), "{opt_body}");
        assert!(opt_body.contains("2.4GHz 信道已固定为安全信道 6"), "{opt_body}");

        // 2. Primary Wi-Fi edit scope: MLO selects ONLY the single MLO AP (never IoT/Office/Guest!).
        let mlo_uci = parse_uci_file(&dir.join("etc/config/wireless"));
        let mlo_targets = select_primary_wifi_ap_refs(&mlo_uci, "radio1", "radio0");
        assert_eq!(mlo_targets.len(), 1, "MLO must target only the MLO AP: {mlo_targets:?}");
        assert_eq!(mlo_targets[0].0, "wireless.zte_wifi7_mlo");

        // Non-MLO with separate 2.4G IoT SSID and unisolated Office SSID on LAN:
        // ONLY `default_radio1` ("Home") is modified — Home-IoT and Home-Office stay untouched!
        write_file(
            &dir,
            "/etc/config/wireless_nonmlo",
            "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-IoT'\n\toption encryption 'psk2'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n\toption encryption 'sae-mixed'\n\n\
             config wifi-iface 'office_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-Office'\n\toption encryption 'psk2'\n",
        );
        let nonmlo_uci = parse_uci_file(&dir.join("etc/config/wireless_nonmlo"));
        let nonmlo_targets = select_primary_wifi_ap_refs(&nonmlo_uci, "radio1", "radio0");
        assert_eq!(
            nonmlo_targets.len(),
            1,
            "separate 2.4G IoT & Office SSIDs must NOT be overwritten: {nonmlo_targets:?}"
        );
        assert_eq!(nonmlo_targets[0].0, "wireless.default_radio1");

        // Non-MLO unified dual-band primary SSID ("Home" on both default_radio0 & default_radio1)
        // plus extra unisolated LAN AP ("Home-Office"): updates ONLY default_radio1 & default_radio0!
        write_file(
            &dir,
            "/etc/config/wireless_dual",
            "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n\toption encryption 'sae-mixed'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n\toption encryption 'sae-mixed'\n\n\
             config wifi-iface 'office_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-Office'\n\toption encryption 'psk2'\n",
        );
        let dual_uci = parse_uci_file(&dir.join("etc/config/wireless_dual"));
        let dual_targets = select_primary_wifi_ap_refs(&dual_uci, "radio1", "radio0");
        let dual_refs: Vec<&str> = dual_targets.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(dual_refs, vec!["wireless.default_radio1", "wireless.default_radio0"]);

        // Only guest/isolated AP present -> NEVER fall back to overwriting it!
        write_file(
            &dir,
            "/etc/config/wireless_guest_only",
            "config wifi-iface 'guest_ap'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption isolate '1'\n\toption ssid 'Guest'\n",
        );
        let guest_uci = parse_uci_file(&dir.join("etc/config/wireless_guest_only"));
        assert!(select_primary_wifi_ap_refs(&guest_uci, "radio1", "radio0").is_empty());

        // 3. `offload_summary` dual-path probe: `/soc/` primary + legacy fallback.
        let soc_dir = make_temp_dir("v420_soc_only");
        write_file(
            &soc_dir,
            "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
            "version=1 generation=9 ready=1 zcam_used=88 zcam_capacity=5120\n",
        );
        assert_eq!(parse_offload_summary_ready(Some(&soc_dir)), Some(true));

        let legacy_dir = make_temp_dir("v420_legacy_only");
        write_file(
            &legacy_dir,
            "/sys/devices/platform/19000000.ethernet/offload_summary",
            "version=1 generation=9 ready=1 zcam_used=12 zcam_capacity=5120\n",
        );
        assert_eq!(parse_offload_summary_ready(Some(&legacy_dir)), Some(true));

        // `/soc/` takes precedence over legacy path if both exist.
        write_file(
            &legacy_dir,
            "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
            "version=1 generation=10 ready=0 zcam_used=0 zcam_capacity=5120\n",
        );
        assert_eq!(parse_offload_summary_ready(Some(&legacy_dir)), Some(false));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&soc_dir);
        let _ = fs::remove_dir_all(&legacy_dir);
    }

    #[test]
    fn issue36_setup_wizard_mlo_matches_engine_for_disabled_11r_and_multi_ap() {
        let board = BoardCapabilities::g100s_17n3();
        let dir = make_temp_dir("issue36_wizard_mlo");
        setup_optimal_uci_sysroot(&dir);

        // 1. Disabled default_radio0/1 with ieee80211r='1' MUST NOT trigger false MLO 11r conflict
        //    when active zmesh_ap_radio0/1 pair has ieee80211r='0'.
        write_file(
            &dir,
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy2G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy5G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '0'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
        );
        let resp_ok = handle_setup_audit(Some(&dir), &board);
        let body_ok = String::from_utf8(resp_ok.body).unwrap();
        assert_ne!(
            extract_json_bool(&body_ok, "wifi_mlo_supported"),
            Some(false),
            "disabled default_radio0/1 with 11r=1 must not mark MLO unsupported: {body_ok}"
        );
        assert_eq!(
            extract_json_string(&body_ok, "wifi_mlo_reason").as_deref(),
            Some(""),
            "must not emit stale 11r reason: {body_ok}"
        );

        // 2. Sunny's 6-section config (zmesh_ap_radio0/1 with 11r='1' + zmesh_ext1_radio0/1 enabled)
        //    MUST report multi-AP blocker matching engine.rs, NOT misleading 802.11r reason!
        write_file(
            &dir,
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy2G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy5G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroIoT'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroIoT5G'\n\toption disabled '0'\n",
        );
        let resp_multi = handle_setup_audit(Some(&dir), &board);
        let body_multi = String::from_utf8(resp_multi.body).unwrap();
        assert_eq!(
            extract_json_bool(&body_multi, "wifi_mlo_supported"),
            Some(false),
            "{body_multi}"
        );
        assert_eq!(
            extract_json_string(&body_multi, "wifi_mlo_reason").as_deref(),
            Some("2.4 GHz 有多个运行热点，无法安全合并"),
            "{body_multi}"
        );

        // 3. Single active AP per band with ieee80211r='1' on zmesh_ap_radio0 reports 802.11r conflict.
        write_file(
            &dir,
            "/etc/config/wireless",
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
        );
        let resp_11r = handle_setup_audit(Some(&dir), &board);
        let body_11r = String::from_utf8(resp_11r.body).unwrap();
        assert_eq!(
            extract_json_bool(&body_11r, "wifi_mlo_supported"),
            Some(false),
            "{body_11r}"
        );
        assert_eq!(
            extract_json_string(&body_11r, "wifi_mlo_reason").as_deref(),
            Some("原热点启用了 802.11r，当前 MLO 无法保留快速漫游"),
            "{body_11r}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
