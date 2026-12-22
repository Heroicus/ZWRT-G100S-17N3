// SPDX-License-Identifier: GPL-2.0-only
//! Data models, constants, and pure-`std` JSON/UCI/radio/CPU/PON helpers for setup wizard.

use std::path::Path;

use crate::domains_net::UciSection;
use crate::http::{extract_json_bool, extract_json_string};
pub(super) use crate::infra::json::extract_json_bool_flex as extract_bool_flex;
pub(super) use crate::infra::json::find_json_object_raw as extract_json_object_slice;
use crate::infra::json::extract_json_value_raw;
pub(super) use crate::infra::sys::read_sys_str as read_trimmed_file;
use crate::snapshot::resolve_in_sysroot;

pub const SETUP_DONE_MARKER_PATH: &str = "/etc/ferro-setup.done";
pub(super) const MAX_MBPS: u64 = 10_000;
pub(super) const MIN_DOWN_MBPS: u64 = 10;
pub(super) const MIN_UP_MBPS: u64 = 5;
pub(super) const DEFAULT_DOWN_MBPS: u64 = 1000;
pub(super) const DEFAULT_UP_MBPS: u64 = 50;
pub(super) const OPTIMAL_MIN_DNS_CACHESIZE: u64 = 1500;
pub(super) const RECOMMENDED_DNS_CACHESIZE: u64 = 2000;
pub(super) const SAFE_CPU_MAX_KHZ: u64 = 1_200_000;
pub(super) const SAFE_CPU_MIN_KHZ: u64 = 688_128;
pub(super) const MIN_HEALTHY_CPU_KHZ: u64 = 1_000_000;
pub(super) const CN_FAST_DNS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];

// ============================================================================
// Data Models
// ============================================================================

#[derive(Clone, Debug, Default)]
pub(super) struct AuditCurrent {
    // UCI presence flags for honest anti-fake-green checks
    pub(super) has_network_uci: bool,
    pub(super) has_firewall_uci: bool,
    pub(super) has_wireless_uci: bool,
    pub(super) has_sqm_uci: bool,
    pub(super) has_dhcp_uci: bool,

    // WAN & PON
    pub(super) wan_proto: String,
    pub(super) wan_device: String,
    pub(super) wan_username: String,
    pub(super) wan_ipv4: String,
    pub(super) pon_disabled: bool,
    pub(super) pon_o_state: String,
    pub(super) pon_mode: String,
    pub(super) pon_auth_status: String,
    pub(super) pon_service_ready: Option<bool>,
    pub(super) pon_rx_dbm: Option<f64>,
    pub(super) ipv6_ready: bool,

    // SQM QoS & Lowlat
    pub(super) down_mbps: u64,
    pub(super) up_mbps: u64,
    pub(super) sqm_enabled: bool,
    pub(super) sqm_autorate: bool,
    pub(super) aql_mode: String,
    pub(super) tcp_cc: String,

    // Hardware Offload, Dual-Core IRQ Isolation & CPU Freq
    pub(super) flow_offloading: bool,
    pub(super) flow_offloading_hw: bool,
    pub(super) synflood_protect: bool,
    pub(super) npu_ready: Option<bool>,
    pub(super) woe_active: Option<bool>,
    pub(super) wan_mode_bridge: bool,
    pub(super) bridge_upstream_bare_pon: bool,
    pub(super) l2br_pon_active: u32,
    pub(super) l2br_fdb_hw: u32,
    pub(super) l2br_pon_omci_unmapped: Vec<String>,
    pub(super) packet_steering: u64,
    pub(super) steering_flows: u64,
    pub(super) cpu_governor: String,
    pub(super) cpu_max_khz: Option<u64>,
    pub(super) cpu_cur_khz: Option<u64>,
    pub(super) lowlat_stopped: bool,

    // Wi-Fi 7
    pub(super) wifi_ssid: String,
    pub(super) wifi_5g_radio: String,
    pub(super) wifi_2g_radio: String,
    pub(super) wifi_5g_htmode: String,
    pub(super) wifi_5g_channel: String,
    pub(super) wifi_5g_configured_channel: String,
    pub(super) wifi_2g_channel: String,
    pub(super) wifi_5g_disabled: bool,
    pub(super) wifi_2g_disabled: bool,
    pub(super) wifi_country: String,
    pub(super) wifi_mlo: bool,
    pub(super) wifi_mlo_active: Option<bool>,
    pub(super) wifi_mlo_supported: Option<bool>,
    pub(super) wifi_mlo_reason: String,
    pub(super) wifi_mlo_managed: Option<bool>,
    pub(super) wifi_mlo_pending: Option<bool>,
    pub(super) wifi_mlo_can_enable: Option<bool>,
    pub(super) wifi_mlo_can_disable: Option<bool>,
    pub(super) wifi_mlo_required_confirmations_json: Option<String>,
    pub(super) wifi_mlo_snapshot_available: Option<bool>,
    pub(super) wifi_mlo_credentials_changed: Option<bool>,
    pub(super) wifi_mlo_restore_mode: String,
    pub(super) wifi_mlo_operation_id: String,
    pub(super) wifi_mlo_op_target: String,
    pub(super) wifi_mlo_op_phase: String,
    pub(super) wifi_mlo_op_result: String,
    pub(super) wifi_mlo_last_error: String,
    pub(super) wifi_mlo_warning: String,
    pub(super) wifi7_live_json: Option<String>,

    // DNS
    pub(super) dns_servers: Vec<String>,
    pub(super) dns_cachesize: u64,
    pub(super) rebind_protection: bool,
    pub(super) ipsec_gw_dns_active: bool,
}

#[derive(Clone, Debug)]
pub(super) struct AuditCheck {
    pub(super) id: &'static str,
    pub(super) category: &'static str,
    pub(super) title: &'static str,
    pub(super) status: &'static str, // "optimal" | "warn" | "critical"
    pub(super) current: String,
    pub(super) recommended: String,
    pub(super) impact: String,
    pub(super) auto_fixable: bool,
    pub(super) points: u64,
}

#[derive(Clone, Debug)]
pub(super) struct AuditReport {
    pub(super) score: u64,
    pub(super) optimal_count: u64,
    pub(super) issue_count: u64,
    pub(super) current: AuditCurrent,
    pub(super) checks: Vec<AuditCheck>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OptimizeProfile {
    MaxSpeed,
    Gaming,
    Balanced,
}

impl OptimizeProfile {
    pub(super) fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "max_speed" => Some(Self::MaxSpeed),
            "gaming" => Some(Self::Gaming),
            "balanced" => Some(Self::Balanced),
            _ => None,
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::MaxSpeed => "max_speed",
            Self::Gaming => "gaming",
            Self::Balanced => "balanced",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::MaxSpeed => "极速满血模式",
            Self::Gaming => "电竞低延迟模式",
            Self::Balanced => "均衡省心模式",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WanAction {
    Keep,
    Pppoe,
    Dhcp,
}

impl WanAction {
    pub(super) fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "keep" => Some(Self::Keep),
            "pppoe" => Some(Self::Pppoe),
            "dhcp" => Some(Self::Dhcp),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DnsPreset {
    Keep,
    CnFast,
    Isp,
}

impl DnsPreset {
    pub(super) fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "keep" => Some(Self::Keep),
            "cn_fast" => Some(Self::CnFast),
            "isp" => Some(Self::Isp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct OptimizeStep {
    pub(super) id: &'static str,
    pub(super) title: &'static str,
    pub(super) status: &'static str, // "applied" | "skipped" | "failed"
    pub(super) detail: String,
}

// ============================================================================
// Pure-Std JSON & UCI Helpers
// ============================================================================

pub(super) fn opt_bool_strict(sec: &UciSection, key: &str) -> Option<bool> {
    match sec.opt(key)?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub(super) fn parse_uci_rate_mbps(raw: Option<&str>) -> u64 {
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

/// Extract a flat finite floating-point number `"key": -9.12` from a JSON object slice.
pub(super) fn extract_json_f64(json: &str, key: &str) -> Option<f64> {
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

/// Detect whether a numeric JSON field was explicitly given a negative value (e.g. `"down_mbps": -10`).
pub(super) fn has_negative_json_number(body: &str, key: &str) -> bool {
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
pub(super) fn validate_safe_input(val: &str, max_len: usize, allow_spaces: bool) -> Result<(), &'static str> {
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
pub(super) fn canonical_uci_ref(sections: &[UciSection], pkg: &str, idx: usize) -> String {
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

pub(super) fn find_uci_section_ref<F>(sections: &[UciSection], pkg: &str, stype: &str, pred: F) -> Option<String>
where
    F: Fn(&UciSection) -> bool,
{
    sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.stype == stype && pred(s))
        .map(|(i, _)| canonical_uci_ref(sections, pkg, i))
}

pub(super) fn detect_radios(wireless_uci: &[UciSection]) -> (Option<&UciSection>, Option<&UciSection>) {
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

pub(super) fn parse_offload_summary_ready(sysroot: Option<&Path>) -> Option<bool> {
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

pub(super) fn is_auto_or_zero_channel(ch: &str) -> bool {
    let t = ch.trim();
    t.eq_ignore_ascii_case("auto") || t == "0"
}

/// Resolve unsafe/auto/empty channels to safe non-DFS fixed channels for MT7993 single-wiphy
/// (prevents concurrent ACS `-EBUSY` dropping the 5 GHz radio):
/// - 2.4 GHz: `"auto"` / `"0"` / `""` -> `"6"`
/// - 5 GHz `EHT160` / `HE160`: `"auto"` / `"0"` / `""` or `>= 149` -> `"36"` (UNII-1 160 MHz)
/// - 5 GHz `EHT80` / `HE80` / `VHT80`: `"auto"` / `"0"` / `""` -> `"149"` (UNII-3 non-DFS 80 MHz)
pub(super) fn resolve_safe_fixed_channel(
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

/// Select ONLY the primary AP / MLO `wifi-iface` target(s) for main Wi-Fi edits.
/// Reuses the canonical `domains_net` primary AP priority and propagates tie-rejection errors.
pub(super) fn select_primary_wifi_ap_refs(
    wifi_uci: &[UciSection],
    r5_name: &str,
    r2_name: &str,
) -> Result<Vec<(String, String)>, String> {
    // 1. Strictly prefer managed MLO primary AP (canonical 5-field identity).
    if let Some(idx) = crate::domains_net::select_primary_mlo_section(wifi_uci) {
        let uref = crate::domains_net::canonical_uci_ref(wifi_uci, idx);
        return Ok(vec![(
            format!("wireless.{uref}"),
            wifi_uci[idx].opt("encryption").unwrap_or("").to_string(),
        )]);
    }

    // 2. Non-MLO: delegate per-band selection to shared priority/tie-rejection helper
    //    without swallowing tie ambiguities.
    let pick_band = |radio: &str| -> Result<Option<(usize, &UciSection)>, String> {
        if radio.is_empty() {
            return Ok(None);
        }
        Ok(crate::domains_net::select_primary_ap_for_radio(wifi_uci, radio)?
            .map(|i| (i, &wifi_uci[i])))
    };

    let p5 = pick_band(r5_name)?;
    let p2 = if r2_name != r5_name {
        pick_band(r2_name)?
    } else {
        None
    };

    let mut targets = Vec::new();
    match (p5, p2) {
        (Some((i5, s5)), Some((i2, s2))) => {
            targets.push((
                format!("wireless.{}", crate::domains_net::canonical_uci_ref(wifi_uci, i5)),
                s5.opt("encryption").unwrap_or("").to_string(),
            ));
            let ssid5 = s5.opt("ssid").unwrap_or("").trim();
            let ssid2 = s2.opt("ssid").unwrap_or("").trim();
            if ssid5.is_empty() || ssid2 == ssid5 {
                targets.push((
                    format!("wireless.{}", crate::domains_net::canonical_uci_ref(wifi_uci, i2)),
                    s2.opt("encryption").unwrap_or("").to_string(),
                ));
            }
        }
        (Some((i5, s5)), None) => {
            targets.push((
                format!("wireless.{}", crate::domains_net::canonical_uci_ref(wifi_uci, i5)),
                s5.opt("encryption").unwrap_or("").to_string(),
            ));
        }
        (None, Some((i2, s2))) => {
            targets.push((
                format!("wireless.{}", crate::domains_net::canonical_uci_ref(wifi_uci, i2)),
                s2.opt("encryption").unwrap_or("").to_string(),
            ));
        }
        (None, None) => {}
    }
    Ok(targets)
}

pub(super) fn normalize_o_state(raw: &str) -> String {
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
pub(super) fn is_high_power_country(code: &str) -> bool {
    matches!(
        code.trim().to_ascii_uppercase().as_str(),
        "CN" | "HK" | "US" | "AU" | "SG" | "TW"
    )
}

pub(super) fn read_cpufreq_sysfs(sysroot: Option<&Path>, leaf: &str) -> Option<String> {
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

pub(super) fn is_cpu_throttled(cur: &AuditCurrent) -> bool {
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
pub(super) fn is_pon_online(cur: &AuditCurrent) -> bool {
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

/// Full dual-band wireless restart (`/sbin/wifi down` -> 1s -> `/sbin/wifi up`) on a background
/// thread after a 300ms HTTP-flush grace delay.
///
/// Prevents OpenWrt 25.12 + `mt7996e` partial `wifi reload` from dropping 2.4G `link0` on shared
/// MLO interface `zte-mld0` whenever only a single radio's UCI options change.
pub(super) fn effective_mlo_topology_on(cur: &AuditCurrent) -> bool {
    cur.wifi_mlo_managed.unwrap_or(cur.wifi_mlo)
}

pub(super) fn apply_wifi7_status_into_current(w7: &str, cur: &mut AuditCurrent) {
    let scope = extract_json_object_slice(w7, "mlo").unwrap_or(w7);
    if let Some(cfg) = extract_json_bool(scope, "configured") {
        cur.wifi_mlo = cur.wifi_mlo || cfg;
    }
    if let Some(act) = extract_json_bool(scope, "active") {
        cur.wifi_mlo_active = Some(act);
    }
    cur.wifi_mlo_managed = extract_json_bool(scope, "managed");
    cur.wifi_mlo_pending = extract_json_bool(scope, "pending");
    cur.wifi_mlo_can_enable = extract_json_bool(scope, "can_enable");
    cur.wifi_mlo_can_disable = extract_json_bool(scope, "can_disable");
    cur.wifi_mlo_snapshot_available = extract_json_bool(scope, "snapshot_available");
    cur.wifi_mlo_credentials_changed = extract_json_bool(scope, "credentials_changed");
    if let Some(rc) = extract_json_array_slice(scope, "required_confirmations") {
        cur.wifi_mlo_required_confirmations_json = Some(rc.to_string());
    }
    for (k, dst) in [
        ("restore_mode", &mut cur.wifi_mlo_restore_mode),
        ("operation_id", &mut cur.wifi_mlo_operation_id),
        ("op_target", &mut cur.wifi_mlo_op_target),
        ("op_phase", &mut cur.wifi_mlo_op_phase),
        ("op_result", &mut cur.wifi_mlo_op_result),
        ("last_error", &mut cur.wifi_mlo_last_error),
        ("warning", &mut cur.wifi_mlo_warning),
    ] {
        if let Some(val) = extract_json_string(scope, k) {
            *dst = val;
        }
    }
    let has_confirmations = cur
        .wifi_mlo_required_confirmations_json
        .as_deref()
        .is_some_and(|s| s.trim() != "[]");
    let dir_sup = if effective_mlo_topology_on(cur) {
        cur.wifi_mlo_can_disable
    } else if has_confirmations {
        Some(false)
    } else {
        cur.wifi_mlo_can_enable
    };
    if let Some(sup) = dir_sup.or_else(|| extract_json_bool(scope, "supported")) {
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
    if cur.wifi_ssid.is_empty() {
        if let Some(ssid) = extract_json_string(scope, "ssid") {
            if !ssid.is_empty() {
                cur.wifi_ssid = ssid;
            }
        }
    }
}

pub(super) fn extract_json_array_slice<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    extract_json_value_raw(json, key).filter(|v| v.starts_with('[') && v.ends_with(']'))
}
