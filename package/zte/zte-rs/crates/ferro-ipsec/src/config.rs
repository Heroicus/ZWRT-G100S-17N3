// SPDX-License-Identifier: GPL-2.0-only
//! Typed UCI configuration loader, strict validator, and atomic `0600` writer
//! for `/etc/config/ipsec_gw` (zero `uci` CLI forks).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ferro_common::uci::UciPackage;

use crate::lock::acquire_ipsec_lock;
use crate::swanctl::{list_custom_swanctl_files, remove_managed_swanctl_if_exists};

pub const DEFAULT_TUNNEL_V4: &str = "10.250.0.2/30";
pub const DEFAULT_TUNNEL_V6: &str = "fd25::2/126";
pub const DEFAULT_IF_ID: u32 = 42;
pub const DEFAULT_FWMARK: u8 = 0x42;
pub const DEFAULT_ROUTE_TABLE: u32 = 42;
pub const DEFAULT_MTU: u16 = 1408;
pub const DEFAULT_MSS: u16 = 1348;
pub const DEFAULT_ROUTE_MODE: &str = "split";
pub const DEFAULT_DNS_MODE: &str = "compact";
pub const DEFAULT_CN_DNS: &str = "223.5.5.5";
pub const DEFAULT_OVERSEAS_DNS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpsecGwConfig {
    pub enabled: bool,
    pub server_v4: Option<String>,
    pub server_v6: Option<String>,
    pub local_id: String,
    pub remote_id: String,
    pub auth_mode: String, // "psk" | "pubkey"
    pub psk: String,
    pub tunnel_v4: String,
    pub tunnel_v6: String,
    pub if_id: u32,
    pub fwmark: u8,
    pub route_table: u32,
    pub mtu: u16,
    pub mss: u16,
    pub route_mode: String, // "split" | "global"
    pub dns_mode: String,   // "compact" | "full"
    pub cn_dns: String,
    pub overseas_dns: Vec<String>,
    pub block_dot: bool,
    pub force_overseas_ipv4: bool,
    pub encap: bool,
    pub wan_iface: String,
}

impl Default for IpsecGwConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_v4: None,
            server_v6: None,
            local_id: String::new(),
            remote_id: String::new(),
            auth_mode: "psk".to_string(),
            psk: String::new(),
            tunnel_v4: DEFAULT_TUNNEL_V4.to_string(),
            tunnel_v6: DEFAULT_TUNNEL_V6.to_string(),
            if_id: DEFAULT_IF_ID,
            fwmark: DEFAULT_FWMARK,
            route_table: DEFAULT_ROUTE_TABLE,
            mtu: DEFAULT_MTU,
            mss: DEFAULT_MSS,
            route_mode: DEFAULT_ROUTE_MODE.to_string(),
            dns_mode: DEFAULT_DNS_MODE.to_string(),
            cn_dns: DEFAULT_CN_DNS.to_string(),
            overseas_dns: DEFAULT_OVERSEAS_DNS.iter().map(|s| (*s).to_string()).collect(),
            block_dot: true,
            force_overseas_ipv4: true,
            encap: false,
            wan_iface: String::new(),
        }
    }
}

/// Check whether `s` is a safe `swanctl.conf` identifier (`[A-Za-z0-9@._:-]`, 1..=128 bytes).
pub fn is_valid_id_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b':' | b'-'))
}

/// Check whether `name` is a safe Linux network interface name (`1..=15` bytes, `[A-Za-z0-9._-]`).
pub fn is_valid_netdev_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn has_control_or_backslash(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Parse and strictly validate a space- or comma-separated list of IPv4/IPv6 addresses.
///
/// Rejects control characters (`\r`, `\n`, `\0`), backslashes (`\n` awk RCE payloads),
/// shell globs (`*`, `?`), non-IP tokens, and unspecified/multicast addresses.
pub fn parse_and_validate_ip_list(raw: &str) -> Result<Vec<IpAddr>, String> {
    if raw
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f || b == b'\\')
    {
        return Err("IP list contains disallowed control character or backslash".to_string());
    }
    let mut out = Vec::new();
    for tok in raw.split(|c: char| matches!(c, ' ' | '\t' | ',')) {
        if tok.is_empty() {
            continue;
        }
        let ip = tok
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid IP address '{tok}'"))?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(format!("disallowed unspecified/multicast IP address '{tok}'"));
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err("IP address list must not be empty".to_string());
    }
    Ok(out)
}

pub fn parse_single_ip(raw: &str, field: &str) -> Result<IpAddr, String> {
    if raw.is_empty() || has_control_or_backslash(raw) || raw != raw.trim() {
        return Err(format!("invalid {field} IP address"));
    }
    let ip = raw
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid {field} IP address '{raw}'"))?;
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(format!("disallowed {field} IP address '{raw}'"));
    }
    Ok(ip)
}

pub fn parse_cidr_v4(raw: &str) -> Result<(Ipv4Addr, u8), String> {
    if has_control_or_backslash(raw) || raw != raw.trim() {
        return Err(format!("invalid IPv4 CIDR '{raw}'"));
    }
    let (addr_s, plen_s) = raw
        .split_once('/')
        .ok_or_else(|| format!("invalid IPv4 CIDR '{raw}'"))?;
    let addr = addr_s
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid IPv4 address in CIDR '{raw}'"))?;
    let plen = plen_s
        .parse::<u8>()
        .map_err(|_| format!("invalid IPv4 prefix length in CIDR '{raw}'"))?;
    if !(1..=32).contains(&plen) {
        return Err(format!("IPv4 prefix length out of range in '{raw}'"));
    }
    Ok((addr, plen))
}

pub fn parse_cidr_v6(raw: &str) -> Result<(Ipv6Addr, u8), String> {
    if has_control_or_backslash(raw) || raw != raw.trim() {
        return Err(format!("invalid IPv6 CIDR '{raw}'"));
    }
    let (addr_s, plen_s) = raw
        .split_once('/')
        .ok_or_else(|| format!("invalid IPv6 CIDR '{raw}'"))?;
    let addr = addr_s
        .parse::<Ipv6Addr>()
        .map_err(|_| format!("invalid IPv6 address in CIDR '{raw}'"))?;
    let plen = plen_s
        .parse::<u8>()
        .map_err(|_| format!("invalid IPv6 prefix length in CIDR '{raw}'"))?;
    if !(1..=128).contains(&plen) {
        return Err(format!("IPv6 prefix length out of range in '{raw}'"));
    }
    Ok((addr, plen))
}

fn parse_uci_bool(val: Option<&str>, default: bool) -> bool {
    match val.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

fn parse_fwmark_u8(raw: &str) -> Result<u8, String> {
    let t = raw.trim();
    let val = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        t.parse::<u32>()
    }
    .map_err(|_| format!("invalid fwmark '{raw}'"))?;
    u8::try_from(val).map_err(|_| format!("fwmark out of u8 range '{raw}'"))
}

pub(crate) fn find_config_section_spec(pkg: &UciPackage) -> Option<String> {
    if let Some(sec) = pkg.section_by_name("main") {
        if sec.stype() == "ipsec_gw" || sec.stype() == "global" {
            return Some("main".to_string());
        }
    }
    for stype in ["ipsec_gw", "global"] {
        if let Some(sec) = pkg.section_by_index(stype, 0) {
            return Some(
                sec.name()
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("@{stype}[0]")),
            );
        }
    }
    None
}

/// Load typed `IpsecGwConfig` from `<root>/etc/config/ipsec_gw` (zero `uci` forks).
pub fn load_config(root: &Path) -> Result<IpsecGwConfig, String> {
    let pkg = UciPackage::load_or_empty(root, "ipsec_gw")
        .map_err(|e| format!("failed reading /etc/config/ipsec_gw: {e}"))?;
    let Some(spec) = find_config_section_spec(&pkg) else {
        return Ok(IpsecGwConfig::default());
    };
    let Some(sec_idx) = pkg.resolve_section(&spec) else {
        return Ok(IpsecGwConfig::default());
    };
    let sec = &pkg.sections()[sec_idx];

    let get_non_empty = |k: &str| -> Option<String> {
        sec.get(k)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let mut cfg = IpsecGwConfig {
        enabled: parse_uci_bool(sec.get("enabled"), false),
        server_v4: get_non_empty("server_v4").or_else(|| get_non_empty("remote_v4")),
        server_v6: get_non_empty("server_v6").or_else(|| get_non_empty("remote_v6")),
        local_id: get_non_empty("local_id").unwrap_or_default(),
        remote_id: get_non_empty("remote_id").unwrap_or_default(),
        auth_mode: get_non_empty("auth_mode").unwrap_or_else(|| "psk".to_string()),
        psk: sec.get("psk").unwrap_or("").to_string(),
        tunnel_v4: get_non_empty("tunnel_v4")
            .or_else(|| get_non_empty("xfrm_v4"))
            .or_else(|| get_non_empty("local_v4"))
            .unwrap_or_else(|| DEFAULT_TUNNEL_V4.to_string()),
        tunnel_v6: get_non_empty("tunnel_v6")
            .or_else(|| get_non_empty("xfrm_v6"))
            .or_else(|| get_non_empty("local_v6"))
            .unwrap_or_else(|| DEFAULT_TUNNEL_V6.to_string()),
        if_id: DEFAULT_IF_ID,
        fwmark: DEFAULT_FWMARK,
        route_table: DEFAULT_ROUTE_TABLE,
        mtu: DEFAULT_MTU,
        mss: DEFAULT_MSS,
        route_mode: get_non_empty("route_mode").unwrap_or_else(|| DEFAULT_ROUTE_MODE.to_string()),
        dns_mode: get_non_empty("dns_mode").unwrap_or_else(|| DEFAULT_DNS_MODE.to_string()),
        cn_dns: get_non_empty("cn_dns").unwrap_or_else(|| DEFAULT_CN_DNS.to_string()),
        overseas_dns: Vec::new(),
        block_dot: parse_uci_bool(sec.get("block_dot"), true),
        force_overseas_ipv4: parse_uci_bool(sec.get("force_overseas_ipv4"), true),
        encap: parse_uci_bool(sec.get("encap"), false),
        wan_iface: get_non_empty("wan_iface")
            .or_else(|| get_non_empty("wan_dev"))
            .unwrap_or_default(),
    };

    if let Some(raw_if_id) = get_non_empty("if_id") {
        cfg.if_id = raw_if_id
            .parse::<u32>()
            .map_err(|_| format!("invalid if_id '{raw_if_id}'"))?;
    }
    if let Some(raw_fwmark) = get_non_empty("fwmark") {
        cfg.fwmark = parse_fwmark_u8(&raw_fwmark)?;
    }
    if let Some(raw_table) = get_non_empty("route_table") {
        cfg.route_table = raw_table
            .parse::<u32>()
            .map_err(|_| format!("invalid route_table '{raw_table}'"))?;
    }
    if let Some(raw_mtu) = get_non_empty("mtu") {
        cfg.mtu = raw_mtu
            .parse::<u16>()
            .map_err(|_| format!("invalid mtu '{raw_mtu}'"))?;
    }
    if let Some(raw_mss) = get_non_empty("mss") {
        cfg.mss = raw_mss
            .parse::<u16>()
            .map_err(|_| format!("invalid mss '{raw_mss}'"))?;
    }

    let list_dns = sec.get_list("overseas_dns");
    if !list_dns.is_empty() {
        cfg.overseas_dns = list_dns
            .into_iter()
            .flat_map(|item| item.split(|c: char| matches!(c, ' ' | '\t' | ',')))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    } else if let Some(raw_dns) = sec.get("overseas_dns") {
        let trimmed = raw_dns.trim();
        if !trimmed.is_empty() {
            cfg.overseas_dns = trimmed
                .split(|c: char| matches!(c, ' ' | '\t' | ','))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
    if cfg.overseas_dns.is_empty() {
        cfg.overseas_dns = DEFAULT_OVERSEAS_DNS.iter().map(|s| (*s).to_string()).collect();
    }

    Ok(cfg)
}

/// Strictly validate all `IpsecGwConfig` fields against injection, RCE, and invalid network params.
pub fn validate_config(cfg: &IpsecGwConfig) -> Result<(), String> {
    if let Some(ref v4) = cfg.server_v4 {
        if !v4.is_empty() {
            if has_control_or_backslash(v4) || v4 != v4.trim() {
                return Err(format!("invalid server_v4 '{v4}'"));
            }
            let ip = v4
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("server_v4 must be a valid IPv4 address, got '{v4}'"))?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return Err(format!("disallowed server_v4 address '{v4}'"));
            }
        }
    }
    if let Some(ref v6) = cfg.server_v6 {
        if !v6.is_empty() {
            if has_control_or_backslash(v6) || v6 != v6.trim() {
                return Err(format!("invalid server_v6 '{v6}'"));
            }
            let ip = v6
                .parse::<Ipv6Addr>()
                .map_err(|_| format!("server_v6 must be a valid IPv6 address, got '{v6}'"))?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return Err(format!("disallowed server_v6 address '{v6}'"));
            }
        }
    }
    if !cfg.local_id.is_empty() && !is_valid_id_token(&cfg.local_id) {
        return Err(format!(
            "invalid local_id '{}' (allowed charset: [A-Za-z0-9@._:-], max 128 chars)",
            cfg.local_id
        ));
    }
    if !cfg.remote_id.is_empty() && !is_valid_id_token(&cfg.remote_id) {
        return Err(format!(
            "invalid remote_id '{}' (allowed charset: [A-Za-z0-9@._:-], max 128 chars)",
            cfg.remote_id
        ));
    }
    if !matches!(cfg.auth_mode.as_str(), "psk" | "pubkey") {
        return Err(format!(
            "auth_mode must be 'psk' or 'pubkey', got '{}'",
            cfg.auth_mode
        ));
    }
    if cfg.psk.len() > 256 || has_control_chars(&cfg.psk) {
        return Err("invalid psk format or length (max 256 bytes, no control chars)".to_string());
    }
    parse_cidr_v4(&cfg.tunnel_v4)?;
    parse_cidr_v6(&cfg.tunnel_v6)?;

    if cfg.if_id == 0 {
        return Err("if_id must be >= 1".to_string());
    }
    if cfg.fwmark == 0 || cfg.fwmark == 0x01 || cfg.fwmark == 0xff {
        return Err(format!(
            "fwmark 0x{:02x} is invalid/reserved (must be 0x02..=0xfe)",
            cfg.fwmark
        ));
    }
    if cfg.route_table == 0 || matches!(cfg.route_table, 253 | 254 | 255) {
        return Err(format!(
            "route_table {} is invalid or reserved",
            cfg.route_table
        ));
    }
    if !(576..=1500).contains(&cfg.mtu) {
        return Err(format!("mtu {} out of range (576..=1500)", cfg.mtu));
    }
    if !(536..=1460).contains(&cfg.mss) || cfg.mss > cfg.mtu {
        return Err(format!(
            "mss {} out of range (536..=1460 and <= mtu {})",
            cfg.mss, cfg.mtu
        ));
    }
    if !matches!(cfg.route_mode.as_str(), "split" | "global") {
        return Err(format!(
            "route_mode must be 'split' or 'global', got '{}'",
            cfg.route_mode
        ));
    }
    if !matches!(cfg.dns_mode.as_str(), "compact" | "full") {
        return Err(format!(
            "dns_mode must be 'compact' or 'full', got '{}'",
            cfg.dns_mode
        ));
    }

    parse_single_ip(&cfg.cn_dns, "cn_dns")?;

    if cfg.overseas_dns.is_empty() || cfg.overseas_dns.len() > 8 {
        return Err("overseas_dns must contain 1..=8 valid IP addresses".to_string());
    }
    for ns in &cfg.overseas_dns {
        parse_single_ip(ns, "overseas_dns")?;
    }

    if !cfg.wan_iface.is_empty() && !is_valid_netdev_name(&cfg.wan_iface) {
        return Err(format!("invalid wan_iface '{}'", cfg.wan_iface));
    }
    Ok(())
}

/// Atomically persist `cfg` into `<root>/etc/config/ipsec_gw` (`0600`, zero `uci` CLI forks).
///
/// Also removes stale managed `ferro-ipsec-gw.conf` when no custom `swanctl` profile exists
/// and managed endpoint/credentials have been cleared (preventing stale-credential resurrection).
pub fn save_config(root: &Path, cfg: &IpsecGwConfig) -> Result<(), String> {
    validate_config(cfg)?;
    let _lock = acquire_ipsec_lock(root)?;
    save_config_locked(root, cfg)
}

/// Save `cfg` atomically (`0600`) assuming caller already holds `FERRO_IPSEC_LOCK`.
pub fn save_config_locked(root: &Path, cfg: &IpsecGwConfig) -> Result<(), String> {
    validate_config(cfg)?;
    let mut pkg = UciPackage::load_or_empty(root, "ipsec_gw")
        .map_err(|e| format!("failed loading /etc/config/ipsec_gw: {e}"))?;
    let spec = match find_config_section_spec(&pkg) {
        Some(s) => s,
        None => {
            pkg.ensure_named_section("ipsec_gw", "main");
            "main".to_string()
        }
    };

    pkg.set(&spec, "enabled", if cfg.enabled { "1" } else { "0" });

    match cfg.server_v4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(v4) => {
            pkg.set(&spec, "server_v4", v4);
            pkg.delete_option(&spec, "remote_v4");
        }
        None => {
            pkg.delete_option(&spec, "server_v4");
            pkg.delete_option(&spec, "remote_v4");
        }
    }
    match cfg.server_v6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(v6) => {
            pkg.set(&spec, "server_v6", v6);
            pkg.delete_option(&spec, "remote_v6");
        }
        None => {
            pkg.delete_option(&spec, "server_v6");
            pkg.delete_option(&spec, "remote_v6");
        }
    }
    if cfg.local_id.is_empty() {
        pkg.delete_option(&spec, "local_id");
    } else {
        pkg.set(&spec, "local_id", &cfg.local_id);
    }
    if cfg.remote_id.is_empty() {
        pkg.delete_option(&spec, "remote_id");
    } else {
        pkg.set(&spec, "remote_id", &cfg.remote_id);
    }
    pkg.set(&spec, "auth_mode", &cfg.auth_mode);
    if cfg.psk.is_empty() {
        pkg.delete_option(&spec, "psk");
    } else {
        pkg.set(&spec, "psk", &cfg.psk);
    }
    pkg.set(&spec, "tunnel_v4", &cfg.tunnel_v4);
    pkg.delete_option(&spec, "xfrm_v4");
    pkg.delete_option(&spec, "local_v4");
    pkg.set(&spec, "tunnel_v6", &cfg.tunnel_v6);
    pkg.delete_option(&spec, "xfrm_v6");
    pkg.delete_option(&spec, "local_v6");
    pkg.set(&spec, "if_id", &cfg.if_id.to_string());
    pkg.set(&spec, "fwmark", &format!("0x{:02x}", cfg.fwmark));
    pkg.set(&spec, "route_table", &cfg.route_table.to_string());
    pkg.set(&spec, "mtu", &cfg.mtu.to_string());
    pkg.set(&spec, "mss", &cfg.mss.to_string());
    pkg.set(&spec, "route_mode", &cfg.route_mode);
    pkg.set(&spec, "dns_mode", &cfg.dns_mode);
    pkg.set(&spec, "cn_dns", &cfg.cn_dns);
    pkg.set(&spec, "overseas_dns", &cfg.overseas_dns.join(" "));
    pkg.set(&spec, "block_dot", if cfg.block_dot { "1" } else { "0" });
    pkg.set(
        &spec,
        "force_overseas_ipv4",
        if cfg.force_overseas_ipv4 { "1" } else { "0" },
    );
    if cfg.encap {
        pkg.set(&spec, "encap", "1");
    } else if pkg.get(&spec, "encap").is_some() {
        pkg.set(&spec, "encap", "0");
    }
    if cfg.wan_iface.is_empty() {
        pkg.delete_option(&spec, "wan_iface");
        pkg.delete_option(&spec, "wan_dev");
    } else {
        pkg.set(&spec, "wan_iface", &cfg.wan_iface);
        pkg.delete_option(&spec, "wan_dev");
    }

    pkg.set_file_mode(0o600);
    pkg.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/ipsec_gw: {e}"))?;

    // If no custom swanctl conf exists and managed server or PSK is cleared, delete stale managed conf.
    if list_custom_swanctl_files(root).is_empty() {
        let has_remote = cfg.server_v4.as_deref().is_some_and(|s| !s.is_empty())
            || cfg.server_v6.as_deref().is_some_and(|s| !s.is_empty());
        let missing_psk = cfg.auth_mode == "psk" && cfg.psk.is_empty();
        if !has_remote || missing_psk {
            let _ = remove_managed_swanctl_if_exists(root);
        }
    }
    Ok(())
}

/// Update ONLY `enabled` flag in `<root>/etc/config/ipsec_gw` (preserving `0600` & all comments).
pub(crate) fn set_uci_enabled_locked(root: &Path, enabled: bool) -> Result<(), String> {
    let mut pkg = UciPackage::load_or_empty(root, "ipsec_gw")
        .map_err(|e| format!("failed loading /etc/config/ipsec_gw: {e}"))?;
    let spec = match find_config_section_spec(&pkg) {
        Some(s) => s,
        None => {
            pkg.ensure_named_section("ipsec_gw", "main");
            "main".to_string()
        }
    };
    pkg.set(&spec, "enabled", if enabled { "1" } else { "0" });
    pkg.set_file_mode(0o600);
    pkg.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/ipsec_gw enabled state: {e}"))?;
    Ok(())
}
