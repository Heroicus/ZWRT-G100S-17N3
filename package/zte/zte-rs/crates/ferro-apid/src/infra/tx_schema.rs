// SPDX-License-Identifier: GPL-2.0-only
//! Pre-commit pure-Rust semantic schema validators for every FerroOS 6.0 configuration domain.
//!
//! All validators execute strictly in-memory against staged [`TxFileChange`] bundles BEFORE
//! any target file or `/tmp/ferro-net-tx` state is written on disk (0 disk writes on error).

#![allow(dead_code)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_common::uci::{validate_uci_strict, UciPackage};

use crate::infra::sys::is_valid_mac_colon;
use crate::infra::tx::{TxError, TxFileChange};
use crate::snapshot::resolve_in_sysroot;

const MAX_CONFIG_FILE_BYTES: usize = 512 * 1024;

fn find_file_by_suffix<'a>(files: &'a [TxFileChange], suffix: &str) -> Option<&'a TxFileChange> {
    files.iter().find(|f| {
        let s = f.path.to_string_lossy();
        s == suffix || s.ends_with(suffix)
    })
}

fn require_utf8_text<'a>(change: &'a TxFileChange, label: &str) -> Result<&'a str, TxError> {
    let bytes = change
        .content
        .as_deref()
        .ok_or_else(|| TxError::validation(format!("{label}: staged content missing")))?;
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err(TxError::validation(format!(
            "{label}: config exceeds maximum size ({} > {} bytes)",
            bytes.len(),
            MAX_CONFIG_FILE_BYTES
        )));
    }
    std::str::from_utf8(bytes)
        .map_err(|_| TxError::validation(format!("{label}: config is not valid UTF-8")))
}

fn is_truthy(val: Option<&str>) -> bool {
    matches!(val, Some("1" | "true" | "yes" | "on"))
}

fn is_falsy(val: Option<&str>) -> bool {
    matches!(val, Some("0" | "false" | "no" | "off"))
}

fn is_valid_ipv4_netmask(mask: &str) -> bool {
    let Ok(ip) = mask.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let bits = u32::from(ip);
    if bits == 0 || bits == u32::MAX {
        return false;
    }
    let inv = !bits;
    (inv & (inv.wrapping_add(1))) == 0
}

fn is_valid_ip_or_cidr(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if let Some((ip, pfx)) = t.split_once('/') {
        if ip.parse::<Ipv4Addr>().is_ok() {
            pfx.parse::<u8>().is_ok_and(|n| n <= 32)
        } else if ip.parse::<std::net::Ipv6Addr>().is_ok() {
            pfx.parse::<u8>().is_ok_and(|n| n <= 128)
        } else {
            false
        }
    } else {
        t.parse::<IpAddr>().is_ok()
    }
}

fn validate_lan_ipv4_value(raw: &str) -> Result<(), TxError> {
    let t = raw.trim();
    let (ip_str, pfx_opt) = match t.split_once('/') {
        Some((ip, pfx)) => (ip, Some(pfx)),
        None => (t, None),
    };
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| TxError::validation(format!("无效的 LAN IPv4 地址 '{raw}'")))?;
    if ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_loopback()
        || ip.is_multicast()
    {
        return Err(TxError::validation(format!(
            "拒绝使用保留/广播/组播地址作为 LAN IP: '{raw}'"
        )));
    }
    if let Some(pfx_s) = pfx_opt {
        let pfx = pfx_s
            .parse::<u8>()
            .map_err(|_| TxError::validation(format!("无效的 LAN 子网掩码前缀 '/{pfx_s}'")))?;
        if !(1..=30).contains(&pfx) {
            return Err(TxError::validation(format!(
                "LAN CIDR 前缀必须在 /1..=/30 范围内: '{raw}'"
            )));
        }
    }
    Ok(())
}

fn is_valid_port_token(tok: &str) -> bool {
    let t = tok.trim();
    if t.is_empty() {
        return false;
    }
    if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
        let Ok(lo) = a.parse::<u16>() else {
            return false;
        };
        let Ok(hi) = b.parse::<u16>() else {
            return false;
        };
        lo >= 1 && lo <= hi
    } else {
        t.parse::<u16>().is_ok_and(|p| p >= 1)
    }
}

fn is_valid_port_spec_multi(spec: &str) -> bool {
    let raw = spec.trim();
    if raw.is_empty() || raw.len() > 128 {
        return false;
    }
    let mut count = 0usize;
    let mut pending_bang = false;
    for tok in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        if tok == "!" {
            if pending_bang {
                return false;
            }
            pending_bang = true;
            continue;
        }
        let port_tok = if pending_bang {
            pending_bang = false;
            if tok.starts_with('!') {
                return false;
            }
            tok
        } else {
            tok.strip_prefix('!').unwrap_or(tok)
        };
        if !is_valid_port_token(port_tok) {
            return false;
        }
        count += 1;
    }
    !pending_bang && count > 0
}

fn port_spec_covers_port(spec: &str, target_port: u16) -> bool {
    let raw = spec.trim();
    let (negated, body) = match raw.strip_prefix('!') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, raw),
    };
    let mut listed = false;
    for tok in body.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
            if let (Ok(lo), Ok(hi)) = (a.parse::<u16>(), b.parse::<u16>()) {
                if target_port >= lo && target_port <= hi {
                    listed = true;
                    break;
                }
            }
        } else if let Ok(p) = t.parse::<u16>() {
            if p == target_port {
                listed = true;
                break;
            }
        }
    }
    if negated {
        !listed
    } else {
        listed
    }
}

fn is_valid_fw4_ip_token(tok: &str) -> bool {
    let t = tok.trim();
    if t.is_empty() {
        return false;
    }
    if let Some((ip_s, mask_s)) = t.split_once('/') {
        if ip_s.parse::<Ipv4Addr>().is_ok() {
            if mask_s.parse::<u8>().is_ok_and(|n| n <= 32) {
                return true;
            }
            return mask_s.parse::<Ipv4Addr>().is_ok();
        }
        if ip_s.parse::<Ipv6Addr>().is_ok() {
            if mask_s.parse::<u8>().is_ok_and(|n| n <= 128) {
                return true;
            }
            // OpenWrt fw4 dynamic IPv6-PD suffix mask (`::1a2b:3c4d:5e6f:7890/-64`)
            if let Some(neg) = mask_s.strip_prefix('-') {
                if neg.parse::<u8>().is_ok_and(|n| (1..=128).contains(&n)) {
                    return true;
                }
            }
            // OpenWrt fw4 IPv6 colon netmask (`::100/::ffff:ffff:ffff:ffff`)
            return mask_s.parse::<Ipv6Addr>().is_ok();
        }
        return false;
    }
    if let Some((lo_s, hi_s)) = t.split_once('-') {
        if let (Ok(lo), Ok(hi)) = (lo_s.parse::<Ipv4Addr>(), hi_s.parse::<Ipv4Addr>()) {
            return u32::from(lo) <= u32::from(hi);
        }
        if let (Ok(lo), Ok(hi)) = (lo_s.parse::<Ipv6Addr>(), hi_s.parse::<Ipv6Addr>()) {
            return u128::from(lo) <= u128::from(hi);
        }
        return false;
    }
    t.parse::<IpAddr>().is_ok()
}

fn is_valid_fw4_ip_spec(spec: &str) -> bool {
    let raw = spec.trim();
    if raw.is_empty() {
        return false;
    }
    let mut count = 0usize;
    let mut pending_bang = false;
    for tok in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        if tok == "!" {
            if pending_bang {
                return false;
            }
            pending_bang = true;
            continue;
        }
        let clean = if pending_bang {
            pending_bang = false;
            if tok.starts_with('!') {
                return false;
            }
            tok
        } else {
            tok.strip_prefix('!').unwrap_or(tok)
        };
        if !is_valid_fw4_ip_token(clean) {
            return false;
        }
        count += 1;
    }
    !pending_bang && count > 0
}

fn is_valid_dhcp_host_mac(s: &str) -> bool {
    if is_valid_mac_colon(s) {
        return true;
    }
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    let mut seen_wildcard = false;
    let mut hex_count = 0usize;
    for part in parts {
        if part == "*" {
            seen_wildcard = true;
        } else if !seen_wildcard
            && part.len() == 2
            && part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            hex_count += 1;
        } else {
            return false;
        }
    }
    hex_count >= 1
}

fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

// ---------------------------------------------------------------------------
// 1. Network Core (`/etc/config/network`)
// ---------------------------------------------------------------------------

/// Validate staged `/etc/config/network`: strict UCI syntax, `interface 'lan'` presence,
/// valid LAN IPv4/netmask, management bridge (`br-lan`) wired-port safety guard, and route syntax.
pub fn validate_network_uci(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
) -> Result<(), TxError> {
    let change = find_file_by_suffix(files, "/etc/config/network")
        .ok_or_else(|| TxError::validation("network bundle missing /etc/config/network"))?;
    let raw = require_utf8_text(change, "/etc/config/network")?;
    validate_uci_strict(raw).map_err(|e| TxError::validation(format!("network UCI 语法错误: {e}")))?;

    let doc = crate::wan_mode::UciDocument::parse_strict(raw)
        .map_err(|e| TxError::validation(format!("network UCI 解析失败: {e}")))?;
    let lan = doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
        .ok_or_else(|| TxError::validation("network UCI 缺少管理接口 interface 'lan'"))?;

    let lan_dev = lan
        .get_option("device")
        .or_else(|| lan.get_option("ifname"))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if lan_dev.is_none() {
        return Err(TxError::validation("interface 'lan' 缺少管理设备 device/ifname"));
    }

    let proto = lan.get_option("proto").unwrap_or("static");
    let ip_list = lan.get_list("ipaddr");
    if proto == "static" {
        if ip_list.is_empty() {
            return Err(TxError::validation("静态 LAN 接口缺少 ipaddr"));
        }
        for ip in &ip_list {
            validate_lan_ipv4_value(ip)?;
        }
        if let Some(mask) = lan.get_option("netmask").filter(|s| !s.trim().is_empty()) {
            if !is_valid_ipv4_netmask(mask) {
                return Err(TxError::validation(format!(
                    "无效的 LAN netmask '{mask}'"
                )));
            }
        }
    }

    // Management bridge guard (rejects missing br-lan, empty ports, or 0 wired LAN ports -> 409)
    crate::domains_net::validate_mgmt_bridge_candidate(&doc, sysroot)?;

    // Validate static routes if present
    for sec in &doc.sections {
        if sec.stype == "route" || sec.stype == "route6" {
            if let Some(target) = sec.get_option("target") {
                if !is_valid_ip_or_cidr(target) {
                    return Err(TxError::validation(format!(
                        "静态路由 target 无效: '{target}'"
                    )));
                }
            }
            if let Some(gw) = sec.get_option("gateway").filter(|s| !s.trim().is_empty()) {
                if gw.parse::<IpAddr>().is_err() {
                    return Err(TxError::validation(format!("静态路由 gateway 无效: '{gw}'")));
                }
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Wireless Core (`/etc/config/wireless`)
// ---------------------------------------------------------------------------

/// Validate staged `/etc/config/wireless`: strict UCI syntax, forbid `channel=auto` when MLO is
/// active, CN/DFS channel bounds, allowlisted `htmode` (including legacy `NOHT`/`HT40+`/`HT40-`),
/// MLO EHT + 802.11r mutual exclusion, WPA/SAE passphrase length `8..=63`, and forbid `ieee80211v`.
pub fn validate_wireless_uci(files: &[TxFileChange]) -> Result<(), TxError> {
    let change = find_file_by_suffix(files, "/etc/config/wireless")
        .ok_or_else(|| TxError::validation("wireless bundle missing /etc/config/wireless"))?;
    let raw = require_utf8_text(change, "/etc/config/wireless")?;
    validate_uci_strict(raw)
        .map_err(|e| TxError::validation(format!("wireless UCI 语法错误: {e}")))?;

    let pkg = UciPackage::parse(raw);
    let radios = pkg.sections_of_type("wifi-device");
    if radios.is_empty() {
        return Err(TxError::validation("wireless UCI 缺少 wifi-device 配置节"));
    }

    let mut auto_radios: Vec<&str> = Vec::new();
    for radio in &radios {
        let rname = radio.name().unwrap_or("unnamed");
        let band = radio.get("band").unwrap_or("");
        let country = radio.get("country").unwrap_or("CN");
        if !country.is_empty()
            && (country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err(TxError::validation(format!(
                "射频 '{rname}' 国家码 '{country}' 无效（需 2 位大写字母）"
            )));
        }

        if let Some(htmode) = radio.get("htmode").filter(|s| !s.is_empty()) {
            const ALLOWED_HTMODES: &[&str] = &[
                "NOHT", "HT20", "HT40", "HT40+", "HT40-", "VHT20", "VHT40", "VHT80", "VHT160",
                "HE20", "HE40", "HE80", "HE160", "EHT20", "EHT40", "EHT80", "EHT160", "EHT320",
            ];
            if !ALLOWED_HTMODES.contains(&htmode) {
                return Err(TxError::validation(format!(
                    "射频 '{rname}' 不支持的 htmode '{htmode}'"
                )));
            }
        }

        if let Some(ch) = radio.get("channel") {
            if ch.eq_ignore_ascii_case("auto") || ch == "0" {
                auto_radios.push(rname);
                continue;
            }
            let ch_num: u16 = ch.parse().map_err(|_| {
                TxError::validation(format!("射频 '{rname}' 信道值无效: '{ch}'"))
            })?;
            if band.eq_ignore_ascii_case("2g") {
                let max_ch = if country == "US" { 11 } else { 13 };
                if !(1..=max_ch).contains(&ch_num) {
                    return Err(TxError::validation(format!(
                        "2.4G 射频 '{rname}' 信道 {ch_num} 超出国家码 {country} 允许范围 1..={max_ch}"
                    )));
                }
            } else if band.eq_ignore_ascii_case("5g") {
                const VALID_5G_CN: &[u16] = &[36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165];
                const VALID_5G_ALL: &[u16] = &[
                    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132,
                    136, 140, 144, 149, 153, 157, 161, 165,
                ];
                let allowed = if country == "CN" {
                    VALID_5G_CN
                } else {
                    VALID_5G_ALL
                };
                if !allowed.contains(&ch_num) {
                    return Err(TxError::validation(format!(
                        "5G 射频 '{rname}' 信道 {ch_num} 不在国家码 {country} 允许列表内"
                    )));
                }
            }
        }
    }

    let mut any_mlo = false;
    let mut any_11r = false;

    for iface in pkg.sections_of_type("wifi-iface") {
        let iname = iface.name().unwrap_or("unnamed");
        if iface.get("ieee80211v").is_some() {
            return Err(TxError::validation(format!(
                "无线接口 '{iname}' 禁止配置不兼容选项 ieee80211v"
            )));
        }

        if let Some(enc) = iface.get("encryption") {
            let needs_key = enc.starts_with("psk") || enc.starts_with("sae");
            if needs_key {
                let key = iface.get("key").unwrap_or("");
                let len = key.len();
                let is_64_hex = len == 64 && key.bytes().all(|b| b.is_ascii_hexdigit());
                if !((8..=63).contains(&len) || (enc.starts_with("psk") && is_64_hex)) {
                    return Err(TxError::validation(format!(
                        "无线接口 '{iname}' 密码长度必须为 8..=63 字节"
                    )));
                }
            }
        }

        let is_disabled = is_truthy(iface.get("disabled"));
        let is_mlo = !is_disabled
            && (is_truthy(iface.get("mlo")) || iface.name() == Some("zte_wifi7_mlo"));
        let is_11r = !is_disabled && is_truthy(iface.get("ieee80211r"));
        if is_mlo {
            any_mlo = true;
            if is_11r {
                return Err(TxError::conflict(
                    "MLO_11R_CONFLICT",
                    format!("无线接口 '{iname}' 禁止同时开启 Wi-Fi 7 MLO 与 802.11r"),
                ));
            }
            // Check associated radio(s) use EHT* htmode
            let mut devs: Vec<&str> = iface.get_list("device");
            if let Some(d) = iface.get("device") {
                if !devs.contains(&d) {
                    devs.push(d);
                }
            }
            for dev in devs {
                if let Some(radio) = pkg.section_by_name(dev) {
                    let ht = radio.get("htmode").unwrap_or("");
                    if !ht.starts_with("EHT") {
                        return Err(TxError::conflict(
                            "MLO_REQUIRES_EHT",
                            format!(
                                "启用 MLO 的射频 '{dev}' 必须配置 EHT 频宽模式，当前为 '{ht}'"
                            ),
                        ));
                    }
                }
            }
        }
        if is_11r {
            any_11r = true;
        }
    }

    if any_mlo && any_11r {
        return Err(TxError::conflict(
            "MLO_11R_CONFLICT",
            "Wi-Fi 7 MLO 启用期间禁止同时开启 802.11r 快速漫游",
        ));
    }

    if any_mlo && !auto_radios.is_empty() {
        return Err(TxError::validation(format!(
            "启用 Wi-Fi 7 MLO 时射频 '{}' 禁止使用 channel=auto，请指定固定信道",
            auto_radios[0]
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Firewall Core (`/etc/config/firewall`)
// ---------------------------------------------------------------------------

/// Validate staged `/etc/config/firewall`: strict UCI syntax, valid zone/default policies,
/// mandatory `lan` zone, valid rule/redirect targets/ports/IPs, and DMZ safety port exclusions.
pub fn validate_firewall_uci(
    files: &[TxFileChange],
    _sysroot: Option<&Path>,
) -> Result<(), TxError> {
    let change = find_file_by_suffix(files, "/etc/config/firewall")
        .ok_or_else(|| TxError::validation("firewall bundle missing /etc/config/firewall"))?;
    let raw = require_utf8_text(change, "/etc/config/firewall")?;
    validate_uci_strict(raw)
        .map_err(|e| TxError::validation(format!("firewall UCI 语法错误: {e}")))?;

    let pkg = UciPackage::parse(raw);
    let check_policy = |scope: &str, opt: &str, val: Option<&str>| -> Result<(), TxError> {
        if let Some(v) = val {
            if !matches!(v, "ACCEPT" | "REJECT" | "DROP") {
                return Err(TxError::validation(format!(
                    "防火墙 {scope} 的 {opt} 策略无效: '{v}'（仅支持 ACCEPT/REJECT/DROP）"
                )));
            }
        }
        Ok(())
    };

    for def in pkg.sections_of_type("defaults") {
        check_policy("defaults", "input", def.get("input"))?;
        check_policy("defaults", "output", def.get("output"))?;
        check_policy("defaults", "forward", def.get("forward"))?;
    }

    let zones = pkg.sections_of_type("zone");
    let mut has_lan_zone = false;
    for z in &zones {
        let zname = z.get("name").or_else(|| z.name()).unwrap_or("");
        if zname == "lan" {
            has_lan_zone = true;
        }
        check_policy(&format!("zone '{zname}'"), "input", z.get("input"))?;
        check_policy(&format!("zone '{zname}'"), "output", z.get("output"))?;
        check_policy(&format!("zone '{zname}'"), "forward", z.get("forward"))?;
    }
    if !has_lan_zone {
        return Err(TxError::validation("firewall UCI 缺少必需的 'lan' 区域"));
    }

    for rule in pkg.sections_of_type("rule") {
        if let Some(target) = rule.get("target") {
            if !matches!(
                target,
                "ACCEPT" | "REJECT" | "DROP" | "MARK" | "NOTRACK" | "HELPER" | "DSCP"
            ) {
                return Err(TxError::validation(format!(
                    "防火墙规则 target 无效: '{target}'"
                )));
            }
        }
        for pk in ["src_port", "dest_port"] {
            for p in rule.get_list(pk).into_iter().chain(rule.get(pk)) {
                let pt = p.trim();
                if !pt.is_empty() && !is_valid_port_spec_multi(pt) {
                    return Err(TxError::validation(format!(
                        "防火墙规则 {pk} 端口范围无效: '{p}'"
                    )));
                }
            }
        }
        for ik in ["src_ip", "dest_ip"] {
            for ip in rule.get_list(ik).into_iter().chain(rule.get(ik)) {
                let it = ip.trim();
                if !it.is_empty() && !is_valid_fw4_ip_spec(it) {
                    return Err(TxError::validation(format!(
                        "防火墙规则 {ik} 地址无效: '{ip}'"
                    )));
                }
            }
        }
    }

    for redir in pkg.sections_of_type("redirect") {
        let rname = redir.name().unwrap_or("");
        if let Some(target) = redir.get("target") {
            if !matches!(target, "DNAT" | "SNAT" | "ACCEPT" | "DROP" | "REJECT") {
                return Err(TxError::validation(format!(
                    "端口转发 target 无效: '{target}'"
                )));
            }
        }
        for pk in ["src_dport", "dest_port", "src_port"] {
            if let Some(p) = redir.get(pk).filter(|s| !s.trim().is_empty()) {
                if !is_valid_port_spec_multi(p) {
                    return Err(TxError::validation(format!(
                        "端口转发 {pk} 无效: '{p}'"
                    )));
                }
            }
        }
        if rname == "ferro_dmz" || rname.starts_with("ferro_dmz_") {
            if let Some(dp) = redir.get("src_dport") {
                let mut protos: Vec<String> = redir
                    .get_list("proto")
                    .into_iter()
                    .map(|p| p.trim().to_ascii_lowercase())
                    .collect();
                if let Some(p) = redir.get("proto") {
                    for tok in p.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        let t = tok.trim().to_ascii_lowercase();
                        if !t.is_empty() {
                            protos.push(t);
                        }
                    }
                }
                let covers_tcp = protos.is_empty()
                    || protos
                        .iter()
                        .any(|p| matches!(p.as_str(), "tcp" | "tcpudp" | "all" | "any"));
                let covers_udp = protos.is_empty()
                    || protos
                        .iter()
                        .any(|p| matches!(p.as_str(), "udp" | "tcpudp" | "all" | "any"));
                if covers_tcp {
                    for forbidden in [22u16, 80, 443] {
                        if port_spec_covers_port(dp, forbidden) {
                            return Err(TxError::validation(format!(
                                "DMZ 规则 '{rname}' 禁止覆盖安全管理端口 TCP/{forbidden}"
                            )));
                        }
                    }
                }
                if covers_udp && port_spec_covers_port(dp, 68) {
                    return Err(TxError::validation(format!(
                        "DMZ 规则 '{rname}' 禁止覆盖安全管理端口 UDP/68"
                    )));
                }
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 4. DHCP / DNS Core (`/etc/config/dhcp`)
// ---------------------------------------------------------------------------

/// Validate staged `/etc/config/dhcp`: strict UCI syntax, `noresolv=1` requires at least one
/// global upstream `server`, DHCP pool `start`/`limit` subnet bounds, and static lease syntax.
pub fn validate_dhcp_uci(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
) -> Result<(), TxError> {
    let change = find_file_by_suffix(files, "/etc/config/dhcp")
        .ok_or_else(|| TxError::validation("dhcp bundle missing /etc/config/dhcp"))?;
    let raw = require_utf8_text(change, "/etc/config/dhcp")?;
    validate_uci_strict(raw).map_err(|e| TxError::validation(format!("dhcp UCI 语法错误: {e}")))?;

    let pkg = UciPackage::parse(raw);

    for dm in pkg.sections_of_type("dnsmasq") {
        if is_truthy(dm.get("noresolv")) {
            let mut servers = dm.get_list("server");
            if let Some(s) = dm.get("server") {
                if !s.trim().is_empty() {
                    servers.push(s);
                }
            }
            let has_global = servers.iter().any(|s| {
                let t = s.trim();
                !t.is_empty() && !t.starts_with('/')
            });
            if !has_global {
                return Err(TxError::validation(
                    "开启 noresolv=1 时必须至少配置一个全局上游 DNS 服务器 (list server)",
                ));
            }
        }
    }

    // Check LAN /24 bound if network UCI is readable
    let lan_is_24 = read_lan_is_slash24(files, sysroot);
    for pool in pkg.sections_of_type("dhcp") {
        let iface = pool.get("interface").or_else(|| pool.name()).unwrap_or("");
        let start_opt = pool.get("start");
        let limit_opt = pool.get("limit");
        if let Some(s_str) = start_opt {
            let start = s_str
                .parse::<u32>()
                .map_err(|_| TxError::validation(format!("DHCP 池 '{iface}' start 无效: '{s_str}'")))?;
            if start == 0 || start > 65534 {
                return Err(TxError::validation(format!(
                    "DHCP 池 '{iface}' start={start} 超出合法范围"
                )));
            }
            if let Some(l_str) = limit_opt {
                let limit = l_str.parse::<u32>().map_err(|_| {
                    TxError::validation(format!("DHCP 池 '{iface}' limit 无效: '{l_str}'"))
                })?;
                if limit == 0 {
                    return Err(TxError::validation(format!(
                        "DHCP 池 '{iface}' limit 必须大于 0"
                    )));
                }
                let upper = start.saturating_add(limit);
                let max_host = if iface == "lan" && lan_is_24 { 255 } else { 65535 };
                if upper > max_host {
                    return Err(TxError::validation(format!(
                        "DHCP 池 '{iface}' 地址范围 start({start})+limit({limit}) 超出子网上限 {max_host}"
                    )));
                }
            }
        }
    }

    for host in pkg.sections_of_type("host") {
        if let Some(ip) = host.get("ip").filter(|s| !s.trim().is_empty()) {
            if ip.parse::<Ipv4Addr>().is_err() && ip != "ignore" {
                return Err(TxError::validation(format!("DHCP 静态租约 IP 无效: '{ip}'")));
            }
        }
        for mac in host.get_list("mac").into_iter().chain(host.get("mac")) {
            for tok in mac.split_ascii_whitespace() {
                if !is_valid_dhcp_host_mac(tok) {
                    return Err(TxError::validation(format!(
                        "DHCP 静态租约 MAC 格式无效: '{tok}'"
                    )));
                }
            }
        }
    }

    Ok(())
}

fn read_lan_is_slash24(files: &[TxFileChange], sysroot: Option<&Path>) -> bool {
    let raw_opt = find_file_by_suffix(files, "/etc/config/network")
        .and_then(|f| f.content.as_deref())
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_string)
        .or_else(|| fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/network")).ok());
    let Some(raw) = raw_opt else {
        return false;
    };
    let pkg = UciPackage::parse(&raw);
    let Some(lan) = pkg.section_by_name("lan") else {
        return false;
    };
    if let Some(mask) = lan.get("netmask") {
        return mask.trim() == "255.255.255.0";
    }
    if let Some(ip) = lan.get("ipaddr").or_else(|| lan.get_list("ipaddr").into_iter().next()) {
        return ip.trim().ends_with("/24");
    }
    false
}

// ---------------------------------------------------------------------------
// 5. PON Uplink (`/etc/config/pon` or `/etc/config/zte_pon`)
// ---------------------------------------------------------------------------

/// Validate staged PON UCI: mode enum, SN/LOID/RegID lengths & formats, unicast MAC, OMCI vendor.
pub fn validate_pon_uci(files: &[TxFileChange]) -> Result<(), TxError> {
    let change = find_file_by_suffix(files, "/etc/config/pon")
        .or_else(|| find_file_by_suffix(files, "/etc/config/zte_pon"))
        .ok_or_else(|| TxError::validation("pon bundle missing /etc/config/pon"))?;
    let raw = require_utf8_text(change, "/etc/config/pon")?;
    validate_uci_strict(raw).map_err(|e| TxError::validation(format!("pon UCI 语法错误: {e}")))?;

    let pkg = UciPackage::parse(raw);
    let Some(sec) = pkg.section_by_name("main").or_else(|| pkg.sections().first()) else {
        return Err(TxError::validation("pon UCI 缺少配置节"));
    };

    if let Some(mode) = sec.get("mode").filter(|s| !s.is_empty()) {
        const VALID_MODES: &[&str] = &[
            "auto",
            "gpon",
            "epon",
            "xgpon",
            "xgspon",
            "10gepon_asym",
            "10gepon_sym",
        ];
        if !VALID_MODES.contains(&mode) {
            return Err(TxError::validation(format!("不支持的 PON 模式 '{mode}'")));
        }
    }

    if let Some(sn) = sec
        .get("serial_number")
        .or_else(|| sec.get("sn"))
        .filter(|s| !s.is_empty())
    {
        let valid_12 = sn.len() == 12
            && sn[..4].bytes().all(|b| b.is_ascii_alphanumeric())
            && sn[4..].bytes().all(|b| b.is_ascii_hexdigit());
        let valid_16_hex = sn.len() == 16 && sn.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid_12 && !valid_16_hex {
            return Err(TxError::validation(format!(
                "无效的 PON SN '{sn}'（需 12 位厂商+8位HEX 或 16 位 HEX）"
            )));
        }
    }

    if let Some(loid) = sec.get("loid") {
        if loid.len() > 24 || loid.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(TxError::validation("PON LOID 长度不能超过 24 字节且不能含控制字符"));
        }
    }

    if let Some(reg) = sec.get("registration_id").or_else(|| sec.get("reg_id")) {
        if reg.len() > 72 || reg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(TxError::validation(
                "PON Registration ID 长度无效或含非法控制字符",
            ));
        }
    }

    if let Some(mac) = sec.get("macaddr").filter(|s| !s.is_empty()) {
        if !is_valid_mac_colon(mac) {
            return Err(TxError::validation(format!("PON MAC 地址格式无效: '{mac}'")));
        }
        let first_byte = u8::from_str_radix(&mac[..2], 16).unwrap_or(1);
        if (first_byte & 0x01) != 0
            || mac.eq_ignore_ascii_case("00:00:00:00:00:00")
            || mac.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
        {
            return Err(TxError::validation(format!(
                "PON MAC 地址必须为单播 MAC: '{mac}'"
            )));
        }
    }

    if let Some(vid) = sec.get("omci_vendor_id").filter(|s| !s.is_empty()) {
        if vid.len() != 4 || !vid.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(TxError::validation(format!(
                "OMCI Vendor ID 必须为 4 位 ASCII 字母数字: '{vid}'"
            )));
        }
    }

    if let Some(auth) = sec.get("epon_auth_mode").filter(|s| !s.is_empty()) {
        if !matches!(auth, "auto" | "loid" | "mac" | "hybrid") {
            return Err(TxError::validation(format!(
                "无效的 EPON 认证模式 '{auth}'"
            )));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Multi-WAN Routing (`/etc/ferro/mwan-isp.json` + optional `/etc/config/network`)
// ---------------------------------------------------------------------------

/// Validate staged Multi-WAN bundle (`mwan-isp.json` mode/weights/<=128 routes + optional network UCI).
pub fn validate_mwan_bundle(files: &[TxFileChange]) -> Result<(), TxError> {
    if let Some(change) = find_file_by_suffix(files, "/etc/ferro/mwan-isp.json") {
        let raw = require_utf8_text(change, "/etc/ferro/mwan-isp.json")?;
        let json = JsonValue::parse(raw)
            .map_err(|e| TxError::validation(format!("mwan-isp.json JSON 语法无效: {e}")))?;

        if let Some(mode) = json.get_str("mode") {
            if !matches!(mode, "failover" | "weighted_balance" | "isp_routing") {
                return Err(TxError::validation(format!(
                    "不支持的 Multi-WAN 模式 '{mode}'（仅支持 failover/weighted_balance/isp_routing）"
                )));
            }
        }
        if let Some(routes) = json
            .get_array("custom_routes")
            .or_else(|| json.get_array("routes"))
        {
            if routes.len() > 128 {
                return Err(TxError::validation(format!(
                    "自定义策略路由条数超限: {} > 128",
                    routes.len()
                )));
            }
        }
        if let Some(weights) = json.get_obj("weights") {
            for (iface, val) in weights {
                let w = val.as_u64().ok_or_else(|| {
                    TxError::validation(format!("线路 '{iface}' 权重必须为非负整数"))
                })?;
                if w > 1000 {
                    return Err(TxError::validation(format!(
                        "线路 '{iface}' 权重 {w} 超出上限 1000"
                    )));
                }
            }
        }
    }

    if let Some(net_change) = find_file_by_suffix(files, "/etc/config/network") {
        let raw = require_utf8_text(net_change, "/etc/config/network")?;
        validate_uci_strict(raw)
            .map_err(|e| TxError::validation(format!("network UCI 语法错误: {e}")))?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Transparent Proxy (`mihomo` / `sing-box` / `xray-core`)
// ---------------------------------------------------------------------------

/// Validate staged proxy bundle: non-empty <=512KiB JSON/YAML/UCI files and strict
/// TPROXY <-> IPsec-GW mutual exclusion (`409 PROXY_IPSEC_CONFLICT`).
pub fn validate_proxy_bundle(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
) -> Result<(), TxError> {
    if files.is_empty() {
        return Err(TxError::validation("proxy bundle contains no files"));
    }

    let mut enables_tproxy = false;

    for change in files {
        let Some(bytes) = change.content.as_deref() else {
            continue;
        };
        let path_str = change.path.to_string_lossy();
        if bytes.is_empty() {
            return Err(TxError::validation(format!(
                "proxy 配置文件 '{path_str}' 不能为空"
            )));
        }
        if bytes.len() > MAX_CONFIG_FILE_BYTES {
            return Err(TxError::validation(format!(
                "proxy 配置文件 '{path_str}' 超过 512 KiB 限制"
            )));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| TxError::validation(format!("proxy 配置 '{path_str}' 非有效 UTF-8")))?;

        if path_str.ends_with(".json") {
            let v = JsonValue::parse(text).map_err(|e| {
                TxError::validation(format!("proxy JSON 配置 '{path_str}' 语法错误: {e}"))
            })?;
            let mode = v.get_str("mode").unwrap_or("");
            let enabled = v.get_bool("enabled").unwrap_or(true);
            if enabled && mode.eq_ignore_ascii_case("tproxy") {
                enables_tproxy = true;
            }
        } else if path_str.ends_with(".yaml") || path_str.ends_with(".yml") {
            if let Some(bad) = text
                .chars()
                .find(|c| c.is_control() && !matches!(*c, '\t' | '\n' | '\r'))
            {
                return Err(TxError::validation(format!(
                    "proxy YAML 配置 '{path_str}' 含非法控制字符 0x{:02x}",
                    bad as u32
                )));
            }
        } else if change.uci_pkg.is_some() {
            validate_uci_strict(text).map_err(|e| {
                TxError::validation(format!("proxy UCI 配置 '{path_str}' 语法错误: {e}"))
            })?;
        }
    }

    if enables_tproxy {
        let ipsec_enabled_disk = resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists();
        if ipsec_enabled_disk {
            return Err(TxError::conflict(
                "PROXY_IPSEC_CONFLICT",
                "IPsec 网关已启用，禁止同时开启 TPROXY 透明代理（请先关闭 IPsec 网关或切换为 TUN/Mixed 模式）",
            ));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 8. IPsec Gateway (`/etc/config/ipsec_gw` + optional `/etc/ipsec-gw/enabled`)
// ---------------------------------------------------------------------------

/// Validate staged IPsec gateway UCI and symmetric TPROXY <-> IPsec-GW mutual exclusion.
pub fn validate_ipsec_uci(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
) -> Result<(), TxError> {
    let mut enabling_ipsec = false;

    if let Some(change) = find_file_by_suffix(files, "/etc/config/ipsec_gw") {
        let raw = require_utf8_text(change, "/etc/config/ipsec_gw")?;
        validate_uci_strict(raw)
            .map_err(|e| TxError::validation(format!("ipsec_gw UCI 语法错误: {e}")))?;

        let pkg = UciPackage::parse(raw);
        let Some(sec) = pkg.section_by_name("main").or_else(|| pkg.sections().first()) else {
            return Err(TxError::validation("ipsec_gw UCI 缺少配置节"));
        };

        for key in ["mode", "route_mode"] {
            if let Some(mode) = sec.get(key).filter(|s| !s.is_empty()) {
                if !matches!(mode, "split" | "global") {
                    return Err(TxError::validation(format!(
                        "无效的 IPsec 路由模式 '{mode}'（仅支持 split/global）"
                    )));
                }
            }
        }
        for key in ["tunnel_v4", "tunnel_v6"] {
            if let Some(val) = sec.get(key).filter(|s| !s.trim().is_empty()) {
                if !is_valid_ip_or_cidr(val) {
                    return Err(TxError::validation(format!(
                        "ipsec_gw {key} 地址/CIDR 无效: '{val}'"
                    )));
                }
            }
        }
        if let Some(val) = sec.get("cn_dns").filter(|s| !s.trim().is_empty()) {
            if val.trim().parse::<IpAddr>().is_err() {
                return Err(TxError::validation(format!(
                    "ipsec_gw cn_dns DNS 地址无效: '{val}'"
                )));
            }
        }
        if let Some(val) = sec.get("overseas_dns").filter(|s| !s.trim().is_empty()) {
            for tok in val.split_ascii_whitespace() {
                if tok.parse::<IpAddr>().is_err() {
                    return Err(TxError::validation(format!(
                        "ipsec_gw overseas_dns DNS 地址无效: '{tok}'"
                    )));
                }
            }
        }
        if is_truthy(sec.get("enabled")) {
            enabling_ipsec = true;
        }
    }

    if let Some(marker) = find_file_by_suffix(files, "/etc/ipsec-gw/enabled") {
        if marker.content.is_some() {
            enabling_ipsec = true;
        }
    }

    if enabling_ipsec {
        let tproxy_owner = resolve_in_sysroot(sysroot, "/var/run/ferro-tproxy-owner");
        if let Ok(owner) = fs::read_to_string(&tproxy_owner) {
            if !owner.trim().is_empty() {
                return Err(TxError::conflict(
                    "IPSEC_TPROXY_CONFLICT",
                    format!(
                        "透明代理 '{}' 正占用 TPROXY，禁止同时启用 IPsec 网关",
                        owner.trim()
                    ),
                ));
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 9. System Access (`/etc/config/dropbear` + `/etc/config/uhttpd`)
// ---------------------------------------------------------------------------

/// Validate staged `system_access` bundle:
/// - Dropbear port (`1..=65535`), interface ident, and hard SSH lockout guard (refuses disabling
///   password/root password auth when `authorized_keys` has 0 active keys)
/// - uHTTPd HTTPS guard (verifies TLS cert & key files exist and are non-empty before allowing
///   `uhttpd.main.redirect_https=1`)
pub fn validate_system_access_bundle(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
) -> Result<(), TxError> {
    if let Some(db_change) = find_file_by_suffix(files, "/etc/config/dropbear") {
        let raw = require_utf8_text(db_change, "/etc/config/dropbear")?;
        validate_uci_strict(raw)
            .map_err(|e| TxError::validation(format!("dropbear UCI 语法错误: {e}")))?;

        let pkg = UciPackage::parse(raw);
        let Some(sec) = pkg
            .sections_of_type("dropbear")
            .into_iter()
            .next()
            .or_else(|| pkg.sections().first())
        else {
            return Err(TxError::validation("dropbear UCI 缺少配置节"));
        };

        if let Some(port_s) = sec.get("Port").filter(|s| !s.is_empty()) {
            let port: u16 = port_s
                .parse()
                .map_err(|_| TxError::validation(format!("SSH 端口无效: '{port_s}'")))?;
            if port == 0 {
                return Err(TxError::validation("SSH 端口必须在 1..=65535 范围内"));
            }
        }
        if let Some(iface) = sec.get("Interface").filter(|s| !s.trim().is_empty()) {
            if !is_valid_uci_ident(iface.trim()) {
                return Err(TxError::validation(format!(
                    "无效的 SSH 监听接口名称: '{iface}'"
                )));
            }
        }

        let pw_disabled = is_falsy(sec.get("PasswordAuth"));
        let root_pw_disabled = is_falsy(sec.get("RootPasswordAuth"));
        if pw_disabled || root_pw_disabled {
            let key_count = count_effective_ssh_keys(files, sysroot);
            if key_count == 0 {
                return Err(TxError::validation(
                    "未配置任何 SSH 公钥，禁止关闭密码认证或 root 密码登录以免锁死管理通道",
                ));
            }
        }
    }

    if let Some(uh_change) = find_file_by_suffix(files, "/etc/config/uhttpd") {
        let raw = require_utf8_text(uh_change, "/etc/config/uhttpd")?;
        validate_uci_strict(raw)
            .map_err(|e| TxError::validation(format!("uhttpd UCI 语法错误: {e}")))?;

        let pkg = UciPackage::parse(raw);
        let sec = pkg
            .section_by_name("main")
            .or_else(|| pkg.sections_of_type("uhttpd").into_iter().next());
        if let Some(s) = sec {
            if is_truthy(s.get("redirect_https")) {
                let cert_path = s
                    .get("cert")
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or("/etc/uhttpd.crt");
                let key_path = s
                    .get("key")
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or("/etc/uhttpd.key");

                let cert_ok = staged_or_disk_file_nonempty(files, sysroot, cert_path);
                let key_ok = staged_or_disk_file_nonempty(files, sysroot, key_path);
                if !cert_ok || !key_ok {
                    let has_cert_section = !pkg.sections_of_type("cert").is_empty();
                    let has_listen_https = s
                        .get("listen_https")
                        .is_some_and(|v| !v.trim().is_empty())
                        || s.get_list("listen_https")
                            .iter()
                            .any(|v| !v.trim().is_empty());
                    let can_auto_keygen = has_cert_section
                        && has_listen_https
                        && uhttpd_auto_keygen_prereqs_present(sysroot);

                    if !can_auto_keygen {
                        if !cert_ok {
                            return Err(TxError::validation(format!(
                                "启用强制 HTTPS 失败：TLS 证书文件 '{cert_path}' 缺失或为空"
                            )));
                        }
                        return Err(TxError::validation(format!(
                            "启用强制 HTTPS 失败：TLS 私钥文件 '{key_path}' 缺失或为空"
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

fn count_effective_ssh_keys(files: &[TxFileChange], sysroot: Option<&Path>) -> usize {
    let raw = if let Some(staged) = find_file_by_suffix(files, "/etc/dropbear/authorized_keys") {
        staged
            .content
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
            .to_string()
    } else {
        fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/dropbear/authorized_keys"))
            .unwrap_or_default()
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count()
}

fn staged_or_disk_file_nonempty(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
    abs_path: &str,
) -> bool {
    if let Some(staged) = find_file_by_suffix(files, abs_path) {
        return staged.content.as_deref().is_some_and(|b| !b.is_empty());
    }
    let resolved = resolve_in_sysroot(sysroot, abs_path);
    fs::metadata(resolved)
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

/// Verify OpenWrt `uhttpd.init` lazy TLS certificate auto-keygen prerequisites exist under `sysroot`:
/// `(/lib/libustream-ssl.so || /usr/lib/libustream-ssl.so)` AND `(/usr/bin/openssl || /usr/sbin/px5g)`.
fn uhttpd_auto_keygen_prereqs_present(sysroot: Option<&Path>) -> bool {
    let has_ssl_lib = resolve_in_sysroot(sysroot, "/lib/libustream-ssl.so").is_file()
        || resolve_in_sysroot(sysroot, "/usr/lib/libustream-ssl.so").is_file();
    let has_keygen = resolve_in_sysroot(sysroot, "/usr/bin/openssl").is_file()
        || resolve_in_sysroot(sysroot, "/usr/sbin/px5g").is_file();
    has_ssl_lib && has_keygen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ipsec_uci_supports_multi_ip_overseas_dns_and_route_mode() {
        let valid = TxFileChange::uci(
            "ipsec_gw",
            "/etc/config/ipsec_gw",
            "config ipsec_gw 'main'\n\toption enabled '0'\n\toption route_mode 'split'\n\toption cn_dns '223.5.5.5'\n\toption overseas_dns '1.1.1.1 8.8.8.8'\n",
            0o600,
        );
        assert!(validate_ipsec_uci(&[valid], None).is_ok());

        let bad_dns = TxFileChange::uci(
            "ipsec_gw",
            "/etc/config/ipsec_gw",
            "config ipsec_gw 'main'\n\toption route_mode 'global'\n\toption overseas_dns '1.1.1.1 not-an-ip'\n",
            0o600,
        );
        assert_eq!(validate_ipsec_uci(&[bad_dns], None).unwrap_err().status, 400);

        let bad_mode = TxFileChange::uci(
            "ipsec_gw",
            "/etc/config/ipsec_gw",
            "config ipsec_gw 'main'\n\toption route_mode 'bogus'\n\toption overseas_dns '1.1.1.1 8.8.8.8'\n",
            0o600,
        );
        assert_eq!(validate_ipsec_uci(&[bad_mode], None).unwrap_err().status, 400);
    }

    #[test]
    fn validate_firewall_uci_dmz_is_protocol_aware() {
        let valid_dmz = TxFileChange::uci(
            "firewall",
            "/etc/config/firewall",
            "\
config zone 'lan'
\toption name 'lan'
\toption input 'ACCEPT'
\toption output 'ACCEPT'
\toption forward 'ACCEPT'

config redirect 'ferro_dmz_tcp_2'
\toption proto 'tcp'
\toption src_dport '23-79'
\toption target 'DNAT'

config redirect 'ferro_dmz_udp_2'
\toption proto 'udp'
\toption src_dport '69-65535'
\toption target 'DNAT'
",
            0o644,
        );
        assert!(validate_firewall_uci(&[valid_dmz], None).is_ok());

        let bad_tcp = TxFileChange::uci(
            "firewall",
            "/etc/config/firewall",
            "\
config zone 'lan'
\toption name 'lan'
\toption input 'ACCEPT'

config redirect 'ferro_dmz_tcp_bad'
\toption proto 'tcp'
\toption src_dport '1-100'
\toption target 'DNAT'
",
            0o644,
        );
        assert_eq!(validate_firewall_uci(&[bad_tcp], None).unwrap_err().status, 400);

        let bad_udp = TxFileChange::uci(
            "firewall",
            "/etc/config/firewall",
            "\
config zone 'lan'
\toption name 'lan'
\toption input 'ACCEPT'

config redirect 'ferro_dmz_udp_bad'
\toption proto 'udp'
\toption src_dport '1-100'
\toption target 'DNAT'
",
            0o644,
        );
        assert_eq!(validate_firewall_uci(&[bad_udp], None).unwrap_err().status, 400);
    }

    #[test]
    fn p0_1_system_access_allows_fresh_router_https_auto_keygen_and_rejects_missing_prereqs() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-tx-schema-p0-1-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib")).unwrap();
        fs::create_dir_all(dir.join("usr/bin")).unwrap();

        let fresh_uhttpd = "\
config uhttpd 'main'
\tlist listen_http '0.0.0.0:80'
\tlist listen_https '0.0.0.0:443'
\toption redirect_https '1'
\toption cert '/etc/uhttpd.crt'
\toption key '/etc/uhttpd.key'

config cert 'defaults'
\toption days '730'
\toption key_type 'ec'
";
        let change = TxFileChange::uci("uhttpd", "/etc/config/uhttpd", fresh_uhttpd, 0o644);

        // Missing both libustream-ssl.so and openssl -> FAIL closed (400)
        assert_eq!(
            validate_system_access_bundle(&[change.clone()], Some(&dir))
                .unwrap_err()
                .status,
            400
        );

        // Only libustream-ssl.so present (no openssl/px5g) -> FAIL closed (400)
        fs::write(dir.join("lib/libustream-ssl.so"), b"elf").unwrap();
        assert_eq!(
            validate_system_access_bundle(&[change.clone()], Some(&dir))
                .unwrap_err()
                .status,
            400
        );

        // Both libustream-ssl.so AND usr/bin/openssl present -> PASS on fresh router!
        fs::write(dir.join("usr/bin/openssl"), b"elf").unwrap();
        assert!(validate_system_access_bundle(&[change.clone()], Some(&dir)).is_ok());

        // Alternate paths (`usr/lib/libustream-ssl.so` + `usr/sbin/px5g`) -> PASS!
        let _ = fs::remove_file(dir.join("lib/libustream-ssl.so"));
        let _ = fs::remove_file(dir.join("usr/bin/openssl"));
        fs::create_dir_all(dir.join("usr/lib")).unwrap();
        fs::create_dir_all(dir.join("usr/sbin")).unwrap();
        fs::write(dir.join("usr/lib/libustream-ssl.so"), b"elf").unwrap();
        fs::write(dir.join("usr/sbin/px5g"), b"elf").unwrap();
        assert!(validate_system_access_bundle(&[change], Some(&dir)).is_ok());

        // Missing `config cert` section -> FAIL closed even when binaries exist
        let no_cert_sec = TxFileChange::uci(
            "uhttpd",
            "/etc/config/uhttpd",
            "config uhttpd 'main'\n\tlist listen_https '0.0.0.0:443'\n\toption redirect_https '1'\n",
            0o644,
        );
        assert_eq!(
            validate_system_access_bundle(&[no_cert_sec], Some(&dir))
                .unwrap_err()
                .status,
            400
        );

        // Missing `listen_https` -> FAIL closed even when config cert + binaries exist
        let no_listen_https = TxFileChange::uci(
            "uhttpd",
            "/etc/config/uhttpd",
            "config uhttpd 'main'\n\toption redirect_https '1'\n\nconfig cert 'defaults'\n\toption days '730'\n",
            0o644,
        );
        assert_eq!(
            validate_system_access_bundle(&[no_listen_https], Some(&dir))
                .unwrap_err()
                .status,
            400
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_3_firewall_accepts_fw4_dscp_pd_suffix_negation_ranges_and_lists() {
        let valid_fw4 = TxFileChange::uci(
            "firewall",
            "/etc/config/firewall",
            "\
config zone 'lan'
\toption name 'lan'
\toption input 'ACCEPT'
\toption output 'ACCEPT'
\toption forward 'ACCEPT'

config rule 'dscp_remark'
\toption target 'DSCP'
\toption set_dscp 'EF'
\toption dest_port '!53'

config rule 'ipv6_pd_pinhole'
\toption target 'ACCEPT'
\toption dest_ip '::1a2b:3c4d:5e6f:7890/-64'
\toption src_ip '::100/::ffff:ffff:ffff:ffff'

config rule 'negated_cidr_and_space_neg'
\toption target 'DROP'
\toption src_ip '!192.168.10.0/24'
\toption dest_ip '! 10.0.0.0/255.0.0.0'
\toption src_port '! 80 443'

config rule 'range_and_multi_ip'
\toption target 'ACCEPT'
\toption src_ip '192.168.10.10-192.168.10.20'
\toption dest_ip '1.1.1.1 8.8.8.8'

config rule 'list_ips'
\toption target 'ACCEPT'
\tlist src_ip '192.168.10.0/24'
\tlist src_ip '!192.168.10.5'
",
            0o644,
        );
        assert!(
            validate_firewall_uci(&[valid_fw4], None).is_ok(),
            "legitimate fw4 rule forms must pass"
        );

        // Reject invalid IPv6 suffix mask `-0` / `-129`, reversed range, and dangling `!`
        for bad_ip in [
            "::1/-0",
            "::1/-129",
            "192.168.10.20-192.168.10.10",
            "!",
            "!!1.1.1.1",
            "not-an-ip",
        ] {
            let bad = TxFileChange::uci(
                "firewall",
                "/etc/config/firewall",
                format!(
                    "config zone 'lan'\n\toption name 'lan'\n\nconfig rule 'bad'\n\toption target 'ACCEPT'\n\toption src_ip '{bad_ip}'\n"
                ),
                0o644,
            );
            assert_eq!(
                validate_firewall_uci(&[bad], None).unwrap_err().status,
                400,
                "expected 400 for bad src_ip '{bad_ip}'"
            );
        }
        let bad_port = TxFileChange::uci(
            "firewall",
            "/etc/config/firewall",
            "config zone 'lan'\n\toption name 'lan'\n\nconfig rule 'badp'\n\toption target 'ACCEPT'\n\toption dest_port '!!53'\n",
            0o644,
        );
        assert_eq!(validate_firewall_uci(&[bad_port], None).unwrap_err().status, 400);
    }

    #[test]
    fn p1_3_wireless_allows_legacy_htmodes_and_sibling_auto_channel_unless_mlo_active() {
        // Non-MLO config with NOHT / HT40+ / HT40- and untouched sibling channel='auto' -> PASS
        let legacy_non_mlo = TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'HT40+'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel 'auto'
\toption htmode 'NOHT'

config wifi-device 'radio2'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '1'
\toption htmode 'HT40-'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro-Legacy'
\toption encryption 'psk2'
\toption key 'SuperSecretPass1'
",
            0o600,
        );
        assert!(validate_wireless_uci(&[legacy_non_mlo]).is_ok());

        // Active MLO with channel='auto' -> STILL REJECTED (400)
        let mlo_auto = TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel 'auto'
\toption htmode 'EHT160'

config wifi-iface 'zte_wifi7_mlo'
\toption device 'radio0'
\toption mode 'ap'
\toption mlo '1'
\toption ssid 'Ferro-MLO'
\toption encryption 'sae'
\toption key 'SuperSecretPass1'
",
            0o600,
        );
        assert_eq!(validate_wireless_uci(&[mlo_auto]).unwrap_err().status, 400);

        // Active MLO with HT40+ -> STILL REJECTED (409 MLO_REQUIRES_EHT)
        let mlo_ht40plus = TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'HT40+'

config wifi-iface 'zte_wifi7_mlo'
\toption device 'radio0'
\toption mode 'ap'
\toption mlo '1'
\toption ssid 'Ferro-MLO'
\toption encryption 'sae'
\toption key 'SuperSecretPass1'
",
            0o600,
        );
        assert_eq!(
            validate_wireless_uci(&[mlo_ht40plus]).unwrap_err().code,
            "MLO_REQUIRES_EHT"
        );
    }

    #[test]
    fn p2_1_dhcp_allows_multi_mac_and_trailing_wildcard_macs() {
        let valid_dhcp = TxFileChange::uci(
            "dhcp",
            "/etc/config/dhcp",
            "\
config dnsmasq
\toption noresolv '0'

config host 'laptop'
\toption name 'dual-nic-laptop'
\toption ip '192.168.10.50'
\toption mac '11:22:33:44:55:66 aa:bb:cc:dd:ee:ff'

config host 'vendor_wild'
\toption name 'iot-group'
\toption ip 'ignore'
\toption mac '11:22:33:*:*:* 11:22:33:44:55:*'
",
            0o644,
        );
        assert!(validate_dhcp_uci(&[valid_dhcp], None).is_ok());

        for bad_mac in [
            "11:22:33:44:55:66 not-a-mac",
            "*:*:*:*:*:*",
            "11:*:33:44:55:66",
            "11:22:33:44:55",
        ] {
            let bad = TxFileChange::uci(
                "dhcp",
                "/etc/config/dhcp",
                format!(
                    "config dnsmasq\n\toption noresolv '0'\n\nconfig host 'bad'\n\toption mac '{bad_mac}'\n"
                ),
                0o644,
            );
            assert_eq!(
                validate_dhcp_uci(&[bad], None).unwrap_err().status,
                400,
                "expected 400 for invalid host mac '{bad_mac}'"
            );
        }
    }
}
