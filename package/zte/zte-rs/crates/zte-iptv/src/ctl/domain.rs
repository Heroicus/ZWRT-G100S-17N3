// SPDX-License-Identifier: GPL-2.0-only
//! Pure domain logic for `zte-iptv-ctl`: port filtering/ordering/spec merging,
//! Option 60 encoding (ASCII/Hex/TLV/MD5/template), pure RFC 1321 MD5,
//! IPv4 CIDR calculations, validation rules, and ubus JSON parsing.
//! Zero OS/filesystem/process I/O dependencies.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub fn add_unique_word(list: &mut Vec<String>, word: &str) {
    if word.is_empty() {
        return;
    }
    if !list.iter().any(|w| w == word) {
        list.push(word.to_string());
    }
}

pub fn extract_base_port(tok: &str) -> &str {
    tok.split(':').next().unwrap_or(tok)
}

/// Deterministic LAN port ordering: `lan1`..`lan8` first, followed by any remaining unique ports.
pub fn order_lan_ports(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    for idx in 1..=8 {
        let target = format!("lan{idx}");
        if raw.iter().any(|p| p == &target) {
            add_unique_word(&mut out, &target);
        }
    }
    for p in raw {
        add_unique_word(&mut out, p);
    }
    out
}

/// Filter out virtual/wireless/WAN/VLAN/tunnel interfaces, keeping physical LAN ports only.
pub fn is_candidate_lan_port(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    if p == "lo" || p == "pon" || p.contains('.') {
        return false;
    }
    const EXCLUDED_PREFIXES: &[&str] = &[
        "br-", "pon.", "wlan", "phy", "ap", "ra", "rai", "usb", "wwan", "tun", "tap", "wg",
        "veth", "sit", "gre", "ip6", "xfrm", "ifb",
    ];
    for pfx in EXCLUDED_PREFIXES {
        if p.starts_with(pfx) {
            return false;
        }
    }
    true
}

/// Merge current bridge port specs with saved pulled specs, preserving `:t`/`:u` VLAN suffixes
/// and keeping only candidate physical LAN ports (deduplicated by base port name).
pub fn merge_port_specs(cur_raw: &[String], saved_specs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in cur_raw.iter().chain(saved_specs.iter()) {
        let base = extract_base_port(tok);
        if !is_candidate_lan_port(base) {
            continue;
        }
        if !out.iter().any(|e| extract_base_port(e) == base) {
            out.push(tok.clone());
        }
    }
    out
}

/// Map a list of base port names onto their full specs (preserving `:t`/`:u` from `cur_raw`/`spec_pool`).
pub fn resolve_bridge_port_specs(
    ports_list: &[String],
    cur_raw: &[String],
    spec_pool: &[String],
) -> Vec<String> {
    let mut new_list = Vec::with_capacity(ports_list.len());
    for base in ports_list {
        let matched = cur_raw
            .iter()
            .chain(spec_pool.iter())
            .find(|tok| extract_base_port(tok) == base)
            .map(|s| s.as_str())
            .unwrap_or(base.as_str());
        add_unique_word(&mut new_list, matched);
    }
    new_list
}

pub fn ascii_to_hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Normalize a user-supplied hex Option 60 / Option 61 string:
/// trims whitespace, strips leading `0x3c:`, `0x3d:`, `3c:`, `3d:`, `60:`, `61:`, `0x`,
/// lowercases, strips `:`, ` `, `-`, and validates non-empty even hex digits.
pub fn normalize_hex_str(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    // Match exact sequential sed strip order from zte-iptv-ctl lines 308-310
    for prefix in ["0x3c:", "0X3c:", "0x3C:", "0X3C:", "0x3d:", "0X3d:", "0x3D:", "0X3D:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    for prefix in ["3c:", "3C:", "3d:", "3D:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("60:") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("61:") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        s = rest;
    }

    let mut cleaned = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == ':' || ch == ' ' || ch == '-' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return None;
        }
        cleaned.push(ch.to_ascii_lowercase());
    }
    if cleaned.is_empty() || (cleaned.len() % 2) != 0 {
        return None;
    }
    Some(cleaned)
}

/// Pure RFC 1321 MD5 digest (lowercase 32-hex-char string). Zero external crates, zero subprocesses.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());

    let mut hex = String::with_capacity(32);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[allow(clippy::too_many_arguments)]
pub fn render_opt60_template(
    tpl: &str,
    vendor: &str,
    user: &str,
    pass: &str,
    md5_p: &str,
    md5_up: &str,
    md5_colon: &str,
    mac: &str,
    mac_raw: &str,
    ts: &str,
) -> String {
    tpl.replace("{vendor}", vendor)
        .replace("{user}", user)
        .replace("{pass}", pass)
        .replace("{md5_pass}", md5_p)
        .replace("{md5_user_pass}", md5_up)
        .replace("{md5_colon}", md5_colon)
        .replace("{md5}", md5_up)
        .replace("{mac}", mac)
        .replace("{mac_raw}", mac_raw)
        .replace("{ts}", ts)
}

#[derive(Debug, Clone, Default)]
pub struct Opt60Config {
    pub auth_type: String,
    pub vendorid: String,
    pub opt60_hex: String,
    pub auth_algo: String,
    pub auth_user: String,
    pub auth_pass: String,
    pub auth_vendor: String,
    pub auth_template: String,
    pub eff_mac_upper: String,
    pub timestamp_sec: u64,
}

/// Build Option 60 hex payload matching `zte-iptv-ctl` `build_option60_payload_hex()`.
/// Returns `Ok(None)` when no Option 60 should be sent, `Err(())` for invalid hex input.
pub fn build_option60_payload_hex(cfg: &Opt60Config) -> Result<Option<String>, ()> {
    match cfg.auth_type.as_str() {
        "" | "none" | "static_unauth" | "pppoe" => Ok(None),
        "ascii" => {
            if cfg.vendorid.is_empty() {
                Ok(None)
            } else {
                Ok(Some(ascii_to_hex(&cfg.vendorid)))
            }
        }
        "hex" => {
            if cfg.opt60_hex.is_empty() {
                Ok(None)
            } else {
                normalize_hex_str(&cfg.opt60_hex).map(Some).ok_or(())
            }
        }
        "auth" => {
            let algo = if cfg.auth_algo.is_empty() {
                "plain"
            } else {
                cfg.auth_algo.as_str()
            };
            let vendor = if cfg.auth_vendor.is_empty() {
                "CTCIPTV"
            } else {
                cfg.auth_vendor.as_str()
            };
            let mut tpl = if cfg.auth_template.is_empty() {
                "{vendor}|{user}|{pass}".to_string()
            } else {
                cfg.auth_template.clone()
            };
            let eff_mac = cfg.eff_mac_upper.to_ascii_uppercase();
            let mac_raw: String = eff_mac
                .chars()
                .filter(|&c| c != ':' && c != '-')
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let ts = cfg.timestamp_sec.to_string();
            let md5_p = md5_hex(cfg.auth_pass.as_bytes());
            let mut up_buf = String::with_capacity(cfg.auth_user.len() + cfg.auth_pass.len());
            up_buf.push_str(&cfg.auth_user);
            up_buf.push_str(&cfg.auth_pass);
            let md5_up = md5_hex(up_buf.as_bytes());
            let colon_buf = format!("{}:{}", cfg.auth_user, cfg.auth_pass);
            let md5_colon = md5_hex(colon_buf.as_bytes());

            let out = match algo {
                "tlv_md5" => {
                    let v_hex = if vendor.is_empty() {
                        String::new()
                    } else {
                        ascii_to_hex(vendor)
                    };
                    let u_hex = ascii_to_hex(&cfg.auth_user);
                    let u_len = (u_hex.len() / 2).min(255);
                    format!("{v_hex}01{u_len:02x}{u_hex}0210{md5_up}")
                }
                "tlv_plain" => {
                    let v_hex = if vendor.is_empty() {
                        String::new()
                    } else {
                        ascii_to_hex(vendor)
                    };
                    let u_hex = ascii_to_hex(&cfg.auth_user);
                    let p_hex = ascii_to_hex(&cfg.auth_pass);
                    let u_len = (u_hex.len() / 2).min(255);
                    let p_len = (p_hex.len() / 2).min(255);
                    format!("{v_hex}01{u_len:02x}{u_hex}02{p_len:02x}{p_hex}")
                }
                "md5_pass" => {
                    if !tpl.contains("{md5") && !tpl.contains("{pass}") {
                        tpl = "{vendor}|{user}|{md5_pass}".to_string();
                    }
                    let rendered = render_opt60_template(
                        &tpl, vendor, &cfg.auth_user, &md5_p, &md5_p, &md5_p, &md5_colon,
                        &eff_mac, &mac_raw, &ts,
                    );
                    ascii_to_hex(&rendered)
                }
                "md5_user_pass" => {
                    if !tpl.contains("{md5") && !tpl.contains("{pass}") {
                        tpl = "{vendor}|{user}|{md5_user_pass}".to_string();
                    }
                    let rendered = render_opt60_template(
                        &tpl, vendor, &cfg.auth_user, &md5_up, &md5_p, &md5_up, &md5_colon,
                        &eff_mac, &mac_raw, &ts,
                    );
                    ascii_to_hex(&rendered)
                }
                _ => {
                    if tpl.is_empty() {
                        tpl = "{vendor}|{user}|{pass}".to_string();
                    }
                    let rendered = render_opt60_template(
                        &tpl,
                        vendor,
                        &cfg.auth_user,
                        &cfg.auth_pass,
                        &md5_p,
                        &md5_up,
                        &md5_colon,
                        &eff_mac,
                        &mac_raw,
                        &ts,
                    );
                    ascii_to_hex(&rendered)
                }
            };
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

pub fn validate_macaddr(mac: &str) -> bool {
    let bytes = mac.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if (i + 1) % 3 == 0 {
            if b != b':' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Validate a non-zero, non-broadcast unicast Ethernet MAC address (bit 0 of octet 0 == 0).
pub fn validate_unicast_mac(mac: &str) -> bool {
    if !validate_macaddr(mac) {
        return false;
    }
    let lower = mac.to_ascii_lowercase();
    if lower == "00:00:00:00:00:00" || lower == "ff:ff:ff:ff:ff:ff" {
        return false;
    }
    let Ok(b0) = u8::from_str_radix(&lower[0..2], 16) else {
        return false;
    };
    (b0 & 1) == 0
}

/// Derive a deterministic locally-administered unicast MAC for IPTV PPPoE so its
/// PADI/session MAC never collides with the main broadband PPPoE on the same parent port.
pub fn derive_iptv_pppoe_mac_from(orig_mac: Option<&str>, vid: u16) -> String {
    if let Some(raw) = orig_mac {
        let orig = raw.trim().to_ascii_lowercase();
        if validate_unicast_mac(&orig) {
            let parts: Vec<&str> = orig.split(':').collect();
            if parts.len() == 6 {
                if let (Ok(b0), Ok(b5)) = (
                    u8::from_str_radix(parts[0], 16),
                    u8::from_str_radix(parts[5], 16),
                ) {
                    let nb0 = (b0 | 0x02) & 0xfe;
                    let mut nb5 = b5.wrapping_add(((vid % 251) + 1) as u8);
                    let mut cand = format!(
                        "{nb0:02x}:{}:{}:{}:{}:{nb5:02x}",
                        parts[1], parts[2], parts[3], parts[4]
                    );
                    if cand == orig {
                        nb5 ^= 1;
                        cand = format!(
                            "{nb0:02x}:{}:{}:{}:{}:{nb5:02x}",
                            parts[1], parts[2], parts[3], parts[4]
                        );
                    }
                    return cand;
                }
            }
        }
    }
    let hi = ((vid >> 8) & 0xff) as u8;
    let lo = (vid & 0xff) as u8;
    format!("02:5a:54:45:{hi:02x}:{lo:02x}")
}

pub fn validate_vlan_id(raw: &str, reserved_vids: &[u16], is_mcast: bool) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(if is_mcast {
            "独立组播 VLAN ID 必须是 1-4094 的数字或留空".to_string()
        } else {
            "请输入有效的 IPTV 业务 VLAN ID (1-4094)".to_string()
        });
    }
    let vid: u32 = raw.parse().unwrap_or(0);
    if !(1..=4094).contains(&vid) {
        return Err(if is_mcast {
            "独立组播 VLAN ID 必须在 1 到 4094 之间".to_string()
        } else {
            "IPTV 业务 VLAN ID 必须在 1 到 4094 之间".to_string()
        });
    }
    let vid16 = vid as u16;
    if reserved_vids.contains(&vid16) {
        let rstr = reserved_vids
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(if is_mcast {
            format!("独立组播 VLAN ID {vid16} 与内置交换机硬件传输通道冲突 (保留 VID: {rstr})")
        } else {
            format!(
                "VLAN ID {vid16} 与内置交换机硬件传输通道冲突 (保留 VID: {rstr})，请改用其他 VLAN ID"
            )
        });
    }
    Ok(vid16)
}

pub fn parse_table_id(raw: Option<&str>) -> u16 {
    let Some(s) = raw else {
        return 108;
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return 108;
    }
    match s.parse::<u16>() {
        Ok(v) if (1..=252).contains(&v) => v,
        _ => 108,
    }
}

pub fn parse_msd_port(raw: Option<&str>) -> u16 {
    let Some(s) = raw else {
        return 4022;
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return 4022;
    }
    s.parse::<u16>().unwrap_or(4022)
}

/// Pure IPv4 `ipcalc.sh` replacement: returns `(network_addr, prefix_len)` for a valid IP + mask.
pub fn ipcalc_v4(ip_str: &str, mask_str: &str) -> Option<(Ipv4Addr, u8)> {
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let mask_s = mask_str.trim();
    let (mask_u32, prefix): (u32, u8) = if let Ok(mask_ip) = mask_s.parse::<Ipv4Addr>() {
        let m = u32::from(mask_ip);
        let ones = m.leading_ones() as u8;
        let expected = if ones == 0 {
            0
        } else {
            u32::MAX.checked_shl(32 - u32::from(ones)).unwrap_or(0)
        };
        if m != expected {
            return None;
        }
        (m, ones)
    } else if let Ok(p) = mask_s.parse::<u8>() {
        if p > 32 {
            return None;
        }
        let m = if p == 0 {
            0
        } else {
            u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0)
        };
        (m, p)
    } else {
        return None;
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask_u32);
    Some((net, prefix))
}

pub fn sanitize_reqopts(raw: &str) -> String {
    raw.replace(',', " ")
        .split_whitespace()
        .filter(|tok| !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn format_dns_csv(raw: &str) -> String {
    sanitize_ipv4_dns_list(raw)
        .into_iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Strip ASCII control bytes (`< 0x20` and `0x7f`, including `\r`/`\n`/`\0`) and truncate
/// strictly at a valid UTF-8 character boundary `<= max_bytes` (never panics on multi-byte UTF-8).
pub fn sanitize_and_truncate_utf8(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_bytes));
    for ch in s.chars() {
        if (ch as u32) < 0x20 || ch == '\x7f' {
            continue;
        }
        let clen = ch.len_utf8();
        if out.len() + clen > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Strictly validate a Linux network device name (`IFNAMSIZ - 1 == 15`, `[A-Za-z0-9_.-]`,
/// no path traversal `..`/`/`, no leading `-` or `.`, no whitespace/quotes).
pub fn is_valid_netdev_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Validate a safe sysfs/procfs device path segment (same character & traversal safety as
/// [`is_valid_netdev_name`], allowing up to 31 chars for config-level names like `pppoe-zte_iptv_wan`).
pub fn is_safe_sysfs_dev_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 31
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Validate a UCI network interface token (safe for triggers and lookup).
pub fn is_valid_uci_iface_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parse and deduplicate valid unicast IPv4 DNS server addresses from whitespace/comma-separated input.
/// Rejects non-IPv4 tokens, `0.0.0.0`, `255.255.255.255`, and multicast addresses.
pub fn sanitize_ipv4_dns_list(raw: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for tok in raw.replace(',', " ").split_whitespace() {
        if let Ok(ip) = tok.parse::<Ipv4Addr>() {
            if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
                continue;
            }
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Return the 32-bit IPv4 netmask for a CIDR prefix length (`0..=32`).
#[inline]
pub fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

/// Return `true` iff two IPv4 CIDR ranges `(net_a, pfx_a)` and `(net_b, pfx_b)` overlap.
pub fn cidr_v4_overlaps(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let min_pfx = a.1.min(b.1);
    let mask = ipv4_mask(min_pfx);
    (u32::from(a.0) & mask) == (u32::from(b.0) & mask)
}

/// Strictly parse an IPv4 CIDR token (`a.b.c.d/p`, `0 <= p <= 32`) and canonicalize its network bits.
pub fn parse_cidr_v4(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, pfx_s) = raw.split_once('/')?;
    if pfx_s.is_empty() || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let pfx: u8 = pfx_s.parse().ok()?;
    if pfx > 32 {
        return None;
    }
    let net = Ipv4Addr::from(u32::from(ip) & ipv4_mask(pfx));
    Some((net, pfx))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClasslessRoute {
    pub network: Ipv4Addr,
    pub prefix: u8,
    /// `None` represents on-link (`0.0.0.0`).
    pub gateway: Option<Ipv4Addr>,
}

impl ClasslessRoute {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }

    pub fn gw_str(&self) -> String {
        self.gateway
            .map(|g| g.to_string())
            .unwrap_or_else(|| "0.0.0.0".to_string())
    }
}

/// Pure-Rust RFC 3442 Option 121 / Microsoft Option 249 route parser.
///
/// Consumes whitespace-separated `<dest/prefix> <gateway>` pairs (udhcpc format) with strict
/// IPv4 + CIDR validation and bounded count, discarding any malformed/injection tokens safely.
pub fn parse_classless_routes(raw: &str, max_routes: usize) -> Vec<ClasslessRoute> {
    let mut out: Vec<ClasslessRoute> = Vec::new();
    let mut toks = raw.split_whitespace().peekable();
    while out.len() < max_routes {
        let Some(dest_tok) = toks.next() else {
            break;
        };
        let Some((network, prefix)) = parse_cidr_v4(dest_tok) else {
            continue;
        };
        let Some(&gw_tok) = toks.peek() else {
            break;
        };
        let Ok(gw_ip) = gw_tok.parse::<Ipv4Addr>() else {
            continue;
        };
        toks.next();
        if gw_ip.is_multicast() || gw_ip.is_broadcast() {
            continue;
        }
        let gateway = if gw_ip.is_unspecified() {
            None
        } else {
            Some(gw_ip)
        };
        if let Some(existing) = out
            .iter_mut()
            .find(|r| r.network == network && r.prefix == prefix)
        {
            existing.gateway = gateway;
        } else {
            out.push(ClasslessRoute {
                network,
                prefix,
                gateway,
            });
        }
    }
    out
}

/// Check whether an Option 121/249 route is safe to mirror into the Linux `main` routing table.
///
/// Rejects:
/// - `prefix < 8` (`0.0.0.0/0..7`)
/// - `0.0.0.0/8` (unspecified/this-network), `127.0.0.0/8` (loopback),
///   `169.254.0.0/16` (link-local), `224.0.0.0/4` (multicast), `240.0.0.0/4` (reserved/broadcast)
/// - Any overlap with router LAN (`br-lan`), IPTV LAN (`br-iptv`), or active VPN subnets.
pub fn is_safe_main_opt121_route(
    network: Ipv4Addr,
    prefix: u8,
    forbidden_subnets: &[(Ipv4Addr, u8)],
) -> bool {
    if !(8..=32).contains(&prefix) {
        return false;
    }
    const RESERVED: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    let cand = (network, prefix);
    for &res in RESERVED {
        if cidr_v4_overlaps(cand, res) {
            return false;
        }
    }
    for &forb in forbidden_subnets {
        if cidr_v4_overlaps(cand, forb) {
            return false;
        }
    }
    true
}

/// Check whether a gateway `/32` host route is safe to insert into `main`.
pub fn is_safe_main_gw_host(gw: Ipv4Addr, forbidden_subnets: &[(Ipv4Addr, u8)]) -> bool {
    if gw.is_unspecified() || gw.is_broadcast() || gw.is_multicast() || gw.is_loopback() {
        return false;
    }
    is_safe_main_opt121_route(gw, 32, forbidden_subnets)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpRoutePlan {
    /// Connected subnet of the IPTV WAN lease (for Table `<T>`).
    pub wan_connected: Option<(Ipv4Addr, u8)>,
    /// Option 3 default gateway (ALWAYS `None` when RFC 3442 Option 121 carries valid routes).
    pub option3_default_gw: Option<Ipv4Addr>,
    /// Validated Option 121 + Option 249 classless routes for Table `<T>`.
    pub classless_routes: Vec<ClasslessRoute>,
    /// Fallback `metric 500` default gateway (first non-`0.0.0.0` classless GW) when neither
    /// Option 3 default nor an explicit `0.0.0.0/0` classless route is present.
    pub fallback_default_gw: Option<Ipv4Addr>,
    /// Safe routes to mirror into `main` (`metric 208`) when `sync_opt121_main=1`.
    pub main_routes: Vec<ClasslessRoute>,
    /// Distinct gateway `/32` host routes required in `main` (`metric 208`) so off-subnet
    /// (and `noprefixroute`) gateways resolve cleanly.
    pub main_gw_hosts: Vec<Ipv4Addr>,
    /// Effective router string for `lease.env`.
    pub effective_router: String,
}

/// Pure RFC 3442 / Option 249 / `sync_opt121_main` route planner.
#[allow(clippy::too_many_arguments)]
pub fn plan_dhcp_routes(
    lease_ip: Option<Ipv4Addr>,
    lease_mask_str: Option<&str>,
    option3_router: &str,
    staticroutes: &str,
    msstaticroutes: &str,
    sync_opt121_main: bool,
    forbidden_main_subnets: &[(Ipv4Addr, u8)],
) -> DhcpRoutePlan {
    let wan_connected = match (lease_ip, lease_mask_str) {
        (Some(ip), Some(mask_s)) => ipcalc_v4(&ip.to_string(), mask_s),
        _ => None,
    };

    let opt121 = parse_classless_routes(staticroutes, 128);
    let opt249 = parse_classless_routes(msstaticroutes, 128);

    let mut classless = opt121.clone();
    for r in opt249 {
        if classless.len() >= 128 {
            break;
        }
        if !classless
            .iter()
            .any(|e| e.network == r.network && e.prefix == r.prefix)
        {
            classless.push(r);
        }
    }

    // RFC 3442 §3: ignore DHCP Option 3 `router` whenever Option 121 carries valid routes.
    let option3_default_gw = if !opt121.is_empty() {
        None
    } else {
        option3_router
            .split_whitespace()
            .find_map(|tok| tok.parse::<Ipv4Addr>().ok())
            .filter(|ip| !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast())
    };

    let has_explicit_default = classless
        .iter()
        .any(|r| r.network == Ipv4Addr::UNSPECIFIED && r.prefix == 0);

    // Scan for the first non-0.0.0.0 gateway across ALL classless routes (not just NR==1),
    // and skip if Option 3 default or explicit 0.0.0.0/0 is already installed.
    let fallback_default_gw = if option3_default_gw.is_none() && !has_explicit_default {
        classless.iter().find_map(|r| r.gateway)
    } else {
        None
    };

    let mut main_routes = Vec::new();
    let mut main_gw_hosts = Vec::new();
    if sync_opt121_main {
        for r in &classless {
            if !is_safe_main_opt121_route(r.network, r.prefix, forbidden_main_subnets) {
                continue;
            }
            if let Some(gw) = r.gateway {
                if !is_safe_main_gw_host(gw, forbidden_main_subnets) {
                    continue;
                }
                if !main_gw_hosts.contains(&gw) {
                    main_gw_hosts.push(gw);
                }
            }
            main_routes.push(r.clone());
        }
    }

    let explicit_default_gw = classless
        .iter()
        .find(|r| r.network == Ipv4Addr::UNSPECIFIED && r.prefix == 0)
        .and_then(|r| r.gateway);
    let effective_router = option3_default_gw
        .or(explicit_default_gw)
        .or(fallback_default_gw)
        .map(|g| g.to_string())
        .unwrap_or_default();

    DhcpRoutePlan {
        wan_connected,
        option3_default_gw,
        classless_routes: classless,
        fallback_default_gw,
        main_routes,
        main_gw_hosts,
        effective_router,
    }
}

/// Update ONLY `6,*` entries in a `dhcp.zte_iptv_lan.dhcp_option` list while preserving all
/// other STB DHCP options (e.g. Option 43, 121, 125).
///
/// Returns `Some(updated_list)` iff the resulting list differs from `existing`, or `None` if clean.
pub fn update_dhcp_option_6(existing: &[String], want_opt6: Option<&str>) -> Option<Vec<String>> {
    let mut desired: Vec<String> = Vec::with_capacity(existing.len() + 1);
    for entry in existing {
        let trimmed = entry.trim();
        if trimmed.is_empty() || trimmed.starts_with("6,") || trimmed == "6" {
            continue;
        }
        desired.push(trimmed.to_string());
    }
    if let Some(opt6) = want_opt6 {
        let t = opt6.trim();
        if !t.is_empty() {
            desired.push(t.to_string());
        }
    }
    if existing.len() == desired.len()
        && existing
            .iter()
            .zip(desired.iter())
            .all(|(a, b)| a.trim() == b.as_str())
    {
        None
    } else {
        Some(desired)
    }
}

/// Single deterministic precedence rule for `/proc/sys/net/ipv4/conf/<dev>/force_igmp_version`
/// across `zte-iptv-omcproxy` and `zte-iptv-msd` (eliminates clobbering and stuck `2` on reset).
pub fn resolve_force_igmp_version(
    omc_enabled: bool,
    omc_igmp_ver: &str,
    msd_enabled: bool,
    msd_igmp_ver: &str,
) -> u8 {
    if omc_enabled && omc_igmp_ver.trim() == "2" {
        return 2;
    }
    if msd_enabled {
        match msd_igmp_ver.trim() {
            "2" => return 2,
            "3" => return 3,
            _ => {}
        }
    }
    0
}

/// Parse `bind_cpu` from CLI (`-C <val>`) or `runtime.cfg`: accepts `0`, `1`, `cpu0`, `cpu1`, etc.
/// Returns `-1` for disabled/invalid values.
pub fn parse_bind_cpu_cli(raw: &str) -> i32 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "none" || s == "off" || s == "-1" {
        return -1;
    }
    let digits = s.strip_prefix("cpu").unwrap_or(&s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return -1;
    }
    match digits.parse::<i32>() {
        Ok(n) if (0..16).contains(&n) => n,
        _ => -1,
    }
}

/// Parse `zte_msd.main.bind_cpu` UCI option where `""` or `"0"` means unpinned (`-1`),
/// while `"cpu0"` pins CPU 0 and `"cpu1"`/`"1"` pin CPU 1.
pub fn parse_bind_cpu_uci(raw: &str) -> i32 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "0" || s == "none" || s == "off" || s == "-1" {
        return -1;
    }
    parse_bind_cpu_cli(&s)
}

/// Parse `/proc/net/route` and return every active interface carrying an IPv4 default route (`0.0.0.0/0`).
pub fn parse_proc_net_route_default_devs(content: &str) -> Vec<String> {
    let mut devs = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let mask = cols[7];
        // RTF_UP = 0x1; default route has dest == 00000000 and mask == 00000000
        if (flags & 0x1) != 0 && dest == "00000000" && mask == "00000000" {
            add_unique_word(&mut devs, iface);
        }
    }
    devs
}

/// Render pure-fw4 nftables `chain-pre/{input,forward}` hooks for `zte-iptv-omcproxy`.
/// Returns `None` if any device name fails strict [`is_valid_netdev_name`] validation.
pub fn render_omc_nft_hooks(
    up_dev: &str,
    down_devs: &[String],
    v6_scope: &str,
    igmp_up_dev: Option<&str>,
) -> Option<(String, String)> {
    if !is_valid_netdev_name(up_dev) || down_devs.is_empty() {
        return None;
    }
    for d in down_devs {
        if !is_valid_netdev_name(d) {
            return None;
        }
    }
    let asym_igmp = match igmp_up_dev {
        Some(d) if !d.is_empty() && d != up_dev => {
            if !is_valid_netdev_name(d) {
                return None;
            }
            Some(d)
        }
        _ => None,
    };

    let down_match = if down_devs.len() > 1 {
        let joined = down_devs
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{{ {joined} }}")
    } else {
        format!("\"{}\"", down_devs[0])
    };

    let mut in_buf = String::with_capacity(512);
    let _ = writeln!(in_buf, "# Managed by zte-iptv-omcproxy (pure fw4)");
    let _ = writeln!(
        in_buf,
        "iifname \"{up_dev}\" meta nfproto ipv4 meta l4proto igmp counter accept comment \"!zte-iptv-omcproxy: allow upstream IGMP\""
    );
    let _ = writeln!(
        in_buf,
        "iifname {down_match} meta nfproto ipv4 meta l4proto igmp counter accept comment \"!zte-iptv-omcproxy: allow downstream IGMP\""
    );
    if let Some(igmp_d) = asym_igmp {
        let _ = writeln!(
            in_buf,
            "iifname \"{igmp_d}\" meta nfproto ipv4 meta l4proto igmp counter accept comment \"!zte-iptv-omcproxy: allow asymmetric IGMP uplink\""
        );
    }

    let mut fwd_buf = String::with_capacity(512);
    let _ = writeln!(fwd_buf, "# Managed by zte-iptv-omcproxy (pure fw4)");
    let _ = writeln!(
        fwd_buf,
        "iifname \"{up_dev}\" oifname {down_match} meta nfproto ipv4 meta l4proto udp ip daddr 239.255.255.250 counter drop comment \"!zte-iptv-omcproxy: block SSDP leak\""
    );
    let _ = writeln!(
        fwd_buf,
        "iifname \"{up_dev}\" oifname {down_match} meta nfproto ipv4 meta l4proto udp ip daddr 224.0.0.0/4 counter accept comment \"!zte-iptv-omcproxy: forward IPv4 multicast\""
    );

    if !v6_scope.is_empty() && v6_scope != "none" {
        let _ = writeln!(
            in_buf,
            "iifname \"{up_dev}\" meta nfproto ipv6 icmpv6 type {{ mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report }} counter accept comment \"!zte-iptv-omcproxy: allow upstream MLD\""
        );
        let _ = writeln!(
            in_buf,
            "iifname {down_match} meta nfproto ipv6 icmpv6 type {{ mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report }} counter accept comment \"!zte-iptv-omcproxy: allow downstream MLD\""
        );
        if let Some(igmp_d) = asym_igmp {
            let _ = writeln!(
                in_buf,
                "iifname \"{igmp_d}\" meta nfproto ipv6 icmpv6 type {{ mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report }} counter accept comment \"!zte-iptv-omcproxy: allow asymmetric MLD uplink\""
            );
        }
        let _ = writeln!(
            fwd_buf,
            "iifname \"{up_dev}\" oifname {down_match} meta nfproto ipv6 meta l4proto udp ip6 daddr ff00::/8 counter accept comment \"!zte-iptv-omcproxy: forward IPv6 multicast\""
        );
    }

    Some((in_buf, fwd_buf))
}

/// FCC/RTP local port pool matching `msd::hub` (`32000..=51999`, modulo 20000).
pub const MSD_FCC_UDP_PORT_RANGE: &str = "32000-51999";

/// Render pure-fw4 nftables `chain-pre/input` hook for `zte-iptv-msd`.
/// Every non-empty device name must already be checked against `is_public_wan_dev`;
/// this function additionally enforces strict [`is_valid_netdev_name`] sanitization.
pub fn render_msd_nft_hook(
    mdev: Option<&str>,
    udev: Option<&str>,
    en_fcc: bool,
    idev: Option<&str>,
) -> Option<String> {
    let mdev = mdev.filter(|s| !s.is_empty() && is_valid_netdev_name(s));
    let udev = if en_fcc {
        udev.filter(|s| !s.is_empty() && is_valid_netdev_name(s))
    } else {
        None
    };
    let idev = idev
        .filter(|s| !s.is_empty() && is_valid_netdev_name(s))
        .filter(|&d| Some(d) != mdev);

    if mdev.is_none() && udev.is_none() && idev.is_none() {
        return None;
    }

    let mut out = String::with_capacity(384);
    let _ = writeln!(out, "# Managed by zte-iptv-msd (pure fw4)");
    if let Some(m) = mdev {
        let _ = writeln!(
            out,
            "iifname \"{m}\" meta nfproto ipv4 meta l4proto igmp counter accept comment \"!zte-iptv-msd: allow IGMP\""
        );
        let _ = writeln!(
            out,
            "iifname \"{m}\" meta nfproto ipv4 meta l4proto udp ip daddr 224.0.0.0/4 counter accept comment \"!zte-iptv-msd: allow multicast UDP\""
        );
    }
    if let Some(ig) = idev {
        let _ = writeln!(
            out,
            "iifname \"{ig}\" meta nfproto ipv4 meta l4proto igmp counter accept comment \"!zte-iptv-msd: allow IGMP upstream\""
        );
    }
    if let Some(u) = udev {
        let _ = writeln!(
            out,
            "iifname \"{u}\" meta nfproto ipv4 meta l4proto udp udp dport {MSD_FCC_UDP_PORT_RANGE} counter accept comment \"!zte-iptv-msd: allow FCC/RTP unicast burst\""
        );
    }
    Some(out)
}

pub fn resolve_clientid_hex(clientid: &str, clone_mac: bool, eff_mac: &str) -> Option<String> {
    if !clientid.is_empty() {
        let hex = normalize_hex_str(clientid).unwrap_or_else(|| ascii_to_hex(clientid));
        if hex.is_empty() {
            None
        } else {
            Some(hex)
        }
    } else if clone_mac && !eff_mac.is_empty() {
        let stripped: String = eff_mac
            .chars()
            .filter(|&c| c != ':' && c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let cid = format!("01{stripped}");
        if cid.len() == 14 && cid.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(cid)
        } else {
            None
        }
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortPlanOutcome {
    Proceed {
        effective_mode: String,
        sel_ports: Vec<String>,
        remain_ports: Vec<String>,
        downgraded_wan_only: bool,
    },
    DisableNoPorts,
}

/// Pure anti-lockout & port-partition planner matching `zte-iptv-ctl` lines 821-860.
pub fn plan_lan_port_partition(
    mode: &str,
    bridge_router_ipoe: bool,
    wan_dev: &str,
    full_pool: &[String],
    raw_sel: &[String],
) -> Result<PortPlanOutcome, String> {
    if mode == "ipoe_wan_only" {
        return Ok(PortPlanOutcome::Proceed {
            effective_mode: "ipoe_wan_only".to_string(),
            sel_ports: Vec::new(),
            remain_ports: full_pool.to_vec(),
            downgraded_wan_only: false,
        });
    }

    if full_pool.is_empty() {
        return Err("br-lan 下未扫描到可用物理 LAN 端口".to_string());
    }

    let mut sel = Vec::new();
    for tok in raw_sel {
        let base = extract_base_port(tok);
        if base.is_empty() {
            continue;
        }
        if base == wan_dev {
            return Err(format!("绑定端口 {base} 与上游父接口 {wan_dev} 冲突"));
        }
        if !full_pool.iter().any(|p| p == base) {
            return Err(format!(
                "端口 {base} 不属于 br-lan 物理端口池 ({})",
                full_pool.join(" ")
            ));
        }
        add_unique_word(&mut sel, base);
    }
    let sel_ports = order_lan_ports(&sel);

    if sel_ports.is_empty() {
        if mode == "ipoe_bridge" && !bridge_router_ipoe {
            return Ok(PortPlanOutcome::DisableNoPorts);
        }
        return Ok(PortPlanOutcome::Proceed {
            effective_mode: "ipoe_wan_only".to_string(),
            sel_ports: Vec::new(),
            remain_ports: full_pool.to_vec(),
            downgraded_wan_only: true,
        });
    }

    let mut remain_ports = Vec::new();
    for p in full_pool {
        if !sel_ports.iter().any(|s| s == p) {
            add_unique_word(&mut remain_ports, p);
        }
    }
    if remain_ports.is_empty() {
        return Err(format!(
            "防锁死保护已拦截：br-lan 至少必须保留 1 个物理 LAN 口（当前总端口: {}）",
            full_pool.join(" ")
        ));
    }

    Ok(PortPlanOutcome::Proceed {
        effective_mode: mode.to_string(),
        sel_ports,
        remain_ports,
        downgraded_wan_only: false,
    })
}

pub fn parse_kv_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k == key {
                return Some(v.trim_end_matches('\r').to_string());
            }
        }
    }
    None
}

/// Validate that `raw` is a syntactically balanced JSON object (`{ ... }`) safe to embed verbatim.
pub fn is_valid_json_object(raw: &str) -> bool {
    let s = raw.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return false;
    }
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 && idx + ch.len_utf8() < s.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    !in_str && depth == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UbusWanStatus {
    pub up: bool,
    pub pending: bool,
    pub proto: String,
    pub device: String,
    pub uptime: u64,
    pub ipaddr: String,
    pub mask: String,
    pub ptp: String,
    pub dns: Vec<String>,
}

/// Parse `ubus -S call network.interface.zte_iptv_wan status` JSON without spawning `jshn.sh`.
pub fn parse_ubus_wan_status(raw: &str) -> Option<UbusWanStatus> {
    if !is_valid_json_object(raw) {
        return None;
    }
    let mut st = UbusWanStatus::default();
    st.up = json_find_bool(raw, "up").unwrap_or(false);
    st.pending = json_find_bool(raw, "pending").unwrap_or(false);
    st.proto = json_find_string(raw, "proto").unwrap_or_default();
    let l3 = json_find_string(raw, "l3_device").unwrap_or_default();
    let dev = json_find_string(raw, "device").unwrap_or_default();
    st.device = if !l3.is_empty() { l3 } else { dev };
    st.uptime = json_find_u64(raw, "uptime").unwrap_or(0);

    if let Some(arr_slice) = json_find_subslice(raw, "ipv4-address", '[', ']') {
        if let Some(obj_start) = arr_slice.find('{') {
            let sub = &arr_slice[obj_start..];
            if let Some(addr) = json_find_string(sub, "address") {
                st.ipaddr = addr;
            }
            if let Some(m) = json_find_u64(sub, "mask") {
                st.mask = m.to_string();
            } else if let Some(m) = json_find_string(sub, "mask") {
                st.mask = m;
            }
            if let Some(ptp) = json_find_string(sub, "ptp") {
                st.ptp = ptp;
            }
        }
    }
    if let Some(dns_arr) = json_find_subslice(raw, "dns-server", '[', ']') {
        for item in json_extract_string_array(dns_arr) {
            if !item.contains(':') && item.parse::<Ipv4Addr>().is_ok() {
                st.dns.push(item);
            }
        }
    }
    Some(st)
}

fn json_find_key_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let needle = format!("\"{key}\"");
    let mut i = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0i32;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b'"' => {
                if depth == 1 && json[i..].starts_with(&needle) {
                    let after_key = json[i + needle.len()..].trim_start();
                    if let Some(val) = after_key.strip_prefix(':') {
                        return Some(val.trim_start());
                    }
                }
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn json_find_bool(json: &str, key: &str) -> Option<bool> {
    let v = json_find_key_value_start(json, key)?;
    if v.starts_with("true") {
        Some(true)
    } else if v.starts_with("false") {
        Some(false)
    } else if v.starts_with('1') {
        Some(true)
    } else if v.starts_with('0') {
        Some(false)
    } else {
        None
    }
}

fn json_find_u64(json: &str, key: &str) -> Option<u64> {
    let v = json_find_key_value_start(json, key)?;
    let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn json_find_string(json: &str, key: &str) -> Option<String> {
    let v = json_find_key_value_start(json, key)?;
    let rest = v.strip_prefix('"')?;
    let mut out = String::new();
    let mut esc = false;
    for ch in rest.chars() {
        if esc {
            match ch {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn json_find_subslice<'a>(json: &'a str, key: &str, open: char, close: char) -> Option<&'a str> {
    let v = json_find_key_value_start(json, key)?;
    if !v.starts_with(open) {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in v.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
        } else if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(&v[..=idx]);
            }
        }
    }
    None
}

fn json_extract_string_array(arr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_str = false;
    let mut esc = false;
    let mut cur = String::new();
    for ch in arr.chars() {
        if in_str {
            if esc {
                match ch {
                    'n' => cur.push('\n'),
                    'r' => cur.push('\r'),
                    't' => cur.push('\t'),
                    other => cur.push(other),
                }
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_str = true;
            cur.clear();
        }
    }
    out
}
