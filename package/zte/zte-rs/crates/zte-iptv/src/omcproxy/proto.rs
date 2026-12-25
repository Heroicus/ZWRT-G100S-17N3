// SPDX-License-Identifier: GPL-2.0-only
//! Pure IGMPv1/v2/v3 and RFC 3810 MLDv1/v2 protocol codecs, address filters,
//! checksum math, and CLI configuration parsing for `zte-iptv-omcproxy`.

use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ctl::domain::{is_valid_netdev_name, sanitize_and_truncate_utf8};
use crate::net_ffi::{
    IGMPMSG_NOCACHE, MLD2_LISTENER_REPORT, MLD_LISTENER_QUERY, MLD_LISTENER_REDUCTION,
    MLD_LISTENER_REPORT, MRT6MSG_NOCACHE,
};

pub const MAX_DOWNLINKS: usize = 8;
pub const MAX_GROUPS_V4: usize = 256;
pub const MAX_MFC_V4: usize = 512;
pub const MAX_GROUPS_V6: usize = 128;
pub const MAX_MFC_V6: usize = 256;

pub const IGMP_TYPE_QUERY: u8 = 0x11;
pub const IGMP_TYPE_V1_REPORT: u8 = 0x12;
pub const IGMP_TYPE_V2_REPORT: u8 = 0x16;
pub const IGMP_TYPE_V2_LEAVE: u8 = 0x17;
pub const IGMP_TYPE_V3_REPORT: u8 = 0x22;

pub const IGMPV3_MODE_IS_INCLUDE: u8 = 1;
pub const IGMPV3_MODE_IS_EXCLUDE: u8 = 2;
pub const IGMPV3_CHANGE_TO_INCLUDE: u8 = 3;
pub const IGMPV3_CHANGE_TO_EXCLUDE: u8 = 4;
pub const IGMPV3_ALLOW_NEW_SOURCES: u8 = 5;
pub const IGMPV3_BLOCK_OLD_SOURCES: u8 = 6;

/// RFC 2113 IPv4 Router Alert Option (4 bytes): copied=1, class=0, num=20 (0x94), len=4, value=0.
pub const IPV4_ROUTER_ALERT_OPT: [u8; 4] = [0x94, 0x04, 0x00, 0x00];

/// RFC 3810 §6.2 IPv6 Hop-by-Hop Extension Header carrying Router Alert (MLD=0) + PadN(2):
/// NextHdr=0 (filled by kernel), HdrExtLen=0 (8 bytes), Type=5 (Router Alert), Len=2, Val=0x0000, PadN=1,0.
pub const IPV6_HBH_ROUTER_ALERT_MLD: [u8; 8] = [0, 0, 5, 2, 0, 0, 1, 0];

/// RFC 1071 ones-complement Internet checksum, returned as big-endian bytes ready for wire placement.
pub fn inet_cksum_be(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// Filter proxyable IPv4 multicast groups:
/// Must be 224.0.0.0/4, excluding 224.0.0.0/24 link-local and 239.255.255.250 SSDP.
pub fn is_proxyable_v4_group(grp: Ipv4Addr) -> bool {
    let h = u32::from(grp);
    if (h & 0xf000_0000) != 0xe000_0000 {
        return false;
    }
    if (h & 0xffff_ff00) == 0xe000_0000 {
        return false;
    }
    if h == 0xefff_fffa {
        return false;
    }
    true
}

/// Filter proxyable IPv6 multicast groups with minimum scope threshold and SSDP (ff0x::c) exclusion.
pub fn is_proxyable_v6_group(grp: Ipv6Addr, min_scope: u8) -> bool {
    if min_scope == 0 {
        return false;
    }
    let b = grp.octets();
    if b[0] != 0xff {
        return false;
    }
    let scope = b[1] & 0x0f;
    if scope < min_scope {
        return false;
    }
    if b[15] == 0x0c && b[2..15].iter().all(|&x| x == 0) {
        return false;
    }
    true
}

/// Parse CLI `-6 <scope>` string to IPv6 multicast scope nibble.
pub fn parse_v6_scope(s: &str) -> u8 {
    match s {
        "" | "none" | "0" => 0,
        "realm" => 0x03,
        "admin" => 0x04,
        "site" => 0x05,
        "organization" => 0x08,
        _ => 0x0e, // global
    }
}

/// RFC 3376 / RFC 3810 floating-point QQIC encoding.
pub fn encode_qqic(qi: i32) -> u8 {
    if qi < 1 {
        return 1;
    }
    if qi < 128 {
        return qi as u8;
    }
    if qi >= 31744 {
        return 0xff;
    }
    let mut exp: u32 = 0;
    let mut val: u32 = (qi as u32) >> 3;
    while val >= 32 && exp < 7 {
        val >>= 1;
        exp += 1;
    }
    (0x80 | (exp << 4) | (val & 0x0f)) as u8
}

/// Encode an IGMPv2 (8-byte) or IGMPv3 (12-byte) Membership Query packet with checksum.
pub fn encode_igmp_query(
    grp: Ipv4Addr,
    max_resp_code: u8,
    force_igmpv2: bool,
    robustness: i32,
    query_interval: i32,
) -> ([u8; 12], usize) {
    let mut pkt = [0u8; 12];
    pkt[0] = IGMP_TYPE_QUERY;
    pkt[1] = max_resp_code;
    pkt[4..8].copy_from_slice(&grp.octets());

    let qlen = if force_igmpv2 {
        8
    } else {
        let qrv = robustness.clamp(0, 7) as u8;
        let qqic = if query_interval > 127 {
            125u8
        } else {
            query_interval.max(0) as u8
        };
        pkt[8] = qrv;
        pkt[9] = qqic;
        12
    };
    let csum = inet_cksum_be(&pkt[..qlen]);
    pkt[2..4].copy_from_slice(&csum);
    (pkt, qlen)
}

/// Encode an RFC 3810 MLDv2 General or Group-Specific Listener Query (28 bytes; kernel fills ICMPv6 checksum).
pub fn encode_mldv2_query(
    grp: Ipv6Addr,
    max_resp_ms: u16,
    robustness: i32,
    query_interval: i32,
) -> [u8; 28] {
    let mrc = if max_resp_ms >= 32768 { 32767 } else { max_resp_ms };
    let mut pkt = [0u8; 28];
    pkt[0] = MLD_LISTENER_QUERY;
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&mrc.to_be_bytes());
    pkt[8..24].copy_from_slice(&grp.octets());
    let qrv = if robustness < 1 {
        2u8
    } else if robustness > 7 {
        7u8
    } else {
        robustness as u8
    };
    pkt[24] = qrv;
    pkt[25] = encode_qqic(query_interval);
    pkt
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgmpAction {
    Join(Ipv4Addr),
    Leave(Ipv4Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgmpPacketEvent {
    KernelNocache {
        vif: u8,
        src: Ipv4Addr,
        dst: Ipv4Addr,
    },
    Membership(Vec<IgmpAction>),
}

/// Parse an IPv4 raw IGMP socket payload (either a kernel `igmpmsg` upcall or an IPv4+IGMP packet).
pub fn parse_igmp_packet(buf: &[u8]) -> Option<IgmpPacketEvent> {
    if buf.len() < 20 {
        return None;
    }
    let proto = buf[9];
    if proto == 0 {
        // Kernel ipmr upcall (struct igmpmsg: im_msgtype@8, im_mbz@9, im_vif@10, im_src@12..16, im_dst@16..20)
        if buf[8] == IGMPMSG_NOCACHE {
            let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
            let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
            return Some(IgmpPacketEvent::KernelNocache {
                vif: buf[10],
                src,
                dst,
            });
        }
        return None;
    }
    if proto != 2 {
        return None;
    }

    let ihl = ((buf[0] & 0x0f) as usize) * 4;
    if ihl < 20 || buf.len() < ihl + 8 {
        return None;
    }

    let igmp = &buf[ihl..];
    let msg_type = igmp[0];
    let mut actions = Vec::new();

    match msg_type {
        IGMP_TYPE_V1_REPORT | IGMP_TYPE_V2_REPORT => {
            let grp = Ipv4Addr::new(igmp[4], igmp[5], igmp[6], igmp[7]);
            actions.push(IgmpAction::Join(grp));
        }
        IGMP_TYPE_V2_LEAVE => {
            let grp = Ipv4Addr::new(igmp[4], igmp[5], igmp[6], igmp[7]);
            actions.push(IgmpAction::Leave(grp));
        }
        IGMP_TYPE_V3_REPORT if igmp.len() >= 8 => {
            let nrec = u16::from_be_bytes([igmp[6], igmp[7]]) as usize;
            let mut off = 8usize;
            for _ in 0..nrec {
                if off + 8 > igmp.len() {
                    break;
                }
                let rtype = igmp[off];
                let aux_words = igmp[off + 1] as usize;
                let nsrc = u16::from_be_bytes([igmp[off + 2], igmp[off + 3]]) as usize;
                let grp = Ipv4Addr::new(igmp[off + 4], igmp[off + 5], igmp[off + 6], igmp[off + 7]);

                let rec_len = match nsrc
                    .checked_mul(4)
                    .and_then(|s| aux_words.checked_mul(4).and_then(|a| 8usize.checked_add(s)?.checked_add(a)))
                {
                    Some(l) => l,
                    None => break,
                };
                if off.checked_add(rec_len).map_or(true, |e| e > igmp.len()) {
                    break;
                }

                if (rtype == IGMPV3_MODE_IS_INCLUDE || rtype == IGMPV3_CHANGE_TO_INCLUDE)
                    && nsrc == 0
                {
                    actions.push(IgmpAction::Leave(grp));
                } else if rtype == IGMPV3_BLOCK_OLD_SOURCES && nsrc > 0 {
                    // Keep group alive unless explicit TO_IN({}) arrives
                } else {
                    actions.push(IgmpAction::Join(grp));
                }
                off += rec_len;
            }
        }
        _ => return None,
    }

    Some(IgmpPacketEvent::Membership(actions))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MldAction {
    Join(Ipv6Addr),
    Leave(Ipv6Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MldPacketEvent {
    KernelNocache {
        mif: u16,
        src: Ipv6Addr,
        dst: Ipv6Addr,
    },
    Membership(Vec<MldAction>),
}

/// Parse an ICMPv6 raw MLD socket payload (either a kernel `mrt6msg` upcall or MLDv1/v2 ICMPv6 message).
pub fn parse_mld_packet(buf: &[u8]) -> Option<MldPacketEvent> {
    if buf.len() >= 40 && buf[0] == 0 {
        // struct mrt6msg: im6_mbz@0, im6_msgtype@1, im6_mif@2..4 (native u16), im6_src@8..24, im6_dst@24..40
        if buf[1] == MRT6MSG_NOCACHE {
            let mif = u16::from_ne_bytes([buf[2], buf[3]]);
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&buf[8..24]);
            dst_b.copy_from_slice(&buf[24..40]);
            return Some(MldPacketEvent::KernelNocache {
                mif,
                src: Ipv6Addr::from(src_b),
                dst: Ipv6Addr::from(dst_b),
            });
        }
        return None;
    }

    if buf.len() < 24 {
        return None;
    }

    let msg_type = buf[0];
    let mut actions = Vec::new();
    match msg_type {
        MLD_LISTENER_REPORT => {
            let mut g = [0u8; 16];
            g.copy_from_slice(&buf[8..24]);
            actions.push(MldAction::Join(Ipv6Addr::from(g)));
        }
        MLD_LISTENER_REDUCTION => {
            let mut g = [0u8; 16];
            g.copy_from_slice(&buf[8..24]);
            actions.push(MldAction::Leave(Ipv6Addr::from(g)));
        }
        MLD2_LISTENER_REPORT if buf.len() >= 28 => {
            let nrec = u16::from_be_bytes([buf[6], buf[7]]) as usize;
            let mut off = 8usize;
            for _ in 0..nrec {
                if off + 20 > buf.len() {
                    break;
                }
                let rtype = buf[off];
                let aux_words = buf[off + 1] as usize;
                let nsrc = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
                let mut g = [0u8; 16];
                g.copy_from_slice(&buf[off + 4..off + 20]);
                let grp = Ipv6Addr::from(g);

                let rlen = match nsrc
                    .checked_mul(16)
                    .and_then(|s| aux_words.checked_mul(4).and_then(|a| 20usize.checked_add(s)?.checked_add(a)))
                {
                    Some(l) => l,
                    None => break,
                };
                if off.checked_add(rlen).map_or(true, |e| e > buf.len()) {
                    break;
                }
                if (rtype == IGMPV3_MODE_IS_INCLUDE || rtype == IGMPV3_CHANGE_TO_INCLUDE)
                    && nsrc == 0
                {
                    actions.push(MldAction::Leave(grp));
                } else {
                    actions.push(MldAction::Join(grp));
                }
                off += rlen;
            }
        }
        _ => return None,
    }

    Some(MldPacketEvent::Membership(actions))
}

#[derive(Debug, Clone)]
pub struct OmcConfig {
    pub up_name: String,
    pub igmp_up_name: String,
    pub down_names: Vec<String>,
    pub quickleave: bool,
    pub force_igmpv2: bool,
    pub query_interval: i32,
    pub robustness: i32,
    pub ipv6_min_scope: u8,
    pub status_path: String,
}

impl Default for OmcConfig {
    fn default() -> Self {
        Self {
            up_name: String::new(),
            igmp_up_name: String::new(),
            down_names: Vec::new(),
            quickleave: false,
            force_igmpv2: false,
            query_interval: 60,
            robustness: 2,
            ipv6_min_scope: 0,
            status_path: "/var/run/zte-iptv-omcproxy/status.json".to_string(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum OmcCliError {
    Usage,
    MissingInterfaces,
}

fn c_atoi_prefix(s: &str) -> i32 {
    let trimmed = s.trim_start();
    let mut neg = false;
    let mut bytes = trimmed.bytes().peekable();
    if let Some(&b) = bytes.peek() {
        if b == b'-' {
            neg = true;
            bytes.next();
        } else if b == b'+' {
            bytes.next();
        }
    }
    let mut acc: i64 = 0;
    for b in bytes {
        if b.is_ascii_digit() {
            acc = acc.saturating_mul(10).saturating_add(i64::from(b - b'0'));
        } else {
            break;
        }
    }
    if neg {
        acc = -acc;
    }
    acc.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// Format an [`OmcConfig`] as a line-oriented `runtime.cfg` state file (zero shell quoting).
pub fn format_omc_state(cfg: &OmcConfig) -> String {
    let scope = match cfg.ipv6_min_scope {
        0 => "none",
        0x03 => "realm",
        0x04 => "admin",
        0x05 => "site",
        0x08 => "organization",
        _ => "global",
    };
    let mut out = String::with_capacity(256);
    let _ = writeln!(out, "up={}", cfg.up_name);
    if !cfg.igmp_up_name.is_empty() && cfg.igmp_up_name != cfg.up_name {
        let _ = writeln!(out, "igmp_up={}", cfg.igmp_up_name);
    }
    for d in &cfg.down_names {
        let _ = writeln!(out, "down={d}");
    }
    let _ = writeln!(out, "quickleave={}", if cfg.quickleave { 1 } else { 0 });
    let _ = writeln!(out, "force_igmpv2={}", if cfg.force_igmpv2 { 1 } else { 0 });
    let _ = writeln!(out, "query_interval={}", cfg.query_interval.clamp(10, 600));
    let _ = writeln!(out, "robustness={}", cfg.robustness.clamp(1, 7));
    let _ = writeln!(out, "ipv6_scope={scope}");
    let status_safe = sanitize_and_truncate_utf8(&cfg.status_path, 255);
    let _ = writeln!(out, "status_path={status_safe}");
    out
}

/// Parse an `omcproxy` `runtime.cfg` state file into a validated [`OmcConfig`].
pub fn parse_omc_state_str(text: &str) -> Result<OmcConfig, OmcCliError> {
    let mut cfg = OmcConfig::default();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(OmcCliError::Usage);
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "up" => {
                if !is_valid_netdev_name(v) {
                    return Err(OmcCliError::Usage);
                }
                cfg.up_name = v.to_string();
            }
            "igmp_up" => {
                if !v.is_empty() {
                    if !is_valid_netdev_name(v) {
                        return Err(OmcCliError::Usage);
                    }
                    cfg.igmp_up_name = v.to_string();
                }
            }
            "down" => {
                if !is_valid_netdev_name(v) {
                    return Err(OmcCliError::Usage);
                }
                if cfg.down_names.len() < MAX_DOWNLINKS && !cfg.down_names.iter().any(|d| d == v) {
                    cfg.down_names.push(v.to_string());
                }
            }
            "quickleave" => cfg.quickleave = v == "1" || v.eq_ignore_ascii_case("true"),
            "force_igmpv2" => cfg.force_igmpv2 = v == "1" || v.eq_ignore_ascii_case("true"),
            "query_interval" => cfg.query_interval = c_atoi_prefix(v).clamp(10, 600),
            "robustness" => cfg.robustness = c_atoi_prefix(v).clamp(1, 7),
            "ipv6_scope" => cfg.ipv6_min_scope = parse_v6_scope(v),
            "status_path" => cfg.status_path = sanitize_and_truncate_utf8(v, 255),
            _ => {}
        }
    }
    if cfg.up_name.is_empty() || cfg.down_names.is_empty() {
        return Err(OmcCliError::MissingInterfaces);
    }
    Ok(cfg)
}

/// Parse getopt-compatible CLI flags: `-u -g -d -q -r -s -6 -L -2 -h` and `--from-state <path>`.
pub fn parse_omc_args(args: &[String]) -> Result<OmcConfig, OmcCliError> {
    let mut cfg = OmcConfig::default();
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--from-state" || arg.starts_with("--from-state=") {
            let path = if let Some(p) = arg.strip_prefix("--from-state=") {
                p.to_string()
            } else if i + 1 < args.len() {
                i += 1;
                args[i].clone()
            } else {
                return Err(OmcCliError::Usage);
            };
            let text = fs::read_to_string(&path).map_err(|_| OmcCliError::Usage)?;
            cfg = parse_omc_state_str(&text)?;
            i += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            i += 1;
            continue;
        }
        let chars: Vec<char> = arg[1..].chars().collect();
        let mut ci = 0usize;
        while ci < chars.len() {
            let ch = chars[ci];
            ci += 1;
            let takes_val = matches!(ch, 'u' | 'g' | 'd' | 'q' | 'r' | 's' | '6');
            let val_str: Option<String> = if takes_val {
                if ci < chars.len() {
                    let rest: String = chars[ci..].iter().collect();
                    ci = chars.len();
                    Some(rest)
                } else if i + 1 < args.len() {
                    i += 1;
                    Some(args[i].clone())
                } else {
                    return Err(OmcCliError::Usage);
                }
            } else {
                None
            };

            match ch {
                'u' => {
                    cfg.up_name = sanitize_and_truncate_utf8(
                        &val_str.unwrap_or_default(),
                        crate::net_ffi::IFNAMSIZ - 1,
                    );
                }
                'g' => {
                    cfg.igmp_up_name = sanitize_and_truncate_utf8(
                        &val_str.unwrap_or_default(),
                        crate::net_ffi::IFNAMSIZ - 1,
                    );
                }
                'd' => {
                    if cfg.down_names.len() < MAX_DOWNLINKS {
                        cfg.down_names.push(sanitize_and_truncate_utf8(
                            &val_str.unwrap_or_default(),
                            crate::net_ffi::IFNAMSIZ - 1,
                        ));
                    }
                }
                'q' => {
                    let q = c_atoi_prefix(&val_str.unwrap_or_default()).clamp(10, 600);
                    cfg.query_interval = q;
                }
                'r' => {
                    let r = c_atoi_prefix(&val_str.unwrap_or_default()).clamp(1, 7);
                    cfg.robustness = r;
                }
                's' => {
                    cfg.status_path = sanitize_and_truncate_utf8(&val_str.unwrap_or_default(), 255);
                }
                '6' => {
                    cfg.ipv6_min_scope = parse_v6_scope(&val_str.unwrap_or_default());
                }
                'L' => cfg.quickleave = true,
                '2' => cfg.force_igmpv2 = true,
                _ => return Err(OmcCliError::Usage),
            }
        }
        i += 1;
    }

    if cfg.up_name.is_empty() || cfg.down_names.is_empty() {
        return Err(OmcCliError::MissingInterfaces);
    }
    Ok(cfg)
}
