// SPDX-License-Identifier: GPL-2.0-only
//! ZFP4 (`0x0e`) NPU TUN/TPROXY hardware offload and BTTL SEC tuning helpers.
//! Pure builders are host-unit-tested; runtime ioctl/sysfs calls are best-effort
//! with graceful fallback to legacy `0x0a` (`zwrt_netd::turbo`) on older kernels.

use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    copy_str_to_buf, ioctl_ptr, OwnedFd, ENOTTY, O_CLOEXEC, O_RDONLY, O_RDWR,
};
use zte_sys::sysfs::resolve_path;
use zte_sys::uapi_npu::{
    ZteNpuIp4Range, ZteNpuIp6Range, ZteNpuTunV2Req, ZTE_NPU_CTL_DEV_PATH,
    ZTE_NPU_CTL_IOC_TUN_CFG_V2, ZTE_NPU_CTL_VERSION, ZTE_NPU_TUN_V2_F_DL_DIRECT,
    ZTE_NPU_TUN_V2_F_ENABLED, ZTE_NPU_TUN_V2_F_PPU_DPORT, ZTE_NPU_TUN_V2_F_ROUTE_FIB,
    ZTE_NPU_TUN_V2_MAX_V4_RANGES, ZTE_NPU_TUN_V2_MAX_V6_RANGES, ZTE_NPU_TUN_V2_OP_APPLY_FULL,
    ZTE_NPU_TUN_V2_OP_DISABLE, ZTE_NPU_TUN_V2_OP_GET_STATS, ZTE_NPU_TUN_V2_PORT_BYTES,
    ZTE_NPU_TUN_V2_PORT_WORDS, ZTE_NPU_TUN_V2_S_ACTIVE, ZTE_NPU_TUN_V2_S_DL_DIRECT_READY,
    ZTE_NPU_TUN_V2_S_PPU_DPORT_ARMED, ZTE_NPU_TUN_V2_S_PPU_TUN_ARMED,
};

use super::shared::write_atomic_0600;
use crate::snapshot::resolve_in_sysroot;

const DEFAULT_FAKEIP4: &str = "198.18.0.0/15";
const DEFAULT_FAKEIP6: &str = "fc00::/18";
const DEFAULT_LAN_DEV: &str = "br-lan";
const MIN_SOCKET_BUF_MAX: u64 = 2_097_152;
const CN_V4_NFT_PATH: &str = "/etc/ipsec-gw/geoip_cn.nft";
const CN_V6_NFT_PATH: &str = "/etc/ipsec-gw/geoip6_cn.nft";
const SEC_PARAMS_DIR: &str = "/sys/module/zx279133_ipsec/parameters";
const NPU_TUN_OWNER_FILE: &str = "/var/run/ferro/npu_tun.owner";
const IPSEC_GW_ENABLED_FLAG: &str = "/etc/ipsec-gw/enabled";

const RFC_BYPASS_V4: [&str; 9] = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
];
const RFC_BYPASS_V6: [&str; 5] = ["::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NpuArmOutcome {
    pub(super) api_version: u8,
    pub(super) active: bool,
    pub(super) ppu_tun_armed: bool,
    pub(super) ppu_dport_armed: bool,
    pub(super) dl_direct_ready: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NpuTunStatus {
    pub(super) active: bool,
    pub(super) api_version: u8,
    pub(super) ppu_tun_armed: bool,
    pub(super) ppu_dport_armed: bool,
    pub(super) dl_direct_ready: bool,
    pub(super) rx_fakeip_hits: u64,
    pub(super) rx_route_hits: u64,
    pub(super) rx_dport_bypasses: u64,
    pub(super) rx_cn_acl_bypasses: Option<u64>,
    pub(super) rx_bypass_hits: Option<u64>,
    pub(super) tx_dl_direct_pkts: u64,
}

impl NpuTunStatus {
    pub(super) fn write_json_fields(&self, w: &mut JsonWriter, owner: Option<&str>) {
        w.kv_bool("active", self.active);
        w.kv_u64("api_version", self.api_version as u64);
        w.kv_opt_str("owner", owner);
        w.kv_bool("ppu_tun_armed", self.ppu_tun_armed);
        if self.api_version >= 2 {
            w.kv_bool("ppu_dport_armed", self.ppu_dport_armed);
            w.kv_bool("dl_direct_ready", self.dl_direct_ready);
            w.kv_u64("rx_fakeip_hits", self.rx_fakeip_hits);
            w.kv_u64("rx_route_hits", self.rx_route_hits);
            w.kv_u64("rx_dport_bypasses", self.rx_dport_bypasses);
            if let Some(cn) = self.rx_cn_acl_bypasses {
                w.kv_u64("rx_cn_acl_bypasses", cn);
            }
            w.kv_u64("tx_dl_direct_pkts", self.tx_dl_direct_pkts);
        } else {
            w.kv_u64("rx_route_hits", self.rx_route_hits);
            if let Some(bh) = self.rx_bypass_hits {
                w.kv_u64("rx_bypass_hits", bh);
            }
        }
    }
}

pub(super) fn is_ipsec_gw_enabled(sysroot: Option<&Path>) -> bool {
    resolve_in_sysroot(sysroot, IPSEC_GW_ENABLED_FLAG).exists()
}

/// Parse `/var/run/ferro/npu_tun.owner` into `(owner_app, optional_bound_tun_dev)`.
/// Backward-compatible with legacy 1-line owner files containing only `owner_app`.
pub(super) fn read_npu_tun_binding(sysroot: Option<&Path>) -> Option<(String, Option<String>)> {
    let raw = fs::read_to_string(resolve_in_sysroot(sysroot, NPU_TUN_OWNER_FILE)).ok()?;
    let mut lines = raw.lines();
    let owner = lines.next()?.trim();
    if owner.is_empty() {
        return None;
    }
    let tun_dev = lines
        .next()
        .map(str::trim)
        .filter(|d| !d.is_empty() && is_allowed_proxy_tun_name(d))
        .map(str::to_string);
    Some((owner.to_string(), tun_dev))
}

pub(super) fn read_npu_tun_owner(sysroot: Option<&Path>) -> Option<String> {
    read_npu_tun_binding(sysroot).map(|(owner, _)| owner)
}

pub(super) fn write_npu_tun_owner(
    sysroot: Option<&Path>,
    owner: &str,
    tun_dev: Option<&str>,
) -> Result<(), String> {
    let owner = owner.trim();
    if owner.is_empty() {
        return Err("owner name must not be empty".to_string());
    }
    let body = match tun_dev {
        Some(dev) => {
            if !is_allowed_proxy_tun_name(dev) {
                return Err(format!("invalid proxy TUN device '{dev}' for owner record"));
            }
            format!("{owner}\n{dev}\n")
        }
        None => format!("{owner}\n"),
    };
    let path = resolve_in_sysroot(sysroot, NPU_TUN_OWNER_FILE);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating owner dir: {e}"))?;
    }
    write_atomic_0600(&path, &body)
}

pub(super) fn clear_npu_tun_owner(sysroot: Option<&Path>) {
    let _ = fs::remove_file(resolve_in_sysroot(sysroot, NPU_TUN_OWNER_FILE));
}

/// Parse IPv4 CIDR into `(start_host, end_host, net_be, prefix_len)`.
pub(super) fn parse_cidr4(raw: &str) -> Option<(u32, u32, u32, u8)> {
    let (addr_s, plen_s) = raw.trim().split_once('/')?;
    let plen = plen_s.parse::<u8>().ok().filter(|&p| p <= 32)?;
    let ip = u32::from(addr_s.parse::<Ipv4Addr>().ok()?);
    let mask = if plen == 0 { 0 } else { !0u32 << (32 - plen) };
    let start = ip & mask;
    Some((start, start | !mask, start.to_be(), plen))
}

/// Parse IPv6 CIDR into `(start_host, end_host, start_hi_be, start_lo_be, prefix_len)`.
pub(super) fn parse_cidr6(raw: &str) -> Option<(u128, u128, u64, u64, u8)> {
    let (addr_s, plen_s) = raw.trim().split_once('/')?;
    let plen = plen_s.parse::<u8>().ok().filter(|&p| p <= 128)?;
    let ip = u128::from(addr_s.parse::<Ipv6Addr>().ok()?);
    let mask = if plen == 0 { 0 } else { !0u128 << (128 - plen) };
    let start = ip & mask;
    Some((
        start,
        start | !mask,
        ((start >> 64) as u64).to_be(),
        (start as u64).to_be(),
        plen,
    ))
}

fn ip6_from_host(s: u128, e: u128) -> ZteNpuIp6Range {
    ZteNpuIp6Range {
        start_hi: ((s >> 64) as u64).to_be(),
        start_lo: (s as u64).to_be(),
        end_hi: ((e >> 64) as u64).to_be(),
        end_lo: (e as u64).to_be(),
    }
}

fn ip6_to_host(r: ZteNpuIp6Range) -> (u128, u128) {
    (
        ((u64::from_be(r.start_hi) as u128) << 64) | u64::from_be(r.start_lo) as u128,
        ((u64::from_be(r.end_hi) as u128) << 64) | u64::from_be(r.end_lo) as u128,
    )
}

/// Strip quoted strings (`comment "..."`, `'...'`) and unquoted `#` comments from one nft line.
fn strip_nft_quotes_and_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in line.chars() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
                out.push(' ');
            }
            continue;
        }
        match ch {
            '#' => break,
            '"' | '\'' => {
                in_quote = Some(ch);
                out.push(' ');
            }
            _ => out.push(ch),
        }
    }
    out
}

fn for_each_nft_element_tokens(text: &str, mut f: impl FnMut(&[&str])) {
    for raw_line in text.lines() {
        let cleaned = strip_nft_quotes_and_comments(raw_line);
        for chunk in cleaned.split(|c: char| matches!(c, ',' | '{' | '}' | ';' | '=')) {
            let toks: Vec<&str> = chunk.split_ascii_whitespace().collect();
            if !toks.is_empty() {
                f(&toks);
            }
        }
    }
}

/// Extract IPv4 CIDRs, nft ranges (`a-b` / `a - b`), and bare IPs from nftables sets or lists.
pub(super) fn parse_cn_v4_text(text: &str) -> Vec<ZteNpuIp4Range> {
    let mut out = Vec::new();
    for_each_nft_element_tokens(text, |toks| {
        let mut i = 0usize;
        while i < toks.len() {
            let tok = toks[i];
            if tok.contains('/') {
                if let Some((start_host, end_host, _, plen)) = parse_cidr4(tok) {
                    if plen >= 1 {
                        out.push(ZteNpuIp4Range { start_host, end_host });
                    }
                }
            } else if let Some((a_s, b_s)) = tok.split_once('-') {
                if let (Ok(a), Ok(b)) = (a_s.parse::<Ipv4Addr>(), b_s.parse::<Ipv4Addr>()) {
                    let (mut s, mut e) = (u32::from(a), u32::from(b));
                    if s > e {
                        std::mem::swap(&mut s, &mut e);
                    }
                    out.push(ZteNpuIp4Range { start_host: s, end_host: e });
                }
            } else if let Ok(a) = tok.parse::<Ipv4Addr>() {
                if toks.get(i + 1) == Some(&"-") {
                    if let Some(Ok(b)) = toks.get(i + 2).map(|s| s.parse::<Ipv4Addr>()) {
                        let (mut s, mut e) = (u32::from(a), u32::from(b));
                        if s > e {
                            std::mem::swap(&mut s, &mut e);
                        }
                        out.push(ZteNpuIp4Range { start_host: s, end_host: e });
                        i += 3;
                        continue;
                    }
                }
                let ip = u32::from(a);
                out.push(ZteNpuIp4Range { start_host: ip, end_host: ip });
            }
            i += 1;
        }
    });
    out
}

/// Extract IPv6 CIDRs, nft ranges (`a-b` / `a - b`), and bare IPs from nftables sets or lists.
pub(super) fn parse_cn_v6_text(text: &str) -> Vec<ZteNpuIp6Range> {
    let mut out = Vec::new();
    for_each_nft_element_tokens(text, |toks| {
        let mut i = 0usize;
        while i < toks.len() {
            let tok = toks[i];
            if tok.contains('/') {
                if let Some((s, e, _, _, plen)) = parse_cidr6(tok) {
                    if plen >= 1 {
                        out.push(ip6_from_host(s, e));
                    }
                }
            } else if let Some((a_s, b_s)) = tok.split_once('-') {
                if let (Ok(a), Ok(b)) = (a_s.parse::<Ipv6Addr>(), b_s.parse::<Ipv6Addr>()) {
                    let (mut s, mut e) = (u128::from(a), u128::from(b));
                    if s > e {
                        std::mem::swap(&mut s, &mut e);
                    }
                    out.push(ip6_from_host(s, e));
                }
            } else if let Ok(a) = tok.parse::<Ipv6Addr>() {
                if toks.get(i + 1) == Some(&"-") {
                    if let Some(Ok(b)) = toks.get(i + 2).map(|s| s.parse::<Ipv6Addr>()) {
                        let (mut s, mut e) = (u128::from(a), u128::from(b));
                        if s > e {
                            std::mem::swap(&mut s, &mut e);
                        }
                        out.push(ip6_from_host(s, e));
                        i += 3;
                        continue;
                    }
                }
                let ip = u128::from(a);
                out.push(ip6_from_host(ip, ip));
            }
            i += 1;
        }
    });
    out
}

fn merge_u32_intervals(mut items: Vec<(u32, u32)>) -> Vec<ZteNpuIp4Range> {
    for p in &mut items {
        if p.0 > p.1 {
            std::mem::swap(&mut p.0, &mut p.1);
        }
    }
    items.sort_unstable();
    let mut merged: Vec<ZteNpuIp4Range> = Vec::with_capacity(items.len());
    for (s, e) in items {
        if let Some(last) = merged.last_mut() {
            if last.end_host == u32::MAX || s <= last.end_host + 1 {
                last.end_host = last.end_host.max(e);
                continue;
            }
        }
        merged.push(ZteNpuIp4Range { start_host: s, end_host: e });
    }
    merged
}

fn merge_u128_intervals(mut items: Vec<(u128, u128)>) -> Vec<ZteNpuIp6Range> {
    for p in &mut items {
        if p.0 > p.1 {
            std::mem::swap(&mut p.0, &mut p.1);
        }
    }
    items.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(items.len());
    for (s, e) in items {
        if let Some(last) = merged.last_mut() {
            if last.1 == u128::MAX || s <= last.1 + 1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged.into_iter().map(|(s, e)| ip6_from_host(s, e)).collect()
}

/// Merge RFC private/reserved IPv4 CIDRs with optional CN ranges (disjoint, sorted, bounded).
pub(super) fn merge_ip4_ranges(extra: &[ZteNpuIp4Range]) -> Result<Vec<ZteNpuIp4Range>, String> {
    let mut all: Vec<(u32, u32)> = RFC_BYPASS_V4
        .iter()
        .filter_map(|c| parse_cidr4(c).map(|(s, e, _, _)| (s, e)))
        .collect();
    all.extend(extra.iter().map(|r| (r.start_host, r.end_host)));
    let merged = merge_u32_intervals(all);
    if merged.len() <= ZTE_NPU_TUN_V2_MAX_V4_RANGES {
        Ok(merged)
    } else {
        Err(format!("CN range count exceeds 16384 (IPv4: {})", merged.len()))
    }
}

/// Merge RFC private/reserved IPv6 CIDRs with optional CN ranges (disjoint, sorted, bounded).
pub(super) fn merge_ip6_ranges(extra: &[ZteNpuIp6Range]) -> Result<Vec<ZteNpuIp6Range>, String> {
    let mut all: Vec<(u128, u128)> = RFC_BYPASS_V6
        .iter()
        .filter_map(|c| parse_cidr6(c).map(|(s, e, _, _, _)| (s, e)))
        .collect();
    all.extend(extra.iter().copied().map(ip6_to_host));
    let merged = merge_u128_intervals(all);
    if merged.len() <= ZTE_NPU_TUN_V2_MAX_V6_RANGES {
        Ok(merged)
    } else {
        Err(format!("CN range count exceeds 16384 (IPv6: {})", merged.len()))
    }
}

fn parse_extra_ip4_ranges(raws: &[String]) -> Result<Vec<ZteNpuIp4Range>, String> {
    let mut out = Vec::with_capacity(raws.len());
    for raw in raws {
        let (start_host, end_host, _, plen) = parse_cidr4(raw)
            .filter(|x| x.3 >= 1)
            .ok_or_else(|| format!("invalid direct CIDR '{raw}'"))?;
        let _ = plen;
        out.push(ZteNpuIp4Range { start_host, end_host });
    }
    Ok(out)
}

fn parse_extra_ip6_ranges(raws: &[String]) -> Result<Vec<ZteNpuIp6Range>, String> {
    let mut out = Vec::with_capacity(raws.len());
    for raw in raws {
        let (start, end, _, _, _) = parse_cidr6(raw)
            .filter(|x| x.4 >= 1)
            .ok_or_else(|| format!("invalid direct CIDR '{raw}'"))?;
        out.push(ip6_from_host(start, end));
    }
    Ok(out)
}

fn clear_port_both(bm: &mut [u32; ZTE_NPU_TUN_V2_PORT_WORDS], port: u16) {
    let bit = !(1u32 << (port & 31));
    let w = port as usize >> 5;
    bm[w] &= bit;
    bm[2048 + w] &= bit;
}

/// Build the 16 KiB (131,072-bit) TCP+UDP SDT `0x4e` destination-port bitmap.
/// In `tproxy`/`mixed` only UDP is armed; in `tun` both TCP and UDP are armed.
/// Ports `0`, `53`, and `bypass_ports` are always cleared.
pub(super) fn build_port_bitmap(
    mode: &str,
    bypass_ports: &[u16],
) -> Box<[u32; ZTE_NPU_TUN_V2_PORT_WORDS]> {
    let mut bm = Box::new([0u32; ZTE_NPU_TUN_V2_PORT_WORDS]);
    if !matches!(mode, "tproxy" | "mixed") {
        bm[..2048].fill(u32::MAX);
    }
    bm[2048..].fill(u32::MAX);
    for port in [0u16, 53u16].into_iter().chain(bypass_ports.iter().copied()) {
        clear_port_both(&mut bm, port);
    }
    bm
}

/// Populate a `ZteNpuTunV2Req` (`version = 2`, `op = APPLY_FULL`) referencing caller-owned buffers.
/// TUN-specific flags are enabled ONLY for `tun`/`mixed` modes with a confirmed proxy-owned TUN device.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_tun_v2_req(
    mode: &str,
    tun_dev: Option<&str>,
    lan_dev: &str,
    fakeip4: Option<&str>,
    fakeip6: Option<&str>,
    route_fwmark: u32,
    bypass_v4: &[ZteNpuIp4Range],
    bypass_v6: &[ZteNpuIp6Range],
    port_bitmap: &[u32; ZTE_NPU_TUN_V2_PORT_WORDS],
) -> ZteNpuTunV2Req {
    let mut req = ZteNpuTunV2Req::default();
    req.version = ZTE_NPU_CTL_VERSION;
    req.op = ZTE_NPU_TUN_V2_OP_APPLY_FULL;
    let confirmed_tun = tun_dev.filter(|d| is_allowed_proxy_tun_name(d));
    if matches!(mode, "tun" | "mixed") && confirmed_tun.is_some() {
        req.flags = ZTE_NPU_TUN_V2_F_ENABLED
            | ZTE_NPU_TUN_V2_F_ROUTE_FIB
            | ZTE_NPU_TUN_V2_F_DL_DIRECT
            | ZTE_NPU_TUN_V2_F_PPU_DPORT;
    }
    req.route_fwmark = route_fwmark;
    if let Some(dev) = confirmed_tun {
        copy_str_to_buf(&mut req.tun_name, dev);
    }
    copy_str_to_buf(&mut req.lan_name, lan_dev);

    let (_, _, f4_net, f4_plen) = fakeip4
        .and_then(parse_cidr4)
        .filter(|x| x.3 >= 1)
        .unwrap_or_else(|| parse_cidr4(DEFAULT_FAKEIP4).expect("default fakeip4"));
    req.fakeip4_net = f4_net;
    req.fakeip4_plen = f4_plen;

    let (_, _, f6_hi, f6_lo, f6_plen) = fakeip6
        .and_then(parse_cidr6)
        .filter(|x| x.4 >= 1)
        .unwrap_or_else(|| parse_cidr6(DEFAULT_FAKEIP6).expect("default fakeip6"));
    req.fakeip6_hi = f6_hi;
    req.fakeip6_lo = f6_lo;
    req.fakeip6_plen = f6_plen;

    req.bypass_v4_count = bypass_v4.len() as u32;
    req.bypass_v4_ptr = if bypass_v4.is_empty() { 0 } else { bypass_v4.as_ptr() as u64 };
    req.bypass_v6_count = bypass_v6.len() as u32;
    req.bypass_v6_ptr = if bypass_v6.is_empty() { 0 } else { bypass_v6.as_ptr() as u64 };
    req.port_bitmap_bytes = ZTE_NPU_TUN_V2_PORT_BYTES;
    req.port_bitmap_ptr = port_bitmap.as_ptr() as u64;
    req
}

/// Only `ENOTTY` indicates a pre-ZFP4 kernel lacking ioctl `0x0e`; never downgrade on `EINVAL`.
fn is_v2_unsupported_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(ENOTTY))
}

fn ioctl_tun_v2(req: &mut ZteNpuTunV2Req, read_only_ok: bool) -> io::Result<()> {
    let dev_path = resolve_path(ZTE_NPU_CTL_DEV_PATH);
    let dev_s = dev_path.to_string_lossy();
    let fd = if read_only_ok {
        OwnedFd::open(&dev_s, O_RDONLY | O_CLOEXEC, 0)
            .or_else(|_| OwnedFd::open(&dev_s, O_RDWR | O_CLOEXEC, 0))?
    } else {
        OwnedFd::open(&dev_s, O_RDWR | O_CLOEXEC, 0)?
    };
    for attempt in 0..3 {
        match ioctl_ptr(fd.raw(), ZTE_NPU_CTL_IOC_TUN_CFG_V2, req) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted && attempt < 2 => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn is_valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Allow only expected proxy TUN device names; never match VPN/XFRM/WG/Tailscale/ZeroTier.
pub(super) fn is_allowed_proxy_tun_name(name: &str) -> bool {
    if !is_valid_ifname(name) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("xfrm")
        || lower.starts_with("wg")
        || lower.starts_with("tailscale")
        || lower.starts_with("zt")
    {
        return false;
    }
    name == "Meta"
        || lower.starts_with("mihomo")
        || lower.starts_with("sing-box")
        || lower.starts_with("singbox")
        || lower.starts_with("clash")
        || lower.starts_with("xray")
        || lower.starts_with("utun")
        || lower.starts_with("tun")
}

/// Build a legacy `0x0a` command ONLY when the policy is strictly equivalent to the legacy
/// contract (`mode == "tun"`, default fakeip4/6, empty CN ranges, no custom bypass ports).
pub(super) fn build_legacy_tun_cmd(
    mode: &str,
    tun_dev: &str,
    fakeip4: Option<&str>,
    fakeip6: Option<&str>,
    bypass_ports: &[u16],
    has_cn_ranges: bool,
) -> Result<String, String> {
    if mode != "tun" {
        return Err(format!("legacy 0x0a fallback only supports mode 'tun', got '{mode}'"));
    }
    if !is_allowed_proxy_tun_name(tun_dev) {
        return Err(format!("legacy 0x0a requires confirmed proxy TUN device, got '{tun_dev}'"));
    }
    if has_cn_ranges {
        return Err("legacy 0x0a cannot faithfully represent CN bypass lists".to_string());
    }
    if bypass_ports.iter().any(|&p| p != 0 && p != 53) {
        return Err("legacy 0x0a cannot faithfully represent custom bypass_ports".to_string());
    }
    let f4 = fakeip4.unwrap_or(DEFAULT_FAKEIP4).trim();
    if f4 != DEFAULT_FAKEIP4 {
        return Err(format!(
            "legacy 0x0a fallback requires default fakeip4 {DEFAULT_FAKEIP4}, got '{f4}'"
        ));
    }
    let f6 = fakeip6.unwrap_or(DEFAULT_FAKEIP6).trim();
    if f6 != DEFAULT_FAKEIP6 {
        return Err(format!(
            "legacy 0x0a fallback requires default fakeip6 {DEFAULT_FAKEIP6}, got '{f6}'"
        ));
    }
    let cmd = format!(
        "enable=1 auto=0 route=1 lan={DEFAULT_LAN_DEV} dev={tun_dev} fakeip4={DEFAULT_FAKEIP4} fakeip6={DEFAULT_FAKEIP6} bypass_ports=53"
    );
    if cmd.len() > zte_sys::uapi_npu::ZTE_NPU_TUN_CMD_MAX {
        return Err("legacy 0x0a command exceeds kernel buffer limit".to_string());
    }
    Ok(cmd)
}

fn read_optional_nft_file(path: &str) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("failed reading {path}: {e}")),
    }
}

/// Read the two optional CN GeoIP nft sources. Missing files are treated as empty
/// (the packaged defaults are placeholders until `ipsec-gw-update` populates them).
pub(super) fn read_cn_geoip_nft_texts() -> Result<(String, String), String> {
    Ok((
        read_optional_nft_file(CN_V4_NFT_PATH)?,
        read_optional_nft_file(CN_V6_NFT_PATH)?,
    ))
}

/// Arm ZFP4 (`0x0e`) NPU TUN offload with explicit `Result`, `ENOTTY`-only legacy `0x0a` fallback,
/// and disarm cleanup on any partial-apply or inactive failure.
pub(super) fn arm_npu_tun_offload(
    mode: &str,
    tun_dev: Option<&str>,
    fakeip4: Option<&str>,
    fakeip6: Option<&str>,
    bypass_ports: &[u16],
    direct_cidrs_v4: &[String],
    direct_cidrs_v6: &[String],
) -> Result<NpuArmOutcome, String> {
    if !matches!(mode, "tun" | "mixed") {
        return Err(format!("NPU TUN offload is disabled for mode '{mode}'"));
    }
    let Some(dev) = tun_dev.filter(|d| is_allowed_proxy_tun_name(d)) else {
        return Err("no confirmed proxy-owned TUN device for NPU offload".to_string());
    };
    if let Some(raw) = fakeip4 {
        if !parse_cidr4(raw).is_some_and(|x| x.3 >= 1) {
            return Err(format!("invalid fakeip4 CIDR '{raw}'"));
        }
    }
    if let Some(raw) = fakeip6 {
        if !parse_cidr6(raw).is_some_and(|x| x.4 >= 1) {
            return Err(format!("invalid fakeip6 CIDR '{raw}'"));
        }
    }

    let cn4_text = read_optional_nft_file(CN_V4_NFT_PATH)?;
    let cn6_text = read_optional_nft_file(CN_V6_NFT_PATH)?;
    let mut cn4 = parse_cn_v4_text(&cn4_text);
    let mut cn6 = parse_cn_v6_text(&cn6_text);
    let extra4 = parse_extra_ip4_ranges(direct_cidrs_v4)?;
    let extra6 = parse_extra_ip6_ranges(direct_cidrs_v6)?;
    cn4.extend(extra4);
    cn6.extend(extra6);
    let has_cn_ranges = !cn4.is_empty() || !cn6.is_empty();
    let bypass_v4 = merge_ip4_ranges(&cn4)?;
    let bypass_v6 = merge_ip6_ranges(&cn6)?;
    let port_bm = build_port_bitmap(mode, bypass_ports);
    let mut req = build_tun_v2_req(
        mode,
        Some(dev),
        DEFAULT_LAN_DEV,
        fakeip4,
        fakeip6,
        0,
        &bypass_v4,
        &bypass_v6,
        &port_bm,
    );
    match ioctl_tun_v2(&mut req, false) {
        Ok(()) => {
            let outcome = NpuArmOutcome {
                api_version: 2,
                active: (req.status_flags & ZTE_NPU_TUN_V2_S_ACTIVE) != 0,
                ppu_tun_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_TUN_ARMED) != 0,
                ppu_dport_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_DPORT_ARMED) != 0,
                dl_direct_ready: (req.status_flags & ZTE_NPU_TUN_V2_S_DL_DIRECT_READY) != 0,
            };
            if !outcome.active {
                let rollback_note = disarm_npu_tun_offload()
                    .err()
                    .map(|de| format!(" (rollback failed: {de})"))
                    .unwrap_or_default();
                return Err(format!("ZFP4 TUN v2 did not activate for '{dev}'{rollback_note}"));
            }
            Ok(outcome)
        }
        Err(e) if is_v2_unsupported_err(&e) => {
            let cmd = build_legacy_tun_cmd(mode, dev, fakeip4, fakeip6, bypass_ports, has_cn_ranges)?;
            match zwrt_netd::turbo::configure_tun_fastpath(&cmd) {
                Ok(st) => {
                    if !st.active {
                        let rollback_note = zwrt_netd::turbo::configure_tun_fastpath("off")
                            .err()
                            .map(|de| format!(" (rollback failed: {de})"))
                            .unwrap_or_default();
                        return Err(format!("legacy 0x0a did not activate for '{dev}'{rollback_note}"));
                    }
                    Ok(NpuArmOutcome {
                        api_version: 1,
                        active: st.active,
                        ppu_tun_armed: st.ppu_armed,
                        ppu_dport_armed: false,
                        dl_direct_ready: false,
                    })
                }
                Err(le) => {
                    let rollback_note = zwrt_netd::turbo::configure_tun_fastpath("off")
                        .err()
                        .map(|de| format!(" (rollback failed: {de})"))
                        .unwrap_or_default();
                    Err(format!("legacy 0x0a TUN configure failed: {le}{rollback_note}"))
                }
            }
        }
        Err(e) => {
            let rollback_note = disarm_npu_tun_offload()
                .err()
                .map(|de| format!(" (rollback failed: {de})"))
                .unwrap_or_default();
            Err(format!("ZFP4 TUN v2 apply failed: {e}{rollback_note}"))
        }
    }
}

/// Disarm ZFP4 (`0x0e`) NPU TUN offload, falling back to legacy `0x0a` `"off"` only on `ENOTTY`.
pub(super) fn disarm_npu_tun_offload() -> Result<(), String> {
    if !resolve_path(ZTE_NPU_CTL_DEV_PATH).exists() {
        return Ok(());
    }
    let mut req = ZteNpuTunV2Req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_TUN_V2_OP_DISABLE,
        ..Default::default()
    };
    match ioctl_tun_v2(&mut req, false) {
        Ok(()) => Ok(()),
        Err(e) if is_v2_unsupported_err(&e) => zwrt_netd::turbo::configure_tun_fastpath("off")
            .map(|_| ())
            .map_err(|le| format!("legacy 0x0a disable failed: {le}")),
        Err(e) => Err(format!("ZFP4 TUN v2 disable failed: {e}")),
    }
}

/// Query ZFP4 (`0x0e`) telemetry with `ENOTTY`-only `0x0a` fallback; returns `None` when absent.
pub(super) fn query_npu_tun_status() -> Option<NpuTunStatus> {
    let mut req = ZteNpuTunV2Req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_TUN_V2_OP_GET_STATS,
        ..Default::default()
    };
    match ioctl_tun_v2(&mut req, true) {
        Ok(()) => Some(NpuTunStatus {
            active: (req.status_flags & ZTE_NPU_TUN_V2_S_ACTIVE) != 0,
            api_version: 2,
            ppu_tun_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_TUN_ARMED) != 0,
            ppu_dport_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_DPORT_ARMED) != 0,
            dl_direct_ready: (req.status_flags & ZTE_NPU_TUN_V2_S_DL_DIRECT_READY) != 0,
            rx_fakeip_hits: req.rx_fakeip_hits,
            rx_route_hits: req.rx_route_hits,
            rx_dport_bypasses: req.rx_dport_bypasses,
            rx_cn_acl_bypasses: Some(req.rx_cn_acl_bypasses),
            rx_bypass_hits: None,
            tx_dl_direct_pkts: req.tx_dl_direct_pkts,
        }),
        Err(e) if is_v2_unsupported_err(&e) => {
            let st = zwrt_netd::turbo::query_tun_fastpath();
            st.available.then_some(NpuTunStatus {
                active: st.active,
                api_version: 1,
                ppu_tun_armed: st.ppu_armed,
                rx_route_hits: st.rx_route_hits,
                rx_bypass_hits: Some(st.rx_bypass_hits),
                ..Default::default()
            })
        }
        Err(_) => None,
    }
}

fn write_if_exists(path: &Path, val: &str) {
    if path.exists() {
        let _ = fs::write(path, val);
    }
}

fn raise_sysctl_min(path: &Path, min_val: u64) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let Ok(cur) = raw.trim().parse::<u64>() else {
        return;
    };
    if cur < min_val {
        let _ = fs::write(path, format!("{min_val}\n"));
    }
}

/// Best-effort write BTTL SEC `spin_us=150` only; keeps kernel's safe `cached_arena` WC default
/// and leaves user coalescing (`coal_pkts`/`coal_ticks`) untouched.
pub(crate) fn apply_sec_tuning(sysroot: Option<&Path>, include_coalesce: bool) {
    let _ = include_coalesce;
    let dir = resolve_in_sysroot(sysroot, SEC_PARAMS_DIR);
    if !dir.is_dir() {
        return;
    }
    write_if_exists(&dir.join("spin_us"), "150\n");
}

pub(super) fn apply_proxy_sys_tuning_in(sysroot: Option<&Path>, tun_dev: Option<&str>) {
    if let Some(dev) = tun_dev.filter(|d| is_valid_ifname(d)) {
        write_if_exists(
            &resolve_in_sysroot(sysroot, &format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter")),
            "0\n",
        );
    }
    let all_rp = resolve_in_sysroot(sysroot, "/proc/sys/net/ipv4/conf/all/rp_filter");
    if fs::read_to_string(&all_rp).is_ok_and(|s| s.trim() == "1") {
        let _ = fs::write(&all_rp, "2\n");
    }
    raise_sysctl_min(
        &resolve_in_sysroot(sysroot, "/proc/sys/net/core/rmem_max"),
        MIN_SOCKET_BUF_MAX,
    );
    raise_sysctl_min(
        &resolve_in_sysroot(sysroot, "/proc/sys/net/core/wmem_max"),
        MIN_SOCKET_BUF_MAX,
    );
    apply_sec_tuning(sysroot, false);
}

/// Best-effort apply proxy sysctl (`rp_filter`, minimum 2 MiB socket buffers) and SEC `spin_us`.
pub(super) fn apply_proxy_sys_tuning(tun_dev: Option<&str>) {
    apply_proxy_sys_tuning_in(None, tun_dev);
}

#[cfg(test)]
mod tests {
    use super::super::catalog::handle_app_config_post;
    use super::super::proxy::load_proxy_meta;
    use super::super::shared::{make_post, make_sysroot};
    use super::*;
    use crate::snapshot::BoardCapabilities;
    use std::mem::size_of;
    use std::ptr::addr_of;

    fn port_bit(bm: &[u32; ZTE_NPU_TUN_V2_PORT_WORDS], is_udp: bool, port: u16) -> bool {
        let idx = if is_udp { 2048 } else { 0 } + (port as usize >> 5);
        (bm[idx] & (1u32 << (port & 31))) != 0
    }

    #[test]
    fn uapi_v2_sizes_offsets_and_ioctl_match_kernel_abi() {
        assert_eq!(size_of::<ZteNpuIp4Range>(), 8);
        assert_eq!(size_of::<ZteNpuIp6Range>(), 32);
        assert_eq!(size_of::<zte_sys::uapi_npu::ZteNpuDirectIpItem>(), 20);
        assert_eq!(size_of::<ZteNpuTunV2Req>(), 216);
        assert_eq!(ZTE_NPU_CTL_IOC_TUN_CFG_V2, 0xc0d8_4e0e);

        let r = ZteNpuTunV2Req::default();
        let base = addr_of!(r) as usize;
        assert_eq!(addr_of!(r.tun_name) as usize - base, 16);
        assert_eq!(addr_of!(r.lan_name) as usize - base, 32);
        assert_eq!(addr_of!(r.fakeip4_net) as usize - base, 48);
        assert_eq!(addr_of!(r.fakeip6_hi) as usize - base, 56);
        assert_eq!(addr_of!(r.bypass_v4_ptr) as usize - base, 96);
        assert_eq!(addr_of!(r.port_bitmap_ptr) as usize - base, 136);
        assert_eq!(addr_of!(r.status_flags) as usize - base, 152);
        assert_eq!(addr_of!(r.rx_fakeip_hits) as usize - base, 160);
        assert_eq!(addr_of!(r.tx_dl_sqm_punts) as usize - base, 208);
    }

    #[test]
    fn ip4_and_ip6_merge_overlap_adjacency_and_cap() {
        let extra4 = [
            ZteNpuIp4Range { start_host: u32::from(Ipv4Addr::new(1, 0, 1, 0)), end_host: u32::from(Ipv4Addr::new(1, 0, 1, 255)) },
            ZteNpuIp4Range { start_host: u32::from(Ipv4Addr::new(1, 0, 2, 0)), end_host: u32::from(Ipv4Addr::new(1, 0, 2, 255)) },
            ZteNpuIp4Range { start_host: u32::from(Ipv4Addr::new(1, 0, 1, 128)), end_host: u32::from(Ipv4Addr::new(1, 0, 3, 10)) },
            ZteNpuIp4Range { start_host: u32::from(Ipv4Addr::new(10, 1, 0, 0)), end_host: u32::from(Ipv4Addr::new(10, 2, 255, 255)) },
        ];
        let rfc4_base = merge_ip4_ranges(&[]).unwrap().len();
        assert_eq!(rfc4_base, 8); // 224.0.0.0/4 + 240.0.0.0/4 coalesce into 224.0.0.0/3
        let m4 = merge_ip4_ranges(&extra4).unwrap();
        assert_eq!(m4.len(), rfc4_base + 1);
        assert!(m4.iter().any(|r| r.start_host == u32::from(Ipv4Addr::new(1, 0, 1, 0)) && r.end_host == u32::from(Ipv4Addr::new(1, 0, 3, 10))));
        for pair in m4.windows(2) {
            assert!(pair[0].end_host < pair[1].start_host - 1);
        }

        let huge4: Vec<ZteNpuIp4Range> = (0..=ZTE_NPU_TUN_V2_MAX_V4_RANGES)
            .map(|i| {
                let ip = u32::from(Ipv4Addr::new(11, 0, 0, 0)) + (i as u32) * 2;
                ZteNpuIp4Range { start_host: ip, end_host: ip }
            })
            .collect();
        let err4 = merge_ip4_ranges(&huge4).unwrap_err();
        assert!(err4.contains("CN range count exceeds 16384"), "{err4}");

        let rfc6_base = merge_ip6_ranges(&[]).unwrap().len();
        assert_eq!(rfc6_base, 4); // ::/128 + ::1/128 coalesce into 0..=1
        let (s1, e1, _, _, _) = parse_cidr6("2400::/32").unwrap();
        let (s2, e2, _, _, _) = parse_cidr6("2400:1::/32").unwrap();
        let (s3, e3, _, _, _) = parse_cidr6("fc00:1::/32").unwrap();
        let m6 = merge_ip6_ranges(&[ip6_from_host(s2, e2), ip6_from_host(s1, e1), ip6_from_host(s3, e3)]).unwrap();
        assert_eq!(m6.len(), rfc6_base + 1);
        assert!(m6.iter().any(|r| ip6_to_host(*r) == (s1, e2)));
        let fc = m6.iter().find(|r| ip6_to_host(**r).0 == u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0))).unwrap();
        assert_eq!(fc.start_hi.to_ne_bytes()[0..2], [0xfc, 0x00]);

        let huge6: Vec<ZteNpuIp6Range> = (0..=ZTE_NPU_TUN_V2_MAX_V6_RANGES)
            .map(|i| {
                let ip = u128::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)) + (i as u128) * 2;
                ip6_from_host(ip, ip)
            })
            .collect();
        let err6 = merge_ip6_ranges(&huge6).unwrap_err();
        assert!(err6.contains("CN range count exceeds 16384"), "{err6}");
    }

    #[test]
    fn cn_nft_parser_handles_ranges_bare_ips_quotes_and_comments() {
        let v4 = parse_cn_v4_text(
            "# 9.9.9.0/24\n\
             define cn = {\n\
               1.0.1.0/24 comment \"8.8.8.0/24 # ignored\", 1.0.2.0-1.0.2.255,\n\
               1.0.3.0 - 1.0.3.10, 1.0.4.5, 0.0.0.0/0\n\
             }\n",
        );
        assert_eq!(v4.len(), 4);
        assert_eq!(v4[0].start_host, u32::from(Ipv4Addr::new(1, 0, 1, 0)));
        assert_eq!(v4[1].end_host, u32::from(Ipv4Addr::new(1, 0, 2, 255)));
        assert_eq!(v4[2].start_host, u32::from(Ipv4Addr::new(1, 0, 3, 0)));
        assert_eq!(v4[2].end_host, u32::from(Ipv4Addr::new(1, 0, 3, 10)));
        assert_eq!(v4[3].start_host, u32::from(Ipv4Addr::new(1, 0, 4, 5)));
        assert_eq!(v4[3].end_host, u32::from(Ipv4Addr::new(1, 0, 4, 5)));

        let v6 = parse_cn_v6_text(
            "# placeholder\n240e::/20 comment '2001:db8::/32'\n\
             2408:8000::1-2408:8000::ff, 2409::1 - 2409::9, 240a::7\n::/0\n",
        );
        assert_eq!(v6.len(), 4);
        assert_eq!(ip6_to_host(v6[1]).0, u128::from("2408:8000::1".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(ip6_to_host(v6[1]).1, u128::from("2408:8000::ff".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(ip6_to_host(v6[2]).1, u128::from("2409::9".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(ip6_to_host(v6[3]).0, u128::from("240a::7".parse::<Ipv6Addr>().unwrap()));
        assert!(parse_cn_v4_text("").is_empty());
        assert!(parse_cn_v4_text("# only comments\ndefine cn = { }\n").is_empty());
        assert!(parse_cn_v6_text("   \n# empty\n").is_empty());
    }

    #[test]
    fn port_bitmap_respects_mode_and_clears_0_53_and_bypasses() {
        let tp = build_port_bitmap("tproxy", &[123, 4500]);
        assert!(!port_bit(&tp, false, 80) && !port_bit(&tp, false, 443));
        assert!(port_bit(&tp, true, 443));
        assert!(!port_bit(&tp, true, 0) && !port_bit(&tp, true, 53));
        assert!(!port_bit(&tp, true, 123) && !port_bit(&tp, true, 4500));

        let mx = build_port_bitmap("mixed", &[]);
        assert!(!port_bit(&mx, false, 443) && port_bit(&mx, true, 8443));

        let tun = build_port_bitmap("tun", &[22]);
        assert!(port_bit(&tun, false, 443) && port_bit(&tun, true, 443));
        for p in [0u16, 53, 22] {
            assert!(!port_bit(&tun, false, p) && !port_bit(&tun, true, p));
        }
    }

    #[test]
    fn build_req_populates_defaults_strict_flags_and_fwmark_zero() {
        let v4 = merge_ip4_ranges(&[]).unwrap();
        let v6 = merge_ip6_ranges(&[]).unwrap();
        let bm = build_port_bitmap("tun", &[]);
        let req = build_tun_v2_req("tun", Some("Meta"), "br-lan", None, None, 0, &v4, &v6, &bm);
        assert_eq!(req.version, 2);
        assert_eq!(req.op, ZTE_NPU_TUN_V2_OP_APPLY_FULL);
        assert_eq!(req.route_fwmark, 0);
        assert_eq!(
            req.flags,
            ZTE_NPU_TUN_V2_F_ENABLED
                | ZTE_NPU_TUN_V2_F_ROUTE_FIB
                | ZTE_NPU_TUN_V2_F_DL_DIRECT
                | ZTE_NPU_TUN_V2_F_PPU_DPORT
        );
        assert_eq!(&req.tun_name[..4], b"Meta");
        assert_eq!(&req.lan_name[..6], b"br-lan");
        assert_eq!(req.fakeip4_net.to_ne_bytes(), [198, 18, 0, 0]);
        assert_eq!(req.fakeip4_plen, 15);
        assert_eq!(req.fakeip6_hi.to_ne_bytes()[0..2], [0xfc, 0x00]);
        assert_eq!(req.fakeip6_plen, 18);
        assert_eq!(req.port_bitmap_bytes, 16384);
        assert_eq!(req.port_bitmap_ptr, bm.as_ptr() as u64);

        // Pure tproxy or missing/disallowed TUN device leaves TUN-specific flags cleared.
        let tp = build_tun_v2_req("tproxy", None, "br-lan", None, None, 0, &v4, &v6, &bm);
        assert_eq!(tp.flags, 0);
        let wg = build_tun_v2_req("tun", Some("wg0"), "br-lan", None, None, 0, &v4, &v6, &bm);
        assert_eq!(wg.flags, 0);
        assert_eq!(wg.tun_name[0], 0);
        let xfrm = build_tun_v2_req("mixed", Some("xfrm0"), "br-lan", None, None, 0, &v4, &v6, &bm);
        assert_eq!(xfrm.flags, 0);
    }

    #[test]
    fn legacy_fallback_enotty_only_and_policy_fidelity() {
        assert!(is_v2_unsupported_err(&io::Error::from_raw_os_error(ENOTTY)));
        assert!(!is_v2_unsupported_err(&io::Error::from_raw_os_error(zte_sys::libc_ffi::EINVAL)));
        assert!(!is_v2_unsupported_err(&io::Error::from_raw_os_error(zte_sys::libc_ffi::EOPNOTSUPP)));

        let tun_cmd = build_legacy_tun_cmd(
            "tun",
            "Meta",
            Some("198.18.0.0/15"),
            Some("fc00::/18"),
            &[53],
            false,
        )
        .unwrap();
        assert!(tun_cmd.contains("auto=0"), "{tun_cmd}");
        assert!(tun_cmd.contains("dev=Meta"), "{tun_cmd}");
        assert!(tun_cmd.contains("bypass_ports=53"), "{tun_cmd}");
        assert!(build_legacy_tun_cmd("tun", "sing-box", None, None, &[], false).is_ok());

        // Legacy 0x0a declines mixed mode, custom bypass ports, non-default fakeip4/6, and CN lists.
        assert!(build_legacy_tun_cmd("mixed", "sing-box", None, None, &[], false).is_err());
        assert!(build_legacy_tun_cmd("tun", "Meta", None, None, &[123], false).is_err());
        assert!(build_legacy_tun_cmd("tproxy", "Meta", None, None, &[], false).is_err());
        assert!(build_legacy_tun_cmd("tun", "tailscale0", None, None, &[], false).is_err());
        assert!(build_legacy_tun_cmd("tun", "Meta", Some("198.18.0.0/16"), None, &[], false).is_err());
        assert!(build_legacy_tun_cmd("tun", "Meta", None, Some("fc00::/17"), &[], false).is_err());
        assert!(build_legacy_tun_cmd("tun", "Meta", None, None, &[], true).is_err());

        // Legacy telemetry exposes `rx_bypass_hits`, NOT `rx_cn_acl_bypasses`.
        let legacy_st = NpuTunStatus {
            active: true,
            api_version: 1,
            ppu_tun_armed: true,
            rx_route_hits: 10,
            rx_bypass_hits: Some(7),
            ..Default::default()
        };
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        legacy_st.write_json_fields(&mut w, Some("mihomo"));
        w.end_obj();
        let js = w.into_string();
        assert!(js.contains("\"rx_bypass_hits\":7"), "{js}");
        assert!(js.contains("\"owner\":\"mihomo\""), "{js}");
        assert!(!js.contains("rx_cn_acl_bypasses"), "{js}");
        assert!(!js.contains("ppu_dport_armed"), "{js}");
    }

    #[test]
    fn proxy_meta_backward_compat_save_validation_and_sys_tuning() {
        let dir = make_sysroot("npu_meta_compat");
        let board = BoardCapabilities::g100s_17n3();
        fs::write(
            dir.join("etc/ferro/proxy-mihomo.json"),
            r#"{"enabled":true,"mode":"tproxy","webui_port":9090,"tproxy_port":7893}"#,
        )
        .unwrap();
        let meta = load_proxy_meta(Some(&dir), "mihomo");
        assert!(meta.enabled && meta.npu_offload && meta.fakeip4.is_none() && meta.fakeip6.is_none());

        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"mihomo","action":"save","fakeip4":"bad"}"#),
                Some(&dir),
                &board,
                "fip0",
            )
            .status,
            400
        );
        assert_eq!(
            handle_app_config_post(
                &make_post(
                    r#"{"app":"mihomo","action":"save","npu_offload":false,"fakeip4":"198.18.0.0/16","fakeip6":"fc00::/18"}"#,
                ),
                Some(&dir),
                &board,
                "fip1",
            )
            .status,
            200
        );
        let saved = load_proxy_meta(Some(&dir), "mihomo");
        assert!(!saved.npu_offload);
        assert_eq!(saved.fakeip4.as_deref(), Some("198.18.0.0/16"));
        assert_eq!(saved.fakeip6.as_deref(), Some("fc00::/18"));

        // GET exposes persisted npu_offload boolean + fakeip4/6 (round-trip with POST).
        let get_resp = super::super::catalog::handle_app_config_get(
            &super::super::shared::make_get("app=mihomo"),
            Some(&dir),
            &board,
        );
        assert_eq!(get_resp.status, 200);
        let get_body = String::from_utf8_lossy(&get_resp.body);
        assert!(get_body.contains("\"npu_offload\":false"), "{get_body}");
        assert!(get_body.contains("\"fakeip4\":\"198.18.0.0/16\""), "{get_body}");
        assert!(get_body.contains("\"fakeip6\":\"fc00::/18\""), "{get_body}");

        // SEC tuning writes spin_us=150 ONLY (never cached_arena=1 or coal_*).
        apply_sec_tuning(Some(&dir), true);
        let pdir = dir.join("sys/module/zx279133_ipsec/parameters");
        let core_dir = dir.join("proc/sys/net/core");
        let rp_dir = dir.join("proc/sys/net/ipv4/conf/all");
        let dev_rp_dir = dir.join("proc/sys/net/ipv4/conf/Meta");
        fs::create_dir_all(&pdir).unwrap();
        fs::create_dir_all(&core_dir).unwrap();
        fs::create_dir_all(&rp_dir).unwrap();
        fs::create_dir_all(&dev_rp_dir).unwrap();
        fs::write(pdir.join("cached_arena"), "0\n").unwrap();
        fs::write(pdir.join("spin_us"), "15\n").unwrap();
        fs::write(pdir.join("coal_pkts"), "16\n").unwrap();
        fs::write(pdir.join("coal_ticks"), "8\n").unwrap();
        fs::write(core_dir.join("rmem_max"), "4194304\n").unwrap();
        fs::write(core_dir.join("wmem_max"), "262144\n").unwrap();
        fs::write(rp_dir.join("rp_filter"), "1\n").unwrap();
        fs::write(dev_rp_dir.join("rp_filter"), "1\n").unwrap();
        apply_proxy_sys_tuning_in(Some(&dir), Some("Meta"));
        assert_eq!(fs::read_to_string(pdir.join("cached_arena")).unwrap(), "0\n");
        assert_eq!(fs::read_to_string(pdir.join("spin_us")).unwrap(), "150\n");
        assert_eq!(fs::read_to_string(pdir.join("coal_pkts")).unwrap(), "16\n");
        assert_eq!(fs::read_to_string(pdir.join("coal_ticks")).unwrap(), "8\n");
        assert_eq!(fs::read_to_string(core_dir.join("rmem_max")).unwrap(), "4194304\n");
        assert_eq!(fs::read_to_string(core_dir.join("wmem_max")).unwrap(), "2097152\n");
        assert_eq!(fs::read_to_string(rp_dir.join("rp_filter")).unwrap(), "2\n");
        assert_eq!(fs::read_to_string(dev_rp_dir.join("rp_filter")).unwrap(), "0\n");

        // Owner file helpers round-trip both 1-line (legacy) and 2-line (owner + tun_dev) records.
        assert_eq!(read_npu_tun_owner(Some(&dir)), None);
        assert_eq!(read_npu_tun_binding(Some(&dir)), None);
        write_npu_tun_owner(Some(&dir), "mihomo", None).unwrap();
        assert_eq!(read_npu_tun_owner(Some(&dir)).as_deref(), Some("mihomo"));
        assert_eq!(
            read_npu_tun_binding(Some(&dir)),
            Some(("mihomo".to_string(), None))
        );
        write_npu_tun_owner(Some(&dir), "mihomo", Some("Meta")).unwrap();
        assert_eq!(read_npu_tun_owner(Some(&dir)).as_deref(), Some("mihomo"));
        assert_eq!(
            read_npu_tun_binding(Some(&dir)),
            Some(("mihomo".to_string(), Some("Meta".to_string())))
        );
        assert!(write_npu_tun_owner(Some(&dir), "mihomo", Some("wg0")).is_err());
        clear_npu_tun_owner(Some(&dir));
        assert_eq!(read_npu_tun_owner(Some(&dir)), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_extra_cidrs_merge_into_tun_bypass_ranges() {
        let v4 = parse_extra_ip4_ranges(&["203.0.113.0/24".to_string(), "203.0.113.128/25".to_string()]).unwrap();
        assert_eq!(v4.len(), 2);
        assert_eq!(v4[0].start_host, u32::from(Ipv4Addr::new(203, 0, 113, 0)));
        assert_eq!(v4[0].end_host, u32::from(Ipv4Addr::new(203, 0, 113, 255)));
        let merged = merge_ip4_ranges(&v4).unwrap();
        assert!(merged.iter().any(|r| r.start_host == u32::from(Ipv4Addr::new(203, 0, 113, 0)) &&
                                     r.end_host == u32::from(Ipv4Addr::new(203, 0, 113, 255))));
        let v6 = parse_extra_ip6_ranges(&["2001:db8::/48".to_string()]).unwrap();
        assert_eq!(v6.len(), 1);
        let merged6 = merge_ip6_ranges(&v6).unwrap();
        assert!(merged6.iter().any(|r| r.start_hi == ((0x2001_0db8u64) << 32).to_be()));
        assert!(parse_extra_ip4_ranges(&["0.0.0.0/0".to_string()]).is_err());
        assert!(parse_extra_ip6_ranges(&["::/0".to_string()]).is_err());
    }
}
