// SPDX-License-Identifier: GPL-2.0-only
//! Pure zero-alloc autorate control algorithm, RTT/OWD EWMA baseline tracking,
//! 10 Gbps hardware shaper ceiling clamp, ICMP packet codec, and state serialization.

use crate::common::{parse_uci_u32, resolve_sys_path};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::Path;
use zte_sys::json::JsonWriter;
use zte_sys::uci::UciPackage;

pub const ZTE_SEDDR_TELEMETRY_MAGIC: u32 = 0x5a53_514d; // "ZSQM"
pub const ZTE_SEDDR_TELEMETRY_VERSION: u32 = 1;
pub const ZTE_NPU_QOS_TELEM_F_HW_READY: u32 = 1 << 0;
pub const ZTE_NPU_QOS_TELEM_F_RED_VALID: u32 = 1 << 1;
pub const MAX_PORTS: usize = 8;
pub const MAX_REFLECTORS: usize = 8;
/// Hardware NPU QoS shaper hard ceiling (10 Gbps = 10,000,000 kbps).
pub const NPU_QOS_MAX_RATE_KBPS: u32 = 10_000_000;
pub const DEFAULT_REFLECTORS: &str = "223.5.5.5 119.29.29.29 114.114.114.114";

/// Exact kernel ABI layout of `struct zte_npu_qos_telemetry` (96 bytes, ioctl `0x0d` on `/dev/zx279133-ctl`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ZteNpuQosTelemetry {
    pub version: u32,
    pub flags: u32,
    pub mono_ns: u64,
    pub ul_tx_bytes: u64,
    pub dl_tx_bytes: u64,
    pub usch_red_qlen_max: u32,
    pub ssch_red_qlen_max: u32,
    pub usch_red_qlen_sum: u32,
    pub ssch_red_qlen_sum: u32,
    pub plcr_active_buckets: u32,
    pub plcr_max_buckets: u32,
    pub rx_sqm_port_hints: u64,
    pub usch_q_blocks: [u16; 8],
    pub ssch_q_blocks: [u16; 8],
}

const _: [(); 96] = [(); std::mem::size_of::<ZteNpuQosTelemetry>()];

impl ZteNpuQosTelemetry {
    /// Validate kernel `ZTE_NPU_CTL_IOC_GET_QOS_TELEMETRY` reply matching `sqm-npu-autorate.c:510`
    /// and normalize into [`ZteSeddrSqmTelemetry`].
    pub fn into_telemetry_snapshot(self, expected_version: u32) -> Option<ZteSeddrSqmTelemetry> {
        if self.version != expected_version
            || (self.flags & ZTE_NPU_QOS_TELEM_F_HW_READY) == 0
            || self.mono_ns == 0
        {
            return None;
        }
        let red_valid = (self.flags & ZTE_NPU_QOS_TELEM_F_RED_VALID) != 0;
        Some(ZteSeddrSqmTelemetry {
            magic: ZTE_SEDDR_TELEMETRY_MAGIC,
            version: ZTE_SEDDR_TELEMETRY_VERSION,
            seq: 0,
            flags: self.flags,
            mono_ns: self.mono_ns,
            ul_tx_bytes: self.ul_tx_bytes,
            dl_tx_bytes: self.dl_tx_bytes,
            usch_red_qlen_max: if red_valid { self.usch_red_qlen_max } else { 0 },
            ssch_red_qlen_max: if red_valid { self.ssch_red_qlen_max } else { 0 },
            usch_red_qlen_sum: if red_valid { self.usch_red_qlen_sum } else { 0 },
            ssch_red_qlen_sum: if red_valid { self.ssch_red_qlen_sum } else { 0 },
            plcr_active_buckets: self.plcr_active_buckets,
            plcr_max_buckets: self.plcr_max_buckets,
            rx_sqm_port_hints: self.rx_sqm_port_hints,
            usch_q_blocks: self.usch_q_blocks,
            ssch_q_blocks: self.ssch_q_blocks,
        })
    }
}

/// Normalized hardware QoS telemetry snapshot (`104` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ZteSeddrSqmTelemetry {
    pub magic: u32,
    pub version: u32,
    pub seq: u32,
    pub flags: u32,
    pub mono_ns: u64,
    pub ul_tx_bytes: u64,
    pub dl_tx_bytes: u64,
    pub usch_red_qlen_max: u32,
    pub ssch_red_qlen_max: u32,
    pub usch_red_qlen_sum: u32,
    pub ssch_red_qlen_sum: u32,
    pub plcr_active_buckets: u32,
    pub plcr_max_buckets: u32,
    pub rx_sqm_port_hints: u64,
    pub usch_q_blocks: [u16; 8],
    pub ssch_q_blocks: [u16; 8],
}

const _: [(); 104] = [(); std::mem::size_of::<ZteSeddrSqmTelemetry>()];

/// Trait abstracting `/dev/zx279133-ctl` QoS shaper and SQM command ioctls for unit testing.
pub trait QosActuator {
    fn is_ready(&self) -> bool;
    fn set_shaper(&mut self, ifname: &str, queue: u8, rate_kbps: u32) -> bool;
    fn set_dl_pipe(&mut self, _rate_kbps: u32, _cir_kbps: u32, _ecn_mark: bool) -> bool {
        false
    }
    fn send_sqm_cmd(&mut self, cmd: &str) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReflectorAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl ReflectorAddr {
    pub fn is_v6(&self) -> bool {
        matches!(self, ReflectorAddr::V6(_))
    }
}

/// Parse space/comma/semicolon-separated IPv4 & IPv6 reflectors into a fixed stack array.
pub fn parse_reflector_list(
    arg: &str,
) -> ([Option<ReflectorAddr>; MAX_REFLECTORS], usize, bool, bool) {
    let mut out = [None; MAX_REFLECTORS];
    let mut cnt = 0usize;
    let mut has_v4 = false;
    let mut has_v6 = false;

    for tok in arg.split(|c: char| matches!(c, ' ' | ',' | '\t' | '\r' | '\n' | ';')) {
        if cnt >= MAX_REFLECTORS {
            break;
        }
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(ip) = t.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    out[cnt] = Some(ReflectorAddr::V4(v4.octets()));
                    cnt += 1;
                    has_v4 = true;
                }
                IpAddr::V6(v6) => {
                    out[cnt] = Some(ReflectorAddr::V6(v6.octets()));
                    cnt += 1;
                    has_v6 = true;
                }
            }
        }
    }
    (out, cnt, has_v4, has_v6)
}

/// Compute clamped `(base_kbps, min_kbps, max_kbps)` respecting the 10 Gbps NPU hard ceiling.
#[inline]
pub fn calc_rate_bounds(base: u32, min_pct: u32, max_pct: u32) -> (u32, u32, u32) {
    let base_c = base.min(NPU_QOS_MAX_RATE_KBPS);
    let mut mn = ((base_c as u64 * min_pct as u64) / 100u64) as u32;
    let mut mx = ((base_c as u64 * max_pct as u64) / 100u64) as u32;
    if mx > NPU_QOS_MAX_RATE_KBPS {
        mx = NPU_QOS_MAX_RATE_KBPS;
    }
    if mn > mx {
        mn = mx;
    }
    (base_c, mn, mx)
}

#[inline]
pub fn clamp_target_rate(target_kbps: u32) -> u32 {
    target_kbps.min(NPU_QOS_MAX_RATE_KBPS)
}

/// Check rate hysteresis before issuing hardware shaper ioctls (3% or >=200 kbps, or exact edge).
#[inline]
pub fn should_apply_rate(
    target_kbps: u32,
    current_kbps: u32,
    base_kbps: u32,
    min_kbps: u32,
    max_kbps: u32,
) -> bool {
    let target = clamp_target_rate(target_kbps);
    let force_edge = target != current_kbps
        && ((base_kbps > 0 && target == base_kbps)
            || (min_kbps > 0 && target == min_kbps)
            || (max_kbps > 0 && target == max_kbps));
    if force_edge {
        return true;
    }
    let diff = target.abs_diff(current_kbps);
    let thresh = ((current_kbps as u64 * 3) / 100).max(200) as u32;
    diff >= thresh
}

/// Compute optional Q0 voice/control priority queue cap (floor 64 kbps).
#[inline]
pub fn calc_q0_kbps(target_kbps: u32, base_kbps: u32, q0_pct: u32) -> u32 {
    if q0_pct > 0 && base_kbps > 0 && ((base_kbps as u64 * q0_pct as u64) / 100) >= 64 {
        let q0 = ((target_kbps as u64 * q0_pct as u64) / 100) as u32;
        q0.max(64)
    } else {
        0
    }
}

#[allow(clippy::too_many_arguments)]
fn write_npu_qos_rate_inner(
    act: &mut dyn QosActuator,
    ifnames: &[&str],
    target_kbps: u32,
    current_kbps: u32,
    base_kbps: u32,
    min_kbps: u32,
    max_kbps: u32,
    q_caps: Option<&[u32; 8]>,
    force: bool,
) -> i32 {
    if ifnames.is_empty() || target_kbps == 0 || !act.is_ready() {
        return -1;
    }
    let target = clamp_target_rate(target_kbps);
    if !force && !should_apply_rate(target, current_kbps, base_kbps, min_kbps, max_kbps) {
        return 0;
    }
    let mut any_ok = false;
    let mut any_err = false;
    for &ifn in ifnames {
        if ifn.is_empty() {
            continue;
        }
        if act.set_shaper(ifn, 8, target) {
            let mut iface_ok = true;
            if let Some(caps) = q_caps {
                if base_kbps > 0 {
                    for (q, &raw_pct) in caps.iter().enumerate() {
                        let pct = raw_pct.min(100);
                        let cap_kbps = calc_q0_kbps(target, base_kbps, pct);
                        if cap_kbps >= 64 && !act.set_shaper(ifn, q as u8, cap_kbps) {
                            iface_ok = false;
                            any_err = true;
                        }
                    }
                }
            }
            if iface_ok {
                any_ok = true;
            }
        } else {
            any_err = true;
        }
    }
    if any_ok && !any_err { 1 } else { -1 }
}

/// Write shaper rate across all interfaces in `ifnames` with hysteresis + 10 Gbps clamp + per-queue caps sync.
/// Returns `1` if hardware was updated, `0` if suppressed by hysteresis, `-1` on error/unavailable.
#[allow(clippy::too_many_arguments)]
pub fn write_npu_qos_rate(
    act: &mut dyn QosActuator,
    ifnames: &[&str],
    target_kbps: u32,
    current_kbps: u32,
    base_kbps: u32,
    min_kbps: u32,
    max_kbps: u32,
    q_caps: Option<&[u32; 8]>,
) -> i32 {
    write_npu_qos_rate_inner(
        act,
        ifnames,
        target_kbps,
        current_kbps,
        base_kbps,
        min_kbps,
        max_kbps,
        q_caps,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_npu_dl_pipe_rate_inner(
    act: &mut dyn QosActuator,
    target_kbps: u32,
    current_kbps: u32,
    base_kbps: u32,
    min_kbps: u32,
    max_kbps: u32,
    ecn_ce_mark: bool,
    ecn_cir_pct: u32,
    force: bool,
) -> i32 {
    if target_kbps == 0 || !act.is_ready() {
        return -1;
    }
    let target = clamp_target_rate(target_kbps);
    if !force && !should_apply_rate(target, current_kbps, base_kbps, min_kbps, max_kbps) {
        return 0;
    }
    let cir_kbps = crate::qos_v6::calc_dl_pipe_cir_kbps(target, ecn_ce_mark, ecn_cir_pct);
    if act.set_dl_pipe(target, cir_kbps, ecn_ce_mark) {
        1
    } else {
        -1
    }
}

/// Write WAN-DL PLCR 4095 trTCM pipe rate (with L4S ECT(1) yellow CE marking) with hysteresis.
/// Returns `1` if hardware was updated, `0` if suppressed by hysteresis, `-1` on error/unavailable.
#[allow(clippy::too_many_arguments)]
pub fn write_npu_dl_pipe_rate(
    act: &mut dyn QosActuator,
    target_kbps: u32,
    current_kbps: u32,
    base_kbps: u32,
    min_kbps: u32,
    max_kbps: u32,
    ecn_ce_mark: bool,
    ecn_cir_pct: u32,
) -> i32 {
    write_npu_dl_pipe_rate_inner(
        act,
        target_kbps,
        current_kbps,
        base_kbps,
        min_kbps,
        max_kbps,
        ecn_ce_mark,
        ecn_cir_pct,
        false,
    )
}

/// Compute downstream BT/bulk PLCR cap update (15% diff & 15s throttle, 64 kbps floor).
#[allow(clippy::too_many_arguments)]
pub fn sync_plcr_caps(
    act: &mut dyn QosActuator,
    ds_mode: u32,
    ds_bt_pct: u32,
    ds_bulk_pct: u32,
    applied_down: u32,
    last_plcr_down: &mut u32,
    last_plcr_ns: &mut u64,
    now_ns: u64,
) -> bool {
    if !act.is_ready() || applied_down == 0 || (ds_mode != 1 && ds_mode != 3) {
        return false;
    }
    if *last_plcr_down > 0 {
        let diff = applied_down.abs_diff(*last_plcr_down);
        if (diff as u64) * 100 < (*last_plcr_down as u64) * 15 {
            return false;
        }
        if *last_plcr_ns > 0 && now_ns >= *last_plcr_ns && (now_ns - *last_plcr_ns) < 15_000_000_000
        {
            return false;
        }
    }
    let bt_kbps = (((applied_down as u64) * (ds_bt_pct as u64)) / 100).max(64) as u32;
    let bulk_kbps = (((applied_down as u64) * (ds_bulk_pct as u64)) / 100).max(64) as u32;
    let mut buf = [0u8; 128];
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    if write!(
        cur,
        "config ds_bt_rate_kbps={bt_kbps} ds_bulk_rate_kbps={bulk_kbps}\n"
    )
    .is_err()
    {
        return false;
    }
    let len = cur.position() as usize;
    let Ok(cmd) = std::str::from_utf8(&buf[..len]) else {
        return false;
    };
    if act.send_sqm_cmd(cmd) {
        *last_plcr_down = applied_down;
        *last_plcr_ns = now_ns;
        return true;
    }
    false
}

/// RFC 1071 ones-complement ICMP checksum, returned in network (big-endian) byte order as u16
/// stored into the packet's checksum bytes via `to_ne_bytes` (or directly `be_bytes`).
pub fn icmp_checksum_be(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += ((data[i] as u32) << 8) | (data[i + 1] as u32);
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// Build a 16-byte ICMP / ICMPv6 Echo Request packet on stack (zero alloc).
pub fn build_icmp_echo_packet(is_v6: bool, ident: u16, seq: u16, sent_ns: u64) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = if is_v6 { 128 } else { 8 };
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(&sent_ns.to_ne_bytes());
    if !is_v6 {
        let csum = icmp_checksum_be(&pkt);
        pkt[2..4].copy_from_slice(&csum);
    }
    pkt
}

/// Verify an ICMP / ICMPv6 Echo Reply payload matches expected `ident`/`seq`.
pub fn match_icmp_echo_reply(
    rbuf: &[u8],
    is_v6: bool,
    is_raw: bool,
    ident: u16,
    seq: u16,
) -> bool {
    let off = if !is_v6 && is_raw {
        if rbuf.len() < 28 {
            return false;
        }
        ((rbuf[0] & 0x0f) as usize) * 4
    } else {
        0
    };
    if rbuf.len() < off + 8 {
        return false;
    }
    let expected_type = if is_v6 { 129 } else { 0 };
    if rbuf[off] != expected_type {
        return false;
    }
    let rseq = u16::from_be_bytes([rbuf[off + 6], rbuf[off + 7]]);
    if !is_raw {
        return rseq == seq;
    }
    let rid = u16::from_be_bytes([rbuf[off + 4], rbuf[off + 5]]);
    rid == ident && rseq == seq
}

#[derive(Clone, Debug)]
pub struct AutorateConfig {
    pub wan_arg: String,
    pub lan_arg: String,
    pub base_up: u32,
    pub base_down: u32,
    pub min_up: u32,
    pub max_up: u32,
    pub min_down: u32,
    pub max_down: u32,
    pub reflectors: [Option<ReflectorAddr>; MAX_REFLECTORS],
    pub refl_cnt: usize,
    pub has_v4: bool,
    pub has_v6: bool,
    pub inc_ms: u32,
    pub dec_ms: u32,
    pub min_pct: u32,
    pub max_pct: u32,
    pub ds_mode: u32,
    pub ds_bt_pct: u32,
    pub ds_bulk_pct: u32,
    pub q0_pct: u32,
    pub q_caps: [u32; 8],
    pub dl_use_plcr: bool,
    pub ecn_ce_mark: bool,
    pub ecn_cir_pct: u32,
}

impl AutorateConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        wan_arg: &str,
        lan_arg: &str,
        raw_base_up: u32,
        raw_base_down: u32,
        refl_arg: &str,
        raw_inc_ms: u32,
        raw_dec_ms: u32,
        raw_min_pct: u32,
        raw_max_pct: u32,
        ds_mode: u32,
        raw_ds_bt_pct: u32,
        raw_ds_bulk_pct: u32,
        raw_q0_pct: u32,
    ) -> Self {
        let inc_ms = raw_inc_ms.clamp(1, 500);
        let dec_ms = raw_dec_ms.clamp(inc_ms, 1000);
        let min_pct = raw_min_pct.clamp(10, 100);
        let max_pct = raw_max_pct.clamp(min_pct, 120);
        let ds_bt_pct = raw_ds_bt_pct.clamp(10, 95);
        let ds_bulk_pct = raw_ds_bulk_pct.clamp(20, 98);
        let q0_pct = raw_q0_pct.min(100);

        let (base_up, min_up, max_up) = calc_rate_bounds(raw_base_up, min_pct, max_pct);
        let (base_down, min_down, max_down) = calc_rate_bounds(raw_base_down, min_pct, max_pct);

        let (mut reflectors, mut refl_cnt, mut has_v4, mut has_v6) =
            parse_reflector_list(refl_arg);
        if refl_cnt == 0 {
            let fallback = parse_reflector_list(DEFAULT_REFLECTORS);
            reflectors = fallback.0;
            refl_cnt = fallback.1;
            has_v4 = fallback.2;
            has_v6 = fallback.3;
        }

        Self {
            wan_arg: wan_arg.to_string(),
            lan_arg: lan_arg.to_string(),
            base_up,
            base_down,
            min_up,
            max_up,
            min_down,
            max_down,
            reflectors,
            refl_cnt,
            has_v4,
            has_v6,
            inc_ms,
            dec_ms,
            min_pct,
            max_pct,
            ds_mode,
            ds_bt_pct,
            ds_bulk_pct,
            q0_pct,
            q_caps: [q0_pct, 0, 0, 0, 0, 0, 0, 0],
            dl_use_plcr: false,
            ecn_ce_mark: true,
            ecn_cir_pct: 85,
        }
    }

    /// Configure per-queue WAN UL shaper percentage caps Q0..Q7 (clamped to 0..=100).
    pub fn with_q_caps(mut self, raw_q_caps: [u32; 8]) -> Self {
        let mut caps = [0u32; 8];
        for (slot, &v) in caps.iter_mut().zip(raw_q_caps.iter()) {
            *slot = v.min(100);
        }
        self.q_caps = caps;
        self.q0_pct = caps[0];
        self
    }

    /// Configure v6.1 WAN-DL PLCR 4095 trTCM pipe and L4S ECN CE marking parameters.
    pub fn with_dl_pipe(
        mut self,
        dl_use_plcr: bool,
        ecn_ce_mark: bool,
        ecn_cir_pct: u32,
    ) -> Self {
        self.dl_use_plcr = dl_use_plcr;
        self.ecn_ce_mark = ecn_ce_mark;
        self.ecn_cir_pct = ecn_cir_pct.clamp(50, 100);
        self
    }

    /// Load autorate config directly from `/etc/config/sqm-npu` UCI `wan` section.
    pub fn from_uci(pkg: &UciPackage) -> Option<Self> {
        let wan = pkg
            .sections
            .iter()
            .find(|s| s.stype == "wan" && s.name.as_deref() == Some("wan"))?;
        let wan_if = wan
            .get("wan_ifname")
            .filter(|s| !s.is_empty())
            .unwrap_or("none");
        let lan_if = wan
            .get("lan_ifname")
            .filter(|s| !s.is_empty())
            .unwrap_or("none");
        let base_up = parse_uci_u32(wan.get("upload"), 0);
        let base_down = parse_uci_u32(wan.get("download"), 0);
        let refl = wan
            .get("autorate_reflectors")
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_REFLECTORS);
        let inc_ms = parse_uci_u32(wan.get("autorate_inc_ms"), 5);
        let dec_ms = parse_uci_u32(wan.get("autorate_dec_ms"), 12);
        let min_pct = parse_uci_u32(wan.get("autorate_min_pct"), 35);
        let max_pct = parse_uci_u32(wan.get("autorate_max_pct"), 105);
        let ds_mode = match wan.get("ds_bt_mode").unwrap_or("off") {
            "auto" | "1" => 1,
            "strict" | "2" => 2,
            "always" | "3" => 3,
            _ => 0,
        };
        let ds_bt_pct = parse_uci_u32(wan.get("ds_bt_percent"), 65);
        let ds_bulk_pct = parse_uci_u32(wan.get("ds_bulk_percent"), 85);
        let q_caps = resolve_q_caps_pct_uci(wan.get("q0_cap_percent"), wan.get("wan_q_caps_pct"));
        let dl_use_plcr = wan.get("dl_pipe_mode").unwrap_or("plcr") != "ssch";
        let ecn_ce_mark = match wan.get("ecn_ce_mark") {
            Some("0") | Some("false") | Some("no") | Some("off") => false,
            _ => true,
        };
        let ecn_cir_pct = parse_uci_u32(wan.get("ecn_cir_pct"), 85);

        Some(
            Self::build(
                wan_if, lan_if, base_up, base_down, refl, inc_ms, dec_ms, min_pct, max_pct,
                ds_mode, ds_bt_pct, ds_bulk_pct, q_caps[0],
            )
            .with_q_caps(q_caps)
            .with_dl_pipe(dl_use_plcr, ecn_ce_mark, ecn_cir_pct),
        )
    }

    pub fn load_uci_file(root_override: Option<&Path>) -> Option<Self> {
        let p = resolve_sys_path(root_override, "/etc/config/sqm-npu");
        let text = std::fs::read_to_string(p).ok()?;
        Self::from_uci(&UciPackage::parse(&text))
    }
}

/// Parse space/comma/semicolon-separated per-queue cap percentages (up to 8 entries, clamped 0..=100).
/// Preserves empty comma/semicolon-delimited positions as `0` instead of shifting subsequent queues.
pub fn parse_q_caps_csv(raw: &str) -> [u32; 8] {
    let mut out = [0u32; 8];
    let mut idx = 0usize;
    if raw.contains(',') || raw.contains(';') {
        for field in raw.split(|c: char| c == ',' || c == ';') {
            if idx >= 8 {
                break;
            }
            let t = field.trim();
            if t.is_empty() {
                idx += 1;
                continue;
            }
            for tok in t.split(|c: char| c == ' ' || c == '\t') {
                if tok.is_empty() {
                    continue;
                }
                if idx >= 8 {
                    break;
                }
                if let Ok(pv) = tok.parse::<u32>() {
                    out[idx] = pv.min(100);
                }
                idx += 1;
            }
        }
    } else {
        for tok in raw.split(|c: char| c == ' ' || c == '\t').filter(|t| !t.is_empty()) {
            if idx >= 8 {
                break;
            }
            if let Ok(pv) = tok.parse::<u32>() {
                out[idx] = pv.min(100);
            }
            idx += 1;
        }
    }
    out
}

fn resolve_q_caps_pct_uci(q0_cap_opt: Option<&str>, wan_q_caps_opt: Option<&str>) -> [u32; 8] {
    let mut out = [0u32; 8];
    out[0] = parse_uci_u32(q0_cap_opt, 25).min(100);
    if let Some(raw) = wan_q_caps_opt.map(str::trim).filter(|s| !s.is_empty()) {
        for (idx, tok) in raw
            .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';')
            .filter(|t| !t.is_empty())
            .take(8)
            .enumerate()
        {
            if tok.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(pv) = tok.parse::<u32>() {
                    if pv <= 100 {
                        out[idx] = pv;
                    }
                }
            }
        }
    }
    out
}

/// Core autorate loop state — fixed-size struct, zero heap allocations per tick.
#[derive(Clone, Debug)]
pub struct AutorateController {
    pub cur_up: u32,
    pub cur_down: u32,
    pub applied_up: u32,
    pub applied_down: u32,
    pub ul_dirty: bool,
    pub dl_dirty: bool,
    pub last_plcr_down: u32,
    pub last_plcr_ns: u64,
    pub refl_base_rtt_us: [u32; MAX_REFLECTORS],
    pub refl_idx: usize,
    pub consec_timeouts: u32,
    pub alarm_score: u32,
    pub last_cut_ns: u64,
    pub last_idle_probe_ns: u64,
    pub have_seddr: bool,
    pub prev_seddr_ns: u64,
    pub prev_ul_b: u64,
    pub prev_dl_b: u64,
    pub prev_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterDelta {
    pub dt_ns: u64,
    pub d_ul: u64,
    pub d_dl: u64,
    pub ul_qlen: u32,
    pub dl_qlen: u32,
}

impl AutorateController {
    pub fn new(
        cfg: &AutorateConfig,
        initial_seddr: Option<ZteSeddrSqmTelemetry>,
        now_ns: u64,
        fallback_ul_b: u64,
        fallback_dl_b: u64,
    ) -> Self {
        let (have_seddr, prev_seddr_ns, prev_ul_b, prev_dl_b) = match initial_seddr {
            Some(s) => (true, s.mono_ns, s.ul_tx_bytes, s.dl_tx_bytes),
            None => (false, 0, fallback_ul_b, fallback_dl_b),
        };
        Self {
            cur_up: cfg.base_up,
            cur_down: cfg.base_down,
            applied_up: cfg.base_up,
            applied_down: cfg.base_down,
            ul_dirty: false,
            dl_dirty: false,
            last_plcr_down: cfg.base_down,
            last_plcr_ns: 0,
            refl_base_rtt_us: [0; MAX_REFLECTORS],
            refl_idx: 0,
            consec_timeouts: 0,
            alarm_score: 0,
            last_cut_ns: 0,
            last_idle_probe_ns: 0,
            have_seddr,
            prev_seddr_ns,
            prev_ul_b,
            prev_dl_b,
            prev_ns: now_ns,
        }
    }

    /// Sample counters from SE-DDR telemetry snapshot or fallback port sysfs counters.
    /// Rejects duplicate/stale SE-DDR snapshots (`mono_ns <= prev_seddr_ns`) exactly like C.
    pub fn sample_counters<F>(
        &mut self,
        seddr_present: bool,
        seddr_snap: Option<ZteSeddrSqmTelemetry>,
        now_ns: u64,
        mut read_fallback: F,
    ) -> Option<CounterDelta>
    where
        F: FnMut() -> (u64, u64),
    {
        let mut ul_qlen = 0u32;
        let mut dl_qlen = 0u32;
        let (dt_ns, ul_b, dl_b) = if seddr_present {
            if let Some(snap) = seddr_snap {
                if !self.have_seddr || snap.mono_ns == 0 {
                    self.have_seddr = true;
                    self.prev_seddr_ns = snap.mono_ns;
                    self.prev_ul_b = snap.ul_tx_bytes;
                    self.prev_dl_b = snap.dl_tx_bytes;
                    self.prev_ns = now_ns;
                    return None;
                }
                if snap.mono_ns <= self.prev_seddr_ns {
                    return None;
                }
                let dt = snap.mono_ns - self.prev_seddr_ns;
                self.prev_seddr_ns = snap.mono_ns;
                ul_qlen = snap.usch_red_qlen_max;
                dl_qlen = snap.ssch_red_qlen_max;
                (dt, snap.ul_tx_bytes, snap.dl_tx_bytes)
            } else if self.have_seddr {
                // Re-baseline cleanly onto sysfs counters without cross-source subtraction
                // (matching C `autorate_sample_counters`).
                self.have_seddr = false;
                self.prev_seddr_ns = 0;
                let (u, d) = read_fallback();
                self.prev_ul_b = u;
                self.prev_dl_b = d;
                self.prev_ns = now_ns;
                return None;
            } else {
                let dt = if now_ns > self.prev_ns {
                    now_ns - self.prev_ns
                } else {
                    1_000_000_000
                };
                let (u, d) = read_fallback();
                (dt, u, d)
            }
        } else {
            let dt = if now_ns > self.prev_ns {
                now_ns - self.prev_ns
            } else {
                1_000_000_000
            };
            let (u, d) = read_fallback();
            (dt, u, d)
        };

        let dt_safe = if dt_ns == 0 { 1_000_000_000 } else { dt_ns };
        let d_ul = ul_b.saturating_sub(self.prev_ul_b);
        let d_dl = dl_b.saturating_sub(self.prev_dl_b);
        self.prev_ul_b = ul_b;
        self.prev_dl_b = dl_b;
        self.prev_ns = now_ns;

        Some(CounterDelta {
            dt_ns: dt_safe,
            d_ul,
            d_dl,
            ul_qlen,
            dl_qlen,
        })
    }

    fn apply_ul_rate(
        &mut self,
        cfg: &AutorateConfig,
        act: &mut dyn QosActuator,
        wan_ifs: &[&str],
        next_up: u32,
    ) {
        let wr = write_npu_qos_rate_inner(
            act,
            wan_ifs,
            next_up,
            self.applied_up,
            cfg.base_up,
            cfg.min_up,
            cfg.max_up,
            Some(&cfg.q_caps),
            self.ul_dirty,
        );
        if wr > 0 {
            self.cur_up = next_up;
            self.applied_up = next_up;
            self.ul_dirty = false;
        } else if wr == 0 {
            self.cur_up = next_up;
        } else {
            self.ul_dirty = true;
        }
    }

    fn apply_dl_rate(
        &mut self,
        cfg: &AutorateConfig,
        act: &mut dyn QosActuator,
        lan_ifs: &[&str],
        next_down: u32,
    ) {
        let wr = if cfg.dl_use_plcr {
            write_npu_dl_pipe_rate_inner(
                act,
                next_down,
                self.applied_down,
                cfg.base_down,
                cfg.min_down,
                cfg.max_down,
                cfg.ecn_ce_mark,
                cfg.ecn_cir_pct,
                self.dl_dirty,
            )
        } else {
            write_npu_qos_rate_inner(
                act,
                lan_ifs,
                next_down,
                self.applied_down,
                cfg.base_down,
                cfg.min_down,
                cfg.max_down,
                None,
                self.dl_dirty,
            )
        };
        if wr > 0 {
            self.cur_down = next_down;
            self.applied_down = next_down;
            self.dl_dirty = false;
        } else if wr == 0 {
            self.cur_down = next_down;
        } else {
            self.dl_dirty = true;
        }
    }

    /// Idle recovery step toward configured `base_up` / `base_down`.
    pub fn idle_recover_step(
        &mut self,
        cfg: &AutorateConfig,
        act: &mut dyn QosActuator,
        wan_ifs: &[&str],
        lan_ifs: &[&str],
    ) {
        if cfg.base_up > 0
            && (self.cur_up != cfg.base_up || self.applied_up != cfg.base_up || self.ul_dirty)
        {
            let next_up = if self.cur_up < cfg.base_up {
                (self.cur_up + (cfg.base_up - self.cur_up + 3) / 4).min(cfg.base_up)
            } else {
                cfg.base_up
            };
            self.apply_ul_rate(cfg, act, wan_ifs, next_up);
        }
        if cfg.base_down > 0
            && (self.cur_down != cfg.base_down
                || self.applied_down != cfg.base_down
                || self.dl_dirty)
        {
            let next_down = if self.cur_down < cfg.base_down {
                (self.cur_down + (cfg.base_down - self.cur_down + 3) / 4).min(cfg.base_down)
            } else {
                cfg.base_down
            };
            self.apply_dl_rate(cfg, act, lan_ifs, next_down);
        }
    }

    /// Update idle reflector RTT EWMA baseline (30% fast down, 1% slow up within `dec_ms`).
    pub fn update_idle_baseline(&mut self, idx: usize, idle_rtt_us: u32, dec_ms: u32) {
        if idle_rtt_us == 0 || idx >= MAX_REFLECTORS {
            return;
        }
        let mut b = self.refl_base_rtt_us[idx];
        if b == 0 {
            b = idle_rtt_us;
        } else if idle_rtt_us < b {
            b = ((b as u64 * 70 + idle_rtt_us as u64 * 30) / 100) as u32;
        } else if idle_rtt_us - b <= dec_ms.saturating_mul(1000) {
            b = ((b as u64 * 990 + idle_rtt_us as u64 * 10) / 1000) as u32;
        }
        self.refl_base_rtt_us[idx] = b;
    }

    pub fn min_reflector_baseline(&self, refl_cnt: usize) -> u32 {
        let mut rep_base = 0u32;
        for ri in 0..refl_cnt.min(MAX_REFLECTORS) {
            let v = self.refl_base_rtt_us[ri];
            if v > 0 && (rep_base == 0 || v < rep_base) {
                rep_base = v;
            }
        }
        rep_base
    }

    /// Evaluate loaded-tick RTT/loss congestion control and adjust UL/DL shapers.
    /// Returns `(zone, cur_base_us, delta_us)`.
    #[allow(clippy::too_many_arguments)]
    pub fn step_loaded(
        &mut self,
        cfg: &AutorateConfig,
        act: &mut dyn QosActuator,
        wan_ifs: &[&str],
        lan_ifs: &[&str],
        now_ns: u64,
        cur_idx: usize,
        load_pct: u32,
        ul_load_pct: u32,
        dl_load_pct: u32,
        ul_qlen: u32,
        dl_qlen: u32,
        rtt_us: u32,
        has_icmp_sock: bool,
    ) -> (&'static str, u32, u32) {
        let mut zone: &'static str = "hold";
        let mut delta_us = 0u32;
        let mut cur_base = self.refl_base_rtt_us[cur_idx];
        let mut trigger_alarm = false;
        let mut alarm_from_loss = false;
        let dec_us = cfg.dec_ms.saturating_mul(1000);
        let inc_us = cfg.inc_ms.saturating_mul(1000);

        if rtt_us > 0 {
            self.consec_timeouts = 0;
            if cur_base == 0 {
                cur_base = rtt_us;
                self.refl_base_rtt_us[cur_idx] = cur_base;
                delta_us = 0;
                self.alarm_score = 0;
            } else {
                delta_us = rtt_us.saturating_sub(cur_base);
                if rtt_us < cur_base {
                    cur_base = ((cur_base as u64 * 95 + rtt_us as u64 * 5) / 100) as u32;
                    self.refl_base_rtt_us[cur_idx] = cur_base;
                } else if delta_us <= dec_us {
                    cur_base = ((cur_base as u64 * 995 + rtt_us as u64 * 5) / 1000) as u32;
                    self.refl_base_rtt_us[cur_idx] = cur_base;
                }
                if delta_us > dec_us {
                    self.alarm_score += 1;
                    if self.alarm_score >= 2 {
                        trigger_alarm = true;
                    }
                } else {
                    self.alarm_score = 0;
                }
            }
        } else if has_icmp_sock {
            let loss_thresh = if cfg.refl_cnt > 1 { 2u32 } else { 1u32 };
            self.consec_timeouts += 1;
            if self.consec_timeouts >= loss_thresh && (load_pct >= 55 || ul_qlen >= 4 || dl_qlen >= 4)
            {
                trigger_alarm = true;
                alarm_from_loss = true;
                delta_us = dec_us.saturating_add(1000);
            }
        }

        if trigger_alarm {
            let in_cooldown = self.last_cut_ns != 0
                && now_ns > self.last_cut_ns
                && (now_ns - self.last_cut_ns) < 2_500_000_000;
            if in_cooldown {
                zone = "hold";
            } else {
                let mut ul_busy = cfg.base_up > 0 && (ul_load_pct >= 55 || ul_qlen >= 4);
                let mut dl_busy = cfg.base_down > 0 && (dl_load_pct >= 55 || dl_qlen >= 4);
                if !ul_busy && !dl_busy {
                    if ul_qlen > 0 || dl_qlen > 0 {
                        if cfg.base_up > 0 && ul_qlen >= dl_qlen {
                            ul_busy = true;
                        }
                        if cfg.base_down > 0 && dl_qlen >= ul_qlen {
                            dl_busy = true;
                        }
                    } else {
                        if cfg.base_up > 0 && ul_load_pct >= 50 && ul_load_pct >= dl_load_pct {
                            ul_busy = true;
                        }
                        if cfg.base_down > 0 && dl_load_pct >= 50 && dl_load_pct >= ul_load_pct {
                            dl_busy = true;
                        }
                    }
                }

                if !ul_busy && !dl_busy {
                    zone = "hold";
                    self.alarm_score = 0;
                } else {
                    zone = if alarm_from_loss {
                        "alarm_loss"
                    } else if ul_busy && !dl_busy {
                        "alarm_ul"
                    } else if !ul_busy && dl_busy {
                        "alarm_dl"
                    } else {
                        "alarm"
                    };

                    if ul_busy {
                        let next_up = (((self.cur_up as u64) * 85) / 100) as u32;
                        let next_up = next_up.max(cfg.min_up);
                        self.apply_ul_rate(cfg, act, wan_ifs, next_up);
                    }
                    if dl_busy {
                        let next_down = (((self.cur_down as u64) * 85) / 100) as u32;
                        let next_down = next_down.max(cfg.min_down);
                        self.apply_dl_rate(cfg, act, lan_ifs, next_down);
                    }
                    self.last_cut_ns = now_ns;
                    self.alarm_score = 0;
                }
            }
        } else if rtt_us > 0 && delta_us <= dec_us {
            let rtt_clean = delta_us <= inc_us;

            if cfg.base_up > 0 {
                let (cap_up, step_num) = if rtt_clean && ul_load_pct >= 65 {
                    zone = "safe";
                    (cfg.max_up, 105u64)
                } else if (self.cur_up < cfg.base_up
                    || self.applied_up < cfg.base_up
                    || self.ul_dirty)
                    && (rtt_clean || ul_load_pct < 55)
                {
                    zone = "safe";
                    (cfg.base_up, 106u64)
                } else {
                    (0, 100)
                };
                if cap_up > 0
                    && (self.cur_up < cap_up || self.applied_up < cap_up || self.ul_dirty)
                {
                    let mut next_up = (((self.cur_up as u64) * step_num) / 100) as u32;
                    if next_up <= self.cur_up {
                        next_up = self.cur_up.saturating_add(1);
                    }
                    if next_up > cap_up {
                        next_up = cap_up;
                    }
                    self.apply_ul_rate(cfg, act, wan_ifs, next_up);
                }
            }

            if cfg.base_down > 0 {
                let (cap_down, step_num) = if rtt_clean && dl_load_pct >= 65 {
                    zone = "safe";
                    (cfg.max_down, 105u64)
                } else if (self.cur_down < cfg.base_down
                    || self.applied_down < cfg.base_down
                    || self.dl_dirty)
                    && (rtt_clean || dl_load_pct < 55)
                {
                    zone = "safe";
                    (cfg.base_down, 106u64)
                } else {
                    (0, 100)
                };
                if cap_down > 0
                    && (self.cur_down < cap_down || self.applied_down < cap_down || self.dl_dirty)
                {
                    let mut next_down = (((self.cur_down as u64) * step_num) / 100) as u32;
                    if next_down <= self.cur_down {
                        next_down = self.cur_down.saturating_add(1);
                    }
                    if next_down > cap_down {
                        next_down = cap_down;
                    }
                    self.apply_dl_rate(cfg, act, lan_ifs, next_down);
                }
            }
        }

        (zone, cur_base, delta_us)
    }
}

/* --- Zero-Alloc State Formatting & Status JSON --- */

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AutorateStateSnapshot {
    pub running: bool,
    pub state: String,
    pub load_pct: u32,
    pub ach_kbps: u32,
    pub ul_kbps: u32,
    pub dl_kbps: u32,
    pub rtt_ms: f64,
    pub base_ms: f64,
    pub delta_ms: f64,
    pub ul_load_pct: u32,
    pub dl_load_pct: u32,
    pub ul_qlen: u32,
    pub dl_qlen: u32,
    pub seddr: bool,
}

/// Zero-alloc stack formatting matching exact C `/var/run/sqm-npu-autorate.state` line.
#[allow(clippy::too_many_arguments)]
pub fn format_state_kv_stack(
    buf: &mut [u8; 320],
    zone: &str,
    load_pct: u32,
    ul_load_pct: u32,
    dl_load_pct: u32,
    ach_kbps: u32,
    ul_kbps: u32,
    dl_kbps: u32,
    rtt_us: u32,
    base_us: u32,
    delta_us: u32,
    ul_qlen: u32,
    dl_qlen: u32,
    seddr_ok: bool,
) -> usize {
    let mut cur = std::io::Cursor::new(&mut buf[..]);
    let _ = writeln!(
        cur,
        "running=1 state={zone} load_pct={load_pct} ach_kbps={ach_kbps} ul_kbps={ul_kbps} dl_kbps={dl_kbps} rtt_ms={:.1} base_ms={:.1} delta_ms={:.1} ul_load_pct={ul_load_pct} dl_load_pct={dl_load_pct} ul_qlen={ul_qlen} dl_qlen={dl_qlen} seddr={}",
        rtt_us as f64 / 1000.0,
        base_us as f64 / 1000.0,
        delta_us as f64 / 1000.0,
        if seddr_ok { 1 } else { 0 }
    );
    cur.position() as usize
}

/// Parse `/var/run/sqm-npu-autorate.state` key=value line into `AutorateStateSnapshot`.
pub fn parse_state_kv(line: &str) -> AutorateStateSnapshot {
    let mut st = AutorateStateSnapshot {
        state: "idle".to_string(),
        ..AutorateStateSnapshot::default()
    };
    for tok in line.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "running" => st.running = v.parse::<i32>().unwrap_or(0) != 0,
            "state" => st.state = v.to_string(),
            "load_pct" => st.load_pct = v.parse().unwrap_or(0),
            "ul_load_pct" => st.ul_load_pct = v.parse().unwrap_or(0),
            "dl_load_pct" => st.dl_load_pct = v.parse().unwrap_or(0),
            "ach_kbps" => st.ach_kbps = v.parse().unwrap_or(0),
            "ul_kbps" => st.ul_kbps = v.parse().unwrap_or(0),
            "dl_kbps" => st.dl_kbps = v.parse().unwrap_or(0),
            "rtt_ms" => st.rtt_ms = v.parse().unwrap_or(0.0),
            "base_ms" => st.base_ms = v.parse().unwrap_or(0.0),
            "delta_ms" => st.delta_ms = v.parse().unwrap_or(0.0),
            "ul_qlen" => st.ul_qlen = v.parse().unwrap_or(0),
            "dl_qlen" => st.dl_qlen = v.parse().unwrap_or(0),
            "seddr" => st.seddr = v.parse::<i32>().unwrap_or(0) != 0,
            _ => {}
        }
    }
    st
}

/// Format autorate state as RFC 8259 JSON.
pub fn format_state_json(st: &AutorateStateSnapshot) -> String {
    let mut jw = JsonWriter::with_capacity(256);
    jw.begin_obj();
    jw.kv_bool("running", st.running);
    jw.kv_str("state", &st.state);
    jw.kv_u64("load_pct", st.load_pct as u64);
    jw.kv_u64("ul_load_pct", st.ul_load_pct as u64);
    jw.kv_u64("dl_load_pct", st.dl_load_pct as u64);
    jw.kv_u64("ach_kbps", st.ach_kbps as u64);
    jw.kv_u64("ul_kbps", st.ul_kbps as u64);
    jw.kv_u64("dl_kbps", st.dl_kbps as u64);
    jw.kv_f64("rtt_ms", st.rtt_ms, 1);
    jw.kv_f64("base_ms", st.base_ms, 1);
    jw.kv_f64("delta_ms", st.delta_ms, 1);
    jw.kv_u64("ul_qlen", st.ul_qlen as u64);
    jw.kv_u64("dl_qlen", st.dl_qlen as u64);
    jw.kv_bool("seddr", st.seddr);
    jw.end_obj();
    jw.into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FlakyQueueAct {
        fail_queue: Option<u8>,
        writes: Vec<(String, u8, u32)>,
    }

    impl QosActuator for FlakyQueueAct {
        fn is_ready(&self) -> bool {
            true
        }
        fn set_shaper(&mut self, ifname: &str, queue: u8, rate_kbps: u32) -> bool {
            if self.fail_queue == Some(queue) {
                return false;
            }
            self.writes.push((ifname.to_string(), queue, rate_kbps));
            true
        }
        fn send_sqm_cmd(&mut self, _cmd: &str) -> bool {
            true
        }
    }

    #[test]
    fn partial_ul_write_failure_marks_dirty_and_idle_recovery_rewrites() {
        let cfg = AutorateConfig::build(
            "pon",
            "lan1",
            100_000,
            200_000,
            "223.5.5.5",
            5,
            12,
            35,
            105,
            0,
            65,
            85,
            25,
        )
        .with_q_caps([25, 40, 0, 0, 0, 0, 0, 0])
        .with_dl_pipe(false, false, 85);
        let mut ctrl = AutorateController::new(&cfg, None, 1_000_000_000, 0, 0);
        ctrl.refl_base_rtt_us[0] = 10_000;
        ctrl.alarm_score = 1;

        let mut act = FlakyQueueAct {
            fail_queue: Some(1),
            writes: Vec::new(),
        };
        let (zone, _, _) = ctrl.step_loaded(
            &cfg,
            &mut act,
            &["pon"],
            &["lan1"],
            4_000_000_000,
            0,
            80,
            80,
            10,
            8,
            0,
            30_000,
            true,
        );
        assert_eq!(zone, "alarm_ul");
        assert!(ctrl.ul_dirty);
        assert_eq!(ctrl.cur_up, 100_000);
        assert_eq!(ctrl.applied_up, 100_000);
        // Hardware port Q8 was cut to 85_000 before Q1 failed.
        assert!(act.writes.contains(&("pon".to_string(), 8, 85_000)));

        // Next tick is idle with Q1 healthy again; dirty flag forces rewrite of base_up + Q0 + Q1.
        act.fail_queue = None;
        act.writes.clear();
        ctrl.idle_recover_step(&cfg, &mut act, &["pon"], &["lan1"]);
        assert!(!ctrl.ul_dirty);
        assert_eq!(ctrl.cur_up, 100_000);
        assert_eq!(ctrl.applied_up, 100_000);
        assert_eq!(
            act.writes,
            vec![
                ("pon".to_string(), 8, 100_000),
                ("pon".to_string(), 0, 25_000),
                ("pon".to_string(), 1, 40_000),
            ]
        );
    }

    #[test]
    fn partial_ul_write_failure_retries_on_safe_loaded_tick_even_at_base_rate() {
        let cfg = AutorateConfig::build(
            "pon",
            "lan1",
            100_000,
            200_000,
            "223.5.5.5",
            5,
            12,
            35,
            105,
            0,
            65,
            85,
            25,
        )
        .with_q_caps([25, 40, 0, 0, 0, 0, 0, 0])
        .with_dl_pipe(false, false, 85);
        let mut ctrl = AutorateController::new(&cfg, None, 1_000_000_000, 0, 0);
        ctrl.refl_base_rtt_us[0] = 10_000;
        ctrl.ul_dirty = true;
        ctrl.dl_dirty = true;

        let mut act = FlakyQueueAct {
            fail_queue: None,
            writes: Vec::new(),
        };
        let (zone, _, _) = ctrl.step_loaded(
            &cfg,
            &mut act,
            &["pon"],
            &["lan1"],
            2_000_000_000,
            0,
            40,
            40,
            40,
            0,
            0,
            10_000,
            true,
        );
        assert_eq!(zone, "safe");
        assert!(!ctrl.ul_dirty);
        assert!(!ctrl.dl_dirty);
        assert!(act.writes.contains(&("pon".to_string(), 8, 100_000)));
        assert!(act.writes.contains(&("lan1".to_string(), 8, 200_000)));
    }
}
