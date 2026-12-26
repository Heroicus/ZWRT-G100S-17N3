// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 unattended 128-byte fixed-layout RAM Blackbox Ring (P0-10).
//!
//! Resolves all four blackbox contradictions:
//! 1. Unattended 1 Hz base ring (`1024 x 128 B = 128 KiB` RAM, ~17m04s continuous
//!    history) continues running with zero active viewers using O(1) counters only,
//!    strictly separated from viewer-driven SSE / slow conntrack scans.
//! 2. Two-phase freeze window (`512 x 128 B = 64 KiB` RAM) preserves ONLY
//!    already-recorded pre-trigger frames verbatim (never retroactively fabricating
//!    uncollected fields) and records elevated post-trigger frames cleanly.
//! 3. Formal versioned `#[repr(C)]` 128-byte binary frame layout with field
//!    validity bitmask (`valid_mask`), wrap-safe monotonic delta tracking
//!    (`counter_reset_mask`), and per-frame IEEE CRC32 integrity verification.
//! 4. Strict zero-NAND-write invariant: all ring storage and exports live purely in
//!    preallocated RAM buffers; periodic daily history archival is an independent
//!    opt-in policy outside this module.

use std::fs;
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

/// Exact binary footprint of one blackbox frame.
pub const BLACKBOX_FRAME_BYTES: usize = 128;
/// Base ring slot count: 1024 frames @ 1 Hz = 17 min 04 sec = 131,072 B (128 KiB).
pub const BLACKBOX_RING_CAPACITY: usize = 1024;
/// Freeze window slot count: 512 frames = 65,536 B (64 KiB).
pub const BLACKBOX_FREEZE_CAPACITY: usize = 512;
/// Maximum pre-trigger frames copied into a freeze window (leaves >=256 slots for post-trigger).
pub const BLACKBOX_FREEZE_MAX_PRE: usize = 256;
/// Fixed binary frame ABI version.
pub const BLACKBOX_FRAME_VERSION: u16 = 1;
/// Binary export magic header (`"F4BB"`).
pub const BLACKBOX_EXPORT_MAGIC: [u8; 4] = *b"F4BB";

/// Sampling tier recorded inside each frame.
pub const SAMPLING_TIER_UNATTENDED_1HZ: u8 = 0;
pub const SAMPLING_TIER_VIEWER_ACTIVE: u8 = 1;
pub const SAMPLING_TIER_POST_FREEZE: u8 = 2;

/// `valid_mask` bits — a zero bit means the field was not observed in this tick
/// and MUST render as `Unknown` / `null` (never backfilled from live state).
pub const VALID_CPU: u64 = 1 << 0;
pub const VALID_MEM: u64 = 1 << 1;
pub const VALID_CONNTRACK: u64 = 1 << 2;
pub const VALID_ZCAM: u64 = 1 << 3;
pub const VALID_WAN_RATE: u64 = 1 << 4;
pub const VALID_TCP_OFO: u64 = 1 << 5;
pub const VALID_PPU_RED: u64 = 1 << 6;
pub const VALID_WOE_PUNT: u64 = 1 << 7;
pub const VALID_MLD_PS: u64 = 1 << 8;
pub const VALID_OPTICAL: u64 = 1 << 9;
pub const VALID_THERMAL: u64 = 1 << 10;
pub const VALID_WAN_STATE: u64 = 1 << 11;
pub const VALID_RATE_SLOTS: u64 = 1 << 12;
pub const VALID_SEC_HW: u64 = 1 << 13;
pub const VALID_FTTR: u64 = 1 << 14;

/// `anomaly_flags` bitmask.
pub const ANOMALY_PPU_RED_DROP: u16 = 1 << 0;
pub const ANOMALY_ZCAM_SYNC_ERR: u16 = 1 << 1;
pub const ANOMALY_WOE_FALLBACK: u16 = 1 << 2;
pub const ANOMALY_TCP_OFO_SPIKE: u16 = 1 << 3;
pub const ANOMALY_OPTICAL_DRIFT: u16 = 1 << 4;
pub const ANOMALY_WAN_LOSS: u16 = 1 << 5;
pub const ANOMALY_MLD_PS_ERR: u16 = 1 << 6;
pub const ANOMALY_MEM_PRESSURE: u16 = 1 << 7;
pub const ANOMALY_SEC_FALLBACK: u16 = 1 << 8;
pub const ANOMALY_COUNTER_RESET: u16 = 1 << 9;

/// `counter_reset_mask` bitmask (set when a monotonic counter wrapped or reset).
pub const RESET_TCP_OFO: u32 = 1 << 0;
pub const RESET_PPU_RED: u32 = 1 << 1;
pub const RESET_WOE_PUNT: u32 = 1 << 2;
pub const RESET_MLD_PS: u32 = 1 << 3;
pub const RESET_ZCAM_ERR: u32 = 1 << 4;
pub const RESET_SEC_HW: u32 = 1 << 5;
pub const RESET_SEC_FALLBACK: u32 = 1 << 6;

/// Strictly 128-byte fixed-layout, zero-padding `#[repr(C)]` telemetry frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlightFrame128 {
    // 0..32 (4 x u64)
    pub seq: u64,
    pub ts_sec: u64,
    pub uptime_ms: u64,
    pub valid_mask: u64,
    // 32..40 (2 x u32)
    pub config_gen: u32,
    pub capability_rev: u32,
    // 40..48 (4 x u16)
    pub frame_version: u16,
    pub anomaly_flags: u16,
    pub cpu_total_x10: u16,
    pub cpu_softirq_x10: u16,
    // 48..68 (5 x u32)
    pub mem_avail_kb: u32,
    pub zram_used_kb: u32,
    pub ct_total: u32,
    pub ct_hw_offload: u32,
    pub ct_sw_offload: u32,
    // 68..72 (2 x u16)
    pub zcam_used: u16,
    pub zcam_sync_err_delta: u16,
    // 72..92 (5 x u32)
    pub wan_rx_kbps: u32,
    pub wan_tx_kbps: u32,
    pub tcp_ofo_delta: u32,
    pub ppu_red_drop_delta: u32,
    pub woe_punt_delta: u32,
    // 92..106 (7 x 16-bit)
    pub mld_ps_err_delta: u16,
    pub optical_rx_dbm_x100: i16,
    pub optical_tx_dbm_x100: i16,
    pub soc_temp_c_x10: i16,
    pub wan_loss_pct_x10: u16,
    pub active_wan_mask: u16,
    pub hw_rate_slots_used: u16,
    // 106..108 (2 x u8)
    pub sampling_tier: u8,
    pub conntrack_complete: u8,
    // 108..116 (2 x u32)
    pub sec_hw_pkts_delta: u32,
    pub sec_fallback_delta: u32,
    // 116..120 (u16 + 2 x u8)
    pub fttr_online_onus: u16,
    pub fttr_stage_max: u8,
    pub mem_tier: u8,
    // 120..128 (2 x u32)
    pub counter_reset_mask: u32,
    pub crc32: u32,
}

const _: () = assert!(std::mem::size_of::<FlightFrame128>() == BLACKBOX_FRAME_BYTES);
const _: () = assert!(std::mem::align_of::<FlightFrame128>() == 8);

/// Binary decoding error for `FlightFrame128`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlackboxError {
    BadMagic,
    UnsupportedVersion(u16),
    BadCrc { expected: u32, actual: u32 },
    TruncatedBuffer,
}

/// Standard IEEE 802.3 CRC32 (tableless bitwise for minimal binary footprint).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

impl FlightFrame128 {
    /// Returns a zeroed sentinel frame with invalid-field markers set.
    pub const fn zeroed() -> Self {
        Self {
            seq: 0,
            ts_sec: 0,
            uptime_ms: 0,
            valid_mask: 0,
            config_gen: 0,
            capability_rev: 0,
            frame_version: BLACKBOX_FRAME_VERSION,
            anomaly_flags: 0,
            cpu_total_x10: u16::MAX,
            cpu_softirq_x10: u16::MAX,
            mem_avail_kb: 0,
            zram_used_kb: 0,
            ct_total: u32::MAX,
            ct_hw_offload: u32::MAX,
            ct_sw_offload: u32::MAX,
            zcam_used: 0,
            zcam_sync_err_delta: 0,
            wan_rx_kbps: 0,
            wan_tx_kbps: 0,
            tcp_ofo_delta: 0,
            ppu_red_drop_delta: 0,
            woe_punt_delta: 0,
            mld_ps_err_delta: 0,
            optical_rx_dbm_x100: i16::MIN,
            optical_tx_dbm_x100: i16::MIN,
            soc_temp_c_x10: i16::MIN,
            wan_loss_pct_x10: 0,
            active_wan_mask: 0,
            hw_rate_slots_used: 0,
            sampling_tier: SAMPLING_TIER_UNATTENDED_1HZ,
            conntrack_complete: 0,
            sec_hw_pkts_delta: 0,
            sec_fallback_delta: 0,
            fttr_online_onus: 0,
            fttr_stage_max: 0,
            mem_tier: 0,
            counter_reset_mask: 0,
            crc32: 0,
        }
    }

    /// Encode this frame into exact little-endian 128-byte wire format (CRC32 over bytes 0..124).
    pub fn to_bytes(&self) -> [u8; BLACKBOX_FRAME_BYTES] {
        let mut buf = [0u8; BLACKBOX_FRAME_BYTES];
        buf[0..8].copy_from_slice(&self.seq.to_le_bytes());
        buf[8..16].copy_from_slice(&self.ts_sec.to_le_bytes());
        buf[16..24].copy_from_slice(&self.uptime_ms.to_le_bytes());
        buf[24..32].copy_from_slice(&self.valid_mask.to_le_bytes());
        buf[32..36].copy_from_slice(&self.config_gen.to_le_bytes());
        buf[36..40].copy_from_slice(&self.capability_rev.to_le_bytes());
        buf[40..42].copy_from_slice(&self.frame_version.to_le_bytes());
        buf[42..44].copy_from_slice(&self.anomaly_flags.to_le_bytes());
        buf[44..46].copy_from_slice(&self.cpu_total_x10.to_le_bytes());
        buf[46..48].copy_from_slice(&self.cpu_softirq_x10.to_le_bytes());
        buf[48..52].copy_from_slice(&self.mem_avail_kb.to_le_bytes());
        buf[52..56].copy_from_slice(&self.zram_used_kb.to_le_bytes());
        buf[56..60].copy_from_slice(&self.ct_total.to_le_bytes());
        buf[60..64].copy_from_slice(&self.ct_hw_offload.to_le_bytes());
        buf[64..68].copy_from_slice(&self.ct_sw_offload.to_le_bytes());
        buf[68..70].copy_from_slice(&self.zcam_used.to_le_bytes());
        buf[70..72].copy_from_slice(&self.zcam_sync_err_delta.to_le_bytes());
        buf[72..76].copy_from_slice(&self.wan_rx_kbps.to_le_bytes());
        buf[76..80].copy_from_slice(&self.wan_tx_kbps.to_le_bytes());
        buf[80..84].copy_from_slice(&self.tcp_ofo_delta.to_le_bytes());
        buf[84..88].copy_from_slice(&self.ppu_red_drop_delta.to_le_bytes());
        buf[88..92].copy_from_slice(&self.woe_punt_delta.to_le_bytes());
        buf[92..94].copy_from_slice(&self.mld_ps_err_delta.to_le_bytes());
        buf[94..96].copy_from_slice(&self.optical_rx_dbm_x100.to_le_bytes());
        buf[96..98].copy_from_slice(&self.optical_tx_dbm_x100.to_le_bytes());
        buf[98..100].copy_from_slice(&self.soc_temp_c_x10.to_le_bytes());
        buf[100..102].copy_from_slice(&self.wan_loss_pct_x10.to_le_bytes());
        buf[102..104].copy_from_slice(&self.active_wan_mask.to_le_bytes());
        buf[104..106].copy_from_slice(&self.hw_rate_slots_used.to_le_bytes());
        buf[106] = self.sampling_tier;
        buf[107] = self.conntrack_complete;
        buf[108..112].copy_from_slice(&self.sec_hw_pkts_delta.to_le_bytes());
        buf[112..116].copy_from_slice(&self.sec_fallback_delta.to_le_bytes());
        buf[116..118].copy_from_slice(&self.fttr_online_onus.to_le_bytes());
        buf[118] = self.fttr_stage_max;
        buf[119] = self.mem_tier;
        buf[120..124].copy_from_slice(&self.counter_reset_mask.to_le_bytes());
        let crc = crc32_ieee(&buf[0..124]);
        buf[124..128].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    /// Recomputes and stores `self.crc32`.
    pub fn finalize_crc(&mut self) {
        let bytes = self.to_bytes();
        self.crc32 = u32::from_le_bytes([bytes[124], bytes[125], bytes[126], bytes[127]]);
    }

    /// Checks whether `self.crc32` matches bytes `0..124`.
    pub fn verify_crc(&self) -> bool {
        let bytes = self.to_bytes();
        let expected = u32::from_le_bytes([bytes[124], bytes[125], bytes[126], bytes[127]]);
        self.crc32 == expected
    }

    /// Decode a 128-byte wire frame and verify its ABI version and CRC32.
    pub fn from_bytes(buf: &[u8; BLACKBOX_FRAME_BYTES]) -> Result<Self, BlackboxError> {
        let expected_crc = crc32_ieee(&buf[0..124]);
        let stored_crc = u32::from_le_bytes(buf[124..128].try_into().unwrap());
        if expected_crc != stored_crc {
            return Err(BlackboxError::BadCrc {
                expected: expected_crc,
                actual: stored_crc,
            });
        }
        let version = u16::from_le_bytes(buf[40..42].try_into().unwrap());
        if version != BLACKBOX_FRAME_VERSION {
            return Err(BlackboxError::UnsupportedVersion(version));
        }
        Ok(Self {
            seq: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            ts_sec: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            uptime_ms: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            valid_mask: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
            config_gen: u32::from_le_bytes(buf[32..36].try_into().unwrap()),
            capability_rev: u32::from_le_bytes(buf[36..40].try_into().unwrap()),
            frame_version: version,
            anomaly_flags: u16::from_le_bytes(buf[42..44].try_into().unwrap()),
            cpu_total_x10: u16::from_le_bytes(buf[44..46].try_into().unwrap()),
            cpu_softirq_x10: u16::from_le_bytes(buf[46..48].try_into().unwrap()),
            mem_avail_kb: u32::from_le_bytes(buf[48..52].try_into().unwrap()),
            zram_used_kb: u32::from_le_bytes(buf[52..56].try_into().unwrap()),
            ct_total: u32::from_le_bytes(buf[56..60].try_into().unwrap()),
            ct_hw_offload: u32::from_le_bytes(buf[60..64].try_into().unwrap()),
            ct_sw_offload: u32::from_le_bytes(buf[64..68].try_into().unwrap()),
            zcam_used: u16::from_le_bytes(buf[68..70].try_into().unwrap()),
            zcam_sync_err_delta: u16::from_le_bytes(buf[70..72].try_into().unwrap()),
            wan_rx_kbps: u32::from_le_bytes(buf[72..76].try_into().unwrap()),
            wan_tx_kbps: u32::from_le_bytes(buf[76..80].try_into().unwrap()),
            tcp_ofo_delta: u32::from_le_bytes(buf[80..84].try_into().unwrap()),
            ppu_red_drop_delta: u32::from_le_bytes(buf[84..88].try_into().unwrap()),
            woe_punt_delta: u32::from_le_bytes(buf[88..92].try_into().unwrap()),
            mld_ps_err_delta: u16::from_le_bytes(buf[92..94].try_into().unwrap()),
            optical_rx_dbm_x100: i16::from_le_bytes(buf[94..96].try_into().unwrap()),
            optical_tx_dbm_x100: i16::from_le_bytes(buf[96..98].try_into().unwrap()),
            soc_temp_c_x10: i16::from_le_bytes(buf[98..100].try_into().unwrap()),
            wan_loss_pct_x10: u16::from_le_bytes(buf[100..102].try_into().unwrap()),
            active_wan_mask: u16::from_le_bytes(buf[102..104].try_into().unwrap()),
            hw_rate_slots_used: u16::from_le_bytes(buf[104..106].try_into().unwrap()),
            sampling_tier: buf[106],
            conntrack_complete: buf[107],
            sec_hw_pkts_delta: u32::from_le_bytes(buf[108..112].try_into().unwrap()),
            sec_fallback_delta: u32::from_le_bytes(buf[112..116].try_into().unwrap()),
            fttr_online_onus: u16::from_le_bytes(buf[116..118].try_into().unwrap()),
            fttr_stage_max: buf[118],
            mem_tier: buf[119],
            counter_reset_mask: u32::from_le_bytes(buf[120..124].try_into().unwrap()),
            crc32: stored_crc,
        })
    }

    #[inline]
    pub const fn has_field(&self, bit: u64) -> bool {
        (self.valid_mask & bit) != 0
    }

    /// Honest hardware connection offload ratio (ONLY `[HW_OFFLOAD]` over `ct_total`,
    /// returning `None` if conntrack was not sampled, was truncated, or has 0 flows).
    pub fn hw_offload_pct(&self) -> Option<f64> {
        if !self.has_field(VALID_CONNTRACK)
            || self.conntrack_complete == 0
            || self.ct_total == 0
            || self.ct_total == u32::MAX
            || self.ct_hw_offload == u32::MAX
        {
            return None;
        }
        let hw = self.ct_hw_offload.min(self.ct_total);
        Some((hw as f64) * 100.0 / (self.ct_total as f64))
    }

    /// Serialize this frame to honest JSON (`null` for any missing/uncollected field).
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_u64("seq", self.seq);
        w.kv_u64("ts_sec", self.ts_sec);
        w.kv_u64("uptime_ms", self.uptime_ms);
        w.kv_u64("frame_version", self.frame_version as u64);
        w.kv_u64("valid_mask", self.valid_mask);
        w.kv_u64("config_gen", self.config_gen as u64);
        w.kv_u64("capability_rev", self.capability_rev as u64);
        w.kv_u64("anomaly_flags", self.anomaly_flags as u64);
        w.kv_u64("counter_reset_mask", self.counter_reset_mask as u64);
        w.kv_str(
            "sampling_tier",
            match self.sampling_tier {
                SAMPLING_TIER_UNATTENDED_1HZ => "unattended_1hz",
                SAMPLING_TIER_VIEWER_ACTIVE => "viewer_active",
                SAMPLING_TIER_POST_FREEZE => "post_freeze_elevated",
                _ => "unknown",
            },
        );
        if self.has_field(VALID_CPU) && self.cpu_total_x10 != u16::MAX {
            w.kv_f64("cpu_total_pct", self.cpu_total_x10 as f64 / 10.0, 1);
            w.kv_f64("cpu_softirq_pct", self.cpu_softirq_x10 as f64 / 10.0, 1);
        } else {
            w.kv_null("cpu_total_pct");
            w.kv_null("cpu_softirq_pct");
        }
        if self.has_field(VALID_MEM) {
            w.kv_u64("mem_avail_kb", self.mem_avail_kb as u64);
            w.kv_u64("zram_used_kb", self.zram_used_kb as u64);
            w.kv_u64("mem_tier", self.mem_tier as u64);
        } else {
            w.kv_null("mem_avail_kb");
            w.kv_null("zram_used_kb");
            w.kv_null("mem_tier");
        }
        if self.has_field(VALID_CONNTRACK) && self.conntrack_complete != 0 {
            w.kv_bool("conntrack_complete", true);
            w.kv_u64("ct_total", self.ct_total as u64);
            w.kv_u64("ct_hw_offload", self.ct_hw_offload as u64);
            w.kv_u64("ct_sw_offload", self.ct_sw_offload as u64);
            match self.hw_offload_pct() {
                Some(pct) => w.kv_f64("hw_offload_pct", pct, 2),
                None => w.kv_null("hw_offload_pct"),
            }
        } else {
            w.kv_bool("conntrack_complete", false);
            w.kv_null("ct_total");
            w.kv_null("ct_hw_offload");
            w.kv_null("ct_sw_offload");
            w.kv_null("hw_offload_pct");
        }
        if self.has_field(VALID_ZCAM) {
            w.kv_u64("zcam_used", self.zcam_used as u64);
            w.kv_u64("zcam_sync_err_delta", self.zcam_sync_err_delta as u64);
        } else {
            w.kv_null("zcam_used");
            w.kv_null("zcam_sync_err_delta");
        }
        if self.has_field(VALID_WAN_RATE) {
            w.kv_u64("wan_rx_kbps", self.wan_rx_kbps as u64);
            w.kv_u64("wan_tx_kbps", self.wan_tx_kbps as u64);
        } else {
            w.kv_null("wan_rx_kbps");
            w.kv_null("wan_tx_kbps");
        }
        if self.has_field(VALID_TCP_OFO) {
            w.kv_u64("tcp_ofo_delta", self.tcp_ofo_delta as u64);
        } else {
            w.kv_null("tcp_ofo_delta");
        }
        if self.has_field(VALID_PPU_RED) {
            w.kv_u64("ppu_red_drop_delta", self.ppu_red_drop_delta as u64);
        } else {
            w.kv_null("ppu_red_drop_delta");
        }
        if self.has_field(VALID_WOE_PUNT) {
            w.kv_u64("woe_punt_delta", self.woe_punt_delta as u64);
        } else {
            w.kv_null("woe_punt_delta");
        }
        if self.has_field(VALID_OPTICAL) && self.optical_rx_dbm_x100 != i16::MIN {
            w.kv_f64("optical_rx_dbm", self.optical_rx_dbm_x100 as f64 / 100.0, 2);
            if self.optical_tx_dbm_x100 != i16::MIN {
                w.kv_f64("optical_tx_dbm", self.optical_tx_dbm_x100 as f64 / 100.0, 2);
            } else {
                w.kv_null("optical_tx_dbm");
            }
        } else {
            w.kv_null("optical_rx_dbm");
            w.kv_null("optical_tx_dbm");
        }
        if self.has_field(VALID_THERMAL) && self.soc_temp_c_x10 != i16::MIN {
            w.kv_f64("soc_temp_c", self.soc_temp_c_x10 as f64 / 10.0, 1);
        } else {
            w.kv_null("soc_temp_c");
        }
        if self.has_field(VALID_RATE_SLOTS) {
            w.kv_u64("hw_rate_slots_used", self.hw_rate_slots_used as u64);
        } else {
            w.kv_null("hw_rate_slots_used");
        }
        if self.has_field(VALID_SEC_HW) {
            w.kv_u64("sec_hw_pkts_delta", self.sec_hw_pkts_delta as u64);
            w.kv_u64("sec_fallback_delta", self.sec_fallback_delta as u64);
        } else {
            w.kv_null("sec_hw_pkts_delta");
            w.kv_null("sec_fallback_delta");
        }
        w.kv_u64("crc32", self.crc32 as u64);
        w.end_obj();
    }
}

/// Conntrack bounded observation for one tick (omitted during unattended 1 Hz ticks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConntrackObservation {
    pub complete: bool,
    pub total: u32,
    pub hw_offload: u32,
    pub sw_offload: u32,
}

/// Raw counter reading fed into `BlackboxEngine::record_raw`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawBlackboxInput {
    pub ts_sec: u64,
    pub uptime_ms: u64,
    pub config_gen: u32,
    pub capability_rev: u32,
    pub cpu_total_x10: Option<u16>,
    pub cpu_softirq_x10: Option<u16>,
    pub mem_avail_kb: Option<u32>,
    pub zram_used_kb: Option<u32>,
    pub conntrack: Option<ConntrackObservation>,
    pub zcam_used: Option<u16>,
    pub zcam_sync_err_total: Option<u64>,
    pub wan_rx_kbps: Option<u32>,
    pub wan_tx_kbps: Option<u32>,
    pub tcp_ofo_total: Option<u64>,
    pub ppu_red_drop_total: Option<u64>,
    pub woe_punt_total: Option<u64>,
    pub mld_ps_err_total: Option<u64>,
    pub optical_rx_dbm_x100: Option<i16>,
    pub optical_tx_dbm_x100: Option<i16>,
    pub soc_temp_c_x10: Option<i16>,
    pub wan_loss_pct_x10: Option<u16>,
    pub active_wan_mask: Option<u16>,
    pub hw_rate_slots_used: Option<u16>,
    pub sec_hw_pkts_total: Option<u64>,
    pub sec_fallback_total: Option<u64>,
    pub fttr_online_onus: Option<u16>,
    pub fttr_stage_max: Option<u8>,
}

/// Tracks monotonic counters and safely flags wraps/resets without bogus underflow spikes.
#[derive(Clone, Debug, Default)]
pub struct DeltaTracker {
    prev_tcp_ofo: Option<u64>,
    prev_ppu_red: Option<u64>,
    prev_woe_punt: Option<u64>,
    prev_mld_ps: Option<u64>,
    prev_zcam_err: Option<u64>,
    prev_sec_hw: Option<u64>,
    prev_sec_fallback: Option<u64>,
}

impl DeltaTracker {
    fn step(prev: &mut Option<u64>, curr: Option<u64>, reset_bit: u32, reset_mask: &mut u32) -> Option<u64> {
        let now = curr?;
        let delta = match *prev {
            Some(old) if now >= old => now - old,
            Some(_) => {
                *reset_mask |= reset_bit;
                0
            }
            None => 0,
        };
        *prev = Some(now);
        Some(delta)
    }

    pub fn compute_frame(
        &mut self,
        input: &RawBlackboxInput,
        sampling_tier: u8,
    ) -> FlightFrame128 {
        let mut f = FlightFrame128::zeroed();
        f.ts_sec = if input.ts_sec != 0 { input.ts_sec } else { realtime_sec() };
        f.uptime_ms = if input.uptime_ms != 0 { input.uptime_ms } else { monotonic_ms() };
        f.config_gen = input.config_gen;
        f.capability_rev = input.capability_rev;
        f.sampling_tier = sampling_tier;

        let mut valid = 0u64;
        let mut anomaly = 0u16;
        let mut reset_mask = 0u32;

        if let Some(cpu) = input.cpu_total_x10 {
            f.cpu_total_x10 = cpu.min(1000);
            f.cpu_softirq_x10 = input.cpu_softirq_x10.unwrap_or(0).min(1000);
            valid |= VALID_CPU;
        }
        if let Some(mem_kb) = input.mem_avail_kb {
            f.mem_avail_kb = mem_kb;
            f.zram_used_kb = input.zram_used_kb.unwrap_or(0);
            f.mem_tier = if mem_kb < 64 * 1024 {
                anomaly |= ANOMALY_MEM_PRESSURE;
                3
            } else if mem_kb < 96 * 1024 {
                anomaly |= ANOMALY_MEM_PRESSURE;
                2
            } else if mem_kb < 128 * 1024 {
                1
            } else {
                0
            };
            valid |= VALID_MEM;
        }
        if let Some(ct) = input.conntrack {
            if ct.complete {
                f.conntrack_complete = 1;
                f.ct_total = ct.total;
                f.ct_hw_offload = ct.hw_offload;
                f.ct_sw_offload = ct.sw_offload;
                valid |= VALID_CONNTRACK;
            }
        }
        if let Some(zcam) = input.zcam_used {
            f.zcam_used = zcam;
            if let Some(d) = Self::step(&mut self.prev_zcam_err, input.zcam_sync_err_total, RESET_ZCAM_ERR, &mut reset_mask) {
                f.zcam_sync_err_delta = d.min(u16::MAX as u64) as u16;
                if d > 0 {
                    anomaly |= ANOMALY_ZCAM_SYNC_ERR;
                }
            }
            valid |= VALID_ZCAM;
        }
        if let (Some(rx), Some(tx)) = (input.wan_rx_kbps, input.wan_tx_kbps) {
            f.wan_rx_kbps = rx;
            f.wan_tx_kbps = tx;
            valid |= VALID_WAN_RATE;
        }
        if let Some(d) = Self::step(&mut self.prev_tcp_ofo, input.tcp_ofo_total, RESET_TCP_OFO, &mut reset_mask) {
            f.tcp_ofo_delta = d.min(u32::MAX as u64) as u32;
            if d >= 500 {
                anomaly |= ANOMALY_TCP_OFO_SPIKE;
            }
            valid |= VALID_TCP_OFO;
        }
        if let Some(d) = Self::step(&mut self.prev_ppu_red, input.ppu_red_drop_total, RESET_PPU_RED, &mut reset_mask) {
            f.ppu_red_drop_delta = d.min(u32::MAX as u64) as u32;
            if d >= 64 {
                anomaly |= ANOMALY_PPU_RED_DROP;
            }
            valid |= VALID_PPU_RED;
        }
        if let Some(d) = Self::step(&mut self.prev_woe_punt, input.woe_punt_total, RESET_WOE_PUNT, &mut reset_mask) {
            f.woe_punt_delta = d.min(u32::MAX as u64) as u32;
            if d >= 256 {
                anomaly |= ANOMALY_WOE_FALLBACK;
            }
            valid |= VALID_WOE_PUNT;
        }
        if let Some(d) = Self::step(&mut self.prev_mld_ps, input.mld_ps_err_total, RESET_MLD_PS, &mut reset_mask) {
            f.mld_ps_err_delta = d.min(u16::MAX as u64) as u16;
            if d >= 16 {
                anomaly |= ANOMALY_MLD_PS_ERR;
            }
            valid |= VALID_MLD_PS;
        }
        if let Some(rx_dbm) = input.optical_rx_dbm_x100 {
            f.optical_rx_dbm_x100 = rx_dbm;
            f.optical_tx_dbm_x100 = input.optical_tx_dbm_x100.unwrap_or(i16::MIN);
            if rx_dbm < -2700 || rx_dbm > -800 {
                anomaly |= ANOMALY_OPTICAL_DRIFT;
            }
            valid |= VALID_OPTICAL;
        }
        if let Some(temp) = input.soc_temp_c_x10 {
            f.soc_temp_c_x10 = temp;
            valid |= VALID_THERMAL;
        }
        if let (Some(loss), Some(mask)) = (input.wan_loss_pct_x10, input.active_wan_mask) {
            f.wan_loss_pct_x10 = loss.min(1000);
            f.active_wan_mask = mask;
            if loss >= 200 {
                anomaly |= ANOMALY_WAN_LOSS;
            }
            valid |= VALID_WAN_STATE;
        }
        if let Some(slots) = input.hw_rate_slots_used {
            f.hw_rate_slots_used = slots.min(32);
            valid |= VALID_RATE_SLOTS;
        }
        if let Some(d) = Self::step(&mut self.prev_sec_hw, input.sec_hw_pkts_total, RESET_SEC_HW, &mut reset_mask) {
            f.sec_hw_pkts_delta = d.min(u32::MAX as u64) as u32;
            if let Some(fb) = Self::step(&mut self.prev_sec_fallback, input.sec_fallback_total, RESET_SEC_FALLBACK, &mut reset_mask) {
                f.sec_fallback_delta = fb.min(u32::MAX as u64) as u32;
                if fb > 0 {
                    anomaly |= ANOMALY_SEC_FALLBACK;
                }
            }
            valid |= VALID_SEC_HW;
        }
        if let Some(onus) = input.fttr_online_onus {
            f.fttr_online_onus = onus;
            f.fttr_stage_max = input.fttr_stage_max.unwrap_or(0);
            valid |= VALID_FTTR;
        }

        if reset_mask != 0 {
            anomaly |= ANOMALY_COUNTER_RESET;
        }
        f.valid_mask = valid;
        f.anomaly_flags = anomaly;
        f.counter_reset_mask = reset_mask;
        f
    }
}

/// Fixed 1024-slot (`128 KiB`) pure-RAM ring buffer for continuous 1 Hz sampling.
#[derive(Clone, Debug)]
pub struct BlackboxRing {
    slots: Box<[FlightFrame128]>,
    head: usize,
    len: usize,
    next_seq: u64,
    overwritten: u64,
}

impl Default for BlackboxRing {
    fn default() -> Self {
        Self::new()
    }
}

impl BlackboxRing {
    /// Pre-allocates exactly `1024 x 128 B = 131,072 B` (128 KiB) once in RAM.
    pub fn new() -> Self {
        Self {
            slots: vec![FlightFrame128::zeroed(); BLACKBOX_RING_CAPACITY].into_boxed_slice(),
            head: 0,
            len: 0,
            next_seq: 1,
            overwritten: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        BLACKBOX_RING_CAPACITY
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn overwritten_count(&self) -> u64 {
        self.overwritten
    }

    /// Exact RAM byte footprint of the preallocated ring array (`131,072 B`).
    pub fn ram_bytes(&self) -> usize {
        self.slots.len() * std::mem::size_of::<FlightFrame128>()
    }

    /// Push one frame (zero heap allocations, zero disk I/O).
    pub fn push(&mut self, mut frame: FlightFrame128) -> FlightFrame128 {
        frame.seq = self.next_seq;
        self.next_seq += 1;
        frame.frame_version = BLACKBOX_FRAME_VERSION;
        frame.finalize_crc();

        if self.len == BLACKBOX_RING_CAPACITY {
            self.overwritten += 1;
        } else {
            self.len += 1;
        }
        self.slots[self.head] = frame;
        self.head = (self.head + 1) % BLACKBOX_RING_CAPACITY;
        frame
    }

    /// Returns the most recent frame, if any.
    pub fn latest(&self) -> Option<FlightFrame128> {
        if self.len == 0 {
            return None;
        }
        let idx = (self.head + BLACKBOX_RING_CAPACITY - 1) % BLACKBOX_RING_CAPACITY;
        Some(self.slots[idx])
    }

    /// Returns all buffered frames in strict chronological order (oldest -> newest).
    pub fn chronological(&self) -> Vec<FlightFrame128> {
        let mut out = Vec::with_capacity(self.len);
        if self.len == 0 {
            return out;
        }
        let start = if self.len == BLACKBOX_RING_CAPACITY {
            self.head
        } else {
            0
        };
        for i in 0..self.len {
            let idx = (start + i) % BLACKBOX_RING_CAPACITY;
            out.push(self.slots[idx]);
        }
        out
    }

    /// Returns up to `limit` chronological frames with `frame.seq > since_seq`.
    pub fn frames_since(&self, since_seq: u64, limit: usize) -> Vec<FlightFrame128> {
        let all = self.chronological();
        let iter = all.into_iter().filter(|f| f.seq > since_seq);
        if limit == 0 {
            iter.collect()
        } else {
            let filtered: Vec<_> = iter.collect();
            if filtered.len() > limit {
                filtered[filtered.len() - limit..].to_vec()
            } else {
                filtered
            }
        }
    }
}

/// Summary metadata for a two-phase freeze window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeMetadata {
    pub freeze_id: u64,
    pub reason: String,
    pub trigger_seq: u64,
    pub trigger_ts_sec: u64,
    pub pre_trigger_count: usize,
    pub post_trigger_count: usize,
    pub sealed: bool,
    pub active: bool,
}

/// Lazily-allocated 512-slot (`64 KiB`) pure-RAM two-phase freeze window
/// (`0` bytes allocated in steady state until [`Self::trigger`] is invoked).
///
/// Pre-trigger slots contain ONLY genuine historical frames copied verbatim from
/// `BlackboxRing` (zero retroactive fabrication). Post-trigger slots capture
/// subsequent elevated-cadence frames until sealed or full.
#[derive(Clone, Debug)]
pub struct FreezeWindow {
    slots: Option<Box<[FlightFrame128]>>,
    freeze_id: u64,
    reason: String,
    trigger_seq: u64,
    trigger_ts_sec: u64,
    pre_count: usize,
    post_count: usize,
    active: bool,
    sealed: bool,
}

impl Default for FreezeWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl FreezeWindow {
    pub fn new() -> Self {
        Self {
            slots: None,
            freeze_id: 0,
            reason: String::new(),
            trigger_seq: 0,
            trigger_ts_sec: 0,
            pre_count: 0,
            post_count: 0,
            active: false,
            sealed: false,
        }
    }

    pub fn ram_bytes(&self) -> usize {
        self.slots
            .as_ref()
            .map_or(0, |s| s.len() * std::mem::size_of::<FlightFrame128>())
    }

    /// Triggers a new freeze window, lazily allocating the `64 KiB` buffer on first use
    /// and copying at most `pre_frames` already-recorded frames verbatim from `ring`
    /// (capped at `BLACKBOX_FREEZE_MAX_PRE = 256`).
    pub fn trigger(
        &mut self,
        reason: &str,
        ring: &BlackboxRing,
        pre_frames: usize,
    ) -> FreezeMetadata {
        let slots = self.slots.get_or_insert_with(|| {
            vec![FlightFrame128::zeroed(); BLACKBOX_FREEZE_CAPACITY].into_boxed_slice()
        });
        self.freeze_id += 1;
        self.reason = reason.chars().take(128).collect();
        let all = ring.chronological();
        let want = pre_frames.min(BLACKBOX_FREEZE_MAX_PRE).min(all.len());
        let start = all.len().saturating_sub(want);
        for (i, frame) in all[start..].iter().enumerate() {
            // Verbatim copy: valid_mask & crc32 preserved untouched (no fabrication).
            slots[i] = *frame;
        }
        self.pre_count = want;
        self.post_count = 0;
        self.trigger_seq = all.last().map(|f| f.seq).unwrap_or(0);
        self.trigger_ts_sec = all.last().map(|f| f.ts_sec).unwrap_or_else(realtime_sec);
        self.active = true;
        self.sealed = false;
        self.metadata()
    }

    /// Appends one post-trigger frame at elevated cadence (`SAMPLING_TIER_POST_FREEZE`).
    pub fn record_post_trigger(&mut self, mut frame: FlightFrame128) -> bool {
        if !self.active || self.sealed {
            return false;
        }
        let Some(ref mut slots) = self.slots else {
            return false;
        };
        let idx = self.pre_count + self.post_count;
        if idx >= BLACKBOX_FREEZE_CAPACITY {
            self.active = false;
            self.sealed = true;
            return false;
        }
        frame.sampling_tier = SAMPLING_TIER_POST_FREEZE;
        frame.finalize_crc();
        slots[idx] = frame;
        self.post_count += 1;
        if self.pre_count + self.post_count >= BLACKBOX_FREEZE_CAPACITY {
            self.active = false;
            self.sealed = true;
        }
        true
    }

    pub fn seal(&mut self) {
        self.active = false;
        self.sealed = true;
    }

    pub fn is_active(&self) -> bool {
        self.active && !self.sealed
    }

    pub fn pre_trigger_frames(&self) -> &[FlightFrame128] {
        match self.slots {
            Some(ref s) => &s[..self.pre_count],
            None => &[],
        }
    }

    pub fn post_trigger_frames(&self) -> &[FlightFrame128] {
        match self.slots {
            Some(ref s) => &s[self.pre_count..self.pre_count + self.post_count],
            None => &[],
        }
    }

    pub fn all_frames(&self) -> &[FlightFrame128] {
        match self.slots {
            Some(ref s) => &s[..self.pre_count + self.post_count],
            None => &[],
        }
    }

    pub fn metadata(&self) -> FreezeMetadata {
        FreezeMetadata {
            freeze_id: self.freeze_id,
            reason: self.reason.clone(),
            trigger_seq: self.trigger_seq,
            trigger_ts_sec: self.trigger_ts_sec,
            pre_trigger_count: self.pre_count,
            post_trigger_count: self.post_count,
            sealed: self.sealed,
            active: self.active,
        }
    }
}

/// Complete unattended RAM-only blackbox engine combining the 128 KiB base ring,
/// 64 KiB two-phase freeze window, and wrap-safe delta tracker.
#[derive(Clone, Debug)]
pub struct BlackboxEngine {
    ring: BlackboxRing,
    freeze: FreezeWindow,
    deltas: DeltaTracker,
    unattended_ticks: u64,
    viewer_ticks: u64,
    nand_writes: u64,
}

impl Default for BlackboxEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl BlackboxEngine {
    pub fn new() -> Self {
        Self {
            ring: BlackboxRing::new(),
            freeze: FreezeWindow::new(),
            deltas: DeltaTracker::default(),
            unattended_ticks: 0,
            viewer_ticks: 0,
            nand_writes: 0,
        }
    }

    /// Record one sample tick. Even when `active_viewers == 0`, the unattended 1 Hz
    /// base ring keeps advancing with O(1) counters only (never touching NAND).
    pub fn record_raw(&mut self, input: RawBlackboxInput, active_viewers: usize) -> FlightFrame128 {
        let tier = if active_viewers == 0 {
            self.unattended_ticks += 1;
            SAMPLING_TIER_UNATTENDED_1HZ
        } else {
            self.viewer_ticks += 1;
            SAMPLING_TIER_VIEWER_ACTIVE
        };
        let frame = self.deltas.compute_frame(&input, tier);
        let stored = self.ring.push(frame);
        if self.freeze.is_active() {
            self.freeze.record_post_trigger(stored);
        }
        stored
    }

    /// Trigger a two-phase freeze capture without retroactively inventing fields.
    pub fn trigger_freeze(&mut self, reason: &str, pre_frames: usize) -> FreezeMetadata {
        self.freeze.trigger(reason, &self.ring, pre_frames)
    }

    pub fn seal_freeze(&mut self) {
        self.freeze.seal();
    }

    pub fn ring(&self) -> &BlackboxRing {
        &self.ring
    }

    pub fn freeze(&self) -> &FreezeWindow {
        &self.freeze
    }

    pub fn unattended_ticks(&self) -> u64 {
        self.unattended_ticks
    }

    pub fn viewer_ticks(&self) -> u64 {
        self.viewer_ticks
    }

    /// Always 0 — the blackbox engine never writes to NAND/flash storage.
    pub const fn nand_writes(&self) -> u64 {
        self.nand_writes
    }

    /// True when the two-phase freeze window holds at least one captured frame.
    pub fn has_freeze_frames(&self) -> bool {
        !self.freeze.all_frames().is_empty()
    }

    /// Pure in-memory binary export (`"F4BB"` + u16 version + u16 count + N x 128B frames)
    /// from either the rolling 1024-slot ring (`use_freeze = false`) or the preserved
    /// 512-slot freeze window (`use_freeze = true`).
    pub fn export_binary_source(&self, use_freeze: bool) -> Vec<u8> {
        let frames: Vec<FlightFrame128> = if use_freeze {
            self.freeze.all_frames().to_vec()
        } else {
            self.ring.chronological()
        };
        let mut out = Vec::with_capacity(8 + frames.len() * BLACKBOX_FRAME_BYTES);
        out.extend_from_slice(&BLACKBOX_EXPORT_MAGIC);
        out.extend_from_slice(&BLACKBOX_FRAME_VERSION.to_le_bytes());
        out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
        for f in &frames {
            out.extend_from_slice(&f.to_bytes());
        }
        out
    }

    /// Pure in-memory binary export (`"F4BB"` + u16 version + u16 count + N x 128B frames).
    pub fn export_binary(&self) -> Vec<u8> {
        self.export_binary_source(false)
    }

    /// Decode a binary export back into verified `FlightFrame128` frames.
    pub fn decode_binary_export(data: &[u8]) -> Result<Vec<FlightFrame128>, BlackboxError> {
        if data.len() < 8 {
            return Err(BlackboxError::TruncatedBuffer);
        }
        if data[0..4] != BLACKBOX_EXPORT_MAGIC {
            return Err(BlackboxError::BadMagic);
        }
        let version = u16::from_le_bytes([data[4], data[5]]);
        if version != BLACKBOX_FRAME_VERSION {
            return Err(BlackboxError::UnsupportedVersion(version));
        }
        let count = u16::from_le_bytes([data[6], data[7]]) as usize;
        if data.len() != 8 + count * BLACKBOX_FRAME_BYTES {
            return Err(BlackboxError::TruncatedBuffer);
        }
        let mut frames = Vec::with_capacity(count);
        for i in 0..count {
            let offset = 8 + i * BLACKBOX_FRAME_BYTES;
            let raw: &[u8; BLACKBOX_FRAME_BYTES] = data[offset..offset + BLACKBOX_FRAME_BYTES]
                .try_into()
                .map_err(|_| BlackboxError::TruncatedBuffer)?;
            frames.push(FlightFrame128::from_bytes(raw)?);
        }
        Ok(frames)
    }

    /// Pure in-memory JSON export of up to `limit` latest frames + freeze metadata,
    /// selecting either the rolling ring (`use_freeze = false`) or the preserved
    /// freeze window (`use_freeze = true`).
    pub fn export_json_source(&self, since_seq: u64, limit: usize, use_freeze: bool) -> String {
        let frames: Vec<FlightFrame128> = if use_freeze {
            let filtered: Vec<FlightFrame128> = self
                .freeze
                .all_frames()
                .iter()
                .copied()
                .filter(|f| f.seq > since_seq)
                .collect();
            if limit == 0 || filtered.len() <= limit {
                filtered
            } else {
                filtered[filtered.len() - limit..].to_vec()
            }
        } else {
            self.ring.frames_since(since_seq, limit)
        };
        let fmeta = self.freeze.metadata();
        let mut w = JsonWriter::with_capacity(512 + frames.len() * 320);
        w.begin_obj();
        w.kv_str("source", if use_freeze { "freeze" } else { "ring" });
        w.kv_u64("frame_bytes", BLACKBOX_FRAME_BYTES as u64);
        w.kv_u64("ring_capacity", BLACKBOX_RING_CAPACITY as u64);
        w.kv_u64("ring_ram_bytes", self.ring.ram_bytes() as u64);
        w.kv_u64("freeze_ram_bytes", self.freeze.ram_bytes() as u64);
        w.kv_u64("buffered_frames", self.ring.len() as u64);
        w.kv_u64("overwritten_frames", self.ring.overwritten_count());
        w.kv_u64("unattended_ticks", self.unattended_ticks);
        w.kv_u64("viewer_ticks", self.viewer_ticks);
        w.kv_u64("nand_writes", self.nand_writes);
        w.kv_bool("ram_only_invariant", true);
        w.key_obj("freeze");
        w.kv_u64("freeze_id", fmeta.freeze_id);
        w.kv_str("reason", &fmeta.reason);
        w.kv_u64("trigger_seq", fmeta.trigger_seq);
        w.kv_u64("trigger_ts_sec", fmeta.trigger_ts_sec);
        w.kv_u64("pre_trigger_count", fmeta.pre_trigger_count as u64);
        w.kv_u64("post_trigger_count", fmeta.post_trigger_count as u64);
        w.kv_bool("active", fmeta.active);
        w.kv_bool("sealed", fmeta.sealed);
        w.end_obj();
        w.key_arr("frames");
        for f in &frames {
            f.write_json(&mut w);
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    /// Pure in-memory JSON export of up to `limit` latest frames + freeze metadata.
    pub fn export_json(&self, since_seq: u64, limit: usize) -> String {
        self.export_json_source(since_seq, limit, false)
    }
}

/// Filesystem paths for low-cost O(1) unattended 1 Hz background sampling.
/// Deliberately omits `/proc/net/nf_conntrack` so unattended ticks stay O(1).
#[derive(Clone, Debug)]
pub struct UnattendedPaths {
    pub proc_meminfo: PathBuf,
    pub offload_summary: PathBuf,
    pub proc_netstat: PathBuf,
}

impl Default for UnattendedPaths {
    fn default() -> Self {
        Self::from_root(Path::new("/"))
    }
}

impl UnattendedPaths {
    pub fn from_root(root: &Path) -> Self {
        Self {
            proc_meminfo: root.join("proc/meminfo"),
            offload_summary: root.join("sys/devices/platform/19000000.ethernet/offload_summary"),
            proc_netstat: root.join("proc/net/netstat"),
        }
    }
}

fn read_file_reuse_buf(path: &Path, buf: &mut String) -> bool {
    use std::io::Read;
    buf.clear();
    fs::File::open(path)
        .and_then(|mut f| f.read_to_string(buf))
        .is_ok()
}

fn read_offload_summary_dual_into(path: &Path, buf: &mut String) -> bool {
    let s = path.to_string_lossy();
    const SOC_SUFFIX: &str = "sys/devices/platform/soc/19000000.ethernet/offload_summary";
    const LEGACY_SUFFIX: &str = "sys/devices/platform/19000000.ethernet/offload_summary";
    if let Some(prefix) = s.strip_suffix(LEGACY_SUFFIX) {
        let soc_path = PathBuf::from(format!("{prefix}{SOC_SUFFIX}"));
        if read_file_reuse_buf(&soc_path, buf) {
            return true;
        }
        return read_file_reuse_buf(path, buf);
    }
    if let Some(prefix) = s.strip_suffix(SOC_SUFFIX) {
        if read_file_reuse_buf(path, buf) {
            return true;
        }
        let legacy_path = PathBuf::from(format!("{prefix}{LEGACY_SUFFIX}"));
        return read_file_reuse_buf(&legacy_path, buf);
    }
    read_file_reuse_buf(path, buf)
}

/// Performs one low-cost O(1) unattended tick reusing a thread-local scratch buffer
/// (zero per-tick heap allocations, never scans `nf_conntrack`, and never writes NAND).
pub fn sample_unattended_o1(
    paths: &UnattendedPaths,
    config_gen: u32,
    capability_rev: u32,
) -> RawBlackboxInput {
    use std::cell::RefCell;
    thread_local! {
        static UNATTENDED_SCRATCH: RefCell<String> = RefCell::new(String::with_capacity(4096));
    }

    let mut raw = RawBlackboxInput {
        ts_sec: realtime_sec(),
        uptime_ms: monotonic_ms(),
        config_gen,
        capability_rev,
        ..RawBlackboxInput::default()
    };

    UNATTENDED_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();

        if read_file_reuse_buf(&paths.proc_meminfo, &mut buf) {
            for line in buf.lines() {
                if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    if let Some(kb) = rest
                        .split_ascii_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        raw.mem_avail_kb = Some(kb);
                    }
                    break;
                }
            }
        }

        if read_offload_summary_dual_into(&paths.offload_summary, &mut buf) {
            let mut ready = false;
            let mut zcam_used = None;
            let mut sync_err = None;
            for tok in buf.split_ascii_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    match k {
                        "ready" => ready = v == "1",
                        "zcam_used" => zcam_used = v.parse::<u16>().ok(),
                        "sync_error" | "error" => sync_err = v.parse::<u64>().ok(),
                        _ => {}
                    }
                }
            }
            if ready {
                raw.zcam_used = zcam_used;
                raw.zcam_sync_err_total = sync_err;
            }
        }

        if read_file_reuse_buf(&paths.proc_netstat, &mut buf) {
            let parsed = crate::sampler::parse_proc_netstat(&buf);
            raw.tcp_ofo_total = Some(parsed.tcp_ofo_queue);
        }
    });

    raw
}

#[cfg(test)]
mod v420_tests {
    use super::*;

    #[test]
    fn offload_summary_dual_path_prefers_soc_and_falls_back_to_legacy() {
        let base = std::env::temp_dir().join(format!(
            "zwrt_flight_dual_offload_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let _ = fs::remove_dir_all(&base);
        let soc_file = base.join("sys/devices/platform/soc/19000000.ethernet/offload_summary");
        let legacy_file = base.join("sys/devices/platform/19000000.ethernet/offload_summary");
        fs::create_dir_all(soc_file.parent().unwrap()).unwrap();
        fs::create_dir_all(legacy_file.parent().unwrap()).unwrap();

        // Only legacy exists -> must read legacy
        fs::write(&legacy_file, "ready=1 zcam_used=11 sync_error=2\n").unwrap();
        let paths = UnattendedPaths::from_root(&base);
        let raw_legacy = sample_unattended_o1(&paths, 1, 1);
        assert_eq!(raw_legacy.zcam_used, Some(11));
        assert_eq!(raw_legacy.zcam_sync_err_total, Some(2));

        // When /soc/ path also exists -> /soc/ takes priority (real G100 kernel path)
        fs::write(&soc_file, "ready=1 zcam_used=42 sync_error=5\n").unwrap();
        let raw_soc = sample_unattended_o1(&paths, 1, 1);
        assert_eq!(raw_soc.zcam_used, Some(42));
        assert_eq!(raw_soc.zcam_sync_err_total, Some(5));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn export_source_freeze_preserves_frozen_frames_across_json_and_binary() {
        let mut bb = BlackboxEngine::new();
        for i in 1..=5u32 {
            let raw = RawBlackboxInput {
                ts_sec: 1_700_000_000 + i as u64,
                uptime_ms: i as u64 * 1000,
                mem_avail_kb: Some(100_000 + i),
                zcam_used: Some(i as u16),
                ..RawBlackboxInput::default()
            };
            bb.record_raw(raw, 0);
        }
        assert!(!bb.has_freeze_frames());
        let meta = bb.trigger_freeze("incident_test", 10);
        assert!(meta.active);
        assert!(bb.has_freeze_frames());

        // Record 2 post-trigger frames and seal
        for i in 6..=7u32 {
            bb.record_raw(
                RawBlackboxInput {
                    ts_sec: 1_700_000_000 + i as u64,
                    uptime_ms: i as u64 * 1000,
                    zcam_used: Some(i as u16),
                    ..RawBlackboxInput::default()
                },
                0,
            );
        }
        bb.seal_freeze();
        assert!(bb.freeze().metadata().sealed);

        // Push more ring frames after seal — frozen snapshot must remain unchanged
        for i in 8..=12u32 {
            bb.record_raw(
                RawBlackboxInput {
                    ts_sec: 1_700_000_000 + i as u64,
                    uptime_ms: i as u64 * 1000,
                    zcam_used: Some(i as u16),
                    ..RawBlackboxInput::default()
                },
                0,
            );
        }

        let freeze_json = bb.export_json_source(0, 1024, true);
        assert!(freeze_json.contains("\"source\":\"freeze\""), "{freeze_json}");
        assert!(freeze_json.contains("\"seq\":7,"), "{freeze_json}");
        assert!(!freeze_json.contains("\"seq\":8,"), "{freeze_json}");
        let ring_json = bb.export_json_source(0, 1024, false);
        assert!(ring_json.contains("\"source\":\"ring\""), "{ring_json}");
        assert!(ring_json.contains("\"seq\":12,"), "{ring_json}");

        let freeze_bin = bb.export_binary_source(true);
        let decoded_freeze = BlackboxEngine::decode_binary_export(&freeze_bin).unwrap();
        assert_eq!(decoded_freeze.len(), 7);
        assert_eq!(decoded_freeze.last().unwrap().seq, 7);

        let ring_bin = bb.export_binary_source(false);
        let decoded_ring = BlackboxEngine::decode_binary_export(&ring_bin).unwrap();
        assert_eq!(decoded_ring.len(), 12);
    }
}
