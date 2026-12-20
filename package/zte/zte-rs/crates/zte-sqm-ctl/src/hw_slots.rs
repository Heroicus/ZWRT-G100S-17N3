// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 Hardware MAC Rate-Limit Slot Manager (P0-06).
//!
//! Enforces ZX279133 NPU MAC meter hardware capacity (`MAX_HW_RATE_SLOTS = 32`,
//! matching `K/340:29`, `K/380:186-231`, and `ZTE_NPU_CTL_MAX_CLIENTS`):
//! - Adding a 33rd distinct MAC hard rate-limit rule returns structured
//!   [`SlotAllocationError::HardwareSlotsExhausted`] by default.
//! - NEVER auto-evicts existing rules.
//! - NEVER silently downgrades to software `tc`/`nft` rate limiting.
//! - NEVER auto-releases offline client slots (offline slots remain reserved until
//!   explicitly released by the operator).
//! - Tracks `online`, `offline`, and `programmed` counters independently so the UI
//!   and `ferro-apid` never conflate saved rules (`count=32`) with hardware-programmed
//!   rules (`programmed=true`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use zte_sys::json::JsonWriter;
use zte_sys::uapi_npu::{zte_npu_clients_resp, ZTE_NPU_CTL_MAX_CLIENTS};

use crate::parse::{format_mac_str, parse_mac_str};
use crate::uci::UciDoc;

/// Hardware capacity ceiling for ZX279133 NPU per-MAC rate-limit meters.
pub const MAX_HW_RATE_SLOTS: usize = 32;

const _: () = assert!(MAX_HW_RATE_SLOTS == ZTE_NPU_CTL_MAX_CLIENTS);

/// Explicit rate conversion: UI/UCI `kbit/s` -> canonical API `bit/s` (`* 1000`).
pub fn kbps_to_bit_s(kbps: u32) -> u64 {
    (kbps as u64).saturating_mul(1000)
}

/// Explicit rate conversion: canonical API `bit/s` -> ZX279133 UAPI `bytes/s` (`/ 8`).
pub fn bit_s_to_npu_bytes_per_sec(bit_s: u64) -> u64 {
    bit_s / 8
}

/// Explicit rate conversion: UI/UCI `kbit/s` -> ZX279133 UAPI `bytes/s` (`* 125`).
///
/// Note: kernel UAPI struct fields `upload_bps` / `download_bps` carry bytes/sec
/// (`1 kbit/s = 1000 bit/s = 125 bytes/s`).
pub fn kbps_to_npu_bytes_per_sec(kbps: u32) -> u64 {
    (kbps as u64).saturating_mul(125)
}

/// Explicit rate conversion: ZX279133 UAPI `bytes/s` -> UI/UCI `kbit/s` (`* 8 / 1000`).
pub fn npu_bytes_per_sec_to_kbps(bytes_per_sec: u64) -> u64 {
    bytes_per_sec.saturating_mul(8) / 1000
}

/// Five-state lifecycle for a hardware MAC rate-limit slot (GPT Review §2.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwSlotState {
    /// Rule saved, client MAC is currently offline (slot stays reserved, never auto-freed).
    ConfiguredOffline,
    /// Slot allocated in NPU table, waiting for hardware host entry (`programmed=false`).
    AllocatedPendingHw,
    /// Hardware MAC meter programmed (`programmed=true, error=0`).
    HwProgrammed,
    /// Hardware programmed AND active metered traffic evidence observed.
    HwEnforcedObserved,
    /// Kernel reported a hardware programming error.
    HwError { errno: i32 },
}

impl HwSlotState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfiguredOffline => "configured_offline",
            Self::AllocatedPendingHw => "allocated_pending_hw",
            Self::HwProgrammed => "hw_programmed",
            Self::HwEnforcedObserved => "hw_enforced_observed",
            Self::HwError { .. } => "hw_error",
        }
    }
}

/// Single managed hardware rate-limit slot entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwRateSlotEntry {
    pub mac: [u8; 6],
    pub slot: Option<u8>,
    pub up_kbps: u32,
    pub down_kbps: u32,
    pub burst_bytes: u32,
    pub online: bool,
    pub programmed: bool,
    pub error: i32,
    pub observed_metered: bool,
}

impl HwRateSlotEntry {
    pub fn state(&self) -> HwSlotState {
        if self.error != 0 {
            HwSlotState::HwError { errno: self.error }
        } else if self.programmed && self.observed_metered {
            HwSlotState::HwEnforcedObserved
        } else if self.programmed {
            HwSlotState::HwProgrammed
        } else if !self.online {
            HwSlotState::ConfiguredOffline
        } else {
            HwSlotState::AllocatedPendingHw
        }
    }
}

/// Separated online / offline / hardware-programmed capacity counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwSlotCounts {
    pub used: usize,
    pub max: usize,
    pub online: usize,
    pub offline: usize,
    pub programmed: usize,
    pub pending_hw: usize,
    pub failed_hw: usize,
}

impl HwSlotCounts {
    pub fn remaining(&self) -> usize {
        self.max.saturating_sub(self.used)
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_u64("used", self.used as u64);
        w.kv_u64("max", self.max as u64);
        w.kv_u64("remaining", self.remaining() as u64);
        w.kv_u64("online", self.online as u64);
        w.kv_u64("offline", self.offline as u64);
        w.kv_u64("programmed", self.programmed as u64);
        w.kv_u64("pending_hw", self.pending_hw as u64);
        w.kv_u64("failed_hw", self.failed_hw as u64);
        w.end_obj();
        w.into_string()
    }
}

/// Outcome of a successful slot allocation or in-place update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotMutationOutcome {
    AllocatedNew { used: usize, max: usize },
    UpdatedExisting { used: usize, max: usize },
}

/// Structured error returned when hardware rate-limit slot allocation fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotAllocationError {
    /// All 32 hardware MAC rate-limit slots are occupied.
    /// Default policy: REJECT 33rd rule; never auto-evict, never silently fall back
    /// to software shaping, and never auto-release offline client slots.
    HardwareSlotsExhausted {
        used: usize,
        max: usize,
        online: usize,
        offline: usize,
        programmed: usize,
    },
    /// Unicast MAC address validation failed (zero, broadcast, or multicast).
    InvalidMac(String),
    /// Both upload and download rates were zero (use explicit `release` instead).
    ZeroRateLimit,
    /// Underlying kernel ioctl returned a non-ENOSPC error.
    KernelError { errno: i32, message: String },
}

impl SlotAllocationError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::HardwareSlotsExhausted { .. } => "HARDWARE_SLOTS_EXHAUSTED",
            Self::InvalidMac(_) => "INVALID_MAC",
            Self::ZeroRateLimit => "ZERO_RATE_LIMIT",
            Self::KernelError { .. } => "KERNEL_ERROR",
        }
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("error_code", self.error_code());
        w.kv_str("message", &self.to_string());
        match self {
            Self::HardwareSlotsExhausted {
                used,
                max,
                online,
                offline,
                programmed,
            } => {
                w.kv_u64("used", *used as u64);
                w.kv_u64("max", *max as u64);
                w.kv_u64("online", *online as u64);
                w.kv_u64("offline", *offline as u64);
                w.kv_u64("programmed", *programmed as u64);
                w.kv_bool("auto_evict", false);
                w.kv_bool("silent_sw_fallback", false);
                w.kv_bool("auto_release_offline", false);
                w.key_arr("available_actions");
                w.val_str("manage_existing_rules");
                w.val_str("cancel");
                w.end_arr();
            }
            Self::InvalidMac(raw) => {
                w.kv_str("mac", raw);
            }
            Self::ZeroRateLimit => {}
            Self::KernelError { errno, message } => {
                w.kv_i64("errno", *errno as i64);
                w.kv_str("kernel_message", message);
            }
        }
        w.end_obj();
        w.into_string()
    }
}

impl fmt::Display for SlotAllocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HardwareSlotsExhausted {
                used,
                max,
                online,
                offline,
                programmed,
            } => write!(
                f,
                "hardware rate-limit slots exhausted ({used}/{max}; online={online}, offline={offline}, programmed={programmed}): \
                 refusing 33rd rule without auto-eviction, silent software fallback, or offline slot release"
            ),
            Self::InvalidMac(m) => write!(f, "invalid unicast MAC address '{m}'"),
            Self::ZeroRateLimit => {
                write!(f, "cannot allocate hardware rate-limit slot with 0/0 kbps")
            }
            Self::KernelError { errno, message } => {
                write!(f, "kernel hardware rate-limit error (errno={errno}): {message}")
            }
        }
    }
}

impl std::error::Error for SlotAllocationError {}

/// Strict 32-slot ZX279133 NPU hardware rate-limit slot manager.
#[derive(Clone, Debug, Default)]
pub struct HwRateSlotManager {
    entries: BTreeMap<[u8; 6], HwRateSlotEntry>,
}

impl HwRateSlotManager {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Reconstruct current slot occupancy from persisted UCI `host_limit` sections,
    /// live kernel `/dev/zx279133-ctl` `GET_CLIENTS` snapshot, and currently online MACs
    /// (from ARP / IPv6 neighbor / live MAC telemetry).
    pub fn from_snapshot(
        uci_doc: Option<&UciDoc>,
        hw_resp: Option<&zte_npu_clients_resp>,
        online_macs: &[[u8; 6]],
    ) -> Self {
        let online_set: BTreeSet<[u8; 6]> = online_macs.iter().copied().collect();
        let mut mgr = Self::new();

        // 1. Persisted UCI `host_limit` rules (covers offline devices whose slots stay reserved)
        if let Some(doc) = uci_doc {
            for s in &doc.secs {
                if s.stype != "host_limit" {
                    continue;
                }
                let Some(mac) = parse_mac_str(s.get("mac", "")) else {
                    continue;
                };
                let up_kbps = s.get_u32("up_kbps", 0);
                let down_kbps = s.get_u32("down_kbps", 0);
                if up_kbps == 0 && down_kbps == 0 {
                    continue;
                }
                mgr.entries.insert(
                    mac,
                    HwRateSlotEntry {
                        mac,
                        slot: None,
                        up_kbps,
                        down_kbps,
                        burst_bytes: 0,
                        online: online_set.contains(&mac),
                        programmed: false,
                        error: 0,
                        observed_metered: false,
                    },
                );
            }
        }

        // 2. Merge live kernel NPU client-limit table (`programmed`, `slot`, `error`)
        if let Some(resp) = hw_resp {
            let cnt = (resp.count as usize).min(ZTE_NPU_CTL_MAX_CLIENTS);
            for ce in &resp.entries[..cnt] {
                if ce.mac == [0u8; 6] || (ce.mac[0] & 0x01) != 0 {
                    continue;
                }
                if ce.upload_bps == 0 && ce.download_bps == 0 {
                    continue;
                }
                let up_kbps = npu_bytes_per_sec_to_kbps(ce.upload_bps).min(u32::MAX as u64) as u32;
                let down_kbps =
                    npu_bytes_per_sec_to_kbps(ce.download_bps).min(u32::MAX as u64) as u32;
                let is_online = online_set.contains(&ce.mac);
                let programmed = ce.programmed != 0 && ce.error == 0;
                mgr.entries
                    .entry(ce.mac)
                    .and_modify(|e| {
                        e.slot = Some(ce.slot);
                        e.burst_bytes = ce.burst_bytes;
                        e.programmed = programmed;
                        e.error = ce.error;
                        e.online = is_online;
                        if e.up_kbps == 0 && e.down_kbps == 0 {
                            e.up_kbps = up_kbps;
                            e.down_kbps = down_kbps;
                        }
                    })
                    .or_insert(HwRateSlotEntry {
                        mac: ce.mac,
                        slot: Some(ce.slot),
                        up_kbps,
                        down_kbps,
                        burst_bytes: ce.burst_bytes,
                        online: is_online,
                        programmed,
                        error: ce.error,
                        observed_metered: false,
                    });
            }
        }

        mgr
    }

    /// Compute separated `used`, `online`, `offline`, `programmed`, `pending_hw`, `failed_hw` counts.
    pub fn counts(&self) -> HwSlotCounts {
        let used = self.entries.len();
        let mut online = 0usize;
        let mut offline = 0usize;
        let mut programmed = 0usize;
        let mut pending_hw = 0usize;
        let mut failed_hw = 0usize;

        for e in self.entries.values() {
            if e.online {
                online += 1;
            } else {
                offline += 1;
            }
            if e.error != 0 {
                failed_hw += 1;
            } else if e.programmed {
                programmed += 1;
            } else {
                pending_hw += 1;
            }
        }

        HwSlotCounts {
            used,
            max: MAX_HW_RATE_SLOTS,
            online,
            offline,
            programmed,
            pending_hw,
            failed_hw,
        }
    }

    pub fn contains(&self, mac: &[u8; 6]) -> bool {
        self.entries.contains_key(mac)
    }

    pub fn get(&self, mac: &[u8; 6]) -> Option<&HwRateSlotEntry> {
        self.entries.get(mac)
    }

    pub fn entries(&self) -> Vec<&HwRateSlotEntry> {
        self.entries.values().collect()
    }

    /// Allocate a new hardware rate-limit slot or update an existing slot in-place.
    ///
    /// Hard invariants (P0-06):
    /// - Rejects zero/multicast/broadcast MACs.
    /// - Rejects 0/0 kbps (caller must use [`Self::release`]).
    /// - Updating an already-allocated MAC succeeds even when `used == 32`.
    /// - Adding a 33rd distinct MAC fails with `SlotAllocationError::HardwareSlotsExhausted`
    ///   without mutating any existing entry (no eviction, no offline release, no SW fallback).
    pub fn allocate_or_update(
        &mut self,
        mac: [u8; 6],
        up_kbps: u32,
        down_kbps: u32,
        burst_bytes: u32,
        is_online: bool,
    ) -> Result<SlotMutationOutcome, SlotAllocationError> {
        if mac == [0u8; 6] || (mac[0] & 0x01) != 0 {
            return Err(SlotAllocationError::InvalidMac(format_mac_str(&mac)));
        }
        if up_kbps == 0 && down_kbps == 0 {
            return Err(SlotAllocationError::ZeroRateLimit);
        }

        if let Some(existing) = self.entries.get_mut(&mac) {
            existing.up_kbps = up_kbps;
            existing.down_kbps = down_kbps;
            existing.burst_bytes = burst_bytes;
            existing.online = is_online;
            return Ok(SlotMutationOutcome::UpdatedExisting {
                used: self.entries.len(),
                max: MAX_HW_RATE_SLOTS,
            });
        }

        if self.entries.len() >= MAX_HW_RATE_SLOTS {
            let c = self.counts();
            return Err(SlotAllocationError::HardwareSlotsExhausted {
                used: c.used,
                max: MAX_HW_RATE_SLOTS,
                online: c.online,
                offline: c.offline,
                programmed: c.programmed,
            });
        }

        self.entries.insert(
            mac,
            HwRateSlotEntry {
                mac,
                slot: None,
                up_kbps,
                down_kbps,
                burst_bytes,
                online: is_online,
                programmed: false,
                error: 0,
                observed_metered: false,
            },
        );

        Ok(SlotMutationOutcome::AllocatedNew {
            used: self.entries.len(),
            max: MAX_HW_RATE_SLOTS,
        })
    }

    /// Update hardware programming readback status for an existing slot (from kernel `GET_CLIENTS`).
    pub fn mark_hw_readback(
        &mut self,
        mac: &[u8; 6],
        slot: u8,
        programmed: bool,
        error: i32,
        observed_metered: bool,
    ) -> bool {
        if let Some(entry) = self.entries.get_mut(mac) {
            entry.slot = Some(slot);
            entry.programmed = programmed && error == 0;
            entry.error = error;
            entry.observed_metered = observed_metered && entry.programmed;
            true
        } else {
            false
        }
    }

    /// Explicit operator-initiated release of a slot. Offline slots are ONLY freed here.
    pub fn release(&mut self, mac: &[u8; 6]) -> bool {
        self.entries.remove(mac).is_some()
    }

    /// Serialize full capacity counts and per-slot states for `ferro-apid`.
    pub fn to_json(&self) -> String {
        let c = self.counts();
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_u64("used", c.used as u64);
        w.kv_u64("max", c.max as u64);
        w.kv_u64("remaining", c.remaining() as u64);
        w.kv_u64("online", c.online as u64);
        w.kv_u64("offline", c.offline as u64);
        w.kv_u64("programmed", c.programmed as u64);
        w.kv_u64("pending_hw", c.pending_hw as u64);
        w.kv_u64("failed_hw", c.failed_hw as u64);
        w.kv_str("overflow_policy", "reject_default");
        w.key_arr("slots");
        for e in self.entries.values() {
            w.begin_obj();
            w.kv_str("mac", &format_mac_str(&e.mac));
            if let Some(s) = e.slot {
                w.kv_u64("slot", s as u64);
            } else {
                w.kv_null("slot");
            }
            w.kv_u64("up_kbps", e.up_kbps as u64);
            w.kv_u64("down_kbps", e.down_kbps as u64);
            w.kv_u64("upload_bit_s", kbps_to_bit_s(e.up_kbps));
            w.kv_u64("download_bit_s", kbps_to_bit_s(e.down_kbps));
            w.kv_u64("upload_bytes_per_sec", kbps_to_npu_bytes_per_sec(e.up_kbps));
            w.kv_u64(
                "download_bytes_per_sec",
                kbps_to_npu_bytes_per_sec(e.down_kbps),
            );
            w.kv_u64("burst_bytes", e.burst_bytes as u64);
            w.kv_bool("online", e.online);
            w.kv_bool("programmed", e.programmed);
            w.kv_i64("error", e.error as i64);
            w.kv_str("state", e.state().as_str());
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}
