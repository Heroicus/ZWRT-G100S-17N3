// SPDX-License-Identifier: GPL-2.0-only
//! Unified truth snapshot layer, shared TTL sampling cache, honest three-board
//! capability matrix grounded in live `zte-npu-ctl` / `zte-ota` / `zte-hal` probes,
//! and strict `hw=0` anti-fake-green-light verification.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use zte_npu_ctl::fttr::{
    inspect_olt_ownership_with_root, probe_fttr_capabilities_with, FttrBoardId,
    FttrCapabilityMatrix, FttrSupportTier, OltOwnershipSnapshot,
};
use zte_npu_ctl::wan_ports::{
    probe_usb_wan_offload_with, RealTopologyFs, UsbWanCapabilityReport, UsbWanOffload,
};
use zte_ota::board::{detect_device, FlashTopology, FIT_HARD_LIMIT_BYTES, KERNEL_PARTITION_BYTES};
use zte_sqm_ctl::hw_slots::MAX_HW_RATE_SLOTS as SQM_MAX_HW_RATE_SLOTS;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};

pub const DEFAULT_SNAPSHOT_TTL_MS: u64 = 5000;
pub const DEFAULT_CONNTRACK_SCAN_CAP: usize = 65_536;
pub const MAX_HW_RATE_SLOTS: u32 = SQM_MAX_HW_RATE_SLOTS as u32;

/// Honest hardware capability truth for one ZX279133 board.
///
/// Always carries BOTH canonical `board_id` slug (`g100s-17n3`, `g100p-17n3-256m`, `g100p-17n6`)
/// AND DTS `compatible` (`zte,g100s-17n3`, `zte,g100p-17n3-256m`, `zte,g100p-17n6`).
#[derive(Clone, Debug, PartialEq)]
pub struct BoardCapabilities {
    pub board_id: String,
    pub compatible: String,
    pub model: String,
    pub board_vid: Option<u16>,
    pub compat_version: String,
    pub flash_topology: FlashTopology,
    pub supports_automatic_slot_rollback: bool,
    pub board_maturity: SupportLevel,
    pub non_cma_ram_mib: f64,
    pub tcf_pool_mib: u32,
    pub cpu_opp_max_mhz: u32,
    pub hw_rate_slots_max: u32,
    pub slot_33_policy: &'static str,
    pub usb_wan_d22: SupportLevel,
    pub usb_wan_d22_status: String,
    pub usb_wan_d22_reason: String,
    pub fttr_uni56: SupportLevel,
    pub fttr_vlan_aware_tx: bool,
    pub fttr_live_onu_verified: bool,
    pub fttr_matrix: FttrCapabilityMatrix,
    pub olt_ownership: Option<OltOwnershipSnapshot>,
    pub nand_read_only_guard: bool,
}

impl BoardCapabilities {
    /// Detect board capabilities from `/proc/device-tree/compatible` (or `sysroot`),
    /// cross-checking live `zte-npu-ctl` USB-WAN / FTTR probes, `zte-ota` flash topology,
    /// and `zte-hal` board registry.
    pub fn detect(sysroot: Option<&Path>) -> Self {
        let fs_ops = match sysroot {
            Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
            None => RealTopologyFs::new(),
        };

        let dt_path = resolve_in_sysroot(sysroot, "/proc/device-tree/compatible");
        let compat_entries = fs::read(&dt_path)
            .ok()
            .map(|b| {
                b.split(|&c| c == 0 || c == b'\n')
                    .filter_map(|s| std::str::from_utf8(s).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let mut base = Self::unknown_board();
        for entry in &compat_entries {
            match entry.as_str() {
                "zte,g100s-17n3" | "zte,zxen-g100s-17n3" => {
                    base = Self::g100s_17n3();
                    break;
                }
                "zte,g100p-17n3-256m" | "zte,zxen-g100p-17n3-256m" => {
                    base = Self::g100p_17n3_256m();
                    break;
                }
                "zte,g100p-17n6" | "zte,zxen-g100p-17n6" => {
                    base = Self::g100p_17n6();
                    break;
                }
                _ => {}
            }
        }

        // Cross-check `zte-hal` board profile when available
        if let Some(hal) = zte_hal::find_board(&base.compatible) {
            base.board_vid = Some(hal.board_vid);
            base.cpu_opp_max_mhz = hal.thermal_cpu.max_cpu_mhz;
        }

        // Cross-check live `zte-ota` flash topology / compat_version when `/proc/mtd` exists
        let ota_dev = detect_device(sysroot);
        if let Some(cv) = ota_dev.compat_version {
            base.compat_version = cv;
            base.flash_topology = ota_dev.flash_topology;
            base.supports_automatic_slot_rollback =
                ota_dev.flash_topology.supports_automatic_slot_rollback();
        }

        // Cross-check live `zte-npu-ctl` USB-WAN D-22 SMAC0 probe (never claims D-22 on G100)
        let usb_probe: UsbWanCapabilityReport = probe_usb_wan_offload_with(&fs_ops);
        match usb_probe.status {
            UsbWanOffload::UnsupportedSmac0InUse => {
                base.usb_wan_d22 = SupportLevel::Unsupported;
                base.usb_wan_d22_status = usb_probe.status.as_str().to_string();
                base.usb_wan_d22_reason = "smac0_occupied_by_lan5".to_string();
            }
            UsbWanOffload::UnsupportedPlatformTopology => {
                base.usb_wan_d22 = SupportLevel::Unsupported;
                base.usb_wan_d22_status = usb_probe.status.as_str().to_string();
                if base.board_id != "unknown" {
                    // On known G100 boards without full ethernet@19000000 DTB fixture, preserve SMAC0 truth
                    base.usb_wan_d22_reason = "smac0_occupied_by_lan5".to_string();
                } else {
                    base.usb_wan_d22_reason = usb_probe.reason;
                }
            }
            UsbWanOffload::SupportedD22Active | UsbWanOffload::SupportedD22Available => {
                // Only possible on non-G100 hardware with genuinely free SMAC0
                if base.board_id == "unknown" {
                    base.usb_wan_d22 = SupportLevel::Experimental;
                    base.usb_wan_d22_status = usb_probe.status.as_str().to_string();
                    base.usb_wan_d22_reason = usb_probe.reason;
                }
            }
            UsbWanOffload::Unknown => {
                // Keep conservative board truth (Unsupported on all G100 boards)
                base.usb_wan_d22 = SupportLevel::Unsupported;
            }
        }

        // Cross-check live `zte-npu-ctl` FTTR capability truth matrix + OLT ownership
        let live_fttr = probe_fttr_capabilities_with(&fs_ops);
        if live_fttr.board_id != FttrBoardId::Unknown("device-tree-unavailable".to_string()) {
            base.fttr_matrix = live_fttr;
        }
        base.fttr_uni56 = match base.fttr_matrix.support_tier {
            FttrSupportTier::ExperimentalUni56 => SupportLevel::Experimental,
            FttrSupportTier::Unsupported => SupportLevel::Unsupported,
        };
        base.fttr_vlan_aware_tx = base.fttr_matrix.vlan_aware_tx;
        base.olt_ownership = Some(inspect_olt_ownership_with_root(sysroot));

        // Detect Heyang HYF2GQ4UTACAE SPI-NAND read-only guard dynamically from JEDEC ID
        // (01 25 on mtd0/device/id) instead of hardcoding true for all g100p-17n3-256m units.
        if matches!(base.board_id.as_str(), "g100p-17n3-256m" | "g100s-17n3") {
            base.nand_read_only_guard = is_heyang_nand_read_only(sysroot, &base.board_id);
        }

        base
    }

    pub fn g100s_17n3() -> Self {
        Self {
            board_id: "g100s-17n3".to_string(),
            compatible: "zte,g100s-17n3".to_string(),
            model: "ZTE ZXEN G100S-17N3".to_string(),
            board_vid: Some(14),
            compat_version: "2.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            board_maturity: SupportLevel::Supported,
            non_cma_ram_mib: 389.44,
            tcf_pool_mib: 18,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedSmac0InUse.as_str().to_string(),
            usb_wan_d22_reason: "smac0_occupied_by_lan5".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G100s17n3),
            olt_ownership: None,
            nand_read_only_guard: false,
        }
    }

    pub fn g100p_17n3_256m() -> Self {
        Self {
            board_id: "g100p-17n3-256m".to_string(),
            compatible: "zte,g100p-17n3-256m".to_string(),
            model: "ZTE ZXEN G100P-17N3 (256 MiB NAND)".to_string(),
            board_vid: Some(10),
            compat_version: "1.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            board_maturity: SupportLevel::Supported,
            non_cma_ram_mib: 407.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedSmac0InUse.as_str().to_string(),
            usb_wan_d22_reason: "smac0_occupied_by_lan5".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G100p17n3_256m),
            olt_ownership: None,
            nand_read_only_guard: true,
        }
    }

    pub fn g100p_17n6() -> Self {
        Self {
            board_id: "g100p-17n6".to_string(),
            compatible: "zte,g100p-17n6".to_string(),
            model: "ZTE ZXEN G100P-17N6".to_string(),
            board_vid: Some(11),
            compat_version: "2.0".to_string(),
            flash_topology: FlashTopology::SingleUbiNoRescue,
            supports_automatic_slot_rollback: false,
            board_maturity: SupportLevel::Experimental,
            non_cma_ram_mib: 407.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::UnsupportedSmac0InUse.as_str().to_string(),
            usb_wan_d22_reason: "smac0_occupied_by_lan5".to_string(),
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::G100p17n6),
            olt_ownership: None,
            nand_read_only_guard: false,
        }
    }

    pub fn unknown_board() -> Self {
        Self {
            board_id: "unknown".to_string(),
            compatible: "unknown".to_string(),
            model: "Unknown ZX279133 Board".to_string(),
            board_vid: None,
            compat_version: "unknown".to_string(),
            flash_topology: FlashTopology::Unsupported,
            supports_automatic_slot_rollback: false,
            board_maturity: SupportLevel::Experimental,
            non_cma_ram_mib: 389.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_status: UsbWanOffload::Unknown.as_str().to_string(),
            usb_wan_d22_reason: "unverified_board_dtb".to_string(),
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            fttr_matrix: FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(
                "unknown".to_string(),
            )),
            olt_ownership: None,
            nand_read_only_guard: false,
        }
    }

    /// Compact deterministic capability revision fingerprint for SSE envelopes & blackbox frames.
    pub fn capability_rev_str(&self) -> String {
        format!("{}:{}", self.board_id, self.compat_version)
    }

    pub fn capability_rev_u16(&self) -> u16 {
        match self.board_id.as_str() {
            "g100s-17n3" => 14,
            "g100p-17n3-256m" => 10,
            "g100p-17n6" => 11,
            _ => 1,
        }
    }

    pub fn write_json(&self, w: &mut JsonWriter) {
        let now_ms = monotonic_ms();
        let receipt = Receipt5D {
            config_saved: true,
            runtime_applied: true,
            hw_programmed: HwProgrammed::NotApplicable,
            evidence_verified: if self.board_id == "unknown" {
                EvidenceLevel::Unknown
            } else {
                EvidenceLevel::Direct
            },
            rollback_ready: true,
            stage: ExecutionStage::Observed,
            health: HealthStatus::Healthy,
            evidence: if self.board_id == "unknown" {
                EvidenceLevel::Unknown
            } else {
                EvidenceLevel::Direct
            },
            freshness: Freshness::Fresh,
            support: self.board_maturity,
            sampled_mono_ms: now_ms,
            ttl_ms: 5000,
            summary: format!("probed board '{}' ({}) capabilities", self.board_id, self.compatible),
        };
        w.begin_obj();
        w.kv_str("board_id", &self.board_id);
        w.kv_str("compatible", &self.compatible);
        w.kv_str("model", &self.model);
        match self.board_vid {
            Some(v) => w.kv_u64("board_vid", v as u64),
            None => w.kv_null("board_vid"),
        }
        w.kv_str("compat_version", &self.compat_version);
        w.kv_str("flash_topology", self.flash_topology.as_str());
        w.kv_bool(
            "supports_automatic_slot_rollback",
            self.supports_automatic_slot_rollback,
        );
        w.kv_u64("kernel_partition_bytes", KERNEL_PARTITION_BYTES);
        w.kv_u64("fit_hard_limit_bytes", FIT_HARD_LIMIT_BYTES);
        w.kv_str("board_maturity", self.board_maturity.as_str());
        w.kv_f64("non_cma_ram_mib", self.non_cma_ram_mib, 2);
        w.kv_u64("tcf_pool_mib", self.tcf_pool_mib as u64);
        w.kv_u64("cpu_opp_max_mhz", self.cpu_opp_max_mhz as u64);
        w.kv_u64("hw_rate_slots_max", self.hw_rate_slots_max as u64);
        w.kv_str("slot_33_policy", self.slot_33_policy);
        // Canonical OpenAPI CapabilitiesResponse enum string fields
        w.kv_str("usb_wan_d22", self.usb_wan_d22.as_str());
        w.kv_str("fttr_uni56", self.fttr_uni56.as_str());
        w.kv_bool("nand_read_only_guard", self.nand_read_only_guard);
        w.key("receipt");
        receipt.write_json(w);
        // Rich structured hardware probe details alongside canonical enum fields
        w.key_obj("usb_wan_d22_detail");
        w.kv_str("support", self.usb_wan_d22.as_str());
        w.kv_str("status", &self.usb_wan_d22_status);
        w.kv_str("reason", &self.usb_wan_d22_reason);
        w.end_obj();
        w.key_obj("fttr_detail");
        w.kv_str("support", self.fttr_uni56.as_str());
        w.kv_str("support_tier", self.fttr_matrix.support_tier.as_str());
        w.kv_bool("vlan_aware_tx", self.fttr_vlan_aware_tx);
        w.kv_bool("live_onu_verified", self.fttr_live_onu_verified);
        w.kv_raw("matrix", &self.fttr_matrix.to_json());
        if let Some(ref olt) = self.olt_ownership {
            w.kv_raw("olt_ownership", &olt.to_json());
        }
        w.end_obj();
        w.end_obj();
    }
}

/// Bounded `/proc/net/nf_conntrack` scan strictly separating `[HW_OFFLOAD]` and `[OFFLOAD]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConntrackScan {
    pub complete: bool,
    pub total: u32,
    pub hw_offload: u32,
    pub sw_offload: u32,
}

/// Scan `nf_conntrack` up to `max_entries` lines. Truncated or unreadable tables
/// return `complete = false` so callers report `Unknown` instead of bogus ratios.
pub fn scan_conntrack_bounded<R: BufRead>(mut reader: R, max_entries: usize) -> ConntrackScan {
    let mut line = String::new();
    let mut total: u32 = 0;
    let mut hw: u32 = 0;
    let mut sw: u32 = 0;
    let mut count: usize = 0;

    loop {
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return ConntrackScan::default(),
        };
        if n > 4096 {
            return ConntrackScan::default();
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        count += 1;
        if count > max_entries {
            return ConntrackScan::default();
        }
        total = total.saturating_add(1);
        let has_hw = trimmed.contains("[HW_OFFLOAD]");
        let has_offload = trimmed.contains("[OFFLOAD]");
        if has_hw {
            hw = hw.saturating_add(1);
        } else if has_offload {
            sw = sw.saturating_add(1);
        }
    }

    ConntrackScan {
        complete: true,
        total,
        hw_offload: hw,
        sw_offload: sw,
    }
}

/// Unified single-source-of-truth overview snapshot.
#[derive(Clone, Debug)]
pub struct TruthSnapshot {
    pub sample_seq: u64,
    pub sampled_at_ms: u64,
    pub ts_sec: u64,
    pub ttl_ms: u64,
    pub board: BoardCapabilities,
    pub mem_total_kb: Option<u64>,
    pub mem_avail_kb: Option<u64>,
    pub memory_layout: crate::live_hw::MemoryLayout,
    pub zram_used_kb: Option<u64>,
    pub zcam_ready: Option<bool>,
    pub zcam_used: Option<u32>,
    pub zcam_capacity: u32,
    pub conntrack: ConntrackScan,
    pub hw_offload_pct: Option<f64>,
    pub sw_offload_pct: Option<f64>,
    /// Always `None` (`Unknown`) until hardware byte conservation contract is verified.
    pub byte_offload_pct: Option<f64>,
    pub l2br: crate::live_hw::L2brDebugfsState,
    pub evidence_state: EvidenceLevel,
    pub offload_receipt: Receipt5D,
}

impl TruthSnapshot {
    /// Collect ONE fresh truth snapshot from `sysroot` (or live `/`).
    pub fn collect(
        sysroot: Option<&Path>,
        sample_seq: u64,
        ttl_ms: u64,
        conntrack_cap: usize,
    ) -> Self {
        let sampled_at_ms = monotonic_ms();
        let ts_sec = realtime_sec();
        let board = BoardCapabilities::detect(sysroot);

        let (mem_total_kb, mem_avail_kb) = read_meminfo(sysroot);
        let zram_used_kb = read_zram_used_kb(sysroot);
        let (zcam_ready, zcam_used, zcam_capacity) = read_offload_summary(sysroot);
        let l2br = crate::live_hw::read_l2br_debugfs_state(sysroot);

        let ct_path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
        let conntrack = match fs::File::open(&ct_path) {
            Ok(f) => scan_conntrack_bounded(BufReader::new(f), conntrack_cap),
            Err(_) => ConntrackScan::default(),
        };

        let (hw_offload_pct, sw_offload_pct) = if conntrack.complete && conntrack.total > 0 {
            let total = conntrack.total as f64;
            let hw = (conntrack.hw_offload.min(conntrack.total) as f64) * 100.0 / total;
            let sw = (conntrack.sw_offload.min(conntrack.total) as f64) * 100.0 / total;
            (Some(hw), Some(sw))
        } else {
            (None, None)
        };

        // Strict `hw=0` anti-fake-green-light receipt evaluation (receipts.yaml INV-01 & INV-02),
        // extended to recognize optical L2 hardware bridge mode (`zx279133-l2br`) where bridged
        // traffic bypasses L3 NAT conntrack entirely.
        let (evidence_state, offload_receipt) = if l2br.present
            && !l2br.reject_pon_omci_unmapped.is_empty()
        {
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: HwProgrammed::False,
                    evidence_verified: EvidenceLevel::Direct,
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Degraded,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "L2 optical bridge {} rejected (pon_omci_unmapped); enable l2br_epon_untagged/l2br_gpon_untagged for NPU hardware bridge offload",
                        l2br.reject_pon_omci_unmapped.join(",")
                    ),
                },
            )
        } else if l2br.present
            && l2br.ppu_armed
            && l2br.pon_active_count > 0
            && (!conntrack.complete || conntrack.total == 0 || conntrack.hw_offload == 0)
        {
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: HwProgrammed::True,
                    evidence_verified: EvidenceLevel::Direct,
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "L2 optical bridge hardware offload active (pon_bridges={}, d13u={}, fdb_hw={})",
                        l2br.pon_active_count,
                        if l2br.d13u_armed { 1 } else { 0 },
                        l2br.fdb_hw
                    ),
                },
            )
        } else if !conntrack.complete {
            (
                EvidenceLevel::Unknown,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: if zcam_ready == Some(true) {
                        HwProgrammed::True
                    } else {
                        HwProgrammed::Unknown
                    },
                    evidence_verified: EvidenceLevel::Unknown,
                    rollback_ready: true,
                    stage: ExecutionStage::Programmed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Unknown,
                    freshness: Freshness::Missing,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: "conntrack scan unavailable or truncated; offload ratio is Unknown"
                        .to_string(),
                },
            )
        } else if conntrack.total == 0 {
            (
                EvidenceLevel::Unknown,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: if zcam_ready == Some(true) {
                        HwProgrammed::True
                    } else {
                        HwProgrammed::Unknown
                    },
                    evidence_verified: EvidenceLevel::Unknown,
                    rollback_ready: true,
                    stage: ExecutionStage::Programmed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Unknown,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: "no active tracked connections; hardware offload ratio is Unknown"
                        .to_string(),
                },
            )
        } else if conntrack.hw_offload == 0 {
            // Active connections exist (possibly software [OFFLOAD]),
            // but hardware [HW_OFFLOAD] is strictly 0. NEVER fabricate 100% or green.
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: HwProgrammed::False,
                    evidence_verified: EvidenceLevel::Direct,
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Degraded,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "hw_offload=0 across {} active flows (sw_offload={}); hardware path not active",
                        conntrack.total, conntrack.sw_offload
                    ),
                },
            )
        } else {
            let zcam_ok = zcam_ready == Some(true);
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: true,
                    runtime_applied: true,
                    hw_programmed: if zcam_ok {
                        HwProgrammed::True
                    } else {
                        HwProgrammed::Unknown
                    },
                    evidence_verified: if zcam_ok {
                        EvidenceLevel::Direct
                    } else {
                        EvidenceLevel::Correlated
                    },
                    rollback_ready: true,
                    stage: ExecutionStage::Observed,
                    health: HealthStatus::Healthy,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    sampled_mono_ms: sampled_at_ms,
                    ttl_ms,
                    summary: format!(
                        "direct conntrack [HW_OFFLOAD] {}/{} flows (sw_offload={})",
                        conntrack.hw_offload, conntrack.total, conntrack.sw_offload
                    ),
                },
            )
        };

        Self {
            sample_seq,
            sampled_at_ms,
            ts_sec,
            ttl_ms,
            board,
            mem_total_kb,
            mem_avail_kb,
            memory_layout: crate::live_hw::MemoryLayout::detect(sysroot, mem_total_kb.unwrap_or(0)),
            zram_used_kb,
            zcam_ready,
            zcam_used,
            zcam_capacity,
            conntrack,
            hw_offload_pct,
            sw_offload_pct,
            byte_offload_pct: None,
            l2br,
            evidence_state,
            offload_receipt,
        }
    }

    pub fn to_json(&self, cache_hits: u64, now_ms: u64) -> String {
        self.to_json_with_gen(cache_hits, now_ms, 0)
    }

    pub fn to_json_with_gen(&self, cache_hits: u64, now_ms: u64, config_gen: u64) -> String {
        let age_ms = now_ms.saturating_sub(self.sampled_at_ms);
        let freshness = if !self.conntrack.complete && self.mem_avail_kb.is_none() {
            Freshness::Missing
        } else if age_ms > self.ttl_ms {
            Freshness::Stale
        } else {
            Freshness::Fresh
        };

        let mut w = JsonWriter::with_capacity(2560);
        w.begin_obj();
        // Canonical OpenAPI OverviewResponse top-level required fields
        w.kv_str("board_id", &self.board.board_id);
        w.kv_str("compatible", &self.board.compatible);
        w.kv_u64("config_gen", config_gen);
        w.key("receipt");
        self.offload_receipt.write_json(&mut w);
        w.kv_u64("sample_seq", self.sample_seq);
        w.kv_u64("sampled_at_ms", self.sampled_at_ms);
        w.kv_u64("mono_ms", now_ms);
        w.kv_u64("ts_sec", self.ts_sec);
        w.kv_u64("ttl_ms", self.ttl_ms);
        w.kv_u64("age_ms", age_ms);
        w.kv_u64("shared_cache_hits", cache_hits);
        w.kv_str("freshness", freshness.as_str());
        w.kv_str("evidence_state", self.evidence_state.as_str());
        w.key("board");
        self.board.write_json(&mut w);

        w.key_obj("memory");
        match self.mem_total_kb {
            Some(v) => w.kv_u64("total_kb", v),
            None => w.kv_null("total_kb"),
        }
        match self.mem_avail_kb {
            Some(v) => w.kv_u64("available_kb", v),
            None => w.kv_null("available_kb"),
        }
        self.memory_layout.write_json(&mut w);
        match self.zram_used_kb {
            Some(v) => w.kv_u64("zram_used_kb", v),
            None => w.kv_null("zram_used_kb"),
        }
        w.end_obj();

        w.key_obj("npu");
        match self.zcam_ready {
            Some(v) => w.kv_bool("zcam_ready", v),
            None => w.kv_null("zcam_ready"),
        }
        match self.zcam_used {
            Some(v) => w.kv_u64("zcam_used", v as u64),
            None => w.kv_null("zcam_used"),
        }
        w.kv_u64("zcam_capacity", self.zcam_capacity as u64);
        w.kv_bool("conntrack_complete", self.conntrack.complete);
        if self.conntrack.complete {
            w.kv_u64("ct_total", self.conntrack.total as u64);
            w.kv_u64("ct_hw_offload", self.conntrack.hw_offload as u64);
            w.kv_u64("ct_sw_offload", self.conntrack.sw_offload as u64);
        } else {
            w.kv_null("ct_total");
            w.kv_null("ct_hw_offload");
            w.kv_null("ct_sw_offload");
        }
        match self.hw_offload_pct {
            Some(v) => w.kv_f64("hw_offload_pct", v, 2),
            None => w.kv_null("hw_offload_pct"),
        }
        match self.sw_offload_pct {
            Some(v) => w.kv_f64("sw_offload_pct", v, 2),
            None => w.kv_null("sw_offload_pct"),
        }
        // Hardware byte offload percentage is strictly Unknown in 4.0 initial release.
        match self.byte_offload_pct {
            Some(v) => w.kv_f64("byte_offload_pct", v, 2),
            None => w.kv_null("byte_offload_pct"),
        }
        w.kv_str("byte_offload_evidence", EvidenceLevel::Unknown.as_str());
        if self.l2br.present {
            w.kv_bool("l2br_ppu_armed", self.l2br.ppu_armed);
            w.kv_bool("l2br_d13u_armed", self.l2br.d13u_armed);
            w.kv_u64("l2br_pon_bridges", self.l2br.pon_active_count as u64);
            w.kv_u64("l2br_fdb_hw", self.l2br.fdb_hw as u64);
            w.kv_u64(
                "l2br_unmapped_rejects",
                self.l2br.reject_pon_omci_unmapped.len() as u64,
            );
        }
        w.end_obj();

        w.key("offload_receipt");
        self.offload_receipt.write_json(&mut w);
        w.end_obj();
        w.into_string()
    }
}

struct CachedInner {
    snapshot: Option<TruthSnapshot>,
    sample_count: u64,
    cache_hits: u64,
}

/// Single shared truth sampler with TTL caching so concurrent REST/SSE readers
/// never multiply expensive `/proc/net/nf_conntrack` scans.
pub struct SharedSnapshotCache {
    sysroot: Option<PathBuf>,
    ttl_ms: u64,
    conntrack_cap: usize,
    inner: Mutex<CachedInner>,
}

impl SharedSnapshotCache {
    pub fn new(sysroot: Option<PathBuf>, ttl_ms: u64, conntrack_cap: usize) -> Self {
        Self {
            sysroot,
            ttl_ms: ttl_ms.max(100),
            conntrack_cap: conntrack_cap.max(64),
            inner: Mutex::new(CachedInner {
                snapshot: None,
                sample_count: 0,
                cache_hits: 0,
            }),
        }
    }

    pub fn get_or_refresh(&self) -> (TruthSnapshot, u64) {
        let now_ms = monotonic_ms();
        let mut guard = self.inner.lock().unwrap();
        if let Some(snap) = guard.snapshot.clone() {
            if now_ms.saturating_sub(snap.sampled_at_ms) < self.ttl_ms {
                guard.cache_hits += 1;
                return (snap, guard.cache_hits);
            }
        }
        guard.sample_count += 1;
        let seq = guard.sample_count;
        let snap = TruthSnapshot::collect(
            self.sysroot.as_deref(),
            seq,
            self.ttl_ms,
            self.conntrack_cap,
        );
        guard.snapshot = Some(snap.clone());
        (snap, guard.cache_hits)
    }

    pub fn sample_count(&self) -> u64 {
        self.inner.lock().unwrap().sample_count
    }

    pub fn cache_hits(&self) -> u64 {
        self.inner.lock().unwrap().cache_hits
    }

    pub fn invalidate(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.snapshot = None;
    }

    pub fn sysroot(&self) -> Option<&Path> {
        self.sysroot.as_deref()
    }
}

pub(crate) fn parse_jedec_id_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let has_sep = trimmed.contains(|c: char| c.is_ascii_whitespace() || c == ',' || c == ':' || c == '-');
    let bytes: Vec<u8> = if has_sep {
        let mut out = Vec::new();
        for tok in trimmed.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ':' || c == '-') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let hex = t
                .strip_prefix("0x")
                .or_else(|| t.strip_prefix("0X"))
                .unwrap_or(t);
            if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
        }
        out
    } else {
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if hex.len() < 4 || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        let mut i = 0;
        while i < hex.len() {
            out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
            i += 2;
        }
        out
    };
    if bytes.len() < 2 {
        return None;
    }
    if bytes.iter().all(|&b| b == 0x00) || bytes.iter().all(|&b| b == 0xff) {
        return None;
    }
    Some(bytes)
}

/// Probe `/sys/class/mtd/mtd0/device/id` for Heyang HYF2GQ4UTACAE (`01 25`).
/// - `Some(true)`: valid JEDEC bytes starting with `[0x01, 0x25]`
/// - `Some(false)`: valid non-Heyang JEDEC bytes (`len >= 2`, not all `0x00`/`0xff`)
/// - `None`: missing, unreadable, empty, malformed, `<2` bytes, or all `0x00`/`0xff`
pub(crate) fn probe_heyang_nand(sysroot: Option<&Path>) -> Option<bool> {
    let jedec_path = resolve_in_sysroot(sysroot, "/sys/class/mtd/mtd0/device/id");
    let raw = fs::read_to_string(&jedec_path).ok()?;
    let bytes = parse_jedec_id_bytes(&raw)?;
    Some(bytes[0] == 0x01 && bytes[1] == 0x25)
}

/// Centralized fail-safe Heyang HYF2GQ4UTACAE SPI-NAND read-only guard check.
pub(crate) fn is_heyang_nand_read_only(sysroot: Option<&Path>, board_id: &str) -> bool {
    probe_heyang_nand(sysroot).unwrap_or(board_id == "g100p-17n3-256m")
}

pub(crate) fn resolve_in_sysroot(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

fn read_meminfo(sysroot: Option<&Path>) -> (Option<u64>, Option<u64>) {
    let path = resolve_in_sysroot(sysroot, "/proc/meminfo");
    let Ok(text) = fs::read_to_string(path) else {
        return (None, None);
    };
    let mut total = None;
    let mut avail = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    (total, avail)
}

fn read_zram_used_kb(sysroot: Option<&Path>) -> Option<u64> {
    let path = resolve_in_sysroot(sysroot, "/sys/block/zram0/mm_stat");
    let text = fs::read_to_string(path).ok()?;
    let mut cols = text.split_ascii_whitespace();
    let _orig = cols.next()?;
    let _compr = cols.next()?;
    let mem_used_bytes = cols.next()?.parse::<u64>().ok()?;
    Some(mem_used_bytes / 1024)
}

fn read_offload_summary(sysroot: Option<&Path>) -> (Option<bool>, Option<u32>, u32) {
    let soc_path = resolve_in_sysroot(
        sysroot,
        "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
    );
    let legacy_path = resolve_in_sysroot(
        sysroot,
        "/sys/devices/platform/19000000.ethernet/offload_summary",
    );
    let text_opt = fs::read_to_string(&soc_path)
        .ok()
        .or_else(|| fs::read_to_string(&legacy_path).ok());
    if let Some(text) = text_opt {
        let mut ready = None;
        let mut used = None;
        let mut cap = 5120u32;
        for tok in text.split_ascii_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "ready" => ready = Some(v == "1"),
                    "zcam_used" => used = v.parse::<u32>().ok(),
                    "zcam_capacity" => {
                        if let Ok(c) = v.parse::<u32>() {
                            if c > 0 {
                                cap = c;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        return (ready, used, cap);
    }
    if let Some(live) = crate::live_hw::fetch_npu_offload_summary(sysroot) {
        return live;
    }
    (None, None, 5120)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_snapshot_cache_uses_5s_default_ttl_and_supports_invalidation() {
        assert_eq!(DEFAULT_SNAPSHOT_TTL_MS, 5000);
        let dir = std::env::temp_dir().join(format!("fa4_snap_ttl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.100.2 dst=1.1.1.1 sport=12345 dport=443 packets=10 bytes=1024\n",
        )
        .unwrap();

        let cache = SharedSnapshotCache::new(
            Some(dir.clone()),
            DEFAULT_SNAPSHOT_TTL_MS,
            DEFAULT_CONNTRACK_SCAN_CAP,
        );
        let (s1, h1) = cache.get_or_refresh();
        assert_eq!(cache.sample_count(), 1);
        assert_eq!(h1, 0);
        assert_eq!(s1.ttl_ms, 5000);
        // hw=0 anti-fake-green invariant preserved
        assert_eq!(s1.conntrack.hw_offload, 0);
        assert_eq!(s1.hw_offload_pct, Some(0.0));
        assert_eq!(s1.offload_receipt.hw_programmed, HwProgrammed::False);

        let (_s2, h2) = cache.get_or_refresh();
        assert_eq!(cache.sample_count(), 1);
        assert_eq!(h2, 1);

        cache.invalidate();
        let (_s3, _h3) = cache.get_or_refresh();
        assert_eq!(cache.sample_count(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn g100p_17n6_fttr_capability_follows_runtime_dtb_companion_fttr() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_n6_fttr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree/soc/ethernet@19000000")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,g100p-17n6\0zte,zx279133\0",
        )
        .unwrap();

        // 1. Older DTB WITHOUT zte,companion-fttr / zte,companion-miniolt -> Unsupported
        let caps_old = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_old.board_id, "g100p-17n6");
        assert_eq!(caps_old.board_vid, Some(11));
        assert_eq!(caps_old.fttr_uni56, SupportLevel::Unsupported);
        assert_eq!(caps_old.fttr_matrix.support_tier, FttrSupportTier::Unsupported);
        assert!(!caps_old.fttr_matrix.is_supported());

        // 2. FerroOS v4.2.2+ DTB WITH zte,companion-fttr -> ExperimentalUni56 / supported=true
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"),
            b"",
        )
        .unwrap();
        let caps_new = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_new.board_id, "g100p-17n6");
        assert_eq!(caps_new.board_vid, Some(11));
        assert_eq!(caps_new.fttr_uni56, SupportLevel::Experimental);
        assert_eq!(
            caps_new.fttr_matrix.support_tier,
            FttrSupportTier::ExperimentalUni56
        );
        assert!(caps_new.fttr_matrix.is_supported());
        assert!(!caps_new.fttr_vlan_aware_tx);
        assert_eq!(caps_new.fttr_matrix.optical_i2c_bus, Some(1));
        assert_eq!(caps_new.fttr_matrix.companion_chip, Some("ZX279201"));

        // 3. DTB WITH zte,companion-miniolt only -> also ExperimentalUni56 / supported=true
        fs::remove_file(dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"))
            .unwrap();
        fs::write(
            dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-miniolt"),
            b"",
        )
        .unwrap();
        let caps_mini = BoardCapabilities::detect(Some(&dir));
        assert_eq!(caps_mini.fttr_uni56, SupportLevel::Experimental);
        assert_eq!(
            caps_mini.fttr_matrix.support_tier,
            FttrSupportTier::ExperimentalUni56
        );
        assert!(caps_mini.fttr_matrix.is_supported());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn optical_l2br_receipt_handles_pon_omci_unmapped_and_active_untagged_bridge() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_l2br_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug")).unwrap();
        fs::create_dir_all(dir.join("sys/module/npu_pon/parameters")).unwrap();
        // Local management connection only (hw_offload=0) as seen in pure bridge mode.
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.10.2 dst=192.168.10.1 sport=51234 dport=80 packets=10 bytes=1024\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/module/npu_pon/parameters/l2br_epon_untagged"),
            "N\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/module/npu_pon/parameters/l2br_gpon_untagged"),
            "N\n",
        )
        .unwrap();

        // 1. Before enabling l2br_epon_untagged: br-wan-bridge rejected with pon_omci_unmapped
        fs::write(
            dir.join("sys/kernel/debug/zx279133-l2br"),
            "ppu_armed=1 active_count=1 pon_active_count=0 fdb_cache=4 fdb_hw=4\n\
             slot[0] mode=local br=br-lan ports=lan2,lan3,lan4,lan5\n\
             reject[0] dev=br-wan-bridge detail=0 reason=pon_omci_unmapped\n",
        )
        .unwrap();
        let s_rej = TruthSnapshot::collect(Some(&dir), 1, 5000, 1024);
        assert_eq!(s_rej.offload_receipt.health, HealthStatus::Degraded);
        assert_eq!(s_rej.offload_receipt.hw_programmed, HwProgrammed::False);
        assert!(s_rej.offload_receipt.summary.contains("pon_omci_unmapped"));
        assert!(s_rej.offload_receipt.summary.contains("br-wan-bridge"));

        // 2. Enable untagged params via helper
        assert_eq!(
            crate::live_hw::enable_l2br_untagged_params(Some(&dir)),
            (true, true)
        );
        assert_eq!(
            fs::read_to_string(dir.join("sys/module/npu_pon/parameters/l2br_epon_untagged"))
                .unwrap(),
            "Y\n"
        );
        assert_eq!(
            fs::read_to_string(dir.join("sys/module/npu_pon/parameters/l2br_gpon_untagged"))
                .unwrap(),
            "Y\n"
        );

        // 3. After driver arms D-13u untagged PON bridge: offload_receipt must report Healthy!
        fs::write(
            dir.join("sys/kernel/debug/zx279133-l2br"),
            "ppu_armed=1 active_count=1\n\
             slot[0] mode=pon-untagged br=br-wan-bridge pon=pon ports=lan1 fdb_hw=12\n\
             d13u_armed=1\n",
        )
        .unwrap();
        let s_ok = TruthSnapshot::collect(Some(&dir), 2, 5000, 1024);
        assert_eq!(s_ok.offload_receipt.health, HealthStatus::Healthy);
        assert_eq!(s_ok.offload_receipt.hw_programmed, HwProgrammed::True);
        assert!(s_ok.offload_receipt.summary.contains("pon_bridges=1"));
        assert!(s_ok.offload_receipt.summary.contains("d13u=1"));
        assert!(s_ok.offload_receipt.summary.contains("fdb_hw=12"));
        let js = s_ok.to_json(0, s_ok.sampled_at_ms);
        assert!(js.contains("\"l2br_pon_bridges\":1"));
        assert!(js.contains("\"l2br_d13u_armed\":true"));
        assert!(js.contains("\"l2br_unmapped_rejects\":0"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn heyang_nand_read_only_guard_parses_jedec_and_fails_safe() {
        let dir = std::env::temp_dir().join(format!("fa4_snap_heyang_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let id_path = dir.join("sys/class/mtd/mtd0/device/id");

        // Missing file -> fail-safe true on g100p-17n3-256m, false on g100s-17n3
        assert!(is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"));
        assert!(!is_heyang_nand_read_only(Some(&dir), "g100s-17n3"));

        fs::create_dir_all(id_path.parent().unwrap()).unwrap();
        for heyang_val in ["01 25\n", "01 25 00 00\n", "01,25\n", "0125\n", "0x01 0x25\n"] {
            fs::write(&id_path, heyang_val).unwrap();
            assert!(
                is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"),
                "expected true for {heyang_val:?}"
            );
            assert!(
                is_heyang_nand_read_only(Some(&dir), "g100s-17n3"),
                "expected true for {heyang_val:?}"
            );
        }

        // Safe non-Heyang JEDEC IDs (e.g. GigaDevice, Winbond)
        for safe_val in ["c8 d1\n", "ef aa 21\n", "0xc8 0xd1\n"] {
            fs::write(&id_path, safe_val).unwrap();
            assert!(
                !is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"),
                "expected false for {safe_val:?}"
            );
            assert!(
                !is_heyang_nand_read_only(Some(&dir), "g100s-17n3"),
                "expected false for {safe_val:?}"
            );
        }

        // Malformed / empty / <2 bytes / all-00 / all-ff -> fail-safe
        for bad_val in ["", "   \n", "unknown\n", "01\n", "012\n", "00 00\n", "ff ff\n", "01 25 zz\n"] {
            fs::write(&id_path, bad_val).unwrap();
            assert!(
                is_heyang_nand_read_only(Some(&dir), "g100p-17n3-256m"),
                "expected fail-safe true for {bad_val:?}"
            );
            assert!(
                !is_heyang_nand_read_only(Some(&dir), "g100s-17n3"),
                "expected fail-safe false for {bad_val:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
