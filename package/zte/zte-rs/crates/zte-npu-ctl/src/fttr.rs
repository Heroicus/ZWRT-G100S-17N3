// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 FTTR Hardware Capability Truth Matrix & Single OLT Owner Mutex (P0-07).
//!
//! Grounds FTTR capabilities strictly in verified DTS and ZX279133 microcode evidence:
//! - `g100s-17n3` (VID 14) & `g100p-17n3-256m` (VID 10):
//!   * Patch 739 + Patch 757 establish bidirectional UNI56 (`0x0702 -> 0x8038`, RX GEM via
//!     `desc->metadata[0] >> 16`, TX ZCAM `gemport << 16`) datapath.
//!   * HOWEVER, TX microcode at PC 11316 (`K/739:559`: `KEY[0..1] <- 0 (VID 0)`) fixes
//!     the ZCAM lookup key to VID 0 (`SDT 0x0c`), with FDB capacity 512 and 300s aging.
//!     Therefore `vlan_aware_tx` MUST be truthfully reported as `false`.
//! - `g100p-17n6` (VID 11):
//!   * DTS defines `#define G100_NO_FTTR` and deletes `zte,sfp-mux-*` properties
//!     (`zx279133-zte-g100p-17n6.dts:13,26-32`). Downstream FTTR and control paths are
//!     NOT enabled in firmware and MUST be reported as `FttrSupportTier::Unsupported`.
//! - Single OLT Controller Ownership Mutex:
//!   * `zwrt-olt`, `zte-fttrd`, and `zte-miniolt` all drive the same `/dev/peripheral`
//!     laser & ZX279201/UX3326S downstream hardware. Only ONE controller stack may own
//!     `/dev/peripheral` at any time; concurrent acquisition is strictly rejected.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{kill, realtime_sec, ESRCH};
use zte_sys::uci::UciPackage;

use crate::npu_ctl::{env_root_prefix, resolve_root_path};
use crate::wan_ports::{RealTopologyFs, TopologyFs};

/// Canonical shared lockfile arbitrating exclusive `/dev/peripheral` OLT laser/write ownership.
pub const OLT_OWNER_LOCK_PATH: &str = "/var/lock/ferro-olt-owner.lock";
/// Downstream optical/companion peripheral device protected by the single-owner mutex.
pub const OLT_PERIPHERAL_DEV_PATH: &str = "/dev/peripheral";

const LEGACY_FTTRD_LOCK_DIR: &str = "/var/lock/zte-fttr.lock";
const LEGACY_ZWRT_OLT_LOCK_DIR: &str = "/var/lock/zwrt-olt.lock";

/// Recognized FerroOS 4.0 G100 board identifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FttrBoardId {
    G100s17n3,
    G100p17n3_256m,
    G100p17n6,
    Unknown(String),
}

impl FttrBoardId {
    pub fn as_str(&self) -> &str {
        match self {
            Self::G100s17n3 => "g100s-17n3",
            Self::G100p17n3_256m => "g100p-17n3-256m",
            Self::G100p17n6 => "g100p-17n6",
            Self::Unknown(s) => s.as_str(),
        }
    }

    pub fn from_compatible_str(compat: &str) -> Self {
        let lower = compat.to_ascii_lowercase();
        if lower.contains("g100p-17n6") {
            Self::G100p17n6
        } else if lower.contains("g100p-17n3-256m") || lower.contains("g100p-17n3") {
            Self::G100p17n3_256m
        } else if lower.contains("g100s-17n3") {
            Self::G100s17n3
        } else {
            Self::Unknown(compat.trim().to_string())
        }
    }
}

/// Top-level FTTR support tier for a board.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FttrSupportTier {
    /// Bidirectional UNI56 datapath exists (Patch 739+757), subject to PC 11316 VID 0 TX constraint.
    ExperimentalUni56,
    /// Downstream FTTR and control paths are not enabled in this board's firmware/DTB.
    Unsupported,
}

impl FttrSupportTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExperimentalUni56 => "experimental_uni56",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Truthful validation status for each individual FTTR datapath scenario (GPT §2.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FttrScenarioStatus {
    Experimental,
    ConfigOnlyHwUnverified,
    PendingHardwareValidation,
    UnsupportedVid0Limitation,
    SoftwareAndHwSplitVerification,
    Unsupported,
}

impl FttrScenarioStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Experimental => "experimental",
            Self::ConfigOnlyHwUnverified => "config_only_hw_unverified",
            Self::PendingHardwareValidation => "pending_hardware_validation",
            Self::UnsupportedVid0Limitation => "unsupported_vid0_limitation",
            Self::SoftwareAndHwSplitVerification => "software_and_hw_split_verification",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Per-scenario FTTR verification matrix matching GPT Review §2.4.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FttrScenarioMatrix {
    pub untagged_unicast_uni56: FttrScenarioStatus,
    pub vlan_transparent_passthrough: FttrScenarioStatus,
    pub single_vlan_service: FttrScenarioStatus,
    pub multi_vlan_service: FttrScenarioStatus,
    pub same_mac_multi_vlan_gem_isolation: FttrScenarioStatus,
    pub multi_onu_concurrent: FttrScenarioStatus,
    pub downstream_client_isolation: FttrScenarioStatus,
    pub broadcast_multicast_unknown_unicast: FttrScenarioStatus,
    pub fiber_flap_gem_recovery: FttrScenarioStatus,
}

impl FttrScenarioMatrix {
    pub const fn experimental_uni56_vid0() -> Self {
        Self {
            untagged_unicast_uni56: FttrScenarioStatus::Experimental,
            vlan_transparent_passthrough: FttrScenarioStatus::ConfigOnlyHwUnverified,
            single_vlan_service: FttrScenarioStatus::PendingHardwareValidation,
            multi_vlan_service: FttrScenarioStatus::PendingHardwareValidation,
            same_mac_multi_vlan_gem_isolation: FttrScenarioStatus::UnsupportedVid0Limitation,
            multi_onu_concurrent: FttrScenarioStatus::PendingHardwareValidation,
            downstream_client_isolation: FttrScenarioStatus::SoftwareAndHwSplitVerification,
            broadcast_multicast_unknown_unicast: FttrScenarioStatus::PendingHardwareValidation,
            fiber_flap_gem_recovery: FttrScenarioStatus::PendingHardwareValidation,
        }
    }

    pub const fn all_unsupported() -> Self {
        Self {
            untagged_unicast_uni56: FttrScenarioStatus::Unsupported,
            vlan_transparent_passthrough: FttrScenarioStatus::Unsupported,
            single_vlan_service: FttrScenarioStatus::Unsupported,
            multi_vlan_service: FttrScenarioStatus::Unsupported,
            same_mac_multi_vlan_gem_isolation: FttrScenarioStatus::Unsupported,
            multi_onu_concurrent: FttrScenarioStatus::Unsupported,
            downstream_client_isolation: FttrScenarioStatus::Unsupported,
            broadcast_multicast_unknown_unicast: FttrScenarioStatus::Unsupported,
            fiber_flap_gem_recovery: FttrScenarioStatus::Unsupported,
        }
    }
}

/// Complete board-specific FTTR hardware & microcode capability matrix (P0-07).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FttrCapabilityMatrix {
    pub board_id: FttrBoardId,
    pub board_vid: Option<u32>,
    pub support_tier: FttrSupportTier,
    pub dt_companion_fttr_present: bool,
    pub uni56_datapath_supported: bool,
    /// Truthful hardware microcode flag: PC 11316 (`K/739:559`) fixes TX ZCAM lookup key to VID 0,
    /// so VLAN-aware hardware TX is `false` on all current ZX279133 boards!
    pub vlan_aware_tx: bool,
    pub tx_microcode_vid_fixed_zero: bool,
    pub tx_microcode_pc: Option<u32>,
    pub fdb_capacity: u32,
    pub fdb_aging_secs: u32,
    pub optical_i2c_bus: Option<u8>,
    pub companion_chip: Option<&'static str>,
    pub single_olt_owner_required: bool,
    pub scenarios: FttrScenarioMatrix,
    pub user_facing_note: String,
}

impl FttrCapabilityMatrix {
    /// Static board truth table for the three official FerroOS 4.0 boards.
    pub fn for_board(board: FttrBoardId) -> Self {
        match board {
            FttrBoardId::G100s17n3 => Self::build_17n3(FttrBoardId::G100s17n3, 14, true),
            FttrBoardId::G100p17n3_256m => Self::build_17n3(FttrBoardId::G100p17n3_256m, 10, true),
            FttrBoardId::G100p17n6 => Self {
                board_id: FttrBoardId::G100p17n6,
                board_vid: Some(11),
                support_tier: FttrSupportTier::Unsupported,
                dt_companion_fttr_present: false,
                uni56_datapath_supported: false,
                vlan_aware_tx: false,
                tx_microcode_vid_fixed_zero: false,
                tx_microcode_pc: None,
                fdb_capacity: 0,
                fdb_aging_secs: 0,
                optical_i2c_bus: None,
                companion_chip: None,
                single_olt_owner_required: true,
                scenarios: FttrScenarioMatrix::all_unsupported(),
                user_facing_note:
                    "当前板型的下行 FTTR 与相关控制路径尚未启用，当前固件不支持该能力。"
                        .to_string(),
            },
            FttrBoardId::Unknown(name) => Self {
                board_id: FttrBoardId::Unknown(name),
                board_vid: None,
                support_tier: FttrSupportTier::Unsupported,
                dt_companion_fttr_present: false,
                uni56_datapath_supported: false,
                vlan_aware_tx: false,
                tx_microcode_vid_fixed_zero: false,
                tx_microcode_pc: None,
                fdb_capacity: 0,
                fdb_aging_secs: 0,
                optical_i2c_bus: None,
                companion_chip: None,
                single_olt_owner_required: true,
                scenarios: FttrScenarioMatrix::all_unsupported(),
                user_facing_note: "未知板型或未检测到受支持的 FTTR DTB 节点，默认关闭 FTTR 能力。"
                    .to_string(),
            },
        }
    }

    fn build_17n3(board_id: FttrBoardId, vid: u32, dt_present: bool) -> Self {
        if !dt_present {
            return Self {
                board_id,
                board_vid: Some(vid),
                support_tier: FttrSupportTier::Unsupported,
                dt_companion_fttr_present: false,
                uni56_datapath_supported: false,
                vlan_aware_tx: false,
                tx_microcode_vid_fixed_zero: false,
                tx_microcode_pc: None,
                fdb_capacity: 0,
                fdb_aging_secs: 0,
                optical_i2c_bus: None,
                companion_chip: None,
                single_olt_owner_required: true,
                scenarios: FttrScenarioMatrix::all_unsupported(),
                user_facing_note:
                    "当前运行 DTB 未启用 zte,companion-fttr，下行 FTTR 数据面不可用。"
                        .to_string(),
            };
        }
        Self {
            board_id,
            board_vid: Some(vid),
            support_tier: FttrSupportTier::ExperimentalUni56,
            dt_companion_fttr_present: true,
            uni56_datapath_supported: true,
            vlan_aware_tx: false,
            tx_microcode_vid_fixed_zero: true,
            tx_microcode_pc: Some(11316),
            fdb_capacity: 512,
            fdb_aging_secs: 300,
            optical_i2c_bus: Some(1),
            companion_chip: Some("ZX279201"),
            single_olt_owner_required: true,
            scenarios: FttrScenarioMatrix::experimental_uni56_vid0(),
            user_facing_note:
                "支持 UNI56 双向数据面（实验性，Patch 739/757）；底层 TX 微码 PC 11316 固定使用 VID 0 查表（vlan_aware_tx=false），多 VLAN/同 MAC 跨 GEM 硬件隔离不作承诺。"
                    .to_string(),
        }
    }

    pub fn is_supported(&self) -> bool {
        self.support_tier != FttrSupportTier::Unsupported && self.uni56_datapath_supported
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_str("board_id", self.board_id.as_str());
        if let Some(v) = self.board_vid {
            w.kv_u64("board_vid", v as u64);
        } else {
            w.kv_null("board_vid");
        }
        w.kv_str("support_tier", self.support_tier.as_str());
        w.kv_bool("supported", self.is_supported());
        w.kv_bool("dt_companion_fttr_present", self.dt_companion_fttr_present);
        w.kv_bool("uni56_datapath_supported", self.uni56_datapath_supported);
        w.kv_bool("vlan_aware_tx", self.vlan_aware_tx);
        w.kv_bool(
            "tx_microcode_vid_fixed_zero",
            self.tx_microcode_vid_fixed_zero,
        );
        if let Some(pc) = self.tx_microcode_pc {
            w.kv_u64("tx_microcode_pc", pc as u64);
        } else {
            w.kv_null("tx_microcode_pc");
        }
        w.kv_u64("fdb_capacity", self.fdb_capacity as u64);
        w.kv_u64("fdb_aging_secs", self.fdb_aging_secs as u64);
        if let Some(bus) = self.optical_i2c_bus {
            w.kv_u64("optical_i2c_bus", bus as u64);
        } else {
            w.kv_null("optical_i2c_bus");
        }
        w.kv_opt_str("companion_chip", self.companion_chip);
        w.kv_bool("single_olt_owner_required", self.single_olt_owner_required);
        w.key_obj("scenarios");
        w.kv_str(
            "untagged_unicast_uni56",
            self.scenarios.untagged_unicast_uni56.as_str(),
        );
        w.kv_str(
            "vlan_transparent_passthrough",
            self.scenarios.vlan_transparent_passthrough.as_str(),
        );
        w.kv_str(
            "single_vlan_service",
            self.scenarios.single_vlan_service.as_str(),
        );
        w.kv_str(
            "multi_vlan_service",
            self.scenarios.multi_vlan_service.as_str(),
        );
        w.kv_str(
            "same_mac_multi_vlan_gem_isolation",
            self.scenarios.same_mac_multi_vlan_gem_isolation.as_str(),
        );
        w.kv_str(
            "multi_onu_concurrent",
            self.scenarios.multi_onu_concurrent.as_str(),
        );
        w.kv_str(
            "downstream_client_isolation",
            self.scenarios.downstream_client_isolation.as_str(),
        );
        w.kv_str(
            "broadcast_multicast_unknown_unicast",
            self.scenarios.broadcast_multicast_unknown_unicast.as_str(),
        );
        w.kv_str(
            "fiber_flap_gem_recovery",
            self.scenarios.fiber_flap_gem_recovery.as_str(),
        );
        w.end_obj();
        w.kv_str("user_facing_note", &self.user_facing_note);
        w.end_obj();
        w.into_string()
    }
}

/// Probe live DTB + board compatible strings to produce the truthful FTTR capability matrix.
///
/// Cross-checks BOTH board identity (`compatible`) AND the actual DTB property
/// `soc/ethernet@19000000/zte,companion-fttr` so firmware never advertises FTTR when
/// disabled in DTB (e.g. `G100_NO_FTTR` on `g100p-17n6`).
pub fn probe_fttr_capabilities_with(fs_ops: &dyn TopologyFs) -> FttrCapabilityMatrix {
    let compat_raw = fs_ops
        .read_bytes("/proc/device-tree/compatible")
        .or_else(|| fs_ops.read_bytes("/sys/firmware/devicetree/base/compatible"));
    let board_id = match compat_raw {
        Some(bytes) => {
            let joined = bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(",");
            FttrBoardId::from_compatible_str(&joined)
        }
        None => FttrBoardId::Unknown("device-tree-unavailable".to_string()),
    };

    let dt_fttr = fs_ops.exists("/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr")
        || fs_ops.exists("/sys/firmware/devicetree/base/soc/ethernet@19000000/zte,companion-fttr");

    match board_id {
        FttrBoardId::G100s17n3 => FttrCapabilityMatrix::build_17n3(FttrBoardId::G100s17n3, 14, dt_fttr),
        FttrBoardId::G100p17n3_256m => {
            FttrCapabilityMatrix::build_17n3(FttrBoardId::G100p17n3_256m, 10, dt_fttr)
        }
        FttrBoardId::G100p17n6 => FttrCapabilityMatrix::for_board(FttrBoardId::G100p17n6),
        FttrBoardId::Unknown(other) => FttrCapabilityMatrix::for_board(FttrBoardId::Unknown(other)),
    }
}

/// Convenience live probe honoring `ZTE_SYSROOT`.
pub fn probe_fttr_capabilities() -> FttrCapabilityMatrix {
    let fs_ops = RealTopologyFs::new();
    probe_fttr_capabilities_with(&fs_ops)
}

// ---------------------------------------------------------------------------
// Single OLT Controller Ownership Mutex (`zwrt-olt` vs `zte-fttrd` vs `zte-miniolt`)
// ---------------------------------------------------------------------------

/// Downstream OLT control stack competing for `/dev/peripheral` and ZX279201/UX3326S.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OltControllerStack {
    ZwrtOlt,
    ZteFttrd,
    ZteMiniolt,
}

impl OltControllerStack {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZwrtOlt => "zwrt-olt",
            Self::ZteFttrd => "zte-fttrd",
            Self::ZteMiniolt => "zte-miniolt",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "zwrt-olt" => Some(Self::ZwrtOlt),
            "zte-fttrd" => Some(Self::ZteFttrd),
            "zte-miniolt" => Some(Self::ZteMiniolt),
            _ => None,
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::ZwrtOlt, Self::ZteFttrd, Self::ZteMiniolt]
    }
}

/// Serialized lease record stored inside `OLT_OWNER_LOCK_PATH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OltOwnerRecord {
    pub owner: OltControllerStack,
    pub pid: u32,
    pub peripheral_device: String,
    pub acquired_at_sec: u64,
}

impl OltOwnerRecord {
    fn encode(&self) -> String {
        format!(
            "owner={}\npid={}\nperipheral={}\nacquired_at={}\n",
            self.owner.as_str(),
            self.pid,
            self.peripheral_device,
            self.acquired_at_sec
        )
    }

    fn decode(text: &str) -> Option<Self> {
        let mut owner = None;
        let mut pid = None;
        let mut peripheral = None;
        let mut acquired_at = 0u64;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "owner" => owner = OltControllerStack::parse(v),
                    "pid" => pid = v.trim().parse::<u32>().ok(),
                    "peripheral" => peripheral = Some(v.trim().to_string()),
                    "acquired_at" => acquired_at = v.trim().parse::<u64>().unwrap_or(0),
                    _ => {}
                }
            }
        }
        Some(Self {
            owner: owner?,
            pid: pid?,
            peripheral_device: peripheral.unwrap_or_else(|| OLT_PERIPHERAL_DEV_PATH.to_string()),
            acquired_at_sec: acquired_at,
        })
    }
}

/// Structured error returned when single-owner OLT mutex acquisition or handoff fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OltOwnershipError {
    /// Board does not support FTTR/OLT control (e.g. `g100p-17n6`).
    BoardUnsupported { board_id: String, reason: String },
    /// Another live OLT controller stack already owns `/dev/peripheral` laser & write control.
    OwnerConflict {
        requested: OltControllerStack,
        current_owner: OltControllerStack,
        holder_pid: u32,
        peripheral_device: String,
    },
    /// Competing OLT stack(s) are still marked enabled in UCI config; must be stopped & disabled first.
    CompetingStackEnabledInConfig {
        requested: OltControllerStack,
        competing: Vec<OltControllerStack>,
    },
    /// Legacy lock directory from a competing stack (`zte-fttr.lock` or `zwrt-olt.lock`) is present.
    LegacyLockConflict {
        requested: OltControllerStack,
        competing: OltControllerStack,
        lock_path: String,
    },
    /// Underlying filesystem lock I/O error.
    IoError(String),
}

impl OltOwnershipError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::BoardUnsupported { .. } => "FTTR_BOARD_UNSUPPORTED",
            Self::OwnerConflict { .. } => "OLT_OWNER_CONFLICT",
            Self::CompetingStackEnabledInConfig { .. } => "OLT_COMPETING_STACK_ENABLED",
            Self::LegacyLockConflict { .. } => "OLT_LEGACY_LOCK_CONFLICT",
            Self::IoError(_) => "OLT_LOCK_IO_ERROR",
        }
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("error_code", self.error_code());
        w.kv_str("message", &self.to_string());
        w.kv_bool("auto_fallback_to_competitor", false);
        match self {
            Self::BoardUnsupported { board_id, reason } => {
                w.kv_str("board_id", board_id);
                w.kv_str("reason", reason);
            }
            Self::OwnerConflict {
                requested,
                current_owner,
                holder_pid,
                peripheral_device,
            } => {
                w.kv_str("requested", requested.as_str());
                w.kv_str("current_owner", current_owner.as_str());
                w.kv_u64("holder_pid", *holder_pid as u64);
                w.kv_str("peripheral_device", peripheral_device);
            }
            Self::CompetingStackEnabledInConfig {
                requested,
                competing,
            } => {
                w.kv_str("requested", requested.as_str());
                w.key_arr("competing");
                for c in competing {
                    w.val_str(c.as_str());
                }
                w.end_arr();
            }
            Self::LegacyLockConflict {
                requested,
                competing,
                lock_path,
            } => {
                w.kv_str("requested", requested.as_str());
                w.kv_str("competing", competing.as_str());
                w.kv_str("lock_path", lock_path);
            }
            Self::IoError(msg) => {
                w.kv_str("io_error", msg);
            }
        }
        w.end_obj();
        w.into_string()
    }
}

impl fmt::Display for OltOwnershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BoardUnsupported { board_id, reason } => {
                write!(f, "FTTR/OLT unsupported on board '{board_id}': {reason}")
            }
            Self::OwnerConflict {
                requested,
                current_owner,
                holder_pid,
                peripheral_device,
            } => write!(
                f,
                "cannot grant {} ownership of {}: exclusively held by {} (pid={})",
                requested.as_str(),
                peripheral_device,
                current_owner.as_str(),
                holder_pid
            ),
            Self::CompetingStackEnabledInConfig {
                requested,
                competing,
            } => {
                let names: Vec<&str> = competing.iter().map(|c| c.as_str()).collect();
                write!(
                    f,
                    "cannot activate {}: competing OLT stack(s) enabled in UCI: {}",
                    requested.as_str(),
                    names.join(", ")
                )
            }
            Self::LegacyLockConflict {
                requested,
                competing,
                lock_path,
            } => write!(
                f,
                "cannot grant {} OLT lock: legacy lock for {} exists at {}",
                requested.as_str(),
                competing.as_str(),
                lock_path
            ),
            Self::IoError(msg) => write!(f, "OLT ownership lock I/O error: {msg}"),
        }
    }
}

impl std::error::Error for OltOwnershipError {}

/// RAII exclusive ownership guard for `/dev/peripheral` laser and OLT write control.
///
/// Automatically releases `OLT_OWNER_LOCK_PATH` on `Drop` if and only if this guard
/// still matches the recorded `(owner, pid)`.
#[derive(Debug)]
pub struct OltOwnerGuard {
    lock_path: PathBuf,
    record: OltOwnerRecord,
}

impl OltOwnerGuard {
    pub fn record(&self) -> &OltOwnerRecord {
        &self.record
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for OltOwnerGuard {
    fn drop(&mut self) {
        if let Ok(text) = fs::read_to_string(&self.lock_path) {
            if let Some(cur) = OltOwnerRecord::decode(&text) {
                if cur.owner == self.record.owner && cur.pid == self.record.pid {
                    let _ = fs::remove_file(&self.lock_path);
                }
            }
        }
    }
}

/// Live audit snapshot of downstream OLT controller ownership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OltOwnershipSnapshot {
    pub active_owner: Option<OltControllerStack>,
    pub holder_pid: Option<u32>,
    pub holder_alive: bool,
    pub peripheral_device: String,
    pub enabled_in_uci: Vec<OltControllerStack>,
    pub legacy_locks_present: Vec<OltControllerStack>,
    pub has_conflict: bool,
    pub optical_safety_decoupled_from_web: bool,
}

impl OltOwnershipSnapshot {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_opt_str("active_owner", self.active_owner.map(|o| o.as_str()));
        if let Some(pid) = self.holder_pid {
            w.kv_u64("holder_pid", pid as u64);
        } else {
            w.kv_null("holder_pid");
        }
        w.kv_bool("holder_alive", self.holder_alive);
        w.kv_str("peripheral_device", &self.peripheral_device);
        w.key_arr("enabled_in_uci");
        for s in &self.enabled_in_uci {
            w.val_str(s.as_str());
        }
        w.end_arr();
        w.key_arr("legacy_locks_present");
        for s in &self.legacy_locks_present {
            w.val_str(s.as_str());
        }
        w.end_arr();
        w.kv_bool("has_conflict", self.has_conflict);
        w.kv_bool(
            "optical_safety_decoupled_from_web",
            self.optical_safety_decoupled_from_web,
        );
        w.end_obj();
        w.into_string()
    }
}

/// Ordered, safe OLT stack handoff plan (GPT §2.4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OltHandoffPlan {
    pub from: Option<OltControllerStack>,
    pub to: OltControllerStack,
    pub steps: Vec<String>,
    pub auto_fallback_to_competitor_on_failure: bool,
    pub optical_safety_decoupled_from_web: bool,
}

impl OltHandoffPlan {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_opt_str("from", self.from.map(|o| o.as_str()));
        w.kv_str("to", self.to.as_str());
        w.kv_bool(
            "auto_fallback_to_competitor_on_failure",
            self.auto_fallback_to_competitor_on_failure,
        );
        w.kv_bool(
            "optical_safety_decoupled_from_web",
            self.optical_safety_decoupled_from_web,
        );
        w.key_arr("steps");
        for s in &self.steps {
            w.val_str(s);
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

/// Check if a PID is alive using `kill(pid, 0)` (ESRCH => dead; 0 or EPERM => alive).
fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    err != ESRCH
}

fn uci_stack_enabled(root: Option<&Path>, stack: OltControllerStack) -> bool {
    let (file, sec_name) = match stack {
        OltControllerStack::ZteFttrd => ("/etc/config/zte_fttr", "global"),
        OltControllerStack::ZwrtOlt => ("/etc/config/zwrt-olt", "main"),
        OltControllerStack::ZteMiniolt => ("/etc/config/zte-miniolt", "main"),
    };
    let path = resolve_root_path(root, file);
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let pkg = UciPackage::parse(&text);
    pkg.sections.iter().any(|s| {
        s.name.as_deref() == Some(sec_name)
            && matches!(
                s.get("enabled"),
                Some("1" | "true" | "yes" | "on" | "enabled")
            )
    })
}

fn legacy_lock_present(root: Option<&Path>, stack: OltControllerStack) -> Option<String> {
    let rel = match stack {
        OltControllerStack::ZteFttrd => LEGACY_FTTRD_LOCK_DIR,
        OltControllerStack::ZwrtOlt => LEGACY_ZWRT_OLT_LOCK_DIR,
        OltControllerStack::ZteMiniolt => return None,
    };
    let path = resolve_root_path(root, rel);
    if !path.exists() {
        return None;
    }
    // For zwrt-olt.lock, inspect embedded pid file if present; ignore verified-dead stale dir.
    let pid_file = path.join("pid");
    if let Ok(raw) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if !pid_is_alive(pid) {
                return None;
            }
        }
    }
    Some(rel.to_string())
}

/// Inspect live OLT controller ownership, UCI enabled flags, and legacy locks.
pub fn inspect_olt_ownership_with_root(root: Option<&Path>) -> OltOwnershipSnapshot {
    let lock_path = resolve_root_path(root, OLT_OWNER_LOCK_PATH);
    let record = fs::read_to_string(&lock_path)
        .ok()
        .and_then(|t| OltOwnerRecord::decode(&t));
    let (active_owner, holder_pid, holder_alive, peripheral_device) = match record {
        Some(r) => {
            let alive = pid_is_alive(r.pid);
            (Some(r.owner), Some(r.pid), alive, r.peripheral_device)
        }
        None => (None, None, false, OLT_PERIPHERAL_DEV_PATH.to_string()),
    };

    let mut enabled_in_uci = Vec::new();
    let mut legacy_locks_present = Vec::new();
    for s in OltControllerStack::all() {
        if uci_stack_enabled(root, s) {
            enabled_in_uci.push(s);
        }
        if legacy_lock_present(root, s).is_some() {
            legacy_locks_present.push(s);
        }
    }

    let uci_conflict = enabled_in_uci.len() > 1;
    let owner_vs_uci_conflict = match active_owner {
        Some(o) if holder_alive => enabled_in_uci.iter().any(|&e| e != o),
        _ => false,
    };
    let legacy_conflict = match active_owner {
        Some(o) if holder_alive => legacy_locks_present.iter().any(|&l| l != o),
        _ => legacy_locks_present.len() > 1,
    };

    OltOwnershipSnapshot {
        active_owner: if holder_alive { active_owner } else { None },
        holder_pid: if holder_alive { holder_pid } else { None },
        holder_alive,
        peripheral_device,
        enabled_in_uci,
        legacy_locks_present,
        has_conflict: uci_conflict || owner_vs_uci_conflict || legacy_conflict,
        optical_safety_decoupled_from_web: true,
    }
}

/// Convenience wrapper honoring `ZTE_SYSROOT`.
pub fn inspect_olt_ownership() -> OltOwnershipSnapshot {
    let root = env_root_prefix();
    inspect_olt_ownership_with_root(root.as_deref())
}

/// Acquire the exclusive single-owner OLT mutex protecting `/dev/peripheral` laser & write control.
///
/// Enforces:
/// 1. Board capability gate (blocks `g100p-17n6` and any board where FTTR is unsupported).
/// 2. Competing UCI config check (optional via `check_config_conflicts`): rejects activation if a
///    competing stack (`zwrt-olt` / `zte-fttrd` / `zte-miniolt`) is still enabled in UCI.
/// 3. Legacy lock cross-check against `/var/lock/zte-fttr.lock` and `/var/lock/zwrt-olt.lock`.
/// 4. Atomic `O_CREAT | O_EXCL` lock acquisition on `OLT_OWNER_LOCK_PATH`; recovers stale locks
///    ONLY when the recorded PID is verified dead (`ESRCH`), and NEVER steals a live owner's lock!
pub fn acquire_olt_ownership_with_root(
    root: Option<&Path>,
    board_caps: &FttrCapabilityMatrix,
    requested: OltControllerStack,
    pid: u32,
    check_config_conflicts: bool,
) -> Result<OltOwnerGuard, OltOwnershipError> {
    if !board_caps.is_supported() {
        return Err(OltOwnershipError::BoardUnsupported {
            board_id: board_caps.board_id.as_str().to_string(),
            reason: board_caps.user_facing_note.clone(),
        });
    }

    if check_config_conflicts {
        let competing: Vec<OltControllerStack> = OltControllerStack::all()
            .into_iter()
            .filter(|&s| s != requested && uci_stack_enabled(root, s))
            .collect();
        if !competing.is_empty() {
            return Err(OltOwnershipError::CompetingStackEnabledInConfig {
                requested,
                competing,
            });
        }
    }

    for other in OltControllerStack::all() {
        if other != requested {
            if let Some(lock_path) = legacy_lock_present(root, other) {
                return Err(OltOwnershipError::LegacyLockConflict {
                    requested,
                    competing: other,
                    lock_path,
                });
            }
        }
    }

    let lock_path = resolve_root_path(root, OLT_OWNER_LOCK_PATH);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| OltOwnershipError::IoError(e.to_string()))?;
    }

    let rec = OltOwnerRecord {
        owner: requested,
        pid,
        peripheral_device: OLT_PERIPHERAL_DEV_PATH.to_string(),
        acquired_at_sec: realtime_sec(),
    };
    let encoded = rec.encode();

    for attempt in 0..2 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                if let Err(e) = file.write_all(encoded.as_bytes()).and_then(|_| file.sync_all()) {
                    let _ = fs::remove_file(&lock_path);
                    return Err(OltOwnershipError::IoError(e.to_string()));
                }
                return Ok(OltOwnerGuard {
                    lock_path,
                    record: rec,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let existing = fs::read_to_string(&lock_path)
                    .ok()
                    .and_then(|t| OltOwnerRecord::decode(&t));
                if let Some(cur) = existing {
                    if pid_is_alive(cur.pid) {
                        return Err(OltOwnershipError::OwnerConflict {
                            requested,
                            current_owner: cur.owner,
                            holder_pid: cur.pid,
                            peripheral_device: cur.peripheral_device,
                        });
                    }
                    // Verified dead holder (ESRCH): remove stale lock once and retry atomically.
                    if attempt == 0 {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                }
                return Err(OltOwnershipError::IoError(
                    "existing OLT owner lock could not be parsed or cleared".to_string(),
                ));
            }
            Err(e) => return Err(OltOwnershipError::IoError(e.to_string())),
        }
    }

    Err(OltOwnershipError::IoError(
        "failed to acquire OLT ownership lock after stale recovery".to_string(),
    ))
}

/// Produce a deterministic, laser-safe handoff plan between OLT controller stacks (GPT §2.4.3).
///
/// Guarantees:
/// - Rejects unsupported boards (`g100p-17n6`).
/// - Explicitly quiesces laser (`tx_disable=1`) and verifies laser-off BEFORE releasing old owner.
/// - Never auto-enables a competing stack if target stack fails (`auto_fallback_to_competitor_on_failure=false`).
pub fn plan_olt_stack_handoff(
    current: Option<OltControllerStack>,
    target: OltControllerStack,
    board_caps: &FttrCapabilityMatrix,
) -> Result<OltHandoffPlan, OltOwnershipError> {
    if !board_caps.is_supported() {
        return Err(OltOwnershipError::BoardUnsupported {
            board_id: board_caps.board_id.as_str().to_string(),
            reason: board_caps.user_facing_note.clone(),
        });
    }

    let mut steps = Vec::new();
    if let Some(prev) = current {
        if prev != target {
            steps.push(format!(
                "1. Quiesce downstream laser (tx_disable=1) via active owner {}",
                prev.as_str()
            ));
            steps.push(format!(
                "2. Stop {} service and disable its UCI autostart flag",
                prev.as_str()
            ));
            steps.push(
                "3. Verify sysfs laser state confirms tx_disable=1 and laser_allowed=0".to_string(),
            );
            steps.push(format!(
                "4. Release single-owner mutex {} held by {}",
                OLT_OWNER_LOCK_PATH,
                prev.as_str()
            ));
        }
    }
    steps.push(format!(
        "5. Acquire exclusive {} mutex for {} on {}",
        OLT_OWNER_LOCK_PATH,
        target.as_str(),
        OLT_PERIPHERAL_DEV_PATH
    ));
    steps.push(format!(
        "6. Enable and start {} (on failure: quiesce laser, NEVER auto-enable competing stack)",
        target.as_str()
    ));

    Ok(OltHandoffPlan {
        from: current,
        to: target,
        steps,
        auto_fallback_to_competitor_on_failure: false,
        optical_safety_decoupled_from_web: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempFttrRoot(PathBuf);

    impl TempFttrRoot {
        fn new(tag: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "zte-npu-ctl-fttr-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn write(&self, rel: &str, data: &[u8]) {
            let full = self.0.join(rel.trim_start_matches('/'));
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, data).unwrap();
        }
        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.0.join(rel.trim_start_matches('/'))).unwrap();
        }
        fn fs(&self) -> RealTopologyFs {
            RealTopologyFs::with_root(self.0.clone())
        }
    }

    impl Drop for TempFttrRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn p007_three_board_fttr_capability_matrix_truth_and_vid0_limit() {
        // 1. G100S-17N3 (with zte,companion-fttr in DTB): UNI56 Experimental, vlan_aware_tx=false!
        let r_17n3 = TempFttrRoot::new("g100s");
        r_17n3.write("proc/device-tree/compatible", b"zte,g100s-17n3\0zte,zx279133\0");
        r_17n3.write("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr", b"");
        let cap_s = probe_fttr_capabilities_with(&r_17n3.fs());
        assert_eq!(cap_s.board_id, FttrBoardId::G100s17n3);
        assert_eq!(cap_s.board_vid, Some(14));
        assert_eq!(cap_s.support_tier, FttrSupportTier::ExperimentalUni56);
        assert!(cap_s.is_supported());
        assert!(cap_s.uni56_datapath_supported);
        assert!(!cap_s.vlan_aware_tx, "PC 11316 fixes VID 0 -> vlan_aware_tx MUST be false");
        assert!(cap_s.tx_microcode_vid_fixed_zero);
        assert_eq!(cap_s.tx_microcode_pc, Some(11316));
        assert_eq!(cap_s.fdb_capacity, 512);
        assert_eq!(cap_s.fdb_aging_secs, 300);
        assert_eq!(
            cap_s.scenarios.untagged_unicast_uni56,
            FttrScenarioStatus::Experimental
        );
        assert_eq!(
            cap_s.scenarios.same_mac_multi_vlan_gem_isolation,
            FttrScenarioStatus::UnsupportedVid0Limitation
        );
        let s_json = cap_s.to_json();
        assert!(s_json.contains("\"vlan_aware_tx\":false"));
        assert!(s_json.contains("\"tx_microcode_pc\":11316"));

        // 2. G100P-17N3-256M (with zte,companion-fttr in DTB): UNI56 Experimental, vlan_aware_tx=false!
        let r_p256 = TempFttrRoot::new("g100p256");
        r_p256.write(
            "proc/device-tree/compatible",
            b"zte,g100p-17n3-256m\0zte,zx279133\0",
        );
        r_p256.write("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr", b"");
        let cap_p = probe_fttr_capabilities_with(&r_p256.fs());
        assert_eq!(cap_p.board_id, FttrBoardId::G100p17n3_256m);
        assert_eq!(cap_p.board_vid, Some(10));
        assert_eq!(cap_p.support_tier, FttrSupportTier::ExperimentalUni56);
        assert!(cap_p.uni56_datapath_supported);
        assert!(!cap_p.vlan_aware_tx);

        // 3. G100P-17N6 (G100_NO_FTTR -> no zte,companion-fttr): strictly Unsupported!
        let r_17n6 = TempFttrRoot::new("g100p17n6");
        r_17n6.write("proc/device-tree/compatible", b"zte,g100p-17n6\0zte,zx279133\0");
        let cap_n6 = probe_fttr_capabilities_with(&r_17n6.fs());
        assert_eq!(cap_n6.board_id, FttrBoardId::G100p17n6);
        assert_eq!(cap_n6.board_vid, Some(11));
        assert_eq!(cap_n6.support_tier, FttrSupportTier::Unsupported);
        assert!(!cap_n6.is_supported());
        assert!(!cap_n6.uni56_datapath_supported);
        assert!(!cap_n6.vlan_aware_tx);
        assert_eq!(cap_n6.optical_i2c_bus, None);
        assert_eq!(cap_n6.companion_chip, None);
        assert_eq!(
            cap_n6.scenarios.untagged_unicast_uni56,
            FttrScenarioStatus::Unsupported
        );
        assert!(cap_n6.user_facing_note.contains("当前固件不支持该能力"));

        // 4. Safety check: even on g100s-17n3, if DTB omits zte,companion-fttr -> Unsupported!
        let r_nodt = TempFttrRoot::new("g100s_nodt");
        r_nodt.write("proc/device-tree/compatible", b"zte,g100s-17n3\0zte,zx279133\0");
        let cap_nodt = probe_fttr_capabilities_with(&r_nodt.fs());
        assert_eq!(cap_nodt.support_tier, FttrSupportTier::Unsupported);
        assert!(!cap_nodt.is_supported());
    }

    #[test]
    fn p007_single_olt_owner_mutex_blocks_concurrent_zwrt_olt_vs_zte_fttrd_and_17n6() {
        let root = TempFttrRoot::new("mutex");
        let caps_17n3 = FttrCapabilityMatrix::for_board(FttrBoardId::G100s17n3);
        let caps_17n6 = FttrCapabilityMatrix::for_board(FttrBoardId::G100p17n6);
        let my_pid = std::process::id();

        // 1. G100P-17N6 MUST be rejected before touching any lockfile
        let n6_err = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n6,
            OltControllerStack::ZteFttrd,
            my_pid,
            false,
        )
        .unwrap_err();
        assert!(matches!(n6_err, OltOwnershipError::BoardUnsupported { .. }));
        assert!(n6_err.to_json().contains("FTTR_BOARD_UNSUPPORTED"));

        // 2. zte-fttrd acquires exclusive ownership of /dev/peripheral
        let fttrd_guard = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n3,
            OltControllerStack::ZteFttrd,
            my_pid,
            true,
        )
        .expect("first OLT owner acquisition must succeed");

        // Live inspection confirms zte-fttrd owns /dev/peripheral
        let snap = inspect_olt_ownership_with_root(Some(&root.0));
        assert_eq!(snap.active_owner, Some(OltControllerStack::ZteFttrd));
        assert_eq!(snap.holder_pid, Some(my_pid));
        assert!(snap.holder_alive);
        assert!(!snap.has_conflict);
        assert!(snap.optical_safety_decoupled_from_web);

        // 3. Concurrent zwrt-olt acquisition MUST be rejected with OwnerConflict!
        let conflict = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n3,
            OltControllerStack::ZwrtOlt,
            my_pid,
            true,
        )
        .unwrap_err();
        assert_eq!(
            conflict,
            OltOwnershipError::OwnerConflict {
                requested: OltControllerStack::ZwrtOlt,
                current_owner: OltControllerStack::ZteFttrd,
                holder_pid: my_pid,
                peripheral_device: OLT_PERIPHERAL_DEV_PATH.to_string(),
            }
        );
        assert!(conflict.to_json().contains("OLT_OWNER_CONFLICT"));

        // 4. After zte-fttrd releases lock, zwrt-olt may acquire cleanly
        drop(fttrd_guard);
        let olt_guard = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n3,
            OltControllerStack::ZwrtOlt,
            my_pid,
            true,
        )
        .expect("zwrt-olt acquisition after clean release must succeed");

        // Concurrent zte-fttrd now rejected!
        let rev_conflict = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n3,
            OltControllerStack::ZteFttrd,
            my_pid,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            rev_conflict,
            OltOwnershipError::OwnerConflict {
                requested: OltControllerStack::ZteFttrd,
                current_owner: OltControllerStack::ZwrtOlt,
                ..
            }
        ));
        drop(olt_guard);

        // 5. Competing UCI enabled config blocks activation until disabled
        root.write(
            "etc/config/zte_fttr",
            b"config fttr 'global'\n\toption enabled '1'\n",
        );
        let cfg_err = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n3,
            OltControllerStack::ZwrtOlt,
            my_pid,
            true,
        )
        .unwrap_err();
        assert_eq!(
            cfg_err,
            OltOwnershipError::CompetingStackEnabledInConfig {
                requested: OltControllerStack::ZwrtOlt,
                competing: vec![OltControllerStack::ZteFttrd],
            }
        );

        // 6. Legacy lock dir from competing stack blocks acquisition
        root.write(
            "etc/config/zte_fttr",
            b"config fttr 'global'\n\toption enabled '0'\n",
        );
        root.mkdir("var/lock/zte-fttr.lock");
        let legacy_err = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n3,
            OltControllerStack::ZwrtOlt,
            my_pid,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            legacy_err,
            OltOwnershipError::LegacyLockConflict {
                competing: OltControllerStack::ZteFttrd,
                ..
            }
        ));

        // 7. Verified-dead PID stale lock recovers automatically
        let _ = fs::remove_dir_all(root.0.join("var/lock/zte-fttr.lock"));
        root.write(
            "var/lock/ferro-olt-owner.lock",
            b"owner=zte-fttrd\npid=999999\nperipheral=/dev/peripheral\nacquired_at=1\n",
        );
        let recovered = acquire_olt_ownership_with_root(
            Some(&root.0),
            &caps_17n3,
            OltControllerStack::ZwrtOlt,
            my_pid,
            true,
        )
        .expect("verified dead PID lock should be recovered");
        assert_eq!(recovered.record().owner, OltControllerStack::ZwrtOlt);

        // 8. Handoff plan enforces laser quiesce & never auto-falls back to competitor
        let plan = plan_olt_stack_handoff(
            Some(OltControllerStack::ZteFttrd),
            OltControllerStack::ZwrtOlt,
            &caps_17n3,
        )
        .expect("handoff plan on 17n3");
        assert!(!plan.auto_fallback_to_competitor_on_failure);
        assert!(plan.optical_safety_decoupled_from_web);
        assert!(plan.steps.iter().any(|s| s.contains("tx_disable=1")));
        assert!(plan_olt_stack_handoff(None, OltControllerStack::ZwrtOlt, &caps_17n6).is_err());
    }
}
