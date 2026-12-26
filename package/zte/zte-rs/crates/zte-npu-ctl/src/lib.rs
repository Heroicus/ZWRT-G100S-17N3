// SPDX-License-Identifier: GPL-2.0-only
//! Pure, memory-safe Rust implementations of the 4 ZTE NPU control applets:
//! - `cpupin` (`main_cpupin`): multi-thread CPU affinity + nice pinning
//! - `npu-qos` (`main_npu_qos`): NPU hardware shaper, WRR scheduler, flags & tunnel control
//! - `client-limits` (`main_client_limits`): stateless per-MAC NPU rate limiter
//! - `zx279133-wan-ports` (`main_wan_ports`): UCI/netdev/DSA WAN topology sync

pub mod client_limits;
pub mod cpupin;
pub mod fttr;
pub mod lowlat;
pub mod npu_ctl;
pub mod npu_flow;
pub mod npu_qos;
pub mod wan_ports;

pub use client_limits::main_client_limits;
pub use cpupin::main_cpupin;
pub use fttr::{
    acquire_olt_ownership_with_root, inspect_olt_ownership, inspect_olt_ownership_with_root,
    plan_olt_stack_handoff, probe_fttr_capabilities, probe_fttr_capabilities_with, FttrBoardId,
    FttrCapabilityMatrix, FttrScenarioMatrix, FttrScenarioStatus, FttrSupportTier,
    OltControllerStack, OltHandoffPlan, OltOwnerGuard, OltOwnerRecord, OltOwnershipError,
    OltOwnershipSnapshot, OLT_OWNER_FLOCK_PATH, OLT_OWNER_LOCK_PATH, OLT_PERIPHERAL_DEV_PATH,
};
pub use lowlat::main_zte_lowlat;
pub use npu_qos::main_npu_qos;
pub use wan_ports::{
    collect_wan_phys_ports, flush_wan_binding, flush_wan_binding_for_iface,
    flush_wan_binding_for_iface_with, is_companion_internal_port, main_wan_ports,
    probe_usb_wan_offload, probe_usb_wan_offload_with, query_wan_binding,
    resolve_wan_binding_with_sid, FlushConvergenceState, UsbWanCapabilityReport, UsbWanOffload,
    WanBindingFlushOutcome, WanBindingResolveError, WanLineIdentity,
};
