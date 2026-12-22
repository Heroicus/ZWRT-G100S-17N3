// SPDX-License-Identifier: GPL-2.0-only
//! Compatibility facade preserving `wifi7::engine::*` exports across split submodules.
//!
//! Implementation lives in sibling modules:
//! - `state`: constants, `OpState` persistence, core types, and `Wifi7Context` definition
//! - `atomic_io`: atomic file swap/install, staged UCI checks, timeouts, deferred `zmesh` sync
//! - `probe`: runtime `iw`/`hostapd_cli`/`ubus`/DFS/UAPSD probes and snapshot verification
//! - `plan`: discovery, preflight checks, candidate synthesis, MAC allocation, backup save, side edits
//! - `lowlat`: low-latency migration journal and recovery
//! - `apply`: pre-write recovery, backup release, apply/finish transaction, and `heal_mlo`

// Re-export public items (12/12).
pub use super::atomic_io::{has_staged_uci, run_pending_zmesh_sync_once};
pub use super::state::{
    ExpectedAp, MloState, PreflightPlan, Wifi7Context, BACKUP_DIR, CFG_PATH, STATE_DIR, ZMESH_CFG,
    ZTE_MESH_CFG, ZTE_ROAM_CFG,
};

// Re-export crate-internal items (6/6).
pub(crate) use super::state::{
    now_unix_sec, read_op_state, write_op_state_atomic, OpState, INTERRUPTED_OP_MSG,
    OP_DEFAULT_DEADLINE_SECS,
};
