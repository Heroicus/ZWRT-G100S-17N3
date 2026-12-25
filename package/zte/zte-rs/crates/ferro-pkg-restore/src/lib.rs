// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 6.0 event-driven first-boot user package & raw-binary restore engine.

pub mod apk;
pub mod engine;
pub mod manifest;
pub mod raw_bin;
pub mod readiness;
pub mod services;
pub mod state;

use std::path::Path;

use ferro_common::manifest::PkgRestoreState;

pub use engine::{build_plan_json, format_status_json, run_cli, run_restore, RunOptions, RunReason, RunResult};
pub use state::{
    bump_reconcile_gen, dismiss_restore_warnings, mark_package_removed_by_user,
    read_reconcile_gen, read_restore_status, RECONCILE_GEN_PATH,
};

/// Compile-time assertions locking the mandatory public Rust API contract.
const _: fn(&Path) -> Option<PkgRestoreState> = read_restore_status;
const _: fn(&Path, &str) -> Result<(), String> = mark_package_removed_by_user;
const _: fn(&Path) -> Result<bool, String> = dismiss_restore_warnings;
const _: fn(&[String]) -> i32 = run_cli;
