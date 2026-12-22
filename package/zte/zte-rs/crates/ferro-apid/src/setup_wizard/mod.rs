// SPDX-License-Identifier: GPL-2.0-only
//! Guided setup audit and one-click optimal performance configurator for FerroOS 4.0.
//!
//! Exposes two public HTTP handlers for `server.rs` integration:
//! - `handle_setup_audit`    (`GET  /api/system/setup/audit`)
//! - `handle_setup_optimize` (`POST /api/system/setup/optimize`)
//!
//! Invariants:
//! - Zero external crates (pure `std`, `zte_sys::json::JsonWriter`, and `crate::*`)
//! - Strict anti-fake-green scoring: uncollected telemetry or missing UCI never scores full marks
//! - Secrets (`pppoe_pass`, `wifi_password`) are strictly validated and NEVER echoed in responses
//! - Live UCI writes and service reloads are strictly gated by
//!   `!cfg!(test) && sysroot.is_none() && crate::live_hw::is_live_openwrt(tx_state_dir)`

mod audit;
mod collect;
mod live_exec;
mod model;
mod optimize;
#[cfg(test)]
mod tests;

pub use self::audit::handle_setup_audit;
pub use self::model::SETUP_DONE_MARKER_PATH;
pub use self::optimize::handle_setup_optimize;
