// SPDX-License-Identifier: GPL-2.0-only
//! System settings, CPU frequency scaling, services/plugins, cron, diagnostics,
//! power actions, manual OTA upload/flash, and `.tar.gz` backup/restore handlers.

mod backup;
mod general;
mod ota;
mod services;
#[cfg(test)]
mod tests;

pub use backup::{handle_system_backup_archive, handle_system_backup_restore};
pub use general::{
    handle_system_backup_status, handle_system_cron_get, handle_system_cron_post,
    handle_system_general_get, handle_system_general_post, handle_system_logs,
    handle_system_power_action, handle_system_processes, handle_tx_ledger,
};
pub use ota::{
    handle_system_ota_flash, handle_system_ota_upload, handle_system_ota_upload_clear,
};
pub(crate) use services::invalidate_system_services_cache;
pub use services::{handle_system_service_action, handle_system_services_get};
