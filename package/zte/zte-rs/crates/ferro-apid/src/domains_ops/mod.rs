// SPDX-License-Identifier: GPL-2.0-only
//! Real sysroot-parameterized OpenWrt operations domain adapters for `ferro-apid`:
//! - M6 Security & VPN (`/api/security/*`, `/api/services/upnp`)
//! - M7 Services, Storage & Tasks (`/api/services/*`, `/api/storage/*`, `/api/tasks/*`)
//! - M8 Ferro Lab & Flight (`/api/lab/*`, `/api/flight/*`)
//! - M9 System, Artifacts & Tx Ledger (`/api/system/*`, `/api/artifacts/*`, `/api/tx/{ledger,import-report}`)
//!
//! Strict invariants:
//! - Zero external crates, zero AI / zero MCP, zero hardcoded fake data
//! - All private keys / passwords / secrets strictly redacted (`***REDACTED***` or `ZwrtConfig::to_toml_redacted`)
//! - IPsec SEC crypto offload vs CPU XFRM forwarding honestly separated (INV-03)
//! - CPU OPP max frequency strictly pinned to `1200 MHz` (silicon hard ceiling)
//! - Managed core services protected against accidental stop/disable; factory-reset respects Heyang read-only NAND guard

mod lab;
mod security;
mod services;
mod shared;
mod system;

pub use lab::{
    handle_flight_events, handle_lab_ab_get, handle_lab_ab_post, handle_lab_experiment_abort,
    handle_lab_hwdiag,
};
pub use security::{
    handle_security_access_get, handle_security_access_post, handle_security_firewall_get,
    handle_security_firewall_post, handle_security_ipsec_get, handle_security_ipsec_post,
    handle_security_ipsets, handle_security_nat_get, handle_security_nat_post,
    handle_security_nftables, handle_security_pd0_reclaim, handle_security_rules_get,
    handle_security_rules_mut, handle_security_session_revoke, handle_security_sessions_get,
    handle_security_wireguard_get, handle_security_wireguard_post, handle_upnp_get,
    handle_upnp_post, session_ref_from_id,
};
pub use services::{
    handle_services_ddns_get, handle_services_ddns_post, handle_services_dhcp_get,
    handle_services_dhcp_post, handle_services_dns_get, handle_services_dns_post,
    handle_services_files, handle_services_lan, handle_services_netports,
    handle_services_routes_get, handle_services_routes_post, handle_services_tools_get,
    handle_services_tools_run, handle_storage_overview, handle_task_cancel, handle_task_get,
};
pub use system::{
    handle_artifacts_export, handle_system_backup_archive, handle_system_backup_restore,
    handle_system_cron_get, handle_system_cron_post, handle_system_general_get,
    handle_system_general_post, handle_system_logs, handle_system_ota_flash,
    handle_system_ota_upload, handle_system_ota_upload_clear, handle_system_packages,
    handle_system_power_action, handle_system_processes, handle_system_service_action,
    handle_system_services_get, handle_tx_ledger,
};
