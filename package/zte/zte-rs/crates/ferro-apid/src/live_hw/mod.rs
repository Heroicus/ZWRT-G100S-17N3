// SPDX-License-Identifier: GPL-2.0-only
//! Real-hardware live telemetry collectors for `ferro-apid` (zero external crates).
//!
//! Modularized into strictly acyclic domain submodules; this file contains only
//! module declarations and compatibility re-exports (zero business logic).

mod cache;
pub(crate) mod client_access;
mod home;
mod memory;
mod network;
mod pon;
mod sqm;
mod system;
mod wireless;

pub use cache::{
    apply_uci_live, check_init_enabled, invalidate_all_live_caches, invalidate_live_caches_for_pkg,
    is_live_openwrt, run_cmd_capture_timeout, run_cmd_capture_timeout_partial,
    run_cmd_capture_timeout_with_stdin, shrink_idle_live_caches, TTL_LOWLAT_STATUS_MS,
    TTL_NPU_STATUS_MS, TTL_PON_HOME_MS, TTL_SQM_STATUS_MS, TTL_WIFI7_STATUS_MS,
};
pub use home::{
    enrich_blackbox_raw_o1, fetch_pon_home_json, read_conntrack_total,
    read_flowtable_summary_with_fallback, FlowtableSummary,
};
pub use memory::MemoryLayout;
pub use network::{
    export_wan_history_json, fetch_ip_neighbors, fetch_latency_radar_json, fetch_live_iface_addrs,
    fetch_npu_offload_summary, fetch_npu_status_json, is_valid_sfp_combo_mode,
    latest_wan_rate_kbps, parse_sfp_combo_text, read_sfp_combo_state, sample_wan_throughput_tick,
    write_sfp_combo_mode, LiveIfaceAddr, LiveNeighbor, SfpComboState,
};
pub use pon::{
    enable_l2br_untagged_params, fetch_fttr_olt_json, fetch_pon_detail, parse_l2br_debugfs_text,
    parse_ponctl_output, read_l2br_debugfs_state, L2brDebugfsState, LivePonDetail,
};
pub use sqm::{
    export_live_apps_json, fetch_lowlat_status_json, fetch_sqm_status_json, LIVE_APP_RESYNC_GAP_MS,
    LIVE_APP_TTL_MS,
};
pub use system::fs_avail_bytes;
pub use wireless::{
    fetch_bridge_wired_fdb, fetch_live_wifi_bands, fetch_mru_status_json,
    fetch_wifi7_status_json, fetch_wifi_clients_map, format_wired_port_label, LiveWifiBand,
    WifiClientInfo,
};
