// SPDX-License-Identifier: GPL-2.0-only
//! Modular network domains facade preserving `crate::domains_net::*` compatibility.

mod clients;
mod devices;
mod overview;
mod pon;
mod qos;
mod shared;
mod wan;
mod wireless;

// ---- shared (11 pub + 11 pub(crate)) ----
pub use shared::{
    build_read_receipt, build_write_receipt, clean_tsv_cell, load_tsv_map, load_tsv_rows,
    parse_uci_file, parse_uci_str, save_tsv_map, save_tsv_rows, write_board_header, UciSection,
};
pub(crate) use shared::{
    canonical_uci_ref, extract_json_i64_flex, extract_json_u64_flex, find_json_array_body,
    is_live_openwrt_host, is_valid_uci_value, run_uci, run_uci_quiet, run_uci_set_kv,
    spawn_detached, split_json_array_objects,
};

// ---- overview (1 pub) ----
pub use overview::handle_overview_connections;

// ---- clients (13 pub) ----
pub use clients::{
    build_clients_list_json, handle_client_action, handle_client_detail, handle_client_woe,
    handle_clients_groups, handle_clients_groups_post, handle_clients_list, handle_clients_policy,
    load_client_meta, save_client_meta, ClientGroupRecord, ClientMetaStore, CLIENT_META_REL_PATH,
};

// ---- qos (6 pub) ----
pub use qos::{
    handle_traffic_apps_get, handle_traffic_apps_override, handle_traffic_lowlat,
    handle_traffic_qos_get, handle_traffic_qos_set, handle_traffic_routing_set,
};

// ---- pon (3 pub + 1 pub(crate)) ----
pub use pon::{handle_wan_pon_get, handle_wan_pon_set, has_pon_hardware_node};
pub(crate) use pon::handle_wan_pon_set_with_sysroot;

// ---- devices (3 pub(crate)) ----
pub(crate) use devices::{
    is_port_available_for_wan_bridge, ports_occupied_by_other_bridges,
    validate_mgmt_bridge_candidate,
};

// ---- wan (8 pub + 2 pub(crate)) ----
pub use wan::{
    handle_wan_dial_log, handle_wan_interfaces_get, handle_wan_interfaces_set,
    handle_wan_interfaces_set_with_sysroot, handle_wan_iptv_get, handle_wan_iptv_set,
    handle_wan_ipv6, handle_wan_tunnels,
};
pub(crate) use wan::{execute_wan_redial, fetch_live_ubus_interfaces, parse_firewall_zone_map};

// ---- wireless (7 pub + 9 pub(crate)) ----
pub use wireless::{
    handle_wireless_mesh_get, handle_wireless_radios_get, handle_wireless_roaming_get,
    handle_wireless_spectrum, handle_wireless_ssids_get, handle_wireless_state_post,
    probe_hostapd_ap_enabled,
};
pub(crate) use wireless::{
    classify_set_mlo_reply, handle_wireless_state_post_with_sysroot, is_uci_11r_enabled,
    reject_11r_if_mlo_active, resolve_primary_wifi_targets, select_primary_ap_for_radio,
    select_primary_mlo_section, try_lock_wifi_write, SetMloReplyOutcome, WIFI7_LOCK_PATH,
};
