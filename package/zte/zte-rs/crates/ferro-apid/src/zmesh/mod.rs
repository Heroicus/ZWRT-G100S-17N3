// SPDX-License-Identifier: GPL-2.0-only
//! ZMesh multi-protocol mesh controller + prplMesh EasyMesh integration for `ferro-apid`.
//!
//! Talks directly to `/var/run/zmesh/zmeshd.sock` via single-line JSON-RPC 2.0 over
//! Unix Domain Sockets (`std::os::unix::net::UnixStream`) so credentials (`passphrase`,
//! `password`, `ubus_pass`) NEVER cross `/proc/<pid>/cmdline` argv boundaries.
//!
//! Supports:
//! - `/etc/config/zmesh` (primary) + `/etc/config/prplmesh` (EasyMesh engine) + legacy `/etc/config/zte_mesh` fallback
//! - On-demand start/stop & strict mutual exclusion between `zmeshd`/`zmesh-agent` and `prplmesh`
//! - Full node normalization & partitioning into managed `nodes[]` vs pending `discovered[]`
//! - Protocol capability matrix (`zte_oem` / `easymesh` / `owrt_ubus` / `aimesh` / `tplink_tpds` / `zml2` / `zmesh_ext`)
//! - Strict secret redaction: never echoes `passphrase`, `key`, `ubus_pass`, or `key_passphrase`

mod actions;
mod creds;
mod rpc;
mod service;
#[cfg(test)]
mod tests;
mod topology;

// Public exports (8/8)
pub use self::actions::handle_wireless_mesh_post;
pub use self::rpc::{protocol_display_label, zmesh_rpc_call, ZMESH_SOCK_PATH};
pub use self::topology::{
    handle_wireless_mesh_get, load_mesh_rooms, save_mesh_rooms, MESH_ROOMS_REL_PATH,
};

// Crate-internal exports (actually referenced outside `zmesh`)
pub(crate) use self::rpc::extract_json_object_raw;
pub(crate) use self::service::is_zmeshd_active_engine;
pub(crate) use self::topology::{
    fetch_mesh_remote_clients, normalize_mesh_band, resolve_unified_roam_rssi, MeshRemoteClient,
};
