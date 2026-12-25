// SPDX-License-Identifier: GPL-2.0-only
//! iStoreOS-style Native Zero-SSH Plugin Configuration & Global Transparent Proxy Engine Backend
//! (`GET/POST /api/system/app-config`).
//!
//! Supported 11 applications (`?app=all|<id>`):
//! - Native zero-SSH config & lifecycle:
//!   `tailscale`, `zerotier`, `frpc`, `aria2`, `sing-box`, `xray-core`, `mihomo`, `lucky`
//! - Built-in dedicated-route status bridges:
//!   `ddnsto` (`#security/ddnsto`), `prplmesh` (`#wireless/mesh`), `ipsec-gw` (`#security/proxy`)
//!
//! Security & architecture invariants:
//! - Zero external crates (pure `std` + `zte_sys` + internal `crate::crypto`/`http`/`snapshot`).
//! - NEVER echoes plaintext `auth_key`, `token`, or `rpc_secret` in GET/POST responses or logs
//!   (always uses `has_auth_key`, `has_token`, `has_secret` booleans and sanitizes log lines).
//! - Atomic `0600` writes for all UCI, TOML, JSON, and proxy engine configs (max 512 KiB).
//! - Strips `LD_PRELOAD` before spawning any external CLI or init script.
//! - Strict input validation against command, UCI, TOML, and nftables injection.
//! - Full `sysroot` isolation for deterministic offline unit tests.

mod catalog;
mod downloads;
pub(crate) mod generic;
mod npu_tun;
mod proxy;
mod shared;
mod tunnels;

pub use catalog::{handle_app_config_get, handle_app_config_post};
pub(crate) use npu_tun::apply_sec_tuning;
pub(crate) use proxy::{
    disarm_active_proxy_npu_locked, expire_mihomo_upload, handle_mihomo_upload,
    reconcile_proxy_npu_offload_locked,
    refresh_proxy_npu_cn_ranges_locked, restore_on_boot, spawn_reconcile_if_triggered,
    with_proxy_ctl_lock, with_proxy_ctl_lock_under, write_reconcile_trigger,
};
pub use proxy::render_tproxy_nft;
pub use shared::sanitize_app_log_line;
pub use tunnels::{
    parse_frpc_toml, parse_tailscale_status_json, parse_zerotier_listnetworks, render_frpc_toml,
    FrpcConfig, FrpcProxy, TailscaleLiveStatus, TailscalePeer, ZeroTierLiveNet,
};
