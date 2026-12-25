// SPDX-License-Identifier: GPL-2.0-only
//! Smart DPU SQM v5 / ZOAF v2 / MAC telemetry / scheduled MAC guard / daily UBIFS history
//! & JSON API controller (`sqm-npu-ctl`).

pub mod actions;
pub mod hist;
pub mod home_snapshot;
pub mod hotplug;
pub mod hw_slots;
pub mod io_adapter;
pub mod json_views;
pub mod limits_cmd;
pub mod oaf;
pub mod parse;
pub mod policy;
pub mod topology;
pub mod uci;

pub use json_views::{build_status_json, status_json_linux};
pub use hw_slots::{
    kbps_to_npu_bytes_per_sec, npu_bytes_per_sec_to_kbps, HwRateSlotEntry, HwRateSlotManager,
    HwSlotCounts, HwSlotState, SlotAllocationError, SlotMutationOutcome, MAX_HW_RATE_SLOTS,
};
pub use policy::{
    audit_sqm_nft_ct_mark_isolation, is_valid_patch317_sqm_ctmark, SqmCtMarkAudit,
    PATCH317_CT_FLAGS_MASK, PATCH317_CT_META_MASK, PATCH317_CT_PREFIX, PATCH317_CT_PREFIX_MASK,
    PATCH317_CT_QUEUE_MASK,
};

use crate::actions::{cmd_apply_policy, cmd_oaf_reload, cmd_stop_policy, sync_mac_policy_runtime};
use crate::hotplug::cmd_hotplug_sync;
use crate::io_adapter::{CtlIo, LinuxCtlIo};
use crate::json_views::{cmd_connections_json, cmd_mac_snap_json, cmd_status_json};
use crate::limits_cmd::{
    cmd_app_limit, cmd_flow_limit, cmd_hist_clear, cmd_hist_flush, cmd_host_limit, cmd_mac_clear,
    cmd_reset_stats, cmd_set_weights, cmd_unlearn, cmd_whitelist_add, cmd_whitelist_del,
};

/// Testable CLI dispatcher accepting an injected `CtlIo` implementation.
/// `args` follows C-style `argv` convention: `args[0]` is applet basename (`"sqm-npu-ctl"`),
/// `args[1]` is the subcommand (defaulting to `"status"` when omitted).
pub fn run_sqm_npu_ctl(io: &dyn CtlIo, args: &[String]) -> i32 {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    let notify_procd = std::env::var("SQM_NPU_FROM_INIT").as_deref() != Ok("1");

    match sub {
        "status" => cmd_status_json(io),
        "mac-snap" => cmd_mac_snap_json(io, args),
        "mac-clear" => cmd_mac_clear(io, args),
        "hist-flush" => {
            let mut force = false;
            let mut quiet = false;
            let mut if_active = false;
            for a in args.iter().skip(2) {
                if a == "--force" {
                    force = true;
                } else if a == "--quiet" {
                    quiet = true;
                } else if a == "--if-active" {
                    if_active = true;
                }
            }
            cmd_hist_flush(io, force, !quiet, if_active)
        }
        "hist-clear" => cmd_hist_clear(io, args),
        "sync-mac-policy" => {
            let force = args.get(2).map(|s| s == "--force").unwrap_or(false);
            sync_mac_policy_runtime(io, None, force)
        }
        "connections" => cmd_connections_json(io),
        "apply" | "start" | "reload" => cmd_apply_policy(io, notify_procd),
        "stop" => cmd_stop_policy(io, notify_procd),
        "oaf-reload" => cmd_oaf_reload(io),
        "set-weights" => cmd_set_weights(io, args),
        "flow-limit" => cmd_flow_limit(io, args),
        "app-limit" => cmd_app_limit(io, args),
        "host-limit" => cmd_host_limit(io, args),
        "unlearn" => cmd_unlearn(io, args),
        "whitelist-add" if args.len() >= 3 => cmd_whitelist_add(io, &args[2]),
        "whitelist-del" if args.len() >= 3 => cmd_whitelist_del(io, &args[2]),
        "reset-stats" => cmd_reset_stats(io),
        "hotplug-sync" => cmd_hotplug_sync(io, args),
        _ => {
            io.write_stderr(
                "Usage: sqm-npu-ctl <status|mac-snap [start end]|mac-clear [mac|all]|\
                 hist-flush [--force] [--quiet] [--if-active]|hist-clear <all|before date|start [end]>|\
                 sync-mac-policy|connections|apply|start|stop|oaf-reload|set-weights|\
                 flow-limit|app-limit|host-limit|unlearn|whitelist-add|whitelist-del|reset-stats|\
                 hotplug-sync --kind <iface|net> --name <dev> --action <act>>\n",
            );
            2
        }
    }
}

/// Public multi-call entry point wired into `zte-core-bin` for `sqm-npu-ctl`.
pub fn main_sqm_npu_ctl(args: &[String]) -> i32 {
    let io = LinuxCtlIo::new();
    run_sqm_npu_ctl(&io, args)
}

#[cfg(test)]
mod tests;
