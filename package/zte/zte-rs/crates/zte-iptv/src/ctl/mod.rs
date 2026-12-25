// SPDX-License-Identifier: GPL-2.0-only
//! ZTE Dedicated IPTV v2 Orchestrator (`zte-iptv-ctl`).
//!
//! Coordinates:
//!   1. Channel & Bridge (`ipoe_wan_only` / `ipoe_route` / `ipoe_bridge` + reversible `br-lan` port binding)
//!   2. Pure-fw4 Multicast Proxy (`zte-iptv-omcproxy`) + `omc-init`
//!   3. Dual-Engine Unicast Hub (`zte-iptv-msd`) + `msd-init`
//!   4. Hotplug & udhcpc hooks (`hook-iface`, `hook-net`, `hook-udhcpc`)

pub mod apply;
pub mod daemon_init;
pub mod domain;
pub mod hooks;
pub mod status;
pub mod sys_ops;

use zte_sys::json::JsonWriter;

use crate::ctl::apply::{
    apply_config, apply_msd_service, apply_omc_service, renew_ipoe_wan, stop_msd_service,
    stop_omc_service, teardown_and_restore,
};
use crate::ctl::daemon_init::{run_msd_init, run_omc_init, DaemonInitAction};
use crate::ctl::hooks::{run_hook_iface, run_hook_net, run_hook_udhcpc};
use crate::ctl::status::build_status_json;
use crate::ctl::sys_ops::{
    build_current_opt60_hex, ensure_pkg_section_and_set, get_tracked_pulled_ports, log_err,
    uci_exists, uci_get_or, FlockGuard,
};
use crate::net_ffi::strip_applet_argv0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtlCommand {
    Status,
    PreviewOpt60,
    Boot,
    Apply,
    Disable,
    Renew,
    ApplyOmc,
    StopOmc,
    ApplyMsd,
    StopMsd,
    DisableAll,
    HookIface,
    HookNet,
    HookUdhcpc(String),
    OmcInit(DaemonInitAction),
    MsdInit(DaemonInitAction),
}

pub fn parse_ctl_command(args: &[String]) -> Result<CtlCommand, String> {
    let (_prog, rest) = strip_applet_argv0(args, "zte-iptv-ctl");
    let cmd = rest.first().map(|s| s.as_str()).unwrap_or("status");
    match cmd {
        "status" => Ok(CtlCommand::Status),
        "preview-opt60" => Ok(CtlCommand::PreviewOpt60),
        "boot" => Ok(CtlCommand::Boot),
        "apply" => Ok(CtlCommand::Apply),
        "disable" | "stop" => Ok(CtlCommand::Disable),
        "renew" => Ok(CtlCommand::Renew),
        "apply-omc" => Ok(CtlCommand::ApplyOmc),
        "stop-omc" => Ok(CtlCommand::StopOmc),
        "apply-msd" => Ok(CtlCommand::ApplyMsd),
        "stop-msd" => Ok(CtlCommand::StopMsd),
        "disable-all" => Ok(CtlCommand::DisableAll),
        "hook-iface" => Ok(CtlCommand::HookIface),
        "hook-net" => Ok(CtlCommand::HookNet),
        "hook-udhcpc" => {
            let ev = rest.get(1).cloned().unwrap_or_default();
            Ok(CtlCommand::HookUdhcpc(ev))
        }
        "omc-init" => {
            let act = rest
                .get(1)
                .and_then(|s| DaemonInitAction::parse(s))
                .ok_or_else(|| "omc-init requires triggers|prepare|stop".to_string())?;
            Ok(CtlCommand::OmcInit(act))
        }
        "msd-init" => {
            let act = rest
                .get(1)
                .and_then(|s| DaemonInitAction::parse(s))
                .ok_or_else(|| "msd-init requires triggers|prepare|stop".to_string())?;
            Ok(CtlCommand::MsdInit(act))
        }
        other => Err(other.to_string()),
    }
}

pub fn format_error_json(msg: &str) -> String {
    let mut w = JsonWriter::with_capacity(msg.len() + 32);
    w.begin_obj();
    w.kv_bool("ok", false);
    w.kv_str("error", msg);
    w.end_obj();
    w.into_string()
}

pub fn format_apply_json(action: &str, restored_ports: &[String]) -> String {
    let mut w = JsonWriter::with_capacity(128);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("action", action);
    w.key_arr("restored_ports");
    for p in restored_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

pub fn format_restored_json(restored_ports: &[String]) -> String {
    let mut w = JsonWriter::with_capacity(96);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.key_arr("restored_ports");
    for p in restored_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

pub fn format_preview_opt60_json(hex: &str) -> String {
    let mut w = JsonWriter::with_capacity(hex.len() + 32);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("opt60_hex", hex);
    w.end_obj();
    w.into_string()
}

fn fail_json(msg: &str) -> i32 {
    log_err(msg);
    println!("{}", format_error_json(msg));
    1
}

pub fn main_zte_iptv_ctl(args: &[String]) -> i32 {
    let cmd = match parse_ctl_command(args) {
        Ok(c) => c,
        Err(_) => {
            eprintln!(
                "Usage: zte-iptv-ctl {{status|apply|disable|renew|apply-omc|stop-omc|apply-msd|stop-msd|disable-all|boot|preview-opt60|hook-iface|hook-net|hook-udhcpc|omc-init|msd-init}}"
            );
            return 1;
        }
    };

    match cmd {
        CtlCommand::Status => {
            println!("{}", build_status_json());
            0
        }
        CtlCommand::PreviewOpt60 => {
            let hex = build_current_opt60_hex().ok().flatten().unwrap_or_default();
            println!("{}", format_preview_opt60_json(&hex));
            0
        }
        CtlCommand::Boot => {
            // Fast zero-fork exit when all 3 IPTV services are disabled and no stale topology exists!
            let iptv_en = uci_get_or("zte_iptv.main.enabled", "0") == "1";
            if !iptv_en
                && !uci_exists("network.zte_iptv_br")
                && !uci_exists("network.zte_iptv_wan")
                && get_tracked_pulled_ports().is_empty()
            {
                return 0;
            }
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            if uci_get_or("zte_iptv.main.enabled", "0") == "1" {
                if let Err(e) = apply_config(true) {
                    return fail_json(&e);
                }
            } else if uci_exists("network.zte_iptv_br")
                || uci_exists("network.zte_iptv_wan")
                || !get_tracked_pulled_ports().is_empty()
            {
                let _ = teardown_and_restore();
            }
            // Do NOT call reload_companion_daemons() here: S98/S99 start omcproxy/msd next!
            0
        }
        CtlCommand::Apply => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            match apply_config(false) {
                Ok(res) => {
                    println!("{}", format_apply_json(&res.action, &res.restored_ports));
                    0
                }
                Err(e) => fail_json(&e),
            }
        }
        CtlCommand::Disable => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            ensure_pkg_section_and_set("zte_iptv", "main", "iptv", Some("enabled"), Some("0"));
            let restored = teardown_and_restore();
            println!("{}", format_restored_json(&restored));
            0
        }
        CtlCommand::Renew => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            renew_ipoe_wan();
            println!(r#"{{"ok":true}}"#);
            0
        }
        CtlCommand::ApplyOmc => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            match apply_omc_service() {
                Ok(()) => {
                    println!(r#"{{"ok":true}}"#);
                    0
                }
                Err(e) => fail_json(&e),
            }
        }
        CtlCommand::StopOmc => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            stop_omc_service();
            println!(r#"{{"ok":true}}"#);
            0
        }
        CtlCommand::ApplyMsd => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            match apply_msd_service() {
                Ok(()) => {
                    println!(r#"{{"ok":true}}"#);
                    0
                }
                Err(e) => fail_json(&e),
            }
        }
        CtlCommand::StopMsd => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            stop_msd_service();
            println!(r#"{{"ok":true}}"#);
            0
        }
        CtlCommand::DisableAll => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            stop_msd_service();
            stop_omc_service();
            ensure_pkg_section_and_set("zte_iptv", "main", "iptv", Some("enabled"), Some("0"));
            let restored = teardown_and_restore();
            println!("{}", format_restored_json(&restored));
            0
        }
        CtlCommand::HookIface => run_hook_iface(),
        CtlCommand::HookNet => run_hook_net(),
        CtlCommand::HookUdhcpc(ev) => run_hook_udhcpc(&ev),
        CtlCommand::OmcInit(act) => run_omc_init(act),
        CtlCommand::MsdInit(act) => run_msd_init(act),
    }
}
