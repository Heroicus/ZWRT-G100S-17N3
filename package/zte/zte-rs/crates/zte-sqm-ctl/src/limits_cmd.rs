// SPDX-License-Identifier: GPL-2.0-only
//! Interactive SQM limit, weight, whitelist, unlearn, and history CLI subcommands.

use std::fs;
use std::os::raw::c_void;

use zte_sqm_engine::qos_v6::{
    decode_sched_v6_ext, ZteNpuQosOpReqV6, ZTE_NPU_QOS_PIPE_F_USE_STRICT_MASK,
};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, ENOENT};
use zte_sys::uapi_npu::{
    zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
    zte_npu_sqm_flow_cap_entry, zte_npu_sqm_mac_rec, zte_npu_sqm_mac_snap_req,
    zte_npu_sqm_snap_req, ZTE_NPU_CTL_IOC_GET_CLIENTS, ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
    ZTE_NPU_CTL_IOC_QOS_OP, ZTE_NPU_CTL_IOC_SET_CLIENT, ZTE_NPU_CTL_IOC_SQM_MAC_SNAP,
    ZTE_NPU_CTL_IOC_SQM_SNAP, ZTE_NPU_CTL_MAX_CLIENTS, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED, ZTE_NPU_QOS_F_POLICE_ENABLED, ZTE_NPU_QOS_F_SQM_ENABLED,
    ZTE_NPU_QOS_MAX_SCHEDS, ZTE_NPU_QOS_OP_SET_FLAGS, ZTE_NPU_QOS_OP_SET_SCHED,
    ZTE_NPU_SQM_MAX_FCAP_BATCH,
};

use crate::actions::{update_effective_host_limit, EFFECTIVE_POLICY_PATH};
use crate::hist::{
    hist_clear_range, hist_clear_today_mac, hist_flush_live, hist_lock_acquire, hist_today_ymd,
    parse_ymd, prev_ymd, SQM_HIST_BASE_PATH, SQM_HIST_FLAG_PATH, SQM_HIST_MAX_MACS,
};
use crate::hw_slots::{
    kbps_to_npu_bytes_per_sec, HwRateSlotManager, SlotAllocationError, MAX_HW_RATE_SLOTS,
};
use crate::io_adapter::{acquire_policy_lock, box_zeroed, errno_desc, vec_zeroed, CtlIo};
use crate::json_views::{append_app_limits_json, load_arp_table, load_dhcp_leases, SQM_UCI_PATH};
use crate::oaf::load_oaf_catalog_tmpfs;
use crate::parse::{
    format_mac_str, make_app_limit_sec_id, parse_l7_target_arg, parse_mac_str, parse_u32_strict,
    resolve_mac_or_ip_pure, truncate_utf8, valid_ip_or_cidr, valid_ip_or_cidr_ex,
    valid_token_no_ctrl, LeaseEntry,
};
use crate::policy::{is_smart_profile, resolve_strict_mask_uci};
use crate::uci::UciDoc;

const UCI_BIN: &str = "/sbin/uci";
const SQM_UCI_PKG: &str = "sqm-npu";

enum UciTxOp {
    Set(String),
    Delete(String),
    DelList(String),
    AddList(String),
}

/// Run checked individual `/sbin/uci` commands instead of `uci batch` (OpenWrt's
/// `uci batch` in `cli.c:563-585` swallows per-command errors and exits 0).
/// On any failure after mutating staged state (or on commit failure), reverts `pkg`
/// and returns `Err(rc)`.
fn uci_run_checked_tx(io: &dyn CtlIo, pkg: &str, ops: &[UciTxOp]) -> Result<(), i32> {
    let mut dirty = false;
    for op in ops {
        let (verb, arg) = match op {
            UciTxOp::Set(a) => ("set", a.as_str()),
            UciTxOp::Delete(a) => ("delete", a.as_str()),
            UciTxOp::DelList(a) => ("del_list", a.as_str()),
            UciTxOp::AddList(a) => ("add_list", a.as_str()),
        };
        if let Err(rc) = io.exec_capture(&[UCI_BIN, verb, arg]) {
            if dirty {
                let _ = io.exec_capture(&[UCI_BIN, "revert", pkg]);
            }
            return Err(rc);
        }
        dirty = true;
    }
    if dirty {
        if let Err(rc) = io.exec_capture(&[UCI_BIN, "commit", pkg]) {
            let _ = io.exec_capture(&[UCI_BIN, "revert", pkg]);
            return Err(rc);
        }
    }
    Ok(())
}

fn uci_section_exists(io: &dyn CtlIo, sec_id: &str) -> Result<bool, i32> {
    match UciDoc::load(io, SQM_UCI_PATH) {
        Ok(doc) => Ok(doc.find_named(None, Some(sec_id)).is_some()),
        Err(ENOENT) => Ok(false),
        Err(rc) => Err(rc),
    }
}

fn lookup_hostname(mac: &[u8; 6], leases: &[LeaseEntry], doc: Option<&UciDoc>) -> String {
    for l in leases {
        if &l.mac == mac && !l.hostname.is_empty() {
            return l.hostname.clone();
        }
    }
    if let Some(d) = doc {
        let mac_s = format_mac_str(mac);
        for s in &d.secs {
            if s.stype == "mac_policy" && s.get("mac", "").eq_ignore_ascii_case(&mac_s) {
                let nm = s.get("name", "");
                if !nm.is_empty() {
                    return nm.to_string();
                }
                break;
            }
        }
    }
    String::new()
}

fn resolve_mac_or_ip(io: &dyn CtlIo, arg: &str) -> Option<([u8; 6], String)> {
    let arps = load_arp_table(io, 256);
    let leases = load_dhcp_leases(io, 256);
    let doc = UciDoc::load(io, SQM_UCI_PATH).ok();
    resolve_mac_or_ip_pure(arg, &arps, &leases, doc.as_ref())
}

pub fn cmd_hist_flush(io: &dyn CtlIo, force: bool, emit_json: bool, if_active: bool) -> i32 {
    let mut macs = vec_zeroed::<zte_npu_sqm_mac_rec>(SQM_HIST_MAX_MACS);
    let leases = load_dhcp_leases(io, 128);
    let doc = UciDoc::load(io, SQM_UCI_PATH).ok();

    let mut wrote = false;
    let res: Result<(), i32> = (|| {
        let _lock = hist_lock_acquire(io)?;
        if if_active && !io.resolve_path(SQM_HIST_FLAG_PATH).exists() {
            return Ok(());
        }
        let mut mreq = zte_npu_sqm_mac_snap_req {
            version: ZTE_NPU_CTL_VERSION,
            max_macs: SQM_HIST_MAX_MACS as u32,
            macs_ptr: macs.as_mut_ptr() as u64,
            ..Default::default()
        };
        let live_cnt = if io
            .ctl_call(
                ZTE_NPU_CTL_IOC_SQM_MAC_SNAP,
                &mut mreq as *mut _ as *mut c_void,
                false,
            )
            .is_ok()
        {
            (mreq.out_macs as usize).min(SQM_HIST_MAX_MACS)
        } else {
            0
        };
        let lookup = |mac: &[u8; 6]| lookup_hostname(mac, &leases, doc.as_ref());
        wrote = hist_flush_live(io, &macs[..live_cnt], doc.as_ref(), Some(&lookup), force)?;
        Ok(())
    })();

    if emit_json {
        io.write_stdout(&format!(
            "{{\"ok\":{},\"flushed\":{}}}\n",
            if res.is_ok() { "true" } else { "false" },
            if wrote { "true" } else { "false" }
        ));
    }
    if res.is_ok() {
        0
    } else {
        1
    }
}

pub fn cmd_hist_clear(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        io.write_stderr(
            "Usage: sqm-npu-ctl hist-clear <all|before YYYY-MM-DD|YYYY-MM-DD [YYYY-MM-DD]>\n",
        );
        return 2;
    }
    let (start_ymd, end_ymd) = if args[2] == "all" {
        (2000_0101u32, 2099_1231u32)
    } else if args[2] == "before" && args.len() >= 4 {
        let Some(cutoff) = parse_ymd(&args[3]) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid date '{}' (expected YYYY-MM-DD)\n",
                args[3]
            ));
            return 2;
        };
        let end = prev_ymd(cutoff);
        if end < 2000_0101 {
            io.write_stdout("{\"deleted_files\":0,\"freed_bytes\":0,\"cleared_live\":false}\n");
            return 0;
        }
        (2000_0101u32, end)
    } else {
        let Some(start) = parse_ymd(&args[2]) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid start date '{}' (expected YYYY-MM-DD)\n",
                args[2]
            ));
            return 2;
        };
        let end = if args.len() >= 4 {
            match parse_ymd(&args[3]) {
                Some(e) => e,
                None => {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: invalid end date '{}' (expected YYYY-MM-DD)\n",
                        args[3]
                    ));
                    return 2;
                }
            }
        } else {
            start
        };
        (start, end)
    };

    let (del_cnt, freed, incl_today) =
        hist_clear_range(io, start_ymd, end_ymd).unwrap_or((0, 0, false));
    if incl_today {
        let _ = io.sqm_cmd("mac-stats clear all\n");
    }
    io.write_stdout(&format!(
        "{{\"deleted_files\":{},\"freed_bytes\":{},\"cleared_live\":{}}}\n",
        del_cnt,
        freed,
        if incl_today { "true" } else { "false" }
    ));
    0
}

pub fn cmd_mac_clear(io: &dyn CtlIo, args: &[String]) -> i32 {
    let raw_target = args.get(2).map(|s| s.as_str()).unwrap_or("all");
    let is_all = raw_target == "all";
    let (target_str, parsed_mac) = if is_all {
        ("all".to_string(), [0u8; 6])
    } else {
        if !valid_token_no_ctrl(raw_target, 24) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid mac-clear target '{raw_target}'\n"
            ));
            return 1;
        }
        let Some(mac) = parse_mac_str(raw_target) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid mac-clear target '{raw_target}'\n"
            ));
            return 1;
        };
        (format_mac_str(&mac), mac)
    };

    let cmd = format!("mac-stats clear {target_str}\n");
    if io.sqm_cmd(&cmd).is_err() {
        return 1;
    }

    if is_all {
        let (today, _) = hist_today_ymd(io);
        if today >= 2024_0101 {
            let _ = hist_clear_range(io, today, today);
        } else {
            let _ = fs::remove_file(io.resolve_path(SQM_HIST_BASE_PATH));
        }
    } else {
        let _ = hist_clear_today_mac(io, &parsed_mac);
    }
    0
}

pub fn cmd_set_weights(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 10 || args.len() > 11 {
        io.write_stderr("Usage: sqm-npu-ctl set-weights W0..W7 [0..255|0x00..0xff]\n");
        return 2;
    }
    let mut w = [0u32; 8];
    for i in 0..8 {
        match parse_u32_strict(&args[2 + i], 1, 262_143) {
            Some(v) => w[i] = v,
            None => {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: invalid weight '{}'\n",
                    args[2 + i]
                ));
                return 2;
            }
        }
    }
    let has_strict = args.len() == 11;
    let mut strict_mask = 0u8;
    let mut have_uci_strict = false;
    if has_strict {
        let raw = args[10].as_str();
        let valid = !raw.is_empty()
            && !raw.starts_with(['-', '+'])
            && !raw.bytes().next().is_some_and(|b| b.is_ascii_whitespace())
            && !raw.bytes().last().is_some_and(|b| b.is_ascii_whitespace());
        let parsed = if !valid {
            None
        } else if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (!hex.is_empty())
                .then(|| u64::from_str_radix(hex, 16).ok())
                .flatten()
        } else {
            raw.parse::<u64>().ok()
        };
        match parsed {
            Some(v) if v <= 255 => strict_mask = v as u8,
            _ => {
                io.write_stderr(&format!("sqm-npu-ctl: invalid strict mask '{raw}'\n"));
                return 2;
            }
        }
    } else {
        match UciDoc::load(io, SQM_UCI_PATH) {
            Ok(doc) => {
                if let Some(wan) = doc.find_named(Some("wan"), Some("wan")) {
                    if wan.get_opt("strict_mask").is_some() || wan.get_opt("strict_q0").is_some() {
                        strict_mask = resolve_strict_mask_uci(Some(wan), is_smart_profile(Some(wan)));
                        have_uci_strict = true;
                    }
                }
            }
            Err(ENOENT) => {}
            Err(rc) => {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                    errno_desc(rc)
                ));
                return 1;
            }
        }
    }

    if io.root_prefix().is_none() {
        if !io.path_executable(UCI_BIN) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to save weights to UCI: {UCI_BIN} is not executable\n"
            ));
            return 1;
        }
        let mut ops = vec![UciTxOp::Set(format!(
            "sqm-npu.wan.wan_weights={} {} {} {} {} {} {} {}",
            w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]
        ))];
        if has_strict {
            ops.push(UciTxOp::Set(format!("sqm-npu.wan.strict_mask={strict_mask}")));
            let has_legacy_strict_q0 = match UciDoc::load(io, SQM_UCI_PATH) {
                Ok(doc) => doc
                    .find_named(Some("wan"), Some("wan"))
                    .and_then(|w| w.get_opt("strict_q0"))
                    .is_some(),
                Err(ENOENT) => false,
                Err(rc) => {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                        errno_desc(rc)
                    ));
                    return 1;
                }
            };
            if has_legacy_strict_q0 {
                ops.push(UciTxOp::Delete("sqm-npu.wan.strict_q0".to_string()));
            }
        }
        if let Err(rc) = uci_run_checked_tx(io, SQM_UCI_PKG, &ops) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to save weights to UCI: {}\n",
                errno_desc(rc)
            ));
            return 1;
        }
    }

    let mut qst = box_zeroed::<zte_npu_qos_status>();
    qst.version = ZTE_NPU_CTL_VERSION;
    if let Err(rc) = io.ctl_call(
        ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
        &mut *qst as *mut _ as *mut c_void,
        false,
    ) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: get qos status failed: {}\n",
            errno_desc(rc)
        ));
        return 1;
    }

    let mut err = 0i32;
    let scnt = (qst.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
    for sc in &qst.scheds[..scnt] {
        let ifn = cstr_from_buf(&sc.ifname);
        if ifn.is_empty() {
            continue;
        }
        let (sq, sm) = if has_strict || have_uci_strict {
            let q = if strict_mask == 0 {
                8
            } else if strict_mask.is_power_of_two() {
                strict_mask.trailing_zeros() as u8
            } else {
                0xff
            };
            (q, strict_mask)
        } else {
            (sc.strict_queue, decode_sched_v6_ext(sc).strict_mask)
        };
        let mut op = ZteNpuQosOpReqV6 {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_SCHED,
            ifname: sc.ifname,
            strict_queue: sq,
            strict_mask: sm,
            pipe_flags: ZTE_NPU_QOS_PIPE_F_USE_STRICT_MASK,
            weights: w,
            ..ZteNpuQosOpReqV6::default()
        }
        .into_base();
        if let Err(rc) = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut op as *mut _ as *mut c_void,
            true,
        ) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: set sched {ifn} failed: {}\n",
                errno_desc(rc)
            ));
            err = 1;
        }
    }
    err
}

pub fn cmd_flow_limit(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }
    let cmd = if args[2] == "clear" {
        "flow-cap clear\n".to_string()
    } else if args[2] == "del" && args.len() >= 4 {
        let Some(id) = parse_u32_strict(&args[3], 1, ZTE_NPU_SQM_MAX_FCAP_BATCH as u32) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid flow-limit id '{}'\n",
                args[3]
            ));
            return 1;
        };
        format!("flow-cap del {id}\n")
    } else if args[2] == "set" && args.len() >= 11 {
        let scope_s = args[3].as_str();
        let proto_s = args[4].as_str();
        let lip_s = args[5].as_str();
        let lp_s = args[6].as_str();
        let pip_s = args[7].as_str();
        let pp_s = args[8].as_str();
        let up_s = args[9].as_str();
        let dn_s = args[10].as_str();
        let ttl_s = args.get(11).map(|s| s.as_str()).unwrap_or("1800");

        if scope_s != "flow" && scope_s != "group" {
            return 1;
        }
        if proto_s != "tcp" && proto_s != "udp" && proto_s != "any" {
            return 1;
        }
        let Some(l_af) = valid_ip_or_cidr_ex(lip_s, true, true) else {
            return 1;
        };
        if lp_s != "any" && lp_s != "-" && parse_u32_strict(lp_s, 0, 65535).is_none() {
            return 1;
        }
        if pip_s != "any" && pip_s != "-" && pip_s != "0" {
            if valid_ip_or_cidr_ex(pip_s, true, true) != Some(l_af) {
                return 1;
            }
        }
        if pp_s != "any" && pp_s != "-" && parse_u32_strict(pp_s, 0, 65535).is_none() {
            return 1;
        }
        let (Some(up_k), Some(dn_k), Some(ttl_v)) = (
            parse_u32_strict(up_s, 0, 2_500_000),
            parse_u32_strict(dn_s, 0, 2_500_000),
            parse_u32_strict(ttl_s, 0, 86_400),
        ) else {
            return 1;
        };
        format!(
            "flow-cap set {scope_s} {proto_s} {lip_s} {lp_s} {pip_s} {pp_s} {up_k} {dn_k} {ttl_v}\n"
        )
    } else {
        io.write_stderr("Usage: sqm-npu-ctl flow-limit <set|del|clear> ...\n");
        return 2;
    };

    if let Err(rc) = io.sqm_cmd(&cmd) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: flow-limit failed: {}\n",
            errno_desc(rc)
        ));
        return 1;
    }
    0
}

fn commit_host_limit(
    io: &dyn CtlIo,
    ops: Vec<UciTxOp>,
    mac: Option<&[u8; 6]>,
    replacement: &str,
) -> i32 {
    if !ops.is_empty() && io.root_prefix().is_none() && io.path_executable(UCI_BIN) {
        if let Err(e) = uci_run_checked_tx(io, SQM_UCI_PKG, &ops) {
            io.write_stderr(&format!("sqm-npu-ctl: host-limit commit failed: {}\n", errno_desc(e)));
            return 1;
        }
    }
    if let Err(e) = update_effective_host_limit(io, mac, replacement) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: failed to save effective host limit: {}\n",
            errno_desc(e)
        ));
        return 1;
    }
    0
}

fn uci_persist_host_limit(io: &dyn CtlIo, mac: &[u8; 6], ip: &str, up_k: u32, dn_k: u32) -> i32 {
    let sec_id = format!(
        "hl_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    if up_k == 0 && dn_k == 0 {
        let ops = if io.root_prefix().is_none() && io.path_executable(UCI_BIN) {
            match uci_section_exists(io, &sec_id) {
                Ok(true) => vec![UciTxOp::Delete(format!("sqm-npu.{sec_id}"))],
                Ok(false) => Vec::new(),
                Err(e) => {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                        errno_desc(e)
                    ));
                    return 1;
                }
            }
        } else {
            Vec::new()
        };
        return commit_host_limit(io, ops, Some(mac), "");
    }
    let mac_s = format_mac_str(mac);
    let safe_ip = if !ip.is_empty() && valid_ip_or_cidr(ip, false) {
        ip
    } else {
        ""
    };
    let ops = vec![
        UciTxOp::Set(format!("sqm-npu.{sec_id}=host_limit")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.mac={mac_s}")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.ip={safe_ip}")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.up_kbps={up_k}")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.down_kbps={dn_k}")),
    ];
    let entry = format!(
        "config host_limit '{sec_id}'\n\toption mac '{mac_s}'\n\toption ip '{safe_ip}'\n\
         \toption up_kbps '{up_k}'\n\toption down_kbps '{dn_k}'\n"
    );
    commit_host_limit(io, ops, Some(mac), &entry)
}

pub fn cmd_host_limit(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }

    let _lock = match acquire_policy_lock(io) {
        Ok(g) => g,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: acquire policy writer lock failed: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };

    if args[2] == "clear" {
        let mut resp = box_zeroed::<zte_npu_clients_resp>();
        let mut del_ops: Vec<UciTxOp> = Vec::new();
        let mut seen_secs: Vec<String> = Vec::new();
        let uci_doc = UciDoc::load(io, SQM_UCI_PATH).ok();
        resp.version = ZTE_NPU_CTL_VERSION;
        if io
            .ctl_call(
                ZTE_NPU_CTL_IOC_GET_CLIENTS,
                &mut *resp as *mut _ as *mut c_void,
                false,
            )
            .is_ok()
        {
            let cnt = (resp.count as usize).min(ZTE_NPU_CTL_MAX_CLIENTS);
            for ce in &resp.entries[..cnt] {
                let mut req = zte_npu_client_req {
                    mac: ce.mac,
                    ..Default::default()
                };
                let _ = io.ctl_call(
                    ZTE_NPU_CTL_IOC_SET_CLIENT,
                    &mut req as *mut _ as *mut c_void,
                    true,
                );
                let sec_id = format!(
                    "hl_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    ce.mac[0], ce.mac[1], ce.mac[2], ce.mac[3], ce.mac[4], ce.mac[5]
                );
                if del_ops.len() < 96
                    && uci_doc
                        .as_ref()
                        .is_some_and(|d| d.find_named(None, Some(&sec_id)).is_some())
                {
                    del_ops.push(UciTxOp::Delete(format!("sqm-npu.{sec_id}")));
                    seen_secs.push(sec_id);
                }
            }
        }
        if let Some(ref doc) = uci_doc {
            for s in &doc.secs {
                if del_ops.len() >= 96 {
                    break;
                }
                if s.stype == "host_limit"
                    && valid_token_no_ctrl(&s.name, 32)
                    && !seen_secs.iter().any(|k| k == &s.name)
                {
                    del_ops.push(UciTxOp::Delete(format!("sqm-npu.{}", s.name)));
                }
            }
        }
        return commit_host_limit(io, del_ops, None, "");
    }

    if args[2] == "del" && args.len() >= 4 {
        let Some((mac, ip_s)) = resolve_mac_or_ip(io, &args[3]) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: cannot resolve MAC for '{}'\n",
                args[3]
            ));
            return 1;
        };
        let mut req = zte_npu_client_req {
            mac,
            ..Default::default()
        };
        let rc = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut req as *mut _ as *mut c_void,
            true,
        );
        if rc.is_err() && rc != Err(ENOENT) {
            return 1;
        }
        return uci_persist_host_limit(io, &mac, &ip_s, 0, 0);
    }

    if args[2] == "set" && args.len() >= 6 {
        let (Some(up_k), Some(dn_k)) = (
            parse_u32_strict(&args[4], 0, 10_000_000),
            parse_u32_strict(&args[5], 0, 10_000_000),
        ) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid host-limit rate '{}' '{}'\n",
                args[4], args[5]
            ));
            return 1;
        };
        let Some((mac, ip_s)) = valid_token_no_ctrl(&args[3], 64)
            .then(|| resolve_mac_or_ip(io, &args[3]))
            .flatten()
        else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: cannot resolve MAC for '{}' in ARP table\n",
                args[3]
            ));
            return 1;
        };
        if up_k > 0 || dn_k > 0 {
            // P0-06: Enforce strict 32-slot hardware capacity ceiling before touching kernel/UCI.
            // Default policy: reject 33rd distinct MAC without auto-eviction, silent SW fallback,
            // or auto-release of offline client slots.
            let arps = load_arp_table(io, 256);
            let online_macs: Vec<[u8; 6]> = arps.iter().map(|a| a.mac).collect();
            let uci_doc = UciDoc::load(io, EFFECTIVE_POLICY_PATH)
                .or_else(|_| UciDoc::load(io, SQM_UCI_PATH))
                .ok();
            let mut hw_resp = box_zeroed::<zte_npu_clients_resp>();
            hw_resp.version = ZTE_NPU_CTL_VERSION;
            let hw_opt = io
                .ctl_call(
                    ZTE_NPU_CTL_IOC_GET_CLIENTS,
                    &mut *hw_resp as *mut _ as *mut c_void,
                    false,
                )
                .ok()
                .map(|_| &*hw_resp);
            let mut slot_mgr =
                HwRateSlotManager::from_snapshot(uci_doc.as_ref(), hw_opt, &online_macs);
            let is_online = online_macs.contains(&mac);
            if let Err(err) = slot_mgr.allocate_or_update(mac, up_k, dn_k, 0, is_online) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: host-limit rejected: {err}\n{}\n",
                    err.to_json()
                ));
                return 1;
            }

            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                flags_val: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                ..Default::default()
            };
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            );
        }
        let mut req = zte_npu_client_req {
            mac,
            upload_bps: kbps_to_npu_bytes_per_sec(up_k),
            download_bps: kbps_to_npu_bytes_per_sec(dn_k),
            ..Default::default()
        };
        if let Err(rc) = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut req as *mut _ as *mut c_void,
            true,
        ) {
            if rc != ENOENT {
                // ENOSPC = 28 (Linux & macOS): kernel confirmed all 32 hardware slots are full.
                if rc == 28 {
                    let c_err = SlotAllocationError::HardwareSlotsExhausted {
                        used: MAX_HW_RATE_SLOTS,
                        max: MAX_HW_RATE_SLOTS,
                        online: 0,
                        offline: 0,
                        programmed: 0,
                    };
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: host-limit set failed: {c_err}\n{}\n",
                        c_err.to_json()
                    ));
                } else {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: host-limit set failed: {}\n",
                        errno_desc(rc)
                    ));
                }
                return 1;
            }
        }
        return uci_persist_host_limit(io, &mac, &ip_s, up_k, dn_k);
    }

    io.write_stderr("Usage: sqm-npu-ctl host-limit <set|del|clear> ...\n");
    2
}

#[allow(clippy::too_many_arguments)]
fn uci_persist_app_limit(
    io: &dyn CtlIo,
    has_mac: bool,
    mac: &[u8; 6],
    app_id: u16,
    cat_id: u8,
    up_k: u32,
    dn_k: u32,
    opt_name: Option<&str>,
) -> Result<(), i32> {
    if io.root_prefix().is_some() {
        return Ok(());
    }
    if !io.path_executable(UCI_BIN) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: failed to save app-limit to UCI: {UCI_BIN} is not executable\n"
        ));
        return Err(zte_sys::libc_ffi::ENOENT);
    }
    let sec_id = make_app_limit_sec_id(has_mac, mac, app_id, cat_id);
    if up_k == 0 && dn_k == 0 {
        match uci_section_exists(io, &sec_id) {
            Ok(true) => {
                let ops = vec![UciTxOp::Delete(format!("sqm-npu.{sec_id}"))];
                if let Err(rc) = uci_run_checked_tx(io, SQM_UCI_PKG, &ops) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: failed to delete app-limit in UCI: {}\n",
                        errno_desc(rc)
                    ));
                    return Err(rc);
                }
            }
            Ok(false) => {}
            Err(rc) => {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                    errno_desc(rc)
                ));
                return Err(rc);
            }
        }
        return Ok(());
    }

    let mac_s = if has_mac {
        format_mac_str(mac)
    } else {
        String::new()
    };
    let safe_nm: String = opt_name
        .unwrap_or("")
        .chars()
        .filter(|&c| {
            let u = c as u32;
            u >= 0x20 && !matches!(c, '\'' | '"' | '\\' | '`')
        })
        .collect();
    let safe_nm = truncate_utf8(&safe_nm, 47);

    let mut ops = vec![
        UciTxOp::Set(format!("sqm-npu.{sec_id}=app_limit")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.enabled=1")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.app_id={app_id}")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.cat_id={cat_id}")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.mac={mac_s}")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.up_kbps={up_k}")),
        UciTxOp::Set(format!("sqm-npu.{sec_id}.down_kbps={dn_k}")),
    ];
    if !safe_nm.is_empty() {
        ops.push(UciTxOp::Set(format!("sqm-npu.{sec_id}.name={safe_nm}")));
    }
    if let Err(rc) = uci_run_checked_tx(io, SQM_UCI_PKG, &ops) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: failed to save app-limit to UCI: {}\n",
            errno_desc(rc)
        ));
        return Err(rc);
    }
    Ok(())
}

pub fn cmd_app_limit(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }

    if args[2] == "list" {
        let app_cat = load_oaf_catalog_tmpfs(io);
        let mut snap = box_zeroed::<zte_npu_sqm_snap_req>();
        let mut fcaps = vec_zeroed::<zte_npu_sqm_flow_cap_entry>(512);
        snap.version = ZTE_NPU_CTL_VERSION;
        snap.max_flow_caps = 512;
        snap.flow_caps_ptr = fcaps.as_mut_ptr() as u64;
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_SQM_SNAP,
            &mut *snap as *mut _ as *mut c_void,
            false,
        );
        let out_fc = (snap.out_flow_caps as usize).min(512);
        let mut jw = JsonWriter::with_capacity(2048);
        append_app_limits_json(&mut jw, io, &app_cat, None, &fcaps[..out_fc]);
        let mut out = jw.into_string();
        out.push('\n');
        io.write_stdout(&out);
        return 0;
    }

    if args[2] == "clear" {
        let _ = io.sqm_cmd("flow-cap clear-l7\n");
        if io.root_prefix().is_none() {
            if !io.path_executable(UCI_BIN) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: failed to clear app-limit UCI entries: {UCI_BIN} is not executable\n"
                ));
                return 1;
            }
            let mut del_ops: Vec<UciTxOp> = Vec::new();
            if let Ok(doc) = UciDoc::load(io, SQM_UCI_PATH) {
                for s in &doc.secs {
                    if del_ops.len() >= 128 {
                        break;
                    }
                    if s.stype == "app_limit" && valid_token_no_ctrl(&s.name, 38) {
                        del_ops.push(UciTxOp::Delete(format!("sqm-npu.{}", s.name)));
                    }
                }
            }
            if !del_ops.is_empty() {
                if let Err(rc) = uci_run_checked_tx(io, SQM_UCI_PKG, &del_ops) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: failed to clear app-limit UCI entries: {}\n",
                        errno_desc(rc)
                    ));
                    return 1;
                }
            }
        }
        return 0;
    }

    if args[2] == "del" && args.len() >= 4 {
        let Some((app_id, cat_id)) = parse_l7_target_arg(&args[3]) else {
            return 1;
        };
        let mut mac = [0u8; 6];
        let mut has_mac = false;
        if let Some(m_arg) = args.get(4) {
            if !m_arg.is_empty()
                && !m_arg.eq_ignore_ascii_case("any")
                && m_arg != "*"
                && m_arg != "-"
            {
                let Some((m, _)) = resolve_mac_or_ip(io, m_arg) else {
                    return 1;
                };
                mac = m;
                has_mac = true;
            }
        }
        let lip = if has_mac {
            format!("mac:{}", format_mac_str(&mac))
        } else {
            "any".to_string()
        };
        let tag = if app_id > 0 {
            format!("app:{app_id}")
        } else {
            format!("cat:{cat_id}")
        };
        let cmd = format!("flow-cap set group any {lip} any any any 0 0 0 {tag}\n");
        let _ = io.sqm_cmd(&cmd);
        if uci_persist_app_limit(io, has_mac, &mac, app_id, cat_id, 0, 0, None).is_err() {
            return 1;
        }
        return 0;
    }

    if args[2] == "set" && args.len() >= 7 {
        let Some((app_id, cat_id)) = parse_l7_target_arg(&args[3]) else {
            return 1;
        };
        let mut mac = [0u8; 6];
        let mut has_mac = false;
        if !args[4].eq_ignore_ascii_case("any") && args[4] != "*" && args[4] != "-" {
            let Some((m, _)) = resolve_mac_or_ip(io, &args[4]) else {
                io.write_stderr(&format!("sqm-npu-ctl: invalid MAC/IP '{}'\n", args[4]));
                return 1;
            };
            mac = m;
            has_mac = true;
        }
        let (Some(up_k), Some(dn_k)) = (
            parse_u32_strict(&args[5], 0, 2_500_000),
            parse_u32_strict(&args[6], 0, 2_500_000),
        ) else {
            return 1;
        };

        let lip = if has_mac {
            format!("mac:{}", format_mac_str(&mac))
        } else {
            "any".to_string()
        };
        let tag = if app_id > 0 {
            format!("app:{app_id}")
        } else {
            format!("cat:{cat_id}")
        };

        if up_k > 0 || dn_k > 0 {
            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
                flags_val: ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
                ..Default::default()
            };
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            );
        }

        let cmd = format!("flow-cap set group any {lip} any any any {up_k} {dn_k} 0 {tag}\n");
        if let Err(rc) = io.sqm_cmd(&cmd) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: app-limit set failed: {}\n",
                errno_desc(rc)
            ));
            return 1;
        }
        if uci_persist_app_limit(
            io,
            has_mac,
            &mac,
            app_id,
            cat_id,
            up_k,
            dn_k,
            args.get(7).map(|s| s.as_str()),
        )
        .is_err()
        {
            return 1;
        }
        return 0;
    }

    io.write_stderr("Usage: sqm-npu-ctl app-limit <set|del|clear|list> ...\n");
    2
}

pub fn cmd_unlearn(io: &dyn CtlIo, args: &[String]) -> i32 {
    let target = args.get(2).map(|s| s.as_str()).unwrap_or("all");
    if target != "all" && !valid_ip_or_cidr(target, false) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: invalid unlearn target '{target}'\n"
        ));
        return 1;
    }
    let cmd = format!("unlearn {target}\n");
    if io.sqm_cmd(&cmd).is_ok() {
        0
    } else {
        1
    }
}

pub fn cmd_whitelist_add(io: &dyn CtlIo, entry: &str) -> i32 {
    if !valid_ip_or_cidr(entry, true) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: invalid whitelist entry '{entry}'\n"
        ));
        return 1;
    }
    let cmd = format!("whitelist add {entry}\n");
    if io.sqm_cmd(&cmd).is_err() {
        return 1;
    }
    if io.root_prefix().is_none() && io.path_executable(UCI_BIN) {
        let ops = vec![
            UciTxOp::DelList(format!("sqm-npu.wan.whitelist_ip={entry}")),
            UciTxOp::AddList(format!("sqm-npu.wan.whitelist_ip={entry}")),
        ];
        if let Err(rc) = uci_run_checked_tx(io, SQM_UCI_PKG, &ops) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to persist whitelist entry: {}\n",
                errno_desc(rc)
            ));
            return 1;
        }
    }
    0
}

pub fn cmd_whitelist_del(io: &dyn CtlIo, entry: &str) -> i32 {
    if !valid_ip_or_cidr(entry, true) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: invalid whitelist entry '{entry}'\n"
        ));
        return 1;
    }
    let cmd = format!("whitelist del {entry}\n");
    if io.sqm_cmd(&cmd).is_err() {
        return 1;
    }
    if io.root_prefix().is_none() && io.path_executable(UCI_BIN) {
        let ops = vec![UciTxOp::DelList(format!("sqm-npu.wan.whitelist_ip={entry}"))];
        if let Err(rc) = uci_run_checked_tx(io, SQM_UCI_PKG, &ops) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to delete whitelist entry: {}\n",
                errno_desc(rc)
            ));
            return 1;
        }
    }
    0
}

pub fn cmd_reset_stats(io: &dyn CtlIo) -> i32 {
    if io.sqm_cmd("reset-stats\n").is_ok() {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod pass3_limits_tests {
    use super::*;
    use crate::io_adapter::LocalTime;
    use std::ffi::c_ulong;
    use std::sync::Mutex;

    struct RecordingUciIo {
        calls: Mutex<Vec<Vec<String>>>,
        fail_match: Option<String>,
        qst: zte_npu_qos_status,
        config_root: Option<std::path::PathBuf>,
        stderr: Mutex<String>,
    }

    impl CtlIo for RecordingUciIo {
        fn ctl_call(&self, req: c_ulong, arg: *mut c_void, _writable: bool) -> Result<(), i32> {
            if req == ZTE_NPU_CTL_IOC_GET_QOS_STATUS {
                unsafe { *(arg as *mut zte_npu_qos_status) = self.qst };
                return Ok(());
            }
            if req == ZTE_NPU_CTL_IOC_QOS_OP
                || req == zte_sys::uapi_npu::ZTE_NPU_CTL_IOC_SQM_CMD
            {
                return Ok(());
            }
            Err(5)
        }
        fn resolve_path(&self, abs_path: &str) -> std::path::PathBuf {
            if let Some(ref root) = self.config_root {
                return root.join(abs_path.trim_start_matches('/'));
            }
            std::path::PathBuf::from(abs_path)
        }
        fn exec_pipe_stdin(&self, _argv: &[&str], _input: &[u8]) -> Result<(), i32> {
            panic!("set-weights must not use uci batch via exec_pipe_stdin");
        }
        fn exec_capture(&self, argv: &[&str]) -> Result<String, i32> {
            let line: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            let joined = line.join(" ");
            self.calls.lock().unwrap().push(line);
            if let Some(ref needle) = self.fail_match {
                if joined.contains(needle) {
                    return Err(5);
                }
            }
            Ok(String::new())
        }
        fn exec_capture_env(&self, _argv: &[&str], _k: &str, _v: &str) -> Result<String, i32> {
            Ok(String::new())
        }
        fn path_executable(&self, abs_path: &str) -> bool {
            abs_path == UCI_BIN
        }
        fn root_prefix(&self) -> Option<&str> {
            None
        }
        fn now_epoch(&self) -> i64 {
            0
        }
        fn local_tm(&self, _epoch: i64) -> Option<LocalTime> {
            None
        }
        fn tz_offset_minutes(&self) -> (i32, LocalTime) {
            (0, LocalTime::default())
        }
        fn mono_ns(&self) -> u64 {
            0
        }
        fn clock_synced(&self) -> bool {
            false
        }
        fn write_stdout(&self, _s: &str) {}
        fn write_stderr(&self, s: &str) {
            self.stderr.lock().unwrap().push_str(s);
        }
    }

    #[test]
    fn set_weights_uses_checked_uci_commands_and_reverts_on_failure() {
        let args: Vec<String> = [
            "sqm-npu-ctl", "set-weights", "1", "2", "3", "4", "5", "6", "7", "8", "0x03",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        // Failure on second UCI set must revert sqm-npu and never commit.
        let io_mid_fail = RecordingUciIo {
            calls: Mutex::new(Vec::new()),
            fail_match: Some("strict_mask".to_string()),
            qst: zte_npu_qos_status::default(),
            config_root: None,
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_set_weights(&io_mid_fail, &args), 1);
        let calls = io_mid_fail.calls.lock().unwrap();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(calls[0][1], "set");
        assert!(calls[0][2].starts_with("sqm-npu.wan.wan_weights="));
        assert_eq!(calls[1][1], "set");
        assert_eq!(calls[1][2], "sqm-npu.wan.strict_mask=3");
        assert_eq!(calls[2], vec![UCI_BIN, "revert", SQM_UCI_PKG]);
        assert!(
            !calls.iter().any(|c| c.get(1).map(String::as_str) == Some("commit")),
            "commit must never run after partial set failure: {calls:?}"
        );

        // Failure on commit must revert sqm-npu and return error.
        let io_commit_fail = RecordingUciIo {
            calls: Mutex::new(Vec::new()),
            fail_match: Some("commit sqm-npu".to_string()),
            qst: zte_npu_qos_status::default(),
            config_root: None,
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_set_weights(&io_commit_fail, &args), 1);
        let calls2 = io_commit_fail.calls.lock().unwrap();
        assert_eq!(calls2.len(), 4, "{calls2:?}");
        assert_eq!(calls2[2], vec![UCI_BIN, "commit", SQM_UCI_PKG]);
        assert_eq!(calls2[3], vec![UCI_BIN, "revert", SQM_UCI_PKG]);

        // Legacy strict_q0 present in UCI must be deleted instead of rewritten.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sqm_legacy_sq0_{nanos}"));
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption strict_q0 '1'\n\toption strict_mask '0'\n",
        )
        .unwrap();
        let io_legacy = RecordingUciIo {
            calls: Mutex::new(Vec::new()),
            fail_match: None,
            qst: zte_npu_qos_status::default(),
            config_root: Some(dir.clone()),
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_set_weights(&io_legacy, &args), 0);
        let calls3 = io_legacy.calls.lock().unwrap();
        assert_eq!(calls3.len(), 4, "{calls3:?}");
        assert_eq!(calls3[1], vec![UCI_BIN, "set", "sqm-npu.wan.strict_mask=3"]);
        assert_eq!(calls3[2], vec![UCI_BIN, "delete", "sqm-npu.wan.strict_q0"]);
        assert_eq!(calls3[3], vec![UCI_BIN, "commit", SQM_UCI_PKG]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_limit_set_and_del_propagate_uci_persistence_failures() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sqm_pass4_applim_{nanos}"));
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        let sec_id = make_app_limit_sec_id(false, &[0; 6], 5101, 0);
        fs::write(
            dir.join("etc/config/sqm-npu"),
            format!("config app_limit '{sec_id}'\n\toption app_id '5101'\n"),
        )
        .unwrap();

        let set_args: Vec<String> = [
            "sqm-npu-ctl",
            "app-limit",
            "set",
            "app:5101",
            "any",
            "1000",
            "2000",
            "WeChat",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let io_set_fail = RecordingUciIo {
            calls: Mutex::new(Vec::new()),
            fail_match: Some("commit sqm-npu".to_string()),
            qst: zte_npu_qos_status::default(),
            config_root: Some(dir.clone()),
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_app_limit(&io_set_fail, &set_args), 1);
        assert!(io_set_fail
            .stderr
            .lock()
            .unwrap()
            .contains("failed to save app-limit to UCI"));
        assert_eq!(
            io_set_fail.calls.lock().unwrap().last().unwrap(),
            &vec![UCI_BIN.to_string(), "revert".to_string(), SQM_UCI_PKG.to_string()]
        );

        let del_args: Vec<String> = ["sqm-npu-ctl", "app-limit", "del", "app:5101", "any"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let io_del_fail = RecordingUciIo {
            calls: Mutex::new(Vec::new()),
            fail_match: Some(format!("delete sqm-npu.{sec_id}")),
            qst: zte_npu_qos_status::default(),
            config_root: Some(dir.clone()),
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_app_limit(&io_del_fail, &del_args), 1);
        assert!(io_del_fail
            .stderr
            .lock()
            .unwrap()
            .contains("failed to delete app-limit in UCI"));
        assert_eq!(
            *io_del_fail.calls.lock().unwrap(),
            vec![vec![
                UCI_BIN.to_string(),
                "delete".to_string(),
                format!("sqm-npu.{sec_id}"),
            ]]
        );

        let io_del_commit_fail = RecordingUciIo {
            calls: Mutex::new(Vec::new()),
            fail_match: Some("commit sqm-npu".to_string()),
            qst: zte_npu_qos_status::default(),
            config_root: Some(dir.clone()),
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_app_limit(&io_del_commit_fail, &del_args), 1);
        assert!(io_del_commit_fail
            .stderr
            .lock()
            .unwrap()
            .contains("failed to delete app-limit in UCI"));
        assert_eq!(
            io_del_commit_fail.calls.lock().unwrap().last().unwrap(),
            &vec![UCI_BIN.to_string(), "revert".to_string(), SQM_UCI_PKG.to_string()]
        );

        let unreadable_dir = dir.join("unreadable");
        fs::create_dir_all(unreadable_dir.join("etc/config/sqm-npu")).unwrap();
        let io_del_read_fail = RecordingUciIo {
            calls: Mutex::new(Vec::new()),
            fail_match: None,
            qst: zte_npu_qos_status::default(),
            config_root: Some(unreadable_dir),
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_app_limit(&io_del_read_fail, &del_args), 1);
        assert!(io_del_read_fail
            .stderr
            .lock()
            .unwrap()
            .contains("failed to read /etc/config/sqm-npu"));

        let _ = fs::remove_dir_all(&dir);
    }
}
