// SPDX-License-Identifier: GPL-2.0-only
//! Policy lifecycle orchestration (`apply`, `start`, `reload`, `stop`,
//! `sync-mac-policy`, `oaf-reload`).

use std::fmt::Write as _;
use std::fs;
use std::os::raw::c_void;
use std::path::Path;

use zte_sqm_engine::oaf_db::custom::build_staged_sqm_cmds_with_root;
use zte_sqm_engine::qos_v6::{
    calc_dl_pipe_cir_kbps, decode_sched_v6_ext, decode_shaper_ecn_mark, ZteNpuQosOpReqV6,
    ZTE_NPU_QOS_OP_SECSCH_SET, ZTE_NPU_QOS_OP_WAN_DL_PIPE_SET, ZTE_NPU_QOS_PIPE_F_ECN_MARK,
    ZTE_NPU_QOS_PIPE_F_USE_STRICT_MASK, ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE,
};
use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf, EINVAL, EIO, ENOENT, EOPNOTSUPP};
use zte_sys::uapi_npu::{
    zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
    zte_npu_sqm_snap_req, ZTE_NPU_CTL_IOC_GET_CLIENTS, ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
    ZTE_NPU_CTL_IOC_QOS_OP, ZTE_NPU_CTL_IOC_SET_CLIENT, ZTE_NPU_CTL_IOC_SQM_SNAP,
    ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, ZTE_NPU_CTL_MAX_CLIENTS, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED, ZTE_NPU_QOS_F_POLICE_ENABLED, ZTE_NPU_QOS_F_QUEUE_SPLIT,
    ZTE_NPU_QOS_F_SQM_ENABLED, ZTE_NPU_QOS_MAX_SCHEDS, ZTE_NPU_QOS_MAX_SHAPERS,
    ZTE_NPU_QOS_OP_CLEAR_SCHED, ZTE_NPU_QOS_OP_CLEAR_SHAPER, ZTE_NPU_QOS_OP_SET_FLAGS,
    ZTE_NPU_QOS_OP_SET_SCHED, ZTE_NPU_QOS_OP_SET_SHAPER,
};

use crate::hist::{hist_load_uci_cfg, hist_lock_acquire, SQM_HIST_FLAG_PATH};
use crate::io_adapter::{
    acquire_policy_lock, box_zeroed, errno_desc, secure_zero, write_atomic, write_small_file,
    CtlIo,
};
use crate::json_views::{
    load_arp_table, load_dhcp_leases, load_ipv6_neigh, AUTORATE_STATE_PATH, SQM_UCI_PATH,
};
use crate::limits_cmd::cmd_hist_flush;
use crate::oaf::{oaf_build_sqm_cmds, oaf_error_to_errno, ZoafDb, ZTE_OAF_DB_DEFAULT_PATH};
use crate::parse::{format_mac_str, parse_mac_str, parse_weights_str, valid_ifname};
use crate::policy::{
    append_mac_nft_set_elements, apply_oaf_app_rule_overrides,
    build_app_rule_oaf_overrides_with_ikuai, build_apply_kcmd_prefix_with_ikuai,
    build_autorate_args_content_v6_with_caps, build_mac_guard_sig,
    build_nft_table_with_app_overrides, collect_uci_app_rules,
    collect_uci_mac_policies_with_leases, compute_apply_params, compute_blocked_neigh_sig,
    dedup_effective_mac_policies, doc_has_hostname_mac_policy, emit_kernel_app_limits_with_ikuai,
    emit_kernel_mac_policy_line, encode_pon_secsch_op, find_client_limit_entry,
    find_static_host_limit, load_ikuai_app_policies, merge_ikuai_mac_policies,
    parse_pon_wrr_weights_uci_checked, parse_q_caps_pct_uci_checked, parse_u8_mask_str,
    resolve_strict_mask_uci, validate_pcq_pair, AppRuleOafOverrides, EffMacPol,
    IkuaiOafAppPolicy,
};
use crate::topology::{
    collect_lan_shaper_ports, collect_wan_phys_ports, is_companion_internal_port,
    resolve_wan_phys_for_ifname,
};
use crate::uci::UciDoc;

const AUTORATE_ARGS_PATH: &str = "/var/run/sqm-npu-autorate.args";
const MAC_GUARD_FLAG_PATH: &str = "/var/run/sqm-npu-mac-guard.enable";
const MAC_GUARD_STATE_PATH: &str = "/var/run/sqm-npu-mac-pol.state";
pub(crate) const EFFECTIVE_POLICY_PATH: &str = "/var/run/sqm-npu-effective.uci";
const DNSMASQ_SET_PATH: &str = "/tmp/dnsmasq.d/sqm-npu-sets.conf";

fn read_qos_status(io: &dyn CtlIo) -> Result<Box<zte_npu_qos_status>, i32> {
    let mut qst = box_zeroed::<zte_npu_qos_status>();
    qst.version = ZTE_NPU_CTL_VERSION;
    io.ctl_call(
        ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
        &mut *qst as *mut _ as *mut c_void,
        false,
    )?;
    Ok(qst)
}

fn read_sqm_snap(io: &dyn CtlIo) -> Result<Box<zte_npu_sqm_snap_req>, i32> {
    let mut snap = box_zeroed::<zte_npu_sqm_snap_req>();
    snap.version = ZTE_NPU_CTL_VERSION;
    io.ctl_call(
        ZTE_NPU_CTL_IOC_SQM_SNAP,
        &mut *snap as *mut _ as *mut c_void,
        false,
    )?;
    Ok(snap)
}

fn read_queue_split(io: &dyn CtlIo) -> Result<bool, i32> {
    Ok(read_qos_status(io)?.flags & ZTE_NPU_QOS_F_QUEUE_SPLIT != 0)
}

fn set_queue_split(io: &dyn CtlIo, enabled: bool) -> Result<(), i32> {
    let mut fl = zte_npu_qos_op_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_QOS_OP_SET_FLAGS,
        flags_mask: ZTE_NPU_QOS_F_QUEUE_SPLIT,
        flags_val: if enabled { ZTE_NPU_QOS_F_QUEUE_SPLIT } else { 0 },
        ..Default::default()
    };
    io.ctl_call(
        ZTE_NPU_CTL_IOC_QOS_OP,
        &mut fl as *mut _ as *mut c_void,
        true,
    )?;
    if read_queue_split(io)? != enabled {
        io.write_stderr("sqm-npu-ctl: queue_split readback mismatch\n");
        return Err(EIO);
    }
    Ok(())
}

fn replace_oaf_rules(io: &dyn CtlIo, cmds: &str, has_rules: bool) -> Result<(), i32> {
    // The kernel only supports abort before commit. Keep the old rules live
    // until the new split flag has been written and read back successfully.
    let stage = cmds.strip_suffix("oaf commit\n").ok_or(EINVAL)?;
    let old_split = read_queue_split(io)?;
    let _ = read_sqm_snap(io)?;
    io.sqm_cmd(stage)?;
    let commit = set_queue_split(io, has_rules).and_then(|_| io.sqm_cmd("oaf commit\n"));
    if let Err(e) = commit {
        if io.sqm_cmd("oaf abort\n").is_err() {
            io.write_stderr("sqm-npu-ctl: OAF abort failed\n");
        }
        if read_queue_split(io) != Ok(old_split) && set_queue_split(io, old_split).is_err() {
            io.write_stderr("sqm-npu-ctl: queue_split rollback failed\n");
        }
        return Err(e);
    }

    let snap = read_sqm_snap(io)?;
    let active = snap.domain_rules != 0 || snap.sig_rules != 0;
    if active != has_rules || read_queue_split(io)? != active {
        // Commit is irreversible. Align the flag with the actual live table.
        io.write_stderr("sqm-npu-ctl: OAF post-commit readback mismatch\n");
        set_queue_split(io, active)?;
        return Err(EIO);
    }
    Ok(())
}

struct ExpectedDlShaper<'a> {
    dl_use_plcr: bool,
    download_kbps: u32,
    cir_kbps: u32,
    ecn_ce_mark: bool,
    lan_ports: &'a [String],
}

fn verify_applied_state(
    io: &dyn CtlIo,
    expect_smart: bool,
    expect_split: bool,
    expect_dl: &ExpectedDlShaper<'_>,
) -> bool {
    let qst = match read_qos_status(io) {
        Ok(q) => q,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: apply readback qos status failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let snap = match read_sqm_snap(io) {
        Ok(s) => s,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: apply readback classifier snapshot failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let hw_ok = (qst.flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0
        && (qst.flags & ZTE_NPU_QOS_F_POLICE_ENABLED) != 0
        && ((qst.flags & ZTE_NPU_QOS_F_QUEUE_SPLIT) != 0) == expect_split;
    if !hw_ok {
        io.write_stderr(&format!(
            "sqm-npu-ctl: apply hardware flags readback mismatch (flags=0x{:x}, expect_split={})\n",
            qst.flags, expect_split
        ));
        return false;
    }
    let cls_enabled = snap.enabled != 0;
    let cls_rules = snap.domain_rules.saturating_add(snap.sig_rules) > 0;
    if cls_enabled != expect_smart || cls_rules != expect_split {
        io.write_stderr(&format!(
            "sqm-npu-ctl: apply classifier readback mismatch (enabled={}, expect_smart={}, domains={}, sigs={}, expect_split={})\n",
            cls_enabled, expect_smart, snap.domain_rules, snap.sig_rules, expect_split
        ));
        return false;
    }

    let scnt = (qst.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
    let shapers = &qst.shapers[..scnt];
    let dl_pipe = shapers
        .iter()
        .find(|sh| sh.queue == ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE);

    if expect_dl.download_kbps == 0 {
        if let Some(sh) = dl_pipe {
            io.write_stderr(&format!(
                "sqm-npu-ctl: apply DL shaper readback mismatch (unexpected wan_dl_pipe rate={} kbps)\n",
                sh.rate_kbps
            ));
            return false;
        }
        for lp in expect_dl.lan_ports {
            if shapers
                .iter()
                .any(|sh| sh.queue == 8 && cstr_from_buf(&sh.ifname) == lp.as_str())
            {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: apply DL shaper readback mismatch (stale lan shaper on {lp})\n"
                ));
                return false;
            }
        }
    } else if expect_dl.dl_use_plcr {
        let Some(sh) = dl_pipe else {
            io.write_stderr(
                "sqm-npu-ctl: apply DL shaper readback mismatch (missing wan_dl_pipe)\n",
            );
            return false;
        };
        let ecn_actual = decode_shaper_ecn_mark(sh);
        if sh.applied == 0
            || sh.uncertain != 0
            || sh.rate_kbps != expect_dl.download_kbps
            || sh.nominal_kbps != expect_dl.cir_kbps
            || ecn_actual != expect_dl.ecn_ce_mark
        {
            io.write_stderr(&format!(
                "sqm-npu-ctl: apply wan_dl_pipe readback mismatch (applied={}, uncertain={}, rate={}, expect_rate={}, cir={}, expect_cir={}, ecn={}, expect_ecn={})\n",
                sh.applied, sh.uncertain, sh.rate_kbps, expect_dl.download_kbps,
                sh.nominal_kbps, expect_dl.cir_kbps, ecn_actual, expect_dl.ecn_ce_mark
            ));
            return false;
        }
        for lp in expect_dl.lan_ports {
            if shapers
                .iter()
                .any(|s| s.queue == 8 && cstr_from_buf(&s.ifname) == lp.as_str())
            {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: apply DL shaper readback mismatch (stale lan shaper on {lp} while PLCR active)\n"
                ));
                return false;
            }
        }
    } else {
        if dl_pipe.is_some() {
            io.write_stderr(
                "sqm-npu-ctl: apply DL shaper readback mismatch (stale wan_dl_pipe active in SSCH mode)\n",
            );
            return false;
        }
        if expect_dl.lan_ports.is_empty() {
            io.write_stderr(
                "sqm-npu-ctl: apply DL shaper readback mismatch (no LAN ports available in SSCH mode)\n",
            );
            return false;
        }
        for lp in expect_dl.lan_ports {
            let Some(sh) = shapers
                .iter()
                .find(|s| s.queue == 8 && cstr_from_buf(&s.ifname) == lp.as_str())
            else {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: apply DL shaper readback mismatch (missing lan shaper on {lp})\n"
                ));
                return false;
            };
            if sh.applied == 0 || sh.uncertain != 0 || sh.rate_kbps != expect_dl.download_kbps {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: apply lan shaper {lp} readback mismatch (applied={}, uncertain={}, rate={}, expect_rate={})\n",
                    sh.applied, sh.uncertain, sh.rate_kbps, expect_dl.download_kbps
                ));
                return false;
            }
        }
    }
    true
}

fn verify_stopped_state(io: &dyn CtlIo) -> bool {
    let qst = match read_qos_status(io) {
        Ok(q) => q,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: stop readback qos status failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let snap = match read_sqm_snap(io) {
        Ok(s) => s,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: stop readback classifier snapshot failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let active_mask =
        ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT;
    if (qst.flags & active_mask) != 0
        || snap.enabled != 0
        || qst.shaper_count != 0
        || qst.sched_count != 0
    {
        io.write_stderr(&format!(
            "sqm-npu-ctl: stop readback mismatch (flags=0x{:x}, classifier_enabled={}, shapers={}, schedulers={})\n",
            qst.flags, snap.enabled, qst.shaper_count, qst.sched_count
        ));
        return false;
    }
    true
}

#[inline]
fn is_eopnotsupp(err: i32) -> bool {
    err == EOPNOTSUPP || (cfg!(target_os = "macos") && err == 102)
}

fn qos_has_wan_dl_pipe(qst: &zte_npu_qos_status) -> bool {
    let scnt = (qst.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
    qst.shapers[..scnt]
        .iter()
        .any(|sh| sh.queue == ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE)
}

fn qos_secsch_ifnames(qst: &zte_npu_qos_status) -> Vec<String> {
    let sccnt = (qst.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
    qst.scheds[..sccnt]
        .iter()
        .filter(|sc| decode_sched_v6_ext(sc).secsch_en)
        .map(|sc| {
            let ifn = cstr_from_buf(&sc.ifname);
            if ifn.is_empty() {
                "pon".to_string()
            } else {
                ifn.to_string()
            }
        })
        .collect()
}

fn clear_wan_dl_pipe(io: &dyn CtlIo) -> Result<(), i32> {
    let mut op = ZteNpuQosOpReqV6 {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_QOS_OP_WAN_DL_PIPE_SET,
        queue: ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE,
        ..ZteNpuQosOpReqV6::default()
    }
    .into_base();
    match io.ctl_call(
        ZTE_NPU_CTL_IOC_QOS_OP,
        &mut op as *mut _ as *mut c_void,
        true,
    ) {
        Ok(()) => Ok(()),
        Err(rc) if rc == ENOENT => Ok(()),
        Err(rc) => Err(rc),
    }
}

fn reset_pon_secsch(io: &dyn CtlIo, ifn: &str) -> Result<(), i32> {
    let target = if !ifn.is_empty() { ifn } else { "pon" };
    let mut op = ZteNpuQosOpReqV6 {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_QOS_OP_SECSCH_SET,
        cap_raw: 0x0000_00ff,
        strict_mask: 0,
        weights: [0x100, 0x100, 0x100, 0x100, 0, 0, 0, 0],
        ..ZteNpuQosOpReqV6::default()
    };
    copy_str_to_buf(&mut op.ifname, target);
    let mut base = op.into_base();
    match io.ctl_call(
        ZTE_NPU_CTL_IOC_QOS_OP,
        &mut base as *mut _ as *mut c_void,
        true,
    ) {
        Ok(()) => Ok(()),
        Err(rc) if rc == ENOENT => Ok(()),
        Err(rc) => Err(rc),
    }
}

fn clear_staged_qos_ports(io: &dyn CtlIo, wan_phys: &str, lan_ports: &[String]) {
    match read_qos_status(io) {
        Ok(qst) => {
            if qos_has_wan_dl_pipe(&qst) {
                if let Err(rc) = clear_wan_dl_pipe(io) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: rollback clear wan_dl_pipe failed: {}\n",
                        errno_desc(rc)
                    ));
                }
            }
            for ifn in qos_secsch_ifnames(&qst) {
                if let Err(rc) = reset_pon_secsch(io, &ifn) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: rollback reset pon secsch failed: {}\n",
                        errno_desc(rc)
                    ));
                }
            }
        }
        Err(rc) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: rollback read qos status failed: {}\n",
                errno_desc(rc)
            ));
        }
    }
    if !wan_phys.is_empty() {
        let mut rop = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_CLEAR_SHAPER,
            queue: 8,
            ..Default::default()
        };
        copy_str_to_buf(&mut rop.ifname, wan_phys);
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
        for q in 0..8u8 {
            rop.queue = q;
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut rop as *mut _ as *mut c_void,
                true,
            );
        }
        rop.op = ZTE_NPU_QOS_OP_CLEAR_SCHED;
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
    }
    for lp in lan_ports {
        let mut rop = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_CLEAR_SHAPER,
            queue: 8,
            ..Default::default()
        };
        copy_str_to_buf(&mut rop.ifname, lp);
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
        rop.op = ZTE_NPU_QOS_OP_CLEAR_SCHED;
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
    }
}

fn reconcile_orphan_mac_policers(io: &dyn CtlIo, doc: &UciDoc, skip_macs: &[[u8; 6]]) {
    let mut resp = box_zeroed::<zte_npu_clients_resp>();
    let cl_doc = UciDoc::load(io, "/etc/config/client_limits").ok();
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
            if skip_macs.iter().any(|m| m == &ce.mac) {
                continue;
            }
            let (sup_k, sdn_k) = find_static_host_limit(doc, &ce.mac);
            let mut want_up = (sup_k as u64) * 125;
            let mut want_dn = (sdn_k as u64) * 125;
            if want_up == 0 && want_dn == 0 {
                if let Some(ref cl) = cl_doc {
                    let (u, d) = find_client_limit_entry(cl, &ce.mac);
                    want_up = u;
                    want_dn = d;
                }
            }
            if ce.upload_bps != want_up || ce.download_bps != want_dn {
                let mut creq = zte_npu_client_req {
                    mac: ce.mac,
                    upload_bps: want_up,
                    download_bps: want_dn,
                    ..Default::default()
                };
                let _ = io.ctl_call(
                    ZTE_NPU_CTL_IOC_SET_CLIENT,
                    &mut creq as *mut _ as *mut c_void,
                    true,
                );
            }
        }
    }
}

fn sync_mac_policy_collect_and_apply_policers(
    io: &dyn CtlIo,
    doc: &UciDoc,
    eff: &[EffMacPol],
) {
    let cl_doc = UciDoc::load(io, "/etc/config/client_limits").ok();
    let mut eff_rates: Vec<(u64, u64)> = Vec::with_capacity(eff.len());
    let mut skip_macs: Vec<[u8; 6]> = Vec::with_capacity(eff.len());
    let mut need_mac_flag = false;

    for e in eff {
        skip_macs.push(e.mac);
        let (up_bps, dn_bps) = if e.act == 2 {
            ((e.up_k as u64) * 125, (e.dn_k as u64) * 125)
        } else {
            let (up_k, dn_k) = find_static_host_limit(doc, &e.mac);
            let mut u = (up_k as u64) * 125;
            let mut d = (dn_k as u64) * 125;
            if u == 0 && d == 0 {
                if let Some(ref cl) = cl_doc {
                    let (cu, cd) = find_client_limit_entry(cl, &e.mac);
                    u = cu;
                    d = cd;
                }
            }
            (u, d)
        };
        eff_rates.push((up_bps, dn_bps));
        if up_bps > 0 || dn_bps > 0 {
            need_mac_flag = true;
        }
    }

    if need_mac_flag {
        let mut fl = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_FLAGS,
            flags_mask: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
            flags_val: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
            ..Default::default()
        };
        if let Err(err) = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut fl as *mut _ as *mut c_void,
            true,
        ) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: enable mac_limit flag failed: {}\n",
                errno_desc(err)
            ));
        }
    }

    for (e, &(up_bps, dn_bps)) in eff.iter().zip(eff_rates.iter()) {
        let mut creq = zte_npu_client_req {
            mac: e.mac,
            upload_bps: up_bps,
            download_bps: dn_bps,
            ..Default::default()
        };
        if let Err(err) = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut creq as *mut _ as *mut c_void,
            true,
        ) {
            if err != ENOENT {
                let ms = format_mac_str(&e.mac);
                io.write_stderr(&format!(
                    "sqm-npu-ctl: apply mac policer {} failed: {}\n",
                    ms,
                    errno_desc(err)
                ));
            }
        }
    }

    reconcile_orphan_mac_policers(io, doc, &skip_macs);
}

// The caller holds the policy lock. Keep the last verified WAN and scheduled
// policies verbatim: copying /etc/config here could revive a failed Apply.
pub(crate) fn update_effective_host_limit(
    io: &dyn CtlIo,
    mac: Option<&[u8; 6]>,
    replacement: &str,
) -> Result<(), i32> {
    let path = io.resolve_path(EFFECTIVE_POLICY_PATH);
    let raw = match UciDoc::read_text(&path) {
        Ok(raw) => raw,
        Err(ENOENT) => return Ok(()), // Sync already falls back to committed UCI.
        Err(e) => return Err(e),
    };
    let mut updated = String::with_capacity(raw.len());
    let mut lines = raw.split_inclusive('\n').peekable();
    while let Some(first) = lines.next() {
        let mut block = first.to_owned();
        while let Some(line) = lines.next_if(|l| l.split_whitespace().next() != Some("config")) {
            block.push_str(line);
        }
        let remove = UciDoc::parse(&block).secs.iter().any(|s| {
            s.stype == "host_limit"
                && (mac.is_none() || parse_mac_str(s.get("mac", "")).as_ref() == mac)
        });
        if !remove {
            updated.push_str(&block);
        }
    }
    if !replacement.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(replacement);
    write_atomic(&path, updated.as_bytes(), false)
}

pub fn sync_mac_policy_runtime(
    io: &dyn CtlIo,
    opt_doc: Option<&UciDoc>,
    force_apply: bool,
) -> i32 {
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
    // An unsuccessful Apply can leave newer, unverified intent in /etc/config.
    // Never replace a restored runtime policy with that intent during a timer tick.
    let owned_doc;
    let doc = match UciDoc::load(io, EFFECTIVE_POLICY_PATH) {
        Ok(d) => {
            owned_doc = d;
            &owned_doc
        }
        Err(ENOENT) => match opt_doc {
            Some(d) => d,
            None => match UciDoc::load(io, SQM_UCI_PATH) {
                Ok(d) => {
                    owned_doc = d;
                    &owned_doc
                }
                Err(ENOENT) => return 0,
                Err(e) => {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                        errno_desc(e)
                    ));
                    return 1;
                }
            },
        },
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {EFFECTIVE_POLICY_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };

    let (tz_min, lt) = io.tz_offset_minutes();
    let cur_wday = lt.wday;
    let cur_min = lt.hour * 60 + lt.min;
    let has_host_pol = doc_has_hostname_mac_policy(doc);
    let mut leases = if has_host_pol {
        load_dhcp_leases(io, 128)
    } else {
        Vec::new()
    };
    let mut pols = collect_uci_mac_policies_with_leases(doc, &leases, cur_wday, cur_min);

    let wan = doc.find_named(Some("wan"), Some("wan"));
    let wan_en = wan.map(|w| w.get_bool("enabled", false)).unwrap_or(false);
    let is_smart = wan_en
        && wan
            .map(|w| !w.get("profile", "smart").eq_ignore_ascii_case("balanced"))
            .unwrap_or(false);
    let ikuai_pols = if is_smart {
        let loaded = load_ikuai_app_policies(io);
        merge_ikuai_mac_policies(&mut pols, &loaded);
        loaded
    } else {
        Vec::new()
    };
    if !wan_en && pols.is_empty() && !has_host_pol {
        return 0;
    }

    let (eff, has_block) = dedup_effective_mac_policies(&pols);
    let arps = if has_block {
        load_arp_table(io, 128)
    } else {
        Vec::new()
    };
    if has_block && !has_host_pol {
        leases = load_dhcp_leases(io, 128);
    }
    let neigh6 = if has_block {
        load_ipv6_neigh(io, 128)
    } else {
        Vec::new()
    };
    let (nh_sum, nh_xor) = if has_block {
        compute_blocked_neigh_sig(&eff, &arps, &leases, &neigh6)
    } else {
        (0, 0)
    };

    let mut sig_buf = build_mac_guard_sig(tz_min, nh_sum, nh_xor, &eff, &pols);
    append_ikuai_global_limit_sig(&mut sig_buf, &ikuai_pols);
    let st_path = io.resolve_path(MAC_GUARD_STATE_PATH);
    if !force_apply {
        if let Ok(old) = fs::read(&st_path) {
            if old.len() <= 131_072 && old == sig_buf.as_bytes() {
                return 0;
            }
        }
    }

    let mut sync_ok = true;

    // 1. Sync kernel timezone offset & MAC L7/time rules (+ global L7 flow-caps in smart mode)
    {
        let mut kb = String::with_capacity(1024);
        let _ = write!(kb, "config tz_offset_min={tz_min}\nmac-policy clear\n");
        for p in &pols {
            if !is_smart && p.action != 1 {
                continue;
            }
            emit_kernel_mac_policy_line(&mut kb, p);
        }
        if is_smart {
            emit_kernel_app_limits_with_ikuai(doc, &ikuai_pols, &mut kb);
        }
        if io.sqm_cmd(&kb).is_err() {
            sync_ok = false;
        }
    }

    // 2. Apply MAC policers & clear orphans
    sync_mac_policy_collect_and_apply_policers(io, doc, &eff);

    // 3. Single-transaction atomic flush + add on nftables MAC sets
    if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
        let mut nb = String::with_capacity(1024);
        nb.push_str(
            "flush set inet zte_sqm zte_mac_block\n\
             flush set inet zte_sqm zte_block_ip4\n\
             flush set inet zte_sqm zte_block_ip6\n\
             flush set inet zte_sqm zte_mac_noquic\n\
             flush set inet zte_sqm zte_mac_nodoh\n",
        );
        if is_smart {
            nb.push_str("flush set inet zte_sqm zte_mac_vip\n");
        }
        append_mac_nft_set_elements(&mut nb, &eff, &arps, &leases, &neigh6, is_smart);
        if io
            .exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], nb.as_bytes())
            .is_err()
        {
            sync_ok = false;
        }
    }

    if sync_ok {
        let _ = write_atomic(&st_path, sig_buf.as_bytes(), false);
        0
    } else {
        1
    }
}

fn append_ikuai_global_limit_sig(sig_buf: &mut String, ikuai_pols: &[IkuaiOafAppPolicy]) {
    for p in ikuai_pols {
        if p.target_mac.is_none() && p.action == "limit" && p.rate_mbps > 0 {
            let _ = write!(sig_buf, "gl={}:{};", p.app_id, p.rate_mbps);
        }
    }
}

fn load_app_rule_overrides(
    io: &dyn CtlIo,
    doc: &UciDoc,
    ikuai_pols: &[IkuaiOafAppPolicy],
) -> AppRuleOafOverrides {
    let has_ikuai_global_block = ikuai_pols
        .iter()
        .any(|p| p.target_mac.is_none() && p.action == "block");
    if collect_uci_app_rules(doc).is_empty() && !has_ikuai_global_block {
        return AppRuleOafOverrides::default();
    }
    let db_path = io.resolve_path(ZTE_OAF_DB_DEFAULT_PATH);
    let db_bytes = fs::read(db_path).ok();
    let db = db_bytes.as_deref().and_then(|b| ZoafDb::from_bytes(b).ok());
    build_app_rule_oaf_overrides_with_ikuai(doc, db.as_ref(), ikuai_pols)
}

fn sync_dnsmasq_sets(io: &dyn CtlIo, enable_dns: bool, dnsmasq_rules: Option<&str>) {
    let target = io.resolve_path(DNSMASQ_SET_PATH);
    let rules = dnsmasq_rules.unwrap_or("");

    if !enable_dns || rules.is_empty() {
        if fs::remove_file(&target).is_ok()
            && io.root_prefix().is_none()
            && io.path_executable("/etc/init.d/dnsmasq")
        {
            // SIGHUP reload does not rescan --conf-dir; restart whenever the file is removed.
            let _ = io.exec_capture(&["/etc/init.d/dnsmasq", "restart"]);
        }
        return;
    }

    if io.root_prefix().is_none() && io.path_executable("/usr/sbin/dnsmasq") {
        let has_nftset = io
            .exec_capture(&["/usr/sbin/dnsmasq", "-v"])
            .map(|out| out.contains(" nftset"))
            .unwrap_or(false);
        if !has_nftset {
            if fs::remove_file(&target).is_ok() && io.path_executable("/etc/init.d/dnsmasq") {
                let _ = io.exec_capture(&["/etc/init.d/dnsmasq", "restart"]);
            }
            return;
        }
    }

    let newly_created = !target.exists();
    if !newly_created {
        if let Ok(old) = fs::read(&target) {
            if old == rules.as_bytes() {
                return;
            }
        }
    }

    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if write_atomic(&target, rules.as_bytes(), false).is_err() {
        return;
    }

    if io.root_prefix().is_none() && io.path_executable("/etc/init.d/dnsmasq") {
        // Always restart when created or modified because dnsmasq SIGHUP does not rescan --conf-dir.
        let _ = io.exec_capture(&["/etc/init.d/dnsmasq", "restart"]);
    }
}

pub fn cmd_oaf_reload(io: &dyn CtlIo) -> i32 {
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
    cmd_oaf_reload_locked(io)
}

fn cmd_oaf_reload_locked(io: &dyn CtlIo) -> i32 {
    let doc = match UciDoc::load(io, SQM_UCI_PATH) {
        Ok(d) => d,
        Err(ENOENT) => UciDoc::default(),
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };
    let smart = doc.find_named(Some("wan"), Some("wan")).filter(|wan| {
        wan.get_bool("enabled", false)
            && !wan.get("profile", "smart").eq_ignore_ascii_case("balanced")
    });
    let Some(wan) = smart else {
        if let Err(e) = replace_oaf_rules(io, "oaf begin\noaf commit\n", false) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: clear OAF rules and queue_split failed: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
        // Refresh the display catalog without activating any custom rules.
        let mut dummy = String::new();
        let _ = oaf_build_sqm_cmds(io, None, false, None, true, &mut dummy, None);
        unsafe { secure_zero(dummy.as_bytes_mut()) };
        sync_dnsmasq_sets(io, false, None);
        return 0;
    };

    let root = io.root_prefix().map(Path::new);
    let mut built = match build_staged_sqm_cmds_with_root(
        root,
        None,
        wan.get_bool("enable_oaf_sigs", true),
        None,
        wan.get_bool("enable_custom_oaf", true),
        false, // Do not publish the candidate app catalog before commit.
    ) {
        Ok(built) => built,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: OAF rule build failed: {}\n",
                errno_desc(oaf_error_to_errno(e))
            ));
            return 1;
        }
    };
    let ikuai_pols = load_ikuai_app_policies(io);
    let app_ov = load_app_rule_overrides(io, &doc, &ikuai_pols);
    apply_oaf_app_rule_overrides(&mut built.cmd_text, &mut built.dnsmasq_text, &app_ov);
    let stats = &built.stats;
    let has_rules = stats.db_domains != 0
        || stats.db_sigs != 0
        || stats.custom_domains != 0
        || stats.custom_sigs != 0
        || !app_ov.kcmd_overrides.is_empty();
    let result = replace_oaf_rules(io, &built.cmd_text, has_rules);
    unsafe { secure_zero(built.cmd_text.as_bytes_mut()) };
    if let Err(e) = result {
        io.write_stderr(&format!(
            "sqm-npu-ctl: staged OAF reload and queue_split failed: {}\n",
            errno_desc(e)
        ));
        return 1;
    }
    built.catalog.save_tmpfs(root);
    sync_dnsmasq_sets(
        io,
        wan.get_bool("enable_dns_sets", true),
        Some(&built.dnsmasq_text),
    );
    0
}

fn reapply_saved_host_limits(io: &dyn CtlIo, doc: &UciDoc) {
    let mut any = false;
    for s in &doc.secs {
        if s.stype != "host_limit" {
            continue;
        }
        let Some(mac) = parse_mac_str(s.get("mac", "")) else {
            continue;
        };
        let up_k = s.get_u32("up_kbps", 0);
        let dn_k = s.get_u32("down_kbps", 0);
        if up_k == 0 && dn_k == 0 {
            continue;
        }
        if !any {
            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                flags_val: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                ..Default::default()
            };
            if let Err(err) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: enable mac_limit flag failed: {}\n",
                    errno_desc(err)
                ));
            }
            any = true;
        }
        let mut creq = zte_npu_client_req {
            mac,
            upload_bps: (up_k as u64) * 125,
            download_bps: (dn_k as u64) * 125,
            ..Default::default()
        };
        if let Err(err) = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut creq as *mut _ as *mut c_void,
            true,
        ) {
            if err != ENOENT {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: reapply host_limit {} failed: {}\n",
                    format_mac_str(&mac),
                    errno_desc(err)
                ));
            }
        }
    }
}

fn maybe_notify_procd(io: &dyn CtlIo, notify_procd: bool) {
    if notify_procd && io.path_executable("/etc/init.d/sqm-npu") && io.root_prefix().is_none() {
        let _ = io.exec_capture_env(
            &["/etc/init.d/sqm-npu", "reload"],
            "SQM_NPU_SKIP_APPLY",
            "1",
        );
    }
}

pub fn cmd_stop_policy(io: &dyn CtlIo, notify_procd: bool) -> i32 {
    let policy_lock = match acquire_policy_lock(io) {
        Ok(g) => g,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: acquire policy writer lock failed: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };
    let rc = cmd_stop_policy_locked(io);
    drop(policy_lock);
    maybe_notify_procd(io, notify_procd);
    rc
}

fn cmd_stop_policy_locked(io: &dyn CtlIo) -> i32 {
    let mut err = 0i32;

    {
        let _lock = hist_lock_acquire(io);
        let _ = cmd_hist_flush(io, true, false, false);
        let _ = fs::remove_file(io.resolve_path(SQM_HIST_FLAG_PATH));
    }

    let _ = fs::remove_file(io.resolve_path(AUTORATE_ARGS_PATH));
    let _ = fs::remove_file(io.resolve_path(AUTORATE_STATE_PATH));
    let _ = fs::remove_file(io.resolve_path(MAC_GUARD_FLAG_PATH));
    let _ = fs::remove_file(io.resolve_path(MAC_GUARD_STATE_PATH));
    sync_dnsmasq_sets(io, false, None);

    if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
        let del_nft = b"table inet zte_sqm\ndelete table inet zte_sqm\n";
        if let Err(e) = io.exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], del_nft) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: delete nft table failed: {}\n",
                errno_desc(e)
            ));
            err = 1;
        }
    }

    if let Err(e) = io.sqm_cmd("mac-policy clear\nflow-cap clear\nenable 0\n") {
        io.write_stderr(&format!(
            "sqm-npu-ctl: stop kernel classifier failed: {}\n",
            errno_desc(e)
        ));
        err = 1;
    }

    match read_qos_status(io) {
        Ok(qst) => {
            if qos_has_wan_dl_pipe(&qst) {
                if let Err(e) = clear_wan_dl_pipe(io) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: clear wan_dl_pipe failed: {}\n",
                        errno_desc(e)
                    ));
                    err = 1;
                }
            }
            for ifn in qos_secsch_ifnames(&qst) {
                if let Err(e) = reset_pon_secsch(io, &ifn) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: reset pon secsch {} failed: {}\n",
                        ifn,
                        errno_desc(e)
                    ));
                    err = 1;
                }
            }
            let scnt = (qst.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
            for sh in &qst.shapers[..scnt] {
                if sh.queue == ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE {
                    continue;
                }
                let mut op = zte_npu_qos_op_req {
                    version: ZTE_NPU_CTL_VERSION,
                    op: ZTE_NPU_QOS_OP_CLEAR_SHAPER,
                    queue: sh.queue,
                    ifname: sh.ifname,
                    ..Default::default()
                };
                if let Err(e) = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut op as *mut _ as *mut c_void,
                    true,
                ) {
                    if e != ENOENT {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: clear shaper {} failed: {}\n",
                            cstr_from_buf(&sh.ifname),
                            errno_desc(e)
                        ));
                        err = 1;
                    }
                }
            }
            let sccnt = (qst.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
            for sc in &qst.scheds[..sccnt] {
                let mut op = zte_npu_qos_op_req {
                    version: ZTE_NPU_CTL_VERSION,
                    op: ZTE_NPU_QOS_OP_CLEAR_SCHED,
                    ifname: sc.ifname,
                    ..Default::default()
                };
                if let Err(e) = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut op as *mut _ as *mut c_void,
                    true,
                ) {
                    if e != ENOENT {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: clear sched {} failed: {}\n",
                            cstr_from_buf(&sc.ifname),
                            errno_desc(e)
                        ));
                        err = 1;
                    }
                }
            }
        }
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: stop read qos status failed: {}\n",
                errno_desc(e)
            ));
            err = 1;
        }
    }

    let mut fl = zte_npu_qos_op_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_QOS_OP_SET_FLAGS,
        flags_mask: ZTE_NPU_QOS_F_SQM_ENABLED
            | ZTE_NPU_QOS_F_POLICE_ENABLED
            | ZTE_NPU_QOS_F_QUEUE_SPLIT,
        flags_val: 0,
        ..Default::default()
    };
    if let Err(e) = io.ctl_call(
        ZTE_NPU_CTL_IOC_QOS_OP,
        &mut fl as *mut _ as *mut c_void,
        true,
    ) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: clear qos flags failed: {}\n",
            errno_desc(e)
        ));
        err = 1;
    }

    if err != 0 || !verify_stopped_state(io) {
        return 1;
    }
    // Keep the last verified policy until shutdown itself has been verified.
    if let Err(e) = fs::remove_file(io.resolve_path(EFFECTIVE_POLICY_PATH)) {
        if e.kind() != std::io::ErrorKind::NotFound {
            io.write_stderr(&format!("sqm-npu-ctl: remove effective policy failed: {e}\n"));
            return 1;
        }
    }
    0
}

struct ApplyOutcome {
    ok: bool,
    mutated: bool,
    wan_phys: String,
    lan_ports: Vec<String>,
    autorate_args: Option<String>,
}

fn apply_enabled_policy_once(
    io: &dyn CtlIo,
    doc: &UciDoc,
    was_nf_sqm_enabled: bool,
) -> ApplyOutcome {
    let Some(wan) = doc.find_named(Some("wan"), Some("wan")) else {
        return ApplyOutcome {
            ok: false,
            mutated: false,
            wan_phys: String::new(),
            lan_ports: Vec::new(),
            autorate_args: None,
        };
    };

    let mut wreq = collect_wan_phys_ports(io);

    let mut cfg_wan = wan.get("wan_ifname", "");
    if !cfg_wan.is_empty() && cfg_wan != "auto" {
        if !valid_ifname(cfg_wan) || is_companion_internal_port(io, cfg_wan) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid wan_ifname '{cfg_wan}', falling back to auto\n"
            ));
            cfg_wan = "auto";
        }
    }

    let first_wreq = if wreq.count > 0 {
        let s = cstr_from_buf(&wreq.ifnames[0]);
        if valid_ifname(s) {
            Some(s.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let (wan_l3, wan_phys) = if !cfg_wan.is_empty() && cfg_wan != "auto" {
        let l3 = cfg_wan.to_string();
        let mut phys = cfg_wan.split('.').next().unwrap_or(cfg_wan).to_string();
        if phys.starts_with("pppoe-") {
            if let Some(resolved) = resolve_wan_phys_for_ifname(io, &phys) {
                phys = resolved;
            }
        }
        (l3, phys)
    } else if let Some(ref fw) = first_wreq {
        (fw.clone(), fw.clone())
    } else {
        ("auto".to_string(), "wan".to_string())
    };

    let params = compute_apply_params(wan);
    let strict_mask = resolve_strict_mask_uci(Some(wan), params.is_smart);
    let mut dl_use_plcr = wan.get("dl_pipe_mode", "plcr") != "ssch";
    let ecn_ce_mark = wan.get_bool("ecn_ce_mark", true);
    let ecn_cir_pct = wan.get_u32("ecn_cir_pct", 85).clamp(50, 100);
    let (weights, weights_ok) = parse_weights_str(wan.get_opt("wan_weights"));
    let lan_ports = collect_lan_shaper_ports(io, &wan_phys, &wreq);
    if !weights_ok {
        io.write_stderr("sqm-npu-ctl: invalid wan_weights (expected 8 integers in 1..=262143)\n");
        return ApplyOutcome {
            ok: false,
            mutated: false,
            wan_phys,
            lan_ports,
            autorate_args: None,
        };
    }
    let q_caps_pct = match parse_q_caps_pct_uci_checked(Some(wan)) {
        Ok(caps) => caps,
        Err(msg) => {
            io.write_stderr(&format!("sqm-npu-ctl: invalid {msg}\n"));
            return ApplyOutcome {
                ok: false,
                mutated: false,
                wan_phys,
                lan_ports,
                autorate_args: None,
            };
        }
    };
    let pon_secsch_cfg = if params.is_smart
        && wan_phys == "pon"
        && wan.get_bool("pon_secsch_enable", false)
    {
        let sp_m = parse_u8_mask_str(wan.get_opt("pon_sp_qmask"), 0x03);
        match parse_pon_wrr_weights_uci_checked(wan.get_opt("pon_wrr_weights"), sp_m) {
            Ok(q_w) => Some((sp_m, q_w)),
            Err(msg) => {
                io.write_stderr(&format!("sqm-npu-ctl: invalid {msg}\n"));
                return ApplyOutcome {
                    ok: false,
                    mutated: false,
                    wan_phys,
                    lan_ports,
                    autorate_args: None,
                };
            }
        }
    } else {
        None
    };
    let pcq_up_cir = wan.get_u32("pcq_up_cir_kbps", 0);
    let pcq_up_pir = wan.get_u32("pcq_up_pir_kbps", 0);
    let pcq_dn_cir = wan.get_u32("pcq_down_cir_kbps", 0);
    let pcq_dn_pir = wan.get_u32("pcq_down_pir_kbps", 0);
    if let Err(msg) = validate_pcq_pair("up", pcq_up_cir, pcq_up_pir)
        .and_then(|()| validate_pcq_pair("down", pcq_dn_cir, pcq_dn_pir))
    {
        io.write_stderr(&format!("sqm-npu-ctl: invalid {msg}\n"));
        return ApplyOutcome {
            ok: false,
            mutated: false,
            wan_phys,
            lan_ports,
            autorate_args: None,
        };
    }

    // 0. Pure preparation BEFORE mutating hardware shapers, kernel classifier, or nftables
    let (tz_min, lt) = io.tz_offset_minutes();
    let has_host_pol = doc_has_hostname_mac_policy(doc);
    let pre_leases = if has_host_pol {
        load_dhcp_leases(io, 128)
    } else {
        Vec::new()
    };
    let mut pols =
        collect_uci_mac_policies_with_leases(doc, &pre_leases, lt.wday, lt.hour * 60 + lt.min);
    let ikuai_pols = if params.is_smart {
        let loaded = load_ikuai_app_policies(io);
        merge_ikuai_mac_policies(&mut pols, &loaded);
        loaded
    } else {
        Vec::new()
    };
    let (eff, has_block) = dedup_effective_mac_policies(&pols);

    let en_oaf = params.is_smart && wan.get_bool("enable_oaf_sigs", true);
    let en_cust = params.is_smart && wan.get_bool("enable_custom_oaf", true);
    let en_dns = params.is_smart && wan.get_bool("enable_dns_sets", true);
    let mut dns_buf = String::with_capacity(4096);
    let mut oaf_cmd = String::with_capacity(4096);

    let app_ov = if params.is_smart {
        load_app_rule_overrides(io, doc, &ikuai_pols)
    } else {
        AppRuleOafOverrides::default()
    };
    let oaf_rules = match oaf_build_sqm_cmds(
        io,
        None,
        en_oaf,
        None,
        en_cust,
        &mut oaf_cmd,
        Some(&mut dns_buf),
    ) {
        Ok(stats) => {
            apply_oaf_app_rule_overrides(&mut oaf_cmd, &mut dns_buf, &app_ov);
            stats
                .db_domains
                .saturating_add(stats.db_sigs)
                .saturating_add(stats.custom_domains)
                .saturating_add(stats.custom_sigs)
                .saturating_add(
                    app_ov
                        .kcmd_overrides
                        .lines()
                        .filter(|l| !l.is_empty())
                        .count() as u32,
                )
        }
        Err(oaf_err) => {
            unsafe { secure_zero(oaf_cmd.as_bytes_mut()) };
            io.write_stderr(&format!(
                "sqm-npu-ctl: OAF rule build failed ({}), preserving active kernel DPI rules\n",
                errno_desc(oaf_err)
            ));
            return ApplyOutcome {
                ok: false,
                mutated: false,
                wan_phys,
                lan_ports,
                autorate_args: None,
            };
        }
    };

    let stage_enabled_zero = !was_nf_sqm_enabled || !params.is_smart;
    let mut kcmd = {
        let mut stderr_cb = |msg: &str| io.write_stderr(msg);
        build_apply_kcmd_prefix_with_ikuai(
            doc,
            &ikuai_pols,
            wan,
            &params,
            &wan_l3,
            tz_min,
            &pols,
            stage_enabled_zero,
            &mut stderr_cb,
        )
    };

    let (nft_script, mac_guard_sig) =
        if params.is_smart || has_block || !pols.is_empty() || app_ov.has_block {
        let arps = if has_block {
            load_arp_table(io, 128)
        } else {
            Vec::new()
        };
        let leases = if has_host_pol {
            pre_leases
        } else if has_block {
            load_dhcp_leases(io, 128)
        } else {
            Vec::new()
        };
        let neigh6 = if has_block {
            load_ipv6_neigh(io, 128)
        } else {
            Vec::new()
        };
        let (nh_sum, nh_xor) = if has_block {
            compute_blocked_neigh_sig(&eff, &arps, &leases, &neigh6)
        } else {
            (0, 0)
        };
        let mut stderr_cb = |msg: &str| io.write_stderr(msg);
        let nb = build_nft_table_with_app_overrides(
            Some(doc),
            Some(wan),
            params.is_smart,
            &eff,
            &arps,
            &leases,
            &neigh6,
            app_ov.has_block,
            &app_ov.blocked_ports,
            &mut stderr_cb,
        );
        let mut sig_buf = build_mac_guard_sig(tz_min, nh_sum, nh_xor, &eff, &pols);
        append_ikuai_global_limit_sig(&mut sig_buf, &ikuai_pols);
        (Some(nb), Some(sig_buf))
    } else {
        (None, None)
    };

    // 1. Sync WAN ports and stage WAN upload shaper, Q0 safety cap, and Q0..Q7 scheduler
    let mut err = 0i32;
    let _ = io.ctl_call(
        ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS,
        &mut wreq as *mut _ as *mut c_void,
        true,
    );

    if !wan_phys.is_empty() {
        let mut op = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            queue: 8,
            ..Default::default()
        };
        copy_str_to_buf(&mut op.ifname, &wan_phys);

        if params.upload > 0 {
            op.op = ZTE_NPU_QOS_OP_SET_SHAPER;
            op.rate_kbps = params.upload;
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: wan shaper {} ({} kbps) failed: {}\n",
                    wan_phys,
                    params.upload,
                    errno_desc(rc)
                ));
                err = 1;
            }
            for q in 0..8usize {
                if err != 0 {
                    break;
                }
                let q_kbps = ((params.upload as u64 * q_caps_pct[q] as u64) / 100) as u32;
                if params.is_smart && q_caps_pct[q] > 0 && q_kbps >= 64 {
                    op.op = ZTE_NPU_QOS_OP_SET_SHAPER;
                    op.queue = q as u8;
                    op.rate_kbps = q_kbps;
                    if let Err(rc) = io.ctl_call(
                        ZTE_NPU_CTL_IOC_QOS_OP,
                        &mut op as *mut _ as *mut c_void,
                        true,
                    ) {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: wan q{} cap {} ({} kbps) failed: {}\n",
                            q,
                            wan_phys,
                            q_kbps,
                            errno_desc(rc)
                        ));
                        err = 1;
                    }
                } else {
                    op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
                    op.queue = q as u8;
                    op.rate_kbps = 0;
                    if let Err(rc) = io.ctl_call(
                        ZTE_NPU_CTL_IOC_QOS_OP,
                        &mut op as *mut _ as *mut c_void,
                        true,
                    ) {
                        if rc != ENOENT {
                            io.write_stderr(&format!(
                                "sqm-npu-ctl: clear wan q{} shaper {} failed: {}\n",
                                q,
                                wan_phys,
                                errno_desc(rc)
                            ));
                            err = 1;
                            break;
                        }
                    }
                }
            }
        } else {
            op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            ) {
                if rc != ENOENT {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: clear wan shaper {} failed: {}\n",
                        wan_phys,
                        errno_desc(rc)
                    ));
                    err = 1;
                }
            }
            for q in 0..8u8 {
                if err != 0 {
                    break;
                }
                op.queue = q;
                if let Err(rc) = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut op as *mut _ as *mut c_void,
                    true,
                ) {
                    if rc != ENOENT {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: clear wan q{} shaper {} failed: {}\n",
                            q,
                            wan_phys,
                            errno_desc(rc)
                        ));
                        err = 1;
                        break;
                    }
                }
            }
        }

        if err == 0 {
            let mut sop_v6 = ZteNpuQosOpReqV6 {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_SCHED,
                strict_queue: if (strict_mask & 1) != 0 { 0 } else { 8 },
                strict_mask,
                pipe_flags: ZTE_NPU_QOS_PIPE_F_USE_STRICT_MASK,
                weights: if params.is_smart { weights } else { [4096; 8] },
                ..ZteNpuQosOpReqV6::default()
            };
            copy_str_to_buf(&mut sop_v6.ifname, &wan_phys);
            let mut sop = sop_v6.into_base();
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut sop as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: wan sched {} failed: {}\n",
                    wan_phys,
                    errno_desc(rc)
                ));
                err = 1;
            }
        }

        if err == 0 {
            if let Some((sp_m, ref q_w)) = pon_secsch_cfg {
                let mut sec_op = ZteNpuQosOpReqV6 {
                    version: ZTE_NPU_CTL_VERSION,
                    op: ZTE_NPU_QOS_OP_SECSCH_SET,
                    ..ZteNpuQosOpReqV6::default()
                };
                copy_str_to_buf(&mut sec_op.ifname, &wan_phys);
                encode_pon_secsch_op(sp_m, q_w, &mut sec_op);
                let mut base = sec_op.into_base();
                // Ignore -EOPNOTSUPP gracefully when PON USCH is absent/unprepared
                if let Err(rc) = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut base as *mut _ as *mut c_void,
                    true,
                ) {
                    if !is_eopnotsupp(rc) {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: pon secsch {} failed: {}\n",
                            wan_phys,
                            errno_desc(rc)
                        ));
                        err = 1;
                    }
                }
            } else {
                match read_qos_status(io) {
                    Ok(qst) => {
                        let active_secsch = qos_secsch_ifnames(&qst);
                        let mut reset_pon = false;
                        for ifn in &active_secsch {
                            if ifn == "pon" {
                                reset_pon = true;
                            }
                            if let Err(rc) = reset_pon_secsch(io, ifn) {
                                io.write_stderr(&format!(
                                    "sqm-npu-ctl: reset pon secsch {} failed: {}\n",
                                    ifn,
                                    errno_desc(rc)
                                ));
                                err = 1;
                                break;
                            }
                        }
                        if err == 0 && !reset_pon {
                            let _ = reset_pon_secsch(io, "pon");
                        }
                    }
                    Err(rc) => {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: read qos status before reset pon secsch failed: {}\n",
                            errno_desc(rc)
                        ));
                        err = 1;
                    }
                }
            }
        }
    }

    // 2. Stage LAN Q0..Q7 schedulers (WAN-DL PLCR 4095 / legacy LAN SSCH applied after SQM enable)
    for lp in &lan_ports {
        if err != 0 {
            break;
        }
        let mut sop_v6 = ZteNpuQosOpReqV6 {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_SCHED,
            strict_queue: if (strict_mask & 1) != 0 { 0 } else { 8 },
            strict_mask,
            pipe_flags: ZTE_NPU_QOS_PIPE_F_USE_STRICT_MASK,
            weights: if params.is_smart { weights } else { [4096; 8] },
            ..ZteNpuQosOpReqV6::default()
        };
        copy_str_to_buf(&mut sop_v6.ifname, lp);
        let mut sop = sop_v6.into_base();
        if let Err(rc) = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut sop as *mut _ as *mut c_void,
            true,
        ) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: lan sched {} failed: {}\n",
                lp,
                errno_desc(rc)
            ));
            err = 1;
            break;
        }
    }

    // 3. Apply kernel SQM config + staged OAF transaction (`oaf begin` ... `oaf commit`)
    if err == 0 {
        if let Err(rc) = io.sqm_cmd(&kcmd) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: kernel sqm config failed: {}\n",
                errno_desc(rc)
            ));
            err = 1;
        }
    }
    unsafe { secure_zero(kcmd.as_bytes_mut()) };

    if err == 0 && !oaf_cmd.is_empty() {
        if let Err(rc) = io.sqm_cmd(&oaf_cmd) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: kernel OAF staged commit failed: {}\n",
                errno_desc(rc)
            ));
            err = 1;
        }
    }
    unsafe { secure_zero(oaf_cmd.as_bytes_mut()) };

    // 4. Single-transaction atomic `nft -f -`
    let gf_path = io.resolve_path(MAC_GUARD_FLAG_PATH);
    let hf_path = io.resolve_path(SQM_HIST_FLAG_PATH);
    let (hist_enabled, hist_flush_min, hist_retain_days) = hist_load_uci_cfg(io, Some(doc));

    if err == 0 {
        if let Some(ref nb) = nft_script {
            if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
                if let Err(rc) = io.exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], nb.as_bytes()) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: nft apply failed: {}\n",
                        errno_desc(rc)
                    ));
                    err = 1;
                }
            }
        } else if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
            let del_nft = b"table inet zte_sqm\ndelete table inet zte_sqm\n";
            if let Err(rc) = io.exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], del_nft) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: nft delete failed: {}\n",
                    errno_desc(rc)
                ));
                err = 1;
            }
        }
    }

    // 5. Activate nf_sqm classifier (in smart mode), program NPU hardware flags, and verify readback
    if err == 0 {
        if params.is_smart {
            if let Err(rc) = io.sqm_cmd("enable 1\n") {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: enable nf_sqm failed: {}\n",
                    errno_desc(rc)
                ));
                err = 1;
            }
        }
        if err == 0 {
            let want_split = params.is_smart && oaf_rules > 0;
            let mut flags_val = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;
            if want_split {
                flags_val |= ZTE_NPU_QOS_F_QUEUE_SPLIT;
            }
            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_SQM_ENABLED
                    | ZTE_NPU_QOS_F_POLICE_ENABLED
                    | ZTE_NPU_QOS_F_QUEUE_SPLIT,
                flags_val,
                ..Default::default()
            };
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: enable qos flags failed: {}\n",
                    errno_desc(rc)
                ));
                err = 1;
            } else {
                // 5b. Configure WAN-DL L4S PLCR 4095 pipe (or legacy LAN SSCH fallback) after SQM_ENABLED
                let mut dl_cir_kbps = 0u32;
                if dl_use_plcr && params.download > 0 {
                    let cir_k = calc_dl_pipe_cir_kbps(params.download, ecn_ce_mark, ecn_cir_pct);
                    dl_cir_kbps = cir_k;
                    let mut pop = ZteNpuQosOpReqV6 {
                        version: ZTE_NPU_CTL_VERSION,
                        op: ZTE_NPU_QOS_OP_WAN_DL_PIPE_SET,
                        queue: ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE,
                        pipe_flags: if ecn_ce_mark {
                            ZTE_NPU_QOS_PIPE_F_ECN_MARK
                        } else {
                            0
                        },
                        rate_kbps: params.download,
                        cir_kbps: cir_k,
                        ..ZteNpuQosOpReqV6::default()
                    }
                    .into_base();
                    if let Err(rc) = io.ctl_call(
                        ZTE_NPU_CTL_IOC_QOS_OP,
                        &mut pop as *mut _ as *mut c_void,
                        true,
                    ) {
                        if rc == EINVAL || is_eopnotsupp(rc) {
                            // Graceful fallback to legacy LAN SSCH on older kernels
                            dl_use_plcr = false;
                            dl_cir_kbps = 0;
                        } else {
                            io.write_stderr(&format!(
                                "sqm-npu-ctl: wan_dl_pipe ({}/{} kbps) failed: {}\n",
                                cir_k,
                                params.download,
                                errno_desc(rc)
                            ));
                            err = 1;
                        }
                    }
                } else {
                    match read_qos_status(io) {
                        Ok(qst) => {
                            if qos_has_wan_dl_pipe(&qst) {
                                if let Err(rc) = clear_wan_dl_pipe(io) {
                                    io.write_stderr(&format!(
                                        "sqm-npu-ctl: clear wan_dl_pipe failed: {}\n",
                                        errno_desc(rc)
                                    ));
                                    err = 1;
                                }
                            }
                        }
                        Err(rc) => {
                            io.write_stderr(&format!(
                                "sqm-npu-ctl: read qos status before clear wan_dl_pipe failed: {}\n",
                                errno_desc(rc)
                            ));
                            err = 1;
                        }
                    }
                }

                for lp in &lan_ports {
                    if err != 0 {
                        break;
                    }
                    let mut lop = zte_npu_qos_op_req {
                        version: ZTE_NPU_CTL_VERSION,
                        queue: 8,
                        ..Default::default()
                    };
                    copy_str_to_buf(&mut lop.ifname, lp);
                    if !dl_use_plcr && params.download > 0 {
                        lop.op = ZTE_NPU_QOS_OP_SET_SHAPER;
                        lop.rate_kbps = params.download;
                        if let Err(rc) = io.ctl_call(
                            ZTE_NPU_CTL_IOC_QOS_OP,
                            &mut lop as *mut _ as *mut c_void,
                            true,
                        ) {
                            io.write_stderr(&format!(
                                "sqm-npu-ctl: lan shaper {} ({} kbps) failed: {}\n",
                                lp,
                                params.download,
                                errno_desc(rc)
                            ));
                            err = 1;
                            break;
                        }
                    } else {
                        lop.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
                        if let Err(rc) = io.ctl_call(
                            ZTE_NPU_CTL_IOC_QOS_OP,
                            &mut lop as *mut _ as *mut c_void,
                            true,
                        ) {
                            if rc != ENOENT {
                                io.write_stderr(&format!(
                                    "sqm-npu-ctl: clear lan shaper {} failed: {}\n",
                                    lp,
                                    errno_desc(rc)
                                ));
                                err = 1;
                                break;
                            }
                        }
                    }
                }

                let expect_dl = ExpectedDlShaper {
                    dl_use_plcr,
                    download_kbps: params.download,
                    cir_kbps: dl_cir_kbps,
                    ecn_ce_mark,
                    lan_ports: &lan_ports,
                };
                if err == 0 && !verify_applied_state(io, params.is_smart, want_split, &expect_dl) {
                    err = 1;
                }
            }
        }
    }

    if err != 0 {
        return ApplyOutcome {
            ok: false,
            mutated: true,
            wan_phys,
            lan_ports,
            autorate_args: None,
        };
    }

    // 6. Post-commit side effects: persistent MAC host limits, policers, dnsmasq sets, runtime flags
    reapply_saved_host_limits(io, doc);
    if params.is_smart || !pols.is_empty() {
        sync_mac_policy_collect_and_apply_policers(io, doc, &eff);
    } else {
        reconcile_orphan_mac_policers(io, doc, &[]);
    }

    if let Some(ref sig_buf) = mac_guard_sig {
        let _ = write_atomic(
            &io.resolve_path(MAC_GUARD_STATE_PATH),
            sig_buf.as_bytes(),
            false,
        );
    }

    if params.is_smart {
        sync_dnsmasq_sets(io, en_dns, Some(&dns_buf));
    } else {
        sync_dnsmasq_sets(io, false, None);
    }

    if (params.is_smart || has_block) && (!pols.is_empty() || has_host_pol) {
        write_small_file(&gf_path, &format!("{}\n", pols.len().max(1)));
    } else {
        let _ = fs::remove_file(&gf_path);
    }

    if params.is_smart && hist_enabled {
        write_small_file(&hf_path, &format!("{hist_flush_min} {hist_retain_days}\n"));
    } else {
        let _ = fs::remove_file(&hf_path);
    }

    let autorate_args = build_autorate_args_content_v6_with_caps(
        wan,
        &params,
        &wan_phys,
        &lan_ports,
        dl_use_plcr,
        ecn_ce_mark,
        ecn_cir_pct,
        &q_caps_pct,
    );

    ApplyOutcome {
        ok: true,
        mutated: true,
        wan_phys,
        lan_ports,
        autorate_args,
    }
}

pub fn cmd_apply_policy(io: &dyn CtlIo, notify_procd: bool) -> i32 {
    let policy_lock = match acquire_policy_lock(io) {
        Ok(g) => g,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: acquire policy writer lock failed: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };
    let rc = cmd_apply_policy_locked(io);
    // A concurrent procd reload holds its service lock while waiting for this one.
    drop(policy_lock);
    maybe_notify_procd(io, notify_procd);
    rc
}

fn cmd_apply_policy_locked(io: &dyn CtlIo) -> i32 {
    // Parse and snapshot the very same bytes even if UCI is committed concurrently.
    let uci_raw = match UciDoc::read_text(&io.resolve_path(SQM_UCI_PATH)) {
        Ok(text) => text,
        Err(ENOENT) => return cmd_stop_policy_locked(io),
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };
    let doc = UciDoc::parse(&uci_raw);
    let enabled = doc
        .find_named(Some("wan"), Some("wan"))
        .map(|wan| wan.get_bool("enabled", false))
        .unwrap_or(false);
    if !enabled {
        let stop_rc = cmd_stop_policy_locked(io);
        if stop_rc != 0 {
            return stop_rc;
        }
        reconcile_orphan_mac_policers(io, &doc, &[]);
        reapply_saved_host_limits(io, &doc);
        return 0;
    }

    let prev_qst = read_qos_status(io).ok();
    let prev_snap = read_sqm_snap(io).ok();
    let was_sqm_enabled = prev_qst
        .as_ref()
        .map(|q| (q.flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0)
        .unwrap_or(false);
    let was_nf_sqm_enabled = prev_snap.as_ref().map(|s| s.enabled != 0).unwrap_or(false);
    let prev_effective_doc = match UciDoc::load(io, EFFECTIVE_POLICY_PATH) {
        Ok(doc) => Some(doc).filter(|d| {
            d.find_named(Some("wan"), Some("wan"))
                .map(|w| w.get_bool("enabled", false))
                .unwrap_or(false)
        }),
        Err(ENOENT) => None,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {EFFECTIVE_POLICY_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };

    let mut outcome = apply_enabled_policy_once(io, &doc, was_nf_sqm_enabled);
    if outcome.ok {
        if let Err(e) = write_atomic(
            &io.resolve_path(EFFECTIVE_POLICY_PATH),
            uci_raw.as_bytes(),
            false,
        ) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to save effective policy: {}\n",
                errno_desc(e)
            ));
            outcome.ok = false;
        }
    }
    if !outcome.ok {
        if !outcome.mutated {
            // Failed before any hardware/kernel/nft mutation: active policy remains untouched.
            return 1;
        }
        if was_sqm_enabled {
            if let Some(ref prev_doc) = prev_effective_doc {
                clear_staged_qos_ports(io, &outcome.wan_phys, &outcome.lan_ports);
                let restored = apply_enabled_policy_once(io, prev_doc, false);
                if restored.ok {
                    io.write_stderr(
                        "sqm-npu-ctl: warm reapply failed; restored previous effective SQM policy\n",
                    );
                    return 1;
                }
            }
        }
        clear_staged_qos_ports(io, &outcome.wan_phys, &outcome.lan_ports);
        if cmd_stop_policy_locked(io) != 0 {
            io.write_stderr(
                "sqm-npu-ctl: fallback shutdown failed; SQM state is unverified\n",
            );
        } else if was_sqm_enabled {
            io.write_stderr(
                "sqm-npu-ctl: warm reapply failed and previous policy could not be restored; SQM placed in disabled state\n",
            );
        }
        return 1;
    }

    // 7. Refresh supervisor parameters under the policy lock, not the procd call.
    let ar_path = io.resolve_path(AUTORATE_ARGS_PATH);
    if let Some(ar_content) = outcome.autorate_args {
        write_small_file(&ar_path, &ar_content);
    } else {
        let _ = fs::remove_file(&ar_path);
    }

    0
}

#[cfg(test)]
mod pass3_actions_tests {
    use super::*;
    use crate::io_adapter::LocalTime;
    use std::ffi::c_ulong;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct DlReadbackIo {
        root: String,
        qst: Mutex<zte_npu_qos_status>,
        snap: Mutex<zte_npu_sqm_snap_req>,
        fail_clear_lan_errno: Option<i32>,
        fail_clear_pipe_errno: Option<i32>,
        fail_reset_secsch_errno: Option<i32>,
        fail_set_pipe_errno: Option<i32>,
        apply_muts: bool,
        stderr: Mutex<String>,
    }

    impl CtlIo for DlReadbackIo {
        fn ctl_call(&self, req: c_ulong, arg: *mut c_void, _writable: bool) -> Result<(), i32> {
            if req == ZTE_NPU_CTL_IOC_GET_QOS_STATUS {
                unsafe { *(arg as *mut zte_npu_qos_status) = *self.qst.lock().unwrap() };
                return Ok(());
            }
            if req == ZTE_NPU_CTL_IOC_SQM_SNAP {
                unsafe { *(arg as *mut zte_npu_sqm_snap_req) = *self.snap.lock().unwrap() };
                return Ok(());
            }
            if req == ZTE_NPU_CTL_IOC_QOS_OP {
                let op = unsafe { *(arg as *const zte_npu_qos_op_req) };
                if op.op == ZTE_NPU_QOS_OP_WAN_DL_PIPE_SET {
                    if op.rate_kbps == 0 {
                        if let Some(err) = self.fail_clear_pipe_errno {
                            return Err(err);
                        }
                        if self.apply_muts {
                            let mut q = self.qst.lock().unwrap();
                            let cnt = (q.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
                            let mut out = [zte_sys::uapi_npu::zte_npu_qos_shaper_entry::default();
                                ZTE_NPU_QOS_MAX_SHAPERS];
                            let mut n = 0;
                            for sh in &q.shapers[..cnt] {
                                if sh.queue != ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE {
                                    out[n] = *sh;
                                    n += 1;
                                }
                            }
                            q.shapers = out;
                            q.shaper_count = n as u32;
                        }
                    } else if let Some(err) = self.fail_set_pipe_errno {
                        return Err(err);
                    }
                }
                if op.op == ZTE_NPU_QOS_OP_SECSCH_SET {
                    if let Some(err) = self.fail_reset_secsch_errno {
                        return Err(err);
                    }
                }
                if op.op == ZTE_NPU_QOS_OP_CLEAR_SHAPER && op.queue == 8 {
                    if let Some(err) = self.fail_clear_lan_errno {
                        return Err(err);
                    }
                }
                if self.apply_muts && op.op == ZTE_NPU_QOS_OP_SET_FLAGS {
                    let mut q = self.qst.lock().unwrap();
                    q.flags = (q.flags & !op.flags_mask) | (op.flags_val & op.flags_mask);
                }
                if self.apply_muts && op.op == ZTE_NPU_QOS_OP_CLEAR_SHAPER {
                    let target = cstr_from_buf(&op.ifname);
                    let mut q = self.qst.lock().unwrap();
                    let cnt = (q.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
                    let mut out = [zte_sys::uapi_npu::zte_npu_qos_shaper_entry::default();
                        ZTE_NPU_QOS_MAX_SHAPERS];
                    let mut n = 0;
                    for sh in &q.shapers[..cnt] {
                        if !(sh.queue == op.queue && cstr_from_buf(&sh.ifname) == target) {
                            out[n] = *sh;
                            n += 1;
                        }
                    }
                    q.shapers = out;
                    q.shaper_count = n as u32;
                }
                if self.apply_muts && op.op == ZTE_NPU_QOS_OP_CLEAR_SCHED {
                    let target = cstr_from_buf(&op.ifname);
                    let mut q = self.qst.lock().unwrap();
                    let cnt = (q.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
                    let mut out = [zte_sys::uapi_npu::zte_npu_qos_sched_entry::default();
                        ZTE_NPU_QOS_MAX_SCHEDS];
                    let mut n = 0;
                    for sc in &q.scheds[..cnt] {
                        if cstr_from_buf(&sc.ifname) != target {
                            out[n] = *sc;
                            n += 1;
                        }
                    }
                    q.scheds = out;
                    q.sched_count = n as u32;
                }
                return Ok(());
            }
            if self.apply_muts && req == zte_sys::uapi_npu::ZTE_NPU_CTL_IOC_SQM_CMD {
                self.snap.lock().unwrap().enabled = 0;
                return Ok(());
            }
            Ok(())
        }
        fn exec_pipe_stdin(&self, _argv: &[&str], _input: &[u8]) -> Result<(), i32> {
            Ok(())
        }
        fn exec_capture(&self, _argv: &[&str]) -> Result<String, i32> {
            Ok(String::new())
        }
        fn exec_capture_env(&self, _argv: &[&str], _k: &str, _v: &str) -> Result<String, i32> {
            Ok(String::new())
        }
        fn path_executable(&self, _abs_path: &str) -> bool {
            false
        }
        fn root_prefix(&self) -> Option<&str> {
            Some(&self.root)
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
    fn verify_applied_state_checks_dl_shaper_and_clear_failures() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sqm_pass3_act_{nanos}"));
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        let lan_ports = vec!["lan1".to_string()];

        let mut base_qst = zte_npu_qos_status::default();
        base_qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;
        let mut base_snap = zte_npu_sqm_snap_req::default();
        base_snap.enabled = 1;

        let io = DlReadbackIo {
            root: dir.to_string_lossy().into_owned(),
            qst: Mutex::new(base_qst),
            snap: Mutex::new(base_snap),
            fail_clear_lan_errno: None,
            fail_clear_pipe_errno: Some(EIO),
            fail_reset_secsch_errno: Some(EIO),
            fail_set_pipe_errno: None,
            apply_muts: false,
            stderr: Mutex::new(String::new()),
        };

        let expect_plcr = ExpectedDlShaper {
            dl_use_plcr: true,
            download_kbps: 500_000,
            cir_kbps: 425_000,
            ecn_ce_mark: true,
            lan_ports: &lan_ports,
        };
        assert!(!verify_applied_state(&io, true, false, &expect_plcr));

        {
            let mut q = io.qst.lock().unwrap();
            q.shaper_count = 1;
            copy_str_to_buf(&mut q.shapers[0].ifname, "wan_dl");
            q.shapers[0].queue = ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE;
            q.shapers[0].applied = 1;
            q.shapers[0].rate_kbps = 500_000;
            q.shapers[0].nominal_kbps = 425_000;
            q.shapers[0].reserved[0] = 1;
        }
        assert!(verify_applied_state(&io, true, false, &expect_plcr));

        // Wrong ECN / CIR / stale LAN shaper must fail readback.
        io.qst.lock().unwrap().shapers[0].nominal_kbps = 400_000;
        assert!(!verify_applied_state(&io, true, false, &expect_plcr));
        io.qst.lock().unwrap().shapers[0].nominal_kbps = 425_000;
        io.qst.lock().unwrap().shapers[0].reserved[0] = 0;
        assert!(!verify_applied_state(&io, true, false, &expect_plcr));
        {
            let mut q = io.qst.lock().unwrap();
            q.shapers[0].reserved[0] = 1;
            q.shaper_count = 2;
            copy_str_to_buf(&mut q.shapers[1].ifname, "lan1");
            q.shapers[1].queue = 8;
            q.shapers[1].applied = 1;
            q.shapers[1].rate_kbps = 500_000;
        }
        assert!(!verify_applied_state(&io, true, false, &expect_plcr));

        // Legacy SSCH mode requires LAN q8 shaper and no wan_dl_pipe.
        let expect_ssch = ExpectedDlShaper {
            dl_use_plcr: false,
            download_kbps: 500_000,
            cir_kbps: 0,
            ecn_ce_mark: false,
            lan_ports: &lan_ports,
        };
        assert!(!verify_applied_state(&io, true, false, &expect_ssch));
        {
            let mut q = io.qst.lock().unwrap();
            q.shaper_count = 1;
            copy_str_to_buf(&mut q.shapers[0].ifname, "lan1");
            q.shapers[0].queue = 8;
            q.shapers[0].applied = 1;
            q.shapers[0].rate_kbps = 500_000;
        }
        assert!(verify_applied_state(&io, true, false, &expect_ssch));
        io.qst.lock().unwrap().shapers[0].rate_kbps = 250_000;
        assert!(!verify_applied_state(&io, true, false, &expect_ssch));

        // Legacy SSCH mode with empty lan_ports must fail readback when download > 0.
        let empty_lan: Vec<String> = Vec::new();
        let expect_ssch_empty = ExpectedDlShaper {
            dl_use_plcr: false,
            download_kbps: 500_000,
            cir_kbps: 0,
            ecn_ce_mark: false,
            lan_ports: &empty_lan,
        };
        {
            let mut q = io.qst.lock().unwrap();
            q.shaper_count = 0;
        }
        assert!(!verify_applied_state(&io, true, false, &expect_ssch_empty));

        // clear_wan_dl_pipe and reset_pon_secsch must only exempt ENOENT.
        assert_eq!(clear_wan_dl_pipe(&io), Err(EIO));
        assert_eq!(reset_pon_secsch(&io, "pon"), Err(EIO));

        for err_code in [EINVAL, EOPNOTSUPP, EIO] {
            let io_err = DlReadbackIo {
                root: dir.to_string_lossy().into_owned(),
                qst: Mutex::new(base_qst),
                snap: Mutex::new(base_snap),
                fail_clear_lan_errno: None,
                fail_clear_pipe_errno: Some(err_code),
                fail_reset_secsch_errno: Some(err_code),
                fail_set_pipe_errno: None,
                apply_muts: false,
                stderr: Mutex::new(String::new()),
            };
            assert_eq!(clear_wan_dl_pipe(&io_err), Err(err_code));
            assert_eq!(reset_pon_secsch(&io_err, "pon"), Err(err_code));
        }

        let io_enoent = DlReadbackIo {
            root: dir.to_string_lossy().into_owned(),
            qst: Mutex::new(base_qst),
            snap: Mutex::new(base_snap),
            fail_clear_lan_errno: None,
            fail_clear_pipe_errno: Some(ENOENT),
            fail_reset_secsch_errno: Some(ENOENT),
            fail_set_pipe_errno: None,
            apply_muts: false,
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(clear_wan_dl_pipe(&io_enoent), Ok(()));
        assert_eq!(reset_pon_secsch(&io_enoent, "pon"), Ok(()));

        // apply_enabled_policy_once must fail in SSCH mode (and PLCR->SSCH fallback) with no LAN ports.
        let io_empty_lan = DlReadbackIo {
            root: dir.to_string_lossy().into_owned(),
            qst: Mutex::new(base_qst),
            snap: Mutex::new(base_snap),
            fail_clear_lan_errno: None,
            fail_clear_pipe_errno: None,
            fail_reset_secsch_errno: None,
            fail_set_pipe_errno: Some(EOPNOTSUPP),
            apply_muts: false,
            stderr: Mutex::new(String::new()),
        };
        let doc_ssch = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\toption dl_pipe_mode 'ssch'\n\toption upload '100000'\n\toption download '500000'\n\toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n",
        );
        let outcome_ssch = apply_enabled_policy_once(&io_empty_lan, &doc_ssch, true);
        assert!(!outcome_ssch.ok);
        assert!(io_empty_lan
            .stderr
            .lock()
            .unwrap()
            .contains("no LAN ports available in SSCH mode"));

        let doc_plcr = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\toption dl_pipe_mode 'plcr'\n\toption upload '100000'\n\toption download '500000'\n\toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n",
        );
        io_empty_lan.stderr.lock().unwrap().clear();
        let outcome_fb = apply_enabled_policy_once(&io_empty_lan, &doc_plcr, true);
        assert!(!outcome_fb.ok);
        assert!(io_empty_lan
            .stderr
            .lock()
            .unwrap()
            .contains("no LAN ports available in SSCH mode"));

        // apply_enabled_policy_once must fail when clearing active wan_dl_pipe or resetting active secsch returns EINVAL/EOPNOTSUPP.
        let mut q_with_pipe = base_qst;
        q_with_pipe.shaper_count = 1;
        copy_str_to_buf(&mut q_with_pipe.shapers[0].ifname, "wan_dl");
        q_with_pipe.shapers[0].queue = ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE;
        for err_code in [EINVAL, EOPNOTSUPP] {
            let io_pipe_err = DlReadbackIo {
                root: dir.to_string_lossy().into_owned(),
                qst: Mutex::new(q_with_pipe),
                snap: Mutex::new(base_snap),
                fail_clear_lan_errno: None,
                fail_clear_pipe_errno: Some(err_code),
                fail_reset_secsch_errno: None,
                fail_set_pipe_errno: None,
                apply_muts: false,
                stderr: Mutex::new(String::new()),
            };
            let out = apply_enabled_policy_once(&io_pipe_err, &doc_ssch, true);
            assert!(!out.ok);
            assert!(io_pipe_err
                .stderr
                .lock()
                .unwrap()
                .contains("clear wan_dl_pipe failed"));
        }

        let mut q_with_secsch = base_qst;
        q_with_secsch.sched_count = 1;
        copy_str_to_buf(&mut q_with_secsch.scheds[0].ifname, "pon");
        q_with_secsch.scheds[0].reserved =
            zte_sqm_engine::qos_v6::encode_sched_v6_reserved(0x03, true, 0x0003);
        for err_code in [EINVAL, EOPNOTSUPP] {
            let io_sec_err = DlReadbackIo {
                root: dir.to_string_lossy().into_owned(),
                qst: Mutex::new(q_with_secsch),
                snap: Mutex::new(base_snap),
                fail_clear_lan_errno: None,
                fail_clear_pipe_errno: None,
                fail_reset_secsch_errno: Some(err_code),
                fail_set_pipe_errno: None,
                apply_muts: false,
                stderr: Mutex::new(String::new()),
            };
            let out = apply_enabled_policy_once(&io_sec_err, &doc_plcr, true);
            assert!(!out.ok);
            assert!(io_sec_err
                .stderr
                .lock()
                .unwrap()
                .contains("reset pon secsch"));
        }

        // cmd_stop_policy_locked: succeeds on legacy kernel without wan_dl_pipe/secsch even if clear/reset return EOPNOTSUPP,
        // but fails when an active wan_dl_pipe or secsch returns EINVAL/EOPNOTSUPP.
        let io_stop_legacy = DlReadbackIo {
            root: dir.to_string_lossy().into_owned(),
            qst: Mutex::new(base_qst),
            snap: Mutex::new(base_snap),
            fail_clear_lan_errno: None,
            fail_clear_pipe_errno: Some(EOPNOTSUPP),
            fail_reset_secsch_errno: Some(EOPNOTSUPP),
            fail_set_pipe_errno: None,
            apply_muts: true,
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_stop_policy_locked(&io_stop_legacy), 0);

        for err_code in [EINVAL, EOPNOTSUPP] {
            let io_stop_pipe_fail = DlReadbackIo {
                root: dir.to_string_lossy().into_owned(),
                qst: Mutex::new(q_with_pipe),
                snap: Mutex::new(base_snap),
                fail_clear_lan_errno: None,
                fail_clear_pipe_errno: Some(err_code),
                fail_reset_secsch_errno: None,
                fail_set_pipe_errno: None,
                apply_muts: true,
                stderr: Mutex::new(String::new()),
            };
            assert_eq!(cmd_stop_policy_locked(&io_stop_pipe_fail), 1);
            assert!(io_stop_pipe_fail
                .stderr
                .lock()
                .unwrap()
                .contains("clear wan_dl_pipe failed"));

            let io_stop_sec_fail = DlReadbackIo {
                root: dir.to_string_lossy().into_owned(),
                qst: Mutex::new(q_with_secsch),
                snap: Mutex::new(base_snap),
                fail_clear_lan_errno: None,
                fail_clear_pipe_errno: None,
                fail_reset_secsch_errno: Some(err_code),
                fail_set_pipe_errno: None,
                apply_muts: true,
                stderr: Mutex::new(String::new()),
            };
            assert_eq!(cmd_stop_policy_locked(&io_stop_sec_fail), 1);
            assert!(io_stop_sec_fail
                .stderr
                .lock()
                .unwrap()
                .contains("reset pon secsch"));
        }

        // apply_enabled_policy_once must fail when clearing stale LAN shaper fails with EIO.
        let io_clr = DlReadbackIo {
            root: dir.to_string_lossy().into_owned(),
            qst: Mutex::new(base_qst),
            snap: Mutex::new(base_snap),
            fail_clear_lan_errno: Some(EIO),
            fail_clear_pipe_errno: None,
            fail_reset_secsch_errno: None,
            fail_set_pipe_errno: None,
            apply_muts: false,
            stderr: Mutex::new(String::new()),
        };
        fs::create_dir_all(dir.join("sys/class/net/lan1/brport")).unwrap();
        let doc = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\toption upload '100000'\n\toption download '500000'\n\toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n",
        );
        let outcome = apply_enabled_policy_once(&io_clr, &doc, true);
        assert!(!outcome.ok);
        assert!(io_clr.stderr.lock().unwrap().contains("clear lan shaper"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pr433_pon_secsch_guard_validation_and_procd_notify() {
        struct NotifyAndTraceIo {
            root: String,
            qst: Mutex<zte_npu_qos_status>,
            snap: Mutex<zte_npu_sqm_snap_req>,
            secsch_ops: Mutex<Vec<(String, u32, u8)>>,
            procd_calls: Mutex<Vec<(Vec<String>, String, String)>>,
            stderr: Mutex<String>,
            simulate_live_procd: bool,
        }

        impl CtlIo for NotifyAndTraceIo {
            fn ctl_call(&self, req: c_ulong, arg: *mut c_void, _writable: bool) -> Result<(), i32> {
                if req == ZTE_NPU_CTL_IOC_GET_QOS_STATUS {
                    unsafe { *(arg as *mut zte_npu_qos_status) = *self.qst.lock().unwrap() };
                    return Ok(());
                }
                if req == ZTE_NPU_CTL_IOC_SQM_SNAP {
                    unsafe { *(arg as *mut zte_npu_sqm_snap_req) = *self.snap.lock().unwrap() };
                    return Ok(());
                }
                if req == ZTE_NPU_CTL_IOC_QOS_OP {
                    let base = unsafe { *(arg as *const zte_npu_qos_op_req) };
                    let v6 = ZteNpuQosOpReqV6::from_base(base);
                    if v6.op == ZTE_NPU_QOS_OP_SECSCH_SET {
                        self.secsch_ops.lock().unwrap().push((
                            cstr_from_buf(&v6.ifname).to_string(),
                            v6.cap_raw,
                            v6.strict_mask,
                        ));
                    }
                }
                Ok(())
            }
            fn exec_pipe_stdin(&self, _argv: &[&str], _input: &[u8]) -> Result<(), i32> {
                Ok(())
            }
            fn exec_capture(&self, _argv: &[&str]) -> Result<String, i32> {
                Ok(String::new())
            }
            fn exec_capture_env(&self, argv: &[&str], k: &str, v: &str) -> Result<String, i32> {
                self.procd_calls.lock().unwrap().push((
                    argv.iter().map(|s| (*s).to_string()).collect(),
                    k.to_string(),
                    v.to_string(),
                ));
                Ok(String::new())
            }
            fn path_executable(&self, abs_path: &str) -> bool {
                self.simulate_live_procd && abs_path == "/etc/init.d/sqm-npu"
            }
            fn root_prefix(&self) -> Option<&str> {
                if self.simulate_live_procd {
                    None
                } else {
                    Some(&self.root)
                }
            }
            fn resolve_path(&self, abs_path: &str) -> std::path::PathBuf {
                crate::io_adapter::resolve_rel(Some(&self.root), abs_path)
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

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sqm_pr433_act_{nanos}"));
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        let mut qst = zte_npu_qos_status::default();
        qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;
        let mut snap = zte_npu_sqm_snap_req::default();
        snap.enabled = 1;

        let io = NotifyAndTraceIo {
            root: dir.to_string_lossy().into_owned(),
            qst: Mutex::new(qst),
            snap: Mutex::new(snap),
            secsch_ops: Mutex::new(Vec::new()),
            procd_calls: Mutex::new(Vec::new()),
            stderr: Mutex::new(String::new()),
            simulate_live_procd: false,
        };

        // 1. wan_phys="eth1" with pon_secsch_enable=1 must NOT apply SECSCH_SET to eth1;
        //    instead it resets "pon" secsch cleanly.
        let doc_eth = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             \toption wan_ifname 'eth1'\n\toption upload '100000'\n\toption download '0'\n\
             \toption pon_secsch_enable '1'\n\toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n",
        );
        let out_eth = apply_enabled_policy_once(&io, &doc_eth, true);
        assert!(out_eth.ok, "{}", io.stderr.lock().unwrap());
        let ops = io.secsch_ops.lock().unwrap().clone();
        assert!(
            ops.iter().all(|(ifn, _, _)| ifn == "pon"),
            "must never configure secsch on non-pon WAN: {ops:?}"
        );
        assert_eq!(ops, vec![("pon".to_string(), 0x0000_00ff, 0)]);

        // 2. Pure validation failures abort BEFORE mutating hardware (mutated == false).
        let bad_cases = [
            ("wan_weights", "\toption wan_weights '1 2 3 4 5 6 7 8 9'\n"),
            ("wan_q_caps_pct", "\toption wan_q_caps_pct '20 40 0 0 0 0 80 150'\n"),
            ("pon_wrr_weights", "\toption wan_ifname 'pon'\n\toption pon_secsch_enable '1'\n\toption pon_wrr_weights '1 2 3 4 5 6 7 128'\n"),
            ("pcq_up", "\toption pcq_up_cir_kbps '1000'\n\toption pcq_up_pir_kbps '0'\n"),
            ("pcq_down", "\toption pcq_down_cir_kbps '8000'\n\toption pcq_down_pir_kbps '5000'\n"),
        ];
        for (label, extra) in bad_cases {
            io.stderr.lock().unwrap().clear();
            let doc_bad = UciDoc::parse(&format!(
                "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\toption upload '100000'\n{extra}"
            ));
            let res = apply_enabled_policy_once(&io, &doc_bad, true);
            assert!(!res.ok && !res.mutated, "{label} should fail cleanly without mutating");
        }

        // 3. procd notification fires even on failed apply and on stop when notify_procd=true,
        //    and is suppressed when notify_procd=false (SQM_NPU_FROM_INIT=1).
        let io_live = NotifyAndTraceIo {
            root: dir.to_string_lossy().into_owned(),
            qst: Mutex::new(qst),
            snap: Mutex::new(snap),
            secsch_ops: Mutex::new(Vec::new()),
            procd_calls: Mutex::new(Vec::new()),
            stderr: Mutex::new(String::new()),
            simulate_live_procd: true,
        };
        fs::write(
            dir.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\toption pcq_up_cir_kbps '1000'\n\toption pcq_up_pir_kbps '0'\n",
        )
        .unwrap();
        assert_eq!(cmd_apply_policy(&io_live, true), 1);
        assert_eq!(io_live.procd_calls.lock().unwrap().len(), 1);
        assert_eq!(
            io_live.procd_calls.lock().unwrap()[0],
            (
                vec!["/etc/init.d/sqm-npu".to_string(), "reload".to_string()],
                "SQM_NPU_SKIP_APPLY".to_string(),
                "1".to_string()
            )
        );
        assert_eq!(cmd_apply_policy(&io_live, false), 1);
        assert_eq!(io_live.procd_calls.lock().unwrap().len(), 1);
        let _ = cmd_stop_policy(&io_live, true);
        assert_eq!(io_live.procd_calls.lock().unwrap().len(), 2);
        let _ = cmd_stop_policy(&io_live, false);
        assert_eq!(io_live.procd_calls.lock().unwrap().len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex3_area3_explicit_pppoe_wan_and_preflight_no_teardown() {
        struct TraceIo {
            root: String,
            fail_get_status: bool,
            secsch_ops: Mutex<Vec<(String, u32, u8)>>,
            set_flags_calls: Mutex<u32>,
            stderr: Mutex<String>,
        }

        impl CtlIo for TraceIo {
            fn ctl_call(&self, req: c_ulong, arg: *mut c_void, _writable: bool) -> Result<(), i32> {
                if req == ZTE_NPU_CTL_IOC_GET_QOS_STATUS {
                    if self.fail_get_status {
                        return Err(EIO);
                    }
                    let mut qst = zte_npu_qos_status::default();
                    qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;
                    unsafe { *(arg as *mut zte_npu_qos_status) = qst };
                    return Ok(());
                }
                if req == ZTE_NPU_CTL_IOC_SQM_SNAP {
                    let mut snap = zte_npu_sqm_snap_req::default();
                    snap.enabled = 1;
                    unsafe { *(arg as *mut zte_npu_sqm_snap_req) = snap };
                    return Ok(());
                }
                if req == ZTE_NPU_CTL_IOC_QOS_OP {
                    let base = unsafe { *(arg as *const zte_npu_qos_op_req) };
                    let v6 = ZteNpuQosOpReqV6::from_base(base);
                    if v6.op == ZTE_NPU_QOS_OP_SECSCH_SET {
                        self.secsch_ops.lock().unwrap().push((
                            cstr_from_buf(&v6.ifname).to_string(),
                            v6.cap_raw,
                            v6.strict_mask,
                        ));
                    } else if v6.op == ZTE_NPU_QOS_OP_SET_FLAGS {
                        *self.set_flags_calls.lock().unwrap() += 1;
                    }
                }
                Ok(())
            }
            fn exec_pipe_stdin(&self, _argv: &[&str], _input: &[u8]) -> Result<(), i32> {
                Ok(())
            }
            fn exec_capture(&self, _argv: &[&str]) -> Result<String, i32> {
                Ok(String::new())
            }
            fn exec_capture_env(&self, _argv: &[&str], _k: &str, _v: &str) -> Result<String, i32> {
                Ok(String::new())
            }
            fn path_executable(&self, _abs_path: &str) -> bool {
                false
            }
            fn root_prefix(&self) -> Option<&str> {
                Some(&self.root)
            }
            fn resolve_path(&self, abs_path: &str) -> std::path::PathBuf {
                crate::io_adapter::resolve_rel(Some(&self.root), abs_path)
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

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sqm_codex3_a3_{nanos}"));
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/pon/device")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/eth1/device")).unwrap();
        fs::create_dir_all(dir.join("drivers/zx279133-pon")).unwrap();
        fs::create_dir_all(dir.join("drivers/zx279133-eth")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                dir.join("drivers/zx279133-pon"),
                dir.join("sys/class/net/pon/device/driver"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                dir.join("drivers/zx279133-eth"),
                dir.join("sys/class/net/eth1/device/driver"),
            )
            .unwrap();
        }
        fs::write(
            dir.join("etc/config/firewall"),
            "config zone\n\toption name 'wan'\n\toption network 'wan wan2'\n\toption masq '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\n\
             config interface 'wan2'\n\toption proto 'pppoe'\n\toption device 'eth1.100'\n",
        )
        .unwrap();

        let io = TraceIo {
            root: dir.to_string_lossy().into_owned(),
            fail_get_status: false,
            secsch_ops: Mutex::new(Vec::new()),
            set_flags_calls: Mutex::new(0),
            stderr: Mutex::new(String::new()),
        };

        // 1. Explicit pppoe-wan2 must resolve to eth1 (NOT globally preferred pon) and never set PON SECSCH.
        let doc_wan2 = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             \toption wan_ifname 'pppoe-wan2'\n\toption upload '100000'\n\toption download '0'\n\
             \toption pon_secsch_enable '1'\n\toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n",
        );
        let out_wan2 = apply_enabled_policy_once(&io, &doc_wan2, true);
        assert!(out_wan2.ok, "{}", io.stderr.lock().unwrap());
        assert_eq!(out_wan2.wan_phys, "eth1");
        assert_eq!(
            *io.secsch_ops.lock().unwrap(),
            vec![("pon".to_string(), 0x0000_00ff, 0)]
        );

        // 2. Explicit pppoe-wan on pon.41 resolves to pon and programs custom PON SECSCH.
        io.secsch_ops.lock().unwrap().clear();
        let doc_wan1 = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             \toption wan_ifname 'pppoe-wan'\n\toption upload '100000'\n\toption download '0'\n\
             \toption pon_secsch_enable '1'\n\toption pon_sp_qmask '0x03'\n\
             \toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n",
        );
        let out_wan1 = apply_enabled_policy_once(&io, &doc_wan1, true);
        assert!(out_wan1.ok, "{}", io.stderr.lock().unwrap());
        assert_eq!(out_wan1.wan_phys, "pon");
        assert_ne!(io.secsch_ops.lock().unwrap()[0].1, 0x0000_00ff);

        // 3. Preflight validation failure with failed GET_QOS_STATUS (was_sqm_enabled=false)
        //    must return 1 WITHOUT calling SET_FLAGS / tearing down the active policy.
        let io_fail_status = TraceIo {
            root: dir.to_string_lossy().into_owned(),
            fail_get_status: true,
            secsch_ops: Mutex::new(Vec::new()),
            set_flags_calls: Mutex::new(0),
            stderr: Mutex::new(String::new()),
        };
        fs::write(
            dir.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             \toption pcq_up_cir_kbps '10'\n\toption pcq_up_pir_kbps '30'\n",
        )
        .unwrap();
        assert_eq!(cmd_apply_policy_locked(&io_fail_status), 1);
        assert_eq!(*io_fail_status.set_flags_calls.lock().unwrap(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn domain2_p1_dnsmasq_restart_and_oaf_non_kernel_override_readback() {
        struct DnsAndOafIo {
            root: String,
            simulate_live_dnsmasq: bool,
            dns_calls: Mutex<Vec<Vec<String>>>,
            qst: Mutex<zte_npu_qos_status>,
            snap: Mutex<zte_npu_sqm_snap_req>,
            stderr: Mutex<String>,
        }

        impl CtlIo for DnsAndOafIo {
            fn ctl_call(&self, req: c_ulong, arg: *mut c_void, _writable: bool) -> Result<(), i32> {
                if req == ZTE_NPU_CTL_IOC_GET_QOS_STATUS {
                    unsafe { *(arg as *mut zte_npu_qos_status) = *self.qst.lock().unwrap() };
                    return Ok(());
                }
                if req == ZTE_NPU_CTL_IOC_SQM_SNAP {
                    unsafe { *(arg as *mut zte_npu_sqm_snap_req) = *self.snap.lock().unwrap() };
                    return Ok(());
                }
                if req == ZTE_NPU_CTL_IOC_QOS_OP {
                    let op = unsafe { *(arg as *const zte_npu_qos_op_req) };
                    if op.op == ZTE_NPU_QOS_OP_SET_FLAGS {
                        let mut q = self.qst.lock().unwrap();
                        q.flags = (q.flags & !op.flags_mask) | (op.flags_val & op.flags_mask);
                    }
                }
                Ok(())
            }
            fn exec_pipe_stdin(&self, _argv: &[&str], _input: &[u8]) -> Result<(), i32> {
                Ok(())
            }
            fn exec_capture(&self, argv: &[&str]) -> Result<String, i32> {
                if argv == ["/usr/sbin/dnsmasq", "-v"] {
                    return Ok("Dnsmasq version 2.90 nftset".to_string());
                }
                self.dns_calls
                    .lock()
                    .unwrap()
                    .push(argv.iter().map(|s| (*s).to_string()).collect());
                Ok(String::new())
            }
            fn exec_capture_env(&self, _argv: &[&str], _k: &str, _v: &str) -> Result<String, i32> {
                Ok(String::new())
            }
            fn path_executable(&self, abs_path: &str) -> bool {
                self.simulate_live_dnsmasq
                    && matches!(abs_path, "/etc/init.d/dnsmasq" | "/usr/sbin/dnsmasq")
            }
            fn root_prefix(&self) -> Option<&str> {
                if self.simulate_live_dnsmasq {
                    None
                } else {
                    Some(&self.root)
                }
            }
            fn resolve_path(&self, abs_path: &str) -> std::path::PathBuf {
                crate::io_adapter::resolve_rel(Some(&self.root), abs_path)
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

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sqm_d2_p1_{nanos}"));
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("usr/share/sqm-npu")).unwrap();

        // 1. sync_dnsmasq_sets restarts dnsmasq on create, modify, and delete (no-op when unchanged)
        let dns_io = DnsAndOafIo {
            root: dir.to_string_lossy().into_owned(),
            simulate_live_dnsmasq: true,
            dns_calls: Mutex::new(Vec::new()),
            qst: Mutex::new(zte_npu_qos_status::default()),
            snap: Mutex::new(zte_npu_sqm_snap_req::default()),
            stderr: Mutex::new(String::new()),
        };
        sync_dnsmasq_sets(&dns_io, true, Some("nftset=/a.test/4#inet#zte_sqm#zte_app_block4\n"));
        sync_dnsmasq_sets(&dns_io, true, Some("nftset=/a.test/4#inet#zte_sqm#zte_app_block4\n")); // unchanged
        sync_dnsmasq_sets(&dns_io, true, Some("nftset=/b.test/4#inet#zte_sqm#zte_app_block4\n")); // modified
        sync_dnsmasq_sets(&dns_io, false, None); // deleted
        let calls = dns_io.dns_calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                vec!["/etc/init.d/dnsmasq".to_string(), "restart".to_string()],
                vec!["/etc/init.d/dnsmasq".to_string(), "restart".to_string()],
                vec!["/etc/init.d/dnsmasq".to_string(), "restart".to_string()],
            ]
        );

        // 2. Non-kernel DNS/nft app block override must NOT trip kernel OAF readback failure
        let mut db = crate::oaf::ZoafDb::new();
        db.upsert_app(5018, 4, false, "Video");
        db.add_domain("video.example.cn", 5, 4, 5018, false);
        db.add_sig("v5018", 17, 0, 0, 1935, 1936, "", "", "", 5, 4, 5018, false);
        fs::write(dir.join("usr/share/sqm-npu/oaf.db"), db.encode_v2()).unwrap();
        let doc = UciDoc::parse(
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             \toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n\
             \toption upload '100000'\n\toption download '0'\n\
             config app_rule 'r_blk'\n\toption enabled '1'\n\toption app_id '5018'\n\toption action 'block'\n",
        );
        fs::write(
            dir.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'smart'\n\
             \toption enable_oaf_sigs '0'\n\toption enable_custom_oaf '0'\n\
             \toption upload '100000'\n\toption download '0'\n\
             config app_rule 'r_blk'\n\toption enabled '1'\n\toption app_id '5018'\n\toption action 'block'\n",
        )
        .unwrap();
        let mut qst = zte_npu_qos_status::default();
        qst.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;
        let mut snap = zte_npu_sqm_snap_req::default();
        snap.enabled = 1; // domain_rules = 0, sig_rules = 0
        let oaf_io = DnsAndOafIo {
            root: dir.to_string_lossy().into_owned(),
            simulate_live_dnsmasq: false,
            dns_calls: Mutex::new(Vec::new()),
            qst: Mutex::new(qst),
            snap: Mutex::new(snap),
            stderr: Mutex::new(String::new()),
        };
        assert_eq!(cmd_oaf_reload_locked(&oaf_io), 0, "{}", oaf_io.stderr.lock().unwrap());
        let outcome = apply_enabled_policy_once(&oaf_io, &doc, true);
        assert!(outcome.ok, "{}", oaf_io.stderr.lock().unwrap());
        assert_eq!(
            oaf_io.qst.lock().unwrap().flags & ZTE_NPU_QOS_F_QUEUE_SPLIT,
            0,
            "DNS/nft-only block override must not set kernel queue_split"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
