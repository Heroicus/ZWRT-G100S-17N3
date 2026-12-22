// SPDX-License-Identifier: GPL-2.0-only
//! Dial parameter validation, log redaction, firewall zone binding, redial execution, and dial logs.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use zte_npu_ctl::npu_ctl::LinuxNpuCtl;
use zte_npu_ctl::wan_ports::{
    flush_wan_binding, resolve_wan_binding_with_sid, FlushConvergenceState, RealTopologyFs,
    WanBindingResolveError, WanLineIdentity,
};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::http::{HttpRequest, HttpResponse};
use crate::receipt::HwProgrammed;
use crate::snapshot::BoardCapabilities;

use super::super::shared::{
    build_read_receipt, build_write_receipt, canonical_uci_ref, is_live_openwrt_host,
    is_valid_uci_section, is_valid_uci_value, parse_uci_file, run_uci, spawn_detached,
    write_board_header,
};
use super::ubus::{fetch_live_ubus_interface_status, UbusIfaceStatus};

pub(super) fn is_valid_ip_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
}

pub(super) fn is_valid_pppd_options(s: &str) -> bool {
    is_valid_uci_value(s)
        && !s
            .bytes()
            .any(|b| matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'<' | b'>'))
}

pub(super) fn is_valid_keepalive(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return true;
    }
    let toks: Vec<&str> = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .collect();
    if !(1..=2).contains(&toks.len()) {
        return false;
    }
    toks.iter().all(|t| t.parse::<u32>().is_ok())
}

fn redact_dial_log_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let has_sensitive = lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("auth_key");
    if !has_sensitive {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut first = true;
    let mut redact_next = false;
    for tok in line.split_ascii_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        if redact_next {
            out.push_str("[REDACTED]");
            redact_next = false;
            continue;
        }
        let tl = tok.to_ascii_lowercase();
        if let Some(eq_idx) = tok.find('=') {
            let k = &tl[..eq_idx];
            if k.contains("password") || k.contains("passwd") || k.contains("secret") {
                out.push_str(&tok[..=eq_idx]);
                out.push_str("[REDACTED]");
                continue;
            }
        }
        if let Some(colon_idx) = tok.find(':') {
            let k = &tl[..colon_idx];
            if (k.contains("password") || k.contains("passwd") || k.contains("secret"))
                && colon_idx + 1 < tok.len()
            {
                out.push_str(&tok[..=colon_idx]);
                out.push_str("[REDACTED]");
                continue;
            }
        }
        let stripped = tl.trim_matches(|c: char| matches!(c, '"' | '\'' | ':' | ',' | ';'));
        if matches!(stripped, "password" | "passwd" | "secret") {
            out.push_str(tok);
            redact_next = true;
            continue;
        }
        out.push_str(tok);
    }
    out
}

/// Bind `iface_name` to `target_zone` (or remove from all zones when `target_zone` is `None` / empty)
/// in live `/etc/config/firewall`, commit, and reload firewall.
pub(super) fn apply_live_firewall_zone_binding(iface_name: &str, target_zone: Option<&str>) -> Result<bool, String> {
    let fw_uci = parse_uci_file(Path::new("/etc/config/firewall"));
    let mut changed = false;
    for (idx, sec) in fw_uci.iter().enumerate() {
        if sec.stype != "zone" {
            continue;
        }
        let zname = sec.opt("name").unwrap_or(&sec.name);
        let zref = canonical_uci_ref(&fw_uci, idx);
        let has_in_list = sec
            .lists
            .get("network")
            .map(|l| l.iter().any(|n| n == iface_name))
            .unwrap_or(false);
        let has_in_opt = sec
            .opt("network")
            .map(|o| o.split_ascii_whitespace().any(|n| n == iface_name))
            .unwrap_or(false);

        if Some(zname) == target_zone {
            if !has_in_list && !has_in_opt {
                if let Some(opt_val) = sec.opt("network") {
                    // Convert option network to list entries so add_list works cleanly
                    let mut items: Vec<String> = opt_val
                        .split_ascii_whitespace()
                        .map(|s| s.to_string())
                        .collect();
                    items.push(iface_name.to_string());
                    run_uci(&["delete", &format!("firewall.{zref}.network")])?;
                    for item in &items {
                        run_uci(&["add_list", &format!("firewall.{zref}.network={item}")])?;
                    }
                } else {
                    run_uci(&["add_list", &format!("firewall.{zref}.network={iface_name}")])?;
                }
                changed = true;
            }
        } else if has_in_list || has_in_opt {
            if has_in_list {
                run_uci(&["del_list", &format!("firewall.{zref}.network={iface_name}")])?;
            }
            if has_in_opt {
                if let Some(opt_val) = sec.opt("network") {
                    let remaining: Vec<&str> = opt_val
                        .split_ascii_whitespace()
                        .filter(|&n| n != iface_name)
                        .collect();
                    run_uci(&["delete", &format!("firewall.{zref}.network")])?;
                    for item in remaining {
                        run_uci(&[
                            "add_list",
                            &format!("firewall.{zref}.network={item}"),
                        ])?;
                    }
                }
            }
            changed = true;
        }
    }
    if changed {
        run_uci(&["commit", "firewall"])?;
        spawn_detached("/etc/init.d/firewall", &["reload"]);
    }
    Ok(changed)
}

/// Execute real synchronous WAN redial sequence:
/// `ubus down` -> wait for netifd/pppd release (~800ms..1.2s) -> Patch 749 NPU flowtable flush -> `ubus up`.
/// Never swallows errors and never forks live `ubus` when `sysroot.is_some()` or outside OpenWrt.
pub(crate) fn execute_wan_redial(
    name: &str,
    opt_sid: Option<u16>,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    action: &str,
    request_id: &str,
) -> HttpResponse {
    if !is_valid_uci_section(name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "missing or invalid interface name",
            request_id,
        );
    }
    if opt_sid == Some(0xffff) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "pppoe_sid 0xffff is forbidden by Patch 749",
            request_id,
        );
    }

    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
    let mut steps: Vec<&'static str> = Vec::with_capacity(4);
    let mut wait_ms: u64 = 0;
    let flush_convergence: String;
    let mut flush_wanid_mask: u32 = 0;
    let mut flush_matched: u32 = 0;
    let mut flush_flushed: u32 = 0;
    let mut flush_ifindex: u32 = 0;
    let mut flush_vlan_id: u16 = 0;
    let mut flush_pppoe_sid: u16 = opt_sid.unwrap_or(0);
    let mut flush_hw_prog = HwProgrammed::NotApplicable;
    let mut post_status: Option<UbusIfaceStatus> = None;

    if live {
        let obj = format!("network.interface.{name}");

        // Step 1: Tear down interface via netifd (`ubus call network.interface.<name> down`)
        match crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj, "down"], 5000) {
            Ok((0, _, _)) => steps.push("ubus_down"),
            Ok((code, _, stderr)) => {
                let err = stderr.trim();
                return HttpResponse::error_json(
                    502,
                    "REDIAL_DOWN_FAILED",
                    &if err.is_empty() {
                        format!("ubus call {obj} down exited {code}")
                    } else {
                        format!("ubus call {obj} down failed (exit {code}): {err}")
                    },
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    502,
                    "REDIAL_DOWN_FAILED",
                    &format!("ubus down failed: {e}"),
                    request_id,
                );
            }
        }

        // Step 2: Wait for pppd/netifd teardown (poll ubus status up to 1200ms + min 600ms PADT settle)
        let wait_start = monotonic_ms();
        let mut saw_down = false;
        while monotonic_ms().saturating_sub(wait_start) < 1200 {
            if let Some(st) = fetch_live_ubus_interface_status(name) {
                if !st.up && !st.pending {
                    saw_down = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(120));
        }
        let elapsed = monotonic_ms().saturating_sub(wait_start);
        if saw_down && elapsed < 600 {
            thread::sleep(Duration::from_millis(600 - elapsed));
        } else if !saw_down && elapsed < 800 {
            thread::sleep(Duration::from_millis(800 - elapsed));
        }
        wait_ms = monotonic_ms().saturating_sub(wait_start);
        steps.push("wait_release");

        // Step 3: Patch 749 NPU hardware flowtable flush for this WAN binding
        let fs_ops = RealTopologyFs::new();
        match resolve_wan_binding_with_sid(&fs_ops, name, opt_sid) {
            Ok(binding) => {
                flush_ifindex = binding.ifindex;
                flush_vlan_id = binding.vlan_id;
                flush_pppoe_sid = binding.pppoe_sid;
                let mut identity = WanLineIdentity {
                    logical_wan_id: name.to_string(),
                    board_id: board.board_id.clone(),
                    lower_device: name.to_string(),
                    lower_ifindex: binding.ifindex,
                    vlan_id: binding.vlan_id,
                    pppoe_session_id: binding.pppoe_sid,
                    connection_generation: 1,
                    routing_table: 100,
                    policy_generation: 1,
                    observed_wanid_mask: 0,
                };
                let ctl = LinuxNpuCtl::new();
                match flush_wan_binding(&mut identity, &ctl, true) {
                    Ok(outcome) => {
                        flush_convergence = outcome.convergence.as_str().to_string();
                        flush_wanid_mask = outcome.wanid_mask;
                        flush_matched = outcome.matched;
                        flush_flushed = outcome.flushed;
                        flush_hw_prog = match outcome.convergence {
                            FlushConvergenceState::NoActiveFlows
                            | FlushConvergenceState::FlushedResyncPending => HwProgrammed::True,
                            FlushConvergenceState::PartialFlushDegraded { .. } => {
                                HwProgrammed::False
                            }
                            FlushConvergenceState::UnsupportedByKernel
                            | FlushConvergenceState::AmbiguousBindingSkipped
                            | FlushConvergenceState::Failed { .. } => HwProgrammed::Unknown,
                        };
                    }
                    Err(_) => {
                        flush_convergence = "failed".to_string();
                        flush_hw_prog = HwProgrammed::Unknown;
                    }
                }
            }
            Err(WanBindingResolveError::AmbiguousSharedBindingNeedsSid { .. }) => {
                flush_convergence = "ambiguous_binding_skipped".to_string();
                flush_hw_prog = HwProgrammed::Unknown;
            }
            Err(_) => {
                flush_convergence = "skipped_no_binding".to_string();
                flush_hw_prog = HwProgrammed::NotApplicable;
            }
        }
        steps.push("npu_flush");

        // Step 4: Bring interface back up via netifd (`ubus call network.interface.<name> up`)
        match crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj, "up"], 5000) {
            Ok((0, _, _)) => steps.push("ubus_up"),
            Ok((code, _, stderr)) => {
                let err = stderr.trim();
                return HttpResponse::error_json(
                    502,
                    "REDIAL_UP_FAILED",
                    &if err.is_empty() {
                        format!("ubus call {obj} up exited {code}")
                    } else {
                        format!("ubus call {obj} up failed (exit {code}): {err}")
                    },
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    502,
                    "REDIAL_UP_FAILED",
                    &format!("ubus up failed: {e}"),
                    request_id,
                );
            }
        }

        // Step 5: Invalidate network caches and observe post-trigger netifd status
        crate::live_hw::invalidate_live_caches_for_pkg("network");
        thread::sleep(Duration::from_millis(150));
        post_status = fetch_live_ubus_interface_status(name);
    } else {
        steps.push("staged_offline");
        if let Some(root) = sysroot {
            let fs_ops = RealTopologyFs::with_root(root.to_path_buf());
            match resolve_wan_binding_with_sid(&fs_ops, name, opt_sid) {
                Ok(b) => {
                    flush_ifindex = b.ifindex;
                    flush_vlan_id = b.vlan_id;
                    flush_pppoe_sid = b.pppoe_sid;
                    flush_convergence = "staged_offline".to_string();
                }
                Err(WanBindingResolveError::AmbiguousSharedBindingNeedsSid { .. }) => {
                    flush_convergence = "ambiguous_binding_skipped".to_string();
                }
                Err(_) => {
                    flush_convergence = "skipped_no_binding".to_string();
                }
            }
        } else {
            flush_convergence = "staged_offline".to_string();
        }
    }

    let receipt = build_write_receipt(
        board,
        flush_hw_prog,
        if live {
            format!(
                "interface '{name}' {action} completed (ubus down -> wait {wait_ms}ms -> flush {flush_convergence} -> ubus up)"
            )
        } else {
            format!("interface '{name}' {action} staged (offline test host)")
        },
    );

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("redial_ok", true);
    w.kv_bool("redialed", live);
    w.kv_bool("applied_live", live);
    w.kv_str("logical_wan", name);
    w.kv_str("logical_wan_id", name);
    w.kv_str("name", name);
    w.kv_str("action", action);
    w.kv_u64("wait_ms", wait_ms);
    w.key_arr("steps");
    for s in &steps {
        w.val_str(s);
    }
    w.end_arr();
    w.kv_bool("up", post_status.as_ref().map(|s| s.up).unwrap_or(false));
    w.kv_bool(
        "pending",
        post_status.as_ref().map(|s| s.pending).unwrap_or(live),
    );
    w.key_arr("errors");
    if let Some(ref st) = post_status {
        for err in &st.errors {
            w.begin_obj();
            w.kv_str("subsystem", &err.subsystem);
            w.kv_str("code", &err.code);
            w.end_obj();
        }
    }
    w.end_arr();
    w.key_obj("flush");
    w.kv_str("convergence", &flush_convergence);
    w.kv_u64("wanid_mask", flush_wanid_mask as u64);
    w.kv_u64("matched", flush_matched as u64);
    w.kv_u64("flushed", flush_flushed as u64);
    w.kv_u64("ifindex", flush_ifindex as u64);
    w.kv_u64("vlan_id", flush_vlan_id as u64);
    w.kv_u64("pppoe_sid", flush_pppoe_sid as u64);
    w.end_obj();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Token-boundary match so `?interface=wan` matches `'wan'` / `pppoe-wan` / `wan:` without matching `wan2` or `wan6`.
fn log_line_matches_iface(lc_line: &str, iface_lc: &str) -> bool {
    let bytes = lc_line.as_bytes();
    let needle = iface_lc.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0usize;
    while let Some(rel) = lc_line[start..].find(iface_lc) {
        let pos = start + rel;
        let end = pos + needle.len();
        let prev_ok = pos == 0 || !is_ident(bytes[pos - 1]);
        let next_ok = end == bytes.len() || !is_ident(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// `GET /api/wan/dial-log` — return filtered, credential-redacted PPPoE/netifd/DHCP dial log lines.
pub fn handle_wan_dial_log(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let limit = req
        .query_param("lines")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(80)
        .clamp(1, 200);
    let iface_filter = req
        .query_param("interface")
        .or_else(|| req.query_param("name"))
        .filter(|s| is_valid_uci_section(s))
        .map(|s| s.to_ascii_lowercase());

    let raw_log = if let Some(root) = sysroot {
        let cand1 = root.join("var/log/messages");
        let cand2 = root.join("tmp/logread.txt");
        fs::read_to_string(&cand1)
            .or_else(|_| fs::read_to_string(&cand2))
            .unwrap_or_default()
    } else {
        let bin = if Path::new("/sbin/logread").exists() {
            "/sbin/logread"
        } else {
            "logread"
        };
        crate::live_hw::run_cmd_capture_timeout(bin, &["-l", "400"], 3000)
            .ok()
            .filter(|(code, _, _)| *code == 0)
            .map(|(_, stdout, _)| stdout)
            .unwrap_or_default()
    };

    let mut matched: Vec<String> = Vec::new();
    for line in raw_log.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lc = trimmed.to_ascii_lowercase();
        let is_dial = lc.contains("pppd")
            || lc.contains("pppoe")
            || lc.contains("netifd")
            || lc.contains("lcp")
            || lc.contains("pap ")
            || lc.contains("pap:")
            || lc.contains("chap")
            || lc.contains("padi")
            || lc.contains("pado")
            || lc.contains("padr")
            || lc.contains("pads")
            || lc.contains("padt")
            || lc.contains("udhcpc")
            || lc.contains("odhcp6c");
        if !is_dial {
            continue;
        }
        if let Some(ref iface) = iface_filter {
            if !log_line_matches_iface(&lc, iface.as_str()) {
                continue;
            }
        }
        matched.push(redact_dial_log_line(trimmed));
    }

    if matched.len() > limit {
        let start = matched.len() - limit;
        matched.drain(..start);
    }
    let joined = matched.join("\n");
    let receipt = build_read_receipt(
        board,
        !raw_log.is_empty(),
        HwProgrammed::NotApplicable,
        format!(
            "collected {} redacted WAN dial log lines{}",
            matched.len(),
            iface_filter
                .as_deref()
                .map(|i| format!(" (interface={i})"))
                .unwrap_or_default()
        ),
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("interface", iface_filter.as_deref().unwrap_or(""));
    w.kv_u64("count", matched.len() as u64);
    w.key_arr("lines");
    for line in &matched {
        w.val_str(line);
    }
    w.end_arr();
    w.kv_str("log", &joined);
    w.kv_str("output", &joined);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
