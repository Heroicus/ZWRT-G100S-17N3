// SPDX-License-Identifier: GPL-2.0-only
//! System general settings, CPUFreq scaling (1200 MHz ceiling), scheduled reboot cron,
//! process/log/package inspection, native UCI backup status, Tx ledger, and power actions.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use super::super::shared::{
    extract_json_bool_flex, extract_json_string_list, extract_json_u64_flex,
    find_live_uci_section_ref, is_live_openwrt_for_tx, is_live_openwrt_sysroot, is_safe_uci_value,
    read_sys_str, run_uci_cmd, spawn_detached_shell_cmd, uci_add_list, uci_add_section,
    uci_commit_and_reload, uci_delete_quiet, uci_set,
};
use crate::crypto::{bytes_to_hex, sha256};
use crate::domains_net::{
    build_read_receipt, build_write_receipt, load_tsv_map, parse_uci_file, save_tsv_map,
    write_board_header,
};
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::sys::write_file_atomic;
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};
use crate::wan_mode::{net_tx_status, NET_TX_TIMEOUT_SECS};

/// Strict RFC 1123 hostname validation (forbids `_`, leading/trailing `-`, empty labels).
fn is_valid_rfc1123_hostname(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 63 {
        return false;
    }
    for label in t.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    true
}

fn parse_meminfo_map(sysroot: Option<&Path>) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/meminfo")) {
        for line in raw.lines() {
            if let Some((k, rest)) = line.split_once(':') {
                if let Some(num) = rest.split_ascii_whitespace().next().and_then(|s| s.parse().ok()) {
                    map.insert(k.trim().to_string(), num);
                }
            }
        }
    }
    map
}

const CPUFREQ_SAFE_MAX_KHZ: u64 = 1_200_000;
const CPUFREQ_ALLOWED_GOVERNORS: [&str; 6] = [
    "performance",
    "schedutil",
    "ondemand",
    "powersave",
    "conservative",
    "userspace",
];

#[derive(Clone, Debug)]
struct CpufreqSnapshot {
    governor: String,
    cur_freq_khz: Option<u64>,
    min_freq_khz: Option<u64>,
    max_freq_khz: Option<u64>,
    safe_max_khz: u64,
    available_governors: Vec<String>,
    available_freqs_khz: Vec<u64>,
    saved_governor: String,
    saved_min_khz: Option<u64>,
    saved_max_khz: Option<u64>,
}

fn read_cpufreq_sysfs(sysroot: Option<&Path>, leaf: &str) -> Option<String> {
    let p_cpu0 = resolve_in_sysroot(
        sysroot,
        &format!("/sys/devices/system/cpu/cpu0/cpufreq/{leaf}"),
    );
    if let Some(v) = read_sys_str(&p_cpu0) {
        return Some(v);
    }
    let p_pol0 = resolve_in_sysroot(
        sysroot,
        &format!("/sys/devices/system/cpu/cpufreq/policy0/{leaf}"),
    );
    read_sys_str(&p_pol0)
}

fn read_cpufreq_snapshot(sysroot: Option<&Path>) -> CpufreqSnapshot {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/cpufreq"));
    let sec = uci
        .iter()
        .find(|s| s.stype == "cpufreq" || s.stype == "settings")
        .or_else(|| uci.first());
    let saved_governor = sec
        .and_then(|s| s.opt("governor"))
        .unwrap_or("")
        .trim()
        .to_string();
    let saved_min_khz = sec
        .and_then(|s| s.opt("minfreq"))
        .and_then(|v| v.trim().parse::<u64>().ok());
    let saved_max_khz = sec
        .and_then(|s| s.opt("maxfreq"))
        .and_then(|v| v.trim().parse::<u64>().ok());

    let governor = read_cpufreq_sysfs(sysroot, "scaling_governor")
        .filter(|s| !s.is_empty())
        .or_else(|| (!saved_governor.is_empty()).then_some(saved_governor.clone()))
        .unwrap_or_else(|| "performance".to_string());
    let cur_freq_khz =
        read_cpufreq_sysfs(sysroot, "scaling_cur_freq").and_then(|v| v.parse::<u64>().ok());
    let min_freq_khz = read_cpufreq_sysfs(sysroot, "scaling_min_freq")
        .and_then(|v| v.parse::<u64>().ok())
        .or(saved_min_khz);
    let max_freq_khz = read_cpufreq_sysfs(sysroot, "scaling_max_freq")
        .and_then(|v| v.parse::<u64>().ok())
        .or(saved_max_khz);

    let mut available_governors: Vec<String> = Vec::new();
    if let Some(raw) = read_cpufreq_sysfs(sysroot, "scaling_available_governors") {
        for tok in raw.split_ascii_whitespace() {
            if CPUFREQ_ALLOWED_GOVERNORS.contains(&tok)
                && !available_governors.iter().any(|g| g == tok)
            {
                available_governors.push(tok.to_string());
            }
        }
    }

    let mut available_freqs_khz: Vec<u64> = Vec::new();
    if let Some(raw) = read_cpufreq_sysfs(sysroot, "scaling_available_frequencies") {
        for tok in raw.split_ascii_whitespace() {
            if let Ok(khz) = tok.parse::<u64>() {
                if khz > 0 && khz <= CPUFREQ_SAFE_MAX_KHZ {
                    available_freqs_khz.push(khz);
                }
            }
        }
        available_freqs_khz.sort_unstable();
        available_freqs_khz.dedup();
    }

    CpufreqSnapshot {
        governor,
        cur_freq_khz,
        min_freq_khz,
        max_freq_khz,
        safe_max_khz: CPUFREQ_SAFE_MAX_KHZ,
        available_governors,
        available_freqs_khz,
        saved_governor,
        saved_min_khz,
        saved_max_khz,
    }
}

fn write_cpufreq_json(w: &mut JsonWriter, cf: &CpufreqSnapshot) {
    w.begin_obj();
    w.kv_str("governor", &cf.governor);
    match cf.cur_freq_khz {
        Some(v) => w.kv_u64("cur_freq_khz", v),
        None => w.kv_null("cur_freq_khz"),
    }
    match cf.min_freq_khz {
        Some(v) => w.kv_u64("min_freq_khz", v),
        None => w.kv_null("min_freq_khz"),
    }
    match cf.max_freq_khz {
        Some(v) => w.kv_u64("max_freq_khz", v),
        None => w.kv_null("max_freq_khz"),
    }
    w.kv_u64("safe_max_khz", cf.safe_max_khz);
    w.key_arr("available_governors");
    for g in &cf.available_governors {
        w.val_str(g);
    }
    w.end_arr();
    w.key_arr("available_freqs_khz");
    for &f in &cf.available_freqs_khz {
        w.val_u64(f);
    }
    w.end_arr();
    w.kv_str("saved_governor", &cf.saved_governor);
    match cf.saved_min_khz {
        Some(v) => w.kv_u64("saved_min_khz", v),
        None => w.kv_null("saved_min_khz"),
    }
    match cf.saved_max_khz {
        Some(v) => w.kv_u64("saved_max_khz", v),
        None => w.kv_null("saved_max_khz"),
    }
    w.end_obj();
}

/// Format UNIX epoch seconds as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) without external crates.
fn format_utc_iso8601(epoch_sec: u64) -> String {
    let days = (epoch_sec / 86_400) as i64;
    let secs_of_day = epoch_sec % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Redact secret values (`password=`, `passwd=`, `secret`, `token=`, `feat_password=`,
/// `--authkey`, `tskey-`) in syslog/dmesg lines before serving them over HTTP.
pub(super) fn redact_log_line(line: &str) -> String {
    let mut out = line.to_string();
    let kv_keys = [
        "feat_password=",
        "password=",
        "passwd=",
        "token=",
        "secret=",
        "secret:",
        "--authkey=",
    ];
    for key in kv_keys {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let lower = out.to_ascii_lowercase();
            let Some(rel_pos) = lower[search_from..].find(key) else {
                break;
            };
            let pos = search_from + rel_pos;
            let ws_len = if key == "secret:" {
                out[pos + key.len()..]
                    .bytes()
                    .take_while(|&b| b == b' ' || b == b'\t')
                    .count()
            } else {
                0
            };
            let val_start = pos + key.len() + ws_len;
            let rest = &out[val_start..];
            if rest.starts_with("[REDACTED]") {
                search_from = val_start + "[REDACTED]".len();
                continue;
            }
            let val_end = if let Some(after_q) = rest.strip_prefix('"') {
                after_q.find('"').map(|i| val_start + 1 + i + 1).unwrap_or(out.len())
            } else if let Some(after_q) = rest.strip_prefix('\'') {
                after_q.find('\'').map(|i| val_start + 1 + i + 1).unwrap_or(out.len())
            } else {
                rest.find(|c: char| c.is_ascii_whitespace() || matches!(c, '&' | ',' | ';' | '"' | '\''))
                    .map(|i| val_start + i)
                    .unwrap_or(out.len())
            };
            let repl = "[REDACTED]";
            out.replace_range(val_start..val_end, repl);
            search_from = val_start + repl.len();
        }
    }
    // `--authkey <value>` (space-separated)
    let mut search_from = 0usize;
    while search_from < out.len() {
        let lower = out.to_ascii_lowercase();
        let Some(rel_pos) = lower[search_from..].find("--authkey ") else {
            break;
        };
        let pos = search_from + rel_pos;
        let val_start = pos + "--authkey ".len();
        let trimmed_skip = out[val_start..]
            .bytes()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let vs = val_start + trimmed_skip;
        if out[vs..].starts_with("[REDACTED]") {
            search_from = vs + "[REDACTED]".len();
            continue;
        }
        let ve = out[vs..]
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '"' | '\''))
            .map(|i| vs + i)
            .unwrap_or(out.len());
        let repl = "--authkey [REDACTED]";
        out.replace_range(pos..ve, repl);
        search_from = pos + repl.len();
    }
    // `tskey-...` tokens anywhere on the line
    let mut search_from = 0usize;
    while search_from < out.len() {
        let lower = out.to_ascii_lowercase();
        let Some(rel_pos) = lower[search_from..].find("tskey-") else {
            break;
        };
        let pos = search_from + rel_pos;
        if out[pos..].starts_with("tskey-[REDACTED]") {
            search_from = pos + "tskey-[REDACTED]".len();
            continue;
        }
        let ve = out[pos..]
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&'))
            .map(|i| pos + i)
            .unwrap_or(out.len());
        let repl = "tskey-[REDACTED]";
        out.replace_range(pos..ve, repl);
        search_from = pos + repl.len();
    }
    out
}

pub fn handle_system_general_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let sys_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/system"));
    let sys_sec = sys_uci.iter().find(|s| s.stype == "system");
    let ntp_sec = sys_uci
        .iter()
        .find(|s| s.stype == "timeserver" && (s.name == "ntp" || s.name.is_empty()))
        .or_else(|| sys_uci.iter().find(|s| s.stype == "timeserver"));
    let ntp_enabled = ntp_sec.map(|s| s.opt_bool("enabled", true)).unwrap_or(false);
    let mut ntp_servers: Vec<String> = Vec::new();
    if let Some(ns) = ntp_sec {
        if let Some(list) = ns.lists.get("server") {
            ntp_servers = list.iter().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect();
        } else if let Some(single) = ns.opt("server") {
            ntp_servers = single
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|v| !v.is_empty())
                .map(|v| v.to_string())
                .collect();
        }
    }
    let current_time_utc = format_utc_iso8601(realtime_sec());
    let uptime_raw = read_sys_str(&resolve_in_sysroot(sysroot, "/proc/uptime")).unwrap_or_default();
    let uptime_sec = uptime_raw
        .split_ascii_whitespace()
        .next()
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let loadavg = read_sys_str(&resolve_in_sysroot(sysroot, "/proc/loadavg")).unwrap_or_default();
    let mem = parse_meminfo_map(sysroot);
    let cpufreq = read_cpufreq_snapshot(sysroot);
    let cur_khz = cpufreq.cur_freq_khz;
    let temp_mc = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/class/thermal/thermal_zone0/temp",
    ))
    .and_then(|v| v.parse::<i64>().ok());

    let receipt = build_read_receipt(
        board,
        !sys_uci.is_empty() || !mem.is_empty(),
        HwProgrammed::NotApplicable,
        "system hostname, timezone, NTP, uptime, memory, thermal & 1200 MHz CPU OPP ceiling",
    );

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("hostname", sys_sec.and_then(|s| s.opt("hostname")).unwrap_or("FerroOS"));
    w.kv_str("timezone", sys_sec.and_then(|s| s.opt("timezone")).unwrap_or("CST-8"));
    w.kv_str("zonename", sys_sec.and_then(|s| s.opt("zonename")).unwrap_or("Asia/Shanghai"));
    w.kv_str("current_time_utc", &current_time_utc);
    w.kv_bool("ntp_enabled", ntp_enabled);
    w.key_arr("ntp_servers");
    for srv in &ntp_servers {
        w.val_str(srv);
    }
    w.end_arr();
    w.kv_u64("uptime_sec", uptime_sec);
    w.kv_str("loadavg", &loadavg);
    w.kv_u64("mem_total_kib", *mem.get("MemTotal").unwrap_or(&0));
    w.kv_u64("mem_available_kib", *mem.get("MemAvailable").unwrap_or(&0));
    w.kv_u64("cpu_opp_max_mhz", 1200);
    match cur_khz {
        Some(k) => w.kv_u64("cpu_cur_mhz", k / 1000),
        None => w.kv_null("cpu_cur_mhz"),
    }
    w.key("cpufreq");
    write_cpufreq_json(&mut w, &cpufreq);
    match temp_mc {
        Some(t) => w.kv_i64("soc_temp_millic", t),
        None => w.kv_null("soc_temp_millic"),
    }
    w.kv_bool("heyang_nand_read_only_guard", board.nand_read_only_guard);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn handle_system_set_cpufreq(
    body: &str,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let governor = extract_json_string(body, "governor")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if !CPUFREQ_ALLOWED_GOVERNORS.contains(&governor.as_str()) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "governor must be one of performance, schedutil, ondemand, powersave, conservative, userspace",
            request_id,
        );
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    let current = if live {
        Some(read_cpufreq_snapshot(None))
    } else {
        None
    };

    if let Some(ref cur) = current {
        if !cur.available_governors.is_empty()
            && !cur.available_governors.iter().any(|g| g == &governor)
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!(
                    "governor '{governor}' is not supported by kernel (available: {})",
                    cur.available_governors.join(", ")
                ),
                request_id,
            );
        }
    }

    let min_khz = extract_json_u64_flex(body, "min_freq_khz")
        .or_else(|| current.as_ref().and_then(|c| c.min_freq_khz))
        .unwrap_or(500_000);
    let max_khz = extract_json_u64_flex(body, "max_freq_khz")
        .or_else(|| current.as_ref().and_then(|c| c.max_freq_khz))
        .unwrap_or(CPUFREQ_SAFE_MAX_KHZ);

    if min_khz == 0 || max_khz == 0 {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "min_freq_khz and max_freq_khz must be positive integers",
            request_id,
        );
    }
    if min_khz > CPUFREQ_SAFE_MAX_KHZ || max_khz > CPUFREQ_SAFE_MAX_KHZ {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "frequency exceeds 1200 MHz (1200000 kHz) hardware OPP safety ceiling",
            request_id,
        );
    }
    if min_khz > max_khz {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "min_freq_khz must be less than or equal to max_freq_khz",
            request_id,
        );
    }
    if let Some(ref cur) = current {
        if !cur.available_freqs_khz.is_empty() {
            if !cur.available_freqs_khz.contains(&min_khz) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("min_freq_khz {min_khz} is not an available kernel frequency step"),
                    request_id,
                );
            }
            if !cur.available_freqs_khz.contains(&max_khz) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("max_freq_khz {max_khz} is not an available kernel frequency step"),
                    request_id,
                );
            }
        }
    }

    let after = if live {
        let apply = (|| -> Result<(), String> {
            let sec_ref = find_live_uci_section_ref("cpufreq", "cpufreq", |_| true)
                .or_else(|| find_live_uci_section_ref("cpufreq", "settings", |_| true))
                .or_else(|| {
                    let secs = parse_uci_file(Path::new("/etc/config/cpufreq"));
                    secs.first().map(|s| {
                        if !s.name.is_empty() && !s.name.starts_with('@') {
                            format!("cpufreq.{}", s.name)
                        } else {
                            format!("cpufreq.@{}[0]", s.stype)
                        }
                    })
                })
                .map(Ok)
                .unwrap_or_else(|| uci_add_section("cpufreq", "cpufreq"))?;

            uci_set(&format!("{sec_ref}.governor"), &governor)?;
            uci_set(&format!("{sec_ref}.minfreq"), &min_khz.to_string())?;
            uci_set(&format!("{sec_ref}.maxfreq"), &max_khz.to_string())?;
            uci_set(&format!("{sec_ref}.zwrt_gov_migrated"), "1")?;
            uci_set(&format!("{sec_ref}.zwrt_maxfreq_migrated"), "1")?;
            if governor == "userspace" {
                uci_set(&format!("{sec_ref}.speed"), &max_khz.to_string())?;
            }
            run_uci_cmd(&["commit", "cpufreq"])?;

            if Path::new("/etc/init.d/cpufreq").exists() {
                let _ = crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/cpufreq",
                    &["enable"],
                    4000,
                );
                let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/cpufreq",
                    &["restart"],
                    4000,
                )?;
                if code != 0 {
                    let msg = stderr.trim();
                    return Err(if msg.is_empty() {
                        format!("/etc/init.d/cpufreq restart exited with code {code}")
                    } else {
                        format!("/etc/init.d/cpufreq restart failed: {msg}")
                    });
                }
            }
            crate::live_hw::invalidate_all_live_caches();
            Ok(())
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        read_cpufreq_snapshot(None)
    } else {
        let path = tx_state_dir.join("cpufreq.tsv");
        let mut map = load_tsv_map(&path);
        map.insert("governor".to_string(), governor.clone());
        map.insert("minfreq".to_string(), min_khz.to_string());
        map.insert("maxfreq".to_string(), max_khz.to_string());
        map.insert("zwrt_gov_migrated".to_string(), "1".to_string());
        map.insert("zwrt_maxfreq_migrated".to_string(), "1".to_string());
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        CpufreqSnapshot {
            governor: governor.clone(),
            cur_freq_khz: Some(max_khz),
            min_freq_khz: Some(min_khz),
            max_freq_khz: Some(max_khz),
            safe_max_khz: CPUFREQ_SAFE_MAX_KHZ,
            available_governors: vec![
                "userspace".to_string(),
                "performance".to_string(),
                "schedutil".to_string(),
            ],
            available_freqs_khz: vec![500_000, 688_128, 900_000, 1_000_000, 1_100_000, 1_200_000],
            saved_governor: governor,
            saved_min_khz: Some(min_khz),
            saved_max_khz: Some(max_khz),
        }
    };

    let receipt = build_write_receipt(
        board,
        if live {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "CPU governor and 1200 MHz OPP ceiling policy applied",
    );
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("cpufreq");
    write_cpufreq_json(&mut w, &after);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_general_post(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if extract_json_string(body, "action").as_deref() == Some("set_cpufreq") {
        return handle_system_set_cpufreq(body, tx_state_dir, board, request_id);
    }
    let hostname = extract_json_string(body, "hostname");
    let timezone = extract_json_string(body, "timezone");
    let zonename = extract_json_string(body, "zonename");
    let ntp_enabled = extract_json_bool_flex(body, "ntp_enabled");
    let ntp_servers = extract_json_string_list(body, "ntp_servers").or_else(|| {
        extract_json_string(body, "ntp_servers").map(|s| {
            s.split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .map(|t| t.to_string())
                .collect()
        })
    });

    if let Some(ref h) = hostname {
        if !is_valid_rfc1123_hostname(h) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "无效的主机名（须符合 RFC 1123，仅支持字母、数字、连字符和点号，禁用下划线 _）",
                request_id,
            );
        }
    }
    if let Some(ref tz) = timezone {
        let t = tz.trim();
        if !t.is_empty() && !is_safe_uci_value(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid timezone format",
                request_id,
            );
        }
    }
    if let Some(ref zn) = zonename {
        let t = zn.trim();
        if !t.is_empty() && !is_safe_uci_value(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid zonename format",
                request_id,
            );
        }
    }
    if let Some(ref servers) = ntp_servers {
        if servers.len() > 8 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "NTP 服务器数量不能超过 8 个",
                request_id,
            );
        }
        for srv in servers {
            let t = srv.trim();
            if t.is_empty() || !is_safe_uci_value(t) || t.contains(char::is_whitespace) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("invalid NTP server address: {t}"),
                    request_id,
                );
            }
        }
    }

    let live = is_live_openwrt_for_tx(tx_state_dir);
    if live {
        let sec_ref = find_live_uci_section_ref("system", "system", |_| true)
            .unwrap_or_else(|| "system.@system[0]".to_string());
        let apply = (|| -> Result<(), String> {
            if let Some(ref h) = hostname {
                let clean = h.trim();
                uci_set(&format!("{sec_ref}.hostname"), clean)?;
                let _ = fs::write("/proc/sys/kernel/hostname", clean);
            }
            if let Some(ref tz) = timezone {
                if !tz.trim().is_empty() {
                    uci_set(&format!("{sec_ref}.timezone"), tz.trim())?;
                }
            }
            if let Some(ref zn) = zonename {
                if !zn.trim().is_empty() {
                    uci_set(&format!("{sec_ref}.zonename"), zn.trim())?;
                }
            }
            let touch_ntp = ntp_enabled.is_some() || ntp_servers.is_some();
            if touch_ntp {
                let ntp_ref = find_live_uci_section_ref("system", "timeserver", |s| s.name == "ntp")
                    .or_else(|| find_live_uci_section_ref("system", "timeserver", |_| true))
                    .map(Ok)
                    .unwrap_or_else(|| uci_set("system.ntp", "timeserver").map(|_| "system.ntp".to_string()))?;
                if let Some(en) = ntp_enabled {
                    uci_set(&format!("{ntp_ref}.enabled"), if en { "1" } else { "0" })?;
                }
                if let Some(ref servers) = ntp_servers {
                    uci_delete_quiet(&format!("{ntp_ref}.server"));
                    for srv in servers {
                        uci_add_list(&format!("{ntp_ref}.server"), srv.trim())?;
                    }
                }
            }
            if touch_ntp && Path::new("/etc/init.d/sysntpd").exists() {
                uci_commit_and_reload(
                    "system",
                    &[
                        ("/etc/init.d/system", &["reload"]),
                        ("/etc/init.d/sysntpd", &["restart"]),
                    ],
                )
            } else {
                uci_commit_and_reload("system", &[("/etc/init.d/system", &["reload"])])
            }
        })();
        if let Err(e) = apply {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    } else {
        let path = tx_state_dir.join("system_general.tsv");
        let mut map = load_tsv_map(&path);
        if let Some(v) = hostname {
            map.insert("hostname".to_string(), v);
        }
        if let Some(v) = timezone {
            map.insert("timezone".to_string(), v);
        }
        if let Some(v) = zonename {
            map.insert("zonename".to_string(), v);
        }
        if let Some(en) = ntp_enabled {
            map.insert("ntp_enabled".to_string(), if en { "1" } else { "0" }.to_string());
        }
        if let Some(servers) = ntp_servers {
            map.insert("ntp_servers".to_string(), servers.join(","));
        }
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        "system general settings updated",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn read_crontab_strict(path: &Path) -> Result<(String, bool), String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok((s, true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), false)),
        Err(e) => Err(format!("failed to read crontab {}: {e}", path.display())),
    }
}

/// Strip ONLY FerroOS-managed auto-reboot cron entries (marked with `# ferro-auto-reboot`
/// / `# ferro-scheduled-reboot` or legacy `# FerroOS 定时重启` header + following reboot command),
/// strictly preserving every other user cron job.
fn strip_managed_reboot_cron_lines(existing: &str) -> Vec<String> {
    let mut kept = Vec::new();
    let mut drop_next_legacy_reboot = false;
    for raw_line in existing.lines() {
        let t = raw_line.trim();
        let lower = t.to_ascii_lowercase();
        if t == "# FerroOS 定时重启" || lower == "# ferro-auto-reboot" || lower == "# ferro-scheduled-reboot" {
            drop_next_legacy_reboot = true;
            continue;
        }
        if lower.contains("# ferro-auto-reboot") || lower.contains("# ferro-scheduled-reboot") {
            drop_next_legacy_reboot = false;
            continue;
        }
        if drop_next_legacy_reboot {
            drop_next_legacy_reboot = false;
            if t.contains("/sbin/reboot") && t.contains("touch /etc/banner") {
                continue;
            }
        }
        kept.push(raw_line.to_string());
    }
    kept
}

pub fn handle_system_cron_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");
    let (content, exists) = match read_crontab_strict(&cron_path) {
        Ok(pair) => pair,
        Err(e) => {
            return HttpResponse::error_json(500, "IO_ERROR", &e, "cron-get");
        }
    };
    let receipt = build_read_receipt(
        board,
        exists,
        HwProgrammed::NotApplicable,
        "root crontab read from /etc/crontabs/root",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("content", &content);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_cron_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_default();
    let raw_content = extract_json_string(body, "content");
    let reboot_mode_opt = extract_json_string(body, "reboot_mode")
        .or_else(|| {
            if matches!(action.as_str(), "set_reboot" | "scheduled_reboot") {
                extract_json_string(body, "mode")
            } else {
                None
            }
        });

    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");

    if matches!(action.as_str(), "set_reboot" | "scheduled_reboot")
        || (raw_content.is_none() && reboot_mode_opt.is_some())
    {
        let (existing, _) = match read_crontab_strict(&cron_path) {
            Ok(pair) => pair,
            Err(e) => {
                return HttpResponse::error_json(500, "IO_ERROR", &e, request_id);
            }
        };
        let mode = reboot_mode_opt
            .unwrap_or_else(|| "off".to_string())
            .trim()
            .to_ascii_lowercase();
        let mut lines = strip_managed_reboot_cron_lines(&existing);
        match mode.as_str() {
            "off" | "disabled" | "none" | "" => {}
            "daily" | "weekly" => {
                let hour = extract_json_u64_flex(body, "hour").unwrap_or(4);
                let minute = extract_json_u64_flex(body, "minute").unwrap_or(0);
                if hour > 23 || minute > 59 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "定时重启时间无效（hour 需在 0..=23，minute 需在 0..=59）",
                        request_id,
                    );
                }
                let dow_field = if mode == "weekly" {
                    let dow = extract_json_u64_flex(body, "dow")
                        .or_else(|| extract_json_u64_flex(body, "weekday"))
                        .unwrap_or(0);
                    if dow > 7 {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "定时重启星期无效（dow 需在 0..=7）",
                            request_id,
                        );
                    }
                    dow.to_string()
                } else {
                    "*".to_string()
                };
                lines.push(format!(
                    "{minute} {hour} * * {dow_field} sleep 70 && touch /etc/banner && /sbin/reboot # ferro-auto-reboot"
                ));
            }
            _ => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "reboot_mode 仅支持 off、daily 或 weekly",
                    request_id,
                );
            }
        }
        let mut final_content = lines.join("\n");
        if !final_content.is_empty() && !final_content.ends_with('\n') {
            final_content.push('\n');
        }
        if let Some(p) = cron_path.parent() {
            let _ = fs::create_dir_all(p);
        }
        if let Err(e) = write_file_atomic(&cron_path, &final_content) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let _ = fs::set_permissions(&cron_path, fs::Permissions::from_mode(0o600));
        if is_live_openwrt_sysroot(sysroot) && Path::new("/etc/init.d/cron").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/cron", &["reload"], 5000);
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            format!("scheduled reboot updated ({mode}); existing user cron entries preserved"),
        );
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("saved", true);
        w.kv_str("reboot_mode", &mode);
        w.kv_str("content", &final_content);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let Some(content) = raw_content else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing crontab content", request_id);
    };
    if content.contains('\0') || content.len() > 16 * 1024 {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid crontab content", request_id);
    }
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.split_ascii_whitespace().count() < 6 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "malformed cron entry (expected 5 schedule fields + command)",
                request_id,
            );
        }
    }
    if let Some(p) = cron_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Err(e) = write_file_atomic(&cron_path, &content) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }
    let _ = fs::set_permissions(&cron_path, fs::Permissions::from_mode(0o600));
    if is_live_openwrt_sysroot(sysroot) && Path::new("/etc/init.d/cron").exists() {
        let _ = crate::live_hw::run_cmd_capture_timeout("/etc/init.d/cron", &["reload"], 5000);
    }
    let receipt = build_write_receipt(board, HwProgrammed::NotApplicable, "root crontab written atomically");
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_processes(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let proc_dir = resolve_in_sysroot(sysroot, "/proc");
    let mut procs = Vec::new();
    if let Ok(rd) = fs::read_dir(&proc_dir) {
        for ent in rd.flatten() {
            let Some(name) = ent.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            let Ok(pid) = name.parse::<u64>() else {
                continue;
            };
            if let Ok(status) = fs::read_to_string(ent.path().join("status")) {
                let mut pname = String::new();
                let mut state = String::new();
                let mut rss_kib = 0u64;
                for line in status.lines() {
                    if let Some(v) = line.strip_prefix("Name:") {
                        pname = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("State:") {
                        state = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("VmRSS:") {
                        rss_kib = v
                            .split_ascii_whitespace()
                            .next()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                    }
                }
                procs.push((pid, pname, state, rss_kib));
                if procs.len() >= 256 {
                    break;
                }
            }
        }
    }
    procs.sort_by_key(|p| p.0);
    let receipt = build_read_receipt(
        board,
        !procs.is_empty(),
        HwProgrammed::NotApplicable,
        "bounded /proc/<pid>/status snapshot (cap 256)",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("processes");
    for (pid, name, state, rss) in &procs {
        w.begin_obj();
        w.kv_u64("pid", *pid);
        w.kv_str("name", name);
        w.kv_str("state", state);
        w.kv_u64("rss_kib", *rss);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_logs(
    sysroot: Option<&Path>,
    is_dmesg: bool,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut raw = String::new();
    let mut found = false;

    if is_live_openwrt_sysroot(sysroot) {
        let cmd_res = if is_dmesg {
            crate::live_hw::run_cmd_capture_timeout("dmesg", &[], 3000)
        } else {
            crate::live_hw::run_cmd_capture_timeout("logread", &["-l", "200"], 3000)
        };
        if let Ok((0, out, _)) = cmd_res {
            if !out.trim().is_empty() {
                raw = out;
                found = true;
            }
        }
    }

    if !found {
        let candidates: &[&str] = if is_dmesg {
            &["/var/log/dmesg", "/tmp/dmesg.log"]
        } else {
            &["/var/log/messages", "/tmp/log/messages", "/tmp/messages"]
        };
        for rel in candidates {
            let p = resolve_in_sysroot(sysroot, rel);
            if let Ok(s) = fs::read_to_string(&p) {
                raw = s;
                found = true;
                break;
            }
        }
    }
    let lines: Vec<&str> = raw.lines().collect();
    let tail_start = lines.len().saturating_sub(200);
    let receipt = build_read_receipt(
        board,
        found,
        HwProgrammed::NotApplicable,
        if is_dmesg { "kernel dmesg ring tail" } else { "syslog ring tail" },
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("lines");
    for l in &lines[tail_start..] {
        w.val_str(&redact_log_line(l));
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_packages(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let db_path = resolve_in_sysroot(sysroot, "/lib/apk/db/installed");
    let raw = fs::read_to_string(&db_path).unwrap_or_default();
    let mut pkgs = Vec::new();
    let mut cur_name = String::new();
    let mut cur_ver = String::new();
    let mut cur_desc = String::new();
    for line in raw.lines() {
        if line.is_empty() {
            if !cur_name.is_empty() {
                pkgs.push((cur_name.clone(), cur_ver.clone(), cur_desc.clone()));
                cur_name.clear();
                cur_ver.clear();
                cur_desc.clear();
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("P:") {
            cur_name = v.to_string();
        } else if let Some(v) = line.strip_prefix("V:") {
            cur_ver = v.to_string();
        } else if let Some(v) = line.strip_prefix("T:") {
            cur_desc = v.to_string();
        }
    }
    if !cur_name.is_empty() {
        pkgs.push((cur_name, cur_ver, cur_desc));
    }

    let repos_dir = resolve_in_sysroot(sysroot, "/etc/apk/repositories.d");
    let mut repos = Vec::new();
    if let Ok(rd) = fs::read_dir(&repos_dir) {
        for ent in rd.flatten() {
            if let Ok(txt) = fs::read_to_string(ent.path()) {
                for l in txt.lines() {
                    let t = l.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        repos.push(t.to_string());
                    }
                }
            }
        }
    }

    let receipt = build_read_receipt(
        board,
        db_path.exists() || !repos.is_empty(),
        HwProgrammed::NotApplicable,
        "OpenWrt 25.12 APK package & repository inventory",
    );
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("package_manager", "apk");
    w.key_arr("packages");
    for (n, v, d) in pkgs.iter().take(256) {
        w.begin_obj();
        w.kv_str("name", n);
        w.kv_str("version", v);
        w.kv_str("description", d);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("repositories");
    for r in &repos {
        w.val_str(r);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

const UCI_SENSITIVE_KEYS: &[&str] = &[
    "key",
    "password",
    "passwd",
    "secret",
    "psk",
    "sae_password",
    "loid_password",
    "cluster_key",
    "privkey",
    "private_key",
    "preshared_key",
    "token",
    "auth_pass",
    "passphrase",
];

fn is_sensitive_uci_key(key: &str) -> bool {
    let k = key.trim_matches(|c| c == '\'' || c == '"');
    UCI_SENSITIVE_KEYS
        .iter()
        .any(|&s| k.eq_ignore_ascii_case(s))
}

fn redact_uci_line(line: &str) -> String {
    let clean = line.trim_end_matches('\r');
    let indent_len = clean
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let indent = &clean[..indent_len];
    let rest = &clean[indent_len..];
    let (directive, after_dir) = if let Some(r) = rest
        .strip_prefix("option ")
        .or_else(|| rest.strip_prefix("option\t"))
    {
        ("option", r)
    } else if let Some(r) = rest
        .strip_prefix("list ")
        .or_else(|| rest.strip_prefix("list\t"))
    {
        ("list", r)
    } else {
        return clean.to_string();
    };
    let after_ws = after_dir.trim_start_matches([' ', '\t']);
    let key_end = after_ws
        .find(|c: char| c == ' ' || c == '\t')
        .unwrap_or(after_ws.len());
    let key = &after_ws[..key_end];
    if key.is_empty() || !is_sensitive_uci_key(key) {
        return clean.to_string();
    }
    if after_ws[key_end..].trim().is_empty() {
        return clean.to_string();
    }
    format!("{indent}{directive} {key} '***REDACTED***'")
}

fn redact_uci_content(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        out.push_str(&redact_uci_line(line));
        out.push('\n');
    }
    out
}

fn should_skip_uci_entry(name: &str, path: &Path) -> bool {
    if name.is_empty()
        || name.starts_with('.')
        || name.ends_with(".bak")
        || name.ends_with(".tmp")
        || name.ends_with('~')
    {
        return true;
    }
    path.is_dir()
}

struct NativeUciSnapshot {
    packages: Vec<(String, u64)>,
    failed_packages: Vec<String>,
    uci_snapshot: String,
    uci_sha256: String,
}

fn read_native_uci_snapshot(sysroot: Option<&Path>) -> NativeUciSnapshot {
    let cfg_dir = resolve_in_sysroot(sysroot, "/etc/config");
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let mut failed_packages = Vec::new();
    if cfg_dir.exists() {
        match fs::read_dir(&cfg_dir) {
            Ok(rd) => {
                for ent_res in rd {
                    let ent = match ent_res {
                        Ok(e) => e,
                        Err(_) => {
                            if !failed_packages.iter().any(|p| p == "/etc/config") {
                                failed_packages.push("/etc/config".to_string());
                            }
                            continue;
                        }
                    };
                    let Ok(name) = ent.file_name().into_string() else {
                        continue;
                    };
                    let path = ent.path();
                    if should_skip_uci_entry(&name, &path) {
                        continue;
                    }
                    entries.push((name, path));
                }
            }
            Err(_) => {
                failed_packages.push("/etc/config".to_string());
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut packages = Vec::with_capacity(entries.len());
    let mut uci_snapshot = String::new();
    for (name, path) in entries {
        match fs::read_to_string(&path) {
            Ok(raw) => {
                let size_bytes = raw.len() as u64;
                let redacted = redact_uci_content(&raw);
                if !uci_snapshot.is_empty() {
                    uci_snapshot.push('\n');
                }
                uci_snapshot.push_str("# === /etc/config/");
                uci_snapshot.push_str(&name);
                uci_snapshot.push_str(" ===\n");
                uci_snapshot.push_str(&redacted);
                packages.push((name, size_bytes));
            }
            Err(_) => {
                failed_packages.push(name);
            }
        }
    }
    let uci_sha256 = bytes_to_hex(&sha256(uci_snapshot.as_bytes()));
    NativeUciSnapshot {
        packages,
        failed_packages,
        uci_snapshot,
        uci_sha256,
    }
}

pub fn handle_system_backup_status(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let snap = read_native_uci_snapshot(sysroot);
    let has_source = !snap.packages.is_empty();
    let summary = if !snap.failed_packages.is_empty() {
        format!(
            "partial native /etc/config UCI snapshot ({} readable, {} unreadable: {})",
            snap.packages.len(),
            snap.failed_packages.len(),
            snap.failed_packages.join(", ")
        )
    } else if has_source {
        format!(
            "native /etc/config UCI snapshot ({} packages, secrets redacted in memory)",
            snap.packages.len()
        )
    } else {
        "no readable OpenWrt /etc/config UCI packages found".to_string()
    };
    let mut receipt = build_read_receipt(board, has_source, HwProgrammed::NotApplicable, summary);
    if !snap.failed_packages.is_empty() {
        receipt.health = HealthStatus::Degraded;
    }

    let mut w = JsonWriter::with_capacity(snap.uci_snapshot.len() + 768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("config_source", "native_uci");
    w.kv_str("backup_format", "openwrt_tar_gz");
    w.kv_bool("secrets_redacted", true);
    w.kv_u64("package_count", snap.packages.len() as u64);
    w.key_arr("packages");
    for (name, size_bytes) in &snap.packages {
        w.begin_obj();
        w.kv_str("name", name);
        w.kv_u64("size_bytes", *size_bytes);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("failed_packages");
    for name in &snap.failed_packages {
        w.val_str(name);
    }
    w.end_arr();
    w.kv_str("uci_sha256", &snap.uci_sha256);
    w.kv_str("uci_snapshot", &snap.uci_snapshot);
    w.kv_str("archive_endpoint", "/api/system/backup/archive");
    w.kv_str("restore_endpoint", "/api/system/backup/restore");
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_tx_ledger(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let snap = read_native_uci_snapshot(sysroot);
    let pending = net_tx_status(sysroot);
    let current_phase = pending
        .as_ref()
        .map(|p| p.phase.as_str())
        .unwrap_or("idle");
    let has_source = !snap.packages.is_empty() || pending.is_some();
    let summary = if !snap.failed_packages.is_empty() {
        format!(
            "partial native /etc/config UCI baseline ({} unreadable: {})",
            snap.failed_packages.len(),
            snap.failed_packages.join(", ")
        )
    } else if let Some(ref pt) = pending {
        format!(
            "native /etc/config UCI baseline with active ferro-net-tx '{}' ({}s remaining)",
            pt.tx_id, pt.remaining_sec
        )
    } else if !snap.packages.is_empty() {
        format!(
            "native /etc/config UCI baseline ({} packages, no active network rollback tx)",
            snap.packages.len()
        )
    } else {
        "no readable /etc/config UCI baseline or active network rollback tx".to_string()
    };
    let mut receipt = build_read_receipt(board, has_source, HwProgrammed::NotApplicable, summary);
    if !snap.failed_packages.is_empty() {
        receipt.health = HealthStatus::Degraded;
    }

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("config_source", "native_uci");
    w.kv_u64("package_count", snap.packages.len() as u64);
    w.kv_str("live_config_sha256", &snap.uci_sha256);
    w.kv_str("current_phase", current_phase);
    if let Some(ref pt) = pending {
        w.key_obj("pending_tx");
        w.kv_str("tx_id", &pt.tx_id);
        w.kv_str("phase", &pt.phase);
        w.kv_u64("deadline_sec", pt.deadline_sec);
        w.kv_u64("remaining_sec", pt.remaining_sec);
        w.kv_u64("rollback_timeout_s", NET_TX_TIMEOUT_SECS);
        if let Some(ref detail) = pt.detail {
            w.kv_str("detail", detail);
        } else {
            w.kv_null("detail");
        }
        w.end_obj();
    } else {
        w.kv_null("pending_tx");
    }
    w.key_arr("entries");
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub(super) fn power_action_shell_cmd(kind: &str, board: &BoardCapabilities) -> Option<&'static str> {
    match kind {
        "reboot" => Some("sleep 2 && /sbin/reboot"),
        "factory-reset" if !board.nand_read_only_guard => {
            Some("sleep 2 && /sbin/firstboot -y && /sbin/reboot")
        }
        _ => None,
    }
}

pub fn handle_system_power_action(
    kind: &str,
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if kind == "factory-reset" {
        if board.nand_read_only_guard {
            return HttpResponse::error_json_reason(
                409,
                "HEYANG_FLASH_READ_ONLY",
                "G100P-17N3-256M Heyang NAND partitions are permanently read-only guarded",
                request_id,
                "heyang_nand_read_only",
            );
        }
        let phrase = extract_json_string(body, "confirm_phrase").unwrap_or_default();
        if phrase != "FACTORY-RESET" && phrase != "RESET" {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "factory-reset requires confirm_phrase=\"FACTORY-RESET\" or \"RESET\"",
                request_id,
            );
        }
    } else if extract_json_bool_flex(body, "confirm") != Some(true) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "reboot requires confirm=true",
            request_id,
        );
    }

    let live_router = !cfg!(test)
        && cfg!(target_os = "linux")
        && Path::new("/etc/openwrt_release").exists();
    if live_router {
        if let Some(shell_cmd) = power_action_shell_cmd(kind, board) {
            if let Err(e) = spawn_detached_shell_cmd(shell_cmd) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
    }

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: live_router && power_action_shell_cmd(kind, board).is_some(),
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Accepted,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: if board.nand_read_only_guard && kind == "factory-reset" {
            SupportLevel::Experimental
        } else {
            board.board_maturity
        },
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!("system {kind} request validated and scheduled"),
    };
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", kind);
    w.kv_bool("scheduled", true);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(202, w.into_string())
}
