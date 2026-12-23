// SPDX-License-Identifier: GPL-2.0-only
//! Shared helpers, UCI runners, input validators, detached command spawning,
//! and test utilities for `domains_ops` submodules.

#[cfg(test)]
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::domains_net::{parse_uci_file, UciSection};
use crate::snapshot::resolve_in_sysroot;

pub(super) use crate::infra::json::{extract_json_bool_flex, extract_json_u64_flex};
pub(super) use crate::infra::sys::{
    is_live_openwrt_sysroot, is_valid_mac_colon as is_valid_mac, read_sys_str,
    run_uci as run_uci_cmd, spawn_detached_shell_cmd,
};

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use crate::http::{HttpRequest, HttpResponse};

static TASK_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_task_id(prefix: &str) -> String {
    let n = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{n:06x}")
}

// ----------------------------------------------------------------------------
// Live OpenWrt UCI & Service Execution Helpers (strictly gated off in tests & sysroot mode)
// ----------------------------------------------------------------------------

/// Live-hardware gate for handlers whose signature receives `tx_state_dir` rather than `sysroot`.
pub(super) fn is_live_openwrt_for_tx(tx_state_dir: &Path) -> bool {
    !cfg!(test)
        && crate::live_hw::is_live_openwrt(tx_state_dir)
        && Path::new("/etc/config").is_dir()
}

fn sanitize_uci_val(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.len() > 256 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control character or excessive length in UCI value");
    }
    Ok(s.to_string())
}

pub(super) fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn is_valid_zone_policy(s: &str) -> bool {
    matches!(s, "ACCEPT" | "REJECT" | "DROP")
}

pub(super) fn is_valid_host_or_ip(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/')
        })
}

pub(super) fn cidr_prefix_to_netmask(prefix: u32) -> Option<String> {
    if prefix > 32 {
        return None;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        (!0u32).checked_shl(32 - prefix).unwrap_or(0)
    };
    Some(format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xff,
        (mask >> 16) & 0xff,
        (mask >> 8) & 0xff,
        mask & 0xff
    ))
}

/// Extract a JSON array of strings (`"servers":["223.5.5.5","119.29.29.29"]`) or comma-separated string.
/// Preserves `None` when the key is explicitly `null` so callers (e.g. DNS `servers`) never clear config.
pub(super) fn extract_json_string_list(body: &str, key: &str) -> Option<Vec<String>> {
    if crate::infra::json::extract_json_value_raw(body, key)? == "null" {
        return None;
    }
    crate::infra::json::extract_json_string_array(body, key)
}

/// Locate a real UCI section selector (`<pkg>.<name>` for named sections, or
/// `<pkg>.@<stype>[<0-based-idx>]` for anonymous sections) inside `/etc/config/<pkg>`.
pub(super) fn find_live_uci_section_ref<F>(pkg: &str, stype: &str, predicate: F) -> Option<String>
where
    F: Fn(&UciSection) -> bool,
{
    let path = Path::new("/etc/config").join(pkg);
    let sections = parse_uci_file(&path);
    let mut type_idx: usize = 0;
    for sec in &sections {
        if sec.stype != stype {
            continue;
        }
        if predicate(sec) {
            if !sec.name.is_empty() && !sec.name.starts_with('@') {
                return Some(format!("{pkg}.{}", sec.name));
            }
            return Some(format!("{pkg}.@{stype}[{type_idx}]"));
        }
        type_idx += 1;
    }
    None
}

pub(super) fn uci_set(key: &str, val: &str) -> Result<(), String> {
    let clean = sanitize_uci_val(val)?;
    let arg = format!("{key}={clean}");
    run_uci_cmd(&["set", &arg]).map(|_| ())
}

pub(super) fn uci_add_list(key: &str, val: &str) -> Result<(), String> {
    let clean = sanitize_uci_val(val)?;
    let arg = format!("{key}={clean}");
    run_uci_cmd(&["add_list", &arg]).map(|_| ())
}

pub(super) fn uci_delete_quiet(key: &str) {
    let _ = crate::infra::sys::run_uci_quiet(&["delete", key]);
}

pub(crate) fn uci_revert_quiet(pkg: &str) {
    let _ = crate::infra::sys::run_uci_quiet(&["revert", pkg]);
}

/// Commit a UCI package and run each reload command sequentially with a 10s wall-clock cap,
/// surfacing non-zero exit codes / stderr instead of swallowing reload failures.
/// Missing init scripts are skipped gracefully for minimal/test sysroots.
pub(crate) fn uci_commit_and_reload(pkg: &str, reloads: &[(&str, &[&str])]) -> Result<(), String> {
    run_uci_cmd(&["commit", pkg])?;
    for (prog, args) in reloads {
        if !Path::new(prog).exists() {
            continue;
        }
        let (code, _stdout, stderr) = crate::live_hw::run_cmd_capture_timeout(prog, args, 10_000)?;
        if code != 0 {
            let err = stderr.trim();
            return Err(if err.is_empty() {
                format!("{prog} {} exited {code}", args.join(" "))
            } else {
                format!("{prog} {} exited {code}: {err}", args.join(" "))
            });
        }
    }
    Ok(())
}

pub(super) fn uci_add_section(pkg: &str, stype: &str) -> Result<String, String> {
    let cfg_id = run_uci_cmd(&["add", pkg, stype])?;
    if cfg_id.is_empty() {
        return Err(format!("uci add {pkg} {stype} returned empty section id"));
    }
    Ok(format!("{pkg}.{cfg_id}"))
}

pub(super) fn is_safe_uci_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.bytes().any(|b| {
            b < 0x20 || b == 0x7f || matches!(b, b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&')
        })
}

pub(super) fn read_ttyd_uci_enabled(sysroot: Option<&Path>) -> Option<bool> {
    let ttyd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ttyd"));
    let sec = ttyd_uci.iter().find(|s| s.stype == "ttyd")?;
    if sec.opt("enable").is_some() {
        Some(sec.opt_bool("enable", true))
    } else if sec.opt("enabled").is_some() {
        Some(sec.opt_bool("enabled", true))
    } else {
        // OpenWrt ttyd.init: `config_get_bool enable "$1" enable 1`
        Some(true)
    }
}

#[cfg(test)]
pub(super) fn tmp_dir(tag: &str) -> PathBuf {
    let p = PathBuf::from(format!("/tmp/fa4_ops_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[cfg(test)]
pub(super) fn make_post(path: &str, body: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".to_string(),
        target: path.to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: BTreeMap::new(),
        body: body.as_bytes().to_vec(),
    }
}

#[cfg(test)]
pub(super) fn resp_body(r: &HttpResponse) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_validate_inputs_parse_string_lists_and_convert_cidr() {
        assert_eq!(
            extract_json_string_list(r#"{"servers":["223.5.5.5","119.29.29.29"]}"#, "servers"),
            Some(vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()])
        );
        assert_eq!(
            extract_json_string_list(r#"{"servers":"223.5.5.5, 1.1.1.1"}"#, "servers"),
            Some(vec!["223.5.5.5".to_string(), "1.1.1.1".to_string()])
        );
        assert_eq!(extract_json_string_list(r#"{"servers":null}"#, "servers"), None);
        assert_eq!(
            extract_json_string_list(r#"{"servers":[]}"#, "servers"),
            Some(vec![])
        );
        assert_eq!(cidr_prefix_to_netmask(24).as_deref(), Some("255.255.255.0"));
        assert_eq!(cidr_prefix_to_netmask(16).as_deref(), Some("255.255.0.0"));
        assert_eq!(cidr_prefix_to_netmask(32).as_deref(), Some("255.255.255.255"));
        assert_eq!(cidr_prefix_to_netmask(33), None);

        assert!(is_valid_mac("AA:bb:cc:11:22:33"));
        assert!(!is_valid_mac("AA:bb:cc:11:22"));
        assert!(!is_valid_mac("zz:bb:cc:11:22:33"));
        assert!(is_valid_host_or_ip("223.5.5.5"));
        assert!(is_valid_host_or_ip("nas.home.lan"));
        assert!(!is_valid_host_or_ip("-c 1 127.0.0.1"));
        assert!(!is_valid_host_or_ip("127.0.0.1;rm -rf /"));
    }

    #[test]
    fn run_cmd_capture_timeout_strips_ld_preload_from_child_env() {
        let (code, stdout, _) = crate::live_hw::run_cmd_capture_timeout(
            "sh",
            &["-c", "printf '%s' \"${LD_PRELOAD:-UNSET}\""],
            2000,
        )
        .expect("sh should run");
        assert_eq!(code, 0);
        assert_eq!(stdout, "UNSET");
    }
}
