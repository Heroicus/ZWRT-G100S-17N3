// SPDX-License-Identifier: GPL-2.0-only
//! Real sysroot-parameterized OpenWrt network domain adapters for `ferro-apid`:
//! - Overview active connections (`/api/overview/connections`)
//! - M2 WAN (`/api/wan/{pon,interfaces,ipv6,iptv,tunnels}`)
//! - M3 Clients (`/api/clients{,/list,/policy,/groups,/{mac}/detail,/{mac}/woe,/{mac}/action}`)
//! - M4 Traffic (`/api/traffic/{qos,apps,apps/override,lowlat,routing}`)
//! - M5 Wireless (`/api/wireless/{radios,wifi7,ssids,mesh,roam,roaming,spectrum}`)
//!
//! Strict invariants:
//! - Zero external crates, zero AI / zero MCP, zero hardcoded fake data
//! - Every path resolves under optional `sysroot` for offline & integration testing
//! - Every payload includes top-level `board_id`, `compatible`, and flat `Receipt5D`
//! - Real Issue #24 `hostapd` `AP-ENABLED` readiness probe on wireless interfaces
//! - Real Issue #25 false-positive app override store (`POST`/`DELETE /api/traffic/apps/override`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use zte_npu_ctl::npu_ctl::LinuxNpuCtl;
use zte_npu_ctl::wan_ports::{
    flush_wan_binding, resolve_wan_binding_with_sid, FlushConvergenceState, RealTopologyFs,
    WanBindingResolveError, WanLineIdentity,
};
use zte_pon_core::uci_cfg::parse_factory_cache_str;
use zte_sqm_ctl::hw_slots::{kbps_to_bit_s, HwRateSlotManager};
use zte_sqm_ctl::oaf::{ZoafDb, ZTE_OAF_DB_DEFAULT_PATH};
use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;
use zwrt_txcfg::write_file_atomic;

use crate::backend::handle_traffic_limits_set;
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

/// Parsed OpenWrt UCI section (`config <stype> ['name']`).
#[derive(Clone, Debug, Default)]
pub struct UciSection {
    pub stype: String,
    pub name: String,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl UciSection {
    pub fn opt(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(|s| s.as_str())
    }

    pub fn opt_bool(&self, key: &str, default: bool) -> bool {
        match self.opt(key) {
            Some("1" | "true" | "yes" | "on") => true,
            Some("0" | "false" | "no" | "off") => false,
            _ => default,
        }
    }
}

fn unquote_uci(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\''))
            || (s.starts_with('"') && s.ends_with('"')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn split_uci_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'#' {
            break;
        }
        let quote = bytes[i];
        if quote == b'\'' || quote == b'"' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            out.push(line[start..i].to_string());
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' && bytes[i] != b'#' {
                i += 1;
            }
            out.push(unquote_uci(&line[start..i]));
        }
    }
    out
}

/// Parse an OpenWrt `/etc/config/*` UCI file cleanly with zero external dependencies.
pub fn parse_uci_file(path: &Path) -> Vec<UciSection> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut sections: Vec<UciSection> = Vec::new();
    let mut anon_idx: usize = 0;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let toks = split_uci_tokens(trimmed);
        if toks.len() < 2 {
            continue;
        }
        match toks[0].as_str() {
            "config" => {
                let stype = toks[1].clone();
                let name = if toks.len() >= 3 && !toks[2].is_empty() {
                    toks[2].clone()
                } else {
                    anon_idx += 1;
                    format!("@{stype}[{anon_idx}]")
                };
                sections.push(UciSection {
                    stype,
                    name,
                    options: BTreeMap::new(),
                    lists: BTreeMap::new(),
                });
            }
            "option" if toks.len() >= 3 => {
                if let Some(sec) = sections.last_mut() {
                    sec.options.insert(toks[1].clone(), toks[2].clone());
                }
            }
            "list" if toks.len() >= 3 => {
                if let Some(sec) = sections.last_mut() {
                    sec.lists
                        .entry(toks[1].clone())
                        .or_default()
                        .push(toks[2].clone());
                }
            }
            _ => {}
        }
    }
    sections
}

/// Sanitize a single-line TSV cell (strips tabs/CR/LF so row format is always valid).
pub fn clean_tsv_cell(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\t' | '\r' | '\n' => ' ',
            _ => c,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Load a simple `key<TAB>value` state table from `path`.
pub fn load_tsv_map(path: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Ok(raw) = fs::read_to_string(path) {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = t.split_once('\t') {
                out.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    out
}

/// Atomically persist a `key<TAB>value` state table to `path` via `zwrt_txcfg::write_file_atomic`.
pub fn save_tsv_map(path: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut buf = String::new();
    for (k, v) in map {
        buf.push_str(&clean_tsv_cell(k));
        buf.push('\t');
        buf.push_str(&clean_tsv_cell(v));
        buf.push('\n');
    }
    write_file_atomic(path, &buf)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Load a multi-column TSV table (`Vec<Vec<String>>`) from `path`.
pub fn load_tsv_rows(path: &Path) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    if let Ok(raw) = fs::read_to_string(path) {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            out.push(t.split('\t').map(|s| s.to_string()).collect());
        }
    }
    out
}

/// Atomically persist multi-column TSV rows to `path`.
pub fn save_tsv_rows(path: &Path, rows: &[Vec<String>]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut buf = String::new();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                buf.push('\t');
            }
            buf.push_str(&clean_tsv_cell(cell));
        }
        buf.push('\n');
    }
    write_file_atomic(path, &buf)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Build an honest, board-maturity-aware flat `Receipt5D` for read-only sysroot observations.
pub fn build_read_receipt(
    board: &BoardCapabilities,
    has_direct_source: bool,
    hw_programmed: HwProgrammed,
    summary: impl Into<String>,
) -> Receipt5D {
    let ev = if has_direct_source {
        EvidenceLevel::Direct
    } else {
        EvidenceLevel::Unknown
    };
    Receipt5D {
        config_saved: has_direct_source,
        runtime_applied: has_direct_source,
        hw_programmed,
        evidence_verified: ev,
        rollback_ready: true,
        stage: if has_direct_source {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Observed
        },
        health: HealthStatus::Healthy,
        evidence: ev,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: summary.into(),
    }
}

/// Build an honest `Receipt5D` for persisted runtime/state mutations.
pub fn build_write_receipt(
    board: &BoardCapabilities,
    hw_programmed: HwProgrammed,
    summary: impl Into<String>,
) -> Receipt5D {
    Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Programmed,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: summary.into(),
    }
}

pub fn write_board_header(w: &mut JsonWriter, board: &BoardCapabilities) {
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
}

fn read_sys_str(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ============================================================================
// Live OpenWrt UCI / ubus / service-reload execution & strict input guards
// ============================================================================

/// Returns `true` ONLY when running on a real OpenWrt router (never inside unit/integration
/// tests whose `tx_state_dir` lives under `/tmp` or a synthetic sysroot).
pub(crate) fn is_live_openwrt_host(tx_state_dir: &Path) -> bool {
    let s = tx_state_dir.to_string_lossy();
    !s.contains("/fa4_")
        && crate::live_hw::is_live_openwrt(tx_state_dir)
        && Path::new("/sbin/uci").exists()
}

fn is_valid_uci_section(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_uci_ref(s: &str) -> bool {
    if is_valid_uci_section(s) {
        return true;
    }
    if let Some(rest) = s.strip_prefix('@') {
        if let Some((stype, idx_part)) = rest.split_once('[') {
            if let Some(idx_str) = idx_part.strip_suffix(']') {
                return !stype.is_empty()
                    && stype.len() <= 32
                    && stype
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && !idx_str.is_empty()
                    && idx_str.bytes().all(|b| b.is_ascii_digit() || b == b'-');
            }
        }
    }
    false
}

fn is_valid_netdev_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
}

pub(crate) fn is_valid_uci_value(s: &str) -> bool {
    s.len() <= 256 && !s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
}

fn is_valid_ip_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
}

fn is_valid_mac_or_empty(s: &str) -> bool {
    s.is_empty() || parse_mac_str(s).is_some()
}

fn mac_hex12(mac_bytes: &[u8; 6]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
    )
}

pub(crate) fn extract_json_u64_flex(json: &str, key: &str) -> Option<u64> {
    extract_json_u64(json, key).or_else(|| {
        extract_json_string(json, key).and_then(|s| s.trim().parse::<u64>().ok())
    })
}

pub(crate) fn extract_json_i64_flex(json: &str, key: &str) -> Option<i64> {
    if let Some(s) = extract_json_string(json, key) {
        if let Ok(v) = s.trim().parse::<i64>() {
            return Some(v);
        }
    }
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(idx) = json[pos..].find(&needle) {
        let after = &json[pos + idx + needle.len()..];
        let after_ws = after.trim_start();
        if let Some(val_start) = after_ws.strip_prefix(':') {
            let v = val_start.trim_start();
            let mut end = 0usize;
            let bytes = v.as_bytes();
            if bytes.first() == Some(&b'-') {
                end = 1;
            }
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > 0 && !(end == 1 && bytes[0] == b'-') {
                if let Ok(parsed) = v[..end].parse::<i64>() {
                    return Some(parsed);
                }
            }
        }
        pos += idx + needle.len();
    }
    None
}

fn extract_json_str_flex(json: &str, key: &str) -> Option<String> {
    extract_json_string(json, key)
        .or_else(|| extract_json_u64(json, key).map(|v| v.to_string()))
        .or_else(|| extract_json_i64_flex(json, key).map(|v| v.to_string()))
        .or_else(|| {
            extract_json_bool(json, key).map(|b| if b { "1" } else { "0" }.to_string())
        })
}

/// Returns `true` when JSON explicitly contains `"<key>": null` or `"<key>": ""` (whitespace-only).
fn json_key_is_explicit_clear(json: &str, key: &str) -> bool {
    if let Some(s) = extract_json_string(json, key) {
        if s.trim().is_empty() {
            return true;
        }
    }
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(idx) = json[pos..].find(&needle) {
        let after = &json[pos + idx + needle.len()..];
        let after_ws = after.trim_start();
        if let Some(val_start) = after_ws.strip_prefix(':') {
            let v = val_start.trim_start();
            if v.starts_with("null") {
                let next = v.as_bytes().get(4).copied();
                if next.map_or(true, |b| !b.is_ascii_alphanumeric() && b != b'_') {
                    return true;
                }
            }
        }
        pos += idx + needle.len();
    }
    false
}

fn is_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_pppd_options(s: &str) -> bool {
    is_valid_uci_value(s)
        && !s
            .bytes()
            .any(|b| matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'<' | b'>'))
}

fn is_valid_keepalive(s: &str) -> bool {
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

fn is_plausible_json_container(s: &str) -> bool {
    let t = s.trim();
    let valid_delims =
        (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'));
    valid_delims
        && !t
            .bytes()
            .any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t'))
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

fn extract_json_string_array(json: &str, key: &str) -> Option<Vec<String>> {
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(idx) = json[pos..].find(&needle) {
        let after = &json[pos + idx + needle.len()..];
        let after_ws = after.trim_start();
        if let Some(val_start) = after_ws.strip_prefix(':') {
            let v = val_start.trim_start();
            if let Some(rest) = v.strip_prefix('[') {
                let mut items = Vec::new();
                let mut chars = rest.chars();
                while let Some(ch) = chars.next() {
                    match ch {
                        ']' => return Some(items),
                        '"' => {
                            let mut s = String::new();
                            while let Some(c) = chars.next() {
                                match c {
                                    '"' => break,
                                    '\\' => {
                                        if let Some(esc) = chars.next() {
                                            s.push(esc);
                                        }
                                    }
                                    other => s.push(other),
                                }
                            }
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                items.push(trimmed.to_string());
                            }
                        }
                        _ => {}
                    }
                }
                return Some(items);
            }
            break;
        }
        pos += idx + needle.len();
    }
    if let Some(s) = extract_json_string(json, key) {
        return Some(
            s.split(|c: char| c.is_ascii_whitespace() || c == ',')
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .map(|t| t.to_string())
                .collect(),
        );
    }
    if json_key_is_explicit_clear(json, key) {
        return Some(Vec::new());
    }
    None
}

fn uci_bin() -> &'static str {
    if Path::new("/sbin/uci").exists() {
        "/sbin/uci"
    } else {
        "uci"
    }
}

pub(crate) fn run_uci(args: &[&str]) -> Result<String, String> {
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout(uci_bin(), args, 3000)?;
    if code != 0 {
        let err = stderr.trim();
        return Err(if err.is_empty() {
            format!("uci {:?} exited {code}", args)
        } else {
            format!("uci {:?}: {err}", args)
        });
    }
    Ok(stdout.trim().to_string())
}

pub(crate) fn run_uci_quiet(args: &[&str]) -> bool {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("-q");
    full.extend_from_slice(args);
    crate::live_hw::run_cmd_capture_timeout(uci_bin(), &full, 3000)
        .map(|(code, _, _)| code == 0)
        .unwrap_or(false)
}

pub(crate) fn run_uci_set_kv(key: &str, val: &str) -> Result<(), String> {
    let arg = format!("{key}={val}");
    run_uci(&["set", &arg]).map(|_| ())
}

pub(crate) fn spawn_detached(prog: &str, args: &[&str]) {
    if prog.starts_with('/') && !Path::new(prog).exists() {
        return;
    }
    let _ = Command::new(prog)
        .args(args)
        .env_remove("LD_PRELOAD")
        .spawn();
}

static WIFI_RESTART_LOCK: Mutex<()> = Mutex::new(());
static WIFI_RESTART_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

const FULL_WIFI_RESTART_SEQUENCE: &[&str] = &["down", "up"];

fn wifi_bin() -> &'static str {
    if Path::new("/sbin/wifi").exists() {
        "/sbin/wifi"
    } else {
        "wifi"
    }
}

/// Non-blocking, serialized, coalesced full dual-band wireless restart (`wifi down` -> `wifi up`).
///
/// Root cause fix (#833): on OpenWrt 25.12 + `mt7996e` Wi-Fi 7 MLO (`zte-mld0` spanning `radio0`
/// 2.4G + `radio1` 5G), `wifi reload` only reloads the single radio whose UCI hash changed,
/// causing `netifd` to recreate `zte-mld0` with only one link (dropping 2.4G `link0` when only
/// `radio1` changed). Running a delayed background `wifi down` -> 1s -> `wifi up` guarantees:
/// 1. The HTTP 200 JSON receipt finishes flushing to the browser before links drop.
/// 2. Both `radio0` (2.4G `link0`) and `radio1` (5G `link1`) always tear down and come up as a pair.
/// 3. Burst saves within the flush window coalesce into a single serialized restart.
fn spawn_full_wifi_restart() {
    let my_gen = WIFI_RESTART_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
    let _ = thread::Builder::new()
        .name("ferro-wifi-rst".to_string())
        .spawn(move || {
            thread::sleep(std::time::Duration::from_millis(800));
            if WIFI_RESTART_GEN.load(std::sync::atomic::Ordering::Acquire) != my_gen {
                return;
            }
            let _guard = WIFI_RESTART_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if WIFI_RESTART_GEN.load(std::sync::atomic::Ordering::Acquire) != my_gen {
                return;
            }
            let bin = wifi_bin();
            for (idx, subcmd) in FULL_WIFI_RESTART_SEQUENCE.iter().enumerate() {
                if idx > 0 {
                    thread::sleep(std::time::Duration::from_millis(1000));
                }
                let timeout_ms = if *subcmd == "down" { 15_000 } else { 20_000 };
                let _ = crate::live_hw::run_cmd_capture_timeout(bin, &[*subcmd], timeout_ms);
            }
            crate::live_hw::invalidate_live_caches_for_pkg("wireless");
        });
}

/// Resolve the real OpenWrt UCI section reference (named identifier or 0-based `@stype[idx]`).
fn canonical_uci_ref(sections: &[UciSection], target_idx: usize) -> String {
    let sec = &sections[target_idx];
    if !sec.name.starts_with('@') && is_valid_uci_section(&sec.name) {
        return sec.name.clone();
    }
    let type_idx = sections[..target_idx]
        .iter()
        .filter(|s| s.stype == sec.stype)
        .count();
    format!("@{}[{type_idx}]", sec.stype)
}

/// Collect firewall `interface -> zone` mapping and ordered zone list from `/etc/config/firewall`.
fn parse_firewall_zone_map(sysroot: Option<&Path>) -> (BTreeMap<String, String>, Vec<String>) {
    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let mut map = BTreeMap::new();
    let mut zones = Vec::new();
    for sec in fw_uci.iter().filter(|s| s.stype == "zone") {
        let zname = sec.opt("name").unwrap_or(&sec.name).to_string();
        if !zname.is_empty() && !zones.contains(&zname) {
            zones.push(zname.clone());
        }
        if let Some(nets) = sec.lists.get("network") {
            for n in nets {
                for tok in n.split_ascii_whitespace() {
                    map.entry(tok.to_string()).or_insert_with(|| zname.clone());
                }
            }
        }
        if let Some(net_opt) = sec.opt("network") {
            for tok in net_opt.split_ascii_whitespace() {
                map.entry(tok.to_string()).or_insert_with(|| zname.clone());
            }
        }
    }
    (map, zones)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UbusIfaceError {
    pub subsystem: String,
    pub code: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct UbusIfaceStatus {
    pub up: bool,
    pub pending: bool,
    pub uptime: Option<u64>,
    pub proto: String,
    pub device: String,
    pub l3_device: String,
    pub metric: Option<u64>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub ipv6_pd: Vec<String>,
    pub gateway: String,
    pub dns_servers: Vec<String>,
    pub errors: Vec<UbusIfaceError>,
}

/// Find the slice inside `[ ... ]` for a top-level array field inside a JSON object slice.
pub(crate) fn find_json_array_body<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let bytes = obj.as_bytes();
    let needle = format!("\"{key}\"");
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            if depth == 1 && obj[i..].starts_with(&needle) {
                let after = &obj[i + needle.len()..];
                let after_ws = after.trim_start();
                if let Some(after_colon) = after_ws.strip_prefix(':') {
                    let v = after_colon.trim_start();
                    if v.starts_with('[') {
                        let start_offset =
                            (v.as_ptr() as usize) - (obj.as_ptr() as usize) + 1;
                        let mut adepth = 1i32;
                        let mut a_in_str = false;
                        let mut a_esc = false;
                        let mut j = start_offset;
                        while j < bytes.len() {
                            let c = bytes[j];
                            if a_in_str {
                                if a_esc {
                                    a_esc = false;
                                } else if c == b'\\' {
                                    a_esc = true;
                                } else if c == b'"' {
                                    a_in_str = false;
                                }
                            } else {
                                match c {
                                    b'"' => a_in_str = true,
                                    b'[' => adepth += 1,
                                    b']' => {
                                        adepth -= 1;
                                        if adepth == 0 {
                                            return Some(&obj[start_offset..j]);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            j += 1;
                        }
                    }
                }
            }
            in_str = true;
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Find the slice inside `{ ... }` for a top-level object field inside a JSON object slice.
pub(crate) fn find_json_object_body<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let bytes = obj.as_bytes();
    let needle = format!("\"{key}\"");
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            if depth == 1 && obj[i..].starts_with(&needle) {
                let after = &obj[i + needle.len()..];
                let after_ws = after.trim_start();
                if let Some(after_colon) = after_ws.strip_prefix(':') {
                    let v = after_colon.trim_start();
                    if v.starts_with('{') {
                        let start_offset =
                            (v.as_ptr() as usize) - (obj.as_ptr() as usize) + 1;
                        let mut odepth = 1i32;
                        let mut o_in_str = false;
                        let mut o_esc = false;
                        let mut j = start_offset;
                        while j < bytes.len() {
                            let c = bytes[j];
                            if o_in_str {
                                if o_esc {
                                    o_esc = false;
                                } else if c == b'\\' {
                                    o_esc = true;
                                } else if c == b'"' {
                                    o_in_str = false;
                                }
                            } else {
                                match c {
                                    b'"' => o_in_str = true,
                                    b'{' => odepth += 1,
                                    b'}' => {
                                        odepth -= 1;
                                        if odepth == 0 {
                                            return Some(&obj[start_offset..j]);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            j += 1;
                        }
                    }
                }
            }
            in_str = true;
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split top-level `"key": { ... }` pairs inside an object body slice (without outer braces).
fn split_json_object_entries(obj_body: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let bytes = obj_body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            break;
        }
        i += 1;
        let key_start = i;
        let mut esc = false;
        while i < bytes.len() {
            if esc {
                esc = false;
            } else if bytes[i] == b'\\' {
                esc = true;
            } else if bytes[i] == b'"' {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = obj_body[key_start..i].to_string();
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'{' {
            let val_start = i;
            let mut depth = 0i32;
            let mut in_str = false;
            let mut vesc = false;
            while i < bytes.len() {
                let c = bytes[i];
                if in_str {
                    if vesc {
                        vesc = false;
                    } else if c == b'\\' {
                        vesc = true;
                    } else if c == b'"' {
                        in_str = false;
                    }
                } else {
                    match c {
                        b'"' => in_str = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                out.push((key, &obj_body[val_start..=i]));
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
        } else {
            // Skip non-object value cleanly
            let mut depth = 0i32;
            let mut in_str = false;
            let mut vesc = false;
            while i < bytes.len() {
                let c = bytes[i];
                if in_str {
                    if vesc {
                        vesc = false;
                    } else if c == b'\\' {
                        vesc = true;
                    } else if c == b'"' {
                        in_str = false;
                    }
                } else {
                    match c {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => depth -= 1,
                        b',' if depth == 0 => break,
                        _ => {}
                    }
                }
                i += 1;
            }
        }
    }
    out
}

/// Split top-level `{ ... }` object slices inside a JSON array body.
pub(crate) fn split_json_array_objects(arr_body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = arr_body.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut obj_start = None;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(st) = obj_start.take() {
                        out.push(&arr_body[st..=i]);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_ubus_addr_list(obj: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(arr) = find_json_array_body(obj, key) else {
        return out;
    };
    for item in split_json_array_objects(arr) {
        if let Some(addr) = extract_json_string(item, "address") {
            if addr.is_empty() {
                continue;
            }
            if let Some(mask) = extract_json_u64(item, "mask") {
                out.push(format!("{addr}/{mask}"));
            } else {
                out.push(addr);
            }
        }
    }
    out
}

fn parse_ubus_errors_list(obj: &str) -> Vec<UbusIfaceError> {
    let mut out = Vec::new();
    let Some(arr) = find_json_array_body(obj, "errors") else {
        return out;
    };
    for item in split_json_array_objects(arr) {
        let subsystem = extract_json_string(item, "subsystem").unwrap_or_default();
        let code = extract_json_string(item, "code").unwrap_or_default();
        if !subsystem.is_empty() || !code.is_empty() {
            out.push(UbusIfaceError { subsystem, code });
        }
    }
    out
}

pub(crate) fn parse_ubus_single_status(obj: &str) -> UbusIfaceStatus {
    let up = extract_json_bool(obj, "up").unwrap_or(false);
    let pending = extract_json_bool(obj, "pending").unwrap_or(false);
    let uptime = extract_json_u64(obj, "uptime");
    let proto = extract_json_string(obj, "proto").unwrap_or_default();
    let device = extract_json_string(obj, "device").unwrap_or_default();
    let l3_device = extract_json_string(obj, "l3_device").unwrap_or_default();
    let metric = extract_json_u64(obj, "metric");
    let ipv4_addresses = parse_ubus_addr_list(obj, "ipv4-address");
    let ipv6_addresses = parse_ubus_addr_list(obj, "ipv6-address");
    let mut ipv6_pd = parse_ubus_addr_list(obj, "ipv6-prefix");
    if ipv6_pd.is_empty() {
        ipv6_pd = parse_ubus_addr_list(obj, "ipv6-prefix-assignment");
    }
    let mut gateway = String::new();
    if let Some(routes_body) = find_json_array_body(obj, "route") {
        for r in split_json_array_objects(routes_body) {
            let target = extract_json_string(r, "target").unwrap_or_default();
            let mask = extract_json_u64(r, "mask").unwrap_or(99);
            if target == "0.0.0.0" && mask == 0 {
                if let Some(nh) = extract_json_string(r, "nexthop") {
                    if !nh.is_empty() && nh != "0.0.0.0" {
                        gateway = nh;
                        break;
                    }
                }
            }
        }
    }
    let dns_servers = extract_json_string_array(obj, "dns-server").unwrap_or_default();
    let errors = parse_ubus_errors_list(obj);
    UbusIfaceStatus {
        up,
        pending,
        uptime,
        proto,
        device,
        l3_device,
        metric,
        ipv4_addresses,
        ipv6_addresses,
        ipv6_pd,
        gateway,
        dns_servers,
        errors,
    }
}

pub(crate) fn parse_ubus_interface_dump(raw: &str) -> BTreeMap<String, UbusIfaceStatus> {
    let mut map = BTreeMap::new();
    let Some(arr_body) = find_json_array_body(raw, "interface") else {
        return map;
    };
    for obj in split_json_array_objects(arr_body) {
        let Some(name) = extract_json_string(obj, "interface") else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        map.insert(name, parse_ubus_single_status(obj));
    }
    map
}

pub(crate) fn fetch_live_ubus_interfaces(
    sysroot: Option<&Path>,
) -> BTreeMap<String, UbusIfaceStatus> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    let Ok((code, stdout, _)) = crate::live_hw::run_cmd_capture_timeout(
        "ubus",
        &["call", "network.interface", "dump"],
        3000,
    ) else {
        return BTreeMap::new();
    };
    if code != 0 || stdout.trim().is_empty() {
        return BTreeMap::new();
    }
    parse_ubus_interface_dump(&stdout)
}

pub(crate) fn fetch_live_ubus_interface_status(name: &str) -> Option<UbusIfaceStatus> {
    if !is_valid_uci_section(name) {
        return None;
    }
    let obj_name = format!("network.interface.{name}");
    let (code, stdout, _) =
        crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj_name, "status"], 2000)
            .ok()?;
    if code != 0 || stdout.trim().is_empty() {
        return None;
    }
    Some(parse_ubus_single_status(&stdout))
}

fn read_brif_ports(sysroot: Option<&Path>, dev: &str) -> Vec<String> {
    let brif = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{dev}/brif"));
    let Ok(rd) = fs::read_dir(&brif) else {
        return Vec::new();
    };
    let mut ports: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    ports.sort();
    ports
}

fn device_section_ports(sec: &UciSection) -> Vec<String> {
    if let Some(list) = sec.lists.get("ports") {
        let mut out = Vec::new();
        for item in list {
            for tok in item.split_ascii_whitespace() {
                if !tok.is_empty() && !out.iter().any(|p| p == tok) {
                    out.push(tok.to_string());
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(opt) = sec.opt("ports") {
        return opt
            .split_ascii_whitespace()
            .map(|s| s.to_string())
            .collect();
    }
    Vec::new()
}

// ============================================================================
// Overview Connections (`/api/overview/connections`)
// ============================================================================

struct ConnRow {
    proto: String,
    state: String,
    src: String,
    dst: String,
    sport: String,
    dport: String,
    hw_offload: bool,
    sw_offload: bool,
    packets: u64,
    bytes: u64,
}

fn parse_conntrack_rows(sysroot: Option<&Path>, limit: usize) -> (Vec<ConnRow>, bool, bool) {
    let ct_path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
    let Ok(raw) = fs::read_to_string(&ct_path) else {
        return (Vec::new(), false, false);
    };
    let mut rows = Vec::new();
    let mut complete = true;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if rows.len() >= limit {
            complete = false;
            break;
        }
        let mut proto = "unknown".to_string();
        let mut state = String::new();
        let mut src = String::new();
        let mut dst = String::new();
        let mut sport = String::new();
        let mut dport = String::new();
        let mut packets = 0u64;
        let mut bytes = 0u64;
        let hw_offload = t.contains("[HW_OFFLOAD]");
        let sw_offload = t.contains("[OFFLOAD]") && !hw_offload;

        let toks: Vec<&str> = t.split_ascii_whitespace().collect();
        if toks.len() >= 3 {
            proto = toks[2].to_string();
        }
        for tok in &toks {
            if src.is_empty() && tok.starts_with("src=") {
                src = tok[4..].to_string();
            } else if dst.is_empty() && tok.starts_with("dst=") {
                dst = tok[4..].to_string();
            } else if sport.is_empty() && tok.starts_with("sport=") {
                sport = tok[6..].to_string();
            } else if dport.is_empty() && tok.starts_with("dport=") {
                dport = tok[6..].to_string();
            } else if packets == 0 && tok.starts_with("packets=") {
                packets = tok[8..].parse().unwrap_or(0);
            } else if bytes == 0 && tok.starts_with("bytes=") {
                bytes = tok[6..].parse().unwrap_or(0);
            } else if state.is_empty()
                && matches!(
                    *tok,
                    "ESTABLISHED" | "SYN_SENT" | "SYN_RECV" | "TIME_WAIT" | "CLOSE_WAIT" | "FIN_WAIT"
                )
            {
                state = (*tok).to_string();
            }
        }
        if state.is_empty() {
            state = if hw_offload {
                "HW_OFFLOAD".to_string()
            } else if sw_offload {
                "OFFLOAD".to_string()
            } else {
                "ACTIVE".to_string()
            };
        }
        rows.push(ConnRow {
            proto,
            state,
            src,
            dst,
            sport,
            dport,
            hw_offload,
            sw_offload,
            packets,
            bytes,
        });
    }
    (rows, complete, true)
}

pub fn handle_overview_connections(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let limit = req
        .query_param("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 512);
    let (rows, complete, present) = parse_conntrack_rows(sysroot, limit);
    let hw_cnt = rows.iter().filter(|r| r.hw_offload).count();
    let sw_cnt = rows.iter().filter(|r| r.sw_offload).count();

    let receipt = build_read_receipt(
        board,
        present && complete,
        if hw_cnt > 0 {
            HwProgrammed::True
        } else if rows.is_empty() {
            HwProgrammed::NotApplicable
        } else {
            HwProgrammed::False
        },
        if !present {
            "/proc/net/nf_conntrack unavailable"
        } else if !complete {
            "conntrack truncated at bounded scan cap"
        } else {
            "bounded conntrack table snapshot"
        },
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("total", rows.len() as u64);
    w.kv_u64("hw_offload_count", hw_cnt as u64);
    w.kv_u64("sw_offload_count", sw_cnt as u64);
    w.kv_bool("complete", complete);
    w.key_arr("connections");
    for r in &rows {
        w.begin_obj();
        w.kv_str("proto", &r.proto);
        w.kv_str("state", &r.state);
        w.kv_str("src", &r.src);
        w.kv_str("dst", &r.dst);
        w.kv_str("sport", &r.sport);
        w.kv_str("dport", &r.dport);
        w.kv_bool("hw_offload", r.hw_offload);
        w.kv_bool("sw_offload", r.sw_offload);
        w.kv_u64("packets", r.packets);
        w.kv_u64("bytes", r.bytes);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// M3 Clients (`/api/clients*`)
// ============================================================================

#[derive(Clone, Debug)]
struct ClientEntry {
    mac: String,
    ip: String,
    hostname: String,
    dhcp_hostname: String,
    note: String,
    groups: Vec<String>,
    interface: String,
    access_type: String,
    online: bool,
    lease_expiry: u64,
    active_conns: u64,
    hw_offload_conns: u64,
    upload_bit_s: u64,
    download_bit_s: u64,
    hw_slot_index: Option<u8>,
    blocked: bool,
    static_bound: bool,
    static_ip: String,
    signal_dbm: Option<i32>,
    noise_dbm: Option<i32>,
    snr: Option<i32>,
    rx_rate_mbps: Option<f64>,
    tx_rate_mbps: Option<f64>,
    wifi_standard: String,
    mld_sta: bool,
}

pub const CLIENT_META_REL_PATH: &str = "/etc/ferro/client-meta.json";
static CLIENT_META_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientGroupRecord {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
    pub note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientMetaStore {
    pub groups: Vec<ClientGroupRecord>,
    pub notes: BTreeMap<String, String>,
}

fn parse_json_str_map_obj(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let parse_str = |pos: &mut usize| -> Option<String> {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos >= bytes.len() || bytes[*pos] != b'"' {
            return None;
        }
        *pos += 1;
        let mut s = String::new();
        while *pos < bytes.len() {
            let b = bytes[*pos];
            *pos += 1;
            if b == b'\\' && *pos < bytes.len() {
                let esc = bytes[*pos];
                *pos += 1;
                match esc {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'/' => s.push('/'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    other => s.push(other as char),
                }
            } else if b == b'"' {
                return Some(s);
            } else {
                let start = *pos - 1;
                while *pos < bytes.len() && bytes[*pos] != b'"' && bytes[*pos] != b'\\' {
                    *pos += 1;
                }
                s.push_str(&String::from_utf8_lossy(&bytes[start..*pos]));
            }
        }
        None
    };
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    if i >= bytes.len() {
        return out;
    }
    i += 1;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'}' {
            break;
        }
        let Some(k) = parse_str(&mut i) else {
            break;
        };
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            break;
        }
        i += 1;
        let Some(v) = parse_str(&mut i) else {
            break;
        };
        if let Some(mb) = parse_mac_str(&k) {
            out.insert(format_mac_str(&mb), v);
        } else if !k.is_empty() {
            out.insert(k.to_ascii_lowercase(), v);
        }
    }
    out
}

pub fn load_client_meta(sysroot: Option<&Path>) -> ClientMetaStore {
    let path = resolve_in_sysroot(sysroot, CLIENT_META_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return ClientMetaStore::default();
    };
    let mut store = ClientMetaStore::default();
    if let Some(arr_body) = find_json_array_body(&raw, "groups") {
        for obj in split_json_array_objects(arr_body) {
            let name = extract_json_string(obj, "name").unwrap_or_default();
            if name.trim().is_empty() {
                continue;
            }
            let id = extract_json_string(obj, "id")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name.trim())));
            let note = extract_json_string(obj, "note").unwrap_or_default();
            let mut members: Vec<String> = Vec::new();
            if let Some(raw_m) = extract_json_string_array(obj, "members") {
                for m in raw_m {
                    if let Some(mb) = parse_mac_str(&m) {
                        let norm = format_mac_str(&mb);
                        if !members.contains(&norm) {
                            members.push(norm);
                        }
                    }
                }
            }
            store.groups.push(ClientGroupRecord {
                id,
                name,
                members,
                note,
            });
        }
    }
    if let Some(notes_obj) = crate::zmesh::extract_json_object_raw(&raw, "notes")
        .or_else(|| crate::zmesh::extract_json_object_raw(&raw, "remarks"))
    {
        store.notes = parse_json_str_map_obj(&notes_obj);
    }
    store
}

pub fn save_client_meta(
    sysroot: Option<&Path>,
    store: &ClientMetaStore,
) -> Result<(), String> {
    let path = resolve_in_sysroot(sysroot, CLIENT_META_REL_PATH);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create client-meta dir failed: {e}"))?;
    }
    let mut w = JsonWriter::with_capacity(512 + store.groups.len() * 128 + store.notes.len() * 48);
    w.begin_obj();
    w.key_arr("groups");
    for g in &store.groups {
        w.begin_obj();
        w.kv_str("id", &g.id);
        w.kv_str("name", &g.name);
        w.key_arr("members");
        for m in &g.members {
            w.val_str(m);
        }
        w.end_arr();
        w.kv_str("note", &g.note);
        w.end_obj();
    }
    w.end_arr();
    w.key_obj("notes");
    for (mac, nick) in &store.notes {
        w.kv_str(mac, nick);
    }
    w.end_obj();
    w.end_obj();
    write_file_atomic(&path, &w.into_string())
        .map_err(|e| format!("atomic write client-meta.json failed: {e}"))
}

/// Extract all valid MAC addresses from BOTH `option mac` and `list mac` in a UCI section.
fn uci_section_macs(sec: &UciSection) -> Vec<[u8; 6]> {
    let mut out = Vec::new();
    let mut push_raw = |raw: &str| {
        for tok in raw.split_ascii_whitespace() {
            if let Some(mb) = parse_mac_str(tok) {
                if !out.contains(&mb) {
                    out.push(mb);
                }
            }
        }
    };
    if let Some(opt_m) = sec.opt("mac") {
        push_raw(opt_m);
    }
    if let Some(list_m) = sec.lists.get("mac") {
        for item in list_m {
            push_raw(item);
        }
    }
    out
}

/// RFC 1123 ASCII hostname check (safe for dnsmasq `dhcp-host` `option name`).
fn is_valid_rfc1123_hostname(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 63 {
        return false;
    }
    let b = t.as_bytes();
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn new_client_entry(mac: String, ip: String, hostname: String, interface: String, access_type: &str, online: bool, lease_expiry: u64) -> ClientEntry {
    ClientEntry {
        mac,
        ip,
        dhcp_hostname: hostname.clone(),
        hostname,
        note: String::new(),
        groups: Vec::new(),
        interface,
        access_type: access_type.to_string(),
        online,
        lease_expiry,
        active_conns: 0,
        hw_offload_conns: 0,
        upload_bit_s: 0,
        download_bit_s: 0,
        hw_slot_index: None,
        blocked: false,
        static_bound: false,
        static_ip: String::new(),
        signal_dbm: None,
        noise_dbm: None,
        snr: None,
        rx_rate_mbps: None,
        tx_rate_mbps: None,
        wifi_standard: String::new(),
        mld_sta: false,
    }
}

fn collect_clients(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
) -> (Vec<ClientEntry>, bool) {
    let mut by_mac: BTreeMap<String, ClientEntry> = BTreeMap::new();
    let mut any_source = false;

    // 1. Parse /tmp/dhcp.leases: "<expiry> <mac> <ip> <hostname> <client_id>"
    let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
    if let Ok(raw) = fs::read_to_string(&leases_path) {
        any_source = true;
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[1]) else {
                continue;
            };
            let mac = format_mac_str(&mac_bytes);
            let expiry = toks[0].parse::<u64>().unwrap_or(0);
            let ip = toks[2].to_string();
            let hostname = if toks[3] == "*" {
                String::new()
            } else {
                toks[3].to_string()
            };
            by_mac.insert(
                mac.clone(),
                new_client_entry(mac, ip, hostname, "br-lan".to_string(), "wired", false, expiry),
            );
        }
    }

    // 2. Parse /proc/net/arp: "<ip> <hwtype> <flags> <mac> <mask> <device>"
    let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
    if let Ok(raw) = fs::read_to_string(&arp_path) {
        any_source = true;
        for line in raw.lines().skip(1) {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 6 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[3]) else {
                continue;
            };
            if mac_bytes == [0u8; 6] {
                continue;
            }
            let mac = format_mac_str(&mac_bytes);
            let flags = u32::from_str_radix(toks[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let reachable = (flags & 0x2) != 0;
            let iface = toks[5].to_string();
            let access = if iface.starts_with("phy") || iface.starts_with("wl") || iface.starts_with("ra") {
                "wifi"
            } else {
                "wired"
            };
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| {
                new_client_entry(
                    mac,
                    toks[0].to_string(),
                    String::new(),
                    iface.clone(),
                    access,
                    reachable,
                    0,
                )
            });
            if entry.ip.is_empty() {
                entry.ip = toks[0].to_string();
            }
            entry.interface = iface;
            entry.access_type = access.to_string();
            entry.online = entry.online || reachable;
        }
    }

    // 3. Join conntrack active / HW-offloaded flow counts by client IP
    let (conns, _, ct_present) = parse_conntrack_rows(sysroot, 1024);
    if ct_present {
        any_source = true;
        let mut ip_stats: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for c in &conns {
            if !c.src.is_empty() {
                let e = ip_stats.entry(c.src.clone()).or_insert((0, 0));
                e.0 += 1;
                if c.hw_offload {
                    e.1 += 1;
                }
            }
        }
        for c in by_mac.values_mut() {
            if let Some((tot, hw)) = ip_stats.get(&c.ip) {
                c.active_conns = *tot;
                c.hw_offload_conns = *hw;
                if *tot > 0 {
                    c.online = true;
                }
            }
        }
    }

    // 4. Join live 32-slot HW rate-limit manager
    {
        let mgr = hw_slots.lock().unwrap();
        for slot in mgr.entries() {
            let mac = format_mac_str(&slot.mac);
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| {
                new_client_entry(
                    mac,
                    String::new(),
                    String::new(),
                    "br-lan".to_string(),
                    "wired",
                    slot.online,
                    0,
                )
            });
            entry.upload_bit_s = kbps_to_bit_s(slot.up_kbps);
            entry.download_bit_s = kbps_to_bit_s(slot.down_kbps);
            entry.hw_slot_index = slot.slot;
            entry.online = entry.online || slot.online;
        }
    }

    // 5. Join blocked MAC state (TSV + persistent `/etc/config/firewall` & `/etc/config/sqm-npu`),
    //    UCI `/etc/config/dhcp` static host bindings, and client renames
    let blocks = load_tsv_map(&tx_state_dir.join("client_blocks.tsv"));
    for (mac, flag) in &blocks {
        if flag == "blocked" {
            if let Some(e) = by_mac.get_mut(mac) {
                e.blocked = true;
            }
        }
    }

    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    for sec in fw_uci.iter().filter(|s| s.stype == "rule") {
        if !sec.opt_bool("enabled", true) {
            continue;
        }
        let target = sec.opt("target").unwrap_or("");
        if !target.eq_ignore_ascii_case("DROP") && !target.eq_ignore_ascii_case("REJECT") {
            continue;
        }
        let mut macs: Vec<&str> = Vec::new();
        if let Some(m) = sec.opt("src_mac") {
            macs.extend(m.split_ascii_whitespace());
        }
        if let Some(ml) = sec.lists.get("src_mac") {
            for item in ml {
                macs.extend(item.split_ascii_whitespace());
            }
        }
        for raw_m in macs {
            if let Some(mb) = parse_mac_str(raw_m) {
                let norm = format_mac_str(&mb);
                if let Some(e) = by_mac.get_mut(&norm) {
                    e.blocked = true;
                }
            }
        }
    }

    // 6. Join live Wi-Fi telemetry (local nl80211 / debugfs / WOE = true association;
    //    brforward FDB-only = forwarding hint only, never forces online or blocks Mesh roaming).
    let wifi_map = crate::live_hw::fetch_wifi_clients_map(sysroot);
    let mut local_wifi_macs: BTreeSet<String> = BTreeSet::new();
    if !wifi_map.is_empty() {
        any_source = true;
        for (mac, winfo) in wifi_map {
            let norm_mac = parse_mac_str(&mac)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or(mac);
            let default_if = if !winfo.ifname.is_empty() {
                winfo.ifname.clone()
            } else {
                "br-lan".to_string()
            };
            if winfo.is_wireless && !winfo.associated {
                // Bridge FDB-only hint: never synthesize phantom online stations or block remote Mesh telemetry.
                if let Some(e) = by_mac.get_mut(&norm_mac) {
                    if e.online && e.access_type == "wired" {
                        e.access_type = "wifi".to_string();
                        if !winfo.ifname.is_empty()
                            && (e.interface.is_empty() || e.interface == "br-lan")
                        {
                            e.interface = winfo.ifname;
                        }
                    }
                }
                continue;
            }
            let default_access = if winfo.is_wireless { "wifi" } else { "wired" };
            let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| {
                new_client_entry(
                    norm_mac.clone(),
                    String::new(),
                    String::new(),
                    default_if,
                    default_access,
                    winfo.associated,
                    0,
                )
            });
            if winfo.is_wireless && winfo.associated {
                local_wifi_macs.insert(norm_mac);
                e.access_type = "wifi".to_string();
                if !winfo.ifname.is_empty() {
                    e.interface = winfo.ifname;
                }
                e.online = true;
            }
            e.signal_dbm = winfo.signal_dbm;
            e.noise_dbm = winfo.noise_dbm;
            e.snr = winfo.snr;
            e.rx_rate_mbps = winfo.rx_rate_mbps;
            e.tx_rate_mbps = winfo.tx_rate_mbps;
            if !winfo.wifi_standard.is_empty() {
                e.wifi_standard = winfo.wifi_standard;
            }
            e.mld_sta = winfo.mld_sta;
        }
    }

    // 6a. Join remote Mesh / FTTR sub-node Wi-Fi stations reported by `zmeshd` (`zmesh.nodes.list`)
    //     so wireless clients behind Mesh sub-routers / FTTR ONUs are classified as `wifi`, NEVER `wired`.
    let mesh_wifi_map = crate::zmesh::fetch_mesh_remote_wifi_clients(sysroot);
    if !mesh_wifi_map.is_empty() {
        any_source = true;
        for (mac, rinfo) in mesh_wifi_map {
            let norm_mac = parse_mac_str(&mac)
                .map(|mb| format_mac_str(&mb))
                .unwrap_or(mac);
            // P1-5 / P1-C: Unmanaged discovered neighbor nodes never synthesize phantom entries
            // and never overwrite an existing local client's affiliation (`access_type`, `interface`,
            // `online`, or radio telemetry) to `mesh-*`.
            if !rinfo.managed_node {
                if let Some(e) = by_mac.get_mut(&norm_mac) {
                    if e.ip.is_empty() && !rinfo.ip.is_empty() {
                        e.ip = rinfo.ip.clone();
                    }
                    if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
                        e.hostname = rinfo.hostname.clone();
                    }
                }
                continue;
            }
            let mesh_if = if !rinfo.band.is_empty() {
                format!("mesh-{}", rinfo.band.to_ascii_lowercase())
            } else {
                "mesh-wifi".to_string()
            };
            let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| {
                new_client_entry(
                    norm_mac.clone(),
                    rinfo.ip.clone(),
                    rinfo.hostname.clone(),
                    mesh_if.clone(),
                    "wifi",
                    true,
                    0,
                )
            });
            if e.ip.is_empty() && !rinfo.ip.is_empty() {
                e.ip = rinfo.ip.clone();
            }
            if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
                e.hostname = rinfo.hostname.clone();
            }
            e.access_type = "wifi".to_string();
            e.online = true;
            if !local_wifi_macs.contains(&norm_mac) {
                e.interface = mesh_if;
                if rinfo.signal_dbm.is_some() {
                    e.signal_dbm = rinfo.signal_dbm;
                }
                if rinfo.rx_mbps.is_some() {
                    e.rx_rate_mbps = rinfo.rx_mbps;
                }
                if rinfo.tx_mbps.is_some() {
                    e.tx_rate_mbps = rinfo.tx_mbps;
                }
                if e.wifi_standard.is_empty() {
                    let pm = rinfo.phy_mode.to_ascii_lowercase();
                    let bl = rinfo.band.to_ascii_lowercase();
                    e.wifi_standard = if pm.contains("eht") || pm.contains("11be") || pm.contains("wi-fi 7") {
                        "Wi-Fi 7".to_string()
                    } else if pm.contains("he") || pm.contains("11ax") || pm.contains("wi-fi 6") {
                        "Wi-Fi 6".to_string()
                    } else if pm.contains("vht") || pm.contains("11ac") || pm.contains("wi-fi 5") {
                        "Wi-Fi 5".to_string()
                    } else if pm.contains("ht") || pm.contains("11n") || pm.contains("wi-fi 4") {
                        "Wi-Fi 4".to_string()
                    } else if !rinfo.phy_mode.is_empty() {
                        rinfo.phy_mode.clone()
                    } else if bl.contains('6') {
                        "Mesh 6G".to_string()
                    } else if bl.contains('5') {
                        "Mesh 5G".to_string()
                    } else if bl.contains('2') {
                        "Mesh 2.4G".to_string()
                    } else {
                        "Mesh Wi-Fi".to_string()
                    };
                }
            }
        }
    }

    // 6b. Merge live IPv4/IPv6 neighbors (fills IP for pure Wi-Fi / static-IP stations)
    let neighbors = crate::live_hw::fetch_ip_neighbors(sysroot);
    for nb in neighbors {
        let Some(mb) = parse_mac_str(&nb.mac) else {
            continue;
        };
        let norm = format_mac_str(&mb);
        if let Some(e) = by_mac.get_mut(&norm) {
            if e.ip.is_empty() && !nb.ip.is_empty() && !nb.ip.starts_with("fe80:") {
                e.ip = nb.ip;
            }
            if matches!(nb.state.as_str(), "REACHABLE" | "DELAY" | "PROBE") {
                e.online = true;
            }
        }
    }

    let sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    for sec in sqm_uci.iter().filter(|s| s.stype == "mac_policy") {
        if !sec.opt_bool("enabled", true) {
            continue;
        }
        let is_block = sec.opt("mode") == Some("block")
            || sec.opt("action") == Some("block")
            || (sec.name.starts_with("ferro_blk_") && sec.opt("mode").is_none());
        if !is_block {
            continue;
        }
        if let Some(mb) = sec.opt("mac").and_then(parse_mac_str) {
            let norm = format_mac_str(&mb);
            if let Some(e) = by_mac.get_mut(&norm) {
                e.blocked = true;
            }
        }
    }

    // Read BOTH `option mac` AND `list mac` in `/etc/config/dhcp` so clients & services/dhcp align 100%
    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    for sec in dhcp_uci.iter().filter(|s| s.stype == "host") {
        for mac_bytes in uci_section_macs(sec) {
            let mac = format_mac_str(&mac_bytes);
            if let Some(e) = by_mac.get_mut(&mac) {
                if let Some(ip) = sec.opt("ip").filter(|s| !s.is_empty()) {
                    e.static_bound = true;
                    e.static_ip = ip.to_string();
                    if e.ip.is_empty() {
                        e.ip = ip.to_string();
                    }
                }
                if let Some(name) = sec.opt("name").filter(|s| !s.is_empty()) {
                    e.dhcp_hostname = name.to_string();
                    if e.hostname.is_empty() {
                        e.hostname = name.to_string();
                    }
                }
            }
        }
    }

    for row in load_tsv_rows(&tx_state_dir.join("static_leases.tsv")) {
        if row.len() >= 2 {
            if let Some(e) = by_mac.get_mut(&row[0]) {
                e.static_bound = true;
                e.static_ip = row[1].clone();
                if e.ip.is_empty() {
                    e.ip = row[1].clone();
                }
                if let Some(name) = row.get(2).filter(|s| !s.is_empty() && s.as_str() != "host") {
                    e.dhcp_hostname = name.clone();
                    e.hostname = name.clone();
                }
            }
        }
    }

    // Merge server-backed groups & friendly UTF-8 nicknames from `<sysroot>/etc/ferro/client-meta.json`
    // WITHOUT polluting dnsmasq `dhcp-host` hostnames!
    let client_meta = load_client_meta(sysroot);
    for (mac, e) in by_mac.iter_mut() {
        // Normalize access_type strictly to "wifi" or "wired"
        e.access_type = if e.access_type == "wifi"
            || e.access_type == "wireless"
            || e.interface.starts_with("phy")
            || e.interface.starts_with("wl")
            || e.interface.starts_with("ra")
            || e.interface.starts_with("zte-mld")
        {
            "wifi".to_string()
        } else {
            "wired".to_string()
        };
        for g in &client_meta.groups {
            if g.members.iter().any(|m| m.eq_ignore_ascii_case(mac)) && !e.groups.contains(&g.name) {
                e.groups.push(g.name.clone());
            }
        }
        if let Some(nick) = client_meta.notes.get(mac).filter(|n| !n.trim().is_empty()) {
            e.note = nick.clone();
            e.hostname = nick.clone();
        }
    }

    let custom_names = load_tsv_map(&tx_state_dir.join("client_names.tsv"));
    for (mac, name) in &custom_names {
        if !name.is_empty() {
            if let Some(e) = by_mac.get_mut(mac) {
                e.note = name.clone();
                e.hostname = name.clone();
            }
        }
    }

    (by_mac.into_values().collect(), any_source)
}

fn write_client_entry(w: &mut JsonWriter, c: &ClientEntry) {
    w.begin_obj();
    w.kv_str("mac", &c.mac);
    w.kv_str("ip", &c.ip);
    w.kv_str("hostname", &c.hostname);
    w.kv_str("dhcp_hostname", &c.dhcp_hostname);
    w.kv_str("note", &c.note);
    w.kv_str("nickname", &c.note);
    w.key_arr("groups");
    for g in &c.groups {
        w.val_str(g);
    }
    w.end_arr();
    w.kv_str("interface", &c.interface);
    w.kv_str("access_type", &c.access_type);
    w.kv_bool("online", c.online);
    w.kv_u64("lease_expiry", c.lease_expiry);
    w.kv_u64("active_conns", c.active_conns);
    w.kv_u64("hw_offload_conns", c.hw_offload_conns);
    w.kv_u64("upload_bit_s", c.upload_bit_s);
    w.kv_u64("download_bit_s", c.download_bit_s);
    match c.hw_slot_index {
        Some(idx) => {
            w.kv_u64("hw_slot_index", idx as u64);
            w.kv_str("hw_slot_state", "allocated");
        }
        None => {
            w.kv_null("hw_slot_index");
            w.kv_str("hw_slot_state", "unassigned");
        }
    }
    w.kv_bool("blocked", c.blocked);
    w.kv_bool("static_bound", c.static_bound);
    w.kv_str("static_ip", &c.static_ip);
    match c.signal_dbm {
        Some(v) => w.kv_i64("signal_dbm", v as i64),
        None => w.kv_null("signal_dbm"),
    }
    match c.noise_dbm {
        Some(v) => w.kv_i64("noise_dbm", v as i64),
        None => w.kv_null("noise_dbm"),
    }
    match c.snr {
        Some(v) => w.kv_i64("snr", v as i64),
        None => w.kv_null("snr"),
    }
    match c.rx_rate_mbps {
        Some(v) => w.kv_f64("rx_rate_mbps", v, 1),
        None => w.kv_null("rx_rate_mbps"),
    }
    match c.tx_rate_mbps {
        Some(v) => w.kv_f64("tx_rate_mbps", v, 1),
        None => w.kv_null("tx_rate_mbps"),
    }
    w.kv_str("wifi_standard", &c.wifi_standard);
    w.kv_bool("mld_sta", c.mld_sta);
    w.end_obj();
}

pub fn build_clients_list_json(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
) -> String {
    let (clients, present) = collect_clients(sysroot, tx_state_dir, hw_slots);
    let online = clients.iter().filter(|c| c.online).count();
    let hw_limited = clients.iter().filter(|c| c.hw_slot_index.is_some()).count();
    let blocked = clients.iter().filter(|c| c.blocked).count();

    let receipt = build_read_receipt(
        board,
        present,
        if hw_limited > 0 {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if present {
            "clients joined from dhcp.leases + arp + conntrack + 32-slot NPU manager"
        } else {
            "no dhcp/arp sources present in sysroot"
        },
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_obj("counts");
    w.kv_u64("total", clients.len() as u64);
    w.kv_u64("online", online as u64);
    w.kv_u64("offline", clients.len().saturating_sub(online) as u64);
    w.kv_u64("hw_limited", hw_limited as u64);
    w.kv_u64("blocked", blocked as u64);
    w.end_obj();
    w.key_arr("clients");
    for c in &clients {
        write_client_entry(&mut w, c);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

pub fn handle_clients_list(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(
        200,
        build_clients_list_json(sysroot, tx_state_dir, hw_slots, board),
    )
}

pub fn handle_client_detail(
    mac_raw: &str,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(mac_bytes) = parse_mac_str(mac_raw) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid MAC address", request_id);
    };
    let norm = format_mac_str(&mac_bytes);
    let (clients, present) = collect_clients(sysroot, tx_state_dir, hw_slots);
    let found = clients.into_iter().find(|c| c.mac == norm);
    let Some(client) = found else {
        return HttpResponse::error_json(404, "NOT_FOUND", "client MAC not found", request_id);
    };
    let receipt = build_read_receipt(
        board,
        present,
        if client.hw_slot_index.is_some() {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "client detail snapshot",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key("client");
    write_client_entry(&mut w, &client);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_client_woe(
    mac_raw: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(mac_bytes) = parse_mac_str(mac_raw) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid MAC address", request_id);
    };
    let norm = format_mac_str(&mac_bytes);
    let wed_path = resolve_in_sysroot(sysroot, "/sys/kernel/debug/mt7993/wed_stats");
    let raw = fs::read_to_string(&wed_path).ok();
    let has_wed = raw.is_some();
    let receipt = build_read_receipt(
        board,
        has_wed,
        if has_wed {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        if has_wed {
            "MT7993 WOE/WED telemetry probed"
        } else {
            "MT7993 WOE/WED debugfs counter unavailable"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("mac", &norm);
    w.kv_bool("woe_debugfs_available", has_wed);
    w.kv_str("raw_excerpt", raw.as_deref().unwrap_or(""));
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_clients_policy(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    let policies: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "mac_policy" || s.stype == "host_limit" || s.stype == "client_limit")
        .collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "client policy rules loaded from /etc/config/sqm-npu",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("policies");
    for p in &policies {
        let up_kbps = p
            .opt("up_kbps")
            .or_else(|| p.opt("upload"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let down_kbps = p
            .opt("down_kbps")
            .or_else(|| p.opt("download"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let raw_mode = p
            .opt("mode")
            .or_else(|| p.opt("action"))
            .unwrap_or_else(|| {
                if p.stype == "mac_policy" {
                    "block"
                } else {
                    "rate_limit"
                }
            });
        let is_block = p.name.starts_with("ferro_blk_")
            || (p.stype == "mac_policy"
                && (raw_mode.eq_ignore_ascii_case("block")
                    || raw_mode.eq_ignore_ascii_case("drop")));
        let action_kind = if is_block { "block" } else { "rate_limit" };
        let up_str = up_kbps.to_string();
        let dn_str = down_kbps.to_string();

        w.begin_obj();
        w.kv_str("name", &p.name);
        w.kv_str("section_type", &p.stype);
        w.kv_str("mac", p.opt("mac").unwrap_or(""));
        w.kv_str("action_kind", action_kind);
        w.kv_str("action", action_kind);
        w.kv_str("mode", if is_block { "block" } else { raw_mode });
        w.kv_u64("up_kbps", up_kbps);
        w.kv_u64("down_kbps", down_kbps);
        w.kv_u64("upload_bit_s", up_kbps.saturating_mul(1000));
        w.kv_u64("download_bit_s", down_kbps.saturating_mul(1000));
        w.kv_str("upload", &up_str);
        w.kv_str("download", &dn_str);
        w.kv_bool("enabled", p.opt_bool("enabled", true));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn write_client_meta_groups_and_notes(
    w: &mut JsonWriter,
    groups: &[ClientGroupRecord],
    notes: &BTreeMap<String, String>,
) {
    w.key_arr("groups");
    for g in groups {
        w.begin_obj();
        w.kv_str("id", &g.id);
        w.kv_str("name", &g.name);
        w.kv_str("label", &g.name);
        w.kv_str("note", &g.note);
        w.key_arr("members");
        for m in &g.members {
            w.val_str(m);
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();
    w.key_obj("notes");
    for (mac, nick) in notes {
        w.kv_str(mac, nick);
    }
    w.end_obj();
}

pub fn handle_clients_groups(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let meta = load_client_meta(sysroot);
    let mut groups = meta.groups.clone();
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    for g in uci.iter().filter(|s| s.stype == "client_group") {
        let label = g.opt("label").unwrap_or(&g.name);
        if groups
            .iter()
            .any(|existing| existing.id == g.name || existing.name == label)
        {
            continue;
        }
        let mut members = Vec::new();
        if let Some(ms) = g.lists.get("mac") {
            for m in ms {
                if let Some(mb) = parse_mac_str(m) {
                    let norm = format_mac_str(&mb);
                    if !members.contains(&norm) {
                        members.push(norm);
                    }
                }
            }
        }
        groups.push(ClientGroupRecord {
            id: g.name.clone(),
            name: label.to_string(),
            members,
            note: String::new(),
        });
    }
    let receipt = build_read_receipt(
        board,
        !groups.is_empty() || !meta.notes.is_empty() || !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "client groups & notes loaded from /etc/ferro/client-meta.json",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    write_client_meta_groups_and_notes(&mut w, &groups, &meta.notes);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/clients/groups`: Server-backed atomic CRUD for custom client groups and
/// friendly UTF-8 client nicknames in `<sysroot>/etc/ferro/client-meta.json`.
pub fn handle_clients_groups_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let raw_action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    // Allow shorthand `{ "mac": "...", "note": "..." }` without explicit action
    let action = if raw_action == "save"
        && extract_json_string(body, "mac").is_some()
        && extract_json_string(body, "members").is_none()
        && find_json_array_body(body, "members").is_none()
        && find_json_array_body(body, "groups").is_none()
    {
        "set_note".to_string()
    } else {
        raw_action
    };

    let _guard = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut store = load_client_meta(sysroot);

    match action.as_str() {
        "set_note" | "rename_note" | "rename" | "note" => {
            let mac_raw = extract_json_string(body, "mac").unwrap_or_default();
            let Some(mac_bytes) = parse_mac_str(&mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "set_note requires a valid unicast MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let note_raw = extract_json_string(body, "note")
                .filter(|s| !s.trim().is_empty())
                .or_else(|| extract_json_string(body, "nickname").filter(|s| !s.trim().is_empty()))
                .or_else(|| extract_json_string(body, "remark").filter(|s| !s.trim().is_empty()))
                .or_else(|| extract_json_string(body, "name").filter(|s| !s.trim().is_empty()))
                .unwrap_or_default();
            let trimmed = note_raw.trim();
            if trimmed.chars().count() > 64 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "client nickname must be <= 64 chars without control characters",
                    request_id,
                );
            }
            if trimmed.is_empty() {
                store.notes.remove(&norm);
            } else {
                store.notes.insert(norm.clone(), trimmed.to_string());
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("client nickname for {norm} saved to client-meta.json"),
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "set_note");
            w.kv_str("mac", &norm);
            w.kv_str("note", trimmed);
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "delete" | "remove" | "delete_group" => {
            let id_opt = extract_json_string(body, "id").filter(|s| !s.trim().is_empty());
            let name_opt = extract_json_string(body, "name").filter(|s| !s.trim().is_empty());
            if id_opt.is_none() && name_opt.is_none() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "delete requires group 'id' or 'name'",
                    request_id,
                );
            }
            let before = store.groups.len();
            store.groups.retain(|g| {
                let by_id = id_opt.as_deref().is_some_and(|id| g.id == id);
                let by_name = name_opt.as_deref().is_some_and(|nm| g.name == nm);
                !(by_id || by_name)
            });
            if store.groups.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "client group not found",
                    request_id,
                );
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                "client group deleted from client-meta.json",
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("deleted", true);
            w.kv_str("action", "delete");
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "replace_all" => {
            let Some(arr_body) = find_json_array_body(body, "groups") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "replace_all requires 'groups' array",
                    request_id,
                );
            };
            let mut new_groups = Vec::new();
            for obj in split_json_array_objects(arr_body) {
                let name = extract_json_string(obj, "name")
                    .or_else(|| extract_json_string(obj, "label"))
                    .unwrap_or_default();
                let name_t = name.trim();
                if name_t.is_empty()
                    || name_t.chars().count() > 64
                    || name_t.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid group name in groups array",
                        request_id,
                    );
                }
                let id = extract_json_string(obj, "id")
                    .filter(|s| !s.trim().is_empty() && is_valid_uci_section(s.trim()))
                    .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name_t)));
                let note = extract_json_string(obj, "note").unwrap_or_default();
                let mut members = Vec::new();
                if let Some(raw_m) = extract_json_string_array(obj, "members") {
                    for m in raw_m {
                        let Some(mb) = parse_mac_str(&m) else {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                &format!("invalid member MAC address: {m}"),
                                request_id,
                            );
                        };
                        let norm = format_mac_str(&mb);
                        if !members.contains(&norm) {
                            members.push(norm);
                        }
                    }
                }
                new_groups.push(ClientGroupRecord {
                    id,
                    name: name_t.to_string(),
                    members,
                    note: note.trim().to_string(),
                });
            }
            store.groups = new_groups;
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                "client groups replaced in client-meta.json",
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "replace_all");
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save" | "upsert" | "create" | "update" | "save_group" => {
            let name_raw = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "label"))
                .unwrap_or_default();
            let name = name_raw.trim();
            if name.is_empty()
                || name.chars().count() > 64
                || name.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "group name is required (1..=64 chars, no control chars)",
                    request_id,
                );
            }
            let note_raw = extract_json_string(body, "note").unwrap_or_default();
            let note = note_raw.trim();
            if note.chars().count() > 128 || note.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "group note must be <= 128 chars without control characters",
                    request_id,
                );
            }
            let mut members = Vec::new();
            if let Some(raw_m) = extract_json_string_array(body, "members") {
                for m in raw_m {
                    let t = m.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let Some(mb) = parse_mac_str(t) else {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            &format!("invalid member MAC address: {t}"),
                            request_id,
                        );
                    };
                    let norm = format_mac_str(&mb);
                    if !members.contains(&norm) {
                        members.push(norm);
                    }
                }
            }
            let id = extract_json_string(body, "id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && is_valid_uci_section(s))
                .unwrap_or_else(|| format!("grp_{}", fnv1a_64_hex(name)));

            let rec = ClientGroupRecord {
                id: id.clone(),
                name: name.to_string(),
                members,
                note: note.to_string(),
            };
            if let Some(slot) = store
                .groups
                .iter_mut()
                .find(|g| g.id == id || g.name == name)
            {
                *slot = rec;
            } else {
                store.groups.push(rec);
            }
            if let Err(e) = save_client_meta(sysroot, &store) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("client group '{name}' ({id}) saved to client-meta.json"),
            );
            let mut w = JsonWriter::with_capacity(1024);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_bool("saved", true);
            w.kv_str("action", "save");
            w.kv_str("id", &id);
            w.kv_str("name", name);
            write_client_meta_groups_and_notes(&mut w, &store.groups, &store.notes);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported clients/groups action (expected save|delete|set_note|replace_all)",
            request_id,
        ),
    }
}

/// Upsert a `config host` section in live `/etc/config/dhcp` matching `mac_bytes` (checking BOTH
/// `option mac` and `list mac` so `clients` and `services/dhcp` never create duplicate bindings),
/// commit `dhcp`, and reload `dnsmasq`.
fn apply_live_dhcp_host(
    mac_bytes: &[u8; 6],
    mac_lower: &str,
    ip_opt: Option<&str>,
    name_opt: Option<&str>,
) -> Result<(), String> {
    let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
    let existing_ref = dhcp_uci
        .iter()
        .enumerate()
        .find(|(_, s)| s.stype == "host" && uci_section_macs(s).contains(mac_bytes))
        .map(|(idx, _)| canonical_uci_ref(&dhcp_uci, idx));

    let sec_ref = match existing_ref {
        Some(r) => r,
        None => {
            let sec_name = format!("ferro_host_{}", mac_hex12(mac_bytes));
            run_uci_set_kv(&format!("dhcp.{sec_name}"), "host")?;
            run_uci(&["add_list", &format!("dhcp.{sec_name}.mac={mac_lower}")])?;
            sec_name
        }
    };
    if let Some(ip) = ip_opt.filter(|s| !s.is_empty()) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.ip"), ip)?;
    }
    if let Some(name) = name_opt.filter(|s| is_valid_rfc1123_hostname(s)) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.name"), name)?;
    }
    run_uci(&["commit", "dhcp"])?;
    spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    Ok(())
}

fn apply_live_dhcp_unbind(mac_bytes: &[u8; 6]) -> Result<bool, String> {
    let dhcp_uci = parse_uci_file(Path::new("/etc/config/dhcp"));
    let mut removed = false;
    // Delete in reverse order so anonymous indices stay valid
    for idx in (0..dhcp_uci.len()).rev() {
        let s = &dhcp_uci[idx];
        if s.stype == "host" && uci_section_macs(s).contains(mac_bytes) {
            let sec_ref = canonical_uci_ref(&dhcp_uci, idx);
            let _ = run_uci_quiet(&["delete", &format!("dhcp.{sec_ref}")]);
            removed = true;
        }
    }
    if removed {
        run_uci(&["commit", "dhcp"])?;
        spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    }
    Ok(removed)
}

/// Apply or remove a real MAC block rule in live `/etc/config/firewall` + `/etc/config/sqm-npu`
/// so both CPU-routed and NPU-offloaded flows for the MAC are enforced immediately.
fn apply_live_client_block(mac_bytes: &[u8; 6], block: bool) -> Result<(), String> {
    let hex12 = mac_hex12(mac_bytes);
    let mac_upper = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
    );
    let sec = format!("ferro_blk_{hex12}");

    if block {
        run_uci_set_kv(&format!("firewall.{sec}"), "rule")?;
        run_uci_set_kv(&format!("firewall.{sec}.name"), &format!("ferro_block_{hex12}"))?;
        run_uci_set_kv(&format!("firewall.{sec}.src"), "lan")?;
        run_uci_set_kv(&format!("firewall.{sec}.dest"), "wan")?;
        run_uci_set_kv(&format!("firewall.{sec}.src_mac"), &mac_upper)?;
        run_uci_set_kv(&format!("firewall.{sec}.target"), "DROP")?;
        run_uci_set_kv(&format!("firewall.{sec}.enabled"), "1")?;
        run_uci(&["commit", "firewall"])?;
        spawn_detached("/etc/init.d/firewall", &["reload"]);

        if Path::new("/etc/config/sqm-npu").exists() {
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}"), "mac_policy");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.mac"), &mac_upper);
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.mode"), "block");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.action"), "block");
            let _ = run_uci_set_kv(&format!("sqm-npu.{sec}.enabled"), "1");
            let _ = run_uci(&["commit", "sqm-npu"]);
            spawn_detached("/usr/sbin/sqm-npu-ctl", &["sync-mac-policy", "--force"]);
        }
    } else {
        let _ = run_uci_quiet(&["delete", &format!("firewall.{sec}")]);
        let _ = run_uci(&["commit", "firewall"]);
        spawn_detached("/etc/init.d/firewall", &["reload"]);

        if Path::new("/etc/config/sqm-npu").exists() {
            let _ = run_uci_quiet(&["delete", &format!("sqm-npu.{sec}")]);
            let _ = run_uci(&["commit", "sqm-npu"]);
            spawn_detached("/usr/sbin/sqm-npu-ctl", &["sync-mac-policy", "--force"]);
        }
    }
    Ok(())
}

pub fn handle_client_action(
    mac_raw: &str,
    req: &HttpRequest,
    tx_state_dir: &Path,
    hw_slots: &Mutex<HwRateSlotManager>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "rate_limit".to_string());
    let live = is_live_openwrt_host(tx_state_dir);

    match action.as_str() {
        "block" | "unblock" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let path = tx_state_dir.join("client_blocks.tsv");
            let mut map = load_tsv_map(&path);
            let is_block = action == "block";
            if is_block {
                map.insert(norm.clone(), "blocked".to_string());
            } else {
                map.remove(&norm);
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                if let Err(e) = apply_live_client_block(&mac_bytes, is_block) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                let _ = fs::remove_file(&path);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                if applied_live {
                    HwProgrammed::True
                } else {
                    HwProgrammed::NotApplicable
                },
                format!(
                    "client {norm} {action} {}",
                    if applied_live {
                        "committed to firewall/sqm-npu and applied"
                    } else {
                        "persisted"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("action", &action);
            w.kv_bool("blocked", is_block);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "static_bind" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let ip = extract_json_string(body, "ip").unwrap_or_default();
            let name = extract_json_string(body, "hostname")
                .or_else(|| extract_json_string(body, "name"))
                .unwrap_or_else(|| "host".to_string());
            if ip.parse::<std::net::Ipv4Addr>().is_err() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid IPv4 address for static_bind",
                    request_id,
                );
            }
            let clean_name = clean_tsv_cell(&name);
            if !is_valid_uci_value(&clean_name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid hostname for static_bind",
                    request_id,
                );
            }
            let path = tx_state_dir.join("static_leases.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(norm.as_str()));
            rows.push(vec![norm.clone(), ip.clone(), clean_name.clone()]);
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            if !clean_name.is_empty() && clean_name != "host" {
                let npath = tx_state_dir.join("client_names.tsv");
                let mut nmap = load_tsv_map(&npath);
                nmap.insert(norm.clone(), clean_name.clone());
                let _ = save_tsv_map(&npath, &nmap);
            }
            let mut applied_live = false;
            if live {
                let dns_safe_name = is_valid_rfc1123_hostname(&clean_name)
                    .then_some(clean_name.as_str());
                if let Err(e) = apply_live_dhcp_host(&mac_bytes, &norm, Some(&ip), dns_safe_name) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if !clean_name.is_empty()
                    && clean_name != "host"
                    && dns_safe_name.is_none()
                {
                    let _g = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    let mut store = load_client_meta(None);
                    store.notes.insert(norm.clone(), clean_name.clone());
                    let _ = save_client_meta(None, &store);
                }
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(tx_state_dir.join("client_names.tsv"));
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "static DHCP binding {norm} -> {ip} {}",
                    if applied_live {
                        "committed to UCI dhcp and dnsmasq reloaded"
                    } else {
                        "saved"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("ip", &ip);
            w.kv_str("hostname", &clean_name);
            w.kv_str("action", "static_bind");
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "unbind_static" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let path = tx_state_dir.join("static_leases.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(norm.as_str()));
            let _ = save_tsv_rows(&path, &rows);
            let mut applied_live = false;
            if live {
                if let Err(e) = apply_live_dhcp_unbind(&mac_bytes) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!("static DHCP binding for {norm} removed"),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("action", "unbind_static");
            w.kv_bool("static_bound", false);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "rename" => {
            let Some(mac_bytes) = parse_mac_str(mac_raw) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    request_id,
                );
            };
            let norm = format_mac_str(&mac_bytes);
            let raw_name = extract_json_string(body, "note")
                .or_else(|| extract_json_string(body, "nickname"))
                .or_else(|| extract_json_string(body, "remark"))
                .or_else(|| extract_json_string(body, "hostname"))
                .or_else(|| extract_json_string(body, "name"))
                .unwrap_or_default();
            let clean_name = clean_tsv_cell(&raw_name);
            if clean_name.is_empty()
                || clean_name.chars().count() > 64
                || !is_valid_uci_value(&clean_name)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid nickname/name for rename (1..=64 chars)",
                    request_id,
                );
            }
            let npath = tx_state_dir.join("client_names.tsv");
            let mut nmap = load_tsv_map(&npath);
            nmap.insert(norm.clone(), clean_name.clone());
            if let Err(e) = save_tsv_map(&npath, &nmap) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            // P0: Store friendly UTF-8 nickname in `/etc/ferro/client-meta.json` WITHOUT
            // locking dynamic IP into `/etc/config/dhcp` or polluting dnsmasq hostnames!
            let mut applied_live = false;
            if live {
                let _g = CLIENT_META_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let mut store = load_client_meta(None);
                store.notes.insert(norm.clone(), clean_name.clone());
                if let Err(e) = save_client_meta(None, &store) {
                    return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
                }
                let _ = fs::remove_file(&npath);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "client {norm} nickname set to '{clean_name}'{}",
                    if applied_live {
                        " (saved to /etc/ferro/client-meta.json)"
                    } else {
                        ""
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("mac", &norm);
            w.kv_str("hostname", &clean_name);
            w.kv_str("name", &clean_name);
            w.kv_str("note", &clean_name);
            w.kv_str("action", "rename");
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => handle_traffic_limits_set(req, hw_slots, board, Some(mac_raw), request_id),
    }
}

// ============================================================================
// M4 Traffic (`/api/traffic/{qos,apps,lowlat,routing}`)
// ============================================================================

const DEFAULT_QOS_WEIGHTS: [u64; 8] = [0, 64, 48, 32, 24, 16, 8, 4];
const QOS_QUEUE_LABELS: [&str; 8] = [
    "Q0 Strict Control/VoIP",
    "Q1 Realtime/Gaming",
    "Q2 Interactive/DNS",
    "Q3 Video Conferencing",
    "Q4 Default Best-Effort",
    "Q5 Streaming Media",
    "Q6 Bulk Downloads",
    "Q7 Background/P2P",
];

fn parse_u8_strict_mask(raw: &str) -> Option<u8> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let parsed = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            None
        } else {
            u64::from_str_radix(hex, 16).ok()
        }
    } else if t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u64>().ok()
    } else {
        None
    };
    parsed.filter(|&v| v <= 255).map(|v| v as u8)
}

fn resolve_effective_strict_mask(
    global: Option<&UciSection>,
    persisted: &BTreeMap<String, String>,
    is_smart: bool,
) -> u8 {
    // Align with zte-sqm-ctl `resolve_strict_mask_uci`: legacy `balanced` mode disables
    // strict-priority queue scheduling so effective strict_mask is always 0.
    if !is_smart {
        return 0;
    }
    let uci_strict_q0 = global.map(|g| g.opt_bool("strict_q0", false)).unwrap_or(false);
    // Align with zte-sqm-ctl `resolve_strict_mask_uci`: default placeholder `strict_mask='0'`
    // falls back to legacy `strict_q0` bit 0 so fresh `sqm-npu.config` (`strict_q0=1, strict_mask=0`)
    // keeps Q0 strict priority active until explicitly cleared (`strict_q0=0, strict_mask=0`).
    let uci_mask = match global.and_then(|g| g.opt("strict_mask")).and_then(parse_u8_strict_mask) {
        Some(m) if m != 0 => m,
        _ => if uci_strict_q0 { 1 } else { 0 },
    };

    if let Some(m) = persisted.get("strict_mask").and_then(|v| parse_u8_strict_mask(v)) {
        if m != 0 {
            return m;
        }
        if let Some(v) = persisted.get("strict_q0") {
            let on = v == "true" || v == "1";
            return if on { 1 } else { 0 };
        }
        return 0;
    }
    if let Some(v) = persisted.get("strict_q0") {
        let on = v == "true" || v == "1";
        return if on { uci_mask | 1 } else { uci_mask & !1 };
    }
    uci_mask
}

pub fn handle_traffic_qos_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_sqm"));
    }
    let persisted = load_tsv_map(&tx_state_dir.join("qos_state.tsv"));
    let global = uci
        .iter()
        .find(|s| s.stype == "wan" || s.stype == "global" || s.stype == "sqm" || s.stype == "qos");

    let parse_uci_rate_bits = |opt_val: Option<&str>| -> Option<u64> {
        let v = opt_val?.parse::<u64>().ok()?;
        Some(if v < 20_000_000 { v.saturating_mul(1000) } else { v })
    };

    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| global.map(|g| g.opt_bool("enabled", true)).unwrap_or(true));
    let raw_profile = persisted
        .get("profile")
        .cloned()
        .or_else(|| global.and_then(|g| g.opt("profile").map(|s| s.to_string())))
        .unwrap_or_else(|| "smart".to_string());
    let is_smart = !raw_profile.eq_ignore_ascii_case("balanced");
    let profile = if !is_smart {
        "smart".to_string()
    } else {
        raw_profile
    };
    let upload_bit_s = persisted
        .get("upload_bit_s")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| parse_uci_rate_bits(global.and_then(|g| g.opt("upload"))))
        .unwrap_or(50_000_000);
    let download_bit_s = persisted
        .get("download_bit_s")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| parse_uci_rate_bits(global.and_then(|g| g.opt("download"))))
        .unwrap_or(500_000_000);
    let autorate = persisted
        .get("autorate")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| global.map(|g| g.opt_bool("autorate", false)).unwrap_or(false));
    let raw_aql = persisted
        .get("aql_mode")
        .cloned()
        .or_else(|| global.and_then(|g| g.opt("aql_mode").map(|s| s.to_string())))
        .unwrap_or_else(|| "auto".to_string());
    let aql_mode = map_aql_mode_for_lowlat(&raw_aql)
        .unwrap_or("auto")
        .to_string();
    let tcp_cc = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_congestion_control",
    ))
    .or_else(|| persisted.get("tcp_cc").cloned())
    .unwrap_or_else(|| "bbr".to_string());
    let avail_cc_raw = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_available_congestion_control",
    ))
    .unwrap_or_else(|| "cubic bbr".to_string());

    let mut weights = DEFAULT_QOS_WEIGHTS;
    for (idx, slot) in weights.iter_mut().enumerate() {
        let key = format!("q{idx}_weight");
        if let Some(w) = persisted.get(&key).and_then(|v| v.parse::<u64>().ok()) {
            *slot = w;
        }
    }

    let direct = !uci.is_empty() || !persisted.is_empty();
    let receipt = build_read_receipt(
        board,
        direct,
        if enabled {
            HwProgrammed::True
        } else {
            HwProgrammed::False
        },
        "ZX279133 8-queue NPU QoS + TCP CC + AQL configuration",
    );

    let strict_mask = resolve_effective_strict_mask(global, &persisted, is_smart);
    let strict_q0 = (strict_mask & 1) != 0;
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("profile", &profile);
    w.kv_u64("upload_bit_s", upload_bit_s);
    w.kv_u64("download_bit_s", download_bit_s);
    w.kv_bool("strict_q0", strict_q0);
    w.kv_u64("strict_mask", strict_mask as u64);
    w.kv_bool("autorate", autorate);
    w.key_arr("autorate_reflectors");
    w.val_str("223.5.5.5");
    w.val_str("119.29.29.29");
    w.end_arr();
    w.kv_str("tcp_cc", &tcp_cc);
    w.key_arr("available_tcp_cc");
    for tok in avail_cc_raw.split_ascii_whitespace() {
        w.val_str(tok);
    }
    w.end_arr();
    w.kv_str("aql_mode", &aql_mode);
    w.key_arr("wan_weights");
    for wt in &weights {
        w.val_u64(*wt);
    }
    w.end_arr();
    w.key_arr("queues");
    for (i, wt) in weights.iter().enumerate() {
        w.begin_obj();
        w.kv_u64("id", i as u64);
        w.kv_str("name", QOS_QUEUE_LABELS[i]);
        w.kv_str(
            "mode",
            if (strict_mask & (1u8 << i)) != 0 {
                "strict_priority"
            } else {
                "wrr"
            },
        );
        w.kv_u64("weight", *wt);
        w.end_obj();
    }
    w.end_arr();
    if let Some(sqm_json) = crate::live_hw::fetch_sqm_status_json(sysroot) {
        w.kv_raw("sqm_live", &sqm_json);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn map_aql_mode_for_lowlat(mode: &str) -> Option<&'static str> {
    match mode {
        "auto" | "balanced" => Some("auto"),
        "gaming" | "lowlat" => Some("gaming"),
        "throughput" => Some("throughput"),
        _ => None,
    }
}

/// Normalize QoS profile: `"smart"` is the default smart 8-queue + OAF mode; legacy `"balanced"`
/// is safely normalized to `"smart"` so it NEVER kills OAF/8-queue QoS in `zte-sqm-ctl`!
/// Only explicit `"off"` / `"disabled"` disables smart SQM.
fn normalize_qos_profile_input(raw: &str) -> (String, Option<bool>) {
    let lc = raw.trim().to_ascii_lowercase();
    match lc.as_str() {
        "balanced" | "smart" => ("smart".to_string(), None),
        "gaming" => ("gaming".to_string(), None),
        "streaming" => ("streaming".to_string(), None),
        "throughput" | "download" => ("throughput".to_string(), None),
        "eco" => ("eco".to_string(), None),
        "off" | "disabled" => ("off".to_string(), Some(false)),
        _ => (lc, None),
    }
}

pub fn handle_traffic_qos_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let path = tx_state_dir.join("qos_state.tsv");
    let mut map = load_tsv_map(&path);

    let mut enabled_opt = extract_json_bool(body, "enabled");
    let raw_profile_opt = extract_json_string(body, "profile");
    let up_bits_opt = extract_json_u64_flex(body, "upload_bit_s")
        .or_else(|| extract_json_u64_flex(body, "upload_kbps").map(|k| k.saturating_mul(1000)));
    let dn_bits_opt = extract_json_u64_flex(body, "download_bit_s")
        .or_else(|| extract_json_u64_flex(body, "download_kbps").map(|k| k.saturating_mul(1000)));
    let autorate_opt = extract_json_bool(body, "autorate");
    let strict_q0_opt = extract_json_bool(body, "strict_q0");
    let strict_mask_opt = match extract_json_u64_flex(body, "strict_mask") {
        Some(m) if m <= 255 => Some(m as u8),
        Some(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "strict_mask must be 0..=255",
                request_id,
            );
        }
        None => None,
    };
    let tcp_cc_opt = extract_json_string(body, "tcp_cc");
    let aql_opt = extract_json_string(body, "aql_mode");

    if let Some(ref p) = raw_profile_opt {
        if !is_valid_uci_section(p) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid qos profile", request_id);
        }
    }
    let profile_opt = raw_profile_opt.map(|p| {
        let (norm, force_en) = normalize_qos_profile_input(&p);
        if let Some(en_v) = force_en {
            enabled_opt = Some(en_v);
        }
        norm
    });
    if let Some(ref cc) = tcp_cc_opt {
        if !is_valid_uci_section(cc) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid tcp_cc", request_id);
        }
    }
    let canonical_aql_opt = match aql_opt {
        Some(ref aql) => match map_aql_mode_for_lowlat(aql) {
            Some(c) => Some(c.to_string()),
            None => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "aql_mode must be auto|balanced|lowlat|gaming|throughput",
                    request_id,
                );
            }
        },
        None => None,
    };

    if let Some(v) = enabled_opt {
        map.insert("enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(ref p) = profile_opt {
        map.insert("profile".to_string(), p.clone());
    }
    if let Some(up) = up_bits_opt {
        map.insert("upload_bit_s".to_string(), up.to_string());
    }
    if let Some(dn) = dn_bits_opt {
        map.insert("download_bit_s".to_string(), dn.to_string());
    }
    if let Some(v) = autorate_opt {
        map.insert("autorate".to_string(), if v { "true" } else { "false" }.to_string());
    }
    let next_strict_mask_opt = if strict_mask_opt.is_some() || strict_q0_opt.is_some() {
        let base_mask = if let Some(m) = strict_mask_opt {
            m
        } else {
            let live_uci = is_live_openwrt_host(tx_state_dir)
                .then(|| parse_uci_file(Path::new("/etc/config/sqm-npu")));
            let live_global = live_uci.as_deref().and_then(|secs| {
                secs.iter().find(|s| {
                    s.name == "wan"
                        || s.stype == "wan"
                        || s.stype == "global"
                        || s.stype == "sqm"
                        || s.stype == "qos"
                })
            });
            let effective_is_smart = profile_opt
                .as_deref()
                .or_else(|| map.get("profile").map(String::as_str))
                .map(|p| !p.eq_ignore_ascii_case("balanced"))
                .unwrap_or(true);
            resolve_effective_strict_mask(live_global, &map, effective_is_smart)
        };
        let next_mask = match strict_q0_opt {
            Some(true) => base_mask | 1,
            Some(false) => base_mask & !1,
            None => base_mask,
        };
        map.insert(
            "strict_q0".to_string(),
            if (next_mask & 1) != 0 { "true" } else { "false" }.to_string(),
        );
        map.insert("strict_mask".to_string(), next_mask.to_string());
        Some(next_mask)
    } else {
        None
    };
    if let Some(ref cc) = tcp_cc_opt {
        map.insert("tcp_cc".to_string(), cc.clone());
    }
    if let Some(ref aql) = canonical_aql_opt {
        map.insert("aql_mode".to_string(), aql.clone());
    }
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let upload_kbps = up_bits_opt.map(|b| b / 1000);
    let download_kbps = dn_bits_opt.map(|b| b / 1000);
    let mut applied_live = false;

    if is_live_openwrt_host(tx_state_dir) {
        let mut sets: Vec<(&str, String)> = Vec::new();
        let _ = run_uci_set_kv("sqm-npu.wan", "wan");
        if let Some(v) = enabled_opt {
            sets.push(("sqm-npu.wan.enabled", if v { "1" } else { "0" }.to_string()));
        }
        if let Some(ref p) = profile_opt {
            if p != "off" {
                sets.push(("sqm-npu.wan.profile", p.clone()));
            }
        }
        if let Some(uk) = upload_kbps {
            sets.push(("sqm-npu.wan.upload", uk.to_string()));
        }
        if let Some(dk) = download_kbps {
            sets.push(("sqm-npu.wan.download", dk.to_string()));
        }
        if let Some(v) = autorate_opt {
            sets.push(("sqm-npu.wan.autorate", if v { "1" } else { "0" }.to_string()));
        }
        if let Some(next_mask) = next_strict_mask_opt {
            sets.push((
                "sqm-npu.wan.strict_q0",
                if (next_mask & 1) != 0 { "1" } else { "0" }.to_string(),
            ));
            sets.push(("sqm-npu.wan.strict_mask", next_mask.to_string()));
        }
        if let Some(ref aql) = canonical_aql_opt {
            sets.push(("sqm-npu.wan.aql_mode", aql.clone()));
        }
        if !sets.is_empty() {
            let reload = if enabled_opt == Some(false) {
                Some(("/usr/sbin/sqm-npu-ctl", &["stop"][..]))
            } else {
                Some(("/usr/sbin/sqm-npu-ctl", &["apply"][..]))
            };
            if let Err(e) = crate::live_hw::apply_uci_live(None, "sqm-npu", &sets, reload) {
                return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
            }
        }
        if let Some(ref aql) = canonical_aql_opt {
            spawn_detached("/usr/sbin/zte-lowlat", &["set-aql", aql]);
        }
        if let Some(ref cc) = tcp_cc_opt {
            let avail = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
                .unwrap_or_default();
            if avail.split_ascii_whitespace().any(|tok| tok == cc) {
                let _ = fs::write("/proc/sys/net/ipv4/tcp_congestion_control", format!("{cc}\n"));
            }
        }
        let _ = fs::remove_file(&path);
        applied_live = true;
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::True,
        if applied_live {
            "8-queue QoS profile committed to UCI sqm-npu and applied to NPU/lowlat/sysctl"
        } else {
            "8-queue QoS profile persisted for deterministic executor reconciliation"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    if let Some(ref p) = profile_opt {
        w.kv_str("profile", p);
    }
    if let Some(ref aql) = canonical_aql_opt {
        w.kv_str("aql_mode", aql);
    }
    if let Some(uk) = upload_kbps {
        w.kv_u64("upload_kbps", uk);
    }
    if let Some(dk) = download_kbps {
        w.kv_u64("download_kbps", dk);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn fnv1a_64_hex(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn app_override_uci_sec(app_id: &str) -> String {
    if !app_id.is_empty()
        && app_id.len() <= 24
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        format!("ferro_app_{app_id}")
    } else {
        format!("ferro_app_h{}", fnv1a_64_hex(app_id))
    }
}

fn normalize_qos_queue(q: &str, action: &str) -> String {
    let qt = q.trim().to_ascii_uppercase();
    if qt.len() == 2 && qt.starts_with('Q') && (b'0'..=b'7').contains(&qt.as_bytes()[1]) {
        return qt;
    }
    match action {
        "prioritize" | "priority" => "Q1".to_string(),
        "block" | "rate_limit" | "limit" => "Q7".to_string(),
        _ => "Q4".to_string(),
    }
}

#[derive(Clone, Debug)]
struct AppOverrideEntry {
    app_id: String,
    action: String,
    upload_bit_s: u64,
    download_bit_s: u64,
    reason: String,
    queue: String,
    source: &'static str,
}

fn collect_app_overrides(
    uci: &[UciSection],
    tx_state_dir: &Path,
) -> Vec<AppOverrideEntry> {
    let mut by_id: BTreeMap<String, AppOverrideEntry> = BTreeMap::new();

    // 1. Load persistent UCI `config app_limit` (native sqm-npu L7 rate limits)
    for sec in uci.iter().filter(|s| s.stype == "app_limit" && s.opt_bool("enabled", true)) {
        let Some(aid) = sec.opt("app_id").filter(|s| !s.is_empty() && *s != "0") else {
            continue;
        };
        let up_b = sec
            .opt("up_kbps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(1000);
        let dn_b = sec
            .opt("down_kbps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(1000);
        by_id.insert(
            aid.to_string(),
            AppOverrideEntry {
                app_id: aid.to_string(),
                action: "rate_limit".to_string(),
                upload_bit_s: up_b,
                download_bit_s: dn_b,
                reason: sec.opt("name").unwrap_or("uci_app_limit").to_string(),
                queue: "Q7".to_string(),
                source: "uci",
            },
        );
    }

    // 2. Load persistent UCI `config app_rule` (FerroOS 4.0 Issue #25 overrides)
    for sec in uci.iter().filter(|s| s.stype == "app_rule" && s.opt_bool("enabled", true)) {
        let aid = sec.opt("app_id").unwrap_or(&sec.name);
        let act = sec.opt("action").unwrap_or("observe");
        if !matches!(
            act,
            "ignore" | "block" | "rate_limit" | "limit" | "prioritize" | "priority"
        ) {
            continue;
        }
        let up_b = sec
            .opt("upload_bit_s")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let dn_b = sec
            .opt("download_bit_s")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        by_id.insert(
            aid.to_string(),
            AppOverrideEntry {
                app_id: aid.to_string(),
                action: act.to_string(),
                upload_bit_s: up_b,
                download_bit_s: dn_b,
                reason: sec
                    .opt("reason")
                    .unwrap_or("operator_false_positive_override")
                    .to_string(),
                queue: sec.opt("queue").unwrap_or("").to_string(),
                source: "uci",
            },
        );
    }

    // 3. Merge runtime TSV overrides (used in synthetic sysroot tests & pending shadow state)
    for row in load_tsv_rows(&tx_state_dir.join("app_overrides.tsv")) {
        if row.len() >= 2 {
            let aid = row[0].clone();
            by_id.insert(
                aid.clone(),
                AppOverrideEntry {
                    app_id: aid,
                    action: row[1].clone(),
                    upload_bit_s: row.get(2).and_then(|s| s.parse().ok()).unwrap_or(0),
                    download_bit_s: row.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
                    reason: row.get(4).cloned().unwrap_or_default(),
                    queue: row.get(5).cloned().unwrap_or_default(),
                    source: "runtime",
                },
            );
        }
    }

    by_id.into_values().collect()
}

pub fn handle_traffic_apps_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    let app_rules: Vec<&UciSection> = uci
        .iter()
        .filter(|s| s.stype == "app_rule" || s.stype == "app")
        .collect();
    let oaf_stats_path = resolve_in_sysroot(sysroot, "/tmp/sqm-oaf-stats.json");
    let oaf_raw = fs::read_to_string(&oaf_stats_path).ok();
    let overrides = collect_app_overrides(&uci, tx_state_dir);
    let override_by_key: BTreeMap<String, &AppOverrideEntry> = overrides
        .iter()
        .map(|o| (o.app_id.clone(), o))
        .collect();
    let ignored_apps: Vec<&str> = overrides
        .iter()
        .filter(|o| o.action == "ignore")
        .map(|o| o.app_id.as_str())
        .collect();

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || oaf_raw.is_some() || !overrides.is_empty(),
        HwProgrammed::NotApplicable,
        "DNS/SNI/narrow-port app classification & Issue #25 manual override table",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("classification_mode", "dns_nftset_sni_narrow_port");
    w.kv_bool("heavy_software_dpi_enabled", false);
    w.kv_str("signature_audit", "issue_25_wide_udp_removed");
    w.key_arr("apps");
    for r in &app_rules {
        let aid = r.opt("app_id").unwrap_or(&r.name);
        let nm = r.opt("name").unwrap_or(&r.name);
        let base_action = r.opt("action").unwrap_or("observe");
        let base_queue = r.opt("queue").unwrap_or("Q4");
        let ov = override_by_key
            .get(aid)
            .or_else(|| override_by_key.get(nm))
            .copied();
        let override_action = ov.map(|o| o.action.as_str()).unwrap_or("");
        let ignored = override_action == "ignore" || base_action == "ignore";
        let eff_action = if !override_action.is_empty() {
            override_action
        } else {
            base_action
        };
        let eff_queue = ov
            .filter(|o| !o.queue.is_empty())
            .map(|o| o.queue.as_str())
            .unwrap_or(base_queue);

        w.begin_obj();
        w.kv_str("app_id", aid);
        w.kv_str("name", nm);
        w.kv_str("category", r.opt("category").unwrap_or("custom"));
        w.kv_str("action", eff_action);
        w.kv_str("queue", eff_queue);
        w.kv_str("match_source", r.opt("match_source").unwrap_or("dns_nftset"));
        w.kv_bool("ignored", ignored);
        w.kv_str("override_action", override_action);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("overrides");
    for ov in &overrides {
        w.begin_obj();
        w.kv_str("app_id", &ov.app_id);
        w.kv_str("action", &ov.action);
        w.kv_bool("ignored", ov.action == "ignore");
        w.kv_u64("upload_bit_s", ov.upload_bit_s);
        w.kv_u64("download_bit_s", ov.download_bit_s);
        w.kv_str("reason", &ov.reason);
        w.kv_str("queue", &ov.queue);
        w.kv_str("source", ov.source);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("ignored_apps");
    for id in &ignored_apps {
        w.val_str(id);
    }
    w.end_arr();
    let sqm_live = crate::live_hw::fetch_sqm_status_json(sysroot);
    w.kv_bool("oaf_runtime_stats_present", oaf_raw.is_some() || sqm_live.is_some());
    if let Some(ref sqm_json) = sqm_live {
        w.kv_raw("sqm_live", sqm_json);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Resolve a numeric OAF `app_id` directly (`"5018"` / `"oaf:5018"`) or by looking up
/// application name (e.g. `"抖音"`, `"影音流媒 · 抖音"`) in `oaf.db`.
fn resolve_oaf_app_id(sysroot: Option<&Path>, raw: &str) -> Option<(u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("oaf:")
        .or_else(|| trimmed.strip_prefix("app:"))
        .unwrap_or(trimmed);
    let db_path = resolve_in_sysroot(sysroot, ZTE_OAF_DB_DEFAULT_PATH);
    let db_bytes = fs::read(&db_path).ok();
    let db = db_bytes.as_deref().and_then(|b| ZoafDb::from_bytes(b).ok());

    if let Ok(aid) = stripped.parse::<u16>() {
        if aid > 0 {
            let name = db
                .as_ref()
                .and_then(|d| {
                    d.apps()
                        .iter()
                        .find(|m| m.app_id == aid)
                        .map(|m| d.str_at(m.name).to_string())
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| aid.to_string());
            return Some((aid, name));
        }
    }

    let db = db?;
    let short_needle = trimmed
        .rsplit_once('·')
        .map(|(_, r)| r.trim())
        .unwrap_or(trimmed);
    for meta in db.apps() {
        if meta.app_id == 0 {
            continue;
        }
        let name = db.str_at(meta.name).trim();
        if name.eq_ignore_ascii_case(trimmed) || name.eq_ignore_ascii_case(short_needle) {
            return Some((meta.app_id, name.to_string()));
        }
    }
    None
}

fn apply_live_traffic_app_override(
    app_id: &str,
    numeric_aid: Option<u16>,
    display_name: &str,
    action: &str,
    up_bit_s: u64,
    dn_bit_s: u64,
    reason: &str,
    queue: &str,
) -> Result<i32, String> {
    let sec = app_override_uci_sec(app_id);
    let up_kbps = (up_bit_s.saturating_add(999)) / 1000;
    let dn_kbps = (dn_bit_s.saturating_add(999)) / 1000;
    let label = if display_name.is_empty() { app_id } else { display_name };

    if action == "clear" {
        let _ = run_uci_quiet(&["delete", &format!("sqm-npu.{sec}")]);
        if let Some(aid) = numeric_aid {
            let _ = run_uci_quiet(&["delete", &format!("sqm-npu.al_any_a{aid}")]);
        }
        run_uci(&["commit", "sqm-npu"])?;
        let mut exit_code = 0i32;
        if let Some(aid) = numeric_aid {
            if Path::new("/usr/sbin/sqm-npu-ctl").exists() {
                let target = format!("app:{aid}");
                let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
                    "/usr/sbin/sqm-npu-ctl",
                    &["app-limit", "del", &target, "any"],
                    3000,
                )?;
                exit_code = code;
                if code != 0 {
                    return Err(format!(
                        "sqm-npu-ctl app-limit del {target} exited {code}: {}",
                        stderr.trim()
                    ));
                }
            }
        }
        spawn_detached("/usr/sbin/sqm-npu-ctl", &["apply"]);
        return Ok(exit_code);
    }

    let eff_queue = normalize_qos_queue(queue, action);
    run_uci_set_kv(&format!("sqm-npu.{sec}"), "app_rule")?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.enabled"), "1")?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.app_id"), app_id)?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.name"), label)?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.action"), action)?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.queue"), &eff_queue)?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.upload_bit_s"), &up_bit_s.to_string())?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.download_bit_s"), &dn_bit_s.to_string())?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.reason"), reason)?;

    if let Some(aid) = numeric_aid {
        if matches!(action, "rate_limit" | "limit") && (up_kbps > 0 || dn_kbps > 0) {
            let lsec = format!("al_any_a{aid}");
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}"), "app_limit");
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.enabled"), "1");
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.app_id"), &aid.to_string());
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.cat_id"), "0");
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.mac"), "");
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.up_kbps"), &up_kbps.to_string());
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.down_kbps"), &dn_kbps.to_string());
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.name"), label);
        } else {
            let _ = run_uci_quiet(&["delete", &format!("sqm-npu.al_any_a{aid}")]);
        }
    }

    run_uci(&["commit", "sqm-npu"])?;

    let mut exit_code = 0i32;
    if let Some(aid) = numeric_aid {
        if Path::new("/usr/sbin/sqm-npu-ctl").exists() {
            let target = format!("app:{aid}");
            let (code, _, stderr) =
                if matches!(action, "rate_limit" | "limit") && (up_kbps > 0 || dn_kbps > 0) {
                    let up_s = up_kbps.to_string();
                    let dn_s = dn_kbps.to_string();
                    crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/sqm-npu-ctl",
                        &["app-limit", "set", &target, "any", &up_s, &dn_s, label],
                        3000,
                    )?
                } else {
                    crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/sqm-npu-ctl",
                        &["app-limit", "del", &target, "any"],
                        3000,
                    )?
                };
            exit_code = code;
            if code != 0 {
                return Err(format!(
                    "sqm-npu-ctl app-limit ({target}) exited {code}: {}",
                    stderr.trim()
                ));
            }
        }
    }
    if action != "ignore" {
        spawn_detached("/usr/sbin/sqm-npu-ctl", &["apply"]);
    }
    Ok(exit_code)
}

pub fn handle_traffic_apps_override(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    is_delete: bool,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let raw_app_id = req
        .query_param("app_id")
        .map(|s| s.to_string())
        .or_else(|| extract_json_str_flex(body, "app_id"))
        .or_else(|| extract_json_string(body, "app_name"))
        .unwrap_or_default();
    let raw_app_id = clean_tsv_cell(&raw_app_id);
    if raw_app_id.is_empty() || !is_valid_uci_value(&raw_app_id) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing or invalid app_id", request_id);
    }
    let resolved = resolve_oaf_app_id(None, &raw_app_id);
    let numeric_aid = resolved.as_ref().map(|(id, _)| *id);
    let app_id = numeric_aid
        .map(|id| id.to_string())
        .unwrap_or_else(|| raw_app_id.clone());
    let display_name = extract_json_string(body, "app_name")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| resolved.as_ref().map(|(_, n)| n.clone()))
        .unwrap_or_else(|| raw_app_id.clone());
    let action = if is_delete {
        "clear".to_string()
    } else {
        extract_json_string(body, "action").unwrap_or_else(|| "ignore".to_string())
    };
    if !matches!(
        action.as_str(),
        "ignore" | "block" | "rate_limit" | "limit" | "prioritize" | "priority" | "clear"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be one of ignore|block|rate_limit|prioritize|clear",
            request_id,
        );
    }
    let up = extract_json_u64_flex(body, "upload_bit_s")
        .or_else(|| extract_json_u64_flex(body, "up_kbps").map(|k| k.saturating_mul(1000)))
        .unwrap_or(0);
    let dn = extract_json_u64_flex(body, "download_bit_s")
        .or_else(|| extract_json_u64_flex(body, "down_kbps").map(|k| k.saturating_mul(1000)))
        .unwrap_or(0);
    let reason = clean_tsv_cell(
        &extract_json_string(body, "reason")
            .unwrap_or_else(|| "operator_false_positive_override".to_string()),
    );
    let queue = normalize_qos_queue(&extract_json_string(body, "queue").unwrap_or_default(), &action);
    if !is_valid_uci_value(&reason) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid reason", request_id);
    }

    let path = tx_state_dir.join("app_overrides.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| {
        let first = r.first().map(|s| s.as_str());
        first != Some(app_id.as_str()) && first != Some(raw_app_id.as_str())
    });
    if action != "clear" {
        rows.push(vec![
            app_id.clone(),
            action.clone(),
            up.to_string(),
            dn.to_string(),
            reason.clone(),
            queue.clone(),
        ]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let mut applied_live = false;
    let mut exit_code = 0i32;
    if is_live_openwrt_host(tx_state_dir) {
        match apply_live_traffic_app_override(
            &app_id,
            numeric_aid,
            &display_name,
            &action,
            up,
            dn,
            &reason,
            &queue,
        ) {
            Ok(rc) => {
                exit_code = rc;
                let _ = fs::remove_file(&path);
                applied_live = true;
            }
            Err(e) => return HttpResponse::error_json(502, "SQM_APP_LIMIT_ERROR", &e, request_id),
        }
    }

    let receipt = build_write_receipt(
        board,
        if applied_live && action != "ignore" {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if applied_live {
            format!("app override {app_id} -> {action} committed to UCI sqm-npu and applied (exit={exit_code})")
        } else {
            format!("app override {app_id} -> {action} persisted (Issue #25 false-positive guard)")
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("app_id", &app_id);
    if let Some(aid) = numeric_aid {
        w.kv_u64("resolved_app_id", aid as u64);
    } else {
        w.kv_null("resolved_app_id");
    }
    w.kv_str("app_name", &display_name);
    w.kv_str("action", &action);
    w.kv_str("queue", &queue);
    w.kv_bool("ignored", action == "ignore");
    w.kv_bool("applied_live", applied_live);
    w.kv_i64("exit_code", exit_code as i64);
    w.kv_u64("override_count", rows.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_traffic_lowlat(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_lowlat"));
    let fw = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let sec = uci.first();
    let fullcone = fw
        .iter()
        .find(|s| s.stype == "defaults")
        .map(|d| d.opt_bool("fullcone", false))
        .unwrap_or(false);
    let tcp_cc = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_congestion_control",
    ))
    .unwrap_or_else(|| "cubic".to_string());

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !fw.is_empty(),
        HwProgrammed::NotApplicable,
        "low-latency TCP CC / FullCone / queue shaping state",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    w.kv_str("profile", sec.and_then(|s| s.opt("profile")).unwrap_or("standard"));
    w.kv_str("tcp_cc", &tcp_cc);
    w.kv_bool("fullcone_nat", fullcone);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_traffic_routing_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    let name = extract_json_string(body, "name").unwrap_or_else(|| "pbr_rule".to_string());
    let target_wan = extract_json_string(body, "target_wan")
        .or_else(|| extract_json_string(body, "wan"))
        .unwrap_or_else(|| "wan0".to_string());
    let match_expr = extract_json_string(body, "match")
        .or_else(|| extract_json_string(body, "domain"))
        .or_else(|| extract_json_string(body, "cidr"))
        .unwrap_or_else(|| "default".to_string());

    let path = tx_state_dir.join("policy_routing.tsv");
    let mut rows = load_tsv_rows(&path);
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
    if action != "delete" {
        rows.push(vec![name.clone(), target_wan.clone(), match_expr.clone()]);
    }
    if let Err(e) = save_tsv_rows(&path, &rows) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        if action == "delete" {
            format!("PBR rule '{name}' removed from disjoint meta-mark plane")
        } else {
            format!("PBR rule '{name}' -> {target_wan} staged on disjoint meta-mark plane")
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("action", &action);
    w.kv_str("name", &name);
    w.kv_str("target_wan", &target_wan);
    w.kv_str("match", &match_expr);
    w.kv_str("mark_plane", "meta_mark_0x000000ff_disjoint_from_sqm_ct_mark");
    w.kv_u64("rule_count", rows.len() as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// M2 WAN (`/api/wan/{pon,interfaces,ipv6,iptv,tunnels}`)
// ============================================================================

pub fn has_pon_hardware_node(sysroot: Option<&Path>) -> bool {
    let dt_pon_1 = resolve_in_sysroot(sysroot, "/proc/device-tree/soc/pon@17000000");
    let dt_pon_2 = resolve_in_sysroot(sysroot, "/proc/device-tree/soc/pon");
    let net_pon = resolve_in_sysroot(sysroot, "/sys/class/net/pon");
    dt_pon_1.exists() || dt_pon_2.exists() || net_pon.exists()
}

const PON_DT_CANDIDATE_DIRS: &[&str] = &[
    "/sys/firmware/devicetree/base/soc/ethernet@19000000/pon",
    "/sys/firmware/devicetree/base/soc/nppt@19000000/pon",
    "/proc/device-tree/soc/ethernet@19000000/pon",
    "/proc/device-tree/soc/nppt@19000000/pon",
];

fn detect_pon_capabilities(
    sysroot: Option<&Path>,
    sec: Option<&UciSection>,
) -> (bool, bool, Vec<&'static str>) {
    let dt_dir = PON_DT_CANDIDATE_DIRS
        .iter()
        .map(|p| resolve_in_sysroot(sysroot, p))
        .find(|p| p.is_dir());

    let dual_bob = dt_dir
        .as_ref()
        .is_some_and(|d| d.join("zte,gpon-i2c").exists() || d.join("gpon-txp-gpios").exists());

    let is_n6 = zte_sys::pon::is_n6(&resolve_in_sysroot(sysroot, "/proc/device-tree/compatible"));

    let mut sym10g = is_n6
        || sec.and_then(|s| s.opt("symmetric_10g")) == Some("1")
        || dt_dir
            .as_ref()
            .is_some_and(|d| d.join("zte,symmetric-10g-bosa").exists());
    if !sym10g {
        if let Ok(calib) =
            fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/zte-pon-calib.state"))
        {
            for line in calib.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "calib_chip" {
                        let chip = v.trim();
                        if chip == "GN28L96"
                            || chip.starts_with("GN28L98")
                            || chip.starts_with("HN28L99")
                            || chip.starts_with("UX3362")
                        {
                            sym10g = true;
                        }
                        break;
                    }
                }
            }
        }
    }

    if let Some(ref d) = dt_dir {
        if let Ok(raw) = fs::read(d.join("zte,supported-pon-modes")) {
            let mut modes = Vec::new();
            for chunk in raw.split(|&b| b == 0 || b == b',' || b.is_ascii_whitespace()) {
                if chunk.is_empty() {
                    continue;
                }
                if let Ok(tok) = std::str::from_utf8(chunk) {
                    if let Some(m) = zte_sys::pon::parse_mode(tok) {
                        let name = zte_sys::pon::mode_name(m);
                        if !modes.contains(&name) {
                            modes.push(name);
                        }
                    }
                }
            }
            if !modes.is_empty() {
                return (dual_bob, sym10g, modes);
            }
        }
    }

    if is_n6 {
        return (dual_bob, true, vec!["xgpon", "xgspon", "10gepon_sym"]);
    }

    let aux_epon = dt_dir
        .as_ref()
        .is_some_and(|d| d.join("zte,aux-bob-epon").exists());
    let mut modes = vec!["xgpon"];
    if dual_bob {
        modes.push("gpon");
    }
    if sym10g {
        modes.push("xgspon");
    }
    if dual_bob && aux_epon {
        modes.push("epon");
    }
    modes.push("10gepon_asym");
    if sym10g {
        modes.push("10gepon_sym");
    }
    (dual_bob, sym10g, modes)
}

fn read_pon_apply_state(sysroot: Option<&Path>) -> String {
    let raw = read_sys_str(&resolve_in_sysroot(sysroot, "/var/run/zte-pon-apply.state"));
    match raw.as_deref() {
        Some("pending") => "pending".to_string(),
        Some("failed") => "failed".to_string(),
        _ => "idle".to_string(),
    }
}

fn resolve_pon_staged_or_uci(
    persisted: &BTreeMap<String, String>,
    key: &str,
    uci_val: Option<&str>,
    default: &str,
) -> String {
    match persisted.get(key) {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => uci_val.unwrap_or(default).to_string(),
    }
}

fn classify_enh_sec_psk_kind(raw: &str) -> &'static str {
    let t = raw.trim();
    if t.is_empty() {
        ""
    } else if t.eq_ignore_ascii_case("sn_sn") {
        "sn_sn"
    } else if t.eq_ignore_ascii_case("zero") {
        "zero"
    } else {
        "custom"
    }
}

fn normalize_oam_operator_token(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ctc" | "ct" => Some("ctc"),
        "cmcc" | "cm" => Some("cmcc"),
        "cucc" | "cu" => Some("cucc"),
        "standard" | "std" => Some("standard"),
        _ => None,
    }
}

pub fn handle_wan_pon_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/pon"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_pon"));
    }
    let persisted = load_tsv_map(&tx_state_dir.join("pon_state.tsv"));
    let sec = uci
        .iter()
        .find(|s| s.name == "main")
        .or_else(|| uci.first());
    let pon_hw = has_pon_hardware_node(sysroot);
    let runtime_json = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/zte_pon_status.json")).ok();
    let live_pon = crate::live_hw::fetch_pon_detail(sysroot);

    let enabled = match persisted.get("enabled").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec.map(|s| s.opt_bool("enabled", true)).unwrap_or(true),
    };
    let mode = persisted
        .get("mode")
        .filter(|v| !v.is_empty() && v.as_str() != "auto")
        .cloned()
        .or_else(|| {
            sec.and_then(|s| s.opt("mode"))
                .filter(|v| !v.is_empty() && *v != "auto")
                .map(|v| v.to_string())
        })
        .or_else(|| {
            live_pon
                .as_ref()
                .filter(|p| !p.mode.is_empty() && p.mode != "auto")
                .map(|p| p.mode.clone())
        })
        .unwrap_or_else(|| "xgpon".to_string());
    let gemport = sec
        .and_then(|s| s.opt("gemport"))
        .filter(|v| !v.is_empty())
        .unwrap_or("auto")
        .to_string();
    let loid = match persisted.get("loid") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("loid").map(|v| v.to_string()))
            .or_else(|| {
                live_pon
                    .as_ref()
                    .filter(|p| !p.active_loid.is_empty())
                    .map(|p| p.active_loid.clone())
            })
            .unwrap_or_default(),
    };
    let sn = match persisted.get("serial_number") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| {
                s.opt("serial_number")
                    .or_else(|| s.opt("sn"))
                    .map(|v| v.to_string())
            })
            .or_else(|| {
                live_pon
                    .as_ref()
                    .filter(|p| !p.active_sn.is_empty())
                    .map(|p| p.active_sn.clone())
            })
            .unwrap_or_default(),
    };
    let macaddr = resolve_pon_staged_or_uci(
        &persisted,
        "macaddr",
        sec.and_then(|s| s.opt("macaddr")),
        "",
    );
    let operator_id = resolve_pon_staged_or_uci(
        &persisted,
        "operator_id",
        sec.and_then(|s| s.opt("operator_id")),
        "",
    );
    let oam_operator = resolve_pon_staged_or_uci(
        &persisted,
        "oam_operator",
        sec.and_then(|s| s.opt("oam_operator").or_else(|| s.opt("operator"))),
        "ctc",
    )
    .to_ascii_lowercase();
    let operator_compat = persisted
        .get("operator")
        .cloned()
        .unwrap_or_else(|| oam_operator.clone());

    let vendor_id = resolve_pon_staged_or_uci(
        &persisted,
        "vendor_id",
        sec.and_then(|s| s.opt("vendor_id")),
        "",
    );
    let equipment_id = resolve_pon_staged_or_uci(
        &persisted,
        "equipment_id",
        sec.and_then(|s| s.opt("equipment_id")),
        "",
    );
    let hardware_version = resolve_pon_staged_or_uci(
        &persisted,
        "hardware_version",
        sec.and_then(|s| s.opt("hardware_version")),
        "",
    );
    let software_version_a = resolve_pon_staged_or_uci(
        &persisted,
        "software_version_a",
        sec.and_then(|s| s.opt("software_version_a").or_else(|| s.opt("software_version"))),
        "",
    );
    let software_version_b = resolve_pon_staged_or_uci(
        &persisted,
        "software_version_b",
        sec.and_then(|s| s.opt("software_version_b").or_else(|| s.opt("software_version"))),
        "",
    );
    let omcc_version = resolve_pon_staged_or_uci(
        &persisted,
        "omcc_version",
        sec.and_then(|s| s.opt("omcc_version")),
        "",
    );
    let ge_ports_str = resolve_pon_staged_or_uci(
        &persisted,
        "ge_ports",
        sec.and_then(|s| s.opt("ge_ports")),
        "",
    );
    let ge_ports = ge_ports_str.parse::<u64>().ok().filter(|&v| (1..=8).contains(&v));
    let disable_enhanced_security = match persisted.get("disable_enhanced_security").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .map(|s| s.opt_bool("disable_enhanced_security", false))
            .unwrap_or(false),
    };
    let enh_sec_mode = resolve_pon_staged_or_uci(
        &persisted,
        "enh_sec_mode",
        sec.and_then(|s| s.opt("enh_sec_mode")),
        "",
    );
    let omci_tx_mode = resolve_pon_staged_or_uci(
        &persisted,
        "omci_tx_mode",
        sec.and_then(|s| s.opt("omci_tx_mode")),
        "",
    );
    let omci_ik_mode = resolve_pon_staged_or_uci(
        &persisted,
        "omci_ik_mode",
        sec.and_then(|s| s.opt("omci_ik_mode")),
        "",
    );
    let auto_calibrate = match persisted.get("auto_calibrate").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .map(|s| s.opt_bool("auto_calibrate", true))
            .unwrap_or(true),
    };
    let device = resolve_pon_staged_or_uci(
        &persisted,
        "device",
        sec.and_then(|s| s.opt("device")),
        "",
    );
    let i2c_bus_str = resolve_pon_staged_or_uci(
        &persisted,
        "i2c_bus",
        sec.and_then(|s| s.opt("i2c_bus")),
        "",
    );
    let i2c_bus = i2c_bus_str.parse::<u64>().ok().filter(|&v| v <= 15);
    let ctc_oui = resolve_pon_staged_or_uci(
        &persisted,
        "ctc_oui",
        sec.and_then(|s| s.opt("ctc_oui")),
        "",
    );
    let epon_auth_mode = resolve_pon_staged_or_uci(
        &persisted,
        "epon_auth_mode",
        sec.and_then(|s| s.opt("epon_auth_mode")),
        "",
    );

    // Strict secret presence booleans (NEVER echo plaintext credentials!)
    let has_loid_password = match persisted.get("has_loid_password").map(String::as_str) {
        Some("1") => true,
        Some("0") => false,
        _ => sec
            .and_then(|s| s.opt("loid_password").or_else(|| s.opt("loid_passwd")))
            .is_some_and(|v| !v.is_empty()),
    };
    let has_registration_id = match persisted.get("has_registration_id").map(String::as_str) {
        Some("1") => true,
        Some("0") => false,
        _ => sec
            .and_then(|s| {
                s.opt("registration_id")
                    .or_else(|| s.opt("reg_id"))
                    .or_else(|| s.opt("regid"))
            })
            .is_some_and(|v| !v.is_empty()),
    };
    let enh_sec_psk_kind = match persisted.get("enh_sec_psk_kind").map(String::as_str) {
        Some("__CLEARED__") => String::new(),
        Some(v) => v.to_string(),
        None => sec
            .and_then(|s| s.opt("enh_sec_psk").or_else(|| s.opt("enh_custom_psk")))
            .map(classify_enh_sec_psk_kind)
            .unwrap_or("")
            .to_string(),
    };
    let has_enh_sec_psk = match persisted.get("has_enh_sec_psk").map(String::as_str) {
        Some("1") => true,
        Some("0") => false,
        _ => !enh_sec_psk_kind.is_empty(),
    };

    // Zero-fork factory identity (NEVER emit factory regid/loid/loid_passwd!)
    let factory_cache = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/zte-pon-factory"))
        .ok()
        .and_then(|txt| parse_factory_cache_str(&txt));
    let (dual_bob, sym10g, supported_modes) = detect_pon_capabilities(sysroot, sec);
    let apply_state = read_pon_apply_state(sysroot);

    let o_state = live_pon
        .as_ref()
        .filter(|p| !p.o_state.is_empty())
        .map(|p| p.o_state.clone())
        .or_else(|| runtime_json.as_deref().and_then(|j| extract_json_string(j, "o_state")))
        .unwrap_or_else(|| if pon_hw { "O1".to_string() } else { "NOT_PRESENT".to_string() });
    let o_state_label = live_pon
        .as_ref()
        .filter(|p| !p.o_state_label.is_empty())
        .map(|p| p.o_state_label.clone())
        .unwrap_or_else(|| o_state.clone());

    let has_direct = live_pon.as_ref().and_then(|p| p.rx_dbm).is_some() || runtime_json.is_some();
    let is_o5 = o_state == "O5";

    let receipt = Receipt5D {
        config_saved: !uci.is_empty() || !persisted.is_empty(),
        runtime_applied: pon_hw && has_direct,
        hw_programmed: if pon_hw && is_o5 {
            HwProgrammed::True
        } else if pon_hw {
            HwProgrammed::Unknown
        } else {
            HwProgrammed::NotApplicable
        },
        evidence_verified: if has_direct {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if is_o5 && has_direct {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Observed
        },
        health: HealthStatus::Healthy,
        evidence: if has_direct {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: if pon_hw {
            board.board_maturity
        } else {
            SupportLevel::Unsupported
        },
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: if pon_hw {
            format!("PON {mode} {o_state_label}")
        } else {
            "no PON hardware node present on this board/sysroot".to_string()
        },
    };

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("pon_hardware_present", pon_hw);
    w.kv_bool("enabled", enabled);
    w.kv_str("mode", &mode);
    w.kv_str("gemport", &gemport);
    w.kv_str("apply_state", &apply_state);
    w.kv_str("o_state", &o_state);
    w.kv_str("o_state_label", &o_state_label);
    w.kv_str("loid", &loid);
    w.kv_bool("has_loid_password", has_loid_password);
    w.kv_str("serial_number", &sn);
    w.kv_bool("has_registration_id", has_registration_id);
    w.kv_str("macaddr", &macaddr);
    w.kv_str("operator_id", &operator_id);
    w.kv_str("oam_operator", &oam_operator);
    w.kv_str("operator", &operator_compat);
    w.kv_str("vendor_id", &vendor_id);
    w.kv_str("equipment_id", &equipment_id);
    w.kv_str("hardware_version", &hardware_version);
    w.kv_str("software_version_a", &software_version_a);
    w.kv_str("software_version_b", &software_version_b);
    w.kv_str("omcc_version", &omcc_version);
    match ge_ports {
        Some(v) => w.kv_u64("ge_ports", v),
        None => w.kv_null("ge_ports"),
    }
    w.kv_bool("disable_enhanced_security", disable_enhanced_security);
    w.kv_str("enh_sec_mode", &enh_sec_mode);
    w.kv_bool("has_enh_sec_psk", has_enh_sec_psk);
    w.kv_str("enh_sec_psk_kind", &enh_sec_psk_kind);
    w.kv_str("omci_tx_mode", &omci_tx_mode);
    w.kv_str("omci_ik_mode", &omci_ik_mode);
    w.kv_bool("auto_calibrate", auto_calibrate);
    w.kv_str("device", &device);
    match i2c_bus {
        Some(v) => w.kv_u64("i2c_bus", v),
        None => w.kv_null("i2c_bus"),
    }
    w.kv_str("ctc_oui", &ctc_oui);
    w.kv_str("epon_auth_mode", &epon_auth_mode);

    // Hardware capabilities
    w.key_obj("capabilities");
    w.kv_bool("dual_bob", dual_bob);
    w.kv_bool("symmetric_10g", sym10g);
    w.key_arr("supported_modes");
    for m in &supported_modes {
        w.val_str(m);
    }
    w.end_arr();
    w.end_obj();

    // Non-secret factory identity (zero regid/loid_passwd leakage)
    w.key_obj("factory");
    if let Some(ref fac) = factory_cache {
        w.kv_bool("valid", fac.valid);
        w.kv_str("sn", &fac.sn);
        w.kv_str("model", &fac.model);
        w.kv_str("hw_ver", &fac.hw_ver);
        w.kv_str("vendor_id", &fac.vendor_id);
        w.kv_str("vssn", &fac.vssn);
        w.kv_str("mac", &fac.mac);
        w.kv_str("pon_mac", &fac.mac);
        w.kv_str("param_part", &fac.param_part);
    } else {
        let fallback_sn = live_pon
            .as_ref()
            .map(|p| p.active_sn.as_str())
            .unwrap_or("");
        let fallback_mac = live_pon
            .as_ref()
            .map(|p| p.pon_mac.as_str())
            .unwrap_or("");
        w.kv_bool("valid", !fallback_sn.is_empty() || !fallback_mac.is_empty());
        w.kv_str("sn", fallback_sn);
        w.kv_str("model", "");
        w.kv_str("hw_ver", "");
        w.kv_str("vendor_id", "");
        w.kv_str("vssn", "");
        w.kv_str("mac", fallback_mac);
        w.kv_str("pon_mac", fallback_mac);
        w.kv_str("param_part", "");
    }
    w.end_obj();

    if let Some(ref lp) = live_pon {
        match lp.onu_id {
            Some(v) => w.kv_u64("onu_id", v),
            None => w.kv_null("onu_id"),
        }
        match lp.eqd {
            Some(v) => w.kv_u64("eqd", v),
            None => w.kv_null("eqd"),
        }
        match lp.los {
            Some(v) => w.kv_bool("los", v),
            None => w.kv_null("los"),
        }
        match lp.tx_laser {
            Some(v) => w.kv_bool("tx_laser", v),
            None => w.kv_null("tx_laser"),
        }
        match lp.pll_lock {
            Some(v) => w.kv_bool("pll_lock", v),
            None => w.kv_null("pll_lock"),
        }
        match lp.cdr_lock {
            Some(v) => w.kv_bool("cdr_lock", v),
            None => w.kv_null("cdr_lock"),
        }
        match lp.sync_lock {
            Some(v) => w.kv_bool("sync_lock", v),
            None => w.kv_null("sync_lock"),
        }
        w.kv_str("auth_status", &lp.auth_status);
        w.kv_str("bosa_model", &lp.bosa_model);
        w.kv_str("pon_mac", &lp.pon_mac);
        if let Some(v) = lp.pon_rx_pkts {
            w.kv_u64("pon_rx_pkts", v);
        }
        if let Some(v) = lp.pon_tx_pkts {
            w.kv_u64("pon_tx_pkts", v);
        }
        if let Some(ref omci_j) = lp.daemon_status_json {
            w.kv_raw("omci", omci_j);
        }
        if let Some(ref dp_j) = lp.daemon_datapath_json {
            w.kv_raw("datapath", dp_j);
        }
    }
    w.key_obj("optical_ddm");
    match live_pon.as_ref().and_then(|p| p.rx_dbm) {
        Some(v) => w.kv_f64("rx_dbm", v, 2),
        None => w.kv_null("rx_dbm"),
    }
    match live_pon.as_ref().and_then(|p| p.tx_dbm) {
        Some(v) => w.kv_f64("tx_dbm", v, 2),
        None => w.kv_null("tx_dbm"),
    }
    match live_pon.as_ref().and_then(|p| p.temp_c) {
        Some(v) => w.kv_f64("temp_c", v, 2),
        None => w.kv_null("temp_c"),
    }
    match live_pon.as_ref().and_then(|p| p.voltage_v) {
        Some(v) => w.kv_f64("voltage_v", v, 3),
        None => w.kv_null("voltage_v"),
    }
    match live_pon.as_ref().and_then(|p| p.bias_ma) {
        Some(v) => w.kv_f64("bias_ma", v, 2),
        None => w.kv_null("bias_ma"),
    }
    w.end_obj();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn zte_pon_mgr_bin() -> &'static str {
    if Path::new("/usr/sbin/zte-pon-mgr").exists() {
        "/usr/sbin/zte-pon-mgr"
    } else {
        "zte-pon-mgr"
    }
}

fn apply_live_pon_mgr() -> Result<String, String> {
    if Path::new("/usr/sbin/zte-pon-mgr").exists() {
        let (code, stdout, stderr) =
            crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-pon-mgr", &["apply"], 20_000)?;
        if code != 0 {
            let detail = stderr.trim();
            return Err(if detail.is_empty() {
                format!("zte-pon-mgr apply exited {code}")
            } else {
                format!("zte-pon-mgr apply failed (exit {code}): {detail}")
            });
        }
        Ok(stdout.trim().to_string())
    } else if Path::new("/etc/init.d/zte-pond").exists() {
        let (code, stdout, stderr) =
            crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zte-pond", &["restart"], 15_000)?;
        if code != 0 {
            let detail = stderr.trim();
            return Err(if detail.is_empty() {
                format!("zte-pond restart exited {code}")
            } else {
                format!("zte-pond restart failed (exit {code}): {detail}")
            });
        }
        Ok(stdout.trim().to_string())
    } else {
        Ok(String::new())
    }
}

fn handle_wan_pon_action(
    action: &str,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let live = is_live_openwrt_host(tx_state_dir);

    if action == "clear_mac" {
        let path = tx_state_dir.join("pon_state.tsv");
        let mut map = load_tsv_map(&path);
        map.insert("macaddr".to_string(), "__CLEARED__".to_string());
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let mut applied_live = false;
        if live {
            let pkg = if Path::new("/etc/config/pon").exists()
                || !Path::new("/etc/config/zte_pon").exists()
            {
                "pon"
            } else {
                "zte_pon"
            };
            let existing = parse_uci_file(Path::new(&format!("/etc/config/{pkg}")));
            let sec = existing
                .iter()
                .find(|s| s.name == "main")
                .or_else(|| existing.first())
                .filter(|s| !s.name.starts_with('@') && is_valid_uci_section(&s.name))
                .map(|s| s.name.clone())
                .unwrap_or_else(|| "main".to_string());
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.macaddr")]);
            if let Err(e) = run_uci(&["commit", pkg]) {
                return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
            }
            if Path::new("/etc/init.d/zte-pon-mac").exists() {
                let _ = crate::live_hw::run_cmd_capture_timeout(
                    "/etc/init.d/zte-pon-mac",
                    &["start"],
                    5000,
                );
            }
            if let Err(e) = apply_live_pon_mgr() {
                return HttpResponse::error_json(500, "PON_APPLY_ERROR", &e, request_id);
            }
            crate::live_hw::invalidate_live_caches_for_pkg("pon");
            let _ = fs::remove_file(&path);
            applied_live = true;
        }
        let receipt = build_write_receipt(
            board,
            HwProgrammed::Unknown,
            if applied_live {
                "PON cloned MAC cleared, restored factory MAC, and zte-pon-mgr apply succeeded"
            } else {
                "PON cloned MAC clear staged"
            },
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_str("action", "clear_mac");
        w.kv_str("macaddr", "");
        w.kv_bool("applied_live", applied_live);
        w.kv_str(
            "message",
            if applied_live {
                "已清除克隆 MAC 并恢复出厂 MAC"
            } else {
                "已暂存清除克隆 MAC 操作"
            },
        );
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let (subcmd, timeout_ms, invalidate_cache): (&str, u64, bool) = match action {
        "reregister" | "register" => ("register", 15_000, true),
        "reinit" => ("reinit", 20_000, true),
        "omci_capture" => ("capture-omci-json", 10_000, false),
        "events" => ("events", 10_000, false),
        "peers" => ("peers-json", 10_000, false),
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be save|reregister|register|reinit|omci_capture|events|peers|clear_mac",
                request_id,
            );
        }
    };

    let mut applied_live = false;
    let mut raw_output = String::new();
    if live {
        let bin = zte_pon_mgr_bin();
        match crate::live_hw::run_cmd_capture_timeout(bin, &[subcmd], timeout_ms) {
            Ok((0, stdout, _)) => {
                raw_output = stdout.trim().to_string();
                if invalidate_cache {
                    crate::live_hw::invalidate_live_caches_for_pkg("pon");
                }
                applied_live = true;
            }
            Ok((code, stdout, stderr)) => {
                let err_detail = if !stderr.trim().is_empty() {
                    stderr.trim()
                } else if !stdout.trim().is_empty() {
                    stdout.trim()
                } else {
                    "command exited non-zero"
                };
                return HttpResponse::error_json(
                    500,
                    "PON_ACTION_ERROR",
                    &format!("zte-pon-mgr {subcmd} failed (exit {code}): {err_detail}"),
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(500, "PON_ACTION_ERROR", &e, request_id);
            }
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!(
            "PON action '{action}' {}",
            if applied_live {
                "executed via zte-pon-mgr"
            } else {
                "staged (non-live test host)"
            }
        ),
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_str("action", action);
    w.kv_bool("applied_live", applied_live);
    let trimmed = raw_output.trim();
    if is_plausible_json_container(trimmed) {
        w.kv_raw("data", trimmed);
        if trimmed.starts_with('[') {
            match action {
                "omci_capture" => w.kv_raw("frames", trimmed),
                "events" => w.kv_raw("events", trimmed),
                "peers" => w.kv_raw("peers", trimmed),
                _ => {}
            }
        }
    } else {
        match action {
            "omci_capture" => {
                w.key_arr("frames");
                w.end_arr();
            }
            "events" => {
                w.key_arr("events");
                if !trimmed.is_empty() {
                    for line in trimmed.lines().filter(|l| !l.trim().is_empty()) {
                        w.val_str(line);
                    }
                }
                w.end_arr();
            }
            "peers" => {
                w.key_arr("peers");
                w.end_arr();
            }
            _ => {}
        }
    }
    w.kv_str("output", trimmed);
    w.kv_str(
        "message",
        if !trimmed.is_empty() && !is_plausible_json_container(trimmed) {
            trimmed
        } else if applied_live {
            "执行成功"
        } else {
            "离线模式已响应"
        },
    );
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_pon_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if let Some(act) = extract_json_string(body, "action") {
        let a = act.trim();
        if !a.is_empty() && a != "save" {
            return handle_wan_pon_action(a, tx_state_dir, board, request_id);
        }
    }

    let enabled_opt = extract_json_bool(body, "enabled");
    let mode_opt = extract_json_string(body, "mode");
    let loid_opt = extract_json_string(body, "loid");
    let loid_pass_opt = extract_json_string(body, "loid_password");
    let clear_loid_pass = extract_json_bool(body, "clear_loid_password").unwrap_or(false);
    let sn_opt = extract_json_string(body, "serial_number");
    let reg_id_opt = extract_json_string(body, "registration_id");
    let clear_reg_id = extract_json_bool(body, "clear_registration_id").unwrap_or(false);
    let mac_opt = extract_json_string(body, "macaddr");
    let operator_id_opt = extract_json_string(body, "operator_id");
    let oam_operator_opt = extract_json_string(body, "oam_operator");
    let legacy_op_opt = extract_json_string(body, "operator");
    let vid_opt = extract_json_str_flex(body, "vlan_id");
    let vendor_opt = extract_json_string(body, "vendor_id");
    let equip_opt = extract_json_string(body, "equipment_id");
    let hw_ver_opt = extract_json_string(body, "hardware_version");
    let sw_ver_a_opt = extract_json_string(body, "software_version_a");
    let sw_ver_b_opt = extract_json_string(body, "software_version_b");
    let omcc_ver_opt = extract_json_string(body, "omcc_version");
    let ge_ports_clear = json_key_is_explicit_clear(body, "ge_ports");
    let ge_ports_opt = extract_json_u64_flex(body, "ge_ports");
    let disable_enh_sec_opt = extract_json_bool(body, "disable_enhanced_security");
    let enh_sec_mode_opt = extract_json_string(body, "enh_sec_mode");
    let enh_sec_psk_opt = extract_json_string(body, "enh_sec_psk");
    let clear_enh_sec_psk = extract_json_bool(body, "clear_enh_sec_psk").unwrap_or(false);
    let omci_tx_mode_opt = extract_json_str_flex(body, "omci_tx_mode");
    let omci_ik_mode_opt = extract_json_str_flex(body, "omci_ik_mode");
    let auto_cal_opt = extract_json_bool(body, "auto_calibrate");
    let device_opt = extract_json_string(body, "device");
    let i2c_bus_clear = json_key_is_explicit_clear(body, "i2c_bus");
    let i2c_bus_opt = extract_json_u64_flex(body, "i2c_bus");
    let ctc_oui_opt = extract_json_string(body, "ctc_oui");
    let epon_auth_opt = extract_json_string(body, "epon_auth_mode");

    // 1. Strict schema validation across all 23+ PON options
    if let Some(ref m) = mode_opt {
        let mt = m.trim();
        if !mt.is_empty()
            && !matches!(
                mt,
                "xgpon" | "gpon" | "xgspon" | "epon" | "10gepon_asym" | "10gepon_sym"
            )
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "mode must be xgpon|gpon|xgspon|epon|10gepon_asym|10gepon_sym (auto is not valid)",
                request_id,
            );
        }
    }
    if let Some(ref mac) = mac_opt {
        if !is_valid_mac_or_empty(mac.trim()) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid macaddr (pass empty string to clear cloned MAC)",
                request_id,
            );
        }
    }
    let norm_operator_id = if let Some(ref v) = operator_id_opt {
        let up = v.trim().to_ascii_uppercase();
        if !up.is_empty() && !matches!(up.as_str(), "CTC" | "CMCC" | "CUCC") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "operator_id must be CTC|CMCC|CUCC or empty",
                request_id,
            );
        }
        Some(up)
    } else {
        None
    };
    let norm_oam_operator = if let Some(ref v) = oam_operator_opt {
        let t = v.trim();
        if t.is_empty() {
            Some(String::new())
        } else if let Some(norm) = normalize_oam_operator_token(t) {
            Some(norm.to_string())
        } else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "oam_operator must be ctc|cmcc|cucc|standard",
                request_id,
            );
        }
    } else {
        None
    };
    if let Some(ref op) = legacy_op_opt {
        if !op.is_empty() && !is_valid_uci_section(op) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid operator",
                request_id,
            );
        }
    }
    let norm_omcc_ver = if let Some(ref v) = omcc_ver_opt {
        let lc = v.trim().to_ascii_lowercase();
        if !lc.is_empty()
            && !matches!(lc.as_str(), "0x86" | "0xa0" | "0xb0" | "0xb4" | "0xc0")
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "omcc_version must be 0x86|0xa0|0xb0|0xb4|0xc0 or empty",
                request_id,
            );
        }
        Some(lc)
    } else {
        None
    };
    if let Some(gp) = ge_ports_opt {
        if !(1..=8).contains(&gp) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "ge_ports must be within 1..=8",
                request_id,
            );
        }
    }
    if let Some(bus) = i2c_bus_opt {
        if bus > 15 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "i2c_bus must be within 0..=15",
                request_id,
            );
        }
    }
    let norm_enh_mode = if let Some(ref v) = enh_sec_mode_opt {
        let lc = v.trim().to_ascii_lowercase();
        if !lc.is_empty()
            && !matches!(lc.as_str(), "auto" | "itu-hmac-sha256" | "itu" | "zte")
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "enh_sec_mode must be auto|itu-hmac-sha256|itu|zte or empty",
                request_id,
            );
        }
        Some(lc)
    } else {
        None
    };
    if let Some(ref psk) = enh_sec_psk_opt {
        let t = psk.trim();
        if !t.is_empty()
            && !t.eq_ignore_ascii_case("sn_sn")
            && !t.eq_ignore_ascii_case("zero")
            && !is_hex_len(t, 32)
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "enh_sec_psk must be sn_sn, zero, or 32 hex characters",
                request_id,
            );
        }
    }
    if let Some(ref v) = omci_tx_mode_opt {
        let t = v.trim();
        if !t.is_empty() && !matches!(t, "5" | "0" | "1" | "2") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "omci_tx_mode must be 5|0|1|2 or empty",
                request_id,
            );
        }
    }
    if let Some(ref v) = omci_ik_mode_opt {
        let t = v.trim();
        if !t.is_empty() && !matches!(t, "1" | "0" | "2") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "omci_ik_mode must be 1|0|2 or empty",
                request_id,
            );
        }
    }
    if let Some(ref dev) = device_opt {
        let t = dev.trim();
        if !t.is_empty() && !is_valid_netdev_name(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid PON device name",
                request_id,
            );
        }
    }
    let norm_ctc_oui = if let Some(ref v) = ctc_oui_opt {
        let up = v.trim().to_ascii_uppercase();
        if !up.is_empty() && !is_hex_len(&up, 6) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "ctc_oui must be 6 hex characters or empty",
                request_id,
            );
        }
        Some(up)
    } else {
        None
    };
    let norm_epon_auth = if let Some(ref v) = epon_auth_opt {
        let lc = v.trim().to_ascii_lowercase();
        if !lc.is_empty() && !matches!(lc.as_str(), "auto" | "loid" | "mac") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "epon_auth_mode must be auto|loid|mac or empty",
                request_id,
            );
        }
        Some(lc)
    } else {
        None
    };
    if let Some(ref v) = vendor_opt {
        let t = v.trim();
        if !t.is_empty() && (t.len() > 4 || !t.bytes().all(|b| b.is_ascii_alphanumeric())) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "vendor_id must be up to 4 ASCII alphanumeric characters",
                request_id,
            );
        }
    }
    if let Some(ref v) = equip_opt {
        if v.trim().len() > 20 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "equipment_id exceeds 20 bytes",
                request_id,
            );
        }
    }
    for (fname, opt) in [
        ("hardware_version", &hw_ver_opt),
        ("software_version_a", &sw_ver_a_opt),
        ("software_version_b", &sw_ver_b_opt),
    ] {
        if let Some(v) = opt {
            if v.trim().len() > 14 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("{fname} exceeds 14 bytes"),
                    request_id,
                );
            }
        }
    }
    for v in [
        &loid_opt,
        &loid_pass_opt,
        &sn_opt,
        &reg_id_opt,
        &vendor_opt,
        &equip_opt,
        &hw_ver_opt,
        &sw_ver_a_opt,
        &sw_ver_b_opt,
        &vid_opt,
    ]
    .into_iter()
    .flatten()
    {
        if !is_valid_uci_value(v) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in PON parameter",
                request_id,
            );
        }
    }

    // 2. Persist non-secret staging TSV (NEVER write loid_password, registration_id, or custom PSK!)
    let path = tx_state_dir.join("pon_state.tsv");
    let mut map = load_tsv_map(&path);
    let stage_opt_str = |m: &mut BTreeMap<String, String>, k: &str, val: &Option<String>| {
        if let Some(ref v) = val {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                m.insert(k.to_string(), "__CLEARED__".to_string());
            } else {
                m.insert(k.to_string(), trimmed.to_string());
            }
        }
    };
    if let Some(v) = enabled_opt {
        map.insert("enabled".to_string(), if v { "1" } else { "0" }.to_string());
    }
    if let Some(ref v) = mode_opt {
        if !v.trim().is_empty() {
            map.insert("mode".to_string(), v.trim().to_string());
        }
    }
    stage_opt_str(&mut map, "loid", &loid_opt);
    stage_opt_str(&mut map, "serial_number", &sn_opt);
    stage_opt_str(&mut map, "macaddr", &mac_opt);
    stage_opt_str(&mut map, "operator_id", &norm_operator_id);
    if let Some(ref v) = norm_oam_operator {
        if v.is_empty() {
            map.insert("oam_operator".to_string(), "__CLEARED__".to_string());
        } else {
            map.insert("oam_operator".to_string(), v.clone());
            map.insert("operator".to_string(), v.clone());
        }
    } else if let Some(ref v) = legacy_op_opt {
        let lc = v.trim().to_ascii_lowercase();
        if !lc.is_empty() {
            map.insert("operator".to_string(), lc.clone());
            if let Some(norm) = normalize_oam_operator_token(&lc) {
                map.insert("oam_operator".to_string(), norm.to_string());
            }
        }
    }
    stage_opt_str(&mut map, "vendor_id", &vendor_opt);
    stage_opt_str(&mut map, "equipment_id", &equip_opt);
    stage_opt_str(&mut map, "hardware_version", &hw_ver_opt);
    stage_opt_str(&mut map, "software_version_a", &sw_ver_a_opt);
    stage_opt_str(&mut map, "software_version_b", &sw_ver_b_opt);
    stage_opt_str(&mut map, "omcc_version", &norm_omcc_ver);
    if let Some(gp) = ge_ports_opt {
        map.insert("ge_ports".to_string(), gp.to_string());
    } else if ge_ports_clear {
        map.insert("ge_ports".to_string(), "__CLEARED__".to_string());
    }
    if let Some(v) = disable_enh_sec_opt {
        map.insert(
            "disable_enhanced_security".to_string(),
            if v { "1" } else { "0" }.to_string(),
        );
    }
    stage_opt_str(&mut map, "enh_sec_mode", &norm_enh_mode);
    stage_opt_str(&mut map, "omci_tx_mode", &omci_tx_mode_opt);
    stage_opt_str(&mut map, "omci_ik_mode", &omci_ik_mode_opt);
    if let Some(v) = auto_cal_opt {
        map.insert(
            "auto_calibrate".to_string(),
            if v { "1" } else { "0" }.to_string(),
        );
    }
    stage_opt_str(&mut map, "device", &device_opt);
    if let Some(bus) = i2c_bus_opt {
        map.insert("i2c_bus".to_string(), bus.to_string());
    } else if i2c_bus_clear {
        map.insert("i2c_bus".to_string(), "__CLEARED__".to_string());
    }
    stage_opt_str(&mut map, "ctc_oui", &norm_ctc_oui);
    stage_opt_str(&mut map, "epon_auth_mode", &norm_epon_auth);
    if let Some(ref v) = vid_opt {
        map.insert("vlan_id".to_string(), v.clone());
    }

    // Secret presence flags ONLY (zero plaintext written to disk!)
    if clear_loid_pass {
        map.insert("has_loid_password".to_string(), "0".to_string());
    } else if let Some(ref pw) = loid_pass_opt {
        if !pw.is_empty() {
            map.insert("has_loid_password".to_string(), "1".to_string());
        }
    }
    if clear_reg_id {
        map.insert("has_registration_id".to_string(), "0".to_string());
    } else if let Some(ref r) = reg_id_opt {
        if !r.is_empty() {
            map.insert("has_registration_id".to_string(), "1".to_string());
        }
    }
    if clear_enh_sec_psk {
        map.insert("has_enh_sec_psk".to_string(), "0".to_string());
        map.insert("enh_sec_psk_kind".to_string(), "__CLEARED__".to_string());
    } else if let Some(ref psk) = enh_sec_psk_opt {
        let t = psk.trim();
        if !t.is_empty() {
            let kind = classify_enh_sec_psk_kind(t);
            map.insert("has_enh_sec_psk".to_string(), "1".to_string());
            map.insert("enh_sec_psk_kind".to_string(), kind.to_string());
        }
    }

    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    // 3. Commit full UCI `pon.<sec>.*` and run `zte-pon-mgr apply` on real OpenWrt host
    let mut applied_live = false;
    if is_live_openwrt_host(tx_state_dir) {
        let pkg = if Path::new("/etc/config/pon").exists()
            || !Path::new("/etc/config/zte_pon").exists()
        {
            "pon"
        } else {
            "zte_pon"
        };
        let existing = parse_uci_file(Path::new(&format!("/etc/config/{pkg}")));
        let sec = existing
            .iter()
            .find(|s| s.name == "main")
            .or_else(|| existing.first())
            .filter(|s| !s.name.starts_with('@') && is_valid_uci_section(&s.name))
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "main".to_string());
        let _ = run_uci_set_kv(&format!("{pkg}.{sec}"), "pon");

        let uci_set_or_del = |opt: &str, val: &Option<String>| {
            if let Some(ref v) = val {
                let t = v.trim();
                if t.is_empty() {
                    let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.{opt}")]);
                } else {
                    let _ = run_uci_set_kv(&format!("{pkg}.{sec}.{opt}"), t);
                }
            }
        };

        if let Some(v) = enabled_opt {
            let _ = run_uci_set_kv(
                &format!("{pkg}.{sec}.enabled"),
                if v { "1" } else { "0" },
            );
        }
        if let Some(ref v) = mode_opt {
            let t = v.trim();
            if !t.is_empty() {
                if let Err(e) = run_uci_set_kv(&format!("{pkg}.{sec}.mode"), t) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
            }
        }
        uci_set_or_del("loid", &loid_opt);
        if clear_loid_pass {
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.loid_password")]);
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.loid_passwd")]);
        } else if let Some(ref v) = loid_pass_opt {
            if !v.is_empty() {
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.loid_password"), v);
            }
        }
        uci_set_or_del("serial_number", &sn_opt);
        if clear_reg_id {
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.registration_id")]);
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.reg_id")]);
        } else if let Some(ref v) = reg_id_opt {
            if !v.is_empty() {
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.registration_id"), v);
            }
        }
        uci_set_or_del("macaddr", &mac_opt);
        uci_set_or_del("operator_id", &norm_operator_id);
        if let Some(ref v) = norm_oam_operator {
            if v.is_empty() {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.oam_operator")]);
            } else {
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.oam_operator"), v);
            }
        } else if let Some(ref v) = legacy_op_opt {
            if let Some(norm) = normalize_oam_operator_token(v) {
                // Strictly only touch oam_operator; never clobber decoupled operator_id
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.oam_operator"), norm);
            }
        }
        uci_set_or_del("vendor_id", &vendor_opt);
        uci_set_or_del("equipment_id", &equip_opt);
        uci_set_or_del("hardware_version", &hw_ver_opt);
        uci_set_or_del("software_version_a", &sw_ver_a_opt);
        uci_set_or_del("software_version_b", &sw_ver_b_opt);
        uci_set_or_del("omcc_version", &norm_omcc_ver);
        if let Some(gp) = ge_ports_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.{sec}.ge_ports"), &gp.to_string());
        } else if ge_ports_clear {
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.ge_ports")]);
        }
        if let Some(v) = disable_enh_sec_opt {
            let _ = run_uci_set_kv(
                &format!("{pkg}.{sec}.disable_enhanced_security"),
                if v { "1" } else { "0" },
            );
        }
        uci_set_or_del("enh_sec_mode", &norm_enh_mode);
        if clear_enh_sec_psk {
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.enh_sec_psk")]);
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.enh_custom_psk")]);
        } else if let Some(ref v) = enh_sec_psk_opt {
            let t = v.trim();
            if !t.is_empty() {
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.enh_sec_psk"), t);
            }
        }
        uci_set_or_del("omci_tx_mode", &omci_tx_mode_opt);
        uci_set_or_del("omci_ik_mode", &omci_ik_mode_opt);
        if let Some(v) = auto_cal_opt {
            let _ = run_uci_set_kv(
                &format!("{pkg}.{sec}.auto_calibrate"),
                if v { "1" } else { "0" },
            );
        }
        uci_set_or_del("device", &device_opt);
        if let Some(bus) = i2c_bus_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.{sec}.i2c_bus"), &bus.to_string());
        } else if i2c_bus_clear {
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.i2c_bus")]);
        }
        uci_set_or_del("ctc_oui", &norm_ctc_oui);
        uci_set_or_del("epon_auth_mode", &norm_epon_auth);

        if let Err(e) = run_uci(&["commit", pkg]) {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        if mac_opt.is_some() && Path::new("/etc/init.d/zte-pon-mac").exists() {
            let _ = crate::live_hw::run_cmd_capture_timeout(
                "/etc/init.d/zte-pon-mac",
                &["start"],
                5000,
            );
        }
        if let Err(e) = apply_live_pon_mgr() {
            return HttpResponse::error_json(500, "PON_APPLY_ERROR", &e, request_id);
        }
        crate::live_hw::invalidate_live_caches_for_pkg("pon");
        let _ = fs::remove_file(&path);
        applied_live = true;
    }

    let apply_state = if applied_live {
        read_pon_apply_state(None)
    } else {
        "idle".to_string()
    };
    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        if applied_live {
            "PON parameters committed to UCI pon and applied via zte-pon-mgr apply"
        } else {
            "PON parameters staged for deterministic apply (OLT re-registration required)"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    w.kv_str("apply_state", &apply_state);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_interfaces_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "interface").collect();
    let dev_secs: Vec<(usize, &UciSection)> = uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "device")
        .collect();
    let globals_sec = uci.iter().find(|s| s.stype == "globals");

    let live_addrs = crate::live_hw::fetch_live_iface_addrs(sysroot);
    let ubus_map = fetch_live_ubus_interfaces(sysroot);
    let (iface_to_zone, all_zones) = parse_firewall_zone_map(sysroot);

    let mut device_ports_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (_, dsec) in &dev_secs {
        let dname = dsec.opt("name").unwrap_or(&dsec.name).to_string();
        let ports = device_section_ports(dsec);
        if !ports.is_empty() {
            device_ports_map.insert(dname, ports);
        }
    }

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !ubus_map.is_empty(),
        HwProgrammed::NotApplicable,
        if !ubus_map.is_empty() {
            "network interfaces enriched from ubus + /etc/config/{network,firewall} + /sys/class/net"
        } else {
            "network interfaces parsed from /etc/config/{network,firewall} + /sys/class/net"
        },
    );

    let mut w = JsonWriter::with_capacity(6144);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("interfaces");
    for sec in &ifaces {
        let ubus_st = ubus_map.get(&sec.name);
        let proto = sec
            .opt("proto")
            .or_else(|| ubus_st.filter(|u| !u.proto.is_empty()).map(|u| u.proto.as_str()))
            .unwrap_or("none");
        let cfg_dev = sec
            .opt("device")
            .or_else(|| sec.opt("ifname"))
            .unwrap_or(&sec.name);
        let live_dev = if let Some(u) = ubus_st.filter(|u| !u.l3_device.is_empty()) {
            u.l3_device.clone()
        } else if proto == "pppoe" {
            let ppp_name = format!("pppoe-{}", sec.name);
            if resolve_in_sysroot(sysroot, &format!("/sys/class/net/{ppp_name}")).exists() {
                ppp_name
            } else {
                cfg_dev.to_string()
            }
        } else if cfg_dev == "@wan" {
            if resolve_in_sysroot(sysroot, "/sys/class/net/pppoe-wan").exists() {
                "pppoe-wan".to_string()
            } else {
                cfg_dev.to_string()
            }
        } else if let Some(u) = ubus_st.filter(|u| !u.device.is_empty()) {
            u.device.clone()
        } else {
            cfg_dev.to_string()
        };

        let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{live_dev}"));
        let mut operstate =
            read_sys_str(&net_dir.join("operstate")).unwrap_or_else(|| "unknown".into());
        let carrier = read_sys_str(&net_dir.join("carrier")).map(|v| v == "1");
        let mtu = sec
            .opt("mtu")
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| read_sys_str(&net_dir.join("mtu")).and_then(|v| v.parse::<u64>().ok()));
        let mac = read_sys_str(&net_dir.join("address"))
            .or_else(|| {
                read_sys_str(&resolve_in_sysroot(
                    sysroot,
                    &format!("/sys/class/net/{cfg_dev}/address"),
                ))
            })
            .unwrap_or_default();
        let cfg_macaddr = sec.opt("macaddr").unwrap_or("");
        let rx_bytes =
            read_sys_str(&net_dir.join("statistics/rx_bytes")).and_then(|v| v.parse::<u64>().ok());
        let tx_bytes =
            read_sys_str(&net_dir.join("statistics/tx_bytes")).and_then(|v| v.parse::<u64>().ok());
        let rx_packets = read_sys_str(&net_dir.join("statistics/rx_packets"))
            .and_then(|v| v.parse::<u64>().ok());
        let tx_packets = read_sys_str(&net_dir.join("statistics/tx_packets"))
            .and_then(|v| v.parse::<u64>().ok());

        let live_addr = live_addrs.get(&live_dev);
        let ipaddr = sec
            .opt("ipaddr")
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                ubus_st
                    .and_then(|u| u.ipv4_addresses.first())
                    .map(|a| a.split('/').next().unwrap_or(a).to_string())
            })
            .or_else(|| live_addr.map(|a| a.ipv4.clone()))
            .unwrap_or_default();
        let ipv6addr = ubus_st
            .and_then(|u| u.ipv6_addresses.first().cloned())
            .or_else(|| sec.opt("ip6addr").filter(|s| !s.is_empty()).map(|s| s.to_string()))
            .or_else(|| live_addr.map(|a| a.ipv6.clone()))
            .unwrap_or_default();
        let ipv6_prefixes: Vec<String> = ubus_st
            .map(|u| u.ipv6_pd.clone())
            .unwrap_or_default();
        let ipv6_pd = ipv6_prefixes.join(", ");
        let gateway = sec
            .opt("gateway")
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                ubus_st
                    .filter(|u| !u.gateway.is_empty())
                    .map(|u| u.gateway.clone())
            })
            .or_else(|| live_addr.map(|a| a.gateway.clone()))
            .unwrap_or_default();

        let is_up = ubus_st
            .map(|u| u.up)
            .unwrap_or_else(|| {
                operstate == "up"
                    || (operstate == "unknown"
                        && (!ipaddr.is_empty() || !ipv6addr.is_empty() || carrier == Some(true)))
            });
        if is_up && operstate == "unknown" {
            operstate = "up".to_string();
        } else if !is_up && ubus_st.is_some() && operstate == "unknown" {
            operstate = "down".to_string();
        }

        let bridge_ports = device_ports_map
            .get(cfg_dev)
            .or_else(|| device_ports_map.get(&live_dev))
            .cloned()
            .unwrap_or_else(|| {
                let sec_ports = device_section_ports(sec);
                if !sec_ports.is_empty() {
                    sec_ports
                } else {
                    read_brif_ports(sysroot, &live_dev)
                }
            });
        let zone = iface_to_zone
            .get(&sec.name)
            .map(|s| s.as_str())
            .unwrap_or("");
        let metric = sec
            .opt("metric")
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| ubus_st.and_then(|u| u.metric));
        let weight = sec.opt("weight").and_then(|v| v.parse::<u64>().ok());
        let mut config_dns: Vec<String> = Vec::new();
        if let Some(dl) = sec.lists.get("dns") {
            for item in dl {
                for tok in item.split_ascii_whitespace() {
                    if !tok.is_empty() && !config_dns.iter().any(|d| d == tok) {
                        config_dns.push(tok.to_string());
                    }
                }
            }
        }
        if let Some(dopt) = sec.opt("dns") {
            for tok in dopt.split_ascii_whitespace() {
                if !tok.is_empty() && !config_dns.iter().any(|d| d == tok) {
                    config_dns.push(tok.to_string());
                }
            }
        }
        let runtime_dns: Vec<String> = ubus_st.map(|u| u.dns_servers.clone()).unwrap_or_default();
        let dns_servers: Vec<String> = if !config_dns.is_empty() {
            config_dns.clone()
        } else {
            runtime_dns.clone()
        };
        let dns_joined = config_dns.join(" ");

        w.begin_obj();
        w.kv_str("name", &sec.name);
        w.kv_str("proto", proto);
        w.kv_str("device", &live_dev);
        w.kv_str("config_device", cfg_dev);
        w.kv_str("ipaddr", &ipaddr);
        w.kv_str("ipv6addr", &ipv6addr);
        w.kv_str("ipv6_pd", &ipv6_pd);
        w.key_arr("ipv6_prefixes");
        for pfx in &ipv6_prefixes {
            w.val_str(pfx);
        }
        w.end_arr();
        w.kv_str("netmask", sec.opt("netmask").unwrap_or(""));
        w.kv_str("gateway", &gateway);
        w.kv_str("operstate", &operstate);
        w.kv_bool("up", is_up);
        w.kv_bool("pending", ubus_st.map(|u| u.pending).unwrap_or(false));
        w.key_arr("errors");
        if let Some(u) = ubus_st {
            for err in &u.errors {
                w.begin_obj();
                w.kv_str("subsystem", &err.subsystem);
                w.kv_str("code", &err.code);
                w.end_obj();
            }
        }
        w.end_arr();
        match ubus_st.and_then(|u| u.uptime) {
            Some(up_s) => w.kv_u64("uptime", up_s),
            None => w.kv_null("uptime"),
        }
        match carrier {
            Some(c) => w.kv_bool("carrier", c),
            None => w.kv_null("carrier"),
        }
        match mtu {
            Some(m) => w.kv_u64("mtu", m),
            None => w.kv_null("mtu"),
        }
        w.kv_str("mac", &mac);
        w.kv_str("macaddr", cfg_macaddr);
        match rx_bytes {
            Some(v) => w.kv_u64("rx_bytes", v),
            None => w.kv_null("rx_bytes"),
        }
        match tx_bytes {
            Some(v) => w.kv_u64("tx_bytes", v),
            None => w.kv_null("tx_bytes"),
        }
        match rx_packets {
            Some(v) => w.kv_u64("rx_packets", v),
            None => w.kv_null("rx_packets"),
        }
        match tx_packets {
            Some(v) => w.kv_u64("tx_packets", v),
            None => w.kv_null("tx_packets"),
        }
        w.key_arr("bridge_ports");
        for p in &bridge_ports {
            w.val_str(p);
        }
        w.end_arr();
        w.kv_str("zone", zone);
        match metric {
            Some(m) => w.kv_u64("metric", m),
            None => w.kv_null("metric"),
        }
        match weight {
            Some(wt) => w.kv_u64("weight", wt),
            None => w.kv_null("weight"),
        }
        w.kv_bool("auto", sec.opt_bool("auto", true));
        w.kv_bool("disabled", sec.opt_bool("disabled", false));
        w.kv_str("dns", &dns_joined);
        w.key_arr("config_dns");
        for d in &config_dns {
            w.val_str(d);
        }
        w.end_arr();
        w.key_arr("runtime_dns");
        for d in &runtime_dns {
            w.val_str(d);
        }
        w.end_arr();
        w.key_arr("dns_servers");
        for d in &dns_servers {
            w.val_str(d);
        }
        w.end_arr();
        w.kv_str("username", sec.opt("username").unwrap_or(""));
        w.kv_bool(
            "has_password",
            sec.opt("password").map(|p| !p.is_empty()).unwrap_or(false),
        );
        w.kv_bool("peerdns", sec.opt_bool("peerdns", true));
        w.kv_bool("defaultroute", sec.opt_bool("defaultroute", true));
        w.kv_str("ip6assign", sec.opt("ip6assign").unwrap_or(""));
        w.kv_str("reqprefix", sec.opt("reqprefix").unwrap_or(""));
        w.kv_str("reqaddress", sec.opt("reqaddress").unwrap_or(""));
        w.kv_str("hostname", sec.opt("hostname").unwrap_or(""));
        w.kv_str("service", sec.opt("service").unwrap_or(""));
        w.kv_str("ipv6", sec.opt("ipv6").unwrap_or(""));
        w.kv_str("keepalive", sec.opt("keepalive").unwrap_or(""));
        w.kv_str("ac", sec.opt("ac").unwrap_or(""));
        w.kv_str("pppd_options", sec.opt("pppd_options").unwrap_or(""));
        match sec.opt("mru").and_then(|v| v.parse::<u64>().ok()) {
            Some(v) => w.kv_u64("mru", v),
            None => w.kv_null("mru"),
        }
        w.end_obj();
    }
    w.end_arr();

    // Top-level `devices` array: all UCI `config device` sections + physical kernel netdevs
    let mut seen_devs: BTreeSet<String> = BTreeSet::new();
    w.key_arr("devices");
    for (idx, dsec) in &dev_secs {
        let dname = dsec.opt("name").unwrap_or(&dsec.name).to_string();
        seen_devs.insert(dname.clone());
        let uci_ref = canonical_uci_ref(&uci, *idx);
        let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{dname}"));
        let operstate = read_sys_str(&net_dir.join("operstate")).unwrap_or_else(|| "unknown".into());
        let carrier = read_sys_str(&net_dir.join("carrier")).map(|v| v == "1");
        let mtu = dsec
            .opt("mtu")
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| read_sys_str(&net_dir.join("mtu")).and_then(|v| v.parse::<u64>().ok()));
        let mac = read_sys_str(&net_dir.join("address")).unwrap_or_default();
        let speed_mbps = read_sys_str(&net_dir.join("speed"))
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u64);
        let rx_bytes =
            read_sys_str(&net_dir.join("statistics/rx_bytes")).and_then(|v| v.parse::<u64>().ok());
        let tx_bytes =
            read_sys_str(&net_dir.join("statistics/tx_bytes")).and_then(|v| v.parse::<u64>().ok());
        let rx_packets = read_sys_str(&net_dir.join("statistics/rx_packets"))
            .and_then(|v| v.parse::<u64>().ok());
        let tx_packets = read_sys_str(&net_dir.join("statistics/tx_packets"))
            .and_then(|v| v.parse::<u64>().ok());
        let mut ports = device_section_ports(dsec);
        if ports.is_empty() {
            ports = read_brif_ports(sysroot, &dname);
        }

        w.begin_obj();
        w.kv_str("section", &uci_ref);
        w.kv_str("name", &dname);
        w.kv_str("type", dsec.opt("type").unwrap_or("device"));
        w.key_arr("ports");
        for p in &ports {
            w.val_str(p);
        }
        w.end_arr();
        match mtu {
            Some(m) => w.kv_u64("mtu", m),
            None => w.kv_null("mtu"),
        }
        w.kv_str("mac", &mac);
        w.kv_str("macaddr", dsec.opt("macaddr").unwrap_or(""));
        w.kv_str("operstate", &operstate);
        match carrier {
            Some(c) => w.kv_bool("carrier", c),
            None => w.kv_null("carrier"),
        }
        match speed_mbps {
            Some(sp) => w.kv_u64("speed_mbps", sp),
            None => w.kv_null("speed_mbps"),
        }
        match rx_bytes {
            Some(v) => w.kv_u64("rx_bytes", v),
            None => w.kv_null("rx_bytes"),
        }
        match tx_bytes {
            Some(v) => w.kv_u64("tx_bytes", v),
            None => w.kv_null("tx_bytes"),
        }
        match rx_packets {
            Some(v) => w.kv_u64("rx_packets", v),
            None => w.kv_null("rx_packets"),
        }
        match tx_packets {
            Some(v) => w.kv_u64("tx_packets", v),
            None => w.kv_null("tx_packets"),
        }
        w.kv_bool("igmp_snooping", dsec.opt_bool("igmp_snooping", false));
        w.kv_bool("bridge_empty", dsec.opt_bool("bridge_empty", false));
        w.kv_bool("vlan_filtering", dsec.opt_bool("vlan_filtering", false));
        w.kv_bool("ipv6", dsec.opt_bool("ipv6", true));
        w.kv_bool("managed", true);
        w.end_obj();
    }

    let sys_net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
    if let Ok(rd) = fs::read_dir(&sys_net_root) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        for dname in names {
            if seen_devs.contains(&dname)
                || matches!(
                    dname.as_str(),
                    "lo" | "sit0" | "gre0" | "gretap0" | "erspan0" | "ip6tnl0" | "ip6gre0"
                )
            {
                continue;
            }
            let net_dir = sys_net_root.join(&dname);
            let operstate =
                read_sys_str(&net_dir.join("operstate")).unwrap_or_else(|| "unknown".into());
            let carrier = read_sys_str(&net_dir.join("carrier")).map(|v| v == "1");
            let mtu = read_sys_str(&net_dir.join("mtu")).and_then(|v| v.parse::<u64>().ok());
            let mac = read_sys_str(&net_dir.join("address")).unwrap_or_default();
            let speed_mbps = read_sys_str(&net_dir.join("speed"))
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|&v| v > 0)
                .map(|v| v as u64);
            let rx_bytes = read_sys_str(&net_dir.join("statistics/rx_bytes"))
                .and_then(|v| v.parse::<u64>().ok());
            let tx_bytes = read_sys_str(&net_dir.join("statistics/tx_bytes"))
                .and_then(|v| v.parse::<u64>().ok());
            let rx_packets = read_sys_str(&net_dir.join("statistics/rx_packets"))
                .and_then(|v| v.parse::<u64>().ok());
            let tx_packets = read_sys_str(&net_dir.join("statistics/tx_packets"))
                .and_then(|v| v.parse::<u64>().ok());
            let br_ports = read_brif_ports(sysroot, &dname);
            let dtype = if net_dir.join("brif").is_dir() {
                "bridge"
            } else if dname.contains('.') {
                "8021q"
            } else {
                "netdev"
            };

            w.begin_obj();
            w.kv_str("section", "");
            w.kv_str("name", &dname);
            w.kv_str("type", dtype);
            w.key_arr("ports");
            for p in &br_ports {
                w.val_str(p);
            }
            w.end_arr();
            match mtu {
                Some(m) => w.kv_u64("mtu", m),
                None => w.kv_null("mtu"),
            }
            w.kv_str("mac", &mac);
            w.kv_str("macaddr", "");
            w.kv_str("operstate", &operstate);
            match carrier {
                Some(c) => w.kv_bool("carrier", c),
                None => w.kv_null("carrier"),
            }
            match speed_mbps {
                Some(sp) => w.kv_u64("speed_mbps", sp),
                None => w.kv_null("speed_mbps"),
            }
            match rx_bytes {
                Some(v) => w.kv_u64("rx_bytes", v),
                None => w.kv_null("rx_bytes"),
            }
            match tx_bytes {
                Some(v) => w.kv_u64("tx_bytes", v),
                None => w.kv_null("tx_bytes"),
            }
            match rx_packets {
                Some(v) => w.kv_u64("rx_packets", v),
                None => w.kv_null("rx_packets"),
            }
            match tx_packets {
                Some(v) => w.kv_u64("tx_packets", v),
                None => w.kv_null("tx_packets"),
            }
            w.kv_bool("igmp_snooping", false);
            w.kv_bool("bridge_empty", false);
            w.kv_bool("vlan_filtering", false);
            w.kv_bool("ipv6", true);
            w.kv_bool("managed", false);
            w.end_obj();
        }
    }
    w.end_arr();

    // Top-level `globals` object from `config globals`
    w.key_obj("globals");
    w.kv_str(
        "ula_prefix",
        globals_sec.and_then(|g| g.opt("ula_prefix")).unwrap_or(""),
    );
    w.kv_str(
        "packet_steering",
        globals_sec
            .and_then(|g| g.opt("packet_steering"))
            .unwrap_or("1"),
    );
    w.kv_str(
        "steering_flows",
        globals_sec
            .and_then(|g| g.opt("steering_flows"))
            .unwrap_or("128"),
    );
    w.kv_str(
        "dhcp_default_duid",
        globals_sec
            .and_then(|g| g.opt("dhcp_default_duid"))
            .unwrap_or(""),
    );
    let saved_sfp_mode = globals_sec
        .and_then(|g| g.opt("sfp_combo"))
        .filter(|m| crate::live_hw::is_valid_sfp_combo_mode(m))
        .unwrap_or("eth");
    w.kv_str("sfp_combo", saved_sfp_mode);
    w.end_obj();

    // Top-level `sfp_combo` 2.5G SFP/RJ45 hardware mux state (shared with LAN1)
    let sfp_state = crate::live_hw::read_sfp_combo_state(sysroot);
    w.key_obj("sfp_combo");
    if let Some(ref st) = sfp_state {
        w.kv_bool("supported", st.supported);
        w.kv_str("mode", &st.mode);
        w.kv_str("saved_mode", saved_sfp_mode);
        w.kv_str("active", &st.active);
        w.kv_bool("sfp_active", st.sfp_active);
        w.kv_bool("present", st.present);
        w.kv_bool("link", st.link);
        w.kv_u64("speed_mbps", st.speed_mbps);
    } else {
        w.kv_bool("supported", false);
        w.kv_str("mode", "none");
        w.kv_str("saved_mode", saved_sfp_mode);
        w.kv_str("active", "eth");
        w.kv_bool("sfp_active", false);
        w.kv_bool("present", false);
        w.kv_bool("link", false);
        w.kv_u64("speed_mbps", 0);
    }
    w.end_obj();

    // Top-level `zones` list from `/etc/config/firewall`
    w.key_arr("zones");
    for z in &all_zones {
        w.val_str(z);
    }
    w.end_arr();

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Bind `iface_name` to `target_zone` (or remove from all zones when `target_zone` is `None` / empty)
/// in live `/etc/config/firewall`, commit, and reload firewall.
fn apply_live_firewall_zone_binding(iface_name: &str, target_zone: Option<&str>) -> Result<bool, String> {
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
                    let _ = run_uci_quiet(&["delete", &format!("firewall.{zref}.network")]);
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
                let _ = run_uci_quiet(&["del_list", &format!("firewall.{zref}.network={iface_name}")]);
            }
            if has_in_opt {
                if let Some(opt_val) = sec.opt("network") {
                    let remaining: Vec<&str> = opt_val
                        .split_ascii_whitespace()
                        .filter(|&n| n != iface_name)
                        .collect();
                    let _ = run_uci_quiet(&["delete", &format!("firewall.{zref}.network")]);
                    for item in remaining {
                        let _ = run_uci_quiet(&[
                            "add_list",
                            &format!("firewall.{zref}.network={item}"),
                        ]);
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

pub fn handle_wan_interfaces_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());
    let live = is_live_openwrt_host(tx_state_dir);

    match action.as_str() {
        "restart" | "redial" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "logical_wan"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            let opt_sid = extract_json_u64_flex(body, "pppoe_sid")
                .map(|v| v.min(u16::MAX as u64) as u16);
            execute_wan_redial(&name, opt_sid, None, tx_state_dir, board, &action, request_id)
        }
        "stop" | "start" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "logical_wan"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            if !is_valid_uci_section(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid interface name",
                    request_id,
                );
            }
            let mut applied_live = false;
            if live {
                let ubus_method = if action == "stop" { "down" } else { "up" };
                let obj = format!("network.interface.{name}");
                match crate::live_hw::run_cmd_capture_timeout(
                    "ubus",
                    &["call", &obj, ubus_method],
                    5000,
                ) {
                    Ok((0, _, _)) => {
                        crate::live_hw::invalidate_live_caches_for_pkg("network");
                        applied_live = true;
                    }
                    Ok((code, _, stderr)) => {
                        let err = stderr.trim();
                        return HttpResponse::error_json(
                            502,
                            "UBUS_APPLY_ERROR",
                            &if err.is_empty() {
                                format!("ubus call {obj} {ubus_method} exited {code}")
                            } else {
                                format!("ubus call {obj} {ubus_method} failed (exit {code}): {err}")
                            },
                            request_id,
                        );
                    }
                    Err(e) => {
                        return HttpResponse::error_json(
                            502,
                            "UBUS_APPLY_ERROR",
                            &format!("ubus {ubus_method} failed: {e}"),
                            request_id,
                        );
                    }
                }
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "interface '{name}' {action} {}",
                    if applied_live { "executed via ubus" } else { "staged" }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_str("name", &name);
            w.kv_str("action", &action);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "delete" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            if !is_valid_uci_section(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid interface name",
                    request_id,
                );
            }
            if matches!(name.as_str(), "loopback" | "lan") {
                return HttpResponse::error_json(
                    409,
                    "AUTHORITY_VIOLATION",
                    "cannot delete protected management interface (lan/loopback)",
                    request_id,
                );
            }
            let path = tx_state_dir.join("wan_interfaces.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                let _ = run_uci_quiet(&["delete", &format!("network.{name}")]);
                if let Err(e) = run_uci(&["commit", "network"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                let _ = apply_live_firewall_zone_binding(&name, None);
                spawn_detached("/etc/init.d/network", &["reload"]);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "interface '{name}' deleted{}",
                    if applied_live { " and network reloaded" } else { "" }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("name", &name);
            w.kv_str("action", "delete");
            w.kv_bool("deleted", true);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "set_sfp_combo" => {
            let mode = extract_json_string(body, "mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !crate::live_hw::is_valid_sfp_combo_mode(&mode) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "mode must be one of auto|eth|sfp|sfp1g|hsgmii|hsgmii_an|sgmii1g|sgmii1g_an|1000x_an|2500x_an|usxgmii|usxgmii_noan",
                    request_id,
                );
            }
            let path = tx_state_dir.join("wan_globals.tsv");
            let mut map = load_tsv_map(&path);
            map.insert("sfp_combo".to_string(), mode.clone());
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            let mut live_state = None;
            if live {
                match crate::live_hw::write_sfp_combo_mode(None, &mode) {
                    Ok(st) => {
                        live_state = Some(st);
                        applied_live = true;
                    }
                    Err(e) => {
                        let code = if e.contains("mode=none") || e.contains("not present") {
                            409
                        } else {
                            502
                        };
                        return HttpResponse::error_json(code, "SFP_COMBO_ERROR", &e, request_id);
                    }
                }
                let net_uci = parse_uci_file(Path::new("/etc/config/network"));
                let gref = net_uci
                    .iter()
                    .enumerate()
                    .find(|(_, s)| s.stype == "globals")
                    .map(|(i, _)| canonical_uci_ref(&net_uci, i))
                    .unwrap_or_else(|| {
                        let _ = run_uci_set_kv("network.globals", "globals");
                        "globals".to_string()
                    });
                let _ = run_uci_set_kv(&format!("network.{gref}.sfp_combo"), &mode);
                if let Err(e) = run_uci(&["commit", "network"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
            }
            let receipt = build_write_receipt(
                board,
                if applied_live {
                    HwProgrammed::True
                } else {
                    HwProgrammed::NotApplicable
                },
                if applied_live {
                    "SFP/LAN1 2.5G combo mode applied live and persisted to UCI network.globals.sfp_combo"
                } else {
                    "SFP/LAN1 2.5G combo mode staged"
                },
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("action", "set_sfp_combo");
            w.kv_str("mode", &mode);
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", applied_live);
            if let Some(ref st) = live_state {
                w.key_obj("sfp_combo");
                w.kv_bool("supported", st.supported);
                w.kv_str("mode", &st.mode);
                w.kv_str("saved_mode", &mode);
                w.kv_str("active", &st.active);
                w.kv_bool("sfp_active", st.sfp_active);
                w.kv_bool("present", st.present);
                w.kv_bool("link", st.link);
                w.kv_u64("speed_mbps", st.speed_mbps);
                w.end_obj();
            }
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save_globals" => {
            let ula_opt = extract_json_string(body, "ula_prefix");
            let steer_opt = extract_json_str_flex(body, "packet_steering");
            let flows_opt = extract_json_str_flex(body, "steering_flows");
            let duid_opt = extract_json_string(body, "dhcp_default_duid");
            for v in [&ula_opt, &steer_opt, &flows_opt, &duid_opt].into_iter().flatten() {
                if !is_valid_uci_value(v) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid global network option value",
                        request_id,
                    );
                }
            }
            let path = tx_state_dir.join("wan_globals.tsv");
            let mut map = load_tsv_map(&path);
            if let Some(ref v) = ula_opt {
                map.insert("ula_prefix".to_string(), v.clone());
            }
            if let Some(ref v) = steer_opt {
                map.insert("packet_steering".to_string(), v.clone());
            }
            if let Some(ref v) = flows_opt {
                map.insert("steering_flows".to_string(), v.clone());
            }
            if let Some(ref v) = duid_opt {
                map.insert("dhcp_default_duid".to_string(), v.clone());
            }
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                let net_uci = parse_uci_file(Path::new("/etc/config/network"));
                let gref = net_uci
                    .iter()
                    .enumerate()
                    .find(|(_, s)| s.stype == "globals")
                    .map(|(i, _)| canonical_uci_ref(&net_uci, i))
                    .unwrap_or_else(|| {
                        let _ = run_uci_set_kv("network.globals", "globals");
                        "globals".to_string()
                    });
                if let Some(ref v) = ula_opt {
                    if v.trim().is_empty() {
                        let _ = run_uci_quiet(&["delete", &format!("network.{gref}.ula_prefix")]);
                    } else {
                        let _ = run_uci_set_kv(&format!("network.{gref}.ula_prefix"), v.trim());
                    }
                }
                if let Some(ref v) = steer_opt {
                    let _ = run_uci_set_kv(&format!("network.{gref}.packet_steering"), v.trim());
                }
                if let Some(ref v) = flows_opt {
                    if v.trim().is_empty() {
                        let _ =
                            run_uci_quiet(&["delete", &format!("network.{gref}.steering_flows")]);
                    } else {
                        let _ = run_uci_set_kv(&format!("network.{gref}.steering_flows"), v.trim());
                    }
                }
                if let Some(ref v) = duid_opt {
                    if v.trim().is_empty() {
                        let _ = run_uci_quiet(&[
                            "delete",
                            &format!("network.{gref}.dhcp_default_duid"),
                        ]);
                    } else {
                        let _ =
                            run_uci_set_kv(&format!("network.{gref}.dhcp_default_duid"), v.trim());
                    }
                }
                if let Err(e) = run_uci(&["commit", "network"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                spawn_detached("/etc/init.d/network", &["reload"]);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                if applied_live {
                    "global network options committed to UCI network and reloaded"
                } else {
                    "global network options staged"
                },
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("action", "save_globals");
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save_device" => {
            let name = extract_json_string(body, "name").unwrap_or_default();
            if !is_valid_netdev_name(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid device name",
                    request_id,
                );
            }
            let dev_type = extract_json_string(body, "type").unwrap_or_else(|| "bridge".to_string());
            if !matches!(dev_type.as_str(), "bridge" | "8021q" | "macvlan" | "device" | "netdev") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid device type",
                    request_id,
                );
            }
            let ports_opt = extract_json_string_array(body, "ports");
            if let Some(ref ports) = ports_opt {
                if name == "br-lan" && ports.is_empty() {
                    return HttpResponse::error_json(
                        409,
                        "BR_LAN_EMPTY_PORTS",
                        "拒绝将 br-lan 桥接端口清空（空 ports 会导致全部 LAN 管理口失联）",
                        request_id,
                    );
                }
                for p in ports {
                    if !is_valid_netdev_name(p) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid bridge port name",
                            request_id,
                        );
                    }
                }
            }
            let mtu_clear = json_key_is_explicit_clear(body, "mtu");
            let mtu_opt = extract_json_u64_flex(body, "mtu");
            if let Some(m) = mtu_opt {
                if !(576..=9000).contains(&m) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mtu must be within 576..=9000",
                        request_id,
                    );
                }
            }
            let mac_opt = extract_json_string(body, "macaddr");
            if let Some(ref mac) = mac_opt {
                if !is_valid_mac_or_empty(mac.trim()) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid device macaddr",
                        request_id,
                    );
                }
            }
            let igmp_opt = extract_json_bool(body, "igmp_snooping");
            let empty_opt = extract_json_bool(body, "bridge_empty");
            let vlanf_opt = extract_json_bool(body, "vlan_filtering");
            let ipv6_opt = extract_json_bool(body, "ipv6");
            let req_sec = extract_json_string(body, "section").filter(|s| is_valid_uci_ref(s));

            let path = tx_state_dir.join("wan_devices.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
            let ports_joined = ports_opt.as_ref().map(|p| p.join(" ")).unwrap_or_default();
            rows.push(vec![
                name.clone(),
                dev_type.clone(),
                ports_joined.clone(),
                mtu_opt.map(|m| m.to_string()).unwrap_or_default(),
            ]);
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }

            let mut applied_live = false;
            if live {
                let net_uci = parse_uci_file(Path::new("/etc/config/network"));
                let sec_ref = req_sec
                    .or_else(|| {
                        net_uci
                            .iter()
                            .enumerate()
                            .find(|(_, s)| s.stype == "device" && s.opt("name") == Some(name.as_str()))
                            .map(|(i, _)| canonical_uci_ref(&net_uci, i))
                    })
                    .unwrap_or_else(|| {
                        let _ = run_uci(&["add", "network", "device"]);
                        let _ = run_uci_set_kv("network.@device[-1].name", &name);
                        "@device[-1]".to_string()
                    });
                let _ = run_uci_set_kv(&format!("network.{sec_ref}.name"), &name);
                if dev_type != "netdev" && dev_type != "device" {
                    let _ = run_uci_set_kv(&format!("network.{sec_ref}.type"), &dev_type);
                }
                if let Some(ref ports) = ports_opt {
                    let _ = run_uci_quiet(&["delete", &format!("network.{sec_ref}.ports")]);
                    for p in ports {
                        let _ = run_uci(&["add_list", &format!("network.{sec_ref}.ports={p}")]);
                    }
                }
                if let Some(m) = mtu_opt {
                    let _ = run_uci_set_kv(&format!("network.{sec_ref}.mtu"), &m.to_string());
                } else if mtu_clear {
                    let _ = run_uci_quiet(&["delete", &format!("network.{sec_ref}.mtu")]);
                }
                if let Some(ref mac) = mac_opt {
                    let trimmed = mac.trim();
                    if trimmed.is_empty() {
                        let _ = run_uci_quiet(&["delete", &format!("network.{sec_ref}.macaddr")]);
                    } else {
                        let _ = run_uci_set_kv(&format!("network.{sec_ref}.macaddr"), trimmed);
                    }
                }
                if let Some(v) = igmp_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{sec_ref}.igmp_snooping"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Some(v) = empty_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{sec_ref}.bridge_empty"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Some(v) = vlanf_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{sec_ref}.vlan_filtering"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Some(v) = ipv6_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{sec_ref}.ipv6"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Err(e) = run_uci(&["commit", "network"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                spawn_detached("/etc/init.d/network", &["reload"]);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "device '{name}' {}",
                    if applied_live {
                        "committed to UCI network and reloaded"
                    } else {
                        "staged"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("name", &name);
            w.kv_str("type", &dev_type);
            w.kv_str("action", "save_device");
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "save" | "create" => {
            let name = extract_json_string(body, "name")
                .or_else(|| extract_json_string(body, "logical_wan_id"))
                .or_else(|| extract_json_string(body, "interface"))
                .unwrap_or_default();
            if !is_valid_uci_section(&name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid interface name",
                    request_id,
                );
            }
            let proto = extract_json_string(body, "proto").unwrap_or_else(|| "dhcp".to_string());
            if !matches!(
                proto.as_str(),
                "dhcp"
                    | "dhcpv6"
                    | "static"
                    | "pppoe"
                    | "none"
                    | "wireguard"
                    | "l2tp"
                    | "pptp"
                    | "gre"
                    | "grev6"
                    | "vxlan"
                    | "6in4"
                    | "4in6"
                    | "6to4"
                    | "dslite"
                    | "map"
            ) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "unsupported interface proto",
                    request_id,
                );
            }
            let device_opt = extract_json_string(body, "device");
            if let Some(ref dev) = device_opt {
                if !dev.is_empty() && !is_valid_netdev_name(dev) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid device name",
                        request_id,
                    );
                }
            }
            let ipaddr_opt = extract_json_string(body, "ipaddr");
            let netmask_opt = extract_json_string(body, "netmask");
            let gateway_opt = extract_json_string(body, "gateway");
            let username_opt = extract_json_string(body, "username");
            let password_opt = extract_json_string(body, "password");
            let mac_opt = extract_json_string(body, "macaddr");
            let mtu_clear = json_key_is_explicit_clear(body, "mtu");
            let mtu_opt = extract_json_u64_flex(body, "mtu");
            let mru_clear = json_key_is_explicit_clear(body, "mru");
            let mru_opt = extract_json_u64_flex(body, "mru");
            let metric_clear = json_key_is_explicit_clear(body, "metric");
            let metric_opt = extract_json_u64_flex(body, "metric");
            let weight_clear = json_key_is_explicit_clear(body, "weight");
            let weight_opt = extract_json_u64_flex(body, "weight");
            let vlan_id_opt = extract_json_u64_flex(body, "vlan_id");
            let auto_opt = extract_json_bool(body, "auto");
            let disabled_opt = extract_json_bool(body, "disabled");
            let peerdns_opt = extract_json_bool(body, "peerdns");
            let defaultroute_opt = extract_json_bool(body, "defaultroute");
            let dns_opt = extract_json_string_array(body, "dns")
                .or_else(|| extract_json_string_array(body, "dns_servers"));
            let zone_opt = extract_json_string(body, "zone");
            let ip6assign_opt = extract_json_str_flex(body, "ip6assign");
            let reqprefix_opt = extract_json_string(body, "reqprefix");
            let reqaddress_opt = extract_json_string(body, "reqaddress");
            let hostname_opt = extract_json_string(body, "hostname");
            let service_opt = extract_json_string(body, "service");
            let ipv6_opt = extract_json_str_flex(body, "ipv6").or_else(|| {
                json_key_is_explicit_clear(body, "ipv6").then(String::new)
            });
            let keepalive_opt = extract_json_string(body, "keepalive").or_else(|| {
                json_key_is_explicit_clear(body, "keepalive").then(String::new)
            });
            let ac_opt = extract_json_string(body, "ac").or_else(|| {
                json_key_is_explicit_clear(body, "ac").then(String::new)
            });
            let pppd_options_opt = extract_json_string(body, "pppd_options").or_else(|| {
                json_key_is_explicit_clear(body, "pppd_options").then(String::new)
            });

            if let Some(m) = mtu_opt {
                if !(576..=9000).contains(&m) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mtu must be within 576..=9000",
                        request_id,
                    );
                }
            }
            if let Some(m) = mru_opt {
                if !(576..=9000).contains(&m) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mru must be within 576..=9000",
                        request_id,
                    );
                }
            }
            if let Some(ref v6) = ipv6_opt {
                let t = v6.trim();
                if !t.is_empty() && !matches!(t, "0" | "1" | "auto") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "ipv6 must be empty, 0, 1, or auto",
                        request_id,
                    );
                }
            }
            if let Some(ref ka) = keepalive_opt {
                if !is_valid_keepalive(ka) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "keepalive must be empty or 1-2 unsigned integers (e.g. '5 5')",
                        request_id,
                    );
                }
            }
            if let Some(ref po) = pppd_options_opt {
                if !is_valid_pppd_options(po) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "pppd_options contains forbidden shell metacharacters",
                        request_id,
                    );
                }
            }
            if let Some(ref mac) = mac_opt {
                if !is_valid_mac_or_empty(mac.trim()) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid macaddr",
                        request_id,
                    );
                }
            }
            if proto == "pppoe" {
                let empty_user = match username_opt.as_deref() {
                    Some(u) => u.trim().is_empty(),
                    None => action == "create",
                };
                if empty_user {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "PPPoE 拨号用户名不能为空",
                        request_id,
                    );
                }
            }
            let confirm_zone_change = extract_json_bool(body, "confirm_zone_change").unwrap_or(false);
            let custom_dns_flag = extract_json_bool(body, "custom_dns").unwrap_or(false);
            if let Some(ref z) = zone_opt {
                if !z.is_empty() && !is_valid_uci_section(z) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid firewall zone name",
                        request_id,
                    );
                }
                let current_zone = if live {
                    let (zmap, _) = parse_firewall_zone_map(None);
                    zmap.get(&name).cloned()
                } else {
                    None
                };
                if let Err(msg) = validate_interface_zone_transition(
                    &name,
                    current_zone.as_deref(),
                    (!z.is_empty()).then_some(z.as_str()),
                    confirm_zone_change,
                ) {
                    return HttpResponse::error_json(409, "ZONE_ESCALATION_BLOCKED", &msg, request_id);
                }
            }
            if let Some(ref dns_list) = dns_opt {
                for d in dns_list {
                    if !is_valid_ip_token(d) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid DNS server address",
                            request_id,
                        );
                    }
                }
            }
            for opt_str in [
                &ipaddr_opt,
                &netmask_opt,
                &gateway_opt,
                &username_opt,
                &password_opt,
                &ip6assign_opt,
                &reqprefix_opt,
                &reqaddress_opt,
                &hostname_opt,
                &service_opt,
                &ac_opt,
            ]
            .into_iter()
            .flatten()
            {
                if !is_valid_uci_value(opt_str) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid control character in interface parameter",
                        request_id,
                    );
                }
            }

            let device = device_opt.clone().unwrap_or_default();
            let path = tx_state_dir.join("wan_interfaces.tsv");
            let mut rows = load_tsv_rows(&path);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(name.as_str()));
            rows.push(vec![
                name.clone(),
                proto.clone(),
                device.clone(),
                metric_opt.map(|v| v.to_string()).unwrap_or_default(),
                weight_opt.map(|v| v.to_string()).unwrap_or_default(),
                vlan_id_opt.map(|v| v.to_string()).unwrap_or_default(),
                zone_opt.clone().unwrap_or_default(),
                ipv6_opt.clone().unwrap_or_default(),
                keepalive_opt.clone().unwrap_or_default(),
                ac_opt.clone().unwrap_or_default(),
                pppd_options_opt.clone().unwrap_or_default(),
                mru_opt.map(|v| v.to_string()).unwrap_or_default(),
                dns_opt
                    .as_ref()
                    .map(|l| l.join(" "))
                    .unwrap_or_default(),
            ]);
            if let Err(e) = save_tsv_rows(&path, &rows) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }

            let mut applied_live = false;
            if live {
                if action == "create" || !run_uci_quiet(&["get", &format!("network.{name}")]) {
                    if let Err(e) = run_uci_set_kv(&format!("network.{name}"), "interface") {
                        return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                    }
                }
                if let Err(e) = run_uci_set_kv(&format!("network.{name}.proto"), &proto) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                let set_or_del = |opt_name: &str, val: &Option<String>| {
                    if let Some(ref v) = val {
                        let t = v.trim();
                        if t.is_empty() {
                            let _ = run_uci_quiet(&[
                                "delete",
                                &format!("network.{name}.{opt_name}"),
                            ]);
                        } else {
                            let _ = run_uci_set_kv(&format!("network.{name}.{opt_name}"), t);
                        }
                    }
                };
                set_or_del("device", &device_opt);
                set_or_del("ipaddr", &ipaddr_opt);
                set_or_del("netmask", &netmask_opt);
                set_or_del("gateway", &gateway_opt);
                set_or_del("username", &username_opt);
                if let Some(ref pw) = password_opt {
                    if !pw.is_empty() {
                        let _ = run_uci_set_kv(&format!("network.{name}.password"), pw);
                    }
                }
                set_or_del("macaddr", &mac_opt);
                set_or_del("ip6assign", &ip6assign_opt);
                set_or_del("reqprefix", &reqprefix_opt);
                set_or_del("reqaddress", &reqaddress_opt);
                set_or_del("hostname", &hostname_opt);
                set_or_del("service", &service_opt);
                set_or_del("ipv6", &ipv6_opt);
                set_or_del("keepalive", &keepalive_opt);
                set_or_del("ac", &ac_opt);
                set_or_del("pppd_options", &pppd_options_opt);

                if let Some(m) = mtu_opt {
                    let _ = run_uci_set_kv(&format!("network.{name}.mtu"), &m.to_string());
                } else if mtu_clear {
                    let _ = run_uci_quiet(&["delete", &format!("network.{name}.mtu")]);
                }
                if let Some(m) = mru_opt {
                    let _ = run_uci_set_kv(&format!("network.{name}.mru"), &m.to_string());
                } else if mru_clear {
                    let _ = run_uci_quiet(&["delete", &format!("network.{name}.mru")]);
                }
                if let Some(m) = metric_opt {
                    let _ = run_uci_set_kv(&format!("network.{name}.metric"), &m.to_string());
                } else if metric_clear {
                    let _ = run_uci_quiet(&["delete", &format!("network.{name}.metric")]);
                }
                if let Some(wt) = weight_opt {
                    let _ = run_uci_set_kv(&format!("network.{name}.weight"), &wt.to_string());
                } else if weight_clear {
                    let _ = run_uci_quiet(&["delete", &format!("network.{name}.weight")]);
                }
                if let Some(v) = auto_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{name}.auto"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Some(v) = disabled_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{name}.disabled"),
                        if v { "1" } else { "0" },
                    );
                }
                let mut skip_runtime_dns_freeze = false;
                if let Some(ref dns_list) = dns_opt {
                    if matches!(proto.as_str(), "dhcp" | "dhcpv6" | "pppoe")
                        && peerdns_opt != Some(false)
                        && !custom_dns_flag
                        && !dns_list.is_empty()
                    {
                        let cur_net = parse_uci_file(Path::new("/etc/config/network"));
                        let has_existing_uci_dns = cur_net
                            .iter()
                            .find(|s| s.stype == "interface" && s.name == name)
                            .is_some_and(|s| {
                                s.lists.get("dns").is_some_and(|l| !l.is_empty())
                                    || s.opt("dns").is_some_and(|d| !d.trim().is_empty())
                            });
                        if !has_existing_uci_dns {
                            if let Some(ubus_st) = fetch_live_ubus_interface_status(&name) {
                                if !ubus_st.dns_servers.is_empty()
                                    && dns_list == &ubus_st.dns_servers
                                {
                                    skip_runtime_dns_freeze = true;
                                }
                            }
                        }
                    }
                }
                if let Some(v) = peerdns_opt {
                    if !(skip_runtime_dns_freeze && !v) {
                        let _ = run_uci_set_kv(
                            &format!("network.{name}.peerdns"),
                            if v { "1" } else { "0" },
                        );
                    }
                }
                if let Some(v) = defaultroute_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{name}.defaultroute"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Some(ref dns_list) = dns_opt {
                    if !skip_runtime_dns_freeze {
                        let _ = run_uci_quiet(&["delete", &format!("network.{name}.dns")]);
                        for d in dns_list {
                            let _ = run_uci(&["add_list", &format!("network.{name}.dns={d}")]);
                        }
                    }
                }
                if let Err(e) = run_uci(&["commit", "network"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if let Some(ref z) = zone_opt {
                    let z_target = (!z.is_empty()).then_some(z.as_str());
                    let _ = apply_live_firewall_zone_binding(&name, z_target);
                }
                crate::live_hw::invalidate_live_caches_for_pkg("network");
                spawn_detached("/etc/init.d/network", &["reload"]);
                applied_live = true;
            }

            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "interface '{name}' ({proto}) {}",
                    if applied_live {
                        "committed to UCI network and reloaded"
                    } else {
                        "staged"
                    }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_str("name", &name);
            w.kv_str("proto", &proto);
            w.kv_str("action", &action);
            w.kv_bool("saved", true);
            w.kv_bool("applied_live", applied_live);
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be restart|redial|stop|start|save|create|delete|save_globals|save_device|set_sfp_combo",
            request_id,
        ),
    }
}

/// Prevent implicitly escalating a non-LAN / guest / WAN / IoT / DMZ interface into the trusted `lan`
/// firewall zone when the user is only editing parameters like MTU.
fn validate_interface_zone_transition(
    iface_name: &str,
    current_zone: Option<&str>,
    requested_zone: Option<&str>,
    confirm_zone_change: bool,
) -> Result<(), String> {
    if requested_zone != Some("lan") || iface_name == "lan" || confirm_zone_change {
        return Ok(());
    }
    if let Some(cz) = current_zone {
        if cz != "lan" {
            return Err(format!(
                "拒绝隐式将接口 '{iface_name}' 从防火墙区域 '{cz}' 提升到受信任区域 'lan'（如需修改请显式传 confirm_zone_change=true）"
            ));
        }
        return Ok(());
    }
    let lc = iface_name.to_ascii_lowercase();
    let is_untrusted_name = lc.starts_with("wan")
        || lc.starts_with("guest")
        || lc.starts_with("iot")
        || lc.starts_with("dmz")
        || lc.starts_with("iptv")
        || lc.starts_with("modem")
        || lc.starts_with("vpn")
        || lc.starts_with("wg")
        || lc.starts_with("wwan")
        || lc.contains("guest")
        || lc.contains("iot")
        || lc.contains("dmz");
    if is_untrusted_name {
        return Err(format!(
            "拒绝将非内网接口 '{iface_name}' 隐式划入受信任区域 'lan'（如需修改请显式传 confirm_zone_change=true）"
        ));
    }
    Ok(())
}

pub fn handle_wan_ipv6(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    let v6_ifaces: Vec<&UciSection> = net_uci
        .iter()
        .filter(|s| {
            s.stype == "interface"
                && (s.opt("proto") == Some("dhcpv6")
                    || s.name.contains('6')
                    || s.opt("ip6assign").is_some())
        })
        .collect();
    let lan_dhcp = dhcp_uci
        .iter()
        .find(|s| s.stype == "dhcp" && s.name == "lan");
    let receipt = build_read_receipt(
        board,
        !net_uci.is_empty(),
        HwProgrammed::NotApplicable,
        "IPv6 prefix delegation & RA/DHCPv6 configuration",
    );

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("ra_mode", lan_dhcp.and_then(|s| s.opt("ra")).unwrap_or("server"));
    w.kv_str(
        "dhcpv6_mode",
        lan_dhcp.and_then(|s| s.opt("dhcpv6")).unwrap_or("server"),
    );
    w.kv_str("ndp_mode", lan_dhcp.and_then(|s| s.opt("ndp")).unwrap_or("disabled"));
    w.key_arr("interfaces");
    for sec in &v6_ifaces {
        w.begin_obj();
        w.kv_str("name", &sec.name);
        w.kv_str("proto", sec.opt("proto").unwrap_or("dhcpv6"));
        w.kv_str("reqprefix", sec.opt("reqprefix").unwrap_or("auto"));
        w.kv_str("ip6assign", sec.opt("ip6assign").unwrap_or("60"));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn derive_iptv_laa_mac(sysroot: Option<&Path>, board: &BoardCapabilities, vlan_id: u64) -> String {
    let base_mac = read_sys_str(&resolve_in_sysroot(sysroot, "/sys/class/net/pon/address"))
        .or_else(|| read_sys_str(&resolve_in_sysroot(sysroot, "/sys/class/net/br-lan/address")))
        .and_then(|s| parse_mac_str(&s));
    let mut b = base_mac.unwrap_or_else(|| {
        let mut h: u64 = 0xcbf29ce484222325;
        for byte in board.board_id.as_bytes() {
            h ^= *byte as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        [
            0x02,
            ((h >> 8) & 0xff) as u8,
            ((h >> 16) & 0xff) as u8,
            ((h >> 24) & 0xff) as u8,
            ((h >> 32) & 0xff) as u8,
            ((h >> 40) & 0xff) as u8,
        ]
    });
    // Set locally administered unicast bits (bit 1 = 1, bit 0 = 0) and perturb tail so IPTV
    // never collides with WAN PPPoE MAC on the same PON port / BRAS.
    b[0] = (b[0] | 0x02) & 0xfe;
    b[4] ^= ((vlan_id >> 8) as u8).wrapping_add(0x19);
    b[5] ^= ((vlan_id & 0xff) as u8).wrapping_add(0x4d);
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn discover_iptv_lan_ports(sysroot: Option<&Path>, net_uci: &[UciSection]) -> Vec<String> {
    let mut ports = Vec::new();
    let is_wired_lan = |p: &str| {
        !p.is_empty()
            && !p.starts_with("phy")
            && !p.starts_with("wl")
            && !p.starts_with("ra")
            && !p.starts_with("zte-mld")
            && !p.starts_with("fttr")
    };
    if let Some(br) = net_uci
        .iter()
        .find(|s| s.stype == "device" && s.opt("name") == Some("br-lan"))
    {
        for p in device_section_ports(br) {
            if is_wired_lan(&p) && !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if ports.is_empty() {
        for p in read_brif_ports(sysroot, "br-lan") {
            if is_wired_lan(&p) && !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if ports.is_empty() {
        for p in ["lan1", "lan2", "lan3", "lan4"] {
            ports.push(p.to_string());
        }
    }
    ports
}

pub fn handle_wan_iptv_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_iptv"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/iptv"));
    }
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let net_iptv = net_uci
        .iter()
        .find(|s| s.stype == "interface" && (s.name == "iptv_wan" || s.name == "iptv"));
    // Real UCI package names are `zte_msd` and `zte_omcproxy` (fallback to legacy hyphenated names if present)
    let mut msd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_msd"));
    if msd_uci.is_empty() {
        msd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-msd"));
    }
    let mut omc_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_omcproxy"));
    if omc_uci.is_empty() {
        omc_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-omcproxy"));
    }
    let persisted = load_tsv_map(&tx_state_dir.join("iptv_preset.tsv"));
    let sec = uci.iter().find(|s| s.name == "main").or_else(|| uci.first());

    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    let auth_type_uci = sec
        .and_then(|s| s.opt("auth_type"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let preset = persisted
        .get("preset")
        .cloned()
        .or_else(|| {
            if auth_type_uci == "pppoe" {
                Some("pppoe_auth".to_string())
            } else {
                sec.and_then(|s| s.opt("mode").or_else(|| s.opt("preset")).map(|v| v.to_string()))
            }
        })
        .unwrap_or_else(|| "ipoe_bridge".to_string());
    let vlan_id = persisted
        .get("vlan_id")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| sec.and_then(|s| s.opt("vlan_id").and_then(|v| v.parse().ok())))
        .unwrap_or(45);
    let mcast_vlan = persisted
        .get("mcast_vlan")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| sec.and_then(|s| s.opt("mcast_vlan").and_then(|v| v.parse().ok())))
        .unwrap_or(51);
    let igmp_snooping = persisted
        .get("igmp_snooping")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            sec.map(|s| {
                if s.opt("bridge_igmp_snooping").is_some() {
                    s.opt_bool("bridge_igmp_snooping", false)
                } else {
                    s.opt_bool("igmp_snooping", false)
                }
            })
            .unwrap_or(false)
        });
    let msd_enabled = persisted
        .get("msd_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            msd_uci
                .iter()
                .find(|s| s.name == "main")
                .or_else(|| msd_uci.first())
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("msd_enabled", false)))
                .unwrap_or(false)
        });
    let omcproxy_enabled = persisted
        .get("omcproxy_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            omc_uci
                .iter()
                .find(|s| s.name == "main")
                .or_else(|| omc_uci.first())
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("omcproxy_enabled", false)))
                .unwrap_or(false)
        });
    let lan_ports: Vec<String> = match persisted.get("lan_ports") {
        Some(v) if v == "__CLEARED__" => Vec::new(),
        Some(v) => v
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => {
            let mut list = Vec::new();
            if let Some(s) = sec {
                if let Some(ls) = s.lists.get("lan_ports") {
                    for p in ls {
                        for tok in p.split_ascii_whitespace() {
                            if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                                list.push(tok.to_string());
                            }
                        }
                    }
                }
                if let Some(opt_p) = s.opt("lan_ports") {
                    for tok in opt_p.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        if !tok.is_empty() && !list.iter().any(|x| x == tok) {
                            list.push(tok.to_string());
                        }
                    }
                }
            }
            list
        }
    };
    let available_lan_ports = discover_iptv_lan_ports(sysroot, &net_uci);
    let pppoe_enabled = persisted
        .get("pppoe_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            if auth_type_uci == "pppoe" {
                true
            } else if auth_type_uci == "ipoe" {
                false
            } else {
                sec.and_then(|s| s.opt("pppoe_enabled").map(|v| v == "1" || v == "true"))
                    .unwrap_or_else(|| {
                        preset == "pppoe_auth"
                            || net_iptv.is_some_and(|n| {
                                n.opt("proto") == Some("pppoe") && !n.opt_bool("disabled", false)
                            })
                    })
            }
        });
    let pppoe_username = match persisted.get("pppoe_username") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("pppoe_user").or_else(|| s.opt("pppoe_username")))
            .or_else(|| net_iptv.and_then(|n| n.opt("username")))
            .unwrap_or("")
            .to_string(),
    };
    let has_pppoe_password = match persisted.get("has_pppoe_password").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .and_then(|s| s.opt("pppoe_pass").or_else(|| s.opt("pppoe_password")))
            .or_else(|| net_iptv.and_then(|n| n.opt("password")))
            .is_some_and(|v| !v.is_empty()),
    };
    let suggested_laa_mac = derive_iptv_laa_mac(sysroot, board, vlan_id);
    let laa_mac = match persisted.get("laa_mac") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("macaddr").or_else(|| s.opt("laa_mac")))
            .or_else(|| net_iptv.and_then(|n| n.opt("macaddr")))
            .unwrap_or("")
            .to_string(),
    };

    let br_mcast_snooping = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/class/net/br-lan/bridge/multicast_snooping",
    ))
    .map(|v| v == "1")
    .unwrap_or(false);
    let l2_mcast_offload = enabled && (igmp_snooping || br_mcast_snooping);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !persisted.is_empty() || !msd_uci.is_empty() || !omc_uci.is_empty(),
        if l2_mcast_offload {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "IPTV / L2 multicast hardware offload preset (zte_iptv + zte_msd + zte_omcproxy)",
    );

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("preset", &preset);
    w.kv_str("mode", &preset);
    w.kv_str("auth_type", if pppoe_enabled { "pppoe" } else { "ipoe" });
    w.key_arr("available_presets");
    w.val_str("ipoe_bridge");
    w.val_str("ipoe_route");
    w.val_str("ipoe_wan_only");
    w.val_str("pppoe_auth");
    w.end_arr();
    w.key_arr("lan_ports");
    for p in &lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.key_arr("available_lan_ports");
    for p in &available_lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_u64("vlan_id", vlan_id);
    w.kv_u64("mcast_vlan", mcast_vlan);
    w.kv_bool("igmp_snooping", igmp_snooping);
    w.kv_bool("l2_mcast_offload", l2_mcast_offload);
    w.kv_bool("msd_enabled", msd_enabled);
    w.kv_bool("omcproxy_enabled", omcproxy_enabled);
    w.kv_bool("pppoe_enabled", pppoe_enabled);
    w.kv_str("pppoe_username", &pppoe_username);
    w.kv_bool("has_pppoe_password", has_pppoe_password);
    w.kv_str("laa_mac", &laa_mac);
    w.kv_str("suggested_laa_mac", &suggested_laa_mac);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_iptv_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let path = tx_state_dir.join("iptv_preset.tsv");
    let mut map = load_tsv_map(&path);

    let preset_opt = extract_json_string(body, "preset")
        .or_else(|| extract_json_string(body, "mode"))
        .map(|p| if p == "pppoe" { "pppoe_auth".to_string() } else { p });
    let enabled_opt = extract_json_bool(body, "enabled");
    let vlan_opt = extract_json_u64_flex(body, "vlan_id");
    let mcast_opt = extract_json_u64_flex(body, "mcast_vlan");
    let igmp_opt = extract_json_bool(body, "igmp_snooping")
        .or_else(|| extract_json_bool(body, "bridge_igmp_snooping"));
    let msd_opt = extract_json_bool(body, "msd_enabled");
    let omc_opt = extract_json_bool(body, "omcproxy_enabled");
    let lan_ports_opt: Option<Vec<String>> = extract_json_string_array(body, "lan_ports")
        .or_else(|| {
            extract_json_string(body, "lan_port").map(|s| {
                s.split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
        });
    let pppoe_en_opt = extract_json_bool(body, "pppoe_enabled").or_else(|| {
        preset_opt
            .as_deref()
            .map(|p| p == "pppoe_auth")
    });
    let pppoe_user_opt = extract_json_string(body, "pppoe_username")
        .or_else(|| extract_json_string(body, "pppoe_user"));
    let pppoe_pass_opt = extract_json_string(body, "pppoe_password")
        .or_else(|| extract_json_string(body, "pppoe_pass"));
    let clear_pppoe_pass = extract_json_bool(body, "clear_pppoe_password").unwrap_or(false);
    let laa_mac_opt = extract_json_string(body, "laa_mac")
        .or_else(|| extract_json_string(body, "macaddr"));
    let auto_laa_mac = extract_json_bool(body, "auto_laa_mac").unwrap_or(false);

    if let Some(ref ports) = lan_ports_opt {
        for p in ports {
            if !is_valid_netdev_name(p) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("invalid IPTV lan_ports entry: {p}"),
                    request_id,
                );
            }
        }
    }
    if let Some(ref preset) = preset_opt {
        if !matches!(
            preset.as_str(),
            "ipoe_bridge" | "ipoe_route" | "ipoe_wan_only" | "pppoe_auth"
        ) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "preset must be ipoe_bridge|ipoe_route|ipoe_wan_only|pppoe_auth",
                request_id,
            );
        }
        map.insert("preset".to_string(), preset.clone());
    }
    let effective_enabled = enabled_opt
        .unwrap_or_else(|| map.get("enabled").is_some_and(|v| v == "true" || v == "1"));
    let effective_preset = preset_opt
        .as_deref()
        .or_else(|| map.get("preset").map(String::as_str))
        .unwrap_or("ipoe_bridge");
    if effective_enabled
        && effective_preset == "ipoe_bridge"
        && lan_ports_opt.as_ref().is_some_and(|p| p.is_empty())
    {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "IPoE 桥接模式至少需要选择一个 IPTV 专口 (lan_ports)，否则 zte-iptv-ctl 将自动禁用",
            request_id,
        );
    }
    if let Some(en) = enabled_opt {
        map.insert("enabled".to_string(), if en { "true" } else { "false" }.to_string());
    }
    if let Some(v) = vlan_opt {
        if v > 4094 {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "vlan_id out of 0..4094", request_id);
        }
        map.insert("vlan_id".to_string(), v.to_string());
    }
    if let Some(v) = mcast_opt {
        if v > 4094 {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "mcast_vlan out of 0..4094", request_id);
        }
        map.insert("mcast_vlan".to_string(), v.to_string());
    }
    if let Some(v) = igmp_opt {
        map.insert("igmp_snooping".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(v) = msd_opt {
        map.insert("msd_enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(v) = omc_opt {
        map.insert("omcproxy_enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(ref ports) = lan_ports_opt {
        map.insert(
            "lan_ports".to_string(),
            if ports.is_empty() {
                "__CLEARED__".to_string()
            } else {
                ports.join(" ")
            },
        );
    }
    if let Some(ref u) = pppoe_user_opt {
        if !is_valid_uci_value(u) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in pppoe_username",
                request_id,
            );
        }
    }
    if let Some(ref pw) = pppoe_pass_opt {
        if !is_valid_uci_value(pw) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in pppoe_password",
                request_id,
            );
        }
    }
    let effective_vlan = vlan_opt
        .or_else(|| map.get("vlan_id").and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(45);
    let effective_pppoe = pppoe_en_opt
        .unwrap_or_else(|| map.get("pppoe_enabled").is_some_and(|v| v == "true" || v == "1"));

    let resolved_laa_mac: Option<String> = if auto_laa_mac {
        Some(derive_iptv_laa_mac(None, board, effective_vlan))
    } else if let Some(ref mac) = laa_mac_opt {
        let trimmed = mac.trim();
        if trimmed.is_empty() {
            if effective_pppoe {
                Some(derive_iptv_laa_mac(None, board, effective_vlan))
            } else {
                Some(String::new())
            }
        } else if let Some(bytes) = parse_mac_str(trimmed) {
            Some(format_mac_str(&bytes))
        } else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid laa_mac address",
                request_id,
            );
        }
    } else if effective_pppoe
        && map
            .get("laa_mac")
            .map(|v| v.is_empty() || v == "__CLEARED__")
            .unwrap_or(true)
    {
        Some(derive_iptv_laa_mac(None, board, effective_vlan))
    } else {
        None
    };

    if let Some(v) = pppoe_en_opt {
        map.insert("pppoe_enabled".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(ref u) = pppoe_user_opt {
        let t = u.trim();
        map.insert(
            "pppoe_username".to_string(),
            if t.is_empty() { "__CLEARED__".to_string() } else { t.to_string() },
        );
    }
    // Secret hygiene: NEVER persist plaintext pppoe_password to TSV!
    if clear_pppoe_pass {
        map.insert("has_pppoe_password".to_string(), "0".to_string());
    } else if let Some(ref pw) = pppoe_pass_opt {
        if !pw.is_empty() {
            map.insert("has_pppoe_password".to_string(), "1".to_string());
        }
    }
    if let Some(ref m) = resolved_laa_mac {
        map.insert(
            "laa_mac".to_string(),
            if m.is_empty() { "__CLEARED__".to_string() } else { m.clone() },
        );
    }

    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let mut applied_live = false;
    if is_live_openwrt_host(tx_state_dir) {
        let pkg = if Path::new("/etc/config/zte_iptv").exists() || !Path::new("/etc/config/iptv").exists() {
            "zte_iptv"
        } else {
            "iptv"
        };
        let _ = run_uci_set_kv(&format!("{pkg}.main"), "iptv");
        if let Some(en) = enabled_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.main.enabled"), if en { "1" } else { "0" });
        }
        if let Some(ref preset) = preset_opt {
            // zte-iptv-ctl ONLY accepts mode in {ipoe_wan_only, ipoe_route, ipoe_bridge};
            // authenticated IPTV PPPoE uses auth_type='pppoe' on zte_iptv.main instead of conflicting network.iptv!
            let uci_mode = if preset == "pppoe_auth" {
                "ipoe_wan_only"
            } else {
                preset.as_str()
            };
            let _ = run_uci_set_kv(&format!("{pkg}.main.mode"), uci_mode);
        }
        if let Some(v) = vlan_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.main.vlan_id"), &v.to_string());
        }
        if let Some(v) = mcast_opt {
            if v == 0 {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.mcast_vlan")]);
            } else {
                let _ = run_uci_set_kv(&format!("{pkg}.main.mcast_vlan"), &v.to_string());
            }
        }
        if let Some(v) = igmp_opt {
            let _ = run_uci_set_kv(
                &format!("{pkg}.main.bridge_igmp_snooping"),
                if v { "1" } else { "0" },
            );
        }
        if let Some(ref ports) = lan_ports_opt {
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.lan_ports")]);
            for p in ports {
                let _ = run_uci(&["add_list", &format!("{pkg}.main.lan_ports={p}")]);
            }
        }
        // Route authenticated IPTV PPPoE through real `zte_iptv` options (`auth_type`, `pppoe_user`,
        // `pppoe_pass`, `macaddr`, `pppoe_auto_mac`) managed by `zte-iptv-ctl` — NEVER write conflicting `network.iptv`!
        if pppoe_en_opt.is_some() || preset_opt.is_some() {
            let _ = run_uci_set_kv(
                &format!("{pkg}.main.auth_type"),
                if effective_pppoe { "pppoe" } else { "ipoe" },
            );
        }
        if let Some(ref u) = pppoe_user_opt {
            let t = u.trim();
            if t.is_empty() {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_user")]);
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_username")]);
            } else {
                let _ = run_uci_set_kv(&format!("{pkg}.main.pppoe_user"), t);
            }
        }
        if clear_pppoe_pass {
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_pass")]);
            let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.pppoe_password")]);
        } else if let Some(ref pw) = pppoe_pass_opt {
            if !pw.is_empty() {
                let _ = run_uci_set_kv(&format!("{pkg}.main.pppoe_pass"), pw);
            }
        }
        if let Some(ref m) = resolved_laa_mac {
            if m.is_empty() {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.macaddr")]);
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.main.laa_mac")]);
                let _ = run_uci_set_kv(&format!("{pkg}.main.pppoe_auto_mac"), "0");
            } else {
                let _ = run_uci_set_kv(&format!("{pkg}.main.macaddr"), m);
                let _ = run_uci_set_kv(
                    &format!("{pkg}.main.pppoe_auto_mac"),
                    if auto_laa_mac { "1" } else { "0" },
                );
            }
        }
        if let Err(e) = run_uci(&["commit", pkg]) {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }

        // Disable legacy conflicting `network.iptv` section if present so `zte-iptv-ctl` owns IPTV cleanly
        if run_uci_quiet(&["get", "network.iptv"]) {
            let _ = run_uci_set_kv("network.iptv.auto", "0");
            let _ = run_uci_set_kv("network.iptv.disabled", "1");
            if run_uci(&["commit", "network"]).is_ok() {
                crate::live_hw::invalidate_live_caches_for_pkg("network");
            }
        }

        // Real UCI configs: `zte_msd` and `zte_omcproxy` (init scripts: `zte-iptv-msd`, `zte-iptv-omcproxy`)
        if let Some(msd) = msd_opt {
            let msd_pkg = if Path::new("/etc/config/zte_msd").exists()
                || !Path::new("/etc/config/zte-iptv-msd").exists()
            {
                "zte_msd"
            } else {
                "zte-iptv-msd"
            };
            let _ = run_uci_set_kv(&format!("{msd_pkg}.main"), "msd");
            let _ = run_uci_set_kv(&format!("{msd_pkg}.main.enabled"), if msd { "1" } else { "0" });
            let _ = run_uci(&["commit", msd_pkg]);
            if Path::new("/etc/init.d/zte-iptv-msd").exists() {
                spawn_detached("/etc/init.d/zte-iptv-msd", &["reload"]);
            }
        }
        if let Some(omc) = omc_opt {
            let omc_pkg = if Path::new("/etc/config/zte_omcproxy").exists()
                || !Path::new("/etc/config/zte-iptv-omcproxy").exists()
            {
                "zte_omcproxy"
            } else {
                "zte-iptv-omcproxy"
            };
            let _ = run_uci_set_kv(&format!("{omc_pkg}.main"), "proxy");
            let _ = run_uci_set_kv(&format!("{omc_pkg}.main.enabled"), if omc { "1" } else { "0" });
            let _ = run_uci(&["commit", omc_pkg]);
            if Path::new("/etc/init.d/zte-iptv-omcproxy").exists() {
                spawn_detached("/etc/init.d/zte-iptv-omcproxy", &["reload"]);
            }
        }

        if Path::new("/usr/sbin/zte-iptv-ctl").exists() {
            spawn_detached("/usr/sbin/zte-iptv-ctl", &["apply"]);
        } else {
            spawn_detached("/etc/init.d/zte-iptv", &["reload"]);
        }
        let _ = fs::remove_file(&path);
        applied_live = true;
    }

    let out_laa = map
        .get("laa_mac")
        .filter(|v| v.as_str() != "__CLEARED__")
        .map(String::as_str)
        .unwrap_or("");
    let out_has_pw = map
        .get("has_pppoe_password")
        .is_some_and(|v| v == "1" || v == "true");
    let out_lan_ports: Vec<&str> = map
        .get("lan_ports")
        .filter(|v| v.as_str() != "__CLEARED__")
        .map(|v| {
            v.split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let receipt = build_write_receipt(
        board,
        if enabled_opt == Some(true) || map.get("enabled").map(|v| v == "true").unwrap_or(false) {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if applied_live {
            "IPTV multicast preset committed to UCI zte_iptv/zte_msd/zte_omcproxy and applied"
        } else {
            "IPTV multicast preset persisted"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    w.kv_str("preset", map.get("preset").map(|s| s.as_str()).unwrap_or("ipoe_bridge"));
    w.key_arr("lan_ports");
    for p in &out_lan_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_bool("pppoe_enabled", effective_pppoe);
    w.kv_bool("has_pppoe_password", out_has_pw);
    w.kv_str("laa_mac", out_laa);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_tunnels(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let tunnels: Vec<&UciSection> = uci
        .iter()
        .filter(|s| {
            s.stype == "interface"
                && matches!(
                    s.opt("proto"),
                    Some("4in6" | "6in4" | "6to4" | "dslite" | "map" | "gre" | "grev6" | "vxlan" | "l2tp" | "pptp" | "wireguard")
                )
        })
        .collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "WAN tunnel interfaces parsed from /etc/config/network",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("tunnels");
    for t in &tunnels {
        w.begin_obj();
        w.kv_str("name", &t.name);
        w.kv_str("proto", t.opt("proto").unwrap_or(""));
        w.kv_str("peeraddr", t.opt("peeraddr").unwrap_or(""));
        w.kv_str("tunlink", t.opt("tunlink").unwrap_or(""));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// M5 Wireless (`/api/wireless/*` — with real Issue #24 hostapd AP-ENABLED check!)
// ============================================================================

/// Probe real `hostapd` `AP-ENABLED` readiness for a wireless interface (Issue #24 + #27-2).
pub fn probe_hostapd_ap_enabled(sysroot: Option<&Path>, ifname: &str, disabled: bool) -> (bool, &'static str) {
    if disabled {
        return (false, "DISABLED");
    }
    if ifname.is_empty() || !is_valid_netdev_name(ifname) {
        return (false, "DEGRADED_NOT_ENABLED");
    }
    for rel in [
        format!("/var/run/hostapd-{ifname}.state"),
        format!("/tmp/run/hostapd-{ifname}.state"),
        format!("/run/hostapd-{ifname}.state"),
    ] {
        let p = resolve_in_sysroot(sysroot, &rel);
        if let Ok(raw) = fs::read_to_string(&p) {
            if raw.contains("AP-ENABLED") {
                return (true, "AP-ENABLED");
            }
            return (false, "DEGRADED_NOT_ENABLED");
        }
    }
    let has_ctrl_sock = [
        format!("/var/run/hostapd/{ifname}"),
        format!("/tmp/run/hostapd/{ifname}"),
        format!("/run/hostapd/{ifname}"),
    ]
    .iter()
    .any(|rel| resolve_in_sysroot(sysroot, rel).exists());
    let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{ifname}"));
    let oper = read_sys_str(&net_dir.join("operstate"));
    let carrier_up = read_sys_str(&net_dir.join("carrier")).as_deref() == Some("1");
    let link_up = oper.as_deref() == Some("up")
        || (oper.as_deref() == Some("unknown") && carrier_up);
    if has_ctrl_sock && link_up {
        return (true, "AP-ENABLED");
    }
    if sysroot.is_none() && (has_ctrl_sock || net_dir.exists()) {
        let obj = format!("hostapd.{ifname}");
        if let Ok((0, stdout, _)) =
            crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj, "get_status"], 1500)
        {
            if let Some(st) = extract_json_string(&stdout, "status")
                .or_else(|| extract_json_string(&stdout, "state"))
            {
                if st.eq_ignore_ascii_case("ENABLED") || st.eq_ignore_ascii_case("AP-ENABLED") {
                    return (true, "AP-ENABLED");
                }
            }
        }
    }
    (false, "DEGRADED_NOT_ENABLED")
}

/// Discover actual wireless AP interface names from `/var/run/hostapd/` and `/sys/class/net/`
/// (supports OpenWrt 25.12 `mt7996e` single-phy multi-band `phy0.0-ap0`/`phy0.1-ap0` and `zte-mld0`).
fn discover_wireless_ap_ifnames(sysroot: Option<&Path>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for dir in ["/var/run/hostapd", "/tmp/run/hostapd", "/run/hostapd"] {
        let p = resolve_in_sysroot(sysroot, dir);
        if let Ok(rd) = fs::read_dir(&p) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.is_empty()
                    && name != "global"
                    && !name.ends_with(".pid")
                    && is_valid_netdev_name(&name)
                {
                    set.insert(name);
                }
            }
        }
    }
    let net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
    if let Ok(rd) = fs::read_dir(&net_root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let p = ent.path();
            let is_wifi = p.join("wireless").exists()
                || p.join("phy80211").exists()
                || name.contains("-ap")
                || name.starts_with("zte-mld")
                || name.starts_with("wlan");
            if is_wifi && is_valid_netdev_name(&name) {
                set.insert(name);
            }
        }
    }
    set.into_iter().collect()
}

fn radio_band_ordinal(radio_name: &str, band: Option<&str>, fallback_idx: usize) -> usize {
    if let Some(b) = band {
        match b.to_ascii_lowercase().as_str() {
            "2g" | "2.4g" => return 0,
            "5g" => return 1,
            "6g" => return 2,
            _ => {}
        }
    }
    if let Some(rest) = radio_name.strip_prefix("radio") {
        if let Ok(n) = rest.parse::<usize>() {
            return n;
        }
    }
    fallback_idx
}

fn push_unique_ifname(cands: &mut Vec<String>, name: String) {
    if !name.is_empty() && !cands.iter().any(|x| x == &name) {
        cands.push(name);
    }
}

fn resolve_radio_candidate_ifnames(
    radio_name: &str,
    band: Option<&str>,
    radio_idx: usize,
    ap_ord: usize,
    matched_iface: Option<&UciSection>,
    discovered: &[String],
) -> Vec<String> {
    let mut cands = Vec::new();
    if let Some(iface) = matched_iface {
        if let Some(ifn) = iface.opt("ifname").filter(|s| !s.is_empty()) {
            push_unique_ifname(&mut cands, ifn.to_string());
        }
        if let Some(mld) = iface.opt("mld").filter(|s| !s.is_empty()) {
            push_unique_ifname(&mut cands, mld.to_string());
        }
        if iface.opt_bool("mlo", false) {
            push_unique_ifname(&mut cands, "zte-mld0".to_string());
        }
    }
    let band_idx = radio_band_ordinal(radio_name, band, radio_idx);
    // OpenWrt 25.12 single-wiphy multi-band (`mt7996e` -> `phy0.0-ap0`, `phy0.1-ap0`)
    push_unique_ifname(&mut cands, format!("phy0.{band_idx}-ap{ap_ord}"));
    if ap_ord != 0 {
        push_unique_ifname(&mut cands, format!("phy0.{band_idx}-ap0"));
    }
    // Classic multi-phy (`phy0-ap0`, `phy1-ap0`) and `phy{idx}.{band_idx}-ap{ord}`
    push_unique_ifname(&mut cands, format!("phy{radio_idx}-ap{ap_ord}"));
    if radio_idx != band_idx {
        push_unique_ifname(&mut cands, format!("phy{band_idx}-ap{ap_ord}"));
    }
    push_unique_ifname(&mut cands, format!("phy{radio_idx}.{band_idx}-ap{ap_ord}"));
    // Also match any discovered runtime hostapd/netdev matching this band prefix
    let pfx_single = format!("phy0.{band_idx}-ap");
    let pfx_multi = format!("phy{radio_idx}-ap");
    for d in discovered {
        if d.starts_with(&pfx_single) || d.starts_with(&pfx_multi) {
            push_unique_ifname(&mut cands, d.clone());
        }
    }
    // When MLO interface `zte-mld0` is present on system and this radio has an MLO/dual-band iface
    if discovered.iter().any(|d| d == "zte-mld0") {
        let is_mlo = matched_iface.is_some_and(|i| {
            i.opt_bool("mlo", false)
                || i.opt("mld").is_some_and(|s| !s.is_empty())
                || i.lists.get("device").is_some_and(|l| l.len() > 1)
        });
        if is_mlo {
            push_unique_ifname(&mut cands, "zte-mld0".to_string());
        }
    }
    cands
}

/// Decode OpenWrt 25.12 `wifi-scripts` `ssid2=` value from `hostapd-*.conf`:
/// - quoted ASCII string (`ssid2="MySSID"`, unescaping `\"` and `\\`)
/// - even-length hex bytes (`ssid2=e79498e894973447`, UTF-8 decoded)
fn parse_hostapd_ssid2(raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty() {
        return None;
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    if v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(v.len() / 2);
        let raw_b = v.as_bytes();
        for pair in raw_b.chunks_exact(2) {
            let s = std::str::from_utf8(pair).ok()?;
            bytes.push(u8::from_str_radix(s, 16).ok()?);
        }
        return String::from_utf8(bytes).ok();
    }
    None
}

fn parse_hostapd_runtime_ssid_conf(raw: &str, map: &mut BTreeMap<String, String>) {
    let mut cur_ifn: Option<String> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(v) = t.strip_prefix("interface=").or_else(|| t.strip_prefix("bss=")) {
            let name = v.trim();
            cur_ifn = (!name.is_empty() && is_valid_netdev_name(name)).then(|| name.to_string());
        } else if let Some(v) = t.strip_prefix("ssid2=") {
            if let (Some(ref ifn), Some(decoded)) = (&cur_ifn, parse_hostapd_ssid2(v)) {
                map.entry(ifn.clone()).or_insert(decoded);
            }
        } else if let Some(v) = t.strip_prefix("ssid=") {
            if let Some(ref ifn) = cur_ifn {
                map.entry(ifn.clone()).or_insert_with(|| v.to_string());
            }
        }
    }
}

/// Discover runtime `ifname -> ssid` pairs from OpenWrt generated `hostapd-*.conf` files
/// (zero-fork direct file scan supporting multi-BSS `interface=` + `bss=` and `ssid=` / `ssid2=` blocks).
fn discover_hostapd_runtime_ssids(sysroot: Option<&Path>) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for dir in ["/var/run", "/tmp/run", "/run"] {
        let p = resolve_in_sysroot(sysroot, dir);
        let Ok(rd) = fs::read_dir(&p) else {
            continue;
        };
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.starts_with("hostapd") || !fname.ends_with(".conf") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(ent.path()) else {
                continue;
            };
            parse_hostapd_runtime_ssid_conf(&raw, &mut map);
        }
    }
    map
}

/// Strict per-SSID candidate resolver (P1-2): never borrows another AP's status across BSSes,
/// keeps explicit `ifname` / MLO sections isolated, and matches runtime `hostapd-*.conf` SSIDs first.
fn resolve_ssid_candidate_ifnames(
    radio_name: &str,
    band: Option<&str>,
    radio_idx: usize,
    ap_ord: usize,
    iface: &UciSection,
    runtime_ssids: &BTreeMap<String, String>,
    claimed: &BTreeSet<String>,
) -> Vec<String> {
    let mut cands = Vec::new();
    let want_ssid = iface.opt("ssid").filter(|s| !s.is_empty());
    let has_mismatch = |ifn: &str| -> bool {
        match (want_ssid, runtime_ssids.get(ifn)) {
            (Some(want), Some(live)) => live != want,
            _ => false,
        }
    };
    let is_mlo = iface.name == "zte_wifi7_mlo"
        || iface.opt_bool("mlo", false)
        || iface.opt("mld").is_some_and(|s| !s.is_empty())
        || iface.lists.get("device").is_some_and(|l| l.len() > 1);
    if is_mlo {
        for cand in [
            iface.opt("ifname").filter(|s| !s.is_empty()),
            iface.opt("mld").filter(|s| !s.is_empty()),
            Some("zte-mld0"),
        ] {
            if let Some(ifn) = cand {
                if !claimed.contains(ifn) && !has_mismatch(ifn) {
                    push_unique_ifname(&mut cands, ifn.to_string());
                }
            }
        }
        return cands;
    }
    if let Some(ifn) = iface.opt("ifname").filter(|s| !s.is_empty()) {
        if !claimed.contains(ifn) && !has_mismatch(ifn) {
            push_unique_ifname(&mut cands, ifn.to_string());
        }
        return cands;
    }
    let band_idx = radio_band_ordinal(radio_name, band, radio_idx);
    let pfx_single = format!("phy0.{band_idx}-ap");
    let pfx_multi = format!("phy{radio_idx}-ap");
    let pfx_band = format!("phy{band_idx}-ap");
    let pfx_full = format!("phy{radio_idx}.{band_idx}-ap");
    if let Some(want_ssid) = want_ssid {
        for (ifn, live_ssid) in runtime_ssids {
            if claimed.contains(ifn) {
                continue;
            }
            let band_match = ifn.starts_with(&pfx_single)
                || ifn.starts_with(&pfx_multi)
                || ifn.starts_with(&pfx_band)
                || ifn.starts_with(&pfx_full);
            if band_match && live_ssid == want_ssid {
                push_unique_ifname(&mut cands, ifn.clone());
                return cands;
            }
        }
    }
    for exact in [
        format!("phy0.{band_idx}-ap{ap_ord}"),
        format!("phy{radio_idx}-ap{ap_ord}"),
        format!("phy{band_idx}-ap{ap_ord}"),
        format!("phy{radio_idx}.{band_idx}-ap{ap_ord}"),
    ] {
        if !claimed.contains(&exact) && !has_mismatch(&exact) {
            push_unique_ifname(&mut cands, exact);
        }
    }
    if cands.is_empty() {
        let fb = format!("phy0.{band_idx}-ap{ap_ord}");
        if !claimed.contains(&fb) && !has_mismatch(&fb) {
            push_unique_ifname(&mut cands, fb);
        }
    }
    cands
}

fn probe_hostapd_candidates(
    sysroot: Option<&Path>,
    candidates: &[String],
    disabled: bool,
) -> (String, bool, &'static str) {
    let default_name = candidates.first().cloned().unwrap_or_default();
    if disabled {
        return (default_name, false, "DISABLED");
    }
    let mut first_existing: Option<String> = None;
    for cand in candidates {
        let (ok, state) = probe_hostapd_ap_enabled(sysroot, cand, false);
        if ok {
            return (cand.clone(), true, state);
        }
        if first_existing.is_none()
            && (resolve_in_sysroot(sysroot, &format!("/sys/class/net/{cand}")).exists()
                || resolve_in_sysroot(sysroot, &format!("/var/run/hostapd/{cand}")).exists())
        {
            first_existing = Some(cand.clone());
        }
    }
    (
        first_existing.unwrap_or(default_name),
        false,
        "DEGRADED_NOT_ENABLED",
    )
}

fn fetch_mru_status_json(sysroot: Option<&Path>) -> Option<String> {
    crate::live_hw::fetch_mru_status_json(sysroot)
}

fn apply_live_wireless_mru(enabled: bool) -> Result<Option<String>, String> {
    let arg = if enabled { "1" } else { "0" };
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-mru", &["set", arg], 5000)?;
    let out_trim = stdout.trim();
    if code != 0 {
        let detail = extract_json_string(out_trim, "error")
            .filter(|s| !s.is_empty())
            .or_else(|| (!stderr.trim().is_empty()).then(|| stderr.trim().to_string()))
            .or_else(|| (!out_trim.is_empty()).then(|| out_trim.to_string()))
            .unwrap_or_else(|| format!("zte-mru set {arg} exited {code}"));
        return Err(detail);
    }
    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    if out_trim.starts_with('{') && out_trim.ends_with('}') {
        Ok(Some(out_trim.to_string()))
    } else {
        Ok(fetch_mru_status_json(None))
    }
}

fn match_live_band<'a>(
    live_bands: &'a [crate::live_hw::LiveWifiBand],
    band_opt: Option<&str>,
    idx: usize,
) -> Option<&'a crate::live_hw::LiveWifiBand> {
    if let Some(band) = band_opt {
        let bl = band.to_ascii_lowercase();
        let want_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
        let want_5g = bl == "5g" || bl.contains('5');
        if let Some(found) = live_bands.iter().find(|lb| {
            (want_2g && lb.channel >= 1 && lb.channel <= 14) || (want_5g && lb.channel >= 36)
        }) {
            return Some(found);
        }
    }
    live_bands.get(idx)
}

/// P0 MT7993 `channel="auto"` kill fix & channel/htmode/country validator:
/// NEVER allow writing `option channel 'auto'` to UCI; resolve `"auto"` / `""` / `"0"` to a
/// safe fixed non-DFS channel (`6` for 2.4G, `36` for 5G@160MHz, `149` for 5G@<=80MHz), and
/// validate channel/bandwidth legality (rejecting 160MHz on ch>=149, 40/80/160MHz on ch165, US/TW ch12/13).
pub(crate) fn resolve_and_validate_radio_channel(
    band: &str,
    htmode: &str,
    country: &str,
    raw_channel: &str,
) -> Result<String, String> {
    let bl = band.trim().to_ascii_lowercase();
    let is_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
    let is_5g = !is_2g && (bl == "5g" || bl.contains('5'));
    let ht_up = htmode.trim().to_ascii_uppercase();
    let is_160 = ht_up.ends_with("160");
    let is_20 = ht_up.ends_with("20");
    let cc = country.trim().to_ascii_uppercase();
    let t = raw_channel.trim();

    if t.is_empty() || t.eq_ignore_ascii_case("auto") || t == "0" {
        if is_2g {
            return Ok("6".to_string());
        }
        if is_160 {
            return Ok("36".to_string());
        }
        return Ok("149".to_string());
    }

    let ch = t
        .parse::<u32>()
        .map_err(|_| format!("无效无线信道 '{t}'（MT7993 不支持非法或非数字信道）"))?;

    if is_2g {
        if !(1..=13).contains(&ch) {
            return Err(format!("2.4G 频段信道必须在 1–13 之间，收到 {ch}"));
        }
        if matches!(cc.as_str(), "US" | "TW") && ch > 11 {
            return Err(format!(
                "当前国家码 {cc} 不支持 2.4G 信道 {ch}，请改用 1–11 信道"
            ));
        }
        return Ok(ch.to_string());
    }

    if is_5g {
        const VALID_5G: &[u32] = &[
            36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
            140, 144, 149, 153, 157, 161, 165,
        ];
        if !VALID_5G.contains(&ch) {
            return Err(format!("5G 频段不支持信道 {ch}"));
        }
        if ch == 165 && !is_20 && !ht_up.is_empty() {
            return Err(
                "5G 信道 165 仅支持 20MHz 频宽，不能搭配 40/80/160MHz（请改用 36/44/149 等信道）"
                    .to_string(),
            );
        }
        if is_160 && (ch >= 149 || (132..=144).contains(&ch)) {
            return Err(format!(
                "5G 160MHz 频宽不支持信道 {ch}（无连续 160MHz 频谱），请改用 36–64 信道或降为 80MHz"
            ));
        }
        return Ok(ch.to_string());
    }

    Ok(ch.to_string())
}

fn infer_radio_band_from_name<'a>(radio_name: &str, band_opt: Option<&'a str>) -> &'a str {
    if let Some(b) = band_opt.filter(|s| !s.trim().is_empty()) {
        return b;
    }
    if radio_name.ends_with('0') || radio_name.contains("2g") {
        "2g"
    } else {
        "5g"
    }
}

pub fn handle_wireless_radios_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-iface").collect();
    let live_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let wifi7_json = crate::live_hw::fetch_wifi7_status_json(sysroot);
    if wifi7_json
        .as_deref()
        .is_some_and(|j| j.contains("\"pending\":true"))
    {
        crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    }
    let mru_json = fetch_mru_status_json(sysroot);
    let discovered_aps = discover_wireless_ap_ifnames(sysroot);

    let mut any_degraded = false;
    let mut enabled_radios = 0usize;
    let mut ready_aps = 0usize;

    let mut w = JsonWriter::with_capacity(2560);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("radios");
    for (idx, r) in radios.iter().enumerate() {
        let disabled = r.opt_bool("disabled", false);
        let matched_iface = ifaces.iter().find(|i| {
            !i.opt_bool("disabled", false)
                && (i.opt("device") == Some(r.name.as_str())
                    || i.lists
                        .get("device")
                        .map(|l| l.iter().any(|d| d == &r.name))
                        .unwrap_or(false))
        })
        .or_else(|| {
            ifaces.iter().find(|i| {
                i.opt("device") == Some(r.name.as_str())
                    || i.lists
                        .get("device")
                        .map(|l| l.iter().any(|d| d == &r.name))
                        .unwrap_or(false)
            })
        });
        let cands = resolve_radio_candidate_ifnames(
            &r.name,
            r.opt("band"),
            idx,
            0,
            matched_iface.copied(),
            &discovered_aps,
        );
        let live_band = match_live_band(&live_bands, r.opt("band"), idx);
        let (ifname, mut ap_enabled, mut ready_state) =
            probe_hostapd_candidates(sysroot, &cands, disabled);
        if !disabled && !ap_enabled {
            if let Some(lb) = live_band {
                if lb.enabled && lb.ap_state == "ENABLED" {
                    ap_enabled = true;
                    ready_state = "AP-ENABLED";
                }
            }
        }
        if !disabled {
            enabled_radios += 1;
            if ap_enabled {
                ready_aps += 1;
            } else {
                any_degraded = true;
            }
        }
        let cfg_channel = r.opt("channel").unwrap_or("auto");
        let active_channel = live_band
            .filter(|lb| lb.channel > 0)
            .map(|lb| lb.channel.to_string())
            .unwrap_or_else(|| cfg_channel.to_string());
        let active_width = live_band.filter(|lb| lb.width_mhz > 0).map(|lb| lb.width_mhz);

        w.begin_obj();
        w.kv_str("name", &r.name);
        w.kv_str("band", r.opt("band").unwrap_or("2g"));
        w.kv_str("channel", cfg_channel);
        w.kv_str("active_channel", &active_channel);
        match active_width {
            Some(wm) => w.kv_u64("active_width_mhz", wm),
            None => w.kv_null("active_width_mhz"),
        }
        w.kv_str("htmode", r.opt("htmode").unwrap_or("EHT80"));
        w.kv_str("country", r.opt("country").unwrap_or("CN"));
        w.kv_str("txpower", r.opt("txpower").unwrap_or("auto"));
        w.kv_bool("disabled", disabled);
        w.kv_str("primary_ifname", &ifname);
        w.kv_bool("ap_enabled", ap_enabled);
        w.kv_str("ready_state", ready_state);
        w.kv_bool("mlo_capable", r.opt("htmode").map(|m| m.starts_with("EHT")).unwrap_or(true));
        if let Some(lb) = live_band {
            w.kv_u64("woe_hw_free", lb.hw_free);
            w.kv_u64("woe_batches", lb.batches);
        }
        w.end_obj();
    }
    w.end_arr();

    let mut mlo_groups: BTreeSet<String> = ifaces
        .iter()
        .filter_map(|i| i.opt("mld").map(|s| s.to_string()))
        .collect();
    for i in &ifaces {
        if i.opt_bool("mlo", false) {
            mlo_groups.insert(i.opt("ifname").unwrap_or(&i.name).to_string());
        }
    }
    w.kv_bool("mlo_enabled", !mlo_groups.is_empty());
    w.key_arr("mld_groups");
    for g in &mlo_groups {
        w.val_str(g);
    }
    w.end_arr();
    if let Some(ref w7) = wifi7_json {
        w.kv_raw("wifi7_live", w7);
    }
    if let Some(ref mj) = mru_json {
        w.kv_raw("mru_live", mj);
    }
    w.kv_u64("enabled_radios", enabled_radios as u64);
    w.kv_u64("ap_enabled_count", ready_aps as u64);

    let receipt = Receipt5D {
        config_saved: !uci.is_empty(),
        runtime_applied: !any_degraded && enabled_radios > 0,
        hw_programmed: if ready_aps > 0 {
            HwProgrammed::True
        } else if enabled_radios == 0 {
            HwProgrammed::NotApplicable
        } else {
            HwProgrammed::False
        },
        evidence_verified: if !uci.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if any_degraded {
            ExecutionStage::Observed
        } else if ready_aps > 0 {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Observed
        },
        health: if any_degraded {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        },
        evidence: if !uci.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: if any_degraded {
            "one or more enabled radios lack hostapd AP-ENABLED confirmation (Issue #24 guard)"
                .to_string()
        } else {
            "all enabled radios confirmed hostapd AP-ENABLED".to_string()
        },
    };
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wireless_ssids_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<(usize, &UciSection)> = uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "wifi-iface")
        .collect();
    let live_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let wifi7_json = crate::live_hw::fetch_wifi7_status_json(sysroot);
    if wifi7_json
        .as_deref()
        .is_some_and(|j| j.contains("\"pending\":true"))
    {
        crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    }
    let mru_json = fetch_mru_status_json(sysroot);
    let runtime_ssids = discover_hostapd_runtime_ssids(sysroot);
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "SSID list parsed from /etc/config/wireless (keys strictly redacted)",
    );

    let mut per_radio_ord: BTreeMap<String, usize> = BTreeMap::new();
    let mut claimed_ifnames: BTreeSet<String> = BTreeSet::new();
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("ssids");
    for (idx, (uci_idx, iface)) in ifaces.iter().enumerate() {
        let disabled = iface.opt_bool("disabled", false);
        let device_str = iface
            .opt("device")
            .map(|s| s.to_string())
            .or_else(|| iface.lists.get("device").map(|l| l.join(",")))
            .unwrap_or_else(|| "radio0".to_string());
        let primary_radio = device_str.split(',').next().unwrap_or("radio0");
        let is_ap = iface.opt("mode").unwrap_or("ap") == "ap";
        let is_mlo = iface.name == "zte_wifi7_mlo"
            || iface.opt_bool("mlo", false)
            || iface.opt("mld").is_some_and(|s| !s.is_empty())
            || iface.lists.get("device").is_some_and(|l| l.len() > 1);
        let (ifname, ap_enabled, ready_state) = if !is_ap {
            let ifn = iface.opt("ifname").unwrap_or("").to_string();
            let st = if disabled { "DISABLED" } else { "NON_AP" };
            (ifn, false, st)
        } else {
            let ap_ord = if !disabled && !is_mlo {
                let entry = per_radio_ord.entry(primary_radio.to_string()).or_insert(0);
                let cur = *entry;
                *entry += 1;
                cur
            } else {
                0
            };
            let radio_pos = radios
                .iter()
                .position(|r| r.name == primary_radio)
                .unwrap_or(idx);
            let radio_band = radios.get(radio_pos).and_then(|r| r.opt("band"));
            let cands = resolve_ssid_candidate_ifnames(
                primary_radio,
                radio_band,
                radio_pos,
                ap_ord,
                iface,
                &runtime_ssids,
                &claimed_ifnames,
            );
            let (ifn, ok, st) = probe_hostapd_candidates(sysroot, &cands, disabled);
            if !disabled && !ifn.is_empty() {
                claimed_ifnames.insert(ifn.clone());
            }
            (ifn, ok, st)
        };
        let _ = &live_bands;
        let mld_str = iface
            .opt("mld")
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if iface.opt_bool("mlo", false) {
                    ifname.clone()
                } else {
                    String::new()
                }
            });
        let uci_ref = canonical_uci_ref(&uci, *uci_idx);
        w.begin_obj();
        w.kv_str("name", &iface.name);
        w.kv_str("uci_section", &uci_ref);
        w.kv_str("device", &device_str);
        w.kv_str("ifname", &ifname);
        w.kv_str("ssid", iface.opt("ssid").unwrap_or(""));
        w.kv_str("mode", iface.opt("mode").unwrap_or("ap"));
        w.kv_str("network", iface.opt("network").unwrap_or("lan"));
        w.kv_str("encryption", iface.opt("encryption").unwrap_or("sae-mixed"));
        w.kv_bool("has_key", iface.opt("key").map(|k| !k.is_empty()).unwrap_or(false));
        w.kv_str("mld", &mld_str);
        w.kv_bool("mlo", iface.opt_bool("mlo", false) || !mld_str.is_empty());
        w.kv_bool("hidden", iface.opt_bool("hidden", false));
        w.kv_bool("isolate", iface.opt_bool("isolate", false));
        w.kv_bool("disabled", disabled);
        w.kv_bool("ap_enabled", ap_enabled);
        w.kv_str("ready_state", ready_state);
        w.end_obj();
    }
    w.end_arr();
    if let Some(ref w7) = wifi7_json {
        w.kv_raw("wifi7_live", w7);
    }
    if let Some(ref mj) = mru_json {
        w.kv_raw("mru_live", mj);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn resolve_live_wifi_iface_ref(
    name_opt: Option<&str>,
    ssid_opt: Option<&str>,
) -> Option<String> {
    let uci = parse_uci_file(Path::new("/etc/config/wireless"));
    if let Some(req_name) = name_opt.filter(|s| !s.is_empty()) {
        // First pass: exact canonical UCI reference (`@wifi-iface[N]` or named section)
        for (idx, sec) in uci.iter().enumerate() {
            if sec.stype != "wifi-iface" {
                continue;
            }
            let uci_ref = canonical_uci_ref(&uci, idx);
            if uci_ref == req_name {
                return Some(uci_ref);
            }
        }
        // Second pass: named section or ifname match
        for (idx, sec) in uci.iter().enumerate() {
            if sec.stype != "wifi-iface" {
                continue;
            }
            let uci_ref = canonical_uci_ref(&uci, idx);
            if sec.name == req_name || sec.opt("ifname") == Some(req_name) {
                return Some(uci_ref);
            }
        }
        if is_valid_uci_ref(req_name) {
            return Some(req_name.to_string());
        }
    }
    if let Some(ssid) = ssid_opt.filter(|s| !s.is_empty()) {
        for (idx, sec) in uci.iter().enumerate() {
            if sec.stype == "wifi-iface" && sec.opt("ssid") == Some(ssid) {
                return Some(canonical_uci_ref(&uci, idx));
            }
        }
    }
    None
}

fn is_mlo_active_in_uci(uci: &[UciSection]) -> bool {
    uci.iter().any(|s| {
        s.stype == "wifi-iface"
            && !s.opt_bool("disabled", false)
            && (s.opt_bool("mlo", false)
                || s.opt("mld").is_some_and(|m| !m.is_empty())
                || s.lists.get("device").is_some_and(|l| l.len() > 1))
    })
}

fn section_is_mlo_iface(sec: &UciSection) -> bool {
    sec.opt_bool("mlo", false)
        || sec.opt("mld").is_some_and(|m| !m.is_empty())
        || sec.lists.get("device").is_some_and(|l| l.len() > 1)
}

/// Canonical 802.11r truth check aligned with `zte-sqm-helpers/src/wifi7/engine.rs`:
/// anything other than unset / empty / `0` / `off` / `no` / `false` (case-insensitive)
/// counts as 802.11r enabled on a `wifi-iface`.
pub(crate) fn is_uci_11r_enabled(val: Option<&str>) -> bool {
    !matches!(
        val.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        None | Some("") | Some("0") | Some("off") | Some("no") | Some("false")
    )
}

fn is_wifi_iface_radio_disabled(w_uci: &[UciSection], iface: &UciSection) -> bool {
    let mut devs: Vec<&str> = Vec::new();
    if let Some(d) = iface.opt("device").filter(|s| !s.trim().is_empty()) {
        devs.push(d.trim());
    }
    if let Some(list) = iface.lists.get("device") {
        for d in list {
            if !d.trim().is_empty() {
                devs.push(d.trim());
            }
        }
    }
    if devs.is_empty() {
        return false;
    }
    let mut matched_any = false;
    for dev in devs {
        if let Some(radio) = w_uci
            .iter()
            .find(|s| s.stype == "wifi-device" && s.name == dev)
        {
            matched_any = true;
            if !radio.opt_bool("disabled", false) {
                return false;
            }
        }
    }
    matched_any
}

/// Collect canonical UCI section refs for all enabled AP `wifi-iface` sections
/// (whose radio is not disabled) that still have `ieee80211r` active.
pub(crate) fn collect_active_11r_wifi_sections(w_uci: &[UciSection]) -> Vec<String> {
    w_uci
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.stype == "wifi-iface"
                && !s.opt_bool("disabled", false)
                && s.opt("mode").unwrap_or("ap") == "ap"
                && !is_wifi_iface_radio_disabled(w_uci, s)
                && is_uci_11r_enabled(s.opt("ieee80211r"))
        })
        .map(|(idx, _)| canonical_uci_ref(w_uci, idx))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WirelessUciOp {
    Set(String, String),
    DeleteQuiet(String),
    Commit(&'static str),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SetMloApplyPlan {
    ops: Vec<WirelessUciOp>,
    wireless_changed: bool,
}

/// P1-3: Unified 802.11r/FT cleanup for any `wifi-iface` section so disabling 11r
/// removes every FT-only option AND any legacy `zmesh_orig_*` keys that block MLO preflight.
fn append_disable_11r_cleanup_ops(
    ops: &mut Vec<WirelessUciOp>,
    uref: &str,
    sec: &UciSection,
) -> bool {
    ops.push(WirelessUciOp::Set(
        format!("wireless.{uref}.ieee80211r"),
        "0".to_string(),
    ));
    for ft_opt in [
        "mobility_domain",
        "ft_over_ds",
        "ft_psk_generate_local",
        "r0kh",
        "r1kh",
        "pmk_r1_push",
        "nasid",
        "r1_key_holder",
        "r0_key_lifetime",
        "reassociation_deadline",
        "ft_iface",
    ] {
        if sec.opt(ft_opt).is_some() || sec.lists.contains_key(ft_opt) {
            ops.push(WirelessUciOp::DeleteQuiet(format!(
                "wireless.{uref}.{ft_opt}"
            )));
        }
    }
    let orig_keys: BTreeSet<&str> = sec
        .options
        .keys()
        .chain(sec.lists.keys())
        .map(String::as_str)
        .filter(|k| k.starts_with("zmesh_orig_"))
        .collect();
    for k in orig_keys {
        ops.push(WirelessUciOp::DeleteQuiet(format!("wireless.{uref}.{k}")));
    }
    true
}

fn plan_set_mlo_uci_ops(
    en: bool,
    disable_11r: bool,
    w_uci: &[UciSection],
    has_zte_roam: bool,
    has_zmesh: bool,
    has_zte_mesh: bool,
) -> Result<SetMloApplyPlan, String> {
    let mut plan = SetMloApplyPlan::default();
    if en || disable_11r {
        for (idx, sec) in w_uci.iter().enumerate() {
            if en && sec.stype == "wifi-device" {
                let raw_ch = sec.opt("channel").unwrap_or("auto");
                if raw_ch.trim().is_empty()
                    || raw_ch.eq_ignore_ascii_case("auto")
                    || raw_ch.trim() == "0"
                {
                    let band = infer_radio_band_from_name(&sec.name, sec.opt("band"));
                    let ht = sec
                        .opt("htmode")
                        .unwrap_or(if band == "2g" { "EHT40" } else { "EHT160" });
                    let cc = sec.opt("country").unwrap_or("CN");
                    let safe_ch = resolve_and_validate_radio_channel(band, ht, cc, raw_ch)?;
                    let uref = canonical_uci_ref(w_uci, idx);
                    plan.ops
                        .push(WirelessUciOp::Set(format!("wireless.{uref}.channel"), safe_ch));
                    plan.wireless_changed = true;
                }
            } else if sec.stype == "wifi-iface" {
                let is_ap = sec.opt("mode").unwrap_or("ap") == "ap";
                let uref = canonical_uci_ref(w_uci, idx);
                if en && is_ap {
                    if let Some(v11) = sec.opt("ieee80211v") {
                        if v11 == "1" || v11.eq_ignore_ascii_case("true") {
                            plan.ops.push(WirelessUciOp::Set(
                                format!("wireless.{uref}.bss_transition"),
                                "1".to_string(),
                            ));
                        }
                        plan.ops.push(WirelessUciOp::DeleteQuiet(format!(
                            "wireless.{uref}.ieee80211v"
                        )));
                        plan.wireless_changed = true;
                    }
                }
                // Issue #36-3 / P1-3: when disabling 802.11r for MLO, scrub EVERY wifi-iface section
                // (default_radio*, zmesh_ap_*, zmesh_ext*, etc.) including all FT-only options & legacy zmesh_orig_*.
                if disable_11r && (is_ap || sec.opt("ieee80211r").is_some()) {
                    if append_disable_11r_cleanup_ops(&mut plan.ops, &uref, sec) {
                        plan.wireless_changed = true;
                    }
                }
            }
        }
        if plan.wireless_changed {
            plan.ops.push(WirelessUciOp::Commit("wireless"));
        }
        if disable_11r {
            if has_zte_roam {
                plan.ops.push(WirelessUciOp::Set(
                    "zte_roam.global.ieee80211r".to_string(),
                    "0".to_string(),
                ));
                plan.ops.push(WirelessUciOp::DeleteQuiet(
                    "zte_roam.global.ieee80211v".to_string(),
                ));
                plan.ops.push(WirelessUciOp::Commit("zte_roam"));
            }
            if has_zmesh {
                plan.ops.push(WirelessUciOp::Set(
                    "zmesh.global.roam_11r".to_string(),
                    "0".to_string(),
                ));
                plan.ops.push(WirelessUciOp::Commit("zmesh"));
            }
            if has_zte_mesh {
                plan.ops.push(WirelessUciOp::Set(
                    "zte_mesh.global.ieee80211r".to_string(),
                    "0".to_string(),
                ));
                plan.ops.push(WirelessUciOp::Commit("zte_mesh"));
            }
        }
    }
    Ok(plan)
}

/// P0 MLO enable/disable helper:
/// - Before `zte-wifi7 set-mlo 1`, ALWAYS delete stale illegal `ieee80211v` on AP sections
///   (migrating `ieee80211v='1'` -> `bss_transition='1'`) and pin any `auto`/missing radio channels.
/// - If `disable_80211r: true` (or `force_disable_80211r: true`), clear `ieee80211r='0'` on ALL
///   wifi-iface sections (`default_radio*`, `zmesh_ap_*`, `zmesh_ext*`, etc.), `zte_roam`,
///   `zmesh`, and `zte_mesh`, then invalidate live wifi7 caches before invoking `zte-wifi7 set-mlo`.
fn apply_live_set_mlo(body: &str) -> Result<bool, String> {
    let en = extract_json_bool(body, "mlo")
        .or_else(|| extract_json_bool(body, "enabled"))
        .unwrap_or(false);
    let disable_11r = extract_json_bool(body, "disable_80211r")
        .or_else(|| extract_json_bool(body, "force_disable_80211r"))
        .unwrap_or(false);

    let w_uci = parse_uci_file(Path::new("/etc/config/wireless"));
    let plan = plan_set_mlo_uci_ops(
        en,
        disable_11r,
        &w_uci,
        Path::new("/etc/config/zte_roam").exists(),
        Path::new("/etc/config/zmesh").exists(),
        Path::new("/etc/config/zte_mesh").exists(),
    )?;

    for op in &plan.ops {
        match op {
            WirelessUciOp::Set(k, v) => {
                if k.starts_with("wireless.") {
                    run_uci_set_kv(k, v)?;
                } else {
                    let _ = run_uci_set_kv(k, v);
                }
            }
            WirelessUciOp::DeleteQuiet(k) => {
                let _ = run_uci_quiet(&["delete", k]);
            }
            WirelessUciOp::Commit(pkg) => {
                if *pkg == "wireless" {
                    run_uci(&["commit", pkg])?;
                } else {
                    let _ = run_uci(&["commit", pkg]);
                }
            }
        }
    }

    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    spawn_detached("/usr/sbin/zte-wifi7", &["set-mlo", if en { "1" } else { "0" }]);
    Ok(true)
}

#[derive(Clone, Debug)]
struct ParsedRadioPatch {
    name: String,
    channel: Option<String>,
    htmode: Option<String>,
    txpower: Option<String>,
    country: Option<String>,
    disabled: Option<bool>,
}

/// Extract & strictly validate single or dual-radio payloads (including `save_mlo_unified` / `radios: {...}` / `radios: [...]`).
fn parse_and_validate_radio_patches(
    body: &str,
    existing_uci: Option<&[UciSection]>,
) -> Result<Vec<ParsedRadioPatch>, String> {
    let global_country = extract_json_string(body, "country")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));

    let mut raw_entries: Vec<(String, &str)> = Vec::new();
    if let Some(robj) = find_json_object_body(body, "radios") {
        for (k, v) in split_json_object_entries(robj) {
            raw_entries.push((k, v));
        }
    } else if let Some(rarr) = find_json_array_body(body, "radios") {
        for obj in split_json_array_objects(rarr) {
            let rname = extract_json_string(obj, "name")
                .or_else(|| extract_json_string(obj, "device"))
                .unwrap_or_default();
            raw_entries.push((rname, obj));
        }
    } else {
        let rname = extract_json_string(body, "name")
            .or_else(|| extract_json_string(body, "device"))
            .unwrap_or_default();
        if !rname.is_empty() {
            raw_entries.push((rname, body));
        }
    }

    let mut out = Vec::with_capacity(raw_entries.len());
    for (rname, obj) in raw_entries {
        if !is_valid_uci_section(&rname) {
            return Err(format!("invalid radio section name: '{rname}'"));
        }
        let uci_sec = existing_uci.and_then(|u| {
            u.iter()
                .find(|s| s.stype == "wifi-device" && s.name == rname)
        });
        let band_str = extract_json_string(obj, "band")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| uci_sec.and_then(|s| s.opt("band").map(str::to_string)))
            .unwrap_or_else(|| infer_radio_band_from_name(&rname, None).to_string());
        let htmode_opt = extract_json_string(obj, "htmode").filter(|s| !s.is_empty());
        if let Some(ref ht) = htmode_opt {
            if !is_valid_uci_section(ht) {
                return Err(format!("invalid htmode '{ht}' for {rname}"));
            }
        }
        let eff_htmode = htmode_opt
            .as_deref()
            .or_else(|| uci_sec.and_then(|s| s.opt("htmode")))
            .unwrap_or(if band_str.contains('2') { "EHT40" } else { "EHT80" });
        let country_opt = extract_json_string(obj, "country")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
            .or_else(|| global_country.clone());
        let eff_country = country_opt
            .as_deref()
            .or_else(|| uci_sec.and_then(|s| s.opt("country")))
            .unwrap_or("CN");

        // Resolve & validate channel if channel OR htmode OR country changed; NEVER allow "auto"!
        let ch_in = extract_json_str_flex(obj, "channel");
        let resolved_ch = if let Some(ref raw_ch) = ch_in {
            Some(resolve_and_validate_radio_channel(
                &band_str,
                eff_htmode,
                eff_country,
                raw_ch,
            )?)
        } else if htmode_opt.is_some() || country_opt.is_some() {
            if let Some(cur_ch) = uci_sec.and_then(|s| s.opt("channel")) {
                Some(resolve_and_validate_radio_channel(
                    &band_str,
                    eff_htmode,
                    eff_country,
                    cur_ch,
                )?)
            } else {
                None
            }
        } else {
            None
        };

        let txpower = extract_json_str_flex(obj, "txpower").map(|p| p.trim().to_string());
        if let Some(ref p) = txpower {
            if !p.is_empty() && !p.eq_ignore_ascii_case("auto") && !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid txpower '{p}' for {rname}"));
            }
        }
        let disabled = extract_json_bool(obj, "disabled")
            .or_else(|| extract_json_bool(obj, "enabled").map(|en| !en));

        out.push(ParsedRadioPatch {
            name: rname,
            channel: resolved_ch,
            htmode: htmode_opt,
            txpower,
            country: country_opt,
            disabled,
        });
    }
    Ok(out)
}

fn apply_live_wireless_radios(body: &str) -> Result<bool, String> {
    let action = extract_json_string(body, "action").unwrap_or_default();
    if action == "set_mlo" {
        return apply_live_set_mlo(body);
    }
    if action == "reload" {
        spawn_full_wifi_restart();
        return Ok(true);
    }

    let w_uci = parse_uci_file(Path::new("/etc/config/wireless"));
    let patches = parse_and_validate_radio_patches(body, Some(&w_uci))?;
    let is_unified = action == "save_mlo_unified"
        || action == "save_all"
        || find_json_object_body(body, "radios").is_some()
        || find_json_array_body(body, "radios").is_some();

    if patches.is_empty() && !is_unified {
        spawn_full_wifi_restart();
        return Ok(true);
    }

    // Apply all radio patches in ONE atomic UCI transaction
    for p in &patches {
        if let Some(ref ch) = p.channel {
            run_uci_set_kv(&format!("wireless.{}.channel", p.name), ch)?;
        }
        if let Some(ref ht) = p.htmode {
            run_uci_set_kv(&format!("wireless.{}.htmode", p.name), ht)?;
        }
        if let Some(ref pwr) = p.txpower {
            if pwr.is_empty() || pwr.eq_ignore_ascii_case("auto") {
                let _ = run_uci_quiet(&["delete", &format!("wireless.{}.txpower", p.name)]);
            } else {
                run_uci_set_kv(&format!("wireless.{}.txpower", p.name), pwr)?;
            }
        }
        if let Some(ref cc) = p.country {
            run_uci_set_kv(&format!("wireless.{}.country", p.name), cc)?;
        }
        if let Some(dis) = p.disabled {
            run_uci_set_kv(
                &format!("wireless.{}.disabled", p.name),
                if dis { "1" } else { "0" },
            )?;
        }
    }

    // If unified MLO payload also carries SSID / key / hidden / encryption, update primary MLO/AP iface in the SAME commit!
    let unified_ssid = is_unified.then(|| extract_json_string(body, "ssid")).flatten();
    let unified_key = is_unified.then(|| extract_json_string(body, "key")).flatten();
    let unified_hidden = is_unified.then(|| extract_json_bool(body, "hidden")).flatten();
    let unified_enc = is_unified
        .then(|| extract_json_string(body, "encryption"))
        .flatten();
    if unified_ssid.is_some()
        || unified_key.is_some()
        || unified_hidden.is_some()
        || unified_enc.is_some()
    {
        let target_ifaces: Vec<(String, bool, bool)> = {
            let mlo_targets: Vec<(String, bool, bool)> = w_uci
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    s.stype == "wifi-iface"
                        && s.opt("mode").unwrap_or("ap") == "ap"
                        && section_is_mlo_iface(s)
                })
                .map(|(i, s)| {
                    (
                        canonical_uci_ref(&w_uci, i),
                        true,
                        s.opt("key").is_some_and(|k| !k.is_empty()),
                    )
                })
                .collect();
            if !mlo_targets.is_empty() {
                mlo_targets
            } else {
                w_uci
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| {
                        s.stype == "wifi-iface"
                            && s.opt("mode").unwrap_or("ap") == "ap"
                            && !s.opt_bool("disabled", false)
                    })
                    .take(2)
                    .map(|(i, s)| {
                        (
                            canonical_uci_ref(&w_uci, i),
                            false,
                            s.opt("key").is_some_and(|k| !k.is_empty()),
                        )
                    })
                    .collect()
            }
        };
        for (uref, is_mlo, has_existing_key) in &target_ifaces {
            if let Some(ref enc) = unified_enc {
                if *is_mlo && enc != "sae" {
                    return Err(
                        "Wi-Fi 7 MLO 网络必须使用 WPA3-SAE (sae) 加密，不支持 sae-mixed/WPA2"
                            .to_string(),
                    );
                }
                if enc != "none"
                    && enc != "owe"
                    && !has_existing_key
                    && unified_key.as_deref().map(str::is_empty).unwrap_or(true)
                {
                    return Err("启用加密时必须填写至少 8 位 Wi-Fi 密码".to_string());
                }
                if matches!(
                    enc.as_str(),
                    "sae" | "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp" | "none" | "owe"
                ) {
                    run_uci_set_kv(&format!("wireless.{uref}.encryption"), enc)?;
                }
            }
            if let Some(ref s) = unified_ssid {
                if !s.trim().is_empty() && is_valid_uci_value(s) {
                    run_uci_set_kv(&format!("wireless.{uref}.ssid"), s)?;
                }
            }
            if let Some(ref k) = unified_key {
                if !k.is_empty() {
                    if k.len() < 8 || !is_valid_uci_value(k) {
                        return Err("Wi-Fi 密码长度至少为 8 位且不能包含控制字符".to_string());
                    }
                    run_uci_set_kv(&format!("wireless.{uref}.key"), k)?;
                }
            }
            if let Some(hid) = unified_hidden {
                run_uci_set_kv(
                    &format!("wireless.{uref}.hidden"),
                    if hid { "1" } else { "0" },
                )?;
            }
        }
    }

    run_uci(&["commit", "wireless"])?;
    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    if is_unified {
        if let Some(mru_en) = extract_json_bool(body, "mru") {
            let _ = apply_live_wireless_mru(mru_en);
        }
    }
    spawn_full_wifi_restart();
    Ok(true)
}

fn apply_live_wireless_ssids(body: &str, action: &str) -> Result<bool, String> {
    if action == "set_mlo" {
        return apply_live_set_mlo(body);
    }

    let name_opt = extract_json_string(body, "uci_section")
        .or_else(|| extract_json_string(body, "section"))
        .or_else(|| extract_json_string(body, "name"));
    let ssid_opt = extract_json_string(body, "ssid");

    if action == "delete" {
        let sec_ref = resolve_live_wifi_iface_ref(name_opt.as_deref(), ssid_opt.as_deref())
            .ok_or_else(|| "target wifi-iface not found".to_string())?;
        run_uci(&["delete", &format!("wireless.{sec_ref}")])?;
        run_uci(&["commit", "wireless"])?;
        spawn_full_wifi_restart();
        return Ok(true);
    }

    let w_uci = parse_uci_file(Path::new("/etc/config/wireless"));
    let sec_ref = if action == "create" {
        let custom = name_opt
            .as_deref()
            .filter(|s| is_valid_uci_section(s))
            .map(|s| s.to_string());
        if let Some(sec_name) = custom {
            run_uci_set_kv(&format!("wireless.{sec_name}"), "wifi-iface")?;
            sec_name
        } else {
            run_uci(&["add", "wireless", "wifi-iface"])?;
            "@wifi-iface[-1]".to_string()
        }
    } else {
        resolve_live_wifi_iface_ref(name_opt.as_deref(), ssid_opt.as_deref())
            .ok_or_else(|| "target wifi-iface not found".to_string())?
    };

    let existing_sec = if action != "create" {
        w_uci
            .iter()
            .enumerate()
            .find(|(idx, _)| canonical_uci_ref(&w_uci, *idx) == sec_ref)
            .map(|(_, s)| s)
    } else {
        None
    };
    let existing_is_mlo = existing_sec.is_some_and(section_is_mlo_iface);
    let has_existing_key = existing_sec
        .and_then(|s| s.opt("key"))
        .is_some_and(|k| !k.is_empty());
    let req_mlo = extract_json_bool(body, "mlo").unwrap_or(existing_is_mlo);

    let enc_opt = extract_json_string(body, "encryption");
    let key_opt = extract_json_string(body, "key");
    let eff_enc = enc_opt
        .as_deref()
        .or_else(|| existing_sec.and_then(|s| s.opt("encryption")))
        .unwrap_or(if req_mlo { "sae" } else { "sae-mixed" });

    // P0 MLO encryption guard: MLO requires pure WPA3-SAE (`sae`), NEVER `sae-mixed`/WPA2!
    if req_mlo && matches!(eff_enc, "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp") {
        return Err(
            "Wi-Fi 7 MLO 网络必须使用 WPA3-SAE (sae) 加密，禁止写入 sae-mixed/WPA2".to_string(),
        );
    }

    // P0 Empty password guard when enabling/switching to encryption without an existing key
    if !matches!(eff_enc, "none" | "owe") {
        let provided_nonempty = key_opt.as_deref().is_some_and(|k| !k.is_empty());
        if !has_existing_key && !provided_nonempty {
            return Err("当前无线网络尚未设置密码，开启加密前请填写至少 8 位 Wi-Fi 密码".to_string());
        }
        if let Some(ref k) = key_opt {
            if !k.is_empty() && (k.len() < 8 || !is_valid_uci_value(k)) {
                return Err("Wi-Fi 密码长度至少为 8 位且不能包含控制字符".to_string());
            }
        }
    }

    if action == "create" {
        run_uci_set_kv(&format!("wireless.{sec_ref}.mode"), "ap")?;
    }
    if let Some(dev_raw) = extract_json_string(body, "device") {
        let devs: Vec<&str> = dev_raw
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if devs.len() > 1 {
            let _ = run_uci_quiet(&["delete", &format!("wireless.{sec_ref}.device")]);
            for d in devs {
                if is_valid_uci_section(d) {
                    run_uci(&["add_list", &format!("wireless.{sec_ref}.device={d}")])?;
                }
            }
        } else if let Some(d) = devs.first() {
            if is_valid_uci_section(d) {
                run_uci_set_kv(&format!("wireless.{sec_ref}.device"), d)?;
            }
        }
    } else if action == "create" {
        let band = extract_json_string(body, "band").unwrap_or_default();
        let default_radio = if band == "2g" { "radio0" } else { "radio1" };
        run_uci_set_kv(&format!("wireless.{sec_ref}.device"), default_radio)?;
    }

    if let Some(ref ssid) = ssid_opt {
        if !ssid.is_empty() && is_valid_uci_value(ssid) {
            run_uci_set_kv(&format!("wireless.{sec_ref}.ssid"), ssid)?;
        }
    }
    if let Some(ref enc) = enc_opt {
        if matches!(
            enc.as_str(),
            "sae" | "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp" | "none" | "owe"
        ) {
            run_uci_set_kv(&format!("wireless.{sec_ref}.encryption"), enc)?;
            if enc == "none" || enc == "owe" {
                let _ = run_uci_quiet(&["delete", &format!("wireless.{sec_ref}.key")]);
            }
        }
    } else if action == "create" {
        run_uci_set_kv(
            &format!("wireless.{sec_ref}.encryption"),
            if req_mlo { "sae" } else { "sae-mixed" },
        )?;
    }
    if let Some(ref key) = key_opt {
        if !key.is_empty() && is_valid_uci_value(key) && enc_opt.as_deref() != Some("none") {
            run_uci_set_kv(&format!("wireless.{sec_ref}.key"), key)?;
        }
    }
    if let Some(net) = extract_json_string(body, "network") {
        if is_valid_uci_section(&net) {
            run_uci_set_kv(&format!("wireless.{sec_ref}.network"), &net)?;
        }
    } else if action == "create" {
        run_uci_set_kv(&format!("wireless.{sec_ref}.network"), "lan")?;
    }
    if let Some(hid) = extract_json_bool(body, "hidden") {
        run_uci_set_kv(
            &format!("wireless.{sec_ref}.hidden"),
            if hid { "1" } else { "0" },
        )?;
    }
    let isolate_opt = extract_json_bool(body, "isolate")
        .or_else(|| extract_json_bool(body, "guest").filter(|&g| g));
    if let Some(iso) = isolate_opt {
        run_uci_set_kv(
            &format!("wireless.{sec_ref}.isolate"),
            if iso { "1" } else { "0" },
        )?;
    }
    let disabled_opt = extract_json_bool(body, "disabled")
        .or_else(|| extract_json_bool(body, "enabled").map(|en| !en));
    if let Some(dis) = disabled_opt {
        run_uci_set_kv(
            &format!("wireless.{sec_ref}.disabled"),
            if dis { "1" } else { "0" },
        )?;
    }
    if let Some(mlo) = extract_json_bool(body, "mlo") {
        run_uci_set_kv(
            &format!("wireless.{sec_ref}.mlo"),
            if mlo { "1" } else { "0" },
        )?;
    }
    // NEVER write spurious `option mld` on OpenWrt 25.12 mt7996e (only clean up stale `mld` if present on MLO edit)
    if existing_is_mlo && existing_sec.and_then(|s| s.opt("mld")).is_some() {
        let _ = run_uci_quiet(&["delete", &format!("wireless.{sec_ref}.mld")]);
    }

    run_uci(&["commit", "wireless"])?;
    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    spawn_full_wifi_restart();
    Ok(true)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RoamingApplyPlan {
    ops: Vec<WirelessUciOp>,
    wireless_changed: bool,
    zmesh_changed: bool,
    zte_mesh_changed: bool,
}

/// Build the exact unified UCI mutation plan for `POST /api/wireless/roaming`:
/// - Persists `zte_roam.global` (`roam_rssi_5g`, `roam_rssi_threshold` = `roam_rssi_5g`, `roam_rssi_2g`, 11k/v/r)
/// - Mirrors to `zmesh.global` (`roam_11r`, `roam_11k`, `roam_11v`, `roam_rssi_threshold` = `roam_rssi_5g`, `roam_rssi_2g`)
/// - Mirrors to `zte_mesh.global` (`ieee80211r`, `ieee80211k`, `bss_transition`, `rssi_steer_threshold`)
/// - Updates ALL `wifi-iface` sections in `/etc/config/wireless` (`default_radio*`, `zmesh_ap_*`, `zmesh_ext*`, etc.)
///   BEFORE any daemon reload so Roaming, Mesh, and Wi-Fi 7 MLO never disagree.
fn plan_wireless_roaming_uci_ops(
    body: &str,
    w_uci: &[UciSection],
    has_zmesh: bool,
    has_zte_mesh: bool,
) -> RoamingApplyPlan {
    let mlo_active = is_mlo_active_in_uci(w_uci);

    let en_opt = extract_json_bool(body, "enabled");
    let r_opt = extract_json_bool(body, "ieee80211r")
        .or_else(|| mlo_active.then_some(false));
    let k_opt = extract_json_bool(body, "ieee80211k");
    let bss_opt = extract_json_bool(body, "bss_transition")
        .or_else(|| extract_json_bool(body, "ieee80211v"));
    let rssi_5g_opt = extract_json_i64_flex(body, "roam_rssi_5g")
        .or_else(|| extract_json_i64_flex(body, "roam_rssi_threshold"));
    let rssi_2g_opt = extract_json_i64_flex(body, "roam_rssi_2g");
    let prof_opt = extract_json_string(body, "profile");

    let mut plan = RoamingApplyPlan::default();
    plan.ops.push(WirelessUciOp::Set(
        "zte_roam.global".to_string(),
        "roam".to_string(),
    ));
    if let Some(v) = en_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.enabled".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    }
    if let Some(v) = r_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.ieee80211r".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    }
    if let Some(v) = k_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.ieee80211k".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    }
    if let Some(v) = bss_opt {
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.bss_transition".to_string(),
            if v { "1" } else { "0" }.to_string(),
        ));
    }
    // Always clean up any legacy illegal `ieee80211v` key in `zte_roam`
    plan.ops
        .push(WirelessUciOp::DeleteQuiet("zte_roam.global.ieee80211v".to_string()));
    if let Some(rssi) = rssi_5g_opt {
        let clamped = rssi.clamp(-95, -40).to_string();
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.roam_rssi_5g".to_string(),
            clamped.clone(),
        ));
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.roam_rssi_threshold".to_string(),
            clamped,
        ));
    }
    if let Some(rssi2) = rssi_2g_opt {
        let clamped = rssi2.clamp(-95, -40).to_string();
        plan.ops.push(WirelessUciOp::Set(
            "zte_roam.global.roam_rssi_2g".to_string(),
            clamped,
        ));
    }
    if let Some(ref p) = prof_opt {
        if matches!(p.as_str(), "aggressive" | "balanced" | "conservative") {
            plan.ops.push(WirelessUciOp::Set(
                "zte_roam.global.profile".to_string(),
                p.clone(),
            ));
        }
    }
    plan.ops.push(WirelessUciOp::Commit("zte_roam"));

    if has_zmesh {
        if let Some(v) = r_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zmesh.global.roam_11r".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(v) = k_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zmesh.global.roam_11k".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(v) = bss_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zmesh.global.roam_11v".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(rssi) = rssi_5g_opt {
            let clamped = rssi.clamp(-95, -40).to_string();
            plan.ops.push(WirelessUciOp::Set(
                "zmesh.global.roam_rssi_threshold".to_string(),
                clamped.clone(),
            ));
            plan.ops.push(WirelessUciOp::Set(
                "zmesh.global.roam_rssi_5g".to_string(),
                clamped,
            ));
        }
        if let Some(rssi2) = rssi_2g_opt {
            let clamped = rssi2.clamp(-95, -40).to_string();
            plan.ops.push(WirelessUciOp::Set(
                "zmesh.global.roam_rssi_2g".to_string(),
                clamped,
            ));
        }
        plan.ops.push(WirelessUciOp::Commit("zmesh"));
        plan.zmesh_changed = true;
    }

    if has_zte_mesh {
        if let Some(v) = r_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.ieee80211r".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(v) = k_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.ieee80211k".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(v) = bss_opt {
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.bss_transition".to_string(),
                if v { "1" } else { "0" }.to_string(),
            ));
        }
        if let Some(rssi) = rssi_5g_opt {
            let clamped = rssi.clamp(-95, -40).to_string();
            plan.ops.push(WirelessUciOp::Set(
                "zte_mesh.global.rssi_steer_threshold".to_string(),
                clamped,
            ));
        }
        plan.ops.push(WirelessUciOp::Commit("zte_mesh"));
        plan.zte_mesh_changed = true;
    }

    // Write valid OpenWrt hostapd options (`bss_transition`, NEVER illegal `ieee80211v`),
    // purge stale `ieee80211v`, and scrub `ieee80211r` + FT-only fields across ALL `wifi-iface` sections
    // (including `default_radio*`, `zmesh_ap_*`, `zmesh_ext*`, and any non-AP iface with 11r).
    for (idx, sec) in w_uci.iter().enumerate() {
        if sec.stype != "wifi-iface" {
            continue;
        }
        let is_ap = sec.opt("mode").unwrap_or("ap") == "ap";
        let uref = canonical_uci_ref(w_uci, idx);
        if is_ap {
            if sec.opt("ieee80211v").is_some() {
                plan.ops.push(WirelessUciOp::DeleteQuiet(format!(
                    "wireless.{uref}.ieee80211v"
                )));
                plan.wireless_changed = true;
            }
            if let Some(v) = r_opt {
                if v {
                    plan.ops.push(WirelessUciOp::Set(
                        format!("wireless.{uref}.ieee80211r"),
                        "1".to_string(),
                    ));
                    plan.wireless_changed = true;
                } else if append_disable_11r_cleanup_ops(&mut plan.ops, &uref, sec) {
                    plan.wireless_changed = true;
                }
            }
            if let Some(v) = k_opt {
                plan.ops.push(WirelessUciOp::Set(
                    format!("wireless.{uref}.ieee80211k"),
                    if v { "1" } else { "0" }.to_string(),
                ));
                plan.wireless_changed = true;
            }
            if let Some(v) = bss_opt {
                plan.ops.push(WirelessUciOp::Set(
                    format!("wireless.{uref}.bss_transition"),
                    if v { "1" } else { "0" }.to_string(),
                ));
                plan.wireless_changed = true;
            }
        } else if r_opt == Some(false) && sec.opt("ieee80211r").is_some() {
            if append_disable_11r_cleanup_ops(&mut plan.ops, &uref, sec) {
                plan.wireless_changed = true;
            }
        }
    }
    if plan.wireless_changed {
        plan.ops.push(WirelessUciOp::Commit("wireless"));
    }

    plan
}

fn apply_live_wireless_roaming(body: &str) -> Result<bool, String> {
    if !Path::new("/etc/config/zte_roam").exists() {
        let _ = fs::write("/etc/config/zte_roam", "");
    }
    let w_uci = parse_uci_file(Path::new("/etc/config/wireless"));
    let plan = plan_wireless_roaming_uci_ops(
        body,
        &w_uci,
        Path::new("/etc/config/zmesh").exists(),
        Path::new("/etc/config/zte_mesh").exists(),
    );

    for op in &plan.ops {
        match op {
            WirelessUciOp::Set(k, v) => {
                let _ = run_uci_set_kv(k, v);
            }
            WirelessUciOp::DeleteQuiet(k) => {
                let _ = run_uci_quiet(&["delete", k]);
            }
            WirelessUciOp::Commit(pkg) => {
                if *pkg == "zte_roam" {
                    run_uci(&["commit", pkg])?;
                } else {
                    let _ = run_uci(&["commit", pkg]);
                }
            }
        }
    }

    // Immediately clear cached Wi-Fi 7 / MLO status so `mlo.reason` reflects scrubbed 11r right away.
    crate::live_hw::invalidate_live_caches_for_pkg("wireless");

    // Reload daemons ONLY AFTER all UCI packages (`zte_roam`, `zmesh`, `zte_mesh`, `wireless`) are committed.
    if plan.zmesh_changed
        && Path::new("/etc/init.d/zmeshd").exists()
        && crate::zmesh::is_zmeshd_active_engine()
    {
        spawn_detached("/etc/init.d/zmeshd", &["reload"]);
    }
    if plan.zte_mesh_changed && Path::new("/etc/init.d/zte-meshd").exists() {
        spawn_detached("/etc/init.d/zte-meshd", &["reload"]);
    }
    if plan.wireless_changed {
        spawn_full_wifi_restart();
    }
    if Path::new("/etc/init.d/usteer").exists() {
        spawn_detached("/etc/init.d/usteer", &["reload"]);
    }
    Ok(true)
}

#[cfg(test)]
const MESH_SYNC_UBUS_ARGS: &[&str] = &["call", "zte.mesh", "sync_all"];
#[cfg(test)]
const MESH_PAIR_UBUS_METHOD: &str = "open_pair_window";

pub fn handle_wireless_state_post(
    domain: &str,
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if domain == "mesh" {
        return crate::zmesh::handle_wireless_mesh_post(req, None, tx_state_dir, board, request_id);
    }
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_else(|| "save".to_string());

    // Strict validation per wireless domain
    if matches!(domain, "radios" | "ssids") && action == "set_mru" {
        let Some(en) = extract_json_bool(body, "enabled")
            .or_else(|| extract_json_bool(body, "mru"))
        else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "missing boolean enabled/mru for set_mru",
                request_id,
            );
        };
        let path = tx_state_dir.join(format!("wireless_{domain}.tsv"));
        let mut map = load_tsv_map(&path);
        map.insert("action".to_string(), "set_mru".to_string());
        map.insert("mru".to_string(), if en { "true" } else { "false" }.to_string());
        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        let mut applied_live = false;
        let mut mru_live_json: Option<String> = None;
        if is_live_openwrt_host(tx_state_dir) {
            match apply_live_wireless_mru(en) {
                Ok(mru_json) => {
                    applied_live = true;
                    mru_live_json = mru_json;
                }
                Err(e) => {
                    return HttpResponse::error_json(500, "MRU_APPLY_ERROR", &e, request_id);
                }
            }
        }
        let receipt = build_write_receipt(
            board,
            if applied_live {
                HwProgrammed::True
            } else {
                HwProgrammed::Unknown
            },
            if applied_live {
                format!("Wi-Fi 7 MRU set to {} via zte-mru", if en { "1" } else { "0" })
            } else {
                format!("Wi-Fi 7 MRU set ({}) staged", if en { "1" } else { "0" })
            },
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_str("domain", domain);
        w.kv_str("action", "set_mru");
        w.kv_bool("enabled", en);
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", applied_live);
        if let Some(ref mj) = mru_live_json {
            w.kv_raw("mru_live", mj);
        }
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // Validate radio channels & atomic MLO unified payloads BEFORE staging TSV/UCI
    let mut validated_radio_patches: Vec<ParsedRadioPatch> = Vec::new();
    if domain == "radios" && !matches!(action.as_str(), "set_mlo" | "reload") {
        let existing_uci = is_live_openwrt_host(tx_state_dir)
            .then(|| parse_uci_file(Path::new("/etc/config/wireless")));
        match parse_and_validate_radio_patches(body, existing_uci.as_deref()) {
            Ok(patches) => validated_radio_patches = patches,
            Err(msg) => {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
            }
        }
        if matches!(action.as_str(), "save_mlo_unified" | "save_all") {
            if let Some(ref enc) = extract_json_string(body, "encryption") {
                if matches!(enc.as_str(), "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "Wi-Fi 7 MLO 网络必须使用 WPA3-SAE (sae) 加密，不支持 sae-mixed/WPA2",
                        request_id,
                    );
                }
            }
            if let Some(ref k) = extract_json_string(body, "key") {
                if !k.is_empty() && (k.len() < 8 || !is_valid_uci_value(k)) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "Wi-Fi 密码长度至少为 8 位且不能包含控制字符",
                        request_id,
                    );
                }
            }
        }
    }

    if domain == "ssids" {
        if !matches!(
            action.as_str(),
            "save" | "create" | "delete" | "set_mlo" | "set_mru"
        ) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "ssids action must be save|create|delete|set_mlo|set_mru",
                request_id,
            );
        }
        if action == "create" {
            let ssid = extract_json_string(body, "ssid").unwrap_or_default();
            if ssid.trim().is_empty() || !is_valid_uci_value(&ssid) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid ssid for create",
                    request_id,
                );
            }
        }
        if matches!(action.as_str(), "create" | "save") {
            let enc_opt = extract_json_string(body, "encryption");
            let key_opt = extract_json_string(body, "key");
            let mlo_flag = extract_json_bool(body, "mlo").unwrap_or(false);
            if mlo_flag {
                if let Some(ref enc) = enc_opt {
                    if matches!(enc.as_str(), "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp") {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "Wi-Fi 7 MLO 网络必须使用 WPA3-SAE (sae) 加密，禁止写入 sae-mixed/WPA2",
                            request_id,
                        );
                    }
                }
            }
            let has_existing_key = extract_json_bool(body, "has_existing_key")
                .or_else(|| extract_json_bool(body, "has_key"))
                .unwrap_or(action != "create");
            if let Some(ref enc) = enc_opt {
                if !matches!(enc.as_str(), "none" | "owe") {
                    let key_empty = key_opt.as_deref().map(str::is_empty).unwrap_or(true);
                    if !has_existing_key && key_empty {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "当前无线网络尚未设置密码，开启加密前请填写至少 8 位 Wi-Fi 密码",
                            request_id,
                        );
                    }
                }
            }
            if let Some(ref k) = key_opt {
                if !k.is_empty() && (k.len() < 8 || !is_valid_uci_value(k)) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "Wi-Fi 密码长度至少为 8 位且不能包含控制字符",
                        request_id,
                    );
                }
            }
        }
        if action == "delete" {
            let has_target = extract_json_string(body, "uci_section")
                .or_else(|| extract_json_string(body, "section"))
                .or_else(|| extract_json_string(body, "name"))
                .or_else(|| extract_json_string(body, "ssid"))
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if !has_target {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing target name/section/ssid for delete",
                    request_id,
                );
            }
        }
        // Maintain structured non-secret SSID ledger in tx_state_dir for deterministic tests
        let ssid_rows_path = tx_state_dir.join("wireless_ssids_crud.tsv");
        let mut rows = load_tsv_rows(&ssid_rows_path);
        let key_name = extract_json_string(body, "name")
            .or_else(|| extract_json_string(body, "section"))
            .or_else(|| extract_json_string(body, "ssid"))
            .unwrap_or_else(|| "default_ap".to_string());
        if action == "delete" {
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(key_name.as_str()));
        } else if action != "set_mlo" {
            let ssid_val = extract_json_string(body, "ssid").unwrap_or_default();
            let enc_val = extract_json_string(body, "encryption").unwrap_or_else(|| "sae-mixed".into());
            let dev_val = extract_json_string(body, "device").unwrap_or_else(|| "radio1".into());
            let mlo_val = extract_json_bool(body, "mlo").unwrap_or(false);
            rows.retain(|r| r.first().map(|s| s.as_str()) != Some(key_name.as_str()));
            rows.push(vec![
                key_name,
                ssid_val,
                enc_val,
                dev_val,
                if mlo_val { "1" } else { "0" }.to_string(),
            ]);
        }
        if let Err(e) = save_tsv_rows(&ssid_rows_path, &rows) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let path = tx_state_dir.join(format!("wireless_{domain}.tsv"));
    let mut map = load_tsv_map(&path);
    for key in [
        "name",
        "device",
        "band",
        "htmode",
        "txpower",
        "country",
        "ssid",
        "encryption",
        "mode",
        "network",
        "role",
        "backhaul",
        "profile",
        "roam_rssi_threshold",
        "roam_rssi_5g",
        "roam_rssi_2g",
        "action",
    ] {
        if let Some(v) = extract_json_str_flex(body, key) {
            if is_valid_uci_value(&v) {
                map.insert(key.to_string(), v);
            }
        }
    }
    // Store resolved non-"auto" channels for radios
    for p in &validated_radio_patches {
        if let Some(ref ch) = p.channel {
            map.insert(format!("channel_{}", p.name), ch.clone());
            if validated_radio_patches.len() == 1 {
                map.insert("channel".to_string(), ch.clone());
            }
        }
        if let Some(ref ht) = p.htmode {
            map.insert(format!("htmode_{}", p.name), ht.clone());
        }
        if let Some(ref pwr) = p.txpower {
            map.insert(format!("txpower_{}", p.name), pwr.clone());
        }
    }
    for key in [
        "disabled",
        "enabled",
        "mlo",
        "mru",
        "hidden",
        "isolate",
        "guest",
        "ieee80211r",
        "ieee80211k",
        "bss_transition",
    ] {
        if let Some(v) = extract_json_bool(body, key) {
            map.insert(
                key.to_string(),
                if v { "true" } else { "false" }.to_string(),
            );
        }
    }
    if let Some(v) = extract_json_bool(body, "ieee80211v") {
        map.entry("bss_transition".to_string())
            .or_insert_with(|| if v { "true" } else { "false" }.to_string());
    }
    if domain == "roaming" {
        if let Some(rssi5) = extract_json_i64_flex(body, "roam_rssi_5g")
            .or_else(|| extract_json_i64_flex(body, "roam_rssi_threshold"))
        {
            let clamped = rssi5.clamp(-95, -40).to_string();
            map.insert("roam_rssi_5g".to_string(), clamped.clone());
            map.insert("roam_rssi_threshold".to_string(), clamped);
        }
        if let Some(rssi2) = extract_json_i64_flex(body, "roam_rssi_2g") {
            let clamped = rssi2.clamp(-95, -40).to_string();
            map.insert("roam_rssi_2g".to_string(), clamped);
        }
    }
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let mut applied_live = false;
    if is_live_openwrt_host(tx_state_dir) {
        let res = match domain {
            "radios" => apply_live_wireless_radios(body),
            "ssids" => apply_live_wireless_ssids(body, &action),
            "roaming" => apply_live_wireless_roaming(body),
            _ => Ok(false),
        };
        match res {
            Ok(applied) => {
                applied_live = applied;
                if applied {
                    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
                }
            }
            Err(e) => return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id),
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        if applied_live {
            format!("wireless {domain} ({action}) committed to UCI and reload triggered")
        } else {
            format!("wireless {domain} change staged; verify hostapd AP-ENABLED after apply")
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("domain", domain);
    w.kv_str("action", &action);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    if !validated_radio_patches.is_empty() {
        if let Some(first_ch) = validated_radio_patches[0].channel.as_deref() {
            w.kv_str("resolved_channel", first_ch);
        }
        w.key_obj("resolved_channels");
        for p in &validated_radio_patches {
            if let Some(ref ch) = p.channel {
                w.kv_str(&p.name, ch);
            }
        }
        w.end_obj();
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wireless_mesh_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    crate::zmesh::handle_wireless_mesh_get(sysroot, board)
}

/// Canonical roaming RSSI resolver shared between `/api/wireless/roaming` and `/api/wireless/mesh`.
/// `usteer` is never consulted for RSSI thresholds because `/api/wireless/mesh` and both POST
/// endpoints persist/read strictly `zte_roam` -> `zmesh` -> `zte_mesh` -> `-72`/`-78`.
fn resolve_canonical_roam_rssi(
    zte_roam_sec: Option<&UciSection>,
    zmesh_sec: Option<&UciSection>,
    legacy_sec: Option<&UciSection>,
) -> (i64, i64) {
    crate::zmesh::resolve_unified_roam_rssi(zte_roam_sec, zmesh_sec, legacy_sec)
}

pub fn handle_wireless_roaming_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let w_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let mlo_active = is_mlo_active_in_uci(&w_uci);
    let effective_11r_sections = collect_active_11r_wifi_sections(&w_uci);

    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_roam"));
    let from_zte_roam = !uci.is_empty();
    let mut from_zmesh = false;
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/usteer"));
    }
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
        from_zmesh = !uci.is_empty();
    }
    let zmesh_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zmesh"));
    let legacy_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_mesh"));
    let zmesh_sec = zmesh_uci
        .iter()
        .find(|s| s.name == "global")
        .or_else(|| zmesh_uci.first());
    let legacy_sec = legacy_uci.first();

    let sec = uci.iter().find(|s| s.name == "global").or_else(|| uci.first());
    let enabled = sec.map(|s| s.opt_bool("enabled", !from_zmesh)).unwrap_or(false);
    // Issue #36-3: Report `ieee80211r: true` if EITHER `zte_roam.global.ieee80211r == 1`
    // OR any enabled AP `wifi-iface` (e.g. `zmesh_ap_radio0/1`) still has `ieee80211r == 1`
    // so Roaming and Wi-Fi 7 MLO never contradict each other!
    let roam_cfg_11r = sec
        .map(|s| {
            if from_zmesh {
                s.opt_bool("roam_11r", false)
            } else {
                s.opt_bool("ieee80211r", false)
            }
        })
        .unwrap_or(false);
    let ieee80211r = roam_cfg_11r || !effective_11r_sections.is_empty();
    let ieee80211k = sec
        .map(|s| {
            if from_zmesh {
                s.opt_bool("roam_11k", true)
            } else {
                s.opt_bool("ieee80211k", true)
            }
        })
        .unwrap_or(true);
    let bss_transition = sec
        .map(|s| {
            if from_zmesh {
                s.opt_bool("roam_11v", true)
            } else if s.opt("bss_transition").is_some() {
                s.opt_bool("bss_transition", true)
            } else {
                s.opt_bool("ieee80211v", true)
            }
        })
        .unwrap_or(true);
    let profile = sec
        .and_then(|s| s.opt("profile"))
        .filter(|p| !p.is_empty())
        .unwrap_or("balanced");
    let zte_roam_sec = if from_zte_roam { sec } else { None };
    let (r5_num, r2_num) = resolve_canonical_roam_rssi(zte_roam_sec, zmesh_sec, legacy_sec);
    let roam_rssi_5g = r5_num.to_string();
    let roam_rssi_2g = r2_num.to_string();

    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "802.11k/v/r roaming & steering configuration (zte_roam / usteer)",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("profile", profile);
    w.kv_bool("ieee80211r", ieee80211r);
    w.key_arr("effective_11r_sections");
    for s in &effective_11r_sections {
        w.val_str(s);
    }
    w.end_arr();
    w.kv_bool("ieee80211k", ieee80211k);
    w.kv_bool("bss_transition", bss_transition);
    w.kv_bool("ieee80211v", bss_transition);
    w.kv_str("roam_rssi_threshold", &roam_rssi_5g);
    w.kv_str("roam_rssi_5g", &roam_rssi_5g);
    w.kv_str("roam_rssi_2g", &roam_rssi_2g);
    w.kv_bool("mlo_active", mlo_active);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RadioSurveySample {
    noise_dbm: Option<i32>,
    busy_pct: Option<u64>,
    freq_mhz: Option<u32>,
}

#[cfg(any(target_os = "linux", test))]
fn survey_freq_matches_band(freq_mhz: u32, band: &str) -> bool {
    match band.to_ascii_lowercase().as_str() {
        "2g" | "2.4g" => (2400..=2500).contains(&freq_mhz),
        "5g" => (5000..=5900).contains(&freq_mhz),
        "6g" => (5925..=7125).contains(&freq_mhz),
        _ => true,
    }
}

/// Pure-Rust `nl80211` `NL80211_CMD_NEW_SURVEY_RESULTS` TLV decoder (Issue #27-5).
/// Extracts `noise_dbm` (`NL80211_SURVEY_INFO_NOISE`) and `busy_pct` (`time_busy / time_active`)
/// preferring the `IN_USE` channel matching `band`.
#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_survey_metrics(
    buf: &[u8],
    band: &str,
    in_use_match: &mut Option<RadioSurveySample>,
    any_match: &mut Option<RadioSurveySample>,
) -> bool {
    use zwrt_netd::netlink::{NlAttrIter, NlMsgIter, NLMSG_DONE, NLMSG_ERROR};

    const NL80211_CMD_NEW_SURVEY_RESULTS: u8 = 51;
    const NL80211_ATTR_SURVEY_INFO: u16 = 84;
    const NL80211_SURVEY_INFO_FREQUENCY: u16 = 1;
    const NL80211_SURVEY_INFO_NOISE: u16 = 2;
    const NL80211_SURVEY_INFO_IN_USE: u16 = 3;
    const NL80211_SURVEY_INFO_TIME: u16 = 4;
    const NL80211_SURVEY_INFO_TIME_BUSY: u16 = 5;

    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
            done = true;
            break;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_SURVEY_RESULTS {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty != NL80211_ATTR_SURVEY_INFO {
                continue;
            }
            let mut in_use = false;
            let mut freq_mhz: Option<u32> = None;
            let mut noise_dbm: Option<i32> = None;
            let mut time_active: Option<u64> = None;
            let mut time_busy: Option<u64> = None;
            for (sty, sval) in NlAttrIter::new(val) {
                match sty {
                    NL80211_SURVEY_INFO_FREQUENCY if sval.len() >= 4 => {
                        freq_mhz = Some(u32::from_ne_bytes([sval[0], sval[1], sval[2], sval[3]]));
                    }
                    NL80211_SURVEY_INFO_NOISE if !sval.is_empty() => {
                        let n = (sval[0] as i8) as i32;
                        if (-120..=-30).contains(&n) {
                            noise_dbm = Some(n);
                        }
                    }
                    NL80211_SURVEY_INFO_IN_USE => {
                        in_use = true;
                    }
                    NL80211_SURVEY_INFO_TIME if sval.len() >= 8 => {
                        time_active = Some(u64::from_ne_bytes([
                            sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                        ]));
                    }
                    NL80211_SURVEY_INFO_TIME_BUSY if sval.len() >= 8 => {
                        time_busy = Some(u64::from_ne_bytes([
                            sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                        ]));
                    }
                    _ => {}
                }
            }
            let busy_pct = match (time_active, time_busy) {
                (Some(act), Some(busy)) if act > 0 => {
                    Some(((busy.saturating_mul(100).saturating_add(act / 2)) / act).min(100))
                }
                _ => None,
            };
            if noise_dbm.is_none() && busy_pct.is_none() {
                continue;
            }
            if let Some(f) = freq_mhz {
                if !survey_freq_matches_band(f, band) {
                    continue;
                }
            }
            let sample = RadioSurveySample {
                noise_dbm,
                busy_pct,
                freq_mhz,
            };
            if in_use {
                *in_use_match = Some(sample);
            } else if any_match.is_none() {
                *any_match = Some(sample);
            }
        }
    }
    done
}

#[cfg(target_os = "linux")]
fn query_nl80211_survey_linux(ifname: &str, band: &str) -> Option<RadioSurveySample> {
    use std::ffi::CString;
    use zwrt_netd::netlink::{NlAttrIter, NlMsgIter, NLMSG_DONE, NLMSG_ERROR};

    const AF_NETLINK: i32 = 16;
    const SOCK_RAW: i32 = 3;
    const SOCK_CLOEXEC: i32 = 0x80000;
    const NETLINK_GENERIC: i32 = 16;
    const SOL_SOCKET: i32 = 1;
    const SO_RCVTIMEO: i32 = 20;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_DUMP: u16 = 0x0300;
    const GENL_ID_CTRL: u16 = 0x0010;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;
    const NL80211_CMD_GET_SURVEY: u8 = 50;
    const NL80211_ATTR_IFINDEX: u16 = 3;

    #[repr(C)]
    #[allow(dead_code)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }
    #[repr(C)]
    #[allow(dead_code)]
    struct TimeVal {
        tv_sec: i64,
        tv_usec: i64,
    }
    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const SockAddrNl, len: u32) -> i32;
        fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
        fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32) -> i32;
        fn close(fd: i32) -> i32;
        fn if_nametoindex(ifname: *const std::os::raw::c_char) -> u32;
    }

    let ifindex = read_sys_str(Path::new(&format!("/sys/class/net/{ifname}/ifindex")))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v > 0)
        .or_else(|| {
            let cs = CString::new(ifname).ok()?;
            let idx = unsafe { if_nametoindex(cs.as_ptr()) };
            (idx > 0).then_some(idx)
        })?;

    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC) };
    if fd < 0 {
        return None;
    }
    struct FdGuard(i32);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe { close(self.0) };
        }
    }
    let _guard = FdGuard(fd);
    let tv = TimeVal {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&tv as *const TimeVal).cast::<u8>(),
            std::mem::size_of::<TimeVal>() as u32,
        );
        let sa = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        if bind(fd, &sa, std::mem::size_of::<SockAddrNl>() as u32) < 0 {
            return None;
        }
    }

    let build_msg = |nlmsg_type: u16, flags: u16, seq: u32, cmd: u8, attr_ty: u16, attr_val: &[u8]| -> Vec<u8> {
        let attr_len = (4 + attr_val.len()) as u16;
        let attr_aligned = (attr_len as usize + 3) & !3;
        let total = 16 + 4 + attr_aligned;
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[16] = cmd;
        buf[17] = 1;
        buf[20..22].copy_from_slice(&attr_len.to_ne_bytes());
        buf[22..24].copy_from_slice(&attr_ty.to_ne_bytes());
        buf[24..24 + attr_val.len()].copy_from_slice(attr_val);
        buf
    };

    // 1. Resolve `nl80211` Generic Netlink family ID
    let req_fam = build_msg(
        GENL_ID_CTRL,
        NLM_F_REQUEST,
        1,
        CTRL_CMD_GETFAMILY,
        CTRL_ATTR_FAMILY_NAME,
        b"nl80211\0",
    );
    if unsafe { send(fd, req_fam.as_ptr(), req_fam.len(), 0) } < 0 {
        return None;
    }
    let mut rx = vec![0u8; 8192];
    let n = unsafe { recv(fd, rx.as_mut_ptr(), rx.len(), 0) };
    if n <= 0 {
        return None;
    }
    let mut fam_id: Option<u16> = None;
    for (hdr, payload) in NlMsgIter::new(&rx[..n as usize]) {
        if hdr.nlmsg_type == NLMSG_ERROR || hdr.nlmsg_type == NLMSG_DONE || payload.len() < 4 {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty == CTRL_ATTR_FAMILY_ID && val.len() >= 2 {
                fam_id = Some(u16::from_ne_bytes([val[0], val[1]]));
                break;
            }
        }
    }
    let fam_id = fam_id?;

    // 2. Dump `NL80211_CMD_GET_SURVEY` for `ifindex`
    let req_surv = build_msg(
        fam_id,
        NLM_F_REQUEST | NLM_F_DUMP,
        2,
        NL80211_CMD_GET_SURVEY,
        NL80211_ATTR_IFINDEX,
        &ifindex.to_ne_bytes(),
    );
    if unsafe { send(fd, req_surv.as_ptr(), req_surv.len(), 0) } < 0 {
        return None;
    }
    let mut in_use_match = None;
    let mut any_match = None;
    for _ in 0..32 {
        let nr = unsafe { recv(fd, rx.as_mut_ptr(), rx.len(), 0) };
        if nr <= 0 {
            break;
        }
        if parse_nl80211_survey_metrics(&rx[..nr as usize], band, &mut in_use_match, &mut any_match) {
            break;
        }
    }
    in_use_match.or(any_match)
}

fn query_radio_survey(
    sysroot: Option<&Path>,
    candidates: &[String],
    band: &str,
) -> Option<RadioSurveySample> {
    if let Some(root) = sysroot {
        let tsv = load_tsv_map(&root.join("tmp/wifi_survey.tsv"));
        let key_prefix = format!("{band}:");
        for (k, v) in &tsv {
            if k == band || k.starts_with(&key_prefix) || candidates.iter().any(|c| c == k) {
                let mut parts = v.split(',');
                let noise_dbm = parts.next().and_then(|s| s.trim().parse::<i32>().ok());
                let busy_pct = parts.next().and_then(|s| s.trim().parse::<u64>().ok()).map(|x| x.min(100));
                if noise_dbm.is_some() || busy_pct.is_some() {
                    return Some(RadioSurveySample {
                        noise_dbm,
                        busy_pct,
                        freq_mhz: None,
                    });
                }
            }
        }
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        for ifn in candidates {
            if let Some(s) = query_nl80211_survey_linux(ifn, band) {
                return Some(s);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (candidates, band);
    None
}

pub fn handle_wireless_spectrum(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-iface").collect();
    let live_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let discovered_aps = discover_wireless_ap_ifnames(sysroot);

    let mut direct_count = 0usize;
    let mut rows_json: Vec<String> = Vec::with_capacity(radios.len());
    for (idx, r) in radios.iter().enumerate() {
        let band = r.opt("band").unwrap_or("2g");
        let matched_iface = ifaces.iter().find(|i| {
            i.opt("device") == Some(r.name.as_str())
                || i.lists
                    .get("device")
                    .map(|l| l.iter().any(|d| d == &r.name))
                    .unwrap_or(false)
        });
        let cands = resolve_radio_candidate_ifnames(
            &r.name,
            Some(band),
            idx,
            0,
            matched_iface.copied(),
            &discovered_aps,
        );
        let survey = query_radio_survey(sysroot, &cands, band);
        let live_band = match_live_band(&live_bands, Some(band), idx);
        let active_channel = live_band
            .filter(|lb| lb.channel > 0)
            .map(|lb| lb.channel.to_string())
            .unwrap_or_else(|| r.opt("channel").unwrap_or("auto").to_string());
        let active_width = live_band.filter(|lb| lb.width_mhz > 0).map(|lb| lb.width_mhz);
        let has_telemetry = survey
            .as_ref()
            .is_some_and(|s| s.noise_dbm.is_some() || s.busy_pct.is_some());
        if has_telemetry {
            direct_count += 1;
        }
        let mut rw = JsonWriter::with_capacity(256);
        rw.begin_obj();
        rw.kv_str("radio", &r.name);
        rw.kv_str("band", band);
        rw.kv_str("channel", &active_channel);
        rw.kv_str("htmode", r.opt("htmode").unwrap_or("EHT80"));
        match active_width {
            Some(wm) => rw.kv_u64("active_width_mhz", wm),
            None => rw.kv_null("active_width_mhz"),
        }
        if let Some(ifn) = cands.first() {
            rw.kv_str("ifname", ifn);
        }
        match survey.as_ref().and_then(|s| s.noise_dbm) {
            Some(n) => rw.kv_i64("noise_dbm", n as i64),
            None => rw.kv_null("noise_dbm"),
        }
        match survey.as_ref().and_then(|s| s.busy_pct) {
            Some(b) => rw.kv_u64("busy_pct", b),
            None => rw.kv_null("busy_pct"),
        }
        if let Some(f) = survey.as_ref().and_then(|s| s.freq_mhz) {
            rw.kv_u64("freq_mhz", f as u64);
        }
        rw.kv_str(
            "telemetry_state",
            if has_telemetry { "direct" } else { "unsupported" },
        );
        rw.end_obj();
        rows_json.push(rw.into_string());
    }

    let overall_state = if direct_count > 0 && direct_count == radios.len() {
        "direct"
    } else if direct_count > 0 {
        "partial"
    } else {
        "unsupported"
    };
    let receipt = build_read_receipt(
        board,
        !radios.is_empty(),
        HwProgrammed::NotApplicable,
        if direct_count > 0 {
            "radio spectrum sampled via nl80211 GET_SURVEY"
        } else {
            "radio spectrum channel allocation snapshot (driver reported no nl80211 survey counters)"
        },
    );
    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("telemetry_state", overall_state);
    w.key_arr("channels");
    for rj in &rows_json {
        w.val_raw(rj);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap as StdBTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("fa4_dnet_{tag}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/test".to_string(),
            path: "/test".to_string(),
            query: String::new(),
            headers: StdBTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn resp_body(r: &HttpResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    #[test]
    fn parse_ubus_interface_dump_extracts_uptime_pd_routes_and_dns() {
        let sample = r#"{
            "interface": [
                {
                    "interface": "lan",
                    "up": true,
                    "uptime": 86420,
                    "l3_device": "br-lan",
                    "proto": "static",
                    "device": "br-lan",
                    "metric": 0,
                    "ipv4-address": [{ "address": "192.168.100.1", "mask": 24 }],
                    "ipv6-address": [{ "address": "fd12:3456:789a::1", "mask": 60 }],
                    "ipv6-prefix-assignment": [{ "address": "240e:390:1122:3300::", "mask": 60 }]
                },
                {
                    "interface": "wan",
                    "up": true,
                    "uptime": 12345,
                    "l3_device": "pppoe-wan",
                    "proto": "pppoe",
                    "device": "pon.41",
                    "metric": 10,
                    "ipv4-address": [{ "address": "100.110.136.108", "mask": 32 }],
                    "ipv6-prefix": [{ "address": "240e:390:1122:3300::", "mask": 56 }],
                    "route": [
                        { "target": "0.0.0.0", "mask": 0, "nexthop": "100.110.0.1" }
                    ],
                    "dns-server": ["223.5.5.5", "119.29.29.29"]
                }
            ]
        }"#;

        let map = parse_ubus_interface_dump(sample);
        assert_eq!(map.len(), 2);
        let wan = map.get("wan").unwrap();
        assert!(wan.up);
        assert_eq!(wan.uptime, Some(12345));
        assert_eq!(wan.l3_device, "pppoe-wan");
        assert_eq!(wan.ipv4_addresses, vec!["100.110.136.108/32"]);
        assert_eq!(wan.ipv6_pd, vec!["240e:390:1122:3300::/56"]);
        assert_eq!(wan.gateway, "100.110.0.1");
        assert_eq!(wan.dns_servers, vec!["223.5.5.5", "119.29.29.29"]);
        let lan = map.get("lan").unwrap();
        assert_eq!(lan.uptime, Some(86420));
        assert_eq!(lan.ipv6_pd, vec!["240e:390:1122:3300::/60"]);
    }

    #[test]
    fn wan_interfaces_get_emits_bridge_ports_zone_packets_devices_and_globals() {
        let dir = temp_dir("ifaces_get");
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/br-lan/statistics")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/pppoe-wan/statistics")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/lan1")).unwrap();

        fs::write(
            sys.join("etc/config/network"),
            "config globals 'globals'\n\
             \toption ula_prefix 'fd40:1234:5678::/48'\n\
             \toption packet_steering '1'\n\
             \toption steering_flows '256'\n\
             config device\n\
             \toption name 'br-lan'\n\
             \toption type 'bridge'\n\
             \tlist ports 'lan1'\n\
             \tlist ports 'lan2'\n\
             \tlist ports 'lan5'\n\
             \tlist ports 'fttr0'\n\
             \toption igmp_snooping '1'\n\
             config interface 'lan'\n\
             \toption device 'br-lan'\n\
             \toption proto 'static'\n\
             \toption ipaddr '192.168.100.1'\n\
             \toption netmask '255.255.255.0'\n\
             config interface 'wan'\n\
             \toption device 'pon.41'\n\
             \toption proto 'pppoe'\n\
             \toption username 'ct10000'\n\
             \toption password 'TOP_SECRET_PPPOE'\n\
             \toption metric '10'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/firewall"),
            "config zone\n\toption name 'lan'\n\tlist network 'lan'\n\
             config zone\n\toption name 'wan'\n\toption network 'wan wan6'\n",
        )
        .unwrap();
        fs::write(sys.join("sys/class/net/br-lan/operstate"), "up\n").unwrap();
        fs::write(sys.join("sys/class/net/br-lan/carrier"), "1\n").unwrap();
        fs::write(sys.join("sys/class/net/br-lan/address"), "00:11:22:33:44:55\n").unwrap();
        fs::write(sys.join("sys/class/net/br-lan/statistics/rx_bytes"), "10240\n").unwrap();
        fs::write(sys.join("sys/class/net/br-lan/statistics/tx_bytes"), "20480\n").unwrap();
        fs::write(sys.join("sys/class/net/br-lan/statistics/rx_packets"), "123\n").unwrap();
        fs::write(sys.join("sys/class/net/br-lan/statistics/tx_packets"), "456\n").unwrap();
        fs::write(sys.join("sys/class/net/lan1/operstate"), "up\n").unwrap();
        fs::write(sys.join("sys/class/net/lan1/speed"), "2500\n").unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_wan_interfaces_get(Some(&sys), &board);
        assert_eq!(resp.status, 200);
        let body = resp_body(&resp);
        assert!(body.contains("\"bridge_ports\":[\"lan1\",\"lan2\",\"lan5\",\"fttr0\"]"), "{body}");
        assert!(body.contains("\"zone\":\"lan\""), "{body}");
        assert!(body.contains("\"zone\":\"wan\""), "{body}");
        assert!(body.contains("\"rx_packets\":123"), "{body}");
        assert!(body.contains("\"tx_packets\":456"), "{body}");
        assert!(body.contains("\"devices\":["), "{body}");
        assert!(body.contains("\"section\":\"@device[0]\""), "{body}");
        assert!(body.contains("\"speed_mbps\":2500"), "{body}");
        assert!(body.contains("\"ula_prefix\":\"fd40:1234:5678::/48\""), "{body}");
        assert!(body.contains("\"packet_steering\":\"1\""), "{body}");
        assert!(body.contains("\"zones\":[\"lan\",\"wan\"]"), "{body}");
        assert!(body.contains("\"has_password\":true"), "{body}");
        assert!(!body.contains("TOP_SECRET_PPPOE"), "PPPoE password leaked in GET!");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wan_interfaces_set_covers_all_eight_actions_and_guards() {
        let dir = temp_dir("ifaces_set");
        let board = BoardCapabilities::g100s_17n3();

        for act in ["restart", "stop", "start"] {
            let r = handle_wan_interfaces_set(
                &make_req(&format!("{{\"action\":\"{act}\",\"name\":\"wan\"}}")),
                &dir,
                &board,
                "req-1",
            );
            assert_eq!(r.status, 200, "act {act}: {}", resp_body(&r));
        }

        let create = handle_wan_interfaces_set(
            &make_req(
                "{\"action\":\"create\",\"name\":\"wan2\",\"proto\":\"pppoe\",\"device\":\"pon.42\",\
                 \"vlan_id\":42,\"metric\":20,\"weight\":2,\"username\":\"u2\",\"password\":\"p2\",\
                 \"dns\":\"223.5.5.5 119.29.29.29\",\"zone\":\"wan\"}",
            ),
            &dir,
            &board,
            "req-2",
        );
        assert_eq!(create.status, 200, "{}", resp_body(&create));
        let tsv = fs::read_to_string(dir.join("wan_interfaces.tsv")).unwrap();
        assert!(tsv.contains("wan2\tpppoe\tpon.42\t20\t2\t42\twan"), "{tsv}");
        assert!(!tsv.contains("p2"), "plaintext password must not be stored in TSV!");

        let dev = handle_wan_interfaces_set(
            &make_req(
                "{\"action\":\"save_device\",\"name\":\"br-lan\",\"type\":\"bridge\",\
                 \"ports\":\"lan1 lan2 lan3 lan4 lan5 fttr0\",\"mtu\":1500,\"igmp_snooping\":true}",
            ),
            &dir,
            &board,
            "req-3",
        );
        assert_eq!(dev.status, 200, "{}", resp_body(&dev));

        let glob = handle_wan_interfaces_set(
            &make_req(
                "{\"action\":\"save_globals\",\"ula_prefix\":\"fd11:2233:4455::/48\",\
                 \"packet_steering\":\"1\",\"steering_flows\":\"128\"}",
            ),
            &dir,
            &board,
            "req-4",
        );
        assert_eq!(glob.status, 200, "{}", resp_body(&glob));

        // Protected management interface lan cannot be deleted
        let del_lan = handle_wan_interfaces_set(
            &make_req("{\"action\":\"delete\",\"name\":\"lan\"}"),
            &dir,
            &board,
            "req-5",
        );
        assert_eq!(del_lan.status, 409);

        let del_wan2 = handle_wan_interfaces_set(
            &make_req("{\"action\":\"delete\",\"name\":\"wan2\"}"),
            &dir,
            &board,
            "req-6",
        );
        assert_eq!(del_wan2.status, 200);

        // Injection attempt rejected
        let bad = handle_wan_interfaces_set(
            &make_req("{\"action\":\"restart\",\"name\":\"wan;rm -rf /\"}"),
            &dir,
            &board,
            "req-7",
        );
        assert_eq!(bad.status, 400);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_rename_static_bind_and_block_reflect_in_clients_list() {
        let dir = temp_dir("clients_act");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 02:aa:bb:cc:dd:ee 192.168.100.55 oldname *\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let hw = Mutex::new(HwRateSlotManager::new());

        let r_ren = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"rename\",\"hostname\":\"MacBook-Pro\",\"name\":\"MacBook-Pro\"}"),
            &tx,
            &hw,
            &board,
            "r1",
        );
        assert_eq!(r_ren.status, 200, "{}", resp_body(&r_ren));

        let r_bind = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"static_bind\",\"ip\":\"192.168.100.55\",\"hostname\":\"MacBook-Pro\"}"),
            &tx,
            &hw,
            &board,
            "r2",
        );
        assert_eq!(r_bind.status, 200, "{}", resp_body(&r_bind));

        let r_blk = handle_client_action(
            "02:aa:bb:cc:dd:ee",
            &make_req("{\"action\":\"block\"}"),
            &tx,
            &hw,
            &board,
            "r3",
        );
        assert_eq!(r_blk.status, 200, "{}", resp_body(&r_blk));

        let list = handle_clients_list(Some(&sys), &tx, &hw, &board);
        let body = resp_body(&list);
        assert!(body.contains("\"hostname\":\"MacBook-Pro\""), "{body}");
        assert!(body.contains("\"static_bound\":true"), "{body}");
        assert!(body.contains("\"static_ip\":\"192.168.100.55\""), "{body}");
        assert!(body.contains("\"blocked\":true"), "{body}");

        // Also verify persistent UCI firewall DROP rule marks client blocked even without TSV
        let _ = fs::remove_file(tx.join("client_blocks.tsv"));
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::write(
            sys.join("etc/config/firewall"),
            "config rule 'ferro_blk_02aabbccddee'\n\
             \toption src 'lan'\n\
             \toption dest 'wan'\n\
             \toption src_mac '02:AA:BB:CC:DD:EE'\n\
             \toption target 'DROP'\n\
             \toption enabled '1'\n",
        )
        .unwrap();
        let list_uci = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(list_uci.contains("\"blocked\":true"), "{list_uci}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pon_mac_clear_iptv_honest_offload_qos_kbps_and_wireless_ssids_crud() {
        let dir = temp_dir("pon_iptv_qos_wifi");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/pon"),
            "config pon 'main'\n\toption mode 'xgpon'\n\toption macaddr 'AA:BB:CC:DD:EE:FF'\n\toption oam_operator 'ctc'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. Clear PON cloned MAC with empty string + save operator & loid_password (no secret leak)
        let pon_set = handle_wan_pon_set(
            &make_req(
                "{\"mode\":\"xgpon\",\"loid\":\"100001\",\"loid_password\":\"SecretLoid!\",\
                 \"macaddr\":\"\",\"operator\":\"cu\"}",
            ),
            &tx,
            &board,
            "p1",
        );
        assert_eq!(pon_set.status, 200, "{}", resp_body(&pon_set));
        let pon_tsv = fs::read_to_string(tx.join("pon_state.tsv")).unwrap();
        assert!(!pon_tsv.contains("SecretLoid!"), "loid_password leaked to TSV!");
        let pon_get = handle_wan_pon_get(Some(&sys), &tx, &board);
        let pon_body = resp_body(&pon_get);
        assert!(pon_body.contains("\"macaddr\":\"\""), "{pon_body}");
        assert!(pon_body.contains("\"operator\":\"cu\""), "{pon_body}");

        // 2. IPTV honest l2_mcast_offload (false when disabled, true when enabled + igmp_snooping)
        let iptv_def = handle_wan_iptv_get(Some(&sys), &tx, &board);
        assert!(resp_body(&iptv_def).contains("\"l2_mcast_offload\":false"));
        let iptv_set = handle_wan_iptv_set(
            &make_req(
                "{\"enabled\":true,\"preset\":\"ipoe_route\",\"vlan_id\":45,\"mcast_vlan\":51,\
                 \"igmp_snooping\":true,\"msd_enabled\":true}",
            ),
            &tx,
            &board,
            "i1",
        );
        assert_eq!(iptv_set.status, 200);
        let iptv_after = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
        assert!(iptv_after.contains("\"l2_mcast_offload\":true"), "{iptv_after}");
        assert!(iptv_after.contains("\"msd_enabled\":true"), "{iptv_after}");

        // 3. QoS bit/s -> kbps conversion & AQL mapping
        let qos_set = handle_traffic_qos_set(
            &make_req(
                "{\"enabled\":true,\"profile\":\"gaming\",\"upload_bit_s\":50000000,\
                 \"download_bit_s\":500000000,\"autorate\":true,\"aql_mode\":\"lowlat\",\"tcp_cc\":\"bbr\"}",
            ),
            &tx,
            &board,
            "q1",
        );
        assert_eq!(qos_set.status, 200, "{}", resp_body(&qos_set));
        let qos_body = resp_body(&qos_set);
        assert!(qos_body.contains("\"upload_kbps\":50000"), "{qos_body}");
        assert!(qos_body.contains("\"download_kbps\":500000"), "{qos_body}");
        assert_eq!(map_aql_mode_for_lowlat("lowlat"), Some("gaming"));
        assert_eq!(map_aql_mode_for_lowlat("balanced"), Some("auto"));

        // 4. Wireless SSID create / save / delete + hidden/isolate echo in GET
        let w_create = handle_wireless_state_post(
            "ssids",
            &make_req(
                "{\"action\":\"create\",\"name\":\"guest_ap\",\"ssid\":\"Ferro-Guest\",\
                 \"device\":\"radio1\",\"encryption\":\"sae-mixed\",\"key\":\"GuestPass123\",\
                 \"hidden\":false,\"isolate\":true,\"guest\":true,\"network\":\"lan\"}",
            ),
            &tx,
            &board,
            "w1",
        );
        assert_eq!(w_create.status, 200, "{}", resp_body(&w_create));
        let w_tsv = fs::read_to_string(tx.join("wireless_ssids.tsv")).unwrap();
        assert!(!w_tsv.contains("GuestPass123"), "Wi-Fi key leaked to TSV!");

        let w_del = handle_wireless_state_post(
            "ssids",
            &make_req("{\"action\":\"delete\",\"name\":\"guest_ap\"}"),
            &tx,
            &board,
            "w2",
        );
        assert_eq!(w_del.status, 200, "{}", resp_body(&w_del));
        let w_mesh_scan = handle_wireless_state_post(
            "mesh",
            &make_req("{\"action\":\"scan\"}"),
            &tx,
            &board,
            "w3",
        );
        assert_eq!(w_mesh_scan.status, 200, "{}", resp_body(&w_mesh_scan));

        // 5. MLO dual-band full restart invariant (#833): always `down` then `up`, never partial `reload`
        assert_eq!(FULL_WIFI_RESTART_SEQUENCE, &["down", "up"]);
        assert!(!FULL_WIFI_RESTART_SEQUENCE.contains(&"reload"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wireless_set_mru_validation_and_sysroot_isolation_for_radios_and_ssids() {
        let dir = temp_dir("mru_ctrl");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio1'\n\toption band '5g'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption ssid 'Ferro5G'\n\toption hidden '1'\n\toption isolate '1'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // Sysroot GET must stay strictly isolated (never forks live zte-mru)
        assert!(fetch_mru_status_json(Some(&sys)).is_none());
        let ssids_resp = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
        assert!(ssids_resp.contains("\"hidden\":true"), "{ssids_resp}");
        assert!(ssids_resp.contains("\"isolate\":true"), "{ssids_resp}");

        // POST set_mru on radios (enabled: true) and ssids (mru: false)
        let r_on = handle_wireless_state_post(
            "radios",
            &make_req("{\"action\":\"set_mru\",\"enabled\":true}"),
            &tx,
            &board,
            "mru-1",
        );
        assert_eq!(r_on.status, 200, "{}", resp_body(&r_on));
        assert!(resp_body(&r_on).contains("\"action\":\"set_mru\""));
        assert!(resp_body(&r_on).contains("\"enabled\":true"));
        assert_eq!(
            load_tsv_map(&tx.join("wireless_radios.tsv")).get("mru").map(String::as_str),
            Some("true")
        );

        let s_off = handle_wireless_state_post(
            "ssids",
            &make_req("{\"action\":\"set_mru\",\"mru\":false}"),
            &tx,
            &board,
            "mru-2",
        );
        assert_eq!(s_off.status, 200, "{}", resp_body(&s_off));
        assert!(resp_body(&s_off).contains("\"enabled\":false"));
        assert_eq!(
            load_tsv_map(&tx.join("wireless_ssids.tsv")).get("mru").map(String::as_str),
            Some("false")
        );

        // Missing boolean -> 400 VALIDATION_ERROR
        let bad = handle_wireless_state_post(
            "radios",
            &make_req("{\"action\":\"set_mru\"}"),
            &tx,
            &board,
            "mru-3",
        );
        assert_eq!(bad.status, 400);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue25_app_override_annotates_ignored_and_merges_uci_and_mesh_sync_all_args() {
        let dir = temp_dir("i25_apps_mesh");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config app_rule 'r_val'\n\
             \toption app_id '5018'\n\
             \toption name '无畏契约'\n\
             \toption category 'game'\n\
             \toption action 'observe'\n\
             \toption queue 'Q1'\n\
             config app_rule 'ferro_app_5002'\n\
             \toption enabled '1'\n\
             \toption app_id '5002'\n\
             \toption name '和平精英'\n\
             \toption action 'prioritize'\n\
             \toption queue 'Q0'\n\
             config app_limit 'al_any_a5515'\n\
             \toption enabled '1'\n\
             \toption app_id '5515'\n\
             \toption up_kbps '10000'\n\
             \toption down_kbps '50000'\n\
             \toption name '小米服务'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // Mark 5018 ignored via POST /api/traffic/apps/override
        let ov_ign = handle_traffic_apps_override(
            &make_req("{\"app_id\":\"5018\",\"action\":\"ignore\",\"reason\":\"iot_false_positive\"}"),
            &tx,
            &board,
            false,
            "ov-1",
        );
        assert_eq!(ov_ign.status, 200, "{}", resp_body(&ov_ign));
        assert!(resp_body(&ov_ign).contains("\"ignored\":true"));

        // GET /api/traffic/apps must annotate 5018 as ignored, surface ignored_apps, and merge UCI rules
        let apps = resp_body(&handle_traffic_apps_get(Some(&sys), &tx, &board));
        assert!(apps.contains("\"app_id\":\"5018\""), "{apps}");
        assert!(apps.contains("\"ignored\":true"), "{apps}");
        assert!(apps.contains("\"override_action\":\"ignore\""), "{apps}");
        assert!(apps.contains("\"ignored_apps\":[\"5018\"]"), "{apps}");
        assert!(apps.contains("\"app_id\":\"5002\",\"action\":\"prioritize\""), "{apps}");
        assert!(apps.contains("\"app_id\":\"5515\",\"action\":\"rate_limit\""), "{apps}");
        assert!(apps.contains("\"download_bit_s\":50000000"), "{apps}");

        // Chinese app_id gets deterministic safe UCI section name
        let zh_sec = app_override_uci_sec("抖音");
        assert!(is_valid_uci_section(&zh_sec), "invalid uci sec: {zh_sec}");
        assert_eq!(app_override_uci_sec("5018"), "ferro_app_5018");

        // Mesh sync_all ubus dispatch invariant (#847)
        assert_eq!(MESH_SYNC_UBUS_ARGS, &["call", "zte.mesh", "sync_all"]);
        let m_sync = handle_wireless_state_post(
            "mesh",
            &make_req("{\"action\":\"sync\"}"),
            &tx,
            &board,
            "ms-1",
        );
        assert_eq!(m_sync.status, 200, "{}", resp_body(&m_sync));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pon_23_fields_roundtrip_secret_redaction_partial_enabled_and_actions() {
        let dir = temp_dir("pon_full_23");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("var/run")).unwrap();
        fs::create_dir_all(sys.join("proc/device-tree/soc/ethernet@19000000/pon")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(
            sys.join("proc/device-tree/soc/ethernet@19000000/pon/zte,supported-pon-modes"),
            b"xgpon\0gpon\010gepon_asym\0",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zte-pon-factory"),
            "factory_param_part=mtd5\n\
             factory_model=ZXHN G100S\n\
             factory_hw_ver=V1.0\n\
             factory_sn=ZTEG12345678\n\
             factory_vendor_id=ZTEG\n\
             factory_vssn=12345678\n\
             factory_mac=10:22:33:44:55:66\n\
             factory_regid=FACTORY_SECRET_REGID_999\n\
             factory_loid_password=FACTORY_SECRET_LOID_PW\n",
        )
        .unwrap();
        fs::write(sys.join("var/run/zte-pon-apply.state"), "pending\n").unwrap();
        fs::write(
            sys.join("etc/config/pon"),
            "config pon 'main'\n\
             \toption enabled '1'\n\
             \toption mode 'xgpon'\n\
             \toption gemport 'auto'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. Reject invalid mode "auto"
        let bad_auto = handle_wan_pon_set(&make_req(r#"{"mode":"auto"}"#), &tx, &board, "p-auto");
        assert_eq!(bad_auto.status, 400, "{}", resp_body(&bad_auto));

        // 2. Save all 23+ fields with secrets & decoupled operator_id vs oam_operator
        let save_all = handle_wan_pon_set(
            &make_req(
                r#"{"enabled":true,"mode":"10gepon_asym","loid":"LOID9988","loid_password":"TopSecretLoidPw!",
                    "serial_number":"ZTEG87654321","registration_id":"00112233445566778899AABBCCDD",
                    "macaddr":"AA:BB:CC:DD:EE:11","operator_id":"CMCC","oam_operator":"ctc",
                    "vendor_id":"ZTEG","equipment_id":"G100S-PRO","hardware_version":"V2.0",
                    "software_version_a":"V4.0.1A","software_version_b":"V4.0.1B",
                    "omcc_version":"0xa0","ge_ports":4,"disable_enhanced_security":false,
                    "enh_sec_mode":"itu-hmac-sha256","enh_sec_psk":"00112233445566778899aabbccddeeff",
                    "omci_tx_mode":"5","omci_ik_mode":"1","auto_calibrate":true,
                    "device":"pon","i2c_bus":2,"ctc_oui":"111111","epon_auth_mode":"loid"}"#,
            ),
            &tx,
            &board,
            "p-all",
        );
        assert_eq!(save_all.status, 200, "{}", resp_body(&save_all));

        // Zero plaintext secret written to staging TSV
        let tsv = fs::read_to_string(tx.join("pon_state.tsv")).unwrap();
        assert!(!tsv.contains("TopSecretLoidPw!"));
        assert!(!tsv.contains("00112233445566778899AABBCCDD"));
        assert!(!tsv.contains("00112233445566778899aabbccddeeff"));

        let get_all = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(get_all.contains(r#""enabled":true"#), "{get_all}");
        assert!(get_all.contains(r#""mode":"10gepon_asym""#), "{get_all}");
        assert!(get_all.contains(r#""operator_id":"CMCC""#), "{get_all}");
        assert!(get_all.contains(r#""oam_operator":"ctc""#), "{get_all}");
        assert!(get_all.contains(r#""has_loid_password":true"#), "{get_all}");
        assert!(get_all.contains(r#""has_registration_id":true"#), "{get_all}");
        assert!(get_all.contains(r#""has_enh_sec_psk":true"#), "{get_all}");
        assert!(get_all.contains(r#""enh_sec_psk_kind":"custom""#), "{get_all}");
        assert!(get_all.contains(r#""omcc_version":"0xa0""#), "{get_all}");
        assert!(get_all.contains(r#""ge_ports":4"#), "{get_all}");
        assert!(get_all.contains(r#""i2c_bus":2"#), "{get_all}");
        assert!(get_all.contains(r#""ctc_oui":"111111""#), "{get_all}");
        assert!(get_all.contains(r#""epon_auth_mode":"loid""#), "{get_all}");
        assert!(get_all.contains(r#""apply_state":"pending""#), "{get_all}");
        assert!(
            get_all.contains(r#""supported_modes":["xgpon","gpon","10gepon_asym"]"#),
            "{get_all}"
        );
        assert!(get_all.contains(r#""pon_mac":"10:22:33:44:55:66""#), "{get_all}");
        // Neither user secrets nor factory secrets may EVER appear in GET!
        assert!(!get_all.contains("TopSecretLoidPw!"));
        assert!(!get_all.contains("00112233445566778899AABBCCDD"));
        assert!(!get_all.contains("00112233445566778899aabbccddeeff"));
        assert!(!get_all.contains("FACTORY_SECRET_REGID_999"));
        assert!(!get_all.contains("FACTORY_SECRET_LOID_PW"));

        // 3. Partial update `{ "enabled": false }` MUST NOT clear any of the other 22 PON fields (#917)!
        let toggle_off = handle_wan_pon_set(&make_req(r#"{"enabled":false}"#), &tx, &board, "p-off");
        assert_eq!(toggle_off.status, 200, "{}", resp_body(&toggle_off));
        let get_after_toggle = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(get_after_toggle.contains(r#""enabled":false"#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""mode":"10gepon_asym""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""loid":"LOID9988""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""operator_id":"CMCC""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""omcc_version":"0xa0""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""has_loid_password":true"#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""has_registration_id":true"#), "{get_after_toggle}");

        // 4. Explicit secret clear flags + diagnostic actions
        let clear_sec = handle_wan_pon_set(
            &make_req(
                r#"{"clear_loid_password":true,"clear_registration_id":true,"clear_enh_sec_psk":true}"#,
            ),
            &tx,
            &board,
            "p-clr",
        );
        assert_eq!(clear_sec.status, 200);
        let get_cleared = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(get_cleared.contains(r#""has_loid_password":false"#), "{get_cleared}");
        assert!(get_cleared.contains(r#""has_registration_id":false"#), "{get_cleared}");
        assert!(get_cleared.contains(r#""has_enh_sec_psk":false"#), "{get_cleared}");

        for act in ["reregister", "reinit", "omci_capture", "events", "peers", "clear_mac"] {
            let r = handle_wan_pon_set(
                &make_req(&format!(r#"{{"action":"{act}"}}"#)),
                &tx,
                &board,
                "p-act",
            );
            assert_eq!(r.status, 200, "action {act}: {}", resp_body(&r));
            assert!(resp_body(&r).contains(r#""ok":true"#));
        }
        assert!(resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board)).contains(r#""macaddr":"""#));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pppoe_dns_array_fields_ubus_errors_and_dial_log_redaction() {
        let dir = temp_dir("pppoe_diallog");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("var/log")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/network"),
            "config interface 'wan'\n\
             \toption proto 'pppoe'\n\
             \toption device 'pon.41'\n\
             \toption ipv6 'auto'\n\
             \toption keepalive '5 5'\n\
             \toption ac 'BRAS-SH'\n\
             \toption pppd_options 'debug'\n\
             \toption mru '1480'\n",
        )
        .unwrap();
        fs::write(
            sys.join("var/log/messages"),
            "Dec 20 12:00:01 router kernel: unrelated dmesg line\n\
             Dec 20 12:00:02 router daemon.notice netifd: Interface 'wan' is setting up now\n\
             Dec 20 12:00:03 router daemon.info pppd[1234]: Sent PADI on pon.41 password=MyIspSecret123\n\
             Dec 20 12:00:04 router daemon.err pppd[1234]: PAP authentication failed secret:TopSecret99\n\
             Dec 20 12:00:05 router daemon.notice netifd: Interface 'wan2' is now down\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. GET /api/wan/interfaces exposes PPPoE fields + pending + errors
        let iface_get = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
        assert!(iface_get.contains(r#""ipv6":"auto""#), "{iface_get}");
        assert!(iface_get.contains(r#""keepalive":"5 5""#), "{iface_get}");
        assert!(iface_get.contains(r#""ac":"BRAS-SH""#), "{iface_get}");
        assert!(iface_get.contains(r#""pppd_options":"debug""#), "{iface_get}");
        assert!(iface_get.contains(r#""mru":1480"#), "{iface_get}");
        assert!(iface_get.contains(r#""pending":false"#), "{iface_get}");
        assert!(iface_get.contains(r#""errors":[]"#), "{iface_get}");

        // 2. POST /api/wan/interfaces accepts DNS as JSON Array + PPPoE options + clears
        let save_arr = handle_wan_interfaces_set(
            &make_req(
                r#"{"action":"save","name":"wan","proto":"pppoe","device":"pon.41",
                    "dns":["223.5.5.5","119.29.29.29"],"ipv6":"1","keepalive":"3 10",
                    "ac":"AC1","pppd_options":"noipdefault","mru":1492}"#,
            ),
            &tx,
            &board,
            "if-arr",
        );
        assert_eq!(save_arr.status, 200, "{}", resp_body(&save_arr));

        // Reject shell injection in pppd_options
        let bad_pppd = handle_wan_interfaces_set(
            &make_req(r#"{"action":"save","name":"wan","proto":"pppoe","pppd_options":"debug;id"}"#),
            &tx,
            &board,
            "if-bad",
        );
        assert_eq!(bad_pppd.status, 400);

        // 3. parse_ubus_interface_dump parses pending + errors
        let ubus_raw = r#"{"interface":[{"interface":"wan","up":false,"pending":true,"proto":"pppoe","errors":[{"subsystem":"pppoe","code":"AUTH_FAILED"}]}]}"#;
        let parsed = parse_ubus_interface_dump(ubus_raw);
        let wan_st = parsed.get("wan").expect("wan entry");
        assert!(!wan_st.up);
        assert!(wan_st.pending);
        assert_eq!(wan_st.errors.len(), 1);
        assert_eq!(wan_st.errors[0].subsystem, "pppoe");
        assert_eq!(wan_st.errors[0].code, "AUTH_FAILED");

        // 4. GET /api/wan/dial-log filters dial lines & redacts passwords
        let dl_req = HttpRequest {
            method: "GET".to_string(),
            target: "/api/wan/dial-log?lines=50".to_string(),
            path: "/api/wan/dial-log".to_string(),
            query: "lines=50".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let dl_body = resp_body(&handle_wan_dial_log(&dl_req, Some(&sys), &board));
        assert!(dl_body.contains(r#""count":4"#), "{dl_body}");
        assert!(dl_body.contains("Sent PADI"), "{dl_body}");
        assert!(dl_body.contains("[REDACTED]"), "{dl_body}");
        assert!(!dl_body.contains("MyIspSecret123"), "password leaked in dial log!");
        assert!(!dl_body.contains("TopSecret99"), "secret leaked in dial log!");
        assert!(!dl_body.contains("unrelated dmesg"), "non-dial line leaked!");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn iptv_pppoe_auth_auto_laa_mac_secret_redaction_and_clear() {
        let dir = temp_dir("iptv_pppoe");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/pon")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(sys.join("sys/class/net/pon/address"), "10:22:33:44:55:66\n").unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // Save IPTV authenticated PPPoE with blank laa_mac -> auto-generates conflict-free LAA MAC
        let save = handle_wan_iptv_set(
            &make_req(
                r#"{"enabled":true,"preset":"pppoe_auth","vlan_id":43,"mcast_vlan":51,
                    "igmp_snooping":true,"pppoe_enabled":true,"pppoe_username":"itv_user01",
                    "pppoe_password":"IptvSecret!99","laa_mac":""}"#,
            ),
            &tx,
            &board,
            "iptv-p1",
        );
        assert_eq!(save.status, 200, "{}", resp_body(&save));
        let sb = resp_body(&save);
        assert!(sb.contains(r#""pppoe_enabled":true"#), "{sb}");
        assert!(sb.contains(r#""has_pppoe_password":true"#), "{sb}");
        assert!(!sb.contains("IptvSecret!99"), "IPTV PPPoE password echoed!");

        let tsv = fs::read_to_string(tx.join("iptv_preset.tsv")).unwrap();
        assert!(!tsv.contains("IptvSecret!99"), "IPTV PPPoE password leaked to TSV!");

        let get_resp = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
        assert!(get_resp.contains(r#""preset":"pppoe_auth""#), "{get_resp}");
        assert!(get_resp.contains(r#""pppoe_enabled":true"#), "{get_resp}");
        assert!(get_resp.contains(r#""pppoe_username":"itv_user01""#), "{get_resp}");
        assert!(get_resp.contains(r#""has_pppoe_password":true"#), "{get_resp}");
        assert!(!get_resp.contains("IptvSecret!99"), "IPTV PPPoE password leaked in GET!");
        let laa = extract_json_string(&get_resp, "laa_mac").unwrap();
        let bytes = parse_mac_str(&laa).expect("valid auto LAA MAC");
        assert_eq!(bytes[0] & 0x03, 0x02, "must be locally administered unicast MAC: {laa}");
        assert_ne!(laa.to_ascii_lowercase(), "10:22:33:44:55:66");

        // Clear password + reject malformed laa_mac
        let bad_mac = handle_wan_iptv_set(
            &make_req(r#"{"laa_mac":"not-a-mac"}"#),
            &tx,
            &board,
            "iptv-p2",
        );
        assert_eq!(bad_mac.status, 400);

        let clr = handle_wan_iptv_set(
            &make_req(r#"{"clear_pppoe_password":true}"#),
            &tx,
            &board,
            "iptv-p3",
        );
        assert_eq!(clr.status, 200);
        let after_clr = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
        assert!(after_clr.contains(r#""has_pppoe_password":false"#), "{after_clr}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue27_mesh_nodes_single_phy_hostapd_discovery_and_nl80211_survey() {
        let dir = temp_dir("issue27_wifi");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("var/run/hostapd")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/phy0.0-ap0/wireless")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/phy0.1-ap0/wireless")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        // 1. Issue #27-1: Mesh ubus nodes passthrough + open_pair_window method
        assert_eq!(MESH_PAIR_UBUS_METHOD, "open_pair_window");
        assert_eq!(MESH_SYNC_UBUS_ARGS, &["call", "zte.mesh", "sync_all"]);
        fs::write(
            sys.join("etc/config/zte_mesh"),
            "config mesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption backhaul_mode 'auto'\n",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zte_mesh_status.json"),
            r#"{"enabled":true,"role":"controller","pair_mode":"idle","pair_remaining":0,"controller_ip":"192.168.10.1","local_node_id":"node-master","lldp_count":3,"nodes":[{"node_id":"node-master","model":"G100P-17N6","role":"controller","backhaul":"local","ip":"192.168.10.1","online":true,"clients":8},{"node_id":"node-2","model":"ZXHN-AP1","role":"agent","backhaul":"ethernet","ip":"192.168.10.2","online":true,"clients":4}]}"#,
        )
        .unwrap();
        let board = BoardCapabilities::g100p_17n6();
        let mesh_body = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
        assert!(mesh_body.contains(r#""G100P-17N6""#), "{mesh_body}");
        assert!(mesh_body.contains(r#""ZXHN-AP1""#), "{mesh_body}");
        assert!(mesh_body.contains(r#""lldp_count":3"#), "{mesh_body}");
        let pair_req = handle_wireless_state_post(
            "mesh",
            &make_req(r#"{"action":"open_pair_window","seconds":120}"#),
            &tx,
            &board,
            "m-pair",
        );
        assert_eq!(pair_req.status, 200, "{}", resp_body(&pair_req));

        // 2. Issue #27-2: OpenWrt 25.12 single-phy multi-band (`phy0.0-ap0` + `phy0.1-ap0`)
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption ssid 'Ferro-2G'\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption ssid 'Ferro-5G'\n",
        )
        .unwrap();
        fs::write(sys.join("var/run/hostapd/phy0.0-ap0"), "").unwrap();
        fs::write(sys.join("var/run/hostapd/phy0.1-ap0"), "").unwrap();
        fs::write(sys.join("sys/class/net/phy0.0-ap0/operstate"), "up\n").unwrap();
        fs::write(sys.join("sys/class/net/phy0.1-ap0/operstate"), "unknown\n").unwrap();
        fs::write(sys.join("sys/class/net/phy0.1-ap0/carrier"), "1\n").unwrap();

        let radios_body = resp_body(&handle_wireless_radios_get(Some(&sys), &board));
        assert!(radios_body.contains(r#""primary_ifname":"phy0.0-ap0""#), "{radios_body}");
        assert!(radios_body.contains(r#""primary_ifname":"phy0.1-ap0""#), "{radios_body}");
        assert!(radios_body.contains(r#""ap_enabled_count":2"#), "{radios_body}");
        assert!(!radios_body.contains("DEGRADED_NOT_ENABLED"), "{radios_body}");

        let ssids_body = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
        assert!(ssids_body.contains(r#""ifname":"phy0.0-ap0""#), "{ssids_body}");
        assert!(ssids_body.contains(r#""ifname":"phy0.1-ap0""#), "{ssids_body}");
        assert!(!ssids_body.contains("DEGRADED_NOT_ENABLED"), "{ssids_body}");

        // 3. Issue #27-5: Spectrum unsupported when no survey data, direct when present, + binary nl80211 TLV decode
        let spec_unsup = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
        assert!(spec_unsup.contains(r#""telemetry_state":"unsupported""#), "{spec_unsup}");

        fs::write(sys.join("tmp/wifi_survey.tsv"), "2g\t-91,28\n5g\t-95,12\n").unwrap();
        let spec_dir = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
        assert!(spec_dir.contains(r#""telemetry_state":"direct""#), "{spec_dir}");
        assert!(spec_dir.contains(r#""noise_dbm":-91"#), "{spec_dir}");
        assert!(spec_dir.contains(r#""busy_pct":28"#), "{spec_dir}");
        assert!(spec_dir.contains(r#""noise_dbm":-95"#), "{spec_dir}");
        assert!(spec_dir.contains(r#""busy_pct":12"#), "{spec_dir}");

        // Binary NL80211_CMD_NEW_SURVEY_RESULTS TLV test (5180 MHz, noise -93 dBm, active 1000ms, busy 250ms => 25%)
        let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
            let len = (4 + val.len()) as u16;
            dst.extend_from_slice(&len.to_ne_bytes());
            dst.extend_from_slice(&ty.to_ne_bytes());
            dst.extend_from_slice(val);
            while dst.len() % 4 != 0 {
                dst.push(0);
            }
        };
        let mut nested = Vec::new();
        put_attr(&mut nested, 1, &5180u32.to_ne_bytes()); // FREQUENCY
        put_attr(&mut nested, 2, &[(-93i8) as u8]); // NOISE
        put_attr(&mut nested, 3, &[]); // IN_USE
        put_attr(&mut nested, 4, &1000u64.to_ne_bytes()); // TIME
        put_attr(&mut nested, 5, &250u64.to_ne_bytes()); // TIME_BUSY
        let mut payload = vec![51u8, 1, 0, 0]; // NL80211_CMD_NEW_SURVEY_RESULTS
        put_attr(&mut payload, 84, &nested); // NL80211_ATTR_SURVEY_INFO (uapi nl80211.h = 84)
        let total = (16 + payload.len()) as u32;
        let mut nlmsg = Vec::new();
        nlmsg.extend_from_slice(&total.to_ne_bytes());
        nlmsg.extend_from_slice(&28u16.to_ne_bytes()); // family id
        nlmsg.extend_from_slice(&0u16.to_ne_bytes());
        nlmsg.extend_from_slice(&1u32.to_ne_bytes());
        nlmsg.extend_from_slice(&0u32.to_ne_bytes());
        nlmsg.extend_from_slice(&payload);

        let mut in_use_5g = None;
        let mut any_5g = None;
        parse_nl80211_survey_metrics(&nlmsg, "5g", &mut in_use_5g, &mut any_5g);
        let s5 = in_use_5g.expect("5g survey parsed");
        assert_eq!(s5.noise_dbm, Some(-93));
        assert_eq!(s5.busy_pct, Some(25));
        assert_eq!(s5.freq_mhz, Some(5180));

        let mut in_use_2g = None;
        let mut any_2g = None;
        parse_nl80211_survey_metrics(&nlmsg, "2g", &mut in_use_2g, &mut any_2g);
        assert!(in_use_2g.is_none(), "5 GHz survey must not bleed into 2.4 GHz band");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sfp_combo_get_set_and_sysfs_parser_roundtrip() {
        let dir = temp_dir("sfp_combo");
        let sys = dir.join("sysroot");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("sys/bus/spi/devices/spi1.0")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(
            sys.join("etc/config/network"),
            "config globals 'globals'\n\toption sfp_combo 'auto'\n",
        )
        .unwrap();
        fs::write(
            sys.join("sys/bus/spi/devices/spi1.0/sfp_combo"),
            "mode=auto active=sfp present=1 link=1 speed=2500\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100p_17n6();
        let body = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
        assert!(body.contains(r#""sfp_combo":{"supported":true,"mode":"auto","saved_mode":"auto","active":"sfp","sfp_active":true,"present":true,"link":true,"speed_mbps":2500}"#), "{body}");

        // Valid mode stage + write helper against isolated sysroot
        let ok = handle_wan_interfaces_set(
            &make_req(r#"{"action":"set_sfp_combo","mode":"hsgmii"}"#),
            &tx,
            &board,
            "req-sfp-ok",
        );
        assert_eq!(ok.status, 200, "{}", resp_body(&ok));
        assert!(resp_body(&ok).contains(r#""mode":"hsgmii""#));

        let written = crate::live_hw::write_sfp_combo_mode(Some(&sys), "sfp1g").unwrap();
        assert_eq!(written.mode, "none"); // raw file now contains "sfp1g\n" without mode= prefix in mock
        assert_eq!(
            fs::read_to_string(sys.join("sys/bus/spi/devices/spi1.0/sfp_combo")).unwrap(),
            "sfp1g\n"
        );

        // Invalid mode rejected with 400
        let bad = handle_wan_interfaces_set(
            &make_req(r#"{"action":"set_sfp_combo","mode":"bogus;rm -rf /"}"#),
            &tx,
            &board,
            "req-sfp-bad",
        );
        assert_eq!(bad.status, 400, "{}", resp_body(&bad));

        // mode=none reports unsupported and refuses write
        fs::write(
            sys.join("sys/bus/spi/devices/spi1.0/sfp_combo"),
            "mode=none active=eth present=0 link=0 speed=0\n",
        )
        .unwrap();
        let none_st = crate::live_hw::read_sfp_combo_state(Some(&sys)).unwrap();
        assert!(!none_st.supported);
        assert!(crate::live_hw::write_sfp_combo_mode(Some(&sys), "auto").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_wireless_no_auto_channel_unified_mlo_save_roaming_and_spectrum() {
        let dir = temp_dir("v420_wifi");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. P0 MT7993 channel="auto" resolution & channel/htmode/country validation
        assert_eq!(resolve_and_validate_radio_channel("2g", "EHT40", "CN", "auto").unwrap(), "6");
        assert_eq!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "auto").unwrap(), "36");
        assert_eq!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "auto").unwrap(), "149");
        assert!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "149").is_err());
        assert!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "165").is_err());
        assert_eq!(resolve_and_validate_radio_channel("5g", "EHT20", "CN", "165").unwrap(), "165");
        assert!(resolve_and_validate_radio_channel("2g", "EHT40", "US", "13").is_err());

        // Single radio save with channel="auto" pins safe fixed channel (never writes "auto")
        let r_auto = handle_wireless_state_post(
            "radios",
            &make_req(r#"{"action":"save","name":"radio1","band":"5g","channel":"auto","htmode":"EHT160"}"#),
            &tx,
            &board,
            "w-auto",
        );
        assert_eq!(r_auto.status, 200, "{}", resp_body(&r_auto));
        assert!(resp_body(&r_auto).contains(r#""resolved_channel":"36""#), "{}", resp_body(&r_auto));
        let r_tsv = fs::read_to_string(tx.join("wireless_radios.tsv")).unwrap();
        assert!(!r_tsv.contains("\tauto"), "channel='auto' leaked to TSV: {r_tsv}");

        // Reject illegal 5G 160MHz + ch149 combo
        let r_bad = handle_wireless_state_post(
            "radios",
            &make_req(r#"{"action":"save","name":"radio1","band":"5g","channel":"149","htmode":"EHT160"}"#),
            &tx,
            &board,
            "w-bad-ch",
        );
        assert_eq!(r_bad.status, 400);

        // 2. P0 Atomic MLO dual-band save (`save_mlo_unified`)
        let r_uni = handle_wireless_state_post(
            "radios",
            &make_req(
                r#"{"action":"save_mlo_unified","country":"CN","mru":true,"ssid":"Ferro-MLO",
                    "encryption":"sae","key":"UltraMloPass99","hidden":false,
                    "radios":{"radio0":{"band":"2g","channel":"auto","htmode":"EHT40","txpower":"20"},
                              "radio1":{"band":"5g","channel":"auto","htmode":"EHT160","txpower":"23"}}}"#,
            ),
            &tx,
            &board,
            "w-uni",
        );
        assert_eq!(r_uni.status, 200, "{}", resp_body(&r_uni));
        let uni_b = resp_body(&r_uni);
        assert!(uni_b.contains(r#""radio0":"6""#), "{uni_b}");
        assert!(uni_b.contains(r#""radio1":"36""#), "{uni_b}");
        let uni_tsv = fs::read_to_string(tx.join("wireless_radios.tsv")).unwrap();
        assert!(!uni_tsv.contains("UltraMloPass99"), "MLO key leaked to TSV!");

        // Reject sae-mixed on MLO unified save & SSID save
        let r_uni_bad = handle_wireless_state_post(
            "radios",
            &make_req(
                r#"{"action":"save_mlo_unified","encryption":"sae-mixed",
                    "radios":{"radio0":{"band":"2g","channel":"6"},"radio1":{"band":"5g","channel":"36"}}}"#,
            ),
            &tx,
            &board,
            "w-uni-bad",
        );
        assert_eq!(r_uni_bad.status, 400);

        let s_mlo_bad = handle_wireless_state_post(
            "ssids",
            &make_req(r#"{"action":"save","name":"default_mlo","mlo":true,"encryption":"sae-mixed","key":"ValidPass99"}"#),
            &tx,
            &board,
            "s-mlo-bad",
        );
        assert_eq!(s_mlo_bad.status, 400);

        // Reject empty password when switching open -> encrypted without existing key
        let s_empty_pw = handle_wireless_state_post(
            "ssids",
            &make_req(r#"{"action":"save","name":"guest_ap","encryption":"sae","has_existing_key":false,"key":""}"#),
            &tx,
            &board,
            "s-empty-pw",
        );
        assert_eq!(s_empty_pw.status, 400);

        // 3. P0 Roaming defaults (ieee80211r=false, bss_transition, profile, roam_rssi_5g/2g, mlo_active)
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mlo '1'\n\toption ssid 'Ferro-MLO'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '1'\n\toption profile 'aggressive'\n\toption bss_transition '1'\n\toption roam_rssi_5g '-68'\n\toption roam_rssi_2g '-75'\n",
        )
        .unwrap();
        let roam_body = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(roam_body.contains(r#""ieee80211r":false"#), "{roam_body}");
        assert!(roam_body.contains(r#""bss_transition":true"#), "{roam_body}");
        assert!(roam_body.contains(r#""profile":"aggressive""#), "{roam_body}");
        assert!(roam_body.contains(r#""roam_rssi_5g":"-68""#), "{roam_body}");
        assert!(roam_body.contains(r#""roam_rssi_2g":"-75""#), "{roam_body}");
        assert!(roam_body.contains(r#""mlo_active":true"#), "{roam_body}");

        // 4. P0 Spectrum: attr 82 ignored (real uapi is 84) + active_width_mhz emitted
        let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
            let len = (4 + val.len()) as u16;
            dst.extend_from_slice(&len.to_ne_bytes());
            dst.extend_from_slice(&ty.to_ne_bytes());
            dst.extend_from_slice(val);
            while dst.len() % 4 != 0 {
                dst.push(0);
            }
        };
        let mut nested = Vec::new();
        put_attr(&mut nested, 1, &5180u32.to_ne_bytes());
        put_attr(&mut nested, 2, &[(-90i8) as u8]);
        put_attr(&mut nested, 3, &[]);
        let mut bad_payload = vec![51u8, 1, 0, 0];
        put_attr(&mut bad_payload, 82, &nested); // legacy wrong attr id 82 MUST NOT parse
        let total = (16 + bad_payload.len()) as u32;
        let mut nlmsg = Vec::new();
        nlmsg.extend_from_slice(&total.to_ne_bytes());
        nlmsg.extend_from_slice(&28u16.to_ne_bytes());
        nlmsg.extend_from_slice(&0u16.to_ne_bytes());
        nlmsg.extend_from_slice(&1u32.to_ne_bytes());
        nlmsg.extend_from_slice(&0u32.to_ne_bytes());
        nlmsg.extend_from_slice(&bad_payload);
        let mut iu = None;
        let mut any = None;
        parse_nl80211_survey_metrics(&nlmsg, "5g", &mut iu, &mut any);
        assert!(iu.is_none() && any.is_none(), "legacy attr 82 must not match NL80211_ATTR_SURVEY_INFO=84");

        let spec_body = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
        assert!(spec_body.contains(r#""active_width_mhz""#), "{spec_body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_clients_groups_crud_notes_dhcp_list_mac_and_policy_block() {
        let dir = temp_dir("v420_clients");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(&tx).unwrap();

        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 aa:bb:cc:dd:ee:01 192.168.100.11 iphone-16 *\n",
        )
        .unwrap();
        // DHCP config using `list mac` (OpenWrt 25.12 standard)
        fs::write(
            sys.join("etc/config/dhcp"),
            "config host 'h_phone'\n\tlist mac 'AA:BB:CC:DD:EE:01'\n\toption ip '192.168.100.11'\n\toption name 'iphone-16'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config mac_policy 'ferro_blk_aabbccddee01'\n\toption mac 'aa:bb:cc:dd:ee:01'\n\toption mode 'block'\n\toption enabled '1'\n\
             config host_limit 'hl_aabbccddee02'\n\toption mac 'aa:bb:cc:dd:ee:02'\n\toption up_kbps '500'\n\toption down_kbps '2500'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let hw = Mutex::new(HwRateSlotManager::new());

        // 1. POST /api/clients/groups: save_group + set_note (UTF-8 nickname)
        let g_save = handle_clients_groups_post(
            &make_req(r#"{"action":"save_group","name":"儿童设备","members":["AA:BB:CC:DD:EE:01"],"note":"晚上10点断网"}"#),
            Some(&sys),
            &board,
            "cg-1",
        );
        assert_eq!(g_save.status, 200, "{}", resp_body(&g_save));

        let n_save = handle_clients_groups_post(
            &make_req(r#"{"action":"set_note","mac":"aa:bb:cc:dd:ee:01","name":"小明的 iPhone","note":""}"#),
            Some(&sys),
            &board,
            "cg-2",
        );
        assert_eq!(n_save.status, 200, "{}", resp_body(&n_save));

        // GET /api/clients/groups echoes both groups & notes
        let g_get = resp_body(&handle_clients_groups(Some(&sys), &board));
        assert!(g_get.contains(r#""name":"儿童设备""#), "{g_get}");
        assert!(g_get.contains(r#""label":"儿童设备""#), "{g_get}");
        assert!(g_get.contains(r#""aa:bb:cc:dd:ee:01":"小明的 iPhone""#), "{g_get}");

        // GET /api/clients/list merges UTF-8 nickname, groups, DHCP list mac static_bound, and block
        let list_b = resp_body(&handle_clients_list(Some(&sys), &tx, &hw, &board));
        assert!(list_b.contains(r#""hostname":"小明的 iPhone""#), "{list_b}");
        assert!(list_b.contains(r#""dhcp_hostname":"iphone-16""#), "{list_b}");
        assert!(list_b.contains(r#""groups":["儿童设备"]"#), "{list_b}");
        assert!(list_b.contains(r#""static_bound":true"#), "{list_b}");
        assert!(list_b.contains(r#""blocked":true"#), "{list_b}");
        assert!(list_b.contains(r#""access_type":"wired""#), "{list_b}");
        // dnsmasq /etc/config/dhcp must NOT have been polluted with UTF-8 nickname
        let dhcp_raw = fs::read_to_string(sys.join("etc/config/dhcp")).unwrap();
        assert!(!dhcp_raw.contains("小明"), "dnsmasq dhcp config polluted!");

        // GET /api/clients/policy properly distinguishes block vs rate_limit with real up_kbps/down_kbps
        let pol_b = resp_body(&handle_clients_policy(Some(&sys), &board));
        assert!(pol_b.contains(r#""name":"ferro_blk_aabbccddee01""#), "{pol_b}");
        assert!(pol_b.contains(r#""action_kind":"block""#), "{pol_b}");
        assert!(pol_b.contains(r#""up_kbps":500"#), "{pol_b}");
        assert!(pol_b.contains(r#""down_kbps":2500"#), "{pol_b}");

        // delete_group removes group cleanly
        let g_del = handle_clients_groups_post(
            &make_req(r#"{"action":"delete_group","name":"儿童设备"}"#),
            Some(&sys),
            &board,
            "cg-3",
        );
        assert_eq!(g_del.status, 200, "{}", resp_body(&g_del));
        let g_after = resp_body(&handle_clients_groups(Some(&sys), &board));
        assert!(!g_after.contains("儿童设备"), "{g_after}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_qos_smart_profile_aql_roundtrip_and_apps_override_numeric_id() {
        let dir = temp_dir("v420_qos_apps");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // "balanced" MUST map to "smart" (never disabling SQM/OAF); "lowlat" normalizes to "gaming"
        let r_bal = handle_traffic_qos_set(
            &make_req(r#"{"profile":"balanced","aql_mode":"lowlat","upload_bit_s":100000000,"download_bit_s":1000000000}"#),
            &tx,
            &board,
            "q-bal",
        );
        assert_eq!(r_bal.status, 200, "{}", resp_body(&r_bal));
        let q_get = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(q_get.contains(r#""enabled":true"#), "{q_get}");
        assert!(q_get.contains(r#""profile":"smart""#), "{q_get}");
        assert!(q_get.contains(r#""aql_mode":"gaming""#), "{q_get}");

        // Explicit "off" disables SQM
        let r_off = handle_traffic_qos_set(
            &make_req(r#"{"profile":"off"}"#),
            &tx,
            &board,
            "q-off",
        );
        assert_eq!(r_off.status, 200, "{}", resp_body(&r_off));
        let q_off = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(q_off.contains(r#""enabled":false"#), "{q_off}");
        assert!(q_off.contains(r#""profile":"off""#), "{q_off}");

        // Numeric JSON app_id (unquoted integer) accepted in /api/traffic/apps/override
        let r_ov = handle_traffic_apps_override(
            &make_req(r#"{"app_id":5002,"action":"prioritize","queue":"Q0"}"#),
            &tx,
            &board,
            false,
            "ov-num",
        );
        assert_eq!(r_ov.status, 200, "{}", resp_body(&r_ov));
        assert!(resp_body(&r_ov).contains(r#""app_id":"5002""#), "{}", resp_body(&r_ov));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_wan_iptv_real_uci_dial_log_name_and_interfaces_safety() {
        let dir = temp_dir("v420_wan_iptv");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("var/log")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. IPTV reads real `zte_msd` & `zte_omcproxy` + `lan_ports` + `zte_iptv` PPPoE fields
        fs::write(
            sys.join("etc/config/zte_iptv"),
            "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_bridge'\n\tlist lan_ports 'lan2'\n\toption auth_type 'pppoe'\n\toption pppoe_user 'itv_real'\n\toption pppoe_pass 'RealSecret!'\n\toption macaddr '02:11:22:33:44:55'\n",
        )
        .unwrap();
        fs::write(sys.join("etc/config/zte_msd"), "config msd 'main'\n\toption enabled '1'\n").unwrap();
        fs::write(sys.join("etc/config/zte_omcproxy"), "config proxy 'main'\n\toption enabled '1'\n").unwrap();
        let iptv_b = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
        assert!(iptv_b.contains(r#""msd_enabled":true"#), "{iptv_b}");
        assert!(iptv_b.contains(r#""omcproxy_enabled":true"#), "{iptv_b}");
        assert!(iptv_b.contains(r#""lan_ports":["lan2"]"#), "{iptv_b}");
        assert!(iptv_b.contains(r#""pppoe_username":"itv_real""#), "{iptv_b}");
        assert!(iptv_b.contains(r#""has_pppoe_password":true"#), "{iptv_b}");
        assert!(!iptv_b.contains("RealSecret!"), "IPTV secret leaked!");

        // Reject ipoe_bridge with explicit empty lan_ports when enabled
        let bad_iptv = handle_wan_iptv_set(
            &make_req(r#"{"enabled":true,"preset":"ipoe_bridge","lan_ports":[]}"#),
            &tx,
            &board,
            "iptv-bad",
        );
        assert_eq!(bad_iptv.status, 400);

        // Save lan_ports=["lan3"] succeeds
        let ok_iptv = handle_wan_iptv_set(
            &make_req(r#"{"enabled":true,"preset":"ipoe_bridge","lan_ports":["lan3"]}"#),
            &tx,
            &board,
            "iptv-ok",
        );
        assert_eq!(ok_iptv.status, 200, "{}", resp_body(&ok_iptv));
        assert!(resp_body(&ok_iptv).contains(r#""lan_ports":["lan3"]"#));

        // 2. Dial log supports `?name=wan` AND boundary-matches (excludes `wan2`)
        fs::write(
            sys.join("var/log/messages"),
            "Dec 21 10:00:01 router netifd: Interface 'wan' is setting up\n\
             Dec 21 10:00:02 router pppd[10]: pppoe-wan LCP up\n\
             Dec 21 10:00:03 router netifd: Interface 'wan2' is now down\n",
        )
        .unwrap();
        let dl_req = HttpRequest {
            method: "GET".to_string(),
            target: "/api/wan/dial-log?name=wan&lines=50".to_string(),
            path: "/api/wan/dial-log".to_string(),
            query: "name=wan&lines=50".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let dl_b = resp_body(&handle_wan_dial_log(&dl_req, Some(&sys), &board));
        assert!(dl_b.contains(r#""count":2"#), "{dl_b}");
        assert!(dl_b.contains("pppoe-wan"), "{dl_b}");
        assert!(!dl_b.contains("wan2"), "boundary match failed: {dl_b}");

        // 3. Interfaces safety guards: empty PPPoE username, br-lan empty ports, guest->lan zone escalation
        let empty_pppoe = handle_wan_interfaces_set(
            &make_req(r#"{"action":"create","name":"wan3","proto":"pppoe","device":"pon.43","username":""}"#),
            &tx,
            &board,
            "if-pppoe-empty",
        );
        assert_eq!(empty_pppoe.status, 400);

        let empty_br = handle_wan_interfaces_set(
            &make_req(r#"{"action":"save_device","name":"br-lan","type":"bridge","ports":[]}"#),
            &tx,
            &board,
            "if-br-empty",
        );
        assert_eq!(empty_br.status, 409);
        assert!(resp_body(&empty_br).contains("BR_LAN_EMPTY_PORTS"));

        let zone_esc = handle_wan_interfaces_set(
            &make_req(r#"{"action":"save","name":"lan_guest","proto":"static","mtu":1480,"zone":"lan"}"#),
            &tx,
            &board,
            "if-zone-esc",
        );
        assert_eq!(zone_esc.status, 409);
        assert!(resp_body(&zone_esc).contains("ZONE_ESCALATION_BLOCKED"));

        let zone_esc_ok = handle_wan_interfaces_set(
            &make_req(r#"{"action":"save","name":"lan_guest","proto":"static","mtu":1480,"zone":"lan","confirm_zone_change":true}"#),
            &tx,
            &board,
            "if-zone-ok",
        );
        assert_eq!(zone_esc_ok.status, 200, "{}", resp_body(&zone_esc_ok));

        // 4. GET /api/wan/interfaces emits separated config_dns & runtime_dns
        fs::write(
            sys.join("etc/config/network"),
            "config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'pon'\n",
        )
        .unwrap();
        let if_b = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
        assert!(if_b.contains(r#""config_dns":[]"#), "{if_b}");
        assert!(if_b.contains(r#""runtime_dns":[]"#), "{if_b}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue36_roaming_11r_consistency_scrub_and_rssi_sync() {
        let dir = temp_dir("issue36_11r_rssi");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. Disabled default_radio0/1 with ieee80211r='1' MUST NOT trigger ieee80211r=true
        //    on GET /api/wireless/roaming when zte_roam.global.ieee80211r='0' and active APs have '0'.
        fs::write(
            sys.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '1'\n\toption ieee80211r '0'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/zmesh"),
            "config global 'global'\n\toption roam_11r '0'\n\toption roam_rssi_threshold '-69'\n\toption roam_rssi_2g '-76'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '0'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
        )
        .unwrap();

        let body_disabled = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(body_disabled.contains(r#""ieee80211r":false"#), "{body_disabled}");
        assert!(
            body_disabled.contains(r#""effective_11r_sections":[]"#),
            "{body_disabled}"
        );
        // Falls back cleanly to zmesh unified RSSI when unset in zte_roam
        assert!(body_disabled.contains(r#""roam_rssi_5g":"-69""#), "{body_disabled}");
        assert!(
            body_disabled.contains(r#""roam_rssi_threshold":"-69""#),
            "{body_disabled}"
        );
        assert!(body_disabled.contains(r#""roam_rssi_2g":"-76""#), "{body_disabled}");

        // 2. Active zmesh_ap_radio0 with ieee80211r='1' MUST be reflected truthfully as
        //    ieee80211r=true on GET /api/wireless/roaming even if zte_roam.global.ieee80211r='0'!
        let sunny_wireless = "\
config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption disabled '0'\n\n\
config wifi-iface 'uplink_sta'\n\toption device 'radio1'\n\toption mode 'sta'\n\toption ieee80211r '1'\n\toption disabled '0'\n";
        fs::write(sys.join("etc/config/wireless"), sunny_wireless).unwrap();

        let body_active = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(body_active.contains(r#""ieee80211r":true"#), "{body_active}");
        assert!(
            body_active.contains(r#""effective_11r_sections":["zmesh_ap_radio0","zmesh_ap_radio1"]"#),
            "{body_active}"
        );

        // 3. Saving ieee80211r=false via POST /api/wireless/roaming scrubs ALL wifi-iface
        //    sections (default_radio*, zmesh_ap_*, zmesh_ext*, plus non-AP with stray 11r),
        //    zte_roam, zmesh, and zte_mesh, AND syncs roam_rssi_5g / roam_rssi_threshold / roam_rssi_2g!
        let w_uci = parse_uci_file(&sys.join("etc/config/wireless"));
        let roam_payload = r#"{"enabled":true,"profile":"aggressive","ieee80211k":true,"bss_transition":true,"ieee80211r":false,"roam_rssi_5g":-67,"roam_rssi_2g":-74}"#;
        let roam_plan = plan_wireless_roaming_uci_ops(roam_payload, &w_uci, true, true);
        assert!(roam_plan.wireless_changed);
        assert!(roam_plan.zmesh_changed);
        assert!(roam_plan.zte_mesh_changed);

        let expected_sets = [
            ("zte_roam.global.ieee80211r", "0"),
            ("zte_roam.global.roam_rssi_5g", "-67"),
            ("zte_roam.global.roam_rssi_threshold", "-67"),
            ("zte_roam.global.roam_rssi_2g", "-74"),
            ("zmesh.global.roam_11r", "0"),
            ("zmesh.global.roam_rssi_threshold", "-67"),
            ("zmesh.global.roam_rssi_2g", "-74"),
            ("zte_mesh.global.ieee80211r", "0"),
            ("zte_mesh.global.rssi_steer_threshold", "-67"),
            ("wireless.default_radio0.ieee80211r", "0"),
            ("wireless.default_radio1.ieee80211r", "0"),
            ("wireless.zmesh_ap_radio0.ieee80211r", "0"),
            ("wireless.zmesh_ext1_radio0.ieee80211r", "0"),
            ("wireless.zmesh_ap_radio1.ieee80211r", "0"),
            ("wireless.zmesh_ext1_radio1.ieee80211r", "0"),
            ("wireless.uplink_sta.ieee80211r", "0"),
        ];
        for (k, v) in expected_sets {
            assert!(
                roam_plan
                    .ops
                    .contains(&WirelessUciOp::Set(k.to_string(), v.to_string())),
                "missing expected UCI set {k}={v} in {:?}",
                roam_plan.ops
            );
        }
        for pkg in ["zte_roam", "zmesh", "zte_mesh", "wireless"] {
            assert!(
                roam_plan.ops.contains(&WirelessUciOp::Commit(pkg)),
                "missing commit for {pkg}"
            );
        }

        // Verify POST /api/wireless/roaming TSV persistence syncs roam_rssi_threshold = roam_rssi_5g
        let post_resp = handle_wireless_state_post(
            "roaming",
            &make_req(roam_payload),
            &tx,
            &board,
            "roam-sync",
        );
        assert_eq!(post_resp.status, 200, "{}", resp_body(&post_resp));
        let roam_tsv = load_tsv_map(&tx.join("wireless_roaming.tsv"));
        assert_eq!(roam_tsv.get("roam_rssi_5g").map(String::as_str), Some("-67"));
        assert_eq!(
            roam_tsv.get("roam_rssi_threshold").map(String::as_str),
            Some("-67")
        );
        assert_eq!(roam_tsv.get("roam_rssi_2g").map(String::as_str), Some("-74"));
        assert_eq!(roam_tsv.get("ieee80211r").map(String::as_str), Some("false"));

        // 4. set_mlo with disable_80211r=true scrubs ALL wifi-iface sections + zte_roam + zmesh + zte_mesh!
        let mlo_plan = plan_set_mlo_uci_ops(true, true, &w_uci, true, true, true).unwrap();
        assert!(mlo_plan.wireless_changed);
        for (k, v) in [
            ("wireless.default_radio0.ieee80211r", "0"),
            ("wireless.default_radio1.ieee80211r", "0"),
            ("wireless.zmesh_ap_radio0.ieee80211r", "0"),
            ("wireless.zmesh_ext1_radio0.ieee80211r", "0"),
            ("wireless.zmesh_ap_radio1.ieee80211r", "0"),
            ("wireless.zmesh_ext1_radio1.ieee80211r", "0"),
            ("wireless.uplink_sta.ieee80211r", "0"),
            ("zte_roam.global.ieee80211r", "0"),
            ("zmesh.global.roam_11r", "0"),
            ("zte_mesh.global.ieee80211r", "0"),
        ] {
            assert!(
                mlo_plan
                    .ops
                    .contains(&WirelessUciOp::Set(k.to_string(), v.to_string())),
                "set_mlo missing expected UCI set {k}={v} in {:?}",
                mlo_plan.ops
            );
        }
        for pkg in ["wireless", "zte_roam", "zmesh", "zte_mesh"] {
            assert!(
                mlo_plan.ops.contains(&WirelessUciOp::Commit(pkg)),
                "set_mlo missing commit for {pkg}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v423_mesh_remote_wifi_clients_classified_as_wifi_and_n6_ap_ord_skips_disabled() {
        let dir = temp_dir("v423_mesh_wifi_ap_ord");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("proc/net")).unwrap();
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100p_17n6();

        // 1. Sub-node Wi-Fi client behind br-lan/lan1 + sub-node wired client + offline node client
        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1799000000 aa:bb:cc:dd:ee:01 192.168.5.108 PhoneMesh5G *\n\
             1799000000 aa:bb:cc:dd:ee:02 192.168.5.109 WiredBehindNode *\n\
             1799000000 aa:bb:cc:dd:ee:03 192.168.5.110 DirectLanPC *\n",
        )
        .unwrap();
        fs::write(
            sys.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.108    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n\
             192.168.5.109    0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n\
             192.168.5.110    0x1         0x2         aa:bb:cc:dd:ee:03     *        br-lan\n",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zmesh_nodes.json"),
            r#"{"count":2,"nodes":[
              {"node_id":"ax5400","al_mac":"11:22:33:44:55:66","name":"AX5400 Pro","online":true,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:01","bssid":"11:22:33:44:55:67","ip":"192.168.5.108","conn_type":"wifi","band":"5g","phy_mode":"11ax","signal":-58,"tx_mbps":1201,"rx_mbps":866},
                 {"mac":"aa:bb:cc:dd:ee:02","bssid":"00:00:00:00:00:00","ip":"192.168.5.109","conn_type":"wired","band":"","signal":0,"tx_mbps":1000,"rx_mbps":1000},
                 {"mac":"aa:bb:cc:dd:ee:04","bssid":"11:22:33:44:55:68","ip":"192.168.5.122","hostname":"ESP_IoT","conn_type":"wifi","band":"2.4g","signal":-64,"tx_mbps":72,"rx_mbps":65}
               ]},
              {"node_id":"offline-node","al_mac":"22:33:44:55:66:77","name":"OfflineAP","online":false,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:03","conn_type":"wifi","band":"5g","signal":-70}
               ]}
            ]}"#,
        )
        .unwrap();

        let hw_slots = Mutex::new(HwRateSlotManager::new());
        let (clients, present) = collect_clients(Some(&sys), &tx, &hw_slots);
        assert!(present);
        let c_mesh_wifi = clients
            .iter()
            .find(|c| c.mac == "aa:bb:cc:dd:ee:01")
            .expect("mesh wifi client present");
        assert_eq!(c_mesh_wifi.access_type, "wifi");
        assert_eq!(c_mesh_wifi.signal_dbm, Some(-58));
        assert_eq!(c_mesh_wifi.wifi_standard, "Wi-Fi 6");
        assert_eq!(c_mesh_wifi.interface, "mesh-5g");

        let c_mesh_wired = clients
            .iter()
            .find(|c| c.mac == "aa:bb:cc:dd:ee:02")
            .expect("mesh wired client present");
        assert_eq!(c_mesh_wired.access_type, "wired");

        let c_direct_lan = clients
            .iter()
            .find(|c| c.mac == "aa:bb:cc:dd:ee:03")
            .expect("offline node must not reclassify direct lan client");
        assert_eq!(c_direct_lan.access_type, "wired");

        let c_pure_mesh = clients
            .iter()
            .find(|c| c.mac == "aa:bb:cc:dd:ee:04")
            .expect("pure mesh wifi client without arp/lease included");
        assert_eq!(c_pure_mesh.access_type, "wifi");
        assert_eq!(c_pure_mesh.wifi_standard, "Mesh 2.4G");
        assert_eq!(c_pure_mesh.signal_dbm, Some(-64));

        // 2. N6 6-section wireless layout: disabled default_radio0/1 must NOT shift ap_ord of active zmesh_ap_radio0/1!
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Main5G'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Ext2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Main5G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Ext5G'\n\toption disabled '0'\n",
        )
        .unwrap();
        let ssids_body = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
        assert!(
            ssids_body.contains(r#""uci_section":"zmesh_ap_radio0","device":"radio0","ifname":"phy0.0-ap0""#),
            "zmesh_ap_radio0 must map to phy0.0-ap0, not shifted by disabled default_radio0: {ssids_body}"
        );
        assert!(
            ssids_body.contains(r#""uci_section":"zmesh_ext1_radio0","device":"radio0","ifname":"phy0.0-ap1""#),
            "zmesh_ext1_radio0 must map to phy0.0-ap1: {ssids_body}"
        );
        assert!(
            ssids_body.contains(r#""uci_section":"zmesh_ap_radio1","device":"radio1","ifname":"phy0.1-ap0""#),
            "zmesh_ap_radio1 must map to phy0.1-ap0: {ssids_body}"
        );
        assert!(
            ssids_body.contains(r#""uci_section":"zmesh_ext1_radio1","device":"radio1","ifname":"phy0.1-ap1""#),
            "zmesh_ext1_radio1 must map to phy0.1-ap1: {ssids_body}"
        );

        // 3. Issue #36 (4.2.2 retest #3): when zte_roam.global exists without explicit RSSI options,
        //    both /api/wireless/mesh and /api/wireless/roaming must fall back to zmesh.global (-74/-78).
        fs::write(
            sys.join("etc/config/zte_roam"),
            "config zte_roam 'global'\n\toption enabled '0'\n\toption ieee80211r '0'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-74'\n\toption roam_rssi_2g '-78'\n\toption roam_rssi_threshold '-74'\n",
        )
        .unwrap();
        let mesh_body = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
        let roam_body = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(
            mesh_body.contains(r#""roam_rssi_5g":-74"#)
                && mesh_body.contains(r#""roam_rssi_threshold":-74"#)
                && mesh_body.contains(r#""roam_rssi_2g":-78"#),
            "mesh API must fall back to zmesh.global RSSI when zte_roam omits it: {mesh_body}"
        );
        assert!(
            roam_body.contains(r#""roam_rssi_5g":"-74""#)
                && roam_body.contains(r#""roam_rssi_threshold":"-74""#)
                && roam_body.contains(r#""roam_rssi_2g":"-78""#),
            "roaming API must match mesh API RSSI fallback: {roam_body}"
        );

        // 4. P1-2: Failed ap1 must NOT borrow ap0's AP-ENABLED, runtime hostapd conf SSID matches exact ifname,
        //    and STA sections are marked NON_AP instead of probed as AP.
        fs::create_dir_all(sys.join("var/run")).unwrap();
        fs::write(sys.join("var/run/hostapd-phy0.0-ap0.state"), "AP-ENABLED\n").unwrap();
        fs::write(
            sys.join("var/run/hostapd-phy0.conf"),
            "interface=phy0.0-ap0\nssid=Ext2G\nbss=phy0.0-ap1\nssid=Main2G\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption ieee80211r '1'\n\toption mobility_domain '4f57'\n\toption ft_over_ds '0'\n\toption zmesh_orig_ssid 'Old'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Ext2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'sta_uplink'\n\toption device 'radio0'\n\toption mode 'sta'\n\toption ssid 'Up'\n\toption disabled '0'\n",
        )
        .unwrap();
        let ssids_p12 = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
        assert!(
            ssids_p12.contains(r#""uci_section":"zmesh_ap_radio0","device":"radio0","ifname":"phy0.0-ap1""#)
                && ssids_p12.contains(r#""ifname":"phy0.0-ap1","ssid":"Main2G""#)
                && ssids_p12.contains(r#""ap_enabled":false,"ready_state":"DEGRADED_NOT_ENABLED""#),
            "Main2G on failed phy0.0-ap1 must NOT borrow phy0.0-ap0 AP-ENABLED: {ssids_p12}"
        );
        assert!(
            ssids_p12.contains(r#""uci_section":"zmesh_ext1_radio0","device":"radio0","ifname":"phy0.0-ap0""#),
            "Ext2G must match runtime hostapd conf phy0.0-ap0 by SSID: {ssids_p12}"
        );
        assert!(
            ssids_p12.contains(r#""uci_section":"sta_uplink""#)
                && ssids_p12.contains(r#""ready_state":"NON_AP""#),
            "STA section must report NON_AP: {ssids_p12}"
        );

        // 5. P1-3 & P1-7: Disabling 11r via roaming scrubs ft_over_ds + mobility_domain + zmesh_orig_*
        //    AND saving roam_rssi_5g writes BOTH zmesh.global.roam_rssi_threshold and zmesh.global.roam_rssi_5g!
        let w_parsed = parse_uci_file(&sys.join("etc/config/wireless"));
        let rplan = plan_wireless_roaming_uci_ops(
            r#"{"ieee80211r":false,"roam_rssi_5g":-70,"roam_rssi_2g":-76}"#,
            &w_parsed,
            true,
            false,
        );
        assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio0.ft_over_ds")));
        assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio0.mobility_domain")));
        assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio0.zmesh_orig_ssid")));
        assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, v) if k == "zmesh.global.roam_rssi_5g" && v == "-70")));
        assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, v) if k == "zmesh.global.roam_rssi_threshold" && v == "-70")));

        // 6. P1-7: Legacy zte_mesh-only fallback matches between Mesh API and Roaming API
        let _ = fs::remove_file(sys.join("etc/config/zmesh"));
        fs::write(
            sys.join("etc/config/zte_mesh"),
            "config zte_mesh 'global'\n\toption rssi_steer_threshold '-74'\n",
        )
        .unwrap();
        let mesh_leg = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
        let roam_leg = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(
            mesh_leg.contains(r#""roam_rssi_5g":-74"#) && roam_leg.contains(r#""roam_rssi_5g":"-74""#),
            "legacy zte_mesh RSSI must match across mesh and roaming APIs: mesh={mesh_leg} roam={roam_leg}"
        );

        // 7. P1-A: hostapd ssid2="ASCII" (with backslash escapes) & ssid2=<hex> (UTF-8 甘蔗4G),
        //    plus rejecting ordinal fallback when runtime SSID mismatches want_ssid.
        let mut rt_ssids = BTreeMap::new();
        parse_hostapd_runtime_ssid_conf(
            "interface=phy0.0-ap0\nssid2=\"Ext\\\"\\\\2G\"\nbss=phy0.0-ap1\nssid2=e79498e894973447\n",
            &mut rt_ssids,
        );
        assert_eq!(rt_ssids.get("phy0.0-ap0").map(String::as_str), Some("Ext\"\\2G"));
        assert_eq!(rt_ssids.get("phy0.0-ap1").map(String::as_str), Some("甘蔗4G"));

        let mut mismatch_rt = BTreeMap::new();
        mismatch_rt.insert("phy0.0-ap0".to_string(), "Ext2G".to_string());
        let mut primary_sec = UciSection {
            stype: "wifi-iface".to_string(),
            name: "zmesh_ap_radio0".to_string(),
            ..Default::default()
        };
        primary_sec.options.insert("ssid".to_string(), "Main2G".to_string());
        let cands_mm = resolve_ssid_candidate_ifnames(
            "radio0",
            Some("2g"),
            0,
            0,
            &primary_sec,
            &mismatch_rt,
            &BTreeSet::new(),
        );
        assert!(
            !cands_mm.iter().any(|c| c == "phy0.0-ap0"),
            "failed primary SSID must never fall back to phy0.0-ap0 broadcasting Ext2G: {cands_mm:?}"
        );

        // 8. P1-B: FT-only cleanup includes r0_key_lifetime, reassociation_deadline, ft_iface,
        //    and list-typed zmesh_orig_* keys.
        let mut ft_sec = UciSection {
            stype: "wifi-iface".to_string(),
            name: "zmesh_ap_radio1".to_string(),
            ..Default::default()
        };
        ft_sec.options.insert("r0_key_lifetime".to_string(), "10000".to_string());
        ft_sec.options.insert("reassociation_deadline".to_string(), "20000".to_string());
        ft_sec.options.insert("ft_iface".to_string(), "br-lan".to_string());
        ft_sec.lists.insert("zmesh_orig_r0kh".to_string(), vec!["ff:ff:ff:ff:ff:ff,*,abc".to_string()]);
        let mut ft_ops = Vec::new();
        append_disable_11r_cleanup_ops(&mut ft_ops, "zmesh_ap_radio1", &ft_sec);
        for key in [
            "wireless.zmesh_ap_radio1.r0_key_lifetime",
            "wireless.zmesh_ap_radio1.reassociation_deadline",
            "wireless.zmesh_ap_radio1.ft_iface",
            "wireless.zmesh_ap_radio1.zmesh_orig_r0kh",
        ] {
            assert!(
                ft_ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == key)),
                "missing FT cleanup op for {key}: {ft_ops:?}"
            );
        }

        // 9. P1-E: SQM GET exposes strict_mask and per-queue modes; POST validates & syncs strict_mask bit 0.
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '1'\n\toption strict_mask '0'\n",
        )
        .unwrap();
        let _ = fs::remove_file(tx.join("qos_state.tsv"));
        let q_m0 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(
            q_m0.contains(r#""strict_mask":1"#) && q_m0.contains(r#""strict_q0":true"#),
            "default placeholder strict_mask=0 with strict_q0=1 must resolve to mask 1 matching policy.rs: {q_m0}"
        );
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '0'\n\toption strict_mask '0'\n",
        )
        .unwrap();
        let q_m0_off = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(
            q_m0_off.contains(r#""strict_mask":0"#) && q_m0_off.contains(r#""strict_q0":false"#),
            "strict_mask=0 with strict_q0=0 must resolve to mask 0: {q_m0_off}"
        );
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '0'\n\toption strict_mask '3'\n",
        )
        .unwrap();
        let q_m3 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(
            q_m3.contains(r#""strict_mask":3"#)
                && q_m3.contains(r#""strict_q0":true"#)
                && q_m3.contains(r#""id":0,"name":"Q0 Strict Control/VoIP","mode":"strict_priority""#)
                && q_m3.contains(r#""id":1,"name":"Q1 Realtime/Gaming","mode":"strict_priority""#)
                && q_m3.contains(r#""id":2,"name":"Q2 Interactive/DNS","mode":"wrr""#),
            "strict_mask=3 must render Q0 and Q1 strict_priority: {q_m3}"
        );
        let r_bad_mask = handle_traffic_qos_set(&make_req(r#"{"strict_mask":256}"#), &tx, &board, "q-bad");
        assert_eq!(r_bad_mask.status, 400, "{}", resp_body(&r_bad_mask));
        let r_set_sq0 = handle_traffic_qos_set(&make_req(r#"{"strict_q0":true}"#), &tx, &board, "q-sq0");
        assert_eq!(r_set_sq0.status, 200, "{}", resp_body(&r_set_sq0));
        let q_after_sq0 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(
            q_after_sq0.contains(r#""strict_mask":1"#) && q_after_sq0.contains(r#""strict_q0":true"#),
            "strict_q0=true must set bit 0 of strict_mask: {q_after_sq0}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass3_p1a_p1c_p1e_p25_fixes() {
        let dir = temp_dir("pass3_fixes");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("proc/net")).unwrap();
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100p_17n6();

        // 1. P1-A: explicit `ifname` and MLO branches must enforce `has_mismatch()` and `claimed`.
        let mut rt = BTreeMap::new();
        rt.insert("wlan0-ap0".to_string(), "OtherSSID".to_string());
        rt.insert("zte-mld0".to_string(), "WrongMLO".to_string());
        rt.insert("mld-custom".to_string(), "WrongCustomMLO".to_string());
        rt.insert("wlan-mlo0".to_string(), "RightMLO".to_string());

        let mut explicit_mm = UciSection {
            stype: "wifi-iface".to_string(),
            name: "custom_ap".to_string(),
            ..Default::default()
        };
        explicit_mm.options.insert("ifname".to_string(), "wlan0-ap0".to_string());
        explicit_mm.options.insert("ssid".to_string(), "TargetSSID".to_string());
        assert!(
            resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &BTreeSet::new()).is_empty(),
            "explicit ifname mismatching runtime SSID must be rejected"
        );
        explicit_mm.options.insert("ssid".to_string(), "OtherSSID".to_string());
        assert_eq!(
            resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &BTreeSet::new()),
            vec!["wlan0-ap0".to_string()]
        );
        let mut claimed = BTreeSet::new();
        claimed.insert("wlan0-ap0".to_string());
        assert!(
            resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &claimed).is_empty(),
            "explicit ifname already claimed must be rejected"
        );

        let mut mlo_all_mm = UciSection {
            stype: "wifi-iface".to_string(),
            name: "zte_wifi7_mlo".to_string(),
            ..Default::default()
        };
        mlo_all_mm.options.insert("mlo".to_string(), "1".to_string());
        mlo_all_mm.options.insert("ifname".to_string(), "wlan0-ap0".to_string());
        mlo_all_mm.options.insert("mld".to_string(), "mld-custom".to_string());
        mlo_all_mm.options.insert("ssid".to_string(), "RightMLO".to_string());
        assert!(
            resolve_ssid_candidate_ifnames("radio0", Some("5g"), 1, 0, &mlo_all_mm, &rt, &BTreeSet::new()).is_empty(),
            "MLO candidates mismatching runtime SSID must all be rejected"
        );
        mlo_all_mm.options.insert("ifname".to_string(), "wlan-mlo0".to_string());
        assert_eq!(
            resolve_ssid_candidate_ifnames("radio0", Some("5g"), 1, 0, &mlo_all_mm, &rt, &BTreeSet::new()),
            vec!["wlan-mlo0".to_string()],
            "MLO must keep matching candidate while excluding mismatched mld/zte-mld0"
        );

        // 2. P1-C: unmanaged Mesh node must NEVER overwrite local wired client to `mesh-*` or synthesize phantoms.
        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1799000000 aa:bb:cc:dd:ee:10 192.168.5.50 WiredPC *\n",
        )
        .unwrap();
        fs::write(
            sys.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.50     0x1         0x2         aa:bb:cc:dd:ee:10     *        br-lan\n",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zmesh_nodes.json"),
            r#"{"count":1,"nodes":[
              {"node_id":"foreign-ap","al_mac":"33:44:55:66:77:88","name":"NeighborAP","online":true,"managed":false,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:10","ip":"192.168.5.50","conn_type":"wifi","band":"5g","phy_mode":"11ax","signal":-61,"tx_mbps":866,"rx_mbps":600},
                 {"mac":"aa:bb:cc:dd:ee:11","ip":"192.168.5.99","hostname":"Phantom","conn_type":"wifi","band":"5g","signal":-70}
               ]}
            ]}"#,
        )
        .unwrap();
        let hw_slots = Mutex::new(HwRateSlotManager::new());
        let (clients, present) = collect_clients(Some(&sys), &tx, &hw_slots);
        assert!(present);
        let c_wired = clients.iter().find(|c| c.mac == "aa:bb:cc:dd:ee:10").expect("wired client");
        assert_eq!(c_wired.access_type, "wired", "unmanaged node must not flip wired to wifi");
        assert_eq!(c_wired.interface, "br-lan", "unmanaged node must not overwrite interface to mesh-*");
        assert!(c_wired.signal_dbm.is_none(), "unmanaged node must not inject radio telemetry");
        assert!(
            !clients.iter().any(|c| c.mac == "aa:bb:cc:dd:ee:11"),
            "unmanaged node must not synthesize phantom entries"
        );

        // 3. P2-5: `/api/wireless/roaming` and `/api/wireless/mesh` return identical RSSI thresholds
        //    both when `usteer` has explicit RSSI fields and when it does not.
        let _ = fs::remove_file(sys.join("etc/config/zte_roam"));
        let _ = fs::remove_file(sys.join("etc/config/zte_mesh"));
        fs::write(
            sys.join("etc/config/usteer"),
            "config usteer 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-61'\n\toption roam_rssi_threshold '-61'\n\toption roam_rssi_2g '-68'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-74'\n\toption roam_rssi_threshold '-74'\n\toption roam_rssi_2g '-79'\n",
        )
        .unwrap();
        let mesh_u1 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
        let roam_u1 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(
            mesh_u1.contains(r#""roam_rssi_5g":-74"#)
                && mesh_u1.contains(r#""roam_rssi_threshold":-74"#)
                && mesh_u1.contains(r#""roam_rssi_2g":-79"#),
            "{mesh_u1}"
        );
        assert!(
            roam_u1.contains(r#""roam_rssi_5g":"-74""#)
                && roam_u1.contains(r#""roam_rssi_threshold":"-74""#)
                && roam_u1.contains(r#""roam_rssi_2g":"-79""#),
            "usteer explicit RSSI must not diverge roaming GET from mesh GET: {roam_u1}"
        );
        let _ = fs::remove_file(sys.join("etc/config/zmesh"));
        let mesh_u2 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
        let roam_u2 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(
            mesh_u2.contains(r#""roam_rssi_5g":-72"#) && mesh_u2.contains(r#""roam_rssi_2g":-78"#),
            "{mesh_u2}"
        );
        assert!(
            roam_u2.contains(r#""roam_rssi_5g":"-72""#) && roam_u2.contains(r#""roam_rssi_2g":"-78""#),
            "usteer explicit RSSI without zmesh must still match mesh GET defaults: {roam_u2}"
        );
        fs::write(
            sys.join("etc/config/usteer"),
            "config usteer 'global'\n\toption enabled '1'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-73'\n\toption roam_rssi_2g '-77'\n",
        )
        .unwrap();
        let mesh_u3 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
        let roam_u3 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
        assert!(
            mesh_u3.contains(r#""roam_rssi_5g":-73"#) && mesh_u3.contains(r#""roam_rssi_2g":-77"#),
            "{mesh_u3}"
        );
        assert!(
            roam_u3.contains(r#""roam_rssi_5g":"-73""#) && roam_u3.contains(r#""roam_rssi_2g":"-77""#),
            "{roam_u3}"
        );

        // 4. P1-E: legacy `balanced` mode resolves strict_mask=0 / strict_q0=false matching policy.rs.
        let _ = fs::remove_file(tx.join("qos_state.tsv"));
        fs::write(
            sys.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n\toption profile 'balanced'\n\toption strict_q0 '1'\n\toption strict_mask '3'\n",
        )
        .unwrap();
        let q_bal = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
        assert!(
            q_bal.contains(r#""strict_mask":0"#)
                && q_bal.contains(r#""strict_q0":false"#)
                && !q_bal.contains(r#""mode":"strict_priority""#),
            "balanced mode must report strict_mask=0 and all queues wrr: {q_bal}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
