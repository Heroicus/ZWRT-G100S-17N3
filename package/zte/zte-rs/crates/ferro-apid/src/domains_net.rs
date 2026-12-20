// SPDX-License-Identifier: GPL-2.0-only
//! Real sysroot-parameterized OpenWrt network domain adapters for `ferro-apid`:
//! - Overview active connections (`/api/v2/overview/connections`)
//! - M2 WAN (`/api/v2/wan/{pon,interfaces,ipv6,iptv,tunnels}`)
//! - M3 Clients (`/api/v2/clients{,/list,/policy,/groups,/{mac}/detail,/{mac}/woe,/{mac}/action}`)
//! - M4 Traffic (`/api/v2/traffic/{qos,apps,apps/override,lowlat,routing}`)
//! - M5 Wireless (`/api/v2/wireless/{radios,wifi7,ssids,mesh,roam,roaming,spectrum}`)
//!
//! Strict invariants:
//! - Zero external crates, zero AI / zero MCP, zero hardcoded fake data
//! - Every path resolves under optional `sysroot` for offline & integration testing
//! - Every payload includes top-level `board_id`, `compatible`, and flat `Receipt5D`
//! - Real Issue #24 `hostapd` `AP-ENABLED` readiness probe on wireless interfaces
//! - Real Issue #25 false-positive app override store (`POST`/`DELETE /api/v2/traffic/apps/override`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::thread;

use zte_sqm_ctl::hw_slots::{kbps_to_bit_s, HwRateSlotManager};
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
fn is_live_openwrt_host(tx_state_dir: &Path) -> bool {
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

fn is_valid_uci_value(s: &str) -> bool {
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

fn extract_json_u64_flex(json: &str, key: &str) -> Option<u64> {
    extract_json_u64(json, key).or_else(|| {
        extract_json_string(json, key).and_then(|s| s.trim().parse::<u64>().ok())
    })
}

fn extract_json_i64_flex(json: &str, key: &str) -> Option<i64> {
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
                            items.push(s);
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
    extract_json_string(json, key).map(|s| {
        s.split(|c: char| c.is_ascii_whitespace() || c == ',')
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .map(|t| t.to_string())
            .collect()
    })
}

fn uci_bin() -> &'static str {
    if Path::new("/sbin/uci").exists() {
        "/sbin/uci"
    } else {
        "uci"
    }
}

fn run_uci(args: &[&str]) -> Result<String, String> {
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

fn run_uci_quiet(args: &[&str]) -> bool {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("-q");
    full.extend_from_slice(args);
    crate::live_hw::run_cmd_capture_timeout(uci_bin(), &full, 3000)
        .map(|(code, _, _)| code == 0)
        .unwrap_or(false)
}

fn run_uci_set_kv(key: &str, val: &str) -> Result<(), String> {
    let arg = format!("{key}={val}");
    run_uci(&["set", &arg]).map(|_| ())
}

fn spawn_detached(prog: &str, args: &[&str]) {
    if prog.starts_with('/') && !Path::new(prog).exists() {
        return;
    }
    let _ = Command::new(prog).args(args).spawn();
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

#[derive(Clone, Debug, Default)]
struct UbusIfaceStatus {
    up: bool,
    uptime: Option<u64>,
    proto: String,
    device: String,
    l3_device: String,
    metric: Option<u64>,
    ipv4_addresses: Vec<String>,
    ipv6_addresses: Vec<String>,
    ipv6_pd: Vec<String>,
    gateway: String,
    dns_servers: Vec<String>,
}

/// Find the slice inside `[ ... ]` for a top-level array field inside a JSON object slice.
fn find_json_array_body<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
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

/// Split top-level `{ ... }` object slices inside a JSON array body.
fn split_json_array_objects(arr_body: &str) -> Vec<&str> {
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

fn parse_ubus_interface_dump(raw: &str) -> BTreeMap<String, UbusIfaceStatus> {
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
        let up = extract_json_bool(obj, "up").unwrap_or(false);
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
        map.insert(
            name,
            UbusIfaceStatus {
                up,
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
            },
        );
    }
    map
}

fn fetch_live_ubus_interfaces(sysroot: Option<&Path>) -> BTreeMap<String, UbusIfaceStatus> {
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
// Overview Connections (`/api/v2/overview/connections`)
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
// M3 Clients (`/api/v2/clients*`)
// ============================================================================

#[derive(Clone, Debug)]
struct ClientEntry {
    mac: String,
    ip: String,
    hostname: String,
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
                ClientEntry {
                    mac,
                    ip,
                    hostname,
                    interface: "br-lan".to_string(),
                    access_type: "wired".to_string(),
                    online: false,
                    lease_expiry: expiry,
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
                },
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
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| ClientEntry {
                mac,
                ip: toks[0].to_string(),
                hostname: String::new(),
                interface: iface.clone(),
                access_type: access.to_string(),
                online: reachable,
                lease_expiry: 0,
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
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| ClientEntry {
                mac,
                ip: String::new(),
                hostname: String::new(),
                interface: "br-lan".to_string(),
                access_type: "wired".to_string(),
                online: slot.online,
                lease_expiry: 0,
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

    let sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    for sec in sqm_uci.iter().filter(|s| s.stype == "mac_policy") {
        if !sec.opt_bool("enabled", true) || sec.opt("action") != Some("block") {
            continue;
        }
        if let Some(mb) = sec.opt("mac").and_then(parse_mac_str) {
            let norm = format_mac_str(&mb);
            if let Some(e) = by_mac.get_mut(&norm) {
                e.blocked = true;
            }
        }
    }

    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    for sec in dhcp_uci.iter().filter(|s| s.stype == "host") {
        let Some(mac_raw) = sec.opt("mac") else {
            continue;
        };
        let Some(mac_bytes) = parse_mac_str(mac_raw) else {
            continue;
        };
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
                e.hostname = name.to_string();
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
                    e.hostname = name.clone();
                }
            }
        }
    }

    let custom_names = load_tsv_map(&tx_state_dir.join("client_names.tsv"));
    for (mac, name) in &custom_names {
        if !name.is_empty() {
            if let Some(e) = by_mac.get_mut(mac) {
                e.hostname = name.clone();
            }
        }
    }

    // 6. Join live Wi-Fi telemetry (iwinfo + hostapd MLD + zte.pon home) so bridged wireless
    //    stations are accurately classified as "wifi" with real RSSI, SNR, PHY rate & MLO state.
    let wifi_map = crate::live_hw::fetch_wifi_clients_map(sysroot);
    if !wifi_map.is_empty() {
        any_source = true;
        for (mac, winfo) in wifi_map {
            if let Some(e) = by_mac.get_mut(&mac) {
                if winfo.is_wireless {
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
    }

    (by_mac.into_values().collect(), any_source)
}

fn write_client_entry(w: &mut JsonWriter, c: &ClientEntry) {
    w.begin_obj();
    w.kv_str("mac", &c.mac);
    w.kv_str("ip", &c.ip);
    w.kv_str("hostname", &c.hostname);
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
        .filter(|s| s.stype == "mac_policy" || s.stype == "host_limit")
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
        w.begin_obj();
        w.kv_str("name", &p.name);
        w.kv_str("mac", p.opt("mac").unwrap_or(""));
        w.kv_str("upload", p.opt("upload").unwrap_or("0"));
        w.kv_str("download", p.opt("download").unwrap_or("0"));
        w.kv_bool("enabled", p.opt_bool("enabled", true));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_clients_groups(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    let groups: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "client_group").collect();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "client groups loaded from /etc/config/sqm-npu",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("groups");
    for g in &groups {
        w.begin_obj();
        w.kv_str("name", &g.name);
        w.kv_str("label", g.opt("label").unwrap_or(&g.name));
        w.kv_str("queue", g.opt("queue").unwrap_or("Q4"));
        w.key_arr("members");
        if let Some(ms) = g.lists.get("mac") {
            for m in ms {
                w.val_str(m);
            }
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Upsert a `config host` section in live `/etc/config/dhcp` matching `mac_lower` (or creating
/// deterministic `dhcp.ferro_host_<hex12>`), commit `dhcp`, and reload `dnsmasq`.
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
        .find(|(_, s)| {
            s.stype == "host"
                && s.opt("mac")
                    .and_then(parse_mac_str)
                    .map(|b| &b == mac_bytes)
                    .unwrap_or(false)
        })
        .map(|(idx, _)| canonical_uci_ref(&dhcp_uci, idx));

    let sec_ref = match existing_ref {
        Some(r) => r,
        None => {
            let sec_name = format!("ferro_host_{}", mac_hex12(mac_bytes));
            run_uci_set_kv(&format!("dhcp.{sec_name}"), "host")?;
            run_uci_set_kv(&format!("dhcp.{sec_name}.mac"), mac_lower)?;
            sec_name
        }
    };
    if let Some(ip) = ip_opt.filter(|s| !s.is_empty()) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.ip"), ip)?;
    }
    if let Some(name) = name_opt.filter(|s| !s.is_empty()) {
        run_uci_set_kv(&format!("dhcp.{sec_ref}.name"), name)?;
    }
    run_uci(&["commit", "dhcp"])?;
    spawn_detached("/etc/init.d/dnsmasq", &["reload"]);
    Ok(())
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
            if ip.is_empty() || !is_valid_ip_token(&ip) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid ip for static_bind",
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
                let opt_name = (!clean_name.is_empty()).then_some(clean_name.as_str());
                if let Err(e) = apply_live_dhcp_host(&mac_bytes, &norm, Some(&ip), opt_name) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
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
            let raw_name = extract_json_string(body, "hostname")
                .or_else(|| extract_json_string(body, "name"))
                .or_else(|| extract_json_string(body, "remark"))
                .unwrap_or_default();
            let clean_name = clean_tsv_cell(&raw_name);
            if clean_name.is_empty() || clean_name.len() > 63 || !is_valid_uci_value(&clean_name) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing or invalid hostname/name for rename (1..=63 chars)",
                    request_id,
                );
            }
            let opt_ip = extract_json_string(body, "ip").filter(|s| is_valid_ip_token(s));
            let npath = tx_state_dir.join("client_names.tsv");
            let mut nmap = load_tsv_map(&npath);
            nmap.insert(norm.clone(), clean_name.clone());
            if let Err(e) = save_tsv_map(&npath, &nmap) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
            let mut applied_live = false;
            if live {
                if let Err(e) = apply_live_dhcp_host(
                    &mac_bytes,
                    &norm,
                    opt_ip.as_deref(),
                    Some(&clean_name),
                ) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                let _ = fs::remove_file(&npath);
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "client {norm} renamed to '{clean_name}'{}",
                    if applied_live {
                        " (committed to UCI dhcp & dnsmasq reloaded)"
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
// M4 Traffic (`/api/v2/traffic/{qos,apps,lowlat,routing}`)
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
    let profile = persisted
        .get("profile")
        .cloned()
        .or_else(|| global.and_then(|g| g.opt("profile").map(|s| s.to_string())))
        .unwrap_or_else(|| "smart".to_string());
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
    let aql_mode = persisted
        .get("aql_mode")
        .cloned()
        .or_else(|| global.and_then(|g| g.opt("aql_mode").map(|s| s.to_string())))
        .unwrap_or_else(|| "balanced".to_string());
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

    let strict_q0 = persisted
        .get("strict_q0")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| global.map(|g| g.opt_bool("strict_q0", true)).unwrap_or(true));
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("profile", &profile);
    w.kv_u64("upload_bit_s", upload_bit_s);
    w.kv_u64("download_bit_s", download_bit_s);
    w.kv_bool("strict_q0", strict_q0);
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
        w.kv_str("mode", if i == 0 { "strict_priority" } else { "wrr" });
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

pub fn handle_traffic_qos_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let path = tx_state_dir.join("qos_state.tsv");
    let mut map = load_tsv_map(&path);

    let enabled_opt = extract_json_bool(body, "enabled");
    let profile_opt = extract_json_string(body, "profile");
    let up_bits_opt = extract_json_u64_flex(body, "upload_bit_s")
        .or_else(|| extract_json_u64_flex(body, "upload_kbps").map(|k| k.saturating_mul(1000)));
    let dn_bits_opt = extract_json_u64_flex(body, "download_bit_s")
        .or_else(|| extract_json_u64_flex(body, "download_kbps").map(|k| k.saturating_mul(1000)));
    let autorate_opt = extract_json_bool(body, "autorate");
    let strict_q0_opt = extract_json_bool(body, "strict_q0");
    let tcp_cc_opt = extract_json_string(body, "tcp_cc");
    let aql_opt = extract_json_string(body, "aql_mode");

    if let Some(ref p) = profile_opt {
        if !is_valid_uci_section(p) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid qos profile", request_id);
        }
    }
    if let Some(ref cc) = tcp_cc_opt {
        if !is_valid_uci_section(cc) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid tcp_cc", request_id);
        }
    }
    if let Some(ref aql) = aql_opt {
        if map_aql_mode_for_lowlat(aql).is_none() {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "aql_mode must be auto|balanced|lowlat|gaming|throughput",
                request_id,
            );
        }
    }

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
    if let Some(v) = strict_q0_opt {
        map.insert("strict_q0".to_string(), if v { "true" } else { "false" }.to_string());
    }
    if let Some(ref cc) = tcp_cc_opt {
        map.insert("tcp_cc".to_string(), cc.clone());
    }
    if let Some(ref aql) = aql_opt {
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
            sets.push(("sqm-npu.wan.profile", p.clone()));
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
        if let Some(v) = strict_q0_opt {
            sets.push(("sqm-npu.wan.strict_q0", if v { "1" } else { "0" }.to_string()));
        }
        if let Some(ref aql) = aql_opt {
            if let Some(mapped) = map_aql_mode_for_lowlat(aql) {
                sets.push(("sqm-npu.wan.aql_mode", mapped.to_string()));
            }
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
        if let Some(ref aql) = aql_opt {
            if let Some(mapped) = map_aql_mode_for_lowlat(aql) {
                spawn_detached("/usr/sbin/zte-lowlat", &["set-aql", mapped]);
            }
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

fn apply_live_traffic_app_override(
    app_id: &str,
    action: &str,
    up_bit_s: u64,
    dn_bit_s: u64,
    reason: &str,
    queue: &str,
) -> Result<(), String> {
    let sec = app_override_uci_sec(app_id);
    let numeric_aid = app_id.parse::<u16>().ok().filter(|&v| v > 0);
    let up_kbps = up_bit_s / 1000;
    let dn_kbps = dn_bit_s / 1000;

    if action == "clear" {
        let _ = run_uci_quiet(&["delete", &format!("sqm-npu.{sec}")]);
        if let Some(aid) = numeric_aid {
            let _ = run_uci_quiet(&["delete", &format!("sqm-npu.al_any_a{aid}")]);
        }
        run_uci(&["commit", "sqm-npu"])?;
        if let Some(aid) = numeric_aid {
            let target = format!("app:{aid}");
            let _ = crate::live_hw::run_cmd_capture_timeout(
                "/usr/sbin/sqm-npu-ctl",
                &["app-limit", "del", &target, "any"],
                3000,
            );
        }
        spawn_detached("/usr/sbin/sqm-npu-ctl", &["apply"]);
        return Ok(());
    }

    let eff_queue = normalize_qos_queue(queue, action);
    run_uci_set_kv(&format!("sqm-npu.{sec}"), "app_rule")?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.enabled"), "1")?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.app_id"), app_id)?;
    run_uci_set_kv(&format!("sqm-npu.{sec}.name"), app_id)?;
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
            let _ = run_uci_set_kv(&format!("sqm-npu.{lsec}.name"), app_id);
        } else {
            let _ = run_uci_quiet(&["delete", &format!("sqm-npu.al_any_a{aid}")]);
        }
    }

    run_uci(&["commit", "sqm-npu"])?;

    if let Some(aid) = numeric_aid {
        let target = format!("app:{aid}");
        if matches!(action, "rate_limit" | "limit") && (up_kbps > 0 || dn_kbps > 0) {
            let up_s = up_kbps.to_string();
            let dn_s = dn_kbps.to_string();
            let _ = crate::live_hw::run_cmd_capture_timeout(
                "/usr/sbin/sqm-npu-ctl",
                &["app-limit", "set", &target, "any", &up_s, &dn_s, app_id],
                3000,
            );
        } else {
            let _ = crate::live_hw::run_cmd_capture_timeout(
                "/usr/sbin/sqm-npu-ctl",
                &["app-limit", "del", &target, "any"],
                3000,
            );
        }
    }
    if action != "ignore" {
        spawn_detached("/usr/sbin/sqm-npu-ctl", &["apply"]);
    }
    Ok(())
}

pub fn handle_traffic_apps_override(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    is_delete: bool,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let app_id = req
        .query_param("app_id")
        .map(|s| s.to_string())
        .or_else(|| extract_json_string(body, "app_id"))
        .unwrap_or_default();
    let app_id = clean_tsv_cell(&app_id);
    if app_id.is_empty() || !is_valid_uci_value(&app_id) {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing or invalid app_id", request_id);
    }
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
    let up = extract_json_u64_flex(body, "upload_bit_s").unwrap_or(0);
    let dn = extract_json_u64_flex(body, "download_bit_s").unwrap_or(0);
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
    rows.retain(|r| r.first().map(|s| s.as_str()) != Some(app_id.as_str()));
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
    if is_live_openwrt_host(tx_state_dir) {
        if let Err(e) = apply_live_traffic_app_override(&app_id, &action, up, dn, &reason, &queue) {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        // Keep `/etc/config/sqm-npu` as single persistent ground truth on live hardware
        let _ = fs::remove_file(&path);
        applied_live = true;
    }

    let receipt = build_write_receipt(
        board,
        if applied_live && action != "ignore" {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if applied_live {
            format!("app override {app_id} -> {action} committed to UCI sqm-npu and applied")
        } else {
            format!("app override {app_id} -> {action} persisted (Issue #25 false-positive guard)")
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("app_id", &app_id);
    w.kv_str("action", &action);
    w.kv_str("queue", &queue);
    w.kv_bool("ignored", action == "ignore");
    w.kv_bool("applied_live", applied_live);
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
// M2 WAN (`/api/v2/wan/{pon,interfaces,ipv6,iptv,tunnels}`)
// ============================================================================

pub fn has_pon_hardware_node(sysroot: Option<&Path>) -> bool {
    let dt_pon_1 = resolve_in_sysroot(sysroot, "/proc/device-tree/soc/pon@17000000");
    let dt_pon_2 = resolve_in_sysroot(sysroot, "/proc/device-tree/soc/pon");
    let net_pon = resolve_in_sysroot(sysroot, "/sys/class/net/pon");
    dt_pon_1.exists() || dt_pon_2.exists() || net_pon.exists()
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
    let sec = uci.first();
    let pon_hw = has_pon_hardware_node(sysroot);
    let runtime_json = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/zte_pon_status.json")).ok();
    let live_pon = crate::live_hw::fetch_pon_detail(sysroot);

    let mode = live_pon
        .as_ref()
        .filter(|p| !p.mode.is_empty())
        .map(|p| p.mode.clone())
        .or_else(|| persisted.get("mode").cloned())
        .or_else(|| sec.and_then(|s| s.opt("mode").map(|v| v.to_string())))
        .unwrap_or_else(|| "auto".to_string());
    let loid = persisted
        .get("loid")
        .cloned()
        .or_else(|| live_pon.as_ref().filter(|p| !p.active_loid.is_empty()).map(|p| p.active_loid.clone()))
        .or_else(|| sec.and_then(|s| s.opt("loid").map(|v| v.to_string())))
        .unwrap_or_default();
    let sn = persisted
        .get("serial_number")
        .cloned()
        .or_else(|| live_pon.as_ref().filter(|p| !p.active_sn.is_empty()).map(|p| p.active_sn.clone()))
        .or_else(|| sec.and_then(|s| s.opt("sn").or_else(|| s.opt("serial_number")).map(|v| v.to_string())))
        .unwrap_or_default();
    let macaddr = match persisted.get("macaddr") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("macaddr").map(|v| v.to_string()))
            .unwrap_or_default(),
    };
    let operator = persisted
        .get("operator")
        .cloned()
        .or_else(|| {
            sec.and_then(|s| {
                s.opt("oam_operator")
                    .or_else(|| s.opt("operator"))
                    .or_else(|| s.opt("operator_id"))
                    .map(|v| v.to_ascii_lowercase())
            })
        })
        .unwrap_or_else(|| "ctc".to_string());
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

    let mut w = JsonWriter::with_capacity(2560);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("pon_hardware_present", pon_hw);
    w.kv_str("mode", &mode);
    w.kv_str("o_state", &o_state);
    w.kv_str("o_state_label", &o_state_label);
    w.kv_str("loid", &loid);
    w.kv_str("serial_number", &sn);
    w.kv_str("macaddr", &macaddr);
    w.kv_str("operator", &operator);
    w.kv_str("vendor_id", sec.and_then(|s| s.opt("vendor_id")).unwrap_or(""));
    w.kv_str("equipment_id", sec.and_then(|s| s.opt("equipment_id")).unwrap_or(""));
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

pub fn handle_wan_pon_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let mode_opt = extract_json_string(body, "mode");
    let loid_opt = extract_json_string(body, "loid");
    let loid_pass_opt = extract_json_string(body, "loid_password");
    let sn_opt = extract_json_string(body, "serial_number");
    let mac_opt = extract_json_string(body, "macaddr");
    let op_opt = extract_json_string(body, "operator");
    let vid_opt = extract_json_str_flex(body, "vlan_id");
    let vendor_opt = extract_json_string(body, "vendor_id");
    let equip_opt = extract_json_string(body, "equipment_id");

    if let Some(ref m) = mode_opt {
        if !m.is_empty() && !matches!(m.as_str(), "xgpon" | "gpon" | "xgspon" | "epon" | "auto") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "mode must be xgpon|gpon|xgspon|epon|auto",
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
    if let Some(ref op) = op_opt {
        if !op.is_empty() && !is_valid_uci_section(op) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid operator", request_id);
        }
    }
    for v in [&loid_opt, &loid_pass_opt, &sn_opt, &vendor_opt, &equip_opt]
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

    let path = tx_state_dir.join("pon_state.tsv");
    let mut map = load_tsv_map(&path);
    if let Some(ref v) = mode_opt {
        map.insert("mode".to_string(), v.clone());
    }
    if let Some(ref v) = loid_opt {
        map.insert("loid".to_string(), v.clone());
    }
    if let Some(ref v) = sn_opt {
        map.insert("serial_number".to_string(), v.clone());
    }
    if let Some(ref v) = mac_opt {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            map.insert("macaddr".to_string(), "__CLEARED__".to_string());
        } else {
            map.insert("macaddr".to_string(), trimmed.to_string());
        }
    }
    if let Some(ref v) = op_opt {
        map.insert("operator".to_string(), v.to_ascii_lowercase());
    }
    if let Some(ref v) = vid_opt {
        map.insert("vlan_id".to_string(), v.clone());
    }
    if let Err(e) = save_tsv_map(&path, &map) {
        return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
    }

    let mut applied_live = false;
    if is_live_openwrt_host(tx_state_dir) {
        let pkg = if Path::new("/etc/config/pon").exists() || !Path::new("/etc/config/zte_pon").exists() {
            "pon"
        } else {
            "zte_pon"
        };
        let existing = parse_uci_file(Path::new(&format!("/etc/config/{pkg}")));
        let sec = existing
            .first()
            .filter(|s| !s.name.starts_with('@') && is_valid_uci_section(&s.name))
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "main".to_string());
        let _ = run_uci_set_kv(&format!("{pkg}.{sec}"), "pon");

        if let Some(ref v) = mode_opt {
            if !v.is_empty() {
                if let Err(e) = run_uci_set_kv(&format!("{pkg}.{sec}.mode"), v) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
            }
        }
        if let Some(ref v) = loid_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.{sec}.loid"), v);
        }
        if let Some(ref v) = loid_pass_opt {
            if !v.is_empty() {
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.loid_password"), v);
            }
        }
        if let Some(ref v) = sn_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.{sec}.serial_number"), v);
        }
        if let Some(ref v) = mac_opt {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                let _ = run_uci_quiet(&["delete", &format!("{pkg}.{sec}.macaddr")]);
            } else {
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.macaddr"), trimmed);
            }
        }
        if let Some(ref v) = op_opt {
            if !v.is_empty() {
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.oam_operator"), &v.to_ascii_lowercase());
                let _ = run_uci_set_kv(&format!("{pkg}.{sec}.operator_id"), &v.to_ascii_uppercase());
            }
        }
        if let Some(ref v) = vendor_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.{sec}.vendor_id"), v);
        }
        if let Some(ref v) = equip_opt {
            let _ = run_uci_set_kv(&format!("{pkg}.{sec}.equipment_id"), v);
        }
        if let Err(e) = run_uci(&["commit", pkg]) {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        if mac_opt.is_some() {
            spawn_detached("/etc/init.d/zte-pon-mac", &["start"]);
        }
        if Path::new("/etc/init.d/zte-pond").exists() {
            spawn_detached("/etc/init.d/zte-pond", &["restart"]);
        } else if Path::new("/etc/init.d/zte-pon-mgr").exists() {
            spawn_detached("/etc/init.d/zte-pon-mgr", &["reload"]);
        }
        let _ = fs::remove_file(&path);
        applied_live = true;
    }

    let receipt = build_write_receipt(
        board,
        if applied_live {
            HwProgrammed::Unknown
        } else {
            HwProgrammed::Unknown
        },
        if applied_live {
            "PON parameters committed to UCI pon and zte-pond reload triggered"
        } else {
            "PON parameters staged for deterministic apply (OLT re-registration required)"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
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
        let mut dns_servers: Vec<String> = Vec::new();
        if let Some(dl) = sec.lists.get("dns") {
            for item in dl {
                for tok in item.split_ascii_whitespace() {
                    if !tok.is_empty() && !dns_servers.iter().any(|d| d == tok) {
                        dns_servers.push(tok.to_string());
                    }
                }
            }
        }
        if let Some(dopt) = sec.opt("dns") {
            for tok in dopt.split_ascii_whitespace() {
                if !tok.is_empty() && !dns_servers.iter().any(|d| d == tok) {
                    dns_servers.push(tok.to_string());
                }
            }
        }
        if dns_servers.is_empty() {
            if let Some(u) = ubus_st {
                dns_servers = u.dns_servers.clone();
            }
        }
        let dns_joined = dns_servers.join(" ");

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
        "restart" | "redial" | "stop" | "start" => {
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
            let mut applied_live = false;
            if live {
                match action.as_str() {
                    "stop" => spawn_detached("ifdown", &[&name]),
                    "start" => spawn_detached("ifup", &[&name]),
                    "restart" | "redial" => {
                        let iface_clone = name.clone();
                        let _ = thread::Builder::new()
                            .name("ferro-ifrestart".to_string())
                            .spawn(move || {
                                let _ = Command::new("ifdown").arg(&iface_clone).status();
                                let _ = Command::new("ifup").arg(&iface_clone).status();
                            });
                    }
                    _ => {}
                }
                applied_live = true;
            }
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                format!(
                    "interface '{name}' {action} {}",
                    if applied_live { "dispatched to netifd" } else { "staged" }
                ),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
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
            let mtu_opt = extract_json_u64_flex(body, "mtu");
            let metric_opt = extract_json_u64_flex(body, "metric");
            let weight_opt = extract_json_u64_flex(body, "weight");
            let vlan_id_opt = extract_json_u64_flex(body, "vlan_id");
            let auto_opt = extract_json_bool(body, "auto");
            let disabled_opt = extract_json_bool(body, "disabled");
            let peerdns_opt = extract_json_bool(body, "peerdns");
            let defaultroute_opt = extract_json_bool(body, "defaultroute");
            let dns_opt = extract_json_string_array(body, "dns");
            let zone_opt = extract_json_string(body, "zone");
            let ip6assign_opt = extract_json_str_flex(body, "ip6assign");
            let reqprefix_opt = extract_json_string(body, "reqprefix");
            let reqaddress_opt = extract_json_string(body, "reqaddress");
            let hostname_opt = extract_json_string(body, "hostname");
            let service_opt = extract_json_string(body, "service");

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
            if let Some(ref z) = zone_opt {
                if !z.is_empty() && !is_valid_uci_section(z) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid firewall zone name",
                        request_id,
                    );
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

                if let Some(m) = mtu_opt {
                    let _ = run_uci_set_kv(&format!("network.{name}.mtu"), &m.to_string());
                }
                if let Some(m) = metric_opt {
                    let _ = run_uci_set_kv(&format!("network.{name}.metric"), &m.to_string());
                }
                if let Some(wt) = weight_opt {
                    let _ = run_uci_set_kv(&format!("network.{name}.weight"), &wt.to_string());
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
                if let Some(v) = peerdns_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{name}.peerdns"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Some(v) = defaultroute_opt {
                    let _ = run_uci_set_kv(
                        &format!("network.{name}.defaultroute"),
                        if v { "1" } else { "0" },
                    );
                }
                if let Some(ref dns_list) = dns_opt {
                    let _ = run_uci_quiet(&["delete", &format!("network.{name}.dns")]);
                    for d in dns_list {
                        let _ = run_uci(&["add_list", &format!("network.{name}.dns={d}")]);
                    }
                }
                if let Err(e) = run_uci(&["commit", "network"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if let Some(ref z) = zone_opt {
                    let z_target = (!z.is_empty()).then_some(z.as_str());
                    let _ = apply_live_firewall_zone_binding(&name, z_target);
                }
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
            "action must be restart|redial|stop|start|save|create|delete|save_globals|save_device",
            request_id,
        ),
    }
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

pub fn handle_wan_iptv_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_iptv"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/iptv"));
    }
    let msd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-msd"));
    let omc_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte-iptv-omcproxy"));
    let persisted = load_tsv_map(&tx_state_dir.join("iptv_preset.tsv"));
    let sec = uci.first();

    let enabled = persisted
        .get("enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    let preset = persisted
        .get("preset")
        .cloned()
        .or_else(|| {
            sec.and_then(|s| s.opt("mode").or_else(|| s.opt("preset")).map(|v| v.to_string()))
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
                .first()
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("msd_enabled", false)))
                .unwrap_or(false)
        });
    let omcproxy_enabled = persisted
        .get("omcproxy_enabled")
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            omc_uci
                .first()
                .map(|s| s.opt_bool("enabled", false))
                .or_else(|| sec.map(|s| s.opt_bool("omcproxy_enabled", false)))
                .unwrap_or(false)
        });
    let br_mcast_snooping = read_sys_str(&resolve_in_sysroot(
        sysroot,
        "/sys/class/net/br-lan/bridge/multicast_snooping",
    ))
    .map(|v| v == "1")
    .unwrap_or(false);
    let l2_mcast_offload = enabled && (igmp_snooping || br_mcast_snooping);

    let receipt = build_read_receipt(
        board,
        !uci.is_empty() || !persisted.is_empty(),
        if l2_mcast_offload {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        "IPTV / L2 multicast hardware offload preset",
    );

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", enabled);
    w.kv_str("preset", &preset);
    w.kv_str("mode", &preset);
    w.key_arr("available_presets");
    w.val_str("ipoe_bridge");
    w.val_str("ipoe_route");
    w.val_str("ipoe_wan_only");
    w.end_arr();
    w.kv_u64("vlan_id", vlan_id);
    w.kv_u64("mcast_vlan", mcast_vlan);
    w.kv_bool("igmp_snooping", igmp_snooping);
    w.kv_bool("l2_mcast_offload", l2_mcast_offload);
    w.kv_bool("msd_enabled", msd_enabled);
    w.kv_bool("omcproxy_enabled", omcproxy_enabled);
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
        .or_else(|| extract_json_string(body, "mode"));
    let enabled_opt = extract_json_bool(body, "enabled");
    let vlan_opt = extract_json_u64_flex(body, "vlan_id");
    let mcast_opt = extract_json_u64_flex(body, "mcast_vlan");
    let igmp_opt = extract_json_bool(body, "igmp_snooping")
        .or_else(|| extract_json_bool(body, "bridge_igmp_snooping"));
    let msd_opt = extract_json_bool(body, "msd_enabled");
    let omc_opt = extract_json_bool(body, "omcproxy_enabled");

    if let Some(ref preset) = preset_opt {
        if !matches!(preset.as_str(), "ipoe_bridge" | "ipoe_route" | "ipoe_wan_only") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "preset must be ipoe_bridge|ipoe_route|ipoe_wan_only",
                request_id,
            );
        }
        map.insert("preset".to_string(), preset.clone());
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
            let _ = run_uci_set_kv(&format!("{pkg}.main.mode"), preset);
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
        if let Err(e) = run_uci(&["commit", pkg]) {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        if let Some(msd) = msd_opt {
            if Path::new("/etc/config/zte-iptv-msd").exists() {
                let _ = run_uci_set_kv("zte-iptv-msd.main.enabled", if msd { "1" } else { "0" });
                let _ = run_uci(&["commit", "zte-iptv-msd"]);
                spawn_detached("/etc/init.d/zte-iptv-msd", &["reload"]);
            }
        }
        if let Some(omc) = omc_opt {
            if Path::new("/etc/config/zte-iptv-omcproxy").exists() {
                let _ = run_uci_set_kv(
                    "zte-iptv-omcproxy.main.enabled",
                    if omc { "1" } else { "0" },
                );
                let _ = run_uci(&["commit", "zte-iptv-omcproxy"]);
                spawn_detached("/etc/init.d/zte-iptv-omcproxy", &["reload"]);
            }
        }
        spawn_detached("/etc/init.d/zte-iptv", &["reload"]);
        let _ = fs::remove_file(&path);
        applied_live = true;
    }

    let receipt = build_write_receipt(
        board,
        if enabled_opt == Some(true) || map.get("enabled").map(|v| v == "true").unwrap_or(false) {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        if applied_live {
            "IPTV multicast preset committed to UCI zte_iptv and service reloaded"
        } else {
            "IPTV multicast preset persisted"
        },
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    w.kv_str("preset", map.get("preset").map(|s| s.as_str()).unwrap_or("ipoe_bridge"));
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
// M5 Wireless (`/api/v2/wireless/*` — with real Issue #24 hostapd AP-ENABLED check!)
// ============================================================================

/// Probe real `hostapd` `AP-ENABLED` readiness for a wireless interface (Issue #24).
pub fn probe_hostapd_ap_enabled(sysroot: Option<&Path>, ifname: &str, disabled: bool) -> (bool, &'static str) {
    if disabled {
        return (false, "DISABLED");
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
    let ctrl_sock = resolve_in_sysroot(sysroot, &format!("/var/run/hostapd/{ifname}"));
    let oper = read_sys_str(&resolve_in_sysroot(
        sysroot,
        &format!("/sys/class/net/{ifname}/operstate"),
    ));
    if ctrl_sock.exists() && oper.as_deref() == Some("up") {
        return (true, "AP-ENABLED");
    }
    (false, "DEGRADED_NOT_ENABLED")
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

pub fn handle_wireless_radios_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-iface").collect();
    let live_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let wifi7_json = crate::live_hw::fetch_wifi7_status_json(sysroot);
    let mru_json = fetch_mru_status_json(sysroot);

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
            i.opt("device") == Some(r.name.as_str())
                || i.lists
                    .get("device")
                    .map(|l| l.iter().any(|d| d == &r.name))
                    .unwrap_or(false)
        });
        let ifname = matched_iface
            .and_then(|i| i.opt("ifname").map(|s| s.to_string()))
            .unwrap_or_else(|| format!("phy{idx}-ap0"));
        let live_band = live_bands.get(idx);
        let (mut ap_enabled, mut ready_state) = probe_hostapd_ap_enabled(sysroot, &ifname, disabled);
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
    let ifaces: Vec<(usize, &UciSection)> = uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "wifi-iface")
        .collect();
    let wifi7_json = crate::live_hw::fetch_wifi7_status_json(sysroot);
    let mru_json = fetch_mru_status_json(sysroot);
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "SSID list parsed from /etc/config/wireless (keys strictly redacted)",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("ssids");
    for (idx, (uci_idx, iface)) in ifaces.iter().enumerate() {
        let disabled = iface.opt_bool("disabled", false);
        let ifname = iface
            .opt("ifname")
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("phy{idx}-ap0"));
        let (ap_enabled, ready_state) = probe_hostapd_ap_enabled(sysroot, &ifname, disabled);
        let device_str = iface
            .opt("device")
            .map(|s| s.to_string())
            .or_else(|| iface.lists.get("device").map(|l| l.join(",")))
            .unwrap_or_else(|| "radio0".to_string());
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
        for (idx, sec) in uci.iter().enumerate() {
            if sec.stype != "wifi-iface" {
                continue;
            }
            let uci_ref = canonical_uci_ref(&uci, idx);
            if sec.name == req_name
                || uci_ref == req_name
                || sec.opt("ifname") == Some(req_name)
            {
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

fn apply_live_wireless_radios(body: &str) -> Result<bool, String> {
    let action = extract_json_string(body, "action").unwrap_or_default();
    if action == "set_mlo" {
        let en = extract_json_bool(body, "mlo")
            .or_else(|| extract_json_bool(body, "enabled"))
            .unwrap_or(false);
        spawn_detached("/usr/sbin/zte-wifi7", &["set-mlo", if en { "1" } else { "0" }]);
        return Ok(true);
    }
    if action == "reload" {
        spawn_full_wifi_restart();
        return Ok(true);
    }
    let radio = extract_json_string(body, "name")
        .or_else(|| extract_json_string(body, "device"))
        .unwrap_or_default();
    if radio.is_empty() {
        spawn_full_wifi_restart();
        return Ok(true);
    }
    if !is_valid_uci_section(&radio) {
        return Err("invalid radio section name".to_string());
    }
    if let Some(ch) = extract_json_str_flex(body, "channel") {
        if !ch.is_empty() && is_valid_uci_value(&ch) {
            run_uci_set_kv(&format!("wireless.{radio}.channel"), ch.trim())?;
        }
    }
    if let Some(ht) = extract_json_string(body, "htmode") {
        if !ht.is_empty() && is_valid_uci_section(&ht) {
            run_uci_set_kv(&format!("wireless.{radio}.htmode"), &ht)?;
        }
    }
    if let Some(pwr) = extract_json_str_flex(body, "txpower") {
        let t = pwr.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("auto") {
            let _ = run_uci_quiet(&["delete", &format!("wireless.{radio}.txpower")]);
        } else if t.bytes().all(|b| b.is_ascii_digit()) {
            run_uci_set_kv(&format!("wireless.{radio}.txpower"), t)?;
        }
    }
    if let Some(country) = extract_json_string(body, "country") {
        let c = country.trim().to_ascii_uppercase();
        if c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()) {
            run_uci_set_kv(&format!("wireless.{radio}.country"), &c)?;
        }
    }
    let disabled_opt = extract_json_bool(body, "disabled")
        .or_else(|| extract_json_bool(body, "enabled").map(|en| !en));
    if let Some(dis) = disabled_opt {
        run_uci_set_kv(
            &format!("wireless.{radio}.disabled"),
            if dis { "1" } else { "0" },
        )?;
    }
    run_uci(&["commit", "wireless"])?;
    spawn_full_wifi_restart();
    Ok(true)
}

fn apply_live_wireless_ssids(body: &str, action: &str) -> Result<bool, String> {
    if action == "set_mlo" {
        let en = extract_json_bool(body, "mlo")
            .or_else(|| extract_json_bool(body, "enabled"))
            .unwrap_or(false);
        spawn_detached("/usr/sbin/zte-wifi7", &["set-mlo", if en { "1" } else { "0" }]);
        return Ok(true);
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
    let enc_opt = extract_json_string(body, "encryption");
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
        run_uci_set_kv(&format!("wireless.{sec_ref}.encryption"), "sae-mixed")?;
    }
    if let Some(key) = extract_json_string(body, "key") {
        if !key.is_empty() && is_valid_uci_value(&key) && enc_opt.as_deref() != Some("none") {
            run_uci_set_kv(&format!("wireless.{sec_ref}.key"), &key)?;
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
    if let Some(dis) = extract_json_bool(body, "disabled") {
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
    if let Some(mld) = extract_json_string(body, "mld") {
        let t = mld.trim();
        if t.is_empty() {
            let _ = run_uci_quiet(&["delete", &format!("wireless.{sec_ref}.mld")]);
        } else if is_valid_netdev_name(t) {
            run_uci_set_kv(&format!("wireless.{sec_ref}.mld"), t)?;
        }
    }

    run_uci(&["commit", "wireless"])?;
    spawn_full_wifi_restart();
    Ok(true)
}

fn apply_live_wireless_roaming(body: &str) -> Result<bool, String> {
    let en_opt = extract_json_bool(body, "enabled");
    let r_opt = extract_json_bool(body, "ieee80211r");
    let k_opt = extract_json_bool(body, "ieee80211k");
    let v_opt = extract_json_bool(body, "ieee80211v");
    let rssi_opt = extract_json_i64_flex(body, "roam_rssi_threshold");
    let prof_opt = extract_json_string(body, "profile");

    let _ = run_uci_set_kv("zte_roam.global", "roam");
    if let Some(v) = en_opt {
        let _ = run_uci_set_kv("zte_roam.global.enabled", if v { "1" } else { "0" });
    }
    if let Some(v) = r_opt {
        let _ = run_uci_set_kv("zte_roam.global.ieee80211r", if v { "1" } else { "0" });
    }
    if let Some(v) = k_opt {
        let _ = run_uci_set_kv("zte_roam.global.ieee80211k", if v { "1" } else { "0" });
    }
    if let Some(v) = v_opt {
        let _ = run_uci_set_kv("zte_roam.global.ieee80211v", if v { "1" } else { "0" });
    }
    if let Some(rssi) = rssi_opt {
        let clamped = rssi.clamp(-95, -40);
        let _ = run_uci_set_kv("zte_roam.global.roam_rssi_threshold", &clamped.to_string());
    }
    if let Some(ref p) = prof_opt {
        if is_valid_uci_section(p) {
            let _ = run_uci_set_kv("zte_roam.global.profile", p);
        }
    }
    run_uci(&["commit", "zte_roam"])?;

    if Path::new("/etc/config/zte_mesh").exists() {
        if let Some(v) = r_opt {
            let _ = run_uci_set_kv("zte_mesh.global.ieee80211r", if v { "1" } else { "0" });
        }
        if let Some(v) = k_opt {
            let _ = run_uci_set_kv("zte_mesh.global.ieee80211k", if v { "1" } else { "0" });
        }
        if let Some(v) = v_opt {
            let _ = run_uci_set_kv("zte_mesh.global.ieee80211v", if v { "1" } else { "0" });
        }
        if let Some(rssi) = rssi_opt {
            let clamped = rssi.clamp(-95, -40);
            let _ = run_uci_set_kv("zte_mesh.global.rssi_steer_threshold", &clamped.to_string());
        }
        let _ = run_uci(&["commit", "zte_mesh"]);
        spawn_detached("/etc/init.d/zte-meshd", &["reload"]);
    }

    if r_opt.is_some() || k_opt.is_some() || v_opt.is_some() {
        let w_uci = parse_uci_file(Path::new("/etc/config/wireless"));
        let mut w_changed = false;
        for (idx, sec) in w_uci.iter().enumerate() {
            if sec.stype != "wifi-iface" || sec.opt("mode").unwrap_or("ap") != "ap" {
                continue;
            }
            let uref = canonical_uci_ref(&w_uci, idx);
            if let Some(v) = r_opt {
                let _ = run_uci_set_kv(
                    &format!("wireless.{uref}.ieee80211r"),
                    if v { "1" } else { "0" },
                );
                w_changed = true;
            }
            if let Some(v) = k_opt {
                let _ = run_uci_set_kv(
                    &format!("wireless.{uref}.ieee80211k"),
                    if v { "1" } else { "0" },
                );
                w_changed = true;
            }
            if let Some(v) = v_opt {
                let _ = run_uci_set_kv(
                    &format!("wireless.{uref}.ieee80211v"),
                    if v { "1" } else { "0" },
                );
                w_changed = true;
            }
        }
        if w_changed {
            let _ = run_uci(&["commit", "wireless"]);
            spawn_full_wifi_restart();
        }
    }

    if Path::new("/etc/init.d/usteer").exists() {
        spawn_detached("/etc/init.d/usteer", &["reload"]);
    }
    Ok(true)
}

const MESH_SYNC_UBUS_ARGS: &[&str] = &["call", "zte.mesh", "sync_all"];

fn apply_live_wireless_mesh(body: &str, action: &str) -> Result<bool, String> {
    if action == "scan" {
        if Path::new("/etc/init.d/zte-meshd").exists() {
            spawn_detached("/etc/init.d/zte-meshd", &["reload"]);
        }
        spawn_detached("ubus", &["call", "zte.mesh", "scan"]);
        return Ok(true);
    }
    if action == "sync" {
        if Path::new("/etc/init.d/zte-meshd").exists() {
            spawn_detached("/etc/init.d/zte-meshd", &["reload"]);
        }
        // Issue #24: explicitly trigger `ubus call zte.mesh sync_all` so saving & syncing
        // actually dispatches config across controller + mesh agents.
        spawn_detached("ubus", MESH_SYNC_UBUS_ARGS);
        return Ok(true);
    }
    let _ = run_uci_set_kv("zte_mesh.global", "mesh");
    let enabled_opt = extract_json_bool(body, "enabled");
    if let Some(en) = enabled_opt {
        let _ = run_uci_set_kv("zte_mesh.global.enabled", if en { "1" } else { "0" });
    }
    if let Some(role) = extract_json_string(body, "role") {
        if matches!(role.as_str(), "auto" | "controller" | "agent") {
            let _ = run_uci_set_kv("zte_mesh.global.role", &role);
        }
    }
    if let Some(bh) = extract_json_string(body, "backhaul")
        .or_else(|| extract_json_string(body, "backhaul_mode"))
    {
        if matches!(bh.as_str(), "auto" | "ethernet" | "wireless" | "wired") {
            let _ = run_uci_set_kv("zte_mesh.global.backhaul_mode", &bh);
            let _ = run_uci_set_kv("zte_mesh.global.backhaul", &bh);
        }
    }
    run_uci(&["commit", "zte_mesh"])?;
    if Path::new("/etc/init.d/zte-meshd").exists() {
        spawn_detached("/etc/init.d/zte-meshd", &["reload"]);
    }
    if enabled_opt == Some(true) || extract_json_bool(body, "sync_all") == Some(true) {
        let _ = thread::Builder::new()
            .name("ferro-mesh-sync".to_string())
            .spawn(|| {
                thread::sleep(std::time::Duration::from_millis(600));
                let _ = crate::live_hw::run_cmd_capture_timeout("ubus", MESH_SYNC_UBUS_ARGS, 5000);
            });
    }
    Ok(true)
}

pub fn handle_wireless_state_post(
    domain: &str,
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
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
        "channel",
        "htmode",
        "txpower",
        "country",
        "ssid",
        "encryption",
        "mld",
        "mode",
        "network",
        "role",
        "backhaul",
        "roam_rssi_threshold",
        "action",
    ] {
        if let Some(v) = extract_json_str_flex(body, key) {
            if is_valid_uci_value(&v) {
                map.insert(key.to_string(), v);
            }
        }
    }
    for key in [
        "disabled",
        "enabled",
        "mlo",
        "hidden",
        "isolate",
        "guest",
        "ieee80211r",
        "ieee80211k",
        "ieee80211v",
    ] {
        if let Some(v) = extract_json_bool(body, key) {
            map.insert(
                key.to_string(),
                if v { "true" } else { "false" }.to_string(),
            );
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
            "mesh" => apply_live_wireless_mesh(body, &action),
            _ => Ok(false),
        };
        match res {
            Ok(applied) => applied_live = applied,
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
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wireless_mesh_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_mesh"));
    let sec = uci.first();
    let backhaul = sec
        .and_then(|s| s.opt("backhaul_mode").or_else(|| s.opt("backhaul")))
        .unwrap_or("auto");
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "EasyMesh / Wi-Fi Mesh topology state",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", sec.map(|s| s.opt_bool("enabled", false)).unwrap_or(false));
    w.kv_str("role", sec.and_then(|s| s.opt("role")).unwrap_or("controller"));
    w.kv_str("backhaul", backhaul);
    w.key_arr("nodes");
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wireless_roaming_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_roam"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/usteer"));
    }
    let sec = uci.first();
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "802.11k/v/r roaming & steering configuration",
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", sec.map(|s| s.opt_bool("enabled", true)).unwrap_or(false));
    w.kv_bool("ieee80211r", sec.map(|s| s.opt_bool("ieee80211r", true)).unwrap_or(true));
    w.kv_bool("ieee80211k", sec.map(|s| s.opt_bool("ieee80211k", true)).unwrap_or(true));
    w.kv_bool("ieee80211v", sec.map(|s| s.opt_bool("ieee80211v", true)).unwrap_or(true));
    w.kv_str(
        "roam_rssi_threshold",
        sec.and_then(|s| s.opt("roam_rssi_threshold")).unwrap_or("-72"),
    );
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wireless_spectrum(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let receipt = build_read_receipt(
        board,
        !radios.is_empty(),
        HwProgrammed::NotApplicable,
        "radio spectrum channel allocation snapshot",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("channels");
    for r in &radios {
        w.begin_obj();
        w.kv_str("radio", &r.name);
        w.kv_str("band", r.opt("band").unwrap_or("2g"));
        w.kv_str("channel", r.opt("channel").unwrap_or("auto"));
        w.kv_str("htmode", r.opt("htmode").unwrap_or("EHT80"));
        w.kv_null("noise_dbm");
        w.kv_null("busy_pct");
        w.end_obj();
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

        // Mark 5018 ignored via POST /api/v2/traffic/apps/override
        let ov_ign = handle_traffic_apps_override(
            &make_req("{\"app_id\":\"5018\",\"action\":\"ignore\",\"reason\":\"iot_false_positive\"}"),
            &tx,
            &board,
            false,
            "ov-1",
        );
        assert_eq!(ov_ign.status, 200, "{}", resp_body(&ov_ign));
        assert!(resp_body(&ov_ign).contains("\"ignored\":true"));

        // GET /api/v2/traffic/apps must annotate 5018 as ignored, surface ignored_apps, and merge UCI rules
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
}
