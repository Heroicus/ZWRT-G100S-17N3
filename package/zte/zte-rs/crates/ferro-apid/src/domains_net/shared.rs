// SPDX-License-Identifier: GPL-2.0-only
//! Shared cross-domain primitives for `domains_net`:
//! UCI parsing, TSV persistence, 5D receipt builders, input guards,
//! JSON body scanners, `uci` process helpers, conntrack parser, and FNV-1a.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use zte_sqm_ctl::parse::parse_mac_str;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;
use zwrt_txcfg::write_file_atomic;

use crate::infra::sys::chmod_0600_quiet;
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub use crate::infra::uci::{parse_uci_file, parse_uci_str, UciSection};
pub(crate) use crate::infra::json::{
    extract_json_i64_flex, extract_json_u64_flex, find_json_array_body, find_json_object_body,
    split_json_array_objects,
};
pub(crate) use crate::infra::sys::{
    is_live_openwrt_host, run_uci, run_uci_quiet, run_uci_set_kv, spawn_detached,
};
pub(crate) use crate::infra::uci::canonical_uci_ref;
pub(super) use crate::infra::json::{
    extract_json_str_flex_uci as extract_json_str_flex, extract_json_string_array,
    json_key_is_explicit_clear, split_json_object_entries,
};
pub(super) use crate::infra::sys::read_sys_str;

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
    chmod_0600_quiet(path);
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
    chmod_0600_quiet(path);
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

// ============================================================================
// Domain-specific input guards
// ============================================================================

pub(super) fn is_valid_uci_section(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn is_valid_netdev_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
}

pub(crate) fn is_valid_uci_value(s: &str) -> bool {
    s.len() <= 256 && !s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
}

pub(super) fn is_valid_mac_or_empty(s: &str) -> bool {
    s.is_empty() || parse_mac_str(s).is_some()
}

pub(super) struct ConnRow {
    pub(super) proto: String,
    pub(super) state: String,
    pub(super) src: String,
    pub(super) dst: String,
    pub(super) reply_src: String,
    pub(super) reply_dst: String,
    pub(super) sport: String,
    pub(super) dport: String,
    pub(super) hw_offload: bool,
    pub(super) sw_offload: bool,
    pub(super) packets: u64,
    pub(super) bytes: u64,
}

const MAX_CONNTRACK_SCAN_LINES: usize = 65_536;

pub(super) fn parse_conntrack_rows(sysroot: Option<&Path>, limit: usize) -> (Vec<ConnRow>, bool, bool) {
    parse_conntrack_rows_filtered(sysroot, limit, None)
}

pub(super) fn parse_conntrack_rows_filtered(
    sysroot: Option<&Path>,
    limit: usize,
    ip_filter: Option<&str>,
) -> (Vec<ConnRow>, bool, bool) {
    let ct_path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
    let Ok(file) = fs::File::open(&ct_path) else {
        return (Vec::new(), false, false);
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut rows = Vec::new();
    let mut complete = true;
    let mut scanned = 0usize;
    let filter = ip_filter.map(str::trim).filter(|s| !s.is_empty());

    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            complete = false;
            break;
        };
        if n == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if scanned >= MAX_CONNTRACK_SCAN_LINES {
            complete = false;
            break;
        }
        scanned += 1;

        let mut proto = "unknown".to_string();
        let mut state = String::new();
        let mut src = String::new();
        let mut dst = String::new();
        let mut reply_src = String::new();
        let mut reply_dst = String::new();
        let mut sport = String::new();
        let mut dport = String::new();
        let mut packets = 0u64;
        let mut bytes = 0u64;
        let mut in_reply = false;
        let hw_offload = t.contains("[HW_OFFLOAD]");
        let sw_offload = t.contains("[OFFLOAD]") && !hw_offload;

        let toks: Vec<&str> = t.split_ascii_whitespace().collect();
        if toks.len() >= 3 {
            proto = toks[2].to_string();
        }
        for tok in &toks {
            if let Some(v) = tok.strip_prefix("src=") {
                if src.is_empty() {
                    src = v.to_string();
                } else if !in_reply {
                    in_reply = true;
                    reply_src = v.to_string();
                }
            } else if let Some(v) = tok.strip_prefix("dst=") {
                if !in_reply && dst.is_empty() {
                    dst = v.to_string();
                } else if in_reply && reply_dst.is_empty() {
                    reply_dst = v.to_string();
                }
            } else if let Some(v) = tok.strip_prefix("sport=") {
                if !in_reply && sport.is_empty() {
                    sport = v.to_string();
                }
            } else if let Some(v) = tok.strip_prefix("dport=") {
                if !in_reply && dport.is_empty() {
                    dport = v.to_string();
                }
            } else if let Some(v) = tok.strip_prefix("packets=") {
                packets = packets.saturating_add(v.parse::<u64>().unwrap_or(0));
            } else if let Some(v) = tok.strip_prefix("bytes=") {
                bytes = bytes.saturating_add(v.parse::<u64>().unwrap_or(0));
            } else if state.is_empty()
                && matches!(
                    *tok,
                    "ESTABLISHED"
                        | "SYN_SENT"
                        | "SYN_SENT2"
                        | "SYN_RECV"
                        | "TIME_WAIT"
                        | "CLOSE_WAIT"
                        | "FIN_WAIT"
                        | "LAST_ACK"
                        | "CLOSE"
                )
            {
                state = (*tok).to_string();
            }
        }
        if let Some(needle) = filter {
            if src != needle && dst != needle && reply_src != needle && reply_dst != needle {
                continue;
            }
        }
        if rows.len() >= limit {
            complete = false;
            break;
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
            reply_src,
            reply_dst,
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

pub(super) fn fnv1a_64_hex(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

#[cfg(test)]
pub(super) mod test_support {
    use std::collections::BTreeMap as StdBTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::http::{HttpRequest, HttpResponse};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    pub(in crate::domains_net) fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("fa4_dnet_{tag}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    pub(in crate::domains_net) fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/test".to_string(),
            path: "/test".to_string(),
            query: String::new(),
            headers: StdBTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    pub(in crate::domains_net) fn resp_body(r: &HttpResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conntrack_sums_both_directions_captures_reply_dnat_and_tcp_states() {
        let dir = test_support::temp_dir("ct_sum");
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::write(
            dir.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 59 LAST_ACK src=192.168.10.20 dst=203.0.113.5 sport=51000 dport=443 packets=5 bytes=2000 src=10.0.0.8 dst=203.0.113.2 sport=443 dport=51000 packets=20 bytes=80000 [ASSURED] [HW_OFFLOAD]\n\
             ipv4 2 tcp 6 30 SYN_SENT2 src=192.168.10.21 dst=1.1.1.1 sport=51001 dport=80 packets=1 bytes=60 src=1.1.1.1 dst=192.168.10.21 sport=80 dport=51001 packets=2 bytes=120\n\
             ipv4 2 tcp 6 10 CLOSE src=192.168.10.22 dst=8.8.8.8 sport=51002 dport=53 packets=3 bytes=300 src=8.8.8.8 dst=192.168.10.22 sport=53 dport=51002 packets=4 bytes=400\n",
        )
        .unwrap();

        let (all, complete, present) = parse_conntrack_rows(Some(&dir), 10);
        assert!(present);
        assert!(complete);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].state, "LAST_ACK");
        assert_eq!(all[0].packets, 25);
        assert_eq!(all[0].bytes, 82_000);
        assert_eq!(all[0].reply_src, "10.0.0.8");
        assert_eq!(all[0].reply_dst, "203.0.113.2");
        assert_eq!(all[1].state, "SYN_SENT2");
        assert_eq!(all[2].state, "CLOSE");

        let (dnat, _, _) = parse_conntrack_rows_filtered(Some(&dir), 10, Some("10.0.0.8"));
        assert_eq!(dnat.len(), 1);
        assert_eq!(dnat[0].src, "192.168.10.20");

        let (trunc, complete_trunc, present_trunc) = parse_conntrack_rows_filtered(Some(&dir), 2, None);
        assert!(present_trunc);
        assert!(!complete_trunc);
        assert_eq!(trunc.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
