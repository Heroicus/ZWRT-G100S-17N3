// SPDX-License-Identifier: GPL-2.0-only
//! Unified truth snapshot layer, shared TTL sampling cache, honest three-board
//! capability matrix, and strict `hw=0` anti-fake-green-light verification.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::receipt::{DimStatus, EvidenceLevel, ExecutionStage, Freshness, Receipt5D, SupportLevel};

pub const DEFAULT_SNAPSHOT_TTL_MS: u64 = 2000;
pub const DEFAULT_CONNTRACK_SCAN_CAP: usize = 65_536;
pub const MAX_HW_RATE_SLOTS: u32 = 32;

/// Honest hardware capability truth for one ZX279133 board.
#[derive(Clone, Debug, PartialEq)]
pub struct BoardCapabilities {
    pub board_id: String,
    pub model: String,
    pub compat_version: String,
    pub board_maturity: SupportLevel,
    pub non_cma_ram_mib: f64,
    pub tcf_pool_mib: u32,
    pub cpu_opp_max_mhz: u32,
    pub hw_rate_slots_max: u32,
    pub slot_33_policy: &'static str,
    pub usb_wan_d22: SupportLevel,
    pub usb_wan_d22_reason: &'static str,
    pub fttr_uni56: SupportLevel,
    pub fttr_vlan_aware_tx: bool,
    pub fttr_live_onu_verified: bool,
    pub nand_read_only_guard: bool,
}

impl BoardCapabilities {
    /// Detect board capabilities from `/proc/device-tree/compatible` (or `sysroot`).
    pub fn detect(sysroot: Option<&Path>) -> Self {
        let dt_path = resolve_in_sysroot(sysroot, "/proc/device-tree/compatible");
        let compat_text = fs::read(&dt_path)
            .ok()
            .map(|b| {
                b.split(|&c| c == 0 || c == b'\n')
                    .filter_map(|s| std::str::from_utf8(s).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        for entry in &compat_text {
            match entry.as_str() {
                "zte,g100s-17n3" | "zte,zxen-g100s-17n3" => return Self::g100s_17n3(),
                "zte,g100p-17n3-256m" | "zte,zxen-g100p-17n3-256m" => {
                    return Self::g100p_17n3_256m();
                }
                "zte,g100p-17n6" | "zte,zxen-g100p-17n6" => return Self::g100p_17n6(),
                _ => {}
            }
        }
        Self::unknown_board()
    }

    pub fn g100s_17n3() -> Self {
        Self {
            board_id: "zte,g100s-17n3".to_string(),
            model: "ZTE ZXEN G100S-17N3".to_string(),
            compat_version: "2.0".to_string(),
            board_maturity: SupportLevel::Supported,
            non_cma_ram_mib: 389.44,
            tcf_pool_mib: 18,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_reason: "smac0_occupied_by_lan5",
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            nand_read_only_guard: false,
        }
    }

    pub fn g100p_17n3_256m() -> Self {
        Self {
            board_id: "zte,g100p-17n3-256m".to_string(),
            model: "ZTE ZXEN G100P-17N3 (256 MiB NAND)".to_string(),
            compat_version: "1.0".to_string(),
            board_maturity: SupportLevel::Supported,
            non_cma_ram_mib: 407.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_reason: "smac0_occupied_by_lan5",
            fttr_uni56: SupportLevel::Experimental,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            nand_read_only_guard: true,
        }
    }

    pub fn g100p_17n6() -> Self {
        Self {
            board_id: "zte,g100p-17n6".to_string(),
            model: "ZTE ZXEN G100P-17N6".to_string(),
            compat_version: "2.0".to_string(),
            board_maturity: SupportLevel::Experimental,
            non_cma_ram_mib: 407.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_reason: "smac0_occupied_by_lan5",
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            nand_read_only_guard: false,
        }
    }

    pub fn unknown_board() -> Self {
        Self {
            board_id: "unknown".to_string(),
            model: "Unknown ZX279133 Board".to_string(),
            compat_version: "unknown".to_string(),
            board_maturity: SupportLevel::Experimental,
            non_cma_ram_mib: 389.44,
            tcf_pool_mib: 0,
            cpu_opp_max_mhz: 1200,
            hw_rate_slots_max: MAX_HW_RATE_SLOTS,
            slot_33_policy: "reject_default",
            usb_wan_d22: SupportLevel::Unsupported,
            usb_wan_d22_reason: "unverified_board_dtb",
            fttr_uni56: SupportLevel::Unsupported,
            fttr_vlan_aware_tx: false,
            fttr_live_onu_verified: false,
            nand_read_only_guard: false,
        }
    }

    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("board_id", &self.board_id);
        w.kv_str("model", &self.model);
        w.kv_str("compat_version", &self.compat_version);
        w.kv_str("board_maturity", self.board_maturity.as_str());
        w.kv_f64("non_cma_ram_mib", self.non_cma_ram_mib, 2);
        w.kv_u64("tcf_pool_mib", self.tcf_pool_mib as u64);
        w.kv_u64("cpu_opp_max_mhz", self.cpu_opp_max_mhz as u64);
        w.kv_u64("hw_rate_slots_max", self.hw_rate_slots_max as u64);
        w.kv_str("slot_33_policy", self.slot_33_policy);
        w.key_obj("usb_wan_d22");
        w.kv_str("support", self.usb_wan_d22.as_str());
        w.kv_str("reason", self.usb_wan_d22_reason);
        w.end_obj();
        w.key_obj("fttr_uni56");
        w.kv_str("support", self.fttr_uni56.as_str());
        w.kv_bool("vlan_aware_tx", self.fttr_vlan_aware_tx);
        w.kv_bool("live_onu_verified", self.fttr_live_onu_verified);
        w.end_obj();
        w.kv_bool("nand_read_only_guard", self.nand_read_only_guard);
        w.end_obj();
    }
}

/// Bounded `/proc/net/nf_conntrack` scan strictly separating `[HW_OFFLOAD]` and `[OFFLOAD]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConntrackScan {
    pub complete: bool,
    pub total: u32,
    pub hw_offload: u32,
    pub sw_offload: u32,
}

/// Scan `nf_conntrack` up to `max_entries` lines. Truncated or unreadable tables
/// return `complete = false` so callers report `Unknown` instead of bogus ratios.
pub fn scan_conntrack_bounded<R: BufRead>(mut reader: R, max_entries: usize) -> ConntrackScan {
    let mut line = String::new();
    let mut total: u32 = 0;
    let mut hw: u32 = 0;
    let mut sw: u32 = 0;
    let mut count: usize = 0;

    loop {
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return ConntrackScan::default(),
        };
        if n > 4096 {
            return ConntrackScan::default();
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        count += 1;
        if count > max_entries {
            return ConntrackScan::default();
        }
        total = total.saturating_add(1);
        let has_hw = trimmed.contains("[HW_OFFLOAD]");
        let has_offload = trimmed.contains("[OFFLOAD]");
        if has_hw {
            hw = hw.saturating_add(1);
        } else if has_offload {
            sw = sw.saturating_add(1);
        }
    }

    ConntrackScan {
        complete: true,
        total,
        hw_offload: hw,
        sw_offload: sw,
    }
}

/// Unified single-source-of-truth overview snapshot.
#[derive(Clone, Debug)]
pub struct TruthSnapshot {
    pub sample_seq: u64,
    pub sampled_at_ms: u64,
    pub ts_sec: u64,
    pub ttl_ms: u64,
    pub board: BoardCapabilities,
    pub mem_total_kb: Option<u64>,
    pub mem_avail_kb: Option<u64>,
    pub zram_used_kb: Option<u64>,
    pub zcam_ready: Option<bool>,
    pub zcam_used: Option<u32>,
    pub zcam_capacity: u32,
    pub conntrack: ConntrackScan,
    pub hw_offload_pct: Option<f64>,
    pub sw_offload_pct: Option<f64>,
    /// Always `None` (`Unknown`) until hardware byte conservation contract is verified.
    pub byte_offload_pct: Option<f64>,
    pub evidence_state: EvidenceLevel,
    pub offload_receipt: Receipt5D,
}

impl TruthSnapshot {
    /// Collect ONE fresh truth snapshot from `sysroot` (or live `/`).
    pub fn collect(
        sysroot: Option<&Path>,
        sample_seq: u64,
        ttl_ms: u64,
        conntrack_cap: usize,
    ) -> Self {
        let sampled_at_ms = monotonic_ms();
        let ts_sec = realtime_sec();
        let board = BoardCapabilities::detect(sysroot);

        let (mem_total_kb, mem_avail_kb) = read_meminfo(sysroot);
        let zram_used_kb = read_zram_used_kb(sysroot);
        let (zcam_ready, zcam_used, zcam_capacity) = read_offload_summary(sysroot);

        let ct_path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
        let conntrack = match fs::File::open(&ct_path) {
            Ok(f) => scan_conntrack_bounded(BufReader::new(f), conntrack_cap),
            Err(_) => ConntrackScan::default(),
        };

        let (hw_offload_pct, sw_offload_pct) = if conntrack.complete && conntrack.total > 0 {
            let total = conntrack.total as f64;
            let hw = (conntrack.hw_offload.min(conntrack.total) as f64) * 100.0 / total;
            let sw = (conntrack.sw_offload.min(conntrack.total) as f64) * 100.0 / total;
            (Some(hw), Some(sw))
        } else {
            (None, None)
        };

        // Strict `hw=0` anti-fake-green-light receipt evaluation
        let (evidence_state, offload_receipt) = if !conntrack.complete {
            (
                EvidenceLevel::Unknown,
                Receipt5D {
                    config_saved: DimStatus::Ok,
                    runtime_applied: DimStatus::Ok,
                    hw_programmed: if zcam_ready == Some(true) {
                        DimStatus::Ok
                    } else {
                        DimStatus::Unknown
                    },
                    evidence_verified: DimStatus::Unknown,
                    rollback_ready: DimStatus::Ok,
                    stage: ExecutionStage::Programmed,
                    evidence: EvidenceLevel::Unknown,
                    freshness: Freshness::Missing,
                    support: board.board_maturity,
                    summary: "conntrack scan unavailable or truncated; offload ratio is Unknown"
                        .to_string(),
                },
            )
        } else if conntrack.total == 0 {
            (
                EvidenceLevel::Unknown,
                Receipt5D {
                    config_saved: DimStatus::Ok,
                    runtime_applied: DimStatus::Ok,
                    hw_programmed: if zcam_ready == Some(true) {
                        DimStatus::Ok
                    } else {
                        DimStatus::Unknown
                    },
                    evidence_verified: DimStatus::Unknown,
                    rollback_ready: DimStatus::Ok,
                    stage: ExecutionStage::Programmed,
                    evidence: EvidenceLevel::Unknown,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    summary: "no active tracked connections; hardware offload ratio is Unknown"
                        .to_string(),
                },
            )
        } else if conntrack.hw_offload == 0 {
            // Active connections exist, including possibly software [OFFLOAD],
            // but hardware [HW_OFFLOAD] is strictly 0. NEVER fabricate 100% or green.
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: DimStatus::Ok,
                    runtime_applied: DimStatus::Ok,
                    hw_programmed: DimStatus::Degraded,
                    evidence_verified: DimStatus::Degraded,
                    rollback_ready: DimStatus::Ok,
                    stage: ExecutionStage::Observed,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    summary: format!(
                        "hw_offload=0 across {} active flows (sw_offload={}); hardware path not active",
                        conntrack.total, conntrack.sw_offload
                    ),
                },
            )
        } else {
            let zcam_ok = zcam_ready == Some(true);
            (
                EvidenceLevel::Direct,
                Receipt5D {
                    config_saved: DimStatus::Ok,
                    runtime_applied: DimStatus::Ok,
                    hw_programmed: if zcam_ok {
                        DimStatus::Ok
                    } else {
                        DimStatus::Correlated
                    },
                    evidence_verified: DimStatus::Ok,
                    rollback_ready: DimStatus::Ok,
                    stage: ExecutionStage::Observed,
                    evidence: EvidenceLevel::Direct,
                    freshness: Freshness::Fresh,
                    support: board.board_maturity,
                    summary: format!(
                        "direct conntrack [HW_OFFLOAD] {}/{} flows (sw_offload={})",
                        conntrack.hw_offload, conntrack.total, conntrack.sw_offload
                    ),
                },
            )
        };

        Self {
            sample_seq,
            sampled_at_ms,
            ts_sec,
            ttl_ms,
            board,
            mem_total_kb,
            mem_avail_kb,
            zram_used_kb,
            zcam_ready,
            zcam_used,
            zcam_capacity,
            conntrack,
            hw_offload_pct,
            sw_offload_pct,
            byte_offload_pct: None,
            evidence_state,
            offload_receipt,
        }
    }

    pub fn to_json(&self, cache_hits: u64, now_ms: u64) -> String {
        let age_ms = now_ms.saturating_sub(self.sampled_at_ms);
        let freshness = if !self.conntrack.complete && self.mem_avail_kb.is_none() {
            Freshness::Missing
        } else if age_ms > self.ttl_ms {
            Freshness::Stale
        } else {
            Freshness::Fresh
        };

        let mut w = JsonWriter::with_capacity(1536);
        w.begin_obj();
        w.kv_u64("sample_seq", self.sample_seq);
        w.kv_u64("sampled_at_ms", self.sampled_at_ms);
        w.kv_u64("ts_sec", self.ts_sec);
        w.kv_u64("ttl_ms", self.ttl_ms);
        w.kv_u64("age_ms", age_ms);
        w.kv_u64("shared_cache_hits", cache_hits);
        w.kv_str("freshness", freshness.as_str());
        w.kv_str("evidence_state", self.evidence_state.as_str());
        w.key("board");
        self.board.write_json(&mut w);

        w.key_obj("memory");
        match self.mem_total_kb {
            Some(v) => w.kv_u64("total_kb", v),
            None => w.kv_null("total_kb"),
        }
        match self.mem_avail_kb {
            Some(v) => w.kv_u64("available_kb", v),
            None => w.kv_null("available_kb"),
        }
        match self.zram_used_kb {
            Some(v) => w.kv_u64("zram_used_kb", v),
            None => w.kv_null("zram_used_kb"),
        }
        w.end_obj();

        w.key_obj("npu");
        match self.zcam_ready {
            Some(v) => w.kv_bool("zcam_ready", v),
            None => w.kv_null("zcam_ready"),
        }
        match self.zcam_used {
            Some(v) => w.kv_u64("zcam_used", v as u64),
            None => w.kv_null("zcam_used"),
        }
        w.kv_u64("zcam_capacity", self.zcam_capacity as u64);
        w.kv_bool("conntrack_complete", self.conntrack.complete);
        if self.conntrack.complete {
            w.kv_u64("ct_total", self.conntrack.total as u64);
            w.kv_u64("ct_hw_offload", self.conntrack.hw_offload as u64);
            w.kv_u64("ct_sw_offload", self.conntrack.sw_offload as u64);
        } else {
            w.kv_null("ct_total");
            w.kv_null("ct_hw_offload");
            w.kv_null("ct_sw_offload");
        }
        match self.hw_offload_pct {
            Some(v) => w.kv_f64("hw_offload_pct", v, 2),
            None => w.kv_null("hw_offload_pct"),
        }
        match self.sw_offload_pct {
            Some(v) => w.kv_f64("sw_offload_pct", v, 2),
            None => w.kv_null("sw_offload_pct"),
        }
        // Hardware byte offload percentage is strictly Unknown in 4.0 initial release.
        match self.byte_offload_pct {
            Some(v) => w.kv_f64("byte_offload_pct", v, 2),
            None => w.kv_null("byte_offload_pct"),
        }
        w.kv_str("byte_offload_evidence", EvidenceLevel::Unknown.as_str());
        w.end_obj();

        w.key("offload_receipt");
        self.offload_receipt.write_json(&mut w);
        w.end_obj();
        w.into_string()
    }
}

struct CachedInner {
    snapshot: Option<TruthSnapshot>,
    sample_count: u64,
    cache_hits: u64,
}

/// Single shared truth sampler with TTL caching so concurrent REST/SSE readers
/// never multiply expensive `/proc/net/nf_conntrack` scans.
pub struct SharedSnapshotCache {
    sysroot: Option<PathBuf>,
    ttl_ms: u64,
    conntrack_cap: usize,
    inner: Mutex<CachedInner>,
}

impl SharedSnapshotCache {
    pub fn new(sysroot: Option<PathBuf>, ttl_ms: u64, conntrack_cap: usize) -> Self {
        Self {
            sysroot,
            ttl_ms: ttl_ms.max(100),
            conntrack_cap: conntrack_cap.max(64),
            inner: Mutex::new(CachedInner {
                snapshot: None,
                sample_count: 0,
                cache_hits: 0,
            }),
        }
    }

    pub fn get_or_refresh(&self) -> (TruthSnapshot, u64) {
        let now_ms = monotonic_ms();
        let mut guard = self.inner.lock().unwrap();
        if let Some(snap) = guard.snapshot.clone() {
            if now_ms.saturating_sub(snap.sampled_at_ms) < self.ttl_ms {
                guard.cache_hits += 1;
                return (snap, guard.cache_hits);
            }
        }
        guard.sample_count += 1;
        let seq = guard.sample_count;
        let snap = TruthSnapshot::collect(
            self.sysroot.as_deref(),
            seq,
            self.ttl_ms,
            self.conntrack_cap,
        );
        guard.snapshot = Some(snap.clone());
        (snap, guard.cache_hits)
    }

    pub fn sample_count(&self) -> u64 {
        self.inner.lock().unwrap().sample_count
    }

    pub fn cache_hits(&self) -> u64 {
        self.inner.lock().unwrap().cache_hits
    }

    pub fn sysroot(&self) -> Option<&Path> {
        self.sysroot.as_deref()
    }
}

fn resolve_in_sysroot(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

fn read_meminfo(sysroot: Option<&Path>) -> (Option<u64>, Option<u64>) {
    let path = resolve_in_sysroot(sysroot, "/proc/meminfo");
    let Ok(text) = fs::read_to_string(path) else {
        return (None, None);
    };
    let mut total = None;
    let mut avail = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    (total, avail)
}

fn read_zram_used_kb(sysroot: Option<&Path>) -> Option<u64> {
    let path = resolve_in_sysroot(sysroot, "/sys/block/zram0/mm_stat");
    let text = fs::read_to_string(path).ok()?;
    let mut cols = text.split_ascii_whitespace();
    let _orig = cols.next()?;
    let _compr = cols.next()?;
    let mem_used_bytes = cols.next()?.parse::<u64>().ok()?;
    Some(mem_used_bytes / 1024)
}

fn read_offload_summary(sysroot: Option<&Path>) -> (Option<bool>, Option<u32>, u32) {
    let path = resolve_in_sysroot(
        sysroot,
        "/sys/devices/platform/19000000.ethernet/offload_summary",
    );
    let Ok(text) = fs::read_to_string(path) else {
        return (None, None, 5120);
    };
    let mut ready = None;
    let mut used = None;
    let mut cap = 5120u32;
    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "ready" => ready = Some(v == "1"),
                "zcam_used" => used = v.parse::<u32>().ok(),
                "zcam_capacity" => {
                    if let Ok(c) = v.parse::<u32>() {
                        if c > 0 {
                            cap = c;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    (ready, used, cap)
}
