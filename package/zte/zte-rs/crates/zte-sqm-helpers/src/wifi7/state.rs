// SPDX-License-Identifier: GPL-2.0-only
//! Shared Wi-Fi 7 MLO constants, operation state persistence, and core context types.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use zte_sys::libc_ffi::{clock_gettime, timespec, CLOCK_REALTIME};

use crate::common::{create_temp_file, resolve_path, sha256_hex};
use crate::uci_compat::UciDoc;
use crate::wifi7::parsers::ApplyOptions;

pub const CFG_PATH: &str = "/etc/config/wireless";
pub const ZTE_ROAM_CFG: &str = "/etc/config/zte_roam";
pub const ZMESH_CFG: &str = "/etc/config/zmesh";
pub const ZTE_MESH_CFG: &str = "/etc/config/zte_mesh";
pub const STATE_DIR: &str = "/var/run/zte-wifi7";
pub const BACKUP_DIR: &str = "/etc/config/.zte-wifi7-original";
pub(super) const MIGRATION_UNDO: &str = "migrate-lowlat.undo";
pub(super) const MIGRATION_SWAP: &str = "migrate-lowlat.swap";
pub(super) const OP_STATE_FILE: &str = "op.state";
pub(super) const MERGED_CREDS_FILE: &str = "merged_creds";
pub(super) const ZMESH_SYNC_PENDING_FILE: &str = "zmesh-sync.pending";
pub(super) const ZMESH_SYNC_SCRIPT: &str = "/usr/libexec/zmesh/sync-local-wifi";
pub(crate) const INTERRUPTED_OP_MSG: &str = "上次切换任务意外中断，请检查无线状态后重试";
pub(crate) const OP_DEFAULT_DEADLINE_SECS: u64 = 260;
pub(super) const OP_DFS_EXTEND_SECS: u64 = 180;
pub(super) const CMD_TIMEOUT_MS: u64 = 5_000;
pub(super) const WIFI_TIMEOUT_MS: u64 = 30_000;
pub(super) const POLL_MAX_TICKS: usize = 150;
pub(super) const DFS_POLL_MAX_TICKS: usize = 240;
pub(super) type FileId = (u64, u64);
pub(super) const BACKUP_FILES: [&str; 5] = ["original", "aps", "enabled", "owner", "manifest"];

pub(crate) fn now_unix_sec() -> u64 {
    let mut ts = timespec::default();
    unsafe {
        let _ = clock_gettime(CLOCK_REALTIME, &mut ts);
    }
    ts.tv_sec.max(0) as u64
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpState {
    pub operation_id: String,
    pub op_target: String,
    pub op_phase: String,
    pub op_result: String,
    pub warning: String,
    pub op_deadline_sec: u64,
}

fn escape_state_val(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "\\r")
}

fn unescape_state_val(s: &str) -> String {
    let (mut out, mut chars) = (String::with_capacity(s.len()), s.chars());
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') | None => out.push('\\'),
                Some(other) => { out.push('\\'); out.push(other); }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn read_op_state(state_dir: &Path) -> Option<OpState> {
    let text = fs::read_to_string(state_dir.join(OP_STATE_FILE)).ok()?;
    let mut st = OpState { op_phase: "idle".to_string(), ..OpState::default() };
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let val = unescape_state_val(v);
        match k {
            "operation_id" => st.operation_id = val,
            "op_target" if matches!(val.as_str(), "enable" | "disable" | "") => st.op_target = val,
            "op_phase" => st.op_phase = if matches!(val.as_str(), "idle" | "pending" | "succeeded" | "failed") { val } else { "idle".to_string() },
            "op_result" => st.op_result = val,
            "op_deadline_sec" => st.op_deadline_sec = val.parse().unwrap_or(0),
            "warning" => st.warning = val,
            _ => {}
        }
    }
    Some(st)
}

pub(crate) fn write_op_state_atomic(state_dir: &Path, st: &OpState) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let phase = if matches!(st.op_phase.as_str(), "idle" | "pending" | "succeeded" | "failed") { st.op_phase.as_str() } else { "idle" };
    let target = if matches!(st.op_target.as_str(), "enable" | "disable" | "") { st.op_target.as_str() } else { "" };
    let payload = format!(
        "operation_id={}\nop_target={}\nop_phase={}\nop_result={}\nop_deadline_sec={}\nwarning={}\n",
        escape_state_val(&st.operation_id), target, phase, escape_state_val(&st.op_result), st.op_deadline_sec, escape_state_val(&st.warning),
    );
    let (tmp, mut f) = create_temp_file(state_dir, "op.state.tmp.", 0o600)?;
    let res = f.write_all(payload.as_bytes()).and_then(|()| { drop(f); fs::rename(&tmp, state_dir.join(OP_STATE_FILE)) });
    if res.is_err() { let _ = fs::remove_file(&tmp); }
    res
}

pub(super) fn merged_creds_digest(ssid: &str, key: &str) -> String {
    let payload = format!("{}:{}\n{}:{}", ssid.len(), ssid, key.len(), key);
    sha256_hex(payload.as_bytes())
}

pub(super) fn canonical_uci_ref(doc: &UciDoc, target_idx: usize) -> String {
    let sec = &doc.sections[target_idx];
    if let Some(ref name) = sec.name {
        return name.clone();
    }
    let type_idx = doc.sections[..target_idx]
        .iter()
        .filter(|s| s.stype == sec.stype)
        .count();
    format!("@{}[{type_idx}]", sec.stype)
}

#[derive(Clone, Debug, Default)]
pub struct MloState {
    pub supported: bool,
    pub configured: bool,
    pub managed: bool,
    pub legacy: bool,
    pub active: bool,
    pub links: u32,
    pub pending: bool,
    pub ssid: String,
    pub encryption: String,
    pub reason: String,
    pub last_error: String,
    pub can_enable: bool,
    pub can_disable: bool,
    pub required_confirmations: Vec<String>,
    pub snapshot_available: bool,
    pub credentials_changed: bool,
    pub restore_mode: String,
    pub operation_id: String,
    pub op_target: String,
    pub op_phase: String,
    pub op_result: String,
    pub op_deadline_sec: u64,
    pub warning: String,
    pub primary_2g: String,
    pub primary_5g: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedAp {
    pub band: u8,
    pub ssid: String,
    pub addr_lower: String,
}

#[derive(Clone, Debug, Default)]
pub struct PreflightPlan {
    pub snapshot_bytes: Vec<u8>,
    pub(super) snapshot_id: FileId,
    pub snapshot_doc: UciDoc,
    pub low_dev: String,
    pub high_dev: String,
    pub low_ap_idx: Option<usize>,
    pub source_ap_idx: Option<usize>,
    pub copy_opts: Vec<(String, String)>,
    pub copy_lists: Vec<(String, Vec<String>)>,
    pub opts: ApplyOptions,
    pub stale_backup_present: bool,
    pub preserved_ap_indices: Vec<usize>,
    pub restored_ap_ids: Option<[String; 2]>,
    pub restored_ap_indices: Option<[usize; 2]>,
    pub target_ssid: String,
    pub target_key: String,
    pub target_encryption: String,
    pub pin_low_channel: Option<String>,
    pub pin_high_channel: Option<String>,
    pub pin_high_bg_radar_zero: bool,
    pub enable_low_radio: bool,
    pub enable_high_radio: bool,
    pub low_ap_disabled: bool,
    pub source_ap_disabled: bool,
    pub upgrade_low_htmode: Option<String>,
    pub upgrade_high_htmode: Option<String>,
    pub auto_disabled_11r: bool,
}

#[derive(Clone, Debug)]
pub(super) struct SideFileEdit {
    pub(super) path: PathBuf,
    pub(super) orig_bytes: Vec<u8>,
    pub(super) new_bytes: Vec<u8>,
    pub(super) applied: bool,
}

pub struct Wifi7Context {
    pub state: MloState,
    pub plan: PreflightPlan,
    pub saved: bool,
    pub saved_manifest: Option<Vec<u8>>,
    pub changed: bool,
    pub before_aps: Vec<(String, u8)>,
    pub expect_2: Option<ExpectedAp>,
    pub expect_5: Option<ExpectedAp>,
    pub(super) expect_2_live: bool,
    pub(super) expect_5_live: bool,
    pub preserved_aps: Vec<ExpectedAp>,
    pub(super) rollback_preserved_aps: Vec<ExpectedAp>,
    pub(super) use_rollback_preserved: bool,
    pub aps_bytes: Vec<u8>,
    pub original_bytes: Vec<u8>,
    pub candidate_bytes: Vec<u8>,
    pub failure: String,
    pub warning: String,
    pub(super) side_edits: Vec<SideFileEdit>,
}

impl Default for Wifi7Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Wifi7Context {
    pub fn new() -> Self {
        Self {
            state: MloState {
                restore_mode: "none".to_string(),
                op_phase: "idle".to_string(),
                ..MloState::default()
            },
            plan: PreflightPlan::default(),
            saved: false,
            saved_manifest: None,
            changed: false,
            before_aps: Vec::new(),
            expect_2: None,
            expect_5: None,
            expect_2_live: true,
            expect_5_live: true,
            preserved_aps: Vec::new(),
            rollback_preserved_aps: Vec::new(),
            use_rollback_preserved: false,
            aps_bytes: Vec::new(),
            original_bytes: Vec::new(),
            candidate_bytes: Vec::new(),
            failure: String::new(),
            warning: String::new(),
            side_edits: Vec::new(),
        }
    }

    pub(super) fn extend_op_deadline(&mut self, min_remaining_sec: u64) {
        if self.state.op_phase != "pending" || self.state.operation_id.is_empty() {
            return;
        }
        let wanted = now_unix_sec().saturating_add(min_remaining_sec);
        if wanted <= self.state.op_deadline_sec {
            return;
        }
        self.state.op_deadline_sec = wanted;
        let op = OpState {
            operation_id: self.state.operation_id.clone(),
            op_target: self.state.op_target.clone(),
            op_phase: "pending".to_string(),
            op_result: String::new(),
            warning: String::new(),
            op_deadline_sec: wanted,
        };
        let _ = write_op_state_atomic(&resolve_path(STATE_DIR), &op);
    }

    pub(super) fn append_warning(&mut self, msg: &str) {
        if msg.is_empty() {
            return;
        }
        if !self.warning.is_empty() {
            self.warning.push('；');
        }
        self.warning.push_str(msg);
    }
}

#[derive(Clone, Copy)]
pub(super) enum PreservedCheck<'a> {
    Exact(&'a [(String, u8)]),
    Expected(&'a [ExpectedAp]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DfsState {
    Clear,
    Active,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MldPresence {
    Present,
    Absent,
    Unknown,
}
